import { accessLatestSecret } from '#src/server/tee/secret-manager.ts'
import { logger } from '#src/utils/logger.ts'

// Fork change: there is no signing key here. bootstrapTee() creates it inside
// the enclave at every boot (see bootstrap.ts), so Secret Manager never holds
// an attestor signing key and nothing reads one from it.
const SECRET_TO_ENV: Record<string, string> = {
	'attestor-toprf-share-private': 'TOPRF_SHARE_PRIVATE_KEY',
	'attestor-toprf-share-public': 'TOPRF_SHARE_PUBLIC_KEY',
	'attestor-toprf-public': 'TOPRF_PUBLIC_KEY'
}

// gRPC status of a secret that does not exist.
const GRPC_NOT_FOUND = 5

/**
 * Fetches the attestor's OPRF key material from GCP Secret Manager and
 * writes it into process.env, so that the rest of the server (which reads
 * these via getEnvVariable at module load) sees them as if they had been
 * set in the environment.
 *
 * Fork change: OPRF is optional. When none of the three secrets exists, the
 * variables stay unset and the attestor serves claims without OPRF (init
 * answers an empty toprfPublicKey, and an OPRF request is refused), so the
 * operator puts no secret in at all. Some of the three without the others
 * is a broken setup and stops the boot, as does any other failure to read a
 * secret.
 *
 * Must be called before any module that reads TOPRF_* is imported,
 * otherwise the reads happen before the values are populated.
 */
export async function loadSecretsIntoEnv(projectId: string): Promise<void> {
	const loaded: [string, string, string][] = []
	const missing: string[] = []
	let present = 0
	for(const [secretId, envName] of Object.entries(SECRET_TO_ENV)) {
		if(process.env[envName]) {
			logger.info({ envName }, 'tee: env already set, skipping secret fetch')
			present += 1
			continue
		}

		let bytes: Uint8Array
		try {
			bytes = await accessLatestSecret(projectId, secretId)
		} catch(err) {
			if((err as { code?: number }).code !== GRPC_NOT_FOUND) {
				throw err
			}

			missing.push(secretId)
			continue
		}

		loaded.push([envName, secretId, Buffer.from(bytes).toString('utf8').trim()])
		present += 1
	}

	if(missing.length && present) {
		throw new Error(
			`tee: OPRF secrets are partly missing (${missing.join(', ')});`
			+ ' upload all three or none'
		)
	}

	for(const [envName, secretId, value] of loaded) {
		process.env[envName] = value
		logger.info({ envName, secretId }, 'tee: loaded secret into env')
	}

	if(missing.length) {
		logger.info({ missing }, 'tee: no OPRF secrets, serving claims without OPRF')
	}
}

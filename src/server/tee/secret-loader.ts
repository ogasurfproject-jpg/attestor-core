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

/**
 * Fetches the attestor's OPRF key material from GCP Secret Manager and
 * writes it into process.env, so that the rest of the server (which reads
 * these via getEnvVariable at module load) sees them as if they had been
 * set in the environment.
 *
 * Must be called before any module that reads TOPRF_* is imported,
 * otherwise the reads happen before the values are populated.
 */
export async function loadSecretsIntoEnv(projectId: string): Promise<void> {
	for(const [secretId, envName] of Object.entries(SECRET_TO_ENV)) {
		if(process.env[envName]) {
			logger.info({ envName }, 'tee: env already set, skipping secret fetch')
			continue
		}

		const bytes = await accessLatestSecret(projectId, secretId)
		process.env[envName] = Buffer.from(bytes).toString('utf8').trim()
		logger.info({ envName, secretId }, 'tee: loaded secret into env')
	}
}

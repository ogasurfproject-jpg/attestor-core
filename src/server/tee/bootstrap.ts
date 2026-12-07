import { Wallet } from 'ethers'

import {
	startAttestationRefresh
} from '#src/server/tee/attestation-generate.ts'
import {
	bootstrapCertificate,
	getActiveCertificate,
	startRenewalLoop
} from '#src/server/tee/cert-manager.ts'
import { installCloudLogging } from '#src/server/tee/cloud-logging.ts'
import { loadSecretsIntoEnv } from '#src/server/tee/secret-loader.ts'
import { logger as LOGGER } from '#src/utils/logger.ts'

function requireEnv(name: string): string {
	const v = process.env[name]
	if(!v) {
		throw new Error(`tee bootstrap: ${name} is required`)
	}

	return v
}

/**
 * Brings the attestor up in TEE mode:
 *   1. Create the signing key, here, inside the enclave.
 *   2. Pull the OPRF secrets from GCP Secret Manager into process.env.
 *   3. Load (or obtain via ACME) the TLS cert and start the renewal loop.
 *   4. Start the attestation refresh loop, with the public key + cert hash
 *      as nonces.
 *
 * Must run before #src/server/index.ts is imported, since modules in that
 * tree read PRIVATE_KEY at module load.
 *
 * Fork change (ogasurfproject-jpg/attestor-core, branch
 * yoriai/ephemeral-signing-key): the signing key is created at every boot,
 * inside the enclave, and is never read from Secret Manager, written
 * anywhere or logged. Nobody outside this image holds it, the operator
 * included. The attestation JWT names its address in the nonce
 * attestor_public_key:<address>, so a claim signed by that address can only
 * have been signed by this image, inside this VM, during this boot. Upstream
 * loads an operator-generated key from Secret Manager, which lets whoever
 * generated it sign outside the enclave under the same attestation.
 * Any PRIVATE_KEY already in the environment is replaced, not used.
 */
export async function bootstrapTee(): Promise<void> {
	const projectId = requireEnv('GOOGLE_PROJECT_ID')
	const domain = requireEnv('ENCLAVE_DOMAIN')
	const email = requireEnv('ACME_EMAIL')
	const directoryUrl = process.env.ACME_DIRECTORY_URL
		|| 'https://acme-v02.api.letsencrypt.org/directory'
	const httpChallengePort = +(process.env.HTTP_PORT || 80)
	const logName = process.env.LOG_NAME || 'attestor-core'

	installCloudLogging({ projectId, logName })
	LOGGER.info({ projectId, domain }, 'tee: bootstrap start')

	const signingKey = Wallet.createRandom().privateKey
	process.env.PRIVATE_KEY = signingKey

	await loadSecretsIntoEnv(projectId)

	const cfg = { projectId, domain, email, directoryUrl, httpChallengePort }
	await bootstrapCertificate(cfg)
	startRenewalLoop(cfg)

	if(process.env.PRIVATE_KEY !== signingKey) {
		throw new Error(
			'tee bootstrap: the signing key changed after it was created in the enclave'
		)
	}

	const attestorAddress = new Wallet(signingKey).address
	await startAttestationRefresh({
		attestorAddress,
		tlsCertSha256Hex: () => getActiveCertificate()?.sha256Hex
	})

	LOGGER.info({ attestorAddress, domain }, 'tee: bootstrap complete')
}

import '#src/server/utils/config-env.ts'

import { setCryptoImplementation } from '@reclaimprotocol/tls'
import { webcryptoCrypto } from '@reclaimprotocol/tls/webcrypto'

import { getApm } from '#src/server/utils/apm.ts'
getApm()

setCryptoImplementation(webcryptoCrypto)

async function main() {
	if(process.env.ENCLAVE_MODE === 'true') {
		// Must run before #src/server/index.ts is imported: the server modules
		// read PRIVATE_KEY at module load, so secrets need to be on
		// process.env before that import resolves.
		const { bootstrapTee } = await import('#src/server/tee/bootstrap.ts')
		await bootstrapTee()
	}

	// importing dynamically to allow APM to inject
	// into modules before they are used
	const { createServer } = await import('#src/server/index.ts')
	return createServer()
}

main().catch(async(err) => {
	if(process.env.ENCLAVE_MODE === 'true') {
		// Fork change: in the enclave the error goes to Cloud Logging, and the
		// process waits for it to be sent before it exits (cloud-logging.ts).
		// The production image does not pass stderr on, so without this a
		// failed start leaves no reason behind.
		const { exitAfterLogging } = await import('#src/server/tee/cloud-logging.ts')
		exitAfterLogging(err, 'start failed')
		return
	}

	throw err
})

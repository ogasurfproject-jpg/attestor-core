import assert from 'node:assert'
import { describe, it, mock } from 'node:test'

import { Wallet } from 'ethers'

// Fork test (branch yoriai/ephemeral-signing-key). Every outside service that
// bootstrapTee() touches is replaced by a recorder, so the test sees what the
// bootstrap asks Secret Manager for, which address it hands to the
// attestation, and everything it logs.
const secretIdsRequested: string[] = []
const attestedAddresses: string[] = []
const logged: string[] = []

// What Secret Manager answers for a secret id. The OPRF tests below swap it.
let secretAnswer = (secretId: string): Uint8Array => (
	new TextEncoder().encode(`value-of-${secretId}`)
)

mock.module('#src/server/tee/secret-manager.ts', {
	namedExports: {
		accessLatestSecret: async(_projectId: string, secretId: string) => {
			secretIdsRequested.push(secretId)
			return secretAnswer(secretId)
		}
	}
})

mock.module('#src/server/tee/cert-manager.ts', {
	namedExports: {
		bootstrapCertificate: async() => {},
		startRenewalLoop: () => {},
		getActiveCertificate: () => ({ sha256Hex: 'ab'.repeat(32) })
	}
})

mock.module('#src/server/tee/attestation-generate.ts', {
	namedExports: {
		startAttestationRefresh: async(ctx: { attestorAddress: string }) => {
			attestedAddresses.push(ctx.attestorAddress)
		}
	}
})

mock.module('#src/server/tee/cloud-logging.ts', {
	namedExports: { installCloudLogging: () => {} }
})

function record(...args: unknown[]) {
	logged.push(JSON.stringify(args))
}

const recordingLogger = {
	info: record,
	warn: record,
	error: record,
	debug: record,
	trace: record,
	fatal: record,
	child: () => recordingLogger
}

mock.module('#src/utils/logger.ts', {
	namedExports: { logger: recordingLogger }
})

const { bootstrapTee } = await import('#src/server/tee/bootstrap.ts')

describe('TEE bootstrap: the signing key is created inside the enclave', () => {
	it('replaces a planted key, attests its own, never asks Secret Manager for a signing key and never logs it', async() => {
		const planted = Wallet.createRandom().privateKey
		process.env.PRIVATE_KEY = planted
		process.env.GOOGLE_PROJECT_ID = 'test-project'
		process.env.ENCLAVE_DOMAIN = 'attestor.test'
		process.env.ACME_EMAIL = 'acme-contact-for-test'
		delete process.env.TOPRF_PUBLIC_KEY
		delete process.env.TOPRF_SHARE_PRIVATE_KEY
		delete process.env.TOPRF_SHARE_PUBLIC_KEY

		await bootstrapTee()

		const key = process.env.PRIVATE_KEY!
		assert.match(key, /^0x[0-9a-f]{64}$/)
		assert.notStrictEqual(key, planted)
		assert.deepStrictEqual(attestedAddresses, [new Wallet(key).address])
		assert.deepStrictEqual(
			[...secretIdsRequested].sort(),
			['attestor-toprf-public', 'attestor-toprf-share-private', 'attestor-toprf-share-public']
		)
		assert.ok(logged.length > 0, 'the bootstrap logged nothing, so the log check below proves nothing')
		const hex = key.slice(2).toLowerCase()
		for(const line of logged) {
			assert.ok(!line.toLowerCase().includes(hex), 'the signing key reached the log')
		}
	})

	it('creates a different key, and attests a different address, at every boot', async() => {
		const first = process.env.PRIVATE_KEY
		await bootstrapTee()
		assert.notStrictEqual(process.env.PRIVATE_KEY, first)
		assert.strictEqual(attestedAddresses.length, 2)
		assert.notStrictEqual(attestedAddresses[1], attestedAddresses[0])
		assert.ok(!secretIdsRequested.includes('attestor-signing-key'))
	})
})

describe('TEE bootstrap: OPRF is optional', () => {
	const OPRF_ENV = ['TOPRF_PUBLIC_KEY', 'TOPRF_SHARE_PRIVATE_KEY', 'TOPRF_SHARE_PUBLIC_KEY']

	function clearOprf() {
		for(const name of OPRF_ENV) {
			delete process.env[name]
		}
	}

	function grpcError(code: number) {
		return Object.assign(new Error(`grpc status ${code}`), { code })
	}

	it('boots and attests without OPRF when none of the three secrets exists', async() => {
		clearOprf()
		secretAnswer = () => {
			throw grpcError(5)
		}

		const before = attestedAddresses.length
		await bootstrapTee()
		assert.strictEqual(attestedAddresses.length, before + 1)
		assert.strictEqual(attestedAddresses.at(-1), new Wallet(process.env.PRIVATE_KEY!).address)
		for(const name of OPRF_ENV) {
			assert.strictEqual(process.env[name], undefined, `${name} was set`)
		}
	})

	it('refuses to boot when only some of the OPRF secrets exist, and sets none of them', async() => {
		clearOprf()
		secretAnswer = (secretId) => {
			if(secretId === 'attestor-toprf-public') {
				return new TextEncoder().encode('value-of-attestor-toprf-public')
			}

			throw grpcError(5)
		}

		const before = attestedAddresses.length
		await assert.rejects(bootstrapTee(), /OPRF secrets are partly missing/)
		assert.strictEqual(attestedAddresses.length, before)
		for(const name of OPRF_ENV) {
			assert.strictEqual(process.env[name], undefined, `${name} was set`)
		}
	})

	it('refuses to boot when Secret Manager fails for any other reason', async() => {
		clearOprf()
		secretAnswer = () => {
			throw grpcError(7)
		}

		const before = attestedAddresses.length
		await assert.rejects(bootstrapTee(), (err: { code?: number }) => err.code === 7)
		assert.strictEqual(attestedAddresses.length, before)
	})
})

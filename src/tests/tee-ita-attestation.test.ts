import assert from 'node:assert'
import { mkdtempSync } from 'node:fs'
import { createServer as createHttpServer, request } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'

// Fork test (branch yoriai/ephemeral-signing-key). A stand-in for the
// Confidential Space launcher listens on a unix socket and answers Google's
// path (/v1/token) and Intel Trust Authority's (/v1/intel/token). The test
// checks that the attestor asks both with the same nonces, serves both tokens
// at GET /tee/attestations, keeps Google's token when Intel's is refused,
// and leaves the claim attestation (Google's) as it was.

const {
	makeClaimAttestation,
	startAttestationRefresh,
	stopAttestationRefresh,
	teeAttestationsJson,
	TEE_ATTESTATIONS_PATHNAME
} = await import('#src/server/tee/attestation-generate.ts')
const { createServer } = await import('#src/server/index.ts')
const { getRandomPort } = await import('#src/tests/utils.ts')

type Seen = { path: string, body: { audience: string, token_type: string, nonces: string[] } }

const ADDRESS = '0x00000000000000000000000000000000000000aa'
const CERT_HASH = 'ab'.repeat(32)

function fakeLauncher(
	socketPath: string,
	itaAnswers: () => { status: number, body: string },
	gcpAnswers: () => { status: number, body: string } | undefined = () => undefined
) {
	const seen: Seen[] = []
	const server = createHttpServer((req, res) => {
		const chunks: Buffer[] = []
		req.on('data', (c) => chunks.push(c))
		req.on('end', () => {
			const body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
			seen.push({ path: req.url!, body })
			if(req.method !== 'POST') {
				res.statusCode = 405
				res.end('method')
				return
			}

			if(req.url === '/v1/token') {
				const g = gcpAnswers()
				if(g) {
					res.statusCode = g.status
					res.end(g.body)
					return
				}

				res.statusCode = 200
				res.end(`gcp.${Buffer.from(JSON.stringify(body)).toString('base64url')}.sig`)
				return
			}

			if(req.url === '/v1/intel/token') {
				const a = itaAnswers()
				res.statusCode = a.status
				res.end(a.body)
				return
			}

			res.statusCode = 404
			res.end('not found')
		})
	})
	return { seen, server, listening: new Promise<void>((resolve) => server.listen(socketPath, resolve)) }
}

function get(port: number, path: string): Promise<{ status: number, headers: Record<string, unknown>, body: string }> {
	return new Promise((resolve, reject) => {
		const req = request({ host: '127.0.0.1', port, path, method: 'GET' }, (res) => {
			const chunks: Buffer[] = []
			res.on('data', (c) => chunks.push(c))
			res.on('end', () => resolve({ status: res.statusCode!, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }))
		})
		req.on('error', reject)
		req.end()
	})
}

describe('TEE attestation: Intel Trust Authority beside Google', () => {
	const dir = mkdtempSync(join(tmpdir(), 'fake-launcher-'))
	const socketPath = join(dir, 'teeserver.sock')
	let itaStatus = 200
	const launcher = fakeLauncher(socketPath, () => (
		itaStatus === 200
			? { status: 200, body: 'ita.header.payload.signature' }
			: { status: 500, body: 'no ITA verifier client present - ensure ITA Region and Key are defined in metadata' }
	))
	const port = getRandomPort()
	let server: Awaited<ReturnType<typeof createServer>>

	before(async() => {
		await launcher.listening
		server = await createServer(port)
	})

	after(() => {
		stopAttestationRefresh()
		launcher.server.close()
		server.close()
	})

	it('serves nothing at /tee/attestations before an attestation exists', async() => {
		assert.strictEqual(TEE_ATTESTATIONS_PATHNAME, '/tee/attestations')
		assert.strictEqual(teeAttestationsJson(), undefined)
		const r = await get(port, TEE_ATTESTATIONS_PATHNAME)
		assert.strictEqual(r.status, 404)
	})

	it('asks Google and Intel with the same audience and nonces, and serves both tokens', async() => {
		itaStatus = 200
		await startAttestationRefresh(
			{ attestorAddress: ADDRESS, tlsCertSha256Hex: () => CERT_HASH },
			{ socketPath }
		)
		const gcpReq = launcher.seen.find((s) => s.path === '/v1/token')!
		const itaReq = launcher.seen.find((s) => s.path === '/v1/intel/token')!
		assert.ok(gcpReq && itaReq, 'both paths were asked')
		assert.strictEqual(gcpReq.body.token_type, 'PKI')
		assert.strictEqual(itaReq.body.token_type, 'OIDC')
		assert.strictEqual(gcpReq.body.audience, 'https://reclaimprotocol.org')
		assert.strictEqual(itaReq.body.audience, gcpReq.body.audience)
		assert.deepStrictEqual(itaReq.body.nonces, gcpReq.body.nonces)
		assert.deepStrictEqual(gcpReq.body.nonces, [`attestor_public_key:${ADDRESS}`, `attestor_cert_hash:${CERT_HASH}`])

		const r = await get(port, TEE_ATTESTATIONS_PATHNAME)
		assert.strictEqual(r.status, 200)
		assert.strictEqual(r.headers['content-type'], 'application/json')
		assert.strictEqual(r.headers['cache-control'], 'no-store')
		const body = JSON.parse(r.body)
		// the raw evidence was added beside the tokens (tee-evidence.test.ts); gcp and ita are unchanged
		assert.deepStrictEqual(Object.keys(body).sort(), ['evidence', 'evidence_error', 'gcp', 'ita'])
		assert.match(body.gcp, /^gcp\./)
		assert.strictEqual(body.ita, 'ita.header.payload.signature')

		// the claim answer still carries Google's token alone, byte for byte
		const claim = makeClaimAttestation()!
		assert.strictEqual(claim.type, 'gcp')
		assert.strictEqual(Buffer.from(claim.report).toString('utf8'), body.gcp)
	})

	it('keeps Google\'s token and serves ita null when Intel\'s verifier is not set up', async() => {
		stopAttestationRefresh()
		itaStatus = 500
		await startAttestationRefresh(
			{ attestorAddress: ADDRESS, tlsCertSha256Hex: () => CERT_HASH },
			{ socketPath }
		)
		const r = await get(port, TEE_ATTESTATIONS_PATHNAME)
		assert.strictEqual(r.status, 200)
		const body = JSON.parse(r.body)
		assert.match(body.gcp, /^gcp\./)
		assert.strictEqual(body.ita, null)
		assert.strictEqual(makeClaimAttestation()!.type, 'gcp')
	})

	it('forgets both tokens when the refresh stops', async() => {
		stopAttestationRefresh()
		itaStatus = 200
		await startAttestationRefresh(
			{ attestorAddress: ADDRESS, tlsCertSha256Hex: () => CERT_HASH },
			{ socketPath }
		)
		assert.strictEqual(JSON.parse(teeAttestationsJson()!).ita, 'ita.header.payload.signature')
		stopAttestationRefresh()
		assert.strictEqual(teeAttestationsJson(), undefined, 'stopping forgets both tokens')
	})
})

// One boot has one verifier: a launcher started with Intel's metadata has no
// client for Google's verifier and answers /v1/token with 500 and the sentence
// below (go-tpm-tools, launcher/teeserver/tee_server.go). The attestor must
// start on Intel's token alone, and must still stop on any other failure.
describe('TEE attestation: a boot started for Intel Trust Authority', () => {
	const NO_GCA = 'no GCA verifier client present, please try rebooting your VM'
	const NO_ITA = 'no ITA verifier client present - ensure ITA Region and Key are defined in metadata'
	const dir = mkdtempSync(join(tmpdir(), 'fake-launcher-ita-'))
	const socketPath = join(dir, 'teeserver.sock')
	let gcp: { status: number, body: string } | undefined
	let itaStatus = 200
	const launcher = fakeLauncher(
		socketPath,
		() => (itaStatus === 200 ? { status: 200, body: 'ita.header.payload.signature' } : { status: 500, body: NO_ITA }),
		() => gcp
	)
	const port = getRandomPort()
	let server: Awaited<ReturnType<typeof createServer>>
	const ctx = { attestorAddress: ADDRESS, tlsCertSha256Hex: () => CERT_HASH }

	before(async() => {
		await launcher.listening
		server = await createServer(port)
	})

	after(() => {
		stopAttestationRefresh()
		launcher.server.close()
		server.close()
	})

	it('starts on Intel\'s token alone, with the same nonces, and serves gcp null', async() => {
		gcp = { status: 500, body: NO_GCA }
		itaStatus = 200
		await startAttestationRefresh(ctx, { socketPath })
		const gcpReq = launcher.seen.find((s) => s.path === '/v1/token')!
		const itaReq = launcher.seen.find((s) => s.path === '/v1/intel/token')!
		assert.ok(gcpReq && itaReq, 'both paths were asked')
		assert.deepStrictEqual(itaReq.body.nonces, [`attestor_public_key:${ADDRESS}`, `attestor_cert_hash:${CERT_HASH}`])

		const r = await get(port, TEE_ATTESTATIONS_PATHNAME)
		assert.strictEqual(r.status, 200)
		const body = JSON.parse(r.body)
		assert.deepStrictEqual(Object.keys(body).sort(), ['evidence', 'evidence_error', 'gcp', 'ita'])
		assert.strictEqual(body.gcp, null)
		assert.strictEqual(body.ita, 'ita.header.payload.signature')
		// the claim report is Google's token and nothing else
		assert.strictEqual(makeClaimAttestation(), undefined)
	})

	it('stops when neither verifier gives a token', async() => {
		stopAttestationRefresh()
		gcp = { status: 500, body: NO_GCA }
		itaStatus = 500
		await assert.rejects(
			startAttestationRefresh(ctx, { socketPath }),
			/no attestation token from either verifier/
		)
		assert.strictEqual(teeAttestationsJson(), undefined)
		assert.strictEqual((await get(port, TEE_ATTESTATIONS_PATHNAME)).status, 404)
	})

	it('still stops on any other failure of Google\'s path, even with Intel\'s token there', async() => {
		stopAttestationRefresh()
		gcp = { status: 500, body: 'failed to retrieve attestation service token' }
		itaStatus = 200
		await assert.rejects(
			startAttestationRefresh(ctx, { socketPath }),
			/launcher returned 500: failed to retrieve attestation service token/
		)
		assert.strictEqual(teeAttestationsJson(), undefined)
	})

	it('serves both again on a boot with Google\'s verifier', async() => {
		stopAttestationRefresh()
		gcp = undefined
		itaStatus = 500
		await startAttestationRefresh(ctx, { socketPath })
		const body = JSON.parse(teeAttestationsJson()!)
		assert.match(body.gcp, /^gcp\./)
		assert.strictEqual(body.ita, null)
		assert.strictEqual(makeClaimAttestation()!.type, 'gcp')
	})
})

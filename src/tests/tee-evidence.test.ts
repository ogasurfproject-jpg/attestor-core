import assert from 'node:assert'
import { createHash } from 'node:crypto'
import { mkdtempSync } from 'node:fs'
import { createServer as createHttpServer, request } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'

// Fork test (branch yoriai/ephemeral-signing-key). A stand-in for the
// Confidential Space launcher answers the two token paths and the raw
// evidence path /v1/evidence (go-tpm-tools launcher/teeserver). The test checks
// that the attestor asks for the evidence under the challenge made from the
// tokens' nonces, serves it at GET /tee/attestations as "evidence", serves the
// launcher's status and reason as "evidence_error" when it answers 404 or 500
// (500 "attestation evidence is disabled" is what the launcher says while
// Google's experiment is off), and that the tokens and the claim attestation
// stay byte for byte what they were in every case.

const {
	evidenceChallenge,
	makeClaimAttestation,
	startAttestationRefresh,
	stopAttestationRefresh,
	teeAttestationsJson,
	TEE_ATTESTATIONS_PATHNAME
} = await import('#src/server/tee/attestation-generate.ts')
const { createServer } = await import('#src/server/index.ts')
const { getRandomPort } = await import('#src/tests/utils.ts')

const ADDRESS = '0x00000000000000000000000000000000000000bb'
const CERT_HASH = 'cd'.repeat(32)
const NONCES = [`attestor_public_key:${ADDRESS}`, `attestor_cert_hash:${CERT_HASH}`]

// the shape the launcher's protojson gives for VmAttestation on Intel TDX
function evidenceFor(challengeB64: string) {
	return {
		label: Buffer.from('WORKLOAD_ATTESTATION').toString('base64'),
		challenge: challengeB64,
		quote: {
			tdxCcelQuote: {
				ccelBootEventLog: Buffer.from('ccel').toString('base64'),
				celLaunchEventLog: Buffer.from('cel').toString('base64'),
				tdQuote: Buffer.from('quote-of-' + challengeB64).toString('base64')
			}
		}
	}
}

type Answer = { status: number, body: string }

function fakeLauncher(socketPath: string, evidenceAnswer: (challengeB64: string) => Answer) {
	const seen: { path: string, body: any }[] = []
	const server = createHttpServer((req, res) => {
		const chunks: Buffer[] = []
		req.on('data', (c) => chunks.push(c))
		req.on('end', () => {
			const body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
			seen.push({ path: req.url!, body })
			if(req.url === '/v1/token') {
				res.statusCode = 200
				res.end(`gcp.${Buffer.from(JSON.stringify(body)).toString('base64url')}.sig`)
				return
			}

			if(req.url === '/v1/intel/token') {
				res.statusCode = 200
				res.end('ita.header.payload.signature')
				return
			}

			if(req.url === '/v1/evidence') {
				const a = evidenceAnswer(body.challenge)
				res.statusCode = a.status
				res.setHeader('Content-Type', 'application/json')
				res.end(a.body)
				return
			}

			res.statusCode = 404
			res.end('not found')
		})
	})
	return { seen, server, listening: new Promise<void>((resolve) => server.listen(socketPath, resolve)) }
}

function get(port: number, path: string): Promise<{ status: number, body: string }> {
	return new Promise((resolve, reject) => {
		const req = request({ host: '127.0.0.1', port, path, method: 'GET' }, (res) => {
			const chunks: Buffer[] = []
			res.on('data', (c) => chunks.push(c))
			res.on('end', () => resolve({ status: res.statusCode!, body: Buffer.concat(chunks).toString('utf8') }))
		})
		req.on('error', reject)
		req.end()
	})
}

describe('TEE attestation: the raw evidence beside the tokens', () => {
	const dir = mkdtempSync(join(tmpdir(), 'fake-launcher-ev-'))
	const socketPath = join(dir, 'teeserver.sock')
	let mode: 200 | 404 | 500 | 'garbage' = 200
	const launcher = fakeLauncher(socketPath, (c) => {
		if(mode === 200) {
			return { status: 200, body: JSON.stringify(evidenceFor(c)) }
		}

		if(mode === 404) {
			return { status: 404, body: '404 page not found\n' }
		}

		if(mode === 500) {
			return { status: 500, body: 'attestation evidence is disabled' }
		}

		return { status: 200, body: 'not json' }
	})
	const port = getRandomPort()
	let server: Awaited<ReturnType<typeof createServer>>
	const tokens: string[] = []

	before(async() => {
		await launcher.listening
		server = await createServer(port)
	})

	after(() => {
		stopAttestationRefresh()
		launcher.server.close()
		server.close()
	})

	async function boot() {
		stopAttestationRefresh()
		await startAttestationRefresh(
			{ attestorAddress: ADDRESS, tlsCertSha256Hex: () => CERT_HASH },
			{ socketPath }
		)
		const r = await get(port, TEE_ATTESTATIONS_PATHNAME)
		assert.strictEqual(r.status, 200)
		assert.strictEqual(r.body, teeAttestationsJson())
		const body = JSON.parse(r.body)
		// the tokens and the claim attestation are what they were before the evidence was added
		assert.match(body.gcp, /^gcp\./)
		assert.strictEqual(body.ita, 'ita.header.payload.signature')
		assert.strictEqual(Buffer.from(makeClaimAttestation()!.report).toString('utf8'), body.gcp)
		tokens.push(body.gcp)
		return body
	}

	it('200: asks /v1/evidence with the challenge made from the tokens\' nonces and serves the evidence as it came', async() => {
		mode = 200
		const body = await boot()
		const ask = launcher.seen.filter((s) => s.path === '/v1/evidence').at(-1)!
		const challenge = evidenceChallenge(NONCES)
		assert.strictEqual(challenge.toString('utf8'), NONCES.join('\n'))
		assert.deepStrictEqual(Object.keys(ask.body), ['challenge'])
		assert.strictEqual(ask.body.challenge, challenge.toString('base64'))
		assert.deepStrictEqual(body.evidence, evidenceFor(challenge.toString('base64')))
		assert.strictEqual(body.evidence_error, null)
		const gcpReq = launcher.seen.filter((s) => s.path === '/v1/token').at(-1)!
		assert.deepStrictEqual(gcpReq.body.nonces, NONCES)
	})

	it('404: a launcher without the path; evidence null, evidence_error carries 404', async() => {
		mode = 404
		const body = await boot()
		assert.strictEqual(body.evidence, null)
		assert.deepStrictEqual(body.evidence_error, { status: 404, reason: '404 page not found' })
	})

	it('500: the experiment off; evidence null, evidence_error carries 500 and the launcher\'s reason', async() => {
		mode = 500
		const body = await boot()
		assert.strictEqual(body.evidence, null)
		assert.deepStrictEqual(body.evidence_error, { status: 500, reason: 'attestation evidence is disabled' })
	})

	it('an unreadable 200 is an error, never served as evidence', async() => {
		mode = 'garbage'
		const body = await boot()
		assert.strictEqual(body.evidence, null)
		assert.strictEqual(body.evidence_error.status, 200)
		assert.match(body.evidence_error.reason, /^unreadable evidence/)
	})

	it('the Google token is the same bytes in every case (the evidence never changes it)', () => {
		const h = new Set(tokens.map((t) => createHash('sha256').update(t).digest('hex')))
		assert.strictEqual(h.size, 1)
	})
})

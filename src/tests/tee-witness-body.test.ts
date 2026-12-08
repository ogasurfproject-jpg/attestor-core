import assert from 'node:assert'
import { readFileSync } from 'node:fs'
import { createServer, type Server } from 'node:https'
import { after, before, beforeEach, it } from 'node:test'

import { createClaimOnAttestor } from '#src/client/index.ts'
import { providers } from '#src/providers/index.ts'
import { describeWithServer } from '#src/tests/describe-with-server.ts'
import { getRandomPort } from '#src/tests/utils.ts'

// Fork test (branch yoriai/ephemeral-signing-key). The witness records of
// yoriai ask the attestor to sign the whole response body of a model API, with
// one regex over the response: "\r\n\r\n(?<body>.*)$". The first record made
// through this fork's own enclave attestor (2026-12-08) had an empty body:
// the attestor was built from the May TEE branch, which matched the regex
// against the raw body, chunk framing and all, while the 5.2.0 client reveals
// the framing and expects the attestor to dechunk (upstream #90). With
// upstream main merged in, the body comes out whole, chunked or not.

TLS_ADDITIONAL_ROOT_CA_LIST.push(
	readFileSync('./cert/public-cert.pem', 'utf8')
)

const BODY_REGEX = '\\r\\n\\r\\n(?<body>.*)$'
const REPLY = JSON.stringify({
	id: 'msg_test',
	type: 'message',
	role: 'assistant',
	model: 'claude-test',
	content: [{ type: 'text', text: '{"answer": "yes"}' }],
	// eslint-disable-next-line camelcase
	stop_reason: 'end_turn'
})

let server: Server
const port = getRandomPort()

before(() => {
	server = createServer({
		key: readFileSync('./cert/private-key.pem'),
		cert: readFileSync('./cert/public-cert.pem'),
	}, (req, res) => {
		let body = ''
		req.on('data', (c) => {
			body += c
		})
		req.on('end', () => {
			const asked = JSON.parse(body || '{}') as { chunks?: number }
			if(!asked.chunks) {
				res.writeHead(200, {
					'Content-Type': 'application/json',
					'Content-Length': Buffer.byteLength(REPLY).toString()
				})
				res.end(REPLY)
				return
			}

			// no Content-Length: Node sends Transfer-Encoding: chunked,
			// one chunk per write
			res.writeHead(200, { 'Content-Type': 'application/json' })
			const size = Math.ceil(REPLY.length / asked.chunks)
			for(let i = 0; i < REPLY.length; i += size) {
				res.write(REPLY.slice(i, i + size))
			}

			res.end()
		})
	})
	server.listen(port)
})

after(() => {
	server.close()
})

describeWithServer('TEE: the whole body of a model reply', opts => {
	beforeEach(() => {
		providers.http.additionalClientOptions = {
			verifyServerCertificate: false,
			supportedProtocolVersions: ['TLS1_3'],
		}
	})

	for(const chunks of [0, 1, 3]) {
		it(`signs the whole body, ${chunks ? chunks + ' chunk(s)' : 'Content-Length'}`, async() => {
			const result = await createClaimOnAttestor({
				name: 'http',
				params: {
					url: `https://localhost:${port}/v1/messages`,
					method: 'POST',
					body: JSON.stringify({ chunks }),
					headers: { 'content-type': 'application/json' },
					responseMatches: [{ type: 'regex', value: BODY_REGEX }],
					responseRedactions: [],
				},
				secretParams: { headers: { 'x-api-key': 'not-a-real-key' } },
				ownerPrivateKey: opts.privateKeyHex,
				client: opts.client,
				zkEngine: 'gnark',
			})

			assert.ok(!result.error, JSON.stringify(result.error))
			const context = JSON.parse(result.claim!.context)
			assert.strictEqual(context.extractedParameters.body, REPLY)
		})
	}
})

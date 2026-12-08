import assert from 'node:assert'
import { spawnSync } from 'node:child_process'
import { createPublicKey, verify } from 'node:crypto'
import { describe, it } from 'node:test'

import * as acme from 'acme-client'

// Fork test (branch yoriai/ephemeral-signing-key). src/tests/mocks.ts loads
// @reclaimprotocol/tls before any test, as src/scripts/start-server.ts does
// before the enclave bootstrap, so its @peculiar/x509 3.x has registered its
// algorithm classes in the tsyringe container that acme-client's
// @peculiar/x509 1.x also uses. In that state acme.crypto.createCsr threw
// "Cannot get schema for 'AlgorithmIdentifier' target" and the attestor
// exited on its first boot in Confidential Space (2026-12-08).
const { createKeyAndCsr } = await import('#src/server/tee/cert-manager.ts')
const { flushCloudLogging } = await import('#src/server/tee/cloud-logging.ts')

const DOMAIN = 'attestor.example.com'
const SHA256_WITH_RSA = '1.2.840.113549.1.1.11'

// A minimal DER reader: enough to take a PKCS#10 request apart.
type Tlv = { tag: number, start: number, body: number, end: number }

function readTlv(buf: Buffer, at: number): Tlv {
	const tag = buf[at]
	let len = buf[at + 1]
	let body = at + 2
	if(len & 0x80) {
		const n = len & 0x7f
		len = 0
		for(let i = 0; i < n; i++) {
			len = (len * 256) + buf[body + i]
		}

		body += n
	}

	return { tag, start: at, body, end: body + len }
}

function children(buf: Buffer, parent: Tlv): Tlv[] {
	const out: Tlv[] = []
	for(let at = parent.body; at < parent.end;) {
		const t = readTlv(buf, at)
		out.push(t)
		at = t.end
	}

	return out
}

function oid(bytes: Buffer): string {
	const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40]
	let v = 0
	for(const b of bytes.subarray(1)) {
		v = (v * 128) + (b & 0x7f)
		if(!(b & 0x80)) {
			parts.push(v)
			v = 0
		}
	}

	return parts.join('.')
}

function pemBody(pem: Buffer): Buffer {
	const b64 = pem.toString('utf8')
		.replace(/-----(BEGIN|END) [A-Z ]+-----/g, '')
		.replace(/\s+/g, '')
	return Buffer.from(b64, 'base64')
}

describe('TEE: the key and the CSR for ACME', () => {
	it('makes a CSR for the domain while @reclaimprotocol/tls is loaded', async() => {
		const { keyPem, csrPem } = await createKeyAndCsr(DOMAIN)
		assert.match(keyPem.toString('utf8'), /-----BEGIN (RSA )?PRIVATE KEY-----/)
		assert.match(csrPem.toString('utf8'), /-----BEGIN CERTIFICATE REQUEST-----/)

		// the names, read the way acme-client's auto() reads them
		const names = acme.crypto.readCsrDomains(csrPem)
		assert.strictEqual(names.commonName, DOMAIN)
		assert.deepStrictEqual(names.altNames, [DOMAIN])
	})

	it('signs the CSR with its own key, and the CSR carries that key', async() => {
		const { keyPem, csrPem } = await createKeyAndCsr(DOMAIN)
		const der = pemBody(csrPem)
		const top = readTlv(der, 0)
		assert.strictEqual(top.tag, 0x30)
		assert.strictEqual(top.end, der.length)
		const [info, sigAlg, sig] = children(der, top)
		assert.strictEqual(info.tag, 0x30)
		assert.strictEqual(sig.tag, 0x03)

		const algOid = children(der, sigAlg)[0]
		assert.strictEqual(oid(der.subarray(algOid.body, algOid.end)), SHA256_WITH_RSA)

		const publicKey = createPublicKey(keyPem)
		const signature = der.subarray(sig.body + 1, sig.end) // skip the unused-bits byte
		assert.strictEqual(der[sig.body], 0)
		assert.ok(verify('sha256', der.subarray(info.start, info.end), publicKey, signature))

		// certificationRequestInfo = version, subject, subjectPKInfo, attributes
		const spki = children(der, info)[2]
		const want = publicKey.export({ type: 'spki', format: 'der' })
		assert.ok(der.subarray(spki.start, spki.end).equals(want))
	})

	it('makes a new key for each request', async() => {
		const a = await createKeyAndCsr(DOMAIN)
		const b = await createKeyAndCsr(DOMAIN)
		assert.notStrictEqual(a.keyPem.toString('utf8'), b.keyPem.toString('utf8'))
	})
})

describe('TEE: an error nothing caught is logged before the exit', () => {
	it('flushCloudLogging returns at once when nothing is waiting', async() => {
		const t0 = Date.now()
		await flushCloudLogging(5000)
		assert.ok(Date.now() - t0 < 1000)
	})

	it('exitAfterLogging writes the error and ends the process with 1', () => {
		const code = [
			"const { exitAfterLogging } = await import('#src/server/tee/cloud-logging.ts')",
			"exitAfterLogging(new Error('the boom'), 'start failed')",
			"exitAfterLogging(new Error('a second one'), 'start failed')"
		].join('\n')
		const run = spawnSync(
			process.execPath,
			['--experimental-strip-types', '--input-type=module', '-e', code],
			{ cwd: process.cwd(), encoding: 'utf8', timeout: 20_000 }
		)
		assert.strictEqual(run.status, 1)
		const out = run.stdout + run.stderr
		assert.match(out, /tee: start failed, exiting/)
		assert.match(out, /the boom/)
		assert.doesNotMatch(out, /a second one/)
	})
})

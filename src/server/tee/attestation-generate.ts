import { Buffer } from 'buffer'
import http from 'http'

import type { AttestationReport } from '#src/proto/tee-bundle.ts'
import { logger as LOGGER } from '#src/utils/logger.ts'

const LAUNCHER_SOCKET_PATH = '/run/container_launcher/teeserver.sock'
const LAUNCHER_TOKEN_PATH = '/v1/token'
/**
 * Fork addition: the launcher's path for a token from Intel Trust Authority,
 * the attestation verifier Intel runs, apart from Google's. The launcher
 * answers here only on Intel TDX, when the VM was started with the metadata
 * ita-region and ita-api-key; otherwise it refuses, and the attestor serves
 * Google's token alone.
 *
 * One boot has one verifier. A launcher started with that metadata makes
 * Intel's client and no client for Google (go-tpm-tools, launcher/start.go),
 * so on such a boot /v1/token answers 500 with the sentence below and only
 * this path gives a token. The attestor then serves Intel's token alone.
 */
const LAUNCHER_ITA_TOKEN_PATH = '/v1/intel/token'
/**
 * Fork addition: what the launcher says on /v1/token when it has no client
 * for Google's verifier (go-tpm-tools, launcher/teeserver/tee_server.go).
 * Only this reason lets a boot go on without Google's token; any other
 * failure of /v1/token stops the attestor as before.
 */
const LAUNCHER_NO_GCA_REASON = 'no GCA verifier client present'
const LAUNCHER_AUDIENCE = 'https://reclaimprotocol.org'
/**
 * Fork addition: the launcher's path for the raw attestation evidence (on
 * Intel TDX: the TD quote, the CCEL boot event log and the launcher's CEL),
 * which anyone can check against Intel's root without Google's or Intel's
 * verifier service. The launcher serves it only when Google has turned on the
 * experiment EnableAttestationEvidence for the image (go-tpm-tools, launcher
 * agent.AttestationEvidence); otherwise it answers 500 "attestation evidence
 * is disabled", and the attestor serves the tokens as before.
 */
const LAUNCHER_EVIDENCE_PATH = '/v1/evidence'
/** the longest launcher reason kept in evidence_error */
const EVIDENCE_REASON_MAX = 200
/**
 * Fork addition: where the attestor serves the tokens of this boot, so a
 * caller can keep Intel's token beside the one a claim answer carries.
 */
export const TEE_ATTESTATIONS_PATHNAME = '/tee/attestations'

const CACHE_TTL_MS = 5 * 60 * 1000
const REFRESH_INTERVAL_MS = 4 * 60 * 1000

let cachedJwt: Uint8Array | undefined
let cachedAt = 0
let lastGcpError: string | undefined
let cachedItaJwt: Uint8Array | undefined
let cachedItaAt = 0
let lastItaError: string | undefined
let cachedEvidence: unknown | undefined
let cachedEvidenceAt = 0
let lastEvidenceError: { status: number, reason: string } | undefined
let launcherSocketPath = LAUNCHER_SOCKET_PATH
let refreshTimer: NodeJS.Timeout | undefined

/**
 * GCP requires each nonce between 8 and 88 bytes inclusive.
 */
function clampNonce(n: string): string {
	if(n.length < 8) {
		return n.padEnd(8, ' ')
	}

	if(n.length > 88) {
		return n.slice(0, 88)
	}

	return n
}

export interface LauncherTokenOpts {
	/** launcher path: Google's token (default) or Intel's */
	path?: string
	/** token_type the launcher passes to the verifier */
	tokenType?: string
	/** only tests set this; in the enclave it is the launcher's socket */
	socketPath?: string
}

/**
 * Requests a custom attestation token from the Confidential Space launcher
 * over the unix domain socket. Mirrors reclaim-tee's shared/gcp_attestation.go.
 */
export async function generateAttestationJwt(
	nonces: string[],
	{
		path = LAUNCHER_TOKEN_PATH,
		tokenType = 'PKI',
		socketPath = LAUNCHER_SOCKET_PATH
	}: LauncherTokenOpts = {}
): Promise<Uint8Array> {
	const body = JSON.stringify({
		audience: LAUNCHER_AUDIENCE,
		// eslint-disable-next-line camelcase
		token_type: tokenType,
		nonces: nonces.map(clampNonce)
	})

	return new Promise((resolve, reject) => {
		const req = http.request(
			{
				socketPath,
				path,
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					'Content-Length': Buffer.byteLength(body).toString()
				},
				timeout: 10_000
			},
			(res) => {
				const chunks: Buffer[] = []
				res.on('data', (c) => chunks.push(c))
				res.on('end', () => {
					const data = Buffer.concat(chunks)
					if(res.statusCode !== 200) {
						reject(new Error(
							`launcher returned ${res.statusCode}: ${data.toString('utf8')}`
						))
						return
					}

					resolve(new Uint8Array(data))
				})
			}
		)
		req.on('error', reject)
		req.on('timeout', () => {
			req.destroy(new Error('launcher socket timeout'))
		})
		req.write(body)
		req.end()
	})
}

/**
 * Fork addition: the challenge of the raw evidence, made from the same
 * material as the tokens' nonces: the UTF-8 bytes of the nonces joined by
 * one line feed, in their order ("attestor_public_key:<address>" and, when
 * there is one, "attestor_cert_hash:<sha256 hex>"). The quote's report data
 * then holds the launcher's ComputeNonce(challenge, no extra data), which a
 * checker recomputes from this challenge.
 */
export function evidenceChallenge(nonces: string[]): Buffer {
	return Buffer.from(nonces.join('\n'), 'utf8')
}

/**
 * Fork addition: POST a JSON body to a launcher path and return the status
 * and the bytes, whatever the status (generateAttestationJwt rejects on any
 * status but 200; the evidence needs the status kept).
 */
export function launcherPost(
	path: string,
	bodyObj: unknown,
	socketPath = LAUNCHER_SOCKET_PATH
): Promise<{ status: number, data: Buffer }> {
	const body = JSON.stringify(bodyObj)
	return new Promise((resolve, reject) => {
		const req = http.request(
			{
				socketPath,
				path,
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					'Content-Length': Buffer.byteLength(body).toString()
				},
				timeout: 10_000
			},
			(res) => {
				const chunks: Buffer[] = []
				res.on('data', (c) => chunks.push(c))
				res.on('end', () => resolve({ status: res.statusCode ?? 0, data: Buffer.concat(chunks) }))
			}
		)
		req.on('error', reject)
		req.on('timeout', () => {
			req.destroy(new Error('launcher socket timeout'))
		})
		req.write(body)
		req.end()
	})
}

/**
 * Fork addition: ask the launcher for the raw evidence under the challenge
 * made from the nonces. Returns the parsed evidence (the launcher's JSON of
 * VmAttestation, kept as it came) or the status and a short reason.
 */
export async function fetchAttestationEvidence(
	nonces: string[],
	socketPath = LAUNCHER_SOCKET_PATH
): Promise<{ evidence?: unknown, error?: { status: number, reason: string } }> {
	let r: { status: number, data: Buffer }
	try {
		r = await launcherPost(
			LAUNCHER_EVIDENCE_PATH,
			{ challenge: evidenceChallenge(nonces).toString('base64') },
			socketPath
		)
	} catch(err) {
		const reason = err instanceof Error ? err.message : String(err)
		return { error: { status: 0, reason: reason.slice(0, EVIDENCE_REASON_MAX) } }
	}

	const text = r.data.toString('utf8')
	if(r.status !== 200) {
		return { error: { status: r.status, reason: text.trim().slice(0, EVIDENCE_REASON_MAX) } }
	}

	try {
		const evidence = JSON.parse(text)
		if(evidence === null || typeof evidence !== 'object' || Array.isArray(evidence)) {
			throw new Error('not a JSON object')
		}

		return { evidence }
	} catch(err) {
		const reason = err instanceof Error ? err.message : String(err)
		return { error: { status: 200, reason: `unreadable evidence: ${reason}`.slice(0, EVIDENCE_REASON_MAX) } }
	}
}

export interface AttestationContext {
	attestorAddress: string
	tlsCertSha256Hex: () => string | undefined
}

let context: AttestationContext | undefined

async function refresh(): Promise<void> {
	if(!context) {
		return
	}

	const nonces = [`attestor_public_key:${context.attestorAddress}`]
	const certHash = context.tlsCertSha256Hex()
	if(certHash) {
		nonces.push(`attestor_cert_hash:${certHash}`)
	}

	// Fork addition: a launcher started for Intel Trust Authority has no client
	// for Google's verifier and says so. That one reason is kept and the boot
	// goes on to Intel's token; every other failure stops here as before.
	let gcpMissing: string | undefined
	try {
		cachedJwt = await generateAttestationJwt(
			nonces,
			{ socketPath: launcherSocketPath }
		)
		cachedAt = Date.now()
		lastGcpError = undefined
		LOGGER.info(
			{ bytes: cachedJwt.length, nonces: nonces.length },
			'tee: refreshed gcp attestation'
		)
	} catch(err) {
		const reason = err instanceof Error ? err.message : String(err)
		if(!reason.includes(LAUNCHER_NO_GCA_REASON)) {
			throw err
		}

		gcpMissing = reason
		cachedJwt = undefined
		cachedAt = 0
		if(reason !== lastGcpError) {
			lastGcpError = reason
			LOGGER.warn(
				{ reason },
				'tee: no gcp attestation (this launcher was started for Intel Trust Authority and has no client for Google\'s verifier)'
			)
		}
	}

	// Fork addition: the same nonces, verified by Intel Trust Authority. A
	// failure here never stops Google's token; it is logged once per new reason.
	let itaFresh = false
	try {
		cachedItaJwt = await generateAttestationJwt(
			nonces,
			{
				path: LAUNCHER_ITA_TOKEN_PATH,
				tokenType: 'OIDC',
				socketPath: launcherSocketPath
			}
		)
		cachedItaAt = Date.now()
		lastItaError = undefined
		itaFresh = true
		LOGGER.info(
			{ bytes: cachedItaJwt.length, nonces: nonces.length },
			'tee: refreshed ita attestation'
		)
	} catch(err) {
		const reason = err instanceof Error ? err.message : String(err)
		if(reason !== lastItaError) {
			lastItaError = reason
			LOGGER.warn(
				{ reason },
				'tee: no ita attestation (Intel Trust Authority needs Intel TDX and the metadata ita-region and ita-api-key)'
			)
		}
	}

	// Fork addition: a boot with no token from either verifier attests nothing,
	// so it stops, as a boot without Google's token always did.
	if(gcpMissing && !itaFresh) {
		throw new Error(
			`no attestation token from either verifier: gcp: ${gcpMissing}; ita: ${lastItaError ?? 'unknown'}`
		)
	}

	// Fork addition: the raw evidence under the same nonces. A failure never
	// stops the tokens; it is served as evidence_error and logged once per new
	// reason.
	const got = await fetchAttestationEvidence(nonces, launcherSocketPath)
	if(got.evidence) {
		cachedEvidence = got.evidence
		cachedEvidenceAt = Date.now()
		lastEvidenceError = undefined
		LOGGER.info({ nonces: nonces.length }, 'tee: refreshed raw attestation evidence')
	} else if(got.error) {
		cachedEvidence = undefined
		cachedEvidenceAt = 0
		const changed = lastEvidenceError?.status !== got.error.status
			|| lastEvidenceError?.reason !== got.error.reason
		lastEvidenceError = got.error
		if(changed) {
			LOGGER.warn(
				got.error,
				'tee: no raw attestation evidence (the launcher serves it only when Google enables EnableAttestationEvidence)'
			)
		}
	}
}

/**
 * Starts the background attestation refresh loop. The first attestation is
 * generated synchronously so getCachedAttestationJwt() is ready by the time
 * the server begins handling claims.
 */
export async function startAttestationRefresh(
	ctx: AttestationContext,
	{ socketPath = LAUNCHER_SOCKET_PATH }: { socketPath?: string } = {}
): Promise<void> {
	context = ctx
	launcherSocketPath = socketPath
	await refresh()
	if(refreshTimer) {
		clearInterval(refreshTimer)
	}

	refreshTimer = setInterval(() => {
		refresh().catch((err) => {
			LOGGER.error({ err }, 'tee: attestation refresh failed')
		})
	}, REFRESH_INTERVAL_MS)
	refreshTimer.unref?.()
}

export function stopAttestationRefresh(): void {
	if(refreshTimer) {
		clearInterval(refreshTimer)
		refreshTimer = undefined
	}

	context = undefined
	cachedJwt = undefined
	cachedAt = 0
	lastGcpError = undefined
	cachedItaJwt = undefined
	cachedItaAt = 0
	lastItaError = undefined
	cachedEvidence = undefined
	cachedEvidenceAt = 0
	lastEvidenceError = undefined
	launcherSocketPath = LAUNCHER_SOCKET_PATH
}

/**
 * Returns the currently-cached attestation JWT bytes, or undefined if no
 * attestation has been generated yet or the cache has expired without a
 * successful refresh.
 */
export function getCachedAttestationJwt(): Uint8Array | undefined {
	if(!cachedJwt) {
		return undefined
	}

	if(Date.now() - cachedAt > CACHE_TTL_MS) {
		return undefined
	}

	return cachedJwt
}

/**
 * Fork addition: Intel Trust Authority's token for this boot, under the same
 * expiry as Google's, or undefined when Intel's verifier gave none.
 */
export function getCachedItaJwt(): Uint8Array | undefined {
	if(!cachedItaJwt) {
		return undefined
	}

	if(Date.now() - cachedItaAt > CACHE_TTL_MS) {
		return undefined
	}

	return cachedItaJwt
}

/**
 * Fork addition: the raw evidence of this boot under the same expiry as the
 * tokens, or undefined.
 */
export function getCachedEvidence(): unknown | undefined {
	if(cachedEvidence === undefined || Date.now() - cachedEvidenceAt > CACHE_TTL_MS) {
		return undefined
	}

	return cachedEvidence
}

/**
 * Fork addition: the body of GET /tee/attestations, the tokens of this boot
 * as the launcher returned them: {"gcp": "<Google's JWT>" or null, "ita":
 * "<Intel's JWT>" or null, "evidence": <the launcher's raw evidence> or null,
 * "evidence_error": {"status", "reason"} or null}. One of gcp and ita is
 * always a token: gcp is null on a boot whose launcher was started for Intel
 * Trust Authority, ita is null on every other boot. The tokens name the
 * signing key in their nonces; the evidence's challenge is those nonces
 * joined by a line feed. Undefined until a token exists (not in an enclave,
 * or before the first refresh).
 */
export function teeAttestationsJson(): string | undefined {
	const gcp = getCachedAttestationJwt()
	const ita = getCachedItaJwt()
	if(!gcp && !ita) {
		return undefined
	}

	const evidence = getCachedEvidence()
	return JSON.stringify({
		gcp: gcp ? Buffer.from(gcp).toString('utf8') : null,
		ita: ita ? Buffer.from(ita).toString('utf8') : null,
		evidence: evidence ?? null,
		// eslint-disable-next-line camelcase
		evidence_error: evidence === undefined ? (lastEvidenceError ?? { status: 0, reason: 'not asked yet' }) : null
	})
}

/**
 * Returns an AttestationReport ready to embed in a claim response, or
 * undefined when no attestation is available (i.e. attestor is not running
 * inside a TEE, or the refresh loop has not produced one yet).
 *
 * Fork addition: the report is Google's token and nothing else, so a boot
 * started for Intel Trust Authority returns undefined here too. Its claims
 * carry no report; Intel's token for the same signing key is served at
 * GET /tee/attestations.
 */
export function makeClaimAttestation(): AttestationReport | undefined {
	const report = getCachedAttestationJwt()
	if(!report) {
		return undefined
	}

	return { type: 'gcp', report }
}

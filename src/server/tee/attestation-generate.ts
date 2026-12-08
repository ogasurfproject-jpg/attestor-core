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
 */
const LAUNCHER_ITA_TOKEN_PATH = '/v1/intel/token'
const LAUNCHER_AUDIENCE = 'https://reclaimprotocol.org'
/**
 * Fork addition: where the attestor serves the tokens of this boot, so a
 * caller can keep Intel's token beside the one a claim answer carries.
 */
export const TEE_ATTESTATIONS_PATHNAME = '/tee/attestations'

const CACHE_TTL_MS = 5 * 60 * 1000
const REFRESH_INTERVAL_MS = 4 * 60 * 1000

let cachedJwt: Uint8Array | undefined
let cachedAt = 0
let cachedItaJwt: Uint8Array | undefined
let cachedItaAt = 0
let lastItaError: string | undefined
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

	cachedJwt = await generateAttestationJwt(
		nonces,
		{ socketPath: launcherSocketPath }
	)
	cachedAt = Date.now()
	LOGGER.info(
		{ bytes: cachedJwt.length, nonces: nonces.length },
		'tee: refreshed gcp attestation'
	)

	// Fork addition: the same nonces, verified by Intel Trust Authority. A
	// failure here never stops Google's token; it is logged once per new reason.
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
	cachedItaJwt = undefined
	cachedItaAt = 0
	lastItaError = undefined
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
 * Fork addition: the body of GET /tee/attestations, the tokens of this boot
 * as the launcher returned them: {"gcp": "<Google's JWT>", "ita": "<Intel's
 * JWT>" or null}. Both name the signing key in their nonces. Undefined until
 * Google's token exists (not in an enclave, or before the first refresh).
 */
export function teeAttestationsJson(): string | undefined {
	const gcp = getCachedAttestationJwt()
	if(!gcp) {
		return undefined
	}

	const ita = getCachedItaJwt()
	return JSON.stringify({
		gcp: Buffer.from(gcp).toString('utf8'),
		ita: ita ? Buffer.from(ita).toString('utf8') : null
	})
}

/**
 * Returns an AttestationReport ready to embed in a claim response, or
 * undefined when no attestation is available (i.e. attestor is not running
 * inside a TEE, or the refresh loop has not produced one yet).
 */
export function makeClaimAttestation(): AttestationReport | undefined {
	const report = getCachedAttestationJwt()
	if(!report) {
		return undefined
	}

	return { type: 'gcp', report }
}

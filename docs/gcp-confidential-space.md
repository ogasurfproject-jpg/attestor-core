# Running attestor-core in GCP Confidential Space

Operator guide for deploying the attestor inside a GCP Confidential Space
VM. The image runs the same code as the standalone deployment plus a TEE
bootstrap that:

- terminates TLS inside the enclave with a Let's Encrypt certificate;
- pulls the signing key and OPRF share material from Secret Manager;
- attaches a GCP attestation JWT to every signed claim
  (`signatures.claimAttestation` on the wire);
- streams logs to Cloud Logging.

All TEE behavior is gated on `ENCLAVE_MODE=true`. Without it, the binary
behaves identically to the existing non-TEE deployment.

## Changes in this fork (ogasurfproject-jpg/attestor-core, branch `yoriai/ephemeral-signing-key`)

Upstream loads the attestor's signing key from Secret Manager, where the
operator put it (step 3 below, upstream). Whoever generated that key can
sign claims outside the enclave with the same address, and the attestation
JWT names only the address, is cached for minutes and is the same for every
claim in that window, so it can be copied onto a claim signed elsewhere. The
attestation then says which image held the key, not that the image made the
signature.

This fork closes that:

1. The signing key is created inside the enclave at every boot
   (`Wallet.createRandom()` in `src/server/tee/bootstrap.ts`), replaces any
   `PRIVATE_KEY` already in the environment, and is never read from Secret
   Manager, written anywhere or logged. `src/server/tee/secret-loader.ts`
   no longer fetches `attestor-signing-key`; `deploy.sh secrets` no longer
   uploads one and refuses to run with `SIGNING_KEY` set.
2. `gcp.dockerfile` fixes `ENCLAVE_MODE=true` in the image and removes
   `ENCLAVE_MODE`, `LOG_LEVEL` and `DISABLE_BGP_CHECKS` from the launch
   policy's allowed overrides, so the deployer cannot run the image without
   the enclave bootstrap, turn on debug logging, or turn off the BGP hijack
   checks. What the image digest pins is what runs.
3. `deploy.sh` gains `schedule`, `start` and `stop`, to run the VM only
   between set hours. Each start is a new boot: a new key, a new
   attestation.

With these, a verifier that accepts a claim should require all of:

- the claim's signature recovers to `signatures.attestorAddress`;
- `signatures.claimAttestation.report` is a Confidential Space PKI token
  whose `x5c` chain ends at Google's Confidential Space root certificate,
  signed by the chain's leaf, within the validity of every certificate.
  Pin the root beforehand: Google's PKI token validation endpoint
  (`https://confidentialcomputing.googleapis.com/.well-known/attestation-pki-root`)
  names it in `root_ca_uri`
  (`.../.well-known/confidential_space_root.crt`). On 2026-12-08 that was
  `CN=Confidential Space Root CA`, valid 2024-01-19 to 2034-01-16, whose DER
  has SHA-256
  `148b293821bb0c6a317f413c8ba475814091cb22d49b9e3c94198db8e8f86c39` and
  SHA-1 `b95120742c24e3aa34042e1c3ba3aad28b212321` (the fingerprint Google's
  documentation prints); `src/server/utils/gcp-attestation.ts` carries the
  same certificate. Google rotates it every 10 years;
- `iss` is `https://confidentialcomputing.googleapis.com` and `aud` is
  `https://reclaimprotocol.org`;
- `hwmodel` is confidential hardware (`GCP_AMD_SEV`, `GCP_AMD_SEV_ES`,
  `GCP_AMD_SEV_SNP` or `GCP_INTEL_TDX`);
- `eat_nonce` contains `attestor_public_key:<signatures.attestorAddress>`;
- `swname` is `CONFIDENTIAL_SPACE`, `dbgstat` is `disabled-since-boot`
  and `submods.confidential_space.support_attributes` contains `STABLE`
  (the production image, not the debug one);
- `submods.container.image_digest` is the digest of an image built from a
  published commit of this fork (`./deploy/build.sh --verify` rebuilds it
  bit for bit).

What remains to be trusted is the hardware (AMD SEV), Google's attestation
service and root certificate, and the code at that commit.

## Configuration

`deploy/deploy.sh` reads `deploy/build.env` (gitignored). Required:

- `PROJECT_ID` — GCP project that holds the registry, secrets, and VM.
- `DOMAIN` — the public hostname the attestor terminates TLS on.
- `ACME_EMAIL` — passed to Let's Encrypt during account registration.

Optional overrides (sensible defaults in `deploy.sh`):

| Setting | Default |
|---|---|
| Registry | `gcr.io/${PROJECT_ID}` |
| Service account | `tee-attestor-sa@${PROJECT_ID}.iam.gserviceaccount.com` |
| Zone | `asia-south2-a` |
| Machine type | `n2d-standard-2` |
| Instance name | `attestor-prod` |
| Static IP name | `attestor-prod-ip` |
| Firewall rule | `allow-attestor` (tcp:80,443 on tag `attestor`) |

## One-time prerequisites

```bash
# 1. Create deploy/build.env from the example.
cp deploy/build.env.example deploy/build.env
# (edit if you want non-defaults)

# 2. Provision SA, IAM grants, static IP, firewall.
./deploy/deploy.sh provision
# Note the printed IP — set the DNS A record for the domain to point
# at it BEFORE creating the VM, otherwise the first ACME order fails
# and the VM logs the failure (recoverable: see "First-boot recovery").

# 3. Generate the OPRF keys locally and upload them to Secret Manager.
#    (This fork: no signing key. The attestor creates it in the enclave.)
eval "$(npm run --silent generate:toprf-keys 2>&1 | grep -E '^(TOPRF|TOPRF_SHARE)')"
TOPRF_PUBLIC_KEY="${TOPRF_PUBLIC_KEY}" \
TOPRF_SHARE_PRIVATE_KEY="${TOPRF_SHARE_PRIVATE_KEY}" \
TOPRF_SHARE_PUBLIC_KEY="${TOPRF_SHARE_PUBLIC_KEY}" \
    ./deploy/deploy.sh secrets
```

## Build & push the image

The image is reproducible — same git commit + same builder image digest
yields the same OCI tarball sha256, which means the same image digest in
the registry, which is what the GCP attestation pins via
`submods.container.image_digest`.

```bash
# Build, push, and verify reproducibility:
./deploy/build.sh v1 --verify

# Output ends with:
#   Image: gcr.io/${PROJECT_ID}/attestor-core:v1
#   Digest: sha256:...
#   Result: MATCH (bit-for-bit reproducible)
```

Customers can rebuild from the same git commit and confirm the digest
matches what you've deployed.

## Create the VM

```bash
./deploy/deploy.sh create v1
```

This creates the VM (`${INSTANCE}` in `${ZONE}`) with:
- Confidential SEV, shielded secure boot, terminate-on-host-maintenance.
- The static IP from `provision`.
- Image pinned by digest (so the running image cannot be swapped under
  the attestation).
- All `tee-env-*` metadata for the bootstrap.

## First-boot recovery

If DNS isn't ready before VM creation, ACME HTTP-01 fails on first boot.
The attestor logs the failure to Cloud Logging and does not start the
HTTPS listener. To recover:

1. Confirm the DNS A record points at the static IP and has propagated
   (`dig +short ${DOMAIN}`).
2. Restart the VM: `gcloud compute instances reset ${INSTANCE}
   --zone=${ZONE} --project=${PROJECT_ID}`. The bootstrap retries the
   ACME order on every start.

## Updates

```bash
# Build a new tag.
./deploy/build.sh v2

# Re-pin the VM at the new digest and restart.
./deploy/deploy.sh update v2
```

The cert and ACME account state in Secret Manager survive the restart;
the renewal loop picks up where it left off.

## Inspecting

```bash
./deploy/deploy.sh status
```

Or query Cloud Logging directly:

```bash
gcloud logging read \
    "resource.type=\"gce_instance\" AND logName=\"projects/${PROJECT_ID}/logs/attestor-core\"" \
    --project=${PROJECT_ID} \
    --freshness=1h --limit=50 \
    --format='table(timestamp,severity,jsonPayload.message)'
```

## Verifying a TEE-signed claim

A consumer who wants end-to-end trust:

```ts
import { validateGcpAttestationAndExtractKey }
    from '@reclaimprotocol/attestor-core/lib/server/utils/gcp-attestation.js'

const { signatures } = claimTunnelResponse
if (!signatures?.claimAttestation?.report?.length) {
    throw new Error('not a TEE-signed claim')
}

const r = await validateGcpAttestationAndExtractKey(
    signatures.claimAttestation.report
)
if (!r.isValid) throw new Error(r.errors.join(', '))
if (r.userDataType !== 'attestor') throw new Error('wrong nonce kind')
const expected = signatures.attestorAddress.toLowerCase()
const got = '0x' + Buffer.from(r.ethAddress!).toString('hex').toLowerCase()
if (got !== expected) throw new Error('attestation does not match signer')

// r.pcr0 holds submods.container.image_digest. Pin this against the
// image_digest you built and pushed (./deploy/build.sh prints it).
```

## How it works at boot

`src/scripts/start-server.ts` calls `bootstrapTee()` when
`ENCLAVE_MODE=true`. `src/server/tee/bootstrap.ts`:

1. `installCloudLogging` — replaces pino's stdout destination with a
   stream that posts entries to Cloud Logging under `LOG_NAME`. From
   this point on every log line lands in Cloud Logging.
2. (this fork) the signing key is created in the enclave and set as
   `PRIVATE_KEY`; then `loadSecretsIntoEnv` fetches
   `attestor-toprf-share-private`, `attestor-toprf-share-public`,
   `attestor-toprf-public` from Secret Manager and populates
   `process.env` so the existing `getEnvVariable` consumers see them.
3. `bootstrapCertificate` — tries `attestor-tls-cert-<domain>` first;
   if absent or within 14 days of expiry, runs ACME HTTP-01 against
   `ACME_DIRECTORY_URL` (port 80 bound only for the order, then
   released) and persists the cert + ACME account state.
4. `startRenewalLoop` — daily check, hot-swap via `SNICallback`.
5. `startAttestationRefresh` — calls the launcher socket at
   `/run/container_launcher/teeserver.sock` `/v1/token` with two
   nonces:
   - `attestor_public_key:<eth-address>`
   - `attestor_cert_hash:<sha256-hex of leaf cert>`
   JWT cached 5 minutes, refreshed every 4. Every claim response
   carries the cached JWT in `signatures.claimAttestation`.

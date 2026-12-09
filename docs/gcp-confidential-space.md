# Running attestor-core in GCP Confidential Space

Operator guide for deploying the attestor inside a GCP Confidential Space
VM. The image runs the same code as the standalone deployment plus a TEE
bootstrap that:

- terminates TLS inside the enclave with a Let's Encrypt certificate;
- pulls the OPRF share material from Secret Manager (this fork: never a
  signing key, which it creates in the enclave, and OPRF is optional);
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
4. OPRF is optional. `loadSecretsIntoEnv` leaves the three `TOPRF_*`
   variables unset when none of their secrets exists, and the attestor then
   serves claims without OPRF (`init` answers an empty `toprfPublicKey`, an
   OPRF request is refused). Some of the three without the others, or any
   other failure to read Secret Manager, stops the boot. Without OPRF the
   operator puts no secret in at all; what Secret Manager then holds is
   what the enclave writes itself (the TLS certificate and the ACME
   account), and none of it bears on a claim's signature. `deploy.sh
   secrets` uploads nothing when no `TOPRF_*` is set.
5. `deploy/build.sh` builds for `linux/amd64` whatever the builder's own
   platform (on an Apple silicon Mac, upstream's script would have made an
   arm64 image, which Confidential Space cannot run), attaches no provenance
   or SBOM attestation (the build is one image manifest, whose digest is
   what the launcher pulls and the attestation names), with `--verify`
   compares the second build before anything is pushed, checks after the
   push that the registry names the digest it built, and takes `--no-push`
   and `--out DIR` so that anyone can rebuild and compare the digest
   without a registry.
6. `deploy.sh create` and `update` also take a full reference
   `<image>@sha256:<digest>`, for an image kept in another registry, such
   as one built in public CI; `provision` turns on the APIs it needs and
   creates the `gcr.io` repository when the image lives there; `dns-check`
   checks that the domain points at the static IP before the first boot
   asks Let's Encrypt for a certificate.
7. `.github/workflows/yoriai-image.yaml` builds the image twice in public
   CI at the commit it runs on, compares the two OCI tarballs and prints
   the digest; started by hand with `push`, and only after the two builds
   match, it copies the image unchanged to `ghcr.io/<owner>/attestor-core`
   (skopeo `--preserve-digests`) and checks the registry names the same
   digest. `gcp.dockerfile` pins the Dockerfile frontend by digest, so a
   rebuild later does not pick up a moved `docker/dockerfile:1.7` tag.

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

What remains to be trusted is the hardware (AMD SEV or Intel TDX), Google's
attestation service and root certificate, and the code at that commit. On AMD
SEV the memory is encrypted but the host can still change it; Intel TDX keeps
the host from reading or changing it. On TDX the attestor can also carry a
token from Intel Trust Authority (below): a verifier that requires both tokens
is misled only if Google's verifier and Intel's both are.

## Raw attestation evidence (this fork)

Beside the tokens, the attestor asks the launcher for the raw evidence at
`/v1/evidence` (go-tpm-tools, `launcher/teeserver`), with the challenge made
from the tokens' nonces: their UTF-8 bytes joined by one line feed. On Intel
TDX the launcher answers with the TD quote, the CCEL boot event log and its own
CEL launch event log, and the quote's report data holds the launcher's
`ComputeNonce(challenge, no extra data)`. With these, anyone can check the
quote against Intel's root and replay the logs without asking Google's or
Intel's verifier service. The attestor serves the evidence as it came in the
same `GET /tee/attestations`, as `"evidence"`, and `"evidence_error"`
(`{"status", "reason"}`) when the launcher gave none. The launcher serves
`/v1/evidence` only when Google has enabled the experiment
`EnableAttestationEvidence` for the image; otherwise it answers 500
`attestation evidence is disabled`, and the tokens are served as before. The
launcher's `/v1/keys:getEndorsement` and `/v1/hostAttestation` answer only in
its BC mode (403 otherwise), so the attestor does not ask them.

## Intel Trust Authority (this fork)

On Intel TDX the attestor also asks the Confidential Space launcher for a
token from Intel Trust Authority, the attestation verifier Intel runs, with the
same audience and nonces as Google's (`attestor_public_key:<address>` among
them). It serves both tokens at `GET /tee/attestations` as
`{"gcp": "<Google's token>", "ita": "<Intel's token>"}` (`ita` is `null` when
Intel gave none). A claim answer still carries Google's token alone, in
`signatures.claimAttestation`. Intel's token is a JWT signed with PS384; its
header names the signing key (`kid`), published with its certificate chain at
`https://portal.trustauthority.intel.com/certs` and traceable to the Intel
Trust Authority Root CA. Google describes the token Intel issues for
Confidential Space as compatible with its own claims.

To turn it on, set in `deploy/build.env`:

- `CONFIDENTIAL_COMPUTE_TYPE=TDX` and a C3 `MACHINE_TYPE` (for example
  `c3-standard-4`);
- `ITA_REGION`, `US` or `EU`;
- `ITA_API_KEY_FILE`, a file holding an Intel Trust Authority attestation API
  key (Intel offers a free subscription).

`deploy.sh` puts the region in the VM's metadata as `ita-region` and the key
as `ita-api-key`, through `gcloud --metadata-from-file` from a private copy of
the file without its newline, so the key is never printed and never on a
command line. Without these, or on AMD SEV, the launcher refuses Intel's path;
the attestor logs that once and serves `ita: null`.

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
| Confidential computing (this fork) | `SEV`; `CONFIDENTIAL_COMPUTE_TYPE=TDX` with a C3 machine type |
| Intel Trust Authority (this fork) | off; `ITA_REGION` and `ITA_API_KEY_FILE` turn it on (TDX only) |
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

# 3. Only if the attestor is to serve OPRF: generate the OPRF keys
#    locally and upload them to Secret Manager. (This fork: no signing key,
#    the attestor creates it in the enclave; and without these three the
#    attestor runs without OPRF, so skip this step if you do not need it.)
eval "$(npm run --silent generate:toprf-keys 2>&1 | grep -E '^(TOPRF|TOPRF_SHARE)')"
TOPRF_PUBLIC_KEY="${TOPRF_PUBLIC_KEY}" \
TOPRF_SHARE_PRIVATE_KEY="${TOPRF_SHARE_PRIVATE_KEY}" \
TOPRF_SHARE_PUBLIC_KEY="${TOPRF_SHARE_PUBLIC_KEY}" \
    ./deploy/deploy.sh secrets

# 4. (this fork) Before creating the VM, check the DNS A record.
./deploy/deploy.sh dns-check
```

## Build & push the image

The image is reproducible — same git commit + same builder image digest
yields the same OCI tarball sha256, which means the same image digest in
the registry, which is what the GCP attestation pins via
`submods.container.image_digest`.

```bash
# Build twice, compare, then push (nothing is pushed on a mismatch):
./deploy/build.sh v1 --verify

# Output ends with:
#   Result:  MATCH (bit-for-bit reproducible)
#   ...
#   Image:  gcr.io/${PROJECT_ID}/attestor-core:v1
#   Digest: sha256:...
```

Customers can rebuild from the same git commit and confirm the digest
matches what you've deployed, without pushing anywhere:

```bash
./deploy/build.sh v1 <commit> --verify --no-push --out /tmp/attestor-image
cat /tmp/attestor-image/digest
```

(this fork) An image built and pushed elsewhere, for example by public CI,
can be deployed by its digest: `./deploy/deploy.sh create
<image>@sha256:<digest>`.

## Create the VM

```bash
./deploy/deploy.sh create v1
```

This creates the VM (`${INSTANCE}` in `${ZONE}`) with:
- Confidential SEV, or TDX with a balanced persistent boot disk (this fork),
  shielded secure boot, terminate-on-host-maintenance.
- (this fork) With `ITA_REGION` and `ITA_API_KEY_FILE`, the metadata
  `ita-region` and `ita-api-key` for Intel Trust Authority.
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
   `process.env` so the existing `getEnvVariable` consumers see them
   (this fork: when none of the three exists, it leaves them unset and the
   attestor runs without OPRF; some without the others stops the boot).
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

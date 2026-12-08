#!/bin/bash
set -e

# =============================================================================
# attestor-core reproducible build
# =============================================================================
# Builds and pushes a bit-for-bit reproducible image of attestor-core for
# GCP Confidential Space. Same git commit + same builder image digest =
# same OCI tarball sha256, so customers can rebuild and verify what's
# running.
#
# Flow: deterministic OCI tarball -> crane push (preserves digest)
#
# Requirements:
#   - Docker with buildx
#   - crane (go install github.com/google/go-containerregistry/cmd/crane@latest),
#     only to push
#   - python3, to read the image digest out of the OCI layout
#   - REGISTRY in deploy/build.env (gitignored) or in the environment,
#     only to push
#
# Usage:
#   ./deploy/build.sh [tag] [commit] [--verify] [--no-push] [--out DIR]
#   ./deploy/build.sh                     # tag=v1, HEAD
#   ./deploy/build.sh v2                  # explicit tag, HEAD
#   ./deploy/build.sh v2 abc123           # explicit tag, specific commit
#   ./deploy/build.sh v2 --verify         # build twice, compare, then push
#   ./deploy/build.sh v2 --verify --no-push --out /tmp/img
#                                         # build twice, compare, keep the
#                                         # OCI layout in /tmp/img/oci, no push
#
# Fork changes (ogasurfproject-jpg/attestor-core, branch
# yoriai/ephemeral-signing-key):
#   - The image is built for linux/amd64 whatever the builder's own
#     platform, since Confidential Space runs on AMD and Intel hosts. On an
#     Apple silicon Mac, upstream's build would have made an arm64 image.
#   - No provenance or SBOM attestation is attached, so the build is one
#     image manifest and its digest is what the launcher pulls and the
#     attestation names.
#   - With --verify the second build is compared before anything is pushed,
#     and nothing is pushed on a mismatch.
#   - The digest is read from the OCI layout before the push and checked
#     against the registry after it.
#   - --no-push and --out DIR, so anyone can rebuild and compare the digest
#     without a registry.
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "${SCRIPT_DIR}")"

# Pinned BuildKit. Update this digest when upgrading by running:
#   crane digest moby/buildkit:buildx-stable-1
BUILDKIT_IMAGE="moby/buildkit:buildx-stable-1@sha256:0039c1d47e8748b5afea56f4e85f14febaf34452bd99d9552d2daa82262b5cc5"

# Pinned base image. Must match FROM in gcp.dockerfile.
NODE_IMAGE_DIGEST="sha256:1de022d8459f896fff2e7b865823699dc7a8d5567507e8b87b14a7442e07f206"

# Confidential Space runs on AMD (SEV, SEV-SNP) and Intel (TDX) hosts.
PLATFORM="linux/amd64"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1"
}

error() {
    echo "[ERROR] $1" >&2
    exit 1
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

IMAGE_TAG=""
COMMIT=""
VERIFY=""
PUSH="yes"
OUT_DIR=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --verify) VERIFY="--verify" ;;
        --no-push) PUSH="" ;;
        --out)
            [[ $# -ge 2 ]] || error "--out needs a directory"
            OUT_DIR="$2"
            shift
            ;;
        --*) error "unknown option $1" ;;
        *)
            if [[ -z "${IMAGE_TAG}" ]]; then
                IMAGE_TAG="$1"
            elif [[ -z "${COMMIT}" ]]; then
                COMMIT="$1"
            else
                error "too many arguments: $1"
            fi
            ;;
    esac
    shift
done
IMAGE_TAG="${IMAGE_TAG:-v1}"

BUILD_ENV="${SCRIPT_DIR}/build.env"
if [[ -f "${BUILD_ENV}" ]]; then
    # A REGISTRY already in the environment wins over build.env.
    ENV_REGISTRY="${REGISTRY:-}"
    source "${BUILD_ENV}"
    REGISTRY="${ENV_REGISTRY:-${REGISTRY:-}}"
fi

if [[ -n "${PUSH}" ]]; then
    : "${REGISTRY:?REGISTRY not set in deploy/build.env or the environment (or pass --no-push)}"
    command -v crane >/dev/null 2>&1 \
        || error "crane not found. Install: go install github.com/google/go-containerregistry/cmd/crane@latest"
fi
command -v python3 >/dev/null 2>&1 || error "python3 not found"

IMAGE="${REGISTRY:-local}/attestor-core:${IMAGE_TAG}"

if [[ -n "${COMMIT}" ]]; then
    export SOURCE_DATE_EPOCH=$(git -C "${REPO_ROOT}" log -1 --pretty=%ct "${COMMIT}")
    log "SOURCE_DATE_EPOCH from commit ${COMMIT}: ${SOURCE_DATE_EPOCH}"
else
    COMMIT=$(git -C "${REPO_ROOT}" rev-parse HEAD)
    export SOURCE_DATE_EPOCH=$(git -C "${REPO_ROOT}" log -1 --pretty=%ct)
    log "SOURCE_DATE_EPOCH from HEAD (${COMMIT:0:12}): ${SOURCE_DATE_EPOCH}"
fi
[[ -n "${SOURCE_DATE_EPOCH}" ]] || error "could not read the commit time of ${COMMIT}"

TMPDIR=$(mktemp -d)
trap "rm -rf ${TMPDIR}" EXIT

# Normalize file mtimes to SOURCE_DATE_EPOCH. git checkout sets mtimes
# to checkout time, which varies between environments. GNU touch takes
# -d @epoch; BSD touch (macOS) takes -t.
if touch -d "@${SOURCE_DATE_EPOCH}" "${TMPDIR}/probe" 2>/dev/null; then
    TOUCH_ARGS=(-d "@${SOURCE_DATE_EPOCH}")
else
    TOUCH_ARGS=(-t "$(date -u -r "${SOURCE_DATE_EPOCH}" '+%Y%m%d%H%M.%S')")
fi
find "${REPO_ROOT}" \
    -not -path '*/.git/*' \
    -not -path '*/node_modules/*' \
    -exec touch "${TOUCH_ARGS[@]}" {} + 2>/dev/null || true

# Reuse pinned BuildKit builder if it exists; else create.
BUILDER_NAME="attestor-repro"
if ! docker buildx inspect "${BUILDER_NAME}" >/dev/null 2>&1; then
    log "Creating pinned builder: ${BUILDER_NAME}"
    docker buildx create --name "${BUILDER_NAME}" \
        --driver docker-container \
        --driver-opt image="${BUILDKIT_IMAGE}" \
        --bootstrap
fi
BUILDER_FLAG="--builder=${BUILDER_NAME}"

build_to_tar() {
    local out="$1"
    docker buildx build ${BUILDER_FLAG} --no-cache \
        --platform "${PLATFORM}" \
        --provenance=false --sbom=false \
        --build-arg "NODE_DIGEST=${NODE_IMAGE_DIGEST}" \
        -f "${REPO_ROOT}/gcp.dockerfile" \
        -o "type=oci,dest=${out},rewrite-timestamp=true" \
        "${REPO_ROOT}"
}

# The digest of the one image manifest in an OCI layout: what crane pushes
# and what the registry, the launcher and the attestation then name.
layout_digest() {
    python3 - "$1/index.json" <<'PY'
import json, sys
index = json.load(open(sys.argv[1]))
manifests = index.get("manifests") or []
kinds = ("application/vnd.oci.image.manifest.v1+json",
         "application/vnd.docker.distribution.manifest.v2+json")
if len(manifests) != 1 or manifests[0].get("mediaType") not in kinds:
    sys.exit("expected one image manifest in the OCI layout, found %d" % len(manifests))
print(manifests[0]["digest"])
PY
}

log "Building reproducible image"
log "  Image:    ${IMAGE}"
log "  Commit:   ${COMMIT}"
log "  Epoch:    ${SOURCE_DATE_EPOCH}"
log "  Platform: ${PLATFORM}"

build_to_tar "${TMPDIR}/attestor.tar"
log "Build complete"
HASH_ORIG=$(sha256_of "${TMPDIR}/attestor.tar")

if [[ "${VERIFY}" == "--verify" ]]; then
    log "Rebuilding from scratch to verify reproducibility (before any push)"
    build_to_tar "${TMPDIR}/verify.tar"
    HASH_VERIFY=$(sha256_of "${TMPDIR}/verify.tar")

    echo
    echo "Reproducibility verification:"
    echo "  Build 1: ${HASH_ORIG}"
    echo "  Build 2: ${HASH_VERIFY}"
    if [[ "${HASH_ORIG}" == "${HASH_VERIFY}" ]]; then
        echo "  Result:  MATCH (bit-for-bit reproducible)"
    else
        echo "  Result:  MISMATCH (nothing pushed)"
        echo
        echo "Inspect differences with:"
        echo "  diff <(tar -tvf ${TMPDIR}/attestor.tar | sort) <(tar -tvf ${TMPDIR}/verify.tar | sort)"
        trap - EXIT
        exit 1
    fi
fi

mkdir -p "${TMPDIR}/oci"
tar -xf "${TMPDIR}/attestor.tar" -C "${TMPDIR}/oci"
DIGEST=$(layout_digest "${TMPDIR}/oci") || error "could not read the digest from the OCI layout"

if [[ -n "${OUT_DIR}" ]]; then
    mkdir -p "${OUT_DIR}"
    rm -rf "${OUT_DIR}/oci"
    cp -R "${TMPDIR}/oci" "${OUT_DIR}/oci"
    printf '%s\n' "${DIGEST}" > "${OUT_DIR}/digest"
    log "OCI layout kept in ${OUT_DIR}/oci"
fi

if [[ -n "${PUSH}" ]]; then
    log "Pushing to ${IMAGE}"
    crane push "${TMPDIR}/oci" "${IMAGE}"
    PUSHED=$(crane digest "${IMAGE}")
    [[ "${PUSHED}" == "${DIGEST}" ]] \
        || error "the registry names ${PUSHED}, but the build is ${DIGEST}"
fi

echo
echo "============================================="
echo "Image:  ${IMAGE}"
echo "Commit: ${COMMIT}"
echo "Tar:    ${HASH_ORIG}"
echo "Digest: ${DIGEST}"
[[ -n "${PUSH}" ]] || echo "(not pushed)"
echo "============================================="

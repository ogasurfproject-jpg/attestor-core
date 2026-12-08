#!/bin/bash
set -e

# =============================================================================
# attestor-core Confidential Space deployment helper
# =============================================================================
# One-shot setup for the attestor-core VM. Idempotent — re-running only
# changes what needs changing.
#
# Steps:
#   provision  one-time: create service account, grant IAM, reserve IP
#   secrets    one-time: upload OPRF material to Secret Manager
#              (fork change: there is no signing key to upload; the attestor
#              creates it inside the enclave at every boot)
#   create     create the Confidential Space VM
#   schedule   fork addition: run the VM only between set hours
#              (SCHEDULE_START / SCHEDULE_STOP, cron, in SCHEDULE_TZ)
#   start      fork addition: start the VM now, outside the set hours
#   stop       fork addition: stop the VM now
#   update     update the VM's image reference + tee-env metadata, restart
#   status     show VM state + recent logs
#   dns-check  fork addition: check that DOMAIN points at the static IP
#
# Usage:
#   ./deploy/deploy.sh provision
#   ./deploy/deploy.sh secrets            # fork: optional, OPRF only
#   ./deploy/deploy.sh dns-check
#   ./deploy/deploy.sh create v1          # a tag in REGISTRY, or
#   ./deploy/deploy.sh create <image>@sha256:<digest>
#   ./deploy/deploy.sh schedule
#   ./deploy/deploy.sh start
#   ./deploy/deploy.sh stop
#   ./deploy/deploy.sh update v2
#   ./deploy/deploy.sh status
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/build.env" || { echo "Missing deploy/build.env (copy from build.env.example)"; exit 1; }

# Required (no defaults — must be set in deploy/build.env):
: "${PROJECT_ID:?PROJECT_ID not set in deploy/build.env}"
: "${DOMAIN:?DOMAIN not set in deploy/build.env}"
: "${ACME_EMAIL:?ACME_EMAIL not set in deploy/build.env}"

# Optional with sensible defaults:
REGISTRY="${REGISTRY:-gcr.io/${PROJECT_ID}}"
ZONE="${ZONE:-asia-south2-a}"
INSTANCE="${INSTANCE:-attestor-prod}"
MACHINE_TYPE="${MACHINE_TYPE:-n2d-standard-2}"
# Fork addition: AMD SEV (N2D) or Intel TDX (C3). Confidential Space runs on these two.
CONFIDENTIAL_COMPUTE_TYPE="${CONFIDENTIAL_COMPUTE_TYPE:-SEV}"
# Fork addition: Intel Trust Authority, the attestation verifier Intel runs beside
# Google's. Both or neither: ITA_REGION (US or EU) and ITA_API_KEY_FILE, a file
# holding Intel's attestation API key. The key goes into the VM's metadata (ita-region
# and ita-api-key), where the Confidential Space launcher reads them. This script
# never prints the key and never puts it on a command line: gcloud reads it from a
# private copy of the file without its trailing newline. Needs TDX.
ITA_REGION="${ITA_REGION:-}"
ITA_API_KEY_FILE="${ITA_API_KEY_FILE:-}"
SERVICE_ACCOUNT="${SERVICE_ACCOUNT:-tee-attestor-sa@${PROJECT_ID}.iam.gserviceaccount.com}"
STATIC_IP_NAME="${STATIC_IP_NAME:-attestor-prod-ip}"
REGION="${REGION:-${ZONE%-*}}"
FIREWALL_RULE="${FIREWALL_RULE:-allow-attestor}"
NETWORK_TAG="${NETWORK_TAG:-attestor}"
# Set DEBUG=1 to use the debug Confidential Space image (SSH-able) and
# stream container stdout/stderr to Cloud Logging via the launcher
# (so crashes before our installCloudLogging are visible).
DEBUG_MODE="${DEBUG:-0}"
if [[ "${DEBUG_MODE}" == "1" ]]; then
    IMAGE_FAMILY="confidential-space-debug"
    LOG_REDIRECT="true"
else
    IMAGE_FAMILY="confidential-space"
    LOG_REDIRECT="false"
fi

log() { echo "[$(date '+%H:%M:%S')] $1"; }
err() { echo "[ERROR] $1" >&2; exit 1; }

cmd_provision() {
    # Fork addition: turn on the APIs the steps below and the VM use, so a
    # fresh project needs nothing done by hand first.
    log "Enabling the APIs (Compute, Confidential Computing, Secret Manager, Logging, Artifact Registry)"
    gcloud services enable \
        compute.googleapis.com \
        confidentialcomputing.googleapis.com \
        secretmanager.googleapis.com \
        logging.googleapis.com \
        artifactregistry.googleapis.com \
        --project="${PROJECT_ID}"

    log "Creating service account ${SERVICE_ACCOUNT}"
    gcloud iam service-accounts describe "${SERVICE_ACCOUNT}" --project="${PROJECT_ID}" >/dev/null 2>&1 \
        || gcloud iam service-accounts create "tee-attestor-sa" \
            --display-name="attestor-core (Confidential Space)" \
            --project="${PROJECT_ID}"

    log "Granting roles/secretmanager.secretAccessor"
    gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SERVICE_ACCOUNT}" \
        --role="roles/secretmanager.secretAccessor" \
        --condition=None >/dev/null

    log "Granting roles/secretmanager.secretVersionAdder (for ACME cert + account state writeback)"
    gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SERVICE_ACCOUNT}" \
        --role="roles/secretmanager.secretVersionAdder" \
        --condition=None >/dev/null

    log "Granting roles/secretmanager.admin (for attestor to create its own cert/account secrets on first boot)"
    gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SERVICE_ACCOUNT}" \
        --role="roles/secretmanager.admin" \
        --condition=None >/dev/null

    log "Granting roles/logging.logWriter"
    gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SERVICE_ACCOUNT}" \
        --role="roles/logging.logWriter" \
        --condition=None >/dev/null

    log "Granting roles/confidentialcomputing.workloadUser"
    gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SERVICE_ACCOUNT}" \
        --role="roles/confidentialcomputing.workloadUser" \
        --condition=None >/dev/null

    # gcr.io in this project is fronted by Artifact Registry, so the
    # right grant is artifactregistry.reader on the gcr.io repo (not the
    # legacy GCS bucket). The repo lives in location=us by default.
    # Fork change: only when the image lives there. A project made after
    # Container Registry closed has no gcr.io repo until one is created, so
    # create it; an image pulled from elsewhere (a public registry, by
    # digest) needs neither.
    if [[ "${REGISTRY}" == gcr.io/* ]]; then
        gcloud artifacts repositories describe gcr.io --location=us \
            --project="${PROJECT_ID}" >/dev/null 2>&1 \
            || gcloud artifacts repositories create gcr.io \
                --repository-format=docker --location=us \
                --project="${PROJECT_ID}"
        log "Granting roles/artifactregistry.reader on gcr.io (so launcher can pull)"
        gcloud artifacts repositories add-iam-policy-binding gcr.io \
            --location=us \
            --member="serviceAccount:${SERVICE_ACCOUNT}" \
            --role=roles/artifactregistry.reader \
            --project="${PROJECT_ID}" >/dev/null
    else
        log "REGISTRY is ${REGISTRY}, not gcr.io: no registry grant"
    fi

    log "Reserving static external IP ${STATIC_IP_NAME} in ${REGION}"
    gcloud compute addresses describe "${STATIC_IP_NAME}" \
        --region="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1 \
        || gcloud compute addresses create "${STATIC_IP_NAME}" \
            --region="${REGION}" --project="${PROJECT_ID}"

    IP=$(gcloud compute addresses describe "${STATIC_IP_NAME}" \
        --region="${REGION}" --project="${PROJECT_ID}" --format='value(address)')
    log "Static IP: ${IP}"
    log "Set DNS A record: ${DOMAIN} -> ${IP}"

    log "Creating firewall rule ${FIREWALL_RULE}"
    gcloud compute firewall-rules describe "${FIREWALL_RULE}" --project="${PROJECT_ID}" >/dev/null 2>&1 \
        || gcloud compute firewall-rules create "${FIREWALL_RULE}" \
            --allow=tcp:80,tcp:443 \
            --target-tags="${NETWORK_TAG}" \
            --project="${PROJECT_ID}"
}

cmd_secrets() {
    # Fork change: no SIGNING_KEY. The attestor creates its signing key inside
    # the enclave at every boot and never reads one from Secret Manager.
    [[ -n "${SIGNING_KEY:-}" ]] && err "SIGNING_KEY is set, but this fork never uploads or reads a signing key; unset it"
    # Fork change: OPRF is optional. With none of the three set there is
    # nothing to upload, and the attestor serves claims without OPRF.
    if [[ -z "${TOPRF_PUBLIC_KEY:-}${TOPRF_SHARE_PRIVATE_KEY:-}${TOPRF_SHARE_PUBLIC_KEY:-}" ]]; then
        log "No TOPRF_* set: nothing uploaded, the attestor runs without OPRF"
        return 0
    fi
    [[ -z "${TOPRF_PUBLIC_KEY:-}" ]] && err "TOPRF_PUBLIC_KEY env var required"
    [[ -z "${TOPRF_SHARE_PRIVATE_KEY:-}" ]] && err "TOPRF_SHARE_PRIVATE_KEY env var required"
    [[ -z "${TOPRF_SHARE_PUBLIC_KEY:-}" ]] && err "TOPRF_SHARE_PUBLIC_KEY env var required"

    upload() {
        local id="$1" value="$2"
        if gcloud secrets describe "${id}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
            printf '%s' "${value}" | gcloud secrets versions add "${id}" \
                --project="${PROJECT_ID}" --data-file=-
        else
            printf '%s' "${value}" | gcloud secrets create "${id}" \
                --replication-policy=automatic \
                --project="${PROJECT_ID}" --data-file=-
        fi
        log "Uploaded ${id}"
    }
    upload attestor-toprf-public        "${TOPRF_PUBLIC_KEY}"
    upload attestor-toprf-share-private "${TOPRF_SHARE_PRIVATE_KEY}"
    upload attestor-toprf-share-public  "${TOPRF_SHARE_PUBLIC_KEY}"
}

# Fork addition: the Intel Trust Authority key, read from its file, checked
# for its form and returned without a newline. Never echoed by the callers.
ita_api_key() {
    local key
    key="$(tr -d '\r\n' < "${ITA_API_KEY_FILE}")" || return 1
    [[ "${key}" =~ ^[A-Za-z0-9+/=._-]{16,512}$ ]] || return 1
    printf '%s' "${key}"
}

check_machine() {
    case "${CONFIDENTIAL_COMPUTE_TYPE}" in
        SEV|TDX) ;;
        *) err "CONFIDENTIAL_COMPUTE_TYPE must be SEV or TDX" ;;
    esac
    if [[ -n "${ITA_REGION}${ITA_API_KEY_FILE}" ]]; then
        [[ "${ITA_REGION}" == "US" || "${ITA_REGION}" == "EU" ]] || err "ITA_REGION must be US or EU"
        [[ -n "${ITA_API_KEY_FILE}" && -r "${ITA_API_KEY_FILE}" ]] || err "ITA_API_KEY_FILE must name a readable file"
        [[ "${CONFIDENTIAL_COMPUTE_TYPE}" == "TDX" ]] || err "Intel Trust Authority needs CONFIDENTIAL_COMPUTE_TYPE=TDX"
        ita_api_key > /dev/null || err "The key in ITA_API_KEY_FILE is not in the expected form (it is not printed)"
    fi
}

build_metadata() {
    local image_ref="$1"
    # Fork change: ENCLAVE_MODE is fixed in the image, and LOG_LEVEL and
    # DISABLE_BGP_CHECKS are not overridable (gcp.dockerfile). The launcher
    # refuses to start a container given an override its policy does not
    # allow, so they are not set here.
    cat <<EOF
tee-image-reference=${image_ref}
tee-restart-policy=Never
tee-container-log-redirect=${LOG_REDIRECT}
tee-env-ENCLAVE_DOMAIN=${DOMAIN}
tee-env-ACME_EMAIL=${ACME_EMAIL}
tee-env-GOOGLE_PROJECT_ID=${PROJECT_ID}
tee-env-LOG_NAME=attestor-core
EOF
    if [[ -n "${ITA_REGION}" ]]; then
        printf 'ita-region=%s\n' "${ITA_REGION}"
    fi
}

# Fork addition: with Intel Trust Authority set, a private copy of the key
# (mode 600, no newline) for gcloud's --metadata-from-file; removed on exit.
ITA_KEY_COPY=""
ita_metadata_flag() {
    [[ -n "${ITA_REGION}" ]] || return 0
    ITA_KEY_COPY="$(mktemp)"
    trap 'rm -f "${ITA_KEY_COPY}"' EXIT
    chmod 600 "${ITA_KEY_COPY}"
    ita_api_key > "${ITA_KEY_COPY}"
    printf '%s' "--metadata-from-file=ita-api-key=${ITA_KEY_COPY}"
}

# Fork change: the image is either a tag in REGISTRY, resolved here to its
# digest, or a full reference that already names its digest
# (<image>@sha256:<64 hex>), for an image kept in another registry, such as
# one built in public CI. Either way the VM is given a digest, never a tag.
pinned_image() {
    local ref="${1:-v1}"
    if [[ "${ref}" == *@* ]]; then
        [[ "${ref}" =~ ^[^@]+@sha256:[0-9a-f]{64}$ ]] \
            || err "Not an image reference with a sha256 digest: ${ref}"
        echo "${ref}"
        return
    fi
    local image_ref="${REGISTRY}/attestor-core:${ref}"
    local digest
    digest=$(gcloud container images describe "${image_ref}" \
        --project="${PROJECT_ID}" --format='value(image_summary.digest)') \
        || err "Image ${image_ref} not found in registry"
    [[ -n "${digest}" ]] || err "Image ${image_ref} not found in registry"
    echo "${REGISTRY}/attestor-core@${digest}"
}

cmd_create() {
    check_machine
    local pinned
    pinned=$(pinned_image "${1:-v1}")
    log "Pinned image: ${pinned}"

    local meta
    meta=$(build_metadata "${pinned}" | tr '\n' '~' | sed 's/~$//')
    local ip
    ip=$(gcloud compute addresses describe "${STATIC_IP_NAME}" \
        --region="${REGION}" --project="${PROJECT_ID}" --format='value(address)')

    # gcloud gives a standard persistent disk unless told; C3 machines (TDX) get a balanced one
    local disk=()
    [[ "${CONFIDENTIAL_COMPUTE_TYPE}" == "TDX" ]] && disk=(--boot-disk-type=pd-balanced)
    local ita=()
    if [[ -n "${ITA_REGION}" ]]; then
        ita_metadata_flag > /dev/null
        ita=("--metadata-from-file=ita-api-key=${ITA_KEY_COPY}")
    fi

    log "Creating ${INSTANCE} in ${ZONE} (machine ${MACHINE_TYPE}, ${CONFIDENTIAL_COMPUTE_TYPE}${ITA_REGION:+, Intel Trust Authority ${ITA_REGION}})"
    gcloud compute instances create "${INSTANCE}" \
        --project="${PROJECT_ID}" \
        --zone="${ZONE}" \
        --machine-type="${MACHINE_TYPE}" \
        --confidential-compute-type="${CONFIDENTIAL_COMPUTE_TYPE}" \
        ${disk[@]+"${disk[@]}"} \
        ${ita[@]+"${ita[@]}"} \
        --shielded-secure-boot \
        --maintenance-policy=TERMINATE \
        --service-account="${SERVICE_ACCOUNT}" \
        --scopes=cloud-platform \
        --image-family="${IMAGE_FAMILY}" \
        --image-project=confidential-space-images \
        --address="${ip}" \
        --metadata="^~^${meta}" \
        --tags="${NETWORK_TAG}"
}

cmd_update() {
    check_machine
    local pinned
    pinned=$(pinned_image "${1:-v1}")
    log "Pinned image: ${pinned}"

    local meta
    meta=$(build_metadata "${pinned}" | tr '\n' '~' | sed 's/~$//')

    local ita=()
    if [[ -n "${ITA_REGION}" ]]; then
        ita_metadata_flag > /dev/null
        ita=("--metadata-from-file=ita-api-key=${ITA_KEY_COPY}")
    fi

    log "Updating metadata on ${INSTANCE}"
    gcloud compute instances add-metadata "${INSTANCE}" \
        --project="${PROJECT_ID}" --zone="${ZONE}" \
        --metadata="^~^${meta}" \
        ${ita[@]+"${ita[@]}"}

    log "Restarting ${INSTANCE}"
    gcloud compute instances stop "${INSTANCE}" --project="${PROJECT_ID}" --zone="${ZONE}"
    gcloud compute instances start "${INSTANCE}" --project="${PROJECT_ID}" --zone="${ZONE}"
}

cmd_status() {
    log "Instance state"
    gcloud compute instances describe "${INSTANCE}" \
        --project="${PROJECT_ID}" --zone="${ZONE}" \
        --format='value(status,networkInterfaces[0].accessConfigs[0].natIP)'

    log "Recent Cloud Logging entries (last 10 min, ${INSTANCE})"
    gcloud logging read \
        "resource.type=gce_instance AND resource.labels.instance_id=$(gcloud compute instances describe "${INSTANCE}" --project="${PROJECT_ID}" --zone="${ZONE}" --format='value(id)')" \
        --project="${PROJECT_ID}" \
        --freshness=10m \
        --limit=20 \
        --format='table(timestamp,severity,jsonPayload.message)'
}

# Fork addition: run the VM only between set hours. The Compute Engine
# service agent does the starting and stopping, so it needs
# roles/compute.instanceAdmin.v1. Each start is a new boot, so a new signing
# key and a new attestation; a claim always carries the attestation of the
# boot that signed it.
SCHEDULE_NAME="${SCHEDULE_NAME:-${INSTANCE}-hours}"
SCHEDULE_START="${SCHEDULE_START:-0 10 * * *}"
SCHEDULE_STOP="${SCHEDULE_STOP:-0 12 * * *}"
SCHEDULE_TZ="${SCHEDULE_TZ:-Asia/Tokyo}"

cmd_schedule() {
    local number
    number=$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')
    [[ -z "${number}" ]] && err "Could not read the project number of ${PROJECT_ID}"

    log "Granting roles/compute.instanceAdmin.v1 to the Compute Engine service agent (it starts and stops ${INSTANCE})"
    gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:service-${number}@compute-system.iam.gserviceaccount.com" \
        --role="roles/compute.instanceAdmin.v1" \
        --condition=None >/dev/null

    log "Instance schedule ${SCHEDULE_NAME}: start '${SCHEDULE_START}', stop '${SCHEDULE_STOP}' (${SCHEDULE_TZ})"
    gcloud compute resource-policies describe "${SCHEDULE_NAME}" \
        --region="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1 \
        || gcloud compute resource-policies create instance-schedule "${SCHEDULE_NAME}" \
            --region="${REGION}" --project="${PROJECT_ID}" \
            --vm-start-schedule="${SCHEDULE_START}" \
            --vm-stop-schedule="${SCHEDULE_STOP}" \
            --timezone="${SCHEDULE_TZ}"

    if gcloud compute instances describe "${INSTANCE}" \
        --zone="${ZONE}" --project="${PROJECT_ID}" \
        --format='value(resourcePolicies)' | grep -qE "/${SCHEDULE_NAME}(;|\$)"; then
        log "${SCHEDULE_NAME} is already attached to ${INSTANCE}"
    else
        log "Attaching ${SCHEDULE_NAME} to ${INSTANCE}"
        gcloud compute instances add-resource-policies "${INSTANCE}" \
            --resource-policies="${SCHEDULE_NAME}" \
            --zone="${ZONE}" --project="${PROJECT_ID}"
    fi
}

cmd_start() {
    log "Starting ${INSTANCE}"
    gcloud compute instances start "${INSTANCE}" --zone="${ZONE}" --project="${PROJECT_ID}"
}

cmd_stop() {
    log "Stopping ${INSTANCE}"
    gcloud compute instances stop "${INSTANCE}" --zone="${ZONE}" --project="${PROJECT_ID}"
}

# Fork addition: check, before create, that the domain already points at
# the reserved address. The first boot asks Let's Encrypt for a certificate,
# and that fails while DNS points elsewhere (or through a proxy).
cmd_dns_check() {
    local ip found
    ip=$(gcloud compute addresses describe "${STATIC_IP_NAME}" \
        --region="${REGION}" --project="${PROJECT_ID}" --format='value(address)')
    [[ -n "${ip}" ]] || err "No static IP ${STATIC_IP_NAME} in ${REGION} (run provision)"
    found=$(python3 -c 'import socket, sys
print(" ".join(sorted({a[4][0] for a in socket.getaddrinfo(sys.argv[1], 80, socket.AF_INET)})))' \
        "${DOMAIN}" 2>/dev/null || true)
    log "Static IP ${STATIC_IP_NAME}: ${ip}"
    log "${DOMAIN} resolves to: ${found:-nothing}"
    [[ "${found}" == "${ip}" ]] \
        || err "${DOMAIN} must resolve to ${ip} alone before create (an A record, not proxied)"
    log "DNS OK"
}

cmd_recreate() {
    local tag="${1:-v1}"
    log "Deleting ${INSTANCE} (image family is set at create time, so a switch needs delete+create)"
    gcloud compute instances delete "${INSTANCE}" \
        --project="${PROJECT_ID}" --zone="${ZONE}" --quiet 2>&1 | tail -2 || true
    cmd_create "${tag}"
}

case "${1:-}" in
    provision) cmd_provision ;;
    secrets)   cmd_secrets ;;
    create)    cmd_create "${2:-}" ;;
    update)    cmd_update "${2:-}" ;;
    recreate)  cmd_recreate "${2:-}" ;;
    schedule)  cmd_schedule ;;
    start)     cmd_start ;;
    stop)      cmd_stop ;;
    status)    cmd_status ;;
    dns-check) cmd_dns_check ;;
    *) echo "Usage: $0 {provision|secrets|dns-check|create <tag or image@sha256:digest>|schedule|start|stop|update <tag or image@sha256:digest>|recreate <tag or image@sha256:digest>|status}"; exit 1 ;;
esac

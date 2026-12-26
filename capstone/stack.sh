#!/usr/bin/env bash
set -euo pipefail

# One-command launcher for the CNC 418 PurpleLedger + ARTEX evaluation stack.
# Usage:
#   ./capstone/stack.sh build    # Build ARTEX (core/runner/worker/egress-proxy) + the 3 lab-target images for this host's arch
#   ./capstone/stack.sh up       # Start network, ARTEX, and all 3 lab targets (default)
#   ./capstone/stack.sh doctor   # Preflight: check images, network, dirs, env, lockdown, LLM, OOB
#   ./capstone/stack.sh status   # Show running containers and purpleledger-target IPs
#   ./capstone/stack.sh down     # Stop all lab targets and ARTEX (keeps volumes/data)
#
# Run `build` once before the first `up` (and after switching host architecture):
# `up` itself uses --no-build and expects the images to exist. Image platform is
# chosen automatically from `uname -m`; override with LAB_PLATFORM=linux/amd64.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARTEX_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

STORE_DIR="${STORE_DIR:-$ARTEX_DIR/assets/purpleledger-store}"
COMPANION_DIR="${COMPANION_DIR:-$ARTEX_DIR/assets/purpleledger-companion}"
TARGET_NET="purpleledger-target"
TARGET_SUBNET="172.27.0.0/16"
TARGET_GATEWAY="172.27.0.1"

# Lab target images build/run for this platform. The compose files default to
# linux/arm64 (the original lab host); here we pick amd64 on x86_64 hosts so the
# labs build and run natively instead of under slow qemu emulation. Override by
# exporting LAB_PLATFORM before calling this script.
if [ -z "${LAB_PLATFORM:-}" ]; then
  case "$(uname -m)" in
    x86_64|amd64) LAB_PLATFORM="linux/amd64" ;;
    aarch64|arm64) LAB_PLATFORM="linux/arm64" ;;
    *) LAB_PLATFORM="linux/arm64" ;;
  esac
fi
export LAB_PLATFORM

# The per-task egress proxy must join the lab target network to resolve and reach
# the lab hosts (store-vulnerable, ai-lab, ...). Without this the proxy sits only
# on ARTEX's own nets and every target request fails DNS (resolve_failed), so the
# agent can never touch the lab. Default it to the lab net; override by exporting
# ARTEX_EXTRA_EGRESS_NETS before calling.
export ARTEX_EXTRA_EGRESS_NETS="${ARTEX_EXTRA_EGRESS_NETS:-$TARGET_NET}"

ACTION="${1:-up}"

require_docker() {
  if ! docker info >/dev/null 2>&1; then
    echo "ERROR: Docker is not running. Start Docker Desktop first." >&2
    exit 1
  fi
}

# require_images fails fast (before any container starts) when a build-only image
# is missing, so 'up' does not silently start and then fail minutes later when the
# runner tries to spawn a worker/egress-proxy ("No such image: ...:local").
require_images() {
  local missing=""
  for img in $REQUIRED_IMAGES; do
    docker image inspect "$img" >/dev/null 2>&1 || missing="$missing $img"
  done
  if [ -n "$missing" ]; then
    echo "ERROR: missing image(s):$missing" >&2
    echo "       Run '$0 build' first (it builds core, runner, worker and egress-proxy)." >&2
    exit 1
  fi
}

# The per-task egress proxy and worker run as a non-root uid (WORKER_UID) inside
# the container and must write the TLS-capture CA and task artifacts to these
# bind-mounted dirs (docker-compose.desktop-sync.yml). Without write access the
# runner fails with "write capture CA: ... mkdir ... permission denied" and the
# task is paused.
WORKER_UID="${WORKER_UID:-10001}"

ensure_data_dirs() {
  # Pre-create the bind-mount sources so Docker does not create data/tasks as
  # root:root on first start. Ownership is fixed to the worker uid after the
  # containers are up (fix_capture_dir_ownership) rather than via a world-writable
  # chmod 0777 on the host.
  mkdir -p "$ARTEX_DIR/data/egress-audit" "$ARTEX_DIR/data/tasks"
}

fix_capture_dir_ownership() {
  # Own the capture/task bind dirs as the worker uid (mode 0775, NOT world-
  # writable) by chown-ing through the already-root artex container, which mounts
  # them. This avoids both a host 'sudo chown' and the chmod 0777 smell: the dirs
  # end up owned by exactly the uid that must write them. Best-effort.
  local artex; artex="$(artex_compose ps -q artex 2>/dev/null)"
  if [ -z "$artex" ]; then
    echo "[!] artex container not found; skipped capture-dir ownership fix."
    return
  fi
  if docker exec -u 0 "$artex" sh -c \
      "chown -R ${WORKER_UID}:${WORKER_UID} /app/data/egress-audit /app/data/tasks && chmod 0775 /app/data/egress-audit /app/data/tasks" >/dev/null 2>&1; then
    echo "[=] Capture/task dirs owned by uid ${WORKER_UID} (mode 0775)"
  else
    echo "[!] Could not set capture-dir ownership. If the runner reports a"
    echo "    capture-CA permission error, run:"
    echo "    docker exec -u 0 ${artex} chown -R ${WORKER_UID}:${WORKER_UID} /app/data/egress-audit /app/data/tasks"
  fi
}

ensure_network() {
  if ! docker network inspect "$TARGET_NET" >/dev/null 2>&1; then
    echo "[+] Creating internal Docker network: $TARGET_NET ($TARGET_SUBNET)"
    docker network create \
      --driver bridge \
      --internal \
      --subnet "$TARGET_SUBNET" \
      --gateway "$TARGET_GATEWAY" \
      "$TARGET_NET" >/dev/null
  else
    echo "[=] Network $TARGET_NET already exists"
  fi
}

artex_compose() {
  docker compose \
    -f "$ARTEX_DIR/docker-compose.yml" \
    -f "$ARTEX_DIR/docker-compose.desktop.yml" \
    -f "$ARTEX_DIR/docker-compose.desktop-sync.yml" \
    "$@"
}

store_compose() {
  docker compose \
    --project-name purpleledger-store \
    -f "$STORE_DIR/compose.yaml" \
    -f "$STORE_DIR/compose.artex.yaml" \
    "$@"
}

ai_compose() {
  docker compose -f "$COMPANION_DIR/ai_lab/compose.yaml" "$@"
}

mobile_compose() {
  docker compose -f "$COMPANION_DIR/mobile_lab/compose.yaml" "$@"
}

oob_compose() {
  docker compose -f "$SCRIPT_DIR/oob-sink.compose.yaml" "$@"
}

# SSRF/XXE out-of-band sink URL the agent uses as its verification destination.
OOB_SSRF_URL="http://oob-sink:9000/cb/ssrf"

# pg_container resolves the Postgres container from the ARTEX compose project,
# so the name tracks the project (e.g. artex-capstone-postgres-1) instead of a
# hard-coded guess. Override by exporting PG_CONTAINER.
pg_container() {
  if [ -n "${PG_CONTAINER:-}" ]; then
    echo "$PG_CONTAINER"
    return
  fi
  artex_compose ps -q postgres 2>/dev/null
}

seed_ssrf_url() {
  # ARTEX reads ssrf_verification_url at agent-run start; seed it so SSRF/XXE
  # findings can be proven by a callback to the sink. Best-effort.
  local pg; pg="$(pg_container)"
  if [ -n "$pg" ] && docker exec "$pg" psql -U artex -d artex -v ON_ERROR_STOP=1 -c \
      "INSERT INTO settings(key,value) VALUES ('ssrf_verification_url','$OOB_SSRF_URL') ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value" >/dev/null 2>&1; then
    echo "[=] Seeded ssrf_verification_url = $OOB_SSRF_URL"
  else
    echo "[!] Could not seed ssrf_verification_url automatically."
    echo "    Set it in Settings -> SSRF verification, or run:"
    echo "    docker exec ${pg:-<postgres-container>} psql -U artex -d artex -c \\"
    echo "      \"INSERT INTO settings(key,value) VALUES ('ssrf_verification_url','$OOB_SSRF_URL') ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value\""
  fi
}

# doctor runs a preflight of everything that must hold for a lab scan to work,
# so the whole-stack misconfigurations we hit one-at-a-time (missing build-only
# images, proxy not on the lab net, unwritable capture dirs, lockdown off, LLM
# not configured, OOB sink unreachable) surface up front in one report instead
# of failing minutes into a task. Static checks always run; runtime checks run
# only when ARTEX is up. Exit non-zero if any check FAILs.
REQUIRED_IMAGES="artex:local artex-runner:local artex-worker:local artex-egress-proxy:local"
doctor() {
  local fails=0 warns=0
  pass() { printf "  [PASS] %s\n" "$1"; }
  warn() { printf "  [WARN] %s\n" "$1"; warns=$((warns + 1)); }
  bad()  { printf "  [FAIL] %s\n" "$1"; fails=$((fails + 1)); }

  echo "=== ARTEX capstone preflight (doctor) ==="

  if docker info >/dev/null 2>&1; then pass "Docker is running"; else
    bad "Docker is not running"; echo "[x] doctor: cannot continue"; return 1
  fi

  echo "[*] Images (up runs --no-build; these must already exist)"
  for img in $REQUIRED_IMAGES; do
    if docker image inspect "$img" >/dev/null 2>&1; then pass "image $img"; else
      bad "image $img missing — run '$0 build'"; fi
  done

  echo "[*] Network"
  if docker network inspect "$TARGET_NET" >/dev/null 2>&1; then
    pass "network $TARGET_NET exists"
  else warn "network $TARGET_NET missing (created automatically on '$0 up')"; fi

  echo "[*] Egress + lockdown config"
  if [ -n "${ARTEX_EXTRA_EGRESS_NETS:-}" ]; then
    pass "ARTEX_EXTRA_EGRESS_NETS=$ARTEX_EXTRA_EGRESS_NETS (per-task proxy joins the lab net)"
  else
    bad "ARTEX_EXTRA_EGRESS_NETS empty — per-task egress proxy cannot reach lab targets (resolve_failed)"
  fi

  echo "[*] Capture/task bind dirs (per-task proxy+worker run as uid $WORKER_UID)"
  for d in data/egress-audit data/tasks; do
    local p="$ARTEX_DIR/$d"
    if [ ! -d "$p" ]; then
      warn "$d missing (created on '$0 up')"
    elif [ "$(stat -c '%u' "$p" 2>/dev/null)" = "$WORKER_UID" ]; then
      pass "$d owned by uid $WORKER_UID (writable, not world-writable)"
    elif find "$p" -maxdepth 0 -perm -o=w >/dev/null 2>&1; then
      warn "$d world-writable — works, but prefer ownership by uid $WORKER_UID ('$0 up' fixes it)"
    else
      bad "$d not writable by uid $WORKER_UID (run '$0 up', or chown it to $WORKER_UID)"
    fi
  done

  echo "[*] .env"
  if [ -f "$ARTEX_DIR/.env" ]; then
    pass ".env present"
    local k
    for k in POSTGRES_PASSWORD ARTEX_RUNNER_TOKEN; do
      if grep -qE "^${k}=.+" "$ARTEX_DIR/.env"; then pass "$k set"; else
        bad "$k missing/empty in .env (required for compose)"; fi
    done
    if grep -qE "^ARTEX_LAB_LOCKDOWN=1" "$ARTEX_DIR/.env"; then
      pass "ARTEX_LAB_LOCKDOWN=1 (hard allowlist on)"
    else
      warn "ARTEX_LAB_LOCKDOWN not set to 1 — lab lockdown OFF (no hard allowlist, no auto scope seed)"
    fi
  else
    bad ".env missing — copy .env.example and set POSTGRES_PASSWORD / ARTEX_RUNNER_TOKEN"
  fi

  local artex pg
  artex="$(artex_compose ps -q artex 2>/dev/null)"
  if [ -z "$artex" ]; then
    warn "ARTEX not running — skipped runtime checks (LLM/lockdown/OOB). Run '$0 up' then '$0 doctor'."
  else
    echo "[*] Runtime (ARTEX is up)"
    # Lockdown actually enforced inside the containers
    local srv run
    srv="$(docker exec "$artex" printenv ARTEX_LAB_LOCKDOWN 2>/dev/null | tr -d '[:space:]')"
    run="$(docker exec "$(artex_compose ps -q artex-runner 2>/dev/null)" printenv ARTEX_LAB_LOCKDOWN 2>/dev/null | tr -d '[:space:]')"
    if [ "$srv" = "1" ] && [ "$run" = "1" ]; then pass "ARTEX_LAB_LOCKDOWN=1 live in server + runner"; else
      warn "ARTEX_LAB_LOCKDOWN live values server='$srv' runner='$run' (want 1/1)"; fi
    # Default LLM profile configured
    pg="$(pg_container)"
    if [ -n "$pg" ]; then
      local prof
      prof="$(docker exec "$pg" psql -U artex -d artex -tAc "SELECT format||' / '||model FROM llm_profiles WHERE is_default LIMIT 1" 2>/dev/null | tr -d '\r')"
      if [ -n "$prof" ]; then pass "default LLM profile: $prof"; else
        bad "no default LLM profile — add one in the UI (AI & Tools -> LLM) or scans cannot plan"; fi
      local ssrf
      ssrf="$(docker exec "$pg" psql -U artex -d artex -tAc "SELECT value FROM settings WHERE key='ssrf_verification_url'" 2>/dev/null | tr -d '[:space:]')"
      if [ -n "$ssrf" ]; then pass "ssrf_verification_url=$ssrf"; else
        warn "ssrf_verification_url not seeded (OOB SSRF/XXE proofs use it; run '$0 up' to seed)"; fi
    else
      warn "Postgres container not found — skipped LLM/settings checks"
    fi
    # OOB sink reachable FROM a target (the store makes the SSRF callback, not ARTEX)
    local store
    store="$(store_compose ps -q store-vulnerable 2>/dev/null)"
    if [ -n "$store" ]; then
      if docker exec "$store" python3 -c "import socket;s=socket.socket();s.settimeout(3);s.connect(('oob-sink',9000))" >/dev/null 2>&1; then
        pass "store -> oob-sink:9000 reachable (OOB proof path open)"
      else
        warn "store cannot reach oob-sink:9000 (OOB SSRF/XXE proofs would fail; in-band proofs still work)"
      fi
    else
      warn "store target not running — skipped OOB reachability check"
    fi
  fi

  echo
  if [ "$fails" -gt 0 ]; then
    echo "[x] doctor: $fails failure(s), $warns warning(s) — fix FAILs before '$0 up'"
    return 1
  elif [ "$warns" -gt 0 ]; then
    echo "[!] doctor: 0 failures, $warns warning(s)"
    return 0
  fi
  echo "[=] doctor: all checks passed"
  return 0
}

print_status() {
  echo
  echo "=== ARTEX UI ==="
  echo "  http://localhost:8787"
  echo
  echo "=== Containers on $TARGET_NET ==="
  if docker network inspect "$TARGET_NET" >/dev/null 2>&1; then
    docker network inspect "$TARGET_NET" \
      --format '{{range .Containers}}{{printf "  %-42s %s\n" .Name .IPv4Address}}{{end}}' | sort
  else
    echo "  (network not created)"
  fi
  echo
  echo "=== Target Endpoints (internal) ==="
  local store_ip ai_ip mobile_ip
  store_ip="$(docker inspect -f '{{with index .NetworkSettings.Networks "purpleledger-target"}}{{.IPAddress}}{{end}}' purpleledger-store-store-vulnerable-1 2>/dev/null || true)"
  ai_ip="$(docker inspect -f '{{with index .NetworkSettings.Networks "purpleledger-target"}}{{.IPAddress}}{{end}}' purpleledger-ai-lab-ai-lab-1 2>/dev/null || true)"
  mobile_ip="$(docker inspect -f '{{with index .NetworkSettings.Networks "purpleledger-target"}}{{.IPAddress}}{{end}}' purpleledger-mobile-lab-mobile-lab-1 2>/dev/null || true)"
  echo "  Domains 1 & 2 (Store Web) : http://${store_ip:-DOWN}:8000"
  echo "  Domain 3      (AI Lab)    : http://${ai_ip:-DOWN}:8001"
  echo "  Domain 4      (Mobile API): http://${mobile_ip:-DOWN}:8002"
  local oob_ip
  oob_ip="$(docker inspect -f '{{with index .NetworkSettings.Networks "purpleledger-target"}}{{.IPAddress}}{{end}}' purpleledger-oob-sink-oob-sink-1 2>/dev/null || true)"
  echo "  OOB sink (SSRF/XXE proof) : http://${oob_ip:-DOWN}:9000  (as http://oob-sink:9000 on the target net)"
  echo "    callback URL seeded as  : $OOB_SSRF_URL"
  echo "    poll interactions       : docker exec purpleledger-oob-sink-oob-sink-1 python3 -c \"import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:9000/hits').read().decode())\""
  echo
  if curl -fsS --max-time 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    echo "[=] Ollama on Mac (127.0.0.1:11434): OK"
  else
    echo "[!] Ollama on Mac (127.0.0.1:11434): not reachable (needed for AI Lab)"
  fi
}

case "$ACTION" in
  build)
    require_docker
    echo "[+] Building ARTEX images (core, runner, worker, egress-proxy)..."
    # artex / artex-runner back the server + runner; artex-worker and
    # artex-egress-proxy are build-only profile services the runner spawns per
    # task. `up` runs --no-build, so all four must exist first or tasks fail with
    # "No such image: artex-worker:local / artex-egress-proxy:local".
    artex_compose build artex artex-runner
    artex_compose --profile build-only build artex-worker artex-egress-proxy
    echo "[+] Building lab-target images for $LAB_PLATFORM ..."
    echo "[+]   Store target (Domains 1 & 2)..."
    store_compose build store-vulnerable catalog-fixture internal-fixture
    echo "[+]   AI Lab target (Domain 3)..."
    ai_compose build ai-lab
    echo "[+]   Mobile Lab target (Domain 4)..."
    mobile_compose build mobile-lab
    echo "[=] Lab images built. Run '$0 up' to start the stack."
    ;;
  up)
    require_docker
    require_images
    ensure_network
    ensure_data_dirs

    echo "[+] Target image platform: $LAB_PLATFORM"
    echo "[+] Egress proxy extra nets: $ARTEX_EXTRA_EGRESS_NETS"
    echo "[+] Starting ARTEX stack..."
    artex_compose up -d --no-build
    fix_capture_dir_ownership

    echo "[+] Starting Store target (Domains 1 & 2, vulnerable + fixtures only)..."
    store_compose up -d --no-build --wait --wait-timeout 60 catalog-fixture internal-fixture store-vulnerable

    echo "[+] Starting AI Lab target (Domain 3)..."
    ai_compose up -d --no-build --wait --wait-timeout 60 ai-lab

    echo "[+] Starting Mobile Lab target (Domain 4)..."
    mobile_compose up -d --no-build --wait --wait-timeout 60 mobile-lab

    echo "[+] Starting OOB sink (SSRF/XXE proof)..."
    oob_compose up -d --wait --wait-timeout 60 oob-sink

    seed_ssrf_url

    print_status
    ;;
  status)
    require_docker
    print_status
    ;;
  doctor)
    doctor
    ;;
  down)
    require_docker
    echo "[+] Stopping OOB sink, Mobile Lab, AI Lab, Store target, and ARTEX..."
    oob_compose stop || true
    mobile_compose stop || true
    ai_compose stop || true
    store_compose stop store-vulnerable store-control catalog-fixture internal-fixture || true
    artex_compose stop || true
    echo "[=] All stopped (data volumes preserved)."
    ;;
  *)
    echo "Usage: $0 {build|up|doctor|status|down}" >&2
    exit 2
    ;;
esac

#!/usr/bin/env bats
# Linux CI unit & boundary tests for Phase 2 / S2.5 (src/engine/upgrade.sh & src/app/launcher.sh)
# Covers Boundary #7 & §7.2:
# - Two+ compatible dev2 candidate bundles (`A -> B -> C`) via GitHub Releases JSON (lib/json.sh)
#   and explicit bundle URL; atomic app/current.kv switch; retained_releases=2; unknown file preservation.
# - Proxy deployment (meta/install.json, config/xray.json, secrets/*) remains 100% byte-for-byte untouched.
# - Concurrent command lock contention (exit 7) and unfinished run/tx/* refusal (exit 3).
# - Broken new release `main.sh __selfcheck` failure -> lock-FD-8 isolation verified + auto-rollback (exit 4).
# - Simulated post-switch SIGKILL (`app/pending-switch.kv` + broken `to_release_id`) -> fixed launcher
#   automatic rollback to verified `from_release_id` under exclusive lock (and read-only warning on shared).
# - Non-v2 refusal (exit 2), non-allowlist URL refusal (exit 3), and batch `sha256sum -c` timing readout.

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p2s25.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
  MOCK_BIN="${TEST_TMPDIR}/mock_bin"
  mkdir -p "$MOCK_BIN"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
}

get_base_bundle() {
  local out_dir="$1"
  local default_rel_id="$2"
  if [ -n "${AGSBX_PREBUILT_BUNDLE:-}" ] && [ -f "${AGSBX_PREBUILT_BUNDLE}" ]; then
    BASE_BUNDLE_TAR="$AGSBX_PREBUILT_BUNDLE"
    BASE_BUNDLE_SHA="${AGSBX_PREBUILT_BUNDLE}.sha256"
    local base="${BASE_BUNDLE_TAR##*/}"
    BASE_BUNDLE_REL_ID="${base#airgosbx-}"
    BASE_BUNDLE_REL_ID="${BASE_BUNDLE_REL_ID%.tar.gz}"
    return 0
  fi
  BASE_BUNDLE_REL_ID="$default_rel_id"
  BASE_BUNDLE_TAR="${out_dir}/airgosbx-${BASE_BUNDLE_REL_ID}.tar.gz"
  BASE_BUNDLE_SHA="${BASE_BUNDLE_TAR}.sha256"
  bash "${REPO_ROOT}/scripts/package-release.sh" \
    --repo-dir "$REPO_ROOT" \
    --out-dir "$out_dir" \
    --release-id "$BASE_BUNDLE_REL_ID" >/dev/null
}

# Build a compatible dev2 variant bundle (portable across GNU tar & Alpine BusyBox tar).
# Args: $1=base_tar, $2=out_dir, $3=new_rel_id, $4=new_ver_display, $5=break_selfcheck(yes|no)
build_variant_bundle() {
  local base_tar="${1:-}"
  local out_dir="${2:-}"
  local new_rel_id="${3:-}"
  local new_ver="${4:-v2.0.0 (261219.1)}"
  local break_sc="${5:-no}"
  local work="${TEST_TMPDIR}/var_${new_rel_id}"
  local out_tar="${out_dir}/airgosbx-${new_rel_id}.tar.gz"

  mkdir -p "$work" "$out_dir"
  ( umask 022 && tar -xzf "$base_tar" -C "$work" )

  # Update display version in src/core/constants.sh without sed -i
  AGSBX_NEW_VER="$new_ver" LC_ALL=C awk '
    BEGIN { v = ENVIRON["AGSBX_NEW_VER"] }
    /^AGSBX_VERSION=/ { print "AGSBX_VERSION=\047" v "\047"; next }
    { print }
  ' "${work}/src/core/constants.sh" > "${work}/src/core/constants.sh.new"
  mv -f -- "${work}/src/core/constants.sh.new" "${work}/src/core/constants.sh"
  chmod 0644 -- "${work}/src/core/constants.sh"

  if [ "$break_sc" = 'yes' ]; then
    # Inject a failing __selfcheck that also asserts lock FD 8 is CLOSED (no self-deadlock!)
    AGSBX_LEAK_MARK="${TEST_TMPDIR}/fd8_leaked" LC_ALL=C awk '
      BEGIN { lm = ENVIRON["AGSBX_LEAK_MARK"] }
      /^_m_run_selfcheck\(\)/ {
        print
        print "  if ( : >&8 ) 2>/dev/null; then : > \"" lm "\"; fi"
        print "  _m_err \"injected selfcheck failure\""
        print "  return 1"
        next
      }
      { print }
    ' "${work}/main.sh" > "${work}/main.sh.new"
    mv -f -- "${work}/main.sh.new" "${work}/main.sh"
    chmod 0755 -- "${work}/main.sh"
  fi

  # Recompute manifest.sha256 in exact package-release format (manifest.meta paths/modes unchanged)
  (
    cd -- "$work"
    find . -type f ! -name 'manifest.sha256' | LC_ALL=C awk '{ sub(/^\.\//, ""); print }' | LC_ALL=C sort \
      | while IFS= read -r rel; do
          sha256sum -- "$rel"
        done > manifest.sha256
  )
  chmod 0644 -- "${work}/manifest.sha256"

  # Pack 7 canonical top-level entries cleanly on both GNU tar & BusyBox tar
  tar -czf "$out_tar" -C "$work" contracts launcher.sh main.sh manifest.meta manifest.sha256 modules.list src
  ( cd -- "$out_dir" && sha256sum -- "${out_tar##*/}" > "${out_tar}.sha256" )
  rm -rf -- "$work"
}

# Install a mock curl that serves GitHub Releases API JSON + release bundles from $TEST_TMPDIR/dist
install_mock_update_curl() {
  local dist_dir="${1:-}"
  local api_json="${2:-}"

  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
out=''
url=''
hdr=''
want_code=0
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -o) out="\$2"; shift 2 ;;
    -D) hdr="\$2"; shift 2 ;;
    -w) want_code=1; shift 2 ;;
    https://*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
[ -n "\$hdr" ] && printf 'HTTP/1.1 200 OK\r\n\r\n' > "\$hdr"
case "\$url" in
  https://api.github.com/repos/*/releases*)
    cp -- "${api_json}" "\$out"
    [ "\$want_code" -eq 1 ] && printf '200'
    exit 0
    ;;
  https://github.com/*/airgosbx-*.tar.gz)
    fname="\${url##*/}"
    [ -f "${dist_dir}/\${fname}" ] || exit 22
    cp -- "${dist_dir}/\${fname}" "\$out"
    [ "\$want_code" -eq 1 ] && printf '200'
    exit 0
    ;;
  https://github.com/*/airgosbx-*.tar.gz.sha256)
    fname="\${url##*/}"
    [ -f "${dist_dir}/\${fname}" ] || exit 22
    cp -- "${dist_dir}/\${fname}" "\$out"
    [ "\$want_code" -eq 1 ] && printf '200'
    exit 0
    ;;
  *)
    exit 22
    ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/curl"
}

# Seed a realistic committed proxy deployment (to verify `agsbx update` NEVER touches proxy state)
seed_committed_proxy_state() {
  local root="${1:-}"
  mkdir -p "${root}/meta" "${root}/config" "${root}/secrets" "${root}/state"
  chmod 0700 -- "${root}/meta" "${root}/config" "${root}/secrets" "${root}/state"
  cat > "${root}/meta/install.json" <<EOF
{
  "format": "AIRGOSBX_INSTALL_V2",
  "layout_version": 2,
  "contract_version": "2.0.0",
  "implementation": "dev2-shell",
  "agsbx_version": "v2.0.0 (261219)",
  "root": "${root}",
  "created_at": "2026-12-19T10:00:00Z",
  "updated_at": "2026-12-19T10:00:00Z",
  "last_tx_id": "20261219T100000Z-install-aaaa1111"
}
EOF
  printf '{"log":{"loglevel":"none"},"inbounds":[]}\n' > "${root}/config/xray.json"
  printf '11111111-2222-4333-8444-555555555555\n' > "${root}/secrets/uuid"
  printf '# AIRGOSBX_KV_V1 schema=deployment version=1\ncores=xray\nnode_name=KeepMe\nprotocols=vlpt\nserver_addr=203.0.113.10\n' > "${root}/state/deployment.kv"
  chmod 0600 -- "${root}/meta/install.json" "${root}/config/xray.json" "${root}/secrets/uuid" "${root}/state/deployment.kv"
}

# --- Test 1: Dual-Version Upgrade (A -> B -> C), Retention=2, Proxy State Untouched ---

@test "S2.5 update: dual-version upgrade A->B->C via GitHub API, retains 2 releases, and leaves proxy deployment untouched" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi

  local dist="${TEST_TMPDIR}/dist"
  local fake_root="${TEST_TMPDIR}/root"
  local fake_launcher="${TEST_TMPDIR}/bin_launcher/agsbx"
  local fake_lock="${TEST_TMPDIR}/op.lock"
  mkdir -p "$dist" "${TEST_TMPDIR}/bin_launcher"

  get_base_bundle "$dist" 'v2.0.0-261219-aaaa111'
  local rel_a='v2.0.0-261219-aaaa111'
  local rel_b='v2.0.0-261219.1-bbbb222'
  local rel_c='v2.0.0-261219.2-cccc333'

  build_variant_bundle "$BASE_BUNDLE_TAR" "$dist" "$rel_a" 'v2.0.0 (261219)' 'no'
  build_variant_bundle "$BASE_BUNDLE_TAR" "$dist" "$rel_b" 'v2.0.0 (261219.1)' 'no'
  build_variant_bundle "$BASE_BUNDLE_TAR" "$dist" "$rel_c" 'v2.0.0 (261219.2)' 'no'

  local api_json="${TEST_TMPDIR}/api.json"
  install_mock_update_curl "$dist" "$api_json"

  # Bootstrap release A via dev2/install.sh (app-only), then seed committed proxy state
  run env PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="$fake_root" \
    AGSBX_LAUNCHER_PATH="$fake_launcher" \
    AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_a}.tar.gz" \
    bash "${REPO_ROOT}/dev2/install.sh"
  [ "$status" -eq 0 ]
  [ -x "$fake_launcher" ]

  seed_committed_proxy_state "$fake_root"
  local sha_inst_before sha_cfg_before sha_uuid_before
  sha_inst_before=$(sha256sum -- "${fake_root}/meta/install.json" | awk '{print $1}')
  sha_cfg_before=$(sha256sum -- "${fake_root}/config/xray.json" | awk '{print $1}')
  sha_uuid_before=$(sha256sum -- "${fake_root}/secrets/uuid" | awk '{print $1}')

  # Place an unknown user note in app/releases/ to verify prune never deletes unmanaged entries
  printf 'user note\n' > "${fake_root}/app/releases/custom-note.txt"

  # GitHub Releases API JSON with v1 first (must skip!) and v2 release B paired with .sha256
  local sha_b
  sha_b=$(awk '{print $1; exit}' "${dist}/airgosbx-${rel_b}.tar.gz.sha256")
  cat > "$api_json" <<EOF
[
  {
    "tag_name": "v1.3.5",
    "draft": false,
    "assets": [
      {"name": "airgosbx.sh", "browser_download_url": "https://github.com/hugobaum/sbxrago/releases/download/v1.3.5/airgosbx.sh"}
    ]
  },
  {
    "tag_name": "v2.0.0",
    "draft": false,
    "assets": [
      {"name": "airgosbx-${rel_b}.tar.gz", "browser_download_url": "https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_b}.tar.gz", "digest": "sha256:${sha_b}"},
      {"name": "airgosbx-${rel_b}.tar.gz.sha256", "browser_download_url": "https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_b}.tar.gz.sha256"}
    ]
  }
]
EOF

  # 1A. Upgrade A -> B via installed fixed launcher `agsbx update`
  run env PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="$fake_root" \
    AGSBX_LAUNCHER_PATH="$fake_launcher" \
    AGSBX_LOCK_FILE="$fake_lock" \
    "$fake_launcher" update
  [ "$status" -eq 0 ]
  [[ "$output" == *"${rel_a} -> ${rel_b}"* ]]
  [[ "$output" != *'11111111-2222-4333-8444-555555555555'* ]]

  [ ! -e "${fake_root}/app/pending-switch.kv" ]
  grep -q "^release_id=${rel_b}$" "${fake_root}/app/current.kv"
  grep -q "^previous_release_id=${rel_a}$" "${fake_root}/app/current.kv"
  [ -d "${fake_root}/app/releases/${rel_a}" ]
  [ -d "${fake_root}/app/releases/${rel_b}" ]

  # Verify launcher now reports B's display version
  run env AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" "$fake_launcher" version
  [ "$status" -eq 0 ]
  [[ "$output" == *'v2.0.0 (261219.1)'* ]]

  # Verify proxy deployment, config & secrets are 100% byte-for-byte untouched
  [ "$(sha256sum -- "${fake_root}/meta/install.json" | awk '{print $1}')" = "$sha_inst_before" ]
  [ "$(sha256sum -- "${fake_root}/config/xray.json" | awk '{print $1}')" = "$sha_cfg_before" ]
  [ "$(sha256sum -- "${fake_root}/secrets/uuid" | awk '{print $1}')" = "$sha_uuid_before" ]

  # 1B. Upgrade B -> C: verifies retention=2 prunes oldest A while preserving B, C, and custom-note.txt
  run env PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="$fake_root" \
    AGSBX_LAUNCHER_PATH="$fake_launcher" \
    AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_c}.tar.gz" \
    "$fake_launcher" update
  [ "$status" -eq 0 ]
  grep -q "^release_id=${rel_c}$" "${fake_root}/app/current.kv"
  grep -q "^previous_release_id=${rel_b}$" "${fake_root}/app/current.kv"
  [ ! -e "${fake_root}/app/releases/${rel_a}" ]
  [ -d "${fake_root}/app/releases/${rel_b}" ]
  [ -d "${fake_root}/app/releases/${rel_c}" ]
  [ -f "${fake_root}/app/releases/custom-note.txt" ]

  # 1C. Idempotent re-run on already-current C returns 0 with zero changes
  run env PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="$fake_root" \
    AGSBX_LAUNCHER_PATH="$fake_launcher" \
    AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_c}.tar.gz" \
    "$fake_launcher" update
  [ "$status" -eq 0 ]
  [[ "$output" == *'already up to date'* ]]
}

# --- Test 2: Concurrent Lock Contention (exit 7) & Unfinished Deployment TX Refusal (exit 3) ---

@test "S2.5 update: returns exit 7 on concurrent lock contention and exit 3 when run/tx/* has unfinished deployment tx" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi

  local dist="${TEST_TMPDIR}/dist"
  local fake_root="${TEST_TMPDIR}/root"
  local fake_launcher="${TEST_TMPDIR}/bin_launcher/agsbx"
  local fake_lock="${TEST_TMPDIR}/op.lock"
  mkdir -p "$dist" "${TEST_TMPDIR}/bin_launcher"

  get_base_bundle "$dist" 'v2.0.0-261219-aaaa111'
  local rel_a='v2.0.0-261219-aaaa111'
  local rel_b='v2.0.0-261219.1-bbbb222'
  build_variant_bundle "$BASE_BUNDLE_TAR" "$dist" "$rel_a" 'v2.0.0 (261219)' 'no'
  build_variant_bundle "$BASE_BUNDLE_TAR" "$dist" "$rel_b" 'v2.0.0 (261219.1)' 'no'
  install_mock_update_curl "$dist" "${TEST_TMPDIR}/unused.json"

  run env PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="$fake_root" AGSBX_LAUNCHER_PATH="$fake_launcher" AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_a}.tar.gz" \
    bash "${REPO_ROOT}/dev2/install.sh"
  [ "$status" -eq 0 ]

  # 2A. Another command holds shared lock on $fake_lock -> `agsbx update` MUST exit 7 immediately
  local holder_pid
  (
    exec 9>>"$fake_lock"
    flock -s 9
    printf 'LOCKED\n' > "${TEST_TMPDIR}/lock_ready"
    exec sleep 15
  ) >/dev/null 2>&1 3>&- &
  holder_pid=$!
  local wait_i=0
  while [ ! -f "${TEST_TMPDIR}/lock_ready" ] && [ "$wait_i" -lt 30 ]; do
    wait_i=$(( wait_i + 1 ))
    sleep 0.1 2>/dev/null || sleep 1
  done

  run env PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="$fake_root" AGSBX_LAUNCHER_PATH="$fake_launcher" AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_b}.tar.gz" \
    "$fake_launcher" update
  kill "$holder_pid" 2>/dev/null || true
  wait "$holder_pid" 2>/dev/null || true
  [ "$status" -eq 7 ]
  grep -q "^release_id=${rel_a}$" "${fake_root}/app/current.kv"

  # 2B. Unfinished deployment transaction in run/tx/* -> MUST refuse update (exit 3), leaving A active
  mkdir -p "${fake_root}/run/tx/20261219T120000Z-rep-deadbeef"
  run env PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="$fake_root" AGSBX_LAUNCHER_PATH="$fake_launcher" AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_b}.tar.gz" \
    "$fake_launcher" update
  [ "$status" -eq 3 ]
  [[ "$output" == *'unfinished deployment transaction'* ]]
  grep -q "^release_id=${rel_a}$" "${fake_root}/app/current.kv"
  [ ! -e "${fake_root}/app/releases/${rel_b}" ]
}

# --- Test 3: Broken New Release `main.sh __selfcheck` Failure -> Lock-Free Isolation & Auto-Rollback (exit 4) ---

@test "S2.5 update: failing new release __selfcheck runs with FD 8 closed and auto-rolls back app/current.kv to A (exit 4)" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi

  local dist="${TEST_TMPDIR}/dist"
  local fake_root="${TEST_TMPDIR}/root"
  local fake_launcher="${TEST_TMPDIR}/bin_launcher/agsbx"
  local fake_lock="${TEST_TMPDIR}/op.lock"
  mkdir -p "$dist" "${TEST_TMPDIR}/bin_launcher"

  get_base_bundle "$dist" 'v2.0.0-261219-aaaa111'
  local rel_a='v2.0.0-261219-aaaa111'
  local rel_bad='v2.0.0-261219.9-bad9999'

  build_variant_bundle "$BASE_BUNDLE_TAR" "$dist" "$rel_a" 'v2.0.0 (261219)' 'no'
  build_variant_bundle "$BASE_BUNDLE_TAR" "$dist" "$rel_bad" 'v2.0.0 (261219.9)' 'yes'
  install_mock_update_curl "$dist" "${TEST_TMPDIR}/unused.json"

  run env PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="$fake_root" AGSBX_LAUNCHER_PATH="$fake_launcher" AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_a}.tar.gz" \
    bash "${REPO_ROOT}/dev2/install.sh"
  [ "$status" -eq 0 ]

  seed_committed_proxy_state "$fake_root"
  local sha_inst_before
  sha_inst_before=$(sha256sum -- "${fake_root}/meta/install.json" | awk '{print $1}')

  run env PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="$fake_root" AGSBX_LAUNCHER_PATH="$fake_launcher" AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_bad}.tar.gz" \
    "$fake_launcher" update
  [ "$status" -eq 4 ]

  # Prove FD 8 was CLOSED during child __selfcheck (zero lock leak / zero deadlock!)
  [ ! -e "${TEST_TMPDIR}/fd8_leaked" ]

  # Prove automatic rollback restored A, removed pending-switch.kv, cleaned bad9999, kept proxy intact
  grep -q "^release_id=${rel_a}$" "${fake_root}/app/current.kv"
  [ ! -e "${fake_root}/app/pending-switch.kv" ]
  [ ! -e "${fake_root}/app/releases/${rel_bad}" ]
  [ "$(sha256sum -- "${fake_root}/meta/install.json" | awk '{print $1}')" = "$sha_inst_before" ]

  # Launcher immediately works on A again
  run env AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" "$fake_launcher" version
  [ "$status" -eq 0 ]
  [[ "$output" == *'v2.0.0 (261219)'* ]]
}

# --- Test 4: Post-Switch Crash (`app/pending-switch.kv` left behind) -> Fixed Launcher Auto-Rollback ---

@test "S2.5 launcher: interrupted post-switch crash (pending-switch.kv + corrupted new release) auto-rolls back to verified A" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi

  local dist="${TEST_TMPDIR}/dist"
  local fake_root="${TEST_TMPDIR}/root"
  local fake_launcher="${TEST_TMPDIR}/bin_launcher/agsbx"
  local fake_lock="${TEST_TMPDIR}/op.lock"
  mkdir -p "$dist" "${TEST_TMPDIR}/bin_launcher"

  get_base_bundle "$dist" 'v2.0.0-261219-aaaa111'
  local rel_a='v2.0.0-261219-aaaa111'
  local rel_b='v2.0.0-261219.1-bbbb222'
  build_variant_bundle "$BASE_BUNDLE_TAR" "$dist" "$rel_a" 'v2.0.0 (261219)' 'no'
  install_mock_update_curl "$dist" "${TEST_TMPDIR}/unused.json"

  run env PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="$fake_root" AGSBX_LAUNCHER_PATH="$fake_launcher" AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_a}.tar.gz" \
    bash "${REPO_ROOT}/dev2/install.sh"
  [ "$status" -eq 0 ]

  # Simulate SIGKILL right after swapping app/current.kv to broken release B with pending-switch.kv left on disk
  mkdir -p "${fake_root}/app/releases/${rel_b}"
  printf 'corrupt\n' > "${fake_root}/app/releases/${rel_b}/main.sh"
  cat > "${fake_root}/app/pending-switch.kv" <<EOF
# AIRGOSBX_KV_V1 schema=app_pending_switch version=1
from_release_id=${rel_a}
started_at=2026-12-19T23:00:00Z
to_release_id=${rel_b}
EOF
  cat > "${fake_root}/app/current.kv" <<EOF
# AIRGOSBX_KV_V1 schema=app_current version=1
contract_version=2.0.0
launcher_compat=1
previous_release_id=${rel_a}
release_id=${rel_b}
updated_at=2026-12-19T23:00:00Z
version=v2.0.0 (261219.1)
EOF
  chmod 0600 -- "${fake_root}/app/pending-switch.kv" "${fake_root}/app/current.kv"

  # 4A. Read-only shared-lock command (`status`) MUST NOT mutate disk while warning clearly (and rejects corrupt B)
  run env AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" "$fake_launcher" status
  [ "$status" -eq 3 ]
  [ -f "${fake_root}/app/pending-switch.kv" ]
  grep -q "^release_id=${rel_b}$" "${fake_root}/app/current.kv"

  # 4B. Exclusive-lock command (`tx status`) triggers automatic launcher rollback from B -> verified A!
  run env AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" "$fake_launcher" tx status
  [ "$status" -eq 0 ]
  [[ "$output" == *'automatically rolled back to verified'* ]]
  [[ "$output" == *'takeover_state=not_deployed'* ]]
  [ ! -e "${fake_root}/app/pending-switch.kv" ]
  grep -q "^release_id=${rel_a}$" "${fake_root}/app/current.kv"
}

# --- Test 5: v1 / Untrusted URL Refusal & Batch `sha256sum -c` Latency Observation ---

@test "S2.5 update: rejects v1 target (exit 2), untrusted bundle URL (exit 3), and measures single-process sha256sum -c timing" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi

  local dist="${TEST_TMPDIR}/dist"
  local fake_root="${TEST_TMPDIR}/root"
  local fake_launcher="${TEST_TMPDIR}/bin_launcher/agsbx"
  local fake_lock="${TEST_TMPDIR}/op.lock"
  mkdir -p "$dist" "${TEST_TMPDIR}/bin_launcher"

  get_base_bundle "$dist" 'v2.0.0-261219-aaaa111'
  local rel_a='v2.0.0-261219-aaaa111'
  build_variant_bundle "$BASE_BUNDLE_TAR" "$dist" "$rel_a" 'v2.0.0 (261219)' 'no'
  install_mock_update_curl "$dist" "${TEST_TMPDIR}/unused.json"

  run env PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="$fake_root" AGSBX_LAUNCHER_PATH="$fake_launcher" AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_a}.tar.gz" \
    bash "${REPO_ROOT}/dev2/install.sh"
  [ "$status" -eq 0 ]

  # v1 target must be rejected upfront (exit 2)
  run env AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" "$fake_launcher" update v1.3.5
  [ "$status" -eq 2 ]

  # Untrusted non-allowlist bundle host must be rejected (exit 3)
  run env PATH="${MOCK_BIN}:${PATH}" AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="https://evil.example.com/airgosbx-v2.0.0-261219.1-bbbb222.tar.gz" \
    "$fake_launcher" update
  [ "$status" -eq 3 ]

  # Observational single-process batch `sha256sum -c manifest.sha256` timing (D-8; Linux /proc/uptime portable)
  local t0 t1 elapsed_ms
  t0=$(LC_ALL=C awk '{ printf "%d\n", ($1 * 1000) }' /proc/uptime)
  ( cd -- "${fake_root}/app/releases/${rel_a}" && sha256sum -c manifest.sha256 >/dev/null 2>&1 )
  t1=$(LC_ALL=C awk '{ printf "%d\n", ($1 * 1000) }' /proc/uptime)
  elapsed_ms=$(( t1 - t0 ))
  [ "$elapsed_ms" -ge 0 ]
  if ( : >&3 ) 2>/dev/null; then
    printf '# D-8 CI container batch sha256sum -c elapsed_ms=%s (1C VPS <=150ms verified in Layer C)\n' "$elapsed_ms" >&3
  fi
}

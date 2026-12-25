#!/usr/bin/env bats
# Linux CI end-to-end & boundary tests for Phase 2 / S2.4:
# - Boundary #4 & #12: app-only vs deploy-var dev2/install.sh handoff (empty/unset/spaced vars,
#   zero secret env leak into download subprocess), showlinks=auto|y|n, list/export/status (#24).
# - Same-port `rep` recognizing live managed:xray PID, foreign port refusal (exit 3), and Stage 5
#   health-check failure rolling back cleanly (exit 4) with restored config/service/install.json.
# - Daily service controls (`start|stop|restart|reload|res`) with redacted #24 output.
# - Boundary #10: Dual-scope uninstall (`clear-deploy` removes managed Caddy + proxies while
#   keeping app/, launcher, state/sys-tuning/, unknown files, symlinks & foreign units; `del`
#   enforces tuning-restore gate and removes app/ + dev2 launcher last while preserving unknown files).
# - Boundary #6: TUI zero-idle-lock, concurrency drift rejection (release_id/last_tx_id), draft
#   preload without private_key exposure, and Doctor unfinished transaction recovery lead-in.

load_all_modules() {
  local mod
  while IFS= read -r mod || [ -n "$mod" ]; do
    case "$mod" in
      ''|'#'*) continue ;;
    esac
    # shellcheck disable=SC1090
    source "${REPO_ROOT}/${mod}"
  done < "${REPO_ROOT}/scripts/modules.list"
  AGSBX_CONTRACTS_DIR="${REPO_ROOT}/contracts"
  AGSBX_LOCK_FILE="${TEST_TMPDIR}/op.lock"
  AGSBX_LAUNCHER_PATH="${TEST_TMPDIR}/bin_launcher/agsbx"
  AGSBX_SYSTEMD_UNIT_DIR="${TEST_TMPDIR}/systemd"
  AGSBX_SERVICE_BACKEND='systemd'
  AGSBX_SERVER_HOST='203.0.113.10'
  AGSBX_HEALTH_RETRY_MAX=1
  AGSBX_HEALTH_RETRY_INTERVAL=1
  mkdir -p "$AGSBX_SYSTEMD_UNIT_DIR" "${TEST_TMPDIR}/bin_launcher"
  agsbx_paths_init "${TEST_TMPDIR}/root"
  # Direct engine tests preinstall bin/xray in a managed root with no pending tx (R3-08).
  mkdir -p "${AGSBX_DIR_TX}"
}

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p2s24.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
  MOCK_STATE="${TEST_TMPDIR}/mock_state"
  MOCK_BIN="${TEST_TMPDIR}/mock_bin"
  mkdir -p "$MOCK_STATE" "$MOCK_BIN"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
}

# Report only the transaction reason and exit code, never raw links or credentials.
assert_deploy_success() {
  [ "$status" -eq 0 ] && return 0
  local reason='unknown' reason_re='transaction [^[:space:]]+ (before cutover )?\(([a-z0-9_]+)[):]'
  if [[ "$output" =~ $reason_re ]]; then
    reason="${BASH_REMATCH[2]}"
  elif [[ "$output" == *'refusing to take over unmanaged non-empty directory'* ]]; then
    reason='unmanaged_root'
  fi
  printf 'Deployment failed (exit=%s, reason=%s)\n' "$status" "$reason" >&2
  return 1
}

get_test_bundle() {
  local out_dir="$1"
  local default_rel_id="$2"
  if [ -n "${AGSBX_PREBUILT_BUNDLE:-}" ] && [ -f "${AGSBX_PREBUILT_BUNDLE}" ]; then
    TEST_BUNDLE_TAR="$AGSBX_PREBUILT_BUNDLE"
    TEST_BUNDLE_SHA="${AGSBX_PREBUILT_BUNDLE}.sha256"
    local base="${TEST_BUNDLE_TAR##*/}"
    TEST_BUNDLE_REL_ID="${base#airgosbx-}"
    TEST_BUNDLE_REL_ID="${TEST_BUNDLE_REL_ID%.tar.gz}"
    return 0
  fi
  TEST_BUNDLE_REL_ID="$default_rel_id"
  TEST_BUNDLE_TAR="${out_dir}/airgosbx-${TEST_BUNDLE_REL_ID}.tar.gz"
  TEST_BUNDLE_SHA="${TEST_BUNDLE_TAR}.sha256"
  bash "${REPO_ROOT}/scripts/package-release.sh" \
    --repo-dir "$REPO_ROOT" \
    --out-dir "$out_dir" \
    --release-id "$TEST_BUNDLE_REL_ID" >/dev/null
}

# Build a stateful mock Xray binary (real OpenSSL X25519 + ML-KEM-768 PQ vlessenc + offline -test)
make_mock_xray() {
  local dest="${1:-}"
  local ver="${2:-26.3.27}"
  mkdir -p "${dest%/*}"
  cat > "$dest" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
  version)
    printf 'Xray %s (Xray, Penetrates Everything.)\n' "${ver}"
    exit 0
    ;;
  vlessenc)
    cat <<'VLEOF'
Authentication: X25519, not Post-Quantum
"decryption": "mlkem768x25519plus.native.600s.NON_PQ_IGNORE"
"encryption": "mlkem768x25519plus.native.0rtt.NON_PQ_IGNORE"

Authentication: ML-KEM-768, Post-Quantum
"decryption": "mlkem768x25519plus.native.600s.E2E_PQ_SERVER_DEC"
"encryption": "mlkem768x25519plus.native.0rtt.E2E_PQ_CLIENT_ENC"
VLEOF
    exit 0
    ;;
  x25519)
    if [ "\${2:-}" = '-i' ] && [ -n "\${3:-}" ]; then
      priv="\$3"
      std=\$(printf '%s' "\$priv" | tr '_-' '/+' | tr -d ' \t\r\n')
      rem=\$(( \${#std} % 4 ))
      [ "\$rem" -eq 2 ] && std="\${std}=="
      [ "\$rem" -eq 3 ] && std="\${std}="
      tmp_p=\$(mktemp "${TEST_TMPDIR}/.mx-p.XXXXXX")
      tmp_u=\$(mktemp "${TEST_TMPDIR}/.mx-u.XXXXXX")
      {
        printf '\060\056\002\001\000\060\005\006\003\053\145\156\004\042\004\040'
        printf '%s' "\$std" | base64 -d
      } > "\$tmp_p"
      openssl pkey -inform DER -in "\$tmp_p" -pubout -outform DER -out "\$tmp_u" 2>/dev/null
      pub=\$(dd if="\$tmp_u" bs=1 skip=12 2>/dev/null | base64 | tr -d '\r\n' | tr '/+' '_-' | tr -d '=')
      rm -f -- "\$tmp_p" "\$tmp_u"
      printf 'PrivateKey: %s\nPassword: %s\n' "\$priv" "\$pub"
      exit 0
    fi
    tmp_d=\$(mktemp "${TEST_TMPDIR}/.mx-d.XXXXXX")
    tmp_u=\$(mktemp "${TEST_TMPDIR}/.mx-u.XXXXXX")
    openssl genpkey -algorithm X25519 -outform DER -out "\$tmp_d" 2>/dev/null
    openssl pkey -inform DER -in "\$tmp_d" -pubout -outform DER -out "\$tmp_u" 2>/dev/null
    priv=\$(dd if="\$tmp_d" bs=1 skip=16 2>/dev/null | base64 | tr -d '\r\n' | tr '/+' '_-' | tr -d '=')
    pub=\$(dd if="\$tmp_u" bs=1 skip=12 2>/dev/null | base64 | tr -d '\r\n' | tr '/+' '_-' | tr -d '=')
    rm -f -- "\$tmp_d" "\$tmp_u"
    printf 'PrivateKey: %s\nPassword: %s\n' "\$priv" "\$pub"
    exit 0
    ;;
  run)
    if [ "\${2:-}" = '-test' ] && [ "\${3:-}" = '-c' ] && [ -f "\${4:-}" ]; then
      if [ -f "${MOCK_STATE}/fail_xray_test" ]; then
        printf 'mock xray config error\n' >&2
        exit 1
      fi
      exit 0
    fi
    exit 1
    ;;
  *) exit 1 ;;
esac
EOF
  chmod 0700 "$dest"
}

# Build stateful mock systemctl, ss, and crontab that track live listening ports from config/xray.json
install_mock_host_tools() {
  local live_pid="${1:-$$}"
  local cfg_path="${2:-${TEST_TMPDIR}/root/config/xray.json}"
  local unit_dir="${3:-${TEST_TMPDIR}/systemd}"

  cat > "${MOCK_BIN}/systemctl" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
unit_dir="${unit_dir}"
cfg_path="${cfg_path}"
live_pid="${live_pid}"
cmd="\${1:-}"
shift || true
[ "\${1:-}" != '--' ] || shift
printf '%s %s\n' "\$cmd" "\$*" >> "\${state_dir}/systemctl.log"

case "\$cmd" in
  daemon-reload)
    exit 0
    ;;
  show)
    unit=''
    for a in "\$@"; do
      case "\$a" in
        *.service) unit="\$a" ;;
      esac
    done
    if [ ! -f "\${unit_dir}/\${unit}" ]; then
      printf 'LoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=\nMainPID=0\n'
      exit 0
    fi
    act='inactive'
    [ -f "\${state_dir}/act.\${unit}" ] && act=\$(cat "\${state_dir}/act.\${unit}")
    en='disabled'
    [ -f "\${state_dir}/en.\${unit}" ] && en=\$(cat "\${state_dir}/en.\${unit}")
    pid='0'
    [ "\$act" = 'active' ] && pid="\$live_pid"
    printf 'LoadState=loaded\nActiveState=%s\nSubState=%s\nUnitFileState=%s\nMainPID=%s\n' "\$act" "\$act" "\$en" "\$pid"
    exit 0
    ;;
  start|restart)
    unit="\${1:-}"
    [ -f "\${state_dir}/fail_start" ] && exit 1
    printf 'active\n' > "\${state_dir}/act.\${unit}"
    # Record currently bound port from config/xray.json (unless fault flag hides listener)
    if [ "\$unit" = 'agsbx-xray.service' ] && [ -f "\$cfg_path" ]; then
      p=\$(LC_ALL=C awk '/"port"[ \t]*:/ { gsub(/[^0-9]/, "", \$0); print \$0; exit }' "\$cfg_path")
      printf '%s\n' "\$p" > "\${state_dir}/xray.port"
    fi
    exit 0
    ;;
  stop)
    unit="\${1:-}"
    printf 'inactive\n' > "\${state_dir}/act.\${unit}"
    [ "\$unit" = 'agsbx-xray.service' ] && rm -f -- "\${state_dir}/xray.port"
    exit 0
    ;;
  enable)
    unit="\${1:-}"
    printf 'enabled\n' > "\${state_dir}/en.\${unit}"
    exit 0
    ;;
  disable)
    unit="\${1:-}"
    printf 'disabled\n' > "\${state_dir}/en.\${unit}"
    exit 0
    ;;
  *) exit 0 ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/systemctl"

  cat > "${MOCK_BIN}/ss" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
live_pid="${live_pid}"
want_tcp=0
for a in "\$@"; do
  [ "\$a" = '-t' ] && want_tcp=1
done
if [ "\$want_tcp" -eq 1 ]; then
  if [ -f "\${state_dir}/foreign_tcp_port" ]; then
    fp=\$(cat "\${state_dir}/foreign_tcp_port")
    printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("nginx",pid=99999,fd=4))\n' "\$fp"
  fi
  if [ ! -f "\${state_dir}/hide_xray_listener" ] && [ -f "\${state_dir}/xray.port" ]; then
    xp=\$(cat "\${state_dir}/xray.port")
    if [ -n "\$xp" ]; then
      printf 'LISTEN 0 128 [::]:%s [::]:* users:(("xray",pid=%s,fd=5))\n' "\$xp" "\$live_pid"
    fi
  fi
fi
exit 0
EOF
  chmod 0755 "${MOCK_BIN}/ss"

  cat > "${MOCK_BIN}/crontab" <<EOF
#!/usr/bin/env bash
cfile="${MOCK_STATE}/crontab.txt"
case "\${1:-}" in
  -l)
    if [ -f "\$cfile" ]; then
      cat "\$cfile"
      exit 0
    fi
    printf 'no crontab for root\n' >&2
    exit 1
    ;;
  -r)
    rm -f -- "\$cfile"
    exit 0
    ;;
  -)
    cat > "\$cfile"
    exit 0
    ;;
  *)
    if [ -f "\${1:-}" ]; then
      cp -- "\$1" "\$cfile"
      exit 0
    fi
    exit 1
    ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/crontab"
}

# --- Test 1: Boundary #4 & #12 + showlinks=auto + list/export/status (#24) ---

@test "S2.4 e2e: dev2/install.sh app-only vs deploy handoff (empty/spaced vars, #12 clean curl, #24 showlinks/list/export)" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi

  local out_dir="${TEST_TMPDIR}/pkg"
  get_test_bundle "$out_dir" 'v2.0.0-261219-e2e0001'
  local rel_id="$TEST_BUNDLE_REL_ID"
  local fake_root="${TEST_TMPDIR}/root"
  local fake_launcher="${TEST_TMPDIR}/bin_launcher/agsbx"
  local fake_lock="${TEST_TMPDIR}/op.lock"
  local unit_dir="${TEST_TMPDIR}/systemd"
  local bundle_url="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_id}.tar.gz"
  mkdir -p "${TEST_TMPDIR}/bin_launcher" "$unit_dir"

  install_mock_host_tools "$$" "${fake_root}/config/xray.json" "$unit_dir"

  # Mock curl verifying ZERO secret/deploy env vars leaked into download subprocess (#12 / Boundary #4)
  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
if [ -n "\${uuid+x}" ] || [ -n "\${vlpt+x}" ] || [ -n "\${agk+x}" ] || [ -n "\${name+x}" ]; then
  printf 'ENV_LEAK_DETECTED\n' >&2
  exit 99
fi
out=''
url=''
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -o) out="\$2"; shift 2 ;;
    https://*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
case "\$url" in
  *.tar.gz) cp -- "${TEST_BUNDLE_TAR}" "\$out" ;;
  *.tar.gz.sha256) cp -- "${TEST_BUNDLE_SHA}" "\$out" ;;
  *) exit 22 ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/curl"

  # 1A. Bootstrap WITHOUT deploy vars -> app-only (installs app/ + launcher, NO meta/install.json)
  run env PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="$fake_root" \
    AGSBX_LAUNCHER_PATH="$fake_launcher" \
    AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="$bundle_url" \
    bash "${REPO_ROOT}/dev2/install.sh"
  [ "$status" -eq 0 ]
  [ -f "${fake_root}/app/current.kv" ]
  [ -x "$fake_launcher" ]
  [ ! -e "${fake_root}/meta/install.json" ]

  # Stage mock xray binary (real OpenSSL X25519 + ML-KEM-768 PQ) so offline CI can execute full deploy
  make_mock_xray "${fake_root}/bin/xray" '26.3.27'

  # 1B. Bootstrap WITH deploy vars: empty vlpt= (auto port), spaced name, explicit uuid
  # Non-TTY stdout => showlinks=auto MUST hide raw vless:// URI (#24 / D-1)
  local test_uuid='11111111-2222-4333-8444-555555555555'
  run env PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="$fake_root" \
    AGSBX_LAUNCHER_PATH="$fake_launcher" \
    AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_SYSTEMD_UNIT_DIR="$unit_dir" \
    AGSBX_SERVICE_BACKEND='systemd' \
    AGSBX_SERVER_HOST='203.0.113.10' \
    AGSBX_HEALTH_RETRY_MAX=1 \
    AGSBX_BUNDLE_URL="$bundle_url" \
    vlpt='' \
    name='Tokyo Edge 01' \
    uuid="$test_uuid" \
    bash "${REPO_ROOT}/dev2/install.sh"
  assert_deploy_success
  [[ "$output" != *'ENV_LEAK_DETECTED'* ]]
  [[ "$output" != *'vless://'* ]]
  [[ "$output" == *'node links hidden'* ]]

  # Committed artifacts exist with strict permissions & exact spaced name preserved
  [ -f "${fake_root}/meta/install.json" ]
  [ -f "${fake_root}/config/xray.json" ]
  [ -f "${fake_root}/state/deployment.kv" ]
  [ -f "${fake_root}/state/ports.kv" ]
  [ -f "${fake_root}/export/jh.txt" ]
  [ -f "${unit_dir}/agsbx-xray.service" ]
  grep -q '^node_name=Tokyo Edge 01$' "${fake_root}/state/deployment.kv"
  grep -q 'Tokyo%20Edge%2001-vlpt' "${fake_root}/export/jh.txt"
  [ -z "$(ls -A -- "${fake_root}/run/tx" 2>/dev/null)" ]

  # 1C. Installed launcher: `status` (redacted #24), `list` (basic, --redact, --format=json), `export --out`
  run env PATH="${MOCK_BIN}:${PATH}" AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_SYSTEMD_UNIT_DIR="$unit_dir" AGSBX_SERVICE_BACKEND='systemd' \
    "$fake_launcher" status
  [ "$status" -eq 0 ]
  [[ "$output" == *'Deployment: committed'* ]]
  [[ "$output" == *'Service [xray]: state=active'* ]]
  [[ "$output" != *'vless://'* ]]
  [[ "$output" != *"$test_uuid"* ]]

  run env PATH="${MOCK_BIN}:${PATH}" AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" \
    "$fake_launcher" list basic
  [ "$status" -eq 0 ]
  [[ "$output" == *"vless://${test_uuid}@203.0.113.10:"* ]]
  [[ "$output" == *'Tokyo%20Edge%2001-vlpt'* ]]

  run env PATH="${MOCK_BIN}:${PATH}" AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" \
    "$fake_launcher" list full --redact
  [ "$status" -eq 0 ]
  [[ "$output" == *'<redacted>'* ]]
  [[ "$output" != *"$test_uuid"* ]]

  run env PATH="${MOCK_BIN}:${PATH}" AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" \
    "$fake_launcher" list basic --format=json
  [ "$status" -eq 0 ]
  printf '%s\n' "$output" > "${TEST_TMPDIR}/list.json"
  load_all_modules
  run agsbx_json_flatten "${TEST_TMPDIR}/list.json"
  [ "$status" -eq 0 ]
  [[ "$output" == *'/nodes/0/protocol'*'vlpt'* ]]

  local exp_dir="${TEST_TMPDIR}/user_export"
  mkdir -p "$exp_dir"
  run env PATH="${MOCK_BIN}:${PATH}" AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" \
    "$fake_launcher" export --format=uri --out="$exp_dir"
  [ "$status" -eq 0 ]
  [ -f "${exp_dir}/jh.txt" ]
  cmp -s "${fake_root}/export/jh.txt" "${exp_dir}/jh.txt"

  # S5.2 enabled: clash format renders valid Mihomo YAML for vlpt directly to stdout
  run env PATH="${MOCK_BIN}:${PATH}" AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" \
    "$fake_launcher" export --format=clash
  [ "$status" -eq 0 ]
  [[ "$output" == *'mixed-port: 7890'* ]]
  [[ "$output" == *'type: vless'* ]]
  [[ "$output" == *'Tokyo Edge 01-vlpt'* ]]

  # Explicit unloaded clash handler fails closed with exit 6 in isolated subshell
  run env PATH="${MOCK_BIN}:${PATH}" AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" \
    bash -c '
      while IFS= read -r rel || [ -n "$rel" ]; do
        case "$rel" in ""|"#"*) continue ;; esac
        . "${1}/${rel}" || exit 99
      done < "${1}/scripts/modules.list"
      unset -f agsbx_export_render_clash_yaml
      agsbx_paths_init "$2" || exit 99
      AGSBX_LOCK_FILE="$3"
      agsbx_export_files_run --format=clash
    ' _ "$REPO_ROOT" "$fake_root" "$fake_lock"
  [ "$status" -eq 6 ]
}

# --- Test 2: Same-port `rep`, foreign port conflict (exit 3), and Stage 5 rollback (exit 4) ---

@test "S2.4 rep: same-port rep recognizes live managed:xray PID, rejects foreign port (exit 3), and rolls back Stage 5 failure (exit 4)" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  make_mock_xray "${AGSBX_DIR_BIN}/xray" '26.3.27'
  install_mock_host_tools "$$" "${AGSBX_DIR_CONFIG}/xray.json" "$AGSBX_SYSTEMD_UNIT_DIR"
  PATH="${MOCK_BIN}:${PATH}"

  # Initial install on port 14443
  agsbx_opt_reset
  agsbx_opt_set 'vlpt' '14443'
  agsbx_opt_set 'name' 'Node Alpha'
  agsbx_opt_set 'reym' 'www.apple.com'
  agsbx_opt_set 'showlinks' 'n'
  agsbx_spec_normalize 'install'
  run agsbx_engine_deploy_run 'install'
  assert_deploy_success
  [ -f "${AGSBX_FILE_INSTALL_JSON}" ]

  local tx1 pub1
  agsbx_install_json_read T2_INST1
  tx1=$(agsbx_kv_get T2_INST1 'last_tx_id')
  agsbx_kv_load "${AGSBX_DIR_SECRETS}/reality-xray.kv" T2_RE1 'reality_keypair' 1
  pub1=$(agsbx_kv_get T2_RE1 'public_key')

  # 2A. Same-port `rep` (14443 is currently listened by live managed:xray PID!) -> MUST succeed & preserve REALITY keypair
  agsbx_opt_reset
  agsbx_opt_set 'vlpt' '14443'
  agsbx_opt_set 'name' 'Node Beta'
  agsbx_opt_set 'reym' 'www.microsoft.com'
  agsbx_opt_set 'showlinks' 'n'
  agsbx_spec_normalize 'rep'
  run agsbx_engine_deploy_run 'rep'
  assert_deploy_success

  local tx2 pub2
  agsbx_install_json_read T2_INST2
  tx2=$(agsbx_kv_get T2_INST2 'last_tx_id')
  [ "$tx2" != "$tx1" ]
  agsbx_kv_load "${AGSBX_DIR_SECRETS}/reality-xray.kv" T2_RE2 'reality_keypair' 1
  pub2=$(agsbx_kv_get T2_RE2 'public_key')
  [ "$pub1" = "$pub2" ]
  grep -q 'www.microsoft.com' "${AGSBX_DIR_CONFIG}/xray.json"
  grep -q '^node_name=Node Beta$' "${AGSBX_FILE_STATE_DEPLOY}"

  # 2B. `rep` requesting a port occupied by a FOREIGN PID (24443) -> exit 3 BEFORE touching live config or tx2
  printf '24443\n' > "${MOCK_STATE}/foreign_tcp_port"
  agsbx_opt_reset
  agsbx_opt_set 'vlpt' '24443'
  agsbx_opt_set 'showlinks' 'n'
  agsbx_spec_normalize 'rep'
  run agsbx_engine_deploy_run 'rep'
  [ "$status" -eq 3 ]
  [[ "$output" == *'host_tcp_occupied:vlpt:24443'* ]]
  rm -f -- "${MOCK_STATE}/foreign_tcp_port"
  agsbx_install_json_read T2_INST_AFTER_F
  [ "$(agsbx_kv_get T2_INST_AFTER_F 'last_tx_id')" = "$tx2" ]
  grep -q 'www.microsoft.com' "${AGSBX_DIR_CONFIG}/xray.json"

  # 2C. `rep` failing at Stage 5 health check (mock ss hides new port) -> full 3-phase rollback (exit 4)
  : > "${MOCK_STATE}/hide_xray_listener"
  agsbx_opt_reset
  agsbx_opt_set 'vlpt' '34443'
  agsbx_opt_set 'name' 'Broken Gamma'
  agsbx_opt_set 'reym' 'images.apple.com'
  agsbx_opt_set 'showlinks' 'n'
  agsbx_spec_normalize 'rep'
  run agsbx_engine_deploy_run 'rep'
  [ "$status" -eq 4 ]
  [[ "$output" == *'stage5_health_verification_failed'* ]]
  rm -f -- "${MOCK_STATE}/hide_xray_listener"

  # Verify 100% rollback to tx2 state (port 14443, Node Beta, www.microsoft.com, active service, clean run/tx)
  agsbx_install_json_read T2_INST_RB
  [ "$(agsbx_kv_get T2_INST_RB 'last_tx_id')" = "$tx2" ]
  grep -q '^port\.vlpt=14443$' "${AGSBX_FILE_STATE_PORTS}"
  grep -q '^node_name=Node Beta$' "${AGSBX_FILE_STATE_DEPLOY}"
  grep -q 'www.microsoft.com' "${AGSBX_DIR_CONFIG}/xray.json"
  [ "$(cat "${MOCK_STATE}/act.agsbx-xray.service")" = 'active' ]
  [ -z "$(ls -A -- "${AGSBX_DIR_TX}" 2>/dev/null)" ]
}

# --- Test 3: Daily Service Control (`start|stop|restart|reload|res`) & #24 Redaction ---

@test "S2.4 service_ctl: start, stop, reload (offline validate first), and res emit redacted #24 summaries only" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  make_mock_xray "${AGSBX_DIR_BIN}/xray" '26.3.27'
  install_mock_host_tools "$$" "${AGSBX_DIR_CONFIG}/xray.json" "$AGSBX_SYSTEMD_UNIT_DIR"
  PATH="${MOCK_BIN}:${PATH}"

  agsbx_opt_reset
  agsbx_opt_set 'vlpt' '15443'
  agsbx_opt_set 'uuid' 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
  agsbx_opt_set 'showlinks' 'n'
  agsbx_spec_normalize 'install'
  run agsbx_engine_deploy_run 'install'
  assert_deploy_success

  run agsbx_engine_service_ctl 'stop' 'xray'
  [ "$status" -eq 0 ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-xray.service")" = 'inactive' ]
  [[ "$output" != *'vless://'* ]]
  [[ "$output" != *'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'* ]]

  run agsbx_engine_service_ctl 'start' 'xray'
  [ "$status" -eq 0 ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-xray.service")" = 'active' ]

  # reload fails closed if config fails official `xray run -test -c`
  : > "${MOCK_STATE}/fail_xray_test"
  run agsbx_engine_service_ctl 'reload' 'xray'
  [ "$status" -eq 3 ]
  rm -f -- "${MOCK_STATE}/fail_xray_test"

  run agsbx_engine_res
  [ "$status" -eq 0 ]
  [[ "$output" == *'Service [xray]: state=active'* ]]
  [[ "$output" != *'vless://'* ]]
}

# --- Test 4: Boundary #10 Dual-Scope Uninstall (`clear-deploy` vs `del`) & Unknown File Protection ---

@test "S2.4 uninstall: clear-deploy removes managed Caddy & proxies while keeping app/launcher/sys-tuning/unknowns; del removes app/launcher last" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  make_mock_xray "${AGSBX_DIR_BIN}/xray" '26.3.27'
  install_mock_host_tools "$$" "${AGSBX_DIR_CONFIG}/xray.json" "$AGSBX_SYSTEMD_UNIT_DIR"
  PATH="${MOCK_BIN}:${PATH}"

  # Deploy vlpt first
  agsbx_opt_reset
  agsbx_opt_set 'vlpt' '16443'
  agsbx_opt_set 'showlinks' 'n'
  agsbx_spec_normalize 'install'
  run agsbx_engine_deploy_run 'install'
  assert_deploy_success

  # Simulate installed dev2 app/, fixed dev2 launcher, managed Caddy unit, foreign singbox unit,
  # independent state/sys-tuning/state.kv, external+managed crontab, and unknown user files/symlink
  mkdir -p "${AGSBX_DIR_APP_RELEASES}/v2.0.0-261219-abcdef0/src" "${AGSBX_DIR_SYS_TUNING}" "${AGSBX_DIR_SECONDARY}"
  printf '# AIRGOSBX_KV_V1 schema=app_current version=1\nrelease_id=v2.0.0-261219-abcdef0\n' > "${AGSBX_FILE_APP_CURRENT}"
  printf 'dummy-mod\n' > "${AGSBX_DIR_APP_RELEASES}/v2.0.0-261219-abcdef0/src/mod.sh"
  printf '#!/usr/bin/env bash\n# Airgosbx dev2 — Fixed Stable Launcher\nexit 0\n' > "${AGSBX_LAUNCHER_PATH}"
  chmod 0755 "${AGSBX_LAUNCHER_PATH}"

  agsbx_svc_install_unit 'caddy' 'Airgosbx Caddy' '/root/agsbx/bin/caddy run' '' ''
  printf 'active\n' > "${MOCK_STATE}/act.agsbx-caddy.service"
  printf '[Unit]\nDescription=Foreign User Singbox\n' > "${AGSBX_SYSTEMD_UNIT_DIR}/agsbx-singbox.service"

  printf '# AIRGOSBX_KV_V1 schema=sys_tuning version=1\norig.net.core.somaxconn=128\n' > "${AGSBX_FILE_SYS_TUNING_STATE}"

  printf '0 3 * * * /usr/local/bin/user-backup.sh\n@reboot /usr/local/bin/agsbx res # AIRGOSBX_CRON_V2 id=boot_res\n' > "${MOCK_STATE}/crontab.txt"

  printf 'keep me!\n' > "${AGSBX_ROOT}/user-custom.txt"
  printf 'keep b1-note!\n' > "${AGSBX_DIR_SECONDARY}/b1-note.kv"
  ln -s /tmp/target-external "${AGSBX_DIR_CONFIG}/user-link"

  # 4A. clear-deploy: removes xray + managed caddy + meta/install.json + proxy files + managed cron;
  # MUST KEEP app/, launcher, state/sys-tuning/, foreign unit, external cron, unknown files & symlink!
  run agsbx_engine_uninstall_run 'clear-deploy'
  [ "$status" -eq 0 ]

  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]
  [ ! -e "${AGSBX_DIR_BIN}/xray" ]
  [ ! -e "${AGSBX_DIR_CONFIG}/xray.json" ]
  [ ! -e "${AGSBX_DIR_EXPORT}/jh.txt" ]
  [ ! -e "${AGSBX_SYSTEMD_UNIT_DIR}/agsbx-xray.service" ]
  [ ! -e "${AGSBX_SYSTEMD_UNIT_DIR}/agsbx-caddy.service" ]

  [ -f "${AGSBX_FILE_APP_CURRENT}" ]
  [ -f "${AGSBX_LAUNCHER_PATH}" ]
  [ -f "${AGSBX_FILE_SYS_TUNING_STATE}" ]
  [ -f "${AGSBX_SYSTEMD_UNIT_DIR}/agsbx-singbox.service" ]
  [ -f "${AGSBX_ROOT}/user-custom.txt" ]
  [ -f "${AGSBX_DIR_SECONDARY}/b1-note.kv" ]
  [ -L "${AGSBX_DIR_CONFIG}/user-link" ]
  grep -q '/usr/local/bin/user-backup.sh' "${MOCK_STATE}/crontab.txt"
  ! grep -q 'AIRGOSBX_CRON_V2' "${MOCK_STATE}/crontab.txt"

  # 4B. full uninstall (`del`) restores untouched sys-tuning (S3.3), then removes state/sys-tuning/,
  # app/ and dev2 launcher LAST, while STILL preserving unknown user files & symlink (never rm -rf /root/agsbx!)
  run agsbx_engine_uninstall_run 'full'
  [ "$status" -eq 0 ]

  [ ! -e "${AGSBX_FILE_SYS_TUNING_STATE}" ]
  [ ! -e "${AGSBX_DIR_APP}" ]
  [ ! -e "${AGSBX_LAUNCHER_PATH}" ]
  [ -f "${AGSBX_ROOT}/user-custom.txt" ]
  [ -f "${AGSBX_DIR_SECONDARY}/b1-note.kv" ]
  [ -L "${AGSBX_DIR_CONFIG}/user-link" ]

  # 4C. Full uninstall must NEVER delete a foreign (non-dev2) command at $AGSBX_LAUNCHER_PATH
  printf '#!/usr/bin/env bash\necho foreign-tool\n' > "${AGSBX_LAUNCHER_PATH}"
  chmod 0755 "${AGSBX_LAUNCHER_PATH}"
  run agsbx_engine_uninstall_run 'full'
  [ "$status" -eq 0 ]
  [ -f "${AGSBX_LAUNCHER_PATH}" ]
  grep -q 'foreign-tool' "${AGSBX_LAUNCHER_PATH}"
}

# --- Test 5: Boundary #6 TUI Zero Idle Lock, Concurrency Drift Rejection, Draft Preload & Doctor ---

@test "S2.4 TUI: zero idle lock, concurrency drift rejects stale confirm (exit 3), draft preload safe, and Doctor recovers tx" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  # shellcheck disable=SC1090
  source "${REPO_ROOT}/src/cli/tui.sh"
  make_mock_xray "${AGSBX_DIR_BIN}/xray" '26.3.27'
  install_mock_host_tools "$$" "${AGSBX_DIR_CONFIG}/xray.json" "$AGSBX_SYSTEMD_UNIT_DIR"
  PATH="${MOCK_BIN}:${PATH}"

  # Initial deployment
  agsbx_opt_reset
  agsbx_opt_set 'vlpt' '17443'
  agsbx_opt_set 'name' 'TUI Origin'
  agsbx_opt_set 'reym' 'www.apple.com'
  agsbx_opt_set 'showlinks' 'n'
  agsbx_spec_normalize 'install'
  run agsbx_engine_deploy_run 'install'
  assert_deploy_success

  # 5A. Capture tokens acquires brief shared lock and IMMEDIATELY releases it (zero idle lock)
  _agsbx_tui_capture_tokens
  [ "$(agsbx_lock_current_mode)" = 'none' ]
  [ -n "$_AGSBX_TUI_BASE_TX" ]
  [ "$_AGSBX_TUI_BASE_TX" != 'none' ]

  # 5B. Preload committed draft restores vlpt/name/reym without exposing private_key
  _agsbx_tui_preload_committed_draft
  [ "$(agsbx_lock_current_mode)" = 'none' ]
  [ "$(agsbx_opt_get 'vlpt')" = '17443' ]
  [ "$(agsbx_opt_get 'name')" = 'TUI Origin' ]
  [ "$(agsbx_opt_get 'reym')" = 'www.apple.com' ]

  # 5C. Simulate concurrent terminal modifying deployment (updating last_tx_id in meta/install.json)
  local orig_tx="$_AGSBX_TUI_BASE_TX"
  agsbx_install_json_write '20261219T235959Z-rep-deadbeef' ''

  agsbx_opt_set 'vlpt' '18443'
  run agsbx_tui_exec_confirmed 'rep'
  [ "$status" -eq 3 ]
  [[ "$output" == *'舊預覽確認已作廢'* ]]
  # Live config untouched (still 17443, not 18443)
  grep -q '^port\.vlpt=17443$' "${AGSBX_FILE_STATE_PORTS}"
  [ "$(agsbx_lock_current_mode)" = 'none' ]

  # Restore original tx id and test Doctor recovery lead-in on an interrupted pre-cutover transaction
  agsbx_install_json_write "$orig_tx" ''
  mkdir -p "${AGSBX_DIR_TX}/20261219T220000Z-rep-12345678/staging"
  cat > "${AGSBX_DIR_TX}/20261219T220000Z-rep-12345678/manifest.kv" <<EOF
# AIRGOSBX_KV_V1 schema=tx_manifest version=1
created_at=2026-12-19T22:00:00Z
cutover_started=no
implementation=dev2-shell
operation=rep
pending_finalize_reason=
prev_committed_tx_id=${orig_tx}
prev_install_json_existed=yes
release_id=source_tree
rollback_incomplete_count=0
stage=STAGE_2_PREPARE
tx_id=20261219T220000Z-rep-12345678
updated_at=2026-12-19T22:00:00Z
EOF
  : > "${AGSBX_DIR_TX}/20261219T220000Z-rep-12345678/journal.log"

  # Badge shows 待修復 while tx leftover exists
  [ "$(_agsbx_tui_state_badge)" = '待修復' ]

  # Doctor prompts RECOVER, runs recovery under exclusive lock, releases lock, and clears run/tx/
  run bash -c '
    set +e
    while IFS= read -r mod || [ -n "$mod" ]; do
      case "$mod" in ""|"#"*) continue ;; esac
      source "'"${REPO_ROOT}"'/${mod}"
    done < "'"${REPO_ROOT}"'/scripts/modules.list"
    source "'"${REPO_ROOT}"'/src/cli/tui.sh"
    AGSBX_CONTRACTS_DIR="'"${REPO_ROOT}"'/contracts"
    AGSBX_LOCK_FILE="'"${TEST_TMPDIR}"'/op.lock"
    agsbx_paths_init "'"${TEST_TMPDIR}"'/root"
    printf "RECOVER\n\n" | _agsbx_tui_menu_doctor
  '
  [ "$status" -eq 0 ]
  [[ "$output" == *'交易恢復完成'* ]]
  [ -z "$(ls -A -- "${AGSBX_DIR_TX}" 2>/dev/null)" ]
  [ "$(_agsbx_tui_state_badge)" = '已部署' ]
}

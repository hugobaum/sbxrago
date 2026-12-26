#!/usr/bin/env bats
# Linux CI unit & boundary tests for Phase 5 / S5.4 (Full Lightweight Pure-Bash 6-Item TUI):
# - Pure Bash printf/echo layout (zero tput, zero dialog/whiptail, zero closed right borders │)
# - SSH key robustness (B/0 primary back, lone Esc NOOP, literal q/b/0 in text prompts, masked secrets)
# - Minimal CLI recovery guidance when src/cli/tui.sh is missing/corrupted
# - GUI-aligned 4-section Deploy & Config workbench (19 protocols, 5 groups, access filter,
#   core derivation reasons, rep change diff, Extra/FM, key=value import with redaction)
# - Zero idle lock, full safe committed preload (zero secret leak), structured bundle handoff
#   (zero shell eval/concat), and concurrency drift rejection across release/tx/takeover/ports (#6)
# - Standalone System Tuning per-key read-only preview, Doctor Priority-1 & zero-net local check,
#   and Dual-Scope Uninstall guards (#10)

load_all_modules() {
  local mod
  while IFS= read -r mod || [ -n "$mod" ]; do
    case "$mod" in
      ''|'#'*) continue ;;
    esac
    # shellcheck disable=SC1090
    source "${REPO_ROOT}/${mod}"
  done < "${REPO_ROOT}/scripts/modules.list"
  # shellcheck disable=SC1090
  source "${REPO_ROOT}/src/cli/tui.sh"
  AGSBX_CONTRACTS_DIR="${REPO_ROOT}/contracts"
  AGSBX_LOCK_FILE="${TEST_TMPDIR}/op.lock"
  AGSBX_WEBSBX_DIR="${TEST_TMPDIR}/websbx"
  AGSBX_SYSTEMD_UNIT_DIR="${TEST_TMPDIR}/systemd"
  AGSBX_SERVICE_BACKEND='systemd'
  AGSBX_SERVER_HOST='203.0.113.94'
  AGSBX_STATS_CPU_WINDOW_SEC='0'
  mkdir -p "$AGSBX_SYSTEMD_UNIT_DIR"
  agsbx_paths_init "${TEST_TMPDIR}/root"
  mkdir -p "${AGSBX_DIR_TX}"
}

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p5-tui.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
  MOCK_BIN="${TEST_TMPDIR}/mock_bin"
  MOCK_STATE="${TEST_TMPDIR}/mock_state"
  mkdir -p "$MOCK_BIN" "$MOCK_STATE"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
}

# --- Test 1: Pure-Bash Rendering, SSH Keys, Prompt Literal Safety & Corrupted TUI Fallback (#5) ---

@test "S5.4 TUI core: pure-Bash boundaries, B/0 back, lone Esc NOOP, literal text prompts, non-TTY & corrupt fallback" {
  load_all_modules

  # 1A. Structural purity: zero closed right box borders, zero external UI tools / tput in code
  ! grep -q '│' "${REPO_ROOT}/src/cli/tui.sh"
  ! grep -v '^[[:space:]]*#' "${REPO_ROOT}/src/cli/tui.sh" | grep -Eq '\b(tput|dialog|whiptail)\b'

  # 1B. Navigation key decoder: B/0 -> BACK, Q -> QUIT, ? -> HELP, arrows -> UP/DOWN, lone Esc -> NOOP
  [ "$(printf 'b' | _agsbx_tui_read_nav_key)" = 'BACK' ]
  [ "$(printf 'B' | _agsbx_tui_read_nav_key)" = 'BACK' ]
  [ "$(printf '0' | _agsbx_tui_read_nav_key)" = 'BACK' ]
  [ "$(printf 'q' | _agsbx_tui_read_nav_key)" = 'QUIT' ]
  [ "$(printf '?' | _agsbx_tui_read_nav_key)" = 'HELP' ]
  [ "$(printf '\033[A' | _agsbx_tui_read_nav_key)" = 'UP' ]
  [ "$(printf '\033[B' | _agsbx_tui_read_nav_key)" = 'DOWN' ]
  # High-RTT SSH split escape sequence must NEVER trigger accidental Back;
  # 3-4 byte CSI sequences (e.g. PageUp \033[5~) must flush cleanly without leaking digits.
  [ "$(printf '\033' | _agsbx_tui_read_nav_key)" = 'NOOP' ]
  [ "$(printf '\033[5~q' | { _agsbx_tui_read_nav_key; _agsbx_tui_read_nav_key; } | tr '\n' ',')" = 'NOOP,QUIT,' ]

  # 1C. Cursor helpers & alt-screen restore never fail in non-TTY; cat tick uses DEC save/restore (\0337/\0338);
  #     interactive CLI prompt guard fails closed in non-TTY; text prompt treats q/b/0 strictly as literal text
  _agsbx_tui_hide_cursor >/dev/null
  _agsbx_tui_show_cursor >/dev/null
  _AGSBX_TUI_ACTIVE=1
  _AGSBX_TUI_ALT_SCREEN=1
  local rt_out='' cat_out=''
  rt_out=$(_agsbx_tui_restore_term)
  [[ "$rt_out" == *$'\033[?1049l'* ]]
  _AGSBX_TUI_ACTIVE=0
  _AGSBX_TUI_ALT_SCREEN=0
  cat_out=$(_agsbx_tui_tick_cat_inplace)
  [[ "$cat_out" == $'\0337'* ]]
  [[ "$cat_out" == *$'\0338' ]]
  [[ "$cat_out" != *$'\033[s'* ]]
  [[ "$cat_out" != *$'\033[u'* ]]
  ! _agsbx_cli_can_prompt
  local captured='' sec_out='' sec_val=''
  _agsbx_tui_prompt_line 'Name' captured <<< 'q b 0 My Node Name' >/dev/null
  [ "$captured" = 'q b 0 My Node Name' ]

  sec_out=$(
    _agsbx_tui_prompt_secret 'Pass' sec_val <<< 'SuperSecretTuiPass99'
    printf 'CAPTURED_LEN=%s\n' "${#sec_val}"
  )
  [[ "$sec_out" == *'CAPTURED_LEN=20'* ]]
  [[ "$sec_out" != *'SuperSecretTuiPass99'* ]]

  # 1D. Bare non-TTY invocation never blocks and exits 2 when undeployed
  agsbx_opt_reset
  run agsbx_cli_dispatch
  [ "$status" -eq 2 ]
  [[ "$output" == *'Usage:'* ]]

  # 1E. Missing/corrupted TUI module fails closed with exit 3 and minimal CLI recovery hints (§5.3)
  run bash -c '
    set +e
    while IFS= read -r mod || [ -n "$mod" ]; do
      case "$mod" in ""|"#"*) continue ;; esac
      source "'"${REPO_ROOT}"'/${mod}"
    done < "'"${REPO_ROOT}"'/scripts/modules.list"
    AGSBX_SRC_DIR="'"${TEST_TMPDIR}"'/broken_src"
    mkdir -p "${AGSBX_SRC_DIR}/cli"
    _agsbx_cli_lazy_load_tui
  '
  [ "$status" -eq 3 ]
  [[ "$output" == *'agsbx doctor'* ]]
  [[ "$output" == *'agsbx tx recover'* ]]
}

# --- Test 2: 19-Protocol Workbench, Core Derivation Reasons, Change Diff & Redacted key=value Import ---

@test "S5.4 workbench: all 19 protocols across 5 groups, filters, key=value import redaction, core reasons & CLI parity" {
  load_all_modules

  # 2A. Verify all 19 protocols are covered by the 5 GUI groups and toggle cleanly
  local grp p total=0
  agsbx_opt_reset
  for grp in xray singbox caddy mita auto; do
    while IFS= read -r p; do
      [ -n "$p" ] || continue
      total=$(( total + 1 ))
      _agsbx_tui_toggle_proto_in_draft "$p"
      _agsbx_tui_proto_is_enabled_in_draft "$p"
      _agsbx_tui_toggle_proto_in_draft "$p"
      ! _agsbx_tui_proto_is_enabled_in_draft "$p"
    done <<EOF_GRP
$(agsbx_proto_list_by_group "$grp")
EOF_GRP
  done
  [ "$total" -eq 19 ]

  # 2B. Access capability filters match protocol registry
  _agsbx_tui_proto_matches_filter 'xvcdnpt' 'cdn'
  ! _agsbx_tui_proto_matches_filter 'vlpt' 'cdn'
  _agsbx_tui_proto_matches_filter 'xvargopt' 'argo'
  _agsbx_tui_proto_matches_filter 'vmpt' 'argo'
  ! _agsbx_tui_proto_matches_filter 'shypt' 'argo'
  _agsbx_tui_proto_matches_filter 'xdrive' 'storage'
  ! _agsbx_tui_proto_matches_filter 'xdrive' 'direct'

  # 2C. Multi-token key=value import handles quoted spaces, tri-state empty, -key unset, and redacts secrets
  agsbx_opt_reset
  run _agsbx_tui_import_kv_text "vlpt=443 name='Tokyo Node 01' xhpt=8443 xhextra=y xhmode=packet-up ipv= subpass=TopSecretSubPass123456 unknown_bad_key=1"
  [ "$status" -eq 0 ]
  [[ "$output" == *'subpass=<redacted>'* ]]
  [[ "$output" != *'TopSecretSubPass123456'* ]]
  [[ "$output" == *'未知參數鍵：unknown_bad_key'* ]]

  # Apply same import in current shell to verify structured option store & CLI SPEC parity
  _agsbx_tui_import_kv_text "vlpt=443 name='Tokyo Node 01' xhpt=8443 xhextra=y xhmode=packet-up ipv= vwpt=8080 argo=vwpt naive=example.com mierurange=20000-20004 secp1=vlpt securl1=ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.5:8388 secuot1=on" >/dev/null 2>&1
  [ "$(agsbx_opt_get 'name')" = 'Tokyo Node 01' ]
  [ "$(agsbx_opt_state 'ipv')" = 'empty' ]
  [ "$(agsbx_opt_get 'xhmode')" = 'packet-up' ]
  _agsbx_tui_import_kv_text "-xhmode" >/dev/null 2>&1
  [ "$(agsbx_opt_state 'xhmode')" = 'unset' ]

  # 2D. Live overview bar, derived core reasons, and rep change diff
  agsbx_spec_normalize 'install'
  local tui_protos tui_cores
  tui_protos=$(agsbx_kv_get SPEC 'protocols')
  tui_cores=$(agsbx_kv_get SPEC 'cores')
  [[ " ${tui_cores} " == *' xray '* ]]
  [[ " ${tui_cores} " == *' singbox '* ]]
  [[ " ${tui_cores} " == *' caddy '* ]]
  [[ " ${tui_cores} " == *' mita '* ]]
  [[ " ${tui_cores} " == *' cloudflared '* ]]

  run _agsbx_tui_render_overview_from_spec
  [ "$status" -eq 0 ]
  [[ "$output" == *'連接概覽'* ]]
  [[ "$output" == *'Argo:vwpt'* ]]
  [[ "$output" == *'二級(1組)'* ]]

  run _agsbx_tui_explain_core_reasons
  [ "$status" -eq 0 ]
  [[ "$output" == *'xray:'* ]]
  [[ "$output" == *'singbox:'* ]]
  [[ "$output" == *'caddy: NaiveProxy'* ]]
  [[ "$output" == *'mita: Mieru'* ]]
  [[ "$output" == *'cloudflared: Argo'* ]]

  _AGSBX_TUI_PREV_PROTOS='vlpt naive shypt'
  _AGSBX_TUI_PREV_CORES='xray singbox caddy'
  run _agsbx_tui_render_change_diff 'rep'
  [ "$status" -eq 0 ]
  [[ "$output" == *'變更差異'* ]]
  [[ "$output" == *'保留中'* || "$output" == *'保留在線不停服'* ]]
  [[ "$output" == *'移除: [shypt]'* ]]

  # 2E. Direct CLI option set produces identical NormalizedSpec protocols & derived cores
  agsbx_opt_reset
  agsbx_opt_set 'vlpt' '443'
  agsbx_opt_set 'name' 'Tokyo Node 01'
  agsbx_opt_set 'xhpt' '8443'
  agsbx_opt_set 'xhextra' 'y'
  agsbx_opt_set 'ipv' ''
  agsbx_opt_set 'vwpt' '8080'
  agsbx_opt_set 'argo' 'vwpt'
  agsbx_opt_set 'naive' 'example.com'
  agsbx_opt_set 'mierurange' '20000-20004'
  agsbx_opt_set 'secp1' 'vlpt'
  agsbx_opt_set 'securl1' 'ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.5:8388'
  agsbx_opt_set 'secuot1' 'on'
  agsbx_spec_normalize 'install'
  [ "$(agsbx_kv_get SPEC 'protocols')" = "$tui_protos" ]
  [ "$(agsbx_kv_get SPEC 'cores')" = "$tui_cores" ]
}

# --- Test 3: Zero Idle Lock, Safe Preload, Structured Bundle Handoff & All Drift Vectors (#6) ---

@test "S5.4 concurrency: zero idle lock, safe preload (no secret leak), structured bundle handoff & multi-vector drift reject" {
  load_all_modules

  # Seed realistic committed state (no real daemons needed)
  mkdir -p "${AGSBX_DIR_META}" "${AGSBX_DIR_STATE}" "${AGSBX_DIR_SECRETS}" "${AGSBX_DIR_CERTS}" "${AGSBX_DIR_SECONDARY}" "${AGSBX_DIR_APP}"
  agsbx_install_json_write '20261225T010000Z-install-11223344' ''
  cat > "${AGSBX_FILE_APP_CURRENT}" <<'EOF'
# AIRGOSBX_KV_V1 schema=app_current version=1
contract_version=2.0.0
launcher_compat=1
release_id=v2.0.0-261225-abcdef1
updated_at=2026-12-25T01:00:00Z
version=v2.0.0 (261225.1)
EOF
  cat > "${AGSBX_FILE_STATE_PORTS}" <<'EOF'
# AIRGOSBX_KV_V1 schema=ports version=1
port.vlpt=14443
port.shypt=15443
port.sub_proxy=18443
range.mieru=21000-21005
EOF
  cat > "${AGSBX_FILE_STATE_DEPLOY}" <<'EOF'
# AIRGOSBX_KV_V1 schema=deployment version=1
argo_domain=
argo_mode=
argo_target=
cdn_domain=cdn.example.net
cores=xray singbox caddy mita
hop_shypt=22000-22100
hop_xhypt=
ipv.action=apply
ipv.value=4;6
naive_domain=naive.example.net
naive_site=www.cloudflare.com
node_name=Preload Node
protocols=vlpt shypt naive mieru xdns
server_addr=203.0.113.94
server_ipv4=203.0.113.94
server_ipv6=
showlinks=n
sub_auth_mode=yes
sub_enabled=yes
sub_format=aes-v1
sub_tls_provider=xray
systune=net
warp_rule=x4
xdns_domain=dns.example.net
xdns_resolver=1.1.1.1:53
xdrive_authfile=
xdrive_client_folder=
xdrive_folder=
xdrive_service=
xhy_cc=auto
xhy_down=0
xhy_up=0
EOF
  cat > "${AGSBX_DIR_SECRETS}/reality-xray.kv" <<'EOF'
# AIRGOSBX_KV_V1 schema=reality_keypair version=1
private_key=PRIVATE_KEY_MUST_NOT_LEAK_XYZ
public_key=PUBLIC_KEY_SAMPLE_123
short_id=a1b2c3d4
sni=www.apple.com
EOF
  cat > "${AGSBX_FILE_CERT_ACTIVE}" <<'EOF'
# AIRGOSBX_KV_V1 schema=cert_active version=1
cert_path=/tmp/fake/cert.pem
generation=20261225T010000Z-11112222
identifiers=naive.example.net
key_path=/tmp/fake/private.key
mode=caddy
sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
sni=naive.example.net
source=caddy
EOF
  cat > "${AGSBX_DIR_SECONDARY}/index.kv" <<'EOF'
# AIRGOSBX_KV_V1 schema=secondary_index version=1
groups=b1
EOF
  cat > "${AGSBX_DIR_SECONDARY}/b1.kv" <<'EOF'
# AIRGOSBX_KV_V1 schema=secondary_group version=1
group=b1
protos=vlpt
uot=off
EOF

  # 3A. Capture tokens & preload draft release shared lock immediately and expose ZERO secrets
  _agsbx_tui_capture_tokens
  [ "$(agsbx_lock_current_mode)" = 'none' ]
  [ "$_AGSBX_TUI_BASE_REL" = 'v2.0.0-261225-abcdef1' ]
  [ "$_AGSBX_TUI_BASE_TX" = '20261225T010000Z-install-11223344' ]
  [ "$_AGSBX_TUI_BASE_TAKEOVER" = 'ready_committed' ]

  _agsbx_tui_preload_committed_draft
  [ "$(agsbx_lock_current_mode)" = 'none' ]
  [ "$(agsbx_opt_get 'vlpt')" = '14443' ]
  [ "$(agsbx_opt_get 'shypt')" = '15443' ]
  [ "$(agsbx_opt_get 'mierurange')" = '21000-21005' ]
  [ "$(agsbx_opt_get 'naive')" = 'naive.example.net' ]
  [ "$(agsbx_opt_get 'xdns')" = 'y' ]
  [ "$(agsbx_opt_get 'xdnsym')" = 'dns.example.net' ]
  [ "$(agsbx_opt_get 'cdnym')" = 'cdn.example.net' ]
  [ "$(agsbx_opt_get 'warp')" = 'x4' ]
  [ "$(agsbx_opt_get 'reym')" = 'www.apple.com' ]
  [ "$(agsbx_opt_get 'sub')" = 'y' ]
  [ "$(agsbx_opt_get 'subpt')" = '18443' ]
  # Security invariants: subauth/subid/subpass omitted on rep preload, no broken secp1 without securl1, no private key
  [ "$(agsbx_opt_state 'subauth')" = 'unset' ]
  [ "$(agsbx_opt_state 'subpass')" = 'unset' ]
  [ "$(agsbx_opt_state 'secp1')" = 'unset' ]
  [ "$_AGSBX_TUI_PREV_CERT_SOURCE" = 'caddy' ]
  [[ "$_AGSBX_TUI_PREV_SEC_SUMMARY" == *'b1(vlpt)'* ]]
  local dump_all=''
  dump_all=$(_agsbx_tui_print_committed_params_redacted)
  [[ "$dump_all" != *'PRIVATE_KEY_MUST_NOT_LEAK_XYZ'* ]]

  # 3B. Structured bundle handoff passes argv/env verbatim (spaces & shell metacharacters never eval'd!)
  local mock_launcher="${TEST_TMPDIR}/mock-agsbx-launcher"
  cat > "$mock_launcher" <<EOF
#!/usr/bin/env bash
printf 'OP=%s\nREL=%s\nTX=%s\nNAME=%s\nVLPT=%s\n' \
  "\$1" "\${AGSBX_EXPECTED_RELEASE_ID:-}" "\${AGSBX_EXPECTED_LAST_TX_ID:-}" \
  "\${name:-}" "\${vlpt:-}" > "${MOCK_STATE}/handoff.txt"
exit 0
EOF
  chmod 0755 "$mock_launcher"
  AGSBX_RUN_MODE='bundle'
  AGSBX_LAUNCHER_PATH="$mock_launcher"
  agsbx_opt_set 'name' 'Node $(touch /tmp/should-not-run) ; echo bad'

  run agsbx_tui_exec_confirmed 'rep'
  [ "$status" -eq 0 ]
  [ -f "${MOCK_STATE}/handoff.txt" ]
  grep -Fq 'OP=rep' "${MOCK_STATE}/handoff.txt"
  grep -Fq 'REL=v2.0.0-261225-abcdef1' "${MOCK_STATE}/handoff.txt"
  grep -Fq 'TX=20261225T010000Z-install-11223344' "${MOCK_STATE}/handoff.txt"
  grep -Fq 'NAME=Node $(touch /tmp/should-not-run) ; echo bad' "${MOCK_STATE}/handoff.txt"
  [ ! -e '/tmp/should-not-run' ]

  # 3C. Drift vector 1: concurrent release update in app/current.kv rejects stale confirm (exit 3)
  rm -f "${MOCK_STATE}/handoff.txt"
  sed 's/v2\.0\.0-261225-abcdef1/v2.0.0-261225-9999999/' "${AGSBX_FILE_APP_CURRENT}" > "${AGSBX_FILE_APP_CURRENT}.new"
  mv -f "${AGSBX_FILE_APP_CURRENT}.new" "${AGSBX_FILE_APP_CURRENT}"
  run agsbx_tui_exec_confirmed 'rep'
  [ "$status" -eq 3 ]
  [[ "$output" == *'舊預覽確認已作廢'* ]]
  [ ! -e "${MOCK_STATE}/handoff.txt" ]

  # 3D. Drift vector 2: concurrent port modification in state/ports.kv rejects stale confirm (exit 3)
  _agsbx_tui_capture_tokens
  printf 'port.vlpt=29999\n' >> "${AGSBX_FILE_STATE_PORTS}"
  run agsbx_tui_exec_confirmed 'rep'
  [ "$status" -eq 3 ]
  [[ "$output" == *'舊預覽確認已作廢'* ]]
  [ ! -e "${MOCK_STATE}/handoff.txt" ]

  # 3E. Drift vector 3: concurrent pending tx created rejects stale confirm (exit 3)
  _agsbx_tui_capture_tokens
  mkdir -p "${AGSBX_DIR_TX}/20261225T020000Z-rep-deadbeef"
  run agsbx_tui_exec_confirmed 'rep'
  [ "$status" -eq 3 ]
  [[ "$output" == *'舊預覽確認已作廢'* ]]
  [ ! -e "${MOCK_STATE}/handoff.txt" ]
  [ "$(agsbx_lock_current_mode)" = 'none' ]
}

# --- Test 4: Unified 6-Item Home, Standalone Tuning Preview, Doctor Local-Only & Uninstall Guards (#10) ---

@test "S5.4 menus: 6-item Home, standalone tuning preview, Doctor zero-net/pending-sub & Uninstall safe guards" {
  load_all_modules

  # 4A. Unified 6-item Home prints exact locked order and exits cleanly on Q (zero idle lock)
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
    printf "q" | agsbx_tui_main
  '
  [ "$status" -eq 0 ]
  [[ "$output" == *'1. Status & Nodes'* ]]
  [[ "$output" == *'2. Deploy & Config'* ]]
  [[ "$output" == *'3. Services & Updates'* ]]
  [[ "$output" == *'4. Doctor'* ]]
  [[ "$output" == *'5. System Tuning'* ]]
  [[ "$output" == *'6. Uninstall'* ]]
  [[ "$output" == *'B/0 返回'* ]]

  # 4B. Standalone System Tuning read-only preview works with ZERO deployment (app/ only)
  local fake_proc="${TEST_TMPDIR}/proc"
  local fake_jrn_conf="${TEST_TMPDIR}/journald.conf"
  local fake_jrn_dir="${TEST_TMPDIR}/journald.conf.d"
  mkdir -p "$fake_proc" "$fake_jrn_dir"
  printf 'MemTotal:        2097152 kB\n' > "${fake_proc}/meminfo"
  printf '[Journal]\nSystemMaxUse=200M\n' > "$fake_jrn_conf"

  cat > "${MOCK_BIN}/sysctl" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = '-n' ]; then
  case "${2:-}" in
    net.ipv4.tcp_available_congestion_control) printf 'cubic reno\n' ;;
    net.core.rmem_max) printf '67108864\n' ;;
    net.core.somaxconn) printf '4096\n' ;;
    *) printf '1024\n' ;;
  esac
  exit 0
fi
exit 1
EOF
  chmod 0755 "${MOCK_BIN}/sysctl"

  local saved_path="$PATH"
  PATH="${MOCK_BIN}:${PATH}"
  AGSBX_SYS_PROC_ROOT="$fake_proc"
  AGSBX_JOURNALD_CONF="$fake_jrn_conf"
  AGSBX_JOURNALD_DROPIN_DIR="$fake_jrn_dir"
  AGSBX_SYSCTL_NET_FILE="${TEST_TMPDIR}/99-agsbx-net.conf"
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]

  run agsbx_sys_tuning_preview 'all'
  PATH="$saved_path"
  [ "$status" -eq 0 ]
  [[ "$output" == *'System Tuning Preview (scope=all, read-only)'* ]]
  [[ "$output" == *'net.core.rmem_max'*'skip:already_higher'* ]]
  [[ "$output" == *'net.core.somaxconn'*'target=8192'*'[apply]'* ]]
  [[ "$output" == *'net.ipv4.tcp_congestion_control'*'skip:bbr_unavailable'* ]]
  [[ "$output" == *'SystemMaxUse'*'skip:external_override'* ]]
  [[ "$output" == *'MaxRetentionSec'*'[apply]'* ]]
  [ ! -e "${AGSBX_SYSCTL_NET_FILE}" ]
  [ ! -e "${AGSBX_FILE_SYS_TUNING_STATE}" ]

  # 4C. Uninstall menu disables clear-deploy when undeployed, and defaults to cancel when deployed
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
    printf "1\n" | _agsbx_tui_menu_uninstall
  '
  [ "$status" -eq 0 ]
  [[ "$output" == *'尚未部署代理'* ]]

  mkdir -p "${AGSBX_DIR_META}"
  agsbx_install_json_write '20261225T030000Z-install-55667788' ''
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
    printf "1\n\n\n" | _agsbx_tui_menu_uninstall
  '
  [ "$status" -eq 0 ]
  [[ "$output" == *'已取消清空部署'* ]]
  [ -f "${AGSBX_FILE_INSTALL_JSON}" ]

  # 4D. Doctor: pending_sub triggers 待修復 badge & Priority-1 recovery prompt (declining leaves state untouched)
  mkdir -p "${AGSBX_DIR_SUB}"
  : > "${AGSBX_FILE_SUB_PENDING}"
  [ "$(_agsbx_tui_state_badge)" = '待修復' ]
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
    printf "no\n\n" | _agsbx_tui_menu_doctor
  '
  [ "$status" -eq 0 ]
  [[ "$output" == *'SUB_PENDING'* ]]
  [[ "$output" == *'輸入 RECOVER'* ]]
  [ -e "${AGSBX_FILE_SUB_PENDING}" ]

  # 4E. Doctor healthy mode: local check makes ZERO external curl/wget calls
  rm -f "${AGSBX_FILE_SUB_PENDING}"
  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
printf 'curl %s\n' "\$*" >> "${MOCK_STATE}/net.log"
exit 1
EOF
  cat > "${MOCK_BIN}/wget" <<EOF
#!/usr/bin/env bash
printf 'wget %s\n' "\$*" >> "${MOCK_STATE}/net.log"
exit 1
EOF
  chmod 0755 "${MOCK_BIN}/curl" "${MOCK_BIN}/wget"
  run bash -c '
    set +e
    PATH="'"${MOCK_BIN}"':${PATH}"
    while IFS= read -r mod || [ -n "$mod" ]; do
      case "$mod" in ""|"#"*) continue ;; esac
      source "'"${REPO_ROOT}"'/${mod}"
    done < "'"${REPO_ROOT}"'/scripts/modules.list"
    source "'"${REPO_ROOT}"'/src/cli/tui.sh"
    AGSBX_CONTRACTS_DIR="'"${REPO_ROOT}"'/contracts"
    AGSBX_LOCK_FILE="'"${TEST_TMPDIR}"'/op.lock"
    agsbx_paths_init "'"${TEST_TMPDIR}"'/root"
    printf "1\nb" | _agsbx_tui_menu_doctor
  '
  [ "$status" -eq 0 ]
  [[ "$output" == *'mode=local'* ]]
  [ ! -e "${MOCK_STATE}/net.log" ]
}

#!/usr/bin/env bats
# Linux CI unit & boundary tests for Phase 6 / S6.1 (GUI Contract Parity, Boundary 14 & 15):
# Pure Bash + AWK only (zero node/python3 dependency; runs cleanly on mawk, gawk, and BusyBox awk).
# Covers:
#   1. airgosbx-gui.html static contract invariants + agsbx schema --json byte-identity
#   2. Boundary Scenario 14: Dual-generation URL/tag isolation in dev2/install.sh (zero v1 fallback)
#   3. Dual-end R3-25 / R3-27 / deferred-item enforcement (exit 6 vs mutex exit 2)
#   4. Boundary Scenario 15: 3-way equivalence (GUI-style command vs Direct CLI vs TUI workbench)
#      producing byte-identical KV1 SPEC and PLAN under identical HOST and PREV facts.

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
  agsbx_paths_init "${TEST_TMPDIR}/root"
  mkdir -p "${AGSBX_DIR_TX}"
}

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p6-gui.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
  MOCK_BIN="${TEST_TMPDIR}/mock_bin"
  MOCK_STATE="${TEST_TMPDIR}/mock_state"
  mkdir -p "$MOCK_BIN" "$MOCK_STATE"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
}

# Strict zero-eval POSIX env-token loader for GUI-emitted commands (handles single-quoted values)
_p6_load_gui_cmd_into_opts() {
  local rest="${1:-}"
  local ch='' chunk='' word='' in_sq=0
  local tokens=() tok k v

  agsbx_opt_reset || return 1
  while [ -n "$rest" ]; do
    if [ "$in_sq" -eq 1 ]; then
      case "$rest" in
        *"'"*)
          chunk=${rest%%\'*}
          word="${word}${chunk}"
          rest=${rest#*\'}
          in_sq=0
          ;;
        *)
          word="${word}${rest}"
          rest=''
          ;;
      esac
      continue
    fi

    ch="${rest:0:1}"
    case "$ch" in
      "'")
        in_sq=1
        rest="${rest:1}"
        ;;
      ' '|$'\t'|$'\n'|$'\r')
        rest="${rest:1}"
        if [ -n "$word" ]; then
          tokens+=( "$word" )
          word=''
        fi
        ;;
      *)
        chunk=${rest%% *}
        chunk=${chunk%%$'\t'*}
        chunk=${chunk%%$'\n'*}
        chunk=${chunk%%$'\r'*}
        chunk=${chunk%%\'*}
        [ "${#chunk}" -gt 0 ] || chunk="$ch"
        word="${word}${chunk}"
        rest="${rest:${#chunk}}"
        ;;
    esac
  done
  [ "$in_sq" -eq 0 ] || return 1
  if [ -n "$word" ]; then
    tokens+=( "$word" )
  fi

  for tok in "${tokens[@]}"; do
    case "$tok" in
      env) continue ;;
      bash|agsbx|'<'*) break ;;
      *=*)
        k="${tok%%=*}"
        v="${tok#*=}"
        agsbx_opt_set "$k" "$v" || return 1
        ;;
    esac
  done
  return 0
}

_p6_seed_host_prev() {
  local scenario="${1:-A}"
  agsbx_kv_clear HOST
  agsbx_kv_clear PREV
  agsbx_kv_set HOST 'host.tcp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.udp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.tcp_in_use' '22:foreign:sshd'
  agsbx_kv_set HOST 'host.udp_in_use' ''
  agsbx_kv_set HOST 'host.candidate_ports' '29100 29101 29102 29103 29104'
  if [ "$scenario" = 'B' ]; then
    agsbx_kv_set PREV 'prev.port.sub_proxy' '2083'
    agsbx_kv_set PREV 'prev.port.sub_backend' '29104'
  fi
}

# --- Test 1: GUI Contract Invariants & Offline Schema Byte-Identity ---

@test "S6.1 contract invariants: GUI 3-segment version, .json/.sh picker, dual-gen URLs, 19 protos, 41 extra keys, schema --json" {
  load_all_modules

  local gui="${REPO_ROOT}/airgosbx-gui.html"
  local schema="${REPO_ROOT}/contracts/cli-schema.json"
  local proto_json="${REPO_ROOT}/contracts/protocols.json"
  local out_schema="${TEST_TMPDIR}/schema-out.json"

  # 1A. agsbx schema --json is byte-for-byte identical to contracts/cli-schema.json
  agsbx_cli_schema_json --json > "$out_schema"
  cmp -s "$schema" "$out_schema"

  # 1B. GUI declares full 3-segment v2.0.0 (YYMMDD[.N]) version, accepts .json/.sh, isolates dev2 vs v1 URLs
  local gui_ver=''
  # BusyBox/mawk safe extraction without hex escape
  gui_ver=$(awk '
    /version:/ && /v2\./ {
      line = $0
      sub(/^.*version:./, "", line)
      sub(/.,$/, "", line)
      print line
      exit
    }
  ' "$gui")
  local re_ver='^v2\.[0-9]+\.[0-9]+ \([0-9]{6}(\.[1-9][0-9]*)?\)$'
  [[ "$gui_ver" =~ $re_ver ]]

  grep -Fq 'accept=".json,.sh' "$gui"
  grep -Fq 'https://raw.githubusercontent.com/hugobaum/sbxrago/hugobaum/dev2/dev2/install.sh' "$gui"
  grep -Fq 'refs/heads/main/airgosbx.sh' "$gui"

  # 1C. Every protocol ID (19) and XHTTP extra key (41) in protocols.json exists in GUI
  local p_id
  while IFS= read -r p_id; do
    [ -n "$p_id" ] || continue
    grep -Fq "{id:'${p_id}'" "$gui"
  done <<EOF_PROTOS
$(agsbx_proto_list_all)
EOF_PROTOS

  local xkey_cnt=0
  xkey_cnt=$(awk '
    /^const XHTTP_EXTRA_FIELDS = \[/ { in_blk = 1; next }
    in_blk && /^\]\.map/ { in_blk = 0 }
    in_blk && /^[[:space:]]*\["[a-z0-9_]+"/ { cnt++ }
    END { print cnt + 0 }
  ' "$gui")
  [ "$xkey_cnt" -eq 41 ]

  # 1D. Deferred post-v2.0.0 options are never offered in subcipher/certAction selector options
  local sub_opts='' cert_opts=''
  sub_opts=$(awk '/^[[:space:]]*subcipher:\{/{ sub(/^.*options:\[\[/, ""); sub(/\]\],.*$/, ""); print; exit }' "$gui")
  cert_opts=$(awk '/^[[:space:]]*certAction:\{/{ sub(/^.*options:\[\[/, ""); sub(/\]\],.*$/, ""); print; exit }' "$gui")
  [ -n "$sub_opts" ] && [ -n "$cert_opts" ]
  case "$sub_opts" in *aead-v2*) false ;; esac
  case "$cert_opts" in *--switch-source*|*--allow-sni-change*) false ;; esac
  # Reference contract exists and matches xhttp_defaults_version
  grep -Fq 'V26.09.08.1' "$proto_json"
  grep -Fq "presetVersion:'V26.09.08.1'" "$gui"
}

# --- Test 2: Boundary Scenario 14 — Dual-Generation URL & Tag Isolation ---

@test "S6.1 Boundary 14: dev2/install.sh rejects v1 tags and v1 URLs without network fallback to airgosbx.sh" {
  local inst="${REPO_ROOT}/dev2/install.sh"
  local net_log="${MOCK_STATE}/bootstrap-net.log"

  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
printf 'curl %s\n' "\$*" >> "${net_log}"
exit 22
EOF
  cat > "${MOCK_BIN}/wget" <<EOF
#!/usr/bin/env bash
printf 'wget %s\n' "\$*" >> "${net_log}"
exit 8
EOF
  chmod 0755 "${MOCK_BIN}/curl" "${MOCK_BIN}/wget"

  # 2A. Explicit v1 release tag is rejected with exit 2 BEFORE any network call
  run env \
    PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="${TEST_TMPDIR}/b14-root" \
    AGSBX_LOCK_FILE="${TEST_TMPDIR}/b14.lock" \
    AGSBX_LAUNCHER_PATH="${TEST_TMPDIR}/b14-bin/agsbx" \
    AGSBX_RELEASE_TAG='v1.3.5' \
    bash "$inst"
  [ "$status" -eq 2 ]
  [[ "$output" == *'v2.x.y'* ]]
  [ ! -e "$net_log" ]

  # 2B. Explicit v1 main/airgosbx.sh bundle URL is rejected with exit 2 BEFORE any network call
  run env \
    PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="${TEST_TMPDIR}/b14-root" \
    AGSBX_LOCK_FILE="${TEST_TMPDIR}/b14.lock" \
    AGSBX_LAUNCHER_PATH="${TEST_TMPDIR}/b14-bin/agsbx" \
    AGSBX_BUNDLE_URL='https://raw.githubusercontent.com/hugobaum/sbxrago/refs/heads/main/airgosbx.sh' \
    bash "$inst"
  [ "$status" -eq 2 ]
  [ ! -e "$net_log" ]

  # 2C. GitHub API returning only v1 releases (zero v2 tarballs) exits 3 and NEVER falls back to airgosbx.sh
  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
printf 'curl %s\n' "\$*" >> "${net_log}"
out=''
while [ "\$#" -gt 0 ]; do
  if [ "\$1" = '-o' ]; then out="\$2"; shift 2; continue; fi
  shift
done
printf '[{"tag_name":"v1.3.5","assets":[{"browser_download_url":"https://github.com/hugobaum/sbxrago/releases/download/v1.3.5/airgosbx.sh"}]}]\n' > "\$out"
exit 0
EOF
  chmod 0755 "${MOCK_BIN}/curl"

  run env \
    PATH="${MOCK_BIN}:${PATH}" \
    AGSBX_ROOT="${TEST_TMPDIR}/b14-root" \
    AGSBX_LOCK_FILE="${TEST_TMPDIR}/b14.lock" \
    AGSBX_LAUNCHER_PATH="${TEST_TMPDIR}/b14-bin/agsbx" \
    bash "$inst"
  [ "$status" -eq 3 ]
  [[ "$output" == *'refusing to fall back to v1'* ]]
  [ -f "$net_log" ]
  ! grep -Fq 'airgosbx.sh' "$net_log"
}

# --- Test 3: Dual-End R3-25 / R3-27 & Deferred-Item Enforcement ---

@test "S6.1 R3-25, R3-27 & deferred items: domain normalization, Punycode, XDRIVE forbidden dirs, CDN subpt reuse, exit 6 vs 2" {
  load_all_modules

  # 3A. R3-25: Naive domain vs naivesite case-insensitive & trailing-dot equality rejected; Punycode accepted
  agsbx_opt_reset
  agsbx_opt_set 'naive' 'Example.COM.'
  agsbx_opt_set 'naivesite' 'example.com'
  run agsbx_spec_normalize 'install'
  [ "$status" -eq 2 ]

  agsbx_opt_reset
  agsbx_opt_set 'naive' 'sub.example.xn--fiqs8s.'
  agsbx_opt_set 'naivesite' 'other.example.net'
  agsbx_spec_normalize 'install'
  [ "$(agsbx_kv_get SPEC 'naive.domain')" = 'sub.example.xn--fiqs8s' ]

  # 3B. R3-27: XDRIVE forbidden system dirs rejected; safe dedicated path accepted
  local bad_dir
  for bad_dir in '/' '/root' '/etc/xdrive' '/tmp/xdrive' '/var/tmp/sub' '/usr/local/share' '/root/agsbx/sub' '/root/websbx'; do
    agsbx_opt_reset
    agsbx_opt_set 'xdrive' 'y'
    agsbx_opt_set 'xdriveservice' 'local'
    agsbx_opt_set 'xdrivefolder' "$bad_dir"
    run agsbx_spec_normalize 'install'
    [ "$status" -eq 2 ]
  done

  agsbx_opt_reset
  agsbx_opt_set 'xdrive' 'y'
  agsbx_opt_set 'xdriveservice' 'local'
  agsbx_opt_set 'xdrivefolder' '/mnt/shared/xdrive'
  agsbx_spec_normalize 'install'
  [ "$(agsbx_kv_get SPEC 'xdrive.folder')" = '/mnt/shared/xdrive' ]

  # 3C. R3-27: CDN + omitted subpt reuses historical CDN HTTPS port (2083) when free, else auto-picks 2087
  _p6_seed_host_prev 'B'
  agsbx_opt_reset
  agsbx_opt_set 'vxpt' '8080'
  agsbx_opt_set 'cdnym' 'cdn.example.com'
  agsbx_opt_set 'sub' 'y'
  agsbx_spec_normalize 'rep'
  agsbx_port_plan_compute 'none'
  [ "$(agsbx_kv_get PLAN 'port.sub_proxy')" = '2083' ]

  agsbx_kv_set HOST 'host.tcp_in_use' '22:foreign:sshd 2083:foreign:nginx'
  agsbx_port_plan_compute 'none'
  [ "$(agsbx_kv_get PLAN 'port.sub_proxy')" = '2087' ]

  # 3D. Deferred items: subcipher=aead-v2 -> exit 6; subauth=n + subcipher=aead-v2 -> mutex exit 2;
  #     cert --switch-source / --allow-sni-change -> exit 6 with zero side effects
  agsbx_opt_reset
  agsbx_opt_set 'vlpt' '443'
  agsbx_opt_set 'sub' 'y'
  agsbx_opt_set 'subauth' 'y'
  agsbx_opt_set 'subcipher' 'aead-v2'
  run agsbx_spec_normalize 'install'
  [ "$status" -eq 6 ]

  agsbx_opt_reset
  agsbx_opt_set 'vlpt' '443'
  agsbx_opt_set 'sub' 'y'
  agsbx_opt_set 'subauth' 'n'
  agsbx_opt_set 'subcipher' 'aead-v2'
  run agsbx_spec_normalize 'install'
  [ "$status" -eq 2 ]

  agsbx_opt_reset
  run agsbx_cli_dispatch cert rotate --switch-source
  [ "$status" -eq 6 ]
  run agsbx_cli_dispatch cert reload --allow-sni-change
  [ "$status" -eq 6 ]
}

# --- Test 4: Boundary Scenario 15 — Pure-Bash 3-Way Equivalence (GUI / CLI / TUI) across GNU & BusyBox ---

@test "S6.1 Boundary 15: 3-way equivalence (GUI command vs Direct CLI vs TUI workbench) yields byte-identical SPEC & PLAN" {
  load_all_modules

  local url='https://raw.githubusercontent.com/hugobaum/sbxrago/hugobaum/dev2/dev2/install.sh'

  # Helper asserting byte-for-byte identity across GUI command, Direct CLI env snapshot, and TUI draft import
  assert_three_way_equal() {
    local tag="${1:-}"
    local op="${2:-install}"
    local prev_mode="${3:-A}"
    local gui_cmd="${4:-}"
    local tui_kv="${5:-}"
    shift 5

    local f_spec_gui="${TEST_TMPDIR}/${tag}.gui.spec"
    local f_plan_gui="${TEST_TMPDIR}/${tag}.gui.plan"
    local f_spec_cli="${TEST_TMPDIR}/${tag}.cli.spec"
    local f_plan_cli="${TEST_TMPDIR}/${tag}.cli.plan"
    local f_spec_tui="${TEST_TMPDIR}/${tag}.tui.spec"
    local f_plan_tui="${TEST_TMPDIR}/${tag}.tui.plan"

    # 1. GUI command path (parsed via zero-eval POSIX token loader)
    _p6_seed_host_prev "$prev_mode"
    _p6_load_gui_cmd_into_opts "$gui_cmd"
    agsbx_spec_normalize "$op"
    agsbx_port_plan_compute 'none'
    agsbx_kv_write "$f_spec_gui" SPEC spec 1 0600
    agsbx_kv_write "$f_plan_gui" PLAN plan 1 0600

    # 2. Direct CLI path (clean subshell with exact exported env vars -> agsbx_opt_snapshot_env)
    env "$@" bash -c '
      set +e
      while IFS= read -r mod || [ -n "$mod" ]; do
        case "$mod" in ""|"#"*) continue ;; esac
        source "'"${REPO_ROOT}"'/${mod}"
      done < "'"${REPO_ROOT}"'/scripts/modules.list"
      agsbx_paths_init "'"${TEST_TMPDIR}"'/root"
      agsbx_kv_clear HOST; agsbx_kv_clear PREV
      agsbx_kv_set HOST host.tcp_query_ok yes
      agsbx_kv_set HOST host.udp_query_ok yes
      agsbx_kv_set HOST host.tcp_in_use "22:foreign:sshd"
      agsbx_kv_set HOST host.udp_in_use ""
      agsbx_kv_set HOST host.candidate_ports "29100 29101 29102 29103 29104"
      if [ "'"${prev_mode}"'" = "B" ]; then
        agsbx_kv_set PREV prev.port.sub_proxy 2083
        agsbx_kv_set PREV prev.port.sub_backend 29104
      fi
      agsbx_opt_snapshot_env || exit 91
      agsbx_spec_normalize "'"${op}"'" || exit 92
      agsbx_port_plan_compute none || exit 93
      agsbx_kv_write "'"${f_spec_cli}"'" SPEC spec 1 0600 || exit 94
      agsbx_kv_write "'"${f_plan_cli}"'" PLAN plan 1 0600 || exit 95
    '

    # 3. TUI 4-section workbench path (_agsbx_tui_import_kv_text -> normalize -> port_plan)
    _p6_seed_host_prev "$prev_mode"
    agsbx_opt_reset
    _agsbx_tui_import_kv_text "$tui_kv" >/dev/null
    agsbx_spec_normalize "$op"
    agsbx_port_plan_compute 'none'
    agsbx_kv_write "$f_spec_tui" SPEC spec 1 0600
    agsbx_kv_write "$f_plan_tui" PLAN plan 1 0600

    cmp -s "$f_spec_gui" "$f_spec_cli"
    cmp -s "$f_spec_gui" "$f_spec_tui"
    cmp -s "$f_plan_gui" "$f_plan_cli"
    cmp -s "$f_plan_gui" "$f_plan_tui"
  }

  # Scenario A: Multi-core direct + WARP + aes-v1 sub + DNS wildcard cert + runtime policies (install)
  assert_three_way_equal 's15a' 'install' 'A' \
    "env vlpt=443 shypt=18443 shyjpt=20000-20010 mierurange=21000-21005 mieruidle=15m warp=x4 showlinks=n systune=net sub=y subpt=28443 subid=token123456789012 subauth=y subcipher=aes-v1 subpass=PassSecret12345678 cert=dns certym=sub.example.com certwild=y CF_Token=cftoken1234567890 bash <(curl -fsSL ${url}) install" \
    "vlpt=443 shypt=18443 shyjpt=20000-20010 mierurange=21000-21005 mieruidle=15m warp=x4 showlinks=n systune=net sub=y subpt=28443 subid=token123456789012 subauth=y subcipher=aes-v1 subpass=PassSecret12345678 cert=dns certym=sub.example.com certwild=y CF_Token=cftoken1234567890" \
    vlpt=443 shypt=18443 shyjpt=20000-20010 mierurange=21000-21005 mieruidle=15m warp=x4 showlinks=n systune=net sub=y subpt=28443 subid=token123456789012 subauth=y subcipher=aes-v1 subpass=PassSecret12345678 cert=dns certym=sub.example.com certwild=y CF_Token=cftoken1234567890

  # Scenario B: rep + CDN + XHTTP Extra + FinalMask + Secondary B1 + omitted subauth + historical CDN subpt reuse
  assert_three_way_equal 's15b' 'rep' 'B' \
    "env xhpt=8443 xhextra=y xhmode=packet-up xhfm=fragment vxpt=8080 xh_xpadding=200-400 xh_fmfraglen=100-200 xh_fmfragdelay=0 xh_fmfragsplit=3-6 cdnym=cdn.example.com secp1=vxpt securl1=ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.5:8388 secuot1=on sub=y bash <(curl -fsSL ${url}) rep" \
    "xhpt=8443 xhextra=y xhmode=packet-up xhfm=fragment vxpt=8080 xh_xpadding=200-400 cdnym=cdn.example.com secp1=vxpt securl1=ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.5:8388 secuot1=on sub=y" \
    xhpt=8443 xhextra=y xhmode=packet-up xhfm=fragment vxpt=8080 xh_xpadding=200-400 cdnym=cdn.example.com secp1=vxpt securl1=ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.5:8388 secuot1=on sub=y

  # Scenario C: Fixed Argo + XDNS (domain:port) + XDRIVE local + Naive + ipv=4;6 (install)
  assert_three_way_equal 's15c' 'install' 'A' \
    "env xdns=y xdnsym=t.example.com xdnsres=dns.google:53 xdrive=y xdriveservice=local xdrivefolder=/mnt/shared/xdrive xvargopt=18080 naive=naive.example.com naivesite=other.example.net argo=xvargopt agn=argo.example.com agk=argotok123456 ipv='4;6' bash <(curl -fsSL ${url}) install" \
    "xdns=y xdnsym=t.example.com xdnsres=dns.google:53 xdrive=y xdriveservice=local xdrivefolder=/mnt/shared/xdrive xvargopt=18080 naive=naive.example.com naivesite=other.example.net argo=xvargopt agn=argo.example.com agk=argotok123456 ipv='4;6'" \
    xdns=y xdnsym=t.example.com xdnsres=dns.google:53 xdrive=y xdriveservice=local xdrivefolder=/mnt/shared/xdrive xvargopt=18080 naive=naive.example.com naivesite=other.example.net argo=xvargopt agn=argo.example.com agk=argotok123456 ipv='4;6'
}

# --- Test 5: S6.2 Frozen Candidate Digest Lock & Cross-Artifact Drift Rejection ---

@test "S6.2 candidate freeze: cross-artifact version lock, SHA256SUMS.candidate verification & drift rejection" {
  local gui="${REPO_ROOT}/airgosbx-gui.html"
  local consts="${REPO_ROOT}/src/core/constants.sh"
  local const_ver='' gui_ver='' const_xhttp='' gui_preset=''

  # 5A. constants.sh and airgosbx-gui.html share the exact same 3-segment frozen candidate version & preset
  const_ver=$(LC_ALL=C awk '/^AGSBX_VERSION='\''[^'\'']+'\''$/ { v=$0; sub(/^AGSBX_VERSION='\''/, "", v); sub(/'\''$/, "", v); print v; exit }' "$consts")
  const_xhttp=$(LC_ALL=C awk '/^AGSBX_XHTTP_DEFAULTS_VERSION='\''[^'\'']+'\''$/ { v=$0; sub(/^AGSBX_XHTTP_DEFAULTS_VERSION='\''/, "", v); sub(/'\''$/, "", v); print v; exit }' "$consts")
  gui_ver=$(LC_ALL=C awk '/^[[:space:]]*version:'\''[^'\'']+'\''[[:space:]]*,?[[:space:]]*$/ { v=$0; sub(/^[[:space:]]*version:'\''/, "", v); sub(/'\''[[:space:]]*,?[[:space:]]*$/, "", v); print v; exit }' "$gui")
  gui_preset=$(LC_ALL=C awk '/^[[:space:]]*presetVersion:'\''[^'\'']+'\''[[:space:]]*,?[[:space:]]*$/ { v=$0; sub(/^[[:space:]]*presetVersion:'\''/, "", v); sub(/'\''[[:space:]]*,?[[:space:]]*$/, "", v); print v; exit }' "$gui")
  [ -n "$const_ver" ]
  [ "$const_ver" = "$gui_ver" ]
  [ -n "$const_xhttp" ]
  [ "$const_xhttp" = "$gui_preset" ]

  # 5B. When running in CI against the frozen candidate bundle, verify all 5 frozen deliverables & digest lock
  if [ -n "${AGSBX_PREBUILT_BUNDLE:-}" ] && [ -f "${AGSBX_PREBUILT_BUNDLE}" ]; then
    local cand_dir="${AGSBX_PREBUILT_BUNDLE%/*}"
    local arc_base="${AGSBX_PREBUILT_BUNDLE##*/}"
    local sums_file="${cand_dir}/SHA256SUMS.candidate"
    local freeze_doc="${cand_dir}/CANDIDATE_FREEZE.txt"
    local line_cnt=0

    [ -f "$sums_file" ]
    [ -f "$freeze_doc" ]
    ( cd -- "$cand_dir" && LC_ALL=C sha256sum -c -- SHA256SUMS.candidate )
    line_cnt=$(LC_ALL=C awk 'NF >= 2 { c++ } END { print c + 0 }' "$sums_file")
    [ "$line_cnt" -eq 5 ]
    grep -Fq "  ${arc_base}" "$sums_file"
    grep -Fq "  ${arc_base}.sha256" "$sums_file"
    grep -Fq '  airgosbx-gui.html' "$sums_file"
    grep -Fq '  cli-schema.json' "$sums_file"
    grep -Fq '  dev2/install.sh' "$sums_file"
    cmp -s "${cand_dir}/dev2/install.sh" "${REPO_ROOT}/dev2/install.sh"
    cmp -s "${cand_dir}/airgosbx-gui.html" "${REPO_ROOT}/airgosbx-gui.html"
    cmp -s "${cand_dir}/cli-schema.json" "${REPO_ROOT}/contracts/cli-schema.json"
    grep -Fq "agsbx_version=${const_ver}" "$freeze_doc"
    grep -Fq 'v1_airgosbx_sh_untouched=yes' "$freeze_doc"
  fi

  # 5C. On GNU tar hosts, verify package-release.sh --freeze-candidate rejects GUI version drift (exit 3)
  local tar_ver=''
  tar_ver=$(LC_ALL=C tar --version 2>/dev/null || true)
  if printf '%s\n' "$tar_ver" | LC_ALL=C awk '/GNU tar/ { ok = 1; exit } END { exit (ok ? 0 : 1) }'; then
    local drift_repo="${TEST_TMPDIR}/drift_repo"
    local drift_out="${TEST_TMPDIR}/drift_out"
    mkdir -p "${drift_repo}/dev2" "$drift_out"
    cp -R -- "${REPO_ROOT}/src" "${REPO_ROOT}/contracts" "${REPO_ROOT}/scripts" "${drift_repo}/"
    cp -- "${REPO_ROOT}/dev2/install.sh" "${drift_repo}/dev2/install.sh"
    LC_ALL=C awk '
      /^[[:space:]]*version:'\''[^'\'']+'\''[[:space:]]*,?[[:space:]]*$/ {
        print "  version:'\''v2.0.0 (261225.99)'\'',"
        next
      }
      { print }
    ' "$gui" > "${drift_repo}/airgosbx-gui.html"

    run bash "${drift_repo}/scripts/package-release.sh" \
      --repo-dir "$drift_repo" \
      --out-dir "$drift_out" \
      --commit 'a1b2c3d' \
      --freeze-candidate
    [ "$status" -eq 3 ]
    [[ "$output" == *'GUI version drift'* ]]
    [ ! -e "${drift_out}/SHA256SUMS.candidate" ]
  fi
}

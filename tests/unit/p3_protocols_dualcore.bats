#!/usr/bin/env bats
# Linux CI unit, boundary & E2E tests for Phase 3 / S3.1:
# - src/spec/xhttp_schema.sh (41 xhttp_extra_keys parity with contracts/protocols.json, FM/QUIC rules)
# - src/cores/xray.sh (all 10 Xray protocols + auto vmpt/sopt, R3-18 XDRIVE strict parent-dir checks,
#   26.7.28 XDNS/XICMP gate, CAP_NET_RAW check, no-listener health for xicmp/xdrive, TCP+UDP sopt)
# - src/cores/singbox.sh (all 5 Sing-box protocols + auto vmpt/sopt, R3-15 TUIC per-field check,
#   R3-16 HY2 effective obfs consistency, TCP+UDP sspt vs TCP-only sopt health checks)
# - src/engine/deploy.sh + src/export/links.sh (dual-core deploy/rep retirement, immutable self-signed
#   TLS generation, subscription-only jh.txt, export --format=json & --include-storage-secrets, fail-closed S3.2+/P4 gates)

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
  AGSBX_SYSTEMD_UNIT_DIR="${TEST_TMPDIR}/systemd"
  AGSBX_SERVICE_BACKEND='systemd'
  AGSBX_SERVER_HOST='203.0.113.20'
  AGSBX_HEALTH_RETRY_MAX=1
  AGSBX_HEALTH_RETRY_INTERVAL=1
  mkdir -p "$AGSBX_SYSTEMD_UNIT_DIR"
  agsbx_paths_init "${TEST_TMPDIR}/root"
  # Direct engine tests preinstall mock binaries in a managed root (R3-08)
  mkdir -p "${AGSBX_DIR_TX}"
}

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p3s31.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
  MOCK_STATE="${TEST_TMPDIR}/mock_state"
  MOCK_BIN="${TEST_TMPDIR}/mock_bin"
  mkdir -p "$MOCK_STATE" "$MOCK_BIN"
  XDRIVE_SAFE_PARENT=''
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
  if [ -n "${XDRIVE_SAFE_PARENT:-}" ] && [ -d "${XDRIVE_SAFE_PARENT}" ]; then
    rm -rf -- "$XDRIVE_SAFE_PARENT"
  fi
}

make_mock_xray() {
  local dest="${1:-}"
  local ver="${2:-26.9.20}"
  local support_xdrive="${3:-yes}"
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
Authentication: ML-KEM-768, Post-Quantum
"decryption": "mlkem768x25519plus.native.600s.S31_PQ_SERVER_DEC"
"encryption": "mlkem768x25519plus.native.0rtt.S31_PQ_CLIENT_ENC"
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
    if [ "\${2:-}" = '-test' ] && [ "\${3:-}" = '-c' ]; then
      if [ "\${4:-}" = 'stdin:' ]; then
        cat >/dev/null
        [ "${support_xdrive}" = 'yes' ] && exit 0
        exit 1
      fi
      [ -f "\${4:-}" ] || exit 1
      exit 0
    fi
    exit 1
    ;;
  *) exit 1 ;;
esac
EOF
  chmod 0700 "$dest"
}

make_mock_singbox() {
  local dest="${1:-}"
  local ver="${2:-1.14.0}"
  mkdir -p "${dest%/*}"
  cat > "$dest" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
  version)
    printf 'sing-box version %s\n' "${ver}"
    exit 0
    ;;
  generate)
    if [ "\${2:-}" = 'rand' ] && [ "\${3:-}" = '32' ] && [ "\${4:-}" = '--base64' ]; then
      openssl rand -base64 32
      exit 0
    fi
    exit 1
    ;;
  check)
    if [ "\${2:-}" = '-c' ] && [ -f "\${3:-}" ]; then
      exit 0
    fi
    exit 1
    ;;
  *) exit 1 ;;
esac
EOF
  chmod 0700 "$dest"
}

# Stateful mock systemctl + ss supporting both Xray and Sing-box TCP & UDP listeners
install_dualcore_host_mocks() {
  local live_pid="${1:-$$}"
  local unit_dir="${2:-${TEST_TMPDIR}/systemd}"

  cat > "${MOCK_BIN}/systemctl" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
unit_dir="${unit_dir}"
live_pid="${live_pid}"
cmd="\${1:-}"
shift || true
[ "\${1:-}" != '--' ] || shift
case "\$cmd" in
  daemon-reload) exit 0 ;;
  show)
    unit=''
    for a in "\$@"; do
      case "\$a" in *.service) unit="\$a" ;; esac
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
    printf 'active\n' > "\${state_dir}/act.\${unit}"
    exit 0
    ;;
  stop)
    unit="\${1:-}"
    printf 'inactive\n' > "\${state_dir}/act.\${unit}"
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

  # ss reports listeners for active services (plus optional static tcp_listeners / udp_listeners)
  cat > "${MOCK_BIN}/ss" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
want_tcp=0
want_udp=0
for a in "\$@"; do
  case "\$a" in
    -t) want_tcp=1 ;;
    -u) want_udp=1 ;;
  esac
done
emit_file() {
  local f="\$1" mode="\$2" p proc pid
  [ -f "\$f" ] || return 0
  while IFS=':' read -r p proc pid; do
    [ -n "\$p" ] || continue
    if [ "\$mode" = 'tcp' ]; then
      printf 'LISTEN 0 128 [::]:%s [::]:* users:(("%s",pid=%s,fd=5))\n' "\$p" "\$proc" "\$pid"
    else
      printf 'UNCONN 0 0 [::]:%s [::]:* users:(("%s",pid=%s,fd=6))\n' "\$p" "\$proc" "\$pid"
    fi
  done < "\$f"
}
if [ "\$want_tcp" -eq 1 ]; then
  emit_file "\${state_dir}/tcp_listeners" tcp
  [ "\$(cat "\${state_dir}/act.agsbx-xray.service" 2>/dev/null || true)" = 'active' ] && emit_file "\${state_dir}/xray_tcp_listeners" tcp
  [ "\$(cat "\${state_dir}/act.agsbx-singbox.service" 2>/dev/null || true)" = 'active' ] && emit_file "\${state_dir}/singbox_tcp_listeners" tcp
fi
if [ "\$want_udp" -eq 1 ]; then
  emit_file "\${state_dir}/udp_listeners" udp
  [ "\$(cat "\${state_dir}/act.agsbx-xray.service" 2>/dev/null || true)" = 'active' ] && emit_file "\${state_dir}/xray_udp_listeners" udp
  [ "\$(cat "\${state_dir}/act.agsbx-singbox.service" 2>/dev/null || true)" = 'active' ] && emit_file "\${state_dir}/singbox_udp_listeners" udp
fi
exit 0
EOF
  chmod 0755 "${MOCK_BIN}/ss"
}

# --- Test 1: xhttp_schema.sh parity with contracts/protocols.json & Extra/FM/QUIC rules ---

@test "S3.1 xhttp_schema: matches all 41 xhttp_extra_keys in contracts/protocols.json and enforces FM/Extra/QUIC rules" {
  load_all_modules

  local json_file="${REPO_ROOT}/contracts/protocols.json"
  local flat contract_keys schema_keys
  flat=$(agsbx_json_flatten "$json_file")
  contract_keys=$(LC_ALL=C awk -F'\t' '
    $1 == "/xhttp_extra_keys" && $2 == "array" { is_array = 1 }
    $1 ~ /^\/xhttp_extra_keys\/[0-9]+$/ {
      if ($2 != "string" || $3 == "" || seen[$3]++) exit 1
      print $3
      count++
    }
    END { if (!is_array || count != 41) exit 1 }
  ' <<< "$flat")
  schema_keys=$(agsbx_xhttp_extra_schema | LC_ALL=C awk -F'|' '{ print $1 }')
  schema_keys=$(LC_ALL=C sort <<< "$schema_keys")
  contract_keys=$(LC_ALL=C sort <<< "$contract_keys")
  [ "$schema_keys" = "$contract_keys" ]

  # Reject ambiguous boolean for xhextra (cli-schema strict_booleans)
  agsbx_opt_reset
  agsbx_opt_set xhpt '18443'
  agsbx_opt_set xhextra 'maybe'
  run agsbx_spec_normalize install
  [ "$status" -eq 2 ]

  # Reject xmuxcon + xmuxmax both positive
  agsbx_opt_reset
  agsbx_opt_set xhpt '18443'
  agsbx_opt_set xhextra 'y'
  agsbx_opt_set xh_xmuxcon '4'
  agsbx_opt_set xh_xmuxmax '2'
  run agsbx_spec_normalize install
  [ "$status" -eq 2 ]

  # Reject GET uplink without packet-up or without header/cookie
  agsbx_opt_reset
  agsbx_opt_set xhpt '18443'
  agsbx_opt_set xhextra 'y'
  agsbx_opt_set xh_xupmethod 'GET'
  agsbx_opt_set xh_xdataplacement 'header'
  run agsbx_spec_normalize install
  [ "$status" -eq 2 ]

  # Reject private TCP FM when cdnym is set
  agsbx_opt_reset
  agsbx_opt_set vxpt '2052'
  agsbx_opt_set cdnym 'cdn.example.com'
  agsbx_opt_set vxfm 'sudoku'
  run agsbx_spec_normalize install
  [ "$status" -eq 2 ]

  # Reject vmfm when vmpt resolves to singbox (shypt + vmpt)
  agsbx_opt_reset
  agsbx_opt_set shypt '20443'
  agsbx_opt_set vmpt '20080'
  agsbx_opt_set vmfm 'sudoku'
  run agsbx_spec_normalize install
  [ "$status" -eq 2 ]

  # Reject xhycc=force-brutal without positive xhyup/xhydown
  agsbx_opt_reset
  agsbx_opt_set xhypt '21443'
  agsbx_opt_set xhycc 'force-brutal'
  agsbx_opt_set xhyup '100'
  agsbx_opt_set xhydown '0'
  run agsbx_spec_normalize install
  [ "$status" -eq 2 ]

  # Valid xhextra=y + xhfm=fragment,sudoku + canonical Base64 headers
  local hdr_b64
  hdr_b64=$(printf 'X-Custom-Header: ok-1\nX-Second: val-2' | agsbx_enc_b64_raw)
  agsbx_opt_reset
  agsbx_opt_set xhpt '18443'
  agsbx_opt_set xhextra 'y'
  agsbx_opt_set xhmode 'packet-up'
  agsbx_opt_set xhfm 'fragment,sudoku'
  agsbx_opt_set xh_xheaders64 "$hdr_b64"
  agsbx_spec_normalize install

  # Canonical mask order is sudoku,fragment; fragment is client-only (absent on server)
  [ "$(agsbx_kv_get SPEC 'xray.fm.xh')" = 'sudoku,fragment' ]
  local srv_fm cli_fm srv_ex cli_ex
  srv_fm=$(agsbx_xhttp_render_fm_json server xh 'sudoku,fragment' 'secretpass123' '' '')
  cli_fm=$(agsbx_xhttp_render_fm_json client xh 'sudoku,fragment' 'secretpass123' '' '')
  [[ "$srv_fm" == *'"sudoku"'* ]]
  [[ "$srv_fm" != *'"fragment"'* ]]
  [[ "$cli_fm" == *'"sudoku"'* ]]
  [[ "$cli_fm" == *'"fragment"'* ]]

  srv_ex=$(agsbx_xhttp_render_extra_json server xh '/0123456789abcdef0123456789abcdef' '')
  cli_ex=$(agsbx_xhttp_render_extra_json client xh '/0123456789abcdef0123456789abcdef' "$cli_fm")
  printf '%s\n' "$srv_ex" | agsbx_json_flatten - >/dev/null
  printf '%s\n' "$cli_ex" | agsbx_json_flatten - >/dev/null
  [[ "$cli_ex" == *'"xmux"'* ]]
  [[ "$srv_ex" != *'"xmux"'* ]]
  [[ "$cli_ex" == *'"X-Custom-Header":"ok-1"'* ]]
}

# --- Test 2: Xray full 10+2 protocols, R3-18 XDRIVE parent-dir checks, version/cap gates & health ---

@test "S3.1 cores/xray: renders all 10+2 protocols, enforces R3-18 XDRIVE parent-dir & CAP_NET_RAW/26.7.28 gates, and verifies no-listener/dual-proto health" {
  load_all_modules

  local mock_xr="${TEST_TMPDIR}/mock-xray"
  local mock_xr_old="${TEST_TMPDIR}/mock-xray-263"
  local mock_xr_noxdrv="${TEST_TMPDIR}/mock-xray-noxdrv"
  make_mock_xray "$mock_xr" '26.9.20' 'yes'
  make_mock_xray "$mock_xr_old" '26.3.27' 'no'
  make_mock_xray "$mock_xr_noxdrv" '26.9.9' 'no'

  # Prepare safe non-forbidden parent directory outside /tmp and $AGSBX_ROOT for local XDRIVE (R3-18)
  local base_parent='/var/lib'
  [ -d "$base_parent" ] && [ -w "$base_parent" ] || skip "requires writable /var/lib in Linux CI container"
  XDRIVE_SAFE_PARENT="${base_parent}/agsbx-s31-xdrv-$$"
  mkdir -p "${XDRIVE_SAFE_PARENT}/sync"

  # R3-18 negative controls: forbidden dirs, root-parent degradation, symlink ancestor bypass
  run agsbx_core_xray_check_xdrive_local_dir '/tmp/xdrive-bad'
  [ "$status" -eq 3 ]
  run agsbx_core_xray_check_xdrive_local_dir '/etc/xdrive-bad'
  [ "$status" -eq 3 ]
  run agsbx_core_xray_check_xdrive_local_dir "${AGSBX_ROOT}/xdrive-inside"
  [ "$status" -eq 3 ]
  run agsbx_core_xray_check_xdrive_local_dir '/nonexistent_top_agsbx_r318/sub'
  [ "$status" -eq 3 ]
  ln -s /etc "${XDRIVE_SAFE_PARENT}/sym_etc"
  run agsbx_core_xray_check_xdrive_local_dir "${XDRIVE_SAFE_PARENT}/sym_etc/sub"
  [ "$status" -eq 3 ]
  # R3-18 positive control: dedicated safe directory with non-root physical parent passes
  run agsbx_core_xray_check_xdrive_local_dir "${XDRIVE_SAFE_PARENT}/sync/sub-ok"
  [ "$status" -eq 0 ]

  # Google Drive authfile checks: bad mode 0644 rejected, exact 3-line 0600 accepted
  local gauth="${TEST_TMPDIR}/gdrive.auth"
  printf 'client-id-1\nclient-sec-2\nrefresh-tok-3\n' > "$gauth"
  chmod 0644 "$gauth"
  run agsbx_core_xray_read_xdrive_auth "$gauth" XAUTH_BAD
  [ "$status" -eq 3 ]
  chmod 0600 "$gauth"
  run agsbx_core_xray_read_xdrive_auth "$gauth" XAUTH_OK
  [ "$status" -eq 0 ]

  # Simulate CAP_NET_RAW present (0x2000) vs absent (0x0000)
  local cap_ok="${TEST_TMPDIR}/proc_cap_ok"
  local cap_no="${TEST_TMPDIR}/proc_cap_no"
  printf 'Name:\tbash\nCapEff:\t0000000000002000\n' > "$cap_ok"
  printf 'Name:\tbash\nCapEff:\t0000000000000000\n' > "$cap_no"
  AGSBX_PROC_SELF_STATUS="$cap_no"
  run agsbx_core_xray_require_xicmp_cap
  [ "$status" -eq 6 ]
  AGSBX_PROC_SELF_STATUS="$cap_ok"
  run agsbx_core_xray_require_xicmp_cap
  [ "$status" -eq 0 ]

  # Normalize ALL 10 Xray protocols + vmpt + sopt (no singbox protocols -> vmpt/sopt resolve to xray)
  agsbx_opt_reset
  agsbx_opt_set vlpt '10443'
  agsbx_opt_set xhpt '10444'
  agsbx_opt_set xhextra 'y'
  agsbx_opt_set xhfm 'sudoku,fragment'
  agsbx_opt_set xhypt '10445'
  agsbx_opt_set xhyfm 'noise,salamander'
  agsbx_opt_set xhycc 'brutal'
  agsbx_opt_set xhyup '100'
  agsbx_opt_set xhydown '200'
  agsbx_opt_set vxpt '2052'
  agsbx_opt_set vwpt '2082'
  agsbx_opt_set xvcdnpt '2087'
  agsbx_opt_set cdnym 'cdn.example.com'
  agsbx_opt_set xvargopt '10446'
  agsbx_opt_set xdns 'y'
  agsbx_opt_set xdnsym 't.example.org'
  agsbx_opt_set xdnsres '8.8.8.8:53'
  agsbx_opt_set xicmp 'y'
  agsbx_opt_set xdrive 'y'
  agsbx_opt_set xdriveservice 'local'
  agsbx_opt_set xdrivefolder "${XDRIVE_SAFE_PARENT}/sync"
  agsbx_opt_set vmpt '2086'
  agsbx_opt_set sopt '10880'
  agsbx_opt_set reym 'www.apple.com'
  agsbx_spec_normalize install

  agsbx_kv_clear HOST
  agsbx_kv_clear PREV
  agsbx_kv_set HOST 'host.tcp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.udp_query_ok' 'yes'
  agsbx_port_plan_compute 'none'

  # Stage credentials, transport paths, Xray profiles & immutable self-signed cert generation
  local sec_dir="${TEST_TMPDIR}/xr_sec"
  local tp_kv="${TEST_TMPDIR}/tpaths.kv"
  local cert_dir="${TEST_TMPDIR}/certs"
  local cert_act="${TEST_TMPDIR}/cert-active.kv"
  local xdrv_cli="${TEST_TMPDIR}/xdrive-client.json"
  mkdir -p "${sec_dir}/xray-profiles" && chmod 0700 "$sec_dir" "${sec_dir}/xray-profiles"

  agsbx_secrets_prepare_uuid "${sec_dir}/uuid" '11111111-2222-4333-8444-555555555555' '' >/dev/null
  agsbx_secrets_prepare_reality_kv "${sec_dir}/reality-xray.kv" 'www.apple.com' '' "$mock_xr" XR_RE
  agsbx_secrets_prepare_vlessenc_kv "${sec_dir}/vlessenc-xray.kv" '' "$mock_xr" XR_VE
  agsbx_secrets_prepare_socks_kv "${sec_dir}/socks.kv" '' XR_SO
  agsbx_secrets_prepare_transport_paths "$tp_kv" '' "$(agsbx_kv_get SPEC 'protocols')" XR_TP
  agsbx_secrets_prepare_selfsigned_cert "$cert_act" "$cert_dir" XR_CERT
  for p in vlpt xhpt xhypt vxpt vwpt xvcdnpt xvargopt vmpt; do
    local pref tpv=''
    pref=$(agsbx_proto_field "$p" xray_prefix)
    tpv=$(agsbx_kv_get XR_TP "path.${pref}" 2>/dev/null) || tpv=''
    agsbx_secrets_prepare_xray_profile_kv "$p" "${sec_dir}/xray-profiles/${p}.kv" '' "$tpv" '' XR_P
  done

  local cfg="${TEST_TMPDIR}/xray-all.json"
  agsbx_core_xray_render "$cfg" "$sec_dir" '' '' "$mock_xr" "$tp_kv" "$cert_dir" "$cert_act" "$xdrv_cli"
  [ -f "$cfg" ]
  [ -f "$xdrv_cli" ]
  agsbx_json_flatten "$cfg" >/dev/null
  agsbx_json_flatten "$xdrv_cli" >/dev/null

  # Verify all 12 inbound tags exist in rendered xray.json
  local flat_xr tag
  flat_xr=$(agsbx_json_flatten "$cfg")
  for tag in reality-vision xhttp-reality hy2-xr vless-xhttp vless-ws vlessenc-xhttp-cdn \
             vlessenc-xhttp-argo vless-kcp-xdns vless-kcp-xicmp vless-xdrive vmess-xr socks5-xr; do
    [[ "$flat_xr" == *"	string	${tag}"* ]]
  done

  # Validate passes with 26.9.20 + CAP_NET_RAW + XDRIVE support
  run agsbx_core_xray_validate "$cfg" "$mock_xr"
  [ "$status" -eq 0 ]

  # Validate fails closed (exit 6) on <26.7.28 (XDNS/XICMP) or missing XDRIVE capability or missing CAP_NET_RAW
  run agsbx_core_xray_validate "$cfg" "$mock_xr_old"
  [ "$status" -eq 6 ]
  run agsbx_core_xray_validate "$cfg" "$mock_xr_noxdrv"
  [ "$status" -eq 6 ]
  AGSBX_PROC_SELF_STATUS="$cap_no"
  run agsbx_core_xray_validate "$cfg" "$mock_xr"
  [ "$status" -eq 6 ]
  AGSBX_PROC_SELF_STATUS="$cap_ok"

  # Export verification: URIs for xhpt (extra+fm), xhypt (pinSHA256+fm), vxpt (direct+cdn), sopt (socks5://)
  local u_xh u_hy u_vx u_so xdns_j xicmp_j
  u_xh=$(agsbx_core_xray_export '203.0.113.20' 'Node-xhpt' "$sec_dir" PLAN xhpt "$tp_kv" "$cert_dir" "$cert_act")
  [[ "$u_xh" == *'type=xhttp'* ]] && [[ "$u_xh" == *'&extra='* ]] && [[ "$u_xh" == *'&fm='* ]]
  u_hy=$(agsbx_core_xray_export '203.0.113.20' 'Node-xhypt' "$sec_dir" PLAN xhypt "$tp_kv" "$cert_dir" "$cert_act")
  [[ "$u_hy" == 'hysteria2://'*'pinSHA256='*'&fm='* ]]
  u_vx=$(agsbx_core_xray_export '203.0.113.20' 'Node-vxpt' "$sec_dir" PLAN vxpt "$tp_kv" "$cert_dir" "$cert_act")
  [ "$(printf '%s\n' "$u_vx" | LC_ALL=C wc -l | LC_ALL=C tr -d ' \t\r\n')" -eq 2 ]
  u_so=$(agsbx_core_xray_export '203.0.113.20' 'Node-sopt' "$sec_dir" PLAN sopt "$tp_kv" "$cert_dir" "$cert_act")
  [[ "$u_so" == 'socks5://agsbx-'*':'*'@203.0.113.20:10880#'* ]]

  xdns_j=$(agsbx_core_xray_render_special_client xdns '203.0.113.20' "$sec_dir" 't.example.org' '8.8.8.8:53')
  printf '%s\n' "$xdns_j" | agsbx_json_flatten - >/dev/null
  [[ "$xdns_j" == *'"mtu": 80'* ]] && [[ "$xdns_j" == *'t.example.org:txt+udp://8.8.8.8:53'* ]]

  xicmp_j=$(agsbx_core_xray_render_special_client xicmp '203.0.113.20' "$sec_dir")
  printf '%s\n' "$xicmp_j" | agsbx_json_flatten - >/dev/null
  [[ "$xicmp_j" == *'"mtu": 1350'* ]] && [[ "$xicmp_j" == *'"dgram":false'* ]]

  # Health check: xicmp/xdrive need zero listeners; sopt on Xray MUST have BOTH TCP and UDP!
  install_dualcore_host_mocks "$$" "$AGSBX_SYSTEMD_UNIT_DIR"
  agsbx_svc_install_unit 'xray' 'Airgosbx Xray' '/bin/true' '' ''
  printf 'active\n' > "${MOCK_STATE}/act.agsbx-xray.service"
  local saved_path="$PATH"
  PATH="${MOCK_BIN}:${PATH}"

  # No-listener protocols only (xicmp + xdrive) pass with empty listener files
  : > "${MOCK_STATE}/tcp_listeners"
  : > "${MOCK_STATE}/udp_listeners"
  run agsbx_core_xray_health PLAN 'xicmp xdrive'
  [ "$status" -eq 0 ]

  # sopt on Xray with TCP only -> MUST FAIL (exit 1); adding UDP -> PASS (exit 0)
  printf '10880:xray:%s\n' "$$" > "${MOCK_STATE}/tcp_listeners"
  run agsbx_core_xray_health PLAN 'sopt'
  [ "$status" -eq 1 ]
  printf '10880:xray:%s\n' "$$" > "${MOCK_STATE}/udp_listeners"
  run agsbx_core_xray_health PLAN 'sopt'
  PATH="$saved_path"
  [ "$status" -eq 0 ]
}

# --- Test 3: Sing-box full 5+2 protocols, R3-15 TUIC, R3-16 HY2 obfs & single/dual-proto health ---

@test "S3.1 cores/singbox: renders all 5+2 protocols (auto vmpt/sopt), enforces R3-15 TUIC & R3-16 HY2 obfs, and checks sspt(tcp+udp) vs sopt(tcp-only)" {
  load_all_modules

  run agsbx_core_verify_hooks_loaded singbox
  [ "$status" -eq 0 ]

  local mock_sb="${TEST_TMPDIR}/mock-sing-box"
  make_mock_singbox "$mock_sb" '1.14.0'

  # Select all 5 Sing-box protocols + auto vmpt + auto sopt (zero Xray protocols -> both resolve to singbox)
  agsbx_opt_reset
  agsbx_opt_set shypt '21443'
  agsbx_opt_set tupt '21444'
  agsbx_opt_set anpt '21445'
  agsbx_opt_set arpt '21446'
  agsbx_opt_set sspt '21447'
  agsbx_opt_set vmpt '21448'
  agsbx_opt_set sopt '21449'
  agsbx_opt_set obfs_pass 'MySalamanderSecret99'
  agsbx_opt_set reym 'www.microsoft.com'
  agsbx_spec_normalize install

  [ "$(agsbx_kv_get SPEC 'cores')" = 'singbox' ]
  [ "$(agsbx_proto_resolve_core vmpt "$(agsbx_kv_get SPEC 'protocols')")" = 'singbox' ]
  [ "$(agsbx_proto_resolve_core sopt "$(agsbx_kv_get SPEC 'protocols')")" = 'singbox' ]

  agsbx_kv_clear HOST
  agsbx_kv_clear PREV
  agsbx_kv_set HOST 'host.tcp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.udp_query_ok' 'yes'
  agsbx_port_plan_compute 'none'

  local sec_dir="${TEST_TMPDIR}/sb_sec"
  local tp_kv="${TEST_TMPDIR}/sb_tpaths.kv"
  local cert_dir="${TEST_TMPDIR}/sb_certs"
  local cert_act="${TEST_TMPDIR}/sb_cert_active.kv"
  mkdir -p "$sec_dir" && chmod 0700 "$sec_dir"

  local uuid='22222222-3333-4444-8555-666666666666'
  agsbx_secrets_prepare_uuid "${sec_dir}/uuid" "$uuid" '' >/dev/null
  agsbx_secrets_prepare_obfs_pass "${sec_dir}/obfs_pass" 'MySalamanderSecret99' '' >/dev/null
  agsbx_secrets_prepare_reality_kv "${sec_dir}/reality-singbox.kv" 'www.microsoft.com' '' '' SB_RE
  agsbx_secrets_prepare_ss2022_kv "${sec_dir}/ss2022.kv" '' "$mock_sb" SB_SS
  agsbx_secrets_prepare_socks_kv "${sec_dir}/socks.kv" '' SB_SO
  agsbx_secrets_prepare_transport_paths "$tp_kv" '' "$(agsbx_kv_get SPEC 'protocols')" SB_TP
  agsbx_secrets_prepare_selfsigned_cert "$cert_act" "$cert_dir" SB_CERT

  local cfg="${TEST_TMPDIR}/sing-box.json"
  agsbx_core_singbox_render "$cfg" "$sec_dir" '' '' "$mock_sb" "$tp_kv" "$cert_dir" "$cert_act"
  [ -f "$cfg" ]

  local flat_sb tag
  flat_sb=$(agsbx_json_flatten "$cfg")
  for tag in hy2-sb tuic5-sb anytls-sb anyreality-sb ss-2022 vmess-sb socks5-sb; do
    [[ "$flat_sb" == *"	string	${tag}"* ]]
  done

  run agsbx_core_singbox_validate "$cfg" "$mock_sb" "$sec_dir"
  [ "$status" -eq 0 ]

  # R3-16: HY2 obfs consistency — valid export contains salamander password; mismatch or deleted obfs_pass FAILS CLOSED (exit 3)!
  local u_hy
  u_hy=$(agsbx_core_singbox_export '203.0.113.20' 'SB-shypt' "$sec_dir" PLAN shypt "$tp_kv" "$cert_dir" "$cert_act" '' "$cfg")
  [[ "$u_hy" == *'obfs=salamander&obfs-password=MySalamanderSecret99'* ]]

  printf 'WrongObfsPassword\n' > "${sec_dir}/obfs_pass"
  run agsbx_core_singbox_validate "$cfg" "$mock_sb" "$sec_dir"
  [ "$status" -eq 3 ]
  run agsbx_core_singbox_export '203.0.113.20' 'SB-shypt' "$sec_dir" PLAN shypt "$tp_kv" "$cert_dir" "$cert_act" '' "$cfg"
  [ "$status" -eq 3 ]

  rm -f -- "${sec_dir}/obfs_pass"
  run agsbx_core_singbox_export '203.0.113.20' 'SB-shypt' "$sec_dir" PLAN shypt "$tp_kv" "$cert_dir" "$cert_act" '' "$cfg"
  [ "$status" -eq 3 ]
  printf 'MySalamanderSecret99\n' > "${sec_dir}/obfs_pass"
  chmod 0600 "${sec_dir}/obfs_pass"

  # R3-16: Config without obfs block MUST NOT emit obfs params even when obfs_pass file exists
  local cfg_no_obfs="${TEST_TMPDIR}/sb-no-obfs.json"
  local cert_p key_p
  cert_p=$(agsbx_kv_get SB_CERT 'cert_path')
  key_p=$(agsbx_kv_get SB_CERT 'key_path')
  cat > "$cfg_no_obfs" <<EOF
{
  "inbounds": [
    {
      "type": "hysteria2",
      "tag": "hy2-sb",
      "listen": "::",
      "listen_port": 21443,
      "users": [{"password": "${uuid}"}],
      "tls": {"enabled": true, "alpn": ["h3"], "certificate_path": "${cert_p}", "key_path": "${key_p}"}
    }
  ]
}
EOF
  u_hy=$(agsbx_core_singbox_export '203.0.113.20' 'SB-shypt' "$sec_dir" PLAN shypt "$tp_kv" "$cert_dir" "$cert_act" '' "$cfg_no_obfs")
  [[ "$u_hy" != *'obfs='* ]]

  # R3-15: TUIC per-field credential validation — empty password or uuid mismatch MUST fail closed (exit 3)
  local u_tu
  u_tu=$(agsbx_core_singbox_export '203.0.113.20' 'SB-tupt' "$sec_dir" PLAN tupt "$tp_kv" "$cert_dir" "$cert_act" '' "$cfg")
  [[ "$u_tu" == "tuic://${uuid}:${uuid}@203.0.113.20:21444?"* ]]

  local cfg_bad_tuic="${TEST_TMPDIR}/sb-bad-tuic.json"
  cat > "$cfg_bad_tuic" <<EOF
{
  "inbounds": [
    {
      "type": "tuic",
      "tag": "tuic5-sb",
      "listen": "::",
      "listen_port": 21444,
      "users": [{"uuid": "${uuid}", "password": ""}],
      "tls": {"enabled": true, "alpn": ["h3"], "certificate_path": "${cert_p}", "key_path": "${key_p}"}
    }
  ]
}
EOF
  run agsbx_core_singbox_validate "$cfg_bad_tuic" "$mock_sb" "$sec_dir"
  [ "$status" -eq 3 ]
  run agsbx_core_singbox_export '203.0.113.20' 'SB-tupt' "$sec_dir" PLAN tupt "$tp_kv" "$cert_dir" "$cert_act" '' "$cfg_bad_tuic"
  [ "$status" -eq 3 ]

  # Verify arpt never leaks private_key & sspt/sopt/vmpt export formats
  local priv_sb u_ar u_ss u_vm u_so
  priv_sb=$(agsbx_kv_get SB_RE 'private_key')
  u_ar=$(agsbx_core_singbox_export '203.0.113.20' 'SB-arpt' "$sec_dir" PLAN arpt "$tp_kv" "$cert_dir" "$cert_act" '' "$cfg")
  [[ "$u_ar" == 'anytls://'*'security=reality'*'pbk='* ]]
  [[ "$u_ar" != *"$priv_sb"* ]]
  u_ss=$(agsbx_core_singbox_export '203.0.113.20' 'SB-sspt' "$sec_dir" PLAN sspt "$tp_kv" "$cert_dir" "$cert_act" '' "$cfg")
  [[ "$u_ss" == 'ss://2022-blake3-aes-256-gcm:'*'@203.0.113.20:21447#'* ]]
  u_vm=$(agsbx_core_singbox_export '203.0.113.20' 'SB-vmpt' "$sec_dir" PLAN vmpt "$tp_kv" "$cert_dir" "$cert_act" '' "$cfg")
  [[ "$u_vm" == 'vmess://'* ]]
  u_so=$(agsbx_core_singbox_export '203.0.113.20' 'SB-sopt' "$sec_dir" PLAN sopt "$tp_kv" "$cert_dir" "$cert_act" '' "$cfg")
  [[ "$u_so" == 'socks5://agsbx-'*'@203.0.113.20:21449#'* ]]

  # Health check: sspt MUST listen TCP+UDP; sopt on Sing-box needs TCP-only!
  install_dualcore_host_mocks "$$" "$AGSBX_SYSTEMD_UNIT_DIR"
  agsbx_svc_install_unit 'singbox' 'Airgosbx Sing-box' '/bin/true' '' ''
  printf 'active\n' > "${MOCK_STATE}/act.agsbx-singbox.service"
  local saved_path="$PATH"
  PATH="${MOCK_BIN}:${PATH}"

  # shypt requires UDP listener -> fails without UDP
  printf '21449:sing-box:%s\n' "$$" > "${MOCK_STATE}/tcp_listeners"
  : > "${MOCK_STATE}/udp_listeners"
  run agsbx_core_singbox_health PLAN 'shypt sopt'
  [ "$status" -eq 1 ]
  # sspt requires BOTH TCP and UDP -> fails with TCP only
  printf '21447:sing-box:%s\n21449:sing-box:%s\n' "$$" "$$" > "${MOCK_STATE}/tcp_listeners"
  run agsbx_core_singbox_health PLAN 'sspt sopt'
  [ "$status" -eq 1 ]
  # Add UDP for sspt (21447) ONLY, NOT for sopt (21449) -> MUST PASS (sopt on Sing-box is TCP-only)!
  printf '21447:sing-box:%s\n' "$$" > "${MOCK_STATE}/udp_listeners"
  run agsbx_core_singbox_health PLAN 'sspt sopt'
  PATH="$saved_path"
  [ "$status" -eq 0 ]
}

# --- Test 4: E2E dual-core deploy, core switch on rep, client JSON export & S3.2+/P4 fail-closed gates ---

@test "S3.1 e2e: Sing-box install -> rep switch to Xray (retires singbox, xdrive path-only vs --include-storage-secrets) & fail-closed S3.2+/P4 gates" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules

  local base_parent='/var/lib'
  [ -d "$base_parent" ] && [ -w "$base_parent" ] || skip "requires writable /var/lib in Linux CI container"
  XDRIVE_SAFE_PARENT="${base_parent}/agsbx-s31-e2e-$$"
  mkdir -p "${XDRIVE_SAFE_PARENT}/data"

  make_mock_xray "${AGSBX_DIR_BIN}/xray" '26.9.20' 'yes'
  make_mock_singbox "${AGSBX_DIR_BIN}/sing-box" '1.14.0'
  install_dualcore_host_mocks "$$" "$AGSBX_SYSTEMD_UNIT_DIR"

  local cap_ok="${TEST_TMPDIR}/proc_cap_ok"
  printf 'Name:\tbash\nCapEff:\t0000000000002000\n' > "$cap_ok"
  AGSBX_PROC_SELF_STATUS="$cap_ok"

  local saved_path="$PATH"
  PATH="${MOCK_BIN}:${PATH}"

  # 4A. Verify fail-closed exit 6 gates for remaining P5 features BEFORE touching host
  agsbx_opt_reset
  agsbx_opt_set shypt '22443'
  agsbx_opt_set cert 'interactive'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 6 ]
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]

  # Explicitly simulate unloaded subscription domain handler in an isolated subshell (survives S5.1 enablement)
  agsbx_opt_reset
  agsbx_opt_set shypt '22443'
  agsbx_opt_set sub 'y'
  agsbx_spec_normalize install
  local sub_gate_rc=0
  (
    unset -f agsbx_sub_resolve_plan
    agsbx_engine_deploy_run install
  ) || sub_gate_rc=$?
  [ "$sub_gate_rc" -eq 6 ]
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]

  # 4B. E2E Install Sing-box (shypt + tupt + arpt + sspt + vmpt + sopt)
  # Listeners appear only once agsbx-singbox.service transitions to active in Stage 4
  printf '22446:sing-box:%s\n22447:sing-box:%s\n22448:sing-box:%s\n22449:sing-box:%s\n' "$$" "$$" "$$" "$$" > "${MOCK_STATE}/singbox_tcp_listeners"
  printf '22443:sing-box:%s\n22444:sing-box:%s\n22447:sing-box:%s\n' "$$" "$$" "$$" > "${MOCK_STATE}/singbox_udp_listeners"

  agsbx_opt_reset
  agsbx_opt_set shypt '22443'
  agsbx_opt_set tupt '22444'
  agsbx_opt_set arpt '22446'
  agsbx_opt_set sspt '22447'
  agsbx_opt_set vmpt '22448'
  agsbx_opt_set sopt '22449'
  agsbx_opt_set name 'SB Edge'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  [ -f "${AGSBX_FILE_INSTALL_JSON}" ]
  [ -f "${AGSBX_DIR_CONFIG}/sing-box.json" ]
  [ -f "${AGSBX_FILE_CERT_ACTIVE}" ]
  [ -f "${AGSBX_DIR_EXPORT}/jh.txt" ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-singbox.service")" = 'active' ]

  # jh.txt contains subscription protocols ONLY (no ss:// or socks5://)
  grep -q '^hysteria2://' "${AGSBX_DIR_EXPORT}/jh.txt"
  grep -q '^tuic://' "${AGSBX_DIR_EXPORT}/jh.txt"
  grep -q '^anytls://' "${AGSBX_DIR_EXPORT}/jh.txt"
  grep -q '^vmess://' "${AGSBX_DIR_EXPORT}/jh.txt"
  ! grep -q '^ss://' "${AGSBX_DIR_EXPORT}/jh.txt"
  ! grep -q '^socks5://' "${AGSBX_DIR_EXPORT}/jh.txt"

  # list includes both subscription and secondary URLs; status reports singbox version without secrets
  run agsbx_export_list_run basic
  [ "$status" -eq 0 ]
  [[ "$output" == *'hysteria2://'* ]]
  [[ "$output" == *'ss://2022-blake3-aes-256-gcm:'* ]]
  [[ "$output" == *'socks5://agsbx-'* ]]

  run agsbx_diag_status_run
  [ "$status" -eq 0 ]
  [[ "$output" == *'Service [singbox]: state=active'*'version=1.14.0'* ]]

  # 4C. E2E `rep` switching from Sing-box to Xray (vlpt + xdns + xicmp + xdrive local + sopt)
  printf '23443:xray:%s\n23880:xray:%s\n' "$$" "$$" > "${MOCK_STATE}/xray_tcp_listeners"
  printf '53:xray:%s\n23880:xray:%s\n' "$$" "$$" > "${MOCK_STATE}/xray_udp_listeners"

  agsbx_opt_reset
  agsbx_opt_set vlpt '23443'
  agsbx_opt_set xdns 'y'
  agsbx_opt_set xdnsym 'dns.example.org'
  agsbx_opt_set xicmp 'y'
  agsbx_opt_set xdrive 'y'
  agsbx_opt_set xdriveservice 'local'
  agsbx_opt_set xdrivefolder "${XDRIVE_SAFE_PARENT}/data"
  agsbx_opt_set sopt '23880'
  agsbx_opt_set name 'XR Edge'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize rep
  run agsbx_engine_deploy_run rep
  [ "$status" -eq 0 ]

  # Retired singbox service was stopped & disabled; xray is active; all 3 special client JSONs exist (0600)
  [ "$(cat "${MOCK_STATE}/act.agsbx-singbox.service")" = 'inactive' ]
  [ "$(cat "${MOCK_STATE}/en.agsbx-singbox.service")" = 'disabled' ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-xray.service")" = 'active' ]
  [ -f "${AGSBX_DIR_EXPORT}/xdns-client.json" ]
  [ -f "${AGSBX_DIR_EXPORT}/xicmp-client.json" ]
  [ -f "${AGSBX_DIR_EXPORT}/xdrive-client.json" ]

  # list prints xdrive path ONLY (never embeds xdriveSettings in output)
  run agsbx_export_list_run basic
  [ "$status" -eq 0 ]
  [[ "$output" == *'xdrive-client.json'* ]]
  [[ "$output" != *'xdriveSettings'* ]]

  # export --format=json --out omits xdrive-client.json by default; includes it with --include-storage-secrets
  local out_def="${TEST_TMPDIR}/exp_default"
  local out_sec="${TEST_TMPDIR}/exp_secrets"
  mkdir -p "$out_def" "$out_sec"

  run agsbx_export_files_run --format=json --out="$out_def"
  [ "$status" -eq 0 ]
  [ -f "${out_def}/xdns-client.json" ]
  [ -f "${out_def}/xicmp-client.json" ]
  [ ! -e "${out_def}/xdrive-client.json" ]

  run agsbx_export_files_run --format=json --out="$out_sec" --include-storage-secrets
  [ "$status" -eq 0 ]
  [ -f "${out_sec}/xdns-client.json" ]
  [ -f "${out_sec}/xicmp-client.json" ]
  [ -f "${out_sec}/xdrive-client.json" ]

  PATH="$saved_path"
}

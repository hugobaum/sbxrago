#!/usr/bin/env bats
# Linux CI unit, boundary & E2E tests for Phase 5 / S5.2 (Unified Export & #24 Redacted Summary):
# - Single-source consistency across export/jh.txt, export/clmi.yaml, `list`, `export`, and HTTPS subscription
# - Strict contracts/protocols.json Mihomo eligibility (vlpt/xhypt/shypt/tupt/vmpt/mieru; excludes FM & non-Mihomo)
# - R3-15 TUIC & R3-16 Hy2 obfs fail-closed consistency in Mihomo YAML
# - R3-01 publish (removes stale clmi.yaml) vs refresh-local (preserves existing clmi.yaml)
# - R3-05 auth/state anomaly fail-closed (closes public entry, hides sub links, emits summary warning)
# - R3-06 pending.kv mutation guard across rep/sub plan, export refresh, and cert rotate
# - Post-mutation export + subscription consistency: Argo temp domain sync, Mita hot reload, cert rotate/rollback
# - #24 redacted summary & showlinks=auto|y|n contract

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
  AGSBX_WEBSBX_DIR="${TEST_TMPDIR}/websbx"
  AGSBX_SYSTEMD_UNIT_DIR="${TEST_TMPDIR}/systemd"
  AGSBX_SERVICE_BACKEND='systemd'
  AGSBX_SERVER_HOST='203.0.113.77'
  AGSBX_HEALTH_RETRY_MAX=1
  AGSBX_HEALTH_RETRY_INTERVAL=1
  AGSBX_ARGO_TEMP_WAIT_TRIES=2
  AGSBX_ARGO_TEMP_POLL_SLEEP=0.1
  AGSBX_TRUST_CAFILE="${CA_DIR}/ca.crt"
  mkdir -p "$AGSBX_SYSTEMD_UNIT_DIR"
  agsbx_paths_init "${TEST_TMPDIR}/root"
  mkdir -p "${AGSBX_DIR_TX}"
}

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p5-exp.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
  MOCK_STATE="${TEST_TMPDIR}/mock_state"
  MOCK_BIN="${TEST_TMPDIR}/mock_bin"
  CA_DIR="${TEST_TMPDIR}/ca"
  EXT_CERT_DIR="${TEST_TMPDIR}/ext_certs"
  mkdir -p "$MOCK_STATE" "$MOCK_BIN" "$CA_DIR" "$EXT_CERT_DIR"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
}

make_test_ca() {
  openssl ecparam -genkey -name prime256v1 -out "${CA_DIR}/ca.key" 2>/dev/null
  chmod 0600 -- "${CA_DIR}/ca.key"
  cat > "${CA_DIR}/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = Airgosbx S5.2 CI Test Root CA
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
  openssl req -new -x509 -days 365 -key "${CA_DIR}/ca.key" -out "${CA_DIR}/ca.crt" \
    -config "${CA_DIR}/ca.cnf" 2>/dev/null
}

issue_leaf_cert() {
  local domain="${1:-sub.example.test}"
  local out_crt="${2:-${EXT_CERT_DIR}/leaf.crt}"
  local out_key="${3:-${EXT_CERT_DIR}/leaf.key}"
  openssl ecparam -genkey -name prime256v1 -out "$out_key" 2>/dev/null
  chmod 0600 -- "$out_key"
  openssl req -new -key "$out_key" -subj "/CN=${domain}" -out "${EXT_CERT_DIR}/leaf.csr" 2>/dev/null
  cat > "${EXT_CERT_DIR}/leaf.ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:${domain}
EOF
  openssl x509 -req -in "${EXT_CERT_DIR}/leaf.csr" -CA "${CA_DIR}/ca.crt" -CAkey "${CA_DIR}/ca.key" \
    -CAcreateserial -out "$out_crt" -days 30 -extfile "${EXT_CERT_DIR}/leaf.ext" >/dev/null 2>&1
  chmod 0600 -- "$out_key" "$out_crt"
  rm -f -- "${EXT_CERT_DIR}/leaf.csr" "${EXT_CERT_DIR}/leaf.ext"
}

make_mock_xray() {
  local dest="${1:-}"
  mkdir -p "${dest%/*}"
  cat > "$dest" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  version) printf 'Xray 26.7.28 (Xray, Penetrates Everything.)\n'; exit 0 ;;
  x25519)
    printf 'PrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nPassword: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n'
    exit 0 ;;
  vlessenc)
    printf 'Authentication: ML-KEM-768, Post-Quantum\n"decryption": "mlkem768x25519plus.native.0rtt.dec-s52"\n"encryption": "mlkem768x25519plus.native.0rtt.enc-s52"\n'
    exit 0 ;;
  run)
    [ "${2:-}" = '-test' ] && [ "${3:-}" = '-c' ] && [ -f "${4:-}" ] && exit 0
    exit 1 ;;
  *) exit 1 ;;
esac
EOF
  chmod 0700 -- "$dest"
}

make_mock_singbox() {
  local dest="${1:-}"
  mkdir -p "${dest%/*}"
  cat > "$dest" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  version) printf 'sing-box version 1.14.0\n'; exit 0 ;;
  check)   [ "${2:-}" = '-c' ] && [ -f "${3:-}" ] && exit 0; exit 1 ;;
  *)       exit 1 ;;
esac
EOF
  chmod 0700 -- "$dest"
}

make_mock_cloudflared() {
  local dest="${1:-}"
  mkdir -p "${dest%/*}"
  cat > "$dest" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  --version|version) printf 'cloudflared version 2025.4.0 (built 2025-04-01-0000 UTC)\n'; exit 0 ;;
  *) exit 0 ;;
esac
EOF
  chmod 0700 -- "$dest"
}

make_mock_busybox() {
  local dest="${1:-${MOCK_BIN}/busybox}"
  cat > "$dest" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = 'httpd' ] && [ "${2:-}" = '--help' ]; then
  printf 'BusyBox mock httpd [-f] [-c FILE] [-p [IP:]PORT] [-h HOME]\n' >&2
  exit 0
fi
exit 0
EOF
  chmod 0755 -- "$dest"
}

make_mock_mita() {
  local dest="${1:-${MOCK_BIN}/mita}"
  cat > "$dest" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
case "\${1:-}" in
  version) printf '3.40.0\n'; exit 0 ;;
  status)
    if [ "\$(cat "\${state_dir}/act.mita.service" 2>/dev/null || true)" != 'active' ]; then
      printf 'rpc error: daemon stopped\n' >&2
      exit 1
    fi
    st=\$(cat "\${state_dir}/mita.rpc_state" 2>/dev/null || printf 'RUNNING')
    printf 'The mita server is %s.\n' "\$st"
    exit 0 ;;
  apply)
    [ "\${2:-}" = 'config' ] && [ -f "\${3:-}" ] && cp -- "\$3" "\${state_dir}/mita.live.json" && exit 0
    exit 1 ;;
  describe)
    [ "\${2:-}" = 'config' ] && [ -f "\${state_dir}/mita.live.json" ] && cat "\${state_dir}/mita.live.json" && exit 0
    exit 1 ;;
  reload)
    printf 'reload\n' >> "\${state_dir}/mita.reload.log"
    exit 0 ;;
  export)
    if [ "\${2:-}" = 'traffic-pattern' ]; then
      cat "\${state_dir}/mita.pattern" 2>/dev/null || printf 'CAEQABoGCAEQABgB\n'
      exit 0
    fi
    exit 1 ;;
  explain)
    [ "\${2:-}" = 'traffic-pattern' ] && [ -n "\${3:-}" ] && exit 0
    exit 1 ;;
  *) exit 1 ;;
esac
EOF
  chmod 0755 -- "$dest"
}

install_s52_host_mocks() {
  local live_pid="${1:-$$}"
  local unit_dir="${2:-${AGSBX_SYSTEMD_UNIT_DIR}}"
  local root_dir="${3:-${AGSBX_ROOT}}"

  make_mock_busybox "${MOCK_BIN}/busybox"
  make_mock_mita "${MOCK_BIN}/mita"

  _agsbx_sub_probe_httpd() {
    local work="$2" token="$3" expected="$4"
    _agsbx_sub_invoke_cgi "${work}/websbx/cgi-bin/sub" GET "/${token}/jhsub.txt" "$work" '' '' \
      && _agsbx_sub_cgi_hdr_has "${work}/cgi.hdr" 'Status: 200 OK' \
      && cmp -s -- "${work}/cgi.body" "$expected"
  }

  # Dynamic TLS fingerprint probe reflecting active certificate generation on disk
  agsbx_cert_probe_presented_sha256() {
    local cur_cert=''
    if [ -f "${AGSBX_FILE_CERT_ACTIVE:-}" ] && agsbx_kv_load "${AGSBX_FILE_CERT_ACTIVE}" MOCK_P_CERT 'cert_active' 1 2>/dev/null; then
      cur_cert=$(agsbx_kv_get MOCK_P_CERT 'cert_path' 2>/dev/null) || cur_cert=''
      if [ -n "$cur_cert" ] && [ -f "$cur_cert" ]; then
        agsbx_cert_fingerprint_sha256 "$cur_cert"
        return $?
      fi
    fi
    agsbx_cert_fingerprint_sha256 "${EXT_CERT_DIR}/leaf.crt"
  }

  cat > "${MOCK_BIN}/systemctl" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
unit_dir="${unit_dir}"
root_dir="${root_dir}"
live_pid="${live_pid}"
cmd=''
unit=''
for arg in "\$@"; do
  case "\$arg" in
    --no-pager|--value|-p|--property=*|--) continue ;;
    MainPID|LoadState|ActiveState|SubState|UnitFileState) continue ;;
    daemon-reload|start|stop|restart|reload|enable|disable|is-active|show)
      [ -z "\$cmd" ] && cmd="\$arg" ;;
    *.service)
      unit="\$arg" ;;
  esac
done

case "\$cmd" in
  daemon-reload) exit 0 ;;
  start|restart)
    if [ "\$unit" = 'agsbx-sub-httpd.service' ]; then
      start_sh="\${root_dir}/sub/http-start.sh"
      [ -x "\$start_sh" ] && "\$start_sh" --check >/dev/null 2>&1 || exit 1
    fi
    if [ "\$unit" = 'agsbx-argo.service' ] && [ -f "\${state_dir}/argo_next_domain" ]; then
      dom=\$(cat "\${state_dir}/argo_next_domain")
      mkdir -p "\${root_dir}/logs"
      printf 'INF |  https://%s\n' "\$dom" >> "\${root_dir}/logs/cloudflared.log"
    fi
    printf 'active\n' > "\${state_dir}/act.\${unit}"
    exit 0 ;;
  stop)
    printf 'inactive\n' > "\${state_dir}/act.\${unit}"
    exit 0 ;;
  enable)
    printf 'enabled\n' > "\${state_dir}/en.\${unit}"
    exit 0 ;;
  disable)
    printf 'disabled\n' > "\${state_dir}/en.\${unit}"
    exit 0 ;;
  is-active)
    st=\$(cat "\${state_dir}/act.\${unit}" 2>/dev/null || printf 'inactive')
    printf '%s\n' "\$st"
    [ "\$st" = 'active' ] && exit 0
    exit 3 ;;
  show)
    if [ ! -f "\${unit_dir}/\${unit}" ]; then
      printf 'LoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=not-found\nMainPID=0\n'
      exit 0
    fi
    st=\$(cat "\${state_dir}/act.\${unit}" 2>/dev/null || printf 'inactive')
    en=\$(cat "\${state_dir}/en.\${unit}" 2>/dev/null || printf 'disabled')
    pid='0'; sub='dead'
    if [ "\$st" = 'active' ]; then
      pid="\$live_pid"; sub='running'
    fi
    printf 'LoadState=loaded\nActiveState=%s\nSubState=%s\nUnitFileState=%s\nMainPID=%s\n' "\$st" "\$sub" "\$en" "\$pid"
    exit 0 ;;
esac
exit 0
EOF
  chmod 0755 -- "${MOCK_BIN}/systemctl"

  cat > "${MOCK_BIN}/ss" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
root_dir="${root_dir}"
live_pid="${live_pid}"
want_tcp=0
want_udp=0
for arg in "\$@"; do
  case "\$arg" in *t*) want_tcp=1 ;; esac
  case "\$arg" in *u*) want_udp=1 ;; esac
done

ports_kv="\${root_dir}/state/ports.kv"
sub_cfg="\${root_dir}/sub/config.kv"
sb_act=\$(cat "\${state_dir}/act.agsbx-singbox.service" 2>/dev/null || printf 'inactive')
xr_act=\$(cat "\${state_dir}/act.agsbx-xray.service" 2>/dev/null || printf 'inactive')
sub_act=\$(cat "\${state_dir}/act.agsbx-sub-httpd.service" 2>/dev/null || printf 'inactive')
mita_act=\$(cat "\${state_dir}/act.mita.service" 2>/dev/null || printf 'inactive')

read_kv_val() {
  K="\$2" LC_ALL=C awk -F= '\$1 == ENVIRON["K"] { print \$2; exit }' "\$1" 2>/dev/null
}

if [ "\$want_tcp" -eq 1 ] && [ -f "\$ports_kv" ]; then
  for k in port.vlpt port.vmpt port.anpt port.sub_proxy; do
    p=\$(read_kv_val "\$ports_kv" "\$k")
    [ -n "\$p" ] || continue
    case "\$k" in
      port.vlpt)
        [ "\$xr_act" = 'active' ] && printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("xray",pid=%s,fd=3))\n' "\$p" "\$live_pid" ;;
      port.vmpt)
        if [ "\$xr_act" = 'active' ] && [ -f "\${root_dir}/config/xray.json" ]; then
          printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("xray",pid=%s,fd=4))\n' "\$p" "\$live_pid"
        elif [ "\$sb_act" = 'active' ] && [ -f "\${root_dir}/config/sing-box.json" ]; then
          printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("sing-box",pid=%s,fd=4))\n' "\$p" "\$live_pid"
        fi ;;
      port.anpt)
        [ "\$sb_act" = 'active' ] && printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("sing-box",pid=%s,fd=3))\n' "\$p" "\$live_pid" ;;
      port.sub_proxy)
        if [ "\$xr_act" = 'active' ] && [ -f "\${root_dir}/config/xray.json" ] && grep -q 'sub-https-proxy' "\${root_dir}/config/xray.json" 2>/dev/null; then
          printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("xray",pid=%s,fd=5))\n' "\$p" "\$live_pid"
        elif [ "\$sb_act" = 'active' ] && [ -f "\${root_dir}/config/sing-box.json" ] && grep -q 'sub-https-proxy' "\${root_dir}/config/sing-box.json" 2>/dev/null; then
          printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("sing-box",pid=%s,fd=5))\n' "\$p" "\$live_pid"
        fi ;;
    esac
  done
  if [ "\$sub_act" = 'active' ] && [ -f "\$sub_cfg" ]; then
    bp=\$(read_kv_val "\$sub_cfg" 'backend_port')
    [ -n "\$bp" ] && printf 'LISTEN 0 128 127.0.0.1:%s 0.0.0.0:* users:(("busybox",pid=%s,fd=6))\n' "\$bp" "\$live_pid"
  fi
fi
if [ "\$want_udp" -eq 1 ] && [ -f "\$ports_kv" ]; then
  for k in port.shypt port.tupt port.xhypt port.mieru; do
    p=\$(read_kv_val "\$ports_kv" "\$k")
    [ -n "\$p" ] || continue
    case "\$k" in
      port.shypt|port.tupt)
        [ "\$sb_act" = 'active' ] && printf 'UNCONN 0 0 0.0.0.0:%s 0.0.0.0:* users:(("sing-box",pid=%s,fd=7))\n' "\$p" "\$live_pid" ;;
      port.xhypt)
        [ "\$xr_act" = 'active' ] && printf 'UNCONN 0 0 0.0.0.0:%s 0.0.0.0:* users:(("xray",pid=%s,fd=7))\n' "\$p" "\$live_pid" ;;
      port.mieru)
        [ "\$mita_act" = 'active' ] && printf 'UNCONN 0 0 0.0.0.0:%s 0.0.0.0:* users:(("mita",pid=%s,fd=8))\n' "\$p" "\$live_pid" ;;
    esac
  done
fi
exit 0
EOF
  chmod 0755 -- "${MOCK_BIN}/ss"

  # Mock crontab so temporary Argo @reboot cron does not touch host
  cat > "${MOCK_BIN}/crontab" <<EOF
#!/usr/bin/env bash
f="${MOCK_STATE}/crontab.txt"
if [ "\${1:-}" = '-l' ]; then
  if [ -s "\$f" ]; then
    cat "\$f"
    exit 0
  fi
  printf 'no crontab for %s\n' "\$(id -un)" >&2
  exit 1
fi
if [ "\${1:-}" = '-' ]; then
  cat > "\$f"
  exit 0
fi
[ -f "\${1:-}" ] && { cp -- "\$1" "\$f"; exit 0; }
exit 0
EOF
  chmod 0755 -- "${MOCK_BIN}/crontab"
}

call_live_cgi() {
  local method="${1:-GET}"
  local path_info="${2:-}"
  local ctype="${3:-}"
  local body_str="${4:-}"
  local out_dir="${TEST_TMPDIR}/cgi_out"
  mkdir -p "$out_dir"
  local bfile=''
  if [ -n "$body_str" ]; then
    bfile="${out_dir}/req.body"
    printf '%s' "$body_str" > "$bfile"
  fi
  _agsbx_sub_invoke_cgi "${AGSBX_FILE_SUB_GATEWAY}" "$method" "$path_info" "$out_dir" "$ctype" "$bfile"
}

# --- Test 1: Single-Source Multi-Protocol Export (jh.txt, clmi.yaml, list, export), FM Exclusion, R3-15/R3-16 ---

@test "S5.2 unified export: single-source jh.txt/clmi.yaml/list/export across 6 Mihomo protocols, FM/non-Mihomo exclusions, R3-15 & R3-16" {
  load_all_modules
  mkdir -p "${AGSBX_DIR_META}" "${AGSBX_DIR_STATE}" "${AGSBX_DIR_SECRETS}/xray-profiles" \
    "${AGSBX_DIR_CONFIG}" "${AGSBX_DIR_EXPORT}" "${AGSBX_DIR_CERTS}"

  local uuid='11111111-2222-4333-8444-555555555555'
  local obfs='SalamanderPass2026'
  local cert_sha=''
  local protos='vlpt xhpt xhypt shypt tupt vmpt mieru anpt sspt sopt xdns xdrive'

  # Populate single committed state covering all 6 Mihomo-eligible + 6 excluded protocols
  printf '%s\n' "$uuid" > "${AGSBX_DIR_SECRETS}/uuid"
  printf '%s\n' "$obfs" > "${AGSBX_DIR_SECRETS}/obfs_pass"
  chmod 0600 -- "${AGSBX_DIR_SECRETS}/uuid" "${AGSBX_DIR_SECRETS}/obfs_pass"

  agsbx_kv_clear T_RE && agsbx_kv_set T_RE 'private_key' 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' \
    && agsbx_kv_set T_RE 'public_key' 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' \
    && agsbx_kv_set T_RE 'short_id' '0123456789abcdef' && agsbx_kv_set T_RE 'sni' 'www.apple.com' \
    && agsbx_kv_write "${AGSBX_DIR_SECRETS}/reality-xray.kv" T_RE 'reality_keypair' 1 0600
  agsbx_kv_clear T_VE \
    && agsbx_kv_set T_VE 'decryption' 'mlkem768x25519plus.native.0rtt.dec-s52' \
    && agsbx_kv_set T_VE 'encryption' 'mlkem768x25519plus.native.0rtt.enc-s52' \
    && agsbx_kv_write "${AGSBX_DIR_SECRETS}/vlessenc-xray.kv" T_VE 'vlessenc_keypair' 1 0600
  agsbx_secrets_prepare_ss2022_kv "${AGSBX_DIR_SECRETS}/ss2022.kv" '' '' T_SS
  agsbx_secrets_prepare_socks_kv "${AGSBX_DIR_SECRETS}/socks.kv" '' T_SO
  agsbx_kv_clear T_MI && agsbx_kv_set T_MI 'username' 'mieruuser' && agsbx_kv_set T_MI 'password' 'mierupass-init-2026' \
    && agsbx_kv_set T_MI 'traffic_seed' '12345' \
    && agsbx_kv_write "${AGSBX_FILE_SECRET_MIERU}" T_MI 'mieru_credentials' 1 0600
  agsbx_kv_clear T_TP \
    && agsbx_kv_set T_TP 'path.xh' '/0123456789abcdef0123456789abcdef' \
    && agsbx_kv_set T_TP 'path.vm' '/fedcba9876543210fedcba9876543210' \
    && agsbx_kv_write "${AGSBX_FILE_STATE_PATHS}" T_TP 'transport_paths' 1 0600

  agsbx_secrets_prepare_selfsigned_cert "${AGSBX_FILE_CERT_ACTIVE}" "${AGSBX_DIR_CERTS}" T_CERT
  cert_sha=$(agsbx_kv_get T_CERT 'sha256')
  local cert_path='' cert_key=''
  cert_path=$(agsbx_kv_get T_CERT 'cert_path')
  cert_key=$(agsbx_kv_get T_CERT 'key_path')

  agsbx_kv_clear T_MST && agsbx_kv_set T_MST 'managed' 'yes' && agsbx_kv_set T_MST 'protocol' 'UDP' \
    && agsbx_kv_set T_MST 'port' '21000' && agsbx_kv_set T_MST 'port_range' '' \
    && agsbx_kv_set T_MST 'mtu' '1400' && agsbx_kv_set T_MST 'mux' 'MULTIPLEXING_LOW' \
    && agsbx_kv_set T_MST 'handshake' 'HANDSHAKE_STANDARD' && agsbx_kv_set T_MST 'traffic_pattern' 'CAEQABoGCAEQABgB' \
    && agsbx_kv_write "${AGSBX_FILE_STATE_MITA}" T_MST 'mita_state' 1 0600

  local p pfx
  for p in vlpt xhpt xhypt vmpt; do
    [ "$p" = 'xhypt' ] && pfx='hy' || pfx="${p%pt}"
    agsbx_kv_clear T_PR && agsbx_kv_set T_PR 'proto' "$p" && agsbx_kv_set T_PR 'prefix' "$pfx" \
      && agsbx_kv_set T_PR 'client_mode' 'auto' \
      && agsbx_kv_set T_PR 'has_extra' 'no' && agsbx_kv_set T_PR 'has_fm' 'no' && agsbx_kv_set T_PR 'fm_masks' 'none' \
      && agsbx_kv_write "${AGSBX_DIR_SECRETS}/xray-profiles/${p}.kv" T_PR 'xray_profile' 1 0600
  done

  agsbx_kv_clear T_PORTS \
    && agsbx_kv_set T_PORTS 'port.vlpt' '14443' && agsbx_kv_set T_PORTS 'port.xhpt' '14444' \
    && agsbx_kv_set T_PORTS 'port.xhypt' '14445' && agsbx_kv_set T_PORTS 'port.shypt' '14446' \
    && agsbx_kv_set T_PORTS 'port.tupt' '14447' && agsbx_kv_set T_PORTS 'port.vmpt' '14448' \
    && agsbx_kv_set T_PORTS 'port.mieru' '21000' && agsbx_kv_set T_PORTS 'port.anpt' '14449' \
    && agsbx_kv_set T_PORTS 'port.sspt' '14450' && agsbx_kv_set T_PORTS 'port.sopt' '14451' \
    && agsbx_kv_write "${AGSBX_FILE_STATE_PORTS}" T_PORTS 'ports' 1 0600

  agsbx_kv_clear T_DEP \
    && agsbx_kv_set T_DEP 'protocols' "$protos" && agsbx_kv_set T_DEP 'cores' 'xray singbox mita' \
    && agsbx_kv_set T_DEP 'server_addr' '203.0.113.77' && agsbx_kv_set T_DEP 'node_name' 'S52 Edge' \
    && agsbx_kv_set T_DEP 'cdn_domain' 'cdn.example.test' \
    && agsbx_kv_set T_DEP 'argo_target' 'vmpt' && agsbx_kv_set T_DEP 'argo_domain' 'edge-s52.trycloudflare.com' \
    && agsbx_kv_set T_DEP 'hop_xhypt' '20000:20010' && agsbx_kv_set T_DEP 'hop_shypt' '30000:30010' \
    && agsbx_kv_set T_DEP 'xdns_domain' 'dns.example.test' && agsbx_kv_set T_DEP 'xdns_resolver' '8.8.8.8:53' \
    && agsbx_kv_set T_DEP 'sub_enabled' 'no' \
    && agsbx_kv_write "${AGSBX_FILE_STATE_DEPLOY}" T_DEP 'deployment' 1 0600

  # Effective sing-box.json with matching hy2-sb obfs (R3-16) & tuic5-sb creds (R3-15)
  cat > "${AGSBX_DIR_CONFIG}/sing-box.json" <<EOF
{
  "inbounds": [
    {
      "type": "hysteria2",
      "tag": "hy2-sb",
      "listen_port": 14446,
      "obfs": {"type": "salamander", "password": "${obfs}"},
      "users": [{"password": "${uuid}"}]
    },
    {
      "type": "tuic",
      "tag": "tuic5-sb",
      "listen_port": 14447,
      "users": [{"uuid": "${uuid}", "password": "${uuid}"}],
      "tls": {
        "enabled": true,
        "certificate_path": "${cert_path}",
        "key_path": "${cert_key}"
      }
    }
  ]
}
EOF
  chmod 0600 -- "${AGSBX_DIR_CONFIG}/sing-box.json"

  printf '{"storage_secret":"TOP_SECRET_DRIVE_TOKEN"}\n' > "${AGSBX_DIR_EXPORT}/xdrive-client.json"
  chmod 0600 -- "${AGSBX_DIR_EXPORT}/xdrive-client.json"
  agsbx_install_json_write '20261225T010000Z-install-22334455' ''

  # 1. Unified render produces both jh.txt and clmi.yaml from the same persisted state
  run agsbx_export_refresh_committed 'publish'
  [ "$status" -eq 0 ]
  [ -s "${AGSBX_DIR_EXPORT}/jh.txt" ]
  [ -s "${AGSBX_DIR_EXPORT}/clmi.yaml" ]

  # Verify all 6 eligible protocols (including CDN + Argo 443/80 + hops + selfsigned fingerprint + obfs + mieru)
  grep -q 'name: "S52 Edge-vlpt"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'encryption: "mlkem768x25519plus.native.0rtt.enc-s52"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'name: "S52 Edge-xhypt"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'ports: "20000-20010"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'name: "S52 Edge-shypt"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'ports: "30000-30010"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q "obfs-password: \"${obfs}\"" "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q "fingerprint: \"${cert_sha}\"" "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'name: "S52 Edge-tupt"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'type: tuic' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'name: "S52 Edge-vmpt"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'name: "S52 Edge-vmpt-cdn"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'Host: "cdn.example.test"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'name: "S52 Edge-vmpt-argo-443"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'name: "S52 Edge-vmpt-argo-80"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'Host: "edge-s52.trycloudflare.com"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'name: "S52 Edge-mieru"' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q 'traffic-pattern: "CAEQABoGCAEQABgB"' "${AGSBX_DIR_EXPORT}/clmi.yaml"

  # Strictly zero excluded protocols in clmi.yaml
  ! grep -qE 'S52 Edge-(xhpt|anpt|sspt|sopt|xdns|xdrive)' "${AGSBX_DIR_EXPORT}/clmi.yaml"

  # 2. FinalMask exclusion: vlpt with has_fm=yes is omitted cleanly from clmi.yaml (never stripped!)
  agsbx_kv_load "${AGSBX_DIR_SECRETS}/xray-profiles/vlpt.kv" T_VL_FM 'xray_profile' 1
  agsbx_kv_set T_VL_FM 'has_fm' 'yes'
  agsbx_kv_write "${AGSBX_DIR_SECRETS}/xray-profiles/vlpt.kv" T_VL_FM 'xray_profile' 1 0600
  run agsbx_export_files_run --format=clash
  [ "$status" -eq 0 ]
  [[ "$output" == 'mixed-port: 7890'* ]]
  [[ "$output" != *'[INFO]'* ]]
  [[ "$output" != *'S52 Edge-vlpt'* ]]
  [[ "$output" == *'S52 Edge-shypt'* ]]
  agsbx_kv_set T_VL_FM 'has_fm' 'no'
  agsbx_kv_write "${AGSBX_DIR_SECRETS}/xray-profiles/vlpt.kv" T_VL_FM 'xray_profile' 1 0600

  # 3. R3-16 Hy2 obfs mismatch & R3-15 TUIC empty password fail closed (exit 3)
  cp -- "${AGSBX_DIR_CONFIG}/sing-box.json" "${TEST_TMPDIR}/sb.good.json"
  sed 's/SalamanderPass2026/WrongObfsValue/' "${TEST_TMPDIR}/sb.good.json" > "${AGSBX_DIR_CONFIG}/sing-box.json"
  run agsbx_export_files_run --format=clash
  [ "$status" -eq 3 ]

  sed 's/"uuid": "'"${uuid}"'", "password": "'"${uuid}"'"/"uuid": "'"${uuid}"'", "password": ""/' "${TEST_TMPDIR}/sb.good.json" > "${AGSBX_DIR_CONFIG}/sing-box.json"
  run agsbx_export_files_run --format=clash
  [ "$status" -eq 3 ]
  cp -- "${TEST_TMPDIR}/sb.good.json" "${AGSBX_DIR_CONFIG}/sing-box.json"

  # 4. `export --format=all --out` writes jh.txt + clmi.yaml + xdns-client.json, gates xdrive secrets
  local out1="${TEST_TMPDIR}/exp_default" out2="${TEST_TMPDIR}/exp_with_xdrive"
  mkdir -p "$out1" "$out2"
  run agsbx_export_files_run --format=all --out="$out1"
  [ "$status" -eq 0 ]
  cmp -s "${AGSBX_DIR_EXPORT}/jh.txt" "${out1}/jh.txt"
  cmp -s "${AGSBX_DIR_EXPORT}/clmi.yaml" "${out1}/clmi.yaml"
  [ -s "${out1}/xdns-client.json" ]
  [ ! -e "${out1}/xdrive-client.json" ]

  run agsbx_export_files_run --format=all --out="$out2" --include-storage-secrets
  [ "$status" -eq 0 ]
  cmp -s "${AGSBX_DIR_EXPORT}/xdrive-client.json" "${out2}/xdrive-client.json"

  # 5. `list` text/redacted/JSON contract (never leaks xdrive storage secret)
  run agsbx_export_list_run full --redact
  [ "$status" -eq 0 ]
  [[ "$output" == *'<redacted>'* ]]
  [[ "$output" != *"$uuid"* ]]
  [[ "$output" != *'TOP_SECRET_DRIVE_TOKEN'* ]]

  run agsbx_export_list_run basic --format=json
  [ "$status" -eq 0 ]
  printf '%s\n' "$output" > "${TEST_TMPDIR}/list.json"
  local list_flat
  list_flat=$(agsbx_json_flatten "${TEST_TMPDIR}/list.json")
  [[ "$list_flat" == *'/nodes/0/protocol'*'vlpt'* ]]
  [[ "$list_flat" == *'xdrive-client.json'* ]]
  [[ "$list_flat" != *'TOP_SECRET_DRIVE_TOKEN'* ]]

  # 6. Zero Mihomo-eligible protocols returns AGSBX_EXPORT_CLASH_NONE (10) and creates NO fake file
  agsbx_kv_set T_DEP 'protocols' 'anpt' && agsbx_kv_set T_DEP 'cores' 'singbox' \
    && agsbx_kv_write "${AGSBX_FILE_STATE_DEPLOY}" T_DEP 'deployment' 1 0600
  local out3="${TEST_TMPDIR}/exp_none"
  mkdir -p "$out3"
  run agsbx_export_render_clash_yaml "${out3}/clmi.yaml" '203.0.113.77' 'S52' "${AGSBX_DIR_SECRETS}" T_PORTS 'anpt'
  [ "$status" -eq 10 ]
  [ ! -e "${out3}/clmi.yaml" ]
  run agsbx_export_files_run --format=clash --out="$out3"
  [ "$status" -eq 0 ]
  [ ! -e "${out3}/clmi.yaml" ]
}

# --- Test 2: R3-01 (publish vs refresh-local), R3-05 (auth anomaly fail-closed), R3-06 (pending guard) ---

@test "S5.2 guards: R3-01 publish vs refresh-local, R3-05 auth anomaly fail-closed & R3-06 pending mutation block" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  make_test_ca
  issue_leaf_cert 'sub.example.test'
  install_s52_host_mocks "$$"
  export PATH="${MOCK_BIN}:${PATH}"
  make_mock_xray "${AGSBX_DIR_BIN}/xray"

  local pass='S52SubPassWord__1234567890abcdef'
  local tok='S52SubToken_____1234567890abcdef'

  agsbx_opt_reset
  agsbx_opt_set vlpt '14443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subpt '2087'
  agsbx_opt_set subid "$tok"
  agsbx_opt_set subauth 'y'
  agsbx_opt_set subpass "$pass"
  agsbx_opt_set cert 'external'
  agsbx_opt_set certcrt "${EXT_CERT_DIR}/leaf.crt"
  agsbx_opt_set certkey "${EXT_CERT_DIR}/leaf.key"
  agsbx_opt_set certym 'sub.example.test'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]
  [ -s "${AGSBX_DIR_EXPORT}/clmi.yaml" ]
  [ -s "${AGSBX_WEBSBX_DIR}/${tok}/clmi.yaml" ]

  # `list` shows subscription URLs & clmi.yaml; `--redact` hides token and password
  run agsbx_export_list_run basic
  [ "$status" -eq 0 ]
  [[ "$output" == *"[sub-jhsub] https://sub.example.test:2087/cgi-bin/sub/${tok}/jhsub.txt (aes-v1)"* ]]
  [[ "$output" == *"[sub-clash] https://sub.example.test:2087/cgi-bin/sub/${tok}/clmi.yaml (aes-v1)"* ]]
  [[ "$output" == *"[sub-pass] ${pass}"* ]]

  run agsbx_export_list_run basic --redact
  [ "$status" -eq 0 ]
  [[ "$output" == *'[sub-pass] <redacted>'* ]]
  [[ "$output" != *"$tok"* ]]
  [[ "$output" != *"$pass"* ]]

  # R3-01: When zero Mihomo nodes render (vlpt FM active):
  #   - refresh-local PRESERVES existing export/clmi.yaml
  #   - publish REMOVES stale export/clmi.yaml & live websbx clmi.yaml (404)
  cp -- "${AGSBX_DIR_EXPORT}/clmi.yaml" "${TEST_TMPDIR}/clmi.orig.yaml"
  agsbx_kv_load "${AGSBX_DIR_SECRETS}/xray-profiles/vlpt.kv" T_VP 'xray_profile' 1
  agsbx_kv_set T_VP 'has_fm' 'yes'
  agsbx_kv_write "${AGSBX_DIR_SECRETS}/xray-profiles/vlpt.kv" T_VP 'xray_profile' 1 0600

  run agsbx_export_refresh_committed 'refresh-local'
  [ "$status" -eq 0 ]
  cmp -s "${TEST_TMPDIR}/clmi.orig.yaml" "${AGSBX_DIR_EXPORT}/clmi.yaml"

  run agsbx_export_refresh_committed 'publish'
  [ "$status" -eq 0 ]
  [ ! -e "${AGSBX_DIR_EXPORT}/clmi.yaml" ]
  [ ! -e "${AGSBX_WEBSBX_DIR}/${tok}/clmi.yaml" ]
  call_live_cgi GET "/${tok}/clmi.yaml" '' ''
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 404 Not Found'

  # Restore vlpt FM=no -> publish restores clmi.yaml cleanly
  agsbx_kv_set T_VP 'has_fm' 'no'
  agsbx_kv_write "${AGSBX_DIR_SECRETS}/xray-profiles/vlpt.kv" T_VP 'xray_profile' 1 0600
  run agsbx_export_refresh_committed 'publish'
  [ "$status" -eq 0 ]
  [ -s "${AGSBX_DIR_EXPORT}/clmi.yaml" ]
  [ -s "${AGSBX_WEBSBX_DIR}/${tok}/clmi.yaml" ]

  # R3-06: While sub/pending.kv exists, block password/mode plan, refresh, cert rotate, and hide sub links
  printf '# AIRGOSBX_KV_V1 schema=sub_pending version=1\n' > "${AGSBX_FILE_SUB_PENDING}"
  run agsbx_sub_resolve_plan rep T_BLOCKED_PLAN
  [ "$status" -eq 3 ]
  run agsbx_export_refresh_committed 'refresh'
  [ "$status" -eq 3 ]
  run agsbx_engine_cert_run rotate
  [ "$status" -eq 3 ]
  run agsbx_export_list_run basic
  [ "$status" -eq 0 ]
  [[ "$output" != *"$tok"* ]]
  [[ "$output" != *"$pass"* ]]
  run agsbx_export_list_run basic --format=json
  [ "$status" -eq 0 ]
  [[ "$output" == *'"state": "closed_anomaly"'* ]]
  rm -f -- "${AGSBX_FILE_SUB_PENDING}"

  # R3-05: Auth anomaly (tampered secrets/sub.pass) closes public entry, blocks refresh & cert rotate, hides links & warns in summary
  printf 'TamperedWrongPassword_99999999999999\n' > "${AGSBX_FILE_SECRET_SUB_PASS}"
  chmod 0600 -- "${AGSBX_FILE_SECRET_SUB_PASS}"
  run agsbx_export_refresh_committed 'refresh'
  [ "$status" -eq 3 ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-sub-httpd.service")" = 'inactive' ]
  grep -q '^public_state=closed$' "${AGSBX_FILE_SUB_CONFIG}"

  run agsbx_engine_cert_run rotate
  [ "$status" -eq 3 ]

  run agsbx_export_list_run basic
  [ "$status" -eq 0 ]
  [[ "$output" != *"$tok"* ]]
  [[ "$output" != *'TamperedWrongPassword'* ]]

  run agsbx_summary_print_redacted 'status'
  [ "$status" -eq 0 ]
  [[ "$output" == *'state=closed'* ]]
  [[ "$output" == *'R3-05'* ]]
  [[ "$output" != *"$tok"* ]]
  [[ "$output" != *"$pass"* ]]
}

# --- Test 3: Post-Mutation Consistency (Argo Temp Domain, Mita Hot Reload, Cert Rotate & Rollback) ---

@test "S5.2 post-mutation sync: Argo temp domain change, Mita hot reload & cert rotate/rollback keep jh.txt, clmi.yaml & live sub consistent" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  make_test_ca
  issue_leaf_cert 'sub.example.test'
  install_s52_host_mocks "$$"
  export PATH="${MOCK_BIN}:${PATH}"
  make_mock_xray "${AGSBX_DIR_BIN}/xray"
  make_mock_singbox "${AGSBX_DIR_BIN}/sing-box"
  make_mock_cloudflared "${AGSBX_DIR_BIN}/cloudflared"

  local pass='SyncSubPassWord_1234567890abcdef'
  local tok='SyncSubToken____1234567890abcdef'

  # 3A. Temporary Argo domain change -> updates jh.txt, clmi.yaml & live encrypted subscription
  printf 'alpha-one.trycloudflare.com\n' > "${MOCK_STATE}/argo_next_domain"
  agsbx_opt_reset
  agsbx_opt_set vmpt '15443'
  agsbx_opt_set argo 'vmpt'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subpt '2087'
  agsbx_opt_set subid "$tok"
  agsbx_opt_set subauth 'y'
  agsbx_opt_set subpass "$pass"
  agsbx_opt_set cert 'external'
  agsbx_opt_set certcrt "${EXT_CERT_DIR}/leaf.crt"
  agsbx_opt_set certkey "${EXT_CERT_DIR}/leaf.key"
  agsbx_opt_set certym 'sub.example.test'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  grep -q 'alpha-one.trycloudflare.com' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  call_live_cgi POST "/${tok}/clmi.yaml" 'text/plain' "$pass"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'
  grep -q 'alpha-one.trycloudflare.com' "${TEST_TMPDIR}/cgi_out/cgi.body"

  # Simulate cloudflared obtaining a new trycloudflare domain & run sync
  printf 'INF |  https://beta-two.trycloudflare.com\n' > "${AGSBX_DIR_LOGS}/cloudflared.log"
  run agsbx_argo_sync_temp_domain
  [ "$status" -eq 0 ]
  grep -q 'beta-two.trycloudflare.com' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  ! grep -q 'alpha-one.trycloudflare.com' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  call_live_cgi POST "/${tok}/clmi.yaml" 'text/plain' "$pass"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'
  grep -q 'beta-two.trycloudflare.com' "${TEST_TMPDIR}/cgi_out/cgi.body"
  ! grep -q 'alpha-one.trycloudflare.com' "${TEST_TMPDIR}/cgi_out/cgi.body"
  call_live_cgi POST "/${tok}/jhsub.txt" 'text/plain' "$pass"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'
  cmp -s "${AGSBX_DIR_EXPORT}/jh.txt" "${TEST_TMPDIR}/cgi_out/cgi.body"

  # 3B. Mita hot reload (`reload mita`) -> syncs secrets/mieru.kv, jh.txt, clmi.yaml & live subscription
  printf '[Unit]\nDescription=Mock Mita\n' > "${AGSBX_SYSTEMD_UNIT_DIR}/mita.service"
  printf 'active\n' > "${MOCK_STATE}/act.mita.service"
  printf 'RUNNING\n' > "${MOCK_STATE}/mita.rpc_state"
  printf 'CAEQABoGCAEQABgB\n' > "${MOCK_STATE}/mita.pattern"

  agsbx_kv_clear T_MC && agsbx_kv_set T_MC 'username' 'muser1' \
    && agsbx_kv_set T_MC 'password' 'old-mita-pass-1111' && agsbx_kv_set T_MC 'traffic_seed' '777' \
    && agsbx_kv_write "${AGSBX_FILE_SECRET_MIERU}" T_MC 'mieru_credentials' 1 0600
  agsbx_kv_clear T_MS && agsbx_kv_set T_MS 'managed' 'yes' && agsbx_kv_set T_MS 'protocol' 'UDP' \
    && agsbx_kv_set T_MS 'port' '21000' && agsbx_kv_set T_MS 'port_range' '' \
    && agsbx_kv_set T_MS 'mtu' '1400' && agsbx_kv_set T_MS 'mux' 'MULTIPLEXING_LOW' \
    && agsbx_kv_set T_MS 'handshake' 'HANDSHAKE_STANDARD' && agsbx_kv_set T_MS 'traffic_pattern' 'CAEQABoGCAEQABgB' \
    && agsbx_kv_write "${AGSBX_FILE_STATE_MITA}" T_MS 'mita_state' 1 0600
  agsbx_kv_load "${AGSBX_FILE_STATE_PORTS}" T_MP 'ports' 1
  agsbx_kv_set T_MP 'port.mieru' '21000'
  agsbx_kv_write "${AGSBX_FILE_STATE_PORTS}" T_MP 'ports' 1 0600
  agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" T_MD 'deployment' 1
  local cur_cores=''
  cur_cores=$(agsbx_kv_get T_MD 'cores')
  agsbx_kv_set T_MD 'protocols' 'vmpt mieru'
  agsbx_kv_set T_MD 'cores' "${cur_cores} mita"
  agsbx_kv_write "${AGSBX_FILE_STATE_DEPLOY}" T_MD 'deployment' 1 0600

  cat > "${AGSBX_DIR_CONFIG}/mita.json" <<'EOF'
{
  "portBindings": [{"port": 21000, "protocol": "UDP"}],
  "users": [{"name": "muser1", "password": "old-mita-pass-1111"}],
  "mtu": 1400,
  "loggingLevel": "INFO",
  "trafficPattern": {"seed": 777, "unlockAll": false}
}
EOF
  cp -- "${AGSBX_DIR_CONFIG}/mita.json" "${MOCK_STATE}/mita.live.json"
  run agsbx_export_refresh_committed 'publish'
  [ "$status" -eq 0 ]
  grep -q 'old-mita-pass-1111' "${AGSBX_DIR_EXPORT}/clmi.yaml"

  # Update only /users/0/password -> `reload mita` succeeds and propagates to secrets + exports + live sub
  sed 's/old-mita-pass-1111/reloaded-mita-pass-2026/' "${MOCK_STATE}/mita.live.json" > "${AGSBX_DIR_CONFIG}/mita.json"
  run agsbx_engine_service_ctl reload mita
  [ "$status" -eq 0 ]
  [[ "$output" != *'reloaded-mita-pass-2026'* ]]
  [[ "$output" != *"$pass"* ]]
  [[ "$output" != *"$tok"* ]]
  grep -q '^password=reloaded-mita-pass-2026$' "${AGSBX_FILE_SECRET_MIERU}"
  grep -q '^traffic_seed=777$' "${AGSBX_FILE_SECRET_MIERU}"
  grep -q 'reloaded-mita-pass-2026' "${AGSBX_DIR_EXPORT}/jh.txt"
  grep -q 'reloaded-mita-pass-2026' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  call_live_cgi POST "/${tok}/clmi.yaml" 'text/plain' "$pass"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'
  grep -q 'reloaded-mita-pass-2026' "${TEST_TMPDIR}/cgi_out/cgi.body"
  ! grep -q 'old-mita-pass-1111' "${TEST_TMPDIR}/cgi_out/cgi.body"

  # 3C. External cert rotate with sub=y keeps live subscription & exports consistent
  local sha_ext1 sha_ext2
  sha_ext1=$(agsbx_cert_fingerprint_sha256 "${EXT_CERT_DIR}/leaf.crt")
  issue_leaf_cert 'sub.example.test' "${EXT_CERT_DIR}/leaf.crt" "${EXT_CERT_DIR}/leaf.key"
  sha_ext2=$(agsbx_cert_fingerprint_sha256 "${EXT_CERT_DIR}/leaf.crt")
  [ "$sha_ext1" != "$sha_ext2" ]

  agsbx_opt_reset
  run agsbx_engine_cert_run rotate
  [ "$status" -eq 0 ]
  [[ "$output" != *"$pass"* ]]
  [[ "$output" != *"$tok"* ]]
  agsbx_cert_load_active "${AGSBX_DIR_CERTS}" T_CERT_G2
  [ "$(agsbx_kv_get T_CERT_G2 'sha256')" = "$sha_ext2" ]
  call_live_cgi POST "/${tok}/clmi.yaml" 'text/plain' "$pass"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'
  cmp -s "${AGSBX_DIR_EXPORT}/clmi.yaml" "${TEST_TMPDIR}/cgi_out/cgi.body"

  # 3D. Self-signed shypt cert rotate & rollback atomically updates & reverts clmi.yaml fingerprint + jh.txt pinSHA256
  AGSBX_SYSTEMD_UNIT_DIR="${TEST_TMPDIR}/systemd_ss"
  AGSBX_LOCK_FILE="${TEST_TMPDIR}/op_ss.lock"
  mkdir -p "$AGSBX_SYSTEMD_UNIT_DIR"
  rm -f -- "${MOCK_STATE}/act.agsbx-singbox.service" "${MOCK_STATE}/en.agsbx-singbox.service"
  agsbx_paths_init "${TEST_TMPDIR}/root_ss"
  mkdir -p "${AGSBX_DIR_TX}"
  make_mock_singbox "${AGSBX_DIR_BIN}/sing-box"
  install_s52_host_mocks "$$" "$AGSBX_SYSTEMD_UNIT_DIR" "$AGSBX_ROOT"
  agsbx_opt_reset
  agsbx_opt_set shypt '16443'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  agsbx_cert_load_active "${AGSBX_DIR_CERTS}" T_SS1
  local ss_sha1 ss_sha2
  ss_sha1=$(agsbx_kv_get T_SS1 'sha256')
  grep -q "fingerprint: \"${ss_sha1}\"" "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q "pinSHA256=${ss_sha1}" "${AGSBX_DIR_EXPORT}/jh.txt"

  agsbx_opt_reset
  run agsbx_engine_cert_run rotate
  [ "$status" -eq 0 ]
  agsbx_cert_load_active "${AGSBX_DIR_CERTS}" T_SS2
  ss_sha2=$(agsbx_kv_get T_SS2 'sha256')
  [ "$ss_sha1" != "$ss_sha2" ]
  grep -q "fingerprint: \"${ss_sha2}\"" "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q "pinSHA256=${ss_sha2}" "${AGSBX_DIR_EXPORT}/jh.txt"

  run agsbx_engine_cert_run rollback
  [ "$status" -eq 0 ]
  grep -q "fingerprint: \"${ss_sha1}\"" "${AGSBX_DIR_EXPORT}/clmi.yaml"
  grep -q "pinSHA256=${ss_sha1}" "${AGSBX_DIR_EXPORT}/jh.txt"
}

# --- Test 4: #24 Redacted Operational Summary & showlinks=auto|y|n Contract ---

@test "S5.2 summary (#24) & showlinks=auto|y|n: zero secret leakage and non-tainting exit 0" {
  load_all_modules
  mkdir -p "${AGSBX_DIR_META}" "${AGSBX_DIR_STATE}" "${AGSBX_DIR_SECRETS}/xray-profiles" "${AGSBX_DIR_EXPORT}"

  local uuid='99999999-8888-4777-8666-555555555555'
  printf '%s\n' "$uuid" > "${AGSBX_DIR_SECRETS}/uuid"
  chmod 0600 -- "${AGSBX_DIR_SECRETS}/uuid"
  agsbx_kv_clear T_R && agsbx_kv_set T_R 'private_key' 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' \
    && agsbx_kv_set T_R 'public_key' 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' \
    && agsbx_kv_set T_R 'short_id' 'abcdef0123456789' && agsbx_kv_set T_R 'sni' 'www.apple.com' \
    && agsbx_kv_write "${AGSBX_DIR_SECRETS}/reality-xray.kv" T_R 'reality_keypair' 1 0600
  agsbx_kv_clear T_V && agsbx_kv_set T_V 'decryption' 'none' && agsbx_kv_set T_V 'encryption' 'none' \
    && agsbx_kv_write "${AGSBX_DIR_SECRETS}/vlessenc-xray.kv" T_V 'vlessenc_keypair' 1 0600
  agsbx_kv_clear T_P && agsbx_kv_set T_P 'port.vlpt' '14443' \
    && agsbx_kv_write "${AGSBX_FILE_STATE_PORTS}" T_P 'ports' 1 0600
  agsbx_kv_clear T_D && agsbx_kv_set T_D 'protocols' 'vlpt' && agsbx_kv_set T_D 'cores' 'xray' \
    && agsbx_kv_set T_D 'server_addr' '203.0.113.77' && agsbx_kv_set T_D 'node_name' 'RedactedNode' \
    && agsbx_kv_set T_D 'sub_enabled' 'no' \
    && agsbx_kv_write "${AGSBX_FILE_STATE_DEPLOY}" T_D 'deployment' 1 0600
  agsbx_install_json_write '20261225T010000Z-install-33445566' ''
  run agsbx_export_refresh_committed 'publish'
  [ "$status" -eq 0 ]

  # 1. Redacted summary shows Exports & zero secrets
  run agsbx_summary_print_redacted 'status'
  [ "$status" -eq 0 ]
  [[ "$output" == *'Deployment: committed'* ]]
  [[ "$output" == *'Exports: jh.txt=present clmi.yaml=present'* ]]
  [[ "$output" != *"$uuid"* ]]
  [[ "$output" != *'vless://'* ]]

  # 2. showlinks=n and non-TTY showlinks=auto hide URIs/secrets; showlinks=y prints list basic
  run agsbx_summary_print_deploy_result 'n' 'install'
  [ "$status" -eq 0 ]
  [[ "$output" != *"$uuid"* ]]
  [[ "$output" != *'vless://'* ]]

  run bash -c '
    while IFS= read -r rel || [ -n "$rel" ]; do
      case "$rel" in ""|"#"*) continue ;; esac
      . "${1}/${rel}" || exit 99
    done < "${1}/scripts/modules.list"
    AGSBX_CONTRACTS_DIR="${1}/contracts"
    AGSBX_LOCK_FILE="$3"
    agsbx_paths_init "$2" || exit 99
    agsbx_summary_print_deploy_result auto install
  ' _ "$REPO_ROOT" "$AGSBX_ROOT" "$AGSBX_LOCK_FILE" </dev/null
  [ "$status" -eq 0 ]
  [[ "$output" != *"$uuid"* ]]
  [[ "$output" != *'vless://'* ]]

  run agsbx_summary_print_deploy_result 'y' 'install'
  [ "$status" -eq 0 ]
  [[ "$output" == *"vless://${uuid}@203.0.113.77:14443"* ]]

  # 3. Missing state never causes summary to return non-zero (#24)
  rm -f -- "${AGSBX_FILE_STATE_DEPLOY}"
  run agsbx_summary_print_redacted 'status'
  [ "$status" -eq 0 ]
}

#!/usr/bin/env bats
# Linux CI unit, boundary & E2E tests for Phase 5 / S5.1 (Subscription Asset Closure & 4-Step State Machine):
# - src/domain/subscription_assets.sh + src/domain/subscription.sh
# - plain-v1 / aes-v1 compatibility, 256-bit CSPRNG password, OpenSSL AES-128-CBC round-trip & FIPS exit 6
# - subauth=n mutex (exit 2) vs deferred aead-v2 (exit 6, no downgrade)
# - $HOME/websbx/ physical isolation, zero symlinks, unmanaged dir preservation
# - 4-step state machine: Step 1 candidate verify, Step 2 7-field pending + public close + swap,
#   Step 3 loopback verify + commit-before-open, Step 4 pre-commit rollback (independent proxy recovery)
#   & post-commit finalize-only retry (never resurrects old password)
# - Fail-closed on missing pending field, digest mismatch, generation mismatch
# - Standalone offline boot helper surviving app/releases/ pruning + S5.2 clmi.yaml / R3-06 interface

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
  AGSBX_SERVER_HOST='203.0.113.55'
  AGSBX_HEALTH_RETRY_MAX=1
  AGSBX_HEALTH_RETRY_INTERVAL=1
  AGSBX_TRUST_CAFILE="${CA_DIR}/ca.crt"
  mkdir -p "$AGSBX_SYSTEMD_UNIT_DIR"
  agsbx_paths_init "${TEST_TMPDIR}/root"
  mkdir -p "${AGSBX_DIR_TX}"
}

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p5-sub.XXXXXX")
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

make_test_ca_and_leaf() {
  local domain="${1:-sub.example.test}"
  openssl ecparam -genkey -name prime256v1 -out "${CA_DIR}/ca.key" 2>/dev/null
  chmod 0600 -- "${CA_DIR}/ca.key"
  cat > "${CA_DIR}/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = Airgosbx P5 CI Test Root CA
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
  openssl req -new -x509 -days 365 -key "${CA_DIR}/ca.key" -out "${CA_DIR}/ca.crt" \
    -config "${CA_DIR}/ca.cnf" 2>/dev/null

  openssl ecparam -genkey -name prime256v1 -out "${EXT_CERT_DIR}/leaf.key" 2>/dev/null
  chmod 0600 -- "${EXT_CERT_DIR}/leaf.key"
  openssl req -new -key "${EXT_CERT_DIR}/leaf.key" -subj "/CN=${domain}" \
    -out "${EXT_CERT_DIR}/leaf.csr" 2>/dev/null
  cat > "${EXT_CERT_DIR}/leaf.ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:${domain}
EOF
  openssl x509 -req -in "${EXT_CERT_DIR}/leaf.csr" -CA "${CA_DIR}/ca.crt" -CAkey "${CA_DIR}/ca.key" \
    -CAcreateserial -out "${EXT_CERT_DIR}/leaf.crt" -days 30 -extfile "${EXT_CERT_DIR}/leaf.ext" >/dev/null 2>&1
  chmod 0600 -- "${EXT_CERT_DIR}/leaf.key" "${EXT_CERT_DIR}/leaf.crt"
  rm -f -- "${EXT_CERT_DIR}/leaf.csr" "${EXT_CERT_DIR}/leaf.ext"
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

make_mock_xray() {
  local dest="${1:-}"
  mkdir -p "${dest%/*}"
  cat > "$dest" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  version) printf 'Xray 26.7.28 (Xray, Penetrates Everything.)\n'; exit 0 ;;
  x25519)
    if [ "${2:-}" = '-i' ]; then
      printf 'PrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nPassword: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n'
      exit 0
    fi
    printf 'PrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nPassword: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n'
    exit 0 ;;
  vlessenc)
    printf 'Authentication: ML-KEM-768, Post-Quantum\n"decryption": "mlkem768x25519plus.native.0rtt.dec-test-key"\n"encryption": "mlkem768x25519plus.native.0rtt.enc-test-key"\n'
    exit 0 ;;
  run)
    [ "${2:-}" = '-test' ] && [ "${3:-}" = '-c' ] && [ -f "${4:-}" ] && exit 0
    exit 1 ;;
  *) exit 1 ;;
esac
EOF
  chmod 0700 -- "$dest"
}

make_mock_busybox() {
  local dest="${1:-${MOCK_BIN}/busybox}"
  local mode="${2:-ok}"
  cat > "$dest" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = 'httpd' ] && [ "\${2:-}" = '--help' ]; then
  if [ "${mode}" = 'no_httpd' ]; then
    printf 'httpd: applet not found\n' >&2
    exit 127
  fi
  printf 'BusyBox mock httpd [-f] [-c FILE] [-p [IP:]PORT] [-h HOME]\n' >&2
  exit 0
fi
exit 0
EOF
  chmod 0755 -- "$dest"
}

install_sub_host_mocks() {
  local live_pid="${1:-$$}"
  local unit_dir="${2:-${TEST_TMPDIR}/systemd}"
  local root_dir="${3:-${TEST_TMPDIR}/root}"

  make_mock_busybox "${MOCK_BIN}/busybox" 'ok'

  # The mock httpd has no socket. Exercise the staged CGI wrapper and body
  # instead of adding a runtime flag that would bypass production acceptance.
  _agsbx_sub_probe_httpd() {
    local work="$2" token="$3" expected="$4"
    _agsbx_sub_invoke_cgi "${work}/websbx/cgi-bin/sub" GET "/${token}/jhsub.txt" "$work" '' '' \
      && _agsbx_sub_cgi_hdr_has "${work}/cgi.hdr" 'Status: 200 OK' \
      && cmp -s -- "${work}/cgi.body" "$expected"
  }

  cat > "${MOCK_BIN}/systemctl" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
unit_dir="${unit_dir}"
live_pid="${live_pid}"
cmd=''
unit=''
for arg in "\$@"; do
  case "\$arg" in
    --no-pager|--value|-p|--property=*) continue ;;
    --) continue ;;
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
    if [ -f "\${state_dir}/fail_start.\${unit}" ]; then
      rm -f -- "\${state_dir}/fail_start.\${unit}"
      printf 'mock start failure for %s\n' "\$unit" >&2
      exit 1
    fi
    if [ "\$unit" = 'agsbx-sub-httpd.service' ]; then
      start_sh="${root_dir}/sub/http-start.sh"
      [ -x "\$start_sh" ] && "\$start_sh" --check >/dev/null 2>&1 || exit 1
    fi
    printf 'active\n' > "\${state_dir}/act.\${unit}"
    printf '%s\n' "\$cmd" >> "\${state_dir}/svc.log.\${unit}"
    exit 0 ;;
  stop)
    printf 'inactive\n' > "\${state_dir}/act.\${unit}"
    printf 'stop\n' >> "\${state_dir}/svc.log.\${unit}"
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
    pid='0'
    sub='dead'
    if [ "\$st" = 'active' ]; then
      pid="\$live_pid"
      sub='running'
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
  case "\$arg" in
    *t*) want_tcp=1 ;;
  esac
  case "\$arg" in
    *u*) want_udp=1 ;;
  esac
done

ports_kv="\${root_dir}/state/ports.kv"
sub_cfg="\${root_dir}/sub/config.kv"
sb_act=\$(cat "\${state_dir}/act.agsbx-singbox.service" 2>/dev/null || printf 'inactive')
xr_act=\$(cat "\${state_dir}/act.agsbx-xray.service" 2>/dev/null || printf 'inactive')
sub_act=\$(cat "\${state_dir}/act.agsbx-sub-httpd.service" 2>/dev/null || printf 'inactive')

read_kv_val() {
  K="\$2" LC_ALL=C awk -F= '\$1 == ENVIRON["K"] { print \$2; exit }' "\$1" 2>/dev/null
}

if [ "\$want_tcp" -eq 1 ] && [ -f "\$ports_kv" ]; then
  for k in port.anpt port.vlpt port.sub_proxy; do
    p=\$(read_kv_val "\$ports_kv" "\$k")
    [ -n "\$p" ] || continue
    if [ "\$k" = 'port.anpt' ] && [ "\$sb_act" = 'active' ]; then
      printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("sing-box",pid=%s,fd=3))\n' "\$p" "\$live_pid"
    elif [ "\$k" = 'port.vlpt' ] && [ "\$xr_act" = 'active' ]; then
      printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("xray",pid=%s,fd=3))\n' "\$p" "\$live_pid"
    elif [ "\$k" = 'port.sub_proxy' ]; then
      if [ "\$xr_act" = 'active' ] && [ -f "\${root_dir}/config/xray.json" ] && grep -q 'sub-https-proxy' "\${root_dir}/config/xray.json" 2>/dev/null; then
        printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("xray",pid=%s,fd=4))\n' "\$p" "\$live_pid"
      elif [ "\$sb_act" = 'active' ] && [ -f "\${root_dir}/config/sing-box.json" ] && grep -q 'sub-https-proxy' "\${root_dir}/config/sing-box.json" 2>/dev/null; then
        printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("sing-box",pid=%s,fd=4))\n' "\$p" "\$live_pid"
      fi
    fi
  done
  if [ "\$sub_act" = 'active' ] && [ -f "\$sub_cfg" ]; then
    bp=\$(read_kv_val "\$sub_cfg" 'backend_port')
    [ -n "\$bp" ] && printf 'LISTEN 0 128 127.0.0.1:%s 0.0.0.0:* users:(("busybox",pid=%s,fd=5))\n' "\$bp" "\$live_pid"
  fi
fi
exit 0
EOF
  chmod 0755 -- "${MOCK_BIN}/ss"

  # Presented TLS fingerprint probe returns the active leaf SHA-256 directly in offline container tests
  agsbx_cert_probe_presented_sha256() {
    agsbx_cert_fingerprint_sha256 "${EXT_CERT_DIR}/leaf.crt"
  }
}

# Helper: invoke CGI gateway and capture status line + headers + body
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

# --- Test 1: Validation, Mutex (exit 2), Deferred aead-v2 (exit 6), Self-Signed & FIPS/BusyBox Gates ---

@test "S5.1 gates: subauth=n mutex (exit 2), aead-v2 deferred (exit 6), FIPS & BusyBox gates (zero host mutation)" {
  load_all_modules
  make_test_ca_and_leaf 'sub.example.test'
  install_sub_host_mocks "$$"
  export PATH="${MOCK_BIN}:${PATH}"

  # 1. subauth=n + non-empty subcipher -> exit 2 (all 3 cipher values)
  for ciph in plain-v1 aes-v1 aead-v2; do
    agsbx_opt_reset
    agsbx_opt_set anpt '18443'
    agsbx_opt_set sub 'y'
    agsbx_opt_set subauth 'n'
    agsbx_opt_set subcipher "$ciph"
    run agsbx_spec_normalize install
    [ "$status" -eq 2 ]
  done

  # 2. subauth=n + subpass -> exit 2; subauth=y + subcipher=plain-v1 -> exit 2
  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subauth 'n'
  agsbx_opt_set subpass 'ValidPassWord1234567890'
  run agsbx_spec_normalize install
  [ "$status" -eq 2 ]

  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subauth 'y'
  agsbx_opt_set subcipher 'plain-v1'
  run agsbx_spec_normalize install
  [ "$status" -eq 2 ]

  # 3. Valid request with subcipher=aead-v2 -> exit 6 (zero host mutation, never downgrades!)
  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subauth 'y'
  agsbx_opt_set subcipher 'aead-v2'
  run agsbx_spec_normalize install
  [ "$status" -eq 6 ]
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]
  [ ! -e "${AGSBX_WEBSBX_DIR}" ]

  # 4. sub=y with non-URI protocol only (xdns) -> exit 2 before cutover (no fake empty payload)
  agsbx_opt_reset
  agsbx_opt_set xdns 'y'
  agsbx_opt_set xdnsym 'tun.example.test'
  agsbx_opt_set sub 'y'
  agsbx_opt_set cert 'external'
  agsbx_opt_set certcrt "${EXT_CERT_DIR}/leaf.crt"
  agsbx_opt_set certkey "${EXT_CERT_DIR}/leaf.key"
  agsbx_opt_set certym 'sub.example.test'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 2 ]
  [ ! -e "${AGSBX_WEBSBX_DIR}" ]

  # 5. sub=y without public CA cert (resolves to selfsigned) -> exit 3 pre-cutover
  make_mock_singbox "${AGSBX_DIR_BIN}/sing-box"
  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
  agsbx_opt_set sub 'y'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 3 ]
  [ ! -e "${AGSBX_FILE_SUB_CONFIG}" ]
  [ ! -e "${AGSBX_WEBSBX_DIR}" ]

  # 6. FIPS OpenSSL rejecting `-md md5` -> exit 6 pre-cutover (no downgrade to plain-v1!)
  local real_openssl
  real_openssl=$(command -v openssl)
  cat > "${MOCK_BIN}/openssl" <<EOF
#!/usr/bin/env bash
for a in "\$@"; do
  if [ "\$a" = 'md5' ]; then
    printf 'enc: Unrecognized digest md5 (FIPS provider)\n' >&2
    exit 1
  fi
done
exec "${real_openssl}" "\$@"
EOF
  chmod 0755 -- "${MOCK_BIN}/openssl"

  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subauth 'y'
  agsbx_opt_set cert 'external'
  agsbx_opt_set certcrt "${EXT_CERT_DIR}/leaf.crt"
  agsbx_opt_set certkey "${EXT_CERT_DIR}/leaf.key"
  agsbx_opt_set certym 'sub.example.test'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 6 ]
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]
  [ ! -e "${AGSBX_WEBSBX_DIR}" ]
  rm -f -- "${MOCK_BIN}/openssl"

  # 7. Missing BusyBox httpd applet -> exit 6 pre-cutover
  make_mock_busybox "${MOCK_BIN}/busybox" 'no_httpd'
  run agsbx_engine_deploy_run install
  [ "$status" -eq 6 ]
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]
}

# --- Test 2: First Install (aes-v1, 256-bit CSPRNG, OpenSSL Decrypt, Sing-box Proxy, Summary Redaction) ---

@test "S5.1 install aes-v1: 256-bit CSPRNG pass, OpenSSL AES-128-CBC compat, CGI/browser flow, isolation & redaction" {
  load_all_modules
  make_test_ca_and_leaf 'sub.example.test'
  install_sub_host_mocks "$$"
  export PATH="${MOCK_BIN}:${PATH}"
  make_mock_singbox "${AGSBX_DIR_BIN}/sing-box"

  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subpt '2087'
  agsbx_opt_set subauth 'y'
  agsbx_opt_set subpass ''
  agsbx_opt_set cert 'external'
  agsbx_opt_set certcrt "${EXT_CERT_DIR}/leaf.crt"
  agsbx_opt_set certkey "${EXT_CERT_DIR}/leaf.key"
  agsbx_opt_set certym 'sub.example.test'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install

  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  # Verify clean committed state, no pending.kv, no run/tx leftovers
  [ ! -e "${AGSBX_FILE_SUB_PENDING}" ]
  run agsbx_tx_classify_takeover_state
  [ "$status" -eq 0 ]
  [ "$output" = 'ready_committed' ]

  # Verify 256-bit CSPRNG password (64 lowercase hex chars, mode 0600)
  [ -f "${AGSBX_FILE_SECRET_SUB_PASS}" ]
  [ ! -L "${AGSBX_FILE_SECRET_SUB_PASS}" ]
  local gen_pass=''
  IFS= read -r gen_pass < "${AGSBX_FILE_SECRET_SUB_PASS}" || true
  [[ "$gen_pass" =~ ^[0-9a-f]{64}$ ]]

  # Verify physical isolation & zero symlinks
  [ -z "$(find "${AGSBX_WEBSBX_DIR}" "${AGSBX_DIR_SUB}" -type l)" ]
  local st_web
  st_web=$(agsbx_fs_stat_uid_mode "${AGSBX_WEBSBX_DIR}")
  [ "${st_web##* }" = '700' ]

  # Load sub_config and verify Sing-box sub-https-proxy inbound, pre-sniff loopback direct route, and reject guard
  agsbx_kv_load "${AGSBX_FILE_SUB_CONFIG}" T_CFG 'sub_config' 1
  local tok='' be_port=''
  tok=$(agsbx_kv_get T_CFG 'token')
  be_port=$(agsbx_kv_get T_CFG 'backend_port')
  grep -q '"tag": "sub-https-proxy"' "${AGSBX_DIR_CONFIG}/sing-box.json"
  grep -q '"listen_port": 2087' "${AGSBX_DIR_CONFIG}/sing-box.json"
  grep -q "\"inbound\": \[\"sub-https-proxy\"\], \"ip_cidr\": \[\"127.0.0.1/32\"\], \"port\": \[${be_port}\], \"action\": \"route\", \"outbound\": \"direct\"" "${AGSBX_DIR_CONFIG}/sing-box.json"
  grep -q '"inbound": \["sub-https-proxy"\], "action": "reject"' "${AGSBX_DIR_CONFIG}/sing-box.json"
  local ln_sub_dir ln_sub_rej ln_sniff
  ln_sub_dir=$(grep -n '"inbound": \["sub-https-proxy"\], "ip_cidr": \["127.0.0.1/32"\]' "${AGSBX_DIR_CONFIG}/sing-box.json" | head -n 1 | cut -d: -f1)
  ln_sub_rej=$(grep -n '"inbound": \["sub-https-proxy"\], "action": "reject"' "${AGSBX_DIR_CONFIG}/sing-box.json" | head -n 1 | cut -d: -f1)
  ln_sniff=$(grep -n '"action": "sniff"' "${AGSBX_DIR_CONFIG}/sing-box.json" | head -n 1 | cut -d: -f1)
  [ -n "$ln_sub_dir" ] && [ -n "$ln_sub_rej" ] && [ -n "$ln_sniff" ]
  [ "$ln_sub_dir" -lt "$ln_sub_rej" ]
  [ "$ln_sub_rej" -lt "$ln_sniff" ]

  # Verify browser page + CGI GET/HEAD/POST + real OpenSSL AES-128-CBC decryption
  grep -q 'data-protected="yes" data-cipher="aes-v1"' "${AGSBX_WEBSBX_DIR}/index.html"
  grep -q 'Content-Security-Policy' "${AGSBX_WEBSBX_DIR}/index.html"

  # CGI GET -> 200 OK, subscription-encryption: true, X-Airgosbx-Sub-Format: aes-v1, valid ciphertext
  call_live_cgi GET "/${tok}/jhsub.txt" '' ''
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'subscription-encryption: true'
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'X-Airgosbx-Sub-Format: aes-v1'
  cmp -s "${TEST_TMPDIR}/cgi_out/cgi.body" "${AGSBX_WEBSBX_DIR}/${tok}/jhsub.txt"

  # Independent OpenSSL EVP_BytesToKey(MD5) AES-128-CBC decrypt matches export/jh.txt byte-for-byte
  agsbx_dec_b64_raw < "${TEST_TMPDIR}/cgi_out/cgi.body" > "${TEST_TMPDIR}/raw.bin"
  dd if="${TEST_TMPDIR}/raw.bin" of="${TEST_TMPDIR}/iv.bin" bs=16 count=1 2>/dev/null
  dd if="${TEST_TMPDIR}/raw.bin" of="${TEST_TMPDIR}/ct.bin" bs=16 skip=1 2>/dev/null
  local iv_hex=''
  iv_hex=$(od -An -tx1 "${TEST_TMPDIR}/iv.bin" | LC_ALL=C tr -d ' \t\r\n')
  [[ "$iv_hex" =~ ^[0-9a-fA-F]{32}$ ]]
  openssl enc -d -aes-128-cbc -nosalt -md md5 -iv "$iv_hex" -pass "file:${AGSBX_FILE_SECRET_SUB_PASS}" \
    -in "${TEST_TMPDIR}/ct.bin" -out "${TEST_TMPDIR}/dec.txt"
  cmp -s "${AGSBX_DIR_EXPORT}/jh.txt" "${TEST_TMPDIR}/dec.txt"

  # CGI POST with real password -> 200 OK + plaintext; wrong password -> 403
  call_live_cgi POST "/${tok}/jhsub.txt" 'text/plain; charset=UTF-8' "$gen_pass"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'
  ! _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'subscription-encryption: true'
  cmp -s "${AGSBX_DIR_EXPORT}/jh.txt" "${TEST_TMPDIR}/cgi_out/cgi.body"

  call_live_cgi POST "/${tok}/jhsub.txt" 'text/plain' 'WrongPasswordValue-1234567890123'
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 403 Forbidden'

  # anpt is non-Mihomo: never fabricates empty/fake clmi.yaml placeholder -> 404
  [ ! -e "${AGSBX_DIR_EXPORT}/clmi.yaml" ]
  [ ! -e "${AGSBX_WEBSBX_DIR}/${tok}/clmi.yaml" ]
  call_live_cgi GET "/${tok}/clmi.yaml" '' ''
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 404 Not Found'

  # Redacted summary shows subscription status and NEVER prints password or token
  run agsbx_summary_print_redacted 'status'
  [ "$status" -eq 0 ]
  [[ "$output" == *'Subscription: enabled=yes auth_mode=yes format=aes-v1 port=2087 state=open pending=no'* ]]
  [[ "$output" != *"$gen_pass"* ]]
  [[ "$output" != *"$tok"* ]]
}

# --- Test 3: Password Rotation, Mode Switch (aes-v1 <-> plain-v1), Stale Plaintext Cleanup & Double Exec ---

@test "S5.1 lifecycle: rep password rotation invalidates old pass, plain-v1 switch prunes sub/plain, sub=n retires cleanly" {
  load_all_modules
  make_test_ca_and_leaf 'sub.example.test'
  install_sub_host_mocks "$$"
  export PATH="${MOCK_BIN}:${PATH}"
  make_mock_singbox "${AGSBX_DIR_BIN}/sing-box"

  local pass1='FirstPassWord_1234567890abcdef'
  local pass2='SecondPassWord_9876543210fedcba'
  local tok1='TokenAlpha_1234567890abcdef'
  local tok2='TokenBeta__9876543210fedcba'

  # 1. Initial install (aes-v1, pass1, tok1)
  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subpt '2087'
  agsbx_opt_set subid "$tok1"
  agsbx_opt_set subauth 'y'
  agsbx_opt_set subpass "$pass1"
  agsbx_opt_set cert 'external'
  agsbx_opt_set certcrt "${EXT_CERT_DIR}/leaf.crt"
  agsbx_opt_set certkey "${EXT_CERT_DIR}/leaf.key"
  agsbx_opt_set certym 'sub.example.test'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  # 2. Consecutive rep #1: rotate password AND token with omitted subauth (inherits aes-v1!)
  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subpt '2087'
  agsbx_opt_set subid "$tok2"
  agsbx_opt_set subpass "$pass2"
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize rep
  run agsbx_engine_deploy_run rep
  [ "$status" -eq 0 ]

  # Old password rejected (403), new password accepted (200), stale sub/plain/<tok1> pruned!
  [ ! -e "${AGSBX_DIR_SUB_PLAIN}/${tok1}" ]
  [ -d "${AGSBX_DIR_SUB_PLAIN}/${tok2}" ]
  call_live_cgi POST "/${tok2}/jhsub.txt" 'text/plain' "$pass1"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 403 Forbidden'
  call_live_cgi POST "/${tok2}/jhsub.txt" 'text/plain' "$pass2"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'
  cmp -s "${AGSBX_DIR_EXPORT}/jh.txt" "${TEST_TMPDIR}/cgi_out/cgi.body"

  # 3. Consecutive rep #2: switch aes-v1 -> plain-v1 (removes secrets/sub.pass & prunes ALL sub/plain/*)
  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subpt '2087'
  agsbx_opt_set subauth 'n'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize rep
  run agsbx_engine_deploy_run rep
  [ "$status" -eq 0 ]

  [ ! -e "${AGSBX_FILE_SECRET_SUB_PASS}" ]
  [ ! -e "${AGSBX_DIR_SUB_PLAIN}/${tok2}" ]
  grep -q 'data-protected="no" data-cipher="plain-v1"' "${AGSBX_WEBSBX_DIR}/index.html"
  call_live_cgi GET "/${tok2}/jhsub.txt" '' ''
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'X-Airgosbx-Sub-Format: plain-v1'
  ! _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'subscription-encryption: true'
  cmp -s "${AGSBX_DIR_EXPORT}/jh.txt" "${TEST_TMPDIR}/cgi_out/cgi.body"
  call_live_cgi POST "/${tok2}/jhsub.txt" 'text/plain' "$pass2"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 405 Method Not Allowed'

  # 4. Consecutive rep #3: disable subscription (sub=n) cleanly removes websbx & sub/
  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
  agsbx_opt_set sub 'n'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize rep
  run agsbx_engine_deploy_run rep
  [ "$status" -eq 0 ]
  [ ! -e "${AGSBX_FILE_SUB_CONFIG}" ]
  [ ! -e "${AGSBX_WEBSBX_DIR}" ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-sub-httpd.service")" = 'inactive' ]
}

# --- Test 4: 4-Step State Machine Interruption Points (Step 1, Pre-Commit Rollback, Unprovable Auth, Post-Commit Finalize Retry) ---

@test "S5.1 4-step machine: Step 1 keeps old online, pre-commit rolls back, unprovable keeps sub closed, post-commit never resurrects old pass" {
  load_all_modules
  make_test_ca_and_leaf 'sub.example.test'
  install_sub_host_mocks "$$"
  export PATH="${MOCK_BIN}:${PATH}"
  make_mock_singbox "${AGSBX_DIR_BIN}/sing-box"

  local pass_old='OldCommittedPass_11111111111111'
  local pass_new='NewCommittedPass_22222222222222'
  local tok='TokenStateMach_1234567890abcdef'

  # Baseline committed aes-v1 deployment
  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subpt '2087'
  agsbx_opt_set subid "$tok"
  agsbx_opt_set subauth 'y'
  agsbx_opt_set subpass "$pass_old"
  agsbx_opt_set cert 'external'
  agsbx_opt_set certcrt "${EXT_CERT_DIR}/leaf.crt"
  agsbx_opt_set certkey "${EXT_CERT_DIR}/leaf.key"
  agsbx_opt_set certym 'sub.example.test'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  # Case A: Step 1 failure (isolated candidate verify fails) -> old subscription untouched & online!
  _sub_test_case_a() {
    agsbx_sub_stage_and_verify_candidate() { return 1; }
    agsbx_opt_reset
    agsbx_opt_set anpt '18443'
    agsbx_opt_set sub 'y'
    agsbx_opt_set subpt '2087'
    agsbx_opt_set subid "$tok"
    agsbx_opt_set subpass "$pass_new"
    agsbx_opt_set showlinks 'n'
    agsbx_spec_normalize rep || return 99
    agsbx_engine_deploy_run rep
  }
  run _sub_test_case_a
  unset -f _sub_test_case_a
  [ "$status" -eq 1 ]
  agsbx_tx_scan_leftovers
  [ ! -e "${AGSBX_FILE_SUB_PENDING}" ]
  [ "$(cat "${AGSBX_FILE_SECRET_SUB_PASS}")" = "$pass_old" ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-sub-httpd.service")" = 'active' ]

  # Case B: Step 3A pre-commit loopback verification failure -> rolls back cleanly (exit 4), old password & sub_httpd restored!
  _sub_test_case_b() {
    _agsbx_sub_probe_httpd() { return 1; }
    agsbx_opt_reset
    agsbx_opt_set anpt '18443'
    agsbx_opt_set sub 'y'
    agsbx_opt_set subpt '2087'
    agsbx_opt_set subid "$tok"
    agsbx_opt_set subpass "$pass_new"
    agsbx_opt_set showlinks 'n'
    agsbx_spec_normalize rep || return 99
    agsbx_engine_deploy_run rep
  }
  run _sub_test_case_b
  unset -f _sub_test_case_b
  [ "$status" -eq 4 ]
  [ ! -e "${AGSBX_FILE_SUB_PENDING}" ]
  [ "$(cat "${AGSBX_FILE_SECRET_SUB_PASS}")" = "$pass_old" ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-sub-httpd.service")" = 'active' ]
  call_live_cgi POST "/${tok}/jhsub.txt" 'text/plain' "$pass_old"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'

  # Case C: Post-commit public open failure (sub_httpd start fails AFTER agsbx_tx_commit!)
  # Must return exit 1, keep public entry CLOSED (503), keep NEW password committed, NEVER resurrect old password!
  : > "${MOCK_STATE}/fail_start.agsbx-sub-httpd.service"
  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subpt '2087'
  agsbx_opt_set subid "$tok"
  agsbx_opt_set subpass "$pass_new"
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize rep
  run agsbx_engine_deploy_run rep
  [ "$status" -eq 1 ]

  # Verify committed new password is live, pending.kv re-closed public entry (503), and httpd.conf is D:*
  [ -f "${AGSBX_FILE_SUB_PENDING}" ]
  [ "$(cat "${AGSBX_FILE_SECRET_SUB_PASS}")" = "$pass_new" ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-sub-httpd.service")" = 'inactive' ]
  grep -q '^D:\*$' "${AGSBX_FILE_SUB_HTTPD}"
  grep -q '^D:\*$' "${AGSBX_WEBSBX_DIR}/${tok}/httpd.conf"
  call_live_cgi GET "/${tok}/jhsub.txt" '' ''
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 503 Service Unavailable'
  run agsbx_tx_classify_takeover_state
  [ "$output" = 'pending_tx' ]

  # A stale or edited pending record cannot authorize the committed candidate.
  cp -p -- "$AGSBX_FILE_SUB_PENDING" "${TEST_TMPDIR}/pending.saved"
  agsbx_kv_load "$AGSBX_FILE_SUB_PENDING" BAD_PENDING sub_pending 1
  agsbx_kv_set BAD_PENDING generation '20990101T000000Z-deadbeef'
  agsbx_kv_write "$AGSBX_FILE_SUB_PENDING" BAD_PENDING sub_pending 1 0600
  run agsbx_tx_cli_run recover
  [ "$status" -eq 1 ]
  [ -f "$AGSBX_FILE_SUB_PENDING" ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-sub-httpd.service")" = inactive ]
  [ "$(cat "$AGSBX_FILE_SECRET_SUB_PASS")" = "$pass_new" ]
  cp -p -- "${TEST_TMPDIR}/pending.saved" "$AGSBX_FILE_SUB_PENDING"

  # Now run `agsbx tx recover` -> retries ONLY post-commit finalize, opens with NEW password, old password 403!
  # Simulate another interruption after only one access policy has switched.
  agsbx_sub_assets_httpd_conf aes-v1 > "$AGSBX_FILE_SUB_HTTPD"
  agsbx_lock_acquire exclusive
  run agsbx_tx_cli_run recover
  agsbx_lock_release
  [ "$status" -eq 0 ]
  [ ! -e "${AGSBX_FILE_SUB_PENDING}" ]
  [ "$(cat "${AGSBX_FILE_SECRET_SUB_PASS}")" = "$pass_new" ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-sub-httpd.service")" = 'active' ]
  call_live_cgi POST "/${tok}/jhsub.txt" 'text/plain' "$pass_old"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 403 Forbidden'
  call_live_cgi POST "/${tok}/jhsub.txt" 'text/plain' "$pass_new"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'

  # Interrupt a retirement after disable, with the old tree parked in the
  # recorded sibling. Restore autostart but respect an already stopped service.
  printf 'inactive\n' > "${MOCK_STATE}/act.agsbx-sub-httpd.service"
  agsbx_lock_acquire exclusive
  agsbx_tx_begin rep
  agsbx_tx_advance_stage STAGE_1_PREFLIGHT
  agsbx_tx_advance_stage STAGE_2_PREPARE
  agsbx_tx_advance_stage STAGE_3_SNAPSHOT
  agsbx_tx_snapshot_service svc_sub_httpd sub_httpd
  agsbx_tx_snapshot_custom sub_state sub_state
  agsbx_tx_advance_stage STAGE_4_CUTOVER
  agsbx_tx_apply_service_action svc_sub_httpd sub_httpd disable
  agsbx_tx_wal_append INTENT sub_state custom_hook sub_state action=retire
  local swap
  swap=$(mktemp -d "${AGSBX_WEBSBX_DIR%/*}/.agsbx-websbx.XXXXXX")
  printf '%s\n' "${swap##*/}" | agsbx_fs_atomic_write_file "${AGSBX_TX_SNAPSHOT_DIR}/custom/sub_state/web-swap" 0600
  mv -- "$AGSBX_WEBSBX_DIR" "$swap/old"
  mkdir -m 0700 -- "$swap/new"
  cp -p -- "$swap/old/.airgosbx-subscription" "$swap/new/"
  _agsbx_tx_reset_globals
  agsbx_tx_clear_signal_traps
  run agsbx_tx_cli_run recover
  agsbx_lock_release
  [ "$status" -eq 0 ]
  [ ! -e "$swap" ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-sub-httpd.service")" = inactive ]
  [ "$(cat "${MOCK_STATE}/en.agsbx-sub-httpd.service")" = enabled ]
  agsbx_sub_verify_live_consistent
  agsbx_svc_start sub_httpd

  # Case D: Pre-commit crash rollback where prior subscription auth consistency is UNPROVABLE
  # -> subscription stays CLOSED (exit 5), while independent Sing-box proxy STILL recovers to active!
  agsbx_lock_acquire exclusive
  agsbx_tx_begin rep
  agsbx_tx_advance_stage 'STAGE_1_PREFLIGHT'
  agsbx_tx_advance_stage 'STAGE_2_PREPARE'
  agsbx_tx_advance_stage 'STAGE_3_SNAPSHOT'
  agsbx_tx_snapshot_service 'svc_singbox' 'singbox'
  agsbx_tx_snapshot_service 'svc_sub_httpd' 'sub_httpd'
  agsbx_tx_snapshot_custom 'sub_state' 'sub_state'
  agsbx_tx_advance_stage 'STAGE_4_CUTOVER'
  agsbx_tx_apply_service_action 'svc_singbox' 'singbox' 'stop'
  agsbx_tx_apply_service_action 'svc_sub_httpd' 'sub_httpd' 'stop'
  # Record sub_state INTENT in WAL and tamper snapshot password so prior auth consistency is unprovable
  agsbx_tx_wal_append 'INTENT' 'sub_state' 'custom_hook' 'sub_state' 'action=publish'
  printf 'TamperedSnapshotPass_0000000000' > "${AGSBX_TX_SNAPSHOT_DIR}/custom/sub_state/secrets/sub.pass"
  # Simulate SIGKILL before commit by clearing in-process tx globals without abort/commit
  _agsbx_tx_reset_globals
  agsbx_tx_clear_signal_traps

  run agsbx_tx_cli_run recover
  agsbx_lock_release
  [ "$status" -eq 5 ]
  # Independent Sing-box proxy MUST be recovered to active, while subscription stays CLOSED!
  [ "$(cat "${MOCK_STATE}/act.agsbx-singbox.service")" = 'active' ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-sub-httpd.service")" = 'inactive' ]
  grep -q '^D:\*$' "${AGSBX_FILE_SUB_HTTPD}"
}

# --- Test 5: Pending Missing Field, Digest Mismatch, Generation Mismatch & `agsbx res` Isolation ---

@test "S5.1 fail-closed: pending missing field, digest mismatch, generation mismatch -> 503 & res isolates independent proxy" {
  load_all_modules
  make_test_ca_and_leaf 'sub.example.test'
  install_sub_host_mocks "$$"
  export PATH="${MOCK_BIN}:${PATH}"
  make_mock_singbox "${AGSBX_DIR_BIN}/sing-box"

  local pass='FailClosedPass_1234567890abcdef'
  local tok='FailClosedTok__1234567890abcdef'

  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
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

  # 1. Missing field in sub/pending.kv (only 6 of 7 fields) -> rejected (3), CGI 503, boot helper fails
  cat > "${AGSBX_FILE_SUB_PENDING}" <<EOF
# AIRGOSBX_KV_V1 schema=sub_pending version=1
auth_sha256=$(agsbx_sub_sha256_str "$pass")
cipher_suite=aes-128-cbc-evp-md5-iv16
clmi_sha256=none
format=aes-v1
generation=20261221T000000Z-12345678
mode=yes
token=${tok}
EOF
  chmod 0600 -- "${AGSBX_FILE_SUB_PENDING}"
  run agsbx_sub_pending_load "${AGSBX_FILE_SUB_PENDING}" T_PEND_BAD
  [ "$status" -eq 3 ]
  call_live_cgi GET "/${tok}/jhsub.txt" '' ''
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 503 Service Unavailable'
  run "${AGSBX_FILE_SUB_START}" --check
  [ "$status" -ne 0 ]
  rm -f -- "${AGSBX_FILE_SUB_PENDING}"

  # 2. Payload digest mismatch -> CGI returns 503, boot helper fails closed
  cp -p -- "${AGSBX_WEBSBX_DIR}/${tok}/jhsub.txt" "${TEST_TMPDIR}/jhsub.orig"
  printf 'TAMPERED_CIPHERTEXT\n' > "${AGSBX_WEBSBX_DIR}/${tok}/jhsub.txt"
  call_live_cgi GET "/${tok}/jhsub.txt" '' ''
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 503 Service Unavailable'
  run "${AGSBX_FILE_SUB_START}" --check
  [ "$status" -ne 0 ]
  cp -p -- "${TEST_TMPDIR}/jhsub.orig" "${AGSBX_WEBSBX_DIR}/${tok}/jhsub.txt"

  # 3. Generation mismatch -> CGI 503, AND `agsbx res` keeps sub_httpd closed while STILL restarting singbox!
  cp -p -- "${AGSBX_WEBSBX_DIR}/.airgosbx-subscription" "${TEST_TMPDIR}/marker.orig"
  printf 'AIRGOSBX_SUBSCRIPTION_V2\ngeneration=20990101T000000Z-deadbeef\n' > "${AGSBX_WEBSBX_DIR}/.airgosbx-subscription"
  call_live_cgi GET "/${tok}/jhsub.txt" '' ''
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 503 Service Unavailable'

  printf 'inactive\n' > "${MOCK_STATE}/act.agsbx-singbox.service"
  [ "$(cat "${MOCK_STATE}/act.agsbx-sub-httpd.service")" = active ]
  run agsbx_engine_res
  [ "$status" -eq 3 ]
  # Independent Sing-box proxy restarted cleanly; broken sub_httpd stayed closed!
  [ "$(cat "${MOCK_STATE}/act.agsbx-singbox.service")" = 'active' ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-sub-httpd.service")" = 'inactive' ]

  # Restore generation marker -> `agsbx res` succeeds cleanly for both
  cp -p -- "${TEST_TMPDIR}/marker.orig" "${AGSBX_WEBSBX_DIR}/.airgosbx-subscription"
  run agsbx_engine_res
  [ "$status" -eq 0 ]
  [ "$(cat "${MOCK_STATE}/act.agsbx-sub-httpd.service")" = 'active' ]
}

# --- Test 6: Offline Boot Helper After Old Release Pruning + $HOME/websbx Isolation & Uninstall ---

@test "S5.1 offline boot helper survives app/releases pruning & uninstall preserves unmanaged websbx" {
  load_all_modules
  make_test_ca_and_leaf 'sub.example.test'
  install_sub_host_mocks "$$"
  export PATH="${MOCK_BIN}:${PATH}"
  make_mock_singbox "${AGSBX_DIR_BIN}/sing-box"

  # Simulate installed app/current.kv + app/releases/<old_id>
  mkdir -p "${AGSBX_DIR_APP_RELEASES}/v2.0.0-261220-1111111"
  printf '# AIRGOSBX_KV_V1 schema=app_current version=1\nrelease_id=v2.0.0-261221-2222222\n' > "${AGSBX_FILE_APP_CURRENT}"
  chmod 0600 -- "${AGSBX_FILE_APP_CURRENT}"
  printf 'old release\n' > "${AGSBX_DIR_APP_RELEASES}/v2.0.0-261220-1111111/main.sh"

  agsbx_opt_reset
  agsbx_opt_set anpt '18443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subpt '2087'
  agsbx_opt_set subauth 'y'
  agsbx_opt_set subpass 'OfflineHelperPass_1234567890abcd'
  agsbx_opt_set cert 'external'
  agsbx_opt_set certcrt "${EXT_CERT_DIR}/leaf.crt"
  agsbx_opt_set certkey "${EXT_CERT_DIR}/leaf.key"
  agsbx_opt_set certym 'sub.example.test'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  # Verify zero references to app/releases/ and works completely offline after app/ is pruned!
  ln -s "$AGSBX_ROOT" "${TEST_TMPDIR}/root-alias"
  run agsbx_sub_check_physical_isolation "$AGSBX_ROOT" "${TEST_TMPDIR}/root-alias/other-web"
  [ "$status" -eq 3 ]
  ! grep -q 'app/releases/' "${AGSBX_FILE_SUB_START}"
  ! grep -q 'app/releases/' "${AGSBX_FILE_SUB_GATEWAY}"
  rm -rf -- "${AGSBX_DIR_APP_RELEASES}/v2.0.0-261220-1111111"

  run env -i PATH="${MOCK_BIN}:/usr/local/bin:/usr/bin:/bin" "${AGSBX_FILE_SUB_START}" --check
  [ "$status" -eq 0 ]
  [[ "$output" == *'SUB_BOOT_CHECK_OK'* ]]

  # Clear-deploy removes managed $HOME/websbx cleanly
  run agsbx_engine_uninstall_run clear-deploy
  [ "$status" -eq 0 ]
  [ ! -e "${AGSBX_WEBSBX_DIR}" ]
  [ ! -e "${AGSBX_FILE_SUB_CONFIG}" ]

  # Unmanaged/foreign $HOME/websbx is rejected preflight (exit 3) AND preserved untouched on clear-deploy
  mkdir -p "${AGSBX_WEBSBX_DIR}" && chmod 0700 -- "${AGSBX_WEBSBX_DIR}"
  printf 'user custom web file\n' > "${AGSBX_WEBSBX_DIR}/custom.html"
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 3 ]
  [ -f "${AGSBX_WEBSBX_DIR}/custom.html" ]

  run agsbx_engine_uninstall_run clear-deploy
  [ "$status" -eq 0 ]
  [ -f "${AGSBX_WEBSBX_DIR}/custom.html" ]
}

# --- Test 7: Xray sub-https-proxy + S5.2 Auto-Published clmi.yaml, Republish & R3-06 Pending Guard ---

@test "S5.1/S5.2 Xray sub-https-proxy, auto-published clmi.yaml, republish recovery & R3-06 pending guard" {
  load_all_modules
  make_test_ca_and_leaf 'sub.example.test'
  install_sub_host_mocks "$$"
  export PATH="${MOCK_BIN}:${PATH}"
  make_mock_xray "${AGSBX_DIR_BIN}/xray"

  local pass='XraySubPassWord_1234567890abcdef'
  local tok='XraySubToken____1234567890abcdef'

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

  # Xray hosts sub-https-proxy with blackhole subscription-reject rule
  grep -q '"tag": "sub-https-proxy"' "${AGSBX_DIR_CONFIG}/xray.json"
  grep -q '"tag": "subscription-reject"' "${AGSBX_DIR_CONFIG}/xray.json"

  # S5.2: vlpt (no FinalMask) automatically generates & publishes real encrypted clmi.yaml
  [ -s "${AGSBX_DIR_EXPORT}/clmi.yaml" ]
  [ -s "${AGSBX_WEBSBX_DIR}/${tok}/clmi.yaml" ]
  grep -q 'type: vless' "${AGSBX_DIR_EXPORT}/clmi.yaml"
  call_live_cgi GET "/${tok}/clmi.yaml" '' ''
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'subscription-encryption: true'
  call_live_cgi POST "/${tok}/clmi.yaml" 'text/plain' "$pass"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'
  cmp -s "${AGSBX_DIR_EXPORT}/clmi.yaml" "${TEST_TMPDIR}/cgi_out/cgi.body"

  # Republish updated clmi.yaml with fail-start -> post-commit finalize recovery via tx recover
  printf '# updated-clmi-gen\n' >> "${AGSBX_DIR_EXPORT}/clmi.yaml"
  chmod 0600 -- "${AGSBX_DIR_EXPORT}/clmi.yaml"
  : > "${MOCK_STATE}/fail_start.agsbx-sub-httpd.service"
  run agsbx_sub_republish_committed "${AGSBX_DIR_EXPORT}/jh.txt" "${AGSBX_DIR_EXPORT}/clmi.yaml"
  [ "$status" -eq 1 ]
  [ -f "$AGSBX_FILE_SUB_PENDING" ]
  run agsbx_tx_cli_run recover
  [ "$status" -eq 0 ]
  agsbx_tx_scan_leftovers
  [ ! -e "$AGSBX_FILE_SUB_PENDING" ]
  cmp -s "${AGSBX_DIR_SUB_PLAIN}/${tok}/clmi.yaml" "${AGSBX_DIR_EXPORT}/clmi.yaml"
  call_live_cgi POST "/${tok}/clmi.yaml" 'text/plain' "$pass"
  _agsbx_sub_cgi_hdr_has "${TEST_TMPDIR}/cgi_out/cgi.hdr" 'Status: 200 OK'
  cmp -s "${AGSBX_DIR_EXPORT}/clmi.yaml" "${TEST_TMPDIR}/cgi_out/cgi.body"

  # Idempotent second republish succeeds cleanly
  run agsbx_sub_republish_committed "${AGSBX_DIR_EXPORT}/jh.txt" "${AGSBX_DIR_EXPORT}/clmi.yaml"
  [ "$status" -eq 0 ]
  [ -s "${AGSBX_WEBSBX_DIR}/${tok}/clmi.yaml" ]

  # R3-06 guard: republish refused (exit 3) while sub/pending.kv exists
  printf '# AIRGOSBX_KV_V1 schema=sub_pending version=1\n' > "${AGSBX_FILE_SUB_PENDING}"
  run agsbx_sub_republish_committed "${AGSBX_DIR_EXPORT}/jh.txt" "${AGSBX_DIR_EXPORT}/clmi.yaml"
  [ "$status" -eq 3 ]
  rm -f -- "${AGSBX_FILE_SUB_PENDING}"
}

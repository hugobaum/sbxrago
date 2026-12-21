#!/usr/bin/env bats
# Linux CI unit, boundary & E2E tests for Phase 3 / S3.2:
# - src/domain/certs_validate.sh: 5-layer (#20 L1-L5) TLS validation & OpenSSL 3.0 dual check
# - src/domain/certs_external.sh + src/domain/certs.sh: immutable generations, same-source same-SNI
#   active rotation with REAL live `openssl s_server` / `s_client` presented SHA-256 verification,
#   automatic rollback (exit 4) on presented fingerprint mismatch, explicit `cert rollback`,
#   idempotent unchanged-fingerprint skip, and cross-source / SNI-change fail-closed gate (exit 6)
# - src/domain/certs_acme.sh + `upacme`: pinned local certs/acme/client.kv SHA-256 with ZERO network
#   fetch on renewal, R3-09 final renewal port conflict, managed cron preserving external entries (#07)
# - src/engine/upgrade.sh: `ups`/`downs`/`upx`/`downx` R3-12 direction precheck (including `latest`),
#   pre-cutover candidate config validation, Stage 5 health rollback (exit 4), redacted summary (#24)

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
  AGSBX_LAUNCHER_PATH="${TEST_TMPDIR}/agsbx-launcher"
  AGSBX_SYSTEMD_UNIT_DIR="${TEST_TMPDIR}/systemd"
  AGSBX_SERVICE_BACKEND='systemd'
  AGSBX_SERVER_HOST='203.0.113.32'
  AGSBX_TLS_PROBE_HOST='127.0.0.1'
  AGSBX_HEALTH_RETRY_MAX=1
  AGSBX_HEALTH_RETRY_INTERVAL=1
  mkdir -p "$AGSBX_SYSTEMD_UNIT_DIR"
  agsbx_paths_init "${TEST_TMPDIR}/root"
  mkdir -p "${AGSBX_DIR_TX}"
}

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p3s32.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
  MOCK_STATE="${TEST_TMPDIR}/mock_state"
  MOCK_BIN="${TEST_TMPDIR}/mock_bin"
  CA_DIR="${TEST_TMPDIR}/ca"
  mkdir -p "$MOCK_STATE" "$MOCK_BIN" "$CA_DIR"
}

teardown() {
  if [ -f "${MOCK_STATE}/s_server.pid" ]; then
    local spid
    spid=$(cat "${MOCK_STATE}/s_server.pid" 2>/dev/null) || spid=''
    if [ -n "$spid" ]; then
      kill "$spid" 2>/dev/null || true
      wait "$spid" 2>/dev/null || true
    fi
  fi
  rm -rf -- "$TEST_TMPDIR"
}

# Build a real local test Root CA in $CA_DIR (compatible with OpenSSL 3.x on Debian 12 & Alpine 3.20)
make_test_ca() {
  openssl ecparam -genkey -name prime256v1 -out "${CA_DIR}/ca.key" 2>/dev/null
  chmod 0600 "${CA_DIR}/ca.key"
  cat > "${CA_DIR}/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = Airgosbx CI Test Root CA
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
  openssl req -new -x509 -days 365 -key "${CA_DIR}/ca.key" -out "${CA_DIR}/ca.crt" \
    -config "${CA_DIR}/ca.cnf" 2>/dev/null
}

# Sign a leaf certificate under $CA_DIR/ca.crt with specified SAN extension string
# Args: $1=out_prefix, $2=cn, $3=san_ext (e.g. "DNS:example.test" or "IP:203.0.113.32"), $4=days(opt, default 30)
make_ca_signed_leaf() {
  local prefix="${1:-}"
  local cn="${2:-example.test}"
  local san="${3:-DNS:example.test}"
  local days="${4:-30}"

  openssl ecparam -genkey -name prime256v1 -out "${prefix}.key" 2>/dev/null
  chmod 0600 "${prefix}.key"
  openssl req -new -key "${prefix}.key" -subj "/CN=${cn}" -out "${prefix}.csr" 2>/dev/null
  cat > "${prefix}.ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = ${san}
EOF
  openssl x509 -req -in "${prefix}.csr" -CA "${CA_DIR}/ca.crt" -CAkey "${CA_DIR}/ca.key" \
    -CAcreateserial -out "${prefix}.crt" -days "$days" -extfile "${prefix}.ext" 2>/dev/null
  chmod 0600 "${prefix}.crt"
  rm -f -- "${prefix}.csr" "${prefix}.ext"
}

# Pick a free ephemeral local TCP port for live openssl s_server tests
pick_free_local_port() {
  local p=34100
  while [ "$p" -lt 34900 ]; do
    if ! agsbx_sys_port_in_use tcp "$p" >/dev/null 2>&1; then
      printf '%s\n' "$p"
      return 0
    fi
    p=$(( p + 1 ))
  done
  return 1
}

make_mock_singbox_bin() {
  local dest="${1:-}"
  local ver="${2:-1.14.0}"
  local check_ok="${3:-yes}"
  mkdir -p "${dest%/*}"
  cat > "$dest" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
  version)
    printf 'sing-box version %s\n' "${ver}"
    exit 0
    ;;
  check)
    if [ "${check_ok}" = 'yes' ] && [ "\${2:-}" = '-c' ] && [ -f "\${3:-}" ]; then
      exit 0
    fi
    exit 1
    ;;
  *) exit 1 ;;
esac
EOF
  chmod 0700 "$dest"
}

# Mock systemctl + ss that starts/restarts a REAL `openssl s_server` using the cert/key from sing-box.json!
# Set MOCK_STATE/force_stale_cert to a cert_path:key_path pair to simulate stale TLS presentation on reload!
install_tls_live_mocks() {
  local live_pid="${1:-$$}"
  local cfg_file="${AGSBX_DIR_CONFIG}/sing-box.json"
  local unit_dir="${AGSBX_SYSTEMD_UNIT_DIR}"

  cat > "${MOCK_BIN}/systemctl" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
unit_dir="${unit_dir}"
cfg_file="${cfg_file}"
live_pid="${live_pid}"
cmd="\${1:-}"
shift || true
[ "\${1:-}" != '--' ] || shift

stop_s_server() {
  if [ -f "\${state_dir}/s_server.pid" ]; then
    local oldp
    oldp=\$(cat "\${state_dir}/s_server.pid" 2>/dev/null || true)
    if [ -n "\$oldp" ]; then
      kill "\$oldp" 2>/dev/null || true
      wait "\$oldp" 2>/dev/null || true
    fi
    rm -f -- "\${state_dir}/s_server.pid"
  fi
}

start_s_server_from_cfg() {
  stop_s_server
  local port cert_p key_p stale
  port=\$(LC_ALL=C awk -F':' '/"listen_port"/ { gsub(/[^0-9]/, "", \$2); print \$2; exit }' "\$cfg_file")
  if [ -f "\${state_dir}/force_stale_cert" ]; then
    stale=\$(cat "\${state_dir}/force_stale_cert")
    cert_p="\${stale%%:*}"
    key_p="\${stale#*:}"
  else
    cert_p=\$(LC_ALL=C awk -F'"' '/"certificate_path"/ { print \$4; exit }' "\$cfg_file")
    key_p=\$(LC_ALL=C awk -F'"' '/"key_path"/ { print \$4; exit }' "\$cfg_file")
  fi
  if [ -z "\$port" ] || [ ! -f "\$cert_p" ] || [ ! -f "\$key_p" ]; then
    exit 1
  fi
  openssl s_server -accept "127.0.0.1:\${port}" -cert "\$cert_p" -key "\$key_p" -www </dev/null >/dev/null 2>&1 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- &
  local spid=\$!
  printf '%s\n' "\$spid" > "\${state_dir}/s_server.pid"
  printf '%s\n' "\$port" > "\${state_dir}/s_server.port"
  # Brief readiness spin (<=2s) until openssl s_server binds TCP port
  local i=0
  while [ "\$i" -lt 20 ]; do
    if openssl s_client -connect "127.0.0.1:\${port}" </dev/null >/dev/null 2>&1; then
      break
    fi
    sleep 0.2 2>/dev/null || sleep 1
    i=\$(( i + 1 ))
  done
}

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
    if [ "\$act" = 'active' ]; then
      if [ -f "\${state_dir}/s_server.pid" ]; then
        pid=\$(cat "\${state_dir}/s_server.pid")
      else
        pid="\$live_pid"
      fi
    fi
    printf 'LoadState=loaded\nActiveState=%s\nSubState=%s\nUnitFileState=%s\nMainPID=%s\n' "\$act" "\$act" "\$en" "\$pid"
    exit 0
    ;;
  start|restart)
    unit="\${1:-}"
    if [ "\$unit" = 'agsbx-singbox.service' ] && [ -f "\$cfg_file" ]; then
      if [ -f "\${state_dir}/use_live_tls" ]; then
        start_s_server_from_cfg
      fi
    fi
    printf 'active\n' > "\${state_dir}/act.\${unit}"
    exit 0
    ;;
  stop)
    unit="\${1:-}"
    if [ "\$unit" = 'agsbx-singbox.service' ]; then
      stop_s_server
    fi
    printf 'inactive\n' > "\${state_dir}/act.\${unit}"
    exit 0
    ;;
  enable)
    printf 'enabled\n' > "\${state_dir}/en.\${1:-}"
    exit 0
    ;;
  disable)
    printf 'disabled\n' > "\${state_dir}/en.\${1:-}"
    exit 0
    ;;
  *) exit 0 ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/systemctl"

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
  if [ "\$(cat "\${state_dir}/act.agsbx-singbox.service" 2>/dev/null || true)" = 'active' ]; then
    if [ -f "\${state_dir}/s_server.pid" ] && [ -f "\${state_dir}/s_server.port" ]; then
      printf 'LISTEN 0 128 127.0.0.1:%s 0.0.0.0:* users:(("sing-box",pid=%s,fd=5))\n' \
        "\$(cat "\${state_dir}/s_server.port")" "\$(cat "\${state_dir}/s_server.pid")"
    fi
    emit_file "\${state_dir}/singbox_tcp_listeners" tcp
  fi
fi
if [ "\$want_udp" -eq 1 ]; then
  emit_file "\${state_dir}/udp_listeners" udp
  if [ "\$(cat "\${state_dir}/act.agsbx-singbox.service" 2>/dev/null || true)" = 'active' ]; then
    emit_file "\${state_dir}/singbox_udp_listeners" udp
  fi
fi
exit 0
EOF
  chmod 0755 "${MOCK_BIN}/ss"
}

# --- Test 1: Five-layer (#20 L1-L5) certificate validator ---

@test "S3.2 certs_validate: enforces all 5 layers (L1 passphrase/size, L2 keypair, L3 dates, L4 SAN/OpenSSL3, L5 trust chain)" {
  load_all_modules
  make_test_ca
  AGSBX_TRUST_CAFILE="${CA_DIR}/ca.crt"

  # Valid CA-signed domain & IP certs pass all 5 layers
  make_ca_signed_leaf "${TEST_TMPDIR}/dom_ok" 'edge.example.test' 'DNS:edge.example.test,DNS:*.edge.example.test' 30
  make_ca_signed_leaf "${TEST_TMPDIR}/ip_ok" '203.0.113.32' 'IP:203.0.113.32' 7

  run agsbx_cert_validate_bundle "${TEST_TMPDIR}/dom_ok.crt" "${TEST_TMPDIR}/dom_ok.key" 'external' 'edge.example.test' '*.edge.example.test'
  [ "$status" -eq 0 ]

  run agsbx_cert_validate_bundle "${TEST_TMPDIR}/ip_ok.crt" "${TEST_TMPDIR}/ip_ok.key" 'acme-ip' '203.0.113.32'
  [ "$status" -eq 0 ]

  # L1: Passphrase-protected key MUST fail immediately without hanging
  openssl ecparam -genkey -name prime256v1 2>/dev/null \
    | openssl pkey -aes256 -passout pass:secret123 -out "${TEST_TMPDIR}/enc.key" 2>/dev/null
  run agsbx_cert_validate_bundle "${TEST_TMPDIR}/dom_ok.crt" "${TEST_TMPDIR}/enc.key" 'external' 'edge.example.test'
  [ "$status" -eq 3 ]

  # L2: Mismatched cert + keypair fails closed
  run agsbx_cert_validate_bundle "${TEST_TMPDIR}/dom_ok.crt" "${TEST_TMPDIR}/ip_ok.key" 'external' 'edge.example.test'
  [ "$status" -eq 3 ]

  # L4: OpenSSL 3.0 dual check rejects wrong hostname and wrong IP
  run agsbx_cert_validate_bundle "${TEST_TMPDIR}/dom_ok.crt" "${TEST_TMPDIR}/dom_ok.key" 'external' 'wrong.example.test'
  [ "$status" -eq 3 ]
  run agsbx_cert_validate_bundle "${TEST_TMPDIR}/ip_ok.crt" "${TEST_TMPDIR}/ip_ok.key" 'acme-ip' '203.0.113.99'
  [ "$status" -eq 3 ]

  # L5: Untrusted self-signed cert fails external L5, but passes selfsigned source (skips L5)
  openssl ecparam -genkey -name prime256v1 -out "${TEST_TMPDIR}/ss.key" 2>/dev/null
  openssl req -new -x509 -days 30 -key "${TEST_TMPDIR}/ss.key" -out "${TEST_TMPDIR}/ss.crt" \
    -subj '/CN=self.example.test' -addext 'subjectAltName=DNS:self.example.test' 2>/dev/null
  run agsbx_cert_validate_bundle "${TEST_TMPDIR}/ss.crt" "${TEST_TMPDIR}/ss.key" 'external' 'self.example.test'
  [ "$status" -eq 3 ]
  run agsbx_cert_validate_bundle "${TEST_TMPDIR}/ss.crt" "${TEST_TMPDIR}/ss.key" 'selfsigned' 'self.example.test'
  [ "$status" -eq 0 ]
}

# --- Test 2: Live TLS presented SHA-256 verification, immutable active rotation, rollback & cross-source/SNI exit 6 ---

@test "S3.2 certs: live presented TLS SHA-256 check, same-source same-SNI rotation, stale-cert auto-rollback (exit 4), cert rollback & cross-source/SNI exit 6" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  make_test_ca
  AGSBX_TRUST_CAFILE="${CA_DIR}/ca.crt"

  local tls_port
  tls_port=$(pick_free_local_port)

  make_ca_signed_leaf "${TEST_TMPDIR}/ext_g1" 'rot.example.test' 'DNS:rot.example.test' 30
  make_ca_signed_leaf "${TEST_TMPDIR}/ext_g2" 'rot.example.test' 'DNS:rot.example.test' 60
  make_ca_signed_leaf "${TEST_TMPDIR}/ext_g3" 'rot.example.test' 'DNS:rot.example.test' 90
  local sha_g1 sha_g2
  sha_g1=$(agsbx_cert_fingerprint_sha256 "${TEST_TMPDIR}/ext_g1.crt")
  sha_g2=$(agsbx_cert_fingerprint_sha256 "${TEST_TMPDIR}/ext_g2.crt")
  [ "$sha_g1" != "$sha_g2" ]

  make_mock_singbox_bin "${AGSBX_DIR_BIN}/sing-box" '1.14.0' 'yes'
  install_tls_live_mocks
  touch "${MOCK_STATE}/use_live_tls"

  local saved_path="$PATH"
  PATH="${MOCK_BIN}:${PATH}"

  # 2A. Initial deploy of anpt (TCP shared_tls) with cert=external -> REAL openssl s_server + s_client probe passes!
  agsbx_opt_reset
  agsbx_opt_set anpt "$tls_port"
  agsbx_opt_set cert 'external'
  agsbx_opt_set certcrt "${TEST_TMPDIR}/ext_g1.crt"
  agsbx_opt_set certkey "${TEST_TMPDIR}/ext_g1.key"
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  agsbx_cert_load_active "${AGSBX_DIR_CERTS}" CHK_G1
  local gen1
  gen1=$(agsbx_kv_get CHK_G1 'generation')
  [ "$(agsbx_kv_get CHK_G1 'sha256')" = "$sha_g1" ]
  [ "$(agsbx_kv_get CHK_G1 'source')" = 'external' ]
  [ "$(agsbx_kv_get CHK_G1 'sni')" = 'rot.example.test' ]
  [ -f "${AGSBX_FILE_CERT_EXTERNAL_KV}" ]

  # 2B. Cross-source switch & SNI change MUST fail closed with exit 6 BEFORE mutating anything!
  agsbx_opt_reset
  agsbx_opt_set cert 'http'
  agsbx_opt_set certym 'rot.example.test'
  run agsbx_engine_cert_run rotate
  [ "$status" -eq 6 ]

  agsbx_opt_reset
  agsbx_opt_set certym 'other.example.test'
  run agsbx_engine_cert_run rotate
  [ "$status" -eq 6 ]

  # Also verify `rep` blocks cross-source switch with exit 6
  agsbx_opt_reset
  agsbx_opt_set anpt "$tls_port"
  agsbx_opt_set cert 'http'
  agsbx_opt_set certym 'rot.example.test'
  agsbx_spec_normalize rep
  run agsbx_engine_deploy_run rep
  [ "$status" -eq 6 ]

  # 2C. Idempotent rotate when source cert has unchanged fingerprint skips reload cleanly
  agsbx_opt_reset
  run agsbx_engine_cert_run rotate
  [ "$status" -eq 0 ]
  agsbx_cert_load_active "${AGSBX_DIR_CERTS}" CHK_IDEM
  [ "$(agsbx_kv_get CHK_IDEM 'generation')" = "$gen1" ]

  # 2D. Active same-source same-SNI rotation to Gen-2 updates immutable generation & live presented TLS SHA-256!
  cp "${TEST_TMPDIR}/ext_g2.crt" "${TEST_TMPDIR}/ext_g1.crt"
  cp "${TEST_TMPDIR}/ext_g2.key" "${TEST_TMPDIR}/ext_g1.key"
  agsbx_opt_reset
  run agsbx_engine_cert_run rotate
  [ "$status" -eq 0 ]

  agsbx_tx_scan_leftovers
  agsbx_cert_load_active "${AGSBX_DIR_CERTS}" CHK_G2
  local gen2 g2_cert g2_key
  gen2=$(agsbx_kv_get CHK_G2 'generation')
  g2_cert=$(agsbx_kv_get CHK_G2 'cert_path')
  g2_key=$(agsbx_kv_get CHK_G2 'key_path')
  [ "$gen2" != "$gen1" ]
  [ "$(agsbx_kv_get CHK_G2 'previous_generation')" = "$gen1" ]
  [ "$(agsbx_kv_get CHK_G2 'sha256')" = "$sha_g2" ]
  [ "$(agsbx_cert_probe_presented_sha256 '127.0.0.1' "$tls_port" 'rot.example.test' 5)" = "$sha_g2" ]

  # 2E. Fault injection: force mock server to keep presenting stale Gen-2 during Gen-3 rotation -> MUST auto-rollback (exit 4)!
  printf '%s:%s\n' "$g2_cert" "$g2_key" > "${MOCK_STATE}/force_stale_cert"
  cp "${TEST_TMPDIR}/ext_g3.crt" "${TEST_TMPDIR}/ext_g1.crt"
  cp "${TEST_TMPDIR}/ext_g3.key" "${TEST_TMPDIR}/ext_g1.key"
  agsbx_opt_reset
  run agsbx_engine_cert_run rotate
  rm -f -- "${MOCK_STATE}/force_stale_cert"
  [ "$status" -eq 4 ]
  [[ "$output" == *'presented TLS SHA-256 mismatch'* ]]

  # Active cert & live config rolled back cleanly to Gen-2; only 2 generations remain (gen1 + gen2)
  agsbx_cert_load_active "${AGSBX_DIR_CERTS}" CHK_RB_AUTO
  [ "$(agsbx_kv_get CHK_RB_AUTO 'generation')" = "$gen2" ]
  [ "$(agsbx_kv_get CHK_RB_AUTO 'sha256')" = "$sha_g2" ]
  [ "$(LC_ALL=C find "${AGSBX_DIR_CERT_RELEASES}" -mindepth 1 -maxdepth 1 -type d | LC_ALL=C wc -l | LC_ALL=C tr -d ' \t\r\n')" -eq 2 ]

  # 2F. Explicit `agsbx cert rollback` switches Gen-2 back to Gen-1 and verifies presented SHA-256 == Gen-1!
  run agsbx_engine_cert_run rollback
  [ "$status" -eq 0 ]
  agsbx_tx_scan_leftovers
  agsbx_cert_load_active "${AGSBX_DIR_CERTS}" CHK_RB_MAN
  [ "$(agsbx_kv_get CHK_RB_MAN 'generation')" = "$gen1" ]
  [ "$(agsbx_cert_probe_presented_sha256 '127.0.0.1' "$tls_port" 'rot.example.test' 5)" = "$sha_g1" ]

  # 2G. `agsbx cert status` prints redacted summary without private key material
  run agsbx_engine_cert_run status
  [ "$status" -eq 0 ]
  [[ "$output" == *"Generation:  ${gen1}"* ]]
  [[ "$output" == *'Config Sync: in_sync'* ]]
  [[ "$output" != *'BEGIN'*'PRIVATE KEY'* ]]

  PATH="$saved_path"
}

# --- Test 3: Decoupled ACME (`upacme`, zero-network routine renewal, R3-09 renewal port, managed cron #07) ---

@test "S3.2 acme: upacme pins SHA-256, R3-09 blocks renewal port conflict, ACME deploy sets managed cron (#07) & routine renewal runs with ZERO network fetch" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  make_test_ca
  AGSBX_TRUST_CAFILE="${CA_DIR}/ca.crt"

  make_ca_signed_leaf "${TEST_TMPDIR}/acme_v1" 'acme.example.test' 'DNS:acme.example.test' 30
  make_ca_signed_leaf "${TEST_TMPDIR}/acme_v2" 'acme.example.test' 'DNS:acme.example.test' 60
  local sha_v1 sha_v2
  sha_v1=$(agsbx_cert_fingerprint_sha256 "${TEST_TMPDIR}/acme_v1.crt")
  sha_v2=$(agsbx_cert_fingerprint_sha256 "${TEST_TMPDIR}/acme_v2.crt")

  # Prepare mock official acme.sh v3.1.0 & v3.1.2 payloads
  local mock_acme_310="${TEST_TMPDIR}/up_acme_310.sh"
  local mock_acme_312="${TEST_TMPDIR}/up_acme_312.sh"
  cat > "$mock_acme_310" <<EOF
#!/usr/bin/env bash
VER="3.1.0"
# supports --certificate-profile
home='' act='' dom=''
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    --home) home="\$2"; shift 2 ;;
    --register-account) act='reg'; shift ;;
    --issue) act='issue'; shift ;;
    --renew) act='renew'; shift ;;
    -d) [ -n "\$dom" ] || dom="\$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "\$home" ] || exit 1
mkdir -p "\$home"
if [ "\$act" = 'reg' ]; then
  printf 'ACCOUNT_REGISTERED=1\n' > "\${home}/account.conf"
  exit 0
fi
if [ "\$act" = 'issue' ]; then
  mkdir -p "\${home}/\${dom}_ecc"
  cp "${TEST_TMPDIR}/acme_v1.crt" "\${home}/\${dom}_ecc/fullchain.cer"
  cp "${TEST_TMPDIR}/acme_v1.key" "\${home}/\${dom}_ecc/\${dom}.key"
  printf "Le_API='https://acme-v02.api.letsencrypt.org/directory'\nLe_Webroot='no'\n" > "\${home}/\${dom}_ecc/\${dom}.conf"
  exit 0
fi
if [ "\$act" = 'renew' ]; then
  mkdir -p "\${home}/\${dom}_ecc"
  cp "${TEST_TMPDIR}/acme_v2.crt" "\${home}/\${dom}_ecc/fullchain.cer"
  cp "${TEST_TMPDIR}/acme_v2.key" "\${home}/\${dom}_ecc/\${dom}.key"
  exit 0
fi
exit 0
EOF
  sed 's/VER="3.1.0"/VER="3.1.2"/' "$mock_acme_310" > "$mock_acme_312"

  cat > "${TEST_TMPDIR}/acme_rel_310.json" <<'EOF'
{"tag_name":"v3.1.0","draft":false,"prerelease":false}
EOF
  cat > "${TEST_TMPDIR}/acme_rel_312.json" <<'EOF'
{"tag_name":"v3.1.2","draft":false,"prerelease":false}
EOF

  # Mock curl serving acme.sh release API + raw script; logs every invocation to detect unexpected network calls!
  printf '3.1.0\n' > "${MOCK_STATE}/acme_remote_ver"
  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
printf 'CURL_CALLED %s\n' "\$*" >> "${MOCK_STATE}/curl.log"
hdr='' out='' url=''
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -D) hdr="\$2"; shift 2 ;;
    -o) out="\$2"; shift 2 ;;
    -w|-m|--connect-timeout|--max-time|--max-redirs|--proto|--proto-redir|-H) shift 2 ;;
    https://*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
ver=\$(cat "${MOCK_STATE}/acme_remote_ver")
case "\$url" in
  https://api.github.com/repos/acmesh-official/acme.sh/releases/latest)
    printf 'HTTP/2 200\r\n\r\n' > "\$hdr"
    if [ "\$ver" = '3.1.0' ]; then cp "${TEST_TMPDIR}/acme_rel_310.json" "\$out"; else cp "${TEST_TMPDIR}/acme_rel_312.json" "\$out"; fi
    printf '200'
    exit 0
    ;;
  https://raw.githubusercontent.com/acmesh-official/acme.sh/v3.1.0/acme.sh)
    printf 'HTTP/2 200\r\n\r\n' > "\$hdr"
    cp "${mock_acme_310}" "\$out"
    printf '200'
    exit 0
    ;;
  https://raw.githubusercontent.com/acmesh-official/acme.sh/v3.1.2/acme.sh)
    printf 'HTTP/2 200\r\n\r\n' > "\$hdr"
    cp "${mock_acme_312}" "\$out"
    printf '200'
    exit 0
    ;;
  *)
    printf '404'
    exit 0
    ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/curl"

  # Mock socat + mock crontab (preserving external user cron lines byte-for-byte!)
  printf '#!/usr/bin/env bash\nexit 0\n' > "${MOCK_BIN}/socat"
  chmod 0755 "${MOCK_BIN}/socat"

  printf '0 4 * * * /usr/local/bin/user-backup.sh\n' > "${MOCK_STATE}/live.crontab"
  cat > "${MOCK_BIN}/crontab" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = '-l' ]; then
  cat "${MOCK_STATE}/live.crontab"
  exit 0
fi
cp -- "\$1" "${MOCK_STATE}/live.crontab"
exit 0
EOF
  chmod 0755 "${MOCK_BIN}/crontab"

  make_mock_singbox_bin "${AGSBX_DIR_BIN}/sing-box" '1.14.0' 'yes'
  install_tls_live_mocks

  local saved_path="$PATH"
  PATH="${MOCK_BIN}:${PATH}"

  # 3A. `agsbx upacme` bootstraps v3.1.0, pins SHA-256 in certs/acme/client.kv, then upgrades to v3.1.2
  run agsbx_engine_upacme
  [ "$status" -eq 0 ]
  [ -f "${AGSBX_FILE_CERT_ACME_KV}" ]
  agsbx_acme_verify_local_client 'no' 'http' "${AGSBX_DIR_CERT_ACME}" ACME_CHK1
  [ "$(agsbx_kv_get ACME_CHK1 'version')" = '3.1.0' ]

  printf '3.1.2\n' > "${MOCK_STATE}/acme_remote_ver"
  run agsbx_engine_upacme
  [ "$status" -eq 0 ]
  agsbx_acme_verify_local_client 'no' 'http' "${AGSBX_DIR_CERT_ACME}" ACME_CHK2
  [ "$(agsbx_kv_get ACME_CHK2 'version')" = '3.1.2' ]

  # R3-12: Downgrade attempt via remote reporting older v3.1.0 MUST be rejected (exit 2) preserving v3.1.2
  printf '3.1.0\n' > "${MOCK_STATE}/acme_remote_ver"
  run agsbx_engine_upacme
  [ "$status" -eq 2 ]
  agsbx_acme_verify_local_client 'no' 'http' "${AGSBX_DIR_CERT_ACME}" ACME_CHK3
  [ "$(agsbx_kv_get ACME_CHK3 'version')" = '3.1.2' ]

  # 3B. R3-09: ACME HTTP-01 requires tcp/80; requesting another protocol on port 80 MUST fail in Stage 1 (exit 3)!
  agsbx_opt_reset
  agsbx_opt_set shypt '24443'
  agsbx_opt_set vmpt '80'
  agsbx_opt_set cert 'http'
  agsbx_opt_set certym 'acme.example.test'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 3 ]
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]

  # 3C. Valid ACME HTTP-01 deploy (shypt UDP) issues v1 cert & installs managed cron preserving external cron (#07)
  printf '24443:sing-box:%s\n' "$$" > "${MOCK_STATE}/singbox_udp_listeners"
  agsbx_opt_reset
  agsbx_opt_set shypt '24443'
  agsbx_opt_set cert 'http'
  agsbx_opt_set certym 'acme.example.test'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  agsbx_cert_load_active "${AGSBX_DIR_CERTS}" ACME_DEP1
  [ "$(agsbx_kv_get ACME_DEP1 'source')" = 'acme-http' ]
  [ "$(agsbx_kv_get ACME_DEP1 'sha256')" = "$sha_v1" ]
  grep -qxF '0 4 * * * /usr/local/bin/user-backup.sh' "${MOCK_STATE}/live.crontab"
  grep -q "${AGSBX_LAUNCHER_PATH} cert rotate .* # AIRGOSBX_CRON_V2 id=cert_renew" "${MOCK_STATE}/live.crontab"
  ! grep -q 'app/releases/' "${MOCK_STATE}/live.crontab"

  # 3D. Routine renewal (`agsbx cert rotate`) verifies local certs/acme/client.kv with ZERO curl calls!
  : > "${MOCK_STATE}/curl.log"
  agsbx_opt_reset
  run agsbx_engine_cert_run rotate
  [ "$status" -eq 0 ]
  [ ! -s "${MOCK_STATE}/curl.log" ]
  agsbx_cert_load_active "${AGSBX_DIR_CERTS}" ACME_DEP2
  [ "$(agsbx_kv_get ACME_DEP2 'sha256')" = "$sha_v2" ]

  # 3E. Tampered local acme.sh MUST fail closed (exit 3) without downloading from network
  printf '# tampered\n' >> "${AGSBX_DIR_CERT_ACME_CLIENT}/acme.sh"
  : > "${MOCK_STATE}/curl.log"
  run agsbx_engine_cert_run rotate
  [ "$status" -eq 3 ]
  [ ! -s "${MOCK_STATE}/curl.log" ]

  PATH="$saved_path"
}

# --- Test 4: Core upgrade/downgrade (`ups`/`downs`/`upm`) R3-12, pre-cutover validation, health rollback & #24 redaction ---

@test "S3.2 upgrade_core: enforces R3-12 (latest & explicit) before download, validates config before cutover, rolls back on health failure (exit 4), and redacts output (#24)" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules

  make_mock_singbox_bin "${AGSBX_DIR_BIN}/sing-box" '1.14.0' 'yes'
  install_tls_live_mocks

  # Build real portable tar.gz candidate archives for Sing-box 1.14.2 (good), 1.13.9 (bad check), 1.14.5 (good check, health fail)
  local arch
  arch=$(agsbx_sys_detect_arch)
  local pkg_dir="${TEST_TMPDIR}/sb_pkgs"
  mkdir -p "$pkg_dir"

  local v chk
  for v in 1.14.2 1.13.9 1.14.5; do
    chk='yes'
    [ "$v" = '1.13.9' ] && chk='no'
    mkdir -p "${pkg_dir}/b_${v}/sing-box-${v}-linux-${arch}"
    make_mock_singbox_bin "${pkg_dir}/b_${v}/sing-box-${v}-linux-${arch}/sing-box" "$v" "$chk"
    tar -czf "${pkg_dir}/sing-box-${v}-linux-${arch}.tar.gz" -C "${pkg_dir}/b_${v}" "sing-box-${v}-linux-${arch}/sing-box"
  done

  local sha_142 sha_139 sha_145
  sha_142=$(agsbx_fs_sha256_file "${pkg_dir}/sing-box-1.14.2-linux-${arch}.tar.gz")
  sha_139=$(agsbx_fs_sha256_file "${pkg_dir}/sing-box-1.13.9-linux-${arch}.tar.gz")
  sha_145=$(agsbx_fs_sha256_file "${pkg_dir}/sing-box-1.14.5-linux-${arch}.tar.gz")

  printf '1.14.0\n' > "${MOCK_STATE}/sb_latest_ver"
  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
hdr='' out='' url=''
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -D) hdr="\$2"; shift 2 ;;
    -o) out="\$2"; shift 2 ;;
    -w|-m|--connect-timeout|--max-time|--max-redirs|--proto|--proto-redir|-H) shift 2 ;;
    https://*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
emit_rel() {
  local v="\$1" sha="\$2"
  printf 'HTTP/2 200\r\n\r\n' > "\$hdr"
  cat > "\$out" <<JEOF
{
  "tag_name": "v\${v}",
  "draft": false,
  "prerelease": false,
  "assets": [
    {
      "name": "sing-box-\${v}-linux-${arch}.tar.gz",
      "browser_download_url": "https://github.com/SagerNet/sing-box/releases/download/v\${v}/sing-box-\${v}-linux-${arch}.tar.gz",
      "digest": "sha256:\${sha}"
    }
  ]
}
JEOF
  printf '200'
  exit 0
}
case "\$url" in
  https://api.github.com/repos/SagerNet/sing-box/releases/latest)
    lv=\$(cat "${MOCK_STATE}/sb_latest_ver")
    case "\$lv" in
      1.14.2) emit_rel 1.14.2 "${sha_142}" ;;
      1.13.9) emit_rel 1.13.9 "${sha_139}" ;;
      *)      emit_rel 1.14.0 "0000000000000000000000000000000000000000000000000000000000000000" ;;
    esac
    ;;
  https://api.github.com/repos/SagerNet/sing-box/releases/tags/v1.14.2) emit_rel 1.14.2 "${sha_142}" ;;
  https://api.github.com/repos/SagerNet/sing-box/releases/tags/v1.13.9) emit_rel 1.13.9 "${sha_139}" ;;
  https://api.github.com/repos/SagerNet/sing-box/releases/tags/v1.14.5) emit_rel 1.14.5 "${sha_145}" ;;
  https://github.com/SagerNet/sing-box/releases/download/*)
    printf 'ASSET_DL %s\n' "\$url" >> "${MOCK_STATE}/asset_dl.log"
    fname="\${url##*/}"
    printf 'HTTP/2 200\r\n\r\n' > "\$hdr"
    cp "${pkg_dir}/\${fname}" "\$out"
    printf '200'
    exit 0
    ;;
  *) printf '404'; exit 0 ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/curl"

  # Allow bash mock sing-box binaries to pass ELF check in this unit test while preserving full SHA-256 & archive checks
  agsbx_sc_is_elf_file() { [ -f "${1:-}" ] && [ ! -L "${1:-}" ]; }

  local saved_path="$PATH"
  PATH="${MOCK_BIN}:${PATH}"

  # Initial deploy of Sing-box shypt (v1.14.0)
  printf '25443:sing-box:%s\n' "$$" > "${MOCK_STATE}/singbox_udp_listeners"
  agsbx_opt_reset
  agsbx_opt_set shypt '25443'
  agsbx_opt_set uuid '33333333-4444-4555-8666-777777777777'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  # 4A. R3-12: `ups latest` when latest==1.14.0 -> idempotent exit 0 & ZERO archive download!
  : > "${MOCK_STATE}/asset_dl.log"
  run agsbx_engine_upgrade_core ups latest
  [ "$status" -eq 0 ]
  [ ! -s "${MOCK_STATE}/asset_dl.log" ]

  # 4B. R3-12: `ups latest` when latest (1.13.9) < installed (1.14.0) -> exit 2 & ZERO archive download!
  printf '1.13.9\n' > "${MOCK_STATE}/sb_latest_ver"
  : > "${MOCK_STATE}/asset_dl.log"
  run agsbx_engine_upgrade_core ups latest
  [ "$status" -eq 2 ]
  [ ! -s "${MOCK_STATE}/asset_dl.log" ]

  # 4C. R3-12: `downs 1.14.0` (same) & `downs 1.14.5` (wrong direction) -> exit 2 BEFORE any download!
  : > "${MOCK_STATE}/asset_dl.log"
  run agsbx_engine_upgrade_core downs 1.14.0
  [ "$status" -eq 2 ]
  run agsbx_engine_upgrade_core downs 1.14.5
  [ "$status" -eq 2 ]
  [ ! -s "${MOCK_STATE}/asset_dl.log" ]

  # 4D. `ups 1.14.2` succeeds, updates binary & version.kv, and NEVER prints plaintext UUID or URIs (#24)!
  run agsbx_engine_upgrade_core ups 1.14.2
  [ "$status" -eq 0 ]
  agsbx_tx_scan_leftovers
  [ "$(agsbx_core_singbox_binary_version "${AGSBX_DIR_BIN}/sing-box")" = '1.14.2' ]
  [[ "$output" == *'version=1.14.2'* ]]
  [[ "$output" != *'33333333-4444-4555-8666-777777777777'* ]]
  [[ "$output" != *'hysteria2://'* ]]

  # 4E. Pre-cutover config validation failure (`downs 1.13.9` fails `sing-box check`) -> zero cutover, stays 1.14.2!
  run agsbx_engine_upgrade_core downs 1.13.9
  [ "$status" -eq 3 ]
  [[ "$output" == *'candidate singbox 1.13.9 rejected existing config'* ]]
  [ "$(agsbx_core_singbox_binary_version "${AGSBX_DIR_BIN}/sing-box")" = '1.14.2' ]

  # 4F. Stage 5 health check failure (`ups 1.14.5` with missing UDP listener) -> automatic rollback (exit 4) back to 1.14.2!
  : > "${MOCK_STATE}/singbox_udp_listeners"
  run agsbx_engine_upgrade_core ups 1.14.5
  [ "$status" -eq 4 ]
  [[ "$output" == *'upcore_health_failed'* ]]
  [ "$(agsbx_core_singbox_binary_version "${AGSBX_DIR_BIN}/sing-box")" = '1.14.2' ]

  # 4G. `upm` (enabled in P4/S4.3) fails closed with exit 6 on non-systemd and exit 3 when no managed Mita is deployed
  AGSBX_SERVICE_BACKEND='noinit' run agsbx_engine_upgrade_core upm ''
  [ "$status" -eq 6 ]
  AGSBX_MITA_PKG_FMT='deb' run agsbx_engine_upgrade_core upm ''
  [ "$status" -eq 3 ]

  PATH="$saved_path"
}

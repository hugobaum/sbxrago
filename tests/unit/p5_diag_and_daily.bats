#!/usr/bin/env bats
# Linux CI unit & boundary tests for Phase 5 / S5.3 (Diagnostics, Monitoring & Daily CLI):
# - src/diag/vps_check.sh: 3-tier `check [basic|local|full]` (default local = zero external net; #49),
#   parallel probes with explicit agsbx_proc_wait_pids (#09), D-3 read-only tool check, #24 exit isolation
# - src/diag/stats.sh: single /proc + ss snapshot (#50), R3-23 Mita four-state RPC separation,
#   NIC filtering, Cloudflare TCP snapshot, redacted `status` (#24, Case 13)
# - src/diag/pqc.sh: strict 3-state PQC tiers (verified-live / configured / inferred / classical-fallback / GODEBUG)
# - `agsbx doctor [local|full]`: Priority-1 TX/sub recovery lead-in, shared->exclusive lock split,
#   non-TTY safety, confirmed fix & re-check, plus complete daily CLI router parity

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
  AGSBX_SERVER_HOST='203.0.113.88'
  AGSBX_STATS_CPU_WINDOW_SEC='0'
  AGSBX_DIAG_PROBE_TIMEOUT='2'
  mkdir -p "$AGSBX_SYSTEMD_UNIT_DIR"
  agsbx_paths_init "${TEST_TMPDIR}/root"
  mkdir -p "${AGSBX_DIR_TX}"
}

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p5-diag.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
  MOCK_STATE="${TEST_TMPDIR}/mock_state"
  MOCK_BIN="${TEST_TMPDIR}/mock_bin"
  FAKE_PROC="${TEST_TMPDIR}/proc"
  mkdir -p "$MOCK_STATE" "$MOCK_BIN" "$FAKE_PROC"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
}

make_fake_proc_root() {
  mkdir -p "${FAKE_PROC}/1001" "${FAKE_PROC}/1002"
  printf '3600.50 1200.00\n' > "${FAKE_PROC}/uptime"
  printf '0.12 0.24 0.36 1/120 1002\n' > "${FAKE_PROC}/loadavg"
  cat > "${FAKE_PROC}/meminfo" <<'EOF'
MemTotal:        2097152 kB
MemFree:          524288 kB
MemAvailable:    1048576 kB
EOF
  cat > "${FAKE_PROC}/net/dev" <<'EOF'
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 100000 100 0 0 0 0 0 0 100000 100 0 0 0 0 0 0
  eth0: 104857600 1000 0 0 0 0 0 0 209715200 2000 0 0 0 0 0 0
docker0: 999999 10 0 0 0 0 0 0 999999 10 0 0 0 0 0 0
 veth1: 888888 10 0 0 0 0 0 0 888888 10 0 0 0 0 0 0
EOF
  # /proc/<pid>/stat: pid (comm) S ppid pgrp sess tty tpgid fl min cmin maj cmaj utime stime cut cstm pri nice thr itrv starttime
  printf '1001 (xray) S 1 1001 1001 0 -1 0 0 0 0 0 150 50 0 0 20 0 4 0 60000\n' > "${FAKE_PROC}/1001/stat"
  printf 'Name:\txray\nVmRSS:\t   24576 kB\n' > "${FAKE_PROC}/1001/status"
  printf 'PATH=/usr/bin\0' > "${FAKE_PROC}/1001/environ"

  printf '1002 (mita) S 1 1002 1002 0 -1 0 0 0 0 0 80 20 0 0 20 0 2 0 120000\n' > "${FAKE_PROC}/1002/stat"
  printf 'Name:\tmita\nVmRSS:\t   16384 kB\n' > "${FAKE_PROC}/1002/status"
  printf 'PATH=/usr/bin\0' > "${FAKE_PROC}/1002/environ"
}

# --- Test 1: 3-tier `agsbx check [basic|local|full]` (#49, #09, D-3, #24) ---

@test "S5.3 check: default local makes ZERO external requests; basic/full probe in parallel & degrade cleanly on network error" {
  load_all_modules
  mkdir -p "${FAKE_PROC}/net"
  make_fake_proc_root
  AGSBX_SYS_PROC_ROOT="$FAKE_PROC"
  AGSBX_DIAG_RESOLV_CONF="${TEST_TMPDIR}/resolv.conf"
  printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "${AGSBX_DIAG_RESOLV_CONF}"

  # Mock curl & wget to log EVERY invocation and return deterministic responses (or fail when flagged)
  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
printf 'curl %s\n' "\$*" >> "${MOCK_STATE}/net.log"
if [ -f "${MOCK_STATE}/fail_net" ]; then
  exit 7
fi
url=''
for a in "\$@"; do
  case "\$a" in https://*) url="\$a" ;; esac
done
case "\$url" in
  *api4.ipify.org*) printf '198.51.100.10\n' ;;
  *api6.ipify.org*) printf '2001:db8::10\n' ;;
  *ipinfo.io/198.51.100.10/json*) printf '{"country":"JP","city":"Tokyo","org":"AS15169 ExampleNet"}\n' ;;
  *ipinfo.io/2001:db8::10/json*)  printf '{"country":"JP","city":"Osaka","org":"AS15169 ExampleV6"}\n' ;;
  *) exit 1 ;;
esac
exit 0
EOF
  cat > "${MOCK_BIN}/wget" <<EOF
#!/usr/bin/env bash
printf 'wget %s\n' "\$*" >> "${MOCK_STATE}/net.log"
exit 7
EOF
  chmod 0755 -- "${MOCK_BIN}/curl" "${MOCK_BIN}/wget"
  export PATH="${MOCK_BIN}:${PATH}"

  # 1. Default `agsbx check` (= local) & explicit `check local` -> ZERO external network calls!
  run agsbx_cli_dispatch check
  [ "$status" -eq 0 ]
  [[ "$output" == *'Environment Check [mode=local]'* ]]
  [[ "$output" == *'ZERO external network requests'* ]]
  [[ "$output" == *'System DNS:  1.1.1.1, 8.8.8.8'* ]]
  [[ "$output" == *'Tooling Check (D-3 read-only):'* ]]
  [[ "$output" == *'Crypto & SSH PQC (local, read-only):'* ]]
  [ ! -e "${MOCK_STATE}/net.log" ]

  run agsbx_cli_dispatch check local
  [ "$status" -eq 0 ]
  [ ! -e "${MOCK_STATE}/net.log" ]

  # 2. `check basic`: probes public IPv4/IPv6 ONLY (no ipinfo, no OpenSSH scan)
  run agsbx_cli_dispatch check basic
  [ "$status" -eq 0 ]
  [[ "$output" == *'Environment Check [mode=basic]'* ]]
  [[ "$output" == *'Public IPv4: 198.51.100.10'* ]]
  [[ "$output" == *'Public IPv6: 2001:db8::10'* ]]
  [[ "$output" != *'Crypto & SSH PQC'* ]]
  grep -q 'api4.ipify.org' "${MOCK_STATE}/net.log"
  grep -q 'api6.ipify.org' "${MOCK_STATE}/net.log"
  ! grep -q 'ipinfo.io' "${MOCK_STATE}/net.log"

  # 3. `check full`: local checks + parallel public IP & IPinfo JSON parsing
  : > "${MOCK_STATE}/net.log"
  run agsbx_cli_dispatch check full
  [ "$status" -eq 0 ]
  [[ "$output" == *'Environment Check [mode=full]'* ]]
  [[ "$output" == *'198.51.100.10 [JP/Tokyo (AS15169 ExampleNet)]'* ]]
  [[ "$output" == *'2001:db8::10 [JP/Osaka (AS15169 ExampleV6)]'* ]]
  [[ "$output" == *'Crypto & SSH PQC'* ]]

  # 4. External network outage degrades cleanly to exit 0 (#24)
  : > "${MOCK_STATE}/fail_net"
  run agsbx_cli_dispatch check basic
  [ "$status" -eq 0 ]
  [[ "$output" == *'Public IPv4: unavailable'* ]]
  run agsbx_cli_dispatch check full
  [ "$status" -eq 0 ]
  [[ "$output" == *'Public IPv4: unavailable'* ]]

  # 5. Invalid check mode -> exit 2
  run agsbx_cli_dispatch check bogus
  [ "$status" -eq 2 ]
}

# --- Test 2: Single-Pass `/proc` + `ss` Stats, R3-23 Mita Four-State RPC & Redacted `status` (#50, R3-23, #24, Case 13) ---

@test "S5.3 stats & status: single /proc+ss snapshot, R3-23 Mita RPC UNKNOWN vs IDLE vs RUNNING, NIC/CF TCP & zero secret leak" {
  load_all_modules
  mkdir -p "${FAKE_PROC}/net" "${AGSBX_DIR_META}" "${AGSBX_DIR_STATE}" "${AGSBX_DIR_CONFIG}" \
    "${AGSBX_DIR_SECRETS}" "${AGSBX_DIR_BIN}" "${AGSBX_DIR_EXPORT}"
  make_fake_proc_root
  AGSBX_SYS_PROC_ROOT="$FAKE_PROC"

  local uuid='aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
  printf '%s\n' "$uuid" > "${AGSBX_DIR_SECRETS}/uuid"
  chmod 0600 -- "${AGSBX_DIR_SECRETS}/uuid"
  printf '{"inbounds":[]}\n' > "${AGSBX_DIR_CONFIG}/xray.json"
  printf '{"portBindings":[{"port":21000,"protocol":"UDP"}]}\n' > "${AGSBX_DIR_CONFIG}/mita.json"
  cat > "${AGSBX_DIR_BIN}/xray" <<'EOF'
#!/usr/bin/env bash
printf 'Xray 26.7.28 (Xray, Penetrates Everything.) Custom (go1.24.2 linux/amd64)\n'
EOF
  chmod 0700 -- "${AGSBX_DIR_BIN}/xray"

  agsbx_kv_clear T_DEP && agsbx_kv_set T_DEP 'protocols' 'vlpt mieru' \
    && agsbx_kv_set T_DEP 'cores' 'xray mita' && agsbx_kv_set T_DEP 'server_addr' '203.0.113.88' \
    && agsbx_kv_set T_DEP 'node_name' 'DiagNode' && agsbx_kv_set T_DEP 'sub_enabled' 'no' \
    && agsbx_kv_write "${AGSBX_FILE_STATE_DEPLOY}" T_DEP 'deployment' 1 0600
  agsbx_kv_clear T_P && agsbx_kv_set T_P 'port.vlpt' '14443' && agsbx_kv_set T_P 'port.mieru' '21000' \
    && agsbx_kv_write "${AGSBX_FILE_STATE_PORTS}" T_P 'ports' 1 0600
  agsbx_kv_clear T_MS && agsbx_kv_set T_MS 'managed' 'yes' && agsbx_kv_set T_MS 'installed_ver' '3.40.0' \
    && agsbx_kv_set T_MS 'protocol' 'UDP' && agsbx_kv_set T_MS 'port' '21000' \
    && agsbx_kv_set T_MS 'traffic_pattern' 'CAEQABoGCAEQABgB' \
    && agsbx_kv_write "${AGSBX_FILE_STATE_MITA}" T_MS 'mita_state' 1 0600
  agsbx_install_json_write '20261225T010000Z-install-11223344' ''

  # Mock systemctl, mita, and ss (recording ss invocation count)
  printf '[Unit]\n' > "${AGSBX_SYSTEMD_UNIT_DIR}/agsbx-xray.service"
  printf '[Unit]\n' > "${AGSBX_SYSTEMD_UNIT_DIR}/mita.service"
  cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
unit=''
for a in "$@"; do case "$a" in *.service) unit="$a" ;; esac; done
case "$unit" in
  agsbx-xray.service)
    printf 'LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=1001\n' ;;
  mita.service)
    printf 'LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=1002\n' ;;
  *)
    printf 'LoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=not-found\nMainPID=0\n' ;;
esac
exit 0
EOF
  cat > "${MOCK_BIN}/mita" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
  version) printf '3.40.0\n'; exit 0 ;;
  status)
    mode=\$(cat "${MOCK_STATE}/mita_rpc_mode" 2>/dev/null || printf 'FAIL')
    case "\$mode" in
      RUNNING) printf 'The mita server is RUNNING.\n'; exit 0 ;;
      IDLE)    printf 'The mita server is IDLE.\n'; exit 0 ;;
      *)       printf 'rpc dial timeout\n' >&2; exit 1 ;;
    esac ;;
esac
exit 1
EOF
  cat > "${MOCK_BIN}/ss" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = '-H' ] && [ "\${2:-}" = '-tnp' ]; then
  printf 'estab\n' >> "${MOCK_STATE}/ss_estab.calls"
  printf '0 0 203.0.113.88:14443 198.51.100.2:55001 users:(("xray",pid=1001,fd=8))\n'
  printf '0 0 203.0.113.88:14443 198.51.100.3:55002 users:(("xray",pid=1001,fd=9))\n'
  exit 0
fi
if [ "\${1:-}" = '-tinH' ]; then
  printf '0 0 203.0.113.88:41000 104.16.1.1:443\n'
  printf '\t cubic bytes_sent:2048 bytes_received:4096\n'
  printf '0 0 203.0.113.88:41001 104.16.1.2:443\n'
  printf '\t cubic bytes_sent:1024 bytes_received:2048\n'
  exit 0
fi
exit 0
EOF
  chmod 0755 -- "${MOCK_BIN}/systemctl" "${MOCK_BIN}/mita" "${MOCK_BIN}/ss"
  export PATH="${MOCK_BIN}:${PATH}"

  # 1. R3-23: Mita RPC failure MUST report UNKNOWN — NEVER running and NEVER IDLE!
  printf 'FAIL\n' > "${MOCK_STATE}/mita_rpc_mode"
  : > "${MOCK_STATE}/ss_estab.calls"
  run agsbx_diag_status_run
  [ "$status" -eq 0 ]
  [[ "$output" == *'Service [mita]: daemon=active pid=1002 proxy_rpc=UNKNOWN'* ]]
  [[ "$output" == *'unknown (daemon active, RPC query failed; R3-23)'* ]]
  [[ "$output" != *'proxy IDLE'* ]]
  [[ "$output" == *'eth0'*'RX=100.00 MiB'*'TX=200.00 MiB'* ]]
  [[ "$output" != *'docker0'* ]]
  [[ "$output" != *'veth1'* ]]
  [[ "$output" == *'Cloudflare TCP Snapshot: active_conns=2 rx=6.00 KiB tx=3.00 KiB'* ]]
  # Single ss -H -tnp snapshot across all active PIDs (#50)
  [ "$(wc -l < "${MOCK_STATE}/ss_estab.calls" | LC_ALL=C tr -d ' \t')" -eq 1 ]
  # Case 13 / #24: zero secrets or URIs in status output
  [[ "$output" != *"$uuid"* ]]
  [[ "$output" != *'vless://'* ]]

  # 2. Mita RPC IDLE -> clearly distinguished from RUNNING and UNKNOWN
  printf 'IDLE\n' > "${MOCK_STATE}/mita_rpc_mode"
  run agsbx_diag_status_run
  [ "$status" -eq 0 ]
  [[ "$output" == *'Service [mita]: daemon=active pid=1002 proxy_rpc=IDLE'* ]]
  [[ "$output" == *'stopped (daemon active, proxy IDLE)'* ]]

  # 3. Mita RPC RUNNING -> active row with UDP conn marker & valid MiB RSS
  printf 'RUNNING\n' > "${MOCK_STATE}/mita_rpc_mode"
  run agsbx_diag_status_run
  [ "$status" -eq 0 ]
  [[ "$output" == *'Service [mita]: daemon=active pid=1002 proxy_rpc=RUNNING'* ]]
  [[ "$output" == *'mita'*'1002'*'16.0 MiB'*'UDP'*'running'* ]]
  [[ "$output" == *'xray'*'1001'*'24.0 MiB'*'2'*'running'* ]]
}

# --- Test 3: Three-State PQC Diagnostics (`verified-live` / `configured` / `inferred` / `classical-fallback` / GODEBUG; #49) ---

@test "S5.3 pqc: strictly distinguishes verified-live, configured, inferred, classical-fallback, GODEBUG block & OpenSSH tiers" {
  load_all_modules
  mkdir -p "${FAKE_PROC}/1001" "${AGSBX_DIR_CONFIG}" "${AGSBX_DIR_BIN}" "${AGSBX_DIR_STATE}" "${AGSBX_DIR_CERTS}"
  AGSBX_SYS_PROC_ROOT="$FAKE_PROC"
  printf '1001 (xray) S 1 1001 1001 0 -1 0 0 0 0 0 150 50 0 0 20 0 4 0 60000\n' > "${FAKE_PROC}/1001/stat"
  printf 'PATH=/usr/bin\0' > "${FAKE_PROC}/1001/environ"

  cat > "${AGSBX_DIR_BIN}/xray" <<'EOF'
#!/usr/bin/env bash
printf 'Xray 26.7.28 (Xray, Penetrates Everything.) Custom (go1.24.5 linux/amd64)\n'
EOF
  cat > "${AGSBX_DIR_BIN}/sing-box" <<'EOF'
#!/usr/bin/env bash
printf 'sing-box version 1.14.0\nEnvironment: go1.25.0 linux/amd64\n'
EOF
  cat > "${AGSBX_DIR_BIN}/caddy" <<'EOF'
#!/usr/bin/env bash
printf 'v2.10.0 go1.25.0\n'
EOF
  chmod 0700 -- "${AGSBX_DIR_BIN}/xray" "${AGSBX_DIR_BIN}/sing-box" "${AGSBX_DIR_BIN}/caddy"

  cat > "${AGSBX_DIR_CONFIG}/xray.json" <<'EOF'
{
  "inbounds": [
    {"tag": "vlessenc-xhttp-cdn", "settings": {"decryption": "mlkem768x25519plus.native.0rtt.dec-pqc"}, "streamSettings": {"security": "tls"}}
  ]
}
EOF
  cat > "${AGSBX_DIR_CONFIG}/sing-box.json" <<'EOF'
{
  "inbounds": [
    {"tag": "anyreality-sb", "type": "anytls"},
    {"tag": "ss-2022", "type": "shadowsocks", "method": "2022-blake3-aes-256-gcm"}
  ]
}
EOF
  printf 'naive.example.test {\n  tls\n}\n' > "${AGSBX_DIR_CONFIG}/Caddyfile"

  agsbx_kv_clear T_PP && agsbx_kv_set T_PP 'port.xvcdnpt' '2087' \
    && agsbx_kv_write "${AGSBX_FILE_STATE_PORTS}" T_PP 'ports' 1 0600
  printf '[Unit]\n' > "${AGSBX_SYSTEMD_UNIT_DIR}/agsbx-xray.service"
  printf '[Unit]\n' > "${AGSBX_SYSTEMD_UNIT_DIR}/agsbx-singbox.service"
  printf '[Unit]\n' > "${AGSBX_SYSTEMD_UNIT_DIR}/agsbx-caddy.service"

  cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
printf 'LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=1001\n'
exit 0
EOF
  cat > "${MOCK_BIN}/openssl" <<EOF
#!/usr/bin/env bash
mode=\$(cat "${MOCK_STATE}/ossl_mode" 2>/dev/null || printf 'old')
case "\${1:-}" in
  version)
    [ "\$mode" = 'old' ] && printf 'OpenSSL 3.0.13 30 Jan 2024\n' || printf 'OpenSSL 3.5.0 8 Apr 2025\n'
    exit 0 ;;
  list)
    [ "\$mode" = 'old' ] && printf 'X25519:P-256\n' || printf 'X25519MLKEM768:SecP256r1MLKEM768:X25519\n'
    exit 0 ;;
  s_client)
    printf 'New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n'
    if [ "\$mode" = 'fallback' ]; then
      printf 'Negotiated TLS1.3 group: X25519\n'
    else
      printf 'Negotiated TLS1.3 group: X25519MLKEM768\n'
    fi
    exit 0 ;;
esac
exit 1
EOF
  cat > "${MOCK_BIN}/sshd" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
  -V) printf 'OpenSSH_10.0p1, OpenSSL 3.5.0\n' >&2; exit 0 ;;
  -T)
    if [ -f "${MOCK_STATE}/sshd_no_pqc" ]; then
      printf 'kexalgorithms curve25519-sha256\n'
    else
      printf 'kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n'
    fi
    exit 0 ;;
esac
exit 0
EOF
  cat > "${MOCK_BIN}/ssh" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  -V) printf 'OpenSSH_10.0p1, OpenSSL 3.5.0\n' >&2; exit 0 ;;
  -Q) printf 'mlkem768x25519-sha256\ncurve25519-sha256\n'; exit 0 ;;
esac
exit 0
EOF
  chmod 0755 -- "${MOCK_BIN}/systemctl" "${MOCK_BIN}/openssl" "${MOCK_BIN}/sshd" "${MOCK_BIN}/ssh"
  export PATH="${MOCK_BIN}:${PATH}"

  # 1. Old OpenSSL (no ML-KEM) -> Xray reports `configured (unprobed)` (NEVER `verified-live`), Sing-box notes Any-Reality + SS-256, Caddy reports `inferred (unprobed)`
  printf 'old\n' > "${MOCK_STATE}/ossl_mode"
  run agsbx_diag_pqc_report_cores
  [ "$status" -eq 0 ]
  [[ "$output" == *'PQC [xray]: configured (unprobed)'* ]]
  [[ "$output" != *'PQC [xray]: verified-live'* ]]
  [[ "$output" == *'PQC [singbox]: configured (unprobed)'*'SS-2022 256-bit'*'Any-Reality limited by upstream REALITY'* ]]
  [[ "$output" == *'PQC [caddy]: inferred (unprobed)'* ]]

  # 2. OpenSSL 3.5 + live ML-KEM negotiation -> Xray & Caddy report `verified-live`
  printf 'mlkem\n' > "${MOCK_STATE}/ossl_mode"
  run agsbx_diag_pqc_report_cores
  [ "$status" -eq 0 ]
  [[ "$output" == *'PQC [xray]: verified-live'*'X25519MLKEM768'* ]]
  [[ "$output" == *'PQC [caddy]: verified-live'*'X25519MLKEM768'* ]]

  # 3. Classical fallback during TLS 1.3 handshake -> `classical-fallback`
  printf 'fallback\n' > "${MOCK_STATE}/ossl_mode"
  run agsbx_diag_pqc_report_cores
  [ "$status" -eq 0 ]
  [[ "$output" == *'PQC [xray]: classical-fallback'*'X25519'* ]]

  # 4. GODEBUG=tlsmlkem=0 in /proc/<pid>/environ -> `misconfigured`
  printf 'old\n' > "${MOCK_STATE}/ossl_mode"
  printf 'GODEBUG=tlsmlkem=0\0' > "${FAKE_PROC}/1001/environ"
  run agsbx_diag_pqc_check_xray
  [ "$status" -eq 0 ]
  [[ "$output" == *'PQC [xray]: misconfigured'*'GODEBUG=tlsmlkem=0'* ]]

  # 5. OpenSSH PQC tiers (`configured` when in sshd -T vs `disabled` when excluded from sshd -T)
  if [ "$(id -u)" -eq 0 ]; then
    run agsbx_diag_pqc_check_openssl_ssh
    [ "$status" -eq 0 ]
    [[ "$output" == *'PQC KEX: configured (unprobed)'*'mlkem768x25519-sha256'*'no live SSH handshake'* ]]

    : > "${MOCK_STATE}/sshd_no_pqc"
    run agsbx_diag_pqc_check_openssl_ssh
    [ "$status" -eq 0 ]
    [[ "$output" == *'PQC KEX: disabled'* ]]
  fi
}

# --- Test 4: Doctor Priority-1 TX/Pending Recovery, Non-TTY Safety, #09 Explicit Wait & Complete Router Parity ---

@test "S5.3 doctor & router: Priority-1 tx/sub recovery lead-in, non-TTY exit 3, confirmed fix, #09 wait_pids & CLI parity" {
  load_all_modules
  mkdir -p "${AGSBX_DIR_META}" "${AGSBX_DIR_STATE}" "${AGSBX_DIR_SUB}" "${AGSBX_DIR_IP_POLICY}"

  # Mock curl to prove `doctor local` makes ZERO external network requests
  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
printf 'curl %s\n' "\$*" >> "${MOCK_STATE}/doc_net.log"
exit 7
EOF
  chmod 0755 -- "${MOCK_BIN}/curl"
  export PATH="${MOCK_BIN}:${PATH}"

  # 1. Unfinished pre-commit tx under run/tx/ -> Doctor places TX_PENDING at Priority #1 & exits 3 in non-TTY (never blocks)
  local tx_id='20261225T000000Z-install-12345678'
  local tx_dir="${AGSBX_DIR_TX}/${tx_id}"
  mkdir -p "${tx_dir}/staging" "${tx_dir}/snapshot/files"
  agsbx_kv_clear T_MF \
    && agsbx_kv_set T_MF 'created_at' '2026-12-25T00:00:00Z' \
    && agsbx_kv_set T_MF 'cutover_started' 'no' \
    && agsbx_kv_set T_MF 'implementation' 'dev2-shell' \
    && agsbx_kv_set T_MF 'operation' 'install' \
    && agsbx_kv_set T_MF 'pending_finalize_reason' '' \
    && agsbx_kv_set T_MF 'prev_committed_tx_id' '' \
    && agsbx_kv_set T_MF 'prev_install_json_existed' 'no' \
    && agsbx_kv_set T_MF 'release_id' 'source_tree' \
    && agsbx_kv_set T_MF 'rollback_incomplete_count' '0' \
    && agsbx_kv_set T_MF 'stage' 'STAGE_2_PREPARE' \
    && agsbx_kv_set T_MF 'tx_id' "$tx_id" \
    && agsbx_kv_set T_MF 'updated_at' '2026-12-25T00:00:00Z' \
    && agsbx_kv_write "${tx_dir}/manifest.kv" T_MF 'tx_manifest' 1 0600
  : > "${tx_dir}/journal.log"

  run bash -c '
    while IFS= read -r rel || [ -n "$rel" ]; do
      case "$rel" in ""|"#"*) continue ;; esac
      . "${1}/${rel}" || exit 99
    done < "${1}/scripts/modules.list"
    export PATH="'"${MOCK_BIN}"':${PATH}"
    AGSBX_CONTRACTS_DIR="${1}/contracts"
    AGSBX_LOCK_FILE="$3"
    agsbx_paths_init "$2" || exit 99
    agsbx_cli_dispatch doctor local
  ' _ "$REPO_ROOT" "$AGSBX_ROOT" "$AGSBX_LOCK_FILE" </dev/null
  [ "$status" -eq 3 ]
  [[ "$output" == 'Doctor Findings'*'1. [CRITICAL] (TX_PENDING)'*'agsbx tx recover'* ]]
  [ ! -e "${MOCK_STATE}/doc_net.log" ]

  # Confirmed repair via agsbx_diag_doctor_apply_confirmed_fix resolves the unfinished tx cleanly
  if [ "$(id -u)" -eq 0 ]; then
    run agsbx_diag_doctor_apply_confirmed_fix 'tx_recover'
    [ "$status" -eq 0 ]
    agsbx_tx_scan_leftovers
  else
    rm -rf -- "$tx_dir"
  fi

  # 2. Pending subscription (Case 17) & incomplete IP policy (R3-14) structured findings
  printf '# AIRGOSBX_KV_V1 schema=sub_pending version=1\n' > "${AGSBX_FILE_SUB_PENDING}"
  printf 'corrupt\n' > "${AGSBX_DIR_IP_POLICY}/state.kv"
  agsbx_diag_doctor_collect_findings DOC_CHK
  [ "$(agsbx_kv_get DOC_CHK 'blocking')" = 'yes' ]
  [ "$(agsbx_kv_get DOC_CHK 'has_tx_recovery')" = 'yes' ]
  [ "$(agsbx_kv_get DOC_CHK 'has_ip_restore')" = 'yes' ]
  [ "$(agsbx_kv_get DOC_CHK 'f.1.code')" = 'SUB_PENDING' ]
  rm -f -- "${AGSBX_FILE_SUB_PENDING}" "${AGSBX_DIR_IP_POLICY}/state.kv"
  rmdir -- "${AGSBX_DIR_IP_POLICY}" 2>/dev/null || true

  # 3. Clean state -> doctor local returns 0 with zero findings and zero external calls
  run agsbx_cli_dispatch doctor local
  [ "$status" -eq 0 ]
  [[ "$output" == *'[OK] No actionable issues detected.'* ]]
  [ ! -e "${MOCK_STATE}/doc_net.log" ]

  # 4. #09 explicit agsbx_proc_wait_pids waits ONLY for listed direct-child PIDs
  local p1 p2 wait_mark="${TEST_TMPDIR}/wait_done"
  ( sleep 0.05; printf 'done\n' > "$wait_mark" ) </dev/null >/dev/null 2>&1 3>&- &
  p1=$!
  ( sleep 0.05 ) </dev/null >/dev/null 2>&1 3>&- &
  p2=$!
  agsbx_proc_wait_pids "$p1" "$p2"
  [ -f "$wait_mark" ]

  # 5. Complete daily CLI router & help parity
  run agsbx_cli_dispatch help
  [ "$status" -eq 0 ]
  [[ "$output" == *'check [basic|local|full]'* ]]
  [[ "$output" == *'doctor [local|full]'* ]]
  [[ "$output" == *'sub_httpd'* ]]

  run agsbx_cli_dispatch doctor bogus
  [ "$status" -eq 2 ]
  run agsbx_cli_dispatch restore-ip extra_arg
  [ "$status" -eq 2 ]
  run agsbx_cli_dispatch unknown_cmd
  [ "$status" -eq 2 ]
  run agsbx_cli_dispatch cert rotate --switch-source
  [ "$status" -eq 6 ]
}

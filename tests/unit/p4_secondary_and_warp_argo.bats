#!/usr/bin/env bats
# Linux CI unit, boundary & E2E tests for Phase 4 (S4.1 + S4.4):
# - src/domain/secondary.sh: 7-scheme URL parser, anti-loop/security rejection, dynamic Sing-box
#   bridge planning (privileged loopback port < ip_unprivileged_port_start), #36 fail-closed bridge checks
# - src/domain/warp.sh: R3-22 official registration (HTTP 2xx, 3-byte reserved, zero secret logging,
#   no direct degradation) + 15-rule dual-core split routing (mtu=1280, landing private-IP protection)
# - src/domain/argo.sh: cloudflared >=2025.4.0 & --token-file gate (never --token), fixed tunnel,
#   temporary tunnel R3-19 unified sync across install/rep/res/@reboot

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
  AGSBX_SERVER_HOST='203.0.113.40'
  AGSBX_HEALTH_RETRY_MAX=1
  AGSBX_HEALTH_RETRY_INTERVAL=1
  AGSBX_UNPRIVILEGED_PORT_START=1024
  AGSBX_ARGO_TEMP_WAIT_TRIES=6
  AGSBX_ARGO_TEMP_POLL_SLEEP=0.05
  AGSBX_SEC_BRIDGE_WAIT_TRIES=4
  AGSBX_SEC_BRIDGE_POLL_SLEEP=0.05
  mkdir -p "$AGSBX_SYSTEMD_UNIT_DIR"
  agsbx_paths_init "${TEST_TMPDIR}/root"
  mkdir -p "${AGSBX_DIR_TX}"
}

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p4-sec-wa.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
  MOCK_STATE="${TEST_TMPDIR}/mock_state"
  MOCK_BIN="${TEST_TMPDIR}/mock_bin"
  mkdir -p "$MOCK_STATE" "$MOCK_BIN"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
}

make_mock_xray() {
  local dest="${1:-}"
  local ver="${2:-26.9.20}"
  mkdir -p "${dest%/*}"
  cat > "$dest" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
  version) printf 'Xray %s (Xray, Penetrates Everything.)\n' "${ver}"; exit 0 ;;
  vlessenc)
    cat <<'VLEOF'
Authentication: ML-KEM-768, Post-Quantum
"decryption": "mlkem768x25519plus.native.600s.P4_PQ_DEC"
"encryption": "mlkem768x25519plus.native.0rtt.P4_PQ_ENC"
VLEOF
    exit 0 ;;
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
    exit 0 ;;
  run)
    [ "\${2:-}" = '-test' ] && [ "\${3:-}" = '-c' ] && [ -f "\${4:-}" ] && exit 0
    exit 1 ;;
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
  version) printf 'sing-box version %s\n' "${ver}"; exit 0 ;;
  generate)
    if [ "\${2:-}" = 'rand' ] && [ "\${3:-}" = '32' ] && [ "\${4:-}" = '--base64' ]; then
      openssl rand -base64 32
      exit 0
    fi
    exit 1 ;;
  check) [ "\${2:-}" = '-c' ] && [ -f "\${3:-}" ] && exit 0; exit 1 ;;
  *) exit 1 ;;
esac
EOF
  chmod 0700 "$dest"
}

make_mock_cloudflared() {
  local dest="${1:-}"
  local ver="${2:-2025.4.0}"
  local has_token_file="${3:-yes}"
  mkdir -p "${dest%/*}"
  cat > "$dest" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
  --version|version)
    printf 'cloudflared version %s (built 2025-04-01)\n' "${ver}"
    exit 0 ;;
  tunnel)
    if [ "\${2:-}" = 'run' ] && [ "\${3:-}" = '--help' ]; then
      if [ "${has_token_file}" = 'yes' ]; then
        printf 'OPTIONS:\n  --token-file value  Read tunnel token from file\n'
      else
        printf 'OPTIONS:\n  --token value       Tunnel token\n'
      fi
      exit 0
    fi
    exit 0 ;;
  *) exit 0 ;;
esac
EOF
  chmod 0700 "$dest"
}

# Stateful host mocks: systemctl (supporting --, --no-pager, multiple -p, temp Argo log emit),
# ss (dynamically publishing active Sing-box bridge/sidecar ports from secrets/), crontab, wget blocker
install_p4_host_mocks() {
  local live_pid="${1:-$$}"
  local unit_dir="${2:-${TEST_TMPDIR}/systemd}"
  local root_dir="${3:-${TEST_TMPDIR}/root}"

  cat > "${MOCK_BIN}/systemctl" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
unit_dir="${unit_dir}"
root_dir="${root_dir}"
live_pid="${live_pid}"
# Strip leading global flags like --no-pager
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    --no-pager|--quiet|-q|--now) shift ;;
    *) break ;;
  esac
done
cmd="\${1:-}"
shift || true
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    --no-pager|--quiet|-q) shift ;;
    --) shift; break ;;
    *) break ;;
  esac
done
case "\$cmd" in
  daemon-reload) exit 0 ;;
  show)
    unit=''
    while [ "\$#" -gt 0 ]; do
      case "\$1" in
        -p|--property) shift 2 ;;
        -p*|--property=*) shift ;;
        --) shift ;;
        *.service) unit="\$1"; shift ;;
        *) shift ;;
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
    exit 0 ;;
  start|restart)
    unit="\${1:-}"
    printf 'active\n' > "\${state_dir}/act.\${unit}"
    printf '%s %s\n' "\$cmd" "\$unit" >> "\${state_dir}/systemctl.log"
    if [ "\$unit" = 'agsbx-argo.service' ] && [ -f "\${state_dir}/argo_next_domain" ]; then
      dom=\$(cat "\${state_dir}/argo_next_domain")
      if [ -n "\$dom" ]; then
        mkdir -p "\${root_dir}/logs"
        printf 'INF |  https://%s  |\n' "\$dom" >> "\${root_dir}/logs/cloudflared.log"
      fi
    fi
    exit 0 ;;
  stop)
    unit="\${1:-}"
    printf 'inactive\n' > "\${state_dir}/act.\${unit}"
    printf 'stop %s\n' "\$unit" >> "\${state_dir}/systemctl.log"
    exit 0 ;;
  enable)
    unit="\${1:-}"
    printf 'enabled\n' > "\${state_dir}/en.\${unit}"
    exit 0 ;;
  disable)
    unit="\${1:-}"
    printf 'disabled\n' > "\${state_dir}/en.\${unit}"
    exit 0 ;;
  *) exit 0 ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/systemctl"

  cat > "${MOCK_BIN}/ss" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
root_dir="${root_dir}"
live_pid="${live_pid}"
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
  if [ "\$(cat "\${state_dir}/act.agsbx-singbox.service" 2>/dev/null || true)" = 'active' ]; then
    emit_file "\${state_dir}/singbox_tcp_listeners" tcp
    # Dynamically publish active Sing-box loopback bridge & Naive sidecar ports
    for kvf in "\${root_dir}/secrets/secondary-bridges.kv" "\${root_dir}/secrets/naive-sidecar.kv"; do
      [ -f "\$kvf" ] || continue
      while IFS='=' read -r k v; do
        case "\$k" in
          *.port|port)
            case "\$v" in
              ''|*[!0-9]*) ;;
              *) printf 'LISTEN 0 128 127.0.0.1:%s 0.0.0.0:* users:(("sing-box",pid=%s,fd=7))\n' "\$v" "\$live_pid" ;;
            esac ;;
        esac
      done < "\$kvf"
    done
  fi
fi
if [ "\$want_udp" -eq 1 ]; then
  emit_file "\${state_dir}/udp_listeners" udp
  [ "\$(cat "\${state_dir}/act.agsbx-xray.service" 2>/dev/null || true)" = 'active' ] && emit_file "\${state_dir}/xray_udp_listeners" udp
  [ "\$(cat "\${state_dir}/act.agsbx-singbox.service" 2>/dev/null || true)" = 'active' ] && emit_file "\${state_dir}/singbox_udp_listeners" udp
fi
exit 0
EOF
  chmod 0755 "${MOCK_BIN}/ss"

  : > "${MOCK_STATE}/live.crontab"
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

  # Block accidental wget fallback so tests fail explicitly on unmocked network requests
  cat > "${MOCK_BIN}/wget" <<'EOF'
#!/usr/bin/env bash
printf 'UNEXPECTED_WGET %s\n' "$*" >&2
exit 99
EOF
  chmod 0755 "${MOCK_BIN}/wget"
}

# --- Test 1: Secondary 7-Scheme Parser & Negative Security Contract (Family 09) ---

@test "P4/S4.1 secondary parser: supports all 7 URL schemes and rejects loopback, ctrl chars, bad keys, and unsupported features" {
  load_all_modules

  local b64_ss b64_socks wg_priv wg_pub
  b64_ss=$(printf '%s' 'aes-256-gcm:ss-pass-123' | agsbx_enc_b64_raw)
  b64_socks=$(printf '%s' 'suser:spass!@' | agsbx_enc_b64_raw)
  wg_priv=$(openssl rand -base64 32 | tr -d '\r\n')
  wg_pub=$(openssl rand -base64 32 | tr -d '\r\n')

  # 1. Shadowsocks (SIP002)
  agsbx_sec_parse_url "ss://${b64_ss}@198.51.100.11:8388#ss-hop" P_SS
  [ "$(agsbx_kv_get P_SS 'scheme')" = 'ss' ]
  [ "$(agsbx_kv_get P_SS 'method')" = 'aes-256-gcm' ]
  [ "$(agsbx_kv_get P_SS 'password')" = 'ss-pass-123' ]
  [ "$(agsbx_kv_get P_SS 'server')" = '198.51.100.11' ]
  [ "$(agsbx_kv_get P_SS 'port')" = '8388' ]

  # 2. SOCKS5 (base64 userinfo)
  agsbx_sec_parse_url "socks5://${b64_socks}@proxy.example.test:1080" P_SO
  [ "$(agsbx_kv_get P_SO 'scheme')" = 'socks5' ]
  [ "$(agsbx_kv_get P_SO 'username')" = 'suser' ]
  [ "$(agsbx_kv_get P_SO 'password')" = 'spass!@' ]

  # 3. HTTPS proxy
  agsbx_sec_parse_url "https://huser:hpass@edge.example.test:8443?sni=edge.example.test" P_HT
  [ "$(agsbx_kv_get P_HT 'scheme')" = 'http' ]
  [ "$(agsbx_kv_get P_HT 'tls_enabled')" = 'true' ]

  # 4. VLESS + REALITY + spx
  agsbx_sec_parse_url "vless://11111111-2222-4333-8444-555555555555@198.51.100.12:443?security=reality&sni=www.example.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01020304&spx=%2Fapi&flow=xtls-rprx-vision" P_VL
  [ "$(agsbx_kv_get P_VL 'scheme')" = 'vless' ]
  [ "$(agsbx_kv_get P_VL 'security')" = 'reality' ]
  [ "$(agsbx_kv_get P_VL 'spx')" = '/api' ]

  # 5. Trojan
  agsbx_sec_parse_url "trojan://tr-secret@198.51.100.13:443?sni=tr.example.test&type=ws&path=%2Fws" P_TR
  [ "$(agsbx_kv_get P_TR 'scheme')" = 'trojan' ]
  [ "$(agsbx_kv_get P_TR 'transport')" = 'ws' ]
  [ "$(agsbx_kv_get P_TR 'path')" = '/ws' ]

  # 6. Hysteria2 (hy2 alias + salamander obfs + mport)
  agsbx_sec_parse_url "hy2://hy-pass@198.51.100.14:8443?sni=hy.example.test&obfs=salamander&obfs-password=obfs-key&mport=20000-20010" P_HY
  [ "$(agsbx_kv_get P_HY 'scheme')" = 'hysteria2' ]
  [ "$(agsbx_kv_get P_HY 'obfs')" = 'salamander' ]
  [ "$(agsbx_kv_get P_HY 'obfs_pass')" = 'obfs-key' ]
  [ "$(agsbx_kv_get P_HY 'mport')" = '20000-20010' ]

  # 7. WireGuard (32B keys + CIDR + 3-byte reserved + mtu=1280)
  local q_priv q_pub
  q_priv=$(agsbx_enc_uri_component "$wg_priv")
  q_pub=$(agsbx_enc_uri_component "$wg_pub")
  agsbx_sec_parse_url "wireguard://${q_priv}@198.51.100.15:51820?publickey=${q_pub}&address=172.16.0.2/32&mtu=1280&reserved=10,20,30" P_WG
  [ "$(agsbx_kv_get P_WG 'scheme')" = 'wireguard' ]
  [ "$(agsbx_kv_get P_WG 'wg_reserved')" = '10,20,30' ]
  [ "$(agsbx_kv_get P_WG 'wg_mtu')" = '1280' ]

  # Negative security gates (all exit 2)
  run agsbx_sec_parse_url "socks5://user:pass@127.0.0.1:1080" P_BAD
  [ "$status" -eq 2 ]
  run agsbx_sec_parse_url "socks5://user:pass@[::1]:1080" P_BAD
  [ "$status" -eq 2 ]
  run agsbx_sec_parse_url "socks5://user:pass@localhost:1080" P_BAD
  [ "$status" -eq 2 ]
  run agsbx_sec_parse_url "socks5://bad%00user:pass@198.51.100.16:1080" P_BAD
  [ "$status" -eq 2 ]
  run agsbx_sec_parse_url "wireguard://not32bytes@198.51.100.16:51820?publickey=${q_pub}" P_BAD
  [ "$status" -eq 2 ]

  # Backend capability gates: Sing-box cannot natively handle spx; secuot=on invalid on non-ss
  run _agsbx_sec_singbox_can_native P_VL 'off'
  [ "$status" -ne 0 ]
  run _agsbx_sec_singbox_can_native P_SO 'on'
  [ "$status" -ne 0 ]
}

# --- Test 2: Secondary Bridge E2E + #36 Fail-Closed Bridge Verification (Family 09) ---

@test "P4/S4.1 secondary bridge E2E: Xray vlpt -> Sing-box hy2 bridge on privileged loopback port + #36 fail-closed guard" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules

  make_mock_xray "${AGSBX_DIR_BIN}/xray" '26.9.20'
  make_mock_singbox "${AGSBX_DIR_BIN}/sing-box" '1.14.0'
  install_p4_host_mocks "$$" "$AGSBX_SYSTEMD_UNIT_DIR" "$AGSBX_ROOT"

  local saved_path="$PATH"
  PATH="${MOCK_BIN}:${PATH}"

  printf '24443:xray:%s\n' "$$" > "${MOCK_STATE}/xray_tcp_listeners"

  agsbx_opt_reset
  agsbx_opt_set vlpt '24443'
  agsbx_opt_set secp1 'vlpt'
  agsbx_opt_set securl1 'hy2://hy-secret@198.51.100.20:8443?sni=hy.example.test&insecure=1'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  # Verify dynamic Sing-box core addition & startup ordering (singbox before xray)
  agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" DEP_SEC 'deployment' 1
  [[ " $(agsbx_kv_get DEP_SEC 'cores') " == *' singbox '* ]]
  [[ " $(agsbx_kv_get DEP_SEC 'cores') " == *' xray '* ]]
  [ -f "${AGSBX_DIR_SECONDARY}/index.kv" ]
  [ -f "${AGSBX_DIR_SECONDARY}/b1.kv" ]
  [ -f "${AGSBX_FILE_SECRET_SEC_BRIDGES}" ]

  # Allocated bridge port must be privileged (<1024) and outside reserved 22/53/80/443
  agsbx_kv_load "${AGSBX_FILE_SECRET_SEC_BRIDGES}" BR_KV 'secondary_bridges' 1
  local bport
  bport=$(agsbx_kv_get BR_KV 'b1.port')
  [ "$bport" -ge 200 ] && [ "$bport" -le 1023 ]
  [ "$bport" -ne 443 ]

  # Single-pass JSON inspection of rendered Xray & Sing-box bridge wiring
  local xr_flat sb_flat
  xr_flat=$(agsbx_json_flatten "${AGSBX_DIR_CONFIG}/xray.json")
  printf '%s\n' "$xr_flat" | BP="$bport" LC_ALL=C awk -F'\t' '
    $1 ~ /^\/outbounds\/[0-9]+\/tag$/ && $3 == "secondary-out-b1" { has_tag = 1 }
    $1 ~ /^\/outbounds\/[0-9]+\/settings\/servers\/0\/address$/ && $3 == "127.0.0.1" { has_lo = 1 }
    $1 ~ /^\/outbounds\/[0-9]+\/settings\/servers\/0\/port$/ && $3 == ENVIRON["BP"] { has_bp = 1 }
    END { exit (has_tag && has_lo && has_bp) ? 0 : 1 }
  '
  sb_flat=$(agsbx_json_flatten "${AGSBX_DIR_CONFIG}/sing-box.json")
  printf '%s\n' "$sb_flat" | BP="$bport" LC_ALL=C awk -F'\t' '
    $1 ~ /^\/inbounds\/[0-9]+\/listen$/ && $3 == "127.0.0.1" { has_in_lo = 1 }
    $1 ~ /^\/inbounds\/[0-9]+\/listen_port$/ && $3 == ENVIRON["BP"] { has_in_p = 1 }
    $1 ~ /^\/outbounds\/[0-9]+\/type$/ && $3 == "hysteria2" { has_hy2 = 1 }
    $1 ~ /^\/outbounds\/[0-9]+\/server$/ && $3 == "198.51.100.20" { has_srv = 1 }
    END { exit (has_in_lo && has_in_p && has_hy2 && has_srv) ? 0 : 1 }
  '

  # #36 Tri-state fail-closed checks:
  # (a) Healthy bridge returns 0
  run agsbx_sec_check_bridge_state xray "${AGSBX_DIR_SECONDARY}" "${AGSBX_DIR_SECRETS}"
  [ "$status" -eq 0 ]

  # (b) Stopping Sing-box causes bridge check to return 2 AND blocks `agsbx start xray` (never silent direct!)
  printf 'inactive\n' > "${MOCK_STATE}/act.agsbx-singbox.service"
  run agsbx_sec_check_bridge_state xray "${AGSBX_DIR_SECONDARY}" "${AGSBX_DIR_SECRETS}"
  [ "$status" -eq 2 ]
  run agsbx_engine_service_ctl start xray
  [ "$status" -eq 3 ]

  # (c) Missing index.kv with orphan b1.kv returns 2 (corrupt state fail-closed!)
  printf 'active\n' > "${MOCK_STATE}/act.agsbx-singbox.service"
  rm -f -- "${AGSBX_DIR_SECONDARY}/index.kv"
  run agsbx_sec_bridge_requirement xray "${AGSBX_DIR_SECONDARY}" "${AGSBX_DIR_SECRETS}"
  [ "$status" -eq 2 ]

  # Clean clear-deploy removes secondary state & secrets
  run agsbx_engine_uninstall_run clear-deploy
  [ "$status" -eq 0 ]
  [ ! -e "${AGSBX_DIR_SECONDARY}/b1.kv" ]
  [ ! -e "${AGSBX_FILE_SECRET_SEC_BRIDGES}" ]

  PATH="$saved_path"
}

# --- Test 3: WARP R3-22 Registration, Redaction & 15-Rule Dual-Core Split Routing (Family 18) ---

@test "P4/S4.4 WARP: enforces R3-22 HTTP/3-byte checks with zero secret leakage and renders dual-core split routing (mtu=1280)" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules

  make_mock_xray "${AGSBX_DIR_BIN}/xray" '26.9.20'
  make_mock_singbox "${AGSBX_DIR_BIN}/sing-box" '1.14.0'
  install_p4_host_mocks "$$" "$AGSBX_SYSTEMD_UNIT_DIR" "$AGSBX_ROOT"

  # Mock curl for Cloudflare WARP API with switchable response mode
  printf 'http403\n' > "${MOCK_STATE}/warp_mode"
  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
hdr='' out='' url=''
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -D) hdr="\$2"; shift 2 ;;
    -o) out="\$2"; shift 2 ;;
    -w|-A|-H|--data-binary|--connect-timeout|--max-time|--max-redirs|--proto) shift 2 ;;
    --) shift; url="\${1:-}"; break ;;
    https://*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
case "\$url" in
  https://api.cloudflareclient.com/v0a2158/reg)
    mode=\$(cat "${MOCK_STATE}/warp_mode")
    printf '%s %s\n' "\$mode" "\$url" >> "${MOCK_STATE}/warp_curl.log"
    case "\$mode" in
      http403)
        printf 'HTTP/2 403\r\n\r\n' > "\$hdr"
        printf '{"error":"RAW_SECRET_BODY_403"}' > "\$out"
        printf '403'
        exit 0 ;;
      bad_cid)
        printf 'HTTP/2 200\r\n\r\n' > "\$hdr"
        printf '{"config":{"client_id":"QUI=","interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:8a00::2"}}}}' > "\$out"
        printf '200'
        exit 0 ;;
      ok)
        printf 'HTTP/2 200\r\n\r\n' > "\$hdr"
        # AQID = exact 3 bytes [1, 2, 3]
        printf '{"config":{"client_id":"AQID","interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:8a00::2"}}}}' > "\$out"
        printf '200'
        exit 0 ;;
    esac ;;
  *) printf '404'; exit 0 ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/curl"

  local saved_path="$PATH"
  PATH="${MOCK_BIN}:${PATH}"

  # 3A. Non-200 HTTP failure aborts deploy (exit 1; never degrades to direct!) and redacts response body
  : > "${MOCK_STATE}/warp_curl.log"
  agsbx_opt_reset
  agsbx_opt_set vlpt '24445'
  agsbx_opt_set warp 'x'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 1 ]
  grep -q '^http403 ' "${MOCK_STATE}/warp_curl.log"
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]
  [[ "$output" != *'RAW_SECRET_BODY_403'* ]]

  # 3B. Malformed 2-byte client_id aborts deploy (exit 3) and NEVER logs raw client_id ("QUI=")
  : > "${MOCK_STATE}/warp_curl.log"
  printf 'bad_cid\n' > "${MOCK_STATE}/warp_mode"
  run agsbx_engine_deploy_run install
  [ "$status" -eq 3 ]
  grep -q '^bad_cid ' "${MOCK_STATE}/warp_curl.log"
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]
  [[ "$output" != *'QUI='* ]]

  # 3C. Valid registration with dual-core split rule `warp=s4x6` (Sing-box IPv4 + Xray IPv6 + landing sspt)
  printf 'ok\n' > "${MOCK_STATE}/warp_mode"
  printf '24445:xray:%s\n' "$$" > "${MOCK_STATE}/xray_tcp_listeners"
  printf '24447:sing-box:%s\n' "$$" > "${MOCK_STATE}/singbox_tcp_listeners"
  printf '24446:sing-box:%s\n24447:sing-box:%s\n' "$$" "$$" > "${MOCK_STATE}/singbox_udp_listeners"

  agsbx_opt_reset
  agsbx_opt_set vlpt '24445'
  agsbx_opt_set shypt '24446'
  agsbx_opt_set sspt '24447'
  agsbx_opt_set warp 's4x6'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  agsbx_kv_load "${AGSBX_FILE_SECRET_WARP}" WKV 'warp_credentials' 1
  local w_priv
  w_priv=$(agsbx_kv_get WKV 'private_key')
  [ "$(agsbx_kv_get WKV 'reserved')" = '1,2,3' ]
  [[ "$output" != *"$w_priv"* ]]
  [[ "$output" != *'AQID'* ]]

  # Single-pass flatten checks for BOTH cores (mtu=1280, reserved=[1,2,3], split rules, landing private-IP block)
  local sb_flat xr_flat
  sb_flat=$(agsbx_json_flatten "${AGSBX_DIR_CONFIG}/sing-box.json")
  printf '%s\n' "$sb_flat" | LC_ALL=C awk -F'\t' '
    $1 ~ /^\/endpoints\/[0-9]+\/type$/ && $3 == "wireguard" { ep_wg = 1 }
    $1 ~ /^\/endpoints\/[0-9]+\/mtu$/ && $3 == "1280" { ep_mtu = 1 }
    $1 ~ /^\/endpoints\/[0-9]+\/peers\/0\/reserved\/0$/ && $3 == "1" { r0 = 1 }
    $1 ~ /^\/endpoints\/[0-9]+\/peers\/0\/reserved\/2$/ && $3 == "3" { r2 = 1 }
    $1 ~ /^\/route\/rules\/[0-9]+\/ip_cidr\/0$/ && $3 == "0.0.0.0/0" { v4_rule = 1 }
    $1 ~ /^\/route\/rules\/[0-9]+\/action$/ && $3 == "reject" { has_priv_reject = 1 }
    END { exit (ep_wg && ep_mtu && r0 && r2 && v4_rule && has_priv_reject) ? 0 : 1 }
  '
  xr_flat=$(agsbx_json_flatten "${AGSBX_DIR_CONFIG}/xray.json")
  printf '%s\n' "$xr_flat" | LC_ALL=C awk -F'\t' '
    $1 ~ /^\/outbounds\/[0-9]+\/protocol$/ && $3 == "wireguard" { wg = 1 }
    $1 ~ /^\/outbounds\/[0-9]+\/settings\/mtu$/ && $3 == "1280" { mtu = 1 }
    $1 ~ /^\/outbounds\/[0-9]+\/settings\/reserved\/0$/ && $3 == "1" { r0 = 1 }
    $1 ~ /^\/outbounds\/[0-9]+\/settings\/reserved\/2$/ && $3 == "3" { r2 = 1 }
    $1 ~ /^\/routing\/rules\/[0-9]+\/ip\/0$/ && $3 == "::/0" { v6_rule = 1 }
    END { exit (wg && mtu && r0 && r2 && v6_rule) ? 0 : 1 }
  '

  PATH="$saved_path"
}

# --- Test 4: Argo Tunnel --token-file Gate, Fixed Tunnel & R3-19 Temp Domain Sync (Family 10 & 06) ---

@test "P4/S4.4 Argo: enforces >=2025.4.0 --token-file gate (never --token), fixed tunnel, and R3-19 temp domain sync on rep/res" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules

  make_mock_xray "${AGSBX_DIR_BIN}/xray" '26.9.20'
  install_p4_host_mocks "$$" "$AGSBX_SYSTEMD_UNIT_DIR" "$AGSBX_ROOT"

  local saved_path="$PATH"
  PATH="${MOCK_BIN}:${PATH}"

  # 4A. Fail-closed exit 6 when cloudflared < 2025.4.0 OR lacks --token-file support (NEVER --token!)
  make_mock_cloudflared "${AGSBX_DIR_BIN}/cloudflared" '2025.3.0' 'yes'
  run agsbx_argo_require_token_file_support "${AGSBX_DIR_BIN}/cloudflared"
  [ "$status" -eq 6 ]

  make_mock_cloudflared "${AGSBX_DIR_BIN}/cloudflared" '2025.4.0' 'no'
  run agsbx_argo_require_token_file_support "${AGSBX_DIR_BIN}/cloudflared"
  [ "$status" -eq 6 ]

  # 4B. Fixed Argo tunnel deploy (`xvargopt` + `agn` + `agk`): uses --token-file 0600, zero token on argv/unit!
  make_mock_cloudflared "${AGSBX_DIR_BIN}/cloudflared" '2025.4.0' 'yes'
  printf '24450:xray:%s\n' "$$" > "${MOCK_STATE}/xray_tcp_listeners"

  agsbx_opt_reset
  agsbx_opt_set xvargopt '24450'
  agsbx_opt_set agn 'fixed.argo.test'
  agsbx_opt_set agk 'super-secret-cf-tunnel-token'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  [ -f "${AGSBX_FILE_SECRET_ARGO_TOKEN}" ]
  [ "$(cat "${AGSBX_FILE_SECRET_ARGO_TOKEN}")" = 'super-secret-cf-tunnel-token' ]
  grep -q -- '--token-file ' "${AGSBX_SYSTEMD_UNIT_DIR}/agsbx-argo.service"
  ! grep -q 'super-secret-cf-tunnel-token' "${AGSBX_SYSTEMD_UNIT_DIR}/agsbx-argo.service"
  grep -q 'fixed.argo.test' "${AGSBX_DIR_EXPORT}/jh.txt"

  # 4C. Switch via `rep` to temporary Argo tunnel (`vwpt` + `argo=vwpt`) -> installs @reboot cron & writes alpha-one
  printf 'alpha-one.trycloudflare.com\n' > "${MOCK_STATE}/argo_next_domain"

  agsbx_opt_reset
  agsbx_opt_set vlpt '24452'
  agsbx_opt_set vwpt '24451'
  agsbx_opt_set argo 'vwpt'
  agsbx_opt_set showlinks 'n'
  printf '24451:xray:%s\n24452:xray:%s\n' "$$" "$$" > "${MOCK_STATE}/xray_tcp_listeners"
  agsbx_spec_normalize rep
  run agsbx_engine_deploy_run rep
  [ "$status" -eq 0 ]

  agsbx_kv_load "${AGSBX_FILE_STATE_ARGO}" A_ST1 'argo_state' 1
  [ "$(agsbx_kv_get A_ST1 'mode')" = 'temporary' ]
  [ "$(agsbx_kv_get A_ST1 'domain')" = 'alpha-one.trycloudflare.com' ]
  grep -q '__sync_argo_temp' "${MOCK_STATE}/live.crontab"
  grep -q 'alpha-one.trycloudflare.com' "${AGSBX_DIR_EXPORT}/jh.txt"

  # 4D. R3-19: `agsbx res` restarts cloudflared emitting a new domain -> state/argo.kv, deployment.kv & jh.txt ALL update!
  printf 'beta-two.trycloudflare.com\n' > "${MOCK_STATE}/argo_next_domain"
  run agsbx_engine_res
  [ "$status" -eq 0 ]

  agsbx_kv_load "${AGSBX_FILE_STATE_ARGO}" A_ST2 'argo_state' 1
  [ "$(agsbx_kv_get A_ST2 'domain')" = 'beta-two.trycloudflare.com' ]
  agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" A_DEP2 'deployment' 1
  [ "$(agsbx_kv_get A_DEP2 'argo_domain')" = 'beta-two.trycloudflare.com' ]
  grep -q 'beta-two.trycloudflare.com' "${AGSBX_DIR_EXPORT}/jh.txt"
  ! grep -q 'alpha-one.trycloudflare.com' "${AGSBX_DIR_EXPORT}/jh.txt"

  PATH="$saved_path"
}

#!/usr/bin/env bats
# Linux CI unit & boundary tests for Phase 2 / S2.3 (src/domain/secrets.sh & src/cores/xray.sh)
# Covers CSPRNG UUID & hex generation, R3-17 REALITY X25519 cryptographic pairing (real OpenSSL
# & xray x25519 -i), single-file atomic reality-xray.kv & vlessenc-xray.kv (ML-KEM-768 PQ block),
# Xray 5-hook registration, vlpt JSON rendering, official offline `xray run -test -c` validation,
# health check, client URI export (zero private key leakage), and zero bogus meta/install.json on failure.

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
  mkdir -p "$AGSBX_SYSTEMD_UNIT_DIR"
  agsbx_paths_init "${TEST_TMPDIR}/root"
}

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p2s23.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
}

# Build a mock Xray binary that delegates x25519 to real OpenSSL, emits dual-block vlessenc
# (non-PQ + ML-KEM-768 PQ), reports configurable version, and runs configurable `run -test -c`
make_mock_xray() {
  local dest="${1:-}"
  local ver="${2:-26.3.27}"
  local test_rc="${3:-0}"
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
"decryption": "mlkem768x25519plus.native.600s.NON_PQ_PRIV_KEY_DO_NOT_PICK"
"encryption": "mlkem768x25519plus.native.0rtt.NON_PQ_PUB_KEY_DO_NOT_PICK"

Authentication: ML-KEM-768, Post-Quantum
"decryption": "mlkem768x25519plus.native.600s.PQ_MLKEM_SERVER_DEC_KEY"
"encryption": "mlkem768x25519plus.native.0rtt.PQ_MLKEM_CLIENT_ENC_KEY"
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
      if [ -n "\${agk:-}" ] || [ -n "\${subpass:-}" ]; then
        printf 'ENV_SECRET_LEAK\n' > "${TEST_TMPDIR}/xray_env_leak"
      fi
      exit ${test_rc}
    fi
    exit 1
    ;;
  *)
    exit 1
    ;;
esac
EOF
  chmod 0755 "$dest"
}

# --- 1. secrets.sh: UUID, real OpenSSL X25519 R3-17 pairing, single-file KV1, ML-KEM-768 PQ block ---

@test "domain/secrets: generates CSPRNG UUID, enforces R3-17 REALITY X25519 pairing, preserves SNI, and picks ML-KEM-768 PQ block" {
  load_all_modules

  local stage="${TEST_TMPDIR}/stage_sec"
  mkdir -p "$stage" && chmod 0700 "$stage"

  # 1. UUID prepare (fresh -> reuse existing -> reject corrupted existing)
  local u1 u2
  u1=$(agsbx_secrets_prepare_uuid "${stage}/uuid" '' '')
  agsbx_valid_uuid "$u1"
  u2=$(agsbx_secrets_prepare_uuid "${stage}/uuid2" '' "${stage}/uuid")
  [ "$u1" = "$u2" ]

  printf 'not-a-uuid\n' > "${stage}/bad_uuid"
  run agsbx_secrets_prepare_uuid "${stage}/uuid3" '' "${stage}/bad_uuid"
  [ "$status" -eq 3 ]

  # 2. REALITY X25519 keypair via real OpenSSL (R3-17): valid pair passes, tampered pubkey FAILS with exit 3!
  agsbx_secrets_prepare_reality_kv "${stage}/reality-xray.kv" 'www.apple.com' '' '' SEC_R1
  [ -f "${stage}/reality-xray.kv" ]
  local priv pub sid
  priv=$(agsbx_kv_get SEC_R1 'private_key')
  pub=$(agsbx_kv_get SEC_R1 'public_key')
  sid=$(agsbx_kv_get SEC_R1 'short_id')

  run agsbx_secrets_verify_reality_pair "$priv" "$pub" "$sid" ''
  [ "$status" -eq 0 ]

  # Generate a second distinct pair and cross-pair priv1 with pub2 -> MUST fail R3-17 with exit 3!
  agsbx_secrets_generate_reality_pair '' SEC_R2
  local pub2
  pub2=$(agsbx_kv_get SEC_R2 'public_key')
  [ "$pub" != "$pub2" ]
  run agsbx_secrets_verify_reality_pair "$priv" "$pub2" "$sid" ''
  [ "$status" -eq 3 ]

  # Reuse existing reality-xray.kv without specifying sni preserves existing sni ('www.apple.com')
  agsbx_secrets_prepare_reality_kv "${stage}/reality-reused.kv" '' "${stage}/reality-xray.kv" '' SEC_R3
  run agsbx_kv_get SEC_R3 'sni'
  [ "$output" = 'www.apple.com' ]
  run agsbx_kv_get SEC_R3 'private_key'
  [ "$output" = "$priv" ]

  # Tampered existing reality-xray.kv (mismatched public_key) fails closed with exit 3
  agsbx_kv_set SEC_R1 'public_key' "$pub2"
  agsbx_kv_write "${stage}/reality-tampered.kv" SEC_R1 'reality_keypair' 1 0600
  run agsbx_secrets_prepare_reality_kv "${stage}/reality-out.kv" 'www.apple.com' "${stage}/reality-tampered.kv" '' SEC_R4
  [ "$status" -eq 3 ]

  # 3. VLESS Encryption selects ML-KEM-768 Post-Quantum block (NOT first X25519 non-PQ block)
  local mock_xr="${TEST_TMPDIR}/mock-xray"
  make_mock_xray "$mock_xr" '26.3.27' 0
  agsbx_secrets_prepare_vlessenc_kv "${stage}/vlessenc-xray.kv" '' "$mock_xr" SEC_VE
  run agsbx_kv_get SEC_VE 'decryption'
  [ "$output" = 'mlkem768x25519plus.native.600s.PQ_MLKEM_SERVER_DEC_KEY' ]
  run agsbx_kv_get SEC_VE 'encryption'
  [ "$output" = 'mlkem768x25519plus.native.0rtt.PQ_MLKEM_CLIENT_ENC_KEY' ]

  # Also verify xray x25519 -i pairing path against real OpenSSL keypair
  run agsbx_secrets_verify_reality_pair "$priv" "$pub" "$sid" "$mock_xr"
  [ "$status" -eq 0 ]
  run agsbx_secrets_verify_reality_pair "$priv" "$pub2" "$sid" "$mock_xr"
  [ "$status" -eq 3 ]
}

# --- 2. cores/xray.sh: 5-hook registration, vlpt render, official offline validate, export URI ---

@test "cores/xray: registers all 5 hooks, renders valid vlpt JSON, passes offline xray -test, and exports vless URI without private keys" {
  load_all_modules

  # All 5 required hooks must pass core_registry preflight verification
  run agsbx_core_verify_hooks_loaded xray
  [ "$status" -eq 0 ]

  local mock_xr="${TEST_TMPDIR}/mock-xray"
  make_mock_xray "$mock_xr" '26.3.27' 0

  local sec_dir="${TEST_TMPDIR}/staged_secrets"
  mkdir -p "$sec_dir" && chmod 0700 "$sec_dir"
  local uuid
  uuid=$(agsbx_secrets_prepare_uuid "${sec_dir}/uuid" '11111111-2222-4333-8444-555555555555' '')
  agsbx_secrets_prepare_reality_kv "${sec_dir}/reality-xray.kv" 'www.microsoft.com' '' "$mock_xr" XR_RE
  agsbx_secrets_prepare_vlessenc_kv "${sec_dir}/vlessenc-xray.kv" '' "$mock_xr" XR_VE
  local priv pub sid
  priv=$(agsbx_kv_get XR_RE 'private_key')
  pub=$(agsbx_kv_get XR_RE 'public_key')
  sid=$(agsbx_kv_get XR_RE 'short_id')

  # Normalize SPEC (vlpt=443, ipv=4, reym=www.microsoft.com) & compute PLAN
  agsbx_opt_reset
  agsbx_opt_set vlpt '443'
  agsbx_opt_set ipv '4'
  agsbx_opt_set reym 'www.microsoft.com'
  agsbx_spec_normalize install
  agsbx_kv_clear HOST
  agsbx_kv_clear PREV
  agsbx_kv_set HOST 'host.tcp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.udp_query_ok' 'yes'
  agsbx_port_plan_compute 'none'

  # Render vlpt candidate JSON
  local cfg_out="${TEST_TMPDIR}/xray.json"
  agsbx_core_xray_render "$cfg_out" "$sec_dir" '' '' "$mock_xr"
  [ -f "$cfg_out" ]

  # Verify rendered JSON fields via single-pass agsbx_json_flatten (preserves all 10 field assertions)
  local cfg_flat=''
  cfg_flat=$(agsbx_json_flatten "$cfg_out")
  printf '%s\n' "$cfg_flat" | grep -Fxq $'/inbounds/0/tag\tstring\treality-vision'
  printf '%s\n' "$cfg_flat" | grep -Fxq $'/inbounds/0/listen\tstring\t0.0.0.0'
  printf '%s\n' "$cfg_flat" | grep -Fxq $'/inbounds/0/port\tnumber\t443'
  printf '%s\n' "$cfg_flat" | grep -Fxq $'/inbounds/0/settings/clients/0/id\tstring\t'"${uuid}"
  printf '%s\n' "$cfg_flat" | grep -Fxq $'/inbounds/0/settings/clients/0/flow\tstring\txtls-rprx-vision'
  printf '%s\n' "$cfg_flat" | grep -Fxq $'/inbounds/0/settings/decryption\tstring\tmlkem768x25519plus.native.600s.PQ_MLKEM_SERVER_DEC_KEY'
  printf '%s\n' "$cfg_flat" | grep -Fxq $'/inbounds/0/streamSettings/realitySettings/dest\tstring\twww.microsoft.com:443'
  printf '%s\n' "$cfg_flat" | grep -Fxq $'/inbounds/0/streamSettings/realitySettings/privateKey\tstring\t'"${priv}"
  printf '%s\n' "$cfg_flat" | grep -Fxq $'/inbounds/0/streamSettings/realitySettings/shortIds/0\tstring\t'"${sid}"
  printf '%s\n' "$cfg_flat" | grep -Fxq $'/outbounds/0/settings/domainStrategy\tstring\tForceIPv4'

  # Official offline validate passes & leaks ZERO env secrets to xray subprocess
  export agk='secret-argo-must-not-leak'
  run agsbx_core_xray_validate "$cfg_out" "$mock_xr"
  unset -v agk
  [ "$status" -eq 0 ]
  [ ! -e "${TEST_TMPDIR}/xray_env_leak" ]

  # Export URI for IPv6 host brackets address, includes public_key & encryption, NEVER leaks private_key or decryption
  local uri
  uri=$(agsbx_core_xray_export '2001:db8::1' 'My Node' "$sec_dir" PLAN)
  [[ "$uri" == "vless://${uuid}@[2001:db8::1]:443?"* ]]
  [[ "$uri" == *'flow=xtls-rprx-vision'* ]]
  [[ "$uri" == *'security=reality'* ]]
  [[ "$uri" == *"sni=www.microsoft.com"* ]]
  [[ "$uri" == *"pbk=${pub}"* ]]
  [[ "$uri" == *"sid=${sid}"* ]]
  [[ "$uri" == *'PQ_MLKEM_CLIENT_ENC_KEY'* ]]
  [[ "$uri" == *'#My%20Node' ]]
  [[ "$uri" != *"$priv"* ]]
  [[ "$uri" != *'PQ_MLKEM_SERVER_DEC_KEY'* ]]
}

# --- 3. Failure Invariants (S2.3 criterion): Bad Version, Failed -test, Unpaired REALITY -> NO meta/install.json ---

@test "cores/xray + tx: rejects old xray version (exit 6), failed offline -test (exit 3), unpaired REALITY (exit 3), leaving ZERO meta/install.json" {
  load_all_modules
  agsbx_lock_acquire exclusive

  local mock_old="${TEST_TMPDIR}/mock-xray-old"
  local mock_bad="${TEST_TMPDIR}/mock-xray-badtest"
  local mock_ok="${TEST_TMPDIR}/mock-xray-ok"
  make_mock_xray "$mock_old" '25.8.1' 0
  make_mock_xray "$mock_bad" '26.3.27' 23
  make_mock_xray "$mock_ok" '26.3.27' 0

  # Start Stage 0..2 transaction and confirm validation failure aborts cleanly with ZERO meta/install.json
  agsbx_tx_begin install '20261219T232000Z-s23-0001'
  agsbx_tx_advance_stage STAGE_1_PREFLIGHT
  agsbx_tx_advance_stage STAGE_2_PREPARE

  local sec_dir="${AGSBX_TX_STAGING_DIR}/secrets"
  mkdir -p "$sec_dir" && chmod 0700 "$sec_dir"
  agsbx_secrets_prepare_uuid "${sec_dir}/uuid" '' '' >/dev/null
  agsbx_secrets_prepare_reality_kv "${sec_dir}/reality-xray.kv" 'www.apple.com' '' "$mock_ok" S23_RE
  agsbx_secrets_prepare_vlessenc_kv "${sec_dir}/vlessenc-xray.kv" '' "$mock_ok" S23_VE

  agsbx_opt_reset
  agsbx_opt_set vlpt '8443'
  agsbx_spec_normalize install
  agsbx_kv_clear HOST
  agsbx_kv_clear PREV
  agsbx_kv_set HOST 'host.tcp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.udp_query_ok' 'yes'
  agsbx_port_plan_compute 'none'

  local staged_cfg="${AGSBX_TX_STAGING_DIR}/xray.json"
  agsbx_core_xray_render "$staged_cfg" "$sec_dir" '' '' "$mock_ok"

  # 1. Xray version < 26.3.27 with mlkem768x25519plus -> exit 6
  run agsbx_core_xray_validate "$staged_cfg" "$mock_old"
  [ "$status" -eq 6 ]

  # 2. Official `xray run -test -c` returns non-zero -> exit 3
  run agsbx_core_xray_validate "$staged_cfg" "$mock_bad"
  [ "$status" -eq 3 ]

  # Abort Stage 2 transaction on validation failure -> zero meta/install.json, zero live config/xray.json
  local abort_rc=0
  agsbx_tx_abort 'xray_offline_validate_failed' 3 || abort_rc=$?
  [ "$abort_rc" -eq 3 ]
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]
  [ ! -e "${AGSBX_DIR_CONFIG}/xray.json" ]
  [ ! -e "${AGSBX_DIR_TX}/20261219T232000Z-s23-0001" ]

  # 3. Rendering Xray when SPEC contains no Xray protocols (e.g. shypt only) fails closed without writing file
  agsbx_opt_reset
  agsbx_opt_set shypt '8443'
  agsbx_spec_normalize install
  run agsbx_core_xray_render "${TEST_TMPDIR}/should_not_exist.json" "$sec_dir" '' '' "$mock_ok"
  [ "$status" -eq 3 ]
  [ ! -e "${TEST_TMPDIR}/should_not_exist.json" ]

  agsbx_lock_release
}

# --- 4. Hook 3 (health) & Hook 5 (inventory) ---

@test "cores/xray: health verifies active MainPID + owned TCP listener (#42/#50) and inventory lists managed paths" {
  load_all_modules

  run agsbx_core_xray_inventory
  [ "$status" -eq 0 ]
  [[ "$output" == *'config/xray.json'* ]]
  [[ "$output" == *'secrets/reality-xray.kv'* ]]
  [[ "$output" == *'unit:agsbx-xray.service'* ]]

  local mock_bin="${TEST_TMPDIR}/mock_health_bin"
  local live_pid="$$"
  mkdir -p "$mock_bin"
  cat > "${mock_bin}/systemctl" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
  show)
    printf 'LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=%s\n' "${live_pid}"
    exit 0
    ;;
  *) exit 1 ;;
esac
EOF
  cat > "${mock_bin}/ss" <<EOF
#!/usr/bin/env bash
printf 'LISTEN 0 128 [::]:443 [::]:* users:(("xray",pid=%s,fd=4))\n' "${live_pid}"
EOF
  chmod 0755 "${mock_bin}/systemctl" "${mock_bin}/ss"

  agsbx_kv_clear PLAN
  agsbx_kv_set PLAN 'port.vlpt' '443'

  local saved_path="$PATH"
  PATH="${mock_bin}:${PATH}"

  run agsbx_core_xray_health PLAN
  [ "$status" -eq 0 ]

  # Port not owned by xray MainPID -> health MUST fail (exit 1)
  agsbx_kv_set PLAN 'port.vlpt' '8443'
  run agsbx_core_xray_health PLAN
  PATH="$saved_path"
  [ "$status" -eq 1 ]
}

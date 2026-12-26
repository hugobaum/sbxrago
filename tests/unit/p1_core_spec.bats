#!/usr/bin/env bats
# Linux CI unit & boundary tests for Phase 1 (S1.1-S1.5)
# Covers L0-L1 primitives, KV1 bijective encoding, L3 options/registries/normalizer/port_plan/inventory,
# main.sh loader, launcher.sh lockless early-exit & tamper rejection, and dev2/install.sh safety rules.

load_all_p1_modules() {
  local mod
  while IFS= read -r mod || [ -n "$mod" ]; do
    case "$mod" in
      ''|'#'*) continue ;;
    esac
    # shellcheck disable=SC1090
    source "${REPO_ROOT}/${mod}"
  done < "${REPO_ROOT}/scripts/modules.list"
  agsbx_paths_init "${TEST_TMPDIR}/root"
}

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p1.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
}

# --- Boundary Scenario #1: KV1 bijective encoding, empty values, dup/bad file non-pollution ---

@test "kv: bijective _u/_d avoids a._b vs a_.b collision, preserves empty values, and round-trips b64" {
  load_all_p1_modules
  agsbx_kv_clear TESTNS
  agsbx_kv_set TESTNS 'a._b' 'dot_then_under'
  agsbx_kv_set TESTNS 'a_.b' 'under_then_dot'
  agsbx_kv_set TESTNS 'empty.val' ''
  agsbx_kv_set TESTNS 'utf8' '東京 節點'
  local ctrl
  for ctrl in $'\001' $'\t' $'\n' $'\r' $'\037' $'\177'; do
    run agsbx_kv_set TESTNS 'utf8' "a${ctrl}b"
    [ "$status" -eq 1 ]
  done

  local multi=$'line1\nline2\twith spaces\n'
  agsbx_kv_set_b64 TESTNS 'note_b64' "$multi"

  run agsbx_kv_get TESTNS 'a._b'
  [ "$status" -eq 0 ]
  [ "$output" = 'dot_then_under' ]

  run agsbx_kv_get TESTNS 'a_.b'
  [ "$status" -eq 0 ]
  [ "$output" = 'under_then_dot' ]

  run agsbx_kv_has TESTNS 'empty.val'
  [ "$status" -eq 0 ]
  run agsbx_kv_get TESTNS 'empty.val'
  [ "$status" -eq 0 ]
  [ "$output" = '' ]

  run agsbx_kv_has TESTNS 'absent.key'
  [ "$status" -eq 1 ]

  agsbx_kv_write "${TEST_TMPDIR}/test.kv" TESTNS 'unit_test' 1 0600
  agsbx_kv_clear TESTNS
  agsbx_kv_load "${TEST_TMPDIR}/test.kv" TESTNS 'unit_test' 1
  [ "$(agsbx_kv_get TESTNS 'utf8')" = '東京 節點' ]

  run agsbx_kv_get TESTNS 'a._b'
  [ "$status" -eq 0 ]
  [ "$output" = 'dot_then_under' ]

  run agsbx_kv_get TESTNS 'a_.b'
  [ "$status" -eq 0 ]
  [ "$output" = 'under_then_dot' ]

  local decoded
  decoded=$(agsbx_kv_get_b64 TESTNS 'note_b64'; printf 'X')
  [ "$decoded" = "${multi}X" ]
}

@test "kv: duplicate keys, invalid header, or bad key fail transactionally without polluting namespace" {
  load_all_p1_modules
  agsbx_kv_clear KEEPNS
  agsbx_kv_set KEEPNS 'good.key' 'original'

  cat > "${TEST_TMPDIR}/dup.kv" <<'EOF'
# AIRGOSBX_KV_V1 schema=unit_test version=1
good.key=new1
good.key=new2
EOF
  run agsbx_kv_load "${TEST_TMPDIR}/dup.kv" KEEPNS 'unit_test' 1
  [ "$status" -ne 0 ]

  run agsbx_kv_get KEEPNS 'good.key'
  [ "$status" -eq 0 ]
  [ "$output" = 'original' ]

  cat > "${TEST_TMPDIR}/badhdr.kv" <<'EOF'
# WRONG_HEADER
good.key=tampered
EOF
  run agsbx_kv_load "${TEST_TMPDIR}/badhdr.kv" KEEPNS 'unit_test' 1
  [ "$status" -ne 0 ]
  run agsbx_kv_get KEEPNS 'good.key'
  [ "$status" -eq 0 ]
  [ "$output" = 'original' ]
}

# --- L1 net_valid, fs, format_codec regressions ---

@test "net_valid & fs & format_codec: enforce strict IPv4/domain, reject symlink writes, escape quotes" {
  load_all_p1_modules

  run agsbx_valid_ipv4 '192.0.2.1'
  [ "$status" -eq 0 ]
  run agsbx_valid_ipv4 '192.0.2.1.'
  [ "$status" -ne 0 ]
  run agsbx_valid_ipv4 '01.2.3.4'
  [ "$status" -ne 0 ]
  run agsbx_valid_ipv4 '256.0.0.1'
  [ "$status" -ne 0 ]

  run agsbx_valid_domain 'sub.example.xn--fiqs8s'
  [ "$status" -eq 0 ]
  run agsbx_valid_domain '-bad.example.com'
  [ "$status" -ne 0 ]

  ln -s "${TEST_TMPDIR}/real.txt" "${TEST_TMPDIR}/link.txt"
  _test_atomic_link() { printf 'hi' | agsbx_fs_atomic_write_file "$1" 0600; }
  run _test_atomic_link "${TEST_TMPDIR}/link.txt"
  [ "$status" -ne 0 ]

  run agsbx_caddy_quote 'ok-val'
  [ "$status" -eq 0 ]
  [ "$output" = '"ok-val"' ]
  run agsbx_caddy_quote 'bad{$ENV}'
  [ "$status" -ne 0 ]
}

# --- L3 options: tri-state & secret isolation (#12) ---

@test "options: tri-state distinguishes unset/empty/value, clears env secrets (#12), avoids name/sub/ipv shadowing" {
  load_all_p1_modules

  export vlpt=''
  export xhpt='8443'
  export agk='super-secret-argo-token'
  export subpass='super-secret-sub-pass'
  export name='my-node'
  export sub='y'
  export ipv='4'
  unset -v tupt

  agsbx_opt_snapshot_env

  run agsbx_opt_state vlpt
  [ "$status" -eq 0 ]
  [ "$output" = 'empty' ]

  run agsbx_opt_state xhpt
  [ "$status" -eq 0 ]
  [ "$output" = 'value' ]

  run agsbx_opt_state tupt
  [ "$status" -eq 0 ]
  [ "$output" = 'unset' ]

  run agsbx_opt_get name
  [ "$status" -eq 0 ]
  [ "$output" = 'my-node' ]

  run agsbx_opt_get sub
  [ "$status" -eq 0 ]
  [ "$output" = 'y' ]

  run agsbx_opt_get ipv
  [ "$status" -eq 0 ]
  [ "$output" = '4' ]

  # Secrets must be completely absent from child environment after snapshot
  run env
  [ "$status" -eq 0 ]
  [[ "$output" != *'super-secret-argo-token'* ]]
  [[ "$output" != *'super-secret-sub-pass'* ]]

  # mierurange alone counts as both protocol intent and deploy intent
  agsbx_opt_reset
  agsbx_opt_set mierurange '20000-20010'
  run agsbx_opt_has_protocol_intent
  [ "$status" -eq 0 ]
  run agsbx_opt_has_deploy_intent
  [ "$status" -eq 0 ]
}

# --- L3 protocol_registry vs contracts/protocols.json column-for-column parity (#52) ---

@test "protocol_registry: matches contracts/protocols.json column-for-column for all 19 protocols" {
  load_all_p1_modules
  local json_file="${REPO_ROOT}/contracts/protocols.json"
  local flat ptr kind value row attr id jval rval i count=0
  local fields='port_key core_policy transport port_mode tls_mode cdn argo hop secondary_policy listener_check'
  local row_re='^/protocols/([0-9]+)$'
  local field_re='^/protocols/([0-9]+)/([a-z_]+)$'

  # Index the scalar fields once, independent of object member order.
  flat=$(agsbx_json_flatten "$json_file")
  agsbx_kv_clear PROTO_CONTRACT
  while IFS=$'\t' read -r ptr kind value; do
    if [ "$ptr" = '/protocols' ]; then
      [ "$kind" = 'array' ]
    elif [[ "$ptr" =~ $row_re ]]; then
      [ "$kind" = 'object' ]
      count=$(( count + 1 ))
    elif [[ "$ptr" =~ $field_re ]]; then
      row="${BASH_REMATCH[1]}"
      attr="${BASH_REMATCH[2]}"
      case "$attr" in
        subscription) [ "$kind" = 'boolean' ] ;;
        fixed_port|min_port|default_port) [ "$kind" = 'number' ] ;;
        *)
          [[ " id $fields " == *" $attr "* ]] || continue
          [ "$kind" = 'string' ]
          ;;
      esac
      agsbx_kv_set PROTO_CONTRACT "row.${row}.${attr}" "$value"
    fi
  done <<< "$flat"
  [ "$count" -eq 19 ]

  i=0
  while [ "$i" -lt "$count" ]; do
    _agsbx_kv_get_into PROTO_CONTRACT "row.${i}.id" id
    agsbx_proto_exists "$id"

    for attr in $fields; do
      _agsbx_kv_get_into PROTO_CONTRACT "row.${i}.${attr}" jval
      _agsbx_proto_field_into "$id" "$attr" rval
      [ "$rval" = "$jval" ]
    done
    # Verify public stdout wrapper parity on first protocol without forking 500 subshells
    if [ "$i" -eq 0 ]; then
      _agsbx_kv_get_into PROTO_CONTRACT "row.${i}.core_policy" jval
      [ "$(agsbx_proto_field "$id" core_policy)" = "$jval" ]
    fi

    _agsbx_kv_get_into PROTO_CONTRACT "row.${i}.subscription" jval
    _agsbx_proto_field_into "$id" subscription rval
    if [ "$jval" = 'true' ]; then
      [ "$rval" = 'yes' ]
    else
      [ "$rval" = 'no' ]
    fi

    for attr in fixed_port min_port default_port; do
      if _agsbx_kv_get_into PROTO_CONTRACT "row.${i}.${attr}" jval; then
        _agsbx_proto_field_into "$id" "$attr" rval
        [ "$rval" = "$jval" ]
      fi
    done

    i=$(( i + 1 ))
  done
}

# --- L3 core_registry: fail-closed hooks & GUI-aligned core derivation ---

@test "core_registry: fails closed on missing/unloaded hooks and derives required cores" {
  load_all_p1_modules

  # Clear hooks in this test subshell so missing-hook fail-closed check remains valid after cores load
  unset -v _AGSBX_CORE_HOOK_xray__render _AGSBX_CORE_HOOK_xray__validate \
    _AGSBX_CORE_HOOK_xray__health _AGSBX_CORE_HOOK_xray__export _AGSBX_CORE_HOOK_xray__inventory

  run agsbx_core_get_hook xray render
  [ "$status" -ne 0 ]

  agsbx_core_register_hooks xray _nonexistent_r _nonexistent_v _nonexistent_h _nonexistent_e _nonexistent_i
  run agsbx_core_get_hook xray render
  [ "$status" -ne 0 ]

  run agsbx_core_derive_required 'vmpt' 'no' 'no' 'no'
  [ "$status" -eq 0 ]
  [ "$output" = 'xray' ]

  run agsbx_core_derive_required 'shypt vmpt' 'no' 'no' 'no'
  [ "$status" -eq 0 ]
  [ "$output" = 'singbox' ]

  run agsbx_core_derive_required 'vlpt shypt naive mieru' 'no' 'no' 'no'
  [ "$status" -eq 0 ]
  expected_cores=$'xray\nsingbox\ncaddy\nmita'
  [ "$output" = "$expected_cores" ]

  run agsbx_core_derive_required 'vlpt' 'yes' 'yes' 'yes'
  [ "$status" -eq 0 ]
  expected_cores=$'xray\nsingbox\ncloudflared'
  [ "$output" = "$expected_cores" ]
}

# --- L3 normalize: deterministic SPEC, exit 2 vs exit 6 precedence, domain/UTF-8/mutex checks ---

@test "normalize: deterministic output, mutex exit 2 over deferred exit 6, zero-proto reject, REALITY warning" {
  load_all_p1_modules

  # 1. Zero protocol rejected for install and rep
  agsbx_opt_reset
  run agsbx_spec_normalize install
  [ "$status" -eq 2 ]
  run agsbx_spec_normalize rep
  [ "$status" -eq 2 ]

  # 2. Valid deploy + aead-v2 -> exit 6 (deferred, never silently downgraded)
  agsbx_opt_reset
  agsbx_opt_set vlpt '443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subcipher 'aead-v2'
  run agsbx_spec_normalize install
  [ "$status" -eq 6 ]

  # 3. Mutex (subauth=n + subcipher=aead-v2) -> exit 2 takes precedence over exit 6
  agsbx_opt_reset
  agsbx_opt_set vlpt '443'
  agsbx_opt_set sub 'y'
  agsbx_opt_set subauth 'n'
  agsbx_opt_set subcipher 'aead-v2'
  run agsbx_spec_normalize install
  [ "$status" -eq 2 ]
  agsbx_spec_normalize install || true
  [[ "$AGSBX_SPEC_ERRORS" == *'cannot be combined with subauth=n'* ]]

  # 4. WARP vs secondary proxy mutex -> exit 2
  agsbx_opt_reset
  agsbx_opt_set vlpt '443'
  agsbx_opt_set warp 'x'
  agsbx_opt_set secp1 'vlpt'
  agsbx_opt_set securl1 'socks5://127.0.0.1:1080'
  run agsbx_spec_normalize install
  [ "$status" -eq 2 ]
  agsbx_spec_normalize install || true
  [[ "$AGSBX_SPEC_ERRORS" == *'conflicts with WARP rule'* ]]

  # 5. Naive normalized domain equality (R3-25): case and trailing dot ignored -> exit 2
  agsbx_opt_reset
  agsbx_opt_set naive 'Example.COM.'
  agsbx_opt_set naivesite 'example.com'
  run agsbx_spec_normalize install
  [ "$status" -eq 2 ]
  agsbx_spec_normalize install || true
  [[ "$AGSBX_SPEC_ERRORS" == *'naivesite must differ from naive domain'* ]]

  # Positive control: a distinct naivesite raises no naivesite error
  agsbx_opt_reset
  agsbx_opt_set naive 'Example.COM.'
  agsbx_opt_set naivesite 'other.example.net'
  agsbx_spec_normalize install || true
  [[ "$AGSBX_SPEC_ERRORS" != *'naivesite'* ]]

  # 6. Mieru UTF-8 byte-length guard (24 CJK chars = 72 bytes > 64) -> exit 2
  agsbx_opt_reset
  agsbx_opt_set mierupt '18443'
  agsbx_opt_set mieruuser '中文中文中文中文中文中文中文中文中文中文中文中文'
  run agsbx_spec_normalize install
  [ "$status" -eq 2 ]
  agsbx_spec_normalize install || true
  [[ "$AGSBX_SPEC_ERRORS" == *'mieruuser must be 1..64 UTF-8 bytes'* ]]

  # 7. Non-443 REALITY produces non-blocking warning and deterministic SPEC
  agsbx_opt_reset
  agsbx_opt_set vlpt '8443'
  agsbx_spec_normalize install
  [[ "$AGSBX_SPEC_WARNINGS" == *'vlpt'* ]]
  agsbx_kv_write "${TEST_TMPDIR}/spec1.kv" SPEC 'spec_test' 1 0600

  agsbx_spec_normalize install
  agsbx_kv_write "${TEST_TMPDIR}/spec2.kv" SPEC 'spec_test' 1 0600
  cmp -s "${TEST_TMPDIR}/spec1.kv" "${TEST_TMPDIR}/spec2.kv"
}

# --- L3 port_plan: readonly determinism, #25 tri-state query, preserved Caddy, R3-09, #17 hop hijack ---

@test "port_plan: deterministic output, rejects query failure (#25), preserved Caddy 443, R3-09, and hop hijack (#17)" {
  load_all_p1_modules

  # 1. Query failure (#25) must exit 3, never treat as free
  agsbx_opt_reset
  agsbx_opt_set vlpt '8443'
  agsbx_spec_normalize install
  agsbx_kv_clear HOST
  agsbx_kv_clear PREV
  agsbx_kv_set HOST 'host.tcp_query_ok' 'no'
  agsbx_kv_set HOST 'host.udp_query_ok' 'yes'
  run agsbx_port_plan_compute 'none'
  [ "$status" -eq 3 ]

  # 2. Preserved Caddy on 443 blocks Xray vlpt=443
  agsbx_opt_reset
  agsbx_opt_set vlpt '443'
  agsbx_spec_normalize install
  agsbx_kv_clear HOST
  agsbx_kv_clear PREV
  agsbx_kv_set HOST 'host.tcp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.udp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.tcp_in_use' '443:managed:caddy'
  agsbx_kv_set PREV 'prev.caddy_preserved' 'yes'
  run agsbx_port_plan_compute 'none'
  [ "$status" -eq 3 ]

  # 3. Final cert renewal port 80 blocks explicit protocol port 80 (R3-09)
  agsbx_opt_reset
  agsbx_opt_set vxpt '80'
  agsbx_spec_normalize install
  agsbx_kv_clear HOST
  agsbx_kv_clear PREV
  agsbx_kv_set HOST 'host.tcp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.udp_query_ok' 'yes'
  run agsbx_port_plan_compute '80'
  [ "$status" -eq 3 ]

  # 4. Pass 4 UDP hop hijack (#17): shypt hop 20000-20010 overlaps tupt=20005 -> exit 3
  agsbx_opt_reset
  agsbx_opt_set shypt '18443'
  agsbx_opt_set shyjpt '20000-20010'
  agsbx_opt_set tupt '20005'
  agsbx_spec_normalize install
  agsbx_kv_clear HOST
  agsbx_kv_clear PREV
  agsbx_kv_set HOST 'host.tcp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.udp_query_ok' 'yes'
  run agsbx_port_plan_compute 'none'
  [ "$status" -eq 3 ]

  # 5. Deterministic identical PLAN on repeated runs
  agsbx_opt_reset
  agsbx_opt_set vlpt ''
  agsbx_spec_normalize install
  agsbx_kv_clear HOST
  agsbx_kv_clear PREV
  agsbx_kv_set HOST 'host.tcp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.udp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.candidate_ports' '24443 25555'
  agsbx_port_plan_compute 'none'
  agsbx_kv_write "${TEST_TMPDIR}/plan1.kv" PLAN 'plan_test' 1 0600

  agsbx_port_plan_compute 'none'
  agsbx_kv_write "${TEST_TMPDIR}/plan2.kv" PLAN 'plan_test' 1 0600
  cmp -s "${TEST_TMPDIR}/plan1.kv" "${TEST_TMPDIR}/plan2.kv"
}

# --- L3 managed_inventory: R3-24 strict b1..b16 & tuning retention on clear-deploy ---

@test "managed_inventory: enforces strict b1..b16 allowlist (R3-24) and keeps sys-tuning on clear-deploy" {
  load_all_p1_modules

  run agsbx_inv_is_managed_path "${TEST_TMPDIR}/root/state/secondary/b1.kv"
  [ "$status" -eq 0 ]
  run agsbx_inv_is_managed_path "${TEST_TMPDIR}/root/state/secondary/b16.kv"
  [ "$status" -eq 0 ]
  run agsbx_inv_is_managed_path "${TEST_TMPDIR}/root/state/secondary/b0.kv"
  [ "$status" -ne 0 ]
  run agsbx_inv_is_managed_path "${TEST_TMPDIR}/root/state/secondary/b17.kv"
  [ "$status" -ne 0 ]
  run agsbx_inv_is_managed_path "${TEST_TMPDIR}/root/state/secondary/b1-note.kv"
  [ "$status" -ne 0 ]
  run agsbx_inv_is_managed_path "${TEST_TMPDIR}/root/user-unknown.txt"
  [ "$status" -ne 0 ]

  run agsbx_inv_keep_on_clear_deploy "${TEST_TMPDIR}/root/state/sys-tuning/state.kv"
  [ "$status" -eq 0 ]
  run agsbx_inv_keep_on_clear_deploy "${TEST_TMPDIR}/root/config/Caddyfile"
  [ "$status" -ne 0 ]
}

# --- Boundary Scenarios #2 & #5: main.sh loader, schema parity, non-TTY safety, bad modules.list ---

@test "main.sh: selfcheck, schema byte parity, version format, deferred flags, and non-TTY bare exit" {
  run env AGSBX_ROOT="${TEST_TMPDIR}/root" bash "${REPO_ROOT}/src/app/main.sh" __selfcheck
  [ "$status" -eq 0 ]
  [[ "$output" == *'SELFCHECK_OK mode=source_tree'* ]]

  env AGSBX_ROOT="${TEST_TMPDIR}/root" bash "${REPO_ROOT}/src/app/main.sh" schema --json > "${TEST_TMPDIR}/schema.out"
  cmp -s "${REPO_ROOT}/contracts/cli-schema.json" "${TEST_TMPDIR}/schema.out"

  run env AGSBX_ROOT="${TEST_TMPDIR}/root" bash "${REPO_ROOT}/src/app/main.sh" version
  [ "$status" -eq 0 ]
  [[ "$output" == *'v2.0.0 ('* ]]

  # Non-TTY bare invocation with no deploy env and no install.json must exit 2 immediately (never block)
  run env AGSBX_ROOT="${TEST_TMPDIR}/root" bash "${REPO_ROOT}/src/app/main.sh" </dev/null
  [ "$status" -eq 2 ]

  # Deferred cert flags return exit 6
  run env AGSBX_ROOT="${TEST_TMPDIR}/root" bash "${REPO_ROOT}/src/app/main.sh" cert rotate --switch-source
  [ "$status" -eq 6 ]

  # The installed upacme handler rejects arguments before tool checks, locking or downloads.
  local AGSBX_LOCK_FILE="${TEST_TMPDIR}/op.lock"
  run env AGSBX_ROOT="${TEST_TMPDIR}/root" AGSBX_LOCK_FILE="$AGSBX_LOCK_FILE" \
    bash "${REPO_ROOT}/src/app/main.sh" upacme --unexpected
  [ "$status" -eq 2 ]
  [[ "$output" == *'usage: agsbx upacme (takes no arguments)'* ]]

  # Simulate a missing handler explicitly so the check survives new milestones.
  load_all_p1_modules
  unset -f agsbx_engine_upacme
  run agsbx_cli_dispatch upacme
  [ "$status" -eq 6 ]
  [[ "$output" == *"operation 'upacme' is not enabled"* ]]
  [ ! -e "$AGSBX_LOCK_FILE" ]
  [ ! -e "${TEST_TMPDIR}/root/meta/install.json" ]
}

@test "main.sh: rejects duplicate, missing, or invalid entries in modules.list (Boundary #2)" {
  local bad_bundle="${TEST_TMPDIR}/bad_bundle"
  mkdir -p "${bad_bundle}/src/core" "${bad_bundle}/contracts"
  cp "${REPO_ROOT}/src/app/main.sh" "${bad_bundle}/main.sh"
  cp "${REPO_ROOT}/src/core/constants.sh" "${bad_bundle}/src/core/constants.sh"

  # Duplicate entry
  printf 'src/core/constants.sh\nsrc/core/constants.sh\n' > "${bad_bundle}/modules.list"
  run bash "${bad_bundle}/main.sh" __selfcheck
  [ "$status" -eq 3 ]

  # Missing file entry
  printf 'src/core/constants.sh\nsrc/core/missing.sh\n' > "${bad_bundle}/modules.list"
  run bash "${bad_bundle}/main.sh" __selfcheck
  [ "$status" -eq 3 ]

  # Path traversal entry
  printf '../evil.sh\n' > "${bad_bundle}/modules.list"
  run bash "${bad_bundle}/main.sh" __selfcheck
  [ "$status" -eq 3 ]
}

# Helper: obtain verified release tarball (either prebuilt by CI job or freshly packaged on GNU tar)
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

# --- Boundary Scenario #2: launcher.sh lockless early-exit & batch sha256sum -c tamper rejection ---

@test "launcher.sh: lockless non-root early-exit works and single-process sha256sum -c rejects tampered bundle" {
  local out_dir="${TEST_TMPDIR}/pkg"
  get_test_bundle "$out_dir" 'v2.0.0-261219-abcdef0'
  local rel_id="$TEST_BUNDLE_REL_ID"
  local fake_root="${TEST_TMPDIR}/agsbx_root"
  local rel_dir="${fake_root}/app/releases/${rel_id}"
  local prev_id='v2.0.0-261218-1111111'
  local lock_file="${TEST_TMPDIR}/should_not_exist.lock"

  mkdir -p "$rel_dir" "${fake_root}/app/releases/${prev_id}"
  chmod 0755 "${fake_root}" "${fake_root}/app" "${fake_root}/app/releases" "$rel_dir" "${fake_root}/app/releases/${prev_id}"
  tar -xzf "$TEST_BUNDLE_TAR" -C "$rel_dir"

  cat > "${fake_root}/app/current.kv" <<EOF
# AIRGOSBX_KV_V1 schema=app_current version=1
contract_version=2.0.0
launcher_compat=1
previous_release_id=${prev_id}
release_id=${rel_id}
updated_at=2026-12-19T00:00:00Z
version=v2.0.0 (261219)
EOF
  chmod 0644 "${fake_root}/app/current.kv"

  # Lockless non-root early-exit must succeed without creating lock file
  run env AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$lock_file" bash "${rel_dir}/launcher.sh" version
  [ "$status" -eq 0 ]
  [[ "$output" == *'v2.0.0 ('* ]]
  [ ! -e "$lock_file" ]

  # Tamper 1 byte in a module -> single-process sha256sum -c must reject with exit 3 & print recovery hint
  printf '\n# tampered\n' >> "${rel_dir}/src/core/constants.sh"
  run env AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$lock_file" bash "${rel_dir}/launcher.sh" version
  [ "$status" -eq 3 ]
  [[ "$output" == *'failed integrity check'* ]]
  [[ "$output" == *"${prev_id}"* ]]
}

# --- Boundary Scenarios #3 & #14: dev2/install.sh URL isolation, tar safety, API parser ---

@test "dev2/install.sh: enforces HTTPS & v1 URL isolation (#14) and rejects symlink/traversal/abs/dup/forbidden tarballs (#3)" {
  local lib_copy="${TEST_TMPDIR}/install_lib.sh"
  # Strip the final entrypoint invocation lines to unit-test pure verification functions safely
  awk '/^_b_main "\$@"$/ { exit } { print }' "${REPO_ROOT}/dev2/install.sh" > "$lib_copy"
  # shellcheck disable=SC1090
  source "$lib_copy"
  trap - EXIT

  # URL isolation: reject HTTP and v1 airgosbx.sh; allow dev2 bundle HTTPS
  run _b_is_safe_https_url 'http://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-v2.0.0-261219-abcdef0.tar.gz'
  [ "$status" -ne 0 ]
  run _b_is_safe_https_url 'https://raw.githubusercontent.com/hugobaum/sbxrago/refs/heads/main/airgosbx.sh'
  [ "$status" -ne 0 ]
  run _b_is_safe_https_url 'https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-v2.0.0-261219-abcdef0.tar.gz'
  [ "$status" -eq 0 ]

  # 1. Symlink tarball must be rejected
  local evil_sym_dir="${TEST_TMPDIR}/evil_sym"
  mkdir -p "$evil_sym_dir"
  ln -s /etc/passwd "${evil_sym_dir}/link"
  tar -czf "${TEST_TMPDIR}/evil_sym.tar.gz" -C "$evil_sym_dir" link
  run _b_verify_tar_members "${TEST_TMPDIR}/evil_sym.tar.gz"
  [ "$status" -ne 0 ]

  # 2. Forbidden path (tests/ or AGENTS.md) must be rejected
  local evil_forb_dir="${TEST_TMPDIR}/evil_forb"
  mkdir -p "${evil_forb_dir}/tests"
  printf 'x\n' > "${evil_forb_dir}/tests/fake.bats"
  tar -czf "${TEST_TMPDIR}/evil_forb.tar.gz" -C "$evil_forb_dir" tests/fake.bats
  run _b_verify_tar_members "${TEST_TMPDIR}/evil_forb.tar.gz"
  [ "$status" -ne 0 ]

  # 3. Parent traversal (../escape) and duplicate members
  # (Leading '/' is stripped by both GNU and BusyBox tar on list and extract, so it cannot escape.)
  if command -v python3 >/dev/null 2>&1; then
    python3 -B - "${TEST_TMPDIR}" <<'PYEOF'
import io, os, sys, tarfile
base = sys.argv[1]
def make_tar(fname, names):
    with tarfile.open(os.path.join(base, fname), "w:gz") as tf:
        for n in names:
            data = b"x\n"
            ti = tarfile.TarInfo(name=n)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
make_tar("evil_trav.tar.gz", ["../escape.txt"])
make_tar("evil_dup.tar.gz", ["dup.txt", "dup.txt"])
PYEOF
    run _b_verify_tar_members "${TEST_TMPDIR}/evil_trav.tar.gz"
    [ "$status" -ne 0 ]
    run _b_verify_tar_members "${TEST_TMPDIR}/evil_dup.tar.gz"
    [ "$status" -ne 0 ]
  elif tar --version 2>/dev/null | awk '/GNU tar/ { ok=1 } END { exit !ok }'; then
    local evil_trav_dir="${TEST_TMPDIR}/evil_trav/sub"
    mkdir -p "$evil_trav_dir"
    printf 'x\n' > "${TEST_TMPDIR}/evil_trav/escape.txt"
    ( cd "$evil_trav_dir" && tar -P -czf "${TEST_TMPDIR}/evil_trav.tar.gz" ../escape.txt )
    run _b_verify_tar_members "${TEST_TMPDIR}/evil_trav.tar.gz"
    [ "$status" -ne 0 ]
  fi

  # 4. Valid bundle passes _b_verify_tar_members on both GNU tar and BusyBox tar
  local out_dir="${TEST_TMPDIR}/good_pkg"
  get_test_bundle "$out_dir" 'v2.0.0-261219-1234567'
  run _b_verify_tar_members "$TEST_BUNDLE_TAR"
  [ "$status" -eq 0 ]

  # 5. GitHub Release API parser picks first paired v2 tarball+.sha256 and refuses v1-only response
  local api_bin="${TEST_TMPDIR}/api_mock_bin"
  mkdir -p "$api_bin"
  cat > "${TEST_TMPDIR}/api_v2.json" <<'EOF'
[
  {"tag_name":"v1.3.5","assets":[
    {"browser_download_url":"https://github.com/hugobaum/sbxrago/releases/download/v1.3.5/airgosbx.sh"}
  ]},
  {"tag_name":"v2.0.0","assets":[
    {"browser_download_url":"https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-v2.0.0-261219-deadbee.tar.gz"},
    {"browser_download_url":"https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-v2.0.0-261219-abcdef0.tar.gz"},
    {"browser_download_url":"https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-v2.0.0-261219-abcdef0.tar.gz.sha256"}
  ]}
]
EOF
  cat > "${TEST_TMPDIR}/api_v1_only.json" <<'EOF'
[
  {"tag_name":"v1.3.5","assets":[
    {"browser_download_url":"https://github.com/hugobaum/sbxrago/releases/download/v1.3.5/airgosbx.sh"}
  ]}
]
EOF
  cat > "${api_bin}/curl" <<EOF
#!/usr/bin/env bash
out=''
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -o) out="\$2"; shift 2 ;;
    *) shift ;;
  esac
done
cp -- "${TEST_TMPDIR}/api_payload.json" "\$out"
EOF
  chmod 0755 "${api_bin}/curl"

  _B_STAGE="${TEST_TMPDIR}/api_stage"
  mkdir -p "$_B_STAGE"
  cp -- "${TEST_TMPDIR}/api_v2.json" "${TEST_TMPDIR}/api_payload.json"
  local saved_path="$PATH"
  PATH="${api_bin}:${PATH}"
  _b_resolve_release_source
  [ "$_B_RESOLVED_REL_ID" = 'v2.0.0-261219-abcdef0' ]
  [ "$_B_RESOLVED_SHA_URL" = "${_B_RESOLVED_BUNDLE_URL}.sha256" ]

  cp -- "${TEST_TMPDIR}/api_v1_only.json" "${TEST_TMPDIR}/api_payload.json"
  run _b_resolve_release_source
  PATH="$saved_path"
  [ "$status" -eq 3 ]
}

@test "dev2/install.sh: end-to-end bootstrap enforces root/R3-08 launcher safety, checksum mismatch, and app-only install" {
  if [ "$(id -u)" -ne 0 ]; then
    # Non-root execution must fail closed with exit 6
    run bash "${REPO_ROOT}/dev2/install.sh"
    [ "$status" -eq 6 ]
    return 0
  fi

  local out_dir="${TEST_TMPDIR}/e2e_pkg"
  get_test_bundle "$out_dir" 'v2.0.0-261219-7654321'
  local rel_id="$TEST_BUNDLE_REL_ID"
  local fake_bin="${TEST_TMPDIR}/mock_bin"
  local fake_root="${TEST_TMPDIR}/e2e_root"
  local fake_launcher="${TEST_TMPDIR}/e2e_launcher/agsbx"
  local fake_lock="${TEST_TMPDIR}/e2e.lock"
  local bundle_url="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${rel_id}.tar.gz"
  local bad_sha_file="${TEST_TMPDIR}/bad.sha256"
  printf '0000000000000000000000000000000000000000000000000000000000000000  airgosbx-%s.tar.gz\n' "$rel_id" > "$bad_sha_file"

  # Mock curl serving local verified artifacts (or tampered sha256 when MOCK_BAD_SHA=1)
  mkdir -p "$fake_bin" "${TEST_TMPDIR}/e2e_launcher"
  cat > "${fake_bin}/curl" <<EOF
#!/usr/bin/env bash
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
  *.tar.gz.sha256)
    if [ -f "${TEST_TMPDIR}/use_bad_sha" ]; then
      cp -- "${bad_sha_file}" "\$out"
    else
      cp -- "${TEST_BUNDLE_SHA}" "\$out"
    fi
    ;;
  *) exit 22 ;;
esac
EOF
  chmod 0755 "${fake_bin}/curl"

  # 1. Tampered external SHA-256 must be rejected with exit 3 before creating root
  : > "${TEST_TMPDIR}/use_bad_sha"
  run env PATH="${fake_bin}:${PATH}" \
    AGSBX_ROOT="$fake_root" \
    AGSBX_LAUNCHER_PATH="$fake_launcher" \
    AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="$bundle_url" \
    bash "${REPO_ROOT}/dev2/install.sh"
  [ "$status" -eq 3 ]
  [ ! -e "${fake_root}/app/current.kv" ]
  rm -f -- "${TEST_TMPDIR}/use_bad_sha"

  # 2. Existing non-dev2 launcher must be refused (R3-08)
  printf '#!/usr/bin/env bash\necho v1-legacy\n' > "$fake_launcher"
  chmod 0755 "$fake_launcher"
  run env PATH="${fake_bin}:${PATH}" \
    AGSBX_ROOT="$fake_root" \
    AGSBX_LAUNCHER_PATH="$fake_launcher" \
    AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="$bundle_url" \
    bash "${REPO_ROOT}/dev2/install.sh"
  [ "$status" -eq 3 ]
  grep -q 'v1-legacy' "$fake_launcher"

  # 3. Clean app-only install creates app/current.kv & launcher, but NO meta/install.json
  rm -f -- "$fake_launcher"
  run env PATH="${fake_bin}:${PATH}" \
    AGSBX_ROOT="$fake_root" \
    AGSBX_LAUNCHER_PATH="$fake_launcher" \
    AGSBX_LOCK_FILE="$fake_lock" \
    AGSBX_BUNDLE_URL="$bundle_url" \
    bash "${REPO_ROOT}/dev2/install.sh"
  [ "$status" -eq 0 ]
  [ -f "${fake_root}/app/current.kv" ]
  [ -x "$fake_launcher" ]
  [ ! -e "${fake_root}/meta/install.json" ]

  # Installed launcher runs version cleanly from outside repo
  run env AGSBX_ROOT="$fake_root" AGSBX_LOCK_FILE="$fake_lock" "$fake_launcher" version
  [ "$status" -eq 0 ]
  [[ "$output" == *'v2.0.0 ('* ]]
}

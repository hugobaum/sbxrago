#!/usr/bin/env bats
# Linux CI unit & boundary tests for Phase 2 / S2.2 (src/engine/transaction.sh)
# Covers Stage 0-6 lifecycle, sole commit point meta/install.json `last_tx_id`,
# pre-cutover cancel, post-cutover 3-phase rollback (R1 quiesce -> R2 restore -> R3 restart),
# SIGKILL in-flight live-state inspection (unwritten / landed / externally tampered -> exit 5),
# committed-but-unfinalized recovery (#8/#9), interrupted recovery re-entrancy,
# independent step failure isolation (R3-02/R3-03), #22 rep preservation,
# SIGINT escalation to 5 on incomplete rollback, cross-gen takeover classifier (#11),
# and `agsbx tx status` / `agsbx tx recover` CLI routing.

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
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p2tx.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
}

setup_mock_systemctl() {
  local mock_bin="${1:-}"
  local state_file="${2:-}"
  local call_log="${3:-}"
  mkdir -p "$mock_bin"
  : > "$call_log"
  cat > "${mock_bin}/systemctl" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${call_log}"
cmd="\${1:-}"
case "\$cmd" in
  daemon-reload|enable|disable)
    exit 0
    ;;
  start|restart|reload)
    printf 'active\n' > "${state_file}"
    exit 0
    ;;
  stop)
    printf 'inactive\n' > "${state_file}"
    exit 0
    ;;
  show)
    st='not-found'
    [ -f "${state_file}" ] && st=\$(cat -- "${state_file}")
    if [ "\$st" = 'not-found' ]; then
      printf 'LoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=\nMainPID=0\n'
    else
      printf 'LoadState=loaded\nActiveState=%s\nSubState=running\nUnitFileState=enabled\nMainPID=0\n' "\$st"
    fi
    exit 0
    ;;
  *)
    exit 1
    ;;
esac
EOF
  chmod 0755 "${mock_bin}/systemctl"
}

# --- 1. Happy Path Stage 0-6 + Monotonic Stage & Pre-Cutover Abort ---

@test "tx: executes Stage 0-6 happy path, writes AIRGOSBX_INSTALL_V2 commit point, enforces stage ordering, and cleans pre-cutover abort" {
  load_all_modules
  agsbx_lock_acquire exclusive

  # Prepare a target config directory
  agsbx_fs_ensure_dir "${AGSBX_ROOT}" 0700 "${AGSBX_ROOT}"
  agsbx_fs_ensure_dir "${AGSBX_DIR_CONFIG}" 0700 "${AGSBX_ROOT}"

  # First: pre-cutover abort (Stage 0 -> 1 -> 2 -> abort) leaves ZERO host changes & cleans tx dir
  agsbx_tx_begin install '20261219T230000Z-pre-0001'
  agsbx_tx_advance_stage STAGE_1_PREFLIGHT
  # Skipping Stage 3 directly to Stage 4 MUST be refused (exit 3)
  run agsbx_tx_advance_stage STAGE_4_CUTOVER
  [ "$status" -eq 3 ]

  local abort_rc=0
  agsbx_tx_abort 'user_cancelled' 7 || abort_rc=$?
  [ "$abort_rc" -eq 7 ]
  [ ! -e "${AGSBX_DIR_TX}/20261219T230000Z-pre-0001" ]
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]

  # Second: full Stage 0 -> 6 commit + finalize
  agsbx_tx_begin install '20261219T230100Z-inst-0002'
  agsbx_tx_advance_stage STAGE_1_PREFLIGHT
  agsbx_tx_advance_stage STAGE_2_PREPARE
  printf '{"inbounds":[]}\n' > "${AGSBX_TX_STAGING_DIR}/xray.json"

  agsbx_tx_advance_stage STAGE_3_SNAPSHOT
  agsbx_tx_snapshot_file 'cfg_xray' "${AGSBX_DIR_CONFIG}/xray.json"

  agsbx_tx_advance_stage STAGE_4_CUTOVER
  agsbx_tx_apply_file 'cfg_xray' "${AGSBX_TX_STAGING_DIR}/xray.json" "${AGSBX_DIR_CONFIG}/xray.json" 0600

  agsbx_tx_advance_stage STAGE_5_VERIFY
  agsbx_tx_commit
  agsbx_tx_finalize ''

  [ -f "${AGSBX_DIR_CONFIG}/xray.json" ]
  [ -f "${AGSBX_FILE_INSTALL_JSON}" ]
  [ ! -e "${AGSBX_DIR_TX}/20261219T230100Z-inst-0002" ]

  agsbx_install_json_read INST_CHK
  run agsbx_kv_get INST_CHK 'format'
  [ "$output" = 'AIRGOSBX_INSTALL_V2' ]
  run agsbx_kv_get INST_CHK 'last_tx_id'
  [ "$output" = '20261219T230100Z-inst-0002' ]

  run agsbx_tx_classify_takeover_state
  [ "$status" -eq 0 ]
  [ "$output" = 'ready_committed' ]

  agsbx_lock_release
}

# --- 2. Three-Phase Rollback on Active Service (rep fails -> R1 stop, R2 restore config+unit+daemon-reload, R3 restart) ---

@test "tx: rep rollback executes 3-phase restore (stop -> restore files/units + daemon-reload -> restart) and protects #22 paths" {
  load_all_modules
  agsbx_lock_acquire exclusive

  local mock_bin="${TEST_TMPDIR}/mock_svc"
  local svc_state="${TEST_TMPDIR}/xray.state"
  local svc_log="${TEST_TMPDIR}/systemctl.log"
  setup_mock_systemctl "$mock_bin" "$svc_state" "$svc_log"
  printf 'active\n' > "$svc_state"

  local saved_path="$PATH"
  PATH="${mock_bin}:${PATH}"

  # Seed existing committed deployment + active xray config & managed unit
  agsbx_fs_ensure_dir "${AGSBX_ROOT}" 0700 "${AGSBX_ROOT}"
  agsbx_fs_ensure_dir "${AGSBX_DIR_META}" 0700 "${AGSBX_ROOT}"
  agsbx_fs_ensure_dir "${AGSBX_DIR_CONFIG}" 0700 "${AGSBX_ROOT}"
  agsbx_fs_ensure_dir "${AGSBX_DIR_CERTS}" 0700 "${AGSBX_ROOT}"
  agsbx_fs_ensure_dir "${AGSBX_DIR_CERT_ACME}" 0700 "${AGSBX_ROOT}"
  printf '{"ver":"old"}\n' > "${AGSBX_DIR_CONFIG}/xray.json"
  chmod 0600 -- "${AGSBX_DIR_CONFIG}/xray.json"
  agsbx_svc_install_unit xray 'Old Xray' '/root/agsbx/bin/xray run -c /root/agsbx/config/xray.json'
  agsbx_svc_daemon_reload_if_needed 'no'
  : > "$svc_log"
  agsbx_install_json_write '20261219T220000Z-old-0000' '2026-12-19T22:00:00Z'

  # Begin rep transaction
  agsbx_tx_begin rep '20261219T230200Z-rep-0003'
  agsbx_tx_advance_stage STAGE_1_PREFLIGHT
  agsbx_tx_advance_stage STAGE_2_PREPARE
  printf '{"ver":"broken_new"}\n' > "${AGSBX_TX_STAGING_DIR}/xray.json"

  agsbx_tx_advance_stage STAGE_3_SNAPSHOT
  # #22 preservation: rep MUST refuse snapshotting certs/acme/*
  run agsbx_tx_snapshot_file 'bad_acme' "${AGSBX_DIR_CERT_ACME}/account.conf"
  [ "$status" -eq 3 ]

  agsbx_tx_snapshot_file 'cfg_xray' "${AGSBX_DIR_CONFIG}/xray.json"
  agsbx_tx_snapshot_file 'unit_xray' "$(agsbx_svc_unit_path xray)"
  agsbx_tx_snapshot_service 'svc_xray' xray

  agsbx_tx_advance_stage STAGE_4_CUTOVER
  agsbx_tx_apply_file 'cfg_xray' "${AGSBX_TX_STAGING_DIR}/xray.json" "${AGSBX_DIR_CONFIG}/xray.json" 0600
  agsbx_tx_apply_service_unit 'unit_xray' xray 'New Broken Xray' '/root/agsbx/bin/xray run -c /root/agsbx/config/xray.json'
  agsbx_svc_daemon_reload_if_needed 'no'
  agsbx_tx_apply_service_action 'svc_xray' xray restart

  # Verify new broken files are live before abort
  grep -Fq '"broken_new"' "${AGSBX_DIR_CONFIG}/xray.json"
  : > "$svc_log"

  # Stage 5 fails -> abort must roll back completely (exit 4)
  local rb_rc=0
  agsbx_tx_abort 'stage5_health_failed' 1 || rb_rc=$?
  PATH="$saved_path"

  [ "$rb_rc" -eq 4 ]
  # Original config & unit restored, tx cleaned, install.json still points to old tx!
  grep -Fq '"old"' "${AGSBX_DIR_CONFIG}/xray.json"
  grep -Fq 'Description=Old Xray' "${AGSBX_SYSTEMD_UNIT_DIR}/agsbx-xray.service"
  [ ! -e "${AGSBX_DIR_TX}/20261219T230200Z-rep-0003" ]

  agsbx_install_json_read INST_AFTER
  run agsbx_kv_get INST_AFTER 'last_tx_id'
  [ "$output" = '20261219T220000Z-old-0000' ]

  # Verify 3-phase ordering in systemctl log: stop happened BEFORE daemon-reload, and restart happened AFTER daemon-reload!
  local ln_stop ln_reload ln_restart
  ln_stop=$(grep -n '^stop -- agsbx-xray.service$' "$svc_log" | head -n 1 | cut -d: -f1)
  ln_reload=$(grep -n '^daemon-reload$' "$svc_log" | head -n 1 | cut -d: -f1)
  ln_restart=$(grep -n '^restart -- agsbx-xray.service$' "$svc_log" | head -n 1 | cut -d: -f1)
  [ -n "$ln_stop" ] && [ -n "$ln_reload" ] && [ -n "$ln_restart" ]
  [ "$ln_stop" -lt "$ln_reload" ]
  [ "$ln_reload" -lt "$ln_restart" ]

  agsbx_lock_release
}

# --- 3. SIGKILL In-Flight Live-State Inspection (Landed vs Tampered -> Exit 5) & Re-Entrant Recovery ---

@test "tx: SIGKILL recovery inspects in-flight WAL steps (restores landed write, halts with exit 5 on external tamper) and is re-entrant" {
  load_all_modules
  agsbx_lock_acquire exclusive

  agsbx_fs_ensure_dir "${AGSBX_ROOT}" 0700 "${AGSBX_ROOT}"
  agsbx_fs_ensure_dir "${AGSBX_DIR_CONFIG}" 0700 "${AGSBX_ROOT}"
  printf '{"state":"orig1"}\n' > "${AGSBX_DIR_CONFIG}/f1.json"
  printf '{"state":"orig2"}\n' > "${AGSBX_DIR_CONFIG}/f2.json"

  # Simulate SIGKILL mid-cutover: f1 had INTENT+DONE, f2 had INTENT ONLY (write landed before SIGKILL)
  agsbx_tx_begin rep '20261219T230300Z-kill-0004'
  agsbx_tx_advance_stage STAGE_1_PREFLIGHT
  agsbx_tx_advance_stage STAGE_2_PREPARE
  printf '{"state":"new1"}\n' > "${AGSBX_TX_STAGING_DIR}/f1.json"
  printf '{"state":"new2"}\n' > "${AGSBX_TX_STAGING_DIR}/f2.json"
  agsbx_tx_advance_stage STAGE_3_SNAPSHOT
  agsbx_tx_snapshot_file 'step_f1' "${AGSBX_DIR_CONFIG}/f1.json"
  agsbx_tx_snapshot_file 'step_f2' "${AGSBX_DIR_CONFIG}/f2.json"
  agsbx_tx_advance_stage STAGE_4_CUTOVER
  agsbx_tx_apply_file 'step_f1' "${AGSBX_TX_STAGING_DIR}/f1.json" "${AGSBX_DIR_CONFIG}/f1.json" 0600

  # Manually simulate crash between INTENT and DONE on step_f2 (where write DID land)
  local new2_sha
  new2_sha=$(agsbx_fs_sha256_file "${AGSBX_TX_STAGING_DIR}/f2.json")
  agsbx_tx_wal_append 'INTENT' 'step_f2' 'file_replace' "${AGSBX_DIR_CONFIG}/f2.json" "mode=0600 new_sha256=${new2_sha}"
  cp -- "${AGSBX_TX_STAGING_DIR}/f2.json" "${AGSBX_DIR_CONFIG}/f2.json"
  # Simulate abrupt process death by clearing in-memory tx globals without calling abort/commit
  agsbx_tx_clear_signal_traps
  _agsbx_tx_reset_globals

  # Stage 0 MUST refuse starting a new tx while crashed tx exists (exit 3)
  run agsbx_tx_begin rep '20261219T230400Z-blocked-0005'
  [ "$status" -eq 3 ]

  # Subcase A: External tampering of f2 before recovery -> ambiguous live state ->
  # step_f2 MUST fail (preserving tampered file & tx evidence, exit 5),
  # while independent step_f1 MUST STILL roll back to orig1 (R3-02/R3-03)!
  printf '{"state":"foreign_tamper"}\n' > "${AGSBX_DIR_CONFIG}/f2.json"
  run agsbx_tx_recover_all ''
  [ "$status" -eq 5 ]
  grep -Fq '"orig1"' "${AGSBX_DIR_CONFIG}/f1.json"
  grep -Fq '"foreign_tamper"' "${AGSBX_DIR_CONFIG}/f2.json"
  [ -d "${AGSBX_DIR_TX}/20261219T230300Z-kill-0004" ]

  # Subcase B: Re-entrant recovery after fixing f2 back to landed new2 -> skips already COMP_DONE step_f1,
  # restores step_f2 to orig2, and cleans up tx dir!
  cp -- "${AGSBX_DIR_TX}/20261219T230300Z-kill-0004/staging/f2.json" "${AGSBX_DIR_CONFIG}/f2.json"
  run agsbx_tx_recover_all ''
  [ "$status" -eq 0 ]
  grep -Fq '"orig1"' "${AGSBX_DIR_CONFIG}/f1.json"
  grep -Fq '"orig2"' "${AGSBX_DIR_CONFIG}/f2.json"
  [ ! -e "${AGSBX_DIR_TX}/20261219T230300Z-kill-0004" ]

  agsbx_lock_release
}

# --- 4. Boundary Scenarios #8 & #9: Committed Post-Cutover SIGKILL / Finalize Failure Never Rolls Back ---

@test "tx: committed tx (meta/install.json last_tx_id matches) NEVER rolls back on finalize failure or crash (#8/#9)" {
  load_all_modules
  agsbx_lock_acquire exclusive

  agsbx_fs_ensure_dir "${AGSBX_ROOT}" 0700 "${AGSBX_ROOT}"
  agsbx_fs_ensure_dir "${AGSBX_DIR_CONFIG}" 0700 "${AGSBX_ROOT}"
  printf '{"ver":"v1_old"}\n' > "${AGSBX_DIR_CONFIG}/xray.json"

  agsbx_tx_begin install '20261219T230500Z-comm-0006'
  agsbx_tx_advance_stage STAGE_1_PREFLIGHT
  agsbx_tx_advance_stage STAGE_2_PREPARE
  printf '{"ver":"v2_committed"}\n' > "${AGSBX_TX_STAGING_DIR}/xray.json"
  agsbx_tx_advance_stage STAGE_3_SNAPSHOT
  agsbx_tx_snapshot_file 'cfg_xray' "${AGSBX_DIR_CONFIG}/xray.json"
  agsbx_tx_advance_stage STAGE_4_CUTOVER
  agsbx_tx_apply_file 'cfg_xray' "${AGSBX_TX_STAGING_DIR}/xray.json" "${AGSBX_DIR_CONFIG}/xray.json" 0600
  agsbx_tx_advance_stage STAGE_5_VERIFY
  agsbx_tx_commit

  # Simulate post-commit finalization failure (e.g. subscription reopen fails)
  _test_hook_fail() { return 1; }
  _test_hook_ok() { printf 'finalized:%s\n' "$1" > "${TEST_TMPDIR}/finalized.marker"; return 0; }

  local fin_rc=0
  agsbx_tx_finalize _test_hook_fail || fin_rc=$?
  [ "$fin_rc" -eq 1 ]
  # Committed config & install.json MUST stay at v2_committed, and tx dir preserved for finalize retry
  grep -Fq '"v2_committed"' "${AGSBX_DIR_CONFIG}/xray.json"
  [ -d "${AGSBX_DIR_TX}/20261219T230500Z-comm-0006" ]

  # tx status classifies action=finalize_post_commit
  run agsbx_tx_cli_run status
  [ "$status" -eq 0 ]
  [[ "$output" == *'action=finalize_post_commit'* ]]

  # Simulate even deeper crash: rewrite manifest.kv stage back to STAGE_5_VERIFY while install.json ALREADY has last_tx_id!
  # Recovery MUST trust meta/install.json last_tx_id over stale manifest.kv and NEVER roll back!
  _agsbx_tx_write_manifest "${AGSBX_DIR_TX}/20261219T230500Z-comm-0006/manifest.kv" \
    '20261219T230500Z-comm-0006' 'install' 'STAGE_5_VERIFY' '2026-12-19T23:05:00Z' '' 'no' 'yes' '0' ''

  run agsbx_tx_recover_all _test_hook_ok
  [ "$status" -eq 0 ]
  grep -Fq '"v2_committed"' "${AGSBX_DIR_CONFIG}/xray.json"
  [ -f "${TEST_TMPDIR}/finalized.marker" ]
  [ ! -e "${AGSBX_DIR_TX}/20261219T230500Z-comm-0006" ]

  agsbx_lock_release
}

# --- 5. Signal Escalation (§3.2) & Cross-Generation Takeover Samples (#11) ---

@test "tx: escalates SIGINT to exit 5 when rollback is incomplete (§3.2) and refuses cross-generation WAL replay (#11)" {
  load_all_modules
  agsbx_lock_acquire exclusive

  agsbx_fs_ensure_dir "${AGSBX_ROOT}" 0700 "${AGSBX_ROOT}"
  agsbx_fs_ensure_dir "${AGSBX_DIR_CONFIG}" 0700 "${AGSBX_ROOT}"
  printf '{"x":1}\n' > "${AGSBX_DIR_CONFIG}/a.json"

  # 1. SIGINT during cutover with incomplete rollback -> MUST escalate from 130 to 5!
  agsbx_tx_begin rep '20261219T230600Z-sig-0007'
  agsbx_tx_advance_stage STAGE_1_PREFLIGHT
  agsbx_tx_advance_stage STAGE_2_PREPARE
  printf '{"x":2}\n' > "${AGSBX_TX_STAGING_DIR}/a.json"
  agsbx_tx_advance_stage STAGE_3_SNAPSHOT
  agsbx_tx_snapshot_file 'step_a' "${AGSBX_DIR_CONFIG}/a.json"
  agsbx_tx_advance_stage STAGE_4_CUTOVER
  agsbx_tx_apply_file 'step_a' "${AGSBX_TX_STAGING_DIR}/a.json" "${AGSBX_DIR_CONFIG}/a.json" 0600

  # Corrupt snapshot payload so rollback fails, and simulate caught SIGINT (130)
  rm -f -- "${AGSBX_TX_SNAPSHOT_DIR}/files/step_a.orig"
  _AGSBX_TX_SIGNAL_CAUGHT=130
  local esc_rc=0
  agsbx_tx_abort 'sigint_received' 1 || esc_rc=$?
  [ "$esc_rc" -eq 5 ]
  [ -d "${AGSBX_DIR_TX}/20261219T230600Z-sig-0007" ]
  rm -rf -- "${AGSBX_DIR_TX}/20261219T230600Z-sig-0007"

  # 2. Cross-generation WAL ownership (§1.3 / #11): dev3-go WAL must NOT be replayed or deleted by dev2-shell
  local foreign_tx="${AGSBX_DIR_TX}/20261219T230700Z-go-0008"
  mkdir -p "$foreign_tx"
  cat > "${foreign_tx}/manifest.kv" <<'EOF'
# AIRGOSBX_KV_V1 schema=tx_manifest version=1
created_at=2026-12-19T23:07:00Z
cutover_started=yes
implementation=dev3-go
operation=rep
pending_finalize_reason=
prev_committed_tx_id=
prev_install_json_existed=no
release_id=v3.0.0
rollback_incomplete_count=0
stage=STAGE_4_CUTOVER
tx_id=20261219T230700Z-go-0008
updated_at=2026-12-19T23:07:00Z
EOF
  run agsbx_tx_classify_takeover_state
  [ "$status" -eq 3 ]
  [ "$output" = 'pending_tx' ]

  run agsbx_tx_cli_run recover
  [ "$status" -eq 3 ]
  [ -d "$foreign_tx" ]

  # 3. Corrupted meta/install.json classifies as corrupted_unknown (exit 3)
  rm -rf -- "$foreign_tx"
  printf '{broken-json\n' > "${AGSBX_FILE_INSTALL_JSON}"
  run agsbx_tx_classify_takeover_state
  [ "$status" -eq 3 ]
  [ "$output" = 'corrupted_unknown' ]

  agsbx_lock_release
}

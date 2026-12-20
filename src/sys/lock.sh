# Airgosbx dev2 — L2 Independent Operation Lock ($HOME/.agsbx-operation.lock, FD 8)
# Placed outside removable $AGSBX_ROOT to eliminate del/reinstall inode split-brain races.
# Supports none / shared (flock -sn 8) / exclusive (flock -n 8), safe lock-FD closing (#09),
# and diagnostic meta/operation.kv recording (never substitutes for kernel flock).

[ -n "${_AGSBX_MOD_SYS_LOCK_LOADED:-}" ] && return 0
_AGSBX_MOD_SYS_LOCK_LOADED=1

_AGSBX_LOCK_MODE="${AGSBX_LOCK_HELD:-none}"
case "$_AGSBX_LOCK_MODE" in
  none|shared|exclusive) ;;
  *) _AGSBX_LOCK_MODE='none' ;;
esac
_AGSBX_LOCK_OWNED='no'
if [ "$_AGSBX_LOCK_MODE" != 'none' ]; then
  # Verify FD 8 is actually open in this process; never trust stale env if FD 8 was closed
  if ( : >&8 ) 2>/dev/null; then
    _AGSBX_LOCK_OWNED='inherited'
  else
    _AGSBX_LOCK_MODE='none'
    _AGSBX_LOCK_OWNED='no'
  fi
fi

agsbx_lock_current_mode() {
  printf '%s\n' "$_AGSBX_LOCK_MODE"
  return 0
}

# Predicate: returns 0 if current lock satisfies requested mode ('any'|'shared'|'exclusive')
agsbx_lock_is_held() {
  local want="${1:-any}"
  case "$want" in
    any|shared)
      if [ "$_AGSBX_LOCK_MODE" = 'shared' ] || [ "$_AGSBX_LOCK_MODE" = 'exclusive' ]; then
        return 0
      fi
      return 1
      ;;
    exclusive)
      if [ "$_AGSBX_LOCK_MODE" = 'exclusive' ]; then
        return 0
      fi
      return 1
      ;;
    *)
      return 1
      ;;
  esac
}

# Validate lock file path safety (absolute, non-symlink, non-directory, safe parent dir)
_agsbx_lock_validate_path() {
  local lock_file="${1:-}"
  local parent
  agsbx_fs_is_safe_abs_path "$lock_file" || return 1
  case "$lock_file" in
    */) return 1 ;;
  esac
  if [ -L "$lock_file" ] || [ -d "$lock_file" ]; then
    return 1
  fi
  parent="${lock_file%/*}"
  [ -n "$parent" ] || parent='/'
  if [ ! -d "$parent" ] || [ -L "$parent" ]; then
    return 1
  fi
  return 0
}

# Acquire non-blocking shared or exclusive flock on FD 8.
# Returns: 0=acquired, 2=bad mode, 3=unsafe/unopenable lock path, 6=missing flock, 7=busy/contention
agsbx_lock_acquire() {
  local mode="${1:-exclusive}"
  local lock_file="${AGSBX_LOCK_FILE:-}"
  local prev_mode="$_AGSBX_LOCK_MODE"

  case "$mode" in
    shared|exclusive) ;;
    *)
      agsbx_log_err "invalid lock mode: ${mode}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  # Idempotent satisfaction when equal or stronger lock is already held
  if [ "$prev_mode" = 'exclusive' ]; then
    return 0
  fi
  if [ "$prev_mode" = 'shared' ] && [ "$mode" = 'shared' ]; then
    return 0
  fi

  if ! command -v flock >/dev/null 2>&1; then
    agsbx_log_err "missing required host tool: flock (D-3: install util-linux manually)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  if [ -z "$lock_file" ] || ! _agsbx_lock_validate_path "$lock_file"; then
    agsbx_log_err "unsafe lock file path: ${lock_file:-<empty>}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "$prev_mode" = 'none' ]; then
    if ! ( umask 077; : >> "$lock_file" ) 2>/dev/null; then
      agsbx_log_err "cannot create or open lock file: ${lock_file}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    if [ -L "$lock_file" ] || [ ! -f "$lock_file" ]; then
      agsbx_log_err "lock file replaced by unsafe node: ${lock_file}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    if ! exec 8>>"$lock_file"; then
      agsbx_log_err "failed opening lock descriptor on ${lock_file}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi

  if [ "$mode" = 'shared' ]; then
    if ! flock -sn 8; then
      exec 8>&- 2>/dev/null || true
      _AGSBX_LOCK_MODE='none'
      _AGSBX_LOCK_OWNED='no'
      export AGSBX_LOCK_HELD='none'
      agsbx_log_err "another agsbx operation holds an exclusive lock; retry later"
      return "${AGSBX_EXIT_TEMPFAIL:-7}"
    fi
  else
    # Note: Linux flock(2) LOCK_SH -> LOCK_EX conversion drops LOCK_SH before trying LOCK_EX,
    # so on EWOULDBLOCK we must reset state to 'none' rather than pretending shared is still held.
    if ! flock -n 8; then
      exec 8>&- 2>/dev/null || true
      _AGSBX_LOCK_MODE='none'
      _AGSBX_LOCK_OWNED='no'
      export AGSBX_LOCK_HELD='none'
      agsbx_log_err "another agsbx operation is already running; retry later"
      return "${AGSBX_EXIT_TEMPFAIL:-7}"
    fi
  fi

  _AGSBX_LOCK_MODE="$mode"
  _AGSBX_LOCK_OWNED='yes'
  export AGSBX_LOCK_HELD="$mode"
  return 0
}

# Release FD 8 lock idempotently
agsbx_lock_release() {
  if [ "$_AGSBX_LOCK_MODE" != 'none' ]; then
    flock -u 8 2>/dev/null || true
    exec 8>&- 2>/dev/null || true
  fi
  _AGSBX_LOCK_MODE='none'
  _AGSBX_LOCK_OWNED='no'
  export AGSBX_LOCK_HELD='none'
  return 0
}

# Run a child command with lock FDs (8, 9) explicitly closed (#09 / update __selfcheck)
agsbx_lock_run_unlocked() {
  if [ "$#" -lt 1 ]; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  (
    _AGSBX_LOCK_MODE='none'
    _AGSBX_LOCK_OWNED='no'
    export AGSBX_LOCK_HELD='none'
    exec 8>&- 9>&-
    "$@"
  )
}

# Write diagnostic meta/operation.kv under exclusive lock (informational only; flock is authoritative)
agsbx_lock_record_operation() {
  local op_name="${1:-}"
  local tx_id="${2:-}"
  local now_utc meta_dir op_file
  local re_op='^[a-z0-9_.-]+$'

  if ! agsbx_lock_is_held exclusive; then
    agsbx_log_err "cannot record operation.kv without exclusive lock"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if ! [[ "$op_name" =~ $re_op ]]; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  meta_dir="${AGSBX_DIR_META:?}"
  op_file="${AGSBX_FILE_OPERATION_KV:?}"
  if [ ! -d "$meta_dir" ] || [ -L "$meta_dir" ]; then
    return 1
  fi

  now_utc=$(LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) || now_utc='1970-01-01T00:00:00Z'
  agsbx_kv_clear LOCK_OP || return 1
  agsbx_kv_set LOCK_OP 'operation' "$op_name" || return 1
  agsbx_kv_set LOCK_OP 'pid' "$$" || return 1
  agsbx_kv_set LOCK_OP 'release_id' "${AGSBX_ACTIVE_RELEASE_ID:-source_tree}" || return 1
  agsbx_kv_set LOCK_OP 'started_at' "$now_utc" || return 1
  if [ -n "$tx_id" ]; then
    agsbx_kv_set LOCK_OP 'tx_id' "$tx_id" || return 1
  fi
  agsbx_kv_write "$op_file" LOCK_OP 'operation' 1 0600
}

agsbx_lock_clear_operation() {
  local op_file="${AGSBX_FILE_OPERATION_KV:?}"
  if ! agsbx_lock_is_held exclusive; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  agsbx_fs_safe_remove_file "$op_file"
}

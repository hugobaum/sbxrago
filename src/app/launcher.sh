#!/usr/bin/env bash
# Airgosbx dev2 — Fixed Stable Launcher (installed at /usr/local/bin/agsbx)
# Standalone by design: validates app/current.kv & release bundle integrity BEFORE loading src/.
# Zero `set -e`, zero `eval`, Bash 3.2 safe, GNU & BusyBox sha256sum compatible.

_L_HOME="${HOME:-/root}"
while [ "${#_L_HOME}" -gt 1 ] && [ "${_L_HOME%/}" != "$_L_HOME" ]; do
  _L_HOME="${_L_HOME%/}"
done
_L_ROOT="${AGSBX_ROOT:-${_L_HOME}/agsbx}"
while [ "${#_L_ROOT}" -gt 1 ] && [ "${_L_ROOT%/}" != "$_L_ROOT" ]; do
  _L_ROOT="${_L_ROOT%/}"
done
_L_LOCK_FILE="${AGSBX_LOCK_FILE:-${_L_HOME}/.agsbx-operation.lock}"
_L_APP_DIR="${_L_ROOT}/app"
_L_CURRENT_KV="${_L_APP_DIR}/current.kv"
_L_PENDING_KV="${_L_APP_DIR}/pending-switch.kv"
_L_RELEASES_DIR="${_L_APP_DIR}/releases"
_L_LAUNCHER_COMPAT='1'

_l_err() {
  printf '[ERR] agsbx launcher: %s\n' "$*" >&2
}

_l_stat_uid_mode() {
  local target="${1:-}"
  local out
  if out=$(stat -c '%u %a' -- "$target" 2>/dev/null); then
    printf '%s\n' "$out"
    return 0
  fi
  if out=$(stat -f '%u %Lp' -- "$target" 2>/dev/null); then
    printf '%s\n' "$out"
    return 0
  fi
  return 1
}

_l_check_safe_node() {
  local path="${1:-}"
  local expected_type="${2:-file}"
  local check_root_owner="${3:-yes}"
  local expected_mode="${4:-}"
  local st uid perm
  local re_uid='^[0-9]+$'
  local re_perm='^[0-7]{3,4}$'

  [ -n "$path" ] && [ ! -L "$path" ] || return 1
  case "$expected_type" in
    file) [ -f "$path" ] && [ ! -d "$path" ] || return 1 ;;
    dir)  [ -d "$path" ] || return 1 ;;
    *)    return 1 ;;
  esac

  st=$(_l_stat_uid_mode "$path") || return 1
  uid="${st%% *}"
  perm="${st##* }"
  [[ "$uid" =~ $re_uid ]] && [[ "$perm" =~ $re_perm ]] || return 1
  if [ "$check_root_owner" = 'yes' ] && [ "$uid" != '0' ]; then
    return 1
  fi
  [ $(( 8#$perm & 022 )) -eq 0 ] || return 1
  if [ -n "$expected_mode" ]; then
    [[ "$expected_mode" =~ $re_perm ]] || return 1
    [ $(( 8#$perm )) -eq $(( 8#$expected_mode )) ] || return 1
  fi
  return 0
}

# Strictly parse a KV1 file without source/eval; prints requested key value
_l_kv1_get() {
  local file="${1:-}"
  local expected_schema="${2:-}"
  local target_key="${3:-}"
  local header_re='^# AIRGOSBX_KV_V1 schema=([a-z][a-z0-9_.-]*) version=([1-9][0-9]*)$'
  local line lineno=0 k v found=0 found_val=''

  [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$(( lineno + 1 ))
    if [ "$lineno" -eq 1 ]; then
      if ! [[ "$line" =~ $header_re ]]; then
        return 1
      fi
      if [ -n "$expected_schema" ] && [ "${BASH_REMATCH[1]}" != "$expected_schema" ]; then
        return 1
      fi
      continue
    fi
    case "$line" in
      *=*)
        k="${line%%=*}"
        v="${line#*=}"
        if [ "$k" = "$target_key" ]; then
          found=1
          found_val="$v"
        fi
        ;;
      *) return 1 ;;
    esac
  done < "$file"

  [ "$lineno" -ge 1 ] && [ "$found" -eq 1 ] || return 1
  printf '%s\n' "$found_val"
  return 0
}

# Single-pass app/current.kv loader (populates _L_CUR_REL_ID, _L_CUR_COMPAT, _L_CUR_PREV_ID; zero subshells)
_l_read_current_kv() {
  local file="${1:-}"
  local header_re='^# AIRGOSBX_KV_V1 schema=([a-z][a-z0-9_.-]*) version=([1-9][0-9]*)$'
  local line lineno=0 k v has_rel=0

  _L_CUR_REL_ID=''
  _L_CUR_COMPAT=''
  _L_CUR_PREV_ID=''
  [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$(( lineno + 1 ))
    if [ "$lineno" -eq 1 ]; then
      if ! [[ "$line" =~ $header_re ]] || [ "${BASH_REMATCH[1]}" != 'app_current' ]; then
        return 1
      fi
      continue
    fi
    case "$line" in
      *=*)
        k="${line%%=*}"
        v="${line#*=}"
        case "$k" in
          release_id)          _L_CUR_REL_ID="$v"; has_rel=1 ;;
          launcher_compat)     _L_CUR_COMPAT="$v" ;;
          previous_release_id) _L_CUR_PREV_ID="$v" ;;
        esac
        ;;
      *) return 1 ;;
    esac
  done < "$file"
  [ "$lineno" -ge 1 ] && [ "$has_rel" -eq 1 ]
}

_l_valid_release_id() {
  local rel="${1:-}"
  local re='^v2\.[0-9]+\.[0-9]+-[0-9]{6}(\.[1-9][0-9]*)?-[0-9a-f]{7,12}$'
  [[ "$rel" =~ $re ]]
}

# Single-process batch stat + batch sha256sum integrity check (D-8)
_l_verify_release_dir() {
  local rel_dir="${1:-}"
  local check_root_owner="${2:-yes}"
  local rel_path f_type f_mode full_path stat_out='' st_line uid perm exp_mode
  local idx=0
  local stat_paths=() exp_modes=()
  local re_rel='^[A-Za-z0-9_./-]+$'
  local re_uid='^[0-9]+$'
  local re_perm='^[0-7]{3,4}$'

  _l_check_safe_node "$rel_dir" dir "$check_root_owner" || return 1
  _l_check_safe_node "${rel_dir}/main.sh" file "$check_root_owner" || return 1
  _l_check_safe_node "${rel_dir}/modules.list" file "$check_root_owner" || return 1
  _l_check_safe_node "${rel_dir}/manifest.sha256" file "$check_root_owner" || return 1
  _l_check_safe_node "${rel_dir}/manifest.meta" file "$check_root_owner" || return 1

  while IFS=$'\t' read -r rel_path f_type f_mode; do
    [ -n "$rel_path" ] || continue
    case "$rel_path" in
      /*|.|..|./*|../*|*/.|*/..|*/./*|*/../*|*//*) return 1 ;;
    esac
    [[ "$rel_path" =~ $re_rel ]] || return 1
    [[ "$f_mode" =~ $re_perm ]] || return 1
    full_path="${rel_dir}/${rel_path}"
    [ ! -L "$full_path" ] || return 1
    case "$f_type" in
      file) [ -f "$full_path" ] && [ ! -d "$full_path" ] || return 1 ;;
      dir)  [ -d "$full_path" ] || return 1 ;;
      *)    return 1 ;;
    esac
    stat_paths+=( "$full_path" )
    exp_modes+=( "$f_mode" )
  done < "${rel_dir}/manifest.meta"
  [ "${#stat_paths[@]}" -gt 0 ] || return 1

  if ! stat_out=$(stat -c '%u %a' -- "${stat_paths[@]}" 2>/dev/null); then
    stat_out=$(stat -f '%u %Lp' -- "${stat_paths[@]}" 2>/dev/null) || return 1
  fi
  while IFS= read -r st_line; do
    [ "$idx" -lt "${#stat_paths[@]}" ] || return 1
    uid="${st_line%% *}"
    perm="${st_line##* }"
    exp_mode="${exp_modes[$idx]}"
    [[ "$uid" =~ $re_uid ]] && [[ "$perm" =~ $re_perm ]] || return 1
    if [ "$check_root_owner" = 'yes' ] && [ "$uid" != '0' ]; then
      return 1
    fi
    [ $(( 8#$perm & 022 )) -eq 0 ] || return 1
    [ $(( 8#$perm )) -eq $(( 8#$exp_mode )) ] || return 1
    idx=$(( idx + 1 ))
  done <<EOF_L_STAT
$stat_out
EOF_L_STAT
  [ "$idx" -eq "${#stat_paths[@]}" ] || return 1

  if ! command -v sha256sum >/dev/null 2>&1; then
    _l_err "missing sha256sum; cannot verify release integrity"
    return 6
  fi

  # Single-process batch check (compatible with GNU coreutils and BusyBox sha256sum)
  if ! ( cd -- "$rel_dir" && sha256sum -c manifest.sha256 >/dev/null 2>&1 ); then
    return 1
  fi
  return 0
}

# Detect whether any deploy-triggering environment variable is set (tri-state safe)
_l_has_env_deploy_intent() {
  local _lk _li=1 _lp _lu
  for _lk in vlpt xhpt xhypt vxpt vwpt xvcdnpt xvargopt \
             xdns xicmp xdrive shypt tupt anpt arpt sspt \
             vmpt sopt naive mierupt mierurange \
             cdnym argo agn agk warp secp securl ipv cert sub systune; do
    if [ -n "${!_lk+x}" ]; then
      return 0
    fi
  done
  while [ "$_li" -le 16 ]; do
    _lp="secp${_li}"
    _lu="securl${_li}"
    if [ -n "${!_lp+x}" ] || [ -n "${!_lu+x}" ]; then
      return 0
    fi
    _li=$(( _li + 1 ))
  done
  return 1
}

_l_is_tty() {
  [ -t 0 ] && [ -t 1 ]
}

_l_warn() {
  printf '[WARN] agsbx launcher: %s\n' "$*" >&2
}

_l_write_current_kv_atomic() {
  local rel_id="${1:-}"
  local ver_str="${2:-}"
  local prev_rel="${3:-}"
  local now_utc tmp_kv

  now_utc=$(LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) || now_utc='1970-01-01T00:00:00Z'
  tmp_kv=$(mktemp "${_L_APP_DIR}/.current.kv.XXXXXX") || return 1
  if ! chmod 0600 -- "$tmp_kv"; then
    rm -f -- "$tmp_kv"
    return 1
  fi
  {
    printf '# AIRGOSBX_KV_V1 schema=app_current version=1\n'
    printf 'contract_version=2.0.0\n'
    printf 'launcher_compat=%s\n' "$_L_LAUNCHER_COMPAT"
    if [ -n "$prev_rel" ] && [ "$prev_rel" != "$rel_id" ]; then
      printf 'previous_release_id=%s\n' "$prev_rel"
    fi
    printf 'release_id=%s\n' "$rel_id"
    printf 'updated_at=%s\n' "$now_utc"
    printf 'version=%s\n' "$ver_str"
  } > "$tmp_kv" || {
    rm -f -- "$tmp_kv"
    return 1
  }
  if ! mv -f -- "$tmp_kv" "$_L_CURRENT_KV"; then
    rm -f -- "$tmp_kv"
    return 1
  fi
  return 0
}

# Recover an interrupted app update (pending-switch.kv left behind by SIGKILL/crash; §7.2).
# Must ONLY be called when exclusive FD 8 lock is held!
_l_recover_pending_switch() {
  local from_id='' to_id='' from_dir='' sc_out='' from_ver=''

  if [ -L "$_L_PENDING_KV" ] || [ ! -f "$_L_PENDING_KV" ]; then
    _l_err "unsafe pending-switch marker: ${_L_PENDING_KV}"
    return 3
  fi

  from_id=$(_l_kv1_get "$_L_PENDING_KV" 'app_pending_switch' 'from_release_id') || {
    _l_err "corrupted pending-switch.kv (missing from_release_id); reinstall via dev2/install.sh"
    return 3
  }
  to_id=$(_l_kv1_get "$_L_PENDING_KV" 'app_pending_switch' 'to_release_id') || to_id='unknown'

  if ! _l_valid_release_id "$from_id"; then
    _l_err "invalid from_release_id in pending-switch.kv: ${from_id}"
    return 3
  fi

  from_dir="${_L_RELEASES_DIR}/${from_id}"
  if ! _l_verify_release_dir "$from_dir" 'yes'; then
    _l_err "cannot auto-rollback interrupted update: previous release ${from_id} failed integrity check"
    return 3
  fi

  sc_out=$(bash "${from_dir}/main.sh" __selfcheck 8>&- 9>&- 2>/dev/null) || {
    _l_err "cannot auto-rollback interrupted update: previous release ${from_id} failed __selfcheck"
    return 3
  }
  from_ver=$(printf '%s\n' "$sc_out" | LC_ALL=C awk '
    /^SELFCHECK_OK / {
      sub(/^.*version=/, "")
      sub(/ contract=.*$/, "")
      print
      exit
    }
  ')
  [ -n "$from_ver" ] || from_ver='v2.0.0 (261219)'

  if ! _l_write_current_kv_atomic "$from_id" "$from_ver" ''; then
    _l_err "failed restoring app/current.kv to ${from_id} during interrupted update recovery"
    return 5
  fi
  rm -f -- "$_L_PENDING_KV" || {
    _l_err "restored app/current.kv to ${from_id} but failed removing ${_L_PENDING_KV}"
    return 5
  }

  _l_warn "detected interrupted app update (${from_id} -> ${to_id}); automatically rolled back to verified ${from_id}"
  return 0
}

_l_main() {
  local cmd="${1:-}"
  local lock_mode='exclusive'
  local requires_root='yes'
  local rel_id prev_id compat rel_dir rc

  # Block direct external invocation of internal selfcheck mode
  if [ "$cmd" = '__selfcheck' ]; then
    _l_err "internal __selfcheck must be invoked directly on target release main.sh"
    return 2
  fi

  # Classify lock & root requirements BEFORE touching lock file (lockless early-exit)
  case "$cmd" in
    version|--version|-v|help|--help|-h|vars|cmds|schema)
      lock_mode='none'
      requires_root='no'
      ;;
    status|list|export|check)
      lock_mode='shared'
      requires_root='yes'
      ;;
    doctor)
      # Doctor reads under shared lock internally and upgrades only on confirmed fix
      lock_mode='none'
      requires_root='yes'
      ;;
    '')
      if _l_has_env_deploy_intent; then
        lock_mode='exclusive'
        requires_root='yes'
      elif _l_is_tty; then
        # Interactive TUI must never hold the operation lock while idle waiting for input
        lock_mode='none'
        requires_root='yes'
      else
        lock_mode='shared'
        requires_root='yes'
      fi
      ;;
    *)
      lock_mode='exclusive'
      requires_root='yes'
      ;;
  esac

  if [ "$requires_root" = 'yes' ] && [ "$(id -u)" -ne 0 ]; then
    _l_err "root privilege is required for this command (run as root)"
    return 6
  fi

  # Acquire operation lock when required (placed outside removable root)
  if [ "$lock_mode" = 'shared' ] || [ "$lock_mode" = 'exclusive' ]; then
    if ! command -v flock >/dev/null 2>&1; then
      _l_err "missing required host tool: flock"
      return 6
    fi
    if [ -L "$_L_LOCK_FILE" ] || [ -d "$_L_LOCK_FILE" ]; then
      _l_err "unsafe lock file path: ${_L_LOCK_FILE}"
      return 3
    fi
    if ! ( umask 077; : >> "$_L_LOCK_FILE" ) 2>/dev/null; then
      _l_err "cannot open lock file: ${_L_LOCK_FILE}"
      return 3
    fi
    exec 8>>"$_L_LOCK_FILE" || return 3
    if [ "$lock_mode" = 'shared' ]; then
      if ! flock -sn 8; then
        _l_err "another agsbx operation holds an exclusive lock; retry later"
        return 7
      fi
    else
      if ! flock -n 8; then
        _l_err "another agsbx operation is already running; retry later"
        return 7
      fi
    fi
  fi

  # Verify app directory first
  if ! _l_check_safe_node "$_L_APP_DIR" dir "$requires_root"; then
    _l_err "Airgosbx app directory missing or unsafe (${_L_APP_DIR}); reinstall via dev2/install.sh"
    return 3
  fi

  # Handle interrupted app update (pending-switch.kv left behind by crash/SIGKILL; §7.2)
  if [ -e "$_L_PENDING_KV" ] || [ -L "$_L_PENDING_KV" ]; then
    if [ "$lock_mode" = 'exclusive' ]; then
      rc=0
      _l_recover_pending_switch || rc=$?
      if [ "$rc" -ne 0 ]; then
        return "$rc"
      fi
    elif [ "$requires_root" = 'yes' ] && [ "$cmd" = 'doctor' ]; then
      if command -v flock >/dev/null 2>&1 \
        && [ ! -L "$_L_LOCK_FILE" ] && [ ! -d "$_L_LOCK_FILE" ] \
        && ( umask 077; : >> "$_L_LOCK_FILE" ) 2>/dev/null \
        && exec 8>>"$_L_LOCK_FILE"; then
        if flock -n 8; then
          rc=0
          _l_recover_pending_switch || rc=$?
          flock -u 8 2>/dev/null || true
          exec 8>&- || true
          if [ "$rc" -ne 0 ]; then
            return "$rc"
          fi
        else
          exec 8>&- || true
          _l_err "another agsbx update is currently running; retry later"
          return 7
        fi
      fi
    elif [ "$lock_mode" = 'shared' ]; then
      _l_warn "detected unfinished app update (${_L_PENDING_KV}); run 'agsbx update' or 'agsbx doctor' to auto-rollback"
    fi
  fi

  if ! _l_check_safe_node "$_L_CURRENT_KV" file "$requires_root"; then
    _l_err "Airgosbx app metadata missing or unsafe (${_L_CURRENT_KV}); reinstall via dev2/install.sh"
    return 3
  fi

  _l_read_current_kv "$_L_CURRENT_KV" || {
    _l_err "corrupted app/current.kv; cannot resolve release_id"
    return 3
  }
  rel_id="$_L_CUR_REL_ID"
  compat="$_L_CUR_COMPAT"
  prev_id="$_L_CUR_PREV_ID"

  if ! _l_valid_release_id "$rel_id"; then
    _l_err "invalid release_id in app/current.kv: ${rel_id}"
    return 3
  fi
  if [ "$compat" != "$_L_LAUNCHER_COMPAT" ]; then
    _l_err "launcher compatibility mismatch (launcher=${_L_LAUNCHER_COMPAT}, release=${compat})"
    return 3
  fi

  rel_dir="${_L_RELEASES_DIR}/${rel_id}"
  rc=0
  _l_verify_release_dir "$rel_dir" "$requires_root" || rc=$?
  if [ "$rc" -eq 6 ]; then
    return 6
  elif [ "$rc" -ne 0 ]; then
    _l_err "release ${rel_id} failed integrity check; refusing to execute corrupted modules"
    if [ -n "$prev_id" ] && _l_valid_release_id "$prev_id" && [ -d "${_L_RELEASES_DIR}/${prev_id}" ]; then
      _l_err "recovery hint: previous release ${prev_id} is present under ${_L_RELEASES_DIR}; run dev2/install.sh or restore app/current.kv"
    else
      _l_err "recovery hint: reinstall clean release bundle via dev2/install.sh (proxy state and configs are preserved)"
    fi
    _l_err "minimal CLI recovery after restoring app/: run 'agsbx doctor', 'agsbx tx status', or 'agsbx status'"
    return 3
  fi

  export AGSBX_LOCK_HELD="$lock_mode"
  export AGSBX_ACTIVE_RELEASE_ID="$rel_id"
  export AGSBX_INVOKED_VIA='launcher'
  export AGSBX_ROOT="$_L_ROOT"
  exec bash "${rel_dir}/main.sh" "$@"
}

_l_main "$@"
exit $?

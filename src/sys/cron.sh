# Airgosbx dev2 — L2 Managed Crontab Merger & Snapshot/Restore (#07, §7.2)
# Only creates/updates/removes lines tagged with `# AIRGOSBX_CRON_V2 id=<task_id>`.
# Preserves external user crontab entries byte-for-byte, fails closed on unreadable crontab,
# and rejects hardcoded `app/releases/` paths so schedules always invoke stable launcher.

[ -n "${_AGSBX_MOD_SYS_CRON_LOADED:-}" ] && return 0
_AGSBX_MOD_SYS_CRON_LOADED=1

AGSBX_CRON_READ_STATE='error'

agsbx_cron_valid_task_id() {
  local id="${1:-}"
  local re='^[a-z0-9][a-z0-9_.-]{0,63}$'
  if [[ "$id" =~ $re ]]; then
    return 0
  fi
  return 1
}

agsbx_cron_valid_schedule() {
  local sched="${1:-}"
  local f1 f2 f3 f4 f5 extra
  local re_field='^[A-Za-z0-9*/,-]+$'

  case "$sched" in
    @reboot|@yearly|@annually|@monthly|@weekly|@daily|@midnight|@hourly)
      return 0
      ;;
  esac

  IFS=' ' read -r f1 f2 f3 f4 f5 extra <<EOF_CRON_SCHED
$sched
EOF_CRON_SCHED
  if [ -z "$f5" ] || [ -n "$extra" ]; then
    return 1
  fi
  if [[ "$f1" =~ $re_field ]] && [[ "$f2" =~ $re_field ]] \
    && [[ "$f3" =~ $re_field ]] && [[ "$f4" =~ $re_field ]] && [[ "$f5" =~ $re_field ]]; then
    return 0
  fi
  return 1
}

agsbx_cron_valid_entry() {
  local task_id="${1:-}"
  local schedule="${2:-}"
  local cmd="${3:-}"
  local rc_ctrl

  agsbx_cron_valid_task_id "$task_id" || return 1
  [ -n "$schedule" ] && [ -n "$cmd" ] || return 1

  rc_ctrl=0
  agsbx_str_has_ctrl "$schedule" || rc_ctrl=$?
  [ "$rc_ctrl" -eq 1 ] || return 1

  rc_ctrl=0
  agsbx_str_has_ctrl "$cmd" || rc_ctrl=$?
  [ "$rc_ctrl" -eq 1 ] || return 1

  agsbx_cron_valid_schedule "$schedule" || return 1

  # Reject embedded marker injection or hardcoded versioned release paths (§7.2)
  case "$schedule" in
    *'# AIRGOSBX_CRON_V2'*) return 1 ;;
  esac
  case "$cmd" in
    *'# AIRGOSBX_CRON_V2'*|*'app/releases/'*)
      agsbx_log_err "cron command rejected (must invoke stable launcher, not app/releases/)"
      return 1
      ;;
  esac
  return 0
}

# Fail-closed crontab reader setting AGSBX_CRON_READ_STATE (present | absent | error).
# Returns: 0 on present/absent, 6 if crontab missing (D-3), 1 on unexpected read error.
agsbx_cron_read() {
  local dest="${1:-}"
  local err_file user msg

  AGSBX_CRON_READ_STATE='error'
  [ -n "$dest" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if ! agsbx_fs_is_safe_abs_path "$dest" || [ -L "$dest" ] || [ -d "$dest" ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if ! command -v crontab >/dev/null 2>&1; then
    agsbx_log_err "missing required host tool: crontab (D-3: install cron/cronie manually)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  err_file=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cron-err.XXXXXX") || return 1
  chmod 0600 -- "$err_file" || { rm -f -- "$err_file"; return 1; }

  if LC_ALL=C crontab -l > "$dest" 2> "$err_file" 8>&- 9>&-; then
    AGSBX_CRON_READ_STATE='present'
    rm -f -- "$err_file"
    return 0
  fi

  user=$(id -un 2>/dev/null) || { rm -f -- "$err_file"; return 1; }
  msg=$(cat -- "$err_file" 2>/dev/null) || msg=''
  rm -f -- "$err_file"

  if [ "$msg" = "no crontab for ${user}" ] \
    || [ "$msg" = "crontab: no crontab for ${user}" ] \
    || [ "$msg" = "crontab: can't open '${user}': No such file or directory" ] \
    || [ "$msg" = "crontab: can't open '/var/spool/cron/crontabs/${user}': No such file or directory" ] \
    || [ "$msg" = "crontab: can't open '/var/spool/cron/${user}': No such file or directory" ]; then
    : > "$dest" || return 1
    AGSBX_CRON_READ_STATE='absent'
    return 0
  fi

  agsbx_log_err "failed reading existing crontab (refusing to overwrite): ${msg:-unknown error}"
  return 1
}

# Pure stdin -> stdout filter: upserts one managed line while preserving all other lines verbatim (#07)
agsbx_cron_merge_upsert_stream() {
  local task_id="${1:-}"
  local schedule="${2:-}"
  local cmd="${3:-}"
  local marker line

  agsbx_cron_valid_entry "$task_id" "$schedule" "$cmd" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  marker="# AIRGOSBX_CRON_V2 id=${task_id}"

  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      *" ${marker}") continue ;;
    esac
    printf '%s\n' "$line"
  done
  printf '%s %s %s\n' "$schedule" "$cmd" "$marker"
  return 0
}

# Pure stdin -> stdout filter: removes either exact managed task_id or all dev2 managed lines ('all')
agsbx_cron_merge_remove_stream() {
  local target="${1:-}"
  local line

  if [ "$target" != 'all' ] && ! agsbx_cron_valid_task_id "$target"; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  while IFS= read -r line || [ -n "$line" ]; do
    if [ "$target" = 'all' ]; then
      case "$line" in
        *' # AIRGOSBX_CRON_V2 id='*) continue ;;
      esac
    else
      case "$line" in
        *" # AIRGOSBX_CRON_V2 id=${target}") continue ;;
      esac
    fi
    printf '%s\n' "$line"
  done
  return 0
}

# Split crontab file into managed lines vs external lines (for Stage 3 snapshot)
agsbx_cron_split_managed() {
  local src="${1:-}"
  local managed_out="${2:-}"
  local external_out="${3:-}"
  local line

  [ -f "$src" ] && [ ! -L "$src" ] && [ -r "$src" ] || return 1
  if [ -n "$managed_out" ]; then
    : > "$managed_out" || return 1
  fi
  if [ -n "$external_out" ]; then
    : > "$external_out" || return 1
  fi

  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      *' # AIRGOSBX_CRON_V2 id='*)
        if [ -n "$managed_out" ]; then
          printf '%s\n' "$line" >> "$managed_out" || return 1
        fi
        ;;
      *)
        if [ -n "$external_out" ]; then
          printf '%s\n' "$line" >> "$external_out" || return 1
        fi
        ;;
    esac
  done < "$src"
  return 0
}

# Atomically install merged crontab entry for task_id
agsbx_cron_upsert() {
  local task_id="${1:-}"
  local schedule="${2:-}"
  local cmd="${3:-}"
  local before after rc=0

  agsbx_cron_valid_entry "$task_id" "$schedule" "$cmd" || return "${AGSBX_EXIT_INPUT_ERR:-2}"

  before=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cron-pre.XXXXXX") || return 1
  after=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cron-post.XXXXXX") || { rm -f -- "$before"; return 1; }
  chmod 0600 -- "$before" "$after" || { rm -f -- "$before" "$after"; return 1; }

  agsbx_cron_read "$before" || rc=$?
  if [ "$rc" -ne 0 ]; then
    rm -f -- "$before" "$after"
    return "$rc"
  fi

  if ! agsbx_cron_merge_upsert_stream "$task_id" "$schedule" "$cmd" < "$before" > "$after"; then
    rm -f -- "$before" "$after"
    return 1
  fi

  if ! LC_ALL=C crontab "$after" >/dev/null 2>&1 8>&- 9>&-; then
    agsbx_log_err "failed installing updated crontab for task: ${task_id}"
    rm -f -- "$before" "$after"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  rm -f -- "$before" "$after"
  return 0
}

# Remove one managed task_id or all dev2 managed lines ('all'), preserving external entries untouched
agsbx_cron_remove() {
  local target="${1:-}"
  local before after rc=0

  if [ "$target" != 'all' ] && ! agsbx_cron_valid_task_id "$target"; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  before=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cron-pre.XXXXXX") || return 1
  after=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cron-post.XXXXXX") || { rm -f -- "$before"; return 1; }
  chmod 0600 -- "$before" "$after" || { rm -f -- "$before" "$after"; return 1; }

  agsbx_cron_read "$before" || rc=$?
  if [ "$rc" -ne 0 ]; then
    rm -f -- "$before" "$after"
    return "$rc"
  fi

  if [ "$AGSBX_CRON_READ_STATE" = 'absent' ]; then
    rm -f -- "$before" "$after"
    return 0
  fi

  if ! agsbx_cron_merge_remove_stream "$target" < "$before" > "$after"; then
    rm -f -- "$before" "$after"
    return 1
  fi

  if ! cmp -s -- "$before" "$after"; then
    if ! LC_ALL=C crontab "$after" >/dev/null 2>&1 8>&- 9>&-; then
      agsbx_log_err "failed installing pruned crontab"
      rm -f -- "$before" "$after"
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
    fi
  fi

  rm -f -- "$before" "$after"
  return 0
}

# Snapshot ONLY Airgosbx-managed lines so rollback merges with any concurrent external edits (#07)
agsbx_cron_snapshot() {
  local dest_managed="${1:-}"
  local before tmp_managed rc=0

  [ -n "$dest_managed" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if ! agsbx_fs_is_safe_abs_path "$dest_managed" || [ -L "$dest_managed" ] || [ -d "$dest_managed" ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  before=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cron-snap.XXXXXX") || return 1
  tmp_managed=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cron-mng.XXXXXX") || { rm -f -- "$before"; return 1; }
  chmod 0600 -- "$before" "$tmp_managed" || { rm -f -- "$before" "$tmp_managed"; return 1; }

  agsbx_cron_read "$before" || rc=$?
  if [ "$rc" -ne 0 ]; then
    rm -f -- "$before" "$tmp_managed"
    return "$rc"
  fi

  if ! agsbx_cron_split_managed "$before" "$tmp_managed" ''; then
    rm -f -- "$before" "$tmp_managed"
    return 1
  fi

  if ! agsbx_fs_atomic_write_file "$dest_managed" 0600 < "$tmp_managed"; then
    rm -f -- "$before" "$tmp_managed"
    return 1
  fi

  rm -f -- "$before" "$tmp_managed"
  return 0
}

# Rollback helper: merges saved managed lines back onto CURRENT live external crontab (#07)
agsbx_cron_restore_merged() {
  local saved_managed="${1:-}"
  local current merged line rc=0

  if [ ! -f "$saved_managed" ] || [ -L "$saved_managed" ] || [ ! -r "$saved_managed" ]; then
    agsbx_log_err "missing or unsafe managed cron snapshot: ${saved_managed}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  current=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cron-cur.XXXXXX") || return 1
  merged=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cron-mrg.XXXXXX") || { rm -f -- "$current"; return 1; }
  chmod 0600 -- "$current" "$merged" || { rm -f -- "$current" "$merged"; return 1; }

  agsbx_cron_read "$current" || rc=$?
  if [ "$rc" -ne 0 ]; then
    rm -f -- "$current" "$merged"
    return "$rc"
  fi

  if ! agsbx_cron_merge_remove_stream all < "$current" > "$merged"; then
    rm -f -- "$current" "$merged"
    return 1
  fi

  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    case "$line" in
      *' # AIRGOSBX_CRON_V2 id='*)
        case "$line" in
          *'app/releases/'*)
            agsbx_log_err "refusing managed cron snapshot line referencing app/releases/"
            rm -f -- "$current" "$merged"
            return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
            ;;
        esac
        printf '%s\n' "$line" >> "$merged" || { rm -f -- "$current" "$merged"; return 1; }
        ;;
      *)
        agsbx_log_err "refusing corrupted line in managed cron snapshot"
        rm -f -- "$current" "$merged"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        ;;
    esac
  done < "$saved_managed"

  # Avoid creating an empty crontab if user originally had none and snapshot has zero entries
  if [ "$AGSBX_CRON_READ_STATE" = 'absent' ] && [ ! -s "$merged" ]; then
    rm -f -- "$current" "$merged"
    return 0
  fi

  if ! cmp -s -- "$current" "$merged"; then
    if ! LC_ALL=C crontab "$merged" >/dev/null 2>&1 8>&- 9>&-; then
      agsbx_log_err "failed restoring merged crontab"
      rm -f -- "$current" "$merged"
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
    fi
  fi

  rm -f -- "$current" "$merged"
  return 0
}

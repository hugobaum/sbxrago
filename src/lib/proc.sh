# Airgosbx dev2 — L1 Process, /proc & Portable Timeout Primitives (redline #09/#42/#50)

[ -n "${_AGSBX_MOD_LIB_PROC_LOADED:-}" ] && return 0
_AGSBX_MOD_LIB_PROC_LOADED=1

_AGSBX_TIMEOUT_STYLE=''

# Lazy-probe available timeout CLI syntax once (no hardcoded timeout -k in callers)
agsbx_proc_timeout_probe() {
  if [ -n "$_AGSBX_TIMEOUT_STYLE" ]; then
    if [ "$_AGSBX_TIMEOUT_STYLE" != 'none' ]; then
      return 0
    fi
    return 1
  fi
  if ! command -v timeout >/dev/null 2>&1; then
    _AGSBX_TIMEOUT_STYLE='none'
    return 1
  fi
  if timeout -k 1 1 true >/dev/null 2>&1; then
    _AGSBX_TIMEOUT_STYLE='gnu_k'
  elif timeout 1 true >/dev/null 2>&1; then
    _AGSBX_TIMEOUT_STYLE='posix'
  elif timeout -t 1 true >/dev/null 2>&1; then
    _AGSBX_TIMEOUT_STYLE='busybox_t'
  else
    _AGSBX_TIMEOUT_STYLE='none'
    return 1
  fi
  return 0
}

agsbx_proc_run_timeout() {
  local secs="${1:-}"
  local re_pos='^[1-9][0-9]*$'
  shift || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if ! [[ "$secs" =~ $re_pos ]] || [ "$#" -lt 1 ]; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  if ! agsbx_proc_timeout_probe; then
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  case "$_AGSBX_TIMEOUT_STYLE" in
    gnu_k)     timeout -k 3 "$secs" "$@" ;;
    posix)     timeout "$secs" "$@" ;;
    busybox_t) timeout -t "$secs" "$@" ;;
    *)         return "${AGSBX_EXIT_PLATFORM_ERR:-6}" ;;
  esac
}

agsbx_proc_valid_pid() {
  local pid="${1:-}"
  local re='^[1-9][0-9]*$'
  [[ "$pid" =~ $re ]]
}

# Resolve per-PID proc directory into $2 without subshell: honor mocked ${AGSBX_SYS_PROC_ROOT}/${pid}
# when present, otherwise fall back to live /proc/${pid}.
_agsbx_proc_pid_dir_into() {
  local _pp_pid="${1:-}"
  local _pp_root="${AGSBX_SYS_PROC_ROOT:-/proc}"
  if [ "$_pp_root" != '/proc' ] && [ -d "${_pp_root}/${_pp_pid}" ]; then
    printf -v "$2" '%s/%s' "$_pp_root" "$_pp_pid"
  else
    printf -v "$2" '/proc/%s' "$_pp_pid"
  fi
}

_agsbx_proc_pid_dir() {
  local _pp_dir=''
  _agsbx_proc_pid_dir_into "${1:-}" _pp_dir
  printf '%s\n' "$_pp_dir"
}

# Returns 0 if PID exists and is not a zombie/dead process
agsbx_proc_is_alive() {
  local pid="${1:-}"
  local proc_root="${AGSBX_SYS_PROC_ROOT:-/proc}"
  local pdir='' stat_line after_comm state_char
  agsbx_proc_valid_pid "$pid" || return 1
  if [ "$proc_root" != '/proc' ] && [ -d "${proc_root}/${pid}" ]; then
    pdir="${proc_root}/${pid}"
  else
    kill -0 "$pid" 2>/dev/null || return 1
    pdir="/proc/${pid}"
  fi
  if [ -r "${pdir}/stat" ]; then
    IFS= read -r stat_line < "${pdir}/stat" || return 1
    after_comm="${stat_line##*) }"
    state_char="${after_comm%% *}"
    case "$state_char" in
      Z|X|x) return 1 ;;
    esac
  fi
  return 0
}

# Reads Linux /proc/<pid>/stat field 22 (starttime) immune to spaces/parens in comm
agsbx_proc_read_starttime() {
  local pid="${1:-}"
  local pdir='' stat_line after_comm
  local f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 f16 f17 f18 f19 f20 f21 f22 rest
  local re_num='^[0-9]+$'

  agsbx_proc_valid_pid "$pid" || return 1
  _agsbx_proc_pid_dir_into "$pid" pdir
  [ -r "${pdir}/stat" ] || return 1
  IFS= read -r stat_line < "${pdir}/stat" || return 1
  case "$stat_line" in
    *') '*) after_comm="${stat_line##*) }" ;;
    *) return 1 ;;
  esac
  IFS=' ' read -r f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 f16 f17 f18 f19 f20 f21 f22 rest <<EOF_PROC_STAT
$after_comm
EOF_PROC_STAT
  [[ "$f22" =~ $re_num ]] || return 1
  printf '%s\n' "$f22"
}

# Single-read /proc/<pid>/stat sample printing "<utime+stime> <starttime>" (zero forks; #50)
agsbx_proc_stat_sample() {
  local pid="${1:-}"
  local pdir='' stat_line after_comm
  local f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 f16 f17 f18 f19 f20 f21 f22 rest
  local re_num='^[0-9]+$'

  agsbx_proc_valid_pid "$pid" || return 1
  _agsbx_proc_pid_dir_into "$pid" pdir
  [ -r "${pdir}/stat" ] || return 1
  IFS= read -r stat_line < "${pdir}/stat" || return 1
  case "$stat_line" in
    *') '*) after_comm="${stat_line##*) }" ;;
    *) return 1 ;;
  esac
  IFS=' ' read -r f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 f16 f17 f18 f19 f20 f21 f22 rest <<EOF_PROC_SAMPLE
$after_comm
EOF_PROC_SAMPLE
  [[ "$f14" =~ $re_num ]] && [[ "$f15" =~ $re_num ]] && [[ "$f22" =~ $re_num ]] || return 1
  printf '%s %s\n' "$(( f14 + f15 ))" "$f22"
}

# Read process resident memory (VmRSS in KiB) from /proc/<pid>/status (pure Bash, zero forks)
agsbx_proc_read_rss_kb() {
  local pid="${1:-}"
  local pdir='' key='' val='' rest='' rss=''
  local re_num='^[0-9]+$'
  agsbx_proc_valid_pid "$pid" || return 1
  _agsbx_proc_pid_dir_into "$pid" pdir
  [ -r "${pdir}/status" ] || return 1
  while IFS=$' \t' read -r key val rest; do
    if [ "$key" = 'VmRSS:' ]; then
      rss="$val"
      break
    fi
  done < "${pdir}/status"
  [[ "$rss" =~ $re_num ]] || return 1
  printf '%s\n' "$rss"
}

agsbx_proc_read_exe() {
  local pid="${1:-}"
  local pdir='' target
  agsbx_proc_valid_pid "$pid" || return 1
  _agsbx_proc_pid_dir_into "$pid" pdir
  [ -L "${pdir}/exe" ] || return 1
  target=$(readlink "${pdir}/exe" 2>/dev/null) || return 1
  printf '%s\n' "$target"
}

agsbx_proc_read_cmdline() {
  local pid="${1:-}"
  local pdir=''
  agsbx_proc_valid_pid "$pid" || return 1
  _agsbx_proc_pid_dir_into "$pid" pdir
  [ -r "${pdir}/cmdline" ] || return 1
  LC_ALL=C tr '\000' ' ' < "${pdir}/cmdline"
  printf '\n'
}

# Explicit PID-list wait (redline #09: NEVER use bare `wait` or `wait -n`)
agsbx_proc_wait_pids() {
  local pid=''
  for pid in "$@"; do
    agsbx_proc_valid_pid "$pid" || continue
    wait "$pid" 2>/dev/null || true
  done
  return 0
}

# Explicit single-PID exit wait with bounded seconds (never bare `wait`)
agsbx_proc_wait_gone() {
  local pid="${1:-}"
  local max_tenths="${2:-50}"
  local i=0
  agsbx_proc_valid_pid "$pid" || return 1
  while [ "$i" -lt "$max_tenths" ]; do
    if ! agsbx_proc_is_alive "$pid"; then
      return 0
    fi
    sleep 0.1 2>/dev/null || sleep 1
    i=$(( i + 1 ))
  done
  ! agsbx_proc_is_alive "$pid"
}

# Spawn background daemon with lock FDs (8, 9) closed and exact PID capture (#09)
# Uses in-place `exec` inside subshell with SIGHUP ignored: avoids setsid double-fork PID loss.
agsbx_proc_spawn_detached() {
  local pid_file="${1:-}"
  local log_file="${2:-}"
  local child_pid start_time
  shift 2 || return 1
  [ "$#" -ge 1 ] || return 1
  agsbx_fs_is_safe_abs_path "$pid_file" || return 1
  agsbx_fs_is_safe_abs_path "$log_file" || return 1
  case "$log_file" in */) return 1 ;; esac
  [ ! -L "$log_file" ] && [ ! -d "$log_file" ] || return 1

  (
    trap '' HUP
    exec "$@"
  ) </dev/null >>"$log_file" 2>&1 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- &
  child_pid=$!

  agsbx_proc_valid_pid "$child_pid" || return 1
  start_time=$(agsbx_proc_read_starttime "$child_pid" 2>/dev/null) || start_time=''
  if [ -n "$start_time" ]; then
    printf '%s %s\n' "$child_pid" "$start_time" | agsbx_fs_atomic_write_file "$pid_file" 0600 || return 1
  else
    printf '%s\n' "$child_pid" | agsbx_fs_atomic_write_file "$pid_file" 0600 || return 1
  fi
  printf '%s\n' "$child_pid"
}

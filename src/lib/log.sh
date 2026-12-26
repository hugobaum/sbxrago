# Airgosbx dev2 — L1 Structured Logging & Redaction (no service/network calls)

[ -n "${_AGSBX_MOD_LIB_LOG_LOADED:-}" ] && return 0
_AGSBX_MOD_LIB_LOG_LOADED=1

agsbx_tty_supports_color() {
  local fd="${1:-1}"
  [ -z "${NO_COLOR:-}" ] || return 1
  [ "${TERM:-dumb}" != 'dumb' ] || return 1
  case "$fd" in
    1) [ -t 1 ] ;;
    2) [ -t 2 ] ;;
    *) return 1 ;;
  esac
}

# Human-readable terminal presentation mode: enabled on interactive TTY stdout
# (or explicit AGSBX_UI_HUMAN=1); disabled automatically on pipes/files/CI.
agsbx_ui_is_human() {
  case "${AGSBX_UI_HUMAN:-}" in
    1|y|yes|true) return 0 ;;
    0|n|no|false) return 1 ;;
  esac
  [ -t 1 ] && [ "${TERM:-dumb}" != 'dumb' ]
}

agsbx_log_info() {
  if agsbx_tty_supports_color 1; then
    printf '  \033[36m*\033[0m %s\n' "$*"
  else
    printf '* %s\n' "$*"
  fi
}

agsbx_log_ok() {
  if agsbx_tty_supports_color 1; then
    printf '  \033[32m✓\033[0m %s\n' "$*"
  else
    printf '✓ %s\n' "$*"
  fi
}

_agsbx_ui_wait_yield_line() {
  [ "${_AGSBX_UI_WAIT_ACTIVE:-0}" -eq 1 ] || return 0
  agsbx_ui_progress_enabled || return 0
  if agsbx_tty_supports_color 2; then
    printf '\r\033[K' >&2
  else
    printf '\n' >&2
  fi
  _AGSBX_UI_WAIT_LAST_SEC=-1
  return 0
}

agsbx_log_warn() {
  _agsbx_ui_wait_yield_line
  if agsbx_tty_supports_color 2; then
    printf '  \033[33m!\033[0m %s\n' "$*" >&2
  else
    printf '! %s\n' "$*" >&2
  fi
}

agsbx_log_err() {
  _agsbx_ui_wait_yield_line
  if agsbx_tty_supports_color 2; then
    printf '  \033[31m✗\033[0m %s\n' "$*" >&2
  else
    printf '✗ %s\n' "$*" >&2
  fi
}

# Dual-mode helpers: natural Chinese on human TTY, exact canonical plain message in CI/pipes/Bats.
agsbx_log_info_dual() {
  if agsbx_ui_is_human; then
    agsbx_log_info "${1:-}"
  else
    agsbx_log_info "${2:-${1:-}}"
  fi
}

agsbx_log_ok_dual() {
  if agsbx_ui_is_human; then
    agsbx_log_ok "${1:-}"
  else
    agsbx_log_ok "${2:-${1:-}}"
  fi
}

agsbx_log_warn_dual() {
  if agsbx_ui_progress_enabled; then
    agsbx_log_warn "${1:-}"
  else
    agsbx_log_warn "${2:-${1:-}}"
  fi
}

agsbx_log_err_dual() {
  if agsbx_ui_progress_enabled; then
    agsbx_log_err "${1:-}"
  else
    agsbx_log_err "${2:-${1:-}}"
  fi
}

agsbx_log_debug() {
  [ "${AGSBX_DEBUG:-0}" = '1' ] || return 0
  printf '[DEBUG] %s\n' "$*" >&2
}

# Interactive live progress on stderr (FD 2): strictly disabled in pipes/CI/Bats
# and never pollutes stdout captures (`var=$(func ...)`). Always returns 0.
agsbx_ui_progress_enabled() {
  case "${AGSBX_UI_HUMAN:-}" in
    0|n|no|false) return 1 ;;
  esac
  [ -t 2 ] && [ "${TERM:-dumb}" != 'dumb' ]
}

agsbx_ui_step() {
  if agsbx_ui_progress_enabled; then
    _agsbx_ui_wait_yield_line
    if agsbx_tty_supports_color 2; then
      printf '\n  \033[1;36m#\033[0m \033[1m%s\033[0m\n' "$*" >&2
    else
      printf '\n  # %s\n' "$*" >&2
    fi
  fi
  return 0
}

agsbx_ui_step_section() {
  if agsbx_ui_progress_enabled; then
    _agsbx_ui_wait_yield_line
    if agsbx_tty_supports_color 2; then
      printf '\n  \033[36m── %s ──\033[0m\n' "$*" >&2
    else
      printf '\n  -- %s --\n' "$*" >&2
    fi
  fi
  return 0
}

agsbx_ui_step_ok() {
  if agsbx_ui_progress_enabled; then
    _agsbx_ui_wait_yield_line
    if agsbx_tty_supports_color 2; then
      printf '  \033[32m✓\033[0m %s\n' "$*" >&2
    else
      printf '  ✓ %s\n' "$*" >&2
    fi
  fi
  return 0
}

agsbx_ui_step_note() {
  if agsbx_ui_progress_enabled; then
    _agsbx_ui_wait_yield_line
    if agsbx_tty_supports_color 2; then
      printf '  \033[36m-\033[0m %s\n' "$*" >&2
    else
      printf '  - %s\n' "$*" >&2
    fi
  fi
  return 0
}

agsbx_ui_step_warn() {
  if agsbx_ui_progress_enabled; then
    _agsbx_ui_wait_yield_line
    if agsbx_tty_supports_color 2; then
      printf '  \033[33m!\033[0m %s\n' "$*" >&2
    else
      printf '  ! %s\n' "$*" >&2
    fi
  fi
  return 0
}

agsbx_ui_step_err() {
  if agsbx_ui_progress_enabled; then
    _agsbx_ui_wait_yield_line
    if agsbx_tty_supports_color 2; then
      printf '  \033[31m✗\033[0m %s\n' "$*" >&2
    else
      printf '  ✗ %s\n' "$*" >&2
    fi
  fi
  return 0
}

# --- Anti-Freeze Live Waiting Primitives (FD 2 stderr only; strict no-op in CI/pipes/Bats) ---
_AGSBX_UI_WAIT_ACTIVE=0
_AGSBX_UI_WAIT_MSG=''
_AGSBX_UI_WAIT_T0=0
_AGSBX_UI_WAIT_LAST_SEC=-1
_AGSBX_UI_WAIT_MAX_SEC=0

agsbx_ui_wait_start() {
  local msg="${1:-請稍候}"
  local max_sec="${2:-0}"
  agsbx_ui_progress_enabled || return 0
  _AGSBX_UI_WAIT_ACTIVE=1
  _AGSBX_UI_WAIT_MSG="$msg"
  _AGSBX_UI_WAIT_T0="${SECONDS:-0}"
  _AGSBX_UI_WAIT_LAST_SEC=0
  case "$max_sec" in
    ''|*[!0-9]*) max_sec=0 ;;
  esac
  _AGSBX_UI_WAIT_MAX_SEC="$max_sec"

  if agsbx_tty_supports_color 2; then
    if [ "$max_sec" -gt 0 ]; then
      printf '  \033[36m-\033[0m %s  \033[2m(0s / %ss)\033[0m' "$msg" "$max_sec" >&2
    else
      printf '  \033[36m-\033[0m %s  \033[2m(0s)\033[0m' "$msg" >&2
    fi
  else
    printf '  - %s' "$msg" >&2
  fi
  return 0
}

agsbx_ui_wait_tick() {
  local max_sec="${1:-${_AGSBX_UI_WAIT_MAX_SEC:-0}}"
  local elapsed=0 spin_idx=0 spin_ch='|'
  [ "${_AGSBX_UI_WAIT_ACTIVE:-0}" -eq 1 ] || return 0
  agsbx_ui_progress_enabled || return 0

  elapsed=$(( ${SECONDS:-0} - ${_AGSBX_UI_WAIT_T0:-0} ))
  [ "$elapsed" -ge 0 ] || elapsed=0
  if [ "$elapsed" -le "${_AGSBX_UI_WAIT_LAST_SEC:--1}" ]; then
    return 0
  fi
  _AGSBX_UI_WAIT_LAST_SEC="$elapsed"

  if agsbx_tty_supports_color 2; then
    spin_idx=$(( elapsed % 4 ))
    case "$spin_idx" in
      0) spin_ch='|' ;;
      1) spin_ch='/' ;;
      2) spin_ch='-' ;;
      *) spin_ch='\' ;;
    esac
    if [ "$max_sec" -gt 0 ]; then
      printf '\r\033[K  \033[36m%s\033[0m %s  \033[2m(%ss / %ss)\033[0m' "$spin_ch" "$_AGSBX_UI_WAIT_MSG" "$elapsed" "$max_sec" >&2
    else
      printf '\r\033[K  \033[36m%s\033[0m %s  \033[2m(%ss)\033[0m' "$spin_ch" "$_AGSBX_UI_WAIT_MSG" "$elapsed" >&2
    fi
  else
    printf '.' >&2
  fi
  return 0
}

# Finish an active live wait line cleanly.
# Args: $1=ok|fail|warn|clear, $2=optional result message
agsbx_ui_wait_end() {
  local kind="${1:-clear}"
  local msg="${2:-}"
  local elapsed=0
  [ "${_AGSBX_UI_WAIT_ACTIVE:-0}" -eq 1 ] || return 0
  _AGSBX_UI_WAIT_ACTIVE=0
  agsbx_ui_progress_enabled || return 0

  elapsed=$(( ${SECONDS:-0} - ${_AGSBX_UI_WAIT_T0:-0} ))
  [ "$elapsed" -ge 0 ] || elapsed=0

  if agsbx_tty_supports_color 2; then
    printf '\r\033[K' >&2
    case "$kind" in
      ok)   printf '  \033[32m✓\033[0m %s \033[2m(%ss)\033[0m\n' "${msg:-${_AGSBX_UI_WAIT_MSG}}" "$elapsed" >&2 ;;
      warn) printf '  \033[33m!\033[0m %s \033[2m(%ss)\033[0m\n' "${msg:-${_AGSBX_UI_WAIT_MSG}}" "$elapsed" >&2 ;;
      fail) printf '  \033[31m✗\033[0m %s \033[2m(%ss)\033[0m\n' "${msg:-${_AGSBX_UI_WAIT_MSG}}" "$elapsed" >&2 ;;
      *)    ;;
    esac
  else
    case "$kind" in
      ok)   printf ' [完成 %ss]%s\n' "$elapsed" "${msg:+ ${msg}}" >&2 ;;
      warn) printf ' [提示 %ss]%s\n' "$elapsed" "${msg:+ ${msg}}" >&2 ;;
      fail) printf ' [失敗 %ss]%s\n' "$elapsed" "${msg:+ ${msg}}" >&2 ;;
      *)    printf '\n' >&2 ;;
    esac
  fi
  _AGSBX_UI_WAIT_MSG=''
  _AGSBX_UI_WAIT_LAST_SEC=-1
  _AGSBX_UI_WAIT_MAX_SEC=0
  return 0
}

# Run a blocking external command with live stderr elapsed-time feedback on TTY.
# Never polls/backgrounds in non-TTY/CI; closes lock FDs (8>&- 9>&-); uses explicit `wait "$pid"` (#09);
# preserves caller INT/TERM traps (checks _AGSBX_TX_SIGNAL_CAUGHT).
# Args: $1=wait_msg, $2=timeout_secs(0=none), $3=log_file('-'=/dev/null), $4...=command+args
agsbx_ui_run_with_wait() {
  local wait_msg="${1:-請稍候}"
  local timeout_sec="${2:-0}"
  local log_target="${3:-/dev/null}"
  shift 3 || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  [ "$#" -ge 1 ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  [ "$log_target" != '-' ] || log_target='/dev/null'

  case "$timeout_sec" in
    ''|*[!0-9]*) timeout_sec=0 ;;
  esac

  if [ "$timeout_sec" -gt 0 ] && declare -F agsbx_proc_timeout_probe >/dev/null 2>&1; then
    agsbx_proc_timeout_probe || return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  if ! agsbx_ui_progress_enabled; then
    if [ "$timeout_sec" -gt 0 ]; then
      agsbx_proc_run_timeout "$timeout_sec" "$@" >"$log_target" 2>&1 8>&- 9>&-
      return $?
    fi
    "$@" >"$log_target" 2>&1 8>&- 9>&-
    return $?
  fi

  local child_pid='' rc=0 sig_rc=0
  agsbx_ui_wait_start "$wait_msg" "$timeout_sec"
  if [ "$timeout_sec" -gt 0 ]; then
    ( agsbx_proc_run_timeout "$timeout_sec" "$@" ) </dev/null >"$log_target" 2>&1 8>&- 9>&- &
  else
    ( "$@" ) </dev/null >"$log_target" 2>&1 8>&- 9>&- &
  fi
  child_pid=$!

  while kill -0 "$child_pid" 2>/dev/null; do
    if [ "${_AGSBX_TX_SIGNAL_CAUGHT:-0}" -ne 0 ]; then
      sig_rc="$_AGSBX_TX_SIGNAL_CAUGHT"
      kill -TERM "$child_pid" 2>/dev/null || true
      wait "$child_pid" 2>/dev/null || true
      agsbx_ui_wait_end fail '作業已中斷'
      return "$sig_rc"
    fi
    agsbx_ui_wait_tick "$timeout_sec"
    sleep 0.25 2>/dev/null || sleep 1
  done

  wait "$child_pid" || rc=$?
  agsbx_ui_wait_end clear
  return "$rc"
}

# --- Shared Human-First Terminal Layout Primitives (64-col safe, CJK display-width aligned) ---

agsbx_ui_hr() {
  if agsbx_tty_supports_color 1; then
    printf '\033[2;36m----------------------------------------------------------------\033[0m\n'
  else
    printf -- '----------------------------------------------------------------\n'
  fi
}

agsbx_ui_hr2() {
  if agsbx_tty_supports_color 1; then
    printf '\033[36m================================================================\033[0m\n'
  else
    printf -- '================================================================\n'
  fi
}

agsbx_ui_section() {
  local title="${1:-}" sub="${2:-}"
  printf '\n'
  agsbx_ui_hr2
  if agsbx_tty_supports_color 1; then
    if [ -n "$sub" ]; then
      printf '  \033[1m%s\033[0m  \033[2m%s\033[0m\n' "$title" "$sub"
    else
      printf '  \033[1m%s\033[0m\n' "$title"
    fi
  else
    if [ -n "$sub" ]; then
      printf '  %s  (%s)\n' "$title" "$sub"
    else
      printf '  %s\n' "$title"
    fi
  fi
  agsbx_ui_hr2
}

agsbx_ui_subsection() {
  local title="${1:-}"
  printf '\n'
  if agsbx_tty_supports_color 1; then
    printf '\033[36m── %s ──\033[0m\n' "$title"
  else
    printf -- '-- %s --\n' "$title"
  fi
}

agsbx_ui_vg() {
  local title="${1:-}"
  printf '\n'
  if agsbx_tty_supports_color 1; then
    printf '\033[1;32m%s\033[0m\n' "$title"
  else
    printf '%s\n' "$title"
  fi
}

agsbx_ui_vrow() {
  local key="${1:-}" desc="${2:-}" width="${3:-18}"
  if agsbx_tty_supports_color 1; then
    printf '  \033[33m%-*s\033[0m %s\n' "$width" "$key" "$desc"
  else
    printf '  %-*s %s\n' "$width" "$key" "$desc"
  fi
}

agsbx_ui_note() {
  if agsbx_tty_supports_color 1; then
    printf '  \033[36m-\033[0m %s\n' "$*"
  else
    printf '  - %s\n' "$*"
  fi
}

agsbx_ui_warn_line() {
  if agsbx_tty_supports_color 1; then
    printf '  \033[33m! %s\033[0m\n' "$*"
  else
    printf '  ! %s\n' "$*"
  fi
}

agsbx_ui_ok_line() {
  if agsbx_tty_supports_color 1; then
    printf '  \033[32m✓ %s\033[0m\n' "$*"
  else
    printf '  ✓ %s\n' "$*"
  fi
}

agsbx_ui_err_line() {
  if agsbx_tty_supports_color 1; then
    printf '  \033[31m✗ %s\033[0m\n' "$*"
  else
    printf '  ✗ %s\n' "$*"
  fi
}

agsbx_ui_node_title() {
  local title="${1:-}" meta="${2:-}"
  if agsbx_tty_supports_color 1; then
    if [ -n "$meta" ]; then
      printf '\033[1;36m▸ %s\033[0m  \033[2m%s\033[0m\n' "$title" "$meta"
    else
      printf '\033[1;36m▸ %s\033[0m\n' "$title"
    fi
  else
    if [ -n "$meta" ]; then
      printf '▸ %s  %s\n' "$title" "$meta"
    else
      printf '▸ %s\n' "$title"
    fi
  fi
}

# CJK display-width aligned key-value row (zero subshells, Bash 3.2 safe).
# Usage: agsbx_ui_kv_row "標籤：" "值" [width=16] [ansi_color_code='']
agsbx_ui_kv_row() {
  local label="${1:-}" value="${2:-}" width="${3:-16}" ccode="${4:-}"
  local ascii non_ascii_bytes display_width pad
  local LC_ALL=C
  ascii=${label//[! -~]/}
  non_ascii_bytes=$(( ${#label} - ${#ascii} ))
  display_width=$(( ${#ascii} + (non_ascii_bytes / 3) * 2 ))
  pad=$(( width - display_width ))
  [ "$pad" -ge 1 ] || pad=1
  if [ -n "$ccode" ] && agsbx_tty_supports_color 1; then
    printf '  %s%*s\033[%sm%s\033[0m\n' "$label" "$pad" '' "$ccode" "$value"
  else
    printf '  %s%*s%s\n' "$label" "$pad" '' "$value"
  fi
}

# Two-level CJK display-width aligned row (ported from main's kv_sub_row).
# Usage: agsbx_ui_kv_sub_row "主標籤" "子標籤" "值" [main_w=14] [sub_w=14] [ccode='']
agsbx_ui_kv_sub_row() {
  local main_l="${1:-}" sub_l="${2:-}" value="${3:-}" main_w="${4:-14}" sub_w="${5:-14}" ccode="${6:-}"
  local ascii non_ascii_bytes dw pad1 pad2
  local LC_ALL=C
  ascii=${main_l//[! -~]/}
  non_ascii_bytes=$(( ${#main_l} - ${#ascii} ))
  dw=$(( ${#ascii} + (non_ascii_bytes / 3) * 2 ))
  pad1=$(( main_w - dw ))
  [ "$pad1" -ge 1 ] || pad1=1

  ascii=${sub_l//[! -~]/}
  non_ascii_bytes=$(( ${#sub_l} - ${#ascii} ))
  dw=$(( ${#ascii} + (non_ascii_bytes / 3) * 2 ))
  pad2=$(( sub_w - dw ))
  [ "$pad2" -ge 1 ] || pad2=1

  if agsbx_tty_supports_color 1; then
    if [ -n "$ccode" ]; then
      printf '  %s%*s\033[2m%s\033[0m%*s\033[%sm%s\033[0m\n' "$main_l" "$pad1" '' "$sub_l" "$pad2" '' "$ccode" "$value"
    else
      printf '  %s%*s\033[2m%s\033[0m%*s%s\n' "$main_l" "$pad1" '' "$sub_l" "$pad2" '' "$value"
    fi
  else
    printf '  %s%*s%s%*s%s\n' "$main_l" "$pad1" '' "$sub_l" "$pad2" '' "$value"
  fi
}

# Startup CLI entry banner (ported from main's classic 64-col header; printed once on human TTY, never in TUI/CI).
agsbx_ui_print_cli_banner() {
  local ver="${1:-${AGSBX_VERSION:-v2.0.0 (261226)}}"
  [ "${AGSBX_INVOKED_VIA:-}" != 'tui' ] || return 0
  [ "${AGSBX_UI_BANNER_SHOWN:-0}" != '1' ] || return 0
  agsbx_ui_progress_enabled || return 0
  export AGSBX_UI_BANNER_SHOWN=1

  local c_c='' c_dc='' c_b='' c_g='' c_0=''
  if agsbx_tty_supports_color 2; then
    c_c=$'\033[36m'; c_dc=$'\033[2;36m'; c_b=$'\033[1m'; c_g=$'\033[32m'; c_0=$'\033[0m'
  fi
  printf '%s================================================================%s\n' "$c_c" "$c_0" >&2
  printf '  %sAirGoSBX 代理部署與維護工具%s\n' "$c_b" "$c_0" >&2
  printf '%s----------------------------------------------------------------%s\n' "$c_dc" "$c_0" >&2
  printf '  專案地址：  github.com/%s\n' "${AGSBX_REPO_SLUG:-hugobaum/sbxrago}" >&2
  printf '  參考來源：  yonggekkk/argosbx\n' >&2
  printf '  目前版本：  %s%s%s\n' "$c_g" "$ver" "$c_0" >&2
  printf '%s================================================================%s\n' "$c_c" "$c_0" >&2
  return 0
}

# Post-operation shortcut quick-reference card (ported & refined from main's showmode; human TTY only).
agsbx_ui_print_shortcuts() {
  local mode="${1:-deployed}"
  [ "${AGSBX_INVOKED_VIA:-}" != 'tui' ] || return 0
  agsbx_ui_is_human || return 0

  local c_y='' c_0=''
  if agsbx_tty_supports_color 1; then
    c_y=$'\033[33m'; c_0=$'\033[0m'
  fi

  agsbx_ui_subsection '核心命令速查'
  if [ "$mode" = 'uninstalled' ]; then
    agsbx_ui_kv_row '重新安裝：' "bash <(curl -fsSL ${AGSBX_DEV2_SCRIPT_URL:-https://raw.githubusercontent.com/hugobaum/sbxrago/hugobaum/dev2/dev2/install.sh})" 12
    agsbx_ui_kv_row '一鍵部署：' "vlpt=443 bash <(curl -fsSL ${AGSBX_DEV2_SCRIPT_URL:-https://raw.githubusercontent.com/hugobaum/sbxrago/hugobaum/dev2/dev2/install.sh}) install" 12
    agsbx_ui_hr
    printf '\n'
    return 0
  fi

  agsbx_ui_kv_row '互動選單：' "${c_y}agsbx${c_0}（無參數執行進入 TUI；傳入子命令或環境變數則直接執行）" 12
  agsbx_ui_kv_row '查看資訊：' 'agsbx list [full]（節點／訂閱） | agsbx status（資源／流量） | agsbx check [basic|local|full]（環境）' 12
  agsbx_ui_kv_row '重置維護：' '變數組 agsbx rep（事務重建） | agsbx cert [status|reload|rotate|rollback]（憑證維護）' 12
  agsbx_ui_kv_row '核心啟停：' 'agsbx start|stop|restart|reload [all|xray|sb|caddy|mita|cloudflared] | agsbx res（全部重啟）' 12
  agsbx_ui_kv_row '版本升級：' 'agsbx upx/ups/upm [版本]（升級） | agsbx downx/downs <版本>（降級） | agsbx update / upacme' 12
  agsbx_ui_kv_row '診斷卸載：' 'agsbx doctor（診斷修復） | agsbx tune（系統調優） | agsbx clear-deploy（清代理） | agsbx del（完整卸載）' 12
  agsbx_ui_kv_row '更多幫助：' "${c_y}agsbx cmds${c_0}（全部命令） | ${c_y}agsbx vars${c_0}（全部變數） | ${c_y}agsbx help${c_0}（完整說明）" 12
  agsbx_ui_note 'rep 事務重建預設保留受管 Caddy 在線不停服，失敗時自動回滾至原部署。'
  agsbx_ui_note '憑證異常或到期請執行 agsbx cert，無須為此卸載重裝。'
  agsbx_ui_hr
  printf '\n'
  return 0
}

# Render the 2 walking-cat rows positioned above the extended horizontal stroke of み.
# Args: $1=pos (1..50), $2=dir (1=right, -1=left), $3=frame (0|1)
agsbx_ui_print_cat_rows() {
  local pos="${1:-16}" dir="${2:-1}" frame="${3:-0}"
  local r1='' r2=''
  case "$pos" in ''|*[!0-9]*) pos=16 ;; esac
  if [ "$pos" -lt 1 ]; then
    pos=1
  elif [ "$pos" -gt 50 ]; then
    pos=50
  fi

  if [ "$dir" = '-1' ]; then
    r1=' /\_/\     '
    if [ "$frame" = '1' ]; then
      r2='( •.• )-~~ '
    else
      r2='( •.• )--~ '
    fi
  else
    r1='     /\_/\ '
    if [ "$frame" = '1' ]; then
      r2=' ~~-( •.• )'
    else
      r2=' ~--( •.• )'
    fi
  fi

  if agsbx_tty_supports_color 1; then
    printf '%*s\033[33m%s\033[0m\n' "$pos" '' "$r1"
    printf '%*s\033[33m%s\033[0m\n' "$pos" '' "$r2"
  else
    printf '%*s%s\n' "$pos" '' "$r1"
    printf '%*s%s\n' "$pos" '' "$r2"
  fi
}

# Render the upright pure-ASCII AirGoSBXみ brand banner (top bar of み extends leftward over Air).
# Args: $1=version_str(opt), $2=badge_text(opt), $3=badge_color(opt), $4=cat_pos(opt), $5=cat_dir(opt), $6=cat_frame(opt)
agsbx_ui_print_brand_banner() {
  local ver="${1:-${AGSBX_VERSION:-v2.0.0 (261226)}}"
  local badge="${2:-}"
  local bcolor="${3:-36}"
  local cpos="${4:-16}" cdir="${5:-1}" cframe="${6:-0}"
  local c_g='' c_c='' c_d='' c_b='' c_0=''

  if agsbx_tty_supports_color 1; then
    c_g=$'\033[32m'
    c_c=$'\033[36m'
    c_d=$'\033[2m'
    c_b=$'\033[1m'
    c_0=$'\033[0m'
  fi

  agsbx_ui_print_cat_rows "$cpos" "$cdir" "$cframe"
  printf '%s%s%s\n' "$c_c" ' ______________________________________________________________' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" '   ___   _         ____         ____   ____  __  __' "$c_c" '           /' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" '  / _ \ (_) _ __  / ___|  ___  / ___| | __ ) \ \/ /' "$c_c" '          /    /' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" ' | |_| || || '\''__|| |  _  / _ \ \___ \ |  _ \  \  / ' "$c_c" '    .----/----/--.' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" ' | | | || || |   | |_| || (_) | ___) || |_) | /  \ ' "$c_c" '   (    /    /    \' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" ' |_| |_||_||_|    \____| \___/ |____/ |____/ /_/\_\' "$c_c" '    \__/    /' "$c_0"

  if [ -n "$badge" ]; then
    if agsbx_tty_supports_color 1; then
      printf '\n  %sAirGoSBX%s  %s%s%s  %s|%s  \033[%sm%s\033[0m\n' \
        "$c_b" "$c_0" "$c_d" "$ver" "$c_0" "$c_d" "$c_0" "$bcolor" "$badge"
    else
      printf '\n  AirGoSBX  %s  [%s]\n' "$ver" "$badge"
    fi
  else
    printf '\n  %sAirGoSBX%s  %s%s%s\n' "$c_b" "$c_0" "$c_d" "$ver" "$c_0"
  fi
}

agsbx_redact_value() {
  local val="${1:-}"
  if [ -z "$val" ]; then
    printf '%s\n' '<empty>'
  else
    printf '%s\n' '<redacted>'
  fi
}

agsbx_redact_key_is_sensitive() {
  local key="${1:-}"
  local re_sec='^securl([1-9]|1[0-6])$'
  local re_prof='^(vl|xh|vx|vw|vm|hy|xvd|xva)_(fmpass|fmheader|xheaders64)$'
  case "$key" in
    agk|uuid|naivepass|mierupass|securl|obfs_pass|\
    CF_Token|CF_Key|zerossl_eab_kid|zerossl_eab_hmac|\
    sslcom_eab_kid|sslcom_eab_hmac|subid|subpass|\
    fmpass|fmheader|xheaders64)
      return 0
      ;;
  esac
  if [[ "$key" =~ $re_sec ]] || [[ "$key" =~ $re_prof ]]; then
    return 0
  fi
  return 1
}

_agsbx_redact_kv_pair_into() {
  local _rk_key="${1:-}"
  local _rk_val="${2:-}"
  if agsbx_redact_key_is_sensitive "$_rk_key"; then
    if [ -z "$_rk_val" ]; then
      printf -v "$3" '%s=<empty>' "$_rk_key"
    else
      printf -v "$3" '%s=<redacted>' "$_rk_key"
    fi
  else
    printf -v "$3" '%s=%s' "$_rk_key" "$_rk_val"
  fi
  return 0
}

agsbx_redact_kv_pair() {
  local _rk_out=''
  _agsbx_redact_kv_pair_into "${1:-}" "${2:-}" _rk_out
  printf '%s\n' "$_rk_out"
}

# Redact userinfo and query/fragment values from URLs before logging (stdin avoids argv leak & -v escape)
agsbx_redact_url() {
  local url="${1:-}"
  printf '%sx' "$url" | LC_ALL=C awk '
    {
      if (NR > 1) s = s "\n"
      s = s $0
    }
    END {
      s = substr(s, 1, length(s) - 1)
      p = index(s, "://")
      if (p == 0) {
        print "<redacted-url>"
        exit 0
      }
      scheme = substr(s, 1, p + 2)
      rest = substr(s, p + 3)

      frag = ""
      q = index(rest, "#")
      if (q > 0) {
        frag = "#<redacted>"
        rest = substr(rest, 1, q - 1)
      }

      query = ""
      q = index(rest, "?")
      if (q > 0) {
        query = "?<redacted>"
        rest = substr(rest, 1, q - 1)
      }

      slash = index(rest, "/")
      if (slash > 0) {
        auth = substr(rest, 1, slash - 1)
        path = substr(rest, slash)
      } else {
        auth = rest
        path = ""
      }

      at = index(auth, "@")
      if (at > 0) {
        while ((next_at = index(substr(auth, at + 1), "@")) > 0) {
          at += next_at
        }
        auth = "<redacted>@" substr(auth, at + 1)
      }

      print scheme auth path query frag
    }
  '
}

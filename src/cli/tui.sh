# Airgosbx dev2 — L6 Lightweight Pure-Bash Interactive Menu (lazy-loaded on bare TTY only; S5.4+)
# Design principles (locked D-7, Architecture §5.3, contracts/cli-schema.json):
# - Pure Bash printf/echo layout & upright pure-ASCII AirGoSBXみ banner with idle walking cat;
#   zero external terminal UI packages, zero terminfo calls, zero closed right box borders.
# - Unified Mole-inspired cursor navigation (↑/↓ + Enter + direct keys + explicit 0/B Back + Q Quit)
#   across Home AND every submenu so zero dead-end screens exist.
# - Primary Back key is B/0 (immune to high-RTT SSH splitting arrow escape sequences into Esc);
#   3-4 byte CSI sequences (PageUp/Ctrl+Arrow) are flushed safely without triggering numeric items.
# - Inside text prompts q/b/0 act strictly as literal text; secret prompts disable echo;
#   stty -g and cursor visibility are restored on EXIT/INT/TERM/HUP.
# - Holds ZERO operation lock while idle waiting for input; acquires brief shared lock for reads;
#   on confirm hands structured options (never concatenated shell strings) to fixed launcher/deploy
#   to re-verify release_id, takeover state, last_tx_id, and port ownership under exclusive lock (#6).

[ -n "${_AGSBX_MOD_CLI_TUI_LOADED:-}" ] && return 0
_AGSBX_MOD_CLI_TUI_LOADED=1

_AGSBX_TUI_SAVED_STTY=''
_AGSBX_TUI_ACTIVE=0
_AGSBX_TUI_ALT_SCREEN=0
_AGSBX_TUI_BASE_REL=''
_AGSBX_TUI_BASE_TX=''
_AGSBX_TUI_BASE_TAKEOVER=''
_AGSBX_TUI_BASE_PORTS_SIG=''

_AGSBX_TUI_CAT_POS=16
_AGSBX_TUI_CAT_DIR=1
_AGSBX_TUI_CAT_FRAME=0

_AGSBX_TUI_PREV_PROTOS=''
_AGSBX_TUI_PREV_CORES=''
_AGSBX_TUI_PREV_SUB='no'
_AGSBX_TUI_PREV_WARP=''
_AGSBX_TUI_PREV_CERT_SOURCE=''
_AGSBX_TUI_PREV_CERT_SNI=''
_AGSBX_TUI_PREV_SEC_SUMMARY=''
_AGSBX_TUI_PREV_FIXED_ARGO_DOM=''
_AGSBX_TUI_PREV_FIXED_ARGO_TGT=''

# --- 1. Terminal, ANSI, Safe Navigation, Walking-Cat Animation & Prompt Helpers ---

_agsbx_tui_is_interactive() {
  [ -t 0 ] && [ -t 1 ] && agsbx_tty_supports_color 1
}

_agsbx_tui_can_animate() {
  _agsbx_tui_is_interactive && [ "${BASH_VERSINFO[0]:-3}" -ge 4 ]
}

_agsbx_tui_hide_cursor() {
  if _agsbx_tui_is_interactive; then
    printf '\033[?25l'
  fi
  return 0
}

_agsbx_tui_show_cursor() {
  if agsbx_tty_supports_color 1; then
    printf '\033[?25h'
  fi
  return 0
}

_agsbx_tui_clear_screen() {
  if agsbx_tty_supports_color 1; then
    printf '\033[H\033[2J'
  else
    printf '\n----------------------------------------------------------------\n'
  fi
}

_agsbx_tui_restore_term() {
  if [ "$_AGSBX_TUI_ACTIVE" -eq 1 ]; then
    if [ "$_AGSBX_TUI_ALT_SCREEN" -eq 1 ]; then
      printf '\033[999;1H\n\033[?1049l'
      _AGSBX_TUI_ALT_SCREEN=0
    fi
    if [ -n "$_AGSBX_TUI_SAVED_STTY" ] && command -v stty >/dev/null 2>&1; then
      stty "$_AGSBX_TUI_SAVED_STTY" 2>/dev/null || stty sane 2>/dev/null || true
    fi
    _agsbx_tui_show_cursor
    _AGSBX_TUI_ACTIVE=0
  fi
  return 0
}

_agsbx_tui_enter_term() {
  if [ -t 0 ] && command -v stty >/dev/null 2>&1; then
    _AGSBX_TUI_SAVED_STTY=$(stty -g 2>/dev/null) || _AGSBX_TUI_SAVED_STTY=''
  fi
  if _agsbx_tui_is_interactive; then
    printf '\033[?1049h\033[H\033[2J'
    _AGSBX_TUI_ALT_SCREEN=1
  fi
  _AGSBX_TUI_ACTIVE=1
  trap '_agsbx_tui_restore_term' EXIT
  trap '_agsbx_tui_restore_term; exit 130' INT
  trap '_agsbx_tui_restore_term; exit 143' TERM
  trap '_agsbx_tui_restore_term; exit 129' HUP
}

# Advance cat position along the extended horizontal bar of み (cols 2..48) and redraw rows 1-2 in place
_agsbx_tui_tick_cat_inplace() {
  local next_pos r1 r2
  next_pos=$(( _AGSBX_TUI_CAT_POS + (_AGSBX_TUI_CAT_DIR * 2) ))
  if [ "$next_pos" -ge 48 ]; then
    next_pos=48
    _AGSBX_TUI_CAT_DIR=-1
  elif [ "$next_pos" -le 2 ]; then
    next_pos=2
    _AGSBX_TUI_CAT_DIR=1
  fi
  _AGSBX_TUI_CAT_POS="$next_pos"
  _AGSBX_TUI_CAT_FRAME=$(( _AGSBX_TUI_CAT_FRAME == 0 ? 1 : 0 ))

  if [ "$_AGSBX_TUI_CAT_DIR" = '-1' ]; then
    r1=' /\_/\     '
    if [ "$_AGSBX_TUI_CAT_FRAME" = '1' ]; then
      r2='( •.• )-~~ '
    else
      r2='( •.• )--~ '
    fi
  else
    r1='     /\_/\ '
    if [ "$_AGSBX_TUI_CAT_FRAME" = '1' ]; then
      r2=' ~~-( •.• )'
    else
      r2=' ~--( •.• )'
    fi
  fi

  printf '\0337\033[1;1H%*s\033[33m%s\033[0m\033[K\033[2;1H%*s\033[33m%s\033[0m\033[K\0338' \
    "$_AGSBX_TUI_CAT_POS" '' "$r1" "$_AGSBX_TUI_CAT_POS" '' "$r2"
}

# Non-subshell navigation key reader with optional idle timeout for walking-cat animation.
# Flushes trailing bytes of 3-4 byte CSI sequences so PageUp/Ctrl+Arrow never trigger menu items.
# Lone Esc maps to NOOP (never BACK) so high-RTT SSH split arrows cannot trigger accidental Back.
# Sets <out_var> to: UP | DOWN | ENTER | SPACE | BACK | QUIT | HELP | TIMEOUT | EOF | NOOP | CHAR:<c>
_agsbx_tui_read_nav_key_into() {
  local out_var="${1:-}"
  local allow_anim="${2:-0}"
  local ch='' s1='' s2='' extra='' rc=0 esc_timeout='1' flush_n=0 tok='NOOP'
  local re_var='^[A-Za-z_][A-Za-z0-9_]*$'
  [[ "$out_var" =~ $re_var ]] || return 1

  if [ "${BASH_VERSINFO[0]:-3}" -ge 4 ]; then
    esc_timeout='0.08'
  fi

  if [ "$allow_anim" = '1' ] && _agsbx_tui_can_animate; then
    IFS= read -rsn1 -t 0.35 ch || rc=$?
    if [ "$rc" -gt 128 ]; then
      printf -v "$out_var" '%s' 'TIMEOUT'
      return 0
    elif [ "$rc" -ne 0 ]; then
      printf -v "$out_var" '%s' 'EOF'
      return 0
    fi
  else
    IFS= read -rsn1 ch || rc=$?
    if [ "$rc" -ne 0 ]; then
      printf -v "$out_var" '%s' 'EOF'
      return 0
    fi
  fi

  if [ -z "$ch" ]; then
    tok='ENTER'
  elif [ "$ch" = ' ' ]; then
    tok='SPACE'
  elif [ "$ch" = $'\033' ]; then
    IFS= read -rsn1 -t "$esc_timeout" s1 || s1=''
    if [ "$s1" = '[' ] || [ "$s1" = 'O' ]; then
      IFS= read -rsn1 -t "$esc_timeout" s2 || s2=''
      case "$s2" in
        A) tok='UP' ;;
        B) tok='DOWN' ;;
        [0-9]|';')
          flush_n=0
          while [ "$flush_n" -lt 6 ]; do
            IFS= read -rsn1 -t "$esc_timeout" extra || break
            flush_n=$(( flush_n + 1 ))
            case "$extra" in
              '~'|[A-Za-z]) break ;;
            esac
          done
          tok='NOOP'
          ;;
        *) tok='NOOP' ;;
      esac
    else
      tok='NOOP'
    fi
  else
    case "$ch" in
      b|B|0) tok='BACK' ;;
      q|Q)   tok='QUIT' ;;
      '?')   tok='HELP' ;;
      *)     tok="CHAR:${ch}" ;;
    esac
  fi

  printf -v "$out_var" '%s' "$tok"
  return 0
}

# Wait for a real key while animating the cat on banner screens (zero flicker, zero idle lock)
_agsbx_tui_wait_nav_key_into() {
  local out_var="${1:-}"
  local allow_anim="${2:-0}"
  local _k=''
  _agsbx_tui_hide_cursor
  while :; do
    _agsbx_tui_read_nav_key_into _k "$allow_anim" || { printf -v "$out_var" '%s' 'EOF'; return 0; }
    if [ "$_k" = 'TIMEOUT' ]; then
      _agsbx_tui_tick_cat_inplace
      continue
    fi
    printf -v "$out_var" '%s' "$_k"
    return 0
  done
}

# Compatibility wrapper preserved for unit tests & direct callers
_agsbx_tui_read_nav_key() {
  local k=''
  _agsbx_tui_read_nav_key_into k 0
  printf '%s\n' "$k"
}

# Prompt normal line input (q/b/0 act strictly as literal text, never exit menu); returns 1 on EOF
_agsbx_tui_prompt_line() {
  local label="${1:-}"
  local out_var="${2:-}"
  local re_var='^[A-Za-z_][A-Za-z0-9_]*$'
  local val=''
  [[ "$out_var" =~ $re_var ]] || return 1
  if [ -n "$_AGSBX_TUI_SAVED_STTY" ] && command -v stty >/dev/null 2>&1; then
    stty "$_AGSBX_TUI_SAVED_STTY" 2>/dev/null || true
  fi
  _agsbx_tui_show_cursor
  if agsbx_tty_supports_color 1; then
    printf '  \033[36m▸\033[0m %s: ' "$label"
  else
    printf '%s: ' "$label"
  fi
  if ! IFS= read -r val; then
    printf '\n'
    return 1
  fi
  val="${val%$'\r'}"
  printf -v "$out_var" '%s' "$val"
  return 0
}

# Prompt secret line input with echo disabled; returns 1 on EOF
_agsbx_tui_prompt_secret() {
  local label="${1:-}"
  local out_var="${2:-}"
  local re_var='^[A-Za-z_][A-Za-z0-9_]*$'
  local val=''
  [[ "$out_var" =~ $re_var ]] || return 1
  if [ -n "$_AGSBX_TUI_SAVED_STTY" ] && command -v stty >/dev/null 2>&1; then
    stty "$_AGSBX_TUI_SAVED_STTY" 2>/dev/null || true
  fi
  _agsbx_tui_show_cursor
  if agsbx_tty_supports_color 1; then
    printf '  \033[33m▸\033[0m %s: ' "$label"
  else
    printf '%s: ' "$label"
  fi
  if ! IFS= read -r -s val; then
    printf '\n'
    return 1
  fi
  printf '\n'
  val="${val%$'\r'}"
  printf -v "$out_var" '%s' "$val"
  return 0
}

_agsbx_tui_pause() {
  local _dummy=''
  _agsbx_tui_hide_cursor
  if agsbx_tty_supports_color 1; then
    printf '\n  \033[2m按任意鍵返回...\033[0m'
  else
    printf '\n按任意鍵返回...'
  fi
  IFS= read -rsn1 _dummy || true
  printf '\n'
}

_agsbx_tui_state_badge() {
  local st='not_deployed'
  if declare -F agsbx_tx_classify_takeover_state >/dev/null 2>&1; then
    st=$(agsbx_tx_classify_takeover_state 2>/dev/null) || true
    case "$st" in
      pending_tx|pending_sub|corrupted_unknown) printf '待修復'; return 0 ;;
      ready_committed) printf '已部署'; return 0 ;;
      *) printf '僅裝管理工具'; return 0 ;;
    esac
  fi
  if [ -d "${AGSBX_DIR_TX:-}" ] && [ -n "$(ls -A -- "${AGSBX_DIR_TX}" 2>/dev/null)" ]; then
    printf '待修復'
  elif [ -f "${AGSBX_FILE_INSTALL_JSON:-}" ] && [ ! -L "${AGSBX_FILE_INSTALL_JSON:-}" ]; then
    printf '已部署'
  else
    printf '僅裝管理工具'
  fi
}

_agsbx_tui_badge_color() {
  case "${1:-}" in
    已部署) printf '1;32' ;;
    待修復) printf '1;31' ;;
    *)      printf '36' ;;
  esac
}

# Print Mole-inspired menu header: mode=banner (full AirGoSBXみ + walking cat) or mode=compact
_agsbx_tui_print_header() {
  local subtitle="${1:-}"
  local mode="${2:-compact}"
  local badge='' bcolor='36'
  badge=$(_agsbx_tui_state_badge)
  bcolor=$(_agsbx_tui_badge_color "$badge")

  _agsbx_tui_clear_screen
  if [ "$mode" = 'banner' ]; then
    agsbx_ui_print_brand_banner \
      "${AGSBX_VERSION:-v2.0.0 (261225.15)}" \
      "$badge" "$bcolor" \
      "$_AGSBX_TUI_CAT_POS" "$_AGSBX_TUI_CAT_DIR" "$_AGSBX_TUI_CAT_FRAME"
    if [ -n "$subtitle" ] && [ "$subtitle" != '主選單' ]; then
      if agsbx_tty_supports_color 1; then
        printf '  \033[36m▸ %s\033[0m\n' "$subtitle"
      else
        printf '  ▸ %s\n' "$subtitle"
      fi
    fi
    printf '\n'
  else
    if agsbx_tty_supports_color 1; then
      printf '  \033[1;32mAirGoSBX\033[1;36mみ\033[0m  \033[2m%s\033[0m  \033[%sm[%s]\033[0m\n' \
        "${AGSBX_VERSION:-v2.0.0 (261225.15)}" "$bcolor" "$badge"
      if [ -n "$subtitle" ]; then
        printf '  \033[1;36m%s\033[0m\n' "$subtitle"
      fi
    else
      printf '  AirGoSBXみ  %s  [%s]\n' "${AGSBX_VERSION:-v2.0.0 (261225.15)}" "$badge"
      if [ -n "$subtitle" ]; then
        printf '  %s\n' "$subtitle"
      fi
    fi
    agsbx_ui_hr
  fi
  return 0
}

# Mole-style selectable menu row with CJK display-width padding & full-row cyan highlight.
# Usage: _agsbx_tui_menu_row <cursor> <row_idx> <title> [desc] [title_width=24]
_agsbx_tui_menu_row() {
  local cur="${1:-0}" idx="${2:-1}" title="${3:-}" desc="${4:-}" width="${5:-24}"
  local is_sel=0 ascii non_ascii_bytes display_width pad
  local LC_ALL=C
  if [ "$cur" -eq "$idx" ]; then
    is_sel=1
  fi
  ascii=${title//[! -~]/}
  non_ascii_bytes=$(( ${#title} - ${#ascii} ))
  display_width=$(( ${#ascii} + (non_ascii_bytes / 3) * 2 ))
  pad=$(( width - display_width ))
  [ "$pad" -ge 2 ] || pad=2

  if [ "$is_sel" -eq 1 ]; then
    if agsbx_tty_supports_color 1; then
      if [ -n "$desc" ]; then
        printf '  \033[1;36m▸ %s%*s%s\033[0m\n' "$title" "$pad" '' "$desc"
      else
        printf '  \033[1;36m▸ %s\033[0m\n' "$title"
      fi
    else
      if [ -n "$desc" ]; then
        printf '  > %s%*s%s\n' "$title" "$pad" '' "$desc"
      else
        printf '  > %s\n' "$title"
      fi
    fi
  else
    if agsbx_tty_supports_color 1; then
      if [ -n "$desc" ]; then
        printf '    %s%*s\033[2m%s\033[0m\n' "$title" "$pad" '' "$desc"
      else
        printf '    %s\n' "$title"
      fi
    else
      if [ -n "$desc" ]; then
        printf '    %s%*s%s\n' "$title" "$pad" '' "$desc"
      else
        printf '    %s\n' "$title"
      fi
    fi
  fi
}

# Dim Mole-style footer bar using ASCII '|' only (never Unicode box vertical bar)
_agsbx_tui_footer() {
  local line="${1:-↑↓ 移動  |  Enter 確認  |  B/0 返回  |  Q 離開}"
  if agsbx_tty_supports_color 1; then
    printf '\n  \033[2m%s\033[0m\n' "$line"
  else
    printf '\n  %s\n' "$line"
  fi
}

# --- 2. Zero-Idle-Lock Concurrency Tokens, Draft Preload & Structured Handoff (#6) ---

_agsbx_tui_ports_signature() {
  local pf="${AGSBX_FILE_STATE_PORTS:-}"
  local line='' sig=''
  if [ ! -f "$pf" ] || [ -L "$pf" ] || [ ! -r "$pf" ]; then
    printf 'none\n'
    return 0
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ''|'#'*) continue ;;
    esac
    sig="${sig}${sig:+;}${line}"
  done < "$pf"
  printf '%s\n' "${sig:-empty}"
  return 0
}

_agsbx_tui_capture_tokens() {
  local own_lock=0 inst_rc=0 rel_val='source_tree' tx_val='none' to_val='not_deployed' psig='none'

  if ! agsbx_lock_is_held any; then
    if agsbx_lock_acquire shared 2>/dev/null; then
      own_lock=1
    fi
  fi

  if [ -f "${AGSBX_FILE_APP_CURRENT:-}" ] && [ ! -L "${AGSBX_FILE_APP_CURRENT:-}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_APP_CURRENT}" TUI_APP_CUR 'app_current' 1 2>/dev/null; then
      _agsbx_kv_get_into TUI_APP_CUR 'release_id' rel_val || rel_val='unknown'
    else
      rel_val='corrupt'
    fi
  fi

  agsbx_install_json_read TUI_INST_CUR >/dev/null 2>&1 || inst_rc=$?
  if [ "$inst_rc" -eq 0 ]; then
    _agsbx_kv_get_into TUI_INST_CUR 'last_tx_id' tx_val || tx_val='unknown'
  elif [ "$inst_rc" -eq 1 ]; then
    tx_val='none'
  else
    tx_val='corrupt'
  fi

  if declare -F agsbx_tx_classify_takeover_state >/dev/null 2>&1; then
    to_val=$(agsbx_tx_classify_takeover_state 2>/dev/null) || true
    [ -n "$to_val" ] || to_val='corrupted_unknown'
  fi
  psig=$(_agsbx_tui_ports_signature)

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  _AGSBX_TUI_BASE_REL="$rel_val"
  _AGSBX_TUI_BASE_TX="$tx_val"
  _AGSBX_TUI_BASE_TAKEOVER="$to_val"
  _AGSBX_TUI_BASE_PORTS_SIG="$psig"
  return 0
}

# Preload non-secret committed deployment settings into structured option draft when entering `rep`.
# Never exposes private keys, passwords, tokens, or upstream securl credentials.
_agsbx_tui_preload_committed_draft() {
  local IFS=$' \t\n'
  local own_lock=0 p env_k p_val='' r_mieru='' sub_pt=''
  local d_protos='' d_cores='' d_name='' d_ipv_act='' d_ipv_val='' d_show='' d_tune=''
  local d_hop_s='' d_hop_x='' d_cdn='' d_warp='' d_sub='no'
  local d_argo_m='' d_argo_t='' d_argo_d=''
  local d_naive_d='' d_naive_s='' d_xdns_d='' d_xdns_r=''
  local d_xdrv_s='' d_xdrv_f='' d_xdrv_a='' d_xdrv_c=''
  local d_xhy_cc='' d_xhy_up='' d_xhy_dn=''
  local re_sni='' cert_src='' cert_sni=''
  local sec_groups='' sg='' sg_protos='' sec_sum=''

  agsbx_opt_reset || return 1
  _AGSBX_TUI_PREV_PROTOS=''
  _AGSBX_TUI_PREV_CORES=''
  _AGSBX_TUI_PREV_SUB='no'
  _AGSBX_TUI_PREV_WARP=''
  _AGSBX_TUI_PREV_CERT_SOURCE=''
  _AGSBX_TUI_PREV_CERT_SNI=''
  _AGSBX_TUI_PREV_SEC_SUMMARY=''
  _AGSBX_TUI_PREV_FIXED_ARGO_DOM=''
  _AGSBX_TUI_PREV_FIXED_ARGO_TGT=''

  if ! agsbx_lock_is_held any; then
    if agsbx_lock_acquire shared 2>/dev/null; then
      own_lock=1
    fi
  fi

  if [ -f "${AGSBX_FILE_STATE_PORTS:-}" ] && [ ! -L "${AGSBX_FILE_STATE_PORTS:-}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_STATE_PORTS}" TUI_PRE_PORTS 'ports' 1 2>/dev/null; then
      for p in vlpt xhpt xhypt vxpt vwpt xvcdnpt xvargopt shypt tupt anpt arpt sspt vmpt sopt; do
        p_val=$(agsbx_kv_get TUI_PRE_PORTS "port.${p}" 2>/dev/null) || p_val=''
        [ -n "$p_val" ] && agsbx_opt_set "$p" "$p_val"
      done
      _agsbx_kv_get_into TUI_PRE_PORTS 'range.mieru' r_mieru || r_mieru=''
      if [ -n "$r_mieru" ]; then
        agsbx_opt_set 'mierurange' "$r_mieru"
      else
        _agsbx_kv_get_into TUI_PRE_PORTS 'port.mieru' p_val || p_val=''
        [ -n "$p_val" ] && agsbx_opt_set 'mierupt' "$p_val"
      fi
      _agsbx_kv_get_into TUI_PRE_PORTS 'port.sub_proxy' sub_pt || sub_pt=''
    fi
  fi

  if [ -f "${AGSBX_FILE_STATE_DEPLOY:-}" ] && [ ! -L "${AGSBX_FILE_STATE_DEPLOY:-}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" TUI_PRE_DEP 'deployment' 1 2>/dev/null; then
      _agsbx_kv_get_into TUI_PRE_DEP 'protocols' d_protos || d_protos=''
      _agsbx_kv_get_into TUI_PRE_DEP 'cores' d_cores || d_cores=''
      _agsbx_kv_get_into TUI_PRE_DEP 'node_name' d_name || d_name=''
      _agsbx_kv_get_into TUI_PRE_DEP 'ipv.action' d_ipv_act || d_ipv_act='keep'
      _agsbx_kv_get_into TUI_PRE_DEP 'ipv.value' d_ipv_val || d_ipv_val=''
      _agsbx_kv_get_into TUI_PRE_DEP 'showlinks' d_show || d_show=''
      _agsbx_kv_get_into TUI_PRE_DEP 'systune' d_tune || d_tune=''
      _agsbx_kv_get_into TUI_PRE_DEP 'hop_shypt' d_hop_s || d_hop_s=''
      _agsbx_kv_get_into TUI_PRE_DEP 'hop_xhypt' d_hop_x || d_hop_x=''
      _agsbx_kv_get_into TUI_PRE_DEP 'cdn_domain' d_cdn || d_cdn=''
      _agsbx_kv_get_into TUI_PRE_DEP 'warp_rule' d_warp || d_warp=''
      _agsbx_kv_get_into TUI_PRE_DEP 'sub_enabled' d_sub || d_sub='no'
      _agsbx_kv_get_into TUI_PRE_DEP 'argo_mode' d_argo_m || d_argo_m=''
      _agsbx_kv_get_into TUI_PRE_DEP 'argo_target' d_argo_t || d_argo_t=''
      _agsbx_kv_get_into TUI_PRE_DEP 'argo_domain' d_argo_d || d_argo_d=''
      _agsbx_kv_get_into TUI_PRE_DEP 'naive_domain' d_naive_d || d_naive_d=''
      _agsbx_kv_get_into TUI_PRE_DEP 'naive_site' d_naive_s || d_naive_s=''
      _agsbx_kv_get_into TUI_PRE_DEP 'xdns_domain' d_xdns_d || d_xdns_d=''
      _agsbx_kv_get_into TUI_PRE_DEP 'xdns_resolver' d_xdns_r || d_xdns_r=''
      _agsbx_kv_get_into TUI_PRE_DEP 'xdrive_service' d_xdrv_s || d_xdrv_s=''
      _agsbx_kv_get_into TUI_PRE_DEP 'xdrive_folder' d_xdrv_f || d_xdrv_f=''
      _agsbx_kv_get_into TUI_PRE_DEP 'xdrive_authfile' d_xdrv_a || d_xdrv_a=''
      _agsbx_kv_get_into TUI_PRE_DEP 'xdrive_client_folder' d_xdrv_c || d_xdrv_c=''
      _agsbx_kv_get_into TUI_PRE_DEP 'xhy_cc' d_xhy_cc || d_xhy_cc=''
      _agsbx_kv_get_into TUI_PRE_DEP 'xhy_up' d_xhy_up || d_xhy_up=''
      _agsbx_kv_get_into TUI_PRE_DEP 'xhy_down' d_xhy_dn || d_xhy_dn=''

      _AGSBX_TUI_PREV_PROTOS="$d_protos"
      _AGSBX_TUI_PREV_CORES="$d_cores"
      _AGSBX_TUI_PREV_SUB="$d_sub"
      _AGSBX_TUI_PREV_WARP="$d_warp"

      for p in $d_protos; do
        case "$p" in
          xdns)
            agsbx_opt_set 'xdns' 'y'
            [ -n "$d_xdns_d" ] && agsbx_opt_set 'xdnsym' "$d_xdns_d"
            [ -n "$d_xdns_r" ] && agsbx_opt_set 'xdnsres' "$d_xdns_r"
            ;;
          xicmp)
            agsbx_opt_set 'xicmp' 'y'
            ;;
          xdrive)
            agsbx_opt_set 'xdrive' 'y'
            [ -n "$d_xdrv_s" ] && agsbx_opt_set 'xdriveservice' "$d_xdrv_s"
            [ -n "$d_xdrv_f" ] && agsbx_opt_set 'xdrivefolder' "$d_xdrv_f"
            if [ "$d_xdrv_s" = 'local' ]; then
              [ -n "$d_xdrv_c" ] && agsbx_opt_set 'xdriveclientfolder' "$d_xdrv_c"
            else
              [ -n "$d_xdrv_a" ] && agsbx_opt_set 'xdriveauthfile' "$d_xdrv_a"
            fi
            ;;
          naive)
            if [ -n "$d_naive_d" ]; then
              agsbx_opt_set 'naive' "$d_naive_d"
            else
              agsbx_opt_set 'naive' 'y'
            fi
            [ -n "$d_naive_s" ] && agsbx_opt_set 'naivesite' "$d_naive_s"
            ;;
          *)
            env_k=$(agsbx_proto_env_key "$p" 2>/dev/null) || env_k=''
            if [ -n "$env_k" ] && ! agsbx_opt_is_set "$env_k"; then
              if [ "$p" != 'mieru' ] || ! agsbx_opt_is_set 'mierurange'; then
                agsbx_opt_set "$env_k" ''
              fi
            fi
            ;;
        esac
      done

      [ -n "$d_name" ] && agsbx_opt_set 'name' "$d_name"
      if [ "$d_ipv_act" = 'apply' ] && [ -n "$d_ipv_val" ]; then
        agsbx_opt_set 'ipv' "$d_ipv_val"
      fi
      [ -n "$d_show" ] && agsbx_opt_set 'showlinks' "$d_show"
      [ -n "$d_tune" ] && [ "$d_tune" != 'off' ] && agsbx_opt_set 'systune' "$d_tune"
      [ -n "$d_hop_s" ] && agsbx_opt_set 'shyjpt' "$d_hop_s"
      [ -n "$d_hop_x" ] && agsbx_opt_set 'xhyjpt' "$d_hop_x"
      [ -n "$d_cdn" ] && agsbx_opt_set 'cdnym' "$d_cdn"
      [ -n "$d_warp" ] && agsbx_opt_set 'warp' "$d_warp"
      [ -n "$d_xhy_cc" ] && [ "$d_xhy_cc" != 'auto' ] && agsbx_opt_set 'xhycc' "$d_xhy_cc"
      [ -n "$d_xhy_up" ] && [ "$d_xhy_up" != '0' ] && agsbx_opt_set 'xhyup' "$d_xhy_up"
      [ -n "$d_xhy_dn" ] && [ "$d_xhy_dn" != '0' ] && agsbx_opt_set 'xhydown' "$d_xhy_dn"

      if [ -n "$d_argo_t" ]; then
        agsbx_opt_set 'argo' "$d_argo_t"
        if [ "$d_argo_m" = 'fixed' ] && [ -n "$d_argo_d" ]; then
          _AGSBX_TUI_PREV_FIXED_ARGO_DOM="$d_argo_d"
          _AGSBX_TUI_PREV_FIXED_ARGO_TGT="$d_argo_t"
        fi
      fi

      if [ "$d_sub" = 'yes' ]; then
        agsbx_opt_set 'sub' 'y'
        [ -n "$sub_pt" ] && agsbx_opt_set 'subpt' "$sub_pt"
      fi
    fi
  fi

  if [ -f "${AGSBX_DIR_SECRETS:-}/reality-xray.kv" ] && [ ! -L "${AGSBX_DIR_SECRETS:-}/reality-xray.kv" ]; then
    if agsbx_kv_load "${AGSBX_DIR_SECRETS}/reality-xray.kv" TUI_PRE_RE 'reality_keypair' 1 2>/dev/null; then
      _agsbx_kv_get_into TUI_PRE_RE 'sni' re_sni || re_sni=''
      [ -n "$re_sni" ] && agsbx_opt_set 'reym' "$re_sni"
    fi
  elif [ -f "${AGSBX_DIR_SECRETS:-}/reality-singbox.kv" ] && [ ! -L "${AGSBX_DIR_SECRETS:-}/reality-singbox.kv" ]; then
    if agsbx_kv_load "${AGSBX_DIR_SECRETS}/reality-singbox.kv" TUI_PRE_RE 'reality_keypair' 1 2>/dev/null; then
      _agsbx_kv_get_into TUI_PRE_RE 'sni' re_sni || re_sni=''
      [ -n "$re_sni" ] && agsbx_opt_set 'reym' "$re_sni"
    fi
  fi

  if [ -f "${AGSBX_FILE_CERT_ACTIVE:-}" ] && [ ! -L "${AGSBX_FILE_CERT_ACTIVE:-}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_CERT_ACTIVE}" TUI_PRE_CERT 'cert_active' 1 2>/dev/null; then
      _agsbx_kv_get_into TUI_PRE_CERT 'source' cert_src || cert_src=''
      _agsbx_kv_get_into TUI_PRE_CERT 'sni' cert_sni || cert_sni=''
      _AGSBX_TUI_PREV_CERT_SOURCE="$cert_src"
      _AGSBX_TUI_PREV_CERT_SNI="$cert_sni"
    fi
  fi

  if [ -f "${AGSBX_DIR_SECONDARY:-}/index.kv" ] && [ ! -L "${AGSBX_DIR_SECONDARY:-}/index.kv" ]; then
    if agsbx_kv_load "${AGSBX_DIR_SECONDARY}/index.kv" TUI_PRE_SECI 'secondary_index' 1 2>/dev/null; then
      _agsbx_kv_get_into TUI_PRE_SECI 'groups' sec_groups || sec_groups=''
      for sg in $sec_groups; do
        if [ -f "${AGSBX_DIR_SECONDARY}/${sg}.kv" ] && [ ! -L "${AGSBX_DIR_SECONDARY}/${sg}.kv" ]; then
          if agsbx_kv_load "${AGSBX_DIR_SECONDARY}/${sg}.kv" TUI_PRE_SECG 'secondary_group' 1 2>/dev/null; then
            _agsbx_kv_get_into TUI_PRE_SECG 'protos' sg_protos || sg_protos=''
            sec_sum="${sec_sum}${sec_sum:+ | }${sg}(${sg_protos:-?})"
          fi
        fi
      done
      _AGSBX_TUI_PREV_SEC_SUMMARY="$sec_sum"
    fi
  fi

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return 0
}

# Safely parse space/newline-separated `key=value` tokens (supports single/double quotes, zero eval).
# Supports `-key` to unset a draft option; rejects unknown keys via agsbx_opt_is_known_key.
_agsbx_tui_import_kv_text() {
  local raw="${1:-}"
  local rest="$raw" ch='' chunk='' tok='' quote='' applied=0 failed=0
  local ov_k='' ov_v='' red_pair=''

  while [ -n "$rest" ]; do
    if [ -n "$quote" ]; then
      case "$rest" in
        *"$quote"*)
          chunk="${rest%%"$quote"*}"
          tok="${tok}${chunk}"
          rest="${rest#*"$quote"}"
          quote=''
          ;;
        *)
          tok="${tok}${rest}"
          rest=''
          ;;
      esac
      continue
    fi

    ch="${rest:0:1}"
    case "$ch" in
      "'"|'"')
        quote="$ch"
        rest="${rest:1}"
        ;;
      ' '|$'\t'|$'\n'|$'\r')
        rest="${rest:1}"
        if [ -n "$tok" ]; then
          case "$tok" in
            -*)
              ov_k="${tok#-}"
              if agsbx_opt_is_known_key "$ov_k"; then
                agsbx_opt_unset "$ov_k"
                agsbx_log_ok "已移除草稿參數：${ov_k}"
                applied=$(( applied + 1 ))
              else
                agsbx_log_err "未知參數鍵：${ov_k}"
                failed=$(( failed + 1 ))
              fi
              ;;
            *=*)
              ov_k="${tok%%=*}"
              ov_v="${tok#*=}"
              if agsbx_opt_is_known_key "$ov_k"; then
                agsbx_opt_set "$ov_k" "$ov_v"
                _agsbx_redact_kv_pair_into "$ov_k" "$ov_v" red_pair
                agsbx_log_ok "已寫入草稿：${red_pair}"
                applied=$(( applied + 1 ))
              else
                agsbx_log_err "未知參數鍵：${ov_k}"
                failed=$(( failed + 1 ))
              fi
              ;;
            *)
              agsbx_log_warn "已略過非 key=value 片段：${tok}"
              failed=$(( failed + 1 ))
              ;;
          esac
          tok=''
        fi
        ;;
      *)
        chunk=${rest%% *}
        chunk=${chunk%%$'\t'*}
        chunk=${chunk%%$'\n'*}
        chunk=${chunk%%$'\r'*}
        chunk=${chunk%%\'*}
        chunk=${chunk%%\"*}
        [ "${#chunk}" -gt 0 ] || chunk="$ch"
        tok="${tok}${chunk}"
        rest="${rest:${#chunk}}"
        ;;
    esac
  done

  if [ -n "$quote" ]; then
    agsbx_log_err '引號未閉合，請重新檢查輸入。'
    return 1
  fi
  if [ -n "$tok" ]; then
    case "$tok" in
      -*)
        ov_k="${tok#-}"
        if agsbx_opt_is_known_key "$ov_k"; then
          agsbx_opt_unset "$ov_k"
          agsbx_log_ok "已移除草稿參數：${ov_k}"
          applied=$(( applied + 1 ))
        else
          agsbx_log_err "未知參數鍵：${ov_k}"
          failed=$(( failed + 1 ))
        fi
        ;;
      *=*)
        ov_k="${tok%%=*}"
        ov_v="${tok#*=}"
        if agsbx_opt_is_known_key "$ov_k"; then
          agsbx_opt_set "$ov_k" "$ov_v"
          _agsbx_redact_kv_pair_into "$ov_k" "$ov_v" red_pair
          agsbx_log_ok "已寫入草稿：${red_pair}"
          applied=$(( applied + 1 ))
        else
          agsbx_log_err "未知參數鍵：${ov_k}"
          failed=$(( failed + 1 ))
        fi
        ;;
      *)
        agsbx_log_warn "已略過非 key=value 片段：${tok}"
        failed=$(( failed + 1 ))
        ;;
    esac
  fi
  if [ "$applied" -eq 0 ] && [ "$failed" -gt 0 ]; then
    return 1
  fi
  return 0
}

# Execute confirmed deploy with concurrency token re-verification under exclusive lock (Boundary #6).
agsbx_tui_exec_confirmed() {
  local op="${1:-install}"
  local prev_rel="$_AGSBX_TUI_BASE_REL"
  local prev_tx="$_AGSBX_TUI_BASE_TX"
  local prev_to="$_AGSBX_TUI_BASE_TAKEOVER"
  local prev_psig="$_AGSBX_TUI_BASE_PORTS_SIG"
  local rc=0 sk sv
  local env_args=()

  _agsbx_tui_capture_tokens
  if [ "$_AGSBX_TUI_BASE_REL" != "$prev_rel" ] \
    || [ "$_AGSBX_TUI_BASE_TX" != "$prev_tx" ] \
    || { [ -n "$prev_to" ] && [ "$_AGSBX_TUI_BASE_TAKEOVER" != "$prev_to" ]; } \
    || { [ -n "$prev_psig" ] && [ "$_AGSBX_TUI_BASE_PORTS_SIG" != "$prev_psig" ]; }; then
    agsbx_log_warn "偵測到其他終端已更新程式或變更部署（release=${prev_rel}->${_AGSBX_TUI_BASE_REL}, tx=${prev_tx}->${_AGSBX_TUI_BASE_TX}, state=${prev_to:-unknown}->${_AGSBX_TUI_BASE_TAKEOVER}）"
    agsbx_log_warn "舊預覽確認已作廢且未改動主機，請重新檢視預覽後再確認。"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "${AGSBX_RUN_MODE:-}" = 'bundle' ] \
    && [ -x "${AGSBX_LAUNCHER_PATH:-}" ] && [ ! -L "${AGSBX_LAUNCHER_PATH:-}" ] \
    && [ -f "${AGSBX_FILE_APP_CURRENT:-}" ] && [ ! -L "${AGSBX_FILE_APP_CURRENT:-}" ]; then
    env_args=(
      "AGSBX_ROOT=${AGSBX_ROOT}"
      "AGSBX_LOCK_FILE=${AGSBX_LOCK_FILE}"
      "AGSBX_INVOKED_VIA=tui"
      "AGSBX_EXPECTED_RELEASE_ID=${prev_rel}"
      "AGSBX_EXPECTED_LAST_TX_ID=${prev_tx}"
    )
    [ -n "${AGSBX_SERVER_HOST:-}" ] && env_args+=( "AGSBX_SERVER_HOST=${AGSBX_SERVER_HOST}" )
    while IFS= read -r sk; do
      [ -n "$sk" ] || continue
      sv=$(agsbx_opt_get "$sk" 2>/dev/null) || sv=''
      env_args+=( "${sk}=${sv}" )
    done <<EOF_TUI_LAUNCH_KEYS
$(agsbx_opt_list_set_keys)
EOF_TUI_LAUNCH_KEYS
    _agsbx_tui_show_cursor
    env "${env_args[@]}" "${AGSBX_LAUNCHER_PATH}" "$op" || rc=$?
    _agsbx_tui_capture_tokens
    return "$rc"
  fi

  _agsbx_tui_show_cursor
  agsbx_spec_normalize "$op" || return $?
  AGSBX_EXPECTED_RELEASE_ID="$prev_rel" \
  AGSBX_EXPECTED_LAST_TX_ID="$prev_tx" \
    agsbx_engine_deploy_run "$op" || rc=$?
  _agsbx_tui_capture_tokens
  return "$rc"
}

# --- 3. Protocol Labels, Live Overview, Core Derivation Reasons & Change Diff ---

_agsbx_tui_proto_short_desc() {
  case "${1:-}" in
    vlpt)     printf 'VLESS+TCP+REALITY [直連]' ;;
    xhpt)     printf 'VLESS+XHTTP+REALITY [直連]' ;;
    xhypt)    printf 'Hysteria2 (Xray) [直連/UDP]' ;;
    vxpt)     printf 'VLESS+XHTTP [直連/CDN]' ;;
    vwpt)     printf 'VLESS+WS [直連/CDN/Argo]' ;;
    xvcdnpt)  printf 'VLESS+XHTTP+TLS [CDN HTTPS]' ;;
    xvargopt) printf 'VLESS+XHTTP [Argo]' ;;
    xdns)     printf 'VLESS+mKCP+XDNS [直連/UDP 53]' ;;
    xicmp)    printf 'VLESS+mKCP+XICMP [直連/無埠]' ;;
    xdrive)   printf 'VLESS+XDRIVE [雲存儲/無埠]' ;;
    shypt)    printf 'Hysteria2 (Sing-box) [直連/UDP]' ;;
    tupt)     printf 'TUIC v5 [直連/UDP]' ;;
    anpt)     printf 'AnyTLS [直連/TCP]' ;;
    arpt)     printf 'AnyReality [直連/TCP]' ;;
    sspt)     printf 'Shadowsocks 2022 [直連/TCP+UDP]' ;;
    vmpt)     printf 'VMess+WS [Auto/CDN/Argo]' ;;
    sopt)     printf 'SOCKS5 [Auto/直連]' ;;
    naive)    printf 'NaiveProxy [Caddy/443]' ;;
    mieru)    printf 'Mieru [Mita/單埠或範圍]' ;;
    *)        printf '%s' "${1:-unknown}" ;;
  esac
}

_agsbx_tui_proto_matches_filter() {
  local id="${1:-}"
  local flt="${2:-all}"
  case "$flt" in
    all) return 0 ;;
    direct)
      case "$id" in
        xvcdnpt|xvargopt|xdrive) return 1 ;;
        *) return 0 ;;
      esac
      ;;
    cdn)
      [ "$(agsbx_proto_field "$id" cdn 2>/dev/null || printf 'none')" != 'none' ]
      ;;
    argo)
      [ "$(agsbx_proto_field "$id" argo 2>/dev/null || printf 'no')" != 'no' ]
      ;;
    storage)
      [ "$id" = 'xdrive' ]
      ;;
    *) return 0 ;;
  esac
}

_agsbx_tui_proto_is_enabled_in_draft() {
  local p="${1:-}"
  local env_k st val
  env_k=$(agsbx_proto_env_key "$p" 2>/dev/null) || return 1
  case "$p" in
    xdns|xicmp|xdrive)
      st=$(agsbx_opt_state "$env_k" 2>/dev/null) || return 1
      [ "$st" = 'value' ] || return 1
      val=$(agsbx_opt_get "$env_k" 2>/dev/null) || return 1
      [ "$val" = 'y' ] || [ "$val" = 'Y' ] || [ "$val" = 'yes' ] || [ "$val" = 'true' ] || [ "$val" = '1' ]
      ;;
    naive)
      st=$(agsbx_opt_state 'naive' 2>/dev/null) || return 1
      [ "$st" != 'unset' ] || return 1
      val=$(agsbx_opt_get 'naive' 2>/dev/null) || val=''
      [ "$val" != 'n' ]
      ;;
    mieru)
      agsbx_opt_is_set 'mierupt' || [ "$(agsbx_opt_state 'mierurange' 2>/dev/null || printf 'unset')" = 'value' ]
      ;;
    *)
      agsbx_opt_is_set "$env_k"
      ;;
  esac
}

_agsbx_tui_proto_draft_badge() {
  local p="${1:-}"
  local env_k val=''
  if ! _agsbx_tui_proto_is_enabled_in_draft "$p"; then
    printf 'off'
    return 0
  fi
  env_k=$(agsbx_proto_env_key "$p" 2>/dev/null) || env_k="$p"
  case "$p" in
    xdns)   printf 'UDP/53' ;;
    xicmp)  printf 'ICMP' ;;
    xdrive) printf 'storage' ;;
    naive)
      val=$(agsbx_opt_get 'naive' 2>/dev/null) || val=''
      printf '%s' "${val:-443/auto}"
      ;;
    mieru)
      if [ "$(agsbx_opt_state 'mierurange' 2>/dev/null || printf 'unset')" = 'value' ]; then
        val=$(agsbx_opt_get 'mierurange' 2>/dev/null) || val=''
        printf 'range:%s' "$val"
      else
        val=$(agsbx_opt_get 'mierupt' 2>/dev/null) || val=''
        printf '%s' "${val:-auto}"
      fi
      ;;
    *)
      val=$(agsbx_opt_get "$env_k" 2>/dev/null) || val=''
      if [ -n "$val" ]; then
        printf '%s' "$val"
      elif [ "$p" = 'xvcdnpt' ]; then
        printf '2087'
      else
        printf 'auto'
      fi
      ;;
  esac
}

_agsbx_tui_toggle_proto_in_draft() {
  local p="${1:-}"
  local env_k
  agsbx_proto_exists "$p" || return 1
  env_k=$(agsbx_proto_env_key "$p") || return 1
  if _agsbx_tui_proto_is_enabled_in_draft "$p"; then
    agsbx_opt_unset "$env_k"
    [ "$p" = 'mieru' ] && agsbx_opt_unset 'mierurange'
  else
    case "$p" in
      xdns|xicmp|xdrive) agsbx_opt_set "$env_k" 'y' ;;
      naive)             agsbx_opt_set 'naive' 'y' ;;
      *)                 agsbx_opt_set "$env_k" '' ;;
    esac
  fi
  return 0
}

# Direct field editor for a single protocol (reused by both Protocol Picker Enter & Selected Fields)
_agsbx_tui_edit_proto_fields() {
  local target_p="${1:-}"
  local tmp_in='' env_k=''
  agsbx_proto_exists "$target_p" || return 1

  if ! _agsbx_tui_proto_is_enabled_in_draft "$target_p"; then
    _agsbx_tui_toggle_proto_in_draft "$target_p" || true
  fi

  printf '\n'
  agsbx_ui_subsection "編輯協議參數：${target_p}"
  case "$target_p" in
    naive)
      if _agsbx_tui_prompt_line 'Naive 域名 naive（輸入 y 自動、域名或 off 停用）' tmp_in; then
        if [ "$tmp_in" = 'off' ]; then agsbx_opt_unset 'naive'; return 0
        elif [ -n "$tmp_in" ]; then agsbx_opt_set 'naive' "$tmp_in"; fi
      fi
      if _agsbx_tui_prompt_line '偽裝反代站點 naivesite（須不同於 naive 域名，留空略過）' tmp_in && [ -n "$tmp_in" ]; then
        agsbx_opt_set 'naivesite' "$tmp_in"
      fi
      if _agsbx_tui_prompt_line 'Naive 使用者名稱 naiveuser（留空自動／沿用）' tmp_in && [ -n "$tmp_in" ]; then
        agsbx_opt_set 'naiveuser' "$tmp_in"
      fi
      if _agsbx_tui_prompt_secret 'Naive 密碼 naivepass（不回顯，留空自動／沿用）' tmp_in && [ -n "$tmp_in" ]; then
        agsbx_opt_set 'naivepass' "$tmp_in"
      fi
      ;;
    mieru)
      if _agsbx_tui_prompt_line 'Mieru 埠（單埠 >=1025，或 START-END 範圍如 20000-20010，留空自動，off 停用）' tmp_in; then
        if [ "$tmp_in" = 'off' ]; then
          agsbx_opt_unset 'mierupt'; agsbx_opt_unset 'mierurange'; return 0
        elif [[ "$tmp_in" == *-* ]]; then
          agsbx_opt_unset 'mierupt'; agsbx_opt_set 'mierurange' "$tmp_in"
        else
          agsbx_opt_unset 'mierurange'; agsbx_opt_set 'mierupt' "$tmp_in"
        fi
      fi
      if _agsbx_tui_prompt_line 'Mieru 傳輸 mierutrans（tcp / udp，留空維持）' tmp_in && [ -n "$tmp_in" ]; then
        agsbx_opt_set 'mierutrans' "$tmp_in"
      fi
      if _agsbx_tui_prompt_line 'Mieru 使用者名稱 mieruuser（留空自動／沿用）' tmp_in && [ -n "$tmp_in" ]; then
        agsbx_opt_set 'mieruuser' "$tmp_in"
      fi
      if _agsbx_tui_prompt_secret 'Mieru 密碼 mierupass（不回顯，留空自動／沿用）' tmp_in && [ -n "$tmp_in" ]; then
        agsbx_opt_set 'mierupass' "$tmp_in"
      fi
      ;;
    xdns)
      if _agsbx_tui_prompt_line 'XDNS 域名 xdnsym（必填；輸入 off 停用 xdns）' tmp_in; then
        if [ "$tmp_in" = 'off' ]; then agsbx_opt_unset 'xdns'; return 0
        elif [ -n "$tmp_in" ]; then agsbx_opt_set 'xdnsym' "$tmp_in"; fi
      fi
      if _agsbx_tui_prompt_line 'XDNS 上游解析器 xdnsres（預設 8.8.8.8:53，留空維持）' tmp_in && [ -n "$tmp_in" ]; then
        agsbx_opt_set 'xdnsres' "$tmp_in"
      fi
      ;;
    xicmp)
      if _agsbx_tui_prompt_line 'XICMP 無額外埠號；輸入 off 停用或直接 Enter 保留' tmp_in && [ "$tmp_in" = 'off' ]; then
        agsbx_opt_unset 'xicmp'
      fi
      ;;
    xdrive)
      if _agsbx_tui_prompt_line 'XDRIVE 服務 xdriveservice（Google Drive / local / off 停用）' tmp_in; then
        if [ "$tmp_in" = 'off' ]; then agsbx_opt_unset 'xdrive'; return 0
        elif [ -n "$tmp_in" ]; then agsbx_opt_set 'xdriveservice' "$tmp_in"; fi
      fi
      if _agsbx_tui_prompt_line 'XDRIVE 資料夾 xdrivefolder（ID 或專屬絕對路徑，留空維持）' tmp_in && [ -n "$tmp_in" ]; then
        agsbx_opt_set 'xdrivefolder' "$tmp_in"
      fi
      if [ "$(agsbx_opt_get 'xdriveservice' 2>/dev/null || printf 'Google Drive')" = 'local' ]; then
        if _agsbx_tui_prompt_line '本機客戶端路徑 xdriveclientfolder（可選，留空略過）' tmp_in && [ -n "$tmp_in" ]; then
          agsbx_opt_set 'xdriveclientfolder' "$tmp_in"
        fi
      else
        if _agsbx_tui_prompt_line '憑據檔絕對路徑 xdriveauthfile（留空維持）' tmp_in && [ -n "$tmp_in" ]; then
          agsbx_opt_set 'xdriveauthfile' "$tmp_in"
        fi
      fi
      ;;
    xhypt)
      if _agsbx_tui_prompt_line 'xhypt 埠（留空自動隨機 / off 停用）' tmp_in; then
        if [ "$tmp_in" = 'off' ]; then agsbx_opt_unset 'xhypt'; return 0
        else agsbx_opt_set 'xhypt' "$tmp_in"; fi
      fi
      if _agsbx_tui_prompt_line 'Xray Hy2 跳埠範圍 xhyjpt（如 20000-21000，留空不變）' tmp_in && [ -n "$tmp_in" ]; then
        agsbx_opt_set 'xhyjpt' "$tmp_in"
      fi
      if _agsbx_tui_prompt_line '擁塞控制 xhycc（auto/bbr/reno/brutal/force-brutal，留空不變）' tmp_in && [ -n "$tmp_in" ]; then
        agsbx_opt_set 'xhycc' "$tmp_in"
      fi
      ;;
    shypt)
      if _agsbx_tui_prompt_line 'shypt 埠（留空自動隨機 / off 停用）' tmp_in; then
        if [ "$tmp_in" = 'off' ]; then agsbx_opt_unset 'shypt'; return 0
        else agsbx_opt_set 'shypt' "$tmp_in"; fi
      fi
      if _agsbx_tui_prompt_line 'Sing-box Hy2 跳埠範圍 shyjpt（如 21001-22000，留空不變）' tmp_in && [ -n "$tmp_in" ]; then
        agsbx_opt_set 'shyjpt' "$tmp_in"
      fi
      if _agsbx_tui_prompt_secret '混淆密碼 obfs_pass（不回顯，留空沿用／關閉）' tmp_in && [ -n "$tmp_in" ]; then
        agsbx_opt_set 'obfs_pass' "$tmp_in"
      fi
      ;;
    *)
      env_k=$(agsbx_proto_env_key "$target_p")
      if _agsbx_tui_prompt_line "輸入 ${env_k} 埠（留空自動隨機 / off 停用）" tmp_in; then
        if [ "$tmp_in" = 'off' ]; then
          agsbx_opt_unset "$env_k"
        else
          agsbx_opt_set "$env_k" "$tmp_in"
        fi
      fi
      ;;
  esac
  return 0
}

# Render live top overview bar from already-normalized SPEC (mirrors GUI #architecture)
_agsbx_tui_render_overview_from_spec() {
  local selected cores warp_r sub_e argo_e argo_t in_sum out_sum sec_cnt=0 idx=1
  _agsbx_kv_get_into SPEC 'protocols' selected || selected=''
  _agsbx_kv_get_into SPEC 'cores' cores || cores=''
  _agsbx_kv_get_into SPEC 'warp.rule' warp_r || warp_r=''
  _agsbx_kv_get_into SPEC 'sub.enabled' sub_e || sub_e='no'
  _agsbx_kv_get_into SPEC 'argo.enabled' argo_e || argo_e='no'
  _agsbx_kv_get_into SPEC 'argo.target' argo_t || argo_t=''

  while [ "$idx" -le 16 ]; do
    if agsbx_kv_has SPEC "secondary.b${idx}.enabled"; then
      sec_cnt=$(( sec_cnt + 1 ))
    fi
    idx=$(( idx + 1 ))
  done

  in_sum="${selected:-未選協議}"
  out_sum='直連'
  [ -n "$warp_r" ] && out_sum="${out_sum} + WARP(${warp_r})"
  [ "$sec_cnt" -gt 0 ] && out_sum="${out_sum} + 二級(${sec_cnt}組)"
  [ "$argo_e" = 'yes' ] && out_sum="${out_sum} | Argo:${argo_t}"
  [ "$sub_e" = 'yes' ] && out_sum="${out_sum} | 訂閱:開"

  if agsbx_tty_supports_color 1; then
    printf '  \033[36m連接概覽\033[0m  入站: \033[1m%s\033[0m  \033[2m->\033[0m  核心: \033[32m%s\033[0m  \033[2m->\033[0m  出站: %s\n' \
      "$in_sum" "${cores:-自動推導}" "$out_sum"
  else
    printf '  連接概覽  入站: %s  ->  核心: %s  ->  出站: %s\n' \
      "$in_sum" "${cores:-自動推導}" "$out_sum"
  fi
  agsbx_ui_hr
}

_agsbx_tui_print_deploy_overview() {
  local op="${1:-install}"
  agsbx_spec_normalize "$op" >/dev/null 2>&1 || true
  _agsbx_tui_render_overview_from_spec
}

# Explain WHY each derived core is required (protocols, secondary bridge, subscription proxy, Argo)
_agsbx_tui_explain_core_reasons() {
  local IFS=$' \t\n'
  local selected cores sub_e argo_e argo_t argo_m
  local p rc_core xr_p='' sb_p='' cd_p='' mi_p=''
  local sub_tls='' sb_extra=''

  _agsbx_kv_get_into SPEC 'protocols' selected || selected=''
  _agsbx_kv_get_into SPEC 'cores' cores || cores=''
  _agsbx_kv_get_into SPEC 'sub.enabled' sub_e || sub_e='no'
  _agsbx_kv_get_into SPEC 'argo.enabled' argo_e || argo_e='no'
  _agsbx_kv_get_into SPEC 'argo.target' argo_t || argo_t=''
  _agsbx_kv_get_into SPEC 'argo.mode' argo_m || argo_m='temporary'

  [ -n "$cores" ] || return 0
  for p in $selected; do
    rc_core=$(agsbx_proto_resolve_core "$p" "$selected" 2>/dev/null) || continue
    case "$rc_core" in
      xray)    xr_p="${xr_p}${xr_p:+ }${p}" ;;
      singbox) sb_p="${sb_p}${sb_p:+ }${p}" ;;
      caddy)   cd_p="${cd_p}${cd_p:+ }${p}" ;;
      mita)    mi_p="${mi_p}${mi_p:+ }${p}" ;;
    esac
  done
  if [ "$sub_e" = 'yes' ]; then
    sub_tls=$(agsbx_core_sub_tls_provider "$cores" 2>/dev/null) || sub_tls=''
  fi

  agsbx_ui_subsection '自動推導核心與原因'
  for rc_core in $cores; do
    case "$rc_core" in
      xray)
        printf '  - xray: 入站 [%s]%s\n' "${xr_p:-none}" "$([ "$sub_tls" = 'xray' ] && printf ' + HTTPS 訂閱代理' || printf '')"
        ;;
      singbox)
        sb_extra=''
        [ "$sub_tls" = 'singbox' ] && sb_extra="${sb_extra}${sb_extra:+ / }HTTPS 訂閱代理"
        [ -z "$sb_p" ] && [ -z "$sb_extra" ] && sb_extra='二級代理橋接或 Naive Sidecar'
        printf '  - singbox: 入站 [%s]%s\n' "${sb_p:-無直接入站}" "${sb_extra:+ (${sb_extra})}"
        ;;
      caddy)
        printf '  - caddy: NaiveProxy (%s)\n' "${cd_p:-naive}"
        ;;
      mita)
        printf '  - mita: Mieru (%s)\n' "${mi_p:-mieru}"
        ;;
      cloudflared)
        printf '  - cloudflared: Argo 隧道 (%s, mode=%s)\n' "${argo_t:-auto}" "${argo_m:-temporary}"
        ;;
    esac
  done
}

# Render protocol & core change diff for `rep` (retain / add / remove & affected services)
_agsbx_tui_render_change_diff() {
  local IFS=$' \t\n'
  local op="${1:-install}"
  local next_p next_c p_keep='' p_add='' p_rem='' c_keep='' c_add='' c_rem='' item
  [ "$op" = 'rep' ] || return 0
  [ -n "$_AGSBX_TUI_PREV_PROTOS" ] || [ -n "$_AGSBX_TUI_PREV_CORES" ] || return 0

  _agsbx_kv_get_into SPEC 'protocols' next_p || next_p=''
  _agsbx_kv_get_into SPEC 'cores' next_c || next_c=''

  for item in $next_p; do
    case " ${_AGSBX_TUI_PREV_PROTOS} " in
      *" ${item} "*) p_keep="${p_keep}${p_keep:+ }${item}" ;;
      *)             p_add="${p_add}${p_add:+ }${item}" ;;
    esac
  done
  for item in $_AGSBX_TUI_PREV_PROTOS; do
    case " ${next_p} " in
      *" ${item} "*) ;;
      *)             p_rem="${p_rem}${p_rem:+ }${item}" ;;
    esac
  done

  for item in $next_c; do
    case " ${_AGSBX_TUI_PREV_CORES} " in
      *" ${item} "*) c_keep="${c_keep}${c_keep:+ }${item}" ;;
      *)             c_add="${c_add}${c_add:+ }${item}" ;;
    esac
  done
  for item in $_AGSBX_TUI_PREV_CORES; do
    case " ${next_c} " in
      *" ${item} "*) ;;
      *)             c_rem="${c_rem}${c_rem:+ }${item}" ;;
    esac
  done

  agsbx_ui_subsection '變更差異（rep vs 已提交部署）'
  printf '  協議  保留: [%s]  新增: [%s]  移除: [%s]\n' "${p_keep:-無}" "${p_add:-無}" "${p_rem:-無}"
  printf '  核心  保留: [%s]  新增: [%s]  移除: [%s]\n' "${c_keep:-無}" "${c_add:-無}" "${c_rem:-無}"
  case " ${c_keep} " in
    *' caddy '*)
      agsbx_ui_note '受管 Caddy 將於 rep 期間保留在線不停服。'
      ;;
  esac
}

# --- 4. Deploy & Config 4-Section Workbench (Unified Cursor Nav Across Every Screen) ---

# Section 1.1: Access methods (Direct / CDN / Argo / Cloud Storage)
_agsbx_tui_wb_inbound_access() {
  local op="${1:-install}"
  local cursor=1 key='' act=0 tmp_in='' cur_cdn='' cur_argo='' cur_agn='' cur_agk_st='未設'
  while :; do
    cur_cdn=$(agsbx_opt_get 'cdnym' 2>/dev/null) || cur_cdn='未設'
    cur_argo=$(agsbx_opt_get 'argo' 2>/dev/null) || cur_argo='關閉'
    cur_agn=$(agsbx_opt_get 'agn' 2>/dev/null) || cur_agn='臨時隧道'
    cur_agk_st='未設'
    [ "$(agsbx_opt_state 'agk' 2>/dev/null || printf 'unset')" = 'value' ] && cur_agk_st='<已設定/已脫敏>'

    _agsbx_tui_print_header 'Deploy & Config  >  1.1 接入方式' 'compact'
    _agsbx_tui_print_deploy_overview "$op"
    printf '\n'
    _agsbx_tui_menu_row "$cursor" 1 '1. CDN 域名 cdnym' "目前: ${cur_cdn}" 28
    _agsbx_tui_menu_row "$cursor" 2 '2. Argo 目標協議 argo' "目前: ${cur_argo} (vmpt / vwpt / xvargopt / off)" 28
    _agsbx_tui_menu_row "$cursor" 3 '3. 固定 Argo 域名 agn' "目前: ${cur_agn}" 28
    _agsbx_tui_menu_row "$cursor" 4 '4. 固定 Argo Token agk' "目前: ${cur_agk_st}（不回顯）" 28
    _agsbx_tui_menu_row "$cursor" 5 '5. XDRIVE 雲存儲隧道' "目前: $(_agsbx_tui_proto_draft_badge 'xdrive')" 28
    _agsbx_tui_menu_row "$cursor" 6 '0. 返回上級' '回到入站與協議' 28

    if [ -n "$_AGSBX_TUI_PREV_FIXED_ARGO_DOM" ] && [ "$cur_agk_st" = '未設' ]; then
      printf '\n'
      agsbx_ui_note "先前部署使用固定 Argo（${_AGSBX_TUI_PREV_FIXED_ARGO_TGT} -> ${_AGSBX_TUI_PREV_FIXED_ARGO_DOM}）；若維持固定隧道請輸入 agn 與 agk。"
    fi
    _agsbx_tui_footer '↑↓ 移動  |  Enter 編輯  |  1-5 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 0
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 6 )) ;;
      DOWN)   cursor=$(( cursor < 6 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:1) cursor=1; act=1 ;;
      CHAR:2) cursor=2; act=2 ;;
      CHAR:3) cursor=3; act=3 ;;
      CHAR:4) cursor=4; act=4 ;;
      CHAR:5) cursor=5; act=5 ;;
    esac

    case "$act" in
      6) return 0 ;;
      1)
        if _agsbx_tui_prompt_line '輸入 CDN 域名 cdnym（留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'cdnym'; else agsbx_opt_set 'cdnym' "$tmp_in"; fi
        fi
        ;;
      2)
        if _agsbx_tui_prompt_line '輸入 argo 目標（vmpt / vwpt / xvargopt / off 清除）' tmp_in; then
          if [ -z "$tmp_in" ] || [ "$tmp_in" = 'off' ]; then
            agsbx_opt_unset 'argo'; agsbx_opt_unset 'agn'; agsbx_opt_unset 'agk'
          else
            agsbx_opt_set 'argo' "$tmp_in"
          fi
        fi
        ;;
      3)
        if _agsbx_tui_prompt_line '輸入固定 Argo 域名 agn（留空切換為臨時隧道）' tmp_in; then
          if [ -z "$tmp_in" ]; then
            agsbx_opt_unset 'agn'; agsbx_opt_unset 'agk'
          else
            agsbx_opt_set 'agn' "$tmp_in"
          fi
        fi
        ;;
      4)
        if _agsbx_tui_prompt_secret '輸入固定 Argo Token agk（不回顯；留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'agk'; else agsbx_opt_set 'agk' "$tmp_in"; fi
        fi
        ;;
      5)
        _agsbx_tui_toggle_proto_in_draft 'xdrive' || true
        ;;
    esac
  done
}

# Section 1.2: Interactive 19-Protocol Picker (↑/↓ navigate, Space toggle, Enter edit fields directly!)
_agsbx_tui_wb_inbound_select() {
  local IFS=$' \t\n'
  local op="${1:-install}"
  local filter='all' filter_label='全部 (19)'
  local cursor=1 key='' grp grp_label p idx=0 mark badge rc=0 ov_line=''
  local -a visible_protos=()
  local -a visible_groups=()

  while :; do
    case "$filter" in
      all)     filter_label='全部 (19)' ;;
      direct)  filter_label='直連' ;;
      cdn)     filter_label='CDN' ;;
      argo)    filter_label='Argo' ;;
      storage) filter_label='雲存儲' ;;
    esac

    visible_protos=()
    visible_groups=()
    for grp in xray singbox caddy mita auto; do
      local grp_protos=''
      grp_protos=$(agsbx_proto_list_by_group "$grp")
      while IFS= read -r p; do
        [ -n "$p" ] || continue
        _agsbx_tui_proto_matches_filter "$p" "$filter" || continue
        visible_protos+=( "$p" )
        visible_groups+=( "$grp" )
      done <<EOF_TUI_GRP_PROTOS
$grp_protos
EOF_TUI_GRP_PROTOS
    done

    local total="${#visible_protos[@]}"
    local max_cur=1
    max_cur=$(( total + 1 ))
    [ "$cursor" -lt 1 ] && cursor=1
    [ "$cursor" -gt "$max_cur" ] && cursor="$max_cur"

    _agsbx_tui_print_header "Deploy & Config  >  選擇與編輯協議 [篩選: ${filter_label}]" 'compact'
    _agsbx_tui_print_deploy_overview "$op"

    local prev_grp='' i=0 sel_p='' is_on=0 row_txt=''
    while [ "$i" -lt "$total" ]; do
      p="${visible_protos[$i]}"
      grp="${visible_groups[$i]}"
      idx=$(( i + 1 ))
      if [ "$grp" != "$prev_grp" ]; then
        prev_grp="$grp"
        case "$grp" in
          xray)    grp_label='Xray-core' ;;
          singbox) grp_label='Sing-box' ;;
          caddy)   grp_label='Caddy' ;;
          mita)    grp_label='Mita' ;;
          auto)    grp_label='Auto (共用核心)' ;;
        esac
        if agsbx_tty_supports_color 1; then
          printf '\n  \033[1;32m%s\033[0m\n' "$grp_label"
        else
          printf '\n  [%s]\n' "$grp_label"
        fi
      fi

      is_on=0
      if _agsbx_tui_proto_is_enabled_in_draft "$p"; then
        is_on=1
        mark='✓'
      else
        mark=' '
      fi
      badge=$(_agsbx_tui_proto_draft_badge "$p")
      row_txt=$(printf '[%s] %-9s' "$mark" "$p")
      if [ "$cursor" -eq "$idx" ]; then
        _agsbx_tui_menu_row 1 1 "$row_txt" "$(_agsbx_tui_proto_short_desc "$p")  (${badge})" 16
      elif [ "$is_on" -eq 1 ] && agsbx_tty_supports_color 1; then
        printf '    \033[32m[%s]\033[0m \033[1m%-9s\033[0m  %s  \033[33m(%s)\033[0m\n' \
          "$mark" "$p" "$(_agsbx_tui_proto_short_desc "$p")" "$badge"
      else
        _agsbx_tui_menu_row 0 1 "$row_txt" "$(_agsbx_tui_proto_short_desc "$p")  (${badge})" 16
      fi
      i=$(( i + 1 ))
    done

    printf '\n'
    _agsbx_tui_menu_row "$cursor" "$max_cur" '0. 完成並返回' '回到入站與協議（保留已選草稿）' 18
    _agsbx_tui_footer '↑↓ 移動  |  Space 啟用/停用  |  Enter 編輯參數  |  F 篩選  |  A 接入  |  E Extra/FM  |  B/0 返回'

    _agsbx_tui_wait_nav_key_into key 0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : max_cur )) ;;
      DOWN)   cursor=$(( cursor < max_cur ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      SPACE|CHAR:x|CHAR:X)
        if [ "$cursor" -le "$total" ]; then
          sel_p="${visible_protos[$(( cursor - 1 ))]}"
          _agsbx_tui_toggle_proto_in_draft "$sel_p" || true
        fi
        ;;
      ENTER)
        if [ "$cursor" -eq "$max_cur" ]; then
          return 0
        fi
        sel_p="${visible_protos[$(( cursor - 1 ))]}"
        _agsbx_tui_edit_proto_fields "$sel_p" || true
        ;;
      CHAR:f|CHAR:F)
        case "$filter" in
          all)     filter='direct' ;;
          direct)  filter='cdn' ;;
          cdn)     filter='argo' ;;
          argo)    filter='storage' ;;
          *)       filter='all' ;;
        esac
        cursor=1
        ;;
      CHAR:a|CHAR:A)
        rc=0; _agsbx_tui_wb_inbound_access "$op" || rc=$?
        [ "$rc" -eq 2 ] && return 2
        ;;
      CHAR:e|CHAR:E)
        rc=0; _agsbx_tui_wb_inbound_extra_fm "$op" || rc=$?
        [ "$rc" -eq 2 ] && return 2
        ;;
      CHAR:k|CHAR:K)
        if _agsbx_tui_prompt_line '輸入 key=value（空白分隔多項，-key 移除）' ov_line && [ -n "$ov_line" ]; then
          _agsbx_tui_import_kv_text "$ov_line" || true
          _agsbx_tui_pause
        fi
        ;;
    esac
  done
}

# Section 1.3b: Extra / FinalMask quick controls
_agsbx_tui_wb_inbound_extra_fm() {
  local op="${1:-install}"
  local cursor=1 key='' act=0 tmp_in='' proto_in='' val_in=''
  while :; do
    _agsbx_tui_print_header 'Deploy & Config  >  Extra / FinalMask 快捷設定' 'compact'
    _agsbx_tui_print_deploy_overview "$op"
    agsbx_ui_note '常用開關、模式與快捷預設（細粒度 Extra 鍵可由 key=value 覆寫或瀏覽器 GUI 匯入）。'
    printf '\n'
    _agsbx_tui_menu_row "$cursor" 1 '1. XHTTP Extra 開關' \
      "xh=$(agsbx_opt_get 'xhextra' 2>/dev/null || printf 'n') vx=$(agsbx_opt_get 'vxextra' 2>/dev/null || printf 'n') cdn=$(agsbx_opt_get 'xvcdnextra' 2>/dev/null || printf 'n') argo=$(agsbx_opt_get 'xvargoextra' 2>/dev/null || printf 'n')" 26
    _agsbx_tui_menu_row "$cursor" 2 '2. XHTTP 傳輸模式' \
      "xh=$(agsbx_opt_get 'xhmode' 2>/dev/null || printf 'auto') vx=$(agsbx_opt_get 'vxmode' 2>/dev/null || printf 'auto') cdn=$(agsbx_opt_get 'xvcdnmode' 2>/dev/null || printf 'auto')" 26
    _agsbx_tui_menu_row "$cursor" 3 '3. FinalMask 模組' 'vlfm / xhfm / vxfm / vwfm / vmfm / xhyfm / xvcdnfm / xvargofm' 26
    _agsbx_tui_menu_row "$cursor" 4 '4. FM 密鑰與常用參數' 'fmpass / fmheader（不回顯）| fmascii / fmpadding / fmfraglen / fmnoise' 26
    _agsbx_tui_menu_row "$cursor" 5 '5. 套用快捷預設方案' 'REALITY+fragment / XHTTP+packet-up / Hy2+noise / 全部清除' 26
    _agsbx_tui_menu_row "$cursor" 6 '0. 返回上級' '回到入站與協議' 26
    _agsbx_tui_footer '↑↓ 移動  |  Enter 確認  |  1-5 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 0
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 6 )) ;;
      DOWN)   cursor=$(( cursor < 6 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:1) cursor=1; act=1 ;;
      CHAR:2) cursor=2; act=2 ;;
      CHAR:3) cursor=3; act=3 ;;
      CHAR:4) cursor=4; act=4 ;;
      CHAR:5) cursor=5; act=5 ;;
    esac

    case "$act" in
      6) return 0 ;;
      1)
        if _agsbx_tui_prompt_line '選擇開關（xhextra / vxextra / xvcdnextra / xvargoextra）' proto_in; then
          case "$proto_in" in
            xhextra|vxextra|xvcdnextra|xvargoextra)
              if [ "$(agsbx_opt_get "$proto_in" 2>/dev/null || printf 'n')" = 'y' ]; then
                agsbx_opt_unset "$proto_in"
              else
                agsbx_opt_set "$proto_in" 'y'
              fi
              ;;
            '') ;;
            *) agsbx_log_err "不支援的 Extra 開關：${proto_in}"; _agsbx_tui_pause ;;
          esac
        fi
        ;;
      2)
        if _agsbx_tui_prompt_line '選擇模式鍵（xhmode / vxmode / xvcdnmode）' proto_in; then
          case "$proto_in" in
            xhmode|vxmode|xvcdnmode)
              if _agsbx_tui_prompt_line '輸入模式（auto / packet-up / stream-up / stream-one，留空還原）' val_in; then
                if [ -z "$val_in" ]; then agsbx_opt_unset "$proto_in"; else agsbx_opt_set "$proto_in" "$val_in"; fi
              fi
              ;;
            '') ;;
            *) agsbx_log_err "不支援的模式鍵：${proto_in}"; _agsbx_tui_pause ;;
          esac
        fi
        ;;
      3)
        if _agsbx_tui_prompt_line '選擇 FM 鍵（vlfm/xhfm/vxfm/vwfm/vmfm/xhyfm/xvcdnfm/xvargofm）' proto_in; then
          case "$proto_in" in
            vlfm|xhfm|vxfm|vwfm|vmfm|xhyfm|xvcdnfm|xvargofm)
              if _agsbx_tui_prompt_line '輸入 FinalMask（如 fragment / sudoku / noise / header-dns / 留空清除）' val_in; then
                if [ -z "$val_in" ] || [ "$val_in" = 'none' ]; then
                  agsbx_opt_unset "$proto_in"
                else
                  agsbx_opt_set "$proto_in" "$val_in"
                fi
              fi
              ;;
            '') ;;
            *) agsbx_log_err "不支援的 FM 鍵：${proto_in}"; _agsbx_tui_pause ;;
          esac
        fi
        ;;
      4)
        agsbx_ui_note '常用鍵：fmpass(不回顯) fmheader(不回顯) fmascii fmpadding fmdomain fmfraglen fmnoise'
        if _agsbx_tui_prompt_line '輸入要設定的鍵名（留空略過）' proto_in && [ -n "$proto_in" ]; then
          case "$proto_in" in
            fmpass|fmheader)
              if _agsbx_tui_prompt_secret "輸入 ${proto_in}（不回顯；留空清除）" val_in; then
                if [ -z "$val_in" ]; then agsbx_opt_unset "$proto_in"; else agsbx_opt_set "$proto_in" "$val_in"; fi
              fi
              ;;
            fmascii|fmpadding|fmdomain|fmfraglen|fmfragdelay|fmfragsplit|fmnoise|fmreset|fmdelay)
              if _agsbx_tui_prompt_line "輸入 ${proto_in} 值（留空清除）" val_in; then
                if [ -z "$val_in" ]; then agsbx_opt_unset "$proto_in"; else agsbx_opt_set "$proto_in" "$val_in"; fi
              fi
              ;;
            *)
              agsbx_log_err "不支援的快捷 FM 鍵（請使用 key=value 覆寫）：${proto_in}"
              _agsbx_tui_pause
              ;;
          esac
        fi
        ;;
      5)
        agsbx_ui_vrow 'a' '已啟用 REALITY (vlpt/xhpt) 套用 fragment' 4
        agsbx_ui_vrow 'b' '已啟用 XHTTP (xhpt/vxpt/xvcdnpt) 開啟 Extra + packet-up' 4
        agsbx_ui_vrow 'c' '已啟用 Xray Hy2 (xhypt) 套用 noise' 4
        agsbx_ui_vrow 'x' '清除全部快捷 Extra 與 FM 設定' 4
        if _agsbx_tui_prompt_line '選擇預設 (a/b/c/x)' tmp_in; then
          case "$tmp_in" in
            a|A)
              _agsbx_tui_proto_is_enabled_in_draft 'vlpt' && agsbx_opt_set 'vlfm' 'fragment'
              _agsbx_tui_proto_is_enabled_in_draft 'xhpt' && agsbx_opt_set 'xhfm' 'fragment'
              ;;
            b|B)
              if _agsbx_tui_proto_is_enabled_in_draft 'xhpt'; then
                agsbx_opt_set 'xhextra' 'y'; agsbx_opt_set 'xhmode' 'packet-up'
              fi
              if _agsbx_tui_proto_is_enabled_in_draft 'vxpt'; then
                agsbx_opt_set 'vxextra' 'y'; agsbx_opt_set 'vxmode' 'packet-up'
              fi
              if _agsbx_tui_proto_is_enabled_in_draft 'xvcdnpt'; then
                agsbx_opt_set 'xvcdnextra' 'y'; agsbx_opt_set 'xvcdnmode' 'packet-up'
              fi
              ;;
            c|C)
              _agsbx_tui_proto_is_enabled_in_draft 'xhypt' && agsbx_opt_set 'xhyfm' 'noise'
              ;;
            x|X)
              local fk
              for fk in xhextra vxextra xvcdnextra xvargoextra xhmode vxmode xvcdnmode \
                        vlfm xhfm vxfm vwfm vmfm xhyfm xvcdnfm xvargofm \
                        fmpass fmheader fmascii fmpadding fmdomain fmfraglen fmnoise; do
                agsbx_opt_unset "$fk"
              done
              ;;
          esac
        fi
        ;;
    esac
  done
}

# Section 1.3: Edit currently selected protocols' ports and fields (full cursor navigation)
_agsbx_tui_wb_inbound_fields() {
  local IFS=$' \t\n'
  local op="${1:-install}"
  local cursor=1 key='' p badge rc=0
  local -a sel_protos=()

  while :; do
    sel_protos=()
    for p in $AGSBX_PROTO_ALL; do
      _agsbx_tui_proto_is_enabled_in_draft "$p" || continue
      sel_protos+=( "$p" )
    done

    local total="${#sel_protos[@]}"
    if [ "$total" -eq 0 ]; then
      _agsbx_tui_print_header 'Deploy & Config  >  1.3 已選協議設定' 'compact'
      _agsbx_tui_print_deploy_overview "$op"
      printf '\n'
      agsbx_ui_warn_line '尚未選擇任何協議，請先進入「選擇與編輯協議」。'
      _agsbx_tui_pause
      return 0
    fi

    local extra_idx=1 back_idx=2
    extra_idx=$(( total + 1 ))
    back_idx=$(( total + 2 ))
    [ "$cursor" -lt 1 ] && cursor=1
    [ "$cursor" -gt "$back_idx" ] && cursor="$back_idx"

    _agsbx_tui_print_header 'Deploy & Config  >  1.3 已選協議設定' 'compact'
    _agsbx_tui_print_deploy_overview "$op"
    printf '\n'

    local i=0 idx=0
    while [ "$i" -lt "$total" ]; do
      p="${sel_protos[$i]}"
      idx=$(( i + 1 ))
      badge=$(_agsbx_tui_proto_draft_badge "$p")
      _agsbx_tui_menu_row "$cursor" "$idx" \
        "$(printf '%2d. %-9s' "$idx" "$p")" \
        "$(_agsbx_tui_proto_short_desc "$p")  目前: ${badge}" 16
      i=$(( i + 1 ))
    done
    printf '\n'
    _agsbx_tui_menu_row "$cursor" "$extra_idx" 'e. Extra / FinalMask' 'XHTTP 擴展與混淆掩碼快捷設定' 22
    _agsbx_tui_menu_row "$cursor" "$back_idx" '0. 返回上級' '回到入站與協議' 22
    _agsbx_tui_footer '↑↓ 移動  |  Enter 編輯參數  |  E Extra/FM  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : back_idx )) ;;
      DOWN)   cursor=$(( cursor < back_idx ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      CHAR:e|CHAR:E)
        rc=0; _agsbx_tui_wb_inbound_extra_fm "$op" || rc=$?
        [ "$rc" -eq 2 ] && return 2
        ;;
      ENTER)
        if [ "$cursor" -eq "$back_idx" ]; then
          return 0
        elif [ "$cursor" -eq "$extra_idx" ]; then
          rc=0; _agsbx_tui_wb_inbound_extra_fm "$op" || rc=$?
          [ "$rc" -eq 2 ] && return 2
        else
          _agsbx_tui_edit_proto_fields "${sel_protos[$(( cursor - 1 ))]}" || true
        fi
        ;;
      CHAR:[1-9])
        local num="${key#CHAR:}"
        if [ "$num" -le "$total" ]; then
          cursor="$num"
          _agsbx_tui_edit_proto_fields "${sel_protos[$(( num - 1 ))]}" || true
        fi
        ;;
    esac
  done
}

# Section 1 Hub: Inbound & Protocols (flattened: Picker first with inline edit, plus Access / Extra / kv)
# Returns: 0=back to hub, 2=quit TUI, 10=advance to Section 2
_agsbx_tui_wb_inbound() {
  local op="${1:-install}"
  local cursor=1 key='' act=0 rc=0 ov_line=''
  while :; do
    _agsbx_tui_print_header 'Deploy & Config  >  1. 入站與協議' 'compact'
    _agsbx_tui_print_deploy_overview "$op"
    printf '\n'
    _agsbx_tui_menu_row "$cursor" 1 '1. 選擇與編輯協議' '全部 19 協議五分組（Space 開關 | Enter 直接改埠）' 24
    _agsbx_tui_menu_row "$cursor" 2 '2. 接入方式 (CDN/Argo)' '直連 / CDN 域名 / Argo 臨時或固定隧道 / XDRIVE' 24
    _agsbx_tui_menu_row "$cursor" 3 '3. 已選協議與 Extra/FM' '快速檢視已選協議欄位、跳埠與 FinalMask 預設' 24
    _agsbx_tui_menu_row "$cursor" 4 'k. 貼入 key=value 覆寫' '支援單條或多條變數貼入（與 CLI 共用白名單校驗）' 24
    _agsbx_tui_menu_row "$cursor" 5 'n. 下一步 -> 出站配置' '設定直連 / WARP / B1-B16 二級代理' 24
    _agsbx_tui_menu_row "$cursor" 6 '0. 返回工作台' '回到 Deploy & Config 四段主控台' 24
    _agsbx_tui_footer '↑↓ 移動  |  Enter 進入  |  1-3 / K / N 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 0
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 6 )) ;;
      DOWN)   cursor=$(( cursor < 6 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:1) cursor=1; act=1 ;;
      CHAR:2) cursor=2; act=2 ;;
      CHAR:3) cursor=3; act=3 ;;
      CHAR:k|CHAR:K) cursor=4; act=4 ;;
      CHAR:n|CHAR:N) cursor=5; act=5 ;;
    esac

    case "$act" in
      1) rc=0; _agsbx_tui_wb_inbound_select "$op" || rc=$?; [ "$rc" -eq 2 ] && return 2 ;;
      2) rc=0; _agsbx_tui_wb_inbound_access "$op" || rc=$?; [ "$rc" -eq 2 ] && return 2 ;;
      3) rc=0; _agsbx_tui_wb_inbound_fields "$op" || rc=$?; [ "$rc" -eq 2 ] && return 2 ;;
      4)
        if _agsbx_tui_prompt_line '輸入 key=value（可空白分隔多項，-key 移除）' ov_line && [ -n "$ov_line" ]; then
          _agsbx_tui_import_kv_text "$ov_line" || true
          _agsbx_tui_pause
        fi
        ;;
      5) return 10 ;;
      6) return 0 ;;
    esac
  done
}

# Section 2: Outbound Routing (Direct / WARP 15 rules / B1..B16 Secondary Proxy groups)
# Returns: 0=back to hub, 2=quit TUI, 10=advance to Section 3
_agsbx_tui_wb_outbound() {
  local IFS=$' \t\n'
  local op="${1:-install}"
  local cursor=1 key='' act=0 warp_cur='' idx sec_cnt=0 p_val uot_val url_st
  local tmp_in='' g_idx='' p_in='' u_in='' uot_in=''
  local selected='' p owner_g p_core p_note

  while :; do
    _agsbx_tui_print_header 'Deploy & Config  >  2. 出站配置' 'compact'
    _agsbx_tui_print_deploy_overview "$op"
    warp_cur=$(agsbx_opt_get 'warp' 2>/dev/null) || warp_cur='關閉（直連）'

    agsbx_ui_kv_row 'WARP 出站：' "$warp_cur" 14 '36'
    agsbx_ui_note '可用規則（15 種）：sx x s x4 x6 s4 s6 s4x4 s4x6 s6x4 s6x6 sx4 sx6 xs4 xs6'

    agsbx_ui_subsection '二級代理分組 (B1..B16)'
    idx=1
    sec_cnt=0
    while [ "$idx" -le 16 ]; do
      p_val=$(agsbx_opt_get "secp${idx}" 2>/dev/null) || p_val=''
      if [ -n "$p_val" ] || [ "$(agsbx_opt_state "securl${idx}" 2>/dev/null || printf 'unset')" = 'value' ]; then
        sec_cnt=$(( sec_cnt + 1 ))
        uot_val=$(agsbx_opt_get "secuot${idx}" 2>/dev/null) || uot_val='off'
        url_st='未設'
        [ "$(agsbx_opt_state "securl${idx}" 2>/dev/null || printf 'unset')" = 'value' ] && url_st='<已設定/已脫敏>'
        printf '  B%-2d  入站=%s  上游=%s  UoT=%s\n' "$idx" "${p_val:-未指派}" "$url_st" "$uot_val"
      fi
      idx=$(( idx + 1 ))
    done
    if [ "$sec_cnt" -eq 0 ]; then
      agsbx_ui_note '無作用中草稿分組，預設全部直連。'
    fi
    if [ -n "$_AGSBX_TUI_PREV_SEC_SUMMARY" ] && [ "$sec_cnt" -eq 0 ]; then
      agsbx_ui_warn_line "已提交部署曾含二級分組 [${_AGSBX_TUI_PREV_SEC_SUMMARY}]；基於安全不回顯舊憑據，如需保留請重新輸入 securlN。"
    fi

    printf '\n'
    _agsbx_tui_menu_row "$cursor" 1 '1. 設定／停用 WARP' '指定核心或雙棧出站經由 WARP' 26
    _agsbx_tui_menu_row "$cursor" 2 '2. 新增／修改二級代理組' '設定 B1..B16 入站指派、上游連結與 UoT' 26
    _agsbx_tui_menu_row "$cursor" 3 '3. 移除二級代理組' '刪除單一分組或一次清除全部' 26
    _agsbx_tui_menu_row "$cursor" 4 'n. 下一步 -> 通用/憑證/訂閱' '設定節點名稱、IP 策略、TLS 憑證與訂閱' 26
    _agsbx_tui_menu_row "$cursor" 5 '0. 返回工作台' '回到 Deploy & Config 四段主控台' 26
    _agsbx_tui_footer '↑↓ 移動  |  Enter 確認  |  1-3 / N 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 0
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 5 )) ;;
      DOWN)   cursor=$(( cursor < 5 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:1) cursor=1; act=1 ;;
      CHAR:2) cursor=2; act=2 ;;
      CHAR:3) cursor=3; act=3 ;;
      CHAR:n|CHAR:N) cursor=4; act=4 ;;
    esac

    case "$act" in
      4) return 10 ;;
      5) return 0 ;;
      1)
        if _agsbx_tui_prompt_line '輸入 WARP 規則（15 種之一，或 off/留空 停用）' tmp_in; then
          if [ -z "$tmp_in" ] || [ "$tmp_in" = 'off' ]; then
            agsbx_opt_unset 'warp'
          else
            agsbx_opt_set 'warp' "$tmp_in"
          fi
        fi
        ;;
      2)
        agsbx_spec_normalize "$op" >/dev/null 2>&1 || true
        _agsbx_kv_get_into SPEC 'protocols' selected || selected=''
        warp_cur=$(agsbx_opt_get 'warp' 2>/dev/null) || warp_cur=''
        agsbx_ui_subsection '本次已選入站可分配清單'
        if [ -z "$selected" ]; then
          agsbx_ui_warn_line '尚未選擇任何入站協議，請先至 1. 入站與協議 勾選。'
        else
          for p in $selected; do
            p_core=$(agsbx_proto_resolve_core "$p" "$selected" 2>/dev/null) || p_core='?'
            owner_g=$(agsbx_kv_get SPEC "secondary.owner.${p}" 2>/dev/null) || owner_g=''
            p_note=''
            [ -n "$owner_g" ] && p_note="已佔用:${owner_g}"
            if [ -n "$warp_cur" ] && _agsbx_spec_warp_covers_core "$warp_cur" "$p_core"; then
              p_note="${p_note}${p_note:+ / }與 WARP(${warp_cur}) 互斥"
            fi
            printf '  - %-9s (core=%s)%s\n' "$p" "$p_core" "${p_note:+ [${p_note}]}"
          done
        fi
        if _agsbx_tui_prompt_line '輸入組編號 (1..16，留空取消)' g_idx && [ -n "$g_idx" ]; then
          case "$g_idx" in
            [1-9]|1[0-6])
              if _agsbx_tui_prompt_line "輸入 secp${g_idx}（all / xray / singbox / 逗號分隔已選協議）" p_in && [ -n "$p_in" ]; then
                agsbx_opt_set "secp${g_idx}" "$p_in"
                if _agsbx_tui_prompt_secret "輸入 securl${g_idx}（ss/socks5/http/vless/trojan/hy2/wg，不回顯）" u_in && [ -n "$u_in" ]; then
                  agsbx_opt_set "securl${g_idx}" "$u_in"
                fi
                if _agsbx_tui_prompt_line "輸入 secuot${g_idx}（off / on，僅 ss:// 支援 on，預設 off）" uot_in; then
                  if [ -z "$uot_in" ] || [ "$uot_in" = 'off' ]; then
                    agsbx_opt_unset "secuot${g_idx}"
                  else
                    agsbx_opt_set "secuot${g_idx}" "$uot_in"
                  fi
                fi
              fi
              ;;
            *)
              agsbx_log_err '組編號必須為 1..16'
              _agsbx_tui_pause
              ;;
          esac
        fi
        ;;
      3)
        if _agsbx_tui_prompt_line '輸入要移除的組編號 (1..16，或 all 清除全部)' g_idx && [ -n "$g_idx" ]; then
          if [ "$g_idx" = 'all' ]; then
            agsbx_opt_unset 'secp'; agsbx_opt_unset 'securl'; agsbx_opt_unset 'secuot'
            idx=1
            while [ "$idx" -le 16 ]; do
              agsbx_opt_unset "secp${idx}"
              agsbx_opt_unset "securl${idx}"
              agsbx_opt_unset "secuot${idx}"
              idx=$(( idx + 1 ))
            done
          else
            case "$g_idx" in
              [1-9]|1[0-6])
                agsbx_opt_unset "secp${g_idx}"
                agsbx_opt_unset "securl${g_idx}"
                agsbx_opt_unset "secuot${g_idx}"
                ;;
              *) agsbx_log_err '組編號必須為 1..16'; _agsbx_tui_pause ;;
            esac
          fi
        fi
        ;;
    esac
  done
}

# Section 3.1: Common parameters & IP stack policy
_agsbx_tui_wb_s3_common() {
  local op="${1:-install}"
  local cursor=1 key='' act=0 tmp_in='' ipv_disp='keep'
  while :; do
    case "$(agsbx_opt_state 'ipv' 2>/dev/null || printf 'unset')" in
      unset) ipv_disp='keep（不變）' ;;
      empty) ipv_disp='restore（還原原策略）' ;;
      value) ipv_disp=$(agsbx_opt_get 'ipv' 2>/dev/null || printf 'keep') ;;
    esac
    _agsbx_tui_print_header 'Deploy & Config  >  3.1 通用與 IP 策略' 'compact'
    _agsbx_tui_print_deploy_overview "$op"
    printf '\n'
    _agsbx_tui_menu_row "$cursor" 1 '1. 節點名稱 name' "目前: $(agsbx_opt_get 'name' 2>/dev/null || printf '預設')" 28
    _agsbx_tui_menu_row "$cursor" 2 '2. 指定 UUID（不回顯）' "目前: $([ "$(agsbx_opt_state 'uuid' 2>/dev/null || printf 'unset')" = 'value' ] && printf '<已設定/已脫敏>' || printf '自動／沿用')" 28
    _agsbx_tui_menu_row "$cursor" 3 '3. REALITY SNI 域名 reym' "目前: $(agsbx_opt_get 'reym' 2>/dev/null || printf '預設／沿用')" 28
    _agsbx_tui_menu_row "$cursor" 4 '4. IP 優先策略 ipv' "目前: ${ipv_disp}" 28
    _agsbx_tui_menu_row "$cursor" 5 '5. 部署後顯示連結 showlinks' "目前: $(agsbx_opt_get 'showlinks' 2>/dev/null || printf 'auto') (auto / y / n)" 28
    _agsbx_tui_menu_row "$cursor" 6 '6. 系統調優策略 systune' "目前: $(agsbx_opt_get 'systune' 2>/dev/null || printf 'off') (off / net / journald / all)" 28
    _agsbx_tui_menu_row "$cursor" 7 '0. 返回上級' '回到 3. 通用、憑證與訂閱' 28
    _agsbx_tui_footer '↑↓ 移動  |  Enter 編輯  |  1-6 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 0
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 7 )) ;;
      DOWN)   cursor=$(( cursor < 7 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:1) cursor=1; act=1 ;;
      CHAR:2) cursor=2; act=2 ;;
      CHAR:3) cursor=3; act=3 ;;
      CHAR:4) cursor=4; act=4 ;;
      CHAR:5) cursor=5; act=5 ;;
      CHAR:6) cursor=6; act=6 ;;
    esac

    case "$act" in
      7) return 0 ;;
      1)
        if _agsbx_tui_prompt_line '輸入節點名稱 name（可含空格，留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'name'; else agsbx_opt_set 'name' "$tmp_in"; fi
        fi
        ;;
      2)
        if _agsbx_tui_prompt_secret '輸入 UUID（不回顯，留空自動／沿用）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'uuid'; else agsbx_opt_set 'uuid' "$tmp_in"; fi
        fi
        ;;
      3)
        if _agsbx_tui_prompt_line '輸入 REALITY SNI 域名 reym（留空沿用）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'reym'; else agsbx_opt_set 'reym' "$tmp_in"; fi
        fi
        ;;
      4)
        if _agsbx_tui_prompt_line '輸入 ipv（4 / 6 / 4;6 / 6;4 / restore 還原 / keep 保持）' tmp_in; then
          if [ -z "$tmp_in" ] || [ "$tmp_in" = 'keep' ]; then
            agsbx_opt_unset 'ipv'
          elif [ "$tmp_in" = 'restore' ]; then
            agsbx_opt_set 'ipv' ''
          else
            agsbx_opt_set 'ipv' "$tmp_in"
          fi
        fi
        ;;
      5)
        if _agsbx_tui_prompt_line '輸入 showlinks（auto / y / n）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'showlinks'; else agsbx_opt_set 'showlinks' "$tmp_in"; fi
        fi
        ;;
      6)
        if _agsbx_tui_prompt_line '輸入 systune（off / net / journald / all）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'systune'; else agsbx_opt_set 'systune' "$tmp_in"; fi
        fi
        ;;
    esac
  done
}

# Section 3.2: Certificate mode (enforces v2.0.0 same-source / same-SNI notice on rep)
_agsbx_tui_wb_s3_cert() {
  local op="${1:-install}"
  local cursor=1 key='' act=0 tmp_in=''
  while :; do
    _agsbx_tui_print_header 'Deploy & Config  >  3.2 憑證模式' 'compact'
    _agsbx_tui_print_deploy_overview "$op"
    if [ "$op" = 'rep' ] && [ -n "$_AGSBX_TUI_PREV_CERT_SOURCE" ]; then
      agsbx_ui_kv_row '已提交憑證：' "source=${_AGSBX_TUI_PREV_CERT_SOURCE}  sni=${_AGSBX_TUI_PREV_CERT_SNI:-selfsigned}" 16 '36'
      agsbx_ui_note 'v2.0.0 限制：rep 僅支援沿用既有憑證（cert=auto）或同來源同 SNI；跨來源切換與換 SNI 已延後。'
    fi
    printf '\n'
    _agsbx_tui_menu_row "$cursor" 1 '1. 憑證模式 cert' "目前: $(agsbx_opt_get 'cert' 2>/dev/null || printf 'auto') (auto / http / alpn / dns / ip / external)" 28
    _agsbx_tui_menu_row "$cursor" 2 '2. 憑證域名 certym' "目前: $(agsbx_opt_get 'certym' 2>/dev/null || printf '未設')" 28
    _agsbx_tui_menu_row "$cursor" 3 '3. 憑證 IP certip' "目前: $(agsbx_opt_get 'certip' 2>/dev/null || printf '未設')" 28
    _agsbx_tui_menu_row "$cursor" 4 '4. 泛域名憑證 certwild' "目前: $(agsbx_opt_get 'certwild' 2>/dev/null || printf 'n') (y / n，僅 DNS-01)" 28
    _agsbx_tui_menu_row "$cursor" 5 '5. 外部憑證 certcrt/key' "目前: $(agsbx_opt_get 'certcrt' 2>/dev/null || printf '未設') | $(agsbx_opt_get 'certkey' 2>/dev/null || printf '未設')" 28
    _agsbx_tui_menu_row "$cursor" 6 '6. ACME CA 與信箱' "目前: $(agsbx_opt_get 'acmeca' 2>/dev/null || printf 'auto') | $(agsbx_opt_get 'acmem' 2>/dev/null || printf '未設')" 28
    _agsbx_tui_menu_row "$cursor" 7 '0. 返回上級' '回到 3. 通用、憑證與訂閱' 28
    _agsbx_tui_footer '↑↓ 移動  |  Enter 編輯  |  1-6 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 0
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 7 )) ;;
      DOWN)   cursor=$(( cursor < 7 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:1) cursor=1; act=1 ;;
      CHAR:2) cursor=2; act=2 ;;
      CHAR:3) cursor=3; act=3 ;;
      CHAR:4) cursor=4; act=4 ;;
      CHAR:5) cursor=5; act=5 ;;
      CHAR:6) cursor=6; act=6 ;;
    esac

    case "$act" in
      7) return 0 ;;
      1)
        if _agsbx_tui_prompt_line '輸入 cert（auto / http / alpn / dns / ip / external）' tmp_in; then
          if [ -z "$tmp_in" ] || [ "$tmp_in" = 'auto' ]; then agsbx_opt_unset 'cert'; else agsbx_opt_set 'cert' "$tmp_in"; fi
        fi
        ;;
      2)
        if _agsbx_tui_prompt_line '輸入憑證域名 certym（留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'certym'; else agsbx_opt_set 'certym' "$tmp_in"; fi
        fi
        ;;
      3)
        if _agsbx_tui_prompt_line '輸入 IP 憑證位址 certip（1 或 2 個 IP，逗號分隔，留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'certip'; else agsbx_opt_set 'certip' "$tmp_in"; fi
        fi
        ;;
      4)
        if _agsbx_tui_prompt_line '輸入 certwild（y / n，留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'certwild'; else agsbx_opt_set 'certwild' "$tmp_in"; fi
        fi
        ;;
      5)
        if _agsbx_tui_prompt_line '輸入外部憑證檔絕對路徑 certcrt（留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'certcrt'; else agsbx_opt_set 'certcrt' "$tmp_in"; fi
        fi
        if _agsbx_tui_prompt_line '輸入外部私鑰檔絕對路徑 certkey（留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'certkey'; else agsbx_opt_set 'certkey' "$tmp_in"; fi
        fi
        ;;
      6)
        if _agsbx_tui_prompt_line '輸入 acmeca（auto / letsencrypt / zerossl / sslcom，留空不變）' tmp_in && [ -n "$tmp_in" ]; then
          agsbx_opt_set 'acmeca' "$tmp_in"
        fi
        if _agsbx_tui_prompt_line '輸入 acmem 聯絡信箱（留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'acmem'; else agsbx_opt_set 'acmem' "$tmp_in"; fi
        fi
        ;;
    esac
  done
}

# Section 3.3: HTTPS Subscription (with live public-CA cert coupling check)
_agsbx_tui_wb_s3_sub() {
  local op="${1:-install}"
  local cursor=1 key='' act=0 tmp_in='' sub_st='' cert_mode='' has_ca='no'
  while :; do
    sub_st=$(agsbx_opt_get 'sub' 2>/dev/null || printf 'n')
    cert_mode=$(agsbx_opt_get 'cert' 2>/dev/null || printf 'auto')
    has_ca='no'
    if [ "$cert_mode" != 'auto' ] \
      || [ "$(agsbx_opt_state 'certym' 2>/dev/null || printf 'unset')" = 'value' ] \
      || [ "$(agsbx_opt_state 'certip' 2>/dev/null || printf 'unset')" = 'value' ] \
      || [ "$(agsbx_opt_state 'certcrt' 2>/dev/null || printf 'unset')" = 'value' ] \
      || { _agsbx_tui_proto_is_enabled_in_draft 'naive' && [ "$(agsbx_opt_get 'naive' 2>/dev/null || printf '')" != 'y' ]; } \
      || { [ "$op" = 'rep' ] && [ -n "$_AGSBX_TUI_PREV_CERT_SOURCE" ] && [ "$_AGSBX_TUI_PREV_CERT_SOURCE" != 'selfsigned' ]; }; then
      has_ca='yes'
    fi

    _agsbx_tui_print_header 'Deploy & Config  >  3.3 HTTPS 訂閱' 'compact'
    _agsbx_tui_print_deploy_overview "$op"
    if [ "$sub_st" = 'y' ] && [ "$has_ca" != 'yes' ]; then
      agsbx_ui_warn_line '已開啟 HTTPS 訂閱，但尚未設定公信憑證（ACME / 外部憑證 / Naive 域名）；自簽憑證將於預檢拒收。'
    fi
    printf '\n'
    _agsbx_tui_menu_row "$cursor" 1 '1. 啟用訂閱 sub' "目前: ${sub_st} (y / n)" 28
    _agsbx_tui_menu_row "$cursor" 2 '2. 訂閱 HTTPS 埠 subpt' "目前: $(agsbx_opt_get 'subpt' 2>/dev/null || printf 'auto') (配 CDN 須用 CF HTTPS 埠)" 28
    _agsbx_tui_menu_row "$cursor" 3 '3. 訂閱路徑 subid（不回顯）' "目前: $([ "$(agsbx_opt_state 'subid' 2>/dev/null || printf 'unset')" = 'value' ] && printf '<已設定/已脫敏>' || printf '自動／沿用')" 28
    _agsbx_tui_menu_row "$cursor" 4 '4. 密碼保護 subauth' "目前: $(agsbx_opt_get 'subauth' 2>/dev/null || printf '沿用／預設 y') (y / n)" 28
    _agsbx_tui_menu_row "$cursor" 5 '5. 訂閱密碼 subpass（不回顯）' "目前: $([ "$(agsbx_opt_state 'subpass' 2>/dev/null || printf 'unset')" = 'value' ] && printf '<已設定/已脫敏>' || printf '自動生成 256-bit／沿用')" 28
    _agsbx_tui_menu_row "$cursor" 6 '6. 訂閱格式 subcipher' "目前: $(agsbx_opt_get 'subcipher' 2>/dev/null || printf 'auto') (aes-v1 / plain-v1)" 28
    _agsbx_tui_menu_row "$cursor" 7 '0. 返回上級' '回到 3. 通用、憑證與訂閱' 28
    _agsbx_tui_footer '↑↓ 移動  |  Enter 編輯  |  1-6 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 0
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 7 )) ;;
      DOWN)   cursor=$(( cursor < 7 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:1) cursor=1; act=1 ;;
      CHAR:2) cursor=2; act=2 ;;
      CHAR:3) cursor=3; act=3 ;;
      CHAR:4) cursor=4; act=4 ;;
      CHAR:5) cursor=5; act=5 ;;
      CHAR:6) cursor=6; act=6 ;;
    esac

    case "$act" in
      7) return 0 ;;
      1)
        if _agsbx_tui_prompt_line '輸入 sub（y 開啟 / n 關閉）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'sub'; else agsbx_opt_set 'sub' "$tmp_in"; fi
        fi
        ;;
      2)
        if _agsbx_tui_prompt_line '輸入訂閱埠 subpt（留空自動隨機）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'subpt'; else agsbx_opt_set 'subpt' "$tmp_in"; fi
        fi
        ;;
      3)
        if _agsbx_tui_prompt_secret '輸入 subid（16..128 字元，不回顯，留空自動／沿用）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'subid'; else agsbx_opt_set 'subid' "$tmp_in"; fi
        fi
        ;;
      4)
        if _agsbx_tui_prompt_line '輸入 subauth（y / n / 留空於 rep 沿用）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'subauth'; else agsbx_opt_set 'subauth' "$tmp_in"; fi
        fi
        ;;
      5)
        if _agsbx_tui_prompt_secret '輸入 subpass（16..128 字元，不回顯，留空自動／沿用）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'subpass'; else agsbx_opt_set 'subpass' "$tmp_in"; fi
        fi
        ;;
      6)
        if _agsbx_tui_prompt_line '輸入 subcipher（aes-v1 / plain-v1，留空自動）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'subcipher'; else agsbx_opt_set 'subcipher' "$tmp_in"; fi
        fi
        ;;
    esac
  done
}

# Section 3.4: Advanced ACME DNS / EAB / Hop variables
_agsbx_tui_wb_s3_advanced() {
  local op="${1:-install}"
  local cursor=1 key='' act=0 tmp_in=''
  while :; do
    _agsbx_tui_print_header 'Deploy & Config  >  3.4 折疊進階變數' 'compact'
    _agsbx_tui_print_deploy_overview "$op"
    printf '\n'
    _agsbx_tui_menu_row "$cursor" 1 '1. ACME 逾時 acmetimeout' "目前: $(agsbx_opt_get 'acmetimeout' 2>/dev/null || printf '預設') 秒 (5..600)" 28
    _agsbx_tui_menu_row "$cursor" 2 '2. DNS-01 供應商 certdns' "目前: $(agsbx_opt_get 'certdns' 2>/dev/null || printf '未設') (cf)" 28
    _agsbx_tui_menu_row "$cursor" 3 '3. Cloudflare API Token' 'CF_Token（不回顯）/ Account / Zone' 28
    _agsbx_tui_menu_row "$cursor" 4 '4. Cloudflare Global Key' 'CF_Key（不回顯）/ CF_Email' 28
    _agsbx_tui_menu_row "$cursor" 5 '5. CA EAB 憑據（不回顯）' 'ZeroSSL / SSL.com 帳號綁定憑據' 28
    _agsbx_tui_menu_row "$cursor" 6 '6. 共用 UDP 跳埠 hyjpt' "hyjpt=$(agsbx_opt_get 'hyjpt' 2>/dev/null || printf '未設') shy=$(agsbx_opt_get 'shyjpt' 2>/dev/null || printf '-') xhy=$(agsbx_opt_get 'xhyjpt' 2>/dev/null || printf '-')" 28
    _agsbx_tui_menu_row "$cursor" 7 '0. 返回上級' '回到 3. 通用、憑證與訂閱' 28
    _agsbx_tui_footer '↑↓ 移動  |  Enter 編輯  |  1-6 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 0
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 7 )) ;;
      DOWN)   cursor=$(( cursor < 7 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:1) cursor=1; act=1 ;;
      CHAR:2) cursor=2; act=2 ;;
      CHAR:3) cursor=3; act=3 ;;
      CHAR:4) cursor=4; act=4 ;;
      CHAR:5) cursor=5; act=5 ;;
      CHAR:6) cursor=6; act=6 ;;
    esac

    case "$act" in
      7) return 0 ;;
      1)
        if _agsbx_tui_prompt_line '輸入 acmetimeout（5..600，留空預設）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'acmetimeout'; else agsbx_opt_set 'acmetimeout' "$tmp_in"; fi
        fi
        ;;
      2)
        if _agsbx_tui_prompt_line '輸入 certdns（cf，留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'certdns'; else agsbx_opt_set 'certdns' "$tmp_in"; fi
        fi
        ;;
      3)
        if _agsbx_tui_prompt_secret '輸入 CF_Token（不回顯，留空不變）' tmp_in && [ -n "$tmp_in" ]; then
          agsbx_opt_set 'CF_Token' "$tmp_in"
        fi
        if _agsbx_tui_prompt_line '輸入 CF_Account_ID（可選，留空略過）' tmp_in && [ -n "$tmp_in" ]; then
          agsbx_opt_set 'CF_Account_ID' "$tmp_in"
        fi
        if _agsbx_tui_prompt_line '輸入 CF_Zone_ID（可選，留空略過）' tmp_in && [ -n "$tmp_in" ]; then
          agsbx_opt_set 'CF_Zone_ID' "$tmp_in"
        fi
        ;;
      4)
        if _agsbx_tui_prompt_secret '輸入 CF_Key（不回顯，留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'CF_Key'; else agsbx_opt_set 'CF_Key' "$tmp_in"; fi
        fi
        if _agsbx_tui_prompt_line '輸入 CF_Email（留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'CF_Email'; else agsbx_opt_set 'CF_Email' "$tmp_in"; fi
        fi
        ;;
      5)
        if _agsbx_tui_prompt_line '選擇 CA（zerossl / sslcom，留空略過）' tmp_in; then
          case "$tmp_in" in
            zerossl|sslcom)
              local ca_p="$tmp_in" kid_in='' hmac_in=''
              if _agsbx_tui_prompt_secret "輸入 ${ca_p}_eab_kid（不回顯，留空清除）" kid_in; then
                if [ -z "$kid_in" ]; then agsbx_opt_unset "${ca_p}_eab_kid"; else agsbx_opt_set "${ca_p}_eab_kid" "$kid_in"; fi
              fi
              if _agsbx_tui_prompt_secret "輸入 ${ca_p}_eab_hmac（不回顯，留空清除）" hmac_in; then
                if [ -z "$hmac_in" ]; then agsbx_opt_unset "${ca_p}_eab_hmac"; else agsbx_opt_set "${ca_p}_eab_hmac" "$hmac_in"; fi
              fi
              ;;
          esac
        fi
        ;;
      6)
        if _agsbx_tui_prompt_line '輸入 hyjpt（如 20000-20100，留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'hyjpt'; else agsbx_opt_set 'hyjpt' "$tmp_in"; fi
        fi
        ;;
    esac
  done
}

# Section 3 Hub: Common, Cert & Subscription
# Returns: 0=back to hub, 2=quit TUI, 10=advance to Section 4
_agsbx_tui_wb_common_cert_sub() {
  local op="${1:-install}"
  local cursor=1 key='' act=0 rc=0
  while :; do
    _agsbx_tui_print_header 'Deploy & Config  >  3. 通用、憑證與訂閱' 'compact'
    _agsbx_tui_print_deploy_overview "$op"
    printf '\n'
    _agsbx_tui_menu_row "$cursor" 1 '1. 通用與 IP 策略' 'name / UUID / reym / ipv / showlinks / systune' 26
    _agsbx_tui_menu_row "$cursor" 2 '2. 憑證模式' 'auto / ACME (http/alpn/dns/ip) / external' 26
    _agsbx_tui_menu_row "$cursor" 3 '3. HTTPS 訂閱' 'sub / subpt / subid / subauth / subpass / subcipher' 26
    _agsbx_tui_menu_row "$cursor" 4 '4. 折疊進階變數' 'acmetimeout / CF_* / certdns / EAB / hyjpt' 26
    _agsbx_tui_menu_row "$cursor" 5 'n. 下一步 -> 預覽與執行' '檢視推導核心、埠規劃、校驗結果並確認套用' 26
    _agsbx_tui_menu_row "$cursor" 6 '0. 返回工作台' '回到 Deploy & Config 四段主控台' 26
    _agsbx_tui_footer '↑↓ 移動  |  Enter 進入  |  1-4 / N 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 0
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 6 )) ;;
      DOWN)   cursor=$(( cursor < 6 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:1) cursor=1; act=1 ;;
      CHAR:2) cursor=2; act=2 ;;
      CHAR:3) cursor=3; act=3 ;;
      CHAR:4) cursor=4; act=4 ;;
      CHAR:n|CHAR:N) cursor=5; act=5 ;;
    esac

    case "$act" in
      1) rc=0; _agsbx_tui_wb_s3_common "$op" || rc=$?; [ "$rc" -eq 2 ] && return 2 ;;
      2) rc=0; _agsbx_tui_wb_s3_cert "$op" || rc=$?; [ "$rc" -eq 2 ] && return 2 ;;
      3) rc=0; _agsbx_tui_wb_s3_sub "$op" || rc=$?; [ "$rc" -eq 2 ] && return 2 ;;
      4) rc=0; _agsbx_tui_wb_s3_advanced "$op" || rc=$?; [ "$rc" -eq 2 ] && return 2 ;;
      5) return 10 ;;
      6) return 0 ;;
    esac
  done
}

# Section 4: Preview, Validate & Apply (full cursor navigation + direct keys y/v/r/1/2/3/b/0/q)
# Returns: 0=back to hub, 2=quit TUI, 11/12/13=jump directly to Section 1/2/3 to fix issues
_agsbx_tui_wb_review() {
  local op="${1:-install}"
  local cursor=1 show_params=0 rc=0 prev_rc=0 own_lock=0 key='' act='' confirm='' exec_rc=0 sk sv
  local can_apply=0

  while :; do
    _agsbx_tui_print_header "Deploy & Config  >  4. 預覽、校驗與執行 (${op})" 'compact'
    rc=0
    agsbx_spec_normalize "$op" || rc=$?
    _agsbx_tui_render_overview_from_spec
    _agsbx_tui_explain_core_reasons
    _agsbx_tui_render_change_diff "$op"

    if [ "$show_params" -eq 1 ]; then
      agsbx_ui_subsection '等效參數清單（密文已脫敏）'
      while IFS= read -r sk; do
        [ -n "$sk" ] || continue
        sv=$(agsbx_opt_get "$sk" 2>/dev/null) || sv=''
        printf '  %s\n' "$(agsbx_redact_kv_pair "$sk" "$sv")"
      done <<EOF_TUI_REV_KEYS
$(agsbx_opt_list_set_keys)
EOF_TUI_REV_KEYS
    fi

    agsbx_ui_subsection "校驗結果 (exit=${rc})"
    _agsbx_cli_print_spec_issues
    if [ "$rc" -eq 0 ] && [ -z "${AGSBX_SPEC_ERRORS:-}" ] && [ -z "${AGSBX_SPEC_WARNINGS:-}" ]; then
      agsbx_ui_ok_line '規格與互斥校驗全數通過（0 紅燈、0 黃燈）。'
    fi

    prev_rc=1
    if [ "$rc" -eq 0 ]; then
      prev_rc=0
      own_lock=0
      agsbx_ui_subsection '唯讀埠規劃預檢'
      if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then
        own_lock=1
      fi
      agsbx_engine_deploy_preview_text "$op" || prev_rc=$?
      [ "$own_lock" -eq 1 ] && agsbx_lock_release
      if [ "$prev_rc" -eq 0 ]; then
        agsbx_ui_ok_line '預檢與埠規劃通過，可確認套用。'
      fi
    else
      agsbx_ui_warn_line '請先修正上方紅燈錯誤（可直接跳回對應分區修改）。'
    fi

    can_apply=0
    [ "$rc" -eq 0 ] && [ "$prev_rc" -eq 0 ] && can_apply=1

    local -a rev_acts=()
    local -a rev_titles=()
    local -a rev_descs=()
    if [ "$can_apply" -eq 1 ]; then
      rev_acts+=( 'apply' )
      rev_titles+=( 'y. 確認套用部署' )
      rev_descs+=( '取得排他鎖並以交易方式提交' )
    fi
    rev_acts+=( 'toggle_params' 'refresh' 'goto1' 'goto2' 'goto3' 'back' )
    rev_titles+=(
      "v. $([ "$show_params" -eq 1 ] && printf '隱藏' || printf '展開')脫敏參數"
      'r. 重新整理預覽'
      '1. 跳回入站與協議'
      '2. 跳回出站配置'
      '3. 跳回通用／憑證／訂閱'
      '0. 返回工作台'
    )
    rev_descs+=(
      '檢視本次套用參數（私鑰與密碼已遮蔽）'
      '重新抓取併發基準與埠規劃'
      '修改協議、埠號或接入方式'
      '修改 WARP 或二級代理分組'
      '修改名稱、憑證或 HTTPS 訂閱'
      '回到 Deploy & Config 四段主控台'
    )

    local total="${#rev_acts[@]}"
    [ "$cursor" -lt 1 ] && cursor=1
    [ "$cursor" -gt "$total" ] && cursor="$total"

    printf '\n'
    local i=0
    while [ "$i" -lt "$total" ]; do
      _agsbx_tui_menu_row "$cursor" "$(( i + 1 ))" "${rev_titles[$i]}" "${rev_descs[$i]}" 26
      i=$(( i + 1 ))
    done
    _agsbx_tui_footer '↑↓ 移動  |  Enter 確認  |  Y 套用  |  V 參數  |  R 重新整理  |  1-3 跳區  |  B/0 返回'

    _agsbx_tui_wait_nav_key_into key 0
    act=''
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : total )) ;;
      DOWN)   cursor=$(( cursor < total ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="${rev_acts[$(( cursor - 1 ))]}" ;;
      CHAR:y|CHAR:Y) [ "$can_apply" -eq 1 ] && act='apply' ;;
      CHAR:v|CHAR:V) act='toggle_params' ;;
      CHAR:r|CHAR:R) act='refresh' ;;
      CHAR:1) act='goto1' ;;
      CHAR:2) act='goto2' ;;
      CHAR:3) act='goto3' ;;
    esac

    case "$act" in
      back)          return 0 ;;
      goto1)         return 11 ;;
      goto2)         return 12 ;;
      goto3)         return 13 ;;
      toggle_params) show_params=$(( show_params == 1 ? 0 : 1 )) ;;
      refresh)       _agsbx_tui_capture_tokens ;;
      apply)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 YES 確認套用部署（其他鍵取消）' confirm && [ "$confirm" = 'YES' ]; then
          exec_rc=0
          agsbx_tui_exec_confirmed "$op" || exec_rc=$?
          if [ "$exec_rc" -eq 0 ]; then
            agsbx_log_ok "部署作業 (${op}) 已完成並提交。"
          elif [ "$exec_rc" -eq 3 ]; then
            agsbx_log_warn '預覽已自動刷新最新狀態，請核對後再決定是否重試。'
          else
            agsbx_log_err "部署作業 (${op}) 未成功（exit=${exec_rc}）。"
          fi
          _agsbx_tui_pause
        fi
        ;;
    esac
  done
}

# Interactive Deploy & Config 4-block Hub (animated cat banner + Mole-style cursor)
_agsbx_tui_deploy_workbench() {
  local op="${1:-install}"
  local cursor=1 key='' choice='' rc=0 ov_line=''

  _agsbx_tui_capture_tokens
  if [ "$op" = 'rep' ]; then
    _agsbx_tui_preload_committed_draft || true
  fi

  while :; do
    if [ -z "$choice" ]; then
      _agsbx_tui_print_header "Deploy & Config (${op})" 'banner'
      _agsbx_tui_print_deploy_overview "$op"
      printf '\n'
      _agsbx_tui_menu_row "$cursor" 1 '1. 入站與協議' '選擇 19 協議、改埠、接入方式與 Extra/FM' 24
      _agsbx_tui_menu_row "$cursor" 2 '2. 出站配置' '直連 / WARP 15 規則 / B1-B16 二級代理' 24
      _agsbx_tui_menu_row "$cursor" 3 '3. 通用、憑證與訂閱' '名稱 / UUID / IP 策略、憑證模式與 HTTPS 訂閱' 24
      _agsbx_tui_menu_row "$cursor" 4 '4. 預覽、校驗與執行' '核心推導原因、差異預覽、紅黃校驗與套用' 24
      _agsbx_tui_menu_row "$cursor" 5 'k. 貼入已存變數組' '一次匯入多組 key=value（-key 移除）' 24
      _agsbx_tui_menu_row "$cursor" 6 '0. 返回首頁' '保留本次草稿並回到主選單' 24
      _agsbx_tui_footer '↑↓ 移動  |  Enter 進入  |  1-4 / K 直達  |  B/0 返回  |  Q 離開'

      _agsbx_tui_wait_nav_key_into key 1
      case "$key" in
        UP)       cursor=$(( cursor > 1 ? cursor - 1 : 6 )) ;;
        DOWN)     cursor=$(( cursor < 6 ? cursor + 1 : 1 )) ;;
        BACK|EOF) return 0 ;;
        QUIT)     return 2 ;;
        CHAR:1)   cursor=1; choice=1 ;;
        CHAR:2)   cursor=2; choice=2 ;;
        CHAR:3)   cursor=3; choice=3 ;;
        CHAR:4)   cursor=4; choice=4 ;;
        CHAR:k|CHAR:K) cursor=5; choice=5 ;;
        ENTER)    choice="$cursor" ;;
        *) continue ;;
      esac
    fi

    case "$choice" in
      1)
        rc=0; _agsbx_tui_wb_inbound "$op" || rc=$?
        choice=''
        [ "$rc" -eq 2 ] && return 2
        [ "$rc" -eq 10 ] && { cursor=2; choice=2; }
        ;;
      2)
        rc=0; _agsbx_tui_wb_outbound "$op" || rc=$?
        choice=''
        [ "$rc" -eq 2 ] && return 2
        [ "$rc" -eq 10 ] && { cursor=3; choice=3; }
        ;;
      3)
        rc=0; _agsbx_tui_wb_common_cert_sub "$op" || rc=$?
        choice=''
        [ "$rc" -eq 2 ] && return 2
        [ "$rc" -eq 10 ] && { cursor=4; choice=4; }
        ;;
      4)
        rc=0; _agsbx_tui_wb_review "$op" || rc=$?
        choice=''
        case "$rc" in
          2)  return 2 ;;
          11) cursor=1; choice=1 ;;
          12) cursor=2; choice=2 ;;
          13) cursor=3; choice=3 ;;
        esac
        ;;
      5)
        choice=''
        if _agsbx_tui_prompt_line '貼入 key=value 變數組（空白分隔，-key 移除）' ov_line && [ -n "$ov_line" ]; then
          _agsbx_tui_import_kv_text "$ov_line" || true
          _agsbx_tui_pause
        fi
        ;;
      6)
        return 0
        ;;
      *)
        choice=''
        ;;
    esac
  done
}

# Certificate maintenance submenu under Deploy & Config (animated cat banner + full cursor nav)
_agsbx_tui_menu_cert() {
  local cursor=1 key='' act=0 confirm='' rc=0
  while :; do
    _agsbx_tui_print_header '2. Deploy & Config  >  憑證維護 (cert)' 'banner'
    agsbx_ui_note 'v2.0.0 範圍：同來源、同 SNI 憑證檢視、重載、輪替與回切；跨來源切換與換 SNI 已延後。'
    printf '\n'
    _agsbx_tui_menu_row "$cursor" 1 '1. 憑證狀態 (status)' '檢視目前憑證世代、指紋與到期日' 26
    _agsbx_tui_menu_row "$cursor" 2 '2. 重載憑證 (reload)' '重新載入現用憑證並驗證握手指紋' 26
    _agsbx_tui_menu_row "$cursor" 3 '3. 輪替憑證 (rotate)' '同來源同 SNI 續期／簽發新世代憑證' 26
    _agsbx_tui_menu_row "$cursor" 4 '4. 回切憑證 (rollback)' '回切至上一已驗證憑證世代' 26
    _agsbx_tui_menu_row "$cursor" 5 '0. 返回上級' '回到 2. Deploy & Config' 26
    _agsbx_tui_footer '↑↓ 移動  |  Enter 確認  |  1-4 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 1
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 5 )) ;;
      DOWN)   cursor=$(( cursor < 5 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:1) cursor=1; act=1 ;;
      CHAR:2) cursor=2; act=2 ;;
      CHAR:3) cursor=3; act=3 ;;
      CHAR:4) cursor=4; act=4 ;;
    esac

    case "$act" in
      5) return 0 ;;
      1)
        _agsbx_tui_print_header '憑證維護  >  憑證狀態' 'compact'
        agsbx_cli_dispatch 'cert' 'status' || true
        _agsbx_tui_pause
        ;;
      2)
        _agsbx_tui_print_header '憑證維護  >  重載憑證' 'compact'
        rc=0; agsbx_cli_dispatch 'cert' 'reload' || rc=$?
        [ "$rc" -eq 0 ] || agsbx_log_err "cert reload 失敗（exit=${rc}）。"
        _agsbx_tui_pause
        ;;
      3)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 ROTATE 確認同來源同 SNI 輪替憑證（其他鍵取消）' confirm && [ "$confirm" = 'ROTATE' ]; then
          rc=0; agsbx_cli_dispatch 'cert' 'rotate' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "cert rotate 未成功（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      4)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 ROLLBACK 確認回切上一憑證世代（其他鍵取消）' confirm && [ "$confirm" = 'ROLLBACK' ]; then
          rc=0; agsbx_cli_dispatch 'cert' 'rollback' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "cert rollback 未成功（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
    esac
  done
}

# Menu 2 Entry: Deployed 3-choice vs Undeployed direct workbench
_agsbx_tui_menu_deploy() {
  local cursor=1 key='' act=0 rc=0 confirm=''
  if ! _agsbx_cli_is_deployed; then
    _agsbx_tui_deploy_workbench 'install'
    return $?
  fi

  while :; do
    _agsbx_tui_print_header '2. Deploy & Config（已部署入口）' 'banner'
    _agsbx_tui_menu_row "$cursor" 1 '1. 修改部署 (rep)' '預載已提交設定進入四段工作台' 26
    _agsbx_tui_menu_row "$cursor" 2 '2. 維護已有憑證 (cert)' '檢視狀態、重載、輪替與回切憑證' 26
    _agsbx_tui_menu_row "$cursor" 3 '3. 還原 IP 策略' '僅還原主機 IP 優先級（不動協議與服務）' 26
    _agsbx_tui_menu_row "$cursor" 4 '0. 返回首頁' '回到主選單' 26
    _agsbx_tui_footer '↑↓ 移動  |  Enter 確認  |  1-3 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 1
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 4 )) ;;
      DOWN)   cursor=$(( cursor < 4 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:1) cursor=1; act=1 ;;
      CHAR:2) cursor=2; act=2 ;;
      CHAR:3) cursor=3; act=3 ;;
    esac

    case "$act" in
      4) return 0 ;;
      1)
        rc=0; _agsbx_tui_deploy_workbench 'rep' || rc=$?
        [ "$rc" -eq 2 ] && return 2
        ;;
      2)
        rc=0; _agsbx_tui_menu_cert || rc=$?
        [ "$rc" -eq 2 ] && return 2
        ;;
      3)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 RESTORE 確認僅還原 IP 優先策略（其他鍵取消）' confirm && [ "$confirm" = 'RESTORE' ]; then
          rc=0; agsbx_cli_dispatch 'restore-ip' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "restore-ip 未成功（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
    esac
  done
}

# --- 5. Menu Items 1, 3, 4, 5, 6 & Unified 6-Item Home ---

# Helper: print redacted effective parameters from committed state (read-only, brief shared lock)
_agsbx_tui_print_committed_params_redacted() {
  local IFS=$' \t\n'
  local own_lock=0 p p_val='' ports_str=''
  if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then
    own_lock=1
  fi
  agsbx_ui_subsection '已提交部署等效參數（脫敏唯讀）'
  if [ -f "${AGSBX_FILE_STATE_DEPLOY:-}" ] && [ ! -L "${AGSBX_FILE_STATE_DEPLOY:-}" ] \
    && agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" TUI_EFF_DEP 'deployment' 1 2>/dev/null; then
    agsbx_ui_kv_row '已選協議：' "$(agsbx_kv_get TUI_EFF_DEP 'protocols' 2>/dev/null || printf '無')" 16 '36'
    agsbx_ui_kv_row '啟用核心：' "$(agsbx_kv_get TUI_EFF_DEP 'cores' 2>/dev/null || printf '無')" 16 '32'
    agsbx_ui_kv_row '節點名稱：' "$(agsbx_kv_get TUI_EFF_DEP 'node_name' 2>/dev/null || printf '預設')" 16
    agsbx_ui_kv_row 'IP 策略：' "$(agsbx_kv_get TUI_EFF_DEP 'ipv.action' 2>/dev/null || printf 'keep') : $(agsbx_kv_get TUI_EFF_DEP 'ipv.value' 2>/dev/null || printf '-')" 16
    agsbx_ui_kv_row 'CDN / Argo：' "cdnym=$(agsbx_kv_get TUI_EFF_DEP 'cdn_domain' 2>/dev/null || printf '-')  argo=$(agsbx_kv_get TUI_EFF_DEP 'argo_target' 2>/dev/null || printf '-') ($(agsbx_kv_get TUI_EFF_DEP 'argo_mode' 2>/dev/null || printf '-'))" 16
    agsbx_ui_kv_row 'WARP / 訂閱：' "warp=$(agsbx_kv_get TUI_EFF_DEP 'warp_rule' 2>/dev/null || printf '-')  sub=$(agsbx_kv_get TUI_EFF_DEP 'sub_enabled' 2>/dev/null || printf 'no') ($(agsbx_kv_get TUI_EFF_DEP 'sub_format' 2>/dev/null || printf '-'))" 16
    agsbx_ui_kv_row '展示 / 調優：' "showlinks=$(agsbx_kv_get TUI_EFF_DEP 'showlinks' 2>/dev/null || printf 'auto')  systune=$(agsbx_kv_get TUI_EFF_DEP 'systune' 2>/dev/null || printf 'off')" 16
  fi
  if [ -f "${AGSBX_FILE_STATE_PORTS:-}" ] && [ ! -L "${AGSBX_FILE_STATE_PORTS:-}" ] \
    && agsbx_kv_load "${AGSBX_FILE_STATE_PORTS}" TUI_EFF_PORTS 'ports' 1 2>/dev/null; then
    for p in $AGSBX_PROTO_ALL sub_proxy; do
      p_val=$(agsbx_kv_get TUI_EFF_PORTS "port.${p}" 2>/dev/null) || p_val=''
      [ -n "$p_val" ] && ports_str="${ports_str}${ports_str:+ | }${p}:${p_val}"
    done
    _agsbx_kv_get_into TUI_EFF_PORTS 'range.mieru' p_val || p_val=''
    [ -n "$p_val" ] && ports_str="${ports_str}${ports_str:+ | }mierurange:${p_val}"
    [ -n "$ports_str" ] && agsbx_ui_kv_row '埠號配置：' "$ports_str" 16 '33'
  fi
  agsbx_ui_note '所有私鑰、密碼、Token 與二級上游憑據均已遮蔽。'
  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return 0
}

# Submenu: 1. Status & Nodes (read-only redacted summary + full cursor menu)
_agsbx_tui_menu_status() {
  local cursor=1 key='' act=0 deployed='no' fmt_in='' out_in='' max_c=1
  while :; do
    deployed='no'
    _agsbx_cli_is_deployed && deployed='yes'
    _agsbx_tui_print_header '1. Status & Nodes' 'compact'
    agsbx_diag_status_run || true
    printf '\n'
    agsbx_ui_hr

    if [ "$deployed" = 'yes' ]; then
      max_c=6
      [ "$cursor" -gt "$max_c" ] && cursor=1
      _agsbx_tui_menu_row "$cursor" 1 '1. 明文節點連結' '展開全部已提交節點與訂閱連結 (list basic)' 24
      _agsbx_tui_menu_row "$cursor" 2 '2. 脫敏詳細清單' '含核心、埠號與 SNI（密文遮蔽）(list full --redact)' 24
      _agsbx_tui_menu_row "$cursor" 3 '3. 節點 JSON 清單' '結構化脫敏 JSON 輸出 (list --format=json)' 24
      _agsbx_tui_menu_row "$cursor" 4 '4. 匯出用戶端配置' '匯出 URI / Clash Mihomo YAML / 專用 JSON' 24
      _agsbx_tui_menu_row "$cursor" 5 '5. 已部署等效參數' '檢視目前生效參數（密文已脫敏）' 24
      _agsbx_tui_menu_row "$cursor" 6 '0. 返回首頁' '回到主選單' 24
      _agsbx_tui_footer '↑↓ 移動  |  Enter 確認  |  1-5 直達  |  B/0 返回  |  Q 離開'
    else
      max_c=1
      cursor=1
      agsbx_ui_note '目前尚未部署代理，請由「2. Deploy & Config」建立部署。'
      printf '\n'
      _agsbx_tui_menu_row 1 1 '0. 返回首頁' '回到主選單' 24
      _agsbx_tui_footer 'Enter / B / 0 返回首頁  |  Q 離開'
    fi

    _agsbx_tui_wait_nav_key_into key 0
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : max_c )) ;;
      DOWN)   cursor=$(( cursor < max_c ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)
        if [ "$deployed" != 'yes' ] || [ "$cursor" -eq 6 ]; then
          return 0
        fi
        act="$cursor"
        ;;
      CHAR:1) [ "$deployed" = 'yes' ] && { cursor=1; act=1; } ;;
      CHAR:2) [ "$deployed" = 'yes' ] && { cursor=2; act=2; } ;;
      CHAR:3) [ "$deployed" = 'yes' ] && { cursor=3; act=3; } ;;
      CHAR:4) [ "$deployed" = 'yes' ] && { cursor=4; act=4; } ;;
      CHAR:5) [ "$deployed" = 'yes' ] && { cursor=5; act=5; } ;;
    esac

    case "$act" in
      1)
        _agsbx_tui_print_header '1. Status & Nodes  >  明文節點連結' 'compact'
        agsbx_export_list_run 'basic' || true
        _agsbx_tui_pause
        ;;
      2)
        _agsbx_tui_print_header '1. Status & Nodes  >  脫敏詳細清單' 'compact'
        agsbx_export_list_run 'full' '--redact' || true
        _agsbx_tui_pause
        ;;
      3)
        _agsbx_tui_print_header '1. Status & Nodes  >  脫敏 JSON 清單' 'compact'
        agsbx_export_list_run 'full' '--redact' '--format=json' || true
        _agsbx_tui_pause
        ;;
      4)
        fmt_in=''
        out_in=''
        if _agsbx_tui_prompt_line '匯出格式（uri / clash / json / all，預設 all）' fmt_in; then
          [ -n "$fmt_in" ] || fmt_in='all'
          if _agsbx_tui_prompt_line '輸出目錄絕對路徑（留空直接輸出至畫面）' out_in; then
            _agsbx_tui_print_header "1. Status & Nodes  >  匯出 (${fmt_in})" 'compact'
            if [ -n "$out_in" ]; then
              agsbx_export_files_run "--format=${fmt_in}" "--out=${out_in}" || true
            else
              agsbx_export_files_run "--format=${fmt_in}" || true
            fi
            _agsbx_tui_pause
          fi
        fi
        ;;
      5)
        _agsbx_tui_print_header '1. Status & Nodes  >  已部署等效參數' 'compact'
        _agsbx_tui_print_committed_params_redacted
        _agsbx_tui_pause
        ;;
    esac
  done
}

_agsbx_tui_read_deployed_targets() {
  local own_lock=0 cores='' sub_en='no' out=''
  if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then
    own_lock=1
  fi
  if [ -f "${AGSBX_FILE_STATE_DEPLOY:-}" ] && [ ! -L "${AGSBX_FILE_STATE_DEPLOY:-}" ] \
    && agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" TUI_SVC_DEP 'deployment' 1 2>/dev/null; then
    _agsbx_kv_get_into TUI_SVC_DEP 'cores' cores || cores=''
    _agsbx_kv_get_into TUI_SVC_DEP 'sub_enabled' sub_en || sub_en='no'
  fi
  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  out="$cores"
  [ "$sub_en" = 'yes' ] && out="${out}${out:+ }sub_httpd"
  printf '%s\n' "${out:-none}"
}

# Submenu: 3. Services & Updates (animated cat banner + full cursor nav)
_agsbx_tui_menu_services() {
  local cursor=1 key='' act='' deployed='no' dep_targets='' act_in='' tgt_in='' cmd_in='' ver_in='' rc=0
  local -a svc_acts=() svc_titles=() svc_descs=()

  while :; do
    deployed='no'
    _agsbx_cli_is_deployed && deployed='yes'
    svc_acts=()
    svc_titles=()
    svc_descs=()

    _agsbx_tui_print_header '3. Services & Updates' 'banner'
    if [ "$deployed" = 'yes' ]; then
      dep_targets=$(_agsbx_tui_read_deployed_targets)
      agsbx_ui_kv_row '受管目標：' "all | ${dep_targets}" 14 '36'
      printf '\n'
      svc_acts+=( 'res' 'ctl' 'upcore' 'downcore' 'status' )
      svc_titles+=(
        '1. 重啟全部服務 (res)'
        '2. 單核心啟停／重載'
        '3. 核心升級 (upx/ups/upm)'
        '4. 核心降級 (downx/downs)'
        '5. 檢視即時狀態 (status)'
      )
      svc_descs+=(
        '重啟全部已部署核心與 Argo 隧道'
        '對單一核心執行 start / stop / restart / reload'
        '升級 Xray / Sing-box / Mita（驗校配置後切換）'
        '降級 Xray / Sing-box 至指定 SemVer 版本'
        '查看核心狀態、資源流量與 PQC 摘要'
      )
    else
      agsbx_ui_note '目前為「僅裝管理工具」狀態（尚未部署代理服務）。'
      printf '\n'
    fi

    svc_acts+=( 'update' 'upacme' 'back' )
    svc_titles+=(
      'u. 更新管理程式 (update)'
      'a. 更新 acme.sh (upacme)'
      '0. 返回首頁'
    )
    svc_descs+=(
      '更新 AirGoSBX 管理程式（不動代理設定與憑據）'
      '獨立更新本地 acme.sh 憑證客戶端'
      '回到主選單'
    )

    local total="${#svc_acts[@]}"
    [ "$cursor" -lt 1 ] && cursor=1
    [ "$cursor" -gt "$total" ] && cursor="$total"

    local i=0
    while [ "$i" -lt "$total" ]; do
      _agsbx_tui_menu_row "$cursor" "$(( i + 1 ))" "${svc_titles[$i]}" "${svc_descs[$i]}" 28
      i=$(( i + 1 ))
    done
    _agsbx_tui_footer '↑↓ 移動  |  Enter 確認  |  1-5 / U / A 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 1
    act=''
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : total )) ;;
      DOWN)   cursor=$(( cursor < total ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="${svc_acts[$(( cursor - 1 ))]}" ;;
      CHAR:1) [ "$deployed" = 'yes' ] && act='res' ;;
      CHAR:2) [ "$deployed" = 'yes' ] && act='ctl' ;;
      CHAR:3) [ "$deployed" = 'yes' ] && act='upcore' ;;
      CHAR:4) [ "$deployed" = 'yes' ] && act='downcore' ;;
      CHAR:5) [ "$deployed" = 'yes' ] && act='status' ;;
      CHAR:u|CHAR:U) act='update' ;;
      CHAR:a|CHAR:A) act='upacme' ;;
    esac

    case "$act" in
      back) return 0 ;;
      res)
        _agsbx_tui_print_header '3. Services & Updates  >  重啟全部服務' 'compact'
        rc=0; agsbx_engine_res || rc=$?
        [ "$rc" -eq 0 ] || agsbx_log_err "res 未成功（exit=${rc}）。"
        _agsbx_tui_pause
        ;;
      ctl)
        if _agsbx_tui_prompt_line '輸入動作（start / stop / restart / reload）' act_in && [ -n "$act_in" ]; then
          if _agsbx_tui_prompt_line "輸入目標（all 或 ${dep_targets}，預設 all）" tgt_in; then
            [ -n "$tgt_in" ] || tgt_in='all'
            _agsbx_tui_print_header "3. Services & Updates  >  ${act_in} ${tgt_in}" 'compact'
            rc=0; agsbx_cli_dispatch "$act_in" "$tgt_in" || rc=$?
            [ "$rc" -eq 0 ] || agsbx_log_err "${act_in} ${tgt_in} 未成功（exit=${rc}）。"
            _agsbx_tui_pause
          fi
        fi
        ;;
      upcore)
        if _agsbx_tui_prompt_line '選擇升級命令（upx=Xray / ups=Sing-box / upm=Mita）' cmd_in; then
          case "$cmd_in" in
            upx|ups|upm)
              if _agsbx_tui_prompt_line '輸入目標版本（留空升級至最新）' ver_in; then
                _agsbx_tui_print_header "3. Services & Updates  >  ${cmd_in}" 'compact'
                rc=0
                if [ -n "$ver_in" ]; then
                  agsbx_cli_dispatch "$cmd_in" "$ver_in" || rc=$?
                else
                  agsbx_cli_dispatch "$cmd_in" || rc=$?
                fi
                [ "$rc" -eq 0 ] || agsbx_log_err "${cmd_in} 未成功（exit=${rc}）。"
                _agsbx_tui_pause
              fi
              ;;
            '') ;;
            *) agsbx_log_err "未知升級命令：${cmd_in}"; _agsbx_tui_pause ;;
          esac
        fi
        ;;
      downcore)
        if _agsbx_tui_prompt_line '選擇降級命令（downx=Xray / downs=Sing-box）' cmd_in; then
          case "$cmd_in" in
            downx|downs)
              if _agsbx_tui_prompt_line '輸入目標 SemVer 版本（必填，如 26.3.27）' ver_in && [ -n "$ver_in" ]; then
                _agsbx_tui_print_header "3. Services & Updates  >  ${cmd_in} ${ver_in}" 'compact'
                rc=0; agsbx_cli_dispatch "$cmd_in" "$ver_in" || rc=$?
                [ "$rc" -eq 0 ] || agsbx_log_err "${cmd_in} ${ver_in} 未成功（exit=${rc}）。"
                _agsbx_tui_pause
              fi
              ;;
            '') ;;
            *) agsbx_log_err "未知降級命令：${cmd_in}"; _agsbx_tui_pause ;;
          esac
        fi
        ;;
      status)
        _agsbx_tui_print_header '3. Services & Updates  >  即時狀態' 'compact'
        agsbx_diag_status_run || true
        _agsbx_tui_pause
        ;;
      update)
        ver_in=''
        if _agsbx_tui_prompt_line '輸入目標 v2.x.y 版本（留空更新至最新相容版）' ver_in; then
          _agsbx_tui_print_header '3. Services & Updates  >  更新管理程式' 'compact'
          rc=0
          if [ -n "$ver_in" ]; then
            agsbx_engine_update_app "$ver_in" || rc=$?
          else
            agsbx_engine_update_app 'latest' || rc=$?
          fi
          if [ "$rc" -eq 0 ]; then
            agsbx_log_ok '管理程式更新檢查／切換已完成。'
          else
            agsbx_log_err "管理程式更新未成功（exit=${rc}）。"
          fi
          _agsbx_tui_pause
        fi
        ;;
      upacme)
        _agsbx_tui_print_header '3. Services & Updates  >  更新 acme.sh' 'compact'
        rc=0; agsbx_cli_dispatch 'upacme' || rc=$?
        if [ "$rc" -eq 0 ]; then
          agsbx_log_ok 'acme.sh 更新完成。'
        else
          agsbx_log_err "upacme 未成功（exit=${rc}）。"
        fi
        _agsbx_tui_pause
        ;;
    esac
  done
}

# Submenu: 4. Doctor (Priority-1 tx/sub recovery ALWAYS at top, full cursor nav in healthy mode)
_agsbx_tui_menu_doctor() {
  local takeover_st='' own_lock=0 confirm='' rec_rc=0 lock_rc=0
  local cursor=1 key='' act=0 cnt='0' i=1 fix_act='' sev='' code='' summ='' did_fix='no' fix_rc=0

  if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then
    own_lock=1
  fi
  takeover_st=$(agsbx_tx_classify_takeover_state 2>/dev/null) || true
  [ -n "$takeover_st" ] || takeover_st='corrupted_unknown'
  [ "$own_lock" -eq 1 ] && agsbx_lock_release

  # Priority 1: Unfinished tx or pending sub leads immediately with recovery
  if [ "$takeover_st" = 'pending_tx' ] || [ "$takeover_st" = 'pending_sub' ]; then
    _agsbx_tui_print_header '4. Doctor（診斷與交易恢復）' 'compact'
    own_lock=0
    if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then
      own_lock=1
    fi
    if declare -F agsbx_diag_doctor_collect_findings >/dev/null 2>&1; then
      agsbx_diag_doctor_collect_findings TUI_DOC_FIND || true
      _agsbx_diag_doctor_print_findings TUI_DOC_FIND || true
      printf '\n'
    fi
    agsbx_tx_status || true
    [ "$own_lock" -eq 1 ] && agsbx_lock_release
    agsbx_ui_hr
    agsbx_log_warn '偵測到未結交易或待決訂閱狀態！完成恢復前系統已阻擋衝突變更。'
    if _agsbx_tui_prompt_line '輸入 RECOVER 確認執行交易恢復（其他鍵返回）' confirm && [ "$confirm" = 'RECOVER' ]; then
      agsbx_lock_acquire exclusive || lock_rc=$?
      if [ "$lock_rc" -ne 0 ]; then
        agsbx_log_err "無法取得排他操作鎖（exit=${lock_rc}），請稍後重試。"
      else
        agsbx_tx_recover_all || rec_rc=$?
        agsbx_lock_release
        agsbx_ui_subsection '恢復後複查'
        agsbx_tx_status || true
        if declare -F agsbx_diag_doctor_collect_findings >/dev/null 2>&1; then
          if agsbx_lock_acquire shared 2>/dev/null; then
            agsbx_diag_doctor_collect_findings TUI_DOC_RECHK || true
            _agsbx_diag_doctor_print_findings TUI_DOC_RECHK || true
            agsbx_lock_release
          fi
        fi
        if [ "$rec_rc" -eq 0 ]; then
          agsbx_log_ok '交易恢復完成且狀態已潔淨。'
        else
          agsbx_log_err "交易恢復未完全完成（exit=${rec_rc}），已保留證據。"
        fi
      fi
    fi
    _agsbx_tui_pause
    return 0
  elif [ "$takeover_st" = 'corrupted_unknown' ]; then
    _agsbx_tui_print_header '4. Doctor（診斷與交易恢復）' 'compact'
    agsbx_log_err "偵測到損壞或未驗證的狀態（${AGSBX_FILE_INSTALL_JSON:-meta/install.json}），請人工檢查證據後再操作。"
    _agsbx_tui_pause
    return 0
  fi

  # Healthy or non-blocking anomalies: full cursor-navigable Doctor menu
  while :; do
    _agsbx_tui_print_header '4. Doctor（本地唯讀診斷與針對性修復）' 'compact'
    own_lock=0
    if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then
      own_lock=1
    fi
    if declare -F agsbx_diag_doctor_collect_findings >/dev/null 2>&1; then
      agsbx_diag_doctor_collect_findings TUI_DOC_FIND || true
      _agsbx_diag_doctor_print_findings TUI_DOC_FIND || true
    fi
    [ "$own_lock" -eq 1 ] && agsbx_lock_release

    printf '\n'
    _agsbx_tui_menu_row "$cursor" 1 '1. 本地唯讀檢查 (local)' '環境、依賴與 PQC 檢查（零外網請求）' 26
    _agsbx_tui_menu_row "$cursor" 2 '2. 公網 IP 探測 (basic)' '探測公網 IPv4 / IPv6 連通性' 26
    _agsbx_tui_menu_row "$cursor" 3 '3. 完整診斷 (full)' '本地環境 ＋ 公網 IP ＋ GeoIP / ASN ＋ PQC' 26
    _agsbx_tui_menu_row "$cursor" 4 '4. 執行確認修復並複查' '逐項確認可自動修復的項目（排除未確認改動）' 26
    _agsbx_tui_menu_row "$cursor" 5 '5. 檢視交易狀態 (tx)' '檢查 meta/install.json 與 run/tx/ 狀態' 26
    _agsbx_tui_menu_row "$cursor" 6 '0. 返回首頁' '回到主選單' 26
    _agsbx_tui_footer '↑↓ 移動  |  Enter 確認  |  1-5 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 0
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 6 )) ;;
      DOWN)   cursor=$(( cursor < 6 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:1) cursor=1; act=1 ;;
      CHAR:2) cursor=2; act=2 ;;
      CHAR:3) cursor=3; act=3 ;;
      CHAR:4) cursor=4; act=4 ;;
      CHAR:5) cursor=5; act=5 ;;
    esac

    case "$act" in
      6) return 0 ;;
      1)
        _agsbx_tui_print_header '4. Doctor  >  本地唯讀檢查 (check local)' 'compact'
        agsbx_diag_check_run 'local' || true
        _agsbx_tui_pause
        ;;
      2)
        _agsbx_tui_print_header '4. Doctor  >  公網 IP 探測 (check basic)' 'compact'
        agsbx_diag_check_run 'basic' || true
        _agsbx_tui_pause
        ;;
      3)
        _agsbx_tui_print_header '4. Doctor  >  完整診斷 (check full)' 'compact'
        agsbx_diag_check_run 'full' || true
        _agsbx_tui_pause
        ;;
      4)
        _agsbx_kv_get_into TUI_DOC_FIND 'count' cnt || cnt='0'
        did_fix='no'
        i=1
        while [ "$i" -le "$cnt" ]; do
          sev=$(agsbx_kv_get TUI_DOC_FIND "f.${i}.sev" 2>/dev/null) || sev='WARN'
          code=$(agsbx_kv_get TUI_DOC_FIND "f.${i}.code" 2>/dev/null) || code='UNKNOWN'
          summ=$(agsbx_kv_get TUI_DOC_FIND "f.${i}.summary" 2>/dev/null) || summ=''
          fix_act=$(agsbx_kv_get TUI_DOC_FIND "f.${i}.action" 2>/dev/null) || fix_act='manual'
          case "$fix_act" in
            restore_ip|restart:*)
              printf '\n  發現 [%s] (%s): %s\n' "$sev" "$code" "$summ"
              confirm=''
              if _agsbx_tui_prompt_line "輸入 YES 確認執行修復 (${fix_act})（其他鍵略過）" confirm && [ "$confirm" = 'YES' ]; then
                fix_rc=0
                agsbx_diag_doctor_apply_confirmed_fix "$fix_act" || fix_rc=$?
                did_fix='yes'
                if [ "$fix_rc" -eq 0 ]; then
                  agsbx_log_ok "已執行修復：${fix_act}"
                else
                  agsbx_log_err "修復 ${fix_act} 失敗（exit=${fix_rc}）。"
                fi
              fi
              ;;
          esac
          i=$(( i + 1 ))
        done
        if [ "$did_fix" = 'yes' ]; then
          agsbx_ui_subsection '修復後自動複查'
          if agsbx_lock_acquire shared 2>/dev/null; then
            agsbx_diag_doctor_collect_findings TUI_DOC_RECHK || true
            _agsbx_diag_doctor_print_findings TUI_DOC_RECHK || true
            agsbx_lock_release
          fi
        else
          agsbx_log_info '目前無可自動執行或已確認的修復項目。'
        fi
        _agsbx_tui_pause
        ;;
      5)
        _agsbx_tui_print_header '4. Doctor  >  交易狀態 (tx status)' 'compact'
        agsbx_tx_status || true
        _agsbx_tui_pause
        ;;
    esac
  done
}

# Submenu: 5. System Tuning (standalone, full cursor nav + p/1-6 shortcuts)
_agsbx_tui_menu_tuning() {
  local cursor=1 key='' act=0 confirm='' rc=0 own_lock=0
  while :; do
    _agsbx_tui_print_header '5. System Tuning（獨立主機調優）' 'compact'
    agsbx_sys_tuning_cli 'status' 'all' || true
    printf '\n'
    agsbx_ui_hr
    _agsbx_tui_menu_row "$cursor" 1 'p. 逐項預覽變更' '對照目前值／目標值／略過原因（唯讀）' 26
    _agsbx_tui_menu_row "$cursor" 2 '1. 套用網路 sysctl 調優' '19 鍵自適應記憶體 ＋ BBR（先預覽後確認）' 26
    _agsbx_tui_menu_row "$cursor" 3 '2. 套用 journald 上限' '限制日誌 100M / 14day（先預覽後確認）' 26
    _agsbx_tui_menu_row "$cursor" 4 '3. 套用全部調優' 'net + journald 一次套用（先預覽後確認）' 26
    _agsbx_tui_menu_row "$cursor" 5 '4. 還原全部調優' '還原未遭外改項目，保留管理員事後修改' 26
    _agsbx_tui_menu_row "$cursor" 6 '5. 僅還原網路調優' '移除 99-agsbx-net.conf 並還原未改鍵' 26
    _agsbx_tui_menu_row "$cursor" 7 '6. 僅還原 journald' '移除 99-agsbx-journal.conf 並重載' 26
    _agsbx_tui_menu_row "$cursor" 8 '0. 返回首頁' '回到主選單' 26
    _agsbx_tui_footer '↑↓ 移動  |  Enter 確認  |  P / 1-6 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 0
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 8 )) ;;
      DOWN)   cursor=$(( cursor < 8 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:p|CHAR:P) cursor=1; act=1 ;;
      CHAR:1) cursor=2; act=2 ;;
      CHAR:2) cursor=3; act=3 ;;
      CHAR:3) cursor=4; act=4 ;;
      CHAR:4) cursor=5; act=5 ;;
      CHAR:5) cursor=6; act=6 ;;
      CHAR:6) cursor=7; act=7 ;;
    esac

    case "$act" in
      8) return 0 ;;
      1)
        _agsbx_tui_print_header '5. System Tuning  >  逐項唯讀預覽' 'compact'
        own_lock=0
        if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then own_lock=1; fi
        agsbx_sys_tuning_preview 'all' || true
        [ "$own_lock" -eq 1 ] && agsbx_lock_release
        _agsbx_tui_pause
        ;;
      2)
        _agsbx_tui_print_header '5. System Tuning  >  網路調優預覽' 'compact'
        own_lock=0
        if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then own_lock=1; fi
        agsbx_sys_tuning_preview 'net' || true
        [ "$own_lock" -eq 1 ] && agsbx_lock_release
        printf '\n'
        confirm=''
        if _agsbx_tui_prompt_line '輸入 YES 確認套用網路調優（其他鍵取消）' confirm && [ "$confirm" = 'YES' ]; then
          rc=0; agsbx_sys_tuning_cli 'apply' 'net' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "套用網路調優失敗（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      3)
        _agsbx_tui_print_header '5. System Tuning  >  journald 調優預覽' 'compact'
        own_lock=0
        if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then own_lock=1; fi
        agsbx_sys_tuning_preview 'journald' || true
        [ "$own_lock" -eq 1 ] && agsbx_lock_release
        printf '\n'
        confirm=''
        if _agsbx_tui_prompt_line '輸入 YES 確認套用 journald 上限（其他鍵取消）' confirm && [ "$confirm" = 'YES' ]; then
          rc=0; agsbx_sys_tuning_cli 'apply' 'journald' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "套用 journald 調優失敗（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      4)
        _agsbx_tui_print_header '5. System Tuning  >  全部調優預覽' 'compact'
        own_lock=0
        if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then own_lock=1; fi
        agsbx_sys_tuning_preview 'all' || true
        [ "$own_lock" -eq 1 ] && agsbx_lock_release
        printf '\n'
        confirm=''
        if _agsbx_tui_prompt_line '輸入 YES 確認套用全部系統調優（其他鍵取消）' confirm && [ "$confirm" = 'YES' ]; then
          rc=0; agsbx_sys_tuning_cli 'apply' 'all' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "套用系統調優失敗（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      5)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 RESTORE 確認還原全部未改調優（其他鍵取消）' confirm && [ "$confirm" = 'RESTORE' ]; then
          rc=0; agsbx_sys_tuning_cli 'restore' 'all' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "還原系統調優失敗（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      6)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 RESTORE 確認僅還原網路調優（其他鍵取消）' confirm && [ "$confirm" = 'RESTORE' ]; then
          rc=0; agsbx_sys_tuning_cli 'restore' 'net' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "還原網路調優失敗（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      7)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 RESTORE 確認僅還原 journald 調優（其他鍵取消）' confirm && [ "$confirm" = 'RESTORE' ]; then
          rc=0; agsbx_sys_tuning_cli 'restore' 'journald' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "還原 journald 調優失敗（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
    esac
  done
}

# Submenu: 6. Uninstall (proper loop, animated cat banner, full cursor nav, safe EOF return 0)
# Returns 3 when full uninstall removed app/ so caller exits TUI cleanly.
_agsbx_tui_menu_uninstall() {
  local cursor=1 key='' act=0 confirm='' uninst_rc=0 deployed='no'

  while :; do
    deployed='no'
    _agsbx_cli_is_deployed && deployed='yes'

    _agsbx_tui_print_header '6. Uninstall' 'banner'
    if [ "$deployed" = 'yes' ]; then
      _agsbx_tui_menu_row "$cursor" 1 '1. 清空部署，重新搭建' '清除受管代理含 Caddy，保留 app/、agsbx 與獨立調優' 26
    else
      _agsbx_tui_menu_row "$cursor" 1 '1. [已停用：尚未部署代理]' '清空部署，重新搭建' 28
    fi
    _agsbx_tui_menu_row "$cursor" 2 '2. 完整卸載 (del)' '還原未改調優並移除代理、app/ 與 /usr/local/bin/agsbx' 26
    _agsbx_tui_menu_row "$cursor" 3 '0. 返回首頁（預設取消）' '不作任何變更並回到主選單' 26
    _agsbx_tui_footer '↑↓ 移動  |  Enter 確認  |  1-2 直達  |  B/0 返回  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 1
    act=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 3 )) ;;
      DOWN)   cursor=$(( cursor < 3 ? cursor + 1 : 1 )) ;;
      BACK|EOF) return 0 ;;
      QUIT)   return 2 ;;
      ENTER)  act="$cursor" ;;
      CHAR:1) cursor=1; act=1 ;;
      CHAR:2) cursor=2; act=2 ;;
    esac

    case "$act" in
      3) return 0 ;;
      1)
        if [ "$deployed" != 'yes' ]; then
          agsbx_log_warn '目前尚未部署代理，已停用清空部署；如需移除管理工具請選 2。'
          _agsbx_tui_pause
          cursor=3
          continue
        fi
        _agsbx_tui_print_header '6. Uninstall  >  清空部署預覽' 'compact'
        agsbx_engine_uninstall_preview 'clear-deploy' || true
        printf '\n'
        confirm=''
        if _agsbx_tui_prompt_line '輸入 CLEAR 確認清空部署（預設取消）' confirm && [ "$confirm" = 'CLEAR' ]; then
          uninst_rc=0
          agsbx_engine_uninstall_run 'clear-deploy' || uninst_rc=$?
          if [ "$uninst_rc" -eq 0 ]; then
            agsbx_log_ok '已返回「僅裝管理工具」狀態（保留 app/、啟動器與獨立調優）。'
          else
            agsbx_log_err "清空部署未完全完成（exit=${uninst_rc}），請排查後重試。"
          fi
        else
          agsbx_log_info '已取消清空部署。'
        fi
        cursor=3
        _agsbx_tui_pause
        ;;
      2)
        _agsbx_tui_print_header '6. Uninstall  >  完整卸載預覽' 'compact'
        agsbx_engine_uninstall_preview 'full' || true
        printf '\n'
        confirm=''
        if _agsbx_tui_prompt_line '輸入 DELETE 確認完整卸載（預設取消）' confirm && [ "$confirm" = 'DELETE' ]; then
          uninst_rc=0
          agsbx_engine_uninstall_run 'full' || uninst_rc=$?
          if [ "$uninst_rc" -eq 0 ]; then
            agsbx_log_ok '完整卸載已完成，即將離開互動選單。'
            return 3
          fi
          agsbx_log_err "完整卸載未完全完成（exit=${uninst_rc}），已保留重試入口。"
        else
          agsbx_log_info '已取消完整卸載。'
        fi
        cursor=3
        _agsbx_tui_pause
        ;;
    esac
  done
}

# Unified 6-item Home menu (D-7 locked structure, Mole-style layout & animated AirGoSBXみ banner)
agsbx_tui_main() {
  local cursor=1 key='' choice=0 rc=0

  _agsbx_tui_enter_term

  while :; do
    _agsbx_tui_print_header '主選單' 'banner'
    _agsbx_tui_menu_row "$cursor" 1 '1. Status & Nodes'      '狀態總覽、資源流量與節點匯出' 24
    _agsbx_tui_menu_row "$cursor" 2 '2. Deploy & Config'     '新建／修改部署、憑證維護與 IP 策略' 24
    _agsbx_tui_menu_row "$cursor" 3 '3. Services & Updates'  '核心啟停重載、升降級與管理程式更新' 24
    _agsbx_tui_menu_row "$cursor" 4 '4. Doctor'              '唯讀診斷、未結交易恢復與針對性修復' 24
    _agsbx_tui_menu_row "$cursor" 5 '5. System Tuning'       '獨立主機網路與日誌調優／還原' 24
    _agsbx_tui_menu_row "$cursor" 6 '6. Uninstall'           '清空部署（保留調優）或完整卸載' 24
    _agsbx_tui_footer '↑↓ 移動  |  Enter 確認  |  1-6 直達  |  B/0 返回  |  ? 說明  |  Q 離開'

    _agsbx_tui_wait_nav_key_into key 1
    choice=0
    case "$key" in
      UP)       cursor=$(( cursor > 1 ? cursor - 1 : 6 )) ;;
      DOWN)     cursor=$(( cursor < 6 ? cursor + 1 : 1 )) ;;
      QUIT|EOF) break ;;
      HELP)
        _agsbx_tui_print_header '說明與版本' 'compact'
        agsbx_cli_help
        _agsbx_tui_pause
        ;;
      CHAR:1) cursor=1; choice=1 ;;
      CHAR:2) cursor=2; choice=2 ;;
      CHAR:3) cursor=3; choice=3 ;;
      CHAR:4) cursor=4; choice=4 ;;
      CHAR:5) cursor=5; choice=5 ;;
      CHAR:6) cursor=6; choice=6 ;;
      ENTER)  choice="$cursor" ;;
      *)      continue ;;
    esac

    case "$choice" in
      1)
        rc=0; _agsbx_tui_menu_status || rc=$?
        [ "$rc" -eq 2 ] && break
        ;;
      2)
        rc=0; _agsbx_tui_menu_deploy || rc=$?
        [ "$rc" -eq 2 ] && break
        ;;
      3)
        rc=0; _agsbx_tui_menu_services || rc=$?
        [ "$rc" -eq 2 ] && break
        ;;
      4)
        rc=0; _agsbx_tui_menu_doctor || rc=$?
        [ "$rc" -eq 2 ] && break
        ;;
      5)
        rc=0; _agsbx_tui_menu_tuning || rc=$?
        [ "$rc" -eq 2 ] && break
        ;;
      6)
        rc=0; _agsbx_tui_menu_uninstall || rc=$?
        if [ "$rc" -eq 2 ] || [ "$rc" -eq 3 ]; then
          break
        fi
        ;;
    esac
  done

  _agsbx_tui_restore_term
  return 0
}

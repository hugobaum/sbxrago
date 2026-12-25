# Airgosbx dev2 — L6 Lightweight Pure-Bash Interactive Menu (lazy-loaded on bare TTY only; S5.4)
# Design principles (locked D-7, Architecture §5.3, contracts/cli-schema.json):
# - Pure Bash printf/echo layout & ASCII logo; zero external terminal UI packages,
#   zero terminfo utility calls, zero closed right-side box borders (prevents CJK width drift).
# - Primary Back key is B/0 (immune to high-RTT SSH splitting arrow escape sequences into Esc).
# - Inside text prompts q/b/0 act strictly as literal text; secret prompts disable echo;
#   stty -g and cursor visibility are restored on EXIT/INT/TERM/HUP.
# - Holds ZERO operation lock while idle waiting for input; acquires brief shared lock for reads;
#   on confirm hands structured options (never concatenated shell strings) to fixed launcher/deploy
#   to re-verify release_id, takeover state, last_tx_id, and port ownership under exclusive lock (#6).

[ -n "${_AGSBX_MOD_CLI_TUI_LOADED:-}" ] && return 0
_AGSBX_MOD_CLI_TUI_LOADED=1

_AGSBX_TUI_SAVED_STTY=''
_AGSBX_TUI_ACTIVE=0
_AGSBX_TUI_BASE_REL=''
_AGSBX_TUI_BASE_TX=''
_AGSBX_TUI_BASE_TAKEOVER=''
_AGSBX_TUI_BASE_PORTS_SIG=''

_AGSBX_TUI_PREV_PROTOS=''
_AGSBX_TUI_PREV_CORES=''
_AGSBX_TUI_PREV_SUB='no'
_AGSBX_TUI_PREV_WARP=''
_AGSBX_TUI_PREV_CERT_SOURCE=''
_AGSBX_TUI_PREV_CERT_SNI=''
_AGSBX_TUI_PREV_SEC_SUMMARY=''
_AGSBX_TUI_PREV_FIXED_ARGO_DOM=''
_AGSBX_TUI_PREV_FIXED_ARGO_TGT=''

# --- 1. Terminal, ANSI, Safe Navigation & Prompt Helpers ---

_agsbx_tui_color() {
  local code="${1:-0}"
  if agsbx_tty_supports_color 1; then
    printf '\033[%sm' "$code"
  fi
}

_agsbx_tui_clear_screen() {
  if agsbx_tty_supports_color 1; then
    printf '\033[H\033[2J'
  else
    printf '\n------------------------------------------------------------\n'
  fi
}

_agsbx_tui_restore_term() {
  if [ "$_AGSBX_TUI_ACTIVE" -eq 1 ]; then
    if [ -n "$_AGSBX_TUI_SAVED_STTY" ] && command -v stty >/dev/null 2>&1; then
      stty "$_AGSBX_TUI_SAVED_STTY" 2>/dev/null || stty sane 2>/dev/null || true
    fi
    if agsbx_tty_supports_color 1; then
      printf '\033[?25h'
    fi
    _AGSBX_TUI_ACTIVE=0
  fi
}

_agsbx_tui_enter_term() {
  if [ -t 0 ] && command -v stty >/dev/null 2>&1; then
    _AGSBX_TUI_SAVED_STTY=$(stty -g 2>/dev/null) || _AGSBX_TUI_SAVED_STTY=''
  fi
  _AGSBX_TUI_ACTIVE=1
  trap '_agsbx_tui_restore_term' EXIT
  trap '_agsbx_tui_restore_term; exit 130' INT
  trap '_agsbx_tui_restore_term; exit 143' TERM
  trap '_agsbx_tui_restore_term; exit 129' HUP
}

# Read single navigation key; Bash 3.2 safe timeout on escape sequences.
# Lone Esc maps to NOOP (never BACK) so high-RTT SSH split arrows cannot trigger accidental Back.
# Prints: UP | DOWN | ENTER | BACK | QUIT | HELP | EOF | NOOP | CHAR:<c>
_agsbx_tui_read_nav_key() {
  local ch='' seq='' esc_timeout='1'
  if [ "${BASH_VERSINFO[0]:-3}" -ge 4 ]; then
    esc_timeout='0.1'
  fi

  if ! IFS= read -rsn1 ch; then
    printf 'EOF\n'
    return 0
  fi

  if [ -z "$ch" ]; then
    printf 'ENTER\n'
    return 0
  fi

  if [ "$ch" = $'\033' ]; then
    IFS= read -rsn2 -t "$esc_timeout" seq || seq=''
    case "$seq" in
      '[A'|'OA') printf 'UP\n' ;;
      '[B'|'OB') printf 'DOWN\n' ;;
      *)         printf 'NOOP\n' ;;
    esac
    return 0
  fi

  case "$ch" in
    b|B|0) printf 'BACK\n' ;;
    q|Q)   printf 'QUIT\n' ;;
    '?')   printf 'HELP\n' ;;
    *)     printf 'CHAR:%s\n' "$ch" ;;
  esac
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
  printf '%s: ' "$label"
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
  printf '%s: ' "$label"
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
  printf '\n按任意鍵返回...'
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

_agsbx_tui_print_header() {
  local subtitle="${1:-}"
  local badge c_g c_c c_d c_0
  badge=$(_agsbx_tui_state_badge)
  c_g=$(_agsbx_tui_color '1;32')
  c_c=$(_agsbx_tui_color '36')
  c_d=$(_agsbx_tui_color '2')
  c_0=$(_agsbx_tui_color '0')

  _agsbx_tui_clear_screen
  printf '%s%s%s\n' "$c_g" '   ___   _                      __          ' "$c_0"
  printf '%s%s%s  %s\n' "$c_g" '  / _ | (_)____ ___  ___  ___  / /  __ __   ' "$c_0" "${AGSBX_VERSION:-v2.0.0 (261225.4)}"
  printf '%s%s%s  [%s]\n' "$c_g" ' / __ |/ / __/ _ `/ / _ \(_-< / _ \ \ \ /   ' "$c_0" "$badge"
  printf '%s%s%s\n' "$c_g" '/_/ |_/_/_/  \_, /  \___/___//_.__//_\_\    ' "$c_0"
  printf '%s%s%s\n' "$c_g" '            /___/                           ' "$c_0"
  if [ -n "$subtitle" ]; then
    printf '%s-- %s --%s\n' "$c_c" "$subtitle" "$c_0"
  fi
  printf '%s------------------------------------------------------------%s\n' "$c_d" "$c_0"
}

# --- 2. Zero-Idle-Lock Concurrency Tokens, Draft Preload & Structured Handoff (#6) ---

# Compute deterministic in-memory signature of state/ports.kv without external binary dependency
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

# Brief shared-lock snapshot of live release_id, last_tx_id, takeover state & ports signature.
# Immediately releases shared lock (zero idle lock; Boundary #6).
_agsbx_tui_capture_tokens() {
  local own_lock=0 inst_rc=0 rel_val='source_tree' tx_val='none' to_val='not_deployed' psig='none'

  if ! agsbx_lock_is_held any; then
    if agsbx_lock_acquire shared 2>/dev/null; then
      own_lock=1
    fi
  fi

  if [ -f "${AGSBX_FILE_APP_CURRENT:-}" ] && [ ! -L "${AGSBX_FILE_APP_CURRENT:-}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_APP_CURRENT}" TUI_APP_CUR 'app_current' 1 2>/dev/null; then
      rel_val=$(agsbx_kv_get TUI_APP_CUR 'release_id' 2>/dev/null) || rel_val='unknown'
    else
      rel_val='corrupt'
    fi
  fi

  agsbx_install_json_read TUI_INST_CUR >/dev/null 2>&1 || inst_rc=$?
  if [ "$inst_rc" -eq 0 ]; then
    tx_val=$(agsbx_kv_get TUI_INST_CUR 'last_tx_id' 2>/dev/null) || tx_val='unknown'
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
      r_mieru=$(agsbx_kv_get TUI_PRE_PORTS 'range.mieru' 2>/dev/null) || r_mieru=''
      if [ -n "$r_mieru" ]; then
        agsbx_opt_set 'mierurange' "$r_mieru"
      else
        p_val=$(agsbx_kv_get TUI_PRE_PORTS 'port.mieru' 2>/dev/null) || p_val=''
        [ -n "$p_val" ] && agsbx_opt_set 'mierupt' "$p_val"
      fi
      sub_pt=$(agsbx_kv_get TUI_PRE_PORTS 'port.sub_proxy' 2>/dev/null) || sub_pt=''
    fi
  fi

  if [ -f "${AGSBX_FILE_STATE_DEPLOY:-}" ] && [ ! -L "${AGSBX_FILE_STATE_DEPLOY:-}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" TUI_PRE_DEP 'deployment' 1 2>/dev/null; then
      d_protos=$(agsbx_kv_get TUI_PRE_DEP 'protocols' 2>/dev/null) || d_protos=''
      d_cores=$(agsbx_kv_get TUI_PRE_DEP 'cores' 2>/dev/null) || d_cores=''
      d_name=$(agsbx_kv_get TUI_PRE_DEP 'node_name' 2>/dev/null) || d_name=''
      d_ipv_act=$(agsbx_kv_get TUI_PRE_DEP 'ipv.action' 2>/dev/null) || d_ipv_act='keep'
      d_ipv_val=$(agsbx_kv_get TUI_PRE_DEP 'ipv.value' 2>/dev/null) || d_ipv_val=''
      d_show=$(agsbx_kv_get TUI_PRE_DEP 'showlinks' 2>/dev/null) || d_show=''
      d_tune=$(agsbx_kv_get TUI_PRE_DEP 'systune' 2>/dev/null) || d_tune=''
      d_hop_s=$(agsbx_kv_get TUI_PRE_DEP 'hop_shypt' 2>/dev/null) || d_hop_s=''
      d_hop_x=$(agsbx_kv_get TUI_PRE_DEP 'hop_xhypt' 2>/dev/null) || d_hop_x=''
      d_cdn=$(agsbx_kv_get TUI_PRE_DEP 'cdn_domain' 2>/dev/null) || d_cdn=''
      d_warp=$(agsbx_kv_get TUI_PRE_DEP 'warp_rule' 2>/dev/null) || d_warp=''
      d_sub=$(agsbx_kv_get TUI_PRE_DEP 'sub_enabled' 2>/dev/null) || d_sub='no'
      d_argo_m=$(agsbx_kv_get TUI_PRE_DEP 'argo_mode' 2>/dev/null) || d_argo_m=''
      d_argo_t=$(agsbx_kv_get TUI_PRE_DEP 'argo_target' 2>/dev/null) || d_argo_t=''
      d_argo_d=$(agsbx_kv_get TUI_PRE_DEP 'argo_domain' 2>/dev/null) || d_argo_d=''
      d_naive_d=$(agsbx_kv_get TUI_PRE_DEP 'naive_domain' 2>/dev/null) || d_naive_d=''
      d_naive_s=$(agsbx_kv_get TUI_PRE_DEP 'naive_site' 2>/dev/null) || d_naive_s=''
      d_xdns_d=$(agsbx_kv_get TUI_PRE_DEP 'xdns_domain' 2>/dev/null) || d_xdns_d=''
      d_xdns_r=$(agsbx_kv_get TUI_PRE_DEP 'xdns_resolver' 2>/dev/null) || d_xdns_r=''
      d_xdrv_s=$(agsbx_kv_get TUI_PRE_DEP 'xdrive_service' 2>/dev/null) || d_xdrv_s=''
      d_xdrv_f=$(agsbx_kv_get TUI_PRE_DEP 'xdrive_folder' 2>/dev/null) || d_xdrv_f=''
      d_xdrv_a=$(agsbx_kv_get TUI_PRE_DEP 'xdrive_authfile' 2>/dev/null) || d_xdrv_a=''
      d_xdrv_c=$(agsbx_kv_get TUI_PRE_DEP 'xdrive_client_folder' 2>/dev/null) || d_xdrv_c=''
      d_xhy_cc=$(agsbx_kv_get TUI_PRE_DEP 'xhy_cc' 2>/dev/null) || d_xhy_cc=''
      d_xhy_up=$(agsbx_kv_get TUI_PRE_DEP 'xhy_up' 2>/dev/null) || d_xhy_up=''
      d_xhy_dn=$(agsbx_kv_get TUI_PRE_DEP 'xhy_down' 2>/dev/null) || d_xhy_dn=''

      _AGSBX_TUI_PREV_PROTOS="$d_protos"
      _AGSBX_TUI_PREV_CORES="$d_cores"
      _AGSBX_TUI_PREV_SUB="$d_sub"
      _AGSBX_TUI_PREV_WARP="$d_warp"

      # Preload non-port/fixed-port protocols from committed protocol list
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

      # Preserve subscription enablement & port without exposing subid/subpass; omit subauth to keep auth mode
      if [ "$d_sub" = 'yes' ]; then
        agsbx_opt_set 'sub' 'y'
        [ -n "$sub_pt" ] && agsbx_opt_set 'subpt' "$sub_pt"
      fi
    fi
  fi

  # Read ONLY non-secret SNI from reality-xray.kv / reality-singbox.kv (never private_key!)
  if [ -f "${AGSBX_DIR_SECRETS:-}/reality-xray.kv" ] && [ ! -L "${AGSBX_DIR_SECRETS:-}/reality-xray.kv" ]; then
    if agsbx_kv_load "${AGSBX_DIR_SECRETS}/reality-xray.kv" TUI_PRE_RE 'reality_keypair' 1 2>/dev/null; then
      re_sni=$(agsbx_kv_get TUI_PRE_RE 'sni' 2>/dev/null) || re_sni=''
      [ -n "$re_sni" ] && agsbx_opt_set 'reym' "$re_sni"
    fi
  elif [ -f "${AGSBX_DIR_SECRETS:-}/reality-singbox.kv" ] && [ ! -L "${AGSBX_DIR_SECRETS:-}/reality-singbox.kv" ]; then
    if agsbx_kv_load "${AGSBX_DIR_SECRETS}/reality-singbox.kv" TUI_PRE_RE 'reality_keypair' 1 2>/dev/null; then
      re_sni=$(agsbx_kv_get TUI_PRE_RE 'sni' 2>/dev/null) || re_sni=''
      [ -n "$re_sni" ] && agsbx_opt_set 'reym' "$re_sni"
    fi
  fi

  # Read non-secret active certificate metadata for v2.0.0 same-source/same-SNI display on rep
  if [ -f "${AGSBX_FILE_CERT_ACTIVE:-}" ] && [ ! -L "${AGSBX_FILE_CERT_ACTIVE:-}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_CERT_ACTIVE}" TUI_PRE_CERT 'cert_active' 1 2>/dev/null; then
      cert_src=$(agsbx_kv_get TUI_PRE_CERT 'source' 2>/dev/null) || cert_src=''
      cert_sni=$(agsbx_kv_get TUI_PRE_CERT 'sni' 2>/dev/null) || cert_sni=''
      _AGSBX_TUI_PREV_CERT_SOURCE="$cert_src"
      _AGSBX_TUI_PREV_CERT_SNI="$cert_sni"
    fi
  fi

  # Read non-secret secondary group summary (never inject unverified securlN secrets into draft!)
  if [ -f "${AGSBX_DIR_SECONDARY:-}/index.kv" ] && [ ! -L "${AGSBX_DIR_SECONDARY:-}/index.kv" ]; then
    if agsbx_kv_load "${AGSBX_DIR_SECONDARY}/index.kv" TUI_PRE_SECI 'secondary_index' 1 2>/dev/null; then
      sec_groups=$(agsbx_kv_get TUI_PRE_SECI 'groups' 2>/dev/null) || sec_groups=''
      for sg in $sec_groups; do
        if [ -f "${AGSBX_DIR_SECONDARY}/${sg}.kv" ] && [ ! -L "${AGSBX_DIR_SECONDARY}/${sg}.kv" ]; then
          if agsbx_kv_load "${AGSBX_DIR_SECONDARY}/${sg}.kv" TUI_PRE_SECG 'secondary_group' 1 2>/dev/null; then
            sg_protos=$(agsbx_kv_get TUI_PRE_SECG 'protos' 2>/dev/null) || sg_protos=''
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
  local len="${#raw}" i=0 ch='' tok='' quote='' applied=0 failed=0
  local ov_k='' ov_v=''

  while [ "$i" -le "$len" ]; do
    if [ "$i" -lt "$len" ]; then
      ch="${raw:$i:1}"
    else
      ch=' '
    fi

    if [ -n "$quote" ]; then
      if [ "$ch" = "$quote" ]; then
        quote=''
      else
        tok="${tok}${ch}"
      fi
      i=$(( i + 1 ))
      continue
    fi

    case "$ch" in
      "'"|'"')
        quote="$ch"
        ;;
      ' '|$'\t'|$'\n'|$'\r')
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
                agsbx_log_ok "已寫入草稿：$(agsbx_redact_kv_pair "$ov_k" "$ov_v")"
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
        tok="${tok}${ch}"
        ;;
    esac
    i=$(( i + 1 ))
  done

  if [ -n "$quote" ]; then
    agsbx_log_err '引號未閉合，請重新檢查輸入。'
    return 1
  fi
  if [ "$applied" -eq 0 ] && [ "$failed" -gt 0 ]; then
    return 1
  fi
  return 0
}

# Execute confirmed deploy with concurrency token re-verification under exclusive lock (Boundary #6).
# Hands structured argv/env options (NEVER concatenated shell command strings) to fixed launcher when installed.
agsbx_tui_exec_confirmed() {
  local op="${1:-install}"
  local prev_rel="$_AGSBX_TUI_BASE_REL"
  local prev_tx="$_AGSBX_TUI_BASE_TX"
  local prev_to="$_AGSBX_TUI_BASE_TAKEOVER"
  local prev_psig="$_AGSBX_TUI_BASE_PORTS_SIG"
  local rc=0 sk sv
  local env_args=()

  # Fast drift check before spawning or locking
  _agsbx_tui_capture_tokens
  if [ "$_AGSBX_TUI_BASE_REL" != "$prev_rel" ] \
    || [ "$_AGSBX_TUI_BASE_TX" != "$prev_tx" ] \
    || { [ -n "$prev_to" ] && [ "$_AGSBX_TUI_BASE_TAKEOVER" != "$prev_to" ]; } \
    || { [ -n "$prev_psig" ] && [ "$_AGSBX_TUI_BASE_PORTS_SIG" != "$prev_psig" ]; }; then
    agsbx_log_warn "偵測到其他終端已更新程式或變更部署（release=${prev_rel}->${_AGSBX_TUI_BASE_REL}, tx=${prev_tx}->${_AGSBX_TUI_BASE_TX}, state=${prev_to:-unknown}->${_AGSBX_TUI_BASE_TAKEOVER}）"
    agsbx_log_warn "舊預覽確認已作廢且未改動主機，請重新檢視預覽後再確認。"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Installed bundle mode: hand structured env array directly to fixed launcher (zero shell eval/concat)
  if [ "${AGSBX_RUN_MODE:-}" = 'bundle' ] \
    && [ -x "${AGSBX_LAUNCHER_PATH:-}" ] && [ ! -L "${AGSBX_LAUNCHER_PATH:-}" ] \
    && [ -f "${AGSBX_FILE_APP_CURRENT:-}" ] && [ ! -L "${AGSBX_FILE_APP_CURRENT:-}" ]; then
    env_args=(
      "AGSBX_ROOT=${AGSBX_ROOT}"
      "AGSBX_LOCK_FILE=${AGSBX_LOCK_FILE}"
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
    env "${env_args[@]}" "${AGSBX_LAUNCHER_PATH}" "$op" || rc=$?
    _agsbx_tui_capture_tokens
    return "$rc"
  fi

  # Source-tree / direct execution mode: normalize fresh SPEC, then deploy.sh acquires exclusive lock & checks tokens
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

# Render live top overview bar from already-normalized SPEC (mirrors GUI #architecture)
_agsbx_tui_render_overview_from_spec() {
  local selected cores warp_r sub_e argo_e argo_t in_sum out_sum sec_cnt=0 idx=1 c_c c_0
  selected=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || selected=''
  cores=$(agsbx_kv_get SPEC 'cores' 2>/dev/null) || cores=''
  warp_r=$(agsbx_kv_get SPEC 'warp.rule' 2>/dev/null) || warp_r=''
  sub_e=$(agsbx_kv_get SPEC 'sub.enabled' 2>/dev/null) || sub_e='no'
  argo_e=$(agsbx_kv_get SPEC 'argo.enabled' 2>/dev/null) || argo_e='no'
  argo_t=$(agsbx_kv_get SPEC 'argo.target' 2>/dev/null) || argo_t=''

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

  c_c=$(_agsbx_tui_color '36')
  c_0=$(_agsbx_tui_color '0')
  printf '%s連接概覽%s  入站: %s  ->  核心: %s  ->  出站: %s\n' \
    "$c_c" "$c_0" "$in_sum" "${cores:-自動推導}" "$out_sum"
  printf -- '------------------------------------------------------------\n'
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

  selected=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || selected=''
  cores=$(agsbx_kv_get SPEC 'cores' 2>/dev/null) || cores=''
  sub_e=$(agsbx_kv_get SPEC 'sub.enabled' 2>/dev/null) || sub_e='no'
  argo_e=$(agsbx_kv_get SPEC 'argo.enabled' 2>/dev/null) || argo_e='no'
  argo_t=$(agsbx_kv_get SPEC 'argo.target' 2>/dev/null) || argo_t=''
  argo_m=$(agsbx_kv_get SPEC 'argo.mode' 2>/dev/null) || argo_m='temporary'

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

  printf '自動推導核心與原因：\n'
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

  next_p=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || next_p=''
  next_c=$(agsbx_kv_get SPEC 'cores' 2>/dev/null) || next_c=''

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

  printf '\n變更差異（rep vs 已提交部署）：\n'
  printf '  協議  保留: [%s]  新增: [%s]  移除: [%s]\n' "${p_keep:-無}" "${p_add:-無}" "${p_rem:-無}"
  printf '  核心  保留: [%s]  新增: [%s]  移除: [%s]\n' "${c_keep:-無}" "${c_add:-無}" "${c_rem:-無}"
  case " ${c_keep} " in
    *' caddy '*)
      printf '  提示  受管 Caddy 將於 rep 期間保留在線不停服。\n'
      ;;
  esac
}

# --- 4. Deploy & Config 4-Section Workbench (GUI-Aligned: Inbound -> Outbound -> Common/Cert/Sub -> Review) ---

# Section 1.1: Access methods (Direct / CDN / Argo / Cloud Storage)
_agsbx_tui_wb_inbound_access() {
  local op="${1:-install}"
  local key tmp_in='' cur_cdn='' cur_argo='' cur_agn='' cur_agk_st='未設'
  while :; do
    cur_cdn=$(agsbx_opt_get 'cdnym' 2>/dev/null) || cur_cdn='未設'
    cur_argo=$(agsbx_opt_get 'argo' 2>/dev/null) || cur_argo='關閉'
    cur_agn=$(agsbx_opt_get 'agn' 2>/dev/null) || cur_agn='臨時隧道'
    cur_agk_st='未設'
    [ "$(agsbx_opt_state 'agk' 2>/dev/null || printf 'unset')" = 'value' ] && cur_agk_st='<已設定/已脫敏>'

    _agsbx_tui_print_header 'Deploy & Config > 1.1 接入方式'
    _agsbx_tui_print_deploy_overview "$op"
    printf '  1) CDN 域名 cdnym             目前: %s\n' "$cur_cdn"
    printf '  2) Argo 目標協議 argo          目前: %s (vmpt / vwpt / xvargopt / off)\n' "$cur_argo"
    printf '  3) 固定 Argo 域名 agn          目前: %s\n' "$cur_agn"
    printf '  4) 固定 Argo Token agk（不回顯） 目前: %s\n' "$cur_agk_st"
    printf '  5) 啟用／停用 XDRIVE 雲存儲     目前: %s\n' "$(_agsbx_tui_proto_draft_badge 'xdrive')"
    if [ -n "$_AGSBX_TUI_PREV_FIXED_ARGO_DOM" ] && [ "$cur_agk_st" = '未設' ]; then
      printf '\n  提示：先前部署使用固定 Argo（%s -> %s）；若維持固定隧道請輸入 agn 與 agk。\n' \
        "$_AGSBX_TUI_PREV_FIXED_ARGO_TGT" "$_AGSBX_TUI_PREV_FIXED_ARGO_DOM"
    fi
    printf '\n  B/0) 返回 1. 入站與協議   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1)
        if _agsbx_tui_prompt_line '輸入 CDN 域名 cdnym（留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'cdnym'; else agsbx_opt_set 'cdnym' "$tmp_in"; fi
        fi
        ;;
      CHAR:2)
        if _agsbx_tui_prompt_line '輸入 argo 目標（vmpt / vwpt / xvargopt / off 清除）' tmp_in; then
          if [ -z "$tmp_in" ] || [ "$tmp_in" = 'off' ]; then
            agsbx_opt_unset 'argo'
            agsbx_opt_unset 'agn'
            agsbx_opt_unset 'agk'
          else
            agsbx_opt_set 'argo' "$tmp_in"
          fi
        fi
        ;;
      CHAR:3)
        if _agsbx_tui_prompt_line '輸入固定 Argo 域名 agn（留空切換為臨時隧道）' tmp_in; then
          if [ -z "$tmp_in" ]; then
            agsbx_opt_unset 'agn'
            agsbx_opt_unset 'agk'
          else
            agsbx_opt_set 'agn' "$tmp_in"
          fi
        fi
        ;;
      CHAR:4)
        if _agsbx_tui_prompt_secret '輸入固定 Argo Token agk（不回顯；留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'agk'; else agsbx_opt_set 'agk' "$tmp_in"; fi
        fi
        ;;
      CHAR:5)
        _agsbx_tui_toggle_proto_in_draft 'xdrive' || true
        ;;
    esac
  done
}

# Section 1.2: Select protocols across all 19 protocols in 5 GUI groups + access filter
_agsbx_tui_wb_inbound_select() {
  local IFS=$' \t\n'
  local op="${1:-install}"
  local filter='all' filter_label='全部'
  local grp grp_label p idx=0 mark badge raw_in='' tok rest found_p=''
  local idx_map_list=''

  while :; do
    case "$filter" in
      all)     filter_label='全部 (19)' ;;
      direct)  filter_label='直連' ;;
      cdn)     filter_label='CDN' ;;
      argo)    filter_label='Argo' ;;
      storage) filter_label='雲存儲' ;;
    esac

    _agsbx_tui_print_header "Deploy & Config > 1.2 選擇協議 [篩選: ${filter_label}]"
    _agsbx_tui_print_deploy_overview "$op"
    idx=0
    idx_map_list=''

    for grp in xray singbox caddy mita auto; do
      case "$grp" in
        xray)    grp_label='Xray-core' ;;
        singbox) grp_label='Sing-box' ;;
        caddy)   grp_label='Caddy' ;;
        mita)    grp_label='Mita' ;;
        auto)    grp_label='Auto (共用核心)' ;;
      esac
      local grp_lines='' gp_line grp_protos=''
      grp_protos=$(agsbx_proto_list_by_group "$grp")
      while IFS= read -r p; do
        [ -n "$p" ] || continue
        _agsbx_tui_proto_matches_filter "$p" "$filter" || continue
        idx=$(( idx + 1 ))
        idx_map_list="${idx_map_list}${idx_map_list:+ }${idx}:${p}"
        if _agsbx_tui_proto_is_enabled_in_draft "$p"; then
          mark='x'
        else
          mark=' '
        fi
        badge=$(_agsbx_tui_proto_draft_badge "$p")
        gp_line=$(printf '  [%s] %2d) %-9s %-32s (%s)' "$mark" "$idx" "$p" "$(_agsbx_tui_proto_short_desc "$p")" "$badge")
        grp_lines="${grp_lines}${grp_lines:+
}${gp_line}"
      done <<EOF_TUI_GRP_PROTOS
$grp_protos
EOF_TUI_GRP_PROTOS
      if [ -n "$grp_lines" ]; then
        printf '[%s]\n%s\n' "$grp_label" "$grp_lines"
      fi
    done

    printf '\n輸入編號或協議名切換（空白或逗號分隔，如 1 11 或 vlpt,shypt）；f 切換篩選；b/0 返回\n'
    raw_in=''
    if ! _agsbx_tui_prompt_line '選擇' raw_in; then
      return 2
    fi
    case "$raw_in" in
      ''|b|B|0) return 0 ;;
      q|Q)      return 2 ;;
      f|F)
        case "$filter" in
          all)     filter='direct' ;;
          direct)  filter='cdn' ;;
          cdn)     filter='argo' ;;
          argo)    filter='storage' ;;
          *)       filter='all' ;;
        esac
        continue
        ;;
    esac

    rest=$(printf '%s' "$raw_in" | LC_ALL=C tr ',' ' ')
    for tok in $rest; do
      found_p=''
      if agsbx_proto_exists "$tok"; then
        found_p="$tok"
      elif [ "$tok" = 'mierupt' ]; then
        found_p='mieru'
      else
        local pair
        for pair in $idx_map_list; do
          if [ "${pair%%:*}" = "$tok" ]; then
            found_p="${pair#*:}"
            break
          fi
        done
      fi
      if [ -n "$found_p" ]; then
        _agsbx_tui_toggle_proto_in_draft "$found_p" || true
      else
        agsbx_log_warn "未識別的編號或協議名：${tok}"
      fi
    done
  done
}

# Section 1.3b: Extra / FinalMask quick controls (native toggles, presets, modes, common FM modules/keys;
# omits read-only unavailable catalogs per §5.3 & contracts/cli-schema.json)
_agsbx_tui_wb_inbound_extra_fm() {
  local op="${1:-install}"
  local key tmp_in='' proto_in='' val_in=''
  while :; do
    _agsbx_tui_print_header 'Deploy & Config > 1.3 Extra / FinalMask 快捷設定'
    _agsbx_tui_print_deploy_overview "$op"
    printf '常用開關、模式與快捷預設（41 項細粒度 Extra 底層鍵請由 1.k 覆寫或瀏覽器 GUI 匯入）：\n'
    printf '  1) 切換 XHTTP Extra 開關      (xhextra=%s vxextra=%s xvcdnextra=%s xvargoextra=%s)\n' \
      "$(agsbx_opt_get 'xhextra' 2>/dev/null || printf 'n')" \
      "$(agsbx_opt_get 'vxextra' 2>/dev/null || printf 'n')" \
      "$(agsbx_opt_get 'xvcdnextra' 2>/dev/null || printf 'n')" \
      "$(agsbx_opt_get 'xvargoextra' 2>/dev/null || printf 'n')"
    printf '  2) 設定 XHTTP 模式            (xhmode=%s vxmode=%s xvcdnmode=%s)\n' \
      "$(agsbx_opt_get 'xhmode' 2>/dev/null || printf 'auto')" \
      "$(agsbx_opt_get 'vxmode' 2>/dev/null || printf 'auto')" \
      "$(agsbx_opt_get 'xvcdnmode' 2>/dev/null || printf 'auto')"
    printf '  3) 設定 FinalMask 模組        (vlfm/xhfm/vxfm/vwfm/vmfm/xhyfm/xvcdnfm/xvargofm)\n'
    printf '  4) 設定常用 FM 密鑰與參數     (fmpass/fmheader 不回顯, fmascii/fmpadding/fmdomain/fmfraglen/fmnoise)\n'
    printf '  5) 套用快捷預設方案           (REALITY+fragment / XHTTP+packet-up / Hy2+noise / 清除)\n'
    printf '\n  B/0) 返回 1.3 已選協議設定   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1)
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
      CHAR:2)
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
      CHAR:3)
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
      CHAR:4)
        printf '  常用鍵：fmpass(不回顯) fmheader(不回顯) fmascii fmpadding fmdomain fmfraglen fmnoise\n'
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
              agsbx_log_err "不支援的快捷 FM 鍵（請使用 1.k 覆寫）：${proto_in}"
              _agsbx_tui_pause
              ;;
          esac
        fi
        ;;
      CHAR:5)
        printf '  a) 已啟用 REALITY (vlpt/xhpt) 套用 fragment\n'
        printf '  b) 已啟用 XHTTP (xhpt/vxpt/xvcdnpt) 開啟 Extra + packet-up\n'
        printf '  c) 已啟用 Xray Hy2 (xhypt) 套用 noise\n'
        printf '  x) 清除全部快捷 Extra 與 FM 設定\n'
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

# Section 1.3: Edit ONLY currently selected protocols' ports and basic protocol fields
_agsbx_tui_wb_inbound_fields() {
  local IFS=$' \t\n'
  local op="${1:-install}"
  local p idx=0 sel_map='' badge raw_in='' target_p='' tmp_in='' env_k='' rc=0

  while :; do
    sel_map=''
    idx=0
    _agsbx_tui_print_header 'Deploy & Config > 1.3 已選協議設定'
    _agsbx_tui_print_deploy_overview "$op"

    for p in $AGSBX_PROTO_ALL; do
      _agsbx_tui_proto_is_enabled_in_draft "$p" || continue
      idx=$(( idx + 1 ))
      sel_map="${sel_map}${sel_map:+ }${idx}:${p}"
      badge=$(_agsbx_tui_proto_draft_badge "$p")
      printf '  %2d) %-9s %-32s 目前: %s\n' "$idx" "$p" "$(_agsbx_tui_proto_short_desc "$p")" "$badge"
    done

    if [ "$idx" -eq 0 ]; then
      printf '  尚未選擇任何協議，請先進入「1.2 選擇協議」。\n'
      _agsbx_tui_pause
      return 0
    fi

    printf '\n  e) Extra / FinalMask 快捷設定   b/0) 返回 1. 入站與協議   q) 離開\n'
    raw_in=''
    if ! _agsbx_tui_prompt_line '輸入編號或協議名修改（e 進入 Extra/FM，b 返回）' raw_in; then
      return 2
    fi
    case "$raw_in" in
      ''|b|B|0) return 0 ;;
      q|Q)      return 2 ;;
      e|E)
        rc=0
        _agsbx_tui_wb_inbound_extra_fm "$op" || rc=$?
        [ "$rc" -eq 2 ] && return 2
        continue
        ;;
    esac

    target_p=''
    if agsbx_proto_exists "$raw_in" && _agsbx_tui_proto_is_enabled_in_draft "$raw_in"; then
      target_p="$raw_in"
    else
      local pair
      for pair in $sel_map; do
        if [ "${pair%%:*}" = "$raw_in" ]; then
          target_p="${pair#*:}"
          break
        fi
      done
    fi
    if [ -z "$target_p" ]; then
      agsbx_log_warn "未選中該協議：${raw_in}"
      continue
    fi

    case "$target_p" in
      naive)
        if _agsbx_tui_prompt_line 'Naive 域名 naive（輸入 y 自動、域名或 off 停用）' tmp_in; then
          if [ "$tmp_in" = 'off' ]; then agsbx_opt_unset 'naive'; continue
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
            agsbx_opt_unset 'mierupt'; agsbx_opt_unset 'mierurange'; continue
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
          if [ "$tmp_in" = 'off' ]; then agsbx_opt_unset 'xdns'; continue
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
          if [ "$tmp_in" = 'off' ]; then agsbx_opt_unset 'xdrive'; continue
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
          if [ "$tmp_in" = 'off' ]; then agsbx_opt_unset 'xhypt'; continue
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
          if [ "$tmp_in" = 'off' ]; then agsbx_opt_unset 'shypt'; continue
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
  done
}

# Section 1 Hub: Inbound & Protocols
# Returns: 0=back to hub, 2=quit TUI, 10=advance to Section 2
_agsbx_tui_wb_inbound() {
  local op="${1:-install}"
  local key rc=0 ov_line=''
  while :; do
    _agsbx_tui_print_header 'Deploy & Config > 1. 入站與協議'
    _agsbx_tui_print_deploy_overview "$op"
    printf '  1) 1.1 接入方式           直連 / CDN (cdnym) / Argo (臨時或固定) / 雲存儲\n'
    printf '  2) 1.2 選擇協議           全部 19 協議（五核心分組 ＋ 接入能力篩選）\n'
    printf '  3) 1.3 已選協議設定       埠號、協議欄位與 Extra / FinalMask 快捷設定\n'
    printf '  k) 進階 key=value 覆寫    支援單條或多條參數貼入（走同一白名單校驗）\n'
    printf '  n) 下一步 -> 2. 出站配置\n'
    printf '\n  B/0) 返回工作台   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:n|CHAR:N) return 10 ;;
      CHAR:1)
        rc=0; _agsbx_tui_wb_inbound_access "$op" || rc=$?
        [ "$rc" -eq 2 ] && return 2
        ;;
      CHAR:2)
        rc=0; _agsbx_tui_wb_inbound_select "$op" || rc=$?
        [ "$rc" -eq 2 ] && return 2
        ;;
      CHAR:3)
        rc=0; _agsbx_tui_wb_inbound_fields "$op" || rc=$?
        [ "$rc" -eq 2 ] && return 2
        ;;
      CHAR:k|CHAR:K)
        if _agsbx_tui_prompt_line '輸入 key=value（可空白分隔多項，-key 移除）' ov_line && [ -n "$ov_line" ]; then
          _agsbx_tui_import_kv_text "$ov_line" || true
          _agsbx_tui_pause
        fi
        ;;
    esac
  done
}

# Section 2: Outbound Routing (Direct / WARP 15 rules / B1..B16 Secondary Proxy groups)
# Returns: 0=back to hub, 2=quit TUI, 10=advance to Section 3
_agsbx_tui_wb_outbound() {
  local IFS=$' \t\n'
  local op="${1:-install}"
  local key warp_cur='' idx sec_cnt=0 p_val uot_val url_st
  local tmp_in='' g_idx='' p_in='' u_in='' uot_in=''
  local selected='' p owner_g p_core p_note

  while :; do
    _agsbx_tui_print_header 'Deploy & Config > 2. 出站配置'
    _agsbx_tui_print_deploy_overview "$op"
    warp_cur=$(agsbx_opt_get 'warp' 2>/dev/null) || warp_cur='關閉（直連）'
    printf '目前 WARP 規則：%s\n' "$warp_cur"
    printf '有效 WARP 規則（15 種）：sx x s x4 x6 s4 s6 s4x4 s4x6 s6x4 s6x6 sx4 sx6 xs4 xs6\n\n'

    printf '目前二級代理組（B1..B16）：\n'
    idx=1
    sec_cnt=0
    while [ "$idx" -le 16 ]; do
      p_val=$(agsbx_opt_get "secp${idx}" 2>/dev/null) || p_val=''
      if [ -n "$p_val" ] || [ "$(agsbx_opt_state "securl${idx}" 2>/dev/null || printf 'unset')" = 'value' ]; then
        sec_cnt=$(( sec_cnt + 1 ))
        uot_val=$(agsbx_opt_get "secuot${idx}" 2>/dev/null) || uot_val='off'
        url_st='未設'
        [ "$(agsbx_opt_state "securl${idx}" 2>/dev/null || printf 'unset')" = 'value' ] && url_st='<已設定/已脫敏>'
        printf '  B%-2d: secp%d=%s | securl%d=%s | secuot%d=%s\n' \
          "$idx" "$idx" "${p_val:-未指派}" "$idx" "$url_st" "$idx" "$uot_val"
      fi
      idx=$(( idx + 1 ))
    done
    if [ "$sec_cnt" -eq 0 ]; then
      printf '  （無作用中草稿分組，預設全部直連）\n'
    fi
    if [ -n "$_AGSBX_TUI_PREV_SEC_SUMMARY" ] && [ "$sec_cnt" -eq 0 ]; then
      printf '  提示：已提交部署曾含二級分組 [%s]；基於安全不回顯舊上游憑據，如需保留請於下方重新輸入 securlN。\n' \
        "$_AGSBX_TUI_PREV_SEC_SUMMARY"
    fi

    printf '\n  1) 設定／停用 WARP 規則\n'
    printf '  2) 新增／修改二級代理組 (B1..B16)\n'
    printf '  3) 移除二級代理組 (B1..B16)\n'
    printf '  n) 下一步 -> 3. 通用、憑證與訂閱\n'
    printf '\n  B/0) 返回工作台   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:n|CHAR:N) return 10 ;;
      CHAR:1)
        if _agsbx_tui_prompt_line '輸入 WARP 規則（15 種之一，或 off/留空 停用）' tmp_in; then
          if [ -z "$tmp_in" ] || [ "$tmp_in" = 'off' ]; then
            agsbx_opt_unset 'warp'
          else
            agsbx_opt_set 'warp' "$tmp_in"
          fi
        fi
        ;;
      CHAR:2)
        agsbx_spec_normalize "$op" >/dev/null 2>&1 || true
        selected=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || selected=''
        warp_cur=$(agsbx_opt_get 'warp' 2>/dev/null) || warp_cur=''
        printf '\n本次已選入站可分配清單：\n'
        if [ -z "$selected" ]; then
          printf '  （尚未選擇任何入站協議，請先至 1. 入站與協議 勾選）\n'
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
      CHAR:3)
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
  local key tmp_in='' ipv_disp='keep'
  while :; do
    case "$(agsbx_opt_state 'ipv' 2>/dev/null || printf 'unset')" in
      unset) ipv_disp='keep（不變）' ;;
      empty) ipv_disp='restore（還原原策略）' ;;
      value) ipv_disp=$(agsbx_opt_get 'ipv' 2>/dev/null || printf 'keep') ;;
    esac
    _agsbx_tui_print_header 'Deploy & Config > 3.1 通用與 IP 策略'
    _agsbx_tui_print_deploy_overview "$op"
    printf '  1) 節點名稱 name               目前: %s\n' "$(agsbx_opt_get 'name' 2>/dev/null || printf '預設')"
    printf '  2) 指定 UUID（不回顯）          目前: %s\n' "$([ "$(agsbx_opt_state 'uuid' 2>/dev/null || printf 'unset')" = 'value' ] && printf '<已設定/已脫敏>' || printf '自動／沿用')"
    printf '  3) REALITY SNI 域名 reym       目前: %s\n' "$(agsbx_opt_get 'reym' 2>/dev/null || printf '預設／沿用')"
    printf '  4) IP 優先策略 ipv             目前: %s\n' "$ipv_disp"
    printf '  5) 部署後明文連結 showlinks     目前: %s (auto / y / n)\n' "$(agsbx_opt_get 'showlinks' 2>/dev/null || printf 'auto')"
    printf '  6) 系統調優策略 systune        目前: %s (off / net / journald / all)\n' "$(agsbx_opt_get 'systune' 2>/dev/null || printf 'off')"
    printf '\n  B/0) 返回 3. 通用、憑證與訂閱   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1)
        if _agsbx_tui_prompt_line '輸入節點名稱 name（可含空格，留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'name'; else agsbx_opt_set 'name' "$tmp_in"; fi
        fi
        ;;
      CHAR:2)
        if _agsbx_tui_prompt_secret '輸入 UUID（不回顯，留空自動／沿用）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'uuid'; else agsbx_opt_set 'uuid' "$tmp_in"; fi
        fi
        ;;
      CHAR:3)
        if _agsbx_tui_prompt_line '輸入 REALITY SNI 域名 reym（留空沿用）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'reym'; else agsbx_opt_set 'reym' "$tmp_in"; fi
        fi
        ;;
      CHAR:4)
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
      CHAR:5)
        if _agsbx_tui_prompt_line '輸入 showlinks（auto / y / n）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'showlinks'; else agsbx_opt_set 'showlinks' "$tmp_in"; fi
        fi
        ;;
      CHAR:6)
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
  local key tmp_in=''
  while :; do
    _agsbx_tui_print_header 'Deploy & Config > 3.2 憑證模式'
    _agsbx_tui_print_deploy_overview "$op"
    if [ "$op" = 'rep' ] && [ -n "$_AGSBX_TUI_PREV_CERT_SOURCE" ]; then
      printf '已提交憑證世代：source=%s  sni=%s\n' "$_AGSBX_TUI_PREV_CERT_SOURCE" "${_AGSBX_TUI_PREV_CERT_SNI:-selfsigned}"
      printf 'v2.0.0 限制：rep 僅支援沿用既有憑證（cert=auto）或同來源同 SNI；跨來源切換與變更 SNI 延後（退 6）。\n\n'
    fi
    printf '  1) 憑證模式 cert               目前: %s (auto / http / alpn / dns / ip / external)\n' "$(agsbx_opt_get 'cert' 2>/dev/null || printf 'auto')"
    printf '  2) 憑證域名 certym             目前: %s\n' "$(agsbx_opt_get 'certym' 2>/dev/null || printf '未設')"
    printf '  3) 憑證 IP certip              目前: %s\n' "$(agsbx_opt_get 'certip' 2>/dev/null || printf '未設')"
    printf '  4) 泛域名憑證 certwild          目前: %s (y / n，僅 DNS-01)\n' "$(agsbx_opt_get 'certwild' 2>/dev/null || printf 'n')"
    printf '  5) 外部憑證路徑 certcrt/certkey 目前: %s | %s\n' \
      "$(agsbx_opt_get 'certcrt' 2>/dev/null || printf '未設')" \
      "$(agsbx_opt_get 'certkey' 2>/dev/null || printf '未設')"
    printf '  6) ACME CA 與信箱 acmeca/acmem 目前: %s | %s\n' \
      "$(agsbx_opt_get 'acmeca' 2>/dev/null || printf 'auto')" \
      "$(agsbx_opt_get 'acmem' 2>/dev/null || printf '未設')"
    printf '\n  B/0) 返回 3. 通用、憑證與訂閱   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1)
        if _agsbx_tui_prompt_line '輸入 cert（auto / http / alpn / dns / ip / external）' tmp_in; then
          if [ -z "$tmp_in" ] || [ "$tmp_in" = 'auto' ]; then
            agsbx_opt_unset 'cert'
          else
            agsbx_opt_set 'cert' "$tmp_in"
          fi
        fi
        ;;
      CHAR:2)
        if _agsbx_tui_prompt_line '輸入憑證域名 certym（留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'certym'; else agsbx_opt_set 'certym' "$tmp_in"; fi
        fi
        ;;
      CHAR:3)
        if _agsbx_tui_prompt_line '輸入 IP 憑證位址 certip（1 或 2 個 IP，逗號分隔，留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'certip'; else agsbx_opt_set 'certip' "$tmp_in"; fi
        fi
        ;;
      CHAR:4)
        if _agsbx_tui_prompt_line '輸入 certwild（y / n，留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'certwild'; else agsbx_opt_set 'certwild' "$tmp_in"; fi
        fi
        ;;
      CHAR:5)
        if _agsbx_tui_prompt_line '輸入外部憑證檔絕對路徑 certcrt（留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'certcrt'; else agsbx_opt_set 'certcrt' "$tmp_in"; fi
        fi
        if _agsbx_tui_prompt_line '輸入外部私鑰檔絕對路徑 certkey（留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'certkey'; else agsbx_opt_set 'certkey' "$tmp_in"; fi
        fi
        ;;
      CHAR:6)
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
  local key tmp_in='' sub_st='' cert_mode='' has_ca='no'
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

    _agsbx_tui_print_header 'Deploy & Config > 3.3 HTTPS 訂閱'
    _agsbx_tui_print_deploy_overview "$op"
    if [ "$sub_st" = 'y' ] && [ "$has_ca" != 'yes' ]; then
      agsbx_log_warn '已開啟 HTTPS 訂閱，但尚未設定公信憑證（ACME / 外部憑證 / Naive 域名）；自簽憑證將於預檢拒收。'
    fi
    printf '  1) 啟用訂閱 sub                目前: %s (y / n)\n' "$sub_st"
    printf '  2) 訂閱 HTTPS 埠 subpt         目前: %s (留空隨機；配 CDN 須用 CF HTTPS 埠)\n' "$(agsbx_opt_get 'subpt' 2>/dev/null || printf 'auto')"
    printf '  3) 訂閱路徑識別 subid（不回顯） 目前: %s\n' "$([ "$(agsbx_opt_state 'subid' 2>/dev/null || printf 'unset')" = 'value' ] && printf '<已設定/已脫敏>' || printf '自動／沿用')"
    printf '  4) 密碼保護 subauth            目前: %s (y / n / rep 留空沿用原模式)\n' "$(agsbx_opt_get 'subauth' 2>/dev/null || printf '沿用／預設 y')"
    printf '  5) 訂閱密碼 subpass（不回顯）   目前: %s\n' "$([ "$(agsbx_opt_state 'subpass' 2>/dev/null || printf 'unset')" = 'value' ] && printf '<已設定/已脫敏>' || printf '自動生成 256-bit／沿用')"
    printf '  6) 訂閱格式 subcipher          目前: %s (aes-v1 / plain-v1；aead-v2 延後退 6)\n' "$(agsbx_opt_get 'subcipher' 2>/dev/null || printf 'auto')"
    printf '\n  B/0) 返回 3. 通用、憑證與訂閱   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1)
        if _agsbx_tui_prompt_line '輸入 sub（y 開啟 / n 關閉）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'sub'; else agsbx_opt_set 'sub' "$tmp_in"; fi
        fi
        ;;
      CHAR:2)
        if _agsbx_tui_prompt_line '輸入訂閱埠 subpt（留空自動隨機）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'subpt'; else agsbx_opt_set 'subpt' "$tmp_in"; fi
        fi
        ;;
      CHAR:3)
        if _agsbx_tui_prompt_secret '輸入 subid（16..128 字元，不回顯，留空自動／沿用）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'subid'; else agsbx_opt_set 'subid' "$tmp_in"; fi
        fi
        ;;
      CHAR:4)
        if _agsbx_tui_prompt_line '輸入 subauth（y / n / 留空於 rep 沿用）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'subauth'; else agsbx_opt_set 'subauth' "$tmp_in"; fi
        fi
        ;;
      CHAR:5)
        if _agsbx_tui_prompt_secret '輸入 subpass（16..128 字元，不回顯，留空自動／沿用）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'subpass'; else agsbx_opt_set 'subpass' "$tmp_in"; fi
        fi
        ;;
      CHAR:6)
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
  local key tmp_in=''
  while :; do
    _agsbx_tui_print_header 'Deploy & Config > 3.4 折疊進階變數'
    _agsbx_tui_print_deploy_overview "$op"
    printf '  1) ACME 逾時 acmetimeout       目前: %s 秒 (5..600)\n' "$(agsbx_opt_get 'acmetimeout' 2>/dev/null || printf '預設')"
    printf '  2) DNS-01 供應商 certdns       目前: %s (cf)\n' "$(agsbx_opt_get 'certdns' 2>/dev/null || printf '未設')"
    printf '  3) Cloudflare API (CF_Token / Account / Zone；密文不回顯)\n'
    printf '  4) Cloudflare Global Key (CF_Key 不回顯 / CF_Email)\n'
    printf '  5) CA EAB 憑據 (ZeroSSL / SSL.com；不回顯)\n'
    printf '  6) 共用 UDP 跳埠 hyjpt         目前: %s (shyjpt=%s xhyjpt=%s)\n' \
      "$(agsbx_opt_get 'hyjpt' 2>/dev/null || printf '未設')" \
      "$(agsbx_opt_get 'shyjpt' 2>/dev/null || printf '未設')" \
      "$(agsbx_opt_get 'xhyjpt' 2>/dev/null || printf '未設')"
    printf '\n  B/0) 返回 3. 通用、憑證與訂閱   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1)
        if _agsbx_tui_prompt_line '輸入 acmetimeout（5..600，留空預設）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'acmetimeout'; else agsbx_opt_set 'acmetimeout' "$tmp_in"; fi
        fi
        ;;
      CHAR:2)
        if _agsbx_tui_prompt_line '輸入 certdns（cf，留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'certdns'; else agsbx_opt_set 'certdns' "$tmp_in"; fi
        fi
        ;;
      CHAR:3)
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
      CHAR:4)
        if _agsbx_tui_prompt_secret '輸入 CF_Key（不回顯，留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'CF_Key'; else agsbx_opt_set 'CF_Key' "$tmp_in"; fi
        fi
        if _agsbx_tui_prompt_line '輸入 CF_Email（留空清除）' tmp_in; then
          if [ -z "$tmp_in" ]; then agsbx_opt_unset 'CF_Email'; else agsbx_opt_set 'CF_Email' "$tmp_in"; fi
        fi
        ;;
      CHAR:5)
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
      CHAR:6)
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
  local key rc=0
  while :; do
    _agsbx_tui_print_header 'Deploy & Config > 3. 通用、憑證與訂閱'
    _agsbx_tui_print_deploy_overview "$op"
    printf '  1) 3.1 通用與 IP 策略       name / UUID / reym / ipv / showlinks / systune\n'
    printf '  2) 3.2 憑證模式             auto / ACME (http/alpn/dns/ip) / external\n'
    printf '  3) 3.3 HTTPS 訂閱           sub / subpt / subid / subauth / subpass / subcipher\n'
    printf '  4) 3.4 折疊進階變數         acmetimeout / CF_* / certdns / EAB / hyjpt\n'
    printf '  n) 下一步 -> 4. 預覽、校驗與執行\n'
    printf '\n  B/0) 返回工作台   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:n|CHAR:N) return 10 ;;
      CHAR:1) rc=0; _agsbx_tui_wb_s3_common "$op" || rc=$?; [ "$rc" -eq 2 ] && return 2 ;;
      CHAR:2) rc=0; _agsbx_tui_wb_s3_cert "$op" || rc=$?; [ "$rc" -eq 2 ] && return 2 ;;
      CHAR:3) rc=0; _agsbx_tui_wb_s3_sub "$op" || rc=$?; [ "$rc" -eq 2 ] && return 2 ;;
      CHAR:4) rc=0; _agsbx_tui_wb_s3_advanced "$op" || rc=$?; [ "$rc" -eq 2 ] && return 2 ;;
    esac
  done
}

# Section 4: Preview, Validate & Apply (derived cores + reasons, diff, red/yellow issues, redacted CLI params, port plan)
# Returns: 0=back to hub, 2=quit TUI, 11/12/13=jump directly to Section 1/2/3 to fix issues
_agsbx_tui_wb_review() {
  local op="${1:-install}"
  local show_params=0 rc=0 prev_rc=0 own_lock=0 key confirm='' exec_rc=0 sk sv

  while :; do
    _agsbx_tui_print_header "Deploy & Config > 4. 預覽、校驗與執行 (${op})"
    rc=0
    agsbx_spec_normalize "$op" || rc=$?
    _agsbx_tui_render_overview_from_spec
    _agsbx_tui_explain_core_reasons
    _agsbx_tui_render_change_diff "$op"

    if [ "$show_params" -eq 1 ]; then
      printf '\n等效參數清單（密文已脫敏）：\n'
      while IFS= read -r sk; do
        [ -n "$sk" ] || continue
        sv=$(agsbx_opt_get "$sk" 2>/dev/null) || sv=''
        printf '  %s\n' "$(agsbx_redact_kv_pair "$sk" "$sv")"
      done <<EOF_TUI_REV_KEYS
$(agsbx_opt_list_set_keys)
EOF_TUI_REV_KEYS
    fi

    printf '\n校驗結果（exit=%s）：\n' "$rc"
    _agsbx_cli_print_spec_issues
    if [ "$rc" -eq 0 ] && [ -z "${AGSBX_SPEC_ERRORS:-}" ] && [ -z "${AGSBX_SPEC_WARNINGS:-}" ]; then
      printf '  [OK] 規格與互斥校驗全數通過（0 紅燈、0 黃燈）。\n'
    fi

    prev_rc=1
    if [ "$rc" -eq 0 ]; then
      prev_rc=0
      own_lock=0
      printf '\n唯讀埠規劃預檢：\n'
      if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then
        own_lock=1
      fi
      agsbx_engine_deploy_preview_text "$op" || prev_rc=$?
      [ "$own_lock" -eq 1 ] && agsbx_lock_release
      if [ "$prev_rc" -eq 0 ]; then
        agsbx_log_ok '預檢與埠規劃通過，可確認套用。'
      fi
    else
      printf '\n請先修正上方紅燈錯誤（按 1/2/3 直接跳回對應分區）。\n'
    fi

    printf '\n'
    if [ "$rc" -eq 0 ] && [ "$prev_rc" -eq 0 ]; then
      printf '  y) 確認套用部署（進入排他鎖交易）\n'
    fi
    printf '  v) %s脫敏參數清單   r) 重新整理併發基準與預覽\n' "$([ "$show_params" -eq 1 ] && printf '隱藏' || printf '展開')"
    printf '  1) 跳回入站與協議   2) 跳回出站配置   3) 跳回通用／憑證／訂閱\n'
    printf '  B/0) 返回工作台   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:v|CHAR:V)
        show_params=$(( show_params == 1 ? 0 : 1 ))
        ;;
      CHAR:r|CHAR:R)
        _agsbx_tui_capture_tokens
        ;;
      CHAR:1) return 11 ;;
      CHAR:2) return 12 ;;
      CHAR:3) return 13 ;;
      CHAR:y|CHAR:Y)
        if [ "$rc" -eq 0 ] && [ "$prev_rc" -eq 0 ]; then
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
        fi
        ;;
    esac
  done
}

# Interactive Deploy & Config 4-block Hub (mirrors GUI: Inbound -> Outbound -> Common/Cert/Sub -> Review)
_agsbx_tui_deploy_workbench() {
  local op="${1:-install}"
  local cursor=1 key choice='' rc=0 ov_line=''
  local c_c c_0
  c_c=$(_agsbx_tui_color '1;36')
  c_0=$(_agsbx_tui_color '0')

  _agsbx_tui_capture_tokens
  if [ "$op" = 'rep' ]; then
    _agsbx_tui_preload_committed_draft || true
  fi

  while :; do
    if [ -z "$choice" ]; then
      _agsbx_tui_print_header "Deploy & Config (${op})"
      _agsbx_tui_print_deploy_overview "$op"
      printf '  %s 1. 入站與協議        接入方式、19 協議五分組、埠與 Extra/FM\n' "$([ "$cursor" -eq 1 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
      printf '  %s 2. 出站配置          直連 / WARP 15 規則 / B1-B16 二級代理\n' "$([ "$cursor" -eq 2 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
      printf '  %s 3. 通用、憑證與訂閱  名稱/UUID/IP、憑證模式、HTTPS 訂閱\n' "$([ "$cursor" -eq 3 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
      printf '  %s 4. 預覽、校驗與執行  核心推導原因、差異預覽、紅黃校驗與套用\n' "$([ "$cursor" -eq 4 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
      printf '\n  k) 貼入已存變數組（key=value ...）\n'
      printf '  1-4 / ↑↓ 選取   Enter 進入   B/0 返回首頁（保留草稿）   Q 離開\n'

      key=$(_agsbx_tui_read_nav_key)
      case "$key" in
        UP)       cursor=$(( cursor > 1 ? cursor - 1 : 4 )) ;;
        DOWN)     cursor=$(( cursor < 4 ? cursor + 1 : 1 )) ;;
        BACK)     return 0 ;;
        QUIT|EOF) return 2 ;;
        CHAR:1)   cursor=1; choice=1 ;;
        CHAR:2)   cursor=2; choice=2 ;;
        CHAR:3)   cursor=3; choice=3 ;;
        CHAR:4)   cursor=4; choice=4 ;;
        ENTER)    choice="$cursor" ;;
        CHAR:k|CHAR:K)
          if _agsbx_tui_prompt_line '貼入 key=value 變數組（空白分隔，-key 移除）' ov_line && [ -n "$ov_line" ]; then
            _agsbx_tui_import_kv_text "$ov_line" || true
            _agsbx_tui_pause
          fi
          ;;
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
      *)
        choice=''
        ;;
    esac
  done
}

# Certificate maintenance submenu under Deploy & Config (deployed state; v2.0.0 same-source, same-SNI)
_agsbx_tui_menu_cert() {
  local key confirm='' rc=0
  while :; do
    _agsbx_tui_print_header '2. Deploy & Config > 憑證維護 (cert)'
    printf 'v2.0.0 範圍：僅支援同來源、同 SNI 憑證檢視、重載、輪替與回切；跨來源切換與換 SNI 已延後。\n\n'
    printf '  1) 檢視目前憑證世代與到期狀態 (cert status)\n'
    printf '  2) 重載現用憑證 (cert reload)\n'
    printf '  3) 同來源同 SNI 輪替憑證 (cert rotate)\n'
    printf '  4) 回切上一已驗憑證世代 (cert rollback)\n'
    printf '\n  B/0) 返回   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1)
        agsbx_cli_dispatch 'cert' 'status' || true
        _agsbx_tui_pause
        ;;
      CHAR:2)
        rc=0; agsbx_cli_dispatch 'cert' 'reload' || rc=$?
        [ "$rc" -eq 0 ] || agsbx_log_err "cert reload 失敗（exit=${rc}）。"
        _agsbx_tui_pause
        ;;
      CHAR:3)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 ROTATE 確認同來源同 SNI 輪替憑證（其他鍵取消）' confirm && [ "$confirm" = 'ROTATE' ]; then
          rc=0; agsbx_cli_dispatch 'cert' 'rotate' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "cert rotate 未成功（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      CHAR:4)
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
  local key rc=0 confirm=''
  if ! _agsbx_cli_is_deployed; then
    _agsbx_tui_deploy_workbench 'install'
    return $?
  fi

  while :; do
    _agsbx_tui_print_header '2. Deploy & Config（已部署入口）'
    printf '  1) 新建／修改部署（rep — 預載已提交設定進入四段工作台）\n'
    printf '  2) 維護已有憑證（cert status / reload / rotate / rollback）\n'
    printf '  3) 僅還原原 IP 策略（restore-ip / ipv=，不動協議與服務）\n'
    printf '\n  B/0) 返回首頁   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1|ENTER)
        rc=0; _agsbx_tui_deploy_workbench 'rep' || rc=$?
        [ "$rc" -eq 2 ] && return 2
        ;;
      CHAR:2)
        rc=0; _agsbx_tui_menu_cert || rc=$?
        [ "$rc" -eq 2 ] && return 2
        ;;
      CHAR:3)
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
  local own_lock=0 p p_val=''
  if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then
    own_lock=1
  fi
  printf '已提交部署等效參數（脫敏唯讀）：\n'
  if [ -f "${AGSBX_FILE_STATE_DEPLOY:-}" ] && [ ! -L "${AGSBX_FILE_STATE_DEPLOY:-}" ] \
    && agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" TUI_EFF_DEP 'deployment' 1 2>/dev/null; then
    printf '  protocols=%s\n' "$(agsbx_kv_get TUI_EFF_DEP 'protocols' 2>/dev/null || printf '')"
    printf '  cores=%s\n' "$(agsbx_kv_get TUI_EFF_DEP 'cores' 2>/dev/null || printf '')"
    printf '  name=%s\n' "$(agsbx_kv_get TUI_EFF_DEP 'node_name' 2>/dev/null || printf '')"
    printf '  ipv=%s:%s\n' \
      "$(agsbx_kv_get TUI_EFF_DEP 'ipv.action' 2>/dev/null || printf 'keep')" \
      "$(agsbx_kv_get TUI_EFF_DEP 'ipv.value' 2>/dev/null || printf '-')"
    printf '  cdnym=%s  argo=%s(%s)  warp=%s\n' \
      "$(agsbx_kv_get TUI_EFF_DEP 'cdn_domain' 2>/dev/null || printf '-')" \
      "$(agsbx_kv_get TUI_EFF_DEP 'argo_target' 2>/dev/null || printf '-')" \
      "$(agsbx_kv_get TUI_EFF_DEP 'argo_mode' 2>/dev/null || printf '-')" \
      "$(agsbx_kv_get TUI_EFF_DEP 'warp_rule' 2>/dev/null || printf '-')"
    printf '  sub=%s  sub_auth=%s  sub_format=%s  showlinks=%s  systune=%s\n' \
      "$(agsbx_kv_get TUI_EFF_DEP 'sub_enabled' 2>/dev/null || printf 'no')" \
      "$(agsbx_kv_get TUI_EFF_DEP 'sub_auth_mode' 2>/dev/null || printf '-')" \
      "$(agsbx_kv_get TUI_EFF_DEP 'sub_format' 2>/dev/null || printf '-')" \
      "$(agsbx_kv_get TUI_EFF_DEP 'showlinks' 2>/dev/null || printf 'auto')" \
      "$(agsbx_kv_get TUI_EFF_DEP 'systune' 2>/dev/null || printf 'off')"
  fi
  if [ -f "${AGSBX_FILE_STATE_PORTS:-}" ] && [ ! -L "${AGSBX_FILE_STATE_PORTS:-}" ] \
    && agsbx_kv_load "${AGSBX_FILE_STATE_PORTS}" TUI_EFF_PORTS 'ports' 1 2>/dev/null; then
    printf '  ports:'
    for p in $AGSBX_PROTO_ALL sub_proxy; do
      p_val=$(agsbx_kv_get TUI_EFF_PORTS "port.${p}" 2>/dev/null) || p_val=''
      [ -n "$p_val" ] && printf ' %s=%s' "$p" "$p_val"
    done
    p_val=$(agsbx_kv_get TUI_EFF_PORTS 'range.mieru' 2>/dev/null) || p_val=''
    [ -n "$p_val" ] && printf ' mierurange=%s' "$p_val"
    printf '\n'
  fi
  printf '  （所有私鑰、密碼、Token 與二級上游憑據均已遮蔽）\n'
  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return 0
}

# Submenu: 1. Status & Nodes (read-only redacted summary + explicit list/export/params)
_agsbx_tui_menu_status() {
  local key fmt_in='' out_in=''
  while :; do
    _agsbx_tui_print_header '1. Status & Nodes'
    agsbx_diag_status_run || true
    printf '\n'
    if _agsbx_cli_is_deployed; then
      printf '  1) 展開明文節點連結 (agsbx list basic)\n'
      printf '  2) 檢視脫敏詳細清單 (agsbx list full --redact)\n'
      printf '  3) 檢視節點 JSON 清單 (agsbx list full --redact --format=json)\n'
      printf '  4) 匯出用戶端配置 (agsbx export --format=uri|clash|json|all)\n'
      printf '  5) 檢視已部署等效參數（脫敏唯讀）\n'
    else
      printf '  提示：目前尚未部署代理，請由「2. Deploy & Config」建立部署。\n'
    fi
    printf '\n  B/0) 返回首頁   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1)
        if _agsbx_cli_is_deployed; then
          _agsbx_tui_print_header '1. Status & Nodes > 明文節點連結'
          agsbx_export_list_run 'basic' || true
          _agsbx_tui_pause
        fi
        ;;
      CHAR:2)
        if _agsbx_cli_is_deployed; then
          _agsbx_tui_print_header '1. Status & Nodes > 脫敏詳細清單'
          agsbx_export_list_run 'full' '--redact' || true
          _agsbx_tui_pause
        fi
        ;;
      CHAR:3)
        if _agsbx_cli_is_deployed; then
          _agsbx_tui_print_header '1. Status & Nodes > 脫敏 JSON 清單'
          agsbx_export_list_run 'full' '--redact' '--format=json' || true
          _agsbx_tui_pause
        fi
        ;;
      CHAR:4)
        if _agsbx_cli_is_deployed; then
          fmt_in=''
          out_in=''
          if _agsbx_tui_prompt_line '匯出格式（uri / clash / json / all，預設 all）' fmt_in; then
            [ -n "$fmt_in" ] || fmt_in='all'
            if _agsbx_tui_prompt_line '輸出目錄絕對路徑（留空直接輸出至畫面）' out_in; then
              _agsbx_tui_print_header "1. Status & Nodes > 匯出 (${fmt_in})"
              if [ -n "$out_in" ]; then
                agsbx_export_files_run "--format=${fmt_in}" "--out=${out_in}" || true
              else
                agsbx_export_files_run "--format=${fmt_in}" || true
              fi
              _agsbx_tui_pause
            fi
          fi
        fi
        ;;
      CHAR:5)
        if _agsbx_cli_is_deployed; then
          _agsbx_tui_print_header '1. Status & Nodes > 已部署等效參數'
          _agsbx_tui_print_committed_params_redacted
          _agsbx_tui_pause
        fi
        ;;
    esac
  done
}

# Read deployed core list briefly under shared lock for Services & Updates display
_agsbx_tui_read_deployed_targets() {
  local own_lock=0 cores='' sub_en='no' out=''
  if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then
    own_lock=1
  fi
  if [ -f "${AGSBX_FILE_STATE_DEPLOY:-}" ] && [ ! -L "${AGSBX_FILE_STATE_DEPLOY:-}" ] \
    && agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" TUI_SVC_DEP 'deployment' 1 2>/dev/null; then
    cores=$(agsbx_kv_get TUI_SVC_DEP 'cores' 2>/dev/null) || cores=''
    sub_en=$(agsbx_kv_get TUI_SVC_DEP 'sub_enabled' 2>/dev/null) || sub_en='no'
  fi
  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  out="$cores"
  [ "$sub_en" = 'yes' ] && out="${out}${out:+ }sub_httpd"
  printf '%s\n' "${out:-none}"
}

# Submenu: 3. Services & Updates (full start/stop/restart/reload/res, upx/ups/upm/downx/downs, update, upacme)
_agsbx_tui_menu_services() {
  local key dep_targets='' act_in='' tgt_in='' cmd_in='' ver_in='' rc=0
  while :; do
    _agsbx_tui_print_header '3. Services & Updates'
    if _agsbx_cli_is_deployed; then
      dep_targets=$(_agsbx_tui_read_deployed_targets)
      printf '目前受管服務目標：all | %s\n\n' "$dep_targets"
      printf '  1) 重啟全部受管服務與隧道 (res)\n'
      printf '  2) 單核心啟停／重啟／重載 (start / stop / restart / reload)\n'
      printf '  3) 核心升級 (upx / ups / upm)\n'
      printf '  4) 核心降級 (downx / downs，須指定目標版本)\n'
      printf '  5) 檢視即時狀態摘要 (status)\n'
    else
      printf '目前為「僅裝管理工具」狀態（尚未部署代理服務）。\n\n'
    fi
    printf '  u) 更新 Airgosbx 管理程式 (agsbx update；不動代理設定與憑據)\n'
    printf '  a) 更新本地 acme.sh 客戶端 (agsbx upacme)\n'
    printf '\n  B/0) 返回首頁   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1)
        if _agsbx_cli_is_deployed; then
          rc=0; agsbx_engine_res || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "res 未成功（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      CHAR:2)
        if _agsbx_cli_is_deployed; then
          if _agsbx_tui_prompt_line '輸入動作（start / stop / restart / reload）' act_in && [ -n "$act_in" ]; then
            if _agsbx_tui_prompt_line "輸入目標（all 或 ${dep_targets}，預設 all）" tgt_in; then
              [ -n "$tgt_in" ] || tgt_in='all'
              rc=0; agsbx_cli_dispatch "$act_in" "$tgt_in" || rc=$?
              [ "$rc" -eq 0 ] || agsbx_log_err "${act_in} ${tgt_in} 未成功（exit=${rc}）。"
              _agsbx_tui_pause
            fi
          fi
        fi
        ;;
      CHAR:3)
        if _agsbx_cli_is_deployed; then
          if _agsbx_tui_prompt_line '選擇升級命令（upx=Xray / ups=Sing-box / upm=Mita）' cmd_in; then
            case "$cmd_in" in
              upx|ups|upm)
                if _agsbx_tui_prompt_line '輸入目標版本（留空升級至最新）' ver_in; then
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
        fi
        ;;
      CHAR:4)
        if _agsbx_cli_is_deployed; then
          if _agsbx_tui_prompt_line '選擇降級命令（downx=Xray / downs=Sing-box）' cmd_in; then
            case "$cmd_in" in
              downx|downs)
                if _agsbx_tui_prompt_line '輸入目標 SemVer 版本（必填，如 26.3.27）' ver_in && [ -n "$ver_in" ]; then
                  rc=0; agsbx_cli_dispatch "$cmd_in" "$ver_in" || rc=$?
                  [ "$rc" -eq 0 ] || agsbx_log_err "${cmd_in} ${ver_in} 未成功（exit=${rc}）。"
                  _agsbx_tui_pause
                fi
                ;;
              '') ;;
              *) agsbx_log_err "未知降級命令：${cmd_in}"; _agsbx_tui_pause ;;
            esac
          fi
        fi
        ;;
      CHAR:5)
        if _agsbx_cli_is_deployed; then
          agsbx_diag_status_run || true
          _agsbx_tui_pause
        fi
        ;;
      CHAR:u|CHAR:U)
        ver_in=''
        if _agsbx_tui_prompt_line '輸入目標 v2.x.y 版本（留空更新至最新相容版）' ver_in; then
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
      CHAR:a|CHAR:A)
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

# Submenu: 4. Doctor (Priority-1 tx/sub recovery ALWAYS at top, default local read-only check,
# optional external probe, confirmed selective fixes under exclusive lock + automatic re-check)
_agsbx_tui_menu_doctor() {
  local takeover_st='' own_lock=0 confirm='' rec_rc=0 lock_rc=0
  local key cnt='0' i=1 act='' sev='' code='' summ='' did_fix='no' fix_rc=0

  if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then
    own_lock=1
  fi
  takeover_st=$(agsbx_tx_classify_takeover_state 2>/dev/null) || true
  [ -n "$takeover_st" ] || takeover_st='corrupted_unknown'
  [ "$own_lock" -eq 1 ] && agsbx_lock_release

  # Priority 1: Unfinished tx or pending sub blocks conflicting changes and leads immediately with recovery
  if [ "$takeover_st" = 'pending_tx' ] || [ "$takeover_st" = 'pending_sub' ]; then
    _agsbx_tui_print_header '4. Doctor（診斷與交易恢復）'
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
    printf -- '------------------------------------------------------------\n'
    agsbx_log_warn '偵測到未結交易或待決訂閱狀態！完成恢復前系統已阻擋衝突變更。'
    if _agsbx_tui_prompt_line '輸入 RECOVER 確認執行交易恢復（其他鍵返回）' confirm && [ "$confirm" = 'RECOVER' ]; then
      agsbx_lock_acquire exclusive || lock_rc=$?
      if [ "$lock_rc" -ne 0 ]; then
        agsbx_log_err "無法取得排他操作鎖（exit=${lock_rc}），請稍後重試。"
      else
        agsbx_tx_recover_all || rec_rc=$?
        agsbx_lock_release
        printf '\n-- 恢復後複查 --\n'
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
    _agsbx_tui_print_header '4. Doctor（診斷與交易恢復）'
    agsbx_log_err "偵測到損壞或未驗證的狀態（${AGSBX_FILE_INSTALL_JSON:-meta/install.json}），請人工檢查證據後再操作。"
    _agsbx_tui_pause
    return 0
  fi

  # Healthy or non-blocking anomalies: interactive Doctor menu (default local read-only, zero external net)
  while :; do
    _agsbx_tui_print_header '4. Doctor（本地唯讀診斷與針對性修復）'
    own_lock=0
    if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then
      own_lock=1
    fi
    if declare -F agsbx_diag_doctor_collect_findings >/dev/null 2>&1; then
      agsbx_diag_doctor_collect_findings TUI_DOC_FIND || true
      _agsbx_diag_doctor_print_findings TUI_DOC_FIND || true
    fi
    [ "$own_lock" -eq 1 ] && agsbx_lock_release

    printf '\n  1) 本地唯讀環境與 PQC 檢查 (agsbx check local，零外網)\n'
    printf '  2) 外部公網 IP 探測 (agsbx check basic)\n'
    printf '  3) 完整環境與 GeoIP/ASN 診斷 (agsbx check full)\n'
    printf '  4) 逐項確認執行可自動修復項目並複查\n'
    printf '  5) 檢視交易狀態 (agsbx tx status)\n'
    printf '\n  B/0) 返回首頁   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1)
        _agsbx_tui_print_header '4. Doctor > 本地唯讀檢查 (check local)'
        agsbx_diag_check_run 'local' || true
        _agsbx_tui_pause
        ;;
      CHAR:2)
        _agsbx_tui_print_header '4. Doctor > 外部公網 IP 探測 (check basic)'
        agsbx_diag_check_run 'basic' || true
        _agsbx_tui_pause
        ;;
      CHAR:3)
        _agsbx_tui_print_header '4. Doctor > 完整診斷 (check full)'
        agsbx_diag_check_run 'full' || true
        _agsbx_tui_pause
        ;;
      CHAR:4)
        cnt=$(agsbx_kv_get TUI_DOC_FIND 'count' 2>/dev/null) || cnt='0'
        did_fix='no'
        i=1
        while [ "$i" -le "$cnt" ]; do
          sev=$(agsbx_kv_get TUI_DOC_FIND "f.${i}.sev" 2>/dev/null) || sev='WARN'
          code=$(agsbx_kv_get TUI_DOC_FIND "f.${i}.code" 2>/dev/null) || code='UNKNOWN'
          summ=$(agsbx_kv_get TUI_DOC_FIND "f.${i}.summary" 2>/dev/null) || summ=''
          act=$(agsbx_kv_get TUI_DOC_FIND "f.${i}.action" 2>/dev/null) || act='manual'
          case "$act" in
            restore_ip|restart:*)
              printf '\n發現 [%s] (%s): %s\n' "$sev" "$code" "$summ"
              confirm=''
              if _agsbx_tui_prompt_line "輸入 YES 確認執行修復 (${act})（其他鍵略過）" confirm && [ "$confirm" = 'YES' ]; then
                fix_rc=0
                agsbx_diag_doctor_apply_confirmed_fix "$act" || fix_rc=$?
                did_fix='yes'
                if [ "$fix_rc" -eq 0 ]; then
                  agsbx_log_ok "已執行修復：${act}"
                else
                  agsbx_log_err "修復 ${act} 失敗（exit=${fix_rc}）。"
                fi
              fi
              ;;
          esac
          i=$(( i + 1 ))
        done
        if [ "$did_fix" = 'yes' ]; then
          printf '\n-- 修復後自動複查 --\n'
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
      CHAR:5)
        agsbx_tx_status || true
        _agsbx_tui_pause
        ;;
    esac
  done
}

# Submenu: 5. System Tuning (standalone; works with app/ only, zero idle lock, per-key preview + confirm)
_agsbx_tui_menu_tuning() {
  local key confirm='' rc=0 own_lock=0
  while :; do
    _agsbx_tui_print_header '5. System Tuning（獨立主機調優）'
    agsbx_sys_tuning_cli 'status' 'all' || true
    printf '\n'
    printf '  p) 逐項預覽變更（原值／目標值／略過原因；唯讀）\n'
    printf '  1) 套用網路 sysctl 調優（先預覽後確認；19 鍵自適應記憶體＋BBR）\n'
    printf '  2) 套用 systemd-journald 日誌上限（先預覽後確認；100M / 14day）\n'
    printf '  3) 套用全部調優（先預覽後確認；net + journald）\n'
    printf '  4) 還原全部未遭外改之調優（保留管理員事後修改）\n'
    printf '  5) 僅還原網路 sysctl 調優\n'
    printf '  6) 僅還原 journald 日誌上限\n'
    printf '\n  B/0) 返回首頁   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:p|CHAR:P)
        _agsbx_tui_print_header '5. System Tuning > 逐項唯讀預覽'
        own_lock=0
        if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then own_lock=1; fi
        agsbx_sys_tuning_preview 'all' || true
        [ "$own_lock" -eq 1 ] && agsbx_lock_release
        _agsbx_tui_pause
        ;;
      CHAR:1)
        _agsbx_tui_print_header '5. System Tuning > 網路調優預覽'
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
      CHAR:2)
        _agsbx_tui_print_header '5. System Tuning > journald 調優預覽'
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
      CHAR:3)
        _agsbx_tui_print_header '5. System Tuning > 全部調優預覽'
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
      CHAR:4)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 RESTORE 確認還原全部未改調優（其他鍵取消）' confirm && [ "$confirm" = 'RESTORE' ]; then
          rc=0; agsbx_sys_tuning_cli 'restore' 'all' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "還原系統調優失敗（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      CHAR:5)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 RESTORE 確認僅還原網路調優（其他鍵取消）' confirm && [ "$confirm" = 'RESTORE' ]; then
          rc=0; agsbx_sys_tuning_cli 'restore' 'net' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "還原網路調優失敗（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      CHAR:6)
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

# Submenu: 6. Uninstall (clear-deploy vs full del with preview and explicit confirm; default cancel)
# Returns 3 when full uninstall removed app/ so caller exits TUI cleanly.
_agsbx_tui_menu_uninstall() {
  local key confirm='' uninst_rc=0 deployed='no'
  _agsbx_cli_is_deployed && deployed='yes'

  _agsbx_tui_print_header '6. Uninstall'
  if [ "$deployed" = 'yes' ]; then
    printf '  1) 清空部署，重新搭建（清除受管代理含 Caddy，保留 app/、agsbx 與獨立調優）\n'
  else
    printf '  1) [已停用：尚未部署代理] 清空部署，重新搭建\n'
  fi
  printf '  2) 完整卸載（還原未改調優並移除代理、app/ 與 /usr/local/bin/agsbx）\n'
  printf '  B/0) 返回首頁（預設取消）   Q) 離開\n'

  key=$(_agsbx_tui_read_nav_key)
  case "$key" in
    QUIT|EOF) return 2 ;;
    CHAR:1)
      if [ "$deployed" != 'yes' ]; then
        agsbx_log_warn '目前尚未部署代理，已停用清空部署；如需移除管理工具請選 2。'
        _agsbx_tui_pause
        return 0
      fi
      _agsbx_tui_print_header '6. Uninstall > 清空部署預覽'
      agsbx_engine_uninstall_preview 'clear-deploy' || true
      printf '\n'
      if _agsbx_tui_prompt_line '輸入 CLEAR 確認清空部署（預設取消）' confirm && [ "$confirm" = 'CLEAR' ]; then
        agsbx_engine_uninstall_run 'clear-deploy' || uninst_rc=$?
        if [ "$uninst_rc" -eq 0 ]; then
          agsbx_log_ok '已返回「僅裝管理工具」狀態（保留 app/、啟動器與獨立調優）。'
        else
          agsbx_log_err "清空部署未完全完成（exit=${uninst_rc}），請排查後重試。"
        fi
      else
        agsbx_log_info '已取消清空部署。'
      fi
      _agsbx_tui_pause
      ;;
    CHAR:2)
      _agsbx_tui_print_header '6. Uninstall > 完整卸載預覽'
      agsbx_engine_uninstall_preview 'full' || true
      printf '\n'
      if _agsbx_tui_prompt_line '輸入 DELETE 確認完整卸載（預設取消）' confirm && [ "$confirm" = 'DELETE' ]; then
        agsbx_engine_uninstall_run 'full' || uninst_rc=$?
        if [ "$uninst_rc" -eq 0 ]; then
          agsbx_log_ok '完整卸載已完成，即將離開互動選單。'
          return 3
        fi
        agsbx_log_err "完整卸載未完全完成（exit=${uninst_rc}），已保留重試入口。"
      else
        agsbx_log_info '已取消完整卸載。'
      fi
      _agsbx_tui_pause
      ;;
  esac
  return 0
}

# Unified 6-item Home menu (D-7 locked structure, identical order across all host states)
agsbx_tui_main() {
  local cursor=1 key choice=0 rc
  local c_c c_0
  c_c=$(_agsbx_tui_color '1;36')
  c_0=$(_agsbx_tui_color '0')

  _agsbx_tui_enter_term

  while :; do
    _agsbx_tui_print_header '主選單'
    printf '  %s 1. Status & Nodes      狀態總覽、資源流量與節點匯出\n' "$([ "$cursor" -eq 1 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
    printf '  %s 2. Deploy & Config     新建／修改部署、憑證維護與 IP 策略\n' "$([ "$cursor" -eq 2 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
    printf '  %s 3. Services & Updates  核心啟停重載、升降級與管理程式更新\n' "$([ "$cursor" -eq 3 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
    printf '  %s 4. Doctor              唯讀診斷、未結交易恢復與針對性修復\n' "$([ "$cursor" -eq 4 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
    printf '  %s 5. System Tuning       獨立主機網路與日誌調優／還原\n' "$([ "$cursor" -eq 5 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
    printf '  %s 6. Uninstall           清空部署（保留調優）或完整卸載\n' "$([ "$cursor" -eq 6 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
    printf '\n  1-6 / ↑↓ 選取   Enter 確認   B/0 返回   ? 幫助/版本   Q 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    choice=0
    case "$key" in
      UP)     cursor=$(( cursor > 1 ? cursor - 1 : 6 )) ;;
      DOWN)   cursor=$(( cursor < 6 ? cursor + 1 : 1 )) ;;
      QUIT|EOF) break ;;
      HELP)
        _agsbx_tui_print_header '幫助與版本'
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
        [ "$rc" -eq 2 ] || [ "$rc" -eq 3 ] && break
        ;;
    esac
  done

  _agsbx_tui_restore_term
  return 0
}

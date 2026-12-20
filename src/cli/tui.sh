# Airgosbx dev2 — L6 Lightweight Pure-Bash Interactive Menu (lazy-loaded on bare TTY only)
# Design principles (locked D-7, P2/S2.4 vertical vlpt path):
# - Clean printf/echo layout & ASCII logo; zero heavy Bash UI frameworks or closed right borders.
# - Primary Back key is B/0 (immune to high-RTT SSH splitting arrow sequences into false Esc).
# - Restores saved `stty -g`, echo, and cursor on EXIT/INT/TERM/HUP.
# - Holds NO operation lock while waiting for user input; acquires brief shared lock for reads,
#   and re-verifies release_id + last_tx_id under exclusive lock on confirmation (Boundary #6).

[ -n "${_AGSBX_MOD_CLI_TUI_LOADED:-}" ] && return 0
_AGSBX_MOD_CLI_TUI_LOADED=1

_AGSBX_TUI_SAVED_STTY=''
_AGSBX_TUI_ACTIVE=0
_AGSBX_TUI_BASE_REL=''
_AGSBX_TUI_BASE_TX=''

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

# Read single navigation key in raw single-char mode; Bash 3.2 safe timeout on escape sequences.
# Prints: UP | DOWN | ENTER | BACK | QUIT | HELP | EOF | CHAR:<c>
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

# Prompt normal line input (q/b/0 act strictly as text, never exit menu); returns 1 on EOF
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
  printf -v "$out_var" '%s' "$val"
  return 0
}

_agsbx_tui_pause() {
  local _dummy=''
  printf '\n按任意鍵返回...'
  IFS= read -rsn1 _dummy || true
  printf '\n'
}

# Brief shared-lock snapshot of live release_id and last_tx_id (immediately releases lock; Boundary #6)
_agsbx_tui_capture_tokens() {
  local own_lock=0 inst_rc=0 rel_val='source_tree' tx_val='none'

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

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  _AGSBX_TUI_BASE_REL="$rel_val"
  _AGSBX_TUI_BASE_TX="$tx_val"
  return 0
}

# Preload committed deployment settings into structured option draft when entering rep workbench
_agsbx_tui_preload_committed_draft() {
  local own_lock=0 p_vlpt='' d_name='' d_ipv_act='' d_ipv_val='' d_show='' d_hop_s='' d_hop_x='' re_sni=''

  agsbx_opt_reset || return 1
  if ! agsbx_lock_is_held any; then
    if agsbx_lock_acquire shared 2>/dev/null; then
      own_lock=1
    fi
  fi

  if [ -f "${AGSBX_FILE_STATE_PORTS:-}" ] && [ ! -L "${AGSBX_FILE_STATE_PORTS:-}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_STATE_PORTS}" TUI_PRE_PORTS 'ports' 1 2>/dev/null; then
      p_vlpt=$(agsbx_kv_get TUI_PRE_PORTS 'port.vlpt' 2>/dev/null) || p_vlpt=''
      [ -n "$p_vlpt" ] && agsbx_opt_set 'vlpt' "$p_vlpt"
    fi
  fi

  if [ -f "${AGSBX_FILE_STATE_DEPLOY:-}" ] && [ ! -L "${AGSBX_FILE_STATE_DEPLOY:-}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" TUI_PRE_DEP 'deployment' 1 2>/dev/null; then
      d_name=$(agsbx_kv_get TUI_PRE_DEP 'node_name' 2>/dev/null) || d_name=''
      d_ipv_act=$(agsbx_kv_get TUI_PRE_DEP 'ipv.action' 2>/dev/null) || d_ipv_act='keep'
      d_ipv_val=$(agsbx_kv_get TUI_PRE_DEP 'ipv.value' 2>/dev/null) || d_ipv_val=''
      d_show=$(agsbx_kv_get TUI_PRE_DEP 'showlinks' 2>/dev/null) || d_show=''
      d_hop_s=$(agsbx_kv_get TUI_PRE_DEP 'hop_shypt' 2>/dev/null) || d_hop_s=''
      d_hop_x=$(agsbx_kv_get TUI_PRE_DEP 'hop_xhypt' 2>/dev/null) || d_hop_x=''
      [ -n "$d_name" ] && agsbx_opt_set 'name' "$d_name"
      if [ "$d_ipv_act" = 'apply' ] && [ -n "$d_ipv_val" ]; then
        agsbx_opt_set 'ipv' "$d_ipv_val"
      fi
      [ -n "$d_show" ] && agsbx_opt_set 'showlinks' "$d_show"
      [ -n "$d_hop_s" ] && agsbx_opt_set 'shyjpt' "$d_hop_s"
      [ -n "$d_hop_x" ] && agsbx_opt_set 'xhyjpt' "$d_hop_x"
    fi
  fi

  # Read only non-secret SNI from reality-xray.kv (never place private_key in draft options)
  if [ -f "${AGSBX_DIR_SECRETS:-}/reality-xray.kv" ] && [ ! -L "${AGSBX_DIR_SECRETS:-}/reality-xray.kv" ]; then
    if agsbx_kv_load "${AGSBX_DIR_SECRETS}/reality-xray.kv" TUI_PRE_RE 'reality_keypair' 1 2>/dev/null; then
      re_sni=$(agsbx_kv_get TUI_PRE_RE 'sni' 2>/dev/null) || re_sni=''
      [ -n "$re_sni" ] && agsbx_opt_set 'reym' "$re_sni"
    fi
  fi

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return 0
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
  printf '%s%s%s  %s\n' "$c_g" '  / _ | (_)____ ___  ___  ___  / /  __ __   ' "$c_0" "${AGSBX_VERSION:-v2.0.0 (261219)}"
  printf '%s%s%s  [%s]\n' "$c_g" ' / __ |/ / __/ _ `/ / _ \(_-< / _ \ \ \ /   ' "$c_0" "$badge"
  printf '%s%s%s\n' "$c_g" '/_/ |_/_/_/  \_, /  \___/___//_.__//_\_\    ' "$c_0"
  printf '%s%s%s\n' "$c_g" '            /___/                           ' "$c_0"
  if [ -n "$subtitle" ]; then
    printf '%s-- %s --%s\n' "$c_c" "$subtitle" "$c_0"
  fi
  printf '%s------------------------------------------------------------%s\n' "$c_d" "$c_0"
}

# Render live top overview bar from already-normalized SPEC (mirrors GUI #architecture)
_agsbx_tui_render_overview_from_spec() {
  local selected cores warp_r sub_e in_sum out_sum c_c c_0
  selected=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || selected=''
  cores=$(agsbx_kv_get SPEC 'cores' 2>/dev/null) || cores=''
  warp_r=$(agsbx_kv_get SPEC 'warp.rule' 2>/dev/null) || warp_r=''
  sub_e=$(agsbx_kv_get SPEC 'sub.enabled' 2>/dev/null) || sub_e='no'

  in_sum="${selected:-未選協議}"
  out_sum='直連'
  [ -n "$warp_r" ] && out_sum="${out_sum} + WARP(${warp_r})"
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

# Execute confirmed deploy with concurrency token re-verification under exclusive lock (Boundary #6).
# Hands structured argv options (never concatenated shell command strings) to fixed launcher when installed.
agsbx_tui_exec_confirmed() {
  local op="${1:-install}"
  local prev_rel="$_AGSBX_TUI_BASE_REL"
  local prev_tx="$_AGSBX_TUI_BASE_TX"
  local rc=0 sk sv
  local env_args=()

  # Fast drift check before spawning or locking
  _agsbx_tui_capture_tokens
  if [ "$_AGSBX_TUI_BASE_REL" != "$prev_rel" ] || [ "$_AGSBX_TUI_BASE_TX" != "$prev_tx" ]; then
    agsbx_log_warn "偵測到其他終端已更新程式或變更部署（release=${prev_rel}->${_AGSBX_TUI_BASE_REL}, tx=${prev_tx}->${_AGSBX_TUI_BASE_TX}）"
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

# Interactive Deploy & Config 4-block Hub (mirrors GUI: Inbound -> Outbound -> Common/Cert/Sub -> Review)
_agsbx_tui_deploy_workbench() {
  local op="${1:-install}"
  local cursor=1 key choice='' port_in ov_line ov_k ov_v rc
  local tmp_in='' confirm='' c_c c_0
  local sk sv
  c_c=$(_agsbx_tui_color '1;36')
  c_0=$(_agsbx_tui_color '0')

  _agsbx_tui_capture_tokens
  if [ "$op" = 'rep' ]; then
    _agsbx_tui_preload_committed_draft || true
  fi

  while :; do
    choice=''
    _agsbx_tui_print_header "Deploy & Config (${op})"
    _agsbx_tui_print_deploy_overview "$op"
    printf '  %s 1. 入站與協議        接入方式、五核心分組選協議、埠與開關\n' "$([ "$cursor" -eq 1 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
    printf '  %s 2. 出站配置          直連 / WARP 規則 / B1-B16 二級代理\n' "$([ "$cursor" -eq 2 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
    printf '  %s 3. 通用、憑證與訂閱  名稱/UUID/IP、憑證模式、HTTPS 訂閱\n' "$([ "$cursor" -eq 3 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
    printf '  %s 4. 預覽、校驗與執行  最終核心推導、紅黃校驗、確認套用\n' "$([ "$cursor" -eq 4 ] && printf '%s❯%s' "$c_c" "$c_0" || printf ' ')"
    printf '\n  1-4 / ↑↓ 選取   Enter 進入   B/0 返回首頁（保留草稿）   Q 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      UP)   cursor=$(( cursor > 1 ? cursor - 1 : 4 )) ;;
      DOWN) cursor=$(( cursor < 4 ? cursor + 1 : 1 )) ;;
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1) cursor=1; choice=1 ;;
      CHAR:2) cursor=2; choice=2 ;;
      CHAR:3) cursor=3; choice=3 ;;
      CHAR:4) cursor=4; choice=4 ;;
      ENTER) choice="$cursor" ;;
      *) continue ;;
    esac

    case "$choice" in
      1)
        _agsbx_tui_print_header 'Deploy & Config > 1. 入站與協議'
        printf 'P2 垂直路徑（Xray vlpt 已接通；其餘 18 協議將於 P3-P5 逐批啟用）：\n'
        printf '  1) 設定 vlpt 埠（留空=自動隨機，輸入 off 停用）\n'
        printf '  k) 進階 key=value 覆寫（走同一契約白名單校驗）\n'
        printf '  B/0) 返回工作台\n'
        key=$(_agsbx_tui_read_nav_key)
        case "$key" in
          CHAR:1)
            if _agsbx_tui_prompt_line '輸入 vlpt 埠（留空隨機 / off 停用）' port_in; then
              if [ "$port_in" = 'off' ]; then
                agsbx_opt_unset 'vlpt'
              else
                agsbx_opt_set 'vlpt' "$port_in"
              fi
            fi
            ;;
          CHAR:k|CHAR:K)
            if _agsbx_tui_prompt_line '輸入 key=value（空行略過）' ov_line && [ -n "$ov_line" ]; then
              case "$ov_line" in
                *=*)
                  ov_k="${ov_line%%=*}"
                  ov_v="${ov_line#*=}"
                  if agsbx_opt_is_known_key "$ov_k"; then
                    agsbx_opt_set "$ov_k" "$ov_v"
                    agsbx_log_ok "已寫入草稿：$(agsbx_redact_kv_pair "$ov_k" "$ov_v")"
                  else
                    agsbx_log_err "未知參數鍵：${ov_k}"
                  fi
                  ;;
                *)
                  agsbx_log_err "格式須為 key=value"
                  ;;
              esac
              _agsbx_tui_pause
            fi
            ;;
        esac
        ;;
      2)
        _agsbx_tui_print_header 'Deploy & Config > 2. 出站配置'
        printf '目前出站模式：直連（Direct）。\n'
        printf 'WARP 規則與 B1-B16 二級代理橋接將於 P4 接齊；目前可透過「1. 入站與協議 -> k」預覽參數校驗。\n'
        _agsbx_tui_pause
        ;;
      3)
        _agsbx_tui_print_header 'Deploy & Config > 3. 通用、憑證與訂閱'
        printf '通用參數（支援含空格名稱，密文欄位不回顯）：\n'
        printf '  1) 節點名稱 name（留空清除）\n'
        printf '  2) 指定 UUID（不回顯；留空自動生成／沿用）\n'
        printf '  3) REALITY 目標域名 reym（留空沿用／預設）\n'
        printf '  4) IP 優先策略 ipv（4 / 6 / 4;6 / 6;4 / keep）\n'
        printf '  5) 部署後顯示明文連結 showlinks（auto / y / n）\n'
        printf '  6) 系統網路與日誌調優 systune（off / net / journald / all；預設 off）\n'
        printf '  B/0) 返回工作台\n'
        key=$(_agsbx_tui_read_nav_key)
        case "$key" in
          CHAR:1)
            if _agsbx_tui_prompt_line '輸入節點名稱 name（可含空格，留空清除）' tmp_in; then
              if [ -z "$tmp_in" ]; then agsbx_opt_unset 'name'; else agsbx_opt_set 'name' "$tmp_in"; fi
            fi
            ;;
          CHAR:2)
            if _agsbx_tui_prompt_secret '輸入 UUID（不回顯，留空自動）' tmp_in; then
              if [ -z "$tmp_in" ]; then agsbx_opt_unset 'uuid'; else agsbx_opt_set 'uuid' "$tmp_in"; fi
            fi
            ;;
          CHAR:3)
            if _agsbx_tui_prompt_line '輸入 REALITY SNI 域名 reym（留空沿用）' tmp_in; then
              if [ -z "$tmp_in" ]; then agsbx_opt_unset 'reym'; else agsbx_opt_set 'reym' "$tmp_in"; fi
            fi
            ;;
          CHAR:4)
            if _agsbx_tui_prompt_line '輸入 ipv（4 / 6 / 4;6 / 6;4 / keep）' tmp_in; then
              if [ "$tmp_in" = 'keep' ] || [ -z "$tmp_in" ]; then
                agsbx_opt_unset 'ipv'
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
        ;;
      4)
        _agsbx_tui_print_header 'Deploy & Config > 4. 預覽、校驗與執行'
        rc=0
        agsbx_spec_normalize "$op" || rc=$?
        _agsbx_tui_render_overview_from_spec
        printf '已設參數（密文已脫敏）：\n'
        while IFS= read -r sk; do
          [ -n "$sk" ] || continue
          sv=$(agsbx_opt_get "$sk" 2>/dev/null) || sv=''
          printf '  %s\n' "$(agsbx_redact_kv_pair "$sk" "$sv")"
        done <<EOF_TUI_KEYS
$(agsbx_opt_list_set_keys)
EOF_TUI_KEYS
        printf '\n校驗結果（exit=%s）：\n' "$rc"
        _agsbx_cli_print_spec_issues
        if [ "$rc" -eq 0 ]; then
          local prev_rc=0 own_lock=0
          if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then
            own_lock=1
          fi
          agsbx_engine_deploy_preview_text "$op" || prev_rc=$?
          [ "$own_lock" -eq 1 ] && agsbx_lock_release

          if [ "$prev_rc" -eq 0 ]; then
            agsbx_log_ok '預檢與埠規劃通過。'
            confirm=''
            if _agsbx_tui_prompt_line '輸入 YES 確認套用部署（其他鍵取消）' confirm && [ "$confirm" = 'YES' ]; then
              local exec_rc=0
              agsbx_tui_exec_confirmed "$op" || exec_rc=$?
              if [ "$exec_rc" -eq 0 ]; then
                agsbx_log_ok "部署作業 (${op}) 已完成並提交。"
              else
                agsbx_log_err "部署作業 (${op}) 未成功（exit=${exec_rc}）。"
              fi
            fi
          fi
        fi
        _agsbx_tui_pause
        ;;
    esac
    choice=''
  done
}

# Submenu: 1. Status & Nodes (read-only redacted summary + explicit list/export)
_agsbx_tui_menu_status() {
  local key
  while :; do
    _agsbx_tui_print_header '1. Status & Nodes'
    agsbx_diag_status_run || true
    printf '\n'
    if _agsbx_cli_is_deployed; then
      printf '  1) 展開明文節點連結 (agsbx list basic)\n'
      printf '  2) 檢視脫敏詳細清單 (agsbx list full --redact)\n'
      printf '  3) 匯出節點連結 (agsbx export --format=uri)\n'
    fi
    printf '  B/0) 返回首頁   Q) 離開\n'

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
          _agsbx_tui_print_header '1. Status & Nodes > 匯出檢視'
          agsbx_export_files_run '--format=uri' || true
          _agsbx_tui_pause
        fi
        ;;
    esac
  done
}

# Submenu: 3. Services & Updates
_agsbx_tui_menu_services() {
  local key up_ver='' up_rc=0
  while :; do
    _agsbx_tui_print_header '3. Services & Updates'
    if _agsbx_cli_is_deployed; then
      printf '  1) 重啟全部受管服務 (res)\n'
      printf '  2) 啟動 Xray (start xray)\n'
      printf '  3) 停止 Xray (stop xray)\n'
      printf '  4) 檢核並重載 Xray (reload xray)\n'
      printf '  5) 檢視狀態摘要 (status)\n'
      printf '  u) 更新 Airgosbx 管理程式 (agsbx update；不動代理設定與憑據)\n'
      printf '  （核心升降級 upx/ups/upm 與 upacme 將於 P3/S3.2 接通）\n'
    else
      printf '目前為「僅裝管理工具」狀態（尚未部署代理服務）。\n'
      printf '  u) 更新 Airgosbx 管理程式 (agsbx update)\n'
    fi
    printf '\n  B/0) 返回首頁   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1)
        if _agsbx_cli_is_deployed; then
          agsbx_engine_res || true
          _agsbx_tui_pause
        fi
        ;;
      CHAR:2)
        if _agsbx_cli_is_deployed; then
          agsbx_engine_service_ctl 'start' 'xray' || true
          _agsbx_tui_pause
        fi
        ;;
      CHAR:3)
        if _agsbx_cli_is_deployed; then
          agsbx_engine_service_ctl 'stop' 'xray' || true
          _agsbx_tui_pause
        fi
        ;;
      CHAR:4)
        if _agsbx_cli_is_deployed; then
          agsbx_engine_service_ctl 'reload' 'xray' || true
          _agsbx_tui_pause
        fi
        ;;
      CHAR:5)
        agsbx_diag_status_run || true
        _agsbx_tui_pause
        ;;
      CHAR:u|CHAR:U)
        up_ver=''
        if _agsbx_tui_prompt_line '輸入目標 v2.x.y 版本（留空更新至最新相容版）' up_ver; then
          up_rc=0
          if [ -n "$up_ver" ]; then
            agsbx_engine_update_app "$up_ver" || up_rc=$?
          else
            agsbx_engine_update_app 'latest' || up_rc=$?
          fi
          if [ "$up_rc" -eq 0 ]; then
            agsbx_log_ok '管理程式更新檢查／切換已完成。'
          else
            agsbx_log_err "管理程式更新未成功（exit=${up_rc}）。"
          fi
          _agsbx_tui_pause
        fi
        ;;
    esac
  done
}

# Submenu: 4. Doctor (prioritizes unfinished transaction recovery at top, confirmed fix + recheck)
_agsbx_tui_menu_doctor() {
  local takeover_st='' own_lock=0 confirm='' rec_rc=0 lock_rc=0

  _agsbx_tui_print_header '4. Doctor（診斷與交易恢復）'
  if ! agsbx_lock_is_held any && agsbx_lock_acquire shared 2>/dev/null; then
    own_lock=1
  fi
  takeover_st=$(agsbx_tx_classify_takeover_state 2>/dev/null) || true
  agsbx_tx_status || true
  [ "$own_lock" -eq 1 ] && agsbx_lock_release

  printf -- '------------------------------------------------------------\n'
  if [ "$takeover_st" = 'pending_tx' ]; then
    agsbx_log_warn '偵測到未結交易！完成恢復前系統已阻擋新的部署或卸載操作。'
    if _agsbx_tui_prompt_line '輸入 RECOVER 確認執行交易恢復（其他鍵返回）' confirm && [ "$confirm" = 'RECOVER' ]; then
      agsbx_lock_acquire exclusive || lock_rc=$?
      if [ "$lock_rc" -ne 0 ]; then
        agsbx_log_err "無法取得排他操作鎖（exit=${lock_rc}），請稍後重試。"
      else
        agsbx_tx_recover_all '' || rec_rc=$?
        agsbx_lock_release
        printf '\n-- 恢復後複查 --\n'
        agsbx_tx_status || true
        if [ "$rec_rc" -eq 0 ]; then
          agsbx_log_ok '交易恢復完成且狀態已潔淨。'
        else
          agsbx_log_err "交易恢復未完全完成（exit=${rec_rc}），已保留證據。"
        fi
      fi
    fi
  elif [ "$takeover_st" = 'corrupted_unknown' ]; then
    agsbx_log_err '偵測到損壞的 meta/install.json，請人工檢查證據後再操作。'
  else
    agsbx_diag_status_run || true
  fi
  _agsbx_tui_pause
  return 0
}

# Submenu: 5. System Tuning (standalone; works with app/ only, zero idle lock, #31 / D-2 / D-9)
_agsbx_tui_menu_tuning() {
  local key confirm='' rc=0
  while :; do
    _agsbx_tui_print_header '5. System Tuning（獨立主機調優）'
    agsbx_sys_tuning_cli 'status' 'all' || true
    printf '\n'
    printf '  1) 套用網路 sysctl 調優（19 鍵自適應記憶體＋BBR）\n'
    printf '  2) 套用 systemd-journald 日誌上限（100M / 14day，自動避開外部設定）\n'
    printf '  3) 套用全部調優（net + journald）\n'
    printf '  4) 還原全部未遭外改之調優（保留管理員事後修改）\n'
    printf '  5) 僅還原網路 sysctl 調優\n'
    printf '  6) 僅還原 journald 日誌上限\n'
    printf '\n  B/0) 返回首頁   Q) 離開\n'

    key=$(_agsbx_tui_read_nav_key)
    case "$key" in
      BACK) return 0 ;;
      QUIT|EOF) return 2 ;;
      CHAR:1)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 YES 確認套用網路調優（其他鍵取消）' confirm && [ "$confirm" = 'YES' ]; then
          rc=0
          agsbx_sys_tuning_cli 'apply' 'net' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "套用網路調優失敗（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      CHAR:2)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 YES 確認套用 journald 上限（其他鍵取消）' confirm && [ "$confirm" = 'YES' ]; then
          rc=0
          agsbx_sys_tuning_cli 'apply' 'journald' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "套用 journald 調優失敗（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      CHAR:3)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 YES 確認套用全部系統調優（其他鍵取消）' confirm && [ "$confirm" = 'YES' ]; then
          rc=0
          agsbx_sys_tuning_cli 'apply' 'all' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "套用系統調優失敗（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      CHAR:4)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 RESTORE 確認還原全部未改調優（其他鍵取消）' confirm && [ "$confirm" = 'RESTORE' ]; then
          rc=0
          agsbx_sys_tuning_cli 'restore' 'all' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "還原系統調優失敗（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      CHAR:5)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 RESTORE 確認僅還原網路調優（其他鍵取消）' confirm && [ "$confirm" = 'RESTORE' ]; then
          rc=0
          agsbx_sys_tuning_cli 'restore' 'net' || rc=$?
          [ "$rc" -eq 0 ] || agsbx_log_err "還原網路調優失敗（exit=${rc}）。"
          _agsbx_tui_pause
        fi
        ;;
      CHAR:6)
        confirm=''
        if _agsbx_tui_prompt_line '輸入 RESTORE 確認僅還原 journald 調優（其他鍵取消）' confirm && [ "$confirm" = 'RESTORE' ]; then
          rc=0
          agsbx_sys_tuning_cli 'restore' 'journald' || rc=$?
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
  local key confirm='' uninst_rc=0

  _agsbx_tui_print_header '6. Uninstall'
  printf '  1) 清空部署，重新搭建（清除受管代理含 Caddy，保留 app/ 與獨立調優）\n'
  printf '  2) 完整卸載（還原未改調優並移除代理、app/ 與 /usr/local/bin/agsbx）\n'
  printf '  B/0) 返回首頁（預設取消）\n'

  key=$(_agsbx_tui_read_nav_key)
  case "$key" in
    CHAR:1)
      if ! _agsbx_cli_is_deployed; then
        agsbx_log_warn '目前尚未部署代理，無法執行清空部署；如需移除管理工具請選 2。'
        _agsbx_tui_pause
        return 0
      fi
      _agsbx_tui_print_header '6. Uninstall > 清空部署預覽'
      agsbx_engine_uninstall_preview 'clear-deploy' || true
      printf '\n'
      if _agsbx_tui_prompt_line '輸入 CLEAR 確認清空部署（預設取消）' confirm && [ "$confirm" = 'CLEAR' ]; then
        agsbx_engine_uninstall_run 'clear-deploy' || uninst_rc=$?
        if [ "$uninst_rc" -eq 0 ]; then
          agsbx_log_ok '已返回「僅裝管理工具」狀態。'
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

# Unified 6-item Home menu (D-7 locked structure)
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
    printf '\n  1-6 / ↑↓ 選取   Enter 確認   ? 幫助/版本   Q 離開\n'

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
        rc=0
        _agsbx_tui_menu_status || rc=$?
        [ "$rc" -eq 2 ] && break
        ;;
      2)
        rc=0
        if _agsbx_cli_is_deployed; then
          _agsbx_tui_print_header '2. Deploy & Config（已部署入口）'
          printf '  1) 修改現有部署（rep — 進入四段工作台）\n'
          printf '  2) 維護已有憑證（cert status）\n'
          printf '  3) 僅還原原 IP 策略（restore-ip）\n'
          printf '  B/0) 返回首頁\n'
          key=$(_agsbx_tui_read_nav_key)
          case "$key" in
            CHAR:1|ENTER) _agsbx_tui_deploy_workbench 'rep' || rc=$? ;;
            CHAR:2) agsbx_cli_dispatch 'cert' 'status' || true; _agsbx_tui_pause ;;
            CHAR:3) agsbx_cli_dispatch 'restore-ip' || true; _agsbx_tui_pause ;;
            QUIT|EOF) rc=2 ;;
          esac
        else
          _agsbx_tui_deploy_workbench 'install' || rc=$?
        fi
        [ "$rc" -eq 2 ] && break
        ;;
      3)
        rc=0
        _agsbx_tui_menu_services || rc=$?
        [ "$rc" -eq 2 ] && break
        ;;
      4)
        _agsbx_tui_menu_doctor || true
        ;;
      5)
        rc=0
        _agsbx_tui_menu_tuning || rc=$?
        [ "$rc" -eq 2 ] && break
        ;;
      6)
        rc=0
        _agsbx_tui_menu_uninstall || rc=$?
        [ "$rc" -eq 3 ] && break
        ;;
    esac
  done

  _agsbx_tui_restore_term
  return 0
}

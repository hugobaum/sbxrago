# Airgosbx dev2 — L6 Lightweight Pure-Bash Interactive Menu (lazy-loaded on bare TTY only)
# Design principles (locked D-7):
# - Clean printf/echo layout & ASCII logo; zero heavy Bash UI frameworks or closed right borders.
# - Primary Back key is B/0 (immune to high-RTT SSH splitting arrow sequences into false Esc).
# - Restores saved `stty -g`, echo, and cursor on EXIT/INT/TERM/HUP.
# - Holds NO operation lock while waiting for user input; shares normalize/core_derive with CLI.

[ -n "${_AGSBX_MOD_CLI_TUI_LOADED:-}" ] && return 0
_AGSBX_MOD_CLI_TUI_LOADED=1

_AGSBX_TUI_SAVED_STTY=''
_AGSBX_TUI_ACTIVE=0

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

_agsbx_tui_state_badge() {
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
  printf '------------------------------------------------------------\n'
}

_agsbx_tui_print_deploy_overview() {
  local op="${1:-install}"
  agsbx_spec_normalize "$op" >/dev/null 2>&1 || true
  _agsbx_tui_render_overview_from_spec
}

# Interactive Deploy & Config 4-block Hub (mirrors GUI: Inbound -> Outbound -> Common/Cert/Sub -> Review)
_agsbx_tui_deploy_workbench() {
  local op="${1:-install}"
  local cursor=1 key choice='' port_in ov_line ov_k ov_v rc
  local c_c c_0
  c_c=$(_agsbx_tui_color '1;36')
  c_0=$(_agsbx_tui_color '0')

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
        printf '目前快速編輯（P1 骨架；完整 19 協議與分組於 P2-P5 接齊）：\n'
        printf '  a) 設定 vlpt 埠（留空=自動隨機，輸入 off 停用）\n'
        printf '  k) 進階 key=value 覆寫（直接走契約白名單校驗）\n'
        printf '  B/0) 返回工作台\n'
        key=$(_agsbx_tui_read_nav_key)
        case "$key" in
          CHAR:a|CHAR:A)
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
      2|3)
        _agsbx_tui_print_header "Deploy & Config > 區段 ${choice}"
        printf '完整互動表單將於 P3-P5 接齊；目前可於「1. 入站與協議 -> k」透過 key=value 設定所有契約變數。\n'
        _agsbx_tui_pause
        ;;
      4)
        _agsbx_tui_print_header 'Deploy & Config > 4. 預覽、校驗與執行'
        rc=0
        agsbx_spec_normalize "$op" || rc=$?
        _agsbx_tui_render_overview_from_spec
        printf '已設參數（密文已脫敏）：\n'
        local sk sv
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
          agsbx_log_ok '預檢歸一化通過。'
          if declare -F agsbx_tui_exec_confirmed >/dev/null 2>&1; then
            local confirm=''
            if _agsbx_tui_prompt_line '輸入 YES 確認套用部署（其他鍵取消）' confirm && [ "$confirm" = 'YES' ]; then
              # P2 wires exclusive lock acquisition + release/last_tx_id concurrency re-check here
              agsbx_tui_exec_confirmed "$op"
            fi
          else
            agsbx_log_info 'P1 骨架尚未接入部署交易引擎（P2 啟用），本次未改動主機。'
          fi
        fi
        _agsbx_tui_pause
        ;;
    esac
    choice=''
  done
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
        _agsbx_tui_print_header '1. Status & Nodes'
        agsbx_cli_dispatch 'status' || true
        _agsbx_tui_pause
        ;;
      2)
        rc=0
        if _agsbx_cli_is_deployed; then
          _agsbx_tui_deploy_workbench 'rep' || rc=$?
        else
          _agsbx_tui_deploy_workbench 'install' || rc=$?
        fi
        [ "$rc" -eq 2 ] && break
        ;;
      3)
        _agsbx_tui_print_header '3. Services & Updates'
        printf '核心啟停／升降級與管理程式更新將於 P2-P5 接通；目前可用 CLI 檢視指令列表：\n\n'
        agsbx_cli_cmds
        _agsbx_tui_pause
        ;;
      4)
        _agsbx_tui_print_header '4. Doctor'
        agsbx_cli_dispatch 'doctor' 'local' || true
        _agsbx_tui_pause
        ;;
      5)
        _agsbx_tui_print_header '5. System Tuning'
        agsbx_cli_dispatch 'tune' 'status' 'all' || true
        _agsbx_tui_pause
        ;;
      6)
        _agsbx_tui_print_header '6. Uninstall'
        printf '  a) 清空部署，重新搭建（清除受管代理含 Caddy，保留 app/ 與獨立調優）\n'
        printf '  b) 完整卸載（還原未改調優並移除代理、app/ 與 /usr/local/bin/agsbx）\n'
        printf '  B/0) 返回首頁（預設取消）\n'
        key=$(_agsbx_tui_read_nav_key)
        case "$key" in
          CHAR:a|CHAR:A)
            if ! _agsbx_cli_is_deployed; then
              agsbx_log_warn '目前尚未部署代理，無法執行清空部署；如需移除管理工具請選 b。'
            else
              agsbx_cli_dispatch 'clear-deploy' || true
            fi
            _agsbx_tui_pause
            ;;
          CHAR:b|CHAR:B)
            agsbx_cli_dispatch 'del' || true
            _agsbx_tui_pause
            ;;
        esac
        ;;
    esac
  done

  _agsbx_tui_restore_term
  return 0
}

# Airgosbx dev2 — L6 Deterministic CLI & Lazy TUI Router
# Routes lockless/read-only/mutating subcommands; enforces input & deferred-feature rules upfront;
# lazy-loads src/cli/tui.sh ONLY on bare interactive TTY invocation without deploy env vars.

[ -n "${_AGSBX_MOD_CLI_ROUTER_LOADED:-}" ] && return 0
_AGSBX_MOD_CLI_ROUTER_LOADED=1

_agsbx_cli_print_spec_issues() {
  local line code field msg has_proto_err=0
  if [ -n "${AGSBX_SPEC_ERRORS:-}" ]; then
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      code="${line%%|*}"
      line="${line#*|}"
      field="${line%%|*}"
      msg="${line#*|}"
      [ "$field" != 'protocols' ] || has_proto_err=1
      agsbx_log_err "[${field}] ${msg} (exit ${code})"
    done <<EOF_SPEC_ERRS
$AGSBX_SPEC_ERRORS
EOF_SPEC_ERRS
    if [ "$has_proto_err" -eq 1 ]; then
      agsbx_ui_step_note '提示：部署／重建至少須啟用一個協議，例如 vlpt=443 agsbx install；或直接執行 agsbx 進入互動選單，執行 agsbx vars 查看全部協議變數。'
    fi
  fi
  if [ -n "${AGSBX_SPEC_WARNINGS:-}" ]; then
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      field="${line%%|*}"
      msg="${line#*|}"
      agsbx_log_warn "[${field}] ${msg}"
    done <<EOF_SPEC_WARNS
$AGSBX_SPEC_WARNINGS
EOF_SPEC_WARNS
  fi
}

# Safely invoke an L5 handler only if loaded; fail closed with exit 6 in early milestones (zero host changes)
_agsbx_cli_invoke_handler() {
  local op_label="${1:-}"
  local fn_name="${2:-}"
  shift 2 || return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  if declare -F "$fn_name" >/dev/null 2>&1; then
    "$fn_name" "$@"
    return $?
  fi
  agsbx_log_err "operation '${op_label}' is not enabled in this milestone build (no host changes made)"
  return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
}

_agsbx_cli_is_tty() {
  [ -t 0 ] && [ -t 1 ]
}

_agsbx_cli_is_deployed() {
  [ -f "${AGSBX_FILE_INSTALL_JSON:-}" ] && [ ! -L "${AGSBX_FILE_INSTALL_JSON:-}" ]
}

_agsbx_cli_lazy_load_tui() {
  local tui_file="${AGSBX_SRC_DIR:-}/cli/tui.sh"
  if [ ! -f "$tui_file" ] || [ -L "$tui_file" ] || [ ! -r "$tui_file" ]; then
    agsbx_log_err "interactive TUI module missing or unsafe: ${tui_file}"
    agsbx_log_err "minimal CLI recovery: run 'agsbx doctor', 'agsbx tx status', 'agsbx tx recover', 'agsbx status', or 'agsbx update'"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  # shellcheck disable=SC1090
  source "$tui_file" || {
    agsbx_log_err "failed loading interactive TUI module"
    agsbx_log_err "minimal CLI recovery: run 'agsbx doctor', 'agsbx tx status', 'agsbx tx recover', 'agsbx status', or 'agsbx update'"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  }
  if ! declare -F agsbx_tui_main >/dev/null 2>&1; then
    agsbx_log_err "interactive TUI entrypoint agsbx_tui_main missing after load"
    agsbx_log_err "minimal CLI recovery: run 'agsbx doctor', 'agsbx tx status', 'agsbx tx recover', or 'agsbx update'"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi
  return 0
}

_agsbx_cli_can_prompt() {
  [ -t 1 ] && [ -t 2 ] \
    && [ "${TERM:-dumb}" != 'dumb' ] \
    && [ "${AGSBX_NONINTERACTIVE:-0}" != '1' ] \
    && [ "${AGSBX_INVOKED_VIA:-}" != 'tui' ] \
    && { [ -t 0 ] || [ -r /dev/tty ]; }
}

_agsbx_cli_tty_read_line() {
  local _tr_prompt="${1:-}"
  local _tr_out_var="${2:-}"
  local _tr_secret="${3:-no}"
  local _tr_val='' _tr_rc=0
  local _tr_re='^[A-Za-z_][A-Za-z0-9_]*$'
  [[ "$_tr_out_var" =~ $_tr_re ]] || return 1

  if agsbx_tty_supports_color 2; then
    printf '  \033[36m>\033[0m %s: ' "$_tr_prompt" >&2
  else
    printf '  > %s: ' "$_tr_prompt" >&2
  fi

  if [ "$_tr_secret" = 'yes' ]; then
    if [ -t 0 ]; then
      IFS= read -r -s _tr_val || _tr_rc=$?
    else
      IFS= read -r -s _tr_val < /dev/tty || _tr_rc=$?
    fi
    printf '\n' >&2
  else
    if [ -t 0 ]; then
      IFS= read -r _tr_val || _tr_rc=$?
    else
      IFS= read -r _tr_val < /dev/tty || _tr_rc=$?
    fi
  fi
  if [ "$_tr_rc" -ne 0 ]; then
    return 1
  fi
  _tr_val="${_tr_val%$'\r'}"
  printf -v "$_tr_out_var" '%s' "$_tr_val"
  return 0
}

_agsbx_cli_has_existing_ca_cert() {
  local _hc_mode=''
  if [ -f "${AGSBX_FILE_CERT_ACTIVE:-}" ] && [ ! -L "${AGSBX_FILE_CERT_ACTIVE:-}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_CERT_ACTIVE}" CLI_CERT_CHK 'cert_active' 1 2>/dev/null; then
      _agsbx_kv_get_into CLI_CERT_CHK 'mode' _hc_mode || _hc_mode=''
      if [ "$_hc_mode" = 'ca' ] || [ "$_hc_mode" = 'caddy' ]; then
        return 0
      fi
    fi
  fi
  return 1
}

_agsbx_cli_interactive_cert_wizard() {
  local sub_required="${1:-no}"
  local choice='' dom='' ca_in='' em_in='' wild_in='' cf_tok='' cf_key='' cf_em='' cf_acc='' cf_zone=''
  local eab_kid='' eab_hmac='' ip_in='' ip_hint='' crt_in='' key_in='' sni_in=''

  agsbx_ui_step 'TLS 憑證設定（終端互動補全）'
  if [ "$sub_required" = 'yes' ]; then
    agsbx_ui_step_note 'HTTPS 訂閱要求公信 CA 憑證（ACME / 外部憑證），不可使用自簽憑證。'
  else
    agsbx_ui_step_note '未在命令中指定 TLS 憑證參數；可直接按 Enter 使用自簽憑證，或選擇公信憑證。'
  fi
  printf '    [1] ACME 域名憑證 - HTTP-01（需放行 TCP 80）\n' >&2
  printf '    [2] ACME 域名憑證 - TLS-ALPN-01（需放行 TCP 443，Let'\''s Encrypt）\n' >&2
  printf '    [3] ACME 域名憑證 - Cloudflare DNS-01（免佔 80/443，支援泛域名）\n' >&2
  printf '    [4] ACME 短期 IP 憑證 - Let'\''s Encrypt（需 TCP 80，6 天自動續簽）\n' >&2
  printf '    [5] 外部已有憑證檔案（手動填寫 cert / key 路徑）\n' >&2
  if [ "$sub_required" != 'yes' ]; then
    printf '    [0] 使用內建自簽憑證（預設，直接按 Enter）\n' >&2
  fi
  printf '    [q] 取消部署\n' >&2

  while :; do
    if [ "$sub_required" = 'yes' ]; then
      _agsbx_cli_tty_read_line '請選擇憑證方式 [1-5 / q]' choice || return 2
    else
      _agsbx_cli_tty_read_line '請選擇憑證方式 [Enter=0 自簽 / 1-5 / q]' choice || return 2
      [ -n "$choice" ] || choice='0'
    fi

    case "$choice" in
      q|Q)
        agsbx_log_warn '已取消部署（未修改主機）。'
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
        ;;
      0)
        if [ "$sub_required" = 'yes' ]; then
          agsbx_log_warn 'HTTPS 訂閱不支援自簽憑證，請選擇 1-5。'
          continue
        fi
        agsbx_opt_set 'cert' 'auto'
        agsbx_ui_step_note '將使用內建自簽 TLS 憑證。'
        return 0
        ;;
      1)
        _agsbx_cli_tty_read_line '請輸入已解析至本機的域名 (certym)' dom || return 2
        if [ -z "$dom" ] || ! agsbx_valid_domain "$dom"; then
          agsbx_log_warn '域名無效或為空（例如 proxy.example.com），請重試。'
          continue
        fi
        _agsbx_cli_tty_read_line 'ACME 簽發機構 [Enter=auto / letsencrypt / zerossl / sslcom]' ca_in || return 2
        _agsbx_cli_tty_read_line '聯絡郵箱 acmem（可留空；ZeroSSL / SSL.com 建議填寫）' em_in || return 2
        agsbx_opt_set 'cert' 'http'
        agsbx_opt_set 'certym' "$dom"
        [ -z "$ca_in" ] || agsbx_opt_set 'acmeca' "$ca_in"
        [ -z "$em_in" ] || agsbx_opt_set 'acmem' "$em_in"
        if [ "$ca_in" = 'zerossl' ] || [ "$ca_in" = 'sslcom' ]; then
          agsbx_ui_step_note '提示：ZeroSSL 留空 EAB 時可嘗試以郵箱自動註冊；SSL.com 須提供 EAB Key ID 與 HMAC。'
          _agsbx_cli_tty_read_line "${ca_in} EAB Key ID（已保存或留空自動處理）" eab_kid 'yes' || return 2
          if [ -n "$eab_kid" ]; then
            _agsbx_cli_tty_read_line "${ca_in} EAB HMAC Key" eab_hmac 'yes' || return 2
            agsbx_opt_set "${ca_in}_eab_kid" "$eab_kid"
            agsbx_opt_set "${ca_in}_eab_hmac" "$eab_hmac"
          fi
        fi
        return 0
        ;;
      2)
        _agsbx_cli_tty_read_line '請輸入已解析至本機的域名 (certym)' dom || return 2
        if [ -z "$dom" ] || ! agsbx_valid_domain "$dom"; then
          agsbx_log_warn '域名無效或為空（例如 proxy.example.com），請重試。'
          continue
        fi
        _agsbx_cli_tty_read_line '聯絡郵箱 acmem（可留空）' em_in || return 2
        agsbx_opt_set 'cert' 'alpn'
        agsbx_opt_set 'certym' "$dom"
        agsbx_opt_set 'acmeca' 'letsencrypt'
        [ -z "$em_in" ] || agsbx_opt_set 'acmem' "$em_in"
        return 0
        ;;
      3)
        _agsbx_cli_tty_read_line '請輸入主域名 (certym，如 example.com)' dom || return 2
        if [ -z "$dom" ] || ! agsbx_valid_domain "$dom"; then
          agsbx_log_warn '域名無效或為空（例如 example.com），請重試。'
          continue
        fi
        _agsbx_cli_tty_read_line "是否同時申請泛域名 *.${dom}？[y/N]" wild_in || return 2
        agsbx_ui_step_note '推薦使用最小權限 API Token（權限：Zone:DNS:Edit）；留空則切換為 Global API Key。'
        _agsbx_cli_tty_read_line 'Cloudflare API Token (CF_Token，留空改填 Global Key)' cf_tok 'yes' || return 2
        if [ -n "$cf_tok" ]; then
          _agsbx_cli_tty_read_line 'Cloudflare Account ID（選填，直接按 Enter 自動查詢）' cf_acc || return 2
          _agsbx_cli_tty_read_line 'Cloudflare Zone ID（選填，直接按 Enter 自動查詢）' cf_zone || return 2
        else
          _agsbx_cli_tty_read_line 'Cloudflare Global API Key (CF_Key)' cf_key 'yes' || return 2
          _agsbx_cli_tty_read_line 'Cloudflare 帳號郵箱 (CF_Email)' cf_em || return 2
        fi
        _agsbx_cli_tty_read_line 'ACME 簽發機構 [Enter=auto / letsencrypt / zerossl / sslcom]' ca_in || return 2
        _agsbx_cli_tty_read_line '聯絡郵箱 acmem（可留空）' em_in || return 2
        agsbx_opt_set 'cert' 'dns'
        agsbx_opt_set 'certdns' 'cf'
        agsbx_opt_set 'certym' "$dom"
        case "$wild_in" in
          y|Y|yes|YES) agsbx_opt_set 'certwild' 'y' ;;
        esac
        if [ -n "$cf_tok" ]; then
          agsbx_opt_set 'CF_Token' "$cf_tok"
          [ -z "$cf_acc" ]  || agsbx_opt_set 'CF_Account_ID' "$cf_acc"
          [ -z "$cf_zone" ] || agsbx_opt_set 'CF_Zone_ID' "$cf_zone"
        else
          [ -z "$cf_key" ] || agsbx_opt_set 'CF_Key' "$cf_key"
          [ -z "$cf_em" ]  || agsbx_opt_set 'CF_Email' "$cf_em"
        fi
        [ -z "$ca_in" ] || agsbx_opt_set 'acmeca' "$ca_in"
        [ -z "$em_in" ] || agsbx_opt_set 'acmem' "$em_in"
        if [ "$ca_in" = 'zerossl' ] || [ "$ca_in" = 'sslcom' ]; then
          agsbx_ui_step_note '提示：ZeroSSL 留空 EAB 時可嘗試以郵箱自動註冊；SSL.com 須提供 EAB Key ID 與 HMAC。'
          _agsbx_cli_tty_read_line "${ca_in} EAB Key ID（已保存或留空自動處理）" eab_kid 'yes' || return 2
          if [ -n "$eab_kid" ]; then
            _agsbx_cli_tty_read_line "${ca_in} EAB HMAC Key" eab_hmac 'yes' || return 2
            agsbx_opt_set "${ca_in}_eab_kid" "$eab_kid"
            agsbx_opt_set "${ca_in}_eab_hmac" "$eab_hmac"
          fi
        fi
        return 0
        ;;
      4)
        if declare -F _agsbx_deploy_detect_host_ips >/dev/null 2>&1 \
          && _agsbx_deploy_detect_host_ips CLI_CERT_IP 2>/dev/null; then
          _agsbx_kv_get_into CLI_CERT_IP 'ipv4' ip_hint || ip_hint=''
          if [ -z "$ip_hint" ]; then
            _agsbx_kv_get_into CLI_CERT_IP 'ipv6' ip_hint || ip_hint=''
          fi
        fi
        _agsbx_cli_tty_read_line "請輸入公網 IP（1-2 個，逗號分隔${ip_hint:+，Enter 預設 ${ip_hint}}）" ip_in || return 2
        [ -n "$ip_in" ] || ip_in="$ip_hint"
        if [ -z "$ip_in" ]; then
          agsbx_log_warn 'IP 位址不可為空，請重試。'
          continue
        fi
        _agsbx_cli_tty_read_line '聯絡郵箱 acmem（可留空）' em_in || return 2
        agsbx_opt_set 'cert' 'ip'
        agsbx_opt_set 'certip' "$ip_in"
        agsbx_opt_set 'acmeca' 'letsencrypt'
        [ -z "$em_in" ] || agsbx_opt_set 'acmem' "$em_in"
        return 0
        ;;
      5)
        _agsbx_cli_tty_read_line '憑證檔案絕對路徑 (certcrt)' crt_in || return 2
        _agsbx_cli_tty_read_line '私鑰檔案絕對路徑 (certkey)' key_in || return 2
        _agsbx_cli_tty_read_line '憑證對應域名或 IP (certym，可留空)' sni_in || return 2
        if [ -z "$crt_in" ] || [ -z "$key_in" ]; then
          agsbx_log_warn 'certcrt 與 certkey 皆不可為空，請重試。'
          continue
        fi
        agsbx_opt_set 'cert' 'external'
        agsbx_opt_set 'certcrt' "$crt_in"
        agsbx_opt_set 'certkey' "$key_in"
        [ -z "$sni_in" ] || agsbx_opt_set 'certym' "$sni_in"
        return 0
        ;;
      *)
        agsbx_log_warn "無效選項：${choice}"
        ;;
    esac
  done
}

# Prompt ONLY for missing required sub-fields when an explicit cert mode (http/alpn/dns/ip/external) was supplied.
_agsbx_cli_interactive_fill_cert_missing() {
  local cert_req="${1:-}"
  local val='' ans='' ip_hint='' cf_tok='' cf_key='' cf_em='' cf_acc='' cf_zone=''
  local crt_in='' key_in='' sni_in=''

  case "$cert_req" in
    http|alpn)
      if ! _agsbx_opt_value_into 'certym' val; then
        agsbx_ui_step "TLS 憑證參數補全（${cert_req} 模式）"
        while :; do
          _agsbx_cli_tty_read_line '請輸入已解析至本機的域名 (certym，q 取消)' ans || return 2
          case "$ans" in q|Q) agsbx_log_warn '已取消部署。'; return 2 ;; esac
          if [ -n "$ans" ] && agsbx_valid_domain "$ans"; then
            agsbx_opt_set 'certym' "$ans"
            break
          fi
          agsbx_log_warn '域名無效或為空，請重新輸入。'
        done
      fi
      ;;
    dns)
      local need_dom='no' need_cf='no'
      _agsbx_opt_value_into 'certym' val || need_dom='yes'
      if ! _agsbx_opt_value_into 'CF_Token' val && ! _agsbx_opt_value_into 'CF_Key' val; then
        need_cf='yes'
      fi
      if [ "$need_dom" = 'yes' ] || [ "$need_cf" = 'yes' ]; then
        agsbx_ui_step 'Cloudflare DNS-01 憑證參數補全'
      fi
      if [ "$need_dom" = 'yes' ]; then
        while :; do
          _agsbx_cli_tty_read_line '請輸入主域名 (certym，q 取消)' ans || return 2
          case "$ans" in q|Q) agsbx_log_warn '已取消部署。'; return 2 ;; esac
          if [ -n "$ans" ] && agsbx_valid_domain "$ans"; then
            agsbx_opt_set 'certym' "$ans"
            break
          fi
          agsbx_log_warn '域名無效或為空，請重新輸入。'
        done
      fi
      if [ "$need_cf" = 'yes' ]; then
        agsbx_ui_step_note '若本機已保存 Cloudflare 憑證可直接留空按 Enter 嘗試複用。'
        _agsbx_cli_tty_read_line 'Cloudflare API Token (CF_Token，留空改填 Global Key 或複用)' cf_tok 'yes' || return 2
        if [ -n "$cf_tok" ]; then
          agsbx_opt_set 'CF_Token' "$cf_tok"
          if ! _agsbx_opt_value_into 'CF_Account_ID' val; then
            _agsbx_cli_tty_read_line 'Cloudflare Account ID（選填，Enter 自動查詢）' cf_acc || return 2
            [ -z "$cf_acc" ] || agsbx_opt_set 'CF_Account_ID' "$cf_acc"
          fi
          if ! _agsbx_opt_value_into 'CF_Zone_ID' val; then
            _agsbx_cli_tty_read_line 'Cloudflare Zone ID（選填，Enter 自動查詢）' cf_zone || return 2
            [ -z "$cf_zone" ] || agsbx_opt_set 'CF_Zone_ID' "$cf_zone"
          fi
        else
          _agsbx_cli_tty_read_line 'Cloudflare Global API Key (CF_Key，留空跳過)' cf_key 'yes' || return 2
          if [ -n "$cf_key" ]; then
            agsbx_opt_set 'CF_Key' "$cf_key"
            if ! _agsbx_opt_value_into 'CF_Email' val; then
              _agsbx_cli_tty_read_line 'Cloudflare 帳號郵箱 (CF_Email)' cf_em || return 2
              [ -z "$cf_em" ] || agsbx_opt_set 'CF_Email' "$cf_em"
            fi
          fi
        fi
      fi
      ;;
    ip)
      if ! _agsbx_opt_value_into 'certip' val; then
        agsbx_ui_step 'ACME IP 憑證參數補全'
        if declare -F _agsbx_deploy_detect_host_ips >/dev/null 2>&1 \
          && _agsbx_deploy_detect_host_ips CLI_CERT_IP 2>/dev/null; then
          _agsbx_kv_get_into CLI_CERT_IP 'ipv4' ip_hint || ip_hint=''
          [ -n "$ip_hint" ] || _agsbx_kv_get_into CLI_CERT_IP 'ipv6' ip_hint || ip_hint=''
        fi
        _agsbx_cli_tty_read_line "請輸入公網 IP（1-2 個，逗號分隔${ip_hint:+，Enter 預設 ${ip_hint}}）" ans || return 2
        [ -n "$ans" ] || ans="$ip_hint"
        [ -z "$ans" ] || agsbx_opt_set 'certip' "$ans"
      fi
      ;;
    external)
      local miss_crt='no' miss_key='no'
      _agsbx_opt_value_into 'certcrt' val || miss_crt='yes'
      _agsbx_opt_value_into 'certkey' val || miss_key='yes'
      if [ "$miss_crt" = 'yes' ] || [ "$miss_key" = 'yes' ]; then
        agsbx_ui_step '外部憑證檔案路徑補全'
        if [ "$miss_crt" = 'yes' ]; then
          _agsbx_cli_tty_read_line '憑證檔案絕對路徑 (certcrt)' crt_in || return 2
          [ -z "$crt_in" ] || agsbx_opt_set 'certcrt' "$crt_in"
        fi
        if [ "$miss_key" = 'yes' ]; then
          _agsbx_cli_tty_read_line '私鑰檔案絕對路徑 (certkey)' key_in || return 2
          [ -z "$key_in" ] || agsbx_opt_set 'certkey' "$key_in"
        fi
        if ! _agsbx_opt_value_into 'certym' val; then
          _agsbx_cli_tty_read_line '憑證對應域名或 IP (certym，可留空)' sni_in || return 2
          [ -z "$sni_in" ] || agsbx_opt_set 'certym' "$sni_in"
        fi
      fi
      ;;
  esac
  return 0
}

# Interactive TTY fallback for unspecified GUI/CLI deploy options (aligned with main v1).
# Complete no-op in non-TTY / CI / Bats / TUI executions.
_agsbx_cli_interactive_fill_deploy_opts() {
  local op="${1:-install}"
  local st='' val='' ans='' arch='' idx=1 p=''
  local sub_on='no' sub_auth_on='yes' has_shared_tls='no' has_naive_dom='no'
  local has_explicit_cert='no' has_live_ca='no' cert_req=''

  _agsbx_cli_can_prompt || return 0

  # 1. NaiveProxy: missing domain, optional decoy/credentials, or build mode
  _agsbx_opt_state_into 'naive' st || st='unset'
  if [ "$st" != 'unset' ]; then
    _agsbx_opt_get_into 'naive' val || val=''
    if [ "$val" != 'n' ]; then
      local naive_prompted='no'
      if [ -z "$val" ] || [ "$val" = 'y' ]; then
        naive_prompted='yes'
        agsbx_ui_step 'NaiveProxy (Caddy) 互動補全'
        agsbx_ui_step_note 'NaiveProxy 將佔用 443 埠並透過 Caddy 自動申請憑證（請先將域名解析至本機 IP）。'
        while :; do
          _agsbx_cli_tty_read_line '請輸入已解析至本機的 NaiveProxy 域名 (naive，q 取消)' ans || return 2
          case "$ans" in
            q|Q) agsbx_log_warn '已取消部署。'; return 2 ;;
          esac
          if [ -n "$ans" ] && agsbx_valid_domain "$ans"; then
            agsbx_opt_set 'naive' "$ans"
            val="$ans"
            break
          fi
          agsbx_log_warn '域名無效或為空（例如 naive.example.com），請重新輸入。'
        done
        if [ "$(agsbx_opt_state 'naivesite' 2>/dev/null || printf 'unset')" = 'unset' ]; then
          _agsbx_cli_tty_read_line '偽裝反代網站 naivesite [Enter=預設 mirror.us.leaseweb.net]' ans || return 2
          [ -z "$ans" ] || agsbx_opt_set 'naivesite' "$ans"
        fi
        if [ "$(agsbx_opt_state 'naiveuser' 2>/dev/null || printf 'unset')" = 'unset' ]; then
          _agsbx_cli_tty_read_line 'NaiveProxy 帳號 naiveuser [Enter=自動隨機產生]' ans || return 2
          [ -z "$ans" ] || agsbx_opt_set 'naiveuser' "$ans"
        fi
        if [ "$(agsbx_opt_state 'naivepass' 2>/dev/null || printf 'unset')" = 'unset' ]; then
          _agsbx_cli_tty_read_line 'NaiveProxy 密碼 naivepass [Enter=自動隨機產生]' ans 'yes' || return 2
          [ -z "$ans" ] || agsbx_opt_set 'naivepass' "$ans"
        fi
      fi
      [ -z "$val" ] || [ "$val" = 'y' ] || has_naive_dom='yes'
      if [ "$(agsbx_opt_state 'naivebuild' 2>/dev/null || printf 'unset')" = 'unset' ]; then
        [ "$naive_prompted" = 'yes' ] || agsbx_ui_step 'NaiveProxy (Caddy) 安裝方式選擇'
        arch=$(agsbx_sys_detect_arch 2>/dev/null) || arch='amd64'
        if [ "$arch" = 'arm64' ]; then
          agsbx_ui_step_note '偵測到 arm64 架構：預編譯 Caddy 僅提供 amd64，須使用本機 go + xcaddy 編譯。'
          _agsbx_cli_tty_read_line '是否啟用本地編譯 (naivebuild=build)？[Y/n]' ans || return 2
          case "$ans" in
            n|N|no|NO) agsbx_log_warn '已取消部署。'; return 2 ;;
            *) agsbx_opt_set 'naivebuild' 'build' ;;
          esac
        else
          printf '    [1] 下載預編譯二進位（預設，快速安裝，僅 amd64）\n' >&2
          printf '    [2] 本機 go + xcaddy 原始碼編譯（耗時數分鐘，需已預裝 go 與 xcaddy）\n' >&2
          _agsbx_cli_tty_read_line '請選擇 Caddy 安裝方式 [Enter=1 下載預編譯 / 2 本地編譯]' ans || return 2
          case "$ans" in
            build|2) agsbx_opt_set 'naivebuild' 'build' ;;
            *)       agsbx_opt_set 'naivebuild' 'dl' ;;
          esac
        fi
      fi
    fi
  fi

  # 1b. xvcdnpt enabled without cdnym
  if agsbx_opt_is_set 'xvcdnpt' && ! _agsbx_opt_value_into 'cdnym' val; then
    agsbx_ui_step 'Xray VLESS+XHTTP+CDN 域名補全'
    agsbx_ui_step_note '啟用 xvcdnpt 時須提供已完成 CDN 代理（小黃雲）的域名。'
    while :; do
      _agsbx_cli_tty_read_line '請輸入 CDN 域名 (cdnym，q 取消)' ans || return 2
      case "$ans" in q|Q) agsbx_log_warn '已取消部署。'; return 2 ;; esac
      if [ -n "$ans" ] && agsbx_valid_domain "$ans"; then
        agsbx_opt_set 'cdnym' "$ans"
        break
      fi
      agsbx_log_warn '域名無效或為空，請重新輸入。'
    done
  fi

  # 2. TLS certificate wizard (cert=interactive, missing sub-fields, sub=y without CA cert, or fresh install shared-TLS)
  if _agsbx_opt_value_into 'sub' val; then
    case "$val" in y|Y|yes|true|1) sub_on='yes' ;; esac
  fi
  for p in shypt xhypt tupt anpt xvcdnpt; do
    if agsbx_opt_is_set "$p"; then
      has_shared_tls='yes'
      break
    fi
  done
  _agsbx_opt_value_into 'cert' cert_req || cert_req=''
  if [ -n "$cert_req" ] && [ "$cert_req" != 'auto' ] && [ "$cert_req" != 'interactive' ]; then
    has_explicit_cert='yes'
  else
    for p in certym certip certcrt certkey certdns; do
      if _agsbx_opt_value_into "$p" val; then
        has_explicit_cert='yes'
        break
      fi
    done
  fi
  if _agsbx_cli_has_existing_ca_cert; then
    has_live_ca='yes'
  fi

  if [ "$cert_req" = 'interactive' ]; then
    _agsbx_cli_interactive_cert_wizard "$sub_on" || return $?
  elif [ "$has_explicit_cert" = 'yes' ]; then
    _agsbx_cli_interactive_fill_cert_missing "$cert_req" || return $?
  elif [ "$sub_on" = 'yes' ] && [ "$has_naive_dom" = 'no' ] && [ "$has_live_ca" = 'no' ]; then
    _agsbx_cli_interactive_cert_wizard 'yes' || return $?
  elif [ "$op" = 'install' ] && [ "$has_shared_tls" = 'yes' ] && [ "$has_naive_dom" = 'no' ] \
    && [ ! -f "${AGSBX_FILE_CERT_ACTIVE:-}" ]; then
    _agsbx_cli_interactive_cert_wizard 'no' || return $?
  fi

  # 3. Argo fixed tunnel missing agn or agk
  local agn_v='' agk_v=''
  _agsbx_opt_value_into 'agn' agn_v || agn_v=''
  _agsbx_opt_value_into 'agk' agk_v || agk_v=''
  if [ -n "$agn_v" ] && [ -z "$agk_v" ]; then
    agsbx_ui_step 'Argo 固定隧道互動補全'
    _agsbx_cli_tty_read_line '請輸入 Cloudflare Argo 固定隧道 Token (agk)' ans 'yes' || return 2
    [ -z "$ans" ] || agsbx_opt_set 'agk' "$ans"
  elif [ -n "$agk_v" ] && [ -z "$agn_v" ]; then
    agsbx_ui_step 'Argo 固定隧道互動補全'
    _agsbx_cli_tty_read_line '請輸入 Cloudflare Argo 固定隧道域名 (agn)' ans || return 2
    [ -z "$ans" ] || agsbx_opt_set 'agn' "$ans"
  fi

  # 4. Secondary proxy missing upstream URL (secp / secp1..16)
  if _agsbx_opt_value_into 'secp' val && ! _agsbx_opt_value_into 'securl' ans; then
    agsbx_ui_step '二級代理上游連結補全'
    agsbx_ui_step_note '支援協議：vless://、vmess://、trojan://、ss://、hy2://、tuic://、socks5://、http:// 等。'
    _agsbx_cli_tty_read_line "請輸入二級代理 (入站: ${val}) 上游節點連結 (securl)" ans 'yes' || return 2
    [ -z "$ans" ] || agsbx_opt_set 'securl' "$ans"
  fi
  idx=1
  while [ "$idx" -le 16 ]; do
    if _agsbx_opt_value_into "secp${idx}" val && ! _agsbx_opt_value_into "securl${idx}" ans; then
      agsbx_ui_step "二級代理 B${idx} 上游連結補全"
      agsbx_ui_step_note '支援協議：vless://、vmess://、trojan://、ss://、hy2://、tuic://、socks5://、http:// 等。'
      _agsbx_cli_tty_read_line "請輸入 B${idx} (入站: ${val}) 上游節點連結 (securl${idx})" ans 'yes' || return 2
      [ -z "$ans" ] || agsbx_opt_set "securl${idx}" "$ans"
    fi
    idx=$(( idx + 1 ))
  done

  # 5. XDNS / XDRIVE required fields
  if _agsbx_opt_value_into 'xdns' val; then
    case "$val" in
      y|Y|yes|true|1)
        if ! _agsbx_opt_value_into 'xdnsym' ans; then
          agsbx_ui_step 'XDNS 參數補全'
          _agsbx_cli_tty_read_line '請輸入 XDNS 隧道域名 (xdnsym)' ans || return 2
          [ -z "$ans" ] || agsbx_opt_set 'xdnsym' "$ans"
        fi
        ;;
    esac
  fi
  if _agsbx_opt_value_into 'xdrive' val; then
    case "$val" in
      y|Y|yes|true|1)
        local xdrv_s='Google Drive'
        _agsbx_opt_value_into 'xdriveservice' xdrv_s || xdrv_s='Google Drive'
        if ! _agsbx_opt_value_into 'xdrivefolder' ans; then
          agsbx_ui_step 'XDRIVE 參數補全'
          _agsbx_cli_tty_read_line '請輸入 XDRIVE 資料夾 ID 或本地目錄 (xdrivefolder)' ans || return 2
          [ -z "$ans" ] || agsbx_opt_set 'xdrivefolder' "$ans"
        fi
        if [ "$xdrv_s" = 'Google Drive' ] && ! _agsbx_opt_value_into 'xdriveauthfile' ans; then
          _agsbx_cli_tty_read_line '請輸入 Google Drive 認證檔絕對路徑 (xdriveauthfile)' ans || return 2
          [ -z "$ans" ] || agsbx_opt_set 'xdriveauthfile' "$ans"
        fi
        ;;
    esac
  fi

  # 6. HTTPS subscription password (when aes-v1 auth enabled and subpass unset)
  if [ "$sub_on" = 'yes' ]; then
    if _agsbx_opt_value_into 'subauth' val; then
      case "$val" in n|N|no|false|0) sub_auth_on='no' ;; esac
    fi
    if _agsbx_opt_value_into 'subcipher' val && [ "$val" = 'plain-v1' ]; then
      sub_auth_on='no'
    fi
    if [ "$sub_auth_on" = 'yes' ] \
      && [ "$(agsbx_opt_state 'subpass' 2>/dev/null || printf 'unset')" = 'unset' ] \
      && { [ "$op" = 'install' ] || [ ! -f "${AGSBX_FILE_SECRET_SUB_PASS:-}" ]; }; then
      local try=0
      agsbx_ui_step 'HTTPS 訂閱保護密碼（選填）'
      while [ "$try" -lt 3 ]; do
        try=$(( try + 1 ))
        _agsbx_cli_tty_read_line '訂閱保護密碼（16-128 位 [A-Za-z0-9._~-]；直接按 Enter 自動隨機產生）' ans 'yes' || return 2
        if [ -z "$ans" ]; then
          agsbx_ui_step_note '將自動產生 256-bit 隨機訂閱保護密碼。'
          break
        fi
        if declare -F agsbx_sub_valid_password >/dev/null 2>&1 && agsbx_sub_valid_password "$ans"; then
          agsbx_opt_set 'subpass' "$ans"
          agsbx_ui_step_ok '已設定自訂訂閱保護密碼。'
          break
        fi
        agsbx_log_warn '密碼須為 16-128 位，僅含英數與 . _ ~ -，請重新輸入或直接按 Enter 隨機產生。'
      done
    fi
  fi

  return 0
}

_agsbx_cli_handle_deploy_op() {
  local op="${1:-install}"
  shift || true
  local rc=0
  _agsbx_cli_interactive_fill_deploy_opts "$op" || return $?
  agsbx_spec_normalize "$op" "$@" || rc=$?
  _agsbx_cli_print_spec_issues
  if [ "$rc" -ne 0 ]; then
    return "$rc"
  fi
  _agsbx_cli_invoke_handler "$op" "agsbx_engine_deploy_run" "$op"
}

_agsbx_cli_handle_cert_op() {
  local sub="${1:-reload}"
  local arg
  for arg in "$@"; do
    case "$arg" in
      --switch-source|--allow-sni-change)
        agsbx_log_err "flag '${arg}' is deferred past v2.0.0 (same-source, same-SNI only)"
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
        ;;
    esac
  done
  case "$sub" in
    status|reload|rotate|rollback)
      shift || true
      if [ "$#" -gt 0 ]; then
        agsbx_log_err "unexpected argument for cert ${sub}: ${1}"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      _agsbx_cli_invoke_handler "cert ${sub}" "agsbx_engine_cert_run" "$sub"
      ;;
    *)
      agsbx_log_err "unknown cert action '${sub}' (expected: status|reload|rotate|rollback)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

_agsbx_cli_handle_core_ctl() {
  local action="${1:-}"
  local target="${2:-all}"
  if [ "$#" -gt 2 ]; then
    agsbx_log_err "usage: agsbx ${action} [all|xray|sb|caddy|mita|cloudflared|sub_httpd]"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  if [ "$target" != 'all' ]; then
    case "$target" in
      sub_httpd|sub)
        target='sub_httpd'
        ;;
      *)
        target=$(agsbx_core_canonical_id "$target") || {
          agsbx_log_err "unknown core target: ${2:-}"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        }
        ;;
    esac
  fi
  _agsbx_cli_invoke_handler "${action} ${target}" "agsbx_engine_service_ctl" "$action" "$target"
}

_agsbx_cli_handle_core_ver_op() {
  local cmd="${1:-}"
  local ver="${2:-}"
  if [ "$#" -gt 2 ]; then
    agsbx_log_err "usage: agsbx ${cmd} [version]"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  case "$cmd" in
    downx|downs)
      if [ -z "$ver" ]; then
        agsbx_log_err "${cmd} requires an explicit target version"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      ;;
  esac
  if [ -n "$ver" ] && [ "$ver" != 'latest' ] && ! agsbx_semver_valid "$ver"; then
    agsbx_log_err "invalid SemVer version '${ver}' for ${cmd}"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  _agsbx_cli_invoke_handler "$cmd" "agsbx_engine_upgrade_core" "$cmd" "$ver"
}

_agsbx_cli_handle_tune_op() {
  local action="${1:-status}"
  local scope="${2:-all}"
  if [ "$#" -gt 2 ]; then
    agsbx_log_err "usage: agsbx tune <status|apply|restore> [net|journald|all]"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  case "$action" in
    status|apply|restore) ;;
    *)
      agsbx_log_err "unknown tune action '${action}' (expected: status|apply|restore)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
  case "$scope" in
    net|journald|all) ;;
    *)
      agsbx_log_err "unknown tune scope '${scope}' (expected: net|journald|all)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
  _agsbx_cli_invoke_handler "tune ${action}" "agsbx_sys_tuning_cli" "$action" "$scope"
}

agsbx_cli_dispatch() {
  local cmd="${1:-}"

  # Bare `agsbx` without positional subcommand
  if [ -z "$cmd" ]; then
    if agsbx_opt_has_deploy_intent; then
      agsbx_ui_print_cli_banner
      # Standalone `ipv=` restore ONLY when ipv is the sole deploy-intent key
      if [ "$(agsbx_opt_state 'ipv')" = 'empty' ]; then
        local _rk _other_deploy=0
        while IFS= read -r _rk; do
          [ -n "$_rk" ] || continue
          case "$_rk" in
            ipv|agsbxurl|ippz|showlinks) ;;
            *) _other_deploy=1; break ;;
          esac
        done <<EOF_IPV_ONLY_CHECK
$(agsbx_opt_list_set_keys)
EOF_IPV_ONLY_CHECK
        if [ "$_other_deploy" -eq 0 ]; then
          _agsbx_cli_invoke_handler 'restore-ip' 'agsbx_engine_restore_ip'
          return $?
        fi
      fi
      # Do not silently treat bare deploy syntax on an existing deployment as reset (§5.3)
      if _agsbx_cli_is_deployed; then
        agsbx_log_err_dual \
          "已存在受管代理部署；修改配置請執行 agsbx rep（或加上 rep 參數），無須重新安裝。" \
          "proxy deployment already exists; use 'agsbx rep' to modify configuration"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      _agsbx_cli_handle_deploy_op 'install'
      return $?
    fi

    if _agsbx_cli_is_tty; then
      _agsbx_cli_lazy_load_tui || return $?
      agsbx_tui_main
      return $?
    fi

    # Non-TTY bare invocation never blocks for keyboard input (§5.3)
    if _agsbx_cli_is_deployed; then
      if declare -F agsbx_diag_status_run >/dev/null 2>&1; then
        agsbx_diag_status_run
        return $?
      fi
      agsbx_cli_version
      agsbx_log_warn "deployment marker present (${AGSBX_FILE_INSTALL_JSON}); status handler not loaded"
      return 0
    fi
    agsbx_cli_help >&2
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  shift || true
  case "$cmd" in
    version|--version|-v)
      agsbx_cli_version
      ;;
    help|--help|-h)
      agsbx_cli_help
      ;;
    vars)
      agsbx_cli_vars
      ;;
    cmds)
      agsbx_cli_cmds
      ;;
    schema)
      agsbx_cli_schema_json "$@"
      ;;
    install)
      agsbx_ui_print_cli_banner
      if _agsbx_cli_is_deployed; then
        agsbx_log_err_dual \
          "已存在受管代理部署；請使用 agsbx rep 修改配置，或先執行 agsbx clear-deploy 清空代理。" \
          "proxy deployment already exists; use 'agsbx rep' to modify or 'agsbx clear-deploy' first"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      _agsbx_cli_handle_deploy_op 'install' "$@"
      ;;
    rep)
      agsbx_ui_print_cli_banner
      _agsbx_cli_handle_deploy_op 'rep' "$@"
      ;;
    restore-ip)
      agsbx_ui_print_cli_banner
      [ "$#" -eq 0 ] || { agsbx_log_err "unexpected arguments for restore-ip"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      _agsbx_cli_invoke_handler 'restore-ip' 'agsbx_engine_restore_ip'
      ;;
    cert)
      agsbx_ui_print_cli_banner
      _agsbx_cli_handle_cert_op "$@"
      ;;
    tune)
      agsbx_ui_print_cli_banner
      _agsbx_cli_handle_tune_op "$@"
      ;;
    start|stop|restart|reload)
      agsbx_ui_print_cli_banner
      _agsbx_cli_handle_core_ctl "$cmd" "$@"
      ;;
    res)
      agsbx_ui_print_cli_banner
      [ "$#" -eq 0 ] || { agsbx_log_err "unexpected arguments for res"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      _agsbx_cli_invoke_handler 'res' 'agsbx_engine_res'
      ;;
    upx|ups|upm|downx|downs)
      agsbx_ui_print_cli_banner
      _agsbx_cli_handle_core_ver_op "$cmd" "$@"
      ;;
    update)
      agsbx_ui_print_cli_banner
      _agsbx_cli_invoke_handler 'update' 'agsbx_engine_update_app' "$@"
      ;;
    upacme)
      agsbx_ui_print_cli_banner
      _agsbx_cli_invoke_handler 'upacme' 'agsbx_engine_upacme' "$@"
      ;;
    status)
      agsbx_ui_print_cli_banner
      [ "$#" -eq 0 ] || { agsbx_log_err "unexpected arguments for status"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      _agsbx_cli_invoke_handler 'status' 'agsbx_diag_status_run'
      ;;
    list)
      local _la _list_json=0
      for _la in "$@"; do
        case "$_la" in --format=json|--json|json) _list_json=1; break ;; esac
      done
      [ "$_list_json" -eq 1 ] || agsbx_ui_print_cli_banner
      _agsbx_cli_invoke_handler 'list' 'agsbx_export_list_run' "$@"
      ;;
    export)
      _agsbx_cli_invoke_handler 'export' 'agsbx_export_files_run' "$@"
      ;;
    check)
      agsbx_ui_print_cli_banner
      local chk_mode="${1:-local}"
      [ "$#" -le 1 ] || { agsbx_log_err "usage: agsbx check [basic|local|full]"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      case "$chk_mode" in
        basic|local|full) _agsbx_cli_invoke_handler "check ${chk_mode}" 'agsbx_diag_check_run' "$chk_mode" ;;
        *) agsbx_log_err "unknown check mode '${chk_mode}' (expected: basic|local|full)"; return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
      esac
      ;;
    doctor)
      agsbx_ui_print_cli_banner
      local doc_mode="${1:-local}"
      [ "$#" -le 1 ] || { agsbx_log_err "usage: agsbx doctor [local|full]"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      case "$doc_mode" in
        local|full) _agsbx_cli_invoke_handler "doctor ${doc_mode}" 'agsbx_diag_doctor_run' "$doc_mode" ;;
        *) agsbx_log_err "unknown doctor mode '${doc_mode}' (expected: local|full)"; return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
      esac
      ;;
    clear-deploy)
      agsbx_ui_print_cli_banner
      [ "$#" -eq 0 ] || { agsbx_log_err "unexpected arguments for clear-deploy"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      _agsbx_cli_invoke_handler 'clear-deploy' 'agsbx_engine_uninstall_run' 'clear-deploy'
      ;;
    del)
      agsbx_ui_print_cli_banner
      [ "$#" -eq 0 ] || { agsbx_log_err "unexpected arguments for del"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      _agsbx_cli_invoke_handler 'del' 'agsbx_engine_uninstall_run' 'full'
      ;;
    tx)
      agsbx_ui_print_cli_banner
      local tx_act="${1:-status}"
      [ "$#" -le 1 ] || { agsbx_log_err "usage: agsbx tx <status|recover>"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      case "$tx_act" in
        status|recover) _agsbx_cli_invoke_handler "tx ${tx_act}" 'agsbx_tx_cli_run' "$tx_act" ;;
        *) agsbx_log_err "unknown tx action '${tx_act}' (expected: status|recover)"; return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
      esac
      ;;
    *)
      agsbx_log_err "unknown command '${cmd}' (run 'agsbx help' for usage)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

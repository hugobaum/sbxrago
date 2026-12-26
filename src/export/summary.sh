# Airgosbx dev2 — L5 Redacted Operational Summary, showlinks Policy & Minimal `status` (#24, D-1)
# Guarantees:
# - Daily operational summaries NEVER print plaintext credentials or raw node URIs.
# - Summary formatting/inspection failures NEVER taint the caller transaction exit code.
# - `showlinks=auto|y|n` (default auto: TTY=y, non-TTY=n) governs post-deploy link display.

[ -n "${_AGSBX_MOD_EXPORT_SUMMARY_LOADED:-}" ] && return 0
_AGSBX_MOD_EXPORT_SUMMARY_LOADED=1

# Determine whether plaintext node links should be displayed after install/rep (D-1)
# Returns: 0=show links, 1=hide links
agsbx_summary_should_show_links() {
  local policy="${1:-${AGSBX_DEFAULT_SHOWLINKS:-auto}}"
  case "$policy" in
    y|yes)
      return 0
      ;;
    n|no)
      return 1
      ;;
    auto|'')
      if [ -t 1 ]; then
        return 0
      fi
      return 1
      ;;
    *)
      return 1
      ;;
  esac
}

_agsbx_summary_human_op_label() {
  case "${1:-status}" in
    status)          printf '即時狀態總覽' ;;
    install)         printf '初次部署完成' ;;
    rep)             printf '配置重建完成' ;;
    'cert reload')   printf '憑證重載完成' ;;
    'cert rotate')   printf '憑證輪替完成' ;;
    'cert rollback') printf '憑證回切完成' ;;
    upx)             printf 'Xray 核心升級完成' ;;
    downx)           printf 'Xray 核心降級完成' ;;
    ups)             printf 'Sing-box 核心升級完成' ;;
    downs)           printf 'Sing-box 核心降級完成' ;;
    upm)             printf 'Mita 核心升級完成' ;;
    update)          printf '管理程式更新完成' ;;
    upacme)          printf 'acme.sh 客戶端更新完成' ;;
    start:*)         printf '服務啟動完成 (%s)' "${1#start:}" ;;
    stop:*)          printf '服務停止完成 (%s)' "${1#stop:}" ;;
    restart:*)       printf '服務重啟完成 (%s)' "${1#restart:}" ;;
    reload:*)        printf '配置重載完成 (%s)' "${1#reload:}" ;;
    check:*)         printf '環境檢查 (%s)' "${1#check:}" ;;
    *)               printf '%s' "${1:-status}" ;;
  esac
}

_agsbx_summary_human_takeover_badge() {
  local st="${1:-unknown}"
  local c_g='' c_c='' c_y='' c_r='' c_0=''
  if agsbx_tty_supports_color 1; then
    c_g=$'\033[1;32m'; c_c=$'\033[36m'; c_y=$'\033[33m'; c_r=$'\033[1;31m'; c_0=$'\033[0m'
  fi
  case "$st" in
    ready_committed)   printf '%s已部署並提交%s' "$c_g" "$c_0" ;;
    not_deployed)      printf '%s僅裝管理工具（尚未部署代理）%s' "$c_c" "$c_0" ;;
    pending_tx)        printf '%s待修復（有未結部署交易）%s' "$c_r" "$c_0" ;;
    pending_sub)       printf '%s待修復（訂閱發佈未收尾）%s' "$c_y" "$c_0" ;;
    corrupted_unknown) printf '%s狀態異常（請檢視 meta/install.json）%s' "$c_r" "$c_0" ;;
    *)                 printf '%s' "$st" ;;
  esac
}

# Print redacted operational summary (zero plaintext credentials, always returns 0; #24)
agsbx_summary_print_redacted() {
  local IFS=$' \t\n'
  local op_label="${1:-status}"
  local human=0
  if agsbx_ui_is_human; then human=1; fi

  local takeover_st='unknown' inst_rc=0 os_name arch init_be
  local last_tx='none' updated_at='none' protos='none' cores='' server_addr='unset' node_name='unset'
  local core active_st main_pid xray_ver='' sb_ver='' tuning_st='absent' app_st='absent'
  local port_line='' port_human='' p pval insp_rc=0
  local c_g='' c_y='' c_r='' c_d='' c_c='' c_0=''

  if [ "$human" -eq 1 ] && agsbx_tty_supports_color 1; then
    c_g=$'\033[32m'; c_y=$'\033[33m'; c_r=$'\033[31m'; c_d=$'\033[2m'; c_c=$'\033[36m'; c_0=$'\033[0m'
  fi

  takeover_st=$(agsbx_tx_classify_takeover_state 2>/dev/null) || true
  os_name=$(agsbx_sys_detect_os 2>/dev/null) || os_name='unknown'
  arch=$(agsbx_sys_detect_arch 2>/dev/null) || arch='unknown'
  init_be=$(agsbx_svc_backend 2>/dev/null) || init_be='noinit'

  if [ -f "${AGSBX_FILE_APP_CURRENT:-}" ] && [ ! -L "${AGSBX_FILE_APP_CURRENT:-}" ]; then
    app_st='installed'
  fi
  if [ -f "${AGSBX_FILE_SYS_TUNING_STATE:-}" ] && [ ! -L "${AGSBX_FILE_SYS_TUNING_STATE:-}" ]; then
    tuning_st='present'
  fi

  if [ "$human" -eq 1 ]; then
    agsbx_ui_section "AirGoSBX $(_agsbx_summary_human_op_label "$op_label")" "${AGSBX_VERSION:-v2.0.0 (261226)}"
    agsbx_ui_subsection '主機與部署概覽'
    agsbx_ui_kv_row '部署狀態：' "$(_agsbx_summary_human_takeover_badge "$takeover_st")" 14
    agsbx_ui_kv_row '系統環境：' "${os_name} / ${arch} / ${init_be}" 14
    agsbx_ui_kv_row '管理程式：' "$([ "$app_st" = 'installed' ] && printf '%s已安裝%s' "$c_g" "$c_0" || printf '%s開發樹%s' "$c_d" "$c_0") (${AGSBX_ACTIVE_RELEASE_ID:-source_tree})  |  獨立調優：$([ "$tuning_st" = 'present' ] && printf '%s已套用%s' "$c_c" "$c_0" || printf '%s未啟用%s' "$c_d" "$c_0")" 14
  else
    printf 'Airgosbx %s  [%s]  op=%s\n' "${AGSBX_VERSION:-v2.0.0 (261226)}" "$takeover_st" "$op_label"
    printf 'Host: os=%s arch=%s init=%s  |  App: %s (%s)  |  Sys-Tuning: %s\n' \
      "$os_name" "$arch" "$init_be" "$app_st" "${AGSBX_ACTIVE_RELEASE_ID:-source_tree}" "$tuning_st"
  fi

  agsbx_install_json_read SUM_INST >/dev/null 2>&1 || inst_rc=$?
  if [ "$inst_rc" -eq 0 ]; then
    _agsbx_kv_get_into SUM_INST 'last_tx_id' last_tx || last_tx='none'
    _agsbx_kv_get_into SUM_INST 'updated_at' updated_at || updated_at='none'

    if [ "$human" -eq 1 ]; then
      agsbx_ui_kv_row '最近提交：' "${updated_at}  ${c_d}(${last_tx})${c_0}" 14
    else
      printf 'Deployment: committed (last_tx_id=%s, updated_at=%s)\n' "$last_tx" "$updated_at"
    fi

    if agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY:?}" SUM_DEP 'deployment' 1 2>/dev/null; then
      _agsbx_kv_get_into SUM_DEP 'protocols' protos || protos='none'
      _agsbx_kv_get_into SUM_DEP 'cores' cores || cores=''
      _agsbx_kv_get_into SUM_DEP 'server_addr' server_addr || server_addr='unset'
      _agsbx_kv_get_into SUM_DEP 'node_name' node_name || node_name='unset'
      if [ "$human" -eq 1 ]; then
        agsbx_ui_kv_row '伺服器位址：' "${server_addr}  |  節點名稱：${node_name}" 14
        agsbx_ui_kv_row '已啟用協議：' "${protos}" 14 '1;36'
        agsbx_ui_kv_row '啟用核心：'   "${cores:-無}" 14 '32'
      else
        printf 'Config: protocols=[%s] cores=[%s] server=%s name=%s\n' \
          "$protos" "${cores:-none}" "$server_addr" "$node_name"
      fi
    fi

    if agsbx_kv_load "${AGSBX_FILE_STATE_PORTS:?}" SUM_PORTS 'ports' 1 2>/dev/null; then
      for p in $protos; do
        _agsbx_kv_get_into SUM_PORTS "port.${p}" pval || pval=''
        if [ -z "$pval" ] && [ "$p" = 'mieru' ]; then
          _agsbx_kv_get_into SUM_PORTS 'range.mieru' pval || pval=''
        fi
        if [ -n "$pval" ]; then
          port_line="${port_line}${port_line:+ }${p}=${pval}"
          port_human="${port_human}${port_human:+ | }${p}:${pval}"
        fi
      done
      if [ -n "$port_line" ]; then
        if [ "$human" -eq 1 ]; then
          agsbx_ui_kv_row '監聽埠號：' "$port_human" 14 '33'
        else
          printf 'Ports: %s\n' "$port_line"
        fi
      fi
    fi

    # Redacted P4 feature status (WARP / Secondary / Argo — never prints keys, tokens, or passwords)
    local warp_r=''
    _agsbx_kv_get_into SUM_DEP 'warp_rule' warp_r || warp_r=''
    if [ -n "$warp_r" ]; then
      if [ "$human" -eq 1 ]; then
        agsbx_ui_kv_row 'WARP 出站：' "規則 ${warp_r}" 14 '36'
      else
        printf 'WARP: rule=%s\n' "$warp_r"
      fi
    fi

    if [ -d "${AGSBX_DIR_SECONDARY:-}" ] && [ ! -L "${AGSBX_DIR_SECONDARY:-}" ]; then
      if [ -f "${AGSBX_DIR_SECONDARY}/index.kv" ] && [ ! -L "${AGSBX_DIR_SECONDARY}/index.kv" ]; then
        if agsbx_kv_load "${AGSBX_DIR_SECONDARY}/index.kv" SUM_SEC 'secondary_index' 1 2>/dev/null; then
          local sec_grps='' sec_br='no' sec_rc=0
          _agsbx_kv_get_into SUM_SEC 'groups' sec_grps || sec_grps=''
          _agsbx_kv_get_into SUM_SEC 'needs_singbox' sec_br || sec_br='no'
          if [ "$human" -eq 1 ]; then
            agsbx_ui_kv_row '二級代理：' "分組 [${sec_grps}]  |  Sing-box 橋接：$([ "$sec_br" = 'yes' ] && printf '啟用' || printf '免橋接')" 14
          else
            printf 'Secondary: groups=[%s] singbox_bridge=%s\n' "$sec_grps" "$sec_br"
          fi
          if declare -F agsbx_sec_check_bridge_state >/dev/null 2>&1; then
            agsbx_sec_check_bridge_state any "${AGSBX_DIR_SECONDARY}" "${AGSBX_DIR_SECRETS}" 2>/dev/null || sec_rc=$?
            if [ "$sec_rc" -eq 2 ]; then
              agsbx_log_warn "secondary Sing-box bridge dependency unhealthy or corrupt (#36)"
            fi
          fi
        fi
      fi
    fi

    if [ -f "${AGSBX_FILE_STATE_ARGO:-}" ] && [ ! -L "${AGSBX_FILE_STATE_ARGO:-}" ]; then
      if agsbx_kv_load "${AGSBX_FILE_STATE_ARGO}" SUM_ARGO 'argo_state' 1 2>/dev/null; then
        local a_mode='' a_tgt='' a_dom=''
        _agsbx_kv_get_into SUM_ARGO 'mode' a_mode || a_mode='unknown'
        _agsbx_kv_get_into SUM_ARGO 'target' a_tgt || a_tgt='unknown'
        _agsbx_kv_get_into SUM_ARGO 'domain' a_dom || a_dom='pending'
        if [ "$human" -eq 1 ]; then
          agsbx_ui_kv_row 'Argo 隧道：' "${a_dom}  ${c_d}(${a_mode} -> ${a_tgt})${c_0}" 14
        else
          printf 'Argo: mode=%s target=%s domain=%s\n' "$a_mode" "$a_tgt" "$a_dom"
        fi
      fi
    fi

    if [ -f "${AGSBX_FILE_CERT_ACTIVE:-}" ] && [ ! -L "${AGSBX_FILE_CERT_ACTIVE:-}" ]; then
      if agsbx_kv_load "${AGSBX_FILE_CERT_ACTIVE}" SUM_CERT 'cert_active' 1 2>/dev/null; then
        local c_gen='' c_src='' c_sni='' c_sha='' c_path='' c_iss='' c_na='' c_rem='' c_days=''
        local _re_cd='^[0-9]+$'
        _agsbx_kv_get_into SUM_CERT 'generation' c_gen || c_gen='unknown'
        _agsbx_kv_get_into SUM_CERT 'source' c_src || c_src='unknown'
        _agsbx_kv_get_into SUM_CERT 'sni' c_sni || c_sni='unknown'
        _agsbx_kv_get_into SUM_CERT 'sha256' c_sha || c_sha=''
        _agsbx_kv_get_into SUM_CERT 'cert_path' c_path || c_path=''
        if [ "$human" -eq 1 ]; then
          agsbx_ui_kv_row 'TLS 憑證：' "${c_sni}  (${c_src} | ${c_gen} | sha256:${c_sha:0:12})" 14
          if [ -n "$c_path" ] && [ -f "$c_path" ] && [ ! -L "$c_path" ] && command -v openssl >/dev/null 2>&1; then
            c_iss=$(agsbx_http_run_clean_env openssl x509 -in "$c_path" -noout -issuer 2>/dev/null) || c_iss=''
            c_iss="${c_iss#issuer=}"
            c_iss="${c_iss# }"
            if declare -F agsbx_cert_read_dates >/dev/null 2>&1 && agsbx_cert_read_dates "$c_path" SUM_CERT_DT 2>/dev/null; then
              _agsbx_kv_get_into SUM_CERT_DT 'not_after_iso' c_na || c_na=''
              _agsbx_kv_get_into SUM_CERT_DT 'remaining_secs' c_rem || c_rem=''
              if [[ "$c_rem" =~ $_re_cd ]]; then
                c_days=$(( c_rem / 86400 ))
              fi
            fi
            if [ -n "$c_na" ] || [ -n "$c_iss" ]; then
              agsbx_ui_kv_row '憑證詳情：' "${c_na:+有效至 ${c_na} UTC}${c_days:+（剩餘 ${c_days} 天）}${c_na:+${c_iss:+  |  }}${c_iss:+簽發：${c_iss}}" 14
            fi
          fi
        else
          printf 'Cert: gen=%s source=%s sni=%s sha256=%s\n' "$c_gen" "$c_src" "$c_sni" "${c_sha:0:12}"
        fi
      fi
    fi

    local dep_sub_en='no' sub_svc_st='' sub_svc_pid='0'
    _agsbx_kv_get_into SUM_DEP 'sub_enabled' dep_sub_en || dep_sub_en='no'
    if [ -f "${AGSBX_FILE_SUB_CONFIG:-}" ] && [ ! -L "${AGSBX_FILE_SUB_CONFIG:-}" ]; then
      if agsbx_kv_load "${AGSBX_FILE_SUB_CONFIG}" SUM_SUB 'sub_config' 1 2>/dev/null; then
        local s_auth='' s_fmt='' s_port='' s_state='' s_pend='no' s_clmi='no' s_cons='ok'
        _agsbx_kv_get_into SUM_SUB 'auth_mode' s_auth || s_auth='unknown'
        _agsbx_kv_get_into SUM_SUB 'format' s_fmt || s_fmt='unknown'
        _agsbx_kv_get_into SUM_SUB 'public_port' s_port || s_port='0'
        _agsbx_kv_get_into SUM_SUB 'public_state' s_state || s_state='unknown'
        _agsbx_kv_get_into SUM_SUB 'has_clmi' s_clmi || s_clmi='no'
        if declare -F agsbx_sub_is_pending >/dev/null 2>&1 && agsbx_sub_is_pending; then
          s_pend='yes'
        elif declare -F agsbx_sub_verify_live_consistent >/dev/null 2>&1 \
          && ! agsbx_sub_verify_live_consistent "${AGSBX_DIR_SUB:-}" "${AGSBX_DIR_SECRETS:-}" "${AGSBX_WEBSBX_DIR:-}" 'yes' 2>/dev/null; then
          s_cons='anomaly'
        fi
        insp_rc=0
        agsbx_svc_inspect 'sub_httpd' SUM_SUB_SVC 2>/dev/null || insp_rc=$?
        if [ "$insp_rc" -eq 0 ]; then
          _agsbx_kv_get_into SUM_SUB_SVC 'active_state' sub_svc_st || sub_svc_st='unknown'
          _agsbx_kv_get_into SUM_SUB_SVC 'main_pid' sub_svc_pid || sub_svc_pid='0'
        else
          sub_svc_st='unknown'
          sub_svc_pid='0'
        fi

        if [ "$human" -eq 1 ]; then
          agsbx_ui_kv_row 'HTTPS 訂閱：' "埠 ${s_port} | 格式 ${s_fmt} | 密碼保護 $([ "$s_auth" = 'yes' ] && printf '開' || printf '關') | Clash $([ "$s_clmi" = 'yes' ] && printf '含' || printf '無') | 狀態 $([ "$s_state" = 'open' ] && printf '%s開放%s' "$c_g" "$c_0" || printf '%s%s%s' "$c_y" "$s_state" "$c_0")" 14
        else
          printf 'Subscription: enabled=yes auth_mode=%s format=%s port=%s state=%s pending=%s clmi=%s\n' \
            "$s_auth" "$s_fmt" "$s_port" "$s_state" "$s_pend" "$s_clmi"
        fi
        if [ "$s_cons" = 'anomaly' ]; then
          agsbx_log_warn "subscription auth or consistency anomaly detected; public entry fail-closed (R3-05)"
        fi
        if [ "$human" -ne 1 ]; then
          printf 'Service [sub_httpd]: state=%s pid=%s\n' "$sub_svc_st" "$sub_svc_pid"
        fi
      else
        if [ "$human" -eq 1 ]; then
          agsbx_ui_kv_row 'HTTPS 訂閱：' "${c_r}設定檔損壞（已失敗關閉）${c_0}" 14
        else
          printf 'Subscription: enabled=yes state=corrupt\n'
        fi
        agsbx_log_warn "subscription config.kv is unreadable or corrupt; public entry fail-closed (R3-05)"
      fi
    elif [ "$dep_sub_en" = 'yes' ]; then
      if [ "$human" -eq 1 ]; then
        agsbx_ui_kv_row 'HTTPS 訂閱：' "${c_r}設定檔缺失（已失敗關閉）${c_0}" 14
      else
        printf 'Subscription: enabled=yes state=missing\n'
      fi
      agsbx_log_warn "subscription is enabled in deployment.kv but sub/config.kv is missing (R3-05)"
    fi

    local exp_jh_st='absent' exp_clmi_st='absent'
    [ -f "${AGSBX_DIR_EXPORT:-}/jh.txt" ] && [ ! -L "${AGSBX_DIR_EXPORT:-}/jh.txt" ] && exp_jh_st='present'
    [ -f "${AGSBX_DIR_EXPORT:-}/clmi.yaml" ] && [ ! -L "${AGSBX_DIR_EXPORT:-}/clmi.yaml" ] && exp_clmi_st='present'
    if [ "$human" -eq 1 ]; then
      agsbx_ui_kv_row '匯出檔案：' "jh.txt $([ "$exp_jh_st" = 'present' ] && printf '%s就緒%s' "$c_g" "$c_0" || printf '%s無%s' "$c_d" "$c_0")  |  clmi.yaml $([ "$exp_clmi_st" = 'present' ] && printf '%s就緒%s' "$c_g" "$c_0" || printf '%s無%s' "$c_d" "$c_0")" 14
    else
      printf 'Exports: jh.txt=%s clmi.yaml=%s\n' "$exp_jh_st" "$exp_clmi_st"
    fi

    if [ -f "${AGSBX_FILE_STATE_FIREWALL:-}" ] && [ ! -L "${AGSBX_FILE_STATE_FIREWALL:-}" ]; then
      if agsbx_kv_load "${AGSBX_FILE_STATE_FIREWALL}" SUM_FW 'firewall' 1 2>/dev/null; then
        local fw_hm='' fw_sr='' fw_xr='' fw_us=''
        _agsbx_kv_get_into SUM_FW 'hop.managed' fw_hm || fw_hm='no'
        _agsbx_kv_get_into SUM_FW 'hop.shypt.range' fw_sr || fw_sr=''
        _agsbx_kv_get_into SUM_FW 'hop.xhypt.range' fw_xr || fw_xr=''
        _agsbx_kv_get_into SUM_FW 'ufw.slots' fw_us || fw_us=''
        if [ "$human" -eq 1 ]; then
          if [ "$fw_hm" = 'yes' ] || [ -n "$fw_us" ]; then
            agsbx_ui_kv_row '防火牆跳埠：' "跳埠=$([ "$fw_hm" = 'yes' ] && printf '受管' || printf '無')${fw_sr:+ | shypt=${fw_sr}}${fw_xr:+ | xhypt=${fw_xr}}${fw_us:+ | ufw=[${fw_us}]}" 14
          fi
        else
          printf 'Firewall: hop_managed=%s%s%s%s\n' \
            "$fw_hm" \
            "${fw_sr:+ shypt=${fw_sr}}" \
            "${fw_xr:+ xhypt=${fw_xr}}" \
            "${fw_us:+ ufw=[${fw_us}]}"
        fi
      fi
    fi

    if declare -F agsbx_ip_policy_read_active_mode >/dev/null 2>&1; then
      local ip_m='' ip_rc=0
      ip_m=$(agsbx_ip_policy_read_active_mode 2>/dev/null) || ip_rc=$?
      if [ "$ip_rc" -eq 0 ] && [ -n "$ip_m" ]; then
        if [ "$human" -eq 1 ]; then
          agsbx_ui_kv_row 'IP 優先策略：' "${ip_m}  ${c_d}(單獨還原：agsbx restore-ip)${c_0}" 14 '36'
        else
          printf 'IP-Policy: mode=%s (dedicated restore: agsbx restore-ip)\n' "$ip_m"
        fi
      elif [ "$ip_rc" -eq 2 ]; then
        agsbx_log_warn "IP policy state incomplete/corrupt under ${AGSBX_DIR_IP_POLICY}; run 'agsbx restore-ip'"
      fi
    fi

    if [ -n "$cores" ] || [ -n "$sub_svc_st" ]; then
      if [ "$human" -eq 1 ]; then agsbx_ui_subsection '核心服務狀態'; fi
      for core in $cores; do
        insp_rc=0
        agsbx_svc_inspect "$core" SUM_SVC 2>/dev/null || insp_rc=$?
        if [ "$insp_rc" -eq 0 ]; then
          _agsbx_kv_get_into SUM_SVC 'active_state' active_st || active_st='unknown'
          _agsbx_kv_get_into SUM_SVC 'main_pid' main_pid || main_pid='0'
        else
          active_st='unknown'
          main_pid='0'
        fi

        if [ "$core" = 'xray' ] && [ -x "${AGSBX_DIR_BIN:-}/xray" ] && [ ! -L "${AGSBX_DIR_BIN:-}/xray" ]; then
          xray_ver=$(agsbx_core_xray_binary_version "${AGSBX_DIR_BIN}/xray" 2>/dev/null) || xray_ver='unknown'
          if [ "$human" -eq 1 ]; then
            agsbx_ui_kv_row 'Xray：' "$([ "$active_st" = 'active' ] && printf '%s運行中%s' "$c_g" "$c_0" || printf '%s%s%s' "$c_r" "$active_st" "$c_0")  v${xray_ver}  ${c_d}(PID ${main_pid})${c_0}" 14
          else
            printf 'Service [%s]: state=%s pid=%s version=%s\n' "$core" "$active_st" "$main_pid" "$xray_ver"
          fi
        elif [ "$core" = 'singbox' ] && [ -x "${AGSBX_DIR_BIN:-}/sing-box" ] && [ ! -L "${AGSBX_DIR_BIN:-}/sing-box" ]; then
          sb_ver=$(agsbx_core_singbox_binary_version "${AGSBX_DIR_BIN}/sing-box" 2>/dev/null) || sb_ver='unknown'
          if [ "$human" -eq 1 ]; then
            agsbx_ui_kv_row 'Sing-box：' "$([ "$active_st" = 'active' ] && printf '%s運行中%s' "$c_g" "$c_0" || printf '%s%s%s' "$c_r" "$active_st" "$c_0")  v${sb_ver}  ${c_d}(PID ${main_pid})${c_0}" 14
          else
            printf 'Service [%s]: state=%s pid=%s version=%s\n' "$core" "$active_st" "$main_pid" "$sb_ver"
          fi
        elif [ "$core" = 'mita' ] && declare -F agsbx_core_mita_rpc_status >/dev/null 2>&1; then
          local mita_rpc='UNKNOWN' mita_rpc_rc=0 mita_ver=''
          mita_rpc=$(agsbx_core_mita_rpc_status 2>/dev/null) || mita_rpc_rc=$?
          if [ "$mita_rpc_rc" -eq 0 ] && [ "$mita_rpc" = 'RUNNING' ]; then
            mita_rpc='RUNNING'
          elif [ "$mita_rpc_rc" -eq 1 ] || [ "$mita_rpc" = 'IDLE' ]; then
            mita_rpc='IDLE'
          else
            mita_rpc='UNKNOWN'
          fi
          mita_ver=$(agsbx_core_mita_installed_version 2>/dev/null) || mita_ver='unknown'
          if [ "$human" -eq 1 ]; then
            local m_disp=''
            if [ "$active_st" = 'active' ] && [ "$mita_rpc" = 'RUNNING' ]; then
              m_disp="${c_g}運行中${c_0}  v${mita_ver}  ${c_d}(PID ${main_pid})${c_0}"
            elif [ "$active_st" = 'active' ] && [ "$mita_rpc" = 'IDLE' ]; then
              m_disp="${c_y}已停止${c_0}  v${mita_ver}  ${c_d}(daemon 在線，代理 IDLE)${c_0}"
            elif [ "$active_st" = 'active' ]; then
              m_disp="${c_r}RPC 狀態未知${c_0}  v${mita_ver}  ${c_d}(daemon 在線，RPC 查詢失敗 R3-23)${c_0}"
            else
              m_disp="${c_r}${active_st}${c_0}  v${mita_ver}"
            fi
            agsbx_ui_kv_row 'Mita：' "$m_disp" 14
          else
            printf 'Service [%s]: daemon=%s pid=%s proxy_rpc=%s version=%s\n' "$core" "$active_st" "$main_pid" "$mita_rpc" "$mita_ver"
          fi
          if [ "$active_st" = 'active' ] && [ "$mita_rpc" = 'UNKNOWN' ]; then
            agsbx_log_warn "Mita daemon is active but proxy RPC status is UNKNOWN (R3-23); do not assume running or IDLE"
          fi
        elif [ "$core" = 'cloudflared' ] && [ -x "${AGSBX_DIR_BIN:-}/cloudflared" ] && [ ! -L "${AGSBX_DIR_BIN:-}/cloudflared" ]; then
          local cf_ver=''
          cf_ver=$(agsbx_argo_binary_version "${AGSBX_DIR_BIN}/cloudflared" 2>/dev/null) || cf_ver='unknown'
          if [ "$human" -eq 1 ]; then
            agsbx_ui_kv_row 'Cloudflared：' "$([ "$active_st" = 'active' ] && printf '%s運行中%s' "$c_g" "$c_0" || printf '%s%s%s' "$c_r" "$active_st" "$c_0")  v${cf_ver}  ${c_d}(PID ${main_pid})${c_0}" 14
          else
            printf 'Service [%s]: state=%s pid=%s version=%s\n' "$core" "$active_st" "$main_pid" "$cf_ver"
          fi
        else
          if [ "$human" -eq 1 ]; then
            local disp_name="$core"
            if [ "$core" = 'caddy' ]; then disp_name='Caddy'; fi
            agsbx_ui_kv_row "${disp_name}：" "$([ "$active_st" = 'active' ] && printf '%s運行中%s' "$c_g" "$c_0" || printf '%s%s%s' "$c_r" "$active_st" "$c_0")  ${c_d}(PID ${main_pid})${c_0}" 14
          else
            printf 'Service [%s]: state=%s pid=%s\n' "$core" "$active_st" "$main_pid"
          fi
        fi
      done
      if [ "$human" -eq 1 ] && [ -n "$sub_svc_st" ]; then
        agsbx_ui_kv_row 'Sub-HTTPD：' "$([ "$sub_svc_st" = 'active' ] && printf '%s運行中%s' "$c_g" "$c_0" || printf '%s%s%s' "$c_r" "$sub_svc_st" "$c_0")  ${c_d}(PID ${sub_svc_pid})${c_0}" 14
      fi
    fi
  elif [ "$inst_rc" -eq 1 ]; then
    if [ "$human" -eq 1 ]; then
      agsbx_ui_note '尚未部署任何代理服務。執行 agsbx 進入互動式安裝，或直接傳入協議變數部署。'
    else
      printf 'Deployment: none (app-only state; no proxy deployment committed)\n'
    fi
  else
    agsbx_log_warn "meta/install.json is corrupted or unreadable; inspect with 'agsbx tx status'"
  fi

  if [ "$takeover_st" = 'pending_tx' ]; then
    agsbx_log_warn "unfinished transaction(s) detected in ${AGSBX_DIR_TX}; run 'agsbx tx recover' or open Doctor"
  elif [ "$takeover_st" = 'pending_sub' ]; then
    agsbx_log_warn "pending subscription state detected (${AGSBX_FILE_SUB_PENDING}); public entry remains closed; run 'agsbx tx recover'"
  fi
  return 0
}

# Print post-deploy summary honoring showlinks=auto|y|n; never fails or alters caller exit code (#24)
agsbx_summary_print_deploy_result() {
  local showlinks_policy="${1:-${AGSBX_DEFAULT_SHOWLINKS:-auto}}"
  local op_label="${2:-install}"
  local rc=0

  agsbx_summary_print_redacted "$op_label" || true
  if agsbx_ui_is_human && declare -F agsbx_diag_pqc_report_cores >/dev/null 2>&1; then
    printf '\n'
    agsbx_diag_pqc_report_cores || true
  fi
  if agsbx_summary_should_show_links "$showlinks_policy"; then
    printf '\n'
    _AGSBX_IN_DEPLOY_RESULT=1 agsbx_export_list_run basic || rc=$?
    if [ "$rc" -ne 0 ]; then
      agsbx_log_warn "unable to render node links after ${op_label} (rc=${rc}); deployment remains committed"
    fi
  else
    if agsbx_ui_is_human; then
      printf '\n'
      agsbx_ui_note "已依 showlinks=${showlinks_policy} 隱藏明文節點連結；可隨時執行 agsbx list 或 agsbx export 檢視。"
    else
      agsbx_log_info "node links hidden (showlinks=${showlinks_policy}); run 'agsbx list' or 'agsbx export' to view"
    fi
  fi

  if agsbx_ui_is_human; then
    local _el="${_AGSBX_DEPLOY_ELAPSED_SEC:-}"
    local _el_txt=''
    case "$_el" in
      ''|*[!0-9]*) _el_txt='' ;;
      *) _el_txt="（耗時 ${_el} 秒）" ;;
    esac
    printf '\n'
    if agsbx_tty_supports_color 1; then
      printf '  \033[1;32m✓ AirGoSBX 部署與本地啟動檢查通過%s；實際外網連通性請以客戶端實測為準。\033[0m\n' "$_el_txt"
    else
      printf '  ✓ AirGoSBX 部署與本地啟動檢查通過%s；實際外網連通性請以客戶端實測為準。\n' "$_el_txt"
    fi
    agsbx_ui_print_shortcuts 'deployed'
  fi
  return 0
}

# CLI entrypoint for `agsbx status` and non-TTY bare `agsbx` when deployed (strictly read-only, #24)
agsbx_diag_status_run() {
  local own_lock=0 lock_rc=0

  if ! agsbx_lock_is_held any; then
    agsbx_lock_acquire shared || lock_rc=$?
    if [ "$lock_rc" -ne 0 ]; then
      return "$lock_rc"
    fi
    own_lock=1
  fi

  agsbx_summary_print_redacted 'status' || true
  if declare -F agsbx_diag_stats_print >/dev/null 2>&1; then
    printf '\n'
    agsbx_diag_stats_print || true
  fi
  if declare -F agsbx_diag_pqc_report_cores >/dev/null 2>&1; then
    printf '\n'
    agsbx_diag_pqc_report_cores || true
  fi

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return 0
}

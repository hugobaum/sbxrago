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

# Print redacted operational summary (zero plaintext credentials, always returns 0; #24)
agsbx_summary_print_redacted() {
  local IFS=$' \t\n'
  local op_label="${1:-status}"
  local takeover_st='unknown' inst_rc=0 os_name arch init_be
  local last_tx='none' updated_at='none' protos='none' cores='' server_addr='unset' node_name='unset'
  local core active_st main_pid xray_ver='' sb_ver='' tuning_st='absent' app_st='absent'
  local port_line='' p pval insp_rc=0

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

  printf 'Airgosbx %s  [%s]  op=%s\n' "${AGSBX_VERSION:-v2.0.0 (261225.10)}" "$takeover_st" "$op_label"
  printf 'Host: os=%s arch=%s init=%s  |  App: %s (%s)  |  Sys-Tuning: %s\n' \
    "$os_name" "$arch" "$init_be" "$app_st" "${AGSBX_ACTIVE_RELEASE_ID:-source_tree}" "$tuning_st"

  agsbx_install_json_read SUM_INST >/dev/null 2>&1 || inst_rc=$?
  if [ "$inst_rc" -eq 0 ]; then
    _agsbx_kv_get_into SUM_INST 'last_tx_id' last_tx || last_tx='none'
    _agsbx_kv_get_into SUM_INST 'updated_at' updated_at || updated_at='none'
    printf 'Deployment: committed (last_tx_id=%s, updated_at=%s)\n' "$last_tx" "$updated_at"

    if agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY:?}" SUM_DEP 'deployment' 1 2>/dev/null; then
      _agsbx_kv_get_into SUM_DEP 'protocols' protos || protos='none'
      _agsbx_kv_get_into SUM_DEP 'cores' cores || cores=''
      _agsbx_kv_get_into SUM_DEP 'server_addr' server_addr || server_addr='unset'
      _agsbx_kv_get_into SUM_DEP 'node_name' node_name || node_name='unset'
      printf 'Config: protocols=[%s] cores=[%s] server=%s name=%s\n' \
        "$protos" "${cores:-none}" "$server_addr" "$node_name"
    fi

    if agsbx_kv_load "${AGSBX_FILE_STATE_PORTS:?}" SUM_PORTS 'ports' 1 2>/dev/null; then
      for p in $protos; do
        _agsbx_kv_get_into SUM_PORTS "port.${p}" pval || pval=''
        if [ -z "$pval" ] && [ "$p" = 'mieru' ]; then
          _agsbx_kv_get_into SUM_PORTS 'range.mieru' pval || pval=''
        fi
        if [ -n "$pval" ]; then
          port_line="${port_line}${port_line:+ }${p}=${pval}"
        fi
      done
      [ -n "$port_line" ] && printf 'Ports: %s\n' "$port_line"
    fi

    # Redacted P4 feature status (WARP / Secondary / Argo — never prints keys, tokens, or passwords)
    local warp_r=''
    _agsbx_kv_get_into SUM_DEP 'warp_rule' warp_r || warp_r=''
    if [ -n "$warp_r" ]; then
      printf 'WARP: rule=%s\n' "$warp_r"
    fi

    if [ -d "${AGSBX_DIR_SECONDARY:-}" ] && [ ! -L "${AGSBX_DIR_SECONDARY:-}" ]; then
      if [ -f "${AGSBX_DIR_SECONDARY}/index.kv" ] && [ ! -L "${AGSBX_DIR_SECONDARY}/index.kv" ]; then
        if agsbx_kv_load "${AGSBX_DIR_SECONDARY}/index.kv" SUM_SEC 'secondary_index' 1 2>/dev/null; then
          local sec_grps='' sec_br='no' sec_rc=0
          _agsbx_kv_get_into SUM_SEC 'groups' sec_grps || sec_grps=''
          _agsbx_kv_get_into SUM_SEC 'needs_singbox' sec_br || sec_br='no'
          printf 'Secondary: groups=[%s] singbox_bridge=%s\n' "$sec_grps" "$sec_br"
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
        printf 'Argo: mode=%s target=%s domain=%s\n' "$a_mode" "$a_tgt" "$a_dom"
      fi
    fi

    if [ -f "${AGSBX_FILE_CERT_ACTIVE:-}" ] && [ ! -L "${AGSBX_FILE_CERT_ACTIVE:-}" ]; then
      if agsbx_kv_load "${AGSBX_FILE_CERT_ACTIVE}" SUM_CERT 'cert_active' 1 2>/dev/null; then
        local c_gen='' c_src='' c_sni='' c_sha=''
        _agsbx_kv_get_into SUM_CERT 'generation' c_gen || c_gen='unknown'
        _agsbx_kv_get_into SUM_CERT 'source' c_src || c_src='unknown'
        _agsbx_kv_get_into SUM_CERT 'sni' c_sni || c_sni='unknown'
        _agsbx_kv_get_into SUM_CERT 'sha256' c_sha || c_sha=''
        printf 'Cert: gen=%s source=%s sni=%s sha256=%s\n' "$c_gen" "$c_src" "$c_sni" "${c_sha:0:12}"
      fi
    fi

    local dep_sub_en='no'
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
        printf 'Subscription: enabled=yes auth_mode=%s format=%s port=%s state=%s pending=%s clmi=%s\n' \
          "$s_auth" "$s_fmt" "$s_port" "$s_state" "$s_pend" "$s_clmi"
        if [ "$s_cons" = 'anomaly' ]; then
          agsbx_log_warn "subscription auth or consistency anomaly detected; public entry fail-closed (R3-05)"
        fi
        insp_rc=0
        agsbx_svc_inspect 'sub_httpd' SUM_SUB_SVC 2>/dev/null || insp_rc=$?
        if [ "$insp_rc" -eq 0 ]; then
          _agsbx_kv_get_into SUM_SUB_SVC 'active_state' active_st || active_st='unknown'
          _agsbx_kv_get_into SUM_SUB_SVC 'main_pid' main_pid || main_pid='0'
        else
          active_st='unknown'
          main_pid='0'
        fi
        printf 'Service [sub_httpd]: state=%s pid=%s\n' "$active_st" "$main_pid"
      else
        printf 'Subscription: enabled=yes state=corrupt\n'
        agsbx_log_warn "subscription config.kv is unreadable or corrupt; public entry fail-closed (R3-05)"
      fi
    elif [ "$dep_sub_en" = 'yes' ]; then
      printf 'Subscription: enabled=yes state=missing\n'
      agsbx_log_warn "subscription is enabled in deployment.kv but sub/config.kv is missing (R3-05)"
    fi

    local exp_jh_st='absent' exp_clmi_st='absent'
    [ -f "${AGSBX_DIR_EXPORT:-}/jh.txt" ] && [ ! -L "${AGSBX_DIR_EXPORT:-}/jh.txt" ] && exp_jh_st='present'
    [ -f "${AGSBX_DIR_EXPORT:-}/clmi.yaml" ] && [ ! -L "${AGSBX_DIR_EXPORT:-}/clmi.yaml" ] && exp_clmi_st='present'
    printf 'Exports: jh.txt=%s clmi.yaml=%s\n' "$exp_jh_st" "$exp_clmi_st"

    if [ -f "${AGSBX_FILE_STATE_FIREWALL:-}" ] && [ ! -L "${AGSBX_FILE_STATE_FIREWALL:-}" ]; then
      if agsbx_kv_load "${AGSBX_FILE_STATE_FIREWALL}" SUM_FW 'firewall' 1 2>/dev/null; then
        local fw_hm='' fw_sr='' fw_xr='' fw_us=''
        _agsbx_kv_get_into SUM_FW 'hop.managed' fw_hm || fw_hm='no'
        _agsbx_kv_get_into SUM_FW 'hop.shypt.range' fw_sr || fw_sr=''
        _agsbx_kv_get_into SUM_FW 'hop.xhypt.range' fw_xr || fw_xr=''
        _agsbx_kv_get_into SUM_FW 'ufw.slots' fw_us || fw_us=''
        printf 'Firewall: hop_managed=%s%s%s%s\n' \
          "$fw_hm" \
          "${fw_sr:+ shypt=${fw_sr}}" \
          "${fw_xr:+ xhypt=${fw_xr}}" \
          "${fw_us:+ ufw=[${fw_us}]}"
      fi
    fi

    if declare -F agsbx_ip_policy_read_active_mode >/dev/null 2>&1; then
      local ip_m='' ip_rc=0
      ip_m=$(agsbx_ip_policy_read_active_mode 2>/dev/null) || ip_rc=$?
      if [ "$ip_rc" -eq 0 ] && [ -n "$ip_m" ]; then
        printf 'IP-Policy: mode=%s (dedicated restore: agsbx restore-ip)\n' "$ip_m"
      elif [ "$ip_rc" -eq 2 ]; then
        agsbx_log_warn "IP policy state incomplete/corrupt under ${AGSBX_DIR_IP_POLICY}; run 'agsbx restore-ip'"
      fi
    fi

    if [ -n "$cores" ]; then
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
          printf 'Service [%s]: state=%s pid=%s version=%s\n' "$core" "$active_st" "$main_pid" "$xray_ver"
        elif [ "$core" = 'singbox' ] && [ -x "${AGSBX_DIR_BIN:-}/sing-box" ] && [ ! -L "${AGSBX_DIR_BIN:-}/sing-box" ]; then
          sb_ver=$(agsbx_core_singbox_binary_version "${AGSBX_DIR_BIN}/sing-box" 2>/dev/null) || sb_ver='unknown'
          printf 'Service [%s]: state=%s pid=%s version=%s\n' "$core" "$active_st" "$main_pid" "$sb_ver"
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
          printf 'Service [%s]: daemon=%s pid=%s proxy_rpc=%s version=%s\n' "$core" "$active_st" "$main_pid" "$mita_rpc" "$mita_ver"
          if [ "$active_st" = 'active' ] && [ "$mita_rpc" = 'UNKNOWN' ]; then
            agsbx_log_warn "Mita daemon is active but proxy RPC status is UNKNOWN (R3-23); do not assume running or IDLE"
          fi
        elif [ "$core" = 'cloudflared' ] && [ -x "${AGSBX_DIR_BIN:-}/cloudflared" ] && [ ! -L "${AGSBX_DIR_BIN:-}/cloudflared" ]; then
          local cf_ver=''
          cf_ver=$(agsbx_argo_binary_version "${AGSBX_DIR_BIN}/cloudflared" 2>/dev/null) || cf_ver='unknown'
          printf 'Service [%s]: state=%s pid=%s version=%s\n' "$core" "$active_st" "$main_pid" "$cf_ver"
        else
          printf 'Service [%s]: state=%s pid=%s\n' "$core" "$active_st" "$main_pid"
        fi
      done
    fi
  elif [ "$inst_rc" -eq 1 ]; then
    printf 'Deployment: none (app-only state; no proxy deployment committed)\n'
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
  if agsbx_summary_should_show_links "$showlinks_policy"; then
    printf '\n'
    agsbx_export_list_run basic || rc=$?
    if [ "$rc" -ne 0 ]; then
      agsbx_log_warn "unable to render node links after ${op_label} (rc=${rc}); deployment remains committed"
    fi
  else
    agsbx_log_info "node links hidden (showlinks=${showlinks_policy}); run 'agsbx list' or 'agsbx export' to view"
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

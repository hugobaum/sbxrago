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

  printf 'Airgosbx %s  [%s]  op=%s\n' "${AGSBX_VERSION:-v2.0.0 (261219)}" "$takeover_st" "$op_label"
  printf 'Host: os=%s arch=%s init=%s  |  App: %s (%s)  |  Sys-Tuning: %s\n' \
    "$os_name" "$arch" "$init_be" "$app_st" "${AGSBX_ACTIVE_RELEASE_ID:-source_tree}" "$tuning_st"

  agsbx_install_json_read SUM_INST >/dev/null 2>&1 || inst_rc=$?
  if [ "$inst_rc" -eq 0 ]; then
    last_tx=$(agsbx_kv_get SUM_INST 'last_tx_id' 2>/dev/null) || last_tx='none'
    updated_at=$(agsbx_kv_get SUM_INST 'updated_at' 2>/dev/null) || updated_at='none'
    printf 'Deployment: committed (last_tx_id=%s, updated_at=%s)\n' "$last_tx" "$updated_at"

    if agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY:?}" SUM_DEP 'deployment' 1 2>/dev/null; then
      protos=$(agsbx_kv_get SUM_DEP 'protocols' 2>/dev/null) || protos='none'
      cores=$(agsbx_kv_get SUM_DEP 'cores' 2>/dev/null) || cores=''
      server_addr=$(agsbx_kv_get SUM_DEP 'server_addr' 2>/dev/null) || server_addr='unset'
      node_name=$(agsbx_kv_get SUM_DEP 'node_name' 2>/dev/null) || node_name='unset'
      printf 'Config: protocols=[%s] cores=[%s] server=%s name=%s\n' \
        "$protos" "${cores:-none}" "$server_addr" "$node_name"
    fi

    if agsbx_kv_load "${AGSBX_FILE_STATE_PORTS:?}" SUM_PORTS 'ports' 1 2>/dev/null; then
      for p in $protos; do
        pval=$(agsbx_kv_get SUM_PORTS "port.${p}" 2>/dev/null) || pval=''
        if [ -n "$pval" ]; then
          port_line="${port_line}${port_line:+ }${p}=${pval}"
        fi
      done
      [ -n "$port_line" ] && printf 'Ports: %s\n' "$port_line"
    fi

    if [ -f "${AGSBX_FILE_CERT_ACTIVE:-}" ] && [ ! -L "${AGSBX_FILE_CERT_ACTIVE:-}" ]; then
      if agsbx_kv_load "${AGSBX_FILE_CERT_ACTIVE}" SUM_CERT 'cert_active' 1 2>/dev/null; then
        local c_gen c_src c_sni c_sha
        c_gen=$(agsbx_kv_get SUM_CERT 'generation' 2>/dev/null) || c_gen='unknown'
        c_src=$(agsbx_kv_get SUM_CERT 'source' 2>/dev/null) || c_src='unknown'
        c_sni=$(agsbx_kv_get SUM_CERT 'sni' 2>/dev/null) || c_sni='unknown'
        c_sha=$(agsbx_kv_get SUM_CERT 'sha256' 2>/dev/null) || c_sha=''
        printf 'Cert: gen=%s source=%s sni=%s sha256=%s\n' "$c_gen" "$c_src" "$c_sni" "${c_sha:0:12}"
      fi
    fi

    if [ -f "${AGSBX_FILE_STATE_FIREWALL:-}" ] && [ ! -L "${AGSBX_FILE_STATE_FIREWALL:-}" ]; then
      if agsbx_kv_load "${AGSBX_FILE_STATE_FIREWALL}" SUM_FW 'firewall' 1 2>/dev/null; then
        local fw_hm fw_sr fw_xr fw_us
        fw_hm=$(agsbx_kv_get SUM_FW 'hop.managed' 2>/dev/null) || fw_hm='no'
        fw_sr=$(agsbx_kv_get SUM_FW 'hop.shypt.range' 2>/dev/null) || fw_sr=''
        fw_xr=$(agsbx_kv_get SUM_FW 'hop.xhypt.range' 2>/dev/null) || fw_xr=''
        fw_us=$(agsbx_kv_get SUM_FW 'ufw.slots' 2>/dev/null) || fw_us=''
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
          active_st=$(agsbx_kv_get SUM_SVC 'active_state' 2>/dev/null) || active_st='unknown'
          main_pid=$(agsbx_kv_get SUM_SVC 'main_pid' 2>/dev/null) || main_pid='0'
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

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return 0
}

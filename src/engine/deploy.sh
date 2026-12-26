# Airgosbx dev2 — L5 Transactional Deployment Engine & Service Control (P5/S5.1: 19 Protocols, 5 Cores/Daemons, Secondary, WARP, Argo, Certs, Subscription 4-Step Machine, Host Policies)
# Orchestrates Stage 0-6 via src/engine/transaction.sh, core registry hooks (xray, singbox, caddy, mita),
# domain services (secrets, certs, secondary, warp, argo, subscription), supply_chain.sh, port_plan.sh,
# firewall.sh, ip_policy.sh, tuning.sh, export/links.sh, and export/summary.sh.
# Fails closed (exit 6) for features scheduled past S5.1 (cert=interactive -> S5.4 TUI).

[ -n "${_AGSBX_MOD_ENGINE_DEPLOY_LOADED:-}" ] && return 0
_AGSBX_MOD_ENGINE_DEPLOY_LOADED=1

# --- 1. Internal Helpers: Scope, Host IP Detection, Ownership, Cleanup & Concurrency Guards ---

# Validate P4 supported feature boundary BEFORE acquiring lock or touching host (fail closed exit 6)
_agsbx_deploy_check_p4_scope() {
  local IFS=$' \t\n'
  local protos cores p core sub_en
  local unsupported_protos='' unsupported_cores='' needs_shared_tls='no'
  local cert_mode='auto'

  _agsbx_kv_get_into SPEC 'protocols' protos || protos=''
  _agsbx_kv_get_into SPEC 'cores' cores || cores=''
  if [ -z "$protos" ] || [ -z "$cores" ]; then
    agsbx_log_err "deployment SPEC is empty or not normalized"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  for p in $protos; do
    case "$p" in
      vlpt|xhpt|xhypt|vxpt|vwpt|xvcdnpt|xvargopt|xdns|xicmp|xdrive|\
      shypt|tupt|anpt|arpt|sspt|vmpt|sopt|naive|mieru)
        if [ "$(agsbx_proto_field "$p" tls_mode 2>/dev/null)" = 'shared_tls' ]; then
          needs_shared_tls='yes'
        fi
        ;;
      *)
        unsupported_protos="${unsupported_protos}${unsupported_protos:+ }${p}"
        ;;
    esac
  done
  if [ -n "$unsupported_protos" ]; then
    agsbx_log_err "unsupported protocol(s): [${unsupported_protos}]"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  for core in $cores; do
    case "$core" in
      xray|singbox|caddy|mita)
        if ! agsbx_core_verify_hooks_loaded "$core" >/dev/null 2>&1; then
          agsbx_log_err "required core hooks for '${core}' are not loaded"
          return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
        fi
        ;;
      cloudflared)
        if ! declare -F agsbx_argo_health >/dev/null 2>&1; then
          agsbx_log_err "Argo domain module is not loaded for cloudflared"
          return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
        fi
        ;;
      *)
        unsupported_cores="${unsupported_cores}${unsupported_cores:+ }${core}"
        ;;
    esac
  done
  if [ -n "$unsupported_cores" ]; then
    agsbx_log_err "core provider(s) [${unsupported_cores}] are scheduled for P5"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  _agsbx_kv_get_into SPEC 'sub.enabled' sub_en || sub_en='no'
  if [ "$sub_en" = 'yes' ]; then
    needs_shared_tls='yes'
    if ! declare -F agsbx_sub_resolve_plan >/dev/null 2>&1 \
      || ! declare -F agsbx_sub_assets_boot_helper >/dev/null 2>&1; then
      agsbx_log_err "HTTPS subscription domain modules are not loaded"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    fi
  fi

  if [ "$needs_shared_tls" = 'yes' ]; then
    _agsbx_kv_get_into SPEC 'cert.mode' cert_mode || cert_mode='auto'
    if [ "$cert_mode" = 'interactive' ]; then
      agsbx_log_err "certificate mode 'interactive' is scheduled for P5/S5.4 TUI"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    fi
  fi
  return 0
}

# Remove an uncommitted immutable cert generation directory created during an aborted Stage 2..5 tx
_agsbx_deploy_cleanup_uncommitted_cert_gen() {
  local gen_dir="${1:-}"
  [ -n "$gen_dir" ] || return 0
  if agsbx_fs_is_safe_abs_path "$gen_dir" && [ -d "$gen_dir" ] && [ ! -L "$gen_dir" ]; then
    agsbx_fs_safe_remove_file "${gen_dir}/cert.pem" || true
    agsbx_fs_safe_remove_file "${gen_dir}/private.key" || true
    agsbx_fs_safe_remove_file "${gen_dir}/meta.kv" || true
    agsbx_fs_safe_rmdir_empty "$gen_dir" || true
  fi
  return 0
}

# Unified abort helper: aborts tx, cleans uncommitted cert generation, releases lock if owned
_agsbx_deploy_fail_abort() {
  local reason="${1:-deploy_failed}"
  local desired_rc="${2:-1}"
  local we_lock="${3:-no}"
  local created_gen_dir="${4:-}"
  local out_rc="$desired_rc"

  agsbx_tx_abort "$reason" "$desired_rc" || out_rc=$?
  _agsbx_deploy_cleanup_uncommitted_cert_gen "$created_gen_dir"
  [ "$we_lock" = 'yes' ] && agsbx_lock_release
  return "$out_rc"
}

# Build space-separated "pid:provider" map for live Airgosbx-managed services (enables same-port rep)
_agsbx_deploy_build_managed_map() {
  local comp map='' insp_rc active_st managed_st main_pid

  for comp in xray singbox caddy cloudflared sub_httpd mita; do
    insp_rc=0
    agsbx_svc_inspect "$comp" DEPLOY_MAP_SVC 2>/dev/null || insp_rc=$?
    [ "$insp_rc" -eq 0 ] || continue
    _agsbx_kv_get_into DEPLOY_MAP_SVC 'managed' managed_st || managed_st='unknown'
    _agsbx_kv_get_into DEPLOY_MAP_SVC 'active_state' active_st || active_st='unknown'
    _agsbx_kv_get_into DEPLOY_MAP_SVC 'main_pid' main_pid || main_pid='0'
    if [ "$comp" = 'mita' ]; then
      if declare -F agsbx_core_mita_is_managed >/dev/null 2>&1 && agsbx_core_mita_is_managed \
        && [ "$active_st" = 'active' ] && agsbx_proc_valid_pid "$main_pid" && agsbx_proc_is_alive "$main_pid"; then
        map="${map}${map:+ }${main_pid}:mita"
      fi
    elif [ "$managed_st" = 'yes' ] && [ "$active_st" = 'active' ] \
      && agsbx_proc_valid_pid "$main_pid" && agsbx_proc_is_alive "$main_pid"; then
      map="${map}${map:+ }${main_pid}:${comp}"
    fi
  done
  printf '%s\n' "$map"
  return 0
}

# Offline-safe local routing & IPv6 capability probe (zero network packets sent)
_agsbx_deploy_detect_host_ips() {
  local out_ns="${1:-DEPLOY_NET}"
  local proc_root="${AGSBX_SYS_PROC_ROOT:-/proc}"
  local override="${AGSBX_SERVER_HOST:-}"
  local v4='' v6='' has_v6='no' tok route_out

  agsbx_kv_clear "$out_ns" || return 1

  if [ -r "${proc_root}/net/if_inet6" ] && [ -s "${proc_root}/net/if_inet6" ]; then
    has_v6='yes'
  fi

  if [ -n "$override" ]; then
    if ! agsbx_valid_host_or_ip "$override"; then
      agsbx_log_err "invalid AGSBX_SERVER_HOST override: ${override}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    agsbx_kv_set "$out_ns" 'override' "$override" || return 1
    if agsbx_valid_ipv4 "$override"; then
      v4="$override"
    elif agsbx_valid_ipv6 "$override"; then
      v6="$override"
      has_v6='yes'
    fi
  fi

  if [ -z "$v4" ] && command -v ip >/dev/null 2>&1; then
    route_out=$(LC_ALL=C ip -4 route get 1.1.1.1 2>/dev/null) || route_out=''
    if [ -n "$route_out" ]; then
      tok=$(printf '%s\n' "$route_out" | LC_ALL=C awk '{
        for (i = 1; i <= NF; i++) {
          if ($i == "src" && (i + 1) <= NF) { print $(i + 1); exit }
        }
      }')
      if [ -n "$tok" ] && [ "$tok" != '127.0.0.1' ] && agsbx_valid_ipv4 "$tok"; then
        v4="$tok"
      fi
    fi
  fi

  if [ -z "$v6" ] && [ "$has_v6" = 'yes' ] && command -v ip >/dev/null 2>&1; then
    route_out=$(LC_ALL=C ip -6 route get 2606:4700:4700::1111 2>/dev/null) || route_out=''
    if [ -n "$route_out" ]; then
      tok=$(printf '%s\n' "$route_out" | LC_ALL=C awk '{
        for (i = 1; i <= NF; i++) {
          if ($i == "src" && (i + 1) <= NF) { print $(i + 1); exit }
        }
      }')
      if [ -n "$tok" ] && [ "$tok" != '::1' ] && agsbx_valid_ipv6 "$tok"; then
        v6="$tok"
      fi
    fi
  fi

  agsbx_kv_set "$out_ns" 'has_ipv6' "$has_v6" || return 1
  agsbx_kv_set "$out_ns" 'ipv4' "$v4" || return 1
  agsbx_kv_set "$out_ns" 'ipv6' "$v6" || return 1
  return 0
}

# Verify $AGSBX_ROOT ownership before creating or touching any files (R3-08)
_agsbx_deploy_check_root_ownership() {
  local root="${AGSBX_ROOT:?}"

  if [ -L "$root" ] || { [ -e "$root" ] && [ ! -d "$root" ]; }; then
    agsbx_log_err "refusing unsafe root path (symlink or non-directory): ${root}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ -d "$root" ]; then
    if [ ! -e "${AGSBX_FILE_APP_CURRENT}" ] \
      && [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ] \
      && [ ! -d "${AGSBX_DIR_SYS_TUNING}" ] \
      && [ ! -d "${AGSBX_DIR_TX}" ]; then
      if [ -n "$(ls -A -- "$root" 2>/dev/null)" ]; then
        agsbx_log_err "refusing to take over unmanaged non-empty directory: ${root} (R3-08)"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
    fi
  fi
  return 0
}

# Pre-write file type & service-slot ownership gate across active cores (R3-24)
_agsbx_deploy_check_prewrite_types() {
  local IFS=$' \t\n'
  local cores="${1:-}"
  local target core unit_rc=0 p

  for target in \
    "${AGSBX_DIR_SECRETS}/uuid" \
    "${AGSBX_DIR_SECRETS}/obfs_pass" \
    "${AGSBX_DIR_SECRETS}/ss2022.kv" \
    "${AGSBX_DIR_SECRETS}/socks.kv" \
    "${AGSBX_DIR_SECRETS}/reality-xray.kv" \
    "${AGSBX_DIR_SECRETS}/reality-singbox.kv" \
    "${AGSBX_DIR_SECRETS}/vlessenc-xray.kv" \
    "${AGSBX_FILE_SECRET_WARP}" \
    "${AGSBX_FILE_SECRET_NAIVE}" \
    "${AGSBX_FILE_SECRET_NAIVE_SIDECAR}" \
    "${AGSBX_FILE_SECRET_MIERU}" \
    "${AGSBX_FILE_SECRET_ARGO_TOKEN}" \
    "${AGSBX_FILE_SECRET_SUB_PASS}" \
    "${AGSBX_FILE_SECRET_SEC_BRIDGES}" \
    "${AGSBX_FILE_CERT_ACTIVE}" \
    "${AGSBX_FILE_CERT_EXTERNAL_KV}" \
    "${AGSBX_FILE_STATE_PORTS}" \
    "${AGSBX_FILE_STATE_DEPLOY}" \
    "${AGSBX_FILE_STATE_PATHS}" \
    "${AGSBX_FILE_STATE_FIREWALL}" \
    "${AGSBX_FILE_STATE_MITA}" \
    "${AGSBX_FILE_STATE_ARGO}" \
    "${AGSBX_FILE_SUB_CONFIG}" \
    "${AGSBX_FILE_SUB_PENDING}" \
    "${AGSBX_FILE_SUB_HTTPD}" \
    "${AGSBX_FILE_SUB_GATEWAY}" \
    "${AGSBX_FILE_SUB_START}" \
    "${AGSBX_FILE_VERSION_KV}" \
    "${AGSBX_DIR_EXPORT}/jh.txt" \
    "${AGSBX_DIR_EXPORT}/clmi.yaml" \
    "${AGSBX_DIR_EXPORT}/xdns-client.json" \
    "${AGSBX_DIR_EXPORT}/xicmp-client.json" \
    "${AGSBX_DIR_EXPORT}/xdrive-client.json"; do
    if [ -L "$target" ] || [ -d "$target" ]; then
      agsbx_log_err "pre-write type gate failed (symlink or directory at target): ${target} (R3-24)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  done

  for target in "${AGSBX_DIR_IP_POLICY}" "${AGSBX_DIR_PIDS}" "${AGSBX_DIR_SECRETS}/xray-profiles" \
    "${AGSBX_DIR_SECONDARY}" "${AGSBX_DIR_MITA_PKG_CACHE}" "${AGSBX_DIR_CERT_CADDY}" \
    "${AGSBX_DIR_SUB}" "${AGSBX_DIR_SUB_PLAIN}"; do
    if [ -L "$target" ] || { [ -e "$target" ] && [ ! -d "$target" ]; }; then
      agsbx_log_err "pre-write type gate failed: ${target} must be a directory (R3-24)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  done

  for p in vlpt xhpt xhypt vxpt vwpt vmpt xvcdnpt xvargopt; do
    target="${AGSBX_DIR_SECRETS}/xray-profiles/${p}.kv"
    if [ -L "$target" ] || [ -d "$target" ]; then
      agsbx_log_err "pre-write type gate failed: ${target} (R3-24)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  done

  for core in $cores; do
    case "$core" in
      xray)
        for target in "${AGSBX_DIR_BIN}/xray" "${AGSBX_DIR_CONFIG}/xray.json"; do
          if [ -L "$target" ] || [ -d "$target" ]; then
            agsbx_log_err "pre-write type gate failed: ${target} (R3-24)"
            return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
          fi
        done
        ;;
      singbox)
        for target in "${AGSBX_DIR_BIN}/sing-box" "${AGSBX_DIR_CONFIG}/sing-box.json"; do
          if [ -L "$target" ] || [ -d "$target" ]; then
            agsbx_log_err "pre-write type gate failed: ${target} (R3-24)"
            return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
          fi
        done
        ;;
      caddy)
        for target in "${AGSBX_DIR_BIN}/caddy" "${AGSBX_DIR_CONFIG}/Caddyfile"; do
          if [ -L "$target" ] || [ -d "$target" ]; then
            agsbx_log_err "pre-write type gate failed: ${target} (R3-24)"
            return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
          fi
        done
        ;;
      mita)
        target="${AGSBX_DIR_CONFIG}/mita.json"
        if [ -L "$target" ] || [ -d "$target" ]; then
          agsbx_log_err "pre-write type gate failed: ${target} (R3-24)"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        fi
        continue
        ;;
      cloudflared)
        target="${AGSBX_DIR_BIN}/cloudflared"
        if [ -L "$target" ] || [ -d "$target" ]; then
          agsbx_log_err "pre-write type gate failed: ${target} (R3-24)"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        fi
        ;;
    esac
    unit_rc=0
    agsbx_svc_unit_is_managed "$core" || unit_rc=$?
    if [ "$unit_rc" -eq "${AGSBX_TRI_FOREIGN:-3}" ]; then
      agsbx_log_err "refusing to overwrite foreign service unit for ${core}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    elif [ "$unit_rc" -eq "${AGSBX_TRI_ERR:-2}" ]; then
      agsbx_log_err "cannot verify service unit ownership for ${core}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  done
  return 0
}

# Verify TUI concurrency tokens UNDER exclusive lock before starting transaction (Boundary #6)
_agsbx_deploy_check_concurrency_tokens() {
  local exp_rel="${AGSBX_EXPECTED_RELEASE_ID:-}"
  local exp_tx="${AGSBX_EXPECTED_LAST_TX_ID:-}"
  local cur_rel='source_tree' cur_tx='none' inst_rc=0

  if [ -n "$exp_rel" ]; then
    if [ -f "${AGSBX_FILE_APP_CURRENT}" ] && [ ! -L "${AGSBX_FILE_APP_CURRENT}" ]; then
      if agsbx_kv_load "${AGSBX_FILE_APP_CURRENT}" DEPLOY_CONC_APP 'app_current' 1 2>/dev/null; then
        _agsbx_kv_get_into DEPLOY_CONC_APP 'release_id' cur_rel || cur_rel='unknown'
      else
        cur_rel='corrupt'
      fi
    fi
    if [ "$cur_rel" != "$exp_rel" ]; then
      agsbx_log_err "stale confirmation rejected: app release changed (${exp_rel} -> ${cur_rel}); refresh preview"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi

  if [ -n "$exp_tx" ]; then
    agsbx_install_json_read DEPLOY_CONC_INST >/dev/null 2>&1 || inst_rc=$?
    if [ "$inst_rc" -eq 0 ]; then
      _agsbx_kv_get_into DEPLOY_CONC_INST 'last_tx_id' cur_tx || cur_tx='unknown'
    elif [ "$inst_rc" -eq 1 ]; then
      cur_tx='none'
    else
      cur_tx='corrupt'
    fi
    if [ "$cur_tx" != "$exp_tx" ]; then
      agsbx_log_err "stale confirmation rejected: deployment state changed (last_tx_id ${exp_tx} -> ${cur_tx}); refresh preview"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi
  return 0
}

# Load prior committed ports into PREV namespace for port_plan.sh (read-only)
_agsbx_deploy_load_prev_ports() {
  local p pval
  agsbx_kv_clear PREV || return 1
  agsbx_kv_set PREV 'prev.caddy_preserved' 'no' || return 1

  if [ -f "${AGSBX_FILE_STATE_PORTS}" ] && [ ! -L "${AGSBX_FILE_STATE_PORTS}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_STATE_PORTS}" DEPLOY_PREV_PORTS 'ports' 1 2>/dev/null; then
      for p in $AGSBX_PROTO_ALL; do
        pval=$(agsbx_kv_get DEPLOY_PREV_PORTS "port.${p}" 2>/dev/null) || pval=''
        if [ -n "$pval" ]; then
          agsbx_kv_set PREV "prev.port.${p}" "$pval" || return 1
        fi
      done
      for p in sub_proxy sub_backend; do
        pval=$(agsbx_kv_get DEPLOY_PREV_PORTS "port.${p}" 2>/dev/null) || pval=''
        if [ -n "$pval" ]; then
          agsbx_kv_set PREV "prev.port.${p}" "$pval" || return 1
        fi
      done
    fi
  fi
  return 0
}

_agsbx_deploy_abort_if_signaled() {
  local we_lock="${1:-no}"
  local created_gen_dir="${2:-}"
  local sig_rc=0
  if agsbx_tx_signal_caught >/dev/null; then
    _agsbx_deploy_fail_abort 'signal_interrupted' 130 "$we_lock" "$created_gen_dir" || sig_rc=$?
    return "$sig_rc"
  fi
  return 0
}

# --- 2. Read-Only Preview Helper (shared by TUI Section 4 without holding exclusive lock) ---

agsbx_engine_deploy_preview_text() {
  local IFS=$' \t\n'
  local op="${1:-install}"
  local managed_map='' plan_rc=0 cores='' protos='' p prev_p next_p line scope_rc=0
  local need_tls='no' rport='none' cert_rc=0

  _agsbx_deploy_check_p4_scope || scope_rc=$?
  if [ "$scope_rc" -ne 0 ]; then
    printf 'P5/S5.1 範圍提示：支援全部 19 協議、HTTPS 訂閱、Caddy/Mita、WARP、Argo、二級代理與憑證管理（互動憑證於 S5.4 TUI 接齊）。\n'
    return "$scope_rc"
  fi

  managed_map=$(_agsbx_deploy_build_managed_map)
  agsbx_sys_collect_host_facts "$managed_map" || return 1
  if [ "$op" = 'rep' ]; then
    _agsbx_deploy_load_prev_ports || return 1
  else
    agsbx_kv_clear PREV || return 1
  fi

  _agsbx_kv_get_into SPEC 'protocols' protos || protos=''
  _agsbx_kv_get_into SPEC 'cores' cores || cores=''
  for p in $protos; do
    if [ "$(agsbx_proto_field "$p" tls_mode 2>/dev/null)" = 'shared_tls' ]; then
      need_tls='yes'
      break
    fi
  done
  if [ "$(agsbx_kv_get SPEC 'sub.enabled' 2>/dev/null)" = 'yes' ]; then
    need_tls='yes'
  fi
  if [ "$need_tls" = 'yes' ]; then
    agsbx_cert_decide_final_source "$op" "${AGSBX_DIR_CERTS}" DEPLOY_PREV_CERT || cert_rc=$?
    if [ "$cert_rc" -ne 0 ]; then
      return "$cert_rc"
    fi
    _agsbx_kv_get_into DEPLOY_PREV_CERT 'renewal_port' rport || rport='none'
  fi

  agsbx_port_plan_compute "$rport" || plan_rc=$?
  if agsbx_ui_is_human; then
    agsbx_ui_kv_row '操作類型：' "$op" 14 '1'
    agsbx_ui_kv_row '目標協議：' "${protos:-無}" 14 '36'
    agsbx_ui_kv_row '推導核心：' "${cores:-無}" 14 '32'
  else
    printf '操作類型: %s  |  目標協議: %s  |  推導核心: %s\n' "$op" "${protos:-none}" "${cores:-none}"
  fi

  if [ "$plan_rc" -eq 0 ]; then
    for p in $protos; do
      next_p=$(agsbx_kv_get PLAN "port.${p}" 2>/dev/null) || next_p=''
      [ -n "$next_p" ] || [ "$p" != 'mieru' ] || next_p=$(agsbx_kv_get PLAN 'range.mieru' 2>/dev/null) || next_p=''
      prev_p=$(agsbx_kv_get PREV "prev.port.${p}" 2>/dev/null) || prev_p=''
      if agsbx_ui_is_human; then
        if [ -z "$next_p" ]; then
          agsbx_ui_kv_row "${p}：" '無公網監聽' 14 '2'
        elif [ "$op" = 'rep' ] && [ -n "$prev_p" ]; then
          agsbx_ui_kv_row "${p}：" "${prev_p} -> ${next_p}" 14 '33'
        else
          agsbx_ui_kv_row "${p}：" "$next_p" 14 '33'
        fi
      else
        if [ -z "$next_p" ]; then
          printf '埠規劃 (%s): 無公網監聽\n' "$p"
        elif [ "$op" = 'rep' ] && [ -n "$prev_p" ]; then
          printf '埠規劃 (%s): %s -> %s\n' "$p" "$prev_p" "$next_p"
        else
          printf '埠規劃 (%s): %s\n' "$p" "$next_p"
        fi
      fi
    done
    if [ "$(agsbx_kv_get SPEC 'sub.enabled' 2>/dev/null)" = 'yes' ]; then
      if agsbx_ui_is_human; then
        agsbx_ui_kv_row 'sub_proxy：' "$(agsbx_kv_get PLAN 'port.sub_proxy' 2>/dev/null || printf 'unset')  (回源 127.0.0.1:$(agsbx_kv_get PLAN 'port.sub_backend' 2>/dev/null || printf 'unset'))" 14 '36'
      else
        printf '埠規劃 (sub_proxy): %s  |  回源 (sub_backend): 127.0.0.1:%s\n' \
          "$(agsbx_kv_get PLAN 'port.sub_proxy' 2>/dev/null || printf 'unset')" \
          "$(agsbx_kv_get PLAN 'port.sub_backend' 2>/dev/null || printf 'unset')"
      fi
    fi
    return 0
  fi

  if agsbx_ui_is_human; then
    agsbx_ui_err_line '埠規劃衝突（尚未改動主機）：'
  else
    printf '埠規劃衝突（尚未改動主機）：\n'
  fi
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    if agsbx_ui_is_human; then
      agsbx_ui_warn_line "$line"
    else
      printf '  - %s\n' "$line"
    fi
  done <<EOF_PREV_CONF
$AGSBX_PLAN_CONFLICTS
EOF_PREV_CONF
  return "$plan_rc"
}

# --- 3. Stage 0-6 Transactional Deploy (`install` / `rep`) ---

agsbx_engine_deploy_run() {
  local IFS=$' \t\n'
  local op="${1:-install}"
  local _deploy_t0="${SECONDS:-0}"
  local we_acquired_lock='no'
  local rc=0 lock_rc=0 takeover_st='' be=''
  local managed_map='' plan_rc=0 line p core resolved idx=1
  local server_addr='' server_v4='' server_v6='' has_v6='no' has_v4='yes' node_name=''
  local spec_name='' spec_uuid='' spec_reym='' spec_obfs='' ipv_act='keep' ipv_val=''
  local showlinks_policy='auto' systune_policy='off' protos='' cores=''
  local cdnym_val='' xdns_dom='' xdns_res='' xdrv_svc=''
  local xdrv_dir='' xdrv_cdir='' xdrv_auth='' xhy_cc='' xhy_up='' xhy_down=''
  local warp_rule='' has_secondary='no' argo_enabled='no' argo_mode='' argo_target='' argo_domain=''
  local argo_origin_core='' argo_origin_port='' argo_token=''
  local naive_domain='' naive_site='' naive_email='' naive_build_req='dl' naive_build_explicit='no'
  local mieru_proto='TCP' mieru_mtu='1400' mieru_mux='MULTIPLEXING_LOW' mieru_hs='HANDSHAKE_STANDARD'
  local mieru_unlock='false' mieru_hint='false' mieru_idle='' mieru_port='' mieru_range='' mieru_ufw_rule=''
  local need_xray='no' need_singbox='no' need_caddy='no' need_mita='no' need_argo='no'
  local retire_xray='no' retire_singbox='no' retire_caddy='no' retire_mita='no' retire_argo='no'
  local caddy_preserved='no'
  local need_uuid='no' need_re_xr='no' need_re_sb='no' need_vlessenc='no'
  local need_obfs='no' need_ss='no' need_socks='no' need_tpaths='no' need_tls='no'
  local has_xdns='no' has_xicmp='no' has_xdrive='no' has_sub_uri='no'
  local xr_prof_list='' min_xr_ver="${AGSBX_XRAY_MIN_VERSION:-26.3.27}"
  local need_install_xr='no' cand_xray_bin='' xray_ver=''
  local need_install_sb='no' cand_sb_bin='' sb_ver=''
  local need_install_caddy='no' cand_caddy_bin=''
  local need_install_mita='no' cand_mita_pkg='' mita_ver='' mita_pkg_fmt=''
  local need_install_cf='no' cand_cf_bin='' cf_ver=''
  local sc_rc=0 ver_rc=0
  local stage_sec='' stage_sec_state='' stage_tpaths='' stage_cert_active='' stage_ext_src='' stage_xdrive_json=''
  local sec_xr_bridge='no' sec_mita_bridge='no' sec_naive_sidecar='no' sec_any_bridge='no'
  local sec_groups='' old_sec_groups=''
  local created_cert_gen_dir='' created_gen_id=''
  local cert_source='' cert_rport='none' cert_need_cron='no' cert_class_b='no' cert_deferred_caddy='no'
  local cert_ext_c='' cert_ext_k='' cert_sni='' cert_sha='' cert_path='' key_path=''
  local cert_cur_gen='' cert_prev_gen='' cert_rc=0 classb_dummy_dir=''
  local xr_render='' xr_validate='' xr_health=''
  local sb_render='' sb_validate='' sb_health=''
  local caddy_render='' caddy_validate='' caddy_health=''
  local mita_render='' mita_validate='' mita_health=''
  local unit_xr_path='' unit_sb_path='' unit_caddy_path='' unit_argo_path=''
  local prev_xr_active='not-found' prev_sb_active='not-found' prev_caddy_active='not-found' prev_argo_active='not-found'
  local xr_svc_act='start' sb_svc_act='start' caddy_svc_act='start' argo_svc_act='start' own_rc=0
  local hop_shy_r='' hop_shy_t='' hop_xhy_r='' hop_xhy_t='' hop_specs=''
  local prev_hop_managed='no' need_fw_hops='no' need_hop_cron='no' remove_hop_cron='no'
  local need_argo_cron='no' remove_argo_cron='no' need_ufw_mieru='no'
  local sub_en='no' retire_sub='no' sub_tls_core='' sub_port='' sub_be_port=''
  local sub_auth_mode='' sub_format='' sub_cand_dir='' sub_staged='no'
  local has_clash='no' stage_clmi='' clmi_rc=0
  local unit_sub_path='' prev_sub_active='not-found' sub_need_cron='no'
  local defer_jh='no'
  local eff_ipv_mode='' ip_rc=0 fw_rc=0 tune_rc=0
  local retries=0 max_retries="${AGSBX_HEALTH_RETRY_MAX:-5}"
  local retry_interval="${AGSBX_HEALTH_RETRY_INTERVAL:-1}"
  local health_ok='no' health_rc=0
  local re_pos='^[1-9][0-9]*$'

  case "$op" in
    install|rep) ;;
    *)
      agsbx_log_err "invalid deploy operation: ${op}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  # Pre-lock gates: platform, privilege, tools, init backend, P4 scope (D-3; zero side effects)
  agsbx_sys_require_linux || return $?
  agsbx_sys_require_root || return $?
  agsbx_sys_require_tools '@core' || return $?
  _agsbx_deploy_check_p4_scope || return $?

  be=$(agsbx_svc_backend) || return $?
  case "$be" in
    systemd) agsbx_sys_require_tools '@systemd' || return $? ;;
    openrc)  agsbx_sys_require_tools '@openrc'  || return $? ;;
    noinit)  ;;
    *)
      agsbx_log_err "unsupported service backend: ${be}"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      ;;
  esac

  # Acquire exclusive operation lock outside removable root
  if ! agsbx_lock_is_held exclusive; then
    agsbx_lock_acquire exclusive || lock_rc=$?
    if [ "$lock_rc" -ne 0 ]; then
      return "$lock_rc"
    fi
    we_acquired_lock='yes'
  fi

  _agsbx_deploy_check_concurrency_tokens || {
    rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  _agsbx_deploy_check_root_ownership || {
    rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  takeover_st=$(agsbx_tx_classify_takeover_state) || true
  case "$takeover_st" in
    corrupted_unknown|pending_tx|pending_sub)
      agsbx_log_err "cannot run '${op}': state is '${takeover_st}'; inspect/recover with 'agsbx tx status' / 'agsbx tx recover'"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
    ready_committed)
      if [ "$op" = 'install' ]; then
        agsbx_log_err "proxy deployment already exists; use 'agsbx rep' or 'agsbx clear-deploy' first"
        [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      ;;
    not_deployed)
      if [ "$op" = 'rep' ]; then
        agsbx_log_err "no committed proxy deployment exists; use 'agsbx install' first"
        [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      ;;
  esac

  _agsbx_kv_get_into SPEC 'protocols' protos || protos=''
  _agsbx_kv_get_into SPEC 'cores' cores || cores=''
  _agsbx_deploy_check_prewrite_types "$cores" || {
    rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  # === STAGE 0: Begin Transaction ===
  agsbx_ui_step "[1/6] 主機環境檢查與埠號規劃 (協議: ${protos} | 核心: ${cores})"
  agsbx_tx_begin "$op" || {
    rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  # === STAGE 1: Preflight & Readonly Planning ===
  agsbx_tx_advance_stage 'STAGE_1_PREFLIGHT' || {
    rc=$?
    _agsbx_deploy_fail_abort 'stage1_advance_failed' "$rc" "$we_acquired_lock" '' || rc=$?
    return "$rc"
  }
  _agsbx_deploy_abort_if_signaled "$we_acquired_lock" '' || return $?

  managed_map=$(_agsbx_deploy_build_managed_map)
  if ! agsbx_sys_collect_host_facts "$managed_map"; then
    _agsbx_deploy_fail_abort 'host_facts_failed' 1 "$we_acquired_lock" '' || rc=$?
    return "$rc"
  fi

  _agsbx_deploy_detect_host_ips DEPLOY_NET || {
    rc=$?
    _agsbx_deploy_fail_abort 'host_ip_detect_failed' "$rc" "$we_acquired_lock" '' || rc=$?
    return "$rc"
  }
  _agsbx_kv_get_into DEPLOY_NET 'has_ipv6' has_v6 || has_v6='no'
  _agsbx_kv_get_into DEPLOY_NET 'ipv4' server_v4 || server_v4=''
  _agsbx_kv_get_into DEPLOY_NET 'ipv6' server_v6 || server_v6=''
  if [ -z "$server_v4" ] && [ "$has_v6" = 'yes' ]; then
    has_v4='no'
  fi
  agsbx_kv_set HOST 'host.has_ipv4' "$has_v4" || { _agsbx_deploy_fail_abort 'host_kv_failed' 1 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
  agsbx_kv_set HOST 'host.has_ipv6' "$has_v6" || { _agsbx_deploy_fail_abort 'host_kv_failed' 1 "$we_acquired_lock" '' || rc=$?; return "$rc"; }

  if agsbx_ui_progress_enabled; then
    local _h_os='' _h_arch='' _h_net=''
    _agsbx_kv_get_into HOST 'host.os_id' _h_os || _h_os='linux'
    _agsbx_kv_get_into HOST 'host.arch' _h_arch || _h_arch=$(agsbx_sys_detect_arch 2>/dev/null || printf 'unknown')
    if [ -n "$server_v4" ] && [ -n "$server_v6" ]; then
      _h_net="IPv4 ${server_v4} / IPv6 ${server_v6}"
    elif [ -n "$server_v4" ]; then
      _h_net="IPv4 ${server_v4}（純 IPv4）"
    elif [ -n "$server_v6" ]; then
      _h_net="IPv6 ${server_v6}（純 IPv6）"
    else
      _h_net='未檢出公網路由 IP'
    fi
    agsbx_ui_step_note "系統環境：${_h_os} (${_h_arch}) | 服務管理：${be} | 網路：${_h_net} | 必備工具就緒"
  fi

  if [ "$op" = 'rep' ]; then
    _agsbx_deploy_load_prev_ports || {
      _agsbx_deploy_fail_abort 'prev_ports_failed' 1 "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
    agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" DEPLOY_PREV_DEP 'deployment' 1 2>/dev/null || agsbx_kv_clear DEPLOY_PREV_DEP
    if [ -f "${AGSBX_DIR_SECONDARY}/index.kv" ] && [ ! -L "${AGSBX_DIR_SECONDARY}/index.kv" ]; then
      if agsbx_kv_load "${AGSBX_DIR_SECONDARY}/index.kv" DEPLOY_PREV_SEC 'secondary_index' 1 2>/dev/null; then
        _agsbx_kv_get_into DEPLOY_PREV_SEC 'groups' old_sec_groups || old_sec_groups=''
      fi
    fi
  else
    agsbx_kv_clear PREV || true
    agsbx_kv_clear DEPLOY_PREV_DEP || true
  fi

  for core in $cores; do
    case "$core" in
      xray)        need_xray='yes' ;;
      singbox)     need_singbox='yes' ;;
      caddy)       need_caddy='yes' ;;
      mita)        need_mita='yes' ;;
      cloudflared) need_argo='yes' ;;
    esac
  done

  _agsbx_kv_get_into SPEC 'warp.rule' warp_rule || warp_rule=''
  _agsbx_kv_get_into SPEC 'argo.enabled' argo_enabled || argo_enabled='no'
  _agsbx_kv_get_into SPEC 'argo.mode' argo_mode || argo_mode=''
  _agsbx_kv_get_into SPEC 'argo.target' argo_target || argo_target=''
  _agsbx_kv_get_into SPEC 'argo.domain' argo_domain || argo_domain=''
  if [ "$argo_enabled" = 'yes' ]; then
    need_argo='yes'
    if [ "$argo_mode" = 'fixed' ] && [ "$(agsbx_opt_state 'agk' 2>/dev/null || printf 'unset')" = 'value' ]; then
      argo_token=$(agsbx_opt_get 'agk' 2>/dev/null) || argo_token=''
    fi
  fi

  idx=1
  while [ "$idx" -le 16 ]; do
    if agsbx_kv_has SPEC "secondary.b${idx}.enabled"; then
      has_secondary='yes'
      break
    fi
    idx=$(( idx + 1 ))
  done

  if [ "$need_caddy" = 'yes' ]; then
    _agsbx_kv_get_into SPEC 'naive.domain' naive_domain || naive_domain=''
    _agsbx_kv_get_into SPEC 'naive.site' naive_site || naive_site='mirror.us.leaseweb.net'
    _agsbx_kv_get_into SPEC 'cert.email' naive_email || naive_email="admin@${naive_domain}"
    _agsbx_kv_get_into SPEC 'naive.build' naive_build_req || naive_build_req='dl'
    if [ "$(agsbx_opt_state 'naivebuild' 2>/dev/null || printf 'unset')" = 'value' ]; then
      naive_build_explicit='yes'
    fi
    if [ "$op" = 'rep' ] && [ "$naive_build_explicit" = 'no' ] \
      && [ -f "${AGSBX_DIR_CONFIG}/Caddyfile" ] && [ ! -L "${AGSBX_DIR_CONFIG}/Caddyfile" ]; then
      local cur_cd_st=''
      if agsbx_svc_inspect caddy DEPLOY_PRE_CD 2>/dev/null; then
        _agsbx_kv_get_into DEPLOY_PRE_CD 'active_state' cur_cd_st || cur_cd_st=''
        [ "$cur_cd_st" != 'active' ] || agsbx_kv_set PREV 'prev.caddy_preserved' 'yes' || true
      fi
    fi
  fi

  if [ "$need_mita" = 'yes' ]; then
    agsbx_core_mita_require_platform || {
      rc=$?
      _agsbx_deploy_fail_abort 'mita_platform_unsupported' "$rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
    agsbx_core_mita_preflight_residue || {
      rc=$?
      _agsbx_deploy_fail_abort 'mita_unmanaged_residue' "$rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
    mita_pkg_fmt=$(agsbx_core_mita_detect_pkg_fmt) || {
      rc=$?
      _agsbx_deploy_fail_abort 'mita_pkg_fmt_failed' "$rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
    local raw_mtrans='' raw_mmux='' raw_mhs='' raw_munlock='' raw_mhint=''
    _agsbx_kv_get_into SPEC 'mieru.trans' raw_mtrans || raw_mtrans='tcp'
    case "$raw_mtrans" in udp|UDP) mieru_proto='UDP' ;; *) mieru_proto='TCP' ;; esac
    _agsbx_kv_get_into SPEC 'mieru.mtu' mieru_mtu || mieru_mtu='1400'
    _agsbx_kv_get_into SPEC 'mieru.mux' raw_mmux || raw_mmux='low'
    case "$raw_mmux" in
      off|MULTIPLEXING_OFF)       mieru_mux='MULTIPLEXING_OFF' ;;
      middle|MULTIPLEXING_MIDDLE) mieru_mux='MULTIPLEXING_MIDDLE' ;;
      high|MULTIPLEXING_HIGH)     mieru_mux='MULTIPLEXING_HIGH' ;;
      *)                          mieru_mux='MULTIPLEXING_LOW' ;;
    esac
    _agsbx_kv_get_into SPEC 'mieru.hs' raw_mhs || raw_mhs='standard'
    case "$raw_mhs" in
      no-wait|HANDSHAKE_NO_WAIT) mieru_hs='HANDSHAKE_NO_WAIT' ;;
      *)                         mieru_hs='HANDSHAKE_STANDARD' ;;
    esac
    _agsbx_kv_get_into SPEC 'mieru.unlock' raw_munlock || raw_munlock='no'
    if [ "$raw_munlock" = 'yes' ] || [ "$raw_munlock" = 'true' ]; then
      mieru_unlock='true'
    else
      mieru_unlock='false'
    fi
    _agsbx_kv_get_into SPEC 'mieru.hint' raw_mhint || raw_mhint='no'
    if [ "$raw_mhint" = 'yes' ] || [ "$raw_mhint" = 'true' ]; then
      mieru_hint='true'
    else
      mieru_hint='false'
    fi
    _agsbx_kv_get_into SPEC 'mieru.idle' mieru_idle || mieru_idle=''
  fi

  for p in $protos; do
    resolved=$(agsbx_proto_resolve_core "$p" "$protos") || {
      _agsbx_deploy_fail_abort 'proto_resolve_failed' 3 "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
    case "$p" in
      vlpt)     need_uuid='yes'; need_re_xr='yes'; need_vlessenc='yes'; xr_prof_list="${xr_prof_list}${xr_prof_list:+ }vlpt" ;;
      xhpt)     need_uuid='yes'; need_re_xr='yes'; need_vlessenc='yes'; need_tpaths='yes'; xr_prof_list="${xr_prof_list}${xr_prof_list:+ }xhpt" ;;
      xhypt)    need_uuid='yes'; need_tls='yes'; xr_prof_list="${xr_prof_list}${xr_prof_list:+ }xhypt" ;;
      vxpt)     need_uuid='yes'; need_vlessenc='yes'; need_tpaths='yes'; xr_prof_list="${xr_prof_list}${xr_prof_list:+ }vxpt" ;;
      vwpt)     need_uuid='yes'; need_vlessenc='yes'; need_tpaths='yes'; xr_prof_list="${xr_prof_list}${xr_prof_list:+ }vwpt" ;;
      xvcdnpt)  need_uuid='yes'; need_vlessenc='yes'; need_tpaths='yes'; need_tls='yes'; xr_prof_list="${xr_prof_list}${xr_prof_list:+ }xvcdnpt" ;;
      xvargopt) need_uuid='yes'; need_vlessenc='yes'; need_tpaths='yes'; xr_prof_list="${xr_prof_list}${xr_prof_list:+ }xvargopt" ;;
      xdns)     need_uuid='yes'; need_vlessenc='yes'; has_xdns='yes'; min_xr_ver="${AGSBX_XRAY_SPECIAL_MIN_VERSION:-26.7.28}" ;;
      xicmp)    need_uuid='yes'; need_vlessenc='yes'; has_xicmp='yes'; min_xr_ver="${AGSBX_XRAY_SPECIAL_MIN_VERSION:-26.7.28}" ;;
      xdrive)   need_uuid='yes'; need_vlessenc='yes'; has_xdrive='yes' ;;
      shypt)    need_uuid='yes'; need_obfs='yes'; need_tls='yes' ;;
      tupt)     need_uuid='yes'; need_tls='yes' ;;
      anpt)     need_uuid='yes'; need_tls='yes' ;;
      arpt)     need_uuid='yes'; need_re_sb='yes' ;;
      sspt)     need_ss='yes' ;;
      vmpt)
        need_uuid='yes'; need_tpaths='yes'
        [ "$resolved" = 'xray' ] && xr_prof_list="${xr_prof_list}${xr_prof_list:+ }vmpt"
        ;;
      sopt)     need_socks='yes' ;;
      naive|mieru) ;;
    esac
  done
  if agsbx_export_has_subscription_protos "$protos"; then
    has_sub_uri='yes'
  fi

  # P5/S5.1: Subscription preflight (require URI protocol, public CA cert, isolation, FIPS/BusyBox gates)
  _agsbx_kv_get_into SPEC 'sub.enabled' sub_en || sub_en='no'
  if [ "$sub_en" = 'yes' ]; then
    if [ "$has_sub_uri" != 'yes' ]; then
      agsbx_log_err "HTTPS subscription requires at least one subscription-eligible URI protocol; refusing empty payload"
      _agsbx_deploy_fail_abort 'sub_requires_uri_protocol' 2 "$we_acquired_lock" '' || rc=$?
      return "$rc"
    fi
    need_tls='yes'
    agsbx_sub_resolve_plan "$op" DEPLOY_SUB_PLAN || {
      rc=$?
      _agsbx_deploy_fail_abort 'sub_preflight_failed' "$rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
    _agsbx_kv_get_into DEPLOY_SUB_PLAN 'auth_mode' sub_auth_mode || sub_auth_mode='yes'
    _agsbx_kv_get_into DEPLOY_SUB_PLAN 'format' sub_format || sub_format='aes-v1'
    sub_tls_core=$(agsbx_core_sub_tls_provider "$cores") || {
      _agsbx_deploy_fail_abort 'sub_tls_core_missing' 3 "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
  fi

  # Decide FINAL certificate source & renewal port (R3-09) + cross-source / SNI-change gate (exit 6)
  if [ "$need_tls" = 'yes' ]; then
    cert_rc=0
    agsbx_cert_decide_final_source "$op" "${AGSBX_DIR_CERTS}" DEPLOY_CERT_PLAN || cert_rc=$?
    if [ "$cert_rc" -ne 0 ]; then
      _agsbx_deploy_fail_abort 'cert_source_decision_failed' "$cert_rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    fi
    _agsbx_kv_get_into DEPLOY_CERT_PLAN 'source' cert_source || cert_source='selfsigned'
    _agsbx_kv_get_into DEPLOY_CERT_PLAN 'renewal_port' cert_rport || cert_rport='none'
    _agsbx_kv_get_into DEPLOY_CERT_PLAN 'need_cron' cert_need_cron || cert_need_cron='no'
    _agsbx_kv_get_into DEPLOY_CERT_PLAN 'cert_src_path' cert_ext_c || cert_ext_c=''
    _agsbx_kv_get_into DEPLOY_CERT_PLAN 'key_src_path' cert_ext_k || cert_ext_k=''
    _agsbx_kv_get_into DEPLOY_CERT_PLAN 'sni' cert_sni || cert_sni=''
    if agsbx_cert_is_class_b "$cert_source" "$cert_rport" HOST; then
      cert_class_b='yes'
    fi
  fi

  agsbx_port_plan_compute "$cert_rport" || plan_rc=$?
  if [ "$plan_rc" -ne 0 ]; then
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      agsbx_log_err "port plan conflict: ${line}"
    done <<EOF_DEPLOY_CONFLICTS
$AGSBX_PLAN_CONFLICTS
EOF_DEPLOY_CONFLICTS
    _agsbx_deploy_fail_abort 'port_plan_conflict' "$plan_rc" "$we_acquired_lock" '' || rc=$?
    return "$rc"
  fi

  if [ "$need_mita" = 'yes' ]; then
    _agsbx_kv_get_into PLAN 'port.mieru' mieru_port || mieru_port=''
    _agsbx_kv_get_into PLAN 'range.mieru' mieru_range || mieru_range=''
    case "$mieru_port" in
      *-*) mieru_range="$mieru_port"; mieru_port='' ;;
    esac
    local mp_low='tcp'
    [ "$mieru_proto" = 'UDP' ] && mp_low='udp'
    if [ -n "$mieru_range" ]; then
      mieru_ufw_rule="${mieru_range//-/:}/${mp_low}"
    elif [ -n "$mieru_port" ]; then
      mieru_ufw_rule="${mieru_port}/${mp_low}"
    fi
    need_ufw_mieru='yes'
  fi

  if [ "$need_argo" = 'yes' ]; then
    argo_origin_core=$(agsbx_proto_resolve_core "$argo_target" "$protos") || {
      _agsbx_deploy_fail_abort 'argo_origin_core_failed' 3 "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
    _agsbx_kv_get_into PLAN "port.${argo_target}" argo_origin_port || argo_origin_port=''
    if ! agsbx_valid_port "$argo_origin_port"; then
      _agsbx_deploy_fail_abort 'argo_origin_port_invalid' 3 "$we_acquired_lock" '' || rc=$?
      return "$rc"
    fi
  fi

  if [ "$sub_en" = 'yes' ]; then
    _agsbx_kv_get_into PLAN 'port.sub_proxy' sub_port || sub_port=''
    _agsbx_kv_get_into PLAN 'port.sub_backend' sub_be_port || sub_be_port=''
    if ! agsbx_valid_port "$sub_port" || ! agsbx_valid_port "$sub_be_port"; then
      _agsbx_deploy_fail_abort 'sub_ports_invalid' 3 "$we_acquired_lock" '' || rc=$?
      return "$rc"
    fi
  fi

  # On-demand retirement checks: only probe previously managed units on `rep` (skip on fresh `install`)
  if [ "$op" = 'rep' ]; then
    if [ "$need_xray" = 'no' ]; then
      own_rc=0; agsbx_svc_unit_is_managed 'xray' || own_rc=$?
      [ "$own_rc" -eq 0 ] && retire_xray='yes'
    fi
    if [ "$need_singbox" = 'no' ]; then
      own_rc=0; agsbx_svc_unit_is_managed 'singbox' || own_rc=$?
      [ "$own_rc" -eq 0 ] && retire_singbox='yes'
    fi
    if [ "$need_caddy" = 'no' ]; then
      own_rc=0; agsbx_svc_unit_is_managed 'caddy' || own_rc=$?
      [ "$own_rc" -eq 0 ] && retire_caddy='yes'
    fi
    if [ "$need_argo" = 'no' ]; then
      own_rc=0; agsbx_svc_unit_is_managed 'cloudflared' || own_rc=$?
      [ "$own_rc" -eq 0 ] && retire_argo='yes'
    fi
    if [ "$need_mita" = 'no' ] && declare -F agsbx_core_mita_is_managed >/dev/null 2>&1; then
      if agsbx_core_mita_is_managed 2>/dev/null; then
        retire_mita='yes'
        need_ufw_mieru='yes'
      fi
    fi
    if [ "$sub_en" = 'no' ]; then
      own_rc=0; agsbx_svc_unit_is_managed 'sub_httpd' || own_rc=$?
      if [ -e "${AGSBX_FILE_SUB_CONFIG:-}" ] || [ -L "${AGSBX_FILE_SUB_CONFIG:-}" ] \
        || [ "$(agsbx_kv_get DEPLOY_PREV_DEP sub_enabled 2>/dev/null)" = yes ]; then
        if [ "$own_rc" -ne 0 ] || ! agsbx_sub_verify_live_consistent; then
          _agsbx_deploy_fail_abort 'unsafe_subscription_retirement' 3 "$we_acquired_lock" '' || rc=$?
          return "$rc"
        fi
        retire_sub='yes'
      fi
    fi
  fi

  _agsbx_kv_get_into SPEC 'common.name' spec_name || spec_name=''
  _agsbx_kv_get_into SPEC 'common.uuid' spec_uuid || spec_uuid=''
  _agsbx_kv_get_into SPEC 'common.reym' spec_reym || spec_reym=''
  spec_obfs=''
  if [ "$(agsbx_opt_state 'obfs_pass' 2>/dev/null || printf 'unset')" = 'value' ]; then
    spec_obfs=$(agsbx_opt_get 'obfs_pass' 2>/dev/null) || spec_obfs=''
  fi
  _agsbx_kv_get_into SPEC 'ipv.action' ipv_act || ipv_act='keep'
  _agsbx_kv_get_into SPEC 'ipv.value' ipv_val || ipv_val=''
  _agsbx_kv_get_into SPEC 'policy.showlinks' showlinks_policy || showlinks_policy='auto'
  _agsbx_kv_get_into SPEC 'policy.systune' systune_policy || systune_policy='off'
  _agsbx_kv_get_into SPEC 'cdn.domain' cdnym_val || cdnym_val=''
  _agsbx_kv_get_into SPEC 'xdns.domain' xdns_dom || xdns_dom=''
  _agsbx_kv_get_into SPEC 'xdns.resolver' xdns_res || xdns_res=''
  _agsbx_kv_get_into SPEC 'xdrive.service' xdrv_svc || xdrv_svc=''
  _agsbx_kv_get_into SPEC 'xdrive.folder' xdrv_dir || xdrv_dir=''
  _agsbx_kv_get_into SPEC 'xdrive.client_folder' xdrv_cdir || xdrv_cdir=''
  _agsbx_kv_get_into SPEC 'xdrive.authfile' xdrv_auth || xdrv_auth=''
  _agsbx_kv_get_into SPEC 'xray.xhycc' xhy_cc || xhy_cc=''
  _agsbx_kv_get_into SPEC 'xray.xhyup' xhy_up || xhy_up=''
  _agsbx_kv_get_into SPEC 'xray.xhydown' xhy_down || xhy_down=''

  # Stage 1 host-policy preflight: IP policy, firewall hops, systune
  if [ "$ipv_act" = 'restore' ]; then
    agsbx_log_err "IP policy restore is a dedicated operation (R3-14); run 'agsbx restore-ip' or standalone 'ipv= agsbx'"
    _agsbx_deploy_fail_abort 'ip_restore_requires_dedicated_op' 2 "$we_acquired_lock" '' || rc=$?
    return "$rc"
  elif [ "$ipv_act" = 'keep' ]; then
    ip_rc=0
    eff_ipv_mode=$(agsbx_ip_policy_read_active_mode 2>/dev/null) || ip_rc=$?
    if [ "$ip_rc" -eq 2 ]; then
      agsbx_log_err "incomplete or corrupted IP policy state under ${AGSBX_DIR_IP_POLICY}; run 'agsbx restore-ip' first"
      _agsbx_deploy_fail_abort 'ip_policy_state_corrupt' 3 "$we_acquired_lock" '' || rc=$?
      return "$rc"
    elif [ "$ip_rc" -eq 0 ] && [ -n "$eff_ipv_mode" ]; then
      agsbx_kv_set SPEC 'ipv.effective_mode' "$eff_ipv_mode" || true
    fi
  elif [ "$ipv_act" = 'apply' ]; then
    ip_rc=0
    agsbx_ip_policy_preflight "$ipv_val" || ip_rc=$?
    if [ "$ip_rc" -ne 0 ]; then
      _agsbx_deploy_fail_abort 'ip_policy_preflight_failed' "$ip_rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    fi
    eff_ipv_mode="$ipv_val"
  fi

  _agsbx_kv_get_into PLAN 'hop.shypt.range' hop_shy_r || hop_shy_r=''
  _agsbx_kv_get_into PLAN 'hop.shypt.target' hop_shy_t || hop_shy_t=''
  _agsbx_kv_get_into PLAN 'hop.xhypt.range' hop_xhy_r || hop_xhy_r=''
  _agsbx_kv_get_into PLAN 'hop.xhypt.target' hop_xhy_t || hop_xhy_t=''
  [ -n "$hop_shy_r" ] && [ -n "$hop_shy_t" ] && hop_specs="${hop_specs}${hop_specs:+ }shypt:${hop_shy_r}:${hop_shy_t}"
  [ -n "$hop_xhy_r" ] && [ -n "$hop_xhy_t" ] && hop_specs="${hop_specs}${hop_specs:+ }xhypt:${hop_xhy_r}:${hop_xhy_t}"

  if [ -f "${AGSBX_FILE_STATE_FIREWALL}" ] && [ ! -L "${AGSBX_FILE_STATE_FIREWALL}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_STATE_FIREWALL}" DEPLOY_PREV_FW 'firewall' 1 2>/dev/null; then
      _agsbx_kv_get_into DEPLOY_PREV_FW 'hop.managed' prev_hop_managed || prev_hop_managed='no'
    else
      _agsbx_deploy_fail_abort 'firewall_state_corrupt' 3 "$we_acquired_lock" '' || rc=$?
      return "$rc"
    fi
  fi
  if [ -n "$hop_specs" ] || [ "$prev_hop_managed" = 'yes' ]; then
    need_fw_hops='yes'
  fi

  fw_rc=0
  agsbx_fw_preflight_cleanup_check || fw_rc=$?
  if [ "$fw_rc" -ne 0 ]; then
    _agsbx_deploy_fail_abort 'firewall_cleanup_preflight_failed' "$fw_rc" "$we_acquired_lock" '' || rc=$?
    return "$rc"
  fi
  if [ "$need_fw_hops" = 'yes' ]; then
    fw_rc=0
    agsbx_fw_hop_preflight "$hop_specs" "$has_v6" || fw_rc=$?
    if [ "$fw_rc" -ne 0 ]; then
      _agsbx_deploy_fail_abort 'firewall_hop_preflight_failed' "$fw_rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    fi
  fi

  if [ "$systune_policy" != 'off' ]; then
    tune_rc=0
    agsbx_sys_tuning_preflight "$systune_policy" || tune_rc=$?
    if [ "$tune_rc" -ne 0 ]; then
      _agsbx_deploy_fail_abort 'systune_preflight_failed' "$tune_rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    fi
  fi

  # Resolve deterministic server_addr & node_name
  _agsbx_kv_get_into DEPLOY_NET 'override' server_addr || server_addr=''
  if [ -z "$server_addr" ] && [ "$op" = 'rep' ]; then
    _agsbx_kv_get_into DEPLOY_PREV_DEP 'server_addr' server_addr || server_addr=''
    [ -n "$server_v4" ] || server_v4=$(agsbx_kv_get DEPLOY_PREV_DEP 'server_ipv4' 2>/dev/null) || server_v4=''
    [ -n "$server_v6" ] || server_v6=$(agsbx_kv_get DEPLOY_PREV_DEP 'server_ipv6' 2>/dev/null) || server_v6=''
  fi
  if [ -z "$server_addr" ]; then
    if [ "$eff_ipv_mode" = '6' ] && [ -n "$server_v6" ]; then
      server_addr="$server_v6"
    elif [ -n "$server_v4" ]; then
      server_addr="$server_v4"
    elif [ -n "$server_v6" ]; then
      server_addr="$server_v6"
    else
      server_addr='127.0.0.1'
      agsbx_log_warn "unable to detect non-loopback host IP; defaulting exported address to 127.0.0.1 (set AGSBX_SERVER_HOST to override)"
    fi
  fi

  if [ -n "$spec_name" ]; then
    node_name="$spec_name"
  elif [ "$op" = 'rep' ] && agsbx_kv_has DEPLOY_PREV_DEP 'node_name'; then
    _agsbx_kv_get_into DEPLOY_PREV_DEP 'node_name' node_name || node_name=''
  fi
  if [ -z "$node_name" ]; then
    node_name=$(hostname -s 2>/dev/null || hostname 2>/dev/null) || node_name='Airgosbx'
    node_name=$(printf '%s' "$node_name" | LC_ALL=C tr -d '\000-\037\177')
    [ -n "$node_name" ] || node_name='Airgosbx'
  fi

  # === STAGE 2: Offline Preparation (Zero Live Service Interruption) ===
  if agsbx_ui_progress_enabled; then
    local _ps_line='' _ps_p='' _ps_v=''
    for _ps_p in $protos; do
      _ps_v=$(agsbx_kv_get PLAN "port.${_ps_p}" 2>/dev/null) || _ps_v=''
      [ -n "$_ps_v" ] || [ "$_ps_p" != 'mieru' ] || _ps_v=$(agsbx_kv_get PLAN 'range.mieru' 2>/dev/null) || _ps_v=''
      if [ "$_ps_p" = 'shypt' ] && [ -n "$hop_shy_r" ]; then
        _ps_v="${_ps_v}(跳躍 ${hop_shy_r})"
      elif [ "$_ps_p" = 'xhypt' ] && [ -n "$hop_xhy_r" ]; then
        _ps_v="${_ps_v}(跳躍 ${hop_xhy_r})"
      fi
      [ -z "$_ps_v" ] || _ps_line="${_ps_line}${_ps_line:+  }${_ps_p}:${_ps_v}"
    done
    [ "$sub_en" != 'yes' ] || _ps_line="${_ps_line}${_ps_line:+  }sub:${sub_port}"
    [ -z "$_ps_line" ] || agsbx_ui_step_note "埠號規劃：${_ps_line}"
  fi
  agsbx_ui_step_ok "環境與埠號規劃通過 (位址: ${server_addr} | 節點: ${node_name})"
  agsbx_ui_step "[2/6] 準備核心程式、憑據、TLS 憑證與離線設定校驗"
  agsbx_tx_advance_stage 'STAGE_2_PREPARE' || {
    rc=$?
    _agsbx_deploy_fail_abort 'stage2_advance_failed' "$rc" "$we_acquired_lock" '' || rc=$?
    return "$rc"
  }
  _agsbx_deploy_abort_if_signaled "$we_acquired_lock" '' || return $?

  stage_sec="${AGSBX_TX_STAGING_DIR}/secrets"
  stage_sec_state="${AGSBX_TX_STAGING_DIR}/secondary"
  agsbx_fs_ensure_dir "$stage_sec" 0700 "${AGSBX_ROOT}" || {
    _agsbx_deploy_fail_abort 'stage_sec_dir_failed' 1 "$we_acquired_lock" '' || rc=$?
    return "$rc"
  }

  # 2.0 Secondary proxy planning (may dynamically add `singbox` for bridge/sidecar!)
  if [ "$has_secondary" = 'yes' ]; then
    agsbx_ui_step_note '正在規劃二級代理分組與本地橋接拓撲...'
    agsbx_sec_plan_and_stage "$stage_sec_state" "$stage_sec" "${AGSBX_DIR_SECRETS}" || {
      rc=$?
      _agsbx_deploy_fail_abort 'secondary_plan_failed' "$rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
    local sb_req=''
    _agsbx_kv_get_into SPEC 'cores' cores || cores="$cores"
    _agsbx_kv_get_into SPEC 'core.singbox.required' sb_req || sb_req=''
    if [ "$sb_req" = 'yes' ] && [ "$need_singbox" != 'yes' ]; then
      need_singbox='yes'
      retire_singbox='no'
      _agsbx_deploy_check_prewrite_types 'singbox' || {
        rc=$?
        _agsbx_deploy_fail_abort 'prewrite_singbox_bridge_failed' "$rc" "$we_acquired_lock" '' || rc=$?
        return "$rc"
      }
    fi
    if [ -f "${stage_sec_state}/index.kv" ] && agsbx_kv_load "${stage_sec_state}/index.kv" DEPLOY_SEC_IDX 'secondary_index' 1 2>/dev/null; then
      _agsbx_kv_get_into DEPLOY_SEC_IDX 'groups' sec_groups || sec_groups=''
      _agsbx_kv_get_into DEPLOY_SEC_IDX 'xray_needs_bridge' sec_xr_bridge || sec_xr_bridge='no'
      _agsbx_kv_get_into DEPLOY_SEC_IDX 'mita_needs_bridge' sec_mita_bridge || sec_mita_bridge='no'
      _agsbx_kv_get_into DEPLOY_SEC_IDX 'naive_needs_sidecar' sec_naive_sidecar || sec_naive_sidecar='no'
      if [ "$sec_xr_bridge" = 'yes' ] || [ "$sec_mita_bridge" = 'yes' ] || [ "$sec_naive_sidecar" = 'yes' ]; then
        sec_any_bridge='yes'
      fi
    fi
    agsbx_ui_step_ok "二級代理規劃完成（分組: ${sec_groups:-B1}）"
  fi

  local _xr_protos='' _sb_protos='' _cp_p='' _cp_c=''
  if agsbx_ui_progress_enabled; then
    for _cp_p in $protos; do
      _cp_c=$(agsbx_proto_resolve_core "$_cp_p" "$protos" 2>/dev/null) || _cp_c=''
      case "$_cp_c" in
        xray)    _xr_protos="${_xr_protos}${_xr_protos:+ }${_cp_p}" ;;
        singbox) _sb_protos="${_sb_protos}${_sb_protos:+ }${_cp_p}" ;;
      esac
    done
  fi

  # 2.1 Resolve core binaries & system packages
  if [ "$need_xray" = 'yes' ]; then
    agsbx_ui_step_section "啟用 Xray 核心${_xr_protos:+（協議: ${_xr_protos}）}"
    need_install_xr='yes'
    if [ "${AGSBX_FORCE_DOWNLOAD:-0}" != '1' ] \
      && [ -x "${AGSBX_DIR_BIN}/xray" ] && [ ! -L "${AGSBX_DIR_BIN}/xray" ]; then
      xray_ver=$(agsbx_core_xray_binary_version "${AGSBX_DIR_BIN}/xray" 2>/dev/null) || xray_ver=''
      if [ -n "$xray_ver" ]; then
        ver_rc=0; agsbx_semver_ge "$xray_ver" "$min_xr_ver" || ver_rc=$?
        if [ "$ver_rc" -eq 0 ]; then
          need_install_xr='no'
          cand_xray_bin="${AGSBX_DIR_BIN}/xray"
          agsbx_ui_step_note "複用本機已安裝的 Xray v${xray_ver}"
        fi
      fi
    fi
    if [ "$need_install_xr" = 'yes' ]; then
      local sc_xr_dir="${AGSBX_TX_STAGING_DIR}/sc-xray"
      agsbx_fs_ensure_dir "$sc_xr_dir" 0700 "${AGSBX_ROOT}" || { _agsbx_deploy_fail_abort 'sc_dir_failed' 1 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
      agsbx_ui_step_note '正在下載並校驗 Xray 核心...'
      sc_rc=0
      agsbx_sc_stage_candidate 'xray' 'latest' "$sc_xr_dir" 'install' '' || sc_rc=$?
      if [ "$sc_rc" -ne 0 ]; then
        _agsbx_deploy_fail_abort 'stage_xray_binary_failed' "$sc_rc" "$we_acquired_lock" '' || rc=$?
        return "$rc"
      fi
      agsbx_kv_load "${sc_xr_dir}/candidate.kv" DEPLOY_SC_XRAY 'sc_candidate' 1 || { _agsbx_deploy_fail_abort 'candidate_kv_load_failed' 3 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
      _agsbx_kv_get_into DEPLOY_SC_XRAY 'candidate_path' cand_xray_bin || { _agsbx_deploy_fail_abort 'candidate_path_missing' 3 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
      xray_ver=$(agsbx_core_xray_binary_version "$cand_xray_bin" 2>/dev/null) || { xray_ver=$(agsbx_kv_get DEPLOY_SC_XRAY 'version' 2>/dev/null) || xray_ver=''; }
      agsbx_ui_step_ok "Xray v${xray_ver:-latest} 已下載並通過供應鏈校驗"
    fi
  fi

  if [ "$need_singbox" = 'yes' ]; then
    agsbx_ui_step_section "啟用 Sing-box 核心（${_sb_protos:-二級代理橋接}）"
    need_install_sb='yes'
    if [ "${AGSBX_FORCE_DOWNLOAD:-0}" != '1' ] \
      && [ -x "${AGSBX_DIR_BIN}/sing-box" ] && [ ! -L "${AGSBX_DIR_BIN}/sing-box" ]; then
      sb_ver=$(agsbx_core_singbox_binary_version "${AGSBX_DIR_BIN}/sing-box" 2>/dev/null) || sb_ver=''
      if [ -n "$sb_ver" ]; then
        ver_rc=0; agsbx_semver_ge "$sb_ver" "${AGSBX_SINGBOX_MIN_VERSION:-1.12.0}" || ver_rc=$?
        if [ "$ver_rc" -eq 0 ]; then
          need_install_sb='no'
          cand_sb_bin="${AGSBX_DIR_BIN}/sing-box"
          agsbx_ui_step_note "複用本機已安裝的 Sing-box v${sb_ver}"
        fi
      fi
    fi
    if [ "$need_install_sb" = 'yes' ]; then
      local sc_sb_dir="${AGSBX_TX_STAGING_DIR}/sc-singbox"
      agsbx_fs_ensure_dir "$sc_sb_dir" 0700 "${AGSBX_ROOT}" || { _agsbx_deploy_fail_abort 'sc_sb_dir_failed' 1 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
      agsbx_ui_step_note '正在下載並校驗 Sing-box 核心...'
      sc_rc=0
      agsbx_sc_stage_candidate 'singbox' 'latest' "$sc_sb_dir" 'install' '' || sc_rc=$?
      if [ "$sc_rc" -ne 0 ]; then
        _agsbx_deploy_fail_abort 'stage_singbox_binary_failed' "$sc_rc" "$we_acquired_lock" '' || rc=$?
        return "$rc"
      fi
      agsbx_kv_load "${sc_sb_dir}/candidate.kv" DEPLOY_SC_SB 'sc_candidate' 1 || { _agsbx_deploy_fail_abort 'sb_candidate_kv_load_failed' 3 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
      _agsbx_kv_get_into DEPLOY_SC_SB 'candidate_path' cand_sb_bin || { _agsbx_deploy_fail_abort 'sb_candidate_path_missing' 3 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
      sb_ver=$(agsbx_core_singbox_binary_version "$cand_sb_bin" 2>/dev/null) || { sb_ver=$(agsbx_kv_get DEPLOY_SC_SB 'version' 2>/dev/null) || sb_ver=''; }
      agsbx_ui_step_ok "Sing-box v${sb_ver:-latest} 已下載並通過供應鏈校驗"
    fi
  fi

  if [ "$need_caddy" = 'yes' ]; then
    agsbx_ui_step_section "啟用 Caddy (NaiveProxy) 核心（域名: ${naive_domain}）"
    local caddy_mode='dl'
    if [ "$naive_build_explicit" = 'yes' ]; then
      caddy_mode="$naive_build_req"
      need_install_caddy='yes'
    elif [ "${AGSBX_FORCE_DOWNLOAD:-0}" != '1' ] && [ -x "${AGSBX_DIR_BIN}/caddy" ] && [ ! -L "${AGSBX_DIR_BIN}/caddy" ]; then
      caddy_mode='reuse'
      need_install_caddy='no'
      cand_caddy_bin="${AGSBX_DIR_BIN}/caddy"
      agsbx_ui_step_note "複用本機已安裝的 Caddy (NaiveProxy)"
    else
      caddy_mode="$naive_build_req"
      need_install_caddy='yes'
    fi
    if [ "$need_install_caddy" = 'yes' ]; then
      local sc_cd_dir="${AGSBX_TX_STAGING_DIR}/sc-caddy"
      agsbx_fs_ensure_dir "$sc_cd_dir" 0700 "${AGSBX_ROOT}" || { _agsbx_deploy_fail_abort 'sc_caddy_dir_failed' 1 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
      cand_caddy_bin=$(agsbx_core_caddy_stage_binary "$sc_cd_dir" "$caddy_mode" "${AGSBX_DIR_BIN}/caddy") || {
        rc=$?
        _agsbx_deploy_fail_abort 'stage_caddy_binary_failed' "$rc" "$we_acquired_lock" '' || rc=$?
        return "$rc"
      }
    fi
  fi

  if [ "$need_mita" = 'yes' ]; then
    agsbx_ui_step_section "啟用 Mita (Mieru) 核心（${mieru_proto} ${mieru_range:-$mieru_port}）"
    if [ "$op" = 'rep' ] && [ "${AGSBX_FORCE_DOWNLOAD:-0}" != '1' ] \
      && agsbx_core_mita_is_managed 2>/dev/null && agsbx_core_mita_pkg_installed "$mita_pkg_fmt" 2>/dev/null; then
      need_install_mita='no'
      mita_ver=$(agsbx_core_mita_installed_version "$mita_pkg_fmt" 2>/dev/null) || mita_ver=''
      agsbx_ui_step_note "複用本機已安裝的 Mita v${mita_ver:-unknown}"
    else
      need_install_mita='yes'
      local sc_mt_dir="${AGSBX_TX_STAGING_DIR}/sc-mita"
      agsbx_fs_ensure_dir "$sc_mt_dir" 0700 "${AGSBX_ROOT}" || { _agsbx_deploy_fail_abort 'sc_mita_dir_failed' 1 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
      agsbx_ui_step_note "正在下載並校驗 Mita (${mita_pkg_fmt}) 系統套件..."
      sc_rc=0
      agsbx_sc_stage_candidate 'mita' 'latest' "$sc_mt_dir" 'install' '' '' "$mita_pkg_fmt" || sc_rc=$?
      if [ "$sc_rc" -ne 0 ]; then
        _agsbx_deploy_fail_abort 'stage_mita_pkg_failed' "$sc_rc" "$we_acquired_lock" '' || rc=$?
        return "$rc"
      fi
      agsbx_kv_load "${sc_mt_dir}/candidate.kv" DEPLOY_SC_MITA 'sc_candidate' 1 || { _agsbx_deploy_fail_abort 'mita_cand_kv_failed' 3 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
      _agsbx_kv_get_into DEPLOY_SC_MITA 'candidate_path' cand_mita_pkg || { _agsbx_deploy_fail_abort 'mita_cand_path_missing' 3 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
      _agsbx_kv_get_into DEPLOY_SC_MITA 'version' mita_ver || mita_ver=''
      agsbx_ui_step_ok "Mita v${mita_ver:-latest} (${mita_pkg_fmt}) 套件已下載並校驗完成"
    fi
  fi

  if [ "$need_argo" = 'yes' ]; then
    agsbx_ui_step_section "啟用 Cloudflared (Argo) 核心（模式: ${argo_mode}，目標: ${argo_target}）"
    need_install_cf='yes'
    if [ "${AGSBX_FORCE_DOWNLOAD:-0}" != '1' ] \
      && [ -x "${AGSBX_DIR_BIN}/cloudflared" ] && [ ! -L "${AGSBX_DIR_BIN}/cloudflared" ]; then
      cf_ver=$(agsbx_argo_binary_version "${AGSBX_DIR_BIN}/cloudflared" 2>/dev/null) || cf_ver=''
      if [ -n "$cf_ver" ] && agsbx_semver_ge "$cf_ver" "${AGSBX_CLOUDFLARED_MIN_VERSION:-2025.4.0}" 2>/dev/null; then
        need_install_cf='no'
        cand_cf_bin="${AGSBX_DIR_BIN}/cloudflared"
        agsbx_ui_step_note "複用本機已安裝的 Cloudflared v${cf_ver}"
      fi
    fi
    if [ "$need_install_cf" = 'yes' ]; then
      local sc_cf_dir="${AGSBX_TX_STAGING_DIR}/sc-cloudflared"
      agsbx_fs_ensure_dir "$sc_cf_dir" 0700 "${AGSBX_ROOT}" || { _agsbx_deploy_fail_abort 'sc_cf_dir_failed' 1 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
      agsbx_ui_step_note '正在下載並校驗 Cloudflared (Argo) 核心...'
      sc_rc=0
      agsbx_sc_stage_candidate 'cloudflared' 'latest' "$sc_cf_dir" 'install' '' || sc_rc=$?
      if [ "$sc_rc" -ne 0 ]; then
        _agsbx_deploy_fail_abort 'stage_cloudflared_failed' "$sc_rc" "$we_acquired_lock" '' || rc=$?
        return "$rc"
      fi
      agsbx_kv_load "${sc_cf_dir}/candidate.kv" DEPLOY_SC_CF 'sc_candidate' 1 || { _agsbx_deploy_fail_abort 'cf_cand_kv_failed' 3 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
      _agsbx_kv_get_into DEPLOY_SC_CF 'candidate_path' cand_cf_bin || { _agsbx_deploy_fail_abort 'cf_cand_path_missing' 3 "$we_acquired_lock" '' || rc=$?; return "$rc"; }
      cf_ver=$(agsbx_argo_binary_version "$cand_cf_bin" 2>/dev/null) || { cf_ver=$(agsbx_kv_get DEPLOY_SC_CF 'version' 2>/dev/null) || cf_ver=''; }
      agsbx_ui_step_ok "Cloudflared v${cf_ver:-latest} 已下載並通過供應鏈校驗"
    fi
    if [ "$argo_mode" = 'fixed' ]; then
      agsbx_argo_require_token_file_support "$cand_cf_bin" || {
        rc=$?
        _agsbx_deploy_fail_abort 'cloudflared_token_file_unsupported' "$rc" "$we_acquired_lock" '' || rc=$?
        return "$rc"
      }
      agsbx_argo_stage_token "$argo_token" "${stage_sec}/argo.token" || {
        rc=$?
        _agsbx_deploy_fail_abort 'stage_argo_token_failed' "$rc" "$we_acquired_lock" '' || rc=$?
        return "$rc"
      }
    fi
  fi

  _agsbx_deploy_abort_if_signaled "$we_acquired_lock" '' || return $?

  # 2.2 Stage credentials, transport paths, WARP, Naive, Mieru, Xray profiles & TLS certs
  if [ -n "$xr_prof_list" ]; then
    agsbx_fs_ensure_dir "${stage_sec}/xray-profiles" 0700 "${AGSBX_ROOT}" || {
      _agsbx_deploy_fail_abort 'stage_xrprof_dir_failed' 1 "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
  fi

  [ "$need_uuid" != 'yes' ] || agsbx_secrets_prepare_uuid "${stage_sec}/uuid" "$spec_uuid" "${AGSBX_DIR_SECRETS}/uuid" >/dev/null || { rc=$?; _agsbx_deploy_fail_abort 'prepare_uuid_failed' "$rc" "$we_acquired_lock" '' || rc=$?; return "$rc"; }
  [ "$need_re_xr" != 'yes' ] || agsbx_secrets_prepare_reality_kv "${stage_sec}/reality-xray.kv" "$spec_reym" "${AGSBX_DIR_SECRETS}/reality-xray.kv" "$cand_xray_bin" DEPLOY_RE_XR || { rc=$?; _agsbx_deploy_fail_abort 'prepare_reality_xray_failed' "$rc" "$we_acquired_lock" '' || rc=$?; return "$rc"; }
  [ "$need_vlessenc" != 'yes' ] || agsbx_secrets_prepare_vlessenc_kv "${stage_sec}/vlessenc-xray.kv" "${AGSBX_DIR_SECRETS}/vlessenc-xray.kv" "$cand_xray_bin" DEPLOY_VE || { rc=$?; _agsbx_deploy_fail_abort 'prepare_vlessenc_failed' "$rc" "$we_acquired_lock" '' || rc=$?; return "$rc"; }
  [ "$need_re_sb" != 'yes' ] || agsbx_secrets_prepare_reality_kv "${stage_sec}/reality-singbox.kv" "$spec_reym" "${AGSBX_DIR_SECRETS}/reality-singbox.kv" '' DEPLOY_RE_SB || { rc=$?; _agsbx_deploy_fail_abort 'prepare_reality_singbox_failed' "$rc" "$we_acquired_lock" '' || rc=$?; return "$rc"; }
  [ "$need_obfs" != 'yes' ] || agsbx_secrets_prepare_obfs_pass "${stage_sec}/obfs_pass" "$spec_obfs" "${AGSBX_DIR_SECRETS}/obfs_pass" >/dev/null || { rc=$?; _agsbx_deploy_fail_abort 'prepare_obfs_failed' "$rc" "$we_acquired_lock" '' || rc=$?; return "$rc"; }
  [ "$need_ss" != 'yes' ] || agsbx_secrets_prepare_ss2022_kv "${stage_sec}/ss2022.kv" "${AGSBX_DIR_SECRETS}/ss2022.kv" "$cand_sb_bin" DEPLOY_SS || { rc=$?; _agsbx_deploy_fail_abort 'prepare_ss2022_failed' "$rc" "$we_acquired_lock" '' || rc=$?; return "$rc"; }
  [ "$need_socks" != 'yes' ] || agsbx_secrets_prepare_socks_kv "${stage_sec}/socks.kv" "${AGSBX_DIR_SECRETS}/socks.kv" DEPLOY_SOCKS || { rc=$?; _agsbx_deploy_fail_abort 'prepare_socks_failed' "$rc" "$we_acquired_lock" '' || rc=$?; return "$rc"; }
  if [ -n "$warp_rule" ]; then
    agsbx_ui_step_note "正在準備 Cloudflare WARP 帳戶與出站金鑰 (規則: ${warp_rule})..."
    agsbx_warp_prepare_kv "${stage_sec}/warp.kv" "${AGSBX_FILE_SECRET_WARP}" || { rc=$?; _agsbx_deploy_fail_abort 'prepare_warp_failed' "$rc" "$we_acquired_lock" '' || rc=$?; return "$rc"; }
  fi
  if [ "$need_caddy" = 'yes' ]; then
    agsbx_core_caddy_prepare_creds "${stage_sec}/naive.kv" "$naive_domain" "$naive_site" "$naive_email" "${AGSBX_FILE_SECRET_NAIVE}" || { rc=$?; _agsbx_deploy_fail_abort 'prepare_naive_creds_failed' "$rc" "$we_acquired_lock" '' || rc=$?; return "$rc"; }
  fi
  if [ "$need_mita" = 'yes' ]; then
    agsbx_core_mita_prepare_creds "${stage_sec}/mieru.kv" "${AGSBX_FILE_SECRET_MIERU}" || { rc=$?; _agsbx_deploy_fail_abort 'prepare_mieru_creds_failed' "$rc" "$we_acquired_lock" '' || rc=$?; return "$rc"; }
  fi
  if [ "$need_tpaths" = 'yes' ]; then
    stage_tpaths="${AGSBX_TX_STAGING_DIR}/transport-paths.kv"
    agsbx_secrets_prepare_transport_paths "$stage_tpaths" "${AGSBX_FILE_STATE_PATHS}" "$protos" DEPLOY_TP || { rc=$?; _agsbx_deploy_fail_abort 'prepare_transport_paths_failed' "$rc" "$we_acquired_lock" '' || rc=$?; return "$rc"; }
  fi

  if [ "$need_tls" = 'yes' ]; then
    stage_cert_active="${AGSBX_TX_STAGING_DIR}/certs-active.kv"
    if [ "$cert_class_b" = 'yes' ]; then
      agsbx_ui_step_note "ACME 驗證需要臨時釋放 80/443 埠，已排入切換階段申請正式憑證..."
      classb_dummy_dir="${AGSBX_TX_STAGING_DIR}/.classb_dummy"
      agsbx_cert_generate_selfsigned "$classb_dummy_dir" DEPLOY_CERT_DUMMY "${cert_sni:-classb.invalid}" '' \
        && agsbx_cert_write_active_kv "$stage_cert_active" DEPLOY_CERT_DUMMY || {
          rc=$?
          _agsbx_deploy_fail_abort 'prepare_classb_dummy_cert_failed' "$rc" "$we_acquired_lock" '' || rc=$?
          return "$rc"
        }
    else
      agsbx_ui_step_note "正在準備 TLS 憑證 (來源: ${cert_source:-auto})..."
      agsbx_cert_prepare_for_deploy DEPLOY_CERT_PLAN "$stage_cert_active" "${AGSBX_DIR_CERTS}" DEPLOY_CERT || {
        rc=$?
        _agsbx_deploy_fail_abort 'prepare_tls_cert_failed' "$rc" "$we_acquired_lock" '' || rc=$?
        return "$rc"
      }
      if [ "$(agsbx_kv_get DEPLOY_CERT 'deferred_until_caddy' 2>/dev/null)" = 'yes' ]; then
        cert_deferred_caddy='yes'
        agsbx_ui_step_note "共用 Caddy ACME 憑證將於 Caddy 啟動後自動簽發並匯入..."
        classb_dummy_dir="${AGSBX_TX_STAGING_DIR}/.caddy_dummy"
        agsbx_cert_generate_selfsigned "$classb_dummy_dir" DEPLOY_CERT_DUMMY "${cert_sni:-caddy.invalid}" '' \
          && agsbx_cert_write_active_kv "$stage_cert_active" DEPLOY_CERT_DUMMY || {
            rc=$?
            _agsbx_deploy_fail_abort 'prepare_caddy_dummy_cert_failed' "$rc" "$we_acquired_lock" '' || rc=$?
            return "$rc"
          }
      else
        if [ "$(agsbx_kv_get DEPLOY_CERT 'created_gen' 2>/dev/null)" = 'yes' ]; then
          _agsbx_kv_get_into DEPLOY_CERT 'generation' created_gen_id || created_gen_id=''
          [ -z "$created_gen_id" ] || created_cert_gen_dir="${AGSBX_DIR_CERT_RELEASES}/${created_gen_id}"
        fi
        _agsbx_kv_get_into DEPLOY_CERT 'generation' cert_cur_gen || cert_cur_gen=''
        _agsbx_kv_get_into DEPLOY_CERT 'previous_generation' cert_prev_gen || cert_prev_gen=''
        _agsbx_kv_get_into DEPLOY_CERT 'sni' cert_sni || cert_sni="$cert_sni"
        _agsbx_kv_get_into DEPLOY_CERT 'sha256' cert_sha || cert_sha=''
        _agsbx_kv_get_into DEPLOY_CERT 'cert_path' cert_path || cert_path=''
        _agsbx_kv_get_into DEPLOY_CERT 'key_path' key_path || key_path=''
        agsbx_cert_print_info DEPLOY_CERT 'TLS 憑證已就緒' || true
        if [ "$cert_source" = 'external' ] && [ -n "$cert_ext_c" ] && [ -n "$cert_ext_k" ]; then
          stage_ext_src="${AGSBX_TX_STAGING_DIR}/external-source.kv"
          agsbx_cert_external_write_source_kv "$stage_ext_src" "$cert_ext_c" "$cert_ext_k" "$cert_sni" || {
            rc=$?
            _agsbx_deploy_fail_abort 'stage_external_cert_source_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
            return "$rc"
          }
        fi
      fi
    fi
  fi

  for p in $xr_prof_list; do
    local p_pref='' p_tpath=''
    p_pref=$(agsbx_proto_field "$p" xray_prefix 2>/dev/null) || p_pref=''
    if [ "$need_tpaths" = 'yes' ] && [ -n "$p_pref" ]; then
      p_tpath=$(agsbx_kv_get DEPLOY_TP "path.${p_pref}" 2>/dev/null) || p_tpath=''
    fi
    agsbx_secrets_prepare_xray_profile_kv "$p" "${stage_sec}/xray-profiles/${p}.kv" \
      "${AGSBX_DIR_SECRETS}/xray-profiles/${p}.kv" "$p_tpath" '' DEPLOY_XRPROF || {
        rc=$?
        _agsbx_deploy_fail_abort "prepare_xray_profile_${p}_failed" "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
        return "$rc"
      }
  done

  # 2.3 Render & officially validate all enabled core configs offline
  if [ "$need_caddy" = 'yes' ]; then
    caddy_render=$(agsbx_core_get_hook 'caddy' 'render') || { _agsbx_deploy_fail_abort 'missing_caddy_render_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    caddy_validate=$(agsbx_core_get_hook 'caddy' 'validate') || { _agsbx_deploy_fail_abort 'missing_caddy_validate_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    caddy_health=$(agsbx_core_get_hook 'caddy' 'health') || { _agsbx_deploy_fail_abort 'missing_caddy_health_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    "$caddy_render" "${AGSBX_TX_STAGING_DIR}/Caddyfile" "$stage_sec" "$stage_sec_state" || { rc=$?; _agsbx_deploy_fail_abort 'render_caddy_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    "$caddy_validate" "${AGSBX_TX_STAGING_DIR}/Caddyfile" "$cand_caddy_bin" || { rc=$?; _agsbx_deploy_fail_abort 'validate_caddy_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    agsbx_ui_step_ok 'Caddyfile 設定離線校驗通過'
    if [ "$op" = 'rep' ] && agsbx_core_caddy_can_preserve "${AGSBX_TX_STAGING_DIR}/Caddyfile" "$naive_build_explicit"; then
      caddy_preserved='yes'
      need_install_caddy='no'
      agsbx_log_info_dual \
        'rep 重建：Caddyfile 未變更，保留受管 Caddy 持續在線（零停機）' \
        'rep mode: preserving running managed Caddy with zero downtime (Caddyfile unchanged)'
    fi
  fi

  local dummy_active='no'
  if [ "$cert_class_b" = 'yes' ] || [ "$cert_deferred_caddy" = 'yes' ]; then
    dummy_active='yes'
  fi

  if [ "$need_xray" = 'yes' ]; then
    xr_render=$(agsbx_core_get_hook 'xray' 'render') || { _agsbx_deploy_fail_abort 'missing_xray_render_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    xr_validate=$(agsbx_core_get_hook 'xray' 'validate') || { _agsbx_deploy_fail_abort 'missing_xray_validate_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    xr_health=$(agsbx_core_get_hook 'xray' 'health') || { _agsbx_deploy_fail_abort 'missing_xray_health_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    [ "$has_xdrive" != 'yes' ] || stage_xdrive_json="${AGSBX_TX_STAGING_DIR}/xdrive-client.json"
    local xr_cert_base="${AGSBX_DIR_CERTS}"
    [ "$dummy_active" != 'yes' ] || xr_cert_base="$classb_dummy_dir"
    "$xr_render" "${AGSBX_TX_STAGING_DIR}/xray.json" "$stage_sec" '' '' "$cand_xray_bin" \
      "$stage_tpaths" "$xr_cert_base" "$stage_cert_active" "$stage_xdrive_json" "$stage_sec_state" "${stage_sec}/warp.kv" || {
      rc=$?
      _agsbx_deploy_fail_abort 'render_xray_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    "$xr_validate" "${AGSBX_TX_STAGING_DIR}/xray.json" "$cand_xray_bin" || {
      rc=$?
      _agsbx_deploy_fail_abort 'validate_xray_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    agsbx_ui_step_ok 'Xray 設定離線校驗通過'
  fi

  if [ "$need_singbox" = 'yes' ]; then
    sb_render=$(agsbx_core_get_hook 'singbox' 'render') || { _agsbx_deploy_fail_abort 'missing_singbox_render_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    sb_validate=$(agsbx_core_get_hook 'singbox' 'validate') || { _agsbx_deploy_fail_abort 'missing_singbox_validate_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    sb_health=$(agsbx_core_get_hook 'singbox' 'health') || { _agsbx_deploy_fail_abort 'missing_singbox_health_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    local sb_cert_base="${AGSBX_DIR_CERTS}"
    [ "$dummy_active" != 'yes' ] || sb_cert_base="$classb_dummy_dir"
    "$sb_render" "${AGSBX_TX_STAGING_DIR}/sing-box.json" "$stage_sec" '' '' "$cand_sb_bin" \
      "$stage_tpaths" "$sb_cert_base" "$stage_cert_active" "$stage_sec_state" "${stage_sec}/warp.kv" || {
      rc=$?
      _agsbx_deploy_fail_abort 'render_singbox_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    "$sb_validate" "${AGSBX_TX_STAGING_DIR}/sing-box.json" "$cand_sb_bin" "$stage_sec" || {
      rc=$?
      _agsbx_deploy_fail_abort 'validate_singbox_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    agsbx_ui_step_ok 'Sing-box 設定離線校驗通過'
  fi

  if [ "$need_mita" = 'yes' ]; then
    mita_render=$(agsbx_core_get_hook 'mita' 'render') || { _agsbx_deploy_fail_abort 'missing_mita_render_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    mita_validate=$(agsbx_core_get_hook 'mita' 'validate') || { _agsbx_deploy_fail_abort 'missing_mita_validate_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    mita_health=$(agsbx_core_get_hook 'mita' 'health') || { _agsbx_deploy_fail_abort 'missing_mita_health_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    "$mita_render" "${AGSBX_TX_STAGING_DIR}/mita.json" "$stage_sec" "$mita_ver" "$stage_sec_state" || {
      rc=$?
      _agsbx_deploy_fail_abort 'render_mita_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    "$mita_validate" "${AGSBX_TX_STAGING_DIR}/mita.json" "$mita_ver" || {
      rc=$?
      _agsbx_deploy_fail_abort 'validate_mita_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    agsbx_ui_step_ok 'Mita (Mieru) 設定離線校驗通過'
  fi

  # 2.4 Stage persisted KV state files & export files
  agsbx_kv_clear DEPLOY_STG_PORTS || { _agsbx_deploy_fail_abort 'kv_clear_failed' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
  for p in $protos; do
    local p_port=''
    p_port=$(agsbx_kv_get PLAN "port.${p}" 2>/dev/null) || p_port=''
    if [ "$p" = 'mieru' ] && [ -n "$mieru_range" ]; then
      continue
    fi
    if [ -n "$p_port" ]; then
      agsbx_kv_set DEPLOY_STG_PORTS "port.${p}" "$p_port" || { _agsbx_deploy_fail_abort 'kv_set_port_failed' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    fi
  done
  if [ -n "$mieru_range" ]; then
    agsbx_kv_set DEPLOY_STG_PORTS 'range.mieru' "$mieru_range" || { _agsbx_deploy_fail_abort 'kv_set_range_failed' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
  fi
  if [ "$sub_en" = 'yes' ]; then
    agsbx_kv_set DEPLOY_STG_PORTS 'port.sub_proxy' "$sub_port" \
      && agsbx_kv_set DEPLOY_STG_PORTS 'port.sub_backend' "$sub_be_port" || {
        _agsbx_deploy_fail_abort 'kv_set_sub_ports_failed' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
        return "$rc"
      }
  fi
  agsbx_kv_write "${AGSBX_TX_STAGING_DIR}/ports.kv" DEPLOY_STG_PORTS 'ports' 1 0600 || {
    _agsbx_deploy_fail_abort 'stage_ports_kv_failed' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  }

  agsbx_kv_clear DEPLOY_STG_DEP \
    && agsbx_kv_set DEPLOY_STG_DEP 'argo_domain' "$argo_domain" \
    && agsbx_kv_set DEPLOY_STG_DEP 'argo_mode' "$argo_mode" \
    && agsbx_kv_set DEPLOY_STG_DEP 'argo_target' "$argo_target" \
    && agsbx_kv_set DEPLOY_STG_DEP 'cdn_domain' "$cdnym_val" \
    && agsbx_kv_set DEPLOY_STG_DEP 'cores' "$cores" \
    && agsbx_kv_set DEPLOY_STG_DEP 'hop_shypt' "$hop_shy_r" \
    && agsbx_kv_set DEPLOY_STG_DEP 'hop_xhypt' "$hop_xhy_r" \
    && agsbx_kv_set DEPLOY_STG_DEP 'ipv.action' "$ipv_act" \
    && agsbx_kv_set DEPLOY_STG_DEP 'ipv.value' "$eff_ipv_mode" \
    && agsbx_kv_set DEPLOY_STG_DEP 'naive_domain' "$naive_domain" \
    && agsbx_kv_set DEPLOY_STG_DEP 'naive_site' "$naive_site" \
    && agsbx_kv_set DEPLOY_STG_DEP 'node_name' "$node_name" \
    && agsbx_kv_set DEPLOY_STG_DEP 'protocols' "$protos" \
    && agsbx_kv_set DEPLOY_STG_DEP 'server_addr' "$server_addr" \
    && agsbx_kv_set DEPLOY_STG_DEP 'server_ipv4' "$server_v4" \
    && agsbx_kv_set DEPLOY_STG_DEP 'server_ipv6' "$server_v6" \
    && agsbx_kv_set DEPLOY_STG_DEP 'showlinks' "$showlinks_policy" \
    && agsbx_kv_set DEPLOY_STG_DEP 'sub_auth_mode' "$sub_auth_mode" \
    && agsbx_kv_set DEPLOY_STG_DEP 'sub_enabled' "$sub_en" \
    && agsbx_kv_set DEPLOY_STG_DEP 'sub_format' "$sub_format" \
    && agsbx_kv_set DEPLOY_STG_DEP 'sub_tls_provider' "$sub_tls_core" \
    && agsbx_kv_set DEPLOY_STG_DEP 'systune' "$systune_policy" \
    && agsbx_kv_set DEPLOY_STG_DEP 'warp_rule' "$warp_rule" \
    && agsbx_kv_set DEPLOY_STG_DEP 'xdns_domain' "$xdns_dom" \
    && agsbx_kv_set DEPLOY_STG_DEP 'xdns_resolver' "$xdns_res" \
    && agsbx_kv_set DEPLOY_STG_DEP 'xdrive_authfile' "$xdrv_auth" \
    && agsbx_kv_set DEPLOY_STG_DEP 'xdrive_client_folder' "$xdrv_cdir" \
    && agsbx_kv_set DEPLOY_STG_DEP 'xdrive_folder' "$xdrv_dir" \
    && agsbx_kv_set DEPLOY_STG_DEP 'xdrive_service' "$xdrv_svc" \
    && agsbx_kv_set DEPLOY_STG_DEP 'xhy_cc' "$xhy_cc" \
    && agsbx_kv_set DEPLOY_STG_DEP 'xhy_down' "$xhy_down" \
    && agsbx_kv_set DEPLOY_STG_DEP 'xhy_up' "$xhy_up" \
    && agsbx_kv_write "${AGSBX_TX_STAGING_DIR}/deployment.kv" DEPLOY_STG_DEP 'deployment' 1 0600 || {
      _agsbx_deploy_fail_abort 'stage_deploy_kv_failed' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }

  agsbx_kv_clear DEPLOY_STG_VER || true
  agsbx_kv_set DEPLOY_STG_VER 'agsbx_version' "${AGSBX_VERSION:-v2.0.0 (261221.2)}" || true
  agsbx_kv_set DEPLOY_STG_VER 'contract_version' "${AGSBX_CONTRACT_VERSION:-2.0.0}" || true
  [ -z "$xray_ver" ] || agsbx_kv_set DEPLOY_STG_VER 'xray_version' "$xray_ver" || true
  [ -z "$sb_ver" ] || agsbx_kv_set DEPLOY_STG_VER 'singbox_version' "$sb_ver" || true
  [ -z "$mita_ver" ] || agsbx_kv_set DEPLOY_STG_VER 'mita_version' "$mita_ver" || true
  [ -z "$cf_ver" ] || agsbx_kv_set DEPLOY_STG_VER 'cloudflared_version' "$cf_ver" || true
  agsbx_kv_write "${AGSBX_TX_STAGING_DIR}/version.kv" DEPLOY_STG_VER 'versions' 1 0600 || {
    _agsbx_deploy_fail_abort 'stage_version_kv_failed' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  }

  if [ "$need_argo" = 'yes' ] && [ "$argo_mode" = 'fixed' ]; then
    agsbx_argo_write_state "${AGSBX_TX_STAGING_DIR}/argo.kv" 'fixed' "$argo_target" "$argo_origin_core" "$argo_origin_port" "$argo_domain" || {
      _agsbx_deploy_fail_abort 'stage_argo_kv_failed' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
  fi

  if [ "$dummy_active" = 'yes' ] || [ "$need_mita" = 'yes' ] || [ "$argo_mode" = 'temporary' ]; then
    defer_jh='yes'
  fi
  if [ "$has_sub_uri" = 'yes' ] && [ "$defer_jh" = 'no' ]; then
    local stg_sb_cfg=''
    [ "$need_singbox" = 'yes' ] && stg_sb_cfg="${AGSBX_TX_STAGING_DIR}/sing-box.json"
    agsbx_export_render_jh_file "${AGSBX_TX_STAGING_DIR}/jh.txt" "$server_addr" "$node_name" "$stage_sec" \
      PLAN "$protos" "$stage_tpaths" "${AGSBX_DIR_CERTS}" "$stage_cert_active" DEPLOY_STG_DEP "$stg_sb_cfg" || {
      rc=$?
      _agsbx_deploy_fail_abort 'stage_export_jh_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    if declare -F agsbx_export_render_clash_yaml >/dev/null 2>&1; then
      clmi_rc=0
      agsbx_export_render_clash_yaml "${AGSBX_TX_STAGING_DIR}/clmi.yaml" "$server_addr" "$node_name" "$stage_sec" \
        PLAN "$protos" "$stage_tpaths" "${AGSBX_DIR_CERTS}" "$stage_cert_active" DEPLOY_STG_DEP "$stg_sb_cfg" \
        "${AGSBX_FILE_STATE_MITA:-}" || clmi_rc=$?
      if [ "$clmi_rc" -eq 0 ]; then
        has_clash='yes'
        stage_clmi="${AGSBX_TX_STAGING_DIR}/clmi.yaml"
      elif [ "$clmi_rc" -ne "${AGSBX_EXPORT_CLASH_NONE:-10}" ]; then
        _agsbx_deploy_fail_abort 'stage_export_clmi_failed' "$clmi_rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
        return "${rc:-$clmi_rc}"
      fi
    fi
    if [ "$sub_en" = 'yes' ]; then
      # Step 1 of 4-Step Subscription State Machine: private candidate staging & isolated auth check (old sub stays online!)
      agsbx_ui_step_note "正在預生成並離線校驗 HTTPS 訂閱候選檔案（格式: ${sub_format}）..."
      sub_cand_dir="${AGSBX_TX_STAGING_DIR}/sub_cand"
      agsbx_sub_stage_and_verify_candidate "$sub_cand_dir" DEPLOY_SUB_PLAN "${AGSBX_TX_STAGING_DIR}/jh.txt" "$stage_clmi" \
        "$sub_port" "$sub_be_port" "$cert_sni" "$sub_tls_core" || {
        rc=$?
        _agsbx_deploy_fail_abort 'sub_step1_candidate_verify_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
        return "$rc"
      }
      sub_staged='yes'
      agsbx_ui_step_ok 'HTTPS 訂閱候選檔案與鑑權校驗通過'
    fi
  fi

  if [ "$has_xdns" = 'yes' ] || [ "$has_xicmp" = 'yes' ]; then
    agsbx_export_render_special_jsons "${AGSBX_TX_STAGING_DIR}" "$server_addr" "$stage_sec" "$protos" DEPLOY_STG_DEP || {
      rc=$?
      _agsbx_deploy_fail_abort 'stage_special_json_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
  fi

  _agsbx_deploy_abort_if_signaled "$we_acquired_lock" "$created_cert_gen_dir" || return $?

  # === STAGE 3: Complete Pre-Cutover Snapshot ===
  agsbx_ui_step_ok "核心設定離線校驗通過"
  agsbx_ui_step "[3/6] 建立交易切換快照（失敗時可完整回滾）"
  agsbx_tx_advance_stage 'STAGE_3_SNAPSHOT' || {
    rc=$?
    _agsbx_deploy_fail_abort 'stage3_advance_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  }

  local d
  local ensure_dirs=(
    "${AGSBX_DIR_BIN}" "${AGSBX_DIR_CONFIG}" "${AGSBX_DIR_SECRETS}"
    "${AGSBX_DIR_STATE}" "${AGSBX_DIR_EXPORT}" "${AGSBX_DIR_LOGS}" "${AGSBX_DIR_PIDS}"
  )
  [ -z "$xr_prof_list" ] || ensure_dirs+=( "${AGSBX_DIR_SECRETS}/xray-profiles" )
  [ "$need_tls" != 'yes' ] && [ "$need_caddy" != 'yes' ] || ensure_dirs+=( "${AGSBX_DIR_CERTS}" )
  [ "$need_caddy" != 'yes' ] || ensure_dirs+=( "${AGSBX_DIR_CERT_CADDY}" )
  [ "$has_secondary" != 'yes' ] || ensure_dirs+=( "${AGSBX_DIR_SECONDARY}" )
  [ "$need_mita" != 'yes' ] || ensure_dirs+=( "${AGSBX_DIR_MITA_PKG_CACHE}" )
  [ "$sub_en" != 'yes' ] || ensure_dirs+=( "${AGSBX_DIR_SUB}" "${AGSBX_DIR_SUB_PLAIN}" )
  for d in "${ensure_dirs[@]}"; do
    agsbx_fs_ensure_dir "$d" 0700 "${AGSBX_ROOT}" || {
      _agsbx_deploy_fail_abort 'ensure_dir_failed' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
  done

  if [ "$need_xray" = 'yes' ] || [ "$retire_xray" = 'yes' ]; then
    unit_xr_path=$(agsbx_svc_unit_path 'xray') || { _agsbx_deploy_fail_abort 'unit_xray_path_failed' 3 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
  fi
  if [ "$need_singbox" = 'yes' ] || [ "$retire_singbox" = 'yes' ]; then
    unit_sb_path=$(agsbx_svc_unit_path 'singbox') || { _agsbx_deploy_fail_abort 'unit_sb_path_failed' 3 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
  fi
  if { [ "$need_caddy" = 'yes' ] && [ "$caddy_preserved" != 'yes' ]; } || [ "$retire_caddy" = 'yes' ]; then
    unit_caddy_path=$(agsbx_svc_unit_path 'caddy') || { _agsbx_deploy_fail_abort 'unit_caddy_path_failed' 3 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
  fi
  if [ "$need_argo" = 'yes' ] || [ "$retire_argo" = 'yes' ]; then
    unit_argo_path=$(agsbx_svc_unit_path 'cloudflared') || { _agsbx_deploy_fail_abort 'unit_argo_path_failed' 3 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
  fi
  if [ "$sub_en" = 'yes' ] || [ "$retire_sub" = 'yes' ]; then
    unit_sub_path=$(agsbx_svc_unit_path 'sub_httpd') || { _agsbx_deploy_fail_abort 'unit_sub_path_failed' 3 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?; return "$rc"; }
    if [ "$be" = 'noinit' ] && command -v crontab >/dev/null 2>&1; then
      sub_need_cron='yes'
    fi
  fi

  local snap_ok=1
  [ "$need_install_xr" != 'yes' ]    || agsbx_tx_snapshot_file 'xray_bin' "${AGSBX_DIR_BIN}/xray" || snap_ok=0
  [ "$need_install_sb" != 'yes' ]    || agsbx_tx_snapshot_file 'singbox_bin' "${AGSBX_DIR_BIN}/sing-box" || snap_ok=0
  [ "$need_install_caddy" != 'yes' ] || agsbx_tx_snapshot_file 'caddy_bin' "${AGSBX_DIR_BIN}/caddy" || snap_ok=0
  [ "$need_install_cf" != 'yes' ]    || agsbx_tx_snapshot_file 'cf_bin' "${AGSBX_DIR_BIN}/cloudflared" || snap_ok=0

  [ "$need_uuid" != 'yes' ]     || agsbx_tx_snapshot_file 'sec_uuid' "${AGSBX_DIR_SECRETS}/uuid" || snap_ok=0
  [ "$need_re_xr" != 'yes' ]    || agsbx_tx_snapshot_file 'sec_reality_xray' "${AGSBX_DIR_SECRETS}/reality-xray.kv" || snap_ok=0
  [ "$need_re_sb" != 'yes' ]    || agsbx_tx_snapshot_file 'sec_reality_sb' "${AGSBX_DIR_SECRETS}/reality-singbox.kv" || snap_ok=0
  [ "$need_vlessenc" != 'yes' ] || agsbx_tx_snapshot_file 'sec_vlessenc_xray' "${AGSBX_DIR_SECRETS}/vlessenc-xray.kv" || snap_ok=0
  [ "$need_obfs" != 'yes' ]     || agsbx_tx_snapshot_file 'sec_obfs_pass' "${AGSBX_DIR_SECRETS}/obfs_pass" || snap_ok=0
  [ "$need_ss" != 'yes' ]       || agsbx_tx_snapshot_file 'sec_ss2022' "${AGSBX_DIR_SECRETS}/ss2022.kv" || snap_ok=0
  [ "$need_socks" != 'yes' ]    || agsbx_tx_snapshot_file 'sec_socks' "${AGSBX_DIR_SECRETS}/socks.kv" || snap_ok=0
  [ -z "$warp_rule" ]           || agsbx_tx_snapshot_file 'sec_warp' "${AGSBX_FILE_SECRET_WARP}" || snap_ok=0
  if [ "$need_caddy" = 'yes' ] && [ "$caddy_preserved" != 'yes' ]; then
    agsbx_tx_snapshot_file 'sec_naive' "${AGSBX_FILE_SECRET_NAIVE}" || snap_ok=0
  fi
  [ "$need_mita" != 'yes' ]     || agsbx_tx_snapshot_file 'sec_mieru' "${AGSBX_FILE_SECRET_MIERU}" || snap_ok=0
  if [ "$need_argo" = 'yes' ] && [ "$argo_mode" = 'fixed' ]; then
    agsbx_tx_snapshot_file 'sec_argo_tok' "${AGSBX_FILE_SECRET_ARGO_TOKEN}" || snap_ok=0
  fi

  # Snapshot secondary state & bridge credentials whenever present previously or newly staged
  if [ "$has_secondary" = 'yes' ] || [ -n "$old_sec_groups" ] || [ -f "${AGSBX_DIR_SECONDARY}/index.kv" ]; then
    agsbx_tx_snapshot_file 'state_sec_idx' "${AGSBX_DIR_SECONDARY}/index.kv" || snap_ok=0
    agsbx_tx_snapshot_file 'sec_bridges' "${AGSBX_FILE_SECRET_SEC_BRIDGES}" || snap_ok=0
    agsbx_tx_snapshot_file 'sec_naive_sc' "${AGSBX_FILE_SECRET_NAIVE_SIDECAR}" || snap_ok=0
    local sg=''
    idx=1
    while [ "$idx" -le 16 ]; do
      sg="b${idx}"
      if [ -f "${stage_sec_state}/${sg}.kv" ] || [ -f "${AGSBX_DIR_SECONDARY}/${sg}.kv" ]; then
        agsbx_tx_snapshot_file "state_sec_${sg}" "${AGSBX_DIR_SECONDARY}/${sg}.kv" || snap_ok=0
      fi
      idx=$(( idx + 1 ))
    done
  fi

  [ "$need_tpaths" != 'yes' ] || agsbx_tx_snapshot_file 'state_tpaths' "${AGSBX_FILE_STATE_PATHS}" || snap_ok=0
  [ "$need_tls" != 'yes' ]    || agsbx_tx_snapshot_file 'certs_active' "${AGSBX_FILE_CERT_ACTIVE}" || snap_ok=0
  if [ -n "$stage_ext_src" ]; then
    agsbx_fs_ensure_dir "${AGSBX_DIR_CERT_EXTERNAL}" 0700 "${AGSBX_ROOT}" || snap_ok=0
    agsbx_tx_snapshot_file 'certs_ext_src' "${AGSBX_FILE_CERT_EXTERNAL_KV}" || snap_ok=0
  fi

  if [ -n "$hop_specs" ]; then
    if command -v crontab >/dev/null 2>&1; then need_hop_cron='yes'
    else agsbx_log_warn "crontab not found; hop NAT rules will apply now but require crontab for @reboot persistence"
    fi
  elif [ "$prev_hop_managed" = 'yes' ] && command -v crontab >/dev/null 2>&1; then
    remove_hop_cron='yes'
  fi

  if [ "$need_argo" = 'yes' ] && [ "$argo_mode" = 'temporary' ]; then
    if command -v crontab >/dev/null 2>&1; then need_argo_cron='yes'; fi
  elif [ -f "${AGSBX_FILE_STATE_ARGO}" ] && command -v crontab >/dev/null 2>&1; then
    remove_argo_cron='yes'
  fi

  if [ "$cert_need_cron" = 'yes' ] || [ "$need_hop_cron" = 'yes' ] || [ "$remove_hop_cron" = 'yes' ] \
    || [ "$need_argo_cron" = 'yes' ] || [ "$remove_argo_cron" = 'yes' ] || [ "$sub_need_cron" = 'yes' ]; then
    local cron_snap_rc=0
    agsbx_tx_snapshot_cron 'cron_managed' || cron_snap_rc=$?
    if [ "$cron_snap_rc" -eq 6 ]; then
      if [ "$cert_need_cron" = 'yes' ] && [ "$cert_source" != 'caddy' ]; then
        _agsbx_deploy_fail_abort 'missing_crontab_for_acme' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
        return "$rc"
      fi
      cert_need_cron='no'; need_hop_cron='no'; remove_hop_cron='no'; need_argo_cron='no'; remove_argo_cron='no'
    elif [ "$cron_snap_rc" -ne 0 ]; then
      snap_ok=0
    fi
  fi

  [ "$need_fw_hops" != 'yes' ] || agsbx_tx_snapshot_custom 'fw_hops' 'firewall_hop' || snap_ok=0
  [ "$ipv_act" != 'apply' ]    || agsbx_tx_snapshot_custom 'ip_policy' 'ip_policy' || snap_ok=0
  [ "$need_ufw_mieru" != 'yes' ] || agsbx_tx_snapshot_custom 'ufw_mieru' 'ufw_slot' 'mieru' || snap_ok=0

  for p in $xr_prof_list; do
    agsbx_tx_snapshot_file "prof_${p}" "${AGSBX_DIR_SECRETS}/xray-profiles/${p}.kv" || snap_ok=0
  done

  if [ "$need_xray" = 'yes' ] || [ "$retire_xray" = 'yes' ]; then
    agsbx_tx_snapshot_file 'cfg_xray' "${AGSBX_DIR_CONFIG}/xray.json" || snap_ok=0
    agsbx_tx_snapshot_file 'unit_xray' "$unit_xr_path" || snap_ok=0
    agsbx_tx_snapshot_service 'svc_xray' 'xray' || snap_ok=0
  fi
  if [ "$need_singbox" = 'yes' ] || [ "$retire_singbox" = 'yes' ]; then
    agsbx_tx_snapshot_file 'cfg_singbox' "${AGSBX_DIR_CONFIG}/sing-box.json" || snap_ok=0
    agsbx_tx_snapshot_file 'unit_singbox' "$unit_sb_path" || snap_ok=0
    agsbx_tx_snapshot_service 'svc_singbox' 'singbox' || snap_ok=0
  fi
  if { [ "$need_caddy" = 'yes' ] && [ "$caddy_preserved" != 'yes' ]; } || [ "$retire_caddy" = 'yes' ]; then
    agsbx_tx_snapshot_file 'cfg_caddy' "${AGSBX_DIR_CONFIG}/Caddyfile" || snap_ok=0
    agsbx_tx_snapshot_file 'unit_caddy' "$unit_caddy_path" || snap_ok=0
    agsbx_tx_snapshot_service 'svc_caddy' 'caddy' || snap_ok=0
  fi
  if [ "$need_mita" = 'yes' ] || [ "$retire_mita" = 'yes' ]; then
    local retire_rb_pkg=''
    if [ "$retire_mita" = 'yes' ] && [ -f "${AGSBX_FILE_STATE_MITA}" ]; then
      local r_ver='' r_fmt=''
      if agsbx_kv_load "${AGSBX_FILE_STATE_MITA}" DEPLOY_RET_MS 'mita_state' 1 2>/dev/null; then
        _agsbx_kv_get_into DEPLOY_RET_MS 'installed_ver' r_ver || r_ver=''
        _agsbx_kv_get_into DEPLOY_RET_MS 'pkg_fmt' r_fmt || r_fmt=''
        [ -n "$r_ver" ] && [ -n "$r_fmt" ] && retire_rb_pkg=$(agsbx_core_mita_find_verified_cached_pkg "$r_ver" "$r_fmt" 2>/dev/null) || retire_rb_pkg=''
      fi
    fi
    agsbx_tx_snapshot_file 'cfg_mita' "${AGSBX_DIR_CONFIG}/mita.json" || snap_ok=0
    agsbx_tx_snapshot_file 'state_mita' "${AGSBX_FILE_STATE_MITA}" || snap_ok=0
    agsbx_tx_snapshot_custom 'mita_dep' 'mita_dep' || snap_ok=0
    agsbx_tx_snapshot_custom 'mita_pkg' 'mita_pkg' "$retire_rb_pkg" || snap_ok=0
  fi
  if [ "$need_argo" = 'yes' ] || [ "$retire_argo" = 'yes' ] || [ -f "${AGSBX_FILE_STATE_ARGO}" ]; then
    agsbx_tx_snapshot_file 'state_argo' "${AGSBX_FILE_STATE_ARGO}" || snap_ok=0
    if [ "$need_argo" = 'yes' ] || [ "$retire_argo" = 'yes' ]; then
      agsbx_tx_snapshot_file 'unit_argo' "$unit_argo_path" || snap_ok=0
      agsbx_tx_snapshot_service 'svc_argo' 'cloudflared' || snap_ok=0
    fi
  fi
  if [ "$sub_en" = 'yes' ] || [ "$retire_sub" = 'yes' ]; then
    agsbx_tx_snapshot_file 'unit_sub_httpd' "$unit_sub_path" || snap_ok=0
    agsbx_tx_snapshot_service 'svc_sub_httpd' 'sub_httpd' || snap_ok=0
    agsbx_tx_snapshot_custom 'sub_state' 'sub_state' || snap_ok=0
  fi

  agsbx_tx_snapshot_file 'state_ports' "${AGSBX_FILE_STATE_PORTS}" || snap_ok=0
  agsbx_tx_snapshot_file 'state_deploy' "${AGSBX_FILE_STATE_DEPLOY}" || snap_ok=0
  agsbx_tx_snapshot_file 'meta_ver' "${AGSBX_FILE_VERSION_KV}" || snap_ok=0
  agsbx_tx_snapshot_file 'export_jh' "${AGSBX_DIR_EXPORT}/jh.txt" || snap_ok=0
  agsbx_tx_snapshot_file 'export_clmi' "${AGSBX_DIR_EXPORT}/clmi.yaml" || snap_ok=0
  agsbx_tx_snapshot_file 'export_xdns' "${AGSBX_DIR_EXPORT}/xdns-client.json" || snap_ok=0
  agsbx_tx_snapshot_file 'export_xicmp' "${AGSBX_DIR_EXPORT}/xicmp-client.json" || snap_ok=0
  agsbx_tx_snapshot_file 'export_xdrive' "${AGSBX_DIR_EXPORT}/xdrive-client.json" || snap_ok=0

  if [ "$snap_ok" -ne 1 ]; then
    _agsbx_deploy_fail_abort 'stage3_snapshot_incomplete' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  fi

  if [ "$need_xray" = 'yes' ]; then
    if agsbx_kv_load "${AGSBX_TX_SNAPSHOT_DIR}/svc/svc_xray.kv" DEPLOY_SNAP_XR 'svc_snapshot' 1 2>/dev/null; then
      _agsbx_kv_get_into DEPLOY_SNAP_XR 'active_state' prev_xr_active || prev_xr_active='not-found'
    fi
    [ "$prev_xr_active" = 'active' ] && xr_svc_act='restart' || xr_svc_act='start'
  fi
  if [ "$need_singbox" = 'yes' ]; then
    if agsbx_kv_load "${AGSBX_TX_SNAPSHOT_DIR}/svc/svc_singbox.kv" DEPLOY_SNAP_SB 'svc_snapshot' 1 2>/dev/null; then
      _agsbx_kv_get_into DEPLOY_SNAP_SB 'active_state' prev_sb_active || prev_sb_active='not-found'
    fi
    [ "$prev_sb_active" = 'active' ] && sb_svc_act='restart' || sb_svc_act='start'
  fi
  if [ "$need_caddy" = 'yes' ] && [ "$caddy_preserved" != 'yes' ]; then
    if agsbx_kv_load "${AGSBX_TX_SNAPSHOT_DIR}/svc/svc_caddy.kv" DEPLOY_SNAP_CD 'svc_snapshot' 1 2>/dev/null; then
      _agsbx_kv_get_into DEPLOY_SNAP_CD 'active_state' prev_caddy_active || prev_caddy_active='not-found'
    fi
    [ "$prev_caddy_active" = 'active' ] && caddy_svc_act='restart' || caddy_svc_act='start'
  fi
  if [ "$need_argo" = 'yes' ]; then
    if agsbx_kv_load "${AGSBX_TX_SNAPSHOT_DIR}/svc/svc_argo.kv" DEPLOY_SNAP_AR 'svc_snapshot' 1 2>/dev/null; then
      _agsbx_kv_get_into DEPLOY_SNAP_AR 'active_state' prev_argo_active || prev_argo_active='not-found'
    fi
    [ "$prev_argo_active" = 'active' ] && argo_svc_act='restart' || argo_svc_act='start'
  fi
  if [ "$sub_en" = 'yes' ]; then
    if agsbx_kv_load "${AGSBX_TX_SNAPSHOT_DIR}/svc/svc_sub_httpd.kv" DEPLOY_SNAP_SUB 'svc_snapshot' 1 2>/dev/null; then
      _agsbx_kv_get_into DEPLOY_SNAP_SUB 'active_state' prev_sub_active || prev_sub_active='not-found'
    fi
  fi

  _agsbx_deploy_abort_if_signaled "$we_acquired_lock" "$created_cert_gen_dir" || return $?
  agsbx_ui_step_ok '交易切換快照建立完成'

  # === STAGE 4: Dependency-Ordered Cutover (INTENT -> ACT -> DONE) ===
  agsbx_ui_step "[4/6] 切換設定、安裝系統套件並啟動服務"
  agsbx_tx_advance_stage 'STAGE_4_CUTOVER' || {
    rc=$?
    _agsbx_deploy_fail_abort 'stage4_advance_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  }

  local cut_ok=1
  [ "$need_install_xr" != 'yes' ]    || agsbx_tx_apply_file 'xray_bin' "$cand_xray_bin" "${AGSBX_DIR_BIN}/xray" 0700 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_install_sb" != 'yes' ]    || agsbx_tx_apply_file 'singbox_bin' "$cand_sb_bin" "${AGSBX_DIR_BIN}/sing-box" 0700 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_install_caddy" != 'yes' ] || agsbx_tx_apply_file 'caddy_bin' "$cand_caddy_bin" "${AGSBX_DIR_BIN}/caddy" 0700 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_install_cf" != 'yes' ]    || agsbx_tx_apply_file 'cf_bin' "$cand_cf_bin" "${AGSBX_DIR_BIN}/cloudflared" 0700 || cut_ok=0

  [ "$cut_ok" -ne 1 ] || [ "$need_uuid" != 'yes' ]     || agsbx_tx_apply_file 'sec_uuid' "${stage_sec}/uuid" "${AGSBX_DIR_SECRETS}/uuid" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_re_xr" != 'yes' ]    || agsbx_tx_apply_file 'sec_reality_xray' "${stage_sec}/reality-xray.kv" "${AGSBX_DIR_SECRETS}/reality-xray.kv" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_re_sb" != 'yes' ]    || agsbx_tx_apply_file 'sec_reality_sb' "${stage_sec}/reality-singbox.kv" "${AGSBX_DIR_SECRETS}/reality-singbox.kv" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_vlessenc" != 'yes' ] || agsbx_tx_apply_file 'sec_vlessenc_xray' "${stage_sec}/vlessenc-xray.kv" "${AGSBX_DIR_SECRETS}/vlessenc-xray.kv" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_obfs" != 'yes' ]     || agsbx_tx_apply_file 'sec_obfs_pass' "${stage_sec}/obfs_pass" "${AGSBX_DIR_SECRETS}/obfs_pass" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_ss" != 'yes' ]       || agsbx_tx_apply_file 'sec_ss2022' "${stage_sec}/ss2022.kv" "${AGSBX_DIR_SECRETS}/ss2022.kv" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_socks" != 'yes' ]    || agsbx_tx_apply_file 'sec_socks' "${stage_sec}/socks.kv" "${AGSBX_DIR_SECRETS}/socks.kv" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ -z "$warp_rule" ]           || agsbx_tx_apply_file 'sec_warp' "${stage_sec}/warp.kv" "${AGSBX_FILE_SECRET_WARP}" 0600 || cut_ok=0
  if [ "$cut_ok" -eq 1 ] && [ "$need_caddy" = 'yes' ] && [ "$caddy_preserved" != 'yes' ]; then
    agsbx_tx_apply_file 'sec_naive' "${stage_sec}/naive.kv" "${AGSBX_FILE_SECRET_NAIVE}" 0600 || cut_ok=0
  fi
  [ "$cut_ok" -ne 1 ] || [ "$need_mita" != 'yes' ]     || agsbx_tx_apply_file 'sec_mieru' "${stage_sec}/mieru.kv" "${AGSBX_FILE_SECRET_MIERU}" 0600 || cut_ok=0
  if [ "$cut_ok" -eq 1 ] && [ "$need_argo" = 'yes' ] && [ "$argo_mode" = 'fixed' ]; then
    agsbx_tx_apply_file 'sec_argo_tok' "${stage_sec}/argo.token" "${AGSBX_FILE_SECRET_ARGO_TOKEN}" 0600 || cut_ok=0
  fi
  [ "$cut_ok" -ne 1 ] || [ "$need_tpaths" != 'yes' ]   || agsbx_tx_apply_file 'state_tpaths' "$stage_tpaths" "${AGSBX_FILE_STATE_PATHS}" 0600 || cut_ok=0

  # Apply or remove secondary state & bridge credentials
  if [ "$cut_ok" -eq 1 ]; then
    if [ "$has_secondary" = 'yes' ] && [ -f "${stage_sec_state}/index.kv" ]; then
      agsbx_tx_apply_file 'state_sec_idx' "${stage_sec_state}/index.kv" "${AGSBX_DIR_SECONDARY}/index.kv" 0600 || cut_ok=0
      idx=1
      while [ "$cut_ok" -eq 1 ] && [ "$idx" -le 16 ]; do
        local sg="b${idx}"
        if [ -f "${stage_sec_state}/${sg}.kv" ]; then
          agsbx_tx_apply_file "state_sec_${sg}" "${stage_sec_state}/${sg}.kv" "${AGSBX_DIR_SECONDARY}/${sg}.kv" 0600 || cut_ok=0
        elif [ -f "${AGSBX_DIR_SECONDARY}/${sg}.kv" ]; then
          agsbx_tx_remove_file "state_sec_${sg}" "${AGSBX_DIR_SECONDARY}/${sg}.kv" || cut_ok=0
        fi
        idx=$(( idx + 1 ))
      done
      if [ "$cut_ok" -eq 1 ]; then
        if [ -f "${stage_sec}/secondary-bridges.kv" ]; then
          agsbx_tx_apply_file 'sec_bridges' "${stage_sec}/secondary-bridges.kv" "${AGSBX_FILE_SECRET_SEC_BRIDGES}" 0600 || cut_ok=0
        elif [ -f "${AGSBX_FILE_SECRET_SEC_BRIDGES}" ]; then
          agsbx_tx_remove_file 'sec_bridges' "${AGSBX_FILE_SECRET_SEC_BRIDGES}" || cut_ok=0
        fi
      fi
      if [ "$cut_ok" -eq 1 ]; then
        if [ -f "${stage_sec}/naive-sidecar.kv" ]; then
          agsbx_tx_apply_file 'sec_naive_sc' "${stage_sec}/naive-sidecar.kv" "${AGSBX_FILE_SECRET_NAIVE_SIDECAR}" 0600 || cut_ok=0
        elif [ -f "${AGSBX_FILE_SECRET_NAIVE_SIDECAR}" ]; then
          agsbx_tx_remove_file 'sec_naive_sc' "${AGSBX_FILE_SECRET_NAIVE_SIDECAR}" || cut_ok=0
        fi
      fi
    elif [ -n "$old_sec_groups" ] || [ -f "${AGSBX_DIR_SECONDARY}/index.kv" ]; then
      [ ! -f "${AGSBX_DIR_SECONDARY}/index.kv" ] || agsbx_tx_remove_file 'state_sec_idx' "${AGSBX_DIR_SECONDARY}/index.kv" || cut_ok=0
      idx=1
      while [ "$cut_ok" -eq 1 ] && [ "$idx" -le 16 ]; do
        local rsg="b${idx}"
        if [ -f "${AGSBX_DIR_SECONDARY}/${rsg}.kv" ]; then
          agsbx_tx_remove_file "state_sec_${rsg}" "${AGSBX_DIR_SECONDARY}/${rsg}.kv" || cut_ok=0
        fi
        idx=$(( idx + 1 ))
      done
      [ "$cut_ok" -ne 1 ] || [ ! -f "${AGSBX_FILE_SECRET_SEC_BRIDGES}" ] || agsbx_tx_remove_file 'sec_bridges' "${AGSBX_FILE_SECRET_SEC_BRIDGES}" || cut_ok=0
      [ "$cut_ok" -ne 1 ] || [ ! -f "${AGSBX_FILE_SECRET_NAIVE_SIDECAR}" ] || agsbx_tx_remove_file 'sec_naive_sc' "${AGSBX_FILE_SECRET_NAIVE_SIDECAR}" || cut_ok=0
    fi
  fi

  # Stop retired cores before starting new ones (NEVER stops preserved Caddy!)
  if [ "$cut_ok" -eq 1 ]; then
    local _ret_lbl=''
    [ "$retire_argo" != 'yes' ]    || _ret_lbl="${_ret_lbl}${_ret_lbl:+ }cloudflared"
    [ "$retire_sub" != 'yes' ]     || _ret_lbl="${_ret_lbl}${_ret_lbl:+ }sub_httpd"
    [ "$retire_xray" != 'yes' ]    || _ret_lbl="${_ret_lbl}${_ret_lbl:+ }xray"
    [ "$retire_singbox" != 'yes' ] || _ret_lbl="${_ret_lbl}${_ret_lbl:+ }singbox"
    [ "$retire_caddy" != 'yes' ]   || _ret_lbl="${_ret_lbl}${_ret_lbl:+ }caddy"
    [ "$retire_mita" != 'yes' ]    || _ret_lbl="${_ret_lbl}${_ret_lbl:+ }mita"
    [ -z "$_ret_lbl" ] || agsbx_ui_step_note "正在停止並清理已停用的舊服務：${_ret_lbl}..."
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$retire_argo" = 'yes' ]; then
    agsbx_tx_apply_service_action 'svc_argo' 'cloudflared' 'stop' \
      && agsbx_tx_apply_service_action 'svc_argo' 'cloudflared' 'disable' || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$retire_sub" = 'yes' ]; then
    : > "${AGSBX_TX_STAGING_DIR}/sub_retire.flag" || cut_ok=0
    if [ "$cut_ok" -eq 1 ]; then
      agsbx_tx_apply_service_action 'svc_sub_httpd' 'sub_httpd' 'stop' \
        && agsbx_tx_apply_service_action 'svc_sub_httpd' 'sub_httpd' 'disable' \
        && agsbx_tx_apply_custom 'sub_state' 'sub_state' 'retire' || cut_ok=0
    fi
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$retire_xray" = 'yes' ]; then
    agsbx_tx_apply_service_action 'svc_xray' 'xray' 'stop' \
      && agsbx_tx_apply_service_action 'svc_xray' 'xray' 'disable' || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$retire_singbox" = 'yes' ]; then
    agsbx_tx_apply_service_action 'svc_singbox' 'singbox' 'stop' \
      && agsbx_tx_apply_service_action 'svc_singbox' 'singbox' 'disable' || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$retire_caddy" = 'yes' ]; then
    agsbx_tx_apply_service_action 'svc_caddy' 'caddy' 'stop' \
      && agsbx_tx_apply_service_action 'svc_caddy' 'caddy' 'disable' || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$retire_mita" = 'yes' ]; then
    agsbx_tx_apply_custom 'mita_dep' 'mita_dep' 'off' \
      && agsbx_tx_apply_custom 'mita_pkg' 'mita_pkg' 'uninstall_pkg' \
      && agsbx_tx_remove_file 'state_mita' "${AGSBX_FILE_STATE_MITA}" \
      && agsbx_tx_remove_file 'cfg_mita' "${AGSBX_DIR_CONFIG}/mita.json" || cut_ok=0
  fi

  # Apply host IP policy BEFORE starting services (#06)
  if [ "$cut_ok" -eq 1 ] && [ "$ipv_act" = 'apply' ]; then
    agsbx_ui_step_note "正在套用本機 IP 出站偏好策略（ipv=${ipv_val}）..."
    agsbx_tx_apply_custom 'ip_policy' 'ip_policy' "$ipv_val" || cut_ok=0
    [ "$cut_ok" -ne 1 ] || agsbx_ui_step_ok "本機 IP 策略（ipv=${ipv_val}）已套用"
  fi

  # Step 4A: Start Sing-box FIRST if any bridge/sidecar is needed (and not deferred by Class B/Caddy cert)
  local sb_started_early='no'
  if [ "$cut_ok" -eq 1 ] && [ "$sec_any_bridge" = 'yes' ] && [ "$dummy_active" = 'no' ]; then
    agsbx_ui_step_note '正在優先啟動 Sing-box 本地橋接核心...'
    agsbx_tx_apply_file 'cfg_singbox' "${AGSBX_TX_STAGING_DIR}/sing-box.json" "${AGSBX_DIR_CONFIG}/sing-box.json" 0600 \
      && agsbx_tx_apply_service_unit 'unit_singbox' 'singbox' 'Airgosbx Sing-box Core Service' \
        "${AGSBX_DIR_BIN}/sing-box run -c ${AGSBX_DIR_CONFIG}/sing-box.json" '' '' \
      && agsbx_svc_daemon_reload_if_needed 'no' \
      && agsbx_tx_apply_service_action 'svc_singbox' 'singbox' 'enable' \
      && agsbx_tx_apply_service_action 'svc_singbox' 'singbox' "$sb_svc_act" || cut_ok=0
    if [ "$cut_ok" -eq 1 ]; then
      agsbx_sec_wait_bridge_ready any "${AGSBX_DIR_SECONDARY}" "${AGSBX_DIR_SECRETS}" || cut_ok=0
      sb_started_early='yes'
      [ "$cut_ok" -ne 1 ] || agsbx_ui_step_ok 'Sing-box 核心與本地橋接埠已就緒'
    fi
  fi

  # Step 4B: Start Caddy (if enabled and NOT preserved) — runs BEFORE dependent TLS cores when cert_deferred_caddy=yes!
  local caddy_extra_u='' caddy_extra_s=''
  if [ "$cut_ok" -eq 1 ] && [ "$need_caddy" = 'yes' ] && [ "$caddy_preserved" != 'yes' ]; then
    agsbx_ui_step_note "正在套用 Caddyfile 並啟動 Caddy (NaiveProxy) 服務..."
    if [ "$sec_naive_sidecar" = 'yes' ]; then
      caddy_extra_u=$(printf 'Wants=agsbx-singbox.service\nAfter=agsbx-singbox.service')
    fi
    caddy_extra_s=$(printf 'Type=notify\nExecReload=%s reload --config %s --adapter caddyfile --force\nAmbientCapabilities=CAP_NET_BIND_SERVICE' \
      "${AGSBX_DIR_BIN}/caddy" "${AGSBX_DIR_CONFIG}/Caddyfile")
    agsbx_tx_apply_file 'cfg_caddy' "${AGSBX_TX_STAGING_DIR}/Caddyfile" "${AGSBX_DIR_CONFIG}/Caddyfile" 0600 \
      && agsbx_tx_apply_service_unit 'unit_caddy' 'caddy' 'Airgosbx Caddy NaiveProxy Service' \
        "${AGSBX_DIR_BIN}/caddy run --environ --config ${AGSBX_DIR_CONFIG}/Caddyfile --adapter caddyfile" \
        "$caddy_extra_u" "$caddy_extra_s" \
      && agsbx_svc_daemon_reload_if_needed 'no' \
      && agsbx_tx_apply_service_action 'svc_caddy' 'caddy' 'enable' \
      && agsbx_tx_apply_service_action 'svc_caddy' 'caddy' "$caddy_svc_act" || cut_ok=0
    [ "$cut_ok" -ne 1 ] || agsbx_ui_step_ok 'Caddy (NaiveProxy) 服務已啟動'
  fi

  # Deferred Caddy shared cert import: wait for Caddy to issue cert, import immutable generation, re-render dependent cores
  if [ "$cut_ok" -eq 1 ] && [ "$cert_deferred_caddy" = 'yes' ]; then
    agsbx_ui_step_note "正在等待 Caddy 自動簽發並匯入 ${naive_domain} TLS 憑證..."
    agsbx_core_caddy_wait_and_import_cert "$naive_domain" "${AGSBX_DIR_CERTS}" DEPLOY_CERT "$cert_prev_gen" "${AGSBX_DIR_CERT_CADDY}" \
      && agsbx_cert_write_active_kv "$stage_cert_active" DEPLOY_CERT || cut_ok=0
    if [ "$cut_ok" -eq 1 ]; then
      if [ "$(agsbx_kv_get DEPLOY_CERT 'created_gen' 2>/dev/null)" = 'yes' ]; then
        _agsbx_kv_get_into DEPLOY_CERT 'generation' created_gen_id || created_gen_id=''
        [ -z "$created_gen_id" ] || created_cert_gen_dir="${AGSBX_DIR_CERT_RELEASES}/${created_gen_id}"
      fi
      _agsbx_kv_get_into DEPLOY_CERT 'generation' cert_cur_gen || cert_cur_gen=''
      _agsbx_kv_get_into DEPLOY_CERT 'previous_generation' cert_prev_gen || cert_prev_gen=''
      _agsbx_kv_get_into DEPLOY_CERT 'sni' cert_sni || cert_sni="$naive_domain"
      _agsbx_kv_get_into DEPLOY_CERT 'sha256' cert_sha || cert_sha=''
      _agsbx_kv_get_into DEPLOY_CERT 'cert_path' cert_path || cert_path=''
      _agsbx_kv_get_into DEPLOY_CERT 'key_path' key_path || key_path=''
      agsbx_cert_print_info DEPLOY_CERT 'Caddy ACME 共用憑證匯入成功' || true
      if [ "$need_xray" = 'yes' ]; then
        "$xr_render" "${AGSBX_TX_STAGING_DIR}/xray.json" "$stage_sec" '' '' "$cand_xray_bin" \
          "$stage_tpaths" "${AGSBX_DIR_CERTS}" "$stage_cert_active" "$stage_xdrive_json" "$stage_sec_state" "${stage_sec}/warp.kv" \
          && "$xr_validate" "${AGSBX_TX_STAGING_DIR}/xray.json" "$cand_xray_bin" || cut_ok=0
      fi
      if [ "$cut_ok" -eq 1 ] && [ "$need_singbox" = 'yes' ]; then
        "$sb_render" "${AGSBX_TX_STAGING_DIR}/sing-box.json" "$stage_sec" '' '' "$cand_sb_bin" \
          "$stage_tpaths" "${AGSBX_DIR_CERTS}" "$stage_cert_active" "$stage_sec_state" "${stage_sec}/warp.kv" \
          && "$sb_validate" "${AGSBX_TX_STAGING_DIR}/sing-box.json" "$cand_sb_bin" "$stage_sec" || cut_ok=0
      fi
    fi
  fi

  # Step 4C: Class B ACME issuance (stop conflicting managed services, issue real cert, re-render)
  if [ "$cut_ok" -eq 1 ] && [ "$cert_class_b" = 'yes' ]; then
    agsbx_ui_step_note "正在暫停佔用驗證埠的核心以申請 ACME 憑證..."
    if [ "$prev_xr_active" = 'active' ] || [ "$retire_xray" = 'yes' ]; then
      agsbx_tx_apply_service_action 'svc_xray' 'xray' 'stop' || cut_ok=0
    fi
    if [ "$cut_ok" -eq 1 ] && { [ "$prev_sb_active" = 'active' ] || [ "$retire_singbox" = 'yes' ]; }; then
      agsbx_tx_apply_service_action 'svc_singbox' 'singbox' 'stop' || cut_ok=0
    fi
    if [ "$cut_ok" -eq 1 ]; then
      agsbx_cert_prepare_for_deploy DEPLOY_CERT_PLAN "$stage_cert_active" "${AGSBX_DIR_CERTS}" DEPLOY_CERT || cut_ok=0
    fi
    if [ "$cut_ok" -eq 1 ]; then
      if [ "$(agsbx_kv_get DEPLOY_CERT 'created_gen' 2>/dev/null)" = 'yes' ]; then
        _agsbx_kv_get_into DEPLOY_CERT 'generation' created_gen_id || created_gen_id=''
        [ -z "$created_gen_id" ] || created_cert_gen_dir="${AGSBX_DIR_CERT_RELEASES}/${created_gen_id}"
      fi
      _agsbx_kv_get_into DEPLOY_CERT 'generation' cert_cur_gen || cert_cur_gen=''
      _agsbx_kv_get_into DEPLOY_CERT 'previous_generation' cert_prev_gen || cert_prev_gen=''
      _agsbx_kv_get_into DEPLOY_CERT 'sni' cert_sni || cert_sni="$cert_sni"
      _agsbx_kv_get_into DEPLOY_CERT 'sha256' cert_sha || cert_sha=''
      _agsbx_kv_get_into DEPLOY_CERT 'cert_path' cert_path || cert_path=''
      _agsbx_kv_get_into DEPLOY_CERT 'key_path' key_path || key_path=''
      agsbx_cert_print_info DEPLOY_CERT 'ACME 正式憑證申請成功' || true
    fi
    if [ "$cut_ok" -eq 1 ] && [ "$need_xray" = 'yes' ]; then
      "$xr_render" "${AGSBX_TX_STAGING_DIR}/xray.json" "$stage_sec" '' '' "$cand_xray_bin" \
        "$stage_tpaths" "${AGSBX_DIR_CERTS}" "$stage_cert_active" "$stage_xdrive_json" "$stage_sec_state" "${stage_sec}/warp.kv" \
        && "$xr_validate" "${AGSBX_TX_STAGING_DIR}/xray.json" "$cand_xray_bin" || cut_ok=0
    fi
    if [ "$cut_ok" -eq 1 ] && [ "$need_singbox" = 'yes' ]; then
      "$sb_render" "${AGSBX_TX_STAGING_DIR}/sing-box.json" "$stage_sec" '' '' "$cand_sb_bin" \
        "$stage_tpaths" "${AGSBX_DIR_CERTS}" "$stage_cert_active" "$stage_sec_state" "${stage_sec}/warp.kv" \
        && "$sb_validate" "${AGSBX_TX_STAGING_DIR}/sing-box.json" "$cand_sb_bin" "$stage_sec" || cut_ok=0
    fi
  fi

  [ "$cut_ok" -ne 1 ] || [ "$need_tls" != 'yes' ] || agsbx_tx_apply_file 'certs_active' "$stage_cert_active" "${AGSBX_FILE_CERT_ACTIVE}" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ -z "$stage_ext_src" ]  || agsbx_tx_apply_file 'certs_ext_src' "$stage_ext_src" "${AGSBX_FILE_CERT_EXTERNAL_KV}" 0600 || cut_ok=0

  if [ "$cut_ok" -eq 1 ]; then
    for p in $xr_prof_list; do
      agsbx_tx_apply_file "prof_${p}" "${stage_sec}/xray-profiles/${p}.kv" "${AGSBX_DIR_SECRETS}/xray-profiles/${p}.kv" 0600 || { cut_ok=0; break; }
    done
  fi

  # Step 4D: Apply configs, units, and start remaining cores (Sing-box -> Xray -> Mita)
  if [ "$cut_ok" -eq 1 ] && [ "$need_singbox" = 'yes' ] && [ "$sb_started_early" != 'yes' ]; then
    agsbx_ui_step_note "正在套用 Sing-box 設定並啟動服務..."
    agsbx_tx_apply_file 'cfg_singbox' "${AGSBX_TX_STAGING_DIR}/sing-box.json" "${AGSBX_DIR_CONFIG}/sing-box.json" 0600 \
      && agsbx_tx_apply_service_unit 'unit_singbox' 'singbox' 'Airgosbx Sing-box Core Service' \
        "${AGSBX_DIR_BIN}/sing-box run -c ${AGSBX_DIR_CONFIG}/sing-box.json" '' '' \
      && agsbx_svc_daemon_reload_if_needed 'no' \
      && agsbx_tx_apply_service_action 'svc_singbox' 'singbox' 'enable' \
      && agsbx_tx_apply_service_action 'svc_singbox' 'singbox' "$sb_svc_act" || cut_ok=0
    if [ "$cut_ok" -eq 1 ] && [ "$sec_any_bridge" = 'yes' ]; then
      agsbx_sec_wait_bridge_ready any "${AGSBX_DIR_SECONDARY}" "${AGSBX_DIR_SECRETS}" || cut_ok=0
    fi
    [ "$cut_ok" -ne 1 ] || agsbx_ui_step_ok 'Sing-box 服務已啟動'
  fi

  if [ "$cut_ok" -eq 1 ] && [ "$need_xray" = 'yes' ]; then
    agsbx_ui_step_note "正在套用 Xray 設定並啟動服務..."
    local xr_extra_u=''
    if [ "$sec_xr_bridge" = 'yes' ]; then
      xr_extra_u=$(printf 'Wants=agsbx-singbox.service\nAfter=agsbx-singbox.service')
    fi
    agsbx_tx_apply_file 'cfg_xray' "${AGSBX_TX_STAGING_DIR}/xray.json" "${AGSBX_DIR_CONFIG}/xray.json" 0600 \
      && agsbx_tx_apply_service_unit 'unit_xray' 'xray' 'Airgosbx Xray Core Service' \
        "${AGSBX_DIR_BIN}/xray run -c ${AGSBX_DIR_CONFIG}/xray.json" "$xr_extra_u" '' \
      && agsbx_svc_daemon_reload_if_needed 'no' \
      && agsbx_tx_apply_service_action 'svc_xray' 'xray' 'enable' \
      && agsbx_tx_apply_service_action 'svc_xray' 'xray' "$xr_svc_act" || cut_ok=0
    [ "$cut_ok" -ne 1 ] || agsbx_ui_step_ok 'Xray 服務已啟動'
  fi

  if [ "$cut_ok" -eq 1 ] && [ "$need_mita" = 'yes' ]; then
    agsbx_ui_step_note "正在安裝／套用 Mita (Mieru) 設定與防火牆規則..."
    local mita_dep_mode='off' mita_pkg_op='config_only' mita_pat='' mita_cu='no' mita_cg='no'
    local had_u_snap='no' had_g_snap='no' cached_pkg_base=''
    [ "$sec_mita_bridge" = 'yes' ] && mita_dep_mode='bridge'
    [ "$need_install_mita" = 'yes' ] && mita_pkg_op='install_pkg'
    agsbx_tx_apply_file 'cfg_mita' "${AGSBX_TX_STAGING_DIR}/mita.json" "${AGSBX_DIR_CONFIG}/mita.json" 0600 \
      && agsbx_tx_apply_custom 'mita_dep' 'mita_dep' "$mita_dep_mode" \
      && agsbx_svc_daemon_reload_if_needed 'no' \
      && agsbx_tx_apply_custom 'mita_pkg' 'mita_pkg' "$mita_pkg_op" "$cand_mita_pkg" "$mita_pkg_fmt" "${AGSBX_DIR_CONFIG}/mita.json" \
      && agsbx_tx_apply_custom 'ufw_mieru' 'ufw_slot' 'mieru' "$mieru_ufw_rule" 'Airgosbx-Mieru' || cut_ok=0
    if [ "$cut_ok" -eq 1 ]; then
      mita_pat=$(agsbx_core_mita_export_traffic_pattern) || cut_ok=0
    fi
    if [ "$cut_ok" -eq 1 ]; then
      if [ "$need_install_mita" = 'yes' ] && [ -f "$cand_mita_pkg" ]; then
        agsbx_core_mita_cache_pkg "$cand_mita_pkg" "$mita_ver" "$mita_pkg_fmt" >/dev/null || true
        cached_pkg_base="mita_${mita_ver}.${mita_pkg_fmt}"
      fi
      if agsbx_kv_load "${AGSBX_TX_SNAPSHOT_DIR}/custom/mita_pkg/pkg.kv" DEPLOY_MITA_PS 'mita_pkg_snapshot' 1 2>/dev/null; then
        _agsbx_kv_get_into DEPLOY_MITA_PS 'had_user' had_u_snap || had_u_snap='yes'
        _agsbx_kv_get_into DEPLOY_MITA_PS 'had_group' had_g_snap || had_g_snap='yes'
      fi
      if [ "$had_u_snap" = 'no' ] && _agsbx_mita_user_exists; then mita_cu='yes'; fi
      if [ "$had_g_snap" = 'no' ] && _agsbx_mita_group_exists; then mita_cg='yes'; fi
      if [ "$op" = 'rep' ] && [ -f "${AGSBX_FILE_STATE_MITA}" ]; then
        if agsbx_kv_load "${AGSBX_FILE_STATE_MITA}" DEPLOY_OLD_MS 'mita_state' 1 2>/dev/null; then
          [ "$had_u_snap" = 'no' ] || _agsbx_kv_get_into DEPLOY_OLD_MS 'created_user' mita_cu || mita_cu='no'
          [ "$had_g_snap" = 'no' ] || _agsbx_kv_get_into DEPLOY_OLD_MS 'created_group' mita_cg || mita_cg='no'
        fi
      fi
      local seed_val=''
      agsbx_core_mita_load_creds "${stage_sec}/mieru.kv" DEPLOY_MCRED || cut_ok=0
      _agsbx_kv_get_into DEPLOY_MCRED 'traffic_seed' seed_val || seed_val='1'
      agsbx_kv_clear DEPLOY_STG_MITA \
        && agsbx_kv_set DEPLOY_STG_MITA 'cleanup_pending' 'no' \
        && agsbx_kv_set DEPLOY_STG_MITA 'created_group' "$mita_cg" \
        && agsbx_kv_set DEPLOY_STG_MITA 'created_user' "$mita_cu" \
        && agsbx_kv_set DEPLOY_STG_MITA 'handshake' "$mieru_hs" \
        && agsbx_kv_set DEPLOY_STG_MITA 'hint' "$mieru_hint" \
        && agsbx_kv_set DEPLOY_STG_MITA 'idle' "$mieru_idle" \
        && agsbx_kv_set DEPLOY_STG_MITA 'installed_ver' "$mita_ver" \
        && agsbx_kv_set DEPLOY_STG_MITA 'managed' 'yes' \
        && agsbx_kv_set DEPLOY_STG_MITA 'mtu' "$mieru_mtu" \
        && agsbx_kv_set DEPLOY_STG_MITA 'mux' "$mieru_mux" \
        && agsbx_kv_set DEPLOY_STG_MITA 'pkg_cache_file' "$cached_pkg_base" \
        && agsbx_kv_set DEPLOY_STG_MITA 'pkg_fmt' "$mita_pkg_fmt" \
        && agsbx_kv_set DEPLOY_STG_MITA 'port' "$mieru_port" \
        && agsbx_kv_set DEPLOY_STG_MITA 'port_range' "$mieru_range" \
        && agsbx_kv_set DEPLOY_STG_MITA 'protocol' "$mieru_proto" \
        && agsbx_kv_set DEPLOY_STG_MITA 'traffic_pattern' "$mita_pat" \
        && agsbx_kv_set DEPLOY_STG_MITA 'traffic_seed' "$seed_val" \
        && agsbx_kv_set DEPLOY_STG_MITA 'unlock' "$mieru_unlock" \
        && agsbx_kv_write "${AGSBX_TX_STAGING_DIR}/mita.kv" DEPLOY_STG_MITA 'mita_state' 1 0600 \
        && agsbx_tx_apply_file 'state_mita' "${AGSBX_TX_STAGING_DIR}/mita.kv" "${AGSBX_FILE_STATE_MITA}" 0600 || cut_ok=0
    fi
    if [ "$cut_ok" -eq 1 ]; then
      agsbx_ui_step_ok 'Mita (Mieru) 服務與 UFW 防火牆規則已生效'
      if agsbx_ui_progress_enabled && command -v timedatectl >/dev/null 2>&1; then
        local _ntp_sync=''
        _ntp_sync=$(LC_ALL=C timedatectl show -p NTPSynchronized --value 2>/dev/null) || _ntp_sync=''
        if [ "$_ntp_sync" = 'no' ]; then
          agsbx_ui_step_warn '本機 NTP 時間尚未同步：Mieru 協議對時間偏差敏感（建議誤差 < 30 秒），請確認系統時間正確。'
        fi
      fi
    fi
  elif [ "$cut_ok" -eq 1 ] && [ "$retire_mita" = 'yes' ]; then
    agsbx_tx_apply_custom 'ufw_mieru' 'ufw_slot' 'mieru' '' 'Airgosbx-Mieru' || cut_ok=0
  fi

  # Step 4E: Start Cloudflared (Argo) AFTER origin core is active; wait for temp domain if temporary (R3-19)
  if [ "$cut_ok" -eq 1 ] && [ "$need_argo" = 'yes' ]; then
    agsbx_ui_step_note "正在啟動 Cloudflared (Argo ${argo_mode} 隧道)..."
    local argo_exec='' argo_extra_u=''
    argo_exec=$(agsbx_argo_build_exec_start "$argo_mode" "$argo_origin_port" "${AGSBX_DIR_BIN}/cloudflared" "${AGSBX_FILE_SECRET_ARGO_TOKEN}") || cut_ok=0
    if [ "$argo_origin_core" = 'xray' ]; then
      argo_extra_u='After=agsbx-xray.service'
    elif [ "$argo_origin_core" = 'singbox' ]; then
      argo_extra_u='After=agsbx-singbox.service'
    fi
    if [ "$cut_ok" -eq 1 ]; then
      [ "$argo_mode" != 'temporary' ] || : > "${AGSBX_DIR_LOGS}/cloudflared.log"
      agsbx_tx_apply_service_unit 'unit_argo' 'cloudflared' 'Airgosbx Cloudflare Argo Tunnel Service' \
        "$argo_exec" "$argo_extra_u" '' \
        && agsbx_svc_daemon_reload_if_needed 'no' \
        && agsbx_tx_apply_service_action 'svc_argo' 'cloudflared' 'enable' \
        && agsbx_tx_apply_service_action 'svc_argo' 'cloudflared' "$argo_svc_act" || cut_ok=0
    fi
    if [ "$cut_ok" -eq 1 ] && [ "$argo_mode" = 'temporary' ]; then
      argo_domain=$(agsbx_argo_wait_temp_domain "${AGSBX_DIR_LOGS}/cloudflared.log") || cut_ok=0
      if [ "$cut_ok" -eq 1 ]; then
        agsbx_argo_write_state "${AGSBX_TX_STAGING_DIR}/argo.kv" 'temporary' "$argo_target" "$argo_origin_core" "$argo_origin_port" "$argo_domain" \
          && agsbx_kv_set DEPLOY_STG_DEP 'argo_domain' "$argo_domain" \
          && agsbx_kv_write "${AGSBX_TX_STAGING_DIR}/deployment.kv" DEPLOY_STG_DEP 'deployment' 1 0600 || cut_ok=0
      fi
    elif [ "$cut_ok" -eq 1 ]; then
      agsbx_ui_step_ok "Cloudflared (Argo 固定隧道) 服務已啟動（${argo_domain}）"
    fi
    if [ "$cut_ok" -eq 1 ]; then
      agsbx_tx_apply_file 'state_argo' "${AGSBX_TX_STAGING_DIR}/argo.kv" "${AGSBX_FILE_STATE_ARGO}" 0600 || cut_ok=0
    fi
  elif [ "$cut_ok" -eq 1 ] && [ -f "${AGSBX_FILE_STATE_ARGO}" ]; then
    agsbx_tx_remove_file 'state_argo' "${AGSBX_FILE_STATE_ARGO}" || cut_ok=0
  fi

  # Step 4F: Render deferred jh.txt & clmi.yaml (now that real certs, Mieru traffic-pattern, and Argo domain exist) & apply state/exports
  if [ "$cut_ok" -eq 1 ] && [ "$has_sub_uri" = 'yes' ] && [ "$defer_jh" = 'yes' ]; then
    local stg_sb_b=''
    [ "$need_singbox" = 'yes' ] && stg_sb_b="${AGSBX_DIR_CONFIG}/sing-box.json"
    agsbx_export_render_jh_file "${AGSBX_TX_STAGING_DIR}/jh.txt" "$server_addr" "$node_name" "$stage_sec" \
      PLAN "$protos" "$stage_tpaths" "${AGSBX_DIR_CERTS}" "$stage_cert_active" DEPLOY_STG_DEP "$stg_sb_b" "${AGSBX_FILE_STATE_MITA}" || cut_ok=0
    if [ "$cut_ok" -eq 1 ] && declare -F agsbx_export_render_clash_yaml >/dev/null 2>&1; then
      clmi_rc=0
      agsbx_export_render_clash_yaml "${AGSBX_TX_STAGING_DIR}/clmi.yaml" "$server_addr" "$node_name" "$stage_sec" \
        PLAN "$protos" "$stage_tpaths" "${AGSBX_DIR_CERTS}" "$stage_cert_active" DEPLOY_STG_DEP "$stg_sb_b" "${AGSBX_FILE_STATE_MITA}" || clmi_rc=$?
      if [ "$clmi_rc" -eq 0 ]; then
        has_clash='yes'
        stage_clmi="${AGSBX_TX_STAGING_DIR}/clmi.yaml"
      elif [ "$clmi_rc" -ne "${AGSBX_EXPORT_CLASH_NONE:-10}" ]; then
        cut_ok=0
      fi
    fi
  fi

  if [ "$cut_ok" -eq 1 ]; then
    agsbx_tx_apply_file 'state_ports' "${AGSBX_TX_STAGING_DIR}/ports.kv" "${AGSBX_FILE_STATE_PORTS}" 0600 \
      && agsbx_tx_apply_file 'state_deploy' "${AGSBX_TX_STAGING_DIR}/deployment.kv" "${AGSBX_FILE_STATE_DEPLOY}" 0600 \
      && agsbx_tx_apply_file 'meta_ver' "${AGSBX_TX_STAGING_DIR}/version.kv" "${AGSBX_FILE_VERSION_KV}" 0600 || cut_ok=0
  fi

  if [ "$cut_ok" -eq 1 ]; then
    if [ "$has_sub_uri" = 'yes' ]; then
      agsbx_tx_apply_file 'export_jh' "${AGSBX_TX_STAGING_DIR}/jh.txt" "${AGSBX_DIR_EXPORT}/jh.txt" 0600 || cut_ok=0
    elif [ -e "${AGSBX_DIR_EXPORT}/jh.txt" ]; then
      agsbx_tx_remove_file 'export_jh' "${AGSBX_DIR_EXPORT}/jh.txt" || cut_ok=0
    fi
  fi
  if [ "$cut_ok" -eq 1 ]; then
    if [ "$has_clash" = 'yes' ]; then
      agsbx_tx_apply_file 'export_clmi' "${AGSBX_TX_STAGING_DIR}/clmi.yaml" "${AGSBX_DIR_EXPORT}/clmi.yaml" 0600 || cut_ok=0
    elif [ -e "${AGSBX_DIR_EXPORT}/clmi.yaml" ]; then
      # Full publish mode removes stale clmi.yaml when current protocols yield no Mihomo nodes (R3-01)
      agsbx_tx_remove_file 'export_clmi' "${AGSBX_DIR_EXPORT}/clmi.yaml" || cut_ok=0
    fi
  fi

  # Step 4G (Subscription Step 1 if deferred + Step 2): Write 7-field pending.kv, close public entry, atomic swap
  if [ "$cut_ok" -eq 1 ] && [ "$sub_en" = 'yes' ]; then
    agsbx_ui_step_note "正在切換 HTTPS 訂閱檔案與本地 CGI 閘道（埠 ${sub_port}）..."
    sub_cand_dir="${AGSBX_TX_STAGING_DIR}/sub_cand"
    if [ "$sub_staged" != 'yes' ]; then
      agsbx_sub_stage_and_verify_candidate "$sub_cand_dir" DEPLOY_SUB_PLAN "${AGSBX_TX_STAGING_DIR}/jh.txt" "$stage_clmi" \
        "$sub_port" "$sub_be_port" "$cert_sni" "$sub_tls_core" || cut_ok=0
      [ "$cut_ok" -ne 1 ] || sub_staged='yes'
    fi
    if [ "$cut_ok" -eq 1 ]; then
      if [ "$prev_sub_active" = 'active' ]; then
        # Record stop in WAL so pre-commit rollback Phase R3 restarts previously active sub_httpd when consistent
        agsbx_tx_apply_service_action 'svc_sub_httpd' 'sub_httpd' 'stop' || cut_ok=0
      fi
    fi
    if [ "$cut_ok" -eq 1 ]; then
      agsbx_tx_apply_custom 'sub_state' 'sub_state' 'publish' "$sub_cand_dir" \
        && agsbx_tx_apply_service_unit 'unit_sub_httpd' 'sub_httpd' 'Airgosbx Subscription Local HTTP Service' \
          "${AGSBX_FILE_SUB_START}" '' '' \
        && agsbx_svc_daemon_reload_if_needed 'no' || cut_ok=0
    fi
  fi
  if [ "$cut_ok" -eq 1 ]; then
    if [ "$has_xdns" = 'yes' ]; then
      agsbx_tx_apply_file 'export_xdns' "${AGSBX_TX_STAGING_DIR}/xdns-client.json" "${AGSBX_DIR_EXPORT}/xdns-client.json" 0600 || cut_ok=0
    elif [ -e "${AGSBX_DIR_EXPORT}/xdns-client.json" ]; then
      agsbx_tx_remove_file 'export_xdns' "${AGSBX_DIR_EXPORT}/xdns-client.json" || cut_ok=0
    fi
  fi
  if [ "$cut_ok" -eq 1 ]; then
    if [ "$has_xicmp" = 'yes' ]; then
      agsbx_tx_apply_file 'export_xicmp' "${AGSBX_TX_STAGING_DIR}/xicmp-client.json" "${AGSBX_DIR_EXPORT}/xicmp-client.json" 0600 || cut_ok=0
    elif [ -e "${AGSBX_DIR_EXPORT}/xicmp-client.json" ]; then
      agsbx_tx_remove_file 'export_xicmp' "${AGSBX_DIR_EXPORT}/xicmp-client.json" || cut_ok=0
    fi
  fi
  if [ "$cut_ok" -eq 1 ]; then
    if [ "$has_xdrive" = 'yes' ]; then
      agsbx_tx_apply_file 'export_xdrive' "$stage_xdrive_json" "${AGSBX_DIR_EXPORT}/xdrive-client.json" 0600 || cut_ok=0
    elif [ -e "${AGSBX_DIR_EXPORT}/xdrive-client.json" ]; then
      agsbx_tx_remove_file 'export_xdrive' "${AGSBX_DIR_EXPORT}/xdrive-client.json" || cut_ok=0
    fi
  fi

  if [ "$cut_ok" -eq 1 ] && [ "$need_fw_hops" = 'yes' ]; then
    agsbx_ui_step_note '正在套用／同步 Hysteria2 UDP 埠跳躍防火牆規則...'
    agsbx_tx_apply_custom 'fw_hops' 'firewall_hop' "$hop_specs" "$has_v6" || cut_ok=0
    if [ "$cut_ok" -eq 1 ]; then
      if [ -n "$hop_specs" ]; then
        agsbx_ui_step_ok 'Hysteria2 UDP 埠跳躍 NAT 規則已套用'
      else
        agsbx_ui_step_ok '舊有 UDP 埠跳躍規則已清理'
      fi
    fi
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$cert_need_cron" = 'yes' ]; then
    agsbx_tx_apply_cron_upsert 'cron_managed' 'cert_renew' '30 */6 * * *' \
      "${AGSBX_LAUNCHER_PATH} cert rotate >> ${AGSBX_DIR_LOGS}/cert_renewal.log 2>&1" || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$need_hop_cron" = 'yes' ]; then
    agsbx_tx_apply_cron_upsert 'cron_managed' 'hop_restore' '@reboot' \
      "${AGSBX_LAUNCHER_PATH} __restore_hops >> ${AGSBX_DIR_LOGS}/firewall_hops.log 2>&1" || cut_ok=0
  elif [ "$cut_ok" -eq 1 ] && [ "$remove_hop_cron" = 'yes' ]; then
    agsbx_tx_apply_cron_remove 'cron_managed' 'hop_restore' || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$need_argo_cron" = 'yes' ]; then
    agsbx_tx_apply_cron_upsert 'cron_managed' 'argo_temp_sync' '@reboot' \
      "${AGSBX_LAUNCHER_PATH} __sync_argo_temp >> ${AGSBX_DIR_LOGS}/argo_sync.log 2>&1" || cut_ok=0
  elif [ "$cut_ok" -eq 1 ] && [ "$remove_argo_cron" = 'yes' ]; then
    agsbx_tx_apply_cron_remove 'cron_managed' 'argo_temp_sync' || cut_ok=0
  fi

  if [ "$cut_ok" -ne 1 ]; then
    _agsbx_deploy_fail_abort 'stage4_cutover_failed' 4 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  fi

  _agsbx_deploy_abort_if_signaled "$we_acquired_lock" "$created_cert_gen_dir" || return $?

  # === STAGE 5: Full Multi-Core Health Verification Matrix ===
  agsbx_ui_step "[5/6] 執行多核心健康檢查、TLS 指紋驗證與訂閱迴路測試"
  agsbx_tx_advance_stage 'STAGE_5_VERIFY' || {
    rc=$?
    _agsbx_deploy_fail_abort 'stage5_advance_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  }

  [[ "$max_retries" =~ $re_pos ]] || max_retries=5
  [[ "$retry_interval" =~ $re_pos ]] || retry_interval=1
  local _h_wait_max=0
  _h_wait_max=$(( max_retries * retry_interval ))
  agsbx_ui_wait_start '正在驗證多核心進程、監聽埠與 TLS 指紋（通過後立即退出）' "$_h_wait_max"
  retries=0
  while [ "$retries" -lt "$max_retries" ]; do
    retries=$(( retries + 1 ))
    health_rc=0
    if [ "$need_singbox" = 'yes' ]; then
      "$sb_health" PLAN "$protos" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ] && [ "$need_xray" = 'yes' ]; then
      "$xr_health" PLAN "$protos" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ] && [ "$need_caddy" = 'yes' ]; then
      "$caddy_health" PLAN || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ] && [ "$need_mita" = 'yes' ]; then
      "$mita_health" "${AGSBX_DIR_CONFIG}/mita.json" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ] && [ "$need_argo" = 'yes' ]; then
      agsbx_argo_health "${AGSBX_FILE_STATE_ARGO}" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ] && [ "$need_tls" = 'yes' ]; then
      agsbx_cert_configs_match_paths "$cores" "$cert_path" "$key_path" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ] && [ "$need_tls" = 'yes' ]; then
      agsbx_cert_verify_presented "$protos" PLAN "$cert_sha" "$cert_sni" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ] && [ "$sub_en" = 'yes' ]; then
      # Step 3A: Pre-commit restricted loopback acceptance while public entry remains CLOSED
      agsbx_sub_verify_loopback "$sub_cand_dir" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ]; then
      health_ok='yes'
      break
    fi
    if agsbx_tx_signal_caught >/dev/null; then
      agsbx_ui_wait_end fail '收到中斷信號，準備回滾交易'
      _agsbx_deploy_abort_if_signaled "$we_acquired_lock" "$created_cert_gen_dir" || return $?
    fi
    if [ "$retries" -lt "$max_retries" ]; then
      agsbx_ui_wait_tick "$_h_wait_max"
      sleep "$retry_interval" 2>/dev/null || true
    fi
  done

  if [ "$health_ok" = 'yes' ]; then
    agsbx_ui_wait_end ok '多核心健康檢查、監聽埠與憑證驗證通過'
  else
    agsbx_ui_wait_end fail '健康檢查未通過，準備回滾交易'
  fi

  local exp_ok='yes'
  if [ "$has_sub_uri" = 'yes' ]; then
    [ -s "${AGSBX_DIR_EXPORT}/jh.txt" ] && [ ! -L "${AGSBX_DIR_EXPORT}/jh.txt" ] || exp_ok='no'
  fi
  if [ "$has_xdns" = 'yes' ]; then
    [ -s "${AGSBX_DIR_EXPORT}/xdns-client.json" ] && [ ! -L "${AGSBX_DIR_EXPORT}/xdns-client.json" ] || exp_ok='no'
  fi
  if [ "$has_xicmp" = 'yes' ]; then
    [ -s "${AGSBX_DIR_EXPORT}/xicmp-client.json" ] && [ ! -L "${AGSBX_DIR_EXPORT}/xicmp-client.json" ] || exp_ok='no'
  fi
  if [ "$has_xdrive" = 'yes' ]; then
    [ -s "${AGSBX_DIR_EXPORT}/xdrive-client.json" ] && [ ! -L "${AGSBX_DIR_EXPORT}/xdrive-client.json" ] || exp_ok='no'
  fi

  if [ "$health_ok" != 'yes' ] || [ "$exp_ok" != 'yes' ]; then
    _agsbx_deploy_fail_abort 'stage5_health_verification_failed' 4 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  fi

  # Apply optional opt-in standalone host tuning ONLY after core health passes (#31, D-2)
  if [ "$systune_policy" != 'off' ]; then
    agsbx_ui_step_note "正在套用系統網路／日誌調優（模式: ${systune_policy}）..."
    tune_rc=0
    agsbx_sys_tuning_apply "$systune_policy" || tune_rc=$?
    if [ "$tune_rc" -ne 0 ]; then
      _agsbx_deploy_fail_abort 'stage5_systune_apply_failed' 4 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    fi
    agsbx_ui_step_ok "系統調優（${systune_policy}）已套用"
  fi

  # === STAGE 6: Sole Commit Point & Post-Commit Finalization ===
  agsbx_ui_step "[6/6] 提交部署交易並完成收尾"
  _agsbx_deploy_abort_if_signaled "$we_acquired_lock" "$created_cert_gen_dir" || return $?
  agsbx_tx_commit || {
    _agsbx_deploy_fail_abort 'stage6_commit_failed' 4 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  }
  if [ "$need_tls" = 'yes' ] && [ -n "$cert_cur_gen" ]; then
    agsbx_cert_prune_old_generations "${AGSBX_DIR_CERTS}" "$cert_cur_gen" "$cert_prev_gen" || true
  fi

  rc=0
  if [ "$sub_en" = 'yes' ] || [ "$retire_sub" = 'yes' ]; then
    # Step 3B: Post-commit finalization (ONLY after sole commit point: open public entry, clear pending.kv, prune stale plain)
    [ "$sub_en" != 'yes' ] || agsbx_ui_step_note "正在開放 HTTPS 訂閱入口並啟動本地 HTTP 後端..."
    agsbx_tx_finalize 'agsbx_sub_tx_finalize_hook' || rc=$?
    [ "$rc" -ne 0 ] || [ "$sub_en" != 'yes' ] || agsbx_ui_step_ok "HTTPS 訂閱服務已開放並通過健康檢查 (埠 ${sub_port})"
  else
    agsbx_tx_finalize || rc=$?
  fi
  if [ "$rc" -ne 0 ]; then
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  fi

  local _deploy_elapsed=0
  _deploy_elapsed=$(( ${SECONDS:-0} - _deploy_t0 ))
  [ "$_deploy_elapsed" -ge 0 ] || _deploy_elapsed=0
  agsbx_ui_step_ok "部署交易已正式提交（耗時 ${_deploy_elapsed} 秒），正在輸出摘要與節點資訊"
  _AGSBX_DEPLOY_ELAPSED_SEC="$_deploy_elapsed" agsbx_summary_print_deploy_result "$showlinks_policy" "$op" || true

  [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
  return 0
}

# --- 4. Daily Service Control (`start|stop|restart|reload` & `res`) ---

agsbx_engine_service_ctl() {
  local IFS=$' \t\n'
  local action="${1:-}"
  local target="${2:-all}"
  local we_acquired_lock='no' lock_rc=0 takeover_st=''
  local deployed_cores='' targets='' ordered='' core act_rc=0 fail_rc=0 val_fn='' br_rc=0
  local argo_restarted='no' mita_reloaded='no'

  case "$action" in
    start|stop|restart|reload) ;;
    *)
      agsbx_log_err "invalid service control action: ${action}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  agsbx_sys_require_linux || return $?
  agsbx_sys_require_root || return $?

  if ! agsbx_lock_is_held exclusive; then
    agsbx_lock_acquire exclusive || lock_rc=$?
    if [ "$lock_rc" -ne 0 ]; then
      return "$lock_rc"
    fi
    we_acquired_lock='yes'
  fi

  takeover_st=$(agsbx_tx_classify_takeover_state) || true
  if [ "$takeover_st" != 'ready_committed' ]; then
    agsbx_log_err "cannot run '${action}': deployment state is '${takeover_st}'"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if ! agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY:?}" SVC_CTL_DEP 'deployment' 1; then
    agsbx_log_err "cannot read committed deployment state: ${AGSBX_FILE_STATE_DEPLOY}"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  _agsbx_kv_get_into SVC_CTL_DEP 'cores' deployed_cores || deployed_cores=''
  local sub_dep_en=''
  _agsbx_kv_get_into SVC_CTL_DEP 'sub_enabled' sub_dep_en || sub_dep_en='no'
  if [ -z "$deployed_cores" ]; then
    agsbx_log_err "no deployed cores recorded in ${AGSBX_FILE_STATE_DEPLOY}"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "$target" = 'all' ]; then
    targets="$deployed_cores"
    if [ "$sub_dep_en" = 'yes' ]; then
      targets="${targets} sub_httpd"
    fi
  elif [ "$target" = 'sub_httpd' ] && [ "$sub_dep_en" = 'yes' ]; then
    targets='sub_httpd'
  else
    case " ${deployed_cores} " in
      *" ${target} "*) targets="$target" ;;
      *)
        agsbx_log_err "core '${target}' is not enabled in current deployment (deployed: ${deployed_cores})"
        [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        ;;
    esac
  fi

  # Order multi-core start/restart so singbox bridge comes up first and cloudflared comes up last
  if [ "$action" = 'stop' ]; then
    for core in cloudflared xray caddy mita sub_httpd singbox; do
      case " ${targets} " in *" ${core} "*) ordered="${ordered}${ordered:+ }${core}" ;; esac
    done
  else
    for core in singbox xray caddy mita sub_httpd cloudflared; do
      case " ${targets} " in *" ${core} "*) ordered="${ordered}${ordered:+ }${core}" ;; esac
    done
  fi
  [ -n "$ordered" ] || ordered="$targets"

  local _act_zh="$action" _core_zh=''
  case "$action" in
    start)   _act_zh='啟動' ;;
    stop)    _act_zh='停止' ;;
    restart) _act_zh='重啟' ;;
    reload)  _act_zh='重載配置' ;;
  esac
  agsbx_ui_step "正在${_act_zh}服務（目標: ${ordered}）"

  for core in $ordered; do
    act_rc=0
    case "$core" in
      xray)        _core_zh='Xray 核心' ;;
      singbox)     _core_zh='Sing-box 核心' ;;
      caddy)       _core_zh='Caddy (NaiveProxy)' ;;
      mita)        _core_zh='Mita (Mieru)' ;;
      cloudflared) _core_zh='Cloudflared (Argo)' ;;
      sub_httpd)   _core_zh='HTTPS 訂閱本地服務' ;;
      *)           _core_zh="$core" ;;
    esac
    agsbx_ui_step_note "正在${_act_zh} ${_core_zh}..."

    # #36 fail-closed bridge dependency check before starting/restarting dependent cores
    if [ "$action" = 'start' ] || [ "$action" = 'restart' ]; then
      if declare -F agsbx_sec_check_bridge_state >/dev/null 2>&1; then
        case "$core" in
          xray|mita|caddy)
            local sec_src="$core"
            [ "$core" = 'caddy' ] && sec_src='naive'
            br_rc=0
            agsbx_sec_check_bridge_state "$sec_src" "${AGSBX_DIR_SECONDARY}" "${AGSBX_DIR_SECRETS}" || br_rc=$?
            if [ "$br_rc" -eq 2 ]; then
              agsbx_log_err "refusing to ${action} ${core}: required secondary Sing-box bridge is corrupt or down (#36)"
              fail_rc="${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
              continue
            fi
            ;;
        esac
      fi
    fi
    if [ "$core" = sub_httpd ]; then
      if ! agsbx_svc_unit_is_managed sub_httpd; then
        agsbx_log_err "refusing to control an unverified subscription service"
        fail_rc=3
        continue
      fi
      if [ "$action" != stop ] && ! agsbx_sub_verify_live_consistent; then
        _agsbx_sub_stop_managed || agsbx_log_err "could not confirm subscription shutdown"
        agsbx_log_err "refusing to ${action} sub_httpd: subscription state is inconsistent"
        fail_rc=3
        continue
      fi
    fi

    case "$action" in
      start)
        if [ "$core" = 'mita' ]; then
          agsbx_svc_start mita && agsbx_http_run_clean_env mita start >/dev/null 2>&1 8>&- 9>&- || act_rc=$?
        else
          agsbx_svc_start "$core" || act_rc=$?
        fi
        [ "$core" != 'cloudflared' ] || [ "$act_rc" -ne 0 ] || argo_restarted='yes'
        ;;
      stop)
        if [ "$core" = 'mita' ]; then
          agsbx_http_run_clean_env mita stop >/dev/null 2>&1 8>&- 9>&- || true
          agsbx_svc_stop mita || act_rc=$?
        else
          agsbx_svc_stop "$core" || act_rc=$?
        fi
        ;;
      restart)
        if [ "$core" = 'mita' ]; then
          agsbx_http_run_clean_env mita stop >/dev/null 2>&1 8>&- 9>&- || true
          agsbx_svc_restart mita && agsbx_http_run_clean_env mita start >/dev/null 2>&1 8>&- 9>&- || act_rc=$?
        else
          if [ "$core" = 'cloudflared' ] && [ -f "${AGSBX_FILE_STATE_ARGO:-}" ] && [ ! -L "${AGSBX_FILE_STATE_ARGO:-}" ]; then
            if agsbx_kv_load "${AGSBX_FILE_STATE_ARGO}" SVC_ARGO_CHK 'argo_state' 1 2>/dev/null \
              && [ "$(agsbx_kv_get SVC_ARGO_CHK 'mode' 2>/dev/null)" = 'temporary' ] \
              && [ ! -L "${AGSBX_DIR_LOGS}/cloudflared.log" ]; then
              : > "${AGSBX_DIR_LOGS}/cloudflared.log"
            fi
          fi
          agsbx_svc_restart "$core" || act_rc=$?
        fi
        [ "$core" != 'cloudflared' ] || [ "$act_rc" -ne 0 ] || argo_restarted='yes'
        ;;
      reload)
        if [ "$core" = 'mita' ]; then
          agsbx_core_mita_reload "${AGSBX_DIR_CONFIG}/mita.json" || act_rc=$?
          [ "$act_rc" -ne 0 ] || mita_reloaded='yes'
        else
          if val_fn=$(agsbx_core_get_hook "$core" 'validate' 2>/dev/null); then
            local cfg_rel bin_name
            cfg_rel=$(agsbx_core_config_relpath "$core" 2>/dev/null) || cfg_rel=''
            bin_name=$(agsbx_core_binary_name "$core" 2>/dev/null) || bin_name=''
            if [ -n "$cfg_rel" ] && [ -n "$bin_name" ]; then
              if [ "$core" = 'singbox' ]; then
                "$val_fn" "${AGSBX_ROOT}/${cfg_rel}" "${AGSBX_DIR_BIN}/${bin_name}" "${AGSBX_DIR_SECRETS}" || act_rc=$?
              else
                "$val_fn" "${AGSBX_ROOT}/${cfg_rel}" "${AGSBX_DIR_BIN}/${bin_name}" || act_rc=$?
              fi
            fi
          fi
          if [ "$act_rc" -eq 0 ]; then
            if [ "$core" = 'sub_httpd' ] || [ "$core" = 'xray' ] || [ "$core" = 'singbox' ] || [ "$core" = 'cloudflared' ]; then
              agsbx_svc_restart "$core" || act_rc=$?
              [ "$core" != 'cloudflared' ] || [ "$act_rc" -ne 0 ] || argo_restarted='yes'
            else
              agsbx_svc_reload "$core" || act_rc=$?
            fi
          fi
        fi
        ;;
    esac
    if [ "$act_rc" -ne 0 ]; then
      fail_rc="$act_rc"
      agsbx_log_err "service ${action} failed for ${core} (rc=${act_rc})"
    else
      if [ "$action" = 'reload' ]; then
        case "$core" in
          caddy)       agsbx_ui_step_ok "${_core_zh}：配置校驗通過，已熱重載（現有連線不中斷）" ;;
          mita)        agsbx_ui_step_ok "${_core_zh}：配置差異檢查通過，已安全熱重載" ;;
          xray|singbox) agsbx_ui_step_ok "${_core_zh}：不支援熱重載，已離線校驗並平滑重啟" ;;
          *)           agsbx_ui_step_ok "${_core_zh}：已平滑重啟" ;;
        esac
      else
        agsbx_ui_step_ok "${_core_zh}：已${_act_zh}"
      fi
    fi
  done

  # R3-19 / S5.2: Refresh committed exports & live subscription after temporary Argo sync or Mita hot reload
  local exports_refreshed='no'
  if [ "$argo_restarted" = 'yes' ] && declare -F agsbx_argo_sync_temp_domain >/dev/null 2>&1; then
    local sync_rc=0 argo_sync_mode=''
    if [ -f "${AGSBX_FILE_STATE_ARGO:-}" ] && [ ! -L "${AGSBX_FILE_STATE_ARGO:-}" ] \
      && agsbx_kv_load "${AGSBX_FILE_STATE_ARGO}" SVC_ARGO_POST 'argo_state' 1 2>/dev/null; then
      _agsbx_kv_get_into SVC_ARGO_POST 'mode' argo_sync_mode || argo_sync_mode=''
    fi
    [ "$argo_sync_mode" != 'temporary' ] || agsbx_ui_step_note '正在同步 Cloudflare Argo 臨時隧道最新域名與節點...'
    agsbx_argo_sync_temp_domain || sync_rc=$?
    if [ "$sync_rc" -ne 0 ]; then
      agsbx_log_err "temporary Argo domain sync failed after ${action} (rc=${sync_rc}) (R3-19)"
      [ "$fail_rc" -ne 0 ] || fail_rc="$sync_rc"
    elif [ "$argo_sync_mode" = 'temporary' ]; then
      exports_refreshed='yes'
      agsbx_ui_step_ok 'Argo 臨時域名與匯出節點已同步更新'
    fi
  fi
  if [ "$mita_reloaded" = 'yes' ] && [ "$exports_refreshed" != 'yes' ] && declare -F agsbx_export_refresh_committed >/dev/null 2>&1; then
    agsbx_ui_step_note '正在同步 Mita 熱重載後的節點與訂閱檔案...'
    local mita_ref_rc=0
    agsbx_export_refresh_committed 'refresh' || mita_ref_rc=$?
    if [ "$mita_ref_rc" -ne 0 ]; then
      agsbx_log_err "export/subscription refresh failed after Mita hot reload (rc=${mita_ref_rc}) (S5.2)"
      [ "$fail_rc" -ne 0 ] || fail_rc="$mita_ref_rc"
    else
      agsbx_ui_step_ok '節點與訂閱匯出檔案已同步更新'
    fi
  fi

  agsbx_summary_print_redacted "${action}:${target}" || true

  [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
  return "$fail_rc"
}

agsbx_engine_res() {
  agsbx_engine_service_ctl 'restart' 'all'
}

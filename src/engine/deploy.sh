# Airgosbx dev2 — L5 Transactional Deployment Engine & Service Control (P3 complete: Dual-Core + Certs + Host Policies + 3 Init Backends)
# Orchestrates Stage 0-6 via src/engine/transaction.sh, core registry hooks, supply_chain.sh,
# secrets.sh, certs*.sh (5-layer #20, R3-09, Class A/B, immutable generations), port_plan.sh,
# firewall.sh (dual-family hop NAT #16/R3-20 + UFW R3-21), ip_policy.sh (#06/R3-14), tuning.sh (#31),
# export/links.sh, and export/summary.sh.
# Fails closed (exit 6) for features scheduled for P4-P5 (caddy/mita, warp/argo, secondary, sub, cert=interactive).

[ -n "${_AGSBX_MOD_ENGINE_DEPLOY_LOADED:-}" ] && return 0
_AGSBX_MOD_ENGINE_DEPLOY_LOADED=1

# --- 1. Internal Helpers: Scope, Host IP Detection, Ownership, Cleanup & Concurrency Guards ---

# Validate P3 supported feature boundary BEFORE acquiring lock or touching host (fail closed exit 6)
_agsbx_deploy_check_p3_scope() {
  local IFS=$' \t\n'
  local protos cores p core warp_r sub_en argo_en idx
  local unsupported_protos='' unsupported_cores='' needs_shared_tls='no'
  local cert_mode='auto'

  protos=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || protos=''
  cores=$(agsbx_kv_get SPEC 'cores' 2>/dev/null) || cores=''
  if [ -z "$protos" ] || [ -z "$cores" ]; then
    agsbx_log_err "deployment SPEC is empty or not normalized"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  for p in $protos; do
    case "$p" in
      vlpt|xhpt|xhypt|vxpt|vwpt|xvcdnpt|xvargopt|xdns|xicmp|xdrive|\
      shypt|tupt|anpt|arpt|sspt|vmpt|sopt)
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
    agsbx_log_err "protocol(s) [${unsupported_protos}] are scheduled for P4 (Caddy/Mita)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  for core in $cores; do
    case "$core" in
      xray|singbox)
        if ! agsbx_core_verify_hooks_loaded "$core" >/dev/null 2>&1; then
          agsbx_log_err "required core hooks for '${core}' are not loaded"
          return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
        fi
        ;;
      *)
        unsupported_cores="${unsupported_cores}${unsupported_cores:+ }${core}"
        ;;
    esac
  done
  if [ -n "$unsupported_cores" ]; then
    agsbx_log_err "core provider(s) [${unsupported_cores}] are scheduled for P4"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  warp_r=$(agsbx_kv_get SPEC 'warp.rule' 2>/dev/null) || warp_r=''
  if [ -n "$warp_r" ]; then
    agsbx_log_err "WARP outbound routing is scheduled for P4/S4.4"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  idx=1
  while [ "$idx" -le 16 ]; do
    if agsbx_kv_has SPEC "secondary.b${idx}.enabled"; then
      agsbx_log_err "secondary proxy bridge (b${idx}) is scheduled for P4/S4.1"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    fi
    idx=$(( idx + 1 ))
  done

  sub_en=$(agsbx_kv_get SPEC 'sub.enabled' 2>/dev/null) || sub_en='no'
  if [ "$sub_en" = 'yes' ]; then
    agsbx_log_err "HTTPS subscription publishing is scheduled for P5/S5.1"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  argo_en=$(agsbx_kv_get SPEC 'argo.enabled' 2>/dev/null) || argo_en='no'
  if [ "$argo_en" = 'yes' ]; then
    agsbx_log_err "Argo tunnel integration (including xvargopt/cloudflared) is scheduled for P4/S4.4"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  # S3.3 supports selfsigned, external, ACME, dual-family hop NAT, IP policy & opt-in systune; cert=interactive belongs to P5 TUI
  if [ "$needs_shared_tls" = 'yes' ]; then
    cert_mode=$(agsbx_kv_get SPEC 'cert.mode' 2>/dev/null) || cert_mode='auto'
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

  for comp in xray singbox caddy cloudflared sub_httpd; do
    insp_rc=0
    agsbx_svc_inspect "$comp" DEPLOY_MAP_SVC 2>/dev/null || insp_rc=$?
    [ "$insp_rc" -eq 0 ] || continue
    managed_st=$(agsbx_kv_get DEPLOY_MAP_SVC 'managed' 2>/dev/null) || managed_st='unknown'
    active_st=$(agsbx_kv_get DEPLOY_MAP_SVC 'active_state' 2>/dev/null) || active_st='unknown'
    main_pid=$(agsbx_kv_get DEPLOY_MAP_SVC 'main_pid' 2>/dev/null) || main_pid='0'
    if [ "$managed_st" = 'yes' ] && [ "$active_st" = 'active' ] \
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
    "${AGSBX_FILE_CERT_ACTIVE}" \
    "${AGSBX_FILE_CERT_EXTERNAL_KV}" \
    "${AGSBX_FILE_STATE_PORTS}" \
    "${AGSBX_FILE_STATE_DEPLOY}" \
    "${AGSBX_FILE_STATE_PATHS}" \
    "${AGSBX_FILE_STATE_FIREWALL}" \
    "${AGSBX_FILE_VERSION_KV}" \
    "${AGSBX_DIR_EXPORT}/jh.txt" \
    "${AGSBX_DIR_EXPORT}/xdns-client.json" \
    "${AGSBX_DIR_EXPORT}/xicmp-client.json" \
    "${AGSBX_DIR_EXPORT}/xdrive-client.json"; do
    if [ -L "$target" ] || [ -d "$target" ]; then
      agsbx_log_err "pre-write type gate failed (symlink or directory at target): ${target} (R3-24)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  done

  if [ -L "${AGSBX_DIR_IP_POLICY}" ] \
    || { [ -e "${AGSBX_DIR_IP_POLICY}" ] && [ ! -d "${AGSBX_DIR_IP_POLICY}" ]; }; then
    agsbx_log_err "pre-write type gate failed: ${AGSBX_DIR_IP_POLICY} must be a directory (R3-24)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ -L "${AGSBX_DIR_PIDS}" ] \
    || { [ -e "${AGSBX_DIR_PIDS}" ] && [ ! -d "${AGSBX_DIR_PIDS}" ]; }; then
    agsbx_log_err "pre-write type gate failed: ${AGSBX_DIR_PIDS} must be a directory (R3-24)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ -L "${AGSBX_DIR_SECRETS}/xray-profiles" ] \
    || { [ -e "${AGSBX_DIR_SECRETS}/xray-profiles" ] && [ ! -d "${AGSBX_DIR_SECRETS}/xray-profiles" ]; }; then
    agsbx_log_err "pre-write type gate failed: ${AGSBX_DIR_SECRETS}/xray-profiles must be a directory (R3-24)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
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
        cur_rel=$(agsbx_kv_get DEPLOY_CONC_APP 'release_id' 2>/dev/null) || cur_rel='unknown'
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
      cur_tx=$(agsbx_kv_get DEPLOY_CONC_INST 'last_tx_id' 2>/dev/null) || cur_tx='unknown'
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

  _agsbx_deploy_check_p3_scope || scope_rc=$?
  if [ "$scope_rc" -ne 0 ]; then
    printf 'P3 範圍提示：目前支援 Xray/Sing-box 17 協議、憑證輪替、雙族跳埠、IP 策略、系統調優與三種 init 後端（Caddy/Mita/WARP/Argo/二級/訂閱於 P4–P5 接齊）。\n'
    return "$scope_rc"
  fi

  managed_map=$(_agsbx_deploy_build_managed_map)
  agsbx_sys_collect_host_facts "$managed_map" || return 1
  if [ "$op" = 'rep' ]; then
    _agsbx_deploy_load_prev_ports || return 1
  else
    agsbx_kv_clear PREV || return 1
  fi

  protos=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || protos=''
  cores=$(agsbx_kv_get SPEC 'cores' 2>/dev/null) || cores=''
  for p in $protos; do
    if [ "$(agsbx_proto_field "$p" tls_mode 2>/dev/null)" = 'shared_tls' ]; then
      need_tls='yes'
      break
    fi
  done
  if [ "$need_tls" = 'yes' ]; then
    agsbx_cert_decide_final_source "$op" "${AGSBX_DIR_CERTS}" DEPLOY_PREV_CERT || cert_rc=$?
    if [ "$cert_rc" -ne 0 ]; then
      return "$cert_rc"
    fi
    rport=$(agsbx_kv_get DEPLOY_PREV_CERT 'renewal_port' 2>/dev/null) || rport='none'
  fi

  agsbx_port_plan_compute "$rport" || plan_rc=$?
  printf '操作類型: %s  |  目標協議: %s  |  推導核心: %s\n' "$op" "${protos:-none}" "${cores:-none}"

  if [ "$plan_rc" -eq 0 ]; then
    for p in $protos; do
      next_p=$(agsbx_kv_get PLAN "port.${p}" 2>/dev/null) || next_p=''
      prev_p=$(agsbx_kv_get PREV "prev.port.${p}" 2>/dev/null) || prev_p=''
      if [ -z "$next_p" ]; then
        printf '埠規劃 (%s): 無公網監聽\n' "$p"
      elif [ "$op" = 'rep' ] && [ -n "$prev_p" ]; then
        printf '埠規劃 (%s): %s -> %s\n' "$p" "$prev_p" "$next_p"
      else
        printf '埠規劃 (%s): %s\n' "$p" "$next_p"
      fi
    done
    return 0
  fi

  printf '埠規劃衝突（尚未改動主機）：\n'
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    printf '  - %s\n' "$line"
  done <<EOF_PREV_CONF
$AGSBX_PLAN_CONFLICTS
EOF_PREV_CONF
  return "$plan_rc"
}

# --- 3. Stage 0-6 Transactional Deploy (`install` / `rep`) ---

agsbx_engine_deploy_run() {
  local IFS=$' \t\n'
  local op="${1:-install}"
  local we_acquired_lock='no'
  local rc=0 lock_rc=0 takeover_st='' be=''
  local managed_map='' plan_rc=0 line p core resolved
  local server_addr='' server_v4='' server_v6='' has_v6='no' node_name=''
  local spec_name='' spec_uuid='' spec_reym='' spec_obfs='' ipv_act='keep' ipv_val=''
  local showlinks_policy='auto' systune_policy='off' protos='' cores=''
  local cdnym_val='' xdns_dom='' xdns_res='' xdrv_svc=''
  local xdrv_dir='' xdrv_cdir='' xdrv_auth='' xhy_cc='' xhy_up='' xhy_down=''
  local need_xray='no' need_singbox='no' retire_xray='no' retire_singbox='no'
  local need_uuid='no' need_re_xr='no' need_re_sb='no' need_vlessenc='no'
  local need_obfs='no' need_ss='no' need_socks='no' need_tpaths='no' need_tls='no'
  local has_xdns='no' has_xicmp='no' has_xdrive='no' has_sub_uri='no'
  local xr_prof_list='' min_xr_ver="${AGSBX_XRAY_MIN_VERSION:-26.3.27}"
  local need_install_xr='no' cand_xray_bin='' xray_ver=''
  local need_install_sb='no' cand_sb_bin='' sb_ver=''
  local sc_rc=0 ver_rc=0
  local stage_sec='' stage_tpaths='' stage_cert_active='' stage_ext_src='' stage_xdrive_json=''
  local created_cert_gen_dir='' created_gen_id=''
  local cert_source='' cert_rport='none' cert_need_cron='no' cert_class_b='no'
  local cert_ext_c='' cert_ext_k='' cert_sni='' cert_sha='' cert_path='' key_path=''
  local cert_cur_gen='' cert_prev_gen='' cert_rc=0 classb_dummy_dir=''
  local xr_render='' xr_validate='' xr_health=''
  local sb_render='' sb_validate='' sb_health=''
  local unit_xr_path='' unit_sb_path='' prev_xr_active='not-found' prev_sb_active='not-found'
  local xr_svc_act='start' sb_svc_act='start' own_rc=0
  local hop_shy_r='' hop_shy_t='' hop_xhy_r='' hop_xhy_t='' hop_specs=''
  local prev_hop_managed='no' need_fw_hops='no' need_hop_cron='no' remove_hop_cron='no'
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

  # Pre-lock gates: platform, privilege, tools, init backend, P3 scope (D-3; zero side effects)
  agsbx_sys_require_linux || return $?
  agsbx_sys_require_root || return $?
  agsbx_sys_require_tools '@core' || return $?
  _agsbx_deploy_check_p3_scope || return $?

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

  protos=$(agsbx_kv_get SPEC 'protocols') || protos=''
  cores=$(agsbx_kv_get SPEC 'cores') || cores=''
  _agsbx_deploy_check_prewrite_types "$cores" || {
    rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  # === STAGE 0: Begin Transaction ===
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
  has_v6=$(agsbx_kv_get DEPLOY_NET 'has_ipv6' 2>/dev/null) || has_v6='no'
  agsbx_kv_set HOST 'host.has_ipv6' "$has_v6" || {
    _agsbx_deploy_fail_abort 'host_kv_failed' 1 "$we_acquired_lock" '' || rc=$?
    return "$rc"
  }

  if [ "$op" = 'rep' ]; then
    _agsbx_deploy_load_prev_ports || {
      _agsbx_deploy_fail_abort 'prev_ports_failed' 1 "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
    agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" DEPLOY_PREV_DEP 'deployment' 1 2>/dev/null || agsbx_kv_clear DEPLOY_PREV_DEP
  else
    agsbx_kv_clear PREV || true
    agsbx_kv_clear DEPLOY_PREV_DEP || true
  fi

  # Derive exact per-core, per-credential, and per-export requirements from SPEC BEFORE cert & port planning
  for core in $cores; do
    case "$core" in
      xray)    need_xray='yes' ;;
      singbox) need_singbox='yes' ;;
    esac
  done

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
    esac
  done
  if agsbx_export_has_subscription_protos "$protos"; then
    has_sub_uri='yes'
  fi

  # Decide FINAL certificate source & renewal port (R3-09) + enforce v2.0.0 cross-source / SNI-change gate (exit 6)
  if [ "$need_tls" = 'yes' ]; then
    cert_rc=0
    agsbx_cert_decide_final_source "$op" "${AGSBX_DIR_CERTS}" DEPLOY_CERT_PLAN || cert_rc=$?
    if [ "$cert_rc" -ne 0 ]; then
      _agsbx_deploy_fail_abort 'cert_source_decision_failed' "$cert_rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    fi
    cert_source=$(agsbx_kv_get DEPLOY_CERT_PLAN 'source' 2>/dev/null) || cert_source='selfsigned'
    cert_rport=$(agsbx_kv_get DEPLOY_CERT_PLAN 'renewal_port' 2>/dev/null) || cert_rport='none'
    cert_need_cron=$(agsbx_kv_get DEPLOY_CERT_PLAN 'need_cron' 2>/dev/null) || cert_need_cron='no'
    cert_ext_c=$(agsbx_kv_get DEPLOY_CERT_PLAN 'cert_src_path' 2>/dev/null) || cert_ext_c=''
    cert_ext_k=$(agsbx_kv_get DEPLOY_CERT_PLAN 'key_src_path' 2>/dev/null) || cert_ext_k=''
    cert_sni=$(agsbx_kv_get DEPLOY_CERT_PLAN 'sni' 2>/dev/null) || cert_sni=''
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

  # Detect previously managed cores that are retired by this `rep`
  if [ "$need_xray" = 'no' ]; then
    own_rc=0
    agsbx_svc_unit_is_managed 'xray' || own_rc=$?
    [ "$own_rc" -eq 0 ] && retire_xray='yes'
  fi
  if [ "$need_singbox" = 'no' ]; then
    own_rc=0
    agsbx_svc_unit_is_managed 'singbox' || own_rc=$?
    [ "$own_rc" -eq 0 ] && retire_singbox='yes'
  fi

  spec_name=$(agsbx_kv_get SPEC 'common.name' 2>/dev/null) || spec_name=''
  spec_uuid=$(agsbx_kv_get SPEC 'common.uuid' 2>/dev/null) || spec_uuid=''
  spec_reym=$(agsbx_kv_get SPEC 'common.reym' 2>/dev/null) || spec_reym=''
  spec_obfs=''
  if [ "$(agsbx_opt_state 'obfs_pass' 2>/dev/null || printf 'unset')" = 'value' ]; then
    spec_obfs=$(agsbx_opt_get 'obfs_pass' 2>/dev/null) || spec_obfs=''
  fi
  ipv_act=$(agsbx_kv_get SPEC 'ipv.action' 2>/dev/null) || ipv_act='keep'
  ipv_val=$(agsbx_kv_get SPEC 'ipv.value' 2>/dev/null) || ipv_val=''
  showlinks_policy=$(agsbx_kv_get SPEC 'policy.showlinks' 2>/dev/null) || showlinks_policy='auto'
  systune_policy=$(agsbx_kv_get SPEC 'policy.systune' 2>/dev/null) || systune_policy='off'
  cdnym_val=$(agsbx_kv_get SPEC 'cdn.domain' 2>/dev/null) || cdnym_val=''
  xdns_dom=$(agsbx_kv_get SPEC 'xdns.domain' 2>/dev/null) || xdns_dom=''
  xdns_res=$(agsbx_kv_get SPEC 'xdns.resolver' 2>/dev/null) || xdns_res=''
  xdrv_svc=$(agsbx_kv_get SPEC 'xdrive.service' 2>/dev/null) || xdrv_svc=''
  xdrv_dir=$(agsbx_kv_get SPEC 'xdrive.folder' 2>/dev/null) || xdrv_dir=''
  xdrv_cdir=$(agsbx_kv_get SPEC 'xdrive.client_folder' 2>/dev/null) || xdrv_cdir=''
  xdrv_auth=$(agsbx_kv_get SPEC 'xdrive.authfile' 2>/dev/null) || xdrv_auth=''
  xhy_cc=$(agsbx_kv_get SPEC 'xray.xhycc' 2>/dev/null) || xhy_cc=''
  xhy_up=$(agsbx_kv_get SPEC 'xray.xhyup' 2>/dev/null) || xhy_up=''
  xhy_down=$(agsbx_kv_get SPEC 'xray.xhydown' 2>/dev/null) || xhy_down=''

  # Stage 1 host-policy preflight: IP policy (R3-14/#06/#19), firewall cleanability & hops (R3-02/R3-20/R3-21/#16), systune (#31)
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

  hop_shy_r=$(agsbx_kv_get PLAN 'hop.shypt.range' 2>/dev/null) || hop_shy_r=''
  hop_shy_t=$(agsbx_kv_get PLAN 'hop.shypt.target' 2>/dev/null) || hop_shy_t=''
  hop_xhy_r=$(agsbx_kv_get PLAN 'hop.xhypt.range' 2>/dev/null) || hop_xhy_r=''
  hop_xhy_t=$(agsbx_kv_get PLAN 'hop.xhypt.target' 2>/dev/null) || hop_xhy_t=''
  [ -n "$hop_shy_r" ] && [ -n "$hop_shy_t" ] && hop_specs="${hop_specs}${hop_specs:+ }shypt:${hop_shy_r}:${hop_shy_t}"
  [ -n "$hop_xhy_r" ] && [ -n "$hop_xhy_t" ] && hop_specs="${hop_specs}${hop_specs:+ }xhypt:${hop_xhy_r}:${hop_xhy_t}"

  if [ -f "${AGSBX_FILE_STATE_FIREWALL}" ] && [ ! -L "${AGSBX_FILE_STATE_FIREWALL}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_STATE_FIREWALL}" DEPLOY_PREV_FW 'firewall' 1 2>/dev/null; then
      prev_hop_managed=$(agsbx_kv_get DEPLOY_PREV_FW 'hop.managed' 2>/dev/null) || prev_hop_managed='no'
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
  server_v4=$(agsbx_kv_get DEPLOY_NET 'ipv4' 2>/dev/null) || server_v4=''
  server_v6=$(agsbx_kv_get DEPLOY_NET 'ipv6' 2>/dev/null) || server_v6=''
  server_addr=$(agsbx_kv_get DEPLOY_NET 'override' 2>/dev/null) || server_addr=''
  if [ -z "$server_addr" ] && [ "$op" = 'rep' ]; then
    server_addr=$(agsbx_kv_get DEPLOY_PREV_DEP 'server_addr' 2>/dev/null) || server_addr=''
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
    node_name=$(agsbx_kv_get DEPLOY_PREV_DEP 'node_name' 2>/dev/null) || node_name=''
  fi
  if [ -z "$node_name" ]; then
    node_name=$(hostname -s 2>/dev/null || hostname 2>/dev/null) || node_name='Airgosbx'
    node_name=$(printf '%s' "$node_name" | LC_ALL=C tr -d '\000-\037\177')
    [ -n "$node_name" ] || node_name='Airgosbx'
  fi

  # === STAGE 2: Offline Preparation (Zero Live Service Interruption) ===
  agsbx_tx_advance_stage 'STAGE_2_PREPARE' || {
    rc=$?
    _agsbx_deploy_fail_abort 'stage2_advance_failed' "$rc" "$we_acquired_lock" '' || rc=$?
    return "$rc"
  }
  _agsbx_deploy_abort_if_signaled "$we_acquired_lock" '' || return $?

  # 2.1 Resolve core binaries (reuse verified live >= min version unless forced or absent)
  if [ "$need_xray" = 'yes' ]; then
    need_install_xr='yes'
    if [ "${AGSBX_FORCE_DOWNLOAD:-0}" != '1' ] \
      && [ -x "${AGSBX_DIR_BIN}/xray" ] && [ ! -L "${AGSBX_DIR_BIN}/xray" ]; then
      xray_ver=$(agsbx_core_xray_binary_version "${AGSBX_DIR_BIN}/xray" 2>/dev/null) || xray_ver=''
      if [ -n "$xray_ver" ]; then
        ver_rc=0
        agsbx_semver_ge "$xray_ver" "$min_xr_ver" || ver_rc=$?
        if [ "$ver_rc" -eq 0 ]; then
          need_install_xr='no'
          cand_xray_bin="${AGSBX_DIR_BIN}/xray"
        fi
      fi
    fi
    if [ "$need_install_xr" = 'yes' ]; then
      local sc_xr_dir="${AGSBX_TX_STAGING_DIR}/sc-xray"
      agsbx_fs_ensure_dir "$sc_xr_dir" 0700 "${AGSBX_ROOT}" || {
        _agsbx_deploy_fail_abort 'sc_dir_failed' 1 "$we_acquired_lock" '' || rc=$?
        return "$rc"
      }
      sc_rc=0
      agsbx_sc_stage_candidate 'xray' 'latest' "$sc_xr_dir" 'install' '' || sc_rc=$?
      if [ "$sc_rc" -ne 0 ]; then
        _agsbx_deploy_fail_abort 'stage_xray_binary_failed' "$sc_rc" "$we_acquired_lock" '' || rc=$?
        return "$rc"
      fi
      agsbx_kv_load "${sc_xr_dir}/candidate.kv" DEPLOY_SC_XRAY 'sc_candidate' 1 || {
        _agsbx_deploy_fail_abort 'candidate_kv_load_failed' 3 "$we_acquired_lock" '' || rc=$?
        return "$rc"
      }
      cand_xray_bin=$(agsbx_kv_get DEPLOY_SC_XRAY 'candidate_path') || {
        _agsbx_deploy_fail_abort 'candidate_path_missing' 3 "$we_acquired_lock" '' || rc=$?
        return "$rc"
      }
      xray_ver=$(agsbx_core_xray_binary_version "$cand_xray_bin" 2>/dev/null) || {
        xray_ver=$(agsbx_kv_get DEPLOY_SC_XRAY 'version' 2>/dev/null) || xray_ver=''
      }
    fi
  fi

  if [ "$need_singbox" = 'yes' ]; then
    need_install_sb='yes'
    if [ "${AGSBX_FORCE_DOWNLOAD:-0}" != '1' ] \
      && [ -x "${AGSBX_DIR_BIN}/sing-box" ] && [ ! -L "${AGSBX_DIR_BIN}/sing-box" ]; then
      sb_ver=$(agsbx_core_singbox_binary_version "${AGSBX_DIR_BIN}/sing-box" 2>/dev/null) || sb_ver=''
      if [ -n "$sb_ver" ]; then
        ver_rc=0
        agsbx_semver_ge "$sb_ver" "${AGSBX_SINGBOX_MIN_VERSION:-1.12.0}" || ver_rc=$?
        if [ "$ver_rc" -eq 0 ]; then
          need_install_sb='no'
          cand_sb_bin="${AGSBX_DIR_BIN}/sing-box"
        fi
      fi
    fi
    if [ "$need_install_sb" = 'yes' ]; then
      local sc_sb_dir="${AGSBX_TX_STAGING_DIR}/sc-singbox"
      agsbx_fs_ensure_dir "$sc_sb_dir" 0700 "${AGSBX_ROOT}" || {
        _agsbx_deploy_fail_abort 'sc_sb_dir_failed' 1 "$we_acquired_lock" '' || rc=$?
        return "$rc"
      }
      sc_rc=0
      agsbx_sc_stage_candidate 'singbox' 'latest' "$sc_sb_dir" 'install' '' || sc_rc=$?
      if [ "$sc_rc" -ne 0 ]; then
        _agsbx_deploy_fail_abort 'stage_singbox_binary_failed' "$sc_rc" "$we_acquired_lock" '' || rc=$?
        return "$rc"
      fi
      agsbx_kv_load "${sc_sb_dir}/candidate.kv" DEPLOY_SC_SB 'sc_candidate' 1 || {
        _agsbx_deploy_fail_abort 'sb_candidate_kv_load_failed' 3 "$we_acquired_lock" '' || rc=$?
        return "$rc"
      }
      cand_sb_bin=$(agsbx_kv_get DEPLOY_SC_SB 'candidate_path') || {
        _agsbx_deploy_fail_abort 'sb_candidate_path_missing' 3 "$we_acquired_lock" '' || rc=$?
        return "$rc"
      }
      sb_ver=$(agsbx_core_singbox_binary_version "$cand_sb_bin" 2>/dev/null) || {
        sb_ver=$(agsbx_kv_get DEPLOY_SC_SB 'version' 2>/dev/null) || sb_ver=''
      }
    fi
  fi

  _agsbx_deploy_abort_if_signaled "$we_acquired_lock" '' || return $?

  # 2.2 Stage credentials, transport paths, Xray profiles & immutable self-signed TLS generation
  stage_sec="${AGSBX_TX_STAGING_DIR}/secrets"
  agsbx_fs_ensure_dir "$stage_sec" 0700 "${AGSBX_ROOT}" || {
    _agsbx_deploy_fail_abort 'stage_sec_dir_failed' 1 "$we_acquired_lock" '' || rc=$?
    return "$rc"
  }
  if [ -n "$xr_prof_list" ]; then
    agsbx_fs_ensure_dir "${stage_sec}/xray-profiles" 0700 "${AGSBX_ROOT}" || {
      _agsbx_deploy_fail_abort 'stage_xrprof_dir_failed' 1 "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
  fi

  if [ "$need_uuid" = 'yes' ]; then
    agsbx_secrets_prepare_uuid "${stage_sec}/uuid" "$spec_uuid" "${AGSBX_DIR_SECRETS}/uuid" >/dev/null || {
      rc=$?
      _agsbx_deploy_fail_abort 'prepare_uuid_failed' "$rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
  fi
  if [ "$need_re_xr" = 'yes' ]; then
    agsbx_secrets_prepare_reality_kv "${stage_sec}/reality-xray.kv" "$spec_reym" "${AGSBX_DIR_SECRETS}/reality-xray.kv" "$cand_xray_bin" DEPLOY_RE_XR || {
      rc=$?
      _agsbx_deploy_fail_abort 'prepare_reality_xray_failed' "$rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
  fi
  if [ "$need_vlessenc" = 'yes' ]; then
    agsbx_secrets_prepare_vlessenc_kv "${stage_sec}/vlessenc-xray.kv" "${AGSBX_DIR_SECRETS}/vlessenc-xray.kv" "$cand_xray_bin" DEPLOY_VE || {
      rc=$?
      _agsbx_deploy_fail_abort 'prepare_vlessenc_failed' "$rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
  fi
  if [ "$need_re_sb" = 'yes' ]; then
    agsbx_secrets_prepare_reality_kv "${stage_sec}/reality-singbox.kv" "$spec_reym" "${AGSBX_DIR_SECRETS}/reality-singbox.kv" '' DEPLOY_RE_SB || {
      rc=$?
      _agsbx_deploy_fail_abort 'prepare_reality_singbox_failed' "$rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
  fi
  if [ "$need_obfs" = 'yes' ]; then
    agsbx_secrets_prepare_obfs_pass "${stage_sec}/obfs_pass" "$spec_obfs" "${AGSBX_DIR_SECRETS}/obfs_pass" >/dev/null || {
      rc=$?
      _agsbx_deploy_fail_abort 'prepare_obfs_failed' "$rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
  fi
  if [ "$need_ss" = 'yes' ]; then
    agsbx_secrets_prepare_ss2022_kv "${stage_sec}/ss2022.kv" "${AGSBX_DIR_SECRETS}/ss2022.kv" "$cand_sb_bin" DEPLOY_SS || {
      rc=$?
      _agsbx_deploy_fail_abort 'prepare_ss2022_failed' "$rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
  fi
  if [ "$need_socks" = 'yes' ]; then
    agsbx_secrets_prepare_socks_kv "${stage_sec}/socks.kv" "${AGSBX_DIR_SECRETS}/socks.kv" DEPLOY_SOCKS || {
      rc=$?
      _agsbx_deploy_fail_abort 'prepare_socks_failed' "$rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
  fi
  if [ "$need_tpaths" = 'yes' ]; then
    stage_tpaths="${AGSBX_TX_STAGING_DIR}/transport-paths.kv"
    agsbx_secrets_prepare_transport_paths "$stage_tpaths" "${AGSBX_FILE_STATE_PATHS}" "$protos" DEPLOY_TP || {
      rc=$?
      _agsbx_deploy_fail_abort 'prepare_transport_paths_failed' "$rc" "$we_acquired_lock" '' || rc=$?
      return "$rc"
    }
  fi
  if [ "$need_tls" = 'yes' ]; then
    stage_cert_active="${AGSBX_TX_STAGING_DIR}/certs-active.kv"
    if [ "$cert_class_b" = 'yes' ]; then
      # Class B: renewal port (80/443) is held by a replaceable managed service; pre-check configs with
      # an isolated dummy cert in Stage 2 and issue the real ACME cert in Stage 4 after stopping that service.
      classb_dummy_dir="${AGSBX_TX_STAGING_DIR}/.classb_dummy"
      agsbx_cert_generate_selfsigned "$classb_dummy_dir" DEPLOY_CERT_DUMMY "${cert_sni:-classb.invalid}" '' \
        && agsbx_cert_write_active_kv "$stage_cert_active" DEPLOY_CERT_DUMMY || {
          rc=$?
          _agsbx_deploy_fail_abort 'prepare_classb_dummy_cert_failed' "$rc" "$we_acquired_lock" '' || rc=$?
          return "$rc"
        }
    else
      agsbx_cert_prepare_for_deploy DEPLOY_CERT_PLAN "$stage_cert_active" "${AGSBX_DIR_CERTS}" DEPLOY_CERT || {
        rc=$?
        _agsbx_deploy_fail_abort 'prepare_tls_cert_failed' "$rc" "$we_acquired_lock" '' || rc=$?
        return "$rc"
      }
      if [ "$(agsbx_kv_get DEPLOY_CERT 'created_gen' 2>/dev/null)" = 'yes' ]; then
        created_gen_id=$(agsbx_kv_get DEPLOY_CERT 'generation' 2>/dev/null) || created_gen_id=''
        [ -z "$created_gen_id" ] || created_cert_gen_dir="${AGSBX_DIR_CERT_RELEASES}/${created_gen_id}"
      fi
      cert_cur_gen=$(agsbx_kv_get DEPLOY_CERT 'generation' 2>/dev/null) || cert_cur_gen=''
      cert_prev_gen=$(agsbx_kv_get DEPLOY_CERT 'previous_generation' 2>/dev/null) || cert_prev_gen=''
      cert_sni=$(agsbx_kv_get DEPLOY_CERT 'sni' 2>/dev/null) || cert_sni="$cert_sni"
      cert_sha=$(agsbx_kv_get DEPLOY_CERT 'sha256' 2>/dev/null) || cert_sha=''
      cert_path=$(agsbx_kv_get DEPLOY_CERT 'cert_path' 2>/dev/null) || cert_path=''
      key_path=$(agsbx_kv_get DEPLOY_CERT 'key_path' 2>/dev/null) || key_path=''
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

  # Prepare staged Xray profile files (secrets/xray-profiles/<proto>.kv)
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

  # 2.3 Render & officially validate candidate core configs via registered core hooks
  if [ "$need_xray" = 'yes' ]; then
    xr_render=$(agsbx_core_get_hook 'xray' 'render') || {
      _agsbx_deploy_fail_abort 'missing_xray_render_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    xr_validate=$(agsbx_core_get_hook 'xray' 'validate') || {
      _agsbx_deploy_fail_abort 'missing_xray_validate_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    xr_health=$(agsbx_core_get_hook 'xray' 'health') || {
      _agsbx_deploy_fail_abort 'missing_xray_health_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    if [ "$has_xdrive" = 'yes' ]; then
      stage_xdrive_json="${AGSBX_TX_STAGING_DIR}/xdrive-client.json"
    fi
    local xr_cert_base="${AGSBX_DIR_CERTS}"
    [ "$cert_class_b" != 'yes' ] || xr_cert_base="$classb_dummy_dir"
    "$xr_render" "${AGSBX_TX_STAGING_DIR}/xray.json" "$stage_sec" '' '' "$cand_xray_bin" \
      "$stage_tpaths" "$xr_cert_base" "$stage_cert_active" "$stage_xdrive_json" || {
      rc=$?
      _agsbx_deploy_fail_abort 'render_xray_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    "$xr_validate" "${AGSBX_TX_STAGING_DIR}/xray.json" "$cand_xray_bin" || {
      rc=$?
      _agsbx_deploy_fail_abort 'validate_xray_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
  fi

  if [ "$need_singbox" = 'yes' ]; then
    sb_render=$(agsbx_core_get_hook 'singbox' 'render') || {
      _agsbx_deploy_fail_abort 'missing_singbox_render_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    sb_validate=$(agsbx_core_get_hook 'singbox' 'validate') || {
      _agsbx_deploy_fail_abort 'missing_singbox_validate_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    sb_health=$(agsbx_core_get_hook 'singbox' 'health') || {
      _agsbx_deploy_fail_abort 'missing_singbox_health_hook' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    local sb_cert_base="${AGSBX_DIR_CERTS}"
    [ "$cert_class_b" != 'yes' ] || sb_cert_base="$classb_dummy_dir"
    "$sb_render" "${AGSBX_TX_STAGING_DIR}/sing-box.json" "$stage_sec" '' '' "$cand_sb_bin" \
      "$stage_tpaths" "$sb_cert_base" "$stage_cert_active" || {
      rc=$?
      _agsbx_deploy_fail_abort 'render_singbox_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
    "$sb_validate" "${AGSBX_TX_STAGING_DIR}/sing-box.json" "$cand_sb_bin" "$stage_sec" || {
      rc=$?
      _agsbx_deploy_fail_abort 'validate_singbox_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
  fi

  # 2.4 Stage persisted KV state files & export files (jh.txt + xdns/xicmp/xdrive client JSONs)
  agsbx_kv_clear DEPLOY_STG_PORTS || {
    _agsbx_deploy_fail_abort 'kv_clear_failed' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  }
  for p in $protos; do
    local p_port=''
    p_port=$(agsbx_kv_get PLAN "port.${p}" 2>/dev/null) || p_port=''
    if [ -n "$p_port" ]; then
      agsbx_kv_set DEPLOY_STG_PORTS "port.${p}" "$p_port" || {
        _agsbx_deploy_fail_abort 'kv_set_port_failed' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
        return "$rc"
      }
    fi
  done
  agsbx_kv_write "${AGSBX_TX_STAGING_DIR}/ports.kv" DEPLOY_STG_PORTS 'ports' 1 0600 || {
    _agsbx_deploy_fail_abort 'stage_ports_kv_failed' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  }

  agsbx_kv_clear DEPLOY_STG_DEP \
    && agsbx_kv_set DEPLOY_STG_DEP 'cdn_domain' "$cdnym_val" \
    && agsbx_kv_set DEPLOY_STG_DEP 'cores' "$cores" \
    && agsbx_kv_set DEPLOY_STG_DEP 'hop_shypt' "$hop_shy_r" \
    && agsbx_kv_set DEPLOY_STG_DEP 'hop_xhypt' "$hop_xhy_r" \
    && agsbx_kv_set DEPLOY_STG_DEP 'ipv.action' "$ipv_act" \
    && agsbx_kv_set DEPLOY_STG_DEP 'ipv.value' "$eff_ipv_mode" \
    && agsbx_kv_set DEPLOY_STG_DEP 'node_name' "$node_name" \
    && agsbx_kv_set DEPLOY_STG_DEP 'protocols' "$protos" \
    && agsbx_kv_set DEPLOY_STG_DEP 'server_addr' "$server_addr" \
    && agsbx_kv_set DEPLOY_STG_DEP 'server_ipv4' "$server_v4" \
    && agsbx_kv_set DEPLOY_STG_DEP 'server_ipv6' "$server_v6" \
    && agsbx_kv_set DEPLOY_STG_DEP 'showlinks' "$showlinks_policy" \
    && agsbx_kv_set DEPLOY_STG_DEP 'systune' "$systune_policy" \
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
  agsbx_kv_set DEPLOY_STG_VER 'agsbx_version' "${AGSBX_VERSION:-v2.0.0 (261220.1)}" || true
  agsbx_kv_set DEPLOY_STG_VER 'contract_version' "${AGSBX_CONTRACT_VERSION:-2.0.0}" || true
  [ -z "$xray_ver" ] || agsbx_kv_set DEPLOY_STG_VER 'xray_version' "$xray_ver" || true
  [ -z "$sb_ver" ] || agsbx_kv_set DEPLOY_STG_VER 'singbox_version' "$sb_ver" || true
  agsbx_kv_write "${AGSBX_TX_STAGING_DIR}/version.kv" DEPLOY_STG_VER 'versions' 1 0600 || {
    _agsbx_deploy_fail_abort 'stage_version_kv_failed' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  }

  if [ "$has_sub_uri" = 'yes' ] && [ "$cert_class_b" != 'yes' ]; then
    local stg_sb_cfg=''
    [ "$need_singbox" = 'yes' ] && stg_sb_cfg="${AGSBX_TX_STAGING_DIR}/sing-box.json"
    agsbx_export_render_jh_file "${AGSBX_TX_STAGING_DIR}/jh.txt" "$server_addr" "$node_name" "$stage_sec" \
      PLAN "$protos" "$stage_tpaths" "${AGSBX_DIR_CERTS}" "$stage_cert_active" DEPLOY_STG_DEP "$stg_sb_cfg" || {
      rc=$?
      _agsbx_deploy_fail_abort 'stage_export_jh_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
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
  agsbx_tx_advance_stage 'STAGE_3_SNAPSHOT' || {
    rc=$?
    _agsbx_deploy_fail_abort 'stage3_advance_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  }

  local d
  for d in "${AGSBX_DIR_BIN}" "${AGSBX_DIR_CONFIG}" "${AGSBX_DIR_SECRETS}" "${AGSBX_DIR_SECRETS}/xray-profiles" \
           "${AGSBX_DIR_CERTS}" "${AGSBX_DIR_STATE}" "${AGSBX_DIR_EXPORT}" "${AGSBX_DIR_LOGS}" "${AGSBX_DIR_PIDS}"; do
    agsbx_fs_ensure_dir "$d" 0700 "${AGSBX_ROOT}" || {
      _agsbx_deploy_fail_abort "ensure_dir_failed" 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
  done

  if [ "$need_xray" = 'yes' ] || [ "$retire_xray" = 'yes' ]; then
    unit_xr_path=$(agsbx_svc_unit_path 'xray') || {
      _agsbx_deploy_fail_abort 'unit_xray_path_failed' 3 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
  fi
  if [ "$need_singbox" = 'yes' ] || [ "$retire_singbox" = 'yes' ]; then
    unit_sb_path=$(agsbx_svc_unit_path 'singbox') || {
      _agsbx_deploy_fail_abort 'unit_sb_path_failed' 3 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    }
  fi

  # Snapshot every file & service that Stage 4 may create, update, stop, or remove
  local snap_ok=1
  if [ "$need_install_xr" = 'yes' ]; then
    agsbx_tx_snapshot_file 'xray_bin' "${AGSBX_DIR_BIN}/xray" || snap_ok=0
  fi
  if [ "$need_install_sb" = 'yes' ]; then
    agsbx_tx_snapshot_file 'singbox_bin' "${AGSBX_DIR_BIN}/sing-box" || snap_ok=0
  fi
  [ "$need_uuid" != 'yes' ]     || agsbx_tx_snapshot_file 'sec_uuid' "${AGSBX_DIR_SECRETS}/uuid" || snap_ok=0
  [ "$need_re_xr" != 'yes' ]    || agsbx_tx_snapshot_file 'sec_reality_xray' "${AGSBX_DIR_SECRETS}/reality-xray.kv" || snap_ok=0
  [ "$need_re_sb" != 'yes' ]    || agsbx_tx_snapshot_file 'sec_reality_sb' "${AGSBX_DIR_SECRETS}/reality-singbox.kv" || snap_ok=0
  [ "$need_vlessenc" != 'yes' ] || agsbx_tx_snapshot_file 'sec_vlessenc_xray' "${AGSBX_DIR_SECRETS}/vlessenc-xray.kv" || snap_ok=0
  [ "$need_obfs" != 'yes' ]     || agsbx_tx_snapshot_file 'sec_obfs_pass' "${AGSBX_DIR_SECRETS}/obfs_pass" || snap_ok=0
  [ "$need_ss" != 'yes' ]       || agsbx_tx_snapshot_file 'sec_ss2022' "${AGSBX_DIR_SECRETS}/ss2022.kv" || snap_ok=0
  [ "$need_socks" != 'yes' ]    || agsbx_tx_snapshot_file 'sec_socks' "${AGSBX_DIR_SECRETS}/socks.kv" || snap_ok=0
  [ "$need_tpaths" != 'yes' ]   || agsbx_tx_snapshot_file 'state_tpaths' "${AGSBX_FILE_STATE_PATHS}" || snap_ok=0
  [ "$need_tls" != 'yes' ]      || agsbx_tx_snapshot_file 'certs_active' "${AGSBX_FILE_CERT_ACTIVE}" || snap_ok=0
  if [ -n "$stage_ext_src" ]; then
    agsbx_fs_ensure_dir "${AGSBX_DIR_CERT_EXTERNAL}" 0700 "${AGSBX_ROOT}" || snap_ok=0
    agsbx_tx_snapshot_file 'certs_ext_src' "${AGSBX_FILE_CERT_EXTERNAL_KV}" || snap_ok=0
  fi
  if [ -n "$hop_specs" ]; then
    if command -v crontab >/dev/null 2>&1; then
      need_hop_cron='yes'
    else
      agsbx_log_warn "crontab not found; hop NAT rules will apply now but require crontab for @reboot persistence"
    fi
  elif [ "$prev_hop_managed" = 'yes' ] && command -v crontab >/dev/null 2>&1; then
    remove_hop_cron='yes'
  fi

  if [ "$cert_need_cron" = 'yes' ] || [ "$need_hop_cron" = 'yes' ] || [ "$remove_hop_cron" = 'yes' ]; then
    local cron_snap_rc=0
    agsbx_tx_snapshot_cron 'cron_managed' || cron_snap_rc=$?
    if [ "$cron_snap_rc" -eq 6 ]; then
      if [ "$cert_need_cron" = 'yes' ]; then
        _agsbx_deploy_fail_abort 'missing_crontab_for_acme' 6 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
        return "$rc"
      fi
      need_hop_cron='no'
      remove_hop_cron='no'
    elif [ "$cron_snap_rc" -ne 0 ]; then
      snap_ok=0
    fi
  fi
  if [ "$need_fw_hops" = 'yes' ]; then
    agsbx_tx_snapshot_custom 'fw_hops' 'firewall_hop' || snap_ok=0
  fi
  if [ "$ipv_act" = 'apply' ]; then
    agsbx_tx_snapshot_custom 'ip_policy' 'ip_policy' || snap_ok=0
  fi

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

  agsbx_tx_snapshot_file 'state_ports' "${AGSBX_FILE_STATE_PORTS}" || snap_ok=0
  agsbx_tx_snapshot_file 'state_deploy' "${AGSBX_FILE_STATE_DEPLOY}" || snap_ok=0
  agsbx_tx_snapshot_file 'meta_ver' "${AGSBX_FILE_VERSION_KV}" || snap_ok=0
  agsbx_tx_snapshot_file 'export_jh' "${AGSBX_DIR_EXPORT}/jh.txt" || snap_ok=0
  agsbx_tx_snapshot_file 'export_xdns' "${AGSBX_DIR_EXPORT}/xdns-client.json" || snap_ok=0
  agsbx_tx_snapshot_file 'export_xicmp' "${AGSBX_DIR_EXPORT}/xicmp-client.json" || snap_ok=0
  agsbx_tx_snapshot_file 'export_xdrive' "${AGSBX_DIR_EXPORT}/xdrive-client.json" || snap_ok=0

  if [ "$snap_ok" -ne 1 ]; then
    _agsbx_deploy_fail_abort 'stage3_snapshot_incomplete' 1 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  fi

  if [ "$need_xray" = 'yes' ]; then
    if agsbx_kv_load "${AGSBX_TX_SNAPSHOT_DIR}/svc/svc_xray.kv" DEPLOY_SNAP_XR 'svc_snapshot' 1 2>/dev/null; then
      prev_xr_active=$(agsbx_kv_get DEPLOY_SNAP_XR 'active_state' 2>/dev/null) || prev_xr_active='not-found'
    fi
    [ "$prev_xr_active" = 'active' ] && xr_svc_act='restart' || xr_svc_act='start'
  fi
  if [ "$need_singbox" = 'yes' ]; then
    if agsbx_kv_load "${AGSBX_TX_SNAPSHOT_DIR}/svc/svc_singbox.kv" DEPLOY_SNAP_SB 'svc_snapshot' 1 2>/dev/null; then
      prev_sb_active=$(agsbx_kv_get DEPLOY_SNAP_SB 'active_state' 2>/dev/null) || prev_sb_active='not-found'
    fi
    [ "$prev_sb_active" = 'active' ] && sb_svc_act='restart' || sb_svc_act='start'
  fi

  _agsbx_deploy_abort_if_signaled "$we_acquired_lock" "$created_cert_gen_dir" || return $?

  # === STAGE 4: Minimal-Downtime Cutover (INTENT -> ACT -> DONE) ===
  agsbx_tx_advance_stage 'STAGE_4_CUTOVER' || {
    rc=$?
    _agsbx_deploy_fail_abort 'stage4_advance_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  }

  local cut_ok=1
  if [ "$need_install_xr" = 'yes' ]; then
    agsbx_tx_apply_file 'xray_bin' "$cand_xray_bin" "${AGSBX_DIR_BIN}/xray" 0700 || cut_ok=0
  fi
  if [ "$need_install_sb" = 'yes' ]; then
    agsbx_tx_apply_file 'singbox_bin' "$cand_sb_bin" "${AGSBX_DIR_BIN}/sing-box" 0700 || cut_ok=0
  fi
  [ "$cut_ok" -ne 1 ] || [ "$need_uuid" != 'yes' ]     || agsbx_tx_apply_file 'sec_uuid' "${stage_sec}/uuid" "${AGSBX_DIR_SECRETS}/uuid" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_re_xr" != 'yes' ]    || agsbx_tx_apply_file 'sec_reality_xray' "${stage_sec}/reality-xray.kv" "${AGSBX_DIR_SECRETS}/reality-xray.kv" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_re_sb" != 'yes' ]    || agsbx_tx_apply_file 'sec_reality_sb' "${stage_sec}/reality-singbox.kv" "${AGSBX_DIR_SECRETS}/reality-singbox.kv" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_vlessenc" != 'yes' ] || agsbx_tx_apply_file 'sec_vlessenc_xray' "${stage_sec}/vlessenc-xray.kv" "${AGSBX_DIR_SECRETS}/vlessenc-xray.kv" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_obfs" != 'yes' ]     || agsbx_tx_apply_file 'sec_obfs_pass' "${stage_sec}/obfs_pass" "${AGSBX_DIR_SECRETS}/obfs_pass" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_ss" != 'yes' ]       || agsbx_tx_apply_file 'sec_ss2022' "${stage_sec}/ss2022.kv" "${AGSBX_DIR_SECRETS}/ss2022.kv" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_socks" != 'yes' ]    || agsbx_tx_apply_file 'sec_socks' "${stage_sec}/socks.kv" "${AGSBX_DIR_SECRETS}/socks.kv" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ "$need_tpaths" != 'yes' ]   || agsbx_tx_apply_file 'state_tpaths' "$stage_tpaths" "${AGSBX_FILE_STATE_PATHS}" 0600 || cut_ok=0
  # Class B ACME issuance: stop managed services holding renewal port 80/443, issue real cert,
  # then re-render and re-validate real configs + jh.txt pointing at the real immutable generation.
  if [ "$cut_ok" -eq 1 ] && [ "$cert_class_b" = 'yes' ]; then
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
        created_gen_id=$(agsbx_kv_get DEPLOY_CERT 'generation' 2>/dev/null) || created_gen_id=''
        [ -z "$created_gen_id" ] || created_cert_gen_dir="${AGSBX_DIR_CERT_RELEASES}/${created_gen_id}"
      fi
      cert_cur_gen=$(agsbx_kv_get DEPLOY_CERT 'generation' 2>/dev/null) || cert_cur_gen=''
      cert_prev_gen=$(agsbx_kv_get DEPLOY_CERT 'previous_generation' 2>/dev/null) || cert_prev_gen=''
      cert_sni=$(agsbx_kv_get DEPLOY_CERT 'sni' 2>/dev/null) || cert_sni="$cert_sni"
      cert_sha=$(agsbx_kv_get DEPLOY_CERT 'sha256' 2>/dev/null) || cert_sha=''
      cert_path=$(agsbx_kv_get DEPLOY_CERT 'cert_path' 2>/dev/null) || cert_path=''
      key_path=$(agsbx_kv_get DEPLOY_CERT 'key_path' 2>/dev/null) || key_path=''
    fi
    if [ "$cut_ok" -eq 1 ] && [ "$need_xray" = 'yes' ]; then
      "$xr_render" "${AGSBX_TX_STAGING_DIR}/xray.json" "$stage_sec" '' '' "$cand_xray_bin" \
        "$stage_tpaths" "${AGSBX_DIR_CERTS}" "$stage_cert_active" "$stage_xdrive_json" \
        && "$xr_validate" "${AGSBX_TX_STAGING_DIR}/xray.json" "$cand_xray_bin" || cut_ok=0
    fi
    if [ "$cut_ok" -eq 1 ] && [ "$need_singbox" = 'yes' ]; then
      "$sb_render" "${AGSBX_TX_STAGING_DIR}/sing-box.json" "$stage_sec" '' '' "$cand_sb_bin" \
        "$stage_tpaths" "${AGSBX_DIR_CERTS}" "$stage_cert_active" \
        && "$sb_validate" "${AGSBX_TX_STAGING_DIR}/sing-box.json" "$cand_sb_bin" "$stage_sec" || cut_ok=0
    fi
    if [ "$cut_ok" -eq 1 ] && [ "$has_sub_uri" = 'yes' ]; then
      local stg_sb_b=''
      [ "$need_singbox" = 'yes' ] && stg_sb_b="${AGSBX_TX_STAGING_DIR}/sing-box.json"
      agsbx_export_render_jh_file "${AGSBX_TX_STAGING_DIR}/jh.txt" "$server_addr" "$node_name" "$stage_sec" \
        PLAN "$protos" "$stage_tpaths" "${AGSBX_DIR_CERTS}" "$stage_cert_active" DEPLOY_STG_DEP "$stg_sb_b" || cut_ok=0
    fi
  fi

  [ "$cut_ok" -ne 1 ] || [ "$need_tls" != 'yes' ]      || agsbx_tx_apply_file 'certs_active' "$stage_cert_active" "${AGSBX_FILE_CERT_ACTIVE}" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || [ -z "$stage_ext_src" ]       || agsbx_tx_apply_file 'certs_ext_src' "$stage_ext_src" "${AGSBX_FILE_CERT_EXTERNAL_KV}" 0600 || cut_ok=0

  if [ "$cut_ok" -eq 1 ]; then
    for p in $xr_prof_list; do
      agsbx_tx_apply_file "prof_${p}" "${stage_sec}/xray-profiles/${p}.kv" "${AGSBX_DIR_SECRETS}/xray-profiles/${p}.kv" 0600 || { cut_ok=0; break; }
    done
  fi

  if [ "$cut_ok" -eq 1 ] && [ "$need_xray" = 'yes' ]; then
    agsbx_tx_apply_file 'cfg_xray' "${AGSBX_TX_STAGING_DIR}/xray.json" "${AGSBX_DIR_CONFIG}/xray.json" 0600 || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$need_singbox" = 'yes' ]; then
    agsbx_tx_apply_file 'cfg_singbox' "${AGSBX_TX_STAGING_DIR}/sing-box.json" "${AGSBX_DIR_CONFIG}/sing-box.json" 0600 || cut_ok=0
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

  # Stop retired cores before starting new ones (frees any reclaimed ports cleanly)
  if [ "$cut_ok" -eq 1 ] && [ "$retire_xray" = 'yes' ]; then
    agsbx_tx_apply_service_action 'svc_xray' 'xray' 'stop' \
      && agsbx_tx_apply_service_action 'svc_xray' 'xray' 'disable' || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$retire_singbox" = 'yes' ]; then
    agsbx_tx_apply_service_action 'svc_singbox' 'singbox' 'stop' \
      && agsbx_tx_apply_service_action 'svc_singbox' 'singbox' 'disable' || cut_ok=0
  fi

  # Apply host IP policy BEFORE starting services so listeners bind cleanly to active stack (#06)
  if [ "$cut_ok" -eq 1 ] && [ "$ipv_act" = 'apply' ]; then
    agsbx_tx_apply_custom 'ip_policy' 'ip_policy' "$ipv_val" || cut_ok=0
  fi

  # Install/update managed service units, single conditional daemon-reload (#08), and start/restart active cores
  if [ "$cut_ok" -eq 1 ] && [ "$need_xray" = 'yes' ]; then
    agsbx_tx_apply_service_unit 'unit_xray' 'xray' 'Airgosbx Xray Core Service' \
      "${AGSBX_DIR_BIN}/xray run -c ${AGSBX_DIR_CONFIG}/xray.json" '' '' || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$need_singbox" = 'yes' ]; then
    agsbx_tx_apply_service_unit 'unit_singbox' 'singbox' 'Airgosbx Sing-box Core Service' \
      "${AGSBX_DIR_BIN}/sing-box run -c ${AGSBX_DIR_CONFIG}/sing-box.json" '' '' || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ]; then
    agsbx_svc_daemon_reload_if_needed 'no' || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$need_xray" = 'yes' ]; then
    agsbx_tx_apply_service_action 'svc_xray' 'xray' 'enable' \
      && agsbx_tx_apply_service_action 'svc_xray' 'xray' "$xr_svc_act" || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$need_singbox" = 'yes' ]; then
    agsbx_tx_apply_service_action 'svc_singbox' 'singbox' 'enable' \
      && agsbx_tx_apply_service_action 'svc_singbox' 'singbox' "$sb_svc_act" || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$need_fw_hops" = 'yes' ]; then
    agsbx_tx_apply_custom 'fw_hops' 'firewall_hop' "$hop_specs" "$has_v6" || cut_ok=0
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

  if [ "$cut_ok" -ne 1 ]; then
    _agsbx_deploy_fail_abort 'stage4_cutover_failed' 4 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  fi

  _agsbx_deploy_abort_if_signaled "$we_acquired_lock" "$created_cert_gen_dir" || return $?

  # === STAGE 5: Health Verification Matrix ===
  agsbx_tx_advance_stage 'STAGE_5_VERIFY' || {
    rc=$?
    _agsbx_deploy_fail_abort 'stage5_advance_failed' "$rc" "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  }

  [[ "$max_retries" =~ $re_pos ]] || max_retries=5
  [[ "$retry_interval" =~ $re_pos ]] || retry_interval=1
  retries=0
  while [ "$retries" -lt "$max_retries" ]; do
    retries=$(( retries + 1 ))
    health_rc=0
    if [ "$need_xray" = 'yes' ]; then
      "$xr_health" PLAN "$protos" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ] && [ "$need_singbox" = 'yes' ]; then
      "$sb_health" PLAN "$protos" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ] && [ "$need_tls" = 'yes' ]; then
      agsbx_cert_configs_match_paths "$cores" "$cert_path" "$key_path" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ] && [ "$need_tls" = 'yes' ]; then
      agsbx_cert_verify_presented "$protos" PLAN "$cert_sha" "$cert_sni" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ]; then
      health_ok='yes'
      break
    fi
    _agsbx_deploy_abort_if_signaled "$we_acquired_lock" "$created_cert_gen_dir" || return $?
    if [ "$retries" -lt "$max_retries" ]; then
      sleep "$retry_interval" 2>/dev/null || true
    fi
  done

  # Verify committed export files match enabled protocol categories
  local exp_ok='yes'
  if [ "$has_sub_uri" = 'yes' ]; then
    if [ ! -s "${AGSBX_DIR_EXPORT}/jh.txt" ] || [ -L "${AGSBX_DIR_EXPORT}/jh.txt" ]; then
      exp_ok='no'
    fi
  fi
  if [ "$has_xdns" = 'yes' ]; then
    if [ ! -s "${AGSBX_DIR_EXPORT}/xdns-client.json" ] || [ -L "${AGSBX_DIR_EXPORT}/xdns-client.json" ]; then
      exp_ok='no'
    fi
  fi
  if [ "$has_xicmp" = 'yes' ]; then
    if [ ! -s "${AGSBX_DIR_EXPORT}/xicmp-client.json" ] || [ -L "${AGSBX_DIR_EXPORT}/xicmp-client.json" ]; then
      exp_ok='no'
    fi
  fi
  if [ "$has_xdrive" = 'yes' ]; then
    if [ ! -s "${AGSBX_DIR_EXPORT}/xdrive-client.json" ] || [ -L "${AGSBX_DIR_EXPORT}/xdrive-client.json" ]; then
      exp_ok='no'
    fi
  fi

  if [ "$health_ok" != 'yes' ] || [ "$exp_ok" != 'yes' ]; then
    _agsbx_deploy_fail_abort 'stage5_health_verification_failed' 4 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  fi

  # Apply optional opt-in standalone host tuning ONLY after core health passes (#31, D-2)
  if [ "$systune_policy" != 'off' ]; then
    tune_rc=0
    agsbx_sys_tuning_apply "$systune_policy" || tune_rc=$?
    if [ "$tune_rc" -ne 0 ]; then
      _agsbx_deploy_fail_abort 'stage5_systune_apply_failed' 4 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
      return "$rc"
    fi
  fi

  # === STAGE 6: Sole Commit Point & Post-Commit Finalization ===
  agsbx_tx_commit || {
    _agsbx_deploy_fail_abort 'stage6_commit_failed' 4 "$we_acquired_lock" "$created_cert_gen_dir" || rc=$?
    return "$rc"
  }
  if [ "$need_tls" = 'yes' ] && [ -n "$cert_cur_gen" ]; then
    agsbx_cert_prune_old_generations "${AGSBX_DIR_CERTS}" "$cert_cur_gen" "$cert_prev_gen" || true
  fi

  rc=0
  agsbx_tx_finalize || rc=$?
  if [ "$rc" -ne 0 ]; then
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  fi

  agsbx_summary_print_deploy_result "$showlinks_policy" "$op" || true

  [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
  return 0
}

# --- 4. Daily Service Control (`start|stop|restart|reload` & `res`) ---

agsbx_engine_service_ctl() {
  local IFS=$' \t\n'
  local action="${1:-}"
  local target="${2:-all}"
  local we_acquired_lock='no' lock_rc=0 takeover_st=''
  local deployed_cores='' targets='' core act_rc=0 fail_rc=0 val_fn=''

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
  deployed_cores=$(agsbx_kv_get SVC_CTL_DEP 'cores' 2>/dev/null) || deployed_cores=''
  if [ -z "$deployed_cores" ]; then
    agsbx_log_err "no deployed cores recorded in ${AGSBX_FILE_STATE_DEPLOY}"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "$target" = 'all' ]; then
    targets="$deployed_cores"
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

  for core in $targets; do
    act_rc=0
    case "$action" in
      start)   agsbx_svc_start "$core"   || act_rc=$? ;;
      stop)    agsbx_svc_stop "$core"    || act_rc=$? ;;
      restart) agsbx_svc_restart "$core" || act_rc=$? ;;
      reload)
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
          if [ "$core" = 'xray' ] || [ "$core" = 'singbox' ]; then
            agsbx_svc_restart "$core" || act_rc=$?
          else
            agsbx_svc_reload "$core" || act_rc=$?
          fi
        fi
        ;;
    esac
    if [ "$act_rc" -ne 0 ]; then
      fail_rc="$act_rc"
      agsbx_log_err "service ${action} failed for ${core} (rc=${act_rc})"
    fi
  done

  agsbx_summary_print_redacted "${action}:${target}" || true

  [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
  return "$fail_rc"
}

agsbx_engine_res() {
  agsbx_engine_service_ctl 'restart' 'all'
}

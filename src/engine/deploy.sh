# Airgosbx dev2 — L5 Transactional Deployment Engine & Service Control (P2/S2.4: Xray vlpt)
# Orchestrates Stage 0-6 via src/engine/transaction.sh, core registry hooks, supply_chain.sh,
# secrets.sh, port_plan.sh, and export/summary.sh. Zero direct systemctl calls, zero test doubles.

[ -n "${_AGSBX_MOD_ENGINE_DEPLOY_LOADED:-}" ] && return 0
_AGSBX_MOD_ENGINE_DEPLOY_LOADED=1

# --- 1. Internal Helpers: Scope, Host IP Detection, Ownership & Concurrency Guards ---

# Validate P2/S2.4 supported feature boundary BEFORE acquiring lock or touching host (fail closed exit 6)
_agsbx_deploy_check_p2_scope() {
  local IFS=$' \t\n'
  local protos cores p core warp_r sub_en argo_en systune_val idx
  local unsupported_protos='' unsupported_cores=''

  protos=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || protos=''
  cores=$(agsbx_kv_get SPEC 'cores' 2>/dev/null) || cores=''
  if [ -z "$protos" ] || [ -z "$cores" ]; then
    agsbx_log_err "deployment SPEC is empty or not normalized"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  for p in $protos; do
    case "$p" in
      vlpt) ;;
      *) unsupported_protos="${unsupported_protos}${unsupported_protos:+ }${p}" ;;
    esac
  done
  if [ -n "$unsupported_protos" ]; then
    agsbx_log_err "protocol(s) [${unsupported_protos}] are scheduled for P3-P4 (P2/S2.4 supports vlpt)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  for core in $cores; do
    case "$core" in
      xray)
        if ! agsbx_core_verify_hooks_loaded 'xray' >/dev/null 2>&1; then
          agsbx_log_err "required core hooks for 'xray' are not loaded"
          return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
        fi
        ;;
      *)
        unsupported_cores="${unsupported_cores}${unsupported_cores:+ }${core}"
        ;;
    esac
  done
  if [ -n "$unsupported_cores" ]; then
    agsbx_log_err "core provider(s) [${unsupported_cores}] are scheduled for P3-P4"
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
    agsbx_log_err "Argo tunnel integration is scheduled for P4/S4.4"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  systune_val=$(agsbx_kv_get SPEC 'policy.systune' 2>/dev/null) || systune_val='off'
  if [ "$systune_val" != 'off' ]; then
    agsbx_log_err "system tuning (systune=${systune_val}) is scheduled for P3/S3.3"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  return 0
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

# Pre-write file type & service-slot ownership gate (R3-24)
_agsbx_deploy_check_prewrite_types() {
  local target unit_rc=0

  for target in \
    "${AGSBX_DIR_BIN}/xray" \
    "${AGSBX_DIR_CONFIG}/xray.json" \
    "${AGSBX_DIR_SECRETS}/uuid" \
    "${AGSBX_DIR_SECRETS}/reality-xray.kv" \
    "${AGSBX_DIR_SECRETS}/vlessenc-xray.kv" \
    "${AGSBX_FILE_STATE_PORTS}" \
    "${AGSBX_FILE_STATE_DEPLOY}" \
    "${AGSBX_FILE_VERSION_KV}" \
    "${AGSBX_DIR_EXPORT}/jh.txt"; do
    if [ -L "$target" ] || [ -d "$target" ]; then
      agsbx_log_err "pre-write type gate failed (symlink or directory at target): ${target} (R3-24)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  done

  agsbx_svc_unit_is_managed 'xray' || unit_rc=$?
  if [ "$unit_rc" -eq "${AGSBX_TRI_FOREIGN:-3}" ]; then
    agsbx_log_err "refusing to overwrite foreign systemd unit for xray"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  elif [ "$unit_rc" -eq "${AGSBX_TRI_ERR:-2}" ]; then
    agsbx_log_err "cannot verify systemd unit ownership for xray"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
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

# Check whether SIGINT/SIGTERM arrived mid-transaction and abort cleanly
_agsbx_deploy_abort_if_signaled() {
  local sig_rc=0
  if agsbx_tx_signal_caught >/dev/null; then
    agsbx_tx_abort 'signal_interrupted' 130 || sig_rc=$?
    return "$sig_rc"
  fi
  return 0
}

# --- 2. Read-Only Preview Helper (shared by TUI Section 4 without holding exclusive lock) ---

agsbx_engine_deploy_preview_text() {
  local op="${1:-install}"
  local managed_map='' plan_rc=0 vlpt_port='' cores='' protos='' prev_port='' line
  local p2_rc=0

  _agsbx_deploy_check_p2_scope || p2_rc=$?
  if [ "$p2_rc" -ne 0 ]; then
    printf 'P2 範圍提示：目前版本僅支援 Xray vlpt（其他協議／出站／訂閱／調優於 P3-P5 接齊）。\n'
    return "$p2_rc"
  fi

  managed_map=$(_agsbx_deploy_build_managed_map)
  agsbx_sys_collect_host_facts "$managed_map" || return 1
  if [ "$op" = 'rep' ]; then
    _agsbx_deploy_load_prev_ports || return 1
    prev_port=$(agsbx_kv_get PREV 'prev.port.vlpt' 2>/dev/null) || prev_port=''
  else
    agsbx_kv_clear PREV || return 1
  fi

  agsbx_port_plan_compute 'none' || plan_rc=$?
  protos=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || protos=''
  cores=$(agsbx_kv_get SPEC 'cores' 2>/dev/null) || cores=''
  printf '操作類型: %s  |  目標協議: %s  |  推導核心: %s\n' "$op" "${protos:-none}" "${cores:-none}"

  if [ "$plan_rc" -eq 0 ]; then
    vlpt_port=$(agsbx_kv_get PLAN 'port.vlpt' 2>/dev/null) || vlpt_port=''
    if [ "$op" = 'rep' ] && [ -n "$prev_port" ]; then
      printf '埠規劃 (vlpt): %s -> %s (受影響服務: agsbx-xray.service)\n' "$prev_port" "$vlpt_port"
    else
      printf '埠規劃 (vlpt): %s (將建立服務: agsbx-xray.service)\n' "$vlpt_port"
    fi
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
  local op="${1:-install}"
  local we_acquired_lock='no'
  local rc=0 lock_rc=0 takeover_st='' be=''
  local managed_map='' plan_rc=0 line
  local server_addr='' server_v4='' server_v6='' has_v6='no' node_name=''
  local spec_name='' spec_uuid='' spec_reym='' ipv_act='keep' ipv_val=''
  local showlinks_policy='auto' systune_policy='off' protos='' cores='' vlpt_port=''
  local need_install_bin='yes' cand_xray_bin='' xray_ver='' sc_rc=0 ver_rc=0
  local stage_sec='' render_fn='' validate_fn='' health_fn=''
  local unit_path='' prev_active='not-found' svc_act='start'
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

  # Pre-lock gates: platform, privilege, tools, init backend, P2 scope (D-3; zero side effects)
  agsbx_sys_require_linux || return $?
  agsbx_sys_require_root || return $?
  agsbx_sys_require_tools '@core' || return $?
  _agsbx_deploy_check_p2_scope || return $?

  be=$(agsbx_svc_backend) || return $?
  if [ "$be" != 'systemd' ]; then
    agsbx_log_err "service backend '${be}' is not enabled in P2/S2.4 (scheduled for P3/S3.4)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  agsbx_sys_require_tools '@systemd' || return $?

  # Acquire exclusive operation lock outside removable root
  if ! agsbx_lock_is_held exclusive; then
    agsbx_lock_acquire exclusive || lock_rc=$?
    if [ "$lock_rc" -ne 0 ]; then
      return "$lock_rc"
    fi
    we_acquired_lock='yes'
  fi

  # Verify TUI concurrency expectations under exclusive lock (Boundary #6)
  _agsbx_deploy_check_concurrency_tokens || {
    rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  # Ownership, takeover state & pre-write type checks BEFORE beginning transaction (R3-08, R3-24)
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

  _agsbx_deploy_check_prewrite_types || {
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
    agsbx_tx_abort 'stage1_advance_failed' "$rc" || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  _agsbx_deploy_abort_if_signaled || { rc=$?; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }

  managed_map=$(_agsbx_deploy_build_managed_map)
  if ! agsbx_sys_collect_host_facts "$managed_map"; then
    agsbx_tx_abort 'host_facts_failed' 1 || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  fi

  _agsbx_deploy_detect_host_ips DEPLOY_NET || {
    rc=$?
    agsbx_tx_abort 'host_ip_detect_failed' "$rc" || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }
  has_v6=$(agsbx_kv_get DEPLOY_NET 'has_ipv6' 2>/dev/null) || has_v6='no'
  agsbx_kv_set HOST 'host.has_ipv6' "$has_v6" || {
    agsbx_tx_abort 'host_kv_failed' 1 || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  if [ "$op" = 'rep' ]; then
    _agsbx_deploy_load_prev_ports || {
      agsbx_tx_abort 'prev_ports_failed' 1 || rc=$?
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" DEPLOY_PREV_DEP 'deployment' 1 2>/dev/null || agsbx_kv_clear DEPLOY_PREV_DEP
  else
    agsbx_kv_clear PREV || true
    agsbx_kv_clear DEPLOY_PREV_DEP || true
  fi

  agsbx_port_plan_compute 'none' || plan_rc=$?
  if [ "$plan_rc" -ne 0 ]; then
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      agsbx_log_err "port plan conflict: ${line}"
    done <<EOF_DEPLOY_CONFLICTS
$AGSBX_PLAN_CONFLICTS
EOF_DEPLOY_CONFLICTS
    agsbx_tx_abort 'port_plan_conflict' "$plan_rc" || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  fi

  protos=$(agsbx_kv_get SPEC 'protocols') || protos='vlpt'
  cores=$(agsbx_kv_get SPEC 'cores') || cores='xray'
  vlpt_port=$(agsbx_kv_get PLAN 'port.vlpt') || vlpt_port=''
  spec_name=$(agsbx_kv_get SPEC 'common.name' 2>/dev/null) || spec_name=''
  spec_uuid=$(agsbx_kv_get SPEC 'common.uuid' 2>/dev/null) || spec_uuid=''
  spec_reym=$(agsbx_kv_get SPEC 'common.reym' 2>/dev/null) || spec_reym=''
  ipv_act=$(agsbx_kv_get SPEC 'ipv.action' 2>/dev/null) || ipv_act='keep'
  ipv_val=$(agsbx_kv_get SPEC 'ipv.value' 2>/dev/null) || ipv_val=''
  showlinks_policy=$(agsbx_kv_get SPEC 'policy.showlinks' 2>/dev/null) || showlinks_policy='auto'
  systune_policy=$(agsbx_kv_get SPEC 'policy.systune' 2>/dev/null) || systune_policy='off'

  # Resolve deterministic server_addr & node_name (explicit > previous on rep > local route IP > fallback)
  server_v4=$(agsbx_kv_get DEPLOY_NET 'ipv4' 2>/dev/null) || server_v4=''
  server_v6=$(agsbx_kv_get DEPLOY_NET 'ipv6' 2>/dev/null) || server_v6=''
  server_addr=$(agsbx_kv_get DEPLOY_NET 'override' 2>/dev/null) || server_addr=''
  if [ -z "$server_addr" ] && [ "$op" = 'rep' ]; then
    server_addr=$(agsbx_kv_get DEPLOY_PREV_DEP 'server_addr' 2>/dev/null) || server_addr=''
    [ -n "$server_v4" ] || server_v4=$(agsbx_kv_get DEPLOY_PREV_DEP 'server_ipv4' 2>/dev/null) || server_v4=''
    [ -n "$server_v6" ] || server_v6=$(agsbx_kv_get DEPLOY_PREV_DEP 'server_ipv6' 2>/dev/null) || server_v6=''
  fi
  if [ -z "$server_addr" ]; then
    if [ "$ipv_act" = 'apply' ] && [ "$ipv_val" = '6' ] && [ -n "$server_v6" ]; then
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
    agsbx_tx_abort 'stage2_advance_failed' "$rc" || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  _agsbx_deploy_abort_if_signaled || { rc=$?; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }

  # 2.1 Resolve Xray binary (reuse verified live >= min version unless forced or absent)
  if [ "${AGSBX_FORCE_DOWNLOAD:-0}" != '1' ] \
    && [ -x "${AGSBX_DIR_BIN}/xray" ] && [ ! -L "${AGSBX_DIR_BIN}/xray" ]; then
    xray_ver=$(agsbx_core_xray_binary_version "${AGSBX_DIR_BIN}/xray" 2>/dev/null) || xray_ver=''
    if [ -n "$xray_ver" ]; then
      ver_rc=0
      agsbx_semver_ge "$xray_ver" "${AGSBX_XRAY_MIN_VERSION:-26.3.27}" || ver_rc=$?
      if [ "$ver_rc" -eq 0 ]; then
        need_install_bin='no'
        cand_xray_bin="${AGSBX_DIR_BIN}/xray"
      fi
    fi
  fi

  if [ "$need_install_bin" = 'yes' ]; then
    local sc_dir="${AGSBX_TX_STAGING_DIR}/sc-xray"
    agsbx_fs_ensure_dir "$sc_dir" 0700 "${AGSBX_ROOT}" || {
      agsbx_tx_abort 'sc_dir_failed' 1 || rc=$?
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    agsbx_sc_stage_candidate 'xray' 'latest' "$sc_dir" 'install' '' || sc_rc=$?
    if [ "$sc_rc" -ne 0 ]; then
      agsbx_tx_abort 'stage_xray_binary_failed' "$sc_rc" || rc=$?
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    fi
    agsbx_kv_load "${sc_dir}/candidate.kv" DEPLOY_SC_XRAY 'sc_candidate' 1 || {
      agsbx_tx_abort 'candidate_kv_load_failed' 3 || rc=$?
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    cand_xray_bin=$(agsbx_kv_get DEPLOY_SC_XRAY 'candidate_path') || {
      agsbx_tx_abort 'candidate_path_missing' 3 || rc=$?
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    xray_ver=$(agsbx_core_xray_binary_version "$cand_xray_bin" 2>/dev/null) || {
      xray_ver=$(agsbx_kv_get DEPLOY_SC_XRAY 'version' 2>/dev/null) || xray_ver=''
    }
  fi

  _agsbx_deploy_abort_if_signaled || { rc=$?; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }

  # 2.2 Stage credentials into isolated tx staging/secrets/ (0600, R3-17 pairing checked)
  stage_sec="${AGSBX_TX_STAGING_DIR}/secrets"
  agsbx_fs_ensure_dir "$stage_sec" 0700 "${AGSBX_ROOT}" || {
    agsbx_tx_abort 'stage_sec_dir_failed' 1 || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  agsbx_secrets_prepare_uuid "${stage_sec}/uuid" "$spec_uuid" "${AGSBX_DIR_SECRETS}/uuid" >/dev/null || {
    rc=$?
    agsbx_tx_abort 'prepare_uuid_failed' "$rc" || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  agsbx_secrets_prepare_reality_kv "${stage_sec}/reality-xray.kv" "$spec_reym" "${AGSBX_DIR_SECRETS}/reality-xray.kv" "$cand_xray_bin" DEPLOY_RE || {
    rc=$?
    agsbx_tx_abort 'prepare_reality_failed' "$rc" || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  agsbx_secrets_prepare_vlessenc_kv "${stage_sec}/vlessenc-xray.kv" "${AGSBX_DIR_SECRETS}/vlessenc-xray.kv" "$cand_xray_bin" DEPLOY_VE || {
    rc=$?
    agsbx_tx_abort 'prepare_vlessenc_failed' "$rc" || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  # 2.3 Render & officially validate candidate config/xray.json via registered core hooks
  render_fn=$(agsbx_core_get_hook 'xray' 'render') || {
    agsbx_tx_abort 'missing_xray_render_hook' 6 || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }
  validate_fn=$(agsbx_core_get_hook 'xray' 'validate') || {
    agsbx_tx_abort 'missing_xray_validate_hook' 6 || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }
  health_fn=$(agsbx_core_get_hook 'xray' 'health') || {
    agsbx_tx_abort 'missing_xray_health_hook' 6 || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  "$render_fn" "${AGSBX_TX_STAGING_DIR}/xray.json" "$stage_sec" '' '' "$cand_xray_bin" || {
    rc=$?
    agsbx_tx_abort 'render_xray_failed' "$rc" || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }
  "$validate_fn" "${AGSBX_TX_STAGING_DIR}/xray.json" "$cand_xray_bin" || {
    rc=$?
    agsbx_tx_abort 'validate_xray_failed' "$rc" || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  # 2.4 Stage persisted KV state files & export/jh.txt
  agsbx_kv_clear DEPLOY_STG_PORTS || { agsbx_tx_abort 'kv_clear_failed' 1 || rc=$?; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }
  agsbx_kv_set DEPLOY_STG_PORTS 'port.vlpt' "$vlpt_port" || { agsbx_tx_abort 'kv_set_failed' 1 || rc=$?; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }
  agsbx_kv_write "${AGSBX_TX_STAGING_DIR}/ports.kv" DEPLOY_STG_PORTS 'ports' 1 0600 || {
    agsbx_tx_abort 'stage_ports_kv_failed' 1 || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  agsbx_kv_clear DEPLOY_STG_DEP \
    && agsbx_kv_set DEPLOY_STG_DEP 'cores' "$cores" \
    && agsbx_kv_set DEPLOY_STG_DEP 'ipv.action' "$ipv_act" \
    && agsbx_kv_set DEPLOY_STG_DEP 'ipv.value' "$ipv_val" \
    && agsbx_kv_set DEPLOY_STG_DEP 'node_name' "$node_name" \
    && agsbx_kv_set DEPLOY_STG_DEP 'protocols' "$protos" \
    && agsbx_kv_set DEPLOY_STG_DEP 'server_addr' "$server_addr" \
    && agsbx_kv_set DEPLOY_STG_DEP 'server_ipv4' "$server_v4" \
    && agsbx_kv_set DEPLOY_STG_DEP 'server_ipv6' "$server_v6" \
    && agsbx_kv_set DEPLOY_STG_DEP 'showlinks' "$showlinks_policy" \
    && agsbx_kv_set DEPLOY_STG_DEP 'systune' "$systune_policy" \
    && agsbx_kv_write "${AGSBX_TX_STAGING_DIR}/deployment.kv" DEPLOY_STG_DEP 'deployment' 1 0600 || {
      agsbx_tx_abort 'stage_deploy_kv_failed' 1 || rc=$?
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }

  agsbx_kv_clear DEPLOY_STG_VER || true
  agsbx_kv_set DEPLOY_STG_VER 'agsbx_version' "${AGSBX_VERSION:-v2.0.0 (261219)}" || true
  agsbx_kv_set DEPLOY_STG_VER 'contract_version' "${AGSBX_CONTRACT_VERSION:-2.0.0}" || true
  agsbx_kv_set DEPLOY_STG_VER 'xray_version' "${xray_ver:-unknown}" || true
  agsbx_kv_write "${AGSBX_TX_STAGING_DIR}/version.kv" DEPLOY_STG_VER 'versions' 1 0600 || {
    agsbx_tx_abort 'stage_version_kv_failed' 1 || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  agsbx_export_render_jh_file "${AGSBX_TX_STAGING_DIR}/jh.txt" "$server_addr" "$node_name" "$stage_sec" PLAN "$protos" || {
    rc=$?
    agsbx_tx_abort 'stage_export_jh_failed' "$rc" || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  _agsbx_deploy_abort_if_signaled || { rc=$?; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }

  # === STAGE 3: Complete Pre-Cutover Snapshot ===
  agsbx_tx_advance_stage 'STAGE_3_SNAPSHOT' || {
    rc=$?
    agsbx_tx_abort 'stage3_advance_failed' "$rc" || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  local d
  for d in "${AGSBX_DIR_BIN}" "${AGSBX_DIR_CONFIG}" "${AGSBX_DIR_SECRETS}" \
           "${AGSBX_DIR_STATE}" "${AGSBX_DIR_EXPORT}" "${AGSBX_DIR_LOGS}" "${AGSBX_DIR_PIDS}"; do
    agsbx_fs_ensure_dir "$d" 0700 "${AGSBX_ROOT}" || {
      agsbx_tx_abort "ensure_dir_failed:${d}" 1 || rc=$?
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
  done

  unit_path=$(agsbx_svc_unit_path 'xray') || {
    agsbx_tx_abort 'unit_path_failed' 3 || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  if [ "$need_install_bin" = 'yes' ]; then
    agsbx_tx_snapshot_file 'xray_bin' "${AGSBX_DIR_BIN}/xray" || {
      agsbx_tx_abort 'snap_xray_bin_failed' 1 || rc=$?
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
  fi

  agsbx_tx_snapshot_file 'sec_uuid' "${AGSBX_DIR_SECRETS}/uuid" \
    && agsbx_tx_snapshot_file 'sec_reality_xray' "${AGSBX_DIR_SECRETS}/reality-xray.kv" \
    && agsbx_tx_snapshot_file 'sec_vlessenc_xray' "${AGSBX_DIR_SECRETS}/vlessenc-xray.kv" \
    && agsbx_tx_snapshot_file 'cfg_xray' "${AGSBX_DIR_CONFIG}/xray.json" \
    && agsbx_tx_snapshot_file 'state_ports' "${AGSBX_FILE_STATE_PORTS}" \
    && agsbx_tx_snapshot_file 'state_deploy' "${AGSBX_FILE_STATE_DEPLOY}" \
    && agsbx_tx_snapshot_file 'meta_ver' "${AGSBX_FILE_VERSION_KV}" \
    && agsbx_tx_snapshot_file 'export_jh' "${AGSBX_DIR_EXPORT}/jh.txt" \
    && agsbx_tx_snapshot_file 'unit_xray' "$unit_path" \
    && agsbx_tx_snapshot_service 'svc_xray' 'xray' || {
      agsbx_tx_abort 'stage3_snapshot_incomplete' 1 || rc=$?
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }

  if agsbx_kv_load "${AGSBX_TX_SNAPSHOT_DIR}/svc/svc_xray.kv" DEPLOY_SNAP_SVC 'svc_snapshot' 1 2>/dev/null; then
    prev_active=$(agsbx_kv_get DEPLOY_SNAP_SVC 'active_state' 2>/dev/null) || prev_active='not-found'
  fi
  if [ "$prev_active" = 'active' ]; then
    svc_act='restart'
  else
    svc_act='start'
  fi

  _agsbx_deploy_abort_if_signaled || { rc=$?; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }

  # === STAGE 4: Minimal-Downtime Cutover (INTENT -> ACT -> DONE) ===
  agsbx_tx_advance_stage 'STAGE_4_CUTOVER' || {
    rc=$?
    agsbx_tx_abort 'stage4_advance_failed' "$rc" || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  if [ "$need_install_bin" = 'yes' ]; then
    agsbx_tx_apply_file 'xray_bin' "$cand_xray_bin" "${AGSBX_DIR_BIN}/xray" 0700 || {
      agsbx_tx_abort 'cutover_xray_bin_failed' 4 || rc=$?
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
  fi

  agsbx_tx_apply_file 'sec_uuid' "${stage_sec}/uuid" "${AGSBX_DIR_SECRETS}/uuid" 0600 \
    && agsbx_tx_apply_file 'sec_reality_xray' "${stage_sec}/reality-xray.kv" "${AGSBX_DIR_SECRETS}/reality-xray.kv" 0600 \
    && agsbx_tx_apply_file 'sec_vlessenc_xray' "${stage_sec}/vlessenc-xray.kv" "${AGSBX_DIR_SECRETS}/vlessenc-xray.kv" 0600 \
    && agsbx_tx_apply_file 'cfg_xray' "${AGSBX_TX_STAGING_DIR}/xray.json" "${AGSBX_DIR_CONFIG}/xray.json" 0600 \
    && agsbx_tx_apply_file 'state_ports' "${AGSBX_TX_STAGING_DIR}/ports.kv" "${AGSBX_FILE_STATE_PORTS}" 0600 \
    && agsbx_tx_apply_file 'state_deploy' "${AGSBX_TX_STAGING_DIR}/deployment.kv" "${AGSBX_FILE_STATE_DEPLOY}" 0600 \
    && agsbx_tx_apply_file 'meta_ver' "${AGSBX_TX_STAGING_DIR}/version.kv" "${AGSBX_FILE_VERSION_KV}" 0600 \
    && agsbx_tx_apply_file 'export_jh' "${AGSBX_TX_STAGING_DIR}/jh.txt" "${AGSBX_DIR_EXPORT}/jh.txt" 0600 \
    && agsbx_tx_apply_service_unit 'unit_xray' 'xray' 'Airgosbx Xray Core Service' "${AGSBX_DIR_BIN}/xray run -c ${AGSBX_DIR_CONFIG}/xray.json" '' '' \
    && agsbx_svc_daemon_reload_if_needed 'no' \
    && agsbx_tx_apply_service_action 'svc_xray' 'xray' 'enable' \
    && agsbx_tx_apply_service_action 'svc_xray' 'xray' "$svc_act" || {
      agsbx_tx_abort 'stage4_cutover_failed' 4 || rc=$?
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }

  _agsbx_deploy_abort_if_signaled || { rc=$?; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }

  # === STAGE 5: Health Verification Matrix ===
  agsbx_tx_advance_stage 'STAGE_5_VERIFY' || {
    rc=$?
    agsbx_tx_abort 'stage5_advance_failed' "$rc" || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  [[ "$max_retries" =~ $re_pos ]] || max_retries=5
  [[ "$retry_interval" =~ $re_pos ]] || retry_interval=1
  retries=0
  while [ "$retries" -lt "$max_retries" ]; do
    retries=$(( retries + 1 ))
    health_rc=0
    "$health_fn" PLAN || health_rc=$?
    if [ "$health_rc" -eq 0 ]; then
      health_ok='yes'
      break
    fi
    _agsbx_deploy_abort_if_signaled || { rc=$?; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }
    if [ "$retries" -lt "$max_retries" ]; then
      sleep "$retry_interval" 2>/dev/null || true
    fi
  done

  if [ "$health_ok" != 'yes' ] || [ ! -s "${AGSBX_DIR_EXPORT}/jh.txt" ] || [ -L "${AGSBX_DIR_EXPORT}/jh.txt" ]; then
    agsbx_tx_abort 'stage5_health_verification_failed' 4 || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  fi

  # === STAGE 6: Sole Commit Point & Post-Commit Finalization ===
  agsbx_tx_commit || {
    agsbx_tx_abort 'stage6_commit_failed' 4 || rc=$?
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  rc=0
  agsbx_tx_finalize || rc=$?
  if [ "$rc" -ne 0 ]; then
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  fi

  # Display summary per #24 & D-1 (summary failures never alter exit code 0)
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
        # Validate config offline before reloading/restarting core
        if val_fn=$(agsbx_core_get_hook "$core" 'validate' 2>/dev/null); then
          local cfg_rel bin_name
          cfg_rel=$(agsbx_core_config_relpath "$core" 2>/dev/null) || cfg_rel=''
          bin_name=$(agsbx_core_binary_name "$core" 2>/dev/null) || bin_name=''
          if [ -n "$cfg_rel" ] && [ -n "$bin_name" ]; then
            "$val_fn" "${AGSBX_ROOT}/${cfg_rel}" "${AGSBX_DIR_BIN}/${bin_name}" || act_rc=$?
          fi
        fi
        if [ "$act_rc" -eq 0 ]; then
          if [ "$core" = 'xray' ]; then
            # Xray does not support SIGHUP reload; perform validated restart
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

  # Print redacted summary ONLY (#24); summary errors never alter exit code
  agsbx_summary_print_redacted "${action}:${target}" || true

  [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
  return "$fail_rc"
}

agsbx_engine_res() {
  agsbx_engine_service_ctl 'restart' 'all'
}

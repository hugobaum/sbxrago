# Airgosbx dev2 — L4/L5 Read-Only Node Link & Client JSON Exporter (`list` / `export` CLI)
# Strictly consumes committed PersistedState (meta/install.json, state/deployment.kv, state/ports.kv,
# state/transport-paths.kv, secrets/*, certs/active.kv) and core registry `export` hooks.
# Enforces §5.4: xdrive-client.json prints path only by default; storage secrets require explicit opt-in.

[ -n "${_AGSBX_MOD_EXPORT_LINKS_LOADED:-}" ] && return 0
_AGSBX_MOD_EXPORT_LINKS_LOADED=1

agsbx_export_redact_uri() {
  local uri="${1:-}"
  agsbx_redact_url "$uri"
}

# Returns 0 if space-separated protocol list has >=1 subscription-eligible URI protocol
agsbx_export_has_subscription_protos() {
  local IFS=$' \t\n'
  local protos="${1:-}"
  local p is_sub
  for p in $protos; do
    is_sub=$(agsbx_proto_field "$p" subscription 2>/dev/null) || continue
    if [ "$is_sub" = 'yes' ]; then
      return 0
    fi
  done
  return 1
}

# Returns 0 if space-separated protocol list has >=1 client_json protocol (xdns/xicmp/xdrive)
agsbx_export_has_special_json_protos() {
  local IFS=$' \t\n'
  local protos="${1:-}"
  local p exp_fmt
  for p in $protos; do
    exp_fmt=$(agsbx_proto_field "$p" export_formats 2>/dev/null) || continue
    if [ "$exp_fmt" = 'client_json' ]; then
      return 0
    fi
  done
  return 1
}

# Resolve effective export host address honoring optional ippz ('', '4', '6')
agsbx_export_resolve_host_addr() {
  local deploy_ns="${1:-EXP_DEPLOY}"
  local ippz_pref="${2:-}"
  local addr='' v4='' v6=''

  _agsbx_kv_get_into "$deploy_ns" 'server_addr' addr || addr=''
  _agsbx_kv_get_into "$deploy_ns" 'server_ipv4' v4 || v4=''
  _agsbx_kv_get_into "$deploy_ns" 'server_ipv6' v6 || v6=''

  case "$ippz_pref" in
    '')
      if [ -n "$addr" ] && agsbx_valid_host_or_ip "$addr"; then
        printf '%s\n' "$addr"; return 0
      elif [ -n "$v4" ] && agsbx_valid_ipv4 "$v4"; then
        printf '%s\n' "$v4"; return 0
      elif [ -n "$v6" ] && agsbx_valid_ipv6 "$v6"; then
        printf '%s\n' "$v6"; return 0
      fi
      ;;
    4)
      if [ -n "$v4" ] && agsbx_valid_ipv4 "$v4"; then
        printf '%s\n' "$v4"; return 0
      elif [ -n "$addr" ] && agsbx_valid_ipv4 "$addr"; then
        printf '%s\n' "$addr"; return 0
      fi
      agsbx_log_err "ippz=4 requested but no IPv4 server address is recorded in state/deployment.kv"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
    6)
      if [ -n "$v6" ] && agsbx_valid_ipv6 "$v6"; then
        printf '%s\n' "$v6"; return 0
      elif [ -n "$addr" ] && agsbx_valid_ipv6 "$addr"; then
        printf '%s\n' "$addr"; return 0
      fi
      agsbx_log_err "ippz=6 requested but no IPv6 server address is recorded in state/deployment.kv"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
    *)
      agsbx_log_err "invalid ippz value '${ippz_pref}' (expected empty, 4, or 6)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  agsbx_log_err "no valid server address recorded in committed state/deployment.kv"
  return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
}

# Load committed PersistedState strictly read-only into install/deploy/ports KV namespaces.
agsbx_export_load_persisted() {
  local inst_ns="${1:-EXP_INST}"
  local deploy_ns="${2:-EXP_DEPLOY}"
  local ports_ns="${3:-EXP_PORTS}"
  local inst_rc=0

  agsbx_install_json_read "$inst_ns" >/dev/null || inst_rc=$?
  if [ "$inst_rc" -eq 1 ]; then
    agsbx_log_err "no committed proxy deployment found (${AGSBX_FILE_INSTALL_JSON:-meta/install.json} absent)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  elif [ "$inst_rc" -ne 0 ]; then
    agsbx_log_err "corrupted or unsafe ${AGSBX_FILE_INSTALL_JSON:-meta/install.json}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if ! agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY:?}" "$deploy_ns" 'deployment' 1; then
    agsbx_log_err "missing or corrupted ${AGSBX_FILE_STATE_DEPLOY}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if ! agsbx_kv_load "${AGSBX_FILE_STATE_PORTS:?}" "$ports_ns" 'ports' 1; then
    agsbx_log_err "missing or corrupted ${AGSBX_FILE_STATE_PORTS}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# Collect node URI lines from registered core `export` hooks.
# Output format (tab-separated, one line per exported URI):
#   <proto>\t<core>\t<port>\t<label>\t<uri>
# Args:
#   $1=host_addr, $2=node_name, $3=secrets_dir, $4=ports_ns, $5=protos,
#   $6=tpaths_kv(opt), $7=certs_dir(opt), $8=certs_active_kv(opt),
#   $9=deploy_ns(opt), $10=sb_cfg_file(opt), $11=filter_mode(all|subscription, default all),
#   $12=mita_state_kv(opt)
agsbx_export_collect_nodes() {
  local IFS=$' \t\n'
  local host_addr="${1:-}"
  local node_name="${2:-Airgosbx}"
  local secrets_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local ports_ns="${4:-PLAN}"
  local protos="${5:-}"
  local tpaths_kv="${6:-${AGSBX_FILE_STATE_PATHS:-}}"
  local certs_dir="${7:-${AGSBX_DIR_CERTS:-}}"
  local certs_active_kv="${8:-}"
  local deploy_ns="${9:-}"
  local sb_cfg_file="${10:-${AGSBX_DIR_CONFIG:-}/sing-box.json}"
  local filter_mode="${11:-all}"
  local mita_state_kv="${12:-${AGSBX_FILE_STATE_MITA:-}}"

  local p core exp_fn exp_fmt is_sub port label uris_out uri_line row_idx row_label rc=0

  [ -n "$host_addr" ] && [ -n "$secrets_dir" ] && [ -n "$protos" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  [ -n "$node_name" ] || node_name='Airgosbx'

  for p in $protos; do
    exp_fmt=$(agsbx_proto_field "$p" export_formats 2>/dev/null) || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    if [ "$exp_fmt" = 'client_json' ]; then
      continue
    fi
    is_sub=$(agsbx_proto_field "$p" subscription 2>/dev/null) || is_sub='no'
    if [ "$filter_mode" = 'subscription' ] && [ "$is_sub" != 'yes' ]; then
      continue
    fi

    core=$(agsbx_proto_resolve_core "$p" "$protos") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    exp_fn=$(agsbx_core_get_hook "$core" 'export') || {
      agsbx_log_err "export hook not registered for core '${core}'"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    }
    _agsbx_kv_get_into "$ports_ns" "port.${p}" port || port=''
    if [ -z "$port" ] && [ "$p" = 'mieru' ]; then
      _agsbx_kv_get_into "$ports_ns" 'range.mieru' port || port=''
    fi
    if [ -z "$port" ] && [ "$p" = 'naive' ]; then
      port='443'
    fi
    label="${node_name}-${p}"
    rc=0
    case "$core" in
      caddy)
        uris_out=$("$exp_fn" "$host_addr" "$label" "$secrets_dir") || rc=$?
        ;;
      mita)
        uris_out=$("$exp_fn" "$host_addr" "$label" "$secrets_dir" "$mita_state_kv") || rc=$?
        ;;
      *)
        uris_out=$("$exp_fn" "$host_addr" "$label" "$secrets_dir" "$ports_ns" "$p" \
          "$tpaths_kv" "$certs_dir" "$certs_active_kv" "$deploy_ns" "$sb_cfg_file") || rc=$?
        ;;
    esac
    if [ "$rc" -ne 0 ] || [ -z "$uris_out" ]; then
      agsbx_log_err "failed exporting node for protocol '${p}' (core=${core}, rc=${rc})"
      return "${rc:-1}"
    fi

    row_idx=0
    while IFS= read -r uri_line; do
      [ -n "$uri_line" ] || continue
      row_idx=$(( row_idx + 1 ))
      if [ "$p" = 'naive' ]; then
        case "$row_idx" in
          1) row_label="${label}-h2" ;;
          2) row_label="${label}-h3" ;;
          3) row_label="${label}-sr-h2" ;;
          4) row_label="${label}-sr-h3" ;;
          *) row_label="${label}-${row_idx}" ;;
        esac
      elif [ "$row_idx" -eq 1 ]; then
        row_label="$label"
      else
        case "$uri_line" in
          *-argo-*) row_label="${label}-argo" ;;
          *)        row_label="${label}-cdn" ;;
        esac
      fi
      printf '%s\t%s\t%s\t%s\t%s\n' "$p" "$core" "${port:-0}" "$row_label" "$uri_line"
    done <<EOF_CORE_URIS
$uris_out
EOF_CORE_URIS
  done

  return 0
}

# Render export/jh.txt atomically (0600) with subscription-eligible URIs only.
# Args match agsbx_export_collect_nodes (prefixed by dest_file).
agsbx_export_render_jh_file() {
  local dest_file="${1:-}"
  local host_addr="${2:-}"
  local node_name="${3:-Airgosbx}"
  local secrets_dir="${4:-${AGSBX_DIR_SECRETS:-}}"
  local ports_ns="${5:-PLAN}"
  local protos="${6:-}"
  local tpaths_kv="${7:-${AGSBX_FILE_STATE_PATHS:-}}"
  local certs_dir="${8:-${AGSBX_DIR_CERTS:-}}"
  local certs_active_kv="${9:-}"
  local deploy_ns="${10:-}"
  local sb_cfg_file="${11:-${AGSBX_DIR_CONFIG:-}/sing-box.json}"
  local mita_state_kv="${12:-${AGSBX_FILE_STATE_MITA:-}}"
  local nodes p core port label uri uris=''

  [ -n "$dest_file" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  nodes=$(agsbx_export_collect_nodes "$host_addr" "$node_name" "$secrets_dir" "$ports_ns" "$protos" \
    "$tpaths_kv" "$certs_dir" "$certs_active_kv" "$deploy_ns" "$sb_cfg_file" 'subscription' "$mita_state_kv") || return $?

  while IFS=$'\t' read -r p core port label uri; do
    [ -n "$uri" ] || continue
    if [ -n "$uris" ]; then
      uris="${uris}
${uri}"
    else
      uris="$uri"
    fi
  done <<EOF_JH_NODES
$nodes
EOF_JH_NODES

  if [ -z "$uris" ]; then
    agsbx_log_err "no subscription-eligible URIs rendered for ${dest_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  printf '%s\n' "$uris" | agsbx_fs_atomic_write_file "$dest_file" 0600
}

# Re-render committed export/jh.txt from committed state files (used by R3-19 Argo temp domain sync)
agsbx_export_refresh_committed() {
  local host_addr='' node_name='' protos=''
  agsbx_export_load_persisted EXP_REF_INST EXP_REF_DEPLOY EXP_REF_PORTS || return $?
  host_addr=$(agsbx_export_resolve_host_addr EXP_REF_DEPLOY '') || return $?
  _agsbx_kv_get_into EXP_REF_DEPLOY 'node_name' node_name || node_name='Airgosbx'
  _agsbx_kv_get_into EXP_REF_DEPLOY 'protocols' protos || protos=''
  if agsbx_export_has_subscription_protos "$protos"; then
    agsbx_export_render_jh_file "${AGSBX_DIR_EXPORT:?}/jh.txt" "$host_addr" "$node_name" \
      "${AGSBX_DIR_SECRETS:?}" EXP_REF_PORTS "$protos" "${AGSBX_FILE_STATE_PATHS:-}" \
      "${AGSBX_DIR_CERTS:-}" '' EXP_REF_DEPLOY "${AGSBX_DIR_CONFIG:-}/sing-box.json" \
      "${AGSBX_FILE_STATE_MITA:-}"
    return $?
  fi
  return 0
}

# Render xdns-client.json / xicmp-client.json atomically (0600) into <out_dir>.
# Args: $1=out_dir, $2=host_addr, $3=secrets_dir, $4=protos, $5=deploy_ns(opt)
agsbx_export_render_special_jsons() {
  local IFS=$' \t\n'
  local out_dir="${1:-}"
  local host_addr="${2:-}"
  local secrets_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local protos="${4:-}"
  local deploy_ns="${5:-}"
  local p xdns_dom='' xdns_res='' json_txt='' dest=''

  [ -n "$out_dir" ] && [ -d "$out_dir" ] && [ ! -L "$out_dir" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  for p in $protos; do
    case "$p" in
      xdns)
        if [ -n "$deploy_ns" ]; then
          _agsbx_kv_get_into "$deploy_ns" 'xdns_domain' xdns_dom || xdns_dom=''
          _agsbx_kv_get_into "$deploy_ns" 'xdns_resolver' xdns_res || xdns_res=''
        fi
        [ -n "$xdns_dom" ] || _agsbx_kv_get_into SPEC 'xdns.domain' xdns_dom || xdns_dom=''
        [ -n "$xdns_res" ] || _agsbx_kv_get_into SPEC 'xdns.resolver' xdns_res || xdns_res='8.8.8.8:53'
        json_txt=$(agsbx_core_xray_render_special_client 'xdns' "$host_addr" "$secrets_dir" "$xdns_dom" "$xdns_res") || return $?
        dest="${out_dir}/xdns-client.json"
        printf '%s\n' "$json_txt" | agsbx_fs_atomic_write_file "$dest" 0600 || return 1
        agsbx_json_flatten "$dest" >/dev/null || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        ;;
      xicmp)
        json_txt=$(agsbx_core_xray_render_special_client 'xicmp' "$host_addr" "$secrets_dir") || return $?
        dest="${out_dir}/xicmp-client.json"
        printf '%s\n' "$json_txt" | agsbx_fs_atomic_write_file "$dest" 0600 || return 1
        agsbx_json_flatten "$dest" >/dev/null || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        ;;
    esac
  done
  return 0
}

# CLI entrypoint: agsbx list [basic|full|net] [--redact] [--format=text|json]
agsbx_export_list_run() {
  local IFS=$' \t\n'
  local mode='' fmt='text' redact='no' arg
  local own_lock=0 lock_rc=0 load_rc=0 ippz_pref='' host_addr='' node_name='' protos=''
  local nodes='' p core port label uri out_uri first=1
  local q_mode q_srv q_proto q_core q_label q_uri q_sni q_cpath
  local sni_xr='' sni_sb='' sni_tls='' sni_val=''
  local ver_str='' last_tx='' takeover_st='' cjson_path=''

  for arg in "$@"; do
    case "$arg" in
      basic|full|net)
        if [ -n "$mode" ]; then
          agsbx_log_err "duplicate list mode argument: ${arg} (already set to ${mode})"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        fi
        mode="$arg"
        ;;
      --redact)
        redact='yes'
        ;;
      --format=text|--format=json)
        fmt="${arg#--format=}"
        ;;
      *)
        agsbx_log_err "unknown list option '${arg}' (usage: agsbx list [basic|full|net] [--redact] [--format=text|json])"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
        ;;
    esac
  done
  [ -n "$mode" ] || mode='basic'

  if [ "$(agsbx_opt_state 'ippz' 2>/dev/null || printf 'unset')" = 'value' ]; then
    ippz_pref=$(agsbx_opt_get 'ippz' 2>/dev/null) || ippz_pref=''
  fi

  if ! agsbx_lock_is_held any; then
    agsbx_lock_acquire shared || lock_rc=$?
    if [ "$lock_rc" -ne 0 ]; then
      return "$lock_rc"
    fi
    own_lock=1
  fi

  takeover_st=$(agsbx_tx_classify_takeover_state 2>/dev/null) || true
  if [ "$takeover_st" = 'pending_tx' ]; then
    agsbx_log_warn "unresolved transaction detected under ${AGSBX_DIR_TX}; showing last committed deployment"
  fi

  agsbx_export_load_persisted EXP_LIST_INST EXP_LIST_DEPLOY EXP_LIST_PORTS || load_rc=$?
  if [ "$load_rc" -ne 0 ]; then
    [ "$own_lock" -eq 1 ] && agsbx_lock_release
    return "$load_rc"
  fi

  host_addr=$(agsbx_export_resolve_host_addr EXP_LIST_DEPLOY "$ippz_pref") || {
    load_rc=$?
    [ "$own_lock" -eq 1 ] && agsbx_lock_release
    return "$load_rc"
  }
  _agsbx_kv_get_into EXP_LIST_DEPLOY 'node_name' node_name || node_name='Airgosbx'
  _agsbx_kv_get_into EXP_LIST_DEPLOY 'protocols' protos || protos=''
  _agsbx_kv_get_into EXP_LIST_INST 'agsbx_version' ver_str || ver_str="${AGSBX_VERSION:-v2.0.0}"
  _agsbx_kv_get_into EXP_LIST_INST 'last_tx_id' last_tx || last_tx=''

  nodes=$(agsbx_export_collect_nodes "$host_addr" "$node_name" "${AGSBX_DIR_SECRETS:?}" EXP_LIST_PORTS "$protos" \
    "${AGSBX_FILE_STATE_PATHS:-}" "${AGSBX_DIR_CERTS:-}" '' EXP_LIST_DEPLOY "${AGSBX_DIR_CONFIG:-}/sing-box.json" 'all') || {
    load_rc=$?
    [ "$own_lock" -eq 1 ] && agsbx_lock_release
    return "$load_rc"
  }

  # On-demand SNI reads: only needed for --format=json or `list full` (skip 3 disk KV loads on `list basic`/`net`)
  if [ "$fmt" = 'json' ] || [ "$mode" = 'full' ]; then
    if [ -f "${AGSBX_DIR_SECRETS}/reality-xray.kv" ] && [ ! -L "${AGSBX_DIR_SECRETS}/reality-xray.kv" ]; then
      if agsbx_kv_load "${AGSBX_DIR_SECRETS}/reality-xray.kv" EXP_LIST_RE_XR 'reality_keypair' 1 2>/dev/null; then
        _agsbx_kv_get_into EXP_LIST_RE_XR 'sni' sni_xr || sni_xr=''
      fi
    fi
    if [ -f "${AGSBX_DIR_SECRETS}/reality-singbox.kv" ] && [ ! -L "${AGSBX_DIR_SECRETS}/reality-singbox.kv" ]; then
      if agsbx_kv_load "${AGSBX_DIR_SECRETS}/reality-singbox.kv" EXP_LIST_RE_SB 'reality_keypair' 1 2>/dev/null; then
        _agsbx_kv_get_into EXP_LIST_RE_SB 'sni' sni_sb || sni_sb=''
      fi
    fi
    if [ -f "${AGSBX_FILE_CERT_ACTIVE:-}" ] && [ ! -L "${AGSBX_FILE_CERT_ACTIVE:-}" ]; then
      if agsbx_kv_load "${AGSBX_FILE_CERT_ACTIVE}" EXP_LIST_CERT 'cert_active' 1 2>/dev/null; then
        _agsbx_kv_get_into EXP_LIST_CERT 'sni' sni_tls || sni_tls=''
      fi
    fi
    sni_val="${sni_xr:-${sni_sb:-${sni_tls}}}"
  fi

  if [ "$fmt" = 'json' ]; then
    q_mode=$(agsbx_json_quote "$mode") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
    q_srv=$(agsbx_json_quote "$host_addr") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
    printf '{\n'
    printf '  "mode": %s,\n' "$q_mode"
    printf '  "redacted": %s,\n' "$([ "$redact" = 'yes' ] && printf 'true' || printf 'false')"
    printf '  "server": %s,\n' "$q_srv"
    printf '  "nodes": [\n'
    first=1
    while IFS=$'\t' read -r p core port label uri; do
      [ -n "$p" ] || continue
      if [ "$redact" = 'yes' ]; then
        out_uri=$(agsbx_export_redact_uri "$uri")
      else
        out_uri="$uri"
      fi
      q_proto=$(agsbx_json_quote "$p") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
      q_core=$(agsbx_json_quote "$core") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
      q_label=$(agsbx_json_quote "$label") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
      q_uri=$(agsbx_json_quote "$out_uri") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
      q_sni=$(agsbx_json_quote "${sni_val:-}") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
      if [ "$first" -eq 0 ]; then
        printf ',\n'
      fi
      first=0
      local q_port=''
      case "${port:-0}" in
        *[!0-9]*) q_port=$(agsbx_json_quote "$port") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; } ;;
        *)        q_port="${port:-0}" ;;
      esac
      printf '    {"protocol": %s, "core": %s, "port": %s, "name": %s, "sni": %s, "uri": %s}' \
        "$q_proto" "$q_core" "$q_port" "$q_label" "$q_sni" "$q_uri"
    done <<EOF_JSON_NODES
$nodes
EOF_JSON_NODES

    # Append dedicated client_json entries (path-only; never embeds storage secrets in list JSON)
    for p in $protos; do
      case "$p" in
        xdns|xicmp|xdrive)
          _agsbx_kv_get_into EXP_LIST_PORTS "port.${p}" port || port='0'
          cjson_path="${AGSBX_DIR_EXPORT:?}/${p}-client.json"
          q_proto=$(agsbx_json_quote "$p") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
          q_core=$(agsbx_json_quote 'xray') || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
          q_label=$(agsbx_json_quote "${node_name}-${p}") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
          q_sni=$(agsbx_json_quote '') || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
          q_cpath=$(agsbx_json_quote "$cjson_path") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
          if [ "$first" -eq 0 ]; then
            printf ',\n'
          fi
          first=0
          printf '    {"protocol": %s, "core": %s, "port": %s, "name": %s, "sni": %s, "uri": "", "client_json_path": %s}' \
            "$q_proto" "$q_core" "${port:-0}" "$q_label" "$q_sni" "$q_cpath"
          ;;
      esac
    done
    printf '\n  ]\n}\n'
  else
    if [ "$mode" = 'full' ]; then
      printf 'Airgosbx Nodes (%s, tx=%s, redacted=%s)\n' "$ver_str" "$last_tx" "$redact"
      printf 'Server: %s  |  Protocols: %s  |  Export: %s\n' "$host_addr" "$protos" "${AGSBX_DIR_EXPORT:?}"
      [ -n "$sni_xr" ] && printf 'Xray REALITY SNI: %s\n' "$sni_xr"
      [ -n "$sni_sb" ] && printf 'Sing-box REALITY SNI: %s\n' "$sni_sb"
      [ -n "$sni_tls" ] && printf 'Shared TLS SNI: %s\n' "$sni_tls"
      printf -- '------------------------------------------------------------\n'
    elif [ "$mode" = 'net' ]; then
      printf 'Network Endpoints (server=%s, redacted=%s)\n' "$host_addr" "$redact"
    fi

    while IFS=$'\t' read -r p core port label uri; do
      [ -n "$p" ] || continue
      if [ "$redact" = 'yes' ]; then
        out_uri=$(agsbx_export_redact_uri "$uri")
      else
        out_uri="$uri"
      fi
      case "$mode" in
        basic)
          printf '[%s] %s\n' "$label" "$out_uri"
          ;;
        full)
          printf '[%s] core=%s proto=%s port=%s\n%s\n' "$label" "$core" "$p" "$port" "$out_uri"
          ;;
        net)
          printf 'proto=%s core=%s listen=%s:%s uri=%s\n' "$p" "$core" "$host_addr" "$port" "$out_uri"
          ;;
      esac
    done <<EOF_TEXT_NODES
$nodes
EOF_TEXT_NODES

    # Path-only presentation for xdns/xicmp/xdrive client JSONs (§5.4: never dump xdrive secrets in list)
    for p in $protos; do
      case "$p" in
        xdns|xicmp|xdrive)
          _agsbx_kv_get_into EXP_LIST_PORTS "port.${p}" port || port='0'
          cjson_path="${AGSBX_DIR_EXPORT:?}/${p}-client.json"
          if [ "$p" = 'xdrive' ]; then
            printf '[%s-%s] client_json=%s (mode 0600; path only - use '\''agsbx export --format=json --include-storage-secrets'\'' to inspect)\n' \
              "$node_name" "$p" "$cjson_path"
          else
            printf '[%s-%s] client_json=%s (use '\''agsbx export --format=json'\'' to view)\n' \
              "$node_name" "$p" "$cjson_path"
          fi
          ;;
      esac
    done
  fi

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return 0
}

# CLI entrypoint: agsbx export [--format=uri|clash|json|all] [--out=<dir>] [--include-storage-secrets]
agsbx_export_files_run() {
  local IFS=$' \t\n'
  local fmt='uri' out_dir='' include_storage='no' arg
  local own_lock=0 lock_rc=0 load_rc=0 host_addr='' node_name='' protos=''
  local nodes='' p core port label uri dest_jh xdrv_src json_txt xdns_dom xdns_res

  for arg in "$@"; do
    case "$arg" in
      --format=uri|--format=clash|--format=json|--format=all)
        fmt="${arg#--format=}"
        ;;
      --out=*)
        out_dir="${arg#--out=}"
        ;;
      --include-storage-secrets)
        include_storage='yes'
        ;;
      *)
        agsbx_log_err "unknown export option '${arg}' (usage: agsbx export [--format=uri|clash|json|all] [--out=<dir>] [--include-storage-secrets])"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
        ;;
    esac
  done

  if [ "$fmt" = 'clash' ]; then
    agsbx_log_err "export --format=clash is scheduled for P5/S5.2"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  if [ -n "$out_dir" ]; then
    if ! agsbx_fs_is_safe_abs_path "$out_dir" || [ -L "$out_dir" ] || [ ! -d "$out_dir" ] || [ ! -w "$out_dir" ]; then
      agsbx_log_err "export --out requires an existing writable non-symlink absolute directory: ${out_dir}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    while [ "${#out_dir}" -gt 1 ] && [ "${out_dir%/}" != "$out_dir" ]; do
      out_dir="${out_dir%/}"
    done
  fi

  if ! agsbx_lock_is_held any; then
    agsbx_lock_acquire shared || lock_rc=$?
    if [ "$lock_rc" -ne 0 ]; then
      return "$lock_rc"
    fi
    own_lock=1
  fi

  agsbx_export_load_persisted EXP_OUT_INST EXP_OUT_DEPLOY EXP_OUT_PORTS || load_rc=$?
  if [ "$load_rc" -ne 0 ]; then
    [ "$own_lock" -eq 1 ] && agsbx_lock_release
    return "$load_rc"
  fi

  host_addr=$(agsbx_export_resolve_host_addr EXP_OUT_DEPLOY '') || {
    load_rc=$?
    [ "$own_lock" -eq 1 ] && agsbx_lock_release
    return "$load_rc"
  }
  _agsbx_kv_get_into EXP_OUT_DEPLOY 'node_name' node_name || node_name='Airgosbx'
  _agsbx_kv_get_into EXP_OUT_DEPLOY 'protocols' protos || protos=''

  # 1. URI export (--format=uri or --format=all)
  if [ "$fmt" = 'uri' ] || [ "$fmt" = 'all' ]; then
    if [ -n "$out_dir" ]; then
      if agsbx_export_has_subscription_protos "$protos"; then
        dest_jh="${out_dir}/jh.txt"
        if ! agsbx_export_render_jh_file "$dest_jh" "$host_addr" "$node_name" "${AGSBX_DIR_SECRETS:?}" \
          EXP_OUT_PORTS "$protos" "${AGSBX_FILE_STATE_PATHS:-}" "${AGSBX_DIR_CERTS:-}" '' EXP_OUT_DEPLOY \
          "${AGSBX_DIR_CONFIG:-}/sing-box.json"; then
          [ "$own_lock" -eq 1 ] && agsbx_lock_release
          return 1
        fi
        agsbx_log_ok "exported subscription URI list to ${dest_jh} (mode 0600)"
      else
        agsbx_log_info "no subscription-eligible URI protocols deployed; skipping jh.txt"
      fi
    else
      nodes=$(agsbx_export_collect_nodes "$host_addr" "$node_name" "${AGSBX_DIR_SECRETS:?}" EXP_OUT_PORTS "$protos" \
        "${AGSBX_FILE_STATE_PATHS:-}" "${AGSBX_DIR_CERTS:-}" '' EXP_OUT_DEPLOY "${AGSBX_DIR_CONFIG:-}/sing-box.json" 'all') || {
        load_rc=$?
        [ "$own_lock" -eq 1 ] && agsbx_lock_release
        return "$load_rc"
      }
      while IFS=$'\t' read -r p core port label uri; do
        [ -n "$uri" ] || continue
        printf '%s\n' "$uri"
      done <<EOF_EXP_STDOUT
$nodes
EOF_EXP_STDOUT
      if [ -f "${AGSBX_DIR_EXPORT}/jh.txt" ] && [ ! -L "${AGSBX_DIR_EXPORT}/jh.txt" ]; then
        agsbx_log_info "committed URI file: ${AGSBX_DIR_EXPORT}/jh.txt"
      fi
    fi
  fi

  # 2. Dedicated client JSON export (--format=json or --format=all)
  if [ "$fmt" = 'json' ] || [ "$fmt" = 'all' ]; then
    if ! agsbx_export_has_special_json_protos "$protos"; then
      if [ "$fmt" = 'json' ]; then
        agsbx_log_info "no dedicated client JSON protocols (xdns/xicmp/xdrive) are deployed"
      fi
    elif [ -n "$out_dir" ]; then
      if ! agsbx_export_render_special_jsons "$out_dir" "$host_addr" "${AGSBX_DIR_SECRETS:?}" "$protos" EXP_OUT_DEPLOY; then
        [ "$own_lock" -eq 1 ] && agsbx_lock_release
        return 3
      fi
      for p in $protos; do
        case "$p" in
          xdns|xicmp)
            agsbx_log_ok "exported ${p} client JSON to ${out_dir}/${p}-client.json (mode 0600)"
            ;;
          xdrive)
            xdrv_src="${AGSBX_DIR_EXPORT:?}/xdrive-client.json"
            if ! agsbx_core_xray_check_xdrive_private_file "$xdrv_src" 65536; then
              agsbx_log_err "committed xdrive-client.json missing or unsafe permissions: ${xdrv_src}"
              [ "$own_lock" -eq 1 ] && agsbx_lock_release
              return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
            fi
            if [ "$include_storage" = 'yes' ]; then
              if ! agsbx_fs_atomic_write_file "${out_dir}/xdrive-client.json" 0600 < "$xdrv_src"; then
                [ "$own_lock" -eq 1 ] && agsbx_lock_release
                return 1
              fi
              agsbx_log_ok "exported xdrive-client.json (with storage secrets) to ${out_dir}/xdrive-client.json (mode 0600)"
            else
              agsbx_log_info "xdrive-client.json omitted (path: ${xdrv_src}); pass --include-storage-secrets to export"
            fi
            ;;
        esac
      done
    else
      for p in $protos; do
        case "$p" in
          xdns)
            _agsbx_kv_get_into EXP_OUT_DEPLOY 'xdns_domain' xdns_dom || xdns_dom=''
            _agsbx_kv_get_into EXP_OUT_DEPLOY 'xdns_resolver' xdns_res || xdns_res='8.8.8.8:53'
            json_txt=$(agsbx_core_xray_render_special_client 'xdns' "$host_addr" "${AGSBX_DIR_SECRETS:?}" "$xdns_dom" "$xdns_res") || {
              load_rc=$?
              [ "$own_lock" -eq 1 ] && agsbx_lock_release
              return "$load_rc"
            }
            printf '%s\n' "$json_txt"
            ;;
          xicmp)
            json_txt=$(agsbx_core_xray_render_special_client 'xicmp' "$host_addr" "${AGSBX_DIR_SECRETS:?}") || {
              load_rc=$?
              [ "$own_lock" -eq 1 ] && agsbx_lock_release
              return "$load_rc"
            }
            printf '%s\n' "$json_txt"
            ;;
          xdrive)
            xdrv_src="${AGSBX_DIR_EXPORT:?}/xdrive-client.json"
            if ! agsbx_core_xray_check_xdrive_private_file "$xdrv_src" 65536; then
              agsbx_log_err "committed xdrive-client.json missing or unsafe permissions: ${xdrv_src}"
              [ "$own_lock" -eq 1 ] && agsbx_lock_release
              return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
            fi
            if [ "$include_storage" = 'yes' ]; then
              cat -- "$xdrv_src"
            else
              printf 'xdrive-client.json: %s (mode 0600; pass --include-storage-secrets to print contents)\n' "$xdrv_src"
            fi
            ;;
        esac
      done
    fi
  fi

  if [ "$fmt" = 'all' ]; then
    agsbx_log_info "Clash/Mihomo YAML export activates in P5/S5.2"
  fi

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return 0
}

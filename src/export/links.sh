# Airgosbx dev2 — L4/L5 Read-Only Node Link Exporter & `list` / `export` CLI (P2/S2.4 minimal: vlpt)
# Strictly consumes committed PersistedState (meta/install.json, state/deployment.kv, state/ports.kv,
# secrets/*) and core registry `export` hooks. Never mutates live deployment state during list/export.

[ -n "${_AGSBX_MOD_EXPORT_LINKS_LOADED:-}" ] && return 0
_AGSBX_MOD_EXPORT_LINKS_LOADED=1

# Redact credentials/userinfo/query/fragment from a node URI (#24 / --redact)
agsbx_export_redact_uri() {
  local uri="${1:-}"
  agsbx_redact_url "$uri"
}

# Resolve effective export host address honoring optional ippz ('', '4', '6')
agsbx_export_resolve_host_addr() {
  local deploy_ns="${1:-EXP_DEPLOY}"
  local ippz_pref="${2:-}"
  local addr='' v4='' v6=''

  addr=$(agsbx_kv_get "$deploy_ns" 'server_addr' 2>/dev/null) || addr=''
  v4=$(agsbx_kv_get "$deploy_ns" 'server_ipv4' 2>/dev/null) || v4=''
  v6=$(agsbx_kv_get "$deploy_ns" 'server_ipv6' 2>/dev/null) || v6=''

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
# Returns: 0=loaded, 3=not deployed or corrupted/incomplete persisted state.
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
# Output format (tab-separated, one line per exported node):
#   <proto>\t<core>\t<port>\t<label>\t<uri>
agsbx_export_collect_nodes() {
  local IFS=$' \t\n'
  local host_addr="${1:-}"
  local node_name="${2:-Airgosbx}"
  local secrets_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local ports_ns="${4:-PLAN}"
  local protos="${5:-}"
  local p core exp_fn port label uri emitted=0 rc=0

  [ -n "$host_addr" ] && [ -n "$secrets_dir" ] && [ -n "$protos" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  [ -n "$node_name" ] || node_name='Airgosbx'

  for p in $protos; do
    core=$(agsbx_proto_resolve_core "$p" "$protos") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    exp_fn=$(agsbx_core_get_hook "$core" 'export') || {
      agsbx_log_err "export hook not registered for core '${core}'"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    }
    port=$(agsbx_kv_get "$ports_ns" "port.${p}" 2>/dev/null) || port=''
    label="${node_name}-${p}"
    rc=0
    uri=$("$exp_fn" "$host_addr" "$label" "$secrets_dir" "$ports_ns") || rc=$?
    if [ "$rc" -ne 0 ] || [ -z "$uri" ]; then
      agsbx_log_err "failed exporting node for protocol '${p}' (core=${core}, rc=${rc})"
      return "${rc:-1}"
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$p" "$core" "${port:-0}" "$label" "$uri"
    emitted=$(( emitted + 1 ))
  done

  if [ "$emitted" -eq 0 ]; then
    agsbx_log_err "no exportable protocols found"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# Render export/jh.txt atomically (0600) to caller-supplied path (used during Stage 2 staging or export --out)
agsbx_export_render_jh_file() {
  local dest_file="${1:-}"
  local host_addr="${2:-}"
  local node_name="${3:-Airgosbx}"
  local secrets_dir="${4:-${AGSBX_DIR_SECRETS:-}}"
  local ports_ns="${5:-PLAN}"
  local protos="${6:-}"
  local nodes p core port label uri uris=''

  [ -n "$dest_file" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  nodes=$(agsbx_export_collect_nodes "$host_addr" "$node_name" "$secrets_dir" "$ports_ns" "$protos") || return $?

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

  [ -n "$uris" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  printf '%s\n' "$uris" | agsbx_fs_atomic_write_file "$dest_file" 0600
}

# CLI entrypoint: agsbx list [basic|full|net] [--redact] [--format=text|json]
agsbx_export_list_run() {
  local mode='' fmt='text' redact='no' arg
  local own_lock=0 lock_rc=0 load_rc=0 ippz_pref='' host_addr='' node_name='' protos=''
  local nodes='' p core port label uri out_uri first=1
  local q_mode q_srv q_proto q_core q_label q_uri q_sni sni_val=''
  local ver_str='' last_tx='' takeover_st=''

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
  node_name=$(agsbx_kv_get EXP_LIST_DEPLOY 'node_name' 2>/dev/null) || node_name='Airgosbx'
  protos=$(agsbx_kv_get EXP_LIST_DEPLOY 'protocols' 2>/dev/null) || protos=''
  ver_str=$(agsbx_kv_get EXP_LIST_INST 'agsbx_version' 2>/dev/null) || ver_str="${AGSBX_VERSION:-v2.0.0}"
  last_tx=$(agsbx_kv_get EXP_LIST_INST 'last_tx_id' 2>/dev/null) || last_tx=''

  nodes=$(agsbx_export_collect_nodes "$host_addr" "$node_name" "${AGSBX_DIR_SECRETS:?}" EXP_LIST_PORTS "$protos") || {
    load_rc=$?
    [ "$own_lock" -eq 1 ] && agsbx_lock_release
    return "$load_rc"
  }

  if [ -f "${AGSBX_DIR_SECRETS}/reality-xray.kv" ] && [ ! -L "${AGSBX_DIR_SECRETS}/reality-xray.kv" ]; then
    if agsbx_kv_load "${AGSBX_DIR_SECRETS}/reality-xray.kv" EXP_LIST_RE 'reality_keypair' 1 2>/dev/null; then
      sni_val=$(agsbx_kv_get EXP_LIST_RE 'sni' 2>/dev/null) || sni_val=''
    fi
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
      printf '    {"protocol": %s, "core": %s, "port": %s, "name": %s, "sni": %s, "uri": %s}' \
        "$q_proto" "$q_core" "${port:-0}" "$q_label" "$q_sni" "$q_uri"
    done <<EOF_JSON_NODES
$nodes
EOF_JSON_NODES
    printf '\n  ]\n}\n'
  else
    if [ "$mode" = 'full' ]; then
      printf 'Airgosbx Nodes (%s, tx=%s, redacted=%s)\n' "$ver_str" "$last_tx" "$redact"
      printf 'Server: %s  |  Protocols: %s  |  Export: %s/jh.txt\n' "$host_addr" "$protos" "${AGSBX_DIR_EXPORT:?}"
      [ -n "$sni_val" ] && printf 'REALITY SNI: %s\n' "$sni_val"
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
  fi

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return 0
}

# CLI entrypoint: agsbx export [--format=uri|clash|json|all] [--out=<dir>] [--include-storage-secrets]
agsbx_export_files_run() {
  local fmt='uri' out_dir='' include_storage='no' arg
  local own_lock=0 lock_rc=0 load_rc=0 host_addr='' node_name='' protos=''
  local nodes='' p core port label uri dest_jh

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

  # In P2/S2.4, Clash YAML is scheduled for P5/S5.2 and xdns/xicmp/xdrive JSON for P3/S3.1
  if [ "$fmt" = 'clash' ]; then
    agsbx_log_err "export --format=clash is scheduled for P5/S5.2 (use --format=uri in P2)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  if [ "$fmt" = 'json' ]; then
    agsbx_log_err "export --format=json (client JSON for xdns/xicmp/xdrive) is scheduled for P3/S3.1"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  [ "$include_storage" = 'yes' ] && agsbx_log_debug "include_storage_secrets noted (no xdrive protocol active in P2)"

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
  node_name=$(agsbx_kv_get EXP_OUT_DEPLOY 'node_name' 2>/dev/null) || node_name='Airgosbx'
  protos=$(agsbx_kv_get EXP_OUT_DEPLOY 'protocols' 2>/dev/null) || protos=''

  if [ -n "$out_dir" ]; then
    dest_jh="${out_dir}/jh.txt"
    if ! agsbx_export_render_jh_file "$dest_jh" "$host_addr" "$node_name" "${AGSBX_DIR_SECRETS:?}" EXP_OUT_PORTS "$protos"; then
      [ "$own_lock" -eq 1 ] && agsbx_lock_release
      return 1
    fi
    agsbx_log_ok "exported node URI list to ${dest_jh} (mode 0600)"
    if [ "$fmt" = 'all' ]; then
      agsbx_log_info "Clash YAML and xdns/xicmp/xdrive JSON exporters activate in P3-P5"
    fi
  else
    nodes=$(agsbx_export_collect_nodes "$host_addr" "$node_name" "${AGSBX_DIR_SECRETS:?}" EXP_OUT_PORTS "$protos") || {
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

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return 0
}

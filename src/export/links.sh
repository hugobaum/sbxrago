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

_agsbx_export_proto_human_name() {
  case "${1:-}" in
    vlpt)     printf 'VLESS+Reality+Vision' ;;
    xhpt)     printf 'VLESS+XHTTP+Reality' ;;
    xhypt)    printf 'Hysteria2 (Xray)' ;;
    vxpt)     printf 'VLESS+XHTTP' ;;
    vwpt)     printf 'VLESS+WS' ;;
    xvcdnpt)  printf 'VLESS+XHTTP+CDN' ;;
    xvargopt) printf 'VLESS+XHTTP+Argo' ;;
    xdns)     printf 'VLESS+XDNS' ;;
    xicmp)    printf 'VLESS+XICMP' ;;
    xdrive)   printf 'VLESS+XDrive' ;;
    shypt)    printf 'Hysteria2 (Sing-box)' ;;
    tupt)     printf 'TUIC v5' ;;
    anpt)     printf 'AnyTLS' ;;
    arpt)     printf 'AnyReality' ;;
    sspt)     printf 'Shadowsocks-2022' ;;
    vmpt)     printf 'VMess+WS' ;;
    sopt)     printf 'SOCKS5' ;;
    naive)    printf 'NaiveProxy' ;;
    mieru)    printf 'Mieru' ;;
    *)        printf '%s' "${1:-unknown}" ;;
  esac
}

# Resolve human-readable outbound routing badge for a protocol (read-only, TTY only).
# Expects EXP_LIST_SEC (if has_sec='yes') and EXP_LIST_WARP_R (if has_warp='yes') preloaded.
_agsbx_export_outbound_badge() {
  local proto="${1:-}"
  local core="${2:-}"
  local has_sec="${3:-no}"
  local has_warp="${4:-no}"
  local sec_grps='' g='' gp='' gsch=''

  if [ "$has_sec" = 'yes' ]; then
    _agsbx_kv_get_into EXP_LIST_SEC 'groups' sec_grps || sec_grps=''
    for g in $sec_grps; do
      _agsbx_kv_get_into EXP_LIST_SEC "${g}.protos" gp || gp=''
      case " ${gp} " in
        *" ${proto} "*)
          _agsbx_kv_get_into EXP_LIST_SEC "${g}.scheme" gsch || gsch=''
          printf '出站：二級代理 B%s%s' "${g#b}" "${gsch:+ (${gsch})}"
          return 0
          ;;
      esac
    done
  fi

  if [ "$has_warp" = 'yes' ]; then
    local used='no' fb='direct' cidr=''
    if [ "$core" = 'xray' ]; then
      _agsbx_kv_get_into EXP_LIST_WARP_R 'xr_used' used || used='no'
      _agsbx_kv_get_into EXP_LIST_WARP_R 'xr_fallback' fb || fb='direct'
      _agsbx_kv_get_into EXP_LIST_WARP_R 'xr_cidr_json' cidr || cidr=''
    elif [ "$core" = 'singbox' ]; then
      _agsbx_kv_get_into EXP_LIST_WARP_R 'sb_used' used || used='no'
      _agsbx_kv_get_into EXP_LIST_WARP_R 'sb_fallback' fb || fb='direct'
      _agsbx_kv_get_into EXP_LIST_WARP_R 'sb_cidr_json' cidr || cidr=''
    fi
    if [ "$used" = 'yes' ]; then
      if [ "$fb" = 'warp-out' ]; then
        printf '出站：WARP (雙棧)'
      elif [ "$cidr" = '"0.0.0.0/0"' ]; then
        printf '出站：WARP(v4)／直連(v6)'
      elif [ "$cidr" = '"::/0"' ]; then
        printf '出站：WARP(v6)／直連(v4)'
      else
        printf '出站：WARP'
      fi
      return 0
    fi
  fi

  printf '出站：直連'
  return 0
}

# Returns 0 if space-separated protocol list has >=1 subscription-eligible URI protocol
agsbx_export_has_subscription_protos() {
  local IFS=$' \t\n'
  local protos="${1:-}"
  local p is_sub=''
  for p in $protos; do
    _agsbx_proto_field_into "$p" subscription is_sub || continue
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
  local p exp_fmt=''
  for p in $protos; do
    _agsbx_proto_field_into "$p" export_formats exp_fmt || continue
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
    _agsbx_proto_field_into "$p" export_formats exp_fmt || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    if [ "$exp_fmt" = 'client_json' ]; then
      continue
    fi
    _agsbx_proto_field_into "$p" subscription is_sub || is_sub='no'
    if [ "$filter_mode" = 'subscription' ] && [ "$is_sub" != 'yes' ]; then
      continue
    fi

    _agsbx_proto_resolve_core_into "$p" "$protos" core || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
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

# Unified post-commit export & subscription refresh from committed PersistedState.
# Modes (R3-01 / R3-05 / R3-06):
#   refresh-local : re-render local export/jh.txt & export/clmi.yaml ONLY; preserves existing
#                   export/clmi.yaml when no Mihomo-eligible nodes are produced (R3-01).
#   refresh       : same local refresh (preserves existing clmi.yaml on none per R3-01) PLUS
#                   atomic subscription republish when sub_enabled=yes; enforces R3-06 pending
#                   guard and R3-05 fail-closed auth check BEFORE mutating live exports.
#   publish       : full export sync (removes stale export/clmi.yaml when zero Mihomo nodes)
#                   PLUS atomic subscription republish when sub_enabled=yes.
agsbx_export_refresh_committed() {
  local mode="${1:-refresh-local}"
  local host_addr='' node_name='' protos='' sub_en='no'
  local stage_dir='' clmi_rc=0 has_new_clmi='no' pub_clmi='' rc=0

  case "$mode" in
    publish|refresh|refresh-local) ;;
    *)
      agsbx_log_err "invalid export refresh mode: ${mode} (expected: publish|refresh|refresh-local)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  agsbx_export_load_persisted EXP_REF_INST EXP_REF_DEPLOY EXP_REF_PORTS || return $?
  _agsbx_kv_get_into EXP_REF_DEPLOY 'sub_enabled' sub_en || sub_en='no'
  _agsbx_kv_get_into EXP_REF_DEPLOY 'node_name' node_name || node_name='Airgosbx'
  _agsbx_kv_get_into EXP_REF_DEPLOY 'protocols' protos || protos=''

  # Enforce R3-06 (pending guard) and R3-05 (auth consistency fail-closed) BEFORE touching live exports
  if [ "$mode" != 'refresh-local' ] && [ "$sub_en" = 'yes' ]; then
    if declare -F agsbx_sub_is_pending >/dev/null 2>&1 && agsbx_sub_is_pending "${AGSBX_DIR_SUB:-}"; then
      agsbx_log_err "refusing subscription refresh while sub/pending.kv exists (R3-06)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    if declare -F agsbx_sub_verify_live_consistent >/dev/null 2>&1; then
      if ! agsbx_sub_verify_live_consistent "${AGSBX_DIR_SUB:-}" "${AGSBX_DIR_SECRETS:-}" "${AGSBX_WEBSBX_DIR:-}" 'yes'; then
        if declare -F agsbx_sub_close_public_entry >/dev/null 2>&1; then
          agsbx_sub_close_public_entry "${AGSBX_DIR_SUB:-}" "${AGSBX_WEBSBX_DIR:-}" || true
        fi
        agsbx_log_err "subscription auth/state anomaly during ${mode}; closed public entry fail-closed (R3-05)"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
    fi
  fi

  host_addr=$(agsbx_export_resolve_host_addr EXP_REF_DEPLOY '') || return $?
  if ! agsbx_export_has_subscription_protos "$protos"; then
    return 0
  fi

  stage_dir=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-expref.XXXXXX") || return 1
  chmod 0700 -- "$stage_dir" || { rm -rf -- "$stage_dir"; return 1; }

  agsbx_export_render_jh_file "${stage_dir}/jh.txt" "$host_addr" "$node_name" \
    "${AGSBX_DIR_SECRETS:?}" EXP_REF_PORTS "$protos" "${AGSBX_FILE_STATE_PATHS:-}" \
    "${AGSBX_DIR_CERTS:-}" '' EXP_REF_DEPLOY "${AGSBX_DIR_CONFIG:-}/sing-box.json" \
    "${AGSBX_FILE_STATE_MITA:-}" || {
    rc=$?
    rm -rf -- "$stage_dir"
    return "$rc"
  }

  if declare -F agsbx_export_render_clash_yaml >/dev/null 2>&1; then
    clmi_rc=0
    agsbx_export_render_clash_yaml "${stage_dir}/clmi.yaml" "$host_addr" "$node_name" \
      "${AGSBX_DIR_SECRETS:?}" EXP_REF_PORTS "$protos" "${AGSBX_FILE_STATE_PATHS:-}" \
      "${AGSBX_DIR_CERTS:-}" '' EXP_REF_DEPLOY "${AGSBX_DIR_CONFIG:-}/sing-box.json" \
      "${AGSBX_FILE_STATE_MITA:-}" || clmi_rc=$?
    if [ "$clmi_rc" -eq 0 ]; then
      has_new_clmi='yes'
    elif [ "$clmi_rc" -ne "${AGSBX_EXPORT_CLASH_NONE:-10}" ]; then
      rm -rf -- "$stage_dir"
      return "$clmi_rc"
    fi
  fi

  agsbx_fs_atomic_write_file "${AGSBX_DIR_EXPORT:?}/jh.txt" 0600 < "${stage_dir}/jh.txt" || {
    rm -rf -- "$stage_dir"
    return 1
  }

  if [ "$has_new_clmi" = 'yes' ]; then
    agsbx_fs_atomic_write_file "${AGSBX_DIR_EXPORT}/clmi.yaml" 0600 < "${stage_dir}/clmi.yaml" || {
      rm -rf -- "$stage_dir"
      return 1
    }
  elif [ "$mode" = 'publish' ]; then
    agsbx_fs_safe_remove_file "${AGSBX_DIR_EXPORT}/clmi.yaml" || {
      rm -rf -- "$stage_dir"
      return 1
    }
  fi
  # R3-01: refresh-local and refresh preserve existing export/clmi.yaml when no new YAML is rendered.

  rm -rf -- "$stage_dir"

  if [ "$mode" != 'refresh-local' ] && [ "$sub_en" = 'yes' ] \
    && declare -F agsbx_sub_republish_committed >/dev/null 2>&1; then
    if [ -f "${AGSBX_DIR_EXPORT}/clmi.yaml" ] && [ ! -L "${AGSBX_DIR_EXPORT}/clmi.yaml" ] && [ -s "${AGSBX_DIR_EXPORT}/clmi.yaml" ]; then
      pub_clmi="${AGSBX_DIR_EXPORT}/clmi.yaml"
    fi
    agsbx_sub_republish_committed "${AGSBX_DIR_EXPORT}/jh.txt" "$pub_clmi" || return $?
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
    local list_sub_en='no'
    _agsbx_kv_get_into EXP_LIST_DEPLOY 'sub_enabled' list_sub_en || list_sub_en='no'
    if [ "$list_sub_en" = 'yes' ] || { [ -f "${AGSBX_FILE_SUB_CONFIG:-}" ] && [ ! -L "${AGSBX_FILE_SUB_CONFIG:-}" ]; }; then
      printf '\n  ],\n'
      local sub_j_ok='no'
      if declare -F agsbx_sub_is_pending >/dev/null 2>&1 && agsbx_sub_is_pending "${AGSBX_DIR_SUB:-}"; then
        sub_j_ok='no'
      elif declare -F agsbx_sub_verify_live_consistent >/dev/null 2>&1 \
        && agsbx_sub_verify_live_consistent "${AGSBX_DIR_SUB:-}" "${AGSBX_DIR_SECRETS:-}" "${AGSBX_WEBSBX_DIR:-}" 'yes' 2>/dev/null \
        && agsbx_kv_load "${AGSBX_FILE_SUB_CONFIG}" EXP_LIST_SUB 'sub_config' 1 2>/dev/null; then
        sub_j_ok='yes'
      fi
      if [ "$sub_j_ok" != 'yes' ]; then
        printf '  "subscription": {"enabled": true, "state": "closed_anomaly", "redacted": true}\n'
      else
        local s_tok='' s_auth='' s_fmt='' s_port='' s_sni='' s_has_clmi='no' s_host='' s_base=''
        local s_jh_u='' s_clmi_u='' s_web_u='' s_tok_disp=''
        local q_s_fmt='' q_s_jh='' q_s_clmi='' q_s_web=''
        _agsbx_kv_get_into EXP_LIST_SUB 'token' s_tok || s_tok=''
        _agsbx_kv_get_into EXP_LIST_SUB 'auth_mode' s_auth || s_auth='yes'
        _agsbx_kv_get_into EXP_LIST_SUB 'format' s_fmt || s_fmt='aes-v1'
        _agsbx_kv_get_into EXP_LIST_SUB 'public_port' s_port || s_port='0'
        _agsbx_kv_get_into EXP_LIST_SUB 'sni' s_sni || s_sni=''
        _agsbx_kv_get_into EXP_LIST_SUB 'has_clmi' s_has_clmi || s_has_clmi='no'
        s_host="${s_sni:-$host_addr}"
        s_tok_disp="$s_tok"
        [ "$redact" != 'yes' ] || s_tok_disp='<redacted>'
        s_base="https://${s_host}:${s_port}"
        if [ "$s_auth" = 'yes' ]; then
          s_jh_u="${s_base}/cgi-bin/sub/${s_tok_disp}/jhsub.txt"
          [ "$s_has_clmi" != 'yes' ] || s_clmi_u="${s_base}/cgi-bin/sub/${s_tok_disp}/clmi.yaml"
        else
          s_jh_u="${s_base}/${s_tok_disp}/jhsub.txt"
          [ "$s_has_clmi" != 'yes' ] || s_clmi_u="${s_base}/${s_tok_disp}/clmi.yaml"
        fi
        s_web_u="${s_base}/index.html#${s_tok_disp}/jhsub.txt"
        q_s_fmt=$(agsbx_json_quote "$s_fmt") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
        q_s_jh=$(agsbx_json_quote "$s_jh_u") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
        q_s_clmi=$(agsbx_json_quote "$s_clmi_u") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
        q_s_web=$(agsbx_json_quote "$s_web_u") || { [ "$own_lock" -eq 1 ] && agsbx_lock_release; return 1; }
        printf '  "subscription": {"enabled": true, "state": "open", "auth_mode": %s, "format": %s, "port": %s, "has_clmi": %s, "jhsub_url": %s, "clmi_url": %s, "web_url": %s}\n' \
          "$([ "$s_auth" = 'yes' ] && printf 'true' || printf 'false')" \
          "$q_s_fmt" "${s_port:-0}" \
          "$([ "$s_has_clmi" = 'yes' ] && printf 'true' || printf 'false')" \
          "$q_s_jh" "$q_s_clmi" "$q_s_web"
      fi
      printf '}\n'
    else
      printf '\n  ]\n}\n'
    fi
  else
    local human=0
    if agsbx_ui_is_human; then human=1; fi

    if [ "$human" -eq 1 ]; then
      local title_sub="$host_addr"
      [ "$redact" = 'yes' ] && title_sub="${host_addr} | 脫敏模式"
      agsbx_ui_section 'AirGoSBX 節點配置' "$title_sub"
      if [ "$mode" = 'full' ]; then
        agsbx_ui_kv_row '版本／提交：' "${ver_str}  (${last_tx})" 14
        agsbx_ui_kv_row '伺服器位址：' "$host_addr" 14 '1'
        agsbx_ui_kv_row '已啟用協議：' "$protos" 14 '36'
        agsbx_ui_kv_row '匯出目錄：' "${AGSBX_DIR_EXPORT:?}" 14
        [ -n "$sni_xr" ] && agsbx_ui_kv_row 'Xray SNI：' "$sni_xr" 14
        [ -n "$sni_sb" ] && agsbx_ui_kv_row 'Sing-box SNI：' "$sni_sb" 14
        [ -n "$sni_tls" ] && agsbx_ui_kv_row '共用 TLS SNI：' "$sni_tls" 14
        agsbx_ui_hr
      elif [ "$mode" = 'net' ]; then
        agsbx_ui_kv_row '伺服器位址：' "$host_addr" 14 '1'
        agsbx_ui_kv_row '檢視模式：' "端點對照 ($([ "$redact" = 'yes' ] && printf '脫敏' || printf '明文'))" 14
        agsbx_ui_hr
      fi

      local _has_sec='no' _has_warp='no' _warp_r='' _hop_shy='' _hop_xhy='' _cert_mode=''
      local _naive_site='' _naive_u='' _naive_p='' _socks_u='' _socks_p=''
      local _m_proto='' _m_mtu='' _m_mux='' _m_hs=''
      _agsbx_kv_get_into EXP_LIST_DEPLOY 'warp_rule' _warp_r || _warp_r=''
      _agsbx_kv_get_into EXP_LIST_DEPLOY 'hop_shypt' _hop_shy || _hop_shy=''
      _agsbx_kv_get_into EXP_LIST_DEPLOY 'hop_xhypt' _hop_xhy || _hop_xhy=''
      if [ -n "$_warp_r" ] && declare -F agsbx_warp_resolve_rule >/dev/null 2>&1 \
        && agsbx_warp_resolve_rule "$_warp_r" EXP_LIST_WARP_R 2>/dev/null; then
        _has_warp='yes'
      fi
      if [ -f "${AGSBX_DIR_SECONDARY:-}/index.kv" ] && [ ! -L "${AGSBX_DIR_SECONDARY:-}/index.kv" ] \
        && agsbx_kv_load "${AGSBX_DIR_SECONDARY}/index.kv" EXP_LIST_SEC 'secondary_index' 1 2>/dev/null; then
        _has_sec='yes'
      fi
      if [ -f "${AGSBX_FILE_CERT_ACTIVE:-}" ] && [ ! -L "${AGSBX_FILE_CERT_ACTIVE:-}" ] \
        && agsbx_kv_load "${AGSBX_FILE_CERT_ACTIVE}" EXP_LIST_CM 'cert_active' 1 2>/dev/null; then
        _agsbx_kv_get_into EXP_LIST_CM 'mode' _cert_mode || _cert_mode=''
      fi
      if [ -f "${AGSBX_FILE_SECRET_NAIVE:-}" ] && [ ! -L "${AGSBX_FILE_SECRET_NAIVE:-}" ] \
        && agsbx_kv_load "${AGSBX_FILE_SECRET_NAIVE}" EXP_LIST_NV 'naive_credentials' 1 2>/dev/null; then
        _agsbx_kv_get_into EXP_LIST_NV 'site' _naive_site || _naive_site=''
        _agsbx_kv_get_into EXP_LIST_NV 'username' _naive_u || _naive_u=''
        _agsbx_kv_get_into EXP_LIST_NV 'password' _naive_p || _naive_p=''
      fi
      if [ -f "${AGSBX_DIR_SECRETS:-}/socks.kv" ] && [ ! -L "${AGSBX_DIR_SECRETS:-}/socks.kv" ] \
        && agsbx_kv_load "${AGSBX_DIR_SECRETS}/socks.kv" EXP_LIST_SO 'socks_cred' 1 2>/dev/null; then
        _agsbx_kv_get_into EXP_LIST_SO 'username' _socks_u || _socks_u=''
        _agsbx_kv_get_into EXP_LIST_SO 'password' _socks_p || _socks_p=''
      fi
      if [ -f "${AGSBX_FILE_STATE_MITA:-}" ] && [ ! -L "${AGSBX_FILE_STATE_MITA:-}" ] \
        && agsbx_kv_load "${AGSBX_FILE_STATE_MITA}" EXP_LIST_MT 'mita_state' 1 2>/dev/null; then
        _agsbx_kv_get_into EXP_LIST_MT 'protocol' _m_proto || _m_proto=''
        _agsbx_kv_get_into EXP_LIST_MT 'mtu' _m_mtu || _m_mtu=''
        _agsbx_kv_get_into EXP_LIST_MT 'mux' _m_mux || _m_mux=''
        _agsbx_kv_get_into EXP_LIST_MT 'handshake' _m_hs || _m_hs=''
      fi

      local node_printed=0 _prev_p='' _pname='' _ob_badge='' _naive_meta_shown=0
      while IFS=$'\t' read -r p core port label uri; do
        [ -n "$p" ] || continue
        if [ "$redact" = 'yes' ]; then
          out_uri=$(agsbx_export_redact_uri "$uri")
        else
          out_uri="$uri"
        fi
        if [ -n "$_prev_p" ] && [ "$_prev_p" != "$p" ]; then
          printf '\n\n'
        else
          printf '\n'
        fi
        _pname=$(_agsbx_export_proto_human_name "$p")
        _ob_badge=$(_agsbx_export_outbound_badge "$p" "$core" "$_has_sec" "$_has_warp")
        if [ "$mode" = 'net' ]; then
          agsbx_ui_node_title "$label" "[${_pname} | ${core} | ${host_addr}:${port} | ${_ob_badge}]"
        else
          agsbx_ui_node_title "$label" "[${_pname} | ${core} | :${port} | ${_ob_badge}]"
        fi
        printf '%s\n' "$out_uri"
        case "$p" in
          shypt)
            [ -z "$_hop_shy" ] || agsbx_ui_note "UDP 埠跳躍範圍：${_hop_shy} -> ${port}"
            [ "$_cert_mode" != 'selfsigned' ] || agsbx_ui_note '目前為自簽憑證，客戶端須允許跳過憑證驗證（insecure=1）。'
            ;;
          xhypt)
            [ -z "$_hop_xhy" ] || agsbx_ui_note "UDP 埠跳躍範圍：${_hop_xhy} -> ${port}"
            [ "$_cert_mode" != 'selfsigned' ] || agsbx_ui_note '目前為自簽憑證，客戶端須允許跳過憑證驗證（insecure=1）。'
            ;;
          tupt|anpt)
            [ "$_cert_mode" != 'selfsigned' ] || agsbx_ui_note '目前為自簽憑證，客戶端須允許跳過憑證驗證（insecure=1）。'
            ;;
          naive)
            if [ "$_naive_meta_shown" -eq 0 ] && [ -n "$_naive_site" ]; then
              _naive_meta_shown=1
              if [ "$redact" = 'yes' ]; then
                agsbx_ui_note "偽裝反代：https://${_naive_site}  |  帳號／密碼：<redacted>"
              else
                agsbx_ui_note "偽裝反代：https://${_naive_site}  |  帳號：${_naive_u}  |  密碼：${_naive_p}"
              fi
            fi
            ;;
          mieru)
            [ -z "$_m_proto" ] || agsbx_ui_note "傳輸：${_m_proto} | MTU：${_m_mtu:-1400} | 多路複用：${_m_mux:-MULTIPLEXING_LOW} | 握手：${_m_hs:-HANDSHAKE_STANDARD}"
            ;;
          sopt)
            if [ "$redact" != 'yes' ] && [ -n "$_socks_u" ]; then
              agsbx_ui_note "SOCKS5 帳號：${_socks_u}  |  密碼：${_socks_p}"
            fi
            agsbx_ui_warn_line 'SOCKS5 為明文代理協議，建議僅用於可信網路或上游中轉。'
            ;;
        esac
        _prev_p="$p"
        node_printed=1
      done <<EOF_TEXT_NODES_HUMAN
$nodes
EOF_TEXT_NODES_HUMAN
      unset _naive_p _socks_p

      local has_special_human=0
      for p in $protos; do
        case "$p" in
          xdns|xicmp|xdrive)
            if [ "$has_special_human" -eq 0 ]; then
              agsbx_ui_subsection '專用隧道客戶端配置（不入通用訂閱）'
              has_special_human=1
            fi
            _agsbx_kv_get_into EXP_LIST_PORTS "port.${p}" port || port='0'
            cjson_path="${AGSBX_DIR_EXPORT:?}/${p}-client.json"
            agsbx_ui_kv_row "${node_name}-${p}：" "$cjson_path" 20 '33'
            if [ "$p" = 'xdrive' ]; then
              agsbx_ui_note '權限 0600，僅顯示路徑（含雲端憑據）；檢視內容請執行 agsbx export --format=json --include-storage-secrets'
            else
              agsbx_ui_note '執行 agsbx export --format=json 可輸出完整客戶端 JSON'
            fi
            ;;
        esac
      done

      local list_sub_en='no'
      _agsbx_kv_get_into EXP_LIST_DEPLOY 'sub_enabled' list_sub_en || list_sub_en='no'
      if [ "$list_sub_en" = 'yes' ] || { [ -f "${AGSBX_FILE_SUB_CONFIG:-}" ] && [ ! -L "${AGSBX_FILE_SUB_CONFIG:-}" ]; }; then
        agsbx_ui_subsection 'HTTPS 訂閱分發'
        local sub_t_ok='no'
        if declare -F agsbx_sub_is_pending >/dev/null 2>&1 && agsbx_sub_is_pending "${AGSBX_DIR_SUB:-}"; then
          sub_t_ok='no'
        elif declare -F agsbx_sub_verify_live_consistent >/dev/null 2>&1 \
          && agsbx_sub_verify_live_consistent "${AGSBX_DIR_SUB:-}" "${AGSBX_DIR_SECRETS:-}" "${AGSBX_WEBSBX_DIR:-}" 'yes' 2>/dev/null \
          && agsbx_kv_load "${AGSBX_FILE_SUB_CONFIG}" EXP_LIST_SUB 'sub_config' 1 2>/dev/null; then
          sub_t_ok='yes'
        fi
        if [ "$sub_t_ok" != 'yes' ]; then
          agsbx_log_warn "subscription state is pending or auth-inconsistent; hiding subscription links (R3-05/R3-06)"
        else
          local s_tok='' s_auth='' s_fmt='' s_port='' s_sni='' s_has_clmi='no' s_host='' s_base='' s_tok_disp='' s_pass=''
          _agsbx_kv_get_into EXP_LIST_SUB 'token' s_tok || s_tok=''
          _agsbx_kv_get_into EXP_LIST_SUB 'auth_mode' s_auth || s_auth='yes'
          _agsbx_kv_get_into EXP_LIST_SUB 'format' s_fmt || s_fmt='aes-v1'
          _agsbx_kv_get_into EXP_LIST_SUB 'public_port' s_port || s_port='0'
          _agsbx_kv_get_into EXP_LIST_SUB 'sni' s_sni || s_sni=''
          _agsbx_kv_get_into EXP_LIST_SUB 'has_clmi' s_has_clmi || s_has_clmi='no'
          s_host="${s_sni:-$host_addr}"
          s_host="${s_host#[}"
          s_host="${s_host%]}"
          s_tok_disp="$s_tok"
          [ "$redact" != 'yes' ] || s_tok_disp='<redacted>'
          case "$s_host" in
            *:*) s_base="https://[${s_host}]:${s_port}" ;;
            *)   s_base="https://${s_host}:${s_port}" ;;
          esac
          if [ "$s_auth" = 'yes' ]; then
            if [ "$s_has_clmi" = 'yes' ]; then
              printf '  Clash 訂閱地址（%s）：\n%s/cgi-bin/sub/%s/clmi.yaml\n' "$s_fmt" "$s_base" "$s_tok_disp"
            fi
            printf '  聚合訂閱地址（%s）：\n%s/cgi-bin/sub/%s/jhsub.txt\n' "$s_fmt" "$s_base" "$s_tok_disp"
            printf '  網頁檢視：\n%s/index.html#%s/jhsub.txt\n' "$s_base" "$s_tok_disp"
            if [ "$redact" = 'yes' ]; then
              agsbx_ui_kv_row '訂閱密碼：' '<redacted>' 14 '33'
            elif declare -F _agsbx_sub_read_secret_pass_file >/dev/null 2>&1 \
              && s_pass=$(_agsbx_sub_read_secret_pass_file "${AGSBX_FILE_SECRET_SUB_PASS:-}" 2>/dev/null); then
              agsbx_ui_kv_row '訂閱密碼：' "$s_pass" 14 '33'
              unset s_pass
            fi
            agsbx_ui_note '訂閱與網頁共用此密碼；客戶端需支援訂閱內容解密。'
          else
            if [ "$s_has_clmi" = 'yes' ]; then
              printf '  Clash 訂閱地址（%s）：\n%s/%s/clmi.yaml\n' "$s_fmt" "$s_base" "$s_tok_disp"
            fi
            printf '  聚合訂閱地址（%s）：\n%s/%s/jhsub.txt\n' "$s_fmt" "$s_base" "$s_tok_disp"
            printf '  網頁檢視：\n%s/index.html#%s/jhsub.txt\n' "$s_base" "$s_tok_disp"
            agsbx_ui_kv_row '密碼保護：' '關閉（可直接使用以上 HTTPS 連結訂閱）' 14
          fi
        fi
      fi

      if [ -f "${AGSBX_DIR_EXPORT:-}/jh.txt" ] || [ -f "${AGSBX_DIR_EXPORT:-}/clmi.yaml" ]; then
        agsbx_ui_subsection '本地聚合檔案'
        [ -f "${AGSBX_DIR_EXPORT}/jh.txt" ] && [ ! -L "${AGSBX_DIR_EXPORT}/jh.txt" ] \
          && agsbx_ui_kv_row 'URI 匯出：' "${AGSBX_DIR_EXPORT}/jh.txt" 14
        [ -f "${AGSBX_DIR_EXPORT}/clmi.yaml" ] && [ ! -L "${AGSBX_DIR_EXPORT}/clmi.yaml" ] \
          && agsbx_ui_kv_row 'Mihomo YAML：' "${AGSBX_DIR_EXPORT}/clmi.yaml" 14
      fi
      [ "$node_printed" -eq 1 ] && printf '\n'
      if [ "${_AGSBX_IN_DEPLOY_RESULT:-0}" != '1' ]; then
        agsbx_ui_print_shortcuts 'deployed'
      fi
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

      # HTTPS subscription section (R3-05 / R3-06 fail-closed: hide links on pending or auth anomaly)
      local list_sub_en='no'
      _agsbx_kv_get_into EXP_LIST_DEPLOY 'sub_enabled' list_sub_en || list_sub_en='no'
      if [ "$list_sub_en" = 'yes' ] || { [ -f "${AGSBX_FILE_SUB_CONFIG:-}" ] && [ ! -L "${AGSBX_FILE_SUB_CONFIG:-}" ]; }; then
        local sub_t_ok='no'
        if declare -F agsbx_sub_is_pending >/dev/null 2>&1 && agsbx_sub_is_pending "${AGSBX_DIR_SUB:-}"; then
          sub_t_ok='no'
        elif declare -F agsbx_sub_verify_live_consistent >/dev/null 2>&1 \
          && agsbx_sub_verify_live_consistent "${AGSBX_DIR_SUB:-}" "${AGSBX_DIR_SECRETS:-}" "${AGSBX_WEBSBX_DIR:-}" 'yes' 2>/dev/null \
          && agsbx_kv_load "${AGSBX_FILE_SUB_CONFIG}" EXP_LIST_SUB 'sub_config' 1 2>/dev/null; then
          sub_t_ok='yes'
        fi
        if [ "$sub_t_ok" != 'yes' ]; then
          agsbx_log_warn "subscription state is pending or auth-inconsistent; hiding subscription links (R3-05/R3-06)"
        else
          local s_tok='' s_auth='' s_fmt='' s_port='' s_sni='' s_has_clmi='no' s_host='' s_base='' s_tok_disp='' s_pass=''
          _agsbx_kv_get_into EXP_LIST_SUB 'token' s_tok || s_tok=''
          _agsbx_kv_get_into EXP_LIST_SUB 'auth_mode' s_auth || s_auth='yes'
          _agsbx_kv_get_into EXP_LIST_SUB 'format' s_fmt || s_fmt='aes-v1'
          _agsbx_kv_get_into EXP_LIST_SUB 'public_port' s_port || s_port='0'
          _agsbx_kv_get_into EXP_LIST_SUB 'sni' s_sni || s_sni=''
          _agsbx_kv_get_into EXP_LIST_SUB 'has_clmi' s_has_clmi || s_has_clmi='no'
          s_host="${s_sni:-$host_addr}"
          s_host="${s_host#[}"
          s_host="${s_host%]}"
          s_tok_disp="$s_tok"
          [ "$redact" != 'yes' ] || s_tok_disp='<redacted>'
          case "$s_host" in
            *:*) s_base="https://[${s_host}]:${s_port}" ;;
            *)   s_base="https://${s_host}:${s_port}" ;;
          esac
          if [ "$s_auth" = 'yes' ]; then
            printf '[sub-jhsub] %s/cgi-bin/sub/%s/jhsub.txt (%s)\n' "$s_base" "$s_tok_disp" "$s_fmt"
            if [ "$s_has_clmi" = 'yes' ]; then
              printf '[sub-clash] %s/cgi-bin/sub/%s/clmi.yaml (%s)\n' "$s_base" "$s_tok_disp" "$s_fmt"
            fi
            printf '[sub-web] %s/index.html#%s/jhsub.txt\n' "$s_base" "$s_tok_disp"
            if [ "$redact" = 'yes' ]; then
              printf '[sub-pass] <redacted>\n'
            elif declare -F _agsbx_sub_read_secret_pass_file >/dev/null 2>&1 \
              && s_pass=$(_agsbx_sub_read_secret_pass_file "${AGSBX_FILE_SECRET_SUB_PASS:-}" 2>/dev/null); then
              printf '[sub-pass] %s\n' "$s_pass"
              unset s_pass
            fi
          else
            printf '[sub-jhsub] %s/%s/jhsub.txt (%s)\n' "$s_base" "$s_tok_disp" "$s_fmt"
            if [ "$s_has_clmi" = 'yes' ]; then
              printf '[sub-clash] %s/%s/clmi.yaml (%s)\n' "$s_base" "$s_tok_disp" "$s_fmt"
            fi
            printf '[sub-web] %s/index.html#%s/jhsub.txt\n' "$s_base" "$s_tok_disp"
          fi
        fi
      fi
    fi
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

  if [ "$fmt" = 'clash' ] && ! declare -F agsbx_export_render_clash_yaml >/dev/null 2>&1; then
    agsbx_log_err "Clash/Mihomo YAML export handler is not loaded"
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

  # 3. Clash / Mihomo YAML export (--format=clash or --format=all)
  if [ "$fmt" = 'clash' ] || [ "$fmt" = 'all' ]; then
    if ! declare -F agsbx_export_render_clash_yaml >/dev/null 2>&1; then
      agsbx_log_warn "Clash/Mihomo YAML export handler is not loaded"
    else
      local clash_rc=0 dest_clmi=''
      if [ -n "$out_dir" ]; then
        dest_clmi="${out_dir}/clmi.yaml"
        agsbx_export_render_clash_yaml "$dest_clmi" "$host_addr" "$node_name" "${AGSBX_DIR_SECRETS:?}" \
          EXP_OUT_PORTS "$protos" "${AGSBX_FILE_STATE_PATHS:-}" "${AGSBX_DIR_CERTS:-}" '' EXP_OUT_DEPLOY \
          "${AGSBX_DIR_CONFIG:-}/sing-box.json" "${AGSBX_FILE_STATE_MITA:-}" || clash_rc=$?
        if [ "$clash_rc" -eq 0 ]; then
          agsbx_log_ok "exported Clash/Mihomo YAML to ${dest_clmi} (mode 0600)"
        elif [ "$clash_rc" -eq "${AGSBX_EXPORT_CLASH_NONE:-10}" ]; then
          agsbx_log_info "no Clash/Mihomo-eligible protocols deployed; skipping clmi.yaml"
        else
          [ "$own_lock" -eq 1 ] && agsbx_lock_release
          return "$clash_rc"
        fi
      else
        agsbx_export_render_clash_yaml '-' "$host_addr" "$node_name" "${AGSBX_DIR_SECRETS:?}" \
          EXP_OUT_PORTS "$protos" "${AGSBX_FILE_STATE_PATHS:-}" "${AGSBX_DIR_CERTS:-}" '' EXP_OUT_DEPLOY \
          "${AGSBX_DIR_CONFIG:-}/sing-box.json" "${AGSBX_FILE_STATE_MITA:-}" || clash_rc=$?
        if [ "$clash_rc" -eq "${AGSBX_EXPORT_CLASH_NONE:-10}" ]; then
          agsbx_log_warn "no Clash/Mihomo-eligible protocols deployed"
        elif [ "$clash_rc" -ne 0 ]; then
          [ "$own_lock" -eq 1 ] && agsbx_lock_release
          return "$clash_rc"
        fi
      fi
    fi
  fi

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return 0
}

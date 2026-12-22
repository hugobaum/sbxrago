# Airgosbx dev2 — L4B Sing-box Core Provider (P3/S3.1: full 5 Sing-box protocols + auto vmpt/sopt)
# Registers all 5 fail-closed hooks (render, validate, health, export, inventory).
# Enforces R3-15 TUIC per-field credential validation, R3-16 HY2 effective obfs consistency,
# R3-17 REALITY X25519 pairing, dual-protocol sspt vs TCP-only sopt health checks, and zero cross-core calls.

[ -n "${_AGSBX_MOD_CORES_SINGBOX_LOADED:-}" ] && return 0
_AGSBX_MOD_CORES_SINGBOX_LOADED=1

AGSBX_SINGBOX_MIN_VERSION='1.12.0'

# --- 1. Helpers: IP Settings, Binary Version & Inbound Field Extractors ---

_agsbx_singbox_resolve_ip_settings() {
  local ipv_act ipv_val has_v6 listen_addr='::' strat='prefer_ipv4'

  ipv_act=$(agsbx_kv_get SPEC 'ipv.action' 2>/dev/null) || ipv_act='keep'
  ipv_val=$(agsbx_kv_get SPEC 'ipv.value' 2>/dev/null) || ipv_val=''
  if [ "$ipv_act" = 'keep' ] && [ -z "$ipv_val" ]; then
    ipv_val=$(agsbx_kv_get SPEC 'ipv.effective_mode' 2>/dev/null) || ipv_val=''
  fi
  has_v6=$(agsbx_kv_get HOST 'host.has_ipv6' 2>/dev/null) || has_v6='yes'

  if [ "$ipv_act" = 'apply' ] || [ -n "$ipv_val" ]; then
    case "$ipv_val" in
      4)     listen_addr='0.0.0.0'; strat='ipv4_only' ;;
      6)     listen_addr='::';      strat='ipv6_only' ;;
      '4;6') listen_addr='::';      strat='prefer_ipv4' ;;
      '6;4') listen_addr='::';      strat='prefer_ipv6' ;;
    esac
  elif [ "$has_v6" = 'no' ]; then
    listen_addr='0.0.0.0'
    strat='ipv4_only'
  fi

  printf '%s %s\n' "$listen_addr" "$strat"
  return 0
}

# Parse version string from `sing-box version` output (prints e.g. 1.12.1)
agsbx_core_singbox_binary_version() {
  local sb_bin="${1:-${AGSBX_DIR_BIN:-}/sing-box}"
  local out ver

  if [ -z "$sb_bin" ] || [ ! -x "$sb_bin" ] || [ -L "$sb_bin" ]; then
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  out=$(agsbx_http_run_clean_env "$sb_bin" version 2>/dev/null) || return 1
  ver=$(printf '%s\n' "$out" | LC_ALL=C awk '/^sing-box[ \t]+version[ \t]+/ { print $3; exit }')
  ver="${ver#v}"
  if agsbx_semver_valid "$ver"; then
    printf '%s\n' "$ver"
    return 0
  fi
  return 1
}

# Find array index of an inbound with exact tag in flattened JSON output (prints index or returns 1)
_agsbx_singbox_find_inbound_idx() {
  local flat="${1:-}"
  local want_tag="${2:-}"
  local line ptr rest jtype jval idx unesc

  while IFS= read -r line; do
    ptr="${line%%	*}"
    case "$ptr" in
      /inbounds/*/tag)
        idx="${ptr#/inbounds/}"
        idx="${idx%/tag}"
        case "$idx" in */*) continue ;; esac
        rest="${line#*	}"
        jtype="${rest%%	*}"
        jval="${rest#*	}"
        if [ "$jtype" = 'string' ]; then
          unesc=$(agsbx_json_unescape_str "$jval") || continue
          if [ "$unesc" = "$want_tag" ]; then
            printf '%s\n' "$idx"
            return 0
          fi
        fi
        ;;
    esac
  done <<EOF_SB_FIND_TAG
$flat
EOF_SB_FIND_TAG
  return 1
}

# Extract one pointer from pre-flattened JSON (prints "<type>\t<escaped_val>", returns 0/1)
_agsbx_singbox_flat_query() {
  local flat="${1:-}"
  local want_ptr="${2:-}"
  local line ptr
  while IFS= read -r line; do
    ptr="${line%%	*}"
    if [ "$ptr" = "$want_ptr" ]; then
      printf '%s\n' "${line#*	}"
      return 0
    fi
  done <<EOF_SB_FLAT_Q
$flat
EOF_SB_FLAT_Q
  return 1
}

# R3-15: Per-field validation of tuic5-sb inbound in sing-box.json (+ optional secrets_dir cross-check)
_agsbx_singbox_validate_tuic_inbound() {
  local flat="${1:-}"
  local idx="${2:-}"
  local secrets_dir="${3:-}"
  local res jtype jval port tu_uuid tu_pass tls_en cert_p key_p sec_uuid rc_ctrl

  res=$(_agsbx_singbox_flat_query "$flat" "/inbounds/${idx}/listen_port") || {
    agsbx_log_err "TUIC validation failed: missing listen_port (R3-15)"
    return 3
  }
  jtype="${res%%	*}"; port="${res#*	}"
  if [ "$jtype" != 'number' ] || ! agsbx_valid_port "$port"; then
    agsbx_log_err "TUIC validation failed: invalid listen_port '${port}' (R3-15)"
    return 3
  fi

  res=$(_agsbx_singbox_flat_query "$flat" "/inbounds/${idx}/users/0/uuid") || {
    agsbx_log_err "TUIC validation failed: missing users[0].uuid (R3-15)"
    return 3
  }
  jtype="${res%%	*}"; jval="${res#*	}"
  [ "$jtype" = 'string' ] || { agsbx_log_err "TUIC validation failed: users[0].uuid not a string (R3-15)"; return 3; }
  tu_uuid=$(agsbx_json_unescape_str "$jval") || return 3
  if ! agsbx_valid_uuid "$tu_uuid"; then
    agsbx_log_err "TUIC validation failed: malformed users[0].uuid (R3-15)"
    return 3
  fi

  res=$(_agsbx_singbox_flat_query "$flat" "/inbounds/${idx}/users/0/password") || {
    agsbx_log_err "TUIC validation failed: missing users[0].password (R3-15)"
    return 3
  }
  jtype="${res%%	*}"; jval="${res#*	}"
  [ "$jtype" = 'string' ] || { agsbx_log_err "TUIC validation failed: users[0].password not a string (R3-15)"; return 3; }
  tu_pass=$(agsbx_json_unescape_str "$jval") || return 3
  rc_ctrl=0
  agsbx_str_has_ctrl "$tu_pass" || rc_ctrl=$?
  if [ -z "$tu_pass" ] || [ "${#tu_pass}" -gt 256 ] || [ "$rc_ctrl" -ne 1 ]; then
    agsbx_log_err "TUIC validation failed: empty or invalid users[0].password (R3-15)"
    return 3
  fi

  if [ -n "$secrets_dir" ] && [ -e "${secrets_dir}/uuid" ]; then
    sec_uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || {
      agsbx_log_err "TUIC validation failed: unreadable secrets/uuid (R3-15)"
      return 3
    }
    if [ "$(agsbx_to_lower "$tu_uuid")" != "$sec_uuid" ] || [ "$tu_pass" != "$sec_uuid" ]; then
      agsbx_log_err "TUIC validation failed: inbound uuid/password diverges from secrets/uuid (R3-15)"
      return 3
    fi
  fi

  res=$(_agsbx_singbox_flat_query "$flat" "/inbounds/${idx}/tls/enabled") || {
    agsbx_log_err "TUIC validation failed: missing tls.enabled (R3-15)"
    return 3
  }
  jtype="${res%%	*}"; tls_en="${res#*	}"
  if [ "$jtype" != 'boolean' ] || [ "$tls_en" != 'true' ]; then
    agsbx_log_err "TUIC validation failed: tls.enabled must be true (R3-15)"
    return 3
  fi

  res=$(_agsbx_singbox_flat_query "$flat" "/inbounds/${idx}/tls/certificate_path") || {
    agsbx_log_err "TUIC validation failed: missing tls.certificate_path (R3-15)"
    return 3
  }
  jtype="${res%%	*}"; jval="${res#*	}"
  [ "$jtype" = 'string' ] || return 3
  cert_p=$(agsbx_json_unescape_str "$jval") || return 3
  if [ ! -f "$cert_p" ] || [ -L "$cert_p" ] || [ ! -r "$cert_p" ]; then
    agsbx_log_err "TUIC validation failed: certificate_path missing or unsafe: ${cert_p} (R3-15)"
    return 3
  fi

  res=$(_agsbx_singbox_flat_query "$flat" "/inbounds/${idx}/tls/key_path") || {
    agsbx_log_err "TUIC validation failed: missing tls.key_path (R3-15)"
    return 3
  }
  jtype="${res%%	*}"; jval="${res#*	}"
  [ "$jtype" = 'string' ] || return 3
  key_p=$(agsbx_json_unescape_str "$jval") || return 3
  if [ ! -f "$key_p" ] || [ -L "$key_p" ] || [ ! -r "$key_p" ]; then
    agsbx_log_err "TUIC validation failed: key_path missing or unsafe: ${key_p} (R3-15)"
    return 3
  fi
  return 0
}

# R3-16: Verify hy2-sb inbound effective obfs configuration (+ optional secrets/obfs_pass consistency)
_agsbx_singbox_validate_hy2_obfs() {
  local flat="${1:-}"
  local idx="${2:-}"
  local secrets_dir="${3:-}"
  local res jtype jval obfs_type='' obfs_pass='' sec_obfs=''

  if res=$(_agsbx_singbox_flat_query "$flat" "/inbounds/${idx}/obfs/type"); then
    jtype="${res%%	*}"; jval="${res#*	}"
    [ "$jtype" = 'string' ] || { agsbx_log_err "HY2 obfs.type is not a string (R3-16)"; return 3; }
    obfs_type=$(agsbx_json_unescape_str "$jval") || return 3
  fi

  if [ -z "$obfs_type" ]; then
    return 0
  fi
  if [ "$obfs_type" != 'salamander' ]; then
    agsbx_log_err "unsupported HY2 obfs.type '${obfs_type}' (R3-16)"
    return 3
  fi

  res=$(_agsbx_singbox_flat_query "$flat" "/inbounds/${idx}/obfs/password") || {
    agsbx_log_err "HY2 obfs.type=salamander missing obfs.password (R3-16)"
    return 3
  }
  jtype="${res%%	*}"; jval="${res#*	}"
  [ "$jtype" = 'string' ] || { agsbx_log_err "HY2 obfs.password is not a string (R3-16)"; return 3; }
  obfs_pass=$(agsbx_json_unescape_str "$jval") || return 3
  if ! agsbx_secrets_valid_obfs_pass "$obfs_pass"; then
    agsbx_log_err "HY2 obfs.password invalid or empty (R3-16)"
    return 3
  fi

  if [ -n "$secrets_dir" ]; then
    sec_obfs=$(agsbx_secrets_read_obfs_pass "${secrets_dir}/obfs_pass") || {
      agsbx_log_err "HY2 effective config enables salamander obfs but ${secrets_dir}/obfs_pass is missing or invalid (R3-16)"
      return 3
    }
    if [ "$sec_obfs" != "$obfs_pass" ]; then
      agsbx_log_err "HY2 obfs password mismatch between effective sing-box.json and secrets/obfs_pass (R3-16)"
      return 3
    fi
  fi
  return 0
}

# --- 2. Hook 1: render ---
# Args:
#   $1=dest_json, $2=secrets_dir(opt), $3=listen_override(opt), $4=strategy_override(opt),
#   $5=sb_bin(opt for version-aware DNS syntax), $6=tpaths_kv(opt), $7=certs_dir(opt),
#   $8=certs_active_kv(opt), $9=sec_state_dir(opt), $10=warp_kv(opt)
agsbx_core_singbox_render() {
  local IFS=$' \t\n'
  local dest_json="${1:-}"
  local secrets_dir="${2:-${AGSBX_DIR_SECRETS:-}}"
  local listen_addr="${3:-}"
  local domain_strategy="${4:-}"
  local sb_bin="${5:-}"
  local tpaths_kv="${6:-${AGSBX_FILE_STATE_PATHS:-}}"
  local certs_dir="${7:-${AGSBX_DIR_CERTS:-}}"
  local certs_active_kv="${8:-}"
  local sec_state_dir="${9:-${AGSBX_DIR_SECONDARY:-}}"
  local warp_kv="${10:-${secrets_dir}/warp.kv}"

  local selected p resolved sb_protos='' unsupported=''
  local need_uuid='no' need_obfs='no' need_reality='no' need_ss='no' need_socks='no'
  local need_tpaths='no' need_tls='no' landing_tags=''
  local uuid='' obfs_pass='' priv='' pub='' sid='' sni='' spec_reym=''
  local ss_method='' ss_key='' socks_user='' socks_pass='' tls_cert='' tls_key=''
  local ip_pair re_rc=0 cert_rc=0 sb_ver='' dns_resp_rules='yes' dns_cache_fields=''
  local e_listen e_uuid e_obfs e_sni e_priv e_sid e_strat e_cert e_key
  local e_ss_method e_ss_key e_suser e_spass e_tpath
  local inbounds_json='' first_ib=1 ib='' port='' tpath=''
  local landing_private_ips='"10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"'

  [ -n "$dest_json" ] && [ -n "$secrets_dir" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if ! agsbx_fs_is_safe_abs_path "$dest_json" || [ -L "$dest_json" ] || [ -d "$dest_json" ]; then
    agsbx_log_err "unsafe sing-box config output path: ${dest_json}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  selected=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || selected=''
  for p in $selected; do
    resolved=$(agsbx_proto_resolve_core "$p" "$selected") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    [ "$resolved" = 'singbox' ] || continue
    case "$p" in
      shypt)
        need_uuid='yes'; need_obfs='yes'; need_tls='yes'
        ;;
      tupt|anpt)
        need_uuid='yes'; need_tls='yes'
        ;;
      arpt)
        need_uuid='yes'; need_reality='yes'
        ;;
      sspt)
        need_ss='yes'
        landing_tags="${landing_tags}${landing_tags:+, }\"ss-2022\""
        ;;
      vmpt)
        need_uuid='yes'; need_tpaths='yes'
        ;;
      sopt)
        need_socks='yes'
        landing_tags="${landing_tags}${landing_tags:+, }\"socks5-sb\""
        ;;
      *)
        unsupported="${unsupported}${unsupported:+ }${p}"
        ;;
    esac
    sb_protos="${sb_protos}${sb_protos:+ }${p}"
  done

  if [ -n "$unsupported" ]; then
    agsbx_log_err "unsupported sing-box protocol(s): ${unsupported}"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  local sub_en='no' sub_tls_core='' need_sub_proxy='no' sub_port='' sub_be_port='' sub_guard='' e_sub_guard=''
  sub_en=$(agsbx_kv_get SPEC 'sub.enabled' 2>/dev/null) || sub_en='no'
  if [ "$sub_en" = 'yes' ]; then
    sub_tls_core=$(agsbx_core_sub_tls_provider "$(agsbx_kv_get SPEC 'cores' 2>/dev/null)") || sub_tls_core=''
    if [ "$sub_tls_core" = 'singbox' ]; then
      need_sub_proxy='yes'
      need_tls='yes'
    fi
  fi

  local sec_ib_json='' sec_out_json='' sec_ep_json='' sec_rules_json='' sec_needs_dns='no'
  if [ -n "$sec_state_dir" ] && [ -f "${sec_state_dir}/index.kv" ] && declare -F agsbx_sec_render_singbox_inbounds >/dev/null 2>&1; then
    sec_ib_json=$(agsbx_sec_render_singbox_inbounds "$sec_state_dir" "$secrets_dir") || return $?
  fi
  if [ -z "$sb_protos" ] && [ -z "$sec_ib_json" ] && [ "$need_sub_proxy" != 'yes' ]; then
    agsbx_log_err "no enabled sing-box protocols, secondary bridges, or subscription proxy in SPEC to render"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Load and strictly validate all required credentials
  if [ "$need_uuid" = 'yes' ]; then
    uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || {
      agsbx_log_err "missing or invalid UUID in ${secrets_dir}/uuid"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    }
  fi

  if [ "$need_obfs" = 'yes' ]; then
    obfs_pass=$(agsbx_secrets_read_obfs_pass "${secrets_dir}/obfs_pass") || {
      agsbx_log_err "missing or invalid Hysteria2 obfs_pass in ${secrets_dir}/obfs_pass (R3-16)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    }
  fi

  if [ "$need_reality" = 'yes' ]; then
    # Verify Sing-box REALITY X25519 keypair cryptographically via OpenSSL (R3-17)
    agsbx_secrets_load_reality_kv "${secrets_dir}/reality-singbox.kv" '' SB_RENDER_RE || re_rc=$?
    if [ "$re_rc" -ne 0 ]; then
      if [ "$re_rc" -eq "${AGSBX_EXIT_PLATFORM_ERR:-6}" ]; then
        return "$re_rc"
      fi
      agsbx_log_err "missing, corrupted, or unpaired ${secrets_dir}/reality-singbox.kv (R3-17)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    priv=$(agsbx_kv_get SB_RENDER_RE 'private_key' 2>/dev/null) || priv=''
    pub=$(agsbx_kv_get SB_RENDER_RE 'public_key' 2>/dev/null) || pub=''
    sid=$(agsbx_kv_get SB_RENDER_RE 'short_id' 2>/dev/null) || sid=''
    sni=$(agsbx_kv_get SB_RENDER_RE 'sni' 2>/dev/null) || sni=''
    spec_reym=$(agsbx_kv_get SPEC 'common.reym' 2>/dev/null) || spec_reym=''
    [ -z "$spec_reym" ] || sni="$spec_reym"
    if ! agsbx_secrets_valid_reality_key "$priv" \
      || ! agsbx_secrets_valid_reality_key "$pub" \
      || ! agsbx_secrets_valid_short_id "$sid" \
      || ! agsbx_valid_domain "$sni"; then
      agsbx_log_err "incomplete or invalid REALITY parameters for Sing-box render"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi

  if [ "$need_ss" = 'yes' ]; then
    if ! agsbx_secrets_load_ss2022_kv "${secrets_dir}/ss2022.kv" SB_RENDER_SS; then
      agsbx_log_err "missing or invalid ${secrets_dir}/ss2022.kv"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    ss_method=$(agsbx_kv_get SB_RENDER_SS 'method') || return 3
    ss_key=$(agsbx_kv_get SB_RENDER_SS 'key') || return 3
  fi

  if [ "$need_socks" = 'yes' ]; then
    if ! agsbx_secrets_load_socks_kv "${secrets_dir}/socks.kv" SB_RENDER_SOCKS; then
      agsbx_log_err "missing or invalid ${secrets_dir}/socks.kv"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    socks_user=$(agsbx_kv_get SB_RENDER_SOCKS 'username') || return 3
    socks_pass=$(agsbx_kv_get SB_RENDER_SOCKS 'password') || return 3
  fi

  if [ "$need_tpaths" = 'yes' ]; then
    if ! agsbx_secrets_load_transport_paths "$tpaths_kv" SB_RENDER_TP; then
      agsbx_log_err "missing or invalid transport paths state: ${tpaths_kv:-<empty>}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi

  if [ "$need_tls" = 'yes' ]; then
    agsbx_secrets_load_active_cert "$certs_dir" SB_RENDER_CERT "$certs_active_kv" || cert_rc=$?
    if [ "$cert_rc" -ne 0 ]; then
      agsbx_log_err "missing or invalid shared TLS certificate generation for Sing-box (rc=${cert_rc})"
      if [ "$cert_rc" -eq "${AGSBX_EXIT_PLATFORM_ERR:-6}" ]; then
        return 6
      fi
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    tls_cert=$(agsbx_kv_get SB_RENDER_CERT 'cert_path') || return 3
    tls_key=$(agsbx_kv_get SB_RENDER_CERT 'key_path') || return 3
  fi

  if [ -z "$listen_addr" ] || [ -z "$domain_strategy" ]; then
    ip_pair=$(_agsbx_singbox_resolve_ip_settings)
    [ -n "$listen_addr" ] || listen_addr="${ip_pair%% *}"
    [ -n "$domain_strategy" ] || domain_strategy="${ip_pair#* }"
  fi

  # Determine Sing-box 1.14+ vs <1.14 DNS rule syntax for landing proxies
  if [ -n "$sb_bin" ] && [ -x "$sb_bin" ] && [ ! -L "$sb_bin" ]; then
    sb_ver=$(agsbx_core_singbox_binary_version "$sb_bin" 2>/dev/null) || sb_ver=''
  fi
  if [ -n "$sb_ver" ]; then
    local v14_rc=0
    agsbx_semver_ge "$sb_ver" '1.14.0' || v14_rc=$?
    if [ "$v14_rc" -ne 0 ]; then
      dns_resp_rules='no'
      dns_cache_fields=', "independent_cache": true'
    fi
  else
    dns_resp_rules='no'
    dns_cache_fields=', "independent_cache": true'
  fi

  e_listen=$(agsbx_json_escape_str "$listen_addr") || return 1
  e_uuid=$(agsbx_json_escape_str "$uuid") || return 1
  e_obfs=$(agsbx_json_escape_str "$obfs_pass") || return 1
  e_sni=$(agsbx_json_escape_str "$sni") || return 1
  e_priv=$(agsbx_json_escape_str "$priv") || return 1
  e_sid=$(agsbx_json_escape_str "$sid") || return 1
  e_strat=$(agsbx_json_escape_str "$domain_strategy") || return 1
  e_cert=$(agsbx_json_escape_str "$tls_cert") || return 1
  e_key=$(agsbx_json_escape_str "$tls_key") || return 1
  e_ss_method=$(agsbx_json_escape_str "$ss_method") || return 1
  e_ss_key=$(agsbx_json_escape_str "$ss_key") || return 1
  e_suser=$(agsbx_json_escape_str "$socks_user") || return 1
  e_spass=$(agsbx_json_escape_str "$socks_pass") || return 1

  for p in $sb_protos; do
    ib=''
    case "$p" in
      shypt)
        port=$(agsbx_kv_get PLAN 'port.shypt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for shypt"; return 3; }
        ib=$(cat <<EOF_SB_HY2
    {
      "type": "hysteria2",
      "tag": "hy2-sb",
      "listen": "${e_listen}",
      "listen_port": ${port},
      "users": [
        {
          "password": "${e_uuid}"
        }
      ],
      "ignore_client_bandwidth": false,
      "obfs": {
        "type": "salamander",
        "password": "${e_obfs}"
      },
      "tls": {
        "enabled": true,
        "alpn": ["h3"],
        "certificate_path": "${e_cert}",
        "key_path": "${e_key}"
      }
    }
EOF_SB_HY2
)
        ;;
      tupt)
        port=$(agsbx_kv_get PLAN 'port.tupt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for tupt"; return 3; }
        # R3-15 pre-render field guard: ensure uuid, password, cert, and key are all non-empty and valid
        if ! agsbx_valid_uuid "$uuid" || [ -z "$tls_cert" ] || [ -z "$tls_key" ]; then
          agsbx_log_err "incomplete TUIC v5 credentials or TLS paths (R3-15)"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        fi
        ib=$(cat <<EOF_SB_TUIC
    {
      "type": "tuic",
      "tag": "tuic5-sb",
      "listen": "${e_listen}",
      "listen_port": ${port},
      "users": [
        {
          "uuid": "${e_uuid}",
          "password": "${e_uuid}"
        }
      ],
      "congestion_control": "bbr",
      "tls": {
        "enabled": true,
        "alpn": ["h3"],
        "certificate_path": "${e_cert}",
        "key_path": "${e_key}"
      }
    }
EOF_SB_TUIC
)
        ;;
      anpt)
        port=$(agsbx_kv_get PLAN 'port.anpt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for anpt"; return 3; }
        ib=$(cat <<EOF_SB_ANYTLS
    {
      "type": "anytls",
      "tag": "anytls-sb",
      "listen": "${e_listen}",
      "listen_port": ${port},
      "users": [
        {
          "password": "${e_uuid}"
        }
      ],
      "padding_scheme": [],
      "tls": {
        "enabled": true,
        "certificate_path": "${e_cert}",
        "key_path": "${e_key}"
      }
    }
EOF_SB_ANYTLS
)
        ;;
      arpt)
        port=$(agsbx_kv_get PLAN 'port.arpt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for arpt"; return 3; }
        ib=$(cat <<EOF_SB_ANYREALITY
    {
      "type": "anytls",
      "tag": "anyreality-sb",
      "listen": "${e_listen}",
      "listen_port": ${port},
      "users": [
        {
          "password": "${e_uuid}"
        }
      ],
      "padding_scheme": [],
      "tls": {
        "enabled": true,
        "server_name": "${e_sni}",
        "reality": {
          "enabled": true,
          "handshake": {
            "server": "${e_sni}",
            "server_port": 443
          },
          "private_key": "${e_priv}",
          "short_id": ["${e_sid}"]
        }
      }
    }
EOF_SB_ANYREALITY
)
        ;;
      sspt)
        port=$(agsbx_kv_get PLAN 'port.sspt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for sspt"; return 3; }
        ib=$(cat <<EOF_SB_SS
    {
      "type": "shadowsocks",
      "tag": "ss-2022",
      "listen": "${e_listen}",
      "listen_port": ${port},
      "method": "${e_ss_method}",
      "password": "${e_ss_key}"
    }
EOF_SB_SS
)
        ;;
      vmpt)
        port=$(agsbx_kv_get PLAN 'port.vmpt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for vmpt"; return 3; }
        tpath=$(agsbx_kv_get SB_RENDER_TP 'path.vm' 2>/dev/null) || tpath=''
        agsbx_secrets_valid_transport_path "$tpath" || { agsbx_log_err "missing transport path for vmpt"; return 3; }
        e_tpath=$(agsbx_json_escape_str "$tpath") || return 1
        ib=$(cat <<EOF_SB_VMESS
    {
      "type": "vmess",
      "tag": "vmess-sb",
      "listen": "${e_listen}",
      "listen_port": ${port},
      "users": [
        {
          "uuid": "${e_uuid}",
          "alterId": 0
        }
      ],
      "transport": {
        "type": "ws",
        "path": "${e_tpath}",
        "max_early_data": 2048,
        "early_data_header_name": "Sec-WebSocket-Protocol"
      }
    }
EOF_SB_VMESS
)
        ;;
      sopt)
        port=$(agsbx_kv_get PLAN 'port.sopt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for sopt"; return 3; }
        ib=$(cat <<EOF_SB_SOCKS
    {
      "type": "socks",
      "tag": "socks5-sb",
      "listen": "${e_listen}",
      "listen_port": ${port},
      "users": [
        {
          "username": "${e_suser}",
          "password": "${e_spass}"
        }
      ]
    }
EOF_SB_SOCKS
)
        ;;
    esac

    if [ "$first_ib" -eq 1 ]; then
      inbounds_json="$ib"
      first_ib=0
    else
      inbounds_json="${inbounds_json},
${ib}"
    fi
  done

  if [ -n "$sec_ib_json" ]; then
    if [ "$first_ib" -eq 1 ]; then
      inbounds_json="$sec_ib_json"
      first_ib=0
    else
      inbounds_json="${inbounds_json},
${sec_ib_json}"
    fi
  fi

  # P5/S5.1: Subscription HTTPS TLS fallback proxy inbound on Sing-box
  if [ "$need_sub_proxy" = 'yes' ]; then
    sub_port=$(agsbx_kv_get PLAN 'port.sub_proxy' 2>/dev/null) || sub_port=''
    sub_be_port=$(agsbx_kv_get PLAN 'port.sub_backend' 2>/dev/null) || sub_be_port=''
    if ! agsbx_valid_port "$sub_port" || ! agsbx_valid_port "$sub_be_port"; then
      agsbx_log_err "missing or invalid planned subscription proxy/backend ports for Sing-box"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    sub_guard=$(agsbx_secrets_rand_hex 32) || return $?
    e_sub_guard=$(agsbx_json_escape_str "$sub_guard") || return 1
    ib=$(cat <<EOF_SB_SUBPROXY
    {
      "type": "trojan",
      "tag": "sub-https-proxy",
      "listen": "${e_listen}",
      "listen_port": ${sub_port},
      "users": [
        {
          "password": "${e_sub_guard}"
        }
      ],
      "tls": {
        "enabled": true,
        "alpn": ["http/1.1"],
        "certificate_path": "${e_cert}",
        "key_path": "${e_key}"
      },
      "fallback": {
        "server": "127.0.0.1",
        "server_port": ${sub_be_port}
      }
    }
EOF_SB_SUBPROXY
)
    if [ "$first_ib" -eq 1 ]; then
      inbounds_json="$ib"
      first_ib=0
    else
      inbounds_json="${inbounds_json},
${ib}"
    fi
  fi

  # P4: Resolve optional secondary proxy outbounds/endpoints/rules & WARP endpoint/rules
  local warp_rule='' sb_warp_used='no' sb_w_pri='direct' sb_w_fb='direct' sb_w_cidr='"::/0", "0.0.0.0/0"'
  local warp_ep_json='' endpoints_json=''
  if [ -n "$sec_state_dir" ] && [ -f "${sec_state_dir}/index.kv" ] && declare -F agsbx_sec_render_singbox_outbounds >/dev/null 2>&1; then
    sec_out_json=$(agsbx_sec_render_singbox_outbounds "$sec_state_dir" "$domain_strategy") || return $?
    sec_ep_json=$(agsbx_sec_render_singbox_endpoints "$sec_state_dir" "$domain_strategy") || return $?
    sec_rules_json=$(agsbx_sec_render_singbox_rules "$sec_state_dir" "$domain_strategy") || return $?
    if agsbx_sec_singbox_needs_dns "$sec_state_dir"; then
      sec_needs_dns='yes'
    fi
  fi

  warp_rule=$(agsbx_kv_get SPEC 'warp.rule' 2>/dev/null) || warp_rule=''
  if [ -n "$warp_rule" ] && declare -F agsbx_warp_resolve_rule >/dev/null 2>&1; then
    agsbx_warp_resolve_rule "$warp_rule" SB_RENDER_WARP || return $?
    _agsbx_kv_get_into SB_RENDER_WARP 'sb_used' sb_warp_used || sb_warp_used='no'
    _agsbx_kv_get_into SB_RENDER_WARP 'sb_primary' sb_w_pri || sb_w_pri='direct'
    _agsbx_kv_get_into SB_RENDER_WARP 'sb_fallback' sb_w_fb || sb_w_fb='direct'
    _agsbx_kv_get_into SB_RENDER_WARP 'sb_cidr_json' sb_w_cidr || sb_w_cidr='"::/0", "0.0.0.0/0"'
    if [ "$sb_warp_used" = 'yes' ]; then
      warp_ep_json=$(agsbx_warp_render_singbox_endpoint "$warp_kv") || return $?
    fi
  fi

  if [ -n "$warp_ep_json" ]; then
    endpoints_json="$warp_ep_json"
  fi
  if [ -n "$sec_ep_json" ]; then
    endpoints_json="${endpoints_json}${endpoints_json:+,
}${sec_ep_json}"
  fi

  {
    printf '{\n'
    printf '  "log": {\n'
    printf '    "disabled": false,\n'
    printf '    "level": "warn",\n'
    printf '    "timestamp": true\n'
    printf '  },\n'
    printf '  "inbounds": [\n'
    printf '%s\n' "$inbounds_json"
    printf '  ],\n'
    printf '  "outbounds": [\n'
    printf '    {\n'
    printf '      "type": "direct",\n'
    printf '      "tag": "direct"\n'
    printf '    }'
    if [ -n "$sec_out_json" ]; then
      printf ',\n%s\n' "$sec_out_json"
    else
      printf '\n'
    fi
    printf '  ],\n'
    if [ -n "$endpoints_json" ]; then
      printf '  "endpoints": [\n'
      printf '%s\n' "$endpoints_json"
      printf '  ],\n'
    fi
    if [ -n "$landing_tags" ]; then
      printf '  "dns": {\n'
      printf '    "servers": [\n'
      printf '      {"type": "local", "tag": "local-dns"},\n'
      printf '      {"type": "https", "tag": "landing-google", "server": "dns.google", "server_port": 443, "path": "/dns-query", "domain_resolver": "local-dns", "tls": {"enabled": true, "server_name": "dns.google"}}\n'
      printf '    ],\n'
      printf '    "rules": [\n'
      if [ "$dns_resp_rules" = 'yes' ]; then
        printf '      {"inbound": [%s], "action": "evaluate", "server": "landing-google", "timeout": "5s"},\n' "$landing_tags"
        printf '      {"inbound": [%s], "match_response": true, "response_rcode": "NOERROR", "ip_accept_any": true, "action": "respond"},\n' "$landing_tags"
      else
        printf '      {"inbound": [%s], "ip_accept_any": true, "action": "route", "server": "landing-google"},\n' "$landing_tags"
      fi
      printf '      {"inbound": [%s], "action": "route", "server": "local-dns"}\n' "$landing_tags"
      printf '    ],\n'
      printf '    "final": "local-dns"%s\n' "$dns_cache_fields"
      printf '  },\n'
    elif [ "$sec_needs_dns" = 'yes' ]; then
      printf '  "dns": {\n'
      printf '    "servers": [\n'
      printf '      {"type": "local", "tag": "local-dns"}\n'
      printf '    ],\n'
      printf '    "final": "local-dns"%s\n' "$dns_cache_fields"
      printf '  },\n'
    fi
    printf '  "route": {\n'
    if [ -n "$landing_tags" ] || [ "$sec_needs_dns" = 'yes' ]; then
      printf '    "default_domain_resolver": "local-dns",\n'
    fi
    printf '    "rules": [\n'
    printf '      {"action": "sniff"},\n'
    if [ "$need_sub_proxy" = 'yes' ]; then
      printf '      {"inbound": ["sub-https-proxy"], "action": "reject"},\n'
    fi
    if [ -n "$sec_rules_json" ]; then
      printf '%s,\n' "$sec_rules_json"
    fi
    printf '      {"action": "resolve", "strategy": "%s"},\n' "$e_strat"
    if [ -n "$landing_tags" ]; then
      printf '      {"inbound": [%s], "ip_cidr": [%s], "action": "reject"},\n' "$landing_tags" "$landing_private_ips"
    fi
    if [ "$sb_warp_used" = 'yes' ] && [ "$sb_w_pri" != "$sb_w_fb" ]; then
      printf '      {"ip_cidr": [%s], "action": "route", "outbound": "%s"},\n' "$sb_w_cidr" "$sb_w_pri"
      printf '      {"action": "route", "outbound": "%s"}\n' "$sb_w_fb"
    else
      printf '      {"action": "route", "outbound": "%s"}\n' "$sb_w_pri"
    fi
    printf '    ]\n'
    printf '  }\n'
    printf '}\n'
  } | agsbx_fs_atomic_write_file "$dest_json" 0600 || return 1

  if ! agsbx_json_flatten "$dest_json" >/dev/null; then
    agsbx_fs_safe_remove_file "$dest_json" || true
    agsbx_log_err "rendered Sing-box JSON failed structural validation"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# --- 3. Hook 2: validate ---
# Structural JSON check + R3-15 TUIC per-field check + R3-16 HY2 obfs consistency + min version + official `sing-box check -c`
# Args: $1=config_file, $2=sb_bin(opt, defaults to $AGSBX_DIR_BIN/sing-box), $3=secrets_dir(opt)
agsbx_core_singbox_validate() {
  local cfg="${1:-}"
  local sb_bin="${2:-${AGSBX_DIR_BIN:-}/sing-box}"
  local secrets_dir="${3:-}"
  local flat='' idx='' ver='' ver_rc=0 test_err_file

  if [ -z "$cfg" ] || [ ! -f "$cfg" ] || [ -L "$cfg" ] || [ ! -r "$cfg" ]; then
    agsbx_log_err "sing-box config missing or unsafe for validation: ${cfg:-<empty>}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  flat=$(agsbx_json_flatten "$cfg") || {
    agsbx_log_err "sing-box config failed JSON parser check: ${cfg}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  # R3-15: Per-field TUIC credential verification
  if idx=$(_agsbx_singbox_find_inbound_idx "$flat" 'tuic5-sb'); then
    _agsbx_singbox_validate_tuic_inbound "$flat" "$idx" "$secrets_dir" || return $?
  fi

  # R3-16: HY2 effective obfs verification
  if idx=$(_agsbx_singbox_find_inbound_idx "$flat" 'hy2-sb'); then
    _agsbx_singbox_validate_hy2_obfs "$flat" "$idx" "$secrets_dir" || return $?
  fi

  if [ -z "$sb_bin" ] || [ ! -x "$sb_bin" ] || [ -L "$sb_bin" ]; then
    agsbx_log_err "sing-box binary missing or not executable: ${sb_bin:-<empty>}"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  ver=$(agsbx_core_singbox_binary_version "$sb_bin") || {
    agsbx_log_err "unable to determine Sing-box version from ${sb_bin}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  agsbx_semver_ge "$ver" "${AGSBX_SINGBOX_MIN_VERSION:-1.12.0}" || ver_rc=$?
  if [ "$ver_rc" -ne 0 ]; then
    agsbx_log_err "Sing-box ${ver} is below minimum ${AGSBX_SINGBOX_MIN_VERSION:-1.12.0}"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  test_err_file=$(mktemp "${TMPDIR:-/tmp}/.agsbx-sb-check.XXXXXX") || return 1
  chmod 0600 -- "$test_err_file" || { rm -f -- "$test_err_file"; return 1; }
  if ! agsbx_http_run_clean_env "$sb_bin" check -c "$cfg" >/dev/null 2>"$test_err_file"; then
    rm -f -- "$test_err_file"
    agsbx_log_err "official Sing-box offline validation failed (sing-box check -c); raw output redacted"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  rm -f -- "$test_err_file"
  return 0
}

# --- 4. Hook 3: health ---
# Verifies active service + live MainPID + protocol-specific listeners:
# udp (shypt/tupt), tcp (anpt/arpt/vmpt), tcp+udp (sspt), TCP-only on sing-box (sopt).
# Args: $1=plan_ns(opt, default PLAN), $2=selected_protos_override(opt), $3=sec_state_dir(opt), $4=sec_dir(opt)
agsbx_core_singbox_health() {
  local IFS=$' \t\n'
  local plan_ns="${1:-PLAN}"
  local protos="${2:-}"
  local sec_state_dir="${3:-${AGSBX_DIR_SECONDARY:-}}"
  local sec_dir="${4:-${AGSBX_DIR_SECRETS:-}}"
  local insp_rc=0 active_st main_pid starttime p resolved lcheck port listen_rc=0 br_rc=0 br_ports='' bp=''

  agsbx_svc_inspect singbox SB_HEALTH_SVC || insp_rc=$?
  if [ "$insp_rc" -ne 0 ]; then
    agsbx_log_err "singbox health check failed: cannot inspect service state"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi
  active_st=$(agsbx_kv_get SB_HEALTH_SVC 'active_state' 2>/dev/null) || active_st='unknown'
  main_pid=$(agsbx_kv_get SB_HEALTH_SVC 'main_pid' 2>/dev/null) || main_pid='0'
  starttime=$(agsbx_kv_get SB_HEALTH_SVC 'starttime' 2>/dev/null) || starttime=''

  if [ "$active_st" != 'active' ] || ! agsbx_proc_valid_pid "$main_pid" || [ -z "$starttime" ]; then
    agsbx_log_err "singbox health check failed: active=${active_st}, pid=${main_pid}"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  if [ -z "$protos" ]; then
    protos=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || protos=''
  fi
  if [ -z "$protos" ]; then
    for p in shypt tupt anpt arpt sspt vmpt sopt; do
      if agsbx_kv_has "$plan_ns" "port.${p}"; then
        protos="${protos}${protos:+ }${p}"
      fi
    done
  fi

  for p in $protos; do
    resolved=$(agsbx_proto_resolve_core "$p" "$protos" 2>/dev/null) || continue
    [ "$resolved" = 'singbox' ] || continue
    lcheck=$(agsbx_proto_field "$p" listener_check 2>/dev/null) || continue
    port=$(agsbx_kv_get "$plan_ns" "port.${p}" 2>/dev/null) || port=''
    agsbx_valid_port "$port" || { agsbx_log_err "singbox health check: missing port for ${p}"; return 1; }

    case "$lcheck" in
      tcp|tcp_on_sb_both_on_xr)
        # Sing-box SOCKS5 binds TCP at startup (UDP ASSOCIATE opens dynamically on demand)
        listen_rc=0
        agsbx_sys_pid_listens_port "$main_pid" tcp "$port" || listen_rc=$?
        if [ "$listen_rc" -ne 0 ]; then
          agsbx_log_err "singbox health check failed: PID ${main_pid} not listening on tcp/${port} for ${p} (rc=${listen_rc})"
          return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
        fi
        ;;
      udp)
        listen_rc=0
        agsbx_sys_pid_listens_port "$main_pid" udp "$port" || listen_rc=$?
        if [ "$listen_rc" -ne 0 ]; then
          agsbx_log_err "singbox health check failed: PID ${main_pid} not listening on udp/${port} for ${p} (rc=${listen_rc})"
          return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
        fi
        ;;
      tcp+udp)
        listen_rc=0
        agsbx_sys_pid_listens_port "$main_pid" tcp "$port" || listen_rc=$?
        if [ "$listen_rc" -ne 0 ]; then
          agsbx_log_err "singbox health check failed: PID ${main_pid} not listening on tcp/${port} for ${p} (rc=${listen_rc})"
          return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
        fi
        listen_rc=0
        agsbx_sys_pid_listens_port "$main_pid" udp "$port" || listen_rc=$?
        if [ "$listen_rc" -ne 0 ]; then
          agsbx_log_err "singbox health check failed: PID ${main_pid} not listening on udp/${port} for ${p} (rc=${listen_rc})"
          return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
        fi
        ;;
    esac
  done

  # Verify subscription HTTPS TLS proxy listener when hosted by Sing-box (P5/S5.1)
  local sub_en_h='' sub_prov_h='' sub_port_h=''
  sub_en_h=$(agsbx_kv_get SPEC 'sub.enabled' 2>/dev/null) || sub_en_h='no'
  if [ "$sub_en_h" = 'yes' ] || agsbx_kv_has "$plan_ns" 'port.sub_proxy'; then
    sub_prov_h=$(agsbx_core_sub_tls_provider "$(agsbx_kv_get SPEC 'cores' 2>/dev/null)") || sub_prov_h=''
    if [ "$sub_prov_h" = 'singbox' ]; then
      sub_port_h=$(agsbx_kv_get "$plan_ns" 'port.sub_proxy' 2>/dev/null) || sub_port_h=''
      agsbx_valid_port "$sub_port_h" || { agsbx_log_err "singbox health check: missing port.sub_proxy"; return 1; }
      listen_rc=0
      agsbx_sys_pid_listens_port "$main_pid" tcp "$sub_port_h" || listen_rc=$?
      if [ "$listen_rc" -ne 0 ]; then
        agsbx_log_err "singbox health check failed: PID ${main_pid} not listening on tcp/${sub_port_h} for sub-https-proxy (rc=${listen_rc})"
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
      fi
    fi
  fi

  # Verify all active loopback secondary bridge/sidecar TCP ports owned by Sing-box (#36)
  if [ -n "$sec_state_dir" ] && declare -F agsbx_sec_bridge_requirement >/dev/null 2>&1; then
    br_rc=0
    agsbx_sec_bridge_requirement any "$sec_state_dir" "$sec_dir" || br_rc=$?
    if [ "$br_rc" -eq 2 ]; then
      agsbx_log_err "singbox health check failed: corrupt secondary bridge state (#36)"
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
    elif [ "$br_rc" -eq 0 ]; then
      br_ports=$(agsbx_sec_list_bridge_ports any "$sec_state_dir") || return 1
      for bp in $br_ports; do
        listen_rc=0
        agsbx_sys_pid_listens_port "$main_pid" tcp "$bp" || listen_rc=$?
        if [ "$listen_rc" -ne 0 ]; then
          agsbx_log_err "singbox health check failed: PID ${main_pid} not listening on bridge tcp/${bp} (#36)"
          return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
        fi
      done
    fi
  fi
  return 0
}

# --- 5. Hook 4: export ---
# Read-only node URI emitter for one Sing-box protocol (enforces R3-15 TUIC & R3-16 HY2 obfs consistency).
# Args:
#   $1=host_addr, $2=node_name(opt), $3=secrets_dir(opt), $4=plan_ns(opt),
#   $5=proto_id(opt, default shypt), $6=tpaths_kv(opt), $7=certs_dir(opt),
#   $8=certs_active_kv(opt), $9=deploy_ns(opt), $10=cfg_file(opt)
_agsbx_singbox_vmess_b64_payload() {
  local ps="${1:-}"
  local add="${2:-}"
  local port="${3:-}"
  local uuid="${4:-}"
  local host="${5:-}"
  local path="${6:-}"
  local tls="${7:-}"
  local sni="${8:-}"
  local e_ps e_add e_port e_uuid e_host e_path e_tls e_sni

  [ -n "$ps" ] && [ -n "$add" ] && agsbx_valid_port "$port" && [ -n "$uuid" ] && [ -n "$path" ] || return 3
  e_ps=$(agsbx_json_escape_str "$ps") || return 1
  e_add=$(agsbx_json_escape_str "$add") || return 1
  e_port=$(agsbx_json_escape_str "$port") || return 1
  e_uuid=$(agsbx_json_escape_str "$uuid") || return 1
  e_host=$(agsbx_json_escape_str "$host") || return 1
  e_path=$(agsbx_json_escape_str "$path") || return 1
  e_tls=$(agsbx_json_escape_str "$tls") || return 1
  e_sni=$(agsbx_json_escape_str "$sni") || return 1

  printf '{"v":"2","ps":"%s","add":"%s","port":"%s","id":"%s","aid":"0","scy":"auto","net":"ws","type":"none","host":"%s","path":"%s","tls":"%s","sni":"%s","fp":"chrome"}' \
    "$e_ps" "$e_add" "$e_port" "$e_uuid" "$e_host" "$e_path" "$e_tls" "$e_sni" | agsbx_enc_b64_raw
}

_agsbx_singbox_secondary_share_link() {
  local endpoint="${1:-}"
  local raw_label="${2:-}"
  local q_label
  if [ "${#endpoint}" -gt 4096 ]; then
    agsbx_log_err "secondary share endpoint exceeds 4096 chars; refusing truncated link"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  q_label=$(agsbx_enc_uri_component "$raw_label") || return 1
  if [ $(( ${#endpoint} + ${#q_label} + 1 )) -le 4096 ]; then
    printf '%s#%s\n' "$endpoint" "$q_label"
  else
    printf '%s\n' "$endpoint"
  fi
  return 0
}

agsbx_core_singbox_export() {
  local host_addr="${1:-}"
  local node_name="${2:-Airgosbx-shypt}"
  local secrets_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local plan_ns="${4:-PLAN}"
  local proto_id="${5:-shypt}"
  local tpaths_kv="${6:-${AGSBX_FILE_STATE_PATHS:-}}"
  local certs_dir="${7:-${AGSBX_DIR_CERTS:-}}"
  local certs_active_kv="${8:-}"
  local deploy_ns="${9:-}"
  local cfg_file="${10:-${AGSBX_DIR_CONFIG:-}/sing-box.json}"

  local port uuid pub sid sni tpath cdnym='' argo_dom='' argo_target='' hop_range=''
  local cert_mode='' cert_sni='' cert_hash='' cert_rc=0
  local obfs_pass='' obfs_qs='' eff_obfs_type='' eff_obfs_pass=''
  local tu_uuid='' tu_pass='' cfg_flat='' cfg_idx='' res jtype jval
  local ss_method='' ss_key='' socks_user='' socks_pass=''
  local bracketed_host q_uuid q_pass q_sni q_pbk q_sid q_obfs q_name q_method q_key q_user
  local mport_qs='' b64_vm endpoint

  if ! agsbx_valid_host_or_ip "$host_addr"; then
    agsbx_log_err "invalid export host address: ${host_addr:-<empty>}"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  if agsbx_valid_ipv6 "$host_addr"; then
    bracketed_host="[${host_addr}]"
  else
    bracketed_host="$host_addr"
  fi

  port=$(agsbx_kv_get "$plan_ns" "port.${proto_id}" 2>/dev/null) || port=''
  agsbx_valid_port "$port" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  if [ -n "$deploy_ns" ]; then
    cdnym=$(agsbx_kv_get "$deploy_ns" 'cdn_domain' 2>/dev/null) || cdnym=''
    argo_dom=$(agsbx_kv_get "$deploy_ns" 'argo_domain' 2>/dev/null) || argo_dom=''
    argo_target=$(agsbx_kv_get "$deploy_ns" 'argo_target' 2>/dev/null) || argo_target=''
    hop_range=$(agsbx_kv_get "$deploy_ns" 'hop_shypt' 2>/dev/null) || hop_range=''
  else
    cdnym=$(agsbx_kv_get SPEC 'cdn.domain' 2>/dev/null) || cdnym=''
    argo_dom=$(agsbx_kv_get SPEC 'argo.domain' 2>/dev/null) || argo_dom=''
    argo_target=$(agsbx_kv_get SPEC 'argo.target' 2>/dev/null) || argo_target=''
    hop_range=$(agsbx_kv_get SPEC 'hop.shypt.range' 2>/dev/null) || hop_range=''
  fi

  q_name=$(agsbx_enc_uri_component "$node_name") || return 1

  case "$proto_id" in
    shypt)
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_secrets_load_active_cert "$certs_dir" SB_EXP_CERT "$certs_active_kv" || cert_rc=$?
      [ "$cert_rc" -eq 0 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      cert_mode=$(agsbx_kv_get SB_EXP_CERT 'mode') || return 3
      cert_sni=$(agsbx_kv_get SB_EXP_CERT 'sni') || return 3
      cert_hash=$(agsbx_kv_get SB_EXP_CERT 'sha256') || return 3

      # R3-16: Enforce strict consistency with effective hy2-sb obfs config (never silently drop obfs!)
      if [ -n "$cfg_file" ] && [ -f "$cfg_file" ] && [ ! -L "$cfg_file" ]; then
        cfg_flat=$(agsbx_json_flatten "$cfg_file") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        cfg_idx=$(_agsbx_singbox_find_inbound_idx "$cfg_flat" 'hy2-sb') || {
          agsbx_log_err "effective sing-box.json does not contain hy2-sb inbound (R3-16)"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        }
        _agsbx_singbox_validate_hy2_obfs "$cfg_flat" "$cfg_idx" "$secrets_dir" || return $?
        if res=$(_agsbx_singbox_flat_query "$cfg_flat" "/inbounds/${cfg_idx}/obfs/type"); then
          jtype="${res%%	*}"; jval="${res#*	}"
          [ "$jtype" = 'string' ] && eff_obfs_type=$(agsbx_json_unescape_str "$jval") || eff_obfs_type=''
        fi
        if [ "$eff_obfs_type" = 'salamander' ]; then
          res=$(_agsbx_singbox_flat_query "$cfg_flat" "/inbounds/${cfg_idx}/obfs/password") || return 3
          eff_obfs_pass=$(agsbx_json_unescape_str "${res#*	}") || return 3
          obfs_pass="$eff_obfs_pass"
        else
          obfs_pass=''
        fi
      else
        obfs_pass=$(agsbx_secrets_read_obfs_pass "${secrets_dir}/obfs_pass") || {
          agsbx_log_err "missing or invalid ${secrets_dir}/obfs_pass for shypt export (R3-16)"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        }
      fi

      if [ -n "$obfs_pass" ]; then
        q_obfs=$(agsbx_enc_uri_component "$obfs_pass") || return 1
        obfs_qs="&obfs=salamander&obfs-password=${q_obfs}"
      fi
      if [ -n "$hop_range" ]; then
        mport_qs="&mport=${hop_range//:/-}"
      fi
      q_uuid=$(agsbx_enc_uri_component "$uuid") || return 1
      q_sni=$(agsbx_enc_uri_component "$cert_sni") || return 1

      if agsbx_secrets_cert_is_trusted "$cert_mode"; then
        printf 'hysteria2://%s@%s:%s?security=tls&alpn=h3&sni=%s&insecure=0&allowInsecure=0%s%s#%s\n' \
          "$q_uuid" "$bracketed_host" "$port" "$q_sni" "$obfs_qs" "$mport_qs" "$q_name"
      else
        printf 'hysteria2://%s@%s:%s?pinSHA256=%s&alpn=h3&sni=%s&insecure=1&allowInsecure=1%s%s#%s\n' \
          "$q_uuid" "$bracketed_host" "$port" "$cert_hash" "$q_sni" "$obfs_qs" "$mport_qs" "$q_name"
      fi
      return 0
      ;;
    tupt)
      # R3-15: Validate every TUIC credential & TLS field independently before emitting URI
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || {
        agsbx_log_err "TUIC export failed: missing or invalid secrets/uuid (R3-15)"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      }
      tu_uuid="$uuid"
      tu_pass="$uuid"
      if [ -n "$cfg_file" ] && [ -f "$cfg_file" ] && [ ! -L "$cfg_file" ]; then
        cfg_flat=$(agsbx_json_flatten "$cfg_file") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        cfg_idx=$(_agsbx_singbox_find_inbound_idx "$cfg_flat" 'tuic5-sb') || {
          agsbx_log_err "TUIC export failed: tuic5-sb inbound absent in effective sing-box.json (R3-15)"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        }
        _agsbx_singbox_validate_tuic_inbound "$cfg_flat" "$cfg_idx" "$secrets_dir" || return $?
        res=$(_agsbx_singbox_flat_query "$cfg_flat" "/inbounds/${cfg_idx}/users/0/uuid") || return 3
        tu_uuid=$(agsbx_json_unescape_str "${res#*	}") || return 3
        res=$(_agsbx_singbox_flat_query "$cfg_flat" "/inbounds/${cfg_idx}/users/0/password") || return 3
        tu_pass=$(agsbx_json_unescape_str "${res#*	}") || return 3
      fi
      if ! agsbx_valid_uuid "$tu_uuid" || [ -z "$tu_pass" ]; then
        agsbx_log_err "TUIC export failed: invalid uuid or empty password (R3-15)"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      agsbx_secrets_load_active_cert "$certs_dir" SB_EXP_CERT "$certs_active_kv" || cert_rc=$?
      [ "$cert_rc" -eq 0 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      cert_sni=$(agsbx_kv_get SB_EXP_CERT 'sni') || return 3
      cert_hash=$(agsbx_kv_get SB_EXP_CERT 'sha256') || return 3
      [ -n "$cert_sni" ] && [ "${#cert_hash}" -eq 64 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

      q_uuid=$(agsbx_enc_uri_component "$tu_uuid") || return 1
      q_pass=$(agsbx_enc_uri_component "$tu_pass") || return 1
      q_sni=$(agsbx_enc_uri_component "$cert_sni") || return 1
      printf 'tuic://%s:%s@%s:%s?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=%s&insecure=0&allow_insecure=0&allowInsecure=0#%s\n' \
        "$q_uuid" "$q_pass" "$bracketed_host" "$port" "$q_sni" "$q_name"
      return 0
      ;;
    anpt)
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_secrets_load_active_cert "$certs_dir" SB_EXP_CERT "$certs_active_kv" || cert_rc=$?
      [ "$cert_rc" -eq 0 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      cert_sni=$(agsbx_kv_get SB_EXP_CERT 'sni') || return 3
      [ -n "$cert_sni" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      q_uuid=$(agsbx_enc_uri_component "$uuid") || return 1
      q_sni=$(agsbx_enc_uri_component "$cert_sni") || return 1
      printf 'anytls://%s@%s:%s?sni=%s&insecure=0&allowInsecure=0#%s\n' \
        "$q_uuid" "$bracketed_host" "$port" "$q_sni" "$q_name"
      return 0
      ;;
    arpt)
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_kv_load "${secrets_dir}/reality-singbox.kv" SB_EXP_RE 'reality_keypair' 1 || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      pub=$(agsbx_kv_get SB_EXP_RE 'public_key' 2>/dev/null) || pub=''
      sid=$(agsbx_kv_get SB_EXP_RE 'short_id' 2>/dev/null) || sid=''
      sni=$(agsbx_kv_get SB_EXP_RE 'sni' 2>/dev/null) || sni=''
      if ! agsbx_secrets_valid_reality_key "$pub" \
        || ! agsbx_secrets_valid_short_id "$sid" \
        || ! agsbx_valid_domain "$sni"; then
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      q_uuid=$(agsbx_enc_uri_component "$uuid") || return 1
      q_sni=$(agsbx_enc_uri_component "$sni") || return 1
      q_pbk=$(agsbx_enc_uri_component "$pub") || return 1
      q_sid=$(agsbx_enc_uri_component "$sid") || return 1
      printf 'anytls://%s@%s:%s?security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp&headerType=none#%s\n' \
        "$q_uuid" "$bracketed_host" "$port" "$q_sni" "$q_pbk" "$q_sid" "$q_name"
      return 0
      ;;
    sspt)
      agsbx_secrets_load_ss2022_kv "${secrets_dir}/ss2022.kv" SB_EXP_SS || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ss_method=$(agsbx_kv_get SB_EXP_SS 'method') || return 3
      ss_key=$(agsbx_kv_get SB_EXP_SS 'key') || return 3
      q_method=$(agsbx_enc_uri_component "$ss_method") || return 1
      q_key=$(agsbx_enc_uri_component "$ss_key") || return 1
      endpoint="ss://${q_method}:${q_key}@${bracketed_host}:${port}"
      _agsbx_singbox_secondary_share_link "$endpoint" "$node_name"
      return $?
      ;;
    vmpt)
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_secrets_load_transport_paths "$tpaths_kv" SB_EXP_TP || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      tpath=$(agsbx_kv_get SB_EXP_TP 'path.vm' 2>/dev/null) || tpath=''
      agsbx_secrets_valid_transport_path "$tpath" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      b64_vm=$(_agsbx_singbox_vmess_b64_payload "$node_name" "$host_addr" "$port" "$uuid" 'www.bing.com' "$tpath" '' '') || return 3
      printf 'vmess://%s\n' "$b64_vm"
      if [ -n "$cdnym" ] && agsbx_valid_domain "$cdnym"; then
        b64_vm=$(_agsbx_singbox_vmess_b64_payload "${node_name}-cdn" 'icook.hk' "$port" "$uuid" "$cdnym" "$tpath" '' '') || return 3
        printf 'vmess://%s\n' "$b64_vm"
      fi
      if [ "$argo_target" = 'vmpt' ] && [ -n "$argo_dom" ] && agsbx_valid_domain "$argo_dom"; then
        b64_vm=$(_agsbx_singbox_vmess_b64_payload "${node_name}-argo-443" 'icook.hk' '443' "$uuid" "$argo_dom" "$tpath" 'tls' "$argo_dom") || return 3
        printf 'vmess://%s\n' "$b64_vm"
        b64_vm=$(_agsbx_singbox_vmess_b64_payload "${node_name}-argo-80" 'icook.hk' '80' "$uuid" "$argo_dom" "$tpath" '' '') || return 3
        printf 'vmess://%s\n' "$b64_vm"
      fi
      return 0
      ;;
    sopt)
      agsbx_secrets_load_socks_kv "${secrets_dir}/socks.kv" SB_EXP_SOCKS || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      socks_user=$(agsbx_kv_get SB_EXP_SOCKS 'username') || return 3
      socks_pass=$(agsbx_kv_get SB_EXP_SOCKS 'password') || return 3
      q_user=$(agsbx_enc_uri_component "$socks_user") || return 1
      q_pass=$(agsbx_enc_uri_component "$socks_pass") || return 1
      endpoint="socks5://${q_user}:${q_pass}@${bracketed_host}:${port}"
      _agsbx_singbox_secondary_share_link "$endpoint" "$node_name"
      return $?
      ;;
    *)
      agsbx_log_err "unsupported sing-box export protocol: ${proto_id}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

# --- 6. Hook 5: inventory ---
agsbx_core_singbox_inventory() {
  cat <<'EOF_SB_INV'
bin/sing-box	file	0700
config/sing-box.json	file	0600
secrets/obfs_pass	file	0600
secrets/ss2022.kv	file	0600
secrets/socks.kv	file	0600
secrets/reality-singbox.kv	file	0600
state/transport-paths.kv	file	0600
logs/singbox.log	file	0600
run/pids/singbox.pid	file	0600
unit:agsbx-singbox.service	unit	0644
EOF_SB_INV
}

# Self-register all 5 required hooks into L3 core_registry on module load
agsbx_core_register_hooks 'singbox' \
  'agsbx_core_singbox_render' \
  'agsbx_core_singbox_validate' \
  'agsbx_core_singbox_health' \
  'agsbx_core_singbox_export' \
  'agsbx_core_singbox_inventory'

# Airgosbx dev2 — L4B Xray Core Provider (P3/S3.1: full 10 Xray protocols + auto vmpt/sopt)
# Registers all 5 fail-closed hooks (render, validate, health, export, inventory).
# Enforces R3-17 REALITY pairing, R3-18 strict XDRIVE parent-dir checks, version/capability gates
# (26.3.27 PQ ENC, 26.7.28 XDNS/XICMP, CAP_NET_RAW, offline XDRIVE probe), and zero cross-core calls.

[ -n "${_AGSBX_MOD_CORES_XRAY_LOADED:-}" ] && return 0
_AGSBX_MOD_CORES_XRAY_LOADED=1

AGSBX_XRAY_MIN_VERSION='26.3.27'
AGSBX_XRAY_SPECIAL_MIN_VERSION='26.7.28'

# --- 1. Helpers: IP Settings, Binary Version, Capabilities, R3-18 XDRIVE & Special Clients ---

_agsbx_xray_resolve_ip_settings() {
  local ipv_act ipv_val has_v6 listen_addr='::' strat='UseIP'

  ipv_act=$(agsbx_kv_get SPEC 'ipv.action' 2>/dev/null) || ipv_act='keep'
  ipv_val=$(agsbx_kv_get SPEC 'ipv.value' 2>/dev/null) || ipv_val=''
  if [ "$ipv_act" = 'keep' ] && [ -z "$ipv_val" ]; then
    ipv_val=$(agsbx_kv_get SPEC 'ipv.effective_mode' 2>/dev/null) || ipv_val=''
  fi
  has_v6=$(agsbx_kv_get HOST 'host.has_ipv6' 2>/dev/null) || has_v6='yes'

  if [ "$ipv_act" = 'apply' ] || [ -n "$ipv_val" ]; then
    case "$ipv_val" in
      4)     listen_addr='0.0.0.0'; strat='ForceIPv4' ;;
      6)     listen_addr='::';      strat='ForceIPv6' ;;
      '4;6') listen_addr='::';      strat='ForceIPv4v6' ;;
      '6;4') listen_addr='::';      strat='ForceIPv6v4' ;;
    esac
  elif [ "$has_v6" = 'no' ]; then
    listen_addr='0.0.0.0'
  fi

  printf '%s %s\n' "$listen_addr" "$strat"
  return 0
}

# Parse version string from `xray version` output (prints e.g. 26.7.28)
agsbx_core_xray_binary_version() {
  local xray_bin="${1:-${AGSBX_DIR_BIN:-}/xray}"
  local out ver

  if [ -z "$xray_bin" ] || [ ! -x "$xray_bin" ] || [ -L "$xray_bin" ]; then
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  out=$(agsbx_http_run_clean_env "$xray_bin" version 2>/dev/null) || return 1
  ver=$(printf '%s\n' "$out" | LC_ALL=C awk '/^Xray[ \t]+/ { print $2; exit }')
  ver="${ver#v}"
  if agsbx_semver_valid "$ver"; then
    printf '%s\n' "$ver"
    return 0
  fi
  return 1
}

# Offline XDRIVE capability probe (`xray run -test -c stdin:` with empty confdir; never guesses by date)
agsbx_core_xray_supports_xdrive() {
  local xray_bin="${1:-${AGSBX_DIR_BIN:-}/xray}"
  if [ -z "$xray_bin" ] || [ ! -x "$xray_bin" ] || [ -L "$xray_bin" ]; then
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  if agsbx_http_run_clean_env "$xray_bin" run -test -c stdin: >/dev/null 2>&1 <<'EOF_XDRIVE_PROBE'; then
{
  "log": {"loglevel": "none"},
  "inbounds": [{
    "listen": "127.0.0.1", "port": 1, "protocol": "vless",
    "settings": {"clients": [{"id": "00000000-0000-4000-8000-000000000001"}], "decryption": "none"},
    "streamSettings": {"network": "xdrive", "xdriveSettings": {"service": "local", "remoteFolder": "/agsbx-xdrive-capability-probe"}}
  }],
  "outbounds": [{"protocol": "freedom"}]
}
EOF_XDRIVE_PROBE
    return 0
  fi
  agsbx_log_err "Xray binary does not support XDRIVE (offline capability probe failed)"
  return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
}

# Check CAP_NET_RAW (bit 13 = 0x2000 = 8192) in /proc/self/status for XICMP (does not mutate host ping)
agsbx_core_xray_require_xicmp_cap() {
  local status_file="${AGSBX_PROC_SELF_STATUS:-/proc/self/status}"
  local key cap rest len off tail8
  local re_hex='^[0-9A-Fa-f]{8,16}$'

  if [ ! -r "$status_file" ]; then
    agsbx_log_err "cannot verify CAP_NET_RAW for XICMP: ${status_file} unreadable"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  while IFS=$' \t' read -r key cap rest; do
    if [ "$key" = 'CapEff:' ]; then
      cap=$(printf '%s' "$cap" | LC_ALL=C tr -d ' \t\r\n')
      if [[ "$cap" =~ $re_hex ]]; then
        len="${#cap}"
        off=$(( len - 8 ))
        tail8="${cap:$off:8}"
        if [ $(( 16#$tail8 & 8192 )) -ne 0 ]; then
          return 0
        fi
      fi
      break
    fi
  done < "$status_file"

  agsbx_log_err "XICMP requires CAP_NET_RAW capability in current runtime environment"
  return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
}

# Verify private regular non-symlink file owned by current UID with strict 0400/0600 mode and size cap
agsbx_core_xray_check_xdrive_private_file() {
  local target="${1:-}"
  local max_bytes="${2:-16384}"
  local stat_out uid perm cur_uid size
  local re_pos='^[1-9][0-9]*$'

  [ -n "$target" ] && agsbx_fs_is_safe_abs_path "$target" || return 3
  [ -f "$target" ] && [ ! -L "$target" ] && [ -r "$target" ] || return 3

  stat_out=$(agsbx_fs_stat_uid_mode "$target") || return 3
  uid="${stat_out%% *}"
  perm="${stat_out##* }"
  cur_uid=$(id -u 2>/dev/null) || return 3
  [ "$uid" = "$cur_uid" ] || return 3
  case "$perm" in
    400|0400|600|0600) ;;
    *) return 3 ;;
  esac

  size=$(LC_ALL=C wc -c < "$target" 2>/dev/null | LC_ALL=C tr -d ' \t\r\n') || return 3
  if [[ "$size" =~ $re_pos ]] && [ "$size" -le "$max_bytes" ]; then
    return 0
  fi
  return 3
}

# Strict R3-18 XDRIVE local folder verification:
# - Safe absolute path, <=2048 chars, not in forbidden system/agsbx/PrivateTmp/ProtectSystem zones.
# - Walks existing ancestors via agsbx_fs_deepest_existing_parent (rejects any symlink or non-dir).
# - Forbids deepest existing parent from degrading to `/` itself (blocks creating top-level /foo).
# - Resolves canonical physical path via `cd -P && pwd -P` and re-verifies forbidden zones on real path.
agsbx_core_xray_check_xdrive_local_dir() {
  local raw="${1:-}"
  local norm deepest real_deepest suffix real_path

  if ! agsbx_fs_is_safe_abs_path "$raw" || [ "${#raw}" -gt 2048 ]; then
    agsbx_log_err "invalid XDRIVE local directory path: ${raw:-<empty>} (R3-18)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  norm="$raw"
  while [ "${#norm}" -gt 1 ] && [ "${norm%/}" != "$norm" ]; do
    norm="${norm%/}"
  done
  if [ "$norm" = '/' ] || _agsbx_spec_is_forbidden_xdrive_dir "$norm"; then
    agsbx_log_err "XDRIVE local path falls in forbidden system or Airgosbx directory: ${norm} (R3-18)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ -L "$norm" ] || { [ -e "$norm" ] && [ ! -d "$norm" ]; }; then
    agsbx_log_err "XDRIVE local path exists as symlink or non-directory: ${norm} (R3-18)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  deepest=$(agsbx_fs_deepest_existing_parent "$norm") || {
    agsbx_log_err "XDRIVE local path has symlink or non-directory ancestor: ${norm} (R3-18)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  if [ -z "$deepest" ] || [ "$deepest" = '/' ]; then
    agsbx_log_err "XDRIVE local path deepest existing parent cannot be '/': ${norm} (R3-18)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  real_deepest=$(cd -P -- "$deepest" 2>/dev/null && pwd -P) || {
    agsbx_log_err "cannot resolve physical parent directory for XDRIVE path: ${deepest} (R3-18)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  while [ "${#real_deepest}" -gt 1 ] && [ "${real_deepest%/}" != "$real_deepest" ]; do
    real_deepest="${real_deepest%/}"
  done
  if [ "$real_deepest" = '/' ]; then
    agsbx_log_err "XDRIVE local path physical parent resolved to '/': ${norm} (R3-18)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "$norm" = "$deepest" ]; then
    real_path="$real_deepest"
  else
    suffix="${norm#"$deepest"}"
    real_path="${real_deepest}${suffix}"
  fi

  if _agsbx_spec_is_forbidden_xdrive_dir "$real_path"; then
    agsbx_log_err "XDRIVE local physical path resolves into forbidden directory: ${real_path} (R3-18)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# Read and strictly validate 3-line Google Drive OAuth file (ClientID, ClientSecret, RefreshToken)
agsbx_core_xray_read_xdrive_auth() {
  local authfile="${1:-}"
  local out_ns="${2:-XRAY_XDRIVE_AUTH}"
  local bad_cnt cid='' csec='' rtok='' extra='' val

  agsbx_kv_clear "$out_ns" || return 3
  if ! agsbx_core_xray_check_xdrive_private_file "$authfile" 16384; then
    agsbx_log_err "XDRIVE authfile must be regular non-symlink, owned by current user, mode 400/600, <=16KiB"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  bad_cnt=$(LC_ALL=C tr -d '\012\040-\176' < "$authfile" | LC_ALL=C wc -c | LC_ALL=C tr -d ' \t\r\n') || return 3
  if [ "$bad_cnt" != '0' ]; then
    agsbx_log_err "XDRIVE authfile must contain strictly printable ASCII text with LF newlines"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if ! {
    IFS= read -r cid && IFS= read -r csec \
      && { IFS= read -r rtok || [ -n "$rtok" ]; } \
      && ! { IFS= read -r extra || [ -n "$extra" ]; }
  } < "$authfile"; then
    agsbx_log_err "XDRIVE authfile must have exactly 3 lines (ClientID, ClientSecret, RefreshToken)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  for val in "$cid" "$csec" "$rtok"; do
    if [ -z "$val" ] || [ "${#val}" -gt 4096 ]; then
      agsbx_log_err "XDRIVE authfile credentials must be non-empty and <=4096 chars"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    case "$val" in
      *[[:space:]]*)
        agsbx_log_err "XDRIVE authfile credentials must not contain whitespace"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        ;;
    esac
  done

  agsbx_kv_set "$out_ns" 'client_id' "$cid" || return 1
  agsbx_kv_set "$out_ns" 'client_secret' "$csec" || return 1
  agsbx_kv_set "$out_ns" 'refresh_token' "$rtok" || return 1
  return 0
}

_agsbx_xray_render_xdrive_settings_json() {
  local svc="${1:-}"
  local folder="${2:-}"
  local cid="${3:-}"
  local csec="${4:-}"
  local rtok="${5:-}"
  local e_svc e_folder e_cid e_csec e_rtok

  e_svc=$(agsbx_json_escape_str "$svc") || return 1
  e_folder=$(agsbx_json_escape_str "$folder") || return 1
  if [ "$svc" = 'Google Drive' ]; then
    e_cid=$(agsbx_json_escape_str "$cid") || return 1
    e_csec=$(agsbx_json_escape_str "$csec") || return 1
    e_rtok=$(agsbx_json_escape_str "$rtok") || return 1
    printf '{"service":"%s","remoteFolder":"%s","secrets":["%s","%s","%s"]}\n' \
      "$e_svc" "$e_folder" "$e_cid" "$e_csec" "$e_rtok"
  else
    printf '{"service":"%s","remoteFolder":"%s"}\n' "$e_svc" "$e_folder"
  fi
  return 0
}

# Render and offline-validate export/xdrive-client.json (mode 0600, uses enkey only, never dekey)
agsbx_core_xray_render_xdrive_client() {
  local dest_json="${1:-}"
  local uuid="${2:-}"
  local enkey="${3:-}"
  local client_settings_json="${4:-}"
  local xray_bin="${5:-}"
  local e_uuid e_enkey test_err_file

  [ -n "$dest_json" ] && [ -n "$uuid" ] && [ -n "$enkey" ] && [ -n "$client_settings_json" ] || return 3
  case "$enkey" in
    mlkem768x25519plus.*) ;;
    *)
      agsbx_log_err "XDRIVE client requires mlkem768x25519plus VLESS Encryption public key"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
  esac
  e_uuid=$(agsbx_json_escape_str "$uuid") || return 1
  e_enkey=$(agsbx_json_escape_str "$enkey") || return 1

  {
    printf '{\n'
    printf '  "log": {"loglevel": "none"},\n'
    printf '  "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"auth": "noauth", "udp": true}}],\n'
    printf '  "outbounds": [{\n'
    printf '    "tag": "xdrive",\n'
    printf '    "protocol": "vless",\n'
    printf '    "settings": {"address": "127.0.0.1", "port": 1, "id": "%s", "encryption": "%s"},\n' "$e_uuid" "$e_enkey"
    printf '    "streamSettings": {"network": "xdrive", "security": "none", "xdriveSettings": %s},\n' "$client_settings_json"
    printf '    "mux": {"enabled": true, "concurrency": 8}\n'
    printf '  }]\n'
    printf '}\n'
  } | agsbx_fs_atomic_write_file "$dest_json" 0600 || return 1

  if ! agsbx_json_flatten "$dest_json" >/dev/null; then
    agsbx_fs_safe_remove_file "$dest_json" || true
    agsbx_log_err "rendered xdrive-client.json failed JSON structural check"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ -n "$xray_bin" ] && [ -x "$xray_bin" ] && [ ! -L "$xray_bin" ]; then
    test_err_file=$(mktemp "${TMPDIR:-/tmp}/.agsbx-xdrive-test.XXXXXX") || return 1
    chmod 0600 -- "$test_err_file" || { rm -f -- "$test_err_file"; return 1; }
    if ! agsbx_http_run_clean_env "$xray_bin" run -test -c "$dest_json" >/dev/null 2>"$test_err_file"; then
      rm -f -- "$test_err_file"
      agsbx_fs_safe_remove_file "$dest_json" || true
      agsbx_log_err "Xray failed validating xdrive-client.json; raw stderr redacted"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    rm -f -- "$test_err_file"
  fi
  return 0
}

# Split validated host:port or [ipv6]:port into "<host>\t<port>"
_agsbx_xray_split_host_port() {
  local spec="${1:-}"
  local host port
  case "$spec" in
    \[*\]:*)
      host="${spec#\[}"
      host="${host%%\]:*}"
      port="${spec##*\]:}"
      agsbx_valid_ipv6 "$host" && agsbx_valid_port "$port" || return 1
      ;;
    *:*)
      host="${spec%:*}"
      port="${spec##*:}"
      case "$host" in *:*) return 1 ;; esac
      { agsbx_valid_ipv4 "$host" || agsbx_valid_domain "$host"; } && agsbx_valid_port "$port" || return 1
      ;;
    *)
      return 1
      ;;
  esac
  printf '%s\t%s\n' "$host" "$port"
  return 0
}

# Render client JSON for xdns or xicmp to stdout (pure read-only from secrets_dir + params)
# Args: $1=kind(xdns|xicmp), $2=host_addr, $3=secrets_dir, $4=xdns_domain(for xdns), $5=xdns_resolver(for xdns)
agsbx_core_xray_render_special_client() {
  local kind="${1:-}"
  local host_addr="${2:-}"
  local secrets_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local xdns_dom="${4:-}"
  local xdns_res="${5:-8.8.8.8:53}"
  local uuid enkey address port=1 mtu=1350 mask hp e_addr e_uuid e_enkey e_dom e_res

  case "$kind" in xdns|xicmp) ;; *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;; esac
  uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_secrets_load_vlessenc_kv "${secrets_dir}/vlessenc-xray.kv" XRAY_SP_VE || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  enkey=$(agsbx_kv_get XRAY_SP_VE 'encryption') || return 3
  case "$enkey" in
    mlkem768x25519plus.*) ;;
    *) return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}" ;;
  esac

  if [ "$kind" = 'xdns' ]; then
    if ! agsbx_valid_domain "$xdns_dom" || [ "${#xdns_dom}" -gt 100 ]; then
      agsbx_log_err "invalid xdns domain for client JSON: ${xdns_dom:-<empty>}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    xdns_dom=$(agsbx_normalize_domain "$xdns_dom")
    [ -n "$xdns_res" ] || xdns_res='8.8.8.8:53'
    hp=$(_agsbx_xray_split_host_port "$xdns_res") || {
      agsbx_log_err "invalid xdns resolver for client JSON: ${xdns_res}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    }
    address="${hp%%	*}"
    port="${hp#*	}"
    mtu=80
    e_dom=$(agsbx_json_escape_str "$xdns_dom") || return 1
    e_res=$(agsbx_json_escape_str "$xdns_res") || return 1
    mask="{\"type\":\"xdns\",\"settings\":{\"resolvers\":[\"${e_dom}:txt+udp://${e_res}\"]}}"
  else
    if ! agsbx_valid_ip "$host_addr"; then
      agsbx_log_err "XICMP client JSON requires a valid server IP address (got: ${host_addr:-<empty>})"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    address="$host_addr"
    port=1
    mtu=1350
    mask='{"type":"xicmp","settings":{"dgram":false}}'
  fi

  e_addr=$(agsbx_json_escape_str "$address") || return 1
  e_uuid=$(agsbx_json_escape_str "$uuid") || return 1
  e_enkey=$(agsbx_json_escape_str "$enkey") || return 1

  printf '{\n'
  printf '  "log": {"loglevel": "warning"},\n'
  printf '  "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"auth": "noauth", "udp": true}}],\n'
  printf '  "outbounds": [{\n'
  printf '    "tag": "%s",\n' "$kind"
  printf '    "protocol": "vless",\n'
  printf '    "settings": {"address": "%s", "port": %s, "id": "%s", "encryption": "%s"},\n' "$e_addr" "$port" "$e_uuid" "$e_enkey"
  printf '    "streamSettings": {\n'
  printf '      "network": "kcp", "security": "none",\n'
  printf '      "kcpSettings": {"mtu": %s, "tti": 50, "uplinkCapacity": 5, "downlinkCapacity": 20, "congestion": true},\n' "$mtu"
  printf '      "finalmask": {"udp": [%s]}\n' "$mask"
  printf '    }\n'
  printf '  }]\n'
  printf '}\n'
  return 0
}

# Load optional per-protocol staged/live xray-profiles/<proto>.kv into XRAY_PROF_TMP.
# Fails closed if profile is required by SPEC (extra=yes or fm!=none) yet missing/corrupt.
_agsbx_xray_load_render_profile() {
  local proto_id="${1:-}"
  local secrets_dir="${2:-}"
  local prefix prof_file rc=0 need_prof='no' xhycc xhyup xhydown

  _XRAY_PROF_SRV_EXTRA=''
  _XRAY_PROF_SRV_FM=''
  _XRAY_PROF_CMODE='auto'

  prefix=$(agsbx_proto_field "$proto_id" xray_prefix 2>/dev/null) || prefix=''
  [ -n "$prefix" ] || return 0
  prof_file="${secrets_dir}/xray-profiles/${proto_id}.kv"

  if [ "$(agsbx_kv_get SPEC "xray.extra.${prefix}" 2>/dev/null)" = 'yes' ]; then
    need_prof='yes'
  fi
  if [ "$(agsbx_kv_get SPEC "xray.fm.${prefix}" 2>/dev/null || printf 'none')" != 'none' ]; then
    need_prof='yes'
  fi
  if [ "$proto_id" = 'xhypt' ]; then
    xhycc=$(agsbx_kv_get SPEC 'xray.xhycc' 2>/dev/null) || xhycc='auto'
    xhyup=$(agsbx_kv_get SPEC 'xray.xhyup' 2>/dev/null) || xhyup='0'
    xhydown=$(agsbx_kv_get SPEC 'xray.xhydown' 2>/dev/null) || xhydown='0'
    if [ "$xhycc" != 'auto' ] || [ "$xhyup" != '0' ] || [ "$xhydown" != '0' ] || agsbx_kv_has SPEC 'hop.xhypt.range'; then
      need_prof='yes'
    fi
  fi

  if [ -e "$prof_file" ] || [ -L "$prof_file" ]; then
    agsbx_secrets_load_xray_profile_kv "$prof_file" "$proto_id" XRAY_PROF_TMP || rc=$?
    if [ "$rc" -ne 0 ]; then
      agsbx_log_err "invalid Xray profile file for ${proto_id}: ${prof_file}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    _XRAY_PROF_SRV_EXTRA=$(agsbx_kv_get_b64 XRAY_PROF_TMP 'server_extra_json_b64' 2>/dev/null) || _XRAY_PROF_SRV_EXTRA=''
    _XRAY_PROF_SRV_FM=$(agsbx_kv_get_b64 XRAY_PROF_TMP 'server_fm_json_b64' 2>/dev/null) || _XRAY_PROF_SRV_FM=''
    _XRAY_PROF_CMODE=$(agsbx_kv_get XRAY_PROF_TMP 'client_mode' 2>/dev/null) || _XRAY_PROF_CMODE='auto'
  elif [ "$need_prof" = 'yes' ]; then
    agsbx_log_err "missing required Xray profile file for ${proto_id}: ${prof_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# --- 2. Hook 1: render ---
# Args:
#   $1=dest_json, $2=secrets_dir(opt), $3=listen_override(opt), $4=strategy_override(opt),
#   $5=xray_bin(opt for R3-17/XDRIVE), $6=tpaths_kv(opt), $7=certs_dir(opt),
#   $8=certs_active_kv(opt), $9=xdrive_client_out(opt), $10=sec_state_dir(opt), $11=warp_kv(opt)
agsbx_core_xray_render() {
  local IFS=$' \t\n'
  local dest_json="${1:-}"
  local secrets_dir="${2:-${AGSBX_DIR_SECRETS:-}}"
  local listen_addr="${3:-}"
  local domain_strategy="${4:-}"
  local xray_bin="${5:-}"
  local tpaths_kv="${6:-${AGSBX_FILE_STATE_PATHS:-}}"
  local certs_dir="${7:-${AGSBX_DIR_CERTS:-}}"
  local certs_active_kv="${8:-}"
  local xdrive_client_out="${9:-}"
  local sec_state_dir="${10:-${AGSBX_DIR_SECONDARY:-}}"
  local warp_kv="${11:-${secrets_dir}/warp.kv}"

  local selected p resolved xray_protos='' unsupported=''
  local need_uuid='no' need_reality='no' need_vlessenc='no' need_socks='no'
  local need_tpaths='no' need_tls='no' has_sopt='no' has_xdrive='no' has_xicmp='no'
  local uuid='' priv='' pub='' sid='' sni='' spec_reym='' dekey='' enkey=''
  local socks_user='' socks_pass='' tls_cert='' tls_key=''
  local ip_pair re_rc=0 cert_rc=0
  local e_listen e_uuid e_dekey e_sni e_priv e_sid e_strat e_cert e_key e_suser e_spass
  local inbounds_json='' first_ib=1 ib='' port='' tpath='' e_tpath=''
  local extra_frag='' fm_frag='' xdns_dom='' e_xdns_dom=''
  local xdrv_svc='' xdrv_dir='' xdrv_cdir='' xdrv_auth='' xdrv_cid='' xdrv_csec='' xdrv_rtok=''
  local xdrv_srv_json='' xdrv_cli_json=''
  local landing_private_ips='"10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"'

  [ -n "$dest_json" ] && [ -n "$secrets_dir" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if ! agsbx_fs_is_safe_abs_path "$dest_json" || [ -L "$dest_json" ] || [ -d "$dest_json" ]; then
    agsbx_log_err "unsafe xray config output path: ${dest_json}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  selected=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || selected=''
  for p in $selected; do
    resolved=$(agsbx_proto_resolve_core "$p" "$selected") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    [ "$resolved" = 'xray' ] || continue
    case "$p" in
      vlpt)
        need_uuid='yes'; need_reality='yes'; need_vlessenc='yes'
        ;;
      xhpt)
        need_uuid='yes'; need_reality='yes'; need_vlessenc='yes'; need_tpaths='yes'
        ;;
      xhypt)
        need_uuid='yes'; need_tls='yes'
        ;;
      vxpt|vwpt|xvargopt)
        need_uuid='yes'; need_vlessenc='yes'; need_tpaths='yes'
        ;;
      xvcdnpt)
        need_uuid='yes'; need_vlessenc='yes'; need_tpaths='yes'; need_tls='yes'
        ;;
      xdns)
        need_uuid='yes'; need_vlessenc='yes'
        ;;
      xicmp)
        need_uuid='yes'; need_vlessenc='yes'; has_xicmp='yes'
        ;;
      xdrive)
        need_uuid='yes'; need_vlessenc='yes'; has_xdrive='yes'
        ;;
      vmpt)
        need_uuid='yes'; need_tpaths='yes'
        ;;
      sopt)
        need_socks='yes'; has_sopt='yes'
        ;;
      *)
        unsupported="${unsupported}${unsupported:+ }${p}"
        ;;
    esac
    xray_protos="${xray_protos}${xray_protos:+ }${p}"
  done

  if [ -n "$unsupported" ]; then
    agsbx_log_err "unsupported xray protocol(s): ${unsupported}"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  local sub_en='no' sub_tls_core='' need_sub_proxy='no' sub_port='' sub_be_port='' sub_guard='' e_sub_guard=''
  sub_en=$(agsbx_kv_get SPEC 'sub.enabled' 2>/dev/null) || sub_en='no'
  if [ "$sub_en" = 'yes' ]; then
    sub_tls_core=$(agsbx_core_sub_tls_provider "$(agsbx_kv_get SPEC 'cores' 2>/dev/null)") || sub_tls_core=''
    if [ "$sub_tls_core" = 'xray' ]; then
      need_sub_proxy='yes'
      need_tls='yes'
    fi
  fi

  if [ -z "$xray_protos" ] && [ "$need_sub_proxy" != 'yes' ]; then
    agsbx_log_err "no enabled xray protocols in SPEC to render"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Pre-render capability & credential checks
  if [ "$has_xicmp" = 'yes' ]; then
    agsbx_core_xray_require_xicmp_cap || return $?
  fi

  if [ "$need_uuid" = 'yes' ]; then
    uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || {
      agsbx_log_err "missing or invalid UUID in ${secrets_dir}/uuid"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    }
  fi

  if [ "$need_reality" = 'yes' ]; then
    agsbx_secrets_load_reality_kv "${secrets_dir}/reality-xray.kv" "$xray_bin" XRAY_RENDER_RE || re_rc=$?
    if [ "$re_rc" -ne 0 ]; then
      if [ "$re_rc" -eq "${AGSBX_EXIT_PLATFORM_ERR:-6}" ]; then
        return "$re_rc"
      fi
      agsbx_log_err "missing, corrupted, or unpaired ${secrets_dir}/reality-xray.kv (R3-17)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    priv=$(agsbx_kv_get XRAY_RENDER_RE 'private_key' 2>/dev/null) || priv=''
    pub=$(agsbx_kv_get XRAY_RENDER_RE 'public_key' 2>/dev/null) || pub=''
    sid=$(agsbx_kv_get XRAY_RENDER_RE 'short_id' 2>/dev/null) || sid=''
    sni=$(agsbx_kv_get XRAY_RENDER_RE 'sni' 2>/dev/null) || sni=''
    spec_reym=$(agsbx_kv_get SPEC 'common.reym' 2>/dev/null) || spec_reym=''
    [ -z "$spec_reym" ] || sni="$spec_reym"
    if ! agsbx_secrets_valid_reality_key "$priv" \
      || ! agsbx_secrets_valid_reality_key "$pub" \
      || ! agsbx_secrets_valid_short_id "$sid" \
      || ! agsbx_valid_domain "$sni"; then
      agsbx_log_err "incomplete or invalid REALITY parameters for Xray render"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi

  if [ "$need_vlessenc" = 'yes' ]; then
    if ! agsbx_secrets_load_vlessenc_kv "${secrets_dir}/vlessenc-xray.kv" XRAY_RENDER_VE; then
      agsbx_log_err "missing or invalid ${secrets_dir}/vlessenc-xray.kv"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    dekey=$(agsbx_kv_get XRAY_RENDER_VE 'decryption') || return 3
    enkey=$(agsbx_kv_get XRAY_RENDER_VE 'encryption') || return 3
    if ! agsbx_secrets_valid_vlessenc_pair "$dekey" "$enkey"; then
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi

  if [ "$need_socks" = 'yes' ]; then
    if ! agsbx_secrets_load_socks_kv "${secrets_dir}/socks.kv" XRAY_RENDER_SOCKS; then
      agsbx_log_err "missing or invalid ${secrets_dir}/socks.kv"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    socks_user=$(agsbx_kv_get XRAY_RENDER_SOCKS 'username') || return 3
    socks_pass=$(agsbx_kv_get XRAY_RENDER_SOCKS 'password') || return 3
  fi

  if [ "$need_tpaths" = 'yes' ]; then
    if ! agsbx_secrets_load_transport_paths "$tpaths_kv" XRAY_RENDER_TP; then
      agsbx_log_err "missing or invalid transport paths state: ${tpaths_kv:-<empty>}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi

  if [ "$need_tls" = 'yes' ]; then
    agsbx_secrets_load_active_cert "$certs_dir" XRAY_RENDER_CERT "$certs_active_kv" || cert_rc=$?
    if [ "$cert_rc" -ne 0 ]; then
      agsbx_log_err "missing or invalid shared TLS certificate generation for Xray (rc=${cert_rc})"
      if [ "$cert_rc" -eq "${AGSBX_EXIT_PLATFORM_ERR:-6}" ]; then
        return 6
      fi
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    tls_cert=$(agsbx_kv_get XRAY_RENDER_CERT 'cert_path') || return 3
    tls_key=$(agsbx_kv_get XRAY_RENDER_CERT 'key_path') || return 3
  fi

  if [ -z "$listen_addr" ] || [ -z "$domain_strategy" ]; then
    ip_pair=$(_agsbx_xray_resolve_ip_settings)
    [ -n "$listen_addr" ] || listen_addr="${ip_pair%% *}"
    [ -n "$domain_strategy" ] || domain_strategy="${ip_pair#* }"
  fi

  e_listen=$(agsbx_json_escape_str "$listen_addr") || return 1
  e_uuid=$(agsbx_json_escape_str "$uuid") || return 1
  e_dekey=$(agsbx_json_escape_str "$dekey") || return 1
  e_sni=$(agsbx_json_escape_str "$sni") || return 1
  e_priv=$(agsbx_json_escape_str "$priv") || return 1
  e_sid=$(agsbx_json_escape_str "$sid") || return 1
  e_strat=$(agsbx_json_escape_str "$domain_strategy") || return 1
  e_cert=$(agsbx_json_escape_str "$tls_cert") || return 1
  e_key=$(agsbx_json_escape_str "$tls_key") || return 1
  e_suser=$(agsbx_json_escape_str "$socks_user") || return 1
  e_spass=$(agsbx_json_escape_str "$socks_pass") || return 1

  # Assemble each enabled Xray inbound
  for p in $xray_protos; do
    ib=''
    extra_frag=''
    fm_frag=''
    case "$p" in
      vlpt)
        port=$(agsbx_kv_get PLAN 'port.vlpt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for vlpt"; return 3; }
        _agsbx_xray_load_render_profile 'vlpt' "$secrets_dir" || return $?
        [ -z "$_XRAY_PROF_SRV_FM" ] || fm_frag=", \"finalmask\": ${_XRAY_PROF_SRV_FM}"
        ib=$(cat <<EOF_IB_VLPT
    {
      "tag": "reality-vision",
      "listen": "${e_listen}",
      "port": ${port},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${e_uuid}",
            "email": "agsbx-profile-vl-v2",
            "flow": "xtls-rprx-vision"
          }
        ],
        "decryption": "${e_dekey}"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "dest": "${e_sni}:443",
          "serverNames": ["${e_sni}"],
          "privateKey": "${e_priv}",
          "shortIds": ["${e_sid}"]
        }${fm_frag}
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    }
EOF_IB_VLPT
)
        ;;
      xhpt)
        port=$(agsbx_kv_get PLAN 'port.xhpt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for xhpt"; return 3; }
        tpath=$(agsbx_kv_get XRAY_RENDER_TP 'path.xh' 2>/dev/null) || tpath=''
        agsbx_secrets_valid_transport_path "$tpath" || { agsbx_log_err "missing transport path for xhpt"; return 3; }
        e_tpath=$(agsbx_json_escape_str "$tpath") || return 1
        _agsbx_xray_load_render_profile 'xhpt' "$secrets_dir" || return $?
        [ -z "$_XRAY_PROF_SRV_EXTRA" ] || extra_frag=", \"extra\": ${_XRAY_PROF_SRV_EXTRA}"
        [ -z "$_XRAY_PROF_SRV_FM" ] || fm_frag=", \"finalmask\": ${_XRAY_PROF_SRV_FM}"
        ib=$(cat <<EOF_IB_XHPT
    {
      "tag": "xhttp-reality",
      "listen": "${e_listen}",
      "port": ${port},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${e_uuid}",
            "email": "agsbx-profile-xh-v2",
            "flow": "xtls-rprx-vision"
          }
        ],
        "decryption": "${e_dekey}"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "reality",
        "realitySettings": {
          "dest": "${e_sni}:443",
          "serverNames": ["${e_sni}"],
          "privateKey": "${e_priv}",
          "shortIds": ["${e_sid}"]
        },
        "xhttpSettings": {
          "path": "${e_tpath}",
          "mode": "auto"${extra_frag}
        }${fm_frag}
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    }
EOF_IB_XHPT
)
        ;;
      xhypt)
        port=$(agsbx_kv_get PLAN 'port.xhypt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for xhypt"; return 3; }
        _agsbx_xray_load_render_profile 'xhypt' "$secrets_dir" || return $?
        [ -z "$_XRAY_PROF_SRV_FM" ] || fm_frag=", \"finalmask\": ${_XRAY_PROF_SRV_FM}"
        ib=$(cat <<EOF_IB_XHYPT
    {
      "tag": "hy2-xr",
      "listen": "${e_listen}",
      "port": ${port},
      "protocol": "hysteria",
      "settings": {
        "version": 2,
        "clients": [
          {
            "auth": "${e_uuid}",
            "email": "agsbx-profile-hy-v2"
          }
        ]
      },
      "streamSettings": {
        "network": "hysteria",
        "security": "tls",
        "tlsSettings": {
          "alpn": ["h3"],
          "certificates": [
            {
              "certificateFile": "${e_cert}",
              "keyFile": "${e_key}"
            }
          ]
        },
        "hysteriaSettings": {
          "version": 2
        }${fm_frag}
      }
    }
EOF_IB_XHYPT
)
        ;;
      vxpt)
        port=$(agsbx_kv_get PLAN 'port.vxpt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for vxpt"; return 3; }
        tpath=$(agsbx_kv_get XRAY_RENDER_TP 'path.vx' 2>/dev/null) || tpath=''
        agsbx_secrets_valid_transport_path "$tpath" || { agsbx_log_err "missing transport path for vxpt"; return 3; }
        e_tpath=$(agsbx_json_escape_str "$tpath") || return 1
        _agsbx_xray_load_render_profile 'vxpt' "$secrets_dir" || return $?
        [ -z "$_XRAY_PROF_SRV_EXTRA" ] || extra_frag=", \"extra\": ${_XRAY_PROF_SRV_EXTRA}"
        [ -z "$_XRAY_PROF_SRV_FM" ] || fm_frag=", \"finalmask\": ${_XRAY_PROF_SRV_FM}"
        ib=$(cat <<EOF_IB_VXPT
    {
      "tag": "vless-xhttp",
      "listen": "${e_listen}",
      "port": ${port},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${e_uuid}",
            "email": "agsbx-profile-vx-v2",
            "flow": "xtls-rprx-vision"
          }
        ],
        "decryption": "${e_dekey}"
      },
      "streamSettings": {
        "network": "xhttp",
        "xhttpSettings": {
          "path": "${e_tpath}",
          "mode": "auto"${extra_frag}
        }${fm_frag}
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    }
EOF_IB_VXPT
)
        ;;
      vwpt)
        port=$(agsbx_kv_get PLAN 'port.vwpt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for vwpt"; return 3; }
        tpath=$(agsbx_kv_get XRAY_RENDER_TP 'path.vw' 2>/dev/null) || tpath=''
        agsbx_secrets_valid_transport_path "$tpath" || { agsbx_log_err "missing transport path for vwpt"; return 3; }
        e_tpath=$(agsbx_json_escape_str "$tpath") || return 1
        _agsbx_xray_load_render_profile 'vwpt' "$secrets_dir" || return $?
        [ -z "$_XRAY_PROF_SRV_FM" ] || fm_frag=", \"finalmask\": ${_XRAY_PROF_SRV_FM}"
        ib=$(cat <<EOF_IB_VWPT
    {
      "tag": "vless-ws",
      "listen": "${e_listen}",
      "port": ${port},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${e_uuid}",
            "email": "agsbx-profile-vw-v2",
            "flow": "xtls-rprx-vision"
          }
        ],
        "decryption": "${e_dekey}"
      },
      "streamSettings": {
        "network": "ws",
        "wsSettings": {
          "path": "${e_tpath}"
        }${fm_frag}
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    }
EOF_IB_VWPT
)
        ;;
      xvcdnpt)
        port=$(agsbx_kv_get PLAN 'port.xvcdnpt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for xvcdnpt"; return 3; }
        tpath=$(agsbx_kv_get XRAY_RENDER_TP 'path.xvd' 2>/dev/null) || tpath=''
        agsbx_secrets_valid_transport_path "$tpath" || { agsbx_log_err "missing transport path for xvcdnpt"; return 3; }
        e_tpath=$(agsbx_json_escape_str "$tpath") || return 1
        _agsbx_xray_load_render_profile 'xvcdnpt' "$secrets_dir" || return $?
        [ -z "$_XRAY_PROF_SRV_EXTRA" ] || extra_frag=", \"extra\": ${_XRAY_PROF_SRV_EXTRA}"
        ib=$(cat <<EOF_IB_XVCDN
    {
      "tag": "vlessenc-xhttp-cdn",
      "listen": "${e_listen}",
      "port": ${port},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${e_uuid}",
            "email": "agsbx-profile-xvd-v2",
            "flow": "xtls-rprx-vision"
          }
        ],
        "decryption": "${e_dekey}"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "tls",
        "tlsSettings": {
          "alpn": ["h2", "http/1.1"],
          "certificates": [
            {
              "certificateFile": "${e_cert}",
              "keyFile": "${e_key}"
            }
          ]
        },
        "xhttpSettings": {
          "path": "${e_tpath}",
          "mode": "auto"${extra_frag}
        }
      }
    }
EOF_IB_XVCDN
)
        ;;
      xvargopt)
        port=$(agsbx_kv_get PLAN 'port.xvargopt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for xvargopt"; return 3; }
        tpath=$(agsbx_kv_get XRAY_RENDER_TP 'path.xva' 2>/dev/null) || tpath=''
        agsbx_secrets_valid_transport_path "$tpath" || { agsbx_log_err "missing transport path for xvargopt"; return 3; }
        e_tpath=$(agsbx_json_escape_str "$tpath") || return 1
        _agsbx_xray_load_render_profile 'xvargopt' "$secrets_dir" || return $?
        if [ -n "$_XRAY_PROF_SRV_EXTRA" ]; then
          extra_frag=", \"extra\": ${_XRAY_PROF_SRV_EXTRA}"
        else
          extra_frag=', "noSSEHeader": true'
        fi
        ib=$(cat <<EOF_IB_XVARGO
    {
      "tag": "vlessenc-xhttp-argo",
      "listen": "127.0.0.1",
      "port": ${port},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${e_uuid}",
            "email": "agsbx-profile-xva-v2",
            "flow": "xtls-rprx-vision"
          }
        ],
        "decryption": "${e_dekey}"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "none",
        "xhttpSettings": {
          "path": "${e_tpath}",
          "mode": "packet-up"${extra_frag}
        }
      }
    }
EOF_IB_XVARGO
)
        ;;
      xdns)
        port=$(agsbx_kv_get PLAN 'port.xdns' 2>/dev/null) || port='53'
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for xdns"; return 3; }
        xdns_dom=$(agsbx_kv_get SPEC 'xdns.domain' 2>/dev/null) || xdns_dom=''
        if ! agsbx_valid_domain "$xdns_dom" || [ "${#xdns_dom}" -gt 100 ]; then
          agsbx_log_err "missing or invalid xdns.domain in SPEC"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        fi
        e_xdns_dom=$(agsbx_json_escape_str "$xdns_dom") || return 1
        ib=$(cat <<EOF_IB_XDNS
    {
      "tag": "vless-kcp-xdns",
      "listen": "${e_listen}",
      "port": ${port},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${e_uuid}",
            "email": "agsbx-profile-xdns-v1"
          }
        ],
        "decryption": "${e_dekey}"
      },
      "streamSettings": {
        "network": "kcp",
        "kcpSettings": {
          "mtu": 80,
          "tti": 50,
          "uplinkCapacity": 5,
          "downlinkCapacity": 20,
          "congestion": true
        },
        "finalmask": {
          "udp": [
            {
              "type": "xdns",
              "settings": {
                "domains": ["${e_xdns_dom}:txt"]
              }
            }
          ]
        }
      }
    }
EOF_IB_XDNS
)
        ;;
      xicmp)
        # String "0" reserves an ephemeral loopback port in Xray PortList; XICMP uses raw ICMP socket (no public listener)
        ib=$(cat <<EOF_IB_XICMP
    {
      "tag": "vless-kcp-xicmp",
      "listen": "127.0.0.1",
      "port": "0",
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${e_uuid}",
            "email": "agsbx-profile-xicmp-v1"
          }
        ],
        "decryption": "${e_dekey}"
      },
      "streamSettings": {
        "network": "kcp",
        "kcpSettings": {
          "mtu": 1350,
          "tti": 50,
          "uplinkCapacity": 5,
          "downlinkCapacity": 20,
          "congestion": true
        },
        "finalmask": {
          "udp": [
            {
              "type": "xicmp",
              "settings": {}
            }
          ]
        }
      }
    }
EOF_IB_XICMP
)
        ;;
      xdrive)
        if [ -n "$xray_bin" ]; then
          agsbx_core_xray_supports_xdrive "$xray_bin" || return $?
        fi
        xdrv_svc=$(agsbx_kv_get SPEC 'xdrive.service' 2>/dev/null) || xdrv_svc='Google Drive'
        xdrv_dir=$(agsbx_kv_get SPEC 'xdrive.folder' 2>/dev/null) || xdrv_dir=''
        xdrv_cdir=$(agsbx_kv_get SPEC 'xdrive.client_folder' 2>/dev/null) || xdrv_cdir=''
        xdrv_cid=''; xdrv_csec=''; xdrv_rtok=''
        if [ "$xdrv_svc" = 'Google Drive' ]; then
          xdrv_auth=$(agsbx_kv_get SPEC 'xdrive.authfile' 2>/dev/null) || xdrv_auth=''
          agsbx_core_xray_read_xdrive_auth "$xdrv_auth" XRAY_RENDER_XD_AUTH || return $?
          xdrv_cid=$(agsbx_kv_get XRAY_RENDER_XD_AUTH 'client_id') || return 3
          xdrv_csec=$(agsbx_kv_get XRAY_RENDER_XD_AUTH 'client_secret') || return 3
          xdrv_rtok=$(agsbx_kv_get XRAY_RENDER_XD_AUTH 'refresh_token') || return 3
          xdrv_cdir="$xdrv_dir"
        elif [ "$xdrv_svc" = 'local' ]; then
          agsbx_core_xray_check_xdrive_local_dir "$xdrv_dir" || return $?
          [ -n "$xdrv_cdir" ] || xdrv_cdir="$xdrv_dir"
        else
          agsbx_log_err "unsupported XDRIVE service: ${xdrv_svc}"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        fi
        xdrv_srv_json=$(_agsbx_xray_render_xdrive_settings_json "$xdrv_svc" "$xdrv_dir" "$xdrv_cid" "$xdrv_csec" "$xdrv_rtok") || return 3
        xdrv_cli_json=$(_agsbx_xray_render_xdrive_settings_json "$xdrv_svc" "$xdrv_cdir" "$xdrv_cid" "$xdrv_csec" "$xdrv_rtok") || return 3
        if [ -n "$xdrive_client_out" ]; then
          agsbx_core_xray_render_xdrive_client "$xdrive_client_out" "$uuid" "$enkey" "$xdrv_cli_json" "$xray_bin" || return $?
        fi
        # Clear sensitive OAuth credentials from KV namespace right after serialization
        agsbx_kv_clear XRAY_RENDER_XD_AUTH || true
        ib=$(cat <<EOF_IB_XDRIVE
    {
      "tag": "vless-xdrive",
      "listen": "127.0.0.1",
      "port": 1,
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${e_uuid}",
            "email": "agsbx-profile-xdrive-v1"
          }
        ],
        "decryption": "${e_dekey}"
      },
      "streamSettings": {
        "network": "xdrive",
        "security": "none",
        "xdriveSettings": ${xdrv_srv_json}
      }
    }
EOF_IB_XDRIVE
)
        ;;
      vmpt)
        port=$(agsbx_kv_get PLAN 'port.vmpt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for vmpt"; return 3; }
        tpath=$(agsbx_kv_get XRAY_RENDER_TP 'path.vm' 2>/dev/null) || tpath=''
        agsbx_secrets_valid_transport_path "$tpath" || { agsbx_log_err "missing transport path for vmpt"; return 3; }
        e_tpath=$(agsbx_json_escape_str "$tpath") || return 1
        _agsbx_xray_load_render_profile 'vmpt' "$secrets_dir" || return $?
        [ -z "$_XRAY_PROF_SRV_FM" ] || fm_frag=", \"finalmask\": ${_XRAY_PROF_SRV_FM}"
        ib=$(cat <<EOF_IB_VMPT
    {
      "tag": "vmess-xr",
      "listen": "${e_listen}",
      "port": ${port},
      "protocol": "vmess",
      "settings": {
        "clients": [
          {
            "id": "${e_uuid}",
            "email": "agsbx-profile-vm-v2"
          }
        ]
      },
      "streamSettings": {
        "network": "ws",
        "security": "none",
        "wsSettings": {
          "path": "${e_tpath}"
        }${fm_frag}
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    }
EOF_IB_VMPT
)
        ;;
      sopt)
        port=$(agsbx_kv_get PLAN 'port.sopt' 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "invalid planned port for sopt"; return 3; }
        ib=$(cat <<EOF_IB_SOPT
    {
      "tag": "socks5-xr",
      "listen": "${e_listen}",
      "port": ${port},
      "protocol": "socks",
      "settings": {
        "auth": "password",
        "accounts": [
          {
            "user": "${e_suser}",
            "pass": "${e_spass}"
          }
        ],
        "udp": true
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    }
EOF_IB_SOPT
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

  # P5/S5.1: Subscription HTTPS TLS fallback proxy inbound on Xray
  if [ "$need_sub_proxy" = 'yes' ]; then
    sub_port=$(agsbx_kv_get PLAN 'port.sub_proxy' 2>/dev/null) || sub_port=''
    sub_be_port=$(agsbx_kv_get PLAN 'port.sub_backend' 2>/dev/null) || sub_be_port=''
    if ! agsbx_valid_port "$sub_port" || ! agsbx_valid_port "$sub_be_port"; then
      agsbx_log_err "missing or invalid planned subscription proxy/backend ports for Xray"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    sub_guard=$(agsbx_secrets_rand_hex 32) || return $?
    e_sub_guard=$(agsbx_json_escape_str "$sub_guard") || return 1
    ib=$(cat <<EOF_IB_SUBPROXY
    {
      "tag": "sub-https-proxy",
      "listen": "${e_listen}",
      "port": ${sub_port},
      "protocol": "trojan",
      "settings": {
        "clients": [
          {
            "password": "${e_sub_guard}"
          }
        ],
        "fallbacks": [
          {
            "dest": "127.0.0.1:${sub_be_port}",
            "xver": 0
          }
        ]
      },
      "streamSettings": {
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {
          "alpn": ["http/1.1"],
          "certificates": [
            {
              "certificateFile": "${e_cert}",
              "keyFile": "${e_key}"
            }
          ]
        }
      }
    }
EOF_IB_SUBPROXY
)
    if [ "$first_ib" -eq 1 ]; then
      inbounds_json="$ib"
      first_ib=0
    else
      inbounds_json="${inbounds_json},
${ib}"
    fi
  fi

  # P4: Resolve optional secondary proxy & WARP outbounds / routing rules
  local sec_out_json='' sec_rules_json='' warp_rule='' xr_warp_used='no'
  local xr_w_pri='direct' xr_w_fb='direct' xr_w_cidr='"::/0", "0.0.0.0/0"' xr_w_strat='ForceIPv6v4'
  local warp_out_json='' extra_outs='' rules_json=''
  if [ -n "$sec_state_dir" ] && [ -f "${sec_state_dir}/index.kv" ] && declare -F agsbx_sec_render_xray_outbounds >/dev/null 2>&1; then
    sec_out_json=$(agsbx_sec_render_xray_outbounds "$sec_state_dir" "$secrets_dir") || return $?
    sec_rules_json=$(agsbx_sec_render_xray_rules "$sec_state_dir") || return $?
  fi

  warp_rule=$(agsbx_kv_get SPEC 'warp.rule' 2>/dev/null) || warp_rule=''
  if [ -n "$warp_rule" ] && declare -F agsbx_warp_resolve_rule >/dev/null 2>&1; then
    agsbx_warp_resolve_rule "$warp_rule" XRAY_RENDER_WARP || return $?
    _agsbx_kv_get_into XRAY_RENDER_WARP 'xr_used' xr_warp_used || xr_warp_used='no'
    _agsbx_kv_get_into XRAY_RENDER_WARP 'xr_primary' xr_w_pri || xr_w_pri='direct'
    _agsbx_kv_get_into XRAY_RENDER_WARP 'xr_fallback' xr_w_fb || xr_w_fb='direct'
    _agsbx_kv_get_into XRAY_RENDER_WARP 'xr_cidr_json' xr_w_cidr || xr_w_cidr='"::/0", "0.0.0.0/0"'
    _agsbx_kv_get_into XRAY_RENDER_WARP 'xr_warp_strategy' xr_w_strat || xr_w_strat='ForceIPv6v4'
    if [ "$xr_warp_used" = 'yes' ]; then
      warp_out_json=$(agsbx_warp_render_xray_outbounds "$warp_kv" "$xr_w_strat") || return $?
    fi
  fi

  if [ "$has_sopt" = 'yes' ]; then
    extra_outs="    {\"protocol\": \"blackhole\", \"tag\": \"landing-reject\"}"
    if [ "$xr_w_pri" = 'direct' ] || [ "$xr_w_fb" = 'direct' ]; then
      extra_outs="${extra_outs},
    {\"protocol\": \"loopback\", \"tag\": \"landing-resolve-direct\", \"targetStrategy\": \"${e_strat}\", \"settings\": {\"inboundTag\": \"landing-resolved-direct\"}}"
    fi
    if [ "$xr_w_pri" = 'warp-out' ] || [ "$xr_w_fb" = 'warp-out' ]; then
      local e_wstrat=''
      e_wstrat=$(agsbx_json_escape_str "$xr_w_strat") || return 1
      extra_outs="${extra_outs},
    {\"protocol\": \"loopback\", \"tag\": \"landing-resolve-warp-out\", \"targetStrategy\": \"${e_wstrat}\", \"settings\": {\"inboundTag\": \"landing-resolved-warp-out\"}}"
    fi
  fi
  if [ "$need_sub_proxy" = 'yes' ]; then
    extra_outs="${extra_outs}${extra_outs:+,
}    {\"protocol\": \"blackhole\", \"tag\": \"subscription-reject\"}"
  fi
  if [ -n "$warp_out_json" ]; then
    extra_outs="${extra_outs}${extra_outs:+,
}${warp_out_json}"
  fi
  if [ -n "$sec_out_json" ]; then
    extra_outs="${extra_outs}${extra_outs:+,
}${sec_out_json}"
  fi

  if [ "$need_sub_proxy" = 'yes' ]; then
    rules_json="      {\"type\": \"field\", \"inboundTag\": [\"sub-https-proxy\"], \"outboundTag\": \"subscription-reject\"}"
  fi
  if [ -n "$sec_rules_json" ]; then
    rules_json="${rules_json}${rules_json:+,
}${sec_rules_json}"
  fi
  if [ "$has_sopt" = 'yes' ]; then
    local lr_tags='"landing-resolved-direct"'
    if [ "$xr_warp_used" = 'yes' ]; then
      lr_tags='"landing-resolved-direct", "landing-resolved-warp-out"'
    fi
    rules_json="${rules_json}${rules_json:+,
}      {\"type\": \"field\", \"inboundTag\": [${lr_tags}], \"ip\": [${landing_private_ips}], \"outboundTag\": \"landing-reject\"}"
    if [ "$xr_w_pri" = 'direct' ] || [ "$xr_w_fb" = 'direct' ]; then
      rules_json="${rules_json},
      {\"type\": \"field\", \"inboundTag\": [\"landing-resolved-direct\"], \"outboundTag\": \"direct\"}"
    fi
    if [ "$xr_w_pri" = 'warp-out' ] || [ "$xr_w_fb" = 'warp-out' ]; then
      rules_json="${rules_json},
      {\"type\": \"field\", \"inboundTag\": [\"landing-resolved-warp-out\"], \"outboundTag\": \"warp-out\"}"
    fi
    if [ "$xr_warp_used" = 'yes' ] && [ "$xr_w_pri" != "$xr_w_fb" ]; then
      rules_json="${rules_json},
      {\"type\": \"field\", \"inboundTag\": [\"socks5-xr\"], \"ip\": [${xr_w_cidr}], \"network\": \"tcp,udp\", \"outboundTag\": \"landing-resolve-${xr_w_pri}\"},
      {\"type\": \"field\", \"inboundTag\": [\"socks5-xr\"], \"network\": \"tcp,udp\", \"outboundTag\": \"landing-resolve-${xr_w_fb}\"}"
    else
      rules_json="${rules_json},
      {\"type\": \"field\", \"inboundTag\": [\"socks5-xr\"], \"network\": \"tcp,udp\", \"outboundTag\": \"landing-resolve-${xr_w_pri}\"}"
    fi
  fi
  if [ "$xr_warp_used" = 'yes' ]; then
    if [ "$xr_w_pri" != "$xr_w_fb" ]; then
      rules_json="${rules_json}${rules_json:+,
}      {\"type\": \"field\", \"ip\": [${xr_w_cidr}], \"network\": \"tcp,udp\", \"outboundTag\": \"${xr_w_pri}\"},
      {\"type\": \"field\", \"network\": \"tcp,udp\", \"outboundTag\": \"${xr_w_fb}\"}"
    else
      rules_json="${rules_json}${rules_json:+,
}      {\"type\": \"field\", \"network\": \"tcp,udp\", \"outboundTag\": \"${xr_w_pri}\"}"
    fi
  fi

  {
    printf '{\n'
    printf '  "log": {\n'
    printf '    "loglevel": "none"\n'
    printf '  },\n'
    printf '  "inbounds": [\n'
    printf '%s\n' "$inbounds_json"
    printf '  ],\n'
    if [ "$has_sopt" = 'yes' ]; then
      printf '  "dns": {\n'
      printf '    "servers": [\n'
      printf '      "https+local://dns.google/dns-query",\n'
      printf '      "localhost"\n'
      printf '    ]\n'
      printf '  },\n'
    fi
    printf '  "outbounds": [\n'
    printf '    {\n'
    printf '      "protocol": "freedom",\n'
    printf '      "tag": "direct",\n'
    printf '      "settings": {\n'
    printf '        "domainStrategy": "%s"\n' "$e_strat"
    printf '      }\n'
    printf '    }'
    if [ -n "$extra_outs" ]; then
      printf ',\n%s\n' "$extra_outs"
    else
      printf '\n'
    fi
    printf '  ],\n'
    printf '  "routing": {\n'
    printf '    "domainStrategy": "IPOnDemand",\n'
    if [ -n "$rules_json" ]; then
      printf '    "rules": [\n'
      printf '%s\n' "$rules_json"
      printf '    ]\n'
    else
      printf '    "rules": []\n'
    fi
    printf '  }\n'
    printf '}\n'
  } | agsbx_fs_atomic_write_file "$dest_json" 0600 || return 1

  if ! agsbx_json_flatten "$dest_json" >/dev/null; then
    agsbx_fs_safe_remove_file "$dest_json" || true
    agsbx_log_err "rendered Xray JSON failed structural validation"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# --- 3. Hook 2: validate ---
# Args: $1=config_file, $2=xray_bin(opt, defaults to $AGSBX_DIR_BIN/xray)
agsbx_core_xray_validate() {
  local cfg="${1:-}"
  local xray_bin="${2:-${AGSBX_DIR_BIN:-}/xray}"
  local flat='' ver='' needs_pq_ver='no' needs_special_ver='no' needs_xicmp='no' needs_xdrive='no'
  local ver_rc=0 test_err_file

  if [ -z "$cfg" ] || [ ! -f "$cfg" ] || [ -L "$cfg" ] || [ ! -r "$cfg" ]; then
    agsbx_log_err "xray config missing or unsafe for validation: ${cfg:-<empty>}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  flat=$(agsbx_json_flatten "$cfg") || {
    agsbx_log_err "xray config failed JSON parser check: ${cfg}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  if [ -z "$xray_bin" ] || [ ! -x "$xray_bin" ] || [ -L "$xray_bin" ]; then
    agsbx_log_err "xray binary missing or not executable: ${xray_bin:-<empty>}"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  if printf '%s\n' "$flat" | LC_ALL=C awk -F'\t' '
    $1 ~ /^\/inbounds\/[0-9]+\/settings\/decryption$/ && $2 == "string" && $3 ~ /^mlkem768x25519plus\./ { found = 1; exit }
    END { exit (found ? 0 : 1) }
  '; then
    needs_pq_ver='yes'
  fi
  if printf '%s\n' "$flat" | LC_ALL=C awk -F'\t' '
    $1 ~ /^\/inbounds\/[0-9]+\/settings\/clients\/[0-9]+\/email$/ && $2 == "string" && ($3 == "agsbx-profile-xdns-v1" || $3 == "agsbx-profile-xicmp-v1") { found = 1; exit }
    END { exit (found ? 0 : 1) }
  '; then
    needs_special_ver='yes'
  fi
  if printf '%s\n' "$flat" | LC_ALL=C awk -F'\t' '
    $1 ~ /^\/inbounds\/[0-9]+\/settings\/clients\/[0-9]+\/email$/ && $2 == "string" && $3 == "agsbx-profile-xicmp-v1" { found = 1; exit }
    END { exit (found ? 0 : 1) }
  '; then
    needs_xicmp='yes'
  fi
  if printf '%s\n' "$flat" | LC_ALL=C awk -F'\t' '
    $1 ~ /^\/inbounds\/[0-9]+\/settings\/clients\/[0-9]+\/email$/ && $2 == "string" && $3 == "agsbx-profile-xdrive-v1" { found = 1; exit }
    END { exit (found ? 0 : 1) }
  '; then
    needs_xdrive='yes'
  fi

  if [ "$needs_pq_ver" = 'yes' ] || [ "$needs_special_ver" = 'yes' ]; then
    ver=$(agsbx_core_xray_binary_version "$xray_bin") || {
      agsbx_log_err "unable to determine Xray version from ${xray_bin}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    }
    if [ "$needs_pq_ver" = 'yes' ]; then
      ver_rc=0
      agsbx_semver_ge "$ver" "${AGSBX_XRAY_MIN_VERSION:-26.3.27}" || ver_rc=$?
      if [ "$ver_rc" -ne 0 ]; then
        agsbx_log_err "Xray ${ver} is below minimum ${AGSBX_XRAY_MIN_VERSION:-26.3.27} required for VLESS Encryption"
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      fi
    fi
    if [ "$needs_special_ver" = 'yes' ]; then
      ver_rc=0
      agsbx_semver_ge "$ver" "${AGSBX_XRAY_SPECIAL_MIN_VERSION:-26.7.28}" || ver_rc=$?
      if [ "$ver_rc" -ne 0 ]; then
        agsbx_log_err "Xray ${ver} is below minimum ${AGSBX_XRAY_SPECIAL_MIN_VERSION:-26.7.28} required for XDNS/XICMP"
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      fi
    fi
  fi

  if [ "$needs_xicmp" = 'yes' ]; then
    agsbx_core_xray_require_xicmp_cap || return $?
  fi
  if [ "$needs_xdrive" = 'yes' ]; then
    agsbx_core_xray_supports_xdrive "$xray_bin" || return $?
  fi

  test_err_file=$(mktemp "${TMPDIR:-/tmp}/.agsbx-xray-test.XXXXXX") || return 1
  chmod 0600 -- "$test_err_file" || { rm -f -- "$test_err_file"; return 1; }
  if ! agsbx_http_run_clean_env "$xray_bin" run -test -c "$cfg" >/dev/null 2>"$test_err_file"; then
    rm -f -- "$test_err_file"
    agsbx_log_err "official Xray offline validation failed (xray run -test -c); raw output redacted"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  rm -f -- "$test_err_file"
  return 0
}

# --- 4. Hook 3: health ---
# Verifies active service + live MainPID + protocol-specific listeners (tcp, udp, tcp+udp for sopt, none for xicmp/xdrive)
# Args: $1=plan_ns(opt, default PLAN), $2=selected_protos_override(opt), $3=sec_state_dir(opt), $4=sec_dir(opt)
agsbx_core_xray_health() {
  local IFS=$' \t\n'
  local plan_ns="${1:-PLAN}"
  local protos="${2:-}"
  local sec_state_dir="${3:-${AGSBX_DIR_SECONDARY:-}}"
  local sec_dir="${4:-${AGSBX_DIR_SECRETS:-}}"
  local insp_rc=0 active_st main_pid starttime p resolved lcheck port listen_rc=0 br_rc=0

  agsbx_svc_inspect xray XRAY_HEALTH_SVC || insp_rc=$?
  if [ "$insp_rc" -ne 0 ]; then
    agsbx_log_err "xray health check failed: cannot inspect service state"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi
  active_st=$(agsbx_kv_get XRAY_HEALTH_SVC 'active_state' 2>/dev/null) || active_st='unknown'
  main_pid=$(agsbx_kv_get XRAY_HEALTH_SVC 'main_pid' 2>/dev/null) || main_pid='0'
  starttime=$(agsbx_kv_get XRAY_HEALTH_SVC 'starttime' 2>/dev/null) || starttime=''

  if [ "$active_st" != 'active' ] || ! agsbx_proc_valid_pid "$main_pid" || [ -z "$starttime" ]; then
    agsbx_log_err "xray health check failed: active=${active_st}, pid=${main_pid}"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  if [ -z "$protos" ]; then
    protos=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || protos=''
  fi
  if [ -z "$protos" ]; then
    # Fallback for standalone unit tests that populate PLAN.port.<p> without SPEC
    for p in vlpt xhpt xhypt vxpt vwpt xvcdnpt xvargopt xdns vmpt sopt; do
      if agsbx_kv_has "$plan_ns" "port.${p}"; then
        protos="${protos}${protos:+ }${p}"
      fi
    done
  fi

  for p in $protos; do
    resolved=$(agsbx_proto_resolve_core "$p" "$protos" 2>/dev/null) || continue
    [ "$resolved" = 'xray' ] || continue
    lcheck=$(agsbx_proto_field "$p" listener_check 2>/dev/null) || continue
    case "$lcheck" in
      none)
        # xicmp / xdrive intentionally open no public listening socket
        continue
        ;;
      tcp)
        port=$(agsbx_kv_get "$plan_ns" "port.${p}" 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "xray health check: missing port for ${p}"; return 1; }
        listen_rc=0
        agsbx_sys_pid_listens_port "$main_pid" tcp "$port" || listen_rc=$?
        if [ "$listen_rc" -ne 0 ]; then
          agsbx_log_err "xray health check failed: PID ${main_pid} not listening on tcp/${port} for ${p} (rc=${listen_rc})"
          return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
        fi
        ;;
      udp)
        port=$(agsbx_kv_get "$plan_ns" "port.${p}" 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "xray health check: missing port for ${p}"; return 1; }
        listen_rc=0
        agsbx_sys_pid_listens_port "$main_pid" udp "$port" || listen_rc=$?
        if [ "$listen_rc" -ne 0 ]; then
          agsbx_log_err "xray health check failed: PID ${main_pid} not listening on udp/${port} for ${p} (rc=${listen_rc})"
          return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
        fi
        ;;
      tcp_on_sb_both_on_xr)
        port=$(agsbx_kv_get "$plan_ns" "port.${p}" 2>/dev/null) || port=''
        agsbx_valid_port "$port" || { agsbx_log_err "xray health check: missing port for ${p}"; return 1; }
        listen_rc=0
        agsbx_sys_pid_listens_port "$main_pid" tcp "$port" || listen_rc=$?
        if [ "$listen_rc" -ne 0 ]; then
          agsbx_log_err "xray health check failed: PID ${main_pid} not listening on tcp/${port} for ${p} (rc=${listen_rc})"
          return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
        fi
        listen_rc=0
        agsbx_sys_pid_listens_port "$main_pid" udp "$port" || listen_rc=$?
        if [ "$listen_rc" -ne 0 ]; then
          agsbx_log_err "xray health check failed: PID ${main_pid} not listening on udp/${port} for ${p} (rc=${listen_rc})"
          return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
        fi
        ;;
    esac
  done

  # Verify subscription HTTPS TLS proxy listener when hosted by Xray (P5/S5.1)
  local sub_en_h='' sub_prov_h='' sub_port_h=''
  sub_en_h=$(agsbx_kv_get SPEC 'sub.enabled' 2>/dev/null) || sub_en_h='no'
  if [ "$sub_en_h" = 'yes' ] || agsbx_kv_has "$plan_ns" 'port.sub_proxy'; then
    sub_prov_h=$(agsbx_core_sub_tls_provider "$(agsbx_kv_get SPEC 'cores' 2>/dev/null)") || sub_prov_h=''
    if [ "$sub_prov_h" = 'xray' ]; then
      sub_port_h=$(agsbx_kv_get "$plan_ns" 'port.sub_proxy' 2>/dev/null) || sub_port_h=''
      agsbx_valid_port "$sub_port_h" || { agsbx_log_err "xray health check: missing port.sub_proxy"; return 1; }
      listen_rc=0
      agsbx_sys_pid_listens_port "$main_pid" tcp "$sub_port_h" || listen_rc=$?
      if [ "$listen_rc" -ne 0 ]; then
        agsbx_log_err "xray health check failed: PID ${main_pid} not listening on tcp/${sub_port_h} for sub-https-proxy (rc=${listen_rc})"
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
      fi
    fi
  fi

  # #36: Fail closed if Xray depends on a Sing-box secondary bridge that is corrupt or down
  if [ -n "$sec_state_dir" ] && declare -F agsbx_sec_check_bridge_state >/dev/null 2>&1; then
    br_rc=0
    agsbx_sec_check_bridge_state xray "$sec_state_dir" "$sec_dir" || br_rc=$?
    if [ "$br_rc" -eq 2 ]; then
      agsbx_log_err "xray health check failed: secondary Sing-box bridge missing, corrupt, or down (#36)"
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
    fi
  fi
  return 0
}

# --- 5. Hook 4: export ---
# Read-only node URI emitter for one Xray protocol (default proto_id=vlpt for P2 compatibility).
# Never exposes private_key, decryption key, or XDRIVE storage secrets.
# Args:
#   $1=host_addr, $2=node_name(opt), $3=secrets_dir(opt), $4=plan_ns(opt),
#   $5=proto_id(opt, default vlpt), $6=tpaths_kv(opt), $7=certs_dir(opt),
#   $8=certs_active_kv(opt), $9=deploy_ns(opt)
_agsbx_xray_vmess_b64_payload() {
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

_agsbx_xray_secondary_share_link() {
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

agsbx_core_xray_export() {
  local host_addr="${1:-}"
  local node_name="${2:-Airgosbx-vlpt}"
  local secrets_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local plan_ns="${4:-PLAN}"
  local proto_id="${5:-vlpt}"
  local tpaths_kv="${6:-${AGSBX_FILE_STATE_PATHS:-}}"
  local certs_dir="${7:-${AGSBX_DIR_CERTS:-}}"
  local certs_active_kv="${8:-}"
  local deploy_ns="${9:-}"

  local port uuid pub sid sni enkey tpath cdnym='' argo_dom='' argo_target='' hop_range=''
  local cert_mode='' cert_sni='' cert_hash='' socks_user='' socks_pass=''
  local prof_file='' cmode='auto' has_fm='no' ex_uri='' fm_uri='' opt_qs=''
  local bracketed_host q_uuid q_enc q_sni q_pbk q_sid q_path q_name q_host q_user q_pass q_cdn_name q_argo_name
  local mport_qs='' b64_vm endpoint cert_rc=0

  if ! agsbx_valid_host_or_ip "$host_addr"; then
    agsbx_log_err "invalid export host address: ${host_addr:-<empty>}"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  if agsbx_valid_ipv6 "$host_addr"; then
    bracketed_host="[${host_addr}]"
  else
    bracketed_host="$host_addr"
  fi

  case "$proto_id" in
    xdns|xicmp|xdrive)
      agsbx_log_err "protocol '${proto_id}' exports client JSON rather than a URI"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  port=$(agsbx_kv_get "$plan_ns" "port.${proto_id}" 2>/dev/null) || port=''
  agsbx_valid_port "$port" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  if [ -n "$deploy_ns" ]; then
    cdnym=$(agsbx_kv_get "$deploy_ns" 'cdn_domain' 2>/dev/null) || cdnym=''
    argo_dom=$(agsbx_kv_get "$deploy_ns" 'argo_domain' 2>/dev/null) || argo_dom=''
    argo_target=$(agsbx_kv_get "$deploy_ns" 'argo_target' 2>/dev/null) || argo_target=''
    hop_range=$(agsbx_kv_get "$deploy_ns" 'hop_xhypt' 2>/dev/null) || hop_range=''
  else
    cdnym=$(agsbx_kv_get SPEC 'cdn.domain' 2>/dev/null) || cdnym=''
    argo_dom=$(agsbx_kv_get SPEC 'argo.domain' 2>/dev/null) || argo_dom=''
    argo_target=$(agsbx_kv_get SPEC 'argo.target' 2>/dev/null) || argo_target=''
    hop_range=$(agsbx_kv_get SPEC 'hop.xhypt.range' 2>/dev/null) || hop_range=''
  fi

  prof_file="${secrets_dir}/xray-profiles/${proto_id}.kv"
  if [ -f "$prof_file" ] && [ ! -L "$prof_file" ]; then
    agsbx_secrets_load_xray_profile_kv "$prof_file" "$proto_id" XRAY_EXP_PROF || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    cmode=$(agsbx_kv_get XRAY_EXP_PROF 'client_mode' 2>/dev/null) || cmode='auto'
    has_fm=$(agsbx_kv_get XRAY_EXP_PROF 'has_fm' 2>/dev/null) || has_fm='no'
    ex_uri=$(agsbx_kv_get XRAY_EXP_PROF 'client_extra_uri' 2>/dev/null) || ex_uri=''
    fm_uri=$(agsbx_kv_get XRAY_EXP_PROF 'client_fm_uri' 2>/dev/null) || fm_uri=''
    [ -z "$ex_uri" ] || opt_qs="${opt_qs}&extra=${ex_uri}"
    [ -z "$fm_uri" ] || opt_qs="${opt_qs}&fm=${fm_uri}"
  fi

  q_name=$(agsbx_enc_uri_component "$node_name") || return 1

  case "$proto_id" in
    vlpt|xhpt)
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_kv_load "${secrets_dir}/reality-xray.kv" XRAY_EXP_RE 'reality_keypair' 1 || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      pub=$(agsbx_kv_get XRAY_EXP_RE 'public_key' 2>/dev/null) || pub=''
      sid=$(agsbx_kv_get XRAY_EXP_RE 'short_id' 2>/dev/null) || sid=''
      sni=$(agsbx_kv_get XRAY_EXP_RE 'sni' 2>/dev/null) || sni=''
      agsbx_secrets_load_vlessenc_kv "${secrets_dir}/vlessenc-xray.kv" XRAY_EXP_VE || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      enkey=$(agsbx_kv_get XRAY_EXP_VE 'encryption') || return 3
      if ! agsbx_secrets_valid_reality_key "$pub" \
        || ! agsbx_secrets_valid_short_id "$sid" \
        || ! agsbx_valid_domain "$sni"; then
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      q_uuid=$(agsbx_enc_uri_component "$uuid") || return 1
      q_enc=$(agsbx_enc_uri_component "$enkey") || return 1
      q_sni=$(agsbx_enc_uri_component "$sni") || return 1
      q_pbk=$(agsbx_enc_uri_component "$pub") || return 1
      q_sid=$(agsbx_enc_uri_component "$sid") || return 1

      if [ "$proto_id" = 'vlpt' ]; then
        printf 'vless://%s@%s:%s?encryption=%s&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp&headerType=none%s#%s\n' \
          "$q_uuid" "$bracketed_host" "$port" "$q_enc" "$q_sni" "$q_pbk" "$q_sid" "$opt_qs" "$q_name"
      else
        agsbx_secrets_load_transport_paths "$tpaths_kv" XRAY_EXP_TP || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        tpath=$(agsbx_kv_get XRAY_EXP_TP 'path.xh' 2>/dev/null) || tpath=''
        agsbx_secrets_valid_transport_path "$tpath" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        q_path=$(agsbx_enc_uri_component "$tpath") || return 1
        printf 'vless://%s@%s:%s?encryption=%s&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=xhttp&path=%s&mode=%s%s#%s\n' \
          "$q_uuid" "$bracketed_host" "$port" "$q_enc" "$q_sni" "$q_pbk" "$q_sid" "$q_path" "$cmode" "$opt_qs" "$q_name"
      fi
      return 0
      ;;
    xhypt)
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_secrets_load_active_cert "$certs_dir" XRAY_EXP_CERT "$certs_active_kv" || cert_rc=$?
      [ "$cert_rc" -eq 0 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      cert_mode=$(agsbx_kv_get XRAY_EXP_CERT 'mode') || return 3
      cert_sni=$(agsbx_kv_get XRAY_EXP_CERT 'sni') || return 3
      cert_hash=$(agsbx_kv_get XRAY_EXP_CERT 'sha256') || return 3
      q_uuid=$(agsbx_enc_uri_component "$uuid") || return 1
      q_sni=$(agsbx_enc_uri_component "$cert_sni") || return 1
      if [ -n "$hop_range" ]; then
        mport_qs="&mport=${hop_range//:/-}"
      fi
      if agsbx_secrets_cert_is_trusted "$cert_mode"; then
        printf 'hysteria2://%s@%s:%s?security=tls&alpn=h3&sni=%s&insecure=0&allowInsecure=0%s%s#%s\n' \
          "$q_uuid" "$bracketed_host" "$port" "$q_sni" "$mport_qs" "$opt_qs" "$q_name"
      else
        printf 'hysteria2://%s@%s:%s?security=tls&pinSHA256=%s&alpn=h3&sni=%s&insecure=1&allowInsecure=1%s%s#%s\n' \
          "$q_uuid" "$bracketed_host" "$port" "$cert_hash" "$q_sni" "$mport_qs" "$opt_qs" "$q_name"
      fi
      return 0
      ;;
    vxpt)
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_secrets_load_vlessenc_kv "${secrets_dir}/vlessenc-xray.kv" XRAY_EXP_VE || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      enkey=$(agsbx_kv_get XRAY_EXP_VE 'encryption') || return 3
      agsbx_secrets_load_transport_paths "$tpaths_kv" XRAY_EXP_TP || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      tpath=$(agsbx_kv_get XRAY_EXP_TP 'path.vx' 2>/dev/null) || tpath=''
      agsbx_secrets_valid_transport_path "$tpath" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      q_uuid=$(agsbx_enc_uri_component "$uuid") || return 1
      q_enc=$(agsbx_enc_uri_component "$enkey") || return 1
      q_path=$(agsbx_enc_uri_component "$tpath") || return 1
      printf 'vless://%s@%s:%s?encryption=%s&flow=xtls-rprx-vision&security=none&type=xhttp&path=%s&mode=%s%s#%s\n' \
        "$q_uuid" "$bracketed_host" "$port" "$q_enc" "$q_path" "$cmode" "$opt_qs" "$q_name"
      if [ -n "$cdnym" ] && [ "$has_fm" != 'yes' ] && agsbx_valid_domain "$cdnym"; then
        q_host=$(agsbx_enc_uri_component "$cdnym") || return 1
        q_cdn_name=$(agsbx_enc_uri_component "${node_name}-cdn") || return 1
        printf 'vless://%s@%s:%s?encryption=%s&flow=xtls-rprx-vision&security=none&type=xhttp&host=%s&path=%s&mode=%s%s#%s\n' \
          "$q_uuid" "$cdnym" "$port" "$q_enc" "$q_host" "$q_path" "$cmode" "$opt_qs" "$q_cdn_name"
      fi
      return 0
      ;;
    vwpt)
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_secrets_load_vlessenc_kv "${secrets_dir}/vlessenc-xray.kv" XRAY_EXP_VE || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      enkey=$(agsbx_kv_get XRAY_EXP_VE 'encryption') || return 3
      agsbx_secrets_load_transport_paths "$tpaths_kv" XRAY_EXP_TP || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      tpath=$(agsbx_kv_get XRAY_EXP_TP 'path.vw' 2>/dev/null) || tpath=''
      agsbx_secrets_valid_transport_path "$tpath" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      q_uuid=$(agsbx_enc_uri_component "$uuid") || return 1
      q_enc=$(agsbx_enc_uri_component "$enkey") || return 1
      q_path=$(agsbx_enc_uri_component "$tpath") || return 1
      printf 'vless://%s@%s:%s?encryption=%s&flow=xtls-rprx-vision&security=none&type=ws&path=%s%s#%s\n' \
        "$q_uuid" "$bracketed_host" "$port" "$q_enc" "$q_path" "$opt_qs" "$q_name"
      if [ -n "$cdnym" ] && [ "$has_fm" != 'yes' ] && agsbx_valid_domain "$cdnym"; then
        q_host=$(agsbx_enc_uri_component "$cdnym") || return 1
        q_cdn_name=$(agsbx_enc_uri_component "${node_name}-cdn") || return 1
        printf 'vless://%s@icook.hk:%s?encryption=%s&flow=xtls-rprx-vision&type=ws&host=%s&path=%s#%s\n' \
          "$q_uuid" "$port" "$q_enc" "$q_host" "$q_path" "$q_cdn_name"
      fi
      if [ "$argo_target" = 'vwpt' ] && [ "$has_fm" != 'yes' ] && [ -n "$argo_dom" ] && agsbx_valid_domain "$argo_dom"; then
        q_host=$(agsbx_enc_uri_component "$argo_dom") || return 1
        q_argo_name=$(agsbx_enc_uri_component "${node_name}-argo-443") || return 1
        printf 'vless://%s@icook.hk:443?encryption=%s&flow=xtls-rprx-vision&security=tls&sni=%s&type=ws&host=%s&path=%s#%s\n' \
          "$q_uuid" "$q_enc" "$q_host" "$q_host" "$q_path" "$q_argo_name"
      fi
      return 0
      ;;
    xvcdnpt)
      agsbx_valid_domain "$cdnym" || { agsbx_log_err "xvcdnpt export requires valid cdnym domain"; return 3; }
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_secrets_load_vlessenc_kv "${secrets_dir}/vlessenc-xray.kv" XRAY_EXP_VE || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      enkey=$(agsbx_kv_get XRAY_EXP_VE 'encryption') || return 3
      agsbx_secrets_load_transport_paths "$tpaths_kv" XRAY_EXP_TP || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      tpath=$(agsbx_kv_get XRAY_EXP_TP 'path.xvd' 2>/dev/null) || tpath=''
      agsbx_secrets_valid_transport_path "$tpath" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      q_uuid=$(agsbx_enc_uri_component "$uuid") || return 1
      q_enc=$(agsbx_enc_uri_component "$enkey") || return 1
      q_host=$(agsbx_enc_uri_component "$cdnym") || return 1
      q_path=$(agsbx_enc_uri_component "$tpath") || return 1
      printf 'vless://%s@%s:%s?encryption=%s&flow=xtls-rprx-vision&security=tls&alpn=h2&sni=%s&host=%s&type=xhttp&path=%s&mode=%s%s#%s\n' \
        "$q_uuid" "$cdnym" "$port" "$q_enc" "$q_host" "$q_host" "$q_path" "$cmode" "$opt_qs" "$q_name"
      return 0
      ;;
    xvargopt)
      agsbx_valid_domain "$argo_dom" || { agsbx_log_err "xvargopt export requires valid Argo tunnel domain"; return 3; }
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_secrets_load_vlessenc_kv "${secrets_dir}/vlessenc-xray.kv" XRAY_EXP_VE || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      enkey=$(agsbx_kv_get XRAY_EXP_VE 'encryption') || return 3
      agsbx_secrets_load_transport_paths "$tpaths_kv" XRAY_EXP_TP || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      tpath=$(agsbx_kv_get XRAY_EXP_TP 'path.xva' 2>/dev/null) || tpath=''
      agsbx_secrets_valid_transport_path "$tpath" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      q_uuid=$(agsbx_enc_uri_component "$uuid") || return 1
      q_enc=$(agsbx_enc_uri_component "$enkey") || return 1
      q_host=$(agsbx_enc_uri_component "$argo_dom") || return 1
      q_path=$(agsbx_enc_uri_component "$tpath") || return 1
      printf 'vless://%s@icook.hk:443?encryption=%s&flow=xtls-rprx-vision&security=tls&alpn=h2&sni=%s&host=%s&type=xhttp&path=%s&mode=packet-up%s#%s\n' \
        "$q_uuid" "$q_enc" "$q_host" "$q_host" "$q_path" "$opt_qs" "$q_name"
      return 0
      ;;
    vmpt)
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_secrets_load_transport_paths "$tpaths_kv" XRAY_EXP_TP || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      tpath=$(agsbx_kv_get XRAY_EXP_TP 'path.vm' 2>/dev/null) || tpath=''
      agsbx_secrets_valid_transport_path "$tpath" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      if [ "$has_fm" = 'yes' ]; then
        q_uuid=$(agsbx_enc_uri_component "$uuid") || return 1
        q_path=$(agsbx_enc_uri_component "$tpath") || return 1
        printf 'vmess://%s@%s:%s?encryption=auto&security=none&type=ws&path=%s%s#%s\n' \
          "$q_uuid" "$bracketed_host" "$port" "$q_path" "$opt_qs" "$q_name"
      else
        b64_vm=$(_agsbx_xray_vmess_b64_payload "$node_name" "$host_addr" "$port" "$uuid" 'www.bing.com' "$tpath" '' '') || return 3
        printf 'vmess://%s\n' "$b64_vm"
        if [ -n "$cdnym" ] && agsbx_valid_domain "$cdnym"; then
          b64_vm=$(_agsbx_xray_vmess_b64_payload "${node_name}-cdn" 'icook.hk' "$port" "$uuid" "$cdnym" "$tpath" '' '') || return 3
          printf 'vmess://%s\n' "$b64_vm"
        fi
        if [ "$argo_target" = 'vmpt' ] && [ -n "$argo_dom" ] && agsbx_valid_domain "$argo_dom"; then
          b64_vm=$(_agsbx_xray_vmess_b64_payload "${node_name}-argo-443" 'icook.hk' '443' "$uuid" "$argo_dom" "$tpath" 'tls' "$argo_dom") || return 3
          printf 'vmess://%s\n' "$b64_vm"
          b64_vm=$(_agsbx_xray_vmess_b64_payload "${node_name}-argo-80" 'icook.hk' '80' "$uuid" "$argo_dom" "$tpath" '' '') || return 3
          printf 'vmess://%s\n' "$b64_vm"
        fi
      fi
      return 0
      ;;
    sopt)
      agsbx_secrets_load_socks_kv "${secrets_dir}/socks.kv" XRAY_EXP_SOCKS || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      socks_user=$(agsbx_kv_get XRAY_EXP_SOCKS 'username') || return 3
      socks_pass=$(agsbx_kv_get XRAY_EXP_SOCKS 'password') || return 3
      q_user=$(agsbx_enc_uri_component "$socks_user") || return 1
      q_pass=$(agsbx_enc_uri_component "$socks_pass") || return 1
      endpoint="socks5://${q_user}:${q_pass}@${bracketed_host}:${port}"
      _agsbx_xray_secondary_share_link "$endpoint" "$node_name"
      return $?
      ;;
    *)
      agsbx_log_err "unsupported xray export protocol: ${proto_id}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

# --- 6. Hook 5: inventory ---
agsbx_core_xray_inventory() {
  cat <<'EOF_XRAY_INV'
bin/xray	file	0700
config/xray.json	file	0600
secrets/reality-xray.kv	file	0600
secrets/vlessenc-xray.kv	file	0600
secrets/socks.kv	file	0600
secrets/xray-profiles	dir	0700
state/transport-paths.kv	file	0600
export/xdns-client.json	file	0600
export/xicmp-client.json	file	0600
export/xdrive-client.json	file	0600
logs/xray.log	file	0600
run/pids/xray.pid	file	0600
unit:agsbx-xray.service	unit	0644
EOF_XRAY_INV
}

# Self-register all 5 required hooks into L3 core_registry on module load
agsbx_core_register_hooks 'xray' \
  'agsbx_core_xray_render' \
  'agsbx_core_xray_validate' \
  'agsbx_core_xray_health' \
  'agsbx_core_xray_export' \
  'agsbx_core_xray_inventory'

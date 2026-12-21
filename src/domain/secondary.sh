# Airgosbx dev2 — L4A Secondary Proxy Domain Service (P4/S4.1)
# Supports 7 upstream URL schemes (ss, socks5, http/https, vless, trojan, hysteria2, wireguard),
# strict B1..B16 group contracts, privileged loopback bridge & Naive sidecar allocation,
# tri-state fail-closed bridge verifier (#36), and native/bridge JSON renderers for Xray, Sing-box & Mita.

[ -n "${_AGSBX_MOD_DOMAIN_SECONDARY_LOADED:-}" ] && return 0
_AGSBX_MOD_DOMAIN_SECONDARY_LOADED=1

AGSBX_SEC_BRIDGE_USER='agsbx-core-bridge'
AGSBX_SEC_NAIVE_USER='agsbx-naive-sidecar'

# --- 1. Low-Level Validation & Encoding Helpers ---

_agsbx_sec_is_loopback_or_local_host() {
  local host="${1:-}"
  local low=''
  low=$(agsbx_to_lower "$host") || return 0
  case "$low" in
    ''|localhost|localhost.*|*.localhost|0.0.0.0|127.*|::|::1|0:0:0:0:0:0:0:0|0:0:0:0:0:0:0:1)
      return 0
      ;;
  esac
  return 1
}

# Split validated host:port or [ipv6]:port into "<host>\t<port>"
_agsbx_sec_split_host_port() {
  local spec="${1:-}"
  local host='' port=''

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
  if agsbx_valid_domain "$host"; then
    host=$(agsbx_normalize_domain "$host") || return 1
  fi
  printf '%s\t%s\n' "$host" "$port"
  return 0
}

# Validate 32-byte WireGuard key (standard or URL-safe base64) and print canonical standard base64
_agsbx_sec_normalize_wg_key() {
  local raw="${1:-}"
  local byte_len=''
  [ -n "$raw" ] && [ "${#raw}" -ge 42 ] && [ "${#raw}" -le 48 ] || return 1
  byte_len=$(printf '%s' "$raw" | agsbx_dec_b64_compat 2>/dev/null | LC_ALL=C wc -c | LC_ALL=C tr -d ' \t\r\n') || return 1
  [ "$byte_len" = '32' ] || return 1
  printf '%s' "$raw" | agsbx_dec_b64_compat 2>/dev/null | agsbx_enc_b64_raw
}

# Validate WireGuard reserved bytes (`b1,b2,b3` or 3-byte base64) -> prints canonical "b1,b2,b3"
_agsbx_sec_normalize_wg_reserved() {
  local raw="${1:-}"
  local a='' b='' c='' extra=''
  local re_dec='^[0-9]{1,3}$'

  if [ -z "$raw" ]; then
    printf '0,0,0\n'
    return 0
  fi
  case "$raw" in
    *,*,*)
      IFS=',' read -r a b c extra <<EOF_WG_RES
$raw
EOF_WG_RES
      if [ -n "$extra" ] || ! [[ "$a" =~ $re_dec ]] || ! [[ "$b" =~ $re_dec ]] || ! [[ "$c" =~ $re_dec ]]; then
        return 1
      fi
      if [ "$(( 10#$a ))" -gt 255 ] || [ "$(( 10#$b ))" -gt 255 ] || [ "$(( 10#$c ))" -gt 255 ]; then
        return 1
      fi
      printf '%d,%d,%d\n' "$(( 10#$a ))" "$(( 10#$b ))" "$(( 10#$c ))"
      return 0
      ;;
  esac

  printf '%s\n' "$raw" | LC_ALL=C awk '
    BEGIN {
      alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
      for (i = 0; i < 64; i++) b64[substr(alph, i + 1, 1)] = i
    }
    { s = s $0 }
    END {
      gsub(/[ \t\r\n]/, "", s)
      gsub(/-/, "+", s)
      gsub(/_/, "/", s)
      if (length(s) != 4) exit 1
      for (i = 1; i <= 4; i++) {
        c = substr(s, i, 1)
        if (!(c in b64)) exit 1
        v[i] = b64[c]
      }
      n = v[1] * 262144 + v[2] * 4096 + v[3] * 64 + v[4]
      printf "%d,%d,%d\n", int(n / 65536), int((n % 65536) / 256), n % 256
    }
  '
}

# Validate comma-separated CIDR list (IPv4/0..32 or IPv6/0..128)
_agsbx_sec_valid_cidr_csv() {
  local csv="${1:-}"
  local rest="$csv" item='' ip='' pfx='' cnt=0
  local re_pfx='^[0-9]{1,3}$'

  [ -n "$csv" ] || return 1
  while [ -n "$rest" ]; do
    case "$rest" in
      *,*) item="${rest%%,*}"; rest="${rest#*,}" ;;
      *)   item="$rest"; rest='' ;;
    esac
    [ -n "$item" ] || return 1
    case "$item" in
      */*)
        ip="${item%/*}"
        pfx="${item#*/}"
        [[ "$pfx" =~ $re_pfx ]] || return 1
        if agsbx_valid_ipv4 "$ip"; then
          [ "$(( 10#$pfx ))" -le 32 ] || return 1
        elif agsbx_valid_ipv6 "$ip"; then
          [ "$(( 10#$pfx ))" -le 128 ] || return 1
        else
          return 1
        fi
        ;;
      *)
        { agsbx_valid_ipv4 "$item" || agsbx_valid_ipv6 "$item"; } || return 1
        ;;
    esac
    cnt=$(( cnt + 1 ))
  done
  [ "$cnt" -ge 1 ]
}

# Validate 64-hex SHA-256 fingerprint (optional colons stripped) -> prints 64-char lowercase hex
_agsbx_sec_normalize_pin_sha256() {
  local raw="${1:-}"
  local clean=''
  local re_hex='^[0-9a-f]{64}$'
  clean=$(printf '%s' "$raw" | LC_ALL=C tr -d ': \t' | LC_ALL=C tr 'A-Z' 'a-z')
  [[ "$clean" =~ $re_hex ]] || return 1
  printf '%s\n' "$clean"
  return 0
}

# Convert 64-char hex SHA-256 to standard Base64 (for Sing-box certificate_sha256)
_agsbx_sec_hex_sha256_to_b64() {
  local hex="${1:-}"
  local i=0 byte_esc=''
  [ "${#hex}" -eq 64 ] || return 1
  while [ "$i" -lt 64 ]; do
    byte_esc="${byte_esc}\\$(printf '%03o' "0x${hex:$i:2}")"
    i=$(( i + 2 ))
  done
  printf '%b' "$byte_esc" | agsbx_enc_b64_raw
}

# Render comma-separated string list as JSON array of escaped strings
_agsbx_sec_json_csv_array() {
  local csv="${1:-}"
  local mode="${2:-plain}"
  local rest="$csv" item='' esc='' out='' first=1

  while [ -n "$rest" ]; do
    case "$rest" in
      *,*) item="${rest%%,*}"; rest="${rest#*,}" ;;
      *)   item="$rest"; rest='' ;;
    esac
    [ -n "$item" ] || continue
    if [ "$mode" = 'addresses' ]; then
      case "$item" in
        */*) ;;
        *)
          if agsbx_valid_ipv6 "$item"; then item="${item}/128"
          else item="${item}/32"
          fi
          ;;
      esac
    elif [ "$mode" = 'ports' ]; then
      item="${item//-/:}"
    fi
    esc=$(agsbx_json_escape_str "$item") || return 1
    if [ "$first" -eq 1 ]; then
      out="\"${esc}\""
      first=0
    else
      out="${out},\"${esc}\""
    fi
  done
  printf '[%s]' "$out"
  return 0
}

# Parse query string into KV namespace under `q.<lowercase_key>`
_agsbx_sec_parse_query() {
  local qs="${1:-}"
  local out_ns="${2:-SEC_Q}"
  local rest="$qs" pair='' rk='' rv='' dk='' dv='' lk='' rc_ctrl=0
  local re_qkey='^[a-z0-9._-]+$'

  agsbx_kv_clear "$out_ns" || return 1
  [ -n "$qs" ] || return 0
  while [ -n "$rest" ]; do
    case "$rest" in
      *'&'*) pair="${rest%%&*}"; rest="${rest#*&}" ;;
      *)     pair="$rest"; rest='' ;;
    esac
    [ -n "$pair" ] || continue
    case "$pair" in
      *=*)
        rk="${pair%%=*}"
        rv="${pair#*=}"
        ;;
      *)
        rk="$pair"
        rv=''
        ;;
    esac
    dk=$(agsbx_dec_uri_component "$rk") || return 2
    dv=$(agsbx_dec_uri_component "$rv") || return 2
    lk=$(agsbx_to_lower "$dk") || return 2
    [[ "$lk" =~ $re_qkey ]] || return 2
    lk="${lk//-/_}"
    rc_ctrl=0
    agsbx_str_has_ctrl "$dv" || rc_ctrl=$?
    [ "$rc_ctrl" -eq 1 ] || return 2
    agsbx_kv_set "$out_ns" "q.${lk}" "$dv" || return 1
  done
  return 0
}

_agsbx_sec_parse_bool_flag() {
  local raw="${1:-}"
  local low=''
  low=$(agsbx_to_lower "$raw") || return 1
  case "$low" in
    1|true|yes|on) printf 'true\n'; return 0 ;;
    0|false|no|off|'') printf 'false\n'; return 0 ;;
    *) return 1 ;;
  esac
}

# --- 2. Seven-Scheme Secondary URL Parser ---

# Parse and strictly validate one secondary proxy URL into `out_ns`.
# Supported schemes: ss, socks/socks5, http/https, vless, trojan, hysteria2/hy2, wireguard/wg.
# Never logs secrets or raw URL contents on failure. Returns 0 on success, 2 on validation error.
agsbx_sec_parse_url() {
  local raw_url="${1:-}"
  local out_ns="${2:-SEC_PARSED}"
  local rc_ctrl=0 no_frag='' raw_scheme='' scheme='' rest=''
  local authority='' path_and_q='' qs='' userinfo='' hostport='' hp=''
  local server='' port='' user='' pass='' has_auth='no'
  local method='' uuid='' flow='' encryption='none' security='none' transport='tcp'
  local sni='' fp='' pbk='' sid='' spx='' alpn='' path='/' host='' service_name=''
  local grpc_mode='gun' grpc_authority='' insecure='false' pin_sha256=''
  local obfs='' obfs_pass='' mport='' tls_enabled='false' network='tcp_udp'
  local wg_priv='' wg_pub='' wg_psk='' wg_addr='172.16.0.2/32' wg_mtu='1280'
  local wg_reserved='0,0,0' wg_allowed='0.0.0.0/0,::/0' wg_keepalive='0' wg_dns=''
  local qv='' dec_ui=''
  local re_mtu='^[0-9]{4}$' re_ka='^[0-9]{1,5}$'

  agsbx_kv_clear "$out_ns" || return 2
  if [ -z "$raw_url" ] || [ "${#raw_url}" -gt 4096 ]; then
    agsbx_log_err "secondary URL must be non-empty and <=4096 characters"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  agsbx_str_has_ctrl "$raw_url" || rc_ctrl=$?
  if [ "$rc_ctrl" -ne 1 ]; then
    agsbx_log_err "secondary URL must not contain control characters"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  no_frag="${raw_url%%#*}"
  case "$no_frag" in
    *'://'*)
      raw_scheme="${no_frag%%://*}"
      rest="${no_frag#*://}"
      ;;
    *)
      agsbx_log_err "secondary URL missing scheme:// prefix"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  scheme=$(agsbx_to_lower "$raw_scheme") || return 2
  case "$scheme" in
    ss)              scheme='ss' ;;
    socks|socks5)    scheme='socks5' ;;
    http)            scheme='http'; tls_enabled='false'; security='none'; network='tcp' ;;
    https)           scheme='http'; tls_enabled='true'; security='tls'; network='tcp' ;;
    vless)           scheme='vless' ;;
    trojan)          scheme='trojan'; security='tls'; tls_enabled='true' ;;
    hysteria2|hy2)   scheme='hysteria2'; security='tls'; tls_enabled='true' ;;
    wireguard|wg)    scheme='wireguard' ;;
    *)
      agsbx_log_err "unsupported secondary proxy URL scheme: ${raw_scheme}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  # Split query string
  case "$rest" in
    *'?'*)
      path_and_q="${rest%%\?*}"
      qs="${rest#*\?}"
      ;;
    *)
      path_and_q="$rest"
      qs=''
      ;;
  esac

  # Split authority vs optional trailing path
  case "$path_and_q" in
    *'/'*)
      authority="${path_and_q%%/*}"
      ;;
    *)
      authority="$path_and_q"
      ;;
  esac

  # Legacy full-base64 Shadowsocks (`ss://<base64(method:pass@host:port)>`)
  if [ "$scheme" = 'ss' ]; then
    case "$authority" in
      *'@'*) ;;
      *)
        dec_ui=$(printf '%s' "$authority" | agsbx_dec_b64_compat 2>/dev/null) || {
          agsbx_log_err "invalid Shadowsocks secondary URL encoding"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        }
        case "$dec_ui" in
          *'@'*) authority="$dec_ui" ;;
          *)
            agsbx_log_err "Shadowsocks secondary URL missing @host:port"
            return "${AGSBX_EXIT_INPUT_ERR:-2}"
            ;;
        esac
        ;;
    esac
  fi

  case "$authority" in
    *'@'*)
      userinfo="${authority%@*}"
      hostport="${authority##*@}"
      ;;
    *)
      userinfo=''
      hostport="$authority"
      ;;
  esac

  hp=$(_agsbx_sec_split_host_port "$hostport") || {
    agsbx_log_err "invalid host:port in secondary proxy URL"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  }
  server="${hp%%	*}"
  port="${hp#*	}"
  if _agsbx_sec_is_loopback_or_local_host "$server"; then
    agsbx_log_err "secondary proxy server cannot target local or loopback address"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  _agsbx_sec_parse_query "$qs" SEC_PARSE_Q || {
    agsbx_log_err "invalid query parameters in secondary proxy URL"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  }

  # Common query parameters
  if agsbx_kv_has SEC_PARSE_Q 'q.sni'; then
    _agsbx_kv_get_into SEC_PARSE_Q 'q.sni' sni || sni=''
  elif agsbx_kv_has SEC_PARSE_Q 'q.peer'; then
    _agsbx_kv_get_into SEC_PARSE_Q 'q.peer' sni || sni=''
  fi
  if [ -n "$sni" ]; then
    if agsbx_valid_domain "$sni"; then
      sni=$(agsbx_normalize_domain "$sni") || return 2
    elif ! agsbx_valid_ip "$sni"; then
      agsbx_log_err "invalid SNI in secondary proxy URL"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
  fi

  if agsbx_kv_has SEC_PARSE_Q 'q.insecure'; then
    _agsbx_kv_get_into SEC_PARSE_Q 'q.insecure' qv || qv=''
    insecure=$(_agsbx_sec_parse_bool_flag "$qv") || return 2
  elif agsbx_kv_has SEC_PARSE_Q 'q.allowinsecure'; then
    _agsbx_kv_get_into SEC_PARSE_Q 'q.allowinsecure' qv || qv=''
    insecure=$(_agsbx_sec_parse_bool_flag "$qv") || return 2
  fi

  if agsbx_kv_has SEC_PARSE_Q 'q.pinsha256'; then
    _agsbx_kv_get_into SEC_PARSE_Q 'q.pinsha256' qv || qv=''
    pin_sha256=$(_agsbx_sec_normalize_pin_sha256 "$qv") || {
      agsbx_log_err "invalid pinSHA256 in secondary proxy URL"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    }
  fi

  case "$scheme" in
    ss)
      if [ -z "$userinfo" ]; then
        agsbx_log_err "Shadowsocks secondary URL missing method:password"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      if agsbx_kv_has SEC_PARSE_Q 'q.plugin'; then
        agsbx_log_err "Shadowsocks SIP003 plugins are not supported for secondary outbound"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      case "$userinfo" in
        *':'*)
          method=$(agsbx_dec_uri_component "${userinfo%%:*}") || return 2
          pass=$(agsbx_dec_uri_component "${userinfo#*:}") || return 2
          ;;
        *)
          dec_ui=$(printf '%s' "$userinfo" | agsbx_dec_b64_compat 2>/dev/null) || {
            agsbx_log_err "invalid base64 userinfo in Shadowsocks URL"
            return "${AGSBX_EXIT_INPUT_ERR:-2}"
          }
          case "$dec_ui" in
            *':'*)
              method="${dec_ui%%:*}"
              pass="${dec_ui#*:}"
              ;;
            *)
              agsbx_log_err "decoded Shadowsocks userinfo missing method:password delimiter"
              return "${AGSBX_EXIT_INPUT_ERR:-2}"
              ;;
          esac
          ;;
      esac
      method=$(agsbx_to_lower "$method") || return 2
      case "$method" in
        aes-128-gcm|aes-256-gcm|chacha20-ietf-poly1305|xchacha20-ietf-poly1305|2022-blake3-aes-128-gcm|2022-blake3-aes-256-gcm|2022-blake3-chacha20-poly1305) ;;
        *)
          agsbx_log_err "unsupported Shadowsocks cipher in secondary URL: ${method}"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
          ;;
      esac
      rc_ctrl=0; agsbx_str_has_ctrl "$pass" || rc_ctrl=$?
      if [ -z "$pass" ] || [ "$rc_ctrl" -ne 1 ]; then
        agsbx_log_err "invalid Shadowsocks password in secondary URL"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      has_auth='yes'
      ;;

    socks5|http)
      if [ -n "$userinfo" ]; then
        case "$userinfo" in
          *':'*)
            user=$(agsbx_dec_uri_component "${userinfo%%:*}") || return 2
            pass=$(agsbx_dec_uri_component "${userinfo#*:}") || return 2
            ;;
          *)
            if [ "$scheme" = 'socks5' ]; then
              dec_ui=$(printf '%s' "$userinfo" | agsbx_dec_b64_compat 2>/dev/null) || {
                agsbx_log_err "invalid SOCKS5 userinfo encoding"
                return "${AGSBX_EXIT_INPUT_ERR:-2}"
              }
              case "$dec_ui" in
                *':'*)
                  user="${dec_ui%%:*}"
                  pass="${dec_ui#*:}"
                  ;;
                *)
                  agsbx_log_err "SOCKS5 userinfo must decode to username:password"
                  return "${AGSBX_EXIT_INPUT_ERR:-2}"
                  ;;
              esac
            else
              agsbx_log_err "HTTP(S) secondary URL userinfo must be user:pass"
              return "${AGSBX_EXIT_INPUT_ERR:-2}"
            fi
            ;;
        esac
        rc_ctrl=0; agsbx_str_has_ctrl "$user" || rc_ctrl=$?
        [ "$rc_ctrl" -eq 1 ] || return 2
        rc_ctrl=0; agsbx_str_has_ctrl "$pass" || rc_ctrl=$?
        [ "$rc_ctrl" -eq 1 ] || return 2
        [ -n "$user" ] || { agsbx_log_err "empty username in ${scheme} secondary URL"; return 2; }
        has_auth='yes'
      fi
      ;;

    vless|trojan)
      if [ -z "$userinfo" ]; then
        agsbx_log_err "${scheme} secondary URL missing credentials"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      if [ "$scheme" = 'vless' ]; then
        uuid=$(agsbx_dec_uri_component "$userinfo") || return 2
        if ! agsbx_valid_uuid "$uuid"; then
          agsbx_log_err "invalid UUID in VLESS secondary URL"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        fi
        if agsbx_kv_has SEC_PARSE_Q 'q.encryption'; then
          _agsbx_kv_get_into SEC_PARSE_Q 'q.encryption' encryption || encryption='none'
        fi
        if [ "$encryption" != 'none' ]; then
          agsbx_log_err "unsupported VLESS secondary encryption mode (expected none)"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        fi
        if agsbx_kv_has SEC_PARSE_Q 'q.flow'; then
          _agsbx_kv_get_into SEC_PARSE_Q 'q.flow' flow || flow=''
          case "$flow" in
            ''|xtls-rprx-vision|xtls-rprx-vision-udp443) ;;
            *)
              agsbx_log_err "unsupported VLESS secondary flow: ${flow}"
              return "${AGSBX_EXIT_INPUT_ERR:-2}"
              ;;
          esac
        fi
        security='none'
      else
        pass=$(agsbx_dec_uri_component "$userinfo") || return 2
        rc_ctrl=0; agsbx_str_has_ctrl "$pass" || rc_ctrl=$?
        if [ -z "$pass" ] || [ "$rc_ctrl" -ne 1 ]; then
          agsbx_log_err "invalid Trojan password in secondary URL"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        fi
        security='tls'
      fi

      if agsbx_kv_has SEC_PARSE_Q 'q.security'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.security' qv || qv=''
        security=$(agsbx_to_lower "$qv") || return 2
      fi
      case "$security" in
        none)    tls_enabled='false' ;;
        tls)     tls_enabled='true' ;;
        reality) tls_enabled='true' ;;
        *)
          agsbx_log_err "unsupported security mode in ${scheme} secondary URL: ${security}"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
          ;;
      esac

      if agsbx_kv_has SEC_PARSE_Q 'q.type'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.type' qv || qv=''
        transport=$(agsbx_to_lower "$qv") || return 2
      fi
      case "$transport" in
        tcp|raw) transport='tcp' ;;
        ws|grpc) ;;
        *)
          agsbx_log_err "unsupported transport type in ${scheme} secondary URL: ${transport}"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
          ;;
      esac

      if agsbx_kv_has SEC_PARSE_Q 'q.fp'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.fp' fp || fp=''
      fi
      if agsbx_kv_has SEC_PARSE_Q 'q.alpn'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.alpn' alpn || alpn=''
      fi
      if [ "$security" = 'reality' ]; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.pbk' pbk || pbk=''
        _agsbx_kv_get_into SEC_PARSE_Q 'q.sid' sid || sid=''
        _agsbx_kv_get_into SEC_PARSE_Q 'q.spx' spx || spx=''
        if ! agsbx_secrets_valid_reality_key "$pbk" || [ -z "$sni" ]; then
          agsbx_log_err "REALITY secondary URL requires valid pbk and sni"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        fi
        if [ -n "$sid" ] && ! agsbx_secrets_valid_short_id "$sid"; then
          agsbx_log_err "invalid REALITY sid in secondary URL"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        fi
        [ -n "$fp" ] || fp='chrome'
      fi

      if [ "$transport" = 'ws' ]; then
        if agsbx_kv_has SEC_PARSE_Q 'q.path'; then
          _agsbx_kv_get_into SEC_PARSE_Q 'q.path' path || path='/'
        fi
        case "$path" in /*) ;; *) path="/${path}" ;; esac
        if agsbx_kv_has SEC_PARSE_Q 'q.host'; then
          _agsbx_kv_get_into SEC_PARSE_Q 'q.host' host || host=''
        fi
      elif [ "$transport" = 'grpc' ]; then
        if agsbx_kv_has SEC_PARSE_Q 'q.servicename'; then
          _agsbx_kv_get_into SEC_PARSE_Q 'q.servicename' service_name || service_name=''
        fi
        if [ -z "$service_name" ]; then
          agsbx_log_err "gRPC secondary URL requires serviceName"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        fi
        if agsbx_kv_has SEC_PARSE_Q 'q.mode'; then
          _agsbx_kv_get_into SEC_PARSE_Q 'q.mode' qv || qv='gun'
          grpc_mode=$(agsbx_to_lower "$qv") || return 2
          case "$grpc_mode" in gun|multi) ;; *) return 2 ;; esac
        fi
        if agsbx_kv_has SEC_PARSE_Q 'q.authority'; then
          _agsbx_kv_get_into SEC_PARSE_Q 'q.authority' grpc_authority || grpc_authority=''
        fi
      fi
      has_auth='yes'
      ;;

    hysteria2)
      if [ -z "$userinfo" ]; then
        agsbx_log_err "Hysteria2 secondary URL missing password"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      pass=$(agsbx_dec_uri_component "$userinfo") || return 2
      rc_ctrl=0; agsbx_str_has_ctrl "$pass" || rc_ctrl=$?
      if [ -z "$pass" ] || [ "$rc_ctrl" -ne 1 ]; then
        agsbx_log_err "invalid Hysteria2 password in secondary URL"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      if agsbx_kv_has SEC_PARSE_Q 'q.obfs'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.obfs' qv || qv=''
        obfs=$(agsbx_to_lower "$qv") || return 2
        if [ -n "$obfs" ] && [ "$obfs" != 'none' ]; then
          if [ "$obfs" != 'salamander' ]; then
            agsbx_log_err "unsupported Hysteria2 obfs type: ${obfs}"
            return "${AGSBX_EXIT_INPUT_ERR:-2}"
          fi
          _agsbx_kv_get_into SEC_PARSE_Q 'q.obfs_password' obfs_pass || obfs_pass=''
          if [ -z "$obfs_pass" ]; then
            agsbx_log_err "Hysteria2 obfs=salamander requires obfs-password"
            return "${AGSBX_EXIT_INPUT_ERR:-2}"
          fi
        else
          obfs=''
        fi
      fi
      if agsbx_kv_has SEC_PARSE_Q 'q.mport'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.mport' mport || mport=''
        if [ -n "$mport" ] && ! agsbx_valid_port_range "$mport" 1 0; then
          agsbx_log_err "invalid Hysteria2 mport range in secondary URL"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        fi
      fi
      if agsbx_kv_has SEC_PARSE_Q 'q.alpn'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.alpn' alpn || alpn=''
      fi
      if agsbx_kv_has SEC_PARSE_Q 'q.fp'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.fp' fp || fp=''
      fi
      has_auth='yes'
      ;;

    wireguard)
      if [ -z "$userinfo" ]; then
        agsbx_log_err "WireGuard secondary URL missing private key"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      qv=$(agsbx_dec_uri_component "$userinfo") || return 2
      wg_priv=$(_agsbx_sec_normalize_wg_key "$qv") || {
        agsbx_log_err "invalid WireGuard private key in secondary URL"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      }
      _agsbx_kv_get_into SEC_PARSE_Q 'q.publickey' qv || qv=''
      wg_pub=$(_agsbx_sec_normalize_wg_key "$qv") || {
        agsbx_log_err "WireGuard secondary URL requires valid 32-byte publickey"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      }
      if agsbx_kv_has SEC_PARSE_Q 'q.presharedkey'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.presharedkey' qv || qv=''
        if [ -n "$qv" ]; then
          wg_psk=$(_agsbx_sec_normalize_wg_key "$qv") || {
            agsbx_log_err "invalid WireGuard presharedkey in secondary URL"
            return "${AGSBX_EXIT_INPUT_ERR:-2}"
          }
        fi
      fi
      if agsbx_kv_has SEC_PARSE_Q 'q.address'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.address' wg_addr || wg_addr='172.16.0.2/32'
      fi
      if ! _agsbx_sec_valid_cidr_csv "$wg_addr"; then
        agsbx_log_err "invalid WireGuard address CIDR in secondary URL"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      if agsbx_kv_has SEC_PARSE_Q 'q.mtu'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.mtu' wg_mtu || wg_mtu='1280'
        if ! [[ "$wg_mtu" =~ $re_mtu ]] || [ "$wg_mtu" -lt 1280 ] || [ "$wg_mtu" -gt 1500 ]; then
          agsbx_log_err "WireGuard MTU must be 1280..1500"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        fi
      fi
      if agsbx_kv_has SEC_PARSE_Q 'q.reserved'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.reserved' qv || qv=''
        wg_reserved=$(_agsbx_sec_normalize_wg_reserved "$qv") || {
          agsbx_log_err "invalid WireGuard reserved parameter in secondary URL"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        }
      fi
      if agsbx_kv_has SEC_PARSE_Q 'q.keepalive'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.keepalive' wg_keepalive || wg_keepalive='0'
        if ! [[ "$wg_keepalive" =~ $re_ka ]] || [ "$wg_keepalive" -gt 65535 ]; then
          agsbx_log_err "invalid WireGuard keepalive value"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        fi
      fi
      if agsbx_kv_has SEC_PARSE_Q 'q.dns'; then
        _agsbx_kv_get_into SEC_PARSE_Q 'q.dns' wg_dns || wg_dns=''
      fi
      has_auth='yes'
      ;;
  esac

  agsbx_kv_clear SEC_PARSE_Q || true

  # Persist canonical parsed fields into out_ns
  agsbx_kv_set "$out_ns" 'scheme' "$scheme" || return 1
  agsbx_kv_set "$out_ns" 'server' "$server" || return 1
  agsbx_kv_set "$out_ns" 'port' "$port" || return 1
  agsbx_kv_set "$out_ns" 'has_auth' "$has_auth" || return 1
  agsbx_kv_set "$out_ns" 'username' "$user" || return 1
  agsbx_kv_set "$out_ns" 'password' "$pass" || return 1
  agsbx_kv_set "$out_ns" 'method' "$method" || return 1
  agsbx_kv_set "$out_ns" 'uuid' "$uuid" || return 1
  agsbx_kv_set "$out_ns" 'flow' "$flow" || return 1
  agsbx_kv_set "$out_ns" 'security' "$security" || return 1
  agsbx_kv_set "$out_ns" 'tls_enabled' "$tls_enabled" || return 1
  agsbx_kv_set "$out_ns" 'transport' "$transport" || return 1
  agsbx_kv_set "$out_ns" 'sni' "$sni" || return 1
  agsbx_kv_set "$out_ns" 'fp' "$fp" || return 1
  agsbx_kv_set "$out_ns" 'pbk' "$pbk" || return 1
  agsbx_kv_set "$out_ns" 'sid' "$sid" || return 1
  agsbx_kv_set "$out_ns" 'spx' "$spx" || return 1
  agsbx_kv_set "$out_ns" 'alpn' "$alpn" || return 1
  agsbx_kv_set "$out_ns" 'path' "$path" || return 1
  agsbx_kv_set "$out_ns" 'host' "$host" || return 1
  agsbx_kv_set "$out_ns" 'service_name' "$service_name" || return 1
  agsbx_kv_set "$out_ns" 'grpc_mode' "$grpc_mode" || return 1
  agsbx_kv_set "$out_ns" 'grpc_authority' "$grpc_authority" || return 1
  agsbx_kv_set "$out_ns" 'insecure' "$insecure" || return 1
  agsbx_kv_set "$out_ns" 'pin_sha256' "$pin_sha256" || return 1
  agsbx_kv_set "$out_ns" 'obfs' "$obfs" || return 1
  agsbx_kv_set "$out_ns" 'obfs_pass' "$obfs_pass" || return 1
  agsbx_kv_set "$out_ns" 'mport' "$mport" || return 1
  agsbx_kv_set "$out_ns" 'network' "$network" || return 1
  agsbx_kv_set "$out_ns" 'wg_priv' "$wg_priv" || return 1
  agsbx_kv_set "$out_ns" 'wg_pub' "$wg_pub" || return 1
  agsbx_kv_set "$out_ns" 'wg_psk' "$wg_psk" || return 1
  agsbx_kv_set "$out_ns" 'wg_addr' "$wg_addr" || return 1
  agsbx_kv_set "$out_ns" 'wg_mtu' "$wg_mtu" || return 1
  agsbx_kv_set "$out_ns" 'wg_reserved' "$wg_reserved" || return 1
  agsbx_kv_set "$out_ns" 'wg_allowed' "$wg_allowed" || return 1
  agsbx_kv_set "$out_ns" 'wg_keepalive' "$wg_keepalive" || return 1
  agsbx_kv_set "$out_ns" 'wg_dns' "$wg_dns" || return 1
  return 0
}

# --- 3. Protocol Tag Mapping & Backend Selection ---

# Map (core, protocol_id) -> inbound tag inside that core's config
agsbx_sec_inbound_tag() {
  local core="${1:-}"
  local proto="${2:-}"
  case "${core}:${proto}" in
    xray:vlpt)      printf 'reality-vision\n' ;;
    xray:xhpt)      printf 'xhttp-reality\n' ;;
    xray:xhypt)     printf 'hy2-xr\n' ;;
    xray:vxpt)      printf 'vless-xhttp\n' ;;
    xray:vwpt)      printf 'vless-ws\n' ;;
    xray:xvcdnpt)   printf 'vlessenc-xhttp-cdn\n' ;;
    xray:xvargopt)  printf 'vlessenc-xhttp-argo\n' ;;
    xray:xdns)      printf 'vless-kcp-xdns\n' ;;
    xray:xicmp)     printf 'vless-kcp-xicmp\n' ;;
    xray:xdrive)    printf 'vless-xdrive\n' ;;
    xray:vmpt)      printf 'vmess-xr\n' ;;
    xray:sopt)      printf 'socks5-xr\n' ;;
    singbox:shypt)  printf 'hy2-sb\n' ;;
    singbox:tupt)   printf 'tuic5-sb\n' ;;
    singbox:anpt)   printf 'anytls-sb\n' ;;
    singbox:arpt)   printf 'anyreality-sb\n' ;;
    singbox:sspt)   printf 'ss-2022\n' ;;
    singbox:vmpt)   printf 'vmess-sb\n' ;;
    singbox:sopt)   printf 'socks5-sb\n' ;;
    singbox:naive)  printf 'naive-secondary-in\n' ;;
    *) return 1 ;;
  esac
  return 0
}

_agsbx_sec_xray_can_native() {
  local ns="${1:-SEC_G}"
  local uot="${2:-off}"
  local scheme='' tls='' insecure='' security='' alpn='' transport='' grpc_mode=''

  _agsbx_kv_get_into "$ns" 'scheme' scheme || return 1
  _agsbx_kv_get_into "$ns" 'tls_enabled' tls || tls='false'
  _agsbx_kv_get_into "$ns" 'insecure' insecure || insecure='false'
  _agsbx_kv_get_into "$ns" 'security' security || security='none'
  _agsbx_kv_get_into "$ns" 'alpn' alpn || alpn=''
  _agsbx_kv_get_into "$ns" 'transport' transport || transport='tcp'
  _agsbx_kv_get_into "$ns" 'grpc_mode' grpc_mode || grpc_mode='gun'

  [ "$uot" != 'on' ] || return 1
  [ "$insecure" != 'true' ] || return 1
  if [ "$scheme" = 'http' ] && [ "$tls" = 'true' ]; then
    return 1
  fi
  if [ "$security" = 'reality' ] && [ -n "$alpn" ]; then
    return 1
  fi
  if [ "$transport" = 'grpc' ]; then
    case "$grpc_mode" in gun|multi) ;; *) return 1 ;; esac
  fi
  return 0
}

_agsbx_sec_singbox_can_native() {
  local ns="${1:-SEC_G}"
  local uot="${2:-off}"
  local scheme='' flow='' spx='' transport='' grpc_mode='' grpc_auth='' fp=''

  _agsbx_kv_get_into "$ns" 'scheme' scheme || return 1
  _agsbx_kv_get_into "$ns" 'flow' flow || flow=''
  _agsbx_kv_get_into "$ns" 'spx' spx || spx=''
  _agsbx_kv_get_into "$ns" 'transport' transport || transport='tcp'
  _agsbx_kv_get_into "$ns" 'grpc_mode' grpc_mode || grpc_mode='gun'
  _agsbx_kv_get_into "$ns" 'grpc_authority' grpc_auth || grpc_auth=''
  _agsbx_kv_get_into "$ns" 'fp' fp || fp=''

  case "$flow" in ''|xtls-rprx-vision) ;; *) return 1 ;; esac
  [ -z "$spx" ] || return 1
  if [ "$transport" = 'grpc' ]; then
    [ "$grpc_mode" = 'gun' ] && [ -z "$grpc_auth" ] || return 1
  fi
  if [ "$uot" = 'on' ] && [ "$scheme" != 'ss' ]; then
    return 1
  fi
  if [ "$scheme" = 'hysteria2' ]; then
    case "$fp" in ''|chrome) ;; *) return 1 ;; esac
  fi
  return 0
}

# Allocate one unique privileged loopback port (< ip_unprivileged_port_start, <=1023, !=443/80/53/22)
_agsbx_sec_alloc_bridge_port() {
  local used_ports="${1:-}"
  local threshold='' upper=1023 cand='' attempt=0 busy_rc=0

  if [ -n "${AGSBX_UNPRIVILEGED_PORT_START:-}" ]; then
    threshold="$AGSBX_UNPRIVILEGED_PORT_START"
  elif [ -r /proc/sys/net/ipv4/ip_unprivileged_port_start ]; then
    IFS= read -r threshold < /proc/sys/net/ipv4/ip_unprivileged_port_start || threshold=''
  elif command -v sysctl >/dev/null 2>&1; then
    threshold=$(sysctl -n net.ipv4.ip_unprivileged_port_start 2>/dev/null) || threshold=''
  fi
  case "$threshold" in
    ''|*[!0-9]*)
      agsbx_log_err "cannot verify net.ipv4.ip_unprivileged_port_start for loopback bridge port protection"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
  esac
  if [ "$threshold" -le 200 ]; then
    agsbx_log_err "low ports are not privileged (ip_unprivileged_port_start=${threshold}); refusing unprivileged bridge port"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  upper=$(( threshold - 1 ))
  [ "$upper" -le 1023 ] || upper=1023

  while [ "$attempt" -lt 64 ]; do
    attempt=$(( attempt + 1 ))
    cand=$(( 200 + (RANDOM % (upper - 200 + 1)) ))
    case "$cand" in
      22|53|80|443) continue ;;
    esac
    case " ${used_ports} " in
      *" ${cand} "*) continue ;;
    esac
    busy_rc=0
    agsbx_sys_port_in_use tcp "$cand" || busy_rc=$?
    if [ "$busy_rc" -eq 1 ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done

  # Deterministic fallback sweep across 200..upper
  cand=200
  while [ "$cand" -le "$upper" ]; do
    case "$cand" in
      22|53|80|443) cand=$(( cand + 1 )); continue ;;
    esac
    case " ${used_ports} " in
      *" ${cand} "*) cand=$(( cand + 1 )); continue ;;
    esac
    busy_rc=0
    agsbx_sys_port_in_use tcp "$cand" || busy_rc=$?
    if [ "$busy_rc" -eq 1 ]; then
      printf '%s\n' "$cand"
      return 0
    fi
    cand=$(( cand + 1 ))
  done

  agsbx_log_err "unable to allocate free privileged loopback bridge port (200..${upper})"
  return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
}

# --- 4. Plan & Stage Secondary State & Bridge/Sidecar Credentials ---

# Resolve all active B1..B16 secondary groups from SPEC + options, enforce backend compatibility,
# dynamically add `singbox` to SPEC.cores if any bridge/sidecar is needed, allocate privileged
# loopback bridge/sidecar ports + CSPRNG secrets, and write staged files under:
#   <stage_state_dir>/index.kv, <stage_state_dir>/b<1..16>.kv
#   <stage_sec_dir>/secondary-bridges.kv, <stage_sec_dir>/naive-sidecar.kv
# Args: $1=stage_state_dir, $2=stage_sec_dir, $3=existing_sec_dir(opt for cred reuse on rep)
agsbx_sec_plan_and_stage() {
  local IFS=$' \t\n'
  local stage_state_dir="${1:-}"
  local stage_sec_dir="${2:-}"
  local existing_sec_dir="${3:-}"
  local idx=1 g='' selected='' p='' owner='' resolved=''
  local active_groups='' sec_has_legacy='no' raw_url='' uot='off'
  local g_protos='' g_xray_protos='' g_sb_protos='' g_has_mita='no' g_has_naive='no'
  local xr_be='none' sb_be='none' mita_be='none' naive_be='none'
  local any_sb_needed='no' any_xr_bridge='no' any_mita_bridge='no' any_naive_sidecar='no'
  local bridge_ports='' used_ports='' b_port='' b_pass='' n_port='' n_pass='' n_group=''
  local scheme='' existing_bridge_ok='no' existing_naive_ok='no' cur_cores=''

  [ -n "$stage_state_dir" ] && [ -n "$stage_sec_dir" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"

  _agsbx_kv_get_into SPEC 'protocols' selected || selected=''

  # Collect existing planned ports to avoid collisions
  for p in $selected; do
    local pp=''
    _agsbx_kv_get_into PLAN "port.${p}" pp || pp=''
    [ -z "$pp" ] || used_ports="${used_ports}${used_ports:+ }${pp}"
  done

  if [ "$(agsbx_opt_state 'secp')" = 'value' ] || [ "$(agsbx_opt_state 'securl')" = 'value' ]; then
    sec_has_legacy='yes'
  fi

  if [ -n "$existing_sec_dir" ] && [ -f "${existing_sec_dir}/secondary-bridges.kv" ] && [ ! -L "${existing_sec_dir}/secondary-bridges.kv" ]; then
    if agsbx_kv_load "${existing_sec_dir}/secondary-bridges.kv" SEC_OLD_BR 'secondary_bridges' 1 2>/dev/null; then
      existing_bridge_ok='yes'
    fi
  fi
  if [ -n "$existing_sec_dir" ] && [ -f "${existing_sec_dir}/naive-sidecar.kv" ] && [ ! -L "${existing_sec_dir}/naive-sidecar.kv" ]; then
    if agsbx_kv_load "${existing_sec_dir}/naive-sidecar.kv" SEC_OLD_NV 'naive_sidecar' 1 2>/dev/null; then
      existing_naive_ok='yes'
    fi
  fi

  agsbx_kv_clear SEC_IDX_OUT || return 1
  agsbx_kv_clear SEC_BR_OUT || return 1
  agsbx_kv_clear SEC_NV_OUT || return 1

  idx=1
  while [ "$idx" -le 16 ]; do
    local g_en=''
    g="b${idx}"
    _agsbx_kv_get_into SPEC "secondary.${g}.enabled" g_en || g_en=''
    if [ "$g_en" != 'yes' ]; then
      idx=$(( idx + 1 ))
      continue
    fi

    _agsbx_kv_get_into SPEC "secondary.${g}.uot" uot || uot='off'
    raw_url=''
    if [ "$sec_has_legacy" = 'yes' ] && [ "$idx" -eq 1 ]; then
      [ "$(agsbx_opt_state 'securl')" = 'value' ] && { raw_url=$(agsbx_opt_get 'securl') || return 2; }
    else
      [ "$(agsbx_opt_state "securl${idx}")" = 'value' ] && { raw_url=$(agsbx_opt_get "securl${idx}") || return 2; }
    fi
    if [ -z "$raw_url" ]; then
      agsbx_log_err "secondary group ${g} requires securl${idx} (non-interactive mode)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi

    agsbx_sec_parse_url "$raw_url" SEC_CUR || return $?
    _agsbx_kv_get_into SEC_CUR 'scheme' scheme || return 2

    if [ "$uot" = 'on' ] && [ "$scheme" != 'ss' ]; then
      agsbx_log_err "secuot${idx}=on is only supported for Shadowsocks (ss://) upstream"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi

    g_protos=''
    g_xray_protos=''
    g_sb_protos=''
    g_has_mita='no'
    g_has_naive='no'
    for p in $selected; do
      _agsbx_kv_get_into SPEC "secondary.owner.${p}" owner || owner=''
      [ "$owner" = "$g" ] || continue
      g_protos="${g_protos}${g_protos:+ }${p}"
      resolved=$(agsbx_proto_resolve_core "$p" "$selected") || return 3
      case "$resolved" in
        xray)    g_xray_protos="${g_xray_protos}${g_xray_protos:+ }${p}" ;;
        singbox) g_sb_protos="${g_sb_protos}${g_sb_protos:+ }${p}" ;;
        mita)    g_has_mita='yes' ;;
        caddy)   g_has_naive='yes' ;;
      esac
    done

    [ -n "$g_protos" ] || {
      agsbx_log_err "secondary group ${g} matched zero enabled protocols"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    }

    xr_be='none'
    sb_be='none'
    mita_be='none'
    naive_be='none'
    b_port=''

    if [ -n "$g_sb_protos" ]; then
      if ! _agsbx_sec_singbox_can_native SEC_CUR "$uot"; then
        agsbx_log_err "secondary group ${g} parameters cannot be faithfully represented by Sing-box"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      sb_be='native'
    fi

    if [ -n "$g_xray_protos" ]; then
      if _agsbx_sec_xray_can_native SEC_CUR "$uot"; then
        xr_be='native'
      else
        if ! _agsbx_sec_singbox_can_native SEC_CUR "$uot"; then
          agsbx_log_err "secondary group ${g} requires Sing-box bridge, but parameters are unsupported by Sing-box"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        fi
        xr_be='bridge'
        any_xr_bridge='yes'
        any_sb_needed='yes'
      fi
    fi

    if [ "$g_has_mita" = 'yes' ]; then
      if [ "$scheme" = 'socks5' ] && [ "$uot" = 'off' ]; then
        mita_be='native'
      else
        if ! _agsbx_sec_singbox_can_native SEC_CUR "$uot"; then
          agsbx_log_err "secondary group ${g} for Mieru requires Sing-box bridge, but parameters are unsupported by Sing-box"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        fi
        mita_be='bridge'
        any_mita_bridge='yes'
        any_sb_needed='yes'
      fi
    fi

    if [ "$g_has_naive" = 'yes' ]; then
      if ! _agsbx_sec_singbox_can_native SEC_CUR "$uot"; then
        agsbx_log_err "secondary group ${g} for NaiveProxy requires Sing-box sidecar, but parameters are unsupported by Sing-box"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      naive_be='sidecar'
      any_naive_sidecar='yes'
      any_sb_needed='yes'
      n_group="$g"
    fi

    # Allocate loopback SOCKS5 bridge port + CSPRNG credential if Xray or Mita bridges through Sing-box
    if [ "$xr_be" = 'bridge' ] || [ "$mita_be" = 'bridge' ]; then
      b_port=$(_agsbx_sec_alloc_bridge_port "$used_ports") || return $?
      used_ports="${used_ports}${used_ports:+ }${b_port}"
      bridge_ports="${bridge_ports}${bridge_ports:+ }${b_port}"
      b_pass=''
      if [ "$existing_bridge_ok" = 'yes' ]; then
        _agsbx_kv_get_into SEC_OLD_BR "${g}.pass" b_pass || b_pass=''
        case "$b_pass" in
          ''|*[!0-9a-f]*) b_pass='' ;;
          *) [ "${#b_pass}" -eq 48 ] || b_pass='' ;;
        esac
      fi
      if [ -z "$b_pass" ]; then
        b_pass=$(agsbx_secrets_rand_hex 24) || return 1
      fi
      agsbx_kv_set SEC_BR_OUT "${g}.user" "$AGSBX_SEC_BRIDGE_USER" || return 1
      agsbx_kv_set SEC_BR_OUT "${g}.pass" "$b_pass" || return 1
      agsbx_kv_set SEC_BR_OUT "${g}.port" "$b_port" || return 1
    fi

    # Allocate loopback HTTP sidecar port + CSPRNG credential for NaiveProxy (reuse existing port on rep when valid)
    if [ "$naive_be" = 'sidecar' ]; then
      n_port=''
      if [ "$existing_naive_ok" = 'yes' ]; then
        local old_np='' old_np_used='no'
        _agsbx_kv_get_into SEC_OLD_NV 'port' old_np || old_np=''
        case " ${used_ports} " in *" ${old_np} "*) old_np_used='yes' ;; esac
        if agsbx_valid_port "$old_np" && [ "$old_np" -le 1023 ] && [ "$old_np_used" = 'no' ]; then
          local np_busy_rc=0 sb_mpid=''
          agsbx_sys_port_in_use tcp "$old_np" || np_busy_rc=$?
          if [ "$np_busy_rc" -eq 1 ]; then
            n_port="$old_np"
          elif [ "$np_busy_rc" -eq 0 ] && agsbx_svc_inspect singbox SEC_OLD_SB 2>/dev/null; then
            _agsbx_kv_get_into SEC_OLD_SB 'main_pid' sb_mpid || sb_mpid='0'
            if agsbx_proc_valid_pid "$sb_mpid" && agsbx_sys_pid_listens_port "$sb_mpid" tcp "$old_np" 2>/dev/null; then
              n_port="$old_np"
            fi
          fi
        fi
      fi
      if [ -z "$n_port" ]; then
        n_port=$(_agsbx_sec_alloc_bridge_port "$used_ports") || return $?
      fi
      used_ports="${used_ports}${used_ports:+ }${n_port}"
      bridge_ports="${bridge_ports}${bridge_ports:+ }${n_port}"
      n_pass=''
      if [ "$existing_naive_ok" = 'yes' ]; then
        _agsbx_kv_get_into SEC_OLD_NV 'pass' n_pass || n_pass=''
        case "$n_pass" in
          ''|*[!0-9a-f]*) n_pass='' ;;
          *) [ "${#n_pass}" -eq 48 ] || n_pass='' ;;
        esac
      fi
      if [ -z "$n_pass" ]; then
        n_pass=$(agsbx_secrets_rand_hex 24) || return 1
      fi
      agsbx_kv_set SEC_NV_OUT 'user' "$AGSBX_SEC_NAIVE_USER" || return 1
      agsbx_kv_set SEC_NV_OUT 'pass' "$n_pass" || return 1
      agsbx_kv_set SEC_NV_OUT 'port' "$n_port" || return 1
      agsbx_kv_set SEC_NV_OUT 'group' "$g" || return 1
    fi

    # Persist per-group state file (state/secondary/b<N>.kv)
    agsbx_fs_ensure_dir "$stage_state_dir" 0700 "${AGSBX_ROOT:-$stage_state_dir}" || return 1
    agsbx_kv_set SEC_CUR 'group' "$g" || return 1
    agsbx_kv_set SEC_CUR 'uot' "$uot" || return 1
    agsbx_kv_set SEC_CUR 'protos' "$g_protos" || return 1
    agsbx_kv_set SEC_CUR 'xray_protos' "$g_xray_protos" || return 1
    agsbx_kv_set SEC_CUR 'singbox_protos' "$g_sb_protos" || return 1
    agsbx_kv_set SEC_CUR 'has_mita' "$g_has_mita" || return 1
    agsbx_kv_set SEC_CUR 'has_naive' "$g_has_naive" || return 1
    agsbx_kv_set SEC_CUR 'xray_backend' "$xr_be" || return 1
    agsbx_kv_set SEC_CUR 'singbox_backend' "$sb_be" || return 1
    agsbx_kv_set SEC_CUR 'mita_backend' "$mita_be" || return 1
    agsbx_kv_set SEC_CUR 'naive_backend' "$naive_be" || return 1
    agsbx_kv_set SEC_CUR 'bridge_port' "$b_port" || return 1
    local cur_n_port=''
    [ "$naive_be" = 'sidecar' ] && cur_n_port="$n_port"
    agsbx_kv_set SEC_CUR 'naive_sidecar_port' "$cur_n_port" || return 1
    agsbx_kv_write "${stage_state_dir}/${g}.kv" SEC_CUR 'secondary_group' 1 0600 || return 1

    active_groups="${active_groups}${active_groups:+ }${g}"
    agsbx_kv_set SEC_IDX_OUT "${g}.enabled" 'yes' || return 1
    agsbx_kv_set SEC_IDX_OUT "${g}.scheme" "$scheme" || return 1
    agsbx_kv_set SEC_IDX_OUT "${g}.uot" "$uot" || return 1
    agsbx_kv_set SEC_IDX_OUT "${g}.protos" "$g_protos" || return 1
    agsbx_kv_set SEC_IDX_OUT "${g}.xray_backend" "$xr_be" || return 1
    agsbx_kv_set SEC_IDX_OUT "${g}.singbox_backend" "$sb_be" || return 1
    agsbx_kv_set SEC_IDX_OUT "${g}.mita_backend" "$mita_be" || return 1
    agsbx_kv_set SEC_IDX_OUT "${g}.naive_backend" "$naive_be" || return 1
    agsbx_kv_set SEC_IDX_OUT "${g}.bridge_port" "$b_port" || return 1

    idx=$(( idx + 1 ))
  done

  if [ -z "$active_groups" ]; then
    return 0
  fi

  agsbx_fs_ensure_dir "$stage_state_dir" 0700 "${AGSBX_ROOT:-$stage_state_dir}" || return 1
  agsbx_fs_ensure_dir "$stage_sec_dir" 0700 "${AGSBX_ROOT:-$stage_sec_dir}" || return 1

  agsbx_kv_set SEC_IDX_OUT 'groups' "$active_groups" || return 1
  agsbx_kv_set SEC_IDX_OUT 'dns_policy' 'remote-forward-v1' || return 1
  agsbx_kv_set SEC_IDX_OUT 'needs_singbox' "$any_sb_needed" || return 1
  agsbx_kv_set SEC_IDX_OUT 'xray_needs_bridge' "$any_xr_bridge" || return 1
  agsbx_kv_set SEC_IDX_OUT 'mita_needs_bridge' "$any_mita_bridge" || return 1
  agsbx_kv_set SEC_IDX_OUT 'naive_needs_sidecar' "$any_naive_sidecar" || return 1
  agsbx_kv_set SEC_IDX_OUT 'naive_sidecar_port' "$n_port" || return 1
  agsbx_kv_set SEC_IDX_OUT 'naive_sidecar_group' "$n_group" || return 1
  agsbx_kv_set SEC_IDX_OUT 'bridge_ports' "$bridge_ports" || return 1
  agsbx_kv_write "${stage_state_dir}/index.kv" SEC_IDX_OUT 'secondary_index' 1 0600 || return 1

  if [ "$any_xr_bridge" = 'yes' ] || [ "$any_mita_bridge" = 'yes' ]; then
    agsbx_kv_write "${stage_sec_dir}/secondary-bridges.kv" SEC_BR_OUT 'secondary_bridges' 1 0600 || return 1
  fi
  if [ "$any_naive_sidecar" = 'yes' ]; then
    agsbx_kv_write "${stage_sec_dir}/naive-sidecar.kv" SEC_NV_OUT 'naive_sidecar' 1 0600 || return 1
  fi

  # Dynamically add `singbox` to SPEC.cores if secondary bridge/sidecar requires it
  if [ "$any_sb_needed" = 'yes' ]; then
    _agsbx_kv_get_into SPEC 'cores' cur_cores || cur_cores=''
    case " ${cur_cores} " in
      *' singbox '*) ;;
      *)
        cur_cores="${cur_cores}${cur_cores:+ }singbox"
        agsbx_kv_set SPEC 'cores' "$cur_cores" || return 1
        ;;
    esac
    agsbx_kv_set SPEC 'core.singbox.required' 'yes' || return 1
  fi

  return 0
}

# --- 5. Tri-State Bridge Dependency Verifier (#36: Fail Closed, Never Silent Direct) ---

# Inspect on-disk secondary state for corruption and verify whether `source_core` (`xray|mita|naive|any`)
# requires Sing-box loopback bridge/sidecar listeners.
# Returns:
#   0 = bridge/sidecar REQUIRED for `source_core` (and all required state files valid)
#   1 = cleanly NOT required for `source_core` (and no corrupt/orphan state files)
#   2 = CORRUPT / ORPHAN / MISSING state file -> FAIL CLOSED!
agsbx_sec_bridge_requirement() {
  local IFS=$' \t\n'
  local source_core="${1:-any}"
  local state_dir="${2:-${AGSBX_DIR_SECONDARY:-}}"
  local sec_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local idx_file='' entries='' entry='' base='' groups='' g=''
  local need_xr='no' need_mita='no' need_naive='no' b_port='' n_port=''
  local re_g='^b([1-9]|1[0-6])$'

  case "$source_core" in
    xray|mita|naive|any) ;;
    *) return 2 ;;
  esac
  [ -n "$state_dir" ] || return 2

  if [ ! -e "$state_dir" ] && [ ! -L "$state_dir" ]; then
    return 1
  fi
  if [ -L "$state_dir" ] || [ ! -d "$state_dir" ] || [ ! -r "$state_dir" ]; then
    agsbx_log_err "secondary state directory is unsafe or unreadable: ${state_dir} (#36)"
    return 2
  fi

  idx_file="${state_dir}/index.kv"
  entries=$(LC_ALL=C find "$state_dir" -mindepth 1 -maxdepth 1 2>/dev/null) || return 2
  if [ -z "$entries" ]; then
    return 1
  fi

  # Any file under state/secondary/ without a valid index.kv is corrupt/partial state -> fail closed!
  if [ ! -f "$idx_file" ] || [ -L "$idx_file" ]; then
    agsbx_log_err "secondary state files exist without valid index.kv; refusing silent direct fallback (#36)"
    return 2
  fi
  if ! agsbx_kv_load "$idx_file" SEC_REQ_IDX 'secondary_index' 1 2>/dev/null; then
    agsbx_log_err "corrupted secondary index.kv; refusing silent direct fallback (#36)"
    return 2
  fi

  # Verify no unrecognized/symlink files exist under state/secondary/
  while IFS= read -r entry; do
    [ -n "$entry" ] || continue
    base="${entry##*/}"
    if [ -L "$entry" ] || [ ! -f "$entry" ]; then
      agsbx_log_err "unsafe entry under state/secondary/: ${base} (#36)"
      return 2
    fi
    case "$base" in
      index.kv) ;;
      b*.kv)
        g="${base%.kv}"
        if ! [[ "$g" =~ $re_g ]]; then
          agsbx_log_err "invalid group state file under state/secondary/: ${base} (#36)"
          return 2
        fi
        ;;
      *)
        agsbx_log_err "unrecognized file under state/secondary/: ${base} (#36)"
        return 2
        ;;
    esac
  done <<EOF_SEC_ENT
$entries
EOF_SEC_ENT

  _agsbx_kv_get_into SEC_REQ_IDX 'groups' groups || groups=''
  if [ -z "$groups" ]; then
    agsbx_log_err "secondary index.kv lists zero groups; state corrupted (#36)"
    return 2
  fi

  # Verify every declared group file exists and loads cleanly
  for g in $groups; do
    if ! [[ "$g" =~ $re_g ]] || [ ! -f "${state_dir}/${g}.kv" ] || [ -L "${state_dir}/${g}.kv" ]; then
      agsbx_log_err "missing or unsafe group file ${state_dir}/${g}.kv (#36)"
      return 2
    fi
    if ! agsbx_kv_load "${state_dir}/${g}.kv" SEC_REQ_G 'secondary_group' 1 2>/dev/null; then
      agsbx_log_err "corrupted group file ${state_dir}/${g}.kv (#36)"
      return 2
    fi
    local xb='' mb='' nb='' bp=''
    _agsbx_kv_get_into SEC_REQ_G 'xray_backend' xb || xb='none'
    _agsbx_kv_get_into SEC_REQ_G 'mita_backend' mb || mb='none'
    _agsbx_kv_get_into SEC_REQ_G 'naive_backend' nb || nb='none'
    _agsbx_kv_get_into SEC_REQ_G 'bridge_port' bp || bp=''
    if [ "$xb" = 'bridge' ]; then
      need_xr='yes'
      agsbx_valid_port "$bp" || { agsbx_log_err "invalid bridge port for ${g} (#36)"; return 2; }
    fi
    if [ "$mb" = 'bridge' ]; then
      need_mita='yes'
      agsbx_valid_port "$bp" || { agsbx_log_err "invalid bridge port for ${g} (#36)"; return 2; }
    fi
    if [ "$nb" = 'sidecar' ]; then
      need_naive='yes'
      _agsbx_kv_get_into SEC_REQ_G 'naive_sidecar_port' n_port || n_port=''
      agsbx_valid_port "$n_port" || { agsbx_log_err "invalid naive sidecar port for ${g} (#36)"; return 2; }
    fi
  done

  if [ "$need_xr" = 'yes' ] || [ "$need_mita" = 'yes' ]; then
    if [ ! -f "${sec_dir}/secondary-bridges.kv" ] || [ -L "${sec_dir}/secondary-bridges.kv" ] \
      || ! agsbx_kv_load "${sec_dir}/secondary-bridges.kv" SEC_REQ_BR 'secondary_bridges' 1 2>/dev/null; then
      agsbx_log_err "missing or corrupt secrets/secondary-bridges.kv (#36)"
      return 2
    fi
  fi
  if [ "$need_naive" = 'yes' ]; then
    if [ ! -f "${sec_dir}/naive-sidecar.kv" ] || [ -L "${sec_dir}/naive-sidecar.kv" ] \
      || ! agsbx_kv_load "${sec_dir}/naive-sidecar.kv" SEC_REQ_NV 'naive_sidecar' 1 2>/dev/null; then
      agsbx_log_err "missing or corrupt secrets/naive-sidecar.kv (#36)"
      return 2
    fi
  fi

  case "$source_core" in
    xray)  [ "$need_xr" = 'yes' ] && return 0 || return 1 ;;
    mita)  [ "$need_mita" = 'yes' ] && return 0 || return 1 ;;
    naive) [ "$need_naive" = 'yes' ] && return 0 || return 1 ;;
    any)
      if [ "$need_xr" = 'yes' ] || [ "$need_mita" = 'yes' ] || [ "$need_naive" = 'yes' ]; then
        return 0
      fi
      return 1
      ;;
  esac
}

# List TCP loopback ports hosted by Sing-box for `source_core` (`xray|mita|naive|any`)
agsbx_sec_list_bridge_ports() {
  local IFS=$' \t\n'
  local source_core="${1:-any}"
  local state_dir="${2:-${AGSBX_DIR_SECONDARY:-}}"
  local groups='' g='' xb='' mb='' nb='' bp='' np='' out=''

  agsbx_kv_load "${state_dir}/index.kv" SEC_LP_IDX 'secondary_index' 1 2>/dev/null || return 1
  _agsbx_kv_get_into SEC_LP_IDX 'groups' groups || return 1
  for g in $groups; do
    agsbx_kv_load "${state_dir}/${g}.kv" SEC_LP_G 'secondary_group' 1 2>/dev/null || return 1
    _agsbx_kv_get_into SEC_LP_G 'xray_backend' xb || xb='none'
    _agsbx_kv_get_into SEC_LP_G 'mita_backend' mb || mb='none'
    _agsbx_kv_get_into SEC_LP_G 'naive_backend' nb || nb='none'
    _agsbx_kv_get_into SEC_LP_G 'bridge_port' bp || bp=''
    _agsbx_kv_get_into SEC_LP_G 'naive_sidecar_port' np || np=''
    case "$source_core" in
      xray)
        [ "$xb" = 'bridge' ] && [ -n "$bp" ] && out="${out}${out:+ }${bp}"
        ;;
      mita)
        [ "$mb" = 'bridge' ] && [ -n "$bp" ] && out="${out}${out:+ }${bp}"
        ;;
      naive)
        [ "$nb" = 'sidecar' ] && [ -n "$np" ] && out="${out}${out:+ }${np}"
        ;;
      any)
        if { [ "$xb" = 'bridge' ] || [ "$mb" = 'bridge' ]; } && [ -n "$bp" ]; then
          out="${out}${out:+ }${bp}"
        fi
        if [ "$nb" = 'sidecar' ] && [ -n "$np" ]; then
          out="${out}${out:+ }${np}"
        fi
        ;;
    esac
  done
  printf '%s\n' "$out"
  return 0
}

# Full #36 runtime check: verifies state integrity AND live Sing-box loopback listeners.
# Returns: 0 = required & healthy, 1 = cleanly not required, 2 = corrupt state OR bridge down (fail closed!)
agsbx_sec_check_bridge_state() {
  local IFS=$' \t\n'
  local source_core="${1:-any}"
  local state_dir="${2:-${AGSBX_DIR_SECONDARY:-}}"
  local sec_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local req_rc=0 insp_rc=0 active_st='' main_pid='' ports='' p='' listen_rc=0

  agsbx_sec_bridge_requirement "$source_core" "$state_dir" "$sec_dir" || req_rc=$?
  if [ "$req_rc" -eq 1 ]; then
    return 1
  elif [ "$req_rc" -ne 0 ]; then
    return 2
  fi

  agsbx_svc_inspect singbox SEC_BR_SVC || insp_rc=$?
  if [ "$insp_rc" -ne 0 ]; then
    agsbx_log_err "secondary bridge check failed: cannot inspect singbox service (#36)"
    return 2
  fi
  _agsbx_kv_get_into SEC_BR_SVC 'active_state' active_st || active_st='unknown'
  _agsbx_kv_get_into SEC_BR_SVC 'main_pid' main_pid || main_pid='0'
  if [ "$active_st" != 'active' ] || ! agsbx_proc_valid_pid "$main_pid"; then
    agsbx_log_err "secondary bridge check failed: singbox is not active (state=${active_st}, pid=${main_pid}) (#36)"
    return 2
  fi

  ports=$(agsbx_sec_list_bridge_ports "$source_core" "$state_dir") || return 2
  if [ -z "$ports" ]; then
    agsbx_log_err "secondary bridge check failed: no loopback bridge ports resolved for ${source_core} (#36)"
    return 2
  fi
  if ! agsbx_proc_is_alive "$main_pid"; then
    agsbx_log_err "secondary bridge check failed: singbox PID ${main_pid} is not alive (#36)"
    return 2
  fi
  # Batch TCP socket query once instead of running ss+awk per bridge port
  local tcp_list=''
  tcp_list=$(agsbx_sys_list_listening_ports tcp "${main_pid}:probe") || listen_rc=$?
  if [ "$listen_rc" -ne 0 ]; then
    agsbx_log_err "secondary bridge check failed: unable to query TCP listeners for singbox PID ${main_pid} (#36)"
    return 2
  fi
  for p in $ports; do
    case " ${tcp_list} " in
      *" ${p}:managed:probe "*) ;;
      *)
        agsbx_log_err "secondary bridge check failed: singbox PID ${main_pid} not listening on tcp/${p} (#36)"
        return 2
        ;;
    esac
  done
  return 0
}

# Bounded wait for Sing-box bridge listeners to come online after starting Sing-box
agsbx_sec_wait_bridge_ready() {
  local source_core="${1:-any}"
  local state_dir="${2:-${AGSBX_DIR_SECONDARY:-}}"
  local sec_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local max_tries="${4:-${AGSBX_SEC_BRIDGE_WAIT_TRIES:-20}}"
  local sleep_sec="${AGSBX_SEC_BRIDGE_POLL_SLEEP:-0.2}"
  local i=0 rc=0

  while [ "$i" -lt "$max_tries" ]; do
    rc=0
    agsbx_sec_check_bridge_state "$source_core" "$state_dir" "$sec_dir" || rc=$?
    if [ "$rc" -eq 0 ] || [ "$rc" -eq 1 ]; then
      return "$rc"
    fi
    i=$(( i + 1 ))
    sleep "$sleep_sec" 2>/dev/null || sleep 1
  done
  return 2
}

# --- 6. Core Config JSON Renderers (Xray, Sing-box, Mita) ---

# Render Xray streamSettings JSON for loaded group namespace `ns`
_agsbx_sec_render_xray_stream() {
  local ns="${1:-SEC_RG}"
  local scheme='' server='' transport='' security='' sni='' fp='' alpn='' path='' host=''
  local svc='' auth='' gmode='' pbk='' sid='' spx='' pin='' pass='' obfs='' obfs_pass='' mport=''
  local fields='' tls_f='' mask_f='' e_sni='' e_fp='' e_path='' e_host='' e_svc='' e_auth=''
  local e_pbk='' e_sid='' e_spx='' e_pin='' e_pass='' e_obfs='' e_mport='' multi='false'

  _agsbx_kv_get_into "$ns" 'scheme' scheme || return 1
  _agsbx_kv_get_into "$ns" 'server' server || return 1
  _agsbx_kv_get_into "$ns" 'transport' transport || transport='tcp'
  _agsbx_kv_get_into "$ns" 'security' security || security='none'
  _agsbx_kv_get_into "$ns" 'sni' sni || sni=''
  _agsbx_kv_get_into "$ns" 'fp' fp || fp=''
  _agsbx_kv_get_into "$ns" 'alpn' alpn || alpn=''
  _agsbx_kv_get_into "$ns" 'path' path || path='/'
  _agsbx_kv_get_into "$ns" 'host' host || host=''
  _agsbx_kv_get_into "$ns" 'service_name' svc || svc=''
  _agsbx_kv_get_into "$ns" 'grpc_authority' auth || auth=''
  _agsbx_kv_get_into "$ns" 'grpc_mode' gmode || gmode='gun'
  _agsbx_kv_get_into "$ns" 'pbk' pbk || pbk=''
  _agsbx_kv_get_into "$ns" 'sid' sid || sid=''
  _agsbx_kv_get_into "$ns" 'spx' spx || spx=''
  _agsbx_kv_get_into "$ns" 'pin_sha256' pin || pin=''
  _agsbx_kv_get_into "$ns" 'password' pass || pass=''
  _agsbx_kv_get_into "$ns" 'obfs' obfs || obfs=''
  _agsbx_kv_get_into "$ns" 'obfs_pass' obfs_pass || obfs_pass=''
  _agsbx_kv_get_into "$ns" 'mport' mport || mport=''

  [ -n "$sni" ] || sni="$server"
  e_sni=$(agsbx_json_escape_str "$sni") || return 1

  case "$transport" in
    tcp|raw) transport='tcp' ;;
    ws)
      e_path=$(agsbx_json_escape_str "$path") || return 1
      fields=",\"wsSettings\":{\"path\":\"${e_path}\""
      if [ -n "$host" ]; then
        e_host=$(agsbx_json_escape_str "$host") || return 1
        fields="${fields},\"headers\":{\"Host\":\"${e_host}\"}"
      fi
      fields="${fields}}"
      ;;
    grpc)
      e_svc=$(agsbx_json_escape_str "$svc") || return 1
      e_auth=$(agsbx_json_escape_str "$auth") || return 1
      [ "$gmode" = 'multi' ] && multi='true'
      fields=",\"grpcSettings\":{\"serviceName\":\"${e_svc}\",\"authority\":\"${e_auth}\",\"multiMode\":${multi}}"
      ;;
    *) return 1 ;;
  esac

  case "$security" in
    none) ;;
    tls)
      tls_f="\"serverName\":\"${e_sni}\""
      if [ -n "$fp" ]; then
        e_fp=$(agsbx_json_escape_str "$fp") || return 1
        tls_f="${tls_f},\"fingerprint\":\"${e_fp}\""
      fi
      if [ -n "$alpn" ]; then
        tls_f="${tls_f},\"alpn\":$(_agsbx_sec_json_csv_array "$alpn")"
      fi
      if [ -n "$pin" ]; then
        e_pin=$(agsbx_json_escape_str "$pin") || return 1
        tls_f="${tls_f},\"pinnedPeerCertSha256\":[\"${e_pin}\"]"
      fi
      fields="${fields},\"tlsSettings\":{${tls_f}}"
      ;;
    reality)
      e_pbk=$(agsbx_json_escape_str "$pbk") || return 1
      e_sid=$(agsbx_json_escape_str "$sid") || return 1
      e_fp=$(agsbx_json_escape_str "${fp:-chrome}") || return 1
      fields="${fields},\"realitySettings\":{\"serverName\":\"${e_sni}\",\"fingerprint\":\"${e_fp}\",\"publicKey\":\"${e_pbk}\",\"shortId\":\"${e_sid}\""
      if [ -n "$spx" ]; then
        e_spx=$(agsbx_json_escape_str "$spx") || return 1
        fields="${fields},\"spiderX\":\"${e_spx}\""
      fi
      fields="${fields}}"
      ;;
    *) return 1 ;;
  esac

  if [ "$scheme" = 'hysteria2' ]; then
    transport='hysteria'
    e_pass=$(agsbx_json_escape_str "$pass") || return 1
    fields="${fields},\"hysteriaSettings\":{\"version\":2,\"auth\":\"${e_pass}\"}"
    if [ "$obfs" = 'salamander' ]; then
      e_obfs=$(agsbx_json_escape_str "$obfs_pass") || return 1
      mask_f="\"udp\":[{\"type\":\"salamander\",\"settings\":{\"password\":\"${e_obfs}\"}}]"
    fi
    if [ -n "$mport" ]; then
      e_mport=$(agsbx_json_escape_str "$mport") || return 1
      mask_f="${mask_f}${mask_f:+,}\"quicParams\":{\"udpHop\":{\"ports\":\"${e_mport}\"}}"
    fi
    [ -z "$mask_f" ] || fields="${fields},\"finalmask\":{${mask_f}}"
  fi

  printf '{"network":"%s","security":"%s"%s}' "$transport" "$security" "$fields"
  return 0
}

# Render Xray secondary outbound JSON fragments (newline-separated objects, no leading comma)
# Args: $1=state_dir, $2=sec_dir
agsbx_sec_render_xray_outbounds() {
  local IFS=$' \t\n'
  local state_dir="${1:-${AGSBX_DIR_SECONDARY:-}}"
  local sec_dir="${2:-${AGSBX_DIR_SECRETS:-}}"
  local groups='' g='' xr_be='' scheme='' server='' port='' has_auth='' user='' pass=''
  local method='' uuid='' flow='' b_port='' b_user='' b_pass=''
  local e_tag='' e_srv='' e_user='' e_pass='' e_method='' e_uuid='' e_flow=''
  local settings='' stream='' out='' proto='' need_udp_reject='no' net_mode=''

  [ -f "${state_dir}/index.kv" ] || return 0
  agsbx_kv_load "${state_dir}/index.kv" SEC_XR_IDX 'secondary_index' 1 || return 3
  _agsbx_kv_get_into SEC_XR_IDX 'groups' groups || return 0

  local br_loaded='no'
  for g in $groups; do
    _agsbx_kv_get_into SEC_XR_IDX "${g}.xray_backend" xr_be || xr_be=''
    if [ "$xr_be" = 'none' ]; then
      continue
    fi
    agsbx_kv_load "${state_dir}/${g}.kv" SEC_XR_G 'secondary_group' 1 || return 3
    _agsbx_kv_get_into SEC_XR_G 'xray_backend' xr_be || xr_be='none'
    [ "$xr_be" != 'none' ] || continue

    _agsbx_kv_get_into SEC_XR_G 'network' net_mode || net_mode='tcp_udp'
    [ "$net_mode" = 'tcp' ] && need_udp_reject='yes'

    e_tag="secondary-out-${g}"
    if [ "$xr_be" = 'bridge' ]; then
      if [ "$br_loaded" = 'no' ]; then
        agsbx_kv_load "${sec_dir}/secondary-bridges.kv" SEC_XR_BR 'secondary_bridges' 1 || return 3
        br_loaded='yes'
      fi
      _agsbx_kv_get_into SEC_XR_BR "${g}.port" b_port || return 3
      _agsbx_kv_get_into SEC_XR_BR "${g}.user" b_user || return 3
      _agsbx_kv_get_into SEC_XR_BR "${g}.pass" b_pass || return 3
      e_user=$(agsbx_json_escape_str "$b_user") || return 1
      e_pass=$(agsbx_json_escape_str "$b_pass") || return 1
      out="${out}${out:+,
}    {\"tag\":\"${e_tag}\",\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"127.0.0.1\",\"port\":${b_port},\"users\":[{\"user\":\"${e_user}\",\"pass\":\"${e_pass}\"}]}]}}"
      continue
    fi

    _agsbx_kv_get_into SEC_XR_G 'scheme' scheme || return 3
    _agsbx_kv_get_into SEC_XR_G 'server' server || return 3
    _agsbx_kv_get_into SEC_XR_G 'port' port || return 3
    _agsbx_kv_get_into SEC_XR_G 'has_auth' has_auth || has_auth='no'
    _agsbx_kv_get_into SEC_XR_G 'username' user || user=''
    _agsbx_kv_get_into SEC_XR_G 'password' pass || pass=''
    _agsbx_kv_get_into SEC_XR_G 'method' method || method=''
    _agsbx_kv_get_into SEC_XR_G 'uuid' uuid || uuid=''
    _agsbx_kv_get_into SEC_XR_G 'flow' flow || flow=''

    e_srv=$(agsbx_json_escape_str "$server") || return 1
    e_user=$(agsbx_json_escape_str "$user") || return 1
    e_pass=$(agsbx_json_escape_str "$pass") || return 1

    if [ "$scheme" = 'wireguard' ]; then
      local wg_priv='' wg_pub='' wg_psk='' wg_addr='' wg_mtu='' wg_res='' wg_all='' wg_ka='' wg_dns='' ep=''
      _agsbx_kv_get_into SEC_XR_G 'wg_priv' wg_priv || return 3
      _agsbx_kv_get_into SEC_XR_G 'wg_pub' wg_pub || return 3
      _agsbx_kv_get_into SEC_XR_G 'wg_psk' wg_psk || wg_psk=''
      _agsbx_kv_get_into SEC_XR_G 'wg_addr' wg_addr || wg_addr='172.16.0.2/32'
      _agsbx_kv_get_into SEC_XR_G 'wg_mtu' wg_mtu || wg_mtu='1280'
      _agsbx_kv_get_into SEC_XR_G 'wg_reserved' wg_res || wg_res='0,0,0'
      _agsbx_kv_get_into SEC_XR_G 'wg_allowed' wg_all || wg_all='0.0.0.0/0,::/0'
      _agsbx_kv_get_into SEC_XR_G 'wg_keepalive' wg_ka || wg_ka='0'
      _agsbx_kv_get_into SEC_XR_G 'wg_dns' wg_dns || wg_dns=''
      [ -n "$wg_dns" ] || wg_dns='1.1.1.1,1.0.0.1,2606:4700:4700::1111,2606:4700:4700::1001'
      ep="${server}:${port}"
      agsbx_valid_ipv6 "$server" && ep="[${server}]:${port}"
      local e_ep='' e_wpriv='' e_wpub='' e_wpsk=''
      e_ep=$(agsbx_json_escape_str "$ep") || return 1
      e_wpriv=$(agsbx_json_escape_str "$wg_priv") || return 1
      e_wpub=$(agsbx_json_escape_str "$wg_pub") || return 1
      settings="{\"secretKey\":\"${e_wpriv}\",\"address\":$(_agsbx_sec_json_csv_array "$wg_addr" addresses),\"noKernelTun\":true,\"mtu\":${wg_mtu},\"reserved\":[${wg_res}],\"remoteDNS\":$(_agsbx_sec_json_csv_array "$wg_dns"),\"peers\":[{\"endpoint\":\"${e_ep}\",\"publicKey\":\"${e_wpub}\",\"allowedIPs\":$(_agsbx_sec_json_csv_array "$wg_all"),\"keepAlive\":${wg_ka}"
      if [ -n "$wg_psk" ]; then
        e_wpsk=$(agsbx_json_escape_str "$wg_psk") || return 1
        settings="${settings},\"preSharedKey\":\"${e_wpsk}\""
      fi
      settings="${settings}}]}"
      out="${out}${out:+,
}    {\"tag\":\"${e_tag}\",\"protocol\":\"wireguard\",\"settings\":${settings}}"
      continue
    fi

    case "$scheme" in
      socks5)
        proto='socks'
        settings="\"address\":\"${e_srv}\",\"port\":${port}"
        [ "$has_auth" = 'yes' ] && settings="${settings},\"users\":[{\"user\":\"${e_user}\",\"pass\":\"${e_pass}\"}]"
        settings="{\"servers\":[{${settings}}]}"
        ;;
      http)
        proto='http'
        settings="\"address\":\"${e_srv}\",\"port\":${port}"
        [ "$has_auth" = 'yes' ] && settings="${settings},\"users\":[{\"user\":\"${e_user}\",\"pass\":\"${e_pass}\"}]"
        settings="{\"servers\":[{${settings}}]}"
        ;;
      ss)
        proto='shadowsocks'
        e_method=$(agsbx_json_escape_str "$method") || return 1
        settings="{\"servers\":[{\"address\":\"${e_srv}\",\"port\":${port},\"method\":\"${e_method}\",\"password\":\"${e_pass}\"}]}"
        ;;
      vless)
        proto='vless'
        e_uuid=$(agsbx_json_escape_str "$uuid") || return 1
        e_flow=$(agsbx_json_escape_str "$flow") || return 1
        settings="{\"vnext\":[{\"address\":\"${e_srv}\",\"port\":${port},\"users\":[{\"id\":\"${e_uuid}\",\"encryption\":\"none\",\"flow\":\"${e_flow}\"}]}]}"
        ;;
      trojan)
        proto='trojan'
        settings="{\"servers\":[{\"address\":\"${e_srv}\",\"port\":${port},\"password\":\"${e_pass}\"}]}"
        ;;
      hysteria2)
        proto='hysteria'
        settings="{\"version\":2,\"address\":\"${e_srv}\",\"port\":${port}}"
        ;;
      *) return 3 ;;
    esac

    stream=$(_agsbx_sec_render_xray_stream SEC_XR_G) || return 3
    out="${out}${out:+,
}    {\"tag\":\"${e_tag}\",\"protocol\":\"${proto}\",\"settings\":${settings},\"streamSettings\":${stream}}"
  done

  if [ "$need_udp_reject" = 'yes' ] && [ -n "$out" ]; then
    out="${out},
    {\"tag\":\"secondary-udp-reject\",\"protocol\":\"blackhole\"}"
  fi
  [ -z "$out" ] || printf '%s\n' "$out"
  return 0
}

# Render Xray secondary routing rule JSON fragments (comma-separated objects, no trailing comma)
agsbx_sec_render_xray_rules() {
  local IFS=$' \t\n'
  local state_dir="${1:-${AGSBX_DIR_SECONDARY:-}}"
  local groups='' g='' xr_be='' xr_protos='' p='' tag='' tags_json='' net_mode='' out=''

  [ -f "${state_dir}/index.kv" ] || return 0
  agsbx_kv_load "${state_dir}/index.kv" SEC_XRR_IDX 'secondary_index' 1 || return 3
  _agsbx_kv_get_into SEC_XRR_IDX 'groups' groups || return 0

  for g in $groups; do
    _agsbx_kv_get_into SEC_XRR_IDX "${g}.xray_backend" xr_be || xr_be=''
    [ "$xr_be" != 'none' ] || continue
    agsbx_kv_load "${state_dir}/${g}.kv" SEC_XRR_G 'secondary_group' 1 || return 3
    _agsbx_kv_get_into SEC_XRR_G 'xray_backend' xr_be || xr_be='none'
    [ "$xr_be" != 'none' ] || continue
    _agsbx_kv_get_into SEC_XRR_G 'xray_protos' xr_protos || xr_protos=''
    _agsbx_kv_get_into SEC_XRR_G 'network' net_mode || net_mode='tcp_udp'

    tags_json=''
    for p in $xr_protos; do
      tag=$(agsbx_sec_inbound_tag xray "$p") || return 3
      tags_json="${tags_json}${tags_json:+, }\"${tag}\""
    done
    [ -n "$tags_json" ] || continue

    if [ "$net_mode" = 'tcp' ]; then
      out="${out}${out:+,
}      {\"type\":\"field\",\"inboundTag\":[${tags_json}],\"network\":\"udp\",\"outboundTag\":\"secondary-udp-reject\"}"
    fi
    out="${out}${out:+,
}      {\"type\":\"field\",\"inboundTag\":[${tags_json}],\"outboundTag\":\"secondary-out-${g}\"}"
  done

  [ -z "$out" ] || printf '%s\n' "$out"
  return 0
}

# Render Sing-box bridge/sidecar loopback inbounds (SOCKS5 for Xray/Mita bridges, HTTP for Naive sidecar)
agsbx_sec_render_singbox_inbounds() {
  local IFS=$' \t\n'
  local state_dir="${1:-${AGSBX_DIR_SECONDARY:-}}"
  local sec_dir="${2:-${AGSBX_DIR_SECRETS:-}}"
  local groups='' g='' xb='' mb='' nb='' b_port='' b_user='' b_pass='' n_port='' n_user='' n_pass=''
  local e_u='' e_p='' out=''

  [ -f "${state_dir}/index.kv" ] || return 0
  agsbx_kv_load "${state_dir}/index.kv" SEC_SBI_IDX 'secondary_index' 1 || return 3
  _agsbx_kv_get_into SEC_SBI_IDX 'groups' groups || return 0

  local br_loaded='no' nv_loaded='no'
  for g in $groups; do
    # Index already carries per-group backend flags; avoid loading b<N>.kv entirely
    _agsbx_kv_get_into SEC_SBI_IDX "${g}.xray_backend" xb || xb='none'
    _agsbx_kv_get_into SEC_SBI_IDX "${g}.mita_backend" mb || mb='none'
    _agsbx_kv_get_into SEC_SBI_IDX "${g}.naive_backend" nb || nb='none'

    if [ "$xb" = 'bridge' ] || [ "$mb" = 'bridge' ]; then
      if [ "$br_loaded" = 'no' ]; then
        agsbx_kv_load "${sec_dir}/secondary-bridges.kv" SEC_SBI_BR 'secondary_bridges' 1 || return 3
        br_loaded='yes'
      fi
      _agsbx_kv_get_into SEC_SBI_BR "${g}.port" b_port || return 3
      _agsbx_kv_get_into SEC_SBI_BR "${g}.user" b_user || return 3
      _agsbx_kv_get_into SEC_SBI_BR "${g}.pass" b_pass || return 3
      e_u=$(agsbx_json_escape_str "$b_user") || return 1
      e_p=$(agsbx_json_escape_str "$b_pass") || return 1
      out="${out}${out:+,
}    {\"type\":\"socks\",\"tag\":\"secondary-bridge-${g}\",\"listen\":\"127.0.0.1\",\"listen_port\":${b_port},\"users\":[{\"username\":\"${e_u}\",\"password\":\"${e_p}\"}]}"
    fi

    if [ "$nb" = 'sidecar' ]; then
      if [ "$nv_loaded" = 'no' ]; then
        agsbx_kv_load "${sec_dir}/naive-sidecar.kv" SEC_SBI_NV 'naive_sidecar' 1 || return 3
        nv_loaded='yes'
      fi
      _agsbx_kv_get_into SEC_SBI_NV 'port' n_port || return 3
      _agsbx_kv_get_into SEC_SBI_NV 'user' n_user || return 3
      _agsbx_kv_get_into SEC_SBI_NV 'pass' n_pass || return 3
      e_u=$(agsbx_json_escape_str "$n_user") || return 1
      e_p=$(agsbx_json_escape_str "$n_pass") || return 1
      out="${out}${out:+,
}    {\"type\":\"http\",\"tag\":\"naive-secondary-in\",\"listen\":\"127.0.0.1\",\"listen_port\":${n_port},\"users\":[{\"username\":\"${e_u}\",\"password\":\"${e_p}\"}]}"
    fi
  done

  [ -z "$out" ] || printf '%s\n' "$out"
  return 0
}

_agsbx_sec_render_singbox_tls() {
  local ns="${1:-SEC_SBO_G}"
  local scheme='' server='' sni='' insecure='' alpn='' fp='' security='' pbk='' sid='' pin=''
  local e_sni='' e_fp='' e_pbk='' e_sid='' pin_b64='' e_pin='' fields=''

  _agsbx_kv_get_into "$ns" 'scheme' scheme || return 1
  _agsbx_kv_get_into "$ns" 'server' server || return 1
  _agsbx_kv_get_into "$ns" 'sni' sni || sni=''
  _agsbx_kv_get_into "$ns" 'insecure' insecure || insecure='false'
  _agsbx_kv_get_into "$ns" 'alpn' alpn || alpn=''
  _agsbx_kv_get_into "$ns" 'fp' fp || fp=''
  _agsbx_kv_get_into "$ns" 'security' security || security='none'
  _agsbx_kv_get_into "$ns" 'pbk' pbk || pbk=''
  _agsbx_kv_get_into "$ns" 'sid' sid || sid=''
  _agsbx_kv_get_into "$ns" 'pin_sha256' pin || pin=''

  [ -n "$sni" ] || sni="$server"
  e_sni=$(agsbx_json_escape_str "$sni") || return 1
  fields="\"enabled\":true,\"server_name\":\"${e_sni}\",\"insecure\":${insecure}"
  if [ -n "$alpn" ]; then
    fields="${fields},\"alpn\":$(_agsbx_sec_json_csv_array "$alpn")"
  fi
  if [ -n "$fp" ] && [ "$scheme" != 'hysteria2' ]; then
    e_fp=$(agsbx_json_escape_str "$fp") || return 1
    fields="${fields},\"utls\":{\"enabled\":true,\"fingerprint\":\"${e_fp}\"}"
  fi
  if [ "$security" = 'reality' ]; then
    e_pbk=$(agsbx_json_escape_str "$pbk") || return 1
    e_sid=$(agsbx_json_escape_str "$sid") || return 1
    fields="${fields},\"reality\":{\"enabled\":true,\"public_key\":\"${e_pbk}\",\"short_id\":\"${e_sid}\"}"
  fi
  if [ -n "$pin" ]; then
    pin_b64=$(_agsbx_sec_hex_sha256_to_b64 "$pin") || return 1
    e_pin=$(agsbx_json_escape_str "$pin_b64") || return 1
    fields="${fields},\"certificate_sha256\":[\"${e_pin}\"]"
  fi
  printf '{%s}' "$fields"
  return 0
}

# Check if any Sing-box secondary outbound uses a domain server (needs DNS resolver)
agsbx_sec_singbox_needs_dns() {
  local IFS=$' \t\n'
  local state_dir="${1:-${AGSBX_DIR_SECONDARY:-}}"
  local groups='' g='' sb_be='' xb='' mb='' nb='' srv=''

  [ -f "${state_dir}/index.kv" ] || return 1
  agsbx_kv_load "${state_dir}/index.kv" SEC_DNS_IDX 'secondary_index' 1 2>/dev/null || return 1
  _agsbx_kv_get_into SEC_DNS_IDX 'groups' groups || return 1
  for g in $groups; do
    _agsbx_kv_get_into SEC_DNS_IDX "${g}.singbox_backend" sb_be || sb_be='none'
    _agsbx_kv_get_into SEC_DNS_IDX "${g}.xray_backend" xb || xb='none'
    _agsbx_kv_get_into SEC_DNS_IDX "${g}.mita_backend" mb || mb='none'
    _agsbx_kv_get_into SEC_DNS_IDX "${g}.naive_backend" nb || nb='none'
    if [ "$sb_be" != 'native' ] && [ "$xb" != 'bridge' ] && [ "$mb" != 'bridge' ] && [ "$nb" != 'sidecar' ]; then
      continue
    fi
    agsbx_kv_load "${state_dir}/${g}.kv" SEC_DNS_G 'secondary_group' 1 2>/dev/null || continue
    _agsbx_kv_get_into SEC_DNS_G 'server' srv || srv=''
    if [ -n "$srv" ] && ! agsbx_valid_ip "$srv"; then
      return 0
    fi
  done
  return 1
}

# Render Sing-box secondary outbounds (non-WireGuard) for all groups routed via Sing-box
# Args: $1=state_dir, $2=domain_strategy(prefer_ipv4|...)
agsbx_sec_render_singbox_outbounds() {
  local IFS=$' \t\n'
  local state_dir="${1:-${AGSBX_DIR_SECONDARY:-}}"
  local strat="${2:-prefer_ipv4}"
  local groups='' g='' sb_be='' xb='' mb='' nb='' scheme='' server='' port=''
  local has_auth='' user='' pass='' method='' uot='' uuid='' flow='' tls_en=''
  local transport='' path='' host='' svc='' mport='' obfs='' obfs_pass='' net_mode=''
  local e_srv='' e_u='' e_p='' e_m='' e_uuid='' e_flow='' e_strat='' e_path='' e_host='' e_svc='' e_obfs=''
  local fields='' sb_type='' tls_json='' tr_json='' res_frag='' out=''

  [ -f "${state_dir}/index.kv" ] || return 0
  agsbx_kv_load "${state_dir}/index.kv" SEC_SBO_IDX 'secondary_index' 1 || return 3
  _agsbx_kv_get_into SEC_SBO_IDX 'groups' groups || return 0
  e_strat=$(agsbx_json_escape_str "$strat") || return 1

  for g in $groups; do
    _agsbx_kv_get_into SEC_SBO_IDX "${g}.scheme" scheme || scheme=''
    [ "$scheme" != 'wireguard' ] || continue
    _agsbx_kv_get_into SEC_SBO_IDX "${g}.singbox_backend" sb_be || sb_be='none'
    _agsbx_kv_get_into SEC_SBO_IDX "${g}.xray_backend" xb || xb='none'
    _agsbx_kv_get_into SEC_SBO_IDX "${g}.mita_backend" mb || mb='none'
    _agsbx_kv_get_into SEC_SBO_IDX "${g}.naive_backend" nb || nb='none'
    if [ "$sb_be" != 'native' ] && [ "$xb" != 'bridge' ] && [ "$mb" != 'bridge' ] && [ "$nb" != 'sidecar' ]; then
      continue
    fi
    agsbx_kv_load "${state_dir}/${g}.kv" SEC_SBO_G 'secondary_group' 1 || return 3
    _agsbx_kv_get_into SEC_SBO_G 'scheme' scheme || return 3
    # WireGuard is rendered in top-level `endpoints` array (Sing-box 1.12+)
    [ "$scheme" != 'wireguard' ] || continue

    _agsbx_kv_get_into SEC_SBO_G 'server' server || return 3
    _agsbx_kv_get_into SEC_SBO_G 'port' port || return 3
    _agsbx_kv_get_into SEC_SBO_G 'has_auth' has_auth || has_auth='no'
    _agsbx_kv_get_into SEC_SBO_G 'username' user || user=''
    _agsbx_kv_get_into SEC_SBO_G 'password' pass || pass=''
    _agsbx_kv_get_into SEC_SBO_G 'method' method || method=''
    _agsbx_kv_get_into SEC_SBO_G 'uot' uot || uot='off'
    _agsbx_kv_get_into SEC_SBO_G 'uuid' uuid || uuid=''
    _agsbx_kv_get_into SEC_SBO_G 'flow' flow || flow=''
    _agsbx_kv_get_into SEC_SBO_G 'tls_enabled' tls_en || tls_en='false'
    _agsbx_kv_get_into SEC_SBO_G 'transport' transport || transport='tcp'
    _agsbx_kv_get_into SEC_SBO_G 'path' path || path='/'
    _agsbx_kv_get_into SEC_SBO_G 'host' host || host=''
    _agsbx_kv_get_into SEC_SBO_G 'service_name' svc || svc=''
    _agsbx_kv_get_into SEC_SBO_G 'mport' mport || mport=''
    _agsbx_kv_get_into SEC_SBO_G 'obfs' obfs || obfs=''
    _agsbx_kv_get_into SEC_SBO_G 'obfs_pass' obfs_pass || obfs_pass=''
    _agsbx_kv_get_into SEC_SBO_G 'network' net_mode || net_mode='tcp_udp'

    e_srv=$(agsbx_json_escape_str "$server") || return 1
    e_u=$(agsbx_json_escape_str "$user") || return 1
    e_p=$(agsbx_json_escape_str "$pass") || return 1

    case "$scheme" in
      socks5)    sb_type='socks' ;;
      ss)        sb_type='shadowsocks' ;;
      *)         sb_type="$scheme" ;;
    esac

    fields="\"type\":\"${sb_type}\",\"tag\":\"secondary-out-${g}\",\"server\":\"${e_srv}\",\"server_port\":${port}"
    case "$scheme" in
      socks5)
        fields="${fields},\"version\":\"5\""
        [ "$has_auth" = 'yes' ] && fields="${fields},\"username\":\"${e_u}\",\"password\":\"${e_p}\""
        ;;
      http)
        [ "$has_auth" = 'yes' ] && fields="${fields},\"username\":\"${e_u}\",\"password\":\"${e_p}\""
        ;;
      ss)
        e_m=$(agsbx_json_escape_str "$method") || return 1
        fields="${fields},\"method\":\"${e_m}\",\"password\":\"${e_p}\""
        if [ "$uot" = 'on' ]; then
          fields="${fields},\"udp_over_tcp\":{\"enabled\":true,\"version\":2}"
        fi
        ;;
      vless)
        e_uuid=$(agsbx_json_escape_str "$uuid") || return 1
        fields="${fields},\"uuid\":\"${e_uuid}\""
        if [ -n "$flow" ]; then
          e_flow=$(agsbx_json_escape_str "$flow") || return 1
          fields="${fields},\"flow\":\"${e_flow}\""
        fi
        ;;
      trojan)
        fields="${fields},\"password\":\"${e_p}\""
        ;;
      hysteria2)
        if [ -n "$mport" ]; then
          fields="\"type\":\"hysteria2\",\"tag\":\"secondary-out-${g}\",\"server\":\"${e_srv}\",\"password\":\"${e_p}\",\"server_ports\":$(_agsbx_sec_json_csv_array "$mport" ports)"
        else
          fields="${fields},\"password\":\"${e_p}\""
        fi
        if [ "$obfs" = 'salamander' ]; then
          e_obfs=$(agsbx_json_escape_str "$obfs_pass") || return 1
          fields="${fields},\"obfs\":{\"type\":\"salamander\",\"password\":\"${e_obfs}\"}"
        fi
        ;;
    esac

    if [ "$net_mode" = 'tcp' ] && [ "$scheme" != 'http' ]; then
      fields="${fields},\"network\":\"tcp\""
    fi
    if [ "$tls_en" = 'true' ]; then
      tls_json=$(_agsbx_sec_render_singbox_tls SEC_SBO_G) || return 3
      fields="${fields},\"tls\":${tls_json}"
    fi
    case "$transport" in
      tcp|raw) ;;
      ws)
        e_path=$(agsbx_json_escape_str "$path") || return 1
        tr_json="\"type\":\"ws\",\"path\":\"${e_path}\""
        if [ -n "$host" ]; then
          e_host=$(agsbx_json_escape_str "$host") || return 1
          tr_json="${tr_json},\"headers\":{\"Host\":\"${e_host}\"}"
        fi
        fields="${fields},\"transport\":{${tr_json}}"
        ;;
      grpc)
        e_svc=$(agsbx_json_escape_str "$svc") || return 1
        fields="${fields},\"transport\":{\"type\":\"grpc\",\"service_name\":\"${e_svc}\"}"
        ;;
    esac

    res_frag=''
    if ! agsbx_valid_ip "$server"; then
      res_frag=",\"domain_resolver\":{\"server\":\"local-dns\",\"strategy\":\"${e_strat}\"}"
    fi
    out="${out}${out:+,
}    {${fields}${res_frag}}"
  done

  [ -z "$out" ] || printf '%s\n' "$out"
  return 0
}

# Render Sing-box top-level `endpoints` entries for WireGuard secondary groups
agsbx_sec_render_singbox_endpoints() {
  local IFS=$' \t\n'
  local state_dir="${1:-${AGSBX_DIR_SECONDARY:-}}"
  local strat="${2:-prefer_ipv4}"
  local groups='' g='' sb_be='' xb='' mb='' nb='' scheme='' server='' port=''
  local wg_priv='' wg_pub='' wg_psk='' wg_addr='' wg_mtu='' wg_res='' wg_all='' wg_ka=''
  local e_srv='' e_priv='' e_pub='' e_psk='' e_strat='' peer='' res_frag='' out=''

  [ -f "${state_dir}/index.kv" ] || return 0
  agsbx_kv_load "${state_dir}/index.kv" SEC_SBE_IDX 'secondary_index' 1 || return 3
  _agsbx_kv_get_into SEC_SBE_IDX 'groups' groups || return 0
  e_strat=$(agsbx_json_escape_str "$strat") || return 1

  for g in $groups; do
    _agsbx_kv_get_into SEC_SBE_IDX "${g}.scheme" scheme || scheme=''
    if [ -n "$scheme" ] && [ "$scheme" != 'wireguard' ]; then
      continue
    fi
    agsbx_kv_load "${state_dir}/${g}.kv" SEC_SBE_G 'secondary_group' 1 || return 3
    _agsbx_kv_get_into SEC_SBE_G 'singbox_backend' sb_be || sb_be='none'
    _agsbx_kv_get_into SEC_SBE_G 'xray_backend' xb || xb='none'
    _agsbx_kv_get_into SEC_SBE_G 'mita_backend' mb || mb='none'
    _agsbx_kv_get_into SEC_SBE_G 'naive_backend' nb || nb='none'
    if [ "$sb_be" != 'native' ] && [ "$xb" != 'bridge' ] && [ "$mb" != 'bridge' ] && [ "$nb" != 'sidecar' ]; then
      continue
    fi
    _agsbx_kv_get_into SEC_SBE_G 'scheme' scheme || return 3
    [ "$scheme" = 'wireguard' ] || continue

    _agsbx_kv_get_into SEC_SBE_G 'server' server || return 3
    _agsbx_kv_get_into SEC_SBE_G 'port' port || return 3
    _agsbx_kv_get_into SEC_SBE_G 'wg_priv' wg_priv || return 3
    _agsbx_kv_get_into SEC_SBE_G 'wg_pub' wg_pub || return 3
    _agsbx_kv_get_into SEC_SBE_G 'wg_psk' wg_psk || wg_psk=''
    _agsbx_kv_get_into SEC_SBE_G 'wg_addr' wg_addr || wg_addr='172.16.0.2/32'
    _agsbx_kv_get_into SEC_SBE_G 'wg_mtu' wg_mtu || wg_mtu='1280'
    _agsbx_kv_get_into SEC_SBE_G 'wg_reserved' wg_res || wg_res='0,0,0'
    _agsbx_kv_get_into SEC_SBE_G 'wg_allowed' wg_all || wg_all='0.0.0.0/0,::/0'
    _agsbx_kv_get_into SEC_SBE_G 'wg_keepalive' wg_ka || wg_ka='0'

    e_srv=$(agsbx_json_escape_str "$server") || return 1
    e_priv=$(agsbx_json_escape_str "$wg_priv") || return 1
    e_pub=$(agsbx_json_escape_str "$wg_pub") || return 1
    peer="\"address\":\"${e_srv}\",\"port\":${port},\"public_key\":\"${e_pub}\",\"allowed_ips\":$(_agsbx_sec_json_csv_array "$wg_all"),\"persistent_keepalive_interval\":${wg_ka},\"reserved\":[${wg_res}]"
    if [ -n "$wg_psk" ]; then
      e_psk=$(agsbx_json_escape_str "$wg_psk") || return 1
      peer="${peer},\"pre_shared_key\":\"${e_psk}\""
    fi
    res_frag=''
    if ! agsbx_valid_ip "$server"; then
      res_frag=",\"domain_resolver\":{\"server\":\"local-dns\",\"strategy\":\"${e_strat}\"}"
    fi
    out="${out}${out:+,
}    {\"type\":\"wireguard\",\"tag\":\"secondary-out-${g}\",\"system\":false,\"mtu\":${wg_mtu},\"address\":$(_agsbx_sec_json_csv_array "$wg_addr" addresses),\"private_key\":\"${e_priv}\",\"peers\":[{${peer}}]${res_frag}}"
  done

  [ -z "$out" ] || printf '%s\n' "$out"
  return 0
}

# Render Sing-box secondary route rules (placed before direct/WARP catch-all)
agsbx_sec_render_singbox_rules() {
  local IFS=$' \t\n'
  local state_dir="${1:-${AGSBX_DIR_SECONDARY:-}}"
  local strat="${2:-prefer_ipv4}"
  local groups='' g='' sb_be='' xb='' mb='' nb='' sb_protos='' p='' tag=''
  local tags_json='' all_tags='' scheme='' net_mode='' e_strat='' out=''

  [ -f "${state_dir}/index.kv" ] || return 0
  agsbx_kv_load "${state_dir}/index.kv" SEC_SBR_IDX 'secondary_index' 1 || return 3
  _agsbx_kv_get_into SEC_SBR_IDX 'groups' groups || return 0
  e_strat=$(agsbx_json_escape_str "$strat") || return 1

  for g in $groups; do
    _agsbx_kv_get_into SEC_SBR_IDX "${g}.singbox_backend" sb_be || sb_be='none'
    _agsbx_kv_get_into SEC_SBR_IDX "${g}.xray_backend" xb || xb='none'
    _agsbx_kv_get_into SEC_SBR_IDX "${g}.mita_backend" mb || mb='none'
    _agsbx_kv_get_into SEC_SBR_IDX "${g}.naive_backend" nb || nb='none'
    if [ "$sb_be" != 'native' ] && [ "$xb" != 'bridge' ] && [ "$mb" != 'bridge' ] && [ "$nb" != 'sidecar' ]; then
      continue
    fi
    agsbx_kv_load "${state_dir}/${g}.kv" SEC_SBR_G 'secondary_group' 1 || return 3
    _agsbx_kv_get_into SEC_SBR_G 'singbox_protos' sb_protos || sb_protos=''
    _agsbx_kv_get_into SEC_SBR_G 'scheme' scheme || scheme=''
    _agsbx_kv_get_into SEC_SBR_G 'network' net_mode || net_mode='tcp_udp'

    tags_json=''
    if [ "$sb_be" = 'native' ]; then
      for p in $sb_protos; do
        tag=$(agsbx_sec_inbound_tag singbox "$p") || return 3
        tags_json="${tags_json}${tags_json:+, }\"${tag}\""
      done
    fi
    if [ "$xb" = 'bridge' ] || [ "$mb" = 'bridge' ]; then
      tags_json="${tags_json}${tags_json:+, }\"secondary-bridge-${g}\""
    fi
    all_tags="$tags_json"
    if [ "$nb" = 'sidecar' ]; then
      all_tags="${all_tags}${all_tags:+, }\"naive-secondary-in\""
    fi
    [ -n "$all_tags" ] || continue

    if [ "$net_mode" = 'tcp' ]; then
      out="${out}${out:+,
}      {\"inbound\":[${all_tags}],\"network\":\"udp\",\"action\":\"reject\"}"
    fi
    if [ "$scheme" = 'wireguard' ]; then
      out="${out}${out:+,
}      {\"inbound\":[${all_tags}],\"action\":\"resolve\",\"strategy\":\"${e_strat}\"}"
    fi
    if [ -n "$tags_json" ]; then
      out="${out}${out:+,
}      {\"inbound\":[${tags_json}],\"action\":\"route\",\"outbound\":\"secondary-out-${g}\"}"
    fi
    if [ "$nb" = 'sidecar' ]; then
      out="${out}${out:+,
}      {\"inbound\":[\"naive-secondary-in\"],\"network\":\"tcp\",\"action\":\"route\",\"outbound\":\"secondary-out-${g}\"},
      {\"inbound\":[\"naive-secondary-in\"],\"action\":\"reject\"}"
    fi
  done

  [ -z "$out" ] || printf '%s\n' "$out"
  return 0
}

# Render Mita `egress` JSON object (or nothing if Mieru does not use secondary proxy)
agsbx_sec_render_mita_egress() {
  local IFS=$' \t\n'
  local state_dir="${1:-${AGSBX_DIR_SECONDARY:-}}"
  local sec_dir="${2:-${AGSBX_DIR_SECRETS:-}}"
  local groups='' g='' mb='' host='' port='' user='' pass='' auth=''
  local e_host='' e_u='' e_p=''

  [ -f "${state_dir}/index.kv" ] || return 0
  agsbx_kv_load "${state_dir}/index.kv" SEC_ME_IDX 'secondary_index' 1 || return 3
  _agsbx_kv_get_into SEC_ME_IDX 'groups' groups || return 0

  for g in $groups; do
    _agsbx_kv_get_into SEC_ME_IDX "${g}.mita_backend" mb || mb=''
    [ "$mb" != 'none' ] || continue
    agsbx_kv_load "${state_dir}/${g}.kv" SEC_ME_G 'secondary_group' 1 || return 3
    _agsbx_kv_get_into SEC_ME_G 'mita_backend' mb || mb='none'
    [ "$mb" != 'none' ] || continue

    if [ "$mb" = 'bridge' ]; then
      agsbx_kv_load "${sec_dir}/secondary-bridges.kv" SEC_ME_BR 'secondary_bridges' 1 || return 3
      host='127.0.0.1'
      _agsbx_kv_get_into SEC_ME_BR "${g}.port" port || return 3
      _agsbx_kv_get_into SEC_ME_BR "${g}.user" user || return 3
      _agsbx_kv_get_into SEC_ME_BR "${g}.pass" pass || return 3
    else
      _agsbx_kv_get_into SEC_ME_G 'server' host || return 3
      _agsbx_kv_get_into SEC_ME_G 'port' port || return 3
      _agsbx_kv_get_into SEC_ME_G 'username' user || user=''
      _agsbx_kv_get_into SEC_ME_G 'password' pass || pass=''
    fi

    e_host=$(agsbx_json_escape_str "$host") || return 1
    auth=''
    if [ -n "$user" ]; then
      e_u=$(agsbx_json_escape_str "$user") || return 1
      e_p=$(agsbx_json_escape_str "$pass") || return 1
      auth=",\"socks5Authentication\":{\"user\":\"${e_u}\",\"password\":\"${e_p}\"}"
    fi
    printf '{"proxies":[{"name":"secondary-out-%s","protocol":"SOCKS5_PROXY_PROTOCOL","host":"%s","port":%s%s}],"rules":[{"ipRanges":["*"],"domainNames":["*"],"action":"PROXY","proxyNames":["secondary-out-%s"]}]}' \
      "$g" "$e_host" "$port" "$auth" "$g"
    return 0
  done
  return 0
}

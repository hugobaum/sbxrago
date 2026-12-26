# Airgosbx dev2 — L4A Cloudflare WARP Domain Service (P4/S4.4)
# Enforces R3-22:
# - Curve25519 keypair generation via `wg` or `openssl genpkey -algorithm X25519` (never installs packages)
# - Official Cloudflare WARP registration API (HTTP 2xx enforced, single-pass JSON parse)
# - Exact 3-byte `0..255` reserved validation + validated IPv6 interface address
# - Strict redaction: NEVER prints or logs raw `client_id`, `private_key`, or raw API response body
# - Never degrades silently to direct outbound on failure
# - Full 15-rule dual-core IPv4/IPv6 split routing for Xray and Sing-box (MTU locked to 1280)

[ -n "${_AGSBX_MOD_DOMAIN_WARP_LOADED:-}" ] && return 0
_AGSBX_MOD_DOMAIN_WARP_LOADED=1

AGSBX_WARP_API_URL="${AGSBX_WARP_API_URL:-https://api.cloudflareclient.com/v0a2158/reg}"
AGSBX_WARP_API_HOST='api.cloudflareclient.com'
AGSBX_WARP_PEER_PUBKEY='bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo='
AGSBX_WARP_ENDPOINT_V4='162.159.192.1'
AGSBX_WARP_ENDPOINT_V6='2606:4700:d0::a29f:c001'
AGSBX_WARP_ENDPOINT_PORT='2408'
AGSBX_WARP_MTU='1280'

# --- 1. Keypair Generation & Reserved Validation ---

# Validate 32-byte standard Base64 WireGuard key
agsbx_warp_valid_key() {
  local raw="${1:-}"
  local byte_len=''
  [ -n "$raw" ] && [ "${#raw}" -ge 43 ] && [ "${#raw}" -le 48 ] || return 1
  byte_len=$(printf '%s' "$raw" | agsbx_dec_b64_compat 2>/dev/null | LC_ALL=C wc -c | LC_ALL=C tr -d ' \t\r\n') || return 1
  [ "$byte_len" = '32' ]
}

# Validate canonical reserved CSV (`b1,b2,b3`, each integer 0..255)
agsbx_warp_valid_reserved() {
  local raw="${1:-}"
  local a='' b='' c='' extra=''
  local re_num='^[0-9]{1,3}$'
  case "$raw" in
    *,*,*)
      IFS=',' read -r a b c extra <<EOF_W_RES
$raw
EOF_W_RES
      [ -z "$extra" ] || return 1
      [[ "$a" =~ $re_num ]] && [[ "$b" =~ $re_num ]] && [[ "$c" =~ $re_num ]] || return 1
      [ "$(( 10#$a ))" -le 255 ] && [ "$(( 10#$b ))" -le 255 ] && [ "$(( 10#$c ))" -le 255 ] || return 1
      return 0
      ;;
  esac
  return 1
}

# Generate WireGuard Curve25519 keypair into out_ns (`private_key`, `public_key`)
# Prefers `wg genkey`/`wg pubkey`, falls back to `openssl genpkey -algorithm X25519`.
agsbx_warp_generate_keypair() {
  local out_ns="${1:-WARP_KEY}"
  local pvk='' pub='' tmp_pem=''

  agsbx_kv_clear "$out_ns" || return 1

  if command -v wg >/dev/null 2>&1; then
    pvk=$(agsbx_http_run_clean_env wg genkey 2>/dev/null | LC_ALL=C tr -d ' \t\r\n') || pvk=''
    if [ -n "$pvk" ]; then
      pub=$(printf '%s\n' "$pvk" | agsbx_http_run_clean_env wg pubkey 2>/dev/null | LC_ALL=C tr -d ' \t\r\n') || pub=''
    fi
    if ! agsbx_warp_valid_key "$pvk" || ! agsbx_warp_valid_key "$pub"; then
      pvk=''
      pub=''
    fi
  fi

  if [ -z "$pvk" ] || [ -z "$pub" ]; then
    if command -v openssl >/dev/null 2>&1; then
      tmp_pem=$(mktemp "${TMPDIR:-/tmp}/.agsbx-warp-key.XXXXXX") || return 1
      chmod 0600 -- "$tmp_pem" || { rm -f -- "$tmp_pem"; return 1; }
      if agsbx_http_run_clean_env openssl genpkey -algorithm X25519 -out "$tmp_pem" >/dev/null 2>&1 \
        && [ -s "$tmp_pem" ]; then
        pvk=$(agsbx_http_run_clean_env openssl pkey -in "$tmp_pem" -outform DER 2>/dev/null | tail -c 32 | agsbx_enc_b64_raw) || pvk=''
        pub=$(agsbx_http_run_clean_env openssl pkey -in "$tmp_pem" -pubout -outform DER 2>/dev/null | tail -c 32 | agsbx_enc_b64_raw) || pub=''
      fi
      rm -f -- "$tmp_pem"
    fi
  fi

  if ! agsbx_warp_valid_key "$pvk" || ! agsbx_warp_valid_key "$pub"; then
    agsbx_log_err "cannot generate WireGuard Curve25519 keypair (require wg or openssl >= 1.1.0 with X25519); refusing direct fallback"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  agsbx_kv_set "$out_ns" 'private_key' "$pvk" || return 1
  agsbx_kv_set "$out_ns" 'public_key' "$pub" || return 1
  return 0
}

# --- 2. Official WARP API Registration & Credential Persistence (R3-22) ---

# Decode base64 `client_id` into exact 3-byte reserved CSV `b1,b2,b3` (portable AWK, never prints client_id!)
_agsbx_warp_decode_reserved_from_client_id() {
  local cid="${1:-}"
  [ -n "$cid" ] || return 1
  printf '%s\n' "$cid" | LC_ALL=C awk '
    BEGIN {
      alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
      for (i = 0; i < 64; i++) b64[substr(alph, i + 1, 1)] = i
    }
    {
      s = s $0
    }
    END {
      gsub(/[ \t\r\n]/, "", s)
      gsub(/-/, "+", s)
      gsub(/_/, "/", s)
      # Exact 3 raw bytes encode to strictly 4 unpadded base64 characters
      if (length(s) != 4) exit 1
      for (i = 1; i <= 4; i++) {
        c = substr(s, i, 1)
        if (!(c in b64)) exit 1
        v[i] = b64[c]
      }
      n = v[1] * 262144 + v[2] * 4096 + v[3] * 64 + v[4]
      b1 = int(n / 65536)
      b2 = int((n % 65536) / 256)
      b3 = n % 256
      printf "%d,%d,%d\n", b1, b2, b3
    }
  '
}

# Register a new WARP identity against Cloudflare official API and populate `out_ns`.
# Strictly enforces HTTP 2xx, single-pass JSON parse, 3-byte reserved check, and ZERO credential leakage (R3-22).
agsbx_warp_register() {
  local out_ns="${1:-WARP_REG}"
  local pvk='' pub='' tos='' payload='' tmp_resp='' flat='' line='' ptr='' rest='' jtype='' jval=''
  local cid='' v4='172.16.0.2' v6='' reserved='' e_pub='' post_rc=0

  agsbx_kv_clear "$out_ns" || return 1
  agsbx_warp_generate_keypair WARP_GEN_KP || return $?
  _agsbx_kv_get_into WARP_GEN_KP 'private_key' pvk || return 1
  _agsbx_kv_get_into WARP_GEN_KP 'public_key' pub || return 1
  agsbx_kv_clear WARP_GEN_KP || true

  tos=$(LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%S.000Z' 2>/dev/null) || tos='2026-01-01T00:00:00.000Z'
  _agsbx_json_escape_into "$pub" e_pub || return 1
  payload="{\"key\":\"${e_pub}\",\"install_id\":\"\",\"fcm_token\":\"\",\"tos\":\"${tos}\",\"model\":\"Linux\",\"serial_number\":\"\",\"locale\":\"en_US\"}"

  tmp_resp=$(mktemp "${TMPDIR:-/tmp}/.agsbx-warp-reg.XXXXXX") || return 1
  chmod 0600 -- "$tmp_resp" || { rm -f -- "$tmp_resp"; return 1; }

  if agsbx_ui_progress_enabled; then
    agsbx_ui_run_with_wait '正在向 Cloudflare WARP 官方 API 註冊網路身份（完成立即退出）' 0 /dev/null \
      agsbx_http_post_json "$AGSBX_WARP_API_URL" "$payload" "$tmp_resp" "$AGSBX_WARP_API_HOST" 20 'okhttp/3.12.1' || post_rc=$?
  else
    agsbx_http_post_json "$AGSBX_WARP_API_URL" "$payload" "$tmp_resp" "$AGSBX_WARP_API_HOST" 20 'okhttp/3.12.1' || post_rc=$?
  fi
  if [ "$post_rc" -ne 0 ]; then
    rm -f -- "$tmp_resp"
    agsbx_log_err "Cloudflare WARP API registration failed (rc=${post_rc}; response redacted per R3-22); refusing direct fallback"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  # Single-pass JSON parse via L1 json.sh (never regex-scrapes or echoes raw response body)
  flat=$(agsbx_json_flatten "$tmp_resp") || {
    rm -f -- "$tmp_resp"
    agsbx_log_err "Cloudflare WARP API returned malformed JSON (response redacted per R3-22); refusing direct fallback"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  rm -f -- "$tmp_resp"

  while IFS= read -r line; do
    ptr="${line%%	*}"
    rest="${line#*	}"
    jtype="${rest%%	*}"
    jval="${rest#*	}"
    [ "$jtype" = 'string' ] || continue
    case "$ptr" in
      /config/client_id)
        _agsbx_json_unescape_into "$jval" cid || cid=''
        ;;
      /config/interface/addresses/v4)
        _agsbx_json_unescape_into "$jval" v4 || v4='172.16.0.2'
        ;;
      /config/interface/addresses/v6)
        _agsbx_json_unescape_into "$jval" v6 || v6=''
        ;;
    esac
  done <<EOF_WARP_FLAT
$flat
EOF_WARP_FLAT

  v4="${v4%%/*}"
  v6="${v6%%/*}"
  if ! agsbx_valid_ipv4 "$v4"; then
    v4='172.16.0.2'
  fi
  if [ -z "$v6" ] || ! agsbx_valid_ipv6 "$v6"; then
    agsbx_log_err "WARP API response missing valid IPv6 interface address (redacted per R3-22); refusing direct fallback"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ -z "$cid" ]; then
    agsbx_log_err "WARP API response missing client_id field (redacted per R3-22); refusing direct fallback"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  reserved=$(_agsbx_warp_decode_reserved_from_client_id "$cid") || {
    agsbx_log_err "WARP API client_id did not decode to exact 3-byte reserved tuple (redacted per R3-22); refusing direct fallback"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  agsbx_kv_set "$out_ns" 'private_key' "$pvk" || return 1
  agsbx_kv_set "$out_ns" 'public_key' "$pub" || return 1
  agsbx_kv_set "$out_ns" 'v4' "$v4" || return 1
  agsbx_kv_set "$out_ns" 'v6' "$v6" || return 1
  agsbx_kv_set "$out_ns" 'reserved' "$reserved" || return 1
  agsbx_ui_step_ok 'Cloudflare WARP 網路身份與金鑰對已就緒'
  return 0
}

# Load & strictly validate secrets/warp.kv into out_ns
agsbx_warp_load_kv() {
  local file="${1:-${AGSBX_FILE_SECRET_WARP:-}}"
  local out_ns="${2:-WARP_CRED}"
  local pvk='' v4='' v6='' res=''

  [ -n "$file" ] && [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 3
  agsbx_kv_load "$file" "$out_ns" 'warp_credentials' 1 || return 3
  _agsbx_kv_get_into "$out_ns" 'private_key' pvk || return 3
  _agsbx_kv_get_into "$out_ns" 'v4' v4 || v4='172.16.0.2'
  _agsbx_kv_get_into "$out_ns" 'v6' v6 || return 3
  _agsbx_kv_get_into "$out_ns" 'reserved' res || return 3

  agsbx_warp_valid_key "$pvk" || return 3
  agsbx_valid_ipv4 "$v4" || return 3
  agsbx_valid_ipv6 "$v6" || return 3
  agsbx_warp_valid_reserved "$res" || return 3
  return 0
}

# Prepare staged secrets/warp.kv (reusing valid existing credentials when available, or registering fresh)
# Args: $1=dest_kv, $2=existing_kv(opt)
agsbx_warp_prepare_kv() {
  local dest_kv="${1:-}"
  local existing_kv="${2:-}"

  [ -n "$dest_kv" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if [ -n "$existing_kv" ] && [ -f "$existing_kv" ] && [ ! -L "$existing_kv" ]; then
    if agsbx_warp_load_kv "$existing_kv" WARP_PREP_EXIST 2>/dev/null; then
      agsbx_ui_step_note '複用本機已保存的 Cloudflare WARP 網路憑據'
      agsbx_kv_write "$dest_kv" WARP_PREP_EXIST 'warp_credentials' 1 0600
      return $?
    fi
  fi
  agsbx_warp_register WARP_PREP_NEW || return $?
  agsbx_kv_write "$dest_kv" WARP_PREP_NEW 'warp_credentials' 1 0600
}

# --- 3. 15-Rule Dual-Core Split Routing Resolver ---

# Resolve WARP rule into KV namespace `out_ns`:
#   sb_used(yes|no), sb_primary(warp-out|direct), sb_fallback(warp-out|direct), sb_cidr_json
#   xr_used(yes|no), xr_primary(warp-out|direct), xr_fallback(warp-out|direct), xr_cidr_json, xr_warp_strategy
agsbx_warp_resolve_rule() {
  local rule="${1:-}"
  local out_ns="${2:-WARP_RULE}"
  local s1='direct' s2='direct' x1='direct' x2='direct'
  local sip='"::/0", "0.0.0.0/0"' xip='"::/0", "0.0.0.0/0"'
  local sb_used='no' xr_used='no' xr_wstrat='ForceIPv6v4'

  agsbx_kv_clear "$out_ns" || return 1
  case "$rule" in
    '')
      ;;
    sx|xs)
      s1='warp-out'; s2='warp-out'; x1='warp-out'; x2='warp-out'
      sb_used='yes'; xr_used='yes'
      ;;
    s)
      s1='warp-out'; s2='warp-out'
      sb_used='yes'
      ;;
    s4)
      s1='warp-out'; s2='direct'; sip='"0.0.0.0/0"'
      sb_used='yes'
      ;;
    s6)
      s1='warp-out'; s2='direct'; sip='"::/0"'
      sb_used='yes'
      ;;
    x)
      x1='warp-out'; x2='warp-out'
      xr_used='yes'
      ;;
    x4)
      x1='warp-out'; x2='direct'; xip='"0.0.0.0/0"'
      xr_used='yes'
      ;;
    x6)
      x1='warp-out'; x2='direct'; xip='"::/0"'
      xr_used='yes'
      ;;
    s4x4|x4s4)
      s1='warp-out'; s2='direct'; sip='"0.0.0.0/0"'
      x1='warp-out'; x2='direct'; xip='"0.0.0.0/0"'
      sb_used='yes'; xr_used='yes'
      ;;
    s4x6|x6s4)
      s1='warp-out'; s2='direct'; sip='"0.0.0.0/0"'
      x1='warp-out'; x2='direct'; xip='"::/0"'
      sb_used='yes'; xr_used='yes'
      ;;
    s6x4|x4s6)
      s1='warp-out'; s2='direct'; sip='"::/0"'
      x1='warp-out'; x2='direct'; xip='"0.0.0.0/0"'
      sb_used='yes'; xr_used='yes'
      ;;
    s6x6|x6s6)
      s1='warp-out'; s2='direct'; sip='"::/0"'
      x1='warp-out'; x2='direct'; xip='"::/0"'
      sb_used='yes'; xr_used='yes'
      ;;
    sx4|x4s)
      s1='warp-out'; s2='warp-out'
      x1='warp-out'; x2='direct'; xip='"0.0.0.0/0"'
      sb_used='yes'; xr_used='yes'
      ;;
    sx6|x6s)
      s1='warp-out'; s2='warp-out'
      x1='warp-out'; x2='direct'; xip='"::/0"'
      sb_used='yes'; xr_used='yes'
      ;;
    xs4|s4x)
      s1='warp-out'; s2='direct'; sip='"0.0.0.0/0"'
      x1='warp-out'; x2='warp-out'
      sb_used='yes'; xr_used='yes'
      ;;
    xs6|s6x)
      s1='warp-out'; s2='direct'; sip='"::/0"'
      x1='warp-out'; x2='warp-out'
      sb_used='yes'; xr_used='yes'
      ;;
    *)
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  case "$rule" in
    *x4*) xr_wstrat='ForceIPv4' ;;
    *x6*) xr_wstrat='ForceIPv6' ;;
    *)    xr_wstrat='ForceIPv6v4' ;;
  esac

  agsbx_kv_set "$out_ns" 'sb_used' "$sb_used" || return 1
  agsbx_kv_set "$out_ns" 'sb_primary' "$s1" || return 1
  agsbx_kv_set "$out_ns" 'sb_fallback' "$s2" || return 1
  agsbx_kv_set "$out_ns" 'sb_cidr_json' "$sip" || return 1
  agsbx_kv_set "$out_ns" 'xr_used' "$xr_used" || return 1
  agsbx_kv_set "$out_ns" 'xr_primary' "$x1" || return 1
  agsbx_kv_set "$out_ns" 'xr_fallback' "$x2" || return 1
  agsbx_kv_set "$out_ns" 'xr_cidr_json' "$xip" || return 1
  agsbx_kv_set "$out_ns" 'xr_warp_strategy' "$xr_wstrat" || return 1
  return 0
}

# --- 4. Core JSON Renderers (Xray & Sing-box) ---

# Select WARP endpoint IP based on host connectivity (IPv4 preferred, IPv6 fallback on v6-only host)
_agsbx_warp_select_endpoint_host() {
  local has_v4='' has_v6=''
  _agsbx_kv_get_into HOST 'host.has_ipv4' has_v4 || has_v4='yes'
  _agsbx_kv_get_into HOST 'host.has_ipv6' has_v6 || has_v6='no'
  if [ "$has_v4" = 'no' ] && [ "$has_v6" = 'yes' ]; then
    printf '%s\n' "$AGSBX_WARP_ENDPOINT_V6"
  else
    printf '%s\n' "$AGSBX_WARP_ENDPOINT_V4"
  fi
}

# Render Xray WARP outbounds (`x-warp-out` + `warp-out`) without leading comma
agsbx_warp_render_xray_outbounds() {
  local warp_kv="${1:-${AGSBX_FILE_SECRET_WARP:-}}"
  local xr_wstrat="${2:-ForceIPv6v4}"
  local pvk='' v4='' v6='' res='' ep_host='' ep='' e_pvk='' e_v4='' e_v6='' e_pub='' e_ep='' e_ws=''

  agsbx_warp_load_kv "$warp_kv" WARP_XR_CRED || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  _agsbx_kv_get_into WARP_XR_CRED 'private_key' pvk || return 3
  _agsbx_kv_get_into WARP_XR_CRED 'v4' v4 || return 3
  _agsbx_kv_get_into WARP_XR_CRED 'v6' v6 || return 3
  _agsbx_kv_get_into WARP_XR_CRED 'reserved' res || return 3

  ep_host=$(_agsbx_warp_select_endpoint_host)
  if agsbx_valid_ipv6 "$ep_host"; then
    ep="[${ep_host}]:${AGSBX_WARP_ENDPOINT_PORT}"
  else
    ep="${ep_host}:${AGSBX_WARP_ENDPOINT_PORT}"
  fi

  _agsbx_json_escape_into "$pvk" e_pvk || return 1
  _agsbx_json_escape_into "$v4" e_v4 || return 1
  _agsbx_json_escape_into "$v6" e_v6 || return 1
  _agsbx_json_escape_into "$AGSBX_WARP_PEER_PUBKEY" e_pub || return 1
  _agsbx_json_escape_into "$ep" e_ep || return 1
  _agsbx_json_escape_into "$xr_wstrat" e_ws || return 1

  cat <<EOF_WARP_XR
    {
      "tag": "x-warp-out",
      "protocol": "wireguard",
      "settings": {
        "secretKey": "${e_pvk}",
        "mtu": ${AGSBX_WARP_MTU},
        "address": [
          "${e_v4}/32",
          "${e_v6}/128"
        ],
        "peers": [
          {
            "publicKey": "${e_pub}",
            "allowedIPs": [
              "0.0.0.0/0",
              "::/0"
            ],
            "endpoint": "${e_ep}"
          }
        ],
        "reserved": [${res}]
      }
    },
    {
      "tag": "warp-out",
      "protocol": "freedom",
      "settings": {
        "domainStrategy": "${e_ws}"
      },
      "proxySettings": {
        "tag": "x-warp-out"
      }
    }
EOF_WARP_XR
  return 0
}

# Render Sing-box 1.12+ WireGuard endpoint entry (`warp-out`) without leading comma
agsbx_warp_render_singbox_endpoint() {
  local warp_kv="${1:-${AGSBX_FILE_SECRET_WARP:-}}"
  local pvk='' v4='' v6='' res='' ep_host='' e_pvk='' e_v4='' e_v6='' e_pub='' e_ep=''

  agsbx_warp_load_kv "$warp_kv" WARP_SB_CRED || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  _agsbx_kv_get_into WARP_SB_CRED 'private_key' pvk || return 3
  _agsbx_kv_get_into WARP_SB_CRED 'v4' v4 || return 3
  _agsbx_kv_get_into WARP_SB_CRED 'v6' v6 || return 3
  _agsbx_kv_get_into WARP_SB_CRED 'reserved' res || return 3

  ep_host=$(_agsbx_warp_select_endpoint_host)
  _agsbx_json_escape_into "$pvk" e_pvk || return 1
  _agsbx_json_escape_into "$v4" e_v4 || return 1
  _agsbx_json_escape_into "$v6" e_v6 || return 1
  _agsbx_json_escape_into "$AGSBX_WARP_PEER_PUBKEY" e_pub || return 1
  _agsbx_json_escape_into "$ep_host" e_ep || return 1

  cat <<EOF_WARP_SB
    {
      "type": "wireguard",
      "tag": "warp-out",
      "system": false,
      "mtu": ${AGSBX_WARP_MTU},
      "address": [
        "${e_v4}/32",
        "${e_v6}/128"
      ],
      "private_key": "${e_pvk}",
      "peers": [
        {
          "address": "${e_ep}",
          "port": ${AGSBX_WARP_ENDPOINT_PORT},
          "public_key": "${e_pub}",
          "allowed_ips": [
            "0.0.0.0/0",
            "::/0"
          ],
          "reserved": [${res}]
        }
      ]
    }
EOF_WARP_SB
  return 0
}

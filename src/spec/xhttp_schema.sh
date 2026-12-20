# Airgosbx dev2 — L3 Pure XHTTP Extra, FinalMask & Xray QUIC Schema/Renderer (zero I/O)
# Single authoritative shell counterpart of contracts/protocols.json (41 xhttp_extra_keys,
# 8 xray_profile prefixes). Zero disk I/O, zero calls into src/cores/*, zero global mutation.

[ -n "${_AGSBX_MOD_SPEC_XHTTP_SCHEMA_LOADED:-}" ] && return 0
_AGSBX_MOD_SPEC_XHTTP_SCHEMA_LOADED=1

# 41 xhttp_extra_keys aligned column-for-column with contracts/protocols.json
# Format: key|json_field|kind|fallback|side
agsbx_xhttp_extra_schema() {
  cat <<'EOF_XHTTP_EXTRA_SCHEMA'
xpadding|xPaddingBytes|range:1:4096|100-1000|both
xpadobfs|xPaddingObfsMode|enum:true,false|true|both
xpadkey|xPaddingKey|token|x_padding|both
xpadheader|xPaddingHeader|token|Referer|both
xpadplacement|xPaddingPlacement|enum:queryInHeader,query,header,cookie|queryInHeader|both
xpadmethod|xPaddingMethod|enum:repeat-x,tokenish|repeat-x|both
xheaders64|headers|headers||client
xnogrpc|noGRPCHeader|enum:true,false|false|client
xnosse|noSSEHeader|enum:true,false|false|server
xupmethod|uplinkHTTPMethod|enum:POST,PUT,PATCH,GET|POST|both
xsessionplacement|sessionPlacement|enum:path,query,header,cookie|path|both
xsessionkey|sessionKey|opt-token||both
xseqplacement|seqPlacement|enum:path,query,header,cookie|path|both
xseqkey|seqKey|opt-token||both
xdataplacement|uplinkDataPlacement|enum:body,auto,header,cookie|body|both
xdatakey|uplinkDataKey|opt-token||both
xchunksize|uplinkChunkSize|range:0:16777216|0|client
xpostbytes|scMaxEachPostBytes|range:1:16777216|1000000|both
xpostinterval|scMinPostsIntervalMs|range:0:60000|30|client
xbufferposts|scMaxBufferedPosts|int:1:4096|30|server
xstreamsecs|scStreamUpServerSecs|range:0:86400|20-80|server
xheaderbytes|serverMaxHeaderBytes|int:0:1048576|8192|server
xmuxcon|xmux.maxConcurrency|range:0:1024|0|client
xmuxmax|xmux.maxConnections|range:0:128|3|client
xmuxreuse|xmux.cMaxReuseTimes|range:0:2147483647|0|client
xmuxrequests|xmux.hMaxRequestTimes|range:0:2147483647|600-900|client
xmuxsecs|xmux.hMaxReusableSecs|range:0:2147483647|1800-3000|client
xmuxkeepalive|xmux.hKeepAlivePeriod|keepalive|0|client
xdownload|downloadSettings|enum:true,false|false|control
xdownaddr|address|address||download
xdownport|port|int:1:65535|443|download
xdownsecurity|security|enum:tls,reality,none|tls|download
xdownsni|serverName|hostname||download
xdownhost|host|host||download
xdownpath|path|path||download
xdownmode|mode|enum:auto,packet-up,stream-up|auto|download
xdownfp|fingerprint|enum:chrome,firefox,safari,edge,random,randomized|chrome|download
xdownpbk|password|pubkey||download
xdownsid|shortId|hex||download
xdowninsecure|allowInsecure|enum:true,false|false|download
xdownfm|finalmask|enum:none,inherit|none|download
EOF_XHTTP_EXTRA_SCHEMA
}

# Map xray_profile short prefix -> canonical protocol ID
agsbx_xhttp_profile_proto_id() {
  case "${1:-}" in
    vl)  printf 'vlpt\n'; return 0 ;;
    xh)  printf 'xhpt\n'; return 0 ;;
    vx)  printf 'vxpt\n'; return 0 ;;
    vw)  printf 'vwpt\n'; return 0 ;;
    vm)  printf 'vmpt\n'; return 0 ;;
    hy)  printf 'xhypt\n'; return 0 ;;
    xvd) printf 'xvcdnpt\n'; return 0 ;;
    xva) printf 'xvargopt\n'; return 0 ;;
    *)   return 1 ;;
  esac
}

# Allowed per-profile tuning/FM keys matching contracts/protocols.json
agsbx_xhttp_profile_fm_keys() {
  case "${1:-}" in
    vl|xh)    printf 'fmpass fmascii fmpadding fmfraglen fmfragdelay fmfragsplit\n'; return 0 ;;
    vx|vw|vm) printf 'fmpass fmascii fmpadding fmheader\n'; return 0 ;;
    hy)       printf 'fmpass fmascii fmpadding fmheader fmdomain fmnoise fmreset fmdelay\n'; return 0 ;;
    xvd|xva)  printf 'fmfraglen fmfragdelay fmfragsplit\n'; return 0 ;;
    *)        return 1 ;;
  esac
}

# Validate integer or integer range "A" or "A-B" within [min, max] (Bash 3.2 safe)
agsbx_xhttp_range_valid() {
  local value="${1:-}"
  local minimum="${2:-0}"
  local maximum="${3:-0}"
  local re_rng='^[0-9]{1,10}(-[0-9]{1,10})?$'
  local first last

  [[ "$value" =~ $re_rng ]] || return 1
  case "$value" in
    *-*)
      first="${value%%-*}"
      last="${value#*-}"
      ;;
    *)
      first="$value"
      last="$value"
      ;;
  esac
  first=$(( 10#$first ))
  last=$(( 10#$last ))
  if [ "$first" -ge "$minimum" ] && [ "$last" -le "$maximum" ] && [ "$first" -le "$last" ]; then
    return 0
  fi
  return 1
}

agsbx_xhttp_mask_selected() {
  case ",${1:-}," in
    *",${2:-},"*) return 0 ;;
    *)            return 1 ;;
  esac
}

# Normalize and canonically order FinalMask CSV list for tcp or udp transport.
# UDP accepts at most 1 format mask plus optional noise.
agsbx_xhttp_normalize_masks() {
  local raw="${1:-none}"
  local transport="${2:-tcp}"
  local rest token normalized='' format_count=0 ordered=''

  if [ -z "$raw" ] || [ "$raw" = 'none' ]; then
    printf 'none\n'
    return 0
  fi
  case "$raw" in
    ,*|*,|*,,*|*[!a-z0-9,-]*) return 1 ;;
  esac

  rest="$raw"
  while [ -n "$rest" ]; do
    case "$rest" in
      *,*) token="${rest%%,*}"; rest="${rest#*,}" ;;
      *)   token="$rest"; rest='' ;;
    esac
    case "${transport}:${token}" in
      tcp:sudoku|tcp:header-custom|tcp:fragment) ;;
      udp:noise|udp:salamander|udp:sudoku|udp:header-custom|udp:header-dns|udp:header-dtls|udp:header-srtp|udp:header-utp|udp:header-wechat|udp:header-wireguard|udp:mkcp-original|udp:mkcp-aes128gcm) ;;
      *) return 1 ;;
    esac
    if agsbx_xhttp_mask_selected "$normalized" "$token"; then
      continue
    fi
    if [ "$transport" = 'udp' ] && [ "$token" != 'noise' ]; then
      format_count=$(( format_count + 1 ))
    fi
    normalized="${normalized}${normalized:+,}${token}"
  done

  if [ "$format_count" -gt 1 ]; then
    return 1
  fi

  for token in noise header-custom header-dns header-dtls header-srtp header-utp header-wechat header-wireguard mkcp-original mkcp-aes128gcm salamander sudoku fragment; do
    if agsbx_xhttp_mask_selected "$normalized" "$token"; then
      ordered="${ordered}${ordered:+,}${token}"
    fi
  done
  [ -n "$ordered" ] || ordered='none'
  printf '%s\n' "$ordered"
  return 0
}

# Resolve effective option value from L3 options store: <profile>_<key> > <key> > <fallback>
# Special rule: xva:xnosse defaults to true (Argo Tunnel requires noSSEHeader=true).
agsbx_xhttp_opt_value() {
  local profile="${1:-}"
  local key="${2:-}"
  local fallback="${3:-}"
  local scoped="${profile}_${key}"
  local st val

  if [ "${profile}:${key}" = 'xva:xnosse' ]; then
    fallback='true'
  fi

  if [ -n "$profile" ] && agsbx_opt_is_known_key "$scoped"; then
    st=$(agsbx_opt_state "$scoped" 2>/dev/null) || st='unset'
    if [ "$st" = 'value' ]; then
      val=$(agsbx_opt_get_raw "$scoped" 2>/dev/null) || val=''
      printf '%s' "$val"
      return 0
    fi
  fi

  if agsbx_opt_is_known_key "$key"; then
    st=$(agsbx_opt_state "$key" 2>/dev/null) || st='unset'
    if [ "$st" = 'value' ]; then
      val=$(agsbx_opt_get_raw "$key" 2>/dev/null) || val=''
      printf '%s' "$val"
      return 0
    fi
  fi

  printf '%s' "$fallback"
  return 0
}

# Validate strict canonical Base64 headers ("Name: Value" lines) and render JSON object.
agsbx_xhttp_headers_json() {
  local encoded="${1:-}"
  local re_b64='^[A-Za-z0-9+/]*={0,2}$'
  local re_hdr='^[A-Za-z0-9][A-Za-z0-9_.-]*$'
  local decoded canonical line hname hval lower seen='|' output='' count=0 rc_ctrl
  local esc_name esc_val

  if [ -z "$encoded" ]; then
    printf '{}\n'
    return 0
  fi
  if [ "${#encoded}" -gt 8192 ] || ! [[ "$encoded" =~ $re_b64 ]]; then
    return 1
  fi
  decoded=$(printf '%s' "$encoded" | agsbx_dec_b64_raw 2>/dev/null) || return 1
  canonical=$(printf '%s' "$decoded" | agsbx_enc_b64_raw 2>/dev/null) || return 1
  if [ "$canonical" != "$encoded" ]; then
    return 1
  fi

  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      *:*) ;;
      *) return 1 ;;
    esac
    hname="${line%%:*}"
    hval="${line#*:}"
    if ! [[ "$hname" =~ $re_hdr ]] || [ "${#hname}" -gt 128 ]; then
      return 1
    fi
    while [ "${hval# }" != "$hval" ]; do
      hval="${hval# }"
    done
    if [ "${#hval}" -gt 2048 ]; then
      return 1
    fi
    rc_ctrl=0
    agsbx_str_has_ctrl "$hval" || rc_ctrl=$?
    [ "$rc_ctrl" -eq 1 ] || return 1
    lower=$(agsbx_to_lower "$hname")
    case "$lower" in
      host|content-length|transfer-encoding|connection) return 1 ;;
    esac
    case "$seen" in
      *"|${lower}|"*) return 1 ;;
    esac
    seen="${seen}${lower}|"
    count=$(( count + 1 ))
    [ "$count" -le 24 ] || return 1
    esc_name=$(agsbx_json_escape_str "$hname") || return 1
    esc_val=$(agsbx_json_escape_str "$hval") || return 1
    output="${output}${output:+,}\"${esc_name}\":\"${esc_val}\""
  done <<EOF_XHTTP_HDRS
$decoded
EOF_XHTTP_HDRS

  printf '{%s}\n' "$output"
  return 0
}

# Check enum value against comma-separated choices (Bash 3.2 safe, no read -a)
_agsbx_xhttp_in_enum() {
  local val="${1:-}"
  local choices="${2:-}"
  if [ -z "$val" ]; then
    return 1
  fi
  case "$val" in
    *,*) return 1 ;;
  esac
  case ",${choices}," in
    *",${val},"*) return 0 ;;
    *)            return 1 ;;
  esac
}

# Validate generic + per-profile tuning/FM fields (records errors via agsbx_spec_add_error)
_agsbx_xhttp_validate_profile_tuning() {
  local profile="${1:-}"
  local ctx="${profile:-common}"
  local xhyfm_val="${2:-none}"
  local xpadding xmuxcon xmuxmax fmpass fmascii fmpadding fmheader fmdomain
  local fmnoise fmreset fmdelay fmfraglen fmfragdelay fmfragsplit
  local con_max max_max rc_ctrl
  local re_hex_hdr='^([0-9A-Fa-f]{2})+$'

  xpadding=$(agsbx_xhttp_opt_value "$profile" 'xpadding' '100-1000')
  xmuxcon=$(agsbx_xhttp_opt_value "$profile" 'xmuxcon' '0')
  xmuxmax=$(agsbx_xhttp_opt_value "$profile" 'xmuxmax' '3')
  fmpass=$(agsbx_xhttp_opt_value "$profile" 'fmpass' '')
  fmascii=$(agsbx_xhttp_opt_value "$profile" 'fmascii' 'prefer_entropy')
  fmpadding=$(agsbx_xhttp_opt_value "$profile" 'fmpadding' '0-0')
  fmheader=$(agsbx_xhttp_opt_value "$profile" 'fmheader' '')
  fmdomain=$(agsbx_xhttp_opt_value "$profile" 'fmdomain' '')
  fmnoise=$(agsbx_xhttp_opt_value "$profile" 'fmnoise' '32-128')
  fmreset=$(agsbx_xhttp_opt_value "$profile" 'fmreset' '30-60')
  fmdelay=$(agsbx_xhttp_opt_value "$profile" 'fmdelay' '0')
  fmfraglen=$(agsbx_xhttp_opt_value "$profile" 'fmfraglen' '100-200')
  fmfragdelay=$(agsbx_xhttp_opt_value "$profile" 'fmfragdelay' '0')
  fmfragsplit=$(agsbx_xhttp_opt_value "$profile" 'fmfragsplit' '3-6')

  if ! agsbx_xhttp_range_valid "$xpadding" 1 4096 \
    || ! agsbx_xhttp_range_valid "$xmuxcon" 0 1024 \
    || ! agsbx_xhttp_range_valid "$xmuxmax" 0 128 \
    || ! agsbx_xhttp_range_valid "$fmpadding" 0 100 \
    || ! agsbx_xhttp_range_valid "$fmnoise" 1 1200 \
    || ! agsbx_xhttp_range_valid "$fmreset" 0 3600 \
    || ! agsbx_xhttp_range_valid "$fmdelay" 0 1000 \
    || ! agsbx_xhttp_range_valid "$fmfraglen" 1 16384 \
    || ! agsbx_xhttp_range_valid "$fmfragdelay" 0 1000 \
    || ! agsbx_xhttp_range_valid "$fmfragsplit" 1 64; then
    agsbx_spec_add_error 2 "${ctx}" "invalid XHTTP/FinalMask numeric range parameter in ${ctx}"
    return 1
  fi

  con_max=$(( 10#${xmuxcon##*-} ))
  max_max=$(( 10#${xmuxmax##*-} ))
  if [ "$con_max" -gt 0 ] && [ "$max_max" -gt 0 ]; then
    agsbx_spec_add_error 2 "${ctx}" "xmuxcon and xmuxmax cannot both be positive in ${ctx}"
    return 1
  fi

  case "$fmascii" in
    prefer_entropy|prefer_ascii) ;;
    *)
      agsbx_spec_add_error 2 "${ctx}" "fmascii must be prefer_entropy or prefer_ascii in ${ctx}"
      return 1
      ;;
  esac

  if [ -n "$fmheader" ]; then
    if ! [[ "$fmheader" =~ $re_hex_hdr ]] || [ "${#fmheader}" -lt 2 ] || [ "${#fmheader}" -gt 256 ]; then
      agsbx_spec_add_error 2 "${ctx}" "fmheader must be 1..128 bytes of hex in ${ctx}"
      return 1
    fi
  fi

  if [ -n "$fmpass" ]; then
    rc_ctrl=0
    agsbx_str_has_ctrl "$fmpass" || rc_ctrl=$?
    if [ "$rc_ctrl" -ne 1 ] || [ "${#fmpass}" -gt 256 ]; then
      agsbx_spec_add_error 2 "${ctx}" "fmpass exceeds 256 chars or contains control chars in ${ctx}"
      return 1
    fi
  fi

  if [ "$profile" = 'hy' ] && agsbx_xhttp_mask_selected "$xhyfm_val" 'header-dns'; then
    if ! agsbx_valid_domain "$fmdomain"; then
      agsbx_spec_add_error 2 'hy_fmdomain' "header-dns requires a valid hy_fmdomain or fmdomain"
      return 1
    fi
  fi
  return 0
}

# Validate all 41 XHTTP extra fields for one enabled extra profile (xh|vx|xvd|xva)
agsbx_xhttp_validate_extra() {
  local profile="${1:-}"
  local mode="${2:-auto}"
  local masks="${3:-none}"
  local schema_text key field kind fallback side val rc_ctrl
  local choice minimum maximum download method placement security
  local down_addr down_pbk down_sni down_mode down_fm
  local re_int10='^[0-9]{1,10}$'
  local re_tok='^[A-Za-z0-9_.-]{1,128}$'
  local re_addr='^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._:-]+)$'
  local re_pbk='^[A-Za-z0-9_-]{43}$'
  local re_sid='^([0-9A-Fa-f]{2})*$'

  schema_text=$(agsbx_xhttp_extra_schema)
  while IFS='|' read -r key field kind fallback side; do
    [ -n "$key" ] || continue
    val=$(agsbx_xhttp_opt_value "$profile" "$key" "$fallback")
    if [ "${#val}" -gt 8192 ]; then
      agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} exceeds 8192 bytes"
      return 1
    fi
    rc_ctrl=0
    agsbx_str_has_ctrl "$val" || rc_ctrl=$?
    if [ "$rc_ctrl" -ne 1 ]; then
      agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} contains control characters"
      return 1
    fi

    case "$kind" in
      range:*|int:*)
        IFS=':' read -r choice minimum maximum <<EOF_RNG_SPEC
$kind
EOF_RNG_SPEC
        if [ "$choice" = 'int' ] && ! [[ "$val" =~ $re_int10 ]]; then
          agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} must be an integer"
          return 1
        fi
        if ! agsbx_xhttp_range_valid "$val" "$minimum" "$maximum"; then
          agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} value out of valid range (${minimum}..${maximum})"
          return 1
        fi
        ;;
      keepalive)
        if [ "$val" != '-1' ]; then
          case "$val" in
            *-*) agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} must be -1 or 0..86400"; return 1 ;;
          esac
          if ! agsbx_xhttp_range_valid "$val" 0 86400; then
            agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} must be -1 or 0..86400"
            return 1
          fi
        fi
        ;;
      enum:*)
        if ! _agsbx_xhttp_in_enum "$val" "${kind#enum:}"; then
          agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} value '${val}' not in allowed enum"
          return 1
        fi
        ;;
      headers)
        if ! agsbx_xhttp_headers_json "$val" >/dev/null; then
          agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} is not a valid canonical Base64 header list"
          return 1
        fi
        ;;
      token|opt-token)
        if [ "$kind" = 'opt-token' ] && [ -z "$val" ]; then
          :
        elif ! [[ "$val" =~ $re_tok ]]; then
          agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} must match 1..128 [A-Za-z0-9_.-]"
          return 1
        fi
        ;;
      address|hostname|host)
        if [ -n "$val" ]; then
          if [ "${#val}" -gt 1024 ] || ! [[ "$val" =~ $re_addr ]]; then
            agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} must be a bare address/host without scheme or path"
            return 1
          fi
        fi
        ;;
      path)
        if [ -n "$val" ]; then
          case "$val" in
            /*) [ "${#val}" -le 1024 ] || { agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} exceeds 1024 chars"; return 1; } ;;
            *)  agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} must start with /"; return 1 ;;
          esac
        fi
        ;;
      pubkey)
        if [ -n "$val" ] && ! [[ "$val" =~ $re_pbk ]]; then
          agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} must be a 43-char base64url REALITY public key"
          return 1
        fi
        ;;
      hex)
        if [ -n "$val" ]; then
          if [ "${#val}" -gt 16 ] || ! [[ "$val" =~ $re_sid ]]; then
            agsbx_spec_add_error 2 "${profile}_${key}" "${profile}_${key} must be even-length hex <=16 chars"
            return 1
          fi
        fi
        ;;
      *)
        agsbx_spec_add_error 2 "${profile}_${key}" "unsupported extra schema kind: ${kind}"
        return 1
        ;;
    esac
  done <<EOF_XHTTP_VAL_SCHEMA
$schema_text
EOF_XHTTP_VAL_SCHEMA

  method=$(agsbx_xhttp_opt_value "$profile" 'xupmethod' 'POST')
  placement=$(agsbx_xhttp_opt_value "$profile" 'xdataplacement' 'body')
  if { [ "$method" = 'GET' ] || [ "$placement" = 'header' ] || [ "$placement" = 'cookie' ]; } && [ "$mode" != 'packet-up' ]; then
    agsbx_spec_add_error 2 "${profile}" "${profile} GET/header/cookie uplink requires mode=packet-up"
    return 1
  fi
  if [ "$method" = 'GET' ] && [ "$placement" != 'header' ] && [ "$placement" != 'cookie' ]; then
    agsbx_spec_add_error 2 "${profile}_xupmethod" "GET uplink requires xdataplacement=header or cookie"
    return 1
  fi
  if [ "$profile" = 'xva' ] && [ "$(agsbx_xhttp_opt_value 'xva' 'xnosse' 'true')" != 'true' ]; then
    agsbx_spec_add_error 2 'xva_xnosse' "xvargopt (Argo Tunnel) requires noSSEHeader=true"
    return 1
  fi

  download=$(agsbx_xhttp_opt_value "$profile" 'xdownload' 'false')
  if [ "$download" = 'true' ]; then
    if [ "$mode" = 'stream-one' ]; then
      agsbx_spec_add_error 2 "${profile}_xdownload" "stream-one cannot use standalone downloadSettings"
      return 1
    fi
    down_addr=$(agsbx_xhttp_opt_value "$profile" 'xdownaddr' '')
    if [ -z "$down_addr" ]; then
      agsbx_spec_add_error 2 "${profile}_xdownaddr" "downloadSettings requires xdownaddr"
      return 1
    fi
    security=$(agsbx_xhttp_opt_value "$profile" 'xdownsecurity' 'tls')
    if [ "$security" = 'reality' ]; then
      down_pbk=$(agsbx_xhttp_opt_value "$profile" 'xdownpbk' '')
      down_sni=$(agsbx_xhttp_opt_value "$profile" 'xdownsni' '')
      if [ -z "$down_pbk" ] || [ -z "$down_sni" ]; then
        agsbx_spec_add_error 2 "${profile}_xdownsecurity" "REALITY downloadSettings requires xdownsni and xdownpbk"
        return 1
      fi
    fi
    if [ "$method" = 'GET' ] || [ "$placement" = 'header' ] || [ "$placement" = 'cookie' ]; then
      down_mode=$(agsbx_xhttp_opt_value "$profile" 'xdownmode' 'auto')
      if [ "$down_mode" != 'packet-up' ]; then
        agsbx_spec_add_error 2 "${profile}_xdownmode" "downloadSettings inheriting GET/header/cookie requires xdownmode=packet-up"
        return 1
      fi
    fi
    down_fm=$(agsbx_xhttp_opt_value "$profile" 'xdownfm' 'none')
    if [ "$down_fm" = 'inherit' ]; then
      if [ "$security" = 'none' ] && agsbx_xhttp_mask_selected "$masks" 'fragment'; then
        agsbx_spec_add_error 2 "${profile}_xdownfm" "downloadSettings with security=none cannot inherit tlshello fragment"
        return 1
      fi
      if [ "$security" = 'reality' ] && agsbx_xhttp_mask_selected "$masks" 'header-custom'; then
        agsbx_spec_add_error 2 "${profile}_xdownfm" "REALITY downloadSettings cannot inherit header-custom"
        return 1
      fi
    fi
  fi
  return 0
}

# Validate and normalize all Xray Extra / FinalMask / Mode / QUIC options into KV namespace SPEC.
# Called by src/spec/normalize.sh after protocol, CDN, Argo, and core-selection checks.
agsbx_xhttp_validate_all() {
  local IFS=$' \t\n'
  local selected cdnym argo_target spec opt proto prefix transport st val bool_val norm_fm
  local has_xhypt='no' xhycc_val='auto' xhyup_val='0' xhydown_val='0'
  local mode_opt mode_proto mode_prefix mode_extra mode_val
  local vm_core='' xhyfm_norm='none'
  local re_int6='^[0-9]{1,6}$'

  selected=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || selected=''
  cdnym=$(agsbx_kv_get SPEC 'cdn.domain' 2>/dev/null) || cdnym=''
  argo_target=$(agsbx_kv_get SPEC 'argo.target' 2>/dev/null) || argo_target=''
  if agsbx_kv_has SPEC 'proto.xhypt.enabled'; then
    has_xhypt='yes'
  fi

  # 1. Strict boolean extra toggles (aligned with contracts/cli-schema.json strict_booleans)
  for spec in xhextra:xhpt:xh vxextra:vxpt:vx xvcdnextra:xvcdnpt:xvd xvargoextra:xvargopt:xva; do
    IFS=':' read -r opt proto prefix <<EOF_EX_SPEC
$spec
EOF_EX_SPEC
    bool_val='no'
    st=$(agsbx_opt_state "$opt") || return 2
    if [ "$st" != 'unset' ]; then
      val=$(agsbx_opt_get "$opt") || return 2
      if ! bool_val=$(agsbx_parse_strict_bool "$val"); then
        agsbx_spec_add_error 2 "$opt" "${opt} requires strict boolean y or n"
        bool_val='no'
      elif [ "$bool_val" = 'yes' ] && ! agsbx_kv_has SPEC "proto.${proto}.enabled"; then
        agsbx_spec_add_error 2 "$opt" "${opt} requires ${proto} to be enabled"
      fi
    fi
    agsbx_kv_set SPEC "xray.extra.${prefix}" "$bool_val" || return 2
  done

  # 2. FinalMask options per protocol
  for spec in vlfm:vlpt:vl:tcp xhfm:xhpt:xh:tcp vxfm:vxpt:vx:tcp vwfm:vwpt:vw:tcp vmfm:vmpt:vm:tcp xhyfm:xhypt:hy:udp xvcdnfm:xvcdnpt:xvd:tcp xvargofm:xvargopt:xva:tcp; do
    IFS=':' read -r opt proto prefix transport <<EOF_FM_SPEC
$spec
EOF_FM_SPEC
    norm_fm='none'
    st=$(agsbx_opt_state "$opt") || return 2
    if [ "$st" = 'value' ]; then
      val=$(agsbx_opt_get "$opt") || return 2
      if ! norm_fm=$(agsbx_xhttp_normalize_masks "$val" "$transport"); then
        agsbx_spec_add_error 2 "$opt" "${opt} contains unsupported ${transport} FinalMask type or combination"
        norm_fm='none'
      elif [ "$norm_fm" != 'none' ] && ! agsbx_kv_has SPEC "proto.${proto}.enabled"; then
        agsbx_spec_add_error 2 "$opt" "${opt} requires ${proto} to be enabled"
      fi
    fi

    if [ "$norm_fm" != 'none' ]; then
      case "$opt" in
        xvcdnfm|xvargofm)
          if [ "$norm_fm" != 'fragment' ]; then
            agsbx_spec_add_error 2 "$opt" "${opt} only allows client-side tlshello fragment (Cloudflare cannot decode private FM)"
          fi
          ;;
        vxfm|vwfm|vmfm)
          if agsbx_xhttp_mask_selected "$norm_fm" 'fragment'; then
            agsbx_spec_add_error 2 "$opt" "${opt} direct plain inbound has no outer TLS and cannot use fragment"
          fi
          if [ -n "$cdnym" ]; then
            agsbx_spec_add_error 2 "$opt" "${opt} cannot use private TCP FM when cdnym is set"
          fi
          ;;
        vlfm|xhfm)
          if agsbx_xhttp_mask_selected "$norm_fm" 'header-custom'; then
            agsbx_spec_add_error 2 "$opt" "${opt} on REALITY inbound does not support header-custom"
          fi
          ;;
      esac
      if [ "$opt" = 'vmfm' ] && [ "$argo_target" = 'vmpt' ]; then
        agsbx_spec_add_error 2 'vmfm' "vmfm cannot be combined with argo=vmpt"
      fi
      if [ "$opt" = 'vwfm' ] && [ "$argo_target" = 'vwpt' ]; then
        agsbx_spec_add_error 2 'vwfm' "vwfm cannot be combined with argo=vwpt"
      fi
      if [ "$opt" = 'vmfm' ] && agsbx_kv_has SPEC 'proto.vmpt.enabled'; then
        vm_core=$(agsbx_proto_resolve_core 'vmpt' "$selected" 2>/dev/null) || vm_core='xray'
        if [ "$vm_core" = 'singbox' ]; then
          agsbx_spec_add_error 2 'vmfm' "vmpt resolves to singbox and cannot use Xray vmfm"
        fi
      fi
    fi

    agsbx_kv_set SPEC "xray.fm.${prefix}" "$norm_fm" || return 2
    [ "$prefix" = 'hy' ] && xhyfm_norm="$norm_fm"
  done

  # 3. XHTTP client modes (xhmode, vxmode, xvcdnmode; xvargopt fixed packet-up)
  for spec in xhmode:xhpt:xh vxmode:vxpt:vx xvcdnmode:xvcdnpt:xvd; do
    IFS=':' read -r mode_opt mode_proto mode_prefix <<EOF_MODE_SPEC
$spec
EOF_MODE_SPEC
    mode_extra=$(agsbx_kv_get SPEC "xray.extra.${mode_prefix}" 2>/dev/null) || mode_extra='no'
    mode_val='auto'
    if [ "$mode_prefix" = 'vx' ] && [ "$mode_extra" = 'yes' ]; then
      mode_val='packet-up'
    fi
    st=$(agsbx_opt_state "$mode_opt") || return 2
    if [ "$st" = 'value' ]; then
      mode_val=$(agsbx_opt_get "$mode_opt") || return 2
      case "$mode_val" in
        auto|packet-up|stream-up|stream-one) ;;
        *)
          agsbx_spec_add_error 2 "$mode_opt" "invalid ${mode_opt}: ${mode_val}"
          mode_val='auto'
          ;;
      esac
    fi
    if [ "$mode_prefix" = 'xvd' ] || { [ "$mode_prefix" = 'vx' ] && [ -n "$cdnym" ]; }; then
      [ "$mode_val" != 'auto' ] || mode_val='packet-up'
      if [ "$mode_val" = 'stream-one' ]; then
        agsbx_spec_add_error 2 "$mode_opt" "CDN XHTTP does not allow stream-one; use packet-up or stream-up"
      fi
    fi
    agsbx_kv_set SPEC "xray.mode.${mode_prefix}" "$mode_val" || return 2
  done
  agsbx_kv_set SPEC 'xray.mode.xva' 'packet-up' || return 2

  # 4. Xray Hysteria2 QUIC parameters (xhycc, xhyup, xhydown)
  if [ "$(agsbx_opt_state 'xhycc')" = 'value' ]; then
    xhycc_val=$(agsbx_opt_get 'xhycc') || return 2
    case "$xhycc_val" in
      auto|bbr|reno|brutal|force-brutal) ;;
      *)
        agsbx_spec_add_error 2 'xhycc' "xhycc must be auto, bbr, reno, brutal, or force-brutal"
        xhycc_val='auto'
        ;;
    esac
  fi
  if [ "$(agsbx_opt_state 'xhyup')" = 'value' ]; then
    xhyup_val=$(agsbx_opt_get 'xhyup') || return 2
    if ! [[ "$xhyup_val" =~ $re_int6 ]] || ! agsbx_xhttp_range_valid "$xhyup_val" 0 100000; then
      agsbx_spec_add_error 2 'xhyup' "xhyup must be an integer 0..100000 Mbps"
      xhyup_val='0'
    else
      xhyup_val=$(( 10#$xhyup_val ))
    fi
  fi
  if [ "$(agsbx_opt_state 'xhydown')" = 'value' ]; then
    xhydown_val=$(agsbx_opt_get 'xhydown') || return 2
    if ! [[ "$xhydown_val" =~ $re_int6 ]] || ! agsbx_xhttp_range_valid "$xhydown_val" 0 100000; then
      agsbx_spec_add_error 2 'xhydown' "xhydown must be an integer 0..100000 Mbps"
      xhydown_val='0'
    else
      xhydown_val=$(( 10#$xhydown_val ))
    fi
  fi
  if [ "$xhycc_val" = 'force-brutal' ] && { [ "$xhyup_val" -eq 0 ] || [ "$xhydown_val" -eq 0 ]; }; then
    agsbx_spec_add_error 2 'xhycc' "xhycc=force-brutal requires positive xhyup and xhydown"
  fi
  if [ "$has_xhypt" != 'yes' ] && { [ "$xhycc_val" != 'auto' ] || [ "$xhyup_val" -ne 0 ] || [ "$xhydown_val" -ne 0 ]; }; then
    agsbx_spec_add_error 2 'xhycc' "Xray QUIC parameters (xhycc/xhyup/xhydown) require xhypt to be enabled"
  fi
  agsbx_kv_set SPEC 'xray.xhycc' "$xhycc_val" || return 2
  agsbx_kv_set SPEC 'xray.xhyup' "$xhyup_val" || return 2
  agsbx_kv_set SPEC 'xray.xhydown' "$xhydown_val" || return 2

  # 5. Validate tuning/FM ranges globally and per profile
  _agsbx_xhttp_validate_profile_tuning '' "$xhyfm_norm" || true
  for prefix in vl xh vx vw vm hy xvd xva; do
    _agsbx_xhttp_validate_profile_tuning "$prefix" "$xhyfm_norm" || true
  done

  # 6. Validate full 41-key XHTTP extra schema for each profile with extra=yes
  for prefix in xh vx xvd xva; do
    if [ "$(agsbx_kv_get SPEC "xray.extra.${prefix}" 2>/dev/null)" = 'yes' ]; then
      mode_val=$(agsbx_kv_get SPEC "xray.mode.${prefix}" 2>/dev/null) || mode_val='auto'
      norm_fm=$(agsbx_kv_get SPEC "xray.fm.${prefix}" 2>/dev/null) || norm_fm='none'
      agsbx_xhttp_validate_extra "$prefix" "$mode_val" "$norm_fm" || true
    fi
  done

  return 0
}

# Pure JSON renderer for XHTTP `extra` object (server or client side).
# Args: $1=side(server|client), $2=profile(xh|vx|xvd|xva), $3=transport_path, $4=inherited_fm_json(opt)
agsbx_xhttp_render_extra_json() {
  local side="${1:-}"
  local profile="${2:-}"
  local tpath="${3:-}"
  local inherited_fm="${4:-}"
  local schema_text key field kind fallback target val rendered body='' mux='' result
  local address port security sni host path mode fp pbk sid insecure down_fm='' tls_fields=''
  local e_val e_addr e_sni e_host e_path

  case "$side" in server|client) ;; *) return 1 ;; esac
  case "$profile" in xh|vx|xvd|xva) ;; *) return 1 ;; esac

  schema_text=$(agsbx_xhttp_extra_schema)
  while IFS='|' read -r key field kind fallback target; do
    [ -n "$key" ] || continue
    case "$target" in
      control|download) continue ;;
    esac
    if [ "$target" != 'both' ] && [ "$target" != "$side" ]; then
      continue
    fi
    val=$(agsbx_xhttp_opt_value "$profile" "$key" "$fallback")
    case "$kind" in
      headers)
        rendered=$(agsbx_xhttp_headers_json "$val") || return 1
        ;;
      enum:true,false)
        case "$val" in
          true|false) rendered="$val" ;;
          *) return 1 ;;
        esac
        ;;
      int:*|keepalive)
        if [ "$val" = '-1' ]; then
          rendered='-1'
        else
          rendered=$(( 10#$val ))
        fi
        ;;
      *)
        e_val=$(agsbx_json_escape_str "$val") || return 1
        rendered="\"${e_val}\""
        ;;
    esac

    case "$field" in
      xmux.*)
        mux="${mux}${mux:+,}\"${field#xmux.}\":${rendered}"
        ;;
      *)
        body="${body}${body:+,}\"${field}\":${rendered}"
        case "$field" in
          sessionPlacement) body="${body},\"sessionIDPlacement\":${rendered}" ;;
          sessionKey)       body="${body},\"sessionIDKey\":${rendered}" ;;
        esac
        ;;
    esac
  done <<EOF_XHTTP_REND_SCHEMA
$schema_text
EOF_XHTTP_REND_SCHEMA

  if [ -n "$mux" ]; then
    body="${body}${body:+,}\"xmux\":{${mux}}"
  fi
  result="{${body}}"

  if [ "$side" = 'client' ] && [ "$(agsbx_xhttp_opt_value "$profile" 'xdownload' 'false')" = 'true' ]; then
    address=$(agsbx_xhttp_opt_value "$profile" 'xdownaddr' '')
    port=$(agsbx_xhttp_opt_value "$profile" 'xdownport' '443')
    port=$(( 10#$port ))
    security=$(agsbx_xhttp_opt_value "$profile" 'xdownsecurity' 'tls')
    sni=$(agsbx_xhttp_opt_value "$profile" 'xdownsni' '')
    [ -n "$sni" ] || sni="$address"
    host=$(agsbx_xhttp_opt_value "$profile" 'xdownhost' '')
    path=$(agsbx_xhttp_opt_value "$profile" 'xdownpath' '')
    [ -n "$path" ] || path="$tpath"
    [ -n "$path" ] || return 1
    mode=$(agsbx_xhttp_opt_value "$profile" 'xdownmode' 'auto')
    fp=$(agsbx_xhttp_opt_value "$profile" 'xdownfp' 'chrome')

    e_addr=$(agsbx_json_escape_str "$address") || return 1
    e_sni=$(agsbx_json_escape_str "$sni") || return 1
    e_host=$(agsbx_json_escape_str "$host") || return 1
    e_path=$(agsbx_json_escape_str "$path") || return 1

    case "$security" in
      tls)
        insecure=$(agsbx_xhttp_opt_value "$profile" 'xdowninsecure' 'false')
        tls_fields=",\"tlsSettings\":{\"serverName\":\"${e_sni}\",\"fingerprint\":\"${fp}\",\"alpn\":[\"h2\"],\"allowInsecure\":${insecure}}"
        ;;
      reality)
        pbk=$(agsbx_xhttp_opt_value "$profile" 'xdownpbk' '')
        sid=$(agsbx_xhttp_opt_value "$profile" 'xdownsid' '')
        tls_fields=",\"realitySettings\":{\"serverName\":\"${e_sni}\",\"fingerprint\":\"${fp}\",\"password\":\"${pbk}\",\"shortId\":\"${sid}\"}"
        ;;
    esac
    if [ "$(agsbx_xhttp_opt_value "$profile" 'xdownfm' 'none')" = 'inherit' ] && [ -n "$inherited_fm" ]; then
      down_fm=",\"finalmask\":${inherited_fm}"
    fi
    body="${body},\"downloadSettings\":{\"address\":\"${e_addr}\",\"port\":${port},\"network\":\"xhttp\",\"security\":\"${security}\"${tls_fields}${down_fm},\"xhttpSettings\":{\"host\":\"${e_host}\",\"path\":\"${e_path}\",\"mode\":\"${mode}\",\"extra\":${result}}}"
  fi

  printf '{%s}\n' "$body"
  return 0
}

# Pure JSON renderer for Xray `finalmask` object (server or client side).
# Returns empty output when no masks and no quicParams apply.
# Args: $1=side(server|client), $2=profile, $3=norm_masks, $4=fm_password(opt),
#       $5=fm_header(opt), $6=xhyjpt_range(opt)
agsbx_xhttp_render_fm_json() {
  local side="${1:-}"
  local profile="${2:-}"
  local norm_masks="${3:-none}"
  local fm_pass="${4:-}"
  local fm_hdr="${5:-}"
  local hop_range="${6:-}"
  local transport='tcp' rest token settings masks='' out=''
  local fmascii fmpadding fmdomain fmnoise fmreset fmdelay fmfraglen fmfragdelay fmfragsplit
  local pad_min pad_max e_pass e_dom
  local xhycc xhyup xhydown congestion hop_json='' brutal_up brutal_down

  case "$side" in server|client) ;; *) return 1 ;; esac
  case "$profile" in
    hy) transport='udp' ;;
    vl|xh|vx|vw|vm|xvd|xva) transport='tcp' ;;
    *) return 1 ;;
  esac

  fmascii=$(agsbx_xhttp_opt_value "$profile" 'fmascii' 'prefer_entropy')
  fmpadding=$(agsbx_xhttp_opt_value "$profile" 'fmpadding' '0-0')
  fmdomain=$(agsbx_xhttp_opt_value "$profile" 'fmdomain' '')
  fmnoise=$(agsbx_xhttp_opt_value "$profile" 'fmnoise' '32-128')
  fmreset=$(agsbx_xhttp_opt_value "$profile" 'fmreset' '30-60')
  fmdelay=$(agsbx_xhttp_opt_value "$profile" 'fmdelay' '0')
  fmfraglen=$(agsbx_xhttp_opt_value "$profile" 'fmfraglen' '100-200')
  fmfragdelay=$(agsbx_xhttp_opt_value "$profile" 'fmfragdelay' '0')
  fmfragsplit=$(agsbx_xhttp_opt_value "$profile" 'fmfragsplit' '3-6')

  pad_min=$(( 10#${fmpadding%%-*} ))
  pad_max=$(( 10#${fmpadding##*-} ))
  e_pass=$(agsbx_json_escape_str "$fm_pass") || return 1
  e_dom=$(agsbx_json_escape_str "$fmdomain") || return 1

  if [ -n "$norm_masks" ] && [ "$norm_masks" != 'none' ]; then
    rest="$norm_masks"
    while [ -n "$rest" ]; do
      case "$rest" in
        *,*) token="${rest%%,*}"; rest="${rest#*,}" ;;
        *)   token="$rest"; rest='' ;;
      esac
      if [ "$side" = 'server' ] && [ "$token" = 'fragment' ]; then
        continue
      fi
      case "$token" in
        fragment)
          settings="{\"packets\":\"tlshello\",\"length\":\"${fmfraglen}\",\"delay\":\"${fmfragdelay}\",\"maxSplit\":\"${fmfragsplit}\"}"
          ;;
        sudoku)
          [ -n "$fm_pass" ] || return 1
          settings="{\"password\":\"${e_pass}\",\"ascii\":\"${fmascii}\",\"paddingMin\":${pad_min},\"paddingMax\":${pad_max}}"
          ;;
        salamander|mkcp-aes128gcm)
          [ -n "$fm_pass" ] || return 1
          settings="{\"password\":\"${e_pass}\"}"
          ;;
        noise)
          settings="{\"reset\":\"${fmreset}\",\"noise\":[{\"rand\":\"${fmnoise}\",\"randRange\":\"0-255\",\"delay\":\"${fmdelay}\"}]}"
          ;;
        header-custom)
          [ -n "$fm_hdr" ] || return 1
          if [ "$transport" = 'tcp' ]; then
            settings="{\"clients\":[[{\"type\":\"hex\",\"packet\":\"${fm_hdr}\"}]],\"servers\":[[{\"type\":\"hex\",\"packet\":\"${fm_hdr}\"}]]}"
          else
            settings="{\"client\":[{\"type\":\"hex\",\"packet\":\"${fm_hdr}\"}],\"server\":[{\"type\":\"hex\",\"packet\":\"${fm_hdr}\"}]}"
          fi
          ;;
        header-dns)
          [ -n "$fmdomain" ] || return 1
          settings="{\"domain\":\"${e_dom}\"}"
          ;;
        *)
          settings='{}'
          ;;
      esac
      masks="${masks}${masks:+,}{\"type\":\"${token}\",\"settings\":${settings}}"
    done
    if [ -n "$masks" ]; then
      out="\"${transport}\":[${masks}]"
    fi
  fi

  if [ "$profile" = 'hy' ]; then
    xhycc=$(agsbx_kv_get SPEC 'xray.xhycc' 2>/dev/null) || xhycc='auto'
    xhyup=$(agsbx_kv_get SPEC 'xray.xhyup' 2>/dev/null) || xhyup='0'
    xhydown=$(agsbx_kv_get SPEC 'xray.xhydown' 2>/dev/null) || xhydown='0'
    if [ -n "$hop_range" ] || [ "$xhycc" != 'auto' ] || [ "$xhyup" != '0' ] || [ "$xhydown" != '0' ]; then
      congestion="$xhycc"
      [ "$congestion" != 'auto' ] || congestion='brutal'
      if [ -n "$hop_range" ]; then
        hop_json=",\"udpHop\":{\"ports\":\"${hop_range}\",\"interval\":15}"
      fi
      if [ "$side" = 'client' ]; then
        brutal_up="$xhyup"
        brutal_down="$xhydown"
      else
        brutal_up="$xhydown"
        brutal_down="$xhyup"
      fi
      out="${out}${out:+,}\"quicParams\":{\"congestion\":\"${congestion}\",\"brutalUp\":\"${brutal_up}mbps\",\"brutalDown\":\"${brutal_down}mbps\"${hop_json}}"
    fi
  fi

  if [ -n "$out" ]; then
    printf '{%s}\n' "$out"
  fi
  return 0
}

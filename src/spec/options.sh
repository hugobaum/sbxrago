# Airgosbx dev2 — L3 One-Shot Tri-State Option Store (zero I/O, zero eval)
# Distinguishes: unset | empty | value; unexports & clears snapshotted env vars (#12).
# All internal locals in snapshot functions use `_opt_` prefix to avoid shadowing user vars
# such as `name`, `sub`, `ipv`, `argo`, `warp`, `cert`, `naive`, `xdns`, `xicmp`, `xdrive`.

[ -n "${_AGSBX_MOD_SPEC_OPTIONS_LOADED:-}" ] && return 0
_AGSBX_MOD_SPEC_OPTIONS_LOADED=1

_AGSBX_OPT_KNOWN_BUILT=0
_AGSBX_OPT_KNOWN_LIST=''
_AGSBX_RAW_SET_KEYS=''

# Base known non-indexed option keys (kept strictly aligned with contracts/cli-schema.json)
_AGSBX_OPT_STATIC_KEYS='
vlpt xhpt xhypt vxpt vwpt xvcdnpt xvargopt
xdns xicmp xdrive
shypt tupt anpt arpt sspt
vmpt sopt naive mierupt
cdnym argo agn agk
xhextra xhmode xhfm vlfm
vxextra vxmode vxfm vwfm vmfm
xhyjpt xhycc xhyup xhydown xhyfm
xvcdnextra xvcdnmode xvcdnfm xvargoextra xvargofm
xdnsym xdnsres xdriveservice xdrivefolder xdriveauthfile xdriveclientfolder
obfs_pass shyjpt
naiveuser naivepass naivesite naivebuild
mieruuser mierupass mierutrans mierurange mierumux mieruhs mierumtu mieruidle mieruunlock mieruhint
warp secp securl secuot
name uuid reym ipv ippz
cert certym certip certwild certcrt certkey certdns
acmeca acmem acmetimeout
CF_Token CF_Account_ID CF_Zone_ID CF_Key CF_Email
zerossl_eab_kid zerossl_eab_hmac sslcom_eab_kid sslcom_eab_hmac
sub subpt subid subauth subpass subcipher
hyjpt agsbxurl showlinks systune
'

_AGSBX_OPT_XHTTP_EXTRA_BASE='
xpadding xpadobfs xpadkey xpadheader xpadplacement xpadmethod
xheaders64 xnogrpc xnosse xupmethod
xsessionplacement xsessionkey xseqplacement xseqkey
xdataplacement xdatakey xchunksize xpostbytes xpostinterval
xbufferposts xstreamsecs xheaderbytes
xmuxcon xmuxmax xmuxreuse xmuxrequests xmuxsecs xmuxkeepalive
xdownload xdownaddr xdownport xdownsecurity xdownsni
xdownhost xdownpath xdownmode xdownfp xdownpbk xdownsid
xdowninsecure xdownfm
'

_AGSBX_OPT_FM_BASE='
fmpass fmascii fmpadding fmheader fmdomain fmnoise fmreset fmdelay
fmfraglen fmfragdelay fmfragsplit
'

_agsbx_opt_register_known_key() {
  local _opt_k="${1:-}"
  local _opt_flag="_AGSBX_OPT_KNOWN__${_opt_k}"
  if [ "${!_opt_flag:-}" != '1' ]; then
    printf -v "$_opt_flag" '%s' '1'
    if [ -n "$_AGSBX_OPT_KNOWN_LIST" ]; then
      _AGSBX_OPT_KNOWN_LIST="${_AGSBX_OPT_KNOWN_LIST}
${_opt_k}"
    else
      _AGSBX_OPT_KNOWN_LIST="$_opt_k"
    fi
  fi
}

_agsbx_opt_init_known_keys() {
  local IFS=$' \t\n'
  local _opt_k _opt_i _opt_p _opt_b
  [ "$_AGSBX_OPT_KNOWN_BUILT" -eq 1 ] && return 0

  for _opt_k in $_AGSBX_OPT_STATIC_KEYS $_AGSBX_OPT_XHTTP_EXTRA_BASE $_AGSBX_OPT_FM_BASE; do
    _agsbx_opt_register_known_key "$_opt_k"
  done

  # Secondary proxy groups B1..B16 (secp1..16, securl1..16, secuot1..16)
  _opt_i=1
  while [ "$_opt_i" -le 16 ]; do
    _agsbx_opt_register_known_key "secp${_opt_i}"
    _agsbx_opt_register_known_key "securl${_opt_i}"
    _agsbx_opt_register_known_key "secuot${_opt_i}"
    _opt_i=$(( _opt_i + 1 ))
  done

  # Per-protocol Xray profile-scoped keys matching contracts/protocols.json
  for _opt_p in vl xh; do
    for _opt_b in fmpass fmascii fmpadding fmfraglen fmfragdelay fmfragsplit; do
      _agsbx_opt_register_known_key "${_opt_p}_${_opt_b}"
    done
  done
  for _opt_p in vx vw vm; do
    for _opt_b in fmpass fmascii fmpadding fmheader; do
      _agsbx_opt_register_known_key "${_opt_p}_${_opt_b}"
    done
  done
  for _opt_b in fmpass fmascii fmpadding fmheader fmdomain fmnoise fmreset fmdelay; do
    _agsbx_opt_register_known_key "hy_${_opt_b}"
  done
  for _opt_p in xvd xva; do
    for _opt_b in fmfraglen fmfragdelay fmfragsplit; do
      _agsbx_opt_register_known_key "${_opt_p}_${_opt_b}"
    done
  done
  for _opt_p in xh vx xvd xva; do
    for _opt_b in $_AGSBX_OPT_XHTTP_EXTRA_BASE; do
      _agsbx_opt_register_known_key "${_opt_p}_${_opt_b}"
    done
  done

  _AGSBX_OPT_KNOWN_BUILT=1
  return 0
}

agsbx_opt_is_known_key() {
  local LC_ALL=C
  local _opt_k="${1:-}"
  local _opt_flag
  [ "$_AGSBX_OPT_KNOWN_BUILT" -eq 1 ] || _agsbx_opt_init_known_keys
  case "$_opt_k" in
    ''|[0-9_]*|*[!A-Za-z0-9_]*) return 1 ;;
  esac
  _opt_flag="_AGSBX_OPT_KNOWN__${_opt_k}"
  [ "${!_opt_flag:-}" = '1' ]
}

agsbx_opt_reset() {
  local _opt_k _opt_svar _opt_vvar
  if [ -n "$_AGSBX_RAW_SET_KEYS" ]; then
    while IFS= read -r _opt_k; do
      [ -n "$_opt_k" ] || continue
      _opt_svar="_AGSBX_RAW_SET__${_opt_k}"
      _opt_vvar="_AGSBX_RAW_VAL__${_opt_k}"
      unset -v "$_opt_svar" "$_opt_vvar"
    done <<EOF_OPT_RESET
$_AGSBX_RAW_SET_KEYS
EOF_OPT_RESET
  fi
  _AGSBX_RAW_SET_KEYS=''
  return 0
}

# Set option programmatically (used by snapshot, TUI structured draft, and tests)
agsbx_opt_set() {
  local _opt_k="${1:-}"
  local _opt_v="${2:-}"
  local _opt_svar _opt_vvar
  agsbx_opt_is_known_key "$_opt_k" || return 1
  _opt_svar="_AGSBX_RAW_SET__${_opt_k}"
  _opt_vvar="_AGSBX_RAW_VAL__${_opt_k}"
  if [ "${!_opt_svar:-}" != '1' ]; then
    printf -v "$_opt_svar" '%s' '1'
    if [ -n "$_AGSBX_RAW_SET_KEYS" ]; then
      _AGSBX_RAW_SET_KEYS="${_AGSBX_RAW_SET_KEYS}
${_opt_k}"
    else
      _AGSBX_RAW_SET_KEYS="$_opt_k"
    fi
  fi
  printf -v "$_opt_vvar" '%s' "$_opt_v"
  return 0
}

agsbx_opt_unset() {
  local _opt_k="${1:-}"
  local _opt_svar _opt_vvar _opt_line _opt_next=''
  agsbx_opt_is_known_key "$_opt_k" || return 1
  _opt_svar="_AGSBX_RAW_SET__${_opt_k}"
  _opt_vvar="_AGSBX_RAW_VAL__${_opt_k}"
  [ "${!_opt_svar:-}" = '1' ] || return 0
  unset -v "$_opt_svar" "$_opt_vvar"
  if [ -n "$_AGSBX_RAW_SET_KEYS" ]; then
    while IFS= read -r _opt_line; do
      [ -n "$_opt_line" ] && [ "$_opt_line" != "$_opt_k" ] || continue
      if [ -n "$_opt_next" ]; then
        _opt_next="${_opt_next}
${_opt_line}"
      else
        _opt_next="$_opt_line"
      fi
    done <<EOF_OPT_UNSET
$_AGSBX_RAW_SET_KEYS
EOF_OPT_UNSET
  fi
  _AGSBX_RAW_SET_KEYS="$_opt_next"
  return 0
}

# One-shot capture from current shell environment; immediately unexports and unsets
# captured vars so child processes (curl/tar/cores) never inherit secrets (#12).
agsbx_opt_snapshot_env() {
  local _opt_k _opt_val
  _agsbx_opt_init_known_keys
  agsbx_opt_reset || return 1

  while IFS= read -r _opt_k; do
    [ -n "$_opt_k" ] || continue
    if [ -n "${!_opt_k+x}" ]; then
      _opt_val="${!_opt_k}"
      agsbx_opt_set "$_opt_k" "$_opt_val" || return 1
      export -n "${_opt_k?}" 2>/dev/null || true
      unset -v "$_opt_k"
    fi
  done <<EOF_OPT_ALL
$_AGSBX_OPT_KNOWN_LIST
EOF_OPT_ALL
  return 0
}

# Internal *_into helpers avoid per-key subshells in spec hot paths.
# The last argument must always be a literal caller-local variable name.
_agsbx_opt_state_into() {
  local LC_ALL=C
  local _opt_k="${1:-}"
  local _opt_flag _opt_svar _opt_vvar
  [ "$_AGSBX_OPT_KNOWN_BUILT" -eq 1 ] || _agsbx_opt_init_known_keys
  case "$_opt_k" in
    ''|[0-9_]*|*[!A-Za-z0-9_]*) return 1 ;;
  esac
  _opt_flag="_AGSBX_OPT_KNOWN__${_opt_k}"
  [ "${!_opt_flag:-}" = '1' ] || return 1
  _opt_svar="_AGSBX_RAW_SET__${_opt_k}"
  if [ "${!_opt_svar:-}" != '1' ]; then
    printf -v "$2" '%s' 'unset'
    return 0
  fi
  _opt_vvar="_AGSBX_RAW_VAL__${_opt_k}"
  if [ -z "${!_opt_vvar:-}" ]; then
    printf -v "$2" '%s' 'empty'
  else
    printf -v "$2" '%s' 'value'
  fi
  return 0
}

_agsbx_opt_get_into() {
  local LC_ALL=C
  local _opt_k="${1:-}"
  local _opt_flag _opt_svar _opt_vvar
  [ "$_AGSBX_OPT_KNOWN_BUILT" -eq 1 ] || _agsbx_opt_init_known_keys
  case "$_opt_k" in
    ''|[0-9_]*|*[!A-Za-z0-9_]*) return 1 ;;
  esac
  _opt_flag="_AGSBX_OPT_KNOWN__${_opt_k}"
  [ "${!_opt_flag:-}" = '1' ] || return 1
  _opt_svar="_AGSBX_RAW_SET__${_opt_k}"
  [ "${!_opt_svar:-}" = '1' ] || return 1
  _opt_vvar="_AGSBX_RAW_VAL__${_opt_k}"
  printf -v "$2" '%s' "${!_opt_vvar:-}"
  return 0
}

# Sets $2 to exact raw value and returns 0 iff key is set and non-empty; else sets $2='' and returns 1
_agsbx_opt_value_into() {
  local LC_ALL=C
  local _opt_k="${1:-}"
  local _opt_flag _opt_svar _opt_vvar _opt_val
  printf -v "$2" '%s' ''
  [ "$_AGSBX_OPT_KNOWN_BUILT" -eq 1 ] || _agsbx_opt_init_known_keys
  case "$_opt_k" in
    ''|[0-9_]*|*[!A-Za-z0-9_]*) return 1 ;;
  esac
  _opt_flag="_AGSBX_OPT_KNOWN__${_opt_k}"
  [ "${!_opt_flag:-}" = '1' ] || return 1
  _opt_svar="_AGSBX_RAW_SET__${_opt_k}"
  [ "${!_opt_svar:-}" = '1' ] || return 1
  _opt_vvar="_AGSBX_RAW_VAL__${_opt_k}"
  _opt_val="${!_opt_vvar:-}"
  [ -n "$_opt_val" ] || return 1
  printf -v "$2" '%s' "$_opt_val"
  return 0
}

# Tri-state query: prints "unset", "empty", or "value"
agsbx_opt_state() {
  local _opt_st=''
  _agsbx_opt_state_into "${1:-}" _opt_st || return 1
  printf '%s\n' "$_opt_st"
  return 0
}

agsbx_opt_is_set() {
  local _opt_k="${1:-}"
  local _opt_svar
  agsbx_opt_is_known_key "$_opt_k" || return 1
  _opt_svar="_AGSBX_RAW_SET__${_opt_k}"
  [ "${!_opt_svar:-}" = '1' ]
}

# Prints exact value + newline; returns 0 if set (even empty), 1 if unset
agsbx_opt_get() {
  local _opt_val=''
  _agsbx_opt_get_into "${1:-}" _opt_val || return 1
  printf '%s\n' "$_opt_val"
  return 0
}

# Prints exact raw bytes without trailing newline (for multiline values like xheaders64)
agsbx_opt_get_raw() {
  local _opt_val=''
  _agsbx_opt_get_into "${1:-}" _opt_val || return 1
  printf '%s' "$_opt_val"
  return 0
}

agsbx_opt_list_set_keys() {
  [ -n "$_AGSBX_RAW_SET_KEYS" ] || return 0
  printf '%s\n' "$_AGSBX_RAW_SET_KEYS" | LC_ALL=C sort
}

# Returns 0 if any protocol selection/port variable is set (including explicit empty like vlpt= or mierurange)
agsbx_opt_has_protocol_intent() {
  local _opt_k
  for _opt_k in vlpt xhpt xhypt vxpt vwpt xvcdnpt xvargopt \
                xdns xicmp xdrive shypt tupt anpt arpt sspt \
                vmpt sopt naive mierupt mierurange; do
    if agsbx_opt_is_set "$_opt_k"; then
      return 0
    fi
  done
  return 1
}

# Returns 0 if any deployment/config variable is set (excludes non-deploy keys agsbxurl/ippz/showlinks)
agsbx_opt_has_deploy_intent() {
  local _opt_k
  [ -n "$_AGSBX_RAW_SET_KEYS" ] || return 1
  while IFS= read -r _opt_k; do
    [ -n "$_opt_k" ] || continue
    case "$_opt_k" in
      agsbxurl|ippz|showlinks) ;;
      *) return 0 ;;
    esac
  done <<EOF_OPT_DEPLOY_INTENT
$_AGSBX_RAW_SET_KEYS
EOF_OPT_DEPLOY_INTENT
  return 1
}

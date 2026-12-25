# Airgosbx dev2 — L3 Static Protocol Capability Registry (#52; zero I/O)
# Authoritative mirror of contracts/protocols.json (verified column-for-column in Linux CI).

[ -n "${_AGSBX_MOD_SPEC_PROTOCOL_REGISTRY_LOADED:-}" ] && return 0
_AGSBX_MOD_SPEC_PROTOCOL_REGISTRY_LOADED=1

AGSBX_PROTO_ALL='vlpt xhpt xhypt vxpt vwpt xvcdnpt xvargopt xdns xicmp xdrive shypt tupt anpt arpt sspt vmpt sopt naive mieru'

agsbx_proto_list_all() {
  local IFS=$' \t\n'
  local p
  for p in $AGSBX_PROTO_ALL; do
    printf '%s\n' "$p"
  done
}

agsbx_proto_exists() {
  case "${1:-}" in
    vlpt|xhpt|xhypt|vxpt|vwpt|xvcdnpt|xvargopt|xdns|xicmp|xdrive|\
    shypt|tupt|anpt|arpt|sspt|vmpt|sopt|naive|mieru)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

# Maps CLI/env variable name to canonical protocol ID (mierupt -> mieru)
agsbx_proto_from_env_key() {
  local key="${1:-}"
  case "$key" in
    mierupt) printf 'mieru\n'; return 0 ;;
    *)
      agsbx_proto_exists "$key" || return 1
      [ "$key" != 'mieru' ] || return 1
      printf '%s\n' "$key"
      return 0
      ;;
  esac
}

_agsbx_proto_env_key_into() {
  local _pr_id="${1:-}"
  agsbx_proto_exists "$_pr_id" || return 1
  case "$_pr_id" in
    mieru) printf -v "$2" '%s' 'mierupt' ;;
    *)     printf -v "$2" '%s' "$_pr_id" ;;
  esac
}

# Maps canonical protocol ID to CLI/env variable name (mieru -> mierupt)
agsbx_proto_env_key() {
  local _pr_out=''
  _agsbx_proto_env_key_into "${1:-}" _pr_out || return 1
  printf '%s\n' "$_pr_out"
}

agsbx_proto_list_by_group() {
  local group="${1:-}"
  case "$group" in
    xray)    printf '%s\n' vlpt xhpt xhypt vxpt vwpt xvcdnpt xvargopt xdns xicmp xdrive ;;
    singbox) printf '%s\n' shypt tupt anpt arpt sspt ;;
    caddy)   printf '%s\n' naive ;;
    mita)    printf '%s\n' mieru ;;
    auto)    printf '%s\n' vmpt sopt ;;
    *)       return 1 ;;
  esac
}

_agsbx_proto_field_into() {
  local _pr_id="${1:-}"
  local _pr_attr="${2:-}"
  local _pr_val=''
  agsbx_proto_exists "$_pr_id" || return 1

  case "$_pr_attr" in
    port_key)
      _agsbx_proto_env_key_into "$_pr_id" _pr_val || return 1
      ;;
    core_policy)
      case "$_pr_id" in
        vlpt|xhpt|xhypt|vxpt|vwpt|xvcdnpt|xvargopt|xdns|xicmp|xdrive) _pr_val='xray' ;;
        shypt|tupt|anpt|arpt|sspt)                                     _pr_val='singbox' ;;
        vmpt|sopt)                                                     _pr_val='auto' ;;
        naive)                                                         _pr_val='caddy' ;;
        mieru)                                                         _pr_val='mita' ;;
      esac
      ;;
    transport)
      case "$_pr_id" in
        vlpt|xhpt|vxpt|vwpt|xvcdnpt|xvargopt|anpt|arpt|vmpt) _pr_val='tcp' ;;
        xhypt|xdns|shypt|tupt)                                _pr_val='udp' ;;
        sspt|sopt|naive)                                      _pr_val='both' ;;
        mieru)                                                _pr_val='dynamic' ;;
        xicmp|xdrive)                                         _pr_val='none' ;;
      esac
      ;;
    port_mode)
      case "$_pr_id" in
        xdns|naive)   _pr_val='fixed' ;;
        xicmp|xdrive) _pr_val='none' ;;
        mieru)        _pr_val='single_or_range' ;;
        *)            _pr_val='ephemeral' ;;
      esac
      ;;
    fixed_port)
      case "$_pr_id" in
        xdns)  _pr_val='53' ;;
        naive) _pr_val='443' ;;
        *)     _pr_val='' ;;
      esac
      ;;
    default_port)
      case "$_pr_id" in
        xvcdnpt) _pr_val='2087' ;;
        *)       _pr_val='' ;;
      esac
      ;;
    min_port)
      case "$_pr_id" in
        mieru) _pr_val='1025' ;;
        *)     _pr_val='1' ;;
      esac
      ;;
    tls_mode)
      case "$_pr_id" in
        vlpt|xhpt|arpt)                _pr_val='reality' ;;
        xhypt|xvcdnpt|shypt|tupt|anpt) _pr_val='shared_tls' ;;
        naive)                         _pr_val='caddy_auto' ;;
        *)                             _pr_val='none' ;;
      esac
      ;;
    cdn)
      case "$_pr_id" in
        vxpt|vwpt|vmpt) _pr_val='http' ;;
        xvcdnpt)        _pr_val='https' ;;
        *)              _pr_val='none' ;;
      esac
      ;;
    argo)
      case "$_pr_id" in
        vwpt|vmpt) _pr_val='ws_http' ;;
        xvargopt)  _pr_val='xhttp_http' ;;
        *)         _pr_val='no' ;;
      esac
      ;;
    hop)
      case "$_pr_id" in
        xhypt|shypt) _pr_val='udp_nat' ;;
        *)           _pr_val='no' ;;
      esac
      ;;
    secondary_policy)
      case "$_pr_id" in
        naive|mieru) _pr_val='explicit_only' ;;
        *)           _pr_val='group_or_explicit' ;;
      esac
      ;;
    subscription)
      case "$_pr_id" in
        xdns|xicmp|xdrive|sspt|sopt) _pr_val='no' ;;
        *)                           _pr_val='yes' ;;
      esac
      ;;
    strict_bool)
      case "$_pr_id" in
        xdns|xicmp|xdrive) _pr_val='yes' ;;
        *)                 _pr_val='no' ;;
      esac
      ;;
    export_formats)
      case "$_pr_id" in
        vlpt|xhypt|vmpt)   _pr_val='uri,mihomo_yaml_no_fm' ;;
        shypt|tupt|mieru)  _pr_val='uri,mihomo_yaml' ;;
        naive)             _pr_val='uri,shadowrocket_uri' ;;
        xdns|xicmp|xdrive) _pr_val='client_json' ;;
        sspt|sopt)         _pr_val='secondary_url' ;;
        *)                 _pr_val='uri' ;;
      esac
      ;;
    listener_check)
      case "$_pr_id" in
        vlpt|xhpt|vxpt|vwpt|xvcdnpt|xvargopt|anpt|arpt|vmpt) _pr_val='tcp' ;;
        xhypt|xdns|shypt|tupt)                                _pr_val='udp' ;;
        sspt)                                                 _pr_val='tcp+udp' ;;
        sopt)                                                 _pr_val='tcp_on_sb_both_on_xr' ;;
        naive)                                                _pr_val='caddy_443' ;;
        mieru)                                                _pr_val='mita_bindings' ;;
        xicmp|xdrive)                                         _pr_val='none' ;;
      esac
      ;;
    inbound_tags)
      case "$_pr_id" in
        vlpt)     _pr_val='xr:reality-vision' ;;
        xhpt)     _pr_val='xr:xhttp-reality' ;;
        xhypt)    _pr_val='xr:hy2-xr' ;;
        vxpt)     _pr_val='xr:vless-xhttp' ;;
        vwpt)     _pr_val='xr:vless-ws' ;;
        xvcdnpt)  _pr_val='xr:vlessenc-xhttp-cdn' ;;
        xvargopt) _pr_val='xr:vlessenc-xhttp-argo' ;;
        xdns)     _pr_val='xr:vless-kcp-xdns' ;;
        xicmp)    _pr_val='xr:vless-kcp-xicmp' ;;
        xdrive)   _pr_val='xr:vless-xdrive' ;;
        shypt)    _pr_val='sb:hy2-sb' ;;
        tupt)     _pr_val='sb:tuic5-sb' ;;
        anpt)     _pr_val='sb:anytls-sb' ;;
        arpt)     _pr_val='sb:anyreality-sb' ;;
        sspt)     _pr_val='sb:ss-2022' ;;
        vmpt)     _pr_val='xr:vmess-xr,sb:vmess-sb' ;;
        sopt)     _pr_val='xr:socks5-xr,sb:socks5-sb' ;;
        naive)    _pr_val='caddy:naive,sb:naive-secondary-in' ;;
        mieru)    _pr_val='mita:server' ;;
      esac
      ;;
    xray_prefix)
      case "$_pr_id" in
        vlpt)     _pr_val='vl' ;;
        xhpt)     _pr_val='xh' ;;
        vxpt)     _pr_val='vx' ;;
        vwpt)     _pr_val='vw' ;;
        vmpt)     _pr_val='vm' ;;
        xhypt)    _pr_val='hy' ;;
        xvcdnpt)  _pr_val='xvd' ;;
        xvargopt) _pr_val='xva' ;;
        *)        _pr_val='' ;;
      esac
      ;;
    xray_kind)
      case "$_pr_id" in
        vlpt|xhpt)      _pr_val='reality' ;;
        vxpt|vwpt|vmpt) _pr_val='plain' ;;
        xhypt)          _pr_val='udp' ;;
        xvcdnpt)        _pr_val='cdn' ;;
        xvargopt)       _pr_val='tunnel' ;;
        *)              _pr_val='' ;;
      esac
      ;;
    xray_extra_var)
      case "$_pr_id" in
        xhpt)     _pr_val='xhextra' ;;
        vxpt)     _pr_val='vxextra' ;;
        xvcdnpt)  _pr_val='xvcdnextra' ;;
        xvargopt) _pr_val='xvargoextra' ;;
        *)        _pr_val='' ;;
      esac
      ;;
    xray_mode_var)
      case "$_pr_id" in
        xhpt)    _pr_val='xhmode' ;;
        vxpt)    _pr_val='vxmode' ;;
        xvcdnpt) _pr_val='xvcdnmode' ;;
        *)       _pr_val='' ;;
      esac
      ;;
    xray_fm_var)
      case "$_pr_id" in
        vlpt)     _pr_val='vlfm' ;;
        xhpt)     _pr_val='xhfm' ;;
        vxpt)     _pr_val='vxfm' ;;
        vwpt)     _pr_val='vwfm' ;;
        vmpt)     _pr_val='vmfm' ;;
        xhypt)    _pr_val='xhyfm' ;;
        xvcdnpt)  _pr_val='xvcdnfm' ;;
        xvargopt) _pr_val='xvargofm' ;;
        *)        _pr_val='' ;;
      esac
      ;;
    *)
      return 1
      ;;
  esac
  printf -v "$3" '%s' "$_pr_val"
}

agsbx_proto_field() {
  local _pr_out=''
  _agsbx_proto_field_into "${1:-}" "${2:-}" _pr_out || return 1
  printf '%s\n' "$_pr_out"
}

# Exact parity with airgosbx-gui.html commonCore() (L2422):
# Returns singbox iff >=1 singbox-pinned protocol AND 0 xray-pinned protocols are selected; else xray.
_agsbx_proto_common_core_into() {
  local IFS=$' \t\n'
  local _pr_list="${1:-}"
  local _pr_p _pr_pol _pr_has_xr=0 _pr_has_sb=0
  for _pr_p in $_pr_list; do
    _agsbx_proto_field_into "$_pr_p" core_policy _pr_pol || return 1
    case "$_pr_pol" in
      xray)    _pr_has_xr=1 ;;
      singbox) _pr_has_sb=1 ;;
    esac
  done
  if [ "$_pr_has_sb" -eq 1 ] && [ "$_pr_has_xr" -eq 0 ]; then
    printf -v "$2" '%s' 'singbox'
  else
    printf -v "$2" '%s' 'xray'
  fi
}

agsbx_proto_common_core() {
  local _pr_out=''
  _agsbx_proto_common_core_into "${1:-}" _pr_out || return 1
  printf '%s\n' "$_pr_out"
}

# Resolves effective core for a protocol given the full space-separated selected protocol list
_agsbx_proto_resolve_core_into() {
  local _pr_id="${1:-}"
  local _pr_list="${2:-}"
  local _pr_pol=''
  _agsbx_proto_field_into "$_pr_id" core_policy _pr_pol || return 1
  if [ "$_pr_pol" = 'auto' ]; then
    _agsbx_proto_common_core_into "$_pr_list" "$3"
  else
    printf -v "$3" '%s' "$_pr_pol"
  fi
}

agsbx_proto_resolve_core() {
  local _pr_out=''
  _agsbx_proto_resolve_core_into "${1:-}" "${2:-}" _pr_out || return 1
  printf '%s\n' "$_pr_out"
}

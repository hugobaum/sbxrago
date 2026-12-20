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

# Maps canonical protocol ID to CLI/env variable name (mieru -> mierupt)
agsbx_proto_env_key() {
  local id="${1:-}"
  agsbx_proto_exists "$id" || return 1
  case "$id" in
    mieru) printf 'mierupt\n' ;;
    *)     printf '%s\n' "$id" ;;
  esac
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

agsbx_proto_field() {
  local id="${1:-}"
  local attr="${2:-}"
  agsbx_proto_exists "$id" || return 1

  case "$attr" in
    port_key)
      agsbx_proto_env_key "$id"
      ;;
    core_policy)
      case "$id" in
        vlpt|xhpt|xhypt|vxpt|vwpt|xvcdnpt|xvargopt|xdns|xicmp|xdrive) printf 'xray\n' ;;
        shypt|tupt|anpt|arpt|sspt)                                     printf 'singbox\n' ;;
        vmpt|sopt)                                                     printf 'auto\n' ;;
        naive)                                                         printf 'caddy\n' ;;
        mieru)                                                         printf 'mita\n' ;;
      esac
      ;;
    transport)
      case "$id" in
        vlpt|xhpt|vxpt|vwpt|xvcdnpt|xvargopt|anpt|arpt|vmpt) printf 'tcp\n' ;;
        xhypt|xdns|shypt|tupt)                                printf 'udp\n' ;;
        sspt|sopt|naive)                                      printf 'both\n' ;;
        mieru)                                                printf 'dynamic\n' ;;
        xicmp|xdrive)                                         printf 'none\n' ;;
      esac
      ;;
    port_mode)
      case "$id" in
        xdns|naive)   printf 'fixed\n' ;;
        xicmp|xdrive) printf 'none\n' ;;
        mieru)        printf 'single_or_range\n' ;;
        *)            printf 'ephemeral\n' ;;
      esac
      ;;
    fixed_port)
      case "$id" in
        xdns)  printf '53\n' ;;
        naive) printf '443\n' ;;
        *)     printf '\n' ;;
      esac
      ;;
    default_port)
      case "$id" in
        xvcdnpt) printf '2087\n' ;;
        *)       printf '\n' ;;
      esac
      ;;
    min_port)
      case "$id" in
        mieru) printf '1025\n' ;;
        *)     printf '1\n' ;;
      esac
      ;;
    tls_mode)
      case "$id" in
        vlpt|xhpt|arpt)              printf 'reality\n' ;;
        xhypt|xvcdnpt|shypt|tupt|anpt) printf 'shared_tls\n' ;;
        naive)                       printf 'caddy_auto\n' ;;
        *)                           printf 'none\n' ;;
      esac
      ;;
    cdn)
      case "$id" in
        vxpt|vwpt|vmpt) printf 'http\n' ;;
        xvcdnpt)        printf 'https\n' ;;
        *)              printf 'none\n' ;;
      esac
      ;;
    argo)
      case "$id" in
        vwpt|vmpt) printf 'ws_http\n' ;;
        xvargopt)  printf 'xhttp_http\n' ;;
        *)         printf 'no\n' ;;
      esac
      ;;
    hop)
      case "$id" in
        xhypt|shypt) printf 'udp_nat\n' ;;
        *)           printf 'no\n' ;;
      esac
      ;;
    secondary_policy)
      case "$id" in
        naive|mieru) printf 'explicit_only\n' ;;
        *)           printf 'group_or_explicit\n' ;;
      esac
      ;;
    subscription)
      case "$id" in
        xdns|xicmp|xdrive|sspt|sopt) printf 'no\n' ;;
        *)                           printf 'yes\n' ;;
      esac
      ;;
    strict_bool)
      case "$id" in
        xdns|xicmp|xdrive) printf 'yes\n' ;;
        *)                 printf 'no\n' ;;
      esac
      ;;
    export_formats)
      case "$id" in
        vlpt|xhypt|vmpt)   printf 'uri,mihomo_yaml_no_fm\n' ;;
        shypt|tupt|mieru)  printf 'uri,mihomo_yaml\n' ;;
        naive)             printf 'uri,shadowrocket_uri\n' ;;
        xdns|xicmp|xdrive) printf 'client_json\n' ;;
        sspt|sopt)         printf 'secondary_url\n' ;;
        *)                 printf 'uri\n' ;;
      esac
      ;;
    listener_check)
      case "$id" in
        vlpt|xhpt|vxpt|vwpt|xvcdnpt|xvargopt|anpt|arpt|vmpt) printf 'tcp\n' ;;
        xhypt|xdns|shypt|tupt)                                printf 'udp\n' ;;
        sspt)                                                 printf 'tcp+udp\n' ;;
        sopt)                                                 printf 'tcp_on_sb_both_on_xr\n' ;;
        naive)                                                printf 'caddy_443\n' ;;
        mieru)                                                printf 'mita_bindings\n' ;;
        xicmp|xdrive)                                         printf 'none\n' ;;
      esac
      ;;
    inbound_tags)
      case "$id" in
        vlpt)     printf 'xr:reality-vision\n' ;;
        xhpt)     printf 'xr:xhttp-reality\n' ;;
        xhypt)    printf 'xr:hy2-xr\n' ;;
        vxpt)     printf 'xr:vless-xhttp\n' ;;
        vwpt)     printf 'xr:vless-ws\n' ;;
        xvcdnpt)  printf 'xr:vlessenc-xhttp-cdn\n' ;;
        xvargopt) printf 'xr:vlessenc-xhttp-argo\n' ;;
        xdns)     printf 'xr:vless-kcp-xdns\n' ;;
        xicmp)    printf 'xr:vless-kcp-xicmp\n' ;;
        xdrive)   printf 'xr:vless-xdrive\n' ;;
        shypt)    printf 'sb:hy2-sb\n' ;;
        tupt)     printf 'sb:tuic5-sb\n' ;;
        anpt)     printf 'sb:anytls-sb\n' ;;
        arpt)     printf 'sb:anyreality-sb\n' ;;
        sspt)     printf 'sb:ss-2022\n' ;;
        vmpt)     printf 'xr:vmess-xr,sb:vmess-sb\n' ;;
        sopt)     printf 'xr:socks5-xr,sb:socks5-sb\n' ;;
        naive)    printf 'caddy:naive,sb:naive-secondary-in\n' ;;
        mieru)    printf 'mita:server\n' ;;
      esac
      ;;
    xray_prefix)
      case "$id" in
        vlpt)     printf 'vl\n' ;;
        xhpt)     printf 'xh\n' ;;
        vxpt)     printf 'vx\n' ;;
        vwpt)     printf 'vw\n' ;;
        vmpt)     printf 'vm\n' ;;
        xhypt)    printf 'hy\n' ;;
        xvcdnpt)  printf 'xvd\n' ;;
        xvargopt) printf 'xva\n' ;;
        *)        printf '\n' ;;
      esac
      ;;
    xray_kind)
      case "$id" in
        vlpt|xhpt)    printf 'reality\n' ;;
        vxpt|vwpt|vmpt) printf 'plain\n' ;;
        xhypt)        printf 'udp\n' ;;
        xvcdnpt)      printf 'cdn\n' ;;
        xvargopt)     printf 'tunnel\n' ;;
        *)            printf '\n' ;;
      esac
      ;;
    xray_extra_var)
      case "$id" in
        xhpt)     printf 'xhextra\n' ;;
        vxpt)     printf 'vxextra\n' ;;
        xvcdnpt)  printf 'xvcdnextra\n' ;;
        xvargopt) printf 'xvargoextra\n' ;;
        *)        printf '\n' ;;
      esac
      ;;
    xray_mode_var)
      case "$id" in
        xhpt)    printf 'xhmode\n' ;;
        vxpt)    printf 'vxmode\n' ;;
        xvcdnpt) printf 'xvcdnmode\n' ;;
        *)       printf '\n' ;;
      esac
      ;;
    xray_fm_var)
      case "$id" in
        vlpt)     printf 'vlfm\n' ;;
        xhpt)     printf 'xhfm\n' ;;
        vxpt)     printf 'vxfm\n' ;;
        vwpt)     printf 'vwfm\n' ;;
        vmpt)     printf 'vmfm\n' ;;
        xhypt)    printf 'xhyfm\n' ;;
        xvcdnpt)  printf 'xvcdnfm\n' ;;
        xvargopt) printf 'xvargofm\n' ;;
        *)        printf '\n' ;;
      esac
      ;;
    *)
      return 1
      ;;
  esac
}

# Exact parity with airgosbx-gui.html commonCore() (L2422):
# Returns singbox iff >=1 singbox-pinned protocol AND 0 xray-pinned protocols are selected; else xray.
agsbx_proto_common_core() {
  local IFS=$' \t\n'
  local selected_list="${1:-}"
  local p policy has_xr=0 has_sb=0
  for p in $selected_list; do
    policy=$(agsbx_proto_field "$p" core_policy) || return 1
    case "$policy" in
      xray)    has_xr=1 ;;
      singbox) has_sb=1 ;;
    esac
  done
  if [ "$has_sb" -eq 1 ] && [ "$has_xr" -eq 0 ]; then
    printf 'singbox\n'
  else
    printf 'xray\n'
  fi
}

# Resolves effective core for a protocol given the full space-separated selected protocol list
agsbx_proto_resolve_core() {
  local id="${1:-}"
  local selected_list="${2:-}"
  local policy
  policy=$(agsbx_proto_field "$id" core_policy) || return 1
  if [ "$policy" = 'auto' ]; then
    agsbx_proto_common_core "$selected_list"
  else
    printf '%s\n' "$policy"
  fi
}

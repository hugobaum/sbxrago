# Airgosbx dev2 — L3 Pure Readonly Port & Hop Planner (zero disk/socket I/O)
# Inputs:
#   - SPEC namespace (from agsbx_spec_normalize)
#   - HOST namespace (explicit host facts: host.tcp_query_ok, host.udp_query_ok,
#     host.tcp_in_use, host.udp_in_use, host.candidate_ports)
#   - PREV namespace (optional prior committed state: prev.caddy_preserved, prev.port.<proto>)
#   - final_cert_renewal_port arg: none | 80 | 443 (R3-09)
# Output: deterministic KV namespace PLAN; returns 0=ok, 3=preflight/port conflict, 2=bad input.

[ -n "${_AGSBX_MOD_SPEC_PORT_PLAN_LOADED:-}" ] && return 0
_AGSBX_MOD_SPEC_PORT_PLAN_LOADED=1

AGSBX_PLAN_CONFLICTS=''

_agsbx_plan_add_conflict() {
  local item="${1:-}"
  if [ -n "$AGSBX_PLAN_CONFLICTS" ]; then
    AGSBX_PLAN_CONFLICTS="${AGSBX_PLAN_CONFLICTS}
${item}"
  else
    AGSBX_PLAN_CONFLICTS="$item"
  fi
}

# Tri-state host port occupancy check (redline #25: query failure -> ERR=2, never free!)
# Returns: 0=YES (occupied/blocked), 1=NO (free or replaceable managed), 2=ERR (query failed)
_agsbx_plan_host_port_blocked() {
  local IFS=$' \t\n'
  local net="${1:-}"
  local port="${2:-}"
  local target_core="${3:-}"
  local caddy_preserved="${4:-no}"
  local ok_val='' in_use='' entry e_port e_owner

  case "$net" in
    tcp)
      _agsbx_kv_get_into HOST 'host.tcp_query_ok' ok_val || return 2
      [ "$ok_val" = 'yes' ] || return 2
      _agsbx_kv_get_into HOST 'host.tcp_in_use' in_use || in_use=''
      ;;
    udp)
      _agsbx_kv_get_into HOST 'host.udp_query_ok' ok_val || return 2
      [ "$ok_val" = 'yes' ] || return 2
      _agsbx_kv_get_into HOST 'host.udp_in_use' in_use || in_use=''
      ;;
    *)
      return 2
      ;;
  esac

  for entry in $in_use; do
    e_port="${entry%%:*}"
    e_owner="${entry#*:}"
    if [ "$e_port" = "$port" ]; then
      case "$e_owner" in
        managed:caddy)
          # Preserved Caddy owns 443/80 and cannot be stolen by another core
          if [ "$caddy_preserved" = 'yes' ] && [ "$target_core" != 'caddy' ]; then
            return 0
          fi
          ;;
        managed:*)
          # Replaceable managed process belonging to prior Airgosbx deployment
          ;;
        *)
          # Foreign or unknown listener blocks allocation
          return 0
          ;;
      esac
    fi
  done
  return 1
}

_agsbx_plan_proto_nets_into() {
  local _pp_id="${1:-}"
  local _pp_sel="${2:-}"
  local _pp_lcheck='' _pp_res='' _pp_mtrans=''
  _agsbx_proto_field_into "$_pp_id" listener_check _pp_lcheck || return 1
  case "$_pp_lcheck" in
    tcp)  printf -v "$3" '%s' 'tcp' ;;
    udp)  printf -v "$3" '%s' 'udp' ;;
    tcp+udp|caddy_443) printf -v "$3" '%s' 'tcp udp' ;;
    tcp_on_sb_both_on_xr)
      _agsbx_proto_resolve_core_into "$_pp_id" "$_pp_sel" _pp_res || return 1
      if [ "$_pp_res" = 'singbox' ]; then
        printf -v "$3" '%s' 'tcp'
      else
        printf -v "$3" '%s' 'tcp udp'
      fi
      ;;
    mita_bindings)
      _agsbx_kv_get_into SPEC 'mieru.trans' _pp_mtrans || _pp_mtrans='tcp'
      printf -v "$3" '%s' "$_pp_mtrans"
      ;;
    none) printf -v "$3" '%s' '' ;;
    *) return 1 ;;
  esac
}

# Readonly availability probe (does not mutate PLAN or AGSBX_PLAN_CONFLICTS)
# Returns: 0=free, 1=occupied/reserved, 2=host query failed
_agsbx_plan_port_probe() {
  local IFS=$' \t\n'
  local nets="${1:-}"
  local port="${2:-}"
  local target_core="${3:-}"
  local caddy_preserved="${4:-no}"
  local net rc
  agsbx_valid_port "$port" || return 1
  for net in $nets; do
    rc=0
    _agsbx_plan_host_port_blocked "$net" "$port" "$target_core" "$caddy_preserved" || rc=$?
    if [ "$rc" -eq 2 ]; then
      return 2
    elif [ "$rc" -eq 0 ] || agsbx_kv_has PLAN "reserved.${net}.${port}"; then
      return 1
    fi
  done
  return 0
}

# Try reserving <port> across <nets> ("tcp", "udp", or "tcp udp") for <owner_id>
_agsbx_plan_reserve_port() {
  local IFS=$' \t\n'
  local nets="${1:-}"
  local port="${2:-}"
  local owner_id="${3:-}"
  local target_core="${4:-}"
  local caddy_preserved="${5:-no}"
  local net rc existing

  agsbx_valid_port "$port" || return 2
  for net in $nets; do
    rc=0
    _agsbx_plan_host_port_blocked "$net" "$port" "$target_core" "$caddy_preserved" || rc=$?
    if [ "$rc" -eq 2 ]; then
      _agsbx_plan_add_conflict "host_${net}_query_failed:${owner_id}:${port}"
      return 3
    elif [ "$rc" -eq 0 ]; then
      _agsbx_plan_add_conflict "host_${net}_occupied:${owner_id}:${port}"
      return 3
    fi
    if _agsbx_kv_get_into PLAN "reserved.${net}.${port}" existing; then
      _agsbx_plan_add_conflict "plan_${net}_collision:${owner_id}:${port}:with_${existing}"
      return 3
    fi
  done

  for net in $nets; do
    agsbx_kv_set PLAN "reserved.${net}.${port}" "$owner_id" || return 2
  done
  return 0
}

_agsbx_plan_pick_auto_port_into() {
  local IFS=$' \t\n'
  local _pa_nets="${1:-}"
  local _pa_owner="${2:-}"
  local _pa_core="${3:-}"
  local _pa_caddy="${4:-no}"
  local _pa_min="${5:-1}"
  local _pa_cdn="${6:-no}"
  local _pa_pref="${7:-}"
  local _pa_cands='' _pa_cand _pa_rc

  # 1. Probe preferred port read-only first (preserves any earlier AGSBX_PLAN_CONFLICTS)
  if [ -n "$_pa_pref" ] && agsbx_valid_port "$_pa_pref" && [ "$_pa_pref" -ge "$_pa_min" ]; then
    if [ "$_pa_cdn" != 'yes' ] || agsbx_port_is_cdn_https "$_pa_pref"; then
      _pa_rc=0
      _agsbx_plan_port_probe "$_pa_nets" "$_pa_pref" "$_pa_core" "$_pa_caddy" || _pa_rc=$?
      if [ "$_pa_rc" -eq 2 ]; then
        _agsbx_plan_add_conflict "host_query_failed:${_pa_owner}:${_pa_pref}"
        return 3
      elif [ "$_pa_rc" -eq 0 ]; then
        _agsbx_plan_reserve_port "$_pa_nets" "$_pa_pref" "$_pa_owner" "$_pa_core" "$_pa_caddy" || return 3
        printf -v "$8" '%s' "$_pa_pref"
        return 0
      fi
    fi
  fi

  # 2. Candidate pool: CDN HTTPS set when required, else explicit host.candidate_ports
  if [ "$_pa_cdn" = 'yes' ]; then
    _pa_cands='2087 2053 2083 2096 8443 443'
  else
    _agsbx_kv_get_into HOST 'host.candidate_ports' _pa_cands || _pa_cands=''
  fi

  for _pa_cand in $_pa_cands; do
    agsbx_valid_port "$_pa_cand" || continue
    [ "$_pa_cand" -ge "$_pa_min" ] || continue
    if [ "$_pa_cdn" != 'yes' ] && agsbx_port_is_blacklisted "$_pa_cand"; then
      continue
    fi
    _pa_rc=0
    _agsbx_plan_port_probe "$_pa_nets" "$_pa_cand" "$_pa_core" "$_pa_caddy" || _pa_rc=$?
    if [ "$_pa_rc" -eq 2 ]; then
      _agsbx_plan_add_conflict "host_query_failed:${_pa_owner}"
      return 3
    elif [ "$_pa_rc" -eq 0 ]; then
      _agsbx_plan_reserve_port "$_pa_nets" "$_pa_cand" "$_pa_owner" "$_pa_core" "$_pa_caddy" || return 3
      printf -v "$8" '%s' "$_pa_cand"
      return 0
    fi
  done

  _agsbx_plan_add_conflict "no_free_port:${_pa_owner}"
  return 3
}

# Main readonly port planner entry point.
# Args: $1 = final_cert_renewal_port (none | 80 | 443)
agsbx_port_plan_compute() {
  local IFS=$' \t\n'
  local renewal_port="${1:-none}"
  local selected='' caddy_preserved='no' cdnym='' sub_en='no' sub_req='' spec_cores=''
  local p req nets core min_port prev_p chosen
  local r_start r_end r_cur
  local had_conflict=0

  AGSBX_PLAN_CONFLICTS=''
  agsbx_kv_clear PLAN || return 2

  case "$renewal_port" in
    none|80|443) ;;
    *) return 2 ;;
  esac

  _agsbx_kv_get_into SPEC 'protocols' selected || selected=''
  _agsbx_kv_get_into PREV 'prev.caddy_preserved' caddy_preserved || caddy_preserved='no'
  _agsbx_kv_get_into SPEC 'cdn.domain' cdnym || cdnym=''
  _agsbx_kv_get_into SPEC 'sub.enabled' sub_en || sub_en='no'
  _agsbx_kv_get_into SPEC 'cores' spec_cores || spec_cores=''

  # Pass 1: Fixed-port protocols (naive: 443 + 80/tcp, xdns: 53/udp)
  for p in $selected; do
    case "$p" in
      naive)
        if ! _agsbx_plan_reserve_port 'tcp udp' '443' 'naive' 'caddy' "$caddy_preserved"; then
          had_conflict=1
        fi
        if ! _agsbx_plan_reserve_port 'tcp' '80' 'naive_http' 'caddy' "$caddy_preserved"; then
          had_conflict=1
        fi
        agsbx_kv_set PLAN 'port.naive' '443' || return 2
        ;;
      xdns)
        if ! _agsbx_plan_reserve_port 'udp' '53' 'xdns' 'xray' "$caddy_preserved"; then
          had_conflict=1
        fi
        agsbx_kv_set PLAN 'port.xdns' '53' || return 2
        ;;
    esac
  done

  # Reserve ACME renewal port derived from FINAL cert source (R3-09)
  if [ "$renewal_port" != 'none' ]; then
    if ! _agsbx_plan_reserve_port 'tcp' "$renewal_port" 'cert_renewal' 'acme' "$caddy_preserved"; then
      had_conflict=1
    fi
    agsbx_kv_set PLAN 'cert.renewal_port' "$renewal_port" || return 2
  fi

  # Pass 2: Explicit user-specified ports & Mieru port ranges
  for p in $selected; do
    case "$p" in naive|xdns|xicmp|xdrive) continue ;; esac
    _agsbx_kv_get_into SPEC "proto.${p}.port_req" req || continue
    [ "$req" != 'auto' ] || continue
    _agsbx_plan_proto_nets_into "$p" "$selected" nets || return 2
    _agsbx_proto_resolve_core_into "$p" "$selected" core || return 2

    case "$req" in
      *-*)
        r_start="${req%%-*}"
        r_end="${req#*-}"
        r_cur="$r_start"
        while [ "$r_cur" -le "$r_end" ]; do
          if ! _agsbx_plan_reserve_port "$nets" "$r_cur" "$p" "$core" "$caddy_preserved"; then
            had_conflict=1
          fi
          r_cur=$(( r_cur + 1 ))
        done
        agsbx_kv_set PLAN "port.${p}" "$req" || return 2
        ;;
      *)
        if ! _agsbx_plan_reserve_port "$nets" "$req" "$p" "$core" "$caddy_preserved"; then
          had_conflict=1
        fi
        agsbx_kv_set PLAN "port.${p}" "$req" || return 2
        ;;
    esac
  done

  # Explicit subscription port
  if [ "$sub_en" = 'yes' ]; then
    _agsbx_kv_get_into SPEC 'sub.port_req' sub_req || sub_req='auto'
    if [ "$sub_req" != 'auto' ]; then
      local sub_core
      sub_core=$(agsbx_core_sub_tls_provider "$spec_cores") || sub_core='singbox'
      if ! _agsbx_plan_reserve_port 'tcp' "$sub_req" 'sub_proxy' "$sub_core" "$caddy_preserved"; then
        had_conflict=1
      fi
      agsbx_kv_set PLAN 'port.sub_proxy' "$sub_req" || return 2
    fi
  fi

  # Pass 3: Auto-allocated ephemeral ports
  for p in $selected; do
    case "$p" in naive|xdns|xicmp|xdrive) continue ;; esac
    _agsbx_kv_get_into SPEC "proto.${p}.port_req" req || continue
    [ "$req" = 'auto' ] || continue
    _agsbx_plan_proto_nets_into "$p" "$selected" nets || return 2
    _agsbx_proto_resolve_core_into "$p" "$selected" core || return 2
    _agsbx_proto_field_into "$p" min_port min_port || min_port='1'
    _agsbx_kv_get_into PREV "prev.port.${p}" prev_p || prev_p=''
    if _agsbx_plan_pick_auto_port_into "$nets" "$p" "$core" "$caddy_preserved" "$min_port" 'no' "$prev_p" chosen; then
      agsbx_kv_set PLAN "port.${p}" "$chosen" || return 2
    else
      had_conflict=1
    fi
  done

  # Auto-allocated subscription public proxy port & loopback HTTP backend port
  if [ "$sub_en" = 'yes' ]; then
    if [ "$sub_req" = 'auto' ]; then
      local sub_core cdn_only='no' prev_sub=''
      sub_core=$(agsbx_core_sub_tls_provider "$spec_cores") || sub_core='singbox'
      [ -n "$cdnym" ] && cdn_only='yes'
      _agsbx_kv_get_into PREV 'prev.port.sub_proxy' prev_sub || prev_sub=''
      if _agsbx_plan_pick_auto_port_into 'tcp' 'sub_proxy' "$sub_core" "$caddy_preserved" '1' "$cdn_only" "$prev_sub" chosen; then
        agsbx_kv_set PLAN 'port.sub_proxy' "$chosen" || return 2
      else
        had_conflict=1
      fi
    fi

    local prev_sub_be='' chosen_be='' be_cand='' be_rc=0 saved_conflicts="$AGSBX_PLAN_CONFLICTS"
    _agsbx_kv_get_into PREV 'prev.port.sub_backend' prev_sub_be || prev_sub_be=''
    if _agsbx_plan_pick_auto_port_into 'tcp' 'sub_backend' 'sub_httpd' "$caddy_preserved" '1025' 'no' "$prev_sub_be" chosen_be; then
      agsbx_kv_set PLAN 'port.sub_backend' "$chosen_be" || return 2
    else
      # Deterministic loopback fallback pool if host.candidate_ports exhausted (still honors #25 query gate)
      AGSBX_PLAN_CONFLICTS="$saved_conflicts"
      for be_cand in 28443 28444 28445 28446 28447 28448 28449 28450; do
        be_rc=0
        _agsbx_plan_port_probe 'tcp' "$be_cand" 'sub_httpd' "$caddy_preserved" || be_rc=$?
        if [ "$be_rc" -eq 2 ]; then
          _agsbx_plan_add_conflict "host_query_failed:sub_backend"
          had_conflict=1
          break
        elif [ "$be_rc" -eq 0 ]; then
          if _agsbx_plan_reserve_port 'tcp' "$be_cand" 'sub_backend' 'sub_httpd' "$caddy_preserved"; then
            agsbx_kv_set PLAN 'port.sub_backend' "$be_cand" || return 2
            chosen_be="$be_cand"
          fi
          break
        fi
      done
      if [ -z "$chosen_be" ]; then
        _agsbx_plan_add_conflict "no_free_port:sub_backend"
        had_conflict=1
      fi
    fi
  fi

  # Pass 4: Bind UDP hop ranges to final allocated HY2 ports & reject UDP NAT hijack (#17)
  local hop_p hop_range target_port hs he other_p other_port other_nets op_start op_end
  local host_udp_ok='' host_udp_list='' u_entry u_port u_owner
  _agsbx_kv_get_into HOST 'host.udp_query_ok' host_udp_ok || host_udp_ok='no'
  _agsbx_kv_get_into HOST 'host.udp_in_use' host_udp_list || host_udp_list=''

  for hop_p in shypt xhypt; do
    if _agsbx_kv_get_into SPEC "hop.${hop_p}.range" hop_range; then
      _agsbx_kv_get_into PLAN "port.${hop_p}" target_port || target_port=''
      if [ -z "$target_port" ]; then
        _agsbx_plan_add_conflict "hop_missing_target:${hop_p}"
        had_conflict=1
        continue
      fi
      case "$hop_range" in
        *-*) hs="${hop_range%%-*}"; he="${hop_range#*-}" ;;
        *)   hs="$hop_range"; he="$hop_range" ;;
      esac
      if [ "$host_udp_ok" != 'yes' ]; then
        _agsbx_plan_add_conflict "host_udp_query_failed:hop_${hop_p}:${hop_range}"
        had_conflict=1
      else
        for u_entry in $host_udp_list; do
          u_port="${u_entry%%:*}"
          u_owner="${u_entry#*:}"
          agsbx_valid_port "$u_port" || continue
          if [ "$u_port" -ge "$hs" ] && [ "$u_port" -le "$he" ]; then
            case "$u_owner" in
              managed:caddy)
                if [ "$caddy_preserved" = 'yes' ]; then
                  _agsbx_plan_add_conflict "hop_hijacks_host_udp:${hop_p}:${hop_range}:port_${u_port}"
                  had_conflict=1
                fi
                ;;
              managed:*) ;;
              *)
                _agsbx_plan_add_conflict "hop_hijacks_host_udp:${hop_p}:${hop_range}:port_${u_port}"
                had_conflict=1
                ;;
            esac
          fi
        done
      fi
      for other_p in $selected; do
        [ "$other_p" != "$hop_p" ] || continue
        _agsbx_plan_proto_nets_into "$other_p" "$selected" other_nets || continue
        case " $other_nets " in
          *' udp '*) ;;
          *) continue ;;
        esac
        _agsbx_kv_get_into PLAN "port.${other_p}" other_port || continue
        [ -n "$other_port" ] || continue
        case "$other_port" in
          *-*) op_start="${other_port%%-*}"; op_end="${other_port#*-}" ;;
          *)   op_start="$other_port"; op_end="$other_port" ;;
        esac
        if [ "$hs" -le "$op_end" ] && [ "$op_start" -le "$he" ]; then
          _agsbx_plan_add_conflict "hop_hijacks_udp:${hop_p}:${hop_range}:collides_${other_p}:${other_port}"
          had_conflict=1
        fi
      done
      agsbx_kv_set PLAN "hop.${hop_p}.range" "$hop_range" || return 2
      agsbx_kv_set PLAN "hop.${hop_p}.target" "$target_port" || return 2
    fi
  done

  if [ "$had_conflict" -ne 0 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

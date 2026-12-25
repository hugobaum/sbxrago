# Airgosbx dev2 — L1 Pure Network, Port, Domain & Scalar Validators (zero DNS/I/O)

[ -n "${_AGSBX_MOD_LIB_NET_VALID_LOADED:-}" ] && return 0
_AGSBX_MOD_LIB_NET_VALID_LOADED=1

agsbx_valid_port() {
  local p="${1:-}"
  local re='^[1-9][0-9]{0,4}$'
  [[ "$p" =~ $re ]] || return 1
  [ "$p" -ge 1 ] && [ "$p" -le 65535 ]
}

# Accepts single port or START-END (optional min_port and max_span)
agsbx_valid_port_range() {
  local spec="${1:-}"
  local min_port="${2:-1}"
  local max_span="${3:-0}"
  local start end span

  case "$spec" in
    *-*)
      start="${spec%%-*}"
      end="${spec#*-}"
      case "$end" in
        *-*) return 1 ;;
      esac
      agsbx_valid_port "$start" || return 1
      agsbx_valid_port "$end" || return 1
      [ "$start" -ge "$min_port" ] || return 1
      [ "$start" -lt "$end" ] || return 1
      if [ "$max_span" -gt 0 ]; then
        span=$(( end - start + 1 ))
        [ "$span" -le "$max_span" ] || return 1
      fi
      return 0
      ;;
    *)
      agsbx_valid_port "$spec" || return 1
      [ "$spec" -ge "$min_port" ]
      ;;
  esac
}

agsbx_port_is_cdn_http() {
  case "${1:-}" in
    80|8080|8880|2052|2082|2086|2095) return 0 ;;
    *) return 1 ;;
  esac
}

agsbx_port_is_cdn_https() {
  case "${1:-}" in
    443|2053|2083|2087|2096|8443) return 0 ;;
    *) return 1 ;;
  esac
}

agsbx_port_is_blacklisted() {
  case "${1:-}" in
    500|992|1080|1194|1195|1196|1197|1198|1701|1723|2408|3128|4443|4500|5555|\
    7890|7891|7892|7893|8118|8388|9090|9993|10000|10443|10808|10809|41641|\
    51820|51821|54321)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

agsbx_valid_ipv4() {
  local ip="${1:-}"
  local o1 o2 o3 o4 extra oct
  local re_oct='^(0|[1-9][0-9]{0,2})$'
  case "$ip" in
    *.*.*.*) ;;
    *) return 1 ;;
  esac
  case "$ip" in
    .*|*.|*[[:space:]]*) return 1 ;;
  esac
  IFS='.' read -r o1 o2 o3 o4 extra <<EOF_IPV4
$ip
EOF_IPV4
  [ -z "$extra" ] || return 1
  [ "${o1}.${o2}.${o3}.${o4}" = "$ip" ] || return 1
  for oct in "$o1" "$o2" "$o3" "$o4"; do
    [[ "$oct" =~ $re_oct ]] || return 1
    [ "$oct" -ge 0 ] && [ "$oct" -le 255 ] || return 1
  done
  return 0
}

# Pure awk RFC 4291 IPv6 syntax validator (stdin avoids -v escape; mawk/gawk/BusyBox safe)
agsbx_valid_ipv6() {
  local ip="${1:-}"
  [ -n "$ip" ] || return 1
  printf '%sx' "$ip" | LC_ALL=C awk '
    function valid_ipv4(s,    a, n, i) {
      n = split(s, a, ".")
      if (n != 4) return 0
      for (i = 1; i <= 4; i++) {
        if (a[i] !~ /^(0|[1-9][0-9]*)$/) return 0
        if (length(a[i]) > 3 || (a[i] + 0) > 255) return 0
      }
      return 1
    }
    function valid_hextets(part, allow_v4,    a, n, i, cnt) {
      if (part == "") return 0
      n = split(part, a, ":")
      cnt = 0
      for (i = 1; i <= n; i++) {
        if (a[i] == "") return -1
        if (i == n && allow_v4 && index(a[i], ".") > 0) {
          if (!valid_ipv4(a[i])) return -1
          cnt += 2
        } else {
          if (a[i] !~ /^[0-9A-Fa-f]+$/ || length(a[i]) > 4) return -1
          cnt += 1
        }
      }
      return cnt
    }
    {
      if (NR > 1) s = s "\n"
      s = s $0
    }
    END {
      ip = substr(s, 1, length(s) - 1)
      if (index(ip, "\n") > 0) exit 1
      if (index(ip, ":") == 0) exit 1
      if (index(ip, ":::") > 0) exit 1
      dc = index(ip, "::")
      if (dc > 0) {
        left = substr(ip, 1, dc - 1)
        right = substr(ip, dc + 2)
        if (index(right, "::") > 0) exit 1
        lc = (left == "") ? 0 : valid_hextets(left, 0)
        rc = (right == "") ? 0 : valid_hextets(right, 1)
        if (lc < 0 || rc < 0) exit 1
        if (lc + rc > 7) exit 1
        exit 0
      } else {
        tot = valid_hextets(ip, 1)
        exit (tot == 8) ? 0 : 1
      }
    }
  '
}

agsbx_valid_ip() {
  agsbx_valid_ipv4 "${1:-}" || agsbx_valid_ipv6 "${1:-}"
}

# Lowercase and strip a single trailing dot for canonical comparison (R3-25)
_agsbx_normalize_domain_into() {
  local _nv_dom=''
  _agsbx_to_lower_into "${1:-}" _nv_dom
  case "$_nv_dom" in
    *.) _nv_dom="${_nv_dom%.}" ;;
  esac
  printf -v "$2" '%s' "$_nv_dom"
}

agsbx_normalize_domain() {
  local _nv_out=''
  _agsbx_normalize_domain_into "${1:-}" _nv_out
  printf '%s\n' "$_nv_out"
}

agsbx_valid_domain() {
  local raw="${1:-}"
  local dom label tld count=0 rest
  local re_label='^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
  local re_tld_alpha='^[a-z]{2,63}$'
  local re_tld_puny='^xn--[a-z0-9-]{1,58}[a-z0-9]$'

  [ -n "$raw" ] || return 1
  case "$raw" in
    *..*|.*|*[[:space:]]*) return 1 ;;
  esac
  _agsbx_normalize_domain_into "$raw" dom
  [ -n "$dom" ] && [ "${#dom}" -le 253 ] || return 1

  rest="$dom"
  while [ -n "$rest" ]; do
    case "$rest" in
      *.*)
        label="${rest%%.*}"
        rest="${rest#*.}"
        ;;
      *)
        label="$rest"
        rest=''
        ;;
    esac
    [[ "$label" =~ $re_label ]] || return 1
    tld="$label"
    count=$(( count + 1 ))
  done

  [ "$count" -ge 2 ] || return 1
  if [[ "$tld" =~ $re_tld_alpha ]] || [[ "$tld" =~ $re_tld_puny ]]; then
    return 0
  fi
  return 1
}

agsbx_domains_equal() {
  local a='' b=''
  _agsbx_normalize_domain_into "${1:-}" a
  _agsbx_normalize_domain_into "${2:-}" b
  [ -n "$a" ] && [ "$a" = "$b" ]
}

agsbx_valid_host_or_ip() {
  local val="${1:-}"
  agsbx_valid_ip "$val" || agsbx_valid_domain "$val"
}

# Validates IPv4:port, [IPv6]:port, or domain:port
agsbx_valid_host_port() {
  local spec="${1:-}"
  local host port
  case "$spec" in
    \[*\]:*)
      host="${spec#\[}"
      host="${host%%\]:*}"
      port="${spec##*\]:}"
      agsbx_valid_ipv6 "$host" && agsbx_valid_port "$port"
      ;;
    *:*)
      host="${spec%:*}"
      port="${spec##*:}"
      case "$host" in
        *:*) return 1 ;;
      esac
      { agsbx_valid_ipv4 "$host" || agsbx_valid_domain "$host"; } && agsbx_valid_port "$port"
      ;;
    *)
      return 1
      ;;
  esac
}

agsbx_valid_uuid() {
  local val="${1:-}"
  local re='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
  [[ "$val" =~ $re ]]
}

# Strict boolean parser for dev2 toggles (y -> yes, n -> no; rejects ambiguous values)
_agsbx_parse_strict_bool_into() {
  case "${1:-}" in
    y) printf -v "$2" '%s' 'yes'; return 0 ;;
    n) printf -v "$2" '%s' 'no'; return 0 ;;
    *) return 1 ;;
  esac
}

agsbx_parse_strict_bool() {
  case "${1:-}" in
    y) printf 'yes\n'; return 0 ;;
    n) printf 'no\n'; return 0 ;;
    *) return 1 ;;
  esac
}

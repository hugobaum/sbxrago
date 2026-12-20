# Airgosbx dev2 — L2 Platform Capability & Host Port Probing (D-3, redline #25)
# Probes OS, root, arch, init backend, package manager, required tools (never silently installs),
# and listening TCP/UDP ports with /proc/<pid>/fd inode fallback into KV namespace HOST.

[ -n "${_AGSBX_MOD_SYS_PLATFORM_LOADED:-}" ] && return 0
_AGSBX_MOD_SYS_PLATFORM_LOADED=1

AGSBX_SYS_PROC_ROOT="${AGSBX_SYS_PROC_ROOT:-/proc}"
AGSBX_SYS_RUN_ROOT="${AGSBX_SYS_RUN_ROOT:-/run}"
AGSBX_SYS_OS_RELEASE="${AGSBX_SYS_OS_RELEASE:-/etc/os-release}"

# Prints normalized OS ('linux' on Linux); returns 6 (AGSBX_EXIT_PLATFORM_ERR) on non-Linux
agsbx_sys_detect_os() {
  local raw lower
  raw=$(uname -s 2>/dev/null) || {
    agsbx_log_err "cannot determine host OS via uname"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  }
  lower=$(agsbx_to_lower "$raw")
  printf '%s\n' "$lower"
  if [ "$lower" = 'linux' ]; then
    return 0
  fi
  return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
}

agsbx_sys_require_linux() {
  local os_name rc=0
  os_name=$(agsbx_sys_detect_os) || rc=$?
  if [ "$rc" -ne 0 ]; then
    agsbx_log_err "Airgosbx dev2 requires Linux (detected: ${os_name:-unknown})"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  return 0
}

# Pure architecture normalizer (supported: amd64, arm64)
agsbx_sys_normalize_arch() {
  local raw="${1:-}"
  local lower
  lower=$(agsbx_to_lower "$raw")
  case "$lower" in
    x86_64|amd64)
      printf 'amd64\n'
      return 0
      ;;
    aarch64|arm64)
      printf 'arm64\n'
      return 0
      ;;
    *)
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      ;;
  esac
}

agsbx_sys_detect_arch() {
  local raw norm rc=0
  raw=$(uname -m 2>/dev/null) || {
    agsbx_log_err "cannot determine CPU architecture via uname -m"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  }
  norm=$(agsbx_sys_normalize_arch "$raw") || rc=$?
  if [ "$rc" -ne 0 ]; then
    agsbx_log_err "unsupported CPU architecture: ${raw} (supported: amd64, arm64)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  printf '%s\n' "$norm"
  return 0
}

agsbx_sys_is_root() {
  local uid
  uid=$(id -u 2>/dev/null) || return 1
  if [ "$uid" = '0' ]; then
    return 0
  fi
  return 1
}

agsbx_sys_require_root() {
  if ! agsbx_sys_is_root; then
    agsbx_log_err "root privilege is required for this operation"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  return 0
}

# Capability-based init detection: systemd | openrc | noinit
agsbx_sys_detect_init() {
  local run_root="${AGSBX_SYS_RUN_ROOT:-/run}"
  if [ -d "${run_root}/systemd/system" ] && command -v systemctl >/dev/null 2>&1; then
    printf 'systemd\n'
    return 0
  fi
  if { [ -d "${run_root}/openrc" ] || [ -f /sbin/openrc ] || command -v openrc >/dev/null 2>&1; } \
    && command -v rc-service >/dev/null 2>&1; then
    printf 'openrc\n'
    return 0
  fi
  printf 'noinit\n'
  return 0
}

agsbx_sys_detect_pkg_mgr() {
  if command -v apt-get >/dev/null 2>&1; then
    printf 'apt\n'; return 0
  elif command -v dnf >/dev/null 2>&1; then
    printf 'dnf\n'; return 0
  elif command -v yum >/dev/null 2>&1; then
    printf 'yum\n'; return 0
  elif command -v apk >/dev/null 2>&1; then
    printf 'apk\n'; return 0
  elif command -v pacman >/dev/null 2>&1; then
    printf 'pacman\n'; return 0
  elif command -v zypper >/dev/null 2>&1; then
    printf 'zypper\n'; return 0
  fi
  printf 'unknown\n'
  return 1
}

agsbx_sys_pkg_format() {
  local pm="${1:-}"
  if [ -z "$pm" ]; then
    pm=$(agsbx_sys_detect_pkg_mgr 2>/dev/null) || pm='unknown'
  fi
  case "$pm" in
    apt)            printf 'deb\n'; return 0 ;;
    dnf|yum|zypper) printf 'rpm\n'; return 0 ;;
    apk)            printf 'apk\n'; return 0 ;;
    *)              printf 'none\n'; return 1 ;;
  esac
}

# Safe parser for /etc/os-release (never sources the file; follows standard OS symlink); prints "<id> <version_id>"
agsbx_sys_detect_os_release() {
  local file="${1:-${AGSBX_SYS_OS_RELEASE:-/etc/os-release}}"
  local line v os_id='unknown' os_ver='unknown'
  if [ -f "$file" ] && [ -r "$file" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      case "$line" in
        ID=*)
          v="${line#ID=}"
          v="${v#\"}"; v="${v%\"}"
          v="${v#\'}"; v="${v%\'}"
          if [ -n "$v" ]; then
            os_id=$(agsbx_to_lower "$v")
          fi
          ;;
        VERSION_ID=*)
          v="${line#VERSION_ID=}"
          v="${v#\"}"; v="${v%\"}"
          v="${v#\'}"; v="${v%\'}"
          if [ -n "$v" ]; then
            os_ver="$v"
          fi
          ;;
      esac
    done < "$file"
  fi
  printf '%s %s\n' "$os_id" "$os_ver"
  return 0
}

# Advisory package name hint for D-3 manual installation guidance (never auto-installs)
agsbx_sys_pkg_hint_for_tool() {
  local pm="${1:-unknown}"
  local tool="${2:-}"
  case "$tool" in
    ss)
      printf 'iproute2\n'
      ;;
    crontab)
      case "$pm" in
        apt|zypper)    printf 'cron\n' ;;
        dnf|yum|pacman) printf 'cronie\n' ;;
        apk)           printf 'busybox\n' ;;
        *)             printf 'cron\n' ;;
      esac
      ;;
    flock)
      printf 'util-linux\n'
      ;;
    xz)
      case "$pm" in
        apt) printf 'xz-utils\n' ;;
        *)   printf 'xz\n' ;;
      esac
      ;;
    sha256sum|mktemp|stat|chmod|mv|cp|mkdir|rmdir|rm)
      printf 'coreutils\n'
      ;;
    rc-service|rc-update)
      printf 'openrc\n'
      ;;
    curl|wget|tar|gzip|unzip|openssl|bash|awk)
      printf '%s\n' "$tool"
      ;;
    *)
      printf '%s\n' "$tool"
      ;;
  esac
}

# Expand named tool profile into space-separated tool specs (supports 'a|b' OR alternatives)
agsbx_sys_tool_profile_specs() {
  case "${1:-}" in
    core)
      printf '%s\n' 'bash awk sha256sum tar gzip mktemp flock stat chmod mv cp mkdir rmdir rm'
      return 0
      ;;
    download)
      printf '%s\n' 'curl|wget'
      return 0
      ;;
    extract_zip)
      printf '%s\n' 'unzip'
      return 0
      ;;
    extract_tar)
      printf '%s\n' 'tar gzip'
      return 0
      ;;
    extract_xz)
      printf '%s\n' 'tar xz'
      return 0
      ;;
    systemd)
      printf '%s\n' 'systemctl'
      return 0
      ;;
    openrc)
      printf '%s\n' 'rc-service rc-update'
      return 0
      ;;
    cron)
      printf '%s\n' 'crontab'
      return 0
      ;;
    tls)
      printf '%s\n' 'openssl'
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

# D-3: Check required host tools; NEVER silently install packages.
# Accepts tool names, OR-specs like 'curl|wget', or '@<profile>' (e.g. @core @download).
# Returns 0 if all present; logs missing tools + manual install hint and returns 6 otherwise.
agsbx_sys_require_tools() {
  local IFS=$' \t\n'
  local arg expanded spec alt rest found missing='' pm pkg_hints='' hint first_tool
  local specs=''

  if [ "$#" -lt 1 ]; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  for arg in "$@"; do
    case "$arg" in
      @*)
        expanded=$(agsbx_sys_tool_profile_specs "${arg#@}") || {
          agsbx_log_err "unknown tool profile: ${arg}"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        }
        specs="${specs}${specs:+ }${expanded}"
        ;;
      *)
        specs="${specs}${specs:+ }${arg}"
        ;;
    esac
  done

  for spec in $specs; do
    found=0
    rest="$spec"
    while [ -n "$rest" ]; do
      case "$rest" in
        *\|*)
          alt="${rest%%|*}"
          rest="${rest#*|}"
          ;;
        *)
          alt="$rest"
          rest=''
          ;;
      esac
      if [ -n "$alt" ] && command -v "$alt" >/dev/null 2>&1; then
        found=1
        break
      fi
    done
    if [ "$found" -eq 0 ]; then
      case " ${missing} " in
        *" ${spec} "*) ;;
        *) missing="${missing}${missing:+ }${spec}" ;;
      esac
    fi
  done

  if [ -z "$missing" ]; then
    return 0
  fi

  pm=$(agsbx_sys_detect_pkg_mgr 2>/dev/null) || pm='unknown'
  for spec in $missing; do
    first_tool="${spec%%|*}"
    hint=$(agsbx_sys_pkg_hint_for_tool "$pm" "$first_tool")
    case " ${pkg_hints} " in
      *" ${hint} "*) ;;
      *) pkg_hints="${pkg_hints}${pkg_hints:+ }${hint}" ;;
    esac
  done

  agsbx_log_err "missing required host tools: ${missing}"
  case "$pm" in
    apt)    agsbx_log_err "install manually first (D-3): apt-get update && apt-get install -y ${pkg_hints}" ;;
    dnf)    agsbx_log_err "install manually first (D-3): dnf install -y ${pkg_hints}" ;;
    yum)    agsbx_log_err "install manually first (D-3): yum install -y ${pkg_hints}" ;;
    apk)    agsbx_log_err "install manually first (D-3): apk add --no-cache ${pkg_hints}" ;;
    pacman) agsbx_log_err "install manually first (D-3): pacman -S --noconfirm ${pkg_hints}" ;;
    zypper) agsbx_log_err "install manually first (D-3): zypper install -y ${pkg_hints}" ;;
    *)      agsbx_log_err "install missing packages (${pkg_hints}) manually before retrying (D-3)" ;;
  esac
  return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
}

# Collects socket inodes for a given live PID from /proc/<pid>/fd/*
_agsbx_sys_pid_socket_inodes() {
  local pid="${1:-}"
  local proc_root="${AGSBX_SYS_PROC_ROOT:-/proc}"
  local fd_dir fd target inode
  local re_inode='^[0-9]+$'
  agsbx_proc_valid_pid "$pid" || return 1
  fd_dir="${proc_root}/${pid}/fd"
  [ -d "$fd_dir" ] && [ -r "$fd_dir" ] || return 1
  for fd in "${fd_dir}"/*; do
    [ -L "$fd" ] || continue
    target=$(readlink "$fd" 2>/dev/null) || continue
    case "$target" in
      'socket:['*']')
        inode="${target#'socket:['}"
        inode="${inode%]}"
        if [[ "$inode" =~ $re_inode ]]; then
          printf '%s\n' "$inode"
        fi
        ;;
    esac
  done
  return 0
}

# Parse listening ports from /proc/net/{tcp,tcp6} or {udp,udp6} with optional inode->provider map.
# Args: $1 = tcp|udp, $2 = space-separated "pid:provider" pairs
# Prints space-separated "<port>:<owner>" where owner is "managed:<provider>" or "foreign".
# Returns: 0 on success, 2 (AGSBX_TRI_ERR) if /proc/net tables are unreadable.
_agsbx_sys_ports_from_proc_net() {
  local IFS=$' \t\n'
  local net="${1:-}"
  local managed_map="${2:-}"
  local proc_root="${AGSBX_SYS_PROC_ROOT:-/proc}"
  local t4 t6 pair pid prov inodes ino inode_lines=''
  local tables_found=0

  case "$net" in
    tcp) t4="${proc_root}/net/tcp"; t6="${proc_root}/net/tcp6" ;;
    udp) t4="${proc_root}/net/udp"; t6="${proc_root}/net/udp6" ;;
    *)   return "${AGSBX_TRI_ERR:-2}" ;;
  esac

  [ -r "$t4" ] && tables_found=1
  [ -r "$t6" ] && tables_found=1
  if [ "$tables_found" -eq 0 ]; then
    return "${AGSBX_TRI_ERR:-2}"
  fi

  for pair in $managed_map; do
    pid="${pair%%:*}"
    prov="${pair#*:}"
    [ -n "$prov" ] && agsbx_proc_valid_pid "$pid" || continue
    inodes=$(_agsbx_sys_pid_socket_inodes "$pid" 2>/dev/null) || continue
    while IFS= read -r ino; do
      [ -n "$ino" ] || continue
      inode_lines="${inode_lines}INODE ${ino} ${prov}
"
    done <<EOF_INODES
$inodes
EOF_INODES
  done

  {
    printf '%s' "$inode_lines"
    if [ -r "$t4" ]; then
      printf 'TABLE\n'
      cat -- "$t4" 2>/dev/null
    fi
    if [ -r "$t6" ]; then
      printf 'TABLE\n'
      cat -- "$t6" 2>/dev/null
    fi
  } | AGSBX_NET_KIND="$net" LC_ALL=C awk '
    BEGIN {
      net = ENVIRON["AGSBX_NET_KIND"]
      in_table = 0
      hex_u = "0123456789ABCDEF"
      hex_l = "0123456789abcdef"
    }
    function hex_to_dec(h,    i, ch, pos, val) {
      val = 0
      for (i = 1; i <= length(h); i++) {
        ch = substr(h, i, 1)
        pos = index(hex_u, ch)
        if (pos == 0) pos = index(hex_l, ch)
        if (pos == 0) return -1
        val = val * 16 + (pos - 1)
      }
      return val
    }
    $1 == "INODE" && NF >= 3 {
      inode_prov[$2] = $3
      next
    }
    $1 == "TABLE" {
      in_table = 1
      skip_hdr = 1
      next
    }
    in_table == 1 {
      if (skip_hdr == 1) {
        skip_hdr = 0
        next
      }
      if (NF < 10) next
      if (net == "tcp" && $4 != "0A") next
      if (net == "udp" && $4 != "07" && $4 != "01") next
      colon = index($2, ":")
      if (colon == 0) next
      p = hex_to_dec(substr($2, colon + 1))
      if (p < 1 || p > 65535) next
      ino = $10
      owner = (ino in inode_prov) ? ("managed:" inode_prov[ino]) : "foreign"
      if (!(p in port_owner)) {
        port_owner[p] = owner
      } else if (port_owner[p] != owner) {
        port_owner[p] = "foreign"
      }
    }
    END {
      n = 0
      for (p in port_owner) {
        n++
        plist[n] = p + 0
      }
      for (i = 2; i <= n; i++) {
        key = plist[i]
        j = i - 1
        while (j >= 1 && plist[j] > key) {
          plist[j + 1] = plist[j]
          j--
        }
        plist[j + 1] = key
      }
      out = ""
      for (i = 1; i <= n; i++) {
        p = plist[i]
        item = p ":" port_owner[p]
        out = (out == "") ? item : (out " " item)
      }
      if (out != "") print out
    }
  '
  return 0
}

# Lists listening ports for tcp or udp with managed/foreign attribution (#25).
# Strategy: try `ss -l -n -p` first (checking exit status), enrich/fallback via /proc/net;
# if BOTH ss and /proc/net fail, returns AGSBX_TRI_ERR (2) — never treats failure as empty!
agsbx_sys_list_listening_ports() {
  local IFS=$' \t\n'
  local net="${1:-}"
  local managed_map="${2:-}"
  local ss_flag ss_out ss_rc=1 proc_out proc_rc=1
  local pair pid prov pid_lines='' has_pid_col=0

  case "$net" in
    tcp) ss_flag='-t' ;;
    udp) ss_flag='-u' ;;
    *)   return "${AGSBX_TRI_ERR:-2}" ;;
  esac

  if command -v ss >/dev/null 2>&1; then
    ss_rc=0
    ss_out=$(LC_ALL=C ss -H -l -n -p "$ss_flag" 2>/dev/null) || ss_rc=$?
    if [ "$ss_rc" -ne 0 ]; then
      # Some older/BusyBox ss variants reject -H or -p; try plain -l -n
      ss_rc=0
      ss_out=$(LC_ALL=C ss -l -n "$ss_flag" 2>/dev/null) || ss_rc=$?
    fi
  fi

  # Check whether ss output carries pid= attribution when managed_map is requested
  if [ "$ss_rc" -eq 0 ] && [ -n "$managed_map" ]; then
    case "$ss_out" in
      *'pid='*) has_pid_col=1 ;;
      *)        has_pid_col=0 ;;
    esac
  fi

  # Prefer /proc/net when ss failed OR when managed_map was provided and ss lacked pid= info
  if [ "$ss_rc" -ne 0 ] || { [ -n "$managed_map" ] && [ "$has_pid_col" -eq 0 ]; }; then
    proc_rc=0
    proc_out=$(_agsbx_sys_ports_from_proc_net "$net" "$managed_map") || proc_rc=$?
    if [ "$proc_rc" -eq 0 ]; then
      if [ -n "$proc_out" ]; then
        printf '%s\n' "$proc_out"
      fi
      return 0
    fi
    if [ "$ss_rc" -ne 0 ]; then
      return "${AGSBX_TRI_ERR:-2}"
    fi
  fi

  for pair in $managed_map; do
    pid="${pair%%:*}"
    prov="${pair#*:}"
    [ -n "$prov" ] && agsbx_proc_valid_pid "$pid" || continue
    pid_lines="${pid_lines}PIDMAP ${pid} ${prov}
"
  done

  {
    printf '%s' "$pid_lines"
    printf 'SSDATA\n'
    printf '%s\n' "$ss_out"
  } | LC_ALL=C awk '
    BEGIN { in_ss = 0 }
    $1 == "PIDMAP" && NF >= 3 {
      pid_prov[$2] = $3
      next
    }
    $1 == "SSDATA" {
      in_ss = 1
      next
    }
    in_ss == 1 {
      if (NF < 4) next
      # Skip ss header line if -H was not supported
      if ($1 == "State" || $1 == "Netid") next
      # Find local address:port column (col 4 when Netid absent, col 5 when Netid present)
      local_addr = $4
      if ($1 == "tcp" || $1 == "udp" || $1 == "u_str") {
        if (NF < 5) next
        local_addr = $5
      }
      # Extract trailing :port (supports IPv4:port, [IPv6]:port, *:port)
      p_str = local_addr
      sub(/^.*:/, "", p_str)
      if (p_str !~ /^[0-9]+$/) next
      p = p_str + 0
      if (p < 1 || p > 65535) next

      # Parse all pid=<num> tokens on this line; fail closed to foreign if any unknown or absent
      line = $0
      line_owner = ""
      found_any_pid = 0
      while (match(line, /pid=[0-9]+/)) {
        tok = substr(line, RSTART + 4, RLENGTH - 4)
        found_any_pid = 1
        o = (tok in pid_prov) ? ("managed:" pid_prov[tok]) : "foreign"
        if (line_owner == "") {
          line_owner = o
        } else if (line_owner != o) {
          line_owner = "foreign"
        }
        line = substr(line, RSTART + RLENGTH)
      }
      if (!found_any_pid) {
        line_owner = "foreign"
      }
      if (!(p in port_owner)) {
        port_owner[p] = line_owner
      } else if (port_owner[p] != line_owner) {
        port_owner[p] = "foreign"
      }
    }
    END {
      n = 0
      for (p in port_owner) {
        n++
        plist[n] = p + 0
      }
      for (i = 2; i <= n; i++) {
        key = plist[i]
        j = i - 1
        while (j >= 1 && plist[j] > key) {
          plist[j + 1] = plist[j]
          j--
        }
        plist[j + 1] = key
      }
      out = ""
      for (i = 1; i <= n; i++) {
        p = plist[i]
        item = p ":" port_owner[p]
        out = (out == "") ? item : (out " " item)
      }
      if (out != "") print out
    }
  '
  return 0
}

# Tri-state port occupancy query (#25): 0=YES (in use), 1=NO (free), 2=ERR (query failed)
agsbx_sys_port_in_use() {
  local IFS=$' \t\n'
  local net="${1:-}"
  local port="${2:-}"
  local list entry rc=0

  agsbx_valid_port "$port" || return "${AGSBX_TRI_ERR:-2}"
  list=$(agsbx_sys_list_listening_ports "$net" '') || rc=$?
  if [ "$rc" -ne 0 ]; then
    return "${AGSBX_TRI_ERR:-2}"
  fi
  for entry in $list; do
    if [ "${entry%%:*}" = "$port" ]; then
      return "${AGSBX_TRI_YES:-0}"
    fi
  done
  return "${AGSBX_TRI_NO:-1}"
}

# Tri-state check whether a specific live PID listens on <tcp|udp>:<port> (#42/#50)
# Returns: 0=YES, 1=NO, 2=ERR
agsbx_sys_pid_listens_port() {
  local IFS=$' \t\n'
  local pid="${1:-}"
  local net="${2:-}"
  local port="${3:-}"
  local list entry rc=0

  agsbx_proc_valid_pid "$pid" || return "${AGSBX_TRI_ERR:-2}"
  agsbx_valid_port "$port" || return "${AGSBX_TRI_ERR:-2}"
  if ! agsbx_proc_is_alive "$pid"; then
    return "${AGSBX_TRI_NO:-1}"
  fi

  list=$(agsbx_sys_list_listening_ports "$net" "${pid}:probe") || rc=$?
  if [ "$rc" -ne 0 ]; then
    return "${AGSBX_TRI_ERR:-2}"
  fi
  for entry in $list; do
    if [ "$entry" = "${port}:managed:probe" ]; then
      return "${AGSBX_TRI_YES:-0}"
    fi
  done
  return "${AGSBX_TRI_NO:-1}"
}

# Generate space-separated non-blacklisted candidate ports in 10001..59999 (pure Bash, zero fork)
agsbx_sys_generate_candidate_ports() {
  local count="${1:-32}"
  local re_pos='^[1-9][0-9]*$'
  local generated='' n=0 attempts=0 max_attempts p

  if ! [[ "$count" =~ $re_pos ]]; then
    count=32
  fi
  max_attempts=$(( count * 8 ))
  while [ "$n" -lt "$count" ] && [ "$attempts" -lt "$max_attempts" ]; do
    attempts=$(( attempts + 1 ))
    p=$(( 10001 + ( (RANDOM * 32768 + RANDOM) % 49999 ) ))
    if agsbx_port_is_blacklisted "$p"; then
      continue
    fi
    case " ${generated} " in
      *" ${p} "*) continue ;;
    esac
    generated="${generated}${generated:+ }${p}"
    n=$(( n + 1 ))
  done
  printf '%s\n' "$generated"
  return 0
}

# Collect explicit host facts into KV namespace HOST for L3 spec/port_plan.sh
# Args: $1 = optional space-separated "pid:provider" managed map
agsbx_sys_collect_host_facts() {
  local managed_map="${1:-}"
  local os_name arch init_be pm pkg_fmt uid tcp_list udp_list cands
  local tcp_rc=0 udp_rc=0

  agsbx_kv_clear HOST || return 1

  os_name=$(agsbx_sys_detect_os 2>/dev/null) || os_name='unknown'
  arch=$(agsbx_sys_detect_arch 2>/dev/null) || arch='unsupported'
  init_be=$(agsbx_sys_detect_init 2>/dev/null) || init_be='noinit'
  pm=$(agsbx_sys_detect_pkg_mgr 2>/dev/null) || pm='unknown'
  pkg_fmt=$(agsbx_sys_pkg_format "$pm" 2>/dev/null) || pkg_fmt='none'
  uid=$(id -u 2>/dev/null) || uid='unknown'

  agsbx_kv_set HOST 'host.os' "$os_name" || return 1
  agsbx_kv_set HOST 'host.arch' "$arch" || return 1
  agsbx_kv_set HOST 'host.init' "$init_be" || return 1
  agsbx_kv_set HOST 'host.pkg_mgr' "$pm" || return 1
  agsbx_kv_set HOST 'host.pkg_format' "$pkg_fmt" || return 1
  agsbx_kv_set HOST 'host.uid' "$uid" || return 1

  tcp_list=$(agsbx_sys_list_listening_ports tcp "$managed_map") || tcp_rc=$?
  if [ "$tcp_rc" -eq 0 ]; then
    agsbx_kv_set HOST 'host.tcp_query_ok' 'yes' || return 1
    agsbx_kv_set HOST 'host.tcp_in_use' "$tcp_list" || return 1
  else
    agsbx_kv_set HOST 'host.tcp_query_ok' 'no' || return 1
    agsbx_kv_set HOST 'host.tcp_in_use' '' || return 1
  fi

  udp_list=$(agsbx_sys_list_listening_ports udp "$managed_map") || udp_rc=$?
  if [ "$udp_rc" -eq 0 ]; then
    agsbx_kv_set HOST 'host.udp_query_ok' 'yes' || return 1
    agsbx_kv_set HOST 'host.udp_in_use' "$udp_list" || return 1
  else
    agsbx_kv_set HOST 'host.udp_query_ok' 'no' || return 1
    agsbx_kv_set HOST 'host.udp_in_use' '' || return 1
  fi

  cands=$(agsbx_sys_generate_candidate_ports 32) || cands=''
  agsbx_kv_set HOST 'host.candidate_ports' "$cands" || return 1
  return 0
}

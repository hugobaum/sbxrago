#!/usr/bin/env bats
# P3/S3.3 Linux unit & boundary test suite:
# - Dual-family UDP port hopping NAT (#16 --dst-type LOCAL, R3-20 pre-flush snapshot rollback, #17 UDP overlap)
# - UFW tri-state queries (#25), managed-comment protection (R3-21) & preflight cleanability (R3-02)
# - IP policy: SSH session guard (#19), NM 7-property read-back & reapply rollback (#06),
#   atomic /etc/gai.conf, ipv=4 sysctl/netlink snapshot & dedicated `restore-ip` (R3-14)
# - Standalone `System Tuning` (#31, D-2, D-9): exact 19 sysctl keys + 2 journald keys dual precheck,
#   app-only independence, repeat-apply orig preservation, admin-edit preservation on restore,
#   clear-deploy retention vs full-del restore, and R3-02 rollback isolation.

setup() {
  REPO_ROOT="$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)"
  TEST_TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/agsbx-p3-s33.XXXXXX")"
  export HOME="${TEST_TMPDIR}/home"
  export AGSBX_ROOT="${TEST_TMPDIR}/root"
  export AGSBX_LOCK_FILE="${TEST_TMPDIR}/agsbx-op.lock"
  export AGSBX_LAUNCHER_PATH="${TEST_TMPDIR}/usr/local/bin/agsbx"
  export AGSBX_SYSTEMD_UNIT_DIR="${TEST_TMPDIR}/etc/systemd/system"
  export AGSBX_SYS_RUN_ROOT="${TEST_TMPDIR}/run"
  export AGSBX_SYS_PROC_ROOT="${TEST_TMPDIR}/proc"
  export AGSBX_SYS_SYSFS_NET="${TEST_TMPDIR}/sys/class/net"
  export AGSBX_IP_POLICY_SYSCTL_FILE="${TEST_TMPDIR}/etc/sysctl.d/99-agsbx-ip-policy.conf"
  export AGSBX_IP_POLICY_GAI_FILE="${TEST_TMPDIR}/etc/gai.conf"
  export AGSBX_IP_POLICY_ETC_NETPLAN="${TEST_TMPDIR}/etc/netplan"
  export AGSBX_IP_POLICY_ETC_INTERFACES="${TEST_TMPDIR}/etc/network/interfaces"
  export AGSBX_IP_POLICY_WAIT_ATTEMPTS=2
  export AGSBX_IP_POLICY_WAIT_INTERVAL=0
  export AGSBX_SYSCTL_NET_FILE="${TEST_TMPDIR}/etc/sysctl.d/99-agsbx-net.conf"
  export AGSBX_JOURNALD_CONF="${TEST_TMPDIR}/etc/systemd/journald.conf"
  export AGSBX_JOURNALD_DROPIN_DIR="${TEST_TMPDIR}/etc/systemd/journald.conf.d"
  export AGSBX_SERVER_HOST='198.51.100.88'
  export AGSBX_HEALTH_RETRY_MAX=2
  export AGSBX_HEALTH_RETRY_INTERVAL=1

  MOCK_BIN="${TEST_TMPDIR}/mock-bin"
  MOCK_STATE="${TEST_TMPDIR}/mock-state"
  export MOCK_STATE

  mkdir -p "$HOME" "${AGSBX_ROOT}/run/tx" "${AGSBX_ROOT}/bin" "${TEST_TMPDIR}/usr/local/bin" \
    "$AGSBX_SYSTEMD_UNIT_DIR" "${AGSBX_SYS_RUN_ROOT}/systemd/system" \
    "${AGSBX_SYS_PROC_ROOT}/net" "${AGSBX_SYS_PROC_ROOT}/sys/net/ipv6/conf/eth0" \
    "${AGSBX_SYS_PROC_ROOT}/sys/net/ipv6/conf/lo" \
    "${AGSBX_SYS_SYSFS_NET}/eth0" "${AGSBX_SYS_SYSFS_NET}/lo" \
    "${TEST_TMPDIR}/etc/sysctl.d" "${TEST_TMPDIR}/etc/systemd/journald.conf.d" \
    "${TEST_TMPDIR}/etc/network" "$MOCK_BIN" "$MOCK_STATE"

  printf '00000000000000000000000000000001 01 80 10 80 lo\n' > "${AGSBX_SYS_PROC_ROOT}/net/if_inet6"
  printf 'MemTotal:        2097152 kB\n' > "${AGSBX_SYS_PROC_ROOT}/meminfo"
  printf '0\n' > "${AGSBX_SYS_PROC_ROOT}/sys/net/ipv6/conf/eth0/disable_ipv6"
  printf '0\n' > "${AGSBX_SYS_PROC_ROOT}/sys/net/ipv6/conf/lo/disable_ipv6"
  printf '2\n' > "${AGSBX_SYS_SYSFS_NET}/eth0/ifindex"
  printf '1\n' > "${AGSBX_SYS_SYSFS_NET}/lo/ifindex"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
}

load_all_modules() {
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    # shellcheck disable=SC1090
    source "${REPO_ROOT}/${line}"
  done < "${REPO_ROOT}/scripts/modules.list"
  agsbx_paths_init "${AGSBX_ROOT}"
}

# Stateful mock iptables / ip6tables supporting:
#   -m addrtype --help
#   -t nat -S [CHAIN] | -N CHAIN | -F CHAIN | -X CHAIN | -I PREROUTING ... | -D PREROUTING ... | -C ... | -A ...
# Fault injection via files in $MOCK_STATE:
#   <fam>.no_addrtype_help : fail `-m addrtype --help`
#   <fam>.fail_addrtype_add : fail `-I PREROUTING ... --dst-type LOCAL ...`
#   <fam>.fail_dport       : reject only the specified DNAT range on append
install_mock_iptables_pair() {
  local fam cmd
  for fam in v4 v6; do
    [ "$fam" = 'v4' ] && cmd='iptables' || cmd='ip6tables'
    : > "${MOCK_STATE}/${fam}.prerouting"
    printf -- '-A PREROUTING -p tcp --dport 8080 -j ACCEPT\n' > "${MOCK_STATE}/${fam}.prerouting"
    cat > "${MOCK_BIN}/${cmd}" <<EOF_IPT
#!/usr/bin/env bash
fam='${fam}'
st="\${MOCK_STATE}"
pre_f="\${st}/\${fam}.prerouting"
ch_f="\${st}/\${fam}.chain_AGSBX_HY2"

if [ "\$1" = '-m' ] && [ "\$2" = 'addrtype' ] && [ "\$3" = '--help' ]; then
  [ ! -f "\${st}/\${fam}.no_addrtype_help" ] && exit 0
  exit 2
fi

if [ "\$1" = '-t' ] && [ "\$2" = 'nat' ]; then
  shift 2
else
  exit 2
fi

op="\$1"; shift || true
case "\$op" in
  -S)
    ch="\${1:-}"
    if [ -n "\$ch" ]; then
      [ "\$ch" = 'AGSBX_HY2' ] && [ -f "\$ch_f" ] || exit 1
      cat "\$ch_f"
      exit 0
    fi
    cat "\$pre_f"
    [ -f "\$ch_f" ] && cat "\$ch_f"
    exit 0
    ;;
  -N)
    ch="\$1"
    [ "\$ch" = 'AGSBX_HY2' ] || exit 1
    [ ! -f "\$ch_f" ] || exit 1
    printf -- '-N AGSBX_HY2\n' > "\$ch_f"
    exit 0
    ;;
  -F)
    ch="\$1"
    [ "\$ch" = 'AGSBX_HY2' ] && [ -f "\$ch_f" ] || exit 1
    printf -- '-N AGSBX_HY2\n' > "\$ch_f"
    exit 0
    ;;
  -X)
    ch="\$1"
    [ "\$ch" = 'AGSBX_HY2' ] && [ -f "\$ch_f" ] || exit 1
    rm -f -- "\$ch_f"
    exit 0
    ;;
  -C)
    rule="-A \$*"
    if [ "\$1" = 'PREROUTING' ]; then
      grep -Fxq -- "\$rule" "\$pre_f" 2>/dev/null && exit 0
      exit 1
    elif [ "\$1" = 'AGSBX_HY2' ]; then
      [ -f "\$ch_f" ] && grep -Fxq -- "\$rule" "\$ch_f" 2>/dev/null && exit 0
      exit 1
    fi
    exit 1
    ;;
  -I)
    rule="-A \$*"
    if [ "\$1" = 'PREROUTING' ]; then
      case "\$rule" in
        *'--dst-type LOCAL'*)
          [ ! -f "\${st}/\${fam}.fail_addrtype_add" ] || exit 1
          ;;
      esac
      printf '%s\n' "\$rule" >> "\$pre_f"
      exit 0
    fi
    exit 1
    ;;
  -A)
    rule="-A \$*"
    if [ "\$1" = 'AGSBX_HY2' ]; then
      if [ -f "\${st}/\${fam}.fail_dport" ]; then
        blocked=\$(cat "\${st}/\${fam}.fail_dport")
        case "\$rule" in
          *" --dport \$blocked "*) exit 1 ;;
        esac
      fi
      [ -f "\$ch_f" ] || exit 1
      printf '%s\n' "\$rule" >> "\$ch_f"
      exit 0
    fi
    exit 1
    ;;
  -D)
    rule="-A \$*"
    if [ "\$1" = 'PREROUTING' ]; then
      grep -Fxq -- "\$rule" "\$pre_f" 2>/dev/null || exit 1
      grep -Fxv -- "\$rule" "\$pre_f" > "\${pre_f}.tmp" || true
      mv -f "\${pre_f}.tmp" "\$pre_f"
      exit 0
    fi
    exit 1
    ;;
esac
exit 1
EOF_IPT
    chmod +x "${MOCK_BIN}/${cmd}"
  done
}

install_mock_ufw() {
  printf 'active\n' > "${MOCK_STATE}/ufw.status"
  : > "${MOCK_STATE}/ufw.added"
  cat > "${MOCK_BIN}/ufw" <<'EOF_UFW'
#!/usr/bin/env bash
st="${MOCK_STATE}"
if [ -f "${st}/ufw.fail_query" ]; then
  exit 1
fi
case "$1" in
  status)
    mode=$(cat "${st}/ufw.status" 2>/dev/null || printf 'inactive')
    printf 'Status: %s\n' "$mode"
    if [ "$mode" = 'active' ]; then
      printf '\nTo                         Action      From\n--                         ------      ----\n'
      while IFS= read -r line; do
        [ -n "$line" ] || continue
        rule=$(printf '%s\n' "$line" | awk '{ print $3 }')
        printf '%-26s ALLOW       Anywhere\n' "$rule"
      done < "${st}/ufw.added"
    fi
    exit 0
    ;;
  show)
    if [ "$2" = 'added' ]; then
      printf 'Added user rules (see '\''ufw status'\'' for running firewall):\n'
      cat "${st}/ufw.added"
      exit 0
    fi
    exit 1
    ;;
  allow)
    rule="$2"
    if [ "$3" = 'comment' ] && [ -n "$4" ]; then
      printf "ufw allow %s comment '%s'\n" "$rule" "$4" >> "${st}/ufw.added"
    else
      printf 'ufw allow %s\n' "$rule" >> "${st}/ufw.added"
    fi
    exit 0
    ;;
  delete)
    if [ "$2" = 'allow' ] && [ -n "$3" ]; then
      rule="$3"
      AGSBX_R="$rule" LC_ALL=C awk '
        BEGIN { r = ENVIRON["AGSBX_R"] }
        $1 == "ufw" && $2 == "allow" && $3 == r { next }
        { print }
      ' "${st}/ufw.added" > "${st}/ufw.added.tmp"
      mv -f "${st}/ufw.added.tmp" "${st}/ufw.added"
      exit 0
    fi
    exit 1
    ;;
esac
exit 1
EOF_UFW
  chmod +x "${MOCK_BIN}/ufw"
}

install_mock_sysctl_and_net() {
  cat > "${MOCK_STATE}/sysctl.db" <<'EOF_SYSDB'
net.core.rmem_max=212992
net.core.wmem_max=212992
net.core.rmem_default=212992
net.core.wmem_default=212992
net.core.somaxconn=4096
net.core.netdev_max_backlog=1000
net.core.default_qdisc=pfifo_fast
net.ipv4.udp_rmem_min=4096
net.ipv4.udp_wmem_min=4096
net.ipv4.tcp_slow_start_after_idle=1
net.ipv4.tcp_rmem=4096	131072	6291456
net.ipv4.tcp_wmem=4096	16384	4194304
net.ipv4.tcp_notsent_lowat=4294967295
net.ipv4.tcp_fin_timeout=60
net.ipv4.tcp_keepalive_time=7200
net.ipv4.tcp_max_syn_backlog=1024
net.ipv4.tcp_mtu_probing=0
net.ipv4.tcp_fastopen=1
net.ipv4.tcp_congestion_control=cubic
net.ipv4.tcp_available_congestion_control=reno cubic bbr
net.ipv6.conf.all.disable_ipv6=0
net.ipv6.conf.default.disable_ipv6=0
net.ipv6.conf.lo.disable_ipv6=0
EOF_SYSDB

  cat > "${MOCK_BIN}/sysctl" <<'EOF_SYSCTL'
#!/usr/bin/env bash
db="${MOCK_STATE}/sysctl.db"
set_kv() {
  local k="$1" v="$2"
  AGSBX_K="$k" AGSBX_V="$v" LC_ALL=C awk -F'=' '
    BEGIN { k = ENVIRON["AGSBX_K"]; v = ENVIRON["AGSBX_V"]; done = 0 }
    $1 == k { print k "=" v; done = 1; next }
    { print }
    END { if (!done) print k "=" v }
  ' "$db" > "${db}.tmp"
  mv -f "${db}.tmp" "$db"
}
if [ "$1" = '-n' ]; then
  k="$2"
  AGSBX_K="$k" LC_ALL=C awk -F'=' '
    BEGIN { k = ENVIRON["AGSBX_K"]; found = 0 }
    $1 == k { print substr($0, length(k) + 2); found = 1; exit }
    END { exit found ? 0 : 1 }
  ' "$db"
  exit $?
fi
if [ "$1" = '-w' ]; then
  pair="$2"
  k="${pair%%=*}"
  v="${pair#*=}"
  set_kv "$k" "$v"
  exit 0
fi
if [ "$1" = '-e' ] && [ "$2" = '-p' ]; then
  f="$3"
elif [ "$1" = '-p' ]; then
  f="$2"
else
  exit 1
fi
[ -f "$f" ] || exit 1
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in ''|'#'*) continue ;; esac
  k=$(printf '%s\n' "$line" | LC_ALL=C awk -F'=' '{ gsub(/^[ \t]+|[ \t]+$/, "", $1); print $1 }')
  v=$(printf '%s\n' "$line" | LC_ALL=C awk -F'=' '{ s=substr($0, index($0, "=") + 1); gsub(/^[ \t]+|[ \t]+$/, "", s); print s }')
  [ -n "$k" ] && set_kv "$k" "$v"
done < "$f"
exit 0
EOF_SYSCTL
  chmod +x "${MOCK_BIN}/sysctl"

  cat > "${MOCK_BIN}/getconf" <<'EOF_GC'
#!/usr/bin/env bash
if [ "$1" = 'GNU_LIBC_VERSION' ]; then
  if [ -f "${MOCK_STATE}/libc.musl" ]; then
    exit 1
  fi
  printf 'glibc 2.36\n'
  exit 0
fi
exit 1
EOF_GC
  chmod +x "${MOCK_BIN}/getconf"

  # Stateful mock `ip` supporting -4/-6 route show default, -4/-6 -o address show, -6 address/route save/restore, route get
  printf 'enabled\n' > "${MOCK_STATE}/net.v4_state"
  printf 'enabled\n' > "${MOCK_STATE}/net.v6_state"
  cat > "${MOCK_BIN}/ip" <<'EOF_IP'
#!/usr/bin/env bash
st="${MOCK_STATE}"
fam="$1"; shift || true
case "$fam" in
  -4)
    v4=$(cat "${st}/net.v4_state" 2>/dev/null || printf 'enabled')
    if [ "$1" = 'route' ] && [ "$2" = 'get' ]; then
      printf '1.1.1.1 via 198.51.100.1 dev eth0 src 198.51.100.88\n'
      exit 0
    fi
    if [ "$1" = 'route' ] && [ "$2" = 'show' ] && [ "$3" = 'default' ]; then
      [ "$v4" = 'enabled' ] && printf 'default via 198.51.100.1 dev eth0 proto static\n'
      exit 0
    fi
    if [ "$1" = '-o' ] && [ "$2" = 'address' ]; then
      [ "$v4" = 'enabled' ] && printf '2: eth0    inet 198.51.100.88/24 brd 198.51.100.255 scope global eth0\n'
      exit 0
    fi
    ;;
  -6)
    v6=$(cat "${st}/net.v6_state" 2>/dev/null || printf 'enabled')
    if [ "$1" = 'route' ] && [ "$2" = 'get' ]; then
      printf '2606:4700:4700::1111 via 2001:db8::1 dev eth0 src 2001:db8::88\n'
      exit 0
    fi
    if [ "$1" = 'route' ] && [ "$2" = 'show' ] && [ "$3" = 'default' ]; then
      [ "$v6" = 'enabled' ] && printf 'default via 2001:db8::1 dev eth0 proto ra\n'
      exit 0
    fi
    if [ "$1" = '-o' ] && [ "$2" = 'address' ]; then
      [ "$v6" = 'enabled' ] && printf '2: eth0    inet6 2001:db8::88/64 scope global\n'
      exit 0
    fi
    if [ "$1" = 'address' ] && [ "$2" = 'save' ]; then
      printf 'SAVED_V6_ADDRS_ETH0\n'
      exit 0
    fi
    if [ "$1" = 'route' ] && [ "$2" = 'save' ]; then
      printf 'SAVED_V6_ROUTES_ETH0\n'
      exit 0
    fi
    if [ "$1" = 'address' ] && [ "$2" = 'restore' ]; then
      cat > "${st}/restored.v6_addr"
      printf 'enabled\n' > "${st}/net.v6_state"
      exit 0
    fi
    if [ "$1" = 'route' ] && [ "$2" = 'restore' ]; then
      cat > "${st}/restored.v6_route"
      exit 0
    fi
    ;;
esac
exit 0
EOF_IP
  chmod +x "${MOCK_BIN}/ip"

  # Stateful mock `nmcli` supporting 7-property read-back, connection modify, and device reapply fault injection
  cat > "${MOCK_STATE}/nm.db" <<'EOF_NMDB'
connection.uuid=11111111-2222-3333-4444-555555555555
ipv4.method=manual
ipv4.addresses=198.51.100.88/24
ipv4.gateway=198.51.100.1
ipv4.routes=10.0.0.0/8 198.51.100.1
ipv4.dns=1.1.1.1 8.8.8.8
ipv4.link-local=default
ipv4.may-fail=no
EOF_NMDB

  cat > "${MOCK_BIN}/nmcli" <<'EOF_NMCLI'
#!/usr/bin/env bash
st="${MOCK_STATE}"
db="${st}/nm.db"
# Strip leading -e no
while [ "$#" -gt 0 ]; do
  case "$1" in
    -e) shift 2 ;;
    *)  break ;;
  esac
done

get_prop() {
  local p="$1"
  AGSBX_P="$p" LC_ALL=C awk -F'=' '
    BEGIN { p = ENVIRON["AGSBX_P"]; found = 0 }
    $1 == p { print substr($0, length(p) + 2); found = 1; exit }
    END { exit found ? 0 : 1 }
  ' "$db"
}
set_prop() {
  local p="$1" v="$2"
  AGSBX_P="$p" AGSBX_V="$v" LC_ALL=C awk -F'=' '
    BEGIN { p = ENVIRON["AGSBX_P"]; v = ENVIRON["AGSBX_V"]; done = 0 }
    $1 == p { print p "=" v; done = 1; next }
    { print }
    END { if (!done) print p "=" v }
  ' "$db" > "${db}.tmp"
  mv -f "${db}.tmp" "$db"
}

if [ "$1" = '-g' ]; then
  prop="$2"; shift 2
  if [ "$1" = 'device' ] && [ "$2" = 'show' ]; then
    case "$prop" in
      GENERAL.CON-UUID)   printf '11111111-2222-3333-4444-555555555555\n'; exit 0 ;;
      GENERAL.CONNECTION) printf 'eth0-conn\n'; exit 0 ;;
    esac
    exit 1
  fi
  if [ "$1" = 'connection' ] && [ "$2" = 'show' ]; then
    [ "$3" = '11111111-2222-3333-4444-555555555555' ] || [ "$3" = 'eth0-conn' ] || exit 1
    get_prop "$prop"
    exit $?
  fi
fi

if [ "$1" = 'connection' ] && [ "$2" = 'modify' ]; then
  uuid="$3"; shift 3
  [ "$uuid" = '11111111-2222-3333-4444-555555555555' ] || exit 1
  while [ "$#" -ge 2 ]; do
    set_prop "$1" "$2"
    shift 2
  done
  exit 0
fi

if [ "$1" = 'device' ] && [ "$2" = 'reapply' ]; then
  printf 'reapply:%s\n' "$3" >> "${st}/nm.reapply.log"
  if [ -f "${st}/nm.fail_reapply_once" ]; then
    rm -f -- "${st}/nm.fail_reapply_once"
    exit 1
  fi
  cur_m=$(get_prop 'ipv4.method')
  if [ "$cur_m" = 'disabled' ]; then
    printf 'disabled\n' > "${st}/net.v4_state"
  else
    printf 'enabled\n' > "${st}/net.v4_state"
  fi
  exit 0
fi
exit 1
EOF_NMCLI
  chmod +x "${MOCK_BIN}/nmcli"
}

install_mock_service_and_cores() {
  local live_pid="${1:-$$}"

  cat > "${MOCK_BIN}/systemctl" <<EOF_SC
#!/usr/bin/env bash
st="\${MOCK_STATE}"
udir="${AGSBX_SYSTEMD_UNIT_DIR}"
lpid="${live_pid}"
act="\$1"; shift || true
[ "\$1" = '--' ] && shift || true
unit="\${1:-}"
case "\$act" in
  daemon-reload) printf 'reload\n' >> "\${st}/daemon_reload.log"; exit 0 ;;
  is-active)
    if [ "\$unit" = 'systemd-networkd' ]; then
      if [ -f "\${st}/networkd.active" ]; then printf 'active\n'; exit 0; fi
      printf 'inactive\n'; exit 3
    fi
    exit 3
    ;;
  reload-or-restart)
    printf '%s\n' "\$unit" >> "\${st}/sys_reload.log"
    exit 0
    ;;
  show)
    # systemctl show --no-pager -p ... -p ... -- UNIT
    unit="\${!#}"
    if [ ! -f "\${udir}/\${unit}" ]; then
      printf 'LoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=not-found\nMainPID=0\n'
      exit 0
    fi
    a=\$(cat "\${st}/act.\${unit}" 2>/dev/null || printf 'inactive')
    e=\$(cat "\${st}/en.\${unit}" 2>/dev/null || printf 'disabled')
    p=0; [ "\$a" = 'active' ] && p="\$lpid"
    printf 'LoadState=loaded\nActiveState=%s\nSubState=running\nUnitFileState=%s\nMainPID=%s\n' "\$a" "\$e" "\$p"
    exit 0
    ;;
  enable)  printf 'enabled\n' > "\${st}/en.\${unit}"; exit 0 ;;
  disable) printf 'disabled\n' > "\${st}/en.\${unit}"; exit 0 ;;
  start|restart|reload)
    printf 'active\n' > "\${st}/act.\${unit}"
    printf '%s:%s\n' "\$act" "\$unit" >> "\${st}/svc_actions.log"
    exit 0
    ;;
  stop)
    printf 'inactive\n' > "\${st}/act.\${unit}"
    printf 'stop:%s\n' "\$unit" >> "\${st}/svc_actions.log"
    exit 0
    ;;
esac
exit 0
EOF_SC
  chmod +x "${MOCK_BIN}/systemctl"

  : > "${MOCK_STATE}/crontab.txt"
  cat > "${MOCK_BIN}/crontab" <<'EOF_CRON'
#!/usr/bin/env bash
f="${MOCK_STATE}/crontab.txt"
if [ "$1" = '-l' ]; then
  if [ ! -s "$f" ]; then
    printf 'no crontab for %s\n' "$(id -un)" >&2
    exit 1
  fi
  cat "$f"
  exit 0
fi
if [ "$1" = '-' ]; then
  cat > "$f"
  exit 0
fi
if [ -n "$1" ] && [ -f "$1" ]; then
  cp -- "$1" "$f"
  exit 0
fi
exit 1
EOF_CRON
  chmod +x "${MOCK_BIN}/crontab"

  cat > "${MOCK_BIN}/ss" <<'EOF_SS'
#!/usr/bin/env bash
st="${MOCK_STATE}"
net='tcp'
for a in "$@"; do
  [ "$a" = '-u' ] && net='udp'
done
if [ "$net" = 'udp' ] && [ -f "${st}/act.agsbx-singbox.service" ] && [ "$(cat "${st}/act.agsbx-singbox.service")" = 'active' ]; then
  if [ -f "${st}/sb_udp_ports" ]; then
    while IFS=: read -r p pid; do
      [ -n "$p" ] || continue
      printf 'UNCONN 0 0 [::]:%s [::]:* users:(("sing-box",pid=%s,fd=5))\n' "$p" "$pid"
    done < "${st}/sb_udp_ports"
  fi
fi
if [ "$net" = 'tcp' ] && [ -f "${st}/act.agsbx-xray.service" ] && [ "$(cat "${st}/act.agsbx-xray.service")" = 'active' ]; then
  if [ -f "${st}/xr_tcp_ports" ]; then
    while IFS=: read -r p pid; do
      [ -n "$p" ] || continue
      printf 'LISTEN 0 128 [::]:%s [::]:* users:(("xray",pid=%s,fd=5))\n' "$p" "$pid"
    done < "${st}/xr_tcp_ports"
  fi
fi
exit 0
EOF_SS
  chmod +x "${MOCK_BIN}/ss"

  # Mock sing-box & xray binaries
  cat > "${AGSBX_ROOT}/bin/sing-box" <<'EOF_SB'
#!/usr/bin/env bash
case "$1" in
  version) printf 'sing-box version 1.12.1\n'; exit 0 ;;
  check)   [ -f "$3" ] && exit 0; exit 1 ;;
esac
exit 0
EOF_SB
  chmod 0700 "${AGSBX_ROOT}/bin/sing-box"

  cat > "${AGSBX_ROOT}/bin/xray" <<EOF_XR
#!/usr/bin/env bash
case "\$1" in
  version) printf 'Xray 26.7.28 (Xray, Penetrates Everything.)\n'; exit 0 ;;
  run)
    [ "\$2" = '-test' ] && [ -f "\$4" ] && exit 0
    exit 1
    ;;
  x25519)
    if [ "\${2:-}" = '-i' ] && [ -n "\${3:-}" ]; then
      priv="\$3"
      std=\$(printf '%s' "\$priv" | tr '_-' '/+' | tr -d ' \t\r\n')
      rem=\$(( \${#std} % 4 ))
      [ "\$rem" -eq 2 ] && std="\${std}=="
      [ "\$rem" -eq 3 ] && std="\${std}="
      tmp_p=\$(mktemp "${TEST_TMPDIR}/.mx-p.XXXXXX")
      tmp_u=\$(mktemp "${TEST_TMPDIR}/.mx-u.XXXXXX")
      {
        printf '\060\056\002\001\000\060\005\006\003\053\145\156\004\042\004\040'
        printf '%s' "\$std" | base64 -d
      } > "\$tmp_p"
      openssl pkey -inform DER -in "\$tmp_p" -pubout -outform DER -out "\$tmp_u" 2>/dev/null
      pub=\$(dd if="\$tmp_u" bs=1 skip=12 2>/dev/null | base64 | tr -d '\r\n' | tr '/+' '_-' | tr -d '=')
      rm -f -- "\$tmp_p" "\$tmp_u"
      printf 'PrivateKey: %s\nPassword: %s\n' "\$priv" "\$pub"
      exit 0
    fi
    tmp_d=\$(mktemp "${TEST_TMPDIR}/.mx-d.XXXXXX")
    tmp_u=\$(mktemp "${TEST_TMPDIR}/.mx-u.XXXXXX")
    openssl genpkey -algorithm X25519 -outform DER -out "\$tmp_d" 2>/dev/null
    openssl pkey -inform DER -in "\$tmp_d" -pubout -outform DER -out "\$tmp_u" 2>/dev/null
    priv=\$(dd if="\$tmp_d" bs=1 skip=16 2>/dev/null | base64 | tr -d '\r\n' | tr '/+' '_-' | tr -d '=')
    pub=\$(dd if="\$tmp_u" bs=1 skip=12 2>/dev/null | base64 | tr -d '\r\n' | tr '/+' '_-' | tr -d '=')
    rm -f -- "\$tmp_d" "\$tmp_u"
    printf 'PrivateKey: %s\nPassword: %s\n' "\$priv" "\$pub"
    exit 0
    ;;
  vlessenc)
    printf '"decryption": "mlkem768x25519plus.native.600s.S33_PQ_DEC"\n'
    printf '"encryption": "mlkem768x25519plus.native.0rtt.S33_PQ_ENC"\n'
    exit 0
    ;;
esac
exit 0
EOF_XR
  chmod 0700 "${AGSBX_ROOT}/bin/xray"
}

# --- Test 1: Firewall Dual-Family Hopping (#16, #17, R3-20) ---

@test "S3.3 firewall: enforces --dst-type LOCAL (#16), rolls back pre-flush dual-family snapshot (R3-20) & rejects host UDP hijack (#17)" {
  load_all_modules
  install_mock_iptables_pair
  PATH="${MOCK_BIN}:${PATH}"

  # 1A. Missing xt_addrtype (--dst-type LOCAL) rejected before mutating either family (#16)
  touch "${MOCK_STATE}/v4.no_addrtype_help"
  run agsbx_fw_apply_hops 'shypt:20000-20010:22443' 'yes' ''
  [ "$status" -eq 6 ]
  [ ! -f "${MOCK_STATE}/v4.chain_AGSBX_HY2" ]
  [ ! -f "${MOCK_STATE}/v6.chain_AGSBX_HY2" ]
  [ ! -e "${AGSBX_FILE_STATE_FIREWALL}" ]
  rm -f -- "${MOCK_STATE}/v4.no_addrtype_help"

  # 1B. First apply succeeds across BOTH v4 and v6 with mandatory --dst-type LOCAL
  run agsbx_fw_apply_hops 'shypt:20000-20010:22443' 'yes' ''
  [ "$status" -eq 0 ]
  grep -Fxq -- '-A PREROUTING -p udp -m addrtype --dst-type LOCAL -j AGSBX_HY2' "${MOCK_STATE}/v4.prerouting"
  grep -Fxq -- '-A PREROUTING -p udp -m addrtype --dst-type LOCAL -j AGSBX_HY2' "${MOCK_STATE}/v6.prerouting"
  grep -Fxq -- '-A AGSBX_HY2 -p udp --dport 20000:20010 -j DNAT --to-destination :22443' "${MOCK_STATE}/v4.chain_AGSBX_HY2"
  grep -Fxq -- '-A AGSBX_HY2 -p udp --dport 20000:20010 -j DNAT --to-destination :22443' "${MOCK_STATE}/v6.chain_AGSBX_HY2"
  # External PREROUTING rule untouched
  grep -Fxq -- '-A PREROUTING -p tcp --dport 8080 -j ACCEPT' "${MOCK_STATE}/v4.prerouting"

  # 1C. R3-20: Update hops when v6 fails AFTER v4 was already flushed -> MUST restore exact v4 pre-flush rules!
  printf '31000:31020\n' > "${MOCK_STATE}/v6.fail_dport"
  run agsbx_fw_apply_hops 'shypt:31000-31020:22443' 'yes' ''
  [ "$status" -eq 1 ]
  [[ "$output" == *'failed applying ip6tables DNAT rule 31000:31020'* ]]
  rm -f -- "${MOCK_STATE}/v6.fail_dport"
  grep -Fxq -- '-A AGSBX_HY2 -p udp --dport 20000:20010 -j DNAT --to-destination :22443' "${MOCK_STATE}/v4.chain_AGSBX_HY2"
  grep -Fxq -- '-A AGSBX_HY2 -p udp --dport 20000:20010 -j DNAT --to-destination :22443' "${MOCK_STATE}/v6.chain_AGSBX_HY2"
  ! grep -q '31000:31020' "${MOCK_STATE}/v4.chain_AGSBX_HY2"
  grep -Fxq -- '-A PREROUTING -p tcp --dport 8080 -j ACCEPT' "${MOCK_STATE}/v4.prerouting"

  # 1D. Foreign rule injected into AGSBX_HY2 -> preflight & cleanup fail closed (exit 3) without touching chain
  printf -- '-A AGSBX_HY2 -p tcp --dport 9999 -j ACCEPT\n' >> "${MOCK_STATE}/v4.chain_AGSBX_HY2"
  run agsbx_fw_hop_preflight 'shypt:20000-20010:22443' 'yes'
  [ "$status" -eq 3 ]
  run agsbx_fw_hop_cleanup 'clean'
  [ "$status" -eq 3 ]
  grep -q '9999' "${MOCK_STATE}/v4.chain_AGSBX_HY2"

  # Restore clean managed chain and test reboot restore + clean teardown
  grep -v '9999' "${MOCK_STATE}/v4.chain_AGSBX_HY2" > "${MOCK_STATE}/v4.chain_AGSBX_HY2.tmp"
  mv -f "${MOCK_STATE}/v4.chain_AGSBX_HY2.tmp" "${MOCK_STATE}/v4.chain_AGSBX_HY2"
  run agsbx_fw_hop_cleanup 'clean'
  [ "$status" -eq 0 ]
  [ ! -f "${MOCK_STATE}/v4.chain_AGSBX_HY2" ]
  [ ! -f "${MOCK_STATE}/v6.chain_AGSBX_HY2" ]
  [ ! -e "${AGSBX_FILE_STATE_FIREWALL}" ]
  grep -Fxq -- '-A PREROUTING -p tcp --dport 8080 -j ACCEPT' "${MOCK_STATE}/v4.prerouting"

  # 1E. #17 port_plan rejects hop range hijacking an existing foreign host UDP listener
  agsbx_opt_reset
  agsbx_opt_set shypt '22443'
  agsbx_opt_set shyjpt '25000-25010'
  agsbx_spec_normalize 'install'
  agsbx_kv_clear HOST
  agsbx_kv_set HOST 'host.tcp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.udp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.tcp_in_use' ''
  agsbx_kv_set HOST 'host.udp_in_use' '25005:foreign'
  agsbx_kv_set HOST 'host.candidate_ports' '31001 31002'
  run agsbx_port_plan_compute 'none'
  [ "$status" -eq 3 ]
  agsbx_port_plan_compute 'none' || true
  [[ "$AGSBX_PLAN_CONFLICTS" == *'hop_hijacks_host_udp:shypt:25000-25010:port_25005'* ]]
}

# --- Test 2: UFW Managed-Comment Protection (R3-21, R3-02, #25) ---

@test "S3.3 UFW: tri-state query failure fails closed (#25), preserves admin rules & refuses deleting foreign-comment rules (R3-21)" {
  load_all_modules
  install_mock_ufw
  PATH="${MOCK_BIN}:${PATH}"

  # Inactive UFW is a successful query and must not cause rule changes.
  printf 'inactive\n' > "${MOCK_STATE}/ufw.status"
  run agsbx_fw_ufw_ensure_rule 'mieru' '21000:21005/udp' 'Airgosbx-Mieru'
  [ "$status" -eq 0 ]
  [ ! -s "${MOCK_STATE}/ufw.added" ]
  printf 'active\n' > "${MOCK_STATE}/ufw.status"

  # 2A. UFW query failure must fail closed (never silently skip; #25)
  touch "${MOCK_STATE}/ufw.fail_query"
  run agsbx_fw_ufw_ensure_rule 'mieru' '21000:21005/udp' 'Airgosbx-Mieru'
  [ "$status" -eq 3 ]
  rm -f -- "${MOCK_STATE}/ufw.fail_query"

  # 2B. Existing admin rule is reused without recording Airgosbx ownership
  printf "ufw allow 22000/tcp comment 'AdminExisting'\n" > "${MOCK_STATE}/ufw.added"
  run agsbx_fw_ufw_ensure_rule 'custom_tcp' '22000/tcp' 'Airgosbx-Custom'
  [ "$status" -eq 0 ]
  [ ! -e "${AGSBX_FILE_STATE_FIREWALL}" ]

  # 2C. Airgosbx-created managed rule adds Airgosbx comment & cleans up cleanly
  run agsbx_fw_ufw_ensure_rule 'mieru' '21000:21005/udp' 'Airgosbx-Mieru'
  [ "$status" -eq 0 ]
  grep -q "ufw allow 21000:21005/udp comment 'Airgosbx-Mieru'" "${MOCK_STATE}/ufw.added"
  [ -f "${AGSBX_FILE_STATE_FIREWALL}" ]

  # 2D. R3-21 + R3-02: If admin replaces comment with foreign comment, preflight & cleanup MUST REFUSE deletion!
  printf "ufw allow 22000/tcp comment 'AdminExisting'\nufw allow 21000:21005/udp comment 'AdminOwned'\n" > "${MOCK_STATE}/ufw.added"
  run agsbx_fw_preflight_cleanup_check
  [ "$status" -eq 3 ]
  run agsbx_fw_ufw_cleanup_all 'clean'
  [ "$status" -eq 3 ]
  grep -q "21000:21005/udp comment 'AdminOwned'" "${MOCK_STATE}/ufw.added"
  [ -f "${AGSBX_FILE_STATE_FIREWALL}" ]

  # 2E. Restore Airgosbx comment -> cleanup deletes ONLY managed rule, preserving AdminExisting
  printf "ufw allow 22000/tcp comment 'AdminExisting'\nufw allow 21000:21005/udp comment 'Airgosbx-Mieru'\n" > "${MOCK_STATE}/ufw.added"
  run agsbx_fw_ufw_cleanup_all 'clean'
  [ "$status" -eq 0 ]
  ! grep -q '21000:21005/udp' "${MOCK_STATE}/ufw.added"
  grep -q "22000/tcp comment 'AdminExisting'" "${MOCK_STATE}/ufw.added"
  [ ! -e "${AGSBX_FILE_STATE_FIREWALL}" ]
}

# --- Test 3: IP Policy (#06, #19, R3-14) ---

@test "S3.3 ip_policy: enforces SSH guard (#19), NM reapply rollback (#06), atomic gai.conf & dedicated restore-ip (R3-14)" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  install_mock_sysctl_and_net
  install_mock_service_and_cores "$$"
  PATH="${MOCK_BIN}:${PATH}"

  # 3A. #19 SSH session guard blocks disabling the active SSH IP family
  SSH_CONNECTION='203.0.113.5 51000 198.51.100.88 22' run agsbx_ip_policy_apply '6'
  [ "$status" -eq 3 ]
  SSH_CONNECTION='2001:db8::5 51000 2001:db8::88 22' run agsbx_ip_policy_apply '4'
  [ "$status" -eq 3 ]

  # 3B. #06 NM partial failure (reapply fails after connection modify disabled IPv4) -> auto-rollback restores 7 props & IPv4!
  touch "${MOCK_STATE}/nm.fail_reapply_once"
  SSH_CONNECTION='2001:db8::5 51000 2001:db8::88 22' run agsbx_ip_policy_apply '6'
  [ "$status" -ne 0 ]
  grep -Fxq 'ipv4.method=manual' "${MOCK_STATE}/nm.db"
  grep -Fxq 'ipv4.addresses=198.51.100.88/24' "${MOCK_STATE}/nm.db"
  grep -Fxq 'ipv4.gateway=198.51.100.1' "${MOCK_STATE}/nm.db"
  grep -Fxq 'ipv4.routes=10.0.0.0/8 198.51.100.1' "${MOCK_STATE}/nm.db"
  grep -Fxq 'ipv4.dns=1.1.1.1 8.8.8.8' "${MOCK_STATE}/nm.db"
  [ "$(cat "${MOCK_STATE}/net.v4_state")" = 'enabled' ]

  # 3C. Successful ipv=6 via NM + dedicated restore-ip restores original 7 props & IPv4 cleanly (R3-14)
  SSH_CONNECTION='2001:db8::5 51000 2001:db8::88 22' run agsbx_ip_policy_apply '6'
  [ "$status" -eq 0 ]
  grep -Fxq 'ipv4.method=disabled' "${MOCK_STATE}/nm.db"
  [ "$(cat "${MOCK_STATE}/net.v4_state")" = 'disabled' ]
  [ "$(agsbx_ip_policy_read_active_mode)" = '6' ]

  run agsbx_engine_restore_ip
  [ "$status" -eq 0 ]
  grep -Fxq 'ipv4.method=manual' "${MOCK_STATE}/nm.db"
  [ "$(cat "${MOCK_STATE}/net.v4_state")" = 'enabled' ]
  [ ! -e "${AGSBX_DIR_IP_POLICY}" ]

  # 3D. Dual-stack 4;6 atomic /etc/gai.conf preserves admin comment, rejects external precedence, restores cleanly
  printf '# admin custom comment\nprecedence ::1/128 99\n' > "${AGSBX_IP_POLICY_GAI_FILE}"
  run agsbx_ip_policy_apply '4;6'
  [ "$status" -eq 3 ]

  printf '# admin custom comment\n' > "${AGSBX_IP_POLICY_GAI_FILE}"
  chmod 0640 "${AGSBX_IP_POLICY_GAI_FILE}"
  run agsbx_ip_policy_apply '4;6'
  [ "$status" -eq 0 ]
  grep -Fxq '# admin custom comment' "${AGSBX_IP_POLICY_GAI_FILE}"
  grep -Fxq 'precedence ::ffff:0:0/96 100' "${AGSBX_IP_POLICY_GAI_FILE}"

  run agsbx_engine_restore_ip
  [ "$status" -eq 0 ]
  grep -Fxq '# admin custom comment' "${AGSBX_IP_POLICY_GAI_FILE}"
  ! grep -q 'AIRGOSBX IP POLICY' "${AGSBX_IP_POLICY_GAI_FILE}"

  # 3E. ipv=4 sysctl + per-interface ifindex + netlink save/restore
  SSH_CONNECTION='203.0.113.5 51000 198.51.100.88 22' run agsbx_ip_policy_apply '4'
  [ "$status" -eq 0 ]
  [ "$(sysctl -n net.ipv6.conf.all.disable_ipv6)" = '1' ]
  [ -f "${AGSBX_IP_POLICY_SYSCTL_FILE}" ]
  run agsbx_engine_restore_ip
  [ "$status" -eq 0 ]
  [ "$(sysctl -n net.ipv6.conf.all.disable_ipv6)" = '0' ]
  [ ! -e "${AGSBX_IP_POLICY_SYSCTL_FILE}" ]
  grep -Fxq 'SAVED_V6_ADDRS_ETH0' "${MOCK_STATE}/restored.v6_addr"
  grep -Fxq 'SAVED_V6_ROUTES_ETH0' "${MOCK_STATE}/restored.v6_route"
}

# --- Test 4: Standalone System Tuning (#31, D-2, D-9) + E2E Deploy/Uninstall & R3-02 Isolation ---

@test "S3.3 tuning & E2E: standalone 19-key sysctl + 2-key journald precheck, admin-edit preservation, clear-deploy keep vs del restore & R3-02" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  install_mock_iptables_pair
  install_mock_ufw
  install_mock_sysctl_and_net
  install_mock_service_and_cores "$$"
  PATH="${MOCK_BIN}:${PATH}"

  # 4A. App-only standalone `agsbx tune` works with ZERO meta/install.json!
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]
  # Verify external MaxRetentionSec is respected while SystemMaxUse is applied (#31 dual-key precheck)
  printf '[Journal]\nMaxRetentionSec=7day\n' > "${AGSBX_JOURNALD_CONF}"
  run agsbx_sys_tuning_cli 'apply' 'all'
  [ "$status" -eq 0 ]
  [ -f "${AGSBX_FILE_SYS_TUNING_STATE}" ]
  [ -f "${AGSBX_SYSCTL_NET_FILE}" ]
  [ -f "${AGSBX_JOURNALD_DROPIN_DIR}/99-agsbx-journal.conf" ]
  grep -Fxq 'SystemMaxUse=100M' "${AGSBX_JOURNALD_DROPIN_DIR}/99-agsbx-journal.conf"
  ! grep -q 'MaxRetentionSec=' "${AGSBX_JOURNALD_DROPIN_DIR}/99-agsbx-journal.conf"
  grep -Fxq 'systemd-journald' "${MOCK_STATE}/sys_reload.log"

  # Repeat apply must NOT overwrite initial orig.<k> (orig.net.core.somaxconn stays 4096, not 8192!)
  run agsbx_sys_tuning_cli 'apply' 'net'
  [ "$status" -eq 0 ]
  agsbx_kv_load "${AGSBX_FILE_SYS_TUNING_STATE}" CHK_TUNE 'sys_tuning' 1
  [ "$(agsbx_kv_get CHK_TUNE 'orig.net.core.somaxconn')" = '4096' ]
  [ "$(agsbx_kv_get CHK_TUNE 'applied.net.core.somaxconn')" = '8192' ]
  [ "$(agsbx_kv_get CHK_TUNE 'orig.net.ipv4.tcp_fin_timeout')" = '60' ]
  [ "$(agsbx_kv_get CHK_TUNE 'applied.net.ipv4.tcp_fin_timeout')" = '30' ]
  [ "$(agsbx_kv_get CHK_TUNE 'applied.net.ipv4.tcp_congestion_control')" = 'bbr' ]

  # 4B. E2E Deploy with shypt + shyjpt + ipv=4;6 + systune=net (installs hop NAT, @reboot cron, gai.conf, mport URI)
  printf '22443:%s\n' "$$" > "${MOCK_STATE}/sb_udp_ports"
  mkdir -p "${AGSBX_DIR_APP_RELEASES}/v2.0.0-261220-abcdef0"
  printf '# AIRGOSBX_KV_V1 schema=app_current version=1\nrelease_id=v2.0.0-261220-abcdef0\n' > "${AGSBX_FILE_APP_CURRENT}"
  printf '#!/usr/bin/env bash\n# Airgosbx dev2 — Fixed Stable Launcher\nexit 0\n' > "${AGSBX_LAUNCHER_PATH}"
  chmod 0755 "${AGSBX_LAUNCHER_PATH}"

  agsbx_opt_reset
  agsbx_opt_set shypt '22443'
  agsbx_opt_set shyjpt '30000-30010'
  agsbx_opt_set ipv '4;6'
  agsbx_opt_set systune 'net'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize 'install'
  run agsbx_engine_deploy_run 'install'
  [ "$status" -eq 0 ]

  [ -f "${AGSBX_FILE_INSTALL_JSON}" ]
  [ -f "${AGSBX_FILE_STATE_FIREWALL}" ]
  grep -q '&mport=30000-30010' "${AGSBX_DIR_EXPORT}/jh.txt"
  grep -Fxq -- '-A AGSBX_HY2 -p udp --dport 30000:30010 -j DNAT --to-destination :22443' "${MOCK_STATE}/v4.chain_AGSBX_HY2"
  grep -q 'id=hop_restore' "${MOCK_STATE}/crontab.txt"
  grep -Fxq 'precedence ::ffff:0:0/96 100' "${AGSBX_IP_POLICY_GAI_FILE}"

  # Simulate admin post-apply override on somaxconn -> status detects admin_modified & del restore MUST preserve it!
  sysctl -w 'net.core.somaxconn=32768'
  run agsbx_sys_tuning_cli 'status' 'all'
  [ "$status" -eq 0 ]
  [[ "$output" == *'admin_modified'* ]]
  [[ "$output" == *'applied_untouched'* ]]

  # 4C. R3-14: `rep` rejects ipv= restore (must use dedicated restore-ip), while `rep` without ipv preserves active 4;6
  agsbx_opt_reset
  agsbx_opt_set shypt '22443'
  agsbx_opt_set ipv ''
  agsbx_spec_normalize 'rep'
  run agsbx_engine_deploy_run 'rep'
  [ "$status" -eq 2 ]
  grep -Fxq 'precedence ::ffff:0:0/96 100' "${AGSBX_IP_POLICY_GAI_FILE}"

  agsbx_opt_reset
  agsbx_opt_set shypt '22443'
  agsbx_opt_set shyjpt '30000-30010'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize 'rep'
  run agsbx_engine_deploy_run 'rep'
  [ "$status" -eq 0 ]
  grep -Fxq 'precedence ::ffff:0:0/96 100' "${AGSBX_IP_POLICY_GAI_FILE}"
  grep -q '"strategy": "prefer_ipv4"' "${AGSBX_DIR_CONFIG}/sing-box.json"

  # 4D. R3-02 rollback isolation: failing rep with broken firewall rollback still restarts independent sing-box (exit 5)
  printf '22443:%s\n' "$$" > "${MOCK_STATE}/sb_udp_ports"
  # Allow the new range through cutover, then reject only the old range on rollback.
  printf '30000:30010\n' > "${MOCK_STATE}/v4.fail_dport"
  agsbx_opt_reset
  agsbx_opt_set shypt '22443'
  agsbx_opt_set shyjpt '32000-32010'
  agsbx_opt_set vlpt '16443'
  agsbx_opt_set showlinks 'n'
  # Leave xr_tcp_ports empty to trigger rollback at Stage 5.
  agsbx_spec_normalize 'rep'
  run agsbx_engine_deploy_run 'rep'
  [ "$status" -eq 5 ]
  [[ "$output" == *'stage5_health_verification_failed'* ]]
  [[ "$output" == *'step fw_hops (custom_hook) failed compensation'* ]]
  # Independent sing-box service was STILL restored & restarted despite firewall rollback error!
  [ "$(cat "${MOCK_STATE}/act.agsbx-singbox.service")" = 'active' ]
  # Resolve leftover tx cleanly after clearing fault
  rm -f -- "${MOCK_STATE}/v4.fail_dport"
  agsbx_lock_acquire exclusive
  run agsbx_tx_recover_all ''
  agsbx_lock_release
  [ "$status" -eq 0 ]
  grep -Fxq -- '-A AGSBX_HY2 -p udp --dport 30000:30010 -j DNAT --to-destination :22443' "${MOCK_STATE}/v4.chain_AGSBX_HY2"

  # 4E. Dual-scope uninstall (D-9): clear-deploy cleans hops + gai.conf + proxies while KEEPING state/sys-tuning/ & app/
  run agsbx_engine_uninstall_run 'clear-deploy'
  [ "$status" -eq 0 ]
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]
  [ ! -f "${MOCK_STATE}/v4.chain_AGSBX_HY2" ]
  [ ! -e "${AGSBX_FILE_STATE_FIREWALL}" ]
  [ ! -e "${AGSBX_DIR_IP_POLICY}" ]
  [ ! -e "${AGSBX_IP_POLICY_GAI_FILE}" ]
  [ -f "${AGSBX_FILE_SYS_TUNING_STATE}" ]
  [ -f "${AGSBX_FILE_APP_CURRENT}" ]
  [ -f "${AGSBX_LAUNCHER_PATH}" ]

  # 4F. Full `del` restores untouched sysctl (tcp_fin_timeout -> 60) while PRESERVING admin-modified somaxconn=32768,
  # removes journald drop-in & state/sys-tuning/, and removes app/ + launcher LAST!
  run agsbx_engine_uninstall_run 'full'
  [ "$status" -eq 0 ]
  [ "$(sysctl -n net.ipv4.tcp_fin_timeout)" = '60' ]
  [ "$(sysctl -n net.core.somaxconn)" = '32768' ]
  [ ! -e "${AGSBX_SYSCTL_NET_FILE}" ]
  [ ! -e "${AGSBX_JOURNALD_DROPIN_DIR}/99-agsbx-journal.conf" ]
  [ ! -e "${AGSBX_DIR_SYS_TUNING}" ]
  [ ! -e "${AGSBX_DIR_APP}" ]
  [ ! -e "${AGSBX_LAUNCHER_PATH}" ]
}

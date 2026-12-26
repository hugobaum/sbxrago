# Airgosbx dev2 — L2 IPv4/IPv6 Host Policy & Dedicated Restore Engine (P3/S3.3)
# Enforces:
# - #06: NetworkManager 7-property read-back, `nmcli device reapply`, live address/route verify,
#   and automatic rollback on partial failure.
# - #19: SSH session family guard before disabling IPv4 or IPv6.
# - Atomic `/etc/gai.conf` replacement preserving non-managed lines & file mode (glibc only).
# - IPv4-only sysctl + per-interface ifindex + `ip -6 address/route` snapshot & restore.
# - R3-14: Dedicated restore entrypoint `agsbx_engine_restore_ip` (`agsbx restore-ip` / bare `ipv=`);
#   `rep` without `ipv` preserves existing IP policy.
# - All files under `state/ip-policy/` strictly match managed_inventory.sh (`*.kv` / `*.bak`).

[ -n "${_AGSBX_MOD_SYS_IP_POLICY_LOADED:-}" ] && return 0
_AGSBX_MOD_SYS_IP_POLICY_LOADED=1

AGSBX_IP_POLICY_SYSCTL_FILE="${AGSBX_IP_POLICY_SYSCTL_FILE:-/etc/sysctl.d/99-agsbx-ip-policy.conf}"
AGSBX_IP_POLICY_GAI_FILE="${AGSBX_IP_POLICY_GAI_FILE:-/etc/gai.conf}"
AGSBX_IP_POLICY_ETC_NETPLAN="${AGSBX_IP_POLICY_ETC_NETPLAN:-/etc/netplan}"
AGSBX_IP_POLICY_ETC_INTERFACES="${AGSBX_IP_POLICY_ETC_INTERFACES:-/etc/network/interfaces}"
AGSBX_SYS_SYSFS_NET="${AGSBX_SYS_SYSFS_NET:-/sys/class/net}"
AGSBX_IP_POLICY_WAIT_ATTEMPTS="${AGSBX_IP_POLICY_WAIT_ATTEMPTS:-5}"
AGSBX_IP_POLICY_WAIT_INTERVAL="${AGSBX_IP_POLICY_WAIT_INTERVAL:-1}"

_AGSBX_IP_GAI_BEGIN='# BEGIN AIRGOSBX IP POLICY'
_AGSBX_IP_GAI_END='# END AIRGOSBX IP POLICY'
_AGSBX_IP_NM_DEVICE=''
_AGSBX_IP_NM_UUID=''

# --- 1. State Dir & Mode Helpers ---

_agsbx_ip_state_file()      { printf '%s/state.kv\n' "${AGSBX_DIR_IP_POLICY:?}"; }
_agsbx_ip_nm_file()         { printf '%s/nm-backup.kv\n' "${AGSBX_DIR_IP_POLICY:?}"; }
_agsbx_ip_sysctl_bak_file() { printf '%s/sysctl-backup.kv\n' "${AGSBX_DIR_IP_POLICY:?}"; }
_agsbx_ip_gai_bak_file()    { printf '%s/gai-backup.kv\n' "${AGSBX_DIR_IP_POLICY:?}"; }
_agsbx_ip_v6_addr_bak()     { printf '%s/ipv6-addr.bak\n' "${AGSBX_DIR_IP_POLICY:?}"; }
_agsbx_ip_v6_route_bak()    { printf '%s/ipv6-route.bak\n' "${AGSBX_DIR_IP_POLICY:?}"; }

_agsbx_ip_ensure_state_dir() {
  local d="${AGSBX_DIR_IP_POLICY:?}"
  local base="$d"
  if [ -n "${AGSBX_ROOT:-}" ] && { [ "$d" = "$AGSBX_ROOT" ] || agsbx_fs_is_strict_subpath "$AGSBX_ROOT" "$d"; }; then
    base="$AGSBX_ROOT"
  fi
  agsbx_fs_ensure_dir "$d" 0700 "$base"
}

# Tri-state active mode reader from state/ip-policy/state.kv:
#   0 = committed active mode printed (4 | 6 | 4;6 | 6;4)
#   1 = absent (no Airgosbx IP policy active)
#   2 = corrupt, symlink, or interrupted incomplete state
agsbx_ip_policy_read_active_mode() {
  local d="${AGSBX_DIR_IP_POLICY:-}"
  local sf mode st

  [ -n "$d" ] || return 2
  if [ ! -e "$d" ] && [ ! -L "$d" ]; then
    return 1
  fi
  if [ -L "$d" ] || [ ! -d "$d" ]; then
    return 2
  fi
  sf=$(_agsbx_ip_state_file)
  if [ ! -e "$sf" ] && [ ! -L "$sf" ]; then
    # Dir exists without state.kv -> check if empty
    if [ -z "$(ls -A -- "$d" 2>/dev/null)" ]; then
      return 1
    fi
    return 2
  fi
  if [ -L "$sf" ] || [ ! -f "$sf" ]; then
    return 2
  fi
  agsbx_kv_load "$sf" IPPOL_CUR 'ip_policy' 1 || return 2
  st=$(agsbx_kv_get IPPOL_CUR 'state' 2>/dev/null) || st=''
  mode=$(agsbx_kv_get IPPOL_CUR 'mode' 2>/dev/null) || mode=''
  if [ "$st" != 'committed' ]; then
    return 2
  fi
  case "$mode" in
    4|6|'4;6'|'6;4')
      printf '%s\n' "$mode"
      return 0
      ;;
    *)
      return 2
      ;;
  esac
}

# --- 2. Session Guard (#19) ---

_agsbx_ip_guard_session() {
  local disabled_family="${1:-}"
  local proc_root="${AGSBX_SYS_PROC_ROOT:-/proc}"
  local ssh_server='' ancestor_pid='' ancestor_name='' depth=0

  if [ -n "${SSH_CONNECTION:-}" ]; then
    ssh_server=$(printf '%s\n' "$SSH_CONNECTION" | LC_ALL=C awk '{ print $3; exit }')
    if [ "$disabled_family" = '4' ] && agsbx_valid_ipv4 "$ssh_server"; then
      agsbx_log_err "active SSH session uses IPv4 (${ssh_server}); reconnect over IPv6 before disabling IPv4 (#19)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    if [ "$disabled_family" = '6' ] && agsbx_valid_ipv6 "$ssh_server"; then
      agsbx_log_err "active SSH session uses IPv6 (${ssh_server}); reconnect over IPv4 before disabling IPv6 (#19)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    if ! agsbx_valid_ip "$ssh_server"; then
      agsbx_log_err "cannot confirm SSH session IP family from SSH_CONNECTION; aborting single-stack switch (#19)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    return 0
  fi

  ancestor_pid="${PPID:-0}"
  while [ "$depth" -lt 12 ]; do
    case "$ancestor_pid" in
      ''|*[!0-9]*|0|1) break ;;
    esac
    if [ -r "${proc_root}/${ancestor_pid}/comm" ]; then
      ancestor_name=$(cat -- "${proc_root}/${ancestor_pid}/comm" 2>/dev/null) || ancestor_name=''
      case "$ancestor_name" in
        sshd*)
          agsbx_log_err "detected sshd parent without SSH_CONNECTION; reconnect via target IP family or local console (#19)"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
          ;;
      esac
    fi
    if [ -r "${proc_root}/${ancestor_pid}/stat" ]; then
      ancestor_pid=$(LC_ALL=C awk '{
        s = $0
        sub(/^[^)]*\)[ \t]*/, "", s)
        split(s, f, /[ \t]+/)
        print f[2]
      }' "${proc_root}/${ancestor_pid}/stat" 2>/dev/null) || break
    else
      break
    fi
    depth=$(( depth + 1 ))
  done

  if [ ! -t 0 ] && [ ! -t 1 ] && [ ! -t 2 ]; then
    agsbx_log_err "single-stack switch without SSH_CONNECTION requires an interactive local/cloud console (#19)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# --- 3. Dual-Stack Precedence via Atomic /etc/gai.conf (4;6 and 6;4) ---

_agsbx_ip_gai_markers_valid() {
  local gai="${AGSBX_IP_POLICY_GAI_FILE:-/etc/gai.conf}"
  [ ! -L "$gai" ] || return 1
  if [ ! -e "$gai" ]; then
    return 0
  fi
  [ -f "$gai" ] && [ -r "$gai" ] || return 1
  AGSBX_B="$_AGSBX_IP_GAI_BEGIN" AGSBX_E="$_AGSBX_IP_GAI_END" LC_ALL=C awk '
    BEGIN { b = ENVIRON["AGSBX_B"]; e = ENVIRON["AGSBX_E"]; opened = 0; closed = 0; bad = 0; nb = 0; ne = 0 }
    $0 == b { if (opened || closed) bad = 1; opened = 1; nb++; next }
    $0 == e { if (!opened || closed) bad = 1; closed = 1; ne++; next }
    END {
      if (bad) exit 1
      if (nb == 0 && ne == 0) exit 0
      exit (nb == 1 && ne == 1 && opened && closed) ? 0 : 1
    }
  ' "$gai"
}

_agsbx_ip_gai_has_external_precedence() {
  local gai="${AGSBX_IP_POLICY_GAI_FILE:-/etc/gai.conf}"
  [ -f "$gai" ] || return 1
  AGSBX_B="$_AGSBX_IP_GAI_BEGIN" AGSBX_E="$_AGSBX_IP_GAI_END" LC_ALL=C awk '
    BEGIN { b = ENVIRON["AGSBX_B"]; e = ENVIRON["AGSBX_E"]; managed = 0; found = 0 }
    $0 == b { managed = 1; next }
    $0 == e { managed = 0; next }
    !managed {
      line = $0
      sub(/^[ \t]*/, "", line)
      if (line !~ /^#/ && line ~ /^precedence[ \t]+/) found = 1
    }
    END { exit found ? 0 : 1 }
  ' "$gai"
}

_agsbx_ip_gai_strip_file() {
  local src="${1:-}"
  local dst="${2:-}"
  AGSBX_B="$_AGSBX_IP_GAI_BEGIN" AGSBX_E="$_AGSBX_IP_GAI_END" LC_ALL=C awk '
    BEGIN { b = ENVIRON["AGSBX_B"]; e = ENVIRON["AGSBX_E"]; managed = 0 }
    $0 == b { managed = 1; next }
    $0 == e { managed = 0; next }
    !managed { print }
  ' "$src" > "$dst"
}

_agsbx_ip_preflight_gai() {
  local gai="${AGSBX_IP_POLICY_GAI_FILE:-/etc/gai.conf}"
  local bak_f libc_ver='' has_begin=0

  libc_ver=$(getconf GNU_LIBC_VERSION 2>/dev/null) || libc_ver=''
  case "$libc_ver" in
    glibc\ *) ;;
    *)
      agsbx_log_err "dual-stack gai.conf precedence requires glibc (getconf GNU_LIBC_VERSION=${libc_ver:-none})"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      ;;
  esac

  if ! _agsbx_ip_gai_markers_valid; then
    agsbx_log_err "${gai} is a symlink, unreadable, or has corrupted Airgosbx markers"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if _agsbx_ip_gai_has_external_precedence; then
    agsbx_log_err "${gai} already contains external administrator precedence rules; refusing to override"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ -f "$gai" ]; then
    bak_f=$(_agsbx_ip_gai_bak_file)
    if AGSBX_B="$_AGSBX_IP_GAI_BEGIN" LC_ALL=C awk 'BEGIN{b=ENVIRON["AGSBX_B"]} $0==b{f=1} END{exit f?0:1}' "$gai"; then
      has_begin=1
    fi
    if [ "$has_begin" -eq 1 ] && [ ! -f "$bak_f" ]; then
      agsbx_log_err "${gai} contains Airgosbx markers without matching backup state; refusing takeover"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi
  return 0
}

_agsbx_ip_apply_gai() {
  local mode="${1:-}"
  local gai="${AGSBX_IP_POLICY_GAI_FILE:-/etc/gai.conf}"
  local bak_f mapped_prec='100' created='no' gai_mode='0644' st='' perm=''
  local stripped_tmp='' cand_tmp='' verify_tmp=''

  case "$mode" in
    '4;6') mapped_prec='100' ;;
    '6;4') mapped_prec='10' ;;
    *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac

  _agsbx_ip_preflight_gai || return $?
  _agsbx_ip_ensure_state_dir || return 1
  bak_f=$(_agsbx_ip_gai_bak_file)

  if [ -f "$gai" ]; then
    st=$(agsbx_fs_stat_uid_mode "$gai" 2>/dev/null) || st=''
    perm="${st##* }"
    case "$perm" in
      [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) gai_mode="$perm" ;;
    esac
  else
    created='yes'
  fi

  stripped_tmp=$(mktemp "${AGSBX_DIR_IP_POLICY}/.gai-strip.XXXXXX") || return 1
  cand_tmp=$(mktemp "${AGSBX_DIR_IP_POLICY}/.gai-cand.XXXXXX") || { rm -f -- "$stripped_tmp"; return 1; }
  verify_tmp=$(mktemp "${AGSBX_DIR_IP_POLICY}/.gai-ver.XXXXXX") || { rm -f -- "$stripped_tmp" "$cand_tmp"; return 1; }

  if [ -f "$gai" ]; then
    if ! _agsbx_ip_gai_strip_file "$gai" "$stripped_tmp"; then
      rm -f -- "$stripped_tmp" "$cand_tmp" "$verify_tmp"
      return 1
    fi
  else
    : > "$stripped_tmp" || { rm -f -- "$stripped_tmp" "$cand_tmp" "$verify_tmp"; return 1; }
  fi

  if ! {
    cat -- "$stripped_tmp"
    printf '%s\n' "$_AGSBX_IP_GAI_BEGIN"
    printf 'precedence ::1/128 50\n'
    printf 'precedence ::/0 40\n'
    printf 'precedence 2002::/16 30\n'
    printf 'precedence ::/96 20\n'
    printf 'precedence ::ffff:0:0/96 %s\n' "$mapped_prec"
    printf '%s\n' "$_AGSBX_IP_GAI_END"
  } > "$cand_tmp"; then
    rm -f -- "$stripped_tmp" "$cand_tmp" "$verify_tmp"
    return 1
  fi

  if ! _agsbx_ip_gai_strip_file "$cand_tmp" "$verify_tmp" || ! cmp -s -- "$stripped_tmp" "$verify_tmp"; then
    rm -f -- "$stripped_tmp" "$cand_tmp" "$verify_tmp"
    agsbx_log_err "candidate ${gai} failed non-managed content parity check; original preserved"
    return 1
  fi

  if [ ! -f "$bak_f" ]; then
    agsbx_kv_clear IPPOL_GAI_BAK \
      && agsbx_kv_set IPPOL_GAI_BAK 'created' "$created" \
      && agsbx_kv_set IPPOL_GAI_BAK 'touched' 'yes' \
      && agsbx_kv_write "$bak_f" IPPOL_GAI_BAK 'ip_policy_gai' 1 0600 || {
        rm -f -- "$stripped_tmp" "$cand_tmp" "$verify_tmp"
        return 1
      }
  fi

  if ! agsbx_fs_atomic_write_file "$gai" "$gai_mode" < "$cand_tmp"; then
    rm -f -- "$stripped_tmp" "$cand_tmp" "$verify_tmp"
    return 1
  fi
  rm -f -- "$stripped_tmp" "$cand_tmp" "$verify_tmp"
  return 0
}

_agsbx_ip_restore_gai() {
  local gai="${AGSBX_IP_POLICY_GAI_FILE:-/etc/gai.conf}"
  local bak_f created='' touched='' gai_mode='0644' st='' perm='' stripped_tmp=''

  bak_f=$(_agsbx_ip_gai_bak_file)
  if [ ! -e "$bak_f" ] && [ ! -L "$bak_f" ]; then
    return 0
  fi
  agsbx_kv_load "$bak_f" IPPOL_GAI_R 'ip_policy_gai' 1 || return 1
  touched=$(agsbx_kv_get IPPOL_GAI_R 'touched' 2>/dev/null) || touched=''
  created=$(agsbx_kv_get IPPOL_GAI_R 'created' 2>/dev/null) || created=''
  [ "$touched" = 'yes' ] || return 1
  case "$created" in yes|no) ;; *) return 1 ;; esac

  if ! _agsbx_ip_gai_markers_valid; then
    agsbx_log_err "managed ${gai} markers corrupted; refusing automatic rewrite"
    return 1
  fi
  if [ ! -f "$gai" ]; then
    agsbx_fs_safe_remove_file "$bak_f" || return 1
    return 0
  fi

  st=$(agsbx_fs_stat_uid_mode "$gai" 2>/dev/null) || st=''
  perm="${st##* }"
  case "$perm" in
    [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) gai_mode="$perm" ;;
  esac

  stripped_tmp=$(mktemp "${AGSBX_DIR_IP_POLICY}/.gai-rest.XXXXXX") || return 1
  if ! _agsbx_ip_gai_strip_file "$gai" "$stripped_tmp"; then
    rm -f -- "$stripped_tmp"
    return 1
  fi
  if AGSBX_B="$_AGSBX_IP_GAI_BEGIN" AGSBX_E="$_AGSBX_IP_GAI_END" LC_ALL=C awk '
    BEGIN { b = ENVIRON["AGSBX_B"]; e = ENVIRON["AGSBX_E"]; bad = 0 }
    $0 == b || $0 == e { bad = 1 }
    END { exit bad ? 0 : 1 }
  ' "$stripped_tmp"; then
    rm -f -- "$stripped_tmp"
    agsbx_log_err "restored ${gai} still contains managed markers; original preserved"
    return 1
  fi

  if [ "$created" = 'yes' ] && ! LC_ALL=C awk '/[^ \t\r\n]/ { found=1; exit } END { exit found ? 0 : 1 }' "$stripped_tmp"; then
    rm -f -- "$stripped_tmp"
    agsbx_fs_safe_remove_file "$gai" || return 1
  else
    if ! agsbx_fs_atomic_write_file "$gai" "$gai_mode" < "$stripped_tmp"; then
      rm -f -- "$stripped_tmp"
      return 1
    fi
    rm -f -- "$stripped_tmp"
  fi

  agsbx_fs_safe_remove_file "$bak_f" || return 1
  return 0
}

# --- 4. IPv4-Only Sysctl + Per-Interface & Netlink Snapshot/Restore (ipv=4) ---

_agsbx_ip_sysctl_owned() {
  local f="${AGSBX_IP_POLICY_SYSCTL_FILE:-/etc/sysctl.d/99-agsbx-ip-policy.conf}"
  [ -f "$f" ] && [ ! -L "$f" ] && LC_ALL=C awk '
    NR == 1 { ok = ($0 == "# Airgosbx managed IP policy") }
    NR == 2 { ok = ok && ($0 == "net.ipv6.conf.all.disable_ipv6 = 1") }
    NR == 3 { ok = ok && ($0 == "net.ipv6.conf.default.disable_ipv6 = 1") }
    NR == 4 { ok = ok && ($0 == "net.ipv6.conf.lo.disable_ipv6 = 1") }
    NR == 5 { ok = ok && ($0 == "# End Airgosbx managed IP policy") }
    END { exit (ok && NR == 5) ? 0 : 1 }
  ' "$f"
}

_agsbx_ip_preflight_v4_only() {
  local f="${AGSBX_IP_POLICY_SYSCTL_FILE:-/etc/sysctl.d/99-agsbx-ip-policy.conf}"
  local bak_f

  _agsbx_ip_guard_session '6' || return $?
  if ! command -v sysctl >/dev/null 2>&1 || ! command -v ip >/dev/null 2>&1; then
    agsbx_log_err "ipv=4 requires sysctl and ip commands (D-3)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  bak_f=$(_agsbx_ip_sysctl_bak_file)
  if [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$bak_f" ]; }; then
    agsbx_log_err "${f} already exists without matching Airgosbx snapshot; refusing takeover"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ -e "$f" ] && ! _agsbx_ip_sysctl_owned; then
    agsbx_log_err "${f} is not owned by Airgosbx; refusing overwrite"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

_agsbx_ip_save_sysctl() {
  local bak_f addr_f route_f proc_root="${AGSBX_SYS_PROC_ROOT:-/proc}" sys_net="${AGSBX_SYS_SYSFS_NET:-/sys/class/net}"
  local v_all='' v_def='' v_lo='' tbl iface val idx records='' rec_b64=''

  bak_f=$(_agsbx_ip_sysctl_bak_file)
  addr_f=$(_agsbx_ip_v6_addr_bak)
  route_f=$(_agsbx_ip_v6_route_bak)
  if [ -f "$bak_f" ] && [ -f "$addr_f" ] && [ -f "$route_f" ]; then
    return 0
  fi

  v_all=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null) || return 1
  v_def=$(sysctl -n net.ipv6.conf.default.disable_ipv6 2>/dev/null) || return 1
  v_lo=$(sysctl -n net.ipv6.conf.lo.disable_ipv6 2>/dev/null) || return 1
  case "${v_all}:${v_def}:${v_lo}" in
    [01]:[01]:[01]) ;;
    *) return 1 ;;
  esac

  for tbl in "${proc_root}"/sys/net/ipv6/conf/*/disable_ipv6; do
    [ -r "$tbl" ] || continue
    iface="${tbl%/disable_ipv6}"
    iface="${iface##*/}"
    case "$iface" in
      all|default) continue ;;
      *[!A-Za-z0-9_.:-]*) return 1 ;;
    esac
    val=$(cat -- "$tbl" 2>/dev/null) || return 1
    idx=$(cat -- "${sys_net}/${iface}/ifindex" 2>/dev/null) || return 1
    case "${val}:${idx}" in
      [01]:[0-9]*) ;;
      *) return 1 ;;
    esac
    records="${records}${iface} ${idx} ${val}
"
  done
  [ -n "$records" ] || return 1

  ip -6 address save > "$addr_f" && chmod 0600 -- "$addr_f" || return 1
  ip -6 route save table all > "$route_f" && chmod 0600 -- "$route_f" || return 1
  rec_b64=$(agsbx_enc_b64_str "$records") || return 1

  agsbx_kv_clear IPPOL_SYS_BAK \
    && agsbx_kv_set IPPOL_SYS_BAK 'all' "$v_all" \
    && agsbx_kv_set IPPOL_SYS_BAK 'default' "$v_def" \
    && agsbx_kv_set IPPOL_SYS_BAK 'ifaces_b64' "$rec_b64" \
    && agsbx_kv_set IPPOL_SYS_BAK 'lo' "$v_lo" \
    && agsbx_kv_set IPPOL_SYS_BAK 'saved' 'yes' \
    && agsbx_kv_write "$bak_f" IPPOL_SYS_BAK 'ip_policy_sysctl' 1 0600
}

_agsbx_ip_restore_netlink() {
  local dump_file="${1:-}"
  shift || return 1
  local err_out='' filtered=''

  if ! err_out=$(LC_ALL=C "$@" < "$dump_file" 2>&1); then
    filtered=$(printf '%s\n' "$err_out" | LC_ALL=C awk '!/^[ \t]*$/ && !/already assigned/ && !/File exists/')
    if [ -n "$filtered" ]; then
      agsbx_log_err "netlink restore failed: ${filtered}"
    elif [ -n "$err_out" ]; then
      agsbx_log_err "netlink restore failed: ${err_out}"
    fi
    return 1
  fi
  return 0
}

_agsbx_ip_restore_sysctl() {
  local f="${AGSBX_IP_POLICY_SYSCTL_FILE:-/etc/sysctl.d/99-agsbx-ip-policy.conf}"
  local proc_root="${AGSBX_SYS_PROC_ROOT:-/proc}"
  local sys_net="${AGSBX_SYS_SYSFS_NET:-/sys/class/net}"
  local bak_f addr_f route_f saved v_all v_def rec_b64 records iface idx val cur_idx

  bak_f=$(_agsbx_ip_sysctl_bak_file)
  addr_f=$(_agsbx_ip_v6_addr_bak)
  route_f=$(_agsbx_ip_v6_route_bak)
  if [ ! -e "$bak_f" ] && [ ! -L "$bak_f" ]; then
    return 0
  fi
  agsbx_kv_load "$bak_f" IPPOL_SYS_R 'ip_policy_sysctl' 1 || return 1
  saved=$(agsbx_kv_get IPPOL_SYS_R 'saved' 2>/dev/null) || saved=''
  [ "$saved" = 'yes' ] || return 1
  if [ ! -f "$addr_f" ] || [ ! -f "$route_f" ]; then
    agsbx_log_err "IPv6 snapshot missing address/route dumps; preserving backup for manual review"
    return 1
  fi
  v_all=$(agsbx_kv_get IPPOL_SYS_R 'all') || return 1
  v_def=$(agsbx_kv_get IPPOL_SYS_R 'default') || return 1
  rec_b64=$(agsbx_kv_get IPPOL_SYS_R 'ifaces_b64') || return 1
  records=$(printf '%s' "$rec_b64" | agsbx_dec_b64_raw) || return 1

  if [ -e "$f" ] || [ -L "$f" ]; then
    if ! _agsbx_ip_sysctl_owned; then
      agsbx_log_err "${f} was modified externally; refusing overwrite"
      return 1
    fi
  fi

  # Pre-verify every interface ifindex matches before mutating kernel sysctl
  while IFS=' ' read -r iface idx val; do
    [ -n "$iface" ] || continue
    case "$iface" in *[!A-Za-z0-9_.:-]*) return 1 ;; esac
    case "$val" in 0|1) ;; *) return 1 ;; esac
    cur_idx=$(cat -- "${sys_net}/${iface}/ifindex" 2>/dev/null) || return 1
    if [ "$idx" != "$cur_idx" ]; then
      agsbx_log_err "interface ${iface} ifindex changed (${idx} -> ${cur_idx}); preserving IPv6 backup"
      return 1
    fi
  done <<EOF_IP_IF_CHK
$records
EOF_IP_IF_CHK

  sysctl -w "net.ipv6.conf.all.disable_ipv6=${v_all}" >/dev/null 2>&1 \
    && sysctl -w "net.ipv6.conf.default.disable_ipv6=${v_def}" >/dev/null 2>&1 || return 1

  while IFS=' ' read -r iface idx val; do
    [ -n "$iface" ] || continue
    printf '%s\n' "$val" > "${proc_root}/sys/net/ipv6/conf/${iface}/disable_ipv6" || return 1
  done <<EOF_IP_IF_SET
$records
EOF_IP_IF_SET

  _agsbx_ip_restore_netlink "$addr_f" ip -6 address restore || return 1
  _agsbx_ip_restore_netlink "$route_f" ip -6 route restore || return 1

  if [ -e "$f" ]; then
    agsbx_fs_safe_remove_file "$f" || return 1
  fi
  agsbx_fs_safe_remove_file "$bak_f" || return 1
  agsbx_fs_safe_remove_file "$addr_f" || return 1
  agsbx_fs_safe_remove_file "$route_f" || return 1
  return 0
}

_agsbx_ip_apply_v4_only() {
  local f="${AGSBX_IP_POLICY_SYSCTL_FILE:-/etc/sysctl.d/99-agsbx-ip-policy.conf}"
  local parent=''

  _agsbx_ip_preflight_v4_only || return $?
  _agsbx_ip_ensure_state_dir || return 1
  _agsbx_ip_save_sysctl || return 1

  parent="${f%/*}"
  agsbx_fs_ensure_dir "$parent" 0755 "$parent" || return 1

  if ! {
    printf '# Airgosbx managed IP policy\n'
    printf 'net.ipv6.conf.all.disable_ipv6 = 1\n'
    printf 'net.ipv6.conf.default.disable_ipv6 = 1\n'
    printf 'net.ipv6.conf.lo.disable_ipv6 = 1\n'
    printf '# End Airgosbx managed IP policy\n'
  } | agsbx_fs_atomic_write_file "$f" 0600; then
    _agsbx_ip_restore_sysctl >/dev/null 2>&1 || true
    return 1
  fi

  if ! sysctl -p "$f" >/dev/null 2>&1 \
    || [ "$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)" != '1' ] \
    || [ "$(sysctl -n net.ipv6.conf.default.disable_ipv6 2>/dev/null)" != '1' ] \
    || [ "$(sysctl -n net.ipv6.conf.lo.disable_ipv6 2>/dev/null)" != '1' ]; then
    agsbx_log_err "failed verifying IPv4-only sysctl state; rolling back IPv6 settings"
    _agsbx_ip_restore_sysctl >/dev/null 2>&1 || true
    return 1
  fi
  return 0
}

# --- 5. IPv6-Only via NetworkManager Read-Back, Reapply & Automatic Rollback (#06) ---

_agsbx_ip_nm_prop_value() {
  local uuid="${1:-}"
  local prop="${2:-}"
  local raw='' sep=''

  raw=$(LC_ALL=C nmcli -e no -g "$prop" connection show "$uuid" 2>/dev/null) || return 1
  case "$prop" in
    ipv4.addresses|ipv4.routes) sep=',' ;;
    ipv4.dns)                   sep=' ' ;;
    *)
      printf '%s\n' "$raw" | LC_ALL=C awk 'NR == 1 { print; exit }'
      return 0
      ;;
  esac
  printf '%s\n' "$raw" | AGSBX_SEP="$sep" LC_ALL=C awk '
    BEGIN { sep = ENVIRON["AGSBX_SEP"]; out = "" }
    {
      if ($0 == "") next
      out = (out == "") ? $0 : (out sep $0)
    }
    END { print out }
  '
}

_agsbx_ip_find_nm_uplink() {
  local netplan_dir="${AGSBX_IP_POLICY_ETC_NETPLAN:-/etc/netplan}"
  local ifaces_file="${AGSBX_IP_POLICY_ETC_INTERFACES:-/etc/network/interfaces}"
  local devices='' count=0 dev='' conn='' uuid='' nd_rc=0
  local re_uuid='^[0-9A-Fa-f-]{32,36}$'

  _AGSBX_IP_NM_DEVICE=''
  _AGSBX_IP_NM_UUID=''

  if ! command -v nmcli >/dev/null 2>&1 || ! command -v ip >/dev/null 2>&1; then
    agsbx_log_err "switching dual-stack host to IPv6-only requires NetworkManager (nmcli) and ip (D-3)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  if [ -d "$netplan_dir" ]; then
    local np_f
    for np_f in "${netplan_dir}"/*.yaml "${netplan_dir}"/*.yml; do
      if [ -f "$np_f" ]; then
        agsbx_log_err "Netplan detected (${np_f}); Airgosbx refuses to rewrite cloud-init/netplan configs"
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      fi
    done
  fi
  agsbx_svc_system_unit_is_active 'systemd-networkd' || nd_rc=$?
  if [ "$nd_rc" -eq 0 ]; then
    agsbx_log_err "active systemd-networkd detected; refusing NM IPv6-only takeover"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  if [ -f "$ifaces_file" ] && LC_ALL=C awk '
    !/^[ \t]*(#|$)/ && /iface[ \t]+/ && $0 !~ /iface[ \t]+lo([ \t]|$)/ { found = 1 }
    END { exit found ? 0 : 1 }
  ' "$ifaces_file"; then
    agsbx_log_err "ifupdown uplink detected in ${ifaces_file}; refusing NM IPv6-only takeover"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  devices=$(
    {
      ip -4 route show default 2>/dev/null || true
      ip -6 route show default 2>/dev/null || true
    } | LC_ALL=C awk '{
      for (i = 1; i < NF; i++) if ($i == "dev" && (i + 1) <= NF) print $(i + 1)
    }' | LC_ALL=C sort -u
  )
  count=$(printf '%s\n' "$devices" | LC_ALL=C awk 'NF > 0 { n++ } END { print n + 0 }')
  if [ "$count" -ne 1 ]; then
    agsbx_log_err "IPv6-only requires a single unique active default uplink (detected: ${count})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  dev=$(printf '%s\n' "$devices" | LC_ALL=C awk 'NF > 0 { print; exit }')
  case "$dev" in
    ''|*[!A-Za-z0-9_.:@-]*|lo|wg*|warp*|tun*|tap*|tailscale*|docker*|br-*|veth*|virbr*|zt*)
      agsbx_log_err "unsupported default uplink device for NM policy: ${dev}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
  esac

  uuid=$(LC_ALL=C nmcli -e no -g GENERAL.CON-UUID device show "$dev" 2>/dev/null | LC_ALL=C awk 'NR == 1 { print; exit }') || uuid=''
  if ! [[ "$uuid" =~ $re_uuid ]]; then
    conn=$(LC_ALL=C nmcli -e no -g GENERAL.CONNECTION device show "$dev" 2>/dev/null | LC_ALL=C awk 'NR == 1 { print; exit }') || conn=''
    if [ -z "$conn" ] || [ "$conn" = '--' ]; then
      agsbx_log_err "default uplink ${dev} is not managed by an active NetworkManager connection"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    uuid=$(LC_ALL=C nmcli -e no -g connection.uuid connection show "$conn" 2>/dev/null | LC_ALL=C awk 'NR == 1 { print; exit }') || uuid=''
  fi
  if ! [[ "$uuid" =~ $re_uuid ]]; then
    agsbx_log_err "unable to resolve NetworkManager connection UUID for ${dev}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  _AGSBX_IP_NM_DEVICE="$dev"
  _AGSBX_IP_NM_UUID="$uuid"
  return 0
}

_agsbx_ip_nm_prop_kv_key() {
  case "${1:-}" in
    ipv4.method)     printf 'ipv4.method_b64\n' ;;
    ipv4.addresses)  printf 'ipv4.addresses_b64\n' ;;
    ipv4.gateway)    printf 'ipv4.gateway_b64\n' ;;
    ipv4.routes)     printf 'ipv4.routes_b64\n' ;;
    ipv4.dns)        printf 'ipv4.dns_b64\n' ;;
    ipv4.link-local) printf 'ipv4.link_local_b64\n' ;;
    ipv4.may-fail)   printf 'ipv4.may_fail_b64\n' ;;
    *) return 1 ;;
  esac
}

_agsbx_ip_save_nm() {
  local uuid="${1:-}"
  local dev="${2:-}"
  local bak_f prop k val enc saved_uuid saved_dev

  bak_f=$(_agsbx_ip_nm_file)
  if [ -f "$bak_f" ]; then
    agsbx_kv_load "$bak_f" IPPOL_NM_EX 'ip_policy_nm' 1 || return 1
    saved_uuid=$(agsbx_kv_get IPPOL_NM_EX 'uuid' 2>/dev/null) || return 1
    saved_dev=$(agsbx_kv_get IPPOL_NM_EX 'device' 2>/dev/null) || return 1
    if [ "$saved_uuid" != "$uuid" ] || [ "$saved_dev" != "$dev" ]; then
      agsbx_log_err "default NM uplink changed (${saved_dev}/${saved_uuid} -> ${dev}/${uuid}); refusing overwrite"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    return 0
  fi

  agsbx_kv_clear IPPOL_NM_BAK || return 1
  agsbx_kv_set IPPOL_NM_BAK 'device' "$dev" || return 1
  agsbx_kv_set IPPOL_NM_BAK 'saved' 'yes' || return 1
  agsbx_kv_set IPPOL_NM_BAK 'uuid' "$uuid" || return 1

  for prop in ipv4.method ipv4.addresses ipv4.gateway ipv4.routes ipv4.dns ipv4.link-local ipv4.may-fail; do
    val=$(_agsbx_ip_nm_prop_value "$uuid" "$prop") || {
      agsbx_log_err "failed reading NM property ${prop} for ${uuid}"
      return 1
    }
    k=$(_agsbx_ip_nm_prop_kv_key "$prop") || return 1
    enc=$(agsbx_enc_b64_str "$val") || return 1
    agsbx_kv_set IPPOL_NM_BAK "$k" "$enc" || return 1
  done

  agsbx_kv_write "$bak_f" IPPOL_NM_BAK 'ip_policy_nm' 1 0600
}

_agsbx_ip_wait_nm_v4_state() {
  local dev="${1:-}"
  local expected="${2:-}"
  local attempts="${3:-${AGSBX_IP_POLICY_WAIT_ATTEMPTS:-5}}"
  local interval="${AGSBX_IP_POLICY_WAIT_INTERVAL:-1}"
  local attempt=1 has_v4_addr has_v4_rt has_v6_addr has_v6_rt max_wait=0
  case "${attempts}:${interval}" in
    *[!0-9:]*) max_wait=0 ;;
    *) max_wait=$(( attempts * interval )) ;;
  esac

  agsbx_ui_wait_start "正在等待網卡 ${dev} 套用網路狀態（完成立即退出）" "$max_wait"
  while [ "$attempt" -le "$attempts" ]; do
    has_v4_addr='no'; has_v4_rt='no'; has_v6_addr='no'; has_v6_rt='no'
    if ip -4 -o address show dev "$dev" scope global 2>/dev/null \
      | LC_ALL=C awk '!/ tentative/ && !/ dadfailed/ && NF > 0 { f=1 } END { exit f ? 0 : 1 }'; then
      has_v4_addr='yes'
    fi
    if ip -4 route show default 2>/dev/null \
      | AGSBX_DEV="$dev" LC_ALL=C awk 'BEGIN{d=ENVIRON["AGSBX_DEV"]} {for(i=1;i<NF;i++) if($i=="dev" && $(i+1)==d) f=1} END{exit f?0:1}'; then
      has_v4_rt='yes'
    fi
    if ip -6 -o address show dev "$dev" scope global 2>/dev/null \
      | LC_ALL=C awk '!/ tentative/ && !/ dadfailed/ && NF > 0 { f=1 } END { exit f ? 0 : 1 }'; then
      has_v6_addr='yes'
    fi
    if ip -6 route show default 2>/dev/null \
      | AGSBX_DEV="$dev" LC_ALL=C awk 'BEGIN{d=ENVIRON["AGSBX_DEV"]} {for(i=1;i<NF;i++) if($i=="dev" && $(i+1)==d) f=1} END{exit f?0:1}'; then
      has_v6_rt='yes'
    fi

    case "$expected" in
      disabled)
        if [ "$has_v4_addr" = 'no' ] && [ "$has_v4_rt" = 'no' ] \
          && [ "$has_v6_addr" = 'yes' ] && [ "$has_v6_rt" = 'yes' ]; then
          agsbx_ui_wait_end ok "網卡 ${dev} 已切換至純 IPv6 狀態"
          return 0
        fi
        ;;
      enabled)
        if [ "$has_v4_addr" = 'yes' ] && [ "$has_v4_rt" = 'yes' ]; then
          agsbx_ui_wait_end ok "網卡 ${dev} 已恢復 IPv4 位址與預設路由"
          return 0
        fi
        ;;
      *)
        agsbx_ui_wait_end clear
        return 1
        ;;
    esac

    if [ "$attempt" -lt "$attempts" ] && [ "$interval" -gt 0 ] 2>/dev/null; then
      agsbx_ui_wait_tick "$max_wait"
      sleep "$interval" 2>/dev/null || true
    fi
    attempt=$(( attempt + 1 ))
  done
  agsbx_ui_wait_end fail "等待網卡 ${dev} 狀態變更逾時"
  return 1
}

# Restore original NM 7 properties + reapply + live verification (#06)
_agsbx_ip_restore_nm() {
  local bak_f uuid dev prop k enc val saved_method='' cur_method=''
  local re_uuid='^[0-9A-Fa-f-]{32,36}$'
  local mod_args=()

  bak_f=$(_agsbx_ip_nm_file)
  if [ ! -e "$bak_f" ] && [ ! -L "$bak_f" ]; then
    return 0
  fi
  agsbx_kv_load "$bak_f" IPPOL_NM_R 'ip_policy_nm' 1 || return 1
  if [ "$(agsbx_kv_get IPPOL_NM_R 'saved' 2>/dev/null)" != 'yes' ]; then
    return 1
  fi
  command -v nmcli >/dev/null 2>&1 || {
    agsbx_log_err "cannot restore original IPv4 uplink: nmcli missing"
    return 1
  }
  uuid=$(agsbx_kv_get IPPOL_NM_R 'uuid') || return 1
  dev=$(agsbx_kv_get IPPOL_NM_R 'device') || return 1
  [[ "$uuid" =~ $re_uuid ]] || return 1
  case "$dev" in ''|*[!A-Za-z0-9_.:@-]*) return 1 ;; esac

  if ! nmcli -g connection.uuid connection show "$uuid" >/dev/null 2>&1; then
    agsbx_log_err "original NetworkManager connection ${uuid} no longer exists"
    return 1
  fi

  mod_args=(nmcli connection modify "$uuid")
  for prop in ipv4.method ipv4.addresses ipv4.gateway ipv4.routes ipv4.dns ipv4.link-local ipv4.may-fail; do
    k=$(_agsbx_ip_nm_prop_kv_key "$prop") || return 1
    enc=$(agsbx_kv_get IPPOL_NM_R "$k") || return 1
    val=$(printf '%s' "$enc" | agsbx_dec_b64_raw) || return 1
    [ "$prop" = 'ipv4.method' ] && saved_method="$val"
    mod_args+=( "$prop" "$val" )
  done

  "${mod_args[@]}" >/dev/null 2>&1 || return 1
  cur_method=$(_agsbx_ip_nm_prop_value "$uuid" 'ipv4.method' 2>/dev/null) || return 1
  if [ "$cur_method" != "$saved_method" ]; then
    agsbx_log_err "NM read-back mismatch after restore (expected ipv4.method=${saved_method}, got=${cur_method})"
    return 1
  fi
  nmcli device reapply "$dev" >/dev/null 2>&1 || return 1

  case "$saved_method" in
    auto|manual)
      _agsbx_ip_wait_nm_v4_state "$dev" 'enabled' "${AGSBX_IP_POLICY_WAIT_ATTEMPTS:-5}" || return 1
      ;;
    disabled)
      _agsbx_ip_wait_nm_v4_state "$dev" 'disabled' "${AGSBX_IP_POLICY_WAIT_ATTEMPTS:-5}" || return 1
      ;;
  esac

  agsbx_fs_safe_remove_file "$bak_f" || return 1
  return 0
}

_agsbx_ip_apply_v6_only_nm() {
  local uuid dev cur_method=''

  _agsbx_ip_guard_session '4' || return $?
  _agsbx_ip_find_nm_uplink || return $?
  _agsbx_ip_ensure_state_dir || return 1
  uuid="$_AGSBX_IP_NM_UUID"
  dev="$_AGSBX_IP_NM_DEVICE"

  _agsbx_ip_save_nm "$uuid" "$dev" || return $?

  if ! nmcli connection modify "$uuid" \
      ipv4.method disabled ipv4.addresses '' ipv4.gateway '' ipv4.routes '' ipv4.dns '' \
      ipv4.link-local disabled ipv4.may-fail yes >/dev/null 2>&1; then
    agsbx_log_err "nmcli connection modify failed; restoring original NM settings (#06)"
    _agsbx_ip_restore_nm || agsbx_log_err "critical: NM auto-rollback failed; recover via console"
    return 1
  fi

  cur_method=$(_agsbx_ip_nm_prop_value "$uuid" 'ipv4.method' 2>/dev/null) || cur_method=''
  if [ "$cur_method" != 'disabled' ] \
    || ! nmcli device reapply "$dev" >/dev/null 2>&1 \
    || ! _agsbx_ip_wait_nm_v4_state "$dev" 'disabled' "${AGSBX_IP_POLICY_WAIT_ATTEMPTS:-5}"; then
    agsbx_log_err "NM reapply or IPv4-disable verification failed; rolling back to original NM uplink (#06)"
    _agsbx_ip_restore_nm || agsbx_log_err "critical: NM auto-rollback failed; recover via console"
    return 1
  fi
  return 0
}

# --- 6. Public L2 Policy API (Preflight, Apply, Restore, Transaction Snapshots) ---

agsbx_ip_policy_preflight() {
  local mode="${1:-}"
  case "$mode" in
    4)         _agsbx_ip_preflight_v4_only ;;
    6)         _agsbx_ip_guard_session '4' && _agsbx_ip_find_nm_uplink ;;
    '4;6'|'6;4') _agsbx_ip_preflight_gai ;;
    *)
      agsbx_log_err "invalid IP policy mode: ${mode}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

# Restore ALL host IP policy changes (NM + sysctl/IPv6 + gai.conf) and clean state/ip-policy/
agsbx_ip_policy_restore_all() {
  local d="${AGSBX_DIR_IP_POLICY:-}"
  local sf fail_cnt=0

  if [ -z "$d" ] || { [ ! -e "$d" ] && [ ! -L "$d" ]; }; then
    return 0
  fi
  if [ -L "$d" ] || [ ! -d "$d" ]; then
    agsbx_log_err "unsafe IP policy state directory: ${d}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  _agsbx_ip_restore_nm || {
    agsbx_log_err "failed restoring NetworkManager IPv4 settings"
    fail_cnt=$(( fail_cnt + 1 ))
  }
  _agsbx_ip_restore_sysctl || {
    agsbx_log_err "failed restoring IPv6 sysctl and addresses/routes"
    fail_cnt=$(( fail_cnt + 1 ))
  }
  _agsbx_ip_restore_gai || {
    agsbx_log_err "failed restoring ${AGSBX_IP_POLICY_GAI_FILE}"
    fail_cnt=$(( fail_cnt + 1 ))
  }

  if [ "$fail_cnt" -ne 0 ]; then
    return 1
  fi

  sf=$(_agsbx_ip_state_file)
  if [ -f "$sf" ] && [ ! -L "$sf" ]; then
    agsbx_fs_safe_remove_file "$sf" || return 1
  fi
  if [ -z "$(ls -A -- "$d" 2>/dev/null)" ]; then
    agsbx_fs_safe_rmdir_empty "$d" || return 1
  fi
  return 0
}

# Apply requested IP policy mode atomically with rollback to prior state on partial failure (#06)
agsbx_ip_policy_apply() {
  local mode="${1:-}"
  local prev_mode='' prev_rc=0 sf apply_rc=0

  case "$mode" in
    4|6|'4;6'|'6;4') ;;
    *)
      agsbx_log_err "invalid IP policy mode: ${mode}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  prev_mode=$(agsbx_ip_policy_read_active_mode 2>/dev/null) || prev_rc=$?
  if [ "$prev_rc" -eq 2 ]; then
    agsbx_log_err "incomplete or corrupted IP policy state under ${AGSBX_DIR_IP_POLICY}; run 'agsbx restore-ip' first"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Pre-validate target prerequisites before touching existing network state
  if [ "$prev_rc" -ne 0 ] || [ "$prev_mode" != "$mode" ]; then
    agsbx_ip_policy_preflight "$mode" || return $?
  fi

  # If switching from a different active mode (e.g. 4 -> 4;6), restore base OS state first
  if [ "$prev_rc" -eq 0 ] && [ "$prev_mode" != "$mode" ]; then
    case "${prev_mode}:${mode}" in
      '4;6:6;4'|'6;4:4;6')
        # Same gai.conf mechanism: direct atomic replacement preserves backup
        ;;
      *)
        agsbx_ip_policy_restore_all || return 1
        ;;
    esac
  fi

  _agsbx_ip_ensure_state_dir || return 1
  sf=$(_agsbx_ip_state_file)
  agsbx_kv_clear IPPOL_ST \
    && agsbx_kv_set IPPOL_ST 'mode' "$mode" \
    && agsbx_kv_set IPPOL_ST 'source' 'applied' \
    && agsbx_kv_set IPPOL_ST 'state' 'in_progress' \
    && agsbx_kv_write "$sf" IPPOL_ST 'ip_policy' 1 0600 || return 1

  case "$mode" in
    4)           _agsbx_ip_apply_v4_only   || apply_rc=$? ;;
    6)           _agsbx_ip_apply_v6_only_nm || apply_rc=$? ;;
    '4;6'|'6;4') _agsbx_ip_apply_gai "$mode" || apply_rc=$? ;;
  esac

  if [ "$apply_rc" -ne 0 ]; then
    agsbx_log_warn "IP policy apply (${mode}) failed (rc=${apply_rc}); restoring previous state (#06)"
    agsbx_ip_policy_restore_all || true
    if [ "$prev_rc" -eq 0 ] && [ -n "$prev_mode" ] && [ "$prev_mode" != "$mode" ]; then
      agsbx_ip_policy_apply "$prev_mode" || true
    fi
    return "$apply_rc"
  fi

  agsbx_kv_clear IPPOL_ST \
    && agsbx_kv_set IPPOL_ST 'mode' "$mode" \
    && agsbx_kv_set IPPOL_ST 'source' 'applied' \
    && agsbx_kv_set IPPOL_ST 'state' 'committed' \
    && agsbx_kv_write "$sf" IPPOL_ST 'ip_policy' 1 0600 || return 1

  return 0
}

# Stage 3 transaction snapshot for IP policy
agsbx_ip_policy_snapshot_tx() {
  local snap_dir="${1:-}"
  local prev_mode='' prev_rc=0

  [ -n "$snap_dir" ] && agsbx_fs_is_safe_abs_path "$snap_dir" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  agsbx_fs_ensure_dir "$snap_dir" 0700 "$snap_dir" || return 1

  prev_mode=$(agsbx_ip_policy_read_active_mode 2>/dev/null) || prev_rc=$?
  if [ "$prev_rc" -eq 2 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_kv_clear IPPOL_TX_SNAP || return 1
  if [ "$prev_rc" -eq 0 ] && [ -n "$prev_mode" ]; then
    agsbx_kv_set IPPOL_TX_SNAP 'had_policy' 'yes' || return 1
    agsbx_kv_set IPPOL_TX_SNAP 'prev_mode' "$prev_mode" || return 1
  else
    agsbx_kv_set IPPOL_TX_SNAP 'had_policy' 'no' || return 1
    agsbx_kv_set IPPOL_TX_SNAP 'prev_mode' '' || return 1
  fi
  agsbx_kv_write "${snap_dir}/ip-policy-snapshot.kv" IPPOL_TX_SNAP 'ip_policy_tx_snap' 1 0600
}

# Stage 4/5 transaction rollback handler for IP policy (#06)
agsbx_ip_policy_restore_tx_snapshot() {
  local snap_dir="${1:-}"
  local had_policy='no' prev_mode=''

  if [ -z "$snap_dir" ] || [ ! -f "${snap_dir}/ip-policy-snapshot.kv" ] || [ -L "${snap_dir}/ip-policy-snapshot.kv" ]; then
    return 1
  fi
  agsbx_kv_load "${snap_dir}/ip-policy-snapshot.kv" IPPOL_TX_R 'ip_policy_tx_snap' 1 || return 1
  had_policy=$(agsbx_kv_get IPPOL_TX_R 'had_policy' 2>/dev/null) || had_policy='no'
  prev_mode=$(agsbx_kv_get IPPOL_TX_R 'prev_mode' 2>/dev/null) || prev_mode=''

  if [ "$had_policy" = 'yes' ] && [ -n "$prev_mode" ]; then
    agsbx_ip_policy_apply "$prev_mode"
    return $?
  fi
  agsbx_ip_policy_restore_all
}

# --- 7. Dedicated CLI Restore Entrypoint (`agsbx restore-ip` and bare `ipv=`; R3-14) ---

agsbx_engine_restore_ip() {
  local we_acquired_lock='no' lock_rc=0 tx_rc=0 rest_rc=0

  agsbx_sys_require_linux || return $?
  agsbx_sys_require_root || return $?

  if ! agsbx_lock_is_held exclusive; then
    agsbx_lock_acquire exclusive || lock_rc=$?
    if [ "$lock_rc" -ne 0 ]; then
      return "$lock_rc"
    fi
    we_acquired_lock='yes'
  fi

  agsbx_tx_scan_leftovers >/dev/null || tx_rc=$?
  if [ "$tx_rc" -ne 0 ]; then
    agsbx_log_err "refusing restore-ip while unfinished transaction(s) exist under ${AGSBX_DIR_TX}; run 'agsbx tx recover' first"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ ! -e "${AGSBX_DIR_IP_POLICY:-}" ] && [ ! -L "${AGSBX_DIR_IP_POLICY:-}" ]; then
    agsbx_log_info_dual \
      '未偵測到受管 IP 策略記錄，無須還原。' \
      'no active Airgosbx IP policy state found; nothing to restore'
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 0
  fi

  agsbx_ui_step '正在還原主機原始 IPv4／IPv6 網路優先策略...'
  agsbx_ip_policy_restore_all || rest_rc=$?
  if [ "$rest_rc" -ne 0 ]; then
    agsbx_log_err "failed restoring original host IP policy (rc=${rest_rc}); backup state preserved under ${AGSBX_DIR_IP_POLICY}"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rest_rc"
  fi

  # Keep deployment.kv metadata consistent if a committed deployment exists
  local _ip_has_dep=0
  if [ -f "${AGSBX_FILE_STATE_DEPLOY:-}" ] && [ ! -L "${AGSBX_FILE_STATE_DEPLOY:-}" ]; then
    _ip_has_dep=1
    if agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" IPPOL_DEP_UPD 'deployment' 1 2>/dev/null; then
      agsbx_kv_set IPPOL_DEP_UPD 'ipv.action' 'keep' || true
      agsbx_kv_set IPPOL_DEP_UPD 'ipv.value' '' || true
      agsbx_kv_write "${AGSBX_FILE_STATE_DEPLOY}" IPPOL_DEP_UPD 'deployment' 1 0600 || true
    fi
  fi

  agsbx_log_ok_dual \
    '已完整還原主機原始 IP 網路策略' \
    'original host IP policy restored cleanly (R3-14)'
  if [ "$_ip_has_dep" -eq 1 ]; then
    agsbx_ui_step_note '提示：如需讓代理服務核心同步重整出站策略，可執行 agsbx res 或 agsbx rep。'
  fi
  [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
  return 0
}

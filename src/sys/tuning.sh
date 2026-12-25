# Airgosbx dev2 — L2 Standalone Host System Tuning (`net` 19 sysctl keys + `journald` 2 keys; #31, D-2, D-9)
# Independent state plane (`state/sys-tuning/state.kv`):
# - Works with ZERO proxy deployment (`app/` only; does not require meta/install.json).
# - Preserved untouched by `clear-deploy`; restored (only untouched keys) by `del` or `agsbx tune restore`.
# - Never overwrites initial `orig.<k>` on repeated apply; never clobbers admin post-apply modifications.
# - Pre-checks external `journald` configs for BOTH `SystemMaxUse` and `MaxRetentionSec`.
# - Routes systemd-journald reload strictly through `agsbx_svc_reload_system_unit` (#08).

[ -n "${_AGSBX_MOD_SYS_TUNING_LOADED:-}" ] && return 0
_AGSBX_MOD_SYS_TUNING_LOADED=1

AGSBX_SYSCTL_NET_FILE="${AGSBX_SYSCTL_NET_FILE:-/etc/sysctl.d/99-agsbx-net.conf}"
AGSBX_JOURNALD_CONF="${AGSBX_JOURNALD_CONF:-/etc/systemd/journald.conf}"
AGSBX_JOURNALD_DROPIN_DIR="${AGSBX_JOURNALD_DROPIN_DIR:-/etc/systemd/journald.conf.d}"
AGSBX_JOURNALD_DROPIN_FILE="${AGSBX_JOURNALD_DROPIN_FILE:-}"

_AGSBX_TUNE_NET_MARKER='# AIRGOSBX_NET_TUNING_V2'
_AGSBX_TUNE_JRN_MARKER='# AIRGOSBX_JOURNALD_V2'
_AGSBX_TUNE_JRN_TARGET_USE='100M'
_AGSBX_TUNE_JRN_TARGET_RET='14day'

# Exact 19 sysctl candidate keys locked in contracts/cli-schema.json (#31)
AGSBX_TUNING_SYSCTL_KEYS='net.core.rmem_max net.core.wmem_max net.core.rmem_default net.core.wmem_default net.core.somaxconn net.core.netdev_max_backlog net.core.default_qdisc net.ipv4.udp_rmem_min net.ipv4.udp_wmem_min net.ipv4.tcp_slow_start_after_idle net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.ipv4.tcp_notsent_lowat net.ipv4.tcp_fin_timeout net.ipv4.tcp_keepalive_time net.ipv4.tcp_max_syn_backlog net.ipv4.tcp_mtu_probing net.ipv4.tcp_fastopen net.ipv4.tcp_congestion_control'

# --- 1. Path, Normalization & Ownership Helpers ---

_agsbx_tune_journald_file() {
  if [ -n "${AGSBX_JOURNALD_DROPIN_FILE:-}" ]; then
    printf '%s\n' "$AGSBX_JOURNALD_DROPIN_FILE"
  else
    printf '%s/99-agsbx-journal.conf\n' "${AGSBX_JOURNALD_DROPIN_DIR:-/etc/systemd/journald.conf.d}"
  fi
}

_agsbx_tune_norm_ws() {
  printf '%s\n' "${1:-}" | LC_ALL=C awk '{ $1 = $1; print; exit }'
}

_agsbx_tune_ensure_state_dir() {
  local d="${AGSBX_DIR_SYS_TUNING:?}"
  local base="$d"
  if [ -n "${AGSBX_ROOT:-}" ] && { [ "$d" = "$AGSBX_ROOT" ] || agsbx_fs_is_strict_subpath "$AGSBX_ROOT" "$d"; }; then
    base="$AGSBX_ROOT"
  fi
  agsbx_fs_ensure_dir "$d" 0700 "$base"
}

# Load state/sys-tuning/state.kv into namespace. Returns: 0=loaded, 1=absent, 2=corrupt/unsafe
_agsbx_tune_state_load() {
  local ns="${1:-TUNE_ST}"
  local f="${AGSBX_FILE_SYS_TUNING_STATE:-}"

  agsbx_kv_clear "$ns" || return 2
  [ -n "$f" ] || return 2
  if [ ! -e "$f" ] && [ ! -L "$f" ]; then
    return 1
  fi
  if [ -L "$f" ] || [ ! -f "$f" ] || [ ! -r "$f" ]; then
    agsbx_log_err "unsafe sys-tuning state file: ${f}"
    return 2
  fi
  if ! agsbx_kv_load "$f" "$ns" 'sys_tuning' 1; then
    agsbx_log_err "corrupted sys-tuning state file: ${f}"
    return 2
  fi
  return 0
}

_agsbx_tune_state_save_or_remove() {
  local ns="${1:-TUNE_ST}"
  local f="${AGSBX_FILE_SYS_TUNING_STATE:?}"
  local d="${AGSBX_DIR_SYS_TUNING:?}"
  local net_m='no' jrn_m='no'

  net_m=$(agsbx_kv_get "$ns" 'net.managed' 2>/dev/null) || net_m='no'
  jrn_m=$(agsbx_kv_get "$ns" 'journald.managed' 2>/dev/null) || jrn_m='no'

  if [ "$net_m" != 'yes' ] && [ "$jrn_m" != 'yes' ]; then
    if [ -e "$f" ] && [ ! -L "$f" ]; then
      agsbx_fs_safe_remove_file "$f" || return 1
    fi
    if [ -d "$d" ] && [ ! -L "$d" ] && [ -z "$(ls -A -- "$d" 2>/dev/null)" ]; then
      agsbx_fs_safe_rmdir_empty "$d" || return 1
    fi
    return 0
  fi

  _agsbx_tune_ensure_state_dir || return 1
  agsbx_kv_write "$f" "$ns" 'sys_tuning' 1 0600
}

_agsbx_tune_net_file_owned() {
  local f="${AGSBX_SYSCTL_NET_FILE:-/etc/sysctl.d/99-agsbx-net.conf}"
  local line
  [ -f "$f" ] && [ ! -L "$f" ] && [ -r "$f" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    if [ "$line" = "$_AGSBX_TUNE_NET_MARKER" ]; then
      return 0
    fi
  done < "$f"
  return 1
}

_agsbx_tune_journald_file_owned() {
  local f
  local line
  f=$(_agsbx_tune_journald_file)
  [ -f "$f" ] && [ ! -L "$f" ] && [ -r "$f" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    if [ "$line" = "$_AGSBX_TUNE_JRN_MARKER" ]; then
      return 0
    fi
  done < "$f"
  return 1
}

# Compute adaptive RAM tier and buffer sizes from /proc/meminfo.
# Prints: "<tier> <mem_mb> <tcp_max_buf> <udp_buf> <default_buf>"
_agsbx_tune_mem_profile() {
  local proc_root="${AGSBX_SYS_PROC_ROOT:-/proc}"
  local mem_kb=0 mem_mb=0 tier='standard' tcp_max=16777216 udp_max=16777216 def_buf=524288

  if [ -r "${proc_root}/meminfo" ]; then
    mem_kb=$(LC_ALL=C awk '/^MemTotal:/ { print $2; exit }' "${proc_root}/meminfo" 2>/dev/null) || mem_kb=0
  fi
  case "$mem_kb" in ''|*[!0-9]*) mem_kb=0 ;; esac
  mem_mb=$(( mem_kb / 1024 ))

  if [ "$mem_mb" -gt 0 ] && [ "$mem_mb" -le 512 ]; then
    tier='low'
    tcp_max=8388608
    udp_max=8388608
    def_buf=262144
  elif [ "$mem_mb" -gt 512 ] && [ "$mem_mb" -le 1536 ]; then
    tier='standard'
    tcp_max=16777216
    udp_max=16777216
    def_buf=524288
  elif [ "$mem_mb" -gt 1536 ] && [ "$mem_mb" -le 3584 ]; then
    tier='advanced'
    tcp_max=33554432
    udp_max=33554432
    def_buf=524288
  elif [ "$mem_mb" -gt 3584 ]; then
    tier='high'
    tcp_max=67108864
    udp_max=33554432
    def_buf=524288
  fi

  printf '%s %s %s %s %s\n' "$tier" "$mem_mb" "$tcp_max" "$udp_max" "$def_buf"
  return 0
}

# Read single sysctl key normalized; returns 1 if unavailable/unreadable
_agsbx_tune_sysctl_read() {
  local key="${1:-}"
  local raw=''
  command -v sysctl >/dev/null 2>&1 || return 1
  raw=$(sysctl -n "$key" 2>/dev/null) || return 1
  _agsbx_tune_norm_ws "$raw"
  return 0
}

# Check external journald configs for BOTH SystemMaxUse and MaxRetentionSec (#31).
# Prints: "<ext_use:yes|no> <ext_ret:yes|no>"
_agsbx_tune_journald_external_check() {
  local main_conf="${AGSBX_JOURNALD_CONF:-/etc/systemd/journald.conf}"
  local drop_dir="${AGSBX_JOURNALD_DROPIN_DIR:-/etc/systemd/journald.conf.d}"
  local own_file conf ext_use='no' ext_ret='no'

  own_file=$(_agsbx_tune_journald_file)

  if [ -f "$main_conf" ] && [ ! -L "$main_conf" ] && [ -r "$main_conf" ]; then
    if LC_ALL=C awk '/^[ \t]*SystemMaxUse[ \t]*=/ { f=1; exit } END { exit f ? 0 : 1 }' "$main_conf"; then
      ext_use='yes'
    fi
    if LC_ALL=C awk '/^[ \t]*MaxRetentionSec[ \t]*=/ { f=1; exit } END { exit f ? 0 : 1 }' "$main_conf"; then
      ext_ret='yes'
    fi
  fi

  if [ -d "$drop_dir" ] && [ ! -L "$drop_dir" ]; then
    for conf in "${drop_dir}"/*.conf; do
      [ -f "$conf" ] && [ ! -L "$conf" ] && [ -r "$conf" ] || continue
      [ "$conf" != "$own_file" ] || continue
      if LC_ALL=C awk '/^[ \t]*SystemMaxUse[ \t]*=/ { f=1; exit } END { exit f ? 0 : 1 }' "$conf"; then
        ext_use='yes'
      fi
      if LC_ALL=C awk '/^[ \t]*MaxRetentionSec[ \t]*=/ { f=1; exit } END { exit f ? 0 : 1 }' "$conf"; then
        ext_ret='yes'
      fi
    done
  fi

  printf '%s %s\n' "$ext_use" "$ext_ret"
  return 0
}

# Parse a key's value from a systemd journald drop-in file
_agsbx_tune_journald_read_key() {
  local file="${1:-}"
  local key="${2:-}"
  [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 1
  AGSBX_JK="$key" LC_ALL=C awk '
    BEGIN { k = ENVIRON["AGSBX_JK"]; found = 0; val = "" }
    {
      line = $0
      sub(/^[ \t]+/, "", line)
      if (index(line, k) == 1) {
        rest = substr(line, length(k) + 1)
        if (rest ~ /^[ \t]*=/) {
          sub(/^[ \t]*=[ \t]*/, "", rest)
          sub(/[ \t]*$/, "", rest)
          val = rest
          found = 1
        }
      }
    }
    END {
      if (!found) exit 1
      print val
      exit 0
    }
  ' "$file"
}

# --- 2. Preflight Checks ---

# Read-only preflight before applying tuning (rejects symlinks & foreign files with exit 3)
agsbx_sys_tuning_preflight() {
  local scope="${1:-all}"
  local net_f="${AGSBX_SYSCTL_NET_FILE:-/etc/sysctl.d/99-agsbx-net.conf}"
  local net_dir="${net_f%/*}"
  local jrn_dir="${AGSBX_JOURNALD_DROPIN_DIR:-/etc/systemd/journald.conf.d}"
  local jrn_parent="${jrn_dir%/*}"
  local jrn_f st_rc=0

  case "$scope" in
    net|journald|all) ;;
    *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac

  _agsbx_tune_state_load TUNE_PRE_ST || st_rc=$?
  if [ "$st_rc" -eq 2 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "$scope" = 'net' ] || [ "$scope" = 'all' ]; then
    if ! command -v sysctl >/dev/null 2>&1; then
      agsbx_log_err "system net tuning requires sysctl (install procps manually; D-3)"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    fi
    if [ -L "$net_dir" ] || [ -L "$net_f" ] || [ -d "$net_f" ]; then
      agsbx_log_err "refusing unsafe sysctl path (symlink or directory): ${net_f}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    if [ -e "$net_f" ] && ! _agsbx_tune_net_file_owned; then
      agsbx_log_err "external unmanaged ${net_f} exists; refusing to overwrite"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi

  if [ "$scope" = 'journald' ] || [ "$scope" = 'all' ]; then
    jrn_f=$(_agsbx_tune_journald_file)
    if [ -L "$jrn_parent" ] || [ -L "$jrn_dir" ] || [ -L "$jrn_f" ] || [ -d "$jrn_f" ]; then
      agsbx_log_err "refusing unsafe journald path (symlink or directory): ${jrn_f}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    if [ -e "$jrn_f" ] && ! _agsbx_tune_journald_file_owned; then
      agsbx_log_err "external unmanaged ${jrn_f} exists; refusing to overwrite"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi

  return 0
}

# --- 3. Apply (`net` 19 sysctl keys & `journald` 2 keys) ---

_agsbx_tune_should_raise_int() {
  local key="${1:-}"
  local cur_val="${2:-}"
  local target_val="${3:-}"
  local prev_app=''

  case "$cur_val" in ''|*[!0-9]*) cur_val=0 ;; esac
  if [ "$cur_val" -lt "$target_val" ]; then
    return 0
  fi
  if agsbx_kv_has TUNE_APP_ST "applied.${key}"; then
    prev_app=$(agsbx_kv_get TUNE_APP_ST "applied.${key}" 2>/dev/null) || prev_app=''
    if [ "$cur_val" = "$prev_app" ]; then
      case "$prev_app" in
        ''|*[!0-9]*) ;;
        *)
          if [ "$prev_app" -le "$target_val" ]; then
            return 0
          fi
          ;;
      esac
    fi
  fi
  return 1
}

_agsbx_tune_apply_net() {
  local IFS=$' \t\n'
  local net_f="${AGSBX_SYSCTL_NET_FILE:-/etc/sysctl.d/99-agsbx-net.conf}"
  local net_dir="${net_f%/*}"
  local prof tier mem_mb tcp_max udp_max def_buf
  local bbr_avail='no' avail_cc=''
  local k cur_v target_v conf_body='' written_keys='' post_v

  prof=$(_agsbx_tune_mem_profile)
  tier=$(printf '%s\n' "$prof" | LC_ALL=C awk '{ print $1 }')
  mem_mb=$(printf '%s\n' "$prof" | LC_ALL=C awk '{ print $2 }')
  tcp_max=$(printf '%s\n' "$prof" | LC_ALL=C awk '{ print $3 }')
  udp_max=$(printf '%s\n' "$prof" | LC_ALL=C awk '{ print $4 }')
  def_buf=$(printf '%s\n' "$prof" | LC_ALL=C awk '{ print $5 }')

  avail_cc=$(_agsbx_tune_sysctl_read 'net.ipv4.tcp_available_congestion_control' 2>/dev/null) || avail_cc=''
  case " ${avail_cc} " in
    *' bbr '*) bbr_avail='yes' ;;
    *)
      if command -v modprobe >/dev/null 2>&1; then
        modprobe tcp_bbr >/dev/null 2>&1 || true
        avail_cc=$(_agsbx_tune_sysctl_read 'net.ipv4.tcp_available_congestion_control' 2>/dev/null) || avail_cc=''
        case " ${avail_cc} " in
          *' bbr '*) bbr_avail='yes' ;;
        esac
      fi
      ;;
  esac

  conf_body="${_AGSBX_TUNE_NET_MARKER}
"
  agsbx_kv_clear TUNE_ORIG_SNAP || return 1
  agsbx_kv_clear TUNE_TGT_SNAP || return 1

  for k in $AGSBX_TUNING_SYSCTL_KEYS; do
    cur_v=$(_agsbx_tune_sysctl_read "$k" 2>/dev/null) || cur_v=''
    [ -n "$cur_v" ] || continue
    agsbx_kv_set TUNE_ORIG_SNAP "$k" "$cur_v" || return 1

    target_v=''
    case "$k" in
      net.core.rmem_max)
        _agsbx_tune_should_raise_int "$k" "$cur_v" "$udp_max" && target_v="$udp_max"
        ;;
      net.core.wmem_max)
        _agsbx_tune_should_raise_int "$k" "$cur_v" "$udp_max" && target_v="$udp_max"
        ;;
      net.core.rmem_default)
        _agsbx_tune_should_raise_int "$k" "$cur_v" "$def_buf" && target_v="$def_buf"
        ;;
      net.core.wmem_default)
        _agsbx_tune_should_raise_int "$k" "$cur_v" "$def_buf" && target_v="$def_buf"
        ;;
      net.ipv4.udp_rmem_min)
        _agsbx_tune_should_raise_int "$k" "$cur_v" 16384 && target_v='16384'
        ;;
      net.ipv4.udp_wmem_min)
        _agsbx_tune_should_raise_int "$k" "$cur_v" 16384 && target_v='16384'
        ;;
      net.core.somaxconn)
        target_v='8192'
        ;;
      net.core.netdev_max_backlog)
        target_v='16384'
        ;;
      net.ipv4.tcp_slow_start_after_idle)
        target_v='0'
        ;;
      net.ipv4.tcp_rmem)
        target_v="4096 87380 ${tcp_max}"
        ;;
      net.ipv4.tcp_wmem)
        target_v="4096 131072 ${tcp_max}"
        ;;
      net.ipv4.tcp_notsent_lowat)
        target_v='131072'
        ;;
      net.ipv4.tcp_fin_timeout)
        target_v='30'
        ;;
      net.ipv4.tcp_keepalive_time)
        target_v='1200'
        ;;
      net.ipv4.tcp_max_syn_backlog)
        target_v='8192'
        ;;
      net.ipv4.tcp_mtu_probing)
        target_v='1'
        ;;
      net.ipv4.tcp_fastopen)
        target_v='0'
        ;;
      net.core.default_qdisc)
        [ "$bbr_avail" = 'yes' ] && target_v='fq'
        ;;
      net.ipv4.tcp_congestion_control)
        [ "$bbr_avail" = 'yes' ] && target_v='bbr'
        ;;
    esac

    if [ -n "$target_v" ]; then
      conf_body="${conf_body}${k} = ${target_v}
"
      written_keys="${written_keys}${written_keys:+ }${k}"
      agsbx_kv_set TUNE_TGT_SNAP "$k" "$target_v" || return 1
    fi
  done

  agsbx_fs_ensure_dir "$net_dir" 0755 "$net_dir" || return 1
  printf '%s' "$conf_body" | agsbx_fs_atomic_write_file "$net_f" 0644 || {
    agsbx_log_err "failed writing ${net_f}"
    return 1
  }

  if ! sysctl -e -p "$net_f" >/dev/null 2>&1; then
    sysctl -p "$net_f" >/dev/null 2>&1 || {
      agsbx_log_err "sysctl failed applying ${net_f}"
      return 1
    }
  fi

  # Record initial orig.<k> (NEVER overwrite existing orig.<k>) and actual applied.<k>
  agsbx_kv_set TUNE_APP_ST 'net.managed' 'yes' || return 1
  agsbx_kv_set TUNE_APP_ST 'net.tier' "$tier" || return 1
  agsbx_kv_set TUNE_APP_ST 'net.mem_mb' "$mem_mb" || return 1
  agsbx_kv_set TUNE_APP_ST 'net.bbr' "$bbr_avail" || return 1

  for k in $written_keys; do
    if ! agsbx_kv_has TUNE_APP_ST "orig.${k}"; then
      cur_v=$(agsbx_kv_get TUNE_ORIG_SNAP "$k" 2>/dev/null) || cur_v=''
      [ -n "$cur_v" ] && { agsbx_kv_set TUNE_APP_ST "orig.${k}" "$cur_v" || return 1; }
    fi
    post_v=$(_agsbx_tune_sysctl_read "$k" 2>/dev/null) || post_v=''
    if [ -z "$post_v" ]; then
      post_v=$(agsbx_kv_get TUNE_TGT_SNAP "$k" 2>/dev/null) || post_v=''
    fi
    [ -n "$post_v" ] && { agsbx_kv_set TUNE_APP_ST "applied.${k}" "$post_v" || return 1; }
  done

  return 0
}

_agsbx_tune_apply_journald() {
  local be='' jrn_dir="${AGSBX_JOURNALD_DROPIN_DIR:-/etc/systemd/journald.conf.d}"
  local jrn_f ext_pair ext_use ext_ret body='' did_write='no'

  be=$(agsbx_svc_backend 2>/dev/null) || be='noinit'
  if [ "$be" != 'systemd' ]; then
    agsbx_log_info "journald tuning skipped (init backend is ${be}, not systemd)"
    return 0
  fi

  jrn_f=$(_agsbx_tune_journald_file)
  ext_pair=$(_agsbx_tune_journald_external_check)
  ext_use="${ext_pair%% *}"
  ext_ret="${ext_pair##* }"

  if [ "$ext_use" = 'yes' ] && [ "$ext_ret" = 'yes' ]; then
    agsbx_log_info "external journald configuration already sets SystemMaxUse and MaxRetentionSec; preserving admin config (#31)"
    return 0
  fi

  body="${_AGSBX_TUNE_JRN_MARKER}
[Journal]
"
  if [ "$ext_use" = 'no' ]; then
    body="${body}SystemMaxUse=${_AGSBX_TUNE_JRN_TARGET_USE}
"
    did_write='yes'
  else
    agsbx_log_info "external journald config sets SystemMaxUse; preserving admin setting (#31)"
  fi
  if [ "$ext_ret" = 'no' ]; then
    body="${body}MaxRetentionSec=${_AGSBX_TUNE_JRN_TARGET_RET}
"
    did_write='yes'
  else
    agsbx_log_info "external journald config sets MaxRetentionSec; preserving admin setting (#31)"
  fi

  [ "$did_write" = 'yes' ] || return 0

  agsbx_fs_ensure_dir "$jrn_dir" 0755 "$jrn_dir" || return 1
  printf '%s' "$body" | agsbx_fs_atomic_write_file "$jrn_f" 0644 || {
    agsbx_log_err "failed writing ${jrn_f}"
    return 1
  }

  agsbx_svc_reload_system_unit 'systemd-journald' || {
    agsbx_log_warn "systemd-journald reload reported non-zero after writing ${jrn_f}"
  }

  agsbx_kv_set TUNE_APP_ST 'journald.managed' 'yes' || return 1
  if [ "$ext_use" = 'no' ]; then
    if ! agsbx_kv_has TUNE_APP_ST 'orig.journald.system_max_use'; then
      agsbx_kv_set TUNE_APP_ST 'orig.journald.system_max_use' 'unset' || return 1
    fi
    agsbx_kv_set TUNE_APP_ST 'applied.journald.system_max_use' "$_AGSBX_TUNE_JRN_TARGET_USE" || return 1
  else
    agsbx_kv_unset TUNE_APP_ST 'applied.journald.system_max_use' || true
  fi
  if [ "$ext_ret" = 'no' ]; then
    if ! agsbx_kv_has TUNE_APP_ST 'orig.journald.max_retention_sec'; then
      agsbx_kv_set TUNE_APP_ST 'orig.journald.max_retention_sec' 'unset' || return 1
    fi
    agsbx_kv_set TUNE_APP_ST 'applied.journald.max_retention_sec' "$_AGSBX_TUNE_JRN_TARGET_RET" || return 1
  else
    agsbx_kv_unset TUNE_APP_ST 'applied.journald.max_retention_sec' || true
  fi

  return 0
}

agsbx_sys_tuning_apply() {
  local scope="${1:-all}"
  local st_rc=0 net_rc=0 jrn_rc=0

  agsbx_sys_tuning_preflight "$scope" || return $?
  _agsbx_tune_state_load TUNE_APP_ST || st_rc=$?
  if [ "$st_rc" -eq 2 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "$scope" = 'net' ] || [ "$scope" = 'all' ]; then
    _agsbx_tune_apply_net || net_rc=$?
    if [ "$net_rc" -ne 0 ]; then
      _agsbx_tune_state_save_or_remove TUNE_APP_ST || true
      return "$net_rc"
    fi
  fi
  if [ "$scope" = 'journald' ] || [ "$scope" = 'all' ]; then
    _agsbx_tune_apply_journald || jrn_rc=$?
    if [ "$jrn_rc" -ne 0 ]; then
      _agsbx_tune_state_save_or_remove TUNE_APP_ST || true
      return "$jrn_rc"
    fi
  fi

  _agsbx_tune_state_save_or_remove TUNE_APP_ST
}

# --- 4. Admin-Edit-Preserving Restore (`#31`, `D-2`, `D-9`) ---

_agsbx_tune_restore_net() {
  local IFS=$' \t\n'
  local net_f="${AGSBX_SYSCTL_NET_FILE:-/etc/sysctl.d/99-agsbx-net.conf}"
  local net_m='no' k orig_v app_v cur_v
  local restored_cnt=0 preserved_cnt=0 fail_cnt=0

  net_m=$(agsbx_kv_get TUNE_RST_ST 'net.managed' 2>/dev/null) || net_m='no'
  if [ "$net_m" != 'yes' ]; then
    # Clean any stray owned drop-in if present
    if [ -e "$net_f" ] && _agsbx_tune_net_file_owned; then
      agsbx_fs_safe_remove_file "$net_f" || return 1
    fi
    return 0
  fi

  # Remove managed sysctl drop-in first (never remove foreign/unmanaged file)
  if [ -e "$net_f" ] || [ -L "$net_f" ]; then
    if _agsbx_tune_net_file_owned; then
      agsbx_fs_safe_remove_file "$net_f" || fail_cnt=$(( fail_cnt + 1 ))
    else
      agsbx_log_warn "preserving unmanaged or externally modified ${net_f}"
    fi
  fi

  for k in $AGSBX_TUNING_SYSCTL_KEYS; do
    agsbx_kv_has TUNE_RST_ST "orig.${k}" && agsbx_kv_has TUNE_RST_ST "applied.${k}" || continue
    orig_v=$(agsbx_kv_get TUNE_RST_ST "orig.${k}" 2>/dev/null) || continue
    app_v=$(agsbx_kv_get TUNE_RST_ST "applied.${k}" 2>/dev/null) || continue
    cur_v=$(_agsbx_tune_sysctl_read "$k" 2>/dev/null) || {
      agsbx_log_warn "cannot read live sysctl ${k}; skipping live restore"
      continue
    }
    if [ "$cur_v" = "$app_v" ]; then
      if sysctl -w "${k}=${orig_v}" >/dev/null 2>&1; then
        restored_cnt=$(( restored_cnt + 1 ))
      else
        agsbx_log_err "failed restoring sysctl ${k} to original value '${orig_v}'"
        fail_cnt=$(( fail_cnt + 1 ))
      fi
    else
      agsbx_log_info "preserved admin-modified sysctl ${k} (live='${cur_v}' != applied='${app_v}')"
      preserved_cnt=$(( preserved_cnt + 1 ))
    fi
  done

  if [ "$fail_cnt" -ne 0 ]; then
    return 1
  fi

  agsbx_kv_unset TUNE_RST_ST 'net.managed' || true
  agsbx_kv_unset TUNE_RST_ST 'net.tier' || true
  agsbx_kv_unset TUNE_RST_ST 'net.mem_mb' || true
  agsbx_kv_unset TUNE_RST_ST 'net.bbr' || true
  for k in $AGSBX_TUNING_SYSCTL_KEYS; do
    agsbx_kv_unset TUNE_RST_ST "orig.${k}" || true
    agsbx_kv_unset TUNE_RST_ST "applied.${k}" || true
  done
  agsbx_log_info "net sysctl restore complete: restored=${restored_cnt}, preserved_admin_edits=${preserved_cnt}"
  return 0
}

_agsbx_tune_restore_journald() {
  local jrn_f jrn_m='no' app_use='' app_ret='' live_use='' live_ret='' modified='no'

  jrn_f=$(_agsbx_tune_journald_file)
  jrn_m=$(agsbx_kv_get TUNE_RST_ST 'journald.managed' 2>/dev/null) || jrn_m='no'
  [ "$jrn_m" = 'yes' ] || return 0

  app_use=$(agsbx_kv_get TUNE_RST_ST 'applied.journald.system_max_use' 2>/dev/null) || app_use=''
  app_ret=$(agsbx_kv_get TUNE_RST_ST 'applied.journald.max_retention_sec' 2>/dev/null) || app_ret=''

  if [ -e "$jrn_f" ] || [ -L "$jrn_f" ]; then
    if ! _agsbx_tune_journald_file_owned; then
      agsbx_log_warn "preserving unmanaged or externally replaced ${jrn_f}"
    else
      if [ -n "$app_use" ]; then
        live_use=$(_agsbx_tune_journald_read_key "$jrn_f" 'SystemMaxUse' 2>/dev/null) || live_use=''
        [ "$live_use" = "$app_use" ] || modified='yes'
      fi
      if [ -n "$app_ret" ]; then
        live_ret=$(_agsbx_tune_journald_read_key "$jrn_f" 'MaxRetentionSec' 2>/dev/null) || live_ret=''
        [ "$live_ret" = "$app_ret" ] || modified='yes'
      fi
      if [ "$modified" = 'yes' ]; then
        agsbx_log_info "preserved admin-modified journald drop-in ${jrn_f}"
      else
        agsbx_fs_safe_remove_file "$jrn_f" || return 1
        agsbx_svc_reload_system_unit 'systemd-journald' || true
      fi
    fi
  fi

  agsbx_kv_unset TUNE_RST_ST 'journald.managed' || true
  agsbx_kv_unset TUNE_RST_ST 'orig.journald.system_max_use' || true
  agsbx_kv_unset TUNE_RST_ST 'applied.journald.system_max_use' || true
  agsbx_kv_unset TUNE_RST_ST 'orig.journald.max_retention_sec' || true
  agsbx_kv_unset TUNE_RST_ST 'applied.journald.max_retention_sec' || true
  return 0
}

agsbx_sys_tuning_restore() {
  local scope="${1:-all}"
  local st_rc=0 fail_cnt=0

  case "$scope" in
    net|journald|all) ;;
    *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac

  _agsbx_tune_state_load TUNE_RST_ST || st_rc=$?
  if [ "$st_rc" -eq 1 ]; then
    agsbx_log_info "no active Airgosbx system tuning state found; nothing to restore"
    return 0
  elif [ "$st_rc" -eq 2 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "$scope" = 'net' ] || [ "$scope" = 'all' ]; then
    _agsbx_tune_restore_net || fail_cnt=$(( fail_cnt + 1 ))
  fi
  if [ "$scope" = 'journald' ] || [ "$scope" = 'all' ]; then
    _agsbx_tune_restore_journald || fail_cnt=$(( fail_cnt + 1 ))
  fi

  if [ "$fail_cnt" -ne 0 ]; then
    _agsbx_tune_state_save_or_remove TUNE_RST_ST || true
    return 1
  fi
  _agsbx_tune_state_save_or_remove TUNE_RST_ST
}

# Uninstall hook called ONLY by full uninstall (`agsbx del`; never by `clear-deploy`)
agsbx_sys_tuning_restore_untouched() {
  agsbx_sys_tuning_restore 'all'
}

# --- 5. Read-Only Status Report & Standalone CLI (`agsbx tune <status|apply|restore> [net|journald|all]`) ---

agsbx_sys_tuning_status() {
  local IFS=$' \t\n'
  local scope="${1:-all}"
  local st_rc=0 net_m='no' jrn_m='no' prof tier mem_mb
  local k orig_v app_v cur_v st_label
  local jrn_f ext_pair ext_use ext_ret live_use live_ret

  case "$scope" in
    net|journald|all) ;;
    *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac

  _agsbx_tune_state_load TUNE_STAT_ST || st_rc=$?
  if [ "$st_rc" -eq 2 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  net_m=$(agsbx_kv_get TUNE_STAT_ST 'net.managed' 2>/dev/null) || net_m='no'
  jrn_m=$(agsbx_kv_get TUNE_STAT_ST 'journald.managed' 2>/dev/null) || jrn_m='no'

  prof=$(_agsbx_tune_mem_profile)
  tier=$(printf '%s\n' "$prof" | LC_ALL=C awk '{ print $1 }')
  mem_mb=$(printf '%s\n' "$prof" | LC_ALL=C awk '{ print $2 }')

  printf 'System Tuning Status (scope=%s, state_file=%s)\n' \
    "$scope" "$([ "$st_rc" -eq 0 ] && printf 'present' || printf 'absent')"
  printf 'RAM Profile: tier=%s mem_mb=%s  |  net_managed=%s  |  journald_managed=%s\n' \
    "$tier" "$mem_mb" "$net_m" "$jrn_m"

  if [ "$scope" = 'net' ] || [ "$scope" = 'all' ]; then
    printf '\n[Net sysctl — 19 keys]\n'
    for k in $AGSBX_TUNING_SYSCTL_KEYS; do
      cur_v=$(_agsbx_tune_sysctl_read "$k" 2>/dev/null) || cur_v='unavailable'
      orig_v=$(agsbx_kv_get TUNE_STAT_ST "orig.${k}" 2>/dev/null) || orig_v='-'
      app_v=$(agsbx_kv_get TUNE_STAT_ST "applied.${k}" 2>/dev/null) || app_v='-'
      if [ "$app_v" = '-' ]; then
        st_label='unmanaged'
      elif [ "$cur_v" = "$app_v" ]; then
        st_label='applied_untouched'
      else
        st_label='admin_modified'
      fi
      printf '  %-34s live=%-20s applied=%-20s orig=%-20s [%s]\n' \
        "$k" "$cur_v" "$app_v" "$orig_v" "$st_label"
    done
  fi

  if [ "$scope" = 'journald' ] || [ "$scope" = 'all' ]; then
    jrn_f=$(_agsbx_tune_journald_file)
    ext_pair=$(_agsbx_tune_journald_external_check)
    ext_use="${ext_pair%% *}"
    ext_ret="${ext_pair##* }"
    live_use=$(_agsbx_tune_journald_read_key "$jrn_f" 'SystemMaxUse' 2>/dev/null) || live_use='unset'
    live_ret=$(_agsbx_tune_journald_read_key "$jrn_f" 'MaxRetentionSec' 2>/dev/null) || live_ret='unset'
    printf '\n[Journald — 2 keys]\n'
    printf '  SystemMaxUse     managed_live=%-8s applied=%-8s external_override=%s\n' \
      "$live_use" "$(agsbx_kv_get TUNE_STAT_ST 'applied.journald.system_max_use' 2>/dev/null || printf '-')" "$ext_use"
    printf '  MaxRetentionSec  managed_live=%-8s applied=%-8s external_override=%s\n' \
      "$live_ret" "$(agsbx_kv_get TUNE_STAT_ST 'applied.journald.max_retention_sec' 2>/dev/null || printf '-')" "$ext_ret"
  fi
  return 0
}

# Read-only per-key preview (orig/live, computed target, and skip reason; zero host mutation)
agsbx_sys_tuning_preview() {
  local IFS=$' \t\n'
  local scope="${1:-all}"
  local st_rc=0 prof tier mem_mb tcp_max udp_max def_buf
  local avail_cc='' bbr_avail='no' k cur_v target_v reason=''
  local be='' jrn_f ext_pair ext_use ext_ret live_use live_ret

  case "$scope" in
    net|journald|all) ;;
    *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac

  _agsbx_tune_state_load TUNE_APP_ST || st_rc=$?
  if [ "$st_rc" -eq 2 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  prof=$(_agsbx_tune_mem_profile)
  tier=$(printf '%s\n' "$prof" | LC_ALL=C awk '{ print $1 }')
  mem_mb=$(printf '%s\n' "$prof" | LC_ALL=C awk '{ print $2 }')
  tcp_max=$(printf '%s\n' "$prof" | LC_ALL=C awk '{ print $3 }')
  udp_max=$(printf '%s\n' "$prof" | LC_ALL=C awk '{ print $4 }')
  def_buf=$(printf '%s\n' "$prof" | LC_ALL=C awk '{ print $5 }')

  if command -v sysctl >/dev/null 2>&1; then
    avail_cc=$(_agsbx_tune_sysctl_read 'net.ipv4.tcp_available_congestion_control' 2>/dev/null) || avail_cc=''
    case " ${avail_cc} " in
      *' bbr '*) bbr_avail='yes' ;;
    esac
  fi

  printf 'System Tuning Preview (scope=%s, read-only)\n' "$scope"
  printf 'RAM Profile: tier=%s mem_mb=%s  |  bbr_loaded=%s\n' "$tier" "$mem_mb" "$bbr_avail"

  if [ "$scope" = 'net' ] || [ "$scope" = 'all' ]; then
    printf '\n[Net sysctl — 19 keys preview]\n'
    if ! command -v sysctl >/dev/null 2>&1; then
      printf '  [SKIP] sysctl unavailable on this host (install procps manually; D-3)\n'
    else
      for k in $AGSBX_TUNING_SYSCTL_KEYS; do
        cur_v=$(_agsbx_tune_sysctl_read "$k" 2>/dev/null) || cur_v=''
        target_v=''
        reason=''
        if [ -z "$cur_v" ]; then
          cur_v='unavailable'
          target_v='-'
          reason='skip:sysctl_unavailable'
        else
          case "$k" in
            net.core.rmem_max|net.core.wmem_max)
              if _agsbx_tune_should_raise_int "$k" "$cur_v" "$udp_max"; then
                target_v="$udp_max"; reason='apply'
              else
                target_v="$udp_max"; reason='skip:already_higher'
              fi
              ;;
            net.core.rmem_default|net.core.wmem_default)
              if _agsbx_tune_should_raise_int "$k" "$cur_v" "$def_buf"; then
                target_v="$def_buf"; reason='apply'
              else
                target_v="$def_buf"; reason='skip:already_higher'
              fi
              ;;
            net.ipv4.udp_rmem_min|net.ipv4.udp_wmem_min)
              if _agsbx_tune_should_raise_int "$k" "$cur_v" 16384; then
                target_v='16384'; reason='apply'
              else
                target_v='16384'; reason='skip:already_higher'
              fi
              ;;
            net.core.somaxconn)                 target_v='8192'; reason='apply' ;;
            net.core.netdev_max_backlog)        target_v='16384'; reason='apply' ;;
            net.ipv4.tcp_slow_start_after_idle) target_v='0'; reason='apply' ;;
            net.ipv4.tcp_rmem)                  target_v="4096 87380 ${tcp_max}"; reason='apply' ;;
            net.ipv4.tcp_wmem)                  target_v="4096 131072 ${tcp_max}"; reason='apply' ;;
            net.ipv4.tcp_notsent_lowat)         target_v='131072'; reason='apply' ;;
            net.ipv4.tcp_fin_timeout)           target_v='30'; reason='apply' ;;
            net.ipv4.tcp_keepalive_time)        target_v='1200'; reason='apply' ;;
            net.ipv4.tcp_max_syn_backlog)       target_v='8192'; reason='apply' ;;
            net.ipv4.tcp_mtu_probing)           target_v='1'; reason='apply' ;;
            net.ipv4.tcp_fastopen)              target_v='0'; reason='apply' ;;
            net.core.default_qdisc)
              if [ "$bbr_avail" = 'yes' ]; then
                target_v='fq'; reason='apply'
              else
                target_v='fq'; reason='skip:bbr_unavailable'
              fi
              ;;
            net.ipv4.tcp_congestion_control)
              if [ "$bbr_avail" = 'yes' ]; then
                target_v='bbr'; reason='apply'
              else
                target_v='bbr'; reason='skip:bbr_unavailable'
              fi
              ;;
          esac
          if [ "$reason" = 'apply' ] && [ "$cur_v" = "$target_v" ]; then
            reason='unchanged'
          fi
        fi
        printf '  %-34s cur=%-20s target=%-20s [%s]\n' "$k" "$cur_v" "$target_v" "$reason"
      done
    fi
  fi

  if [ "$scope" = 'journald' ] || [ "$scope" = 'all' ]; then
    printf '\n[Journald — 2 keys preview]\n'
    be=$(agsbx_svc_backend 2>/dev/null) || be='noinit'
    if [ "$be" != 'systemd' ]; then
      printf '  [SKIP] init backend is %s (journald tuning applies to systemd only)\n' "$be"
    else
      jrn_f=$(_agsbx_tune_journald_file)
      ext_pair=$(_agsbx_tune_journald_external_check)
      ext_use="${ext_pair%% *}"
      ext_ret="${ext_pair##* }"
      live_use=$(_agsbx_tune_journald_read_key "$jrn_f" 'SystemMaxUse' 2>/dev/null) || live_use='unset'
      live_ret=$(_agsbx_tune_journald_read_key "$jrn_f" 'MaxRetentionSec' 2>/dev/null) || live_ret='unset'
      if [ "$ext_use" = 'yes' ]; then
        printf '  SystemMaxUse     cur=%-8s target=%-8s [skip:external_override]\n' "$live_use" "$_AGSBX_TUNE_JRN_TARGET_USE"
      else
        printf '  SystemMaxUse     cur=%-8s target=%-8s [apply]\n' "$live_use" "$_AGSBX_TUNE_JRN_TARGET_USE"
      fi
      if [ "$ext_ret" = 'yes' ]; then
        printf '  MaxRetentionSec  cur=%-8s target=%-8s [skip:external_override]\n' "$live_ret" "$_AGSBX_TUNE_JRN_TARGET_RET"
      else
        printf '  MaxRetentionSec  cur=%-8s target=%-8s [apply]\n' "$live_ret" "$_AGSBX_TUNE_JRN_TARGET_RET"
      fi
    fi
  fi
  return 0
}

# Main CLI entrypoint invoked by router.sh (`agsbx tune <status|apply|restore> [net|journald|all]`) and TUI item 5
agsbx_sys_tuning_cli() {
  local action="${1:-status}"
  local scope="${2:-all}"
  local own_lock=0 lock_rc=0 rc=0

  case "$action" in
    status|apply|restore) ;;
    *)
      agsbx_log_err "unknown tune action '${action}' (expected: status|apply|restore)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
  case "$scope" in
    net|journald|all) ;;
    *)
      agsbx_log_err "unknown tune scope '${scope}' (expected: net|journald|all)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  if [ "$action" = 'status' ]; then
    if ! agsbx_lock_is_held any; then
      agsbx_lock_acquire shared 2>/dev/null && own_lock=1 || true
    fi
    agsbx_sys_tuning_status "$scope" || rc=$?
    [ "$own_lock" -eq 1 ] && agsbx_lock_release
    return "$rc"
  fi

  agsbx_sys_require_linux || return $?
  agsbx_sys_require_root || return $?

  if ! agsbx_lock_is_held exclusive; then
    agsbx_lock_acquire exclusive || lock_rc=$?
    if [ "$lock_rc" -ne 0 ]; then
      return "$lock_rc"
    fi
    own_lock=1
  fi

  if [ "$action" = 'apply' ]; then
    agsbx_sys_tuning_apply "$scope" || rc=$?
    if [ "$rc" -eq 0 ]; then
      agsbx_log_ok "system tuning applied cleanly (scope=${scope})"
    fi
  else
    agsbx_sys_tuning_restore "$scope" || rc=$?
    if [ "$rc" -eq 0 ]; then
      agsbx_log_ok "system tuning restore completed (scope=${scope})"
    fi
  fi

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return "$rc"
}

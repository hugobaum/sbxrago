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
  local raw="${1:-}" IFS=' '
  local -a words=()
  raw="${raw%%$'\n'*}"
  raw="${raw//$'\r'/ }"
  IFS=$' \t' read -r -a words <<< "$raw" || true
  printf '%s\n' "${words[*]}"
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
  IFS=' ' read -r tier mem_mb tcp_max udp_max def_buf <<< "$prof"
  agsbx_ui_step_note "正在套用網路 sysctl 參數調優（檔位: ${tier} / ${mem_mb} MiB）..."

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
  _agsbx_fs_atomic_write_str "$net_f" 0644 "$conf_body" || {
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
  agsbx_ui_step_ok "網路 sysctl 調優已生效（檔位: ${tier} | BBR: ${bbr_avail}）"

  for k in $written_keys; do
    if ! agsbx_kv_has TUNE_APP_ST "orig.${k}"; then
      _agsbx_kv_get_into TUNE_ORIG_SNAP "$k" cur_v || cur_v=''
      [ -n "$cur_v" ] && { agsbx_kv_set TUNE_APP_ST "orig.${k}" "$cur_v" || return 1; }
    fi
    post_v=$(_agsbx_tune_sysctl_read "$k" 2>/dev/null) || post_v=''
    if [ -z "$post_v" ]; then
      _agsbx_kv_get_into TUNE_TGT_SNAP "$k" post_v || post_v=''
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

  agsbx_ui_step_note '正在寫入 systemd-journald 日誌上限配置並平滑重載...'
  agsbx_fs_ensure_dir "$jrn_dir" 0755 "$jrn_dir" || return 1
  _agsbx_fs_atomic_write_str "$jrn_f" 0644 "$body" || {
    agsbx_log_err "failed writing ${jrn_f}"
    return 1
  }

  agsbx_svc_reload_system_unit 'systemd-journald' || {
    agsbx_log_warn "systemd-journald reload reported non-zero after writing ${jrn_f}"
  }
  agsbx_ui_step_ok 'systemd-journald 日誌容量上限已套用'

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
  _agsbx_kv_get_or_into TUNE_STAT_ST 'net.managed' 'no' net_m
  _agsbx_kv_get_or_into TUNE_STAT_ST 'journald.managed' 'no' jrn_m

  prof=$(_agsbx_tune_mem_profile)
  tier="${prof%% *}"
  mem_mb="${prof#* }"
  mem_mb="${mem_mb%% *}"

  local human=0 c_c='' c_g='' c_y='' c_d='' c_0=''
  if agsbx_ui_is_human; then human=1; fi
  if [ "$human" -eq 1 ] && agsbx_tty_supports_color 1; then
    c_c=$'\033[36m'; c_g=$'\033[32m'; c_y=$'\033[33m'; c_d=$'\033[2m'; c_0=$'\033[0m'
  fi

  if [ "$human" -eq 1 ]; then
    agsbx_ui_section 'AirGoSBX 系統調優狀態' "scope=${scope}"
    agsbx_ui_kv_row '記憶體檔位：' "${tier} (${mem_mb} MiB)" 14 '36'
    agsbx_ui_kv_row '調優狀態：' "網路 sysctl：$([ "$net_m" = 'yes' ] && printf '%s受管%s' "$c_g" "$c_0" || printf '%s未套用%s' "$c_d" "$c_0")  |  journald：$([ "$jrn_m" = 'yes' ] && printf '%s受管%s' "$c_g" "$c_0" || printf '%s未套用%s' "$c_d" "$c_0")" 14
  else
    printf 'System Tuning Status (scope=%s, state_file=%s)\n' \
      "$scope" "$([ "$st_rc" -eq 0 ] && printf 'present' || printf 'absent')"
    printf 'RAM Profile: tier=%s mem_mb=%s  |  net_managed=%s  |  journald_managed=%s\n' \
      "$tier" "$mem_mb" "$net_m" "$jrn_m"
  fi

  if [ "$scope" = 'net' ] || [ "$scope" = 'all' ]; then
    if [ "$human" -eq 1 ]; then
      agsbx_ui_subsection '網路 sysctl 參數（19 鍵）'
      printf '  %s%-34s %-18s %-18s %s%s\n' "$c_c" '參數鍵' '目前值' '上次套用值' '狀態' "$c_0"
      printf '  %s%-34s %-18s %-18s %s%s\n' "$c_d" '----------------------------------' '------------------' '------------------' '------------' "$c_0"
    else
      printf '\n[Net sysctl — 19 keys]\n'
    fi
    for k in $AGSBX_TUNING_SYSCTL_KEYS; do
      cur_v=$(_agsbx_tune_sysctl_read "$k" 2>/dev/null) || cur_v='unavailable'
      _agsbx_kv_get_or_into TUNE_STAT_ST "orig.${k}" '-' orig_v
      _agsbx_kv_get_or_into TUNE_STAT_ST "applied.${k}" '-' app_v
      if [ "$app_v" = '-' ]; then
        st_label='unmanaged'
      elif [ "$cur_v" = "$app_v" ]; then
        st_label='applied_untouched'
      else
        st_label='admin_modified'
      fi
      if [ "$human" -eq 1 ]; then
        local st_disp=''
        case "$st_label" in
          applied_untouched) st_disp="${c_g}已套用${c_0}" ;;
          admin_modified)    st_disp="${c_y}管理員已修改${c_0}" ;;
          *)                 st_disp="${c_d}未管理${c_0}" ;;
        esac
        printf '  %-34s %-18s %-18s %s\n' "$k" "$cur_v" "$app_v" "$st_disp"
      else
        printf '  %-34s live=%-20s applied=%-20s orig=%-20s [%s]\n' \
          "$k" "$cur_v" "$app_v" "$orig_v" "$st_label"
      fi
    done
  fi

  if [ "$scope" = 'journald' ] || [ "$scope" = 'all' ]; then
    jrn_f=$(_agsbx_tune_journald_file)
    ext_pair=$(_agsbx_tune_journald_external_check)
    ext_use="${ext_pair%% *}"
    ext_ret="${ext_pair##* }"
    live_use=$(_agsbx_tune_journald_read_key "$jrn_f" 'SystemMaxUse' 2>/dev/null) || live_use='unset'
    live_ret=$(_agsbx_tune_journald_read_key "$jrn_f" 'MaxRetentionSec' 2>/dev/null) || live_ret='unset'
    local app_use='-' app_ret='-'
    _agsbx_kv_get_or_into TUNE_STAT_ST 'applied.journald.system_max_use' '-' app_use
    _agsbx_kv_get_or_into TUNE_STAT_ST 'applied.journald.max_retention_sec' '-' app_ret
    if [ "$human" -eq 1 ]; then
      agsbx_ui_subsection 'systemd-journald 日誌上限（2 鍵）'
      agsbx_ui_kv_row 'SystemMaxUse：'    "目前 ${live_use}  |  套用 ${app_use}  |  外部配置 $([ "$ext_use" = 'yes' ] && printf '%s有（保留）%s' "$c_y" "$c_0" || printf '%s無%s' "$c_d" "$c_0")" 18
      agsbx_ui_kv_row 'MaxRetentionSec：' "目前 ${live_ret}  |  套用 ${app_ret}  |  外部配置 $([ "$ext_ret" = 'yes' ] && printf '%s有（保留）%s' "$c_y" "$c_0" || printf '%s無%s' "$c_d" "$c_0")" 18
    else
      printf '\n[Journald — 2 keys]\n'
      printf '  SystemMaxUse     managed_live=%-8s applied=%-8s external_override=%s\n' \
        "$live_use" "$app_use" "$ext_use"
      printf '  MaxRetentionSec  managed_live=%-8s applied=%-8s external_override=%s\n' \
        "$live_ret" "$app_ret" "$ext_ret"
    fi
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
  IFS=' ' read -r tier mem_mb tcp_max udp_max def_buf <<< "$prof"
  agsbx_ui_step_note "正在套用網路 sysctl 參數調優（檔位: ${tier} / ${mem_mb} MiB）..."

  if command -v sysctl >/dev/null 2>&1; then
    avail_cc=$(_agsbx_tune_sysctl_read 'net.ipv4.tcp_available_congestion_control' 2>/dev/null) || avail_cc=''
    case " ${avail_cc} " in
      *' bbr '*) bbr_avail='yes' ;;
    esac
  fi

  local human=0 c_c='' c_g='' c_y='' c_d='' c_0=''
  if agsbx_ui_is_human; then human=1; fi
  if [ "$human" -eq 1 ] && agsbx_tty_supports_color 1; then
    c_c=$'\033[36m'; c_g=$'\033[32m'; c_y=$'\033[33m'; c_d=$'\033[2m'; c_0=$'\033[0m'
  fi

  if [ "$human" -eq 1 ]; then
    agsbx_ui_subsection "系統調優逐項預覽（唯讀 | scope=${scope}）"
    agsbx_ui_kv_row '記憶體檔位：' "${tier} (${mem_mb} MiB)  |  BBR 核心模組：$([ "$bbr_avail" = 'yes' ] && printf '%s可用%s' "$c_g" "$c_0" || printf '%s不可用%s' "$c_y" "$c_0")" 14
  else
    printf 'System Tuning Preview (scope=%s, read-only)\n' "$scope"
    printf 'RAM Profile: tier=%s mem_mb=%s  |  bbr_loaded=%s\n' "$tier" "$mem_mb" "$bbr_avail"
  fi

  if [ "$scope" = 'net' ] || [ "$scope" = 'all' ]; then
    if [ "$human" -eq 1 ]; then
      printf '\n  %s%-34s %-18s %-18s %s%s\n' "$c_c" '網路 sysctl 鍵' '目前值' '目標值' '動作' "$c_0"
      printf '  %s%-34s %-18s %-18s %s%s\n' "$c_d" '----------------------------------' '------------------' '------------------' '--------------' "$c_0"
    else
      printf '\n[Net sysctl — 19 keys preview]\n'
    fi
    if ! command -v sysctl >/dev/null 2>&1; then
      if [ "$human" -eq 1 ]; then
        agsbx_ui_warn_line '主機未安裝 sysctl，已略過（請手動安裝 procps）。'
      else
        printf '  [SKIP] sysctl unavailable on this host (install procps manually; D-3)\n'
      fi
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
        if [ "$human" -eq 1 ]; then
          local r_disp=''
          case "$reason" in
            apply)                    r_disp="${c_g}將套用${c_0}" ;;
            unchanged)                r_disp="${c_d}已達目標${c_0}" ;;
            skip:already_higher)      r_disp="${c_d}原值更高（略過）${c_0}" ;;
            skip:bbr_unavailable)     r_disp="${c_y}無 BBR（略過）${c_0}" ;;
            skip:sysctl_unavailable)  r_disp="${c_y}不可讀（略過）${c_0}" ;;
            *)                        r_disp="${c_d}${reason}${c_0}" ;;
          esac
          printf '  %-34s %-18s %-18s %s\n' "$k" "$cur_v" "$target_v" "$r_disp"
        else
          printf '  %-34s cur=%-20s target=%-20s [%s]\n' "$k" "$cur_v" "$target_v" "$reason"
        fi
      done
    fi
  fi

  if [ "$scope" = 'journald' ] || [ "$scope" = 'all' ]; then
    if [ "$human" -eq 1 ]; then
      agsbx_ui_subsection 'systemd-journald 預覽（2 鍵）'
    else
      printf '\n[Journald — 2 keys preview]\n'
    fi
    be=$(agsbx_svc_backend 2>/dev/null) || be='noinit'
    if [ "$be" != 'systemd' ]; then
      if [ "$human" -eq 1 ]; then
        agsbx_ui_note "目前服務管理為 ${be}，僅 systemd 環境套用 journald 上限。"
      else
        printf '  [SKIP] init backend is %s (journald tuning applies to systemd only)\n' "$be"
      fi
    else
      jrn_f=$(_agsbx_tune_journald_file)
      ext_pair=$(_agsbx_tune_journald_external_check)
      ext_use="${ext_pair%% *}"
      ext_ret="${ext_pair##* }"
      live_use=$(_agsbx_tune_journald_read_key "$jrn_f" 'SystemMaxUse' 2>/dev/null) || live_use='unset'
      live_ret=$(_agsbx_tune_journald_read_key "$jrn_f" 'MaxRetentionSec' 2>/dev/null) || live_ret='unset'
      if [ "$human" -eq 1 ]; then
        agsbx_ui_kv_row 'SystemMaxUse：'    "目前 ${live_use} -> 目標 ${_AGSBX_TUNE_JRN_TARGET_USE}  $([ "$ext_use" = 'yes' ] && printf '%s[外部配置覆寫，保留]%s' "$c_y" "$c_0" || printf '%s[將套用]%s' "$c_g" "$c_0")" 18
        agsbx_ui_kv_row 'MaxRetentionSec：' "目前 ${live_ret} -> 目標 ${_AGSBX_TUNE_JRN_TARGET_RET}  $([ "$ext_ret" = 'yes' ] && printf '%s[外部配置覆寫，保留]%s' "$c_y" "$c_0" || printf '%s[將套用]%s' "$c_g" "$c_0")" 18
      else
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
    agsbx_ui_step "正在套用獨立系統調優（範圍: ${scope}）..."
    agsbx_sys_tuning_apply "$scope" || rc=$?
    if [ "$rc" -eq 0 ]; then
      agsbx_log_ok_dual \
        "獨立系統調優已套用完成（範圍: ${scope}）" \
        "system tuning applied cleanly (scope=${scope})"
    fi
  else
    agsbx_ui_step "正在還原未修改的獨立系統調優（範圍: ${scope}）..."
    agsbx_sys_tuning_restore "$scope" || rc=$?
    if [ "$rc" -eq 0 ]; then
      agsbx_log_ok_dual \
        "獨立系統調優還原完成（範圍: ${scope}）" \
        "system tuning restore completed (scope=${scope})"
    fi
  fi

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return "$rc"
}

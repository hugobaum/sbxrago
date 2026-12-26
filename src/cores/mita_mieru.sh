# Airgosbx dev2 — L4B Mita / Mieru System Package Core Provider (P4/S4.3)
# Registers all 5 fail-closed hooks (render, validate, health, export, inventory).
# Enforces:
# - Strict systemd + deb|rpm + amd64|arm64 platform gate (exit 6 otherwise)
# - Single managed resource manifest & unmanaged-residue refusal (VPS-01, VPS-02)
# - Four-state RPC status (0=RUNNING, 1=IDLE, 2=UNKNOWN — NEVER treats UNKNOWN as IDLE; R3-11/R3-23)
# - Disk-state runtime health check across single port & port ranges (R3-04) + #36 bridge check
# - Strict hot-reload comparison across ALL portBindings[] and full egress subtree (R3-10)
# - Verified local rollback package cache (Boundary #12) and full dpkg/rpm error logging (VPS-01)

[ -n "${_AGSBX_MOD_CORES_MITA_LOADED:-}" ] && return 0
_AGSBX_MOD_CORES_MITA_LOADED=1

AGSBX_MITA_ETC_DIR="${AGSBX_MITA_ETC_DIR:-/etc/mita}"
AGSBX_MITA_VAR_LIB_DIR="${AGSBX_MITA_VAR_LIB_DIR:-/var/lib/mita}"
AGSBX_MITA_VAR_RUN_DIR="${AGSBX_MITA_VAR_RUN_DIR:-/var/run/mita}"
AGSBX_MITA_LEGACY_SOCK="${AGSBX_MITA_LEGACY_SOCK:-/var/run/mita.sock}"
AGSBX_MITA_WAIT_TRIES="${AGSBX_MITA_WAIT_TRIES:-25}"
AGSBX_MITA_POLL_SLEEP="${AGSBX_MITA_POLL_SLEEP:-0.25}"

# --- 1. Platform Gate, Package Detection & Four-State RPC ---

agsbx_core_mita_detect_pkg_fmt() {
  if [ -n "${AGSBX_MITA_PKG_FMT:-}" ]; then
    case "$AGSBX_MITA_PKG_FMT" in
      deb|rpm) printf '%s\n' "$AGSBX_MITA_PKG_FMT"; return 0 ;;
      *) return "${AGSBX_EXIT_PLATFORM_ERR:-6}" ;;
    esac
  fi
  if command -v dpkg >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1; then
    printf 'deb\n'
    return 0
  fi
  if command -v rpm >/dev/null 2>&1; then
    printf 'rpm\n'
    return 0
  fi
  return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
}

agsbx_core_mita_require_platform() {
  local be='' arch='' fmt=''

  be=$(agsbx_svc_backend 2>/dev/null) || be='unknown'
  if [ "$be" != 'systemd' ]; then
    agsbx_log_err "Mieru/Mita requires systemd init backend (current: ${be})"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  arch=$(agsbx_sys_detect_arch 2>/dev/null) || arch='unknown'
  case "$arch" in
    amd64|arm64) ;;
    *)
      agsbx_log_err "Mieru/Mita supports amd64 and arm64 only (current: ${arch})"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      ;;
  esac
  fmt=$(agsbx_core_mita_detect_pkg_fmt) || {
    agsbx_log_err "Mieru/Mita requires dpkg (deb) or rpm package manager"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  }
  return 0
}

# Tri-state check whether `mita` system package is currently installed: 0=yes, 1=no, 2=error
agsbx_core_mita_pkg_installed() {
  local fmt="${1:-}"
  local st='' rc=0

  [ -n "$fmt" ] || fmt=$(agsbx_core_mita_detect_pkg_fmt 2>/dev/null) || return 2
  case "$fmt" in
    deb)
      command -v dpkg-query >/dev/null 2>&1 || return 2
      st=$(LC_ALL=C agsbx_http_run_clean_env dpkg-query -W -f='${Status}\n' mita 2>/dev/null) || rc=$?
      if [ "$rc" -eq 0 ]; then
        case "$st" in
          *'install ok installed'*) return 0 ;;
        esac
      fi
      return 1
      ;;
    rpm)
      command -v rpm >/dev/null 2>&1 || return 2
      agsbx_http_run_clean_env rpm -q mita >/dev/null 2>&1 || rc=$?
      [ "$rc" -eq 0 ] && return 0
      return 1
      ;;
    *) return 2 ;;
  esac
}

# Read installed Mita version preserving full prerelease suffix (e.g. 3.40.0 or 3.41.0-rc1)
agsbx_core_mita_installed_version() {
  local fmt="${1:-}"
  local out='' ver=''

  if command -v mita >/dev/null 2>&1; then
    out=$(LC_ALL=C agsbx_http_run_clean_env mita version 2>/dev/null 8>&- 9>&-) || out=''
    ver=$(printf '%s\n' "$out" | LC_ALL=C awk '
      {
        for (i = 1; i <= NF; i++) {
          t = $i
          sub(/^v/, "", t)
          if (t ~ /^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$/) {
            print t
            exit
          }
        }
      }
    ')
    if [ -n "$ver" ] && agsbx_semver_valid "$ver"; then
      printf '%s\n' "$ver"
      return 0
    fi
  fi

  [ -n "$fmt" ] || fmt=$(agsbx_core_mita_detect_pkg_fmt 2>/dev/null) || return 1
  case "$fmt" in
    deb)
      ver=$(LC_ALL=C agsbx_http_run_clean_env dpkg-query -W -f='${Version}\n' mita 2>/dev/null) || ver=''
      ver="${ver#*:}"
      ver="${ver#v}"
      ;;
    rpm)
      ver=$(LC_ALL=C agsbx_http_run_clean_env rpm -q --qf '%{VERSION}\n' mita 2>/dev/null) || ver=''
      ver="${ver#v}"
      ;;
  esac
  if [ -n "$ver" ] && agsbx_semver_valid "$ver"; then
    printf '%s\n' "$ver"
    return 0
  fi
  return 1
}

# Four-state RPC status (R3-11 / R3-23):
#   prints RUNNING (rc=0) | IDLE (rc=1) | UNKNOWN (rc=2)
#   ANY RPC failure, missing tool, or unrecognized output returns 2 (UNKNOWN) — NEVER IDLE!
agsbx_core_mita_rpc_status() {
  local out='' rc=0

  if ! command -v mita >/dev/null 2>&1; then
    printf 'UNKNOWN\n'
    return 2
  fi
  out=$(LC_ALL=C agsbx_http_run_clean_env mita status 2>&1 8>&- 9>&-) || rc=$?
  if [ "$rc" -ne 0 ]; then
    printf 'UNKNOWN\n'
    return 2
  fi
  case "$out" in
    *'NOT RUNNING'*|*'not running'*|*'NOT_RUNNING'*|*'not_running'*|*IDLE*|*STOPPED*|*stopped*)
      printf 'IDLE\n'
      return 1
      ;;
    *RUNNING*)
      printf 'RUNNING\n'
      return 0
      ;;
    *)
      printf 'UNKNOWN\n'
      return 2
      ;;
  esac
}

_agsbx_mita_wait_daemon() {
  local max_tries="${AGSBX_MITA_WAIT_TRIES:-25}"
  local sleep_sec="${AGSBX_MITA_POLL_SLEEP:-0.25}"
  local i=0 st='' rc=0

  agsbx_ui_wait_start '正在等待 Mita 系統背景服務就緒（就緒後立即退出）' 0
  while [ "$i" -lt "$max_tries" ]; do
    rc=0
    st=$(agsbx_core_mita_rpc_status) || rc=$?
    if [ "$rc" -eq 0 ] || [ "$rc" -eq 1 ]; then
      agsbx_ui_wait_end ok 'Mita 系統背景服務已就緒'
      return 0
    fi
    i=$(( i + 1 ))
    agsbx_ui_wait_tick 0
    sleep "$sleep_sec" 2>/dev/null || sleep 1
  done
  agsbx_ui_wait_end fail '等待 Mita 背景服務就緒逾時'
  return 1
}

_agsbx_mita_wait_running() {
  local max_tries="${AGSBX_MITA_WAIT_TRIES:-25}"
  local sleep_sec="${AGSBX_MITA_POLL_SLEEP:-0.25}"
  local i=0 st='' rc=0

  agsbx_ui_wait_start '正在等待 Mieru 代理進入 RUNNING 狀態（啟動後立即退出）' 0
  while [ "$i" -lt "$max_tries" ]; do
    rc=0
    st=$(agsbx_core_mita_rpc_status) || rc=$?
    if [ "$rc" -eq 0 ] && [ "$st" = 'RUNNING' ]; then
      agsbx_ui_wait_end ok 'Mieru 代理已進入 RUNNING 狀態'
      return 0
    fi
    i=$(( i + 1 ))
    agsbx_ui_wait_tick 0
    sleep "$sleep_sec" 2>/dev/null || sleep 1
  done
  agsbx_ui_wait_end fail '等待 Mieru 代理進入 RUNNING 狀態逾時'
  return 1
}

# --- 2. Ownership, Unmanaged Residue Preflight & Package Cache ---

agsbx_core_mita_is_managed() {
  local file="${AGSBX_FILE_STATE_MITA:-}"
  local val=''
  [ -n "$file" ] && [ -f "$file" ] && [ ! -L "$file" ] || return 1
  agsbx_kv_load "$file" MITA_OWN_CHK 'mita_state' 1 2>/dev/null || return 2
  _agsbx_kv_get_into MITA_OWN_CHK 'managed' val || val='no'
  [ "$val" = 'yes' ] && return 0
  return 1
}

# Refuse taking over any pre-existing unmanaged Mita installation/residue (VPS-01/VPS-02)
agsbx_core_mita_preflight_residue() {
  local fmt="${1:-}"
  local own_rc=0 pkg_rc=0 svc_st='' svc_rc=0

  agsbx_core_mita_is_managed || own_rc=$?
  if [ "$own_rc" -eq 0 ]; then
    return 0
  elif [ "$own_rc" -eq 2 ]; then
    agsbx_log_err "corrupted ${AGSBX_FILE_STATE_MITA}; refusing to continue"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  [ -n "$fmt" ] || fmt=$(agsbx_core_mita_detect_pkg_fmt 2>/dev/null) || fmt=''
  if [ -n "$fmt" ]; then
    agsbx_core_mita_pkg_installed "$fmt" || pkg_rc=$?
    if [ "$pkg_rc" -eq 0 ]; then
      agsbx_log_err "unmanaged system package 'mita' is already installed; refusing takeover"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi
  if command -v mita >/dev/null 2>&1; then
    agsbx_log_err "unmanaged 'mita' binary found on PATH; refusing takeover"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ -e "${AGSBX_MITA_ETC_DIR}/server.conf.pb" ] || [ -L "${AGSBX_MITA_ETC_DIR}/server.conf.pb" ] \
    || [ -e "${AGSBX_MITA_VAR_RUN_DIR}/mita.sock" ] || [ -e "${AGSBX_MITA_LEGACY_SOCK}" ]; then
    agsbx_log_err "unmanaged Mita state/socket residue detected under ${AGSBX_MITA_ETC_DIR} or ${AGSBX_MITA_VAR_RUN_DIR}; refusing takeover"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  svc_st=$(agsbx_svc_status mita 2>/dev/null) || svc_rc=$?
  if [ "$svc_rc" -eq 0 ] && [ "$svc_st" = 'active' ]; then
    agsbx_log_err "unmanaged mita.service is currently active; refusing takeover"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# Log dpkg/rpm command output to logs/mita-pkg.log (VPS-01: never swallow errors)
_agsbx_mita_run_pkg_cmd() {
  local label="${1:-pkg}"
  shift || return 2
  local log_file="${AGSBX_DIR_LOGS:?}/mita-pkg.log"
  local tmp_out='' rc=0

  agsbx_fs_ensure_dir "${AGSBX_DIR_LOGS}" 0700 "${AGSBX_ROOT:-${AGSBX_DIR_LOGS}}" || return 1
  tmp_out=$(mktemp "${TMPDIR:-/tmp}/.agsbx-mita-pkg.XXXXXX") || return 1
  chmod 0600 -- "$tmp_out" || { rm -f -- "$tmp_out"; return 1; }

  agsbx_ui_run_with_wait "正在執行 Mita 系統套件操作 (${label})，請稍候" 0 "$tmp_out" \
    agsbx_http_run_clean_env "$@" || rc=$?
  {
    printf '=== [%s] %s (rc=%s) ===\n' "$(LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || printf 'utc')" "$label" "$rc"
    cat -- "$tmp_out"
    printf '\n'
  } >> "$log_file" 2>/dev/null || true
  chmod 0600 -- "$log_file" 2>/dev/null || true

  if [ "$rc" -ne 0 ]; then
    agsbx_log_err "Mita package command '${label}' failed (rc=${rc}); full output logged to ${log_file}"
  else
    agsbx_ui_step_ok "Mita 系統套件操作完成 (${label})"
  fi
  rm -f -- "$tmp_out"
  return "$rc"
}

agsbx_core_mita_install_pkg_file() {
  local pkg_file="${1:-}"
  local fmt="${2:-}"

  [ -n "$pkg_file" ] && [ -f "$pkg_file" ] && [ ! -L "$pkg_file" ] || return 3
  [ -n "$fmt" ] || fmt=$(agsbx_core_mita_detect_pkg_fmt) || return $?
  case "$fmt" in
    deb) _agsbx_mita_run_pkg_cmd 'dpkg -i' dpkg -i "$pkg_file" ;;
    rpm) _agsbx_mita_run_pkg_cmd 'rpm -Uvh' rpm -Uvh --replacepkgs --oldpackage "$pkg_file" ;;
    *)   return "${AGSBX_EXIT_PLATFORM_ERR:-6}" ;;
  esac
}

# Cache verified package + .sha256 under state/mita-pkg/ so `upm` has a local rollback package (#12)
agsbx_core_mita_cache_pkg() {
  local src_pkg="${1:-}"
  local ver="${2:-}"
  local fmt="${3:-}"
  local cache_dir="${AGSBX_DIR_MITA_PKG_CACHE:-}"
  local base='' dest='' sha=''

  [ -n "$src_pkg" ] && [ -f "$src_pkg" ] && [ ! -L "$src_pkg" ] || return 3
  [ -n "$ver" ] && agsbx_semver_valid "$ver" || return 2
  case "$fmt" in deb|rpm) ;; *) return 2 ;; esac
  [ -n "$cache_dir" ] || return 3

  agsbx_fs_ensure_dir "$cache_dir" 0700 "${AGSBX_ROOT:-$cache_dir}" || return 1
  base="mita_${ver}.${fmt}"
  dest="${cache_dir}/${base}"
  sha=$(agsbx_fs_sha256_file "$src_pkg") || return 1
  cp -- "$src_pkg" "$dest" && chmod 0600 -- "$dest" || return 1
  printf '%s  %s\n' "$sha" "$base" | agsbx_fs_atomic_write_file "${dest}.sha256" 0600 || return 1
  printf '%s\n' "$dest"
  return 0
}

# Verify and print path to locally cached rollback package for exact version+format
agsbx_core_mita_find_verified_cached_pkg() {
  local ver="${1:-}"
  local fmt="${2:-}"
  local cache_dir="${AGSBX_DIR_MITA_PKG_CACHE:-}"
  local base='' pkg='' sha_f='' exp='' act=''

  [ -n "$cache_dir" ] && [ -n "$ver" ] || return 1
  case "$fmt" in deb|rpm) ;; *) return 1 ;; esac
  base="mita_${ver}.${fmt}"
  pkg="${cache_dir}/${base}"
  sha_f="${pkg}.sha256"
  [ -f "$pkg" ] && [ ! -L "$pkg" ] && [ -f "$sha_f" ] && [ ! -L "$sha_f" ] || return 1
  exp=$(LC_ALL=C awk 'NR == 1 { print $1; exit }' "$sha_f" 2>/dev/null) || return 1
  act=$(agsbx_fs_sha256_file "$pkg") || return 1
  [ -n "$exp" ] && [ "$exp" = "$act" ] || return 1
  printf '%s\n' "$pkg"
  return 0
}

# --- 3. Credentials, Traffic Pattern & Managed Secondary Drop-In ---

agsbx_core_mita_valid_cred() {
  local val="${1:-}"
  local byte_len='' rc_ctrl=0
  [ -n "$val" ] || return 1
  agsbx_str_has_ctrl "$val" || rc_ctrl=$?
  [ "$rc_ctrl" -eq 1 ] || return 1
  byte_len=$(LC_ALL=C printf '%s' "$val" | wc -c | LC_ALL=C tr -d ' \t\r\n') || return 1
  [ "$byte_len" -ge 1 ] && [ "$byte_len" -le 64 ]
}

agsbx_core_mita_valid_traffic_pattern() {
  local pat="${1:-}"
  local re_tp='^[A-Za-z0-9+/_=-]+$'
  [ -n "$pat" ] && [ "${#pat}" -le 1024 ] && [[ "$pat" =~ $re_tp ]]
}

agsbx_core_mita_load_creds() {
  local file="${1:-${AGSBX_FILE_SECRET_MIERU:-}}"
  local out_ns="${2:-MITA_CRED}"
  local u='' p='' seed=''

  [ -n "$file" ] && [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 3
  agsbx_kv_load "$file" "$out_ns" 'mieru_credentials' 1 || return 3
  _agsbx_kv_get_into "$out_ns" 'username' u || return 3
  _agsbx_kv_get_into "$out_ns" 'password' p || return 3
  _agsbx_kv_get_into "$out_ns" 'traffic_seed' seed || return 3
  agsbx_core_mita_valid_cred "$u" && agsbx_core_mita_valid_cred "$p" || return 3
  case "$seed" in
    ''|*[!0-9]*) return 3 ;;
    *) [ "$seed" -ge 1 ] && [ "$seed" -le 2147483647 ] || return 3 ;;
  esac
  return 0
}

# Stage secrets/mieru.kv (reusing valid existing credentials & traffic_seed on rep)
agsbx_core_mita_prepare_creds() {
  local dest_kv="${1:-}"
  local existing_kv="${2:-}"
  local u='' p='' seed='' old_ok='no'

  [ -n "$dest_kv" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if [ -n "$existing_kv" ] && [ -f "$existing_kv" ] && [ ! -L "$existing_kv" ]; then
    if agsbx_core_mita_load_creds "$existing_kv" MITA_OLD_CRED 2>/dev/null; then
      old_ok='yes'
    fi
  fi

  if [ "$(agsbx_opt_state 'mieruuser')" = 'value' ]; then
    u=$(agsbx_opt_get 'mieruuser') || return 2
  elif [ "$old_ok" = 'yes' ]; then
    _agsbx_kv_get_into MITA_OLD_CRED 'username' u || u=''
  fi
  [ -n "$u" ] || { u=$(agsbx_secrets_rand_hex 10) || return 1; }

  if [ "$(agsbx_opt_state 'mierupass')" = 'value' ]; then
    p=$(agsbx_opt_get 'mierupass') || return 2
  elif [ "$old_ok" = 'yes' ]; then
    _agsbx_kv_get_into MITA_OLD_CRED 'password' p || p=''
  fi
  [ -n "$p" ] || { p=$(agsbx_secrets_rand_hex 10) || return 1; }

  if [ "$old_ok" = 'yes' ]; then
    _agsbx_kv_get_into MITA_OLD_CRED 'traffic_seed' seed || seed=''
  fi
  if [ -z "$seed" ]; then
    local raw_hex='' raw_u=''
    raw_hex=$(agsbx_secrets_rand_hex 4 2>/dev/null) || raw_hex=''
    if [ "${#raw_hex}" -ge 7 ] && agsbx_is_hex "$raw_hex"; then
      raw_u=$(( 16#${raw_hex:0:7} ))
    else
      raw_u=$(( (RANDOM * 32768) + RANDOM + 1 ))
    fi
    seed=$(( (raw_u % 2147483647) + 1 ))
  fi

  if ! agsbx_core_mita_valid_cred "$u" || ! agsbx_core_mita_valid_cred "$p"; then
    agsbx_log_err "Mieru username and password must be 1..64 UTF-8 bytes without control characters"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  agsbx_kv_clear MITA_NEW_CRED || return 1
  agsbx_kv_set MITA_NEW_CRED 'password' "$p" || return 1
  agsbx_kv_set MITA_NEW_CRED 'traffic_seed' "$seed" || return 1
  agsbx_kv_set MITA_NEW_CRED 'username' "$u" || return 1
  agsbx_kv_write "$dest_kv" MITA_NEW_CRED 'mieru_credentials' 1 0600
}

# Export and verify Mita one-way traffic pattern (returns pattern on stdout)
agsbx_core_mita_export_traffic_pattern() {
  local pat=''
  command -v mita >/dev/null 2>&1 || return 3
  pat=$(LC_ALL=C agsbx_http_run_clean_env mita export traffic-pattern 2>/dev/null 8>&- 9>&- | LC_ALL=C tr -d ' \t\r\n') || return 1
  if ! agsbx_core_mita_valid_traffic_pattern "$pat"; then
    agsbx_log_err "Mita exported invalid traffic-pattern"
    return 1
  fi
  if ! agsbx_http_run_clean_env mita explain traffic-pattern "$pat" >/dev/null 2>&1 8>&- 9>&-; then
    agsbx_log_err "Mita failed verifying exported traffic-pattern"
    return 1
  fi
  printf '%s\n' "$pat"
  return 0
}

# Managed systemd drop-in for Mita secondary Sing-box bridge dependency (# AIRGOSBX_MITA_SECONDARY)
_agsbx_mita_sec_dropin_dir() {
  printf '%s/mita.service.d\n' "${AGSBX_SYSTEMD_UNIT_DIR:-/etc/systemd/system}"
}

_agsbx_mita_sec_dropin_file() {
  printf '%s/mita.service.d/agsbx-secondary.conf\n' "${AGSBX_SYSTEMD_UNIT_DIR:-/etc/systemd/system}"
}

_agsbx_mita_sec_dropin_is_managed() {
  local dir='' file='' line=''
  dir=$(_agsbx_mita_sec_dropin_dir)
  file=$(_agsbx_mita_sec_dropin_file)
  [ ! -L "$dir" ] && [ ! -L "$file" ] || return 3
  if [ ! -e "$file" ]; then
    return 1
  fi
  [ -f "$file" ] && [ -r "$file" ] || return 3
  while IFS= read -r line || [ -n "$line" ]; do
    if [ "$line" = '# AIRGOSBX_MITA_SECONDARY' ]; then
      return 0
    fi
  done < "$file"
  return 3
}

agsbx_core_mita_snapshot_dep() {
  local snap_dir="${1:-}"
  local file='' own_rc=0 existed='no'

  [ -n "$snap_dir" ] || return 2
  agsbx_fs_ensure_dir "$snap_dir" 0700 "${AGSBX_ROOT:-$snap_dir}" || return 1
  file=$(_agsbx_mita_sec_dropin_file)
  _agsbx_mita_sec_dropin_is_managed || own_rc=$?
  if [ "$own_rc" -eq 3 ]; then
    agsbx_log_err "foreign or symlink Mita drop-in detected at ${file}; refusing overwrite"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ "$own_rc" -eq 0 ]; then
    existed='yes'
    cp -- "$file" "${snap_dir}/dropin.orig" && chmod 0600 -- "${snap_dir}/dropin.orig" || return 1
  fi
  agsbx_kv_clear MITA_DSNAP || return 1
  agsbx_kv_set MITA_DSNAP 'existed' "$existed" || return 1
  agsbx_kv_write "${snap_dir}/dep.kv" MITA_DSNAP 'mita_dep_snapshot' 1 0600
}

agsbx_core_mita_apply_dep() {
  local mode="${1:-off}"
  local dir='' file='' own_rc=0 sb_unit=''

  dir=$(_agsbx_mita_sec_dropin_dir)
  file=$(_agsbx_mita_sec_dropin_file)
  _agsbx_mita_sec_dropin_is_managed || own_rc=$?
  if [ "$own_rc" -eq 3 ]; then
    agsbx_log_err "foreign or symlink Mita drop-in detected at ${file}; refusing modification"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "$mode" = 'bridge' ]; then
    sb_unit=$(AGSBX_SERVICE_BACKEND='systemd' agsbx_svc_unit_name 'singbox') || sb_unit='agsbx-singbox.service'
    mkdir -p -- "$dir" || return 1
    {
      printf '# AIRGOSBX_MITA_SECONDARY\n'
      printf '[Unit]\n'
      printf 'Wants=%s\n' "$sb_unit"
      printf 'After=%s\n' "$sb_unit"
    } | agsbx_fs_atomic_write_file "$file" 0644 || return 1
    _AGSBX_SVC_DAEMON_RELOAD_NEEDED=1
  elif [ "$own_rc" -eq 0 ]; then
    agsbx_fs_safe_remove_file "$file" || return 1
    rmdir -- "$dir" 2>/dev/null || true
    _AGSBX_SVC_DAEMON_RELOAD_NEEDED=1
  fi
  return 0
}

agsbx_core_mita_restore_dep() {
  local snap_dir="${1:-}"
  local dir='' file='' existed='no'

  [ -f "${snap_dir}/dep.kv" ] || return 1
  agsbx_kv_load "${snap_dir}/dep.kv" MITA_DRSNAP 'mita_dep_snapshot' 1 || return 1
  _agsbx_kv_get_into MITA_DRSNAP 'existed' existed || existed='no'
  dir=$(_agsbx_mita_sec_dropin_dir)
  file=$(_agsbx_mita_sec_dropin_file)

  if [ "$existed" = 'yes' ] && [ -f "${snap_dir}/dropin.orig" ]; then
    mkdir -p -- "$dir" || return 1
    agsbx_fs_atomic_write_file "$file" 0644 < "${snap_dir}/dropin.orig" || return 1
    _AGSBX_SVC_DAEMON_RELOAD_NEEDED=1
  else
    local own_rc=0
    _agsbx_mita_sec_dropin_is_managed || own_rc=$?
    if [ "$own_rc" -eq 0 ]; then
      agsbx_fs_safe_remove_file "$file" || return 1
      rmdir -- "$dir" 2>/dev/null || true
      _AGSBX_SVC_DAEMON_RELOAD_NEEDED=1
    fi
  fi
  return 0
}

# --- 4. Transaction Custom Hooks for Mita Package Cutover & Rollback (#12) ---

_agsbx_mita_user_exists() {
  if command -v getent >/dev/null 2>&1; then
    getent passwd mita >/dev/null 2>&1
    return $?
  fi
  id -u mita >/dev/null 2>&1
}

_agsbx_mita_group_exists() {
  if command -v getent >/dev/null 2>&1; then
    getent group mita >/dev/null 2>&1
    return $?
  fi
  LC_ALL=C awk -F: '$1 == "mita" { ok=1; exit } END { exit (ok ? 0 : 1) }' /etc/group 2>/dev/null
}

agsbx_core_mita_snapshot_pkg() {
  local snap_dir="${1:-}"
  local rb_pkg="${2:-}"
  local fmt='' pkg_rc=0 was_inst='no' prev_ver='' rpc_st='UNKNOWN' rpc_rc=0
  local had_pb='no' pb_file="${AGSBX_MITA_ETC_DIR}/server.conf.pb"
  local had_u='no' had_g='no' rb_sha=''

  [ -n "$snap_dir" ] || return 2
  agsbx_fs_ensure_dir "$snap_dir" 0700 "${AGSBX_ROOT:-$snap_dir}" || return 1
  fmt=$(agsbx_core_mita_detect_pkg_fmt) || return $?

  agsbx_core_mita_pkg_installed "$fmt" || pkg_rc=$?
  if [ "$pkg_rc" -eq 0 ]; then
    was_inst='yes'
    prev_ver=$(agsbx_core_mita_installed_version "$fmt" 2>/dev/null) || prev_ver=''
    rpc_st=$(agsbx_core_mita_rpc_status) || rpc_rc=$?
  fi
  _agsbx_mita_user_exists && had_u='yes'
  _agsbx_mita_group_exists && had_g='yes'

  if [ -f "$pb_file" ] && [ ! -L "$pb_file" ]; then
    cp -- "$pb_file" "${snap_dir}/server.conf.pb.orig" && chmod 0600 -- "${snap_dir}/server.conf.pb.orig" || return 1
    had_pb='yes'
  fi
  if [ -n "$rb_pkg" ] && [ -f "$rb_pkg" ] && [ ! -L "$rb_pkg" ]; then
    rb_sha=$(agsbx_fs_sha256_file "$rb_pkg") || return 1
  fi

  agsbx_kv_clear MITA_PSNAP || return 1
  agsbx_kv_set MITA_PSNAP 'had_conf_pb' "$had_pb" || return 1
  agsbx_kv_set MITA_PSNAP 'had_group' "$had_g" || return 1
  agsbx_kv_set MITA_PSNAP 'had_user' "$had_u" || return 1
  agsbx_kv_set MITA_PSNAP 'pkg_fmt' "$fmt" || return 1
  agsbx_kv_set MITA_PSNAP 'prev_rpc_state' "$rpc_st" || return 1
  agsbx_kv_set MITA_PSNAP 'prev_ver' "$prev_ver" || return 1
  agsbx_kv_set MITA_PSNAP 'rollback_pkg' "$rb_pkg" || return 1
  agsbx_kv_set MITA_PSNAP 'rollback_pkg_sha' "$rb_sha" || return 1
  agsbx_kv_set MITA_PSNAP 'was_installed' "$was_inst" || return 1
  agsbx_kv_write "${snap_dir}/pkg.kv" MITA_PSNAP 'mita_pkg_snapshot' 1 0600
}

_agsbx_mita_apply_config_cli() {
  local cfg="${1:-}"
  local err_f='' rc=0
  [ -f "$cfg" ] && [ ! -L "$cfg" ] || return 3
  err_f=$(mktemp "${TMPDIR:-/tmp}/.agsbx-mita-cfg.XXXXXX") || return 1
  chmod 0600 -- "$err_f" || { rm -f -- "$err_f"; return 1; }
  agsbx_http_run_clean_env mita apply config "$cfg" >/dev/null 2>"$err_f" 8>&- 9>&- || rc=$?
  rm -f -- "$err_f"
  if [ "$rc" -ne 0 ]; then
    agsbx_log_err "mita apply config failed (rc=${rc}; raw error redacted to protect credentials)"
    return 1
  fi
  return 0
}

# Stage 4 cutover action for Mita package + daemon + config
# Args: $1=op(install_pkg|config_only|upgrade_pkg), $2=pkg_file(opt), $3=pkg_fmt(opt), $4=cfg_json(opt)
agsbx_core_mita_apply_pkg() {
  local op="${1:-install_pkg}"
  local pkg_file="${2:-}"
  local fmt="${3:-}"
  local cfg_json="${4:-${AGSBX_DIR_CONFIG:-}/mita.json}"
  local pre_rpc='IDLE' pre_rc=0

  [ -n "$fmt" ] || fmt=$(agsbx_core_mita_detect_pkg_fmt) || return $?
  case "$op" in
    install_pkg)
      agsbx_core_mita_install_pkg_file "$pkg_file" "$fmt" || return $?
      agsbx_svc_daemon_reload_if_needed 'force' || true
      agsbx_svc_enable mita || return 1
      agsbx_svc_start mita || return 1
      _agsbx_mita_wait_daemon || { agsbx_log_err "mita daemon did not become ready after package install"; return 1; }
      _agsbx_mita_apply_config_cli "$cfg_json" || return 1
      agsbx_http_run_clean_env mita stop >/dev/null 2>&1 8>&- 9>&- || true
      agsbx_http_run_clean_env mita start >/dev/null 2>&1 8>&- 9>&- || return 1
      _agsbx_mita_wait_running || { agsbx_log_err "Mieru proxy failed to enter RUNNING state"; return 1; }
      ;;
    config_only)
      agsbx_svc_enable mita || return 1
      agsbx_svc_start mita || return 1
      _agsbx_mita_wait_daemon || { agsbx_log_err "mita daemon did not become ready"; return 1; }
      _agsbx_mita_apply_config_cli "$cfg_json" || return 1
      agsbx_http_run_clean_env mita stop >/dev/null 2>&1 8>&- 9>&- || true
      agsbx_http_run_clean_env mita start >/dev/null 2>&1 8>&- 9>&- || return 1
      _agsbx_mita_wait_running || { agsbx_log_err "Mieru proxy failed to enter RUNNING state"; return 1; }
      ;;
    upgrade_pkg)
      pre_rpc=$(agsbx_core_mita_rpc_status) || pre_rc=$?
      if [ "$pre_rc" -eq 2 ]; then
        agsbx_log_err "Mita RPC state is UNKNOWN before package upgrade; refusing cutover (R3-11)"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      if [ "$pre_rc" -eq 0 ]; then
        agsbx_http_run_clean_env mita stop >/dev/null 2>&1 8>&- 9>&- || true
      fi
      agsbx_core_mita_install_pkg_file "$pkg_file" "$fmt" || return $?
      agsbx_svc_daemon_reload_if_needed 'force' || true
      agsbx_svc_restart mita || return 1
      _agsbx_mita_wait_daemon || { agsbx_log_err "mita daemon failed to recover after package upgrade"; return 1; }
      if [ "$pre_rc" -eq 0 ]; then
        agsbx_http_run_clean_env mita start >/dev/null 2>&1 8>&- 9>&- || return 1
        _agsbx_mita_wait_running || { agsbx_log_err "Mieru proxy failed to re-enter RUNNING state after upm"; return 1; }
      fi
      ;;
    uninstall_pkg)
      agsbx_core_mita_uninstall || return $?
      ;;
    *)
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
  return 0
}

# Rollback Mita package + protobuf/JSON config + running state from Stage 3 snapshot
agsbx_core_mita_restore_pkg() {
  local snap_dir="${1:-}"
  local was_inst='no' fmt='' prev_rpc='IDLE' rb_pkg='' rb_sha='' act_sha='' had_pb='no'
  local pb_file="${AGSBX_MITA_ETC_DIR}/server.conf.pb"
  local had_u='no' had_g='no'

  [ -f "${snap_dir}/pkg.kv" ] || return 1
  agsbx_kv_load "${snap_dir}/pkg.kv" MITA_PRSNAP 'mita_pkg_snapshot' 1 || return 1
  _agsbx_kv_get_into MITA_PRSNAP 'was_installed' was_inst || was_inst='no'
  _agsbx_kv_get_into MITA_PRSNAP 'pkg_fmt' fmt || fmt=''
  _agsbx_kv_get_into MITA_PRSNAP 'prev_rpc_state' prev_rpc || prev_rpc='IDLE'
  _agsbx_kv_get_into MITA_PRSNAP 'rollback_pkg' rb_pkg || rb_pkg=''
  _agsbx_kv_get_into MITA_PRSNAP 'rollback_pkg_sha' rb_sha || rb_sha=''
  _agsbx_kv_get_into MITA_PRSNAP 'had_conf_pb' had_pb || had_pb='no'
  _agsbx_kv_get_into MITA_PRSNAP 'had_user' had_u || had_u='no'
  _agsbx_kv_get_into MITA_PRSNAP 'had_group' had_g || had_g='no'

  if [ "$was_inst" != 'yes' ]; then
    # Package was freshly installed in this failed tx -> purge cleanly
    agsbx_http_run_clean_env mita stop >/dev/null 2>&1 8>&- 9>&- || true
    agsbx_svc_stop mita 2>/dev/null || true
    agsbx_svc_disable mita 2>/dev/null || true
    local p_rc=0
    agsbx_core_mita_pkg_installed "$fmt" || p_rc=$?
    if [ "$p_rc" -eq 0 ]; then
      case "$fmt" in
        deb) _agsbx_mita_run_pkg_cmd 'dpkg -P mita (rollback)' dpkg -P mita || return 1 ;;
        rpm) _agsbx_mita_run_pkg_cmd 'rpm -e mita (rollback)' rpm -e mita || return 1 ;;
      esac
    fi
    _agsbx_mita_cleanup_runtime_residue || return 1
    if [ "$had_u" = 'no' ] && _agsbx_mita_user_exists && command -v userdel >/dev/null 2>&1; then
      agsbx_http_run_clean_env userdel mita >/dev/null 2>&1 || true
    fi
    if [ "$had_g" = 'no' ] && _agsbx_mita_group_exists && command -v groupdel >/dev/null 2>&1; then
      agsbx_http_run_clean_env groupdel mita >/dev/null 2>&1 || true
    fi
    return 0
  fi

  # Previously installed: restore previous package (if rollback_pkg was snapshotted) and config
  agsbx_http_run_clean_env mita stop >/dev/null 2>&1 8>&- 9>&- || true
  if [ -n "$rb_pkg" ]; then
    if [ ! -f "$rb_pkg" ] || [ -L "$rb_pkg" ]; then
      agsbx_log_err "rollback: verified previous Mita package missing: ${rb_pkg}"
      return 1
    fi
    if [ -n "$rb_sha" ]; then
      act_sha=$(agsbx_fs_sha256_file "$rb_pkg") || return 1
      [ "$act_sha" = "$rb_sha" ] || { agsbx_log_err "rollback: previous Mita package digest mismatch"; return 1; }
    fi
    agsbx_core_mita_install_pkg_file "$rb_pkg" "$fmt" || return 1
    agsbx_svc_daemon_reload_if_needed 'force' || true
  fi

  if [ "$had_pb" = 'yes' ] && [ -f "${snap_dir}/server.conf.pb.orig" ]; then
    agsbx_fs_atomic_write_file "$pb_file" 0600 < "${snap_dir}/server.conf.pb.orig" || return 1
  fi
  agsbx_svc_restart mita || return 1
  _agsbx_mita_wait_daemon || return 1
  if [ "$had_pb" != 'yes' ] && [ -f "${AGSBX_DIR_CONFIG:-}/mita.json" ] && [ ! -L "${AGSBX_DIR_CONFIG:-}/mita.json" ]; then
    _agsbx_mita_apply_config_cli "${AGSBX_DIR_CONFIG}/mita.json" || return 1
  fi
  if [ "$prev_rpc" = 'RUNNING' ]; then
    agsbx_http_run_clean_env mita start >/dev/null 2>&1 8>&- 9>&- || return 1
    _agsbx_mita_wait_running || return 1
  fi
  return 0
}

# --- 5. Hook 1: render (`config/mita.json`) ---
# Args: $1=dest_json, $2=secrets_dir(opt), $3=mita_ver(opt), $4=sec_state_dir(opt)
agsbx_core_mita_render() {
  local dest_json="${1:-}"
  local secrets_dir="${2:-${AGSBX_DIR_SECRETS:-}}"
  local mita_ver="${3:-}"
  local sec_state_dir="${4:-${AGSBX_DIR_SECONDARY:-}}"

  local proto='TCP' port='' prange='' mtu='1400' unlock='false' hint='false' idle=''
  local user='' pass='' seed='' ipv_act='' ipv_val='' dns_policy=''
  local egress_json='' adv_json='' binding_json='' ge_rc=0
  local e_u='' e_p='' e_pr='' e_idle=''

  [ -n "$dest_json" ] && [ -n "$secrets_dir" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if ! agsbx_fs_is_safe_abs_path "$dest_json" || [ -L "$dest_json" ] || [ -d "$dest_json" ]; then
    agsbx_log_err "unsafe mita config output path: ${dest_json}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_core_mita_load_creds "${secrets_dir}/mieru.kv" MITA_RND_CRED || {
    agsbx_log_err "missing or invalid ${secrets_dir}/mieru.kv"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  _agsbx_kv_get_into MITA_RND_CRED 'username' user || return 3
  _agsbx_kv_get_into MITA_RND_CRED 'password' pass || return 3
  _agsbx_kv_get_into MITA_RND_CRED 'traffic_seed' seed || return 3

  local mtrans='' munlock='' mhint=''
  _agsbx_kv_get_into SPEC 'mieru.trans' mtrans || mtrans='tcp'
  case "$mtrans" in
    udp|UDP) proto='UDP' ;;
    *)       proto='TCP' ;;
  esac
  _agsbx_kv_get_into SPEC 'mieru.mtu' mtu || mtu='1400'
  _agsbx_kv_get_into SPEC 'mieru.unlock' munlock || munlock='no'
  if [ "$munlock" = 'yes' ] || [ "$munlock" = 'true' ]; then
    unlock='true'
  else
    unlock='false'
  fi
  _agsbx_kv_get_into SPEC 'mieru.hint' mhint || mhint='no'
  if [ "$mhint" = 'yes' ] || [ "$mhint" = 'true' ]; then
    hint='true'
  else
    hint='false'
  fi
  _agsbx_kv_get_into SPEC 'mieru.idle' idle || idle=''
  _agsbx_kv_get_into PLAN 'range.mieru' prange || prange=''
  _agsbx_kv_get_into PLAN 'port.mieru' port || port=''
  case "$port" in
    *-*)
      [ -n "$prange" ] || prange="$port"
      port=''
      ;;
  esac
  [ -n "$prange" ] || _agsbx_kv_get_into SPEC 'mieru.port_range' prange || prange=''

  if [ -n "$prange" ]; then
    _agsbx_json_escape_into "$prange" e_pr || return 1
    binding_json="{\"portRange\": \"${e_pr}\", \"protocol\": \"${proto}\"}"
  elif agsbx_valid_port "$port"; then
    binding_json="{\"port\": ${port}, \"protocol\": \"${proto}\"}"
  else
    agsbx_log_err "missing valid port or portRange for Mieru render"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ -n "$sec_state_dir" ] && [ -f "${sec_state_dir}/index.kv" ] && declare -F agsbx_sec_render_mita_egress >/dev/null 2>&1; then
    egress_json=$(agsbx_sec_render_mita_egress "$sec_state_dir" "$secrets_dir") || return $?
  fi

  # Enforce version capability gates when mita_ver is known
  if [ -n "$mita_ver" ] && agsbx_semver_valid "$mita_ver"; then
    if [ -n "$egress_json" ]; then
      ge_rc=0; agsbx_semver_ge "$mita_ver" '3.40.0' || ge_rc=$?
      if [ "$ge_rc" -ne 0 ]; then
        agsbx_log_err "Mita ${mita_ver} < 3.40.0 does not safely support secondary egress; run 'agsbx upm' first"
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      fi
    fi
    if [ -n "$idle" ]; then
      ge_rc=0; agsbx_semver_ge "$mita_ver" '3.39.0' || ge_rc=$?
      if [ "$ge_rc" -ne 0 ]; then
        agsbx_log_err "Mita ${mita_ver} < 3.39.0 does not support tcpIdleTimeout (mieruidle); run 'agsbx upm' first"
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      fi
    fi
  fi

  _agsbx_kv_get_into SPEC 'ipv.action' ipv_act || ipv_act='keep'
  _agsbx_kv_get_into SPEC 'ipv.value' ipv_val || ipv_val=''
  if [ "$ipv_act" = 'apply' ] || [ -n "$ipv_val" ]; then
    case "$ipv_val" in
      4)     dns_policy='USE_IP_V4_ONLY' ;;
      6)     dns_policy='USE_IP_V6_ONLY' ;;
      '4;6') dns_policy='PREFER_IP_V4' ;;
      '6;4') dns_policy='PREFER_IP_V6' ;;
    esac
  fi

  _agsbx_json_escape_into "$user" e_u || return 1
  _agsbx_json_escape_into "$pass" e_p || return 1

  if [ "$hint" = 'true' ]; then
    adv_json='"userHintIsMandatory": true'
  fi
  if [ -n "$idle" ]; then
    _agsbx_json_escape_into "$idle" e_idle || return 1
    adv_json="${adv_json}${adv_json:+, }\"tcpIdleTimeout\": \"${e_idle}\""
  fi

  {
    printf '{\n'
    if [ "$ipv_val" = '4' ] && [ -n "$mita_ver" ] && agsbx_semver_ge "$mita_ver" '3.37.0' 2>/dev/null; then
      printf '  "listenIPAddress": "0.0.0.0",\n'
    fi
    printf '  "portBindings": [\n'
    printf '    %s\n' "$binding_json"
    printf '  ],\n'
    printf '  "users": [\n'
    printf '    {"name": "%s", "password": "%s"}\n' "$e_u" "$e_p"
    printf '  ],\n'
    if [ -n "$dns_policy" ]; then
      printf '  "dns": {"dualStack": "%s"},\n' "$dns_policy"
    fi
    if [ -n "$egress_json" ]; then
      printf '  "egress": %s,\n' "$egress_json"
    fi
    if [ -n "$adv_json" ]; then
      printf '  "advancedSettings": {%s},\n' "$adv_json"
    fi
    printf '  "loggingLevel": "INFO",\n'
    printf '  "mtu": %s,\n' "$mtu"
    printf '  "trafficPattern": {\n'
    printf '    "seed": %s,\n' "$seed"
    printf '    "unlockAll": %s\n' "$unlock"
    printf '  }\n'
    printf '}\n'
  } | agsbx_fs_atomic_write_file "$dest_json" 0600 || return 1

  if ! agsbx_json_flatten "$dest_json" >/dev/null; then
    agsbx_fs_safe_remove_file "$dest_json" || true
    agsbx_log_err "rendered mita.json failed structural validation"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# --- 6. Hook 2: validate ---
# Single-pass JSON structural + version capability check (+ `mita validate` when available)
agsbx_core_mita_validate() {
  local cfg="${1:-}"
  local mita_ver="${2:-}"
  local flat='' chk_out='' has_egress='no' has_idle='no' ge_rc=0

  if [ -z "$cfg" ] || [ ! -f "$cfg" ] || [ -L "$cfg" ] || [ ! -r "$cfg" ]; then
    agsbx_log_err "mita config missing or unsafe for validation: ${cfg:-<empty>}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  flat=$(agsbx_json_flatten "$cfg") || {
    agsbx_log_err "mita config failed JSON parser check: ${cfg}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  chk_out=$(printf '%s\n' "$flat" | LC_ALL=C awk -F'\t' '
    $1 == "/portBindings/0/protocol" && $2 == "string" && ($3 == "TCP" || $3 == "UDP") { ok_proto = 1 }
    $1 == "/portBindings/0/port" && $2 == "number" { ok_bind = 1 }
    $1 == "/portBindings/0/portRange" && $2 == "string" && $3 ~ /^[0-9]+-[0-9]+$/ { ok_bind = 1 }
    $1 == "/users/0/name" && $2 == "string" && $3 != "" { ok_user = 1 }
    $1 == "/users/0/password" && $2 == "string" && $3 != "" { ok_pass = 1 }
    $1 == "/trafficPattern/seed" && $2 == "number" { ok_seed = 1 }
    $1 ~ /^\/egress\// { has_egress = 1 }
    $1 == "/advancedSettings/tcpIdleTimeout" { has_idle = 1 }
    END {
      if (!(ok_proto && ok_bind && ok_user && ok_pass && ok_seed)) exit 1
      print (has_egress ? "yes" : "no") "\t" (has_idle ? "yes" : "no")
    }
  ') || {
    agsbx_log_err "mita config missing required portBindings/users/trafficPattern fields"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  has_egress="${chk_out%%	*}"
  has_idle="${chk_out#*	}"
  if [ -z "$mita_ver" ] && command -v mita >/dev/null 2>&1; then
    mita_ver=$(agsbx_core_mita_installed_version 2>/dev/null) || mita_ver=''
  fi
  if [ -n "$mita_ver" ] && agsbx_semver_valid "$mita_ver"; then
    if [ "$has_egress" = 'yes' ]; then
      ge_rc=0; agsbx_semver_ge "$mita_ver" '3.40.0' || ge_rc=$?
      if [ "$ge_rc" -ne 0 ]; then
        agsbx_log_err "mita.json uses egress which requires Mita >= 3.40.0 (installed: ${mita_ver})"
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      fi
    fi
    if [ "$has_idle" = 'yes' ]; then
      ge_rc=0; agsbx_semver_ge "$mita_ver" '3.39.0' || ge_rc=$?
      if [ "$ge_rc" -ne 0 ]; then
        agsbx_log_err "mita.json uses tcpIdleTimeout which requires Mita >= 3.39.0 (installed: ${mita_ver})"
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      fi
    fi
  fi
  return 0
}

# --- 7. Hook 3: health (Disk-State Verified Listeners R3-04 + RPC RUNNING + #36 Bridge) ---

# Expand all (proto_lower, port) pairs from a flattened mita.json into lines "<tcp|udp> <port>"
_agsbx_mita_extract_binding_ports() {
  local flat="${1:-}"
  printf '%s\n' "$flat" | LC_ALL=C awk -F'\t' '
    $1 ~ /^\/portBindings\/[0-9]+\/(port|portRange|protocol)$/ {
      tmp = substr($1, 15)
      slash = index(tmp, "/")
      idx = substr(tmp, 1, slash - 1)
      fld = substr(tmp, slash + 1)
      if (!(idx in seen)) { seen[idx] = 1; order[++n] = idx }
      if (fld == "protocol" && $2 == "string") proto[idx] = tolower($3)
      else if (fld == "port" && $2 == "number") port[idx] = $3
      else if (fld == "portRange" && $2 == "string") prange[idx] = $3
    }
    END {
      if (n == 0) exit 1
      for (i = 1; i <= n; i++) {
        idx = order[i]
        pr = proto[idx]
        if (pr != "tcp" && pr != "udp") exit 1
        if (prange[idx] != "") {
          dash = index(prange[idx], "-")
          if (dash <= 1) exit 1
          s = substr(prange[idx], 1, dash - 1) + 0
          e = substr(prange[idx], dash + 1) + 0
          if (s < 1 || e < s || e > 65535) exit 1
          for (p = s; p <= e; p++) print pr " " p
        } else if (port[idx] != "") {
          p = port[idx] + 0
          if (p < 1 || p > 65535) exit 1
          print pr " " p
        } else {
          exit 1
        }
      }
    }
  '
}

agsbx_core_mita_health() {
  local cfg_file="${1:-${AGSBX_DIR_CONFIG:-}/mita.json}"
  local sec_state_dir="${2:-${AGSBX_DIR_SECONDARY:-}}"
  local sec_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local insp_rc=0 active_st='' main_pid='' starttime='' rpc_st='' rpc_rc=0
  local flat='' bindings='' lproto='' lport='' listen_rc=0 br_rc=0

  agsbx_svc_inspect mita MITA_HEALTH_SVC || insp_rc=$?
  if [ "$insp_rc" -ne 0 ]; then
    agsbx_log_err "mita health check failed: cannot inspect mita.service"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi
  _agsbx_kv_get_into MITA_HEALTH_SVC 'active_state' active_st || active_st='unknown'
  _agsbx_kv_get_into MITA_HEALTH_SVC 'main_pid' main_pid || main_pid='0'
  _agsbx_kv_get_into MITA_HEALTH_SVC 'starttime' starttime || starttime=''

  if [ "$active_st" != 'active' ] || ! agsbx_proc_valid_pid "$main_pid" || [ -z "$starttime" ]; then
    agsbx_log_err "mita health check failed: active=${active_st}, pid=${main_pid}"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  rpc_st=$(agsbx_core_mita_rpc_status) || rpc_rc=$?
  if [ "$rpc_rc" -ne 0 ] || [ "$rpc_st" != 'RUNNING' ]; then
    agsbx_log_err "mita health check failed: RPC status is ${rpc_st} (expected RUNNING)"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  # R3-04: Verify listeners strictly from committed on-disk config/mita.json (single-pass flatten)
  if [ ! -f "$cfg_file" ] || [ -L "$cfg_file" ]; then
    agsbx_log_err "mita health check failed: on-disk config missing (${cfg_file}) (R3-04)"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi
  flat=$(agsbx_json_flatten "$cfg_file") || return 1
  bindings=$(_agsbx_mita_extract_binding_ports "$flat") || {
    agsbx_log_err "mita health check failed: invalid portBindings in ${cfg_file} (R3-04)"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  }

  if ! agsbx_proc_is_alive "$main_pid"; then
    agsbx_log_err "mita health check failed: PID ${main_pid} is not alive"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  # Batch socket query once per transport (tcp/udp) so a 100-port range runs 1 ss+awk instead of 100
  local tcp_list='' udp_list='' tcp_queried='no' udp_queried='no' list_rc=0
  while IFS=' ' read -r lproto lport; do
    [ -n "$lproto" ] && [ -n "$lport" ] || continue
    case "$lproto" in
      tcp)
        if [ "$tcp_queried" = 'no' ]; then
          list_rc=0
          tcp_list=$(agsbx_sys_list_listening_ports tcp "${main_pid}:probe") || list_rc=$?
          if [ "$list_rc" -ne 0 ]; then
            agsbx_log_err "mita health check failed: unable to query TCP listeners (R3-04)"
            return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
          fi
          tcp_queried='yes'
        fi
        case " ${tcp_list} " in
          *" ${lport}:managed:probe "*) ;;
          *)
            agsbx_log_err "mita health check failed: PID ${main_pid} not listening on tcp/${lport} (R3-04)"
            return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
            ;;
        esac
        ;;
      udp)
        if [ "$udp_queried" = 'no' ]; then
          list_rc=0
          udp_list=$(agsbx_sys_list_listening_ports udp "${main_pid}:probe") || list_rc=$?
          if [ "$list_rc" -ne 0 ]; then
            agsbx_log_err "mita health check failed: unable to query UDP listeners (R3-04)"
            return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
          fi
          udp_queried='yes'
        fi
        case " ${udp_list} " in
          *" ${lport}:managed:probe "*) ;;
          *)
            agsbx_log_err "mita health check failed: PID ${main_pid} not listening on udp/${lport} (R3-04)"
            return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
            ;;
        esac
        ;;
      *)
        agsbx_log_err "mita health check failed: unsupported binding protocol ${lproto} (R3-04)"
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
        ;;
    esac
  done <<EOF_MITA_BINDS
$bindings
EOF_MITA_BINDS

  if [ -n "$sec_state_dir" ] && declare -F agsbx_sec_check_bridge_state >/dev/null 2>&1; then
    br_rc=0
    agsbx_sec_check_bridge_state mita "$sec_state_dir" "$sec_dir" || br_rc=$?
    if [ "$br_rc" -eq 2 ]; then
      agsbx_log_err "mita health check failed: secondary Sing-box bridge missing, corrupt, or down (#36)"
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
    fi
  fi
  return 0
}

# --- 8. Safe Hot Reload (R3-10: Full portBindings[] & egress Subtree Diff Gate) ---

# Extract normalized non-reloadable key=value lines from flattened mita JSON (sorted)
_agsbx_mita_non_reloadable_fingerprint() {
  local flat="${1:-}"
  printf '%s\n' "$flat" | LC_ALL=C awk -F'\t' '
    $1 ~ /^\/(portBindings|egress|dns|trafficPattern)(\/|$)/ || $1 == "/listenIPAddress" || $1 == "/mtu" {
      print $1 "\t" $2 "\t" $3
    }
  ' | LC_ALL=C sort
}

# Hot-reload config/mita.json into running Mita ONLY if zero non-reloadable fields changed (R3-10)
agsbx_core_mita_reload() {
  local cfg_file="${1:-${AGSBX_DIR_CONFIG:-}/mita.json}"
  local rpc_st='' rpc_rc=0 live_tmp='' live_flat='' target_flat='' fp_live='' fp_target=''
  local sub_pending="${AGSBX_FILE_SUB_PENDING:-}"

  if [ -n "$sub_pending" ] && { [ -e "$sub_pending" ] || [ -L "$sub_pending" ]; }; then
    agsbx_log_err "refusing Mita reload while subscription pending marker exists (${sub_pending})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  rpc_st=$(agsbx_core_mita_rpc_status) || rpc_rc=$?
  if [ "$rpc_rc" -ne 0 ] || [ "$rpc_st" != 'RUNNING' ]; then
    agsbx_log_err "Mita hot reload requires RUNNING proxy state (current: ${rpc_st})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_core_mita_validate "$cfg_file" || return $?
  target_flat=$(agsbx_json_flatten "$cfg_file") || return 3

  live_tmp=$(mktemp "${TMPDIR:-/tmp}/.agsbx-mita-live.XXXXXX") || return 1
  chmod 0600 -- "$live_tmp" || { rm -f -- "$live_tmp"; return 1; }
  if ! agsbx_http_run_clean_env mita describe config >"$live_tmp" 2>/dev/null 8>&- 9>&-; then
    rm -f -- "$live_tmp"
    agsbx_log_err "failed reading live Mita config via 'mita describe config'; refusing reload (R3-10)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  live_flat=$(agsbx_json_flatten "$live_tmp") || {
    rm -f -- "$live_tmp"
    agsbx_log_err "live Mita config is not valid JSON; refusing reload (R3-10)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  fp_live=$(_agsbx_mita_non_reloadable_fingerprint "$live_flat")
  fp_target=$(_agsbx_mita_non_reloadable_fingerprint "$target_flat")
  if [ "$fp_live" != "$fp_target" ]; then
    rm -f -- "$live_tmp"
    agsbx_log_err "Mita hot reload rejected: non-reloadable fields changed (portBindings/egress/listenIPAddress/mtu/dns/trafficPattern); use 'agsbx rep' or restart (R3-10)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if ! _agsbx_mita_apply_config_cli "$cfg_file"; then
    rm -f -- "$live_tmp"
    return 1
  fi
  if ! agsbx_http_run_clean_env mita reload >/dev/null 2>&1 8>&- 9>&-; then
    agsbx_log_warn "mita reload failed; restoring previous live config..."
    _agsbx_mita_apply_config_cli "$live_tmp" || true
    agsbx_http_run_clean_env mita reload >/dev/null 2>&1 8>&- 9>&- || true
    rm -f -- "$live_tmp"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  rm -f -- "$live_tmp"
  agsbx_core_mita_health "$cfg_file" || return $?

  # S5.2: Sync reloaded /users/0 credentials to secrets/mieru.kv & refresh traffic_pattern if updated
  local rel_u='' rel_p='' cur_u='' cur_p='' cur_seed='' rel_raw=''
  rel_raw=$(printf '%s\n' "$target_flat" | LC_ALL=C awk -F'\t' '$1 == "/users/0/name" && $2 == "string" { print $3; exit }')
  [ -z "$rel_raw" ] || rel_u=$(agsbx_json_unescape_str "$rel_raw" 2>/dev/null) || rel_u=''
  rel_raw=$(printf '%s\n' "$target_flat" | LC_ALL=C awk -F'\t' '$1 == "/users/0/password" && $2 == "string" { print $3; exit }')
  [ -z "$rel_raw" ] || rel_p=$(agsbx_json_unescape_str "$rel_raw" 2>/dev/null) || rel_p=''
  if [ -n "$rel_u" ] && [ -n "$rel_p" ] && [ -f "${AGSBX_FILE_SECRET_MIERU:-}" ] && [ ! -L "${AGSBX_FILE_SECRET_MIERU:-}" ]; then
    if agsbx_core_mita_load_creds "${AGSBX_FILE_SECRET_MIERU}" MITA_REL_CRED 2>/dev/null; then
      _agsbx_kv_get_into MITA_REL_CRED 'username' cur_u || cur_u=''
      _agsbx_kv_get_into MITA_REL_CRED 'password' cur_p || cur_p=''
      _agsbx_kv_get_into MITA_REL_CRED 'traffic_seed' cur_seed || cur_seed=''
      if [ "$rel_u" != "$cur_u" ] || [ "$rel_p" != "$cur_p" ]; then
        agsbx_kv_clear MITA_REL_WR || return 1
        agsbx_kv_set MITA_REL_WR 'password' "$rel_p" || return 1
        agsbx_kv_set MITA_REL_WR 'traffic_seed' "$cur_seed" || return 1
        agsbx_kv_set MITA_REL_WR 'username' "$rel_u" || return 1
        agsbx_kv_write "${AGSBX_FILE_SECRET_MIERU}" MITA_REL_WR 'mieru_credentials' 1 0600 || return 1
      fi
    fi
  fi
  if [ -f "${AGSBX_FILE_STATE_MITA:-}" ] && [ ! -L "${AGSBX_FILE_STATE_MITA:-}" ]; then
    local live_pat='' cur_pat=''
    if live_pat=$(agsbx_core_mita_export_traffic_pattern 2>/dev/null) \
      && agsbx_kv_load "${AGSBX_FILE_STATE_MITA}" MITA_REL_ST 'mita_state' 1 2>/dev/null; then
      _agsbx_kv_get_into MITA_REL_ST 'traffic_pattern' cur_pat || cur_pat=''
      if [ -n "$live_pat" ] && [ "$live_pat" != "$cur_pat" ]; then
        agsbx_kv_set MITA_REL_ST 'traffic_pattern' "$live_pat" || return 1
        agsbx_kv_write "${AGSBX_FILE_STATE_MITA}" MITA_REL_ST 'mita_state' 1 0600 || return 1
      fi
    fi
  fi
  return 0
}

# --- 9. Managed Uninstall & Residue Cleanup (VPS-01, VPS-02) ---

_agsbx_mita_cleanup_runtime_residue() {
  local p='' d=''

  # Refuse residue deletion if a mita process is still active
  local svc_st='' svc_rc=0
  svc_st=$(agsbx_svc_status mita 2>/dev/null) || svc_rc=$?
  if [ "$svc_rc" -eq 0 ] && [ "$svc_st" = 'active' ]; then
    agsbx_log_err "mita.service is still active; refusing runtime residue cleanup"
    return 1
  fi

  for p in "${AGSBX_MITA_VAR_RUN_DIR}/mita.sock" "${AGSBX_MITA_LEGACY_SOCK}" \
    "${AGSBX_MITA_VAR_LIB_DIR}/metrics.pb" "${AGSBX_MITA_ETC_DIR}/server.conf.pb"; do
    if [ -L "$p" ]; then
      agsbx_log_warn "preserving symlink at Mita path: ${p}"
      continue
    fi
    if [ -e "$p" ] && { [ -f "$p" ] || [ -S "$p" ]; }; then
      rm -f -- "$p" || return 1
    fi
  done

  for d in "${AGSBX_MITA_VAR_RUN_DIR}" "${AGSBX_MITA_VAR_LIB_DIR}" "${AGSBX_MITA_ETC_DIR}"; do
    if [ -d "$d" ] && [ ! -L "$d" ] && [ -z "$(ls -A -- "$d" 2>/dev/null)" ]; then
      rmdir -- "$d" 2>/dev/null || true
    fi
  done
  return 0
}

# Cleanly uninstall Airgosbx-managed Mita package, drop-in, UFW rule, residue, and created user/group.
# On package removal failure: sets cleanup_pending=yes, retains state/mita.kv for retry, returns 1 (VPS-01).
agsbx_core_mita_uninstall() {
  local own_rc=0 fmt='' created_u='no' created_g='no' pkg_rc=0 rm_rc=0
  local state_file="${AGSBX_FILE_STATE_MITA:-}"

  agsbx_core_mita_is_managed || own_rc=$?
  if [ "$own_rc" -eq 1 ]; then
    return 0
  elif [ "$own_rc" -eq 2 ]; then
    agsbx_log_err "corrupted ${state_file}; refusing unmanaged Mita removal"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_kv_load "$state_file" MITA_UNINST 'mita_state' 1 || return 3
  _agsbx_kv_get_into MITA_UNINST 'pkg_fmt' fmt || fmt=''
  _agsbx_kv_get_into MITA_UNINST 'created_user' created_u || created_u='no'
  _agsbx_kv_get_into MITA_UNINST 'created_group' created_g || created_g='no'
  [ -n "$fmt" ] || fmt=$(agsbx_core_mita_detect_pkg_fmt 2>/dev/null) || fmt=''

  # Clean managed UFW slot & secondary drop-in first
  agsbx_ui_step_note '正在清理 Mita 防火牆規則與服務依賴並停止代理...'
  if declare -F agsbx_fw_ufw_cleanup_rule >/dev/null 2>&1; then
    agsbx_fw_ufw_cleanup_rule 'mieru' 'clean' || return 1
  fi
  agsbx_core_mita_apply_dep 'off' || return 1
  agsbx_svc_daemon_reload_if_needed 'no' || true

  # Stop proxy & systemd unit
  agsbx_http_run_clean_env mita stop >/dev/null 2>&1 8>&- 9>&- || true
  local svc_st='' svc_rc=0
  svc_st=$(agsbx_svc_status mita 2>/dev/null) || svc_rc=$?
  if [ "$svc_rc" -eq 0 ] && [ "$svc_st" = 'active' ]; then
    agsbx_svc_stop mita || return 1
  fi
  agsbx_svc_disable mita 2>/dev/null || true

  # Remove package if installed (VPS-01: log full output, retain ownership on failure!)
  if [ -n "$fmt" ]; then
    agsbx_core_mita_pkg_installed "$fmt" || pkg_rc=$?
    if [ "$pkg_rc" -eq 0 ]; then
      case "$fmt" in
        deb) _agsbx_mita_run_pkg_cmd 'dpkg -P mita' dpkg -P mita || rm_rc=$? ;;
        rpm) _agsbx_mita_run_pkg_cmd 'rpm -e mita' rpm -e mita || rm_rc=$? ;;
      esac
      if [ "$rm_rc" -ne 0 ]; then
        agsbx_kv_set MITA_UNINST 'cleanup_pending' 'yes' || true
        agsbx_kv_write "$state_file" MITA_UNINST 'mita_state' 1 0600 || true
        agsbx_log_err "Mita package removal failed (rc=${rm_rc}); retained ${state_file} (cleanup_pending=yes) for idempotent retry (VPS-01)"
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
      fi
    fi
  fi

  # VPS-02: Remove stopped runtime residue & empty dirs, and remove user/group ONLY if created by us
  agsbx_ui_step_note '正在清理 Mita 運行殘留檔案與託管帳號...'
  _agsbx_mita_cleanup_runtime_residue || {
    agsbx_kv_set MITA_UNINST 'cleanup_pending' 'yes' || true
    agsbx_kv_write "$state_file" MITA_UNINST 'mita_state' 1 0600 || true
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  }

  if [ "$created_u" = 'yes' ] && _agsbx_mita_user_exists && command -v userdel >/dev/null 2>&1; then
    agsbx_http_run_clean_env userdel mita >/dev/null 2>&1 || true
  fi
  if [ "$created_g" = 'yes' ] && _agsbx_mita_group_exists && command -v groupdel >/dev/null 2>&1; then
    agsbx_http_run_clean_env groupdel mita >/dev/null 2>&1 || true
  fi

  agsbx_svc_daemon_reload_if_needed 'force' || true
  agsbx_fs_safe_remove_file "$state_file" || return 1
  agsbx_ui_step_ok 'Mita 系統套件與殘留檔案已清理完成'
  return 0
}

# --- 10. Hook 4: export (`mierus://` URI & Mihomo YAML Helper) ---
# Args: $1=host_addr, $2=node_name(opt), $3=secrets_dir(opt), $4=mita_state_kv(opt)
agsbx_core_mita_export() {
  local host_addr="${1:-}"
  local node_name="${2:-Airgosbx-mieru}"
  local secrets_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local mita_kv="${4:-${AGSBX_FILE_STATE_MITA:-}}"

  local u='' p='' proto='' port='' prange='' pparam='' mtu='' mux='' hs='' pat=''
  local bracketed_host='' q_u='' q_p='' q_prof='' q_pat=''

  if ! agsbx_valid_host_or_ip "$host_addr"; then
    agsbx_log_err "invalid export host address for Mieru: ${host_addr:-<empty>}"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  if agsbx_valid_ipv6 "$host_addr"; then
    bracketed_host="[${host_addr}]"
  else
    bracketed_host="$host_addr"
  fi

  agsbx_core_mita_load_creds "${secrets_dir}/mieru.kv" MITA_EXP_CRED || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  _agsbx_kv_get_into MITA_EXP_CRED 'username' u || return 3
  _agsbx_kv_get_into MITA_EXP_CRED 'password' p || return 3

  agsbx_kv_load "$mita_kv" MITA_EXP_ST 'mita_state' 1 || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  _agsbx_kv_get_into MITA_EXP_ST 'protocol' proto || proto='TCP'
  _agsbx_kv_get_into MITA_EXP_ST 'port' port || port=''
  _agsbx_kv_get_into MITA_EXP_ST 'port_range' prange || prange=''
  _agsbx_kv_get_into MITA_EXP_ST 'mtu' mtu || mtu='1400'
  _agsbx_kv_get_into MITA_EXP_ST 'mux' mux || mux='MULTIPLEXING_LOW'
  _agsbx_kv_get_into MITA_EXP_ST 'handshake' hs || hs='HANDSHAKE_STANDARD'
  _agsbx_kv_get_into MITA_EXP_ST 'traffic_pattern' pat || pat=''

  pparam="${prange:-$port}"
  [ -n "$pparam" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  if ! agsbx_core_mita_valid_traffic_pattern "$pat"; then
    agsbx_log_err "Mieru traffic-pattern missing or invalid in ${mita_kv}; refusing incomplete URI"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  _agsbx_enc_uri_component_into "$u" q_u || return 1
  _agsbx_enc_uri_component_into "$p" q_p || return 1
  _agsbx_enc_uri_component_into "$node_name" q_prof || return 1
  _agsbx_enc_uri_component_into "$pat" q_pat || return 1

  printf 'mierus://%s:%s@%s?profile=%s&mtu=%s&multiplexing=%s&handshake-mode=%s&port=%s&protocol=%s&traffic-pattern=%s\n' \
    "$q_u" "$q_p" "$bracketed_host" "$q_prof" "$mtu" "$mux" "$hs" "$pparam" "$proto" "$q_pat"
  return 0
}

# Render Mihomo proxy YAML snippet for Mieru (consumed by P5 subscription renderer)
agsbx_core_mita_render_mihomo_yaml() {
  local host_addr="${1:-}"
  local node_name="${2:-Airgosbx-mieru}"
  local secrets_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local mita_kv="${4:-${AGSBX_FILE_STATE_MITA:-}}"
  local u='' p='' proto='' port='' prange='' mux='' hs='' pat=''
  local e_name='' e_srv='' e_u='' e_p='' e_pat='' e_pr=''

  agsbx_core_mita_load_creds "${secrets_dir}/mieru.kv" MITA_YAML_CRED || return 3
  _agsbx_kv_get_into MITA_YAML_CRED 'username' u || return 3
  _agsbx_kv_get_into MITA_YAML_CRED 'password' p || return 3
  agsbx_kv_load "$mita_kv" MITA_YAML_ST 'mita_state' 1 || return 3
  _agsbx_kv_get_into MITA_YAML_ST 'protocol' proto || proto='TCP'
  _agsbx_kv_get_into MITA_YAML_ST 'port' port || port=''
  _agsbx_kv_get_into MITA_YAML_ST 'port_range' prange || prange=''
  _agsbx_kv_get_into MITA_YAML_ST 'mux' mux || mux='MULTIPLEXING_LOW'
  _agsbx_kv_get_into MITA_YAML_ST 'handshake' hs || hs='HANDSHAKE_STANDARD'
  _agsbx_kv_get_into MITA_YAML_ST 'traffic_pattern' pat || pat=''
  agsbx_core_mita_valid_traffic_pattern "$pat" || return 3

  _agsbx_json_escape_into "$node_name" e_name || return 1
  _agsbx_json_escape_into "$host_addr" e_srv || return 1
  _agsbx_json_escape_into "$u" e_u || return 1
  _agsbx_json_escape_into "$p" e_p || return 1
  _agsbx_json_escape_into "$pat" e_pat || return 1

  printf -- '- name: "%s"\n' "$e_name"
  printf '  type: mieru\n'
  printf '  server: "%s"\n' "$e_srv"
  if [ -n "$prange" ]; then
    _agsbx_json_escape_into "$prange" e_pr || return 1
    printf '  port-range: "%s"\n' "$e_pr"
  else
    printf '  port: %s\n' "$port"
  fi
  printf '  transport: %s\n' "$proto"
  printf '  username: "%s"\n' "$e_u"
  printf '  password: "%s"\n' "$e_p"
  printf '  multiplexing: %s\n' "$mux"
  printf '  handshake-mode: %s\n' "$hs"
  printf '  traffic-pattern: "%s"\n' "$e_pat"
  printf '  udp: true\n'
  return 0
}

# --- 11. Hook 5: inventory ---
agsbx_core_mita_inventory() {
  cat <<'EOF_MITA_INV'
config/mita.json	file	0600
secrets/mieru.kv	file	0600
state/mita.kv	file	0600
state/mita-pkg	dir	0700
logs/mita-pkg.log	file	0600
EOF_MITA_INV
}

# Self-register all 5 required hooks into L3 core_registry on module load
agsbx_core_register_hooks 'mita' \
  'agsbx_core_mita_render' \
  'agsbx_core_mita_validate' \
  'agsbx_core_mita_health' \
  'agsbx_core_mita_export' \
  'agsbx_core_mita_inventory'

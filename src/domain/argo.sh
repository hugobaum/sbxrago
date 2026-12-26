# Airgosbx dev2 — L4A Cloudflare Argo Tunnel Domain Service (P4/S4.4)
# Enforces:
# - cloudflared >= 2025.4.0 and `--token-file` support for fixed tunnels (NEVER falls back to `--token` on argv!)
# - secrets/argo.token mode 0600, no newlines/control bytes
# - Temporary tunnel bounded liveness-checked polling for `*.trycloudflare.com`
# - R3-19 unified temp-domain sync across install / rep / res / @reboot (`__sync_argo_temp`) / rollback

[ -n "${_AGSBX_MOD_DOMAIN_ARGO_LOADED:-}" ] && return 0
_AGSBX_MOD_DOMAIN_ARGO_LOADED=1

AGSBX_CLOUDFLARED_MIN_VERSION='2025.4.0'
AGSBX_ARGO_TEMP_WAIT_TRIES="${AGSBX_ARGO_TEMP_WAIT_TRIES:-40}"
AGSBX_ARGO_TEMP_POLL_SLEEP="${AGSBX_ARGO_TEMP_POLL_SLEEP:-0.3}"

# --- 1. Binary Version & --token-file Capability Gate ---

# Parse version from `cloudflared --version` (prints e.g. 2025.4.0)
agsbx_argo_binary_version() {
  local cf_bin="${1:-${AGSBX_DIR_BIN:-}/cloudflared}"
  local out='' ver=''

  if [ -z "$cf_bin" ] || [ ! -x "$cf_bin" ] || [ -L "$cf_bin" ]; then
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  out=$(agsbx_http_run_clean_env "$cf_bin" --version 2>/dev/null) || return 1
  ver=$(printf '%s\n' "$out" | LC_ALL=C awk '
    {
      for (i = 1; i <= NF; i++) {
        tok = $i
        sub(/^v/, "", tok)
        if (tok ~ /^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$/) {
          print tok
          exit
        }
      }
    }
  ')
  if [ -n "$ver" ] && agsbx_semver_valid "$ver"; then
    printf '%s\n' "$ver"
    return 0
  fi
  return 1
}

# Verify cloudflared >= 2025.4.0 AND `tunnel run --help` documents `--token-file`.
# Fails closed with exit 6 — NEVER falls back to `--token` on CLI argv.
agsbx_argo_require_token_file_support() {
  local cf_bin="${1:-${AGSBX_DIR_BIN:-}/cloudflared}"
  local ver='' ver_rc=0 help_out=''

  if [ -z "$cf_bin" ] || [ ! -x "$cf_bin" ] || [ -L "$cf_bin" ]; then
    agsbx_log_err "cloudflared binary missing or not executable: ${cf_bin:-<empty>}"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  ver=$(agsbx_argo_binary_version "$cf_bin") || {
    agsbx_log_err "unable to determine cloudflared version from ${cf_bin}; refusing --token fallback"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  }
  agsbx_semver_ge "$ver" "${AGSBX_CLOUDFLARED_MIN_VERSION:-2025.4.0}" || ver_rc=$?
  if [ "$ver_rc" -ne 0 ]; then
    agsbx_log_err "cloudflared ${ver} is below minimum ${AGSBX_CLOUDFLARED_MIN_VERSION:-2025.4.0} required for --token-file (refusing --token argv fallback)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  help_out=$(agsbx_http_run_clean_env "$cf_bin" tunnel run --help 2>&1) || true
  case "$help_out" in
    *--token-file*) return 0 ;;
  esac

  agsbx_log_err "cloudflared ${ver} does not advertise --token-file support (refusing --token argv fallback)"
  return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
}

# --- 2. Token File Preparation & Service ExecStart Builder ---

# Write fixed Argo token atomically to mode 0600 file (no newlines/control bytes)
agsbx_argo_stage_token() {
  local token="${1:-}"
  local dest="${2:-}"
  local rc_ctrl=0

  [ -n "$dest" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  agsbx_str_has_ctrl "$token" || rc_ctrl=$?
  if [ -z "$token" ] || [ "${#token}" -gt 4096 ] || [ "$rc_ctrl" -ne 1 ]; then
    agsbx_log_err "invalid Argo token (must be non-empty, <=4096 chars, no control chars)"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  printf '%s' "$token" | agsbx_fs_atomic_write_file "$dest" 0600
}

# Build canonical ExecStart command for cloudflared (strictly --token-file for fixed; loopback http for temp)
# Args: $1=mode(fixed|temporary), $2=origin_port(for temporary), $3=cf_bin(opt), $4=token_file(opt)
agsbx_argo_build_exec_start() {
  local mode="${1:-temporary}"
  local origin_port="${2:-}"
  local cf_bin="${3:-${AGSBX_DIR_BIN:-}/cloudflared}"
  local token_file="${4:-${AGSBX_FILE_SECRET_ARGO_TOKEN:-}}"

  case "$mode" in
    fixed)
      agsbx_fs_is_safe_abs_path "$cf_bin" && agsbx_fs_is_safe_abs_path "$token_file" || return 2
      printf '%s tunnel --no-autoupdate --edge-ip-version auto --protocol http2 run --token-file %s\n' \
        "$cf_bin" "$token_file"
      ;;
    temporary)
      agsbx_fs_is_safe_abs_path "$cf_bin" && agsbx_valid_port "$origin_port" || return 2
      printf '%s tunnel --url http://127.0.0.1:%s --edge-ip-version auto --no-autoupdate --protocol http2 --logfile %s\n' \
        "$cf_bin" "$origin_port" "${AGSBX_DIR_LOGS:?}/cloudflared.log"
      ;;
    *)
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
  return 0
}

# --- 3. Temporary Tunnel Domain Extraction & Unified Sync (R3-19) ---

# Extract latest valid `*.trycloudflare.com` hostname from cloudflared log file (and optional journald fallback)
agsbx_argo_extract_temp_domain() {
  local log_file="${1:-${AGSBX_DIR_LOGS:-}/cloudflared.log}"
  local dom=''

  if [ -n "$log_file" ] && [ -f "$log_file" ] && [ ! -L "$log_file" ] && [ -r "$log_file" ]; then
    dom=$(LC_ALL=C awk '
      {
        s = $0
        while (match(s, /[A-Za-z0-9][A-Za-z0-9.-]*\.trycloudflare\.com/)) {
          last = substr(s, RSTART, RLENGTH)
          s = substr(s, RSTART + RLENGTH)
        }
      }
      END { if (last != "") print last }
    ' "$log_file" 2>/dev/null) || dom=''
  fi

  if [ -n "$dom" ]; then
    dom=$(agsbx_normalize_domain "$dom") || dom=''
    if [ -n "$dom" ] && agsbx_valid_domain "$dom"; then
      printf '%s\n' "$dom"
      return 0
    fi
  fi
  return 1
}

# Wait with bounded liveness checks for temporary Argo tunnel to assign a `*.trycloudflare.com` domain.
# Aborts immediately if `cloudflared` service/PID exits instead of sleeping until timeout.
agsbx_argo_wait_temp_domain() {
  local log_file="${1:-${AGSBX_DIR_LOGS:-}/cloudflared.log}"
  local max_tries="${2:-${AGSBX_ARGO_TEMP_WAIT_TRIES:-40}}"
  local sleep_sec="${3:-${AGSBX_ARGO_TEMP_POLL_SLEEP:-0.3}}"
  local i=0 dom='' st='' insp_rc=0 pid='' max_wait_sec=0

  case "$sleep_sec" in
    0.3) max_wait_sec=$(( (max_tries * 3 + 9) / 10 )) ;;
    0.5) max_wait_sec=$(( (max_tries + 1) / 2 )) ;;
    *[!0-9]*|'') max_wait_sec=0 ;;
    *) max_wait_sec=$(( max_tries * sleep_sec )) ;;
  esac

  agsbx_ui_wait_start '正在等待 Cloudflare Argo 臨時隧道分配域名（完成立即退出）' "$max_wait_sec"
  while [ "$i" -lt "$max_tries" ]; do
    if dom=$(agsbx_argo_extract_temp_domain "$log_file"); then
      agsbx_ui_wait_end ok "Argo 臨時域名已就緒：${dom}"
      printf '%s\n' "$dom"
      return 0
    fi
    insp_rc=0
    agsbx_svc_inspect cloudflared ARGO_WAIT_SVC || insp_rc=$?
    if [ "$insp_rc" -eq 0 ]; then
      _agsbx_kv_get_into ARGO_WAIT_SVC 'active_state' st || st='unknown'
      _agsbx_kv_get_into ARGO_WAIT_SVC 'main_pid' pid || pid='0'
      if [ "$st" != 'active' ] || ! agsbx_proc_valid_pid "$pid"; then
        agsbx_ui_wait_end fail "Cloudflared 進程異常退出（state=${st}）"
        agsbx_log_err "temporary Argo cloudflared exited before assigning trycloudflare domain (state=${st}, pid=${pid})"
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
      fi
    fi
    i=$(( i + 1 ))
    agsbx_ui_wait_tick "$max_wait_sec"
    sleep "$sleep_sec" 2>/dev/null || sleep 1
  done

  agsbx_ui_wait_end fail '等待 Cloudflare Argo 臨時隧道域名逾時'
  agsbx_log_err "timed out waiting for temporary Argo trycloudflare.com domain"
  return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
}

# Persist canonical state/argo.kv
agsbx_argo_write_state() {
  local dest="${1:-${AGSBX_FILE_STATE_ARGO:-}}"
  local mode="${2:-temporary}"
  local target="${3:-}"
  local origin_core="${4:-}"
  local origin_port="${5:-}"
  local domain="${6:-}"

  [ -n "$dest" ] && [ -n "$target" ] && [ -n "$origin_core" ] && agsbx_valid_port "$origin_port" || return 2
  agsbx_kv_clear ARGO_ST_OUT || return 1
  agsbx_kv_set ARGO_ST_OUT 'mode' "$mode" || return 1
  agsbx_kv_set ARGO_ST_OUT 'target' "$target" || return 1
  agsbx_kv_set ARGO_ST_OUT 'origin_core' "$origin_core" || return 1
  agsbx_kv_set ARGO_ST_OUT 'origin_port' "$origin_port" || return 1
  agsbx_kv_set ARGO_ST_OUT 'domain' "$domain" || return 1
  agsbx_kv_write "$dest" ARGO_ST_OUT 'argo_state' 1 0600
}

# R3-19 Unified temporary Argo domain sync entrypoint (invoked by install, rep, res, @reboot, and rollback):
# 1. Verifies state/argo.kv is temporary mode (clean no-op if Argo not deployed or fixed mode).
# 2. Waits for cloudflared to emit a valid `*.trycloudflare.com` domain.
# 3. Atomically updates state/argo.kv and state/deployment.kv (`argo_domain`).
# 4. Re-renders export/jh.txt via L5 exporter (and P5 subscription refresh hook if loaded).
agsbx_argo_sync_temp_domain() {
  local log_file="${AGSBX_DIR_LOGS:-}/cloudflared.log"
  local argo_kv="${AGSBX_FILE_STATE_ARGO:-}"
  local deploy_kv="${AGSBX_FILE_STATE_DEPLOY:-}"
  local mode='' target='' ocore='' oport='' old_dom='' new_dom=''

  if [ -z "$argo_kv" ] || [ ! -f "$argo_kv" ] || [ -L "$argo_kv" ]; then
    return 0
  fi
  agsbx_kv_load "$argo_kv" ARGO_SYNC_ST 'argo_state' 1 || {
    agsbx_log_err "corrupted state/argo.kv during temporary domain sync (R3-19)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  _agsbx_kv_get_into ARGO_SYNC_ST 'mode' mode || mode=''
  if [ "$mode" != 'temporary' ]; then
    return 0
  fi
  _agsbx_kv_get_into ARGO_SYNC_ST 'target' target || return 3
  _agsbx_kv_get_into ARGO_SYNC_ST 'origin_core' ocore || return 3
  _agsbx_kv_get_into ARGO_SYNC_ST 'origin_port' oport || return 3
  _agsbx_kv_get_into ARGO_SYNC_ST 'domain' old_dom || old_dom=''

  new_dom=$(agsbx_argo_wait_temp_domain "$log_file") || return $?
  if [ "$new_dom" != "$old_dom" ] || [ -z "$old_dom" ]; then
    agsbx_argo_write_state "$argo_kv" 'temporary' "$target" "$ocore" "$oport" "$new_dom" || return 1
    if [ -n "$deploy_kv" ] && [ -f "$deploy_kv" ] && [ ! -L "$deploy_kv" ]; then
      if agsbx_kv_load "$deploy_kv" ARGO_SYNC_DEP 'deployment' 1 2>/dev/null; then
        agsbx_kv_set ARGO_SYNC_DEP 'argo_domain' "$new_dom" || return 1
        agsbx_kv_write "$deploy_kv" ARGO_SYNC_DEP 'deployment' 1 0600 || return 1
      fi
    fi
  fi

  # Re-render export/jh.txt, export/clmi.yaml & republish subscription in one pass (R3-19 / S5.2)
  if declare -F agsbx_export_refresh_committed >/dev/null 2>&1; then
    agsbx_export_refresh_committed 'refresh' || return $?
  elif declare -F agsbx_sub_refresh_after_argo_sync >/dev/null 2>&1; then
    agsbx_sub_refresh_after_argo_sync "$new_dom" || return $?
  fi
  return 0
}

# Post-rollback helper invoked by transaction engine after R3 restarts previously-active services (R3-19)
agsbx_argo_post_rollback_sync() {
  local argo_kv="${AGSBX_FILE_STATE_ARGO:-}"
  local mode='' st='' rc=0
  [ -n "$argo_kv" ] && [ -f "$argo_kv" ] && [ ! -L "$argo_kv" ] || return 0
  agsbx_kv_load "$argo_kv" ARGO_RB_ST 'argo_state' 1 2>/dev/null || return 0
  _agsbx_kv_get_into ARGO_RB_ST 'mode' mode || mode=''
  [ "$mode" = 'temporary' ] || return 0
  st=$(agsbx_svc_status cloudflared 2>/dev/null) || rc=$?
  [ "$rc" -eq 0 ] && [ "$st" = 'active' ] || return 0
  agsbx_argo_sync_temp_domain
}

# --- 4. Health Verification ---

agsbx_argo_health() {
  local argo_kv="${1:-${AGSBX_FILE_STATE_ARGO:-}}"
  local insp_rc=0 active_st='' main_pid='' starttime='' mode='' dom=''

  agsbx_svc_inspect cloudflared ARGO_HEALTH_SVC || insp_rc=$?
  if [ "$insp_rc" -ne 0 ]; then
    agsbx_log_err "cloudflared health check failed: cannot inspect service state"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi
  _agsbx_kv_get_into ARGO_HEALTH_SVC 'active_state' active_st || active_st='unknown'
  _agsbx_kv_get_into ARGO_HEALTH_SVC 'main_pid' main_pid || main_pid='0'
  _agsbx_kv_get_into ARGO_HEALTH_SVC 'starttime' starttime || starttime=''

  if [ "$active_st" != 'active' ] || ! agsbx_proc_valid_pid "$main_pid" || [ -z "$starttime" ]; then
    agsbx_log_err "cloudflared health check failed: active=${active_st}, pid=${main_pid}"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  if [ -n "$argo_kv" ] && [ -f "$argo_kv" ] && [ ! -L "$argo_kv" ]; then
    agsbx_kv_load "$argo_kv" ARGO_H_ST 'argo_state' 1 || {
      agsbx_log_err "cloudflared health check failed: corrupted ${argo_kv}"
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
    }
    _agsbx_kv_get_into ARGO_H_ST 'mode' mode || mode=''
    _agsbx_kv_get_into ARGO_H_ST 'domain' dom || dom=''
    if ! agsbx_valid_domain "$dom"; then
      agsbx_log_err "cloudflared health check failed: missing or invalid Argo domain (mode=${mode})"
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
    fi
  fi
  return 0
}

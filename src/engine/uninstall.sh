# Airgosbx dev2 — L5 Dual-Scope Uninstall Engine (`clear-deploy` vs `full` / `del`)
# Enforces §4.3, §6.2 & Boundary #10:
# - Never runs `rm -rf /root/agsbx`; consults managed_inventory.sh on every path & uses `rmdir --`.
# - `clear-deploy`: removes ALL managed proxies (incl. Caddy) & meta/install.json;
#   RETAINS app/, /usr/local/bin/agsbx, and state/sys-tuning/.
# - `full` (`del`): restores untouched tuning first, removes proxies, and removes app/ + launcher LAST.
# - Preserves and reports every unknown/foreign file, unit, or launcher; keeps retry entry on failure.

[ -n "${_AGSBX_MOD_ENGINE_UNINSTALL_LOADED:-}" ] && return 0
_AGSBX_MOD_ENGINE_UNINSTALL_LOADED=1

# Check whether launcher file belongs to Airgosbx dev2 (never delete foreign /usr/local/bin/agsbx)
_agsbx_uninst_launcher_is_dev2() {
  local path="${1:-${AGSBX_LAUNCHER_PATH:-/usr/local/bin/agsbx}}"
  [ -n "$path" ] && [ -f "$path" ] && [ ! -L "$path" ] && [ -r "$path" ] || return 1
  if LC_ALL=C awk '/^# Airgosbx dev2 — Fixed Stable Launcher/ { ok=1; exit } END { exit (ok ? 0 : 1) }' "$path" 2>/dev/null; then
    return 0
  fi
  return 1
}

# Read-only uninstall impact preview (used by TUI `6. Uninstall` before asking confirmation)
agsbx_engine_uninstall_preview() {
  local scope="${1:-clear-deploy}"
  local comp own_rc=0 unit_path
  local managed_units='' foreign_units=''

  case "$scope" in
    clear-deploy|full) ;;
    *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac

  for comp in xray singbox caddy cloudflared sub_httpd; do
    own_rc=0
    agsbx_svc_unit_is_managed "$comp" || own_rc=$?
    unit_path=$(agsbx_svc_unit_path "$comp" 2>/dev/null) || unit_path="$comp"
    if [ "$own_rc" -eq 0 ]; then
      managed_units="${managed_units}${managed_units:+ }${unit_path}"
    elif [ "$own_rc" -eq 3 ]; then
      foreign_units="${foreign_units}${foreign_units:+ }${unit_path}"
    fi
  done

  if agsbx_ui_is_human; then
    agsbx_ui_subsection '卸載影響預覽'
    if [ "$scope" = 'clear-deploy' ]; then
      agsbx_ui_kv_row '清理範圍：' '清空部署，重新搭建 (clear-deploy)' 14 '1;33'
      agsbx_ui_kv_row '將移除：'   '全部受管代理服務（含受管 Caddy）、設定、核心二進位、憑據、匯出檔、受管排程與 meta/install.json' 14 '31'
      agsbx_ui_kv_row '將保留：'   "${AGSBX_ROOT:?}/app/、${AGSBX_LAUNCHER_PATH:?}、${AGSBX_DIR_SYS_TUNING:?} 及一切外部檔案" 14 '32'
    else
      agsbx_ui_kv_row '清理範圍：' '完整卸載 (del)' 14 '1;31'
      agsbx_ui_kv_row '將還原：'   '仍等於上次套用值之獨立主機調優（保留管理員事後修改項）' 14 '36'
      agsbx_ui_kv_row '將移除：'   "全部受管代理與排程，最後移除 ${AGSBX_ROOT:?}/app/ 與 ${AGSBX_LAUNCHER_PATH:?}" 14 '31'
      agsbx_ui_kv_row '將保留：'   '一切未知／外部檔案、外部服務與外部憑證原件' 14 '32'
    fi
    [ -n "$managed_units" ] && agsbx_ui_kv_row '受管服務：' "$managed_units" 14
    [ -n "$foreign_units" ] && agsbx_ui_kv_row '外部服務：' "${foreign_units}（保留）" 14 '32'
    if [ -f "${AGSBX_FILE_STATE_MITA:-}" ] && [ ! -L "${AGSBX_FILE_STATE_MITA:-}" ]; then
      agsbx_ui_kv_row 'Mita 套件：' "存在（${AGSBX_FILE_STATE_MITA}，將卸載並回收殘留）" 14
    fi
    if [ -f "${AGSBX_FILE_STATE_FIREWALL:-}" ] && [ ! -L "${AGSBX_FILE_STATE_FIREWALL:-}" ]; then
      agsbx_ui_kv_row '防火牆跳埠：' "存在（${AGSBX_FILE_STATE_FIREWALL}，將回收）" 14
    fi
    if [ -d "${AGSBX_DIR_IP_POLICY:-}" ] && [ ! -L "${AGSBX_DIR_IP_POLICY:-}" ]; then
      agsbx_ui_kv_row 'IP 策略：' "存在（${AGSBX_DIR_IP_POLICY}，將還原）" 14
    fi
    if [ -f "${AGSBX_FILE_SYS_TUNING_STATE:-}" ] && [ ! -L "${AGSBX_FILE_SYS_TUNING_STATE:-}" ]; then
      agsbx_ui_kv_row '獨立調優：' "存在（${AGSBX_FILE_SYS_TUNING_STATE}）" 14
    fi
    if [ -e "${AGSBX_WEBSBX_DIR:-}" ] || [ -L "${AGSBX_WEBSBX_DIR:-}" ]; then
      local w_rc=0
      if declare -F agsbx_sub_tree_is_owned >/dev/null 2>&1; then
        agsbx_sub_tree_is_owned "${AGSBX_WEBSBX_DIR}" || w_rc=$?
      else
        w_rc=3
      fi
      if [ "$w_rc" -eq 0 ]; then
        agsbx_ui_kv_row '訂閱目錄：' "受管目錄 ${AGSBX_WEBSBX_DIR}（將移除）" 14
      elif [ "$w_rc" -eq 3 ]; then
        agsbx_ui_kv_row '外部目錄：' "${AGSBX_WEBSBX_DIR}（保留，不刪除）" 14 '32'
      fi
    fi
    return 0
  fi

  if [ "$scope" = 'clear-deploy' ]; then
    printf '範圍：清空部署，重新搭建 (clear-deploy)\n'
    printf '將移除：全部受管代理服務（含受管 Caddy）、設定、核心二進位、憑據、匯出檔、受管排程與 meta/install.json\n'
    printf '將保留：%s/app/、%s、%s（獨立系統調優與原值備份）及一切未知／外部檔案\n' \
      "${AGSBX_ROOT:?}" "${AGSBX_LAUNCHER_PATH:?}" "${AGSBX_DIR_SYS_TUNING:?}"
  else
    printf '範圍：完整卸載 (del)\n'
    printf '將還原：仍等於上次套用值之獨立主機調優（保留管理員事後修改項）\n'
    printf '將移除：全部受管代理與排程，最後移除 %s/app/ 與 %s\n' \
      "${AGSBX_ROOT:?}" "${AGSBX_LAUNCHER_PATH:?}"
    printf '將保留：一切未知／外部檔案、外部服務與外部憑證原件\n'
  fi

  [ -n "$managed_units" ] && printf '受管服務單元：%s\n' "$managed_units"
  [ -n "$foreign_units" ] && printf '外部服務單元（將保留）：%s\n' "$foreign_units"
  if [ -f "${AGSBX_FILE_STATE_MITA:-}" ] && [ ! -L "${AGSBX_FILE_STATE_MITA:-}" ]; then
    printf '受管 Mita/Mieru 系統套件：存在 (%s，將於清理時卸載套件並回收殘留)\n' "${AGSBX_FILE_STATE_MITA}"
  fi
  if [ -f "${AGSBX_FILE_STATE_FIREWALL:-}" ] && [ ! -L "${AGSBX_FILE_STATE_FIREWALL:-}" ]; then
    printf '受管防火牆／跳埠狀態：存在 (%s，將於清理時回收)\n' "${AGSBX_FILE_STATE_FIREWALL}"
  fi
  if [ -d "${AGSBX_DIR_IP_POLICY:-}" ] && [ ! -L "${AGSBX_DIR_IP_POLICY:-}" ]; then
    printf '部署專用 IP 策略狀態：存在 (%s，將於清理時還原)\n' "${AGSBX_DIR_IP_POLICY}"
  fi
  if [ -f "${AGSBX_FILE_SYS_TUNING_STATE:-}" ] && [ ! -L "${AGSBX_FILE_SYS_TUNING_STATE:-}" ]; then
    printf '獨立系統調優記錄：存在 (%s)\n' "${AGSBX_FILE_SYS_TUNING_STATE}"
  fi
  if [ -e "${AGSBX_WEBSBX_DIR:-}" ] || [ -L "${AGSBX_WEBSBX_DIR:-}" ]; then
    local w_rc=0
    if declare -F agsbx_sub_tree_is_owned >/dev/null 2>&1; then
      agsbx_sub_tree_is_owned "${AGSBX_WEBSBX_DIR}" || w_rc=$?
    else
      w_rc=3
    fi
    if [ "$w_rc" -eq 0 ]; then
      printf '受管訂閱目錄：存在 (%s，將於清理時移除)\n' "${AGSBX_WEBSBX_DIR}"
    elif [ "$w_rc" -eq 3 ]; then
      printf '外部／未受管目錄：%s（將保留，不刪除）\n' "${AGSBX_WEBSBX_DIR}"
    fi
  fi
  return 0
}

# Teardown ALL Airgosbx-managed proxy services (including managed Caddy!) and managed cron lines
_agsbx_uninst_teardown_services_and_cron() {
  local comp own_rc=0 unit_path st_out st_rc=0 fail_cnt=0
  local any_managed_unit=0 cron_rc=0

  # Includes caddy explicitly — clear-deploy NEVER reuses rep's preserve-Caddy path (§6.2)
  for comp in xray singbox caddy cloudflared sub_httpd; do
    own_rc=0
    agsbx_svc_unit_is_managed "$comp" || own_rc=$?
    unit_path=$(agsbx_svc_unit_path "$comp" 2>/dev/null) || unit_path="$comp"
    case "$own_rc" in
      0)
        any_managed_unit=1
        agsbx_ui_step_note "正在停止並移除受管服務：${comp}..."
        st_rc=0
        st_out=$(agsbx_svc_status "$comp" 2>/dev/null) || st_rc=$?
        if [ "$st_rc" -eq 0 ] && [ "$st_out" = 'active' ]; then
          if ! agsbx_svc_stop "$comp"; then
            agsbx_log_err "uninstall: failed stopping managed service ${comp}"
            fail_cnt=$(( fail_cnt + 1 ))
            continue
          fi
        elif [ "$st_rc" -eq 2 ]; then
          agsbx_log_err "uninstall: cannot query managed service ${comp} status (missing/unsupported backend)"
          fail_cnt=$(( fail_cnt + 1 ))
          continue
        fi
        agsbx_svc_disable "$comp" || {
          agsbx_log_warn "uninstall: disable reported non-zero for ${comp}; continuing unit removal"
        }
        if ! agsbx_svc_remove_unit "$comp"; then
          agsbx_log_err "uninstall: failed removing managed unit ${unit_path}"
          fail_cnt=$(( fail_cnt + 1 ))
        else
          agsbx_ui_step_ok "已停止並移除受管服務：${comp}"
        fi
        ;;
      3)
        agsbx_log_info "uninstall: preserving foreign (unmanaged) unit ${unit_path}"
        ;;
      1)
        ;;
      *)
        agsbx_log_err "uninstall: unable to inspect unit ownership for ${comp}"
        fail_cnt=$(( fail_cnt + 1 ))
        ;;
    esac
  done

  if [ "$any_managed_unit" -eq 1 ]; then
    agsbx_ui_step_note '正在重新載入服務管理器單元清單...'
    if ! agsbx_svc_daemon_reload_if_needed 'no'; then
      agsbx_log_err "uninstall: systemctl daemon-reload failed after unit removal"
      fail_cnt=$(( fail_cnt + 1 ))
    fi
  fi

  # Remove only Airgosbx-managed crontab lines (#07), preserving all external user entries
  if command -v crontab >/dev/null 2>&1; then
    agsbx_ui_step_note '正在清理 AirGoSBX 受管定時任務 (crontab)...'
    agsbx_cron_remove 'all' || cron_rc=$?
    if [ "$cron_rc" -ne 0 ]; then
      agsbx_log_err "uninstall: failed cleaning managed crontab lines (rc=${cron_rc})"
      fail_cnt=$(( fail_cnt + 1 ))
    else
      agsbx_ui_step_ok '受管定時任務已清理完成'
    fi
  fi

  if [ "$fail_cnt" -gt 0 ]; then
    _AGSBX_UNINST_FAIL_COUNT=$(( _AGSBX_UNINST_FAIL_COUNT + fail_cnt ))
    return 1
  fi
  return 0
}

# Remove managed files/dirs under $AGSBX_ROOT strictly via managed_inventory.sh allowlist (no rm -rf!).
# Args: $1 = proxy_only | tuning_only | app_only
# Sets globals: _AGSBX_UNINST_REMOVED_COUNT, _AGSBX_UNINST_PRESERVED_UNKNOWN, _AGSBX_UNINST_FAIL_COUNT
_agsbx_uninst_sweep_root_subset() {
  local subset="${1:-proxy_only}"
  local root="${AGSBX_ROOT:?}"
  local scan_base='' raw_entries='' entry info e_type e_scope e_clear
  local type_ok=0 dir_nonempty=0

  case "$subset" in
    proxy_only)  scan_base="$root" ;;
    tuning_only) scan_base="${AGSBX_DIR_SYS_TUNING:?}" ;;
    app_only)    scan_base="${AGSBX_DIR_APP:?}" ;;
    *)           return 2 ;;
  esac

  if [ ! -e "$scan_base" ] && [ ! -L "$scan_base" ]; then
    return 0
  fi
  if [ -L "$scan_base" ] || [ ! -d "$scan_base" ]; then
    agsbx_log_warn "uninstall: preserving unsafe non-directory/symlink at ${scan_base}"
    _AGSBX_UNINST_PRESERVED_UNKNOWN="${_AGSBX_UNINST_PRESERVED_UNKNOWN}${_AGSBX_UNINST_PRESERVED_UNKNOWN:+
}${scan_base} (unsafe_type)"
    return 0
  fi

  # Depth-first traversal so child files are removed before parent directories
  raw_entries=$(LC_ALL=C find "$scan_base" -depth 2>/dev/null) || {
    agsbx_log_err "uninstall: failed traversing ${scan_base}"
    _AGSBX_UNINST_FAIL_COUNT=$(( _AGSBX_UNINST_FAIL_COUNT + 1 ))
    return 1
  }

  while IFS= read -r entry; do
    [ -n "$entry" ] || continue
    [ "$entry" != "$root" ] || continue

    # Strict isolation boundaries for proxy_only sweep:
    # NEVER touch app/ or state/sys-tuning/, and defer meta/install.json until all other proxy items succeed
    if [ "$subset" = 'proxy_only' ]; then
      case "$entry" in
        "${AGSBX_DIR_APP}"|"${AGSBX_DIR_APP}/"*) continue ;;
        "${AGSBX_DIR_SYS_TUNING}"|"${AGSBX_DIR_SYS_TUNING}/"*) continue ;;
        "${AGSBX_FILE_INSTALL_JSON}") continue ;;
      esac
    fi

    # Never follow or delete symlinks anywhere under $AGSBX_ROOT
    if [ -L "$entry" ]; then
      _AGSBX_UNINST_PRESERVED_UNKNOWN="${_AGSBX_UNINST_PRESERVED_UNKNOWN}${_AGSBX_UNINST_PRESERVED_UNKNOWN:+
}${entry} (symlink)"
      continue
    fi

    info=$(agsbx_inv_classify_path "$entry") || {
      _AGSBX_UNINST_PRESERVED_UNKNOWN="${_AGSBX_UNINST_PRESERVED_UNKNOWN}${_AGSBX_UNINST_PRESERVED_UNKNOWN:+
}${entry} (unmanaged)"
      continue
    }

    e_type="${info%%	*}"
    info="${info#*	}"
    e_scope="${info%%	*}"
    info="${info#*	}"
    e_clear="${info%%	*}"

    if [ "$subset" = 'proxy_only' ] && [ "$e_clear" = 'yes' ]; then
      continue
    fi
    if [ "$subset" = 'app_only' ] && [ "$e_scope" != 'implementation_private' ]; then
      continue
    fi

    # Type gate (R3-24): confirm disk node matches inventory expected type
    type_ok=0
    case "$e_type" in
      file)   [ -f "$entry" ] && [ ! -d "$entry" ] && type_ok=1 ;;
      socket) { [ -S "$entry" ] || [ -f "$entry" ]; } && [ ! -d "$entry" ] && type_ok=1 ;;
      dir)    [ -d "$entry" ] && type_ok=1 ;;
      any)    { [ -f "$entry" ] || [ -d "$entry" ] || [ -S "$entry" ]; } && type_ok=1 ;;
    esac
    if [ "$type_ok" -ne 1 ]; then
      _AGSBX_UNINST_PRESERVED_UNKNOWN="${_AGSBX_UNINST_PRESERVED_UNKNOWN}${_AGSBX_UNINST_PRESERVED_UNKNOWN:+
}${entry} (type_mismatch_expected_${e_type})"
      continue
    fi

    if [ -d "$entry" ]; then
      dir_nonempty=0
      if [ -n "$(ls -A -- "$entry" 2>/dev/null)" ]; then
        dir_nonempty=1
      fi
      if [ "$dir_nonempty" -eq 0 ]; then
        if agsbx_fs_safe_rmdir_empty "$entry"; then
          _AGSBX_UNINST_REMOVED_COUNT=$(( _AGSBX_UNINST_REMOVED_COUNT + 1 ))
        else
          agsbx_log_err "uninstall: failed removing empty managed dir ${entry}"
          _AGSBX_UNINST_FAIL_COUNT=$(( _AGSBX_UNINST_FAIL_COUNT + 1 ))
        fi
      fi
    else
      if rm -f -- "$entry"; then
        _AGSBX_UNINST_REMOVED_COUNT=$(( _AGSBX_UNINST_REMOVED_COUNT + 1 ))
      else
        agsbx_log_err "uninstall: failed removing managed file ${entry}"
        _AGSBX_UNINST_FAIL_COUNT=$(( _AGSBX_UNINST_FAIL_COUNT + 1 ))
      fi
    fi
  done <<EOF_UNINST_ENTRIES
$raw_entries
EOF_UNINST_ENTRIES

  return 0
}

# Main CLI entrypoint invoked by src/cli/router.sh (`clear-deploy` or `full` for `del`)
agsbx_engine_uninstall_run() {
  local scope="${1:-clear-deploy}"
  local we_acquired_lock='no' lock_rc=0 tx_rc=0 tune_rc=0
  local line

  case "$scope" in
    clear-deploy|full) ;;
    *)
      agsbx_log_err "invalid uninstall scope: ${scope} (expected: clear-deploy|full)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  agsbx_sys_require_linux || return $?
  agsbx_sys_require_root || return $?

  if ! agsbx_lock_is_held exclusive; then
    agsbx_lock_acquire exclusive || lock_rc=$?
    if [ "$lock_rc" -ne 0 ]; then
      return "$lock_rc"
    fi
    we_acquired_lock='yes'
  fi

  # Unfinished transactions MUST be resolved via `agsbx tx recover` / Doctor first (§6.2)
  agsbx_tx_scan_leftovers >/dev/null || tx_rc=$?
  if [ "$tx_rc" -ne 0 ]; then
    agsbx_log_err "refusing '${scope}' while unfinished transaction(s) exist under ${AGSBX_DIR_TX}; run 'agsbx tx recover' first"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  _AGSBX_UNINST_REMOVED_COUNT=0
  _AGSBX_UNINST_PRESERVED_UNKNOWN=''
  _AGSBX_UNINST_FAIL_COUNT=0

  local _u_total='4'
  [ "$scope" != 'full' ] || _u_total='5'
  if [ "$scope" = 'clear-deploy' ]; then
    agsbx_ui_step "[1/${_u_total}] 正在清空 AirGoSBX 代理部署：停止受管服務與排程任務..."
  else
    agsbx_ui_step "[1/${_u_total}] 正在執行 AirGoSBX 完整卸載：停止受管服務與排程任務..."
  fi

  # Step 1: Teardown all managed proxy services (incl. Caddy) and managed cron lines
  if ! _agsbx_uninst_teardown_services_and_cron; then
    agsbx_log_err "service/cron teardown encountered ${_AGSBX_UNINST_FAIL_COUNT} error(s); preserving meta/install.json, app/ and launcher for idempotent retry"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  # Step 1.2: Uninstall Airgosbx-managed Mita system package & residue (VPS-01/VPS-02)
  # Retains state/mita.kv with cleanup_pending=yes on package removal failure so retry succeeds.
  local mita_rc=0
  if declare -F agsbx_core_mita_uninstall >/dev/null 2>&1; then
    agsbx_core_mita_uninstall || mita_rc=$?
    if [ "$mita_rc" -ne 0 ]; then
      agsbx_log_err "uninstall: managed Mita teardown failed (rc=${mita_rc}); retaining ownership marker, meta/install.json, app/ and launcher for idempotent retry"
      _AGSBX_UNINST_FAIL_COUNT=$(( _AGSBX_UNINST_FAIL_COUNT + 1 ))
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
    fi
  fi

  # Step 1.5: Clean managed firewall hop/UFW rules (R3-21) & restore deployment IP policy (R3-14)
  agsbx_ui_step "[2/${_u_total}] 正在回收防火牆規則與還原部署 IP 策略..."
  local fw_rc=0 ip_rc=0
  if declare -F agsbx_fw_hop_cleanup >/dev/null 2>&1; then
    agsbx_fw_hop_cleanup 'clean' || fw_rc=$?
    if [ "$fw_rc" -ne 0 ]; then
      agsbx_log_err "uninstall: failed cleaning managed port hopping firewall rules (rc=${fw_rc})"
      _AGSBX_UNINST_FAIL_COUNT=$(( _AGSBX_UNINST_FAIL_COUNT + 1 ))
    fi
  fi
  if declare -F agsbx_fw_ufw_cleanup_all >/dev/null 2>&1; then
    fw_rc=0
    agsbx_fw_ufw_cleanup_all 'clean' || fw_rc=$?
    if [ "$fw_rc" -ne 0 ]; then
      agsbx_log_err "uninstall: failed cleaning managed UFW rules (rc=${fw_rc})"
      _AGSBX_UNINST_FAIL_COUNT=$(( _AGSBX_UNINST_FAIL_COUNT + 1 ))
    fi
  fi
  if declare -F agsbx_ip_policy_restore_all >/dev/null 2>&1; then
    agsbx_ip_policy_restore_all || ip_rc=$?
    if [ "$ip_rc" -ne 0 ]; then
      agsbx_log_err "uninstall: failed restoring deployment IP policy (rc=${ip_rc})"
      _AGSBX_UNINST_FAIL_COUNT=$(( _AGSBX_UNINST_FAIL_COUNT + 1 ))
    fi
  fi
  if [ "$_AGSBX_UNINST_FAIL_COUNT" -gt 0 ]; then
    agsbx_log_err "firewall/IP policy cleanup encountered ${_AGSBX_UNINST_FAIL_COUNT} error(s); preserving meta/install.json, app/ and launcher for idempotent retry"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi
  agsbx_ui_step_ok '防火牆規則與 IP 策略已回收還原'

  agsbx_ui_step "[3/${_u_total}] 正在依受管清單清理代理設定、核心二進位、憑據與匯出檔案..."

  # Verify the docroot against this deployment before removing its private metadata.
  if [ -f "${AGSBX_FILE_SUB_CONFIG:-}" ] && declare -F agsbx_sub_uninstall_websbx >/dev/null 2>&1; then
    local websbx_existed='no' sub_un_rc=0
    if [ -e "${AGSBX_WEBSBX_DIR:-}" ] || [ -L "${AGSBX_WEBSBX_DIR:-}" ]; then websbx_existed='yes'; fi
    if [ "$websbx_existed" = 'yes' ]; then
      agsbx_sub_uninstall_websbx || sub_un_rc=$?
      if [ "$sub_un_rc" -eq 0 ]; then
        _AGSBX_UNINST_REMOVED_COUNT=$(( _AGSBX_UNINST_REMOVED_COUNT + 1 ))
      elif [ "$sub_un_rc" -eq "${AGSBX_TRI_FOREIGN:-3}" ]; then
        _AGSBX_UNINST_PRESERVED_UNKNOWN="${_AGSBX_UNINST_PRESERVED_UNKNOWN}${_AGSBX_UNINST_PRESERVED_UNKNOWN:+
}${AGSBX_WEBSBX_DIR} (unmanaged_or_symlink_websbx)"
      else
        agsbx_log_err "uninstall: failed removing managed subscription docroot ${AGSBX_WEBSBX_DIR} (rc=${sub_un_rc})"
        _AGSBX_UNINST_FAIL_COUNT=$(( _AGSBX_UNINST_FAIL_COUNT + 1 ))
      fi
    fi
  fi

  if [ "$_AGSBX_UNINST_FAIL_COUNT" -eq 0 ]; then
    _agsbx_uninst_sweep_root_subset 'proxy_only' || true
  fi

  # Remove meta/install.json ONLY after all other proxy artifacts cleared cleanly (prevents partial-clear deploy)
  if [ "$_AGSBX_UNINST_FAIL_COUNT" -eq 0 ] && [ -f "${AGSBX_FILE_INSTALL_JSON}" ] && [ ! -L "${AGSBX_FILE_INSTALL_JSON}" ]; then
    if agsbx_fs_safe_remove_file "${AGSBX_FILE_INSTALL_JSON}"; then
      _AGSBX_UNINST_REMOVED_COUNT=$(( _AGSBX_UNINST_REMOVED_COUNT + 1 ))
    else
      agsbx_log_err "uninstall: failed removing ${AGSBX_FILE_INSTALL_JSON}"
      _AGSBX_UNINST_FAIL_COUNT=$(( _AGSBX_UNINST_FAIL_COUNT + 1 ))
    fi
  fi
  if [ "$_AGSBX_UNINST_FAIL_COUNT" -eq 0 ] && [ -d "${AGSBX_DIR_META}" ] && [ ! -L "${AGSBX_DIR_META}" ] \
    && [ -z "$(ls -A -- "${AGSBX_DIR_META}" 2>/dev/null)" ]; then
    agsbx_fs_safe_rmdir_empty "${AGSBX_DIR_META}" || _AGSBX_UNINST_FAIL_COUNT=$(( _AGSBX_UNINST_FAIL_COUNT + 1 ))
  fi

  if [ "$scope" = 'clear-deploy' ]; then
    if [ "$_AGSBX_UNINST_FAIL_COUNT" -gt 0 ]; then
      agsbx_log_err "clear-deploy incomplete (${_AGSBX_UNINST_FAIL_COUNT} error(s)); do NOT deploy until cleanup succeeds on retry"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
    fi
    agsbx_ui_step_ok "[4/${_u_total}] 代理部署清理完成"
    agsbx_log_ok_dual \
      "代理部署已清空（共移除 ${_AGSBX_UNINST_REMOVED_COUNT} 個受管項目）" \
      "proxy deployment cleared (removed ${_AGSBX_UNINST_REMOVED_COUNT} managed item(s))"
    agsbx_log_info_dual \
      "已保留管理程式 (${AGSBX_DIR_APP})、快捷命令 (${AGSBX_LAUNCHER_PATH}) 與獨立系統調優 (${AGSBX_DIR_SYS_TUNING})" \
      "preserved management app (${AGSBX_DIR_APP}), launcher (${AGSBX_LAUNCHER_PATH}), and sys-tuning (${AGSBX_DIR_SYS_TUNING})"
    if [ -n "$_AGSBX_UNINST_PRESERVED_UNKNOWN" ]; then
      agsbx_log_warn_dual \
        "已完整保留 ${AGSBX_ROOT} 下的未受管／外部路徑：" \
        "preserved unmanaged/unknown path(s) under ${AGSBX_ROOT}:"
      while IFS= read -r line; do
        [ -n "$line" ] && agsbx_log_warn "  - ${line}"
      done <<EOF_CLR_UNK
$_AGSBX_UNINST_PRESERVED_UNKNOWN
EOF_CLR_UNK
    fi
    if agsbx_ui_is_human && [ "${AGSBX_INVOKED_VIA:-}" != 'tui' ]; then
      agsbx_ui_note '後續可直接執行 agsbx 進入互動選單重新部署，或以協議變數執行（例如 vlpt=443 agsbx install）。'
    fi
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 0
  fi

  # === Full Uninstall (`del`) Additional Steps ===
  if [ "$_AGSBX_UNINST_FAIL_COUNT" -gt 0 ]; then
    agsbx_log_err "full uninstall stopped before tuning/app removal (${_AGSBX_UNINST_FAIL_COUNT} error(s)); retry 'agsbx del'"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  # Step 3: Restore untouched independent host tuning BEFORE removing state/sys-tuning/ (§6.2 / Boundary #10)
  agsbx_ui_step "[4/${_u_total}] 正在檢查並還原未修改的獨立系統調優..."
  if [ -e "${AGSBX_FILE_SYS_TUNING_STATE}" ] || [ -L "${AGSBX_FILE_SYS_TUNING_STATE}" ]; then
    if declare -F agsbx_sys_tuning_restore_untouched >/dev/null 2>&1; then
      agsbx_sys_tuning_restore_untouched || tune_rc=$?
      if [ "$tune_rc" -ne 0 ]; then
        agsbx_log_err "failed restoring untouched host tuning (rc=${tune_rc}); preserving ${AGSBX_DIR_SYS_TUNING}, app/ and launcher for retry"
        [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
      fi
      agsbx_ui_step_ok '獨立系統調優還原完成'
    else
      agsbx_log_err "host tuning state exists (${AGSBX_FILE_SYS_TUNING_STATE}) but tuning restore module is not loaded in P2; preserving state/sys-tuning/, app/ and launcher"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    fi
  else
    agsbx_ui_step_note '無須還原獨立系統調優（未套用）'
  fi

  # Remove managed tuning dir & now-empty state/ dir (preserves unknown files)
  _agsbx_uninst_sweep_root_subset 'tuning_only' || true
  if [ -d "${AGSBX_DIR_STATE}" ] && [ ! -L "${AGSBX_DIR_STATE}" ] \
    && [ -z "$(ls -A -- "${AGSBX_DIR_STATE}" 2>/dev/null)" ]; then
    agsbx_fs_safe_rmdir_empty "${AGSBX_DIR_STATE}" || _AGSBX_UNINST_FAIL_COUNT=$(( _AGSBX_UNINST_FAIL_COUNT + 1 ))
  fi

  if [ "$_AGSBX_UNINST_FAIL_COUNT" -gt 0 ]; then
    agsbx_log_err "full uninstall stopped before app/ and launcher removal (${_AGSBX_UNINST_FAIL_COUNT} error(s)); retry 'agsbx del'"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  # Step 4: Remove managed app/ tree (preserving any unknown user files) and empty $AGSBX_ROOT via rmdir --
  agsbx_ui_step "[5/${_u_total}] 正在移除 AirGoSBX 管理程式與 agsbx 快捷命令..."
  _agsbx_uninst_sweep_root_subset 'app_only' || true
  if [ -d "${AGSBX_ROOT}" ] && [ ! -L "${AGSBX_ROOT}" ] \
    && [ -z "$(ls -A -- "${AGSBX_ROOT}" 2>/dev/null)" ]; then
    agsbx_fs_safe_rmdir_empty "${AGSBX_ROOT}" || _AGSBX_UNINST_FAIL_COUNT=$(( _AGSBX_UNINST_FAIL_COUNT + 1 ))
  fi

  if [ "$_AGSBX_UNINST_FAIL_COUNT" -gt 0 ]; then
    agsbx_log_err "full uninstall failed removing app/ tree; preserving launcher (${AGSBX_LAUNCHER_PATH}) for retry"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  # Step 5: Remove fixed dev2 launcher VERY LAST (never delete a foreign command at $AGSBX_LAUNCHER_PATH)
  if [ -e "${AGSBX_LAUNCHER_PATH}" ] || [ -L "${AGSBX_LAUNCHER_PATH}" ]; then
    if _agsbx_uninst_launcher_is_dev2 "${AGSBX_LAUNCHER_PATH}"; then
      if ! agsbx_fs_safe_remove_file "${AGSBX_LAUNCHER_PATH}"; then
        agsbx_log_err "failed removing launcher ${AGSBX_LAUNCHER_PATH}"
        [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
      fi
      _AGSBX_UNINST_REMOVED_COUNT=$(( _AGSBX_UNINST_REMOVED_COUNT + 1 ))
    else
      agsbx_log_warn "preserving non-dev2 command at ${AGSBX_LAUNCHER_PATH}"
    fi
  fi

  agsbx_log_ok_dual \
    "AirGoSBX 完整卸載完成（共移除 ${_AGSBX_UNINST_REMOVED_COUNT} 個受管項目）" \
    "Airgosbx full uninstall complete (removed ${_AGSBX_UNINST_REMOVED_COUNT} managed item(s))"
  if [ -n "$_AGSBX_UNINST_PRESERVED_UNKNOWN" ]; then
    agsbx_log_warn_dual \
      "已保留以下未受管／外部路徑（非空目錄不強制刪除）：" \
      "preserved unmanaged/unknown path(s) (root directory kept intact where non-empty):"
    while IFS= read -r line; do
      [ -n "$line" ] && agsbx_log_warn "  - ${line}"
    done <<EOF_FULL_UNK
$_AGSBX_UNINST_PRESERVED_UNKNOWN
EOF_FULL_UNK
  fi
  agsbx_ui_print_shortcuts 'uninstalled'

  [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
  return 0
}

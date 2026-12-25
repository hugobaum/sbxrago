# Airgosbx dev2 — L6 Deterministic CLI & Lazy TUI Router
# Routes lockless/read-only/mutating subcommands; enforces input & deferred-feature rules upfront;
# lazy-loads src/cli/tui.sh ONLY on bare interactive TTY invocation without deploy env vars.

[ -n "${_AGSBX_MOD_CLI_ROUTER_LOADED:-}" ] && return 0
_AGSBX_MOD_CLI_ROUTER_LOADED=1

_agsbx_cli_print_spec_issues() {
  local line code field msg
  if [ -n "${AGSBX_SPEC_ERRORS:-}" ]; then
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      code="${line%%|*}"
      line="${line#*|}"
      field="${line%%|*}"
      msg="${line#*|}"
      agsbx_log_err "[${field}] ${msg} (exit ${code})"
    done <<EOF_SPEC_ERRS
$AGSBX_SPEC_ERRORS
EOF_SPEC_ERRS
  fi
  if [ -n "${AGSBX_SPEC_WARNINGS:-}" ]; then
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      field="${line%%|*}"
      msg="${line#*|}"
      agsbx_log_warn "[${field}] ${msg}"
    done <<EOF_SPEC_WARNS
$AGSBX_SPEC_WARNINGS
EOF_SPEC_WARNS
  fi
}

# Safely invoke an L5 handler only if loaded; fail closed with exit 6 in early milestones (zero host changes)
_agsbx_cli_invoke_handler() {
  local op_label="${1:-}"
  local fn_name="${2:-}"
  shift 2 || return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  if declare -F "$fn_name" >/dev/null 2>&1; then
    "$fn_name" "$@"
    return $?
  fi
  agsbx_log_err "operation '${op_label}' is not enabled in this milestone build (no host changes made)"
  return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
}

_agsbx_cli_is_tty() {
  [ -t 0 ] && [ -t 1 ]
}

_agsbx_cli_is_deployed() {
  [ -f "${AGSBX_FILE_INSTALL_JSON:-}" ] && [ ! -L "${AGSBX_FILE_INSTALL_JSON:-}" ]
}

_agsbx_cli_lazy_load_tui() {
  local tui_file="${AGSBX_SRC_DIR:-}/cli/tui.sh"
  if [ ! -f "$tui_file" ] || [ -L "$tui_file" ] || [ ! -r "$tui_file" ]; then
    agsbx_log_err "interactive TUI module missing or unsafe: ${tui_file}"
    agsbx_log_err "minimal CLI recovery: run 'agsbx doctor', 'agsbx tx status', 'agsbx tx recover', 'agsbx status', or 'agsbx update'"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  # shellcheck disable=SC1090
  source "$tui_file" || {
    agsbx_log_err "failed loading interactive TUI module"
    agsbx_log_err "minimal CLI recovery: run 'agsbx doctor', 'agsbx tx status', 'agsbx tx recover', 'agsbx status', or 'agsbx update'"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  }
  if ! declare -F agsbx_tui_main >/dev/null 2>&1; then
    agsbx_log_err "interactive TUI entrypoint agsbx_tui_main missing after load"
    agsbx_log_err "minimal CLI recovery: run 'agsbx doctor', 'agsbx tx status', 'agsbx tx recover', or 'agsbx update'"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi
  return 0
}

_agsbx_cli_handle_deploy_op() {
  local op="${1:-install}"
  shift || true
  local rc=0
  agsbx_spec_normalize "$op" "$@" || rc=$?
  _agsbx_cli_print_spec_issues
  if [ "$rc" -ne 0 ]; then
    return "$rc"
  fi
  _agsbx_cli_invoke_handler "$op" "agsbx_engine_deploy_run" "$op"
}

_agsbx_cli_handle_cert_op() {
  local sub="${1:-reload}"
  local arg
  for arg in "$@"; do
    case "$arg" in
      --switch-source|--allow-sni-change)
        agsbx_log_err "flag '${arg}' is deferred past v2.0.0 (same-source, same-SNI only)"
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
        ;;
    esac
  done
  case "$sub" in
    status|reload|rotate|rollback)
      shift || true
      if [ "$#" -gt 0 ]; then
        agsbx_log_err "unexpected argument for cert ${sub}: ${1}"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      _agsbx_cli_invoke_handler "cert ${sub}" "agsbx_engine_cert_run" "$sub"
      ;;
    *)
      agsbx_log_err "unknown cert action '${sub}' (expected: status|reload|rotate|rollback)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

_agsbx_cli_handle_core_ctl() {
  local action="${1:-}"
  local target="${2:-all}"
  if [ "$#" -gt 2 ]; then
    agsbx_log_err "usage: agsbx ${action} [all|xray|sb|caddy|mita|cloudflared|sub_httpd]"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  if [ "$target" != 'all' ]; then
    case "$target" in
      sub_httpd|sub)
        target='sub_httpd'
        ;;
      *)
        target=$(agsbx_core_canonical_id "$target") || {
          agsbx_log_err "unknown core target: ${2:-}"
          return "${AGSBX_EXIT_INPUT_ERR:-2}"
        }
        ;;
    esac
  fi
  _agsbx_cli_invoke_handler "${action} ${target}" "agsbx_engine_service_ctl" "$action" "$target"
}

_agsbx_cli_handle_core_ver_op() {
  local cmd="${1:-}"
  local ver="${2:-}"
  if [ "$#" -gt 2 ]; then
    agsbx_log_err "usage: agsbx ${cmd} [version]"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  case "$cmd" in
    downx|downs)
      if [ -z "$ver" ]; then
        agsbx_log_err "${cmd} requires an explicit target version"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      ;;
  esac
  if [ -n "$ver" ] && [ "$ver" != 'latest' ] && ! agsbx_semver_valid "$ver"; then
    agsbx_log_err "invalid SemVer version '${ver}' for ${cmd}"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  _agsbx_cli_invoke_handler "$cmd" "agsbx_engine_upgrade_core" "$cmd" "$ver"
}

_agsbx_cli_handle_tune_op() {
  local action="${1:-status}"
  local scope="${2:-all}"
  if [ "$#" -gt 2 ]; then
    agsbx_log_err "usage: agsbx tune <status|apply|restore> [net|journald|all]"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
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
  _agsbx_cli_invoke_handler "tune ${action}" "agsbx_sys_tuning_cli" "$action" "$scope"
}

agsbx_cli_dispatch() {
  local cmd="${1:-}"

  # Bare `agsbx` without positional subcommand
  if [ -z "$cmd" ]; then
    if agsbx_opt_has_deploy_intent; then
      # Standalone `ipv=` restore ONLY when ipv is the sole deploy-intent key
      if [ "$(agsbx_opt_state 'ipv')" = 'empty' ]; then
        local _rk _other_deploy=0
        while IFS= read -r _rk; do
          [ -n "$_rk" ] || continue
          case "$_rk" in
            ipv|agsbxurl|ippz|showlinks) ;;
            *) _other_deploy=1; break ;;
          esac
        done <<EOF_IPV_ONLY_CHECK
$(agsbx_opt_list_set_keys)
EOF_IPV_ONLY_CHECK
        if [ "$_other_deploy" -eq 0 ]; then
          _agsbx_cli_invoke_handler 'restore-ip' 'agsbx_engine_restore_ip'
          return $?
        fi
      fi
      # Do not silently treat bare deploy syntax on an existing deployment as reset (§5.3)
      if _agsbx_cli_is_deployed; then
        agsbx_log_err "proxy deployment already exists; use 'agsbx rep' to modify configuration"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      _agsbx_cli_handle_deploy_op 'install'
      return $?
    fi

    if _agsbx_cli_is_tty; then
      _agsbx_cli_lazy_load_tui || return $?
      agsbx_tui_main
      return $?
    fi

    # Non-TTY bare invocation never blocks for keyboard input (§5.3)
    if _agsbx_cli_is_deployed; then
      if declare -F agsbx_diag_status_run >/dev/null 2>&1; then
        agsbx_diag_status_run
        return $?
      fi
      agsbx_cli_version
      agsbx_log_warn "deployment marker present (${AGSBX_FILE_INSTALL_JSON}); status handler not loaded"
      return 0
    fi
    agsbx_cli_help >&2
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  shift || true
  case "$cmd" in
    version|--version|-v)
      agsbx_cli_version
      ;;
    help|--help|-h)
      agsbx_cli_help
      ;;
    vars)
      agsbx_cli_vars
      ;;
    cmds)
      agsbx_cli_cmds
      ;;
    schema)
      agsbx_cli_schema_json "$@"
      ;;
    install)
      if _agsbx_cli_is_deployed; then
        agsbx_log_err "proxy deployment already exists; use 'agsbx rep' to modify or 'agsbx clear-deploy' first"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      _agsbx_cli_handle_deploy_op 'install' "$@"
      ;;
    rep)
      _agsbx_cli_handle_deploy_op 'rep' "$@"
      ;;
    restore-ip)
      [ "$#" -eq 0 ] || { agsbx_log_err "unexpected arguments for restore-ip"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      _agsbx_cli_invoke_handler 'restore-ip' 'agsbx_engine_restore_ip'
      ;;
    cert)
      _agsbx_cli_handle_cert_op "$@"
      ;;
    tune)
      _agsbx_cli_handle_tune_op "$@"
      ;;
    start|stop|restart|reload)
      _agsbx_cli_handle_core_ctl "$cmd" "$@"
      ;;
    res)
      [ "$#" -eq 0 ] || { agsbx_log_err "unexpected arguments for res"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      _agsbx_cli_invoke_handler 'res' 'agsbx_engine_res'
      ;;
    upx|ups|upm|downx|downs)
      _agsbx_cli_handle_core_ver_op "$cmd" "$@"
      ;;
    update)
      _agsbx_cli_invoke_handler 'update' 'agsbx_engine_update_app' "$@"
      ;;
    upacme)
      _agsbx_cli_invoke_handler 'upacme' 'agsbx_engine_upacme' "$@"
      ;;
    status)
      [ "$#" -eq 0 ] || { agsbx_log_err "unexpected arguments for status"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      _agsbx_cli_invoke_handler 'status' 'agsbx_diag_status_run'
      ;;
    list)
      _agsbx_cli_invoke_handler 'list' 'agsbx_export_list_run' "$@"
      ;;
    export)
      _agsbx_cli_invoke_handler 'export' 'agsbx_export_files_run' "$@"
      ;;
    check)
      local chk_mode="${1:-local}"
      [ "$#" -le 1 ] || { agsbx_log_err "usage: agsbx check [basic|local|full]"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      case "$chk_mode" in
        basic|local|full) _agsbx_cli_invoke_handler "check ${chk_mode}" 'agsbx_diag_check_run' "$chk_mode" ;;
        *) agsbx_log_err "unknown check mode '${chk_mode}' (expected: basic|local|full)"; return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
      esac
      ;;
    doctor)
      local doc_mode="${1:-local}"
      [ "$#" -le 1 ] || { agsbx_log_err "usage: agsbx doctor [local|full]"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      case "$doc_mode" in
        local|full) _agsbx_cli_invoke_handler "doctor ${doc_mode}" 'agsbx_diag_doctor_run' "$doc_mode" ;;
        *) agsbx_log_err "unknown doctor mode '${doc_mode}' (expected: local|full)"; return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
      esac
      ;;
    clear-deploy)
      [ "$#" -eq 0 ] || { agsbx_log_err "unexpected arguments for clear-deploy"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      _agsbx_cli_invoke_handler 'clear-deploy' 'agsbx_engine_uninstall_run' 'clear-deploy'
      ;;
    del)
      [ "$#" -eq 0 ] || { agsbx_log_err "unexpected arguments for del"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      _agsbx_cli_invoke_handler 'del' 'agsbx_engine_uninstall_run' 'full'
      ;;
    tx)
      local tx_act="${1:-status}"
      [ "$#" -le 1 ] || { agsbx_log_err "usage: agsbx tx <status|recover>"; return "${AGSBX_EXIT_INPUT_ERR:-2}"; }
      case "$tx_act" in
        status|recover) _agsbx_cli_invoke_handler "tx ${tx_act}" 'agsbx_tx_cli_run' "$tx_act" ;;
        *) agsbx_log_err "unknown tx action '${tx_act}' (expected: status|recover)"; return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
      esac
      ;;
    *)
      agsbx_log_err "unknown command '${cmd}' (run 'agsbx help' for usage)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

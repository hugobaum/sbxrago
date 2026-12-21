#!/usr/bin/env bash
# Airgosbx dev2 — Single Release Entrypoint & Deterministic Module Loader
# Resolves release bundle dir or source tree dir without relying on $PWD.
# Zero `set -e`, zero `eval`, sources each declared module in modules.list strictly once.

_m_err() {
  printf '[ERR] agsbx main: %s\n' "$*" >&2
}

_m_resolve_app_layout() {
  local self_path="${BASH_SOURCE[0]:-$0}"
  local script_dir parent_dir

  if [ -L "$self_path" ]; then
    _m_err "refusing to execute symlinked main.sh"
    return 3
  fi
  case "$self_path" in
    */*) script_dir=$(cd -- "${self_path%/*}" 2>/dev/null && pwd -P) || return 3 ;;
    *)   script_dir=$(pwd -P) || return 3 ;;
  esac

  # Mode 1: Unpacked release bundle (<rel_dir>/{main.sh,modules.list,src/,contracts/})
  if [ -f "${script_dir}/modules.list" ] && [ -d "${script_dir}/src" ]; then
    AGSBX_APP_DIR="$script_dir"
    AGSBX_SRC_DIR="${script_dir}/src"
    AGSBX_CONTRACTS_DIR="${script_dir}/contracts"
    AGSBX_MODULES_LIST="${script_dir}/modules.list"
    AGSBX_RUN_MODE='bundle'
    return 0
  fi

  # Mode 2: Git source tree (<repo>/src/app/main.sh + <repo>/scripts/modules.list)
  parent_dir=$(cd -- "${script_dir}/../.." 2>/dev/null && pwd -P) || return 3
  if [ -f "${parent_dir}/scripts/modules.list" ] && [ -d "${parent_dir}/src" ]; then
    AGSBX_APP_DIR="$parent_dir"
    AGSBX_SRC_DIR="${parent_dir}/src"
    AGSBX_CONTRACTS_DIR="${parent_dir}/contracts"
    AGSBX_MODULES_LIST="${parent_dir}/scripts/modules.list"
    AGSBX_RUN_MODE='source_tree'
    return 0
  fi

  _m_err "cannot locate modules.list and src/ relative to ${script_dir}"
  return 3
}

_m_load_modules() {
  local list_file="${AGSBX_MODULES_LIST:?}"
  local line abs seen_list=''
  local re_mod='^src/[a-z0-9_]+/[a-z0-9_]+\.sh$'

  [ -f "$list_file" ] && [ ! -L "$list_file" ] && [ -r "$list_file" ] || {
    _m_err "modules.list missing or unreadable: ${list_file}"
    return 3
  }

  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ''|'#'*) continue ;;
    esac
    if ! [[ "$line" =~ $re_mod ]]; then
      _m_err "invalid module entry in modules.list: ${line}"
      return 3
    fi
    case " ${seen_list} " in
      *" ${line} "*)
        _m_err "duplicate module entry in modules.list: ${line}"
        return 3
        ;;
    esac
    seen_list="${seen_list}${seen_list:+ }${line}"

    abs="${AGSBX_APP_DIR}/${line}"
    if [ ! -f "$abs" ] || [ -L "$abs" ] || [ ! -r "$abs" ]; then
      _m_err "missing or unsafe module file: ${abs}"
      return 3
    fi
    # shellcheck disable=SC1090
    if ! source "$abs"; then
      _m_err "failed loading module: ${line}"
      return 1
    fi
  done < "$list_file"

  if [ -z "$seen_list" ]; then
    _m_err "modules.list contains zero modules"
    return 3
  fi
  return 0
}

# Read-only isolated selfcheck invoked by `agsbx update` (`<new_dir>/main.sh __selfcheck 8>&-`)
# and `dev2/install.sh` before activating a release. Zero writes, zero lock acquisition.
_m_run_selfcheck() {
  local c_file tui_file

  if ! agsbx_version_display_valid "${AGSBX_VERSION:-}"; then
    _m_err "selfcheck failed: invalid display version '${AGSBX_VERSION:-}'"
    return 1
  fi
  if [ "${AGSBX_CONTRACT_VERSION:-}" != '2.0.0' ]; then
    _m_err "selfcheck failed: unexpected contract_version '${AGSBX_CONTRACT_VERSION:-}'"
    return 1
  fi

  for c_file in paths.schema.json protocols.json cli-schema.json sources.tsv app-bundle.schema.json; do
    if [ ! -f "${AGSBX_CONTRACTS_DIR}/${c_file}" ] || [ -L "${AGSBX_CONTRACTS_DIR}/${c_file}" ]; then
      _m_err "selfcheck failed: missing contract ${c_file}"
      return 1
    fi
  done

  tui_file="${AGSBX_SRC_DIR}/cli/tui.sh"
  if [ ! -f "$tui_file" ] || [ -L "$tui_file" ]; then
    _m_err "selfcheck failed: missing lazy TUI module ${tui_file}"
    return 1
  fi

  if [ "$AGSBX_RUN_MODE" = 'bundle' ]; then
    if [ ! -f "${AGSBX_APP_DIR}/manifest.sha256" ] || [ -L "${AGSBX_APP_DIR}/manifest.sha256" ]; then
      _m_err "selfcheck failed: missing manifest.sha256 in bundle"
      return 1
    fi
    if ! command -v sha256sum >/dev/null 2>&1; then
      _m_err "selfcheck failed: sha256sum not found"
      return 6
    fi
    if ! ( cd -- "$AGSBX_APP_DIR" && sha256sum -c manifest.sha256 >/dev/null 2>&1 ); then
      _m_err "selfcheck failed: bundle manifest.sha256 mismatch"
      return 1
    fi
  fi

  if ! declare -F agsbx_cli_dispatch >/dev/null 2>&1 \
    || ! declare -F agsbx_cli_schema_json >/dev/null 2>&1; then
    _m_err "selfcheck failed: required CLI entrypoints not loaded"
    return 1
  fi

  printf 'SELFCHECK_OK mode=%s version=%s contract=%s\n' \
    "$AGSBX_RUN_MODE" "${AGSBX_VERSION:-}" "${AGSBX_CONTRACT_VERSION:-}"
  return 0
}

_m_main() {
  local rc
  _m_resolve_app_layout || return $?
  _m_load_modules || return $?

  # Refresh canonical paths with AGSBX_ROOT (set by launcher or default)
  agsbx_paths_init "${AGSBX_ROOT:-}" || return 1

  if [ "${1:-}" = '__selfcheck' ]; then
    _m_run_selfcheck
    return $?
  fi

  if [ "${1:-}" = '__restore_hops' ]; then
    local hop_lock=0 hop_rc=0
    agsbx_sys_require_linux || return $?
    agsbx_sys_require_root || return $?
    if ! agsbx_lock_is_held exclusive; then
      agsbx_lock_acquire exclusive || return $?
      hop_lock=1
    fi
    agsbx_fw_restore_hops_from_state || hop_rc=$?
    [ "$hop_lock" -eq 1 ] && agsbx_lock_release
    return "$hop_rc"
  fi

  if [ "${1:-}" = '__sync_argo_temp' ]; then
    local argo_lock=0 argo_rc=0
    agsbx_sys_require_linux || return $?
    agsbx_sys_require_root || return $?
    if ! agsbx_lock_is_held exclusive; then
      agsbx_lock_acquire exclusive || return $?
      argo_lock=1
    fi
    agsbx_argo_sync_temp_domain || argo_rc=$?
    [ "$argo_lock" -eq 1 ] && agsbx_lock_release
    return "$argo_rc"
  fi

  # Capture user environment into tri-state store and clear secrets from env immediately (#12)
  agsbx_opt_snapshot_env || return 1

  rc=0
  agsbx_cli_dispatch "$@" || rc=$?
  return "$rc"
}

_m_main "$@"
exit $?

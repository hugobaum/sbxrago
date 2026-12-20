# Airgosbx dev2 — L6 Machine-Readable CLI Schema Output (`agsbx schema --json`)
# Serves contracts/cli-schema.json directly after validation so CLI and GUI stay byte-identical.

[ -n "${_AGSBX_MOD_CLI_SCHEMA_LOADED:-}" ] && return 0
_AGSBX_MOD_CLI_SCHEMA_LOADED=1

agsbx_cli_schema_json() {
  local mode="${1:-}"
  local schema_file="${AGSBX_CONTRACTS_DIR:-}/cli-schema.json"

  if [ "$#" -ne 1 ] || [ "$mode" != '--json' ]; then
    agsbx_log_err "usage: agsbx schema --json"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  if [ -z "${AGSBX_CONTRACTS_DIR:-}" ] || [ ! -f "$schema_file" ] || [ -L "$schema_file" ]; then
    agsbx_log_err "contract schema file missing or unsafe: ${schema_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if ! agsbx_json_validate "$schema_file"; then
    agsbx_log_err "contract schema file failed JSON validation: ${schema_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  cat -- "$schema_file"
  return 0
}

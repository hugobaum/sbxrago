# Airgosbx dev2 — L0 Exit Codes & Tri-State Query Codes (zero I/O, zero side effects)

[ -n "${_AGSBX_MOD_CORE_EXIT_CODES_LOADED:-}" ] && return 0
_AGSBX_MOD_CORE_EXIT_CODES_LOADED=1

# Public CLI exit codes (see contracts/cli-schema.json)
AGSBX_EXIT_OK=0
AGSBX_EXIT_RUNTIME_ERR=1
AGSBX_EXIT_INPUT_ERR=2
AGSBX_EXIT_PREFLIGHT_ERR=3
AGSBX_EXIT_TX_ROLLED_BACK=4
AGSBX_EXIT_TX_ROLLBACK_PARTIAL=5
AGSBX_EXIT_PLATFORM_ERR=6
AGSBX_EXIT_TEMPFAIL=7
AGSBX_EXIT_SIGINT=130
AGSBX_EXIT_SIGTERM=143

# Internal tri-state query codes (never collapse ERR=2 via || or !)
AGSBX_TRI_YES=0
AGSBX_TRI_NO=1
AGSBX_TRI_ERR=2
AGSBX_TRI_FOREIGN=3

agsbx_exit_name() {
  local code="${1:-}"
  case "$code" in
    0)   printf '%s\n' 'AGSBX_EXIT_OK' ;;
    1)   printf '%s\n' 'AGSBX_EXIT_RUNTIME_ERR' ;;
    2)   printf '%s\n' 'AGSBX_EXIT_INPUT_ERR' ;;
    3)   printf '%s\n' 'AGSBX_EXIT_PREFLIGHT_ERR' ;;
    4)   printf '%s\n' 'AGSBX_EXIT_TX_ROLLED_BACK' ;;
    5)   printf '%s\n' 'AGSBX_EXIT_TX_ROLLBACK_PARTIAL' ;;
    6)   printf '%s\n' 'AGSBX_EXIT_PLATFORM_ERR' ;;
    7)   printf '%s\n' 'AGSBX_EXIT_TEMPFAIL' ;;
    130) printf '%s\n' 'AGSBX_EXIT_SIGINT' ;;
    143) printf '%s\n' 'AGSBX_EXIT_SIGTERM' ;;
    *)   printf '%s\n' 'AGSBX_EXIT_UNKNOWN' ; return 1 ;;
  esac
}

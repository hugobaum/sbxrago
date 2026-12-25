# Airgosbx dev2 — L3 Provider Metadata, Core Derivation & Fail-Closed Hook Registry
# Zero calls into src/cores/* (prevents L3 <-> L4B cycle); never silently returns 0 on missing hooks.

[ -n "${_AGSBX_MOD_SPEC_CORE_REGISTRY_LOADED:-}" ] && return 0
_AGSBX_MOD_SPEC_CORE_REGISTRY_LOADED=1

AGSBX_CORE_PROVIDERS='xray singbox caddy mita'
AGSBX_CORE_ALL_WITH_HELPERS='xray singbox caddy mita cloudflared'
AGSBX_CORE_REQUIRED_HOOK_SLOTS='render validate health export inventory'

agsbx_core_canonical_id() {
  case "${1:-}" in
    xray|xr)                printf 'xray\n' ;;
    singbox|sing-box|sb)    printf 'singbox\n' ;;
    caddy)                  printf 'caddy\n' ;;
    mita)                   printf 'mita\n' ;;
    cloudflared|cf)         printf 'cloudflared\n' ;;
    *)                      return 1 ;;
  esac
}

agsbx_core_is_proxy_provider() {
  case "${1:-}" in
    xray|singbox|caddy|mita) return 0 ;;
    *) return 1 ;;
  esac
}

agsbx_core_binary_name() {
  case "${1:-}" in
    xray)        printf 'xray\n' ;;
    singbox)     printf 'sing-box\n' ;;
    caddy)       printf 'caddy\n' ;;
    mita)        printf 'mita\n' ;;
    cloudflared) printf 'cloudflared\n' ;;
    *)           return 1 ;;
  esac
}

agsbx_core_config_relpath() {
  case "${1:-}" in
    xray)        printf 'config/xray.json\n' ;;
    singbox)     printf 'config/sing-box.json\n' ;;
    caddy)       printf 'config/Caddyfile\n' ;;
    mita)        printf 'config/mita.json\n' ;;
    cloudflared) printf '\n' ;;
    *)           return 1 ;;
  esac
}

agsbx_core_is_package_managed() {
  case "${1:-}" in
    mita) return 0 ;;
    xray|singbox|caddy|cloudflared) return 1 ;;
    *) return 2 ;;
  esac
}

# Tri-state: 0=supported, 1=unsupported, 2=invalid provider/backend
agsbx_core_supports_init() {
  local provider="${1:-}"
  local init_backend="${2:-}"
  case "$init_backend" in
    systemd|openrc|noinit) ;;
    *) return 2 ;;
  esac
  case "$provider" in
    mita)
      [ "$init_backend" = 'systemd' ]
      ;;
    xray|singbox|caddy|cloudflared)
      return 0
      ;;
    *)
      return 2
      ;;
  esac
}

# Register all 5 required hooks for a proxy provider (called by src/cores/<core>.sh on load)
agsbx_core_register_hooks() {
  local provider="${1:-}"
  local fn_render="${2:-}"
  local fn_validate="${3:-}"
  local fn_health="${4:-}"
  local fn_export="${5:-}"
  local fn_inventory="${6:-}"
  local re_fn='^[A-Za-z_][A-Za-z0-9_]*$'
  local fn

  agsbx_core_is_proxy_provider "$provider" || return 1
  for fn in "$fn_render" "$fn_validate" "$fn_health" "$fn_export" "$fn_inventory"; do
    [[ "$fn" =~ $re_fn ]] || return 1
  done

  printf -v "_AGSBX_CORE_HOOK_${provider}__render" '%s' "$fn_render"
  printf -v "_AGSBX_CORE_HOOK_${provider}__validate" '%s' "$fn_validate"
  printf -v "_AGSBX_CORE_HOOK_${provider}__health" '%s' "$fn_health"
  printf -v "_AGSBX_CORE_HOOK_${provider}__export" '%s' "$fn_export"
  printf -v "_AGSBX_CORE_HOOK_${provider}__inventory" '%s' "$fn_inventory"
  return 0
}

# Resolve verified hook function name for L5 engine callers (fails closed if unregistered/missing)
agsbx_core_get_hook() {
  local provider="${1:-}"
  local slot="${2:-}"
  local var fn
  agsbx_core_is_proxy_provider "$provider" || return 1
  case "$slot" in
    render|validate|health|export|inventory) ;;
    *) return 1 ;;
  esac
  var="_AGSBX_CORE_HOOK_${provider}__${slot}"
  fn="${!var:-}"
  [ -n "$fn" ] || return 1
  declare -F "$fn" >/dev/null 2>&1 || return 1
  printf '%s\n' "$fn"
  return 0
}

# Preflight verification: confirms every required hook for provider is registered & defined.
# Prints missing slot name on failure so L5 aborts before stopping any live service.
agsbx_core_verify_hooks_loaded() {
  local IFS=$' \t\n'
  local provider="${1:-}"
  local slot
  agsbx_core_is_proxy_provider "$provider" || return 1
  for slot in $AGSBX_CORE_REQUIRED_HOOK_SLOTS; do
    if ! agsbx_core_get_hook "$provider" "$slot" >/dev/null; then
      printf '%s:%s\n' "$provider" "$slot" >&2
      return 1
    fi
  done
  return 0
}

# Full required provider derivation (exact parity with airgosbx-gui.html inferredCores() L2424-2433)
# Args:
#   $1: space-separated selected protocol IDs
#   $2: secondary_needs_singbox (yes|no)
#   $3: sub_enabled (yes|no)
#   $4: argo_enabled (yes|no)
# Prints canonical ordered provider IDs (one per line)
agsbx_core_derive_required() {
  local IFS=$' \t\n'
  local selected_protos="${1:-}"
  local secondary_needs_sb="${2:-no}"
  local sub_enabled="${3:-no}"
  local argo_enabled="${4:-no}"
  local need_xr=0 need_sb=0 need_caddy=0 need_mita=0 need_cf=0
  local p resolved

  case "$secondary_needs_sb" in yes|no) ;; *) return 1 ;; esac
  case "$sub_enabled" in yes|no) ;; *) return 1 ;; esac
  case "$argo_enabled" in yes|no) ;; *) return 1 ;; esac

  for p in $selected_protos; do
    _agsbx_proto_resolve_core_into "$p" "$selected_protos" resolved || return 1
    case "$resolved" in
      xray)    need_xr=1 ;;
      singbox) need_sb=1 ;;
      caddy)   need_caddy=1 ;;
      mita)    need_mita=1 ;;
      *)       return 1 ;;
    esac
  done

  if [ "$secondary_needs_sb" = 'yes' ]; then
    need_sb=1
  fi
  if [ "$sub_enabled" = 'yes' ] && [ "$need_xr" -eq 0 ]; then
    need_sb=1
  fi
  if [ "$argo_enabled" = 'yes' ]; then
    need_cf=1
  fi

  [ "$need_xr" -eq 1 ] && printf 'xray\n'
  [ "$need_sb" -eq 1 ] && printf 'singbox\n'
  [ "$need_caddy" -eq 1 ] && printf 'caddy\n'
  [ "$need_mita" -eq 1 ] && printf 'mita\n'
  [ "$need_cf" -eq 1 ] && printf 'cloudflared\n'
  return 0
}

# Computes which core serves the subscription HTTPS proxy (xray if active, else singbox)
agsbx_core_sub_tls_provider() {
  local IFS=$' \t\n'
  local derived_cores="${1:-}"
  local c
  for c in $derived_cores; do
    if [ "$c" = 'xray' ]; then
      printf 'xray\n'
      return 0
    fi
  done
  for c in $derived_cores; do
    if [ "$c" = 'singbox' ]; then
      printf 'singbox\n'
      return 0
    fi
  done
  return 1
}

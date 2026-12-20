# Airgosbx dev2 — L4A External Certificate Materializer & Source Registry (P3/S3.2)
# Reads operator-supplied external certificate/key files (NEVER mutating or deleting originals),
# enforces full 5-layer validation (#20 L1-L5), and materializes immutable 0600 copies under
# certs/releases/<gen_id>/ with source metadata recorded in certs/external/source.kv.

[ -n "${_AGSBX_MOD_DOMAIN_CERTS_EXTERNAL_LOADED:-}" ] && return 0
_AGSBX_MOD_DOMAIN_CERTS_EXTERNAL_LOADED=1

# Resolve primary SNI/identifier for an external certificate:
# uses explicit_sni when supplied, otherwise derives first concrete (non-wildcard preferred) SAN.
agsbx_cert_external_resolve_sni() {
  local cert_pem="${1:-}"
  local explicit_sni="${2:-}"
  local sans line concrete='' wildcard_base=''

  if [ -n "$explicit_sni" ]; then
    if agsbx_valid_ip "$explicit_sni"; then
      printf '%s\n' "$explicit_sni"
      return 0
    elif agsbx_valid_domain "$explicit_sni"; then
      agsbx_normalize_domain "$explicit_sni"
      return 0
    fi
    agsbx_log_err "invalid explicit SNI/identifier for external certificate: ${explicit_sni}"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  sans=$(agsbx_cert_list_sans "$cert_pem" 2>/dev/null) || sans=''
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    case "$line" in
      \*.*)
        if [ -z "$wildcard_base" ] && agsbx_valid_domain "${line#\*.}"; then
          wildcard_base=$(agsbx_normalize_domain "${line#\*.}")
        fi
        ;;
      *)
        if agsbx_valid_ip "$line"; then
          concrete="$line"
          break
        elif agsbx_valid_domain "$line"; then
          concrete=$(agsbx_normalize_domain "$line")
          break
        fi
        ;;
    esac
  done <<EOF_EXT_SANS
$sans
EOF_EXT_SANS

  if [ -n "$concrete" ]; then
    printf '%s\n' "$concrete"
    return 0
  fi
  if [ -n "$wildcard_base" ]; then
    printf '%s\n' "$wildcard_base"
    return 0
  fi

  agsbx_log_err "unable to derive valid SAN domain or IP from external certificate: ${cert_pem}"
  return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
}

# Write external source metadata KV1 (certs/external/source.kv, 0600)
agsbx_cert_external_write_source_kv() {
  local kv_file="${1:-}"
  local cert_src="${2:-}"
  local key_src="${3:-}"
  local sni="${4:-}"
  local parent base_dir

  [ -n "$kv_file" ] && [ -n "$cert_src" ] && [ -n "$key_src" ] && [ -n "$sni" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  agsbx_fs_is_safe_abs_path "$cert_src" && [ "$cert_src" != '/' ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  agsbx_fs_is_safe_abs_path "$key_src" && [ "$key_src" != '/' ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"

  parent="${kv_file%/*}"
  base_dir="$parent"
  if [ -n "${AGSBX_ROOT:-}" ] && { [ "$parent" = "$AGSBX_ROOT" ] || agsbx_fs_is_strict_subpath "$AGSBX_ROOT" "$parent"; }; then
    base_dir="$AGSBX_ROOT"
  fi
  agsbx_fs_ensure_dir "$parent" 0700 "$base_dir" || return 1

  agsbx_kv_clear CERT_EXT_OUT || return 1
  agsbx_kv_set CERT_EXT_OUT 'cert_source_path' "$cert_src" || return 1
  agsbx_kv_set CERT_EXT_OUT 'key_source_path' "$key_src" || return 1
  agsbx_kv_set CERT_EXT_OUT 'sni' "$sni" || return 1
  agsbx_kv_write "$kv_file" CERT_EXT_OUT 'cert_external_source' 1 0600
}

# Load & validate certs/external/source.kv into out_ns
agsbx_cert_external_load_source_kv() {
  local kv_file="${1:-${AGSBX_FILE_CERT_EXTERNAL_KV:-}}"
  local out_ns="${2:-CERT_EXT_IN}"
  local c_src k_src sni

  [ -n "$kv_file" ] && [ -f "$kv_file" ] && [ ! -L "$kv_file" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_kv_load "$kv_file" "$out_ns" 'cert_external_source' 1 || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  c_src=$(agsbx_kv_get "$out_ns" 'cert_source_path' 2>/dev/null) || c_src=''
  k_src=$(agsbx_kv_get "$out_ns" 'key_source_path' 2>/dev/null) || k_src=''
  sni=$(agsbx_kv_get "$out_ns" 'sni' 2>/dev/null) || sni=''

  if ! agsbx_fs_is_safe_abs_path "$c_src" || [ "$c_src" = '/' ] \
    || ! agsbx_fs_is_safe_abs_path "$k_src" || [ "$k_src" = '/' ] \
    || ! { agsbx_valid_domain "$sni" || agsbx_valid_ip "$sni"; }; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "corrupted external certificate source record: ${kv_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# Validate external certificate/key across all 5 layers (#20) and materialize an immutable generation
# under <certs_dir>/releases/<gen_id>/ without ever modifying or removing external source files.
# Args: $1=certs_dir, $2=cert_src, $3=key_src, $4=expected_sni(opt), $5=out_ns(opt), $6=prev_gen(opt)
agsbx_cert_external_materialize() {
  local certs_dir="${1:-${AGSBX_DIR_CERTS:-}}"
  local cert_src="${2:-}"
  local key_src="${3:-}"
  local expected_sni="${4:-}"
  local out_ns="${5:-CERT_EXT_GEN}"
  local prev_gen="${6:-}"
  local resolved_sni='' val_rc=0

  if ! agsbx_fs_is_safe_abs_path "$cert_src" || [ "$cert_src" = '/' ] \
    || ! agsbx_fs_is_safe_abs_path "$key_src" || [ "$key_src" = '/' ]; then
    agsbx_log_err "external certcrt/certkey must be safe absolute paths"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  if [ ! -f "$cert_src" ] || [ -d "$cert_src" ] || [ ! -r "$cert_src" ] \
    || [ ! -f "$key_src" ] || [ -d "$key_src" ] || [ ! -r "$key_src" ]; then
    agsbx_log_err "external certificate or key file is missing or unreadable"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  resolved_sni=$(agsbx_cert_external_resolve_sni "$cert_src" "$expected_sni") || return $?

  # External source files outside $AGSBX_ROOT may be symlinks (e.g. /etc/letsencrypt/live/...),
  # so validate them with AGSBX_CERT_REQUIRE_REGULAR=no; materialized copies are strictly 0600 regular files.
  AGSBX_CERT_REQUIRE_REGULAR='no' agsbx_cert_validate_bundle "$cert_src" "$key_src" 'external' "$resolved_sni" || val_rc=$?
  if [ "$val_rc" -ne 0 ]; then
    return "$val_rc"
  fi

  agsbx_cert_create_generation "$certs_dir" "$cert_src" "$key_src" 'ca' 'external' \
    "$resolved_sni" "$out_ns" "$prev_gen" "$resolved_sni" || return $?
  agsbx_kv_set "$out_ns" 'external_cert_path' "$cert_src" || return 1
  agsbx_kv_set "$out_ns" 'external_key_path' "$key_src" || return 1
  return 0
}

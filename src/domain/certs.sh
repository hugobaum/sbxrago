# Airgosbx dev2 — L4A Immutable Certificate Generations, R3-09 Source Planner & `agsbx cert` Engine
# Architecture guarantees (§6.3, R3-09, #20):
# - Every verified certificate pair lives in an immutable 0600 regular-file directory:
#     certs/releases/<gen_id>/{cert.pem,private.key,meta.kv}  (zero symlinks!)
# - Core configs reference the paired generation paths directly (no fixed-path mixed-pair races).
# - certs/active.kv records current + previous generation and source metadata.
# - v2.0.0 scope strictly enforces SAME-SOURCE, SAME-SNI active rotation & rollback;
#   cross-source switching or SNI changes fail closed with exit 6 BEFORE any mutation.
# - Active rotation verifies rendered configs, health, AND live TCP presented TLS SHA-256 fingerprint,
#   rolling back atomically via Stage 0-6 transaction on any mismatch or reload failure.

[ -n "${_AGSBX_MOD_DOMAIN_CERTS_LOADED:-}" ] && return 0
_AGSBX_MOD_DOMAIN_CERTS_LOADED=1

# --- 1. Immutable Generation Lifecycle (Create, Load, Cleanup, Prune) ---

# Safely remove a single uncommitted certificate generation directory under certs/releases/
agsbx_cert_cleanup_generation() {
  local gen_dir="${1:-}"
  [ -n "$gen_dir" ] || return 0
  if agsbx_fs_is_safe_abs_path "$gen_dir" && [ -d "$gen_dir" ] && [ ! -L "$gen_dir" ]; then
    agsbx_fs_safe_remove_file "${gen_dir}/cert.pem" || true
    agsbx_fs_safe_remove_file "${gen_dir}/private.key" || true
    agsbx_fs_safe_remove_file "${gen_dir}/meta.kv" || true
    agsbx_fs_safe_rmdir_empty "$gen_dir" || true
  fi
  return 0
}

# Materialize verified cert_pem & key_pem into a brand-new immutable generation directory:
#   <certs_dir>/releases/<gen_id>/{cert.pem,private.key,meta.kv} (0600, regular files only).
# Validates materialized copies across all 5 layers (#20; selfsigned skips L5).
# Args: $1=certs_dir, $2=src_cert, $3=src_key, $4=mode (selfsigned|ca|caddy),
#       $5=source (selfsigned|external|acme-http|acme-alpn|acme-dns|acme-ip|caddy),
#       $6=sni, $7=out_ns(opt), $8=prev_gen(opt), $9=identifiers_space(opt)
agsbx_cert_create_generation() {
  local certs_dir="${1:-${AGSBX_DIR_CERTS:-}}"
  local src_cert="${2:-}"
  local src_key="${3:-}"
  local mode="${4:-}"
  local source="${5:-}"
  local sni="${6:-}"
  local out_ns="${7:-CERT_GEN}"
  local prev_gen="${8:-}"
  local identifiers_space="${9:-$sni}"
  local IFS=$' \t\n'

  local base_dir ts rand_hex gen_id gen_dir cert_p key_p meta_p now_utc sha256_fp
  local id_args=() tok val_rc=0

  [ -n "$certs_dir" ] && [ -f "$src_cert" ] && [ -f "$src_key" ] && [ -n "$mode" ] && [ -n "$source" ] && [ -n "$sni" ] \
    || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  while [ "${#certs_dir}" -gt 1 ] && [ "${certs_dir%/}" != "$certs_dir" ]; do
    certs_dir="${certs_dir%/}"
  done

  base_dir="$certs_dir"
  if [ -n "${AGSBX_ROOT:-}" ] && { [ "$certs_dir" = "$AGSBX_ROOT" ] || agsbx_fs_is_strict_subpath "$AGSBX_ROOT" "$certs_dir"; }; then
    base_dir="$AGSBX_ROOT"
  fi
  agsbx_fs_ensure_dir "$certs_dir" 0700 "$base_dir" || return 1
  agsbx_fs_ensure_dir "${certs_dir}/releases" 0700 "$base_dir" || return 1

  ts=$(LC_ALL=C date -u '+%Y%m%dT%H%M%SZ') || return 1
  rand_hex=$(agsbx_secrets_rand_hex 4) || return $?
  gen_id="${ts}-${rand_hex}"
  gen_dir="${certs_dir}/releases/${gen_id}"
  agsbx_fs_ensure_dir "$gen_dir" 0700 "$base_dir" || return 1

  cert_p="${gen_dir}/cert.pem"
  key_p="${gen_dir}/private.key"
  meta_p="${gen_dir}/meta.kv"

  if ! agsbx_fs_atomic_write_file "$cert_p" 0600 < "$src_cert" \
    || ! agsbx_fs_atomic_write_file "$key_p" 0600 < "$src_key"; then
    agsbx_cert_cleanup_generation "$gen_dir"
    return 1
  fi

  for tok in $identifiers_space; do
    [ -n "$tok" ] && id_args+=( "$tok" )
  done
  [ "${#id_args[@]}" -gt 0 ] || id_args=( "$sni" )

  AGSBX_CERT_REQUIRE_REGULAR='yes' agsbx_cert_validate_bundle "$cert_p" "$key_p" "$source" "${id_args[@]}" || val_rc=$?
  if [ "$val_rc" -ne 0 ]; then
    agsbx_cert_cleanup_generation "$gen_dir"
    return "$val_rc"
  fi

  sha256_fp=$(agsbx_cert_fingerprint_sha256 "$cert_p") || {
    agsbx_cert_cleanup_generation "$gen_dir"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  now_utc=$(LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) || now_utc='1970-01-01T00:00:00Z'

  agsbx_kv_clear "$out_ns" || { agsbx_cert_cleanup_generation "$gen_dir"; return 1; }
  agsbx_kv_set "$out_ns" 'cert_path' "$cert_p" || { agsbx_cert_cleanup_generation "$gen_dir"; return 1; }
  agsbx_kv_set "$out_ns" 'created_at' "$now_utc" || { agsbx_cert_cleanup_generation "$gen_dir"; return 1; }
  agsbx_kv_set "$out_ns" 'generation' "$gen_id" || { agsbx_cert_cleanup_generation "$gen_dir"; return 1; }
  agsbx_kv_set "$out_ns" 'identifiers' "$identifiers_space" || { agsbx_cert_cleanup_generation "$gen_dir"; return 1; }
  agsbx_kv_set "$out_ns" 'key_path' "$key_p" || { agsbx_cert_cleanup_generation "$gen_dir"; return 1; }
  agsbx_kv_set "$out_ns" 'mode' "$mode" || { agsbx_cert_cleanup_generation "$gen_dir"; return 1; }
  if [ -n "$prev_gen" ] && [ "$prev_gen" != "$gen_id" ]; then
    agsbx_kv_set "$out_ns" 'previous_generation' "$prev_gen" || { agsbx_cert_cleanup_generation "$gen_dir"; return 1; }
  fi
  agsbx_kv_set "$out_ns" 'sha256' "$sha256_fp" || { agsbx_cert_cleanup_generation "$gen_dir"; return 1; }
  agsbx_kv_set "$out_ns" 'sni' "$sni" || { agsbx_cert_cleanup_generation "$gen_dir"; return 1; }
  agsbx_kv_set "$out_ns" 'source' "$source" || { agsbx_cert_cleanup_generation "$gen_dir"; return 1; }

  if ! agsbx_kv_write "$meta_p" "$out_ns" 'cert_generation' 1 0600; then
    agsbx_cert_cleanup_generation "$gen_dir"
    return 1
  fi
  agsbx_kv_set "$out_ns" 'created_gen' 'yes' || return 1
  return 0
}

# Write active certificate descriptor KV1 (excluding transient 'created_gen' key)
agsbx_cert_write_active_kv() {
  local dest_kv="${1:-}"
  local src_ns="${2:-CERT_GEN}"
  local k v

  [ -n "$dest_kv" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  agsbx_kv_clear CERT_ACT_WR || return 1
  for k in cert_path created_at generation identifiers key_path mode previous_generation sha256 sni source; do
    v=$(agsbx_kv_get "$src_ns" "$k" 2>/dev/null) || v=''
    [ -z "$v" ] || agsbx_kv_set CERT_ACT_WR "$k" "$v" || return 1
  done
  agsbx_kv_write "$dest_kv" CERT_ACT_WR 'cert_active' 1 0600
}

# Generate a fresh immutable self-signed EC P-384 generation (preserves sni_override on same-SNI rotation)
agsbx_cert_generate_selfsigned() {
  local certs_dir="${1:-${AGSBX_DIR_CERTS:-}}"
  local out_ns="${2:-CERT_SS}"
  local sni_override="${3:-}"
  local prev_gen="${4:-}"
  local sni_hex sni_id tmp_dir tmp_key tmp_crt rc=0

  command -v openssl >/dev/null 2>&1 || {
    agsbx_log_err "missing required TLS tool: openssl (D-3)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  }

  if [ -n "$sni_override" ]; then
    sni_id="$sni_override"
  else
    sni_hex=$(agsbx_secrets_rand_hex 8) || return $?
    sni_id="${sni_hex}.invalid"
  fi

  tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-ssgen.XXXXXX") || return 1
  chmod 0700 -- "$tmp_dir" || { rm -rf -- "$tmp_dir"; return 1; }
  tmp_key="${tmp_dir}/private.key"
  tmp_crt="${tmp_dir}/cert.pem"

  if ! agsbx_http_run_clean_env openssl ecparam -genkey -name secp384r1 -out "$tmp_key" >/dev/null 2>&1 \
    || ! chmod 0600 -- "$tmp_key" \
    || ! agsbx_http_run_clean_env openssl req -new -x509 -days 3650 -key "$tmp_key" -out "$tmp_crt" \
         -subj "/CN=${sni_id}" -addext "subjectAltName=DNS:${sni_id}" >/dev/null 2>&1 \
    || ! chmod 0600 -- "$tmp_crt"; then
    rm -rf -- "$tmp_dir"
    agsbx_log_err "openssl failed generating self-signed TLS certificate"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  agsbx_cert_create_generation "$certs_dir" "$tmp_crt" "$tmp_key" 'selfsigned' 'selfsigned' \
    "$sni_id" "$out_ns" "$prev_gen" "$sni_id" || rc=$?
  rm -rf -- "$tmp_dir"
  return "$rc"
}

# Load & strictly verify active TLS certificate descriptor (5-layer #20 + SHA-256 + generation path containment).
# Args: $1=certs_dir, $2=out_ns, $3=active_kv_override(opt)
agsbx_cert_load_active() {
  local certs_dir="${1:-${AGSBX_DIR_CERTS:-}}"
  local out_ns="${2:-CERT_ACTIVE}"
  local active_kv="${3:-}"
  local IFS=$' \t\n'
  local gen mode source sni idents cert_p key_p stored_sha actual_sha expected_dir
  local id_args=() tok rc=0
  local re_gen='^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}$'
  local re_sha='^[0-9a-f]{64}$'

  [ -n "$certs_dir" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  while [ "${#certs_dir}" -gt 1 ] && [ "${certs_dir%/}" != "$certs_dir" ]; do
    certs_dir="${certs_dir%/}"
  done
  [ -n "$active_kv" ] || active_kv="${certs_dir}/active.kv"

  agsbx_kv_clear "$out_ns" || return 1
  if [ ! -f "$active_kv" ] || [ -L "$active_kv" ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  agsbx_kv_load "$active_kv" "$out_ns" 'cert_active' 1 || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  gen=$(agsbx_kv_get "$out_ns" 'generation' 2>/dev/null) || gen=''
  mode=$(agsbx_kv_get "$out_ns" 'mode' 2>/dev/null) || mode=''
  source=$(agsbx_kv_get "$out_ns" 'source' 2>/dev/null) || source=''
  sni=$(agsbx_kv_get "$out_ns" 'sni' 2>/dev/null) || sni=''
  idents=$(agsbx_kv_get "$out_ns" 'identifiers' 2>/dev/null) || idents="$sni"
  cert_p=$(agsbx_kv_get "$out_ns" 'cert_path' 2>/dev/null) || cert_p=''
  key_p=$(agsbx_kv_get "$out_ns" 'key_path' 2>/dev/null) || key_p=''
  stored_sha=$(agsbx_kv_get "$out_ns" 'sha256' 2>/dev/null) || stored_sha=''

  if ! [[ "$gen" =~ $re_gen ]] || [ -z "$sni" ] || ! [[ "$stored_sha" =~ $re_sha ]]; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "corrupted TLS active certificate metadata: ${active_kv}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  case "$mode" in
    selfsigned|ca|caddy) ;;
    *) agsbx_kv_clear "$out_ns"; return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}" ;;
  esac
  case "$source" in
    selfsigned|external|acme-http|acme-alpn|acme-dns|acme-ip|caddy) ;;
    *) agsbx_kv_clear "$out_ns"; return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}" ;;
  esac

  expected_dir="${certs_dir}/releases/${gen}"
  if [ "$cert_p" != "${expected_dir}/cert.pem" ] || [ "$key_p" != "${expected_dir}/private.key" ]; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "TLS cert/key path escaped immutable generation directory ${expected_dir}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  for tok in $idents; do
    [ -n "$tok" ] && id_args+=( "$tok" )
  done
  [ "${#id_args[@]}" -gt 0 ] || id_args=( "$sni" )

  AGSBX_CERT_REQUIRE_REGULAR='yes' agsbx_cert_validate_bundle "$cert_p" "$key_p" "$source" "${id_args[@]}" || rc=$?
  if [ "$rc" -ne 0 ]; then
    agsbx_kv_clear "$out_ns"
    return "$rc"
  fi

  actual_sha=$(agsbx_cert_fingerprint_sha256 "$cert_p") || rc=$?
  if [ "$rc" -ne 0 ] || [ "$actual_sha" != "$stored_sha" ]; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "TLS certificate SHA-256 fingerprint mismatch in generation ${gen}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# Load & strictly verify one specific immutable generation directory (for rollback)
agsbx_cert_load_generation() {
  local certs_dir="${1:-${AGSBX_DIR_CERTS:-}}"
  local gen_id="${2:-}"
  local out_ns="${3:-CERT_GEN_IN}"
  local gen_dir meta_kv
  local re_gen='^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}$'

  [[ "$gen_id" =~ $re_gen ]] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  while [ "${#certs_dir}" -gt 1 ] && [ "${certs_dir%/}" != "$certs_dir" ]; do
    certs_dir="${certs_dir%/}"
  done
  gen_dir="${certs_dir}/releases/${gen_id}"
  meta_kv="${gen_dir}/meta.kv"
  if [ ! -f "$meta_kv" ] || [ -L "$meta_kv" ]; then
    agsbx_log_err "missing certificate generation metadata: ${meta_kv}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  agsbx_kv_load "$meta_kv" "$out_ns" 'cert_generation' 1 || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  local tmp_act
  tmp_act=$(mktemp "${TMPDIR:-/tmp}/.agsbx-genchk.XXXXXX") || return 1
  chmod 0600 -- "$tmp_act" || { rm -f -- "$tmp_act"; return 1; }
  agsbx_cert_write_active_kv "$tmp_act" "$out_ns" || { rm -f -- "$tmp_act"; return 1; }

  local rc=0
  agsbx_cert_load_active "$certs_dir" "$out_ns" "$tmp_act" || rc=$?
  rm -f -- "$tmp_act"
  return "$rc"
}

# Retain strictly current + previous immutable generations under certs/releases/ (preserve unknown entries)
agsbx_cert_prune_old_generations() {
  local certs_dir="${1:-${AGSBX_DIR_CERTS:-}}"
  local keep_cur="${2:-}"
  local keep_prev="${3:-}"
  local rel_root raw_list entry base
  local re_gen='^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}$'

  [ -n "$certs_dir" ] || return 0
  rel_root="${certs_dir%/}/releases"
  [ -d "$rel_root" ] && [ ! -L "$rel_root" ] || return 0

  raw_list=$(LC_ALL=C find "$rel_root" -mindepth 1 -maxdepth 1 2>/dev/null | LC_ALL=C sort) || return 0
  while IFS= read -r entry; do
    [ -n "$entry" ] || continue
    base="${entry##*/}"
    if [ "$base" = "$keep_cur" ] || [ "$base" = "$keep_prev" ]; then
      continue
    fi
    if [[ "$base" =~ $re_gen ]] && [ -d "$entry" ] && [ ! -L "$entry" ]; then
      agsbx_cert_cleanup_generation "$entry" || true
    fi
  done <<EOF_CERT_PRUNE
$raw_list
EOF_CERT_PRUNE
  return 0
}

# --- 2. Final Certificate Source Decision (R3-09) & Class A/B Classification ---

# Determine FINAL certificate source, SNI, identifiers, and ACME renewal port BEFORE port_plan_compute (R3-09).
# Enforces v2.0.0 cross-source / SNI-change fail-closed guard (exit 6) on `rep`.
# Populates out_ns: source, mode, sni, identifiers, ca, renewal_port (none|80|443),
#                   reuse_active (yes|no), cert_src_path, key_src_path, need_cron (yes|no)
agsbx_cert_decide_final_source() {
  local op="${1:-install}"
  local certs_dir="${2:-${AGSBX_DIR_CERTS:-}}"
  local out_ns="${3:-CERT_PLAN}"

  local cert_mode cert_ym cert_ip cert_crt cert_key cert_dns cert_wild cert_ca
  local explicit_req='no' req_source='' req_mode='' req_sni='' req_idents='' req_rport='none'
  local has_existing='no' cur_source='' cur_mode='' cur_sni='' cur_idents=''
  local need_cron='no' reuse_active='no' load_rc=0

  agsbx_kv_clear "$out_ns" || return 1

  _agsbx_kv_get_into SPEC 'cert.mode' cert_mode || cert_mode='auto'
  _agsbx_kv_get_into SPEC 'cert.ym' cert_ym || cert_ym=''
  _agsbx_kv_get_into SPEC 'cert.ip' cert_ip || cert_ip=''
  _agsbx_kv_get_into SPEC 'cert.crt' cert_crt || cert_crt=''
  _agsbx_kv_get_into SPEC 'cert.key' cert_key || cert_key=''
  _agsbx_kv_get_into SPEC 'cert.dns' cert_dns || cert_dns=''
  _agsbx_kv_get_into SPEC 'cert.wild' cert_wild || cert_wild='no'
  _agsbx_kv_get_into SPEC 'cert.ca' cert_ca || cert_ca='auto'

  if [ "$cert_mode" = 'interactive' ]; then
    agsbx_log_err "cert=interactive is only supported via interactive TUI (scheduled for P5/S5.4)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  if [ "$cert_mode" != 'auto' ] || [ -n "$cert_ym" ] || [ -n "$cert_ip" ] \
    || [ -n "$cert_crt" ] || [ -n "$cert_key" ] || [ -n "$cert_dns" ] || [ "$cert_wild" = 'yes' ]; then
    explicit_req='yes'
  fi

  # Inspect existing active certificate generation when present (rep)
  if [ -e "${certs_dir}/active.kv" ] || [ -L "${certs_dir}/active.kv" ]; then
    agsbx_cert_load_active "$certs_dir" CERT_DEC_CUR || load_rc=$?
    if [ "$load_rc" -ne 0 ]; then
      agsbx_log_err "existing active certificate (${certs_dir}/active.kv) is invalid or corrupted (rc=${load_rc})"
      return "$load_rc"
    fi
    has_existing='yes'
    _agsbx_kv_get_into CERT_DEC_CUR 'source' cur_source || return 3
    _agsbx_kv_get_into CERT_DEC_CUR 'mode' cur_mode || return 3
    _agsbx_kv_get_into CERT_DEC_CUR 'sni' cur_sni || return 3
    _agsbx_kv_get_into CERT_DEC_CUR 'identifiers' cur_idents || cur_idents="$cur_sni"
  fi

  # Derive requested source & identifiers
  if [ "$cert_mode" = 'external' ] || [ -n "$cert_crt" ] || [ -n "$cert_key" ]; then
    if [ -z "$cert_crt" ] || [ -z "$cert_key" ]; then
      agsbx_log_err "external certificate requires both certcrt and certkey"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    req_source='external'
    req_mode='ca'
    req_sni=$(agsbx_cert_external_resolve_sni "$cert_crt" "${cert_ym:-$cert_ip}") || return $?
    req_idents="$req_sni"
    req_rport='none'
  elif [ "$cert_mode" = 'dns' ] || [ "$cert_dns" = 'cf' ] || [ "$cert_wild" = 'yes' ]; then
    if [ -z "$cert_ym" ]; then
      agsbx_log_err "ACME DNS-01 certificate requires certym domain"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    req_source='acme-dns'
    req_mode='ca'
    req_sni="$cert_ym"
    req_idents="$cert_ym"
    [ "$cert_wild" != 'yes' ] || req_idents="${cert_ym} *.${cert_ym}"
    req_rport='none'
  elif [ "$cert_mode" = 'ip' ] || [ -n "$cert_ip" ]; then
    if [ -z "$cert_ip" ]; then
      agsbx_log_err "ACME IP certificate requires certip"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    req_source='acme-ip'
    req_mode='ca'
    req_sni="${cert_ip%% *}"
    req_idents="$cert_ip"
    req_rport='80'
  elif [ "$cert_mode" = 'alpn' ]; then
    if [ -z "$cert_ym" ]; then
      agsbx_log_err "ACME TLS-ALPN-01 certificate requires certym domain"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    req_source='acme-alpn'
    req_mode='ca'
    req_sni="$cert_ym"
    req_idents="$cert_ym"
    req_rport='443'
  elif [ "$cert_mode" = 'http' ] || [ -n "$cert_ym" ]; then
    if [ -z "$cert_ym" ]; then
      agsbx_log_err "ACME HTTP-01 certificate requires certym domain"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    req_source='acme-http'
    req_mode='ca'
    req_sni="$cert_ym"
    req_idents="$cert_ym"
    req_rport='80'
  else
    # cert=auto with no explicit cert parameters
    local naive_en='' naive_dom=''
    _agsbx_kv_get_into SPEC 'proto.naive.enabled' naive_en || naive_en=''
    _agsbx_kv_get_into SPEC 'naive.domain' naive_dom || naive_dom=''
    if [ "$has_existing" = 'yes' ]; then
      req_source="$cur_source"
      req_mode="$cur_mode"
      req_sni="$cur_sni"
      req_idents="$cur_idents"
      reuse_active='yes'
      case "$req_source" in
        acme-http|acme-ip) req_rport='80' ;;
        acme-alpn)         req_rport='443' ;;
        *)                 req_rport='none' ;;
      esac
    elif [ "$naive_en" = 'yes' ] && [ -n "$naive_dom" ]; then
      # P4/S4.2: Share Caddy's ACME certificate across all TLS protocols (immutable generation copy)
      req_source='caddy'
      req_mode='caddy'
      req_sni="$naive_dom"
      req_idents="$naive_dom"
      req_rport='none'
    else
      req_source='selfsigned'
      req_mode='selfsigned'
      req_sni=''
      req_idents=''
      req_rport='none'
    fi
  fi

  # P5/S5.1: HTTPS subscription strictly requires a publicly trusted CA certificate (reject self-signed pre-cutover)
  local sub_en=''
  _agsbx_kv_get_into SPEC 'sub.enabled' sub_en || sub_en='no'
  if [ "$sub_en" = 'yes' ] && [ "$req_mode" = 'selfsigned' ]; then
    agsbx_log_err "HTTPS subscription requires a publicly trusted CA certificate (ACME, Caddy, or external cert); self-signed certificates are rejected"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # v2.0.0 HARD GATE (§1.2 / §6.3): On existing deployment (rep), forbid cross-source switch or SNI change (exit 6)
  if [ "$has_existing" = 'yes' ] && [ "$explicit_req" = 'yes' ]; then
    if [ "$req_source" != "$cur_source" ]; then
      agsbx_log_err "switching certificate source from '${cur_source}' to '${req_source}' is deferred past v2.0.0 (exit 6; zero changes made)"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    fi
    if [ -n "$req_sni" ] && [ "$req_sni" != "$cur_sni" ]; then
      agsbx_log_err "changing certificate SNI from '${cur_sni}' to '${req_sni}' is deferred past v2.0.0 (exit 6; zero changes made)"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    fi
  fi

  case "$req_source" in
    acme-*|caddy) need_cron='yes' ;;
    *)            need_cron='no' ;;
  esac

  agsbx_kv_set "$out_ns" 'ca' "$cert_ca" || return 1
  agsbx_kv_set "$out_ns" 'cert_src_path' "$cert_crt" || return 1
  agsbx_kv_set "$out_ns" 'identifiers' "$req_idents" || return 1
  agsbx_kv_set "$out_ns" 'key_src_path' "$cert_key" || return 1
  agsbx_kv_set "$out_ns" 'mode' "$req_mode" || return 1
  agsbx_kv_set "$out_ns" 'need_cron' "$need_cron" || return 1
  agsbx_kv_set "$out_ns" 'renewal_port' "$req_rport" || return 1
  agsbx_kv_set "$out_ns" 'reuse_active' "$reuse_active" || return 1
  agsbx_kv_set "$out_ns" 'sni' "$req_sni" || return 1
  agsbx_kv_set "$out_ns" 'source' "$req_source" || return 1
  return 0
}

# Determine whether ACME issuance must be deferred to Class B (after stopping replaceable managed listener on 80/443).
# Returns: 0=Class B (issue after stopping conflicting managed service), 1=Class A (issue offline in Stage 2)
agsbx_cert_is_class_b() {
  local source="${1:-}"
  local renewal_port="${2:-none}"
  local host_ns="${3:-HOST}"
  local IFS=$' \t\n'
  local tcp_in_use entry e_port e_owner

  case "$source" in
    acme-http|acme-alpn|acme-ip) ;;
    *) return 1 ;;
  esac
  [ "$renewal_port" = '80' ] || [ "$renewal_port" = '443' ] || return 1

  tcp_in_use=$(agsbx_kv_get "$host_ns" 'host.tcp_in_use' 2>/dev/null) || tcp_in_use=''
  for entry in $tcp_in_use; do
    e_port="${entry%%:*}"
    e_owner="${entry#*:}"
    if [ "$e_port" = "$renewal_port" ]; then
      case "$e_owner" in
        managed:*) return 0 ;;
      esac
    fi
  done
  return 1
}

# Locate issued <domain>.crt and <domain>.key under Caddy storage directory (non-symlink regular files).
# Prints "<crt_path>\t<key_path>" on stdout, returns 0 if found, 1 if absent.
agsbx_cert_find_caddy_pair() {
  local storage_dir="${1:-${AGSBX_DIR_CERT_CADDY:-}}"
  local domain="${2:-}"
  local certs_root='' cand='' key_cand='' list=''

  [ -n "$storage_dir" ] && agsbx_valid_domain "$domain" || return 1
  domain=$(agsbx_normalize_domain "$domain") || return 1
  certs_root="${storage_dir}/certificates"
  [ -d "$certs_root" ] && [ ! -L "$certs_root" ] || return 1

  list=$(LC_ALL=C find "$certs_root" -mindepth 2 -maxdepth 4 -type f -name "${domain}.crt" 2>/dev/null | LC_ALL=C sort) || list=''
  while IFS= read -r cand; do
    [ -n "$cand" ] || continue
    [ -f "$cand" ] && [ ! -L "$cand" ] && [ -s "$cand" ] || continue
    key_cand="${cand%.crt}.key"
    if [ -f "$key_cand" ] && [ ! -L "$key_cand" ] && [ -s "$key_cand" ]; then
      printf '%s\t%s\n' "$cand" "$key_cand"
      return 0
    fi
  done <<EOF_CADDY_FIND
$list
EOF_CADDY_FIND
  return 1
}

# Import a Caddy-issued certificate into a new immutable certs/releases/<gen>/ generation (#20).
# Args: $1=caddy_storage_dir, $2=domain, $3=certs_dir, $4=out_ns, $5=prev_gen(opt)
agsbx_cert_import_from_caddy() {
  local storage_dir="${1:-${AGSBX_DIR_CERT_CADDY:-}}"
  local domain="${2:-}"
  local certs_dir="${3:-${AGSBX_DIR_CERTS:-}}"
  local out_ns="${4:-CERT_CADDY_GEN}"
  local prev_gen="${5:-}"
  local pair='' crt_p='' key_p=''

  agsbx_valid_domain "$domain" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  domain=$(agsbx_normalize_domain "$domain") || return 2
  pair=$(agsbx_cert_find_caddy_pair "$storage_dir" "$domain") || return 1
  crt_p="${pair%%	*}"
  key_p="${pair#*	}"
  agsbx_cert_create_generation "$certs_dir" "$crt_p" "$key_p" 'caddy' 'caddy' "$domain" "$out_ns" "$prev_gen" "$domain"
}

# Materialize staged certificate for deploy/rep according to CERT_PLAN.
# Writes active descriptor to <staged_active_kv>, populates out_ns (including created_gen=yes|no).
agsbx_cert_prepare_for_deploy() {
  local plan_ns="${1:-CERT_PLAN}"
  local staged_active_kv="${2:-}"
  local certs_dir="${3:-${AGSBX_DIR_CERTS:-}}"
  local out_ns="${4:-DEPLOY_CERT}"

  local source sni idents ca reuse cert_src key_src prev_gen='' mode
  source=$(agsbx_kv_get "$plan_ns" 'source') || return 3
  sni=$(agsbx_kv_get "$plan_ns" 'sni' 2>/dev/null) || sni=''
  idents=$(agsbx_kv_get "$plan_ns" 'identifiers' 2>/dev/null) || idents="$sni"
  ca=$(agsbx_kv_get "$plan_ns" 'ca' 2>/dev/null) || ca='auto'
  reuse=$(agsbx_kv_get "$plan_ns" 'reuse_active' 2>/dev/null) || reuse='no'
  cert_src=$(agsbx_kv_get "$plan_ns" 'cert_src_path' 2>/dev/null) || cert_src=''
  key_src=$(agsbx_kv_get "$plan_ns" 'key_src_path' 2>/dev/null) || key_src=''

  if [ -f "${certs_dir}/active.kv" ] && [ ! -L "${certs_dir}/active.kv" ]; then
    if agsbx_kv_load "${certs_dir}/active.kv" CERT_PREP_OLD 'cert_active' 1 2>/dev/null; then
      _agsbx_kv_get_into CERT_PREP_OLD 'generation' prev_gen || prev_gen=''
    fi
  fi

  if [ "$reuse" = 'yes' ] && [ -f "${certs_dir}/active.kv" ] && [ ! -L "${certs_dir}/active.kv" ]; then
    agsbx_cert_load_active "$certs_dir" "$out_ns" || return $?
    agsbx_cert_write_active_kv "$staged_active_kv" "$out_ns" || return 1
    agsbx_kv_set "$out_ns" 'created_gen' 'no' || return 1
    return 0
  fi

  case "$source" in
    selfsigned)
      if [ -n "$prev_gen" ] && agsbx_cert_load_active "$certs_dir" "$out_ns" 2>/dev/null; then
        agsbx_cert_write_active_kv "$staged_active_kv" "$out_ns" || return 1
        agsbx_kv_set "$out_ns" 'created_gen' 'no' || return 1
        return 0
      fi
      agsbx_cert_generate_selfsigned "$certs_dir" "$out_ns" '' "$prev_gen" || return $?
      ;;
    external)
      agsbx_cert_external_materialize "$certs_dir" "$cert_src" "$key_src" "$sni" "$out_ns" "$prev_gen" || return $?
      ;;
    acme-http|acme-alpn|acme-dns|acme-ip)
      mode="${source#acme-}"
      agsbx_acme_issue "$mode" "$ca" "$idents" "$certs_dir" "$out_ns" "$prev_gen" || return $?
      ;;
    caddy)
      # If Caddy already holds a valid cert in certs/caddy/, import now; otherwise defer until Caddy starts
      if agsbx_cert_import_from_caddy "${AGSBX_DIR_CERT_CADDY:-}" "$sni" "$certs_dir" "$out_ns" "$prev_gen" 2>/dev/null; then
        agsbx_kv_set "$out_ns" 'deferred_until_caddy' 'no' || return 1
      else
        agsbx_kv_clear "$out_ns" || return 1
        agsbx_kv_set "$out_ns" 'source' 'caddy' || return 1
        agsbx_kv_set "$out_ns" 'mode' 'caddy' || return 1
        agsbx_kv_set "$out_ns" 'sni' "$sni" || return 1
        agsbx_kv_set "$out_ns" 'created_gen' 'no' || return 1
        agsbx_kv_set "$out_ns" 'deferred_until_caddy' 'yes' || return 1
        return 0
      fi
      ;;
    *)
      agsbx_log_err "unsupported certificate source: ${source}"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      ;;
  esac

  agsbx_cert_write_active_kv "$staged_active_kv" "$out_ns" || return 1
  return 0
}

# Print human-readable TLS certificate details to stderr on interactive TTY (always returns 0)
agsbx_cert_print_info() {
  local ns="${1:-DEPLOY_CERT}"
  local label="${2:-TLS 憑證已就緒}"
  local cert_p='' src='' sni='' idents='' sha='' gen=''
  local issuer='' nb_iso='' na_iso='' rem_s='' rem_days=''
  local re_int='^[0-9]+$'

  if ! declare -F agsbx_ui_progress_enabled >/dev/null 2>&1 || ! agsbx_ui_progress_enabled; then
    return 0
  fi

  _agsbx_kv_get_into "$ns" 'cert_path' cert_p || cert_p=''
  _agsbx_kv_get_into "$ns" 'source' src || src='unknown'
  _agsbx_kv_get_into "$ns" 'sni' sni || sni=''
  _agsbx_kv_get_into "$ns" 'identifiers' idents || idents="$sni"
  _agsbx_kv_get_into "$ns" 'sha256' sha || sha=''
  _agsbx_kv_get_into "$ns" 'generation' gen || gen=''

  if [ -n "$cert_p" ] && [ -f "$cert_p" ] && [ ! -L "$cert_p" ] && command -v openssl >/dev/null 2>&1; then
    issuer=$(agsbx_http_run_clean_env openssl x509 -in "$cert_p" -noout -issuer 2>/dev/null) || issuer=''
    issuer="${issuer#issuer=}"
    issuer="${issuer# }"
    if declare -F agsbx_cert_read_dates >/dev/null 2>&1 && agsbx_cert_read_dates "$cert_p" CERT_INFO_DT 2>/dev/null; then
      _agsbx_kv_get_into CERT_INFO_DT 'not_before_iso' nb_iso || nb_iso=''
      _agsbx_kv_get_into CERT_INFO_DT 'not_after_iso' na_iso || na_iso=''
      _agsbx_kv_get_into CERT_INFO_DT 'remaining_secs' rem_s || rem_s=''
      if [[ "$rem_s" =~ $re_int ]]; then
        rem_days=$(( rem_s / 86400 ))
      fi
    fi
  fi

  agsbx_ui_step_ok "${label} (${src}${gen:+ | ${gen}})"
  if [ -n "$sni" ]; then
    agsbx_ui_step_note "憑證主體 / SAN：${sni}${idents:+ [${idents}]}"
  fi
  if [ -n "$issuer" ]; then
    agsbx_ui_step_note "簽發機構：${issuer}"
  fi
  if [ -n "$nb_iso" ] && [ -n "$na_iso" ]; then
    agsbx_ui_step_note "有效期間：${nb_iso} UTC ~ ${na_iso} UTC${rem_days:+（剩餘約 ${rem_days} 天）}"
  fi
  if [ -n "$sha" ]; then
    agsbx_ui_step_note "SHA-256 指紋：${sha}"
  fi
  return 0
}

# --- 3. Presented TLS Fingerprint & Config Parity Verification (§6.3) ---

# Check that live core config files reference the exact expected cert_path & key_path
agsbx_cert_configs_match_paths() {
  local cores="${1:-}"
  local expected_cert="${2:-}"
  local expected_key="${3:-}"
  local IFS=$' \t\n'
  local core cfg_file flat line ptr jtype jval val
  local bad=0

  for core in $cores; do
    case "$core" in
      xray)    cfg_file="${AGSBX_DIR_CONFIG:?}/xray.json" ;;
      singbox) cfg_file="${AGSBX_DIR_CONFIG:?}/sing-box.json" ;;
      *)       continue ;;
    esac
    [ -f "$cfg_file" ] && [ ! -L "$cfg_file" ] || continue
    flat=$(agsbx_json_flatten "$cfg_file" 2>/dev/null) || return 1

    while IFS= read -r line; do
      ptr="${line%%	*}"
      jval="${line#*	}"
      jtype="${jval%%	*}"
      jval="${jval#*	}"
      [ "$jtype" = 'string' ] || continue
      case "$ptr" in
        */certificateFile|*/certificate_path)
          _agsbx_json_unescape_into "$jval" val || { bad=1; break; }
          if [ "$val" != "$expected_cert" ]; then
            agsbx_log_err "config ${cfg_file} references stale certificate path (${val} != ${expected_cert})"
            bad=1
          fi
          ;;
        */keyFile|*/key_path)
          _agsbx_json_unescape_into "$jval" val || { bad=1; break; }
          if [ "$val" != "$expected_key" ]; then
            agsbx_log_err "config ${cfg_file} references stale key path (${val} != ${expected_key})"
            bad=1
          fi
          ;;
      esac
    done <<EOF_CFG_FLAT
$flat
EOF_CFG_FLAT
    [ "$bad" -eq 0 ] || return 1
  done

  if [ "$bad" -eq 0 ]; then
    return 0
  fi
  return 1
}

# Verify presented TLS SHA-256 fingerprint on TCP shared_tls endpoints (anpt, xvcdnpt).
# Notes honestly when only UDP/QUIC protocols (shypt, xhypt, tupt) are active (§6.3).
agsbx_cert_verify_presented() {
  local protos="${1:-}"
  local plan_ns="${2:-PLAN}"
  local expected_sha="${3:-}"
  local sni="${4:-}"
  local probe_host="${AGSBX_TLS_PROBE_HOST:-127.0.0.1}"
  local IFS=$' \t\n'
  local p port actual_sha='' had_udp_only=0 probed_tcp=0

  for p in $protos; do
    case "$p" in
      anpt|xvcdnpt)
        port=$(agsbx_kv_get "$plan_ns" "port.${p}" 2>/dev/null) || port=''
        agsbx_valid_port "$port" || return 1
        actual_sha=$(agsbx_cert_probe_presented_sha256 "$probe_host" "$port" "$sni" 5) || actual_sha=''
        if [ -z "$actual_sha" ] && [ "$probe_host" = '127.0.0.1' ]; then
          actual_sha=$(agsbx_cert_probe_presented_sha256 '::1' "$port" "$sni" 5) || actual_sha=''
        fi
        if [ -z "$actual_sha" ]; then
          agsbx_log_err "presented TLS probe failed on TCP/${port} (${p}): unable to read leaf certificate"
          return 1
        fi
        if [ "$actual_sha" != "$expected_sha" ]; then
          agsbx_log_err "presented TLS SHA-256 mismatch on TCP/${port} (${p}): expected=${expected_sha}, got=${actual_sha}"
          return 1
        fi
        probed_tcp=$(( probed_tcp + 1 ))
        ;;
      shypt|xhypt|tupt)
        had_udp_only=1
        ;;
    esac
  done

  if agsbx_kv_has "$plan_ns" 'port.sub_proxy'; then
    port=$(agsbx_kv_get "$plan_ns" 'port.sub_proxy' 2>/dev/null) || port=''
    agsbx_valid_port "$port" || return 1
    actual_sha=$(agsbx_cert_probe_presented_sha256 "$probe_host" "$port" "$sni" 5) || actual_sha=''
    if [ -z "$actual_sha" ] && [ "$probe_host" = '127.0.0.1' ]; then
      actual_sha=$(agsbx_cert_probe_presented_sha256 '::1' "$port" "$sni" 5) || actual_sha=''
    fi
    if [ -z "$actual_sha" ]; then
      agsbx_log_err "presented TLS probe failed on TCP/${port} (sub-https-proxy): unable to read leaf certificate"
      return 1
    fi
    if [ "$actual_sha" != "$expected_sha" ]; then
      agsbx_log_err "presented TLS SHA-256 mismatch on TCP/${port} (sub-https-proxy): expected=${expected_sha}, got=${actual_sha}"
      return 1
    fi
    probed_tcp=$(( probed_tcp + 1 ))
  fi

  if [ "$probed_tcp" -eq 0 ] && [ "$had_udp_only" -eq 1 ]; then
    agsbx_log_info "only UDP/QUIC TLS protocols active; verified config generation paths & live restart (TCP s_client N/A for QUIC)"
  fi
  return 0
}

# --- 4. Internal Hydration & Transactional Generation Cutover (Rotate / Rollback) ---

# Reconstruct SPEC + PLAN from committed state files so core hooks can cleanly re-render configs
_agsbx_cert_hydrate_spec_and_plan() {
  local deploy_ns="${1:-CERT_DEP}"
  local ports_ns="${2:-CERT_PORTS}"
  local IFS=$' \t\n'
  local protos cores p port pref k v pf

  agsbx_kv_clear SPEC || return 1
  agsbx_kv_clear PLAN || return 1

  protos=$(agsbx_kv_get "$deploy_ns" 'protocols' 2>/dev/null) || protos=''
  cores=$(agsbx_kv_get "$deploy_ns" 'cores' 2>/dev/null) || cores=''
  [ -n "$protos" ] && [ -n "$cores" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  agsbx_kv_set SPEC 'protocols' "$protos" || return 1
  agsbx_kv_set SPEC 'cores' "$cores" || return 1

  for k in ipv.action ipv.value; do
    v=$(agsbx_kv_get "$deploy_ns" "$k" 2>/dev/null) || v=''
    [ -z "$v" ] || agsbx_kv_set SPEC "$k" "$v" || return 1
  done

  v=$(agsbx_kv_get "$deploy_ns" 'cdn_domain' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'cdn.domain' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'argo_domain' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'argo.domain' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'xdns_domain' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'xdns.domain' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'xdns_resolver' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'xdns.resolver' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'xdrive_service' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'xdrive.service' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'xdrive_folder' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'xdrive.folder' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'xdrive_client_folder' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'xdrive.client_folder' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'xdrive_authfile' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'xdrive.authfile' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'xhy_cc' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'xray.xhycc' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'xhy_up' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'xray.xhyup' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'xhy_down' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'xray.xhydown' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'hop_shypt' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'hop.shypt.range' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'hop_xhypt' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'hop.xhypt.range' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'warp_rule' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'warp.rule' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'argo_target' 2>/dev/null) || v=''
  [ -z "$v" ] || { agsbx_kv_set SPEC 'argo.enabled' 'yes' && agsbx_kv_set SPEC 'argo.target' "$v"; } || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'argo_mode' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'argo.mode' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'naive_domain' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'naive.domain' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'naive_site' 2>/dev/null) || v=''
  [ -z "$v" ] || agsbx_kv_set SPEC 'naive.site' "$v" || return 1
  v=$(agsbx_kv_get "$deploy_ns" 'sub_enabled' 2>/dev/null) || v='no'
  agsbx_kv_set SPEC 'sub.enabled' "$v" || return 1
  if [ "$v" = 'yes' ]; then
    port=$(agsbx_kv_get "$ports_ns" 'port.sub_proxy' 2>/dev/null) || port=''
    [ -z "$port" ] || agsbx_kv_set PLAN 'port.sub_proxy' "$port" || return 1
    port=$(agsbx_kv_get "$ports_ns" 'port.sub_backend' 2>/dev/null) || port=''
    [ -z "$port" ] || agsbx_kv_set PLAN 'port.sub_backend' "$port" || return 1
  fi

  for p in $protos; do
    agsbx_kv_set SPEC "proto.${p}.enabled" 'yes' || return 1
    port=$(agsbx_kv_get "$ports_ns" "port.${p}" 2>/dev/null) || port=''
    if [ -n "$port" ]; then
      agsbx_kv_set PLAN "port.${p}" "$port" || return 1
    elif [ "$p" = 'mieru' ]; then
      port=$(agsbx_kv_get "$ports_ns" 'range.mieru' 2>/dev/null) || port=''
      [ -z "$port" ] || agsbx_kv_set PLAN 'range.mieru' "$port" || return 1
    fi
    pf="${AGSBX_DIR_SECRETS:?}/xray-profiles/${p}.kv"
    if [ -f "$pf" ] && [ ! -L "$pf" ]; then
      if agsbx_secrets_load_xray_profile_kv "$pf" "$p" CERT_HYD_PROF 2>/dev/null; then
        _agsbx_kv_get_into CERT_HYD_PROF 'prefix' pref || pref=''
        if [ -n "$pref" ]; then
          _agsbx_kv_get_into CERT_HYD_PROF 'has_extra' v || v='no'
          agsbx_kv_set SPEC "xray.extra.${pref}" "$v" || return 1
          _agsbx_kv_get_into CERT_HYD_PROF 'fm_masks' v || v='none'
          agsbx_kv_set SPEC "xray.fm.${pref}" "$v" || return 1
        fi
      fi
    fi
  done
  return 0
}

# Execute Stage 0-6 transactional switch to candidate generation in <cand_ns>.
# Rolls back completely (exit 4) and deletes uncommitted new gen if created_gen='yes'.
_agsbx_cert_apply_generation_tx() {
  local op="${1:-cert_rotate}"
  local cand_ns="${2:-CERT_CAND}"
  local deploy_ns="${3:-CERT_DEP}"
  local ports_ns="${4:-CERT_PORTS}"
  local ext_src_cert="${5:-}"
  local ext_src_key="${6:-}"
  local IFS=$' \t\n'

  local protos cores server_addr node_name p core rc=0
  local need_xr='no' need_sb='no' has_sub='no' has_clash='no' clmi_rc=0 sub_en='no'
  local new_gen prev_gen new_sha new_sni new_cert_p new_key_p created_gen created_gen_dir=''
  local stage_active stage_ext='' xr_render xr_validate xr_health sb_render sb_validate sb_health
  local snap_ok=1 cut_ok=1 retries max_retries retry_interval health_ok='no' health_rc=0
  local re_pos='^[1-9][0-9]*$'

  protos=$(agsbx_kv_get "$deploy_ns" 'protocols') || return 3
  cores=$(agsbx_kv_get "$deploy_ns" 'cores') || return 3
  server_addr=$(agsbx_kv_get "$deploy_ns" 'server_addr' 2>/dev/null) || server_addr='127.0.0.1'
  node_name=$(agsbx_kv_get "$deploy_ns" 'node_name' 2>/dev/null) || node_name='Airgosbx'
  sub_en=$(agsbx_kv_get "$deploy_ns" 'sub_enabled' 2>/dev/null) || sub_en='no'

  new_gen=$(agsbx_kv_get "$cand_ns" 'generation') || return 3
  prev_gen=$(agsbx_kv_get "$cand_ns" 'previous_generation' 2>/dev/null) || prev_gen=''
  new_sha=$(agsbx_kv_get "$cand_ns" 'sha256') || return 3
  new_sni=$(agsbx_kv_get "$cand_ns" 'sni') || return 3
  new_cert_p=$(agsbx_kv_get "$cand_ns" 'cert_path') || return 3
  new_key_p=$(agsbx_kv_get "$cand_ns" 'key_path') || return 3
  created_gen=$(agsbx_kv_get "$cand_ns" 'created_gen' 2>/dev/null) || created_gen='no'
  [ "$created_gen" != 'yes' ] || created_gen_dir="${AGSBX_DIR_CERT_RELEASES:?}/${new_gen}"

  for core in $cores; do
    case "$core" in
      xray)    need_xr='yes' ;;
      singbox) need_sb='yes' ;;
    esac
  done
  if agsbx_export_has_subscription_protos "$protos"; then
    has_sub='yes'
  fi

  _agsbx_cert_hydrate_spec_and_plan "$deploy_ns" "$ports_ns" || {
    agsbx_cert_cleanup_generation "$created_gen_dir"
    return 3
  }

  agsbx_tx_begin "$op" || {
    rc=$?
    agsbx_cert_cleanup_generation "$created_gen_dir"
    return "$rc"
  }

  # Stage 1 -> Stage 2: Render & offline-validate candidate configs referencing new immutable generation
  agsbx_ui_step_note "正在重新渲染並離線校驗核心設定（目標憑證世代: ${new_gen}）..."
  agsbx_tx_advance_stage 'STAGE_1_PREFLIGHT' && agsbx_tx_advance_stage 'STAGE_2_PREPARE' || {
    rc=$?
    agsbx_tx_abort 'cert_tx_stage_advance_failed' "$rc" || rc=$?
    agsbx_cert_cleanup_generation "$created_gen_dir"
    return "$rc"
  }

  stage_active="${AGSBX_TX_STAGING_DIR}/certs-active.kv"
  agsbx_cert_write_active_kv "$stage_active" "$cand_ns" || {
    agsbx_tx_abort 'cert_stage_active_failed' 1 || rc=$?
    agsbx_cert_cleanup_generation "$created_gen_dir"
    return "${rc:-1}"
  }
  if [ -n "$ext_src_cert" ] && [ -n "$ext_src_key" ]; then
    stage_ext="${AGSBX_TX_STAGING_DIR}/external-source.kv"
    agsbx_cert_external_write_source_kv "$stage_ext" "$ext_src_cert" "$ext_src_key" "$new_sni" || {
      agsbx_tx_abort 'cert_stage_ext_failed' 1 || rc=$?
      agsbx_cert_cleanup_generation "$created_gen_dir"
      return "${rc:-1}"
    }
  fi

  if [ "$need_xr" = 'yes' ]; then
    xr_render=$(agsbx_core_get_hook 'xray' 'render') || { agsbx_tx_abort 'missing_xray_render' 6; agsbx_cert_cleanup_generation "$created_gen_dir"; return 6; }
    xr_validate=$(agsbx_core_get_hook 'xray' 'validate') || { agsbx_tx_abort 'missing_xray_validate' 6; agsbx_cert_cleanup_generation "$created_gen_dir"; return 6; }
    xr_health=$(agsbx_core_get_hook 'xray' 'health') || { agsbx_tx_abort 'missing_xray_health' 6; agsbx_cert_cleanup_generation "$created_gen_dir"; return 6; }
    "$xr_render" "${AGSBX_TX_STAGING_DIR}/xray.json" "${AGSBX_DIR_SECRETS}" '' '' "${AGSBX_DIR_BIN}/xray" \
      "${AGSBX_FILE_STATE_PATHS}" "${AGSBX_DIR_CERTS}" "$stage_active" '' || {
      rc=$?
      agsbx_tx_abort 'cert_render_xray_failed' "$rc" || rc=$?
      agsbx_cert_cleanup_generation "$created_gen_dir"
      return "$rc"
    }
    "$xr_validate" "${AGSBX_TX_STAGING_DIR}/xray.json" "${AGSBX_DIR_BIN}/xray" || {
      rc=$?
      agsbx_tx_abort 'cert_validate_xray_failed' "$rc" || rc=$?
      agsbx_cert_cleanup_generation "$created_gen_dir"
      return "$rc"
    }
  fi

  if [ "$need_sb" = 'yes' ]; then
    sb_render=$(agsbx_core_get_hook 'singbox' 'render') || { agsbx_tx_abort 'missing_sb_render' 6; agsbx_cert_cleanup_generation "$created_gen_dir"; return 6; }
    sb_validate=$(agsbx_core_get_hook 'singbox' 'validate') || { agsbx_tx_abort 'missing_sb_validate' 6; agsbx_cert_cleanup_generation "$created_gen_dir"; return 6; }
    sb_health=$(agsbx_core_get_hook 'singbox' 'health') || { agsbx_tx_abort 'missing_sb_health' 6; agsbx_cert_cleanup_generation "$created_gen_dir"; return 6; }
    "$sb_render" "${AGSBX_TX_STAGING_DIR}/sing-box.json" "${AGSBX_DIR_SECRETS}" '' '' "${AGSBX_DIR_BIN}/sing-box" \
      "${AGSBX_FILE_STATE_PATHS}" "${AGSBX_DIR_CERTS}" "$stage_active" || {
      rc=$?
      agsbx_tx_abort 'cert_render_sb_failed' "$rc" || rc=$?
      agsbx_cert_cleanup_generation "$created_gen_dir"
      return "$rc"
    }
    "$sb_validate" "${AGSBX_TX_STAGING_DIR}/sing-box.json" "${AGSBX_DIR_BIN}/sing-box" "${AGSBX_DIR_SECRETS}" || {
      rc=$?
      agsbx_tx_abort 'cert_validate_sb_failed' "$rc" || rc=$?
      agsbx_cert_cleanup_generation "$created_gen_dir"
      return "$rc"
    }
  fi

  if [ "$has_sub" = 'yes' ]; then
    local stg_sb=''
    [ "$need_sb" = 'yes' ] && stg_sb="${AGSBX_TX_STAGING_DIR}/sing-box.json"
    agsbx_export_render_jh_file "${AGSBX_TX_STAGING_DIR}/jh.txt" "$server_addr" "$node_name" "${AGSBX_DIR_SECRETS}" \
      PLAN "$protos" "${AGSBX_FILE_STATE_PATHS}" "${AGSBX_DIR_CERTS}" "$stage_active" "$deploy_ns" "$stg_sb" || {
      rc=$?
      agsbx_tx_abort 'cert_stage_jh_failed' "$rc" || rc=$?
      agsbx_cert_cleanup_generation "$created_gen_dir"
      return "$rc"
    }
    if declare -F agsbx_export_render_clash_yaml >/dev/null 2>&1; then
      clmi_rc=0
      agsbx_export_render_clash_yaml "${AGSBX_TX_STAGING_DIR}/clmi.yaml" "$server_addr" "$node_name" "${AGSBX_DIR_SECRETS}" \
        PLAN "$protos" "${AGSBX_FILE_STATE_PATHS}" "${AGSBX_DIR_CERTS}" "$stage_active" "$deploy_ns" "$stg_sb" \
        "${AGSBX_FILE_STATE_MITA:-}" || clmi_rc=$?
      if [ "$clmi_rc" -eq 0 ]; then
        has_clash='yes'
      elif [ "$clmi_rc" -ne "${AGSBX_EXPORT_CLASH_NONE:-10}" ]; then
        agsbx_tx_abort 'cert_stage_clmi_failed' "$clmi_rc" || rc=$?
        agsbx_cert_cleanup_generation "$created_gen_dir"
        return "${rc:-$clmi_rc}"
      fi
    fi
  fi

  # Stage 3: Complete pre-cutover snapshot
  agsbx_tx_advance_stage 'STAGE_3_SNAPSHOT' || {
    rc=$?
    agsbx_tx_abort 'cert_stage3_failed' "$rc" || rc=$?
    agsbx_cert_cleanup_generation "$created_gen_dir"
    return "$rc"
  }
  agsbx_tx_snapshot_file 'certs_active' "${AGSBX_FILE_CERT_ACTIVE}" || snap_ok=0
  if [ -n "$stage_ext" ]; then
    agsbx_fs_ensure_dir "${AGSBX_DIR_CERT_EXTERNAL}" 0700 "${AGSBX_ROOT}" || snap_ok=0
    agsbx_tx_snapshot_file 'certs_ext_src' "${AGSBX_FILE_CERT_EXTERNAL_KV}" || snap_ok=0
  fi
  if [ "$need_xr" = 'yes' ]; then
    agsbx_tx_snapshot_file 'cfg_xray' "${AGSBX_DIR_CONFIG}/xray.json" || snap_ok=0
    agsbx_tx_snapshot_service 'svc_xray' 'xray' || snap_ok=0
  fi
  if [ "$need_sb" = 'yes' ]; then
    agsbx_tx_snapshot_file 'cfg_singbox' "${AGSBX_DIR_CONFIG}/sing-box.json" || snap_ok=0
    agsbx_tx_snapshot_service 'svc_singbox' 'singbox' || snap_ok=0
  fi
  if [ "$has_sub" = 'yes' ]; then
    agsbx_tx_snapshot_file 'export_jh' "${AGSBX_DIR_EXPORT}/jh.txt" || snap_ok=0
    agsbx_tx_snapshot_file 'export_clmi' "${AGSBX_DIR_EXPORT}/clmi.yaml" || snap_ok=0
  fi
  if [ "$snap_ok" -ne 1 ]; then
    agsbx_tx_abort 'cert_snapshot_incomplete' 1 || rc=$?
    agsbx_cert_cleanup_generation "$created_gen_dir"
    return "${rc:-1}"
  fi

  # Stage 4: Atomic cutover & reload/restart affected cores
  agsbx_ui_step_note '正在原子切換憑證並重啟受影響核心...'
  agsbx_tx_advance_stage 'STAGE_4_CUTOVER' || {
    rc=$?
    agsbx_tx_abort 'cert_stage4_failed' "$rc" || rc=$?
    agsbx_cert_cleanup_generation "$created_gen_dir"
    return "$rc"
  }

  agsbx_tx_apply_file 'certs_active' "$stage_active" "${AGSBX_FILE_CERT_ACTIVE}" 0600 || cut_ok=0
  if [ "$cut_ok" -eq 1 ] && [ -n "$stage_ext" ]; then
    agsbx_tx_apply_file 'certs_ext_src' "$stage_ext" "${AGSBX_FILE_CERT_EXTERNAL_KV}" 0600 || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$need_xr" = 'yes' ]; then
    agsbx_tx_apply_file 'cfg_xray' "${AGSBX_TX_STAGING_DIR}/xray.json" "${AGSBX_DIR_CONFIG}/xray.json" 0600 || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$need_sb" = 'yes' ]; then
    agsbx_tx_apply_file 'cfg_singbox' "${AGSBX_TX_STAGING_DIR}/sing-box.json" "${AGSBX_DIR_CONFIG}/sing-box.json" 0600 || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$has_sub" = 'yes' ]; then
    agsbx_tx_apply_file 'export_jh' "${AGSBX_TX_STAGING_DIR}/jh.txt" "${AGSBX_DIR_EXPORT}/jh.txt" 0600 || cut_ok=0
    if [ "$cut_ok" -eq 1 ] && [ "$has_clash" = 'yes' ]; then
      agsbx_tx_apply_file 'export_clmi' "${AGSBX_TX_STAGING_DIR}/clmi.yaml" "${AGSBX_DIR_EXPORT}/clmi.yaml" 0600 || cut_ok=0
    fi
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$need_sb" = 'yes' ]; then
    agsbx_tx_apply_service_action 'svc_singbox' 'singbox' 'restart' || cut_ok=0
  fi
  if [ "$cut_ok" -eq 1 ] && [ "$need_xr" = 'yes' ]; then
    agsbx_tx_apply_service_action 'svc_xray' 'xray' 'restart' || cut_ok=0
  fi
  if [ "$cut_ok" -ne 1 ]; then
    rc=4
    agsbx_tx_abort 'cert_cutover_failed' 4 || rc=$?
    agsbx_cert_cleanup_generation "$created_gen_dir"
    return "$rc"
  fi

  # Stage 5: Health Matrix + Config Path Parity + Presented TLS Fingerprint Verification
  agsbx_tx_advance_stage 'STAGE_5_VERIFY' || {
    rc=$?
    agsbx_tx_abort 'cert_stage5_failed' "$rc" || rc=$?
    agsbx_cert_cleanup_generation "$created_gen_dir"
    return "$rc"
  }

  max_retries="${AGSBX_HEALTH_RETRY_MAX:-5}"
  retry_interval="${AGSBX_HEALTH_RETRY_INTERVAL:-1}"
  [[ "$max_retries" =~ $re_pos ]] || max_retries=5
  [[ "$retry_interval" =~ $re_pos ]] || retry_interval=1
  local _c_wait_max=0
  _c_wait_max=$(( max_retries * retry_interval ))
  agsbx_ui_wait_start '正在驗證核心健康與實際呈現的 TLS 指紋（通過後立即退出）' "$_c_wait_max"
  retries=0
  while [ "$retries" -lt "$max_retries" ]; do
    retries=$(( retries + 1 ))
    health_rc=0
    if [ "$need_xr" = 'yes' ]; then
      "$xr_health" PLAN "$protos" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ] && [ "$need_sb" = 'yes' ]; then
      "$sb_health" PLAN "$protos" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ]; then
      agsbx_cert_configs_match_paths "$cores" "$new_cert_p" "$new_key_p" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ]; then
      agsbx_cert_verify_presented "$protos" PLAN "$new_sha" "$new_sni" || health_rc=$?
    fi
    if [ "$health_rc" -eq 0 ]; then
      health_ok='yes'
      break
    fi
    if [ "$retries" -lt "$max_retries" ]; then
      agsbx_ui_wait_tick "$_c_wait_max"
      sleep "$retry_interval" 2>/dev/null || true
    fi
  done

  if [ "$health_ok" = 'yes' ]; then
    agsbx_ui_wait_end ok '核心健康與實際呈現的 TLS 指紋驗證通過'
  else
    agsbx_ui_wait_end fail '新憑證驗證失敗，準備自動回滾至原憑證'
    agsbx_log_err "certificate verification failed for generation ${new_gen}; rolling back to previous generation"
    rc=4
    agsbx_tx_abort 'cert_verify_failed' 4 || rc=$?
    agsbx_cert_cleanup_generation "$created_gen_dir"
    return "$rc"
  fi

  # Stage 6: Sole Commit Point (meta/install.json last_tx_id) & prune >2 generations
  agsbx_tx_commit || {
    rc=$?
    return "$rc"
  }
  agsbx_cert_prune_old_generations "${AGSBX_DIR_CERTS}" "$new_gen" "$prev_gen" || true
  agsbx_tx_finalize || return $?
  agsbx_cert_print_info "$cand_ns" 'TLS 憑證已切換並驗證生效' || true

  # S5.2: Keep live subscription consistent after committed certificate rotation/rollback
  if [ "$sub_en" = 'yes' ] && declare -F agsbx_sub_republish_committed >/dev/null 2>&1; then
    local cert_pub_clmi=''
    if [ -f "${AGSBX_DIR_EXPORT}/clmi.yaml" ] && [ ! -L "${AGSBX_DIR_EXPORT}/clmi.yaml" ] && [ -s "${AGSBX_DIR_EXPORT}/clmi.yaml" ]; then
      cert_pub_clmi="${AGSBX_DIR_EXPORT}/clmi.yaml"
    fi
    agsbx_sub_republish_committed "${AGSBX_DIR_EXPORT}/jh.txt" "$cert_pub_clmi" || return $?
  fi
  return 0
}

# --- 5. Public CLI Engine Entrypoint: `agsbx cert <status|reload|rotate|rollback>` ---

agsbx_engine_cert_run() {
  local IFS=$' \t\n'
  local action="${1:-reload}"
  local we_lock='no' lock_rc=0 tx_rc=0 load_rc=0 rc=0
  local cur_gen cur_prev cur_mode cur_src cur_sni cur_idents cur_sha cur_cert cur_key
  local cores protos nb_iso na_iso rem_secs rem_days sync_st='in_sync'

  case "$action" in
    status|reload|rotate|rollback) ;;
    *)
      agsbx_log_err "unknown cert action '${action}' (expected: status|reload|rotate|rollback)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  agsbx_sys_require_linux || return $?
  agsbx_sys_require_root || return $?

  if [ "$action" = 'status' ]; then
    if ! agsbx_lock_is_held any; then
      agsbx_lock_acquire shared || lock_rc=$?
      [ "$lock_rc" -eq 0 ] || return "$lock_rc"
      we_lock='yes'
    fi
    if [ ! -f "${AGSBX_FILE_CERT_ACTIVE}" ] && [ ! -L "${AGSBX_FILE_CERT_ACTIVE}" ]; then
      agsbx_log_info "no active managed TLS certificate (${AGSBX_FILE_CERT_ACTIVE} absent)"
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return 0
    fi
    agsbx_cert_load_active "${AGSBX_DIR_CERTS}" CERT_ST || load_rc=$?
    if [ "$load_rc" -ne 0 ]; then
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return "$load_rc"
    fi
    _agsbx_kv_get_into CERT_ST 'generation' cur_gen || cur_gen='unknown'
    _agsbx_kv_get_into CERT_ST 'previous_generation' cur_prev || cur_prev='none'
    _agsbx_kv_get_into CERT_ST 'mode' cur_mode || cur_mode='unknown'
    _agsbx_kv_get_into CERT_ST 'source' cur_src || cur_src='unknown'
    _agsbx_kv_get_into CERT_ST 'sni' cur_sni || cur_sni='unknown'
    _agsbx_kv_get_into CERT_ST 'sha256' cur_sha || cur_sha='unknown'
    _agsbx_kv_get_into CERT_ST 'cert_path' cur_cert || cur_cert=''
    _agsbx_kv_get_into CERT_ST 'key_path' cur_key || cur_key=''

    nb_iso='unknown' na_iso='unknown' rem_days='unknown'
    if agsbx_cert_read_dates "$cur_cert" CERT_ST_D 2>/dev/null; then
      _agsbx_kv_get_into CERT_ST_D 'not_before_iso' nb_iso || nb_iso='unknown'
      _agsbx_kv_get_into CERT_ST_D 'not_after_iso' na_iso || na_iso='unknown'
      _agsbx_kv_get_into CERT_ST_D 'remaining_secs' rem_secs || rem_secs=''
      [ -z "$rem_secs" ] || rem_days=$(( rem_secs / 86400 ))
    fi

    if agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" CERT_ST_DEP 'deployment' 1 2>/dev/null; then
      _agsbx_kv_get_into CERT_ST_DEP 'cores' cores || cores=''
      if ! agsbx_cert_configs_match_paths "$cores" "$cur_cert" "$cur_key" 2>/dev/null; then
        sync_st='drifted'
      fi
    fi

    if agsbx_ui_is_human; then
      local c_g='' c_r='' c_d='' c_0=''
      if agsbx_tty_supports_color 1; then
        c_g=$'\033[32m'; c_r=$'\033[31m'; c_d=$'\033[2m'; c_0=$'\033[0m'
      fi
      agsbx_ui_subsection 'TLS 憑證狀態（脫敏）'
      agsbx_ui_kv_row '當前世代：'   "${cur_gen}  ${c_d}(上一世代：${cur_prev})${c_0}" 14 '36'
      agsbx_ui_kv_row '來源／模式：' "${cur_src} (${cur_mode})" 14
      agsbx_ui_kv_row 'SNI 識別：'   "$cur_sni" 14 '1'
      agsbx_ui_kv_row 'SHA-256：'    "$cur_sha" 14 '2'
      agsbx_ui_kv_row '有效期間：'   "${nb_iso} UTC -> ${na_iso} UTC  (剩餘 ${rem_days} 天)" 14
      agsbx_ui_kv_row '配置同步：'   "$([ "$sync_st" = 'in_sync' ] && printf '%s✓ 已與核心配置同步%s' "$c_g" "$c_0" || printf '%s✗ 已偏移（請執行 cert rotate 或 rep）%s' "$c_r" "$c_0")" 14
    else
      printf 'Certificate Status (redacted)\n'
      printf '  Generation:  %s (previous: %s)\n' "$cur_gen" "$cur_prev"
      printf '  Source/Mode: %s (%s)\n' "$cur_src" "$cur_mode"
      printf '  SNI:         %s\n' "$cur_sni"
      printf '  SHA-256:     %s\n' "$cur_sha"
      printf '  Valid:       %s UTC -> %s UTC (remaining_days=%s)\n' "$nb_iso" "$na_iso" "$rem_days"
      printf '  Config Sync: %s\n' "$sync_st"
    fi
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return 0
  fi

  # Mutating actions (reload, rotate, rollback) require exclusive lock & clean committed state
  if ! agsbx_lock_is_held exclusive; then
    agsbx_lock_acquire exclusive || lock_rc=$?
    [ "$lock_rc" -eq 0 ] || return "$lock_rc"
    we_lock='yes'
  fi

  agsbx_tx_scan_leftovers >/dev/null || tx_rc=$?
  if [ "$tx_rc" -ne 0 ]; then
    agsbx_log_err "unfinished transaction exists under ${AGSBX_DIR_TX}; run 'agsbx tx recover' first"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if declare -F agsbx_sub_is_pending >/dev/null 2>&1 && agsbx_sub_is_pending; then
    agsbx_log_err "subscription transition is pending (${AGSBX_FILE_SUB_PENDING}); resolve with 'agsbx tx recover' before cert ${action} (R3-06)"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if ! agsbx_install_json_read CERT_INST >/dev/null 2>&1 \
    || ! agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" CERT_DEP 'deployment' 1 \
    || ! agsbx_kv_load "${AGSBX_FILE_STATE_PORTS}" CERT_PORTS 'ports' 1; then
    agsbx_log_err "no committed proxy deployment found for 'agsbx cert ${action}'"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_cert_load_active "${AGSBX_DIR_CERTS}" CERT_CUR || load_rc=$?
  if [ "$load_rc" -ne 0 ]; then
    agsbx_log_err "active managed certificate missing or invalid (${AGSBX_FILE_CERT_ACTIVE})"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$load_rc"
  fi
  _agsbx_kv_get_into CERT_CUR 'generation' cur_gen || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 3; }
  _agsbx_kv_get_into CERT_CUR 'previous_generation' cur_prev || cur_prev=''
  _agsbx_kv_get_into CERT_CUR 'mode' cur_mode || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 3; }
  _agsbx_kv_get_into CERT_CUR 'source' cur_src || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 3; }
  _agsbx_kv_get_into CERT_CUR 'sni' cur_sni || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 3; }
  _agsbx_kv_get_into CERT_CUR 'identifiers' cur_idents || cur_idents="$cur_sni"
  _agsbx_kv_get_into CERT_CUR 'sha256' cur_sha || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 3; }
  _agsbx_kv_get_into CERT_CUR 'cert_path' cur_cert || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 3; }
  _agsbx_kv_get_into CERT_CUR 'key_path' cur_key || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 3; }
  _agsbx_kv_get_into CERT_DEP 'cores' cores || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 3; }
  _agsbx_kv_get_into CERT_DEP 'protocols' protos || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 3; }

  # R3-05: Refuse mutating cert rotate/rollback if live subscription auth state is broken
  if [ "$action" = 'rotate' ] || [ "$action" = 'rollback' ]; then
    local cert_sub_en=''
    _agsbx_kv_get_into CERT_DEP 'sub_enabled' cert_sub_en || cert_sub_en='no'
    if [ "$cert_sub_en" = 'yes' ] && declare -F agsbx_sub_verify_live_consistent >/dev/null 2>&1; then
      if ! agsbx_sub_verify_live_consistent "${AGSBX_DIR_SUB:-}" "${AGSBX_DIR_SECRETS:-}" "${AGSBX_WEBSBX_DIR:-}" 'yes'; then
        if declare -F agsbx_sub_close_public_entry >/dev/null 2>&1; then
          agsbx_sub_close_public_entry "${AGSBX_DIR_SUB:-}" "${AGSBX_WEBSBX_DIR:-}" || true
        fi
        agsbx_log_err "subscription auth/state inconsistent; closed public entry and refusing cert ${action} (R3-05)"
        [ "$we_lock" = 'yes' ] && agsbx_lock_release
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
    fi
  fi

  case "$action" in
    reload)
      agsbx_ui_step "正在重載並校驗現行 TLS 憑證（${cur_gen} | SNI: ${cur_sni}）"
      if ! agsbx_cert_configs_match_paths "$cores" "$cur_cert" "$cur_key"; then
        agsbx_log_err "live core configs do not match active certificate generation ${cur_gen}; run 'agsbx cert rotate' or 'agsbx rep'"
        [ "$we_lock" = 'yes' ] && agsbx_lock_release
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      _agsbx_cert_hydrate_spec_and_plan CERT_DEP CERT_PORTS || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 3; }
      local core_i
      for core_i in $cores; do
        case "$core_i" in
          xray|singbox)
            agsbx_ui_step_note "正在平滑重啟 ${core_i} 以載入憑證..."
            agsbx_svc_restart "$core_i" || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 1; }
            ;;
        esac
      done
      agsbx_ui_step_note '正在驗證服務實際呈現的 TLS SHA-256 指紋...'
      if ! agsbx_cert_verify_presented "$protos" PLAN "$cur_sha" "$cur_sni"; then
        [ "$we_lock" = 'yes' ] && agsbx_lock_release
        return 1
      fi
      agsbx_log_ok_dual \
        "已重載並驗證現行 TLS 憑證（世代: ${cur_gen} | 來源: ${cur_src} | SNI: ${cur_sni}）" \
        "reloaded active certificate generation ${cur_gen} (${cur_src}, sni=${cur_sni})"
      agsbx_summary_print_redacted 'cert reload' || true
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return 0
      ;;

    rotate)
      agsbx_ui_step "正在檢查並輪替 TLS 憑證（來源: ${cur_src} | SNI: ${cur_sni}）"
      # Enforce v2.0.0 SAME-SOURCE, SAME-SNI gate BEFORE touching anything (exit 6)
      local opt_cert='' opt_ym='' opt_ip='' opt_crt='' opt_key='' opt_dns='' want_src="$cur_src" want_sni=''
      [ "$(agsbx_opt_state 'cert' 2>/dev/null || printf 'unset')" = 'value' ]    && opt_cert=$(agsbx_opt_get 'cert') || true
      [ "$(agsbx_opt_state 'certym' 2>/dev/null || printf 'unset')" = 'value' ]  && opt_ym=$(agsbx_opt_get 'certym') || true
      [ "$(agsbx_opt_state 'certip' 2>/dev/null || printf 'unset')" = 'value' ]  && opt_ip=$(agsbx_opt_get 'certip') || true
      [ "$(agsbx_opt_state 'certcrt' 2>/dev/null || printf 'unset')" = 'value' ] && opt_crt=$(agsbx_opt_get 'certcrt') || true
      [ "$(agsbx_opt_state 'certkey' 2>/dev/null || printf 'unset')" = 'value' ] && opt_key=$(agsbx_opt_get 'certkey') || true
      [ "$(agsbx_opt_state 'certdns' 2>/dev/null || printf 'unset')" = 'value' ] && opt_dns=$(agsbx_opt_get 'certdns') || true

      if [ -n "$opt_cert" ] && [ "$opt_cert" != 'auto' ]; then
        case "$opt_cert" in
          external) want_src='external' ;;
          http)     want_src='acme-http' ;;
          alpn)     want_src='acme-alpn' ;;
          dns)      want_src='acme-dns' ;;
          ip)       want_src='acme-ip' ;;
          *)
            agsbx_log_err "unsupported cert mode '${opt_cert}' for rotate"
            [ "$we_lock" = 'yes' ] && agsbx_lock_release
            return "${AGSBX_EXIT_INPUT_ERR:-2}"
            ;;
        esac
      elif [ -n "$opt_crt" ] || [ -n "$opt_key" ]; then
        want_src='external'
      elif [ -n "$opt_dns" ]; then
        want_src='acme-dns'
      fi

      if [ "$want_src" != "$cur_src" ]; then
        agsbx_log_err "cross-source certificate switch (${cur_src} -> ${want_src}) is deferred past v2.0.0 (exit 6; zero changes made)"
        [ "$we_lock" = 'yes' ] && agsbx_lock_release
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      fi

      if [ -n "$opt_ym" ]; then
        agsbx_valid_domain "$opt_ym" || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 2; }
        want_sni=$(agsbx_normalize_domain "$opt_ym")
      elif [ -n "$opt_ip" ]; then
        want_sni="${opt_ip%% *}"
      fi
      if [ -n "$want_sni" ] && [ "$want_sni" != "$cur_sni" ]; then
        agsbx_log_err "SNI change (${cur_sni} -> ${want_sni}) is deferred past v2.0.0 (exit 6; zero changes made)"
        [ "$we_lock" = 'yes' ] && agsbx_lock_release
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      fi

      # Stage new candidate generation strictly from the SAME source & SAME SNI
      local ext_c='' ext_k='' cand_rc=0 new_sha='' new_gen=''
      case "$cur_src" in
        selfsigned)
          agsbx_ui_step_note "正在重新產生自簽 EC P-384 憑證（SNI: ${cur_sni}）..."
          agsbx_cert_generate_selfsigned "${AGSBX_DIR_CERTS}" CERT_CAND "$cur_sni" "$cur_gen" || cand_rc=$?
          ;;
        external)
          agsbx_ui_step_note '正在讀取並驗證外部憑證檔案...'
          if [ -n "$opt_crt" ] || [ -n "$opt_key" ]; then
            if [ -z "$opt_crt" ] || [ -z "$opt_key" ]; then
              agsbx_log_err "external cert rotation with explicit path requires both certcrt and certkey"
              [ "$we_lock" = 'yes' ] && agsbx_lock_release
              return "${AGSBX_EXIT_INPUT_ERR:-2}"
            fi
            ext_c="$opt_crt"
            ext_k="$opt_key"
          else
            agsbx_cert_external_load_source_kv "${AGSBX_FILE_CERT_EXTERNAL_KV}" CERT_EXT_CUR || cand_rc=$?
            if [ "$cand_rc" -eq 0 ]; then
              ext_c=$(agsbx_kv_get CERT_EXT_CUR 'cert_source_path') || cand_rc=3
              ext_k=$(agsbx_kv_get CERT_EXT_CUR 'key_source_path') || cand_rc=3
            fi
          fi
          if [ "$cand_rc" -eq 0 ]; then
            agsbx_cert_external_materialize "${AGSBX_DIR_CERTS}" "$ext_c" "$ext_k" "$cur_sni" CERT_CAND "$cur_gen" || cand_rc=$?
          fi
          ;;
        acme-http|acme-alpn|acme-dns|acme-ip)
          local rport
          rport=$(agsbx_acme_renewal_port "$cur_src") || rport='none'
          if [ "$rport" = '80' ] || [ "$rport" = '443' ]; then
            local p_rc=0
            agsbx_sys_port_in_use tcp "$rport" >/dev/null 2>&1 || p_rc=$?
            if [ "$p_rc" -eq 0 ] || [ "$p_rc" -eq 2 ]; then
              agsbx_log_err "ACME renewal port tcp/${rport} is busy or unqueryable (rc=${p_rc}); refusing rotation"
              [ "$we_lock" = 'yes' ] && agsbx_lock_release
              return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
            fi
          fi
          agsbx_acme_renew "$cur_src" "$cur_sni" "$cur_idents" "${AGSBX_DIR_CERTS}" CERT_CAND "$cur_gen" 'no' || cand_rc=$?
          ;;
        caddy)
          agsbx_ui_step_note "正在從 Caddy 受管儲存目錄檢查並匯入 ${cur_sni} 最新憑證..."
          agsbx_cert_import_from_caddy "${AGSBX_DIR_CERT_CADDY}" "$cur_sni" "${AGSBX_DIR_CERTS}" CERT_CAND "$cur_gen" || cand_rc=$?
          if [ "$cand_rc" -eq 1 ]; then
            agsbx_log_err "no valid Caddy certificate found under ${AGSBX_DIR_CERT_CADDY} for ${cur_sni}"
            cand_rc="${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
          fi
          ;;
      esac

      if [ "$cand_rc" -ne 0 ]; then
        [ "$we_lock" = 'yes' ] && agsbx_lock_release
        return "$cand_rc"
      fi

      _agsbx_kv_get_into CERT_CAND 'sha256' new_sha || new_sha=''
      _agsbx_kv_get_into CERT_CAND 'generation' new_gen || new_gen=''

      # Idempotent skip ONLY when fingerprint, source, AND SNI all match AND configs are already in sync (§6.3)
      if [ "$new_sha" = "$cur_sha" ] \
        && agsbx_cert_configs_match_paths "$cores" "$cur_cert" "$cur_key" 2>/dev/null; then
        agsbx_cert_cleanup_generation "${AGSBX_DIR_CERT_RELEASES}/${new_gen}"
        agsbx_log_ok_dual \
          "TLS 憑證指紋未變更（${cur_gen} | 來源: ${cur_src} | SNI: ${cur_sni}），無須重載" \
          "certificate fingerprint unchanged (${cur_gen}, source=${cur_src}, sni=${cur_sni}); skipped reload"
        agsbx_summary_print_redacted 'cert rotate' || true
        [ "$we_lock" = 'yes' ] && agsbx_lock_release
        return 0
      fi

      _agsbx_cert_apply_generation_tx 'cert_rotate' CERT_CAND CERT_DEP CERT_PORTS "$ext_c" "$ext_k" || rc=$?
      if [ "$rc" -eq 0 ]; then
        agsbx_log_ok_dual \
          "TLS 憑證輪替完成：${cur_gen} -> ${new_gen}（來源: ${cur_src} | SNI: ${cur_sni}）" \
          "rotated certificate generation ${cur_gen} -> ${new_gen} (${cur_src}, sni=${cur_sni})"
        agsbx_summary_print_redacted 'cert rotate' || true
      fi
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
      ;;

    rollback)
      agsbx_ui_step "正在將 TLS 憑證回滾至上一世代（${cur_gen} -> ${cur_prev:-無}）"
      if [ -z "$cur_prev" ]; then
        agsbx_log_err "no previous_generation recorded in ${AGSBX_FILE_CERT_ACTIVE}; cannot roll back"
        [ "$we_lock" = 'yes' ] && agsbx_lock_release
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      agsbx_cert_load_generation "${AGSBX_DIR_CERTS}" "$cur_prev" CERT_PREV_CAND || load_rc=$?
      if [ "$load_rc" -ne 0 ]; then
        agsbx_log_err "previous certificate generation ${cur_prev} failed 5-layer validation; refusing rollback"
        [ "$we_lock" = 'yes' ] && agsbx_lock_release
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      local prev_src prev_sni
      _agsbx_kv_get_into CERT_PREV_CAND 'source' prev_src || prev_src=''
      _agsbx_kv_get_into CERT_PREV_CAND 'sni' prev_sni || prev_sni=''
      if [ "$prev_src" != "$cur_src" ] || [ "$prev_sni" != "$cur_sni" ]; then
        agsbx_log_err "previous generation ${cur_prev} source/SNI (${prev_src}/${prev_sni}) differs from active (${cur_src}/${cur_sni})"
        [ "$we_lock" = 'yes' ] && agsbx_lock_release
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      fi
      # Point previous_generation of restored descriptor to current gen so rollback remains reversible
      agsbx_kv_set CERT_PREV_CAND 'previous_generation' "$cur_gen" || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 1; }
      agsbx_kv_set CERT_PREV_CAND 'created_gen' 'no' || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 1; }

      _agsbx_cert_apply_generation_tx 'cert_rollback' CERT_PREV_CAND CERT_DEP CERT_PORTS '' '' || rc=$?
      if [ "$rc" -eq 0 ]; then
        agsbx_log_ok_dual \
          "TLS 憑證已回滾至上一世代：${cur_gen} -> ${cur_prev}（來源: ${cur_src} | SNI: ${cur_sni}）" \
          "rolled back certificate generation ${cur_gen} -> ${cur_prev} (${cur_src}, sni=${cur_sni})"
        agsbx_summary_print_redacted 'cert rollback' || true
      fi
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
      ;;
  esac
}

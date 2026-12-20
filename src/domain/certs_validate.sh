# Airgosbx dev2 — L4A Five-Layer TLS Certificate Validator & Presented-Cert Probe (#20, §6.3)
# Pure verification module: NEVER modifies live configs, certs/active.kv, services, or cron.
# Enforces 5 layers:
#   L1: Regular readable file, size cap (<=1 MiB), valid PEM X.509 & passwordless private key (-passin pass:)
#   L2: Public-key DER SHA-256 pairing (0600 temp files, zero empty-pipeline bypass)
#   L3: Validity window: not expired (-checkend 0) AND notBefore <= current UTC time
#   L4: Mandatory SAN (non-selfsigned) + OpenSSL 3.0 dual check (exit 0 AND 'does match certificate')
#   L5: Trusted SSL server chain (enabled for external/acme-*/caddy/subscription; skipped for selfsigned)

[ -n "${_AGSBX_MOD_DOMAIN_CERTS_VALIDATE_LOADED:-}" ] && return 0
_AGSBX_MOD_DOMAIN_CERTS_VALIDATE_LOADED=1

AGSBX_CERT_MAX_BYTES=1048576

# Returns 0 if source represents a publicly trusted CA/external/Caddy certificate
agsbx_cert_is_trusted_source() {
  local src="${1:-}"
  case "$src" in
    acme-http|acme-alpn|acme-dns|acme-ip|external|caddy|subscription|ca)
      return 0
      ;;
  esac
  return 1
}

# Canonical certificate mode ("ca" | "caddy" | "selfsigned") from source identifier
agsbx_cert_mode_for_source() {
  local src="${1:-}"
  case "$src" in
    selfsigned) printf 'selfsigned\n'; return 0 ;;
    caddy)      printf 'caddy\n'; return 0 ;;
    acme-http|acme-alpn|acme-dns|acme-ip|external|subscription|ca)
      printf 'ca\n'
      return 0
      ;;
    *)
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

# Compute lowercase 64-hex SHA-256 certificate fingerprint (matches pinSHA256 & active.kv sha256)
agsbx_cert_fingerprint_sha256() {
  local cert_pem="${1:-}"
  local raw hex
  local re_sha='^[0-9a-f]{64}$'

  [ -n "$cert_pem" ] && [ -f "$cert_pem" ] && [ -r "$cert_pem" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  command -v openssl >/dev/null 2>&1 || return "${AGSBX_EXIT_PLATFORM_ERR:-6}"

  raw=$(agsbx_http_run_clean_env openssl x509 -in "$cert_pem" -noout -fingerprint -sha256 2>/dev/null) || return 1
  hex=$(printf '%s\n' "$raw" | LC_ALL=C awk '
    {
      sub(/\r$/, "")
      sub(/^.*=/, "")
      gsub(/:/, "")
      print tolower($0)
      exit
    }
  ')
  if [[ "$hex" =~ $re_sha ]]; then
    printf '%s\n' "$hex"
    return 0
  fi
  return 1
}

# Parse certificate notBefore / notAfter timestamps portably (GNU + BusyBox date & pure UTC YYYYMMDDHHMMSS).
# Populates out_ns keys: not_before_iso, not_after_iso, not_before_ymd, not_after_ymd,
#                        not_before_epoch, not_after_epoch, lifetime_secs, remaining_secs
agsbx_cert_read_dates() {
  local cert_pem="${1:-}"
  local out_ns="${2:-CERT_DATES}"
  local raw parsed line nb_iso='' na_iso='' nb_ymd='' na_ymd=''
  local nb_ep='' na_ep='' now_ep='' life='' rem=''
  local re_int='^[0-9]+$'

  [ -n "$cert_pem" ] && [ -f "$cert_pem" ] && [ -r "$cert_pem" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  command -v openssl >/dev/null 2>&1 || return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  agsbx_kv_clear "$out_ns" || return 1

  raw=$(agsbx_http_run_clean_env openssl x509 -in "$cert_pem" -noout -dates 2>/dev/null) || return 1
  parsed=$(printf '%s\n' "$raw" | LC_ALL=C awk '
    BEGIN {
      split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", names, " ")
      for (i = 1; i <= 12; i++) months[names[i]] = i
      got_nb = 0; got_na = 0
    }
    /^notBefore=/ || /^notAfter=/ {
      sub(/\r$/, "")
      kind = ($0 ~ /^notBefore=/) ? "nb" : "na"
      val = $0
      sub(/^[^=]*=/, "", val)
      n = split(val, a, /[ \t]+/)
      if (n != 5 || !(a[1] in months) || a[5] != "GMT") exit 1
      # Split HH:MM:SS cleanly
      m = split(a[3], t, ":")
      if (m != 3) exit 1
      iso = sprintf("%04d-%02d-%02d %02d:%02d:%02d", a[4] + 0, months[a[1]], a[2] + 0, t[1] + 0, t[2] + 0, t[3] + 0)
      ymd = sprintf("%04d%02d%02d%02d%02d%02d", a[4] + 0, months[a[1]], a[2] + 0, t[1] + 0, t[2] + 0, t[3] + 0)
      print kind "\t" iso "\t" ymd
      if (kind == "nb") got_nb = 1
      else got_na = 1
    }
    END { if (got_nb != 1 || got_na != 1) exit 1 }
  ') || return 1

  while IFS=$'\t' read -r line nb_tmp ymd_tmp; do
    if [ "$line" = 'nb' ]; then
      nb_iso="$nb_tmp"
      nb_ymd="$ymd_tmp"
    elif [ "$line" = 'na' ]; then
      na_iso="$nb_tmp"
      na_ymd="$ymd_tmp"
    fi
  done <<EOF_CERT_DATES
$parsed
EOF_CERT_DATES

  [ -n "$nb_iso" ] && [ -n "$na_iso" ] && [ -n "$nb_ymd" ] && [ -n "$na_ymd" ] || return 1

  agsbx_kv_set "$out_ns" 'not_before_iso' "$nb_iso" || return 1
  agsbx_kv_set "$out_ns" 'not_after_iso' "$na_iso" || return 1
  agsbx_kv_set "$out_ns" 'not_before_ymd' "$nb_ymd" || return 1
  agsbx_kv_set "$out_ns" 'not_after_ymd' "$na_ymd" || return 1

  nb_ep=$(LC_ALL=C date -u -d "$nb_iso" '+%s' 2>/dev/null) || nb_ep=''
  na_ep=$(LC_ALL=C date -u -d "$na_iso" '+%s' 2>/dev/null) || na_ep=''
  now_ep=$(LC_ALL=C date -u '+%s' 2>/dev/null) || now_ep=''

  if [[ "$nb_ep" =~ $re_int ]] && [[ "$na_ep" =~ $re_int ]] && [ "$na_ep" -gt "$nb_ep" ]; then
    life=$(( na_ep - nb_ep ))
    agsbx_kv_set "$out_ns" 'not_before_epoch' "$nb_ep" || return 1
    agsbx_kv_set "$out_ns" 'not_after_epoch' "$na_ep" || return 1
    agsbx_kv_set "$out_ns" 'lifetime_secs' "$life" || return 1
    if [[ "$now_ep" =~ $re_int ]]; then
      if [ "$na_ep" -gt "$now_ep" ]; then
        rem=$(( na_ep - now_ep ))
      else
        rem=0
      fi
      agsbx_kv_set "$out_ns" 'remaining_secs' "$rem" || return 1
    fi
  fi
  return 0
}

# Extract Subject Alternative Name entries (one per line, bare domain/wildcard/IP) from certificate PEM
agsbx_cert_list_sans() {
  local cert_pem="${1:-}"
  local raw

  [ -n "$cert_pem" ] && [ -f "$cert_pem" ] && [ -r "$cert_pem" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  command -v openssl >/dev/null 2>&1 || return "${AGSBX_EXIT_PLATFORM_ERR:-6}"

  raw=$(agsbx_http_run_clean_env openssl x509 -in "$cert_pem" -noout -ext subjectAltName 2>/dev/null) || return 1
  printf '%s\n' "$raw" | LC_ALL=C awk '
    /DNS:|IP Address:/ {
      sub(/\r$/, "")
      n = split($0, parts, ",")
      for (i = 1; i <= n; i++) {
        p = parts[i]
        gsub(/^[ \t]+|[ \t]+$/, "", p)
        if (p ~ /^DNS:/) {
          sub(/^DNS:[ \t]*/, "", p)
          if (p != "") print tolower(p)
        } else if (p ~ /^IP Address:/) {
          sub(/^IP Address:[ \t]*/, "", p)
          if (p != "") print tolower(p)
        }
      }
    }
  '
}

# L2: Public-key DER SHA-256 pairing check (zero empty-pipeline bypass, strictly passwordless key)
agsbx_cert_verify_keypair() {
  local cert_pem="${1:-}"
  local key_pem="${2:-}"
  local tmp_cpem tmp_cpub tmp_kpub c_sha k_sha rc=0

  [ -f "$cert_pem" ] && [ -r "$cert_pem" ] && [ -s "$cert_pem" ] || return 1
  [ -f "$key_pem" ] && [ -r "$key_pem" ] && [ -s "$key_pem" ] || return 1
  command -v openssl >/dev/null 2>&1 || return "${AGSBX_EXIT_PLATFORM_ERR:-6}"

  tmp_cpem=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cv-cpem.XXXXXX") || return 1
  tmp_cpub=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cv-cpub.XXXXXX") || { rm -f -- "$tmp_cpem"; return 1; }
  tmp_kpub=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cv-kpub.XXXXXX") || { rm -f -- "$tmp_cpem" "$tmp_cpub"; return 1; }
  chmod 0600 -- "$tmp_cpem" "$tmp_cpub" "$tmp_kpub" || {
    rm -f -- "$tmp_cpem" "$tmp_cpub" "$tmp_kpub"
    return 1
  }

  if ! agsbx_http_run_clean_env openssl x509 -in "$cert_pem" -pubkey -noout > "$tmp_cpem" 2>/dev/null \
    || ! agsbx_http_run_clean_env openssl pkey -pubin -in "$tmp_cpem" -outform DER -out "$tmp_cpub" >/dev/null 2>&1 \
    || [ ! -s "$tmp_cpub" ]; then
    rc=1
  elif ! agsbx_http_run_clean_env openssl pkey -in "$key_pem" -passin pass: -pubout -outform DER -out "$tmp_kpub" >/dev/null 2>&1 \
    || [ ! -s "$tmp_kpub" ]; then
    rc=1
  else
    c_sha=$(agsbx_fs_sha256_file "$tmp_cpub") || rc=1
    k_sha=$(agsbx_fs_sha256_file "$tmp_kpub") || rc=1
    if [ "$rc" -eq 0 ]; then
      [ -n "$c_sha" ] && [ "$c_sha" = "$k_sha" ] || rc=1
    fi
  fi

  rm -f -- "$tmp_cpem" "$tmp_cpub" "$tmp_kpub"
  return "$rc"
}

# L5: Trusted chain verification against system CA store (or optional AGSBX_TRUST_CAFILE for offline CI tests).
# Args: $1=cert_pem, $2=identifier (domain, IP, or *.domain)
agsbx_cert_verify_trusted_chain() {
  local cert_pem="${1:-}"
  local ident="${2:-}"
  local probe_host='' ca_opt=()

  [ -f "$cert_pem" ] && [ -r "$cert_pem" ] || return 1
  [ -n "$ident" ] || return 1
  command -v openssl >/dev/null 2>&1 || return "${AGSBX_EXIT_PLATFORM_ERR:-6}"

  if [ -n "${AGSBX_TRUST_CAFILE:-}" ]; then
    if [ ! -f "${AGSBX_TRUST_CAFILE}" ] || [ ! -r "${AGSBX_TRUST_CAFILE}" ]; then
      agsbx_log_err "AGSBX_TRUST_CAFILE unreadable: ${AGSBX_TRUST_CAFILE}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    ca_opt=( '-CAfile' "${AGSBX_TRUST_CAFILE}" '-no-CApath' )
  fi

  case "$ident" in
    \*.*)
      # OpenSSL -verify_hostname validates wildcard certs against a concrete subdomain label
      probe_host="agsbx-probe.${ident#\*.}"
      if agsbx_http_run_clean_env openssl verify "${ca_opt[@]}" -purpose sslserver \
        -verify_hostname "$probe_host" -untrusted "$cert_pem" "$cert_pem" >/dev/null 2>&1; then
        return 0
      fi
      return 1
      ;;
  esac

  if agsbx_valid_ip "$ident"; then
    if agsbx_http_run_clean_env openssl verify "${ca_opt[@]}" -purpose sslserver \
      -verify_ip "$ident" -untrusted "$cert_pem" "$cert_pem" >/dev/null 2>&1; then
      return 0
    fi
    return 1
  elif agsbx_valid_domain "$ident"; then
    if agsbx_http_run_clean_env openssl verify "${ca_opt[@]}" -purpose sslserver \
      -verify_hostname "$ident" -untrusted "$cert_pem" "$cert_pem" >/dev/null 2>&1; then
      return 0
    fi
    return 1
  fi
  return 1
}

# Five-Layer Certificate Bundle Validation (#20, §6.3).
# Args: $1=cert_pem, $2=key_pem, $3=source (selfsigned|external|acme-*|caddy|subscription), $4..=required identifiers
# Optional env: AGSBX_CERT_REQUIRE_REGULAR='yes' (default 'no'; set 'yes' for managed internal paths to reject symlinks)
# Returns: 0=all applicable layers pass, 3=validation failed, 6=openssl missing
agsbx_cert_validate_bundle() {
  local cert_pem="${1:-}"
  local key_pem="${2:-}"
  local source="${3:-selfsigned}"
  shift 3 || return "${AGSBX_EXIT_INPUT_ERR:-2}"

  local cert_sz key_sz nb_ymd na_ymd now_ymd san_out ident check_out base_dom
  local require_reg="${AGSBX_CERT_REQUIRE_REGULAR:-no}"
  local re_int='^[0-9]+$'

  command -v openssl >/dev/null 2>&1 || {
    agsbx_log_err "missing required TLS tool: openssl (D-3)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  }

  # --- Layer 1: File existence, safety, size cap (<=1 MiB), PEM parse & passwordless key ---
  if [ -z "$cert_pem" ] || [ -z "$key_pem" ] || [ ! -f "$cert_pem" ] || [ ! -f "$key_pem" ] \
    || [ -d "$cert_pem" ] || [ -d "$key_pem" ] || [ ! -r "$cert_pem" ] || [ ! -r "$key_pem" ]; then
    agsbx_log_err "cert L1 failed: certificate or key file missing/unreadable"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ "$require_reg" = 'yes' ]; then
    if [ -L "$cert_pem" ] || [ -L "$key_pem" ]; then
      agsbx_log_err "cert L1 failed: managed certificate/key must not be a symlink"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi

  cert_sz=$(LC_ALL=C wc -c < "$cert_pem" 2>/dev/null | LC_ALL=C tr -d ' \t\r\n') || cert_sz='0'
  key_sz=$(LC_ALL=C wc -c < "$key_pem" 2>/dev/null | LC_ALL=C tr -d ' \t\r\n') || key_sz='0'
  if ! [[ "$cert_sz" =~ $re_int ]] || ! [[ "$key_sz" =~ $re_int ]] \
    || [ "$cert_sz" -le 0 ] || [ "$key_sz" -le 0 ] \
    || [ "$cert_sz" -gt "${AGSBX_CERT_MAX_BYTES:-1048576}" ] \
    || [ "$key_sz" -gt "${AGSBX_CERT_MAX_BYTES:-1048576}" ]; then
    agsbx_log_err "cert L1 failed: certificate or key empty or exceeds ${AGSBX_CERT_MAX_BYTES:-1048576} bytes"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if ! agsbx_http_run_clean_env openssl x509 -noout -in "$cert_pem" >/dev/null 2>&1; then
    agsbx_log_err "cert L1 failed: invalid X.509 PEM certificate (${cert_pem})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if ! agsbx_http_run_clean_env openssl pkey -passin pass: -noout -in "$key_pem" >/dev/null 2>&1; then
    agsbx_log_err "cert L1 failed: invalid or passphrase-protected private key (${key_pem})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # --- Layer 2: Public-key DER SHA-256 pairing ---
  if ! agsbx_cert_verify_keypair "$cert_pem" "$key_pem"; then
    agsbx_log_err "cert L2 failed: certificate and private key public keys do not match"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # --- Layer 3: Validity window (not expired AND notBefore <= now UTC) ---
  if ! agsbx_http_run_clean_env openssl x509 -checkend 0 -noout -in "$cert_pem" >/dev/null 2>&1; then
    agsbx_log_err "cert L3 failed: certificate is expired (${cert_pem})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if ! agsbx_cert_read_dates "$cert_pem" CERT_VAL_DATES; then
    agsbx_log_err "cert L3 failed: unable to parse certificate notBefore/notAfter timestamps"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  nb_ymd=$(agsbx_kv_get CERT_VAL_DATES 'not_before_ymd' 2>/dev/null) || nb_ymd=''
  na_ymd=$(agsbx_kv_get CERT_VAL_DATES 'not_after_ymd' 2>/dev/null) || na_ymd=''
  now_ymd=$(LC_ALL=C date -u '+%Y%m%d%H%M%S' 2>/dev/null) || now_ymd=''
  if [ -z "$nb_ymd" ] || [ -z "$na_ymd" ] || [ -z "$now_ymd" ]; then
    agsbx_log_err "cert L3 failed: clock/date parse unavailable"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  # Lexical comparison on fixed 14-digit YYYYMMDDHHMMSS is 32-bit/Y2038 safe
  if [[ "$nb_ymd" > "$now_ymd" ]]; then
    agsbx_log_err "cert L3 failed: certificate is not yet valid (notBefore=${nb_ymd} > now=${now_ymd})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [[ ! "$na_ymd" > "$nb_ymd" ]]; then
    agsbx_log_err "cert L3 failed: certificate notAfter is not strictly after notBefore"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # --- Layer 4: Mandatory SAN (non-selfsigned) + OpenSSL 3.0 dual match (exit 0 + 'does match certificate') ---
  san_out=$(agsbx_cert_list_sans "$cert_pem" 2>/dev/null) || san_out=''
  if [ "$source" != 'selfsigned' ]; then
    if [ -z "$san_out" ]; then
      agsbx_log_err "cert L4 failed: non-selfsigned certificate missing Subject Alternative Name (SAN)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi

  for ident in "$@"; do
    [ -n "$ident" ] || continue
    case "$ident" in
      \*.*)
        base_dom="${ident#\*.}"
        if ! agsbx_valid_domain "$base_dom"; then
          agsbx_log_err "cert L4 failed: invalid wildcard identifier '${ident}'"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        fi
        base_dom=$(agsbx_normalize_domain "$base_dom")
        if ! printf '%s\n' "$san_out" | grep -Fqx -- "*.${base_dom}"; then
          agsbx_log_err "cert L4 failed: certificate SAN does not contain wildcard '*.${base_dom}'"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        fi
        ;;
      *)
        if agsbx_valid_ip "$ident"; then
          check_out=$(agsbx_http_run_clean_env openssl x509 -checkip "$ident" -noout -in "$cert_pem" 2>/dev/null) || {
            agsbx_log_err "cert L4 failed: openssl -checkip rejected '${ident}'"
            return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
          }
          case "$check_out" in
            *'does match certificate'*) ;;
            *)
              agsbx_log_err "cert L4 failed: certificate does not match IP '${ident}'"
              return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
              ;;
          esac
        elif agsbx_valid_domain "$ident"; then
          ident=$(agsbx_normalize_domain "$ident")
          check_out=$(agsbx_http_run_clean_env openssl x509 -checkhost "$ident" -noout -in "$cert_pem" 2>/dev/null) || {
            agsbx_log_err "cert L4 failed: openssl -checkhost rejected '${ident}'"
            return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
          }
          case "$check_out" in
            *'does match certificate'*) ;;
            *)
              agsbx_log_err "cert L4 failed: certificate does not match hostname '${ident}'"
              return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
              ;;
          esac
        else
          agsbx_log_err "cert L4 failed: invalid certificate identifier '${ident}'"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        fi
        ;;
    esac
  done

  # --- Layer 5: Trusted chain check (external / acme-* / caddy / subscription only; skip selfsigned) ---
  if agsbx_cert_is_trusted_source "$source"; then
    if [ "$#" -eq 0 ]; then
      agsbx_log_err "cert L5 failed: trusted source '${source}' validation requires at least one identifier"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    for ident in "$@"; do
      [ -n "$ident" ] || continue
      if ! agsbx_cert_verify_trusted_chain "$cert_pem" "$ident"; then
        agsbx_log_err "cert L5 failed: untrusted or broken certificate chain for '${ident}' (source=${source})"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
    done
  fi

  return 0
}

# Probe live TCP TLS listener and print presented leaf certificate SHA-256 fingerprint (64 lowercase hex).
# Strictly uses </dev/null, -servername, IPv6 bracket formatting, and agsbx_proc_timeout (§3.3 / §6.3).
# Args: $1=connect_host (e.g. 127.0.0.1 or ::1), $2=port, $3=sni (optional for IP certs), $4=timeout_sec (default 5)
agsbx_cert_probe_presented_sha256() {
  local host="${1:-127.0.0.1}"
  local port="${2:-}"
  local sni="${3:-}"
  local tsec="${4:-5}"
  local endpoint tmp_pem fp=''
  local s_args=()

  agsbx_valid_port "$port" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  command -v openssl >/dev/null 2>&1 || return "${AGSBX_EXIT_PLATFORM_ERR:-6}"

  if agsbx_valid_ipv6 "$host"; then
    endpoint="[${host}]:${port}"
  else
    endpoint="${host}:${port}"
  fi

  s_args=( 'openssl' 's_client' '-connect' "$endpoint" )
  if [ -n "$sni" ] && agsbx_valid_domain "$sni"; then
    s_args+=( '-servername' "$sni" )
  fi

  tmp_pem=$(mktemp "${TMPDIR:-/tmp}/.agsbx-scli.XXXXXX") || return 1
  chmod 0600 -- "$tmp_pem" || { rm -f -- "$tmp_pem"; return 1; }

  # Extract ONLY the first leaf PEM block from s_client stdout (avoid blocking stdin via </dev/null & close lock FDs)
  agsbx_proc_run_timeout "$tsec" "${s_args[@]}" </dev/null 2>/dev/null 8>&- 9>&- \
    | LC_ALL=C awk '
      /-----BEGIN CERTIFICATE-----/ { in_c = 1 }
      in_c { print }
      /-----END CERTIFICATE-----/ && in_c { exit 0 }
    ' > "$tmp_pem" || true

  if [ -s "$tmp_pem" ]; then
    fp=$(agsbx_cert_fingerprint_sha256 "$tmp_pem") || fp=''
  fi
  rm -f -- "$tmp_pem"

  if [ -n "$fp" ]; then
    printf '%s\n' "$fp"
    return 0
  fi
  return 1
}

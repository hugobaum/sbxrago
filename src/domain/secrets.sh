# Airgosbx dev2 — L4A Credential Preparation & Cryptographic Pairing Validators (R3-17)
# Stages candidate credentials into caller-supplied staging paths (0600, atomic KV1 single-file).
# Zero calls into src/cores/*, zero service/commit mutations, zero weak-$RANDOM secret fallback.

[ -n "${_AGSBX_MOD_DOMAIN_SECRETS_LOADED:-}" ] && return 0
_AGSBX_MOD_DOMAIN_SECRETS_LOADED=1

# --- 1. CSPRNG Random Hex & RFC 4122 UUID Generation ---

# Generate <n_bytes> (1..64) of lowercase cryptographic hex (openssl or Linux kernel CSPRNG)
agsbx_secrets_rand_hex() {
  local n_bytes="${1:-}"
  local re_pos='^[1-9][0-9]*$'
  local need_chars out='' chunk raw
  local tries=0

  if ! [[ "$n_bytes" =~ $re_pos ]] || [ "$n_bytes" -gt 64 ]; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  need_chars=$(( n_bytes * 2 ))

  if command -v openssl >/dev/null 2>&1; then
    if out=$(agsbx_http_run_clean_env openssl rand -hex "$n_bytes" 2>/dev/null); then
      out=$(agsbx_to_lower "$out")
      if [ "${#out}" -eq "$need_chars" ] && agsbx_is_hex "$out"; then
        printf '%s\n' "$out"
        return 0
      fi
    fi
  fi

  # Linux kernel CSPRNG fallback (/proc/sys/kernel/random/uuid yields 20 non-fixed hex chars per read)
  if [ -r /proc/sys/kernel/random/uuid ]; then
    out=''
    while [ "${#out}" -lt "$need_chars" ] && [ "$tries" -lt 16 ]; do
      tries=$(( tries + 1 ))
      IFS= read -r raw < /proc/sys/kernel/random/uuid || break
      raw=$(agsbx_to_lower "$raw")
      # Take first 8 hex + last 12 hex (avoiding fixed v4 version/variant nibbles)
      chunk="${raw%%-*}${raw##*-}"
      out="${out}${chunk}"
    done
    out="${out:0:$need_chars}"
    if [ "${#out}" -eq "$need_chars" ] && agsbx_is_hex "$out"; then
      printf '%s\n' "$out"
      return 0
    fi
  fi

  agsbx_log_err "no cryptographic random source available (missing openssl and /proc/sys/kernel/random/uuid)"
  return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
}

agsbx_secrets_gen_uuid() {
  local raw h p1 p2 p3 p4 p5 v_nib
  if [ -r /proc/sys/kernel/random/uuid ]; then
    if IFS= read -r raw < /proc/sys/kernel/random/uuid; then
      raw=$(agsbx_to_lower "$raw")
      if agsbx_valid_uuid "$raw"; then
        printf '%s\n' "$raw"
        return 0
      fi
    fi
  fi

  h=$(agsbx_secrets_rand_hex 16) || return $?
  p1="${h:0:8}"
  p2="${h:8:4}"
  p3="4${h:13:3}"
  case "${h:16:1}" in
    0|1|2|3) v_nib='8' ;;
    4|5|6|7) v_nib='9' ;;
    8|9|a|b) v_nib='a' ;;
    *)       v_nib='b' ;;
  esac
  p4="${v_nib}${h:17:3}"
  p5="${h:20:12}"
  raw="${p1}-${p2}-${p3}-${p4}-${p5}"
  if agsbx_valid_uuid "$raw"; then
    printf '%s\n' "$raw"
    return 0
  fi
  return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
}

agsbx_secrets_read_uuid() {
  local file="${1:-}"
  local raw='' extra='' lower
  [ -n "$file" ] && [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 1
  {
    IFS= read -r raw || [ -n "$raw" ] || return 1
    if IFS= read -r extra || [ -n "$extra" ]; then
      return 1
    fi
  } < "$file"
  lower=$(agsbx_to_lower "$raw")
  if agsbx_valid_uuid "$lower"; then
    printf '%s\n' "$lower"
    return 0
  fi
  return 1
}

# Prepare candidate UUID file (explicit > existing valid > fresh CSPRNG); fail closed on corrupt existing file
agsbx_secrets_prepare_uuid() {
  local staged_out="${1:-}"
  local explicit_uuid="${2:-}"
  local existing_file="${3:-}"
  local uuid=''

  [ -n "$staged_out" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if [ -n "$explicit_uuid" ]; then
    uuid=$(agsbx_to_lower "$explicit_uuid")
    if ! agsbx_valid_uuid "$uuid"; then
      agsbx_log_err "invalid explicit UUID format"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
  elif [ -n "$existing_file" ] && { [ -e "$existing_file" ] || [ -L "$existing_file" ]; }; then
    uuid=$(agsbx_secrets_read_uuid "$existing_file") || {
      agsbx_log_err "existing UUID file is corrupted or unsafe: ${existing_file}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    }
  else
    uuid=$(agsbx_secrets_gen_uuid) || return $?
  fi

  printf '%s\n' "$uuid" | agsbx_fs_atomic_write_file "$staged_out" 0600 || return 1
  printf '%s\n' "$uuid"
  return 0
}

# --- 2. REALITY X25519 Keypair & R3-17 Cryptographic Pairing Verification ---

agsbx_secrets_valid_short_id() {
  local val="${1:-}"
  local re='^[0-9a-fA-F]{2,16}$'
  if [[ "$val" =~ $re ]] && [ $(( ${#val} % 2 )) -eq 0 ]; then
    return 0
  fi
  return 1
}

# Normalize base64 or base64url key to unpadded base64url for canonical comparison
_agsbx_secrets_norm_b64url() {
  local raw="${1:-}"
  printf '%s' "$raw" | LC_ALL=C tr '+/' '-_' | LC_ALL=C tr -d '=\r\n'
}

# Decode base64url or standard base64 string to exact raw bytes on stdout
_agsbx_secrets_b64url_decode_raw() {
  local raw="${1:-}"
  local std rem
  std=$(printf '%s' "$raw" | LC_ALL=C tr '-_' '+/' | LC_ALL=C tr -d ' \t\r\n')
  rem=$(( ${#std} % 4 ))
  case "$rem" in
    0) ;;
    2) std="${std}==" ;;
    3) std="${std}=" ;;
    *) return 1 ;;
  esac
  printf '%s' "$std" | agsbx_dec_b64_raw
}

# Validate X25519 key syntax AND confirm decoded payload is strictly 32 raw bytes
agsbx_secrets_valid_reality_key() {
  local val="${1:-}"
  local re='^[A-Za-z0-9+/_-]+={0,2}$'
  local nbytes
  if [ "${#val}" -lt 42 ] || [ "${#val}" -gt 44 ] || ! [[ "$val" =~ $re ]]; then
    return 1
  fi
  nbytes=$(_agsbx_secrets_b64url_decode_raw "$val" 2>/dev/null | LC_ALL=C wc -c | LC_ALL=C tr -d ' \t\r\n') || return 1
  if [ "$nbytes" = '32' ]; then
    return 0
  fi
  return 1
}

# Derive X25519 public key (unpadded base64url) from private key (R3-17).
# Priority: (1) canonical `xray x25519 -i <priv>` when xray_bin provided;
#           (2) OpenSSL RFC 8410 PKCS#8 X25519 DER derivation fallback;
#           (3) fail-closed exit 6 if neither verifier is available.
agsbx_secrets_derive_reality_pubkey() {
  local priv="${1:-}"
  local xray_bin="${2:-}"
  local kp pub raw_priv_file pub_der_file

  agsbx_secrets_valid_reality_key "$priv" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  if [ -n "$xray_bin" ] && [ -x "$xray_bin" ] && [ ! -L "$xray_bin" ]; then
    if kp=$(agsbx_http_run_clean_env "$xray_bin" x25519 -i "$priv" 2>/dev/null); then
      pub=$(printf '%s\n' "$kp" | LC_ALL=C awk -F':' '
        {
          k = tolower($1)
          if (k ~ /password/ || k ~ /public[ \t]*key/) {
            v = $2
            gsub(/^[ \t"]+|[ \t"\r]+$/, "", v)
            if (v != "") { print v; exit }
          }
        }
      ')
      if agsbx_secrets_valid_reality_key "$pub"; then
        _agsbx_secrets_norm_b64url "$pub"
        printf '\n'
        return 0
      fi
    fi
    agsbx_log_err "xray x25519 -i failed to derive public key (R3-17)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if command -v openssl >/dev/null 2>&1; then
    raw_priv_file=$(mktemp "${TMPDIR:-/tmp}/.agsbx-x25519-priv.XXXXXX") || return 1
    pub_der_file=$(mktemp "${TMPDIR:-/tmp}/.agsbx-x25519-pub.XXXXXX") || { rm -f -- "$raw_priv_file"; return 1; }
    chmod 0600 -- "$raw_priv_file" "$pub_der_file" || { rm -f -- "$raw_priv_file" "$pub_der_file"; return 1; }

    # RFC 8410 §10.3 PKCS#8 X25519 private key DER = 16-byte fixed ASN.1 prefix + 32-byte raw scalar
    if {
      printf '\060\056\002\001\000\060\005\006\003\053\145\156\004\042\004\040'
      _agsbx_secrets_b64url_decode_raw "$priv"
    } > "$raw_priv_file" 2>/dev/null \
      && [ "$(LC_ALL=C wc -c < "$raw_priv_file" | LC_ALL=C tr -d ' \t\r\n')" = '48' ] \
      && agsbx_http_run_clean_env openssl pkey -inform DER -in "$raw_priv_file" -pubout -outform DER -out "$pub_der_file" >/dev/null 2>&1 \
      && [ "$(LC_ALL=C wc -c < "$pub_der_file" | LC_ALL=C tr -d ' \t\r\n')" = '44' ]; then
      # SubjectPublicKeyInfo X25519 DER = 12-byte fixed ASN.1 prefix + 32-byte raw public key
      pub=$(dd if="$pub_der_file" bs=1 skip=12 2>/dev/null | agsbx_enc_b64url_raw) || pub=''
      rm -f -- "$raw_priv_file" "$pub_der_file"
      if agsbx_secrets_valid_reality_key "$pub"; then
        printf '%s\n' "$pub"
        return 0
      fi
      agsbx_log_err "openssl X25519 derivation produced invalid public key (R3-17)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    rm -f -- "$raw_priv_file" "$pub_der_file"
    agsbx_log_err "openssl failed deriving X25519 public key (R3-17)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_log_err "cannot verify REALITY keypair pairing: neither xray binary nor openssl available (R3-17)"
  return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
}

# Cryptographically verify REALITY private_key <-> public_key pairing + short_id syntax (R3-17)
# Returns: 0=verified paired, 3=invalid or mismatched keypair, 6=missing verifier
agsbx_secrets_verify_reality_pair() {
  local priv="${1:-}"
  local pub="${2:-}"
  local sid="${3:-}"
  local xray_bin="${4:-}"
  local derived norm_pub rc=0

  if ! agsbx_secrets_valid_reality_key "$priv" \
    || ! agsbx_secrets_valid_reality_key "$pub" \
    || ! agsbx_secrets_valid_short_id "$sid"; then
    agsbx_log_err "REALITY keypair format invalid (R3-17)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  derived=$(agsbx_secrets_derive_reality_pubkey "$priv" "$xray_bin") || rc=$?
  if [ "$rc" -ne 0 ]; then
    return "$rc"
  fi
  norm_pub=$(_agsbx_secrets_norm_b64url "$pub")
  if [ "$derived" != "$norm_pub" ]; then
    agsbx_log_err "REALITY public key does not match private key (R3-17 pairing check failed)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# Generate a fresh REALITY X25519 keypair + short_id and immediately verify R3-17 pairing
agsbx_secrets_generate_reality_pair() {
  local xray_bin="${1:-}"
  local out_ns="${2:-SEC_REALITY}"
  local kp priv='' pub='' sid='' der_file

  agsbx_kv_clear "$out_ns" || return 1

  if [ -n "$xray_bin" ] && [ -x "$xray_bin" ] && [ ! -L "$xray_bin" ]; then
    kp=$(agsbx_http_run_clean_env "$xray_bin" x25519 2>/dev/null) || {
      agsbx_log_err "xray x25519 failed generating REALITY keypair"
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
    }
    priv=$(printf '%s\n' "$kp" | LC_ALL=C awk -F':' '
      {
        k = tolower($1)
        if (k ~ /private[ \t]*key/) {
          v = $2
          gsub(/^[ \t"]+|[ \t"\r]+$/, "", v)
          if (v != "") { print v; exit }
        }
      }
    ')
    pub=$(printf '%s\n' "$kp" | LC_ALL=C awk -F':' '
      {
        k = tolower($1)
        if (k ~ /password/ || k ~ /public[ \t]*key/) {
          v = $2
          gsub(/^[ \t"]+|[ \t"\r]+$/, "", v)
          if (v != "") { print v; exit }
        }
      }
    ')
  elif command -v openssl >/dev/null 2>&1; then
    der_file=$(mktemp "${TMPDIR:-/tmp}/.agsbx-x25519-gen.XXXXXX") || return 1
    chmod 0600 -- "$der_file" || { rm -f -- "$der_file"; return 1; }
    if ! agsbx_http_run_clean_env openssl genpkey -algorithm X25519 -outform DER -out "$der_file" >/dev/null 2>&1 \
      || [ "$(LC_ALL=C wc -c < "$der_file" | LC_ALL=C tr -d ' \t\r\n')" != '48' ]; then
      rm -f -- "$der_file"
      agsbx_log_err "openssl genpkey -algorithm X25519 failed"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    fi
    priv=$(dd if="$der_file" bs=1 skip=16 2>/dev/null | agsbx_enc_b64url_raw) || priv=''
    rm -f -- "$der_file"
    pub=$(agsbx_secrets_derive_reality_pubkey "$priv" '') || return $?
  else
    agsbx_log_err "cannot generate REALITY keypair: neither xray binary nor openssl available"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  sid=$(agsbx_secrets_rand_hex 4) || return $?
  agsbx_secrets_verify_reality_pair "$priv" "$pub" "$sid" "$xray_bin" || return $?

  priv=$(_agsbx_secrets_norm_b64url "$priv")
  pub=$(_agsbx_secrets_norm_b64url "$pub")
  agsbx_kv_set "$out_ns" 'private_key' "$priv" || return 1
  agsbx_kv_set "$out_ns" 'public_key' "$pub" || return 1
  agsbx_kv_set "$out_ns" 'short_id' "$sid" || return 1
  return 0
}

# Load and cryptographically verify single-file KV1 reality keypair (R3-17).
# Returns: 0=valid & paired, 1=absent, 3=corrupt/mismatched, 6=missing verifier
agsbx_secrets_load_reality_kv() {
  local kv_file="${1:-}"
  local xray_bin="${2:-}"
  local out_ns="${3:-SEC_REALITY}"
  local priv pub sid sni rc=0

  agsbx_kv_clear "$out_ns" || return 3
  [ -n "$kv_file" ] || return 3
  if [ ! -e "$kv_file" ] && [ ! -L "$kv_file" ]; then
    return 1
  fi
  if ! agsbx_kv_load "$kv_file" "$out_ns" 'reality_keypair' 1; then
    agsbx_log_err "corrupted REALITY keypair file: ${kv_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  priv=$(agsbx_kv_get "$out_ns" 'private_key' 2>/dev/null) || priv=''
  pub=$(agsbx_kv_get "$out_ns" 'public_key' 2>/dev/null) || pub=''
  sid=$(agsbx_kv_get "$out_ns" 'short_id' 2>/dev/null) || sid=''
  sni=$(agsbx_kv_get "$out_ns" 'sni' 2>/dev/null) || sni=''

  agsbx_secrets_verify_reality_pair "$priv" "$pub" "$sid" "$xray_bin" || rc=$?
  if [ "$rc" -ne 0 ]; then
    agsbx_kv_clear "$out_ns"
    return "$rc"
  fi
  if [ -n "$sni" ] && ! agsbx_valid_domain "$sni"; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "invalid SNI stored in REALITY keypair file: ${kv_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

agsbx_secrets_default_reality_sni() {
  local idx
  idx=$(( RANDOM % 4 ))
  case "$idx" in
    0) printf 'www.apple.com\n' ;;
    1) printf 'images.apple.com\n' ;;
    2) printf 'www.microsoft.com\n' ;;
    *) printf 'www.pepsico.com\n' ;;
  esac
  return 0
}

# Stage verified single-file reality-*.kv (reuses verified existing pair & SNI when omitted, or generates new)
agsbx_secrets_prepare_reality_kv() {
  local staged_kv="${1:-}"
  local sni="${2:-}"
  local existing_kv="${3:-}"
  local xray_bin="${4:-}"
  local out_ns="${5:-SEC_REALITY}"
  local load_rc=0 existing_sni='' norm_sni

  [ -n "$staged_kv" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"

  if [ -n "$existing_kv" ] && { [ -e "$existing_kv" ] || [ -L "$existing_kv" ]; }; then
    agsbx_secrets_load_reality_kv "$existing_kv" "$xray_bin" "$out_ns" || load_rc=$?
    if [ "$load_rc" -ne 0 ]; then
      # Fail closed on tampered/mismatched existing REALITY keypair (R3-17)
      return "$load_rc"
    fi
    existing_sni=$(agsbx_kv_get "$out_ns" 'sni' 2>/dev/null) || existing_sni=''
  else
    agsbx_secrets_generate_reality_pair "$xray_bin" "$out_ns" || return $?
  fi

  if [ -z "$sni" ]; then
    if [ -n "$existing_sni" ]; then
      sni="$existing_sni"
    else
      sni=$(agsbx_secrets_default_reality_sni)
    fi
  fi
  if ! agsbx_valid_domain "$sni"; then
    agsbx_log_err "invalid REALITY SNI domain: ${sni}"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  norm_sni=$(agsbx_normalize_domain "$sni")

  agsbx_kv_set "$out_ns" 'sni' "$norm_sni" || return 1
  agsbx_kv_write "$staged_kv" "$out_ns" 'reality_keypair' 1 0600 || return 1

  # Read-back cryptographic verification of staged single-file KV1 before returning
  agsbx_secrets_load_reality_kv "$staged_kv" "$xray_bin" "$out_ns" || return $?
  return 0
}

# --- 3. VLESS Encryption Keypair (mlkem768x25519plus, secrets/vlessenc-xray.kv) ---

agsbx_secrets_valid_vlessenc_pair() {
  local dekey="${1:-}"
  local enkey="${2:-}"
  local re_ml='^mlkem768x25519plus\.[A-Za-z0-9._+/-]+$'

  if [ "$dekey" = 'none' ] && [ "$enkey" = 'none' ]; then
    return 0
  fi
  if [[ "$dekey" =~ $re_ml ]] && [[ "$enkey" =~ $re_ml ]] && [ "$dekey" != "$enkey" ]; then
    return 0
  fi
  return 1
}

agsbx_secrets_generate_vlessenc_pair() {
  local xray_bin="${1:-}"
  local out_ns="${2:-SEC_VLESSENC}"
  local raw parsed dekey='' enkey=''

  agsbx_kv_clear "$out_ns" || return 1
  if [ -z "$xray_bin" ] || [ ! -x "$xray_bin" ] || [ -L "$xray_bin" ]; then
    agsbx_log_err "cannot generate VLESS Encryption keypair: missing executable xray binary"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  raw=$(agsbx_http_run_clean_env "$xray_bin" vlessenc 2>/dev/null) || {
    agsbx_log_err "xray vlessenc failed generating post-quantum keypair"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  }

  # Prefer ML-KEM-768 Post-Quantum block (2nd block in `xray vlessenc`), falling back to last pair if single-block
  parsed=$(printf '%s\n' "$raw" | LC_ALL=C awk '
    BEGIN { in_pq = 0; pq_de = ""; pq_en = ""; last_de = ""; last_en = "" }
    /[Aa]uthentication:/ {
      low = tolower($0)
      if (index(low, "ml-kem") > 0 && index(low, "not post-quantum") == 0) in_pq = 1
      else in_pq = 0
    }
    /"decryption"[ \t]*:[ \t]*"mlkem768x25519plus\./ {
      v = $0
      sub(/^.*"decryption"[ \t]*:[ \t]*"/, "", v)
      sub(/".*$/, "", v)
      last_de = v
      if (in_pq == 1 && pq_de == "") pq_de = v
    }
    /"encryption"[ \t]*:[ \t]*"mlkem768x25519plus\./ {
      v = $0
      sub(/^.*"encryption"[ \t]*:[ \t]*"/, "", v)
      sub(/".*$/, "", v)
      last_en = v
      if (in_pq == 1 && pq_en == "") pq_en = v
    }
    END {
      if (pq_de != "" && pq_en != "") print pq_de "\t" pq_en
      else if (last_de != "" && last_en != "") print last_de "\t" last_en
    }
  ')
  if [ -z "$parsed" ]; then
    agsbx_log_err "unable to parse mlkem768x25519plus pair from xray vlessenc output"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  dekey="${parsed%%	*}"
  enkey="${parsed#*	}"

  if ! agsbx_secrets_valid_vlessenc_pair "$dekey" "$enkey"; then
    agsbx_log_err "parsed VLESS Encryption keypair failed format validation"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_kv_set "$out_ns" 'decryption' "$dekey" || return 1
  agsbx_kv_set "$out_ns" 'encryption' "$enkey" || return 1
  return 0
}

agsbx_secrets_load_vlessenc_kv() {
  local kv_file="${1:-}"
  local out_ns="${2:-SEC_VLESSENC}"
  local dekey enkey

  agsbx_kv_clear "$out_ns" || return 3
  [ -n "$kv_file" ] || return 3
  if [ ! -e "$kv_file" ] && [ ! -L "$kv_file" ]; then
    return 1
  fi
  if ! agsbx_kv_load "$kv_file" "$out_ns" 'vlessenc_keypair' 1; then
    agsbx_log_err "corrupted VLESS Encryption keypair file: ${kv_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  dekey=$(agsbx_kv_get "$out_ns" 'decryption' 2>/dev/null) || dekey=''
  enkey=$(agsbx_kv_get "$out_ns" 'encryption' 2>/dev/null) || enkey=''
  if ! agsbx_secrets_valid_vlessenc_pair "$dekey" "$enkey"; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "invalid or incomplete VLESS Encryption keypair in ${kv_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

agsbx_secrets_prepare_vlessenc_kv() {
  local staged_kv="${1:-}"
  local existing_kv="${2:-}"
  local xray_bin="${3:-}"
  local out_ns="${4:-SEC_VLESSENC}"
  local load_rc=0

  [ -n "$staged_kv" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if [ -n "$existing_kv" ] && { [ -e "$existing_kv" ] || [ -L "$existing_kv" ]; }; then
    agsbx_secrets_load_vlessenc_kv "$existing_kv" "$out_ns" || load_rc=$?
    if [ "$load_rc" -ne 0 ]; then
      return "$load_rc"
    fi
  else
    agsbx_secrets_generate_vlessenc_pair "$xray_bin" "$out_ns" || return $?
  fi

  agsbx_kv_write "$staged_kv" "$out_ns" 'vlessenc_keypair' 1 0600 || return 1
  agsbx_secrets_load_vlessenc_kv "$staged_kv" "$out_ns" || return $?
  return 0
}

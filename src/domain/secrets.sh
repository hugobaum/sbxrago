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
  printf '%s' "$raw" | LC_ALL=C tr '/+' '_-' | LC_ALL=C tr -d '=\r\n'
}

# Decode base64url or standard base64 string to exact raw bytes on stdout
_agsbx_secrets_b64url_decode_raw() {
  local raw="${1:-}"
  local std rem
  std=$(printf '%s' "$raw" | LC_ALL=C tr '_-' '/+' | LC_ALL=C tr -d ' \t\r\n')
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

# --- 4. Hysteria2 Obfs Password (secrets/obfs_pass; supports R3-16) ---

agsbx_secrets_valid_obfs_pass() {
  local val="${1:-}"
  local rc_ctrl=0
  [ -n "$val" ] && [ "${#val}" -le 256 ] || return 1
  agsbx_str_has_ctrl "$val" || rc_ctrl=$?
  if [ "$rc_ctrl" -eq 1 ]; then
    return 0
  fi
  return 1
}

agsbx_secrets_read_obfs_pass() {
  local file="${1:-}"
  local raw='' extra=''
  [ -n "$file" ] && [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 1
  {
    IFS= read -r raw || [ -n "$raw" ] || return 1
    if IFS= read -r extra || [ -n "$extra" ]; then
      return 1
    fi
  } < "$file"
  if agsbx_secrets_valid_obfs_pass "$raw"; then
    printf '%s\n' "$raw"
    return 0
  fi
  return 1
}

# Stage secrets/obfs_pass (explicit > existing valid > fresh CSPRNG); fail closed on corrupt existing file
agsbx_secrets_prepare_obfs_pass() {
  local staged_out="${1:-}"
  local explicit_pass="${2:-}"
  local existing_file="${3:-}"
  local pass=''

  [ -n "$staged_out" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if [ -n "$explicit_pass" ]; then
    if ! agsbx_secrets_valid_obfs_pass "$explicit_pass"; then
      agsbx_log_err "invalid explicit Hysteria2 obfs_pass"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    pass="$explicit_pass"
  elif [ -n "$existing_file" ] && { [ -e "$existing_file" ] || [ -L "$existing_file" ]; }; then
    pass=$(agsbx_secrets_read_obfs_pass "$existing_file") || {
      agsbx_log_err "existing Hysteria2 obfs_pass file is corrupted or unsafe: ${existing_file}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    }
  else
    pass=$(agsbx_secrets_rand_hex 16) || return $?
  fi

  printf '%s\n' "$pass" | agsbx_fs_atomic_write_file "$staged_out" 0600 || return 1
  printf '%s\n' "$pass"
  return 0
}

# --- 5. Shadowsocks-2022 Credentials (secrets/ss2022.kv) ---

agsbx_secrets_valid_ss2022_key() {
  local method="${1:-}"
  local key="${2:-}"
  local expected=0 expected_len=0 actual canonical
  local re_b64='^[A-Za-z0-9+/]+=*$'

  case "$method" in
    2022-blake3-aes-128-gcm)
      expected=16
      expected_len=24
      ;;
    2022-blake3-aes-256-gcm|2022-blake3-chacha20-poly1305)
      expected=32
      expected_len=44
      ;;
    *)
      return 1
      ;;
  esac
  if [ "${#key}" -ne "$expected_len" ] || ! [[ "$key" =~ $re_b64 ]]; then
    return 1
  fi
  actual=$(printf '%s' "$key" | agsbx_dec_b64_raw 2>/dev/null | LC_ALL=C wc -c | LC_ALL=C tr -d ' \t\r\n') || return 1
  if [ "$actual" != "$expected" ]; then
    return 1
  fi
  canonical=$(printf '%s' "$key" | agsbx_dec_b64_raw 2>/dev/null | agsbx_enc_b64_raw 2>/dev/null) || return 1
  if [ "$canonical" = "$key" ]; then
    return 0
  fi
  return 1
}

agsbx_secrets_load_ss2022_kv() {
  local kv_file="${1:-}"
  local out_ns="${2:-SEC_SS2022}"
  local method key

  agsbx_kv_clear "$out_ns" || return 3
  [ -n "$kv_file" ] || return 3
  if [ ! -e "$kv_file" ] && [ ! -L "$kv_file" ]; then
    return 1
  fi
  if ! agsbx_kv_load "$kv_file" "$out_ns" 'ss2022' 1; then
    agsbx_log_err "corrupted Shadowsocks-2022 key file: ${kv_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  method=$(agsbx_kv_get "$out_ns" 'method' 2>/dev/null) || method=''
  key=$(agsbx_kv_get "$out_ns" 'key' 2>/dev/null) || key=''
  if ! agsbx_secrets_valid_ss2022_key "$method" "$key"; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "invalid Shadowsocks-2022 method or key in ${kv_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

agsbx_secrets_generate_ss2022_key() {
  local sb_bin="${1:-}"
  local key=''

  if command -v openssl >/dev/null 2>&1; then
    if key=$(agsbx_http_run_clean_env openssl rand -base64 32 2>/dev/null | LC_ALL=C tr -d '\r\n'); then
      if agsbx_secrets_valid_ss2022_key '2022-blake3-aes-256-gcm' "$key"; then
        printf '%s\n' "$key"
        return 0
      fi
    fi
  fi

  if [ -n "$sb_bin" ] && [ -x "$sb_bin" ] && [ ! -L "$sb_bin" ]; then
    if key=$(agsbx_http_run_clean_env "$sb_bin" generate rand 32 --base64 2>/dev/null | LC_ALL=C tr -d '\r\n'); then
      if agsbx_secrets_valid_ss2022_key '2022-blake3-aes-256-gcm' "$key"; then
        printf '%s\n' "$key"
        return 0
      fi
    fi
  fi

  agsbx_log_err "unable to generate Shadowsocks-2022 32-byte base64 key (missing openssl and sing-box)"
  return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
}

agsbx_secrets_prepare_ss2022_kv() {
  local staged_kv="${1:-}"
  local existing_kv="${2:-}"
  local sb_bin="${3:-}"
  local out_ns="${4:-SEC_SS2022}"
  local load_rc=0 key=''

  [ -n "$staged_kv" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if [ -n "$existing_kv" ] && { [ -e "$existing_kv" ] || [ -L "$existing_kv" ]; }; then
    agsbx_secrets_load_ss2022_kv "$existing_kv" "$out_ns" || load_rc=$?
    if [ "$load_rc" -ne 0 ]; then
      return "$load_rc"
    fi
  else
    agsbx_kv_clear "$out_ns" || return 1
    key=$(agsbx_secrets_generate_ss2022_key "$sb_bin") || return $?
    agsbx_kv_set "$out_ns" 'method' '2022-blake3-aes-256-gcm' || return 1
    agsbx_kv_set "$out_ns" 'key' "$key" || return 1
  fi

  agsbx_kv_write "$staged_kv" "$out_ns" 'ss2022' 1 0600 || return 1
  agsbx_secrets_load_ss2022_kv "$staged_kv" "$out_ns" || return $?
  return 0
}

# --- 6. SOCKS5 Dedicated Credentials (secrets/socks.kv) ---

agsbx_secrets_valid_socks_cred() {
  local user="${1:-}"
  local pass="${2:-}"
  local rc_u=0 rc_p=0
  [ -n "$user" ] && [ "${#user}" -le 255 ] && [ -n "$pass" ] && [ "${#pass}" -le 255 ] || return 1
  agsbx_str_has_ctrl "$user" || rc_u=$?
  agsbx_str_has_ctrl "$pass" || rc_p=$?
  if [ "$rc_u" -eq 1 ] && [ "$rc_p" -eq 1 ]; then
    return 0
  fi
  return 1
}

agsbx_secrets_load_socks_kv() {
  local kv_file="${1:-}"
  local out_ns="${2:-SEC_SOCKS}"
  local user pass

  agsbx_kv_clear "$out_ns" || return 3
  [ -n "$kv_file" ] || return 3
  if [ ! -e "$kv_file" ] && [ ! -L "$kv_file" ]; then
    return 1
  fi
  if ! agsbx_kv_load "$kv_file" "$out_ns" 'socks_cred' 1; then
    agsbx_log_err "corrupted SOCKS5 credentials file: ${kv_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  user=$(agsbx_kv_get "$out_ns" 'username' 2>/dev/null) || user=''
  pass=$(agsbx_kv_get "$out_ns" 'password' 2>/dev/null) || pass=''
  if ! agsbx_secrets_valid_socks_cred "$user" "$pass"; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "invalid SOCKS5 credentials in ${kv_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

agsbx_secrets_prepare_socks_kv() {
  local staged_kv="${1:-}"
  local existing_kv="${2:-}"
  local out_ns="${3:-SEC_SOCKS}"
  local load_rc=0 u_hex p_hex

  [ -n "$staged_kv" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if [ -n "$existing_kv" ] && { [ -e "$existing_kv" ] || [ -L "$existing_kv" ]; }; then
    agsbx_secrets_load_socks_kv "$existing_kv" "$out_ns" || load_rc=$?
    if [ "$load_rc" -ne 0 ]; then
      return "$load_rc"
    fi
  else
    agsbx_kv_clear "$out_ns" || return 1
    u_hex=$(agsbx_secrets_rand_hex 8) || return $?
    p_hex=$(agsbx_secrets_rand_hex 32) || return $?
    agsbx_kv_set "$out_ns" 'username' "agsbx-${u_hex}" || return 1
    agsbx_kv_set "$out_ns" 'password' "$p_hex" || return 1
  fi

  agsbx_kv_write "$staged_kv" "$out_ns" 'socks_cred' 1 0600 || return 1
  agsbx_secrets_load_socks_kv "$staged_kv" "$out_ns" || return $?
  return 0
}

# --- 7. Randomized Transport Paths (state/transport-paths.kv) ---

agsbx_secrets_valid_transport_path() {
  local val="${1:-}"
  local re='^/[0-9a-f]{32}$'
  if [[ "$val" =~ $re ]]; then
    return 0
  fi
  return 1
}

agsbx_secrets_load_transport_paths() {
  local kv_file="${1:-}"
  local out_ns="${2:-SEC_TPATHS}"
  local prof pval

  agsbx_kv_clear "$out_ns" || return 3
  [ -n "$kv_file" ] || return 3
  if [ ! -e "$kv_file" ] && [ ! -L "$kv_file" ]; then
    return 1
  fi
  if ! agsbx_kv_load "$kv_file" "$out_ns" 'transport_paths' 1; then
    agsbx_log_err "corrupted transport-paths file: ${kv_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  for prof in xh vx vw vm xvd xva; do
    if agsbx_kv_has "$out_ns" "path.${prof}"; then
      pval=$(agsbx_kv_get "$out_ns" "path.${prof}" 2>/dev/null) || pval=''
      if ! agsbx_secrets_valid_transport_path "$pval"; then
        agsbx_kv_clear "$out_ns"
        agsbx_log_err "invalid transport path for ${prof} in ${kv_file}"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
    fi
  done
  return 0
}

agsbx_secrets_prepare_transport_paths() {
  local IFS=$' \t\n'
  local staged_kv="${1:-}"
  local existing_kv="${2:-}"
  local selected_protos="${3:-}"
  local out_ns="${4:-SEC_TPATHS}"
  local load_rc=0 p prof hval

  [ -n "$staged_kv" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  agsbx_kv_clear "$out_ns" || return 1

  if [ -n "$existing_kv" ] && { [ -e "$existing_kv" ] || [ -L "$existing_kv" ]; }; then
    agsbx_secrets_load_transport_paths "$existing_kv" "$out_ns" || load_rc=$?
    if [ "$load_rc" -ne 0 ]; then
      return "$load_rc"
    fi
  fi

  for p in $selected_protos; do
    prof=''
    case "$p" in
      xhpt)     prof='xh' ;;
      vxpt)     prof='vx' ;;
      vwpt)     prof='vw' ;;
      vmpt)     prof='vm' ;;
      xvcdnpt)  prof='xvd' ;;
      xvargopt) prof='xva' ;;
      *)        continue ;;
    esac
    if ! agsbx_kv_has "$out_ns" "path.${prof}"; then
      hval=$(agsbx_secrets_rand_hex 16) || return $?
      agsbx_kv_set "$out_ns" "path.${prof}" "/${hval}" || return 1
    fi
  done

  agsbx_kv_write "$staged_kv" "$out_ns" 'transport_paths' 1 0600 || return 1
  agsbx_secrets_load_transport_paths "$staged_kv" "$out_ns" || return $?
  return 0
}

# --- 8. Xray Per-Protocol Extra & FinalMask Profile State (secrets/xray-profiles/<proto>.kv) ---

agsbx_secrets_load_xray_profile_kv() {
  local kv_file="${1:-}"
  local expected_proto="${2:-}"
  local out_ns="${3:-SEC_XRPROF}"
  local stored_proto cmode hextra hfm ex_uri fm_uri

  agsbx_kv_clear "$out_ns" || return 3
  [ -n "$kv_file" ] && [ -n "$expected_proto" ] || return 3
  if [ ! -e "$kv_file" ] && [ ! -L "$kv_file" ]; then
    return 1
  fi
  if ! agsbx_kv_load "$kv_file" "$out_ns" 'xray_profile' 1; then
    agsbx_log_err "corrupted Xray profile file: ${kv_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  stored_proto=$(agsbx_kv_get "$out_ns" 'proto' 2>/dev/null) || stored_proto=''
  cmode=$(agsbx_kv_get "$out_ns" 'client_mode' 2>/dev/null) || cmode=''
  hextra=$(agsbx_kv_get "$out_ns" 'has_extra' 2>/dev/null) || hextra=''
  hfm=$(agsbx_kv_get "$out_ns" 'has_fm' 2>/dev/null) || hfm=''
  ex_uri=$(agsbx_kv_get "$out_ns" 'client_extra_uri' 2>/dev/null) || ex_uri=''
  fm_uri=$(agsbx_kv_get "$out_ns" 'client_fm_uri' 2>/dev/null) || fm_uri=''

  if [ "$stored_proto" != "$expected_proto" ]; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "Xray profile proto mismatch in ${kv_file} (expected ${expected_proto}, got ${stored_proto})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  case "$cmode" in
    auto|packet-up|stream-up|stream-one) ;;
    *) agsbx_kv_clear "$out_ns"; return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}" ;;
  esac
  case "$hextra" in yes|no) ;; *) agsbx_kv_clear "$out_ns"; return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}" ;; esac
  case "$hfm" in yes|no) ;; *) agsbx_kv_clear "$out_ns"; return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}" ;; esac
  if [ "${#ex_uri}" -gt 65536 ] || [ "${#fm_uri}" -gt 65536 ]; then
    agsbx_kv_clear "$out_ns"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# Prepare staged secrets/xray-profiles/<proto>.kv from SPEC + options + transport path
# Args: $1=proto_id, $2=staged_kv, $3=existing_kv(opt), $4=transport_path(opt), $5=hop_range(opt), $6=out_ns(opt)
agsbx_secrets_prepare_xray_profile_kv() {
  local proto_id="${1:-}"
  local staged_kv="${2:-}"
  local existing_kv="${3:-}"
  local tpath="${4:-}"
  local hop_range="${5:-}"
  local out_ns="${6:-SEC_XRPROF}"
  local prefix has_extra='no' client_mode='auto' norm_fm='none'
  local fm_pass='' fm_hdr='' prev_pass='' prev_hdr=''
  local srv_fm='' cli_fm='' srv_extra='' cli_extra='' ex_uri='' fm_uri='' has_fm='no'

  [ -n "$proto_id" ] && [ -n "$staged_kv" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  prefix=$(agsbx_proto_field "$proto_id" xray_prefix) || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  [ -n "$prefix" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"

  case "$prefix" in
    xh|vx|xvd|xva)
      has_extra=$(agsbx_kv_get SPEC "xray.extra.${prefix}" 2>/dev/null) || has_extra='no'
      client_mode=$(agsbx_kv_get SPEC "xray.mode.${prefix}" 2>/dev/null) || client_mode='auto'
      ;;
    *)
      has_extra='no'
      client_mode='auto'
      ;;
  esac
  norm_fm=$(agsbx_kv_get SPEC "xray.fm.${prefix}" 2>/dev/null) || norm_fm='none'

  if [ -n "$existing_kv" ] && [ -f "$existing_kv" ] && [ ! -L "$existing_kv" ]; then
    if agsbx_secrets_load_xray_profile_kv "$existing_kv" "$proto_id" SEC_XRPROF_PREV 2>/dev/null; then
      prev_pass=$(agsbx_kv_get SEC_XRPROF_PREV 'fm_password' 2>/dev/null) || prev_pass=''
      prev_hdr=$(agsbx_kv_get SEC_XRPROF_PREV 'fm_header' 2>/dev/null) || prev_hdr=''
    fi
  fi

  if [ "$norm_fm" != 'none' ]; then
    if agsbx_xhttp_mask_selected "$norm_fm" 'sudoku' \
      || agsbx_xhttp_mask_selected "$norm_fm" 'salamander' \
      || agsbx_xhttp_mask_selected "$norm_fm" 'mkcp-aes128gcm'; then
      fm_pass=$(agsbx_xhttp_opt_value "$prefix" 'fmpass' '')
      if [ -z "$fm_pass" ]; then
        if [ -n "$prev_pass" ]; then
          fm_pass="$prev_pass"
        else
          fm_pass=$(agsbx_secrets_rand_hex 32) || return $?
        fi
      fi
    fi
    if agsbx_xhttp_mask_selected "$norm_fm" 'header-custom'; then
      fm_hdr=$(agsbx_xhttp_opt_value "$prefix" 'fmheader' '')
      if [ -z "$fm_hdr" ]; then
        if [ -n "$prev_hdr" ]; then
          fm_hdr="$prev_hdr"
        else
          fm_hdr=$(agsbx_secrets_rand_hex 16) || return $?
        fi
      fi
    fi
  fi

  srv_fm=$(agsbx_xhttp_render_fm_json server "$prefix" "$norm_fm" "$fm_pass" "$fm_hdr" "$hop_range") || return 3
  cli_fm=$(agsbx_xhttp_render_fm_json client "$prefix" "$norm_fm" "$fm_pass" "$fm_hdr" "$hop_range") || return 3
  if [ -n "$cli_fm" ]; then
    has_fm='yes'
    fm_uri=$(agsbx_enc_uri_component "$cli_fm") || return 1
    [ "${#fm_uri}" -le 65536 ] || return 3
  fi

  if [ "$has_extra" = 'yes' ]; then
    srv_extra=$(agsbx_xhttp_render_extra_json server "$prefix" "$tpath" '') || return 3
    cli_extra=$(agsbx_xhttp_render_extra_json client "$prefix" "$tpath" "$cli_fm") || return 3
    ex_uri=$(agsbx_enc_uri_component "$cli_extra") || return 1
    [ "${#ex_uri}" -le 65536 ] || return 3
  fi

  agsbx_kv_clear "$out_ns" || return 1
  agsbx_kv_set "$out_ns" 'proto' "$proto_id" || return 1
  agsbx_kv_set "$out_ns" 'prefix' "$prefix" || return 1
  agsbx_kv_set "$out_ns" 'client_mode' "$client_mode" || return 1
  agsbx_kv_set "$out_ns" 'has_extra' "$has_extra" || return 1
  agsbx_kv_set "$out_ns" 'has_fm' "$has_fm" || return 1
  agsbx_kv_set "$out_ns" 'fm_masks' "$norm_fm" || return 1
  agsbx_kv_set "$out_ns" 'fm_password' "$fm_pass" || return 1
  agsbx_kv_set "$out_ns" 'fm_header' "$fm_hdr" || return 1
  agsbx_kv_set_b64 "$out_ns" 'server_extra_json_b64' "$srv_extra" || return 1
  agsbx_kv_set_b64 "$out_ns" 'server_fm_json_b64' "$srv_fm" || return 1
  agsbx_kv_set "$out_ns" 'client_extra_uri' "$ex_uri" || return 1
  agsbx_kv_set "$out_ns" 'client_fm_uri' "$fm_uri" || return 1

  agsbx_kv_write "$staged_kv" "$out_ns" 'xray_profile' 1 0600 || return 1
  agsbx_secrets_load_xray_profile_kv "$staged_kv" "$proto_id" "$out_ns" || return $?
  return 0
}

# --- 9. Shared TLS Immutable Certificate Generation Helper (S3.1 selfsigned; S3.2 extends ACME/external) ---

# Compute lowercase 64-char SHA-256 fingerprint of a PEM certificate (compatible with pinSHA256)
agsbx_secrets_cert_sha256() {
  local cert_pem="${1:-}"
  local raw fp
  local re_sha='^[0-9a-f]{64}$'

  [ -n "$cert_pem" ] && [ -f "$cert_pem" ] && [ ! -L "$cert_pem" ] && [ -r "$cert_pem" ] || return 1
  command -v openssl >/dev/null 2>&1 || return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  raw=$(agsbx_http_run_clean_env openssl x509 -in "$cert_pem" -noout -fingerprint -sha256 2>/dev/null) || return 1
  fp=$(printf '%s' "${raw#*=}" | LC_ALL=C tr -d ':\r\n ' | LC_ALL=C tr 'A-Z' 'a-z')
  if [[ "$fp" =~ $re_sha ]]; then
    printf '%s\n' "$fp"
    return 0
  fi
  return 1
}

# Verify cert.pem + private.key non-symlink regular files, passphrase-free key, and matching public key DER SHA-256
agsbx_secrets_cert_verify_keypair() {
  local cert_pem="${1:-}"
  local key_pem="${2:-}"
  local c_size k_size c_pub k_pub tmp_cpub tmp_kpub rc=0
  local re_pos='^[1-9][0-9]*$'

  [ -n "$cert_pem" ] && [ -f "$cert_pem" ] && [ ! -L "$cert_pem" ] && [ -r "$cert_pem" ] || return 3
  [ -n "$key_pem" ] && [ -f "$key_pem" ] && [ ! -L "$key_pem" ] && [ -r "$key_pem" ] || return 3
  command -v openssl >/dev/null 2>&1 || return "${AGSBX_EXIT_PLATFORM_ERR:-6}"

  c_size=$(LC_ALL=C wc -c < "$cert_pem" 2>/dev/null | LC_ALL=C tr -d ' \t\r\n') || return 3
  k_size=$(LC_ALL=C wc -c < "$key_pem" 2>/dev/null | LC_ALL=C tr -d ' \t\r\n') || return 3
  [[ "$c_size" =~ $re_pos ]] && [ "$c_size" -le 262144 ] || return 3
  [[ "$k_size" =~ $re_pos ]] && [ "$k_size" -le 262144 ] || return 3

  tmp_cpub=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cert-cpub.XXXXXX") || return 1
  tmp_kpub=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cert-kpub.XXXXXX") || { rm -f -- "$tmp_cpub"; return 1; }
  local tmp_cpem
  tmp_cpem=$(mktemp "${TMPDIR:-/tmp}/.agsbx-cert-cpem.XXXXXX") || { rm -f -- "$tmp_cpub" "$tmp_kpub"; return 1; }
  chmod 0600 -- "$tmp_cpub" "$tmp_kpub" "$tmp_cpem" || { rm -f -- "$tmp_cpub" "$tmp_kpub" "$tmp_cpem"; return 1; }

  # Extract DER public keys without hiding openssl failures behind a pipeline
  if ! agsbx_http_run_clean_env openssl x509 -in "$cert_pem" -pubkey -noout > "$tmp_cpem" 2>/dev/null \
    || ! agsbx_http_run_clean_env openssl pkey -pubin -in "$tmp_cpem" -outform DER -out "$tmp_cpub" >/dev/null 2>&1 \
    || [ ! -s "$tmp_cpub" ]; then
    rc=3
  elif ! agsbx_http_run_clean_env openssl pkey -in "$key_pem" -passin pass: -pubout -outform DER -out "$tmp_kpub" >/dev/null 2>&1 \
    || [ ! -s "$tmp_kpub" ]; then
    rc=3
  else
    c_pub=$(agsbx_fs_sha256_file "$tmp_cpub") || rc=3
    k_pub=$(agsbx_fs_sha256_file "$tmp_kpub") || rc=3
    if [ "$rc" -eq 0 ] && { [ -z "$c_pub" ] || [ "$c_pub" != "$k_pub" ]; }; then
      rc=3
    fi
  fi

  rm -f -- "$tmp_cpub" "$tmp_cpem" "$tmp_kpub"
  return "$rc"
}

# Returns 0 if certificate mode represents a publicly trusted CA certificate
agsbx_secrets_cert_is_trusted() {
  case "${1:-}" in
    ca|acme|acme-http|acme-alpn|acme-dns|acme-ip|external|caddy) return 0 ;;
    *) return 1 ;;
  esac
}

# Load and verify active immutable TLS certificate generation from active.kv.
# Args: $1=certs_dir, $2=out_ns(opt), $3=active_kv_override(opt, for Stage 2 staged active.kv)
# Returns: 0=valid, 1=absent, 3=corrupt/unpaired/tampered, 6=missing openssl
agsbx_secrets_load_active_cert() {
  local certs_dir="${1:-${AGSBX_DIR_CERTS:-}}"
  local out_ns="${2:-SEC_CERT}"
  local active_kv="${3:-}"
  local gen mode sni cert_path key_path stored_sha actual_sha rc=0
  local expected_dir
  local re_gen='^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}$'
  local re_sha='^[0-9a-f]{64}$'

  agsbx_kv_clear "$out_ns" || return 3
  [ -n "$certs_dir" ] || return 3
  while [ "${#certs_dir}" -gt 1 ] && [ "${certs_dir%/}" != "$certs_dir" ]; do
    certs_dir="${certs_dir%/}"
  done
  [ -n "$active_kv" ] || active_kv="${certs_dir}/active.kv"
  if [ ! -e "$active_kv" ] && [ ! -L "$active_kv" ]; then
    return 1
  fi
  if declare -F agsbx_cert_load_active >/dev/null 2>&1; then
    agsbx_cert_load_active "$certs_dir" "$out_ns" "$active_kv"
    return $?
  fi
  if ! agsbx_kv_load "$active_kv" "$out_ns" 'cert_active' 1; then
    agsbx_log_err "corrupted TLS active certificate pointer: ${active_kv}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  gen=$(agsbx_kv_get "$out_ns" 'generation' 2>/dev/null) || gen=''
  mode=$(agsbx_kv_get "$out_ns" 'mode' 2>/dev/null) || mode=''
  sni=$(agsbx_kv_get "$out_ns" 'sni' 2>/dev/null) || sni=''
  cert_path=$(agsbx_kv_get "$out_ns" 'cert_path' 2>/dev/null) || cert_path=''
  key_path=$(agsbx_kv_get "$out_ns" 'key_path' 2>/dev/null) || key_path=''
  stored_sha=$(agsbx_kv_get "$out_ns" 'sha256' 2>/dev/null) || stored_sha=''

  expected_dir="${certs_dir}/releases/${gen}"
  if ! [[ "$gen" =~ $re_gen ]] || [ -z "$mode" ] || [ -z "$sni" ] \
    || ! [[ "$stored_sha" =~ $re_sha ]] \
    || [ "$cert_path" != "${expected_dir}/cert.pem" ] \
    || [ "$key_path" != "${expected_dir}/private.key" ]; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "invalid immutable generation fields in ${active_kv}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_secrets_cert_verify_keypair "$cert_path" "$key_path" || rc=$?
  if [ "$rc" -ne 0 ]; then
    agsbx_kv_clear "$out_ns"
    return "$rc"
  fi
  actual_sha=$(agsbx_secrets_cert_sha256 "$cert_path") || rc=$?
  if [ "$rc" -ne 0 ] || [ "$actual_sha" != "$stored_sha" ]; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "TLS certificate SHA-256 fingerprint mismatch in generation ${gen}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# Prepare immutable self-signed TLS generation under <certs_dir>/releases/<gen_id>/ (0600, zero symlinks).
# Reuses existing verified active generation when present; fails closed on corrupted existing active.kv.
# Writes candidate active.kv to <staged_active_kv> so live active.kv switches only in Stage 4.
# Sets out_ns keys: generation, mode, source, sni, cert_path, key_path, sha256, created_gen (yes|no)
agsbx_secrets_prepare_selfsigned_cert() {
  local staged_active_kv="${1:-}"
  local certs_dir="${2:-${AGSBX_DIR_CERTS:-}}"
  local out_ns="${3:-SEC_CERT}"
  local load_rc=0 gen_id gen_dir rand_hex sni_hex sni_id cert_p key_p meta_p sha256_fp ts base_dir

  [ -n "$staged_active_kv" ] && [ -n "$certs_dir" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  while [ "${#certs_dir}" -gt 1 ] && [ "${certs_dir%/}" != "$certs_dir" ]; do
    certs_dir="${certs_dir%/}"
  done

  if [ -e "${certs_dir}/active.kv" ] || [ -L "${certs_dir}/active.kv" ]; then
    agsbx_secrets_load_active_cert "$certs_dir" "$out_ns" || load_rc=$?
    if [ "$load_rc" -ne 0 ]; then
      return "$load_rc"
    fi
    agsbx_kv_write "$staged_active_kv" "$out_ns" 'cert_active' 1 0600 || return 1
    agsbx_kv_set "$out_ns" 'created_gen' 'no' || return 1
    return 0
  fi

  command -v openssl >/dev/null 2>&1 || {
    agsbx_log_err "missing required TLS tool: openssl (D-3)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  }

  base_dir="$certs_dir"
  if [ -n "${AGSBX_ROOT:-}" ] && { [ "$certs_dir" = "$AGSBX_ROOT" ] || agsbx_fs_is_strict_subpath "$AGSBX_ROOT" "$certs_dir"; }; then
    base_dir="$AGSBX_ROOT"
  fi
  agsbx_fs_ensure_dir "${certs_dir}" 0700 "$base_dir" || return 1
  agsbx_fs_ensure_dir "${certs_dir}/releases" 0700 "$base_dir" || return 1

  ts=$(LC_ALL=C date -u '+%Y%m%dT%H%M%SZ') || return 1
  rand_hex=$(agsbx_secrets_rand_hex 4) || return $?
  gen_id="${ts}-${rand_hex}"
  gen_dir="${certs_dir}/releases/${gen_id}"
  agsbx_fs_ensure_dir "$gen_dir" 0700 "$base_dir" || return 1

  sni_hex=$(agsbx_secrets_rand_hex 8) || return $?
  sni_id="${sni_hex}.invalid"
  cert_p="${gen_dir}/cert.pem"
  key_p="${gen_dir}/private.key"
  meta_p="${gen_dir}/meta.kv"

  if ! agsbx_http_run_clean_env openssl ecparam -genkey -name secp384r1 -out "$key_p" >/dev/null 2>&1 \
    || ! chmod 0600 -- "$key_p" \
    || ! agsbx_http_run_clean_env openssl req -new -x509 -days 3650 -key "$key_p" -out "$cert_p" \
         -subj "/CN=${sni_id}" -addext "subjectAltName=DNS:${sni_id}" >/dev/null 2>&1 \
    || ! chmod 0600 -- "$cert_p"; then
    rm -f -- "$cert_p" "$key_p" "$meta_p" 2>/dev/null || true
    rmdir -- "$gen_dir" 2>/dev/null || true
    agsbx_log_err "openssl failed generating self-signed TLS certificate generation ${gen_id}"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  if ! agsbx_secrets_cert_verify_keypair "$cert_p" "$key_p"; then
    rm -f -- "$cert_p" "$key_p" "$meta_p" 2>/dev/null || true
    rmdir -- "$gen_dir" 2>/dev/null || true
    agsbx_log_err "generated self-signed TLS keypair failed verification"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  sha256_fp=$(agsbx_secrets_cert_sha256 "$cert_p") || {
    rm -f -- "$cert_p" "$key_p" "$meta_p" 2>/dev/null || true
    rmdir -- "$gen_dir" 2>/dev/null || true
    return 3
  }

  agsbx_kv_clear "$out_ns" || return 1
  agsbx_kv_set "$out_ns" 'generation' "$gen_id" || return 1
  agsbx_kv_set "$out_ns" 'mode' 'selfsigned' || return 1
  agsbx_kv_set "$out_ns" 'source' 'selfsigned' || return 1
  agsbx_kv_set "$out_ns" 'sni' "$sni_id" || return 1
  agsbx_kv_set "$out_ns" 'cert_path' "$cert_p" || return 1
  agsbx_kv_set "$out_ns" 'key_path' "$key_p" || return 1
  agsbx_kv_set "$out_ns" 'sha256' "$sha256_fp" || return 1

  agsbx_kv_write "$meta_p" "$out_ns" 'cert_generation' 1 0600 || return 1
  agsbx_kv_write "$staged_active_kv" "$out_ns" 'cert_active' 1 0600 || return 1
  agsbx_kv_set "$out_ns" 'created_gen' 'yes' || return 1
  return 0
}

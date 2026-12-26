# Airgosbx dev2 — L4A HTTPS Subscription Domain Logic & Four-Step State Machine (P5/S5.1)
# Implements §4.4, §5.4 & Audit Rules #04, #05, #46, R3-01, R3-05, R3-06:
# - Modes: plain-v1 (compatible plaintext) and aes-v1 (OpenSSL EVP_BytesToKey MD5 + AES-128-CBC + IV16).
# - Empty password generates 256-bit CSPRNG hex (64 chars); rejects weak RNG.
# - FIPS / unsupported cipher capability & missing BusyBox httpd applet fail closed (exit 6) pre-cutover.
# - Strict physical isolation between $HOME/websbx/ and $AGSBX_ROOT/secrets/ with zero symlinks.
# - Four-Step State Machine:
#   Step 1: Private candidate staging & isolated auth/boot-helper verification (old sub stays online).
#   Step 2: Write 7-field sub/pending.kv, close all public entries (incl. direct static files),
#           atomically swap candidate artifacts, and re-verify generation & digests.
#   Step 3: Restricted loopback acceptance -> sole commit (agsbx_tx_commit) -> post-commit finalize
#           (open public entry, start sub_httpd, remove pending.kv, prune stale plaintext).
#   Step 4: Pre-commit rollback keeps sub closed if auth consistency unprovable (independent proxies
#           still recover); post-commit failure retries ONLY finalize (never resurrects old password).
# - Clean S5.2 handoff interfaces: optional clmi_src parameter, agsbx_sub_is_pending guard, and
#   agsbx_sub_republish_committed / agsbx_sub_refresh_after_argo_sync (never fabricates empty payloads).

[ -n "${_AGSBX_MOD_DOMAIN_SUBSCRIPTION_LOADED:-}" ] && return 0
_AGSBX_MOD_DOMAIN_SUBSCRIPTION_LOADED=1

AGSBX_SUB_CIPHER_AES_V1_SUITE='aes-128-cbc-evp-md5-iv16'
AGSBX_SUB_CIPHER_PLAIN_V1_SUITE='plain-v1'

# --- 1. Validators, CSPRNG & Pending Helpers ---

agsbx_sub_valid_token() {
  local tok="${1:-}"
  local re='^[A-Za-z0-9_-]{16,128}$'
  [[ "$tok" =~ $re ]]
}

agsbx_sub_valid_password() {
  local pass="${1:-}"
  local re='^[A-Za-z0-9._~-]{16,128}$'
  [[ "$pass" =~ $re ]]
}

agsbx_sub_valid_generation() {
  local gen="${1:-}"
  local re='^[A-Za-z0-9_.-]{8,128}$'
  [[ "$gen" =~ $re ]]
}

_agsbx_sub_sha256_str_into() {
  local _ss_val="${1:-}"
  local _ss_raw='' _ss_out=''
  local _ss_re='^[0-9a-f]{64}$'
  if command -v sha256sum >/dev/null 2>&1; then
    _ss_raw=$(printf '%s' "$_ss_val" | sha256sum 2>/dev/null) || return 1
  elif command -v shasum >/dev/null 2>&1; then
    _ss_raw=$(printf '%s' "$_ss_val" | shasum -a 256 2>/dev/null) || return 1
  else
    return 1
  fi
  _agsbx_to_lower_into "${_ss_raw%%[[:space:]]*}" _ss_out
  [[ "$_ss_out" =~ $_ss_re ]] || return 1
  printf -v "$2" '%s' "$_ss_out"
  return 0
}

agsbx_sub_sha256_str() {
  local _ss_res=''
  _agsbx_sub_sha256_str_into "${1:-}" _ss_res || return 1
  printf '%s\n' "$_ss_res"
}

# Generate 256-bit (64 lowercase hex chars) CSPRNG password (never weak $RANDOM)
agsbx_sub_generate_password() {
  local pass=''
  pass=$(agsbx_secrets_rand_hex 32) || return $?
  if [ "${#pass}" -ne 64 ] || ! agsbx_sub_valid_password "$pass"; then
    agsbx_log_err "CSPRNG failed generating 256-bit subscription password"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  printf '%s\n' "$pass"
}

# Generate 128-bit (32 lowercase hex chars) CSPRNG token distinct from optional password
agsbx_sub_generate_token() {
  local avoid="${1:-}"
  local tok='' tries=0
  while [ "$tries" -lt 4 ]; do
    tries=$(( tries + 1 ))
    tok=$(agsbx_secrets_rand_hex 16) || return $?
    if agsbx_sub_valid_token "$tok" && [ "$tok" != "$avoid" ]; then
      printf '%s\n' "$tok"
      return 0
    fi
  done
  agsbx_log_err "CSPRNG failed generating distinct subscription token"
  return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
}

agsbx_sub_generate_generation_id() {
  local ts='' rnd=''
  ts=$(LC_ALL=C date -u '+%Y%m%dT%H%M%SZ' 2>/dev/null) || return 1
  rnd=$(agsbx_secrets_rand_hex 4) || return $?
  printf '%s-%s\n' "$ts" "$rnd"
}

# Returns 0 if sub/pending.kv exists (or is a symlink); 1 if absent (S5.2 & R3-06 guard)
agsbx_sub_is_pending() {
  local sub_dir="${1:-${AGSBX_DIR_SUB:-}}"
  [ -n "$sub_dir" ] || return 1
  if [ -e "${sub_dir}/pending.kv" ] || [ -L "${sub_dir}/pending.kv" ]; then
    return 0
  fi
  return 1
}

_agsbx_sub_read_secret_pass_file_into() {
  local pass_file="${1:-}"
  local out_var="${2:-}"
  local skip_stat="${3:-no}"
  local val='' extra='' st='' uid='' perm=''
  local re_uid='^[0-9]+$' re_perm='^[0-7]{3,4}$'
  agsbx_fs_is_safe_abs_path "$pass_file" || return 1
  [ -f "$pass_file" ] && [ ! -L "$pass_file" ] && [ ! -d "$pass_file" ] || return 1
  if [ "$skip_stat" != 'yes' ]; then
    _agsbx_fs_stat_uid_mode_into "$pass_file" st || return 1
    uid="${st%% *}"
    perm="${st##* }"
    [[ "$uid" =~ $re_uid ]] && [[ "$perm" =~ $re_perm ]] || return 1
    [ "$uid" = '0' ] && [ $(( 8#$perm & 077 )) -eq 0 ] || return 1
  fi
  local nul_rc=0
  agsbx_file_has_nul "$pass_file" || nul_rc=$?
  [ "$nul_rc" -eq 1 ] || return 1
  {
    IFS= read -r val || [ -n "$val" ] || return 1
    if IFS= read -r extra || [ -n "$extra" ]; then return 1; fi
  } < "$pass_file"
  val="${val%$'\r'}"
  agsbx_sub_valid_password "$val" || return 1
  printf -v "$out_var" '%s' "$val"
  return 0
}

_agsbx_sub_read_secret_pass_file() {
  local _rp_val=''
  _agsbx_sub_read_secret_pass_file_into "${1:-}" _rp_val 'no' || return 1
  printf '%s' "$_rp_val"
}

# --- 2. Platform Capability Probes & AES-V1 Encryption (Pre-Cutover Exit 6 Gates) ---

# Locate BusyBox binary supporting the `httpd` applet; fails closed with exit 6 (D-3).
agsbx_sub_find_httpd_binary() {
  local cand='' out=''
  if ! agsbx_proc_timeout_probe; then
    agsbx_log_err "subscription loopback verification requires a working timeout command"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  if [ -n "${AGSBX_SUB_HTTPD_BIN:-}" ]; then
    cand="$AGSBX_SUB_HTTPD_BIN"
    if [ ! -x "$cand" ] || [ -d "$cand" ]; then
      agsbx_log_err "configured AGSBX_SUB_HTTPD_BIN is missing or not executable: ${cand}"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    fi
  else
    cand=$(command -v busybox 2>/dev/null) || cand=''
    if [ -z "$cand" ] || [ ! -x "$cand" ] || [ -d "$cand" ]; then
      agsbx_log_err "missing required tool: busybox with httpd applet (D-3: install busybox manually)"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    fi
  fi

  _agsbx_sub_assets_safe_path "$cand" || return 6
  out=$(agsbx_http_run_clean_env "$cand" httpd --help 2>&1) || true
  case "$out" in
    *'applet not found'*|*'not found'*|'')
      agsbx_log_err "busybox binary (${cand}) does not include the httpd applet (exit 6)"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      ;;
    *httpd*) ;;
    *) return "${AGSBX_EXIT_PLATFORM_ERR:-6}" ;;
  esac
  printf '%s\n' "$cand"
  return 0
}

# Probe OpenSSL AES-128-CBC + EVP_BytesToKey(MD5, nosalt) capability.
# Fails closed with exit 6 on FIPS-restricted OpenSSL or missing openssl (never downgrades!).
agsbx_sub_check_aes_v1_capable() {
  local tmp_dir='' pass_f='' in_f='' ct_f='' dec_f=''
  if ! command -v openssl >/dev/null 2>&1; then
    agsbx_log_err "missing required tool: openssl (needed for aes-v1 subscription encryption; D-3)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-sub-fips.XXXXXX") || return 1
  chmod 0700 -- "$tmp_dir" || { rm -rf -- "$tmp_dir"; return 1; }
  pass_f="${tmp_dir}/pass"
  in_f="${tmp_dir}/in"
  ct_f="${tmp_dir}/ct"
  dec_f="${tmp_dir}/dec"

  if ! ( umask 077 && printf 'fips-capability-probe-0123456789' > "$pass_f" && printf 'airgosbx-aes-v1-probe\n' > "$in_f" ); then
    rm -rf -- "$tmp_dir"
    return 1
  fi

  if ! agsbx_http_run_clean_env openssl enc -aes-128-cbc -nosalt -md md5 \
      -iv '00112233445566778899aabbccddeeff' -pass "file:${pass_f}" \
      -in "$in_f" -out "$ct_f" >/dev/null 2>&1 \
    || ! agsbx_http_run_clean_env openssl enc -d -aes-128-cbc -nosalt -md md5 \
      -iv '00112233445566778899aabbccddeeff' -pass "file:${pass_f}" \
      -in "$ct_f" -out "$dec_f" >/dev/null 2>&1 \
    || ! cmp -s -- "$in_f" "$dec_f"; then
    rm -rf -- "$tmp_dir"
    agsbx_log_err "OpenSSL cannot execute aes-v1 (AES-128-CBC + EVP_BytesToKey MD5, likely FIPS mode); refusing downgrade (exit 6)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  rm -rf -- "$tmp_dir"
  return 0
}

# Encrypt plaintext file to single-line Base64(IV16 || AES-128-CBC-CT) with mandatory round-trip check.
# Args: $1=src_plain, $2=dest_cipher, $3=pass_file(0600)
agsbx_sub_encrypt_aes_v1() {
  local src_plain="${1:-}"
  local dest_cipher="${2:-}"
  local pass_file="${3:-}"
  local tmp_dir='' iv_raw='' ct_raw='' rt_raw='' rt_iv='' rt_ct='' rt_plain=''
  local iv_hex='' rt_iv_hex='' iv_sz=''
  local re_iv='^[0-9a-f]{32}$'

  if [ ! -f "$src_plain" ] || [ -L "$src_plain" ] || [ ! -s "$src_plain" ] || [ ! -r "$src_plain" ]; then
    agsbx_log_err "aes-v1 encrypt source missing or empty"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ ! -f "$pass_file" ] || [ -L "$pass_file" ] || [ ! -r "$pass_file" ]; then
    agsbx_log_err "aes-v1 password file missing or unsafe"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  agsbx_fs_is_safe_abs_path "$dest_cipher" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  command -v openssl >/dev/null 2>&1 || return "${AGSBX_EXIT_PLATFORM_ERR:-6}"

  tmp_dir=$(mktemp -d "${AGSBX_TX_STAGING_DIR:-${TMPDIR:-/tmp}}/.agsbx-sub-enc.XXXXXX") || return 1
  chmod 0700 -- "$tmp_dir" || { rm -rf -- "$tmp_dir"; return 1; }
  iv_raw="${tmp_dir}/iv.bin"
  ct_raw="${tmp_dir}/ct.bin"
  rt_raw="${tmp_dir}/rt.bin"
  rt_iv="${tmp_dir}/rt.iv"
  rt_ct="${tmp_dir}/rt.ct"
  rt_plain="${tmp_dir}/rt.plain"

  if ! agsbx_http_run_clean_env openssl rand -out "$iv_raw" 16 >/dev/null 2>&1; then
    rm -rf -- "$tmp_dir"
    agsbx_log_err "OpenSSL CSPRNG failed generating 16-byte IV for aes-v1"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  iv_sz=$(wc -c < "$iv_raw" 2>/dev/null) || iv_sz='0'
  iv_sz="${iv_sz//[[:space:]]/}"
  iv_hex=$(od -An -tx1 "$iv_raw" 2>/dev/null) || iv_hex=''
  iv_hex="${iv_hex//[[:space:]]/}"
  _agsbx_to_lower_into "$iv_hex" iv_hex
  if [ "$iv_sz" != '16' ] || ! [[ "$iv_hex" =~ $re_iv ]]; then
    rm -rf -- "$tmp_dir"
    agsbx_log_err "invalid 16-byte IV generated for aes-v1"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  if ! agsbx_http_run_clean_env openssl enc -aes-128-cbc -nosalt -md md5 \
      -iv "$iv_hex" -pass "file:${pass_file}" -in "$src_plain" -out "$ct_raw" >/dev/null 2>&1; then
    rm -rf -- "$tmp_dir"
    agsbx_log_err "OpenSSL aes-v1 encryption failed (FIPS or unsupported cipher; exit 6)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  if ! { cat -- "$iv_raw" "$ct_raw" | agsbx_enc_b64_raw; } | agsbx_fs_atomic_write_file "$dest_cipher" 0600; then
    rm -rf -- "$tmp_dir"
    return 1
  fi

  # Mandatory round-trip decryption verification against original plaintext
  if ! agsbx_dec_b64_raw < "$dest_cipher" > "$rt_raw" 2>/dev/null \
    || ! dd if="$rt_raw" of="$rt_iv" bs=16 count=1 >/dev/null 2>&1 \
    || ! dd if="$rt_raw" of="$rt_ct" bs=16 skip=1 >/dev/null 2>&1; then
    rm -rf -- "$tmp_dir"
    agsbx_log_err "aes-v1 round-trip base64/IV unpack failed"
    return 1
  fi
  rt_iv_hex=$(od -An -tx1 "$rt_iv" 2>/dev/null) || rt_iv_hex=''
  rt_iv_hex="${rt_iv_hex//[[:space:]]/}"
  _agsbx_to_lower_into "$rt_iv_hex" rt_iv_hex
  if [ "$rt_iv_hex" != "$iv_hex" ] \
    || ! agsbx_http_run_clean_env openssl enc -d -aes-128-cbc -nosalt -md md5 \
      -iv "$rt_iv_hex" -pass "file:${pass_file}" -in "$rt_ct" -out "$rt_plain" >/dev/null 2>&1 \
    || ! cmp -s -- "$src_plain" "$rt_plain"; then
    rm -rf -- "$tmp_dir"
    agsbx_log_err "aes-v1 round-trip decryption mismatch"
    return 1
  fi

  rm -rf -- "$tmp_dir"
  return 0
}

# --- 3. Physical Isolation, $HOME/websbx Ownership & Pending KV1 Verification ---

# Enforce physical isolation between $HOME/websbx/ and $AGSBX_ROOT/ (zero symlinks, disjoint paths)
agsbx_sub_check_physical_isolation() {
  local root="${1:-${AGSBX_ROOT:-}}"
  local websbx="${2:-${AGSBX_WEBSBX_DIR:-}}"

  if ! agsbx_fs_is_safe_abs_path "$root" || ! agsbx_fs_is_safe_abs_path "$websbx"; then
    agsbx_log_err "unsafe subscription or root path"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  while [ "${#root}" -gt 1 ] && [ "${root%/}" != "$root" ]; do root="${root%/}"; done
  while [ "${#websbx}" -gt 1 ] && [ "${websbx%/}" != "$websbx" ]; do websbx="${websbx%/}"; done

  if [ "$websbx" = '/' ] || [ "$websbx" = "$root" ] \
    || agsbx_fs_is_strict_subpath "$root" "$websbx" \
    || agsbx_fs_is_strict_subpath "$websbx" "$root"; then
    agsbx_log_err "subscription docroot (${websbx}) must be physically isolated outside management root (${root})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  local _p1='' _p2=''
  if ! _agsbx_fs_deepest_existing_parent_into "$websbx" _p1 \
    || ! _agsbx_fs_deepest_existing_parent_into "$root" _p2; then
    agsbx_log_err "symlink rejected on root (${root}) or subscription docroot (${websbx})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# Tri-state ownership check for $HOME/websbx/ (zero symlinks, uid=0, allowlisted files only).
# Returns: 0=managed & safe, 1=absent, 3=foreign/symlink/unsafe (refuse overwrite & delete).
agsbx_sub_tree_is_owned() {
  local websbx="${1:-${AGSBX_WEBSBX_DIR:-}}"
  local marker_l1='' ent='' base='' tok_cnt=0 tok_dir='' sub_ent='' sub_base='' _pchk=''
  local batch_specs=()

  if [ -z "$websbx" ] || ! agsbx_fs_is_safe_abs_path "$websbx"; then
    return "${AGSBX_TRI_FOREIGN:-3}"
  fi
  _agsbx_fs_deepest_existing_parent_into "$websbx" _pchk || return "${AGSBX_TRI_FOREIGN:-3}"
  if [ ! -e "$websbx" ] && [ ! -L "$websbx" ]; then
    return "${AGSBX_TRI_NO:-1}"
  fi
  if [ -L "$websbx" ] || [ ! -d "$websbx" ] || [ -L "${websbx}/.airgosbx-subscription" ] || [ ! -f "${websbx}/.airgosbx-subscription" ]; then
    return "${AGSBX_TRI_FOREIGN:-3}"
  fi
  IFS= read -r marker_l1 < "${websbx}/.airgosbx-subscription" || true
  if [ "$marker_l1" != 'AIRGOSBX_SUBSCRIPTION_V2' ]; then
    return "${AGSBX_TRI_FOREIGN:-3}"
  fi

  batch_specs+=( "dir:700:${websbx}" "file::${websbx}/.airgosbx-subscription" )

  for ent in "${websbx}"/* "${websbx}"/.[!.]* "${websbx}"/..?*; do
    [ -e "$ent" ] || [ -L "$ent" ] || continue
    [ ! -L "$ent" ] || return "${AGSBX_TRI_FOREIGN:-3}"
    base="${ent##*/}"
    case "$base" in
      .airgosbx-subscription) ;;
      index.html)
        [ -f "$ent" ] && [ ! -d "$ent" ] || return "${AGSBX_TRI_FOREIGN:-3}"
        batch_specs+=( "file::${ent}" )
        ;;
      cgi-bin)
        [ -d "$ent" ] || return "${AGSBX_TRI_FOREIGN:-3}"
        batch_specs+=( "dir::${ent}" )
        for sub_ent in "${ent}"/* "${ent}"/.[!.]* "${ent}"/..?*; do
          [ -e "$sub_ent" ] || [ -L "$sub_ent" ] || continue
          [ ! -L "$sub_ent" ] && [ -f "$sub_ent" ] && [ ! -d "$sub_ent" ] || return "${AGSBX_TRI_FOREIGN:-3}"
          sub_base="${sub_ent##*/}"
          [ "$sub_base" = 'sub' ] || return "${AGSBX_TRI_FOREIGN:-3}"
          batch_specs+=( "file::${sub_ent}" )
        done
        ;;
      *)
        if ! agsbx_sub_valid_token "$base" || [ ! -d "$ent" ]; then
          return "${AGSBX_TRI_FOREIGN:-3}"
        fi
        batch_specs+=( "dir::${ent}" )
        tok_cnt=$(( tok_cnt + 1 ))
        [ "$tok_cnt" -le 1 ] || return "${AGSBX_TRI_FOREIGN:-3}"
        tok_dir="$ent"
        for sub_ent in "${tok_dir}"/* "${tok_dir}"/.[!.]* "${tok_dir}"/..?*; do
          [ -e "$sub_ent" ] || [ -L "$sub_ent" ] || continue
          [ ! -L "$sub_ent" ] && [ -f "$sub_ent" ] && [ ! -d "$sub_ent" ] || return "${AGSBX_TRI_FOREIGN:-3}"
          sub_base="${sub_ent##*/}"
          case "$sub_base" in
            jhsub.txt|clmi.yaml|httpd.conf)
              batch_specs+=( "file::${sub_ent}" )
              ;;
            *)
              return "${AGSBX_TRI_FOREIGN:-3}"
              ;;
          esac
        done
        ;;
    esac
  done

  _agsbx_fs_check_owner_and_mode_batch 0 "${batch_specs[@]}" || return "${AGSBX_TRI_FOREIGN:-3}"
  return "${AGSBX_TRI_YES:-0}"
}

# Remove ONLY an ownership-verified $HOME/websbx tree using allowlisted rm -f + rmdir -- (never blind rm -rf).
agsbx_sub_remove_owned_tree() {
  local websbx="${1:-${AGSBX_WEBSBX_DIR:-}}"
  local own_rc=0 ent='' base=''

  agsbx_sub_tree_is_owned "$websbx" || own_rc=$?
  if [ "$own_rc" -eq "${AGSBX_TRI_NO:-1}" ]; then
    return 0
  fi
  if [ "$own_rc" -ne "${AGSBX_TRI_YES:-0}" ]; then
    agsbx_log_warn "refusing to delete unmanaged or symlinked subscription docroot: ${websbx}"
    return "${AGSBX_TRI_FOREIGN:-3}"
  fi

  for ent in "${websbx}"/* "${websbx}"/.[!.]* "${websbx}"/..?*; do
    [ -e "$ent" ] || continue
    base="${ent##*/}"
    case "$base" in
      .airgosbx-subscription) continue ;;
      index.html)
        agsbx_fs_safe_remove_file "$ent" || return 1
        ;;
      cgi-bin)
        agsbx_fs_safe_remove_file "${ent}/sub" || return 1
        agsbx_fs_safe_rmdir_empty "$ent" || return 1
        ;;
      *)
        if agsbx_sub_valid_token "$base" && [ -d "$ent" ]; then
          agsbx_fs_safe_remove_file "${ent}/jhsub.txt" || return 1
          agsbx_fs_safe_remove_file "${ent}/clmi.yaml" || return 1
          agsbx_fs_safe_remove_file "${ent}/httpd.conf" || return 1
          agsbx_fs_safe_rmdir_empty "$ent" || return 1
        fi
        ;;
    esac
  done
  agsbx_fs_safe_remove_file "${websbx}/.airgosbx-subscription" || return 1
  agsbx_fs_safe_rmdir_empty "$websbx"
}

# Write 7-contract-field sub/pending.kv (+ generation) atomically (0600)
agsbx_sub_pending_write() {
  local dest="${1:-${AGSBX_FILE_SUB_PENDING:-}}"
  local token="${2:-}"
  local mode="${3:-}"
  local format="${4:-}"
  local cipher_suite="${5:-}"
  local auth_sha="${6:-}"
  local jh_sha="${7:-}"
  local clmi_sha="${8:-none}"
  local gen="${9:-}"
  local re_sha='^[0-9a-f]{64}$'

  agsbx_sub_valid_token "$token" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  agsbx_sub_valid_generation "$gen" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  [[ "$jh_sha" =~ $re_sha ]] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if [ "$clmi_sha" != 'none' ] && ! [[ "$clmi_sha" =~ $re_sha ]]; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  case "${mode}:${format}:${cipher_suite}" in
    yes:aes-v1:aes-128-cbc-evp-md5-iv16)
      [[ "$auth_sha" =~ $re_sha ]] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
    no:plain-v1:plain-v1)
      [ "$auth_sha" = 'none' ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
    *)
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  agsbx_kv_clear SUB_PEND_WR || return 1
  agsbx_kv_set SUB_PEND_WR 'auth_sha256' "$auth_sha" || return 1
  agsbx_kv_set SUB_PEND_WR 'cipher_suite' "$cipher_suite" || return 1
  agsbx_kv_set SUB_PEND_WR 'clmi_sha256' "$clmi_sha" || return 1
  agsbx_kv_set SUB_PEND_WR 'format' "$format" || return 1
  agsbx_kv_set SUB_PEND_WR 'generation' "$gen" || return 1
  agsbx_kv_set SUB_PEND_WR 'jhsub_sha256' "$jh_sha" || return 1
  agsbx_kv_set SUB_PEND_WR 'mode' "$mode" || return 1
  agsbx_kv_set SUB_PEND_WR 'token' "$token" || return 1
  agsbx_kv_write "$dest" SUB_PEND_WR 'sub_pending' 1 0600
}

# Load and strictly validate all 7 required contract fields (+ generation) in sub/pending.kv
agsbx_sub_pending_load() {
  local src="${1:-${AGSBX_FILE_SUB_PENDING:-}}"
  local out_ns="${2:-SUB_PEND}"
  local k='' token='' mode='' format='' suite='' auth_sha='' jh_sha='' clmi_sha='' gen=''
  local re_sha='^[0-9a-f]{64}$'

  local _pchk=''
  agsbx_kv_clear "$out_ns" || return 1
  if ! _agsbx_fs_deepest_existing_parent_into "${src%/*}" _pchk \
    || ! agsbx_fs_check_owner_and_mode "$src" file 0 600; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  agsbx_kv_load "$src" "$out_ns" 'sub_pending' 1 || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  # Require all 7 contract fields + generation explicitly
  for k in token mode format cipher_suite auth_sha256 jhsub_sha256 clmi_sha256 generation; do
    if ! agsbx_kv_has "$out_ns" "$k"; then
      agsbx_kv_clear "$out_ns"
      agsbx_log_err "sub/pending.kv missing required field: ${k}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  done

  _agsbx_kv_get_into "$out_ns" 'token' token || token=''
  _agsbx_kv_get_into "$out_ns" 'mode' mode || mode=''
  _agsbx_kv_get_into "$out_ns" 'format' format || format=''
  _agsbx_kv_get_into "$out_ns" 'cipher_suite' suite || suite=''
  _agsbx_kv_get_into "$out_ns" 'auth_sha256' auth_sha || auth_sha=''
  _agsbx_kv_get_into "$out_ns" 'jhsub_sha256' jh_sha || jh_sha=''
  _agsbx_kv_get_into "$out_ns" 'clmi_sha256' clmi_sha || clmi_sha=''
  _agsbx_kv_get_into "$out_ns" 'generation' gen || gen=''

  if ! agsbx_sub_valid_token "$token" || ! agsbx_sub_valid_generation "$gen" || ! [[ "$jh_sha" =~ $re_sha ]]; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "sub/pending.kv contains malformed token, generation, or jhsub_sha256"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ "$clmi_sha" != 'none' ] && ! [[ "$clmi_sha" =~ $re_sha ]]; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "sub/pending.kv contains malformed clmi_sha256"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  case "${mode}:${format}:${suite}" in
    yes:aes-v1:aes-128-cbc-evp-md5-iv16)
      if ! [[ "$auth_sha" =~ $re_sha ]]; then
        agsbx_kv_clear "$out_ns"
        agsbx_log_err "sub/pending.kv missing valid auth_sha256 for aes-v1"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      ;;
    no:plain-v1:plain-v1)
      if [ "$auth_sha" != 'none' ]; then
        agsbx_kv_clear "$out_ns"
        agsbx_log_err "sub/pending.kv auth_sha256 must be 'none' for plain-v1"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      ;;
    *)
      agsbx_kv_clear "$out_ns"
      agsbx_log_err "sub/pending.kv has invalid mode/format/cipher_suite tuple"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
  esac
  return 0
}

_agsbx_sub_verify_httpd_conf_exact() {
  local f="${1:-}" policy="${2:-closed}"
  local l1='' l2='' l3='' l4=''
  case "$policy" in
    closed)
      {
        IFS= read -r l1 || return 1
        IFS= read -r l2 || return 1
        if IFS= read -r l3 || [ -n "$l3" ]; then return 1; fi
      } < "$f"
      [ "$l1" = '# AIRGOSBX_SUBSCRIPTION_CLOSED_PENDING' ] && [ "$l2" = 'D:*' ]
      ;;
    aes-v1)
      {
        IFS= read -r l1 || return 1
        IFS= read -r l2 || return 1
        IFS= read -r l3 || return 1
        if IFS= read -r l4 || [ -n "$l4" ]; then return 1; fi
      } < "$f"
      [ "$l1" = '# AIRGOSBX_SUBSCRIPTION_CIPHER_V1' ] && [ "$l2" = 'A:127.0.0.1' ] && [ "$l3" = 'D:*' ]
      ;;
    plain-v1)
      {
        IFS= read -r l1 || return 1
        IFS= read -r l2 || return 1
        IFS= read -r l3 || return 1
        if IFS= read -r l4 || [ -n "$l4" ]; then return 1; fi
      } < "$f"
      [ "$l1" = '# AIRGOSBX_SUBSCRIPTION_AUTH_DISABLED' ] && [ "$l2" = 'A:127.0.0.1' ] && [ "$l3" = 'D:*' ]
      ;;
    *) return 1 ;;
  esac
}

# Core consistency verifier shared by pending verification, open verification, and rollback check.
# Args: $1=sub_dir, $2=secrets_dir, $3=websbx_dir, $4=expected_state(open|closed|any)
_agsbx_sub_verify_tree_consistent() {
  local sub_dir="${1:-${AGSBX_DIR_SUB:-}}"
  local secrets_dir="${2:-${AGSBX_DIR_SECRETS:-}}"
  local websbx_dir="${3:-${AGSBX_WEBSBX_DIR:-}}"
  local exp_state="${4:-open}"
  local token='' mode='' fmt='' suite='' gen='' pub_state='' auth_sha=''
  local jh_sha='' jh_plain_sha='' clmi_sha='' clmi_plain_sha='' has_clmi='no'
  local bport='' own_rc=0 ml1='' ml2='' cur_sha='' exp_marker=''
  local cur_pass='' cur_auth_sha='' pdir='' comp='' psha='' rec_sha=''
  local re_sha='^[0-9a-f]{64}$'

  if [ "$exp_state" = 'open' ] && agsbx_sub_is_pending "$sub_dir"; then
    agsbx_log_err "subscription consistency check failed: ${sub_dir}/pending.kv still exists"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  local links _pchk=''
  if ! _agsbx_fs_check_owner_and_mode_batch 0 "dir:700:${sub_dir}" "file:600:${sub_dir}/config.kv"; then
    agsbx_log_err "subscription dir or config.kv missing or unsafe: ${sub_dir}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  agsbx_sub_check_physical_isolation "$sub_dir" "$websbx_dir" || return 3
  _agsbx_fs_deepest_existing_parent_into "$secrets_dir" _pchk || return 3
  links=$(LC_ALL=C find "$sub_dir" -type l 2>/dev/null) || return 3
  [ -z "$links" ] || return 3
  agsbx_kv_load "${sub_dir}/config.kv" SUB_VER_CFG 'sub_config' 1 || {
    agsbx_log_err "subscription config.kv missing or corrupt: ${sub_dir}/config.kv"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  _agsbx_kv_get_into SUB_VER_CFG 'token' token || token=''
  _agsbx_kv_get_into SUB_VER_CFG 'auth_mode' mode || mode=''
  _agsbx_kv_get_into SUB_VER_CFG 'format' fmt || fmt=''
  _agsbx_kv_get_into SUB_VER_CFG 'cipher_suite' suite || suite=''
  _agsbx_kv_get_into SUB_VER_CFG 'generation' gen || gen=''
  _agsbx_kv_get_into SUB_VER_CFG 'public_state' pub_state || pub_state=''
  _agsbx_kv_get_into SUB_VER_CFG 'auth_sha256' auth_sha || auth_sha=''
  _agsbx_kv_get_into SUB_VER_CFG 'jhsub_sha256' jh_sha || jh_sha=''
  _agsbx_kv_get_into SUB_VER_CFG 'jhsub_plain_sha256' jh_plain_sha || jh_plain_sha=''
  _agsbx_kv_get_into SUB_VER_CFG 'clmi_sha256' clmi_sha || return 3
  _agsbx_kv_get_into SUB_VER_CFG 'clmi_plain_sha256' clmi_plain_sha || return 3
  _agsbx_kv_get_into SUB_VER_CFG 'has_clmi' has_clmi || return 3
  _agsbx_kv_get_into SUB_VER_CFG 'backend_port' bport || return 3
  case "$pub_state" in open|closed) ;; *) return 3 ;; esac
  case "$has_clmi" in
    yes) [[ "$clmi_sha" =~ $re_sha && "$clmi_plain_sha" =~ $re_sha ]] || return 3 ;;
    no) [ "$clmi_sha" = 'none' ] && [ "$clmi_plain_sha" = 'none' ] || return 3 ;;
    *) return 3 ;;
  esac

  if ! agsbx_sub_valid_token "$token" || ! agsbx_sub_valid_generation "$gen" \
    || ! agsbx_valid_port "$bport" || ! [[ "$jh_sha" =~ $re_sha ]]; then
    agsbx_log_err "subscription config.kv has invalid core fields"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ "$exp_state" != 'any' ] && [ "$pub_state" != "$exp_state" ]; then
    agsbx_log_err "subscription public_state='${pub_state}' (expected '${exp_state}')"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  case "${mode}:${fmt}:${suite}" in
    yes:aes-v1:aes-128-cbc-evp-md5-iv16)
      exp_marker='# AIRGOSBX_SUBSCRIPTION_CIPHER_V1'
      [[ "$auth_sha" =~ $re_sha ]] && [[ "$jh_plain_sha" =~ $re_sha ]] || return 3
      ;;
    no:plain-v1:plain-v1)
      exp_marker='# AIRGOSBX_SUBSCRIPTION_AUTH_DISABLED'
      [ "$auth_sha" = 'none' ] || return 3
      ;;
    *)
      agsbx_log_err "subscription config.kv invalid auth/format/cipher tuple"
      return 3
      ;;
  esac
  if [ "$mode" = 'no' ]; then
    [ "$jh_plain_sha" = "$jh_sha" ] && [ "$clmi_plain_sha" = "$clmi_sha" ] || return 3
  fi
  if [ "$pub_state" = 'closed' ]; then
    exp_marker='# AIRGOSBX_SUBSCRIPTION_CLOSED_PENDING'
  fi

  agsbx_sub_tree_is_owned "$websbx_dir" || own_rc=$?
  if [ "$own_rc" -ne "${AGSBX_TRI_YES:-0}" ]; then
    agsbx_log_err "subscription docroot failed ownership/zero-symlink check: ${websbx_dir} (rc=${own_rc})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  {
    IFS= read -r ml1 || true
    IFS= read -r ml2 || true
  } < "${websbx_dir}/.airgosbx-subscription"
  if [ "$ml1" != 'AIRGOSBX_SUBSCRIPTION_V2' ] || [ "$ml2" != "generation=${gen}" ]; then
    agsbx_log_err "subscription generation mismatch between config.kv and docroot marker"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ ! -f "${sub_dir}/httpd.conf" ] || [ -L "${sub_dir}/httpd.conf" ] \
    || [ ! -f "${websbx_dir}/${token}/httpd.conf" ] || [ -L "${websbx_dir}/${token}/httpd.conf" ]; then
    agsbx_log_err "subscription httpd.conf missing"
    return 3
  fi
  local policy="$fmt"
  [ "$pub_state" != closed ] || policy=closed
  if ! _agsbx_sub_verify_httpd_conf_exact "${sub_dir}/httpd.conf" "$policy" \
    || ! _agsbx_sub_verify_httpd_conf_exact "${websbx_dir}/${token}/httpd.conf" "$policy"; then
    agsbx_log_err "subscription httpd.conf state mismatch (expected marker '${exp_marker}')"
    return 3
  fi

  # Batch remaining stat checks (scripts + optional aes-v1 plain/pass files) into 1 stat invocation
  local ver_stat_specs=(
    "file::${sub_dir}/gateway.sh"
    "file::${sub_dir}/http-start.sh"
    "file::${websbx_dir}/cgi-bin/sub"
    "file::${websbx_dir}/index.html"
  )
  local sha_files=( "${websbx_dir}/${token}/jhsub.txt" )
  local sha_exp=( "$jh_sha" )

  if [ "$has_clmi" = 'yes' ]; then
    [[ "$clmi_sha" =~ $re_sha ]] || return 3
    sha_files+=( "${websbx_dir}/${token}/clmi.yaml" )
    sha_exp+=( "$clmi_sha" )
  else
    [ ! -e "${websbx_dir}/${token}/clmi.yaml" ] || { agsbx_log_err "unexpected clmi.yaml in docroot"; return 3; }
  fi

  if [ "$mode" = 'yes' ]; then
    pdir="${sub_dir}/plain/${token}"
    ver_stat_specs+=(
      "file:strict:${secrets_dir}/sub.pass"
      "dir::${pdir}"
      "file::${pdir}/.complete"
      "file::${pdir}/password.sha256"
    )
    sha_files+=( "${secrets_dir}/sub.pass" "${pdir}/jhsub.txt" )
    sha_exp+=( "$auth_sha" "$jh_plain_sha" )
    if [ "$has_clmi" = 'yes' ]; then
      [[ "$clmi_plain_sha" =~ $re_sha ]] || return 3
      sha_files+=( "${pdir}/clmi.yaml" )
      sha_exp+=( "$clmi_plain_sha" )
    fi
  else
    if [ -e "${secrets_dir}/sub.pass" ] || [ -L "${secrets_dir}/sub.pass" ]; then
      agsbx_log_err "stale secrets/sub.pass found in plain-v1 mode"
      return 3
    fi
  fi

  _agsbx_fs_check_owner_and_mode_batch 0 "${ver_stat_specs[@]}" || return 3

  local script
  for script in "${sub_dir}/gateway.sh" "${sub_dir}/http-start.sh" "${websbx_dir}/cgi-bin/sub"; do
    [ -x "$script" ] && [ -s "$script" ] || return 3
  done
  [ -s "${websbx_dir}/index.html" ] || return 3

  # Single batched sha256sum across all live public, secret, and plain payloads
  local sha_out='' sha_idx=0
  _agsbx_fs_sha256_batch_into sha_out "${sha_files[@]}" || {
    agsbx_log_err "subscription payload or auth digest calculation failed"
    return 3
  }
  while IFS= read -r cur_sha || [ -n "$cur_sha" ]; do
    [ -n "$cur_sha" ] || continue
    if [ "$cur_sha" != "${sha_exp[$sha_idx]}" ]; then
      agsbx_log_err "subscription digest mismatch for ${sha_files[$sha_idx]}"
      return 3
    fi
    sha_idx=$(( sha_idx + 1 ))
  done <<EOF_SUB_VER_SHAS
$sha_out
EOF_SUB_VER_SHAS
  [ "$sha_idx" -eq "${#sha_files[@]}" ] || return 3

  if [ "$mode" = 'yes' ]; then
    _agsbx_sub_read_secret_pass_file_into "${secrets_dir}/sub.pass" cur_pass 'yes' || {
      agsbx_log_err "missing or unsafe ${secrets_dir}/sub.pass"
      return 3
    }
    [ "$cur_pass" != "$token" ] || return 3
    IFS= read -r comp < "${pdir}/.complete" || true
    if [ "$comp" != "AIRGOSBX_SUBSCRIPTION_PLAIN_V2 generation=${gen}" ]; then
      agsbx_log_err "sub/plain generation mismatch"
      return 3
    fi
    IFS= read -r psha < "${pdir}/password.sha256" || true
    [ "$psha" = "$auth_sha" ] || { agsbx_log_err "sub/plain password.sha256 mismatch"; return 3; }
    IFS= read -r rec_sha < "${pdir}/jhsub.txt.sha256" || true
    if [ "$rec_sha" != "$jh_plain_sha" ]; then
      agsbx_log_err "sub/plain jhsub.txt digest mismatch"
      return 3
    fi
    if [ "$has_clmi" = 'yes' ]; then
      IFS= read -r rec_sha < "${pdir}/clmi.yaml.sha256" || true
      if [ "$rec_sha" != "$clmi_plain_sha" ]; then
        agsbx_log_err "sub/plain clmi.yaml digest mismatch"
        return 3
      fi
    fi
  fi
  return 0
}

# Verify live 7-field sub/pending.kv matches live config.kv, secrets, sub/plain/, and $HOME/websbx/
agsbx_sub_verify_pending_state() {
  local sub_dir="${1:-${AGSBX_DIR_SUB:-}}"
  local secrets_dir="${2:-${AGSBX_DIR_SECRETS:-}}"
  local websbx_dir="${3:-${AGSBX_WEBSBX_DIR:-}}"
  local p_tok='' p_mode='' p_fmt='' p_suite='' p_auth='' p_jh='' p_clmi='' p_gen=''
  local c_tok='' c_mode='' c_fmt='' c_suite='' c_auth='' c_jh='' c_clmi='' c_gen=''

  agsbx_sub_pending_load "${sub_dir}/pending.kv" SUB_VP || return $?
  _agsbx_sub_verify_tree_consistent "$sub_dir" "$secrets_dir" "$websbx_dir" 'closed' || return $?

  _agsbx_kv_get_into SUB_VP 'token' p_tok
  _agsbx_kv_get_into SUB_VP 'mode' p_mode
  _agsbx_kv_get_into SUB_VP 'format' p_fmt
  _agsbx_kv_get_into SUB_VP 'cipher_suite' p_suite
  _agsbx_kv_get_into SUB_VP 'auth_sha256' p_auth
  _agsbx_kv_get_into SUB_VP 'jhsub_sha256' p_jh
  _agsbx_kv_get_into SUB_VP 'clmi_sha256' p_clmi
  _agsbx_kv_get_into SUB_VP 'generation' p_gen

  _agsbx_kv_get_into SUB_VER_CFG 'token' c_tok
  _agsbx_kv_get_into SUB_VER_CFG 'auth_mode' c_mode
  _agsbx_kv_get_into SUB_VER_CFG 'format' c_fmt
  _agsbx_kv_get_into SUB_VER_CFG 'cipher_suite' c_suite
  _agsbx_kv_get_into SUB_VER_CFG 'auth_sha256' c_auth
  _agsbx_kv_get_into SUB_VER_CFG 'jhsub_sha256' c_jh
  _agsbx_kv_get_into SUB_VER_CFG 'clmi_sha256' c_clmi || c_clmi='none'
  _agsbx_kv_get_into SUB_VER_CFG 'generation' c_gen

  if [ "$p_tok" != "$c_tok" ] || [ "$p_mode" != "$c_mode" ] || [ "$p_fmt" != "$c_fmt" ] \
    || [ "$p_suite" != "$c_suite" ] || [ "$p_auth" != "$c_auth" ] || [ "$p_jh" != "$c_jh" ] \
    || [ "$p_clmi" != "$c_clmi" ] || [ "$p_gen" != "$c_gen" ]; then
    agsbx_log_err "sub/pending.kv disagrees with live sub/config.kv (token, mode, format, digest, or generation mismatch)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

agsbx_sub_verify_live_consistent() {
  local sub_dir="${1:-${AGSBX_DIR_SUB:-}}"
  local secrets_dir="${2:-${AGSBX_DIR_SECRETS:-}}"
  local websbx_dir="${3:-${AGSBX_WEBSBX_DIR:-}}"
  local require_open="${4:-yes}"
  local exp='open'
  [ "$require_open" = 'yes' ] || exp='any'
  _agsbx_sub_verify_tree_consistent "$sub_dir" "$secrets_dir" "$websbx_dir" "$exp"
}

# Remove stale sub/plain/<old_token> directories safely without blind rm -rf
# Args: $1=keep_token(empty removes ALL stale plain dirs), $2=plain_root(opt)
agsbx_sub_cleanup_stale_plain() {
  local keep_token="${1:-}"
  local plain_root="${2:-${AGSBX_DIR_SUB_PLAIN:-}}"
  local ent='' base='' f=''

  [ -n "$plain_root" ] && [ ! -L "$plain_root" ] || return 1
  [ -e "$plain_root" ] || return 0
  agsbx_fs_check_owner_and_mode "$plain_root" dir 0 || return 1
  for ent in "${plain_root}"/* "${plain_root}"/.[!.]* "${plain_root}"/..?*; do
    [ -e "$ent" ] || [ -L "$ent" ] || continue
    [ ! -L "$ent" ] || return 1
    base="${ent##*/}"
    if [ -n "$keep_token" ] && [ "$base" = "$keep_token" ]; then
      continue
    fi
    if ! agsbx_sub_valid_token "$base" || [ ! -d "$ent" ]; then
      agsbx_log_warn "preserving unrecognized entry in sub/plain"
      continue
    fi
    for f in jhsub.txt jhsub.txt.sha256 clmi.yaml clmi.yaml.sha256 password.sha256 .complete jh.txt; do
      agsbx_fs_safe_remove_file "${ent}/${f}" || return 1
    done
    agsbx_fs_safe_rmdir_empty "$ent" || return 1
  done
  return 0
}

# --- 4. Stage 1 Preflight & Plan Resolution ---

# Resolve effective subscription mode/format/token/password strategy & check platform capabilities pre-cutover.
# Populates out_ns: auth_mode, format, cipher_suite, token, pass_source, httpd_bin
agsbx_sub_resolve_plan() {
  local op="${1:-install}"
  local out_ns="${2:-DEPLOY_SUB_PLAN}"
  local auth_state='' spec_cipher='' eff_mode='' eff_fmt='' eff_suite=''
  local prev_mode='' prev_tok='' tok='' pass_src='none'
  local subid_st='' subpass_st='' exp_pass='' prev_pass='' httpd_bin=''
  local own_rc=0 unit_rc=0

  agsbx_kv_clear "$out_ns" || return 1

  # R3-06: Refuse password rotation or mode change while sub/pending.kv is unresolved
  if agsbx_sub_is_pending "${AGSBX_DIR_SUB:-}"; then
    agsbx_log_err "subscription transition is pending (${AGSBX_FILE_SUB_PENDING}); refusing password/mode change until 'agsbx tx recover' completes (R3-06)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_sub_check_physical_isolation "${AGSBX_ROOT:?}" "${AGSBX_WEBSBX_DIR:?}" || return $?

  agsbx_sub_tree_is_owned "${AGSBX_WEBSBX_DIR}" || own_rc=$?
  if [ "$own_rc" -eq "${AGSBX_TRI_FOREIGN:-3}" ]; then
    agsbx_log_err "refusing to overwrite unmanaged or symlinked directory: ${AGSBX_WEBSBX_DIR} (#04)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  unit_rc=0
  agsbx_svc_unit_is_managed 'sub_httpd' || unit_rc=$?
  if [ "$unit_rc" -eq "${AGSBX_TRI_FOREIGN:-3}" ] || [ "$unit_rc" -eq "${AGSBX_TRI_ERR:-2}" ]; then
    agsbx_log_err "refusing to overwrite foreign service unit for sub_httpd"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  httpd_bin=$(agsbx_sub_find_httpd_binary) || return $?

  # Never inherit a mode or a password from an incomplete deployment.
  if [ "$own_rc" -eq 0 ] || [ -e "${AGSBX_FILE_SUB_CONFIG}" ] || [ -L "${AGSBX_FILE_SUB_CONFIG}" ] \
    || { [ "$op" = rep ] && [ "$(agsbx_kv_get DEPLOY_PREV_DEP sub_enabled 2>/dev/null)" = yes ]; } \
    || [ -e "${AGSBX_FILE_SECRET_SUB_PASS}" ] || [ -L "${AGSBX_FILE_SECRET_SUB_PASS}" ]; then
    [ "$op" = 'rep' ] && [ "$unit_rc" -eq 0 ] && agsbx_sub_verify_live_consistent || return 3
    _agsbx_kv_get_into SUB_VER_CFG 'auth_mode' prev_mode || return 3
    _agsbx_kv_get_into SUB_VER_CFG 'token' prev_tok || return 3
  fi

  _agsbx_kv_get_into SPEC 'sub.auth_state' auth_state || auth_state='inherit'
  _agsbx_kv_get_into SPEC 'sub.cipher' spec_cipher || spec_cipher=''

  case "$auth_state" in
    no)
      eff_mode='no'
      eff_fmt='plain-v1'
      eff_suite="$AGSBX_SUB_CIPHER_PLAIN_V1_SUITE"
      ;;
    yes)
      eff_mode='yes'
      eff_fmt='aes-v1'
      eff_suite="$AGSBX_SUB_CIPHER_AES_V1_SUITE"
      ;;
    inherit|'')
      if [ "$spec_cipher" = 'plain-v1' ]; then
        eff_mode='no'
        eff_fmt='plain-v1'
        eff_suite="$AGSBX_SUB_CIPHER_PLAIN_V1_SUITE"
      elif [ "$spec_cipher" = 'aes-v1' ]; then
        eff_mode='yes'
        eff_fmt='aes-v1'
        eff_suite="$AGSBX_SUB_CIPHER_AES_V1_SUITE"
      elif [ "$op" = 'rep' ] && [ "$prev_mode" = 'no' ]; then
        eff_mode='no'
        eff_fmt='plain-v1'
        eff_suite="$AGSBX_SUB_CIPHER_PLAIN_V1_SUITE"
      else
        eff_mode='yes'
        eff_fmt='aes-v1'
        eff_suite="$AGSBX_SUB_CIPHER_AES_V1_SUITE"
      fi
      ;;
    *)
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  if [ "$eff_mode" = 'yes' ]; then
    agsbx_sub_check_aes_v1_capable || return $?
  fi

  _agsbx_opt_state_into 'subid' subid_st || subid_st='unset'
  _agsbx_opt_state_into 'subpass' subpass_st || subpass_st='unset'

  if [ "$eff_mode" = 'no' ] && [ "$subpass_st" = 'value' ]; then
    agsbx_log_err "subpass cannot be combined with plain-v1 / subauth=n"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  if [ "$subpass_st" = 'value' ]; then
    _agsbx_opt_get_into 'subpass' exp_pass || return 2
  fi

  if [ "$subid_st" = 'value' ]; then
    _agsbx_opt_get_into 'subid' tok || return 2
    agsbx_sub_valid_token "$tok" || return 2
  elif [ "$subid_st" = 'unset' ] && [ "$op" = 'rep' ] && agsbx_sub_valid_token "$prev_tok"; then
    tok="$prev_tok"
  else
    tok=$(agsbx_sub_generate_token "$exp_pass") || return $?
  fi

  if [ "$eff_mode" = 'yes' ]; then
    if [ "$subpass_st" = 'value' ]; then
      if [ "$exp_pass" = "$tok" ]; then
        agsbx_log_err "subpass must differ from subscription token"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      pass_src='explicit'
    elif [ "$subpass_st" = 'empty' ]; then
      pass_src='generate'
    else
      if [ "$op" = 'rep' ] && [ "$prev_mode" = 'yes' ] \
        && prev_pass=$(_agsbx_sub_read_secret_pass_file "${AGSBX_FILE_SECRET_SUB_PASS:-}" 2>/dev/null) \
        && [ "$prev_pass" != "$tok" ]; then
        pass_src='preserved'
      else
        pass_src='generate'
      fi
    fi
  else
    pass_src='none'
  fi

  agsbx_kv_set "$out_ns" 'auth_mode' "$eff_mode" || return 1
  agsbx_kv_set "$out_ns" 'cipher_suite' "$eff_suite" || return 1
  agsbx_kv_set "$out_ns" 'format' "$eff_fmt" || return 1
  agsbx_kv_set "$out_ns" 'httpd_bin' "$httpd_bin" || return 1
  agsbx_kv_set "$out_ns" 'pass_source' "$pass_src" || return 1
  agsbx_kv_set "$out_ns" 'token' "$tok" || return 1
  return 0
}

# --- 5. Isolated CGI Invocation Helper (Shared by Step 1 & Step 3 Verification) ---

# Invoke a gateway.sh script with explicit CGI env vars; writes status line, headers, and raw body to files.
# Args: $1=gw_script, $2=method, $3=path_info, $4=out_dir, $5=content_type(opt), $6=body_file(opt)
_agsbx_sub_invoke_cgi() {
  local gw="${1:-}"
  local method="${2:-GET}"
  local path_info="${3:-}"
  local out_dir="${4:-}"
  local ctype="${5:-}"
  local body_file="${6:-}"
  local raw_out="${out_dir}/cgi.raw"
  local hdr_out="${out_dir}/cgi.hdr"
  local bdy_out="${out_dir}/cgi.body"
  local clen=''

  if [ -n "$body_file" ] && [ -f "$body_file" ]; then
    clen=$(wc -c < "$body_file" 2>/dev/null) || clen='0'
    clen="${clen//[[:space:]]/}"
    REQUEST_METHOD="$method" PATH_INFO="$path_info" CONTENT_TYPE="$ctype" CONTENT_LENGTH="$clen" \
      SCRIPT_NAME='/cgi-bin/sub' "$gw" < "$body_file" > "$raw_out" 2>/dev/null || return 1
  else
    REQUEST_METHOD="$method" PATH_INFO="$path_info" CONTENT_TYPE="$ctype" CONTENT_LENGTH="${clen:-0}" \
      SCRIPT_NAME='/cgi-bin/sub' "$gw" </dev/null > "$raw_out" 2>/dev/null || return 1
  fi

  # Split HTTP CGI headers from exact binary body at first blank line (\r\n\r\n or \n\n)
  local sep_line=0 found_sep=0 hline='' cr=$'\r' hdr_buf=''
  while IFS= read -r hline; do
    sep_line=$(( sep_line + 1 ))
    hline="${hline%"$cr"}"
    if [ -z "$hline" ]; then
      found_sep=1
      break
    fi
    hdr_buf="${hdr_buf}${hline}"$'\n'
  done < "$raw_out"
  [ "$found_sep" -eq 1 ] || return 1
  printf '%s' "$hdr_buf" > "$hdr_out"
  tail -n "+$(( sep_line + 1 ))" "$raw_out" > "$bdy_out"
  return 0
}

_agsbx_sub_cgi_hdr_has() {
  local hdr_file="${1:-}"
  local exact_line="${2:-}"
  local line=''
  while IFS= read -r line || [ -n "$line" ]; do
    if [ "$line" = "$exact_line" ]; then
      return 0
    fi
  done < "$hdr_file"
  return 1
}

# Verify full CGI auth/header/content contract against a given gateway script & payload files.
# Args: $1=gw_script, $2=token, $3=auth_mode, $4=format, $5=pub_jh, $6=plain_jh,
#       $7=new_pass_file(opt), $8=old_pass_file(opt), $9=pub_clmi(opt), $10=plain_clmi(opt)
_agsbx_sub_verify_cgi_matrix() {
  local gw="${1:-}"
  local tok="${2:-}"
  local mode="${3:-yes}"
  local fmt="${4:-aes-v1}"
  local pub_jh="${5:-}"
  local plain_jh="${6:-}"
  local new_pass_f="${7:-}"
  local old_pass_f="${8:-}"
  local pub_clmi="${9:-}"
  local plain_clmi="${10:-}"
  local work_dir='' wrong_f='' short_f=''

  work_dir=$(mktemp -d "${AGSBX_TX_STAGING_DIR:-${TMPDIR:-/tmp}}/.agsbx-sub-cgichk.XXXXXX") || return 1
  chmod 0700 -- "$work_dir" || { rm -rf -- "$work_dir"; return 1; }
  wrong_f="${work_dir}/wrong.pass"
  short_f="${work_dir}/short.pass"
  printf 'WrongPasswordValue-0000000000000' > "$wrong_f" && chmod 0600 -- "$wrong_f"
  if [ "$mode" = yes ] && cmp -s -- "$new_pass_f" "$wrong_f"; then
    printf 'WrongPasswordValue-0000000000001' > "$wrong_f"
  fi
  printf 'too-short' > "$short_f" && chmod 0600 -- "$short_f"

  # 1. GET /<token>/jhsub.txt
  if ! _agsbx_sub_invoke_cgi "$gw" GET "/${tok}/jhsub.txt" "$work_dir" '' '' \
    || ! _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'Status: 200 OK' \
    || ! _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" "X-Airgosbx-Sub-Format: ${fmt}" \
    || ! cmp -s -- "${work_dir}/cgi.body" "$pub_jh"; then
    rm -rf -- "$work_dir"
    agsbx_log_err "subscription CGI GET verification failed for jhsub.txt"
    return 1
  fi
  if [ "$mode" = 'yes' ]; then
    if ! _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'subscription-encryption: true'; then
      rm -rf -- "$work_dir"
      agsbx_log_err "aes-v1 GET missing subscription-encryption: true header"
      return 1
    fi
  else
    if _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'subscription-encryption: true'; then
      rm -rf -- "$work_dir"
      agsbx_log_err "plain-v1 GET unexpectedly set subscription-encryption header"
      return 1
    fi
  fi

  # 2. HEAD /<token>/jhsub.txt
  if ! _agsbx_sub_invoke_cgi "$gw" HEAD "/${tok}/jhsub.txt" "$work_dir" '' '' \
    || ! _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'Status: 200 OK' \
    || [ -s "${work_dir}/cgi.body" ]; then
    rm -rf -- "$work_dir"
    agsbx_log_err "subscription CGI HEAD verification failed"
    return 1
  fi

  # 3. POST contract
  if [ "$mode" = 'yes' ]; then
    # Valid new password -> 200 OK + plaintext body + NO subscription-encryption header
    if ! _agsbx_sub_invoke_cgi "$gw" POST "/${tok}/jhsub.txt" "$work_dir" 'text/plain; charset=UTF-8' "$new_pass_f" \
      || ! _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'Status: 200 OK' \
      || _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'subscription-encryption: true' \
      || ! cmp -s -- "${work_dir}/cgi.body" "$plain_jh"; then
      rm -rf -- "$work_dir"
      agsbx_log_err "subscription CGI POST verification failed for new password"
      return 1
    fi
    # Wrong password -> 403
    if ! _agsbx_sub_invoke_cgi "$gw" POST "/${tok}/jhsub.txt" "$work_dir" 'text/plain' "$wrong_f" \
      || ! _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'Status: 403 Forbidden'; then
      rm -rf -- "$work_dir"
      agsbx_log_err "subscription CGI POST did not reject wrong password with 403"
      return 1
    fi
    # Old password (when rotating) -> 403
    if [ -n "$old_pass_f" ] && [ -f "$old_pass_f" ] && ! cmp -s -- "$old_pass_f" "$new_pass_f"; then
      if ! _agsbx_sub_invoke_cgi "$gw" POST "/${tok}/jhsub.txt" "$work_dir" 'text/plain' "$old_pass_f" \
        || ! _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'Status: 403 Forbidden'; then
        rm -rf -- "$work_dir"
        agsbx_log_err "subscription CGI POST accepted old rotated password (must return 403)"
        return 1
      fi
    fi
    # Short password -> 400; wrong Content-Type -> 415
    if ! _agsbx_sub_invoke_cgi "$gw" POST "/${tok}/jhsub.txt" "$work_dir" 'text/plain' "$short_f" \
      || ! _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'Status: 400 Bad Request'; then
      rm -rf -- "$work_dir"
      agsbx_log_err "subscription CGI POST did not reject short password with 400"
      return 1
    fi
    if ! _agsbx_sub_invoke_cgi "$gw" POST "/${tok}/jhsub.txt" "$work_dir" 'application/json' "$new_pass_f" \
      || ! _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'Status: 415 Unsupported Media Type'; then
      rm -rf -- "$work_dir"
      agsbx_log_err "subscription CGI POST did not reject non-text/plain Content-Type with 415"
      return 1
    fi
  else
    # plain-v1 rejects POST with 405
    if ! _agsbx_sub_invoke_cgi "$gw" POST "/${tok}/jhsub.txt" "$work_dir" 'text/plain' "$wrong_f" \
      || ! _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'Status: 405 Method Not Allowed'; then
      rm -rf -- "$work_dir"
      agsbx_log_err "plain-v1 CGI POST did not return 405 Method Not Allowed"
      return 1
    fi
  fi

  # 4. Optional clmi.yaml verification (when S5.2 passes a real non-empty clmi.yaml)
  if [ -n "$pub_clmi" ] && [ -s "$pub_clmi" ]; then
    if ! _agsbx_sub_invoke_cgi "$gw" GET "/${tok}/clmi.yaml" "$work_dir" '' '' \
      || ! _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'Status: 200 OK' \
      || ! cmp -s -- "${work_dir}/cgi.body" "$pub_clmi"; then
      rm -rf -- "$work_dir"
      agsbx_log_err "subscription CGI GET verification failed for clmi.yaml"
      return 1
    fi
    if [ "$mode" = 'yes' ]; then
      if ! _agsbx_sub_invoke_cgi "$gw" POST "/${tok}/clmi.yaml" "$work_dir" 'text/plain' "$new_pass_f" \
        || ! _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'Status: 200 OK' \
        || ! cmp -s -- "${work_dir}/cgi.body" "$plain_clmi"; then
        rm -rf -- "$work_dir"
        agsbx_log_err "subscription CGI POST verification failed for clmi.yaml"
        return 1
      fi
    fi
  fi

  rm -rf -- "$work_dir"
  return 0
}

# --- 6. Step 1: Private Candidate Staging & Isolated Verification (Old Sub Stays Online) ---
# Args:
#   $1=cand_root, $2=plan_ns, $3=jh_src, $4=clmi_src(opt; empty in S5.1),
#   $5=public_port, $6=backend_port, $7=sni, $8=tls_provider
agsbx_sub_stage_and_verify_candidate() {
  local cand_root="${1:-}"
  local plan_ns="${2:-DEPLOY_SUB_PLAN}"
  local jh_src="${3:-}"
  local clmi_src="${4:-}"
  local pub_port="${5:-}"
  local back_port="${6:-}"
  local sni="${7:-}"
  local tls_prov="${8:-singbox}"

  local mode='' fmt='' suite='' tok='' pass_src='' httpd_bin='' gen=''
  local pass_val='' auth_sha='none' jh_sha='' jh_plain_sha='' clmi_sha='none' clmi_plain_sha='none' has_clmi='no'
  local c_sub='' c_sec='' c_web='' c_plain='' iso_dir='' iso_sub='' iso_web='' old_pass_f=''

  [ -n "$cand_root" ] && [ -f "$jh_src" ] && [ ! -L "$jh_src" ] && [ -s "$jh_src" ] || {
    agsbx_log_err "cannot stage subscription candidate: missing or empty jh.txt payload"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  agsbx_valid_port "$pub_port" && agsbx_valid_port "$back_port" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  if [ -n "$clmi_src" ]; then
    if [ ! -f "$clmi_src" ] || [ -L "$clmi_src" ] || [ ! -s "$clmi_src" ]; then
      agsbx_log_err "invalid optional clmi.yaml source for subscription staging: ${clmi_src}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    has_clmi='yes'
  fi

  _agsbx_kv_get_into "$plan_ns" 'auth_mode' mode || return 3
  _agsbx_kv_get_into "$plan_ns" 'format' fmt || return 3
  _agsbx_kv_get_into "$plan_ns" 'cipher_suite' suite || return 3
  _agsbx_kv_get_into "$plan_ns" 'token' tok || return 3
  _agsbx_kv_get_into "$plan_ns" 'pass_source' pass_src || return 3
  _agsbx_kv_get_into "$plan_ns" 'httpd_bin' httpd_bin || return 3

  gen=$(agsbx_sub_generate_generation_id) || return 1
  c_sub="${cand_root}/sub"
  c_sec="${cand_root}/secrets"
  c_web="${cand_root}/websbx"

  local c_base="$cand_root"
  if [ -n "${AGSBX_ROOT:-}" ] && agsbx_fs_is_strict_subpath "$AGSBX_ROOT" "$cand_root"; then
    c_base="$AGSBX_ROOT"
  fi
  agsbx_sub_valid_token "$tok" || return 3
  [ ! -e "$cand_root" ] && [ ! -L "$cand_root" ] || return 3
  _agsbx_sub_assets_safe_path "$cand_root" && _agsbx_sub_assets_safe_path "$httpd_bin" || return 3
  _agsbx_sub_assets_safe_path "$AGSBX_DIR_SUB" && _agsbx_sub_assets_safe_path "$AGSBX_DIR_SECRETS" \
    && _agsbx_sub_assets_safe_path "$AGSBX_WEBSBX_DIR" || return 3
  agsbx_fs_ensure_dir "$cand_root" 0700 "$c_base" || return 1
  agsbx_fs_ensure_dir "$c_sub" 0700 "$c_base" || return 1
  agsbx_fs_ensure_dir "$c_sec" 0700 "$c_base" || return 1
  agsbx_fs_ensure_dir "$c_web" 0700 "$c_base" || return 1
  agsbx_fs_ensure_dir "${c_web}/cgi-bin" 0700 "$c_base" || return 1
  agsbx_fs_ensure_dir "${c_web}/${tok}" 0700 "$c_base" || return 1

  # Resolve password material strictly into private candidate secrets/sub.pass (0600)
  if [ "$mode" = 'yes' ]; then
    case "$pass_src" in
      explicit)
        pass_val=$(agsbx_opt_get 'subpass') || return 2
        ;;
      preserved)
        pass_val=$(_agsbx_sub_read_secret_pass_file "${AGSBX_FILE_SECRET_SUB_PASS:-}") || return 3
        ;;
      generate)
        pass_val=$(agsbx_sub_generate_password) || return $?
        ;;
      *)
        return 3
        ;;
    esac
    if ! agsbx_sub_valid_password "$pass_val" || [ "$pass_val" = "$tok" ]; then
      agsbx_log_err "resolved subscription password failed validation"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    _agsbx_fs_atomic_write_str "${c_sec}/sub.pass" 0600 "$pass_val" || return 1
    _agsbx_sub_sha256_str_into "$pass_val" auth_sha || return 1
    unset pass_val

    c_plain="${c_sub}/plain/${tok}"
    agsbx_fs_ensure_dir "${c_sub}/plain" 0700 "$c_base" || return 1
    agsbx_fs_ensure_dir "$c_plain" 0700 "$c_base" || return 1

    agsbx_fs_atomic_write_file "${c_plain}/jhsub.txt" 0600 < "$jh_src" || return 1
    _agsbx_fs_sha256_file_into "${c_plain}/jhsub.txt" jh_plain_sha || return 1
    _agsbx_fs_atomic_write_str "${c_plain}/jhsub.txt.sha256" 0600 "${jh_plain_sha}"$'\n' || return 1
    agsbx_sub_encrypt_aes_v1 "${c_plain}/jhsub.txt" "${c_web}/${tok}/jhsub.txt" "${c_sec}/sub.pass" || return $?
    _agsbx_fs_sha256_file_into "${c_web}/${tok}/jhsub.txt" jh_sha || return 1

    if [ "$has_clmi" = 'yes' ]; then
      agsbx_fs_atomic_write_file "${c_plain}/clmi.yaml" 0600 < "$clmi_src" || return 1
      _agsbx_fs_sha256_file_into "${c_plain}/clmi.yaml" clmi_plain_sha || return 1
      _agsbx_fs_atomic_write_str "${c_plain}/clmi.yaml.sha256" 0600 "${clmi_plain_sha}"$'\n' || return 1
      agsbx_sub_encrypt_aes_v1 "${c_plain}/clmi.yaml" "${c_web}/${tok}/clmi.yaml" "${c_sec}/sub.pass" || return $?
      _agsbx_fs_sha256_file_into "${c_web}/${tok}/clmi.yaml" clmi_sha || return 1
    fi
    _agsbx_fs_atomic_write_str "${c_plain}/password.sha256" 0600 "${auth_sha}"$'\n' || return 1
    _agsbx_fs_atomic_write_str "${c_plain}/.complete" 0600 "AIRGOSBX_SUBSCRIPTION_PLAIN_V2 generation=${gen}"$'\n' || return 1
  else
    agsbx_fs_atomic_write_file "${c_web}/${tok}/jhsub.txt" 0600 < "$jh_src" || return 1
    _agsbx_fs_sha256_file_into "${c_web}/${tok}/jhsub.txt" jh_sha || return 1
    jh_plain_sha="$jh_sha"
    if [ "$has_clmi" = 'yes' ]; then
      agsbx_fs_atomic_write_file "${c_web}/${tok}/clmi.yaml" 0600 < "$clmi_src" || return 1
      _agsbx_fs_sha256_file_into "${c_web}/${tok}/clmi.yaml" clmi_sha || return 1
      clmi_plain_sha="$clmi_sha"
    fi
  fi

  # Render docroot assets (httpd.conf starts CLOSED D:* until post-commit finalize!)
  local _hc_closed=''
  _agsbx_sub_assets_httpd_conf_into 'closed' _hc_closed || return 1
  _agsbx_fs_atomic_write_str "${c_web}/.airgosbx-subscription" 0600 "AIRGOSBX_SUBSCRIPTION_V2"$'\n'"generation=${gen}"$'\n' || return 1
  agsbx_sub_assets_browser_page "$mode" "$fmt" | agsbx_fs_atomic_write_file "${c_web}/index.html" 0600 || return 1
  agsbx_sub_assets_cgi_wrapper "${AGSBX_FILE_SUB_GATEWAY:?}" | agsbx_fs_atomic_write_file "${c_web}/cgi-bin/sub" 0700 || return 1
  _agsbx_fs_atomic_write_str "${c_web}/${tok}/httpd.conf" 0600 "$_hc_closed" || return 1
  _agsbx_fs_atomic_write_str "${c_sub}/httpd.conf" 0600 "$_hc_closed" || return 1

  # Render live-bound self-contained CGI handler & standalone offline boot helper
  agsbx_sub_assets_gateway_handler "${AGSBX_DIR_SUB:?}" "${AGSBX_DIR_SECRETS:?}" "${AGSBX_WEBSBX_DIR:?}" \
    | agsbx_fs_atomic_write_file "${c_sub}/gateway.sh" 0700 || return 1
  agsbx_sub_assets_boot_helper "${AGSBX_DIR_SUB:?}" "${AGSBX_DIR_SECRETS:?}" "${AGSBX_WEBSBX_DIR:?}" "$httpd_bin" \
    | agsbx_fs_atomic_write_file "${c_sub}/http-start.sh" 0700 || return 1

  # A failed producer can leave an empty file even when the atomic writer succeeds.
  [ -s "${c_sub}/http-start.sh" ] && [ -s "${c_sub}/gateway.sh" ] \
    && [ -s "${c_web}/index.html" ] && [ -s "${c_web}/cgi-bin/sub" ] || return 1
  # Guarantee offline boot helper & gateway have ZERO reference to app/releases/ and valid Bash syntax
  if LC_ALL=C awk '/app\/releases\// { found=1; exit } END { exit (found ? 0 : 1) }' "${c_sub}/http-start.sh" "${c_sub}/gateway.sh" \
    || ! bash -n "${c_sub}/http-start.sh" 2>/dev/null \
    || ! bash -n "${c_sub}/gateway.sh" 2>/dev/null; then
    agsbx_log_err "generated subscription gateway or offline boot helper failed isolation/syntax audit"
    return 1
  fi

  # Render sub/config.kv (public_state=closed initially) and 7-field sub/pending.kv
  agsbx_kv_clear SUB_STG_CFG || return 1
  agsbx_kv_set SUB_STG_CFG 'auth_mode' "$mode" || return 1
  agsbx_kv_set SUB_STG_CFG 'auth_sha256' "$auth_sha" || return 1
  agsbx_kv_set SUB_STG_CFG 'backend_port' "$back_port" || return 1
  agsbx_kv_set SUB_STG_CFG 'cipher_suite' "$suite" || return 1
  agsbx_kv_set SUB_STG_CFG 'clmi_plain_sha256' "$clmi_plain_sha" || return 1
  agsbx_kv_set SUB_STG_CFG 'clmi_sha256' "$clmi_sha" || return 1
  agsbx_kv_set SUB_STG_CFG 'format' "$fmt" || return 1
  agsbx_kv_set SUB_STG_CFG 'generation' "$gen" || return 1
  agsbx_kv_set SUB_STG_CFG 'has_clmi' "$has_clmi" || return 1
  agsbx_kv_set SUB_STG_CFG 'jhsub_plain_sha256' "$jh_plain_sha" || return 1
  agsbx_kv_set SUB_STG_CFG 'jhsub_sha256' "$jh_sha" || return 1
  agsbx_kv_set SUB_STG_CFG 'public_port' "$pub_port" || return 1
  agsbx_kv_set SUB_STG_CFG 'public_state' 'closed' || return 1
  agsbx_kv_set SUB_STG_CFG 'sni' "$sni" || return 1
  agsbx_kv_set SUB_STG_CFG 'tls_provider' "$tls_prov" || return 1
  agsbx_kv_set SUB_STG_CFG 'token' "$tok" || return 1
  agsbx_kv_write "${c_sub}/config.kv" SUB_STG_CFG 'sub_config' 1 0600 || return 1

  agsbx_sub_pending_write "${c_sub}/pending.kv" "$tok" "$mode" "$fmt" "$suite" "$auth_sha" "$jh_sha" "$clmi_sha" "$gen" || return 1

  # --- Step 1 Isolated Candidate Verification (old live subscription untouched!) ---
  iso_dir="${cand_root}/verify_iso"
  iso_sub="${iso_dir}/sub"
  iso_web="${iso_dir}/websbx"
  agsbx_fs_ensure_dir "$iso_sub" 0700 "$c_base" || return 1
  agsbx_fs_ensure_dir "$iso_web" 0700 "$c_base" || return 1
  agsbx_fs_ensure_dir "${iso_web}/cgi-bin" 0700 "$c_base" || return 1
  agsbx_fs_ensure_dir "${iso_web}/${tok}" 0700 "$c_base" || return 1

  # Mirror candidate tree into verify_iso with open config/httpd to exercise candidate CGI & boot helper
  cp -p -- "${c_web}/.airgosbx-subscription" "${iso_web}/.airgosbx-subscription" || return 1
  cp -p -- "${c_web}/index.html" "${iso_web}/index.html" || return 1
  cp -p -- "${c_web}/${tok}/jhsub.txt" "${iso_web}/${tok}/jhsub.txt" || return 1
  [ "$has_clmi" != 'yes' ] || cp -p -- "${c_web}/${tok}/clmi.yaml" "${iso_web}/${tok}/clmi.yaml" || return 1
  if [ "$mode" = 'yes' ]; then
    agsbx_fs_ensure_dir "${iso_sub}/plain" 0700 "$c_base" || return 1
    agsbx_fs_ensure_dir "${iso_sub}/plain/${tok}" 0700 "$c_base" || return 1
    cp -p -- "${c_plain}/jhsub.txt" "${c_plain}/jhsub.txt.sha256" "${c_plain}/password.sha256" "${c_plain}/.complete" \
      "${iso_sub}/plain/${tok}/" || return 1
    [ "$has_clmi" != 'yes' ] || cp -p -- "${c_plain}/clmi.yaml" "${c_plain}/clmi.yaml.sha256" "${iso_sub}/plain/${tok}/" || return 1
  fi

  local _hc_open=''
  _agsbx_sub_assets_httpd_conf_into "$fmt" _hc_open || return 1
  agsbx_kv_set SUB_STG_CFG 'public_state' 'open' || return 1
  agsbx_kv_write "${iso_sub}/config.kv" SUB_STG_CFG 'sub_config' 1 0600 || return 1
  _agsbx_fs_atomic_write_str "${iso_sub}/httpd.conf" 0600 "$_hc_open" || return 1
  _agsbx_fs_atomic_write_str "${iso_web}/${tok}/httpd.conf" 0600 "$_hc_open" || return 1
  agsbx_sub_assets_gateway_handler "$iso_sub" "$c_sec" "$iso_web" | agsbx_fs_atomic_write_file "${iso_sub}/gateway.sh" 0700 || return 1
  agsbx_sub_assets_cgi_wrapper "${iso_sub}/gateway.sh" | agsbx_fs_atomic_write_file "${iso_web}/cgi-bin/sub" 0700 || return 1
  agsbx_sub_assets_boot_helper "$iso_sub" "$c_sec" "$iso_web" "$httpd_bin" | agsbx_fs_atomic_write_file "${iso_sub}/http-start.sh" 0700 || return 1

  # Check 1A: Offline boot helper passes cleanly when pending.kv absent
  if ! "${iso_sub}/http-start.sh" --check >/dev/null 2>&1; then
    rm -rf -- "$iso_dir"
    agsbx_log_err "Step 1 candidate verification failed: offline boot helper --check failed"
    return 1
  fi

  # Check 1B: CGI matrix (new auth accepted, old/wrong auth rejected 403, headers & bodies exact)
  if [ -f "${AGSBX_FILE_SECRET_SUB_PASS:-}" ] && [ ! -L "${AGSBX_FILE_SECRET_SUB_PASS:-}" ]; then
    old_pass_f="${AGSBX_FILE_SECRET_SUB_PASS}"
  fi
  local plain_jh_ref="${iso_web}/${tok}/jhsub.txt"
  local plain_clmi_ref=''
  local pub_clmi_ref=''
  if [ "$mode" = 'yes' ]; then
    plain_jh_ref="${iso_sub}/plain/${tok}/jhsub.txt"
  fi
  if [ "$has_clmi" = 'yes' ]; then
    pub_clmi_ref="${iso_web}/${tok}/clmi.yaml"
    plain_clmi_ref="$pub_clmi_ref"
    [ "$mode" != 'yes' ] || plain_clmi_ref="${iso_sub}/plain/${tok}/clmi.yaml"
  fi

  if ! _agsbx_sub_verify_cgi_matrix "${iso_sub}/gateway.sh" "$tok" "$mode" "$fmt" \
    "${iso_web}/${tok}/jhsub.txt" "$plain_jh_ref" "${c_sec}/sub.pass" "$old_pass_f" "$pub_clmi_ref" "$plain_clmi_ref"; then
    rm -rf -- "$iso_dir"
    agsbx_log_err "Step 1 isolated candidate auth/payload verification failed (old subscription untouched)"
    return 1
  fi

  # Check 1C: Pending fail-closed proof (with pending.kv present, CGI returns 503 and boot helper refuses start)
  cp -p -- "${c_sub}/pending.kv" "${iso_sub}/pending.kv" || { rm -rf -- "$iso_dir"; return 1; }
  local pend_chk_dir="${iso_dir}/pend_chk"
  mkdir -p -- "$pend_chk_dir" && chmod 0700 -- "$pend_chk_dir"
  if ! _agsbx_sub_invoke_cgi "${iso_sub}/gateway.sh" GET "/${tok}/jhsub.txt" "$pend_chk_dir" '' '' \
    || ! _agsbx_sub_cgi_hdr_has "${pend_chk_dir}/cgi.hdr" 'Status: 503 Service Unavailable' \
    || "${iso_sub}/http-start.sh" --check >/dev/null 2>&1; then
    rm -rf -- "$iso_dir"
    agsbx_log_err "Step 1 pending fail-closed self-test failed"
    return 1
  fi

  rm -rf -- "$iso_dir"
  return 0
}

# --- 7. Stage 3 Snapshot, Step 2 Pending/Close/Atomic Swap & Step 4 Rollback ---

# Stage 3 custom transaction snapshot for `sub_state`
agsbx_sub_snapshot_tx() {
  local snap_dir="${1:-}"
  local existed='no' had_sub='no' had_pass='no' had_websbx='no' own_rc=0 prev_cons='no'
  local s_base='' file digest label

  [ -n "$snap_dir" ] || return 2
  s_base="$snap_dir"
  if [ -n "${AGSBX_ROOT:-}" ] && agsbx_fs_is_strict_subpath "$AGSBX_ROOT" "$snap_dir"; then
    s_base="$AGSBX_ROOT"
  fi
  agsbx_fs_ensure_dir "$snap_dir" 0700 "$s_base" || return 1

  if [ -d "${AGSBX_DIR_SUB:-}" ] && [ ! -L "${AGSBX_DIR_SUB:-}" ] && [ -f "${AGSBX_FILE_SUB_CONFIG:-}" ]; then
    had_sub='yes'
    existed='yes'
    cp -a -- "${AGSBX_DIR_SUB}" "${snap_dir}/sub" || return 1
    chmod 0700 -- "${snap_dir}/sub" || return 1
  fi
  if [ -f "${AGSBX_FILE_SECRET_SUB_PASS:-}" ] && [ ! -L "${AGSBX_FILE_SECRET_SUB_PASS:-}" ]; then
    had_pass='yes'
    agsbx_fs_ensure_dir "${snap_dir}/secrets" 0700 "$s_base" || return 1
    cp -p -- "${AGSBX_FILE_SECRET_SUB_PASS}" "${snap_dir}/secrets/sub.pass" || return 1
    chmod 0600 -- "${snap_dir}/secrets/sub.pass" || return 1
  fi
  agsbx_sub_tree_is_owned "${AGSBX_WEBSBX_DIR:-}" || own_rc=$?
  if [ "$own_rc" -eq "${AGSBX_TRI_YES:-0}" ]; then
    had_websbx='yes'
    existed='yes'
    cp -a -- "${AGSBX_WEBSBX_DIR}" "${snap_dir}/websbx" || return 1
    chmod 0700 -- "${snap_dir}/websbx" || return 1
  elif [ "$own_rc" -eq "${AGSBX_TRI_FOREIGN:-3}" ]; then
    agsbx_log_err "refusing subscription snapshot on unmanaged or symlinked ${AGSBX_WEBSBX_DIR}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "$existed" = yes ] || [ "$had_pass" = yes ]; then
    if [ "$had_sub" != yes ] || [ "$had_websbx" != yes ] \
      || ! _agsbx_sub_verify_tree_consistent "${snap_dir}/sub" "${snap_dir}/secrets" "${snap_dir}/websbx" open; then
      agsbx_log_err "refusing cutover without a consistent subscription rollback snapshot"
      return 3
    fi
    prev_cons=yes
  fi

  agsbx_kv_clear SUB_SNAP_META || return 1
  if [ "$prev_cons" = yes ]; then
    local snap_sha_out='' snap_idx=0
    local snap_rel_files=( sub/config.kv sub/gateway.sh sub/http-start.sh websbx/index.html websbx/cgi-bin/sub )
    _agsbx_fs_sha256_batch_into snap_sha_out \
      "${snap_dir}/sub/config.kv" "${snap_dir}/sub/gateway.sh" "${snap_dir}/sub/http-start.sh" \
      "${snap_dir}/websbx/index.html" "${snap_dir}/websbx/cgi-bin/sub" || return 1
    while IFS= read -r digest || [ -n "$digest" ]; do
      [ -n "$digest" ] || continue
      file="${snap_rel_files[$snap_idx]}"
      label=${file//\//_}
      agsbx_kv_set SUB_SNAP_META "sha.${label//-/_}" "$digest" || return 1
      snap_idx=$(( snap_idx + 1 ))
    done <<EOF_SUB_SNAP_SHAS
$snap_sha_out
EOF_SUB_SNAP_SHAS
    [ "$snap_idx" -eq 5 ] || return 1
  fi
  agsbx_kv_set SUB_SNAP_META 'existed' "$existed" || return 1
  agsbx_kv_set SUB_SNAP_META 'had_sub_dir' "$had_sub" || return 1
  agsbx_kv_set SUB_SNAP_META 'had_sub_pass' "$had_pass" || return 1
  agsbx_kv_set SUB_SNAP_META 'had_websbx' "$had_websbx" || return 1
  agsbx_kv_set SUB_SNAP_META 'prev_consistent' "$prev_cons" || return 1
  agsbx_kv_write "${snap_dir}/meta.kv" SUB_SNAP_META 'sub_snapshot' 1 0600
}

# Recover a sibling left between renames. Accept only a generated basename
# in the configured parent, then verify ownership of both trees.
_agsbx_sub_cleanup_swap() {
  local record="$1/web-swap" name='' scratch tree
  local re_name='^\.agsbx-websbx\.[a-zA-Z0-9]{6}$'
  [ ! -L "$record" ] || return 1
  [ -e "$record" ] || return 0
  agsbx_fs_check_owner_and_mode "$record" file 0 || return 1
  IFS= read -r name < "$record" || return 1
  [[ "$name" =~ $re_name ]] || return 1
  scratch="${AGSBX_WEBSBX_DIR%/*}/${name}"
  if [ -e "$scratch" ] || [ -L "$scratch" ]; then
    agsbx_fs_check_owner_and_mode "$scratch" dir 0 || return 1
    agsbx_fs_safe_remove_file "$scratch/marker" || return 1
    for tree in "$scratch/old" "$scratch/new"; do
      if [ -e "$tree/.airgosbx-subscription" ]; then
        agsbx_sub_remove_owned_tree "$tree" || return 1
      else
        # Interrupted immediately before marker creation or after its removal.
        agsbx_fs_safe_rmdir_empty "$tree" || return 1
      fi
    done
    agsbx_fs_safe_rmdir_empty "$scratch" || return 1
  fi
  agsbx_fs_safe_remove_file "$record"
}

# Swap while closed, recording the sibling before copying subscription data.
_agsbx_sub_atomic_swap_websbx() {
  local src_websbx="${1:-}"
  local dst_websbx="${2:-${AGSBX_WEBSBX_DIR:?}}"
  local snap_dir="${3:?}"
  local parent='' stage_sib='' old_sib='' own_rc=0

  agsbx_sub_tree_is_owned "$src_websbx" || return 1
  agsbx_sub_tree_is_owned "$dst_websbx" || own_rc=$?
  if [ "$own_rc" -eq "${AGSBX_TRI_FOREIGN:-3}" ]; then
    agsbx_log_err "refusing atomic swap over unmanaged/symlinked ${dst_websbx}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  parent="${dst_websbx%/*}"
  [ -n "$parent" ] || parent='/'
  [ -d "$parent" ] && [ ! -L "$parent" ] || return 1

  # Use a private sibling on the target filesystem. Never pre-delete a guessed path.
  local scratch
  [ "$dst_websbx" = "$AGSBX_WEBSBX_DIR" ] || return 1
  _agsbx_sub_cleanup_swap "$snap_dir" || return 1
  scratch=$(mktemp -d "${parent}/.agsbx-websbx.XXXXXX") || return 1
  _agsbx_fs_atomic_write_str "$snap_dir/web-swap" 0600 "${scratch##*/}"$'\n' || {
    agsbx_fs_safe_rmdir_empty "$scratch" || true
    return 1
  }
  stage_sib="${scratch}/new"
  old_sib="${scratch}/old"
  # The marker is the only allowed hidden entry. Install it atomically before
  # copying any payload, so rollback can identify a partially copied tree.
  mkdir -m 0700 -- "$stage_sib" \
    && cp -p -- "$src_websbx/.airgosbx-subscription" "$scratch/marker" \
    && mv -- "$scratch/marker" "$stage_sib/.airgosbx-subscription" \
    && cp -a -- "$src_websbx"/* "$stage_sib/" \
    && agsbx_sub_tree_is_owned "$stage_sib" || return 1
  if [ -d "$dst_websbx" ]; then
    mv -- "$dst_websbx" "$old_sib" || return 1
  fi
  if ! mv -- "$stage_sib" "$dst_websbx"; then
    if [ -d "$old_sib" ]; then
      mv -- "$old_sib" "$dst_websbx" || return 1
    fi
    return 1
  fi
  _agsbx_sub_cleanup_swap "$snap_dir"
}

# Stop only our own service, including transitional states, before changing files.
_agsbx_sub_stop_managed() {
  local own_rc=0 st='' rc=0
  agsbx_svc_unit_is_managed sub_httpd || own_rc=$?
  [ "$own_rc" -ne 1 ] || return 0
  [ "$own_rc" -eq 0 ] || return 3
  st=$(agsbx_svc_status sub_httpd) || rc=$?
  case "$rc:$st" in
    1:inactive|1:failed|1:not-found) return 0 ;;
  esac
  agsbx_svc_stop sub_httpd || return 1
  rc=0
  st=$(agsbx_svc_status sub_httpd) || rc=$?
  case "$rc:$st" in
    1:inactive|1:failed|1:not-found) return 0 ;;
    *) return 1 ;;
  esac
}

agsbx_sub_close_public_entry() {
  local sub_dir="${1:-${AGSBX_DIR_SUB:-}}"
  local websbx_dir="${2:-${AGSBX_WEBSBX_DIR:-}}"
  local own_rc=0 ent='' base='' stop_rc=0

  _agsbx_sub_stop_managed || stop_rc=$?
  agsbx_sub_check_physical_isolation "${AGSBX_ROOT:?}" "$websbx_dir" || return 3
  local _hc_closed=''
  _agsbx_sub_assets_httpd_conf_into 'closed' _hc_closed || return 1
  if [ -d "$sub_dir" ] && [ ! -L "$sub_dir" ]; then
    _agsbx_fs_atomic_write_str "${sub_dir}/httpd.conf" 0600 "$_hc_closed" || return 1
    if [ -f "${sub_dir}/config.kv" ] && [ ! -L "${sub_dir}/config.kv" ]; then
      if agsbx_kv_load "${sub_dir}/config.kv" SUB_CLOSE_CFG 'sub_config' 1 2>/dev/null; then
        agsbx_kv_set SUB_CLOSE_CFG 'public_state' 'closed' || return 1
        agsbx_kv_write "${sub_dir}/config.kv" SUB_CLOSE_CFG 'sub_config' 1 0600 || return 1
      fi
    fi
  fi

  # Also lock down direct static file access inside any owned token directory
  own_rc=0
  agsbx_sub_tree_is_owned "$websbx_dir" || own_rc=$?
  if [ "$own_rc" -eq "${AGSBX_TRI_YES:-0}" ]; then
    for ent in "${websbx_dir}"/*; do
      [ -d "$ent" ] && [ ! -L "$ent" ] || continue
      base="${ent##*/}"
      if agsbx_sub_valid_token "$base"; then
        _agsbx_fs_atomic_write_str "${ent}/httpd.conf" 0600 "$_hc_closed" || return 1
      fi
    done
  fi
  [ "$stop_rc" -eq 0 ] || return "$stop_rc"
  return 0
}

# Step 2 (Stage 4 custom_hook `sub_state`): Write 7-field pending.kv, close public entry, atomically swap, re-verify.
# Args: $1=mode(publish|retire), $2=cand_root(for publish)
agsbx_sub_apply_cutover_tx() {
  local action="${1:-publish}"
  local cand_root="${2:-}"
  local c_sub='' c_sec='' c_web='' mode='' tok=''


  agsbx_sub_check_physical_isolation "${AGSBX_ROOT:?}" "${AGSBX_WEBSBX_DIR:?}" || return 3
  [ ! -L "${AGSBX_DIR_SUB}" ] && [ ! -L "${AGSBX_DIR_SECRETS}" ] || return 3
  case "$action" in
    publish)
      c_sub="${cand_root}/sub"
      c_sec="${cand_root}/secrets"
      c_web="${cand_root}/websbx"
      [ -f "${c_sub}/pending.kv" ] && [ -f "${c_sub}/config.kv" ] && [ -d "$c_web" ] || {
        agsbx_log_err "Step 2 cutover aborted: candidate directory incomplete (${cand_root})"
        return 1
      }
      agsbx_sub_verify_pending_state "$c_sub" "$c_sec" "$c_web" || return 3
      agsbx_kv_load "${c_sub}/config.kv" SUB_CUT_CFG 'sub_config' 1 || return 1
      _agsbx_kv_get_into SUB_CUT_CFG 'auth_mode' mode || return 1
      _agsbx_kv_get_into SUB_CUT_CFG 'token' tok || return 1

      agsbx_fs_ensure_dir "${AGSBX_DIR_SUB:?}" 0700 "${AGSBX_ROOT}" || return 1
      agsbx_fs_ensure_dir "${AGSBX_DIR_SUB_PLAIN:?}" 0700 "${AGSBX_ROOT}" || return 1
      agsbx_fs_ensure_dir "${AGSBX_DIR_SECRETS:?}" 0700 "${AGSBX_ROOT}" || return 1

      # Step 2.1: Persist 7-contract-field sub/pending.kv FIRST (marks transition pending)
      agsbx_fs_atomic_write_file "${AGSBX_FILE_SUB_PENDING:?}" 0600 < "${c_sub}/pending.kv" || return 1

      # Step 2.2: Close ALL affected public entries (service + root/token httpd.conf D:*)
      agsbx_sub_close_public_entry "${AGSBX_DIR_SUB}" "${AGSBX_WEBSBX_DIR}" || return 1

      # Step 2.3: Atomically install candidate artifacts (keeping public_state=closed & D:*)
      agsbx_fs_atomic_write_file "${AGSBX_FILE_SUB_CONFIG:?}" 0600 < "${c_sub}/config.kv" || return 1
      agsbx_fs_atomic_write_file "${AGSBX_FILE_SUB_HTTPD:?}" 0600 < "${c_sub}/httpd.conf" || return 1
      agsbx_fs_atomic_write_file "${AGSBX_FILE_SUB_GATEWAY:?}" 0700 < "${c_sub}/gateway.sh" || return 1
      agsbx_fs_atomic_write_file "${AGSBX_FILE_SUB_START:?}" 0700 < "${c_sub}/http-start.sh" || return 1

      if [ "$mode" = 'yes' ]; then
        agsbx_fs_atomic_write_file "${AGSBX_FILE_SECRET_SUB_PASS:?}" 0600 < "${c_sec}/sub.pass" || return 1
        # Keep private staging and replaced secrets inside the journaled tx tree.
        local dst_pdir="${AGSBX_DIR_SUB_PLAIN}/${tok}"
        local tmp_pdir="${AGSBX_TX_STAGING_DIR:?}/next_plain"
        local old_pdir="${AGSBX_TX_STAGING_DIR}/old_plain"
        [ ! -L "$dst_pdir" ] && [ ! -e "$old_pdir" ] && [ ! -e "$tmp_pdir" ] || return 1
        cp -a -- "${c_sub}/plain/${tok}" "$tmp_pdir" || return 1
        if [ -e "$dst_pdir" ]; then
          [ -d "$dst_pdir" ] && mv -- "$dst_pdir" "$old_pdir" || return 1
        fi
        mv -- "$tmp_pdir" "$dst_pdir" || return 1
      else
        # Switching to plain-v1: remove secrets/sub.pass immediately (snapshot holds copy for pre-commit rollback)
        agsbx_fs_safe_remove_file "${AGSBX_FILE_SECRET_SUB_PASS:?}" || return 1
      fi

      # Atomically swap $HOME/websbx (closed httpd.conf D:* inside <token>/)
      _agsbx_sub_atomic_swap_websbx "$c_web" "${AGSBX_WEBSBX_DIR:?}" "${AGSBX_TX_SNAPSHOT_DIR:?}/custom/sub_state" || return 1

      # Step 2.4: Re-verify generation, 7 pending fields, auth/payload digests & zero-symlinks
      agsbx_sub_verify_pending_state "${AGSBX_DIR_SUB}" "${AGSBX_DIR_SECRETS}" "${AGSBX_WEBSBX_DIR}" || return 1
      return 0
      ;;

    retire)
      agsbx_sub_close_public_entry "${AGSBX_DIR_SUB:-}" "${AGSBX_WEBSBX_DIR:-}" || return 1
      agsbx_fs_safe_remove_file "${AGSBX_FILE_SUB_PENDING:?}" || return 1
      agsbx_fs_safe_remove_file "${AGSBX_FILE_SUB_CONFIG:?}" || return 1
      agsbx_fs_safe_remove_file "${AGSBX_FILE_SUB_HTTPD:?}" || return 1
      agsbx_fs_safe_remove_file "${AGSBX_FILE_SUB_GATEWAY:?}" || return 1
      agsbx_fs_safe_remove_file "${AGSBX_FILE_SUB_START:?}" || return 1
      agsbx_fs_safe_remove_file "${AGSBX_FILE_SECRET_SUB_PASS:?}" || return 1
      agsbx_sub_remove_owned_tree "${AGSBX_WEBSBX_DIR:?}" || return 1
      return 0
      ;;

    *)
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

# Step 4 pre-commit rollback handler for `sub_state` custom hook.
# If prior auth consistency cannot be proven, keeps subscription CLOSED (503 / stopped)
# and returns 1 ONLY for this step so independent proxy services still recover cleanly!
agsbx_sub_restore_tx_snapshot() {
  local snap_dir="${1:-}"
  local existed='no' had_sub='no' had_pass='no' had_web='no' prev_cons='no'
  local cur_ent='' cur_base='' file digest expected label

  agsbx_sub_close_public_entry "${AGSBX_DIR_SUB:-}" "${AGSBX_WEBSBX_DIR:-}" || return 1

  if ! agsbx_fs_deepest_existing_parent "$snap_dir" >/dev/null \
    || ! agsbx_fs_check_owner_and_mode "${snap_dir}/meta.kv" file 0 \
    || ! agsbx_kv_load "${snap_dir}/meta.kv" SUB_RB_META 'sub_snapshot' 1; then
    agsbx_log_err "rollback: missing subscription snapshot metadata; keeping subscription CLOSED"
    return 1
  fi
  _agsbx_kv_get_into SUB_RB_META 'existed' existed || return 1
  _agsbx_kv_get_into SUB_RB_META 'had_sub_dir' had_sub || return 1
  _agsbx_kv_get_into SUB_RB_META 'had_sub_pass' had_pass || return 1
  _agsbx_kv_get_into SUB_RB_META 'had_websbx' had_web || return 1
  _agsbx_kv_get_into SUB_RB_META 'prev_consistent' prev_cons || return 1

  if [ "$existed" = no ] && [ "$had_sub:$had_web:$had_pass" = no:no:no ]; then
    _agsbx_sub_cleanup_swap "$snap_dir" || return 1
    agsbx_fs_safe_remove_file "${AGSBX_FILE_SUB_CONFIG:?}" || return 1
    agsbx_fs_safe_remove_file "${AGSBX_FILE_SUB_HTTPD:?}" || return 1
    agsbx_fs_safe_remove_file "${AGSBX_FILE_SUB_GATEWAY:?}" || return 1
    agsbx_fs_safe_remove_file "${AGSBX_FILE_SUB_START:?}" || return 1
    agsbx_fs_safe_remove_file "${AGSBX_FILE_SECRET_SUB_PASS:?}" || return 1
    agsbx_sub_cleanup_stale_plain '' "${AGSBX_DIR_SUB_PLAIN:-}" || return 1
    agsbx_sub_remove_owned_tree "${AGSBX_WEBSBX_DIR:?}" || return 1
    agsbx_fs_safe_remove_file "${AGSBX_FILE_SUB_PENDING:?}" || return 1
    return 0
  fi
  [ "$existed" = yes ] || return 1

  local rb_sha_out='' rb_idx=0
  local rb_rel_files=( sub/config.kv sub/gateway.sh sub/http-start.sh websbx/index.html websbx/cgi-bin/sub )
  _agsbx_fs_sha256_batch_into rb_sha_out \
    "${snap_dir}/sub/config.kv" "${snap_dir}/sub/gateway.sh" "${snap_dir}/sub/http-start.sh" \
    "${snap_dir}/websbx/index.html" "${snap_dir}/websbx/cgi-bin/sub" || return 1
  while IFS= read -r digest || [ -n "$digest" ]; do
    [ -n "$digest" ] || continue
    file="${rb_rel_files[$rb_idx]}"
    label=${file//\//_}
    _agsbx_kv_get_into SUB_RB_META "sha.${label//-/_}" expected || return 1
    [ "$digest" = "$expected" ] || return 1
    rb_idx=$(( rb_idx + 1 ))
  done <<EOF_SUB_RB_SHAS
$rb_sha_out
EOF_SUB_RB_SHAS
  [ "$rb_idx" -eq 5 ] || return 1

  # Re-verify snapshot auth consistency BEFORE restoring (never restore unprovable/corrupted auth!)
  if [ "$prev_cons" != 'yes' ] || [ "$had_sub" != 'yes' ] || [ "$had_web" != 'yes' ] \
    || ! _agsbx_sub_verify_tree_consistent "${snap_dir}/sub" "${snap_dir}/secrets" "${snap_dir}/websbx" 'open' 2>/dev/null; then
    agsbx_log_err "rollback: prior subscription auth consistency cannot be proven; keeping subscription CLOSED while independent proxies recover"
    agsbx_sub_close_public_entry "${AGSBX_DIR_SUB:-}" "${AGSBX_WEBSBX_DIR:-}" || true
    return 1
  fi

  # Restore verified snapshot artifacts
  agsbx_fs_ensure_dir "${AGSBX_DIR_SUB:?}" 0700 "${AGSBX_ROOT}" || return 1
  agsbx_fs_ensure_dir "${AGSBX_DIR_SUB_PLAIN:?}" 0700 "${AGSBX_ROOT}" || return 1
  # A crash during restore must not expose mixed generations to the boot helper.
  if ! agsbx_sub_is_pending; then
    _agsbx_fs_atomic_write_str "${AGSBX_FILE_SUB_PENDING:?}" 0600 'rollback in progress'$'\n' || return 1
  fi

  local sf=''
  for sf in config.kv httpd.conf gateway.sh http-start.sh; do
    if [ -f "${snap_dir}/sub/${sf}" ] && [ ! -L "${snap_dir}/sub/${sf}" ]; then
      local smode=0600
      case "$sf" in *.sh) smode=0700 ;; esac
      agsbx_fs_atomic_write_file "${AGSBX_DIR_SUB}/${sf}" "$smode" < "${snap_dir}/sub/${sf}" || return 1
    else
      return 1
    fi
  done

  if [ "$had_pass" = 'yes' ] && [ -f "${snap_dir}/secrets/sub.pass" ]; then
    agsbx_fs_atomic_write_file "${AGSBX_FILE_SECRET_SUB_PASS:?}" 0600 < "${snap_dir}/secrets/sub.pass" || return 1
  else
    agsbx_fs_safe_remove_file "${AGSBX_FILE_SECRET_SUB_PASS:?}" || return 1
  fi

  agsbx_sub_cleanup_stale_plain '' "${AGSBX_DIR_SUB_PLAIN}" || return 1
  if [ "$had_pass" = yes ]; then
    _agsbx_kv_get_into SUB_VER_CFG token cur_base || return 1
    cur_ent="${snap_dir}/sub/plain/${cur_base}"
    [ ! -e "${AGSBX_DIR_SUB_PLAIN}/${cur_base}" ] || return 1
    cp -a -- "$cur_ent" "${AGSBX_DIR_SUB_PLAIN}/${cur_base}" || return 1
  fi

  _agsbx_sub_atomic_swap_websbx "${snap_dir}/websbx" "${AGSBX_WEBSBX_DIR:?}" "$snap_dir" || return 1

  if ! agsbx_sub_verify_live_consistent "${AGSBX_DIR_SUB}" "${AGSBX_DIR_SECRETS}" "${AGSBX_WEBSBX_DIR}" 'no'; then
    agsbx_log_err "rollback: restored subscription failed post-restore consistency check; keeping subscription CLOSED"
    agsbx_sub_close_public_entry "${AGSBX_DIR_SUB}" "${AGSBX_WEBSBX_DIR}" || true
    return 1
  fi
  agsbx_fs_safe_remove_file "${AGSBX_FILE_SUB_PENDING:?}" || return 1
  return 0
}

# --- 8. Step 3A: Pre-Commit Restricted Loopback Acceptance ---

# Run an isolated foreground server. Probe only its own listener, with proxies disabled.
_agsbx_sub_probe_httpd() {
  local bin="$1" work="$2" token="$3" expected="$4"
  local port pid tries ok=no url supervisor
  agsbx_proc_timeout_probe || return 1
  for port in 29443 29444 29445 29446 29447; do
    # Bound the temporary server's lifetime even if the parent is killed.
    agsbx_proc_run_timeout 10 env -i PATH="$PATH" LC_ALL=C sh -c '
      printf "%s\n" "$$" > "$1" || exit 1
      shift
      exec "$@"
    ' sub-probe "${work}/pid.$port" "$bin" httpd -f -c "${work}/sub/httpd.conf" \
      -p "127.0.0.1:${port}" -h "${work}/websbx" </dev/null >/dev/null 2>&1 3>&- 8>&- 9>&- &
    supervisor=$!
    pid=''
    tries=0
    while [ "$tries" -lt 10 ] && kill -0 "$supervisor" 2>/dev/null; do
      if [ -s "${work}/pid.$port" ] && IFS= read -r pid < "${work}/pid.$port" \
        && agsbx_sys_pid_listens_port "$pid" tcp "$port"; then
        url="http://127.0.0.1:${port}/cgi-bin/sub/${token}/jhsub.txt"
        if command -v curl >/dev/null 2>&1; then
          if printf 'url = "%s"\n' "$url" | env -i PATH="$PATH" curl -q --noproxy '*' -fsS \
            --max-time 4 -K - -o "${work}/http.body" 2>/dev/null; then
            ok=yes
          fi
        # Without curl, keep the private URL off the command line. BusyBox
        # httpd answers HTTP/1.0 with a close-delimited body.
        elif printf 'GET /cgi-bin/sub/%s/jhsub.txt HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n' "$token" \
          | agsbx_proc_run_timeout 4 env -i PATH="$PATH" LC_ALL=C bash -c '
            exec 6<>"/dev/tcp/127.0.0.1/$1" || exit 1
            cat >&6 || exit 1
            IFS=" " read -r proto status rest <&6 || exit 1
            [[ "$proto" = HTTP/1.* && "$status" = 200 ]] || exit 1
            cr=$(printf "\r")
            while IFS= read -r line <&6; do
              if [ "$line" = "$cr" ] || [ -z "$line" ]; then
                exec cat <&6
              fi
            done
            exit 1
          ' sub-client "$port" > "${work}/http.body" 2>/dev/null; then
          ok=yes
        fi
        break
      fi
      tries=$(( tries + 1 ))
      sleep 0.1 2>/dev/null || sleep 1
    done
    if agsbx_proc_valid_pid "$pid" && kill -0 "$supervisor" 2>/dev/null \
      && agsbx_sys_pid_listens_port "$pid" tcp "$port"; then
      kill "$pid" 2>/dev/null || true
    fi
    wait "$supervisor" 2>/dev/null || true
    if [ "$ok" = yes ]; then
      cmp -s -- "${work}/http.body" "$expected" || return 1
      return 0
    fi
  done
  return 1
}

# Verify live swapped subscription artifacts BEFORE agsbx_tx_commit while public entry stays CLOSED.
# Checks:
# 1. 7-field pending.kv matches live config/secrets/plain/websbx (generation + digests + zero symlinks)
# 2. Live gateway.sh fails closed (503) and live http-start.sh --check refuses start while pending
# 3. Live httpd.conf and token httpd.conf are CLOSED (D:*)
# 4. Live swapped artifacts pass CGI auth/header/body and loopback HTTP verification.
agsbx_sub_verify_loopback() {
  local cand_root="${1:-}"
  local work_dir='' tok='' mode='' fmt='' has_clmi='no' httpd_bin=''
  local plain_jh='' pub_jh='' plain_clmi='' pub_clmi='' old_pass_f=''
  local v_sub='' v_web=''

  # 1. Re-verify 7-field pending.kv against live files
  agsbx_sub_verify_pending_state "${AGSBX_DIR_SUB:?}" "${AGSBX_DIR_SECRETS:?}" "${AGSBX_WEBSBX_DIR:?}" || return 1
  cmp -s -- "${cand_root}/sub/pending.kv" "$AGSBX_FILE_SUB_PENDING" || return 1
  cmp -s -- "${cand_root}/sub/config.kv" "$AGSBX_FILE_SUB_CONFIG" || return 1
  cmp -s -- "${cand_root}/sub/http-start.sh" "$AGSBX_FILE_SUB_START" || return 1
  cmp -s -- "${cand_root}/sub/gateway.sh" "$AGSBX_FILE_SUB_GATEWAY" || return 1
  cmp -s -- "${cand_root}/websbx/cgi-bin/sub" "${AGSBX_WEBSBX_DIR}/cgi-bin/sub" || return 1

  agsbx_kv_load "${AGSBX_FILE_SUB_CONFIG:?}" SUB_V3_CFG 'sub_config' 1 || return 1
  _agsbx_kv_get_into SUB_V3_CFG 'token' tok || return 1
  _agsbx_kv_get_into SUB_V3_CFG 'auth_mode' mode || return 1
  _agsbx_kv_get_into SUB_V3_CFG 'format' fmt || return 1
  _agsbx_kv_get_into SUB_V3_CFG 'has_clmi' has_clmi || has_clmi='no'

  work_dir=$(mktemp -d "${AGSBX_TX_STAGING_DIR:?}/.agsbx-sub-loopv.XXXXXX") || return 1
  chmod 0700 -- "$work_dir" || { rm -rf -- "$work_dir"; return 1; }

  # 2. Prove live public CGI returns 503 and live boot helper refuses start while pending.kv exists
  if ! _agsbx_sub_invoke_cgi "${AGSBX_FILE_SUB_GATEWAY:?}" GET "/${tok}/jhsub.txt" "$work_dir" '' '' \
    || ! _agsbx_sub_cgi_hdr_has "${work_dir}/cgi.hdr" 'Status: 503 Service Unavailable'; then
    rm -rf -- "$work_dir"
    agsbx_log_err "Step 3 verification failed: live gateway.sh did not return 503 while pending.kv exists"
    return 1
  fi
  if "${AGSBX_FILE_SUB_START:?}" --check >/dev/null 2>&1; then
    rm -rf -- "$work_dir"
    agsbx_log_err "Step 3 verification failed: live http-start.sh --check did not fail closed while pending.kv exists"
    return 1
  fi

  # 3. Verify LIVE swapped secrets, sub/plain/, and $HOME/websbx/ via restricted loopback open-view
  v_sub="${work_dir}/sub"
  v_web="${work_dir}/websbx"
  mkdir -p -- "$v_sub" "$v_web" "${v_web}/cgi-bin" "${v_web}/${tok}" && chmod 0700 -- "$v_sub" "$v_web" "${v_web}/cgi-bin" "${v_web}/${tok}" || { rm -rf -- "$work_dir"; return 1; }

  # Point open-view config directly at live swapped secrets/sub.pass & live sub/plain/ & live websbx payloads
  local _hc_open=''
  _agsbx_sub_assets_httpd_conf_into "$fmt" _hc_open || { rm -rf -- "$work_dir"; return 1; }
  agsbx_kv_set SUB_V3_CFG 'public_state' 'open' || { rm -rf -- "$work_dir"; return 1; }
  agsbx_kv_write "${v_sub}/config.kv" SUB_V3_CFG 'sub_config' 1 0600 || { rm -rf -- "$work_dir"; return 1; }
  _agsbx_fs_atomic_write_str "${v_sub}/httpd.conf" 0600 "$_hc_open" || { rm -rf -- "$work_dir"; return 1; }
  _agsbx_fs_atomic_write_str "${v_web}/${tok}/httpd.conf" 0600 "$_hc_open" || { rm -rf -- "$work_dir"; return 1; }
  cp -p -- "${AGSBX_WEBSBX_DIR}/.airgosbx-subscription" "${v_web}/.airgosbx-subscription" || { rm -rf -- "$work_dir"; return 1; }
  cp -p -- "${AGSBX_WEBSBX_DIR}/index.html" "${v_web}/index.html" || { rm -rf -- "$work_dir"; return 1; }
  cp -p -- "${AGSBX_WEBSBX_DIR}/${tok}/jhsub.txt" "${v_web}/${tok}/jhsub.txt" || { rm -rf -- "$work_dir"; return 1; }
  [ "$has_clmi" != 'yes' ] || cp -p -- "${AGSBX_WEBSBX_DIR}/${tok}/clmi.yaml" "${v_web}/${tok}/clmi.yaml" || { rm -rf -- "$work_dir"; return 1; }
  if [ "$mode" = 'yes' ]; then
    mkdir -p -- "${v_sub}/plain/${tok}" && chmod 0700 -- "${v_sub}/plain" "${v_sub}/plain/${tok}"
    cp -p -- "${AGSBX_DIR_SUB_PLAIN}/${tok}/jhsub.txt" "${AGSBX_DIR_SUB_PLAIN}/${tok}/jhsub.txt.sha256" \
      "${AGSBX_DIR_SUB_PLAIN}/${tok}/password.sha256" "${AGSBX_DIR_SUB_PLAIN}/${tok}/.complete" \
      "${v_sub}/plain/${tok}/" || { rm -rf -- "$work_dir"; return 1; }
    [ "$has_clmi" != 'yes' ] || cp -p -- "${AGSBX_DIR_SUB_PLAIN}/${tok}/clmi.yaml" "${AGSBX_DIR_SUB_PLAIN}/${tok}/clmi.yaml.sha256" "${v_sub}/plain/${tok}/" || { rm -rf -- "$work_dir"; return 1; }
  fi

  # Bind restricted verification gateway directly to LIVE ${AGSBX_DIR_SECRETS}
  agsbx_sub_assets_gateway_handler "$v_sub" "${AGSBX_DIR_SECRETS}" "$v_web" | agsbx_fs_atomic_write_file "${v_sub}/gateway.sh" 0700 || { rm -rf -- "$work_dir"; return 1; }
  agsbx_sub_assets_cgi_wrapper "${v_sub}/gateway.sh" | agsbx_fs_atomic_write_file "${v_web}/cgi-bin/sub" 0700 || { rm -rf -- "$work_dir"; return 1; }

  pub_jh="${AGSBX_WEBSBX_DIR}/${tok}/jhsub.txt"
  plain_jh="$pub_jh"
  [ "$mode" != 'yes' ] || plain_jh="${AGSBX_DIR_SUB_PLAIN}/${tok}/jhsub.txt"
  if [ "$has_clmi" = 'yes' ]; then
    pub_clmi="${AGSBX_WEBSBX_DIR}/${tok}/clmi.yaml"
    plain_clmi="$pub_clmi"
    [ "$mode" != 'yes' ] || plain_clmi="${AGSBX_DIR_SUB_PLAIN}/${tok}/clmi.yaml"
  fi
  if [ -n "${AGSBX_TX_SNAPSHOT_DIR:-}" ] && [ -f "${AGSBX_TX_SNAPSHOT_DIR}/custom/sub_state/secrets/sub.pass" ]; then
    old_pass_f="${AGSBX_TX_SNAPSHOT_DIR}/custom/sub_state/secrets/sub.pass"
  fi

  if ! _agsbx_sub_verify_cgi_matrix "${v_sub}/gateway.sh" "$tok" "$mode" "$fmt" \
    "$pub_jh" "$plain_jh" "${AGSBX_FILE_SECRET_SUB_PASS}" "$old_pass_f" "$pub_clmi" "$plain_clmi"; then
    rm -rf -- "$work_dir"
    agsbx_log_err "Step 3 restricted loopback CGI verification failed against live swapped artifacts"
    return 1
  fi

  # 4. A missing response or a failed bind cannot count as acceptance.
  if ! httpd_bin=$(agsbx_sub_find_httpd_binary) \
    || ! _agsbx_sub_probe_httpd "$httpd_bin" "$work_dir" "$tok" "$pub_jh"; then
    rm -rf -- "$work_dir"
    agsbx_log_err "restricted subscription HTTP verification failed"
    return 1
  fi

  rm -rf -- "$work_dir"
  return 0
}

# --- 9. Step 3B: Post-Commit Finalize Open Hook & Service Health ---

# Verify sub_httpd service active, live PID, and listening on 127.0.0.1:<backend_port>
agsbx_sub_health_check() {
  local insp_rc=0 active_st='' main_pid='' starttime='' bport='' listen_rc=0

  agsbx_sub_verify_live_consistent "${AGSBX_DIR_SUB:?}" "${AGSBX_DIR_SECRETS:?}" "${AGSBX_WEBSBX_DIR:?}" 'yes' || return 1
  agsbx_kv_load "${AGSBX_FILE_SUB_CONFIG:?}" SUB_HLTH_CFG 'sub_config' 1 || return 1
  _agsbx_kv_get_into SUB_HLTH_CFG 'backend_port' bport || return 1

  agsbx_svc_inspect 'sub_httpd' SUB_HLTH_SVC || insp_rc=$?
  if [ "$insp_rc" -ne 0 ]; then
    agsbx_log_err "sub_httpd health check failed: cannot inspect service state"
    return 1
  fi
  _agsbx_kv_get_into SUB_HLTH_SVC 'active_state' active_st || active_st='unknown'
  _agsbx_kv_get_into SUB_HLTH_SVC 'main_pid' main_pid || main_pid='0'
  _agsbx_kv_get_into SUB_HLTH_SVC 'starttime' starttime || starttime=''

  if [ "$active_st" != 'active' ] || ! agsbx_proc_valid_pid "$main_pid" || [ -z "$starttime" ]; then
    agsbx_log_err "sub_httpd health check failed: active=${active_st}, pid=${main_pid}"
    return 1
  fi
  agsbx_sys_pid_listens_port "$main_pid" tcp "$bport" || listen_rc=$?
  if [ "$listen_rc" -ne 0 ]; then
    agsbx_log_err "sub_httpd health check failed: PID ${main_pid} not listening on tcp/${bport} (rc=${listen_rc})"
    return 1
  fi
  return 0
}

# Re-close using the pending record from this transaction's verified candidate.
_agsbx_sub_reclose_after_finalize_failure() {
  local pending="${1:-}" rc=0
  agsbx_fs_atomic_write_file "${AGSBX_FILE_SUB_PENDING:?}" 0600 < "$pending" || rc=1
  agsbx_sub_close_public_entry || rc=1
  return "$rc"
}

# Reconcile an interrupted open against the committed candidate. Only the two
# access policies and public_state may be partially updated on a retry.
_agsbx_sub_prepare_finalize() {
  local tx_dir="$1" candidate="$1/staging/sub_cand" tok='' asset='' state=''
  local pending="${candidate}/sub/pending.kv"
  agsbx_svc_unit_is_managed sub_httpd || return 1
  agsbx_fs_deepest_existing_parent "$AGSBX_DIR_SUB" >/dev/null || return 1
  agsbx_fs_deepest_existing_parent "$AGSBX_DIR_SECRETS" >/dev/null || return 1
  agsbx_sub_verify_pending_state "${candidate}/sub" "${candidate}/secrets" "${candidate}/websbx" || return 1
  if agsbx_sub_is_pending; then
    agsbx_sub_pending_load "$AGSBX_FILE_SUB_PENDING" SUB_RETRY_PENDING || return 1
    cmp -s -- "$pending" "$AGSBX_FILE_SUB_PENDING" || return 1
  fi
  agsbx_kv_load "$AGSBX_FILE_SUB_CONFIG" SUB_RETRY 'sub_config' 1 || return 1
  _agsbx_kv_get_into SUB_RETRY token tok && agsbx_sub_valid_token "$tok" || return 1
  _agsbx_kv_get_into SUB_RETRY public_state state || return 1
  case "$state" in open|closed) ;; *) return 1 ;; esac
  agsbx_kv_set SUB_RETRY public_state closed || return 1
  agsbx_kv_write "${tx_dir}/staging/sub_retry.kv" SUB_RETRY sub_config 1 0600 || return 1
  cmp -s -- "${tx_dir}/staging/sub_retry.kv" "${candidate}/sub/config.kv" || return 1
  for asset in sub/gateway.sh sub/http-start.sh; do
    cmp -s -- "${candidate}/${asset}" "${AGSBX_ROOT}/${asset}" || return 1
  done
  for asset in index.html cgi-bin/sub; do
    cmp -s -- "${candidate}/websbx/${asset}" "${AGSBX_WEBSBX_DIR}/${asset}" || return 1
  done
  _agsbx_sub_reclose_after_finalize_failure "$pending" || return 1
  agsbx_sub_verify_pending_state || return 1
}

agsbx_sub_tx_finalize_hook() {
  local tx_id="${1:-}" tx_dir="${2:-}" committed=''
  local tok='' mode='' fmt='' keep='' pend_bak='' start_rc=0 retries=0 max_r="${AGSBX_HEALTH_RETRY_MAX:-5}"
  local r_int="${AGSBX_HEALTH_RETRY_INTERVAL:-1}" re_pos='^[1-9][0-9]*$'

  agsbx_lock_is_held exclusive && agsbx_tx_valid_id "$tx_id" || return 1
  [ "$tx_dir" = "${AGSBX_DIR_TX:?}/${tx_id}" ] && [ ! -L "$tx_dir" ] || return 1
  agsbx_install_json_read SUB_COMMIT && _agsbx_kv_get_into SUB_COMMIT last_tx_id committed || return 1
  [ "$committed" = "$tx_id" ] || return 1
  agsbx_sub_check_physical_isolation "$AGSBX_ROOT" "$AGSBX_WEBSBX_DIR" || return 1
  if [ -f "${tx_dir}/staging/sub_retire.flag" ] && [ ! -L "${tx_dir}/staging/sub_retire.flag" ]; then
    [ ! -e "${tx_dir}/staging/sub_cand" ] && ! agsbx_sub_is_pending || return 1
    [ ! -e "$AGSBX_FILE_SUB_CONFIG" ] && [ ! -L "$AGSBX_FILE_SUB_CONFIG" ] || return 1
    [ ! -e "$AGSBX_FILE_SECRET_SUB_PASS" ] && [ ! -L "$AGSBX_FILE_SECRET_SUB_PASS" ] || return 1
    [ ! -e "$AGSBX_WEBSBX_DIR" ] && [ ! -L "$AGSBX_WEBSBX_DIR" ] || return 1
    agsbx_sub_cleanup_stale_plain '' "${AGSBX_DIR_SUB_PLAIN}"
    return $?
  fi

  pend_bak="${tx_dir}/staging/sub_cand/sub/pending.kv"
  if ! _agsbx_sub_prepare_finalize "$tx_dir"; then
    agsbx_sub_close_public_entry || agsbx_log_err "could not confirm subscription shutdown"
    agsbx_log_err "subscription finalize refused: cannot verify committed generation"
    return 1
  fi
  agsbx_kv_load "${AGSBX_FILE_SUB_CONFIG:?}" SUB_FIN_CFG 'sub_config' 1 || return 1
  _agsbx_kv_get_into SUB_FIN_CFG 'token' tok || return 1
  _agsbx_kv_get_into SUB_FIN_CFG 'auth_mode' mode || return 1
  _agsbx_kv_get_into SUB_FIN_CFG 'format' fmt || return 1
  [ "$mode" != yes ] || keep="$tok"
  agsbx_sub_cleanup_stale_plain "$keep" "${AGSBX_DIR_SUB_PLAIN}" || return 1

  # Open httpd.conf, flip public_state=open, remove sub/pending.kv, verify offline boot helper, start sub_httpd
  local _hc_open=''
  if ! _agsbx_sub_assets_httpd_conf_into "$fmt" _hc_open \
    || ! _agsbx_fs_atomic_write_str "${AGSBX_FILE_SUB_HTTPD:?}" 0600 "$_hc_open" \
    || ! _agsbx_fs_atomic_write_str "${AGSBX_WEBSBX_DIR}/${tok}/httpd.conf" 0600 "$_hc_open" \
    || ! agsbx_kv_set SUB_FIN_CFG 'public_state' 'open' \
    || ! agsbx_kv_write "${AGSBX_FILE_SUB_CONFIG}" SUB_FIN_CFG 'sub_config' 1 0600 \
    || ! agsbx_fs_safe_remove_file "${AGSBX_FILE_SUB_PENDING:?}" \
    || ! "${AGSBX_FILE_SUB_START:?}" --check >/dev/null 2>&1; then
    _agsbx_sub_reclose_after_finalize_failure "$pend_bak" || agsbx_log_err "subscription re-close failed"
    agsbx_log_err "post-commit finalize failed preparing open subscription state (re-closed fail-closed)"
    return 1
  fi

  agsbx_svc_enable 'sub_httpd' || {
    _agsbx_sub_reclose_after_finalize_failure "$pend_bak" || agsbx_log_err "subscription re-close failed"
    agsbx_log_err "post-commit finalize failed enabling sub_httpd (re-closed fail-closed)"
    return 1
  }

  agsbx_svc_start 'sub_httpd' || start_rc=$?
  if [ "$start_rc" -ne 0 ]; then
    _agsbx_sub_reclose_after_finalize_failure "$pend_bak" || agsbx_log_err "subscription re-close failed"
    agsbx_log_err "post-commit finalize failed starting sub_httpd (rc=${start_rc}; re-closed fail-closed; retry 'agsbx tx recover')"
    return 1
  fi

  [[ "$max_r" =~ $re_pos ]] || max_r=5
  [[ "$r_int" =~ $re_pos ]] || r_int=1
  local h_ok='no'
  while [ "$retries" -lt "$max_r" ]; do
    retries=$(( retries + 1 ))
    if agsbx_sub_health_check; then
      h_ok='yes'
      break
    fi
    if [ "$retries" -lt "$max_r" ]; then
      sleep "$r_int" 2>/dev/null || true
    fi
  done
  if [ "$h_ok" != 'yes' ]; then
    _agsbx_sub_reclose_after_finalize_failure "$pend_bak" || agsbx_log_err "subscription re-close failed"
    agsbx_log_err "post-commit finalize: sub_httpd failed health check after start (re-closed fail-closed)"
    return 1
  fi

  # The verified generation is now live.
  return 0
}

# --- 10. Uninstall Helper & S5.2 / Argo Sync Handoff Interfaces ---

# Safely clean $HOME/websbx during `clear-deploy` / `del` (preserves unmanaged/foreign docroot)
agsbx_sub_uninstall_websbx() {
  local own_rc=0 gen='' marker=''
  agsbx_sub_check_physical_isolation "$AGSBX_ROOT" "$AGSBX_WEBSBX_DIR" || return 3
  agsbx_sub_tree_is_owned "${AGSBX_WEBSBX_DIR:-}" || own_rc=$?
  case "$own_rc" in
    1) return 0 ;;
    0)
      agsbx_kv_load "$AGSBX_FILE_SUB_CONFIG" SUB_DELETE sub_config 1 || return 3
      _agsbx_kv_get_into SUB_DELETE generation gen && agsbx_sub_valid_generation "$gen" || return 3
      marker=$(sed -n '2p' "${AGSBX_WEBSBX_DIR}/.airgosbx-subscription") || return 3
      [ "$marker" = "generation=$gen" ] || return 3
      agsbx_sub_remove_owned_tree "${AGSBX_WEBSBX_DIR}"
      ;;
    *) return "${AGSBX_TRI_FOREIGN:-3}" ;;
  esac
}

# S5.2 & R3-19 Handoff Interface: Atomically republish updated payloads (e.g. refreshed jh.txt or
# S5.2 export/clmi.yaml) using the existing committed token, password, mode, and ports through
# the full 4-step state machine. Refuses mutation while sub/pending.kv exists (R3-06).
# Args: $1=jh_src(default export/jh.txt), $2=clmi_src(optional; empty omits clmi.yaml)
agsbx_sub_republish_committed() {
  local lock_owned=no rc=0
  if ! agsbx_lock_is_held exclusive; then
    agsbx_lock_acquire exclusive || return $?
    lock_owned=yes
  fi
  _agsbx_sub_republish_locked "$@" || rc=$?
  [ "$lock_owned" != yes ] || agsbx_lock_release
  return "$rc"
}

_agsbx_sub_republish_locked() {
  local jh_src="${1:-${AGSBX_DIR_EXPORT:-}/jh.txt}"
  local clmi_src="${2:-}"
  local mode='' fmt='' suite='' tok='' pub_port='' back_port='' sni='' tls_prov='' httpd_bin=''
  local pass_src='none' cand_dir='' rc=0

  if agsbx_sub_is_pending "${AGSBX_DIR_SUB:-}"; then
    agsbx_log_err "refusing subscription republish while sub/pending.kv exists (R3-06)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ ! -e "${AGSBX_FILE_SUB_CONFIG:-}" ] && [ ! -L "${AGSBX_FILE_SUB_CONFIG:-}" ]; then
    return 0
  fi
  agsbx_sub_check_physical_isolation "${AGSBX_ROOT:?}" "${AGSBX_WEBSBX_DIR:?}" || return 3
  if ! agsbx_sub_verify_live_consistent "${AGSBX_DIR_SUB}" "${AGSBX_DIR_SECRETS}" "${AGSBX_WEBSBX_DIR}" 'yes'; then
    agsbx_sub_close_public_entry "${AGSBX_DIR_SUB}" "${AGSBX_WEBSBX_DIR}" || true
    agsbx_log_err "subscription auth/state inconsistent during republish; closed public entry fail-closed (R3-05)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_kv_load "${AGSBX_FILE_SUB_CONFIG}" SUB_REPUB_CFG 'sub_config' 1 || return 3
  _agsbx_kv_get_into SUB_REPUB_CFG 'auth_mode' mode || return 3
  _agsbx_kv_get_into SUB_REPUB_CFG 'format' fmt || return 3
  _agsbx_kv_get_into SUB_REPUB_CFG 'cipher_suite' suite || return 3
  _agsbx_kv_get_into SUB_REPUB_CFG 'token' tok || return 3
  _agsbx_kv_get_into SUB_REPUB_CFG 'public_port' pub_port || return 3
  _agsbx_kv_get_into SUB_REPUB_CFG 'backend_port' back_port || return 3
  _agsbx_kv_get_into SUB_REPUB_CFG 'sni' sni || sni=''
  _agsbx_kv_get_into SUB_REPUB_CFG 'tls_provider' tls_prov || tls_prov='singbox'

  httpd_bin=$(agsbx_sub_find_httpd_binary) || return $?
  [ "$mode" != 'yes' ] || { agsbx_sub_check_aes_v1_capable || return $?; pass_src='preserved'; }

  agsbx_kv_clear SUB_REPUB_PLAN || return 1
  agsbx_kv_set SUB_REPUB_PLAN 'auth_mode' "$mode" || return 1
  agsbx_kv_set SUB_REPUB_PLAN 'cipher_suite' "$suite" || return 1
  agsbx_kv_set SUB_REPUB_PLAN 'format' "$fmt" || return 1
  agsbx_kv_set SUB_REPUB_PLAN 'httpd_bin' "$httpd_bin" || return 1
  agsbx_kv_set SUB_REPUB_PLAN 'pass_source' "$pass_src" || return 1
  agsbx_kv_set SUB_REPUB_PLAN 'token' "$tok" || return 1

  # Use the same durable commit decision and recovery path as install/rep.
  agsbx_install_json_read SUB_REPUB_INST || return 3
  agsbx_svc_unit_is_managed sub_httpd || return 3
  agsbx_tx_begin sub_republish || return $?
  cand_dir="${AGSBX_TX_STAGING_DIR}/sub_cand"
  agsbx_tx_advance_stage STAGE_1_PREFLIGHT \
    && agsbx_tx_advance_stage STAGE_2_PREPARE \
    && agsbx_sub_stage_and_verify_candidate "$cand_dir" SUB_REPUB_PLAN "$jh_src" "$clmi_src" \
      "$pub_port" "$back_port" "$sni" "$tls_prov" \
    && agsbx_tx_advance_stage STAGE_3_SNAPSHOT \
    && agsbx_tx_snapshot_service svc_sub_httpd sub_httpd \
    && agsbx_tx_snapshot_custom sub_state sub_state \
    && agsbx_tx_advance_stage STAGE_4_CUTOVER \
    && agsbx_tx_apply_service_action svc_sub_httpd sub_httpd stop \
    && agsbx_tx_apply_custom sub_state sub_state publish "$cand_dir" \
    && agsbx_tx_advance_stage STAGE_5_VERIFY \
    && agsbx_sub_verify_loopback "$cand_dir" || rc=$?
  if [ "$rc" -eq 0 ] && ! agsbx_tx_signal_caught >/dev/null; then
    agsbx_tx_commit || rc=$?
  else
    [ "$rc" -ne 0 ] || rc=1
  fi
  if [ "$rc" -ne 0 ]; then
    agsbx_tx_abort sub_republish_failed "$rc"
    return $?
  fi
  agsbx_tx_finalize agsbx_sub_tx_finalize_hook
}

# R3-19 hook invoked automatically by src/domain/argo.sh after temporary Argo trycloudflare domain sync
agsbx_sub_refresh_after_argo_sync() {
  local clmi_path=''
  if [ -f "${AGSBX_DIR_EXPORT:-}/clmi.yaml" ] && [ ! -L "${AGSBX_DIR_EXPORT:-}/clmi.yaml" ] && [ -s "${AGSBX_DIR_EXPORT:-}/clmi.yaml" ]; then
    clmi_path="${AGSBX_DIR_EXPORT}/clmi.yaml"
  fi
  agsbx_sub_republish_committed "${AGSBX_DIR_EXPORT:-}/jh.txt" "$clmi_path"
}

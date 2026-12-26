# Airgosbx dev2 — L1 Transactional KV1 Engine (bijective _u/_d, zero eval/source)

[ -n "${_AGSBX_MOD_LIB_KV_LOADED:-}" ] && return 0
_AGSBX_MOD_LIB_KV_LOADED=1

_agsbx_kv_valid_ns() {
  local ns="${1:-}"
  local re='^[A-Z][A-Z0-9_]*$'
  [[ "$ns" =~ $re ]]
}

agsbx_kv_valid_key() {
  local key="${1:-}"
  local re='^[a-z][a-z0-9_.]*$'
  [[ "$key" =~ $re ]]
}

# Internal *_into helpers avoid per-key subshells. The last argument is always
# a literal caller-local variable name, never a name taken from a KV file.
_agsbx_kv_encode_key_into() {
  local key="${1:-}"
  local out
  agsbx_kv_valid_key "$key" || return 1
  out="${key//_/_u}"
  printf -v "$2" '%s' "${out//./_d}"
}

# Bijective key encoder: '_' -> '_u' first, then '.' -> '_d' (eliminates a._b vs a_.b collision)
agsbx_kv_encode_key() {
  local enc
  _agsbx_kv_encode_key_into "${1:-}" enc || return 1
  printf '%s\n' "$enc"
}

# Left-to-right inverse decoder for bijective _u/_d encoding (chunked prefix jump, zero per-char loop)
_agsbx_kv_decode_key_into() {
  local enc="${1:-}"
  local out='' rest next
  [ -n "$enc" ] || return 1
  case "$enc" in
    *_*)
      rest="$enc"
      while [ -n "$rest" ]; do
        case "$rest" in
          *_*)
            out="${out}${rest%%_*}"
            rest="${rest#*_}"
            [ -n "$rest" ] || return 1
            next="${rest:0:1}"
            rest="${rest:1}"
            case "$next" in
              u) out="${out}_" ;;
              d) out="${out}." ;;
              *) return 1 ;;
            esac
            ;;
          *)
            out="${out}${rest}"
            rest=''
            ;;
        esac
      done
      ;;
    *)
      out="$enc"
      ;;
  esac
  agsbx_kv_valid_key "$out" || return 1
  printf -v "$2" '%s' "$out"
}

agsbx_kv_decode_key() {
  local raw_key
  _agsbx_kv_decode_key_into "${1:-}" raw_key || return 1
  printf '%s\n' "$raw_key"
}

# Clear every variable in namespace without eval
agsbx_kv_clear() {
  local ns="${1:-}"
  local list_var keys enc val_var set_var
  _agsbx_kv_valid_ns "$ns" || return 1
  list_var="_AGSBX_KV_KEYS_${ns}"
  keys="${!list_var:-}"
  if [ -n "$keys" ]; then
    while IFS= read -r enc; do
      [ -n "$enc" ] || continue
      val_var="_AGSBX_KV_V_${ns}__${enc}"
      set_var="_AGSBX_KV_S_${ns}__${enc}"
      unset -v "$val_var" "$set_var"
    done <<EOF_KV_KEYS
$keys
EOF_KV_KEYS
  fi
  unset -v "$list_var" "_AGSBX_KV_SCHEMA_${ns}" "_AGSBX_KV_VER_${ns}"
  return 0
}

agsbx_kv_has() {
  local ns="${1:-}"
  local key="${2:-}"
  local enc set_var
  _agsbx_kv_valid_ns "$ns" || return 1
  _agsbx_kv_encode_key_into "$key" enc || return 1
  set_var="_AGSBX_KV_S_${ns}__${enc}"
  [ "${!set_var:-}" = '1' ]
}

agsbx_kv_set() {
  local ns="${1:-}"
  local key="${2:-}"
  local val="${3:-}"
  local enc val_var set_var list_var cur_keys rc_ctrl
  _agsbx_kv_valid_ns "$ns" || return 1
  _agsbx_kv_encode_key_into "$key" enc || return 1
  rc_ctrl=0
  agsbx_str_has_ctrl "$val" || rc_ctrl=$?
  [ "$rc_ctrl" -eq 1 ] || return 1
  val_var="_AGSBX_KV_V_${ns}__${enc}"
  set_var="_AGSBX_KV_S_${ns}__${enc}"
  list_var="_AGSBX_KV_KEYS_${ns}"
  if [ "${!set_var:-}" != '1' ]; then
    cur_keys="${!list_var:-}"
    if [ -n "$cur_keys" ]; then
      printf -v "$list_var" '%s\n%s' "$cur_keys" "$enc"
    else
      printf -v "$list_var" '%s' "$enc"
    fi
    printf -v "$set_var" '%s' '1'
  fi
  printf -v "$val_var" '%s' "$val"
  return 0
}

_agsbx_kv_get_into() {
  local _kv_ns="${1:-}"
  local _kv_key="${2:-}"
  local _kv_enc _kv_vvar _kv_svar
  _agsbx_kv_valid_ns "$_kv_ns" || return 1
  _agsbx_kv_encode_key_into "$_kv_key" _kv_enc || return 1
  _kv_svar="_AGSBX_KV_S_${_kv_ns}__${_kv_enc}"
  [ "${!_kv_svar:-}" = '1' ] || return 1
  _kv_vvar="_AGSBX_KV_V_${_kv_ns}__${_kv_enc}"
  printf -v "$3" '%s' "${!_kv_vvar:-}"
}

# Populates $4 with key value if present, otherwise $3 (default); zero subshells.
_agsbx_kv_get_or_into() {
  if ! _agsbx_kv_get_into "${1:-}" "${2:-}" "$4"; then
    printf -v "$4" '%s' "${3:-}"
  fi
  return 0
}

# Prints value (even empty string) and returns 0 if key exists; returns 1 if absent
agsbx_kv_get() {
  local val
  _agsbx_kv_get_into "${1:-}" "${2:-}" val || return 1
  printf '%s\n' "$val"
  return 0
}

# Idempotently remove a single key from namespace without eval
agsbx_kv_unset() {
  local ns="${1:-}"
  local key="${2:-}"
  local enc val_var set_var list_var cur_keys item new_keys='' nl
  _agsbx_kv_valid_ns "$ns" || return 1
  _agsbx_kv_encode_key_into "$key" enc || return 1
  val_var="_AGSBX_KV_V_${ns}__${enc}"
  set_var="_AGSBX_KV_S_${ns}__${enc}"
  list_var="_AGSBX_KV_KEYS_${ns}"
  if [ "${!set_var:-}" != '1' ]; then
    return 0
  fi
  unset -v "$val_var" "$set_var"
  cur_keys="${!list_var:-}"
  nl='
'
  if [ -n "$cur_keys" ]; then
    while IFS= read -r item; do
      [ -n "$item" ] || continue
      [ "$item" != "$enc" ] || continue
      if [ -n "$new_keys" ]; then
        new_keys="${new_keys}${nl}${item}"
      else
        new_keys="$item"
      fi
    done <<EOF_KV_UNSET
$cur_keys
EOF_KV_UNSET
  fi
  if [ -n "$new_keys" ]; then
    printf -v "$list_var" '%s' "$new_keys"
  else
    unset -v "$list_var"
  fi
  return 0
}

agsbx_kv_set_b64() {
  local ns="${1:-}"
  local key="${2:-}"
  local raw="${3:-}"
  local encoded=''
  case "$key" in
    *_b64) ;;
    *) return 1 ;;
  esac
  _agsbx_enc_b64_str_into "$raw" encoded || return 1
  agsbx_kv_set "$ns" "$key" "$encoded"
}

agsbx_kv_get_b64() {
  local ns="${1:-}"
  local key="${2:-}"
  local encoded=''
  case "$key" in
    *_b64) ;;
    *) return 1 ;;
  esac
  _agsbx_kv_get_into "$ns" "$key" encoded || return 1
  printf '%s' "$encoded" | agsbx_dec_b64_raw
}

# Transactional KV1 loader: validates entire file in staging before exposing to target namespace
agsbx_kv_load() {
  local file="${1:-}"
  local ns="${2:-}"
  local expected_schema="${3:-}"
  local expected_ver="${4:-}"
  local stage_ns='AGSBX_INTERNAL_STAGE'
  local header_re='^# AIRGOSBX_KV_V1 schema=([a-z][a-z0-9_.-]*) version=([1-9][0-9]*)$'
  local line lineno=0 file_schema file_ver raw_key raw_val
  local rc_nul rc_ctrl stage_keys='' enc set_var val_var nl
  nl='
'

  _agsbx_kv_valid_ns "$ns" || return 1
  [ "$ns" != "$stage_ns" ] || return 1
  [ -n "$file" ] && [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 1

  rc_nul=0
  agsbx_file_has_nul_or_cr "$file" || rc_nul=$?
  [ "$rc_nul" -eq 1 ] || return 1

  agsbx_kv_clear "$stage_ns" || return 1

  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$(( lineno + 1 ))
    if [ "$lineno" -eq 1 ]; then
      if ! [[ "$line" =~ $header_re ]]; then
        agsbx_kv_clear "$stage_ns"
        return 1
      fi
      file_schema="${BASH_REMATCH[1]}"
      file_ver="${BASH_REMATCH[2]}"
      if [ -n "$expected_schema" ] && [ "$file_schema" != "$expected_schema" ]; then
        agsbx_kv_clear "$stage_ns"
        return 1
      fi
      if [ -n "$expected_ver" ] && [ "$file_ver" != "$expected_ver" ]; then
        agsbx_kv_clear "$stage_ns"
        return 1
      fi
      continue
    fi

    case "$line" in
      *=*)
        raw_key="${line%%=*}"
        raw_val="${line#*=}"
        ;;
      *)
        _AGSBX_KV_KEYS_AGSBX_INTERNAL_STAGE="$stage_keys"
        agsbx_kv_clear "$stage_ns"
        return 1
        ;;
    esac

    if ! _agsbx_kv_encode_key_into "$raw_key" enc; then
      _AGSBX_KV_KEYS_AGSBX_INTERNAL_STAGE="$stage_keys"
      agsbx_kv_clear "$stage_ns"
      return 1
    fi
    set_var="_AGSBX_KV_S_${stage_ns}__${enc}"
    if [ "${!set_var:-}" = '1' ]; then
      # Reject duplicate keys
      _AGSBX_KV_KEYS_AGSBX_INTERNAL_STAGE="$stage_keys"
      agsbx_kv_clear "$stage_ns"
      return 1
    fi
    rc_ctrl=0
    agsbx_str_has_ctrl "$raw_val" || rc_ctrl=$?
    if [ "$rc_ctrl" -ne 1 ]; then
      _AGSBX_KV_KEYS_AGSBX_INTERNAL_STAGE="$stage_keys"
      agsbx_kv_clear "$stage_ns"
      return 1
    fi
    val_var="_AGSBX_KV_V_${stage_ns}__${enc}"
    printf -v "$set_var" '%s' '1'
    printf -v "$val_var" '%s' "$raw_val"
    if [ -n "$stage_keys" ]; then
      stage_keys="${stage_keys}${nl}${enc}"
    else
      stage_keys="$enc"
    fi
  done < "$file"
  _AGSBX_KV_KEYS_AGSBX_INTERNAL_STAGE="$stage_keys"

  if [ "$lineno" -lt 1 ]; then
    agsbx_kv_clear "$stage_ns"
    return 1
  fi

  # Commit already-validated staged entries atomically without re-encoding or re-scanning
  agsbx_kv_clear "$ns" || { agsbx_kv_clear "$stage_ns"; return 1; }
  printf -v "_AGSBX_KV_SCHEMA_${ns}" '%s' "$file_schema"
  printf -v "_AGSBX_KV_VER_${ns}" '%s' "$file_ver"

  if [ -n "$stage_keys" ]; then
    printf -v "_AGSBX_KV_KEYS_${ns}" '%s' "$stage_keys"
    while IFS= read -r enc; do
      [ -n "$enc" ] || continue
      val_var="_AGSBX_KV_V_${stage_ns}__${enc}"
      printf -v "_AGSBX_KV_S_${ns}__${enc}" '%s' '1'
      printf -v "_AGSBX_KV_V_${ns}__${enc}" '%s' "${!val_var:-}"
    done <<EOF_STAGE_KEYS
$stage_keys
EOF_STAGE_KEYS
  fi

  agsbx_kv_clear "$stage_ns"
  return 0
}

# Atomically write namespace in deterministic LC_ALL=C key order
# Serializes and validates full payload before atomic write (prevents partial writes without pipefail)
agsbx_kv_write() {
  local file="${1:-}"
  local ns="${2:-}"
  local schema="${3:-}"
  local ver="${4:-1}"
  local mode="${5:-0600}"
  local re_schema='^[a-z][a-z0-9_.-]*$'
  local re_ver='^[1-9][0-9]*$'
  local list_var keys raw_lines sorted_keys enc raw_key val payload nl

  _agsbx_kv_valid_ns "$ns" || return 1
  [[ "$schema" =~ $re_schema ]] || return 1
  [[ "$ver" =~ $re_ver ]] || return 1

  list_var="_AGSBX_KV_KEYS_${ns}"
  keys="${!list_var:-}"
  raw_lines=''
  nl='
'
  if [ -n "$keys" ]; then
    local key_cnt=0
    while IFS= read -r enc; do
      [ -n "$enc" ] || continue
      _agsbx_kv_decode_key_into "$enc" raw_key || return 1
      key_cnt=$(( key_cnt + 1 ))
      if [ -n "$raw_lines" ]; then
        raw_lines="${raw_lines}${nl}${raw_key}"
      else
        raw_lines="$raw_key"
      fi
    done <<EOF_WRITE_KEYS
$keys
EOF_WRITE_KEYS
    if [ "$key_cnt" -le 1 ]; then
      sorted_keys="$raw_lines"
    else
      sorted_keys=$(printf '%s\n' "$raw_lines" | LC_ALL=C sort) || return 1
    fi
  else
    sorted_keys=''
  fi

  payload="${AGSBX_KV_MAGIC_PREFIX:-# AIRGOSBX_KV_V1} schema=${schema} version=${ver}${nl}"
  if [ -n "$sorted_keys" ]; then
    while IFS= read -r raw_key; do
      [ -n "$raw_key" ] || continue
      _agsbx_kv_get_into "$ns" "$raw_key" val || return 1
      payload="${payload}${raw_key}=${val}${nl}"
    done <<EOF_SORTED_KEYS
$sorted_keys
EOF_SORTED_KEYS
  fi

  _agsbx_fs_atomic_write_str "$file" "$mode" "$payload"
}

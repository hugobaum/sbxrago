# Airgosbx dev2 — L1 Encoding, Case & Control-Byte Primitives (Bash 3.2 safe)

[ -n "${_AGSBX_MOD_LIB_ENCODE_LOADED:-}" ] && return 0
_AGSBX_MOD_LIB_ENCODE_LOADED=1

_AGSBX_BASE64_DEC_FLAG=''

_agsbx_to_lower_into() {
  local LC_ALL=C
  local _enc_s="${1:-}"
  case "$_enc_s" in
    *[A-Z]*)
      _enc_s=$(printf '%sx' "$_enc_s" | LC_ALL=C tr 'A-Z' 'a-z')
      _enc_s="${_enc_s%x}"
      ;;
  esac
  printf -v "$2" '%s' "$_enc_s"
}

agsbx_to_lower() {
  local LC_ALL=C
  local _enc_s="${1:-}"
  case "$_enc_s" in
    *[A-Z]*) printf '%s' "$_enc_s" | LC_ALL=C tr 'A-Z' 'a-z' ;;
    *)       printf '%s' "$_enc_s" ;;
  esac
}

agsbx_to_upper() {
  local LC_ALL=C
  local _enc_s="${1:-}"
  case "$_enc_s" in
    *[a-z]*) printf '%s' "$_enc_s" | LC_ALL=C tr 'a-z' 'A-Z' ;;
    *)       printf '%s' "$_enc_s" ;;
  esac
}

agsbx_is_hex() {
  local val="${1:-}"
  local re='^[0-9a-fA-F]+$'
  [[ "$val" =~ $re ]]
}

# 0=ASCII control byte, 1=clean, 2=error. Check NUL on files before reading.
# The C locale keeps the Bash character class byte-oriented.
agsbx_str_has_ctrl() {
  local LC_ALL=C || return 2
  [[ "${1:-}" == *[[:cntrl:]]* ]]
}

# Tri-state NUL byte check on file: 0=YES (has NUL), 1=NO (clean), 2=ERR
agsbx_file_has_nul() {
  local LC_ALL=C || return 2
  local file="${1:-}"
  local count
  local re_num='^[0-9]+$'
  if [ -z "$file" ] || [ ! -f "$file" ] || [ -L "$file" ] || [ ! -r "$file" ]; then
    return 2
  fi
  count=$(LC_ALL=C tr -d -c '\000' < "$file" | LC_ALL=C wc -c) || return 2
  count="${count//[[:space:]]/}"
  [[ "$count" =~ $re_num ]] || return 2
  if [ "$count" -gt 0 ]; then
    return 0
  fi
  return 1
}

# Tri-state CR byte check on file: 0=YES (has \r), 1=NO (clean), 2=ERR
agsbx_file_has_cr() {
  local LC_ALL=C || return 2
  local file="${1:-}"
  local count
  local re_num='^[0-9]+$'
  if [ -z "$file" ] || [ ! -f "$file" ] || [ -L "$file" ] || [ ! -r "$file" ]; then
    return 2
  fi
  count=$(LC_ALL=C tr -d -c '\015' < "$file" | LC_ALL=C wc -c) || return 2
  count="${count//[[:space:]]/}"
  [[ "$count" =~ $re_num ]] || return 2
  if [ "$count" -gt 0 ]; then
    return 0
  fi
  return 1
}

# Tri-state combined NUL or CR byte check on file: 0=YES (has NUL or \r), 1=NO (clean), 2=ERR
agsbx_file_has_nul_or_cr() {
  local LC_ALL=C || return 2
  local file="${1:-}"
  local count
  local re_num='^[0-9]+$'
  if [ -z "$file" ] || [ ! -f "$file" ] || [ -L "$file" ] || [ ! -r "$file" ]; then
    return 2
  fi
  count=$(LC_ALL=C tr -d -c '\000\015' < "$file" | LC_ALL=C wc -c) || return 2
  count="${count//[[:space:]]/}"
  [[ "$count" =~ $re_num ]] || return 2
  if [ "$count" -gt 0 ]; then
    return 0
  fi
  return 1
}

# Lossless raw Base64 encoder (reads stdin; preserves internal/trailing newlines; no -w0)
agsbx_enc_b64_raw() {
  base64 | LC_ALL=C tr -d '\r\n'
}

# Zero-tr lossless Base64 string encoder populating $2 in parent shell
_agsbx_enc_b64_str_into() {
  local _b64_raw='' _b64_cr=$'\r' _b64_nl=$'\n'
  if [ -z "${1:-}" ]; then
    printf -v "$2" '%s' ''
    return 0
  fi
  _b64_raw=$(printf '%s' "${1}" | base64) || return 1
  _b64_raw="${_b64_raw//"$_b64_cr"/}"
  _b64_raw="${_b64_raw//"$_b64_nl"/}"
  printf -v "$2" '%s' "$_b64_raw"
  return 0
}

# Convenience single-argument lossless Base64 encoder (exact bytes, no added newline)
agsbx_enc_b64_str() {
  local _b64_out=''
  _agsbx_enc_b64_str_into "${1:-}" _b64_out || return 1
  printf '%s' "$_b64_out"
}

# Raw Base64URL encoder without padding (reads stdin)
agsbx_enc_b64url_raw() {
  base64 | LC_ALL=C tr '/+' '_-' | LC_ALL=C tr -d '=\r\n'
}

_agsbx_probe_base64_dec_flag() {
  if [ -n "$_AGSBX_BASE64_DEC_FLAG" ]; then
    return 0
  fi
  if printf 'YQ==' | base64 -d >/dev/null 2>&1; then
    _AGSBX_BASE64_DEC_FLAG='-d'
    return 0
  fi
  if printf 'YQ==' | base64 -D >/dev/null 2>&1; then
    _AGSBX_BASE64_DEC_FLAG='-D'
    return 0
  fi
  return 1
}

# Zero-tr lossless Base64 string decoder populating $2 in parent shell (caches base64 -d/-D flag)
_agsbx_dec_b64_str_into() {
  local LC_ALL=C
  local _b64_c="${1:-}" _b64_tb=$'\t' _b64_cr=$'\r' _b64_nl=$'\n' _b64_out=''
  local _b64_re='^[A-Za-z0-9+/]*={0,2}$'
  _agsbx_probe_base64_dec_flag || return 1
  _b64_c="${_b64_c// /}"
  _b64_c="${_b64_c//"$_b64_tb"/}"
  _b64_c="${_b64_c//"$_b64_cr"/}"
  _b64_c="${_b64_c//"$_b64_nl"/}"
  if [ -z "$_b64_c" ]; then
    printf -v "$2" '%s' ''
    return 0
  fi
  if [ $(( ${#_b64_c} % 4 )) -ne 0 ] || ! [[ "$_b64_c" =~ $_b64_re ]]; then
    return 1
  fi
  _b64_out=$(printf '%s' "$_b64_c" | base64 "$_AGSBX_BASE64_DEC_FLAG" && printf 'x') || return 1
  case "$_b64_out" in
    *x) printf -v "$2" '%s' "${_b64_out%x}"; return 0 ;;
    *)  return 1 ;;
  esac
}

# Lossless Base64 decoder (reads stdin, validates alphabet before decoding)
agsbx_dec_b64_raw() {
  local cleaned
  local re='^[A-Za-z0-9+/]*={0,2}$'
  _agsbx_probe_base64_dec_flag || return 1
  cleaned=$(LC_ALL=C tr -d ' \t\r\n') || return 1
  if [ -z "$cleaned" ]; then
    return 0
  fi
  if [ $(( ${#cleaned} % 4 )) -ne 0 ] || ! [[ "$cleaned" =~ $re ]]; then
    return 1
  fi
  printf '%s' "$cleaned" | base64 "$_AGSBX_BASE64_DEC_FLAG"
}

# Portable RFC 3986 percent-encoder with zero-fork fast path (mawk/gawk/BusyBox safe)
_agsbx_enc_uri_component_into() {
  local LC_ALL=C
  local _eu_raw="${1:-}"
  local _eu_re='^[A-Za-z0-9_.~-]*$'
  local _eu_out=''
  if [[ "$_eu_raw" =~ $_eu_re ]]; then
    printf -v "$2" '%s' "$_eu_raw"
    return 0
  fi
  _eu_out=$(printf '%sx' "$_eu_raw" | LC_ALL=C awk '
    BEGIN {
      for (i = 1; i < 256; i++) {
        ord[sprintf("%c", i)] = i
      }
    }
    {
      if (NR > 1) s = s "\n"
      s = s $0
    }
    END {
      s = substr(s, 1, length(s) - 1)
      out = ""
      n = length(s)
      for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (c ~ /^[A-Za-z0-9_.~-]$/) {
          out = out c
        } else {
          out = out sprintf("%%%02X", ord[c])
        }
      }
      printf "%sx", out
    }
  ') || return 1
  printf -v "$2" '%s' "${_eu_out%x}"
  return 0
}

agsbx_enc_uri_component() {
  local _eu_val=''
  _agsbx_enc_uri_component_into "${1:-}" _eu_val || return 1
  printf '%s' "$_eu_val"
}

# Portable RFC 3986 percent-decoder (rejects malformed %XX and %00 NUL; mawk/gawk/BusyBox safe)
agsbx_dec_uri_component() {
  local raw="${1:-}"
  case "$raw" in
    *%*) ;;
    *)
      printf '%s' "$raw"
      return 0
      ;;
  esac
  printf '%sx' "$raw" | LC_ALL=C awk '
    BEGIN {
      hex_l = "0123456789abcdef"
      hex_u = "0123456789ABCDEF"
      for (i = 0; i < 16; i++) {
        hv[substr(hex_l, i + 1, 1)] = i
        hv[substr(hex_u, i + 1, 1)] = i
      }
    }
    {
      if (NR > 1) s = s "\n"
      s = s $0
    }
    END {
      s = substr(s, 1, length(s) - 1)
      n = length(s)
      out = ""
      i = 1
      while (i <= n) {
        c = substr(s, i, 1)
        if (c == "%") {
          if (i + 2 > n) exit 1
          h1 = substr(s, i + 1, 1)
          h2 = substr(s, i + 2, 1)
          if (!(h1 in hv) || !(h2 in hv)) exit 1
          code = hv[h1] * 16 + hv[h2]
          if (code == 0) exit 1
          out = out sprintf("%c", code)
          i += 3
        } else {
          out = out c
          i += 1
        }
      }
      printf "%s", out
    }
  '
}

# Lossless Base64 / Base64URL decoder (reads $1 when given, else stdin; auto-pads '=' and normalizes -/_ -> +/)
agsbx_dec_b64_compat() {
  local LC_ALL=C
  local cleaned='' rem=0 _b64_tb=$'\t' _b64_cr=$'\r' _b64_nl=$'\n'
  local re='^[A-Za-z0-9+/]*={0,2}$'
  _agsbx_probe_base64_dec_flag || return 1
  if [ "$#" -ge 1 ]; then
    cleaned="${1:-}"
    cleaned="${cleaned// /}"
    cleaned="${cleaned//"$_b64_tb"/}"
    cleaned="${cleaned//"$_b64_cr"/}"
    cleaned="${cleaned//"$_b64_nl"/}"
    cleaned="${cleaned//_//}"
    cleaned="${cleaned//-/+}"
  else
    cleaned=$(LC_ALL=C tr -d ' \t\r\n' | LC_ALL=C tr '_-' '/+') || return 1
  fi
  if [ -z "$cleaned" ]; then
    return 0
  fi
  rem=$(( ${#cleaned} % 4 ))
  case "$rem" in
    0) ;;
    2) cleaned="${cleaned}==" ;;
    3) cleaned="${cleaned}=" ;;
    *) return 1 ;;
  esac
  if ! [[ "$cleaned" =~ $re ]]; then
    return 1
  fi
  printf '%s' "$cleaned" | base64 "$_AGSBX_BASE64_DEC_FLAG"
}

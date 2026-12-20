# Airgosbx dev2 — L1 Encoding, Case & Control-Byte Primitives (Bash 3.2 safe)

[ -n "${_AGSBX_MOD_LIB_ENCODE_LOADED:-}" ] && return 0
_AGSBX_MOD_LIB_ENCODE_LOADED=1

_AGSBX_BASE64_DEC_FLAG=''

agsbx_to_lower() {
  printf '%s' "${1:-}" | LC_ALL=C tr 'A-Z' 'a-z'
}

agsbx_to_upper() {
  printf '%s' "${1:-}" | LC_ALL=C tr 'a-z' 'A-Z'
}

agsbx_is_hex() {
  local val="${1:-}"
  local re='^[0-9a-fA-F]+$'
  [[ "$val" =~ $re ]]
}

# Returns 0 if string contains ASCII control bytes (0x00-0x1F or 0x7F), 1 if clean, 2 on error
agsbx_str_has_ctrl() {
  local val="${1:-}"
  local count
  local re_num='^[0-9]+$'
  count=$(printf '%s' "$val" | LC_ALL=C tr -d -c '\000-\037\177' | LC_ALL=C wc -c | LC_ALL=C tr -d ' \t\r\n') || return 2
  [[ "$count" =~ $re_num ]] || return 2
  if [ "$count" -gt 0 ]; then
    return 0
  fi
  return 1
}

# Tri-state NUL byte check on file: 0=YES (has NUL), 1=NO (clean), 2=ERR
agsbx_file_has_nul() {
  local file="${1:-}"
  local count
  local re_num='^[0-9]+$'
  if [ -z "$file" ] || [ ! -f "$file" ] || [ -L "$file" ] || [ ! -r "$file" ]; then
    return 2
  fi
  count=$(LC_ALL=C tr -d -c '\000' < "$file" | LC_ALL=C wc -c | LC_ALL=C tr -d ' \t\r\n') || return 2
  [[ "$count" =~ $re_num ]] || return 2
  if [ "$count" -gt 0 ]; then
    return 0
  fi
  return 1
}

# Tri-state CR byte check on file: 0=YES (has \r), 1=NO (clean), 2=ERR
agsbx_file_has_cr() {
  local file="${1:-}"
  local count
  local re_num='^[0-9]+$'
  if [ -z "$file" ] || [ ! -f "$file" ] || [ -L "$file" ] || [ ! -r "$file" ]; then
    return 2
  fi
  count=$(LC_ALL=C tr -d -c '\015' < "$file" | LC_ALL=C wc -c | LC_ALL=C tr -d ' \t\r\n') || return 2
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

# Convenience single-argument lossless Base64 encoder (exact bytes, no added newline)
agsbx_enc_b64_str() {
  printf '%s' "${1:-}" | agsbx_enc_b64_raw
}

# Raw Base64URL encoder without padding (reads stdin)
agsbx_enc_b64url_raw() {
  agsbx_enc_b64_raw | LC_ALL=C tr '/+' '_-' | LC_ALL=C tr -d '='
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

# Portable RFC 3986 percent-encoder (stdin avoids argv leak & -v escape; mawk/gawk/BusyBox safe)
agsbx_enc_uri_component() {
  local raw="${1:-}"
  printf '%sx' "$raw" | LC_ALL=C awk '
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
      printf "%s", out
    }
  '
}

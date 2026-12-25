# Airgosbx dev2 — L1 Isolated Pure-Shell/AWK JSON Layer (mawk/gawk/BusyBox awk safe)
# Output format of flatten: <encoded_json_pointer>\t<type>\t<canonical_escaped_value>
# Tri-state query return codes: 0=found, 1=absent, 2=parse/input error, 3=type mismatch/null

[ -n "${_AGSBX_MOD_LIB_JSON_LOADED:-}" ] && return 0
_AGSBX_MOD_LIB_JSON_LOADED=1

AGSBX_JSON_MAX_BYTES="${AGSBX_JSON_MAX_BYTES:-4194304}"
AGSBX_JSON_MAX_DEPTH="${AGSBX_JSON_MAX_DEPTH:-64}"

# Encode a single JSON object key segment for RFC 6901 pointer + TSV safety
agsbx_json_encode_ptr_seg() {
  local LC_ALL=C
  local seg="${1:-}"
  local re_clean='^[A-Za-z0-9_.-]*$'
  if [[ "$seg" =~ $re_clean ]]; then
    printf '%s' "$seg"
    return 0
  fi
  printf '%sx' "$seg" | LC_ALL=C awk '
    BEGIN {
      for (i = 1; i < 256; i++) ord[sprintf("%c", i)] = i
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
        code = ord[c]
        if (c == "~")       out = out "~0"
        else if (c == "/")  out = out "~1"
        else if (c == "%")  out = out "%25"
        else if (code < 32 || code == 127) out = out sprintf("%%%02X", code)
        else out = out c
      }
      printf "%s", out
    }
  '
}

# Core recursive-descent RFC 8259 parser & flattener in portable POSIX AWK
# No bitwise ops, no \xHH, no {m,n} bounds, no GNU extensions; rejects duplicate keys,
# raw control chars, \u0000, lone surrogates, depth overflow, and trailing garbage.
_agsbx_json_flatten_checked_file() {
  local file="${1:-}"
  local max_depth="${2:-64}"
  local re_pos='^[1-9][0-9]*$'
  [[ "$max_depth" =~ $re_pos ]] || return 2

  AGSBX_JSON_DEPTH="$max_depth" LC_ALL=C awk '
    BEGIN {
      max_depth = ENVIRON["AGSBX_JSON_DEPTH"] + 0
      for (i = 1; i < 256; i++) ord[sprintf("%c", i)] = i
      hex_chars = "0123456789abcdef"
      for (i = 0; i < 16; i++) {
        hexv[substr(hex_chars, i + 1, 1)] = i
      }
      hex_upper = "ABCDEF"
      for (i = 0; i < 6; i++) {
        hexv[substr(hex_upper, i + 1, 1)] = 10 + i
      }
      for (i = 0; i < 10; i++) {
        is_digit[i ""] = 1
      }
      src = ""
      chunk = ""
      obj_seq = 0
      err = 0
    }
    {
      if (NR == 1) {
        chunk = $0
      } else {
        chunk = chunk "\n" $0
      }
      if (NR % 64 == 0) {
        src = src chunk
        chunk = ""
      }
    }
    function fail() {
      err = 1
      return 0
    }
    function skip_ws(    c) {
      while (pos <= slen) {
        c = substr(src, pos, 1)
        if (c == " " || c == "\t" || c == "\n" || c == "\r") pos++
        else break
      }
    }
    function encode_ptr_seg(raw,    i, n, c, code, out) {
      if (raw ~ /^[A-Za-z0-9_.-]*$/) return raw
      out = ""
      n = length(raw)
      for (i = 1; i <= n; i++) {
        c = substr(raw, i, 1)
        code = ord[c]
        if (c == "~")      out = out "~0"
        else if (c == "/") out = out "~1"
        else if (c == "%") out = out "%25"
        else if (code < 32 || code == 127) out = out sprintf("%%%02X", code)
        else out = out c
      }
      return out
    }
    function escape_json_body(raw,    i, n, c, code, out) {
      if (raw ~ /^[A-Za-z0-9_.:\/,@+= -]*$/) return raw
      out = ""
      n = length(raw)
      for (i = 1; i <= n; i++) {
        c = substr(raw, i, 1)
        code = ord[c]
        if (c == "\\")       out = out "\\\\"
        else if (c == "\"")  out = out "\\\""
        else if (code == 8)  out = out "\\b"
        else if (code == 12) out = out "\\f"
        else if (code == 10) out = out "\\n"
        else if (code == 13) out = out "\\r"
        else if (code == 9)  out = out "\\t"
        else if (code < 32)  out = out sprintf("\\u%04x", code)
        else out = out c
      }
      return out
    }
    function hex4_to_int(h4,    i, c, v) {
      if (length(h4) != 4) return -1
      v = 0
      for (i = 1; i <= 4; i++) {
        c = substr(h4, i, 1)
        if (!(c in hexv)) return -1
        v = v * 16 + hexv[c]
      }
      return v
    }
    function cp_to_utf8(cp,    b1, b2, b3, b4) {
      if (cp <= 0 || cp > 1114111) return ""
      if (cp < 128) {
        return sprintf("%c", cp)
      } else if (cp < 2048) {
        b1 = 192 + int(cp / 64)
        b2 = 128 + (cp % 64)
        return sprintf("%c%c", b1, b2)
      } else if (cp < 65536) {
        b1 = 224 + int(cp / 4096)
        b2 = 128 + (int(cp / 64) % 64)
        b3 = 128 + (cp % 64)
        return sprintf("%c%c%c", b1, b2, b3)
      } else {
        b1 = 240 + int(cp / 262144)
        b2 = 128 + (int(cp / 4096) % 64)
        b3 = 128 + (int(cp / 64) % 64)
        b4 = 128 + (cp % 64)
        return sprintf("%c%c%c%c", b1, b2, b3, b4)
      }
    }
    # Parses JSON string starting at quote; stores raw decoded UTF-8 in last_str
    function parse_string(    c, code, esc, h4, cp, lo, utf8, out) {
      if (substr(src, pos, 1) != "\"") return fail()
      pos++
      out = ""
      while (pos <= slen) {
        c = substr(src, pos, 1)
        if (c == "\"") {
          pos++
          last_str = out
          return 1
        }
        if (c == "\\") {
          pos++
          if (pos > slen) return fail()
          esc = substr(src, pos, 1)
          pos++
          if (esc == "\"")      out = out "\""
          else if (esc == "\\") out = out "\\"
          else if (esc == "/")  out = out "/"
          else if (esc == "b")  out = out sprintf("%c", 8)
          else if (esc == "f")  out = out sprintf("%c", 12)
          else if (esc == "n")  out = out "\n"
          else if (esc == "r")  out = out "\r"
          else if (esc == "t")  out = out "\t"
          else if (esc == "u") {
            if (pos + 3 > slen) return fail()
            h4 = substr(src, pos, 4)
            cp = hex4_to_int(h4)
            if (cp < 0) return fail()
            pos += 4
            if (cp == 0) return fail()
            if (cp >= 55296 && cp <= 56319) {
              # High surrogate must be followed immediately by low surrogate \uDC00-\uDFFF
              if (pos + 5 > slen || substr(src, pos, 2) != "\\u") return fail()
              lo = hex4_to_int(substr(src, pos + 2, 4))
              if (lo < 56320 || lo > 57343) return fail()
              pos += 6
              cp = 65536 + (cp - 55296) * 1024 + (lo - 56320)
            } else if (cp >= 56320 && cp <= 57343) {
              # Lone low surrogate is invalid
              return fail()
            }
            utf8 = cp_to_utf8(cp)
            if (utf8 == "") return fail()
            out = out utf8
          } else {
            return fail()
          }
        } else {
          code = ord[c]
          if (code < 32) return fail()
          out = out c
          pos++
        }
      }
      return fail()
    }
    function parse_number(    start, c, digits) {
      start = pos
      if (substr(src, pos, 1) == "-") pos++
      if (pos > slen) return fail()
      c = substr(src, pos, 1)
      if (c == "0") {
        pos++
        if (pos <= slen && (substr(src, pos, 1) in is_digit)) return fail()
      } else if (c in is_digit) {
        pos++
        while (pos <= slen && (substr(src, pos, 1) in is_digit)) pos++
      } else {
        return fail()
      }
      if (pos <= slen && substr(src, pos, 1) == ".") {
        pos++
        digits = 0
        while (pos <= slen && (substr(src, pos, 1) in is_digit)) {
          pos++
          digits++
        }
        if (digits == 0) return fail()
      }
      if (pos <= slen && (substr(src, pos, 1) == "e" || substr(src, pos, 1) == "E")) {
        pos++
        if (pos <= slen && (substr(src, pos, 1) == "+" || substr(src, pos, 1) == "-")) pos++
        digits = 0
        while (pos <= slen && (substr(src, pos, 1) in is_digit)) {
          pos++
          digits++
        }
        if (digits == 0) return fail()
      }
      last_num = substr(src, start, pos - start)
      return 1
    }
    function parse_object(path, depth,    oid, key, child_path, first) {
      if (depth > max_depth) return fail()
      pos++
      oid = ++obj_seq
      skip_ws()
      if (pos > slen) return fail()
      if (substr(src, pos, 1) == "}") {
        pos++
        emit_cnt++
        emit[emit_cnt] = path "\tobject\t{}"
        return 1
      }
      emit_cnt++
      emit[emit_cnt] = path "\tobject\t"
      first = 1
      while (1) {
        if (!first) {
          skip_ws()
          if (pos > slen) return fail()
          if (substr(src, pos, 1) != ",") return fail()
          pos++
        }
        first = 0
        skip_ws()
        if (!parse_string()) return 0
        key = last_str
        if ((oid SUBSEP key) in seen_key) return fail()
        seen_key[oid SUBSEP key] = 1
        skip_ws()
        if (pos > slen || substr(src, pos, 1) != ":") return fail()
        pos++
        child_path = path "/" encode_ptr_seg(key)
        if (!parse_value(child_path, depth + 1)) return 0
        skip_ws()
        if (pos > slen) return fail()
        if (substr(src, pos, 1) == "}") {
          pos++
          return 1
        }
      }
    }
    function parse_array(path, depth,    idx, child_path, first) {
      if (depth > max_depth) return fail()
      pos++
      skip_ws()
      if (pos > slen) return fail()
      if (substr(src, pos, 1) == "]") {
        pos++
        emit_cnt++
        emit[emit_cnt] = path "\tarray\t[]"
        return 1
      }
      emit_cnt++
      emit[emit_cnt] = path "\tarray\t"
      idx = 0
      first = 1
      while (1) {
        if (!first) {
          skip_ws()
          if (pos > slen) return fail()
          if (substr(src, pos, 1) != ",") return fail()
          pos++
        }
        first = 0
        child_path = path "/" idx
        if (!parse_value(child_path, depth + 1)) return 0
        idx++
        skip_ws()
        if (pos > slen) return fail()
        if (substr(src, pos, 1) == "]") {
          pos++
          return 1
        }
      }
    }
    function parse_value(path, depth,    c) {
      if (depth > max_depth) return fail()
      skip_ws()
      if (pos > slen) return fail()
      c = substr(src, pos, 1)
      if (c == "{") {
        return parse_object(path, depth)
      } else if (c == "[") {
        return parse_array(path, depth)
      } else if (c == "\"") {
        if (!parse_string()) return 0
        emit_cnt++
        emit[emit_cnt] = path "\tstring\t" escape_json_body(last_str)
        return 1
      } else if (c == "-" || (c in is_digit)) {
        if (!parse_number()) return 0
        emit_cnt++
        emit[emit_cnt] = path "\tnumber\t" last_num
        return 1
      } else if (substr(src, pos, 4) == "true") {
        pos += 4
        emit_cnt++
        emit[emit_cnt] = path "\tboolean\ttrue"
        return 1
      } else if (substr(src, pos, 5) == "false") {
        pos += 5
        emit_cnt++
        emit[emit_cnt] = path "\tboolean\tfalse"
        return 1
      } else if (substr(src, pos, 4) == "null") {
        pos += 4
        emit_cnt++
        emit[emit_cnt] = path "\tnull\tnull"
        return 1
      } else {
        return fail()
      }
    }
    END {
      if (chunk != "") src = src chunk
      slen = length(src)
      pos = 1
      emit_cnt = 0
      if (!parse_value("", 1)) exit 2
      skip_ws()
      if (pos <= slen) exit 2
      for (i = 1; i <= emit_cnt; i++) {
        print emit[i]
      }
      exit 0
    }
  ' "$file"
}

# Pre-check file readability, non-symlink, NUL-free, and max byte size before AWK parse
_agsbx_json_check_file_guards() {
  local file="${1:-}"
  local max_bytes="${AGSBX_JSON_MAX_BYTES:-4194304}"
  local re_pos='^[1-9][0-9]*$'
  local rc_nul size

  [[ "$max_bytes" =~ $re_pos ]] || return 2
  [ -n "$file" ] && [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 2
  size=$(LC_ALL=C wc -c < "$file" 2>/dev/null) || return 2
  size="${size//[[:space:]]/}"
  [[ "$size" =~ $re_pos ]] || return 2
  [ "$size" -le "$max_bytes" ] || return 2
  rc_nul=0
  agsbx_file_has_nul "$file" || rc_nul=$?
  [ "$rc_nul" -eq 1 ] || return 2
  return 0
}

# Flatten JSON file (or '-' for stdin via private 0600 temp file)
agsbx_json_flatten() {
  local file="${1:-}"
  local tmp rc
  if [ "$file" = '-' ]; then
    tmp=$(mktemp "${TMPDIR:-/tmp}/.agsbx-json.XXXXXX") || return 2
    if ! chmod 0600 -- "$tmp" || ! cat > "$tmp"; then
      rm -f -- "$tmp"
      return 2
    fi
    if ! _agsbx_json_check_file_guards "$tmp"; then
      rm -f -- "$tmp"
      return 2
    fi
    rc=0
    _agsbx_json_flatten_checked_file "$tmp" "$AGSBX_JSON_MAX_DEPTH" || rc=$?
    rm -f -- "$tmp"
    return "$rc"
  fi
  _agsbx_json_check_file_guards "$file" || return 2
  _agsbx_json_flatten_checked_file "$file" "$AGSBX_JSON_MAX_DEPTH"
}

agsbx_json_validate() {
  agsbx_json_flatten "${1:-}" >/dev/null
}

# Decode canonical JSON-escaped string body back to exact raw bytes (zero-fork fast path when no '\')
_agsbx_json_unescape_into() {
  local _ju_esc="${1:-}"
  local _ju_out=''
  case "$_ju_esc" in
    *\\*)
      _ju_out=$(printf '%sx' "$_ju_esc" | LC_ALL=C awk '
        BEGIN {
          hex_chars = "0123456789abcdef"
          for (i = 0; i < 16; i++) hexv[substr(hex_chars, i + 1, 1)] = i
          hex_upper = "ABCDEF"
          for (i = 0; i < 6; i++) hexv[substr(hex_upper, i + 1, 1)] = 10 + i
        }
        {
          if (NR > 1) s = s "\n"
          s = s $0
        }
        END {
          s = substr(s, 1, length(s) - 1)
          out = ""
          n = length(s)
          i = 1
          while (i <= n) {
            c = substr(s, i, 1)
            if (c == "\\") {
              i++
              if (i > n) exit 2
              e = substr(s, i, 1)
              i++
              if (e == "\\")      out = out "\\"
              else if (e == "\"") out = out "\""
              else if (e == "b")  out = out sprintf("%c", 8)
              else if (e == "f")  out = out sprintf("%c", 12)
              else if (e == "n")  out = out "\n"
              else if (e == "r")  out = out "\r"
              else if (e == "t")  out = out "\t"
              else if (e == "u") {
                if (i + 3 > n) exit 2
                h4 = substr(s, i, 4)
                v = 0
                for (k = 1; k <= 4; k++) {
                  hc = substr(h4, k, 1)
                  if (!(hc in hexv)) exit 2
                  v = v * 16 + hexv[hc]
                }
                if (v <= 0 || v > 127) exit 2
                out = out sprintf("%c", v)
                i += 4
              } else {
                exit 2
              }
            } else {
              out = out c
              i++
            }
          }
          printf "%sx", out
        }
      ') || return 2
      printf -v "$2" '%s' "${_ju_out%x}"
      ;;
    *)
      printf -v "$2" '%s' "$_ju_esc"
      ;;
  esac
  return 0
}

agsbx_json_unescape_str() {
  local _ju_val=''
  _agsbx_json_unescape_into "${1:-}" _ju_val || return $?
  printf '%s' "$_ju_val"
}

# Query JSON pointer: prints "<type>\t<canonical_escaped_value>"
# Returns: 0=found, 1=absent, 2=parse/input error
agsbx_json_query() {
  local file="${1:-}"
  local ptr="${2:-}"
  local flat line p rest
  flat=$(agsbx_json_flatten "$file") || return 2
  while IFS= read -r line; do
    p="${line%%	*}"
    if [ "$p" = "$ptr" ]; then
      rest="${line#*	}"
      printf '%s\n' "$rest"
      return 0
    fi
  done <<EOF_JSON_FLAT
$flat
EOF_JSON_FLAT
  return 1
}

# Prints JSON type at pointer (0=found, 1=absent, 2=parse error)
agsbx_json_type() {
  local file="${1:-}"
  local ptr="${2:-}"
  local res='' rc=0
  res=$(agsbx_json_query "$file" "$ptr") || rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  printf '%s\n' "${res%%	*}"
  return 0
}

# Prints decoded string value (0=string, 1=absent, 2=parse error, 3=non-string/null)
agsbx_json_get_str() {
  local file="${1:-}"
  local ptr="${2:-}"
  local res='' rc=0 jtype jval
  res=$(agsbx_json_query "$file" "$ptr") || rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  jtype="${res%%	*}"
  jval="${res#*	}"
  [ "$jtype" = 'string' ] || return 3
  agsbx_json_unescape_str "$jval"
}

# Prints decoded scalar (string/number/boolean); returns 3 for null/object/array
agsbx_json_get_scalar() {
  local file="${1:-}"
  local ptr="${2:-}"
  local res='' rc=0 jtype jval
  res=$(agsbx_json_query "$file" "$ptr") || rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  jtype="${res%%	*}"
  jval="${res#*	}"
  case "$jtype" in
    string)
      agsbx_json_unescape_str "$jval"
      ;;
    number|boolean)
      printf '%s\n' "$jval"
      ;;
    *)
      return 3
      ;;
  esac
}

# Counts direct elements of array at pointer (0=array, 1=absent, 2=parse error, 3=not array)
agsbx_json_array_len() {
  local file="${1:-}"
  local ptr="${2:-}"
  local flat line p rest found_type='' prefix count=0 suffix
  flat=$(agsbx_json_flatten "$file") || return 2
  prefix="${ptr}/"
  while IFS= read -r line; do
    p="${line%%	*}"
    rest="${line#*	}"
    if [ "$p" = "$ptr" ]; then
      found_type="${rest%%	*}"
      continue
    fi
    case "$p" in
      "${prefix}"*)
        suffix="${p#"$prefix"}"
        case "$suffix" in
          */*) ;;
          *) count=$(( count + 1 )) ;;
        esac
        ;;
    esac
  done <<EOF_JSON_LEN
$flat
EOF_JSON_LEN
  if [ -z "$found_type" ]; then
    return 1
  fi
  if [ "$found_type" != 'array' ]; then
    return 3
  fi
  printf '%s\n' "$count"
  return 0
}

# Structural equality across two JSON files (key-order independent, array-order sensitive, R3-10)
agsbx_json_equal_canonical() {
  local file_a="${1:-}"
  local file_b="${2:-}"
  local flat_a flat_b sorted_a sorted_b
  flat_a=$(agsbx_json_flatten "$file_a") || return 2
  flat_b=$(agsbx_json_flatten "$file_b") || return 2
  sorted_a=$(printf '%s\n' "$flat_a" | LC_ALL=C sort) || return 2
  sorted_b=$(printf '%s\n' "$flat_b" | LC_ALL=C sort) || return 2
  [ "$sorted_a" = "$sorted_b" ]
}

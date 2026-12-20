# Airgosbx dev2 — L1 Config & Display Quoting Codecs (JSON/Caddy/YAML/TOML/Shell)

[ -n "${_AGSBX_MOD_LIB_FORMAT_CODEC_LOADED:-}" ] && return 0
_AGSBX_MOD_LIB_FORMAT_CODEC_LOADED=1

# Portable JSON string body escaper (stdin avoids argv leak & -v escape; mawk/gawk/BusyBox safe)
agsbx_json_escape_str() {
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
        code = ord[c]
        if (c == "\\")       out = out "\\\\"
        else if (c == "\"")  out = out "\\\""
        else if (code == 8)  out = out "\\b"
        else if (code == 12) out = out "\\f"
        else if (code == 10) out = out "\\n"
        else if (code == 13) out = out "\\r"
        else if (code == 9)  out = out "\\t"
        else if (code > 0 && code < 32) out = out sprintf("\\u%04x", code)
        else out = out c
      }
      printf "%s", out
    }
  '
}

agsbx_json_quote() {
  local escaped
  escaped=$(agsbx_json_escape_str "${1:-}") || return 1
  printf '"%s"' "$escaped"
}

# Caddy quoted token: rejects control chars and Caddy placeholder syntax {$
agsbx_caddy_quote() {
  local raw="${1:-}"
  local rc_ctrl
  rc_ctrl=0
  agsbx_str_has_ctrl "$raw" || rc_ctrl=$?
  [ "$rc_ctrl" -eq 1 ] || return 1
  case "$raw" in
    *'{$'*) return 1 ;;
  esac
  printf '%sx' "$raw" | LC_ALL=C awk '
    {
      if (NR > 1) s = s "\n"
      s = s $0
    }
    END {
      s = substr(s, 1, length(s) - 1)
      out = "\""
      n = length(s)
      for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (c == "\\" || c == "\"") out = out "\\" c
        else out = out c
      }
      printf "%s\"", out
    }
  '
}

# Single-quoted YAML scalar (immune to YAML boolean/numeric/colon coercion)
agsbx_yaml_quote() {
  local raw="${1:-}"
  local rc_ctrl
  rc_ctrl=0
  agsbx_str_has_ctrl "$raw" || rc_ctrl=$?
  [ "$rc_ctrl" -eq 1 ] || return 1
  printf '%sx' "$raw" | LC_ALL=C awk '
    {
      if (NR > 1) s = s "\n"
      s = s $0
    }
    END {
      s = substr(s, 1, length(s) - 1)
      out = "\047"
      n = length(s)
      for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (c == "\047") out = out "\047\047"
        else out = out c
      }
      printf "%s\047", out
    }
  '
}

# TOML basic string escaper
agsbx_toml_quote() {
  local escaped
  escaped=$(agsbx_json_escape_str "${1:-}") || return 1
  printf '"%s"' "$escaped"
}

# POSIX single-quote escaper for human-readable CLI previews (never for eval)
agsbx_shell_quote() {
  local raw="${1:-}"
  printf '%sx' "$raw" | LC_ALL=C awk '
    {
      if (NR > 1) s = s "\n"
      s = s $0
    }
    END {
      s = substr(s, 1, length(s) - 1)
      out = "\047"
      n = length(s)
      for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (c == "\047") out = out "\047\\\047\047"
        else out = out c
      }
      printf "%s\047", out
    }
  '
}

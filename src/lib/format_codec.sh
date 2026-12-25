# Airgosbx dev2 — L1 Config & Display Quoting Codecs (JSON/Caddy/YAML/TOML/Shell)

[ -n "${_AGSBX_MOD_LIB_FORMAT_CODEC_LOADED:-}" ] && return 0
_AGSBX_MOD_LIB_FORMAT_CODEC_LOADED=1

# Portable JSON string body escaper with zero-fork pure-Bash fast path (mawk/gawk/BusyBox safe)
_agsbx_json_escape_into() {
  local LC_ALL=C
  local _fc_raw="${1:-}"
  local _fc_out=''
  case "$_fc_raw" in
    *\\*|*\"*|*[[:cntrl:]]*)
      _fc_out=$(printf '%sx' "$_fc_raw" | LC_ALL=C awk '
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
          printf "%sx", out
        }
      ') || return 1
      printf -v "$2" '%s' "${_fc_out%x}"
      ;;
    *)
      printf -v "$2" '%s' "$_fc_raw"
      ;;
  esac
  return 0
}

agsbx_json_escape_str() {
  local _fc_val=''
  _agsbx_json_escape_into "${1:-}" _fc_val || return 1
  printf '%s' "$_fc_val"
}

_agsbx_json_quote_into() {
  local _fc_esc=''
  _agsbx_json_escape_into "${1:-}" _fc_esc || return 1
  printf -v "$2" '"%s"' "$_fc_esc"
}

agsbx_json_quote() {
  local _fc_esc=''
  _agsbx_json_escape_into "${1:-}" _fc_esc || return 1
  printf '"%s"' "$_fc_esc"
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
  case "$raw" in
    *\\*|*\"*)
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
      ;;
    *)
      printf '"%s"' "$raw"
      ;;
  esac
}

# Single-quoted YAML scalar (immune to YAML boolean/numeric/colon coercion; zero forks)
agsbx_yaml_quote() {
  local raw="${1:-}"
  local rc_ctrl sq="'"
  rc_ctrl=0
  agsbx_str_has_ctrl "$raw" || rc_ctrl=$?
  [ "$rc_ctrl" -eq 1 ] || return 1
  printf "'%s'" "${raw//"$sq"/"$sq$sq"}"
}

# TOML basic string escaper
agsbx_toml_quote() {
  local _fc_esc=''
  _agsbx_json_escape_into "${1:-}" _fc_esc || return 1
  printf '"%s"' "$_fc_esc"
}

# POSIX single-quote escaper for human-readable CLI previews (never for eval)
agsbx_shell_quote() {
  local raw="${1:-}"
  local sq="'"
  case "$raw" in
    *"$sq"*)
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
      ;;
    *)
      printf "'%s'" "$raw"
      ;;
  esac
}

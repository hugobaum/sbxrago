# Airgosbx dev2 — L1 Structured Logging & Redaction (no service/network calls)

[ -n "${_AGSBX_MOD_LIB_LOG_LOADED:-}" ] && return 0
_AGSBX_MOD_LIB_LOG_LOADED=1

agsbx_tty_supports_color() {
  local fd="${1:-1}"
  [ -z "${NO_COLOR:-}" ] || return 1
  [ "${TERM:-dumb}" != 'dumb' ] || return 1
  case "$fd" in
    1) [ -t 1 ] ;;
    2) [ -t 2 ] ;;
    *) return 1 ;;
  esac
}

agsbx_log_info() {
  if agsbx_tty_supports_color 1; then
    printf '\033[36m[INFO]\033[0m %s\n' "$*"
  else
    printf '[INFO] %s\n' "$*"
  fi
}

agsbx_log_ok() {
  if agsbx_tty_supports_color 1; then
    printf '\033[32m[OK]\033[0m %s\n' "$*"
  else
    printf '[OK] %s\n' "$*"
  fi
}

agsbx_log_warn() {
  if agsbx_tty_supports_color 2; then
    printf '\033[33m[WARN]\033[0m %s\n' "$*" >&2
  else
    printf '[WARN] %s\n' "$*" >&2
  fi
}

agsbx_log_err() {
  if agsbx_tty_supports_color 2; then
    printf '\033[31m[ERR]\033[0m %s\n' "$*" >&2
  else
    printf '[ERR] %s\n' "$*" >&2
  fi
}

agsbx_log_debug() {
  [ "${AGSBX_DEBUG:-0}" = '1' ] || return 0
  printf '[DEBUG] %s\n' "$*" >&2
}

agsbx_redact_value() {
  local val="${1:-}"
  if [ -z "$val" ]; then
    printf '%s\n' '<empty>'
  else
    printf '%s\n' '<redacted>'
  fi
}

agsbx_redact_key_is_sensitive() {
  local key="${1:-}"
  local re_sec='^securl([1-9]|1[0-6])$'
  local re_prof='^(vl|xh|vx|vw|vm|hy|xvd|xva)_(fmpass|fmheader|xheaders64)$'
  case "$key" in
    agk|uuid|naivepass|mierupass|securl|obfs_pass|\
    CF_Token|CF_Key|zerossl_eab_kid|zerossl_eab_hmac|\
    sslcom_eab_kid|sslcom_eab_hmac|subid|subpass|\
    fmpass|fmheader|xheaders64)
      return 0
      ;;
  esac
  if [[ "$key" =~ $re_sec ]] || [[ "$key" =~ $re_prof ]]; then
    return 0
  fi
  return 1
}

agsbx_redact_kv_pair() {
  local key="${1:-}"
  local val="${2:-}"
  if agsbx_redact_key_is_sensitive "$key"; then
    local masked
    masked=$(agsbx_redact_value "$val")
    printf '%s=%s\n' "$key" "$masked"
  else
    printf '%s=%s\n' "$key" "$val"
  fi
}

# Redact userinfo and query/fragment values from URLs before logging (stdin avoids argv leak & -v escape)
agsbx_redact_url() {
  local url="${1:-}"
  printf '%sx' "$url" | LC_ALL=C awk '
    {
      if (NR > 1) s = s "\n"
      s = s $0
    }
    END {
      s = substr(s, 1, length(s) - 1)
      p = index(s, "://")
      if (p == 0) {
        print "<redacted-url>"
        exit 0
      }
      scheme = substr(s, 1, p + 2)
      rest = substr(s, p + 3)

      frag = ""
      q = index(rest, "#")
      if (q > 0) {
        frag = "#<redacted>"
        rest = substr(rest, 1, q - 1)
      }

      query = ""
      q = index(rest, "?")
      if (q > 0) {
        query = "?<redacted>"
        rest = substr(rest, 1, q - 1)
      }

      slash = index(rest, "/")
      if (slash > 0) {
        auth = substr(rest, 1, slash - 1)
        path = substr(rest, slash)
      } else {
        auth = rest
        path = ""
      }

      at = index(auth, "@")
      if (at > 0) {
        while ((next_at = index(substr(auth, at + 1), "@")) > 0) {
          at += next_at
        }
        auth = "<redacted>@" substr(auth, at + 1)
      }

      print scheme auth path query frag
    }
  '
}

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

# Human-readable terminal presentation mode: enabled on interactive TTY stdout
# (or explicit AGSBX_UI_HUMAN=1); disabled automatically on pipes/files/CI.
agsbx_ui_is_human() {
  case "${AGSBX_UI_HUMAN:-}" in
    1|y|yes|true) return 0 ;;
    0|n|no|false) return 1 ;;
  esac
  [ -t 1 ] && [ "${TERM:-dumb}" != 'dumb' ]
}

agsbx_log_info() {
  if agsbx_tty_supports_color 1; then
    printf '  \033[36m*\033[0m %s\n' "$*"
  else
    printf '* %s\n' "$*"
  fi
}

agsbx_log_ok() {
  if agsbx_tty_supports_color 1; then
    printf '  \033[32m✓\033[0m %s\n' "$*"
  else
    printf '✓ %s\n' "$*"
  fi
}

agsbx_log_warn() {
  if agsbx_tty_supports_color 2; then
    printf '  \033[33m!\033[0m %s\n' "$*" >&2
  else
    printf '! %s\n' "$*" >&2
  fi
}

agsbx_log_err() {
  if agsbx_tty_supports_color 2; then
    printf '  \033[31m✗\033[0m %s\n' "$*" >&2
  else
    printf '✗ %s\n' "$*" >&2
  fi
}

agsbx_log_debug() {
  [ "${AGSBX_DEBUG:-0}" = '1' ] || return 0
  printf '[DEBUG] %s\n' "$*" >&2
}

# Interactive live progress on stderr (FD 2): strictly disabled in pipes/CI/Bats
# and never pollutes stdout captures (`var=$(func ...)`). Always returns 0.
agsbx_ui_progress_enabled() {
  case "${AGSBX_UI_HUMAN:-}" in
    0|n|no|false) return 1 ;;
  esac
  [ -t 2 ] && [ "${TERM:-dumb}" != 'dumb' ]
}

agsbx_ui_step() {
  if agsbx_ui_progress_enabled; then
    if agsbx_tty_supports_color 2; then
      printf '\n  \033[1;36m#\033[0m \033[1m%s\033[0m\n' "$*" >&2
    else
      printf '\n  # %s\n' "$*" >&2
    fi
  fi
  return 0
}

agsbx_ui_step_ok() {
  if agsbx_ui_progress_enabled; then
    if agsbx_tty_supports_color 2; then
      printf '  \033[32m✓\033[0m %s\n' "$*" >&2
    else
      printf '  ✓ %s\n' "$*" >&2
    fi
  fi
  return 0
}

agsbx_ui_step_note() {
  if agsbx_ui_progress_enabled; then
    if agsbx_tty_supports_color 2; then
      printf '  \033[36m-\033[0m %s\n' "$*" >&2
    else
      printf '  - %s\n' "$*" >&2
    fi
  fi
  return 0
}

# --- Shared Human-First Terminal Layout Primitives (64-col safe, CJK display-width aligned) ---

agsbx_ui_hr() {
  if agsbx_tty_supports_color 1; then
    printf '\033[2;36m----------------------------------------------------------------\033[0m\n'
  else
    printf -- '----------------------------------------------------------------\n'
  fi
}

agsbx_ui_hr2() {
  if agsbx_tty_supports_color 1; then
    printf '\033[36m================================================================\033[0m\n'
  else
    printf -- '================================================================\n'
  fi
}

agsbx_ui_section() {
  local title="${1:-}" sub="${2:-}"
  printf '\n'
  agsbx_ui_hr2
  if agsbx_tty_supports_color 1; then
    if [ -n "$sub" ]; then
      printf '  \033[1m%s\033[0m  \033[2m%s\033[0m\n' "$title" "$sub"
    else
      printf '  \033[1m%s\033[0m\n' "$title"
    fi
  else
    if [ -n "$sub" ]; then
      printf '  %s  (%s)\n' "$title" "$sub"
    else
      printf '  %s\n' "$title"
    fi
  fi
  agsbx_ui_hr2
}

agsbx_ui_subsection() {
  local title="${1:-}"
  printf '\n'
  if agsbx_tty_supports_color 1; then
    printf '\033[36m── %s ──\033[0m\n' "$title"
  else
    printf -- '-- %s --\n' "$title"
  fi
}

agsbx_ui_vg() {
  local title="${1:-}"
  printf '\n'
  if agsbx_tty_supports_color 1; then
    printf '\033[1;32m%s\033[0m\n' "$title"
  else
    printf '%s\n' "$title"
  fi
}

agsbx_ui_vrow() {
  local key="${1:-}" desc="${2:-}" width="${3:-18}"
  if agsbx_tty_supports_color 1; then
    printf '  \033[33m%-*s\033[0m %s\n' "$width" "$key" "$desc"
  else
    printf '  %-*s %s\n' "$width" "$key" "$desc"
  fi
}

agsbx_ui_note() {
  if agsbx_tty_supports_color 1; then
    printf '  \033[36m-\033[0m %s\n' "$*"
  else
    printf '  - %s\n' "$*"
  fi
}

agsbx_ui_warn_line() {
  if agsbx_tty_supports_color 1; then
    printf '  \033[33m! %s\033[0m\n' "$*"
  else
    printf '  ! %s\n' "$*"
  fi
}

agsbx_ui_ok_line() {
  if agsbx_tty_supports_color 1; then
    printf '  \033[32m✓ %s\033[0m\n' "$*"
  else
    printf '  ✓ %s\n' "$*"
  fi
}

agsbx_ui_err_line() {
  if agsbx_tty_supports_color 1; then
    printf '  \033[31m✗ %s\033[0m\n' "$*"
  else
    printf '  ✗ %s\n' "$*"
  fi
}

agsbx_ui_node_title() {
  local title="${1:-}" meta="${2:-}"
  if agsbx_tty_supports_color 1; then
    if [ -n "$meta" ]; then
      printf '\033[1;36m▸ %s\033[0m  \033[2m%s\033[0m\n' "$title" "$meta"
    else
      printf '\033[1;36m▸ %s\033[0m\n' "$title"
    fi
  else
    if [ -n "$meta" ]; then
      printf '▸ %s  %s\n' "$title" "$meta"
    else
      printf '▸ %s\n' "$title"
    fi
  fi
}

# CJK display-width aligned key-value row (zero subshells, Bash 3.2 safe).
# Usage: agsbx_ui_kv_row "標籤：" "值" [width=16] [ansi_color_code='']
agsbx_ui_kv_row() {
  local label="${1:-}" value="${2:-}" width="${3:-16}" ccode="${4:-}"
  local ascii non_ascii_bytes display_width pad
  local LC_ALL=C
  ascii=${label//[! -~]/}
  non_ascii_bytes=$(( ${#label} - ${#ascii} ))
  display_width=$(( ${#ascii} + (non_ascii_bytes / 3) * 2 ))
  pad=$(( width - display_width ))
  [ "$pad" -ge 1 ] || pad=1
  if [ -n "$ccode" ] && agsbx_tty_supports_color 1; then
    printf '  %s%*s\033[%sm%s\033[0m\n' "$label" "$pad" '' "$ccode" "$value"
  else
    printf '  %s%*s%s\n' "$label" "$pad" '' "$value"
  fi
}

# Render the 2 walking-cat rows positioned above the extended horizontal stroke of み.
# Args: $1=pos (1..50), $2=dir (1=right, -1=left), $3=frame (0|1)
agsbx_ui_print_cat_rows() {
  local pos="${1:-16}" dir="${2:-1}" frame="${3:-0}"
  local r1='' r2=''
  case "$pos" in ''|*[!0-9]*) pos=16 ;; esac
  if [ "$pos" -lt 1 ]; then
    pos=1
  elif [ "$pos" -gt 50 ]; then
    pos=50
  fi

  if [ "$dir" = '-1' ]; then
    r1=' /\_/\     '
    if [ "$frame" = '1' ]; then
      r2='( •.• )-~~ '
    else
      r2='( •.• )--~ '
    fi
  else
    r1='     /\_/\ '
    if [ "$frame" = '1' ]; then
      r2=' ~~-( •.• )'
    else
      r2=' ~--( •.• )'
    fi
  fi

  if agsbx_tty_supports_color 1; then
    printf '%*s\033[33m%s\033[0m\n' "$pos" '' "$r1"
    printf '%*s\033[33m%s\033[0m\n' "$pos" '' "$r2"
  else
    printf '%*s%s\n' "$pos" '' "$r1"
    printf '%*s%s\n' "$pos" '' "$r2"
  fi
}

# Render the upright pure-ASCII AirGoSBXみ brand banner (top bar of み extends leftward over Air).
# Args: $1=version_str(opt), $2=badge_text(opt), $3=badge_color(opt), $4=cat_pos(opt), $5=cat_dir(opt), $6=cat_frame(opt)
agsbx_ui_print_brand_banner() {
  local ver="${1:-${AGSBX_VERSION:-v2.0.0 (261225.15)}}"
  local badge="${2:-}"
  local bcolor="${3:-36}"
  local cpos="${4:-16}" cdir="${5:-1}" cframe="${6:-0}"
  local c_g='' c_c='' c_d='' c_b='' c_0=''

  if agsbx_tty_supports_color 1; then
    c_g=$'\033[32m'
    c_c=$'\033[36m'
    c_d=$'\033[2m'
    c_b=$'\033[1m'
    c_0=$'\033[0m'
  fi

  agsbx_ui_print_cat_rows "$cpos" "$cdir" "$cframe"
  printf '%s%s%s\n' "$c_c" ' ______________________________________________________________' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" '   ___   _         ____         ____   ____  __  __' "$c_c" '           /' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" '  / _ \ (_) _ __  / ___|  ___  / ___| | __ ) \ \/ /' "$c_c" '          /    /' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" ' | |_| || || '\''__|| |  _  / _ \ \___ \ |  _ \  \  / ' "$c_c" '    .----/----/--.' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" ' | | | || || |   | |_| || (_) | ___) || |_) | /  \ ' "$c_c" '   (    /    /    \' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" ' |_| |_||_||_|    \____| \___/ |____/ |____/ /_/\_\' "$c_c" '    \__/    /' "$c_0"

  if [ -n "$badge" ]; then
    if agsbx_tty_supports_color 1; then
      printf '\n  %sAirGoSBX%s  %s%s%s  %s|%s  \033[%sm%s\033[0m\n' \
        "$c_b" "$c_0" "$c_d" "$ver" "$c_0" "$c_d" "$c_0" "$bcolor" "$badge"
    else
      printf '\n  AirGoSBX  %s  [%s]\n' "$ver" "$badge"
    fi
  else
    printf '\n  %sAirGoSBX%s  %s%s%s\n' "$c_b" "$c_0" "$c_d" "$ver" "$c_0"
  fi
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

_agsbx_redact_kv_pair_into() {
  local _rk_key="${1:-}"
  local _rk_val="${2:-}"
  if agsbx_redact_key_is_sensitive "$_rk_key"; then
    if [ -z "$_rk_val" ]; then
      printf -v "$3" '%s=<empty>' "$_rk_key"
    else
      printf -v "$3" '%s=<redacted>' "$_rk_key"
    fi
  else
    printf -v "$3" '%s=%s' "$_rk_key" "$_rk_val"
  fi
  return 0
}

agsbx_redact_kv_pair() {
  local _rk_out=''
  _agsbx_redact_kv_pair_into "${1:-}" "${2:-}" _rk_out
  printf '%s\n' "$_rk_out"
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

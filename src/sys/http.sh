# Airgosbx dev2 — L2 Hardened HTTPS-Only Transport & Host Allowlist Enforcement
# Enforces HTTPS-only, per-hop redirect host allowlist validation, clean child environment (#12),
# bounded timeouts, and exit-7 classification for pre-cutover transient failures (D-4).

[ -n "${_AGSBX_MOD_SYS_HTTP_LOADED:-}" ] && return 0
_AGSBX_MOD_SYS_HTTP_LOADED=1

AGSBX_HTTP_CONNECT_TIMEOUT="${AGSBX_HTTP_CONNECT_TIMEOUT:-15}"
AGSBX_HTTP_MAX_TIME="${AGSBX_HTTP_MAX_TIME:-120}"
AGSBX_HTTP_MAX_REDIRECTS="${AGSBX_HTTP_MAX_REDIRECTS:-5}"
AGSBX_HTTP_LAST_STATUS=''
AGSBX_HTTP_LAST_URL=''

# Run external transport tool with stripped environment so user deploy secrets never leak (#12)
agsbx_http_run_clean_env() {
  local path_val="${PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"
  local home_val="${HOME:-/root}"
  local tmp_val="${TMPDIR:-/tmp}"
  local env_args=( -i "PATH=${path_val}" "HOME=${home_val}" "TMPDIR=${tmp_val}" 'LC_ALL=C' )
  [ -n "${HTTP_PROXY:-}" ]  && env_args+=( "HTTP_PROXY=${HTTP_PROXY}" )
  [ -n "${HTTPS_PROXY:-}" ] && env_args+=( "HTTPS_PROXY=${HTTPS_PROXY}" )
  [ -n "${NO_PROXY:-}" ]    && env_args+=( "NO_PROXY=${NO_PROXY}" )
  [ -n "${http_proxy:-}" ]  && env_args+=( "http_proxy=${http_proxy}" )
  [ -n "${https_proxy:-}" ] && env_args+=( "https_proxy=${https_proxy}" )
  [ -n "${no_proxy:-}" ]    && env_args+=( "no_proxy=${no_proxy}" )
  env "${env_args[@]}" "$@" 8>&- 9>&-
}

# Strictly parse HTTPS URL and print lowercase hostname.
# Rejects non-https, control chars, whitespace, embedded userinfo (@), and non-443 ports.
agsbx_http_parse_url_host() {
  local url="${1:-}"
  local rest authority host port lower_host rc_ctrl
  local re_host='^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'

  [ -n "$url" ] || return 1
  case "$url" in
    *[[:space:]]*) return 1 ;;
  esac
  rc_ctrl=0
  agsbx_str_has_ctrl "$url" || rc_ctrl=$?
  [ "$rc_ctrl" -eq 1 ] || return 1

  case "$url" in
    https://*) rest="${url#https://}" ;;
    *) return 1 ;;
  esac

  authority="${rest%%\#*}"
  authority="${authority%%\?*}"
  authority="${authority%%/*}"
  [ -n "$authority" ] || return 1

  # Reject embedded credentials / userinfo in URL authority
  case "$authority" in
    *@*|*\\*) return 1 ;;
  esac

  case "$authority" in
    *:*)
      host="${authority%%:*}"
      port="${authority#*:}"
      if [ "$port" != '443' ]; then
        return 1
      fi
      ;;
    *)
      host="$authority"
      ;;
  esac

  lower_host=$(agsbx_to_lower "$host")
  if [[ "$lower_host" =~ $re_host ]]; then
    printf '%s\n' "$lower_host"
    return 0
  fi
  return 1
}

# Exact case-insensitive host match against comma-separated allowlist (no wildcard suffix tricks)
agsbx_http_host_in_allowlist() {
  local host="${1:-}"
  local allow_csv="${2:-}"
  local lower_host rest item lower_item

  [ -n "$host" ] && [ -n "$allow_csv" ] || return 1
  lower_host=$(agsbx_to_lower "$host")
  rest="$allow_csv"
  while [ -n "$rest" ]; do
    case "$rest" in
      *,*)
        item="${rest%%,*}"
        rest="${rest#*,}"
        ;;
      *)
        item="$rest"
        rest=''
        ;;
    esac
    lower_item=$(agsbx_to_lower "$item")
    if [ -n "$lower_item" ] && [ "$lower_host" = "$lower_item" ]; then
      return 0
    fi
  done
  return 1
}

# Validate HTTPS URL and enforce host allowlist.
# Returns: 0=allowed, 2=invalid/non-HTTPS URL, 3=host outside allowlist
agsbx_http_check_url_allowed() {
  local url="${1:-}"
  local allow_csv="${2:-}"
  local host rc=0

  host=$(agsbx_http_parse_url_host "$url") || rc=$?
  if [ "$rc" -ne 0 ]; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  if ! agsbx_http_host_in_allowlist "$host" "$allow_csv"; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

agsbx_http_detect_client() {
  if command -v curl >/dev/null 2>&1; then
    printf 'curl\n'
    return 0
  fi
  if command -v wget >/dev/null 2>&1; then
    printf 'wget\n'
    return 0
  fi
  return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
}

# Extract last HTTP Location header from raw response header file (strips CR and outer spaces)
_agsbx_http_extract_location() {
  local hdr_file="${1:-}"
  [ -f "$hdr_file" ] && [ -r "$hdr_file" ] || return 1
  LC_ALL=C awk '
    {
      sub(/\r$/, "", $0)
      sub(/^[ \t]+/, "", $0)
      low = tolower($0)
      if (substr(low, 1, 9) == "location:") {
        val = substr($0, 10)
        sub(/^[ \t]+/, "", val)
        sub(/[ \t]+$/, "", val)
        loc = val
      }
    }
    END {
      if (loc != "") print loc
    }
  ' "$hdr_file"
}

# Resolve relative redirect Location against current validated https://host/... URL
_agsbx_http_resolve_redirect_url() {
  local base_url="${1:-}"
  local loc="${2:-}"
  local origin
  case "$loc" in
    https://*)
      printf '%s\n' "$loc"
      return 0
      ;;
    /*)
      # Reject scheme-relative //host/... unless explicitly https://
      case "$loc" in
        //*) return 1 ;;
      esac
      origin="${base_url#https://}"
      origin="${origin%%\#*}"
      origin="${origin%%\?*}"
      origin="https://${origin%%/*}"
      printf '%s%s\n' "$origin" "$loc"
      return 0
      ;;
    *)
      # Reject http://, file://, ftp://, and relative path tricks
      return 1
      ;;
  esac
}

# Internal curl implementation with strict per-hop redirect host verification (never connects to disallowed host)
_agsbx_http_fetch_via_curl() {
  local url="${1:-}"
  local tmp_out="${2:-}"
  local allow_csv="${3:-}"
  local max_time="${4:-120}"
  local accept_hdr="${5:-}"
  local show_progress="${6:-no}"
  local connect_t="${AGSBX_HTTP_CONNECT_TIMEOUT:-15}"
  local max_hops="${AGSBX_HTTP_MAX_REDIRECTS:-5}"
  local ua="airgosbx-dev2/${AGSBX_SEMVER:-2.0.0}"
  local cur_url="$url" hop=0 hdr_file http_code curl_rc loc next_url chk_rc
  local use_bar='no'
  local re_code='^[0-9]{3}$'
  local curl_args

  if [ "$show_progress" = 'yes' ] && declare -F agsbx_ui_progress_enabled >/dev/null 2>&1 && agsbx_ui_progress_enabled; then
    use_bar='yes'
  fi

  hdr_file=$(mktemp "${tmp_out}.hdr.XXXXXX") || return 1
  chmod 0600 -- "$hdr_file" || { rm -f -- "$hdr_file"; return 1; }

  while [ "$hop" -le "$max_hops" ]; do
    chk_rc=0
    agsbx_http_check_url_allowed "$cur_url" "$allow_csv" || chk_rc=$?
    if [ "$chk_rc" -ne 0 ]; then
      rm -f -- "$hdr_file"
      agsbx_log_err "blocked HTTPS URL outside allowlist: $(agsbx_redact_url "$cur_url")"
      return "$chk_rc"
    fi

    : > "$hdr_file"
    : > "$tmp_out"
    if [ "$use_bar" = 'yes' ]; then
      curl_args=(
        curl '-#' -S
        --proto '=https'
        --max-redirs 0
        --connect-timeout "$connect_t"
        --max-time "$max_time"
        -A "$ua"
        -D "$hdr_file"
        -o "$tmp_out"
        -w '%{http_code}'
      )
    else
      curl_args=(
        curl -sS
        --proto '=https'
        --max-redirs 0
        --connect-timeout "$connect_t"
        --max-time "$max_time"
        -A "$ua"
        -D "$hdr_file"
        -o "$tmp_out"
        -w '%{http_code}'
      )
    fi
    if [ -n "$accept_hdr" ]; then
      curl_args+=( -H "Accept: ${accept_hdr}" )
    fi
    curl_args+=( -- "$cur_url" )

    curl_rc=0
    if [ "$use_bar" = 'yes' ]; then
      http_code=$(agsbx_http_run_clean_env "${curl_args[@]}") || curl_rc=$?
    else
      http_code=$(agsbx_http_run_clean_env "${curl_args[@]}" 2>/dev/null) || curl_rc=$?
    fi
    AGSBX_HTTP_LAST_URL="$cur_url"
    AGSBX_HTTP_LAST_STATUS="$http_code"

    if [ "$curl_rc" -ne 0 ]; then
      rm -f -- "$hdr_file"
      if [ "$curl_rc" -eq 60 ] || [ "$curl_rc" -eq 51 ] || [ "$curl_rc" -eq 77 ]; then
        agsbx_log_err "HTTPS TLS certificate verification failed (curl exit ${curl_rc}): $(agsbx_redact_url "$cur_url")"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      agsbx_log_err "HTTPS request failed (curl exit ${curl_rc}): $(agsbx_redact_url "$cur_url")"
      return "${AGSBX_EXIT_TEMPFAIL:-7}"
    fi
    if ! [[ "$http_code" =~ $re_code ]]; then
      rm -f -- "$hdr_file"
      agsbx_log_err "HTTPS request returned invalid status code: ${http_code:-empty}"
      return "${AGSBX_EXIT_TEMPFAIL:-7}"
    fi

    case "$http_code" in
      2[0-9][0-9])
        rm -f -- "$hdr_file"
        return 0
        ;;
      301|302|303|307|308)
        if [ "$hop" -ge "$max_hops" ]; then
          rm -f -- "$hdr_file"
          agsbx_log_err "HTTPS redirect limit exceeded (${max_hops}): $(agsbx_redact_url "$cur_url")"
          return "${AGSBX_EXIT_TEMPFAIL:-7}"
        fi
        loc=$(_agsbx_http_extract_location "$hdr_file") || loc=''
        if [ -z "$loc" ]; then
          rm -f -- "$hdr_file"
          agsbx_log_err "HTTPS ${http_code} redirect missing Location header"
          return "${AGSBX_EXIT_TEMPFAIL:-7}"
        fi
        next_url=$(_agsbx_http_resolve_redirect_url "$cur_url" "$loc") || {
          rm -f -- "$hdr_file"
          agsbx_log_err "rejected unsafe redirect target from $(agsbx_redact_url "$cur_url")"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        }
        cur_url="$next_url"
        hop=$(( hop + 1 ))
        ;;
      429|5[0-9][0-9])
        rm -f -- "$hdr_file"
        agsbx_log_err "transient remote HTTP ${http_code}: $(agsbx_redact_url "$cur_url")"
        return "${AGSBX_EXIT_TEMPFAIL:-7}"
        ;;
      *)
        rm -f -- "$hdr_file"
        agsbx_log_err "HTTP ${http_code} fetching $(agsbx_redact_url "$cur_url")"
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
        ;;
    esac
  done

  rm -f -- "$hdr_file"
  return "${AGSBX_EXIT_TEMPFAIL:-7}"
}

# Fallback wget implementation (GNU wget enforces --https-only + --max-redirect=0 per-hop)
_agsbx_http_fetch_via_wget() {
  local url="${1:-}"
  local tmp_out="${2:-}"
  local allow_csv="${3:-}"
  local max_time="${4:-120}"
  local accept_hdr="${5:-}"
  local show_progress="${6:-no}"
  local max_hops="${AGSBX_HTTP_MAX_REDIRECTS:-5}"
  local ua="airgosbx-dev2/${AGSBX_SEMVER:-2.0.0}"
  local wget_help is_gnu='no' cur_url="$url" hop=0 hdr_file wget_rc http_code loc next_url chk_rc
  local use_bar='no'
  local wget_args

  if [ "$show_progress" = 'yes' ] && declare -F agsbx_ui_progress_enabled >/dev/null 2>&1 && agsbx_ui_progress_enabled; then
    use_bar='yes'
  fi

  wget_help=$(agsbx_http_run_clean_env wget --help 2>&1) || true
  case "$wget_help" in
    *'--https-only'*)
      case "$wget_help" in
        *'--max-redirect'*) is_gnu='yes' ;;
      esac
      ;;
  esac

  if [ "$is_gnu" = 'no' ]; then
    # BusyBox wget lacks --max-redirect=0; validate initial URL strictly and bound timeout
    chk_rc=0
    agsbx_http_check_url_allowed "$cur_url" "$allow_csv" || chk_rc=$?
    if [ "$chk_rc" -ne 0 ]; then
      return "$chk_rc"
    fi
    if [ "$use_bar" = 'yes' ]; then
      wget_args=( wget -T "$max_time" -U "$ua" -O "$tmp_out" )
    else
      wget_args=( wget -q -T "$max_time" -U "$ua" -O "$tmp_out" )
    fi
    if [ -n "$accept_hdr" ]; then
      wget_args+=( --header="Accept: ${accept_hdr}" )
    fi
    wget_args+=( -- "$cur_url" )
    if declare -F agsbx_proc_timeout_probe >/dev/null 2>&1 && agsbx_proc_timeout_probe; then
      case "${_AGSBX_TIMEOUT_STYLE:-}" in
        gnu_k)     wget_args=( timeout -k 3 "$max_time" "${wget_args[@]}" ) ;;
        posix)     wget_args=( timeout "$max_time" "${wget_args[@]}" ) ;;
        busybox_t) wget_args=( timeout -t "$max_time" "${wget_args[@]}" ) ;;
      esac
    fi
    AGSBX_HTTP_LAST_URL="$cur_url"
    AGSBX_HTTP_LAST_STATUS=''
    if [ "$use_bar" = 'yes' ]; then
      if agsbx_http_run_clean_env "${wget_args[@]}"; then
        AGSBX_HTTP_LAST_STATUS='200'
        return 0
      fi
    elif agsbx_http_run_clean_env "${wget_args[@]}" 2>/dev/null; then
      AGSBX_HTTP_LAST_STATUS='200'
      return 0
    fi
    agsbx_log_err "HTTPS download failed via wget: $(agsbx_redact_url "$cur_url")"
    return "${AGSBX_EXIT_TEMPFAIL:-7}"
  fi

  hdr_file=$(mktemp "${tmp_out}.hdr.XXXXXX") || return 1
  chmod 0600 -- "$hdr_file" || { rm -f -- "$hdr_file"; return 1; }

  while [ "$hop" -le "$max_hops" ]; do
    chk_rc=0
    agsbx_http_check_url_allowed "$cur_url" "$allow_csv" || chk_rc=$?
    if [ "$chk_rc" -ne 0 ]; then
      rm -f -- "$hdr_file"
      agsbx_log_err "blocked HTTPS URL outside allowlist: $(agsbx_redact_url "$cur_url")"
      return "$chk_rc"
    fi

    : > "$hdr_file"
    : > "$tmp_out"
    wget_args=(
      wget -q -S
      --https-only
      --max-redirect=0
      --timeout="$max_time"
      --tries=1
      -U "$ua"
      -O "$tmp_out"
    )
    if [ -n "$accept_hdr" ]; then
      wget_args+=( --header="Accept: ${accept_hdr}" )
    fi
    wget_args+=( -- "$cur_url" )

    wget_rc=0
    if [ "$use_bar" = 'yes' ] && declare -F agsbx_ui_wait_start >/dev/null 2>&1; then
      local w_pid=''
      agsbx_ui_wait_start "正在下載：${cur_url##*/}" "$max_time"
      ( agsbx_http_run_clean_env "${wget_args[@]}" ) </dev/null >/dev/null 2>"$hdr_file" 8>&- 9>&- &
      w_pid=$!
      while kill -0 "$w_pid" 2>/dev/null; do
        if [ "${_AGSBX_TX_SIGNAL_CAUGHT:-0}" -ne 0 ]; then
          kill -TERM "$w_pid" 2>/dev/null || true
          wait "$w_pid" 2>/dev/null || true
          agsbx_ui_wait_end fail '下載已中斷'
          rm -f -- "$hdr_file"
          return "$_AGSBX_TX_SIGNAL_CAUGHT"
        fi
        agsbx_ui_wait_tick "$max_time"
        sleep 0.25 2>/dev/null || sleep 1
      done
      wait "$w_pid" || wget_rc=$?
      agsbx_ui_wait_end clear
    else
      agsbx_http_run_clean_env "${wget_args[@]}" 2>"$hdr_file" || wget_rc=$?
    fi
    http_code=$(LC_ALL=C awk '
      /^[[:space:]]*HTTP\/[0-9.]+[[:space:]]+[0-9][0-9][0-9]/ {
        c = $2
      }
      END { if (c != "") print c }
    ' "$hdr_file")
    AGSBX_HTTP_LAST_URL="$cur_url"
    AGSBX_HTTP_LAST_STATUS="$http_code"

    case "$http_code" in
      2[0-9][0-9])
        if [ "$wget_rc" -eq 0 ]; then
          rm -f -- "$hdr_file"
          return 0
        fi
        rm -f -- "$hdr_file"
        return "${AGSBX_EXIT_TEMPFAIL:-7}"
        ;;
      301|302|303|307|308)
        if [ "$hop" -ge "$max_hops" ]; then
          rm -f -- "$hdr_file"
          return "${AGSBX_EXIT_TEMPFAIL:-7}"
        fi
        loc=$(_agsbx_http_extract_location "$hdr_file") || loc=''
        next_url=$(_agsbx_http_resolve_redirect_url "$cur_url" "$loc") || {
          rm -f -- "$hdr_file"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        }
        cur_url="$next_url"
        hop=$(( hop + 1 ))
        ;;
      429|5[0-9][0-9]|'')
        rm -f -- "$hdr_file"
        return "${AGSBX_EXIT_TEMPFAIL:-7}"
        ;;
      *)
        rm -f -- "$hdr_file"
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
        ;;
    esac
  done

  rm -f -- "$hdr_file"
  return "${AGSBX_EXIT_TEMPFAIL:-7}"
}

# Hardened HTTPS file fetcher with allowlist enforcement and atomic destination placement.
# Args: $1=url, $2=dest_abs_path, $3=allowed_hosts_csv, $4=max_time(opt), $5=accept_hdr(opt), $6=show_progress(yes|no)
# Returns: 0=ok, 1=4xx/write err, 2=bad input/non-https, 3=host blocked, 6=no client, 7=transient err
agsbx_http_fetch_file() {
  local url="${1:-}"
  local dest="${2:-}"
  local allow_csv="${3:-}"
  local max_time="${4:-${AGSBX_HTTP_MAX_TIME:-120}}"
  local accept_hdr="${5:-}"
  local show_progress="${6:-no}"
  local re_pos='^[1-9][0-9]*$'
  local chk_rc=0 client parent tmp_out fetch_rc=0

  AGSBX_HTTP_LAST_STATUS=''
  AGSBX_HTTP_LAST_URL=''

  if [ -z "$url" ] || [ -z "$dest" ] || [ -z "$allow_csv" ] || ! [[ "$max_time" =~ $re_pos ]]; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  if ! agsbx_fs_is_safe_abs_path "$dest"; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  case "$dest" in
    */) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac
  if [ -L "$dest" ] || [ -d "$dest" ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  parent="${dest%/*}"
  [ -n "$parent" ] || parent='/'
  if [ ! -d "$parent" ] || [ -L "$parent" ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_http_check_url_allowed "$url" "$allow_csv" || chk_rc=$?
  if [ "$chk_rc" -ne 0 ]; then
    agsbx_log_err "rejected HTTPS URL (${chk_rc}): $(agsbx_redact_url "$url")"
    return "$chk_rc"
  fi

  client=$(agsbx_http_detect_client) || {
    agsbx_log_err "missing required HTTP client: curl or wget (D-3: install manually)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  }

  tmp_out=$(mktemp "${parent}/.agsbx-dl.XXXXXX") || return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  if ! chmod 0600 -- "$tmp_out"; then
    rm -f -- "$tmp_out"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  if [ "$client" = 'curl' ]; then
    _agsbx_http_fetch_via_curl "$url" "$tmp_out" "$allow_csv" "$max_time" "$accept_hdr" "$show_progress" || fetch_rc=$?
  else
    _agsbx_http_fetch_via_wget "$url" "$tmp_out" "$allow_csv" "$max_time" "$accept_hdr" "$show_progress" || fetch_rc=$?
  fi

  if [ "$fetch_rc" -ne 0 ]; then
    rm -f -- "$tmp_out"
    return "$fetch_rc"
  fi

  if ! mv -f -- "$tmp_out" "$dest"; then
    rm -f -- "$tmp_out"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi
  return 0
}

agsbx_http_fetch_json() {
  local url="${1:-}"
  local dest="${2:-}"
  local allow_csv="${3:-}"
  local max_time="${4:-30}"
  agsbx_http_fetch_file "$url" "$dest" "$allow_csv" "$max_time" 'application/vnd.github+json'
}

# Hardened HTTPS JSON POST helper with strict host allowlist, HTTP 2xx enforcement,
# clean environment (#12), and curl/wget fallback (used by WARP registration in S4.4).
# Args: $1=url, $2=json_payload, $3=dest_abs_path, $4=allowed_hosts_csv, $5=max_time(opt), $6=user_agent(opt)
# Returns: 0=HTTP 2xx, 1=4xx/write err, 2=bad input, 3=host/TLS blocked, 6=no client, 7=transient/5xx
agsbx_http_post_json() {
  local url="${1:-}"
  local payload="${2:-}"
  local dest="${3:-}"
  local allow_csv="${4:-}"
  local max_time="${5:-20}"
  local ua="${6:-airgosbx-dev2/${AGSBX_SEMVER:-2.0.0}}"
  local connect_t="${AGSBX_HTTP_CONNECT_TIMEOUT:-15}"
  local re_pos='^[1-9][0-9]*$'
  local re_code='^[0-9]{3}$'
  local chk_rc=0 client parent tmp_out payload_file hdr_file http_code='' post_rc=0
  local curl_args wget_args wget_help is_gnu='no'

  AGSBX_HTTP_LAST_STATUS=''
  AGSBX_HTTP_LAST_URL="$url"

  if [ -z "$url" ] || [ -z "$payload" ] || [ -z "$dest" ] || [ -z "$allow_csv" ] || ! [[ "$max_time" =~ $re_pos ]]; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  if ! agsbx_fs_is_safe_abs_path "$dest"; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  case "$dest" in
    */) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac
  if [ -L "$dest" ] || [ -d "$dest" ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  parent="${dest%/*}"
  [ -n "$parent" ] || parent='/'
  if [ ! -d "$parent" ] || [ -L "$parent" ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_http_check_url_allowed "$url" "$allow_csv" || chk_rc=$?
  if [ "$chk_rc" -ne 0 ]; then
    agsbx_log_err "rejected HTTPS POST URL (${chk_rc}): $(agsbx_redact_url "$url")"
    return "$chk_rc"
  fi

  client=$(agsbx_http_detect_client) || {
    agsbx_log_err "missing required HTTP client: curl or wget (D-3: install manually)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  }

  tmp_out=$(mktemp "${parent}/.agsbx-post.XXXXXX") || return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  payload_file=$(mktemp "${parent}/.agsbx-body.XXXXXX") || { rm -f -- "$tmp_out"; return "${AGSBX_EXIT_RUNTIME_ERR:-1}"; }
  hdr_file=$(mktemp "${parent}/.agsbx-hdr.XXXXXX") || { rm -f -- "$tmp_out" "$payload_file"; return "${AGSBX_EXIT_RUNTIME_ERR:-1}"; }
  if ! chmod 0600 -- "$tmp_out" "$payload_file" "$hdr_file" || ! printf '%s' "$payload" > "$payload_file"; then
    rm -f -- "$tmp_out" "$payload_file" "$hdr_file"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  if [ "$client" = 'curl' ]; then
    curl_args=(
      curl -sS
      --proto '=https'
      --max-redirs 0
      --connect-timeout "$connect_t"
      --max-time "$max_time"
      -A "$ua"
      -H 'Content-Type: application/json'
      --data-binary "@${payload_file}"
      -D "$hdr_file"
      -o "$tmp_out"
      -w '%{http_code}'
      -- "$url"
    )
    http_code=$(agsbx_http_run_clean_env "${curl_args[@]}" 2>/dev/null) || post_rc=$?
    AGSBX_HTTP_LAST_STATUS="$http_code"
    if [ "$post_rc" -ne 0 ]; then
      rm -f -- "$tmp_out" "$payload_file" "$hdr_file"
      if [ "$post_rc" -eq 60 ] || [ "$post_rc" -eq 51 ] || [ "$post_rc" -eq 77 ]; then
        agsbx_log_err "HTTPS POST TLS verification failed (curl exit ${post_rc}): $(agsbx_redact_url "$url")"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      agsbx_log_err "HTTPS POST failed (curl exit ${post_rc}): $(agsbx_redact_url "$url")"
      return "${AGSBX_EXIT_TEMPFAIL:-7}"
    fi
  else
    wget_help=$(agsbx_http_run_clean_env wget --help 2>&1) || true
    case "$wget_help" in
      *'--https-only'*'post-file'*|*'post-file'*'--https-only'*) is_gnu='yes' ;;
      *'--https-only'*)
        case "$wget_help" in
          *'--post-file'*|*'--post-data'*) is_gnu='yes' ;;
        esac
        ;;
    esac
    if [ "$is_gnu" = 'yes' ]; then
      wget_args=(
        wget -q -S
        --https-only
        --max-redirect=0
        --timeout="$max_time"
        --tries=1
        -U "$ua"
        --header='Content-Type: application/json'
        --post-file="$payload_file"
        -O "$tmp_out"
        -- "$url"
      )
      agsbx_http_run_clean_env "${wget_args[@]}" 2>"$hdr_file" || post_rc=$?
      http_code=$(LC_ALL=C awk '
        /^[[:space:]]*HTTP\/[0-9.]+[[:space:]]+[0-9][0-9][0-9]/ { c = $2 }
        END { if (c != "") print c }
      ' "$hdr_file")
      AGSBX_HTTP_LAST_STATUS="$http_code"
    else
      wget_args=(
        wget -q -S -T "$max_time" -U "$ua"
        --header='Content-Type: application/json'
        --post-data="$payload"
        -O "$tmp_out"
        -- "$url"
      )
      if declare -F agsbx_proc_timeout_probe >/dev/null 2>&1 && agsbx_proc_timeout_probe; then
        case "${_AGSBX_TIMEOUT_STYLE:-}" in
          gnu_k)     wget_args=( timeout -k 3 "$max_time" "${wget_args[@]}" ) ;;
          posix)     wget_args=( timeout "$max_time" "${wget_args[@]}" ) ;;
          busybox_t) wget_args=( timeout -t "$max_time" "${wget_args[@]}" ) ;;
        esac
      fi
      agsbx_http_run_clean_env "${wget_args[@]}" 2>"$hdr_file" || post_rc=$?
      http_code=$(LC_ALL=C awk '
        /^[[:space:]]*HTTP\/[0-9.]+[[:space:]]+[0-9][0-9][0-9]/ { c = $2 }
        END { if (c != "") print c }
      ' "$hdr_file")
      if [ -z "$http_code" ] && [ "$post_rc" -eq 0 ]; then
        http_code='200'
      fi
      AGSBX_HTTP_LAST_STATUS="$http_code"
    fi
  fi

  rm -f -- "$payload_file" "$hdr_file"

  if ! [[ "$http_code" =~ $re_code ]]; then
    rm -f -- "$tmp_out"
    agsbx_log_err "HTTPS POST returned invalid HTTP status (${http_code:-empty}): $(agsbx_redact_url "$url")"
    return "${AGSBX_EXIT_TEMPFAIL:-7}"
  fi

  case "$http_code" in
    2[0-9][0-9])
      if [ "$post_rc" -ne 0 ]; then
        rm -f -- "$tmp_out"
        return "${AGSBX_EXIT_TEMPFAIL:-7}"
      fi
      if ! mv -f -- "$tmp_out" "$dest"; then
        rm -f -- "$tmp_out"
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
      fi
      return 0
      ;;
    429|5[0-9][0-9])
      rm -f -- "$tmp_out"
      agsbx_log_err "HTTPS POST transient HTTP ${http_code}: $(agsbx_redact_url "$url")"
      return "${AGSBX_EXIT_TEMPFAIL:-7}"
      ;;
    *)
      rm -f -- "$tmp_out"
      agsbx_log_err "HTTPS POST rejected with HTTP ${http_code}: $(agsbx_redact_url "$url")"
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
      ;;
  esac
}

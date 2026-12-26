#!/usr/bin/env bash
# Airgosbx dev2 — Standalone Bootstrap Installer (dev2/install.sh)
# Isolated from v1 (main/airgosbx.sh); never falls back to v1 root script.
# - Without deploy vars/args: installs /root/agsbx/app/ + /usr/local/bin/agsbx only (no meta/install.json).
# - With deploy vars/args: hands original tri-state env and argv verbatim to same-release main.sh.
# - All download/checksum/extract tools run under `env -i` so user secrets never leak to child procs.

_B_REPO="${AGSBX_REPO_SLUG:-hugobaum/sbxrago}"
_B_HOME="${HOME:-/root}"
while [ "${#_B_HOME}" -gt 1 ] && [ "${_B_HOME%/}" != "$_B_HOME" ]; do
  _B_HOME="${_B_HOME%/}"
done
_B_ROOT="${AGSBX_ROOT:-${_B_HOME}/agsbx}"
while [ "${#_B_ROOT}" -gt 1 ] && [ "${_B_ROOT%/}" != "$_B_ROOT" ]; do
  _B_ROOT="${_B_ROOT%/}"
done
_B_LAUNCHER_DST="${AGSBX_LAUNCHER_PATH:-/usr/local/bin/agsbx}"
_B_LOCK_FILE="${AGSBX_LOCK_FILE:-${_B_HOME}/.agsbx-operation.lock}"
_B_STAGE=''

_b_tty_color() {
  local fd="${1:-1}"
  [ -z "${NO_COLOR:-}" ] || return 1
  [ "${TERM:-dumb}" != 'dumb' ] || return 1
  case "$fd" in
    1) [ -t 1 ] ;;
    2) [ -t 2 ] ;;
    *) return 1 ;;
  esac
}

_b_info() {
  if _b_tty_color 1; then
    printf '  \033[36m*\033[0m %s\n' "$*"
  else
    printf '* %s\n' "$*"
  fi
}

_b_progress_enabled() {
  [ -t 2 ] && [ "${TERM:-dumb}" != 'dumb' ]
}

_b_step() {
  if _b_progress_enabled; then
    if _b_tty_color 2; then
      printf '\n  \033[1;36m#\033[0m \033[1m%s\033[0m\n' "$*" >&2
    else
      printf '\n  # %s\n' "$*" >&2
    fi
  fi
  return 0
}

_b_step_ok() {
  if _b_progress_enabled; then
    if _b_tty_color 2; then
      printf '  \033[32m✓\033[0m %s\n' "$*" >&2
    else
      printf '  ✓ %s\n' "$*" >&2
    fi
  fi
  return 0
}

_b_step_note() {
  if _b_progress_enabled; then
    if _b_tty_color 2; then
      printf '  \033[36m-\033[0m %s\n' "$*" >&2
    else
      printf '  - %s\n' "$*" >&2
    fi
  fi
  return 0
}

_b_ok() {
  if _b_tty_color 1; then
    printf '  \033[32m✓\033[0m %s\n' "$*"
  else
    printf '✓ %s\n' "$*"
  fi
}

_b_err() {
  if _b_tty_color 2; then
    printf '  \033[31m✗\033[0m %s\n' "$*" >&2
  else
    printf '✗ %s\n' "$*" >&2
  fi
}

_b_print_entry_banner() {
  _b_progress_enabled || return 0
  [ "${AGSBX_UI_BANNER_SHOWN:-0}" != '1' ] || return 0
  export AGSBX_UI_BANNER_SHOWN=1
  local c_c='' c_dc='' c_b='' c_g='' c_0=''
  if _b_tty_color 2; then
    c_c=$'\033[36m'; c_dc=$'\033[2;36m'; c_b=$'\033[1m'; c_g=$'\033[32m'; c_0=$'\033[0m'
  fi
  printf '%s================================================================%s\n' "$c_c" "$c_0" >&2
  printf '  %sAirGoSBX dev2 引導安裝與部署入口%s\n' "$c_b" "$c_0" >&2
  printf '%s----------------------------------------------------------------%s\n' "$c_dc" "$c_0" >&2
  printf '  專案地址：  github.com/%s\n' "${_B_REPO:-hugobaum/sbxrago}" >&2
  printf '  參考來源：  yonggekkk/argosbx\n' >&2
  printf '  安裝通道：  %sdev2 官方套件（SHA-256 驗真）%s\n' "$c_g" "$c_0" >&2
  printf '%s================================================================%s\n' "$c_c" "$c_0" >&2
  return 0
}

_b_print_installed_banner() {
  local ver="${1:-v2.0.0}"
  local rel_id="${2:-}"
  local c_g='' c_c='' c_y='' c_d='' c_b='' c_0=''
  if _b_tty_color 1; then
    c_g=$'\033[32m'
    c_c=$'\033[36m'
    c_y=$'\033[33m'
    c_d=$'\033[2m'
    c_b=$'\033[1m'
    c_0=$'\033[0m'
  fi

  printf '\n'
  printf '                %s     /\\_/\\ %s\n' "$c_y" "$c_0"
  printf '                %s ~--( •.• )%s\n' "$c_y" "$c_0"
  printf '%s%s%s\n' "$c_c" ' ______________________________________________________________' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" '   ___   _         ____         ____   ____  __  __' "$c_c" '           /' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" '  / _ \ (_) _ __  / ___|  ___  / ___| | __ ) \ \/ /' "$c_c" '          /    /' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" ' | |_| || || '\''__|| |  _  / _ \ \___ \ |  _ \  \  / ' "$c_c" '    .----/----/--.' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" ' | | | || || |   | |_| || (_) | ___) || |_) | /  \ ' "$c_c" '   (    /    /    \' "$c_0"
  printf '%s%s%s%s%s\n' "$c_g" ' |_| |_||_||_|    \____| \___/ |____/ |____/ /_/\_\' "$c_c" '    \__/    /' "$c_0"
  printf '\n'
  _b_ok "${c_b}AirGoSBX ${ver}${c_0} 管理程式安裝完成（尚未部署代理服務）"
  printf '%s----------------------------------------------------------------%s\n' "$c_d" "$c_0"
  printf '  安裝目錄      %s/app\n' "$_B_ROOT"
  printf '  啟動命令      %s\n' "$_B_LAUNCHER_DST"
  if [ -n "$rel_id" ]; then
    printf '  發行版本      %s%s%s\n' "$c_c" "$rel_id" "$c_0"
  fi
  printf '\n%s── 快速開始 ──%s\n' "$c_c" "$c_0"
  printf '  %s%-24s%s %s\n' "$c_y" 'agsbx' "$c_0" '開啟互動式管理選單 (TUI)'
  printf '  %s%-24s%s %s\n' "$c_y" 'vlpt=443 agsbx' "$c_0" '直接以環境變數部署（完全相容 v1 風格）'
  printf '  %s%-24s%s %s\n' "$c_y" 'agsbx vars / cmds / help' "$c_0" '檢視變數、命令與完整速查表'
  printf '\n'
}

_b_cleanup_stage() {
  if [ -n "$_B_STAGE" ] && [ -d "$_B_STAGE" ]; then
    rm -rf -- "$_B_STAGE"
  fi
}
trap _b_cleanup_stage EXIT

# Run a command with stripped environment so user deploy secrets (agk/subpass/uuid/etc.) never leak
_b_run_clean_env() {
  local path_val="${PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"
  local tmp_val="${TMPDIR:-/tmp}"
  local env_args=( -i "PATH=${path_val}" "HOME=${_B_HOME}" "TMPDIR=${tmp_val}" 'LC_ALL=C' )
  [ -n "${HTTP_PROXY:-}" ]  && env_args+=( "HTTP_PROXY=${HTTP_PROXY}" )
  [ -n "${HTTPS_PROXY:-}" ] && env_args+=( "HTTPS_PROXY=${HTTPS_PROXY}" )
  [ -n "${NO_PROXY:-}" ]    && env_args+=( "NO_PROXY=${NO_PROXY}" )
  [ -n "${http_proxy:-}" ]  && env_args+=( "http_proxy=${http_proxy}" )
  [ -n "${https_proxy:-}" ] && env_args+=( "https_proxy=${https_proxy}" )
  [ -n "${no_proxy:-}" ]    && env_args+=( "no_proxy=${no_proxy}" )
  env "${env_args[@]}" "$@"
}

_b_check_platform_and_tools() {
  local os_name missing='' tool pm='unknown' install_hint=''
  os_name=$(uname -s 2>/dev/null) || os_name='unknown'
  if [ "$os_name" != 'Linux' ]; then
    if _b_progress_enabled; then
      _b_err "安全保護：AirGoSBX dev2 僅用於 Linux VPS（目前系統：${os_name}），已終止。"
    else
      _b_err "Airgosbx dev2 requires Linux (detected: ${os_name})"
    fi
    return 6
  fi
  if [ "$(id -u)" -ne 0 ]; then
    if _b_progress_enabled; then
      _b_err "權限不足：部署 AirGoSBX dev2 需要 root 系統權限，請改用 sudo 或 root 執行。"
    else
      _b_err "Airgosbx dev2 installation requires root privilege"
    fi
    return 6
  fi

  _b_step "正在檢查主機系統與必備基礎工具..."
  # D-3: never silently install host packages; report exact missing tools and exit 6
  for tool in bash tar gzip sha256sum awk mktemp flock chmod mv cp mkdir rmdir rm stat; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      missing="${missing}${missing:+ }${tool}"
    fi
  done
  if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    missing="${missing}${missing:+ }curl/wget"
  fi
  if [ -n "$missing" ]; then
    if command -v apt-get >/dev/null 2>&1; then
      pm='apt'; install_hint="apt-get update && apt-get install -y curl tar gzip coreutils util-linux gawk"
    elif command -v dnf >/dev/null 2>&1; then
      pm='dnf'; install_hint="dnf install -y curl tar gzip coreutils util-linux gawk"
    elif command -v yum >/dev/null 2>&1; then
      pm='yum'; install_hint="yum install -y curl tar gzip coreutils util-linux gawk"
    elif command -v apk >/dev/null 2>&1; then
      pm='apk'; install_hint="apk add --no-cache bash curl tar gzip coreutils util-linux"
    elif command -v pacman >/dev/null 2>&1; then
      pm='pacman'; install_hint="pacman -S --noconfirm curl tar gzip coreutils util-linux gawk"
    elif command -v zypper >/dev/null 2>&1; then
      pm='zypper'; install_hint="zypper install -y curl tar gzip coreutils util-linux gawk"
    fi
    if _b_progress_enabled; then
      _b_err "缺少必備系統工具：${missing}"
      if [ -n "$install_hint" ]; then
        _b_err "請先透過系統套件管理器 (${pm}) 安裝後重試：${install_hint}"
      else
        _b_err "請先透過系統套件管理器安裝上述工具後再執行 dev2/install.sh。"
      fi
    else
      _b_err "missing required host tools: ${missing}"
      _b_err "please install them via your distro package manager before running dev2/install.sh"
    fi
    return 6
  fi
  _b_step_ok "主機環境與基礎工具檢查通過（Linux / $(uname -m 2>/dev/null || printf 'unknown') / root）"
  return 0
}

_b_is_safe_https_url() {
  local url="${1:-}"
  case "$url" in
    https://*) ;;
    *) return 1 ;;
  esac
  # Reject explicit v1 root script URLs to prevent cross-generation takeover
  case "$url" in
    */airgosbx.sh|*/airgosbx.sh\?*) return 1 ;;
  esac
  return 0
}

_b_fetch_https() {
  local url="${1:-}"
  local out="${2:-}"
  local show_progress="${3:-no}"
  _b_is_safe_https_url "$url" || {
    _b_err "rejected non-HTTPS or v1 URL: ${url}"
    return 2
  }
  if command -v curl >/dev/null 2>&1; then
    if [ "$show_progress" = 'yes' ] && _b_progress_enabled; then
      _b_run_clean_env curl -fL '-#' \
        --proto '=https' \
        --proto-redir '=https' \
        --connect-timeout 15 \
        --max-time 120 \
        -o "$out" \
        -- "$url"
    else
      _b_run_clean_env curl -fsSL \
        --proto '=https' \
        --proto-redir '=https' \
        --connect-timeout 15 \
        --max-time 120 \
        -o "$out" \
        -- "$url"
    fi
  else
    if [ "$show_progress" = 'yes' ] && _b_progress_enabled; then
      _b_run_clean_env wget --https-only --timeout=30 -O "$out" -- "$url"
    else
      _b_run_clean_env wget -q --https-only --timeout=30 -O "$out" -- "$url"
    fi
  fi
}

# Validate release tarball member types & exact paths BEFORE extraction (GNU & BusyBox tar safe)
_b_verify_tar_members() {
  local archive="${1:-}"
  local verb_out path_out

  verb_out=$(_b_run_clean_env tar -tzvf "$archive" 2>/dev/null) || {
    _b_err "cannot inspect release archive metadata"
    return 1
  }
  printf '%s\n' "$verb_out" | _b_run_clean_env awk '
    BEGIN { count = 0 }
    NF == 0 { next }
    {
      t = substr($1, 1, 1)
      if (t != "-" && t != "d") {
        print "REJECT_TYPE:" $1 > "/dev/stderr"
        exit 1
      }
      if (index($0, " -> ") > 0) {
        print "REJECT_LINK:" $0 > "/dev/stderr"
        exit 1
      }
      count++
    }
    END { if (count == 0) exit 1 }
  ' || return 1

  path_out=$(_b_run_clean_env tar -tzf "$archive" 2>/dev/null) || {
    _b_err "cannot list release archive paths"
    return 1
  }
  printf '%s\n' "$path_out" | _b_run_clean_env awk '
    BEGIN { count = 0 }
    {
      path = $0
      if (path == "") next
      sub(/^\.\//, "", path)
      sub(/\/$/, "", path)
      if (path == "" || path == ".") next
      if (substr(path, 1, 1) == "/") {
        print "REJECT_ABS:" path > "/dev/stderr"
        exit 1
      }
      if (path !~ /^[A-Za-z0-9_.\/-]+$/) {
        print "REJECT_CHAR:" path > "/dev/stderr"
        exit 1
      }
      if (path == ".." || index("/" path "/", "/../") > 0 || index("/" path "/", "/./") > 0 || index(path, "//") > 0) {
        print "REJECT_TRAVERSAL:" path > "/dev/stderr"
        exit 1
      }
      if (path ~ /^(tests|dev2|OldVersion|auditreports|dist|\.git)(\/|$)/ || path == "AGENTS.md" || path == "auditreport.md") {
        print "REJECT_FORBIDDEN:" path > "/dev/stderr"
        exit 1
      }
      if (path in seen) {
        print "REJECT_DUP:" path > "/dev/stderr"
        exit 1
      }
      seen[path] = 1
      count++
    }
    END { if (count == 0) exit 1 }
  '
}

_b_verify_unpacked_bundle() {
  local dir="${1:-}"
  local req rel_path f_type f_mode full stat_out='' actual_perm idx=0
  local stat_paths=() exp_modes=() rel_paths=()
  local re_rel='^[A-Za-z0-9_./-]+$'
  local re_perm='^[0-7]{3,4}$'

  for req in launcher.sh main.sh modules.list manifest.sha256 manifest.meta; do
    if [ ! -f "${dir}/${req}" ] || [ -L "${dir}/${req}" ]; then
      _b_err "release bundle missing required file: ${req}"
      return 1
    fi
  done
  for req in src contracts; do
    if [ ! -d "${dir}/${req}" ] || [ -L "${dir}/${req}" ]; then
      _b_err "release bundle missing required dir: ${req}"
      return 1
    fi
  done

  while IFS=$'\t' read -r rel_path f_type f_mode; do
    [ -n "$rel_path" ] || continue
    case "$rel_path" in
      /*|.|..|./*|../*|*/.|*/..|*/./*|*/../*|*//*) _b_err "unsafe path in manifest.meta: ${rel_path}"; return 1 ;;
    esac
    [[ "$rel_path" =~ $re_rel ]] || { _b_err "bad char in manifest.meta: ${rel_path}"; return 1; }
    [[ "$f_mode" =~ $re_perm ]] || { _b_err "invalid mode in manifest.meta for ${rel_path}: ${f_mode}"; return 1; }
    full="${dir}/${rel_path}"
    [ ! -L "$full" ] || { _b_err "symlink rejected in bundle: ${rel_path}"; return 1; }
    case "$f_type" in
      file) [ -f "$full" ] && [ ! -d "$full" ] || { _b_err "type mismatch (file): ${rel_path}"; return 1; } ;;
      dir)  [ -d "$full" ] || { _b_err "type mismatch (dir): ${rel_path}"; return 1; } ;;
      *)    _b_err "unknown type in manifest.meta: ${f_type}"; return 1 ;;
    esac
    stat_paths+=( "$full" )
    exp_modes+=( "$f_mode" )
    rel_paths+=( "$rel_path" )
  done < "${dir}/manifest.meta"
  [ "${#stat_paths[@]}" -gt 0 ] || { _b_err "empty manifest.meta"; return 1; }

  stat_out=$(_b_run_clean_env stat -c '%a' -- "${stat_paths[@]}" 2>/dev/null) || {
    _b_err "cannot stat bundle entries"
    return 1
  }
  while IFS= read -r actual_perm; do
    [ "$idx" -lt "${#stat_paths[@]}" ] || { _b_err "unexpected extra stat output"; return 1; }
    if ! [[ "$actual_perm" =~ $re_perm ]] \
      || [ $(( 8#$actual_perm & 022 )) -ne 0 ] \
      || [ $(( 8#$actual_perm )) -ne $(( 8#${exp_modes[$idx]} )) ]; then
      _b_err "mode mismatch for ${rel_paths[$idx]} (expected=${exp_modes[$idx]}, actual=${actual_perm})"
      return 1
    fi
    idx=$(( idx + 1 ))
  done <<EOF_B_STAT
$stat_out
EOF_B_STAT
  [ "$idx" -eq "${#stat_paths[@]}" ] || { _b_err "incomplete stat output for bundle entries"; return 1; }

  if ! ( cd -- "$dir" && _b_run_clean_env sha256sum -c manifest.sha256 >/dev/null 2>&1 ); then
    _b_err "release bundle manifest.sha256 verification failed"
    return 1
  fi
  return 0
}

# Resolve release_id, tarball URL, and external .sha256 URL (supports explicit bundle or GitHub Release API)
_b_resolve_release_source() {
  local tag="${AGSBX_RELEASE_TAG:-}"
  local bundle_url="${AGSBX_BUNDLE_URL:-}"
  local sha_url="${AGSBX_SHA256_URL:-}"
  local rel_id="${AGSBX_RELEASE_ID:-}"
  local api_url api_json asset_line
  local re_rel='^v2\.[0-9]+\.[0-9]+-[0-9]{6}(\.[1-9][0-9]*)?-[0-9a-f]{7,12}$'

  if [ -n "$bundle_url" ]; then
    [ -n "$sha_url" ] || sha_url="${bundle_url}.sha256"
    if [ -z "$rel_id" ]; then
      rel_id="${bundle_url##*/}"
      rel_id="${rel_id#airgosbx-}"
      rel_id="${rel_id%.tar.gz}"
    fi
    if ! [[ "$rel_id" =~ $re_rel ]]; then
      _b_err "cannot derive valid v2 release_id from bundle URL (got: ${rel_id})"
      return 2
    fi
    _B_RESOLVED_REL_ID="$rel_id"
    _B_RESOLVED_BUNDLE_URL="$bundle_url"
    _B_RESOLVED_SHA_URL="$sha_url"
    return 0
  fi

  if [ -n "$tag" ]; then
    case "$tag" in
      v2.*) ;;
      *) _b_err "AGSBX_RELEASE_TAG must target a v2.x.y release (got: ${tag})"; return 2 ;;
    esac
    api_url="https://api.github.com/repos/${_B_REPO}/releases/tags/${tag}"
  else
    api_url="https://api.github.com/repos/${_B_REPO}/releases?per_page=20"
  fi

  api_json="${_B_STAGE}/release-api.json"
  if ! _b_fetch_https "$api_url" "$api_json"; then
    _b_err "failed to query dev2 release metadata from ${api_url}"
    return 7
  fi

  # Extract first matching v2 tarball + exact paired .sha256 on GitHub host (mawk-safe, zero {m,n})
  asset_line=$(_b_run_clean_env awk '
    BEGIN { n_tar = 0 }
    /"browser_download_url"[[:space:]]*:[[:space:]]*"https:\/\/(github\.com|objects\.githubusercontent\.com)\// {
      u = $0
      sub(/^.*"browser_download_url"[[:space:]]*:[[:space:]]*"/, "", u)
      sub(/".*$/, "", u)
      if (u ~ /\/airgosbx-v2\.[0-9]+\.[0-9]+-[0-9][0-9][0-9][0-9][0-9][0-9](\.[1-9][0-9]*)?-[0-9a-f]+\.tar\.gz$/) {
        n_tar++
        tar_list[n_tar] = u
      } else if (u ~ /\/airgosbx-v2\.[0-9]+\.[0-9]+-[0-9][0-9][0-9][0-9][0-9][0-9](\.[1-9][0-9]*)?-[0-9a-f]+\.tar\.gz\.sha256$/) {
        sha_map[u] = 1
      }
    }
    END {
      for (i = 1; i <= n_tar; i++) {
        t = tar_list[i]
        s = t ".sha256"
        if (s in sha_map) {
          print t "\t" s
          exit 0
        }
      }
    }
  ' "$api_json")

  if [ -z "$asset_line" ]; then
    _b_err "no installable dev2 release bundle (v2.x.y) found in ${_B_REPO}; refusing to fall back to v1"
    return 3
  fi

  _B_RESOLVED_BUNDLE_URL="${asset_line%%	*}"
  _B_RESOLVED_SHA_URL="${asset_line#*	}"
  rel_id="${_B_RESOLVED_BUNDLE_URL##*/}"
  rel_id="${rel_id#airgosbx-}"
  rel_id="${rel_id%.tar.gz}"
  if ! [[ "$rel_id" =~ $re_rel ]]; then
    _b_err "resolved asset does not match dev2 release_id contract: ${rel_id}"
    return 3
  fi
  _B_RESOLVED_REL_ID="$rel_id"
  return 0
}

_b_has_deploy_env() {
  local _bk _bi=1 _bp _bu
  for _bk in vlpt xhpt xhypt vxpt vwpt xvcdnpt xvargopt \
             xdns xicmp xdrive shypt tupt anpt arpt sspt \
             vmpt sopt naive mierupt mierurange \
             cdnym argo agn agk warp secp securl ipv cert sub systune; do
    if [ -n "${!_bk+x}" ]; then
      return 0
    fi
  done
  while [ "$_bi" -le 16 ]; do
    _bp="secp${_bi}"
    _bu="securl${_bi}"
    if [ -n "${!_bp+x}" ] || [ -n "${!_bu+x}" ]; then
      return 0
    fi
    _bi=$(( _bi + 1 ))
  done
  return 1
}

_b_main() {
  local expected_sha actual_sha archive sha_file unpack_dir
  local target_rel_dir prev_rel_id='' cur_kv_tmp launcher_tmp ver_line now_utc
  local re_sha='^[0-9a-f]{64}$'
  local selfcheck_out

  _b_print_entry_banner
  _b_check_platform_and_tools || return $?

  umask 077
  _B_STAGE=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-bootstrap.XXXXXX") || {
    _b_err "failed to create isolated staging directory"
    return 1
  }
  chmod 0700 -- "$_B_STAGE" || return 1

  _b_step "正在查詢 AirGoSBX dev2 最新發行版本..."
  _b_resolve_release_source || return $?
  if _b_progress_enabled; then
    _b_step_note "正在下載發行套件：${_B_RESOLVED_REL_ID}"
  else
    _b_info "downloading Airgosbx dev2 release: ${_B_RESOLVED_REL_ID}"
  fi

  archive="${_B_STAGE}/bundle.tar.gz"
  sha_file="${_B_STAGE}/bundle.tar.gz.sha256"
  if ! _b_fetch_https "$_B_RESOLVED_BUNDLE_URL" "$archive" 'yes' \
    || ! _b_fetch_https "$_B_RESOLVED_SHA_URL" "$sha_file" 'no'; then
    _b_err "failed downloading release bundle or external SHA-256 checksum"
    return 7
  fi

  _b_step_note "正在校驗 SHA-256、封包清單與套件自檢..."
  expected_sha=$(_b_run_clean_env awk 'NF >= 1 { print tolower($1); exit }' "$sha_file")
  actual_sha=$(_b_run_clean_env sha256sum -- "$archive" | _b_run_clean_env awk '{ print tolower($1) }')
  if ! [[ "$expected_sha" =~ $re_sha ]] || [ "$expected_sha" != "$actual_sha" ]; then
    _b_err "release archive SHA-256 mismatch (expected=${expected_sha:-invalid}, actual=${actual_sha:-none})"
    return 3
  fi

  _b_verify_tar_members "$archive" || return 3

  unpack_dir="${_B_STAGE}/unpack"
  mkdir -p -- "$unpack_dir" && chmod 0700 -- "$unpack_dir" || return 1
  if ! ( umask 022 && _b_run_clean_env tar -xzf "$archive" -C "$unpack_dir" ); then
    _b_err "failed extracting verified release archive"
    return 1
  fi
  _b_verify_unpacked_bundle "$unpack_dir" || return 3

  # Run read-only selfcheck on candidate bundle before touching host
  selfcheck_out=$(_b_run_clean_env bash "${unpack_dir}/main.sh" __selfcheck) || {
    _b_err "candidate release selfcheck failed"
    return 3
  }
  _b_step_ok "套件校驗與自檢通過 (SHA-256: ${actual_sha:0:12})"
  ver_line=$(printf '%s\n' "$selfcheck_out" | _b_run_clean_env awk '
    /^SELFCHECK_OK / {
      sub(/^.*version=/, "")
      sub(/ contract=.*$/, "")
      print
      exit
    }
  ')
  [ -n "$ver_line" ] || ver_line='v2.0.0 (261226)'

  # Acquire exclusive operation lock outside removable root before writing host files
  if [ -L "$_B_LOCK_FILE" ] || [ -d "$_B_LOCK_FILE" ]; then
    _b_err "unsafe lock path: ${_B_LOCK_FILE}"
    return 3
  fi
  : >> "$_B_LOCK_FILE" || return 3
  exec 8>>"$_B_LOCK_FILE" || return 3
  if ! flock -n 8; then
    _b_err "another agsbx operation is currently running; retry later"
    return 7
  fi

  # Ownership safety: refuse to take over an unmanaged non-empty directory or symlink
  if [ -L "$_B_ROOT" ] || { [ -e "$_B_ROOT" ] && [ ! -d "$_B_ROOT" ]; }; then
    _b_err "refusing unsafe root path: ${_B_ROOT}"
    return 3
  fi
  if [ -d "$_B_ROOT" ] && [ ! -f "${_B_ROOT}/app/current.kv" ] && [ ! -f "${_B_ROOT}/meta/install.json" ]; then
    if [ -n "$(ls -A -- "$_B_ROOT" 2>/dev/null)" ]; then
      _b_err "refusing to take over unmanaged non-empty directory: ${_B_ROOT}"
      return 3
    fi
  fi
  if [ -L "$_B_LAUNCHER_DST" ] || [ -d "$_B_LAUNCHER_DST" ]; then
    _b_err "refusing unsafe launcher path: ${_B_LAUNCHER_DST}"
    return 3
  fi
  if [ -f "$_B_LAUNCHER_DST" ]; then
    if ! _b_run_clean_env awk '/^# Airgosbx dev2 — Fixed Stable Launcher/ { ok=1; exit } END { exit (ok ? 0 : 1) }' "$_B_LAUNCHER_DST" 2>/dev/null; then
      _b_err "refusing to overwrite non-dev2 command at ${_B_LAUNCHER_DST} (remove v1/foreign shortcut first)"
      return 3
    fi
  fi

  mkdir -p -- "${_B_ROOT}/app/releases" || return 1
  chmod 0700 -- "$_B_ROOT" "${_B_ROOT}/app" "${_B_ROOT}/app/releases" || return 1

  if [ -f "${_B_ROOT}/app/current.kv" ] && [ ! -L "${_B_ROOT}/app/current.kv" ]; then
    prev_rel_id=$(_b_run_clean_env awk -F= '$1 == "release_id" { print $2; exit }' "${_B_ROOT}/app/current.kv")
  fi

  target_rel_dir="${_B_ROOT}/app/releases/${_B_RESOLVED_REL_ID}"
  if [ -d "$target_rel_dir" ] && [ ! -L "$target_rel_dir" ] && _b_verify_unpacked_bundle "$target_rel_dir" 2>/dev/null; then
    if _b_progress_enabled; then
      _b_step_note "本機已存在相同且驗真通過的發行套件：${_B_RESOLVED_REL_ID}（直接複用）"
    else
      _b_info "release ${_B_RESOLVED_REL_ID} already installed and verified"
    fi
  else
    _b_step_note "正在安裝管理程式套件至 ${_B_ROOT}/app 與快捷命令 ${_B_LAUNCHER_DST}..."
    local stage_rel_dir
    stage_rel_dir=$(mktemp -d "${_B_ROOT}/app/releases/.stage-${_B_RESOLVED_REL_ID}.XXXXXX") || return 1
    if ! chmod 0755 -- "$stage_rel_dir" \
      || ! cp -pR -- "${unpack_dir}/." "${stage_rel_dir}/" \
      || ! chmod 0755 -- "${stage_rel_dir}/launcher.sh" "${stage_rel_dir}/main.sh" \
      || ! _b_verify_unpacked_bundle "$stage_rel_dir"; then
      rm -rf -- "$stage_rel_dir"
      _b_err "failed staging verified release directory"
      return 1
    fi
    if [ -e "$target_rel_dir" ]; then
      rm -rf -- "$target_rel_dir" || { rm -rf -- "$stage_rel_dir"; return 1; }
    fi
    if ! mv -- "$stage_rel_dir" "$target_rel_dir"; then
      rm -rf -- "$stage_rel_dir"
      return 1
    fi
  fi

  # Install fixed launcher atomically
  mkdir -p -- "${_B_LAUNCHER_DST%/*}" || return 1
  launcher_tmp=$(mktemp "${_B_LAUNCHER_DST%/*}/.agsbx-launcher.XXXXXX") || return 1
  if ! cp -p -- "${target_rel_dir}/launcher.sh" "$launcher_tmp" \
    || ! chmod 0755 -- "$launcher_tmp" \
    || ! mv -f -- "$launcher_tmp" "$_B_LAUNCHER_DST"; then
    rm -f -- "$launcher_tmp"
    _b_err "failed installing launcher to ${_B_LAUNCHER_DST}"
    return 1
  fi

  # Atomically write app/current.kv (KV1 format, LC_ALL=C sorted keys)
  now_utc=$(_b_run_clean_env date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) || now_utc='1970-01-01T00:00:00Z'
  cur_kv_tmp=$(mktemp "${_B_ROOT}/app/.current.kv.XXXXXX") || return 1
  chmod 0600 -- "$cur_kv_tmp" || { rm -f -- "$cur_kv_tmp"; return 1; }
  {
    printf '# AIRGOSBX_KV_V1 schema=app_current version=1\n'
    printf 'contract_version=2.0.0\n'
    printf 'launcher_compat=1\n'
    if [ -n "$prev_rel_id" ] && [ "$prev_rel_id" != "$_B_RESOLVED_REL_ID" ]; then
      printf 'previous_release_id=%s\n' "$prev_rel_id"
    fi
    printf 'release_id=%s\n' "$_B_RESOLVED_REL_ID"
    printf 'updated_at=%s\n' "$now_utc"
    printf 'version=%s\n' "$ver_line"
  } > "$cur_kv_tmp" || { rm -f -- "$cur_kv_tmp"; return 1; }
  if ! mv -f -- "$cur_kv_tmp" "${_B_ROOT}/app/current.kv"; then
    rm -f -- "$cur_kv_tmp"
    return 1
  fi

  # Clean staging before optional handoff (exec replaces process so EXIT trap will not fire on exec)
  _b_cleanup_stage
  _B_STAGE=''

  # Entry separation (§5.3): without deploy vars or positional args, stop at app-only install
  if [ "$#" -eq 0 ] && ! _b_has_deploy_env; then
    if [ -t 1 ] && [ "${TERM:-dumb}" != 'dumb' ]; then
      _b_print_installed_banner "$ver_line" "$_B_RESOLVED_REL_ID"
    else
      _b_ok "Airgosbx ${ver_line} management program installed (${_B_ROOT}/app & ${_B_LAUNCHER_DST})."
      _b_info "No proxy services deployed yet. Run 'agsbx' to open the interactive menu."
    fi
    return 0
  fi

  # Handoff directly to installed same-release main.sh under already-held exclusive lock
  _b_step_ok "管理程式已安裝就緒 (${ver_line})，正在移交部署流程..."
  export AGSBX_LOCK_HELD='exclusive'
  export AGSBX_ACTIVE_RELEASE_ID="$_B_RESOLVED_REL_ID"
  export AGSBX_INVOKED_VIA='bootstrap'
  export AGSBX_ROOT="$_B_ROOT"
  exec bash "${target_rel_dir}/main.sh" "$@"
}

_b_main "$@"
exit $?

# Airgosbx dev2 — L1 Hardened Filesystem Primitives (zero symlinks, no sed -i)

[ -n "${_AGSBX_MOD_LIB_FS_LOADED:-}" ] && return 0
_AGSBX_MOD_LIB_FS_LOADED=1

_AGSBX_STAT_STYLE=''

# Reject empty, relative, >4096 bytes, control chars, //, /./, /../, trailing /. or /..
agsbx_fs_is_safe_abs_path() {
  local p="${1:-}"
  local rc_ctrl
  if [ -z "$p" ] || [ "${#p}" -gt 4096 ]; then
    return 1
  fi
  case "$p" in
    /*) ;;
    *) return 1 ;;
  esac
  rc_ctrl=0
  agsbx_str_has_ctrl "$p" || rc_ctrl=$?
  [ "$rc_ctrl" -eq 1 ] || return 1
  case "$p" in
    *//*|*/./*|*/../*|*/.|*/..)
      return 1
      ;;
  esac
  return 0
}

# True iff child is strictly inside parent (lexical check on safe absolute paths)
agsbx_fs_is_strict_subpath() {
  local parent="${1:-}"
  local child="${2:-}"
  agsbx_fs_is_safe_abs_path "$parent" || return 1
  agsbx_fs_is_safe_abs_path "$child" || return 1
  while [ "${#parent}" -gt 1 ] && [ "${parent%/}" != "$parent" ]; do
    parent="${parent%/}"
  done
  while [ "${#child}" -gt 1 ] && [ "${child%/}" != "$child" ]; do
    child="${child%/}"
  done
  [ "$child" != "$parent" ] || return 1
  if [ "$parent" = '/' ]; then
    case "$child" in
      /*) return 0 ;;
      *) return 1 ;;
    esac
  fi
  case "$child" in
    "${parent}/"*) return 0 ;;
    *) return 1 ;;
  esac
}

# Walks path top-down; rejects any symlink along existing prefix; prints deepest existing dir (R3-18)
agsbx_fs_deepest_existing_parent() {
  local target="${1:-}"
  local rest cur seg deepest='/'
  agsbx_fs_is_safe_abs_path "$target" || return 1
  [ "$target" != '/' ] || { printf '/\n'; return 0; }

  rest="${target#/}"
  cur=''
  while [ -n "$rest" ]; do
    case "$rest" in
      */*)
        seg="${rest%%/*}"
        rest="${rest#*/}"
        ;;
      *)
        seg="$rest"
        rest=''
        ;;
    esac
    cur="${cur}/${seg}"
    if [ -L "$cur" ]; then
      return 1
    fi
    if [ -d "$cur" ]; then
      deepest="$cur"
    elif [ -e "$cur" ]; then
      # Existing non-directory component before leaf cannot be a parent directory
      if [ -n "$rest" ]; then
        return 1
      fi
      break
    else
      break
    fi
  done

  printf '%s\n' "$deepest"
}

_agsbx_fs_probe_stat_style() {
  if [ -n "$_AGSBX_STAT_STYLE" ]; then
    return 0
  fi
  if stat -c '%u %a' / >/dev/null 2>&1; then
    _AGSBX_STAT_STYLE='gnu'
    return 0
  fi
  if stat -f '%u %Lp' / >/dev/null 2>&1; then
    _AGSBX_STAT_STYLE='bsd'
    return 0
  fi
  return 1
}

# Internal *_into helper populates $2 in caller scope so _AGSBX_STAT_STYLE caches in parent shell.
_agsbx_fs_stat_uid_mode_into() {
  local _fs_target="${1:-}"
  local _fs_out=''
  [ -n "$_fs_target" ] || return 1
  _agsbx_fs_probe_stat_style || return 1
  if [ "$_AGSBX_STAT_STYLE" = 'gnu' ]; then
    _fs_out=$(stat -c '%u %a' -- "$_fs_target" 2>/dev/null) || return 1
  else
    _fs_out=$(stat -f '%u %Lp' -- "$_fs_target" 2>/dev/null) || return 1
  fi
  printf -v "$2" '%s' "$_fs_out"
  return 0
}

# Prints "<uid> <octal_perm>" without following symlinks
agsbx_fs_stat_uid_mode() {
  local _fs_val=''
  _agsbx_fs_stat_uid_mode_into "${1:-}" _fs_val || return 1
  printf '%s\n' "$_fs_val"
}

# Strict ownership, non-symlink, type (file|dir), no group/other write, and optional exact octal mode (R3-24)
agsbx_fs_check_owner_and_mode() {
  local target="${1:-}"
  local expected_type="${2:-file}"
  local required_uid="${3:-0}"
  local required_mode="${4:-}"
  local stat_out uid perm
  local re_uid='^[0-9]+$'
  local re_perm='^[0-7]{3,4}$'

  agsbx_fs_is_safe_abs_path "$target" || return 1
  [ ! -L "$target" ] || return 1

  case "$expected_type" in
    file)
      [ -f "$target" ] && [ ! -d "$target" ] || return 1
      ;;
    dir)
      [ -d "$target" ] || return 1
      ;;
    *)
      return 1
      ;;
  esac

  _agsbx_fs_stat_uid_mode_into "$target" stat_out || return 1
  uid="${stat_out%% *}"
  perm="${stat_out##* }"
  [[ "$uid" =~ $re_uid ]] || return 1
  [[ "$perm" =~ $re_perm ]] || return 1
  [ "$uid" = "$required_uid" ] || return 1
  [ $(( 8#$perm & 022 )) -eq 0 ] || return 1
  if [ -n "$required_mode" ]; then
    [[ "$required_mode" =~ $re_perm ]] || return 1
    [ $(( 8#$perm )) -eq $(( 8#$required_mode )) ] || return 1
  fi
  return 0
}

# Safely ensure directory exists with explicit mode.
# Optional 3rd arg `no_symlink_base` restricts symlink-chain enforcement to that base downward
# (useful when an OS ancestor like /var/run -> /run or CI $TMPDIR is symlinked; empty = full chain from /).
agsbx_fs_ensure_dir() {
  local dir="${1:-}"
  local mode="${2:-0700}"
  local no_symlink_base="${3:-}"
  local re_mode='^0?[0-7]{3}$'
  local deepest rest cur seg

  agsbx_fs_is_safe_abs_path "$dir" || return 1
  [[ "$mode" =~ $re_mode ]] || return 1
  while [ "${#dir}" -gt 1 ] && [ "${dir%/}" != "$dir" ]; do
    dir="${dir%/}"
  done
  [ "$dir" != '/' ] || return 1
  [ ! -L "$dir" ] || return 1
  if [ -e "$dir" ] && [ ! -d "$dir" ]; then
    return 1
  fi

  if [ -z "$no_symlink_base" ]; then
    deepest=$(agsbx_fs_deepest_existing_parent "$dir") || return 1
    [ -n "$deepest" ] || return 1
  else
    agsbx_fs_is_safe_abs_path "$no_symlink_base" || return 1
    while [ "${#no_symlink_base}" -gt 1 ] && [ "${no_symlink_base%/}" != "$no_symlink_base" ]; do
      no_symlink_base="${no_symlink_base%/}"
    done
    [ ! -L "$no_symlink_base" ] || return 1
    if [ "$dir" != "$no_symlink_base" ]; then
      agsbx_fs_is_strict_subpath "$no_symlink_base" "$dir" || return 1
      rest="${dir#"$no_symlink_base"/}"
      cur="$no_symlink_base"
      while [ -n "$rest" ]; do
        case "$rest" in
          */*) seg="${rest%%/*}"; rest="${rest#*/}" ;;
          *)   seg="$rest"; rest='' ;;
        esac
        cur="${cur}/${seg}"
        [ ! -L "$cur" ] || return 1
        if [ -e "$cur" ] && [ ! -d "$cur" ]; then
          return 1
        fi
      done
    fi
  fi

  mkdir -p -- "$dir" || return 1
  [ -d "$dir" ] && [ ! -L "$dir" ] || return 1
  chmod "$mode" -- "$dir" || return 1
  return 0
}

# Atomic file writer reading stdin; sets permissions BEFORE writing data to protect secrets
agsbx_fs_atomic_write_file() {
  local dest="${1:-}"
  local mode="${2:-0600}"
  local re_mode='^0?[0-7]{3}$'
  local parent tmp_tpl tmp

  agsbx_fs_is_safe_abs_path "$dest" || return 1
  [[ "$mode" =~ $re_mode ]] || return 1
  case "$dest" in
    */) return 1 ;;
  esac
  [ ! -L "$dest" ] || return 1
  [ ! -d "$dest" ] || return 1

  parent="${dest%/*}"
  [ -n "$parent" ] || parent='/'
  [ -d "$parent" ] && [ ! -L "$parent" ] || return 1

  if [ "$parent" = '/' ]; then
    tmp_tpl='/.agsbx-tmp.XXXXXX'
  else
    tmp_tpl="${parent}/.agsbx-tmp.XXXXXX"
  fi

  tmp=$(mktemp "$tmp_tpl") || return 1
  if ! chmod "$mode" -- "$tmp"; then
    rm -f -- "$tmp"
    return 1
  fi
  if ! cat > "$tmp"; then
    rm -f -- "$tmp"
    return 1
  fi
  if ! mv -f -- "$tmp" "$dest"; then
    rm -f -- "$tmp"
    return 1
  fi
  return 0
}

_agsbx_fs_sha256_file_into() {
  local _fs_file="${1:-}"
  local _fs_raw='' _fs_hash=''
  local _fs_re_sha='^[0-9a-f]{64}$'

  [ -n "$_fs_file" ] && [ -f "$_fs_file" ] && [ ! -L "$_fs_file" ] && [ -r "$_fs_file" ] || return 1
  if command -v sha256sum >/dev/null 2>&1; then
    _fs_raw=$(sha256sum -- "$_fs_file" 2>/dev/null) || return 1
  elif command -v shasum >/dev/null 2>&1; then
    _fs_raw=$(shasum -a 256 -- "$_fs_file" 2>/dev/null) || return 1
  else
    return 1
  fi
  _agsbx_to_lower_into "${_fs_raw%%[[:space:]]*}" _fs_hash
  [[ "$_fs_hash" =~ $_fs_re_sha ]] || return 1
  printf -v "$2" '%s' "$_fs_hash"
  return 0
}

# Single-file lowercase SHA-256 hash
agsbx_fs_sha256_file() {
  local _fs_val=''
  _agsbx_fs_sha256_file_into "${1:-}" _fs_val || return 1
  printf '%s\n' "$_fs_val"
}

agsbx_fs_safe_remove_file() {
  local file="${1:-}"
  agsbx_fs_is_safe_abs_path "$file" || return 1
  case "$file" in
    */) return 1 ;;
  esac
  [ ! -L "$file" ] || return 1
  if [ ! -e "$file" ]; then
    return 0
  fi
  [ -f "$file" ] && [ ! -d "$file" ] || return 1
  rm -f -- "$file"
}

agsbx_fs_safe_rmdir_empty() {
  local dir="${1:-}"
  agsbx_fs_is_safe_abs_path "$dir" || return 1
  [ "$dir" != '/' ] || return 1
  [ ! -L "$dir" ] || return 1
  if [ ! -e "$dir" ]; then
    return 0
  fi
  [ -d "$dir" ] || return 1
  rmdir -- "$dir"
}

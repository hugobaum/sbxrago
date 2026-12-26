# Airgosbx dev2 — L1 Hardened Filesystem Primitives (zero symlinks, no sed -i)

[ -n "${_AGSBX_MOD_LIB_FS_LOADED:-}" ] && return 0
_AGSBX_MOD_LIB_FS_LOADED=1

_AGSBX_STAT_STYLE=''
_AGSBX_SHA256_TOOL=''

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

# Walks path top-down; rejects any symlink along existing prefix; populates $2 with deepest existing dir (R3-18)
_agsbx_fs_deepest_existing_parent_into() {
  local _dep_target="${1:-}"
  local _dep_rest _dep_cur _dep_seg _dep_deepest='/'
  agsbx_fs_is_safe_abs_path "$_dep_target" || return 1
  if [ "$_dep_target" = '/' ]; then
    printf -v "$2" '%s' '/'
    return 0
  fi

  _dep_rest="${_dep_target#/}"
  _dep_cur=''
  while [ -n "$_dep_rest" ]; do
    case "$_dep_rest" in
      */*)
        _dep_seg="${_dep_rest%%/*}"
        _dep_rest="${_dep_rest#*/}"
        ;;
      *)
        _dep_seg="$_dep_rest"
        _dep_rest=''
        ;;
    esac
    _dep_cur="${_dep_cur}/${_dep_seg}"
    if [ -L "$_dep_cur" ]; then
      return 1
    fi
    if [ -d "$_dep_cur" ]; then
      _dep_deepest="$_dep_cur"
    elif [ -e "$_dep_cur" ]; then
      # Existing non-directory component before leaf cannot be a parent directory
      if [ -n "$_dep_rest" ]; then
        return 1
      fi
      break
    else
      break
    fi
  done

  printf -v "$2" '%s' "$_dep_deepest"
  return 0
}

# Walks path top-down; rejects any symlink along existing prefix; prints deepest existing dir (R3-18)
agsbx_fs_deepest_existing_parent() {
  local _ret_deepest=''
  _agsbx_fs_deepest_existing_parent_into "${1:-}" _ret_deepest || return 1
  printf '%s\n' "$_ret_deepest"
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

# Batch stat helper: single stat invocation for multiple targets
_agsbx_fs_stat_batch_into() {
  local _fs_out_var="$1"
  shift || return 1
  local _fs_res=''
  [ "$#" -gt 0 ] || { printf -v "$_fs_out_var" '%s' ''; return 0; }
  _agsbx_fs_probe_stat_style || return 1
  if [ "$_AGSBX_STAT_STYLE" = 'gnu' ]; then
    _fs_res=$(stat -c '%u %a' -- "$@" 2>/dev/null) || return 1
  else
    _fs_res=$(stat -f '%u %Lp' -- "$@" 2>/dev/null) || return 1
  fi
  printf -v "$_fs_out_var" '%s' "$_fs_res"
  return 0
}

# Batched ownership/mode check: $1=required_uid, remaining args="file|dir:<mode|strict|>:<abs_path>"
_agsbx_fs_check_owner_and_mode_batch() {
  local required_uid="${1:-0}"
  shift || return 1
  local spec kind rest req_mode target stat_out line idx=0 uid perm
  local paths=() modes=()
  local re_uid='^[0-9]+$'
  local re_perm='^[0-7]{3,4}$'

  [ "$#" -gt 0 ] || return 0
  for spec in "$@"; do
    kind="${spec%%:*}"
    rest="${spec#*:}"
    req_mode="${rest%%:*}"
    target="${rest#*:}"
    agsbx_fs_is_safe_abs_path "$target" || return 1
    [ ! -L "$target" ] || return 1
    case "$kind" in
      file) [ -f "$target" ] && [ ! -d "$target" ] || return 1 ;;
      dir)  [ -d "$target" ] || return 1 ;;
      *)    return 1 ;;
    esac
    if [ -n "$req_mode" ] && [ "$req_mode" != 'strict' ]; then
      [[ "$req_mode" =~ $re_perm ]] || return 1
    fi
    paths+=( "$target" )
    modes+=( "$req_mode" )
  done

  _agsbx_fs_stat_batch_into stat_out "${paths[@]}" || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    [ "$idx" -lt "${#paths[@]}" ] || return 1
    uid="${line%% *}"
    perm="${line##* }"
    [[ "$uid" =~ $re_uid ]] && [[ "$perm" =~ $re_perm ]] || return 1
    [ "$uid" = "$required_uid" ] || return 1
    req_mode="${modes[$idx]}"
    if [ "$req_mode" = 'strict' ]; then
      [ $(( 8#$perm & 077 )) -eq 0 ] || return 1
    else
      [ $(( 8#$perm & 022 )) -eq 0 ] || return 1
      if [ -n "$req_mode" ]; then
        [ $(( 8#$perm )) -eq $(( 8#$req_mode )) ] || return 1
      fi
    fi
    idx=$(( idx + 1 ))
  done <<EOF_FS_BATCH_STAT
$stat_out
EOF_FS_BATCH_STAT
  [ "$idx" -eq "${#paths[@]}" ]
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
    _agsbx_fs_deepest_existing_parent_into "$dir" deepest || return 1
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

# Zero-pipe atomic writer for in-memory string content (sets permissions BEFORE writing data)
_agsbx_fs_atomic_write_str() {
  local dest="${1:-}"
  local mode="${2:-0600}"
  local content="${3:-}"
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
  if ! printf '%s' "$content" > "$tmp"; then
    rm -f -- "$tmp"
    return 1
  fi
  if ! mv -f -- "$tmp" "$dest"; then
    rm -f -- "$tmp"
    return 1
  fi
  return 0
}

_agsbx_fs_probe_sha256_tool() {
  if [ -n "$_AGSBX_SHA256_TOOL" ]; then
    return 0
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    _AGSBX_SHA256_TOOL='sha256sum'
    return 0
  fi
  if command -v shasum >/dev/null 2>&1; then
    _AGSBX_SHA256_TOOL='shasum'
    return 0
  fi
  return 1
}

_agsbx_fs_sha256_file_into() {
  local _fs_file="${1:-}"
  local _fs_raw='' _fs_hash=''
  local _fs_re_sha='^[0-9a-f]{64}$'

  [ -n "$_fs_file" ] && [ -f "$_fs_file" ] && [ ! -L "$_fs_file" ] && [ -r "$_fs_file" ] || return 1
  _agsbx_fs_probe_sha256_tool || return 1
  if [ "$_AGSBX_SHA256_TOOL" = 'sha256sum' ]; then
    _fs_raw=$(sha256sum -- "$_fs_file" 2>/dev/null) || return 1
  else
    _fs_raw=$(shasum -a 256 -- "$_fs_file" 2>/dev/null) || return 1
  fi
  _agsbx_to_lower_into "${_fs_raw%%[[:space:]]*}" _fs_hash
  [[ "$_fs_hash" =~ $_fs_re_sha ]] || return 1
  printf -v "$2" '%s' "$_fs_hash"
  return 0
}

# Single-process batch SHA-256 for N regular non-symlink files; writes newline-separated lowercase hashes to $1
_agsbx_fs_sha256_batch_into() {
  local _fs_out_var="$1"
  shift || return 1
  local _fs_f _fs_raw='' _fs_line _fs_h _fs_res='' _fs_cnt=0 _fs_nl=$'\n'
  local _fs_re_sha='^[0-9a-f]{64}$'

  [ "$#" -gt 0 ] || { printf -v "$_fs_out_var" '%s' ''; return 0; }
  for _fs_f in "$@"; do
    [ -n "$_fs_f" ] && [ -f "$_fs_f" ] && [ ! -L "$_fs_f" ] && [ -r "$_fs_f" ] || return 1
  done
  _agsbx_fs_probe_sha256_tool || return 1
  if [ "$_AGSBX_SHA256_TOOL" = 'sha256sum' ]; then
    _fs_raw=$(sha256sum -- "$@" 2>/dev/null) || return 1
  else
    _fs_raw=$(shasum -a 256 -- "$@" 2>/dev/null) || return 1
  fi
  while IFS= read -r _fs_line || [ -n "$_fs_line" ]; do
    [ -n "$_fs_line" ] || continue
    _agsbx_to_lower_into "${_fs_line%%[[:space:]]*}" _fs_h
    [[ "$_fs_h" =~ $_fs_re_sha ]] || return 1
    if [ -n "$_fs_res" ]; then
      _fs_res="${_fs_res}${_fs_nl}${_fs_h}"
    else
      _fs_res="$_fs_h"
    fi
    _fs_cnt=$(( _fs_cnt + 1 ))
  done <<EOF_FS_BATCH_SHA
$_fs_raw
EOF_FS_BATCH_SHA
  [ "$_fs_cnt" -eq "$#" ] || return 1
  printf -v "$_fs_out_var" '%s' "$_fs_res"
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

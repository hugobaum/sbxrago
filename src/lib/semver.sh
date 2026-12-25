# Airgosbx dev2 — L1 SemVer 2.0.0 & Release Direction Engine (R3-12, Mita prerelease, D-10)

[ -n "${_AGSBX_MOD_LIB_SEMVER_LOADED:-}" ] && return 0
_AGSBX_MOD_LIB_SEMVER_LOADED=1

# Strict SemVer 2.0.0 validator (optional leading 'v'; preserves prerelease & build metadata)
agsbx_semver_valid() {
  local raw="${1:-}"
  local ver core rest pre build seg
  local re_core='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
  local re_zero_lead='^0[0-9]+$'
  local re_pre='^[0-9A-Za-z-]+$'
  local re_bld='^[0-9A-Za-z-]+$'

  [ -n "$raw" ] || return 1
  ver="${raw#v}"
  [ -n "$ver" ] || return 1

  # Split optional +build
  case "$ver" in
    *+*)
      build="${ver#*+}"
      ver="${ver%%+*}"
      [ -n "$build" ] || return 1
      case "$build" in
        *+*|.*|*.|*..*) return 1 ;;
      esac
      rest="$build"
      while [ -n "$rest" ]; do
        case "$rest" in
          *.*) seg="${rest%%.*}"; rest="${rest#*.}" ;;
          *)   seg="$rest"; rest='' ;;
        esac
        [[ "$seg" =~ $re_bld ]] || return 1
      done
      ;;
  esac

  # Split optional -prerelease
  case "$ver" in
    *-*)
      core="${ver%%-*}"
      pre="${ver#*-}"
      [ -n "$pre" ] || return 1
      case "$pre" in
        .*|*.|*..*) return 1 ;;
      esac
      rest="$pre"
      while [ -n "$rest" ]; do
        case "$rest" in
          *.*) seg="${rest%%.*}"; rest="${rest#*.}" ;;
          *)   seg="$rest"; rest='' ;;
        esac
        [[ "$seg" =~ $re_pre ]] || return 1
        # Numeric prerelease identifiers must not have leading zeros (SemVer 2.0.0 §9)
        if [[ "$seg" =~ $re_zero_lead ]]; then
          return 1
        fi
      done
      ;;
    *)
      core="$ver"
      ;;
  esac

  [[ "$core" =~ $re_core ]]
}

# Prints normalized SemVer without leading 'v' (preserves prerelease suffix)
agsbx_semver_normalize() {
  local raw="${1:-}"
  agsbx_semver_valid "$raw" || return 1
  printf '%s\n' "${raw#v}"
}

# Tri-state: 0=prerelease, 1=stable, 2=invalid SemVer
agsbx_semver_is_prerelease() {
  local raw="${1:-}"
  local no_build
  agsbx_semver_valid "$raw" || return 2
  no_build="${raw#v}"
  no_build="${no_build%%+*}"
  case "$no_build" in
    *-*) return 0 ;;
    *)   return 1 ;;
  esac
}

# Prints major version integer (returns 2 if invalid)
agsbx_semver_major() {
  local raw="${1:-}"
  local norm
  agsbx_semver_valid "$raw" || return 2
  norm="${raw#v}"
  printf '%s\n' "${norm%%.*}"
}

_agsbx_semver_cmp_num_str_into() {
  local LC_ALL=C
  local _sx="${1:-}" _sy="${2:-}"
  if [ "${#_sx}" -ne "${#_sy}" ]; then
    if [ "${#_sx}" -lt "${#_sy}" ]; then printf -v "$3" '%s' '-1'; else printf -v "$3" '%s' '1'; fi
    return 0
  fi
  if [ "$_sx" = "$_sy" ]; then
    printf -v "$3" '%s' '0'
  elif [[ "$_sx" < "$_sy" ]]; then
    printf -v "$3" '%s' '-1'
  else
    printf -v "$3" '%s' '1'
  fi
}

# Pure-Bash SemVer 2.0.0 §11 comparator (zero forks/awk; build metadata ignored).
# Stores -1, 0, or 1 into $3; returns 0 on success, 2 on invalid input.
_agsbx_semver_cmp_into() {
  local LC_ALL=C
  local _sa="${1:-}" _sb="${2:-}"
  local _va _vb _ca _cb _pa='' _pb='' _r='0'
  local _a1 _a2 _a3 _b1 _b2 _b3 _rest _ia _ib _an _bn
  local _re_num='^[0-9]+$'

  agsbx_semver_valid "$_sa" || return 2
  agsbx_semver_valid "$_sb" || return 2
  _va="${_sa#v}"; _va="${_va%%+*}"
  _vb="${_sb#v}"; _vb="${_vb%%+*}"

  case "$_va" in
    *-*) _ca="${_va%%-*}"; _pa="${_va#*-}" ;;
    *)   _ca="$_va" ;;
  esac
  case "$_vb" in
    *-*) _cb="${_vb%%-*}"; _pb="${_vb#*-}" ;;
    *)   _cb="$_vb" ;;
  esac

  _a1="${_ca%%.*}"; _rest="${_ca#*.}"; _a2="${_rest%%.*}"; _a3="${_rest#*.}"
  _b1="${_cb%%.*}"; _rest="${_cb#*.}"; _b2="${_rest%%.*}"; _b3="${_rest#*.}"

  _agsbx_semver_cmp_num_str_into "$_a1" "$_b1" _r
  if [ "$_r" != '0' ]; then printf -v "$3" '%s' "$_r"; return 0; fi
  _agsbx_semver_cmp_num_str_into "$_a2" "$_b2" _r
  if [ "$_r" != '0' ]; then printf -v "$3" '%s' "$_r"; return 0; fi
  _agsbx_semver_cmp_num_str_into "$_a3" "$_b3" _r
  if [ "$_r" != '0' ]; then printf -v "$3" '%s' "$_r"; return 0; fi

  if [ -z "$_pa" ] && [ -z "$_pb" ]; then printf -v "$3" '%s' '0'; return 0; fi
  if [ -z "$_pa" ]; then printf -v "$3" '%s' '1'; return 0; fi
  if [ -z "$_pb" ]; then printf -v "$3" '%s' '-1'; return 0; fi

  while [ -n "$_pa" ] && [ -n "$_pb" ]; do
    case "$_pa" in
      *.*) _ia="${_pa%%.*}"; _pa="${_pa#*.}" ;;
      *)   _ia="$_pa"; _pa='' ;;
    esac
    case "$_pb" in
      *.*) _ib="${_pb%%.*}"; _pb="${_pb#*.}" ;;
      *)   _ib="$_pb"; _pb='' ;;
    esac
    [ "$_ia" != "$_ib" ] || continue
    _an=0; _bn=0
    [[ "$_ia" =~ $_re_num ]] && _an=1
    [[ "$_ib" =~ $_re_num ]] && _bn=1
    if [ "$_an" -eq 1 ] && [ "$_bn" -eq 1 ]; then
      _agsbx_semver_cmp_num_str_into "$_ia" "$_ib" _r
      printf -v "$3" '%s' "$_r"
      return 0
    elif [ "$_an" -eq 1 ]; then
      printf -v "$3" '%s' '-1'; return 0
    elif [ "$_bn" -eq 1 ]; then
      printf -v "$3" '%s' '1'; return 0
    elif [[ "$_ia" < "$_ib" ]]; then
      printf -v "$3" '%s' '-1'; return 0
    else
      printf -v "$3" '%s' '1'; return 0
    fi
  done

  if [ -z "$_pa" ] && [ -n "$_pb" ]; then
    printf -v "$3" '%s' '-1'
  elif [ -n "$_pa" ] && [ -z "$_pb" ]; then
    printf -v "$3" '%s' '1'
  else
    printf -v "$3" '%s' '0'
  fi
  return 0
}

# Compare two SemVer strings per SemVer 2.0.0 §11 (build metadata ignored).
# Prints -1 (a < b), 0 (a == b), or 1 (a > b); returns 0 on success, 2 on invalid input.
agsbx_semver_cmp() {
  local _sc_r=''
  _agsbx_semver_cmp_into "${1:-}" "${2:-}" _sc_r || return 2
  printf '%s\n' "$_sc_r"
}

# Tri-state predicates: 0=true, 1=false, 2=invalid SemVer
agsbx_semver_lt() { local c=''; _agsbx_semver_cmp_into "${1:-}" "${2:-}" c || return 2; [ "$c" = '-1' ]; }
agsbx_semver_le() { local c=''; _agsbx_semver_cmp_into "${1:-}" "${2:-}" c || return 2; [ "$c" = '-1' ] || [ "$c" = '0' ]; }
agsbx_semver_eq() { local c=''; _agsbx_semver_cmp_into "${1:-}" "${2:-}" c || return 2; [ "$c" = '0' ]; }
agsbx_semver_ge() { local c=''; _agsbx_semver_cmp_into "${1:-}" "${2:-}" c || return 2; [ "$c" = '1' ] || [ "$c" = '0' ]; }
agsbx_semver_gt() { local c=''; _agsbx_semver_cmp_into "${1:-}" "${2:-}" c || return 2; [ "$c" = '1' ]; }

# Upgrade/downgrade direction guard (R3-12):
# Returns: 0=valid direction, 1=wrong direction, 2=invalid arg/version, 3=same version
agsbx_semver_check_direction() {
  local op="${1:-}"
  local installed="${2:-}"
  local target="${3:-}"
  local cmp=''
  _agsbx_semver_cmp_into "$target" "$installed" cmp || return 2
  case "$op" in
    upgrade)
      case "$cmp" in
        1)  return 0 ;;
        0)  return 3 ;;
        -1) return 1 ;;
        *)  return 2 ;;
      esac
      ;;
    downgrade)
      case "$cmp" in
        -1) return 0 ;;
        0)  return 3 ;;
        1)  return 1 ;;
        *)  return 2 ;;
      esac
      ;;
    *)
      return 2
      ;;
  esac
}

# Airgosbx display version format check (D-10: always 3-segment SemVer, never omit .0)
agsbx_version_display_valid() {
  local str="${1:-}"
  local re='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*) \([0-9]{6}(\.[1-9][0-9]*)?\)$'
  [[ "$str" =~ $re ]]
}

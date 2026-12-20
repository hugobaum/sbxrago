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
  local norm no_build
  norm=$(agsbx_semver_normalize "$raw") || return 2
  no_build="${norm%%+*}"
  case "$no_build" in
    *-*) return 0 ;;
    *)   return 1 ;;
  esac
}

# Prints major version integer (returns 2 if invalid)
agsbx_semver_major() {
  local raw="${1:-}"
  local norm
  norm=$(agsbx_semver_normalize "$raw") || return 2
  printf '%s\n' "${norm%%.*}"
}

# Compare two SemVer strings per SemVer 2.0.0 §11 (build metadata ignored).
# Prints -1 (a < b), 0 (a == b), or 1 (a > b); returns 0 on success, 2 on invalid input.
agsbx_semver_cmp() {
  local a="${1:-}"
  local b="${2:-}"
  local na nb
  na=$(agsbx_semver_normalize "$a") || return 2
  nb=$(agsbx_semver_normalize "$b") || return 2

  printf '%s\n%s\n' "${na%%+*}" "${nb%%+*}" | LC_ALL=C awk '
    function cmp_num_str(x, y) {
      if (length(x) != length(y)) return (length(x) < length(y)) ? -1 : 1
      if (x == y) return 0
      return (x < y) ? -1 : 1
    }
    function split_ver(v, out,    dash, core, pre, c) {
      dash = index(v, "-")
      if (dash > 0) {
        core = substr(v, 1, dash - 1)
        pre = substr(v, dash + 1)
      } else {
        core = v
        pre = ""
      }
      split(core, c, ".")
      out["maj"] = c[1]
      out["min"] = c[2]
      out["pat"] = c[3]
      out["pre"] = pre
    }
    NR == 1 { va = $0 }
    NR == 2 { vb = $0 }
    END {
      split_ver(va, pa)
      split_ver(vb, pb)

      r = cmp_num_str(pa["maj"], pb["maj"])
      if (r != 0) { print r; exit 0 }
      r = cmp_num_str(pa["min"], pb["min"])
      if (r != 0) { print r; exit 0 }
      r = cmp_num_str(pa["pat"], pb["pat"])
      if (r != 0) { print r; exit 0 }

      if (pa["pre"] == "" && pb["pre"] == "") { print 0; exit 0 }
      if (pa["pre"] == "") { print 1; exit 0 }
      if (pb["pre"] == "") { print -1; exit 0 }

      na_cnt = split(pa["pre"], la, ".")
      nb_cnt = split(pb["pre"], lb, ".")
      lim = (na_cnt < nb_cnt) ? na_cnt : nb_cnt
      for (i = 1; i <= lim; i++) {
        ia = la[i]
        ib = lb[i]
        if (ia == ib) continue
        a_num = (ia ~ /^[0-9]+$/)
        b_num = (ib ~ /^[0-9]+$/)
        if (a_num && b_num) {
          r = cmp_num_str(ia, ib)
          if (r != 0) { print r; exit 0 }
        } else if (a_num && !b_num) {
          print -1; exit 0
        } else if (!a_num && b_num) {
          print 1; exit 0
        } else {
          print (ia < ib) ? -1 : 1; exit 0
        }
      }
      if (na_cnt < nb_cnt) { print -1; exit 0 }
      if (na_cnt > nb_cnt) { print 1; exit 0 }
      print 0
    }
  '
}

# Tri-state predicates: 0=true, 1=false, 2=invalid SemVer
agsbx_semver_lt() { local c; c=$(agsbx_semver_cmp "${1:-}" "${2:-}") || return 2; [ "$c" = '-1' ]; }
agsbx_semver_le() { local c; c=$(agsbx_semver_cmp "${1:-}" "${2:-}") || return 2; [ "$c" = '-1' ] || [ "$c" = '0' ]; }
agsbx_semver_eq() { local c; c=$(agsbx_semver_cmp "${1:-}" "${2:-}") || return 2; [ "$c" = '0' ]; }
agsbx_semver_ge() { local c; c=$(agsbx_semver_cmp "${1:-}" "${2:-}") || return 2; [ "$c" = '1' ] || [ "$c" = '0' ]; }
agsbx_semver_gt() { local c; c=$(agsbx_semver_cmp "${1:-}" "${2:-}") || return 2; [ "$c" = '1' ]; }

# Upgrade/downgrade direction guard (R3-12):
# Returns: 0=valid direction, 1=wrong direction, 2=invalid arg/version, 3=same version
agsbx_semver_check_direction() {
  local op="${1:-}"
  local installed="${2:-}"
  local target="${3:-}"
  local cmp
  cmp=$(agsbx_semver_cmp "$target" "$installed") || return 2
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

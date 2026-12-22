# Airgosbx dev2 — L3 Pure Input Normalizer & Validator (zero I/O, zero host probing)
# Consumes tri-state options from options.sh; writes canonical output to KV namespace SPEC.
# Produces structured errors (exit 2 vs exit 6) and non-blocking warnings for both CLI and TUI.

[ -n "${_AGSBX_MOD_SPEC_NORMALIZE_LOADED:-}" ] && return 0
_AGSBX_MOD_SPEC_NORMALIZE_LOADED=1

AGSBX_SPEC_ERRORS=''
AGSBX_SPEC_WARNINGS=''
AGSBX_SPEC_EXIT_CODE=0

agsbx_spec_reset_issues() {
  AGSBX_SPEC_ERRORS=''
  AGSBX_SPEC_WARNINGS=''
  AGSBX_SPEC_EXIT_CODE=0
}

# Record blocking error; exit 2 (input/mutex) takes precedence over exit 6 (deferred/platform)
agsbx_spec_add_error() {
  local code="${1:-2}"
  local field="${2:-general}"
  local msg="${3:-invalid input}"
  local line="${code}|${field}|${msg}"
  if [ -n "$AGSBX_SPEC_ERRORS" ]; then
    AGSBX_SPEC_ERRORS="${AGSBX_SPEC_ERRORS}
${line}"
  else
    AGSBX_SPEC_ERRORS="$line"
  fi
  if [ "$code" -eq 2 ]; then
    AGSBX_SPEC_EXIT_CODE=2
  elif [ "$AGSBX_SPEC_EXIT_CODE" -eq 0 ]; then
    AGSBX_SPEC_EXIT_CODE="$code"
  fi
}

agsbx_spec_add_warning() {
  local field="${1:-general}"
  local msg="${2:-}"
  local line="${field}|${msg}"
  if [ -n "$AGSBX_SPEC_WARNINGS" ]; then
    AGSBX_SPEC_WARNINGS="${AGSBX_SPEC_WARNINGS}
${line}"
  else
    AGSBX_SPEC_WARNINGS="$line"
  fi
}

_agsbx_spec_valid_warp_rule() {
  case "${1:-}" in
    sx|x|s|x4|x6|s4|s6|s4x4|s4x6|s6x4|s6x6|sx4|sx6|xs4|xs6) return 0 ;;
    *) return 1 ;;
  esac
}

_agsbx_spec_warp_covers_core() {
  local rule="${1:-}"
  local core="${2:-}"
  case "$core" in
    xray)
      case "$rule" in *x*) return 0 ;; *) return 1 ;; esac
      ;;
    singbox)
      case "$rule" in *s*) return 0 ;; *) return 1 ;; esac
      ;;
    *) return 1 ;;
  esac
}

_agsbx_spec_is_forbidden_xdrive_dir() {
  local p="${1:-}"
  local home_clean="${AGSBX_HOME:-${HOME:-/root}}"
  local root_clean="${AGSBX_ROOT:-/root/agsbx}"
  local web_clean="${AGSBX_WEBSBX_DIR:-/root/websbx}"

  while [ "${#p}" -gt 1 ] && [ "${p%/}" != "$p" ]; do
    p="${p%/}"
  done
  while [ "${#home_clean}" -gt 1 ] && [ "${home_clean%/}" != "$home_clean" ]; do
    home_clean="${home_clean%/}"
  done
  while [ "${#root_clean}" -gt 1 ] && [ "${root_clean%/}" != "$root_clean" ]; do
    root_clean="${root_clean%/}"
  done
  while [ "${#web_clean}" -gt 1 ] && [ "${web_clean%/}" != "$web_clean" ]; do
    web_clean="${web_clean%/}"
  done

  case "$p" in
    /|/root|/var|/srv|/opt|/home|\
    /tmp|/tmp/*|/var/tmp|/var/tmp/*|\
    /bin|/bin/*|/boot|/boot/*|/efi|/efi/*|/dev|/dev/*|/etc|/etc/*|\
    /lib|/lib/*|/lib64|/lib64/*|/proc|/proc/*|/run|/run/*|/sbin|/sbin/*|/sys|/sys/*|/usr|/usr/*|\
    /root/agsbx|/root/agsbx/*|/root/websbx|/root/websbx/*|\
    "${root_clean}"|"${root_clean}"/*|"${web_clean}"|"${web_clean}"/*|\
    "${home_clean}"/.agsbx-*|"${home_clean}"/.agsbx-*/*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

_agsbx_spec_valid_mieru_idle() {
  local val="${1:-}"
  local re_s='^[1-9][0-9]*s$'
  local re_m='^[1-9][0-9]*m$'
  local re_h='^[1-9][0-9]*h$'
  local num
  if [[ "$val" =~ $re_s ]]; then
    num="${val%s}"
    [ "$num" -ge 60 ] && [ "$num" -le 86400 ]
  elif [[ "$val" =~ $re_m ]]; then
    num="${val%m}"
    [ "$num" -ge 1 ] && [ "$num" -le 1440 ]
  elif [[ "$val" =~ $re_h ]]; then
    num="${val%h}"
    [ "$num" -ge 1 ] && [ "$num" -le 24 ]
  else
    return 1
  fi
}

_agsbx_spec_ranges_overlap() {
  local r1="${1:-}"
  local r2="${2:-}"
  local s1 e1 s2 e2
  case "$r1" in
    *-*) s1="${r1%%-*}"; e1="${r1#*-}" ;;
    *)   s1="$r1"; e1="$r1" ;;
  esac
  case "$r2" in
    *-*) s2="${r2%%-*}"; e2="${r2#*-}" ;;
    *)   s2="$r2"; e2="$r2" ;;
  esac
  [ "$s1" -le "$e2" ] && [ "$s2" -le "$e1" ]
}

# Purely normalize options store + optional CLI flags into KV namespace SPEC.
# Args:
#   $1: operation (install | rep | cert | restore-ip | tune | ...)
#   $2...: extra CLI flags (e.g. --switch-source, --allow-sni-change)
# Returns: 0 on valid spec, 2 on input/mutex error, 6 on deferred v2.0.0 feature request.
agsbx_spec_normalize() {
  local IFS=$' \t\n'
  local op="${1:-install}"
  shift || true
  local flag p env_key st val bool_val
  local selected='' selected_cnt=0
  local has_xdns=no has_xicmp=no has_xdrive=no has_naive=no has_mieru=no
  local has_shypt=no has_xhypt=no has_xvcdnpt=no has_xvargopt=no
  local cdnym_val='' argo_val='' agn_val='' agk_val=''
  local warp_val='' sub_en='no' subauth_state='inherit' subcipher_val=''
  local subpt_val='' subid_val='' subpass_val=''
  local cert_mode='auto' acmeca_val='auto'
  local showlinks_val systune_val ipv_st ipv_val
  local mierupt_st mierupt_val mierurange_st mierurange_val mierutrans_val
  local naive_dom='' naivesite_val=''
  local hyjpt_val='' shyjpt_val='' xhyjpt_val='' eff_shyjpt='' eff_xhyjpt=''
  local idx secp_val securl_val secuot_val sec_has_indexed=no sec_has_legacy=no
  local sec_needs_sb='no' tok resolved_core owner_var
  local kid_val hmac_val xdrv_svc xdrv_dir xdrv_auth xdrv_cdir
  local re_id='^[A-Za-z0-9_-]+$'
  local re_pass='^[A-Za-z0-9._~-]+$'
  local re_int='^[0-9]+$'
  local rc_ctrl derived_cores

  agsbx_spec_reset_issues
  agsbx_kv_clear SPEC || return 2
  agsbx_kv_set SPEC 'op' "$op" || return 2

  # Check deferred CLI flags (exit 6 unless higher-priority exit 2 occurs)
  for flag in "$@"; do
    case "$flag" in
      --switch-source|--allow-sni-change)
        agsbx_spec_add_error 6 "$flag" "cross-source cert switch and SNI change are deferred past v2.0.0"
        ;;
      '') ;;
      *)
        agsbx_spec_add_error 2 'cli' "unknown option flag: ${flag}"
        ;;
    esac
  done

  # 1. Normalize all 19 protocols
  for p in $AGSBX_PROTO_ALL; do
    env_key=$(agsbx_proto_env_key "$p") || return 2
    st=$(agsbx_opt_state "$env_key") || return 2
    val=''
    if [ "$st" = 'value' ]; then
      val=$(agsbx_opt_get "$env_key") || return 2
    fi

    case "$p" in
      xdns|xicmp|xdrive)
        if [ "$st" != 'unset' ]; then
          if ! bool_val=$(agsbx_parse_strict_bool "$val"); then
            agsbx_spec_add_error 2 "$env_key" "${env_key} requires strict boolean y or n"
          elif [ "$bool_val" = 'yes' ]; then
            selected="${selected}${selected:+ }${p}"
            selected_cnt=$(( selected_cnt + 1 ))
            agsbx_kv_set SPEC "proto.${p}.enabled" 'yes' || return 2
            case "$p" in
              xdns)   has_xdns=yes; agsbx_kv_set SPEC 'proto.xdns.port_req' '53' || return 2 ;;
              xicmp)  has_xicmp=yes ;;
              xdrive) has_xdrive=yes ;;
            esac
          fi
        fi
        ;;
      naive)
        if [ "$st" != 'unset' ]; then
          if [ "$val" = 'n' ]; then
            :
          else
            has_naive=yes
            selected="${selected}${selected:+ }naive"
            selected_cnt=$(( selected_cnt + 1 ))
            agsbx_kv_set SPEC 'proto.naive.enabled' 'yes' || return 2
            agsbx_kv_set SPEC 'proto.naive.port_req' '443' || return 2
            if [ "$st" = 'empty' ] || [ "$val" = 'y' ]; then
              agsbx_kv_set SPEC 'naive.domain' '' || return 2
            elif agsbx_valid_domain "$val"; then
              naive_dom=$(agsbx_normalize_domain "$val")
              agsbx_kv_set SPEC 'naive.domain' "$naive_dom" || return 2
            else
              agsbx_spec_add_error 2 'naive' "invalid Naive domain: ${val}"
            fi
          fi
        fi
        ;;
      mieru)
        mierupt_st="$st"
        mierupt_val="$val"
        mierurange_st=$(agsbx_opt_state 'mierurange') || return 2
        mierurange_val=''
        [ "$mierurange_st" = 'value' ] && { mierurange_val=$(agsbx_opt_get 'mierurange') || return 2; }

        if [ "$mierupt_st" != 'unset' ] || [ "$mierurange_st" = 'value' ]; then
          has_mieru=yes
          selected="${selected}${selected:+ }mieru"
          selected_cnt=$(( selected_cnt + 1 ))
          agsbx_kv_set SPEC 'proto.mieru.enabled' 'yes' || return 2
          if [ "$mierupt_st" = 'value' ] && [ "$mierurange_st" = 'value' ]; then
            agsbx_spec_add_error 2 'mierurange' "mierupt and mierurange are mutually exclusive"
          elif [ "$mierurange_st" = 'value' ]; then
            case "$mierurange_val" in
              *-*)
                if agsbx_valid_port_range "$mierurange_val" 1025 100; then
                  agsbx_kv_set SPEC 'proto.mieru.port_req' "$mierurange_val" || return 2
                else
                  agsbx_spec_add_error 2 'mierurange' "mierurange must be 1025-65535 with 2..100 ports"
                fi
                ;;
              *)
                agsbx_spec_add_error 2 'mierurange' "mierurange must be START-END format"
                ;;
            esac
          elif [ "$mierupt_st" = 'value' ]; then
            if agsbx_valid_port "$mierupt_val" && [ "$mierupt_val" -ge 1025 ]; then
              agsbx_kv_set SPEC 'proto.mieru.port_req' "$mierupt_val" || return 2
              if agsbx_port_is_blacklisted "$mierupt_val"; then
                agsbx_spec_add_warning 'mierupt' "port ${mierupt_val} is on common service blacklist"
              fi
            else
              agsbx_spec_add_error 2 'mierupt' "mierupt must be a port in 1025..65535"
            fi
          else
            agsbx_kv_set SPEC 'proto.mieru.port_req' 'auto' || return 2
          fi
        fi
        ;;
      *)
        if [ "$st" != 'unset' ]; then
          selected="${selected}${selected:+ }${p}"
          selected_cnt=$(( selected_cnt + 1 ))
          agsbx_kv_set SPEC "proto.${p}.enabled" 'yes' || return 2
          case "$p" in
            shypt)    has_shypt=yes ;;
            xhypt)    has_xhypt=yes ;;
            xvcdnpt)  has_xvcdnpt=yes ;;
            xvargopt) has_xvargopt=yes ;;
          esac
          if [ "$st" = 'empty' ]; then
            if [ "$p" = 'xvcdnpt' ]; then
              agsbx_kv_set SPEC "proto.${p}.port_req" '2087' || return 2
            else
              agsbx_kv_set SPEC "proto.${p}.port_req" 'auto' || return 2
            fi
            case "$p" in
              vlpt|xhpt|arpt)
                agsbx_spec_add_warning "$env_key" "REALITY protocol recommends port 443"
                ;;
            esac
          else
            if agsbx_valid_port "$val"; then
              agsbx_kv_set SPEC "proto.${p}.port_req" "$val" || return 2
              case "$p" in
                vlpt|xhpt|arpt)
                  [ "$val" = '443' ] || agsbx_spec_add_warning "$env_key" "REALITY protocol recommends port 443"
                  ;;
              esac
              if agsbx_port_is_blacklisted "$val"; then
                agsbx_spec_add_warning "$env_key" "port ${val} is on common service blacklist"
              fi
            else
              agsbx_spec_add_error 2 "$env_key" "invalid port for ${env_key}: ${val}"
            fi
          fi
        fi
        ;;
    esac
  done

  agsbx_kv_set SPEC 'protocols' "$selected" || return 2
  agsbx_kv_set SPEC 'protocol_count' "$selected_cnt" || return 2

  if { [ "$op" = 'install' ] || [ "$op" = 'rep' ]; } && [ "$selected_cnt" -eq 0 ]; then
    agsbx_spec_add_error 2 'protocols' "at least one protocol must be selected for ${op}"
  fi

  # 2. Naive & Mieru protocol-specific validation
  if [ "$has_naive" = 'yes' ]; then
    if [ "$(agsbx_opt_state 'naivesite')" = 'value' ]; then
      naivesite_val=$(agsbx_opt_get 'naivesite') || return 2
      if ! agsbx_valid_domain "$naivesite_val"; then
        agsbx_spec_add_error 2 'naivesite' "invalid naivesite domain"
      else
        naivesite_val=$(agsbx_normalize_domain "$naivesite_val")
        if [ -n "$naive_dom" ] && agsbx_domains_equal "$naive_dom" "$naivesite_val"; then
          agsbx_spec_add_error 2 'naivesite' "naivesite must differ from naive domain"
        fi
        agsbx_kv_set SPEC 'naive.site' "$naivesite_val" || return 2
      fi
    fi
    if [ "$(agsbx_opt_state 'naivebuild')" = 'value' ]; then
      val=$(agsbx_opt_get 'naivebuild') || return 2
      case "$val" in
        dl|build) agsbx_kv_set SPEC 'naive.build' "$val" || return 2 ;;
        *) agsbx_spec_add_error 2 'naivebuild' "naivebuild must be dl or build" ;;
      esac
    fi
    if [ "$(agsbx_opt_state 'naiveuser')" = 'value' ]; then
      val=$(agsbx_opt_get 'naiveuser') || return 2
      rc_ctrl=0
      agsbx_str_has_ctrl "$val" || rc_ctrl=$?
      case "$val" in *:*|*\\*|*'{$'*) rc_ctrl=0 ;; esac
      if [ "$rc_ctrl" -ne 1 ]; then
        agsbx_spec_add_error 2 'naiveuser' "naiveuser contains forbidden characters"
      fi
    fi
    if [ "$(agsbx_opt_state 'naivepass')" = 'value' ]; then
      val=$(agsbx_opt_get 'naivepass') || return 2
      rc_ctrl=0
      agsbx_str_has_ctrl "$val" || rc_ctrl=$?
      case "$val" in *\\*|*'{$'*) rc_ctrl=0 ;; esac
      if [ "$rc_ctrl" -ne 1 ]; then
        agsbx_spec_add_error 2 'naivepass' "naivepass contains forbidden characters"
      fi
    fi
  fi

  if [ "$has_mieru" = 'yes' ]; then
    mierutrans_val='tcp'
    if [ "$(agsbx_opt_state 'mierutrans')" = 'value' ]; then
      mierutrans_val=$(agsbx_opt_get 'mierutrans') || return 2
      case "$mierutrans_val" in
        tcp|udp) ;;
        *) agsbx_spec_add_error 2 'mierutrans' "mierutrans must be tcp or udp" ;;
      esac
    fi
    agsbx_kv_set SPEC 'mieru.trans' "$mierutrans_val" || return 2

    if [ "$(agsbx_opt_state 'mierumux')" = 'value' ]; then
      val=$(agsbx_opt_get 'mierumux') || return 2
      case "$val" in
        low|off|middle|high) agsbx_kv_set SPEC 'mieru.mux' "$val" || return 2 ;;
        *) agsbx_spec_add_error 2 'mierumux' "mierumux must be off, low, middle, or high" ;;
      esac
    fi
    if [ "$(agsbx_opt_state 'mieruhs')" = 'value' ]; then
      val=$(agsbx_opt_get 'mieruhs') || return 2
      case "$val" in
        standard|no-wait) agsbx_kv_set SPEC 'mieru.hs' "$val" || return 2 ;;
        *) agsbx_spec_add_error 2 'mieruhs' "mieruhs must be standard or no-wait" ;;
      esac
    fi
    if [ "$(agsbx_opt_state 'mierumtu')" = 'value' ]; then
      val=$(agsbx_opt_get 'mierumtu') || return 2
      if [[ "$val" =~ $re_int ]] && [ "$val" -ge 1280 ] && [ "$val" -le 1400 ]; then
        agsbx_kv_set SPEC 'mieru.mtu' "$val" || return 2
      else
        agsbx_spec_add_error 2 'mierumtu' "mierumtu must be an integer in 1280..1400"
      fi
    fi
    if [ "$(agsbx_opt_state 'mieruidle')" = 'value' ]; then
      val=$(agsbx_opt_get 'mieruidle') || return 2
      if [ "$mierutrans_val" != 'tcp' ]; then
        agsbx_spec_add_error 2 'mieruidle' "mieruidle applies only to tcp transport"
      elif _agsbx_spec_valid_mieru_idle "$val"; then
        agsbx_kv_set SPEC 'mieru.idle' "$val" || return 2
      else
        agsbx_spec_add_error 2 'mieruidle' "mieruidle must be 60s..86400s, 1m..1440m, or 1h..24h"
      fi
    fi
    for p in mieruunlock mieruhint; do
      if [ "$(agsbx_opt_state "$p")" != 'unset' ]; then
        val=$(agsbx_opt_get "$p") || return 2
        if ! bool_val=$(agsbx_parse_strict_bool "$val"); then
          agsbx_spec_add_error 2 "$p" "${p} requires strict boolean y or n"
        else
          agsbx_kv_set SPEC "mieru.${p#mieru}" "$bool_val" || return 2
        fi
      fi
    done
    for p in mieruuser mierupass; do
      if [ "$(agsbx_opt_state "$p")" = 'value' ]; then
        val=$(agsbx_opt_get "$p") || return 2
        rc_ctrl=0
        agsbx_str_has_ctrl "$val" || rc_ctrl=$?
        local byte_len
        byte_len=$(printf '%s' "$val" | LC_ALL=C wc -c | LC_ALL=C tr -d ' \t\r\n') || byte_len=0
        if [ "$rc_ctrl" -ne 1 ] || ! [[ "$byte_len" =~ $re_int ]] || [ "$byte_len" -lt 1 ] || [ "$byte_len" -gt 64 ]; then
          agsbx_spec_add_error 2 "$p" "${p} must be 1..64 UTF-8 bytes without control chars"
        fi
      fi
    done
  fi

  # 3. XDNS & XDRIVE protocol-specific validation
  if [ "$has_xdns" = 'yes' ]; then
    if [ "$(agsbx_opt_state 'xdnsym')" != 'value' ]; then
      agsbx_spec_add_error 2 'xdnsym' "xdnsym is required when xdns=y"
    else
      val=$(agsbx_opt_get 'xdnsym') || return 2
      if ! agsbx_valid_domain "$val" || [ "${#val}" -gt 100 ]; then
        agsbx_spec_add_error 2 'xdnsym' "xdnsym must be a valid domain <=100 chars"
      else
        agsbx_kv_set SPEC 'xdns.domain' "$(agsbx_normalize_domain "$val")" || return 2
      fi
    fi
    if [ "$(agsbx_opt_state 'xdnsres')" = 'value' ]; then
      val=$(agsbx_opt_get 'xdnsres') || return 2
      if ! agsbx_valid_host_port "$val"; then
        agsbx_spec_add_error 2 'xdnsres' "xdnsres must be IP:port, [IPv6]:port, or domain:port"
      else
        agsbx_kv_set SPEC 'xdns.resolver' "$val" || return 2
      fi
    else
      agsbx_kv_set SPEC 'xdns.resolver' '8.8.8.8:53' || return 2
    fi
  fi

  if [ "$has_xdrive" = 'yes' ]; then
    xdrv_svc='Google Drive'
    if [ "$(agsbx_opt_state 'xdriveservice')" = 'value' ]; then
      xdrv_svc=$(agsbx_opt_get 'xdriveservice') || return 2
    fi
    case "$xdrv_svc" in
      'Google Drive'|local) agsbx_kv_set SPEC 'xdrive.service' "$xdrv_svc" || return 2 ;;
      *) agsbx_spec_add_error 2 'xdriveservice' "xdriveservice must be 'Google Drive' or 'local'" ;;
    esac

    if [ "$(agsbx_opt_state 'xdrivefolder')" != 'value' ]; then
      agsbx_spec_add_error 2 'xdrivefolder' "xdrivefolder is required when xdrive=y"
    else
      xdrv_dir=$(agsbx_opt_get 'xdrivefolder') || return 2
      if [ "$xdrv_svc" = 'Google Drive' ]; then
        if ! [[ "$xdrv_dir" =~ $re_id ]] || [ "${#xdrv_dir}" -gt 256 ]; then
          agsbx_spec_add_error 2 'xdrivefolder' "Google Drive folder ID must be 1..256 [A-Za-z0-9_-]"
        else
          agsbx_kv_set SPEC 'xdrive.folder' "$xdrv_dir" || return 2
        fi
      elif [ "$xdrv_svc" = 'local' ]; then
        if ! agsbx_fs_is_safe_abs_path "$xdrv_dir" || [ "${#xdrv_dir}" -gt 2048 ] || _agsbx_spec_is_forbidden_xdrive_dir "$xdrv_dir"; then
          agsbx_spec_add_error 2 'xdrivefolder' "local xdrivefolder must be a dedicated safe absolute path (not system dir)"
        else
          agsbx_kv_set SPEC 'xdrive.folder' "$xdrv_dir" || return 2
        fi
      fi
    fi

    if [ "$xdrv_svc" = 'Google Drive' ]; then
      if [ "$(agsbx_opt_state 'xdriveclientfolder')" = 'value' ]; then
        agsbx_spec_add_error 2 'xdriveclientfolder' "xdriveclientfolder applies only to local xdrive backend"
      fi
      if [ "$(agsbx_opt_state 'xdriveauthfile')" != 'value' ]; then
        agsbx_spec_add_error 2 'xdriveauthfile' "xdriveauthfile is required for Google Drive xdrive"
      else
        xdrv_auth=$(agsbx_opt_get 'xdriveauthfile') || return 2
        if ! agsbx_fs_is_safe_abs_path "$xdrv_auth" || [ "$xdrv_auth" = '/' ]; then
          agsbx_spec_add_error 2 'xdriveauthfile' "xdriveauthfile must be a safe absolute file path"
        else
          agsbx_kv_set SPEC 'xdrive.authfile' "$xdrv_auth" || return 2
        fi
      fi
    else
      if [ "$(agsbx_opt_state 'xdriveauthfile')" = 'value' ]; then
        agsbx_spec_add_error 2 'xdriveauthfile' "local xdrive backend does not accept xdriveauthfile"
      fi
      if [ "$(agsbx_opt_state 'xdriveclientfolder')" = 'value' ]; then
        xdrv_cdir=$(agsbx_opt_get 'xdriveclientfolder') || return 2
        if ! agsbx_fs_is_safe_abs_path "$xdrv_cdir" || [ "${#xdrv_cdir}" -gt 2048 ] || _agsbx_spec_is_forbidden_xdrive_dir "$xdrv_cdir"; then
          agsbx_spec_add_error 2 'xdriveclientfolder' "xdriveclientfolder must be a dedicated safe absolute path"
        else
          agsbx_kv_set SPEC 'xdrive.client_folder' "$xdrv_cdir" || return 2
        fi
      fi
    fi
  fi

  # 4. CDN & Argo rules
  if [ "$(agsbx_opt_state 'cdnym')" = 'value' ]; then
    cdnym_val=$(agsbx_opt_get 'cdnym') || return 2
    if ! agsbx_valid_domain "$cdnym_val"; then
      agsbx_spec_add_error 2 'cdnym' "invalid CDN domain: ${cdnym_val}"
    else
      cdnym_val=$(agsbx_normalize_domain "$cdnym_val")
      agsbx_kv_set SPEC 'cdn.domain' "$cdnym_val" || return 2
    fi
  fi
  if [ "$has_xvcdnpt" = 'yes' ]; then
    if [ -z "$cdnym_val" ]; then
      agsbx_spec_add_error 2 'cdnym' "cdnym is required when xvcdnpt is enabled"
    fi
    val=$(agsbx_kv_get SPEC 'proto.xvcdnpt.port_req' 2>/dev/null) || val=''
    if [ -n "$val" ] && [ "$val" != 'auto' ] && ! agsbx_port_is_cdn_https "$val"; then
      agsbx_spec_add_error 2 'xvcdnpt' "xvcdnpt port must be a Cloudflare HTTPS port (443,2053,2083,2087,2096,8443)"
    fi
  fi

  if [ "$(agsbx_opt_state 'argo')" = 'value' ]; then
    argo_val=$(agsbx_opt_get 'argo') || return 2
    case "$argo_val" in
      vmpt|vwpt|xvargopt)
        if ! agsbx_kv_has SPEC "proto.${argo_val}.enabled"; then
          agsbx_spec_add_error 2 'argo' "argo target protocol ${argo_val} is not enabled"
        fi
        ;;
      *)
        agsbx_spec_add_error 2 'argo' "argo must bind to vmpt, vwpt, or xvargopt"
        ;;
    esac
  elif [ "$has_xvargopt" = 'yes' ]; then
    argo_val='xvargopt'
  fi
  if [ "$has_xvargopt" = 'yes' ] && [ -n "$argo_val" ] && [ "$argo_val" != 'xvargopt' ]; then
    agsbx_spec_add_error 2 'argo' "xvargopt requires argo=xvargopt"
  fi
  if [ -n "$argo_val" ]; then
    agsbx_kv_set SPEC 'argo.enabled' 'yes' || return 2
    agsbx_kv_set SPEC 'argo.target' "$argo_val" || return 2
  else
    agsbx_kv_set SPEC 'argo.enabled' 'no' || return 2
  fi

  [ "$(agsbx_opt_state 'agn')" = 'value' ] && { agn_val=$(agsbx_opt_get 'agn') || return 2; }
  [ "$(agsbx_opt_state 'agk')" = 'value' ] && { agk_val=$(agsbx_opt_get 'agk') || return 2; }
  if { [ -n "$agn_val" ] && [ -z "$agk_val" ]; } || { [ -z "$agn_val" ] && [ -n "$agk_val" ]; }; then
    agsbx_spec_add_error 2 'agn' "agn and agk must be supplied together for fixed Argo tunnel"
  elif [ -n "$agn_val" ] && [ -n "$agk_val" ]; then
    if [ -z "$argo_val" ]; then
      agsbx_spec_add_error 2 'argo' "agn/agk supplied without an enabled Argo protocol"
    fi
    if ! agsbx_valid_domain "$agn_val"; then
      agsbx_spec_add_error 2 'agn' "invalid fixed Argo domain"
    fi
    rc_ctrl=0
    agsbx_str_has_ctrl "$agk_val" || rc_ctrl=$?
    if [ "$rc_ctrl" -ne 1 ]; then
      agsbx_spec_add_error 2 'agk' "Argo token must not contain control characters"
    fi
    agsbx_kv_set SPEC 'argo.mode' 'fixed' || return 2
    agsbx_kv_set SPEC 'argo.domain' "$(agsbx_normalize_domain "$agn_val")" || return 2
  elif [ -n "$argo_val" ]; then
    agsbx_kv_set SPEC 'argo.mode' 'temporary' || return 2
  fi

  # 5. UDP port hopping rules (#17 redline: reject before touching host)
  [ "$(agsbx_opt_state 'hyjpt')" = 'value' ] && { hyjpt_val=$(agsbx_opt_get 'hyjpt') || return 2; }
  [ "$(agsbx_opt_state 'shyjpt')" = 'value' ] && { shyjpt_val=$(agsbx_opt_get 'shyjpt') || return 2; }
  [ "$(agsbx_opt_state 'xhyjpt')" = 'value' ] && { xhyjpt_val=$(agsbx_opt_get 'xhyjpt') || return 2; }

  if [ -n "$shyjpt_val" ]; then
    if [ "$has_shypt" != 'yes' ]; then
      agsbx_spec_add_error 2 'shyjpt' "shyjpt requires shypt to be enabled"
    elif ! agsbx_valid_port_range "$shyjpt_val" 1 0; then
      agsbx_spec_add_error 2 'shyjpt' "invalid port range for shyjpt"
    fi
  fi
  if [ -n "$xhyjpt_val" ]; then
    if [ "$has_xhypt" != 'yes' ]; then
      agsbx_spec_add_error 2 'xhyjpt' "xhyjpt requires xhypt to be enabled"
    elif ! agsbx_valid_port_range "$xhyjpt_val" 1 0; then
      agsbx_spec_add_error 2 'xhyjpt' "invalid port range for xhyjpt"
    fi
  fi
  if [ -n "$hyjpt_val" ]; then
    if [ "$has_shypt" != 'yes' ] && [ "$has_xhypt" != 'yes' ]; then
      agsbx_spec_add_error 2 'hyjpt' "hyjpt requires shypt or xhypt to be enabled"
    elif ! agsbx_valid_port_range "$hyjpt_val" 1 0; then
      agsbx_spec_add_error 2 'hyjpt' "invalid port range for hyjpt"
    fi
  fi

  [ "$has_shypt" = 'yes' ] && eff_shyjpt="${shyjpt_val:-$hyjpt_val}"
  [ "$has_xhypt" = 'yes' ] && eff_xhyjpt="${xhyjpt_val:-$hyjpt_val}"
  if [ -n "$eff_shyjpt" ] && [ -n "$eff_xhyjpt" ]; then
    if agsbx_valid_port_range "$eff_shyjpt" 1 0 && agsbx_valid_port_range "$eff_xhyjpt" 1 0; then
      if _agsbx_spec_ranges_overlap "$eff_shyjpt" "$eff_xhyjpt"; then
        agsbx_spec_add_error 2 'hyjpt' "Sing-box and Xray Hysteria2 hop ranges must not overlap"
      fi
    fi
  fi
  [ -n "$eff_shyjpt" ] && { agsbx_kv_set SPEC 'hop.shypt.range' "$eff_shyjpt" || return 2; }
  [ -n "$eff_xhyjpt" ] && { agsbx_kv_set SPEC 'hop.xhypt.range' "$eff_xhyjpt" || return 2; }

  # 6. Outbound: WARP and B1..B16 Secondary Proxy mutual exclusion
  if [ "$(agsbx_opt_state 'warp')" = 'value' ]; then
    warp_val=$(agsbx_opt_get 'warp') || return 2
    if ! _agsbx_spec_valid_warp_rule "$warp_val"; then
      agsbx_spec_add_error 2 'warp' "invalid WARP rule: ${warp_val}"
    else
      agsbx_kv_set SPEC 'warp.rule' "$warp_val" || return 2
    fi
  fi

  if [ "$(agsbx_opt_state 'secp')" = 'value' ] || [ "$(agsbx_opt_state 'securl')" = 'value' ]; then
    sec_has_legacy=yes
  fi
  idx=1
  while [ "$idx" -le 16 ]; do
    if [ "$(agsbx_opt_state "secp${idx}")" = 'value' ] || [ "$(agsbx_opt_state "securl${idx}")" = 'value' ]; then
      sec_has_indexed=yes
      break
    fi
    idx=$(( idx + 1 ))
  done
  if [ "$sec_has_legacy" = 'yes' ] && [ "$sec_has_indexed" = 'yes' ]; then
    agsbx_spec_add_error 2 'secp' "legacy secp/securl cannot be mixed with indexed secp1..secp16"
  fi

  idx=1
  while [ "$idx" -le 16 ]; do
    secp_val=''
    securl_val=''
    secuot_val='off'
    if [ "$sec_has_legacy" = 'yes' ] && [ "$sec_has_indexed" = 'no' ] && [ "$idx" -eq 1 ]; then
      [ "$(agsbx_opt_state 'secp')" = 'value' ] && { secp_val=$(agsbx_opt_get 'secp') || return 2; }
      [ "$(agsbx_opt_state 'securl')" = 'value' ] && { securl_val=$(agsbx_opt_get 'securl') || return 2; }
      [ "$(agsbx_opt_state 'secuot')" = 'value' ] && { secuot_val=$(agsbx_opt_get 'secuot') || return 2; }
    else
      [ "$(agsbx_opt_state "secp${idx}")" = 'value' ] && { secp_val=$(agsbx_opt_get "secp${idx}") || return 2; }
      [ "$(agsbx_opt_state "securl${idx}")" = 'value' ] && { securl_val=$(agsbx_opt_get "securl${idx}") || return 2; }
      [ "$(agsbx_opt_state "secuot${idx}")" = 'value' ] && { secuot_val=$(agsbx_opt_get "secuot${idx}") || return 2; }
    fi

    if [ -n "$secp_val" ] || [ -n "$securl_val" ]; then
      if [ -z "$secp_val" ]; then
        agsbx_spec_add_error 2 "secp${idx}" "secp${idx} must specify target inbounds when securl${idx} is set"
      fi
      case "$secuot_val" in
        off|on) ;;
        *) agsbx_spec_add_error 2 "secuot${idx}" "secuot${idx} must be off or on" ;;
      esac
      if [ -n "$securl_val" ]; then
        rc_ctrl=0
        agsbx_str_has_ctrl "$securl_val" || rc_ctrl=$?
        if [ "$rc_ctrl" -ne 1 ] || [ "${#securl_val}" -gt 4096 ]; then
          agsbx_spec_add_error 2 "securl${idx}" "securl${idx} exceeds 4096 chars or contains control chars"
        fi
      fi
      agsbx_kv_set SPEC "secondary.b${idx}.enabled" 'yes' || return 2
      agsbx_kv_set SPEC "secondary.b${idx}.uot" "$secuot_val" || return 2

      # Validate protocol tokens in secpN (comma-separated: all|xray|singbox|<proto_id>)
      case "$secp_val" in
        ,*|*,|*,,*)
          agsbx_spec_add_error 2 "secp${idx}" "secp${idx} must not contain empty comma-separated tokens"
          ;;
      esac
      local sec_rest="$secp_val" sec_tok_list=''
      while [ -n "$sec_rest" ]; do
        case "$sec_rest" in
          *,*) tok="${sec_rest%%,*}"; sec_rest="${sec_rest#*,}" ;;
          *)   tok="$sec_rest"; sec_rest='' ;;
        esac
        case "$tok" in
          all)
            for p in $selected; do
              if [ "$(agsbx_proto_field "$p" secondary_policy)" = 'group_or_explicit' ]; then
                sec_tok_list="${sec_tok_list}${sec_tok_list:+ }${p}"
              fi
            done
            ;;
          xray|singbox)
            for p in $selected; do
              if [ "$(agsbx_proto_field "$p" secondary_policy)" = 'group_or_explicit' ]; then
                resolved_core=$(agsbx_proto_resolve_core "$p" "$selected") || return 2
                [ "$resolved_core" = "$tok" ] && sec_tok_list="${sec_tok_list}${sec_tok_list:+ }${p}"
              fi
            done
            ;;
          *)
            if agsbx_proto_exists "$tok"; then
              if ! agsbx_kv_has SPEC "proto.${tok}.enabled"; then
                agsbx_spec_add_error 2 "secp${idx}" "secondary target ${tok} is not enabled"
              else
                sec_tok_list="${sec_tok_list}${sec_tok_list:+ }${tok}"
              fi
            else
              agsbx_spec_add_error 2 "secp${idx}" "unknown secondary target token: ${tok}"
            fi
            ;;
        esac
      done

      if [ -n "$secp_val" ] && [ -z "$sec_tok_list" ]; then
        agsbx_spec_add_error 2 "secp${idx}" "secp${idx} matched no eligible enabled inbounds"
      fi

      for p in $sec_tok_list; do
        owner_var="secondary.owner.${p}"
        if agsbx_kv_has SPEC "$owner_var"; then
          if [ "$(agsbx_kv_get SPEC "$owner_var")" != "b${idx}" ]; then
            agsbx_spec_add_error 2 "secp${idx}" "inbound ${p} cannot be assigned to multiple secondary groups"
          fi
          continue
        fi
        resolved_core=$(agsbx_proto_resolve_core "$p" "$selected") || return 2
        if [ -n "$warp_val" ] && _agsbx_spec_warp_covers_core "$warp_val" "$resolved_core"; then
          agsbx_spec_add_error 2 "secp${idx}" "inbound ${p} (${resolved_core}) conflicts with WARP rule ${warp_val}"
        fi
        agsbx_kv_set SPEC "$owner_var" "b${idx}" || return 2
        if [ "$p" = 'naive' ] || [ "$secuot_val" = 'on' ]; then
          sec_needs_sb='yes'
        fi
      done
    fi
    idx=$(( idx + 1 ))
  done

  # 7. Common, IP policy (tri-state preserved), certs, and EAB
  if [ "$(agsbx_opt_state 'name')" = 'value' ]; then
    val=$(agsbx_opt_get 'name') || return 2
    rc_ctrl=0
    agsbx_str_has_ctrl "$val" || rc_ctrl=$?
    if [ "$rc_ctrl" -ne 1 ] || [ "${#val}" -gt 128 ]; then
      agsbx_spec_add_error 2 'name' "node name must be <=128 chars without control chars"
    else
      agsbx_kv_set SPEC 'common.name' "$val" || return 2
    fi
  fi
  if [ "$(agsbx_opt_state 'uuid')" = 'value' ]; then
    val=$(agsbx_opt_get 'uuid') || return 2
    if ! agsbx_valid_uuid "$val"; then
      agsbx_spec_add_error 2 'uuid' "invalid UUID format"
    else
      agsbx_kv_set SPEC 'common.uuid' "$val" || return 2
    fi
  fi
  if [ "$(agsbx_opt_state 'reym')" = 'value' ]; then
    val=$(agsbx_opt_get 'reym') || return 2
    if ! agsbx_valid_domain "$val"; then
      agsbx_spec_add_error 2 'reym' "invalid REALITY target domain"
    else
      agsbx_kv_set SPEC 'common.reym' "$(agsbx_normalize_domain "$val")" || return 2
    fi
  fi
  if [ "$(agsbx_opt_state 'obfs_pass')" = 'value' ]; then
    val=$(agsbx_opt_get 'obfs_pass') || return 2
    rc_ctrl=0
    agsbx_str_has_ctrl "$val" || rc_ctrl=$?
    if [ "$rc_ctrl" -ne 1 ] || [ "${#val}" -lt 1 ] || [ "${#val}" -gt 256 ]; then
      agsbx_spec_add_error 2 'obfs_pass' "obfs_pass must be 1..256 chars without control chars"
    else
      agsbx_kv_set SPEC 'shypt.obfs_pass_set' 'yes' || return 2
    fi
  fi

  ipv_st=$(agsbx_opt_state 'ipv') || return 2
  case "$ipv_st" in
    unset)
      agsbx_kv_set SPEC 'ipv.action' 'keep' || return 2
      ;;
    empty)
      agsbx_kv_set SPEC 'ipv.action' 'restore' || return 2
      ;;
    value)
      ipv_val=$(agsbx_opt_get 'ipv') || return 2
      case "$ipv_val" in
        4|6|'4;6'|'6;4')
          agsbx_kv_set SPEC 'ipv.action' 'apply' || return 2
          agsbx_kv_set SPEC 'ipv.value' "$ipv_val" || return 2
          ;;
        *)
          agsbx_spec_add_error 2 'ipv' "ipv must be empty (restore), 4, 6, 4;6, or 6;4"
          ;;
      esac
      ;;
  esac

  if [ "$(agsbx_opt_state 'cert')" = 'value' ]; then
    cert_mode=$(agsbx_opt_get 'cert') || return 2
    case "$cert_mode" in
      auto|http|alpn|dns|ip|external|interactive) ;;
      *) agsbx_spec_add_error 2 'cert' "invalid cert mode: ${cert_mode}" ;;
    esac
  fi
  agsbx_kv_set SPEC 'cert.mode' "$cert_mode" || return 2

  if [ "$(agsbx_opt_state 'acmeca')" = 'value' ]; then
    acmeca_val=$(agsbx_opt_get 'acmeca') || return 2
    case "$acmeca_val" in
      auto|letsencrypt|zerossl|sslcom) ;;
      *) agsbx_spec_add_error 2 'acmeca' "invalid acmeca: ${acmeca_val}" ;;
    esac
  fi
  agsbx_kv_set SPEC 'cert.ca' "$acmeca_val" || return 2

  if [ "$(agsbx_opt_state 'acmetimeout')" = 'value' ]; then
    val=$(agsbx_opt_get 'acmetimeout') || return 2
    if ! [[ "$val" =~ $re_int ]] || [ "$val" -lt 5 ] || [ "$val" -gt 600 ]; then
      agsbx_spec_add_error 2 'acmetimeout' "acmetimeout must be 5..600 seconds"
    else
      agsbx_kv_set SPEC 'cert.acme_timeout' "$val" || return 2
    fi
  fi

  local cert_wild_val='no' cert_dns_val='' cert_ym_val='' cert_ip_raw='' cert_ip_clean=''
  local crt_val='' key_val='' acmem_val=''
  if [ "$(agsbx_opt_state 'certdns')" = 'value' ]; then
    cert_dns_val=$(agsbx_opt_get 'certdns') || return 2
    case "$cert_dns_val" in
      cf) agsbx_kv_set SPEC 'cert.dns' 'cf' || return 2 ;;
      *)  agsbx_spec_add_error 2 'certdns' "unsupported certdns provider: ${cert_dns_val} (supported: cf)" ;;
    esac
  fi
  if [ "$(agsbx_opt_state 'certwild')" != 'unset' ]; then
    val=$(agsbx_opt_get 'certwild') || return 2
    if ! bool_val=$(agsbx_parse_strict_bool "$val"); then
      agsbx_spec_add_error 2 'certwild' "certwild requires strict boolean y or n"
    else
      cert_wild_val="$bool_val"
      agsbx_kv_set SPEC 'cert.wild' "$bool_val" || return 2
    fi
  fi
  if [ "$(agsbx_opt_state 'certym')" = 'value' ]; then
    cert_ym_val=$(agsbx_opt_get 'certym') || return 2
    cert_ym_val=$(printf '%s' "$cert_ym_val" | LC_ALL=C tr -d ' \t\r\n')
    case "$cert_ym_val" in
      \*.*)
        if [ "$cert_mode" != 'dns' ] && [ "$cert_dns_val" != 'cf' ]; then
          agsbx_spec_add_error 2 'certym' "wildcard certym requires DNS-01 mode (cert=dns or certdns=cf)"
        else
          cert_wild_val='yes'
          agsbx_kv_set SPEC 'cert.wild' 'yes' || return 2
          cert_ym_val="${cert_ym_val#\*.}"
        fi
        ;;
    esac
    if ! agsbx_valid_domain "$cert_ym_val"; then
      agsbx_spec_add_error 2 'certym' "invalid certym domain: ${cert_ym_val}"
    else
      cert_ym_val=$(agsbx_normalize_domain "$cert_ym_val")
      agsbx_kv_set SPEC 'cert.ym' "$cert_ym_val" || return 2
    fi
  fi
  if [ "$(agsbx_opt_state 'certip')" = 'value' ]; then
    local ip_tok ip_cnt=0 ip_norm=''
    cert_ip_raw=$(agsbx_opt_get 'certip') || return 2
    cert_ip_raw=$(printf '%s' "$cert_ip_raw" | LC_ALL=C tr ',' ' ')
    for ip_tok in $cert_ip_raw; do
      ip_tok="${ip_tok#[}"
      ip_tok="${ip_tok%]}"
      if ! agsbx_valid_ip "$ip_tok"; then
        agsbx_spec_add_error 2 'certip' "invalid IP in certip: ${ip_tok}"
      else
        ip_norm="${ip_norm}${ip_norm:+ }${ip_tok}"
        ip_cnt=$(( ip_cnt + 1 ))
      fi
    done
    if [ "$ip_cnt" -lt 1 ] || [ "$ip_cnt" -gt 2 ]; then
      agsbx_spec_add_error 2 'certip' "certip must contain 1 or 2 valid IP addresses"
    else
      cert_ip_clean="$ip_norm"
      agsbx_kv_set SPEC 'cert.ip' "$cert_ip_clean" || return 2
    fi
  fi
  if [ "$cert_wild_val" = 'yes' ]; then
    case "$cert_mode" in
      http|alpn|ip|external)
        agsbx_spec_add_error 2 'certwild' "certwild=y is only valid with DNS-01 (cert=dns or certdns=cf)"
        ;;
    esac
  fi
  if { [ "$cert_mode" = 'ip' ] || [ "$cert_mode" = 'alpn' ]; } \
    && { [ "$acmeca_val" = 'zerossl' ] || [ "$acmeca_val" = 'sslcom' ]; }; then
    agsbx_spec_add_error 2 'acmeca' "cert=${cert_mode} only supports letsencrypt CA (got: ${acmeca_val})"
  fi
  if [ "$(agsbx_opt_state 'acmem')" = 'value' ]; then
    local re_email='^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$'
    acmem_val=$(agsbx_opt_get 'acmem') || return 2
    if ! [[ "$acmem_val" =~ $re_email ]]; then
      agsbx_spec_add_error 2 'acmem' "invalid acmem email address"
    else
      agsbx_kv_set SPEC 'cert.email' "$acmem_val" || return 2
    fi
  fi

  [ "$(agsbx_opt_state 'certcrt')" = 'value' ] && { crt_val=$(agsbx_opt_get 'certcrt') || return 2; }
  [ "$(agsbx_opt_state 'certkey')" = 'value' ] && { key_val=$(agsbx_opt_get 'certkey') || return 2; }
  if [ "$cert_mode" = 'external' ] || [ -n "$crt_val" ] || [ -n "$key_val" ]; then
    if ! agsbx_fs_is_safe_abs_path "$crt_val" || [ "$crt_val" = '/' ]; then
      agsbx_spec_add_error 2 'certcrt' "external cert requires safe absolute certcrt path"
    else
      agsbx_kv_set SPEC 'cert.crt' "$crt_val" || return 2
    fi
    if ! agsbx_fs_is_safe_abs_path "$key_val" || [ "$key_val" = '/' ]; then
      agsbx_spec_add_error 2 'certkey' "external cert requires safe absolute certkey path"
    else
      agsbx_kv_set SPEC 'cert.key' "$key_val" || return 2
    fi
  fi

  # Explicit non-interactive ACME mode requires its primary identifier
  case "$cert_mode" in
    http|alpn|dns)
      if [ -z "$cert_ym_val" ]; then
        agsbx_spec_add_error 2 'certym' "cert=${cert_mode} requires certym domain"
      fi
      ;;
    ip)
      if [ -z "$cert_ip_clean" ]; then
        agsbx_spec_add_error 2 'certip' "cert=ip requires certip address"
      fi
      ;;
  esac

  local cf_k_st cf_e_st
  cf_k_st=$(agsbx_opt_state 'CF_Key') || return 2
  cf_e_st=$(agsbx_opt_state 'CF_Email') || return 2
  if { [ "$cf_k_st" = 'value' ] && [ "$cf_e_st" != 'value' ]; } \
    || { [ "$cf_k_st" != 'value' ] && [ "$cf_e_st" = 'value' ]; }; then
    agsbx_spec_add_error 2 'CF_Key' "CF_Key and CF_Email must be provided together"
  fi

  local re_eab_kid='^[A-Za-z0-9_-]{1,512}$'
  local re_eab_hmac='^[A-Za-z0-9_-]+={0,2}$'
  for p in zerossl sslcom; do
    kid_val=''
    hmac_val=''
    [ "$(agsbx_opt_state "${p}_eab_kid")" = 'value' ] && { kid_val=$(agsbx_opt_get "${p}_eab_kid") || return 2; }
    [ "$(agsbx_opt_state "${p}_eab_hmac")" = 'value' ] && { hmac_val=$(agsbx_opt_get "${p}_eab_hmac") || return 2; }
    if { [ -n "$kid_val" ] && [ -z "$hmac_val" ]; } || { [ -z "$kid_val" ] && [ -n "$hmac_val" ]; }; then
      agsbx_spec_add_error 2 "${p}_eab_kid" "${p} EAB Key ID and HMAC must be provided as a pair"
    elif [ -n "$kid_val" ]; then
      if ! [[ "$kid_val" =~ $re_eab_kid ]] || [ "${#hmac_val}" -gt 1024 ] || ! [[ "$hmac_val" =~ $re_eab_hmac ]]; then
        agsbx_spec_add_error 2 "${p}_eab_kid" "invalid ${p} EAB Key ID or HMAC syntax"
      fi
    fi
  done

  # 8. Subscription & deferred aead-v2 contract (mutex exit 2 > deferred exit 6)
  if [ "$(agsbx_opt_state 'sub')" != 'unset' ]; then
    val=$(agsbx_opt_get 'sub') || return 2
    if ! sub_en=$(agsbx_parse_strict_bool "$val"); then
      agsbx_spec_add_error 2 'sub' "sub requires strict boolean y or n"
      sub_en='no'
    fi
  fi
  agsbx_kv_set SPEC 'sub.enabled' "$sub_en" || return 2

  st=$(agsbx_opt_state 'subauth') || return 2
  if [ "$st" != 'unset' ]; then
    val=$(agsbx_opt_get 'subauth') || return 2
    if ! subauth_state=$(agsbx_parse_strict_bool "$val"); then
      agsbx_spec_add_error 2 'subauth' "subauth requires strict boolean y or n"
      subauth_state='invalid'
    fi
  fi
  agsbx_kv_set SPEC 'sub.auth_state' "$subauth_state" || return 2

  if [ "$(agsbx_opt_state 'subcipher')" = 'value' ]; then
    subcipher_val=$(agsbx_opt_get 'subcipher') || return 2
    case "$subcipher_val" in
      plain-v1|aes-v1|aead-v2) ;;
      *) agsbx_spec_add_error 2 'subcipher' "unknown subcipher: ${subcipher_val}" ;;
    esac
    if [ "$subauth_state" = 'no' ]; then
      agsbx_spec_add_error 2 'subcipher' "subcipher cannot be combined with subauth=n"
    elif [ "$subauth_state" = 'yes' ] && [ "$subcipher_val" = 'plain-v1' ]; then
      agsbx_spec_add_error 2 'subcipher' "subcipher=plain-v1 cannot be combined with subauth=y"
    elif [ "$subcipher_val" = 'aead-v2' ]; then
      agsbx_spec_add_error 6 'subcipher' "subcipher=aead-v2 is deferred past v2.0.0 (no silent downgrade)"
    elif [ "$subcipher_val" = 'plain-v1' ] || [ "$subcipher_val" = 'aes-v1' ]; then
      agsbx_kv_set SPEC 'sub.cipher' "$subcipher_val" || return 2
    fi
  fi

  if [ "$(agsbx_opt_state 'subpt')" = 'value' ]; then
    subpt_val=$(agsbx_opt_get 'subpt') || return 2
    if ! agsbx_valid_port "$subpt_val"; then
      agsbx_spec_add_error 2 'subpt' "invalid subscription port: ${subpt_val}"
    elif [ -n "$cdnym_val" ] && ! agsbx_port_is_cdn_https "$subpt_val"; then
      agsbx_spec_add_error 2 'subpt' "subpt with CDN must be a Cloudflare HTTPS port"
    else
      agsbx_kv_set SPEC 'sub.port_req' "$subpt_val" || return 2
    fi
  elif [ "$sub_en" = 'yes' ]; then
    agsbx_kv_set SPEC 'sub.port_req' 'auto' || return 2
  fi

  if [ "$(agsbx_opt_state 'subid')" = 'value' ]; then
    subid_val=$(agsbx_opt_get 'subid') || return 2
    if ! [[ "$subid_val" =~ $re_id ]] || [ "${#subid_val}" -lt 16 ] || [ "${#subid_val}" -gt 128 ]; then
      agsbx_spec_add_error 2 'subid' "subid must be 16..128 chars [A-Za-z0-9_-]"
    fi
  fi
  if [ "$(agsbx_opt_state 'subpass')" = 'value' ]; then
    subpass_val=$(agsbx_opt_get 'subpass') || return 2
    if [ "$subauth_state" = 'no' ] || [ "$subcipher_val" = 'plain-v1' ]; then
      agsbx_spec_add_error 2 'subpass' "subpass cannot be combined with subauth=n or subcipher=plain-v1"
    elif ! [[ "$subpass_val" =~ $re_pass ]] || [ "${#subpass_val}" -lt 16 ] || [ "${#subpass_val}" -gt 128 ]; then
      agsbx_spec_add_error 2 'subpass' "subpass must be 16..128 chars [A-Za-z0-9._~-]"
    elif [ -n "$subid_val" ] && [ "$subpass_val" = "$subid_val" ]; then
      agsbx_spec_add_error 2 'subpass' "subpass must differ from subid"
    fi
  fi

  # 9. Runtime policy defaults (D-1 showlinks=auto, D-2 systune=off)
  showlinks_val="${AGSBX_DEFAULT_SHOWLINKS:-auto}"
  if [ "$(agsbx_opt_state 'showlinks')" = 'value' ]; then
    showlinks_val=$(agsbx_opt_get 'showlinks') || return 2
    case "$showlinks_val" in
      auto|y|n) ;;
      *) agsbx_spec_add_error 2 'showlinks' "showlinks must be auto, y, or n" ;;
    esac
  fi
  agsbx_kv_set SPEC 'policy.showlinks' "$showlinks_val" || return 2

  systune_val="${AGSBX_DEFAULT_SYSTUNE:-off}"
  if [ "$(agsbx_opt_state 'systune')" = 'value' ]; then
    systune_val=$(agsbx_opt_get 'systune') || return 2
    case "$systune_val" in
      off|net|journald|all) ;;
      *) agsbx_spec_add_error 2 'systune' "systune must be off, net, journald, or all" ;;
    esac
  fi
  agsbx_kv_set SPEC 'policy.systune' "$systune_val" || return 2

  # 9.5 Xray Extra, FinalMask, Mode & QUIC schema normalization
  if declare -F agsbx_xhttp_validate_all >/dev/null 2>&1; then
    agsbx_xhttp_validate_all || return 2
  fi

  # 10. Derive complete required core set (only if no protocol errors)
  if [ "$AGSBX_SPEC_EXIT_CODE" -eq 0 ] && [ "$selected_cnt" -gt 0 ]; then
    derived_cores=$(agsbx_core_derive_required \
      "$selected" \
      "$sec_needs_sb" \
      "$sub_en" \
      "$(agsbx_kv_get SPEC 'argo.enabled')") || return 2
    # Join lines into canonical space-separated list for KV1 storage
    local core_csv='' c_line
    while IFS= read -r c_line; do
      [ -n "$c_line" ] || continue
      core_csv="${core_csv}${core_csv:+ }${c_line}"
      agsbx_kv_set SPEC "core.${c_line}.required" 'yes' || return 2
    done <<EOF_DERIVED_CORES
$derived_cores
EOF_DERIVED_CORES
    agsbx_kv_set SPEC 'cores' "$core_csv" || return 2
  fi

  return "$AGSBX_SPEC_EXIT_CODE"
}

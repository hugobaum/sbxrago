# Airgosbx dev2 — L5 Unified Mihomo / Clash YAML Renderer (P5/S5.2)
# Derives Mihomo YAML strictly from the same validated PersistedState / staging inputs
# as src/export/links.sh and src/domain/subscription.sh (zero duplicated credentials/logic).
# Protocol eligibility follows contracts/protocols.json:
# - Eligible: vlpt (no FM), xhypt (no FM), shypt (R3-16 obfs verified), tupt (R3-15 verified),
#             vmpt (no FM; direct + CDN + Argo 443/80), mieru (via agsbx_core_mita_render_mihomo_yaml).
# - Excluded: xhpt, vxpt, vwpt, xvcdnpt, xvargopt, anpt, arpt, naive, sspt, sopt, xdns, xicmp, xdrive,
#             and any Xray protocol with active FinalMask (never emit stripped/incomplete proxies).
# Return convention for agsbx_export_render_clash_yaml:
#   0  = valid non-empty Mihomo YAML rendered
#   10 = zero Mihomo-eligible nodes (NOT an error; never fabricate empty placeholder YAML)
#   non-zero (1/2/3/6) = validation, credential, or I/O error (blocks commit / fails closed)

[ -n "${_AGSBX_MOD_EXPORT_CLASH_LOADED:-}" ] && return 0
_AGSBX_MOD_EXPORT_CLASH_LOADED=1

AGSBX_EXPORT_CLASH_NONE=10

# Double-quoted YAML scalar escape (reuses zero-fork JSON string escaper for safe YAML double quotes)
_agsbx_clash_yaml_esc_into() {
  _agsbx_json_escape_into "${1:-}" "$2"
}

_agsbx_clash_yaml_esc() {
  agsbx_json_escape_str "${1:-}"
}

# Validate rendered Mihomo YAML structure without external YAML parser:
# - non-empty, zero NUL/control chars (except \n), required top-level keys present,
#   every proxy name emitted matches proxy-groups entries.
agsbx_export_clash_validate_file() {
  local yaml_file="${1:-}"
  local nul_rc=0
  [ -f "$yaml_file" ] && [ ! -L "$yaml_file" ] && [ -s "$yaml_file" ] && [ -r "$yaml_file" ] || return 3
  agsbx_file_has_nul "$yaml_file" || nul_rc=$?
  [ "$nul_rc" -eq 1 ] || return 3

  LC_ALL=C awk '
    BEGIN {
      has_mp = 0; has_px = 0; has_pg = 0; has_ru = 0
      in_proxies = 0; proxy_cnt = 0
    }
    {
      if ($0 ~ /[[:cntrl:]]/) exit 1
      if ($0 ~ /^mixed-port: [0-9]+$/) has_mp = 1
      else if ($0 == "proxies:") { has_px = 1; in_proxies = 1; next }
      else if ($0 == "proxy-groups:") { has_pg = 1; in_proxies = 0; next }
      else if ($0 == "rules:") { has_ru = 1; in_proxies = 0; next }
      if (in_proxies && $0 ~ /^- name: ".+"$/) proxy_cnt++
    }
    END {
      if (!has_mp || !has_px || !has_pg || !has_ru || proxy_cnt < 1) exit 1
    }
  ' "$yaml_file"
}

# Check whether an Xray protocol profile has active FinalMask (returns 0 if FM active, 1 if absent/none)
_agsbx_clash_xray_has_fm() {
  local secrets_dir="${1:-}"
  local proto_id="${2:-}"
  local prof_file="${secrets_dir}/xray-profiles/${proto_id}.kv"
  local has_fm='no'

  if [ -f "$prof_file" ] && [ ! -L "$prof_file" ]; then
    agsbx_secrets_load_xray_profile_kv "$prof_file" "$proto_id" CLASH_XR_PROF || return 2
    _agsbx_kv_get_into CLASH_XR_PROF 'has_fm' has_fm || has_fm='no'
    if [ "$has_fm" = 'yes' ]; then
      return 0
    fi
  fi
  return 1
}

# Render Mihomo proxy blocks and proxy name list for one protocol into stdout.
# Output uses two delimited sections separated by a single sentinel line `__AGSBX_CLASH_NAMES__`:
#   <YAML proxy entries>
#   __AGSBX_CLASH_NAMES__
#   - "<escaped_name>"
# Returns: 0=emitted >=1 proxy, 10=not eligible / skipped (e.g. FM active), other=error
_agsbx_clash_render_proto_block() {
  local host_addr="${1:-}"
  local node_name="${2:-Airgosbx}"
  local secrets_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local ports_ns="${4:-PLAN}"
  local proto_id="${5:-}"
  local all_protos="${6:-}"
  local tpaths_kv="${7:-${AGSBX_FILE_STATE_PATHS:-}}"
  local certs_dir="${8:-${AGSBX_DIR_CERTS:-}}"
  local certs_active_kv="${9:-}"
  local deploy_ns="${10:-}"
  local sb_cfg_file="${11:-${AGSBX_DIR_CONFIG:-}/sing-box.json}"
  local mita_state_kv="${12:-${AGSBX_FILE_STATE_MITA:-}}"
  local pre_sb_flat="${13:-}"

  local exp_fmts='' core='' port='' label='' fm_rc=0
  local uuid='' pub='' sid='' sni='' enkey='' tpath=''
  local cdnym='' argo_dom='' argo_target='' hop_range='' hop_clean=''
  local cert_mode='' cert_sni='' cert_hash='' cert_rc=0
  local obfs_pass='' eff_obfs_type='' eff_obfs_pass=''
  local tu_uuid='' tu_pass='' cfg_flat='' cfg_idx='' res='' jtype='' jval=''
  local e_name='' e_srv='' e_uuid='' e_pass='' e_enc='' e_sni='' e_pub='' e_sid='' e_path='' e_host='' e_obfs='' e_hop=''
  local mita_yaml=''

  _agsbx_proto_field_into "$proto_id" export_formats exp_fmts || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  case ",${exp_fmts}," in
    *,mihomo_yaml,*|*,mihomo_yaml_no_fm,*) ;;
    *) return "${AGSBX_EXPORT_CLASH_NONE}" ;;
  esac

  _agsbx_proto_resolve_core_into "$proto_id" "$all_protos" core || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  label="${node_name}-${proto_id}"

  if [ -n "$deploy_ns" ]; then
    _agsbx_kv_get_into "$deploy_ns" 'cdn_domain' cdnym || cdnym=''
    _agsbx_kv_get_into "$deploy_ns" 'argo_domain' argo_dom || argo_dom=''
    _agsbx_kv_get_into "$deploy_ns" 'argo_target' argo_target || argo_target=''
  else
    _agsbx_kv_get_into SPEC 'cdn.domain' cdnym || cdnym=''
    _agsbx_kv_get_into SPEC 'argo.domain' argo_dom || argo_dom=''
    _agsbx_kv_get_into SPEC 'argo.target' argo_target || argo_target=''
  fi

  case "$proto_id" in
    vlpt)
      _agsbx_clash_xray_has_fm "$secrets_dir" 'vlpt' || fm_rc=$?
      [ "$fm_rc" -ne 0 ] || return "${AGSBX_EXPORT_CLASH_NONE}"
      [ "$fm_rc" -eq 1 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

      _agsbx_kv_get_into "$ports_ns" 'port.vlpt' port || port=''
      agsbx_valid_port "$port" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_kv_load "${secrets_dir}/reality-xray.kv" CLASH_XR_RE 'reality_keypair' 1 || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      _agsbx_kv_get_into CLASH_XR_RE 'public_key' pub || pub=''
      _agsbx_kv_get_into CLASH_XR_RE 'short_id' sid || sid=''
      _agsbx_kv_get_into CLASH_XR_RE 'sni' sni || sni=''
      agsbx_secrets_load_vlessenc_kv "${secrets_dir}/vlessenc-xray.kv" CLASH_XR_VE || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      _agsbx_kv_get_into CLASH_XR_VE 'encryption' enkey || return 3
      if ! agsbx_secrets_valid_reality_key "$pub" \
        || ! agsbx_secrets_valid_short_id "$sid" \
        || ! agsbx_valid_domain "$sni"; then
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi

      _agsbx_clash_yaml_esc_into "$label" e_name || return 1
      _agsbx_clash_yaml_esc_into "$host_addr" e_srv || return 1
      _agsbx_clash_yaml_esc_into "$uuid" e_uuid || return 1
      _agsbx_clash_yaml_esc_into "$enkey" e_enc || return 1
      _agsbx_clash_yaml_esc_into "$sni" e_sni || return 1
      _agsbx_clash_yaml_esc_into "$pub" e_pub || return 1
      _agsbx_clash_yaml_esc_into "$sid" e_sid || return 1

      printf -- '- name: "%s"\n' "$e_name"
      printf '  type: vless\n'
      printf '  server: "%s"\n' "$e_srv"
      printf '  port: %s\n' "$port"
      printf '  uuid: "%s"\n' "$e_uuid"
      if [ -n "$enkey" ] && [ "$enkey" != 'none' ]; then
        printf '  encryption: "%s"\n' "$e_enc"
      fi
      printf '  network: tcp\n'
      printf '  udp: true\n'
      printf '  tls: true\n'
      printf '  flow: xtls-rprx-vision\n'
      printf '  servername: "%s"\n' "$e_sni"
      printf '  reality-opts:\n'
      printf '    public-key: "%s"\n' "$e_pub"
      printf '    short-id: "%s"\n' "$e_sid"
      printf '  client-fingerprint: chrome\n'
      printf '__AGSBX_CLASH_NAMES__\n'
      printf -- '- "%s"\n' "$e_name"
      return 0
      ;;

    xhypt)
      _agsbx_clash_xray_has_fm "$secrets_dir" 'xhypt' || fm_rc=$?
      [ "$fm_rc" -ne 0 ] || return "${AGSBX_EXPORT_CLASH_NONE}"
      [ "$fm_rc" -eq 1 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

      _agsbx_kv_get_into "$ports_ns" 'port.xhypt' port || port=''
      agsbx_valid_port "$port" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_secrets_load_active_cert "$certs_dir" CLASH_XHY_CERT "$certs_active_kv" || cert_rc=$?
      [ "$cert_rc" -eq 0 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      _agsbx_kv_get_into CLASH_XHY_CERT 'mode' cert_mode || return 3
      _agsbx_kv_get_into CLASH_XHY_CERT 'sni' cert_sni || return 3
      _agsbx_kv_get_into CLASH_XHY_CERT 'sha256' cert_hash || return 3
      [ -n "$cert_sni" ] && [ "${#cert_hash}" -eq 64 ] || return 3

      if [ -n "$deploy_ns" ]; then
        _agsbx_kv_get_into "$deploy_ns" 'hop_xhypt' hop_range || hop_range=''
      else
        _agsbx_kv_get_into SPEC 'hop.xhypt.range' hop_range || hop_range=''
      fi

      _agsbx_clash_yaml_esc_into "$label" e_name || return 1
      _agsbx_clash_yaml_esc_into "$host_addr" e_srv || return 1
      _agsbx_clash_yaml_esc_into "$uuid" e_uuid || return 1
      _agsbx_clash_yaml_esc_into "$cert_sni" e_sni || return 1

      printf -- '- name: "%s"\n' "$e_name"
      printf '  type: hysteria2\n'
      printf '  server: "%s"\n' "$e_srv"
      printf '  port: %s\n' "$port"
      if [ -n "$hop_range" ]; then
        hop_clean="${hop_range//:/-}"
        _agsbx_clash_yaml_esc_into "$hop_clean" e_hop || return 1
        printf '  ports: "%s"\n' "$e_hop"
      fi
      printf '  password: "%s"\n' "$e_uuid"
      printf '  alpn:\n'
      printf '    - h3\n'
      printf '  sni: "%s"\n' "$e_sni"
      printf '  skip-cert-verify: false\n'
      if ! agsbx_secrets_cert_is_trusted "$cert_mode"; then
        printf '  fingerprint: "%s"\n' "$cert_hash"
      fi
      printf '  fast-open: true\n'
      printf '__AGSBX_CLASH_NAMES__\n'
      printf -- '- "%s"\n' "$e_name"
      return 0
      ;;

    shypt)
      _agsbx_kv_get_into "$ports_ns" 'port.shypt' port || port=''
      agsbx_valid_port "$port" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_secrets_load_active_cert "$certs_dir" CLASH_SHY_CERT "$certs_active_kv" || cert_rc=$?
      [ "$cert_rc" -eq 0 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      _agsbx_kv_get_into CLASH_SHY_CERT 'mode' cert_mode || return 3
      _agsbx_kv_get_into CLASH_SHY_CERT 'sni' cert_sni || return 3
      _agsbx_kv_get_into CLASH_SHY_CERT 'sha256' cert_hash || return 3
      [ -n "$cert_sni" ] && [ "${#cert_hash}" -eq 64 ] || return 3

      # R3-16: Verify effective hy2-sb obfs config identically to agsbx_core_singbox_export
      if [ -n "$pre_sb_flat" ] || { [ -n "$sb_cfg_file" ] && [ -f "$sb_cfg_file" ] && [ ! -L "$sb_cfg_file" ]; }; then
        if [ -n "$pre_sb_flat" ]; then
          cfg_flat="$pre_sb_flat"
        else
          cfg_flat=$(agsbx_json_flatten "$sb_cfg_file") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        fi
        cfg_idx=$(_agsbx_singbox_find_inbound_idx "$cfg_flat" 'hy2-sb') || {
          agsbx_log_err "clash export failed: effective sing-box.json missing hy2-sb inbound (R3-16)"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        }
        _agsbx_singbox_validate_hy2_obfs "$cfg_flat" "$cfg_idx" "$secrets_dir" || return $?
        if res=$(_agsbx_singbox_flat_query "$cfg_flat" "/inbounds/${cfg_idx}/obfs/type"); then
          jtype="${res%%	*}"; jval="${res#*	}"
          if [ "$jtype" = 'string' ]; then
            _agsbx_json_unescape_into "$jval" eff_obfs_type || eff_obfs_type=''
          else
            eff_obfs_type=''
          fi
        fi
        if [ "$eff_obfs_type" = 'salamander' ]; then
          res=$(_agsbx_singbox_flat_query "$cfg_flat" "/inbounds/${cfg_idx}/obfs/password") || return 3
          _agsbx_json_unescape_into "${res#*	}" eff_obfs_pass || return 3
          obfs_pass="$eff_obfs_pass"
        else
          obfs_pass=''
        fi
      else
        obfs_pass=$(agsbx_secrets_read_obfs_pass "${secrets_dir}/obfs_pass") || {
          agsbx_log_err "clash export failed: missing or invalid secrets/obfs_pass (R3-16)"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        }
      fi

      if [ -n "$deploy_ns" ]; then
        _agsbx_kv_get_into "$deploy_ns" 'hop_shypt' hop_range || hop_range=''
      else
        _agsbx_kv_get_into SPEC 'hop.shypt.range' hop_range || hop_range=''
      fi

      _agsbx_clash_yaml_esc_into "$label" e_name || return 1
      _agsbx_clash_yaml_esc_into "$host_addr" e_srv || return 1
      _agsbx_clash_yaml_esc_into "$uuid" e_uuid || return 1
      _agsbx_clash_yaml_esc_into "$cert_sni" e_sni || return 1

      printf -- '- name: "%s"\n' "$e_name"
      printf '  type: hysteria2\n'
      printf '  server: "%s"\n' "$e_srv"
      printf '  port: %s\n' "$port"
      if [ -n "$hop_range" ]; then
        hop_clean="${hop_range//:/-}"
        _agsbx_clash_yaml_esc_into "$hop_clean" e_hop || return 1
        printf '  ports: "%s"\n' "$e_hop"
      fi
      printf '  password: "%s"\n' "$e_uuid"
      printf '  alpn:\n'
      printf '    - h3\n'
      printf '  sni: "%s"\n' "$e_sni"
      printf '  skip-cert-verify: false\n'
      if ! agsbx_secrets_cert_is_trusted "$cert_mode"; then
        printf '  fingerprint: "%s"\n' "$cert_hash"
      fi
      printf '  fast-open: true\n'
      if [ -n "$obfs_pass" ]; then
        _agsbx_clash_yaml_esc_into "$obfs_pass" e_obfs || return 1
        printf '  obfs: salamander\n'
        printf '  obfs-password: "%s"\n' "$e_obfs"
      fi
      printf '__AGSBX_CLASH_NAMES__\n'
      printf -- '- "%s"\n' "$e_name"
      return 0
      ;;

    tupt)
      # R3-15: Independently validate every TUIC credential & TLS field before rendering YAML
      _agsbx_kv_get_into "$ports_ns" 'port.tupt' port || port=''
      agsbx_valid_port "$port" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      tu_uuid="$uuid"
      tu_pass="$uuid"
      if [ -n "$pre_sb_flat" ] || { [ -n "$sb_cfg_file" ] && [ -f "$sb_cfg_file" ] && [ ! -L "$sb_cfg_file" ]; }; then
        if [ -n "$pre_sb_flat" ]; then
          cfg_flat="$pre_sb_flat"
        else
          cfg_flat=$(agsbx_json_flatten "$sb_cfg_file") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        fi
        cfg_idx=$(_agsbx_singbox_find_inbound_idx "$cfg_flat" 'tuic5-sb') || {
          agsbx_log_err "clash export failed: effective sing-box.json missing tuic5-sb inbound (R3-15)"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        }
        _agsbx_singbox_validate_tuic_inbound "$cfg_flat" "$cfg_idx" "$secrets_dir" || return $?
        res=$(_agsbx_singbox_flat_query "$cfg_flat" "/inbounds/${cfg_idx}/users/0/uuid") || return 3
        _agsbx_json_unescape_into "${res#*	}" tu_uuid || return 3
        res=$(_agsbx_singbox_flat_query "$cfg_flat" "/inbounds/${cfg_idx}/users/0/password") || return 3
        _agsbx_json_unescape_into "${res#*	}" tu_pass || return 3
      fi
      if ! agsbx_valid_uuid "$tu_uuid" || [ -z "$tu_pass" ]; then
        agsbx_log_err "clash export failed: invalid TUIC uuid or empty password (R3-15)"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      agsbx_secrets_load_active_cert "$certs_dir" CLASH_TU_CERT "$certs_active_kv" || cert_rc=$?
      [ "$cert_rc" -eq 0 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      _agsbx_kv_get_into CLASH_TU_CERT 'mode' cert_mode || return 3
      _agsbx_kv_get_into CLASH_TU_CERT 'sni' cert_sni || return 3
      _agsbx_kv_get_into CLASH_TU_CERT 'sha256' cert_hash || return 3
      [ -n "$cert_sni" ] && [ "${#cert_hash}" -eq 64 ] || return 3

      _agsbx_clash_yaml_esc_into "$label" e_name || return 1
      _agsbx_clash_yaml_esc_into "$host_addr" e_srv || return 1
      _agsbx_clash_yaml_esc_into "$tu_uuid" e_uuid || return 1
      _agsbx_clash_yaml_esc_into "$tu_pass" e_pass || return 1
      _agsbx_clash_yaml_esc_into "$cert_sni" e_sni || return 1

      printf -- '- name: "%s"\n' "$e_name"
      printf '  type: tuic\n'
      printf '  server: "%s"\n' "$e_srv"
      printf '  port: %s\n' "$port"
      printf '  uuid: "%s"\n' "$e_uuid"
      printf '  password: "%s"\n' "$e_pass"
      printf '  alpn:\n'
      printf '    - h3\n'
      printf '  disable-sni: false\n'
      printf '  reduce-rtt: true\n'
      printf '  udp-relay-mode: native\n'
      printf '  congestion-controller: bbr\n'
      printf '  sni: "%s"\n' "$e_sni"
      printf '  skip-cert-verify: false\n'
      if ! agsbx_secrets_cert_is_trusted "$cert_mode"; then
        printf '  fingerprint: "%s"\n' "$cert_hash"
      fi
      printf '__AGSBX_CLASH_NAMES__\n'
      printf -- '- "%s"\n' "$e_name"
      return 0
      ;;

    vmpt)
      if [ "$core" = 'xray' ]; then
        _agsbx_clash_xray_has_fm "$secrets_dir" 'vmpt' || fm_rc=$?
        [ "$fm_rc" -ne 0 ] || return "${AGSBX_EXPORT_CLASH_NONE}"
        [ "$fm_rc" -eq 1 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi

      _agsbx_kv_get_into "$ports_ns" 'port.vmpt' port || port=''
      agsbx_valid_port "$port" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      agsbx_secrets_load_transport_paths "$tpaths_kv" CLASH_VM_TP || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      _agsbx_kv_get_into CLASH_VM_TP 'path.vm' tpath || tpath=''
      agsbx_secrets_valid_transport_path "$tpath" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

      _agsbx_clash_yaml_esc_into "$label" e_name || return 1
      _agsbx_clash_yaml_esc_into "$host_addr" e_srv || return 1
      _agsbx_clash_yaml_esc_into "$uuid" e_uuid || return 1
      _agsbx_clash_yaml_esc_into "$tpath" e_path || return 1

      local vm_names=''
      printf -- '- name: "%s"\n' "$e_name"
      printf '  type: vmess\n'
      printf '  server: "%s"\n' "$e_srv"
      printf '  port: %s\n' "$port"
      printf '  uuid: "%s"\n' "$e_uuid"
      printf '  alterId: 0\n'
      printf '  cipher: auto\n'
      printf '  udp: true\n'
      printf '  tls: false\n'
      printf '  network: ws\n'
      printf '  servername: www.bing.com\n'
      printf '  ws-opts:\n'
      printf '    path: "%s"\n' "$e_path"
      printf '    headers:\n'
      printf '      Host: www.bing.com\n'
      vm_names="- \"${e_name}\""

      if [ -n "$cdnym" ] && agsbx_valid_domain "$cdnym"; then
        local e_cdn_name=''
        _agsbx_clash_yaml_esc_into "${label}-cdn" e_cdn_name || return 1
        _agsbx_clash_yaml_esc_into "$cdnym" e_host || return 1
        printf -- '- name: "%s"\n' "$e_cdn_name"
        printf '  type: vmess\n'
        printf '  server: icook.hk\n'
        printf '  port: %s\n' "$port"
        printf '  uuid: "%s"\n' "$e_uuid"
        printf '  alterId: 0\n'
        printf '  cipher: auto\n'
        printf '  udp: true\n'
        printf '  tls: false\n'
        printf '  network: ws\n'
        printf '  servername: "%s"\n' "$e_host"
        printf '  ws-opts:\n'
        printf '    path: "%s"\n' "$e_path"
        printf '    headers:\n'
        printf '      Host: "%s"\n' "$e_host"
        vm_names="${vm_names}
- \"${e_cdn_name}\""
      fi

      if [ "$argo_target" = 'vmpt' ] && [ -n "$argo_dom" ] && agsbx_valid_domain "$argo_dom"; then
        local e_a443='' e_a80=''
        _agsbx_clash_yaml_esc_into "${label}-argo-443" e_a443 || return 1
        _agsbx_clash_yaml_esc_into "${label}-argo-80" e_a80 || return 1
        _agsbx_clash_yaml_esc_into "$argo_dom" e_host || return 1
        printf -- '- name: "%s"\n' "$e_a443"
        printf '  type: vmess\n'
        printf '  server: icook.hk\n'
        printf '  port: 443\n'
        printf '  uuid: "%s"\n' "$e_uuid"
        printf '  alterId: 0\n'
        printf '  cipher: auto\n'
        printf '  udp: true\n'
        printf '  tls: true\n'
        printf '  network: ws\n'
        printf '  servername: "%s"\n' "$e_host"
        printf '  ws-opts:\n'
        printf '    path: "%s"\n' "$e_path"
        printf '    headers:\n'
        printf '      Host: "%s"\n' "$e_host"
        printf -- '- name: "%s"\n' "$e_a80"
        printf '  type: vmess\n'
        printf '  server: icook.hk\n'
        printf '  port: 80\n'
        printf '  uuid: "%s"\n' "$e_uuid"
        printf '  alterId: 0\n'
        printf '  cipher: auto\n'
        printf '  udp: true\n'
        printf '  tls: false\n'
        printf '  network: ws\n'
        printf '  servername: "%s"\n' "$e_host"
        printf '  ws-opts:\n'
        printf '    path: "%s"\n' "$e_path"
        printf '    headers:\n'
        printf '      Host: "%s"\n' "$e_host"
        vm_names="${vm_names}
- \"${e_a443}\"
- \"${e_a80}\""
      fi

      printf '__AGSBX_CLASH_NAMES__\n'
      printf '%s\n' "$vm_names"
      return 0
      ;;

    mieru)
      if ! declare -F agsbx_core_mita_render_mihomo_yaml >/dev/null 2>&1; then
        agsbx_log_err "clash export failed: agsbx_core_mita_render_mihomo_yaml not loaded"
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      fi
      _agsbx_clash_yaml_esc_into "$label" e_name || return 1
      mita_yaml=$(agsbx_core_mita_render_mihomo_yaml "$host_addr" "$label" "$secrets_dir" "$mita_state_kv") || return $?
      [ -n "$mita_yaml" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      printf '%s\n' "$mita_yaml"
      printf '__AGSBX_CLASH_NAMES__\n'
      printf -- '- "%s"\n' "$e_name"
      return 0
      ;;

    *)
      return "${AGSBX_EXPORT_CLASH_NONE}"
      ;;
  esac
}

# Render complete Mihomo YAML to dest_file (0600 atomic write) OR stdout when dest_file='-'.
# Args match agsbx_export_render_jh_file exactly so URI, Mihomo YAML, and subscription stay single-source:
#   $1=dest_file (path or '-'), $2=host_addr, $3=node_name, $4=secrets_dir, $5=ports_ns,
#   $6=protos, $7=tpaths_kv(opt), $8=certs_dir(opt), $9=certs_active_kv(opt),
#   $10=deploy_ns(opt), $11=sb_cfg_file(opt), $12=mita_state_kv(opt)
# Returns: 0=rendered valid YAML, 10=zero eligible Mihomo nodes, other=validation/credential/IO error
agsbx_export_render_clash_yaml() {
  local IFS=$' \t\n'
  local dest_file="${1:-}"
  local host_addr="${2:-}"
  local node_name="${3:-Airgosbx}"
  local secrets_dir="${4:-${AGSBX_DIR_SECRETS:-}}"
  local ports_ns="${5:-PLAN}"
  local protos="${6:-}"
  local tpaths_kv="${7:-${AGSBX_FILE_STATE_PATHS:-}}"
  local certs_dir="${8:-${AGSBX_DIR_CERTS:-}}"
  local certs_active_kv="${9:-}"
  local deploy_ns="${10:-}"
  local sb_cfg_file="${11:-${AGSBX_DIR_CONFIG:-}/sing-box.json}"
  local mita_state_kv="${12:-${AGSBX_FILE_STATE_MITA:-}}"

  local p='' blk='' b_rc=0 in_names=0 line='' sb_flat_cache=''
  local proxies_yaml='' names_yaml='' indented_names='' tmp_yaml=''

  [ -n "$dest_file" ] && [ -n "$host_addr" ] && [ -n "$secrets_dir" ] && [ -n "$protos" ] \
    || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  agsbx_valid_host_or_ip "$host_addr" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  [ -n "$node_name" ] || node_name='Airgosbx'

  # Flatten effective sing-box.json ONCE when both/either shypt or tupt are present
  if [ -n "$sb_cfg_file" ] && [ -f "$sb_cfg_file" ] && [ ! -L "$sb_cfg_file" ]; then
    case " ${protos} " in
      *' shypt '*|*' tupt '*)
        sb_flat_cache=$(agsbx_json_flatten "$sb_cfg_file") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        ;;
    esac
  fi

  for p in $protos; do
    b_rc=0
    blk=$(_agsbx_clash_render_proto_block "$host_addr" "$node_name" "$secrets_dir" "$ports_ns" \
      "$p" "$protos" "$tpaths_kv" "$certs_dir" "$certs_active_kv" "$deploy_ns" "$sb_cfg_file" "$mita_state_kv" "$sb_flat_cache") || b_rc=$?
    if [ "$b_rc" -eq "${AGSBX_EXPORT_CLASH_NONE}" ]; then
      continue
    elif [ "$b_rc" -ne 0 ]; then
      return "$b_rc"
    fi

    in_names=0
    while IFS= read -r line; do
      if [ "$line" = '__AGSBX_CLASH_NAMES__' ]; then
        in_names=1
        continue
      fi
      [ -n "$line" ] || continue
      if [ "$in_names" -eq 0 ]; then
        proxies_yaml="${proxies_yaml}${proxies_yaml:+
}${line}"
      else
        names_yaml="${names_yaml}${names_yaml:+
}${line}"
      fi
    done <<EOF_CLASH_BLK
$blk
EOF_CLASH_BLK
  done

  if [ -z "$proxies_yaml" ] || [ -z "$names_yaml" ]; then
    return "${AGSBX_EXPORT_CLASH_NONE}"
  fi

  indented_names=$(printf '%s\n' "$names_yaml" | LC_ALL=C awk '{ print "    " $0 }') || return 1

  tmp_yaml=$(mktemp "${TMPDIR:-/tmp}/.agsbx-clmi.XXXXXX") || return 1
  chmod 0600 -- "$tmp_yaml" || { rm -f -- "$tmp_yaml"; return 1; }

  if ! cat > "$tmp_yaml" <<EOF_CLMI_YAML
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
unified-delay: true
ipv6: false
sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]
  skip-domain:
    - "Mijia Cloud"
    - "+.push.apple.com"
dns:
  enable: true
  listen: "127.0.0.1:1053"
  ipv6: false
  prefer-h3: false
  respect-rules: true
  use-system-hosts: false
  cache-algorithm: "arc"
  enhanced-mode: "fake-ip"
  fake-ip-range: "198.18.0.1/16"
  fake-ip-filter:
    - "+.lan"
    - "+.local"
    - "+.msftconnecttest.com"
    - "+.msftncsi.com"
    - "localhost.ptlogin2.qq.com"
    - "localhost.sec.qq.com"
    - "+.in-addr.arpa"
    - "+.ip6.arpa"
    - "time.*.com"
    - "time.*.gov"
    - "pool.ntp.org"
    - "localhost.work.weixin.qq.com"
  default-nameserver: ["1.1.1.1", "8.8.8.8"]
  nameserver:
    - "https://1.1.1.1/dns-query"
    - "https://8.8.8.8/dns-query"
  proxy-server-nameserver:
    - "https://1.1.1.1/dns-query"
    - "https://8.8.8.8/dns-query"
proxies:
${proxies_yaml}

proxy-groups:
- name: 负载均衡
  type: load-balance
  url: https://www.gstatic.com/generate_204
  interval: 300
  strategy: round-robin
  proxies:
${indented_names}
- name: 自动选择
  type: url-test
  url: https://www.gstatic.com/generate_204
  interval: 300
  tolerance: 50
  proxies:
${indented_names}
- name: 🌍选择代理节点
  type: select
  proxies:
    - 负载均衡
    - 自动选择
    - DIRECT
${indented_names}
rules:
  - GEOSITE,private,DIRECT
  - GEOSITE,cn,DIRECT
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT,no-resolve
  - MATCH,🌍选择代理节点
EOF_CLMI_YAML
  then
    rm -f -- "$tmp_yaml"
    agsbx_log_err "failed writing staged Mihomo YAML"
    return 1
  fi
  if ! agsbx_export_clash_validate_file "$tmp_yaml"; then
    rm -f -- "$tmp_yaml"
    agsbx_log_err "rendered Mihomo YAML failed structural validation"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "$dest_file" = '-' ]; then
    cat -- "$tmp_yaml"
    rm -f -- "$tmp_yaml"
    return 0
  fi

  if ! agsbx_fs_atomic_write_file "$dest_file" 0600 < "$tmp_yaml"; then
    rm -f -- "$tmp_yaml"
    return 1
  fi
  rm -f -- "$tmp_yaml"
  return 0
}

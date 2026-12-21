# Airgosbx dev2 — L2 Dual-Family Port Hopping NAT & UFW Ownership Guard (P3/S3.3)
# Enforces:
# - Mandatory xt_addrtype `-m addrtype --dst-type LOCAL` on PREROUTING jumps (#16; never falls back).
# - Pre-flush dual-family (`iptables` + `ip6tables`) rule snapshot & rollback (R3-20) preserving external rules.
# - Strict chain & reference ownership verification before touching AGSBX_HY2.
# - Tri-state UFW queries (#25), managed-comment protection (R3-21), and pre-cutover cleanability checks (R3-02).
# - State stored strictly in KV1 `state/firewall.kv` (schema=firewall, version=1).

[ -n "${_AGSBX_MOD_SYS_FIREWALL_LOADED:-}" ] && return 0
_AGSBX_MOD_SYS_FIREWALL_LOADED=1

AGSBX_FW_HOP_CHAIN='AGSBX_HY2'

# --- 1. Internal State & Command Helpers ---

_agsbx_fw_family_cmd() {
  case "${1:-}" in
    v4) printf 'iptables\n'; return 0 ;;
    v6) printf 'ip6tables\n'; return 0 ;;
    *)  return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac
}

# Load state/firewall.kv into target namespace.
# Returns: 0=loaded, 1=absent, 2=unsafe/corrupt
_agsbx_fw_state_load() {
  local ns="${1:-FW_STATE}"
  local f="${AGSBX_FILE_STATE_FIREWALL:-}"

  agsbx_kv_clear "$ns" || return 2
  [ -n "$f" ] || return 2
  if [ ! -e "$f" ] && [ ! -L "$f" ]; then
    return 1
  fi
  if [ -L "$f" ] || [ ! -f "$f" ] || [ ! -r "$f" ]; then
    agsbx_log_err "unsafe firewall state file: ${f}"
    return 2
  fi
  if ! agsbx_kv_load "$f" "$ns" 'firewall' 1; then
    agsbx_log_err "corrupted firewall state file: ${f}"
    return 2
  fi
  return 0
}

# Save KV1 namespace to state/firewall.kv, or remove file if completely empty (no hop & no ufw slots)
_agsbx_fw_state_save_or_remove() {
  local ns="${1:-FW_STATE}"
  local f="${AGSBX_FILE_STATE_FIREWALL:?}"
  local hop_m='' ufw_slots='' dir_base=''

  hop_m=$(agsbx_kv_get "$ns" 'hop.managed' 2>/dev/null) || hop_m='no'
  ufw_slots=$(agsbx_kv_get "$ns" 'ufw.slots' 2>/dev/null) || ufw_slots=''

  if [ "$hop_m" != 'yes' ] && [ -z "$ufw_slots" ]; then
    if [ -e "$f" ] && [ ! -L "$f" ]; then
      agsbx_fs_safe_remove_file "$f" || return 1
    fi
    return 0
  fi

  dir_base="${AGSBX_DIR_STATE:?}"
  agsbx_fs_ensure_dir "$dir_base" 0700 "${AGSBX_ROOT:-$dir_base}" || return 1
  agsbx_kv_write "$f" "$ns" 'firewall' 1 0600
}

# --- 2. Dual-Family Hopping Chain Ownership & Preflight (#16, R3-20) ---

# Verify that AGSBX_HY2 chain and EVERY reference to AGSBX_HY2 in nat table match Airgosbx managed rules.
# Returns: 0=managed rules only, 1=contains foreign rules/refs or unreadable
agsbx_fw_hop_chain_matches_managed() {
  local cmd="${1:-}"
  local chain="${AGSBX_FW_HOP_CHAIN:-AGSBX_HY2}"
  local chain_rules='' nat_rules=''

  [ -n "$cmd" ] && command -v "$cmd" >/dev/null 2>&1 || return 1
  chain_rules=$("$cmd" -t nat -S "$chain" 2>/dev/null) || return 1
  nat_rules=$("$cmd" -t nat -S 2>/dev/null) || return 1

  printf '%s\n' "$chain_rules" | AGSBX_CH="$chain" LC_ALL=C awk '
    BEGIN { ch = ENVIRON["AGSBX_CH"]; bad = 0; seen_new = 0 }
    $0 == ("-N " ch) { seen_new = 1; next }
    {
      # Allow strictly: -A <ch> -p udp [-m udp] --dport <p1>[:<p2>] -j DNAT --to-destination :<port>
      prefix = "-A " ch " -p udp "
      if (index($0, prefix) != 1) { bad = 1; next }
      rest = substr($0, length(prefix) + 1)
      sub(/^-m udp /, "", rest)
      if (rest !~ /^--dport [0-9]+(:[0-9]+)? -j DNAT --to-destination :[0-9]+$/) {
        bad = 1
      }
    }
    END { exit (bad || !seen_new) ? 1 : 0 }
  ' || return 1

  printf '%s\n' "$nat_rules" | AGSBX_CH="$chain" LC_ALL=C awk '
    BEGIN { ch = ENVIRON["AGSBX_CH"]; bad = 0 }
    {
      refs = 0
      for (i = 1; i < NF; i++) {
        if (($i == "-j" || $i == "-g") && $(i + 1) == ch) {
          refs = 1
          break
        }
      }
      if (!refs) next
      if ($0 == ("-A PREROUTING -p udp -m addrtype --dst-type LOCAL -j " ch)) next
      if ($0 == ("-A PREROUTING -p udp -m udp -m addrtype --dst-type LOCAL -j " ch)) next
      if ($0 == ("-A PREROUTING -m addrtype --dst-type LOCAL -p udp -j " ch)) next
      if ($0 == ("-A PREROUTING -m addrtype --dst-type LOCAL -p udp -m udp -j " ch)) next
      if ($0 == ("-A PREROUTING -p udp -j " ch)) next
      if ($0 == ("-A PREROUTING -p udp -m udp -j " ch)) next
      bad = 1
    }
    END { exit bad ? 1 : 0 }
  ' || return 1

  return 0
}

# Remove all managed PREROUTING jumps to AGSBX_HY2 for a single family command
_agsbx_fw_remove_prerouting_jumps() {
  local cmd="${1:-}"
  local chain="${AGSBX_FW_HOP_CHAIN:-AGSBX_HY2}"
  local guard=0

  while "$cmd" -t nat -C PREROUTING -p udp -m addrtype --dst-type LOCAL -j "$chain" >/dev/null 2>&1; do
    "$cmd" -t nat -D PREROUTING -p udp -m addrtype --dst-type LOCAL -j "$chain" >/dev/null 2>&1 || return 1
    guard=$(( guard + 1 ))
    [ "$guard" -le 32 ] || return 1
  done
  guard=0
  while "$cmd" -t nat -C PREROUTING -m addrtype --dst-type LOCAL -p udp -j "$chain" >/dev/null 2>&1; do
    "$cmd" -t nat -D PREROUTING -m addrtype --dst-type LOCAL -p udp -j "$chain" >/dev/null 2>&1 || return 1
    guard=$(( guard + 1 ))
    [ "$guard" -le 32 ] || return 1
  done
  guard=0
  while "$cmd" -t nat -C PREROUTING -p udp -j "$chain" >/dev/null 2>&1; do
    "$cmd" -t nat -D PREROUTING -p udp -j "$chain" >/dev/null 2>&1 || return 1
    guard=$(( guard + 1 ))
    [ "$guard" -le 32 ] || return 1
  done
  return 0
}

# Parse and validate space-separated hop specs: "<proto>:<start-end>:<target_port>"
_agsbx_fw_validate_hop_specs() {
  local IFS=$' \t\n'
  local specs="${1:-}"
  local item proto rest range target
  for item in $specs; do
    proto="${item%%:*}"
    rest="${item#*:}"
    if [ "$proto" = "$item" ] || [ -z "$rest" ]; then
      agsbx_log_err "invalid hop spec token: ${item}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    range="${rest%%:*}"
    target="${rest#*:}"
    if [ "$range" = "$rest" ] || [ -z "$range" ] || [ -z "$target" ]; then
      agsbx_log_err "invalid hop spec format: ${item}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    case "$proto" in
      shypt|xhypt) ;;
      *)
        agsbx_log_err "unsupported hop protocol: ${proto}"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
        ;;
    esac
    agsbx_valid_port_range "$range" 1 0 || {
      agsbx_log_err "invalid hop range '${range}' for ${proto}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    }
    agsbx_valid_port "$target" || {
      agsbx_log_err "invalid hop target port '${target}' for ${proto}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    }
  done
  return 0
}

# Determine active families for port hopping ("v4" or "v4 v6").
# Fails closed (exit 6) if iptables is missing, or if host has IPv6 and ip6tables is missing.
_agsbx_fw_resolve_hop_families() {
  local has_v6="${1:-no}"
  local fams=''

  if ! command -v iptables >/dev/null 2>&1; then
    agsbx_log_err "UDP port hopping requires iptables (install iptables manually first; D-3)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  fams='v4'
  if command -v ip6tables >/dev/null 2>&1; then
    fams='v4 v6'
  elif [ "$has_v6" = 'yes' ]; then
    agsbx_log_err "host has IPv6 enabled; dual-family port hopping requires ip6tables (D-3)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  printf '%s\n' "$fams"
  return 0
}

# Read-only preflight before mutating ANY firewall rule (#16, R3-02, R3-20).
# Args: $1 = hop specs ("shypt:20000-20010:22443 ..."), $2 = has_v6 (yes|no)
agsbx_fw_hop_preflight() {
  local IFS=$' \t\n'
  local specs="${1:-}"
  local has_v6="${2:-no}"
  local chain="${AGSBX_FW_HOP_CHAIN:-AGSBX_HY2}"
  local st_rc=0 fams='' fam cmd managed_fam='no'

  if [ -z "$specs" ]; then
    agsbx_fw_hop_cleanup 'check'
    return $?
  fi

  _agsbx_fw_validate_hop_specs "$specs" || return $?
  fams=$(_agsbx_fw_resolve_hop_families "$has_v6") || return $?

  _agsbx_fw_state_load FW_PRE_ST || st_rc=$?
  if [ "$st_rc" -eq 2 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  for fam in $fams; do
    cmd=$(_agsbx_fw_family_cmd "$fam") || return 2
    if ! "$cmd" -t nat -S >/dev/null 2>&1; then
      agsbx_log_err "cannot access ${cmd} nat table; refusing port hopping changes"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    fi
    if ! "$cmd" -m addrtype --help >/dev/null 2>&1; then
      agsbx_log_err "${cmd} lacks xt_addrtype support (--dst-type LOCAL); refusing unsafe unrestricted hop rules (#16)"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    fi
    if "$cmd" -t nat -S "$chain" >/dev/null 2>&1; then
      managed_fam=$(agsbx_kv_get FW_PRE_ST "hop.${fam}.managed" 2>/dev/null) || managed_fam='no'
      if [ "$managed_fam" != 'yes' ] || ! agsbx_fw_hop_chain_matches_managed "$cmd"; then
        agsbx_log_err "existing ${cmd} chain ${chain} is unmanaged or contains foreign rules; refusing mutation (#16)"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
    fi
  done
  return 0
}

# Capture complete dual-family pre-flush hop snapshot BEFORE any flush/modify (R3-20).
# Args: $1 = snapshot directory (created if missing, mode 0700)
agsbx_fw_snapshot_hop() {
  local snap_dir="${1:-}"
  local chain="${AGSBX_FW_HOP_CHAIN:-AGSBX_HY2}"
  local fam cmd existed jump_local rules_out fw_existed='no'

  [ -n "$snap_dir" ] && agsbx_fs_is_safe_abs_path "$snap_dir" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  agsbx_fs_ensure_dir "$snap_dir" 0700 "$snap_dir" || return 1

  if [ -L "${AGSBX_FILE_STATE_FIREWALL:-}" ]; then
    agsbx_log_err "refusing to snapshot symlinked firewall state: ${AGSBX_FILE_STATE_FIREWALL}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ -f "${AGSBX_FILE_STATE_FIREWALL:-}" ]; then
    fw_existed='yes'
    cp -- "${AGSBX_FILE_STATE_FIREWALL}" "${snap_dir}/firewall.kv.orig" \
      && chmod 0600 -- "${snap_dir}/firewall.kv.orig" || return 1
  fi

  agsbx_kv_clear FW_SNAP_META || return 1
  agsbx_kv_set FW_SNAP_META 'firewall_kv_existed' "$fw_existed" || return 1

  for fam in v4 v6; do
    cmd=$(_agsbx_fw_family_cmd "$fam") || return 1
    existed='no'
    jump_local='no'
    if command -v "$cmd" >/dev/null 2>&1 && "$cmd" -t nat -S "$chain" >/dev/null 2>&1; then
      existed='yes'
      rules_out=$("$cmd" -t nat -S "$chain" 2>/dev/null) || return 1
      printf '%s\n' "$rules_out" | agsbx_fs_atomic_write_file "${snap_dir}/${fam}.chain.rules" 0600 || return 1
      if "$cmd" -t nat -C PREROUTING -p udp -m addrtype --dst-type LOCAL -j "$chain" >/dev/null 2>&1; then
        jump_local='yes'
      fi
    fi
    agsbx_kv_set FW_SNAP_META "${fam}.existed" "$existed" || return 1
    agsbx_kv_set FW_SNAP_META "${fam}.jump_local" "$jump_local" || return 1
  done

  agsbx_kv_write "${snap_dir}/hop-snapshot.kv" FW_SNAP_META 'fw_hop_snapshot' 1 0600
}

# Replay pre-flush dual-family hop snapshot cleanly (R3-20 & tx rollback; preserves external rules).
# Args: $1 = snapshot directory created by agsbx_fw_snapshot_hop
agsbx_fw_restore_hop_snapshot() {
  local snap_dir="${1:-}"
  local chain="${AGSBX_FW_HOP_CHAIN:-AGSBX_HY2}"
  local fam cmd existed jump_local fw_existed rules_file line dport to_dst
  local fail_cnt=0

  if [ -z "$snap_dir" ] || [ ! -f "${snap_dir}/hop-snapshot.kv" ] || [ -L "${snap_dir}/hop-snapshot.kv" ]; then
    agsbx_log_err "firewall hop snapshot missing or unsafe: ${snap_dir}"
    return 1
  fi
  agsbx_kv_load "${snap_dir}/hop-snapshot.kv" FW_RSNAP 'fw_hop_snapshot' 1 || return 1

  for fam in v4 v6; do
    cmd=$(_agsbx_fw_family_cmd "$fam") || { fail_cnt=$(( fail_cnt + 1 )); continue; }
    existed=$(agsbx_kv_get FW_RSNAP "${fam}.existed" 2>/dev/null) || existed='no'
    jump_local=$(agsbx_kv_get FW_RSNAP "${fam}.jump_local" 2>/dev/null) || jump_local='no'

    if [ "$existed" = 'yes' ]; then
      if ! command -v "$cmd" >/dev/null 2>&1; then
        agsbx_log_err "rollback: ${cmd} missing while restoring prior ${fam} hop chain"
        fail_cnt=$(( fail_cnt + 1 ))
        continue
      fi
      rules_file="${snap_dir}/${fam}.chain.rules"
      if [ ! -f "$rules_file" ] || [ -L "$rules_file" ]; then
        agsbx_log_err "rollback: missing saved ${fam} hop chain rules"
        fail_cnt=$(( fail_cnt + 1 ))
        continue
      fi
      if ! "$cmd" -t nat -S "$chain" >/dev/null 2>&1; then
        "$cmd" -t nat -N "$chain" >/dev/null 2>&1 || { fail_cnt=$(( fail_cnt + 1 )); continue; }
      fi
      if ! "$cmd" -t nat -F "$chain" >/dev/null 2>&1; then
        fail_cnt=$(( fail_cnt + 1 ))
        continue
      fi
      while IFS= read -r line || [ -n "$line" ]; do
        [ -n "$line" ] || continue
        case "$line" in
          "-N ${chain}") continue ;;
          "-A ${chain} "*)
            dport=$(printf '%s\n' "$line" | LC_ALL=C awk '{
              for (i = 1; i < NF; i++) if ($i == "--dport") { print $(i + 1); exit }
            }')
            to_dst=$(printf '%s\n' "$line" | LC_ALL=C awk '{
              for (i = 1; i < NF; i++) if ($i == "--to-destination") { print $(i + 1); exit }
            }')
            if [ -n "$dport" ] && [ -n "$to_dst" ]; then
              if ! "$cmd" -t nat -A "$chain" -p udp --dport "$dport" -j DNAT --to-destination "$to_dst" >/dev/null 2>&1; then
                fail_cnt=$(( fail_cnt + 1 ))
              fi
            fi
            ;;
        esac
      done < "$rules_file"

      if [ "$jump_local" = 'yes' ]; then
        if ! "$cmd" -t nat -C PREROUTING -p udp -m addrtype --dst-type LOCAL -j "$chain" >/dev/null 2>&1; then
          "$cmd" -t nat -I PREROUTING -p udp -m addrtype --dst-type LOCAL -j "$chain" >/dev/null 2>&1 || fail_cnt=$(( fail_cnt + 1 ))
        fi
      else
        _agsbx_fw_remove_prerouting_jumps "$cmd" || fail_cnt=$(( fail_cnt + 1 ))
      fi
    else
      # Chain did not exist before mutation; remove ONLY if present and strictly matches Airgosbx managed rules
      if command -v "$cmd" >/dev/null 2>&1 && "$cmd" -t nat -S "$chain" >/dev/null 2>&1; then
        if agsbx_fw_hop_chain_matches_managed "$cmd"; then
          _agsbx_fw_remove_prerouting_jumps "$cmd" || fail_cnt=$(( fail_cnt + 1 ))
          "$cmd" -t nat -F "$chain" >/dev/null 2>&1 || fail_cnt=$(( fail_cnt + 1 ))
          "$cmd" -t nat -X "$chain" >/dev/null 2>&1 || fail_cnt=$(( fail_cnt + 1 ))
        else
          agsbx_log_err "rollback: ${cmd} chain ${chain} contains non-managed rules; preserving"
          fail_cnt=$(( fail_cnt + 1 ))
        fi
      fi
    fi
  done

  fw_existed=$(agsbx_kv_get FW_RSNAP 'firewall_kv_existed' 2>/dev/null) || fw_existed='no'
  if [ "$fw_existed" = 'yes' ] && [ -f "${snap_dir}/firewall.kv.orig" ]; then
    agsbx_fs_atomic_write_file "${AGSBX_FILE_STATE_FIREWALL}" 0600 < "${snap_dir}/firewall.kv.orig" || fail_cnt=$(( fail_cnt + 1 ))
  elif [ "$fw_existed" = 'no' ] && [ -e "${AGSBX_FILE_STATE_FIREWALL:-}" ] && [ ! -L "${AGSBX_FILE_STATE_FIREWALL:-}" ]; then
    agsbx_fs_safe_remove_file "${AGSBX_FILE_STATE_FIREWALL}" || fail_cnt=$(( fail_cnt + 1 ))
  fi

  if [ "$fail_cnt" -ne 0 ]; then
    return 1
  fi
  return 0
}

# Atomically apply (or clear when empty) dual-family UDP port hopping rules with pre-flush snapshot rollback (R3-20, #16).
# Args: $1 = space-separated "<proto>:<range>:<target>" (empty => cleanup), $2 = has_v6 (yes|no), $3 = optional snap_dir
agsbx_fw_apply_hops() {
  local IFS=$' \t\n'
  local specs="${1:-}"
  local has_v6="${2:-no}"
  local snap_dir="${3:-}"
  local own_snap='no' chain="${AGSBX_FW_HOP_CHAIN:-AGSBX_HY2}"
  local fams='' fam cmd item proto rest range ipt_range target
  local fam_v4='no' fam_v6='no' shy_r='' shy_t='' xhy_r='' xhy_t=''
  local st_rc=0 apply_rc=0

  if [ -z "$specs" ]; then
    agsbx_fw_hop_cleanup 'clean'
    return $?
  fi

  agsbx_fw_hop_preflight "$specs" "$has_v6" || return $?
  fams=$(_agsbx_fw_resolve_hop_families "$has_v6") || return $?

  # Capture pre-flush snapshot BEFORE mutating either family (R3-20)
  if [ -z "$snap_dir" ]; then
    local snap_base="${AGSBX_DIR_RUN:-/tmp}"
    [ -d "$snap_base" ] && [ ! -L "$snap_base" ] || snap_base='/tmp'
    snap_dir=$(mktemp -d "${snap_base}/.agsbx-fw-snap.XXXXXX") || return 1
    chmod 0700 -- "$snap_dir" || { rm -rf -- "$snap_dir"; return 1; }
    own_snap='yes'
    if ! agsbx_fw_snapshot_hop "$snap_dir"; then
      rm -rf -- "$snap_dir"
      return 1
    fi
  elif [ ! -f "${snap_dir}/hop-snapshot.kv" ]; then
    agsbx_fw_snapshot_hop "$snap_dir" || return 1
  fi

  for fam in $fams; do
    cmd=$(_agsbx_fw_family_cmd "$fam") || { apply_rc=1; break; }
    if "$cmd" -t nat -S "$chain" >/dev/null 2>&1; then
      if ! "$cmd" -t nat -F "$chain" >/dev/null 2>&1; then
        agsbx_log_err "failed flushing ${cmd} ${chain} chain"
        apply_rc=1
        break
      fi
    else
      if ! "$cmd" -t nat -N "$chain" >/dev/null 2>&1; then
        agsbx_log_err "failed creating ${cmd} ${chain} chain"
        apply_rc=1
        break
      fi
    fi

    # Enforce mandatory --dst-type LOCAL; NEVER fall back to unscoped jump (#16)
    if ! "$cmd" -t nat -C PREROUTING -p udp -m addrtype --dst-type LOCAL -j "$chain" >/dev/null 2>&1; then
      if ! "$cmd" -t nat -I PREROUTING -p udp -m addrtype --dst-type LOCAL -j "$chain" >/dev/null 2>&1; then
        agsbx_log_err "${cmd} kernel rejected -m addrtype --dst-type LOCAL; rolling back hop rules (#16)"
        apply_rc="${AGSBX_EXIT_PLATFORM_ERR:-6}"
        break
      fi
    fi
    # Clean any legacy unscoped PREROUTING jump if present
    while "$cmd" -t nat -C PREROUTING -p udp -j "$chain" >/dev/null 2>&1; do
      "$cmd" -t nat -D PREROUTING -p udp -j "$chain" >/dev/null 2>&1 || { apply_rc=1; break; }
    done
    [ "$apply_rc" -eq 0 ] || break

    for item in $specs; do
      proto="${item%%:*}"
      rest="${item#*:}"
      range="${rest%%:*}"
      target="${rest#*:}"
      ipt_range="${range//-/:}"
      if ! "$cmd" -t nat -A "$chain" -p udp --dport "$ipt_range" -j DNAT --to-destination ":${target}" >/dev/null 2>&1 \
        || ! "$cmd" -t nat -C "$chain" -p udp --dport "$ipt_range" -j DNAT --to-destination ":${target}" >/dev/null 2>&1; then
        agsbx_log_err "failed applying ${cmd} DNAT rule ${ipt_range} -> :${target}"
        apply_rc=1
        break
      fi
      case "$proto" in
        shypt) shy_r="$range"; shy_t="$target" ;;
        xhypt) xhy_r="$range"; xhy_t="$target" ;;
      esac
    done
    [ "$apply_rc" -eq 0 ] || break

    [ "$fam" = 'v4' ] && fam_v4='yes'
    [ "$fam" = 'v6' ] && fam_v6='yes'
  done

  if [ "$apply_rc" -ne 0 ]; then
    agsbx_log_warn "port hopping apply failed (rc=${apply_rc}); restoring pre-flush dual-family snapshot (R3-20)..."
    agsbx_fw_restore_hop_snapshot "$snap_dir" || agsbx_log_err "failed restoring pre-flush firewall hop snapshot"
    [ "$own_snap" = 'yes' ] && rm -rf -- "$snap_dir"
    return "$apply_rc"
  fi

  # Update state/firewall.kv while preserving any existing ufw.* entries
  _agsbx_fw_state_load FW_APPLY_ST || st_rc=$?
  if [ "$st_rc" -eq 2 ]; then
    agsbx_fw_restore_hop_snapshot "$snap_dir" || true
    [ "$own_snap" = 'yes' ] && rm -rf -- "$snap_dir"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  agsbx_kv_set FW_APPLY_ST 'hop.managed' 'yes' || apply_rc=1
  agsbx_kv_set FW_APPLY_ST 'hop.v4.managed' "$fam_v4" || apply_rc=1
  agsbx_kv_set FW_APPLY_ST 'hop.v6.managed' "$fam_v6" || apply_rc=1
  agsbx_kv_unset FW_APPLY_ST 'hop.shypt.range' || true
  agsbx_kv_unset FW_APPLY_ST 'hop.shypt.target' || true
  agsbx_kv_unset FW_APPLY_ST 'hop.xhypt.range' || true
  agsbx_kv_unset FW_APPLY_ST 'hop.xhypt.target' || true
  if [ -n "$shy_r" ] && [ -n "$shy_t" ]; then
    agsbx_kv_set FW_APPLY_ST 'hop.shypt.range' "$shy_r" || apply_rc=1
    agsbx_kv_set FW_APPLY_ST 'hop.shypt.target' "$shy_t" || apply_rc=1
  fi
  if [ -n "$xhy_r" ] && [ -n "$xhy_t" ]; then
    agsbx_kv_set FW_APPLY_ST 'hop.xhypt.range' "$xhy_r" || apply_rc=1
    agsbx_kv_set FW_APPLY_ST 'hop.xhypt.target' "$xhy_t" || apply_rc=1
  fi

  if [ "$apply_rc" -ne 0 ] || ! _agsbx_fw_state_save_or_remove FW_APPLY_ST; then
    agsbx_fw_restore_hop_snapshot "$snap_dir" || true
    [ "$own_snap" = 'yes' ] && rm -rf -- "$snap_dir"
    return 1
  fi

  [ "$own_snap" = 'yes' ] && rm -rf -- "$snap_dir"
  return 0
}

# Check or clean managed dual-family port hopping chains (R3-02, #16).
# Args: $1 = check | clean
agsbx_fw_hop_cleanup() {
  local mode="${1:-clean}"
  local chain="${AGSBX_FW_HOP_CHAIN:-AGSBX_HY2}"
  local st_rc=0 hop_m='no' fam m_fam cmd

  case "$mode" in
    check|clean) ;;
    *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac

  _agsbx_fw_state_load FW_CLN_ST || st_rc=$?
  if [ "$st_rc" -eq 1 ]; then
    return 0
  elif [ "$st_rc" -eq 2 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  hop_m=$(agsbx_kv_get FW_CLN_ST 'hop.managed' 2>/dev/null) || hop_m='no'
  if [ "$hop_m" != 'yes' ]; then
    return 0
  fi

  for fam in v4 v6; do
    m_fam=$(agsbx_kv_get FW_CLN_ST "hop.${fam}.managed" 2>/dev/null) || m_fam='no'
    [ "$m_fam" = 'yes' ] || continue
    cmd=$(_agsbx_fw_family_cmd "$fam") || return 2
    if ! command -v "$cmd" >/dev/null 2>&1; then
      agsbx_log_err "cannot clean managed ${fam} hop chain: missing ${cmd} (marker preserved)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    if ! "$cmd" -t nat -S >/dev/null 2>&1; then
      agsbx_log_err "cannot read ${cmd} nat table during hop cleanup (marker preserved)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    if "$cmd" -t nat -S "$chain" >/dev/null 2>&1; then
      if ! agsbx_fw_hop_chain_matches_managed "$cmd"; then
        agsbx_log_err "${cmd} chain ${chain} contains unmanaged rules or foreign references; refusing cleanup"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      if [ "$mode" = 'clean' ]; then
        _agsbx_fw_remove_prerouting_jumps "$cmd" || return 1
        "$cmd" -t nat -F "$chain" >/dev/null 2>&1 || return 1
        "$cmd" -t nat -X "$chain" >/dev/null 2>&1 || return 1
        if "$cmd" -t nat -S "$chain" >/dev/null 2>&1; then
          agsbx_log_err "failed confirming deletion of ${cmd} chain ${chain} (marker preserved)"
          return 1
        fi
      fi
    fi
  done

  if [ "$mode" = 'check' ]; then
    return 0
  fi

  agsbx_kv_unset FW_CLN_ST 'hop.managed' || true
  agsbx_kv_unset FW_CLN_ST 'hop.v4.managed' || true
  agsbx_kv_unset FW_CLN_ST 'hop.v6.managed' || true
  agsbx_kv_unset FW_CLN_ST 'hop.shypt.range' || true
  agsbx_kv_unset FW_CLN_ST 'hop.shypt.target' || true
  agsbx_kv_unset FW_CLN_ST 'hop.xhypt.range' || true
  agsbx_kv_unset FW_CLN_ST 'hop.xhypt.target' || true
  _agsbx_fw_state_save_or_remove FW_CLN_ST
}

# Restore persisted hop rules from state/firewall.kv on host reboot (`agsbx __restore_hops`)
agsbx_fw_restore_hops_from_state() {
  local st_rc=0 hop_m='no' shy_r='' shy_t='' xhy_r='' xhy_t='' specs='' has_v6='no'
  local proc_root="${AGSBX_SYS_PROC_ROOT:-/proc}"

  _agsbx_fw_state_load FW_BOOT_ST || st_rc=$?
  if [ "$st_rc" -eq 1 ]; then
    return 0
  elif [ "$st_rc" -eq 2 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  hop_m=$(agsbx_kv_get FW_BOOT_ST 'hop.managed' 2>/dev/null) || hop_m='no'
  [ "$hop_m" = 'yes' ] || return 0

  shy_r=$(agsbx_kv_get FW_BOOT_ST 'hop.shypt.range' 2>/dev/null) || shy_r=''
  shy_t=$(agsbx_kv_get FW_BOOT_ST 'hop.shypt.target' 2>/dev/null) || shy_t=''
  xhy_r=$(agsbx_kv_get FW_BOOT_ST 'hop.xhypt.range' 2>/dev/null) || xhy_r=''
  xhy_t=$(agsbx_kv_get FW_BOOT_ST 'hop.xhypt.target' 2>/dev/null) || xhy_t=''

  if [ -n "$shy_r" ] && [ -n "$shy_t" ]; then
    specs="${specs}${specs:+ }shypt:${shy_r}:${shy_t}"
  fi
  if [ -n "$xhy_r" ] && [ -n "$xhy_t" ]; then
    specs="${specs}${specs:+ }xhypt:${xhy_r}:${xhy_t}"
  fi
  [ -n "$specs" ] || return 0

  if [ -r "${proc_root}/net/if_inet6" ] && [ -s "${proc_root}/net/if_inet6" ]; then
    has_v6='yes'
  fi
  agsbx_fw_apply_hops "$specs" "$has_v6" ''
}

# --- 3. Tri-State UFW Queries & Managed-Comment Ownership Protection (R3-21, R3-02, #25) ---

# Tri-state UFW status: 0=active, 1=not installed or inactive, 2=query error
agsbx_fw_ufw_is_active() {
  local output='' first_line=''
  local status_re='^status:[[:blank:]]*(active|inactive)([[:blank:]]|$)'

  command -v ufw >/dev/null 2>&1 || return "${AGSBX_TRI_NO:-1}"
  output=$(LC_ALL=C ufw status 2>/dev/null) || return "${AGSBX_TRI_ERR:-2}"
  first_line=$(agsbx_to_lower "${output%%$'\n'*}") || return "${AGSBX_TRI_ERR:-2}"
  [[ "$first_line" =~ $status_re ]] || return "${AGSBX_TRI_ERR:-2}"
  if [ "${BASH_REMATCH[1]}" = 'active' ]; then
    return "${AGSBX_TRI_YES:-0}"
  fi
  return "${AGSBX_TRI_NO:-1}"
}

# Tri-state check whether <rule> (e.g. 20000:20010/udp or 8443/tcp) is currently allowed in UFW.
# Returns: 0=allowed, 1=not allowed, 2=query error
agsbx_fw_ufw_rule_is_allowed() {
  local rule="${1:-}"
  local port="${rule%%/*}"
  local output=''

  [ -n "$rule" ] && command -v ufw >/dev/null 2>&1 || return "${AGSBX_TRI_ERR:-2}"
  output=$(LC_ALL=C ufw status 2>/dev/null) || return "${AGSBX_TRI_ERR:-2}"
  if printf '%s\n' "$output" | AGSBX_RULE="$rule" AGSBX_PORT="$port" LC_ALL=C awk '
    BEGIN { rule = ENVIRON["AGSBX_RULE"]; port = ENVIRON["AGSBX_PORT"]; found = 0 }
    ($1 == rule || $1 == port) && $0 ~ /ALLOW/ && $0 !~ /ALLOW OUT/ { found = 1 }
    END { exit found ? 0 : 1 }
  '; then
    return "${AGSBX_TRI_YES:-0}"
  fi
  return "${AGSBX_TRI_NO:-1}"
}

# Four-state ownership query against `ufw show added` (R3-21):
#   0 (YES)     = configured with Airgosbx managed comment (or bare without foreign comment)
#   1 (NO)      = absent
#   2 (ERR)     = query failed / ufw missing
#   3 (FOREIGN) = present with a NON-Airgosbx comment (MUST NEVER DELETE!)
agsbx_fw_ufw_rule_status() {
  local rule="${1:-}"
  local tag="${2:-Airgosbx}"
  local output='' rc=0

  [ -n "$rule" ] && command -v ufw >/dev/null 2>&1 || return "${AGSBX_TRI_ERR:-2}"
  output=$(LC_ALL=C ufw show added 2>/dev/null) || return "${AGSBX_TRI_ERR:-2}"

  printf '%s\n' "$output" | AGSBX_RULE="$rule" AGSBX_TAG="$tag" LC_ALL=C awk '
    BEGIN {
      rule = ENVIRON["AGSBX_RULE"]
      tag = ENVIRON["AGSBX_TAG"]
      managed = 0; bare = 0; foreign = 0
    }
    $1 == "ufw" && $2 == "allow" && $3 == rule {
      if (index($0, "comment ") > 0) {
        if (index($0, tag) > 0) managed = 1
        else foreign = 1
      } else {
        bare = 1
      }
    }
    END {
      if (foreign) exit 3
      if (managed || bare) exit 0
      exit 1
    }
  ' || rc=$?

  case "$rc" in
    0) return "${AGSBX_TRI_YES:-0}" ;;
    1) return "${AGSBX_TRI_NO:-1}" ;;
    3) return "${AGSBX_TRI_FOREIGN:-3}" ;;
    *) return "${AGSBX_TRI_ERR:-2}" ;;
  esac
}

# Add a managed UFW allow rule for <slot> ONLY if UFW is active and rule is not already allowed externally.
# Args: $1 = slot (e.g. mieru), $2 = rule (e.g. 20000:20010/udp), $3 = comment tag (e.g. Airgosbx-Mieru)
agsbx_fw_ufw_ensure_rule() {
  local slot="${1:-}"
  local rule="${2:-}"
  local comment="${3:-Airgosbx-Managed}"
  local re_slot='^[a-z0-9_]+$'
  local re_rule='^[0-9]+(:[0-9]+)?/(tcp|udp)$'
  local re_tag='^Airgosbx-[A-Za-z0-9_-]+$'
  local act_rc=0 alw_rc=0 cfg_rc=0 st_rc=0 old_rule='' slots=''

  [[ "$slot" =~ $re_slot ]] && [[ "$rule" =~ $re_rule ]] && [[ "$comment" =~ $re_tag ]] \
    || return "${AGSBX_EXIT_INPUT_ERR:-2}"

  agsbx_fw_ufw_is_active || act_rc=$?
  if [ "$act_rc" -eq 1 ]; then
    return 0
  elif [ "$act_rc" -ne 0 ]; then
    agsbx_log_err "cannot query UFW status; refusing to skip firewall check for ${slot} (#25)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  _agsbx_fw_state_load FW_UFW_ST || st_rc=$?
  if [ "$st_rc" -eq 2 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  old_rule=$(agsbx_kv_get FW_UFW_ST "ufw.${slot}.rule" 2>/dev/null) || old_rule=''
  if [ -n "$old_rule" ] && [ "$old_rule" != "$rule" ]; then
    agsbx_fw_ufw_cleanup_rule "$slot" 'clean' || return $?
    _agsbx_fw_state_load FW_UFW_ST || st_rc=$?
    [ "$st_rc" -ne 2 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # If already allowed by admin rule (and not owned by us), reuse without taking ownership
  agsbx_fw_ufw_rule_is_allowed "$rule" || alw_rc=$?
  if [ "$alw_rc" -eq 0 ]; then
    return 0
  elif [ "$alw_rc" -ne 1 ]; then
    agsbx_log_err "cannot query existing UFW rules for ${rule} (#25)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if ! ufw allow "$rule" comment "$comment" >/dev/null 2>&1; then
    agsbx_log_err "failed adding managed UFW rule: ${rule} (${comment})"
    return 1
  fi

  # Verify rule is both allowed AND matches our Airgosbx comment before committing marker
  alw_rc=0; agsbx_fw_ufw_rule_is_allowed "$rule" || alw_rc=$?
  cfg_rc=0; agsbx_fw_ufw_rule_status "$rule" "$comment" || cfg_rc=$?
  if [ "$alw_rc" -ne 0 ] || [ "$cfg_rc" -ne 0 ]; then
    ufw delete allow "$rule" >/dev/null 2>&1 || true
    agsbx_log_err "UFW rule ${rule} failed post-add verification (allowed=${alw_rc}, status=${cfg_rc})"
    return 1
  fi

  slots=$(agsbx_kv_get FW_UFW_ST 'ufw.slots' 2>/dev/null) || slots=''
  case " ${slots} " in
    *" ${slot} "*) ;;
    *) slots="${slots}${slots:+ }${slot}" ;;
  esac
  agsbx_kv_set FW_UFW_ST 'ufw.slots' "$slots" || return 1
  agsbx_kv_set FW_UFW_ST "ufw.${slot}.rule" "$rule" || return 1
  agsbx_kv_set FW_UFW_ST "ufw.${slot}.comment" "$comment" || return 1
  if ! _agsbx_fw_state_save_or_remove FW_UFW_ST; then
    ufw delete allow "$rule" >/dev/null 2>&1 || true
    return 1
  fi
  return 0
}

# Check or clean a single managed UFW slot while strictly protecting foreign-comment rules (R3-21, R3-02).
# Args: $1 = slot, $2 = check | clean
agsbx_fw_ufw_cleanup_rule() {
  local IFS=$' \t\n'
  local slot="${1:-}"
  local mode="${2:-clean}"
  local re_slot='^[a-z0-9_]+$'
  local st_rc=0 rule='' comment='' q_rc=0 v_rc=0 slots='' new_slots='' s

  [[ "$slot" =~ $re_slot ]] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  case "$mode" in
    check|clean) ;;
    *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac

  _agsbx_fw_state_load FW_UFW_CLN || st_rc=$?
  if [ "$st_rc" -eq 1 ]; then
    return 0
  elif [ "$st_rc" -eq 2 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  rule=$(agsbx_kv_get FW_UFW_CLN "ufw.${slot}.rule" 2>/dev/null) || rule=''
  comment=$(agsbx_kv_get FW_UFW_CLN "ufw.${slot}.comment" 2>/dev/null) || comment='Airgosbx'
  [ -n "$rule" ] || return 0

  if ! command -v ufw >/dev/null 2>&1; then
    agsbx_log_err "missing ufw while cleaning managed rule ${rule} (${slot}); marker preserved"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_fw_ufw_rule_status "$rule" "$comment" || q_rc=$?
  case "$q_rc" in
    0)
      if [ "$mode" = 'check' ]; then
        return 0
      fi
      if ! ufw delete allow "$rule" >/dev/null 2>&1; then
        agsbx_log_err "failed deleting managed UFW rule ${rule} (${slot}); marker preserved"
        return 1
      fi
      v_rc=0
      agsbx_fw_ufw_rule_status "$rule" "$comment" || v_rc=$?
      if [ "$v_rc" -ne 1 ]; then
        agsbx_log_err "UFW rule ${rule} (${slot}) still present after delete (rc=${v_rc}); marker preserved"
        return 1
      fi
      ;;
    1)
      if [ "$mode" = 'check' ]; then
        return 0
      fi
      ;;
    3)
      agsbx_log_err "UFW rule ${rule} (${slot}) carries a foreign non-Airgosbx comment; refusing deletion (R3-21)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
    *)
      agsbx_log_err "unable to query UFW rule ${rule} (${slot}); marker preserved (#25)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
  esac

  slots=$(agsbx_kv_get FW_UFW_CLN 'ufw.slots' 2>/dev/null) || slots=''
  for s in $slots; do
    [ "$s" != "$slot" ] || continue
    new_slots="${new_slots}${new_slots:+ }${s}"
  done
  if [ -n "$new_slots" ]; then
    agsbx_kv_set FW_UFW_CLN 'ufw.slots' "$new_slots" || return 1
  else
    agsbx_kv_unset FW_UFW_CLN 'ufw.slots' || true
  fi
  agsbx_kv_unset FW_UFW_CLN "ufw.${slot}.rule" || true
  agsbx_kv_unset FW_UFW_CLN "ufw.${slot}.comment" || true
  _agsbx_fw_state_save_or_remove FW_UFW_CLN
}

# Check or clean ALL tracked managed UFW rules (R3-02, R3-21)
agsbx_fw_ufw_cleanup_all() {
  local IFS=$' \t\n'
  local mode="${1:-clean}"
  local st_rc=0 slots='' slot rc=0 fail_rc=0

  _agsbx_fw_state_load FW_UFW_ALL || st_rc=$?
  if [ "$st_rc" -eq 1 ]; then
    return 0
  elif [ "$st_rc" -eq 2 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  slots=$(agsbx_kv_get FW_UFW_ALL 'ufw.slots' 2>/dev/null) || slots=''
  for slot in $slots; do
    rc=0
    agsbx_fw_ufw_cleanup_rule "$slot" "$mode" || rc=$?
    if [ "$rc" -ne 0 ]; then
      fail_rc="$rc"
    fi
  done
  return "$fail_rc"
}

# Combined Stage 1 pre-cutover firewall cleanability gate (R3-02, R3-21)
agsbx_fw_preflight_cleanup_check() {
  local rc=0
  agsbx_fw_ufw_cleanup_all 'check' || rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  agsbx_fw_hop_cleanup 'check' || rc=$?
  return "$rc"
}

# Stage 3 transaction helper: snapshot one tracked UFW slot (e.g. mieru) before mutation
agsbx_fw_snapshot_ufw_slot() {
  local snap_dir="${1:-}"
  local slot="${2:-}"
  local re_slot='^[a-z0-9_]+$'
  local st_rc=0 rule='' comment='' had='no'

  [ -n "$snap_dir" ] && [[ "$slot" =~ $re_slot ]] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  agsbx_fs_ensure_dir "$snap_dir" 0700 "${AGSBX_ROOT:-$snap_dir}" || return 1

  _agsbx_fw_state_load FW_USNAP_ST || st_rc=$?
  if [ "$st_rc" -eq 2 ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ "$st_rc" -eq 0 ]; then
    rule=$(agsbx_kv_get FW_USNAP_ST "ufw.${slot}.rule" 2>/dev/null) || rule=''
    comment=$(agsbx_kv_get FW_USNAP_ST "ufw.${slot}.comment" 2>/dev/null) || comment='Airgosbx-Managed'
    [ -n "$rule" ] && had='yes'
  fi

  agsbx_kv_clear FW_USNAP_OUT || return 1
  agsbx_kv_set FW_USNAP_OUT 'slot' "$slot" || return 1
  agsbx_kv_set FW_USNAP_OUT 'had_rule' "$had" || return 1
  agsbx_kv_set FW_USNAP_OUT 'rule' "$rule" || return 1
  agsbx_kv_set FW_USNAP_OUT 'comment' "$comment" || return 1
  agsbx_kv_write "${snap_dir}/ufw-slot.kv" FW_USNAP_OUT 'fw_ufw_snapshot' 1 0600
}

# Stage 4 transaction helper: apply or clear one managed UFW slot
agsbx_fw_ufw_apply_slot() {
  local slot="${1:-}"
  local rule="${2:-}"
  local comment="${3:-Airgosbx-Managed}"

  if [ -z "$rule" ]; then
    agsbx_fw_ufw_cleanup_rule "$slot" 'clean'
    return $?
  fi
  agsbx_fw_ufw_ensure_rule "$slot" "$rule" "$comment"
}

# Rollback helper: restore one tracked UFW slot from Stage 3 snapshot
agsbx_fw_restore_ufw_slot() {
  local snap_dir="${1:-}"
  local slot='' had='no' rule='' comment='Airgosbx-Managed'

  [ -f "${snap_dir}/ufw-slot.kv" ] && [ ! -L "${snap_dir}/ufw-slot.kv" ] || return 1
  agsbx_kv_load "${snap_dir}/ufw-slot.kv" FW_URSNAP 'fw_ufw_snapshot' 1 || return 1
  slot=$(agsbx_kv_get FW_URSNAP 'slot') || return 1
  had=$(agsbx_kv_get FW_URSNAP 'had_rule' 2>/dev/null) || had='no'
  rule=$(agsbx_kv_get FW_URSNAP 'rule' 2>/dev/null) || rule=''
  comment=$(agsbx_kv_get FW_URSNAP 'comment' 2>/dev/null) || comment='Airgosbx-Managed'

  if [ "$had" = 'yes' ] && [ -n "$rule" ]; then
    agsbx_fw_ufw_ensure_rule "$slot" "$rule" "$comment"
    return $?
  fi
  agsbx_fw_ufw_cleanup_rule "$slot" 'clean'
}

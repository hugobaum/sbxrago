# Airgosbx dev2 — L5 Seven-Stage Transaction Engine & Crash/SIGKILL Recovery
# Sole commit decision point: meta/install.json `last_tx_id` (AIRGOSBX_INSTALL_V2).
# Enforces Stage 0-6 lifecycle, restricted-ID encoded WAL (no bare path delimiter concatenation),
# pre-cutover snapshot completeness, in-flight state inspection on SIGKILL, re-entrant recovery,
# independent compensation isolation (R3-02/R3-03), #22 rollback preservation, and signal escalation to 5.

[ -n "${_AGSBX_MOD_ENGINE_TRANSACTION_LOADED:-}" ] && return 0
_AGSBX_MOD_ENGINE_TRANSACTION_LOADED=1

AGSBX_TX_ID=''
AGSBX_TX_DIR=''
AGSBX_TX_STAGE=''
AGSBX_TX_OPERATION=''
AGSBX_TX_STAGING_DIR=''
AGSBX_TX_SNAPSHOT_DIR=''
AGSBX_TX_MANIFEST=''
AGSBX_TX_JOURNAL=''
AGSBX_TX_PREV_COMMITTED_ID=''
AGSBX_TX_PREV_CREATED_AT=''
AGSBX_TX_PREV_INSTALL_EXISTED='no'
AGSBX_TX_CUTOVER_STARTED='no'
_AGSBX_TX_SEQ=0
_AGSBX_TX_SIGNAL_CAUGHT=0
_AGSBX_TX_TRAPS_INSTALLED='no'
_AGSBX_TX_B64_T_IN=''
_AGSBX_TX_B64_T_OUT=''
_AGSBX_TX_B64_M_IN=''
_AGSBX_TX_B64_M_OUT=''

# --- 1. IDs, Timestamps & JSON Escaping Helpers ---

agsbx_tx_valid_id() {
  local id="${1:-}"
  local re='^[0-9]{8}T[0-9]{6}Z-[a-z0-9-]{4,32}$'
  if [[ "$id" =~ $re ]]; then
    return 0
  fi
  return 1
}

agsbx_tx_valid_step_id() {
  local sid="${1:-}"
  local re='^[a-z0-9][a-z0-9_.-]{0,47}$'
  if [[ "$sid" =~ $re ]]; then
    return 0
  fi
  return 1
}

agsbx_tx_valid_op() {
  case "${1:-}" in
    install|rep|upgrade|upx|downx|ups|downs|upm|cert_rotate|cert_rollback|sub_republish|clear_deploy|uninstall|custom)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

_agsbx_tx_now_utc_into() {
  local _ts=''
  if [ "${BASH_VERSINFO[0]:-3}" -gt 4 ] \
    || { [ "${BASH_VERSINFO[0]:-3}" -eq 4 ] && [ "${BASH_VERSINFO[1]:-0}" -ge 2 ]; }; then
    TZ=UTC0 printf -v _ts '%(%Y-%m-%dT%H:%M:%SZ)T' -1 2>/dev/null || _ts=''
  fi
  if [ -z "$_ts" ]; then
    _ts=$(LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) || _ts='1970-01-01T00:00:00Z'
  fi
  printf -v "$1" '%s' "$_ts"
}

_agsbx_tx_now_utc() {
  local ts=''
  _agsbx_tx_now_utc_into ts
  printf '%s\n' "$ts"
}

agsbx_tx_generate_id() {
  local op="${1:-custom}"
  local stamp='' hex tag
  local re_tag='^[a-z0-9_-]+$'
  if [ "${BASH_VERSINFO[0]:-3}" -gt 4 ] \
    || { [ "${BASH_VERSINFO[0]:-3}" -eq 4 ] && [ "${BASH_VERSINFO[1]:-0}" -ge 2 ]; }; then
    TZ=UTC0 printf -v stamp '%(%Y%m%dT%H%M%SZ)T' -1 2>/dev/null || stamp=''
  fi
  if [ -z "$stamp" ]; then
    stamp=$(LC_ALL=C date -u '+%Y%m%dT%H%M%SZ' 2>/dev/null) || stamp='19700101T000000Z'
  fi
  if [[ "$op" =~ $re_tag ]]; then
    tag="${op//_/-}"
  else
    tag=$(printf '%s' "$op" | LC_ALL=C tr 'A-Z_' 'a-z-' | LC_ALL=C tr -cd 'a-z0-9-')
  fi
  tag="${tag:0:12}"
  [ -n "$tag" ] || tag='tx'
  printf -v hex '%02x%02x%02x%02x' $(( RANDOM % 256 )) $(( RANDOM % 256 )) $(( RANDOM % 256 )) $(( RANDOM % 256 ))
  printf '%s-%s-%s\n' "$stamp" "$tag" "$hex"
}

# Portable JSON string body escaper delegating to zero-fork fast path in format_codec.sh
_agsbx_tx_json_escape() {
  local esc=''
  _agsbx_json_escape_into "${1:-}" esc || return 1
  printf '%s' "$esc"
}

# --- 2. Sole Commit Point: meta/install.json (AIRGOSBX_INSTALL_V2) & Cross-Gen Classifier ---

# Tri-state reader for meta/install.json:
#   0 (AGSBX_TRI_YES) = present & schema-valid (populates out_ns, default INSTALL_META)
#   1 (AGSBX_TRI_NO)  = absent (not deployed)
#   2 (AGSBX_TRI_ERR) = symlink, unreadable, invalid JSON, or contract mismatch
agsbx_install_json_read() {
  local out_ns="${1:-INSTALL_META}"
  local file="${AGSBX_FILE_INSTALL_JSON:-}"
  local flat line ptr rest jtype jval
  local fmt='' lver='' cver='' impl='' aver='' root_val='' cat_val='' uat_val='' ltx=''

  agsbx_kv_clear "$out_ns" || return 2
  [ -n "$file" ] || return 2
  if [ ! -e "$file" ] && [ ! -L "$file" ]; then
    return "${AGSBX_TRI_NO:-1}"
  fi
  if [ -L "$file" ] || [ ! -f "$file" ] || [ ! -r "$file" ]; then
    return "${AGSBX_TRI_ERR:-2}"
  fi

  flat=$(agsbx_json_flatten "$file") || return "${AGSBX_TRI_ERR:-2}"
  while IFS= read -r line; do
    ptr="${line%%	*}"
    rest="${line#*	}"
    jtype="${rest%%	*}"
    jval="${rest#*	}"
    case "$ptr" in
      /format)
        [ "$jtype" = 'string' ] || return 2
        _agsbx_json_unescape_into "$jval" fmt || return 2
        ;;
      /layout_version)
        [ "$jtype" = 'number' ] || return 2
        lver="$jval"
        ;;
      /contract_version)
        [ "$jtype" = 'string' ] || return 2
        _agsbx_json_unescape_into "$jval" cver || return 2
        ;;
      /implementation)
        [ "$jtype" = 'string' ] || return 2
        _agsbx_json_unescape_into "$jval" impl || return 2
        ;;
      /agsbx_version)
        [ "$jtype" = 'string' ] || return 2
        _agsbx_json_unescape_into "$jval" aver || return 2
        ;;
      /root)
        [ "$jtype" = 'string' ] || return 2
        _agsbx_json_unescape_into "$jval" root_val || return 2
        ;;
      /created_at)
        [ "$jtype" = 'string' ] || return 2
        _agsbx_json_unescape_into "$jval" cat_val || return 2
        ;;
      /updated_at)
        [ "$jtype" = 'string' ] || return 2
        _agsbx_json_unescape_into "$jval" uat_val || return 2
        ;;
      /last_tx_id)
        [ "$jtype" = 'string' ] || return 2
        _agsbx_json_unescape_into "$jval" ltx || return 2
        ;;
    esac
  done <<EOF_INSTALL_JSON
$flat
EOF_INSTALL_JSON

  if [ "$fmt" != "${AGSBX_INSTALL_FORMAT:-AIRGOSBX_INSTALL_V2}" ] \
    || [ "$lver" != "${AGSBX_LAYOUT_VERSION:-2}" ] \
    || [ "$cver" != "${AGSBX_CONTRACT_VERSION:-2.0.0}" ] \
    || [ -z "$impl" ] || [ -z "$aver" ] || [ -z "$root_val" ] \
    || [ -z "$cat_val" ] || [ -z "$uat_val" ] || ! agsbx_tx_valid_id "$ltx"; then
    return "${AGSBX_TRI_ERR:-2}"
  fi

  agsbx_kv_set "$out_ns" 'format' "$fmt" || return 2
  agsbx_kv_set "$out_ns" 'layout_version' "$lver" || return 2
  agsbx_kv_set "$out_ns" 'contract_version' "$cver" || return 2
  agsbx_kv_set "$out_ns" 'implementation' "$impl" || return 2
  agsbx_kv_set "$out_ns" 'agsbx_version' "$aver" || return 2
  agsbx_kv_set "$out_ns" 'root' "$root_val" || return 2
  agsbx_kv_set "$out_ns" 'created_at' "$cat_val" || return 2
  agsbx_kv_set "$out_ns" 'updated_at' "$uat_val" || return 2
  agsbx_kv_set "$out_ns" 'last_tx_id' "$ltx" || return 2
  return "${AGSBX_TRI_YES:-0}"
}

# Validate before rename so a read-back failure cannot cause rollback after commit.
agsbx_install_json_write() {
  local tx_id="${1:-}"
  local created_at="${2:-}"
  local now_utc file tmp verified
  local e_fmt e_cver e_impl e_aver e_root e_cat e_uat e_tx

  agsbx_tx_valid_id "$tx_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  file="${AGSBX_FILE_INSTALL_JSON:?}"
  _agsbx_tx_now_utc_into now_utc
  [ -n "$created_at" ] || created_at="$now_utc"

  _agsbx_json_escape_into "${AGSBX_INSTALL_FORMAT:-AIRGOSBX_INSTALL_V2}" e_fmt || return 1
  _agsbx_json_escape_into "${AGSBX_CONTRACT_VERSION:-2.0.0}" e_cver || return 1
  _agsbx_json_escape_into "${AGSBX_IMPLEMENTATION:-dev2-shell}" e_impl || return 1
  _agsbx_json_escape_into "${AGSBX_VERSION:-v2.0.0 (261226)}" e_aver || return 1
  _agsbx_json_escape_into "${AGSBX_ROOT:?}" e_root || return 1
  _agsbx_json_escape_into "$created_at" e_cat || return 1
  _agsbx_json_escape_into "$now_utc" e_uat || return 1
  _agsbx_json_escape_into "$tx_id" e_tx || return 1

  local _parent_chk=''
  agsbx_fs_is_safe_abs_path "$file" && [ ! -L "$file" ] && [ ! -d "$file" ] || return 1
  [ -d "${file%/*}" ] && _agsbx_fs_deepest_existing_parent_into "${file%/*}" _parent_chk || return 1
  tmp=$(mktemp "${file%/*}/.install.XXXXXX") || return 1
  if ! {
    printf '{\n'
    printf '  "format": "%s",\n' "$e_fmt"
    printf '  "layout_version": %s,\n' "${AGSBX_LAYOUT_VERSION:-2}"
    printf '  "contract_version": "%s",\n' "$e_cver"
    printf '  "implementation": "%s",\n' "$e_impl"
    printf '  "agsbx_version": "%s",\n' "$e_aver"
    printf '  "root": "%s",\n' "$e_root"
    printf '  "created_at": "%s",\n' "$e_cat"
    printf '  "updated_at": "%s",\n' "$e_uat"
    printf '  "last_tx_id": "%s"\n' "$e_tx"
    printf '}\n'
  } > "$tmp" || ! chmod 0600 -- "$tmp" \
    || ! AGSBX_FILE_INSTALL_JSON="$tmp" agsbx_install_json_read INSTALL_VERIFY >/dev/null \
    || ! _agsbx_kv_get_into INSTALL_VERIFY last_tx_id verified || [ "$verified" != "$tx_id" ] \
    || ! mv -f -- "$tmp" "$file"; then
    rm -f -- "$tmp"
    return 1
  fi
  return 0
}

# Scan ALL leftover entries under run/tx/ (covers SIGKILL at any stage, not only ROLLBACK_INCOMPLETE).
# Prints sorted basenames if any exist and returns 3; returns 0 if clean/absent.
agsbx_tx_scan_leftovers() {
  local tx_root="${AGSBX_DIR_TX:-}"
  local raw_list='' entry base found=0 _pchk='' nl=$'\n'

  [ -n "$tx_root" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  _agsbx_fs_deepest_existing_parent_into "$tx_root" _pchk || return 3
  if [ ! -e "$tx_root" ] && [ ! -L "$tx_root" ]; then
    return 0
  fi
  if [ -L "$tx_root" ] || [ ! -d "$tx_root" ] || [ ! -r "$tx_root" ]; then
    agsbx_log_err "unsafe transaction directory: ${tx_root}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  for entry in "${tx_root}"/* "${tx_root}"/.[!.]* "${tx_root}"/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    base="${entry##*/}"
    if [ -n "$raw_list" ]; then
      raw_list="${raw_list}${nl}${base}"
    else
      raw_list="$base"
    fi
    found=$(( found + 1 ))
  done

  if [ "$found" -eq 0 ]; then
    return 0
  fi
  if [ "$found" -eq 1 ]; then
    printf '%s\n' "$raw_list"
  else
    printf '%s\n' "$raw_list" | LC_ALL=C sort || return 3
  fi
  return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
}

# Cross-generation takeover state classifier (§1.3 & Boundary Scenario #11).
# Prints: not_deployed | ready_committed | pending_tx | pending_sub | corrupted_unknown
# Returns: 0 for clean states (not_deployed / ready_committed), 3 for blocked states.
agsbx_tx_classify_takeover_state() {
  local inst_rc=0 tx_rc=0 sub_pending="${AGSBX_FILE_SUB_PENDING:-}"

  agsbx_install_json_read TAKEOVER_META >/dev/null || inst_rc=$?
  agsbx_tx_scan_leftovers >/dev/null || tx_rc=$?

  if [ "$inst_rc" -eq 2 ]; then
    printf 'corrupted_unknown\n'
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ "$tx_rc" -ne 0 ]; then
    printf 'pending_tx\n'
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ -n "$sub_pending" ] && { [ -e "$sub_pending" ] || [ -L "$sub_pending" ]; }; then
    printf 'pending_sub\n'
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ "$inst_rc" -eq 1 ]; then
    printf 'not_deployed\n'
    return 0
  fi
  printf 'ready_committed\n'
  return 0
}

# --- 3. Internal Manifest, WAL & Preservation Guards ---

_agsbx_tx_reset_globals() {
  AGSBX_TX_ID=''
  AGSBX_TX_DIR=''
  AGSBX_TX_STAGE=''
  AGSBX_TX_OPERATION=''
  AGSBX_TX_STAGING_DIR=''
  AGSBX_TX_SNAPSHOT_DIR=''
  AGSBX_TX_MANIFEST=''
  AGSBX_TX_JOURNAL=''
  AGSBX_TX_PREV_COMMITTED_ID=''
  AGSBX_TX_PREV_CREATED_AT=''
  AGSBX_TX_PREV_INSTALL_EXISTED='no'
  AGSBX_TX_CUTOVER_STARTED='no'
  _AGSBX_TX_SEQ=0
  _AGSBX_TX_SIGNAL_CAUGHT=0
}

_agsbx_tx_on_sigint()  { _AGSBX_TX_SIGNAL_CAUGHT="${AGSBX_EXIT_SIGINT:-130}"; }
_agsbx_tx_on_sigterm() { _AGSBX_TX_SIGNAL_CAUGHT="${AGSBX_EXIT_SIGTERM:-143}"; }

agsbx_tx_install_signal_traps() {
  _AGSBX_TX_SIGNAL_CAUGHT=0
  trap '_agsbx_tx_on_sigint' INT
  trap '_agsbx_tx_on_sigterm' TERM
  _AGSBX_TX_TRAPS_INSTALLED='yes'
  return 0
}

agsbx_tx_clear_signal_traps() {
  if [ "$_AGSBX_TX_TRAPS_INSTALLED" = 'yes' ]; then
    trap - INT TERM
    _AGSBX_TX_TRAPS_INSTALLED='no'
  fi
  return 0
}

agsbx_tx_signal_caught() {
  printf '%s\n' "$_AGSBX_TX_SIGNAL_CAUGHT"
  if [ "$_AGSBX_TX_SIGNAL_CAUGHT" -ne 0 ]; then
    return 0
  fi
  return 1
}

# Hard preservation guard (#22): rep rollback must NEVER delete or overwrite acme/, caddy/, logs/, app/, sys-tuning/
agsbx_tx_is_rollback_preserved_path() {
  local abs_path="${1:-}"
  local root="${AGSBX_ROOT:-/root/agsbx}"
  local rel

  agsbx_fs_is_safe_abs_path "$abs_path" || return 1
  case "$abs_path" in
    "${root}/"*) rel="${abs_path#"$root"/}" ;;
    *) return 1 ;;
  esac

  case "$rel" in
    app|app/*|logs|logs/*|certs/acme|certs/acme/*|certs/caddy|certs/caddy/*|state/sys-tuning|state/sys-tuning/*)
      return 0
      ;;
  esac
  return 1
}

_agsbx_tx_write_manifest() {
  local manifest_file="${1:-}"
  local tx_id="${2:-}"
  local op="${3:-}"
  local stage="${4:-}"
  local created_at="${5:-}"
  local prev_id="${6:-}"
  local prev_existed="${7:-no}"
  local cutover_started="${8:-no}"
  local rb_inc="${9:-0}"
  local pend_reason="${10:-}"
  local now_utc=''

  _agsbx_tx_now_utc_into now_utc
  agsbx_kv_clear TX_MAN_OUT || return 1
  agsbx_kv_set TX_MAN_OUT 'created_at' "$created_at" || return 1
  agsbx_kv_set TX_MAN_OUT 'cutover_started' "$cutover_started" || return 1
  agsbx_kv_set TX_MAN_OUT 'implementation' "${AGSBX_IMPLEMENTATION:-dev2-shell}" || return 1
  agsbx_kv_set TX_MAN_OUT 'operation' "$op" || return 1
  agsbx_kv_set TX_MAN_OUT 'pending_finalize_reason' "$pend_reason" || return 1
  agsbx_kv_set TX_MAN_OUT 'prev_committed_tx_id' "$prev_id" || return 1
  agsbx_kv_set TX_MAN_OUT 'prev_install_json_existed' "$prev_existed" || return 1
  agsbx_kv_set TX_MAN_OUT 'release_id' "${AGSBX_ACTIVE_RELEASE_ID:-source_tree}" || return 1
  agsbx_kv_set TX_MAN_OUT 'rollback_incomplete_count' "$rb_inc" || return 1
  agsbx_kv_set TX_MAN_OUT 'stage' "$stage" || return 1
  agsbx_kv_set TX_MAN_OUT 'tx_id' "$tx_id" || return 1
  agsbx_kv_set TX_MAN_OUT 'updated_at' "$now_utc" || return 1
  agsbx_kv_write "$manifest_file" TX_MAN_OUT 'tx_manifest' 1 0600
}

# Append one encoded WAL line: <seq>\t<phase>\t<step_id>\t<op_type>\t<target_b64>\t<meta_b64>
agsbx_tx_wal_append() {
  local phase="${1:-}"
  local step_id="${2:-}"
  local op_type="${3:-}"
  local target="${4:-}"
  local meta="${5:-}"
  local journal="${6:-${AGSBX_TX_JOURNAL:-}}"
  local t_b64 m_b64

  case "$phase" in
    INTENT|DONE|FAIL|COMP_INTENT|COMP_DONE|COMP_FAIL|FINALIZE_INTENT|FINALIZE_DONE|FINALIZE_FAIL) ;;
    *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac
  agsbx_tx_valid_step_id "$step_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  case "$op_type" in
    file_replace|file_remove|svc_unit|svc_state|cron_merge|finalize|custom_hook) ;;
    *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac
  [ -n "$journal" ] && [ -f "$journal" ] && [ ! -L "$journal" ] || return 1

  [ -n "$meta" ] || meta='-'
  if [ -n "$_AGSBX_TX_B64_T_OUT" ] && [ "$target" = "$_AGSBX_TX_B64_T_IN" ]; then
    t_b64="$_AGSBX_TX_B64_T_OUT"
  else
    _agsbx_enc_b64_str_into "$target" t_b64 || return 1
    _AGSBX_TX_B64_T_IN="$target"
    _AGSBX_TX_B64_T_OUT="$t_b64"
  fi
  if [ -n "$_AGSBX_TX_B64_M_OUT" ] && [ "$meta" = "$_AGSBX_TX_B64_M_IN" ]; then
    m_b64="$_AGSBX_TX_B64_M_OUT"
  else
    _agsbx_enc_b64_str_into "$meta" m_b64 || return 1
    _AGSBX_TX_B64_M_IN="$meta"
    _AGSBX_TX_B64_M_OUT="$m_b64"
  fi
  _AGSBX_TX_SEQ=$(( _AGSBX_TX_SEQ + 1 ))
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$_AGSBX_TX_SEQ" "$phase" "$step_id" "$op_type" "$t_b64" "$m_b64" >> "$journal"
}

# Safely remove ONLY a validated run/tx/<tx_id> directory tree (never rm -rf outside run/tx/)
_agsbx_tx_cleanup_dir() {
  local tx_dir="${1:-}"
  local tx_root="${AGSBX_DIR_TX:-}"
  local base
  [ -n "$tx_dir" ] && [ -n "$tx_root" ] || return 1
  agsbx_fs_is_strict_subpath "$tx_root" "$tx_dir" || return 1
  base="${tx_dir#"$tx_root"/}"
  case "$base" in
    */*) return 1 ;;
  esac
  agsbx_tx_valid_id "$base" || return 1
  [ -d "$tx_dir" ] && [ ! -L "$tx_dir" ] || return 1
  rm -rf -- "$tx_dir"
}

# --- 4. Stage 0-3: Begin Transaction, Advance Stages & Snapshot Pre-State ---

_agsbx_tx_stage_rank() {
  case "${1:-}" in
    STAGE_0_INIT)      printf '0\n'; return 0 ;;
    STAGE_1_PREFLIGHT) printf '1\n'; return 0 ;;
    STAGE_2_PREPARE)   printf '2\n'; return 0 ;;
    STAGE_3_SNAPSHOT)  printf '3\n'; return 0 ;;
    STAGE_4_CUTOVER)   printf '4\n'; return 0 ;;
    STAGE_5_VERIFY)    printf '5\n'; return 0 ;;
    STAGE_6_COMMITTED) printf '6\n'; return 0 ;;
    STAGE_6_FINALIZED) printf '7\n'; return 0 ;;
    *)                 return 1 ;;
  esac
}

# Stage 0: Verify exclusive lock, reject any leftover run/tx/*, initialize isolated tx workspace
agsbx_tx_begin() {
  local op="${1:-}"
  local explicit_id="${2:-}"
  local tx_id leftovers='' inst_rc=0 now_utc

  if ! agsbx_lock_is_held exclusive; then
    agsbx_log_err "cannot begin transaction without exclusive operation lock"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if ! agsbx_tx_valid_op "$op"; then
    agsbx_log_err "invalid transaction operation: ${op}"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  if [ -n "$AGSBX_TX_ID" ]; then
    agsbx_log_err "transaction already active in this process: ${AGSBX_TX_ID}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Stage 0: refuse starting any new mutation while unresolved transactions exist
  if [ -e "${AGSBX_FILE_SUB_PENDING:-}" ] || [ -L "${AGSBX_FILE_SUB_PENDING:-}" ]; then
    agsbx_log_err "subscription transition pending; run 'agsbx tx recover' first"
    return 3
  fi
  if ! leftovers=$(agsbx_tx_scan_leftovers); then
    agsbx_log_err "unresolved leftover transaction(s) detected under ${AGSBX_DIR_TX}; run 'agsbx tx recover' first"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  [ -z "$leftovers" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  # Read prior committed state (fail closed if existing meta/install.json is corrupted)
  agsbx_install_json_read TX_PREV_INST >/dev/null || inst_rc=$?
  if [ "$inst_rc" -eq 2 ]; then
    agsbx_log_err "corrupted ${AGSBX_FILE_INSTALL_JSON}; refusing to begin transaction"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ -n "$explicit_id" ]; then
    agsbx_tx_valid_id "$explicit_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
    tx_id="$explicit_id"
  else
    tx_id=$(agsbx_tx_generate_id "$op") || return 1
  fi

  # Ensure core runtime dirs exist safely under $AGSBX_ROOT
  agsbx_fs_ensure_dir "${AGSBX_ROOT:?}" 0700 "${AGSBX_ROOT}" || return 1
  agsbx_fs_ensure_dir "${AGSBX_DIR_META:?}" 0700 "${AGSBX_ROOT}" || return 1
  agsbx_fs_ensure_dir "${AGSBX_DIR_RUN:?}" 0700 "${AGSBX_ROOT}" || return 1
  agsbx_fs_ensure_dir "${AGSBX_DIR_TX:?}" 0700 "${AGSBX_ROOT}" || return 1

  local tx_dir="${AGSBX_DIR_TX}/${tx_id}"
  if [ -e "$tx_dir" ] || [ -L "$tx_dir" ]; then
    agsbx_log_err "transaction directory collision: ${tx_dir}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_fs_ensure_dir "$tx_dir" 0700 "${AGSBX_ROOT}" || return 1
  agsbx_fs_ensure_dir "${tx_dir}/staging" 0700 "${AGSBX_ROOT}" || return 1
  agsbx_fs_ensure_dir "${tx_dir}/snapshot" 0700 "${AGSBX_ROOT}" || return 1
  agsbx_fs_ensure_dir "${tx_dir}/snapshot/files" 0700 "${AGSBX_ROOT}" || return 1
  agsbx_fs_ensure_dir "${tx_dir}/snapshot/svc" 0700 "${AGSBX_ROOT}" || return 1
  agsbx_fs_ensure_dir "${tx_dir}/snapshot/cron" 0700 "${AGSBX_ROOT}" || return 1
  agsbx_fs_ensure_dir "${tx_dir}/snapshot/custom" 0700 "${AGSBX_ROOT}" || return 1

  : > "${tx_dir}/journal.log" && chmod 0600 -- "${tx_dir}/journal.log" || {
    _agsbx_tx_cleanup_dir "$tx_dir"
    return 1
  }

  _agsbx_tx_reset_globals
  AGSBX_TX_ID="$tx_id"
  AGSBX_TX_DIR="$tx_dir"
  AGSBX_TX_STAGE='STAGE_0_INIT'
  AGSBX_TX_OPERATION="$op"
  AGSBX_TX_STAGING_DIR="${tx_dir}/staging"
  AGSBX_TX_SNAPSHOT_DIR="${tx_dir}/snapshot"
  AGSBX_TX_MANIFEST="${tx_dir}/manifest.kv"
  AGSBX_TX_JOURNAL="${tx_dir}/journal.log"
  if [ "$inst_rc" -eq 0 ]; then
    AGSBX_TX_PREV_INSTALL_EXISTED='yes'
    _agsbx_kv_get_into TX_PREV_INST 'last_tx_id' AGSBX_TX_PREV_COMMITTED_ID || AGSBX_TX_PREV_COMMITTED_ID=''
    _agsbx_kv_get_into TX_PREV_INST 'created_at' AGSBX_TX_PREV_CREATED_AT || AGSBX_TX_PREV_CREATED_AT=''
  else
    AGSBX_TX_PREV_INSTALL_EXISTED='no'
    AGSBX_TX_PREV_COMMITTED_ID=''
    AGSBX_TX_PREV_CREATED_AT=''
  fi

  _agsbx_tx_now_utc_into now_utc
  _AGSBX_TX_CREATED_AT="$now_utc"
  if ! _agsbx_tx_write_manifest "$AGSBX_TX_MANIFEST" "$AGSBX_TX_ID" "$AGSBX_TX_OPERATION" \
    "$AGSBX_TX_STAGE" "$_AGSBX_TX_CREATED_AT" "$AGSBX_TX_PREV_COMMITTED_ID" \
    "$AGSBX_TX_PREV_INSTALL_EXISTED" 'no' '0' ''; then
    _agsbx_tx_cleanup_dir "$tx_dir"
    _agsbx_tx_reset_globals
    return 1
  fi

  agsbx_lock_record_operation "$op" "$tx_id" || true
  agsbx_tx_install_signal_traps
  return 0
}

# Strictly monotonic stage progression (cannot enter STAGE_4_CUTOVER without STAGE_3_SNAPSHOT)
agsbx_tx_advance_stage() {
  local next_stage="${1:-}"
  local cur_rank next_rank

  [ -n "$AGSBX_TX_ID" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  cur_rank=$(_agsbx_tx_stage_rank "$AGSBX_TX_STAGE") || return 1
  next_rank=$(_agsbx_tx_stage_rank "$next_stage") || return "${AGSBX_EXIT_INPUT_ERR:-2}"

  if [ "$next_rank" -le "$cur_rank" ]; then
    agsbx_log_err "non-monotonic transaction stage transition: ${AGSBX_TX_STAGE} -> ${next_stage}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ "$next_stage" = 'STAGE_4_CUTOVER' ] && [ "$AGSBX_TX_STAGE" != 'STAGE_3_SNAPSHOT' ]; then
    agsbx_log_err "refusing cutover without completed STAGE_3_SNAPSHOT (current: ${AGSBX_TX_STAGE})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ "$next_stage" = 'STAGE_3_SNAPSHOT' ] && [ "$AGSBX_TX_PREV_INSTALL_EXISTED" = 'yes' ]; then
    if ! cp -p -- "${AGSBX_FILE_INSTALL_JSON}" "${AGSBX_TX_SNAPSHOT_DIR}/install.json.orig" \
      || ! chmod 0600 -- "${AGSBX_TX_SNAPSHOT_DIR}/install.json.orig"; then
      agsbx_log_err "failed snapshotting existing meta/install.json; refusing cutover"
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
    fi
  fi
  if [ "$next_stage" = 'STAGE_4_CUTOVER' ]; then
    AGSBX_TX_CUTOVER_STARTED='yes'
  fi

  AGSBX_TX_STAGE="$next_stage"
  _agsbx_tx_write_manifest "$AGSBX_TX_MANIFEST" "$AGSBX_TX_ID" "$AGSBX_TX_OPERATION" \
    "$AGSBX_TX_STAGE" "${_AGSBX_TX_CREATED_AT:-1970-01-01T00:00:00Z}" \
    "$AGSBX_TX_PREV_COMMITTED_ID" "$AGSBX_TX_PREV_INSTALL_EXISTED" \
    "$AGSBX_TX_CUTOVER_STARTED" '0' ''
}

# Stage 3: Snapshot a single target file before modifying/removing it (enforces #22 preservation on rep)
agsbx_tx_snapshot_file() {
  local step_id="${1:-}"
  local target="${2:-}"
  local meta_file orig_file existed='no' mode='' sha='' st

  [ "$AGSBX_TX_STAGE" = 'STAGE_3_SNAPSHOT' ] || {
    agsbx_log_err "agsbx_tx_snapshot_file requires STAGE_3_SNAPSHOT (current: ${AGSBX_TX_STAGE})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  agsbx_tx_valid_step_id "$step_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  agsbx_fs_is_safe_abs_path "$target" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  case "$target" in */) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;; esac
  if [ -L "$target" ] || [ -d "$target" ]; then
    agsbx_log_err "refusing unsafe file target for snapshot: ${target}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ "$AGSBX_TX_OPERATION" = 'rep' ] && agsbx_tx_is_rollback_preserved_path "$target"; then
    agsbx_log_err "refusing to place #22 rollback-preserved path into rep snapshot: ${target}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  meta_file="${AGSBX_TX_SNAPSHOT_DIR}/files/${step_id}.meta.kv"
  orig_file="${AGSBX_TX_SNAPSHOT_DIR}/files/${step_id}.orig"
  if [ -e "$meta_file" ]; then
    agsbx_log_err "duplicate snapshot step_id: ${step_id}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ -f "$target" ]; then
    existed='yes'
    _agsbx_fs_stat_uid_mode_into "$target" st || return 1
    mode="${st##* }"
    _agsbx_fs_sha256_file_into "$target" sha || return 1
    if ! cp -- "$target" "$orig_file" || ! chmod 0600 -- "$orig_file"; then
      agsbx_log_err "failed copying file snapshot for ${target}"
      return 1
    fi
  fi

  agsbx_kv_clear TX_FSNAP || return 1
  agsbx_kv_set TX_FSNAP 'existed' "$existed" || return 1
  agsbx_kv_set TX_FSNAP 'mode' "$mode" || return 1
  agsbx_kv_set TX_FSNAP 'path' "$target" || return 1
  agsbx_kv_set TX_FSNAP 'sha256' "$sha" || return 1
  agsbx_kv_write "$meta_file" TX_FSNAP 'tx_file_snapshot' 1 0600
}

# Stage 3: Snapshot service state (+ managed unit file if non-package unit)
agsbx_tx_snapshot_service() {
  local step_id="${1:-}"
  local comp="${2:-}"
  local snap_file

  [ "$AGSBX_TX_STAGE" = 'STAGE_3_SNAPSHOT' ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_tx_valid_step_id "$step_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  snap_file="${AGSBX_TX_SNAPSHOT_DIR}/svc/${step_id}.kv"
  if [ -e "$snap_file" ]; then
    agsbx_log_err "duplicate service snapshot step_id: ${step_id}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  agsbx_svc_snapshot_state "$comp" "$snap_file"
}

# Stage 3: Snapshot Airgosbx-managed crontab lines only (#07)
agsbx_tx_snapshot_cron() {
  local step_id="${1:-}"
  local snap_file

  [ "$AGSBX_TX_STAGE" = 'STAGE_3_SNAPSHOT' ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_tx_valid_step_id "$step_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  snap_file="${AGSBX_TX_SNAPSHOT_DIR}/cron/${step_id}.managed"
  if [ -e "$snap_file" ]; then
    agsbx_log_err "duplicate cron snapshot step_id: ${step_id}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  agsbx_cron_snapshot "$snap_file"
}

# Stage 3: Snapshot allowlisted custom host-policy subsystem (R3-20, #06, P4 UFW/Mita)
agsbx_tx_snapshot_custom() {
  local step_id="${1:-}"
  local kind="${2:-}"
  shift 2 || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  local snap_dir

  [ "$AGSBX_TX_STAGE" = 'STAGE_3_SNAPSHOT' ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_tx_valid_step_id "$step_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  snap_dir="${AGSBX_TX_SNAPSHOT_DIR}/custom/${step_id}"
  if [ -e "$snap_dir" ]; then
    agsbx_log_err "duplicate custom snapshot step_id: ${step_id}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  case "$kind" in
    firewall_hop)
      agsbx_fw_snapshot_hop "$snap_dir"
      ;;
    ip_policy)
      agsbx_ip_policy_snapshot_tx "$snap_dir"
      ;;
    ufw_slot)
      agsbx_fw_snapshot_ufw_slot "$snap_dir" "${1:-}"
      ;;
    mita_dep)
      agsbx_core_mita_snapshot_dep "$snap_dir"
      ;;
    mita_pkg)
      agsbx_core_mita_snapshot_pkg "$snap_dir" "${1:-}"
      ;;
    sub_state)
      agsbx_sub_snapshot_tx "$snap_dir"
      ;;
    *)
      agsbx_log_err "unsupported custom snapshot kind: ${kind}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

# --- 5. Stage 4: Intent-Before-Act Cutover Operations ---

# Atomically install staged file to destination with pre-existing snapshot & INTENT/DONE WAL
agsbx_tx_apply_file() {
  local step_id="${1:-}"
  local staged_src="${2:-}"
  local dest="${3:-}"
  local mode="${4:-0600}"
  local meta_file snap_path new_sha

  [ "$AGSBX_TX_STAGE" = 'STAGE_4_CUTOVER' ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_tx_valid_step_id "$step_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  [ -f "$staged_src" ] && [ ! -L "$staged_src" ] && [ -r "$staged_src" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  meta_file="${AGSBX_TX_SNAPSHOT_DIR}/files/${step_id}.meta.kv"
  agsbx_kv_load "$meta_file" TX_APPLY_CHK 'tx_file_snapshot' 1 || {
    agsbx_log_err "refusing un-snapshotted file cutover for step_id=${step_id}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  _agsbx_kv_get_into TX_APPLY_CHK 'path' snap_path || return 3
  if [ "$snap_path" != "$dest" ]; then
    agsbx_log_err "snapshot path mismatch for step_id=${step_id}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  _agsbx_fs_sha256_file_into "$staged_src" new_sha || return 1
  agsbx_tx_wal_append 'INTENT' "$step_id" 'file_replace' "$dest" "mode=${mode} new_sha256=${new_sha}" || return 1

  if agsbx_fs_atomic_write_file "$dest" "$mode" < "$staged_src"; then
    agsbx_tx_wal_append 'DONE' "$step_id" 'file_replace' "$dest" "mode=${mode} new_sha256=${new_sha}" || return 1
    return 0
  fi

  agsbx_tx_wal_append 'FAIL' "$step_id" 'file_replace' "$dest" "mode=${mode} new_sha256=${new_sha}" || true
  return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
}

agsbx_tx_remove_file() {
  local step_id="${1:-}"
  local target="${2:-}"
  local meta_file snap_path

  [ "$AGSBX_TX_STAGE" = 'STAGE_4_CUTOVER' ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_tx_valid_step_id "$step_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if [ "$AGSBX_TX_OPERATION" = 'rep' ] && agsbx_tx_is_rollback_preserved_path "$target"; then
    agsbx_log_err "refusing to remove #22 preserved path during rep: ${target}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  meta_file="${AGSBX_TX_SNAPSHOT_DIR}/files/${step_id}.meta.kv"
  agsbx_kv_load "$meta_file" TX_RM_CHK 'tx_file_snapshot' 1 || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  _agsbx_kv_get_into TX_RM_CHK 'path' snap_path || return 3
  [ "$snap_path" = "$target" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  agsbx_tx_wal_append 'INTENT' "$step_id" 'file_remove' "$target" 'op=remove' || return 1
  if agsbx_fs_safe_remove_file "$target"; then
    agsbx_tx_wal_append 'DONE' "$step_id" 'file_remove' "$target" 'op=remove' || return 1
    return 0
  fi
  agsbx_tx_wal_append 'FAIL' "$step_id" 'file_remove' "$target" 'op=remove' || true
  return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
}

agsbx_tx_apply_service_unit() {
  local step_id="${1:-}"
  local comp="${2:-}"
  local description="${3:-}"
  local exec_start="${4:-}"
  local extra_unit="${5:-}"
  local extra_svc="${6:-}"
  local unit_path meta_file snap_path rendered tmp_render new_sha svc_rc=0

  [ "$AGSBX_TX_STAGE" = 'STAGE_4_CUTOVER' ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_tx_valid_step_id "$step_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  unit_path=$(agsbx_svc_unit_path "$comp") || return $?

  meta_file="${AGSBX_TX_SNAPSHOT_DIR}/files/${step_id}.meta.kv"
  agsbx_kv_load "$meta_file" TX_UNIT_CHK 'tx_file_snapshot' 1 || {
    agsbx_log_err "refusing un-snapshotted service unit cutover for step_id=${step_id}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  _agsbx_kv_get_into TX_UNIT_CHK 'path' snap_path || return 3
  [ "$snap_path" = "$unit_path" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  rendered=$(agsbx_svc_render_unit "$comp" "$description" "$exec_start" "$extra_unit" "$extra_svc") || return $?
  _agsbx_fs_probe_sha256_tool || return 1
  if [ "$_AGSBX_SHA256_TOOL" = 'sha256sum' ]; then
    tmp_render=$(printf '%s\n' "$rendered" | sha256sum 2>/dev/null) || return 1
  else
    tmp_render=$(printf '%s\n' "$rendered" | shasum -a 256 2>/dev/null) || return 1
  fi
  _agsbx_to_lower_into "${tmp_render%%[[:space:]]*}" new_sha
  [ "${#new_sha}" -eq 64 ] || return 1

  agsbx_tx_wal_append 'INTENT' "$step_id" 'svc_unit' "$unit_path" "comp=${comp} new_sha256=${new_sha}" || return 1
  agsbx_svc_install_unit "$comp" "$description" "$exec_start" "$extra_unit" "$extra_svc" || svc_rc=$?
  if [ "$svc_rc" -eq 0 ]; then
    agsbx_tx_wal_append 'DONE' "$step_id" 'svc_unit' "$unit_path" "comp=${comp} new_sha256=${new_sha}" || return 1
    return 0
  fi
  agsbx_tx_wal_append 'FAIL' "$step_id" 'svc_unit' "$unit_path" "comp=${comp} rc=${svc_rc}" || true
  return "$svc_rc"
}

agsbx_tx_apply_service_action() {
  local step_id="${1:-}"
  local comp="${2:-}"
  local action="${3:-}"
  local snap_file rc=0

  [ "$AGSBX_TX_STAGE" = 'STAGE_4_CUTOVER' ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_tx_valid_step_id "$step_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  case "$action" in
    start|stop|restart|reload|enable|disable) ;;
    *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac

  snap_file="${AGSBX_TX_SNAPSHOT_DIR}/svc/${step_id}.kv"
  [ -f "$snap_file" ] && [ ! -L "$snap_file" ] || {
    agsbx_log_err "refusing un-snapshotted service action for step_id=${step_id}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  agsbx_tx_wal_append 'INTENT' "$step_id" 'svc_state' "$comp" "action=${action}" || return 1
  case "$action" in
    start)   agsbx_svc_start "$comp"   || rc=$? ;;
    stop)    agsbx_svc_stop "$comp"    || rc=$? ;;
    restart) agsbx_svc_restart "$comp" || rc=$? ;;
    reload)  agsbx_svc_reload "$comp"  || rc=$? ;;
    enable)  agsbx_svc_enable "$comp"  || rc=$? ;;
    disable) agsbx_svc_disable "$comp" || rc=$? ;;
  esac
  if [ "$rc" -eq 0 ]; then
    agsbx_tx_wal_append 'DONE' "$step_id" 'svc_state' "$comp" "action=${action}" || return 1
    return 0
  fi
  agsbx_tx_wal_append 'FAIL' "$step_id" 'svc_state' "$comp" "action=${action} rc=${rc}" || true
  return "$rc"
}

agsbx_tx_apply_cron_upsert() {
  local step_id="${1:-}"
  local task_id="${2:-}"
  local schedule="${3:-}"
  local cmd="${4:-}"
  local snap_file rc=0

  [ "$AGSBX_TX_STAGE" = 'STAGE_4_CUTOVER' ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_tx_valid_step_id "$step_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  snap_file="${AGSBX_TX_SNAPSHOT_DIR}/cron/${step_id}.managed"
  [ -f "$snap_file" ] && [ ! -L "$snap_file" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  agsbx_tx_wal_append 'INTENT' "$step_id" 'cron_merge' "$task_id" 'action=upsert' || return 1
  agsbx_cron_upsert "$task_id" "$schedule" "$cmd" || rc=$?
  if [ "$rc" -eq 0 ]; then
    agsbx_tx_wal_append 'DONE' "$step_id" 'cron_merge' "$task_id" 'action=upsert' || return 1
    return 0
  fi
  agsbx_tx_wal_append 'FAIL' "$step_id" 'cron_merge' "$task_id" "action=upsert rc=${rc}" || true
  return "$rc"
}

agsbx_tx_apply_cron_remove() {
  local step_id="${1:-}"
  local target="${2:-}"
  local snap_file rc=0

  [ "$AGSBX_TX_STAGE" = 'STAGE_4_CUTOVER' ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_tx_valid_step_id "$step_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  snap_file="${AGSBX_TX_SNAPSHOT_DIR}/cron/${step_id}.managed"
  [ -f "$snap_file" ] && [ ! -L "$snap_file" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  agsbx_tx_wal_append 'INTENT' "$step_id" 'cron_merge' "$target" 'action=remove' || return 1
  agsbx_cron_remove "$target" || rc=$?
  if [ "$rc" -eq 0 ]; then
    agsbx_tx_wal_append 'DONE' "$step_id" 'cron_merge' "$target" 'action=remove' || return 1
    return 0
  fi
  agsbx_tx_wal_append 'FAIL' "$step_id" 'cron_merge' "$target" "action=remove rc=${rc}" || true
  return "$rc"
}

# Stage 4: Apply allowlisted custom host-policy hook with pre-existing snapshot & INTENT/DONE WAL
agsbx_tx_apply_custom() {
  local step_id="${1:-}"
  local kind="${2:-}"
  shift 2 || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  local snap_dir rc=0

  [ "$AGSBX_TX_STAGE" = 'STAGE_4_CUTOVER' ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_tx_valid_step_id "$step_id" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  snap_dir="${AGSBX_TX_SNAPSHOT_DIR}/custom/${step_id}"
  [ -d "$snap_dir" ] && [ ! -L "$snap_dir" ] || {
    agsbx_log_err "refusing un-snapshotted custom cutover for step_id=${step_id}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  case "$kind" in
    firewall_hop)
      agsbx_tx_wal_append 'INTENT' "$step_id" 'custom_hook' 'firewall_hop' 'action=apply' || return 1
      agsbx_fw_apply_hops "${1:-}" "${2:-no}" "$snap_dir" || rc=$?
      ;;
    ip_policy)
      agsbx_tx_wal_append 'INTENT' "$step_id" 'custom_hook' 'ip_policy' "mode=${1:-}" || return 1
      agsbx_ip_policy_apply "${1:-}" || rc=$?
      ;;
    ufw_slot)
      agsbx_tx_wal_append 'INTENT' "$step_id" 'custom_hook' 'ufw_slot' "slot=${1:-}" || return 1
      agsbx_fw_ufw_apply_slot "${1:-}" "${2:-}" "${3:-Airgosbx-Managed}" || rc=$?
      ;;
    mita_dep)
      agsbx_tx_wal_append 'INTENT' "$step_id" 'custom_hook' 'mita_dep' "mode=${1:-off}" || return 1
      agsbx_core_mita_apply_dep "${1:-off}" || rc=$?
      ;;
    mita_pkg)
      agsbx_tx_wal_append 'INTENT' "$step_id" 'custom_hook' 'mita_pkg' "op=${1:-install}" || return 1
      agsbx_core_mita_apply_pkg "${1:-}" "${2:-}" "${3:-}" "${4:-}" || rc=$?
      ;;
    sub_state)
      agsbx_tx_wal_append 'INTENT' "$step_id" 'custom_hook' 'sub_state' "action=${1:-publish}" || return 1
      agsbx_sub_apply_cutover_tx "${1:-publish}" "${2:-}" || rc=$?
      ;;
    *)
      agsbx_log_err "unsupported custom cutover kind: ${kind}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  if [ "$rc" -eq 0 ]; then
    agsbx_tx_wal_append 'DONE' "$step_id" 'custom_hook' "$kind" 'ok' || return 1
    return 0
  fi
  agsbx_tx_wal_append 'FAIL' "$step_id" 'custom_hook' "$kind" "rc=${rc}" || true
  return "$rc"
}

# --- 6. Stage 6: Sole Commit Point, Post-Commit Finalization & Re-Entrant Rollback ---

# Parse key=val token from space-separated metadata string
_agsbx_tx_meta_get() {
  local meta="${1:-}"
  local key="${2:-}"
  local IFS=$' \t\n'
  local tok
  for tok in $meta; do
    case "$tok" in
      "${key}="*)
        printf '%s\n' "${tok#*=}"
        return 0
        ;;
    esac
  done
  return 1
}

# Compensate one file_replace / file_remove / svc_unit WAL step with live-state inspection on ambiguous crash
_agsbx_tx_compensate_file_step() {
  local tx_dir="${1:-}"
  local step_id="${2:-}"
  local op_type="${3:-}"
  local had_done="${4:-no}"
  local target="${5:-}"
  local meta="${6:-}"
  local meta_file orig_file snap_path existed orig_mode orig_sha new_sha cur_sha

  meta_file="${tx_dir}/snapshot/files/${step_id}.meta.kv"
  orig_file="${tx_dir}/snapshot/files/${step_id}.orig"
  agsbx_kv_load "$meta_file" TX_COMP_F 'tx_file_snapshot' 1 || {
    agsbx_log_err "rollback: missing file snapshot metadata for step ${step_id}"
    return 1
  }
  _agsbx_kv_get_into TX_COMP_F 'path' snap_path || return 1
  _agsbx_kv_get_into TX_COMP_F 'existed' existed || return 1
  _agsbx_kv_get_into TX_COMP_F 'mode' orig_mode || orig_mode='0600'
  _agsbx_kv_get_into TX_COMP_F 'sha256' orig_sha || orig_sha=''
  [ -n "$orig_mode" ] || orig_mode='0600'

  if [ "$snap_path" != "$target" ]; then
    agsbx_log_err "rollback: WAL target disagrees with snapshot path for step ${step_id}"
    return 1
  fi
  if [ -L "$target" ] || [ -d "$target" ]; then
    agsbx_log_err "rollback: refusing to touch symlink or directory at ${target} (step ${step_id})"
    return 1
  fi

  # When INTENT had no DONE (SIGKILL in-flight), inspect live file state first (§6.1)
  if [ "$had_done" != 'yes' ]; then
    new_sha=$(_agsbx_tx_meta_get "$meta" 'new_sha256' 2>/dev/null) || new_sha=''
    if [ "$op_type" = 'file_replace' ] || [ "$op_type" = 'svc_unit' ]; then
      if [ ! -e "$target" ]; then
        if [ "$existed" = 'no' ]; then
          return 0
        fi
        agsbx_log_err "rollback: in-flight step ${step_id} left existing target unexpectedly absent (${target})"
        return 1
      fi
      cur_sha=$(agsbx_fs_sha256_file "$target") || return 1
      if [ "$existed" = 'yes' ] && [ "$cur_sha" = "$orig_sha" ]; then
        # Mutation never landed; original file already intact
        return 0
      fi
      if [ -n "$new_sha" ] && [ "$cur_sha" != "$new_sha" ]; then
        # Ambiguous live content (neither original nor expected new sha) -> stop & preserve evidence!
        agsbx_log_err "rollback: ambiguous live file state at ${target} for in-flight step ${step_id}; preserving evidence"
        return 1
      fi
    elif [ "$op_type" = 'file_remove' ]; then
      if [ -f "$target" ]; then
        cur_sha=$(agsbx_fs_sha256_file "$target") || return 1
        if [ "$existed" = 'yes' ] && [ "$cur_sha" = "$orig_sha" ]; then
          return 0
        fi
        agsbx_log_err "rollback: ambiguous live file at ${target} for in-flight remove step ${step_id}"
        return 1
      fi
    fi
  fi

  if [ "$existed" = 'yes' ]; then
    if [ ! -f "$orig_file" ] || [ -L "$orig_file" ]; then
      agsbx_log_err "rollback: missing original snapshot payload for step ${step_id}"
      return 1
    fi
    agsbx_fs_atomic_write_file "$target" "$orig_mode" < "$orig_file" || return 1
  else
    agsbx_fs_safe_remove_file "$target" || return 1
  fi

  if [ "$op_type" = 'svc_unit' ]; then
    _AGSBX_SVC_DAEMON_RELOAD_NEEDED=1
  fi
  return 0
}

# Phase R1/R3 helper for svc_state rollback:
#   phase=quiesce : stops newly started services & disables if previously inactive (completes non-active);
#                   for previously-active services, stops broken new instance before file/unit restore (defers restart to R3).
#   phase=restart : restores enabled/disabled & restarts previously-active services AFTER files/units/daemon-reload are restored.
_agsbx_tx_compensate_svc_step() {
  local tx_dir="${1:-}"
  local step_id="${2:-}"
  local comp="${3:-}"
  local phase="${4:-restart}"
  local snap_file prev_active prev_enabled cur_st='' cur_rc=0

  snap_file="${tx_dir}/snapshot/svc/${step_id}.kv"
  agsbx_kv_load "$snap_file" TX_COMP_SVC 'svc_snapshot' 1 || {
    agsbx_log_err "rollback: missing service snapshot for step ${step_id}"
    return 1
  }
  _agsbx_kv_get_into TX_COMP_SVC 'active_state' prev_active || prev_active='unknown'
  _agsbx_kv_get_into TX_COMP_SVC 'enabled_state' prev_enabled || prev_enabled='unknown'

  if [ "$phase" = 'quiesce' ]; then
    case "$prev_active" in
      active)
        # Quiesce running broken instance before R2 restores old binary/config/unit; R3 performs restart
        cur_st=$(agsbx_svc_status "$comp") || cur_rc=$?
        if [ "$cur_rc" -eq 0 ] && [ "$cur_st" = 'active' ]; then
          agsbx_svc_stop "$comp" || true
        fi
        return 10
        ;;
      inactive|failed|not-found)
        cur_st=$(agsbx_svc_status "$comp") || cur_rc=$?
        if [ "$cur_rc" -eq 0 ] && [ "$cur_st" = 'active' ]; then
          agsbx_svc_stop "$comp" || return 1
        fi
        if [ "$prev_enabled" = 'disabled' ] || [ "$prev_enabled" = 'not-found' ]; then
          agsbx_svc_disable "$comp" || return 1
        elif [ "$comp" = sub_httpd ] && [ "$prev_enabled" = enabled ]; then
          # Restore autostart only after the prior subscription has been verified.
          return 10
        fi
        return 0
        ;;
      *)
        agsbx_log_err "rollback: unknown prior service state for ${comp} (step ${step_id})"
        return 1
        ;;
    esac
  fi

  # phase=restart: run AFTER R2 restored old files/units and daemon-reload succeeded
  if [ "$comp" = 'sub_httpd' ] && declare -F agsbx_sub_verify_live_consistent >/dev/null 2>&1; then
    if ! agsbx_sub_verify_live_consistent "${AGSBX_DIR_SUB:-}" "${AGSBX_DIR_SECRETS:-}" "${AGSBX_WEBSBX_DIR:-}" 'yes'; then
      agsbx_log_err "rollback: refusing to restart sub_httpd because subscription consistency is unprovable (keeping closed)"
      return 1
    fi
  fi
  case "$prev_enabled" in
    enabled)
      agsbx_svc_enable "$comp" || return 1
      ;;
    disabled)
      agsbx_svc_disable "$comp" || return 1
      ;;
  esac
  [ "$prev_active" = active ] || return 0
  if [ "$comp" = 'cloudflared' ] && [ -f "${AGSBX_FILE_STATE_ARGO:-}" ] && [ ! -L "${AGSBX_FILE_STATE_ARGO:-}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_STATE_ARGO}" TX_RB_ARGO 'argo_state' 1 2>/dev/null \
      && [ "$(agsbx_kv_get TX_RB_ARGO 'mode' 2>/dev/null)" = 'temporary' ] \
      && [ -n "${AGSBX_DIR_LOGS:-}" ] && [ ! -L "${AGSBX_DIR_LOGS}/cloudflared.log" ]; then
      : > "${AGSBX_DIR_LOGS}/cloudflared.log"
    fi
  fi
  agsbx_svc_restart "$comp" || return 1
  return 0
}

# Re-entrant 3-phase rollback executor for a single uncommitted transaction directory:
#   R1: quiesce services (stop/complete non-active services; quiesce previously-active before file restore)
#   R2: reverse-order restore of files, units, and managed cron + single conditional daemon-reload (#08)
#   R3: restart previously-active services against 100% restored binaries/configs/units
# Isolates failures per independent step (R3-02/R3-03) and preserves run/tx/<txid>/ if any step fails.
# Returns: 0=100% rolled back, 5=incomplete rollback (evidence preserved)
_agsbx_tx_rollback_dir() {
  local tx_id="${1:-}"
  local tx_dir="${2:-}"
  local manifest="${tx_dir}/manifest.kv"
  local journal="${tx_dir}/journal.log"
  local max_seq=0 kind f1 f2 f3 f4 f5 sid otype tb64 mb64
  local reverse_steps='' target meta had_done fail_count=0 step_rc
  local op created_at prev_id prev_existed
  local r3_restart_steps=''

  agsbx_kv_load "$manifest" TX_RB_MAN 'tx_manifest' 1 || return "${AGSBX_EXIT_TX_ROLLBACK_PARTIAL:-5}"
  _agsbx_kv_get_into TX_RB_MAN 'operation' op || op='custom'
  _agsbx_kv_get_into TX_RB_MAN 'created_at' created_at || created_at='1970-01-01T00:00:00Z'
  _agsbx_kv_get_into TX_RB_MAN 'prev_committed_tx_id' prev_id || prev_id=''
  _agsbx_kv_get_into TX_RB_MAN 'prev_install_json_existed' prev_existed || prev_existed='no'

  if [ ! -f "$journal" ] || [ -L "$journal" ]; then
    agsbx_log_err "rollback: missing or unsafe WAL journal for ${tx_id}"
    return "${AGSBX_EXIT_TX_ROLLBACK_PARTIAL:-5}"
  fi

  # Parse WAL once with portable AWK: produce reverse-ordered uncompensated INTENT steps + max seq
  reverse_steps=$(LC_ALL=C awk -F'\t' '
    BEGIN { max_seq = 0; n_int = 0 }
    NF == 0 { next }
    NF != 6 { print "WAL_CORRUPT"; exit 1 }
    {
      seq = $1 + 0
      if (seq > max_seq) max_seq = seq
      ph = $2
      sid = $3
      if (ph == "INTENT") {
        n_int++
        int_sid[n_int] = sid
        int_otype[n_int] = $4
        int_tb64[n_int] = $5
        int_mb64[n_int] = $6
      } else if (ph == "DONE") {
        done_map[sid] = 1
      } else if (ph == "COMP_DONE") {
        comp_done[sid] = 1
      }
    }
    END {
      print "MAXSEQ\t" max_seq
      for (i = n_int; i >= 1; i--) {
        sid = int_sid[i]
        if (sid in comp_done) continue
        if (sid in emitted) continue
        emitted[sid] = 1
        hd = (sid in done_map) ? "yes" : "no"
        print "STEP\t" sid "\t" int_otype[i] "\t" hd "\t" int_tb64[i] "\t" int_mb64[i]
      }
    }
  ' "$journal") || {
    agsbx_log_err "rollback: corrupted WAL journal in ${tx_dir}; preserving evidence"
    return "${AGSBX_EXIT_TX_ROLLBACK_PARTIAL:-5}"
  }

  # Phase R1: Quiesce services before restoring files/units
  while IFS=$'\t' read -r kind f1 f2 f3 f4 f5; do
    [ -n "$kind" ] || continue
    if [ "$kind" = 'MAXSEQ' ]; then
      max_seq="$f1"
      _AGSBX_TX_SEQ="$max_seq"
      continue
    fi
    [ "$kind" = 'STEP' ] && [ "$f2" = 'svc_state' ] || continue
    sid="$f1"
    had_done="$f3"
    tb64="$f4"
    if ! _agsbx_dec_b64_str_into "$tb64" target; then
      fail_count=$(( fail_count + 1 ))
      agsbx_log_err "rollback: corrupt base64 service target for step ${sid}"
      continue
    fi
    agsbx_tx_wal_append 'COMP_INTENT' "$sid" 'svc_state' "$target" "phase=quiesce had_done=${had_done}" "$journal" || true
    step_rc=0
    _agsbx_tx_compensate_svc_step "$tx_dir" "$sid" "$target" 'quiesce' || step_rc=$?
    if [ "$step_rc" -eq 0 ]; then
      agsbx_tx_wal_append 'COMP_DONE' "$sid" 'svc_state' "$target" 'ok_stopped' "$journal" || true
    elif [ "$step_rc" -eq 10 ]; then
      # Previously active service: defer restart to Phase R3 after R2 restores files/units
      r3_restart_steps="${r3_restart_steps}${sid}	${tb64}
"
    else
      fail_count=$(( fail_count + 1 ))
      agsbx_tx_wal_append 'COMP_FAIL' "$sid" 'svc_state' "$target" "phase=quiesce rc=${step_rc}" "$journal" || true
      agsbx_log_err "rollback: step ${sid} (svc_state quiesce) failed (rc=${step_rc}); continuing independent steps"
    fi
  done <<EOF_RB_R1
$reverse_steps
EOF_RB_R1

  # Phase R2: Restore files, units, and managed cron in reverse WAL order
  while IFS=$'\t' read -r kind f1 f2 f3 f4 f5; do
    [ "$kind" = 'STEP' ] || continue
    [ "$f2" != 'svc_state' ] || continue
    sid="$f1"
    otype="$f2"
    had_done="$f3"
    tb64="$f4"
    mb64="$f5"

    if ! _agsbx_dec_b64_str_into "$tb64" target; then
      fail_count=$(( fail_count + 1 ))
      agsbx_log_err "rollback: corrupt base64 target for step ${sid}"
      continue
    fi
    _agsbx_dec_b64_str_into "$mb64" meta || meta=''

    agsbx_tx_wal_append 'COMP_INTENT' "$sid" "$otype" "$target" "had_done=${had_done}" "$journal" || true
    step_rc=0
    case "$otype" in
      file_replace|file_remove|svc_unit)
        _agsbx_tx_compensate_file_step "$tx_dir" "$sid" "$otype" "$had_done" "$target" "$meta" || step_rc=$?
        ;;
      cron_merge)
        agsbx_cron_restore_merged "${tx_dir}/snapshot/cron/${sid}.managed" || step_rc=$?
        ;;
      custom_hook)
        case "$target" in
          firewall_hop)
            agsbx_fw_restore_hop_snapshot "${tx_dir}/snapshot/custom/${sid}" || step_rc=$?
            ;;
          ip_policy)
            agsbx_ip_policy_restore_tx_snapshot "${tx_dir}/snapshot/custom/${sid}" || step_rc=$?
            ;;
          ufw_slot)
            agsbx_fw_restore_ufw_slot "${tx_dir}/snapshot/custom/${sid}" || step_rc=$?
            ;;
          mita_dep)
            agsbx_core_mita_restore_dep "${tx_dir}/snapshot/custom/${sid}" || step_rc=$?
            ;;
          mita_pkg)
            agsbx_core_mita_restore_pkg "${tx_dir}/snapshot/custom/${sid}" || step_rc=$?
            ;;
          sub_state)
            agsbx_sub_restore_tx_snapshot "${tx_dir}/snapshot/custom/${sid}" || step_rc=$?
            ;;
          *)
            agsbx_log_err "rollback: unsupported custom_hook target '${target}' for step ${sid}"
            step_rc=1
            ;;
        esac
        ;;
      *)
        agsbx_log_err "rollback: unsupported WAL op_type '${otype}' for step ${sid}"
        step_rc=1
        ;;
    esac

    if [ "$step_rc" -eq 0 ]; then
      agsbx_tx_wal_append 'COMP_DONE' "$sid" "$otype" "$target" 'ok' "$journal" || true
    else
      fail_count=$(( fail_count + 1 ))
      agsbx_tx_wal_append 'COMP_FAIL' "$sid" "$otype" "$target" "rc=${step_rc}" "$journal" || true
      agsbx_log_err "rollback: step ${sid} (${otype}) failed compensation (rc=${step_rc}); continuing independent steps"
    fi
  done <<EOF_RB_R2
$reverse_steps
EOF_RB_R2

  # Single conditional daemon-reload after R2 restores/removes units and BEFORE R3 restarts services (#08)
  if ! agsbx_svc_daemon_reload_if_needed 'no'; then
    fail_count=$(( fail_count + 1 ))
    agsbx_log_err "rollback: systemctl daemon-reload failed before service restart"
  fi

  # Phase R3: Restart previously-active services in dependency order (singbox -> cores -> cloudflared)
  if [ -n "$r3_restart_steps" ]; then
    local r3_tier r3_match
    for r3_tier in 1 2 3; do
      while IFS=$'\t' read -r sid tb64; do
        [ -n "$sid" ] || continue
        if ! _agsbx_dec_b64_str_into "$tb64" target; then
          if [ "$r3_tier" -eq 1 ]; then
            fail_count=$(( fail_count + 1 ))
          fi
          continue
        fi
        r3_match='no'
        case "$r3_tier:$target" in
          1:singbox) r3_match='yes' ;;
          3:cloudflared|3:sub_httpd) r3_match='yes' ;;
          2:singbox|2:cloudflared|2:sub_httpd) r3_match='no' ;;
          2:*) r3_match='yes' ;;
        esac
        [ "$r3_match" = 'yes' ] || continue
        agsbx_tx_wal_append 'COMP_INTENT' "$sid" 'svc_state' "$target" 'phase=restart' "$journal" || true
        step_rc=0
        _agsbx_tx_compensate_svc_step "$tx_dir" "$sid" "$target" 'restart' || step_rc=$?
        if [ "$step_rc" -eq 0 ]; then
          agsbx_tx_wal_append 'COMP_DONE' "$sid" 'svc_state' "$target" 'ok_restarted' "$journal" || true
        else
          fail_count=$(( fail_count + 1 ))
          agsbx_tx_wal_append 'COMP_FAIL' "$sid" 'svc_state' "$target" "phase=restart rc=${step_rc}" "$journal" || true
          agsbx_log_err "rollback: step ${sid} (svc_state restart ${target}) failed (rc=${step_rc}); continuing independent steps"
        fi
      done <<EOF_RB_R3
$r3_restart_steps
EOF_RB_R3
    done
  fi

  if [ "$fail_count" -eq 0 ]; then
    _agsbx_tx_write_manifest "$manifest" "$tx_id" "$op" 'ROLLED_BACK' \
      "$created_at" "$prev_id" "$prev_existed" 'yes' '0' '' || true
    return 0
  fi

  _agsbx_tx_write_manifest "$manifest" "$tx_id" "$op" 'ROLLBACK_INCOMPLETE' \
    "$created_at" "$prev_id" "$prev_existed" 'yes' "$fail_count" '' || true
  agsbx_log_err "rollback incomplete (${fail_count} failed step(s)); evidence preserved at ${tx_dir}"
  return "${AGSBX_EXIT_TX_ROLLBACK_PARTIAL:-5}"
}

# Stage 6 Sole Commit Point: atomically updates meta/install.json `last_tx_id`
agsbx_tx_commit() {
  [ -n "$AGSBX_TX_ID" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  if [ "$AGSBX_TX_STAGE" != 'STAGE_5_VERIFY' ]; then
    agsbx_log_err "refusing commit outside STAGE_5_VERIFY (current: ${AGSBX_TX_STAGE})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_install_json_write "$AGSBX_TX_ID" "$AGSBX_TX_PREV_CREATED_AT" || {
    agsbx_log_err "failed writing atomic commit point ${AGSBX_FILE_INSTALL_JSON}"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  }

  AGSBX_TX_STAGE='STAGE_6_COMMITTED'
  _agsbx_tx_write_manifest "$AGSBX_TX_MANIFEST" "$AGSBX_TX_ID" "$AGSBX_TX_OPERATION" \
    'STAGE_6_COMMITTED' "${_AGSBX_TX_CREATED_AT:-1970-01-01T00:00:00Z}" \
    "$AGSBX_TX_PREV_COMMITTED_ID" "$AGSBX_TX_PREV_INSTALL_EXISTED" 'yes' '0' '' || true
  return 0
}

# Stage 6 Post-Commit Finalization (e.g., releasing sub/pending.kv & cleaning snapshots).
# Args: optional list of post-commit callback function names.
# On callback failure: keeps committed deployment & tx dir intact, returns 1 (never rolls back!).
agsbx_tx_finalize() {
  local tx_id="${AGSBX_TX_ID:-}"
  local tx_dir="${AGSBX_TX_DIR:-}"
  local manifest="${AGSBX_TX_MANIFEST:-}"
  local journal="${AGSBX_TX_JOURNAL:-}"
  local fn hook_rc fail_reason=''

  [ -n "$tx_id" ] && [ -n "$tx_dir" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  if [ "$AGSBX_TX_STAGE" != 'STAGE_6_COMMITTED' ]; then
    agsbx_log_err "refusing finalize before STAGE_6_COMMITTED (current: ${AGSBX_TX_STAGE})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  for fn in "$@"; do
    [ -n "$fn" ] || continue
    if ! declare -F "$fn" >/dev/null 2>&1; then
      fail_reason="missing_finalize_hook:${fn}"
      agsbx_tx_wal_append 'FINALIZE_FAIL' 'post_commit' 'finalize' "$fn" "$fail_reason" "$journal" || true
      break
    fi
    agsbx_tx_wal_append 'FINALIZE_INTENT' 'post_commit' 'finalize' "$fn" 'run' "$journal" || true
    hook_rc=0
    "$fn" "$tx_id" "$tx_dir" || hook_rc=$?
    if [ "$hook_rc" -ne 0 ]; then
      fail_reason="finalize_hook_failed:${fn}:rc=${hook_rc}"
      agsbx_tx_wal_append 'FINALIZE_FAIL' 'post_commit' 'finalize' "$fn" "$fail_reason" "$journal" || true
      break
    fi
    agsbx_tx_wal_append 'FINALIZE_DONE' 'post_commit' 'finalize' "$fn" 'ok' "$journal" || true
  done

  if [ -n "$fail_reason" ]; then
    _agsbx_tx_write_manifest "$manifest" "$tx_id" "$AGSBX_TX_OPERATION" \
      'STAGE_6_COMMITTED' "${_AGSBX_TX_CREATED_AT:-1970-01-01T00:00:00Z}" \
      "$AGSBX_TX_PREV_COMMITTED_ID" "$AGSBX_TX_PREV_INSTALL_EXISTED" 'yes' '0' "$fail_reason" || true
    agsbx_log_err "deployment committed (last_tx_id=${tx_id}), but post-commit finalization pending: ${fail_reason}"
    agsbx_log_err "run 'agsbx tx recover' to retry post-commit finalization without rolling back deployment"
    agsbx_lock_clear_operation || true
    agsbx_tx_clear_signal_traps
    _agsbx_tx_reset_globals
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  _agsbx_tx_write_manifest "$manifest" "$tx_id" "$AGSBX_TX_OPERATION" \
    'STAGE_6_FINALIZED' "${_AGSBX_TX_CREATED_AT:-1970-01-01T00:00:00Z}" \
    "$AGSBX_TX_PREV_COMMITTED_ID" "$AGSBX_TX_PREV_INSTALL_EXISTED" 'yes' '0' '' || true
  _agsbx_tx_cleanup_dir "$tx_dir" || {
    agsbx_log_warn "deployment committed, but failed removing tx dir ${tx_dir}"
  }
  agsbx_lock_clear_operation || true
  agsbx_tx_clear_signal_traps
  _agsbx_tx_reset_globals
  return 0
}

# Argo refresh can start a subscription transaction. Release the old workspace first.
_agsbx_tx_finish_rollback() {
  local tx_dir="$1" operation="$2"
  _agsbx_tx_cleanup_dir "$tx_dir" || return 5
  if [ "$operation" != sub_republish ] && declare -F agsbx_argo_post_rollback_sync >/dev/null 2>&1; then
    agsbx_argo_post_rollback_sync || agsbx_log_warn "rollback: temporary Argo domain refresh failed"
  fi
  return 0
}

# Abort an active uncommitted transaction (pre-cutover cleanup vs post-cutover rollback + signal escalation)
agsbx_tx_abort() {
  local reason="${1:-aborted}"
  local pre_cutover_rc="${2:-${AGSBX_EXIT_RUNTIME_ERR:-1}}"
  local tx_id="$AGSBX_TX_ID"
  local tx_dir="$AGSBX_TX_DIR"
  local sig_rc="$_AGSBX_TX_SIGNAL_CAUGHT"
  local operation="$AGSBX_TX_OPERATION"
  local rb_rc=0

  [ -n "$tx_id" ] || return "$pre_cutover_rc"

  # Never roll back an already-committed transaction!
  if [ "$AGSBX_TX_STAGE" = 'STAGE_6_COMMITTED' ] || [ "$AGSBX_TX_STAGE" = 'STAGE_6_FINALIZED' ]; then
    agsbx_log_err "transaction ${tx_id} is already committed; refusing rollback (${reason})"
    agsbx_lock_clear_operation || true
    agsbx_tx_clear_signal_traps
    _agsbx_tx_reset_globals
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  # Pre-cutover failure/cancellation: zero live host changes -> clean workspace cleanly
  if [ "$AGSBX_TX_CUTOVER_STARTED" != 'yes' ]; then
    agsbx_log_info "aborting transaction ${tx_id} before cutover (${reason}); zero host changes made"
    _agsbx_tx_cleanup_dir "$tx_dir" || true
    agsbx_lock_clear_operation || true
    agsbx_tx_clear_signal_traps
    _agsbx_tx_reset_globals
    if [ "$sig_rc" -ne 0 ]; then
      return "$sig_rc"
    fi
    return "$pre_cutover_rc"
  fi

  # Cutover already started: execute complete reverse rollback
  agsbx_log_warn_dual \
    "切換階段發生異常（${reason}），正在反向回滾交易 ${tx_id} 以恢復原狀..." \
    "rolling back transaction ${tx_id} (${reason})..."
  _agsbx_tx_rollback_dir "$tx_id" "$tx_dir" || rb_rc=$?
  agsbx_lock_clear_operation || true
  agsbx_tx_clear_signal_traps
  _agsbx_tx_reset_globals

  if [ "$rb_rc" -eq 0 ]; then
    _agsbx_tx_finish_rollback "$tx_dir" "$operation" || return 5
    agsbx_ui_step_ok "交易 ${tx_id} 已完整回滾，主機已恢復至操作前狀態"
    if [ "$sig_rc" -ne 0 ]; then
      return "$sig_rc"
    fi
    return "${AGSBX_EXIT_TX_ROLLED_BACK:-4}"
  fi

  # Incomplete rollback MUST escalate to 5 even if triggered by SIGINT/SIGTERM (§3.2)
  return "${AGSBX_EXIT_TX_ROLLBACK_PARTIAL:-5}"
}

# --- 7. Crash / SIGKILL Recovery & `agsbx tx <status|recover>` CLI ---

agsbx_tx_status() {
  local takeover_st='' inst_rc=0 last_tx='none' impl='none' updated='none'
  local leftovers='' tx_rc=0 base tx_dir man_stage man_op man_impl pend_reason

  takeover_st=$(agsbx_tx_classify_takeover_state) || true
  agsbx_install_json_read TX_STAT_INST >/dev/null || inst_rc=$?
  if [ "$inst_rc" -eq 0 ]; then
    _agsbx_kv_get_into TX_STAT_INST 'last_tx_id' last_tx || last_tx='none'
    _agsbx_kv_get_into TX_STAT_INST 'implementation' impl || impl='none'
    _agsbx_kv_get_into TX_STAT_INST 'updated_at' updated || updated='none'
  elif [ "$inst_rc" -eq 2 ]; then
    last_tx='CORRUPTED'
  fi

  local human=0 c_g='' c_y='' c_r='' c_0=''
  if agsbx_ui_is_human; then human=1; fi
  if [ "$human" -eq 1 ] && agsbx_tty_supports_color 1; then
    c_g=$'\033[32m'; c_y=$'\033[33m'; c_r=$'\033[31m'; c_0=$'\033[0m'
  fi

  if [ "$human" -eq 1 ]; then
    agsbx_ui_subsection '部署交易狀態'
    agsbx_ui_kv_row '接管狀態：' "$takeover_st" 14 '36'
    agsbx_ui_kv_row '最近提交：' "$last_tx" 14
    agsbx_ui_kv_row '實作版本：' "${impl}  |  最後更新：${updated}" 14
  else
    printf 'takeover_state=%s\n' "$takeover_st"
    printf 'committed_last_tx_id=%s\n' "$last_tx"
    printf 'committed_implementation=%s\n' "$impl"
    printf 'committed_updated_at=%s\n' "$updated"
  fi

  leftovers=$(agsbx_tx_scan_leftovers) || tx_rc=$?
  if [ "$tx_rc" -eq 0 ]; then
    if [ "$human" -eq 1 ]; then
      agsbx_ui_kv_row '未結交易：' "${c_g}0 筆（狀態潔淨）${c_0}" 14
    else
      printf 'leftover_tx_count=0\n'
    fi
    return 0
  fi

  local count=0
  while IFS= read -r base; do
    [ -n "$base" ] || continue
    count=$(( count + 1 ))
    tx_dir="${AGSBX_DIR_TX}/${base}"
    if agsbx_tx_valid_id "$base" && [ -d "$tx_dir" ] && [ ! -L "$tx_dir" ] \
      && agsbx_kv_load "${tx_dir}/manifest.kv" TX_STAT_MAN 'tx_manifest' 1 2>/dev/null; then
      _agsbx_kv_get_into TX_STAT_MAN 'stage' man_stage || man_stage='unknown'
      _agsbx_kv_get_into TX_STAT_MAN 'operation' man_op || man_op='unknown'
      _agsbx_kv_get_into TX_STAT_MAN 'implementation' man_impl || man_impl='unknown'
      _agsbx_kv_get_into TX_STAT_MAN 'pending_finalize_reason' pend_reason || pend_reason=''
      if [ "$last_tx" = "$base" ]; then
        if [ "$human" -eq 1 ]; then
          printf '  %s!%s %s  (%s | %s)  建議：提交後收尾 (%s)\n' \
            "$c_y" "$c_0" "$base" "$man_op" "$man_stage" "${pend_reason:-interrupted_after_commit}"
        else
          printf 'tx=%s op=%s stage=%s impl=%s action=finalize_post_commit reason=%s\n' \
            "$base" "$man_op" "$man_stage" "$man_impl" "${pend_reason:-interrupted_after_commit}"
        fi
      else
        if [ "$human" -eq 1 ]; then
          printf '  %s!%s %s  (%s | %s)  建議：提交前回滾 (agsbx tx recover)\n' \
            "$c_y" "$c_0" "$base" "$man_op" "$man_stage"
        else
          printf 'tx=%s op=%s stage=%s impl=%s action=rollback_pre_commit\n' \
            "$base" "$man_op" "$man_stage" "$man_impl"
        fi
      fi
    else
      if [ "$human" -eq 1 ]; then
        printf '  %s✗%s %s  狀態損壞（需人工檢查證據）\n' "$c_r" "$c_0" "$base"
      else
        printf 'tx=%s stage=CORRUPT action=manual_inspection\n' "$base"
      fi
    fi
  done <<EOF_TX_STAT_LIST
$leftovers
EOF_TX_STAT_LIST
  if [ "$human" -eq 1 ]; then
    agsbx_ui_kv_row '未結交易：' "${c_y}${count} 筆（請執行 agsbx tx recover）${c_0}" 14
  else
    printf 'leftover_tx_count=%s\n' "$count"
  fi
  return 0
}

# Recover all leftover transactions under run/tx/ using meta/install.json `last_tx_id` as sole authority.
# Optional args: post-commit finalization hook function names (for committed-but-unfinalized tx).
agsbx_tx_recover_all() {
  local inst_rc=0 committed_tx='' leftovers='' tx_rc=0 commit_root='' commit_impl=''
  local base tx_dir man_impl man_op man_created man_prev man_prev_ex man_cut man_stage man_id
  local has_intent overall_rc=0 rb_rc fin_rc

  if ! agsbx_lock_is_held exclusive; then
    agsbx_log_err "tx recover requires exclusive operation lock"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_install_json_read TX_REC_INST >/dev/null || inst_rc=$?
  if [ "$inst_rc" -eq 2 ]; then
    agsbx_log_err "cannot recover: ${AGSBX_FILE_INSTALL_JSON} is corrupted or unreadable"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ "$inst_rc" -eq 0 ]; then
    _agsbx_kv_get_into TX_REC_INST last_tx_id committed_tx || return 3
    _agsbx_kv_get_into TX_REC_INST root commit_root || return 3
    _agsbx_kv_get_into TX_REC_INST implementation commit_impl || return 3
    if [ "$commit_root" != "$AGSBX_ROOT" ] || [ "$commit_impl" != "${AGSBX_IMPLEMENTATION:-dev2-shell}" ]; then
      agsbx_log_err "refusing to recover against a different installation or implementation"
      return 3
    fi
  fi

  agsbx_ui_step '正在掃描並恢復未結部署交易...'
  leftovers=$(agsbx_tx_scan_leftovers) || tx_rc=$?
  if [ "$tx_rc" -eq 0 ]; then
    if declare -F agsbx_sub_is_pending >/dev/null 2>&1 && agsbx_sub_is_pending; then
      agsbx_sub_close_public_entry "${AGSBX_DIR_SUB:-}" "${AGSBX_WEBSBX_DIR:-}" || true
      agsbx_log_err "orphan subscription pending record; inspect transaction and authorization evidence before reopening"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    agsbx_log_info_dual \
      '未發現未結部署交易，主機交易狀態潔淨。' \
      'no leftover transactions to recover'
    return 0
  fi

  [ -n "$leftovers" ] || return 3
  while IFS= read -r base; do
    [ -n "$base" ] || continue
    tx_dir="${AGSBX_DIR_TX}/${base}"
    if ! agsbx_tx_valid_id "$base" || [ ! -d "$tx_dir" ] || [ -L "$tx_dir" ]; then
      agsbx_log_err "refusing to modify unrecognized entry under run/tx/: ${base}"
      overall_rc="${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      continue
    fi
    if ! agsbx_kv_load "${tx_dir}/manifest.kv" TX_REC_MAN 'tx_manifest' 1; then
      agsbx_log_err "corrupted manifest.kv in ${tx_dir}; preserving evidence for manual inspection"
      overall_rc="${AGSBX_EXIT_TX_ROLLBACK_PARTIAL:-5}"
      continue
    fi
    _agsbx_kv_get_into TX_REC_MAN 'implementation' man_impl || man_impl=''
    if [ "$man_impl" != "${AGSBX_IMPLEMENTATION:-dev2-shell}" ]; then
      agsbx_log_err "refusing cross-generation WAL recovery for ${base} (owner=${man_impl:-unknown}; §1.3)"
      overall_rc="${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      continue
    fi
    _agsbx_kv_get_into TX_REC_MAN 'operation' man_op || man_op='custom'
    _agsbx_kv_get_into TX_REC_MAN 'created_at' man_created || man_created='1970-01-01T00:00:00Z'
    _agsbx_kv_get_into TX_REC_MAN 'prev_committed_tx_id' man_prev || man_prev=''
    _agsbx_kv_get_into TX_REC_MAN 'prev_install_json_existed' man_prev_ex || man_prev_ex='no'
    _agsbx_kv_get_into TX_REC_MAN 'cutover_started' man_cut || man_cut='no'
    _agsbx_kv_get_into TX_REC_MAN tx_id man_id || man_id=''
    _agsbx_kv_get_into TX_REC_MAN stage man_stage || man_stage=''
    if [ "$man_id" != "$base" ] || [ -z "$man_stage" ] || [ -L "${tx_dir}/staging" ] || [ -L "${tx_dir}/snapshot" ]; then
      agsbx_log_err "transaction identity or path mismatch; preserving evidence"
      overall_rc=5
      continue
    fi

    # Authoritative commit decision: meta/install.json `last_tx_id`
    if [ -n "$committed_tx" ] && [ "$committed_tx" = "$base" ]; then
      agsbx_log_info "tx ${base} is ALREADY COMMITTED (matches meta/install.json last_tx_id); running post-commit finalization only"
      _agsbx_tx_reset_globals
      AGSBX_TX_ID="$base"
      AGSBX_TX_DIR="$tx_dir"
      AGSBX_TX_STAGE='STAGE_6_COMMITTED'
      AGSBX_TX_OPERATION="$man_op"
      AGSBX_TX_STAGING_DIR="${tx_dir}/staging"
      AGSBX_TX_SNAPSHOT_DIR="${tx_dir}/snapshot"
      AGSBX_TX_MANIFEST="${tx_dir}/manifest.kv"
      AGSBX_TX_JOURNAL="${tx_dir}/journal.log"
      AGSBX_TX_PREV_COMMITTED_ID="$man_prev"
      AGSBX_TX_PREV_INSTALL_EXISTED="$man_prev_ex"
      AGSBX_TX_CUTOVER_STARTED='yes'
      _AGSBX_TX_CREATED_AT="$man_created"
      if [ -f "$AGSBX_TX_JOURNAL" ] && [ ! -L "$AGSBX_TX_JOURNAL" ]; then
        _AGSBX_TX_SEQ=$(LC_ALL=C awk -F'\t' 'NF >= 1 { if (($1 + 0) > m) m = $1 + 0 } END { print m + 0 }' "$AGSBX_TX_JOURNAL")
      fi
      fin_rc=0
      local fin_hooks=() h_arg
      for h_arg in "$@"; do
        [ -z "$h_arg" ] || [ "$h_arg" = agsbx_sub_tx_finalize_hook ] || fin_hooks+=( "$h_arg" )
      done
      if [ -d "${tx_dir}/snapshot/custom/sub_state" ] || [ -d "${tx_dir}/staging/sub_cand" ] \
        || [ -e "${tx_dir}/staging/sub_retire.flag" ] || [ "$man_op" = sub_republish ]; then
        fin_hooks+=( 'agsbx_sub_tx_finalize_hook' )
      fi
      if [ "${#fin_hooks[@]}" -gt 0 ]; then
        agsbx_tx_finalize "${fin_hooks[@]}" || fin_rc=$?
      else
        agsbx_tx_finalize || fin_rc=$?
      fi
      if [ "$fin_rc" -ne 0 ]; then
        overall_rc="$fin_rc"
      fi
      continue
    fi

    # Uncommitted transaction: check both cutover_started and whether WAL recorded any INTENT
    if [ "$man_prev" != "$committed_tx" ] || [ "$man_stage" = STAGE_6_COMMITTED ] \
      || [ "$man_stage" = STAGE_6_FINALIZED ] || { [ "$man_prev_ex" = yes ] && [ -z "$committed_tx" ]; }; then
      agsbx_log_err "refusing rollback across a changed or missing commit point"
      overall_rc=5
      continue
    fi
    has_intent='no'
    if [ -f "${tx_dir}/journal.log" ] && [ ! -L "${tx_dir}/journal.log" ]; then
      if LC_ALL=C awk -F'\t' '$2 == "INTENT" { found = 1; exit } END { exit (found ? 0 : 1) }' "${tx_dir}/journal.log"; then
        has_intent='yes'
      fi
    fi

    if [ "$man_cut" != 'yes' ] && [ "$has_intent" = 'no' ]; then
      agsbx_log_info "cleaning pre-cutover interrupted transaction ${base} (zero host changes)"
      _agsbx_tx_cleanup_dir "$tx_dir" || overall_rc=1
      continue
    fi

    agsbx_log_warn_dual \
      "正在對未提交交易 ${base} 執行反向 WAL 回滾..." \
      "recovering uncommitted transaction ${base} via reverse WAL rollback..."
    rb_rc=0
    _agsbx_tx_rollback_dir "$base" "$tx_dir" || rb_rc=$?
    if [ "$rb_rc" -eq 0 ]; then
      _agsbx_tx_finish_rollback "$tx_dir" "$man_op" || { overall_rc=5; continue; }
      agsbx_log_ok_dual \
        "未結交易 ${base} 已完整回滾並清理完成" \
        "transaction ${base} rolled back completely and cleaned up"
    else
      overall_rc="${AGSBX_EXIT_TX_ROLLBACK_PARTIAL:-5}"
    fi
  done <<EOF_TX_REC_LIST
$leftovers
EOF_TX_REC_LIST

  if [ "$overall_rc" -eq 0 ] && { [ -e "${AGSBX_FILE_SUB_PENDING:-}" ] || [ -L "${AGSBX_FILE_SUB_PENDING:-}" ]; }; then
    agsbx_log_err "subscription remains pending after recovery"
    return 3
  fi
  return "$overall_rc"
}

# CLI entrypoint invoked by src/cli/router.sh (`agsbx tx status` / `agsbx tx recover`)
agsbx_tx_cli_run() {
  local action="${1:-status}"
  case "$action" in
    status)
      agsbx_tx_status
      ;;
    recover)
      local rec_lock='no' rec_lock_rc=0 rec_rc=0
      if ! agsbx_lock_is_held exclusive; then
        agsbx_lock_acquire exclusive || rec_lock_rc=$?
        [ "$rec_lock_rc" -eq 0 ] || return "$rec_lock_rc"
        rec_lock='yes'
      fi
      agsbx_tx_recover_all '' || rec_rc=$?
      [ "$rec_lock" = 'yes' ] && agsbx_lock_release
      return "$rec_rc"
      ;;
    *)
      agsbx_log_err "unknown tx action: ${action} (expected: status|recover)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

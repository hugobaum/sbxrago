# Airgosbx dev2 — L5 App Bundle Dual-Version Upgrade & Auto-Rollback Engine (P2/S2.5)
# Implements `agsbx update [v2.x.y]` strictly decoupled from proxy deployments (§7.2):
# - Touches ONLY $AGSBX_ROOT/app/ (and verified dev2 launcher when changed).
# - NEVER modifies meta/install.json, proxy configs, secrets, certs, or running proxy services.
# - Refuses updating while any unfinished deployment transaction exists under run/tx/.
# - Uses app/pending-switch.kv + atomic app/current.kv swap + lock-free `main.sh __selfcheck 8>&-`
#   and automatically rolls back to the verified previous compatible release on failure (exit 4).
# - Retains strictly 2 releases (current + previous); core upgrades (upx/ups/upm/downx/downs/upacme)
#   arrive in P3/S3.2.

[ -n "${_AGSBX_MOD_ENGINE_UPGRADE_LOADED:-}" ] && return 0
_AGSBX_MOD_ENGINE_UPGRADE_LOADED=1

AGSBX_UPGRADE_LAUNCHER_COMPAT='1'

# --- 1. Release API Parser (via src/lib/json.sh) & Archive/Bundle Verifiers ---

# Parse GitHub Releases API JSON (single object or array) via lib/json.sh.
# Populates out_ns with: tag, release_id, asset_name, bundle_url, sha_url, api_digest.
# Strictly enforces v2.x.y major SemVer, non-draft, and paired .tar.gz + .tar.gz.sha256 (never v1).
_agsbx_up_parse_releases_json() {
  local json_file="${1:-}"
  local out_ns="${2:-UP_REL}"
  local flat='' picked=''
  local raw_tag raw_rel raw_name raw_burl raw_surl raw_dig
  local tag rel_id asset_name bundle_url sha_url api_digest=''
  local re_sha='^[0-9a-f]{64}$'

  [ -f "$json_file" ] && [ ! -L "$json_file" ] && [ -r "$json_file" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_kv_clear "$out_ns" || return 1

  flat=$(agsbx_json_flatten "$json_file") || {
    agsbx_log_err "failed parsing Airgosbx GitHub Release API JSON via lib/json.sh"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  # Portable AWK pass over flattened JSON pointers (supports both /tag_name and /<r>/tag_name)
  picked=$(printf '%s\n' "$flat" | LC_ALL=C awk -F'\t' '
    BEGIN { n_rel = 0 }
    function add_rel(rk) {
      if (!(rk in rel_seen)) {
        rel_seen[rk] = 1
        n_rel++
        rel_order[n_rel] = rk
      }
    }
    {
      ptr = $1
      jt = $2
      jv = $3
      rk = ""
      rest = ""
      if (ptr ~ /^\/[0-9]+\//) {
        tmp = substr(ptr, 2)
        slash = index(tmp, "/")
        rk = substr(tmp, 1, slash - 1)
        rest = substr(tmp, slash)
      } else {
        rk = "SINGLE"
        rest = ptr
      }
      add_rel(rk)

      if (rest == "/tag_name" && jt == "string") {
        tag[rk] = jv
      } else if (rest == "/draft" && jt == "boolean") {
        draft[rk] = jv
      } else if (rest ~ /^\/assets\/[0-9]+\/(name|browser_download_url|digest)$/) {
        sub(/^\/assets\//, "", rest)
        slash = index(rest, "/")
        ai = substr(rest, 1, slash - 1)
        fld = substr(rest, slash + 1)
        akey = rk SUBSEP ai
        if (!(akey in asset_seen)) {
          asset_seen[akey] = 1
          acnt[rk]++
          aord[rk, acnt[rk]] = ai
        }
        if (fld == "name" && jt == "string") aname[rk, ai] = jv
        else if (fld == "browser_download_url" && jt == "string") aurl[rk, ai] = jv
        else if (fld == "digest" && jt == "string") adig[rk, ai] = jv
      }
    }
    END {
      for (r = 1; r <= n_rel; r++) {
        rk = rel_order[r]
        if (draft[rk] == "true") continue
        if (tag[rk] !~ /^v2\.[0-9]+\.[0-9]+/) continue
        cnt = acnt[rk] + 0
        for (i = 1; i <= cnt; i++) {
          ai = aord[rk, i]
          nm = aname[rk, ai]
          if (nm ~ /^airgosbx-v2\.[0-9]+\.[0-9]+-[0-9][0-9][0-9][0-9][0-9][0-9](\.[1-9][0-9]*)?-[0-9a-f]+\.tar\.gz$/) {
            want_sha = nm ".sha256"
            for (j = 1; j <= cnt; j++) {
              aj = aord[rk, j]
              if (aname[rk, aj] == want_sha && aurl[rk, ai] != "" && aurl[rk, aj] != "") {
                rel_id = nm
                sub(/^airgosbx-/, "", rel_id)
                sub(/\.tar\.gz$/, "", rel_id)
                dig = (adig[rk, ai] != "") ? adig[rk, ai] : "-"
                print tag[rk] "\t" rel_id "\t" nm "\t" aurl[rk, ai] "\t" aurl[rk, aj] "\t" dig
                exit 0
              }
            }
          }
        }
      }
    }
  ')

  if [ -z "$picked" ]; then
    agsbx_log_err "no installable dev2 v2.x.y release bundle with paired .sha256 found; refusing v1 fallback"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  IFS=$'\t' read -r raw_tag raw_rel raw_name raw_burl raw_surl raw_dig <<EOF_UP_PICKED
$picked
EOF_UP_PICKED

  tag=$(agsbx_json_unescape_str "$raw_tag") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  rel_id=$(agsbx_json_unescape_str "$raw_rel") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  asset_name=$(agsbx_json_unescape_str "$raw_name") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  bundle_url=$(agsbx_json_unescape_str "$raw_burl") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  sha_url=$(agsbx_json_unescape_str "$raw_surl") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  if [ -n "$raw_dig" ] && [ "$raw_dig" != '-' ]; then
    api_digest=$(agsbx_json_unescape_str "$raw_dig") || api_digest=''
    case "$api_digest" in
      sha256:*|SHA256:*)
        api_digest=$(agsbx_to_lower "${api_digest#*:}")
        [[ "$api_digest" =~ $re_sha ]] || api_digest=''
        ;;
      *) api_digest='' ;;
    esac
  fi

  if ! agsbx_sc_validate_version_rule 'v2_major_semver' "$tag"; then
    agsbx_log_err "resolved release tag violates v2_major_semver: ${tag}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if ! agsbx_path_app_release_dir "$rel_id" >/dev/null; then
    agsbx_log_err "resolved asset does not match dev2 release_id contract: ${rel_id}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_kv_set "$out_ns" 'tag' "$tag" || return 1
  agsbx_kv_set "$out_ns" 'release_id' "$rel_id" || return 1
  agsbx_kv_set "$out_ns" 'asset_name' "$asset_name" || return 1
  agsbx_kv_set "$out_ns" 'bundle_url' "$bundle_url" || return 1
  agsbx_kv_set "$out_ns" 'sha_url' "$sha_url" || return 1
  agsbx_kv_set "$out_ns" 'api_digest' "$api_digest" || return 1
  return 0
}

# Pre-extraction archive safety check compatible with GNU tar & Alpine BusyBox tar
_agsbx_up_verify_tar_members() {
  local archive="${1:-}"
  local list_out path_out

  list_out=$(agsbx_http_run_clean_env tar -tvzf "$archive" 2>/dev/null) || {
    agsbx_log_err "cannot inspect release archive members: ${archive}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  printf '%s\n' "$list_out" | LC_ALL=C awk '
    BEGIN { count = 0 }
    {
      if ($0 == "") next
      t = substr($1, 1, 1)
      if (t != "-" && t != "d") exit 1
      if (index($0, " -> ") > 0) exit 1
      count++
    }
    END { if (count == 0) exit 1 }
  ' || {
    agsbx_log_err "release archive rejected: contains symlink, hardlink, or special file"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  path_out=$(agsbx_http_run_clean_env tar -tzf "$archive" 2>/dev/null) || {
    agsbx_log_err "cannot list release archive paths"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  printf '%s\n' "$path_out" | LC_ALL=C awk '
    BEGIN { count = 0 }
    {
      p = $0
      if (p == "") next
      sub(/^\.\//, "", p)
      sub(/\/$/, "", p)
      if (p == "" || p == ".") next
      if (substr(p, 1, 1) == "/") exit 1
      if (p !~ /^[A-Za-z0-9_.\/-]+$/) exit 1
      if (p == ".." || index("/" p "/", "/../") > 0 || index("/" p "/", "/./") > 0 || index(p, "//") > 0) exit 1
      if (p ~ /^(tests|dev2|OldVersion|auditreports|dist|\.git)(\/|$)/ || p == "AGENTS.md" || p == "auditreport.md") exit 1
      if (p in seen) exit 1
      seen[p] = 1
      count++
    }
    END { if (count == 0) exit 1 }
  ' || {
    agsbx_log_err "release archive rejected: unsafe, duplicate, or forbidden path detected"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  return 0
}

# Verify unpacked release bundle integrity (manifest.meta + batch sha256sum -c + launcher_compat + contract)
_agsbx_up_verify_release_dir() {
  local dir="${1:-}"
  local req rel_path f_type f_mode full meta_count=0
  local st uid perm lcompat='' cver=''
  local re_rel='^[A-Za-z0-9_./-]+$'
  local re_perm='^[0-7]{3,4}$'

  [ -n "$dir" ] && [ -d "$dir" ] && [ ! -L "$dir" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  for req in launcher.sh main.sh modules.list manifest.sha256 manifest.meta; do
    if [ ! -f "${dir}/${req}" ] || [ -L "${dir}/${req}" ]; then
      agsbx_log_err "release bundle missing required file: ${req}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  done
  for req in src contracts; do
    if [ ! -d "${dir}/${req}" ] || [ -L "${dir}/${req}" ]; then
      agsbx_log_err "release bundle missing required dir: ${req}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  done

  while IFS=$'\t' read -r rel_path f_type f_mode; do
    [ -n "$rel_path" ] || continue
    case "$rel_path" in
      /*|.|..|./*|../*|*/.|*/..|*/./*|*/../*|*//*)
        agsbx_log_err "unsafe path in manifest.meta: ${rel_path}"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        ;;
    esac
    [[ "$rel_path" =~ $re_rel ]] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    [[ "$f_mode" =~ $re_perm ]] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    full="${dir}/${rel_path}"
    [ ! -L "$full" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    case "$f_type" in
      file) [ -f "$full" ] && [ ! -d "$full" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}" ;;
      dir)  [ -d "$full" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}" ;;
      *)    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}" ;;
    esac
    st=$(agsbx_fs_stat_uid_mode "$full") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    uid="${st%% *}"
    perm="${st##* }"
    if [ "$uid" != '0' ] || [ $(( 8#$perm & 022 )) -ne 0 ] || [ $(( 8#$perm )) -ne $(( 8#$f_mode )) ]; then
      agsbx_log_err "ownership/mode mismatch in bundle for ${rel_path} (uid=${uid}, perm=${perm}, expected=${f_mode})"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    meta_count=$(( meta_count + 1 ))
  done < "${dir}/manifest.meta"
  [ "$meta_count" -gt 0 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  # Single-process batch manifest check (D-8; GNU & BusyBox sha256sum compatible)
  if ! ( cd -- "$dir" && agsbx_http_run_clean_env sha256sum -c manifest.sha256 >/dev/null 2>&1 ); then
    agsbx_log_err "release bundle failed single-process sha256sum -c manifest.sha256"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Verify launcher compatibility level declared in candidate launcher.sh
  lcompat=$(LC_ALL=C awk -F"'" '/^_L_LAUNCHER_COMPAT=/ { print $2; exit }' "${dir}/launcher.sh")
  if [ "$lcompat" != "${AGSBX_UPGRADE_LAUNCHER_COMPAT:-1}" ]; then
    agsbx_log_err "candidate launcher_compat '${lcompat:-missing}' incompatible with current launcher (${AGSBX_UPGRADE_LAUNCHER_COMPAT:-1})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Verify contract_version matches 2.0.0 via lib/json.sh
  if [ -f "${dir}/contracts/paths.schema.json" ] && [ ! -L "${dir}/contracts/paths.schema.json" ]; then
    cver=$(agsbx_json_flatten "${dir}/contracts/paths.schema.json" 2>/dev/null | LC_ALL=C awk -F'\t' '
      $1 == "/contract_version" && $2 == "string" { print $3; exit }
    ')
    if [ "$cver" != "${AGSBX_CONTRACT_VERSION:-2.0.0}" ]; then
      agsbx_log_err "candidate contract_version '${cver:-missing}' incompatible with ${AGSBX_CONTRACT_VERSION:-2.0.0}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  else
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# --- 2. Atomic State Writers, Isolated Selfcheck & Release Retention ---

_agsbx_up_now_utc() {
  local ts
  ts=$(LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) || ts='1970-01-01T00:00:00Z'
  printf '%s\n' "$ts"
}

_agsbx_up_write_current_kv() {
  local rel_id="${1:-}"
  local ver_str="${2:-}"
  local prev_id="${3:-}"
  local now_utc

  agsbx_path_app_release_dir "$rel_id" >/dev/null || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  now_utc=$(_agsbx_up_now_utc)

  agsbx_kv_clear UP_CUR_OUT || return 1
  agsbx_kv_set UP_CUR_OUT 'contract_version' "${AGSBX_CONTRACT_VERSION:-2.0.0}" || return 1
  agsbx_kv_set UP_CUR_OUT 'launcher_compat' "${AGSBX_UPGRADE_LAUNCHER_COMPAT:-1}" || return 1
  if [ -n "$prev_id" ] && [ "$prev_id" != "$rel_id" ]; then
    agsbx_kv_set UP_CUR_OUT 'previous_release_id' "$prev_id" || return 1
  fi
  agsbx_kv_set UP_CUR_OUT 'release_id' "$rel_id" || return 1
  agsbx_kv_set UP_CUR_OUT 'updated_at' "$now_utc" || return 1
  agsbx_kv_set UP_CUR_OUT 'version' "$ver_str" || return 1
  agsbx_kv_write "${AGSBX_FILE_APP_CURRENT:?}" UP_CUR_OUT 'app_current' 1 0600
}

_agsbx_up_write_pending_kv() {
  local from_id="${1:-}"
  local to_id="${2:-}"
  local now_utc

  now_utc=$(_agsbx_up_now_utc)
  agsbx_kv_clear UP_PEND_OUT || return 1
  agsbx_kv_set UP_PEND_OUT 'from_release_id' "$from_id" || return 1
  agsbx_kv_set UP_PEND_OUT 'started_at' "$now_utc" || return 1
  agsbx_kv_set UP_PEND_OUT 'to_release_id' "$to_id" || return 1
  agsbx_kv_write "${AGSBX_FILE_APP_PENDING:?}" UP_PEND_OUT 'app_pending_switch' 1 0600
}

# Run isolated lock-free selfcheck on candidate release (`main.sh __selfcheck` with FD 8 & 9 closed).
# Prints verified version display string on stdout; fails closed on exit!=0, bad format, or contract mismatch.
_agsbx_up_run_isolated_selfcheck() {
  local rel_dir="${1:-}"
  local path_val="${PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"
  local home_val="${AGSBX_HOME:-${HOME:-/root}}"
  local tmp_val="${TMPDIR:-/tmp}"
  local out='' rc=0 ver_str='' contract_str=''

  out=$(agsbx_lock_run_unlocked env -i \
    "PATH=${path_val}" \
    "HOME=${home_val}" \
    "TMPDIR=${tmp_val}" \
    'LC_ALL=C' \
    "AGSBX_ROOT=${AGSBX_ROOT:?}" \
    "AGSBX_LOCK_FILE=${AGSBX_LOCK_FILE:?}" \
    bash "${rel_dir}/main.sh" __selfcheck 2>/dev/null) || rc=$?

  if [ "$rc" -ne 0 ]; then
    agsbx_log_err "isolated selfcheck failed for ${rel_dir} (rc=${rc})"
    return 1
  fi

  case "$out" in
    *'SELFCHECK_OK mode=bundle version='*' contract='*) ;;
    *)
      agsbx_log_err "isolated selfcheck output did not match bundle contract"
      return 1
      ;;
  esac

  ver_str=$(printf '%s\n' "$out" | LC_ALL=C awk '
    /^SELFCHECK_OK / {
      sub(/^.*version=/, "")
      sub(/ contract=.*$/, "")
      print
      exit
    }
  ')
  contract_str=$(printf '%s\n' "$out" | LC_ALL=C awk '
    /^SELFCHECK_OK / {
      sub(/^.*contract=/, "")
      sub(/[ \t\r].*$/, "")
      print
      exit
    }
  ')

  if [ "$contract_str" != "${AGSBX_CONTRACT_VERSION:-2.0.0}" ] \
    || ! agsbx_version_display_valid "$ver_str"; then
    agsbx_log_err "isolated selfcheck reported invalid version/contract (version=${ver_str}, contract=${contract_str})"
    return 1
  fi

  printf '%s\n' "$ver_str"
  return 0
}

# Safely remove a single verified release directory strictly inside app/releases/
_agsbx_up_remove_release_dir() {
  local rel_dir="${1:-}"
  local base
  [ -n "$rel_dir" ] || return 1
  agsbx_fs_is_strict_subpath "${AGSBX_DIR_APP_RELEASES:?}" "$rel_dir" || return 1
  base="${rel_dir#"${AGSBX_DIR_APP_RELEASES}"/}"
  case "$base" in
    */*) return 1 ;;
  esac
  agsbx_path_app_release_dir "$base" >/dev/null || return 1
  [ -d "$rel_dir" ] && [ ! -L "$rel_dir" ] || return 1
  rm -rf -- "$rel_dir"
}

# Retain strictly 2 releases (current + previous); preserve any unknown non-release entry
_agsbx_up_prune_old_releases() {
  local keep_cur="${1:-}"
  local keep_prev="${2:-}"
  local rel_root="${AGSBX_DIR_APP_RELEASES:?}"
  local raw_list='' entry base

  [ -d "$rel_root" ] && [ ! -L "$rel_root" ] || return 0
  raw_list=$(LC_ALL=C find "$rel_root" -mindepth 1 -maxdepth 1 2>/dev/null | LC_ALL=C sort) || return 0

  while IFS= read -r entry; do
    [ -n "$entry" ] || continue
    base="${entry##*/}"
    if [ "$base" = "$keep_cur" ] || [ "$base" = "$keep_prev" ]; then
      continue
    fi
    if agsbx_path_app_release_dir "$base" >/dev/null && [ -d "$entry" ] && [ ! -L "$entry" ]; then
      _agsbx_up_remove_release_dir "$entry" || {
        agsbx_log_warn "unable to prune old release ${base}; continuing"
      }
    fi
  done <<EOF_UP_PRUNE
$raw_list
EOF_UP_PRUNE
  return 0
}

# Update fixed launcher atomically ONLY when existing launcher is verified dev2 (or absent) and content changed
_agsbx_up_sync_launcher() {
  local src_launcher="${1:-}"
  local dst_launcher="${AGSBX_LAUNCHER_PATH:-/usr/local/bin/agsbx}"
  local parent

  [ -f "$src_launcher" ] && [ ! -L "$src_launcher" ] || return 1
  if [ -L "$dst_launcher" ] || [ -d "$dst_launcher" ]; then
    agsbx_log_warn "skipping launcher sync: unsafe target path ${dst_launcher}"
    return 0
  fi
  if [ -f "$dst_launcher" ]; then
    if ! LC_ALL=C awk '/^# Airgosbx dev2 — Fixed Stable Launcher/ { ok=1; exit } END { exit (ok ? 0 : 1) }' "$dst_launcher" 2>/dev/null; then
      agsbx_log_warn "skipping launcher sync: non-dev2 command at ${dst_launcher}"
      return 0
    fi
    if cmp -s -- "$src_launcher" "$dst_launcher"; then
      return 0
    fi
  fi

  parent="${dst_launcher%/*}"
  [ -n "$parent" ] && [ -d "$parent" ] && [ ! -L "$parent" ] || return 0
  agsbx_fs_atomic_write_file "$dst_launcher" 0755 < "$src_launcher"
}

# --- 3. Public CLI Entrypoint: `agsbx update [v2.x.y]` ---

agsbx_engine_update_app() {
  local req_ver="${1:-latest}"
  local we_acquired_lock='no' lock_rc=0 tx_rc=0 inst_rc=0 rc=0
  local repo='' allow_hosts='' bundle_url='' sha_url='' api_digest=''
  local cur_rel_id='' cur_ver='' cur_prev_id='' cur_rel_dir=''
  local new_rel_id='' new_rel_dir='' new_ver='' prov_ver=''
  local stage_dir='' api_url='' api_json='' archive='' sha_file='' sidecar_sha=''
  local stage_rel_dir='' newly_installed='no' sc_rc=0
  local re_repo='^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'

  if [ "$#" -gt 1 ]; then
    agsbx_log_err "usage: agsbx update [v2.x.y]"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  [ -n "$req_ver" ] || req_ver='latest'

  if [ "$req_ver" != 'latest' ]; then
    local req_maj=''
    if ! agsbx_semver_valid "$req_ver"; then
      agsbx_log_err "invalid target version for update: ${req_ver}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    req_maj=$(agsbx_semver_major "$req_ver") || return "${AGSBX_EXIT_INPUT_ERR:-2}"
    if [ "$req_maj" != '2' ]; then
      agsbx_log_err "agsbx update strictly requires a v2.x.y release (got: ${req_ver}; refusing v1)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
  fi

  # Pre-lock gates (D-3; zero side effects)
  agsbx_sys_require_linux || return $?
  agsbx_sys_require_root || return $?
  agsbx_sys_require_tools '@core' '@download' '@extract_tar' || return $?

  agsbx_sc_load_source 'airgosbx_dev2' UP_SRC || return $?
  repo=$(agsbx_kv_get UP_SRC 'repository') || return 3
  allow_hosts=$(agsbx_kv_get UP_SRC 'allowed_hosts') || return 3
  if [ -n "${AGSBX_UPDATE_REPO:-}" ]; then
    if ! [[ "${AGSBX_UPDATE_REPO}" =~ $re_repo ]]; then
      agsbx_log_err "invalid AGSBX_UPDATE_REPO format: ${AGSBX_UPDATE_REPO}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    repo="$AGSBX_UPDATE_REPO"
  fi

  # Acquire exclusive lock (returns 7 immediately if another command is active; Boundary #7)
  if ! agsbx_lock_is_held exclusive; then
    agsbx_lock_acquire exclusive || lock_rc=$?
    if [ "$lock_rc" -ne 0 ]; then
      return "$lock_rc"
    fi
    we_acquired_lock='yes'
  fi

  # Pre-switch gate 1: Unfinished deployment transactions MUST be resolved by the current release first (§7.2)
  agsbx_tx_scan_leftovers >/dev/null || tx_rc=$?
  if [ "$tx_rc" -ne 0 ]; then
    agsbx_log_err "cannot update while unfinished deployment transaction(s) exist under ${AGSBX_DIR_TX}; run 'agsbx tx recover' first"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Pre-switch gate 1b: Refuse overwriting an unresolved app/pending-switch.kv when invoked outside launcher
  if [ -e "${AGSBX_FILE_APP_PENDING}" ] || [ -L "${AGSBX_FILE_APP_PENDING}" ]; then
    agsbx_log_err "unresolved ${AGSBX_FILE_APP_PENDING} detected; invoke via fixed launcher (${AGSBX_LAUNCHER_PATH}) to trigger automatic rollback first"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Pre-switch gate 2: Committed meta/install.json (if deployed) must not be corrupted
  agsbx_install_json_read UP_INST_CHK >/dev/null 2>&1 || inst_rc=$?
  if [ "$inst_rc" -eq 2 ]; then
    agsbx_log_err "corrupted ${AGSBX_FILE_INSTALL_JSON}; resolve before updating management app"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Pre-switch gate 3: Verify installed app/current.kv and current release directory integrity
  if [ ! -f "${AGSBX_FILE_APP_CURRENT}" ] || [ -L "${AGSBX_FILE_APP_CURRENT}" ]; then
    agsbx_log_err "app/current.kv missing or unsafe; install Airgosbx management program via dev2/install.sh first"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if ! agsbx_kv_load "${AGSBX_FILE_APP_CURRENT}" UP_CUR_IN 'app_current' 1; then
    agsbx_log_err "corrupted ${AGSBX_FILE_APP_CURRENT}; reinstall via dev2/install.sh"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  cur_rel_id=$(agsbx_kv_get UP_CUR_IN 'release_id' 2>/dev/null) || cur_rel_id=''
  cur_ver=$(agsbx_kv_get UP_CUR_IN 'version' 2>/dev/null) || cur_ver="${AGSBX_VERSION:-v2.0.0 (261219)}"
  cur_prev_id=$(agsbx_kv_get UP_CUR_IN 'previous_release_id' 2>/dev/null) || cur_prev_id=''

  cur_rel_dir=$(agsbx_path_app_release_dir "$cur_rel_id") || {
    agsbx_log_err "invalid active release_id in app/current.kv: ${cur_rel_id}"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  if ! _agsbx_up_verify_release_dir "$cur_rel_dir"; then
    agsbx_log_err "active release ${cur_rel_id} failed integrity check; refusing in-place update (reinstall via dev2/install.sh)"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Create isolated 0700 staging directory for candidate download & verification
  stage_dir=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-update.XXXXXX") || {
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 1
  }
  chmod 0700 -- "$stage_dir" || {
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 1
  }

  # Step 1: Resolve candidate bundle URL, paired .sha256 URL, and release_id
  if [ -n "${AGSBX_BUNDLE_URL:-}" ]; then
    bundle_url="$AGSBX_BUNDLE_URL"
    sha_url="${AGSBX_SHA256_URL:-${bundle_url}.sha256}"
    agsbx_http_check_url_allowed "$bundle_url" "$allow_hosts" || {
      rc=$?
      agsbx_log_err "AGSBX_BUNDLE_URL rejected by HTTPS host allowlist"
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    agsbx_http_check_url_allowed "$sha_url" "$allow_hosts" || {
      rc=$?
      agsbx_log_err "AGSBX_SHA256_URL rejected by HTTPS host allowlist"
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    if [ -n "${AGSBX_RELEASE_ID:-}" ]; then
      new_rel_id="$AGSBX_RELEASE_ID"
    else
      new_rel_id="${bundle_url##*/}"
      new_rel_id="${new_rel_id#airgosbx-}"
      new_rel_id="${new_rel_id%.tar.gz}"
    fi
    if ! agsbx_path_app_release_dir "$new_rel_id" >/dev/null; then
      agsbx_log_err "cannot derive valid dev2 release_id from bundle URL (got: ${new_rel_id})"
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
  else
    api_url=$(agsbx_sc_build_release_api_url 'airgosbx_dev2' "$repo" "$req_ver") || {
      rc=$?
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    api_json="${stage_dir}/releases-api.json"
    agsbx_http_fetch_json "$api_url" "$api_json" "$allow_hosts" 30 || {
      rc=$?
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    _agsbx_up_parse_releases_json "$api_json" UP_REL || {
      rc=$?
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    new_rel_id=$(agsbx_kv_get UP_REL 'release_id') || { rm -rf -- "$stage_dir"; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return 3; }
    bundle_url=$(agsbx_kv_get UP_REL 'bundle_url') || { rm -rf -- "$stage_dir"; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return 3; }
    sha_url=$(agsbx_kv_get UP_REL 'sha_url') || { rm -rf -- "$stage_dir"; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return 3; }
    api_digest=$(agsbx_kv_get UP_REL 'api_digest' 2>/dev/null) || api_digest=''
  fi

  # Already on target release: idempotent no-op
  if [ "$new_rel_id" = "$cur_rel_id" ]; then
    agsbx_log_ok "Airgosbx management program is already up to date (${cur_rel_id})"
    rm -rf -- "$stage_dir"
    agsbx_summary_print_redacted 'update' || true
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 0
  fi

  # Step 2: Download archive + paired external .sha256 under HTTPS allowlist & stripped env (#12)
  archive="${stage_dir}/airgosbx-${new_rel_id}.tar.gz"
  sha_file="${stage_dir}/airgosbx-${new_rel_id}.tar.gz.sha256"
  agsbx_http_fetch_file "$bundle_url" "$archive" "$allow_hosts" 180 || {
    rc=$?
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }
  agsbx_http_fetch_file "$sha_url" "$sha_file" "$allow_hosts" 30 || {
    rc=$?
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  sidecar_sha=$(agsbx_sc_parse_sidecar_sha256 "$sha_file" 'sha256_file' "airgosbx-${new_rel_id}.tar.gz") || {
    rc=$?
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }
  agsbx_sc_verify_checksum "$archive" 'external_sha256_file+optional_api_digest' 1 "$api_digest" "$sidecar_sha" >/dev/null || {
    rc=$?
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  # Step 3: Verify tar members, unpack isolated, and verify candidate manifest.meta + sha256sum -c
  _agsbx_up_verify_tar_members "$archive" || {
    rc=$?
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }
  local unpack_dir="${stage_dir}/unpack"
  mkdir -p -- "$unpack_dir" && chmod 0700 -- "$unpack_dir" || {
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 1
  }
  if ! ( umask 022 && agsbx_http_run_clean_env tar -xzf "$archive" -C "$unpack_dir" ); then
    agsbx_log_err "failed extracting verified candidate release archive"
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 1
  fi

  _agsbx_up_verify_release_dir "$unpack_dir" || {
    rc=$?
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  # Read provisional version string from verified candidate constants.sh (no sourcing)
  prov_ver=$(LC_ALL=C awk -F"'" '/^AGSBX_VERSION=/ { print $2; exit }' "${unpack_dir}/src/core/constants.sh")
  if ! agsbx_version_display_valid "$prov_ver"; then
    prov_ver="$cur_ver"
  fi

  # Step 4: Stage candidate release cleanly into app/releases/<new_rel_id> without touching cur_rel_dir
  new_rel_dir=$(agsbx_path_app_release_dir "$new_rel_id") || {
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 3
  }
  if [ -d "$new_rel_dir" ] && [ ! -L "$new_rel_dir" ] && _agsbx_up_verify_release_dir "$new_rel_dir" 2>/dev/null; then
    newly_installed='no'
  else
    stage_rel_dir=$(mktemp -d "${AGSBX_DIR_APP_RELEASES}/.stage-${new_rel_id}.XXXXXX") || {
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return 1
    }
    if ! chmod 0755 -- "$stage_rel_dir" \
      || ! cp -pR -- "${unpack_dir}/." "${stage_rel_dir}/" \
      || ! chmod 0755 -- "${stage_rel_dir}/launcher.sh" "${stage_rel_dir}/main.sh" \
      || ! _agsbx_up_verify_release_dir "$stage_rel_dir"; then
      rm -rf -- "$stage_rel_dir" "$stage_dir"
      agsbx_log_err "failed staging candidate release into ${AGSBX_DIR_APP_RELEASES}"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return 1
    fi
    if [ -e "$new_rel_dir" ] || [ -L "$new_rel_dir" ]; then
      if [ -L "$new_rel_dir" ]; then
        rm -rf -- "$stage_rel_dir" "$stage_dir"
        agsbx_log_err "refusing unsafe symlink at ${new_rel_dir}"
        [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
        return 3
      fi
      _agsbx_up_remove_release_dir "$new_rel_dir" || {
        rm -rf -- "$stage_rel_dir" "$stage_dir"
        [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
        return 1
      }
    fi
    if ! mv -- "$stage_rel_dir" "$new_rel_dir"; then
      rm -rf -- "$stage_rel_dir" "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return 1
    fi
    newly_installed='yes'
  fi

  rm -rf -- "$stage_dir"
  stage_dir=''

  # Step 5: Write pending-switch.kv -> Atomically switch app/current.kv -> Isolated lock-free __selfcheck (§7.2)
  if ! _agsbx_up_write_pending_kv "$cur_rel_id" "$new_rel_id"; then
    agsbx_log_err "failed writing ${AGSBX_FILE_APP_PENDING}; aborting before switch"
    [ "$newly_installed" = 'yes' ] && { _agsbx_up_remove_release_dir "$new_rel_dir" || true; }
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 1
  fi

  if ! _agsbx_up_write_current_kv "$new_rel_id" "$prov_ver" "$cur_rel_id"; then
    agsbx_log_err "failed switching ${AGSBX_FILE_APP_CURRENT}; removing pending-switch marker"
    agsbx_fs_safe_remove_file "${AGSBX_FILE_APP_PENDING}" || true
    [ "$newly_installed" = 'yes' ] && { _agsbx_up_remove_release_dir "$new_rel_dir" || true; }
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 1
  fi

  # Run isolated child process `main.sh __selfcheck` with FD 8 & 9 closed (zero deadlock!)
  new_ver=$(_agsbx_up_run_isolated_selfcheck "$new_rel_dir") || sc_rc=$?
  if [ "$sc_rc" -ne 0 ]; then
    agsbx_log_warn "candidate release ${new_rel_id} failed isolated __selfcheck; rolling back app/current.kv to ${cur_rel_id}"
    if ! _agsbx_up_verify_release_dir "$cur_rel_dir" \
      || ! _agsbx_up_write_current_kv "$cur_rel_id" "$cur_ver" "$cur_prev_id"; then
      agsbx_log_err "CRITICAL: failed rolling back app/current.kv to ${cur_rel_id}; preserving ${AGSBX_FILE_APP_PENDING}"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_TX_ROLLBACK_PARTIAL:-5}"
    fi
    agsbx_fs_safe_remove_file "${AGSBX_FILE_APP_PENDING}" || {
      agsbx_log_err "rolled back app/current.kv to ${cur_rel_id}, but failed removing ${AGSBX_FILE_APP_PENDING}"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_TX_ROLLBACK_PARTIAL:-5}"
    }
    if [ "$newly_installed" = 'yes' ] && [ "$new_rel_id" != "$cur_prev_id" ]; then
      _agsbx_up_remove_release_dir "$new_rel_dir" || true
    fi
    agsbx_log_ok "rolled back Airgosbx management program to ${cur_rel_id}; proxy deployment untouched"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_TX_ROLLED_BACK:-4}"
  fi

  # Finalize verified switch: ensure exact selfchecked version, sync dev2 launcher, clear pending-switch, prune >2
  if [ "$new_ver" != "$prov_ver" ]; then
    _agsbx_up_write_current_kv "$new_rel_id" "$new_ver" "$cur_rel_id" || {
      agsbx_log_warn "unable to refresh display version in app/current.kv; keeping switched release ${new_rel_id}"
    }
  fi

  _agsbx_up_sync_launcher "${new_rel_dir}/launcher.sh" || {
    agsbx_log_warn "switched to ${new_rel_id}, but syncing launcher ${AGSBX_LAUNCHER_PATH} reported an error"
  }

  agsbx_fs_safe_remove_file "${AGSBX_FILE_APP_PENDING}" || {
    agsbx_log_err "switched to ${new_rel_id}, but failed removing ${AGSBX_FILE_APP_PENDING}"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  }

  _agsbx_up_prune_old_releases "$new_rel_id" "$cur_rel_id"

  agsbx_log_ok "Airgosbx management program updated: ${cur_rel_id} -> ${new_rel_id} (${new_ver})"
  agsbx_log_info "previous release ${cur_rel_id} retained for rollback; proxy deployment & secrets untouched"
  agsbx_summary_print_redacted 'update' || true

  [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
  return 0
}

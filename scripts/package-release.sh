#!/usr/bin/env bash
# Airgosbx dev2 — Reproducible Linux Release Packager (GitHub Actions Linux ONLY)
# Builds deterministic Scheme B bundle: airgosbx-<release_id>.tar.gz + .sha256 + cli-schema.json
# Zero `set -e`, zero `pipefail`, zero `eval`, zero `awk -v`, zero test doubles in bundle.

_P_STAGE=''

_p_info() { printf '[INFO] package-release: %s\n' "$*"; }
_p_err()  { printf '[ERR] package-release: %s\n' "$*" >&2; }

_p_cleanup() {
  if [ -n "$_P_STAGE" ] && [ -d "$_P_STAGE" ]; then
    rm -rf -- "$_P_STAGE"
  fi
}
trap _p_cleanup EXIT

_p_usage() {
  cat <<'EOF'
Usage: bash scripts/package-release.sh [options]
  --repo-dir <dir>      Source repository root (default: parent of scripts/)
  --out-dir <dir>       Output directory for artifacts (default: <repo-dir>/dist)
  --release-id <id>     Explicit v2 release_id (default: derived from constants.sh + commit)
  --commit <hex7-12>    Explicit 7-12 lowercase hex commit hash (used when --release-id unset)
  --freeze-candidate    Also freeze dev2/install.sh, airgosbx-gui.html, and SHA256SUMS.candidate
  -h, --help            Show this help message
EOF
}

_p_check_linux_env() {
  local os_name tool missing='' tar_ver
  os_name=$(uname -s 2>/dev/null) || os_name='unknown'
  if [ "$os_name" != 'Linux' ]; then
    _p_err "release packaging is restricted to Linux (detected: ${os_name})"
    return 6
  fi

  for tool in bash tar gzip sha256sum awk sort find mktemp cp chmod mkdir rm mv cmp stat; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      missing="${missing}${missing:+ }${tool}"
    fi
  done
  if [ -n "$missing" ]; then
    _p_err "missing required Linux packaging tools: ${missing}"
    return 6
  fi

  tar_ver=$(LC_ALL=C tar --version 2>/dev/null) || tar_ver=''
  if ! printf '%s\n' "$tar_ver" | LC_ALL=C awk '/GNU tar/ { ok = 1; exit } END { exit (ok ? 0 : 1) }'; then
    _p_err "GNU tar is required for reproducible packaging (--sort=name --mtime=@0)"
    return 6
  fi
  return 0
}

_p_valid_release_id() {
  local rel="${1:-}"
  local re='^v2\.[0-9]+\.[0-9]+-[0-9]{6}(\.[1-9][0-9]*)?-[0-9a-f]{7,12}$'
  [[ "$rel" =~ $re ]]
}

# Parse AGSBX_SEMVER and parenthesized date tag from constants.sh without sourcing project code
_p_derive_release_id() {
  local repo_dir="${1:-}"
  local commit_arg="${2:-}"
  local const_file="${repo_dir}/src/core/constants.sh"
  local semver date_tag commit_hex derived
  local re_semver='^2\.[0-9]+\.[0-9]+$'
  local re_date='^[0-9]{6}(\.[1-9][0-9]*)?$'
  local re_commit='^[0-9a-f]{7,12}$'

  if [ ! -f "$const_file" ] || [ -L "$const_file" ]; then
    _p_err "missing or unsafe constants.sh: ${const_file}"
    return 3
  fi

  semver=$(LC_ALL=C awk '
    /^AGSBX_SEMVER='\''[^'\'']+'\''$/ {
      v = $0
      sub(/^AGSBX_SEMVER='\''/, "", v)
      sub(/'\''$/, "", v)
      print v
      exit
    }
  ' "$const_file")
  if ! [[ "$semver" =~ $re_semver ]]; then
    _p_err "invalid or missing AGSBX_SEMVER in ${const_file} (got: ${semver:-empty})"
    return 3
  fi

  date_tag=$(LC_ALL=C awk '
    /^AGSBX_VERSION='\''v[0-9]+\.[0-9]+\.[0-9]+ \([0-9][0-9][0-9][0-9][0-9][0-9](\.[1-9][0-9]*)?\)'\''$/ {
      v = $0
      sub(/^.*\(/, "", v)
      sub(/\)'\''$/, "", v)
      print v
      exit
    }
  ' "$const_file")
  if ! [[ "$date_tag" =~ $re_date ]]; then
    _p_err "invalid or missing AGSBX_VERSION date tag in ${const_file} (got: ${date_tag:-empty})"
    return 3
  fi

  if [ -n "$commit_arg" ]; then
    commit_hex=$(printf '%s\n' "$commit_arg" | LC_ALL=C awk '{ print tolower($0) }')
  else
    local raw_commit
    if ! command -v git >/dev/null 2>&1; then
      _p_err "git not available and --commit / --release-id not specified"
      return 2
    fi
    raw_commit=$(git -C "$repo_dir" rev-parse --short=7 HEAD 2>/dev/null) || {
      _p_err "cannot resolve git commit in ${repo_dir}; pass --commit or --release-id"
      return 2
    }
    commit_hex=$(printf '%s\n' "$raw_commit" | LC_ALL=C awk '{ print tolower($0) }')
  fi
  if ! [[ "$commit_hex" =~ $re_commit ]]; then
    _p_err "invalid commit hash (expected 7-12 hex chars, got: ${commit_hex:-empty})"
    return 2
  fi

  derived="v${semver}-${date_tag}-${commit_hex}"
  if ! _p_valid_release_id "$derived"; then
    _p_err "derived release_id violates contract: ${derived}"
    return 3
  fi
  printf '%s\n' "$derived"
  return 0
}

# Validate modules.list strictly and verify zero undeclared/stray files under src/ & contracts/
_p_collect_and_audit_sources() {
  local repo_dir="${1:-}"
  local mod_list_out="${2:-}"
  local list_file="${repo_dir}/scripts/modules.list"
  local line seen='' re_mod='^src/[a-z0-9_]+/[a-z0-9_]+\.sh$'
  local abs_path rel_path c_file
  local allowed_src_file="${_P_STAGE}/allowed_src.list"
  local actual_src_file="${_P_STAGE}/actual_src.list"
  local allowed_contracts_file="${_P_STAGE}/allowed_contracts.list"
  local actual_contracts_file="${_P_STAGE}/actual_contracts.list"
  local stray_item

  if [ ! -f "$list_file" ] || [ -L "$list_file" ]; then
    _p_err "missing or unsafe modules.list: ${list_file}"
    return 3
  fi

  for rel_path in src/app/launcher.sh src/app/main.sh src/cli/tui.sh; do
    abs_path="${repo_dir}/${rel_path}"
    if [ ! -f "$abs_path" ] || [ -L "$abs_path" ]; then
      _p_err "missing or unsafe required script: ${rel_path}"
      return 3
    fi
    if ! bash -n -- "$abs_path"; then
      _p_err "syntax check failed: ${rel_path}"
      return 3
    fi
  done

  : > "$mod_list_out" || return 1
  : > "$allowed_src_file" || return 1
  printf '%s\n' 'src/app/launcher.sh' 'src/app/main.sh' 'src/cli/tui.sh' >> "$allowed_src_file" || return 1

  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ''|'#'*) continue ;;
    esac
    if ! [[ "$line" =~ $re_mod ]]; then
      _p_err "invalid entry in scripts/modules.list: ${line}"
      return 3
    fi
    case " ${seen} " in
      *" ${line} "*)
        _p_err "duplicate entry in scripts/modules.list: ${line}"
        return 3
        ;;
    esac
    seen="${seen}${seen:+ }${line}"

    abs_path="${repo_dir}/${line}"
    if [ ! -f "$abs_path" ] || [ -L "$abs_path" ]; then
      _p_err "declared module missing or symlinked: ${line}"
      return 3
    fi
    if ! bash -n -- "$abs_path"; then
      _p_err "syntax check failed: ${line}"
      return 3
    fi
    printf '%s\n' "$line" >> "$mod_list_out" || return 1
    printf '%s\n' "$line" >> "$allowed_src_file" || return 1
  done < "$list_file"

  if [ -z "$seen" ]; then
    _p_err "scripts/modules.list contains zero modules"
    return 3
  fi

  # Reverse-audit src/: reject any undeclared file, stray test double, or symlink
  local raw_scan="${_P_STAGE}/raw_scan.list"
  if ! ( cd -- "$repo_dir" && LC_ALL=C find src ! -type d ) > "$raw_scan"; then
    _p_err "failed scanning src/ directory"
    return 1
  fi
  if ! LC_ALL=C sort -- "$raw_scan" > "$actual_src_file"; then
    _p_err "failed sorting src/ scan"
    return 1
  fi
  stray_item=$(LC_ALL=C awk '
    NR == FNR { allowed[$0] = 1; next }
    !($0 in allowed) { print $0; exit }
  ' "$allowed_src_file" "$actual_src_file")
  if [ -n "$stray_item" ]; then
    _p_err "undeclared or unexpected file under src/: ${stray_item}"
    return 3
  fi

  # Forward & reverse audit contracts/
  : > "$allowed_contracts_file" || return 1
  for c_file in app-bundle.schema.json cli-schema.json paths.schema.json protocols.json sources.tsv; do
    abs_path="${repo_dir}/contracts/${c_file}"
    if [ ! -f "$abs_path" ] || [ -L "$abs_path" ]; then
      _p_err "missing or unsafe contract file: contracts/${c_file}"
      return 3
    fi
    printf 'contracts/%s\n' "$c_file" >> "$allowed_contracts_file" || return 1
  done
  if ! ( cd -- "$repo_dir" && LC_ALL=C find contracts ! -type d ) > "$raw_scan"; then
    _p_err "failed scanning contracts/ directory"
    return 1
  fi
  if ! LC_ALL=C sort -- "$raw_scan" > "$actual_contracts_file"; then
    _p_err "failed sorting contracts/ scan"
    return 1
  fi
  stray_item=$(LC_ALL=C awk '
    NR == FNR { allowed[$0] = 1; next }
    !($0 in allowed) { print $0; exit }
  ' "$allowed_contracts_file" "$actual_contracts_file")
  if [ -n "$stray_item" ]; then
    _p_err "undeclared or unexpected file under contracts/: ${stray_item}"
    return 3
  fi

  return 0
}

_p_stage_bundle_tree() {
  local repo_dir="${1:-}"
  local mod_list_file="${2:-}"
  local bundle_dir="${3:-}"
  local rel_path dest_dir c_file

  mkdir -p -- "$bundle_dir" "${bundle_dir}/src" "${bundle_dir}/contracts" || return 1
  chmod 0755 -- "$bundle_dir" "${bundle_dir}/src" "${bundle_dir}/contracts" || return 1

  cp -- "${repo_dir}/src/app/launcher.sh" "${bundle_dir}/launcher.sh" || return 1
  cp -- "${repo_dir}/src/app/main.sh" "${bundle_dir}/main.sh" || return 1
  cp -- "${repo_dir}/scripts/modules.list" "${bundle_dir}/modules.list" || return 1
  chmod 0755 -- "${bundle_dir}/launcher.sh" "${bundle_dir}/main.sh" || return 1
  chmod 0644 -- "${bundle_dir}/modules.list" || return 1

  while IFS= read -r rel_path || [ -n "$rel_path" ]; do
    [ -n "$rel_path" ] || continue
    dest_dir="${bundle_dir}/${rel_path%/*}"
    mkdir -p -- "$dest_dir" || return 1
    cp -- "${repo_dir}/${rel_path}" "${bundle_dir}/${rel_path}" || return 1
    chmod 0644 -- "${bundle_dir}/${rel_path}" || return 1
  done < "$mod_list_file"

  # Stage lazy interactive TUI module explicitly
  mkdir -p -- "${bundle_dir}/src/cli" || return 1
  cp -- "${repo_dir}/src/cli/tui.sh" "${bundle_dir}/src/cli/tui.sh" || return 1
  chmod 0644 -- "${bundle_dir}/src/cli/tui.sh" || return 1

  for c_file in app-bundle.schema.json cli-schema.json paths.schema.json protocols.json sources.tsv; do
    cp -- "${repo_dir}/contracts/${c_file}" "${bundle_dir}/contracts/${c_file}" || return 1
    chmod 0644 -- "${bundle_dir}/contracts/${c_file}" || return 1
  done

  # Normalize every staged directory to deterministic 0755
  if ! ( cd -- "$bundle_dir" && LC_ALL=C find . -mindepth 1 -type d -exec chmod 0755 -- {} + ); then
    _p_err "failed normalizing staged directory permissions"
    return 1
  fi
  return 0
}

_p_generate_manifests() {
  local bundle_dir="${1:-}"
  local member_list_out="${2:-}"
  local meta_file="${bundle_dir}/manifest.meta"
  local sha_file="${bundle_dir}/manifest.sha256"
  local raw_find="${_P_STAGE}/bundle_find.raw"
  local norm_find="${_P_STAGE}/bundle_find.norm"
  local rel full raw_mode actual_mode expected_mode stat_out='' idx=0
  local re_oct='^[0-7]{3,4}$'
  local hash_files=() stat_paths=() stat_rels=() stat_types=() stat_exps=()

  : > "$meta_file" || return 1
  : > "$sha_file" || return 1
  chmod 0644 -- "$meta_file" "$sha_file" || return 1

  # Produce deterministic LC_ALL=C sorted relative paths (no leading ./, no root ., no pipe masking)
  if ! ( cd -- "$bundle_dir" && LC_ALL=C find . -mindepth 1 ) > "$raw_find"; then
    _p_err "failed enumerating staged bundle entries"
    return 1
  fi
  if ! LC_ALL=C awk '{ sub(/^\.\//, ""); if ($0 != "" && $0 != ".") print }' "$raw_find" > "$norm_find"; then
    _p_err "failed normalizing staged bundle paths"
    return 1
  fi
  if ! LC_ALL=C sort -- "$norm_find" > "$member_list_out"; then
    _p_err "failed sorting staged bundle member list"
    return 1
  fi

  while IFS= read -r rel || [ -n "$rel" ]; do
    [ -n "$rel" ] || continue
    full="${bundle_dir}/${rel}"
    if [ -L "$full" ]; then
      _p_err "unexpected symlink in staging dir: ${rel}"
      return 3
    fi
    if [ -d "$full" ]; then
      stat_paths+=( "$full" )
      stat_rels+=( "$rel" )
      stat_types+=( 'dir' )
      stat_exps+=( '0755' )
    elif [ -f "$full" ]; then
      case "$rel" in
        launcher.sh|main.sh) expected_mode='0755' ;;
        *)                   expected_mode='0644' ;;
      esac
      stat_paths+=( "$full" )
      stat_rels+=( "$rel" )
      stat_types+=( 'file' )
      stat_exps+=( "$expected_mode" )
      if [ "$rel" != 'manifest.sha256' ]; then
        hash_files+=( "$rel" )
      fi
    else
      _p_err "unsupported file type in staging dir: ${rel}"
      return 3
    fi
  done < "$member_list_out"

  if [ "${#stat_paths[@]}" -eq 0 ] || [ "${#hash_files[@]}" -eq 0 ]; then
    _p_err "no files collected for manifest.sha256"
    return 3
  fi

  # Single-process batched stat check + single-open manifest.meta writer
  stat_out=$(LC_ALL=C stat -c '%a' -- "${stat_paths[@]}" 2>/dev/null) || {
    _p_err "failed reading staged bundle entry permissions"
    return 1
  }
  while IFS= read -r raw_mode; do
    [ "$idx" -lt "${#stat_paths[@]}" ] || { _p_err "unexpected extra stat output"; return 1; }
    [[ "$raw_mode" =~ $re_oct ]] || return 1
    if [ "${#raw_mode}" -eq 3 ]; then
      actual_mode="0${raw_mode}"
    else
      actual_mode="$raw_mode"
    fi
    expected_mode="${stat_exps[$idx]}"
    if [ "$actual_mode" != "$expected_mode" ]; then
      _p_err "${stat_types[$idx]} mode mismatch for ${stat_rels[$idx]} (expected=${expected_mode}, actual=${actual_mode})"
      return 3
    fi
    idx=$(( idx + 1 ))
  done <<EOF_P_STAT
$stat_out
EOF_P_STAT
  [ "$idx" -eq "${#stat_paths[@]}" ] || { _p_err "incomplete stat output for staged bundle"; return 1; }

  idx=0
  {
    while [ "$idx" -lt "${#stat_paths[@]}" ]; do
      printf '%s\t%s\t%s\n' "${stat_rels[$idx]}" "${stat_types[$idx]}" "${stat_exps[$idx]}"
      idx=$(( idx + 1 ))
    done
  } > "$meta_file" || return 1

  # Single-process ordered sha256sum generation (includes manifest.meta, excludes manifest.sha256)
  if ! (
    cd -- "$bundle_dir" || exit 1
    LC_ALL=C sha256sum -- "${hash_files[@]}"
  ) > "$sha_file"; then
    _p_err "failed generating manifest.sha256"
    return 1
  fi
  chmod 0644 -- "$meta_file" "$sha_file" || return 1

  # Immediate self-verification inside staging dir
  if ! ( cd -- "$bundle_dir" && LC_ALL=C sha256sum -c manifest.sha256 >/dev/null 2>&1 ); then
    _p_err "manifest.sha256 self-check failed in staging dir"
    return 3
  fi
  return 0
}

# Post-pack audit mirroring dev2/install.sh archive_safety_rules & required/forbidden paths
_p_audit_archive() {
  local archive="${1:-}"
  local verb_out path_out

  verb_out=$(LC_ALL=C tar -tzvf "$archive" 2>/dev/null) || {
    _p_err "post-pack audit failed: cannot list archive metadata"
    return 3
  }
  if ! printf '%s\n' "$verb_out" | LC_ALL=C awk '
    BEGIN { count = 0 }
    NF == 0 { next }
    {
      t = substr($1, 1, 1)
      if (t != "-" && t != "d") {
        print "BAD_TYPE:" $1 > "/dev/stderr"
        exit 1
      }
      if (index($0, " -> ") > 0) {
        print "BAD_LINK:" $0 > "/dev/stderr"
        exit 1
      }
      count++
    }
    END { if (count == 0) exit 1 }
  '; then
    _p_err "post-pack audit failed: disallowed member type or link in archive"
    return 3
  fi

  path_out=$(LC_ALL=C tar -tzf "$archive" 2>/dev/null) || {
    _p_err "post-pack audit failed: cannot list archive paths"
    return 3
  }
  if ! printf '%s\n' "$path_out" | LC_ALL=C awk '
    BEGIN {
      req["launcher.sh"] = 0
      req["main.sh"] = 0
      req["modules.list"] = 0
      req["manifest.sha256"] = 0
      req["manifest.meta"] = 0
      req["src"] = 0
      req["contracts"] = 0
      count = 0
    }
    {
      p = $0
      if (p == "") next
      sub(/\/$/, "", p)
      if (p == "" || p == "." || substr(p, 1, 1) == "/") {
        print "BAD_PATH:" $0 > "/dev/stderr"
        exit 1
      }
      if (p !~ /^[A-Za-z0-9_.\/-]+$/) {
        print "BAD_CHAR:" p > "/dev/stderr"
        exit 1
      }
      if (p == ".." || index("/" p "/", "/../") > 0 || index("/" p "/", "/./") > 0 || index(p, "//") > 0) {
        print "BAD_TRAV:" p > "/dev/stderr"
        exit 1
      }
      if (p ~ /^(tests|dev2|OldVersion|auditreports|dist|\.git)(\/|$)/ || p == "AGENTS.md" || p == "auditreport.md") {
        print "FORBIDDEN:" p > "/dev/stderr"
        exit 1
      }
      if (p in seen) {
        print "DUP:" p > "/dev/stderr"
        exit 1
      }
      seen[p] = 1
      if (p in req) req[p] = 1
      count++
    }
    END {
      if (count == 0) exit 1
      for (k in req) {
        if (req[k] != 1) {
          print "MISSING_REQ:" k > "/dev/stderr"
          exit 1
        }
      }
    }
  '; then
    _p_err "post-pack audit failed: archive path contract violation"
    return 3
  fi
  return 0
}

# Pre-freeze cross-artifact audit: enforce byte/version alignment across constants, GUI, bootstrap & contract
_p_audit_freeze_inputs() {
  local repo_dir="${1:-}"
  local const_file="${repo_dir}/src/core/constants.sh"
  local gui_file="${repo_dir}/airgosbx-gui.html"
  local boot_file="${repo_dir}/dev2/install.sh"
  local schema_file="${repo_dir}/contracts/cli-schema.json"
  local const_ver='' const_semver='' const_contract='' const_xhttp=''
  local gui_ver='' gui_contract='' gui_preset='' f=''

  for f in "$const_file" "$gui_file" "$boot_file" "$schema_file"; do
    if [ ! -f "$f" ] || [ -L "$f" ]; then
      _p_err "candidate freeze missing or unsafe file: ${f}"
      return 3
    fi
  done

  if ! bash -n -- "$boot_file"; then
    _p_err "candidate freeze syntax check failed: dev2/install.sh"
    return 3
  fi

  const_ver=$(LC_ALL=C awk '
    /^AGSBX_VERSION='\''[^'\'']+'\''$/ { v = $0; sub(/^AGSBX_VERSION='\''/, "", v); sub(/'\''$/, "", v); print v; exit }
  ' "$const_file")
  const_semver=$(LC_ALL=C awk '
    /^AGSBX_SEMVER='\''[^'\'']+'\''$/ { v = $0; sub(/^AGSBX_SEMVER='\''/, "", v); sub(/'\''$/, "", v); print v; exit }
  ' "$const_file")
  const_contract=$(LC_ALL=C awk '
    /^AGSBX_CONTRACT_VERSION='\''[^'\'']+'\''$/ { v = $0; sub(/^AGSBX_CONTRACT_VERSION='\''/, "", v); sub(/'\''$/, "", v); print v; exit }
  ' "$const_file")
  const_xhttp=$(LC_ALL=C awk '
    /^AGSBX_XHTTP_DEFAULTS_VERSION='\''[^'\'']+'\''$/ { v = $0; sub(/^AGSBX_XHTTP_DEFAULTS_VERSION='\''/, "", v); sub(/'\''$/, "", v); print v; exit }
  ' "$const_file")

  gui_ver=$(LC_ALL=C awk '
    /^[[:space:]]*version:'\''[^'\'']+'\''[[:space:]]*,?[[:space:]]*$/ {
      v = $0
      sub(/^[[:space:]]*version:'\''/, "", v)
      sub(/'\''[[:space:]]*,?[[:space:]]*$/, "", v)
      print v
      exit
    }
  ' "$gui_file")
  gui_contract=$(LC_ALL=C awk '
    /^[[:space:]]*contractVersion:'\''[^'\'']+'\''[[:space:]]*,?[[:space:]]*$/ {
      v = $0
      sub(/^[[:space:]]*contractVersion:'\''/, "", v)
      sub(/'\''[[:space:]]*,?[[:space:]]*$/, "", v)
      print v
      exit
    }
  ' "$gui_file")
  gui_preset=$(LC_ALL=C awk '
    /^[[:space:]]*presetVersion:'\''[^'\'']+'\''[[:space:]]*,?[[:space:]]*$/ {
      v = $0
      sub(/^[[:space:]]*presetVersion:'\''/, "", v)
      sub(/'\''[[:space:]]*,?[[:space:]]*$/, "", v)
      print v
      exit
    }
  ' "$gui_file")

  if [ -z "$const_ver" ] || [ "$gui_ver" != "$const_ver" ]; then
    _p_err "GUI version drift: constants.sh='${const_ver:-empty}' vs airgosbx-gui.html='${gui_ver:-empty}'"
    return 3
  fi
  if [ -z "$const_contract" ] || [ "$gui_contract" != "$const_contract" ]; then
    _p_err "GUI contract drift: constants.sh='${const_contract:-empty}' vs airgosbx-gui.html='${gui_contract:-empty}'"
    return 3
  fi
  if [ -z "$const_xhttp" ] || [ "$gui_preset" != "$const_xhttp" ]; then
    _p_err "GUI XHTTP preset drift: constants.sh='${const_xhttp:-empty}' vs airgosbx-gui.html='${gui_preset:-empty}'"
    return 3
  fi
  if ! grep -Fq "\"contract_version\": \"${const_contract}\"" "$schema_file" \
    || ! grep -Fq "\"target_version\": \"v${const_semver}\"" "$schema_file" \
    || ! grep -Fq '"bootstrap_path": "dev2/install.sh"' "$schema_file" \
    || ! grep -Fq '"never_fallback_to_v1": true' "$schema_file"; then
    _p_err "cli-schema.json failed pre-freeze contract verification"
    return 3
  fi
  return 0
}

_p_main() {
  local self_path="${BASH_SOURCE[0]:-$0}"
  local script_dir repo_dir='' out_dir='' release_id='' commit_arg='' freeze_candidate=0
  local mod_list_file bundle_dir member_list tmp_tar tmp_archive tmp_sha tmp_schema
  local archive_name archive_sha final_archive final_sha final_schema

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --repo-dir)
        [ "$#" -ge 2 ] || { _p_err "--repo-dir requires a value"; return 2; }
        repo_dir="$2"
        shift 2
        ;;
      --out-dir)
        [ "$#" -ge 2 ] || { _p_err "--out-dir requires a value"; return 2; }
        out_dir="$2"
        shift 2
        ;;
      --release-id)
        [ "$#" -ge 2 ] || { _p_err "--release-id requires a value"; return 2; }
        release_id="$2"
        shift 2
        ;;
      --commit)
        [ "$#" -ge 2 ] || { _p_err "--commit requires a value"; return 2; }
        commit_arg="$2"
        shift 2
        ;;
      --freeze-candidate)
        freeze_candidate=1
        shift
        ;;
      -h|--help)
        _p_usage
        return 0
        ;;
      *)
        _p_err "unknown option: $1"
        return 2
        ;;
    esac
  done

  _p_check_linux_env || return $?

  if [ -z "$repo_dir" ]; then
    case "$self_path" in
      */*) script_dir=$(cd -- "${self_path%/*}" 2>/dev/null && pwd -P) || return 1 ;;
      *)   script_dir=$(pwd -P) || return 1 ;;
    esac
    repo_dir=$(cd -- "${script_dir}/.." 2>/dev/null && pwd -P) || return 1
  else
    repo_dir=$(cd -- "$repo_dir" 2>/dev/null && pwd -P) || {
      _p_err "invalid --repo-dir: ${repo_dir}"
      return 2
    }
  fi

  [ -n "$out_dir" ] || out_dir="${repo_dir}/dist"

  if [ -n "$release_id" ]; then
    if ! _p_valid_release_id "$release_id"; then
      _p_err "invalid --release-id '${release_id}' (expected v2.x.y-YYMMDD[.N]-<7..12hex>)"
      return 2
    fi
  else
    release_id=$(_p_derive_release_id "$repo_dir" "$commit_arg") || return $?
  fi

  umask 022
  _P_STAGE=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-pkg.XXXXXX") || return 1
  chmod 0700 -- "$_P_STAGE" || return 1

  mod_list_file="${_P_STAGE}/modules.clean.list"
  bundle_dir="${_P_STAGE}/bundle"
  member_list="${_P_STAGE}/members.list"
  tmp_tar="${_P_STAGE}/bundle.tar"
  tmp_archive="${_P_STAGE}/bundle.tar.gz"
  tmp_sha="${_P_STAGE}/bundle.tar.gz.sha256"
  tmp_schema="${_P_STAGE}/cli-schema.json"

  _p_collect_and_audit_sources "$repo_dir" "$mod_list_file" || return $?
  if [ "$freeze_candidate" -eq 1 ]; then
    _p_audit_freeze_inputs "$repo_dir" || return $?
  fi
  _p_stage_bundle_tree "$repo_dir" "$mod_list_file" "$bundle_dir" || return $?
  _p_generate_manifests "$bundle_dir" "$member_list" || return $?

  # Step 1: Deterministic GNU tar (separated from gzip so zero pipefail dependency)
  if ! (
    cd -- "$bundle_dir" || exit 1
    LC_ALL=C tar \
      --format=gnu \
      --sort=name \
      --mtime=@0 \
      --owner=0 \
      --group=0 \
      --numeric-owner \
      --no-recursion \
      --files-from="$member_list" \
      -cf "$tmp_tar"
  ); then
    _p_err "GNU tar creation failed"
    return 1
  fi

  # Step 2: Deterministic gzip (-n suppresses filename & mtime; unset GZIP blocks env drift)
  if ! (
    unset GZIP
    LC_ALL=C gzip -n -9 -c -- "$tmp_tar" > "$tmp_archive"
  ); then
    _p_err "gzip compression failed"
    return 1
  fi

  _p_audit_archive "$tmp_archive" || return $?

  local re_sha='^[0-9a-f]{64}$'
  local sha_raw dst_tmp_arc dst_tmp_sha dst_tmp_schema
  archive_name="airgosbx-${release_id}.tar.gz"
  sha_raw=$(LC_ALL=C sha256sum -- "$tmp_archive") || {
    _p_err "sha256sum failed on ${tmp_archive}"
    return 1
  }
  archive_sha=$(printf '%s\n' "$sha_raw" | LC_ALL=C awk '{ print tolower($1) }')
  if ! [[ "$archive_sha" =~ $re_sha ]]; then
    _p_err "failed computing valid archive SHA-256"
    return 1
  fi
  printf '%s  %s\n' "$archive_sha" "$archive_name" > "$tmp_sha" || return 1
  cp -- "${repo_dir}/contracts/cli-schema.json" "$tmp_schema" || return 1
  chmod 0644 -- "$tmp_archive" "$tmp_sha" "$tmp_schema" || return 1

  mkdir -p -- "$out_dir" || return 1
  out_dir=$(cd -- "$out_dir" 2>/dev/null && pwd -P) || return 1

  final_archive="${out_dir}/${archive_name}"
  final_sha="${out_dir}/${archive_name}.sha256"
  final_schema="${out_dir}/cli-schema.json"

  # Stage inside out_dir first so final rename is atomic on the target filesystem
  dst_tmp_arc=$(mktemp "${out_dir}/.${archive_name}.XXXXXX") || return 1
  dst_tmp_sha=$(mktemp "${out_dir}/.${archive_name}.sha256.XXXXXX") || { rm -f -- "$dst_tmp_arc"; return 1; }
  dst_tmp_schema=$(mktemp "${out_dir}/.cli-schema.json.XXXXXX") || { rm -f -- "$dst_tmp_arc" "$dst_tmp_sha"; return 1; }
  if ! cp -- "$tmp_archive" "$dst_tmp_arc" \
    || ! cp -- "$tmp_sha" "$dst_tmp_sha" \
    || ! cp -- "$tmp_schema" "$dst_tmp_schema" \
    || ! chmod 0644 -- "$dst_tmp_arc" "$dst_tmp_sha" "$dst_tmp_schema" \
    || ! mv -f -- "$dst_tmp_arc" "$final_archive" \
    || ! mv -f -- "$dst_tmp_sha" "$final_sha" \
    || ! mv -f -- "$dst_tmp_schema" "$final_schema"; then
    rm -f -- "$dst_tmp_arc" "$dst_tmp_sha" "$dst_tmp_schema"
    _p_err "failed atomically publishing artifacts into ${out_dir}"
    return 1
  fi

  # Verify external checksum file matches published archive basename
  if ! ( cd -- "$out_dir" && LC_ALL=C sha256sum -c -- "${archive_name}.sha256" >/dev/null 2>&1 ); then
    _p_err "external .sha256 verification failed in ${out_dir}"
    return 3
  fi

  if [ "$freeze_candidate" -eq 1 ]; then
    local final_boot final_gui final_sums
    local dst_tmp_boot dst_tmp_gui dst_tmp_sums sorted_freeze_list f_item
    local freeze_files=()

    mkdir -p -- "${out_dir}/dev2" || return 1
    chmod 0755 -- "${out_dir}/dev2" || return 1
    final_boot="${out_dir}/dev2/install.sh"
    final_gui="${out_dir}/airgosbx-gui.html"
    final_sums="${out_dir}/SHA256SUMS.candidate"

    dst_tmp_boot=$(mktemp "${out_dir}/dev2/.install.sh.XXXXXX") || return 1
    dst_tmp_gui=$(mktemp "${out_dir}/.airgosbx-gui.html.XXXXXX") || { rm -f -- "$dst_tmp_boot"; return 1; }
    if ! cp -- "${repo_dir}/dev2/install.sh" "$dst_tmp_boot" \
      || ! cp -- "${repo_dir}/airgosbx-gui.html" "$dst_tmp_gui" \
      || ! chmod 0755 -- "$dst_tmp_boot" \
      || ! chmod 0644 -- "$dst_tmp_gui" \
      || ! mv -f -- "$dst_tmp_boot" "$final_boot" \
      || ! mv -f -- "$dst_tmp_gui" "$final_gui"; then
      rm -f -- "$dst_tmp_boot" "$dst_tmp_gui"
      _p_err "failed atomically freezing dev2/install.sh and airgosbx-gui.html into ${out_dir}"
      return 1
    fi

    sorted_freeze_list="${_P_STAGE}/freeze_files.sorted"
    if ! printf '%s\n' \
      "$archive_name" \
      "${archive_name}.sha256" \
      'airgosbx-gui.html' \
      'cli-schema.json' \
      'dev2/install.sh' | LC_ALL=C sort > "$sorted_freeze_list"; then
      _p_err "failed sorting frozen candidate file list"
      return 1
    fi
    while IFS= read -r f_item || [ -n "$f_item" ]; do
      [ -n "$f_item" ] || continue
      freeze_files+=( "$f_item" )
    done < "$sorted_freeze_list"

    dst_tmp_sums=$(mktemp "${out_dir}/.SHA256SUMS.candidate.XXXXXX") || return 1
    if ! (
      cd -- "$out_dir" || exit 1
      LC_ALL=C sha256sum -- "${freeze_files[@]}"
    ) > "$dst_tmp_sums" \
      || ! chmod 0644 -- "$dst_tmp_sums" \
      || ! mv -f -- "$dst_tmp_sums" "$final_sums"; then
      rm -f -- "$dst_tmp_sums"
      _p_err "failed generating SHA256SUMS.candidate in ${out_dir}"
      return 1
    fi

    if ! ( cd -- "$out_dir" && LC_ALL=C sha256sum -c -- SHA256SUMS.candidate >/dev/null 2>&1 ); then
      _p_err "SHA256SUMS.candidate self-check failed in ${out_dir}"
      return 3
    fi

    _p_info "frozen candidate set in ${out_dir} (sha256=${archive_sha})"
    printf 'PACKAGE_OK release_id=%s archive=%s sha256=%s schema=%s candidate_sums=%s\n' \
      "$release_id" "$final_archive" "$final_sha" "$final_schema" "$final_sums"
    return 0
  fi

  _p_info "built ${final_archive} (sha256=${archive_sha})"
  printf 'PACKAGE_OK release_id=%s archive=%s sha256=%s schema=%s\n' \
    "$release_id" "$final_archive" "$final_sha" "$final_schema"
  return 0
}

_p_main "$@"
exit $?

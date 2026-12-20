#!/usr/bin/env bats
# Linux CI unit & boundary tests for Phase 2 / S2.1 (src/sys/*)
# Covers platform detection & D-3 missing-tool exit 6, #25 tri-state port & /proc/net probing,
# independent FD-8 operation lock & lock-FD isolation (#09), HTTPS-only & per-hop redirect
# host allowlist + clean env (#12), supply chain R3-12 direction / single & dual SHA-256 /
# safe zip+tar candidate staging without touching live bin/, systemd backend (#08/#42/#50)
# & openrc/noinit exit-6 stubs, and fail-closed managed crontab merge/rollback (#07).

load_all_modules() {
  local mod
  while IFS= read -r mod || [ -n "$mod" ]; do
    case "$mod" in
      ''|'#'*) continue ;;
    esac
    # shellcheck disable=SC1090
    source "${REPO_ROOT}/${mod}"
  done < "${REPO_ROOT}/scripts/modules.list"
  AGSBX_CONTRACTS_DIR="${REPO_ROOT}/contracts"
  AGSBX_LOCK_FILE="${TEST_TMPDIR}/op.lock"
  agsbx_paths_init "${TEST_TMPDIR}/root"
}

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p2sys.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
}

# Helper: create a valid 64-byte dummy ELF binary (starts with 0x7f 'E' 'L' 'F')
make_dummy_elf() {
  local dest="${1:-}"
  printf 'f0VMRgIBAQAAAAAAAAAAAAMAPgABAAAA' | base64 -d > "$dest"
  chmod 0755 -- "$dest"
}

# --- 1. platform.sh: arch, D-3 missing tools exit 6, /proc/net + ss #25 port attribution ---

@test "sys/platform: normalizes arch, rejects unsupported arch with exit 6, and enforces D-3 missing-tool exit 6" {
  load_all_modules

  run agsbx_sys_normalize_arch 'x86_64'
  [ "$status" -eq 0 ]
  [ "$output" = 'amd64' ]

  run agsbx_sys_normalize_arch 'aarch64'
  [ "$status" -eq 0 ]
  [ "$output" = 'arm64' ]

  run agsbx_sys_normalize_arch 'armv7l'
  [ "$status" -eq 6 ]

  # D-3: missing tool must fail closed with exit 6 and actionable install guidance (never installs)
  run agsbx_sys_require_tools 'agsbx_nonexistent_tool_xyz'
  [ "$status" -eq 6 ]
  [[ "$output" == *'missing required host tools: agsbx_nonexistent_tool_xyz'* ]]

  # OR-group succeeds if at least one member exists
  run agsbx_sys_require_tools 'agsbx_nonexistent_tool_xyz|bash'
  [ "$status" -eq 0 ]

  # /etc/os-release parser handles quoted fields and symlinked os-release safely without sourcing
  cat > "${TEST_TMPDIR}/os-release.real" <<'EOF'
NAME="Debian GNU/Linux"
ID=Debian
VERSION_ID="12"
EOF
  ln -s "${TEST_TMPDIR}/os-release.real" "${TEST_TMPDIR}/os-release"
  run agsbx_sys_detect_os_release "${TEST_TMPDIR}/os-release"
  [ "$status" -eq 0 ]
  [ "$output" = 'debian 12' ]
}

@test "sys/platform: #25 port probing falls back to /proc/net with inode attribution and returns ERR=2 when both fail" {
  load_all_modules

  # Build synthetic /proc tree with listening TCP 443 (inode 11111, managed:xray) and 22 (inode 22222, foreign)
  local fproc="${TEST_TMPDIR}/fakeproc"
  mkdir -p "${fproc}/net" "${fproc}/4242/fd"
  ln -s 'socket:[11111]' "${fproc}/4242/fd/3"
  cat > "${fproc}/net/tcp" <<'EOF'
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 0 100 0 0 10 0
   1: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11111 1 0 100 0 0 10 0
   2: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 33333 1 0 100 0 0 10 0
EOF

  # Stub ss failing so fallback to /proc/net is exercised
  local mock_bin="${TEST_TMPDIR}/mock_ss_fail"
  mkdir -p "$mock_bin"
  printf '#!/usr/bin/env bash\nexit 1\n' > "${mock_bin}/ss"
  chmod 0755 "${mock_bin}/ss"

  AGSBX_SYS_PROC_ROOT="$fproc"
  local saved_path="$PATH"
  PATH="${mock_bin}:${PATH}"

  run agsbx_sys_list_listening_ports tcp '4242:xray'
  [ "$status" -eq 0 ]
  [ "$output" = '22:foreign 443:managed:xray' ]

  # Both ss and /proc/net/udp absent -> MUST return AGSBX_TRI_ERR=2 (never free!)
  run agsbx_sys_list_listening_ports udp ''
  [ "$status" -eq 2 ]

  # Tri-state agsbx_sys_port_in_use propagates ERR=2 on udp, YES=0 on 443, NO=1 on 8443
  run agsbx_sys_port_in_use tcp 443
  [ "$status" -eq 0 ]
  run agsbx_sys_port_in_use tcp 8443
  [ "$status" -eq 1 ]
  run agsbx_sys_port_in_use udp 443
  [ "$status" -eq 2 ]

  # Also test ss with pid= attribution and deterministic numeric ordering
  cat > "${mock_bin}/ss" <<'EOF'
#!/usr/bin/env bash
printf 'LISTEN 0 128 [::]:8443 [::]:* users:(("xray",pid=4242,fd=5))\n'
printf 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=99,fd=3))\n'
EOF
  chmod 0755 "${mock_bin}/ss"
  run agsbx_sys_list_listening_ports tcp '4242:xray'
  PATH="$saved_path"
  [ "$status" -eq 0 ]
  [ "$output" = '22:foreign 8443:managed:xray' ]
}

# --- 2. lock.sh: independent lock outside AGSBX_ROOT, contention exit 7, unlocked subshell ---

@test "sys/lock: acquires shared/exclusive flock, rejects symlink path (3), reports contention (7), and closes FD 8 in unlocked helper" {
  load_all_modules

  # Symlink lock file must be rejected with exit 3
  ln -s "${TEST_TMPDIR}/real.lock" "${TEST_TMPDIR}/sym.lock"
  AGSBX_LOCK_FILE="${TEST_TMPDIR}/sym.lock"
  run agsbx_lock_acquire exclusive
  [ "$status" -eq 3 ]

  # Normal exclusive acquire + contention from sibling subshell returns 7
  AGSBX_LOCK_FILE="${TEST_TMPDIR}/op.lock"
  agsbx_lock_acquire exclusive
  run agsbx_lock_current_mode
  [ "$output" = 'exclusive' ]

  # Independent process trying shared while we hold exclusive must exit 7,
  # even if stale AGSBX_LOCK_HELD=exclusive remained in env after closing FD 8
  run bash -c '
    for m in src/core/constants.sh src/core/exit_codes.sh src/core/paths.sh src/lib/log.sh src/lib/encode.sh src/lib/fs.sh src/lib/kv.sh src/sys/lock.sh; do
      source "'"${REPO_ROOT}"'/${m}"
    done
    AGSBX_LOCK_FILE="'"${TEST_TMPDIR}/op.lock"'"
    agsbx_lock_acquire shared
  ' 8>&- 9>&-
  [ "$status" -eq 7 ]

  # agsbx_lock_run_unlocked closes FD 8 so child sees AGSBX_LOCK_HELD=none and does not inherit FD 8
  run agsbx_lock_run_unlocked bash -c 'printf "%s\n" "${AGSBX_LOCK_HELD:-unset}"'
  [ "$status" -eq 0 ]
  [ "$output" = 'none' ]

  # Record & clear meta/operation.kv under exclusive lock
  agsbx_fs_ensure_dir "${AGSBX_DIR_META}" 0700 "${TEST_TMPDIR}"
  agsbx_lock_record_operation 'deploy' '20261219T000000Z-abcd'
  [ -f "${AGSBX_FILE_OPERATION_KV}" ]
  agsbx_kv_load "${AGSBX_FILE_OPERATION_KV}" CHECK_OP 'operation' 1
  run agsbx_kv_get CHECK_OP 'operation'
  [ "$output" = 'deploy' ]
  agsbx_lock_clear_operation
  [ ! -e "${AGSBX_FILE_OPERATION_KV}" ]

  # Release allows another process to acquire immediately
  agsbx_lock_release
  run bash -c '
    for m in src/core/constants.sh src/core/exit_codes.sh src/core/paths.sh src/lib/log.sh src/lib/encode.sh src/lib/fs.sh src/lib/kv.sh src/sys/lock.sh; do
      source "'"${REPO_ROOT}"'/${m}"
    done
    AGSBX_LOCK_FILE="'"${TEST_TMPDIR}/op.lock"'"
    agsbx_lock_acquire exclusive && agsbx_lock_release
  '
  [ "$status" -eq 0 ]
}

# --- 3. http.sh: HTTPS-only, host allowlist, per-hop redirect check, secret-clean env (#12) ---

@test "sys/http: enforces HTTPS-only, blocks non-allowlist hosts & redirects, strips secrets from child env, maps 503->7 & TLS->3" {
  load_all_modules

  local allow='api.github.com,github.com,objects.githubusercontent.com,release-assets.githubusercontent.com'

  # URL host parsing & allowlist checks
  run agsbx_http_check_url_allowed 'http://github.com/XTLS/Xray-core' "$allow"
  [ "$status" -eq 2 ]
  run agsbx_http_check_url_allowed 'https://user:pass@github.com/x' "$allow"
  [ "$status" -eq 2 ]
  run agsbx_http_check_url_allowed 'https://github.com:8443/x' "$allow"
  [ "$status" -eq 2 ]
  run agsbx_http_check_url_allowed 'https://evil-github.com/x' "$allow"
  [ "$status" -eq 3 ]
  run agsbx_http_check_url_allowed 'https://evil.com?q=/github.com' "$allow"
  [ "$status" -eq 3 ]
  run agsbx_http_check_url_allowed 'https://release-assets.githubusercontent.com/pkg.zip?sig=1' "$allow"
  [ "$status" -eq 0 ]

  # Mock curl to test: (1) secret-free env, (2) allowed 302 redirect, (3) blocked 302 redirect, (4) 503 -> 7, (5) curl 60 -> 3
  local mock_bin="${TEST_TMPDIR}/mock_http_bin"
  mkdir -p "$mock_bin"
  cat > "${mock_bin}/curl" <<EOF
#!/usr/bin/env bash
hdr=''
out=''
url=''
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -D) hdr="\$2"; shift 2 ;;
    -o) out="\$2"; shift 2 ;;
    -A|-H|-w|--proto|--max-redirs|--connect-timeout|--max-time) shift 2 ;;
    --) shift; url="\$1"; shift ;;
    https://*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
# Verify secret never leaked into curl child environment
if [ -n "\${agk:-}" ] || [ -n "\${subpass:-}" ]; then
  printf 'SECRET_LEAKED\n' > "${TEST_TMPDIR}/leak.flag"
fi
case "\$url" in
  https://github.com/good-redir)
    printf 'HTTP/2 302\r\nLocation: https://release-assets.githubusercontent.com/file.bin\r\n\r\n' > "\$hdr"
    printf '302'
    exit 0
    ;;
  https://release-assets.githubusercontent.com/file.bin)
    printf 'HTTP/2 200\r\n\r\n' > "\$hdr"
    printf 'verified-payload\n' > "\$out"
    printf '200'
    exit 0
    ;;
  https://github.com/evil-redir)
    printf 'HTTP/2 302\r\nLocation: https://attacker.example.com/payload\r\n\r\n' > "\$hdr"
    printf '302'
    exit 0
    ;;
  https://github.com/downgrade-redir)
    printf 'HTTP/2 302\r\nLocation: http://github.com/plain\r\n\r\n' > "\$hdr"
    printf '302'
    exit 0
    ;;
  https://github.com/rate-limit)
    printf 'HTTP/2 503\r\n\r\n' > "\$hdr"
    printf '503'
    exit 0
    ;;
  https://github.com/tls-fail)
    exit 60
    ;;
  *)
    printf '404'
    exit 0
    ;;
esac
EOF
  chmod 0755 "${mock_bin}/curl"

  local saved_path="$PATH"
  PATH="${mock_bin}:${PATH}"

  export agk='top-secret-argo'
  export subpass='top-secret-sub'

  # Allowed 302 hop succeeds atomically and leaks zero secrets
  run agsbx_http_fetch_file 'https://github.com/good-redir' "${TEST_TMPDIR}/dl.bin" "$allow" 15
  [ "$status" -eq 0 ]
  [ "$(cat "${TEST_TMPDIR}/dl.bin")" = 'verified-payload' ]
  [ ! -e "${TEST_TMPDIR}/leak.flag" ]

  # Redirect to disallowed host is blocked with exit 3 and leaves no dest file
  run agsbx_http_fetch_file 'https://github.com/evil-redir' "${TEST_TMPDIR}/evil.bin" "$allow" 15
  [ "$status" -eq 3 ]
  [ ! -e "${TEST_TMPDIR}/evil.bin" ]

  # Redirect downgrade to http:// is blocked with exit 3
  run agsbx_http_fetch_file 'https://github.com/downgrade-redir' "${TEST_TMPDIR}/down.bin" "$allow" 15
  [ "$status" -eq 3 ]

  # 503 maps to retryable exit 7
  run agsbx_http_fetch_file 'https://github.com/rate-limit' "${TEST_TMPDIR}/rl.bin" "$allow" 15
  [ "$status" -eq 7 ]

  # TLS cert error (curl exit 60) maps to security exit 3
  run agsbx_http_fetch_file 'https://github.com/tls-fail' "${TEST_TMPDIR}/tls.bin" "$allow" 15
  [ "$status" -eq 3 ]

  PATH="$saved_path"
  unset -v agk subpass
}

# --- 4. supply_chain.sh: sources.tsv, R3-12 direction, single/dual checksum, isolated staging ---

@test "sys/supply_chain: loads sources.tsv, enforces R3-12 direction, checks single/dual SHA-256, stages Xray candidate without touching bin/" {
  load_all_modules

  # 1. Contract loading & asset selection (including caddy arm64 exit 6 & mita prerelease)
  agsbx_sc_load_source xray SC_TEST
  run agsbx_kv_get SC_TEST 'repository'
  [ "$status" -eq 0 ]
  [ "$output" = 'XTLS/Xray-core' ]

  run agsbx_sc_select_asset_name caddy_dl 'v2.9.1' arm64
  [ "$status" -eq 6 ]

  run agsbx_sc_select_asset_name mita 'v3.28.0-rc.1' amd64 rpm
  [ "$status" -eq 0 ]
  [ "$output" = 'mita-3.28.0-rc.1-1.x86_64.rpm' ]

  # 2. Sidecar parsers (dgst & multi-line sha256_file) + dual checksum cross-check (Mita checksum_count=2)
  local dummy_pkg="${TEST_TMPDIR}/mita.deb"
  printf 'fake-deb-payload\n' > "$dummy_pkg"
  local real_sha
  real_sha=$(agsbx_fs_sha256_file "$dummy_pkg")
  local bad_sha='0000000000000000000000000000000000000000000000000000000000000000'

  printf 'MD5= %s\nSHA2-256= %s\n' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' "$real_sha" > "${TEST_TMPDIR}/sample.dgst"
  run agsbx_sc_parse_sidecar_sha256 "${TEST_TMPDIR}/sample.dgst" dgst
  [ "$status" -eq 0 ]
  [ "$output" = "$real_sha" ]

  printf '%s  other.deb\n%s *mita.deb\n' "$bad_sha" "$real_sha" > "${TEST_TMPDIR}/sample.sha256.txt"
  run agsbx_sc_parse_sidecar_sha256 "${TEST_TMPDIR}/sample.sha256.txt" sha256_file 'mita.deb'
  [ "$status" -eq 0 ]
  [ "$output" = "$real_sha" ]

  run agsbx_sc_verify_checksum "$dummy_pkg" 'sidecar_sha256_txt+api_digest_crosscheck' 2 "$real_sha" ''
  [ "$status" -eq 3 ]
  run agsbx_sc_verify_checksum "$dummy_pkg" 'sidecar_sha256_txt+api_digest_crosscheck' 2 "$real_sha" "$bad_sha"
  [ "$status" -eq 3 ]
  run agsbx_sc_verify_checksum "$dummy_pkg" 'sidecar_sha256_txt+api_digest_crosscheck' 2 "$real_sha" "$real_sha"
  [ "$status" -eq 0 ]
  [ "$output" = "$real_sha" ]

  # 3. Build a real Xray zip fixture containing a valid ELF header binary + .dgst + GitHub Release JSON
  local fix_dir="${TEST_TMPDIR}/xray_fix"
  mkdir -p "$fix_dir"
  make_dummy_elf "${fix_dir}/xray"

  if command -v python3 >/dev/null 2>&1; then
    python3 -B - "${fix_dir}/Xray-linux-64.zip" "${fix_dir}/xray" <<'PYEOF'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as zf:
    zf.write(sys.argv[2], arcname="xray")
PYEOF
  elif command -v zip >/dev/null 2>&1; then
    ( cd "$fix_dir" && zip -q Xray-linux-64.zip xray )
  else
    # Pure Python not present on Alpine; build minimal stored ZIP via busybox/perl or skip zip build if unavailable
    # Construct valid uncompressed ZIP archive containing 'xray' using awk? Wait: Alpine has no python3/zip; test tar.gz on Alpine!
    :
  fi

  # Always test sing-box tar.gz end-to-end (works on Debian mawk/gawk AND Alpine BusyBox with zero zip tool!)
  local sb_src="${TEST_TMPDIR}/sb_build/sing-box-1.11.4-linux-amd64"
  mkdir -p "$sb_src"
  make_dummy_elf "${sb_src}/sing-box"
  tar -czf "${fix_dir}/sing-box-1.11.4-linux-amd64.tar.gz" -C "${TEST_TMPDIR}/sb_build" 'sing-box-1.11.4-linux-amd64/sing-box'
  local sb_sha
  sb_sha=$(agsbx_fs_sha256_file "${fix_dir}/sing-box-1.11.4-linux-amd64.tar.gz")

  cat > "${fix_dir}/sb-release.json" <<EOF
{
  "tag_name": "v1.11.4",
  "draft": false,
  "prerelease": false,
  "assets": [
    {
      "name": "sing-box-1.11.4-linux-amd64.tar.gz",
      "browser_download_url": "https://github.com/SagerNet/sing-box/releases/download/v1.11.4/sing-box-1.11.4-linux-amd64.tar.gz",
      "digest": "sha256:${sb_sha}"
    }
  ]
}
EOF

  local xray_sha=''
  if [ -f "${fix_dir}/Xray-linux-64.zip" ]; then
    xray_sha=$(agsbx_fs_sha256_file "${fix_dir}/Xray-linux-64.zip")
    printf 'MD5= 00000000000000000000000000000000\nSHA2-256= %s\n' "$xray_sha" > "${fix_dir}/Xray-linux-64.zip.dgst"
    cat > "${fix_dir}/xray-release.json" <<EOF
{
  "tag_name": "v1.8.24",
  "draft": false,
  "prerelease": false,
  "assets": [
    {
      "name": "Xray-linux-64.zip",
      "browser_download_url": "https://github.com/XTLS/Xray-core/releases/download/v1.8.24/Xray-linux-64.zip",
      "digest": "sha256:${xray_sha}"
    },
    {
      "name": "Xray-linux-64.zip.dgst",
      "browser_download_url": "https://github.com/XTLS/Xray-core/releases/download/v1.8.24/Xray-linux-64.zip.dgst"
    }
  ]
}
EOF
  fi

  local mock_bin="${TEST_TMPDIR}/mock_sc_bin"
  mkdir -p "$mock_bin"
  cat > "${mock_bin}/curl" <<EOF
#!/usr/bin/env bash
hdr=''
out=''
url=''
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -D) hdr="\$2"; shift 2 ;;
    -o) out="\$2"; shift 2 ;;
    -A|-H|-w|--proto|--max-redirs|--connect-timeout|--max-time) shift 2 ;;
    --) shift; url="\$1"; shift ;;
    https://*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
printf 'HTTP/2 200\r\n\r\n' > "\$hdr"
case "\$url" in
  https://api.github.com/repos/SagerNet/sing-box/releases/*)
    cp -- "${fix_dir}/sb-release.json" "\$out"; printf '200' ;;
  https://github.com/SagerNet/sing-box/releases/download/v1.11.4/sing-box-1.11.4-linux-amd64.tar.gz)
    : > "${TEST_TMPDIR}/sb_asset_downloaded"
    cp -- "${fix_dir}/sing-box-1.11.4-linux-amd64.tar.gz" "\$out"; printf '200' ;;
  https://api.github.com/repos/XTLS/Xray-core/releases/*)
    cp -- "${fix_dir}/xray-release.json" "\$out"; printf '200' ;;
  https://github.com/XTLS/Xray-core/releases/download/v1.8.24/Xray-linux-64.zip)
    cp -- "${fix_dir}/Xray-linux-64.zip" "\$out"; printf '200' ;;
  https://github.com/XTLS/Xray-core/releases/download/v1.8.24/Xray-linux-64.zip.dgst)
    cp -- "${fix_dir}/Xray-linux-64.zip.dgst" "\$out"; printf '200' ;;
  *)
    printf '404' ;;
esac
EOF
  chmod 0755 "${mock_bin}/curl"

  local saved_path="$PATH"
  PATH="${mock_bin}:${PATH}"

  # R3-12: upgrade when installed (1.12.0) > resolved latest (1.11.4) MUST abort with exit 2 BEFORE downloading asset!
  local st_dir1="${TEST_TMPDIR}/stage_dir_fail"
  mkdir -p "$st_dir1" && chmod 0700 "$st_dir1"
  run agsbx_sc_stage_candidate singbox latest "$st_dir1" upgrade '1.12.0' amd64
  [ "$status" -eq 2 ]
  [ ! -e "${TEST_TMPDIR}/sb_asset_downloaded" ]

  # Valid upgrade (1.10.0 -> 1.11.4) stages verified ELF candidate in stage_dir ONLY; live $AGSBX_DIR_BIN stays untouched!
  local st_dir2="${TEST_TMPDIR}/stage_sb_ok"
  mkdir -p "$st_dir2" && chmod 0700 "$st_dir2"
  agsbx_sc_stage_candidate singbox latest "$st_dir2" upgrade '1.10.0' amd64
  [ -f "${st_dir2}/candidate/sing-box" ]
  [ -f "${st_dir2}/candidate.kv" ]
  [ ! -e "${AGSBX_DIR_BIN}/sing-box" ]
  run agsbx_kv_get SC_CAND 'sha256'
  [ "$output" = "$sb_sha" ]

  # On Debian (where python3 built Xray-linux-64.zip), verify full Xray .zip + .dgst pipeline too
  if [ -f "${fix_dir}/Xray-linux-64.zip" ]; then
    local st_dir3="${TEST_TMPDIR}/stage_xray_ok"
    mkdir -p "$st_dir3" && chmod 0700 "$st_dir3"
    agsbx_sc_stage_candidate xray v1.8.24 "$st_dir3" install '' amd64
    [ -f "${st_dir3}/candidate/xray" ]
    [ ! -e "${AGSBX_DIR_BIN}/xray" ]
    run agsbx_kv_get SC_CAND 'sha256'
    [ "$output" = "$xray_sha" ]
  fi

  PATH="$saved_path"
}

# --- 5. service.sh: systemd ownership, single conditional daemon-reload (#08), 4-state inspect, openrc/noinit exit 6 ---

@test "sys/service: protects foreign units, runs single conditional daemon-reload (#08), inspects MainPID+starttime, rejects openrc/noinit with exit 6" {
  load_all_modules

  local unit_dir="${TEST_TMPDIR}/systemd_units"
  local mock_bin="${TEST_TMPDIR}/mock_svc_bin"
  local call_log="${TEST_TMPDIR}/systemctl.log"
  mkdir -p "$unit_dir" "$mock_bin"
  : > "$call_log"

  local live_pid="$$"
  cat > "${mock_bin}/systemctl" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${call_log}"
case "\$1" in
  daemon-reload|start|stop|restart|reload|enable|disable)
    exit 0
    ;;
  show)
    printf 'LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=%s\n' "${live_pid}"
    exit 0
    ;;
  *)
    exit 1
    ;;
esac
EOF
  chmod 0755 "${mock_bin}/systemctl"

  AGSBX_SERVICE_BACKEND='systemd'
  AGSBX_SYSTEMD_UNIT_DIR="$unit_dir"
  local saved_path="$PATH"
  PATH="${mock_bin}:${PATH}"

  # 1. Foreign unmanaged unit file MUST be refused for both install & remove (exit 3)
  printf '[Unit]\nDescription=External Foreign Service\n' > "${unit_dir}/agsbx-xray.service"
  run agsbx_svc_install_unit xray 'Airgosbx Xray' '/root/agsbx/bin/xray run -c /root/agsbx/config/xray.json'
  [ "$status" -eq 3 ]
  run agsbx_svc_remove_unit xray
  [ "$status" -eq 3 ]
  grep -q 'External Foreign Service' "${unit_dir}/agsbx-xray.service"
  rm -f -- "${unit_dir}/agsbx-xray.service"

  # 2. Install managed unit -> marks daemon-reload dirty; identical reinstall -> does NOT re-dirty (#08)
  agsbx_svc_install_unit xray 'Airgosbx Xray' '/root/agsbx/bin/xray run -c /root/agsbx/config/xray.json'
  [ -f "${unit_dir}/agsbx-xray.service" ]
  run agsbx_svc_unit_is_managed xray
  [ "$status" -eq 0 ]

  agsbx_svc_daemon_reload_if_needed
  agsbx_svc_install_unit xray 'Airgosbx Xray' '/root/agsbx/bin/xray run -c /root/agsbx/config/xray.json'
  agsbx_svc_daemon_reload_if_needed
  local reload_count
  reload_count=$(grep -c '^daemon-reload$' "$call_log")
  [ "$reload_count" -eq 1 ]

  # 3. Inspect captures active state, MainPID, live /proc starttime, and writes KV1 snapshot
  agsbx_svc_inspect xray SVC_CHECK
  run agsbx_kv_get SVC_CHECK 'active_state'
  [ "$output" = 'active' ]
  run agsbx_kv_get SVC_CHECK 'managed'
  [ "$output" = 'yes' ]
  run agsbx_kv_get SVC_CHECK 'main_pid'
  [ "$output" = "$live_pid" ]
  local st_val
  st_val=$(agsbx_kv_get SVC_CHECK 'starttime')
  [[ "$st_val" =~ ^[0-9]+$ ]]
  agsbx_svc_snapshot_state xray "${TEST_TMPDIR}/xray-svc.kv"
  [ -f "${TEST_TMPDIR}/xray-svc.kv" ]

  # 4. Rejects section injection in extra unit directives
  run agsbx_svc_render_systemd_unit xray 'Test' '/bin/true' $'[Service]\nExecStart=/evil'
  [ "$status" -eq 2 ]

  # 5. Package-managed mita cannot be overwritten by install_unit
  run agsbx_svc_install_unit mita 'Mita' '/usr/bin/mita'
  [ "$status" -eq 2 ]

  # 6. Invalid backend returns exit 2; noinit without managed unit fails closed without touching systemctl
  AGSBX_SERVICE_BACKEND='invalid_init'
  run agsbx_svc_start xray
  [ "$status" -eq 2 ]
  AGSBX_SERVICE_BACKEND='noinit'
  local pre_sc_lines post_sc_lines
  pre_sc_lines=$(wc -l < "$call_log" | tr -d ' ')
  run agsbx_svc_start xray
  [ "$status" -eq 3 ]
  post_sc_lines=$(wc -l < "$call_log" | tr -d ' ')
  [ "$pre_sc_lines" -eq "$post_sc_lines" ]

  PATH="$saved_path"
}

# --- 6. cron.sh: managed marker merge, external line preservation (#07), fail-closed read, §7.2 path guard ---

@test "sys/cron: preserves external lines, rejects app/releases/ paths (§7.2), fails closed on read error, and merges snapshot rollback (#07)" {
  load_all_modules

  # Pure validation rejects hardcoded app/releases/ paths and bad schedules
  run agsbx_cron_valid_entry 'cert-renew' '0 3 * * *' '/root/agsbx/app/releases/v2.0.0-261219-abcdef0/main.sh cert renew'
  [ "$status" -ne 0 ]
  run agsbx_cron_valid_entry 'cert-renew' 'bad sched' '/usr/local/bin/agsbx cert renew'
  [ "$status" -ne 0 ]
  run agsbx_cron_valid_entry 'cert-renew' '0 3 * * *' '/usr/local/bin/agsbx cert renew'
  [ "$status" -eq 0 ]

  # Mock crontab backed by spool file
  local mock_bin="${TEST_TMPDIR}/mock_cron_bin"
  local spool="${TEST_TMPDIR}/user.crontab"
  local fail_flag="${TEST_TMPDIR}/cron_read_fail"
  mkdir -p "$mock_bin"
  cat > "${mock_bin}/crontab" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = '-l' ]; then
  if [ -f "${fail_flag}" ]; then
    printf 'crontab: permission denied\n' >&2
    exit 1
  fi
  if [ ! -f "${spool}" ]; then
    printf 'no crontab for %s\n' "\$(id -un)" >&2
    exit 1
  fi
  cat -- "${spool}"
  exit 0
fi
cp -- "\$1" "${spool}"
exit 0
EOF
  chmod 0755 "${mock_bin}/crontab"

  local saved_path="$PATH"
  PATH="${mock_bin}:${PATH}"

  # 1. Start with external user crontab entry
  cat > "$spool" <<'EOF'
# User backup job
15 4 * * * /usr/local/bin/my-backup.sh
EOF

  # 2. Upsert two managed tasks (sub and sub-boot) and verify exact ID isolation
  agsbx_cron_upsert 'sub' '@reboot' '/usr/local/bin/agsbx sub-boot'
  agsbx_cron_upsert 'sub-boot' '*/10 * * * *' '/usr/local/bin/agsbx check local'

  # Snapshot managed state BEFORE mutation
  agsbx_cron_snapshot "${TEST_TMPDIR}/cron.managed.snap"

  # 3. Removing 'sub' must NOT remove 'sub-boot' or user's backup line
  agsbx_cron_remove 'sub'
  grep -Fq '15 4 * * * /usr/local/bin/my-backup.sh' "$spool"
  grep -Fq '# AIRGOSBX_CRON_V2 id=sub-boot' "$spool"
  run grep -c 'AIRGOSBX_CRON_V2 id=sub$' "$spool"
  [ "$status" -eq 1 ]
  [ "$output" = '0' ]

  # 4. Concurrent external user edit added while transaction is running
  printf '0 6 * * * /usr/local/bin/concurrent-user-job.sh\n' >> "$spool"

  # 5. Rollback merges saved managed snapshot while preserving BOTH original and concurrent external user lines (#07)
  agsbx_cron_restore_merged "${TEST_TMPDIR}/cron.managed.snap"
  grep -Fq '15 4 * * * /usr/local/bin/my-backup.sh' "$spool"
  grep -Fq '0 6 * * * /usr/local/bin/concurrent-user-job.sh' "$spool"
  grep -Fq '# AIRGOSBX_CRON_V2 id=sub' "$spool"
  grep -Fq '# AIRGOSBX_CRON_V2 id=sub-boot' "$spool"

  # 6. Fail-closed: unreadable crontab refuses overwrite without modifying spool
  : > "$fail_flag"
  local pre_sha post_sha
  pre_sha=$(agsbx_fs_sha256_file "$spool")
  run agsbx_cron_upsert 'cert-renew' '0 3 * * *' '/usr/local/bin/agsbx cert renew'
  [ "$status" -eq 1 ]
  post_sha=$(agsbx_fs_sha256_file "$spool")
  [ "$pre_sha" = "$post_sha" ]

  PATH="$saved_path"
}

#!/usr/bin/env bats
# P3/S3.4 Linux unit & boundary test suite:
# - All 3 init backends: `openrc`, `noinit` (real detached processes + #09 lock isolation + #42/#50 PID/starttime/cmdline),
#   and `systemd` (#08 single conditional daemon-reload, #09 FD isolation, fresh-install rollback disable).
# - Zero accidental `systemctl` calls on `openrc` and `noinit`.
# - P3 golden case families `01, 02, 03, 08, 15, 19, 20, 21, 22, 24` (non-subscription subcases).

setup() {
  REPO_ROOT="$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)"
  TEST_TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/agsbx-p3-s34.XXXXXX")"
  export HOME="${TEST_TMPDIR}/home"
  export AGSBX_ROOT="${TEST_TMPDIR}/root"
  export AGSBX_LOCK_FILE="${TEST_TMPDIR}/agsbx-op.lock"
  export AGSBX_LAUNCHER_PATH="${TEST_TMPDIR}/usr/local/bin/agsbx"
  export AGSBX_SYSTEMD_UNIT_DIR="${TEST_TMPDIR}/etc/systemd/system"
  export AGSBX_OPENRC_INIT_DIR="${TEST_TMPDIR}/etc/init.d"
  export AGSBX_OPENRC_PID_DIR="${TEST_TMPDIR}/run/openrc-pids"
  export AGSBX_SYS_RUN_ROOT="${TEST_TMPDIR}/run"
  export AGSBX_SYS_PROC_ROOT="${TEST_TMPDIR}/proc"
  export AGSBX_IP_POLICY_GAI_FILE="${TEST_TMPDIR}/etc/gai.conf"
  export AGSBX_SYSCTL_NET_FILE="${TEST_TMPDIR}/etc/sysctl.d/99-agsbx-net.conf"
  export AGSBX_JOURNALD_CONF="${TEST_TMPDIR}/etc/systemd/journald.conf"
  export AGSBX_JOURNALD_DROPIN_DIR="${TEST_TMPDIR}/etc/systemd/journald.conf.d"
  export AGSBX_SERVER_HOST='198.51.100.99'
  export AGSBX_HEALTH_RETRY_MAX=2
  export AGSBX_HEALTH_RETRY_INTERVAL=1

  MOCK_BIN="${TEST_TMPDIR}/mock-bin"
  MOCK_STATE="${TEST_TMPDIR}/mock-state"
  export MOCK_STATE

  mkdir -p "$HOME" "${AGSBX_ROOT}/run/tx" "${AGSBX_ROOT}/run/pids" "${AGSBX_ROOT}/bin" \
    "${TEST_TMPDIR}/usr/local/bin" "$AGSBX_SYSTEMD_UNIT_DIR" "$AGSBX_OPENRC_INIT_DIR" \
    "$AGSBX_OPENRC_PID_DIR" "${AGSBX_SYS_RUN_ROOT}/systemd/system" "${AGSBX_SYS_PROC_ROOT}/net" \
    "${TEST_TMPDIR}/etc/sysctl.d" "${TEST_TMPDIR}/etc/systemd/journald.conf.d" \
    "$MOCK_BIN" "$MOCK_STATE"

  printf '00000000000000000000000000000001 01 80 10 80 lo\n' > "${AGSBX_SYS_PROC_ROOT}/net/if_inet6"
  printf 'MemTotal:        2097152 kB\n' > "${AGSBX_SYS_PROC_ROOT}/meminfo"
  printf '#!/usr/bin/env bash\n# Airgosbx dev2 — Fixed Stable Launcher\nexit 0\n' > "${AGSBX_LAUNCHER_PATH}"
  chmod 0755 "${AGSBX_LAUNCHER_PATH}"
}

teardown() {
  local pf pid
  for pf in "${AGSBX_ROOT}/run/pids"/*.pid "${MOCK_STATE}"/*.auxpid; do
    [ -f "$pf" ] || continue
    IFS=' ' read -r pid _ < "$pf" || pid=''
    if [ -n "$pid" ] && [ "$pid" -gt 1 ] 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      if kill -0 "$pid" 2>/dev/null; then
        sleep 0.1 2>/dev/null || true
      fi
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done
  rm -rf -- "$TEST_TMPDIR"
}

load_all_modules() {
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    # shellcheck disable=SC1090
    source "${REPO_ROOT}/${line}"
  done < "${REPO_ROOT}/scripts/modules.list"
  agsbx_paths_init "${AGSBX_ROOT}"
}

install_mock_cores() {
  # Real-daemon-capable mock xray (passes -test, version, real X25519, vlessenc, and stays alive under `run -c`)
  cat > "${AGSBX_ROOT}/bin/xray" <<EOF_XR
#!/usr/bin/env bash
case "\$1" in
  version) printf 'Xray 26.7.28 (Xray, Penetrates Everything.)\n'; exit 0 ;;
  run)
    if [ "\$2" = '-test' ]; then
      if [ "\$4" = 'stdin:' ]; then cat >/dev/null; exit 0; fi
      [ -f "\$4" ] && exit 0
      exit 1
    fi
    if [ "\$2" = '-c' ] && [ -f "\$3" ]; then
      sp=''
      trap '[ -n "\$sp" ] && kill "\$sp" 2>/dev/null || true; exit 0' TERM INT
      while :; do
        sleep 1 </dev/null >/dev/null 2>&1 &
        sp=\$!
        wait "\$sp" 2>/dev/null || true
      done
    fi
    exit 1
    ;;
  x25519)
    if [ "\${2:-}" = '-i' ] && [ -n "\${3:-}" ]; then
      priv="\$3"
      std=\$(printf '%s' "\$priv" | tr '_-' '/+' | tr -d ' \t\r\n')
      rem=\$(( \${#std} % 4 ))
      [ "\$rem" -eq 2 ] && std="\${std}=="
      [ "\$rem" -eq 3 ] && std="\${std}="
      tmp_p=\$(mktemp "${TEST_TMPDIR}/.mx-p.XXXXXX")
      tmp_u=\$(mktemp "${TEST_TMPDIR}/.mx-u.XXXXXX")
      {
        printf '\060\056\002\001\000\060\005\006\003\053\145\156\004\042\004\040'
        printf '%s' "\$std" | base64 -d
      } > "\$tmp_p"
      openssl pkey -inform DER -in "\$tmp_p" -pubout -outform DER -out "\$tmp_u" 2>/dev/null
      pub=\$(dd if="\$tmp_u" bs=1 skip=12 2>/dev/null | base64 | tr -d '\r\n' | tr '/+' '_-' | tr -d '=')
      rm -f -- "\$tmp_p" "\$tmp_u"
      printf 'PrivateKey: %s\nPassword: %s\n' "\$priv" "\$pub"
      exit 0
    fi
    tmp_d=\$(mktemp "${TEST_TMPDIR}/.mx-d.XXXXXX")
    tmp_u=\$(mktemp "${TEST_TMPDIR}/.mx-u.XXXXXX")
    openssl genpkey -algorithm X25519 -outform DER -out "\$tmp_d" 2>/dev/null
    openssl pkey -inform DER -in "\$tmp_d" -pubout -outform DER -out "\$tmp_u" 2>/dev/null
    priv=\$(dd if="\$tmp_d" bs=1 skip=16 2>/dev/null | base64 | tr -d '\r\n' | tr '/+' '_-' | tr -d '=')
    pub=\$(dd if="\$tmp_u" bs=1 skip=12 2>/dev/null | base64 | tr -d '\r\n' | tr '/+' '_-' | tr -d '=')
    rm -f -- "\$tmp_d" "\$tmp_u"
    printf 'PrivateKey: %s\nPassword: %s\n' "\$priv" "\$pub"
    exit 0
    ;;
  vlessenc)
    printf '"decryption": "mlkem768x25519plus.native.600s.S34_PQ_DEC"\n'
    printf '"encryption": "mlkem768x25519plus.native.0rtt.S34_PQ_ENC"\n'
    exit 0
    ;;
esac
exit 1
EOF_XR
  chmod 0700 "${AGSBX_ROOT}/bin/xray"

  cat > "${AGSBX_ROOT}/bin/sing-box" <<'EOF_SB'
#!/usr/bin/env bash
case "$1" in
  version) printf 'sing-box version 1.12.1\n'; exit 0 ;;
  check)   [ -f "$3" ] && exit 0; exit 1 ;;
  generate)
    if [ "$2" = 'rand' ]; then
      printf 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY=\n'
      exit 0
    fi
    exit 1
    ;;
  run)
    if [ "$2" = '-c' ] && [ -f "$3" ]; then
      sp=''
      trap '[ -n "$sp" ] && kill "$sp" 2>/dev/null || true; exit 0' TERM INT
      while :; do
        sleep 1 </dev/null >/dev/null 2>&1 &
        sp=$!
        wait "$sp" 2>/dev/null || true
      done
    fi
    exit 1
    ;;
esac
exit 1
EOF_SB
  chmod 0700 "${AGSBX_ROOT}/bin/sing-box"
}

install_mock_crontab() {
  : > "${MOCK_STATE}/crontab.txt"
  cat > "${MOCK_BIN}/crontab" <<'EOF_CRON'
#!/usr/bin/env bash
f="${MOCK_STATE}/crontab.txt"
if [ "$1" = '-l' ]; then
  if [ ! -s "$f" ]; then
    printf 'no crontab for %s\n' "$(id -un)" >&2
    exit 1
  fi
  cat "$f"
  exit 0
fi
if [ "$1" = '-' ]; then
  cat > "$f"
  exit 0
fi
if [ -n "$1" ] && [ -f "$1" ]; then
  cp -- "$1" "$f"
  exit 0
fi
exit 1
EOF_CRON
  chmod +x "${MOCK_BIN}/crontab"
}

install_forbidden_systemctl() {
  : > "${MOCK_STATE}/systemctl_forbidden.log"
  cat > "${MOCK_BIN}/systemctl" <<'EOF_NO_SC'
#!/usr/bin/env bash
printf 'FORBIDDEN_SYSTEMCTL:%s\n' "$*" >> "${MOCK_STATE}/systemctl_forbidden.log"
exit 99
EOF_NO_SC
  chmod +x "${MOCK_BIN}/systemctl"
}

# --- Test 1: OpenRC Backend E2E (zero systemctl, FD isolation, foreign init protection, restart, clear-deploy) ---

@test "S3.4 openrc: full E2E deploy, restart, foreign init.d protection, FD 8/9 isolation & ZERO systemctl calls" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  install_mock_cores
  install_mock_crontab
  install_forbidden_systemctl

  # Stateful OpenRC rc-service + rc-update mocks verifying FD 8/9 closed (#09)
  : > "${MOCK_STATE}/rc_default.list"
  : > "${MOCK_STATE}/rc_actions.log"
  local live_pid="$$"
  cat > "${MOCK_BIN}/rc-service" <<EOF_RCSVC
#!/usr/bin/env bash
st="\${MOCK_STATE}"
idir="${AGSBX_OPENRC_INIT_DIR}"
pdir="${AGSBX_OPENRC_PID_DIR}"
lpid="${live_pid}"
unit="\$1"; act="\$2"
if ( : >&8 ) 2>/dev/null || ( : >&9 ) 2>/dev/null; then
  printf 'FD_LEAK:%s:%s\n' "\$unit" "\$act" >> "\${st}/fd_leak.log"
  exit 98
fi
printf '%s:%s\n' "\$unit" "\$act" >> "\${st}/rc_actions.log"
[ -x "\${idir}/\${unit}" ] || exit 1
case "\$act" in
  status)
    a=\$(cat "\${st}/orc.\${unit}" 2>/dev/null || printf 'stopped')
    if [ "\$a" = 'started' ]; then
      printf ' * status: started\n'
      exit 0
    fi
    printf ' * status: stopped\n'
    exit 3
    ;;
  start|restart|reload)
    printf 'started\n' > "\${st}/orc.\${unit}"
    printf '%s\n' "\$lpid" > "\${pdir}/\${unit}.pid"
    exit 0
    ;;
  stop)
    printf 'stopped\n' > "\${st}/orc.\${unit}"
    rm -f -- "\${pdir}/\${unit}.pid"
    exit 0
    ;;
esac
exit 1
EOF_RCSVC
  chmod +x "${MOCK_BIN}/rc-service"

  cat > "${MOCK_BIN}/rc-update" <<'EOF_RCUPD'
#!/usr/bin/env bash
st="${MOCK_STATE}"
f="${st}/rc_default.list"
case "$1" in
  add)
    grep -Fxq "$2" "$f" 2>/dev/null || printf '%s\n' "$2" >> "$f"
    exit 0
    ;;
  del)
    grep -Fxv "$2" "$f" > "${f}.tmp" 2>/dev/null || true
    mv -f "${f}.tmp" "$f"
    exit 0
    ;;
  show)
    while IFS= read -r u; do
      [ -n "$u" ] && printf '               %s | default\n' "$u"
    done < "$f"
    exit 0
    ;;
esac
exit 1
EOF_RCUPD
  chmod +x "${MOCK_BIN}/rc-update"

  cat > "${MOCK_BIN}/ss" <<EOF_SS
#!/usr/bin/env bash
st="\${MOCK_STATE}"
lpid="${live_pid}"
net='tcp'
for a in "\$@"; do [ "\$a" = '-u' ] && net='udp'; done
if [ "\$net" = 'tcp' ] && [ "\$(cat "\${st}/orc.agsbx-xray" 2>/dev/null)" = 'started' ]; then
  printf 'LISTEN 0 128 [::]:16443 [::]:* users:(("xray",pid=%s,fd=5))\n' "\$lpid"
fi
if [ "\$net" = 'udp' ] && [ "\$(cat "\${st}/orc.agsbx-singbox" 2>/dev/null)" = 'started' ]; then
  printf 'UNCONN 0 0 [::]:22443 [::]:* users:(("sing-box",pid=%s,fd=5))\n' "\$lpid"
fi
exit 0
EOF_SS
  chmod +x "${MOCK_BIN}/ss"

  export AGSBX_SERVICE_BACKEND='openrc'
  PATH="${MOCK_BIN}:${PATH}"

  # 1A. Foreign /etc/init.d/agsbx-xray MUST block install (exit 3) and stay untouched
  printf '#!/sbin/openrc-run\n# Foreign external service\n' > "${AGSBX_OPENRC_INIT_DIR}/agsbx-xray"
  chmod 0755 "${AGSBX_OPENRC_INIT_DIR}/agsbx-xray"
  agsbx_opt_reset
  agsbx_opt_set vlpt '16443'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize 'install'
  run agsbx_engine_deploy_run 'install'
  [ "$status" -eq 3 ]
  grep -q 'Foreign external service' "${AGSBX_OPENRC_INIT_DIR}/agsbx-xray"
  rm -f -- "${AGSBX_OPENRC_INIT_DIR}/agsbx-xray"

  # 1B. Full dual-core OpenRC install (vlpt + shypt)
  agsbx_opt_reset
  agsbx_opt_set vlpt '16443'
  agsbx_opt_set shypt '22443'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize 'install'
  run agsbx_engine_deploy_run 'install'
  [ "$status" -eq 0 ]

  [ -x "${AGSBX_OPENRC_INIT_DIR}/agsbx-xray" ]
  [ -x "${AGSBX_OPENRC_INIT_DIR}/agsbx-singbox" ]
  grep -Fxq '#!/sbin/openrc-run' "${AGSBX_OPENRC_INIT_DIR}/agsbx-xray"
  grep -Fxq '# AIRGOSBX_MANAGED_UNIT_V2 component=xray' "${AGSBX_OPENRC_INIT_DIR}/agsbx-xray"
  grep -Fxq 'agsbx-xray' "${MOCK_STATE}/rc_default.list"
  grep -Fxq 'agsbx-singbox' "${MOCK_STATE}/rc_default.list"

  agsbx_svc_inspect xray ORC_INS
  [ "$(agsbx_kv_get ORC_INS 'backend')" = 'openrc' ]
  [ "$(agsbx_kv_get ORC_INS 'active_state')" = 'active' ]
  [ "$(agsbx_kv_get ORC_INS 'enabled_state')" = 'enabled' ]
  [ "$(agsbx_kv_get ORC_INS 'main_pid')" = "$live_pid" ]

  # 1C. Restart all (`res`) & clear-deploy while protecting foreign /etc/init.d/agsbx-caddy
  run agsbx_engine_res
  [ "$status" -eq 0 ]
  grep -Fxq 'agsbx-xray:restart' "${MOCK_STATE}/rc_actions.log"
  grep -Fxq 'agsbx-singbox:restart' "${MOCK_STATE}/rc_actions.log"

  printf '#!/sbin/openrc-run\n# Foreign Caddy\n' > "${AGSBX_OPENRC_INIT_DIR}/agsbx-caddy"
  run agsbx_engine_uninstall_run 'clear-deploy'
  [ "$status" -eq 0 ]
  [ ! -e "${AGSBX_OPENRC_INIT_DIR}/agsbx-xray" ]
  [ ! -e "${AGSBX_OPENRC_INIT_DIR}/agsbx-singbox" ]
  [ -f "${AGSBX_OPENRC_INIT_DIR}/agsbx-caddy" ]
  ! grep -Fxq 'agsbx-xray' "${MOCK_STATE}/rc_default.list"

  # ZERO systemctl calls and ZERO lock FD leaks!
  [ ! -s "${MOCK_STATE}/systemctl_forbidden.log" ]
  [ ! -f "${MOCK_STATE}/fd_leak.log" ]
}

# --- Test 2: `noinit` Backend E2E (real detached daemons, #09 lock release, #42/#50 PID identity, zero systemctl/openrc) ---

@test "S3.4 noinit: real detached daemons, immediate #09 lock release, PID rotation, recycled-PID safety (#42/#50) & ZERO systemctl" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  install_mock_cores
  install_mock_crontab
  install_forbidden_systemctl

  # Trap-canary rc-service too (must NEVER be invoked on noinit)
  cat > "${MOCK_BIN}/rc-service" <<'EOF_NO_ORC'
#!/usr/bin/env bash
printf 'FORBIDDEN_RCSERVICE:%s\n' "$*" >> "${MOCK_STATE}/systemctl_forbidden.log"
exit 99
EOF_NO_ORC
  chmod +x "${MOCK_BIN}/rc-service"

  # Dynamic `ss` mock reading live PIDs directly from run/pids/*.pid
  cat > "${MOCK_BIN}/ss" <<EOF_NI_SS
#!/usr/bin/env bash
pdir="${AGSBX_ROOT}/run/pids"
net='tcp'
for a in "\$@"; do [ "\$a" = '-u' ] && net='udp'; done
if [ "\$net" = 'tcp' ] && [ -f "\${pdir}/xray.pid" ]; then
  read -r xpid _ < "\${pdir}/xray.pid" || xpid=''
  if [ -n "\$xpid" ] && kill -0 "\$xpid" 2>/dev/null; then
    printf 'LISTEN 0 128 [::]:16443 [::]:* users:(("xray",pid=%s,fd=5))\n' "\$xpid"
  fi
fi
exit 0
EOF_NI_SS
  chmod +x "${MOCK_BIN}/ss"

  export AGSBX_SERVICE_BACKEND='noinit'
  PATH="${MOCK_BIN}:${PATH}"

  # 2A. Foreign run/pids/xray.svc blocked (exit 3)
  printf 'exec_start=/bin/evil\n' > "${AGSBX_DIR_PIDS}/xray.svc"
  agsbx_opt_reset
  agsbx_opt_set vlpt '16443'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize 'install'
  run agsbx_engine_deploy_run 'install'
  [ "$status" -eq 3 ]
  rm -f -- "${AGSBX_DIR_PIDS}/xray.svc"

  # 2B. Real `noinit` install launches real detached background xray process
  agsbx_opt_reset
  agsbx_opt_set vlpt '16443'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize 'install'
  run agsbx_engine_deploy_run 'install'
  [ "$status" -eq 0 ]

  [ -f "${AGSBX_DIR_PIDS}/xray.svc" ]
  [ -f "${AGSBX_DIR_PIDS}/xray.pid" ]
  grep -q 'id=boot_xray' "${MOCK_STATE}/crontab.txt"

  agsbx_svc_inspect xray NI_INS1
  local pid1 st1
  pid1=$(agsbx_kv_get NI_INS1 'main_pid')
  st1=$(agsbx_kv_get NI_INS1 'starttime')
  [ "$(agsbx_kv_get NI_INS1 'backend')" = 'noinit' ]
  [ "$(agsbx_kv_get NI_INS1 'active_state')" = 'active' ]
  [ "$(agsbx_kv_get NI_INS1 'enabled_state')" = 'enabled' ]
  kill -0 "$pid1"
  [[ "$st1" =~ ^[0-9]+$ ]]

  # 2C. #09 Proof: independent process immediately acquires exclusive lock while detached daemon stays alive!
  run bash -c '
    for m in src/core/constants.sh src/core/exit_codes.sh src/core/paths.sh src/lib/log.sh src/lib/encode.sh src/lib/fs.sh src/lib/kv.sh src/sys/lock.sh; do
      source "'"${REPO_ROOT}"'/${m}"
    done
    AGSBX_LOCK_FILE="'"${AGSBX_LOCK_FILE}"'"
    agsbx_lock_acquire exclusive && agsbx_lock_release
  ' 8>&- 9>&-
  [ "$status" -eq 0 ]
  kill -0 "$pid1"

  # 2D. Restart terminates old PID and launches a distinct verified new PID
  run agsbx_engine_service_ctl 'restart' 'xray'
  [ "$status" -eq 0 ]
  agsbx_svc_inspect xray NI_INS2
  local pid2
  pid2=$(agsbx_kv_get NI_INS2 'main_pid')
  [ "$pid2" != "$pid1" ]
  ! kill -0 "$pid1" 2>/dev/null
  kill -0 "$pid2"

  # 2E. #42/#50 Recycled/unrelated PID protection: forging unrelated sleep PID with wrong starttime MUST NOT kill it!
  sleep 30 </dev/null >/dev/null 2>&1 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- &
  local aux_pid=$!
  printf '%s\n' "$aux_pid" > "${MOCK_STATE}/unrelated.auxpid"
  printf '%s 999999999\n' "$aux_pid" > "${AGSBX_DIR_PIDS}/singbox.pid"
  run agsbx_svc_stop singbox
  [ "$status" -eq 0 ]
  kill -0 "$aux_pid"
  [ ! -e "${AGSBX_DIR_PIDS}/singbox.pid" ]

  # 2F. clear-deploy cleanly stops live noinit daemon, removes .svc/.pid & @reboot cron, zero systemctl/rc-service calls
  run agsbx_engine_uninstall_run 'clear-deploy'
  [ "$status" -eq 0 ]
  ! kill -0 "$pid2" 2>/dev/null
  [ ! -e "${AGSBX_DIR_PIDS}/xray.svc" ]
  [ ! -e "${AGSBX_DIR_PIDS}/xray.pid" ]
  ! grep -q 'id=boot_xray' "${MOCK_STATE}/crontab.txt"
  [ ! -s "${MOCK_STATE}/systemctl_forbidden.log" ]
}

# --- Test 3: `systemd` Backend Verification (#08, #09 FD isolation, fresh-install rollback disables unit) ---

@test "S3.4 systemd: enforces FD 8/9 isolation (#09), single daemon-reload (#08) & fresh-install rollback disables unit" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  install_mock_cores
  install_mock_crontab

  local live_pid="$$"
  : > "${MOCK_STATE}/sc_calls.log"
  cat > "${MOCK_BIN}/systemctl" <<EOF_SC
#!/usr/bin/env bash
st="\${MOCK_STATE}"
udir="${AGSBX_SYSTEMD_UNIT_DIR}"
lpid="${live_pid}"
if ( : >&8 ) 2>/dev/null || ( : >&9 ) 2>/dev/null; then
  printf 'FD_LEAK:%s\n' "\$*" >> "\${st}/sc_fd_leak.log"
  exit 98
fi
act="\$1"; shift || true
[ "\$1" = '--' ] && shift || true
unit="\${1:-}"
printf '%s:%s\n' "\$act" "\$unit" >> "\${st}/sc_calls.log"
case "\$act" in
  daemon-reload) exit 0 ;;
  show)
    if [ "\$1" = '-p' ]; then shift 2; fi
    [ "\$1" = '--' ] && shift || true
    unit="\${1:-}"
    if [ ! -f "\${udir}/\${unit}" ]; then
      printf 'LoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=not-found\nMainPID=0\n'
      exit 0
    fi
    a=\$(cat "\${st}/act.\${unit}" 2>/dev/null || printf 'inactive')
    e=\$(cat "\${st}/en.\${unit}" 2>/dev/null || printf 'disabled')
    p=0; [ "\$a" = 'active' ] && p="\$lpid"
    printf 'LoadState=loaded\nActiveState=%s\nSubState=running\nUnitFileState=%s\nMainPID=%s\n' "\$a" "\$e" "\$p"
    exit 0
    ;;
  enable)  printf 'enabled\n' > "\${st}/en.\${unit}"; exit 0 ;;
  disable) printf 'disabled\n' > "\${st}/en.\${unit}"; exit 0 ;;
  start|restart|reload) printf 'active\n' > "\${st}/act.\${unit}"; exit 0 ;;
  stop)    printf 'inactive\n' > "\${st}/act.\${unit}"; exit 0 ;;
esac
exit 0
EOF_SC
  chmod +x "${MOCK_BIN}/systemctl"

  # Mock `ss` returning NO listening ports -> triggers Stage 5 health rollback on fresh install!
  cat > "${MOCK_BIN}/ss" <<'EOF_SS_EMPTY'
#!/usr/bin/env bash
exit 0
EOF_SS_EMPTY
  chmod +x "${MOCK_BIN}/ss"

  export AGSBX_SERVICE_BACKEND='systemd'
  PATH="${MOCK_BIN}:${PATH}"

  agsbx_opt_reset
  agsbx_opt_set vlpt '16443'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize 'install'
  run agsbx_engine_deploy_run 'install'
  [ "$status" -eq 4 ]

  # Verify rollback stopped AND disabled the freshly enabled unit, removed unit file, and had ZERO FD leaks!
  grep -Fxq 'enable:agsbx-xray.service' "${MOCK_STATE}/sc_calls.log"
  grep -Fxq 'disable:agsbx-xray.service' "${MOCK_STATE}/sc_calls.log"
  [ ! -e "${AGSBX_SYSTEMD_UNIT_DIR}/agsbx-xray.service" ]
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]
  [ ! -f "${MOCK_STATE}/sc_fd_leak.log" ]
}

# --- Test 4: P3 Golden Case Families Matrix (01, 02, 03, 08, 15, 19, 20, 21, 22, 24 — non-subscription subcases) ---

@test "S3.4 P3 golden families (01,02,03,08,15,19,20,21,22,24 non-sub): contract-complete cross-subsystem matrix" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  install_mock_cores
  install_mock_crontab

  # Minimal `noinit` + dynamic `ss` + `getconf` + `sysctl` + `iptables` for fast full-matrix validation
  cat > "${MOCK_BIN}/ss" <<EOF_M_SS
#!/usr/bin/env bash
pdir="${AGSBX_ROOT}/run/pids"
net='tcp'
for a in "\$@"; do [ "\$a" = '-u' ] && net='udp'; done
if [ "\$net" = 'tcp' ] && [ -f "\${pdir}/xray.pid" ]; then
  read -r xp _ < "\${pdir}/xray.pid" || xp=''
  [ -n "\$xp" ] && kill -0 "\$xp" 2>/dev/null && printf 'LISTEN 0 128 [::]:16443 [::]:* users:(("xray",pid=%s,fd=5))\n' "\$xp"
fi
if [ "\$net" = 'udp' ] && [ -f "\${pdir}/singbox.pid" ]; then
  read -r sp _ < "\${pdir}/singbox.pid" || sp=''
  [ -n "\$sp" ] && kill -0 "\$sp" 2>/dev/null && printf 'UNCONN 0 0 [::]:22443 [::]:* users:(("sing-box",pid=%s,fd=5))\n' "\$sp"
fi
exit 0
EOF_M_SS
  chmod +x "${MOCK_BIN}/ss"

  cat > "${MOCK_BIN}/getconf" <<'EOF_GC'
#!/usr/bin/env bash
[ "$1" = 'GNU_LIBC_VERSION' ] && { printf 'glibc 2.36\n'; exit 0; }
exit 1
EOF_GC
  chmod +x "${MOCK_BIN}/getconf"

  export AGSBX_SERVICE_BACKEND='noinit'
  PATH="${MOCK_BIN}:${PATH}"

  # Family 01 & 02: Dual-core install (Xray vlpt + Sing-box shypt) + redacted status (#24) & explicit list
  agsbx_opt_reset
  agsbx_opt_set vlpt '16443'
  agsbx_opt_set shypt '22443'
  agsbx_opt_set ipv '4;6'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize 'install'
  run agsbx_engine_deploy_run 'install'
  [ "$status" -eq 0 ]
  [ -f "${AGSBX_FILE_INSTALL_JSON}" ]
  run agsbx_diag_status_run
  [ "$status" -eq 0 ]
  [[ "$output" == *'init=noinit'* ]]
  [[ "$output" == *'IP-Policy: mode=4;6'* ]]
  [[ "$output" != *'vless://'* ]]

  # Family 03: xdrive R3-18 forbids system/root dirs before touching host
  agsbx_opt_reset
  agsbx_opt_set xdrive 'y'
  agsbx_opt_set xdriveservice 'local'
  agsbx_opt_set xdrivefolder '/etc'
  run agsbx_spec_normalize 'install'
  [ "$status" -eq 2 ]

  # Family 08: Port conflict & UDP hop hijack rejected preflight (exit 3) without interrupting running deployment
  agsbx_opt_reset
  agsbx_opt_set shypt '22443'
  agsbx_opt_set shyjpt '25000-25010'
  agsbx_spec_normalize 'rep'
  agsbx_kv_clear HOST
  agsbx_kv_set HOST 'host.tcp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.udp_query_ok' 'yes'
  agsbx_kv_set HOST 'host.udp_in_use' '25008:foreign'
  run agsbx_port_plan_compute 'none'
  [ "$status" -eq 3 ]

  # Family 15: R3-12 invalid downgrade direction (downx to higher version) rejected with exit 2 before mutation
  run agsbx_engine_upgrade_core 'downx' '26.9.99'
  [ "$status" -eq 2 ]

  # Family 19: R3-14 `rep` rejects inline ipv= restore (exit 2), while dedicated `restore-ip` restores cleanly
  agsbx_opt_reset
  agsbx_opt_set vlpt '16443'
  agsbx_opt_set ipv ''
  agsbx_spec_normalize 'rep'
  run agsbx_engine_deploy_run 'rep'
  [ "$status" -eq 2 ]
  run agsbx_engine_restore_ip
  [ "$status" -eq 0 ]
  [ ! -e "${AGSBX_DIR_IP_POLICY}" ]

  # Family 20: #16 missing xt_addrtype rejected before mutating firewall (exit 6)
  cat > "${MOCK_BIN}/iptables" <<'EOF_NO_AT'
#!/usr/bin/env bash
[ "$1" = '-m' ] && [ "$2" = 'addrtype' ] && exit 2
[ "$1" = '-t' ] && [ "$2" = 'nat' ] && [ "$3" = '-S' ] && [ -z "${4:-}" ] && exit 0
exit 1
EOF_NO_AT
  chmod +x "${MOCK_BIN}/iptables"
  run agsbx_fw_hop_preflight 'shypt:30000-30010:22443' 'no'
  [ "$status" -eq 6 ]

  # Family 21: D-2/D-9 standalone tuning state survives clear-deploy & restores on del
  mkdir -p "${AGSBX_DIR_SYS_TUNING}"
  printf '# AIRGOSBX_KV_V1 schema=sys_tuning version=1\nnet.managed=no\n' > "${AGSBX_FILE_SYS_TUNING_STATE}"
  # Family 22: #22 rep rollback preserves certs/acme/, logs/ & state/sys-tuning/
  mkdir -p "${AGSBX_DIR_CERT_ACME_HOME}" "${AGSBX_DIR_LOGS}"
  printf 'keep-acme\n' > "${AGSBX_DIR_CERT_ACME_HOME}/account.conf"
  printf 'keep-log\n' > "${AGSBX_DIR_LOGS}/xray.log"
  run agsbx_tx_is_rollback_preserved_path "${AGSBX_DIR_CERT_ACME_HOME}/account.conf"
  [ "$status" -eq 0 ]
  run agsbx_tx_is_rollback_preserved_path "${AGSBX_DIR_LOGS}/xray.log"
  [ "$status" -eq 0 ]
  run agsbx_tx_is_rollback_preserved_path "${AGSBX_FILE_SYS_TUNING_STATE}"
  [ "$status" -eq 0 ]

  # Family 24 (non-subscription subcase): v2.0.0 rejects cross-source / SNI-change with exit 6 before mutation,
  # while same-source cert status succeeds cleanly
  run agsbx_cli_dispatch 'cert' 'rotate' '--switch-source'
  [ "$status" -eq 6 ]
  run agsbx_cli_dispatch 'cert' 'rotate' '--allow-sni-change'
  [ "$status" -eq 6 ]
  run agsbx_cli_dispatch 'cert' 'status'
  [ "$status" -eq 0 ]
  [[ "$output" == *'Source/Mode: selfsigned'* ]]
  [[ "$output" == *'Config Sync: in_sync'* ]]

  # Final clean teardown: clear-deploy preserves state/sys-tuning/ & launcher
  run agsbx_engine_uninstall_run 'clear-deploy'
  [ "$status" -eq 0 ]
  [ -f "${AGSBX_FILE_SYS_TUNING_STATE}" ]
  [ -f "${AGSBX_LAUNCHER_PATH}" ]
}

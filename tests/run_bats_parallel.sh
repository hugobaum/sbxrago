#!/usr/bin/env bash
# Isolated parallel Bats suite runner for Airgosbx dev2 CI (Debian mawk/gawk & Alpine BusyBox).
# - Zero extra package dependencies (uses bash, bats, flock, mktemp, date).
# - Schedules heaviest suites first (LPT dynamic work queue) across up to 4 isolated workers.
# - Gives every worker its own root-owned 0700 HOME and 0700 TMPDIR; closes queue lock FD
#   inside a short-lived subshell so Bats tests never inherit FD 8/9 (#09).
# - Emits complete non-interleaved TAP output in original BATS_PLAN order and never swallows failures.

orig_suites=( "$@" )
total="${#orig_suites[@]}"
if [ "$total" -eq 0 ]; then
  printf 'run_bats_parallel.sh: no .bats files provided\n' >&2
  exit 2
fi

workers="${BATS_JOBS:-}"
case "$workers" in
  ''|*[!0-9]*|0)
    workers=$(nproc 2>/dev/null || printf '4')
    case "$workers" in
      ''|*[!0-9]*|0) workers=4 ;;
    esac
    ;;
esac
if [ "$workers" -gt 4 ]; then
  workers=4
fi
if [ "$workers" -gt "$total" ]; then
  workers="$total"
fi

# Longest-Processing-Time priority order; any unlisted/new .bats file is appended automatically.
heavy_order=(
  'p5_subscription.bats'
  'p5_export_unified.bats'
  'p3_protocols_dualcore.bats'
  'p2_deploy_e2e.bats'
  'p3_certs_upgrades.bats'
  'p4_caddy_and_mita.bats'
  'p3_init_and_golden.bats'
  'p6_gui_parity.bats'
  'p4_secondary_and_warp_argo.bats'
  'p3_host_policies.bats'
  'p1_core_spec.bats'
  'p2_transaction.bats'
  'p2_xray_secrets.bats'
  'p5_tui.bats'
)

queue_idx=()
queued_mask='|'
for hname in "${heavy_order[@]}"; do
  i=0
  while [ "$i" -lt "$total" ]; do
    if [ "${orig_suites[$i]##*/}" = "$hname" ]; then
      case "$queued_mask" in
        *"|${i}|"*) ;;
        *)
          queue_idx+=( "$i" )
          queued_mask="${queued_mask}${i}|"
          ;;
      esac
    fi
    i=$(( i + 1 ))
  done
done

i=0
while [ "$i" -lt "$total" ]; do
  case "$queued_mask" in
    *"|${i}|"*) ;;
    *)
      queue_idx+=( "$i" )
      queued_mask="${queued_mask}${i}|"
      ;;
  esac
  i=$(( i + 1 ))
done

if [ "${#queue_idx[@]}" -ne "$total" ]; then
  printf 'run_bats_parallel.sh: internal queue mismatch (%s != %s)\n' "${#queue_idx[@]}" "$total" >&2
  exit 1
fi

run_dir=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-bats-par.XXXXXX") || exit 1
chmod 0700 -- "$run_dir" || { rm -rf -- "$run_dir"; exit 1; }

# Prefer root-owned non-world-writable parent for isolated worker HOMEs (required by v1 S6.3 tests)
home_root=''
if [ "$(id -u)" -eq 0 ] && [ -d /root ] && [ -w /root ] && [ ! -L /root ]; then
  home_root=$(mktemp -d "/root/.agsbx-bats-homes.XXXXXX") || home_root=''
  if [ -n "$home_root" ]; then
    chmod 0700 -- "$home_root" || { rm -rf -- "$home_root"; home_root=''; }
  fi
fi
if [ -z "$home_root" ]; then
  home_root="${run_dir}/homes"
  mkdir -p -- "$home_root" && chmod 0700 -- "$home_root" || { rm -rf -- "$run_dir"; exit 1; }
fi

cleanup_par() {
  rm -rf -- "$run_dir"
  if [ -n "$home_root" ] && [ -d "$home_root" ]; then
    rm -rf -- "$home_root"
  fi
}
trap cleanup_par EXIT INT TERM

printf '0\n' > "${run_dir}/next_qpos"
: > "${run_dir}/queue.lock"

printf 'CI_BATS_PARALLEL engine=%s workers=%s suites=%s\n' "${AWK_ENGINE:-unknown}" "$workers" "$total"

wall_start=$(date +%s)
wpids=()

_run_worker() {
  trap - EXIT INT TERM
  local wid="$1"
  local w_home="${home_root}/w${wid}"
  local w_tmp="${run_dir}/w${wid}-tmp"
  local qpos='' idx='' suite_path='' t0=0 t1=0 rc=0

  mkdir -p -- "$w_home" "$w_tmp" && chmod 0700 -- "$w_home" "$w_tmp" || return 1
  while :; do
    # Acquire queue lock strictly inside a subshell so bats NEVER inherits FD 9 (#09)
    qpos=$(
      exec 9>>"${run_dir}/queue.lock" || exit 1
      flock 9 || exit 1
      cur=$(cat "${run_dir}/next_qpos")
      printf '%s\n' "$(( cur + 1 ))" > "${run_dir}/next_qpos"
      printf '%s\n' "$cur"
    ) || return 1
    case "$qpos" in
      ''|*[!0-9]*) return 1 ;;
    esac
    if [ "$qpos" -ge "$total" ]; then
      break
    fi
    idx="${queue_idx[$qpos]}"
    suite_path="${orig_suites[$idx]}"
    t0=$(date +%s)
    rc=0
    HOME="$w_home" TMPDIR="$w_tmp" bats --timing "$suite_path" >"${run_dir}/out.${idx}.log" 2>&1 || rc=$?
    t1=$(date +%s)
    printf '%s\n' "$rc" > "${run_dir}/out.${idx}.rc"
    printf '%s\n' "$(( t1 - t0 ))" > "${run_dir}/out.${idx}.sec"
  done
  return 0
}

w=1
while [ "$w" -le "$workers" ]; do
  _run_worker "$w" &
  wpids+=( "$!" )
  w=$(( w + 1 ))
done

worker_err=0
for wp in "${wpids[@]}"; do
  wait "$wp" || worker_err=1
done

wall_end=$(date +%s)
wall_s=$(( wall_end - wall_start ))

overall_rc="$worker_err"
slowest_sec=-1
slowest_name='none'
failed_suites=''

i=0
while [ "$i" -lt "$total" ]; do
  sname="${orig_suites[$i]##*/}"
  if [ ! -f "${run_dir}/out.${i}.rc" ]; then
    printf '=== %s (MISSING_RC) ===\n' "$sname"
    overall_rc=1
    failed_suites="${failed_suites}${failed_suites:+ }${sname}(missing_rc)"
    i=$(( i + 1 ))
    continue
  fi
  src_rc=$(cat "${run_dir}/out.${i}.rc")
  src_sec=$(cat "${run_dir}/out.${i}.sec")
  printf '=== %s (rc=%s, %ss) ===\n' "$sname" "$src_rc" "$src_sec"
  cat "${run_dir}/out.${i}.log"
  if [ "$src_rc" -ne 0 ]; then
    overall_rc=1
    failed_suites="${failed_suites}${failed_suites:+ }${sname}(rc=${src_rc})"
  fi
  if [ "$src_sec" -gt "$slowest_sec" ]; then
    slowest_sec="$src_sec"
    slowest_name="$sname"
  fi
  i=$(( i + 1 ))
done

printf 'CI_BATS_PARALLEL_SUMMARY engine=%s workers=%s suites=%s slowest=%s(%ss) wall_s=%s rc=%s\n' \
  "${AWK_ENGINE:-unknown}" "$workers" "$total" "$slowest_name" "$slowest_sec" "$wall_s" "$overall_rc"
if [ -n "$failed_suites" ]; then
  printf 'CI_BATS_FAILED_SUITES: %s\n' "$failed_suites" >&2
fi
exit "$overall_rc"

#!/usr/bin/env bash
# 配套维护：airgosbx.sh 与 airgosbx-gui.html 是同一套工具，必须成套维护、提交和发布。
# 修改任一文件时，须同步核对并修改另一文件的对应内容。
# 参数、默认值、协议归属、开关与互斥、校验、命令生成与还原及功能说明必须保持一致。
AIRGOSBX_VERSION='v1.3.5 (261214)'
# 仅在内置 XHTTP 默认参数改变时更新此标记，普通脚本版本更新不使旧命令失效。
XHTTP_DEFAULTS_VERSION='V26.09.08.1'
agsbxurl="${agsbxurl:-https://raw.githubusercontent.com/hugobaum/sbxrago/refs/heads/main/airgosbx.sh}"
# EAB 仅在对应 CA 的 ACME 注册步骤按需读取，禁止无关子进程继承敏感凭据。
export -n zerossl_eab_kid zerossl_eab_hmac sslcom_eab_kid sslcom_eab_hmac fmpass fmheader \
  vl_fmpass xh_fmpass vx_fmpass vw_fmpass vm_fmpass hy_fmpass \
  vx_fmheader vw_fmheader vm_fmheader hy_fmheader 2>/dev/null || true
export -n xheaders64 xh_xheaders64 vx_xheaders64 xvd_xheaders64 xva_xheaders64 2>/dev/null || true
export -n xdrive_client_id xdrive_client_secret xdrive_refresh_token 2>/dev/null || true
export -n uuid obfs_pass subid subauth subpass securl naiveuser naivepass mieruuser mierupass agk ARGO_AUTH \
  CF_Token CF_Key CF_Email CF_Account_ID CF_Zone_ID 2>/dev/null || true
# 编号 URL 与旧 securl 具有同等敏感性，任何子进程启动前移除 export 属性。
for secondary_input_name in ${!securl@}; do export -n "$secondary_input_name" 2>/dev/null || true; done
unset secondary_input_name
secondary_legacy_input=no
if [ "${secp+x}${securl+x}${secuot+x}" != '' ]; then secondary_legacy_input=yes; fi
# 说明：脚本使用了花括号展开、echo 转义等 Bash 语法，且安装后的 agsbx 快捷方式会按 shebang 执行；
# 固定使用 bash 可避免在以 dash 作为 /bin/sh 的系统（如 Debian/Ubuntu）上 `agsbx rep` 等命令静默失效。
#============================================================
# Airgosbx - 安全加固版一键代理部署脚本
# 基于 yonggekkk/argosbx
# 仓库：github.com/hugobaum/sbxrago
#============================================================

#============================================================
# [本地保护] 本脚本只允许在 Linux VPS 上运行，防止 macOS 误执行
#============================================================
os_name=$(uname -s 2>/dev/null || echo unknown)
if [ "$os_name" != "Linux" ]; then
echo "安全保护：airgosbx.sh 仅用于 Linux VPS，当前系统为 $os_name，已终止。"
return 1 2>/dev/null || exit 1
fi

is_root(){
  [ "$(id -u 2>/dev/null)" = "0" ]
}

# 进程探测助手：判断 agsbx 管理的 sing-box / xray / caddy 内核或 Mieru 代理是否在运行。
# 此前该长管道在第 1/8/12 段被逐字复制三次，现统一收敛为单一函数，杜绝逻辑漂移与维护遗漏。
agsbx_running(){
  agsbx_component_running xray || agsbx_component_running sing-box || agsbx_component_running caddy \
    || { [ -f "$HOME/agsbx/mita_managed" ] && command -v mita >/dev/null 2>&1 && mita status 2>/dev/null | grep -q 'RUNNING'; }
}

# 一次批量读取 /proc 可执行文件链接；NUL 分隔避免特殊文件名混淆记录。
# GNU find 在单进程内读取链接；其他平台保留逐项 readlink，不降低匹配范围。
agsbx_process_exe_links(){
  local proc_exe resolved
  if [ "$agsbx_find_printf" = yes ]; then
    find /proc -mindepth 2 -maxdepth 2 -name exe -type l -printf '%p\0%l\0' 2>/dev/null
  else
    for proc_exe in /proc/[0-9]*/exe; do
      [ -L "$proc_exe" ] || continue
      resolved=$(readlink -f "$proc_exe" 2>/dev/null) || continue
      printf '%s\0%s\0' "$proc_exe" "$resolved"
    done
  fi
}

# 自适应短间隔轮询等待：优先使用小数秒减少无效等待，精简 BusyBox 不支持时回退整秒。
agsbx_poll_sleep(){
  local interval="${1:-0.25}"
  if [ -z "${agsbx_subsec_sleep:-}" ]; then
    if sleep 0.05 2>/dev/null; then agsbx_subsec_sleep=yes; else agsbx_subsec_sleep=no; fi
  fi
  if [ "$agsbx_subsec_sleep" = yes ]; then
    sleep "$interval"
  else
    sleep 1
  fi
}

# 单次扫描 /proc 可执行文件链接，返回 "component|pid" 行列表，供状态与监控展示复用。
agsbx_snapshot_component_pids(){
  local proc_exe resolved pid comp
  local bin_xray="$HOME/agsbx/xray" bin_sb="$HOME/agsbx/sing-box"
  local bin_caddy="$HOME/agsbx/caddy" bin_cf="$HOME/agsbx/cloudflared"
  while IFS= read -r -d '' proc_exe && IFS= read -r -d '' resolved; do
    [[ "$proc_exe" =~ ^/proc/[0-9]+/exe$ ]] || continue
    resolved=${resolved% (deleted)}
    case "$resolved" in
      "$bin_xray") comp=xray ;;
      "$bin_sb") comp=sing-box ;;
      "$bin_caddy") comp=caddy ;;
      "$bin_cf") comp=cloudflared ;;
      *) continue ;;
    esac
    pid=${proc_exe#/proc/}
    printf '%s|%s\n' "$comp" "${pid%/exe}"
  done < <(agsbx_process_exe_links)
}

agsbx_snapshot_first_pid(){
  local snapshot="$1" component="$2" line
  while IFS= read -r line; do
    case "$line" in
      "${component}|"*)
        printf '%s' "${line#*|}"
        return 0 ;;
    esac
  done <<< "$snapshot"
  return 1
}

# 安装完成判定必须按本轮必需组件逐项检查，不能由另一个仍存活的内核掩盖失败。
agsbx_component_pids(){
  local component="$1" expected_exe proc_exe resolved pid
  case "$component" in
    xray) expected_exe="$HOME/agsbx/xray" ;;
    sing-box) expected_exe="$HOME/agsbx/sing-box" ;;
    caddy) expected_exe="$HOME/agsbx/caddy" ;;
    cloudflared) expected_exe="$HOME/agsbx/cloudflared" ;;
    *) return 1 ;;
  esac
  while IFS= read -r -d '' proc_exe && IFS= read -r -d '' resolved; do
    [[ "$proc_exe" =~ ^/proc/[0-9]+/exe$ ]] || continue
    resolved=${resolved% (deleted)}
    if [ "$resolved" = "$expected_exe" ]; then
      pid=${proc_exe#/proc/}; printf '%s\n' "${pid%/exe}"
    fi
  done < <(agsbx_process_exe_links)
}

agsbx_component_running(){
  [ -n "$(agsbx_component_pids "$1")" ]
}

stop_component_processes(){
  local component="$1" pid deadline
  for pid in $(agsbx_component_pids "$component"); do
    kill -TERM "$pid" 2>/dev/null || { kill -0 "$pid" 2>/dev/null && return 1; }
  done
  deadline=$((SECONDS + 10))
  while :; do
    agsbx_component_running "$component" || return 0
    [ "$SECONDS" -lt "$deadline" ] || break
    agsbx_poll_sleep 0.2
  done
  echo "错误：$component 进程尚未停止，保留其配置和文件。" >&2
  return 1
}

# 通用服务名仅在路径与受管可执行文件吻合时才属于本脚本。
managed_service_names(){
  case "$1" in
    xray) managed_sd=xr; managed_rc=xray; managed_bin=xray ;;
    sing-box|sb) managed_sd=sb; managed_rc=sing-box; managed_bin=sing-box ;;
    cloudflared|argo) managed_sd=argo; managed_rc=argo; managed_bin=cloudflared ;;
    caddy) managed_sd=agsbx-caddy; managed_rc=agsbx-caddy; managed_bin=caddy ;;
    *) return 1 ;;
  esac
}

service_file_owned(){
  local path="$1" component="$2" backend="$3" executable
  managed_service_names "$component" || return 1
  executable="$HOME/agsbx/$managed_bin"
  [ -f "$path" ] && [ ! -L "$path" ] || return 1
  case "$backend" in
    systemd) awk -v executable="$executable" '
      /^[[:space:]]*ExecStart=/ {
        line=$0; sub(/^[[:space:]]*/, "", line); count++
        if (index(line, "ExecStart=" executable " ") == 1 || index(line, "ExecStart=\"" executable "\" ") == 1) valid++
      }
      END {exit !(count == 1 && valid == 1)}
    ' "$path" ;;
    openrc) grep -Fxq "command=\"$executable\"" "$path" || { [ "$component" = cloudflared ] && grep -Fxq "command=\"$executable tunnel\"" "$path"; } ;;
    *) return 1 ;;
  esac
}

# 返回 0=受管，1=不存在，2=归属冲突。不得将冲突当作不存在覆盖。
managed_service_state(){
  local component="$1" path fragment
  managed_service_names "$component" || return 2
  if pidof systemd >/dev/null 2>&1; then
    path="/etc/systemd/system/$managed_sd.service"
    if [ -e "$path" ] || [ -L "$path" ]; then
      service_file_owned "$path" "$component" systemd && return 0
      return 2
    fi
    if [ "$component" = caddy ] && service_file_owned /etc/systemd/system/caddy.service caddy systemd; then
      managed_sd=caddy; return 0
    fi
    fragment=$(systemctl show "$managed_sd.service" -p LoadState -p FragmentPath 2>/dev/null)
    if printf '%s\n' "$fragment" | grep -Fxq 'LoadState=not-found'; then return 1; fi
    return 2
  elif command -v rc-service >/dev/null 2>&1; then
    path="/etc/init.d/$managed_rc"
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
      if [ "$component" = caddy ] && service_file_owned /etc/init.d/caddy caddy openrc; then managed_rc=caddy; return 0; fi
      return 1
    fi
    service_file_owned "$path" "$component" openrc && return 0
    return 2
  fi
  return 1
}

require_service_slot(){
  local state
  managed_service_state "$1" && return 0
  state=$?
  [ "$state" = 1 ] && return 0
  echo "错误：$1 服务名已被其他软件占用或无法确认归属，拒绝操作。" >&2
  return 1
}

stop_managed_service(){
  local component="$1" remove="${2:-no}" state
  if managed_service_state "$component"; then
    if pidof systemd >/dev/null 2>&1; then
      systemctl stop "$managed_sd" || return 1
      if [ "$remove" = yes ]; then
        # 省略 systemd 的链接删除提示，错误输出与返回值仍保留。
        systemctl --quiet disable "$managed_sd" || return 1
        rm -f -- "/etc/systemd/system/$managed_sd.service" || return 1
      fi
    else
      rc-service "$managed_rc" stop || return 1
      if [ "$remove" = yes ]; then
        rc-update del "$managed_rc" default || return 1
        rm -f -- "/etc/init.d/$managed_rc" || return 1
      fi
    fi
  else
    state=$?
    [ "$state" != 2 ] || echo "提示：保留不属于 Airgosbx 的 $component 服务。" >&2
  fi
  stop_component_processes "$component"
}

component_listener_specs(){
  local id ids
  case "$1" in
    xray)
      # socks5-xr 配置启用 "udp": true，启动期会固定监听同端口 TCP 与 UDP。
      printf '%s\n' 'xhttp-reality:port_xh:tcp' 'reality-vision:port_vl_re:tcp' \
        'vless-xhttp:port_vx:tcp' 'vless-ws:port_vw:tcp' 'vmess-xr:port_vm_ws:tcp' \
        'socks5-xr:port_so:tcp' 'socks5-xr:port_so:udp' 'hy2-xr:port_xhy2:udp' 'vless-kcp-xdns:port_xdns:udp' \
        'vlessenc-xhttp-cdn:port_xvcdn:tcp' 'vlessenc-xhttp-argo:port_xvargo:tcp' \
        'sub-https-proxy:subport.log:tcp' ;;
    sing-box)
      # ss-2022 默认同时固定监听 TCP 与 UDP；socks5-sb 启动期仅固定监听 TCP（UDP ASSOCIATE 按需建立）。
      printf '%s\n' 'hy2-sb:port_hy2:udp' 'tuic5-sb:port_tu:udp' 'anytls-sb:port_an:tcp' \
        'anyreality-sb:port_ar:tcp' 'ss-2022:port_ss:tcp' 'ss-2022:port_ss:udp' 'vmess-sb:port_vm_ws:tcp' \
        'socks5-sb:port_so:tcp' 'naive-secondary-in:naive_secondary_port:tcp' \
        'secondary-bridge-in:secondary_bridge_port:tcp' \
        'sub-https-proxy:subport.log:tcp'
      ids=$(secondary_saved_ids) || return 1
      for id in $ids; do
        [ "$id" != 0 ] || continue
        printf 'secondary-bridge-in-b%s:secondary_b%s_bridge_port:tcp\n' "$id" "$id"
      done ;;
    *) return 1 ;;
  esac
}

component_owns_listener(){
  local core="$1" port="$2" network="$3" output pids
  valid_port "$port" || return 1
  if [ "$#" = 5 ]; then pids="$4"; output="$5"
  else
    pids=$(agsbx_component_pids "$core")
    output=$(ss -H -lntup 2>/dev/null) || return 1
  fi
  [ -n "$pids" ] || return 1
  printf '%s\n' "$output" | awk -v port="$port" -v net="$network" -v pids="$pids" '
    BEGIN {count=split(pids, ids, /[[:space:]]+/)}
    $1 == net && $5 ~ (":" port "$") {
      for (i=1; i<=count; i++) if (ids[i] != "" && index($0, "pid=" ids[i] ",")) found=1
    }
    END {exit !found}'
}

# 仅解析顶层 inbounds 数组中各入站对象的直接 "tag" 字段，避免对整份 JSON 裸搜字符串误判。
core_config_has_inbound_tag(){
  local cfg="$1" tag="$2"
  [ -f "$cfg" ] && [ ! -L "$cfg" ] && [ -s "$cfg" ] && [ -n "$tag" ] || return 1
  awk -v target="$tag" '
    function unescape_json(s,   out, i, c, n) {
      out = ""; n = length(s)
      for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (c == "\\" && i < n) {
          i++; c = substr(s, i, 1)
          if (c == "n") out = out "\n"
          else if (c == "r") out = out "\r"
          else if (c == "t") out = out "\t"
          else out = out c
        } else {
          out = out c
        }
      }
      return out
    }
    { buf = buf $0 "\n" }
    END {
      len = length(buf)
      obj_depth = 0; arr_depth = 0
      in_inbounds = 0; inbounds_arr_depth = 0; inbound_obj_depth = 0
      capture_inbounds_arr = 0; capture_tag_val = 0
      found = 0
      i = 1
      while (i <= len) {
        ch = substr(buf, i, 1)
        if (ch ~ /[ \t\r\n]/) { i++; continue }
        if (ch == "\"") {
          i++; raw = ""; esc = 0
          while (i <= len) {
            c = substr(buf, i, 1)
            if (esc) { raw = raw "\\" c; esc = 0; i++; continue }
            if (c == "\\") { esc = 1; i++; continue }
            if (c == "\"") { i++; break }
            raw = raw c; i++
          }
          val = unescape_json(raw)
          j = i
          while (j <= len && substr(buf, j, 1) ~ /[ \t\r\n]/) j++
          if (j <= len && substr(buf, j, 1) == ":") {
            capture_inbounds_arr = 0; capture_tag_val = 0
            if (obj_depth == 1 && arr_depth == 0 && val == "inbounds") {
              capture_inbounds_arr = 1
            } else if (in_inbounds && obj_depth == inbound_obj_depth && arr_depth == inbounds_arr_depth && val == "tag") {
              capture_tag_val = 1
            }
          } else {
            if (capture_tag_val) {
              if (val == target) { found = 1; break }
              capture_tag_val = 0
            }
            capture_inbounds_arr = 0
          }
          continue
        }
        if (ch == ":") { i++; continue }
        if (ch == "[") {
          arr_depth++
          if (capture_inbounds_arr) {
            in_inbounds = 1; inbounds_arr_depth = arr_depth; inbound_obj_depth = obj_depth + 1
            capture_inbounds_arr = 0
          }
          capture_tag_val = 0
          i++; continue
        }
        if (ch == "]") {
          if (in_inbounds && arr_depth == inbounds_arr_depth) {
            in_inbounds = 0; break
          }
          arr_depth--
          capture_inbounds_arr = 0; capture_tag_val = 0
          i++; continue
        }
        if (ch == "{") {
          obj_depth++
          capture_inbounds_arr = 0; capture_tag_val = 0
          i++; continue
        }
        if (ch == "}") {
          obj_depth--
          capture_inbounds_arr = 0; capture_tag_val = 0
          i++; continue
        }
        capture_inbounds_arr = 0; capture_tag_val = 0
        i++
      }
      exit !found
    }
  ' "$cfg" 2>/dev/null
}

core_has_inbound(){
  local core="$1" tag="$2" cfg
  case "$core" in
    xray|xr) cfg="$HOME/agsbx/xr.json" ;;
    sing-box|sb) cfg="$HOME/agsbx/sb.json" ;;
    *) return 1 ;;
  esac
  core_config_has_inbound_tag "$cfg" "$tag"
}

wait_component_listeners(){
  local core="$1" config tag file network port ready deadline pids listeners entry specs tcp_ok=no
  local -a planned_ports=()
  if [ "$core" = caddy ]; then
    deadline=$((SECONDS + 5))
    while :; do
      pids=$(agsbx_component_pids caddy)
      listeners=$(ss -H -lntup 2>/dev/null) || return 1
      if [ -n "$pids" ] && component_owns_listener caddy 443 tcp "$pids" "$listeners"; then
        tcp_ok=yes
        if component_owns_listener caddy 443 udp "$pids" "$listeners"; then
          return 0
        fi
      else
        tcp_ok=no
      fi
      [ "$SECONDS" -lt "$deadline" ] || break
      agsbx_poll_sleep 0.25
    done
    if [ "$tcp_ok" = yes ]; then
      echo "警告：Caddy 已监听 443/TCP（H2 可用），但未检测到 443/UDP 监听（HTTP/3 不可用）；请检查是否有其他进程占用 UDP/443。" >&2
      return 0
    fi
    return 1
  fi
  [ "$core" = xray ] && config=xr.json || config=sb.json
  # 同一次等待只读取一次配置与端口计划；每轮重新采集运行状态，避免跨操作缓存 PID。
  specs=$(component_listener_specs "$core") || return 1
  while IFS=: read -r tag file network; do
    core_config_has_inbound_tag "$HOME/agsbx/$config" "$tag" || continue
    # atomic_text_file 写出的端口不带末尾换行；读取完整内容，不能把 read 的 EOF 当作失败。
    port=$(cat "$HOME/agsbx/$file" 2>/dev/null) || {
      echo "错误：无法读取 $core 入站 $tag 的端口状态文件 $file。"
      return 1
    }
    valid_port "$port" || {
      echo "错误：$core 入站 $tag 的端口状态文件 $file 格式无效。"
      return 1
    }
    planned_ports+=("$port:$network")
  done <<< "$specs"
  deadline=$((SECONDS + 5))
  while :; do
    ready=yes
    pids=$(agsbx_component_pids "$core")
    listeners=$(ss -H -lntup 2>/dev/null) || return 1
    [ -n "$pids" ] || ready=no
    for entry in "${planned_ports[@]}"; do
      component_owns_listener "$core" "${entry%:*}" "${entry#*:}" "$pids" "$listeners" || ready=no
    done
    [ "$ready" != yes ] || return 0
    [ "$SECONDS" -lt "$deadline" ] || break
    agsbx_poll_sleep 0.25
  done
  echo "错误：$core 未监听其已配置端口。"
  return 1
}

wait_agsbx_component(){
  local component="$1" deadline=$((SECONDS + 5))
  while :; do
    agsbx_component_running "$component" && return 0
    [ "$SECONDS" -lt "$deadline" ] || break
    agsbx_poll_sleep 0.2
  done
  return 1
}

subscription_http_binary(){
  local candidate path candidates
  if command -v apk >/dev/null 2>&1; then
    candidates="busybox-extras busybox"
  else
    candidates="busybox busybox-extras"
  fi
  for candidate in $candidates; do
    path=$(command -v "$candidate" 2>/dev/null) || continue
    "$path" --list 2>/dev/null | grep -qx 'httpd' || continue
    printf '%s\n' "$path"
    return 0
  done
  return 1
}

subscription_http_managed_pids(){
  local proc proc_exe resolved arg index pid
  local -a args
  while IFS= read -r -d '' proc_exe && IFS= read -r -d '' resolved; do
    [[ "$proc_exe" =~ ^/proc/[0-9]+/exe$ ]] || continue
    proc="${proc_exe%/exe}/cmdline"
    [ -r "$proc" ] || continue
    case "${resolved##*/}" in busybox|busybox-extras) ;; *) continue ;; esac
    args=()
    while IFS= read -r -d '' arg; do args+=("$arg"); done < "$proc"
    [ "${args[1]:-}" = httpd ] || continue
    for ((index=2; index+1<${#args[@]}; index++)); do
      if [ "${args[index]}" = -h ] && [ "${args[index+1]}" = "$HOME/websbx" ]; then
        pid=${proc#/proc/}; printf '%s\n' "${pid%/cmdline}"
        break
      fi
    done
  done < <(agsbx_process_exe_links)
}

subscription_http_managed_is_running(){
  [ -n "$(subscription_http_managed_pids)" ]
}

stop_subscription_http(){
  local pid attempt
  for pid in $(subscription_http_managed_pids); do
    kill -TERM "$pid" 2>/dev/null || { kill -0 "$pid" 2>/dev/null && return 1; }
  done
  for attempt in {1..10}; do
    subscription_http_managed_is_running || return 0
    sleep 1
  done
  echo "错误：订阅服务尚未停止，拒绝替换其文件。" >&2
  return 1
}

read_crontab_or_empty(){
  local destination="$1" error_file
  crontab_read_state=error
  error_file=$(mktemp) || return 1
  if LC_ALL=C crontab -l > "$destination" 2> "$error_file"; then
    crontab_read_state=present
    rm -f "$error_file"
    return 0
  fi
  local user message
  user=$(id -un) || { rm -f "$error_file"; return 1; }
  message=$(cat "$error_file")
  if [ "$message" = "no crontab for $user" ] || [ "$message" = "crontab: no crontab for $user" ] \
    || [ "$message" = "crontab: can't open '$user': No such file or directory" ] \
    || [ "$message" = "crontab: can't open '/var/spool/cron/crontabs/$user': No such file or directory" ] \
    || [ "$message" = "crontab: can't open '/var/spool/cron/$user': No such file or directory" ]; then
    : > "$destination"
    crontab_read_state=absent
    rm -f "$error_file"
    return 0
  fi
  echo "错误：无法读取现有 crontab，拒绝覆盖。"
  rm -f "$error_file"
  return 1
}

managed_script_path(){
  local candidate
  for candidate in /usr/local/bin/agsbx /usr/bin/agsbx "$HOME/bin/agsbx"; do
    if [ -e "$candidate" ] || [ -L "$candidate" ]; then
      shortcut_is_owned "$candidate" || { echo "错误：快捷命令路径被其他软件占用：$candidate" >&2; return 1; }
      printf '%s' "$candidate"; return 0
    fi
  done
  printf '%s' /usr/local/bin/agsbx
}

write_managed_cron(){
  local marker="$1" entry="$2" legacy="${3:-}" before after line
  command -v crontab >/dev/null 2>&1 || { echo "错误：无法注册维护任务，缺少 crontab。"; return 1; }
  before=$(mktemp) && after=$(mktemp) || return 1
  read_crontab_or_empty "$before" || { rm -f "$before" "$after"; return 1; }
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in *"# $marker") continue ;; esac
    [ -z "$legacy" ] || [ "$line" != "$legacy" ] || continue
    printf '%s\n' "$line" >> "$after" || { rm -f "$before" "$after"; return 1; }
  done < "$before"
  printf '%s # %s\n' "$entry" "$marker" >> "$after" \
    && crontab "$after" >/dev/null 2>&1 || { rm -f "$before" "$after"; return 1; }
  rm -f "$before" "$after"
}

remove_managed_cron(){
  local marker="$1" before after line removed=no
  command -v crontab >/dev/null 2>&1 || return 0
  before=$(mktemp) && after=$(mktemp) || return 1
  read_crontab_or_empty "$before" || { rm -f "$before" "$after"; return 1; }
  : > "$after" || { rm -f "$before" "$after"; return 1; }
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in *"# $marker") removed=yes; continue ;; esac
    printf '%s\n' "$line" >> "$after" || { rm -f "$before" "$after"; return 1; }
  done < "$before"
  if [ "$removed" = yes ]; then
    crontab "$after" >/dev/null 2>&1 || { rm -f "$before" "$after"; return 1; }
  fi
  rm -f "$before" "$after"
}

shortcut_is_owned(){
  [ -f "$1" ] && [ ! -L "$1" ] && grep -q '^AIRGOSBX_VERSION=' "$1" \
    && grep -Fq '# Airgosbx -' "$1"
}

component_cron_line(){
  local component="$1" mode="${2:-native}" script="${3:-}"
  if [ "$mode" = bridge ]; then
    [ "$component" = xray ] || return 1
    case "$script" in /usr/local/bin/agsbx|/usr/bin/agsbx|"$HOME/bin/agsbx") ;; *) return 1 ;; esac
    # 一条任务串行启动两个核心，避免与独立 SB cron 同时创建两个进程。
    # CLI 负责配置/归属检查和等待回环桥；这里只保存受管脚本路径，不保存连接凭据。
    printf '@reboot sleep 10 && umask 077 && env -u BASH_ENV -u ENV /bin/bash --noprofile --norc "%s" start sb > "$HOME/agsbx/secondary-startup.log" 2>&1 && env -u BASH_ENV -u ENV /bin/bash --noprofile --norc "%s" start xray >> "$HOME/agsbx/secondary-startup.log" 2>&1' "$script" "$script"
    return 0
  fi
  [ "$mode" = native ] || return 1
  case "$component" in
    xray|sing-box)
      printf '@reboot sleep 10 && /bin/sh -c "unset GODEBUG; nohup $HOME/agsbx/%s run -c $HOME/agsbx/%s.json > $HOME/agsbx/%s.log 2>&1 &"' \
        "$component" "$([ "$component" = xray ] && printf xr || printf sb)" "$component" ;;
    caddy)
      printf '%s' '@reboot sleep 10 && /bin/sh -c "unset GODEBUG; rm -f $HOME/agsbx/caddy-admin.sock; nohup $HOME/agsbx/caddy run --config $HOME/agsbx/Caddyfile > $HOME/agsbx/caddy.log 2>&1 &"' ;;
    *) return 1 ;;
  esac
}

legacy_naive_cron_matches(){
  local naive_secondary_port expected
  naive_secondary_port=$(cat "$HOME/agsbx/naive_secondary_port" 2>/dev/null)
  valid_port "$naive_secondary_port" || return 1
  expected='@reboot sleep 10 && /bin/sh -c "nohup $HOME/agsbx/sing-box run -c $HOME/agsbx/sb.json > $HOME/agsbx/sing-box.log 2>&1 & i=0; while [ \$i -lt 20 ]; do if command -v ss >/dev/null 2>&1; then ss -ltn 2>/dev/null | grep -q 127.0.0.1:'"$naive_secondary_port"' && break; elif command -v netstat >/dev/null 2>&1; then netstat -ltn 2>/dev/null | grep -q 127.0.0.1:'"$naive_secondary_port"' && break; fi; i=\$((i + 1)); sleep 1; done; rm -f $HOME/agsbx/caddy-admin.sock; nohup $HOME/agsbx/caddy run --config $HOME/agsbx/Caddyfile > $HOME/agsbx/caddy.log 2>&1 &"'
  [ "$1" = "$expected" ]
}

# 返回 0=本脚本受管行，1=非受管行（外部任务），2=无法安全识别的旧受管行（需 fail-closed）。
cron_line_is_managed(){
  local line="$1" mode="$2" component expected script legacy_caddy_cron legacy_xray_cron legacy_sb_cron status
  legacy_xray_cron='@reboot sleep 10 && /bin/sh -c "nohup $HOME/agsbx/xray run -c $HOME/agsbx/xr.json > $HOME/agsbx/xray.log 2>&1 &"'
  legacy_sb_cron='@reboot sleep 10 && /bin/sh -c "nohup $HOME/agsbx/sing-box run -c $HOME/agsbx/sb.json > $HOME/agsbx/sing-box.log 2>&1 &"'
  legacy_caddy_cron='@reboot sleep 10 && /bin/sh -c "rm -f $HOME/agsbx/caddy-admin.sock; nohup $HOME/agsbx/caddy run --config $HOME/agsbx/Caddyfile > $HOME/agsbx/caddy.log 2>&1 &"'
  for component in xray sing-box caddy; do
    case "$component:$mode" in caddy:rep|caddy:runtime-rep) continue ;; esac
    expected=$(component_cron_line "$component") || return 2
    if [ "$line" = "$expected" ] || [ "$line" = "$expected # AIRGOSBX_CORE" ]; then return 0; fi
  done
  if [ "$line" = "$legacy_xray_cron" ] || [ "$line" = "$legacy_xray_cron # AIRGOSBX_CORE" ] || \
     [ "$line" = "$legacy_sb_cron" ] || [ "$line" = "$legacy_sb_cron # AIRGOSBX_CORE" ]; then
    return 0
  fi
  case "$mode" in
    rep|runtime-rep) ;;
    *)
      if [ "$line" = "$legacy_caddy_cron" ] || [ "$line" = "$legacy_caddy_cron # AIRGOSBX_CORE" ]; then
        return 0
      fi ;;
  esac
  # 不依赖当前桥状态/当前快捷路径；回滚、改回原生或卸载时仍能精确识别此前生成的桥任务。
  for script in /usr/local/bin/agsbx /usr/bin/agsbx "$HOME/bin/agsbx"; do
    expected=$(component_cron_line xray bridge "$script") || return 2
    if [ "$line" = "$expected" ] || [ "$line" = "$expected # AIRGOSBX_CORE" ]; then return 0; fi
  done
  case "$mode:$line" in del:*'# AIRGOSBX_HOPPING'|rep:*'# AIRGOSBX_HOPPING'|all:*'# AIRGOSBX_HOPPING') return 0 ;; esac
  if argo_cron_line_is_managed "$line"; then return 0
  else
    status=$?
    if [ "$status" = 2 ]; then echo "错误：Argo 旧启动项无法安全识别，已保留。"; return 2; fi
  fi
  if subscription_cron_line_is_managed "$line"; then return 0
  else
    status=$?
    if [ "$status" = 2 ]; then echo "错误：订阅旧启动项无法安全识别，已保留。"; return 2; fi
  fi
  if { [ "$mode" = del ] || [ "$mode" = all ]; } && legacy_naive_cron_matches "$line"; then return 0; fi
  if [ "$mode" = del ] || [ "$mode" = all ]; then
    case "$line" in
      "30 2 * * * /bin/bash $HOME/agsbx/acme.sh --cron --home $HOME/agsbx/acme > /dev/null 2>&1"|\
      "20 3 * * * /bin/bash $HOME/agsbx/caddy_cert_reload.sh > /dev/null 2>&1"|\
      *'# AIRGOSBX_CERT_RENEW'|*'# AIRGOSBX_CERT_RELOAD') return 0 ;;
    esac
  fi
  return 1
}

split_managed_cron_lines(){
  local source="$1" managed_dest="$2" unmanaged_dest="$3" mode="$4" line status
  if [ -n "$managed_dest" ]; then : > "$managed_dest" || return 1; fi
  if [ -n "$unmanaged_dest" ]; then : > "$unmanaged_dest" || return 1; fi
  while IFS= read -r line || [ -n "$line" ]; do
    cron_line_is_managed "$line" "$mode"
    status=$?
    case "$status" in
      0)
        if [ -n "$managed_dest" ]; then
          printf '%s\n' "$line" >> "$managed_dest" || return 1
        fi ;;
      1)
        if [ -n "$unmanaged_dest" ]; then
          printf '%s\n' "$line" >> "$unmanaged_dest" || return 1
        fi ;;
      *) return 1 ;;
    esac
  done < "$source"
}

filter_component_cron(){
  local source="$1" destination="$2" mode="$3"
  split_managed_cron_lines "$source" '' "$destination" "$mode"
}

# 页面仅写入保护开关；Token 留在 URL fragment，密码仅在同源 HTTPS POST 正文中发送。
subscription_browser_page(){
  printf '<!doctype html>\n<!-- AIRGOSBX_SUBSCRIPTION_BROWSER_V1 -->\n<html lang="zh-CN" data-protected="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n' "${subscription_auth_mode:-yes}"
  cat <<'AIRGOSBX_SUBSCRIPTION_PAGE'
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'none'; base-uri 'none'; form-action 'none'">
<title>订阅文件</title><style>
:root{font:16px/1.6 system-ui,sans-serif;color:#19372f;background:#f4f5f0}body{margin:0;padding:24px 16px}main{max-width:440px;margin:12vh auto;background:#fff;border:1px solid #d4ded5;border-radius:16px;padding:24px}main.unlocked{max-width:1100px;margin:16px auto}.form-row,.actions{display:flex;gap:10px;flex-wrap:wrap}input{box-sizing:border-box;flex:1;min-width:0;width:200px;border:1px solid #aabbb0;border-radius:8px;padding:12px;font:inherit}button,a.download{box-sizing:border-box;background:#235e49;color:white;border:0;border-radius:8px;padding:12px 18px;font:inherit;cursor:pointer;text-decoration:none;white-space:nowrap}button:disabled,input:disabled{opacity:.5;cursor:default}button:not(:disabled):active,a.download:active{transform:translateY(1px)}input:focus-visible,button:focus-visible,a:focus-visible{outline:2px solid #235e49;outline-offset:3px}.actions{margin-bottom:16px}.actions button,.actions a{padding:8px 16px;font-size:14px}a.download{background:#e7eee8;color:#235e49}pre{margin:0;white-space:pre-wrap;overflow-wrap:anywhere;font:14px/1.8 ui-monospace,SFMono-Regular,Consolas,monospace}#status{margin:12px 0 0;color:#9c3535;font-size:14px}[hidden]{display:none!important}
html[data-protected="no"] #access{display:none}.actions button,.actions a{min-height:44px}
</style></head><body><main id="panel">
<form id="access" autocomplete="off"><div class="form-row"><input id="password" type="password" aria-label="订阅密码" placeholder="输入密码" autocomplete="off" spellcheck="false" autocapitalize="off" maxlength="128" required disabled><button id="submit" type="submit" disabled>查看</button></div></form>
<p id="status" role="status" aria-live="polite" hidden></p><div id="actions" class="actions" hidden><button id="copy" type="button" aria-live="polite">复制全部</button><a id="download" class="download">下载</a></div><pre id="content" hidden></pre><noscript><p>请启用 JavaScript。</p></noscript></main>
<script>
(() => {
  'use strict';
  const form = document.getElementById('access');
  const password = document.getElementById('password');
  const submit = document.getElementById('submit');
  const status = document.getElementById('status');
  const panel = document.getElementById('panel');
  const actions = document.getElementById('actions');
  const copy = document.getElementById('copy');
  const content = document.getElementById('content');
  const download = document.getElementById('download');
  const requiresPassword = document.documentElement.dataset.protected !== 'no';
  let resource = null;
  let objectUrl = null;
  let activeController = null;
  let requestGeneration = 0;
  let pageActive = true;
  let pageLoaded = false;
  const showError = (message = '') => {
    status.textContent = message;
    status.hidden = !message;
  };
  const clearOutput = () => {
    form.hidden = !requiresPassword;
    panel.classList.remove('unlocked');
    actions.hidden = true;
    copy.disabled = false;
    copy.textContent = '复制全部';
    showError();
    content.textContent = '';
    content.hidden = true;
    download.removeAttribute('href');
    if (objectUrl) URL.revokeObjectURL(objectUrl);
    objectUrl = null;
  };
  const resetRequest = () => {
    ++requestGeneration;
    if (activeController) activeController.abort();
    activeController = null;
    resource = null;
    password.value = '';
    password.disabled = true;
    submit.disabled = true;
    submit.textContent = '查看';
    clearOutput();
  };
  const parseCurrentHash = () => {
    resource = null;
    password.disabled = true;
    submit.disabled = true;
    if (location.protocol !== 'https:') {
      showError('请使用 HTTPS 地址。');
      return;
    }
    const match = /^#([A-Za-z0-9_-]{16,128})\/jhsub\.txt$/.exec(location.hash);
    if (!match) {
      showError('订阅地址无效。');
      return;
    }
    resource = {path: '/cgi-bin/sub/' + match[1] + '/jhsub.txt', rawPath: '/' + match[1] + '/jhsub.txt', name: 'jhsub.txt'};
    password.disabled = !requiresPassword;
    submit.disabled = !requiresPassword;
    showError();
    if (!requiresPassword) loadContent();
  };
  window.addEventListener('load', () => {
    pageLoaded = true;
    if (pageActive) parseCurrentHash();
  }, {once: true});
  async function loadContent() {
    if (!pageActive || !resource || location.protocol !== 'https:' || activeController || (requiresPassword && submit.disabled)) return;
    clearOutput();
    if (requiresPassword && !/^[A-Za-z0-9._~-]{16,128}$/.test(password.value)) {
      showError('密码格式不正确。');
      return;
    }
    let requestPassword = requiresPassword ? password.value : '';
    password.value = '';
    password.disabled = true;
    submit.disabled = true;
    submit.textContent = '查看中…';
    const controller = new AbortController();
    activeController = controller;
    const generation = ++requestGeneration;
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch(requiresPassword ? resource.path : resource.rawPath, {
        method: requiresPassword ? 'POST' : 'GET', headers: requiresPassword ? {'Content-Type': 'text/plain'} : {},
        body: requiresPassword ? requestPassword : undefined, credentials: 'omit',
        cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer', signal: controller.signal
      });
      requestPassword = '';
      if (!pageActive || generation !== requestGeneration) return;
      if (response.status === 403) throw new Error(requiresPassword ? '密码错误。' : '订阅暂不可用。');
      if (response.status === 401) throw new Error('请更新服务端。');
      if (response.status !== 200) throw new Error('订阅暂不可用。');
      const text = await response.text();
      if (!pageActive || generation !== requestGeneration) return;
      if (!text.trim()) throw new Error('订阅内容为空。');
      if (!requiresPassword && !/^[A-Za-z][A-Za-z0-9+.-]*:\/\//m.test(text)) throw new Error('保护设置已更新，请刷新页面。');
      content.textContent = text;
      content.hidden = false;
      objectUrl = URL.createObjectURL(new Blob([text], {type: 'text/plain;charset=utf-8'}));
      download.href = objectUrl;
      download.download = resource.name;
      form.hidden = true;
      showError();
      panel.classList.add('unlocked');
      actions.hidden = false;
      copy.focus({preventScroll: true});
    } catch (error) {
      if (!pageActive || generation !== requestGeneration) return;
      showError(error.name === 'AbortError' ? '请求超时，请重试。' :
        error instanceof TypeError ? '连接失败，请重试。' : error.message);
    } finally {
      requestPassword = '';
      clearTimeout(timer);
      if (activeController === controller) activeController = null;
      if (pageActive && generation === requestGeneration) {
        password.disabled = !requiresPassword || form.hidden;
        submit.disabled = !requiresPassword || form.hidden;
        submit.textContent = '查看';
      }
    }
  }
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    loadContent();
  });
  copy.addEventListener('click', async () => {
    if (!pageActive || actions.hidden || copy.disabled || !content.textContent) return;
    const generation = requestGeneration;
    const text = content.textContent;
    copy.disabled = true;
    let copied = false;
    try {
      if (!navigator.clipboard?.writeText) throw new Error('fallback');
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch {
      if (!pageActive || generation !== requestGeneration) return;
      const area = document.createElement('textarea');
      area.value = text;
      area.readOnly = true;
      area.setAttribute('aria-label', '订阅内容');
      area.style.position = 'fixed';
      area.style.left = '-9999px';
      document.body.append(area);
      try {
        area.focus({preventScroll: true});
        area.select();
        area.setSelectionRange(0, area.value.length);
        copied = document.execCommand('copy');
      } catch {} finally { area.remove(); }
    } finally {
      if (pageActive && generation === requestGeneration) {
        copy.disabled = false;
        copy.textContent = copied ? '已复制' : '请手动复制';
        copy.focus({preventScroll: true});
        if (!copied) {
          const selection = window.getSelection();
          if (selection) {
            const range = document.createRange();
            range.selectNodeContents(content);
            selection.removeAllRanges();
            selection.addRange(range);
          }
        }
      }
    }
  });
  window.addEventListener('pagehide', () => {
    pageActive = false;
    resetRequest();
  });
  window.addEventListener('pageshow', (event) => {
    if (!event.persisted) return;
    pageActive = true;
    resetRequest();
    if (pageLoaded) parseCurrentHash();
  });
  window.addEventListener('hashchange', () => {
    resetRequest();
    if (pageLoaded && pageActive) parseCurrentHash();
  });
})();
</script></body></html>
AIRGOSBX_SUBSCRIPTION_PAGE
}

subscription_browser_page_owned(){
  local page="$HOME/websbx/index.html"
  [ -f "$page" ] && [ ! -L "$page" ] && [ "$(stat -c '%u:%a' "$page" 2>/dev/null)" = '0:600' ] || return 1
  [ "$(head -n 2 "$page")" = $'<!doctype html>\n<!-- AIRGOSBX_SUBSCRIPTION_BROWSER_V1 -->' ]
}

subscription_browser_page_valid(){
  local page="$HOME/websbx/index.html" expected actual
  subscription_browser_page_owned || return 1
  expected=$(subscription_browser_page | sha256sum) && actual=$(sha256sum < "$page") || return 1
  [ "${actual%% *}" = "${expected%% *}" ]
}

# 公开根目录前严格限制内容；归属标记不能为额外文件、链接或 CGI 目录提供放行。
subscription_tree_is_owned(){
  local root="$HOME/websbx" directory file target marked=no token
  [ ! -L "$root" ] && [ -d "$root" ] || return 1
  [ "$(stat -c '%u' "$root" 2>/dev/null)" = 0 ] || return 1
  if [ -e "$root/.airgosbx-subscription" ] || [ -L "$root/.airgosbx-subscription" ]; then
    [ -f "$root/.airgosbx-subscription" ] && [ ! -L "$root/.airgosbx-subscription" ] \
      && [ "$(cat "$root/.airgosbx-subscription")" = AIRGOSBX_SUBSCRIPTION_V1 ] || return 1
    marked=yes
  fi
  for directory in "$root"/* "$root"/.[!.]* "$root"/..?*; do
    [ -e "$directory" ] || [ -L "$directory" ] || continue
    if [ "${directory##*/}" = .airgosbx-subscription ]; then continue; fi
    if [ "${directory##*/}" = index.html ]; then
      [ "$marked" = yes ] && subscription_browser_page_owned || return 1
      continue
    fi
    if [ "${directory##*/}" = cgi-bin ]; then
      [ "$marked" = yes ] && subscription_cgi_tree_owned || return 1
      continue
    fi
    [ -d "$directory" ] && [ ! -L "$directory" ] || return 1
    token=${directory##*/}
    if [ "$marked" = yes ]; then
      [[ "$token" =~ ^[A-Za-z0-9_-]{16,128}$ ]] || return 1
    else
      # 旧版短 Token 仅可凭固定符号链接确认归属并清理，不能据此启动订阅服务。
      [[ "$token" =~ ^[A-Za-z0-9_-]{1,128}$ ]] || return 1
    fi
    for file in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
      [ -e "$file" ] || [ -L "$file" ] || continue
      case "${file##*/}" in clmi.yaml|jhsub.txt|httpd.conf) ;; *) return 1 ;; esac
      if [ -L "$file" ]; then
        target=$(readlink "$file") || return 1
        case "${file##*/}:$target" in
          "clmi.yaml:$HOME/agsbx/clmi.yaml"|"jhsub.txt:$HOME/agsbx/jh.txt") ;;
          *) return 1 ;;
        esac
      else
        [ "$marked" = yes ] && [ -f "$file" ] || return 1
      fi
    done
  done
}

remove_subscription_tree(){
  [ -e "$HOME/websbx" ] || [ -L "$HOME/websbx" ] || return 0
  subscription_tree_is_owned || { echo "错误：websbx 目录含有非受管内容，已保留。" >&2; return 1; }
  if [ "${rep_mode:-no}" = yes ] && [ "${rep_transaction_active:-no}" != restoring ]; then
    rep_websbx_touched=yes
  fi
  rm -rf -- "$HOME/websbx"
}

agsbx_install_marker_file(){
  printf '%s/agsbx/.airgosbx-install' "$HOME"
}

agsbx_install_marker_valid(){
  local marker
  marker=$(agsbx_install_marker_file)
  [ -f "$marker" ] && [ ! -L "$marker" ] \
    && [ "$(stat -c '%u' "$marker" 2>/dev/null)" = 0 ] \
    && [ "$(cat "$marker" 2>/dev/null)" = AIRGOSBX_INSTALL_V1 ]
}

agsbx_write_install_marker(){
  local marker
  marker=$(agsbx_install_marker_file)
  [ -d "$HOME/agsbx" ] && [ ! -L "$HOME/agsbx" ] || return 1
  atomic_text_file "$marker" AIRGOSBX_INSTALL_V1
}

# 集中声明 $HOME/agsbx 顶层受管文件、专属目录与严格临时命名规则，共用于 del、rep 快照与权限收紧。
agsbx_entry_is_managed(){
  local entry_name="$1"
  case "$entry_name" in
    .airgosbx-install|sbx_update|\
    xray|sing-box|caddy|cloudflared|\
    xray.log|sing-box.log|caddy.log|argo.log|secondary-startup.log|\
    Caddyfile|caddy-admin.sock|caddy_build_info|caddy_cert_maintenance.log|caddy_cert_reload.sh|.caddy_cert_fp|caddy_storage|\
    xr.json|sb.json|mita.json|\
    jh.txt|clmi.yaml|server_ip.log|name|cdnym|sni.txt|ym_vl_re|uuid|sskey|obfs_pass|\
    socks_user|socks_pass|socks_credentials_version|transport_paths_version|\
    xrk|sbk|vlvm|\
    xdns-client.json|xdns_domain|xdns_resolver|\
    xicmp-client.json|xicmp_enabled|xicmp_echo_ignore_all.prev|\
    xdrive-client.json|\
    shyjpt|xhyjpt|hopping_managed|hopping_managed_v4|hopping_managed_v6|\
    sbargoym.log|sbargotoken.log|argoport.log|\
    naive_domain|naive_user|naive_pass|naive_secondary_port|naive_secondary_pass|\
    mita_managed|mita_created_resources|mita_cleanup_pending|\
    mieru_user|mieru_pass|mieru_port_range|mieru_protocol|mieru_mtu|mieru_mux|\
    mieru_hs|mieru_unlock|mieru_hint|mieru_idle|mieru_traffic_seed|mieru_traffic_pattern|mieru_ufw_rule|\
    secondary_secp|secondary_meta|secondary_backends|secondary_ids|secondary_bridge_port|secondary_bridge_pass|\
    acme|acme.sh|acme_ca|acme_issue.log|acme_upstream_ref|acmecer|dnsapi|ca.conf|openssl|\
    cert_mode|cert_source|cert_identifier|cert_file_path|key_file_path|cert_sha256.txt|cert_renewal.log|\
    subport.log|subport_real.log|subtoken.log|\
    sub_auth_mode|sub_format|sub_password|sub_httpd.conf|sub_gateway.sh|sub_helper.sh|sub_http_start.sh|sub_publish_pending|sub_plain|\
    ip_policy|\
    .Caddyfile.new|.agsbx-caddy.service.new|.agsbx-caddy.init.new|.stage_caddy|.stage_mita)
      return 0 ;;
  esac
  if [[ "$entry_name" =~ ^port_(an|ar|hy2|mieru|so|ss|tu|vl_re|vm_ws|vw|vx|xdns|xh|xhy2|xvargo|xvcdn)$ ]]; then
    return 0
  fi
  if [[ "$entry_name" =~ ^transport_(vm|vw|vx|xh|xvd|xva)$ ]]; then
    return 0
  fi
  if [[ "$entry_name" =~ ^(direct|xray)_(xh|vl|vx|vw|vm|hy|xvd|xva)_profile$ ]]; then
    return 0
  fi
  if [[ "$entry_name" =~ ^secondary_b[0-9]+_(secp|meta|backends|bridge_port|bridge_pass)$ ]]; then
    return 0
  fi
  if [[ "$entry_name" =~ ^\.(stage-xray|stage-singbox|kernel-rollback|port-plan|caddy-renewal|cloudflared|direct-profile|sbargotoken|subscription-check|subscription-cipher|subscription-src|subscription-stage|acme-update|agsbx-text|agsbx-ip-policy|agsbx-script|agsbx-eab|agsbx-mita-stage|agsbx-mita-reload|agsbx-upm-backup|new)\.[A-Za-z0-9._-]+$ ]]; then
    return 0
  fi
  return 1
}

agsbx_has_owned_external_service(){
  local unit component path
  for unit in xr.service:xray sb.service:sing-box argo.service:cloudflared agsbx-caddy.service:caddy caddy.service:caddy; do
    path="/etc/systemd/system/${unit%%:*}"; component="${unit#*:}"
    service_file_owned "$path" "$component" systemd && return 0
  done
  for unit in xray:xray sing-box:sing-box argo:cloudflared agsbx-caddy:caddy caddy:caddy; do
    path="/etc/init.d/${unit%%:*}"; component="${unit#*:}"
    service_file_owned "$path" "$component" openrc && return 0
  done
  hopping_service_owned && return 0
  mita_secondary_dependency_owned && return 0
  subscription_startup_owned /etc/local.d/alpinesubsbx.start && return 0
  return 1
}

agsbx_has_owned_shortcut(){
  local shortcut
  for shortcut in /usr/local/bin/agsbx /usr/bin/agsbx "$HOME/bin/agsbx"; do
    shortcut_is_owned "$shortcut" && return 0
  done
  return 1
}

agsbx_has_owned_websbx_marker(){
  [ -f "$HOME/websbx/.airgosbx-subscription" ] && [ ! -L "$HOME/websbx/.airgosbx-subscription" ] \
    && [ "$(stat -c '%u' "$HOME/websbx/.airgosbx-subscription" 2>/dev/null)" = 0 ] \
    && [ "$(cat "$HOME/websbx/.airgosbx-subscription" 2>/dev/null)" = AIRGOSBX_SUBSCRIPTION_V1 ]
}

agsbx_has_owned_ip_policy_marker(){
  [ -f "$HOME/agsbx/ip_policy/marker" ] && [ ! -L "$HOME/agsbx/ip_policy/marker" ] \
    && [ "$(stat -c '%u' "$HOME/agsbx/ip_policy/marker" 2>/dev/null)" = 0 ] \
    && [ "$(cat "$HOME/agsbx/ip_policy/marker" 2>/dev/null)" = "${ip_policy_marker:-AIRGOSBX_IP_POLICY_V1}" ]
}

# 兼容缺少 .airgosbx-install 的旧版部署：以多项独立证据交叉确认归属。
agsbx_dir_has_legacy_evidence(){
  local evidence=0 item has_core_binary=no
  agsbx_has_owned_ip_policy_marker && return 0
  for item in xray sing-box caddy cloudflared; do
    if [ -f "$HOME/agsbx/$item" ] && [ ! -L "$HOME/agsbx/$item" ] && [ -x "$HOME/agsbx/$item" ]; then
      has_core_binary=yes
      break
    fi
  done
  if [ "$has_core_binary" = no ] && [ -f "$HOME/agsbx/mita_managed" ] && [ ! -L "$HOME/agsbx/mita_managed" ] \
    && command -v mita >/dev/null 2>&1; then
    has_core_binary=yes
  fi
  [ "$has_core_binary" != yes ] || evidence=$((evidence + 1))
  for item in xr.json sb.json Caddyfile mita.json mita_managed mita_cleanup_pending sbx_update uuid cert_mode sub_auth_mode sub_format jh.txt subtoken.log; do
    if [ -f "$HOME/agsbx/$item" ] && [ ! -L "$HOME/agsbx/$item" ]; then
      evidence=$((evidence + 1))
      break
    fi
  done
  agsbx_has_owned_external_service && evidence=$((evidence + 1))
  agsbx_has_owned_shortcut && evidence=$((evidence + 1))
  agsbx_has_owned_websbx_marker && evidence=$((evidence + 1))
  [ "$evidence" -ge 2 ]
}

agsbx_verify_uninstall_ownership(){
  if [ -e "$HOME/agsbx" ] || [ -L "$HOME/agsbx" ]; then
    [ -d "$HOME/agsbx" ] && [ ! -L "$HOME/agsbx" ] && [ "$(stat -c '%u' "$HOME/agsbx" 2>/dev/null)" = 0 ] || {
      echo "错误：部署目录类型或属主异常，已停止卸载且未改动任何服务。"
      return 1
    }
    if agsbx_install_marker_valid || agsbx_dir_has_legacy_evidence; then
      return 0
    fi
    echo "错误：无法确认 $HOME/agsbx 属于 Airgosbx 部署（缺少安装识别且部署证据不足），已停止卸载且未改动任何服务。"
    return 1
  fi
  if agsbx_has_owned_external_service || agsbx_has_owned_shortcut || agsbx_has_owned_websbx_marker; then
    return 0
  fi
  echo "错误：未检测到已安装的 Airgosbx 部署或受管组件，拒绝执行卸载。"
  return 1
}

remove_managed_agsbx_dir(){
  local agsbx_dir="$HOME/agsbx" entry entry_name
  local -a unknown_entries=()
  [ -n "$HOME" ] && [ "$HOME" != / ] && [ "$agsbx_dir" = "$HOME/agsbx" ] || {
    echo "错误：卸载目录边界检查失败。"
    return 1
  }
  [ -e "$agsbx_dir" ] || [ -L "$agsbx_dir" ] || return 0
  [ -d "$agsbx_dir" ] && [ ! -L "$agsbx_dir" ] && [ "$(stat -c '%u' "$agsbx_dir" 2>/dev/null)" = 0 ] || {
    echo "错误：部署目录类型或属主异常，拒绝删除。"
    return 1
  }
  for entry in "$agsbx_dir"/* "$agsbx_dir"/.[!.]* "$agsbx_dir"/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    entry_name=${entry##*/}
    if agsbx_entry_is_managed "$entry_name"; then
      rm -rf -- "$entry" || { echo "错误：无法删除受管项目：$entry"; return 1; }
    else
      unknown_entries+=("$entry_name")
    fi
  done
  if [ "${#unknown_entries[@]}" -gt 0 ]; then
    echo "提示：已清除所有 Airgosbx 受管文件；以下未知或非受管内容保留在 $agsbx_dir 中，请人工核对："
    for entry_name in "${unknown_entries[@]}"; do
      printf '  - %s\n' "$entry_name"
    done
    return 0
  fi
  rmdir -- "$agsbx_dir" || { echo "错误：部署目录仍有未清理内容，未执行强制删除：$agsbx_dir"; return 1; }
}

prepare_runtime_operation(){
  local action="$1" lock_file="$HOME/.agsbx-operation.lock" directory_mode read_only=no ancestor owner
  case "$HOME" in /*) ;; *) echo "错误：HOME 必须为绝对路径。"; return 1 ;; esac
  case "$HOME" in /|*[!A-Za-z0-9_./-]*) echo "错误：HOME 路径不适合系统服务模板。"; return 1 ;; esac
  [ "$(readlink -f "$HOME")" = "$HOME" ] || { echo "错误：HOME 必须使用规范路径。"; return 1; }
  ancestor="$HOME"
  while :; do
    owner=$(stat -c '%u' "$ancestor") && directory_mode=$(stat -c '%a' "$ancestor") || return 1
    [[ "$directory_mode" =~ ^[0-7]{3,4}$ ]] && [ "$owner" = 0 ] && [ "$((8#$directory_mode & 0022))" = 0 ] \
      || { echo "错误：HOME 及其父目录必须由 root 拥有且不可被其他用户改写；sudo 调用请使用受保护的 root HOME。"; return 1; }
    [ "$ancestor" != / ] || break
    ancestor=${ancestor%/*}; [ -n "$ancestor" ] || ancestor=/
  done
  if [ -e "$HOME/agsbx" ] || [ -L "$HOME/agsbx" ]; then
    [ -d "$HOME/agsbx" ] && [ ! -L "$HOME/agsbx" ] \
      && [ "$(stat -c '%u' "$HOME/agsbx")" = 0 ] || { echo "错误：部署目录类型或属主异常。"; return 1; }
  fi
  if [ -d "$HOME/agsbx" ]; then
    directory_mode=$(stat -c '%a' "$HOME/agsbx") || return 1
    [[ "$directory_mode" =~ ^[0-7]{3,4}$ ]] && [ "$((8#$directory_mode & 0022))" = 0 ] \
      || { echo "错误：部署目录允许其他用户写入，请先核对其内容与权限。"; return 1; }
  fi
  case "$action" in
    list|status|stats|top) read_only=yes ;;
    '') if agsbx_installed && [ "$ipv_request_set" != yes ]; then read_only=yes; fi ;;
  esac
  if [ "$read_only" = yes ] && [ ! -e "$lock_file" ] && [ ! -L "$lock_file" ]; then return 0; fi
  command -v flock >/dev/null 2>&1 || { echo "错误：协调部署需要系统 flock 命令，请先准备该工具。"; return 1; }
  if [ -e "$lock_file" ] || [ -L "$lock_file" ]; then
    [ -f "$lock_file" ] && [ ! -L "$lock_file" ] && [ "$(stat -c '%u' "$lock_file")" = 0 ] || return 1
  fi
  if [ "$read_only" = yes ]; then
    exec 8<"$lock_file" || return 1
    flock -sn 8 || { echo "部署正在修改，请稍后查看。"; return 1; }
    return 0
  fi
  exec 8>>"$lock_file" || return 1
  flock -n 8 || { echo "错误：另一个 Airgosbx 修改或证书维护操作正在执行。"; return 1; }
  if [ "$action" = '' ] && ! agsbx_installed && [ "${ip_policy_recovery_only:-no}" != yes ]; then
    if [ -d "$HOME/agsbx" ]; then
      if ! agsbx_install_marker_valid; then
        if find "$HOME/agsbx" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null | grep -q .; then
          if ! agsbx_dir_has_legacy_evidence; then
            echo "错误：$HOME/agsbx 已存在非空内容且缺少 Airgosbx 归属证据，拒绝接管无关目录。"
            return 1
          fi
        fi
        agsbx_write_install_marker || return 1
      fi
    else
      mkdir -pm 700 "$HOME/agsbx" || return 1
      agsbx_write_install_marker || return 1
    fi
  fi
}

subscription_cron_line_is_managed(){
  local line="$1" port binary endpoint expected
  case "$line" in *'# AIRGOSBX_SUBSCRIPTION_HTTP') return 0 ;; @reboot*) ;; *) return 1 ;; esac
  port=$(cat "$HOME/agsbx/subport_real.log" 2>/dev/null)
  if valid_port "$port"; then
    for binary in /bin/busybox /usr/bin/busybox /bin/busybox-extras /usr/bin/busybox-extras; do
      for endpoint in "$port" "127.0.0.1:$port"; do
        expected="@reboot sleep 10 && /bin/bash -c '\"$binary\" httpd -f -p $endpoint -h \"$HOME/websbx\" > /dev/null 2>&1 &'"
        [ "$line" != "$expected" ] || return 0
      done
    done
  fi
  case "$line" in *httpd*websbx*) return 2 ;; *) return 1 ;; esac
}

subscription_cron_has_managed_startup(){
  local line cron_tmp found=no
  cron_tmp=$(mktemp) || return 2
  read_crontab_or_empty "$cron_tmp" || { rm -f "$cron_tmp"; return 2; }
  while IFS= read -r line || [ -n "$line" ]; do
    if subscription_cron_line_is_managed "$line"; then found=yes; break
    elif [ "$?" = 2 ]; then rm -f "$cron_tmp"; return 2; fi
  done < "$cron_tmp"
  rm -f "$cron_tmp"
  [ "$found" = yes ] && return 0
  return 1
}

filter_managed_subscription_cron(){
  local source="$1" destination="$2" line
  : > "$destination" || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    if subscription_cron_line_is_managed "$line"; then continue
    elif [ "$?" = 2 ]; then return 1; fi
    printf '%s\n' "$line" >> "$destination" || return 1
  done < "$source"
}

subscription_startup_owned(){
  local path="$1" content port binary endpoint expected
  [ -f "$path" ] && [ ! -L "$path" ] || return 1
  content=$(cat "$path") || return 1
  case "$content" in *'# AIRGOSBX_SUBSCRIPTION_HTTP'*) return 0 ;; esac
  expected=$'#!/bin/bash\n# Airgosbx disabled an unsafe legacy subscription startup entry.\nexit 1'
  [ "$content" != "$expected" ] || return 0
  port=$(cat "$HOME/agsbx/subport_real.log" 2>/dev/null)
  valid_port "$port" || return 1
  for binary in /bin/busybox /usr/bin/busybox /bin/busybox-extras /usr/bin/busybox-extras; do
    for endpoint in "$port" "127.0.0.1:$port"; do
      expected=$(printf '#!/bin/bash\nsleep 10\n"%s" httpd -f -p %s -h "%s/websbx" > /dev/null 2>&1 &' "$binary" "$endpoint" "$HOME")
      [ "$content" != "$expected" ] || return 0
    done
  done
  return 1
}

neutralize_subscription_persistent_startup(){
  local cron_tmp filtered_tmp
  if command -v apk >/dev/null 2>&1; then
    [ -e /etc/local.d/alpinesubsbx.start ] || [ -L /etc/local.d/alpinesubsbx.start ] || return 0
    subscription_startup_owned /etc/local.d/alpinesubsbx.start || { echo "错误：保留归属不明的 Alpine 订阅启动项。"; return 1; }
    cat > /etc/local.d/alpinesubsbx.start <<'EOF'
#!/bin/bash
# Airgosbx disabled an unsafe legacy subscription startup entry.
exit 1
EOF
    [ $? -eq 0 ] || return 1
    chmod 700 /etc/local.d/alpinesubsbx.start
  else
    cron_tmp=$(mktemp) || return 1
    filtered_tmp=$(mktemp) || { rm -f "$cron_tmp"; return 1; }
    if ! read_crontab_or_empty "$cron_tmp" \
      || ! filter_managed_subscription_cron "$cron_tmp" "$filtered_tmp" \
      || ! crontab "$filtered_tmp" >/dev/null 2>&1; then
      rm -f "$cron_tmp" "$filtered_tmp"
      return 1
    fi
    rm -f "$cron_tmp" "$filtered_tmp"
  fi
}

subscription_http_is_running(){
  local port="${1:-}"
  [ -n "$port" ] || port=$(cat "$HOME/agsbx/subport_real.log" 2>/dev/null)
  case "$port" in ''|*[!0-9]*) return 1 ;; esac
  local pid
  for pid in $(subscription_http_managed_pids); do
    tr '\0' '\n' < "/proc/$pid/cmdline" 2>/dev/null | grep -Fxq "127.0.0.1:$port" && return 0
  done
  return 1
}

subscription_http_is_listening(){
  local port="$1" port_hex
  case "$port" in ''|*[!0-9]*) return 1 ;; esac
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | awk -v endpoint="127.0.0.1:$port" '$4 == endpoint {found=1} END {exit !found}'
  elif command -v netstat >/dev/null 2>&1; then
    netstat -ltn 2>/dev/null | awk -v endpoint="127.0.0.1:$port" '$4 == endpoint {found=1} END {exit !found}'
  else
    printf -v port_hex '%04X' "$port"
    awk -v endpoint="0100007F:$port_hex" '$2 == endpoint && $4 == "0A" {found=1} END {exit !found}' /proc/net/tcp 2>/dev/null
  fi
}

# 保留 BusyBox 配置可原样表达的字符，避免空白、# 注释、冒号及哈希前缀改变密码含义。
valid_subscription_password(){
  local LC_ALL=C
  [[ "$1" =~ ^[A-Za-z0-9._~-]{16,128}$ ]]
}

# 主状态保存于 HTTP 根目录之外；缺少模式只兼容旧版完整密码状态，绝不推断为公开。
load_subscription_auth(){
  local path config
  export -n config 2>/dev/null || true
  export -n subscription_password subscription_auth_mode 2>/dev/null || true
  subscription_password=''
  subscription_auth_mode=''
  subscription_format=''
  if [ -e "$HOME/agsbx/sub_auth_mode" ] || [ -L "$HOME/agsbx/sub_auth_mode" ]; then
    path="$HOME/agsbx/sub_auth_mode"
    [ -f "$path" ] && [ ! -L "$path" ] \
      && [ "$(stat -c '%u:%a' "$path" 2>/dev/null)" = '0:600' ] || return 1
    subscription_auth_mode=$(cat "$path") || return 1
    case "$subscription_auth_mode" in yes|no) ;; *) return 1 ;; esac
  else
    subscription_auth_mode=yes
  fi
  path="$HOME/agsbx/sub_httpd.conf"
  [ -f "$path" ] && [ ! -L "$path" ] \
    && [ "$(stat -c '%u:%a' "$path" 2>/dev/null)" = '0:600' ] || return 1
  if [ -e "$HOME/agsbx/sub_format" ] || [ -L "$HOME/agsbx/sub_format" ]; then
    path="$HOME/agsbx/sub_format"
    [ -f "$path" ] && [ ! -L "$path" ] && [ "$(stat -c '%u:%a' "$path" 2>/dev/null)" = '0:600' ] || return 1
    subscription_format=$(cat "$path") || return 1
  fi
  config=$(cat "$HOME/agsbx/sub_httpd.conf") || return 1
  if [ "$subscription_auth_mode" = no ]; then
    [ ! -e "$HOME/agsbx/sub_password" ] && [ ! -L "$HOME/agsbx/sub_password" ] || return 1
    [ -z "$subscription_format" ] || [ "$subscription_format" = plain-v1 ] || return 1
    [ "$config" = '# AIRGOSBX_SUBSCRIPTION_AUTH_DISABLED' ]
    return $?
  fi
  path="$HOME/agsbx/sub_password"
  [ -f "$path" ] && [ ! -L "$path" ] \
    && [ "$(stat -c '%u:%a' "$path" 2>/dev/null)" = '0:600' ] || return 1
  subscription_password=$(cat "$HOME/agsbx/sub_password") || return 1
  valid_subscription_password "$subscription_password" || return 1
  case "$subscription_format" in
    aes-v1) [ "$config" = '# AIRGOSBX_SUBSCRIPTION_CIPHER_V1' ] ;;
    aes-preparing-v1|plain-pending-v1)
      [ "$config" = '# AIRGOSBX_SUBSCRIPTION_CIPHER_V1' ] || [ "$config" = "/:agsbx:$subscription_password" ] \
        || [ "$config" = "/.airgosbx-subscription:agsbx:$subscription_password" ] ;;
    '')
      subscription_format=basic-v1
      [ "$config" = "/:agsbx:$subscription_password" ] || [ "$config" = "/.airgosbx-subscription:agsbx:$subscription_password" ] ;;
    *) return 1 ;;
  esac
}

# 构造新版待发布绑定记录，将本轮 Token、保护模式、格式、凭据摘要与内容摘要绑定在一起。
format_subscription_pending_record(){
  printf 'AIRGOSBX_SUBSCRIPTION_PENDING_V1\ntoken=%s\nmode=%s\nformat=%s\nauth_sha256=%s\njhsub_sha256=%s\nclmi_sha256=%s' \
    "$1" "$2" "$3" "$4" "$5" "$6"
}

# 解析 sub_publish_pending：兼容旧纯 Token 读取，新版 V1 严格校验全部绑定字段。
# 返回 0=有效记录，1=文件不存在，2=格式、权限或类型异常。
load_subscription_pending_record(){
  local path="$HOME/agsbx/sub_publish_pending" line line_no=0
  local kind='' token='' mode='' format='' auth='' jhsub='' clmi=''
  local LC_ALL=C
  export -n subscription_pending_kind subscription_pending_token subscription_pending_mode \
    subscription_pending_format subscription_pending_auth_sha256 \
    subscription_pending_jhsub_sha256 subscription_pending_clmi_sha256 2>/dev/null || true
  subscription_pending_kind=''
  subscription_pending_token=''
  subscription_pending_mode=''
  subscription_pending_format=''
  subscription_pending_auth_sha256=''
  subscription_pending_jhsub_sha256=''
  subscription_pending_clmi_sha256=''
  if [ ! -e "$path" ] && [ ! -L "$path" ]; then return 1; fi
  [ -f "$path" ] && [ ! -L "$path" ] \
    && [ "$(stat -c '%u:%a' "$path" 2>/dev/null)" = '0:600' ] || return 2
  while IFS= read -r line || [ -n "$line" ]; do
    line_no=$((line_no + 1))
    [ "$line_no" -le 7 ] || return 2
    if [ "$line_no" -eq 1 ]; then
      if [ "$line" = AIRGOSBX_SUBSCRIPTION_PENDING_V1 ]; then
        kind=v1
      elif [[ "$line" =~ ^[A-Za-z0-9_-]{16,128}$ ]]; then
        kind=legacy
        token="$line"
      else
        return 2
      fi
      continue
    fi
    [ "$kind" = v1 ] || return 2
    case "$line" in
      token=*) [ -z "$token" ] && [ -n "${line#token=}" ] && token=${line#token=} || return 2 ;;
      mode=*) [ -z "$mode" ] && [ -n "${line#mode=}" ] && mode=${line#mode=} || return 2 ;;
      format=*) [ -z "$format" ] && [ -n "${line#format=}" ] && format=${line#format=} || return 2 ;;
      auth_sha256=*) [ -z "$auth" ] && [ -n "${line#auth_sha256=}" ] && auth=${line#auth_sha256=} || return 2 ;;
      jhsub_sha256=*) [ -z "$jhsub" ] && [ -n "${line#jhsub_sha256=}" ] && jhsub=${line#jhsub_sha256=} || return 2 ;;
      clmi_sha256=*) [ -z "$clmi" ] && [ -n "${line#clmi_sha256=}" ] && clmi=${line#clmi_sha256=} || return 2 ;;
      *) return 2 ;;
    esac
  done < "$path"
  if [ "$kind" = legacy ]; then
    [ "$line_no" -eq 1 ] || return 2
    subscription_pending_kind=legacy
    subscription_pending_token="$token"
    return 0
  fi
  [ "$kind" = v1 ] && [ "$line_no" -eq 7 ] || return 2
  [[ "$token" =~ ^[A-Za-z0-9_-]{16,128}$ ]] || return 2
  [[ "$jhsub" =~ ^[0-9a-f]{64}$ ]] || return 2
  [ "$clmi" = none ] || [[ "$clmi" =~ ^[0-9a-f]{64}$ ]] || return 2
  case "$mode" in
    yes) [ "$format" = aes-v1 ] && [[ "$auth" =~ ^[0-9a-f]{64}$ ]] || return 2 ;;
    no) [ "$format" = plain-v1 ] && [ "$auth" = none ] || return 2 ;;
    *) return 2 ;;
  esac
  subscription_pending_kind=v1
  subscription_pending_token="$token"
  subscription_pending_mode="$mode"
  subscription_pending_format="$format"
  subscription_pending_auth_sha256="$auth"
  subscription_pending_jhsub_sha256="$jhsub"
  subscription_pending_clmi_sha256="$clmi"
  return 0
}

subscription_gateway_wrapper(){
  printf '#!/bin/sh\n# AIRGOSBX_SUBSCRIPTION_CGI_V1\nunset BASH_ENV ENV\nexec env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin REQUEST_METHOD="${REQUEST_METHOD-}" PATH_INFO="${PATH_INFO-}" CONTENT_TYPE="${CONTENT_TYPE-}" CONTENT_LENGTH="${CONTENT_LENGTH-}" /bin/bash --noprofile --norc "%s/agsbx/sub_gateway.sh"\n' "$HOME"
}

subscription_gateway_handler(){
  printf '#!/bin/bash\n# AIRGOSBX_SUBSCRIPTION_GATEWAY_V1\nstate=%q\nroot=%q\n' "$HOME/agsbx" "$HOME/websbx"
  cat <<'AIRGOSBX_GATEWAY'
set -eu
export -n supplied expected 2>/dev/null || true
LC_ALL=C
fail(){ printf 'Status: %s\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 0\r\n\r\n' "$1"; exit 0; }
[[ "${PATH_INFO:-}" =~ ^/([A-Za-z0-9_-]{16,128})/(jhsub\.txt|clmi\.yaml)$ ]] || fail '404 Not Found'
token=${BASH_REMATCH[1]}; file=${BASH_REMATCH[2]}
for saved in sub_auth_mode sub_format; do
  [ -f "$state/$saved" ] && [ ! -L "$state/$saved" ] && [ "$(stat -c '%u:%a' "$state/$saved")" = '0:600' ] || fail '503 Service Unavailable'
done
mode=$(cat "$state/sub_auth_mode"); format=$(cat "$state/sub_format")
encrypted=no
if [ "$mode" = yes ]; then
  [ "$format" = aes-v1 ] || fail '503 Service Unavailable'
  encrypted=yes
elif [ "$mode" = no ]; then
  [ "$format" = plain-v1 ] || fail '503 Service Unavailable'
else fail '503 Service Unavailable'; fi
published=''
pending_kind=''
pending_mode=''
pending_format=''
pending_auth=''
pending_jhsub=''
pending_clmi=''
if [ -e "$state/sub_publish_pending" ] || [ -L "$state/sub_publish_pending" ]; then
  [ -f "$state/sub_publish_pending" ] && [ ! -L "$state/sub_publish_pending" ] \
    && [ "$(stat -c '%u:%a' "$state/sub_publish_pending")" = '0:600' ] || fail '503 Service Unavailable'
  line_no=0
  while IFS= read -r line || [ -n "$line" ]; do
    line_no=$((line_no + 1))
    [ "$line_no" -le 7 ] || fail '503 Service Unavailable'
    if [ "$line_no" -eq 1 ]; then
      if [ "$line" = AIRGOSBX_SUBSCRIPTION_PENDING_V1 ]; then
        pending_kind=v1
      elif [[ "$line" =~ ^[A-Za-z0-9_-]{16,128}$ ]]; then
        pending_kind=legacy
        published="$line"
      else
        fail '503 Service Unavailable'
      fi
      continue
    fi
    [ "$pending_kind" = v1 ] || fail '503 Service Unavailable'
    case "$line" in
      token=*) [ -z "$published" ] && [ -n "${line#token=}" ] && published=${line#token=} || fail '503 Service Unavailable' ;;
      mode=*) [ -z "$pending_mode" ] && [ -n "${line#mode=}" ] && pending_mode=${line#mode=} || fail '503 Service Unavailable' ;;
      format=*) [ -z "$pending_format" ] && [ -n "${line#format=}" ] && pending_format=${line#format=} || fail '503 Service Unavailable' ;;
      auth_sha256=*) [ -z "$pending_auth" ] && [ -n "${line#auth_sha256=}" ] && pending_auth=${line#auth_sha256=} || fail '503 Service Unavailable' ;;
      jhsub_sha256=*) [ -z "$pending_jhsub" ] && [ -n "${line#jhsub_sha256=}" ] && pending_jhsub=${line#jhsub_sha256=} || fail '503 Service Unavailable' ;;
      clmi_sha256=*) [ -z "$pending_clmi" ] && [ -n "${line#clmi_sha256=}" ] && pending_clmi=${line#clmi_sha256=} || fail '503 Service Unavailable' ;;
      *) fail '503 Service Unavailable' ;;
    esac
  done < "$state/sub_publish_pending"
  if [ "$pending_kind" = v1 ]; then
    [ "$line_no" -eq 7 ] \
      && [[ "$published" =~ ^[A-Za-z0-9_-]{16,128}$ ]] \
      && [[ "$pending_jhsub" =~ ^[0-9a-f]{64}$ ]] \
      && { [ "$pending_clmi" = none ] || [[ "$pending_clmi" =~ ^[0-9a-f]{64}$ ]]; } || fail '503 Service Unavailable'
    if [ "$pending_mode" = yes ]; then
      [ "$pending_format" = aes-v1 ] && [[ "$pending_auth" =~ ^[0-9a-f]{64}$ ]] || fail '503 Service Unavailable'
    elif [ "$pending_mode" = no ]; then
      [ "$pending_format" = plain-v1 ] && [ "$pending_auth" = none ] || fail '503 Service Unavailable'
    else
      fail '503 Service Unavailable'
    fi
    [ "$pending_mode" = "$mode" ] && [ "$pending_format" = "$format" ] || fail '503 Service Unavailable'
  elif [ "$pending_kind" != legacy ] || [ "$line_no" -ne 1 ]; then
    fail '503 Service Unavailable'
  fi
elif [ -e "$state/subtoken.log" ] || [ -L "$state/subtoken.log" ]; then
  [ -f "$state/subtoken.log" ] && [ ! -L "$state/subtoken.log" ] || fail '503 Service Unavailable'
  published=$(cat "$state/subtoken.log")
fi
[ "$published" = "$token" ] || fail '404 Not Found'
payload="$root/$token/$file"
[ -d "$root/$token" ] && [ ! -L "$root/$token" ] && [ -f "$payload" ] && [ ! -L "$payload" ] || fail '404 Not Found'
if [ "$pending_kind" = v1 ]; then
  if [ "$mode" = yes ]; then
    [ -f "$state/sub_password" ] && [ ! -L "$state/sub_password" ] && [ "$(stat -c '%u:%a' "$state/sub_password")" = '0:600' ] || fail '503 Service Unavailable'
    expected=$(cat "$state/sub_password")
    [[ "$expected" =~ ^[A-Za-z0-9._~-]{16,128}$ ]] || fail '503 Service Unavailable'
    auth_hash=$(printf '%s' "$expected" | sha256sum) || fail '503 Service Unavailable'
    unset expected
    [ "${auth_hash%% *}" = "$pending_auth" ] || fail '503 Service Unavailable'
  else
    [ ! -e "$state/sub_password" ] && [ ! -L "$state/sub_password" ] || fail '503 Service Unavailable'
  fi
  if [ "$file" = jhsub.txt ]; then wanted_hash="$pending_jhsub"
  else
    [ "$pending_clmi" != none ] || fail '503 Service Unavailable'
    wanted_hash="$pending_clmi"
  fi
  actual_hash=$(sha256sum < "$payload") || fail '503 Service Unavailable'
  [ "${actual_hash%% *}" = "$wanted_hash" ] || fail '503 Service Unavailable'
elif [ "$pending_kind" = legacy ]; then
  [ -f "$root/$token/httpd.conf" ] && [ ! -L "$root/$token/httpd.conf" ] \
    && [ "$(stat -c '%u:%a' "$root/$token/httpd.conf")" = '0:600' ] || fail '503 Service Unavailable'
  if [ "$mode" = yes ]; then
    [ "$(cat "$root/$token/httpd.conf")" = '# AIRGOSBX_SUBSCRIPTION_CIPHER_V1' ] || fail '503 Service Unavailable'
  else
    [ "$(cat "$root/$token/httpd.conf")" = '# AIRGOSBX_SUBSCRIPTION_AUTH_DISABLED' ] || fail '503 Service Unavailable'
  fi
fi
method=${REQUEST_METHOD:-}
if [ "$method" = POST ]; then
  [ "$mode" = yes ] || fail '405 Method Not Allowed'
  [ "${CONTENT_TYPE:-}" = text/plain ] || [ "${CONTENT_TYPE:-}" = 'text/plain;charset=UTF-8' ] || [ "${CONTENT_TYPE:-}" = 'text/plain; charset=UTF-8' ] || fail '415 Unsupported Media Type'
  length=${CONTENT_LENGTH:-}
  [[ "$length" =~ ^[0-9]{1,3}$ ]] && [ "$((10#$length))" -ge 16 ] && [ "$((10#$length))" -le 128 ] || fail '400 Bad Request'
  supplied=''
  IFS= read -r -N "$((10#$length))" -t 5 supplied || fail '400 Bad Request'
  [[ "$supplied" =~ ^[A-Za-z0-9._~-]{16,128}$ ]] || fail '403 Forbidden'
  [ -f "$state/sub_password" ] && [ ! -L "$state/sub_password" ] && [ "$(stat -c '%u:%a' "$state/sub_password")" = '0:600' ] || fail '503 Service Unavailable'
  expected=$(cat "$state/sub_password")
  [[ "$expected" =~ ^[A-Za-z0-9._~-]{16,128}$ ]] && [ "$supplied" = "$expected" ] || fail '403 Forbidden'
  unset supplied expected
  payload="$state/sub_plain/$token/$file"
  [ -d "$state/sub_plain" ] && [ ! -L "$state/sub_plain" ] && [ -d "$state/sub_plain/$token" ] && [ ! -L "$state/sub_plain/$token" ] \
    && [ -f "$payload" ] && [ ! -L "$payload" ] && [ "$(stat -c '%u:%a' "$payload")" = '0:600' ] || fail '503 Service Unavailable'
  if [ "$pending_kind" = v1 ]; then
    [ -f "$state/sub_plain/$token/password.sha256" ] && [ ! -L "$state/sub_plain/$token/password.sha256" ] \
      && [ "$(stat -c '%u:%a' "$state/sub_plain/$token/password.sha256")" = '0:600' ] \
      && [ "$(cat "$state/sub_plain/$token/password.sha256")" = "$pending_auth" ] \
      && [ -f "$payload.cipher.sha256" ] && [ ! -L "$payload.cipher.sha256" ] \
      && [ "$(stat -c '%u:%a' "$payload.cipher.sha256")" = '0:600' ] \
      && [ "$(cat "$payload.cipher.sha256")" = "$wanted_hash" ] || fail '503 Service Unavailable'
  fi
  encrypted=no
elif [ "$method" != GET ] && [ "$method" != HEAD ]; then fail '405 Method Not Allowed'; fi
size=$(wc -c < "$payload"); size=${size//[[:space:]]/}
printf 'Status: 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: %s\r\n' "$size"
[ "$encrypted" != yes ] || printf 'subscription-encryption: true\r\n'
printf '\r\n'
[ "$method" = HEAD ] || cat "$payload"
AIRGOSBX_GATEWAY
}

subscription_managed_script_valid(){
  local path="$1" generator="$2" mode="${3:-700}" wanted actual
  [ -f "$path" ] && [ ! -L "$path" ] && [ "$(stat -c '%u:%a' "$path" 2>/dev/null)" = "0:$mode" ] || return 1
  wanted=$("$generator" | sha256sum) && actual=$(sha256sum < "$path") || return 1
  [ "${wanted%% *}" = "${actual%% *}" ]
}

subscription_cgi_tree_owned(){
  local root="$HOME/websbx/cgi-bin" file first
  [ -d "$root" ] && [ ! -L "$root" ] && [ "$(stat -c '%u:%a' "$root" 2>/dev/null)" = '0:700' ] || return 1
  for file in "$root"/* "$root"/.[!.]* "$root"/..?*; do
    [ -e "$file" ] || [ -L "$file" ] || continue
    [ "${file##*/}" = sub ] && [ -f "$file" ] && [ ! -L "$file" ] \
      && [ "$(stat -c '%u:%a' "$file" 2>/dev/null)" = '0:700' ] || return 1
    first=$(head -n 2 "$file") || return 1
    [ "$first" = $'#!/bin/sh\n# AIRGOSBX_SUBSCRIPTION_CGI_V1' ] || return 1
  done
  # 创建目录后写包装器可能中断；空目录可确认归属供恢复/清理，启动另行严格校验包装器。
  return 0
}

subscription_plain_valid(){
  local token="$1" directory="$HOME/agsbx/sub_plain/$1" verify="${2:-yes}" file hash wanted entry
  [ -d "$HOME/agsbx/sub_plain" ] && [ ! -L "$HOME/agsbx/sub_plain" ] \
    && [ "$(stat -c '%u:%a' "$HOME/agsbx/sub_plain" 2>/dev/null)" = '0:700' ] \
    && [ -d "$directory" ] && [ ! -L "$directory" ] && [ "$(stat -c '%u:%a' "$directory" 2>/dev/null)" = '0:700' ] || return 1
  for entry in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    case "${entry##*/}" in .complete|password.sha256|jhsub.txt|clmi.yaml|jhsub.txt.sha256|clmi.yaml.sha256|jhsub.txt.cipher.sha256|clmi.yaml.cipher.sha256) ;; *) return 1 ;; esac
    [ -f "$entry" ] && [ ! -L "$entry" ] && [ "$(stat -c '%u:%a' "$entry" 2>/dev/null)" = '0:600' ] || return 1
  done
  [ "$(cat "$directory/.complete" 2>/dev/null)" = AIRGOSBX_SUBSCRIPTION_PLAIN_V1 ] && [ -s "$directory/jhsub.txt" ] || return 1
  [ "$verify" != no ] || return 0
  hash=$(printf '%s' "$subscription_password" | sha256sum) || return 1
  [ "$(cat "$directory/password.sha256")" = "${hash%% *}" ] || return 1
  for file in jhsub.txt clmi.yaml; do
    [ "$file" != clmi.yaml ] || [ -e "$directory/$file" ] || continue
    [ -s "$directory/$file" ] || return 1
    hash=$(sha256sum < "$directory/$file") && wanted=$(cat "$directory/$file.sha256") || return 1
    [ "${hash%% *}" = "$wanted" ] || return 1
  done
}

encrypt_subscription_file(){
  local source="$1" destination="$2" password="${3:-$subscription_password}" stage iv_hex hash
  export -n password 2>/dev/null || true
  stage=$(mktemp -d "$HOME/agsbx/.subscription-cipher.XXXXXX") || return 1
  chmod 700 "$stage" || return 1
  # EVP_BytesToKey(MD5, no salt, count=1) 的 AES-128 key 即 MD5(password)；显式 IV 覆盖派生 IV。
  if ! openssl rand 16 > "$stage/iv" \
    || ! iv_hex=$(od -An -v -tx1 "$stage/iv" | tr -d '[:space:]') \
    || ! [[ "$iv_hex" =~ ^[0-9a-f]{32}$ ]] \
    || ! openssl enc -aes-128-cbc -nosalt -md md5 -iv "$iv_hex" -pass fd:3 \
      -in "$source" -out "$stage/cipher" 3< <(printf '%s\n' "$password") 2>/dev/null \
    || ! cat "$stage/iv" "$stage/cipher" > "$stage/packed" \
    || ! openssl base64 -A -in "$stage/packed" -out "$stage/encoded" \
    || ! openssl base64 -d -A -in "$stage/encoded" -out "$stage/decoded" \
    || ! cmp -s "$stage/decoded" "$stage/packed" \
    || ! dd if="$stage/decoded" of="$stage/check-cipher" bs=1 skip=16 2>/dev/null \
    || ! openssl enc -d -aes-128-cbc -nosalt -md md5 -iv "$iv_hex" -pass fd:3 \
      -in "$stage/check-cipher" -out "$stage/plain" 3< <(printf '%s\n' "$password") 2>/dev/null \
    || ! cmp -s "$stage/plain" "$source" \
    || ! chmod 600 "$stage/encoded" || ! mv -f -- "$stage/encoded" "$destination" \
    || ! hash=$(sha256sum < "$destination") \
    || ! atomic_text_file "$source.cipher.sha256" "${hash%% *}"; then
    rm -rf -- "$stage"; return 1
  fi
  rm -rf -- "$stage"
}

# 校验 websbx 目录结构、单 Token 归属、httpd.conf 标记与加密快照一致性（不强制比对脚本哈希）。
subscription_tree_payload_consistent(){
  local expected_token="${1:-}" directory config token='' candidate file hash token_count=0
  subscription_tree_is_owned || return 1
  [ "$(stat -c '%u:%a' "$HOME/websbx" 2>/dev/null)" = '0:700' ] || return 1
  [ -f "$HOME/websbx/.airgosbx-subscription" ] && [ ! -L "$HOME/websbx/.airgosbx-subscription" ] \
    && [ "$(stat -c '%u' "$HOME/websbx/.airgosbx-subscription" 2>/dev/null)" = 0 ] \
    && [ "$(cat "$HOME/websbx/.airgosbx-subscription" 2>/dev/null)" = AIRGOSBX_SUBSCRIPTION_V1 ] || return 1
  if [ "$subscription_auth_mode" = yes ]; then
    config='# AIRGOSBX_SUBSCRIPTION_CIPHER_V1'
    [ "$subscription_format" = aes-v1 ] || return 1
  elif [ "$subscription_auth_mode" = no ]; then
    config='# AIRGOSBX_SUBSCRIPTION_AUTH_DISABLED'
    [ "$subscription_format" = plain-v1 ] || return 1
    [ ! -e "$HOME/agsbx/sub_password" ] && [ ! -L "$HOME/agsbx/sub_password" ] || return 1
  else
    return 1
  fi
  for directory in "$HOME/websbx"/*; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || continue
    candidate=${directory##*/}
    [ "$candidate" != cgi-bin ] || continue
    [[ "$candidate" =~ ^[A-Za-z0-9_-]{16,128}$ ]] || return 1
    token_count=$((token_count + 1))
    token="$candidate"
  done
  [ "$token_count" -eq 1 ] || return 1
  [ -z "$expected_token" ] || [ "$token" = "$expected_token" ] || return 1
  directory="$HOME/websbx/$token"
  [ "$(stat -c '%u:%a' "$directory" 2>/dev/null)" = '0:700' ] \
    && [ -f "$directory/jhsub.txt" ] && [ ! -L "$directory/jhsub.txt" ] && [ -s "$directory/jhsub.txt" ] \
    && [ "$(stat -c '%u' "$directory/jhsub.txt" 2>/dev/null)" = 0 ] \
    && [ -f "$directory/httpd.conf" ] && [ ! -L "$directory/httpd.conf" ] \
    && [ "$(stat -c '%u:%a' "$directory/httpd.conf" 2>/dev/null)" = '0:600' ] \
    && [ "$(cat "$directory/httpd.conf" 2>/dev/null)" = "$config" ] || return 1
  if [ -e "$directory/clmi.yaml" ] || [ -L "$directory/clmi.yaml" ]; then
    [ -f "$directory/clmi.yaml" ] && [ ! -L "$directory/clmi.yaml" ] && [ -s "$directory/clmi.yaml" ] \
      && [ "$(stat -c '%u' "$directory/clmi.yaml" 2>/dev/null)" = 0 ] || return 1
  fi
  if [ "$subscription_auth_mode" = yes ]; then
    subscription_plain_valid "$token" || return 1
    for file in jhsub.txt clmi.yaml; do
      if [ ! -e "$HOME/agsbx/sub_plain/$token/$file" ]; then
        [ ! -e "$directory/$file" ] && [ ! -L "$directory/$file" ] || return 1
        continue
      fi
      [ -f "$directory/$file" ] && [ ! -L "$directory/$file" ] \
        && [ "$(stat -c '%u:%a' "$directory/$file" 2>/dev/null)" = '0:600' ] || return 1
      hash=$(sha256sum < "$directory/$file") || return 1
      [ "${hash%% *}" = "$(cat "$HOME/agsbx/sub_plain/$token/$file.cipher.sha256" 2>/dev/null)" ] || return 1
    done
  fi
}

# 兼容旧纯 Token sub_publish_pending：仅当整套保护标记、浏览页与密文校验均已完成时才允许继续收尾。
subscription_legacy_pending_consistent(){
  local token="$1" page_line
  subscription_tree_payload_consistent "$token" || return 1
  subscription_cgi_tree_owned && [ -f "$HOME/websbx/cgi-bin/sub" ] || return 1
  subscription_browser_page_owned || return 1
  page_line=$(sed -n '3p' "$HOME/websbx/index.html" 2>/dev/null) || return 1
  case "$page_line" in
    *"data-protected=\"$subscription_auth_mode\""*) return 0 ;;
    *) return 1 ;;
  esac
}

# 校对待发布记录与磁盘实况一致性；返回 0=完全一致，1=无待发布记录，2=损坏或不一致（fail-closed）。
subscription_verify_pending_state(){
  local token="$1" pending_status hash
  if load_subscription_pending_record; then :
  else
    pending_status=$?
    [ "$pending_status" -eq 1 ] && return 1
    return 2
  fi
  [ "$subscription_pending_token" = "$token" ] || return 2
  if [ "$subscription_pending_kind" = legacy ]; then
    subscription_legacy_pending_consistent "$token" || return 2
    return 0
  fi
  [ "$subscription_pending_mode" = "$subscription_auth_mode" ] \
    && [ "$subscription_pending_format" = "$subscription_format" ] || return 2
  if [ "$subscription_pending_mode" = yes ]; then
    hash=$(printf '%s' "$subscription_password" | sha256sum) || return 2
    [ "${hash%% *}" = "$subscription_pending_auth_sha256" ] || return 2
  else
    [ "$subscription_pending_auth_sha256" = none ] || return 2
  fi
  subscription_tree_payload_consistent "$token" || return 2
  hash=$(sha256sum < "$HOME/websbx/$token/jhsub.txt") || return 2
  [ "${hash%% *}" = "$subscription_pending_jhsub_sha256" ] || return 2
  if [ "$subscription_pending_clmi_sha256" = none ]; then
    [ ! -e "$HOME/websbx/$token/clmi.yaml" ] && [ ! -L "$HOME/websbx/$token/clmi.yaml" ] || return 2
  else
    [ -f "$HOME/websbx/$token/clmi.yaml" ] && [ ! -L "$HOME/websbx/$token/clmi.yaml" ] \
      && [ -s "$HOME/websbx/$token/clmi.yaml" ] || return 2
    hash=$(sha256sum < "$HOME/websbx/$token/clmi.yaml") || return 2
    [ "${hash%% *}" = "$subscription_pending_clmi_sha256" ] || return 2
  fi
  return 0
}

subscription_build_pending_from_live(){
  local token="$1" auth_hash='none' jhsub_hash clmi_hash='none' hash
  subscription_tree_payload_consistent "$token" || return 1
  if [ "$subscription_auth_mode" = yes ]; then
    hash=$(printf '%s' "$subscription_password" | sha256sum) || return 1
    auth_hash="${hash%% *}"
  fi
  hash=$(sha256sum < "$HOME/websbx/$token/jhsub.txt") || return 1
  jhsub_hash="${hash%% *}"
  if [ -e "$HOME/websbx/$token/clmi.yaml" ]; then
    hash=$(sha256sum < "$HOME/websbx/$token/clmi.yaml") || return 1
    clmi_hash="${hash%% *}"
  fi
  format_subscription_pending_record \
    "$token" "$subscription_auth_mode" "$subscription_format" "$auth_hash" "$jhsub_hash" "$clmi_hash"
}

# 仅刷新网关包装器、处理脚本与浏览页，不改动已验证的密文/正文或认证凭据。
subscription_refresh_managed_endpoints(){
  atomic_text_file "$HOME/websbx/.airgosbx-subscription" AIRGOSBX_SUBSCRIPTION_V1 || return 1
  [ ! -L "$HOME/websbx/cgi-bin" ] || return 1
  mkdir -p -m 700 "$HOME/websbx/cgi-bin" && chmod 700 "$HOME/websbx/cgi-bin" || return 1
  subscription_gateway_wrapper | ip_policy_atomic_write "$HOME/websbx/cgi-bin/sub" 700 || return 1
  subscription_gateway_handler | ip_policy_atomic_write "$HOME/agsbx/sub_gateway.sh" 600 || return 1
  subscription_browser_page | ip_policy_atomic_write "$HOME/websbx/index.html" 600 || return 1
}

# 在私有暂存区完成认证、原文快照、加密与网关/浏览页准备后，先写 V1 待发布绑定记录再整组切换。
stage_and_switch_subscription_tree(){
  local mode="${1:-reuse}" token="${2:-}" source_dir="${3:-}"
  local path selected_mode password='' target_format target_httpd_conf
  local auth_hash jhsub_hash clmi_hash='none' pending_record stage file hash
  export -n password 2>/dev/null || true
  case "$mode" in reuse|publish) ;; *) return 1 ;; esac
  [[ "$token" =~ ^[A-Za-z0-9_-]{16,128}$ ]] || return 1
  [ -d "$source_dir" ] && [ ! -L "$source_dir" ] \
    && [ -f "$source_dir/jhsub.txt" ] && [ ! -L "$source_dir/jhsub.txt" ] && [ -s "$source_dir/jhsub.txt" ] || return 1
  if [ -e "$source_dir/clmi.yaml" ] || [ -L "$source_dir/clmi.yaml" ]; then
    [ -f "$source_dir/clmi.yaml" ] && [ ! -L "$source_dir/clmi.yaml" ] && [ -s "$source_dir/clmi.yaml" ] || return 1
  fi
  for path in "$HOME/agsbx/sub_auth_mode" "$HOME/agsbx/sub_password" "$HOME/agsbx/sub_httpd.conf" \
    "$HOME/agsbx/sub_format" "$HOME/agsbx/sub_gateway.sh" "$HOME/agsbx/sub_publish_pending"; do
    [ ! -L "$path" ] && { [ ! -e "$path" ] || [ -f "$path" ]; } || return 1
  done
  if [ -e "$HOME/websbx" ] || [ -L "$HOME/websbx" ]; then
    subscription_tree_is_owned || { echo "错误：websbx 目录含有非受管内容，已保留。" >&2; return 1; }
  fi
  if [ "$mode" = reuse ]; then
    load_subscription_auth || { echo "错误：订阅密码保护状态缺失或不完整，拒绝自动改为免密码访问。"; return 1; }
    selected_mode="$subscription_auth_mode"
    password="$subscription_password"
  else
    selected_mode="${subauth:-no}"
    case "$selected_mode" in yes|no) ;; *) return 1 ;; esac
    # 新发布启用保护且留空时独立随机生成，不复用协议凭据或上一次订阅密码。
    if [ "$selected_mode" = yes ]; then
      if [ -n "${subpass:-}" ]; then password="$subpass"
      else
        password=$(openssl rand -hex 32) || return 1
        [[ "$password" =~ ^[0-9a-f]{64}$ ]] || return 1
      fi
      valid_subscription_password "$password" || return 1
      [ "$password" != "$token" ] || { echo "错误：订阅密码必须与订阅路径 Token 不同。"; return 1; }
    else
      [ -z "${subpass:-}" ] || return 1
    fi
  fi
  if [ "$selected_mode" = yes ]; then
    valid_subscription_password "$password" || return 1
    if [ -e "$HOME/agsbx/sub_plain" ] || [ -L "$HOME/agsbx/sub_plain" ]; then
      [ -d "$HOME/agsbx/sub_plain" ] && [ ! -L "$HOME/agsbx/sub_plain" ] \
        && [ "$(stat -c '%u:%a' "$HOME/agsbx/sub_plain" 2>/dev/null)" = '0:700' ] || return 1
      if [ -e "$HOME/agsbx/sub_plain/$token" ] || [ -L "$HOME/agsbx/sub_plain/$token" ]; then
        subscription_plain_valid "$token" no || return 1
      fi
    fi
    target_format=aes-v1
    target_httpd_conf='# AIRGOSBX_SUBSCRIPTION_CIPHER_V1'
    hash=$(printf '%s' "$password" | sha256sum) || return 1
    auth_hash="${hash%% *}"
  else
    target_format=plain-v1
    target_httpd_conf='# AIRGOSBX_SUBSCRIPTION_AUTH_DISABLED'
    auth_hash='none'
  fi
  stage=$(mktemp -d "$HOME/agsbx/.subscription-stage.XXXXXX") || return 1
  if ! chmod 700 "$stage" \
    || ! mkdir -m 700 "$stage/websbx" "$stage/websbx/$token" "$stage/websbx/cgi-bin" "$stage/state" \
    || ! chmod 700 "$stage/websbx" "$stage/websbx/$token" "$stage/websbx/cgi-bin" "$stage/state"; then
    rm -rf -- "$stage"; return 1
  fi
  if [ "$selected_mode" = yes ]; then
    if ! mkdir -p -m 700 "$stage/sub_plain/$token" || ! chmod 700 "$stage/sub_plain" "$stage/sub_plain/$token"; then
      rm -rf -- "$stage"; return 1
    fi
    for file in jhsub.txt clmi.yaml; do
      [ "$file" != clmi.yaml ] || [ -e "$source_dir/$file" ] || continue
      if ! ip_policy_atomic_write "$stage/sub_plain/$token/$file" 600 < "$source_dir/$file" \
        || ! [ -s "$stage/sub_plain/$token/$file" ] \
        || ! hash=$(sha256sum < "$stage/sub_plain/$token/$file") \
        || ! atomic_text_file "$stage/sub_plain/$token/$file.sha256" "${hash%% *}" \
        || ! encrypt_subscription_file "$stage/sub_plain/$token/$file" "$stage/websbx/$token/$file" "$password"; then
        rm -rf -- "$stage"; return 1
      fi
    done
    if ! atomic_text_file "$stage/sub_plain/$token/password.sha256" "$auth_hash" \
      || ! atomic_text_file "$stage/sub_plain/$token/.complete" AIRGOSBX_SUBSCRIPTION_PLAIN_V1 \
      || ! atomic_text_file "$stage/state/sub_password" "$password"; then
      rm -rf -- "$stage"; return 1
    fi
  else
    for file in jhsub.txt clmi.yaml; do
      [ "$file" != clmi.yaml ] || [ -e "$source_dir/$file" ] || continue
      if ! ip_policy_atomic_write "$stage/websbx/$token/$file" 600 < "$source_dir/$file" \
        || ! [ -s "$stage/websbx/$token/$file" ]; then
        rm -rf -- "$stage"; return 1
      fi
    done
  fi
  if ! atomic_text_file "$stage/websbx/$token/httpd.conf" "$target_httpd_conf" \
    || ! atomic_text_file "$stage/websbx/.airgosbx-subscription" AIRGOSBX_SUBSCRIPTION_V1 \
    || ! { subscription_gateway_wrapper | ip_policy_atomic_write "$stage/websbx/cgi-bin/sub" 700; } \
    || ! { subscription_gateway_handler | ip_policy_atomic_write "$stage/state/sub_gateway.sh" 600; } \
    || ! { { subscription_auth_mode="$selected_mode"; subscription_browser_page; } | ip_policy_atomic_write "$stage/websbx/index.html" 600; } \
    || ! atomic_text_file "$stage/state/sub_httpd.conf" "$target_httpd_conf" \
    || ! atomic_text_file "$stage/state/sub_format" "$target_format" \
    || ! atomic_text_file "$stage/state/sub_auth_mode" "$selected_mode"; then
    rm -rf -- "$stage"; return 1
  fi
  hash=$(sha256sum < "$stage/websbx/$token/jhsub.txt") || { rm -rf -- "$stage"; return 1; }
  jhsub_hash="${hash%% *}"
  if [ -e "$stage/websbx/$token/clmi.yaml" ]; then
    hash=$(sha256sum < "$stage/websbx/$token/clmi.yaml") || { rm -rf -- "$stage"; return 1; }
    clmi_hash="${hash%% *}"
  fi
  pending_record=$(format_subscription_pending_record \
    "$token" "$selected_mode" "$target_format" "$auth_hash" "$jhsub_hash" "$clmi_hash") \
    || { rm -rf -- "$stage"; return 1; }
  # 全部私有暂存产物准备完成后，再停服、写入绑定记录并整组切换，杜绝半途错配旧认证。
  if ! stop_subscription_http || ! neutralize_subscription_persistent_startup \
    || ! atomic_text_file "$HOME/agsbx/sub_publish_pending" "$pending_record"; then
    rm -rf -- "$stage"; return 1
  fi
  if [ "$selected_mode" = yes ]; then
    if [ ! -e "$HOME/agsbx/sub_plain" ]; then
      mkdir -p -m 700 "$HOME/agsbx/sub_plain" && chmod 700 "$HOME/agsbx/sub_plain" || { rm -rf -- "$stage"; return 1; }
    fi
    [ -d "$HOME/agsbx/sub_plain" ] && [ ! -L "$HOME/agsbx/sub_plain" ] \
      && [ "$(stat -c '%u:%a' "$HOME/agsbx/sub_plain" 2>/dev/null)" = '0:700' ] || { rm -rf -- "$stage"; return 1; }
    if [ -e "$HOME/agsbx/sub_plain/$token" ] || [ -L "$HOME/agsbx/sub_plain/$token" ]; then
      subscription_plain_valid "$token" no && rm -rf -- "$HOME/agsbx/sub_plain/$token" || { rm -rf -- "$stage"; return 1; }
    fi
    mv -- "$stage/sub_plain/$token" "$HOME/agsbx/sub_plain/$token" || { rm -rf -- "$stage"; return 1; }
    mv -f -- "$stage/state/sub_password" "$HOME/agsbx/sub_password" || { rm -rf -- "$stage"; return 1; }
  else
    rm -f -- "$HOME/agsbx/sub_password" || { rm -rf -- "$stage"; return 1; }
  fi
  if ! mv -f -- "$stage/state/sub_httpd.conf" "$HOME/agsbx/sub_httpd.conf" \
    || ! mv -f -- "$stage/state/sub_format" "$HOME/agsbx/sub_format" \
    || ! mv -f -- "$stage/state/sub_auth_mode" "$HOME/agsbx/sub_auth_mode" \
    || ! mv -f -- "$stage/state/sub_gateway.sh" "$HOME/agsbx/sub_gateway.sh" \
    || ! remove_subscription_tree; then
    rm -rf -- "$stage"; return 1
  fi
  [ "${rep_mode:-no}" != yes ] || rep_websbx_touched=yes
  if ! mv -- "$stage/websbx" "$HOME/websbx"; then
    rm -rf -- "$stage"; return 1
  fi
  rm -rf -- "$stage" || true
  [ "$mode" != publish ] || unset subpass
  load_subscription_auth || return 1
  subscription_http_tree_valid "$token" || return 1
  subscription_verify_pending_state "$token"
}

# 不允许“公开根配置 + 缺失或过期子目录规则”成为可启动状态。
subscription_http_tree_valid(){
  local expected_token="${1:-}"
  load_subscription_auth || return 1
  subscription_tree_payload_consistent "$expected_token" || return 1
  subscription_browser_page_valid || return 1
  subscription_cgi_tree_owned \
    && subscription_managed_script_valid "$HOME/websbx/cgi-bin/sub" subscription_gateway_wrapper \
    && subscription_managed_script_valid "$HOME/agsbx/sub_gateway.sh" subscription_gateway_handler 600
}

# 仅接受受管的订阅文件；旧部署的两个固定符号链接仍可读取，其他链接和额外文件拒绝恢复。
subscription_payload_valid(){
  local token="$1" directory="$HOME/websbx/$1" file target
  [[ "$token" =~ ^[A-Za-z0-9_-]{16,128}$ ]] && subscription_tree_is_owned || return 1
  [ -d "$directory" ] && [ ! -L "$directory" ] && [ -s "$directory/jhsub.txt" ] || return 1
  for file in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
    [ -e "$file" ] || [ -L "$file" ] || continue
    case "${file##*/}" in jhsub.txt|clmi.yaml|httpd.conf) ;; *) return 1 ;; esac
    if [ -L "$file" ]; then
      target=$(readlink "$file") || return 1
      case "${file##*/}:$target" in
        "jhsub.txt:$HOME/agsbx/jh.txt"|"clmi.yaml:$HOME/agsbx/clmi.yaml") ;;
        *) return 1 ;;
      esac
    fi
    [ -f "$file" ] && [ -s "$file" ] || return 1
  done
}

# 返回 0=可恢复且输出 token，1=未配置订阅，2=状态异常。不得把失败发布当作未启用。
subscription_recovery_token(){
  local token='' entry candidate pending_status
  if load_subscription_pending_record; then
    token="$subscription_pending_token"
    subscription_payload_valid "$token" || return 2
    printf '%s' "$token"; return 0
  else
    pending_status=$?
    [ "$pending_status" -eq 1 ] || return 2
  fi
  if [ -e "$HOME/agsbx/subtoken.log" ] || [ -L "$HOME/agsbx/subtoken.log" ]; then
    [ -f "$HOME/agsbx/subtoken.log" ] && [ ! -L "$HOME/agsbx/subtoken.log" ] || return 2
    token=$(cat "$HOME/agsbx/subtoken.log") || return 2
    subscription_payload_valid "$token" || return 2
    printf '%s' "$token"; return 0
  fi
  [ -e "$HOME/websbx" ] || [ -L "$HOME/websbx" ] || return 1
  subscription_tree_is_owned || return 2
  # 兼容旧版在写 subtoken.log 前失败的部署；只能收养唯一、完整且没有额外内容的订阅目录。
  for entry in "$HOME/websbx"/* "$HOME/websbx"/.[!.]* "$HOME/websbx"/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    if [ "${entry##*/}" = .airgosbx-subscription ] || [ "${entry##*/}" = index.html ] || [ "${entry##*/}" = cgi-bin ]; then
      continue
    fi
    candidate=${entry##*/}
    [ -z "$token" ] && subscription_payload_valid "$candidate" || return 2
    token="$candidate"
  done
  [ -n "$token" ] || return 2
  printf '%s' "$token"
}

# 交易或发布完成后回收已过期且经归属验证的 sub_plain 原文快照；传入空 token 表示停用或切回免密。
cleanup_stale_subscription_plain(){
  local active_token="${1:-}" entry candidate
  [ -d "$HOME/agsbx/sub_plain" ] && [ ! -L "$HOME/agsbx/sub_plain" ] \
    && [ "$(stat -c '%u:%a' "$HOME/agsbx/sub_plain" 2>/dev/null)" = '0:700' ] || return 0
  for entry in "$HOME/agsbx/sub_plain"/* "$HOME/agsbx/sub_plain"/.[!.]* "$HOME/agsbx/sub_plain"/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    candidate=${entry##*/}
    [ -z "$active_token" ] || [ "$candidate" != "$active_token" ] || continue
    if [[ "$candidate" =~ ^[A-Za-z0-9_-]{16,128}$ ]] && subscription_plain_valid "$candidate" no; then
      rm -rf -- "$entry" || return 1
    fi
  done
  if [ -z "$active_token" ]; then
    rmdir -- "$HOME/agsbx/sub_plain" 2>/dev/null || true
  fi
}

# 判断实际承载 HTTPS 订阅入口（sub-https-proxy）的代理核心，供 res 按组件依赖独立恢复订阅。
subscription_tls_core(){
  if core_has_inbound xray sub-https-proxy; then
    printf 'xray'; return 0
  fi
  if core_has_inbound sing-box sub-https-proxy; then
    printf 'sing-box'; return 0
  fi
  return 1
}

# 初装与 res 共用发布收尾；只使用已有文件和证书，不重新生成协议、轮换密码或申请证书。
complete_subscription_publish(){
  local token="$1" port file source_root pending_status pending_record
  subscription_payload_valid "$token" && load_subscription_auth \
    && subscription_http_tree_valid "$token" || return 1
  if subscription_verify_pending_state "$token"; then
    if [ "$subscription_pending_kind" = legacy ]; then
      pending_record=$(subscription_build_pending_from_live "$token") || return 1
      atomic_text_file "$HOME/agsbx/sub_publish_pending" "$pending_record" || return 1
    fi
  else
    pending_status=$?
    if [ "$pending_status" -eq 1 ]; then
      pending_record=$(subscription_build_pending_from_live "$token") || return 1
      atomic_text_file "$HOME/agsbx/sub_publish_pending" "$pending_record" || return 1
    else
      echo "错误：待发布订阅记录与当前文件或凭据不一致，拒绝完成发布并保持关闭。"
      return 1
    fi
  fi
  port=$(cat "$HOME/agsbx/subport_real.log") && valid_port "$port" || return 1
  stop_subscription_http && neutralize_subscription_persistent_startup || return 1
  if ! start_subscription_http "$port" || ! verify_subscription_https "$token"; then
    stop_subscription_http || true
    echo "错误：订阅发布尚未完成，已保持关闭；保留原文件及密码保护状态，可用 agsbx res 重试。"
    return 1
  fi
  # 原样保存正文（包括末尾换行），避免改动已通过 HTTPS 检查的内容。
  for file in jh.txt clmi.yaml; do
    if [ -L "$HOME/agsbx/$file" ] || { [ -e "$HOME/agsbx/$file" ] && [ ! -f "$HOME/agsbx/$file" ]; }; then
      stop_subscription_http || true; return 1
    fi
  done
  source_root="$HOME/websbx/$token"
  [ "$subscription_auth_mode" != yes ] || source_root="$HOME/agsbx/sub_plain/$token"
  if ! ip_policy_atomic_write "$HOME/agsbx/jh.txt" 600 < "$source_root/jhsub.txt"; then
    stop_subscription_http || true; return 1
  fi
  if [ -s "$source_root/clmi.yaml" ]; then
    ip_policy_atomic_write "$HOME/agsbx/clmi.yaml" 600 < "$source_root/clmi.yaml" \
      || { stop_subscription_http || true; return 1; }
  else
    rm -f -- "$HOME/agsbx/clmi.yaml" || { stop_subscription_http || true; return 1; }
  fi
  if ! atomic_text_file "$HOME/agsbx/subtoken.log" "$token" \
    || ! write_subscription_http_autostart "$port" yes \
    || ! rm -f -- "$HOME/agsbx/sub_publish_pending"; then
    stop_subscription_http || true
    neutralize_subscription_persistent_startup || true
    return 1
  fi
  if [ "$subscription_auth_mode" = yes ]; then
    cleanup_stale_subscription_plain "$token" || true
  else
    cleanup_stale_subscription_plain '' || true
  fi
}

subscription_http_status(){
  local port="$1" path="$2" status
  exec 9<>"/dev/tcp/127.0.0.1/$port" 2>/dev/null || return 1
  printf 'GET %s HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n' "$path" >&9
  printf '\r\n' >&9
  IFS= read -r -t 2 status <&9 || { exec 9>&-; return 1; }
  exec 9>&-
  [[ "$status" =~ ^HTTP/1\.[01][[:space:]]([0-9]{3})[[:space:]] ]] || return 1
  printf '%s' "${BASH_REMATCH[1]}"
}

subscription_http_responds(){
  local port="$1" probe_path='/.airgosbx-subscription' anonymous_status
  subscription_http_error=''
  load_subscription_auth || { subscription_http_error='密码保护状态文件无效'; return 1; }
  [ -f "$HOME/websbx$probe_path" ] && [ -s "$HOME/websbx$probe_path" ] && [ ! -L "$HOME/websbx$probe_path" ] || {
    subscription_http_error='认证探测文件缺失或类型异常'; return 1;
  }
  # 仅探测固定标记；密文、POST 密码及正文在 HTTPS 发布检查中逐一验证。
  anonymous_status=$(subscription_http_status "$port" "$probe_path") || anonymous_status='无有效响应'
  [ "$anonymous_status" != 200 ] || return 0
  subscription_http_error="订阅 HTTP 状态：$anonymous_status；预期为 200"
  return 1
}

start_subscription_http(){
  local port="$1" binary pid attempt failure='' subscription_http_error=''
  valid_port "$port" || { echo "错误：订阅监听端口无效。"; return 1; }
  load_subscription_auth || { echo "错误：订阅密码保护状态缺失或异常，拒绝启动；请核对保存状态或用完整参数执行 rep 并明确指定 subauth。"; return 1; }
  if [ -e "$HOME/agsbx/sub_publish_pending" ] || [ -L "$HOME/agsbx/sub_publish_pending" ]; then
    if ! load_subscription_pending_record || ! subscription_verify_pending_state "$subscription_pending_token"; then
      echo "错误：待发布订阅记录与当前文件或凭据不一致，拒绝启动订阅服务。"
      return 1
    fi
    subscription_http_tree_valid "$subscription_pending_token" || return 1
  else
    subscription_http_tree_valid || return 1
  fi
  if subscription_http_managed_is_running; then
    subscription_http_is_running "$port" && subscription_http_responds "$port" && return 0
    stop_subscription_http || return 1
  fi
  binary=$(subscription_http_binary) || {
    echo "错误：系统中的 BusyBox 不包含 httpd applet，无法启动订阅服务。"
    return 1
  }
  "$binary" httpd -f -c "$HOME/agsbx/sub_httpd.conf" \
    -p "127.0.0.1:$port" -h "$HOME/websbx" 8>&- >/dev/null 2>&1 &
  pid=$!
  local deadline=$((SECONDS + 5))
  while :; do
    if ! kill -0 "$pid" >/dev/null 2>&1; then
      failure='启动进程已退出'; break
    elif ! subscription_http_is_running "$port"; then
      failure='无法识别受管 BusyBox 进程'
    elif ! subscription_http_is_listening "$port"; then
      failure='未监听预期的 IPv4 回环端口'
    elif subscription_http_responds "$port"; then
      return 0
    else
      failure="$subscription_http_error"
    fi
    [ "$SECONDS" -lt "$deadline" ] || break
    agsbx_poll_sleep 0.25
  done
  kill -15 "$pid" >/dev/null 2>&1 || true
  printf '错误：BusyBox 订阅服务检查失败（%s），已停止。\n' "$failure"
  return 1
}

write_subscription_http_autostart(){
  local port="$1" enable_local="${2:-yes}" script binary helper cron_tmp filtered_tmp
  case "$port" in ''|*[!0-9]*) echo "错误：订阅回源端口无效，拒绝写入启动项。"; return 1 ;; esac
  subscription_http_tree_valid || return 1
  binary=$(subscription_http_binary) || return 1
  script="$HOME/agsbx/sub_http_start.sh"
  # 将当前验证函数完整写入助手；开机不依赖快捷命令版本，也不会读取脚本环境中的密码。
  helper=$(
    printf '#!/bin/bash\n# AIRGOSBX_SUBSCRIPTION_HTTP_AUTH_V1\nset -eu\nHOME=%q\nbinary=%q\n' "$HOME" "$binary"
    declare -f valid_subscription_password load_subscription_auth subscription_browser_page \
      subscription_browser_page_owned subscription_browser_page_valid subscription_gateway_wrapper \
      subscription_gateway_handler subscription_managed_script_valid subscription_cgi_tree_owned \
      subscription_tree_is_owned subscription_plain_valid subscription_tree_payload_consistent \
      subscription_http_tree_valid || exit 1
    cat <<'AIRGOSBX_HTTP_START'
state="$HOME/agsbx"
root="$HOME/websbx"
[ ! -e "$state/sub_publish_pending" ] && [ ! -L "$state/sub_publish_pending" ] || exit 1
[ -f "$state/subtoken.log" ] && [ ! -L "$state/subtoken.log" ] || exit 1
token=$(cat "$state/subtoken.log")
[[ "$token" =~ ^[A-Za-z0-9_-]{16,128}$ ]] || exit 1
[ -s "$root/$token/jhsub.txt" ] || exit 1
subscription_http_tree_valid "$token" || exit 1
port=$(cat "$state/subport_real.log")
[[ "$port" =~ ^[0-9]{1,5}$ ]] && [ "$((10#$port))" -ge 1 ] && [ "$((10#$port))" -le 65535 ] || exit 1
unset subscription_password
exec "$binary" httpd -f -c "$state/sub_httpd.conf" -p "127.0.0.1:$port" -h "$root"
AIRGOSBX_HTTP_START
  ) || return 1
  atomic_text_file "$script" "$helper" || return 1
  if command -v apk >/dev/null 2>&1; then
    if [ -e /etc/local.d/alpinesubsbx.start ] || [ -L /etc/local.d/alpinesubsbx.start ]; then
      subscription_startup_owned /etc/local.d/alpinesubsbx.start || return 1
    fi
    cat > /etc/local.d/alpinesubsbx.start <<EOF
#!/bin/bash
# AIRGOSBX_SUBSCRIPTION_HTTP
sleep 10
env -u BASH_ENV -u ENV /bin/bash --noprofile --norc "$script" > /dev/null 2>&1 &
EOF
    [ $? -eq 0 ] || return 1
    chmod 700 /etc/local.d/alpinesubsbx.start || return 1
    if [ "$enable_local" = yes ]; then
      rc-update add local default >/dev/null 2>&1 || return 1
    fi
  else
    cron_tmp=$(mktemp) || return 1
    filtered_tmp=$(mktemp) || { rm -f "$cron_tmp"; return 1; }
    if ! read_crontab_or_empty "$cron_tmp" \
      || ! filter_managed_subscription_cron "$cron_tmp" "$filtered_tmp" \
      || ! printf '@reboot sleep 10 && env -u BASH_ENV -u ENV /bin/bash --noprofile --norc "%s" > /dev/null 2>&1 # AIRGOSBX_SUBSCRIPTION_HTTP\n' "$script" >> "$filtered_tmp" \
      || ! crontab "$filtered_tmp" >/dev/null 2>&1; then
      rm -f "$cron_tmp" "$filtered_tmp"
      return 1
    fi
    rm -f "$cron_tmp" "$filtered_tmp"
  fi
}

# 回滚只信任事务快照中的原助手，不能让旧管理入口配上新格式订阅状态。
restored_subscription_helper_valid(){
  local helper="$HOME/agsbx/sub_http_start.sh" saved path identity
  case "${rep_backup_dir:-}" in "$HOME"/.agsbx-rep-rollback.*) ;; *) return 1 ;; esac
  [ -d "$rep_backup_dir" ] && [ ! -L "$rep_backup_dir" ] \
    && [ "$(stat -c '%u:%a' "$rep_backup_dir" 2>/dev/null)" = '0:700' ] || return 1
  [ -d "$rep_backup_dir/agsbx" ] && [ ! -L "$rep_backup_dir/agsbx" ] \
    && [ "$(stat -c '%u:%a' "$rep_backup_dir/agsbx" 2>/dev/null)" = '0:700' ] || return 1
  saved="$rep_backup_dir/agsbx/sub_http_start.sh"
  for path in "$helper" "$saved"; do
    [ -f "$path" ] && [ ! -L "$path" ] || return 1
    identity=$(stat -c '%u:%a' "$path" 2>/dev/null) || return 1
    case "$identity" in 0:600|0:700) ;; *) return 1 ;; esac
    [ "$(head -n 2 "$path")" = $'#!/bin/bash\n# AIRGOSBX_SUBSCRIPTION_HTTP_AUTH_V1' ] || return 1
  done
  cmp -s "$helper" "$saved"
}

start_restored_subscription_http(){
  local port helper="$HOME/agsbx/sub_http_start.sh" pid attempt
  restored_subscription_helper_valid || { echo "错误：原订阅启动助手无法与受管快照匹配，保持订阅关闭。"; return 1; }
  [ ! -e "$HOME/agsbx/sub_publish_pending" ] && [ ! -L "$HOME/agsbx/sub_publish_pending" ] || return 1
  [ -f "$HOME/agsbx/subport_real.log" ] && [ ! -L "$HOME/agsbx/subport_real.log" ] || return 1
  port=$(cat "$HOME/agsbx/subport_real.log") && valid_port "$port" || return 1
  stop_subscription_http || return 1
  env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME="$HOME" /bin/bash --noprofile --norc "$helper" 8>&- >/dev/null 2>&1 &
  pid=$!
  local deadline=$((SECONDS + 5))
  while :; do
    kill -0 "$pid" >/dev/null 2>&1 || break
    if subscription_http_is_running "$port" && subscription_http_is_listening "$port"; then return 0; fi
    [ "$SECONDS" -lt "$deadline" ] || break
    agsbx_poll_sleep 0.25
  done
  stop_subscription_http || true
  echo "错误：原订阅助手未能恢复预期监听；订阅格式未改动，保持关闭。"
  return 1
}

migrate_subscription_persistent_startup(){
  local mode="${1:-restart}" query_status token was_persistent=no was_pending=no
  local pending_record source_stage directory candidate token_count=0
  case "$mode" in restart|restore) ;; *) return 1 ;; esac
  subscription_persistent_present=no
  if [ -e "$HOME/agsbx/sub_publish_pending" ] || [ -L "$HOME/agsbx/sub_publish_pending" ]; then was_pending=yes; fi
  if command -v apk >/dev/null 2>&1; then
    if [ -e /etc/local.d/alpinesubsbx.start ] || [ -L /etc/local.d/alpinesubsbx.start ]; then was_persistent=yes; fi
  elif command -v crontab >/dev/null 2>&1; then
    if subscription_cron_has_managed_startup; then
      was_persistent=yes
    else
      query_status=$?
      [ "$query_status" -eq 1 ] || { echo "错误：无法确认旧订阅启动项状态。"; return 1; }
    fi
  fi
  if [ "$mode" = restore ]; then
    if [ "$was_persistent" = no ] && [ "${rep_old_subscription_running:-no}" != yes ] \
      && [ ! -e "$HOME/websbx" ] && [ ! -L "$HOME/websbx" ]; then return 0; fi
    subscription_persistent_present=yes
    if restored_subscription_helper_valid; then
      # cron/local.d 已按快照原样恢复；原助手自行读取原格式，不能在这里执行迁移。
      return 0
    fi
    stop_subscription_http || true
    neutralize_subscription_persistent_startup || {
      echo "错误：原订阅助手不可信，且无法禁用旧启动项；修复前请勿重启 VPS。"; return 1;
    }
    echo "错误：快照中缺少可验证的原订阅启动助手；保留原订阅数据，保持服务关闭，未猜测迁移格式。"
    return 1
  fi
  if token=$(subscription_recovery_token); then :
  else
    query_status=$?
    if [ "$query_status" = 1 ] && [ "$was_persistent" = no ] && ! subscription_http_managed_is_running; then return 0; fi
    if [ "$was_pending" = yes ] || [ "$was_persistent" = yes ] || subscription_http_managed_is_running; then
      subscription_persistent_present=yes
      stop_subscription_http || true
      neutralize_subscription_persistent_startup || true
    fi
    echo "错误：订阅保存状态不完整或目录存在歧义，已保持关闭；请带完整部署参数执行 rep 并明确指定 subauth=y 或 subauth=n。"
    return 1
  fi
  subscription_persistent_present=yes
  stop_subscription_http || return 1
  neutralize_subscription_persistent_startup || {
    echo "错误：订阅 HTTP 已停止，但无法禁用旧启动项；修复启动项前请勿重启 VPS。"
    return 1
  }
  load_subscription_auth || {
    echo "错误：订阅密码保护状态缺失或异常，已保持关闭；请带完整部署参数执行 rep 并明确指定 subauth=y 或 subauth=n。"
    return 1
  }
  # 待发布状态必须证明本轮模式、格式、凭据与内容完全一致；任何混用或缺失均保持关闭。
  if [ "$was_pending" = yes ]; then
    if subscription_verify_pending_state "$token"; then
      if ! subscription_http_tree_valid "$token"; then
        subscription_refresh_managed_endpoints || return 1
      fi
      if [ "$subscription_pending_kind" = legacy ]; then
        pending_record=$(subscription_build_pending_from_live "$token") || return 1
        atomic_text_file "$HOME/agsbx/sub_publish_pending" "$pending_record" || return 1
      fi
      subscription_http_tree_valid "$token" && subscription_verify_pending_state "$token" || return 1
      return 0
    fi
    echo "错误：检测到上次订阅发布在切换保护模式、密码或内容中途异常中断，无法证明当前文件与预期凭据一致，已保持关闭；请带完整部署参数执行 rep 并明确指定 subauth=y 或 subauth=n。"
    return 1
  fi
  # 无待发布记录时仅接受已完成现代格式或旧版稳态格式，拒绝来历不明的中间过渡态。
  case "$subscription_format" in
    plain-pending-v1|aes-preparing-v1)
      echo "错误：检测到未完成的旧版订阅过渡状态，无法确认保护模式与内容一致性，已保持关闭；请带完整部署参数执行 rep 并明确指定 subauth=y 或 subauth=n。"
      return 1 ;;
  esac
  if subscription_tree_payload_consistent "$token"; then
    pending_record=$(subscription_build_pending_from_live "$token") || return 1
    atomic_text_file "$HOME/agsbx/sub_publish_pending" "$pending_record" || return 1
    if ! subscription_http_tree_valid "$token"; then
      subscription_refresh_managed_endpoints || return 1
    fi
    subscription_http_tree_valid "$token" && subscription_verify_pending_state "$token" || return 1
    return 0
  fi
  # 已为加密格式但校验失败时绝不把 Web 文件当作明文重加密，直接保持关闭。
  if [ "$subscription_auth_mode" = yes ] && [ "$subscription_format" != basic-v1 ]; then
    echo "错误：已加密订阅目录或私有快照校验失败，拒绝重复加密，已保持关闭；请带完整部署参数执行 rep 并明确指定 subauth=y 或 subauth=n。"
    return 1
  fi
  # 兼容旧版稳态部署（basic-v1 或旧版免密目录/符号链接）：在私有暂存区完成迁移并写入 V1 绑定记录后再切换。
  for directory in "$HOME/websbx"/*; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || continue
    candidate=${directory##*/}
    [ "$candidate" != cgi-bin ] || continue
    [ "$candidate" = "$token" ] || { echo "错误：订阅目录含多个 Token，拒绝猜测迁移范围。"; return 1; }
    token_count=$((token_count + 1))
  done
  [ "$token_count" -eq 1 ] || return 1
  source_stage=$(mktemp -d "$HOME/agsbx/.subscription-src.XXXXXX") || return 1
  if ! chmod 700 "$source_stage" \
    || ! ip_policy_atomic_write "$source_stage/jhsub.txt" 600 < "$HOME/websbx/$token/jhsub.txt" \
    || ! [ -s "$source_stage/jhsub.txt" ]; then
    rm -rf -- "$source_stage"; return 1
  fi
  if [ -e "$HOME/websbx/$token/clmi.yaml" ]; then
    if ! ip_policy_atomic_write "$source_stage/clmi.yaml" 600 < "$HOME/websbx/$token/clmi.yaml" \
      || ! [ -s "$source_stage/clmi.yaml" ]; then
      rm -rf -- "$source_stage"; return 1
    fi
  fi
  if ! stage_and_switch_subscription_tree reuse "$token" "$source_stage"; then
    rm -rf -- "$source_stage"; return 1
  fi
  rm -rf -- "$source_stage" || true
  return 0
}

restart_managed_subscription_http(){
  local token query_status
  if token=$(subscription_recovery_token); then :
  else
    query_status=$?
    [ "$query_status" = 1 ] && [ "$subscription_persistent_present" != yes ] && return 0
    echo "错误：订阅发布状态不完整，无法恢复。"; return 1
  fi
  complete_subscription_publish "$token"
}

verify_install_required_components(){
  local include_subscription="${1:-no}" failed=no
  if [ "$install_required_xray" = yes ]; then
    if ! wait_agsbx_component xray; then
      echo "错误：本轮要求的 Xray 进程未运行。"
      failed=yes
    elif ! wait_component_listeners xray; then
      echo "错误：本轮要求的 Xray 监听检查未通过，请查看上方端口状态或监听错误。"
      failed=yes
    fi
  fi
  if [ "$install_required_singbox" = yes ]; then
    if ! wait_agsbx_component sing-box; then
      echo "错误：本轮要求的 Sing-box 进程未运行。"
      failed=yes
    elif ! wait_component_listeners sing-box; then
      echo "错误：本轮要求的 Sing-box 监听检查未通过，请查看上方端口状态或监听错误。"
      failed=yes
    fi
  fi
  if [ "$install_required_caddy" = yes ]; then
    if ! wait_agsbx_component caddy; then
      echo "错误：本轮要求的 Caddy 进程未运行。"
      failed=yes
    elif ! wait_component_listeners caddy; then
      echo "错误：本轮要求的 Caddy 监听检查未通过。"
      failed=yes
    fi
  fi
  if secondary_protocol_is_selected naive && ! port_is_listening "$naive_secondary_port"; then
    echo "错误：Naive 二级链路的 Sing-box 回环转交端口未监听。"
    failed=yes
  fi
  if [ "$secondary_bridge_required" = yes ] && ! secondary_wait_bridge; then
    echo "错误：A 本机 Sing-box 通用转接入口未就绪。"
    failed=yes
  fi
  if [ "$install_required_mita" = yes ]; then
    if ! mita_verify_runtime_listeners; then
      failed=yes
    fi
  fi
  if [ "$install_required_argo" = yes ] && ! wait_agsbx_component cloudflared; then
    echo "错误：本轮要求的 Cloudflared Argo 进程未运行。"
    failed=yes
  fi
  if [ "$include_subscription" = yes ] && [ "$install_required_subscription" = yes ]; then
    if ! subscription_http_is_running "$subport_real" \
      || ! subscription_http_is_listening "$subport_real" \
      || ! subscription_http_responds "$subport_real"; then
      echo "错误：本轮要求的订阅 HTTP 服务未运行、未监听预期回环端口或未正常响应。"
      failed=yes
    fi
  fi
  [ "$failed" = no ]
}
# 安装态探测：只要内核二进制还在磁盘上就视为"已安装"（rep 只重置配置、stop 只停进程，都不删二进制）。
# 管理类命令(start/stop/restart/reload/list/...)应以"是否已安装"放行，而非"是否正在运行"——
# 否则 stop 停掉最后一个内核后 agsbx_running 变 false，随后的 start 会被前置守卫误判为"未安装"而拦截。
agsbx_installed(){
  [ -s "$HOME/agsbx/sing-box" ] || [ -s "$HOME/agsbx/xray" ] || [ -s "$HOME/agsbx/caddy" ] \
    || { [ -f "$HOME/agsbx/mita_managed" ] && command -v mita >/dev/null 2>&1; }
}

# 终端配色：仅在交互式 TTY 且未设置 NO_COLOR 时启用；输出被重定向到文件/管道时自动留空，
# 避免 ANSI 转义码污染订阅文件（jh.txt / clmi.yaml）。
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RESET=$(printf '\033[0m');   C_BOLD=$(printf '\033[1m')
  C_DIM=$(printf '\033[2m')
  C_RED=$(printf '\033[31m');    C_GREEN=$(printf '\033[32m')
  C_YELLOW=$(printf '\033[33m'); C_CYAN=$(printf '\033[36m')
else
  C_RESET=''; C_BOLD=''; C_DIM=''; C_RED=''; C_GREEN=''; C_YELLOW=''; C_CYAN=''
fi

# 终端排版助手：统一全脚本的 64 栏分隔线、主/次区块标题、键值列对齐与提示样式，
# 确保在 80 栏 SSH 终端不意外折行。仅作用于控制台展示输出，
# 订阅文件 (jh.txt / clmi.yaml) 均为显式重定向写入，不受影响。
hr(){ printf '%s\n' "${C_DIM}${C_CYAN}----------------------------------------------------------------${C_RESET}"; }
hr2(){ printf '%s\n' "${C_CYAN}================================================================${C_RESET}"; }
section(){
  printf '\n\n'
  hr2
  printf '  %s\n' "${C_BOLD}$1${C_RESET}"
  hr2
}
subsection(){
  echo
  printf '%s\n' "${C_CYAN}── $1 ──${C_RESET}"
}
node_title(){
  local title="$1" badge="${2:-}"
  if [ -n "$badge" ]; then
    printf '%s  %s\n' "${C_BOLD}${C_CYAN}${title}${C_RESET}" "$badge"
  else
    printf '%s\n' "${C_BOLD}${C_CYAN}${title}${C_RESET}"
  fi
}
note_line(){ printf '  %s· %s%s\n' "$C_DIM" "$1" "$C_RESET"; }
warn_line(){ printf '  %s! %s%s\n' "$C_YELLOW" "$1" "$C_RESET"; }

# 键值对齐输出：按终端显示列宽对齐中文/ASCII 混合标签，避免 Bash printf 按 UTF-8 字节对齐错位。
# 用法：kv_row "标签" "值" [标签栏宽，默认 16] [值颜色码，可选]
kv_row(){
  local label="$1" value="$2" width="${3:-16}" color="${4:-}" ascii non_ascii_bytes display_width pad LC_ALL=C
  ascii=${label//[! -~]/}
  non_ascii_bytes=$(( ${#label} - ${#ascii} ))
  display_width=$(( ${#ascii} + (non_ascii_bytes / 3) * 2 ))
  pad=$(( width - display_width ))
  [ "$pad" -ge 1 ] || pad=1
  if [ -n "$color" ]; then
    printf '  %s%*s%s%s%s\n' "$label" "$pad" '' "$color" "$value" "$C_RESET"
  else
    printf '  %s%*s%s\n' "$label" "$pad" '' "$value"
  fi
}

# 带二级子标签的对齐输出：同时按终端显示列宽对齐主标签与子标签，用于多来源地区、二级代理 IP 与 IP 质量属性。
# 用法：kv_sub_row "主标签(续行留空)" "子标签(续行留空)" "值" [主标签栏宽=16] [子标签栏宽=16] [值颜色码]
kv_sub_row(){
  local main_label="$1" sub_label="$2" value="$3" main_w="${4:-16}" sub_w="${5:-16}" color="${6:-}"
  local ascii non_ascii_bytes display_width main_pad sub_pad LC_ALL=C
  if [ -n "$main_label" ]; then
    ascii=${main_label//[! -~]/}
    non_ascii_bytes=$(( ${#main_label} - ${#ascii} ))
    display_width=$(( ${#ascii} + (non_ascii_bytes / 3) * 2 ))
    main_pad=$(( main_w - display_width ))
    [ "$main_pad" -ge 1 ] || main_pad=1
  else
    main_pad="$main_w"
  fi
  if [ -n "$sub_label" ]; then
    ascii=${sub_label//[! -~]/}
    non_ascii_bytes=$(( ${#sub_label} - ${#ascii} ))
    display_width=$(( ${#ascii} + (non_ascii_bytes / 3) * 2 ))
    sub_pad=$(( sub_w - display_width ))
    [ "$sub_pad" -ge 1 ] || sub_pad=1
  else
    sub_pad="$sub_w"
  fi
  if [ -n "$color" ]; then
    printf '  %s%*s%s%s%s%*s%s%s%s\n' "$main_label" "$main_pad" '' "$C_DIM" "$sub_label" "$C_RESET" "$sub_pad" '' "$color" "$value" "$C_RESET"
  else
    printf '  %s%*s%s%s%s%*s%s\n' "$main_label" "$main_pad" '' "$C_DIM" "$sub_label" "$C_RESET" "$sub_pad" '' "$value"
  fi
}

# 变量速查表：按功能分组打印所有可用环境变量，解决"功能多→变量多→记不住/易混淆"的痛点。
# vg() 打印分组小标题，vrow() 打印对齐的"变量 — 说明"行（默认 19 列，覆盖最长变量名），vnote() 打印分组附注。
vg(){ echo; printf '%s\n' "${C_GREEN}${C_BOLD}$1${C_RESET}"; }
vrow(){
  local width="${3:-19}"
  printf "  ${C_YELLOW}%-${width}s${C_RESET} %s\n" "$1" "$2"
}
vnote(){ printf '  %s· %s%s\n' "$C_DIM" "$1" "$C_RESET"; }
# XHTTP 扩展字段清单：变量名|Xray 字段|类型和范围|默认值|作用端。
# 与本地 GUI 的 XHTTP_EXTRA_FIELDS 同步。置于帮助入口之前，帮助不执行部署逻辑。
xhttp_extra_schema() {
  cat <<'XHTTP_EXTRA_SCHEMA'
xpadding|xPaddingBytes|range:1:4096|100-1000|both
xpadobfs|xPaddingObfsMode|enum:true,false|true|both
xpadkey|xPaddingKey|token|x_padding|both
xpadheader|xPaddingHeader|token|Referer|both
xpadplacement|xPaddingPlacement|enum:queryInHeader,query,header,cookie|queryInHeader|both
xpadmethod|xPaddingMethod|enum:repeat-x,tokenish|repeat-x|both
xheaders64|headers|headers||client
xnogrpc|noGRPCHeader|enum:true,false|false|client
xnosse|noSSEHeader|enum:true,false|false|server
xupmethod|uplinkHTTPMethod|enum:POST,PUT,PATCH,GET|POST|both
xsessionplacement|sessionPlacement|enum:path,query,header,cookie|path|both
xsessionkey|sessionKey|opt-token||both
xseqplacement|seqPlacement|enum:path,query,header,cookie|path|both
xseqkey|seqKey|opt-token||both
xdataplacement|uplinkDataPlacement|enum:body,auto,header,cookie|body|both
xdatakey|uplinkDataKey|opt-token||both
xchunksize|uplinkChunkSize|range:0:16777216|0|client
xpostbytes|scMaxEachPostBytes|range:1:16777216|1000000|both
xpostinterval|scMinPostsIntervalMs|range:0:60000|30|client
xbufferposts|scMaxBufferedPosts|int:1:4096|30|server
xstreamsecs|scStreamUpServerSecs|range:0:86400|20-80|server
xheaderbytes|serverMaxHeaderBytes|int:0:1048576|8192|server
xmuxcon|xmux.maxConcurrency|range:0:1024|0|client
xmuxmax|xmux.maxConnections|range:0:128|3|client
xmuxreuse|xmux.cMaxReuseTimes|range:0:2147483647|0|client
xmuxrequests|xmux.hMaxRequestTimes|range:0:2147483647|600-900|client
xmuxsecs|xmux.hMaxReusableSecs|range:0:2147483647|1800-3000|client
xmuxkeepalive|xmux.hKeepAlivePeriod|keepalive|0|client
xdownload|downloadSettings|enum:true,false|false|control
xdownaddr|address|address||download
xdownport|port|int:1:65535|443|download
xdownsecurity|security|enum:tls,reality,none|tls|download
xdownsni|serverName|hostname||download
xdownhost|host|host||download
xdownpath|path|path||download
xdownmode|mode|enum:auto,packet-up,stream-up|auto|download
xdownfp|fingerprint|enum:chrome,firefox,safari,edge,random,randomized|chrome|download
xdownpbk|password|pubkey||download
xdownsid|shortId|hex||download
xdowninsecure|allowInsecure|enum:true,false|false|download
xdownfm|finalmask|enum:none,inherit|none|download
XHTTP_EXTRA_SCHEMA
}

showvars(){
section "Airgosbx 变量速查表"
kv_row "用法：" "在脚本前以「变量=值」空格分隔传入，可任意组合" 8 "$C_BOLD"
kv_row "示例：" "xhpt=2087 ipv=\"4;6\" warp=s4x4 sub=y bash <(curl -Ls $agsbxurl)" 8
kv_row "恢复：" "ipv= agsbx（取消 IP 策略并恢复原状态；list/status 等查看命令不改变网络）" 8
kv_row "说明：" "端口类变量留空（如 vlpt）即自动随机分配；带 pt 后缀的为可指定端口版" 8

vg "① Xray 内核协议（端口留空＝自动分配）"
vrow "xhpt"     "VLESS Encryption＋XHTTP＋REALITY＋Vision（默认无 extra/FM）"
vrow "vlpt"     "VLESS Encryption＋TCP/RAW＋REALITY＋Vision（默认无 FM）"
vrow "xhextra"  "仅 xhpt：y 启用内置 XHTTP 扩展参数；n/未设置＝关闭"
vrow "xhfm"     "xhpt 的 FM：sudoku、fragment，逗号多选；none＝关闭"
vrow "vlfm"     "vlpt 的 FM：sudoku、fragment，逗号多选；none＝关闭"
vrow "vxextra"  "vxpt 的 XHTTP extra：y/n（默认 n）"
vrow "vxfm"     "vxpt 的 FM：header-custom、sudoku；套 CDN 时关闭"
vrow "vwfm"     "vwpt 的 FM：header-custom、sudoku；CDN/Argo 时关闭"
vrow "vmfm"     "Xray VMess 的 FM：header-custom、sudoku；Sing-box/CDN/Argo 时关闭"
vrow "xhmode"   "xhpt 客户端模式：auto/packet-up/stream-up/stream-one；含 extra 默认 auto，服务端接受多种模式"
vrow "vxmode"   "vxpt 模式；CDN 默认 packet-up，不开放 stream-one"
vnote "fragment 只进入 TLS/REALITY 客户端，不写入服务端。"
vnote "示例：xhpt=2087 xhextra=y xhfm=sudoku（完整参数随 VLESS URL 导出）"
vnote "rep 按本次选项重建；list 使用已保存的配置，不读取本次增强选项。"
vrow "vxpt"     "Vlessenc-xhttp-vision（裸ENC，配 cdnym 走CDN）"
vrow "vwpt"     "Vlessenc-ws-vision（裸ENC，配 cdnym 走CDN）"
vrow "xhypt"    "Xray-Hysteria2（QUIC，需TLS证书）"
vrow "xhyfm"    "UDP FM：noise，可叠加一个 salamander/sudoku/header-*/mkcp-* 格式掩码"
vrow "xdns"     "Vless-kcp-xdns-fm（备用DNS隧道，需配 xdnsym=域名）"
vrow "xdnsym"   "XDNS 专用域名（最长100字符）；须配置 NS 委派到 VPS，开放 UDP/53"
vrow "xdnsres"  "XDNS 客户端递归解析器，IP:端口或[IPv6]:端口；默认 8.8.8.8:53"
vrow "xicmp"    "Vless-kcp-xicmp-fm（ICMP隧道；root/CAP_NET_RAW，不关闭系统 Ping）"
vnote "XDNS/XICMP 两端需 Xray >=26.7.28；输出完整客户端 JSON，不加入通用链接订阅。"
vrow "xdrive"   "VLESS＋XDRIVE（云盘隧道；设置即启用，不监听公网端口）"
vrow "xdriveservice" "Google Drive（默认）或 local；两端须使用同一专用数据目录，暂不支持 template"
vrow "xdrivefolder" "必填：Google Drive 文件夹 ID，或 local 模式的 VPS 绝对目录路径"
vrow "xdriveauthfile" "仅 Google Drive：VPS 绝对文件路径，纯文本三行依次为 ClientID、ClientSecret、RefreshToken"
vrow "xdriveclientfolder" "仅 local：可选的客户端绝对目录路径，未设置则与 VPS 相同"
vnote "XDRIVE 两端需包含该功能的 Xray；官方于 2026-09-19 合并，v26.9.9 不支持。"
vnote "当前需先备好支持核心和部署依赖，再带完整协议参数执行 rep；不自动获取开发版核心。"
vnote "凭据文件须属运行用户所有、权限 600/400；local 依赖另行配置的双向文件同步。"
vnote "示例：xdrive= xdrivefolder='文件夹ID' xdriveauthfile=/root/xdrive-auth.txt agsbx rep"
vnote "XDRIVE 导出权限为 600 的专用客户端 JSON，仅提示文件路径；文件含云盘凭据，不加入订阅。"

vg "② Sing-box 内核协议（端口留空＝自动分配）"
vrow "shypt"    "Hysteria2（QUIC暴力传输，需TLS证书）"
vrow "tupt"     "Tuic v5（QUIC，需TLS证书）"
vrow "anpt"     "AnyTLS（需TLS证书）"
vrow "arpt"     "Any-Reality（AnyTLS over Reality）"
vrow "sspt"     "Shadowsocks-2022 入站；可经 secp 继续连接 B，仅终端输出完整 URL"

vg "③ 通用协议（落在当前激活的内核上）"
vrow "vmpt"     "Vmess-ws（Xray或Sing-box，可走 Argo/CDN）"
vrow "sopt"     "Socks5 入站（无加密）；可经 secp 继续连接 B，仅终端输出完整 URL"

vg "④ 出站方式（默认直连；可选 WARP 或二级代理）"
vrow "warp"     "出站经WARP，值选：s/x/sx 或 s4x4/s6x6 等"
vnote "s=sing-box核走WARP  x=xray核走WARP  4/6=锁IPv4/IPv6"
vrow "secp"     "选择 A 的入站协议，或 xr / sb；Naive/Mieru 显式用 naive/mieru；SS/SOCKS 用 sspt/sopt"
vrow "securl"   "A→B 分享链接：SS/SOCKS5/HTTP(S)/VLESS/Trojan/Hysteria2/WireGuard（留空隐藏输入）"
vrow "secuot"   "SS UoT v2：off（默认）或 on；需要时经 A 本机 Sing-box 承载，B 须支持"
vrow "secpN"    "B1–B16：secp1/securl1/secuot1、secp2/securl2/secuot2 等；编号可跳号"
vnote "旧 secp/securl/secuot 等同 B1，不可与编号 1 参数混用；每个入站只能选一个 B。"
vnote "入站流量已配置经所属内核的 WARP 出站时，须先取消该 WARP 出站才能选择 B；B 的 WG URL 是独立上游。"
vnote "B 可自建或购买，支持 IP/域名；SOCKS 支持明文、整段或认证信息 Base64，以及 remarks 备注、udp=0/1、method=auto。"
vnote "Base64 是编码；SOCKS/HTTP 本身不加密。客户端仍连接 A，选中流量的目标 DNS 与目标连接都经 B。"
vnote "B 域名保留到内核配置，运行时解析；Naive 经 A 本机 Sing-box 连接 B，不固定 B 的 IP。"
vnote "A 内核原生支持则连接 B，否则转接本机 Sing-box；目标域名交给 B，WireGuard 的目标 DNS 经隧道发送。"
vnote "B 自身域名的引导查询独立留在 A；这与访问网站的目标 DNS 不同。"
vnote "第三方 B 内部的 DNS、UDP 与访问限制由供应商决定；客户端订阅只描述 A 的入站，与二级出站无关。"

vg "⑤ Cloudflare Argo 隧道（纯出站，VPS无需开放端口）"
vrow "argo"     "指定哪个协议走隧道：vmpt / vwpt / xvargopt"
vrow "xvargopt" "VLESS Encryption＋XHTTP＋Vision（回环 HTTP，packet-up；自动绑定 Argo）"
vrow "xvargoextra" "Argo XHTTP extra：y/n；始终关闭 SSE 响应头"
vrow "xvargofm" "Argo 客户端 FM：none/fragment；禁止私有包头、sudoku"
vrow "agn"      "固定隧道域名（留空＝临时trycloudflare隧道）"
vrow "agk"      "固定隧道 Token（与 agn 配对使用）"

vg "⑥ Cloudflare CDN 回源 / 优选"
vrow "xvcdnpt"  "VLESS Encryption＋XHTTP＋TLS＋Vision CDN（默认 2087，必须配 cdnym）"
vrow "xvcdnextra" "CDN XHTTP extra：y/n（默认 n）"
vrow "xvcdnmode" "CDN 模式：packet-up（默认）或 stream-up（需 CDN 支持流式上传）"
vrow "xvcdnfm"  "CDN 客户端 FM：none/fragment；禁止私有包头、sudoku"
vrow "cdnym"    "CDN host域名/优选IP域名（须已解析到CF）"

vg "⑦ TLS 证书（无订阅时可自动自签；开启订阅必须使用公信 CA）"
vrow "alns"     "acme.sh 证书开关：y＝需要证书时交互选择 CA 与申请方式"
vrow "acmemode" "预设方式：ip / http / alpn / dns（留空则按所选 CA 交互选择）"
vrow "acmeca"   "独立 acme.sh：auto(终端交互/无TTY按默认顺序) / letsencrypt / zerossl / sslcom；不改变 Caddy"
vrow "certip"   "IP 短期证书的一个或两个公网 IP（空格分隔）"
vrow "certym"   "域名；兼容旧用法：单独设置时默认 HTTP-01"
vrow "certwild" "DNS-01 时填 y，同时申请根域名与泛域名"
vrow "certcrt"  "外部导入：证书(fullchain)文件路径"
vrow "certkey"  "外部导入：私钥文件路径"
vrow "acmem"    "ACME / Caddy 邮箱（ZeroSSL 无 EAB 时用于自动获取；已有 EAB 可留空）"
vrow "acmetimeout" "单家 CA 签发超时秒数（默认 HTTP/IP/ALPN 60、DNS 120；范围 5-600）"
vrow "zerossl_eab_kid" "ZeroSSL EAB Key ID（可选，与 HMAC 成对）"
vrow "zerossl_eab_hmac" "ZeroSSL EAB HMAC Key（可选，填写后无需邮箱自动获取）"
vnote "ZeroSSL EAB 仅供 acme.sh 的 HTTP-01/DNS-01 签发，不配置 Caddy 自动证书。"
vrow "sslcom_eab_kid" "SSL.com EAB Key ID（可选）"
vrow "sslcom_eab_hmac" "SSL.com EAB HMAC Key（可选）"
vrow "certdns"  "兼容旧用法：填 cf 走 Cloudflare DNS-01（免占用80/443端口）"
vrow "CF_Token" "Cloudflare Token（Zone.DNS 编辑；自动发现时还需 Zone.Zone 读取）"
vrow "CF_Account_ID" "Cloudflare 账户 ID（可选，用于缩小 Zone 查询范围）"
vrow "CF_Zone_ID" "Cloudflare Zone ID（可选，已知时可直接指定）"

vg "⑧ Web 订阅分发（Clash/聚合，强制TLS加密）"
vrow "sub"      "订阅分发开关（sub=y 启用；亦可设 subpt/subid、subauth=y 或非空 subpass）；必须使用公信 CA"
vrow "subpt"    "订阅服务对外端口（无 CDN 留空自动分配；启用 cdnym 时须填 443/2053/2083/2087/2096/8443）"
vrow "subid"    "独立订阅 token（16-128 位安全字符；留空自动生成并保存）"
vrow "subauth"  "订阅密码保护（y/yes/1 开启；n/no/0 关闭；新部署默认关闭）"
vrow "subpass"  "开启保护时的密码（16-128 位字母、数字或 . _ ~ -；不能与 subid 相同）"
vnote "subauth 关闭时 YAML/TXT 可直接通过 HTTPS 链接订阅，不生成或输出密码。"
vnote "开启保护且发布时密码留空，由 VPS 独立随机生成；非空 subpass 未设 subauth 时自动启用。"
vnote "rep 未指定 subauth/subpass 时沿用已保存的保护开关；res 沿用开关和密码，不轮换。"
vnote "开启时输出加密订阅，客户端在解密密码栏填同一密码，不需要用户名。"
vnote "网页查看仅提供 TXT，支持一键复制；关闭保护直接显示，开启后输入同一密码。"
vnote "客户端须支持订阅内容解密；不同客户端和版本的支持情况可能不同。"

vg "⑨ Hysteria2 端口跳跃（抗QoS限速）"
vrow "hyjpt"    "全局跳跃端口，自动分配给激活的hy2核"
vrow "shyjpt"   "专属：Sing-box Hysteria2 跳跃端口"
vrow "xhyjpt"   "专属：Xray Hysteria2 跳跃端口"

vg "⑩ 通用 / 全局选项"
vrow "uuid"     "协议 UUID/密码（留空自动生成；SOCKS 与订阅使用独立凭据）"
vrow "name"     "所有节点名称前缀"
vrow "reym"     "自定义 Reality 伪装域名（留空＝按地区智能选）"
vrow "obfs_pass" "Hysteria2 混淆密码（留空＝自动生成）"
vrow "ipv"      "系统IP栈：4／6／\"4;6\"／\"6;4\"；未设置＝保持，显式空值＝恢复原状态"
vrow "ippz"     "list时只显示指定栈：4 或 6（双栈VPS用）"

vg "⑪ NaiveProxy（Caddy 内核·独立于 xray/sb，需真实域名）"
vrow "naive"     "y＝交互输入域名；域名＝直接启用（须已解析到本机）"
vrow "naiveuser" "basic_auth 用户名（留空＝自动生成）"
vrow "naivepass" "basic_auth 密码（留空＝自动生成）"
vrow "naivebuild" "内核获取：dl=下载预编译(仅amd64)／build=现场编译(arm64必走)"
vrow "naivesite" "reverse_proxy 伪装站域名（留空＝默认公共镜像）"

vg "⑫ Mieru（Mita 官方服务端·独立于 xray/sb）"
vrow "mieru"       "y＝启用交互配置（推荐，只需记这个变量）"
vrow "mierupt"     "可选预设：单端口（1025-65535，留空＝随机高位端口；与 mierurange 互斥）"
vrow "mierurange"  "可选预设：连续端口段（如 2012-2022，2-100 个端口，1025-65535；与 mierupt 互斥）"
vrow "mieruuser"   "可选预设：用户名（1-64 字节，留空＝自动生成）"
vrow "mierupass"   "可选预设：密码（1-64 字节，留空＝自动生成）"
vrow "mierutrans"  "可选预设：tcp（默认）或 udp"
vrow "mierumtu"    "可选预设：MTU（1280-1400，默认 1400，主要影响 UDP）"
vrow "mierumux"    "可选客户端多路复用：off/low(默认)/middle/high"
vrow "mieruhs"     "可选客户端握手模式：standard(默认)/no-wait(0-RTT)"
vrow "mieruunlock" "可选：y＝Traffic Pattern 启用 unlockAll（默认 n，解锁全部隐式混淆项）"
vrow "mieruhint"   "可选：y＝强制客户端携带 user hint，防探测降 CPU（默认 n）"
vrow "mieruidle"   "可选：服务端 TCP 空闲断开超时（如 15m/600s，最低 1m，需 Mita ≥3.39.0）"

vg "⑬ Xray 扩展参数（仅作用于本次启用的对应扩展）"
vrow "xpadding" "XHTTP 填充范围：1-4096 字节，默认 100-1000"
vrow "xmuxcon"  "XMUX 并发数：0-1024，默认 0；不能与 xmuxmax 同时为正"
vrow "xmuxmax"  "XMUX 连接数：0-128，默认 3"
vrow "fmpass"   "FM 共用密钥（可选；留空按协议生成独立密钥）"
vrow "fmascii"  "Sudoku 外观：prefer_entropy（默认）/prefer_ascii"
vrow "fmpadding" "Sudoku 额外填充率：0-100，默认 0-0；不是字节数"
vrow "fmheader" "header-custom 的配套十六进制前缀，1-128 字节；留空随机"
vrow "fmdomain" "header-dns 的外观域名；仅选择该掩码时必填"
vrow "fmnoise"  "UDP 噪声长度：1-1200 字节，默认 32-128"
vrow "fmreset"  "UDP 噪声重置：0-3600 秒，默认 30-60"
vrow "fmdelay"  "UDP 噪声延迟：0-1000 毫秒，默认 0"
vrow "fmfraglen" "TLS 客户端分片长度：1-16384，默认 100-200"
vrow "fmfragdelay" "TLS 分片延迟：0-1000 毫秒，默认 0"
vrow "fmfragsplit" "TLS 分片数量：1-64，默认 3-6"
vrow "xhycc"    "Xray Hysteria2 QUIC：auto/bbr/reno/brutal/force-brutal"
vrow "xhyup"    "客户端上行 Mbps：0-100000；force-brutal 需明确正值"
vrow "xhydown"  "客户端下行 Mbps：0-100000；force-brutal 需明确正值"
vnote "FM 多项必须使用匹配的 Xray 客户端实现；完整参数随 URL 导出。"

vg "⑭ Xray 按协议覆盖（未设置或空值＝沿用上方通用参数）"
vnote "GUI 为每个协议独立传参；范围与同名通用参数一致。"
vrow "vl_fmpass" "vlpt 专用 fmpass，仅作用于该协议"
vrow "vl_fmascii" "vlpt 专用 fmascii，仅作用于该协议"
vrow "vl_fmpadding" "vlpt 专用 fmpadding，仅作用于该协议"
vrow "vl_fmfraglen" "vlpt 专用 fmfraglen，仅作用于该协议"
vrow "vl_fmfragdelay" "vlpt 专用 fmfragdelay，仅作用于该协议"
vrow "vl_fmfragsplit" "vlpt 专用 fmfragsplit，仅作用于该协议"
vrow "xh_xpadding" "xhpt 专用 xpadding，仅作用于该协议"
vrow "xh_xmuxcon" "xhpt 专用 xmuxcon，仅作用于该协议"
vrow "xh_xmuxmax" "xhpt 专用 xmuxmax，仅作用于该协议"
vrow "xh_fmpass" "xhpt 专用 fmpass，仅作用于该协议"
vrow "xh_fmascii" "xhpt 专用 fmascii，仅作用于该协议"
vrow "xh_fmpadding" "xhpt 专用 fmpadding，仅作用于该协议"
vrow "xh_fmfraglen" "xhpt 专用 fmfraglen，仅作用于该协议"
vrow "xh_fmfragdelay" "xhpt 专用 fmfragdelay，仅作用于该协议"
vrow "xh_fmfragsplit" "xhpt 专用 fmfragsplit，仅作用于该协议"
vrow "vx_xpadding" "vxpt 专用 xpadding，仅作用于该协议"
vrow "vx_xmuxcon" "vxpt 专用 xmuxcon，仅作用于该协议"
vrow "vx_xmuxmax" "vxpt 专用 xmuxmax，仅作用于该协议"
vrow "vx_fmpass" "vxpt 专用 fmpass，仅作用于该协议"
vrow "vx_fmascii" "vxpt 专用 fmascii，仅作用于该协议"
vrow "vx_fmpadding" "vxpt 专用 fmpadding，仅作用于该协议"
vrow "vx_fmheader" "vxpt 专用 fmheader，仅作用于该协议"
vrow "vw_fmpass" "vwpt 专用 fmpass，仅作用于该协议"
vrow "vw_fmascii" "vwpt 专用 fmascii，仅作用于该协议"
vrow "vw_fmpadding" "vwpt 专用 fmpadding，仅作用于该协议"
vrow "vw_fmheader" "vwpt 专用 fmheader，仅作用于该协议"
vrow "vm_fmpass" "vmpt 专用 fmpass，仅作用于该协议"
vrow "vm_fmascii" "vmpt 专用 fmascii，仅作用于该协议"
vrow "vm_fmpadding" "vmpt 专用 fmpadding，仅作用于该协议"
vrow "vm_fmheader" "vmpt 专用 fmheader，仅作用于该协议"
vrow "hy_fmpass" "xhypt 专用 fmpass，仅作用于该协议"
vrow "hy_fmascii" "xhypt 专用 fmascii，仅作用于该协议"
vrow "hy_fmpadding" "xhypt 专用 fmpadding，仅作用于该协议"
vrow "hy_fmheader" "xhypt 专用 fmheader，仅作用于该协议"
vrow "hy_fmdomain" "xhypt 专用 fmdomain，仅作用于该协议"
vrow "hy_fmnoise" "xhypt 专用 fmnoise，仅作用于该协议"
vrow "hy_fmreset" "xhypt 专用 fmreset，仅作用于该协议"
vrow "hy_fmdelay" "xhypt 专用 fmdelay，仅作用于该协议"
vrow "xvd_xpadding" "xvcdnpt 专用 xpadding，仅作用于该协议"
vrow "xvd_xmuxcon" "xvcdnpt 专用 xmuxcon，仅作用于该协议"
vrow "xvd_xmuxmax" "xvcdnpt 专用 xmuxmax，仅作用于该协议"
vrow "xvd_fmfraglen" "xvcdnpt 专用 fmfraglen，仅作用于该协议"
vrow "xvd_fmfragdelay" "xvcdnpt 专用 fmfragdelay，仅作用于该协议"
vrow "xvd_fmfragsplit" "xvcdnpt 专用 fmfragsplit，仅作用于该协议"
vrow "xva_xpadding" "xvargopt 专用 xpadding，仅作用于该协议"
vrow "xva_xmuxcon" "xvargopt 专用 xmuxcon，仅作用于该协议"
vrow "xva_xmuxmax" "xvargopt 专用 xmuxmax，仅作用于该协议"
vrow "xva_fmfraglen" "xvargopt 专用 fmfraglen，仅作用于该协议"
vrow "xva_fmfragdelay" "xvargopt 专用 fmfragdelay，仅作用于该协议"
vrow "xva_fmfragsplit" "xvargopt 专用 fmfragsplit，仅作用于该协议"

vg "⑮ 完整 XHTTP Extra（空值继承默认；GUI 仅传入偏离默认的值）"
vrow "cfgver" "默认配置版本标记，与脚本/GUI 版本配套，避免历史命令静默套用新默认"
vnote "通用变量可加 xh_ / vx_ / xvd_ / xva_ 前缀，分别覆盖直连/CDN/Tunnel。"
local extra_key extra_name extra_type extra_default extra_side
while IFS='|' read -r extra_key extra_name extra_type extra_default extra_side; do
  vrow "$extra_key" "$extra_name；默认 ${extra_default:-空}；$extra_type；$extra_side"
done < <(xhttp_extra_schema)
vnote "xheaders64：最多 24 行请求头的 Base64；GUI 接受逐行文本，自动编码。"
vnote "SessionPlacement/Key 兼容输出 sessionIDPlacement/Key；新主分支 Table/Length 暂不生成。"
echo
hr
printf '  命令速查见 %sagsbx cmds%s ｜ 完整帮助 %sagsbx help%s\n' "$C_YELLOW" "$C_RESET" "$C_YELLOW" "$C_RESET"
hr
echo
}

# 命令速查表：与 vars 同款排版（vg 分组小标题 + vrow 对齐行），把所有子命令按用途分组列清。
# 与 showvars 配套：agsbx cmds 看命令、agsbx vars 看变量、agsbx help 同时输出两表。
showcmds(){
section "Airgosbx 命令速查表"
kv_row "用法：" "agsbx <命令> [参数]（已安装后任意目录可直接调用 agsbx）" 8 "$C_BOLD"

vg "① 脚本管理"
vrow "update"   "更新脚本自身到最新版（不动配置与内核）" 10
vrow "rep"      "事务重置非Caddy协议；保留Naive/Caddy，开启订阅时可复用或申请CA证书" 10
vrow "cert"     "维护已有证书：接回 Caddy 后台签发结果，或按原 ACME 账户正常续期；不强制重签" 10
vrow "del"      "卸载 agsbx（清进程/服务/定时任务/文件）" 10

vg "② 查看 / 信息"
vrow "list"     "只读展示节点与已发布订阅（list full 附带多来源 IP 诊断；ippz=4/6 只看单栈）" 10
vrow "status"   "内核资源 + 流量监控（别名 stats / top）" 10
vrow "check"    "只读环境检测：check [basic|local|full]（默认 local 本机只读；别名 env）" 10
vrow "vars"     "变量速查表" 10
vrow "cmds"     "命令速查表（本表）" 10
vrow "help"     "完整帮助（vars + cmds）" 10

vg "③ 内核启停（用法：agsbx <动作> [内核]）"
vnote "内核 = xray ｜ sb ｜ caddy ｜ mita ｜ all（省略即全部；已配置 Naive 时包含 Caddy，Mita 需单独指定）"
vrow "start"    "启动内核" 10
vrow "stop"     "停止内核（释放其占用的端口）" 10
vrow "restart"  "重启内核" 10
vrow "reload"   "重载配置（Caddy/Mita 原生重载；Xray/Sing-box 经检查重启，会短暂断连）" 10
vrow "res"      "重启 Xray/Sing-box/Argo，并在已配置 Naive 时重启 Caddy（不含 Mita）" 10
vnote "同步重启订阅服务，沿用已保存的密码保护开关及密码；随后用 agsbx list 查看链接。"
vnote "未完成的订阅发布会使用已保存文件、保护状态和证书继续校验；状态不完整会明确报错。"

vg "④ 内核版本"
vrow "upx"      "升级 Xray（upx [版本]，不带版本=最新）" 10
vrow "ups"      "升级 Sing-box（ups [版本]）" 10
vrow "upm"      "升级受管 Mita（upm [版本]，不带版本=最新）" 10
vrow "downx"    "降级 Xray（downx <版本>，如 downx v26.2.6）" 10
vrow "downs"    "降级 Sing-box（downs <版本>）" 10
echo
hr
echo
}

# 早退分发：vars/help 为纯文本速查，无需 root、无需联网安装，提前响应避免空跑整套启动流程
case "$1" in
  vars)               showvars; exit 0 ;;
  cmds)               showcmds; exit 0 ;;
  help|--help|-h)     showvars; showcmds; exit 0 ;;
esac

if ! is_root && [ "$1" != check ] && [ "$1" != env ]; then
  echo "安全保护：部署 airgosbx 脚本需要 root 系统权限以注册系统服务（systemd/openrc）或执行依赖项更新！请使用 sudo 或以 root 身份运行本脚本。"
  exit 1
fi

safe_base64() {
  tr -d '\r\n' | base64 | tr -d '\r\n'
}

# 仅检测已有工具能力，不安装依赖；能力结果可缓存，进程状态不缓存。
agsbx_find_printf=no
find --version >/dev/null 2>&1 && agsbx_find_printf=yes

# URI 组件编码：只保留 RFC 3986 unreserved 字符，其余按 UTF-8 字节转为大写 %HH。
uri_percent_encode() {
  local input="$1" output="" char hex i
  local LC_ALL=C
  for ((i=0; i<${#input}; i++)); do
    char=${input:i:1}
    case "$char" in
      [A-Za-z0-9._~-]) output+="$char" ;;
      *) printf -v hex '%02X' "'$char"; output+="%$hex" ;;
    esac
  done
  printf '%s' "$output"
}

# URI 组件解码：严格要求每个百分号后跟两个十六进制字符；加号保持字面含义，不按表单空格处理。
uri_percent_decode() {
  local input="$1" output="" char hex i=0
  local LC_ALL=C
  while [ "$i" -lt "${#input}" ]; do
    char=${input:i:1}
    if [ "$char" = '%' ]; then
      [ $((i + 2)) -lt "${#input}" ] || return 1
      hex=${input:i+1:2}
      case "$hex" in *[!0-9A-Fa-f]*) return 1 ;; esac
      case "$hex" in [01][0-9A-Fa-f]|7[Ff]) return 1 ;; esac
      printf -v char '%b' "\\x$hex"
      output+="$char"
      i=$((i + 3))
    else
      output+="$char"
      i=$((i + 1))
    fi
  done
  printf '%s' "$output"
}

# 兼容标准 Base64 与 Base64URL；仅补齐完全省略的 padding，拒绝畸形编码及控制字节。
base64_decode_compat() {
  local input="$1" remainder
  [ -n "$input" ] || return 1
  case "$input" in *[!A-Za-z0-9+/=_-]*) return 1 ;; esac
  if [[ "$input" == *[+/]* && "$input" == *[-_]* ]]; then return 1; fi
  input=${input//-/+}
  input=${input//_/\/}
  remainder=$((${#input} % 4))
  case "$input" in
    *=*) [ "$remainder" -eq 0 ] || return 1 ;;
    *)
      case "$remainder" in
        0) ;;
        2) input="${input}==" ;;
        3) input="${input}=" ;;
        *) return 1 ;;
      esac
      ;;
  esac
  [[ "$input" =~ ^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$ ]] || return 1
  # 最后一个有效字符的未使用位必须为零，避免不同字串解码成同一份凭据。
  case "$input" in
    *==) case "$input" in *[AQgw]==) ;; *) return 1 ;; esac ;;
    *=) case "$input" in *[AEIMQUYcgkosw048]=) ;; *) return 1 ;; esac ;;
  esac
  # 只把字节计数放进命令替换，防止 Bash 丢弃 NUL 或末尾换行后误接收凭据。
  if [ "$(printf '%s' "$input" | base64 -d 2>/dev/null | LC_ALL=C tr -d '\040-\176\200-\377' | wc -c)" -ne 0 ]; then
    return 1
  fi
  printf '%s' "$input" | base64 -d 2>/dev/null
}

# 所有 URL 解码字段进入 heredoc 前统一做 JSON 字符串转义。
json_escape() {
  local input="$1"
  input=${input//\\/\\\\}
  input=${input//\"/\\\"}
  input=${input//$'\n'/\\n}; input=${input//$'\r'/\\r}; input=${input//$'\t'/\\t}
  printf '%s' "$input"
}

# Xray 扩展按传输与接入路径校验；fragment 仅生成到 TLS/REALITY 客户端。
# 只使用固定变量名、枚举和结构化渲染，不接收 eval/source 或未校验的原始 JSON。
xray_range_valid() {
  local value="$1" minimum="$2" maximum="$3" first last
  [[ "$value" =~ ^[0-9]{1,10}(-[0-9]{1,10})?$ ]] || return 1
  first=${value%%-*}; last=${value##*-}
  first=$((10#$first)); last=$((10#$last))
  [ "$first" -ge "$minimum" ] && [ "$last" -le "$maximum" ] && [ "$first" -le "$last" ]
}

xray_mask_selected() {
  case ",$1," in *",$2,"*) return 0 ;; *) return 1 ;; esac
}

xray_normalize_masks() {
  local value="${1:-none}" transport="$2" token normalized='' format_count=0
  local -a tokens
  [ "$value" != none ] || { printf 'none'; return 0; }
  case "$value" in ''|,*|*,|*,,*|*[!a-z0-9,-]*) return 1 ;; esac
  IFS=',' read -r -a tokens <<< "$value"
  for token in "${tokens[@]}"; do
    case "$transport:$token" in
      tcp:sudoku|tcp:header-custom|tcp:fragment) ;;
      udp:noise|udp:salamander|udp:sudoku|udp:header-custom|udp:header-dns|udp:header-dtls|udp:header-srtp|udp:header-utp|udp:header-wechat|udp:header-wireguard|udp:mkcp-original|udp:mkcp-aes128gcm) ;;
      *) return 1 ;;
    esac
    xray_mask_selected "$normalized" "$token" && continue
    if [ "$transport" = udp ] && [ "$token" != noise ]; then format_count=$((format_count + 1)); fi
    normalized="${normalized:+$normalized,}$token"
  done
  # UDP 只开放一个格式转换掩码，可叠加 noise；专用 XDNS/XICMP 不混入通用 QUIC 链路。
  [ "$format_count" -le 1 ] || return 1
  # 固定序列，不依赖勾选顺序。两端必须使用兼容的核心；不能跨版本假定包裹顺序不变。
  value=''
  for token in noise header-custom header-dns header-dtls header-srtp header-utp header-wechat header-wireguard mkcp-original mkcp-aes128gcm salamander sudoku fragment; do
    xray_mask_selected "$normalized" "$token" && value="${value:+$value,}$token"
  done
  printf '%s' "$value"
}

# 协议覆盖参数白名单，与 HTML 的 XRAY_PROFILES 同步。未设置时沿用通用参数。
# 仅固定名称可间接取值；不读取任意前缀、不解析命令，也不执行用户输入。

# 覆盖顺序：协议专用值、通用值、脚本默认。变量名仅来自固定 schema。
xhttp_extra_value() {
  local profile="$1" key="$2" fallback="$3" scoped="${1}_${2}" resolved_extra_value
  [ "$profile:$key" != xva:xnosse ] || fallback=true
  if [ -n "${!scoped}" ]; then resolved_extra_value=${!scoped}
  elif [ -n "${!key}" ]; then resolved_extra_value=${!key}
  else resolved_extra_value=$fallback; fi
  # 热循环直接赋给调用者的局部变量，避免为每个字段创建命令替换子进程。
  if [ "$#" = 4 ]; then printf -v "$4" '%s' "$resolved_extra_value"
  else printf '%s' "$resolved_extra_value"; fi
}

# 请求头以 Base64 传入，逐行验证后转义为 JSON，不接收原始 JSON。
xhttp_headers_json() {
  local encoded="$1" decoded canonical line name value lower seen='|' output='' count=0
  [ -n "$encoded" ] || { printf '{}'; return 0; }
  [ "${#encoded}" -le 8192 ] && [[ "$encoded" =~ ^[A-Za-z0-9+/]*={0,2}$ ]] || return 1
  decoded=$(printf '%s' "$encoded" | base64 -d 2>/dev/null) || return 1
  canonical=$(printf '%s' "$decoded" | base64 | tr -d '\r\n') || return 1
  [ "$canonical" = "$encoded" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    [[ "$line" == *:* ]] || return 1
    name=${line%%:*}; value=${line#*:}
    [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] && [ "${#name}" -le 128 ] || return 1
    while [[ "$value" == ' '* ]]; do value=${value# }; done
    [ "${#value}" -le 2048 ] && ! printf '%s' "$value" | LC_ALL=C grep -q '[[:cntrl:]]' || return 1
    lower=$(printf '%s' "$name" | tr 'A-Z' 'a-z')
    case "$lower" in host|content-length|transfer-encoding|connection) return 1 ;; esac
    case "$seen" in *"|$lower|"*) return 1 ;; esac
    seen="$seen$lower|"; count=$((count + 1)); [ "$count" -le 24 ] || return 1
    output="${output:+$output,}\"$(json_escape "$name")\":\"$(json_escape "$value")\""
  done <<< "$decoded"
  printf '{%s}' "$output"
}

xhttp_validate_extra() {
  local profile="$1" mode="$2" key field kind fallback side value minimum maximum choice
  local LC_ALL=C
  local download method placement security mask_key masks enum_matched enum_item
  local -a enum_choices=()
  download=$(xhttp_extra_value "$profile" xdownload false)
  while IFS='|' read -r key field kind fallback side; do
    xhttp_extra_value "$profile" "$key" "$fallback" value
    [ "${#value}" -le 8192 ] && [[ ! "$value" =~ [[:cntrl:]] ]] \
      || { echo "错误：${profile}_${key} 太长或含有控制字符。"; return 1; }
    case "$kind" in
      range:*|int:*)
        IFS=: read -r choice minimum maximum <<< "$kind"
        [ "$choice" != int ] || [[ "$value" =~ ^[0-9]{1,10}$ ]] || { echo "错误：${profile}_${key} 应为整数。"; return 1; }
        xray_range_valid "$value" "$minimum" "$maximum" || { echo "错误：${profile}_${key} 的范围无效。"; return 1; } ;;
      keepalive) [ "$value" = -1 ] || xray_range_valid "$value" 0 86400 && [[ "$value" != *-* || "$value" = -1 ]] || { echo "错误：HTTP 保活间隔仅支持 -1 或 0-86400 的整数。"; return 1; } ;;
      enum:*)
        enum_matched=no
        if [ -n "$value" ] && [[ "$value" != *,* ]]; then
          IFS=',' read -r -a enum_choices <<< "${kind#enum:}"
          for enum_item in "${enum_choices[@]}"; do
            if [ "$value" = "$enum_item" ]; then
              enum_matched=yes
              break
            fi
          done
        fi
        [ "$enum_matched" = yes ] || { echo "错误：${profile}_${key} 不在允许的枚举中。"; return 1; }
        ;;
      headers) xhttp_headers_json "$value" >/dev/null || { echo "错误：${profile}_${key} 不是有效的 Base64 请求头列表。"; return 1; } ;;
      token|opt-token)
        { [ "$kind" = opt-token ] && [ -z "$value" ]; } || [[ "$value" =~ ^[A-Za-z0-9_.-]{1,128}$ ]] \
          || { echo "错误：${profile}_${key} 只允许 1-128 位字母、数字、点、短横线和下划线。"; return 1; } ;;
      address|hostname|host)
        [ -z "$value" ] || { [ "${#value}" -le 1024 ] && [[ "$value" =~ ^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._:-]+)$ ]]; } \
          || { echo "错误：${profile}_${key} 需填写地址，不含 URL 协议头或路径。"; return 1; } ;;
      path) [ -z "$value" ] || { [ "${#value}" -le 1024 ] && [[ "$value" == /* ]]; } || { echo "错误：下载路径应以 / 开头。"; return 1; } ;;
      pubkey) [ -z "$value" ] || [[ "$value" =~ ^[A-Za-z0-9_-]{43}$ ]] || { echo "错误：下载 REALITY 公钥格式无效。"; return 1; } ;;
      hex) [[ "$value" =~ ^([0-9A-Fa-f]{2}){0,8}$ ]] || { echo "错误：下载 Short ID 必须为不超过 16 位的偶数位十六进制。"; return 1; } ;;
      *) return 1 ;;
    esac
  done < <(xhttp_extra_schema)
  method=$(xhttp_extra_value "$profile" xupmethod POST)
  placement=$(xhttp_extra_value "$profile" xdataplacement body)
  if { [ "$method" = GET ] || [ "$placement" = header ] || [ "$placement" = cookie ]; } && [ "$mode" != packet-up ]; then
    echo "错误：$profile 的 GET/header/cookie 上传必须显式选择 packet-up。"; return 1
  fi
  if [ "$method" = GET ] && [ "$placement" != header ] && [ "$placement" != cookie ]; then
    echo "错误：GET 上传需要将数据放入 header 或 cookie。"; return 1
  fi
  if [ "$profile" = xva ] && [ "$(xhttp_extra_value "$profile" xnosse true)" != true ]; then
    echo "错误：Tunnel 的 noSSEHeader 必须保持 true。"; return 1
  fi
  if [ "$download" = true ]; then
    [ "$mode" != stream-one ] || { echo "错误：stream-one 不能使用独立 downloadSettings。"; return 1; }
    [ -n "$(xhttp_extra_value "$profile" xdownaddr '')" ] || { echo "错误：独立下载需要目标地址。"; return 1; }
    security=$(xhttp_extra_value "$profile" xdownsecurity tls)
    if [ "$security" = reality ]; then
      [ -n "$(xhttp_extra_value "$profile" xdownpbk '')" ] && [ -n "$(xhttp_extra_value "$profile" xdownsni '')" ] \
        || { echo "错误：REALITY 下载需要 SNI 与公钥。"; return 1; }
    fi
    if [ "$method" = GET ] || [ "$placement" = header ] || [ "$placement" = cookie ]; then
      [ "$(xhttp_extra_value "$profile" xdownmode auto)" = packet-up ] \
        || { echo "错误：下载侧继承了 GET/header/cookie 设置，其模式也应设为 packet-up。"; return 1; }
    fi
    if [ "$(xhttp_extra_value "$profile" xdownfm none)" = inherit ]; then
      case "$profile" in xh) mask_key=xhfm ;; vx) mask_key=vxfm ;; xvd) mask_key=xvcdnfm ;; xva) mask_key=xvargofm ;; esac
      masks=${!mask_key}
      if [ "$security" = none ] && xray_mask_selected "$masks" fragment; then echo "错误：无 TLS 的下载侧不能继承 tlshello 分片。"; return 1; fi
      if [ "$security" = reality ] && xray_mask_selected "$masks" header-custom; then echo "错误：REALITY 下载侧不开放 header-custom。"; return 1; fi
    fi
  fi
}

xray_profile_keys() {
  case "$1" in xh|vx|xvd|xva) printf '%s ' 'xpadobfs xpadkey xpadheader xpadplacement xpadmethod xheaders64 xnogrpc xnosse xupmethod xsessionplacement xsessionkey xseqplacement xseqkey xdataplacement xdatakey xchunksize xpostbytes xpostinterval xbufferposts xstreamsecs xheaderbytes xmuxreuse xmuxrequests xmuxsecs xmuxkeepalive xdownload xdownaddr xdownport xdownsecurity xdownsni xdownhost xdownpath xdownmode xdownfp xdownpbk xdownsid xdowninsecure xdownfm' ;; esac
  case "$1" in
    vl) printf '%s' 'fmpass fmascii fmpadding fmfraglen fmfragdelay fmfragsplit' ;;
    xh) printf '%s' 'xpadding xmuxcon xmuxmax fmpass fmascii fmpadding fmfraglen fmfragdelay fmfragsplit' ;;
    vx) printf '%s' 'xpadding xmuxcon xmuxmax fmpass fmascii fmpadding fmheader' ;;
    vw|vm) printf '%s' 'fmpass fmascii fmpadding fmheader' ;;
    hy) printf '%s' 'fmpass fmascii fmpadding fmheader fmdomain fmnoise fmreset fmdelay' ;;
    xvd|xva) printf '%s' 'xpadding xmuxcon xmuxmax fmfraglen fmfragdelay fmfragsplit' ;;
    *) return 1 ;;
  esac
}

xray_apply_profile_tuning() {
  local profile="$1" keys key scoped
  keys=$(xray_profile_keys "$profile") || return 1
  for key in $keys; do
    case "$key" in xpadding|xmuxcon|xmuxmax|fm*) ;; *) continue ;; esac
    scoped="${profile}_${key}"
    [ -n "${!scoped}" ] || continue
    printf -v "$key" '%s' "${!scoped}"
  done
}

xray_validate_tuning() {
  local context="$1"
  xray_range_valid "$xpadding" 1 4096 && xray_range_valid "$xmuxcon" 0 1024 && xray_range_valid "$xmuxmax" 0 128 \
    && xray_range_valid "$fmpadding" 0 100 && xray_range_valid "$fmnoise" 1 1200 \
    && xray_range_valid "$fmreset" 0 3600 && xray_range_valid "$fmdelay" 0 1000 \
    && xray_range_valid "$fmfraglen" 1 16384 && xray_range_valid "$fmfragdelay" 0 1000 && xray_range_valid "$fmfragsplit" 1 64 \
    || { echo "错误：$context 的 XHTTP/FM 范围参数无效，请查看 agsbx vars。"; return 1; }
  [ "$((10#${xmuxcon##*-}))" = 0 ] || [ "$((10#${xmuxmax##*-}))" = 0 ] || { echo "错误：$context 的 xmuxcon 与 xmuxmax 不能同时为正值。"; return 1; }
  case "$fmascii" in prefer_entropy|prefer_ascii) ;; *) echo "错误：$context 的 fmascii 仅支持 prefer_entropy/prefer_ascii。"; return 1 ;; esac
  if [ -n "$fmheader" ] && ! [[ "$fmheader" =~ ^([0-9A-Fa-f]{2}){1,128}$ ]]; then echo "错误：$context 的 fmheader 应为 1 至 128 字节的十六进制字符串。"; return 1; fi
  if ! valid_plain_text "$fmpass" 256; then echo "错误：$context 的 fmpass 过长或包含控制字符。"; return 1; fi
  if [ "$context" = hy ] && xray_mask_selected "$xhyfm" header-dns \
    && ! [[ "$fmdomain" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,63}$ ]]; then
    echo "错误：header-dns 需要有效的 hy_fmdomain 或通用 fmdomain。"; return 1
  fi
}

xray_validate_profile_tuning() {
  # Bash 动态作用域：覆盖只写入本函数的局部变量，不污染其他协议。
  local xpadding="$xpadding" xmuxcon="$xmuxcon" xmuxmax="$xmuxmax"
  local fmpass="$fmpass" fmascii="$fmascii" fmpadding="$fmpadding" fmheader="$fmheader" fmdomain="$fmdomain"
  local fmnoise="$fmnoise" fmreset="$fmreset" fmdelay="$fmdelay"
  local fmfraglen="$fmfraglen" fmfragdelay="$fmfragdelay" fmfragsplit="$fmfragsplit"
  xray_apply_profile_tuning "$1" && xray_validate_tuning "$1"
}

validate_xray_options() {
  local option flag transport normalized spec mode allowed has_xray=no has_singbox=no
  if [ -n "$cfgver" ] && [ "$cfgver" != "$XHTTP_DEFAULTS_VERSION" ] && [ "$cfgver" != V26.09.07 ]; then
    echo "错误：命令的默认配置版本为 $cfgver，当前预设为 $XHTTP_DEFAULTS_VERSION；请使用配套版本。"; return 1
  fi
  for spec in xhextra:xhp vxextra:vxp xvcdnextra:xvcdn xvargoextra:xvargo; do
    option=${spec%:*}; flag=${spec#*:}
    case "${!option:-n}" in
      y|yes|1) printf -v "$option" '%s' yes ;;
      n|no|0) printf -v "$option" '%s' no ;;
      *) echo "错误：$option 仅支持 y/yes/1 或 n/no/0。"; return 1 ;;
    esac
    if [ "${!option}" = yes ] && [ "${!flag}" != yes ]; then echo "错误：$option 必须同时启用对应的协议端口变量。"; return 1; fi
  done
  for spec in xhfm:xhp:tcp vlfm:vlp:tcp vxfm:vxp:tcp vwfm:vwp:tcp vmfm:vmp:tcp xhyfm:xhyp:udp xvcdnfm:xvcdn:tcp xvargofm:xvargo:tcp; do
    IFS=: read -r option flag transport <<< "$spec"
    normalized=$(xray_normalize_masks "${!option:-none}" "$transport") || {
      echo "错误：$option 的掩码类型或组合不受支持。TCP 支持 header-custom/sudoku/fragment；UDP 允许一个格式掩码加 noise。"
      return 1
    }
    printf -v "$option" '%s' "$normalized"
    if [ "$normalized" != none ] && [ "${!flag}" != yes ]; then echo "错误：$option 必须同时启用对应协议。"; return 1; fi
  done
  for option in xvcdnfm xvargofm; do
    case "${!option}" in none|fragment) ;; *) echo "错误：$option 只允许客户端 TLS 分片，Cloudflare 不解码私有 FM。"; return 1 ;; esac
  done
  for option in vxfm vwfm vmfm; do
    if xray_mask_selected "${!option}" fragment; then echo "错误：$option 的直连入口没有外层 TLS，不能使用 tlshello 分片。"; return 1; fi
  done
  for option in xhfm vlfm; do
    if xray_mask_selected "${!option}" header-custom; then echo "错误：REALITY 入站的 header-custom 连接接口兼容性未确认，当前仅开放 sudoku 与客户端 fragment。"; return 1; fi
  done
  if [ -n "$cdnym" ] && { [ "$vxfm" != none ] || [ "$vwfm" != none ] || [ "$vmfm" != none ]; }; then
    echo "错误：cdnym 会为 vxpt/vwpt/vmpt 生成 CDN 节点，这些共享入站不能同时启用私有 TCP FM。"; return 1
  fi
  case "$argo" in
    '') [ "$xvargo" != yes ] || argo=xvargopt ;;
    vmpt) [ "$vmp" = yes ] && [ "$vmfm" = none ] || { echo "错误：argo=vmpt 需要 vmpt，且不能启用 vmfm。"; return 1; } ;;
    vwpt) [ "$vwp" = yes ] && [ "$vwfm" = none ] || { echo "错误：argo=vwpt 需要 vwpt，且不能启用 vwfm。"; return 1; } ;;
    xvargopt) [ "$xvargo" = yes ] || { echo "错误：argo=xvargopt 需要设置 xvargopt。"; return 1; } ;;
    *) echo "错误：argo 仅支持 vmpt、vwpt、xvargopt。"; return 1 ;;
  esac
  [ "$xvargo" != yes ] || [ "$argo" = xvargopt ] || { echo "错误：xvargopt 必须作为本次唯一的 Argo 绑定协议。"; return 1; }
  if [ -n "$argo" ]; then
    if { [ -n "$agn" ] && [ -z "$agk" ]; } || { [ -z "$agn" ] && [ -n "$agk" ]; }; then echo "错误：固定隧道需要同时填写 agn 与 agk。"; return 1; fi
    if [ -n "$agn" ] && ! [[ "$agn" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,63}$ ]]; then echo "错误：agn 必须是有效的固定隧道域名。"; return 1; fi
  fi
  for option in vlpt xhpt vxpt vwpt vmpt xhypt xvcdnpt xvargopt; do
    [ -n "${!option}" ] || continue
    [[ "${!option}" =~ ^[0-9]{1,6}$ ]] && xray_range_valid "${!option}" 1 65535 || { echo "错误：$option 必须是 1 至 65535 的端口或空值。"; return 1; }
    printf -v "$option" '%s' "$((10#${!option}))"
  done
  for option in xhyjpt shyjpt hyjpt; do
    normalized=${!option}; [ -n "$normalized" ] || continue
    normalized=${normalized//:/-}
    xray_range_valid "$normalized" 1 65535 || { echo "错误：$option 必须是有效端口或连续范围。"; return 1; }
    printf -v "$option" '%s' "$normalized"
  done
  if [ -n "$shyjpt" ] && [ "$hyp" != yes ]; then
    echo "错误：shyjpt 必须同时启用 shypt（Sing-box Hysteria2）。"; return 1
  fi
  if [ -n "$xhyjpt" ] && [ "$xhyp" != yes ]; then
    echo "错误：xhyjpt 必须同时启用 xhypt（Xray Hysteria2）。"; return 1
  fi
  if [ -n "$hyjpt" ] && [ "$hyp" != yes ] && [ "$xhyp" != yes ]; then
    echo "错误：hyjpt 必须同时启用 shypt 或 xhypt。"; return 1
  fi
  for flag in xhp vlp vxp vwp xhyp xdns xicp xdrp xvcdn xvargo; do [ "${!flag}" != yes ] || has_xray=yes; done
  for flag in hyp tup anp arp ssp; do [ "${!flag}" != yes ] || has_singbox=yes; done
  if [ "$vmfm" != none ] && [ "$has_xray" = no ] && [ "$has_singbox" = yes ]; then
    echo "错误：本次 vmpt 归属 Sing-box，不能使用 Xray 的 vmfm。"; return 1
  fi
  for spec in xhmode:xhp vxmode:vxp xvcdnmode:xvcdn; do
    option=${spec%:*}; flag=${spec#*:}; mode=auto
    # 已标记的旧命令保留原默认；新 GUI/命令使用 auto，显式模式始终优先。
    if [ "$flag" = xhp ] && [ "$xhextra" = yes ] && [ "$cfgver" = V26.09.07 ]; then mode=stream-one; fi
    if [ "$flag" = vxp ] && [ "$vxextra" = yes ]; then mode=packet-up; fi
    mode=${!option:-$mode}
    case "$mode" in auto|packet-up|stream-up|stream-one) ;; *) echo "错误：$option 模式无效。"; return 1 ;; esac
    if [ "$flag" = xvcdn ] || { [ "$flag" = vxp ] && [ -n "$cdnym" ]; }; then
      [ "$mode" != auto ] || mode=packet-up
      [ "$mode" != stream-one ] || { echo "错误：CDN 不开放 stream-one，请用 packet-up，或确认支持流式上传后用 stream-up。"; return 1; }
    fi
    printf -v "$option" '%s' "$mode"
  done
  # 在依赖安装前完成纯文本域名/端口检查，避免输入错误时仍改动系统。
  if [ "$xvcdn" = yes ]; then
    [[ "$cdnym" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,63}$ ]] && [[ "$cdnym" != *..* ]] || { echo "错误：xvcdnpt 必须提供有效的 cdnym 域名。"; return 1; }
    xvcdnpt=${xvcdnpt:-2087}
    case "$xvcdnpt" in 443|2053|2083|2087|2096|8443) ;; *) echo "错误：xvcdnpt 需使用 Cloudflare HTTPS 代理端口：443/2053/2083/2087/2096/8443。"; return 1 ;; esac
  fi
  xpadding=${xpadding:-100-1000}; xmuxcon=${xmuxcon:-0}; xmuxmax=${xmuxmax:-3}
  fmascii=${fmascii:-prefer_entropy}; fmpadding=${fmpadding:-0-0}
  fmnoise=${fmnoise:-32-128}; fmreset=${fmreset:-30-60}; fmdelay=${fmdelay:-0}
  fmfraglen=${fmfraglen:-100-200}; fmfragdelay=${fmfragdelay:-0}; fmfragsplit=${fmfragsplit:-3-6}
  xhycc=${xhycc:-auto}; xhyup=${xhyup:-0}; xhydown=${xhydown:-0}
  case "$xhycc" in auto|bbr|reno|brutal|force-brutal) ;; *) echo "错误：xhycc 拥塞控制无效。"; return 1 ;; esac
  [[ "$xhyup" =~ ^[0-9]{1,6}$ ]] && [[ "$xhydown" =~ ^[0-9]{1,6}$ ]] && xray_range_valid "$xhyup" 0 100000 && xray_range_valid "$xhydown" 0 100000 || { echo "错误：xhyup/xhydown 必须是 0-100000 的整数 Mbps。"; return 1; }
  xhyup=$((10#$xhyup)); xhydown=$((10#$xhydown))
  if [ "$xhycc" = force-brutal ] && { [ "$xhyup" = 0 ] || [ "$xhydown" = 0 ]; }; then echo "错误：force-brutal 需要明确设置正值 xhyup/xhydown。"; return 1; fi
  if [ "$xhyp" != yes ] && { [ "$xhycc" != auto ] || [ "$xhyup" != 0 ] || [ "$xhydown" != 0 ]; }; then echo "错误：Xray QUIC 参数必须同时启用 xhypt。"; return 1; fi
  xray_validate_tuning '通用参数' || return 1
  for spec in vl xh vx vw vm hy xvd xva; do xray_validate_profile_tuning "$spec" || return 1; done
  [ "$xhextra" != yes ] || xhttp_validate_extra xh "$xhmode" || return 1
  [ "$vxextra" != yes ] || xhttp_validate_extra vx "$vxmode" || return 1
  [ "$xvcdnextra" != yes ] || xhttp_validate_extra xvd "$xvcdnmode" || return 1
  [ "$xvargoextra" != yes ] || xhttp_validate_extra xva packet-up || return 1
}

# 显式的内置参数组，不声称是所有网络的最佳值。未启用 extra 时完全省略该对象。
# XMUX 为客户端连接复用策略，必须放在 extra.xmux，不写入服务端接收参数。
# 默认会话/序号位于路径；会话字段兼容输出新旧名称，仅在启用时生成 downloadSettings。
render_xhttp_extra() {
  local side="$1" profile="$2" inherited_fm="$3" key field kind fallback target value rendered body='' mux='' result
  local address port security sni host path mode fingerprint public_key short_id tls_fields='' down_fm=''
  while IFS='|' read -r key field kind fallback target; do
    case "$target" in control|download) continue ;; esac
    [ "$target" = both ] || [ "$target" = "$side" ] || continue
    xhttp_extra_value "$profile" "$key" "$fallback" value
    case "$kind" in
      headers) rendered=$(xhttp_headers_json "$value") || return 1 ;;
      enum:true,false)
        case "$value" in true|false) rendered="$value" ;; *) return 1 ;; esac ;;
      int:*|keepalive) if [ "$value" = -1 ]; then rendered=-1; else rendered=$((10#$value)); fi ;;
      *) rendered="\"$(json_escape "$value")\"" ;;
    esac
    case "$field" in
      xmux.*) mux="${mux:+$mux,}\"${field#xmux.}\":$rendered" ;;
      *)
        body="${body:+$body,}\"$field\":$rendered"
        case "$field" in
          sessionPlacement) body="$body,\"sessionIDPlacement\":$rendered" ;;
          sessionKey) body="$body,\"sessionIDKey\":$rendered" ;;
        esac ;;
    esac
  done < <(xhttp_extra_schema)
  [ -z "$mux" ] || body="$body,\"xmux\":{$mux}"
  result="{$body}"
  if [ "$side" = client ] && [ "$(xhttp_extra_value "$profile" xdownload false)" = true ]; then
    address=$(xhttp_extra_value "$profile" xdownaddr '')
    port=$(xhttp_extra_value "$profile" xdownport 443); port=$((10#$port))
    security=$(xhttp_extra_value "$profile" xdownsecurity tls)
    sni=$(xhttp_extra_value "$profile" xdownsni ''); [ -n "$sni" ] || sni="$address"
    host=$(xhttp_extra_value "$profile" xdownhost '')
    path=$(xhttp_extra_value "$profile" xdownpath '')
    if [ -z "$path" ]; then
      path=$(transport_path "$profile") || return 1
    fi
    mode=$(xhttp_extra_value "$profile" xdownmode auto)
    fingerprint=$(xhttp_extra_value "$profile" xdownfp chrome)
    case "$security" in
      tls) tls_fields=",\"tlsSettings\":{\"serverName\":\"$(json_escape "$sni")\",\"fingerprint\":\"$fingerprint\",\"alpn\":[\"h2\"],\"allowInsecure\":$(xhttp_extra_value "$profile" xdowninsecure false)}" ;;
      reality)
        public_key=$(xhttp_extra_value "$profile" xdownpbk '')
        short_id=$(xhttp_extra_value "$profile" xdownsid '')
        tls_fields=",\"realitySettings\":{\"serverName\":\"$(json_escape "$sni")\",\"fingerprint\":\"$fingerprint\",\"password\":\"$public_key\",\"shortId\":\"$short_id\"}" ;;
    esac
    if [ "$(xhttp_extra_value "$profile" xdownfm none)" = inherit ] && [ -n "$inherited_fm" ]; then down_fm=",\"finalmask\":$inherited_fm"; fi
    body="$body,\"downloadSettings\":{\"address\":\"$(json_escape "$address")\",\"port\":$port,\"network\":\"xhttp\",\"security\":\"$security\"$tls_fields$down_fm,\"xhttpSettings\":{\"host\":\"$(json_escape "$host")\",\"path\":\"$(json_escape "$path")\",\"mode\":\"$mode\",\"extra\":$result}}"
  fi
  printf '{%s}' "$body"
}

# 按接入路径生成配套参数。客户端分片不进入服务端，其余所选掩码两端配套。
# paddingMin/Max 是额外填充率，不是字节数；FM 默认不复用 VLESS UUID。
prepare_xray_profile() {
  local protocol="$1" mode=none password extra_client='' fm_json='' server_json='' target tmp extra=no transport=tcp token settings masks='' server_masks='' header pad_min pad_max
  local xpadding="$xpadding" xmuxcon="$xmuxcon" xmuxmax="$xmuxmax"
  local fmpass="$fmpass" fmascii="$fmascii" fmpadding="$fmpadding" fmheader="$fmheader" fmdomain="$fmdomain"
  local fmnoise="$fmnoise" fmreset="$fmreset" fmdelay="$fmdelay"
  local fmfraglen="$fmfraglen" fmfragdelay="$fmfragdelay" fmfragsplit="$fmfragsplit"
  xray_apply_profile_tuning "$protocol" || return 1
  direct_server_extra=''
  direct_server_fm=''
  direct_client_mode=auto
  direct_server_mode=auto
  direct_no_sse=false
  case "$protocol" in
    xh) mode="$xhfm"; extra="$xhextra"; direct_client_mode="$xhmode" ;;
    vl) mode="$vlfm" ;;
    vx) mode="$vxfm"; extra="$vxextra"; direct_client_mode="$vxmode" ;;
    vw) mode="$vwfm" ;;
    vm) mode="$vmfm" ;;
    hy) mode="$xhyfm"; transport=udp ;;
    xvd) mode="$xvcdnfm"; extra="$xvcdnextra"; direct_client_mode="$xvcdnmode" ;;
    xva) mode="$xvargofm"; extra="$xvargoextra"; direct_client_mode=packet-up; direct_no_sse=true ;;
    *) return 1 ;;
  esac
  if [ "$extra" = yes ]; then
    # 客户端选择不应限制服务端接受能力；服务端保持 auto。
    direct_server_extra=$(render_xhttp_extra server "$protocol" '') || return 1
    direct_server_extra=", \"extra\": $direct_server_extra"
  elif [ "$direct_no_sse" = true ]; then
    # Tunnel 的基础兼容行为，不是用户启用的可选 extra 参数组。
    direct_server_extra=', "noSSEHeader": true'
  fi
  if [ "$mode" != none ]; then
    password=''; header=''
    if xray_mask_selected "$mode" sudoku || xray_mask_selected "$mode" salamander || xray_mask_selected "$mode" mkcp-aes128gcm; then
      password=${fmpass:-$(openssl rand -hex 32)}; [ -n "$password" ] || return 1
      password=$(json_escape "$password")
    fi
    if xray_mask_selected "$mode" header-custom; then
      header=${fmheader:-$(openssl rand -hex 16)}; [ -n "$header" ] || return 1
    fi
    pad_min=${fmpadding%%-*}; pad_max=${fmpadding##*-}
    pad_min=$((10#$pad_min)); pad_max=$((10#$pad_max))
    local -a selected_masks
    IFS=',' read -r -a selected_masks <<< "$mode"
    for token in "${selected_masks[@]}"; do
      case "$token" in
        fragment) settings="{\"packets\":\"tlshello\",\"length\":\"$fmfraglen\",\"delay\":\"$fmfragdelay\",\"maxSplit\":\"$fmfragsplit\"}" ;;
        sudoku) settings="{\"password\":\"$password\",\"ascii\":\"$fmascii\",\"paddingMin\":$pad_min,\"paddingMax\":$pad_max}" ;;
        salamander|mkcp-aes128gcm) settings="{\"password\":\"$password\"}" ;;
        noise) settings="{\"reset\":\"$fmreset\",\"noise\":[{\"rand\":\"$fmnoise\",\"randRange\":\"0-255\",\"delay\":\"$fmdelay\"}]}" ;;
        header-custom)
          if [ "$transport" = tcp ]; then settings="{\"clients\":[[{\"type\":\"hex\",\"packet\":\"$header\"}]],\"servers\":[[{\"type\":\"hex\",\"packet\":\"$header\"}]]}"
          else settings="{\"client\":[{\"type\":\"hex\",\"packet\":\"$header\"}],\"server\":[{\"type\":\"hex\",\"packet\":\"$header\"}]}"; fi ;;
        header-dns) settings="{\"domain\":\"$fmdomain\"}" ;;
        *) settings='{}' ;;
      esac
      masks="${masks:+$masks,}{\"type\":\"$token\",\"settings\":$settings}"
      [ "$token" = fragment ] || server_masks="${server_masks:+$server_masks,}{\"type\":\"$token\",\"settings\":$settings}"
    done
    fm_json="\"$transport\":[$masks]"
    [ -z "$server_masks" ] || server_json="\"$transport\":[$server_masks]"
  fi
  if [ "$protocol" = hy ] && { [ -n "$xhyjpt" ] || [ "$xhycc" != auto ] || [ "$xhyup" != 0 ] || [ "$xhydown" != 0 ]; }; then
    local hopping=${xhyjpt//:/-} congestion=${xhycc/auto/brutal} hop_json=''
    [ -z "$hopping" ] || hop_json=",\"udpHop\":{\"ports\":\"$hopping\",\"interval\":15}"
    fm_json="${fm_json:+$fm_json,}\"quicParams\":{\"congestion\":\"$congestion\",\"brutalUp\":\"${xhyup}mbps\",\"brutalDown\":\"${xhydown}mbps\"$hop_json}"
    server_json="${server_json:+$server_json,}\"quicParams\":{\"congestion\":\"$congestion\",\"brutalUp\":\"${xhydown}mbps\",\"brutalDown\":\"${xhyup}mbps\"$hop_json}"
  fi
  [ -z "$fm_json" ] || fm_json="{$fm_json}"
  [ -z "$server_json" ] || direct_server_fm=", \"finalmask\": {$server_json}"
  if [ "$extra" = yes ]; then extra_client=$(render_xhttp_extra client "$protocol" "$fm_json") || return 1; fi
  local extra_encoded fm_encoded
  extra_encoded=$(uri_percent_encode "$extra_client")
  fm_encoded=$(uri_percent_encode "$fm_json")
  [ "${#extra_encoded}" -le 65536 ] && [ "${#fm_encoded}" -le 65536 ] || { echo "错误：配套 URL 参数过长。"; return 1; }
  # 精确保存已生成的 URL 参数，而不是只保存开关；以后修改内置参数也不改变旧部署的 list。
  # 版本 2：版本、客户端模式、extra、fm。旧直连版本 1 仍可读取，禁止 source/eval。
  target="$HOME/agsbx/xray_${protocol}_profile"
  [ -d "$HOME/agsbx" ] && [ ! -L "$HOME/agsbx" ] && [ ! -L "$target" ] || return 1
  if [ -e "$target" ] && [ ! -f "$target" ]; then
    echo "错误：直连配置状态不是普通文件：$target"; return 1
  fi
  tmp=$(mktemp "$HOME/agsbx/.direct-profile.XXXXXX") || return 1
  if ! printf '%s\n' '2' "$direct_client_mode" "$extra_encoded" "$fm_encoded" > "$tmp" \
    || ! chmod 600 "$tmp" || ! mv -f "$tmp" "$target"; then
    rm -f "$tmp"
    echo "错误：无法保存直连增强配置。"
    return 1
  fi
}

load_xray_profile() {
  local protocol="$1" legacy_extra="$2" legacy_fm="$3" target version trailing='' field decoded current=no expected_version=2
  case "$protocol" in xh|vl|vx|vw|vm|hy|xvd|xva) ;; *) return 1 ;; esac
  target="$HOME/agsbx/xray_${protocol}_profile"
  direct_extra_encoded=''
  direct_fm_encoded=''
  direct_url_options=''
  direct_extra_label=''
  direct_fm_label=''
  direct_client_mode=auto
  if grep -Fq "\"agsbx-profile-${protocol}-v2\"" "$HOME/agsbx/xr.json" 2>/dev/null; then current=yes
  elif grep -Fq "\"agsbx-direct-${protocol}-v1\"" "$HOME/agsbx/xr.json" 2>/dev/null; then current=yes; expected_version=1; target="$HOME/agsbx/direct_${protocol}_profile"; fi
  if [ "$current" = no ]; then
    # update 只替换脚本；没有新生成器 email 标记的旧入站，仍使用历史参数。
    # 标记同时防止回退旧脚本重建后，误用遗留的新状态文件。
    direct_extra_encoded=$(uri_percent_encode "$legacy_extra")
    direct_fm_encoded=$(uri_percent_encode "$legacy_fm")
  else
    if [ ! -f "$target" ] || [ -L "$target" ]; then
      echo "错误：当前直连缺少有效的配套状态文件，拒绝生成不匹配的节点链接：$target"; return 1
    fi
    if ! {
      IFS= read -r version && [ "$version" = "$expected_version" ] && { [ "$version" = 1 ] || { [ "$version" = 2 ] && IFS= read -r direct_client_mode; }; } \
        && IFS= read -r direct_extra_encoded && IFS= read -r direct_fm_encoded \
        && ! { IFS= read -r trailing || [ -n "$trailing" ]; }
    } < "$target"; then
      echo "错误：直连配置状态损坏，拒绝生成不匹配的节点链接：$target"; return 1
    fi
    for field in "$direct_extra_encoded" "$direct_fm_encoded"; do
      # 只接受完整、规范的 URI 组件，不能让损坏状态注入额外查询参数。
      [ "${#field}" -le 65536 ] || return 1
      decoded=$(uri_percent_decode "$field") || return 1
      [ "$(uri_percent_encode "$decoded")" = "$field" ] || return 1
      case "$decoded" in ''|\{*\}) ;; *) echo "错误：直连参数状态不是 JSON 对象。"; return 1 ;; esac
    done
    case "$direct_client_mode" in auto|packet-up|stream-up|stream-one) ;; *) return 1 ;; esac
    case "$protocol" in vl|vw|vm|hy) [ -z "$direct_extra_encoded" ] || return 1 ;; esac
  fi
  if [ -n "$direct_extra_encoded" ]; then
    direct_url_options="&extra=$direct_extra_encoded"
    direct_extra_label='(extra)'
  fi
  if [ -n "$direct_fm_encoded" ]; then
    direct_url_options="$direct_url_options&fm=$direct_fm_encoded"
    direct_fm_label='-fm'
  fi
}

# Caddyfile 双引号参数转义：Caddy lexer 在双引号内仅反转义 \"，其余反斜线按字面保留；
# 反斜线已由 validate_naive_credentials 拦截，此处仅转义双引号，避免解析结果与导出凭据不一致。
caddyfile_quote() {
  local input="$1"
  input=${input//\"/\\\"}
  printf '"%s"' "$input"
}

valid_port(){
  [[ "$1" =~ ^[0-9]{1,5}$ ]] && [ "$((10#$1))" -ge 1 ] && [ "$((10#$1))" -le 65535 ]
}

valid_plain_text(){
  local value="$1" maximum="${2:-1024}"
  [ "${#value}" -le "$maximum" ] || return 1
  local LC_ALL=C
  case "$value" in *$'\n'*|*$'\r'*) return 1 ;; esac
  [[ ! "$value" =~ [[:cntrl:]] ]]
}

validate_zerossl_eab_inputs(){
  local LC_ALL=C requested
  [ -n "${zerossl_eab_kid:-}${zerossl_eab_hmac:-}" ] || return 0
  [[ "${zerossl_eab_kid:-}" =~ ^[A-Za-z0-9_-]{1,512}$ ]] \
    && [ "${#zerossl_eab_hmac}" -le 1024 ] \
    && [[ "${zerossl_eab_hmac:-}" =~ ^[A-Za-z0-9_-]+={0,2}$ ]] || {
    echo "错误：ZeroSSL EAB 必须成对填写；Key ID 为 1-512 位安全字符，HMAC 为最长 1024 位 Base64URL 字符串。"
    return 1
  }
  requested=$(printf '%s' "${acmemode:-}" | tr -d '[:space:]' | tr A-Z a-z)
  if [ -z "$requested" ]; then
    case "$(printf '%s' "${certdns:-}" | tr -d '[:space:]' | tr A-Z a-z)" in cf|cloudflare) requested=dns ;; esac
    [ -z "$requested" ] && [ -n "${certip:-}" ] && requested=ip
  fi
  case "$requested" in 1|ip-http) requested=ip ;; 3|tls-alpn) requested=alpn ;; esac
  if [ -n "${certcrt:-}${certkey:-}" ] || [ "$requested" = ip ] || [ "$requested" = alpn ]; then
    echo "错误：ZeroSSL EAB 只用于 HTTP-01/DNS-01 签发，不适用于当前证书方式。"
    return 1
  fi
}

deployment_port_specs(){
  printf '%s\n' \
    'vlp:port_vl_re:port_vl_re:tcp' 'xhp:port_xh:port_xh:tcp' 'vxp:port_vx:port_vx:tcp' \
    'vwp:port_vw:port_vw:tcp' 'vmp:port_vm_ws:port_vm_ws:tcp' 'hyp:port_hy2:port_hy2:udp' \
    'xhyp:port_xhy2:port_xhy2:udp' 'tup:port_tu:port_tu:udp' 'anp:port_an:port_an:tcp' \
    'arp:port_ar:port_ar:tcp' 'ssp:port_ss:port_ss:both' 'sop:port_so:port_so:both' \
    'xvcdn:port_xvcdn:port_xvcdn:tcp' 'xvargo:port_xvargo:port_xvargo:tcp' \
    'xdns:port_xdns:port_xdns:udp'
  if [ -z "$mieru_port_range" ]; then
    printf '%s\n' "mierup:port_mieru:port_mieru:$(printf '%s' "$mieru_protocol" | tr A-Z a-z)"
  fi
  printf '%s\n' 'sub:subpt:subport.log:tcp'
}

validate_deployment_inputs(){
  local flag variable file network value key has_link_protocol=no effective_subpt
  validate_zerossl_eab_inputs || return 1
  case "${acmeca:-auto}" in ''|auto|interactive|letsencrypt|zerossl|sslcom) ;; *) echo "错误：acmeca 仅支持 auto/interactive/letsencrypt/zerossl/sslcom。"; return 1 ;; esac
  while IFS=: read -r flag variable file network; do
    [ "${!flag}" = yes ] || continue
    value=${!variable}
    [ -z "$value" ] || valid_port "$value" || { echo "错误：$variable 必须为 1-65535 的端口。"; return 1; }
    [ -z "$value" ] || printf -v "$variable" '%s' "$((10#$value))"
  done < <(deployment_port_specs)
  for key in uuid obfs_pass name naiveuser naivepass mieruuser mierupass acmem naivesite; do
    valid_plain_text "${!key}" 1024 || { echo "错误：$key 太长或包含控制字符。"; return 1; }
  done
  [ -z "$subid" ] || [[ "$subid" =~ ^[A-Za-z0-9_-]{16,128}$ ]] \
    || { echo "错误：subid 仅支持 16-128 位字母、数字、短横线和下划线。"; return 1; }
  if [ -n "${subpass:-}" ]; then
    [ "$subauth" = yes ] || { echo "错误：subauth 关闭时不能同时指定 subpass。"; return 1; }
    valid_subscription_password "$subpass" || { echo "错误：subpass 仅支持 16-128 位字母、数字或 . _ ~ -。"; return 1; }
    [ "$subpass" != "$subid" ] || { echo "错误：订阅密码必须与订阅路径 Token 不同。"; return 1; }
  fi
  if [ "$mierup" = yes ]; then
    if [ -n "$port_mieru" ] && [ -n "$mieru_port_range" ]; then
      echo "错误：mierupt 与 mierurange 不能同时设置，请只使用单端口或端口段其一。"; return 1
    fi
    [ -z "$port_mieru" ] || validate_mita_port_value "$port_mieru" || return 1
    [ -z "$mieru_port_range" ] || validate_mita_port_range "$mieru_port_range" || return 1
    [ -z "$mieruuser" ] || validate_mieru_credential_bytes "Mieru 用户名" "$mieruuser" || return 1
    [ -z "$mierupass" ] || validate_mieru_credential_bytes "Mieru 密码" "$mierupass" || return 1
    validate_mieru_mtu "$mieru_mtu" || return 1
    [ -z "$mieru_idle_timeout" ] || validate_mieru_idle_timeout "$mieru_idle_timeout" || return 1
    if [ -n "$mieru_idle_timeout" ] && [ "$mieru_protocol" = UDP ]; then
      echo "提示：mieruidle (tcpIdleTimeout) 仅作用于 TCP 传输；当前 Mieru 传输为 UDP，该参数不会影响 UDP 会话。"
    fi
  fi
  if [ "$xdns" = yes ]; then
    valid_domain "$xdnsym" && [ "${#xdnsym}" -le 100 ] || { echo "错误：XDNS 必须提供最长100字符的有效 xdnsym，为 DNS 查询载荷保留空间。"; return 1; }
    parse_xdns_resolver "$xdnsres" || { echo "错误：xdnsres 必须为有效 IP:端口或[IPv6]:端口。"; return 1; }
  fi
  [ "$xicp" != yes ] || require_xicmp_capability || return 1
  [ "$xdrp" != yes ] || validate_xdrive_inputs || return 1
  if [ "$sub" = yes ]; then
    for flag in xhp vlp vxp vwp xhyp xvcdn xvargo hyp tup anp arp vmp mierup; do
      [ "${!flag}" != yes ] || has_link_protocol=yes
    done
    if [ -z "$naive" ] && [ "$has_link_protocol" = no ]; then
      echo "错误：当前没有可订阅的协议，请取消 sub；SS/SOCKS5 仅输出二级代理 URL，XDNS/XICMP/XDRIVE 使用完整客户端 JSON。"; return 1
    fi
  fi
  [ -z "$ym_vl_re" ] || valid_domain "$ym_vl_re" || { echo "错误：reym 域名格式无效。"; return 1; }
  [ -z "$cdnym" ] || valid_domain "$cdnym" || { echo "错误：cdnym 域名格式无效。"; return 1; }
  if [ -n "$naive" ] && [ -n "${naivesite:-}" ]; then
    local naive_cmp naivesite_cmp
    naivesite_cmp="${naivesite#http://}"; naivesite_cmp="${naivesite_cmp#https://}"
    valid_domain "$naivesite_cmp" || { echo "错误：naivesite 必须是 HTTPS 伪装站域名，不含端口、路径或配置片段。"; return 1; }
    naive_cmp=$(printf '%s' "${naive%.}" | tr 'A-Z' 'a-z')
    naivesite_cmp=$(printf '%s' "${naivesite_cmp%.}" | tr 'A-Z' 'a-z')
    if [ "$naivesite_cmp" = "$naive_cmp" ]; then
      echo "错误：naivesite 不能与 naive 相同（会形成反向代理回源循环）。"
      return 1
    fi
  fi
  if [ "$sub" = yes ] && [ -n "$cdnym" ]; then
    effective_subpt="$subpt"
    if [ -z "$effective_subpt" ] && [ -f "$HOME/agsbx/subport.log" ] && [ ! -L "$HOME/agsbx/subport.log" ]; then
      effective_subpt=$(cat "$HOME/agsbx/subport.log" 2>/dev/null)
      if valid_port "$effective_subpt"; then
        effective_subpt=$((10#$effective_subpt))
      else
        effective_subpt=''
      fi
    fi
    case "$effective_subpt" in
      443|2053|2083|2087|2096|8443) ;;
      '')
        echo "错误：启用 cdnym 的 CDN 订阅不支持留空随机端口，请显式设置支持的 HTTPS 端口 subpt（443/2053/2083/2087/2096/8443）。"
        return 1
        ;;
      *)
        echo "错误：CDN 订阅端口 ${effective_subpt} 不受 Cloudflare HTTPS 代理支持，请显式设置 subpt（443/2053/2083/2087/2096/8443）。"
        return 1
        ;;
    esac
  fi
  case "$warp" in ''|s|x|sx|xs|s4|s6|x4|x6|s4x4|x4s4|s4x6|x6s4|s6x4|x4s6|s6x6|x6s6|sx4|x4s|sx6|x6s|xs4|s4x|xs6|s6x) ;; *) echo "错误：warp 值无效，拒绝退回直连。"; return 1 ;; esac
  if [ -n "$shyjpt" ] && [ "$hyp" != yes ]; then
    echo "错误：shyjpt 必须同时启用 shypt（Sing-box Hysteria2）。"; return 1
  fi
  if [ -n "$xhyjpt" ] && [ "$xhyp" != yes ]; then
    echo "错误：xhyjpt 必须同时启用 xhypt（Xray Hysteria2）。"; return 1
  fi
  if [ -n "$hyjpt" ] && [ "$hyp" != yes ] && [ "$xhyp" != yes ]; then
    echo "错误：hyjpt 必须同时启用 shypt 或 xhypt。"; return 1
  fi
  if [ "$hyp" = yes ] && [ "$xhyp" = yes ] && [ -n "$shyjpt" ] && [ -n "$xhyjpt" ]; then
    local a="${shyjpt//:/-}" b="${xhyjpt//:/-}"
    if [ "$((10#${a%%-*}))" -le "$((10#${b##*-}))" ] && [ "$((10#${b%%-*}))" -le "$((10#${a##*-}))" ]; then
      echo "错误：两个 Hysteria2 跳跃范围重叠，请分别设置 shyjpt 与 xhyjpt。"; return 1
    fi
  fi
}

preflight_service_slots(){
  local flag xr=no sb=no
  [ "$sub" != yes ] || command -v timeout >/dev/null 2>&1 \
    || { echo "错误：订阅需要 timeout 以限制 ACME 和 TLS 校验时间；未开始部署。"; return 1; }
  for flag in xhp vlp vxp vwp xhyp xdns xicp xdrp xvcdn xvargo; do [ "${!flag}" != yes ] || xr=yes; done
  for flag in hyp tup anp arp ssp; do [ "${!flag}" != yes ] || sb=yes; done
  if [ "$vmp" = yes ] || [ "$sop" = yes ]; then
    determine_secondary_common_core
    [ "$secondary_common_core" = xr ] && xr=yes || sb=yes
  fi
  if [ "$sub" = yes ] && [ "$xr" = no ]; then sb=yes; fi
  secondary_validate_input_names || return 1
  secondary_input_selects_naive && sb=yes
  [ "$xr" != yes ] || require_service_slot xray || return 1
  [ "$sb" != yes ] || require_service_slot sing-box || return 1
  [ -z "$argo" ] || require_service_slot cloudflared || return 1
  [ -z "$naive" ] || require_service_slot caddy || return 1
  [ "$mierup" != yes ] || validate_mita_platform || return 1
  managed_script_path >/dev/null || return 1
}

port_requested_for_deployment(){
  local candidate="$1" wanted_network="$2" flag variable file network value r_start r_end mieru_net
  while IFS=: read -r flag variable file network; do
    [ "${!flag}" = yes ] || continue
    value=${!variable}
    if [ -z "$value" ] && [ -f "$HOME/agsbx/$file" ]; then value=$(cat "$HOME/agsbx/$file") || return 1; fi
    [ -n "$value" ] && valid_port "$value" || continue
    [ "$((10#$value))" = "$candidate" ] || continue
    if [ "$network" = "$wanted_network" ] || [ "$network" = both ] || [ "$wanted_network" = both ]; then return 0; fi
  done < <(deployment_port_specs)
  if [ "$mierup" = yes ] && [ -n "$mieru_port_range" ] && validate_mita_port_range "$mieru_port_range" >/dev/null 2>&1; then
    mieru_net=$(printf '%s' "$mieru_protocol" | tr A-Z a-z)
    if [ "$mieru_net" = "$wanted_network" ] || [ "$wanted_network" = both ]; then
      r_start=$((10#${mieru_port_range%%-*}))
      r_end=$((10#${mieru_port_range##*-}))
      [ "$candidate" -ge "$r_start" ] && [ "$candidate" -le "$r_end" ] && return 0
    fi
  fi
  return 1
}

port_plan_conflicts(){
  local port="$1" network="$2" key="${3:-}"
  [ -n "$port_plan_file" ] && [ -f "$port_plan_file" ] || return 1
  awk -v port="$port" -v net="$network" -v key="$key" \
    '$1 == port && $3 != key && ($2 == net || $2 == "both" || net == "both") {found=1} END {exit !found}' "$port_plan_file"
}

port_plan_port_for_key(){
  local key="$1"
  [ -n "$port_plan_file" ] && [ -f "$port_plan_file" ] || return 1
  awk -v key="$key" '$3 == key { print $1; found=1; exit } END { exit !found }' "$port_plan_file"
}

port_in_use(){
  local port="$1" network="$2" output tcp_status udp_status
  case "$network" in
    tcp)
      if [ "${_port_plan_snap_active:-no}" = yes ]; then
        [ "${_port_plan_snap_tcp_rc:-2}" -eq 0 ] || return 2
        output="$_port_plan_snap_tcp"
      else
        command -v ss >/dev/null 2>&1 || return 2
        output=$(ss -ltn 2>/dev/null) || return 2
      fi
      printf '%s\n' "$output" | awk -v port="$port" '$4 ~ (":" port "$") {found=1} END {exit !found}'
      return $?
      ;;
    udp)
      if [ "${_port_plan_snap_active:-no}" = yes ]; then
        [ "${_port_plan_snap_udp_rc:-2}" -eq 0 ] || return 2
        output="$_port_plan_snap_udp"
      else
        command -v ss >/dev/null 2>&1 || return 2
        output=$(ss -lun 2>/dev/null) || return 2
      fi
      printf '%s\n' "$output" | awk -v port="$port" '$4 ~ (":" port "$") {found=1} END {exit !found}'
      return $?
      ;;
    *)
      port_in_use "$port" tcp
      tcp_status=$?
      [ "$tcp_status" -ne 0 ] || return 0
      port_in_use "$port" udp
      udp_status=$?
      [ "$udp_status" -ne 0 ] || return 0
      [ "$tcp_status" -eq 1 ] && [ "$udp_status" -eq 1 ] && return 1
      return 2
      ;;
  esac
}

# 推导本次部署或保留证书所需的 ACME 独立验证/自动续期 TCP 端口（80 或 443），输出 "port:key"。
planned_acme_renewal_port(){
  local mode_hint dns_hint tls_needed=no existing_mode existing_source
  [ -z "$naive" ] && [ "${rep_preserved_caddy:-no}" != yes ] || return 1
  [ -z "$certcrt" ] && [ -z "$certkey" ] || return 1
  if [ "$sub" = yes ] || [ "$hyp" = yes ] || [ "$xhyp" = yes ] || [ "$tup" = yes ] \
    || [ "$anp" = yes ] || [ "$xvcdn" = yes ]; then
    tls_needed=yes
  fi
  mode_hint=$(printf '%s' "${acmemode:-}" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
  dns_hint=$(printf '%s' "${certdns:-}" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
  case "$mode_hint" in
    4|dns|cf|cloudflare) return 1 ;;
    1|ip|ip-http) printf '80:acme-ip-renewal'; return 0 ;;
    2|http|standalone|domain) printf '80:acme-http-renewal'; return 0 ;;
    3|alpn|tls-alpn) printf '443:acme-alpn-renewal'; return 0 ;;
  esac
  case "$dns_hint" in cf|cloudflare) return 1 ;; esac
  if [ "$tls_needed" = yes ]; then
    existing_mode=$(cat "$HOME/agsbx/cert_mode" 2>/dev/null)
    existing_source=$(cat "$HOME/agsbx/cert_source" 2>/dev/null)
    if [ "$existing_mode" = ca ]; then
      case "$existing_source" in
        acme-ip) printf '80:acme-ip-renewal'; return 0 ;;
        acme-http) printf '80:acme-http-renewal'; return 0 ;;
        acme-alpn) printf '443:acme-alpn-renewal'; return 0 ;;
        acme-dns|external) return 1 ;;
      esac
    fi
    if [ -n "${certip:-}" ] && [ -z "${certym:-}" ]; then
      printf '80:acme-ip-renewal'; return 0
    fi
    if [ "$sub" = yes ] && [ -n "${cdnym:-}" ] && [ -z "${certym:-}" ] && [ -z "${certip:-}" ]; then
      printf '80:acme-http-renewal'; return 0
    fi
  fi
  return 1
}

plan_deployment_ports(){
  local flag variable file network value status candidate acme_req acme_port acme_key conflict_entry
  local planned_range='' planned_subport_real='' clear_mieru_range=no i
  local -a planned_files=() planned_vars=() planned_vals=()
  # 同一次端口规划期间共享单次 TCP/UDP 监听快照，避免多端口与 Mieru 端口段重复调用上百次 ss；函数退出即释放。
  local _port_plan_snap_active=yes _port_plan_snap_tcp='' _port_plan_snap_udp='' _port_plan_snap_tcp_rc=2 _port_plan_snap_udp_rc=2
  if command -v ss >/dev/null 2>&1; then
    _port_plan_snap_tcp=$(ss -ltn 2>/dev/null) && _port_plan_snap_tcp_rc=0 || _port_plan_snap_tcp_rc=2
    _port_plan_snap_udp=$(ss -lun 2>/dev/null) && _port_plan_snap_udp_rc=0 || _port_plan_snap_udp_rc=2
  fi
  port_plan_file=$(mktemp "$HOME/agsbx/.port-plan.XXXXXX") || return 1
  if [ -n "$naive" ] || [ "${rep_preserved_caddy:-no}" = yes ]; then
    printf '443 both caddy\n80 tcp caddy-http\n' >> "$port_plan_file" || { rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
  fi
  if acme_req=$(planned_acme_renewal_port); then
    acme_port="${acme_req%%:*}"
    acme_key="${acme_req#*:}"
    if port_plan_conflicts "$acme_port" tcp "$acme_key"; then
      echo "错误：ACME 独立验证/自动续期需要独占 ${acme_port}/tcp（$acme_key），与本次已规划服务端口冲突；请改选 Cloudflare DNS-01（acmemode=dns）。"
      rm -f -- "$port_plan_file"; port_plan_file=''; return 1
    fi
    printf '%s tcp %s\n' "$acme_port" "$acme_key" >> "$port_plan_file" || { rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
  fi
  if [ -n "$naive_secondary_port" ]; then
    printf '%s tcp naive-secondary\n' "$naive_secondary_port" >> "$port_plan_file" || { rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
  fi
  secondary_each secondary_plan_bridge_port || { rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
  while IFS=: read -r flag variable file network; do
    [ "${!flag}" = yes ] || continue
    value=${!variable}
    if [ -z "$value" ] && [ -f "$HOME/agsbx/$file" ]; then
      value=$(cat "$HOME/agsbx/$file") || { rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
    fi
    if [ -z "$value" ] && [ -n "$cdnym" ]; then
      case "$variable" in
        port_vx|port_vw|port_vm_ws)
          for candidate in 8080 8880 2052 2082 2086 2095 80; do
            port_plan_conflicts "$candidate" "$network" && continue
            port_requested_for_deployment "$candidate" "$network" && continue
            if port_in_use "$candidate" "$network"; then continue
            else [ "$?" = 1 ] || { rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }; fi
            value="$candidate"; break
          done ;;
      esac
    fi
    if [ -z "$value" ] && [ "$variable" = subpt ] && [ -n "$cdnym" ]; then
      echo "错误：启用 cdnym 的 CDN 订阅不支持留空随机端口，请显式设置支持的 HTTPS 端口 subpt（443/2053/2083/2087/2096/8443）。"
      rm -f -- "$port_plan_file"; port_plan_file=''; return 1
    fi
    [ -n "$value" ] || value=$(get_free_port "$network") || { rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
    valid_port "$value" || { echo "错误：$file 中的历史端口无效。"; rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
    value=$((10#$value))
    if port_plan_conflicts "$value" "$network"; then
      conflict_entry=$(awk -v port="$value" -v net="$network" '$1 == port && ($2 == net || $2 == "both" || net == "both") {print $3; exit}' "$port_plan_file" 2>/dev/null)
      case "$conflict_entry" in
        acme-*-renewal)
          echo "错误：$variable 请求的端口 $value/$network 与 ACME 独立验证及自动续期所需的 ${value}/tcp 冲突（$conflict_entry）。"
          echo "请为 $variable 改用其他端口，或将证书验证方式改为 Cloudflare DNS-01（acmemode=dns）。" ;;
        *)
          echo "错误：$variable 与本次其他入口端口冲突：$value/$network" ;;
      esac
      rm -f -- "$port_plan_file"; port_plan_file=''; return 1
    fi
    if port_in_use "$value" "$network"; then
      echo "错误：端口 $value/$network 已被占用。"; rm -f -- "$port_plan_file"; port_plan_file=''; return 1
    else
      status=$?; [ "$status" = 1 ] || { echo "错误：无法确认端口占用。"; rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
    fi
    if [ -n "$cdnym" ]; then
      case "$variable" in
        port_vx|port_vw|port_vm_ws) case "$value" in 80|8080|8880|2052|2082|2086|2095) ;; *) echo "错误：CDN HTTP 端口不受 Cloudflare 支持：$value"; rm -f -- "$port_plan_file"; port_plan_file=''; return 1 ;; esac ;;
        subpt) case "$value" in 443|2053|2083|2087|2096|8443) ;; *) echo "错误：CDN 订阅需显式使用支持的 HTTPS subpt。"; rm -f -- "$port_plan_file"; port_plan_file=''; return 1 ;; esac ;;
      esac
    fi
    planned_files+=("$file")
    planned_vars+=("$variable")
    planned_vals+=("$value")
    printf '%s %s %s\n' "$value" "$network" "$variable" >> "$port_plan_file" || { rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
  done < <(deployment_port_specs)
  if [ "$mierup" = yes ] && [ -n "$mieru_port_range" ]; then
    local mieru_net r_start r_end p mieru_snap='' mieru_snap_rc=2 range_conflict='' conflict_p=''
    validate_mita_port_range "$mieru_port_range" || { rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
    mieru_net=$(printf '%s' "$mieru_protocol" | tr A-Z a-z)
    r_start=$((10#${mieru_port_range%%-*}))
    r_end=$((10#${mieru_port_range##*-}))
    planned_range="${r_start}-${r_end}"
    range_conflict=$(awk -v s="$r_start" -v e="$r_end" -v net="$mieru_net" '
      $3 != "mieru_port_range" && ($2 == net || $2 == "both") {
        p = $1 + 0
        if (p >= s && p <= e) { print p ":" $3; exit }
      }
    ' "$port_plan_file" 2>/dev/null)
    if [ -n "$range_conflict" ]; then
      conflict_p="${range_conflict%%:*}"
      conflict_entry="${range_conflict#*:}"
      case "$conflict_entry" in
        acme-*-renewal)
          echo "错误：Mieru 端口段 $planned_range 中的 $conflict_p/$mieru_net 与 ACME 自动续期所需的 ${conflict_p}/tcp 冲突（$conflict_entry）；请避开该端口或改选 Cloudflare DNS-01。" ;;
        *)
          echo "错误：Mieru 端口段 $planned_range 中的 $conflict_p/$mieru_net 与本次其他入口端口冲突（$conflict_entry）。" ;;
      esac
      rm -f -- "$port_plan_file"; port_plan_file=''; return 1
    fi
    if [ "$mieru_net" = tcp ]; then
      mieru_snap="$_port_plan_snap_tcp"; mieru_snap_rc="$_port_plan_snap_tcp_rc"
    else
      mieru_snap="$_port_plan_snap_udp"; mieru_snap_rc="$_port_plan_snap_udp_rc"
    fi
    if [ "$mieru_snap_rc" -ne 0 ]; then
      echo "错误：无法确认 Mieru 端口段 $planned_range/$mieru_net 的占用状态。"
      rm -f -- "$port_plan_file"; port_plan_file=''; return 1
    fi
    conflict_p=$(printf '%s\n' "$mieru_snap" | awk -v s="$r_start" -v e="$r_end" '
      {
        if (match($4, /:[0-9]+$/)) {
          p = substr($4, RSTART + 1) + 0
          if (p >= s && p <= e) used[p] = 1
        }
      }
      END {
        for (p = s; p <= e; p++) {
          if (p in used) { print p; exit }
        }
      }
    ')
    if [ -n "$conflict_p" ]; then
      echo "错误：Mieru 端口段 $planned_range 中的端口 $conflict_p/$mieru_net 已被占用。"
      rm -f -- "$port_plan_file"; port_plan_file=''; return 1
    fi
    for ((p=r_start; p<=r_end; p++)); do
      printf '%s %s %s\n' "$p" "$mieru_net" mieru_port_range
    done >> "$port_plan_file" || { rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
  elif [ "$mierup" = yes ]; then
    clear_mieru_range=yes
  fi
  if [ "$sub" = yes ]; then
    planned_subport_real=$(get_free_port tcp) || { rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
    printf '%s tcp subport_real\n' "$planned_subport_real" >> "$port_plan_file" || { rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
  fi
  if ! validate_hopping_ports_against_plan; then
    rm -f -- "$port_plan_file"; port_plan_file=''; return 1
  fi
  # 所有协议端口、Mieru 端口段、订阅回源端口与跳跃端口预检全部通过后，再一次原子提交正式状态文件。
  for ((i=0; i<${#planned_files[@]}; i++)); do
    file="${planned_files[$i]}"
    if [ -L "$HOME/agsbx/$file" ] || { [ -e "$HOME/agsbx/$file" ] && [ ! -f "$HOME/agsbx/$file" ]; }; then
      echo "错误：端口状态路径异常，拒绝写入：$HOME/agsbx/$file"
      rm -f -- "$port_plan_file"; port_plan_file=''; return 1
    fi
  done
  for file in mieru_port_range port_mieru subport_real.log; do
    if [ -L "$HOME/agsbx/$file" ] || { [ -e "$HOME/agsbx/$file" ] && [ ! -f "$HOME/agsbx/$file" ]; }; then
      echo "错误：端口状态路径异常，拒绝写入：$HOME/agsbx/$file"
      rm -f -- "$port_plan_file"; port_plan_file=''; return 1
    fi
  done
  for ((i=0; i<${#planned_files[@]}; i++)); do
    file="${planned_files[$i]}"
    variable="${planned_vars[$i]}"
    value="${planned_vals[$i]}"
    atomic_text_file "$HOME/agsbx/$file" "$value" || { echo "错误：无法保存端口状态文件：$file"; rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
    printf -v "$variable" '%s' "$value"
  done
  if [ -n "$planned_range" ]; then
    atomic_text_file "$HOME/agsbx/mieru_port_range" "$planned_range" || { echo "错误：无法保存 Mieru 端口段状态。"; rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
    rm -f -- "$HOME/agsbx/port_mieru"
    mieru_port_range="$planned_range"
    port_mieru=''
  elif [ "$clear_mieru_range" = yes ]; then
    rm -f -- "$HOME/agsbx/mieru_port_range"
  fi
  if [ -n "$planned_subport_real" ]; then
    atomic_text_file "$HOME/agsbx/subport_real.log" "$planned_subport_real" || { echo "错误：无法保存订阅回源端口状态。"; rm -f -- "$port_plan_file"; port_plan_file=''; return 1; }
  fi
}

# 检查跳跃端口范围是否与系统当前外部（非回环）UDP 监听重叠；跳过自身 Hysteria2 主端口。
hopping_check_external_udp_conflict(){
  local hops="$1" target_port="$2" label="${3:-跳跃范围}" first last ss_out conflict
  hops=${hops//:/-}
  first=$((10#${hops%%-*})); last=$((10#${hops##*-}))
  command -v ss >/dev/null 2>&1 || { echo "错误：缺少 ss 命令，无法核对现有外部 UDP 监听，拒绝应用 Hysteria2 跳跃规则。"; return 1; }
  ss_out=$(ss -lun 2>/dev/null) || { echo "错误：无法查询现有 UDP 监听端口，拒绝应用 Hysteria2 跳跃规则。"; return 1; }
  conflict=$(printf '%s\n' "$ss_out" | awk -v first="$first" -v last="$last" -v target="${target_port:-0}" '
    {
      local_ep = $4
      if (local_ep ~ /:[0-9]+$/) {
        idx = match(local_ep, /:[0-9]+$/)
        addr = substr(local_ep, 1, idx - 1)
        port = substr(local_ep, idx + 1) + 0
        sub(/%.*/, "", addr)
        gsub(/^\[|\]$/, "", addr)
        if (addr ~ /^127\./ || addr == "::1") next
        if (target > 0 && port == target + 0) next
        if (port >= first && port <= last) {
          print addr ":" port
          exit 0
        }
      }
    }
  ') || { echo "错误：解析现有 UDP 监听失败，拒绝应用 Hysteria2 跳跃规则。"; return 1; }
  if [ -n "$conflict" ]; then
    echo "错误：$label ($first-$last) 会截获系统现有外部 UDP 服务监听 ($conflict)，已拒绝应用。"
    return 1
  fi
  return 0
}

validate_hopping_ports_against_plan(){
  local hops target target_port variable port network key first last
  for variable in shyjpt xhyjpt; do
    hops=${!variable}; [ -n "$hops" ] || continue
    [ "$variable" = shyjpt ] && target=port_hy2 || target=port_xhy2
    target_port=$(port_plan_port_for_key "$target") || { echo "错误：$variable 对应的 Hysteria2 入站未在本轮端口计划中。"; return 1; }
    hops=${hops//:/-}; first=$((10#${hops%%-*})); last=$((10#${hops##*-}))
    while read -r port network key; do
      [ "$key" = "$target" ] && continue
      [ "$network" = tcp ] && continue
      if [ "$port" -ge "$first" ] && [ "$port" -le "$last" ]; then
        echo "错误：$variable 会截获 $key 的 UDP 端口 $port。"; return 1
      fi
    done < "$port_plan_file"
    hopping_check_external_udp_conflict "$hops" "$target_port" "$variable" || return 1
  done
}

# 随机分配避开明显 VPN、代理与面板默认端口；用户显式指定的端口仍正常放行。
port_is_blacklisted() {
  case "${1:-}" in
    500|992|1080|1194|1195|1196|1197|1198|1701|1723|2408|3128|4443|4500|5555|\
    7890|7891|7892|7893|8118|8388|9090|9993|10000|10443|10808|10809|41641|51820|51821|54321)
      return 0 ;;
    *)
      return 1 ;;
  esac
}

get_free_port() {
  local allocated_port network="${1:-both}" attempt status
  for attempt in {1..200}; do
    allocated_port=$((15000 + (RANDOM * 32768 + RANDOM) % 45001))
    port_is_blacklisted "$allocated_port" && continue
    port_plan_conflicts "$allocated_port" "$network" && continue
    port_requested_for_deployment "$allocated_port" "$network" && continue
    if port_in_use "$allocated_port" "$network"; then continue
    else status=$?; [ "$status" = 1 ] || return 1; fi
    printf '%s\n' "$allocated_port"
    return 0
  done
  echo "错误：未能分配空闲端口。" >&2
  return 1
}

# Naive sidecar 使用受内核特权端口阈值保护的回环端口，避免普通本地进程在 Sing-box 停机时抢占监听。
get_free_privileged_port() {
  local upper="$1" span start attempt allocated_port
  [ "$upper" -ge 200 ] 2>/dev/null || return 1
  span=$((upper - 199))
  start=$((RANDOM % span))
  for ((attempt=0; attempt<span; attempt++)); do
    allocated_port=$((200 + (start + attempt) % span))
    [ "$allocated_port" -eq 443 ] && continue
    port_is_blacklisted "$allocated_port" && continue
    port_requested_for_deployment "$allocated_port" tcp && continue
    if ! port_is_listening "$allocated_port"; then
      printf '%s\n' "$allocated_port"
      return 0
    fi
  done
  return 1
}

# 端口分配与持久化助手：统一收敛此前在各协议装配段逐字复制十余次的同构逻辑。
# 规则：用户显式指定值（$1 非空）优先并落盘覆盖；否则复用历史落盘值；首次安装才随机分配。
# 用法：port_xh=$(init_port "$port_xh" port_xh)
init_port() {
  local port_file="$HOME/agsbx/$2" requested="$1" value normalized
  if [ -n "$requested" ]; then
    valid_port "$requested" || return 1
    normalized=$((10#$requested))
    if [ -f "$port_file" ] && [ ! -L "$port_file" ] && [ "$(cat "$port_file" 2>/dev/null)" = "$normalized" ]; then
      printf '%s\n' "$normalized"
      return 0
    fi
    atomic_text_file "$port_file" "$normalized" || return 1
  elif [ ! -e "$port_file" ]; then
    value=$(get_free_port) || return 1
    valid_port "$value" || return 1
    atomic_text_file "$port_file" "$((10#$value))" || return 1
  fi
  [ -f "$port_file" ] && [ ! -L "$port_file" ] || return 1
  value=$(cat "$port_file") || return 1
  valid_port "$value" || return 1
  printf '%s\n' "$((10#$value))"
}

# 订阅回源端口专用助手：随机分配时需避开与外部订阅端口 ($1) 撞车
init_subport_real() {
  local port_file="$HOME/agsbx/subport_real.log" p
  if [ ! -e "$port_file" ]; then
    p=$(get_free_port tcp) || return 1
    while [ "$p" -eq "$1" ]; do
      p=$(get_free_port tcp) || return 1
    done
    atomic_text_file "$port_file" "$p" || return 1
  fi
  [ -f "$port_file" ] && [ ! -L "$port_file" ] || return 1
  p=$(cat "$port_file") || return 1
  valid_port "$p" || return 1
  printf '%s\n' "$((10#$p))"
}

# 版本号比较助手：输出 gt/eq/lt，表示 $1 相对 $2 的 高/同/低。
# 遵循 SemVer 预发行版规则：先比核心数字段；核心相同时，无预发行标签的正式版高于同号预发行版（如 1.12.0 > 1.12.0-rc.1 > 1.12.0-beta.1）；
# 忽略前导 v 与 +build 元数据，纯 awk 实现（兼容无 sort -V 的 busybox）。
vercmp() {
  awk -v raw_a="$1" -v raw_b="$2" '
    function split_ident(tok, out,   m) {
      if (tok ~ /^[0-9]+$/) {
        out["kind"] = 0; out["num"] = tok + 0; out["str"] = ""; return
      }
      if (match(tok, /[0-9]+$/) && RSTART > 1) {
        out["kind"] = 1
        out["str"] = substr(tok, 1, RSTART - 1)
        out["num"] = substr(tok, RSTART) + 0
        out["has_num"] = 1
        return
      }
      out["kind"] = 1; out["str"] = tok; out["num"] = -1; out["has_num"] = 0
    }
    function cmp_pre_tok(ta, tb,   ia, ib) {
      split_ident(ta, ia); split_ident(tb, ib)
      if (ia["kind"] != ib["kind"]) return (ia["kind"] < ib["kind"]) ? -1 : 1
      if (ia["kind"] == 0) {
        if (ia["num"] < ib["num"]) return -1
        if (ia["num"] > ib["num"]) return 1
        return 0
      }
      if (ia["str"] < ib["str"]) return -1
      if (ia["str"] > ib["str"]) return 1
      if (ia["has_num"] != ib["has_num"]) return ia["has_num"] ? 1 : -1
      if (ia["num"] < ib["num"]) return -1
      if (ia["num"] > ib["num"]) return 1
      return 0
    }
    BEGIN {
      sub(/^[vV]/, "", raw_a); sub(/\+.*$/, "", raw_a)
      sub(/^[vV]/, "", raw_b); sub(/\+.*$/, "", raw_b)
      pa = ""; pb = ""
      idx = index(raw_a, "-"); if (idx > 0) { pa = substr(raw_a, idx + 1); ca = substr(raw_a, 1, idx - 1) } else { ca = raw_a }
      idx = index(raw_b, "-"); if (idx > 0) { pb = substr(raw_b, idx + 1); cb = substr(raw_b, 1, idx - 1) } else { cb = raw_b }
      na = split(ca, x, "."); nb = split(cb, y, "."); n = (na > nb) ? na : nb
      for (i = 1; i <= n; i++) {
        xi = (i <= na) ? (x[i] + 0) : 0
        yi = (i <= nb) ? (y[i] + 0) : 0
        if (xi > yi) { print "gt"; exit }
        if (xi < yi) { print "lt"; exit }
      }
      if (pa == "" && pb == "") { print "eq"; exit }
      if (pa == "" && pb != "") { print "gt"; exit }
      if (pa != "" && pb == "") { print "lt"; exit }
      npa = split(pa, px, "."); npb = split(pb, py, "."); m = (npa < npb) ? npa : npb
      for (i = 1; i <= m; i++) {
        c = cmp_pre_tok(px[i], py[i])
        if (c > 0) { print "gt"; exit }
        if (c < 0) { print "lt"; exit }
      }
      if (npa > npb) { print "gt"; exit }
      if (npa < npb) { print "lt"; exit }
      print "eq"
    }
  '
}

net_sysctl_file='/etc/sysctl.d/99-agsbx-net.conf'
net_sysctl_marker='# AIRGOSBX_NET_TUNING_V1'
journald_limit_dir='/etc/systemd/journald.conf.d'
journald_limit_file='/etc/systemd/journald.conf.d/99-agsbx-journal.conf'
journald_limit_marker='# AIRGOSBX_JOURNALD_V1'

net_sysctl_owned(){
  [ -f "$net_sysctl_file" ] && [ ! -L "$net_sysctl_file" ] \
    && grep -Fxq "$net_sysctl_marker" "$net_sysctl_file" 2>/dev/null
}

journald_limit_owned(){
  [ -f "$journald_limit_file" ] && [ ! -L "$journald_limit_file" ] \
    && grep -Fxq "$journald_limit_marker" "$journald_limit_file" 2>/dev/null
}

cleanup_system_net_tuning(){
  if [ -e "$net_sysctl_file" ] || [ -L "$net_sysctl_file" ]; then
    if net_sysctl_owned; then
      rm -f -- "$net_sysctl_file" || return 1
    fi
  fi
  return 0
}

configure_system_journald_limit(){
  local tmp conf
  pidof systemd >/dev/null 2>&1 && is_root || return 0
  if [ -L /etc/systemd ] || [ -L "$journald_limit_dir" ] || [ -L "$journald_limit_file" ]; then
    echo "提示：journald 配置路径存在符号链接，已跳过日志上限配置。"
    return 0
  fi
  if [ -e "$journald_limit_file" ] && ! journald_limit_owned; then
    echo "提示：检测到外部管理的 $journald_limit_file，已保留原配置。"
    return 0
  fi
  # 若管理员已在主配置或其他 drop-in 中显式设置 SystemMaxUse，尊重原设置不介入。
  for conf in /etc/systemd/journald.conf "$journald_limit_dir"/*.conf; do
    [ -f "$conf" ] && [ ! -L "$conf" ] || continue
    [ "$conf" != "$journald_limit_file" ] || continue
    if grep -Eq '^[[:space:]]*SystemMaxUse[[:space:]]*=' "$conf" 2>/dev/null; then
      return 0
    fi
  done
  mkdir -p "$journald_limit_dir" >/dev/null 2>&1 || return 0
  tmp=$(mktemp "$journald_limit_dir/.agsbx-journal.XXXXXX" 2>/dev/null) || return 0
  if ! cat > "$tmp" <<EOF
$journald_limit_marker
[Journal]
SystemMaxUse=100M
MaxRetentionSec=14day
EOF
  then
    rm -f -- "$tmp"
    return 0
  fi
  if ! chmod 644 "$tmp" || ! mv -f -- "$tmp" "$journald_limit_file"; then
    rm -f -- "$tmp"
    return 0
  fi
  systemctl reload-or-restart systemd-journald >/dev/null 2>&1 || true
  echo "已为 systemd-journald 设置安全日志上限（100M / 14天），防止长期运行占满系统盘。"
}

cleanup_system_journald_limit(){
  if [ -e "$journald_limit_file" ] || [ -L "$journald_limit_file" ]; then
    if journald_limit_owned; then
      rm -f -- "$journald_limit_file" || return 1
      if pidof systemd >/dev/null 2>&1; then
        systemctl reload-or-restart systemd-journald >/dev/null 2>&1 || true
      fi
    fi
  fi
  return 0
}

enable_system_bbr() {
  # 系统网络加速：① UDP/QUIC 收发缓冲区调优；② 通用 TCP/UDP 网络栈调优与内核 TCP BBR 拥塞控制。
  # 写入 /etc/sysctl.d/99-agsbx-net.conf（兼容 Debian 13 等不再由 systemd-sysctl 读取 /etc/sysctl.conf 的系统）。
  if [ -L /etc/sysctl.d ] || [ -L "$net_sysctl_file" ]; then
    echo "警告：/etc/sysctl.d 或 $net_sysctl_file 是符号链接，已跳过系统网络调优。"
    return 0
  fi
  if [ -e "$net_sysctl_file" ] && ! net_sysctl_owned; then
    echo "警告：检测到外部管理的 $net_sysctl_file，拒绝覆盖，已跳过系统网络调优。"
    return 0
  fi
  mkdir -p /etc/sysctl.d >/dev/null 2>&1 || {
    echo "警告：无法创建 /etc/sysctl.d，已跳过系统网络调优。"
    return 0
  }

  # 自适应内存检测：通过 /proc/meminfo 获取 VPS 物理内存总量 (单位: MB)
  local mem_total_kb mem_total_mb tcp_max_buf udp_buf default_buf
  mem_total_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null)
  case "$mem_total_kb" in ''|*[!0-9]*) mem_total_kb=0 ;; esac
  mem_total_mb=$((mem_total_kb / 1024))

  # 自适应分级缓冲区配置策略：
  #   - 低配 VPS (≤512MB RAM): 限制最大缓冲区为 8MB (防止 OOM)
  #   - 标准 VPS (512MB < RAM ≤ 1536MB, 如1C1G): 最大缓冲区为 16MB (平衡安全与带宽)
  #   - 进阶 VPS (1536MB < RAM ≤ 3584MB, 如2G): 最大缓冲区为 32MB
  #   - 高配 VPS (>3584MB RAM, ≥4G): TCP 最大窗口缓冲提升至 64MB (对齐 NaiveProxy 高 BDP 单连接建议)，UDP 维持 32MB
  if [ "$mem_total_mb" -gt 0 ] && [ "$mem_total_mb" -le 512 ]; then
    tcp_max_buf=8388608
    udp_buf=8388608
    default_buf=262144
    echo "检测到 VPS 物理内存为 ${mem_total_mb}MB (低配型)，已自适应将网络最大缓冲区限制为 8MB 以防内存溢出(OOM)。🔒"
  elif [ "$mem_total_mb" -gt 512 ] && [ "$mem_total_mb" -le 1536 ]; then
    tcp_max_buf=16777216
    udp_buf=16777216
    default_buf=524288
    echo "检测到 VPS 物理内存为 ${mem_total_mb}MB (标准型)，已自适应将网络最大缓冲区设置为 16MB (平衡型)。🚀"
  elif [ "$mem_total_mb" -gt 1536 ] && [ "$mem_total_mb" -le 3584 ]; then
    tcp_max_buf=33554432
    udp_buf=33554432
    default_buf=524288
    echo "检测到 VPS 物理内存为 ${mem_total_mb}MB (进阶型)，已自适应将网络最大缓冲区设置为 32MB 以提升吞吐性能。🚀"
  elif [ "$mem_total_mb" -gt 3584 ]; then
    tcp_max_buf=67108864
    udp_buf=33554432
    default_buf=524288
    echo "检测到 VPS 物理内存为 ${mem_total_mb}MB (高配型)，已自适应将 TCP 最大缓冲区设置为 64MB、UDP 为 32MB 以释放高 BDP 线路吞吐。🔥"
  else
    # 内存读取异常时兜底采用标准配置
    tcp_max_buf=16777216
    udp_buf=16777216
    default_buf=524288
  fi

  local cur_rmem cur_wmem cur_rmem_def cur_wmem_def cur_udp_rmin cur_udp_wmin
  local bbr_available=no udp_raised=no tmp_conf
  cur_rmem=$(sysctl -n net.core.rmem_max 2>/dev/null); case "$cur_rmem" in ''|*[!0-9]*) cur_rmem=0 ;; esac
  cur_wmem=$(sysctl -n net.core.wmem_max 2>/dev/null); case "$cur_wmem" in ''|*[!0-9]*) cur_wmem=0 ;; esac
  cur_rmem_def=$(sysctl -n net.core.rmem_default 2>/dev/null); case "$cur_rmem_def" in ''|*[!0-9]*) cur_rmem_def=0 ;; esac
  cur_wmem_def=$(sysctl -n net.core.wmem_default 2>/dev/null); case "$cur_wmem_def" in ''|*[!0-9]*) cur_wmem_def=0 ;; esac
  cur_udp_rmin=$(sysctl -n net.ipv4.udp_rmem_min 2>/dev/null); case "$cur_udp_rmin" in ''|*[!0-9]*) cur_udp_rmin=0 ;; esac
  cur_udp_wmin=$(sysctl -n net.ipv4.udp_wmem_min 2>/dev/null); case "$cur_udp_wmin" in ''|*[!0-9]*) cur_udp_wmin=0 ;; esac

  # —— ② 检测内核是否支持 BBR（未内置时先尝试加载模块） ——
  echo "正在为您检测并开启系统级 TCP BBR 与网络栈自适应优化加速..."
  if ! sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw "bbr"; then
    modprobe tcp_bbr >/dev/null 2>&1
  fi
  if sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw "bbr"; then
    bbr_available=yes
  fi

  tmp_conf=$(mktemp /etc/sysctl.d/.agsbx-net.XXXXXX 2>/dev/null) || {
    echo "警告：无法创建临时 sysctl 配置文件，已跳过系统网络调优。"
    return 0
  }

  {
    printf '%s\n' "$net_sysctl_marker"
    # —— ① UDP/QUIC 与通用 Socket 缓冲区调优（仅上调、不向下覆盖已有更大配置） ——
    if [ "$cur_rmem" -lt "$udp_buf" ]; then
      printf 'net.core.rmem_max = %s\n' "$udp_buf"
      udp_raised=yes
    fi
    if [ "$cur_wmem" -lt "$udp_buf" ]; then
      printf 'net.core.wmem_max = %s\n' "$udp_buf"
      udp_raised=yes
    fi
    if [ "$cur_rmem_def" -lt "$default_buf" ]; then
      printf 'net.core.rmem_default = %s\n' "$default_buf"
    fi
    if [ "$cur_wmem_def" -lt "$default_buf" ]; then
      printf 'net.core.wmem_default = %s\n' "$default_buf"
    fi
    if [ "$cur_udp_rmin" -lt 16384 ]; then
      printf 'net.ipv4.udp_rmem_min = 16384\n'
    fi
    if [ "$cur_udp_wmin" -lt 16384 ]; then
      printf 'net.ipv4.udp_wmem_min = 16384\n'
    fi
    # —— 通用 TCP 队列、连接超时与跨网路径优化（与 BBR 解耦，无 BBR 时仍生效） ——
    printf 'net.ipv4.tcp_slow_start_after_idle = 0\n'
    printf 'net.ipv4.tcp_rmem = 4096 87380 %s\n' "$tcp_max_buf"
    printf 'net.ipv4.tcp_wmem = 4096 131072 %s\n' "$tcp_max_buf"
    printf 'net.ipv4.tcp_notsent_lowat = 131072\n'
    printf 'net.ipv4.tcp_fin_timeout = 30\n'
    printf 'net.ipv4.tcp_keepalive_time = 1200\n'
    printf 'net.ipv4.tcp_max_syn_backlog = 8192\n'
    printf 'net.core.somaxconn = 8192\n'
    printf 'net.core.netdev_max_backlog = 16384\n'
    printf 'net.ipv4.tcp_mtu_probing = 1\n'
    # 对齐 NaiveProxy 官方 Performance-Tuning 抗指纹建议，显式关闭 TCP Fast Open。
    printf 'net.ipv4.tcp_fastopen = 0\n'
    # —— BBR 拥塞控制（内核可用时启用） ——
    if [ "$bbr_available" = yes ]; then
      printf 'net.core.default_qdisc = fq\n'
      printf 'net.ipv4.tcp_congestion_control = bbr\n'
    fi
  } > "$tmp_conf"

  if ! chmod 644 "$tmp_conf" || ! mv -f -- "$tmp_conf" "$net_sysctl_file"; then
    rm -f -- "$tmp_conf"
    echo "警告：无法写入 $net_sysctl_file，已跳过系统网络调优。"
    return 0
  fi

  # 优先使用 -e 忽略旧内核不支持的个别键，兼容 procps 与 busybox sysctl
  sysctl -e -p "$net_sysctl_file" >/dev/null 2>&1 || sysctl -p "$net_sysctl_file" >/dev/null 2>&1

  if [ "$udp_raised" = yes ]; then
    echo "已调大 UDP/Socket 收发缓冲区至 $((udp_buf / 1024 / 1024))MiB（持久化于 $net_sysctl_file），提升 QUIC(Hysteria2/TUIC/HTTP3)吞吐。🚀"
  else
    echo "提示：UDP 缓冲区已不低于 $((udp_buf / 1024 / 1024))MiB，无需下调。"
  fi

  if [ "$bbr_available" = yes ]; then
    # 再次读取系统实时拥塞控制算法以验证是否真正启用成功
    local current_congestion_control
    current_congestion_control=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)
    if [ "${current_congestion_control}" = "bbr" ]; then
      echo "TCP BBR 拥塞控制及系统网络栈自适应优化已成功应用（$net_sysctl_file）！🚀"
    else
      echo "警告：网络参数配置已写入 $net_sysctl_file，但 BBR 实时加载失败，可能处于受限虚拟化环境。😿"
    fi
  else
    echo "提示：已应用通用 TCP/UDP 网络栈优化，但当前 VPS 内核不支持 BBR 模块，建议升级内核后再开启 BBR 加速。😿"
  fi
}

get_reality_domain() {
  # 优先获取IP所在地理位置字符串，合并IPv4与IPv6位置
  local loc=""
  if [ -n "$v4dq" ]; then
    loc="$v4dq"
  elif [ -n "$v6dq" ]; then
    loc="$v6dq"
  fi

  local domains=""
  # 将位置信息转换为小写进行模糊匹配
  local loc_lower=$(echo "$loc" | tr '[:upper:]' '[:lower:]' 2>/dev/null)

  # 根据地理位置关键字分配最优伪装域名池
  case "$loc_lower" in
    *japan*|*jp*|*日本*|*tokyo*)
      domains="www.lovelive-anime.jp www.sony.co.jp www.nintendo.co.jp www.line.me"
      ;;
    *singapore*|*sg*|*新加坡*|*hong*|*hk*|*香港*|*taiwan*|*tw*|*台湾*|*korea*|*kr*|*韩国*|*asia*|*亚洲*)
      domains="www.samsung.com www.asus.com www.lazada.com www.hkex.com.hk"
      ;;
    *germany*|*de*|*德国*|*united*kingdom*|*uk*|*gb*|*英国*|*france*|*fr*|*法国*|*netherlands*|*nl*|*荷兰*|*europe*|*欧洲*|*italy*|*it*|*意大利*|*spain*|*es*|*西班牙*|*spotify*|*ikea*|*bmw*)
      domains="www.pepsico.com www.spotify.com www.ikea.com www.bmw.com"
      ;;
    *united*states*|*us*|*美国*|*america*)
      domains="www.apple.com images.apple.com www.microsoft.com www.nvidia.com www.intel.com"
      ;;
    *)
      # 默认兜底域名池（选取全球大厂CDN良好支持的静态节点）
      domains="www.apple.com images.apple.com www.microsoft.com www.pepsico.com"
      ;;
  esac

  # 在选定的域名池中随机挑选一个
  if command -v shuf >/dev/null 2>&1; then
    echo "$domains" | tr ' ' '\n' | shuf -n 1
  else
    # 极精简系统回退方案，使用当前微秒/秒与进程PID哈希得到伪随机数
    local rand_num=$(date +%s%N 2>/dev/null | cut -c 9-15)
    [ -z "$rand_num" ] && rand_num=42
    local count=0
    for d in $domains; do count=$((count + 1)); done
    local idx=$(( (rand_num % count) + 1 ))
    local curr=1
    for d in $domains; do
      if [ $curr -eq $idx ]; then
        echo "$d"
        break
      fi
      curr=$((curr + 1))
    done
  fi
}

#============================================================
# [第1段] 环境初始化：解析用户传入的协议变量，校验运行前提
#------------------------------------------------------------
# 🎯 架构维护提示与变量数据流向：
# 1. xvcdnpt/xvcdn 关联超旗舰 CDN 节点 (VLESSenc+XHTTP+TLS+Vision+Finalmask)
#    - 数据流向：Xray/Sing-box Inbound 配置文件装配 -> 终端大卡片打印 -> 客户端订阅
# 2. xvargopt/xvargo 关联超旗舰 Argo 隧道节点 (VLESSenc+XHTTP+TLS+Vision+Finalmask)
#    - 数据流向：后台拉起 cloudflared 进程 -> 本地 Xray/Sing-box Inbound 隧道接收
# 3. subpt/subid/sub 关联 Clash/Mihomo 本地加密 Web 订阅分发服务
#    - 关联逻辑：在 Xray/Sing-box 中增量装配 TLS 卸载 Inbound 反代本地 127.0.0.1 上的 Web 服务
#============================================================
export LANG=en_US.UTF-8
# 系统级 IP 栈策略只接受四个精确值。未设置代表保持现状；显式空值代表取消受管策略并恢复原状态。
# 语法校验必须早于依赖安装和任何系统写入，避免拼写错误时仍改变 VPS。
ipv_request_set=no
ipv_request_mode=''
case "$1" in
  ''|rep)
    [ -z "${ipv+x}" ] || ipv_request_set=yes
    ipv_request_mode="${ipv-}"
    case "$ipv_request_mode" in
      ''|4|6|'4;6'|'6;4') ;;
      *)
        echo "错误：ipv 仅支持 4、6、\"4;6\"、\"6;4\"；未设置表示保持，ipv= 表示恢复原状态。"
        exit 1
        ;;
    esac
    ;;
esac
# 每次调用从公开协议参数推导内部标志，不继承父进程中的中间状态、缓存或临时路径。
vlp='' vmp='' vwp='' vmag='' hyp='' xhyp='' tup='' xhp='' vxp='' anp='' ssp='' arp='' sop='' wap='' xicp='' xdrp='' xvcdn='' xvargo='' mierup=''
tls_cert_ready=no tls_cert_file='' tls_key_file='' tls_cert_source='' tls_caddy_reuse_notice_shown=no
rep_mode='' rep_transaction_active=no rep_backup_dir='' rep_ip_policy_changed=no
rep_manage_certificate=no rep_old_has_subscription=no rep_manage_websbx=no rep_websbx_touched=no
rep_mita_cleanup_pending=no mieru_ufw_added_this_call=no upmita_target_version=''
rep_preserved_caddy=no rep_preserved_caddy_running=no rep_preserved_naive_domain=''
ip_policy_recovery_only=no ip_policy_applied_source=''
secondary_prepared='' secondary_need_singbox=no secondary_bridge_required=no secondary_mita_backend=none naive_secondary_port=''
HOPPING_INITED='' HOPPING_RESTORE_ONLY=no
v4v6_ip_probed='' v4v6_geo_probed='' v4v6_probed='' v4_geo_ipsb_src='' v6_geo_ipsb_src='' agsbx_subsec_sleep=''
mieru_inputs_configured=no mieru_port_preset=no mieru_user_preset=no mieru_pass_preset=no mieru_transport_preset=no
port_plan_file='' argo_persistent_mode=none argo_active_temp_domain='' subscription_core='' sxname=''
subscription_pending_kind='' subscription_pending_token='' subscription_pending_mode='' subscription_pending_format=''
subscription_pending_auth_sha256='' subscription_pending_jhsub_sha256='' subscription_pending_clmi_sha256=''
[ -z "${vlpt+x}" ] || vlp=yes
[ -z "${vmpt+x}" ] || { vmp=yes; vmag=yes; }
[ -z "${vwpt+x}" ] || { vwp=yes; vmag=yes; }
[ -z "${shypt+x}" ] || hyp=yes
[ -z "${xhypt+x}" ] || xhyp=yes
[ -z "${tupt+x}" ] || tup=yes
[ -z "${xhpt+x}" ] || xhp=yes
[ -z "${vxpt+x}" ] || vxp=yes
[ -z "${anpt+x}" ] || anp=yes
[ -z "${sspt+x}" ] || ssp=yes
[ -z "${arpt+x}" ] || arp=yes
[ -z "${sopt+x}" ] || sop=yes
[ -z "${warp+x}" ] || wap=yes
[ -z "${xdns+x}" ] || xdns=yes
[ -z "${xdnspt+x}" ] || xdns=yes
[ -z "${xicmp+x}" ] || xicp=yes
[ -z "${xicmppt+x}" ] || xicp=yes
[ -z "${xdrive+x}" ] || xdrp=yes
[ -z "${xvcdnpt+x}" ] || xvcdn=yes
case "${mieru:-}" in
  y|Y|yes|YES|1|true|TRUE) mierup=yes ;;
  ''|n|N|no|NO|0|false|FALSE) ;;
  *) echo "错误：mieru 开关仅支持 y/yes/1 或 n/no/0。"; exit 1 ;;
esac
[ -z "${mierupt+x}" ] || { mierup=yes; mieru_port_preset=yes; }
if [ -n "${mierurange:-}" ]; then mierup=yes; mieru_port_preset=yes; fi
[ -z "${mieruuser+x}" ] || mieru_user_preset=yes
[ -z "${mierupass+x}" ] || mieru_pass_preset=yes
[ -z "${mierutrans+x}" ] || mieru_transport_preset=yes
# vmag 是"存在可走 Argo 隧道的协议"总开关，决定第8段是否拉起 cloudflared。
# 此前仅 vmpt/vwpt 置位，导致单独设 xvargopt+argo=xvargopt 时隧道被静默跳过；补齐 xvargo。
[ -z "${xvargopt+x}" ] || { xvargo=yes; vmag=yes; }
case "$1" in
  ''|rep) validate_xray_options || exit 1 ;;
  del|list|status|stats|top|check|env|update|res|cert|start|stop|restart|reload|upx|ups|upm|upmita|downx|downs|__cert_renew|__cert_reload|__restore_hops) ;;
  *) echo "错误：未知命令 $1，请使用 agsbx help。"; exit 1 ;;
esac
# 布尔开关 sub 归一化：仅 sub=y/yes/1 视为显式启用，其余值或空/未设一律=关闭，统一规范（禁用 sub=on 之类写法）。
# subpt/subid 一旦设值仍视为启用；subauth=yes 或非空 subpass 也启用订阅。
case "${sub:-}" in y|yes|1) sub=yes ;; *) sub='' ;; esac
[ -z "${subpt+x}" ] || sub=yes
[ -z "${subid+x}" ] || sub=yes
subauth_requested=no
if [ "${subauth+x}" = x ]; then
  subauth_requested=yes
  case "$1" in ''|rep) ;; *) echo "错误：subauth 仅用于初次部署或 rep；管理操作只使用已保存的密码保护开关。"; exit 1 ;; esac
  case "$subauth" in
    y|yes|1) subauth=yes ;;
    n|no|0) subauth=no ;;
    *) echo "错误：subauth 仅支持 y/yes/1 或 n/no/0，不可为空。"; exit 1 ;;
  esac
else
  subauth=no
fi
subpass=${subpass:-''}
if [ -n "$subpass" ]; then
  case "$1" in ''|rep) ;; *) echo "错误：subpass 仅用于初次部署或 rep 发布订阅；管理操作不会替换订阅密码。"; exit 1 ;; esac
  if [ "$subauth_requested" = yes ] && [ "$subauth" = no ]; then
    echo "错误：subauth 关闭时不能同时指定 subpass。"; exit 1
  fi
  valid_subscription_password "$subpass" || { echo "错误：subpass 仅支持 16-128 位字母、数字或 . _ ~ -。"; exit 1; }
  [ "$subpass" != "${subid:-}" ] || { echo "错误：订阅密码必须与订阅路径 Token 不同。"; exit 1; }
  subauth=yes
fi
[ "$subauth" != yes ] || sub=yes
if agsbx_installed || agsbx_running; then
if [ -z "$1" ] && { [ -n "$subpass" ] || [ "$subauth_requested" = yes ]; }; then
  echo "错误：已有部署的无参数调用仅展示状态，不会修改订阅密码保护；请带完整部署参数使用 agsbx rep。"
  exit 1
fi
if [ "$1" = "rep" ]; then
[ -n "$naive" ] || [ "$mierup" = yes ] || [ "$vwp" = yes ] || [ "$sop" = yes ] || [ "$vxp" = yes ] || [ "$ssp" = yes ] || [ "$vlp" = yes ] || [ "$vmp" = yes ] || [ "$hyp" = yes ] || [ "$tup" = yes ] || [ "$xhp" = yes ] || [ "$anp" = yes ] || [ "$arp" = yes ] || [ "$xhyp" = yes ] || [ "$xdns" = yes ] || [ "$xicp" = yes ] || [ "$xdrp" = yes ] || [ "$xvcdn" = yes ] || [ "$xvargo" = yes ] || { echo "提示：rep重置协议时，请在脚本前至少设置一个协议变量哦! 💣"; exit 1; }
fi
else
if ! { [ "$1" = "del" ] || [ "$1" = cert ] || [ "$1" = __cert_renew ] || [ "$1" = check ] || [ "$1" = env ] || [ -n "$naive" ] || [ "$mierup" = yes ] || [ "$vwp" = yes ] || [ "$sop" = yes ] || [ "$vxp" = yes ] || [ "$ssp" = yes ] || [ "$vlp" = yes ] || [ "$vmp" = yes ] || [ "$hyp" = yes ] || [ "$tup" = yes ] || [ "$xhp" = yes ] || [ "$anp" = yes ] || [ "$arp" = yes ] || [ "$xhyp" = yes ] || [ "$xdns" = yes ] || [ "$xicp" = yes ] || [ "$xdrp" = yes ] || [ "$xvcdn" = yes ] || [ "$xvargo" = yes ]; }; then
  if [ -z "$1" ] && [ "$ipv_request_set" = yes ] && [ -z "$ipv_request_mode" ] && [ -e "$HOME/agsbx/ip_policy" ]; then
    ip_policy_recovery_only=yes
  else
    echo "提示：未安装airgosbx脚本，请在脚本前至少设置一个协议变量哦！💣"; exit 1
  fi
fi
fi
uuid=${uuid:-''}
obfs_pass=${obfs_pass:-''}
export port_vl_re=${vlpt:-''}
export port_vm_ws=${vmpt:-''}
export port_vw=${vwpt:-''}
export port_hy2=${shypt:-''}
export port_xhy2=${xhypt:-''}
export port_tu=${tupt:-''}
export port_xh=${xhpt:-''}
export port_vx=${vxpt:-''}
export port_an=${anpt:-''}
export port_ar=${arpt:-''}
export port_ss=${sspt:-''}
export port_so=${sopt:-''}
export port_xdns=53
export xdnsym=${xdnsym:-''}
export xdnsres=${xdnsres:-'8.8.8.8:53'}
export port_xvcdn=${xvcdnpt:-''}
export port_xvargo=${xvargopt:-''}
export port_mieru=${mierupt:-''}
mieru_port_range=${mierurange:-''}
mieru_port_range=$(printf '%s' "$mieru_port_range" | tr -d '[:space:]' | tr ':' '-')
export subpt=${subpt:-''}
subid=${subid:-''}
export ym_vl_re=${reym:-''}
export cdnym=${cdnym:-''}
export argo=${argo:-''}
export ARGO_DOMAIN=${agn:-''}
ARGO_AUTH=${agk:-''}
export -n ARGO_AUTH 2>/dev/null || true
unset agk
export ippz=${ippz:-''}
export warp=${warp:-''}
secp=${secp:-''}
securl=${securl:-''}
secuot=${secuot:-off}
export name=${name:-''}
export alns=${alns:-''}
export acmemode=${acmemode:-''}
export acmeca=${acmeca:-''}
export certip=${certip:-''}
export certym=${certym:-''}
export certwild=${certwild:-''}
export certcrt=${certcrt:-''}
export certkey=${certkey:-''}
export acmem=${acmem:-''}
export acmetimeout=${acmetimeout:-''}
zerossl_eab_kid=${zerossl_eab_kid:-''}
zerossl_eab_hmac=${zerossl_eab_hmac:-''}
sslcom_eab_kid=${sslcom_eab_kid:-''}
sslcom_eab_hmac=${sslcom_eab_hmac:-''}
export certdns=${certdns:-''}
export shyjpt=${shyjpt:-''}
export xhyjpt=${xhyjpt:-''}
export hyjpt=${hyjpt:-''}
mieruuser=${mieruuser:-''}
mierupass=${mierupass:-''}
mierutrans=${mierutrans:-tcp}
case "$mierutrans" in
  tcp|TCP) mieru_protocol=TCP ;;
  udp|UDP) mieru_protocol=UDP ;;
  *)
    if [ "$mierup" = yes ]; then
      echo "错误：mierutrans 仅支持 tcp 或 udp。"
      exit 1
    fi
    mieru_protocol=TCP ;;
esac
mieru_mtu=$(printf '%s' "${mierumtu:-1400}" | tr -d '[:space:]')
[ -n "$mieru_mtu" ] || mieru_mtu=1400
case "$(printf '%s' "${mierumux:-low}" | tr 'A-Z' 'a-z' | tr -d '[:space:]')" in
  ''|low|multiplexing_low) mieru_mux=MULTIPLEXING_LOW ;;
  off|multiplexing_off) mieru_mux=MULTIPLEXING_OFF ;;
  middle|medium|multiplexing_middle) mieru_mux=MULTIPLEXING_MIDDLE ;;
  high|multiplexing_high) mieru_mux=MULTIPLEXING_HIGH ;;
  *)
    if [ "$mierup" = yes ]; then
      echo "错误：mierumux 仅支持 off、low、middle 或 high。"
      exit 1
    fi
    mieru_mux=MULTIPLEXING_LOW ;;
esac
case "$(printf '%s' "${mieruhs:-standard}" | tr 'A-Z' 'a-z' | tr -d '[:space:]')" in
  ''|standard|handshake_standard) mieru_hs=HANDSHAKE_STANDARD ;;
  no-wait|nowait|0rtt|0-rtt|handshake_no_wait) mieru_hs=HANDSHAKE_NO_WAIT ;;
  *)
    if [ "$mierup" = yes ]; then
      echo "错误：mieruhs 仅支持 standard 或 no-wait。"
      exit 1
    fi
    mieru_hs=HANDSHAKE_STANDARD ;;
esac
case "$(printf '%s' "${mieruunlock:-n}" | tr 'A-Z' 'a-z' | tr -d '[:space:]')" in
  ''|n|no|0|false) mieru_unlock=false ;;
  y|yes|1|true) mieru_unlock=true ;;
  *)
    if [ "$mierup" = yes ]; then
      echo "错误：mieruunlock 仅支持 y/yes/1 或 n/no/0。"
      exit 1
    fi
    mieru_unlock=false ;;
esac
case "$(printf '%s' "${mieruhint:-n}" | tr 'A-Z' 'a-z' | tr -d '[:space:]')" in
  ''|n|no|0|false) mieru_hint=false ;;
  y|yes|1|true) mieru_hint=true ;;
  *)
    if [ "$mierup" = yes ]; then
      echo "错误：mieruhint 仅支持 y/yes/1 或 n/no/0。"
      exit 1
    fi
    mieru_hint=false ;;
esac
mieru_idle_timeout=$(printf '%s' "${mieruidle:-}" | tr -d '[:space:]')

# 跳跃端口智能自适应回退：如果用户仅设置了全局 hyjpt 而未设置专属变量，
# 则自动将 hyjpt 分配给当前激活的对应内核。
# 专属变量 shyjpt/xhyjpt 一旦显式设置，则始终优先于全局 hyjpt。
if [ -n "$hyjpt" ]; then
  [ -z "$shyjpt" ] && [ "$hyp" = yes ] && shyjpt="$hyjpt"
  [ -z "$xhyjpt" ] && [ "$xhyp" = yes ] && xhyjpt="$hyjpt"
fi

#============================================================
# [第2段] 全局常量与帮助信息函数
#------------------------------------------------------------
# 🎯 架构说明：
# - 本大段定义了脚本基本版本号、帮助菜单展示函数 showmode()。
# - 关联性：由第 12 段（主入口流程决策）在检测到已有安装或用户输入无效协议时调用以展示帮助说明。
#============================================================
v46url="https://icanhazip.com"
# 默认安装、重置和更新 main 分支脚本；显式传入 agsbxurl 时仍允许覆盖默认来源。
agsbxurl="${agsbxurl:-https://raw.githubusercontent.com/hugobaum/sbxrago/refs/heads/main/airgosbx.sh}"
showmode(){
subsection "核心命令速查"
kv_row "主脚本："   "bash <(curl -Ls $agsbxurl)  或  bash <(wget -qO- $agsbxurl)" 12
kv_row "查看信息：" "agsbx list [full]（节点/订阅） ｜ agsbx status（资源/流量） ｜ agsbx check [basic|local|full]（环境）" 12
kv_row "重置维护：" "变量组 agsbx rep（重置） ｜ agsbx cert（证书维护）" 12
kv_row "脚本管理：" "agsbx update（更新脚本） ｜ agsbx del（卸载）" 12
kv_row "内核启停：" "agsbx start｜stop｜restart｜reload [xray｜sb｜caddy｜mita｜all]" 12
kv_row "内核版本：" "agsbx upx/ups/upm [版本]（升级） ｜ agsbx downx/downs <版本>（降级）" 12
kv_row "更多帮助：" "${C_YELLOW}agsbx cmds${C_RESET}（全部命令） ｜ ${C_YELLOW}agsbx vars${C_RESET}（全部变量） ｜ ${C_YELLOW}agsbx help${C_RESET}（完整帮助）" 12
note_line "修改型操作需要系统 flock；证书维护任务与部署操作互斥。"
note_line "rep 保留 Naive/Caddy 与全部证书，重建后请重新导入链接（SOCKS 凭据、传输路径与订阅令牌独立保存）。"
note_line "证书问题请使用 agsbx cert 维护，不要为此卸载重装。"
hr
echo
}
#============================================================
# [第3段] 启动信息输出、系统环境检测、依赖安装（顺序执行区）
#------------------------------------------------------------
# 🎯 架构说明：
# - 本大段处理启动的控制台文字渲染、自适应 VPS 架构识别 (amd64/arm64) 以及无人值守依赖静默补全。
# - 关联性：为后续第 4 段 (ACME证书 socat 依赖) 和第 10 段 (Web订阅 busybox httpd 依赖) 奠定系统级环境基础。
#============================================================
hr2
printf '  %s\n' "${C_BOLD}Airgosbx 小钢炮脚本 💣${C_RESET}"
hr
kv_row "项目地址：" "github.com/hugobaum/sbxrago" 12
kv_row "参考来源：" "yonggekkk/argosbx" 12
kv_row "当前版本：" "${AIRGOSBX_VERSION}" 12 "$C_GREEN"
hr2
hostname=$(uname -n)
op=$(cat /etc/redhat-release 2>/dev/null || cat /etc/os-release 2>/dev/null | grep -i pretty_name | cut -d \" -f2)
case $(uname -m) in
arm64|aarch64) cpu=arm64;;
amd64|x86_64) cpu=amd64;;
*) echo "目前脚本不支持$(uname -m)架构"; exit 1
esac
umask 077
argo_token_file="$HOME/agsbx/sbargotoken.log"
# 识别系统包管理器（只读，不修改系统）
detect_pkg_manager(){
  if command -v apt-get >/dev/null 2>&1; then echo apt
  elif command -v dnf >/dev/null 2>&1; then echo dnf
  elif command -v yum >/dev/null 2>&1; then echo yum
  elif command -v pacman >/dev/null 2>&1; then echo pacman
  elif command -v apk >/dev/null 2>&1; then echo apk
  elif command -v zypper >/dev/null 2>&1; then echo zypper
  fi
}

# 取某命令在当前包管理器下的包名（差异项分系处理，其余与命令同名）
dep_pkg_name(){
  local pm="$1" cmd="$2"
  case "$cmd" in
    ip|ss)   case "$pm" in dnf|yum) echo iproute ;; *) echo iproute2 ;; esac ;;
    pgrep)   case "$pm" in dnf|yum|pacman) echo procps-ng ;; *) echo procps ;; esac ;;
    crontab) case "$pm" in apt) echo cron ;; dnf|yum|pacman) echo cronie ;; zypper) echo cron ;; *) echo "" ;; esac ;;
    xz)      case "$pm" in apt) echo xz-utils ;; *) echo xz ;; esac ;;
    flock)   echo util-linux ;;
    busybox) case "$pm" in apk) echo busybox-extras ;; *) echo busybox ;; esac ;;
    sshd)    case "$pm" in pacman) echo openssh ;; *) echo openssh-server ;; esac ;;
    ssh)     case "$pm" in dnf|yum) echo openssh-clients ;; pacman|zypper) echo openssh ;; *) echo openssh-client ;; esac ;;
    *)       echo "$cmd" ;;
  esac
}

# 只读包缓存状态（不执行 apt update / dnf makecache / pacman -Sy / apk update）
PKG_CACHE_LOADED=no
PKG_CACHE_PM=""
PKG_CACHE_READY=unknown
PKG_CACHE_ROWS=""
deps_check_shown=no

pkg_cache_collect(){
  local pm="$1"; shift
  local raw="" line="" pkg="" inst="" cand="" state="" rc=0
  local rpm_inst="" pm_upd="" pac_inst="" pac_cand="" apk_upd="" zyp_upd="" cmp=""
  PKG_CACHE_PM="$pm"
  PKG_CACHE_READY=unknown
  PKG_CACHE_ROWS=""
  [ -n "$pm" ] || { PKG_CACHE_READY=none; return 0; }
  [ "$#" -gt 0 ] || return 0
  case "$pm" in
    apt)
      if find /var/lib/apt/lists -maxdepth 1 -type f -name '*_Packages*' 2>/dev/null | grep -q .; then
        PKG_CACHE_READY=yes
      else
        PKG_CACHE_READY=empty
      fi
      raw=$(LC_ALL=C apt-cache policy "$@" 2>/dev/null | awk '
        /^[^[:space:]][^:]*:$/ {
          if (pkg != "") print pkg "|" inst "|" cand
          pkg = $1; sub(/:$/, "", pkg); inst = ""; cand = ""
          next
        }
        /^[[:space:]]+Installed:/ {
          v = $2; if (v == "(none)") v = ""; inst = v; next
        }
        /^[[:space:]]+Candidate:/ {
          v = $2; if (v == "(none)") v = ""; cand = v; next
        }
        END { if (pkg != "") print pkg "|" inst "|" cand }
      ')
      while IFS='|' read -r pkg inst cand; do
        [ -n "$pkg" ] || continue
        if [ -z "$inst" ]; then
          state=not_installed
        elif [ "$PKG_CACHE_READY" != yes ] || [ -z "$cand" ]; then
          state=nocache
        elif [ "$inst" = "$cand" ]; then
          state=latest
        elif dpkg --compare-versions "$cand" gt "$inst" 2>/dev/null; then
          state=upgradable
        elif dpkg --compare-versions "$inst" gt "$cand" 2>/dev/null; then
          state=newer_local
        else
          state=latest
        fi
        PKG_CACHE_ROWS="${PKG_CACHE_ROWS}${pkg}|${inst}|${cand}|${state}
"
      done <<EOF
$raw
EOF
      ;;
    dnf|yum)
      rpm_inst=$(rpm -q --qf '%{NAME}|%{VERSION}-%{RELEASE}\n' "$@" 2>/dev/null | grep -v 'is not installed')
      pm_upd=$(LC_ALL=C "$pm" -C -q check-update "$@" 2>/dev/null)
      rc=$?
      if [ "$rc" = 0 ] || [ "$rc" = 100 ]; then
        PKG_CACHE_READY=yes
      else
        PKG_CACHE_READY=empty
        pm_upd=""
      fi
      pm_upd=$(printf '%s\n' "$pm_upd" | awk '
        /^(Obsoleting|Security:)/ { exit }
        NF >= 3 && $1 ~ /\./ {
          n = $1; sub(/\.[^.]+$/, "", n)
          print n "|" $2
        }
      ')
      for pkg in "$@"; do
        inst=$(printf '%s\n' "$rpm_inst" | awk -F'|' -v p="$pkg" '$1==p{print $2; exit}')
        cand=$(printf '%s\n' "$pm_upd" | awk -F'|' -v p="$pkg" '$1==p{print $2; exit}')
        if [ -z "$inst" ]; then
          state=not_installed
        elif [ -n "$cand" ]; then
          state=upgradable
        elif [ "$PKG_CACHE_READY" = yes ]; then
          state=latest
        else
          state=nocache
        fi
        PKG_CACHE_ROWS="${PKG_CACHE_ROWS}${pkg}|${inst}|${cand}|${state}
"
      done
      ;;
    pacman)
      if ls /var/lib/pacman/sync/*.db >/dev/null 2>&1; then
        PKG_CACHE_READY=yes
      else
        PKG_CACHE_READY=empty
      fi
      pac_inst=$(pacman -Q "$@" 2>/dev/null)
      if [ "$PKG_CACHE_READY" = yes ]; then
        pac_cand=$(LC_ALL=C pacman -Si "$@" 2>/dev/null | awk '
          /^Name[[:space:]]*:/ { n=$NF; next }
          /^Version[[:space:]]*:/ { if (n != "") { print n "|" $NF; n="" } }
        ')
      fi
      for pkg in "$@"; do
        inst=$(printf '%s\n' "$pac_inst" | awk -v p="$pkg" '$1==p{print $2; exit}')
        cand=$(printf '%s\n' "$pac_cand" | awk -F'|' -v p="$pkg" '$1==p{print $2; exit}')
        if [ -z "$inst" ]; then
          state=not_installed
        elif [ "$PKG_CACHE_READY" != yes ] || [ -z "$cand" ]; then
          state=nocache
        elif [ "$inst" = "$cand" ]; then
          state=latest
        else
          cmp=$(command vercmp "$cand" "$inst" 2>/dev/null || echo 0)
          if [ "${cmp:-0}" -gt 0 ] 2>/dev/null; then
            state=upgradable
          elif [ "${cmp:-0}" -lt 0 ] 2>/dev/null; then
            state=newer_local
          else
            state=latest
          fi
        fi
        PKG_CACHE_ROWS="${PKG_CACHE_ROWS}${pkg}|${inst}|${cand}|${state}
"
      done
      ;;
    apk)
      apk_upd=$(apk version -l '<' 2>/dev/null)
      if ls /var/cache/apk/APKINDEX* /etc/apk/cache/APKINDEX* >/dev/null 2>&1 || [ -n "$apk_upd" ]; then
        PKG_CACHE_READY=yes
      else
        PKG_CACHE_READY=empty
      fi
      for pkg in "$@"; do
        inst=$(apk info -v "$pkg" 2>/dev/null | head -n1)
        case "$inst" in
          "${pkg}-"*) inst="${inst#${pkg}-}" ;;
          *) inst="" ;;
        esac
        cand=$(printf '%s\n' "$apk_upd" | awk -v p="${pkg}-" 'index($1, p) == 1 { print $NF; exit }')
        if [ -z "$inst" ]; then
          state=not_installed
        elif [ -n "$cand" ]; then
          state=upgradable
        elif [ "$PKG_CACHE_READY" = yes ]; then
          state=latest
        else
          state=nocache
        fi
        PKG_CACHE_ROWS="${PKG_CACHE_ROWS}${pkg}|${inst}|${cand}|${state}
"
      done
      ;;
    zypper)
      rpm_inst=$(rpm -q --qf '%{NAME}|%{VERSION}-%{RELEASE}\n' "$@" 2>/dev/null | grep -v 'is not installed')
      zyp_upd=$(LC_ALL=C zypper --no-refresh -q list-updates 2>/dev/null)
      rc=$?
      if [ "$rc" = 0 ]; then
        PKG_CACHE_READY=yes
        zyp_upd=$(printf '%s\n' "$zyp_upd" | awk -F'|' '
          NF >= 5 {
            n=$3; v=$5
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", n)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
            if (n != "" && n != "Name" && v != "" && v != "Available Version") print n "|" v
          }
        ')
      else
        PKG_CACHE_READY=empty
        zyp_upd=""
      fi
      for pkg in "$@"; do
        inst=$(printf '%s\n' "$rpm_inst" | awk -F'|' -v p="$pkg" '$1==p{print $2; exit}')
        cand=$(printf '%s\n' "$zyp_upd" | awk -F'|' -v p="$pkg" '$1==p{print $2; exit}')
        if [ -z "$inst" ]; then
          state=not_installed
        elif [ -n "$cand" ]; then
          state=upgradable
        elif [ "$PKG_CACHE_READY" = yes ]; then
          state=latest
        else
          state=nocache
        fi
        PKG_CACHE_ROWS="${PKG_CACHE_ROWS}${pkg}|${inst}|${cand}|${state}
"
      done
      ;;
  esac
}

pkg_cache_lookup(){
  local pkg="$1"
  [ -n "$pkg" ] || return 1
  printf '%s' "$PKG_CACHE_ROWS" | awk -F'|' -v p="$pkg" '$1==p{print; exit}'
}

ensure_pkg_cache_loaded(){
  [ "$PKG_CACHE_LOADED" = yes ] && return 0
  PKG_CACHE_LOADED=yes
  local pm="" cmd="" pkg="" pkgs=""
  pm=$(detect_pkg_manager)
  [ -n "$pm" ] || { PKG_CACHE_PM=""; PKG_CACHE_READY=none; PKG_CACHE_ROWS=""; return 0; }
  for cmd in openssl curl wget socat iptables unzip tar xz ip pgrep crontab flock busybox sshd ssh; do
    pkg=$(dep_pkg_name "$pm" "$cmd")
    [ -z "$pkg" ] && [ "$pm" = apk ] && [ "$cmd" = crontab ] && pkg=busybox
    [ -n "$pkg" ] || continue
    case " $pkgs " in *" $pkg "*) ;; *) pkgs="${pkgs:+$pkgs }$pkg" ;; esac
  done
  # shellcheck disable=SC2086
  pkg_cache_collect "$pm" $pkgs
}

dep_cmd_version(){
  local cmd="$1" out="" bb_bin=""
  case "$cmd" in
    openssl)  out=$(openssl version 2>/dev/null | awk 'NR==1{print $2; exit}') ;;
    curl)     out=$(curl --version 2>/dev/null | awk 'NR==1{print $2; exit}') ;;
    wget)     out=$(wget --version 2>/dev/null | awk 'NR==1{for(i=1;i<=NF;i++) if($i~/^[0-9]+\.[0-9]+/){print $i; exit}}') ;;
    socat)    out=$(socat -V 2>/dev/null | awk '/socat version/{print $3; exit}') ;;
    iptables) out=$(iptables --version 2>/dev/null | awk 'NR==1{print $2; exit}') ;;
    unzip)    out=$(unzip -v 2>/dev/null | awk 'NR==1{print $2; exit}') ;;
    tar)      out=$(tar --version 2>/dev/null | awk 'NR==1{print $NF; exit}') ;;
    xz)       out=$(xz --version 2>/dev/null | awk 'NR==1{print $NF; exit}') ;;
    ip)       out=$(ip -V 2>/dev/null | awk 'NR==1{sub(/^iproute2-/,"",$NF); print $NF; exit}') ;;
    ss)       out=$(ss -V 2>/dev/null | awk 'NR==1{sub(/^iproute2-/,"",$NF); print $NF; exit}') ;;
    pgrep)    out=$(pgrep -V 2>/dev/null | awk 'NR==1{print $NF; exit}') ;;
    crontab)  out=$(crontab -V 2>/dev/null | awk 'NR==1{for(i=1;i<=NF;i++) if($i~/^[0-9]+\.[0-9]+/){print $i; exit}}') ;;
    flock)    out=$(flock --version 2>/dev/null | awk 'NR==1{print $NF; exit}') ;;
    busybox)
      bb_bin=$(subscription_http_binary 2>/dev/null || command -v busybox 2>/dev/null || true)
      [ -n "$bb_bin" ] && out=$("$bb_bin" --help 2>/dev/null | awk 'NR==1{print $2; exit}')
      ;;
  esac
  printf '%s' "$out"
}

dep_pkg_update_note(){
  local state="$1" cand="$2"
  case "$state" in
    upgradable)  printf '%s' "${C_YELLOW}可更新 -> ${cand}${C_RESET}" ;;
    latest)      printf '%s' "当前源最新" ;;
    newer_local) printf '%s' "高于本地源版本" ;;
    nocache)     printf '%s' "本地源缓存未就绪" ;;
    *)           printf '%s' "版本状态未知" ;;
  esac
}

show_deps_check(){
  local mode="${1:-readonly}" pm="" has_curl=no has_wget=no
  local missing_req_count=0 missing_req_list="" upgradable_count=0 upgradable_list="" upgradable_seen=" "
  local entry="" label="" cmd="" req="" pkg="" rec="" p_name="" inst="" cand="" state=""
  local present=no ver="" status_txt="" miss_detail="" bb_httpd=no
  deps_check_shown=yes
  ensure_pkg_cache_loaded
  pm="$PKG_CACHE_PM"
  command -v curl >/dev/null 2>&1 && has_curl=yes
  command -v wget >/dev/null 2>&1 && has_wget=yes
  subscription_http_binary >/dev/null 2>&1 && bb_httpd=yes

  subsection "脚本依赖检测"
  printf '  %s       %s         %s           %s\n' \
    "${C_CYAN}依赖${C_RESET}" "${C_CYAN}软件包${C_RESET}" "${C_CYAN}当前版本${C_RESET}" "${C_CYAN}状态 / 更新${C_RESET}"
  printf '  %s\n' "${C_DIM}---------- -------------- ------------------ ----------------------------${C_RESET}"

  for entry in \
    "openssl:openssl:req" \
    "curl:curl:http" \
    "wget:wget:http" \
    "socat:socat:req" \
    "iptables:iptables:req" \
    "unzip:unzip:req" \
    "tar:tar:req" \
    "xz:xz:req" \
    "ip / ss:ip:ipss" \
    "pgrep:pgrep:req" \
    "crontab:crontab:req" \
    "flock:flock:req" \
    "busybox:busybox:sub"; do
    IFS=: read -r label cmd req <<< "$entry"
    pkg=$(dep_pkg_name "$pm" "$cmd")
    [ -z "$pkg" ] && [ "$pm" = apk ] && [ "$cmd" = crontab ] && pkg=busybox
    rec=$(pkg_cache_lookup "$pkg")
    p_name=""; inst=""; cand=""; state=""
    [ -n "$rec" ] && IFS='|' read -r p_name inst cand state <<< "$rec"

    present=no; miss_detail=""; ver=""
    case "$req" in
      ipss)
        if command -v ip >/dev/null 2>&1 && command -v ss >/dev/null 2>&1; then
          present=yes
          ver=$(dep_cmd_version ip)
          [ -n "$ver" ] || ver=$(dep_cmd_version ss)
        elif command -v ip >/dev/null 2>&1; then
          miss_detail="缺少 ss"
        elif command -v ss >/dev/null 2>&1; then
          miss_detail="缺少 ip"
        fi
        ;;
      sub)
        if [ "$bb_httpd" = yes ]; then
          present=yes
          ver=$(dep_cmd_version busybox)
        elif command -v busybox >/dev/null 2>&1; then
          present=no
          ver=$(dep_cmd_version busybox)
          miss_detail="缺少 httpd applet"
        fi
        ;;
      *)
        if command -v "$cmd" >/dev/null 2>&1; then
          present=yes
          ver=$(dep_cmd_version "$cmd")
        fi
        ;;
    esac
    [ -n "$ver" ] || ver="$inst"
    if [ "$present" = yes ]; then
      [ -n "$ver" ] || ver="installed"
      case "$state" in
        upgradable)
          status_txt="${C_YELLOW}已安装 · 可更新 -> ${cand}${C_RESET}"
          if [ -n "$pkg" ]; then
            case "$upgradable_seen" in *" $pkg "*) ;; *)
              upgradable_seen="${upgradable_seen}${pkg} "
              upgradable_count=$((upgradable_count + 1))
              upgradable_list="${upgradable_list:+$upgradable_list, }$pkg"
            ;; esac
          fi
          ;;
        latest)      status_txt="${C_GREEN}已安装${C_RESET}（当前源最新）" ;;
        newer_local) status_txt="${C_GREEN}已安装${C_RESET}（高于本地源版本）" ;;
        nocache)     status_txt="${C_GREEN}已安装${C_RESET}（本地源缓存未就绪）" ;;
        *)           status_txt="${C_GREEN}已安装${C_RESET}" ;;
      esac
      if [ "$req" = sub ]; then
        status_txt="${status_txt} ${C_DIM}[含 httpd]${C_RESET}"
      fi
    else
      [ -n "$ver" ] || ver="-"
      if [ "$req" = http ] && { { [ "$cmd" = curl ] && [ "$has_wget" = yes ]; } || { [ "$cmd" = wget ] && [ "$has_curl" = yes ]; }; }; then
        local alt_http="wget"
        [ "$cmd" = wget ] && alt_http="curl"
        status_txt="${C_DIM}未安装（可选，已有 ${alt_http} 替代）${C_RESET}"
      elif [ "$req" = http ] && [ "$cmd" = wget ] && [ "$has_curl" != yes ]; then
        status_txt="${C_DIM}未安装（与 curl 二选一）${C_RESET}"
      elif [ "$req" = sub ] && [ "$sub" != yes ]; then
        if [ -n "$miss_detail" ]; then
          status_txt="${C_DIM}未就绪（${miss_detail}；仅启用 sub=y 需要）${C_RESET}"
        else
          status_txt="${C_DIM}未安装（仅启用 sub=y 订阅时需要）${C_RESET}"
        fi
      else
        missing_req_count=$((missing_req_count + 1))
        missing_req_list="${missing_req_list:+$missing_req_list, }${label}${pkg:+($pkg)}"
        if [ -n "$miss_detail" ]; then
          status_txt="${C_RED}缺失${C_RESET}（${miss_detail}${pkg:+；需 ${pkg}}${cand:+，源版本 $cand}）"
        else
          status_txt="${C_RED}缺失${C_RESET}（${pkg:+需安装 ${pkg}}${cand:+，源版本 $cand}）"
        fi
      fi
    fi
    printf '  %-10s %-14s %-18s %s\n' "$label" "${pkg:--}" "$ver" "$status_txt"
  done

  echo
  if [ "$missing_req_count" -gt 0 ]; then
    if [ "$mode" = deploy ]; then
      note_line "检测到 ${missing_req_count} 项必需依赖缺失：${missing_req_list}，将由后续安装步骤按需补齐。"
    else
      warn_line "缺失 ${missing_req_count} 项必需依赖：${missing_req_list}（当前为只读检测，未执行安装）。"
    fi
  else
    note_line "全部必需依赖已就绪。"
  fi
  if [ "$upgradable_count" -gt 0 ]; then
    warn_line "本地软件源缓存显示 ${upgradable_count} 项依赖包存在更新：${upgradable_list}。"
  fi
  if [ -z "$pm" ]; then
    note_line "未识别系统包管理器，仅检测命令存在性与二进制版本。"
  elif [ "$PKG_CACHE_READY" = empty ]; then
    note_line "系统包管理器（${pm}）本地源缓存未初始化，无法判断是否可更新（只读检测不会自动刷新缓存）。"
  else
    note_line "更新检查基于系统包管理器（${pm}）本地缓存（只读，未联网刷新软件源，也未修改系统）。"
  fi
}

# 只读提取 OpenSSH 公钥文件中的算法类型（对 RSA/DSA 额外仅提取位数）；
# 绝不读取私钥，也不在管道之外保留或输出任何公钥本体、指纹或备注。
ssh_pubkey_file_types(){
  local file="$1" out=""
  [ -r "$file" ] && [ -s "$file" ] || return 0
  if command -v ssh-keygen >/dev/null 2>&1; then
    out=$(ssh-keygen -lf "$file" 2>/dev/null | awk '
      /^[0-9]+[[:space:]]+/ {
        bits = $1
        if (match($0, /\([^()]+\)[[:space:]]*$/)) {
          t = substr($0, RSTART + 1, RLENGTH - 2)
          sub(/[[:space:]]*$/, "", t)
          sub(/\)$/, "", t)
          if (t != "") print toupper(t) "|" bits
        }
      }
    ')
  fi
  if [ -z "$out" ]; then
    out=$(awk '
      /^[[:space:]]*($|#)/ { next }
      {
        if (match($0, /(^|[[:space:]])(sk-ssh-ed25519@openssh\.com|sk-ssh-ed25519-cert-v01@openssh\.com|ssh-ed25519-cert-v01@openssh\.com|ssh-ed25519|ssh-mldsa44-ed25519-cert-v01@openssh\.com|ssh-mldsa44-ed25519@openssh\.com|ssh-mldsa44-ed25519|ssh-rsa-cert-v01@openssh\.com|ssh-rsa|sk-ecdsa-sha2-nistp256@openssh\.com|sk-ecdsa-sha2-nistp256-cert-v01@openssh\.com|ecdsa-sha2-nistp(256|384|521)(-cert-v01@openssh\.com)?|ssh-dss(-cert-v01@openssh\.com)?)([[:space:]]|$)/)) {
          tok = substr($0, RSTART, RLENGTH)
          gsub(/^[[:space:]]+|[[:space:]]+$/, "", tok)
          if (tok == "ssh-ed25519") print "ED25519|0"
          else if (tok == "sk-ssh-ed25519@openssh.com") print "ED25519-SK|0"
          else if (tok == "ssh-ed25519-cert-v01@openssh.com") print "ED25519-CERT|0"
          else if (tok == "sk-ssh-ed25519-cert-v01@openssh.com") print "ED25519-SK-CERT|0"
          else if (tok ~ /^ssh-mldsa44-ed25519/) print "MLDSA44-ED25519|0"
          else if (tok == "ssh-rsa") print "RSA|0"
          else if (tok == "ssh-rsa-cert-v01@openssh.com") print "RSA-CERT|0"
          else if (tok ~ /^sk-ecdsa-/) print "ECDSA-SK|0"
          else if (tok ~ /^ecdsa-sha2-/) print "ECDSA|0"
          else if (tok ~ /^ssh-dss/) print "DSA|0"
        }
      }
    ' "$file" 2>/dev/null)
  fi
  [ -n "$out" ] && printf '%s\n' "$out"
}

ssh_format_pubkey_summary(){
  local raw="$1" with_counts="${2:-yes}"
  awk -F'|' -v wc="$with_counts" '
    NF >= 1 && $1 != "" {
      t = $1; b = ($2 + 0)
      lbl = tolower(t)
      tier = "legacy"
      if (t == "ED25519") { lbl = "ssh-ed25519"; tier = "rec" }
      else if (t == "ED25519-SK") { lbl = "ed25519-sk"; tier = "rec" }
      else if (t == "ED25519-CERT") { lbl = "ssh-ed25519-cert"; tier = "rec" }
      else if (t == "ED25519-SK-CERT") { lbl = "ed25519-sk-cert"; tier = "rec" }
      else if (t ~ /^MLDSA44-ED25519/) { lbl = "ssh-mldsa44-ed25519"; tier = "rec" }
      else if (t == "RSA" || t == "RSA-CERT") {
        lbl = (t == "RSA-CERT" ? "ssh-rsa-cert" : "ssh-rsa")
        if (b > 0) lbl = lbl "(" b "位)"
        tier = (b > 0 && b < 3072) ? "weak" : "legacy"
      }
      else if (t == "ECDSA" || t == "ECDSA-CERT") {
        lbl = (t == "ECDSA-CERT" ? "ecdsa-cert" : "ecdsa")
        tier = "legacy"
      }
      else if (t == "ECDSA-SK" || t == "ECDSA-SK-CERT") {
        lbl = "ecdsa-sk"; tier = "legacy"
      }
      else if (t == "DSA" || t == "DSA-CERT") {
        lbl = "ssh-dss(DSA)"; tier = "weak"
      }
      if (!(lbl in cnt)) order[++n] = lbl
      cnt[lbl]++
      if (tier == "rec") has_rec = 1
      else if (tier == "weak") has_weak = 1
      else has_legacy = 1
      total++
    }
    END {
      if (total == 0) exit
      out = ""
      for (i = 1; i <= n; i++) {
        k = order[i]
        item = (wc == "yes" ? k " × " cnt[k] : k)
        out = (out == "" ? item : out ", " item)
      }
      if (has_weak) grade = "weak"
      else if (has_rec && !has_legacy) grade = "all_rec"
      else if (has_rec && has_legacy) grade = "mixed_rec"
      else grade = "legacy_ok"
      print grade "|" total "|" out
    }
  ' <<EOF
$raw
EOF
}

show_crypto_ssh_check(){
  ensure_pkg_cache_loaded
  local pm="$PKG_CACHE_PM"
  local ossl_ver_raw="" ossl_ver="" ossl_pkg="" ossl_rec="" _p="" ossl_inst="" ossl_cand="" ossl_state=""
  local tls_groups="" matched_groups="" g=""
  local sshd_bin="" ssh_bin="" sshd_ver="" ssh_ver=""
  local sshd_pkg="" ssh_pkg="" sshd_rec="" ssh_rec="" sshd_inst="" sshd_cand="" sshd_state="" ssh_inst="" ssh_cand="" ssh_state=""
  local ssh_upd_parts="" sshd_cfg="" sshd_kex="" ssh_kex="" kex_src="" kex_scope="" ssh_keys="" ssh_pqc_note=""
  local auth_files="" auth_seen=" " auth_raw="" auth_entry="" auth_path="" auth_real="" auth_user="" auth_home=""
  local auth_res="" auth_grade="" auth_total="" auth_summary="" auth_verdict="" pq_key_hint=""
  local host_files="" host_seen=" " host_raw="" host_path="" host_real="" host_res="" _hg="" _ht="" host_summary=""

  subsection "OpenSSL 与 OpenSSH 检测"

  # 1) OpenSSL 检测
  ossl_pkg=$(dep_pkg_name "$pm" openssl)
  ossl_rec=$(pkg_cache_lookup "$ossl_pkg")
  [ -n "$ossl_rec" ] && IFS='|' read -r _p ossl_inst ossl_cand ossl_state <<< "$ossl_rec"
  if command -v openssl >/dev/null 2>&1; then
    ossl_ver_raw=$(openssl version 2>/dev/null | head -n1)
    ossl_ver=$(printf '%s' "$ossl_ver_raw" | awk '{print $1, $2}')
    kv_row "OpenSSL 版本：" "${ossl_ver:-已安装}${ossl_inst:+（软件包 ${ossl_pkg} ${ossl_inst}）}" 18
    if [ -n "$pm" ] && [ -n "$ossl_inst" ]; then
      kv_row "OpenSSL 更新：" "$(dep_pkg_update_note "$ossl_state" "$ossl_cand")${pm:+（${pm} 本地缓存）}" 18
    elif [ -n "$pm" ]; then
      kv_row "OpenSSL 更新：" "未匹配到 ${pm} 托管包（可能为手动编译）" 18 "$C_DIM"
    fi
    tls_groups=$(openssl list -tls-groups 2>/dev/null)
    for g in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024; do
      if printf '%s\n' "$tls_groups" | grep -qiE "(^|[^A-Za-z0-9])${g}([^A-Za-z0-9]|$)"; then
        matched_groups="${matched_groups:+$matched_groups, }$g"
      fi
    done
    if [ -n "$matched_groups" ]; then
      kv_row "OpenSSL 后量子：" "${C_GREEN}已支持 ✓${C_RESET}（${matched_groups}；可用于本机 TLS 1.3 后量子握手实测）" 18
    else
      kv_row "OpenSSL 后量子：" "${C_DIM}未支持后量子 TLS 组${C_RESET}（需 OpenSSL >= 3.5；不影响 Go 内核自身后量子加密）" 18
    fi
  else
    kv_row "OpenSSL 版本：" "${C_RED}未安装${C_RESET}${ossl_cand:+（源版本 ${ossl_cand}）}" 18
  fi

  # 2) OpenSSH 检测（sshd 服务端 + ssh 客户端）
  sshd_bin=$(command -v sshd 2>/dev/null || true)
  if [ -z "$sshd_bin" ]; then
    for g in /usr/sbin/sshd /sbin/sshd /usr/local/sbin/sshd; do
      [ -x "$g" ] && { sshd_bin="$g"; break; }
    done
  fi
  ssh_bin=$(command -v ssh 2>/dev/null || true)
  sshd_pkg=$(dep_pkg_name "$pm" sshd)
  ssh_pkg=$(dep_pkg_name "$pm" ssh)
  sshd_rec=$(pkg_cache_lookup "$sshd_pkg")
  [ -n "$sshd_rec" ] && IFS='|' read -r _p sshd_inst sshd_cand sshd_state <<< "$sshd_rec"
  ssh_rec=$(pkg_cache_lookup "$ssh_pkg")
  [ -n "$ssh_rec" ] && IFS='|' read -r _p ssh_inst ssh_cand ssh_state <<< "$ssh_rec"

  if [ -n "$sshd_bin" ]; then
    sshd_ver=$("$sshd_bin" -V 2>&1 | grep -m1 -oE 'OpenSSH_[^ ,]+')
    kv_row "OpenSSH 服务：" "${sshd_ver:-已安装}${sshd_inst:+（软件包 ${sshd_pkg} ${sshd_inst}）}" 18
  else
    kv_row "OpenSSH 服务：" "未检测到 sshd${sshd_cand:+（源版本 ${sshd_cand}）}" 18 "$C_DIM"
  fi

  if [ -n "$ssh_bin" ]; then
    ssh_ver=$("$ssh_bin" -V 2>&1 | grep -m1 -oE 'OpenSSH_[^ ,]+')
    kv_row "OpenSSH 客户端：" "${ssh_ver:-已安装}${ssh_inst:+（软件包 ${ssh_pkg} ${ssh_inst}）}" 18
  else
    kv_row "OpenSSH 客户端：" "未检测到 ssh${ssh_cand:+（源版本 ${ssh_cand}）}" 18 "$C_DIM"
  fi

  if [ -n "$pm" ]; then
    if [ -n "$sshd_inst" ]; then
      ssh_upd_parts="${sshd_pkg}: $(dep_pkg_update_note "$sshd_state" "$sshd_cand")"
    fi
    if [ -n "$ssh_inst" ] && [ "$ssh_pkg" != "$sshd_pkg" ]; then
      ssh_upd_parts="${ssh_upd_parts:+$ssh_upd_parts；}${ssh_pkg}: $(dep_pkg_update_note "$ssh_state" "$ssh_cand")"
    fi
    if [ -n "$ssh_upd_parts" ]; then
      kv_row "OpenSSH 更新：" "${ssh_upd_parts}（${pm} 本地缓存）" 18
    elif [ -n "$sshd_bin" ] || [ -n "$ssh_bin" ]; then
      kv_row "OpenSSH 更新：" "未匹配到 ${pm} 托管包（可能为手动编译）" 18 "$C_DIM"
    fi
  fi

  if [ -n "$sshd_bin" ] && is_root; then
    sshd_cfg=$("$sshd_bin" -T 2>/dev/null)
    sshd_kex=$(printf '%s\n' "$sshd_cfg" | awk '$1=="kexalgorithms"{print $2; exit}')
  fi
  if [ -n "$ssh_bin" ]; then
    ssh_kex=$("$ssh_bin" -Q kex 2>/dev/null | tr '\n' ',')
    ssh_keys=$("$ssh_bin" -Q key 2>/dev/null)
  fi

  local kex_status_prefix="推测支持"
  if [ -n "$sshd_kex" ]; then
    kex_src="$sshd_kex"
    kex_scope="sshd 生效配置已包含"
    kex_status_prefix="已配置 ✓"
  elif [ -n "$ssh_kex" ]; then
    kex_src="$ssh_kex"
    if [ -n "$sshd_bin" ] && ! is_root; then
      kex_scope="仅确认 ssh -Q kex 支持（查看 sshd 生效配置需 root）"
    else
      kex_scope="仅确认 ssh -Q kex 支持（未确认 sshd 生效配置）"
    fi
    kex_status_prefix="推测支持（未确认生效配置）"
  fi

  if [ -n "$kex_src" ]; then
    if printf '%s' "$kex_src" | grep -q 'mlkem768x25519-sha256'; then
      ssh_pqc_note="${C_GREEN}${kex_status_prefix}${C_RESET}（${kex_scope} mlkem768x25519-sha256 等 ML-KEM 混合算法；未做 SSH 握手实测）"
    elif printf '%s' "$kex_src" | grep -q 'sntrup761x25519-sha512'; then
      ssh_pqc_note="${C_GREEN}${kex_status_prefix}${C_RESET}（${kex_scope} sntrup761x25519-sha512；升级至 OpenSSH 10.0+ 可获 mlkem768x25519-sha256；未做握手实测）"
    elif [ -n "$sshd_kex" ] && printf '%s' "$ssh_kex" | grep -qE 'mlkem768x25519-sha256|sntrup761x25519-sha512'; then
      ssh_pqc_note="${C_YELLOW}未启用 ⚠${C_RESET}（OpenSSH 支持后量子 KEX，但 sshd 生效配置的 KexAlgorithms 未包含后量子算法）"
    else
      ssh_pqc_note="${C_YELLOW}未支持${C_RESET}（仅传统 KEX；建议升级 OpenSSH >= 9.0，推荐 >= 10.0）"
    fi
    kv_row "OpenSSH 后量子：" "$ssh_pqc_note" 18
  fi

  # 3) 检测本机实际配置的登录公钥类型（仅提取算法类型与 RSA 位数，绝不输出公钥内容/指纹/备注）
  if [ -n "$ssh_keys" ]; then
    if printf '%s\n' "$ssh_keys" | grep -qx 'ssh-mldsa44-ed25519'; then
      pq_key_hint="；本机 OpenSSH 10.6+ 已支持混合后量子密钥 ssh-mldsa44-ed25519"
    elif printf '%s\n' "$ssh_keys" | grep -qx 'ssh-mldsa44-ed25519@openssh.com'; then
      pq_key_hint="；当前版仅含实验性 mldsa44-ed25519@openssh.com，暂不建议生成"
    fi
  fi

  auth_user=$(id -un 2>/dev/null || echo root)
  auth_home="$HOME"
  if [ -n "$sshd_cfg" ]; then
    auth_files=$(printf '%s\n' "$sshd_cfg" | awk '$1=="authorizedkeysfile"{for(i=2;i<=NF;i++) if($i!="none") print $i}')
  fi
  [ -n "$auth_files" ] || auth_files=".ssh/authorized_keys
.ssh/authorized_keys2"

  while IFS= read -r auth_entry; do
    [ -n "$auth_entry" ] || continue
    auth_path="${auth_entry//%h/$auth_home}"
    auth_path="${auth_path//%u/$auth_user}"
    case "$auth_path" in
      *%*) continue ;;
      /*) ;;
      *) auth_path="${auth_home}/${auth_path}" ;;
    esac
    [ -r "$auth_path" ] && [ -s "$auth_path" ] || continue
    auth_real=$(readlink -f "$auth_path" 2>/dev/null || printf '%s' "$auth_path")
    case "$auth_seen" in *"|${auth_real}|"*) continue ;; esac
    auth_seen="${auth_seen}|${auth_real}|"
    auth_raw="${auth_raw}$(ssh_pubkey_file_types "$auth_path")
"
  done <<EOF
$auth_files
EOF

  # 若以 sudo 运行且 root 无授权公钥，仅回退检查当前 sudo 调用者的 authorized_keys
  if [ -z "$(printf '%s' "$auth_raw" | tr -d '[:space:]')" ] && is_root && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    auth_home=$(awk -F: -v u="$SUDO_USER" '$1==u{print $6; exit}' /etc/passwd 2>/dev/null)
    if [ -n "$auth_home" ] && [ -d "$auth_home" ]; then
      auth_user="$SUDO_USER"
      for auth_entry in "$auth_home/.ssh/authorized_keys" "$auth_home/.ssh/authorized_keys2"; do
        [ -r "$auth_entry" ] && [ -s "$auth_entry" ] || continue
        auth_real=$(readlink -f "$auth_entry" 2>/dev/null || printf '%s' "$auth_entry")
        case "$auth_seen" in *"|${auth_real}|"*) continue ;; esac
        auth_seen="${auth_seen}|${auth_real}|"
        auth_raw="${auth_raw}$(ssh_pubkey_file_types "$auth_entry")
"
      done
    fi
  fi

  auth_res=$(ssh_format_pubkey_summary "$auth_raw" yes)
  if [ -n "$auth_res" ]; then
    IFS='|' read -r auth_grade auth_total auth_summary <<< "$auth_res"
    case "$auth_grade" in
      all_rec)   auth_verdict="${C_GREEN}已配置${C_RESET} ${auth_summary}（已符合推荐类型 ✓${pq_key_hint}；仅统计类型，不输出公钥内容）" ;;
      mixed_rec) auth_verdict="${C_GREEN}已配置${C_RESET} ${auth_summary}（已含推荐类型 ✓，其余旧类型可按需清理${pq_key_hint}）" ;;
      legacy_ok) auth_verdict="${C_GREEN}已配置${C_RESET} ${auth_summary}（当前可用，后续新建建议优先 ssh-ed25519${pq_key_hint}）" ;;
      weak)      auth_verdict="${C_YELLOW}已配置${C_RESET} ${auth_summary}（含较弱或老旧密钥，建议更换为 ssh-ed25519）" ;;
    esac
    kv_row "OpenSSH 登录钥：" "$auth_verdict" 18
  elif [ -n "$sshd_bin" ] || [ -n "$ssh_bin" ]; then
    kv_row "OpenSSH 登录钥：" "${C_YELLOW}未检测到授权公钥${C_RESET}（${auth_user} 的 authorized_keys 为空或不存在；建议配置 ssh-ed25519 公钥登录）" 18
  fi

  # 4) 检测 VPS 主机公钥类型（仅读取 .pub 公钥算法类型，不触碰私钥）
  if [ -n "$sshd_cfg" ]; then
    host_files=$(printf '%s\n' "$sshd_cfg" | awk '$1=="hostkey"{print $2 ".pub"}')
  fi
  if [ -z "$host_files" ]; then
    for host_path in /etc/ssh/ssh_host_*_key.pub; do
      [ -r "$host_path" ] && host_files="${host_files}${host_path}
"
    done
  fi
  while IFS= read -r host_path; do
    [ -r "$host_path" ] && [ -s "$host_path" ] || continue
    host_real=$(readlink -f "$host_path" 2>/dev/null || printf '%s' "$host_path")
    case "$host_seen" in *"|${host_real}|"*) continue ;; esac
    host_seen="${host_seen}|${host_real}|"
    host_raw="${host_raw}$(ssh_pubkey_file_types "$host_path")
"
  done <<EOF
$host_files
EOF
  host_res=$(ssh_format_pubkey_summary "$host_raw" no)
  if [ -n "$host_res" ]; then
    IFS='|' read -r _hg _ht host_summary <<< "$host_res"
    kv_row "OpenSSH 主机钥：" "${host_summary}（VPS 主机公钥，仅显示类型）" 18
  fi
}

# 依赖自检与按需补全：每次运行先逐个 command -v 检测脚本真正用到的外部命令，仅对缺失项调用系统包管理器安装；
# 已具备则零操作、不联网。跨发行版覆盖 apt/dnf/yum/pacman/apk/zypper，包名差异(ss/pgrep/crontab)按系映射。
# 仅在 Debian 这类精简系统上首次补齐工具，coreutils/util-linux 等基础包默认存在故不重复纳入。
ensure_deps(){
  local pm="" miss="" cmd pkg
  pm=$(detect_pkg_manager)
  # 脚本真正依赖的命令清单（curl/wget 二选一，单独判断）
  for cmd in openssl socat iptables unzip tar xz ip ss pgrep crontab; do
    command -v "$cmd" >/dev/null 2>&1 && continue
    pkg=$(dep_pkg_name "$pm" "$cmd"); [ -z "$pkg" ] && continue
    case " $miss " in *" $pkg "*) ;; *) miss="$miss $pkg" ;; esac
  done
  # curl 与 wget 至少需其一，两者都缺才补 curl
  if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    miss="$miss curl"
  fi
  # 订阅后端才需要 BusyBox httpd；按发行版补包后仍以实际 applet 能力为准。
  if [ "$sub" = yes ] && ! subscription_http_binary >/dev/null; then
    pkg=$(dep_pkg_name "$pm" busybox)
    case " $miss " in *" $pkg "*) ;; *) miss="$miss $pkg" ;; esac
  fi
  if [ "$pm" = apk ] && [ ! -f "$HOME/agsbx/sbx_update" ]; then
    # Alpine 的兼容层准备仅属于首次安装，不得在 list/res 等命令中触发。
    if ! apk update >/dev/null 2>&1 || ! apk add gcompat libc6-compat bash >/dev/null 2>&1; then
      echo "错误：Alpine 基础兼容依赖准备失败。"
      return 1
    fi
    atomic_text_file "$HOME/agsbx/sbx_update" prepared || return 1
  fi
  [ -z "$miss" ] && return 0
  if [ -z "$pm" ]; then
    echo "未识别系统包管理器，请手动安装依赖：$miss"
    return 1
  fi
  echo "检测到缺失依赖：$miss，正在通过 $pm 自动安装……"
  case "$pm" in
    apt)    export DEBIAN_FRONTEND=noninteractive; apt-get update >/dev/null 2>&1 && apt-get install -y --no-install-recommends $miss >/dev/null 2>&1 ;;
    dnf)    dnf install -y $miss >/dev/null 2>&1 ;;
    yum)    yum install -y $miss >/dev/null 2>&1 ;;
    pacman) pacman -S --needed --noconfirm $miss >/dev/null 2>&1 ;;
    apk)    apk add $miss >/dev/null 2>&1 ;;
    zypper) zypper --non-interactive install $miss >/dev/null 2>&1 ;;
  esac
  [ $? -eq 0 ] || { echo "错误：依赖安装失败，已停止部署。"; return 1; }
  PKG_CACHE_LOADED=no
  if [ "$pm" = apt ] && pidof systemd >/dev/null 2>&1; then
    case " $miss " in *" cron "*) systemctl enable --now cron >/dev/null 2>&1 || true ;; esac
  fi
  for cmd in openssl socat iptables unzip tar xz ip ss pgrep crontab; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "错误：仍缺少依赖 $cmd。"; return 1; }
  done
  if [ "$sub" = yes ] && ! subscription_http_binary >/dev/null; then
    echo "错误：安装完成后仍未找到包含 httpd applet 的 BusyBox。"
    return 1
  fi
  return 0
}
# 依赖补全只由首次安装入口调用；查看、启停、重置、更新均不得隐式安装依赖。
#============================================================
# [第4段] 网络检测与 WARP 配置函数
#------------------------------------------------------------
# 🎯 架构说明：
# - 本大段包含 IPv4/IPv6 双栈网络探测函数 v4v6()、WARP 住宅网络出口配置函数 warpsx()。
# - 关联性：探测并取得的真实公网 IP `$server_ip` 将作为后续第 9 段（卡片打印）和第 10 段（Web 订阅链接拼接）的数据基础。
#============================================================
ip_probe_http_get(){
  local url="$1" family="${2:-}"
  if command -v curl >/dev/null 2>&1; then
    case "$family" in
      4|6) curl -fsSL -"$family" --connect-timeout 3 --max-time 6 -A 'Mozilla/5.0' -H 'Accept: application/json' "$url" 2>/dev/null ;;
      *)   curl -fsSL --connect-timeout 3 --max-time 6 -A 'Mozilla/5.0' -H 'Accept: application/json' "$url" 2>/dev/null ;;
    esac
  elif command -v wget >/dev/null 2>&1; then
    case "$family" in
      4|6) timeout 7 wget -"$family" --tries=1 --timeout=6 -U 'Mozilla/5.0' --header='Accept: application/json' -qO- "$url" 2>/dev/null ;;
      *)   timeout 7 wget --tries=1 --timeout=6 -U 'Mozilla/5.0' --header='Accept: application/json' -qO- "$url" 2>/dev/null ;;
    esac
  else
    return 1
  fi
}

ip_probe_public_addr(){
  local family="$1" url candidate=''
  for url in "$v46url" 'https://api64.ipify.org'; do
    candidate=$(ip_probe_http_get "$url" "$family" | sed -n '1{s/[[:space:]]//g;p;}')
    if [ "$family" = 4 ] && valid_ipv4 "$candidate"; then
      printf '%s' "$candidate"; return 0
    elif [ "$family" = 6 ] && valid_ipv6 "$candidate"; then
      printf '%s' "$candidate"; return 0
    fi
  done
  return 1
}

# 纯 awk 提取 JSON 字段（不依赖 jq/python3）；top_only=1 仅匹配顶层（depth==1），用于 RDAP 注册国。
ip_geo_json_str(){
  local key="$1" top_only="${2:-0}"
  LC_ALL=C awk -v k="$key" -v top="$top_only" '
    { s = s $0 }
    END {
      n = length(s); depth = 0; in_str = 0; esc = 0; klen = length(k)
      for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (in_str) {
          if (esc) { esc = 0 }
          else if (c == "\\") { esc = 1 }
          else if (c == "\"") { in_str = 0 }
          continue
        }
        if (c == "{") { depth++; continue }
        if (c == "}") { depth--; continue }
        if (c == "\"") {
          if ((top == 0 || depth == 1) && substr(s, i + 1, klen) == k && substr(s, i + 1 + klen, 1) == "\"") {
            j = i + klen + 2
            while (j <= n && substr(s, j, 1) ~ /[ \t\r\n]/) j++
            if (substr(s, j, 1) == ":") {
              j++
              while (j <= n && substr(s, j, 1) ~ /[ \t\r\n]/) j++
              if (substr(s, j, 1) == "\"") {
                j++; out = ""; vesc = 0
                while (j <= n) {
                  vc = substr(s, j, 1)
                  if (vesc) {
                    if (vc == "/" || vc == "\"" || vc == "\\") out = out vc
                    vesc = 0
                  } else if (vc == "\\") {
                    vesc = 1
                  } else if (vc == "\"") {
                    break
                  } else {
                    out = out vc
                  }
                  j++
                }
                gsub(/[\r\n\t]+/, " ", out)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", out)
                if (out != "" && out != "-" && out != "null" && out != "None") print out
                exit
              }
            }
          }
          in_str = 1
        }
      }
    }
  '
}

ip_geo_json_atom(){
  local key="$1"
  LC_ALL=C awk -v k="$key" '
    { s = s $0 }
    END {
      if (match(s, "\"" k "\"[[:space:]]*:[[:space:]]*(true|false|[0-9]+)")) {
        m = substr(s, RSTART, RLENGTH)
        sub(/^[^:]*:[[:space:]]*/, "", m)
        print m
      }
    }
  '
}

ip_geo_format_loc(){
  local cc="$1" region="$2" city="$3" country_name="$4" head parts=''
  [ "$cc" = '-' ] && cc=''
  [ "$region" = '-' ] && region=''
  [ "$city" = '-' ] && city=''
  [ "$country_name" = '-' ] && country_name=''
  head="${cc:-$country_name}"
  [ -z "$head" ] || parts="$head"
  if [ -n "$region" ] && [ "$region" != "$head" ] && [ "$region" != "$country_name" ]; then
    parts="${parts:+$parts, }$region"
  fi
  if [ -n "$city" ] && [ "$city" != "$region" ] && [ "$city" != "$head" ] && [ "$city" != "$country_name" ]; then
    parts="${parts:+$parts, }$city"
  fi
  printf '%s' "$parts"
}

ip_probe_geo_for_family(){
  local fam="$1" ip="$2" out_file="${3:-}" tmp_dir=''
  local f_ipinfo f_ip2loc f_ipsb f_ipsb_src f_ipquery f_rdap f_ripe
  local cc reg city cname org asn as_name is_dc is_mob is_vpn is_proxy is_tor risk_score ip2_proxy rdap_cc
  local loc_ipinfo='' loc_ip2loc='' loc_ipsb='' ipsb_src='' primary_cc='' primary_loc=''
  local asn_str='' type_str='' native_str='' native_state='unknown' risk_str=''
  local p_proxy p_vpn p_tor
  local -a probe_pids=()
  tmp_dir=$(mktemp -d 2>/dev/null) || return 0
  f_ipinfo="$tmp_dir/ipinfo.json"
  f_ip2loc="$tmp_dir/ip2loc.json"
  f_ipsb="$tmp_dir/ipsb.json"
  f_ipsb_src="$tmp_dir/ipsb.src"
  f_ipquery="$tmp_dir/ipquery.json"
  f_rdap="$tmp_dir/rdap.json"
  f_ripe="$tmp_dir/ripe.json"
  (
    if ! ip_probe_http_get "https://ipinfo.io/${ip}/json" > "$f_ipinfo" || [ ! -s "$f_ipinfo" ]; then
      ip_probe_http_get "https://v6.ipinfo.io/${ip}/json" > "$f_ipinfo" || :
    fi
  ) &
  probe_pids+=("$!")
  ( ip_probe_http_get "https://api.ip2location.io/?ip=${ip}" > "$f_ip2loc" || : ) &
  probe_pids+=("$!")
  (
    local ipsb_cc=''
    if ip_probe_http_get "https://api.ip.sb/geoip/${ip}" > "$f_ipsb" && [ -s "$f_ipsb" ]; then
      ipsb_cc=$(ip_geo_json_str country_code < "$f_ipsb")
    fi
    if printf '%s' "$ipsb_cc" | grep -Eq '^[A-Z]{2}$'; then
      printf '%s' 'IP.SB' > "$f_ipsb_src"
    elif ip_probe_http_get "https://get.geojs.io/v1/ip/geo/${ip}.json" > "$f_ipsb" && [ -s "$f_ipsb" ]; then
      printf '%s' 'GeoJS' > "$f_ipsb_src"
    else
      : > "$f_ipsb"
    fi
  ) &
  probe_pids+=("$!")
  ( ip_probe_http_get "https://api.ipquery.io/${ip}" > "$f_ipquery" || : ) &
  probe_pids+=("$!")
  (
    local ripe_cc=''
    if ip_probe_http_get "https://stat.ripe.net/data/rir-stats-country/data.json?resource=${ip}" > "$f_ripe" && [ -s "$f_ripe" ]; then
      ripe_cc=$(ip_geo_json_str location < "$f_ripe")
    fi
    if ! printf '%s' "$ripe_cc" | grep -Eq '^[A-Z]{2}$'; then
      ip_probe_http_get "https://rdap.org/ip/${ip}" > "$f_rdap" || :
    fi
  ) &
  probe_pids+=("$!")
  wait "${probe_pids[@]}"

  if [ -s "$f_ipinfo" ]; then
    cc=$(ip_geo_json_str country < "$f_ipinfo")
    reg=$(ip_geo_json_str region < "$f_ipinfo")
    city=$(ip_geo_json_str city < "$f_ipinfo")
    org=$(ip_geo_json_str org < "$f_ipinfo")
    if printf '%s' "$cc" | grep -Eq '^[A-Z]{2}$'; then
      loc_ipinfo=$(ip_geo_format_loc "$cc" "$reg" "$city" '')
      [ -n "$primary_cc" ] || primary_cc="$cc"
    fi
    [ -z "$org" ] || asn_str="$org"
  fi

  if [ -s "$f_ip2loc" ]; then
    cc=$(ip_geo_json_str country_code < "$f_ip2loc")
    cname=$(ip_geo_json_str country_name < "$f_ip2loc")
    reg=$(ip_geo_json_str region_name < "$f_ip2loc")
    city=$(ip_geo_json_str city_name < "$f_ip2loc")
    asn=$(ip_geo_json_str asn < "$f_ip2loc")
    [ -n "$asn" ] || asn=$(ip_geo_json_atom asn < "$f_ip2loc")
    as_name=$(ip_geo_json_str as < "$f_ip2loc")
    ip2_proxy=$(ip_geo_json_atom is_proxy < "$f_ip2loc")
    if printf '%s' "$cc" | grep -Eq '^[A-Z]{2}$'; then
      loc_ip2loc=$(ip_geo_format_loc "$cc" "$reg" "$city" "$cname")
      [ -n "$primary_cc" ] || primary_cc="$cc"
    fi
    if [ -z "$asn_str" ] && [ -n "$asn$as_name" ]; then
      asn_str="${asn:+AS${asn#AS} }${as_name}"
      asn_str=${asn_str% }
    fi
  fi

  if [ -s "$f_ipsb" ]; then
    ipsb_src=$(cat "$f_ipsb_src" 2>/dev/null)
    cc=$(ip_geo_json_str country_code < "$f_ipsb")
    cname=$(ip_geo_json_str country < "$f_ipsb")
    reg=$(ip_geo_json_str region < "$f_ipsb")
    city=$(ip_geo_json_str city < "$f_ipsb")
    asn=$(ip_geo_json_atom asn < "$f_ipsb")
    as_name=$(ip_geo_json_str organization < "$f_ipsb")
    [ -n "$as_name" ] || as_name=$(ip_geo_json_str organization_name < "$f_ipsb")
    [ -n "$as_name" ] || as_name=$(ip_geo_json_str isp < "$f_ipsb")
    if printf '%s' "$cc" | grep -Eq '^[A-Z]{2}$'; then
      loc_ipsb=$(ip_geo_format_loc "$cc" "$reg" "$city" "$cname")
      [ -n "$primary_cc" ] || primary_cc="$cc"
    fi
    if [ -z "$asn_str" ] && [ -n "$asn$as_name" ]; then
      asn_str="${asn:+AS${asn#AS} }${as_name}"
      asn_str=${asn_str% }
    fi
  fi

  if [ -s "$f_ipquery" ]; then
    is_dc=$(ip_geo_json_atom is_datacenter < "$f_ipquery")
    is_mob=$(ip_geo_json_atom is_mobile < "$f_ipquery")
    is_vpn=$(ip_geo_json_atom is_vpn < "$f_ipquery")
    is_proxy=$(ip_geo_json_atom is_proxy < "$f_ipquery")
    is_tor=$(ip_geo_json_atom is_tor < "$f_ipquery")
    risk_score=$(ip_geo_json_atom risk_score < "$f_ipquery")
    if [ -z "$asn_str" ]; then
      asn=$(ip_geo_json_str asn < "$f_ipquery")
      as_name=$(ip_geo_json_str org < "$f_ipquery")
      [ -n "$as_name" ] || as_name=$(ip_geo_json_str isp < "$f_ipquery")
      if [ -n "$asn$as_name" ]; then
        asn_str="${asn:+$asn }${as_name}"
        asn_str=${asn_str% }
      fi
    fi
    if [ "$is_dc" = true ]; then
      type_str='机房 / 托管（Datacenter）'
    elif [ "$is_mob" = true ]; then
      type_str='移动蜂窝网络（Mobile）'
    elif [ "$is_dc" = false ] && [ "$is_mob" = false ]; then
      type_str='非机房 / 家宽或商业（ISP）'
    fi
    if [ -n "$is_proxy$is_vpn$is_tor$risk_score" ]; then
      case "$is_proxy" in true) p_proxy='是' ;; false) p_proxy='否' ;; *) p_proxy='未知' ;; esac
      case "$is_vpn"   in true) p_vpn='是'   ;; false) p_vpn='否'   ;; *) p_vpn='未知'   ;; esac
      case "$is_tor"   in true) p_tor='是'   ;; false) p_tor='否'   ;; *) p_tor='未知'   ;; esac
      risk_str="代理: ${p_proxy} ｜ VPN: ${p_vpn} ｜ Tor: ${p_tor}${risk_score:+ ｜ 风险分: ${risk_score}/100}"
    fi
  fi
  if [ -z "$risk_str" ] && [ -n "$ip2_proxy" ]; then
    case "$ip2_proxy" in
      true)  risk_str='代理: 是（IP2Location）' ;;
      false) risk_str='代理: 否（IP2Location）' ;;
    esac
  fi

  rdap_cc=''
  if [ -s "$f_ripe" ]; then
    rdap_cc=$(ip_geo_json_str location < "$f_ripe")
  fi
  if ! printf '%s' "$rdap_cc" | grep -Eq '^[A-Z]{2}$' && [ -s "$f_rdap" ]; then
    rdap_cc=$(ip_geo_json_str country 1 < "$f_rdap")
    if ! printf '%s' "$rdap_cc" | grep -Eq '^[A-Z]{2}$'; then
      rdap_cc=$(ip_geo_json_str cc < "$f_rdap")
    fi
  fi
  if printf '%s' "$rdap_cc" | grep -Eq '^[A-Z]{2}$' && [ -n "$primary_cc" ]; then
    if [ "$rdap_cc" = "$primary_cc" ]; then
      native_str="RIR 注册国与定位一致（注册 ${rdap_cc} = 定位 ${primary_cc}；仅供参考，不足以单独证明原生 IP）"
      native_state='match'
    elif [ "$rdap_cc" = EU ]; then
      native_str="RIR 区域注册（注册 EU，定位 ${primary_cc}；仅供参考）"
      native_state='regional'
    else
      native_str="RIR 注册国与定位不一致（注册 ${rdap_cc} ≠ 定位 ${primary_cc}；可能为广播/跨境分配或库差异，仅供参考）"
      native_state='mismatch'
    fi
  fi
  [ -n "$native_str" ] || native_str='未确认（RIR 未返回注册国或定位国缺失）'
  [ -n "$type_str" ] || type_str='未确认'
  [ -n "$risk_str" ] || risk_str='未确认'
  [ -n "$asn_str" ] || asn_str='未确认'

  primary_loc="${loc_ipinfo:-${loc_ip2loc:-$loc_ipsb}}"
  if [ -n "$out_file" ]; then
    {
      printf 'dq|%s\n' "$primary_loc"
      printf 'geo_ipinfo|%s\n' "$loc_ipinfo"
      printf 'geo_ip2loc|%s\n' "$loc_ip2loc"
      printf 'geo_ipsb|%s\n' "$loc_ipsb"
      printf 'geo_ipsb_src|%s\n' "$ipsb_src"
      printf 'ip_asn|%s\n' "$asn_str"
      printf 'ip_type|%s\n' "$type_str"
      printf 'ip_native|%s\n' "$native_str"
      printf 'ip_native_state|%s\n' "$native_state"
      printf 'ip_risk|%s\n' "$risk_str"
    } > "$out_file"
  else
    printf -v "${fam}dq" '%s' "$primary_loc"
    printf -v "${fam}_geo_ipinfo" '%s' "$loc_ipinfo"
    printf -v "${fam}_geo_ip2loc" '%s' "$loc_ip2loc"
    printf -v "${fam}_geo_ipsb" '%s' "$loc_ipsb"
    printf -v "${fam}_geo_ipsb_src" '%s' "$ipsb_src"
    printf -v "${fam}_ip_asn" '%s' "$asn_str"
    printf -v "${fam}_ip_type" '%s' "$type_str"
    printf -v "${fam}_ip_native" '%s' "$native_str"
    printf -v "${fam}_ip_native_state" '%s' "$native_state"
    printf -v "${fam}_ip_risk" '%s' "$risk_str"
  fi
  rm -rf "$tmp_dir"
}

ip_geo_load_family_file(){
  local fam="$1" file="$2" key val
  [ -r "$file" ] || return 0
  while IFS='|' read -r key val; do
    case "$key" in
      dq) printf -v "${fam}dq" '%s' "$val" ;;
      geo_ipinfo|geo_ip2loc|geo_ipsb|geo_ipsb_src|ip_asn|ip_type|ip_native|ip_native_state|ip_risk)
        printf -v "${fam}_${key}" '%s' "$val" ;;
    esac
  done < "$file"
}

v4v6(){
# 结果缓存：同一次运行内 IP 与归属地/质量属性只探测一次；传入 basic 仅探测公网 IP，不额外请求 GeoIP/RDAP。
local mode="${1:-full}" ip_tmp='' geo_tmp=''
local -a probe_pids=() geo_pids=()
if [ "$v4v6_ip_probed" != yes ]; then
  v4v6_ip_probed=yes
  ip_tmp=$(mktemp -d 2>/dev/null)
  if [ -n "$ip_tmp" ]; then
    ( ip_probe_public_addr 4 > "$ip_tmp/v4" || : ) &
    probe_pids+=("$!")
    ( ip_probe_public_addr 6 > "$ip_tmp/v6" || : ) &
    probe_pids+=("$!")
    wait "${probe_pids[@]}"
    v4=$(cat "$ip_tmp/v4" 2>/dev/null)
    v6=$(cat "$ip_tmp/v6" 2>/dev/null)
    rm -rf "$ip_tmp"
  else
    v4=$(ip_probe_public_addr 4 || :)
    v6=$(ip_probe_public_addr 6 || :)
  fi
  valid_ipv4 "$v4" || v4=''
  valid_ipv6 "$v6" || v6=''
fi
[ "$mode" = basic ] && return 0
if [ "$v4v6_geo_probed" = yes ]; then
  return 0
fi
v4v6_geo_probed=yes
v4v6_probed=yes
v4dq=''; v6dq=''
v4_geo_ipinfo=''; v4_geo_ip2loc=''; v4_geo_ipsb=''; v4_geo_ipsb_src=''
v6_geo_ipinfo=''; v6_geo_ip2loc=''; v6_geo_ipsb=''; v6_geo_ipsb_src=''
v4_ip_asn=''; v4_ip_type=''; v4_ip_native=''; v4_ip_native_state=''; v4_ip_risk=''
v6_ip_asn=''; v6_ip_type=''; v6_ip_native=''; v6_ip_native_state=''; v6_ip_risk=''
if [ -n "$v4" ] && [ -n "$v6" ] && geo_tmp=$(mktemp -d 2>/dev/null); then
  ( ip_probe_geo_for_family v4 "$v4" "$geo_tmp/v4.kv" ) &
  geo_pids+=("$!")
  ( ip_probe_geo_for_family v6 "$v6" "$geo_tmp/v6.kv" ) &
  geo_pids+=("$!")
  wait "${geo_pids[@]}"
  ip_geo_load_family_file v4 "$geo_tmp/v4.kv"
  ip_geo_load_family_file v6 "$geo_tmp/v6.kv"
  rm -rf "$geo_tmp"
else
  [ -z "$v4" ] || ip_probe_geo_for_family v4 "$v4"
  [ -z "$v6" ] || ip_probe_geo_for_family v6 "$v6"
fi
}
# DNS 服务商仅按已知公共地址识别，不联网查询归属，也不凭地址推断加密协议。
system_dns_provider(){
local address
address=$(printf '%s' "${1%%#*}" | tr 'A-F' 'a-f')
case "$address" in
  \[*\]*) address=${address#\[}; address=${address%%\]*} ;;
  *.*:*) address=${address%:*} ;;
esac
address=${address%%%*}
case "$address" in
  1.1.1.1|1.0.0.1|2606:4700:4700::1111|2606:4700:4700::1001) printf '%s' 'Cloudflare' ;;
  8.8.8.8|8.8.4.4|2001:4860:4860::8888|2001:4860:4860::8844) printf '%s' 'Google Public DNS' ;;
  9.9.9.9|149.112.112.112|2620:fe::fe|2620:fe::9) printf '%s' 'Quad9' ;;
  208.67.222.222|208.67.220.220|2620:119:35::35|2620:119:53::53) printf '%s' 'Cisco OpenDNS' ;;
  223.5.5.5|223.6.6.6|2400:3200::1|2400:3200:baba::1) printf '%s' '阿里公共 DNS' ;;
  119.29.29.29|2402:4e00::|2402:4e00:1::) printf '%s' '腾讯 DNSPod' ;;
  127.*|::1) printf '%s' '本机解析入口' ;;
  *) printf '%s' '服务商未知（未收录或非公共 DNS）' ;;
esac
}

# 只提取 resolved 状态中的 DNS 字段；保留接口分组，避免把分流 DNS 当成统一上游。
system_dns_resolved_rows(){
LC_ALL=C awk '
  function emit(list, kind, count, addresses, i) {
    count=split(list, addresses, /[[:space:]]+/)
    for (i=1; i<=count; i++) {
      if (addresses[i] == "") continue
      printf "%s|%s|%s|%s|%s\n", scope, kind, addresses[i], tls, (addresses[i] == current ? "当前选用" : "")
    }
  }
  function flush() {
    emit(servers, "上游")
    if (current != "" && index(" " servers " ", " " current " ") == 0) emit(current, "上游")
    emit(fallback, "备用")
  }
  BEGIN { scope="全局"; tls="unknown" }
  {
    line=$0
    sub(/^[[:space:]]+/, "", line)
    sub(/[[:space:]]+$/, "", line)
    if (line ~ /^Global$/ || line ~ /^Link [0-9]+ /) {
      flush()
      scope=(line == "Global" ? "全局" : line)
      tls="unknown"; current=""; servers=""; fallback=""; field=""
      next
    }
    if (line ~ /^Protocols:/) {
      if (line ~ /DNSOverTLS=opportunistic/) tls="opportunistic"
      else if (line ~ /\+DNSOverTLS/) tls="yes"
      else if (line ~ /-DNSOverTLS/) tls="no"
      field=""; next
    }
    if (line ~ /^DNSOverTLS setting:/) {
      sub(/^DNSOverTLS setting:[[:space:]]*/, "", line)
      tls=line; field=""; next
    }
    if (line ~ /^Current DNS Server:/) {
      sub(/^Current DNS Server:[[:space:]]*/, "", line)
      current=line; field=""; next
    }
    if (line ~ /^Fallback DNS Servers:/) {
      sub(/^Fallback DNS Servers:[[:space:]]*/, "", line)
      fallback=line; field="fallback"; next
    }
    if (line ~ /^DNS Servers:/) {
      sub(/^DNS Servers:[[:space:]]*/, "", line)
      servers=line; field="servers"; next
    }
    # 字段名的冒号后是空白或行尾；不能把以 a-f 开头的 IPv6 续行当成字段名。
    if (line == "" || line ~ /^[A-Za-z][A-Za-z. ]*:([[:space:]]|$)/) { field=""; next }
    if (field == "servers") servers=servers " " line
    if (field == "fallback") fallback=fallback " " line
  }
  END { flush() }
'
}

show_system_dns_info(){
local nameservers endpoint provider resolv_target resolved_hint=no local_stub=no nss_resolve=no
local resolved_status='' resolved_tool='' scope kind tls selected protocol rows=0
# 此处在 Linux VPS 运行时只读取 DNS 相关配置，不发送解析请求或修改网络。
nameservers=$(awk '$1 == "nameserver" {print $2}' /etc/resolv.conf 2>/dev/null)
resolv_target=$(readlink -f /etc/resolv.conf 2>/dev/null)
case "$resolv_target" in /run/systemd/resolve/*) resolved_hint=yes ;; esac
if awk '
  /^[[:space:]]*hosts[[:space:]]*:/ {
    sub(/#.*/, "")
    for (i=2; i<=NF; i++) if ($i == "resolve") found=1
  }
  END {exit !found}
' /etc/nsswitch.conf 2>/dev/null; then
  nss_resolve=yes; resolved_hint=yes
fi
while IFS= read -r endpoint; do
  [ -n "$endpoint" ] && valid_ip "${endpoint%%%*}" || continue
  provider=$(system_dns_provider "$endpoint")
  kv_row 'DNS 入口：' "$endpoint（$provider；/etc/resolv.conf）" 16
  case "$endpoint" in 127.*|::1) local_stub=yes ;; esac
  case "$endpoint" in 127.0.0.53|127.0.0.54) resolved_hint=yes ;; esac
  rows=$((rows + 1))
done <<< "$nameservers"
[ "$rows" -gt 0 ] || kv_row 'DNS 入口：' '未读取到有效 nameserver' 16
if [ "$rows" -gt 0 ]; then
  kv_row '入口协议：' '按 resolv.conf 使用普通 DNS（UDP/TCP 53）' 16
fi
if [ "$nss_resolve" = yes ]; then
  kv_row '系统解析：' 'NSS 配置包含 systemd-resolved；程序也可能直接使用上述 DNS 入口' 16
fi
if [ "$resolved_hint" = yes ]; then
  if command -v resolvectl >/dev/null 2>&1; then resolved_tool=resolvectl
  elif command -v systemd-resolve >/dev/null 2>&1; then resolved_tool=systemd-resolve
  fi
  # timeout 不是强制依赖；缺少工具或查询失败时降级，不为展示信息安装软件。
  if [ -n "$resolved_tool" ] && command -v timeout >/dev/null 2>&1; then
    if [ "$resolved_tool" = resolvectl ]; then
      resolved_status=$(LC_ALL=C SYSTEMD_COLORS=0 timeout -k 1 3 resolvectl --no-pager status 2>/dev/null) || resolved_status=''
    else
      resolved_status=$(LC_ALL=C SYSTEMD_COLORS=0 SYSTEMD_PAGER=cat timeout -k 1 3 systemd-resolve --status 2>/dev/null) || resolved_status=''
    fi
  fi
  if [ -n "$resolved_status" ]; then
    kv_row 'DNS 链路：' 'systemd-resolved → 按全局/接口的域名路由规则选择上游' 16
    rows=0
    while IFS='|' read -r scope kind endpoint tls selected; do
      [ -n "$endpoint" ] || continue
      case "$tls" in
        yes) protocol='配置为 DoT（DNS over TLS）' ;;
        no) protocol='配置为普通 DNS（未启用 DoT）' ;;
        opportunistic) protocol='机会性 DoT（允许回退普通 DNS）' ;;
        *) protocol='上游协议未确认' ;;
      esac
      provider=$(system_dns_provider "$endpoint")
      kv_row "DNS $kind：" "$scope → $endpoint（$provider${selected:+；$selected}；$protocol）" 16
      rows=$((rows + 1))
    done < <(printf '%s\n' "$resolved_status" | system_dns_resolved_rows)
    [ "$rows" -gt 0 ] || kv_row 'DNS 上游：' '状态中未提供上游地址' 16
    case "$resolved_status" in *'Fallback DNS Servers:'*)
      kv_row 'DNS 备用：' '仅在没有其他 DNS 配置信息时使用，不代表查询失败后的逐个回退。' 16 ;;
    esac
    kv_row 'DNS 说明：' '以上为配置状态，未验证实际连接或加密会话；上游若仍是本地代理，后续 DoH/DoT 未确认。' 16
  else
    kv_row 'DNS 链路：' '存在 systemd-resolved 相关配置，但上游/协议未确认（工具不可用或状态查询失败）' 16
  fi
elif [ "$local_stub" = yes ]; then
  kv_row 'DNS 链路：' '上述本地入口 → 本地解析服务 → 未知上游；后续普通 DNS / DoT / DoH 未确认' 16
elif [ "$rows" -gt 0 ]; then
  kv_row 'DNS 链路：' '应用 → 上述 DNS 地址；仅确认本机配置，服务器后续转发方式未知' 16
fi
return 0
}

check_ntp_sync_status(){
  local val status_out chrony_out leap_val leap_lower
  ntp_sync_state=unknown
  ntp_sync_detail='未检测到 timedatectl 或 chronyc（请自行确认系统时钟误差在数分钟内）'
  if command -v timedatectl >/dev/null 2>&1; then
    val=$(LC_ALL=C timedatectl show -p NTPSynchronized --value 2>/dev/null | head -1)
    if [ "$val" = yes ]; then
      ntp_sync_state=synced
      ntp_sync_detail='已同步（timedatectl / NTP）'
      return 0
    elif [ "$val" = no ]; then
      ntp_sync_state=unsynced
      ntp_sync_detail='未同步（timedatectl 报告 NTPSynchronized=no）'
      return 0
    fi
    status_out=$(LC_ALL=C timedatectl status 2>/dev/null)
    if printf '%s\n' "$status_out" | grep -qiE 'System clock synchronized:[[:space:]]*yes|NTP synchronized:[[:space:]]*yes'; then
      ntp_sync_state=synced
      ntp_sync_detail='已同步（timedatectl / NTP）'
      return 0
    elif printf '%s\n' "$status_out" | grep -qiE 'System clock synchronized:[[:space:]]*no|NTP synchronized:[[:space:]]*no'; then
      ntp_sync_state=unsynced
      ntp_sync_detail='未同步（timedatectl 报告系统时钟未同步）'
      return 0
    fi
    ntp_sync_detail='无法确认（timedatectl 查询失败或未返回同步状态）'
  fi
  if command -v chronyc >/dev/null 2>&1; then
    if chrony_out=$(LC_ALL=C chronyc tracking 2>/dev/null) && [ -n "$chrony_out" ]; then
      leap_val=$(printf '%s\n' "$chrony_out" | awk -F: '
        tolower($1) ~ /^[[:space:]]*leap status[[:space:]]*$/ {
          v = $2
          gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
          print v
          exit
        }
      ')
      leap_lower=$(printf '%s' "$leap_val" | tr 'A-Z' 'a-z')
      case "$leap_lower" in
        normal)
          ntp_sync_state=synced
          ntp_sync_detail='已同步（chrony，Leap status: Normal）' ;;
        "not synchronised"|"not synchronized")
          ntp_sync_state=unsynced
          ntp_sync_detail="未同步（chrony 报告 Leap status: ${leap_val}）" ;;
        "")
          ntp_sync_state=unknown
          ntp_sync_detail='无法确认（chronyc tracking 未返回 Leap status 字段）' ;;
        *)
          ntp_sync_state=synced
          ntp_sync_detail="已同步（chrony，Leap status: ${leap_val}）" ;;
      esac
    else
      ntp_sync_state=unknown
      ntp_sync_detail='无法确认（chronyc tracking 查询失败或 chronyd 未运行）'
    fi
  fi
}

show_ip_diagnostic_details(){
  local label_w="${1:-16}" sub_w="${2:-16}"
  local nat_col4='' nat_col6='' third_label='IP.SB / GeoJS' val4_third="$v4_geo_ipsb" val6_third="$v6_geo_ipsb"
  print_ip_detail_row(){
    local main_l="$1" sub_l="$2" val4="$3" val6="$4" col4="${5:-}" col6="${6:-}"
    if [ -n "$v4" ] && [ -n "$v6" ]; then
      if [ -n "$val4" ] && [ "$val4" = "$val6" ]; then
        kv_sub_row "$main_l" "$sub_l" "$val4" "$label_w" "$sub_w" "$col4"
      else
        kv_sub_row "$main_l" "$sub_l" "v4: ${val4:-查询失败}" "$label_w" "$sub_w" "$col4"
        kv_sub_row "" "" "v6: ${val6:-查询失败}" "$label_w" "$sub_w" "$col6"
      fi
    elif [ -n "$v4" ]; then
      kv_sub_row "$main_l" "$sub_l" "${val4:-查询失败}" "$label_w" "$sub_w" "$col4"
    elif [ -n "$v6" ]; then
      kv_sub_row "$main_l" "$sub_l" "${val6:-查询失败}" "$label_w" "$sub_w" "$col6"
    else
      kv_sub_row "$main_l" "$sub_l" "未检测到公网 IP" "$label_w" "$sub_w" "$C_DIM"
    fi
  }
  if [ -n "$v4" ] && [ -n "$v6" ]; then
    if [ -n "$v4_geo_ipsb_src" ] && [ "$v4_geo_ipsb_src" = "$v6_geo_ipsb_src" ]; then
      third_label="$v4_geo_ipsb_src"
    else
      [ -n "$val4_third" ] && [ -n "$v4_geo_ipsb_src" ] && val4_third="${val4_third}（${v4_geo_ipsb_src}）"
      [ -n "$val6_third" ] && [ -n "$v6_geo_ipsb_src" ] && val6_third="${val6_third}（${v6_geo_ipsb_src}）"
    fi
  elif [ -n "$v4" ] && [ -n "$v4_geo_ipsb_src" ]; then
    third_label="$v4_geo_ipsb_src"
  elif [ -n "$v6" ] && [ -n "$v6_geo_ipsb_src" ]; then
    third_label="$v6_geo_ipsb_src"
  fi
  case "$v4_ip_native_state" in match|native) nat_col4="$C_GREEN" ;; mismatch|broadcast) nat_col4="$C_YELLOW" ;; esac
  case "$v6_ip_native_state" in match|native) nat_col6="$C_GREEN" ;; mismatch|broadcast) nat_col6="$C_YELLOW" ;; esac
  print_ip_detail_row "服务器地区：" "IPinfo"         "$v4_geo_ipinfo" "$v6_geo_ipinfo"
  print_ip_detail_row ""             "IP2Location"    "$v4_geo_ip2loc" "$v6_geo_ip2loc"
  print_ip_detail_row ""             "$third_label"   "$val4_third"    "$val6_third"
  print_ip_detail_row "IP 质量属性：" "ASN / 组织"    "$v4_ip_asn"     "$v6_ip_asn"
  print_ip_detail_row ""             "IP 类型"        "$v4_ip_type"    "$v6_ip_type"
  print_ip_detail_row ""             "RIR / 定位对照" "$v4_ip_native"  "$v6_ip_native" "$nat_col4" "$nat_col6"
  print_ip_detail_row ""             "风险标记"       "$v4_ip_risk"    "$v6_ip_risk"
}

local_global_interface_addrs(){
  local family="$1"
  command -v ip >/dev/null 2>&1 || return 0
  ip "-$family" -o addr show scope global 2>/dev/null \
    | awk '{sub(/\/.*/, "", $4); if ($4 != "" && !seen[$4]++) out = (out == "" ? $4 : out ", " $4)} END {print out}'
}

show_vps_info(){
# 三层检测：
# - deploy / basic：基本部署检查（必要依赖、架构、核心能力、基本公网 IPv4/IPv6，不做多来源外部 GeoIP/RDAP 及 SSH 公钥检查）
# - local / readonly：本机环境检查（零外网请求；本机网卡地址、DNS、时钟、套件缓存、OpenSSL/OpenSSH）
# - full / net：完整网络诊断（本机环境检查 + 外部公网 IP、多来源地理、ASN、RIR 对照、风险标记）
local mode="${1:-deploy}" dep_mode="readonly"
local kernel_version cpu_model cpu_cores mem_total_kb mem_available_kb mem_total_mb mem_available_mb
local disk_total disk_used disk_available disk_usage current_cc bbr_support local_v4 local_v6
case "$mode" in
  deploy) dep_mode="deploy" ;;
  basic|local|readonly|full|net) dep_mode="readonly" ;;
  *)
    echo "错误：未知环境检测级别：$mode（可选 basic｜local｜full）。"
    return 1 ;;
esac
kernel_version=$(uname -r 2>/dev/null)
cpu_model=$(awk -F: '
  /model name|Hardware|Processor/ {
    value=$2
    sub(/^[[:space:]]+/, "", value)
    if (value != "") { print value; exit }
  }
' /proc/cpuinfo 2>/dev/null)
[ -n "$cpu_model" ] || cpu_model=$(uname -m 2>/dev/null)
cpu_cores=$(getconf _NPROCESSORS_ONLN 2>/dev/null)
case "$cpu_cores" in ''|*[!0-9]*) cpu_cores=$(awk '/^processor[[:space:]]*:/{count++} END{print count+0}' /proc/cpuinfo 2>/dev/null) ;; esac
[ "$cpu_cores" -gt 0 ] 2>/dev/null || cpu_cores="未知"
mem_total_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null)
mem_available_kb=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo 2>/dev/null)
case "$mem_total_kb" in ''|*[!0-9]*) mem_total_mb="未知" ;; *) mem_total_mb="$((mem_total_kb / 1024)) MiB" ;; esac
case "$mem_available_kb" in ''|*[!0-9]*) mem_available_mb="未知" ;; *) mem_available_mb="$((mem_available_kb / 1024)) MiB" ;; esac
read -r disk_total disk_used disk_available disk_usage <<EOF
$(df -hP / 2>/dev/null | awk 'NR==2 {print $2, $3, $4, $5}')
EOF
disk_total=${disk_total:-未知}; disk_used=${disk_used:-未知}; disk_available=${disk_available:-未知}; disk_usage=${disk_usage:-未知}
current_cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)
[ -n "$current_cc" ] || current_cc="未知"
if sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
  bbr_support="当前可用"
else
  bbr_support="当前未加载或内核不支持"
fi
case "$mode" in
  deploy|basic)
    v4v6 basic
    ;;
  full|net)
    note_line "完整网络诊断将查询外部公开接口以获取公网 IP、多来源地理位置、ASN、RIR 注册国与风险标记（icanhazip/ipify、IPinfo、IP2Location、IP.SB/GeoJS、IPQuery、RIPEstat/RDAP）……"
    v4v6 full
    ;;
  local|readonly)
    local_v4=$(local_global_interface_addrs 4)
    local_v6=$(local_global_interface_addrs 6)
    ;;
esac
case "$mode" in
  basic)          section "VPS 基本部署检查（只读）" ;;
  local|readonly) section "VPS 本机环境检查（只读 · 零外网请求）" ;;
  full|net)       section "VPS 完整环境与网络诊断（只读）" ;;
  *)              section "VPS 基本部署检查" ;;
esac
kv_row "操作系统：" "${op:-未知}" 16
kv_row "内核版本：" "${kernel_version:-未知}" 16
kv_row "CPU 架构：" "$cpu" 16
kv_row "CPU 型号：" "${cpu_model:-未知}" 16
kv_row "CPU 核心：" "$cpu_cores 核" 16
kv_row "内存：" "总计 $mem_total_mb / 可用 $mem_available_mb" 16
kv_row "系统盘：" "总计 $disk_total / 已用 $disk_used（$disk_usage）/ 可用 $disk_available" 16
echo
case "$mode" in
  local|readonly)
    kv_row "本机全局 IPv4：" "${local_v4:-未检测到（未发起外网公网 IP 探测）}" 16
    kv_row "本机全局 IPv6：" "${local_v6:-未检测到（未发起外网公网 IP 探测）}" 16
    show_system_dns_info
    ;;
  full|net)
    kv_row "公网 IPv4：" "${v4:-未检测到}${v4dq:+（$v4dq）}" 16
    kv_row "公网 IPv6：" "${v6:-未检测到}${v6dq:+（$v6dq）}" 16
    show_ip_diagnostic_details 16 16
    show_system_dns_info
    ;;
  *)
    kv_row "公网 IPv4：" "${v4:-未检测到}" 16
    kv_row "公网 IPv6：" "${v6:-未检测到}" 16
    ;;
esac
echo
kv_row "TCP 拥塞算法：" "$current_cc" 16
kv_row "BBR 状态：" "$bbr_support" 16
check_ntp_sync_status
if [ "$ntp_sync_state" = unsynced ]; then
  kv_row "时钟同步：" "$ntp_sync_detail（Mieru 等时间敏感协议要求时钟同步）" 16 "$C_YELLOW"
elif [ "$ntp_sync_state" = unknown ]; then
  kv_row "时钟同步：" "$ntp_sync_detail" 16 "$C_DIM"
else
  kv_row "时钟同步：" "$ntp_sync_detail" 16
fi
case "$mode" in
  deploy)
    kv_row "检测级别：" "基本部署检查（仅核查必要系统能力、基本公网连通性与依赖；不做多来源地理/SSH 扫描）" 16 "$C_DIM"
    kv_row "网络调优：" "接下来将按内存容量自动调整 TCP/UDP 缓冲区，并尝试启用 BBR。" 16
    ;;
  basic)
    kv_row "检测级别：" "基本部署检查（只读；不安装依赖、不修改系统或现有部署）" 16 "$C_DIM"
    ;;
  local|readonly)
    kv_row "检测级别：" "本机环境检查（只读、零外网请求；如需外网 IP 与多来源诊断请运行 agsbx check full）" 16 "$C_DIM"
    ;;
  full|net)
    kv_row "检测级别：" "完整网络诊断（只读；已含本机环境与多来源公网 IP 诊断）" 16 "$C_DIM"
    ;;
esac
if [ "$mode" != deploy ] || [ "$deps_check_shown" != yes ]; then
  show_deps_check "$dep_mode"
fi
if [ "$mode" = local ] || [ "$mode" = readonly ] || [ "$mode" = full ] || [ "$mode" = net ]; then
  show_crypto_ssh_check
fi
hr
echo
}

show_vps_env_check(){
  local level="${1:-local}"
  case "$level" in
    basic|local|readonly|full|net) show_vps_info "$level" ;;
    *)
      echo "用法：agsbx check [basic|local|full]（默认 local 本机只读；basic 基本部署检查；full 完整网络诊断）"
      return 1 ;;
  esac
}
warpsx(){
if [ "$wap" = yes ]; then
echo "正在获取安全的本地 WARP 网络身份..."
# 1. 生成 WireGuard 标准 Curve25519 密钥对（WARP API 要求标准 Base64 编码）
pvk=""
pub=""
    # 优先复用 wg；缺少时使用已有 OpenSSL，不在重置过程中安装额外工具。
    # 方案 A：使用 wireguard-tools 的 wg genkey/pubkey（最标准、最可靠）
    if command -v wg >/dev/null 2>&1; then
      pvk=$(wg genkey 2>/dev/null)
      if [ -n "$pvk" ]; then
        pub=$(echo "$pvk" | wg pubkey 2>/dev/null)
      fi
      if [ -n "$pvk" ] && [ -n "$pub" ]; then
        echo "WireGuard 密钥对已通过 wg 工具生成 ✓"
      else
        echo "[诊断提示] wg genkey/pubkey 执行异常，尝试 openssl 回退..."
        pvk=""; pub=""
      fi
    fi
    # 方案 B：使用 openssl 生成 x25519 密钥并提取原始 32 字节 Base64（几乎所有 VPS 均有 openssl）
    if [ -z "$pvk" ] || [ -z "$pub" ]; then
      if command -v openssl >/dev/null 2>&1; then
        wg_pem=$(mktemp)
        openssl genpkey -algorithm x25519 -out "$wg_pem" 2>/dev/null
        if [ -s "$wg_pem" ]; then
          pvk=$(openssl pkey -in "$wg_pem" -outform DER 2>/dev/null | tail -c 32 | base64 2>/dev/null)
          pub=$(openssl pkey -in "$wg_pem" -pubout -outform DER 2>/dev/null | tail -c 32 | base64 2>/dev/null)
          if [ -n "$pvk" ] && [ -n "$pub" ]; then
            echo "WireGuard 密钥对已通过 openssl x25519 生成 ✓"
          else
            echo "[诊断提示] openssl 提取 x25519 原始密钥失败，密钥对为空。"
            pvk=""; pub=""
          fi
        else
          echo "[诊断提示] openssl genpkey -algorithm x25519 执行失败（可能 openssl 版本 < 1.1.0 不支持 x25519）。"
        fi
        rm -f "$wg_pem"
      else
        echo "[诊断提示] 系统未安装 openssl，无法生成 WireGuard 密钥对。"
      fi
    fi

  if [ -n "$pvk" ] && [ -n "$pub" ]; then
    # 2. 直接向 Cloudflare 官方 API 注册，不经过任何第三方（确保私钥不泄露）
    reg_err=$(mktemp) || { echo "错误：无法创建 WARP 注册临时日志。"; return 1; }
    reg_json=""
    if command -v curl >/dev/null 2>&1; then
      reg_json=$(curl -sSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 20 \
        -w "\nHTTP_CODE:%{http_code}" "https://api.cloudflareclient.com/v0a2158/reg" \
        -H "User-Agent: okhttp/3.12.1" \
        -H "Content-Type: application/json" \
        -d "{\"key\":\"$pub\",\"install_id\":\"\",\"fcm_token\":\"\",\"tos\":\"$(date -u +%FT%T.000Z)\",\"model\":\"Linux\",\"serial_number\":\"\",\"locale\":\"en_US\"}" \
        2> "$reg_err")
    else
      reg_json=$(timeout 20 wget -qO- --timeout=15 --tries=1 --save-headers --post-data="{\"key\":\"$pub\",\"install_id\":\"\",\"fcm_token\":\"\",\"tos\":\"$(date -u +%FT%T.000Z)\",\"model\":\"Linux\",\"serial_number\":\"\",\"locale\":\"en_US\"}" \
        --header="User-Agent: okhttp/3.12.1" \
        --header="Content-Type: application/json" \
        "https://api.cloudflareclient.com/v0a2158/reg" 2> "$reg_err")
    fi

    # 分离 HTTP 状态码与响应体
    http_code=$(printf '%s\n' "$reg_json" | awk -F: '/^HTTP_CODE:/{print $2; exit}')
    response_body=$(printf '%s\n' "$reg_json" | awk '!/^HTTP_CODE:/{print}')

    c_id=$(printf '%s\n' "$response_body" | awk '
      { buf = buf $0 }
      END {
        if (match(buf, /"client_id"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
          s = substr(buf, RSTART, RLENGTH)
          sub(/^.*"client_id"[[:space:]]*:[[:space:]]*"/, "", s)
          sub(/"$/, "", s)
          print s
        }
      }
    ')
    if [ -n "$c_id" ]; then
      # 从 WARP 注册 API 响应中动态提取客户端专属虚拟 IPv6 地址（config.interface.addresses.v6），不依赖单行 JSON 排版。
      wpv6=$(printf '%s\n' "$response_body" | awk '
        { buf = buf $0 }
        END {
          if (match(buf, /"addresses"[[:space:]]*:[[:space:]]*\{[^}]*\}/)) {
            addr = substr(buf, RSTART, RLENGTH)
            if (match(addr, /"v6"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
              s = substr(addr, RSTART, RLENGTH)
              sub(/^.*"v6"[[:space:]]*:[[:space:]]*"/, "", s)
              sub(/"$/, "", s)
              print s
            }
          }
        }
      ')
      if [ -z "$wpv6" ] || ! valid_ipv6 "${wpv6%%/*}"; then
        echo "[诊断提示] 未能从 WARP API 响应中提取有效的客户端专属虚拟 IPv6 地址，WARP IPv6 隧道可能不可用。"
        rm -f "$reg_err"
        return 1
      fi
      res=$(printf '%s' "$c_id" | base64 -d 2>/dev/null | od -v -An -t u1 | head -n1 | awk '{print "["$1", "$2", "$3"]"}')
      if [ -z "$res" ]; then
hr
        echo "[诊断提示] 步骤 3：解析 Cloudflare 返回数据失败！"
        echo "-> 错误详情: 无法从 client_id 解码提取 Reserved 字段（base64 或 od 解码异常）"
        echo "-> 原始 client_id: $c_id"
hr
        rm -f "$reg_err"
        echo "错误：WARP Reserved 数据无效，已停止部署。"
        return 1
      fi
    else
hr
      echo "[诊断提示] 步骤 2：Cloudflare WARP 官方 API 注册失败！"
      echo "-> 请求接口: https://api.cloudflareclient.com/v0a2158/reg"
      [ -n "$http_code" ] && echo "-> 接口返回 HTTP 状态码: $http_code"
      if echo "$response_body" | grep -q "Invalid public key"; then
        echo "-> 错误原因: 提交的公钥格式不被 Cloudflare 接受 (Invalid public key)"
        echo "-> 排查方向: 密钥生成工具输出了非 WireGuard 标准格式的公钥，请检查 wg/openssl 是否正常"
      else
        echo "-> 物理连接错误信息: $(cat "$reg_err" 2>/dev/null)"
        echo "-> 响应内容已省略，避免输出可能包含的账户凭据。"
        if [ -z "$http_code" ]; then
          echo "-> 常见原因: VPS 物理网络出站受阻，api.cloudflareclient.com 被防火墙屏蔽或连接超时。"
        else
          echo "-> 常见原因: Cloudflare API 拒绝了请求，请检查请求参数是否有效。"
        fi
      fi
hr
      rm -f "$reg_err"
      echo "错误：WARP 注册失败，已停止部署，未降级到直连。"
      return 1
    fi
    rm -f "$reg_err"
  else
hr
    echo "[诊断提示] 步骤 1：WireGuard 密钥生成失败！"
    echo "-> wg 工具和 openssl 均无法在当前系统下成功生成 WireGuard Curve25519 密钥对。"
    echo "-> 建议: 安装 wireguard-tools (apt install wireguard-tools) 或升级 openssl >= 1.1.0。"
    echo "-> 请求的 WARP 身份未就绪，拒绝改用直连出站。"
hr
    echo "错误：WARP 密钥生成失败，已停止部署。"
    return 1
  fi
fi
v4v6 basic
if [ "$wap" != yes ]; then
s1outtag=direct; s2outtag=direct; x1outtag=direct; x2outtag=direct; xip='"::/0", "0.0.0.0/0"'; sip='"::/0", "0.0.0.0/0"'; wap=warpargo
else
case "$warp" in
""|sx|xs) s1outtag=warp-out; s2outtag=warp-out; x1outtag=warp-out; x2outtag=warp-out; xip='"::/0", "0.0.0.0/0"'; sip='"::/0", "0.0.0.0/0"'; wap=warp ;;
s ) s1outtag=warp-out; s2outtag=warp-out; x1outtag=direct; x2outtag=direct; xip='"::/0", "0.0.0.0/0"'; sip='"::/0", "0.0.0.0/0"'; wap=warp ;;
s4) s1outtag=warp-out; s2outtag=direct; x1outtag=direct; x2outtag=direct; xip='"::/0", "0.0.0.0/0"'; sip='"0.0.0.0/0"'; wap=warp ;;
s6) s1outtag=warp-out; s2outtag=direct; x1outtag=direct; x2outtag=direct; xip='"::/0", "0.0.0.0/0"'; sip='"::/0"'; wap=warp ;;
x ) s1outtag=direct; s2outtag=direct; x1outtag=warp-out; x2outtag=warp-out; xip='"::/0", "0.0.0.0/0"'; sip='"::/0", "0.0.0.0/0"'; wap=warp ;;
x4) s1outtag=direct; s2outtag=direct; x1outtag=warp-out; x2outtag=direct; xip='"0.0.0.0/0"'; sip='"::/0", "0.0.0.0/0"'; wap=warp ;;
x6) s1outtag=direct; s2outtag=direct; x1outtag=warp-out; x2outtag=direct; xip='"::/0"'; sip='"::/0", "0.0.0.0/0"'; wap=warp ;;
s4x4|x4s4) s1outtag=warp-out; s2outtag=direct; x1outtag=warp-out; x2outtag=direct; xip='"0.0.0.0/0"'; sip='"0.0.0.0/0"'; wap=warp ;;
s4x6|x6s4) s1outtag=warp-out; s2outtag=direct; x1outtag=warp-out; x2outtag=direct; xip='"::/0"'; sip='"0.0.0.0/0"'; wap=warp ;;
s6x4|x4s6) s1outtag=warp-out; s2outtag=direct; x1outtag=warp-out; x2outtag=direct; xip='"0.0.0.0/0"'; sip='"::/0"'; wap=warp ;;
s6x6|x6s6) s1outtag=warp-out; s2outtag=direct; x1outtag=warp-out; x2outtag=direct; xip='"::/0"'; sip='"::/0"'; wap=warp ;;
sx4|x4s) s1outtag=warp-out; s2outtag=warp-out; x1outtag=warp-out; x2outtag=direct; xip='"0.0.0.0/0"'; sip='"::/0", "0.0.0.0/0"'; wap=warp ;;
sx6|x6s) s1outtag=warp-out; s2outtag=warp-out; x1outtag=warp-out; x2outtag=direct; xip='"::/0"'; sip='"::/0", "0.0.0.0/0"'; wap=warp ;;
xs4|s4x) s1outtag=warp-out; s2outtag=direct; x1outtag=warp-out; x2outtag=warp-out; xip='"::/0", "0.0.0.0/0"'; sip='"0.0.0.0/0"'; wap=warp ;;
xs6|s6x) s1outtag=warp-out; s2outtag=direct; x1outtag=warp-out; x2outtag=warp-out; xip='"::/0", "0.0.0.0/0"'; sip='"::/0"'; wap=warp ;;
* ) s1outtag=direct; s2outtag=direct; x1outtag=direct; x2outtag=direct; xip='"::/0", "0.0.0.0/0"'; sip='"::/0", "0.0.0.0/0"'; wap=warpargo ;;
esac
fi
case "$warp" in *x4*) wxryx='ForceIPv4' ;; *x6*) wxryx='ForceIPv6' ;; *) wxryx='ForceIPv6v4' ;; esac
# 复用本函数开头 v4v6() 已探测到的结果，避免再发起两次 icanhazip 探测（每次最多阻塞 5 秒）。
# $v4 / $v6 非空即代表对应协议栈的出站连通性已确认。
[ -n "$v4" ] && v4_ok=true
[ -n "$v6" ] && v6_ok=true
if [ "$v4_ok" = true ] && [ "$v6_ok" = true ]; then
case "$warp" in *s4*) sbyx='prefer_ipv4' ;; *) sbyx='prefer_ipv6' ;; esac
case "$warp" in *x4*) xryx='ForceIPv4v6' ;; *x*) xryx='ForceIPv6v4' ;; *) xryx='ForceIPv4v6' ;; esac
elif [ "$v4_ok" = true ] && [ "$v6_ok" != true ]; then
case "$warp" in *s4*) sbyx='ipv4_only' ;; *) sbyx='prefer_ipv6' ;; esac
case "$warp" in *x4*) xryx='ForceIPv4' ;; *x*) xryx='ForceIPv6v4' ;; *) xryx='ForceIPv4v6' ;; esac
elif [ "$v4_ok" != true ] && [ "$v6_ok" = true ]; then
case "$warp" in *s6*) sbyx='ipv6_only' ;; *) sbyx='prefer_ipv4' ;; esac
case "$warp" in *x6*) xryx='ForceIPv6' ;; *x*) xryx='ForceIPv4v6' ;; *) xryx='ForceIPv6v4' ;; esac
else
# 双栈探测均失败（如临时断网）时兜底默认值，避免向内核配置写入空的 domainStrategy 导致启动失败
sbyx='prefer_ipv4'
xryx='ForceIPv4v6'
fi
# 系统 IP 策略负责原生 direct 出站；WARP 中显式的 s4/s6/x4/x6 仍独立决定隧道内协议族。
[ -z "$ip_policy_xray_strategy" ] || xryx="$ip_policy_xray_strategy"
case "$warp" in
  *s4*|*s6*) ;;
  *) [ -z "$ip_policy_sing_strategy" ] || sbyx="$ip_policy_sing_strategy" ;;
esac
}
#============================================================
# [第5段] 内核下载函数（含哈希校验）
#------------------------------------------------------------
# 🎯 架构说明：
# - 本大段包含 upxray() (Xray下载与SHA256校验)、upsingbox() (Singbox下载)。
# - 关联性：由第 8 段 (安装编排主函数 ins()) 在初次部署或第 11 段 (upx/ups内核更新) 运行时调用，提供可运行的物理二进制文件。
#============================================================
release_json(){
  local repository="$1" version="${2:-latest}" url
  if [ "$version" = latest ]; then url="https://api.github.com/repos/$repository/releases/latest"
  else
    [[ "$version" =~ ^v?[0-9]+(\.[0-9]+){1,3}([-A-Za-z0-9.]*)?$ ]] || return 1
    url="https://api.github.com/repos/$repository/releases/tags/$version"
  fi
  if command -v curl >/dev/null 2>&1; then curl -fsSL --connect-timeout 10 --max-time 60 --retry 2 "$url"
  elif command -v wget >/dev/null 2>&1; then wget -qO- --timeout=30 --tries=2 "$url"
  else return 1; fi
}

release_tag(){
  local tag
  tag=$(printf '%s\n' "$1" | sed -n 's/^[[:space:]]*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
  [[ "$tag" =~ ^v?[0-9]+(\.[0-9]+){1,3}([-A-Za-z0-9.]*)?$ ]] || return 1
  printf '%s' "$tag"
}

release_asset_digest(){
  local digest
  digest=$(printf '%s\n' "$1" | awk -v target="$2" '
    /"name":[[:space:]]*"/ {
      name=$0; sub(/^.*"name":[[:space:]]*"/, "", name); sub(/".*$/, "", name)
      wanted=(name == target)
    }
    wanted && /"digest":[[:space:]]*"sha256:/ {
      value=$0; sub(/^.*"digest":[[:space:]]*"sha256:/, "", value); sub(/".*$/, "", value)
      print value; exit
    }
  ')
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
  printf '%s' "$digest"
}

activate_core_candidate(){
  local core="$1" candidate="$2" binary="$HOME/agsbx/$1" config target backup was_running=no
  case "$core" in xray) config=xr.json; target=xray ;; sing-box) config=sb.json; target=sb ;; caddy) config=Caddyfile; target=caddy ;; *) return 1 ;; esac
  [ -f "$candidate" ] && [ ! -L "$candidate" ] && [ ! -L "$binary" ] || return 1
  chmod 700 "$candidate" && "$candidate" version >/dev/null 2>&1 || return 1
  if [ -s "$HOME/agsbx/$config" ]; then
    case "$core" in
      xray) validate_xray_special_version "$candidate" "$HOME/agsbx/$config" && "$candidate" run -test -c "$HOME/agsbx/$config" >/dev/null 2>&1 || return 1 ;;
      sing-box) "$candidate" check -c "$HOME/agsbx/$config" >/dev/null 2>&1 || return 1 ;;
      caddy) "$candidate" validate --config "$HOME/agsbx/$config" >/dev/null 2>&1 || return 1 ;;
    esac
  fi
  agsbx_component_running "$core" && was_running=yes
  backup=$(mktemp -d "$HOME/agsbx/.kernel-rollback.XXXXXX") || return 1
  if [ -e "$binary" ]; then cp -a -- "$binary" "$backup/previous" || { rmdir "$backup"; return 1; }; fi
  if ! mv -f -- "$candidate" "$binary"; then rm -rf -- "$backup"; return 1; fi
  if [ "$was_running" = yes ] && ! kctl restart "$target"; then
    echo "错误：新 $core 未正常启动，尝试恢复原内核。"
    if ! stop_managed_service "$core"; then echo "恢复备份保留在：$backup"; return 1; fi
    if [ -f "$backup/previous" ]; then
      cp -a -- "$backup/previous" "$backup/restore" && mv -f -- "$backup/restore" "$binary" \
        && kctl start "$target" || { echo "错误：旧内核恢复不完整，备份：$backup"; return 1; }
    fi
    rm -rf -- "$backup"
    return 1
  fi
  rm -rf -- "$backup"
}

install_script_shortcut(){
  local mode="$1" destination source temporary downloaded_version
  destination=$(managed_script_path) || return 1
  source="${BASH_SOURCE[0]}"
  mkdir -p "${destination%/*}" || return 1
  if [ -e "$destination" ] || [ -L "$destination" ]; then
    shortcut_is_owned "$destination" || { echo "错误：快捷命令路径不属于 Airgosbx。"; return 1; }
  fi
  temporary=$(mktemp "${destination%/*}/.agsbx-script.XXXXXX") || return 1
  if [ "$mode" = current ] && [ -f "$source" ] && [ ! -L "$source" ]; then
    cp -- "$source" "$temporary" || { rm -f "$temporary"; return 1; }
  else
    fetch_file "$agsbxurl" "$temporary" || { rm -f "$temporary"; return 1; }
    if [ "$mode" = current ]; then
      downloaded_version=$(sed -n "s/^AIRGOSBX_VERSION='\\([^']*\\)'.*/\\1/p" "$temporary")
      [ "$downloaded_version" = "$AIRGOSBX_VERSION" ] || {
        rm -f "$temporary"; echo "错误：下载期间脚本版本已变化，请保存脚本到文件后重新部署。"; return 1;
      }
    fi
  fi
  if ! shortcut_is_owned "$temporary" || ! env -u BASH_ENV -u ENV bash --noprofile --norc -n "$temporary" \
    || ! chmod 700 "$temporary" || ! mv -f -- "$temporary" "$destination"; then
    rm -f "$temporary"; echo "错误：快捷命令验证或替换失败，已保留可用版本。"; return 1
  fi
  SCRIPT_PATH="$destination"
}

refresh_runtime_cron(){
  local before after component cfg mode=runtime bridge_boot=no bridge_script='' entry
  [ "$rep_mode" != yes ] || mode=runtime-rep
  before=$(mktemp) && after=$(mktemp) || return 1
  read_crontab_or_empty "$before" && filter_component_cron "$before" "$after" "$mode" \
    || { rm -f "$before" "$after"; return 1; }
  if ! pidof systemd >/dev/null 2>&1 && ! command -v rc-service >/dev/null 2>&1; then
    local bridge_req_rc=1
    secondary_bridge_requirement xray
    bridge_req_rc=$?
    if [ "$bridge_req_rc" -eq 2 ]; then
      rm -f "$before" "$after"
      echo "错误：二级代理状态文件缺失或损坏，拒绝写入无转接保护的 crontab。"
      return 1
    elif [ "$bridge_req_rc" -eq 0 ]; then
      bridge_script=$(managed_script_path) && shortcut_is_owned "$bridge_script" \
        && [ -s "$HOME/agsbx/xr.json" ] && [ -s "$HOME/agsbx/sb.json" ] || {
        rm -f "$before" "$after"
        echo "错误：Xray 转接开机任务缺少受管脚本或两核配置，未写入 crontab。"
        return 1
      }
      bridge_boot=yes
    fi
    for component in xray sing-box caddy; do
      [ "$component:$rep_mode" != caddy:yes ] || continue
      [ "$bridge_boot:$component" != yes:sing-box ] || continue
      case "$component" in xray) cfg=xr.json ;; sing-box) cfg=sb.json ;; caddy) cfg=Caddyfile ;; esac
      [ -s "$HOME/agsbx/$cfg" ] || continue
      if [ "$bridge_boot:$component" = yes:xray ]; then entry=$(component_cron_line xray bridge "$bridge_script")
      else entry=$(component_cron_line "$component"); fi
      [ "$?" = 0 ] && printf '%s # AIRGOSBX_CORE\n' "$entry" >> "$after" || { rm -f "$before" "$after"; return 1; }
    done
  fi
  if [ "$install_required_argo" = yes ]; then
    if [ -s "$argo_token_file" ]; then
      if ! pidof systemd >/dev/null 2>&1 && ! command -v rc-service >/dev/null 2>&1; then
        printf '%s\n' '@reboot sleep 10 && /bin/sh -c "unset GODEBUG; nohup $HOME/agsbx/cloudflared tunnel --no-autoupdate --edge-ip-version auto --protocol http2 run --token-file $HOME/agsbx/sbargotoken.log > $HOME/agsbx/argo.log 2>&1 &" # AIRGOSBX_ARGO' >> "$after"
      fi
    else
      valid_port "$argoport" || { rm -f "$before" "$after"; return 1; }
      printf '@reboot sleep 10 && env -u GODEBUG %s/agsbx/cloudflared tunnel --url %s://%s:%s %s--edge-ip-version auto --no-autoupdate --protocol http2 > %s/agsbx/argo.log 2>&1 # AIRGOSBX_ARGO\n' \
        "$HOME" "$argoscheme" "$argo_origin_host" "$argoport" "$argoxtls" "$HOME" >> "$after"
    fi
  fi
  crontab "$after" >/dev/null 2>&1 || { rm -f "$before" "$after"; return 1; }
  rm -f "$before" "$after"
}

upxray(){
  local version="${1:-latest}" metadata tag asset stage expected actual
  [ "$version" = latest ] || { case "$version" in v*) ;; *) version="v$version" ;; esac; }
  metadata=$(release_json XTLS/Xray-core "$version") && tag=$(release_tag "$metadata") || return 1
  case "$cpu" in amd64) asset=Xray-linux-64.zip ;; arm64) asset=Xray-linux-arm64-v8a.zip ;; *) return 1 ;; esac
  stage=$(mktemp -d "$HOME/agsbx/.stage-xray.XXXXXX") || return 1
  echo "正在下载 Xray 内核：$tag（$asset）……"
  if ! fetch_file "https://github.com/XTLS/Xray-core/releases/download/$tag/$asset" "$stage/archive.zip" progress \
    || ! fetch_file "https://github.com/XTLS/Xray-core/releases/download/$tag/$asset.dgst" "$stage/archive.dgst"; then
    rm -rf -- "$stage"; return 1
  fi
  expected=$(grep -iE 'sha2-256|sha256' "$stage/archive.dgst" | head -1 | awk -F= '{print $NF}' | tr -d '[:space:]' | tr A-F a-f)
  actual=$(sha256sum "$stage/archive.zip" 2>/dev/null | awk '{print $1}') || { rm -rf -- "$stage"; return 1; }
  if ! [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || [ "$expected" != "$actual" ]; then
    rm -rf -- "$stage"; echo "错误：Xray 完整性校验失败，未替换原内核。"; return 1
  fi
  echo "Xray SHA256 校验通过 ✓ ($actual)"
  if ! unzip -o "$stage/archive.zip" xray -d "$stage" >/dev/null 2>&1 \
    || ! activate_core_candidate xray "$stage/xray"; then
    rm -rf -- "$stage"; echo "错误：Xray 候选版本未成功启用。"; return 1
  fi
  rm -rf -- "$stage"
  echo "Xray 内核已安装：$tag"
}
upsingbox(){
  local version="${1:-latest}" metadata tag asset stage expected actual
  [ "$version" = latest ] || { case "$version" in v*) ;; *) version="v$version" ;; esac; }
  metadata=$(release_json SagerNet/sing-box "$version") && tag=$(release_tag "$metadata") || return 1
  asset="sing-box-${tag#v}-linux-$cpu.tar.gz"
  expected=$(release_asset_digest "$metadata" "$asset") || {
    echo "错误：GitHub 未提供该 Sing-box 资产的 SHA256，拒绝无校验下载。"; return 1;
  }
  stage=$(mktemp -d "$HOME/agsbx/.stage-singbox.XXXXXX") || return 1
  echo "正在下载 Sing-box 内核：$tag（$asset）……"
  if ! fetch_file "https://github.com/SagerNet/sing-box/releases/download/$tag/$asset" "$stage/archive.tar.gz" progress; then rm -rf -- "$stage"; return 1; fi
  actual=$(sha256sum "$stage/archive.tar.gz" 2>/dev/null | awk '{print $1}') || { rm -rf -- "$stage"; return 1; }
  if [ "$actual" != "$expected" ]; then rm -rf -- "$stage"; echo "错误：Sing-box SHA256 不匹配。"; return 1; fi
  echo "Sing-box SHA256 校验通过 ✓ ($actual)"
  if ! tar -xzf "$stage/archive.tar.gz" -C "$stage" "sing-box-${tag#v}-linux-$cpu/sing-box" \
    || ! activate_core_candidate sing-box "$stage/sing-box-${tag#v}-linux-$cpu/sing-box"; then
    rm -rf -- "$stage"; echo "错误：Sing-box 候选版本未成功启用。"; return 1
  fi
  rm -rf -- "$stage"
  echo "Sing-box 内核已安装：$tag"
}
tty_is_interactive(){
  [ -t 0 ] || { { [ -t 1 ] || [ -t 2 ]; } && [ -r /dev/tty ] && [ -w /dev/tty ]; }
}

tty_read_line(){
  local var_name="$1" mode="${2:-plain}" val='' rc=0
  if [ -t 0 ]; then
    if [ "$mode" = secret ]; then
      IFS= read -r -s val; rc=$?; echo
    else
      IFS= read -r val; rc=$?
    fi
  elif [ -r /dev/tty ]; then
    if [ "$mode" = secret ]; then
      IFS= read -r -s val < /dev/tty; rc=$?; echo
    else
      IFS= read -r val < /dev/tty; rc=$?
    fi
  else
    return 1
  fi
  [ "$rc" -eq 0 ] || return 1
  printf -v "$var_name" '%s' "$val"
}

upcaddy(){
# NaiveProxy 服务端＝带 forwardproxy@naive 分支的 Caddy。两种获取方式，按 CPU 架构与用户选择决定：
#   · 官方预编译（仅 amd64，klzgrad/forwardproxy 发布页）——1C1G 小机首选，零编译；
#   · xcaddy 现场编译（arm64 必走 / amd64 可选）——用 go.dev 官方 tarball 引导唯一标准 Go，全程自包含在暂存区。
# 预编译分支每次动态解析 GitHub Latest，不在脚本内固定或回退到旧版本号。
# 同一次 API 响应必须同时给出实际 tag、目标资产 URL 与该资产 SHA256；任一缺失都失败关闭。
local method="$naivebuild" ans
# 未显式指定获取方式时：确认存在可读取的交互终端后按架构询问；非交互或遇到 EOF 时拒绝静默落入现场编译。
if [ -z "$method" ]; then
  if tty_is_interactive; then
    if [ "$cpu" = amd64 ]; then
      subsection "Caddy(naive) 内核获取方式"
      echo "  [1] 下载官方预编译二进制（推荐，1C1G 小机友好，零编译）"
      echo "  [2] 用 xcaddy 现场编译（需下载 Go，耗时数分钟）"
      printf "  输入 1 或 2（默认 1）："
      if ! tty_read_line ans; then
        echo "错误：未读取到交互输入（EOF），已取消 Caddy(naive) 获取。"; return 1
      fi
      case "$ans" in 2) method=build ;; ''|1) method=dl ;; *) echo "错误：无效选项：$ans"; return 1 ;; esac
    else
      subsection "Caddy(naive) 内核获取方式"
      note_line "检测到 $cpu 架构：官方未提供预编译二进制，只能现场编译。"
      echo "  [1] 用 xcaddy 现场编译（需下载 Go，arm 性能足够，耗时数分钟）"
      echo "  [2] 放弃安装 NaiveProxy"
      printf "  输入 1 或 2（默认 1）："
      if ! tty_read_line ans; then
        echo "错误：未读取到交互输入（EOF），已放弃现场编译 Caddy(naive)。"; return 1
      fi
      case "$ans" in 2) echo "已跳过 NaiveProxy 安装。"; return 1 ;; ''|1) method=build ;; *) echo "错误：无效选项：$ans"; return 1 ;; esac
    fi
  else
    if [ "$cpu" = amd64 ]; then
      method=dl
    else
      echo "错误：$cpu 架构无官方预编译 Caddy(naive)，且当前为非交互环境无法选择。"
      echo "请在交互终端重试，或显式指定 naivebuild=build 启用现场编译。"
      return 1
    fi
  fi
fi
# 只接受文档公开的两种方式，避免拼写错误静默落入现场编译分支。
case "$method" in
  dl|build) ;;
  *)
    echo "错误：naivebuild 仅支持 dl 或 build，当前值为：$method"
    return 1
    ;;
esac
# arm64 没有预编译，显式要求 dl 时明确拒绝，不静默转为下载 Go 并现场编译。
if [ "$method" = dl ] && [ "$cpu" != amd64 ]; then
  echo "错误：$cpu 架构无官方预编译 Caddy(naive)，已拒绝在 naivebuild=dl 下自动转为现场编译；如需现场编译，请显式指定 naivebuild=build。"
  return 1
fi
local cstage="$HOME/agsbx/.stage_caddy"
rm -rf "$cstage"; mkdir -p "$cstage"
if [ "$method" = dl ]; then
  local caddy_api latest_tag caddy_digest caddy_actual caddy_asset caddy_url
  caddy_asset="caddy-forwardproxy-naive.tar.xz"
  caddy_api=$( (command -v curl >/dev/null 2>&1 && curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 30 "https://api.github.com/repos/klzgrad/forwardproxy/releases/latest") || (command -v wget >/dev/null 2>&1 && wget -qO- --timeout=15 "https://api.github.com/repos/klzgrad/forwardproxy/releases/latest") )
  latest_tag=$(printf '%s' "$caddy_api" | grep '"tag_name":' | head -1 | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/')
  caddy_url=$(printf '%s\n' "$caddy_api" | awk -v target="$caddy_asset" '
    /"name":[[:space:]]*"/ { wanted = index($0, "\"" target "\"") > 0 }
    wanted && /"browser_download_url":[[:space:]]*"/ {
      line=$0
      sub(/^.*"browser_download_url":[[:space:]]*"/, "", line)
      sub(/".*$/, "", line)
      print line
      exit
    }
  ')
  caddy_digest=$(printf '%s\n' "$caddy_api" | awk -v target="$caddy_asset" '
    /"name":[[:space:]]*"/ { wanted = index($0, "\"" target "\"") > 0 }
    wanted && /"digest":[[:space:]]*"sha256:/ {
      line=$0
      sub(/^.*"digest":[[:space:]]*"sha256:/, "", line)
      sub(/".*$/, "", line)
      print line
      exit
    }
  ')
  if [ -z "$latest_tag" ] || [ -z "$caddy_url" ]; then
    echo "错误：无法从 GitHub Latest API 确认当前版本及目标资产，已拒绝无来源下载（如遇 API 限流或预编译不可用，可改用 naivebuild=build 现场编译）。"
    rm -rf "$cstage"; return 1
  fi
  if ! printf '%s' "$caddy_digest" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "错误：当前 Latest 版本 $latest_tag 未提供资产 $caddy_asset 的有效 SHA256，已终止安装（可改用 naivebuild=build 现场编译）。"
    rm -rf "$cstage"; return 1
  fi
  echo "正在从 klzgrad/forwardproxy 官方发布页下载最新版预编译 Caddy(naive)：$latest_tag ……"
  local url="$caddy_url"
  local tmp="$cstage/caddy.tar.xz"
  if ! fetch_file "$url" "$tmp" progress || [ ! -s "$tmp" ]; then
    echo "错误：Caddy 最新版下载失败（网络不可达或 Latest 发布缺少对应资源；可改用 naivebuild=build 现场编译）。"; rm -rf "$cstage"; return 1
  fi
  # SHA256 必须来自同一 Latest API 响应中、名称精确匹配的目标资产；取不到时已在下载前失败关闭。
  caddy_actual=$(sha256sum "$tmp" 2>/dev/null | awk '{print $1}')
  if [ "$caddy_digest" != "$caddy_actual" ]; then
    echo "错误：Caddy 文件 SHA256 校验失败！下载可能已被篡改或资源损坏，终止安装。"
    echo "预期: $caddy_digest"
    echo "实际: $caddy_actual"
    rm -rf "$cstage"; return 1
  fi
  echo "SHA256 校验通过 ✓ ($caddy_actual)"
  printf 'source=github-release\ntag=%s\nasset=%s\nsha256=%s\n' \
    "$latest_tag" "$caddy_asset" "$caddy_digest" > "$cstage/caddy-build-info"
  # .tar.xz 解压：优先 GNU tar -J，缺则用 xz 管道兜底（兼容 busybox tar）。xz 已在 ensure_deps 中预置。
  if ! ( tar -xJf "$tmp" -C "$cstage" 2>/dev/null || ( xz -dc "$tmp" 2>/dev/null | tar -xf - -C "$cstage" 2>/dev/null ) ); then
    echo "错误：解压失败，可能缺少 xz 工具。请确认已安装 xz/xz-utils 后重试。"; rm -rf "$cstage"; return 1
  fi
else
  echo "正在引导 Go 工具链并用 xcaddy 编译 Caddy(naive)（下载约 150MB、耗时数分钟、建议 ≥1G 内存）……"
  local go_version_text gover go_meta go_file go_sha go_actual gotar
  go_version_text=$( (command -v curl >/dev/null 2>&1 && curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 30 --retry 2 "https://go.dev/VERSION?m=text") || (command -v wget >/dev/null 2>&1 && wget -qO- --timeout=15 --tries=2 "https://go.dev/VERSION?m=text") )
  gover=$(printf '%s\n' "$go_version_text" | head -1)
  if [[ ! "$gover" =~ ^go[0-9]+\.[0-9]+(\.[0-9]+)?((beta|rc)[0-9]+)?$ ]]; then
    echo "错误：go.dev 未返回有效的 Go 版本号：${gover:-空值}"
    rm -rf "$cstage"; return 1
  fi
  go_file="${gover}.linux-${cpu}.tar.gz"
  go_meta=$( (command -v curl >/dev/null 2>&1 && curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 30 --retry 2 "https://go.dev/dl/?mode=json") || (command -v wget >/dev/null 2>&1 && wget -qO- --timeout=15 --tries=2 "https://go.dev/dl/?mode=json") )
  if [ -z "$go_meta" ]; then echo "错误：无法从 go.dev 获取 Go 下载校验信息。"; rm -rf "$cstage"; return 1; fi
  # 官方 JSON 中 filename 与 sha256 位于同一文件对象内；只提取当前版本、Linux、当前 CPU 对应归档的哈希。
  go_sha=$(printf '%s\n' "$go_meta" | awk -v target="$go_file" '
    index($0, target) && /"filename"/ { found=1 }
    found && /"sha256"/ {
      line=$0
      sub(/^.*"sha256":[[:space:]]*"/, "", line)
      sub(/".*$/, "", line)
      print line
      exit
    }
    found && /"filename"/ && !index($0, target) { exit }
  ')
  if [[ ! "$go_sha" =~ ^[0-9a-f]{64}$ ]]; then
    echo "错误：go.dev 未返回 $go_file 的有效 SHA256，已拒绝下载未验证的 Go 工具链。"
    rm -rf "$cstage"; return 1
  fi
  if ! command -v sha256sum >/dev/null 2>&1; then
    echo "错误：系统缺少 sha256sum，无法安全校验 Go 工具链。"
    rm -rf "$cstage"; return 1
  fi
  gotar="$cstage/$go_file"
  echo "下载 Go 官方 tarball：$go_file ……"
  if ! fetch_file "https://go.dev/dl/$go_file" "$gotar" progress; then
    echo "错误：Go 官方 tarball 下载失败。"; rm -rf "$cstage"; return 1
  fi
  go_actual=$(sha256sum "$gotar" 2>/dev/null | awk '{print $1}')
  if [ "$go_actual" != "$go_sha" ]; then
    echo "错误：Go 工具链 SHA256 校验失败，下载可能损坏或被篡改，已终止编译。"
    echo "预期: $go_sha"
    echo "实际: ${go_actual:-无法计算}"
    rm -rf "$cstage"; return 1
  fi
  echo "Go 工具链 SHA256 校验通过 ✓ ($go_actual)"
  if ! tar -xzf "$gotar" -C "$cstage" 2>/dev/null; then
    echo "错误：Go 工具链解压失败。"; rm -rf "$cstage"; return 1
  fi
  if [ ! -x "$cstage/go/bin/go" ]; then echo "错误：Go 解压失败。"; rm -rf "$cstage"; return 1; fi
  # Go、xcaddy、模块/构建缓存、临时 HOME 与临时文件全部关在 cstage 子 shell；
  # 禁用继承的 Go/xcaddy 定制项，强制官方模块代理与校验数据库，失败时不作不安全降级。
  if ! mkdir -p "$cstage/home" "$cstage/gopath" "$cstage/gobin" "$cstage/gocache" "$cstage/gomodcache" "$cstage/gotmp" "$cstage/tmp" "$cstage/xdg_cache" "$cstage/xdg_config"; then
    echo "错误：无法创建隔离的 Caddy 编译目录。"; rm -rf "$cstage"; return 1
  fi
  if ! (
         unset GOBIN GOCACHE GOMODCACHE GOTMPDIR GOENV GOWORK GOPROXY GOSUMDB GOPRIVATE GONOPROXY GONOSUMDB GOINSECURE GOFLAGS GOAUTH GOEXPERIMENT GODEBUG GOVCS
         unset GOOS GOARCH GOAMD64 GO386 GOARM GOARM64 GOMIPS GOMIPS64 GOPPC64 GORISCV64
         unset CADDY_VERSION XCADDY_WHICH_GO XCADDY_GO_BUILD_FLAGS XCADDY_GO_MOD_FLAGS XCADDY_RACE_DETECTOR XCADDY_DEBUG XCADDY_SKIP_BUILD XCADDY_SETCAP
         unset GIT_CONFIG_PARAMETERS GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_SSH GIT_SSH_COMMAND GIT_ASKPASS SSH_ASKPASS GIT_PROXY_COMMAND
         export HOME="$cstage/home"
         export GOROOT="$cstage/go" GOPATH="$cstage/gopath" GOBIN="$cstage/gobin"
         export GOCACHE="$cstage/gocache" GOMODCACHE="$cstage/gomodcache" GOTMPDIR="$cstage/gotmp" TMPDIR="$cstage/tmp"
         export XDG_CACHE_HOME="$cstage/xdg_cache" XDG_CONFIG_HOME="$cstage/xdg_config"
         export GOENV=off GOWORK=off GO111MODULE=on GOTOOLCHAIN=local CGO_ENABLED=0
         export GOPROXY="https://proxy.golang.org,direct" GOSUMDB="sum.golang.org"
         export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_COUNT=0
         export PATH="$GOROOT/bin:$GOBIN:/usr/sbin:/usr/bin:/sbin:/bin"
         echo "Go 就绪：$("$GOROOT/bin/go" version 2>/dev/null)"
         caddy_version=$("$GOROOT/bin/go" list -m -f '{{.Version}}' github.com/caddyserver/caddy/v2@latest) &&
         xcaddy_version=$("$GOROOT/bin/go" list -m -f '{{.Version}}' github.com/caddyserver/xcaddy@latest) &&
         forwardproxy_api=$( (command -v curl >/dev/null 2>&1 && curl -fsSL --connect-timeout 5 "https://api.github.com/repos/klzgrad/forwardproxy/branches/naive") || (command -v wget >/dev/null 2>&1 && wget -qO- --timeout=5 "https://api.github.com/repos/klzgrad/forwardproxy/branches/naive") ) &&
         forwardproxy_commit=$(printf '%s\n' "$forwardproxy_api" | grep '"sha":' | head -1 | sed -E 's/.*"sha": *"([0-9a-f]+)".*/\1/') &&
         [ -n "$caddy_version" ] && [ -n "$xcaddy_version" ] && printf '%s' "$forwardproxy_commit" | grep -Eq '^[0-9a-f]{40}$' &&
         echo "安装当前最新版 xcaddy 构建器：$xcaddy_version ……" &&
         "$GOROOT/bin/go" install github.com/caddyserver/xcaddy/cmd/xcaddy@"$xcaddy_version" &&
         echo "编译当前最新版 Caddy $caddy_version + forwardproxy naive@$forwardproxy_commit（请耐心等待）……" &&
         cd "$cstage" &&
         "$GOBIN/xcaddy" build "$caddy_version" --output "$cstage/caddy" --with github.com/caddyserver/forwardproxy=github.com/klzgrad/forwardproxy@"$forwardproxy_commit" &&
         printf 'source=xcaddy-build\ncaddy=%s\nxcaddy=%s\nforwardproxy=%s\n' \
           "$caddy_version" "$xcaddy_version" "$forwardproxy_commit" > "$cstage/caddy-build-info"
       ); then
    echo "错误：Go/xcaddy 编译失败（可看上方报错；网络或内存不足是常见原因）。"; rm -rf "$cstage"; return 1
  fi
fi
# 定位产物：下载包内为 caddy，编译产物在 cstage/caddy
local newcaddy="$cstage/caddy"
[ -f "$newcaddy" ] || newcaddy=$(find "$cstage" -maxdepth 2 -type f -name caddy 2>/dev/null | head -1)
if [ ! -s "$newcaddy" ]; then echo "错误：未找到 caddy 可执行文件。"; rm -rf "$cstage"; return 1; fi
chmod +x "$newcaddy"
# 功能性硬校验：version 验证架构/文件可执行性，list-modules 精确确认 NaiveProxy 必需模块。
# 任一校验失败均丢弃暂存产物，绝不把普通 Caddy 或损坏内核安装到正式路径。
echo "正在对 Caddy(naive) 内核进行可执行性与功能组件校验……"
if ! "$newcaddy" version >/dev/null 2>&1; then echo "错误：caddy 不可执行（架构不符或文件损坏）。"; rm -rf "$cstage"; return 1; fi
if "$newcaddy" list-modules 2>/dev/null | grep -qx 'http.handlers.forward_proxy'; then
  if [ "$method" = dl ]; then
    echo "forward_proxy 模块校验通过 ✓（官方预编译内核已包含 NaiveProxy 插件）"
  else
    echo "forward_proxy 模块校验通过 ✓（Caddy + forwardproxy@naive 编译产物完整）"
  fi
else
  if [ "$method" = dl ]; then
    echo "错误：官方预编译 Caddy 中未检出 forward_proxy 模块，已拒绝安装。"
  else
    echo "错误：自行编译的 Caddy 中未检出 forward_proxy 模块，编译产物无效，已拒绝安装。"
  fi
  rm -rf "$cstage"; return 1
fi

activate_core_candidate caddy "$newcaddy" || { rm -rf -- "$cstage"; return 1; }
[ -s "$cstage/caddy-build-info" ] && mv -f "$cstage/caddy-build-info" "$HOME/agsbx/caddy_build_info"
rm -rf "$cstage"
if [ "$method" = dl ]; then
  echo "已安装 Caddy(naive) 官方预编译内核：$("$HOME/agsbx/caddy" version 2>/dev/null | head -1)"
else
  echo "已安装 VPS 自行编译的 Caddy(naive) 内核：$("$HOME/agsbx/caddy" version 2>/dev/null | head -1)"
fi
}
#============================================================
# [第6段] UUID 生成 + 协议配置生成函数
#   insuuid()     - 生成或读取 UUID
#   installxray() - 生成 Xray 的 inbound 配置（xr.json）
#   installsb()   - 生成 Sing-box 的 inbound 配置（sb.json）
#============================================================
atomic_text_file(){
  local target="$1" content="$2" temporary
  export -n content 2>/dev/null || true
  [ ! -L "$target" ] && { [ ! -e "$target" ] || [ -f "$target" ]; } || return 1
  temporary=$(mktemp "${target%/*}/.agsbx-text.XXXXXX") || return 1
  if ! printf '%s' "$content" > "$temporary" || ! chmod 600 "$temporary" || ! mv -f -- "$temporary" "$target"; then
    rm -f -- "$temporary"; return 1
  fi
}

# SS-2022 使用固定长度、规范的标准 Base64 密钥；生成、复用、导出与二级导入共用校验。
ss2022_key_valid(){
  local method="$1" key="$2" expected actual canonical
  case "$method" in
    2022-blake3-aes-128-gcm) expected=16 ;;
    2022-blake3-aes-256-gcm|2022-blake3-chacha20-poly1305) expected=32 ;;
    *) return 1 ;;
  esac
  case "$key" in ''|*[!A-Za-z0-9+/=]*) return 1 ;; esac
  [ "${#key}" -eq "$(( (expected + 2) / 3 * 4 ))" ] || return 1
  printf '%s' "$key" | base64 -d >/dev/null 2>&1 || return 1
  actual=$(printf '%s' "$key" | base64 -d 2>/dev/null | wc -c | tr -d '[:space:]')
  [ "$actual" = "$expected" ] || return 1
  canonical=$(printf '%s' "$key" | base64 -d 2>/dev/null | base64 | tr -d '\r\n') || return 1
  [ "$canonical" = "$key" ]
}

load_ss_key(){
  ss_method=''
  [ -f "$HOME/agsbx/sskey" ] && [ ! -L "$HOME/agsbx/sskey" ] && sskey=$(cat "$HOME/agsbx/sskey") || {
    echo "错误：已有 Shadowsocks-2022 密钥缺失或无效，未重置密钥、未生成配置或链接。"
    return 1
  }
  if ss2022_key_valid 2022-blake3-aes-256-gcm "$sskey"; then
    ss_method='2022-blake3-aes-256-gcm'
  elif ss2022_key_valid 2022-blake3-aes-128-gcm "$sskey"; then
    ss_method='2022-blake3-aes-128-gcm'
  else
    echo "错误：已有 Shadowsocks-2022 密钥缺失或无效，未重置密钥、未生成配置或链接。"
    return 1
  fi
}

# B 端分享链接与 A 的 securl 使用同一长度上限；可省略备注，但不截断认证或地址。
secondary_share_link(){
  local endpoint="$1" label
  [ "${#endpoint}" -le 4096 ] || { echo "错误：代理连接信息超过 4096 字符，未生成截断链接。" >&2; return 1; }
  label=$(uri_percent_encode "$2") || return 1
  if [ "$((${#endpoint} + ${#label} + 1))" -le 4096 ]; then
    printf '%s#%s' "$endpoint" "$label"
  else
    echo "提示：节点备注编码后过长，已省略备注，连接所需信息完整保留。" >&2
    printf '%s' "$endpoint"
  fi
}

prepare_transport_paths(){
  local profile flag value prepared=no
  for profile in xh vx vw vm xvd xva; do
    case "$profile" in xh) flag="$xhp" ;; vx) flag="$vxp" ;; vw) flag="$vwp" ;; vm) flag="$vmp" ;; xvd) flag="$xvcdn" ;; xva) flag="$xvargo" ;; esac
    [ "$flag" = yes ] || continue
    value="/$(openssl rand -hex 16)" || return 1
    [[ "$value" =~ ^/[0-9a-f]{32}$ ]] || return 1
    atomic_text_file "$HOME/agsbx/transport_$profile" "$value" || return 1
    prepared=yes
  done
  if [ "$prepared" = yes ]; then atomic_text_file "$HOME/agsbx/transport_paths_version" 1 || return 1; fi
  return 0
}

transport_path(){
  local profile="$1" value
  case "$profile" in xh|vx|vw|vm|xvd|xva) ;; *) return 1 ;; esac
  if [ -e "$HOME/agsbx/transport_$profile" ]; then
    value=$(cat "$HOME/agsbx/transport_$profile") || return 1
    [[ "$value" =~ ^/[0-9a-f]{32}$ ]] || return 1
  else
    [ ! -e "$HOME/agsbx/transport_paths_version" ] || { echo "错误：新部署缺少传输路径状态。" >&2; return 1; }
    # 旧部署只用于展示；其历史路径仍须与正在运行的配置一致。
    value="/$uuid-$profile"
  fi
  printf '%s' "$value"
}

inssockscred(){
  socks_user="agsbx-$(openssl rand -hex 8)" && socks_pass=$(openssl rand -hex 32) || return 1
  [[ "$socks_user" =~ ^agsbx-[0-9a-f]{16}$ ]] && [[ "$socks_pass" =~ ^[0-9a-f]{64}$ ]] || return 1
  atomic_text_file "$HOME/agsbx/socks_user" "$socks_user" \
    && atomic_text_file "$HOME/agsbx/socks_pass" "$socks_pass" \
    && atomic_text_file "$HOME/agsbx/socks_credentials_version" 2
}

load_socks_credentials(){
  if [ -e "$HOME/agsbx/socks_credentials_version" ]; then
    [ "$(cat "$HOME/agsbx/socks_credentials_version")" = 2 ] || return 1
    socks_user=$(cat "$HOME/agsbx/socks_user") && socks_pass=$(cat "$HOME/agsbx/socks_pass") || return 1
    [ -n "$socks_user" ] && [ -n "$socks_pass" ] || return 1
  else
    socks_user="$uuid"; socks_pass="$uuid"
  fi
  valid_plain_text "$socks_user" 255 && valid_plain_text "$socks_pass" 255
}

vmess_payload(){
  [ -n "$1" ] && [ -n "$2" ] && valid_port "$3" && [ -n "$uuid" ] && [ -n "$5" ] || {
    echo "错误：VMess 节点必要字段缺失（名称/地址/端口/UUID/路径），拒绝生成不完整链接。" >&2
    return 1
  }
  printf '{"v":"2","ps":"%s","add":"%s","port":"%s","id":"%s","aid":"0","scy":"auto","net":"ws","type":"none","host":"%s","path":"%s","tls":"%s","sni":"%s","fp":"chrome"}' \
    "$(json_escape "$1")" "$(json_escape "$2")" "$(json_escape "$3")" "$(json_escape "$uuid")" \
    "$(json_escape "$4")" "$(json_escape "$5")" "$(json_escape "$6")" "$(json_escape "$7")" | safe_base64
}

append_node_link(){
  local link="$1" rest='' authority='' hostport=''
  [ -n "$link" ] || { echo "错误：节点分享链接为空。" >&2; return 1; }
  case "$link" in
    *$'\n'*|*$'\r'*) echo "错误：节点分享链接包含非法换行符。" >&2; return 1 ;;
  esac
  if LC_ALL=C printf '%s' "$link" | grep -q '[[:cntrl:]]'; then
    echo "错误：节点分享链接包含非法控制字符。" >&2; return 1
  fi
  case "$link" in
    vless://*|hysteria2://*|tuic://*|anytls://*|naive+https://*|naive+quic://*|http2://*|http3://*|mierus://*|ss://*|socks5://*)
      rest="${link#*://}"
      rest="${rest%%#*}"
      authority="${rest%%\?*}"
      case "$authority" in
        *@*)
          [ -n "${authority%%@*}" ] && [ -n "${authority#*@}" ] || { echo "错误：节点分享链接缺少凭据或服务器地址。" >&2; return 1; }
          hostport="${authority#*@}"
          case "$hostport" in
            :*|*:) echo "错误：节点分享链接的主机或端口缺失。" >&2; return 1 ;;
          esac
          ;;
        *) echo "错误：节点分享链接缺少认证段。" >&2; return 1 ;;
      esac
      case "$rest" in
        *'?path=&'*|*'&path=&'*|*'&path='|*'&pbk=&'*|*'&pbk='|*'&sid=&'*|*'&sid='|*'encryption=&'*|*'&encryption=')
          echo "错误：节点分享链接包含缺失的必填参数（path/pbk/sid/encryption）。" >&2; return 1 ;;
      esac
      ;;
    vmess://*)
      rest="${link#vmess://}"
      [ -n "$rest" ] || { echo "错误：VMess 分享链接内容为空。" >&2; return 1; }
      case "$rest" in
        *@*)
          authority="${rest%%\?*}"
          [ -n "${authority%%@*}" ] && [ -n "${authority#*@}" ] || { echo "错误：VMess 链接缺少凭据或服务器地址。" >&2; return 1; }
          case "$rest" in *'?path=&'*|*'&path=&'*|*'&path=') echo "错误：VMess 链接缺少 path 参数。" >&2; return 1 ;; esac
          ;;
      esac
      ;;
    *)
      echo "错误：不支持或损坏的节点链接格式。" >&2; return 1 ;;
  esac
  node_links="${node_links}$link"$'\n'
}

publish_node_outputs(){
  local publish_mode="${1:-publish}" source_stage token="$subtoken" switch_mode=publish
  [ "$publish_mode" = publish ] || switch_mode=reuse
  if [ "$sub" = yes ]; then
    subscription_certificate_host >/dev/null || return 1
    [[ "$token" =~ ^[A-Za-z0-9_-]{16,128}$ ]] || return 1
    [ -n "$node_links" ] || return 1
    source_stage=$(mktemp -d "$HOME/agsbx/.subscription-src.XXXXXX") || return 1
    if ! chmod 700 "$source_stage" \
      || ! { printf '%s' "$node_links" | ip_policy_atomic_write "$source_stage/jhsub.txt" 600; }; then
      rm -rf -- "$source_stage"; return 1
    fi
    if [ -n "$clash_config" ]; then
      if ! { printf '%s\n' "$clash_config" | ip_policy_atomic_write "$source_stage/clmi.yaml" 600; }; then
        rm -rf -- "$source_stage"; return 1
      fi
    fi
    # 在私有暂存区完成认证与加密，再写入 V1 待发布绑定记录并整组切换。
    if ! stage_and_switch_subscription_tree "$switch_mode" "$token" "$source_stage"; then
      rm -rf -- "$source_stage"; return 1
    fi
    rm -rf -- "$source_stage" || true
    complete_subscription_publish "$token"
    return $?
  fi
  atomic_text_file "$HOME/agsbx/jh.txt" "$node_links" || return 1
  if [ -n "$clash_config" ]; then atomic_text_file "$HOME/agsbx/clmi.yaml" "$clash_config" || return 1
  else rm -f -- "$HOME/agsbx/clmi.yaml" || return 1; fi
  if [ "$publish_mode" = publish ]; then
    # 本次明确不启用订阅，回收旧发布意图、密码与原文快照；rep 快照仍能在后续失败时恢复旧记录。
    rm -f -- "$HOME/agsbx/sub_publish_pending" "$HOME/agsbx/subtoken.log" \
      "$HOME/agsbx/sub_password" "$HOME/agsbx/sub_auth_mode" "$HOME/agsbx/sub_format" \
      "$HOME/agsbx/sub_httpd.conf" "$HOME/agsbx/sub_gateway.sh" "$HOME/agsbx/sub_http_start.sh"
    cleanup_stale_subscription_plain '' || true
  fi
}

insuuid(){
if [ -z "$uuid" ] && [ ! -e "$HOME/agsbx/uuid" ]; then
if [ -e "$HOME/agsbx/sing-box" ]; then
uuid=$("$HOME/agsbx/sing-box" generate uuid)
else
uuid=$("$HOME/agsbx/xray" uuid)
fi
atomic_text_file "$HOME/agsbx/uuid" "$uuid" || return 1
elif [ -n "$uuid" ]; then
atomic_text_file "$HOME/agsbx/uuid" "$uuid" || return 1
fi
uuid=$(cat "$HOME/agsbx/uuid") || return 1
[ -n "$uuid" ] && valid_plain_text "$uuid" 256 || { echo "错误：UUID/密码状态无效。"; return 1; }
echo "协议凭据已保存。"
}

insobfspass(){
if [ -z "$obfs_pass" ] && [ ! -e "$HOME/agsbx/obfs_pass" ]; then
  obfs_pass=$(tr -dc 'a-zA-Z0-9' </dev/urandom | head -c 16)
  atomic_text_file "$HOME/agsbx/obfs_pass" "$obfs_pass" || return 1
elif [ -n "$obfs_pass" ]; then
  atomic_text_file "$HOME/agsbx/obfs_pass" "$obfs_pass" || return 1
fi
obfs_pass=$(cat "$HOME/agsbx/obfs_pass") || return 1
[ -n "$obfs_pass" ] && valid_plain_text "$obfs_pass" 256 || { echo "错误：Hysteria2 混淆密码状态无效。"; return 1; }
echo "Hysteria2 混淆密码：$obfs_pass"
}

insnaivecred(){
# NaiveProxy 凭据：用户名 + 密码。支持环境变量预设、交互终端读取（兼容管道安装并检查 /dev/tty 与 EOF）与幂等复用。
local can_prompt=0
if tty_is_interactive; then can_prompt=1; fi

if [ -z "$naiveuser" ]; then
  if [ -e "$HOME/agsbx/naive_user" ]; then
    naiveuser=$(cat "$HOME/agsbx/naive_user") || return 1
  else
    if [ "$can_prompt" = 1 ]; then
      printf "请输入 NaiveProxy 用户名（直接回车=自动随机生成）："
      tty_read_line naiveuser || naiveuser=''
    fi
    [ -n "$naiveuser" ] || naiveuser=$(tr -dc 'a-zA-Z0-9' </dev/urandom | head -c 20)
  fi
fi

if [ -z "$naivepass" ]; then
  if [ -e "$HOME/agsbx/naive_pass" ]; then
    naivepass=$(cat "$HOME/agsbx/naive_pass") || return 1
  else
    if [ "$can_prompt" = 1 ]; then
      printf "请输入 NaiveProxy 密码（直接回车=自动随机生成，输入隐藏）："
      tty_read_line naivepass secret || naivepass=''
    fi
    [ -n "$naivepass" ] || naivepass=$(tr -dc 'a-zA-Z0-9' </dev/urandom | head -c 20)
  fi
fi
# 先验证再持久化；保留字面密码（包括空格、-n 等），不让 echo 再解释内容。
validate_naive_credentials || return 1
atomic_text_file "$HOME/agsbx/naive_user" "$naiveuser" && \
  atomic_text_file "$HOME/agsbx/naive_pass" "$naivepass" || return 1
echo "NaiveProxy 凭据已生成并保存。"
}
fetch_file(){
  local fetch_url="$1" fetch_out="$2" rc=1
  local -a curl_display=(-sS) wget_display=(-q)
  if [ "${3:-}" = progress ]; then
    curl_display=(-#)
    wget_display=()
  fi
  case "$fetch_url" in https://*) ;; *) echo "错误：下载地址必须使用 HTTPS。" >&2; return 1 ;; esac
  if command -v curl >/dev/null 2>&1; then
    curl -fL "${curl_display[@]}" --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 600 --retry 2 -o "$fetch_out" "$fetch_url"
    rc=$?
  elif command -v wget >/dev/null 2>&1; then
    wget "${wget_display[@]}" -O "$fetch_out" --timeout=30 --tries=2 "$fetch_url"
    rc=$?
  else
    return 1
  fi
  if [ "$rc" -ne 0 ]; then
    rm -f -- "$fetch_out"
    return "$rc"
  fi
}
valid_domain(){
  local domain="$1" label last_label
  local -a labels=()
  # 先拒绝空值、换行、控制字符与非法字符，再校验总长、逐标签长度、首尾连字符与非纯数字 TLD。
  case "$domain" in
    ''|*[!A-Za-z0-9.-]*|.*|*.|*..*) return 1 ;;
  esac
  [ "${#domain}" -le 253 ] || return 1
  IFS='.' read -r -a labels <<< "$domain"
  [ "${#labels[@]}" -ge 2 ] || return 1
  for label in "${labels[@]}"; do
    [ "${#label}" -ge 1 ] && [ "${#label}" -le 63 ] || return 1
    case "$label" in -*|*-) return 1 ;; esac
  done
  last_label="${labels[$((${#labels[@]} - 1))]}"
  case "$last_label" in *[!0-9]*) ;; *) return 1 ;; esac
  return 0
}
is_yes(){
case "$(printf '%s' "$1" | tr 'A-Z' 'a-z')" in
  y|yes|1|true) return 0 ;;
  *) return 1 ;;
esac
}
valid_ipv4(){
  local ip="$1" part
  local -a parts=()
  case "$ip" in
    ''|*[!0-9.]*|.*|*.|*..*) return 1 ;;
  esac
  IFS='.' read -r -a parts <<< "$ip"
  [ "${#parts[@]}" -eq 4 ] || return 1
  for part in "${parts[@]}"; do
    [ "${#part}" -ge 1 ] && [ "${#part}" -le 3 ] || return 1
    case "$part" in 0?*) return 1 ;; esac
    [ "$((10#$part))" -le 255 ] 2>/dev/null || return 1
  done
  return 0
}
valid_ipv6(){
  local ip="$1" left right group left_count=0 right_count=0 total
  local -a left_groups=() right_groups=() groups=()
  case "$ip" in
    ''|*[!0-9A-Fa-f:]*) return 1 ;;
    *:*) ;;
    *) return 1 ;;
  esac
  case "$ip" in *:::*) return 1 ;; esac
  case "$ip" in *::*::*) return 1 ;; esac
  # 拒绝单个前导冒号或尾随冒号（:: 开头或结尾除外）。
  case "$ip" in
    ::*) ;;
    :*) return 1 ;;
  esac
  case "$ip" in
    *::) ;;
    *:) return 1 ;;
  esac
  if [[ "$ip" == *::* ]]; then
    left="${ip%%::*}"
    right="${ip#*::}"
    if [ -n "$left" ]; then
      case "$left" in :*|*:) return 1 ;; esac
      IFS=':' read -r -a left_groups <<< "$left"
      left_count=${#left_groups[@]}
      for group in "${left_groups[@]}"; do
        [ "${#group}" -ge 1 ] && [ "${#group}" -le 4 ] || return 1
      done
    fi
    if [ -n "$right" ]; then
      case "$right" in :*|*:) return 1 ;; esac
      IFS=':' read -r -a right_groups <<< "$right"
      right_count=${#right_groups[@]}
      for group in "${right_groups[@]}"; do
        [ "${#group}" -ge 1 ] && [ "${#group}" -le 4 ] || return 1
      done
    fi
    total=$((left_count + right_count))
    [ "$total" -le 7 ] || return 1
  else
    IFS=':' read -r -a groups <<< "$ip"
    [ "${#groups[@]}" -eq 8 ] || return 1
    for group in "${groups[@]}"; do
      [ "${#group}" -ge 1 ] && [ "${#group}" -le 4 ] || return 1
    done
  fi
  return 0
}
valid_ip(){ valid_ipv4 "$1" || valid_ipv6 "$1"; }

#============================================================
# Airgosbx 系统 IP 栈策略
# - 只保存 Airgosbx 将要改动的原值，不执行 source，避免状态文件变成代码入口。
# - 非空 ipv 负责应用策略；曾应用策略后取消 ipv，或卸载脚本时，恢复 VPS 原状态。
#============================================================
ip_policy_dir="$HOME/agsbx/ip_policy"
ip_policy_marker='AIRGOSBX_IP_POLICY_V1'
ip_policy_sysctl_file='/etc/sysctl.d/99-agsbx-ip-policy.conf'
ip_policy_gai_file='/etc/gai.conf'
ip_policy_gai_begin='# BEGIN AIRGOSBX IP POLICY'
ip_policy_gai_end='# END AIRGOSBX IP POLICY'
effective_ipv_mode=''
public_listen_address='::'
mita_dns_policy='USE_FIRST_IP'

ip_policy_atomic_write(){
  local target="$1" mode="$2" parent tmp
  [ ! -L "$target" ] || { echo "错误：拒绝写入符号链接：$target"; return 1; }
  parent=$(dirname "$target")
  [ -d "$parent" ] && [ ! -L "$parent" ] || { echo "错误：策略目录异常：$parent"; return 1; }
  tmp=$(mktemp "$parent/.agsbx-ip-policy.XXXXXX") || return 1
  if ! cat > "$tmp" || ! chmod "$mode" "$tmp" || ! mv -f "$tmp" "$target"; then
    rm -f "$tmp"
    return 1
  fi
}

ip_policy_state_write(){
  local key="$1" value="$2" target
  case "$key" in ''|*[!A-Za-z0-9_.-]*) return 1 ;; esac
  target="$ip_policy_dir/$key"
  printf '%s\n' "$value" | ip_policy_atomic_write "$target" 600
}

ip_policy_state_read(){
  local key="$1" target="$ip_policy_dir/$1"
  case "$key" in ''|*[!A-Za-z0-9_.-]*) return 1 ;; esac
  [ -f "$target" ] && [ ! -L "$target" ] || return 1
  cat "$target"
}

ip_policy_prepare_state(){
  if [ -L "$ip_policy_dir" ]; then
    echo "错误：IP 策略状态目录不能是符号链接：$ip_policy_dir"
    return 1
  fi
  if [ ! -d "$ip_policy_dir" ]; then
    mkdir -m 700 "$ip_policy_dir" || return 1
  fi
  chmod 700 "$ip_policy_dir" || return 1
  if [ -e "$ip_policy_dir/marker" ]; then
    [ -f "$ip_policy_dir/marker" ] && [ ! -L "$ip_policy_dir/marker" ] \
      && [ "$(cat "$ip_policy_dir/marker" 2>/dev/null)" = "$ip_policy_marker" ] \
      || { echo "错误：IP 策略状态标记损坏。"; return 1; }
  else
    if find "$ip_policy_dir" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null | grep -q .; then
      echo "错误：拒绝接管非 Airgosbx 创建的 IP 策略目录。"
      return 1
    fi
    ip_policy_state_write marker "$ip_policy_marker" || return 1
  fi
}

ip_policy_configure_runtime(){
  effective_ipv_mode="$1"
  public_listen_address='::'
  mita_dns_policy='USE_FIRST_IP'
  ip_policy_xray_strategy=''
  ip_policy_sing_strategy=''
  ip_policy_preferred_family=4
  case "$effective_ipv_mode" in
    4) public_listen_address='0.0.0.0'; mita_dns_policy='ONLY_IPv4'; ip_policy_xray_strategy='ForceIPv4'; ip_policy_sing_strategy='ipv4_only' ;;
    6) mita_dns_policy='ONLY_IPv6'; ip_policy_xray_strategy='ForceIPv6'; ip_policy_sing_strategy='ipv6_only'; ip_policy_preferred_family=6 ;;
    '4;6') mita_dns_policy='PREFER_IPv4'; ip_policy_xray_strategy='ForceIPv4v6'; ip_policy_sing_strategy='prefer_ipv4' ;;
    '6;4') mita_dns_policy='PREFER_IPv6'; ip_policy_xray_strategy='ForceIPv6v4'; ip_policy_sing_strategy='prefer_ipv6'; ip_policy_preferred_family=6 ;;
    '') ;;
    *) echo "错误：磁盘上的 Airgosbx IP 策略值无效。"; return 1 ;;
  esac
}

ip_policy_has_incomplete_state(){
  [ -d "$ip_policy_dir" ] && [ ! -L "$ip_policy_dir" ] || return 1
  [ "$(ip_policy_state_read marker 2>/dev/null)" = "$ip_policy_marker" ] || return 1
  [ ! -e "$ip_policy_dir/mode" ] && [ ! -L "$ip_policy_dir/mode" ]
}

ip_policy_load_runtime(){
  local saved_mode
  if [ ! -e "$ip_policy_dir" ]; then
    ip_policy_configure_runtime ''
    return
  fi
  [ -d "$ip_policy_dir" ] && [ ! -L "$ip_policy_dir" ] \
    || { echo "错误：IP 策略状态目录类型异常。"; return 1; }
  [ "$(ip_policy_state_read marker 2>/dev/null)" = "$ip_policy_marker" ] \
    || { echo "错误：IP 策略状态标记缺失或损坏。"; return 1; }
  saved_mode=$(ip_policy_state_read mode 2>/dev/null) \
    || { echo "错误：IP 策略状态不完整，缺少当前模式；可执行 ipv='' agsbx 或 agsbx del 按快照恢复原网络状态。"; return 1; }
  case "$saved_mode" in 4|6|'4;6'|'6;4') ;; *) echo "错误：已保存的 ipv 模式无效。"; return 1 ;; esac
  ip_policy_configure_runtime "$saved_mode"
}

ip_policy_remove_state(){
  [ -d "$ip_policy_dir" ] && [ ! -L "$ip_policy_dir" ] \
    && [ "$(ip_policy_state_read marker 2>/dev/null)" = "$ip_policy_marker" ] \
    || { echo "错误：拒绝删除异常的 IP 策略状态目录。"; return 1; }
  rm -rf -- "$ip_policy_dir"
}

reset_v4v6_probe(){
  v4v6_probed=''
  v4v6_ip_probed=''
  v4v6_geo_probed=''
  v4=''; v6=''; v4dq=''; v6dq=''
  v4_geo_ipinfo=''; v4_geo_ip2loc=''; v4_geo_ipsb=''; v4_geo_ipsb_src=''
  v6_geo_ipinfo=''; v6_geo_ip2loc=''; v6_geo_ipsb=''; v6_geo_ipsb_src=''
  v4_ip_asn=''; v4_ip_type=''; v4_ip_native=''; v4_ip_native_state=''; v4_ip_risk=''
  v6_ip_asn=''; v6_ip_type=''; v6_ip_native=''; v6_ip_native_state=''; v6_ip_risk=''
}

ip_family_topology(){
  local family="$1" devices count dev
  devices=$(ip "-$family" route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev" && (i+1)<=NF) print $(i+1)}' | sort -u)
  count=$(printf '%s\n' "$devices" | sed '/^$/d' | wc -l | tr -d ' ')
  case "$count" in
    0) printf '%s' no; return ;;
    1) dev=$(printf '%s\n' "$devices" | sed -n '1p') ;;
    *) printf '%s' unknown; return ;;
  esac
  case "$dev" in lo|wg*|warp*|tun*|tap*|tailscale*|docker*|br-*|veth*|virbr*|zt*) printf '%s' unknown; return ;; esac
  if ip "-$family" -o address show dev "$dev" scope global 2>/dev/null \
      | grep -Ev ' tentative| dadfailed' | grep -q .; then
    printf '%s' yes
  else
    printf '%s' no
  fi
}

probe_ip_capabilities(){
  local top4 top6
  reset_v4v6_probe
  v4v6 basic
  top4=$(ip_family_topology 4)
  top6=$(ip_family_topology 6)
  case "$top4:${v4:+yes}" in yes:yes) ipv4_capability=yes ;; no:) ipv4_capability=no ;; *) ipv4_capability=unknown ;; esac
  case "$top6:${v6:+yes}" in yes:yes) ipv6_capability=yes ;; no:) ipv6_capability=no ;; *) ipv6_capability=unknown ;; esac
}

ip_policy_guard_session(){
  local disabled_family="$1" ssh_server ancestor_pid ancestor_name depth=0
  if [ -n "${SSH_CONNECTION:-}" ]; then
    ssh_server=$(printf '%s\n' "$SSH_CONNECTION" | awk '{print $3}')
    if { [ "$disabled_family" = 4 ] && valid_ipv4 "$ssh_server"; } \
      || { [ "$disabled_family" = 6 ] && valid_ipv6 "$ssh_server"; }; then
      echo "错误：当前 SSH 正使用即将关闭的 IPv${disabled_family}，请先用目标协议族重新连接。"
      return 1
    fi
    valid_ip "$ssh_server" || { echo "错误：无法确认当前 SSH 使用的协议族，已停止切换。"; return 1; }
  else
    ancestor_pid=$PPID
    while [ "$ancestor_pid" -gt 1 ] 2>/dev/null && [ "$depth" -lt 12 ]; do
      ancestor_name=$(cat "/proc/$ancestor_pid/comm" 2>/dev/null)
      case "$ancestor_name" in sshd*) echo "错误：检测到 SSH 父进程但无法确认会话协议族，请从目标协议族 SSH 或云控制台执行。"; return 1 ;; esac
      ancestor_pid=$(awk '{print $4}' "/proc/$ancestor_pid/stat" 2>/dev/null)
      case "$ancestor_pid" in ''|*[!0-9]*) break ;; esac
      depth=$((depth + 1))
    done
    if [ ! -t 0 ] && [ ! -t 1 ] && [ ! -t 2 ]; then
      echo "错误：没有 SSH 会话信息时，单栈切换只允许从交互式本地或云控制台执行。"
      return 1
    fi
  fi
}

ip_policy_sysctl_owned(){
  [ -f "$ip_policy_sysctl_file" ] && [ ! -L "$ip_policy_sysctl_file" ] \
    && awk '
      NR == 1 {ok = ($0 == "# Airgosbx managed IP policy")}
      NR == 2 {ok = ok && ($0 == "net.ipv6.conf.all.disable_ipv6 = 1")}
      NR == 3 {ok = ok && ($0 == "net.ipv6.conf.default.disable_ipv6 = 1")}
      NR == 4 {ok = ok && ($0 == "net.ipv6.conf.lo.disable_ipv6 = 1")}
      NR == 5 {ok = ok && ($0 == "# End Airgosbx managed IP policy")}
      END {exit !(ok && NR == 5)}
    ' "$ip_policy_sysctl_file"
}

ip_policy_save_sysctl(){
  local key value interface index table records=''
  if [ -e "$ip_policy_dir/sysctl_saved" ]; then
    [ "$(ip_policy_state_read sysctl_saved 2>/dev/null)" = yes ] && [ -s "$ip_policy_dir/sysctl_interfaces" ]
    return $?
  fi
  [ ! -e "$ip_policy_sysctl_file" ] && [ ! -L "$ip_policy_sysctl_file" ] || {
    echo "错误：IP sysctl 文件已存在且没有对应快照。"; return 1;
  }
  for key in all default lo; do
    value=$(sysctl -n "net.ipv6.conf.$key.disable_ipv6" 2>/dev/null) || return 1
    case "$value" in 0|1) ;; *) return 1 ;; esac
    ip_policy_state_write "sysctl_$key" "$value" || return 1
  done
  for table in /proc/sys/net/ipv6/conf/*/disable_ipv6; do
    interface=${table%/disable_ipv6}; interface=${interface##*/}
    case "$interface" in all|default) continue ;; *[!A-Za-z0-9_.:-]*) return 1 ;; esac
    value=$(cat "$table") && index=$(cat "/sys/class/net/$interface/ifindex") || return 1
    case "$value:$index" in [01]:*) ;; *) return 1 ;; esac
    records="${records}$interface $index $value
"
  done
  [ -n "$records" ] || return 1
  ip_policy_state_write sysctl_interfaces "$records" || return 1
  ip -6 address save > "$ip_policy_dir/ipv6_addresses.save" \
    && ip -6 route save table all > "$ip_policy_dir/ipv6_routes.save" || return 1
  ip_policy_state_write sysctl_saved yes
}

ip_policy_apply_ipv4_only_sysctl(){
  ip_policy_prepare_state || return 1
  ip_policy_save_sysctl || return 1
  if [ -e "$ip_policy_sysctl_file" ] && ! ip_policy_sysctl_owned; then
    echo "错误：拒绝覆盖非 Airgosbx 管理的 sysctl 文件。"
    return 1
  fi
  {
    echo '# Airgosbx managed IP policy'
    echo 'net.ipv6.conf.all.disable_ipv6 = 1'
    echo 'net.ipv6.conf.default.disable_ipv6 = 1'
    echo 'net.ipv6.conf.lo.disable_ipv6 = 1'
    echo '# End Airgosbx managed IP policy'
  } | ip_policy_atomic_write "$ip_policy_sysctl_file" 600 || return 1
  sysctl -p "$ip_policy_sysctl_file" >/dev/null 2>&1 || return 1
  [ "$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)" = 1 ] \
    && [ "$(sysctl -n net.ipv6.conf.default.disable_ipv6 2>/dev/null)" = 1 ] \
    && [ "$(sysctl -n net.ipv6.conf.lo.disable_ipv6 2>/dev/null)" = 1 ]
}

# ip -6 address/route restore 在重新启用 IPv6 后重放快照时，内核已自动生成 ::1、fe80:: 与本地/直连路由；
# iproute2 的 restore_handler 会把 EEXIST 当作非致命项忽略并正常返回 0，但仍会经 rtnl_talk 向 stderr 打印重复提示。
# 此处保留文件重定向以兼容 ip route restore 的 ftell/fseek：成功时静默吞掉 EEXIST 噪音，真正失败时再输出真实错误。
ip_policy_restore_netlink(){
  local dump_file="$1" err_out='' filtered_err=''
  shift
  if ! err_out=$(LC_ALL=C "$@" < "$dump_file" 2>&1); then
    filtered_err=$(printf '%s\n' "$err_out" | grep -Ev '^[[:space:]]*$|already assigned|File exists' || true)
    if [ -n "$filtered_err" ]; then
      printf '%s\n' "$filtered_err" >&2
    elif [ -n "$err_out" ]; then
      printf '%s\n' "$err_out" >&2
    fi
    return 1
  fi
  return 0
}

ip_policy_restore_sysctl(){
  local all_value default_value interface index value current_index
  [ -e "$ip_policy_dir/sysctl_saved" ] || return 0
  [ "$(ip_policy_state_read sysctl_saved 2>/dev/null)" = yes ] || return 1
  if [ ! -s "$ip_policy_dir/sysctl_interfaces" ] || [ ! -f "$ip_policy_dir/ipv6_addresses.save" ] || [ ! -f "$ip_policy_dir/ipv6_routes.save" ]; then
    echo "错误：旧 IPv6 快照不含接口与地址记录，无法声称完整恢复；已保留原值供人工核对。"
    return 1
  fi
  all_value=$(ip_policy_state_read sysctl_all) && default_value=$(ip_policy_state_read sysctl_default) || return 1
  case "$all_value:$default_value" in [01]:[01]) ;; *) return 1 ;; esac
  if [ -e "$ip_policy_sysctl_file" ] || [ -L "$ip_policy_sysctl_file" ]; then
    ip_policy_sysctl_owned || { echo "错误：sysctl 文件被外部修改，拒绝覆盖。"; return 1; }
  fi
  while read -r interface index value; do
    [ -n "$interface" ] || continue
    case "$interface" in *[!A-Za-z0-9_.:-]*) return 1 ;; esac
    case "$value" in 0|1) ;; *) return 1 ;; esac
    current_index=$(cat "/sys/class/net/$interface/ifindex" 2>/dev/null) || return 1
    [ "$index" = "$current_index" ] || { echo "错误：接口标识已变化，保留 IPv6 恢复记录。"; return 1; }
  done < "$ip_policy_dir/sysctl_interfaces"
  # all 会覆盖所有接口与 default，必须先写，再恢复各自的原值。
  sysctl -w "net.ipv6.conf.all.disable_ipv6=$all_value" >/dev/null 2>&1 \
    && sysctl -w "net.ipv6.conf.default.disable_ipv6=$default_value" >/dev/null 2>&1 || return 1
  while read -r interface index value; do
    [ -n "$interface" ] || continue
    printf '%s\n' "$value" > "/proc/sys/net/ipv6/conf/$interface/disable_ipv6" || return 1
  done < "$ip_policy_dir/sysctl_interfaces"
  ip_policy_restore_netlink "$ip_policy_dir/ipv6_addresses.save" ip -6 address restore \
    && ip_policy_restore_netlink "$ip_policy_dir/ipv6_routes.save" ip -6 route restore || return 1
  if [ -e "$ip_policy_sysctl_file" ]; then rm -f -- "$ip_policy_sysctl_file" || return 1; fi
  return 0
}

ip_policy_gai_markers_valid(){
  [ ! -L "$ip_policy_gai_file" ] || return 1
  [ -e "$ip_policy_gai_file" ] || return 0
  [ -f "$ip_policy_gai_file" ] || return 1
  awk -v begin="$ip_policy_gai_begin" -v end="$ip_policy_gai_end" '
    $0 == begin {if (opened || closed) bad=1; opened=1; begins++; next}
    $0 == end {if (!opened || closed) bad=1; closed=1; ends++; next}
    END {
      if (bad) exit 1
      if (begins == 0 && ends == 0) exit 0
      exit !(begins == 1 && ends == 1 && opened && closed)
    }
  ' "$ip_policy_gai_file"
}

ip_policy_gai_has_external_precedence(){
  [ -f "$ip_policy_gai_file" ] || return 1
  awk -v begin="$ip_policy_gai_begin" -v end="$ip_policy_gai_end" '
    $0 == begin {managed=1; next}
    $0 == end {managed=0; next}
    !managed {
      line=$0
      sub(/^[[:space:]]*/, "", line)
      if (line !~ /^#/ && line ~ /^precedence[[:space:]]+/) found=1
    }
    END {exit !found}
  ' "$ip_policy_gai_file"
}

ip_policy_strip_gai_block_file(){
  local source_file="$1" dest_file="$2"
  awk -v begin="$ip_policy_gai_begin" -v end="$ip_policy_gai_end" '
    $0 == begin {managed=1; next}
    $0 == end {managed=0; next}
    !managed {print}
  ' "$source_file" > "$dest_file"
}

ip_policy_apply_precedence(){
  local mode="$1" mapped_precedence created=no managed_begin_count=0 gai_mode=644 current_mode
  local stripped_tmp='' candidate_tmp='' verify_tmp=''
  getconf GNU_LIBC_VERSION 2>/dev/null | grep -q '^glibc ' \
    || { echo "错误：双栈优先级只支持 glibc 系统。"; return 1; }
  ip_policy_gai_markers_valid || { echo "错误：/etc/gai.conf 类型或 Airgosbx 标记异常。"; return 1; }
  if ip_policy_gai_has_external_precedence; then
    echo "错误：/etc/gai.conf 已有管理员 precedence 规则，Airgosbx 不会覆盖。"
    return 1
  fi
  if [ -f "$ip_policy_gai_file" ]; then
    managed_begin_count=$(grep -Fxc "$ip_policy_gai_begin" "$ip_policy_gai_file" 2>/dev/null || true)
    if [ "$managed_begin_count" != 0 ] && [ ! -e "$ip_policy_dir/gai_touched" ]; then
      echo "错误：gai.conf 已有同名 Airgosbx 标记，但缺少原状态记录，拒绝接管。"
      return 1
    fi
    current_mode=$(stat -c '%a' "$ip_policy_gai_file" 2>/dev/null || true)
    [[ "$current_mode" =~ ^[0-7]{3,4}$ ]] && gai_mode="$current_mode"
  fi
  [ -e "$ip_policy_gai_file" ] || created=yes
  case "$mode" in '4;6') mapped_precedence=100 ;; '6;4') mapped_precedence=10 ;; *) return 1 ;; esac
  ip_policy_prepare_state || return 1
  stripped_tmp=$(mktemp "$ip_policy_dir/.agsbx-ip-policy.XXXXXX") || return 1
  candidate_tmp=$(mktemp "$ip_policy_dir/.agsbx-ip-policy.XXXXXX") || { rm -f -- "$stripped_tmp"; return 1; }
  verify_tmp=$(mktemp "$ip_policy_dir/.agsbx-ip-policy.XXXXXX") || { rm -f -- "$stripped_tmp" "$candidate_tmp"; return 1; }
  if [ -f "$ip_policy_gai_file" ]; then
    if ! ip_policy_strip_gai_block_file "$ip_policy_gai_file" "$stripped_tmp"; then
      rm -f -- "$stripped_tmp" "$candidate_tmp" "$verify_tmp"
      echo "错误：读取或处理现有 /etc/gai.conf 失败，已保留原文件。"
      return 1
    fi
  else
    : > "$stripped_tmp" || { rm -f -- "$stripped_tmp" "$candidate_tmp" "$verify_tmp"; return 1; }
  fi
  if ! cat "$stripped_tmp" > "$candidate_tmp" \
    || ! printf '%s\n%s\n%s\n%s\n%s\nprecedence ::ffff:0:0/96 %s\n%s\n' \
      "$ip_policy_gai_begin" \
      'precedence ::1/128 50' \
      'precedence ::/0 40' \
      'precedence 2002::/16 30' \
      'precedence ::/96 20' \
      "$mapped_precedence" \
      "$ip_policy_gai_end" >> "$candidate_tmp"; then
    rm -f -- "$stripped_tmp" "$candidate_tmp" "$verify_tmp"
    echo "错误：生成 /etc/gai.conf 候选文件失败，已保留原文件。"
    return 1
  fi
  if ! ip_policy_strip_gai_block_file "$candidate_tmp" "$verify_tmp" || ! cmp -s "$stripped_tmp" "$verify_tmp"; then
    rm -f -- "$stripped_tmp" "$candidate_tmp" "$verify_tmp"
    echo "错误：校验 /etc/gai.conf 候选文件非受管内容一致性失败，已保留原文件。"
    return 1
  fi
  if [ ! -e "$ip_policy_dir/gai_touched" ]; then
    if ! ip_policy_state_write gai_created "$created" || ! ip_policy_state_write gai_touched yes; then
      rm -f -- "$stripped_tmp" "$candidate_tmp" "$verify_tmp"
      return 1
    fi
  fi
  if ! ip_policy_atomic_write "$ip_policy_gai_file" "$gai_mode" < "$candidate_tmp"; then
    rm -f -- "$stripped_tmp" "$candidate_tmp" "$verify_tmp"
    return 1
  fi
  rm -f -- "$stripped_tmp" "$candidate_tmp" "$verify_tmp"
}

ip_policy_restore_gai(){
  local created gai_mode=644 current_mode stripped_tmp=''
  [ -e "$ip_policy_dir/gai_touched" ] || return 0
  [ "$(ip_policy_state_read gai_touched 2>/dev/null)" = yes ] || return 1
  created=$(ip_policy_state_read gai_created 2>/dev/null) || return 1
  case "$created" in yes|no) ;; *) return 1 ;; esac
  ip_policy_gai_markers_valid || { echo "错误：受管 gai.conf 标记已损坏，拒绝自动改写。"; return 1; }
  [ -f "$ip_policy_gai_file" ] || return 0
  current_mode=$(stat -c '%a' "$ip_policy_gai_file" 2>/dev/null || true)
  [[ "$current_mode" =~ ^[0-7]{3,4}$ ]] && gai_mode="$current_mode"
  stripped_tmp=$(mktemp "$ip_policy_dir/.agsbx-ip-policy.XXXXXX") || return 1
  if ! ip_policy_strip_gai_block_file "$ip_policy_gai_file" "$stripped_tmp"; then
    rm -f -- "$stripped_tmp"
    echo "错误：剥离 /etc/gai.conf 受管区块失败，已保留原文件。"
    return 1
  fi
  if grep -Fxq "$ip_policy_gai_begin" "$stripped_tmp" 2>/dev/null || grep -Fxq "$ip_policy_gai_end" "$stripped_tmp" 2>/dev/null; then
    rm -f -- "$stripped_tmp"
    echo "错误：恢复后的 /etc/gai.conf 仍残留受管标记，已保留原文件。"
    return 1
  fi
  if [ "$created" = yes ] && ! grep -q '[^[:space:]]' "$stripped_tmp" 2>/dev/null; then
    rm -f -- "$stripped_tmp"
    rm -f -- "$ip_policy_gai_file" || return 1
    return 0
  fi
  if ! ip_policy_atomic_write "$ip_policy_gai_file" "$gai_mode" < "$stripped_tmp"; then
    rm -f -- "$stripped_tmp"
    return 1
  fi
  rm -f -- "$stripped_tmp"
}

ip_policy_state_write_b64(){
  local key="$1" value="$2" encoded
  encoded=$(printf '%s' "$value" | safe_base64) || return 1
  ip_policy_state_write "$key" "$encoded"
}

ip_policy_state_read_b64(){
  local key="$1" encoded
  encoded=$(ip_policy_state_read "$key" 2>/dev/null) || return 1
  case "$encoded" in *[!A-Za-z0-9+/=]*) return 1 ;; esac
  printf '%s' "$encoded" | base64 -d 2>/dev/null
}

ip_policy_find_nm_uplink(){
  local devices count connection
  command -v nmcli >/dev/null 2>&1 \
    || { echo "错误：从双栈切换 IPv6-only 仅支持 NetworkManager。"; return 1; }
  if [ -d /etc/netplan ] && find /etc/netplan -maxdepth 1 -type f \( -name '*.yaml' -o -name '*.yml' \) -print -quit 2>/dev/null | grep -q .; then
    echo "错误：检测到 Netplan，Airgosbx 不会自动改写云网络配置。"
    return 1
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-networkd 2>/dev/null; then
    echo "错误：检测到活动的 systemd-networkd，IPv6-only 自动切换已停止。"
    return 1
  fi
  if [ -f /etc/network/interfaces ] \
    && awk '!/^[[:space:]]*(#|$)/ && /iface[[:space:]]+/ && $0 !~ /iface[[:space:]]+lo[[:space:]]/ {found=1} END{exit !found}' /etc/network/interfaces; then
    echo "错误：检测到 ifupdown 上联配置，IPv6-only 自动切换已停止。"
    return 1
  fi
  devices=$(
    {
      ip -4 route show default 2>/dev/null
      ip -6 route show default 2>/dev/null
    } | awk '{for(i=1;i<=NF;i++) if($i=="dev" && (i+1)<=NF) print $(i+1)}' | sort -u
  )
  count=$(printf '%s\n' "$devices" | sed '/^$/d' | wc -l | tr -d ' ')
  [ "$count" = 1 ] || { echo "错误：IPv6-only 要求唯一活动默认上联，当前检测到 ${count:-0} 个。"; return 1; }
  nm_policy_device=$(printf '%s\n' "$devices" | sed -n '1p')
  case "$nm_policy_device" in ''|*[!A-Za-z0-9_.:@-]*) echo "错误：默认上联设备名异常。"; return 1 ;; esac
  nm_policy_uuid=$(LC_ALL=C nmcli -e no -g GENERAL.CON-UUID device show "$nm_policy_device" 2>/dev/null | sed -n '1p')
  if ! printf '%s' "$nm_policy_uuid" | grep -Eq '^[0-9A-Fa-f-]{32,36}$'; then
    connection=$(LC_ALL=C nmcli -e no -g GENERAL.CONNECTION device show "$nm_policy_device" 2>/dev/null | sed -n '1p')
    [ -n "$connection" ] && [ "$connection" != '--' ] \
      || { echo "错误：默认上联不属于活动的 NetworkManager 连接。"; return 1; }
    nm_policy_uuid=$(LC_ALL=C nmcli -e no -g connection.uuid connection show "$connection" 2>/dev/null | sed -n '1p')
  fi
  printf '%s' "$nm_policy_uuid" | grep -Eq '^[0-9A-Fa-f-]{32,36}$' \
    || { echo "错误：无法确认 NetworkManager 上联 UUID。"; return 1; }
}

ip_policy_nm_property_value(){
  local uuid="$1" property="$2" raw separator
  raw=$(LC_ALL=C nmcli -e no -g "$property" connection show "$uuid" 2>/dev/null) || return 1
  case "$property" in
    ipv4.addresses|ipv4.routes) separator=',' ;;
    ipv4.dns) separator=' ' ;;
    *) printf '%s\n' "$raw" | sed -n '1p'; return ;;
  esac
  printf '%s\n' "$raw" | awk -v separator="$separator" '
    {if (NR > 1) printf "%s", separator; printf "%s", $0}
  '
}

ip_policy_save_nm(){
  local property key value saved_uuid saved_device
  local -a properties=(ipv4.method ipv4.addresses ipv4.gateway ipv4.routes ipv4.dns ipv4.link-local ipv4.may-fail)
  if [ -e "$ip_policy_dir/nm_saved" ]; then
    [ "$(ip_policy_state_read nm_saved 2>/dev/null)" = yes ] || return 1
    saved_uuid=$(ip_policy_state_read_b64 nm_uuid 2>/dev/null) || return 1
    saved_device=$(ip_policy_state_read_b64 nm_device 2>/dev/null) || return 1
    [ "$saved_uuid" = "$nm_policy_uuid" ] && [ "$saved_device" = "$nm_policy_device" ] \
      || { echo "错误：默认上联已变化，拒绝套用旧 NetworkManager 状态。"; return 1; }
    return
  fi
  ip_policy_state_write_b64 nm_uuid "$nm_policy_uuid" || return 1
  ip_policy_state_write_b64 nm_device "$nm_policy_device" || return 1
  for property in "${properties[@]}"; do
    value=$(ip_policy_nm_property_value "$nm_policy_uuid" "$property") \
      || { echo "错误：无法保存 NetworkManager 字段 $property。"; return 1; }
    key="nm_${property//./_}"
    ip_policy_state_write_b64 "$key" "$value" || return 1
  done
  ip_policy_state_write nm_saved yes
}

ip_policy_wait_nm_ipv4_state(){
  local device="$1" expected="$2" attempts="${3:-5}" attempt has_v4_addr has_v4_route has_v6_addr has_v6_route
  for ((attempt=1; attempt<=attempts; attempt++)); do
    has_v4_addr=no; has_v4_route=no; has_v6_addr=no; has_v6_route=no
    if ip -4 -o address show dev "$device" scope global 2>/dev/null \
        | grep -Ev ' tentative| dadfailed' | grep -q .; then
      has_v4_addr=yes
    fi
    if ip -4 route show default 2>/dev/null \
        | awk -v d="$device" '{for(i=1;i<=NF;i++) if($i=="dev" && $(i+1)==d) found=1} END{exit !found}'; then
      has_v4_route=yes
    fi
    if ip -6 -o address show dev "$device" scope global 2>/dev/null \
        | grep -Ev ' tentative| dadfailed' | grep -q .; then
      has_v6_addr=yes
    fi
    if ip -6 route show default 2>/dev/null \
        | awk -v d="$device" '{for(i=1;i<=NF;i++) if($i=="dev" && $(i+1)==d) found=1} END{exit !found}'; then
      has_v6_route=yes
    fi
    case "$expected" in
      disabled)
        if [ "$has_v4_addr" = no ] && [ "$has_v4_route" = no ] \
          && [ "$has_v6_addr" = yes ] && [ "$has_v6_route" = yes ]; then
          return 0
        fi
        ;;
      enabled)
        if [ "$has_v4_addr" = yes ] && [ "$has_v4_route" = yes ]; then
          return 0
        fi
        ;;
      *) return 1 ;;
    esac
    [ "$attempt" -lt "$attempts" ] && sleep 1
  done
  return 1
}

ip_policy_restore_nm(){
  local uuid device property key value saved_method='' current_method=''
  local -a properties=(ipv4.method ipv4.addresses ipv4.gateway ipv4.routes ipv4.dns ipv4.link-local ipv4.may-fail)
  local -a modify_args
  [ -e "$ip_policy_dir/nm_saved" ] || return 0
  [ "$(ip_policy_state_read nm_saved 2>/dev/null)" = yes ] || return 1
  command -v nmcli >/dev/null 2>&1 || { echo "错误：恢复原 IPv4 上联需要 nmcli。"; return 1; }
  uuid=$(ip_policy_state_read_b64 nm_uuid 2>/dev/null) || return 1
  device=$(ip_policy_state_read_b64 nm_device 2>/dev/null) || return 1
  printf '%s' "$uuid" | grep -Eq '^[0-9A-Fa-f-]{32,36}$' || return 1
  case "$device" in ''|*[!A-Za-z0-9_.:@-]*) return 1 ;; esac
  nmcli -g connection.uuid connection show "$uuid" >/dev/null 2>&1 \
    || { echo "错误：原 NetworkManager 连接已不存在。"; return 1; }
  modify_args=(nmcli connection modify "$uuid")
  for property in "${properties[@]}"; do
    key="nm_${property//./_}"
    value=$(ip_policy_state_read_b64 "$key" 2>/dev/null) || return 1
    [ "$property" != ipv4.method ] || saved_method="$value"
    modify_args+=("$property" "$value")
  done
  "${modify_args[@]}" >/dev/null 2>&1 || return 1
  current_method=$(ip_policy_nm_property_value "$uuid" ipv4.method 2>/dev/null) || return 1
  [ "$current_method" = "$saved_method" ] || return 1
  nmcli device reapply "$device" >/dev/null 2>&1 || return 1
  case "$saved_method" in
    auto|manual) ip_policy_wait_nm_ipv4_state "$device" enabled 10 || return 1 ;;
    disabled) ip_policy_wait_nm_ipv4_state "$device" disabled 5 || return 1 ;;
  esac
}

ip_policy_apply_ipv6_only_nm(){
  local uuid device
  ip_policy_find_nm_uplink || return 1
  ip_policy_prepare_state || return 1
  ip_policy_save_nm || return 1
  uuid="$nm_policy_uuid"
  device="$nm_policy_device"
  if ! nmcli connection modify "$uuid" \
      ipv4.method disabled ipv4.addresses '' ipv4.gateway '' ipv4.routes '' ipv4.dns '' \
      ipv4.link-local disabled ipv4.may-fail yes >/dev/null 2>&1 \
    || [ "$(ip_policy_nm_property_value "$uuid" ipv4.method 2>/dev/null)" != disabled ] \
    || ! nmcli device reapply "$device" >/dev/null 2>&1 \
    || ! ip_policy_wait_nm_ipv4_state "$device" disabled 5; then
    echo "错误：NetworkManager 无法安全地即时禁用 IPv4，正在恢复原连接设置。"
    ip_policy_restore_nm >/dev/null 2>&1 || echo "严重错误：NetworkManager 原设置自动恢复失败，请使用云控制台处理。"
    return 1
  fi
}

ip_policy_restore_base(){
  ip_policy_restore_nm || { echo "错误：恢复原 NetworkManager 设置失败。"; return 1; }
  ip_policy_restore_sysctl || { echo "错误：恢复原 IPv6 sysctl 失败。"; return 1; }
  ip_policy_restore_gai || { echo "错误：恢复原 gai.conf 失败。"; return 1; }
}

ip_policy_prune_backups_for_mode(){
  local mode="$1" file
  case "$mode" in
    4)
      for file in nm_saved nm_uuid nm_device nm_ipv4_method nm_ipv4_addresses nm_ipv4_gateway nm_ipv4_routes nm_ipv4_dns nm_ipv4_link-local nm_ipv4_may-fail gai_touched gai_created; do
        rm -f -- "$ip_policy_dir/$file"
      done
      ;;
    6)
      for file in sysctl_saved sysctl_all sysctl_default sysctl_lo sysctl_interfaces ipv6_addresses.save ipv6_routes.save gai_touched gai_created; do
        rm -f -- "$ip_policy_dir/$file"
      done
      ;;
    '4;6'|'6;4')
      for file in sysctl_saved sysctl_all sysctl_default sysctl_lo sysctl_interfaces ipv6_addresses.save ipv6_routes.save nm_saved nm_uuid nm_device nm_ipv4_method nm_ipv4_addresses nm_ipv4_gateway nm_ipv4_routes nm_ipv4_dns nm_ipv4_link-local nm_ipv4_may-fail; do
        rm -f -- "$ip_policy_dir/$file"
      done
      ;;
    *) return 1 ;;
  esac
}

ip_policy_reapply_previous_mode(){
  local mode="$1"
  case "$mode" in
    4)
      [ -e "$ip_policy_dir/sysctl_saved" ] || return 0
      ip_policy_apply_ipv4_only_sysctl
      ;;
    6)
      [ -e "$ip_policy_dir/nm_saved" ] || return 0
      ip_policy_apply_ipv6_only_nm
      ;;
    '4;6'|'6;4')
      [ -e "$ip_policy_dir/gai_touched" ] || return 0
      ip_policy_apply_precedence "$mode"
      ;;
    *) return 1 ;;
  esac
}

ip_policy_saved_source(){
  local mode="${1:-}" saved_source=''
  if [ -f "$ip_policy_dir/source" ] && [ ! -L "$ip_policy_dir/source" ]; then
    saved_source=$(ip_policy_state_read source 2>/dev/null || true)
    case "$saved_source" in native|applied) printf '%s' "$saved_source"; return 0 ;; esac
  fi
  case "$mode" in
    4) [ -e "$ip_policy_dir/sysctl_saved" ] && printf applied || printf native ;;
    6) [ -e "$ip_policy_dir/nm_saved" ] && printf applied || printf native ;;
    '4;6'|'6;4') [ -e "$ip_policy_dir/gai_touched" ] && printf applied || printf native ;;
    *) printf '' ;;
  esac
}

ip_policy_mode_configuration_matches(){
  local mode="$1" source uuid expected_precedence
  source=$(ip_policy_saved_source "$mode")
  # 无论原本是原生符合还是脚本套用，相同模式均重新核对实时地址、默认路由与有效协议族，防止拓扑变化后误判。
  ip_policy_verify_mode "$mode" || return 1
  case "$mode" in
    4)
      if [ "$source" = applied ] || [ -e "$ip_policy_dir/sysctl_saved" ]; then
        ip_policy_sysctl_owned \
          && [ "$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)" = 1 ] \
          && [ "$(sysctl -n net.ipv6.conf.default.disable_ipv6 2>/dev/null)" = 1 ] \
          && [ "$(sysctl -n net.ipv6.conf.lo.disable_ipv6 2>/dev/null)" = 1 ]
      else
        return 0
      fi
      ;;
    6)
      if [ "$source" = applied ] || [ -e "$ip_policy_dir/nm_saved" ]; then
        uuid=$(ip_policy_state_read_b64 nm_uuid 2>/dev/null) || return 1
        command -v nmcli >/dev/null 2>&1 \
          && [ "$(nmcli -g ipv4.method connection show "$uuid" 2>/dev/null | sed -n '1p')" = disabled ]
      else
        return 0
      fi
      ;;
    '4;6'|'6;4')
      if [ "$source" = applied ] || [ -e "$ip_policy_dir/gai_touched" ] || { [ "$ipv4_capability" = yes ] && [ "$ipv6_capability" = yes ]; }; then
        case "$mode" in '4;6') expected_precedence=100 ;; *) expected_precedence=10 ;; esac
        ip_policy_gai_markers_valid && [ -f "$ip_policy_gai_file" ] \
          && awk -v begin="$ip_policy_gai_begin" -v end="$ip_policy_gai_end" -v want="$expected_precedence" '
            $0 == begin {managed=1; next}
            $0 == end {managed=0}
            managed && $1 == "precedence" && $2 == "::ffff:0:0/96" && $3 == want {found=1}
            END {exit !found}
          ' "$ip_policy_gai_file"
      else
        return 0
      fi
      ;;
    *) return 1 ;;
  esac
}

ip_policy_verify_mode(){
  local mode="$1" expected_precedence
  probe_ip_capabilities
  case "$mode" in
    4) [ "$ipv4_capability" = yes ] && [ "$ipv6_capability" = no ] ;;
    6) [ "$ipv4_capability" = no ] && [ "$ipv6_capability" = yes ] ;;
    '4;6'|'6;4')
      { [ "$ipv4_capability" = yes ] && [ "$ipv6_capability" = no ]; } \
        || { [ "$ipv4_capability" = no ] && [ "$ipv6_capability" = yes ]; } \
        || {
          [ "$ipv4_capability" = yes ] && [ "$ipv6_capability" = yes ] || return 1
          case "$mode" in '4;6') expected_precedence=100 ;; *) expected_precedence=10 ;; esac
          [ -f "$ip_policy_gai_file" ] \
            && awk -v begin="$ip_policy_gai_begin" -v end="$ip_policy_gai_end" -v want="$expected_precedence" '
              $0 == begin {managed=1; next}
              $0 == end {managed=0}
              managed && $1 == "precedence" && $2 == "::ffff:0:0/96" && $3 == want {found=1}
              END {exit !found}
            ' "$ip_policy_gai_file"
        }
      ;;
    *) return 1 ;;
  esac
}

ip_policy_apply_mode_from_base(){
  local mode="$1"
  ip_policy_applied_source=''
  probe_ip_capabilities
  case "$mode" in
    4)
      [ "$ipv4_capability" = yes ] \
        || { echo "错误：ipv=4 要求已确认可用的 IPv4，上联状态为 $ipv4_capability。"; return 1; }
      case "$ipv6_capability" in
        no) ip_policy_applied_source=native; return 0 ;;
        unknown) echo "错误：IPv6 状态无法确认，禁止误判后执行单栈切换。"; return 1 ;;
        yes) ;;
      esac
      ip_policy_guard_session 6 || return 1
      ip_policy_apply_ipv4_only_sysctl || return 1
      ip_policy_verify_mode 4 || { echo "错误：IPv4-only 应用后的公网栈验证失败。"; return 1; }
      ip_policy_applied_source=applied
      ;;
    6)
      [ "$ipv6_capability" = yes ] \
        || { echo "错误：ipv=6 要求已确认可用的 IPv6，上联状态为 $ipv6_capability。"; return 1; }
      case "$ipv4_capability" in
        no) ip_policy_applied_source=native; return 0 ;;
        unknown) echo "错误：IPv4 状态无法确认，禁止误判后执行单栈切换。"; return 1 ;;
        yes) ;;
      esac
      ip_policy_guard_session 4 || return 1
      ip_policy_apply_ipv6_only_nm || return 1
      ip_policy_verify_mode 6 || { echo "错误：IPv6-only 应用后的公网栈验证失败。"; return 1; }
      ip_policy_applied_source=applied
      ;;
    '4;6'|'6;4')
      if [ "$ipv4_capability" = unknown ] || [ "$ipv6_capability" = unknown ]; then
        echo "错误：至少一个协议族状态无法确认，未修改双栈优先级。"
        return 1
      fi
      if [ "$ipv4_capability" = no ] && [ "$ipv6_capability" = no ]; then
        echo "错误：未确认任何可用公网协议族。"
        return 1
      fi
      if [ "$ipv4_capability" = yes ] && [ "$ipv6_capability" = yes ]; then
        ip_policy_apply_precedence "$mode" || return 1
        ip_policy_verify_mode "$mode" || { echo "错误：双栈优先级应用后的验证失败。"; return 1; }
        ip_policy_applied_source=applied
      else
        ip_policy_applied_source=native
      fi
      ;;
    *) return 1 ;;
  esac
}

ip_policy_report_core_rebuild_needed(){
  local previous_mode="${1:-}" saved_ip=''
  local -a impacted=()
  if [ -s "$HOME/agsbx/sb.json" ]; then
    local sb_notes=''
    grep -q '"listen"[[:space:]]*:[[:space:]]*"0\.0\.0\.0"' "$HOME/agsbx/sb.json" 2>/dev/null && sb_notes='监听地址 0.0.0.0'
    if grep -Eq '"(ipv4_only|ipv6_only|prefer_ipv4|prefer_ipv6)"' "$HOME/agsbx/sb.json" 2>/dev/null; then
      sb_notes="${sb_notes:+$sb_notes + }DNS/出站策略"
    fi
    if [ -n "$sb_notes" ] || [ -n "$previous_mode" ]; then
      impacted+=("Sing-box（sb.json：${sb_notes:-原有部署网络策略}）")
    fi
  fi
  if [ -s "$HOME/agsbx/xr.json" ]; then
    local xr_notes=''
    grep -q '"listen"[[:space:]]*:[[:space:]]*"0\.0\.0\.0"' "$HOME/agsbx/xr.json" 2>/dev/null && xr_notes='监听地址 0.0.0.0'
    if grep -Eq '"ForceIPv4"|"ForceIPv6"|"ForceIPv4v6"|"ForceIPv6v4"' "$HOME/agsbx/xr.json" 2>/dev/null; then
      xr_notes="${xr_notes:+$xr_notes + }domainStrategy 策略"
    fi
    if [ -n "$xr_notes" ] || [ -n "$previous_mode" ]; then
      impacted+=("Xray（xr.json：${xr_notes:-原有部署网络策略}）")
    fi
  fi
  if [ -s "$HOME/agsbx/mita.json" ]; then
    local mita_notes=''
    grep -q '"listenIPAddress"[[:space:]]*:[[:space:]]*"0\.0\.0\.0"' "$HOME/agsbx/mita.json" 2>/dev/null && mita_notes='listenIPAddress 0.0.0.0'
    if grep -Eq '"dualStack"[[:space:]]*:[[:space:]]*"(ONLY_IPv4|ONLY_IPv6|PREFER_IPv4|PREFER_IPv6)"' "$HOME/agsbx/mita.json" 2>/dev/null; then
      mita_notes="${mita_notes:+$mita_notes + }dns.dualStack 策略"
    fi
    if [ -n "$mita_notes" ] || [ -n "$previous_mode" ]; then
      impacted+=("Mieru/Mita（mita.json：${mita_notes:-原有部署网络策略}）")
    fi
  fi
  if { [ -s "$HOME/agsbx/xr.json" ] && grep -q '"warp-out"' "$HOME/agsbx/xr.json" 2>/dev/null; } \
    || { [ -s "$HOME/agsbx/sb.json" ] && grep -q '"warp-out"' "$HOME/agsbx/sb.json" 2>/dev/null; }; then
    impacted+=("WARP 出站（外层对端地址仍沿用先前栈偏好）")
  fi
  if [ -s "$HOME/agsbx/server_ip.log" ]; then
    saved_ip=$(cat "$HOME/agsbx/server_ip.log" 2>/dev/null)
    [ -z "$saved_ip" ] || impacted+=("本地节点与订阅地址（server_ip.log 当前固定为 $saved_ip）")
  fi
  if [ "${#impacted[@]}" -gt 0 ]; then
    echo "注意：仅恢复了主机系统网络策略（原受管模式：${previous_mode:-未完成切换}），以下已生成核心配置未自动改写："
    local item
    for item in "${impacted[@]}"; do
      echo "  - $item"
    done
    echo "如需让代理核心监听地址、DNS 策略与分享链接同步恢复后的主机网络，请带齐原协议与订阅参数执行 agsbx rep。"
  fi
}

ip_policy_cancel_and_restore(){
  local notify_cores="${1:-no}" previous_mode=''
  [ -e "$ip_policy_dir" ] || {
    ip_policy_configure_runtime ''
    [ "$notify_cores" = yes ] && echo "当前未记录受管的系统 IP 策略，无需恢复主机网络设置。"
    return 0
  }
  if ip_policy_has_incomplete_state; then
    previous_mode='incomplete'
    echo "检测到未完成的 IP 策略切换状态，正在按快照恢复原 VPS IP 状态……"
  else
    ip_policy_load_runtime || return 1
    previous_mode="$effective_ipv_mode"
    echo "正在恢复 Airgosbx 修改前的 VPS IP 状态……"
  fi
  ip_policy_restore_base || return 1
  ip_policy_remove_state || return 1
  ip_policy_configure_runtime ''
  reset_v4v6_probe
  echo "VPS IP 原状态已恢复。"
  if [ "$notify_cores" = yes ]; then
    ip_policy_report_core_rebuild_needed "$previous_mode"
  fi
}

apply_requested_ip_policy(){
  local old_mode='' old_source='' target_mode="$ipv_request_mode" had_incomplete=no
  if ip_policy_has_incomplete_state; then
    if [ "$ipv_request_set" != yes ]; then
      ip_policy_load_runtime || return 1
    fi
    had_incomplete=yes
    ip_policy_configure_runtime ''
  else
    ip_policy_load_runtime || return 1
    old_mode="$effective_ipv_mode"
    [ -z "$old_mode" ] || old_source=$(ip_policy_saved_source "$old_mode")
  fi

  # 完全不传 ipv 只加载当前受管模式；显式 ipv="" 才取消并恢复原状态。
  [ "$ipv_request_set" = yes ] || return 0
  [ -n "$target_mode" ] || { ip_policy_cancel_and_restore no; return $?; }
  if [ "$old_mode" = "$target_mode" ] && ip_policy_mode_configuration_matches "$target_mode"; then
    [ -n "$old_source" ] && ip_policy_state_write source "$old_source" >/dev/null 2>&1 || true
    ip_policy_configure_runtime "$target_mode"
    echo "ipv=$target_mode 已处于目标状态（来源：${old_source:-verified}），无需重复切换。"
    return 0
  fi

  ip_policy_prepare_state || return 1
  if [ -n "$old_mode" ]; then
    echo "正在恢复基础网络状态，再从 ipv=$old_mode 切换到 ipv=$target_mode ……"
    ip_policy_restore_base || return 1
  elif [ "$had_incomplete" = yes ]; then
    echo "检测到未完成的 IP 策略切换状态，正在先恢复基础网络状态再切换到 ipv=$target_mode ……"
    ip_policy_restore_base || return 1
  fi
  if ip_policy_apply_mode_from_base "$target_mode" \
    && ip_policy_state_write mode "$target_mode" \
    && ip_policy_state_write source "${ip_policy_applied_source:-applied}" \
    && ip_policy_prune_backups_for_mode "$target_mode"; then
    ip_policy_configure_runtime "$target_mode"
    echo "VPS IP 策略已应用：ipv=$target_mode（来源：${ip_policy_applied_source:-applied}）"
    return 0
  fi

  echo "目标 IP 策略未通过验证，正在恢复切换前状态……"
  if ! ip_policy_restore_base; then
    echo "严重错误：IP 原状态恢复失败，已保留全部快照：$ip_policy_dir"
    return 1
  fi
  if [ -n "$old_mode" ] && ip_policy_reapply_previous_mode "$old_mode" \
    && ip_policy_state_write mode "$old_mode" \
    && ip_policy_state_write source "${old_source:-applied}" \
    && ip_policy_prune_backups_for_mode "$old_mode"; then
    ip_policy_configure_runtime "$old_mode"
    echo "已恢复切换前状态：ipv=$old_mode"
  elif [ -z "$old_mode" ]; then
    ip_policy_remove_state >/dev/null 2>&1 || true
    ip_policy_configure_runtime ''
  else
    echo "严重错误：切换前 IP 状态未能自动恢复，请立即使用云控制台处理。"
  fi
  return 1
}

port_is_listening(){
local port="$1"
if command -v ss >/dev/null 2>&1; then
  ss -ltn 2>/dev/null | awk -v suffix=":$port" '$4 ~ (suffix "$") { found=1 } END { exit !found }'
elif command -v netstat >/dev/null 2>&1; then
  netstat -ltn 2>/dev/null | awk -v suffix=":$port" '$4 ~ (suffix "$") { found=1 } END { exit !found }'
else
  return 1
fi
}

# Mieru 服务端使用官方 Mita 系统包。脚本仅管理带有 mita_managed 标记的安装，
# 遇到用户自行安装的 mita 时立即停止，避免覆盖其配置或在卸载时误删。
detect_mita_package_target(){
  if [ -f /etc/debian_version ] && command -v dpkg >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1; then
    mita_pkg_type=deb
    case "$cpu" in amd64) mita_pkg_arch=amd64 ;; arm64) mita_pkg_arch=arm64 ;; *) return 1 ;; esac
  elif command -v rpm >/dev/null 2>&1; then
    mita_pkg_type=rpm
    case "$cpu" in amd64) mita_pkg_arch=x86_64 ;; arm64) mita_pkg_arch=aarch64 ;; *) return 1 ;; esac
  else
    return 1
  fi
}

mita_package_installed(){
  case "$mita_pkg_type" in
    deb) dpkg-query -W -f='${Status}' mita 2>/dev/null | grep -q '^install ok installed$' ;;
    rpm) rpm -q mita >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}

mita_package_present(){
  case "$mita_pkg_type" in
    deb) dpkg-query -W mita >/dev/null 2>&1 ;;
    rpm) rpm -q mita >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}

mita_system_residue_present(){
  mita_package_present \
    || command -v mita >/dev/null 2>&1 \
    || [ -d /etc/mita ] \
    || [ -d /var/lib/mita ] \
    || [ -e /var/run/mita ] \
    || [ -e /var/run/mita.sock ] \
    || [ -e /var/spool/mail/mita ] \
    || [ -e /lib/systemd/system/mita.service ] \
    || [ -e /usr/lib/systemd/system/mita.service ] \
    || [ -e /etc/systemd/system/mita.service ] \
    || [ -d /etc/systemd/system/mita.service.d ] \
    || [ -e /etc/sysctl.d/mieru_tcp_bbr.conf ] \
    || id -u mita >/dev/null 2>&1 \
    || { command -v getent >/dev/null 2>&1 && getent group mita >/dev/null 2>&1; }
}

validate_mita_platform(){
  if ! pidof systemd >/dev/null 2>&1; then
    echo "错误：Mieru 官方 Mita 安装方式需要 systemd；当前系统不支持。其他协议不受影响。"
    return 1
  fi
  if ! detect_mita_package_target; then
    echo "错误：Mita 目前仅接入 Debian/Ubuntu 的 deb 与 RHEL 系的 rpm，架构限 amd64/arm64。"
    return 1
  fi
  if [ ! -f "$HOME/agsbx/mita_managed" ] && mita_system_residue_present; then
    echo "错误：检测到并非由 Airgosbx 安装的 Mita，已停止以保护现有配置。"
    echo "请先自行备份并卸载原 Mita，再重新执行 Mieru 安装。"
    return 1
  fi
}

mita_installed_version(){
  mita version 2>/dev/null | grep -Eo 'v?[0-9]+(\.[0-9]+){2,3}' | head -1 | sed 's/^v//'
}

mita_fetch(){
  fetch_file "$1" "$2" "${3:-}"
}

upmita(){
  local reqver="${1:-}" release_target=latest stage="$HOME/agsbx/.stage_mita" metadata tag version current installed_after asset base expected api_digest actual install_log
  upmita_target_version=''
  validate_mita_platform || return 1
  if [ -n "$reqver" ]; then
    [[ "$reqver" =~ ^v?[0-9]+(\.[0-9]+){2,3}([-.][A-Za-z0-9.-]+)?$ ]] || { echo "错误：Mita 目标版本号格式无效：$reqver"; return 1; }
    release_target="v${reqver#v}"
  fi
  rm -rf "$stage"; mkdir -p "$stage"
  echo "正在读取 enfein/mieru 官方 ${release_target} 发布信息……"
  metadata=$(release_json enfein/mieru "$release_target")
  if [ $? -ne 0 ] || [ -z "$metadata" ]; then
    echo "错误：无法获取 Mieru 官方 ${release_target} 发布信息（请检查网络连通性或 GitHub API 速率限制）。"; rm -rf "$stage"; return 1
  fi
  tag=$(release_tag "$metadata") || {
    echo "错误：官方 ${release_target} 版本号格式异常（可能触发 GitHub API 限流），已停止安装。"; rm -rf "$stage"; return 1
  }
  version=${tag#v}
  upmita_target_version="$version"
  case "$mita_pkg_type" in
    deb) asset="mita_${version}_${mita_pkg_arch}.deb" ;;
    rpm) asset="mita-${version}-1.${mita_pkg_arch}.rpm" ;;
  esac
  current=$(mita_installed_version)
  if [ "$current" = "$version" ] && mita_package_installed; then
    rm -rf "$stage"
    echo "官方 Mita 已是目标版本：v$current"
    return 0
  fi
  base="https://github.com/enfein/mieru/releases/download/${tag}"
  echo "正在下载 Mita ${tag} 官方 ${mita_pkg_type} 包：$asset ……"
  if ! mita_fetch "$base/$asset" "$stage/$asset" progress || ! mita_fetch "$base/$asset.sha256.txt" "$stage/$asset.sha256.txt"; then
    echo "错误：Mita 安装包或官方 SHA256 文件下载失败。"; rm -rf "$stage"; return 1
  fi
  if ! command -v sha256sum >/dev/null 2>&1; then
    echo "错误：系统缺少 sha256sum，无法安全校验 Mita 安装包。"; rm -rf "$stage"; return 1
  fi
  expected=$(awk -v file="$asset" '
    $2 == file || $2 == "*" file {print $1; exit}
    NF == 1 && $1 ~ /^[0-9a-fA-F]{64}$/ {print $1; exit}
  ' "$stage/$asset.sha256.txt" | tr 'A-F' 'a-f')
  api_digest=$(release_asset_digest "$metadata" "$asset" 2>/dev/null || true)
  actual=$(sha256sum "$stage/$asset" 2>/dev/null | awk '{print $1}' | tr 'A-F' 'a-f')
  if ! [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || [ "$expected" != "$actual" ]; then
    echo "错误：Mita 官方包 SHA256 校验失败，已停止安装。"
    rm -rf "$stage"; return 1
  fi
  if [ -n "$api_digest" ] && [ "$api_digest" != "$actual" ]; then
    echo "错误：Mita 官方包 SHA256 与 GitHub Release 摘要不一致，已停止安装。"
    rm -rf "$stage"; return 1
  fi
  echo "Mita SHA256 校验通过 ✓ ($actual)"
  local pre_mita_user=no pre_mita_group=no created_user=no created_group=no
  id -u mita >/dev/null 2>&1 && pre_mita_user=yes
  command -v getent >/dev/null 2>&1 && getent group mita >/dev/null 2>&1 && pre_mita_group=yes
  # 标记在包管理器写入前创建：即使安装中途失败，也能明确这次残留由脚本创建并允许后续安全清理。
  touch "$HOME/agsbx/mita_managed" && chmod 600 "$HOME/agsbx/mita_managed" || { echo "错误：无法写入 Mita 归属标记。"; rm -rf "$stage"; return 1; }
  install_log="$stage/install.log"
  if [ "$mita_pkg_type" = deb ]; then
    dpkg -i "$stage/$asset" >"$install_log" 2>&1
  else
    rpm -Uvh --replacepkgs "$stage/$asset" >"$install_log" 2>&1
  fi
  if [ $? -ne 0 ]; then
    echo "错误：Mita 系统包安装失败："
    tail -n 5 "$install_log"
    rm -rf "$stage"; return 1
  fi
  if ! command -v mita >/dev/null 2>&1 || ! mita_package_installed; then
    echo "错误：包管理器执行完成，但未检测到可用的 mita 命令。"
    rm -rf "$stage"; return 1
  fi
  installed_after=$(mita_installed_version)
  if [ -z "$installed_after" ] || [ "$installed_after" != "$version" ]; then
    echo "错误：包管理器执行完成，但实际检测到 Mita 版本为 ${installed_after:-未知}（预期 v${version}）。"
    rm -rf "$stage"; return 1
  fi
  if [ ! -f "$HOME/agsbx/mita_created_resources" ]; then
    if [ "$pre_mita_user" = no ] && id -u mita >/dev/null 2>&1; then created_user=yes; fi
    if [ "$pre_mita_group" = no ] && command -v getent >/dev/null 2>&1 && getent group mita >/dev/null 2>&1; then created_group=yes; fi
    atomic_text_file "$HOME/agsbx/mita_created_resources" "$(printf 'AIRGOSBX_MITA_RESOURCES_V1\npkg_type=%s\ncreated_user=%s\ncreated_group=%s' "$mita_pkg_type" "$created_user" "$created_group")" \
      || { echo "错误：无法记录 Mita 账号与资源归属。"; rm -rf "$stage"; return 1; }
  fi
  rm -rf "$stage"
  echo "已安装官方 Mita：v${installed_after}"
}

configure_mieru_inputs(){
  local choice candidate user_hint pass_hint
  mieru_inputs_configured=yes
  if [ "$mieru_transport_preset" = yes ] && [ "$mieru_port_preset" = yes ] && \
    [ "$mieru_user_preset" = yes ] && [ "$mieru_pass_preset" = yes ]; then
    return 0
  fi
  [ -t 0 ] || return 0
  subsection "Mieru 交互配置"
  if [ "$mieru_transport_preset" != yes ]; then
    while true; do
      printf "  传输协议 [1] TCP（推荐） [2] UDP（默认 1）："; read -r choice
      case "$choice" in
        ''|1|tcp|TCP) mierutrans=tcp; mieru_protocol=TCP; break ;;
        2|udp|UDP) mierutrans=udp; mieru_protocol=UDP; break ;;
        *) echo "  请输入 1 或 2。" ;;
      esac
    done
  fi
  if [ "$mieru_port_preset" != yes ]; then
    while true; do
      printf "  监听端口或端口段（回车＝随机单端口；单端口 1025～65535，或连续端口段如 2012-2022）："; read -r candidate
      candidate=$(printf '%s' "$candidate" | tr -d '[:space:]' | tr ':' '-')
      if [ -z "$candidate" ]; then
        port_mieru=''
        mieru_port_range=''
        break
      fi
      case "$candidate" in
        *-*)
          if validate_mita_port_range "$candidate"; then
            mieru_port_range="$candidate"
            port_mieru=''
            break
          fi ;;
        *)
          if validate_mita_port_value "$candidate" >/dev/null 2>&1; then
            port_mieru="$candidate"
            mieru_port_range=''
            break
          fi
          echo "  端口必须是 1025～65535 的整数（443 不符合 Mita 范围），或形如 2012-2022 的连续端口段。" ;;
      esac
    done
  fi
  if [ "$mieru_user_preset" != yes ]; then
    if [ -s "$HOME/agsbx/mieru_user" ]; then user_hint='回车＝沿用已有值'; else user_hint='回车＝自动生成'; fi
    while true; do
      printf "  用户名（%s，1～64 字节）：" "$user_hint"; read -r mieruuser
      [ -z "$mieruuser" ] && break
      validate_mieru_credential_bytes "Mieru 用户名" "$mieruuser" && break
    done
  fi
  if [ "$mieru_pass_preset" != yes ]; then
    if [ -s "$HOME/agsbx/mieru_pass" ]; then pass_hint='回车＝沿用已有值'; else pass_hint='回车＝自动生成'; fi
    while true; do
      printf "  密码（%s，1～64 字节，输入隐藏）：" "$pass_hint"; IFS= read -r -s mierupass; echo
      [ -z "$mierupass" ] && break
      validate_mieru_credential_bytes "Mieru 密码" "$mierupass" && break
    done
  fi
  hr
}

validate_mieru_credential_bytes(){
  local label="$1" value="$2" byte_len
  byte_len=$(LC_ALL=C printf '%s' "$value" | wc -c | tr -d ' ')
  if [ -z "$value" ] || [ "$byte_len" -gt 64 ]; then
    echo "错误：${label}必须为 1～64 字节（当前 ${byte_len:-0} 字节）。"; return 1
  fi
  if LC_ALL=C printf '%s' "$value" | grep -q '[[:cntrl:]]'; then
    echo "错误：${label}不能包含控制字符。"; return 1
  fi
}

insmierucred(){
  local user_val="$mieruuser" pass_val="$mierupass"
  if [ -n "$user_val" ]; then
    validate_mieru_credential_bytes "Mieru 用户名" "$user_val" || return 1
    atomic_text_file "$HOME/agsbx/mieru_user" "$user_val" || { echo "错误：无法保存 Mieru 用户名。"; return 1; }
  elif [ ! -s "$HOME/agsbx/mieru_user" ]; then
    user_val=$(tr -dc 'a-zA-Z0-9' </dev/urandom | head -c 20)
    validate_mieru_credential_bytes "Mieru 用户名" "$user_val" || return 1
    atomic_text_file "$HOME/agsbx/mieru_user" "$user_val" || { echo "错误：无法保存 Mieru 用户名。"; return 1; }
  else
    [ ! -L "$HOME/agsbx/mieru_user" ] && [ -f "$HOME/agsbx/mieru_user" ] || { echo "错误：Mieru 用户名文件路径异常。"; return 1; }
    chmod 600 "$HOME/agsbx/mieru_user" || return 1
  fi
  mieruuser=$(cat "$HOME/agsbx/mieru_user" 2>/dev/null)
  [ -z "$user_val" ] || [ "$mieruuser" = "$user_val" ] || { echo "错误：Mieru 用户名回读校验不一致。"; return 1; }

  if [ -n "$pass_val" ]; then
    validate_mieru_credential_bytes "Mieru 密码" "$pass_val" || return 1
    atomic_text_file "$HOME/agsbx/mieru_pass" "$pass_val" || { echo "错误：无法保存 Mieru 密码。"; return 1; }
  elif [ ! -s "$HOME/agsbx/mieru_pass" ]; then
    pass_val=$(tr -dc 'a-zA-Z0-9' </dev/urandom | head -c 20)
    validate_mieru_credential_bytes "Mieru 密码" "$pass_val" || return 1
    atomic_text_file "$HOME/agsbx/mieru_pass" "$pass_val" || { echo "错误：无法保存 Mieru 密码。"; return 1; }
  else
    [ ! -L "$HOME/agsbx/mieru_pass" ] && [ -f "$HOME/agsbx/mieru_pass" ] || { echo "错误：Mieru 密码文件路径异常。"; return 1; }
    chmod 600 "$HOME/agsbx/mieru_pass" || return 1
  fi
  mierupass=$(cat "$HOME/agsbx/mieru_pass" 2>/dev/null)
  [ -z "$pass_val" ] || [ "$mierupass" = "$pass_val" ] || { echo "错误：Mieru 密码回读校验不一致。"; return 1; }

  validate_mieru_credential_bytes "Mieru 用户名" "$mieruuser" || return 1
  validate_mieru_credential_bytes "Mieru 密码" "$mierupass" || return 1
  echo "Mieru 凭据已生成并保存。"
}

mita_managed_service_pid(){
  local pid exe comm
  pidof systemd >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1 || return 1
  systemctl is-active --quiet mita 2>/dev/null || return 1
  pid=$(systemctl show -p MainPID --value mita 2>/dev/null | tr -d '[:space:]')
  case "$pid" in ''|0|*[!0-9]*) return 1 ;; esac
  [ -d "/proc/$pid" ] || return 1
  comm=$(cat "/proc/$pid/comm" 2>/dev/null || true)
  exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)
  if [ "$comm" = mita ]; then
    printf '%s' "$pid"
    return 0
  fi
  case "${exe##*/}" in
    mita|mita\ \(deleted\))
      printf '%s' "$pid"
      return 0 ;;
  esac
  return 1
}

mita_pid_socket_inodes(){
  local pid="$1" fd target inode
  [ -d "/proc/$pid/fd" ] || return 1
  for fd in "/proc/$pid/fd"/*; do
    [ -L "$fd" ] || continue
    target=$(readlink "$fd" 2>/dev/null || true)
    case "$target" in
      socket:\[*\])
        inode="${target#socket:[}"
        inode="${inode%]}"
        case "$inode" in ''|*[!0-9]*) ;; *) printf '%s\n' "$inode" ;; esac
        ;;
    esac
  done
}

mita_proc_table_has_pid_listener(){
  local table="$1" port_hex="$2" protocol="$3" pid="$4" addr_filter="${5:-}" inodes
  [ -r "$table" ] || return 1
  inodes=$(mita_pid_socket_inodes "$pid")
  [ -n "$inodes" ] || return 1
  awk -v suffix=":$port_hex" -v tcp="$protocol" -v exact_addr="$addr_filter" -v inodes_str="$inodes" '
    BEGIN {
      n = split(inodes_str, arr, "\n")
      for (i = 1; i <= n; i++) if (arr[i] != "") owned[arr[i]] = 1
    }
    NR > 1 {
      if (exact_addr != "") {
        if ($2 != exact_addr suffix) next
      } else if ($2 !~ (suffix "$")) {
        next
      }
      if (tcp == "TCP" && $4 != "0A") next
      if ($10 in owned) { found = 1; exit }
    }
    END { exit !found }
  ' "$table" 2>/dev/null
}

mita_port_is_listening(){
  local port="$1" protocol="$2"
  if command -v ss >/dev/null 2>&1; then
    if [ "$protocol" = TCP ]; then
      ss -ltn 2>/dev/null | awk -v suffix=":$port" '$4 ~ (suffix "$") {found=1} END {exit !found}'
    else
      ss -lun 2>/dev/null | awk -v suffix=":$port" '$4 ~ (suffix "$") {found=1} END {exit !found}'
    fi
  elif command -v netstat >/dev/null 2>&1; then
    if [ "$protocol" = TCP ]; then
      netstat -ltn 2>/dev/null | awk -v suffix=":$port" '$4 ~ (suffix "$") {found=1} END {exit !found}'
    else
      netstat -lun 2>/dev/null | awk -v suffix=":$port" '$4 ~ (suffix "$") {found=1} END {exit !found}'
    fi
  else
    return 1
  fi
}

mita_port_is_listening_by_pid(){
  local port="$1" protocol="$2" pid="$3" ss_flags ss_out port_hex
  case "$port" in ''|*[!0-9]*) return 1 ;; esac
  case "$pid" in ''|0|*[!0-9]*) return 1 ;; esac
  if command -v ss >/dev/null 2>&1; then
    [ "$protocol" = TCP ] && ss_flags='-ltnp' || ss_flags='-lunp'
    ss_out=$(ss "$ss_flags" 2>/dev/null)
    if printf '%s\n' "$ss_out" | grep -q 'pid='; then
      printf '%s\n' "$ss_out" | awk -v suffix=":$port" -v pid="$pid" '
        $4 ~ (suffix "$") && $0 ~ ("(^|[^A-Za-z0-9_])pid=" pid "([,)]|$)") {found=1}
        END {exit !found}
      '
      return $?
    fi
  fi
  printf -v port_hex '%04X' "$port"
  if [ "$protocol" = TCP ]; then
    mita_proc_table_has_pid_listener /proc/net/tcp "$port_hex" TCP "$pid" && return 0
    mita_proc_table_has_pid_listener /proc/net/tcp6 "$port_hex" TCP "$pid" && return 0
  else
    mita_proc_table_has_pid_listener /proc/net/udp "$port_hex" UDP "$pid" && return 0
    mita_proc_table_has_pid_listener /proc/net/udp6 "$port_hex" UDP "$pid" && return 0
  fi
  return 1
}

mita_binding_ports(){
  local r_start r_end p
  if [ -n "$mieru_port_range" ]; then
    r_start=$((10#${mieru_port_range%%-*}))
    r_end=$((10#${mieru_port_range##*-}))
    for ((p=r_start; p<=r_end; p++)); do
      printf '%s\n' "$p"
    done
  elif [ -n "$port_mieru" ]; then
    printf '%s\n' "$port_mieru"
  fi
}

mita_binding_is_listening(){
  local pid="${1:-}" ports p p_hex ports_hex='' ss_flags ss_out inodes
  local -a proc_tables=()
  if [ -z "$pid" ]; then
    pid=$(mita_managed_service_pid) || return 1
  fi
  case "$pid" in ''|0|*[!0-9]*) return 1 ;; esac
  ports=$(mita_binding_ports)
  [ -n "$ports" ] || return 1
  if command -v ss >/dev/null 2>&1; then
    [ "$mieru_protocol" = TCP ] && ss_flags='-ltnp' || ss_flags='-lunp'
    ss_out=$(ss "$ss_flags" 2>/dev/null)
    if printf '%s\n' "$ss_out" | grep -q 'pid='; then
      printf '%s\n' "$ss_out" | awk -v ports_str="$ports" -v pid="$pid" '
        BEGIN {
          n = split(ports_str, arr, "\n")
          for (i = 1; i <= n; i++) if (arr[i] != "") want[arr[i]] = 1
          want_n = 0; for (p in want) want_n++
        }
        $0 ~ ("(^|[^A-Za-z0-9_])pid=" pid "([,)]|$)") {
          if (match($4, /:[0-9]+$/)) {
            p = substr($4, RSTART + 1)
            if (p in want) seen[p] = 1
          }
        }
        END {
          if (want_n == 0) exit 1
          for (p in want) if (!(p in seen)) exit 1
          exit 0
        }
      '
      return $?
    fi
  fi
  inodes=$(mita_pid_socket_inodes "$pid")
  [ -n "$inodes" ] || return 1
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    printf -v p_hex '%04X' "$p"
    ports_hex="${ports_hex:+${ports_hex}$'\n'}${p_hex}"
  done <<< "$ports"
  if [ "$mieru_protocol" = TCP ]; then
    [ -r /proc/net/tcp ] && proc_tables+=(/proc/net/tcp)
    [ -r /proc/net/tcp6 ] && proc_tables+=(/proc/net/tcp6)
  else
    [ -r /proc/net/udp ] && proc_tables+=(/proc/net/udp)
    [ -r /proc/net/udp6 ] && proc_tables+=(/proc/net/udp6)
  fi
  [ "${#proc_tables[@]}" -gt 0 ] || return 1
  awk -v ports_hex="$ports_hex" -v inodes_str="$inodes" -v proto="$mieru_protocol" '
    BEGIN {
      n = split(ports_hex, parr, "\n")
      for (i = 1; i <= n; i++) if (parr[i] != "") want[parr[i]] = 1
      want_n = 0; for (h in want) want_n++
      m = split(inodes_str, iarr, "\n")
      for (i = 1; i <= m; i++) if (iarr[i] != "") owned[iarr[i]] = 1
    }
    FNR > 1 {
      if (proto == "TCP" && $4 != "0A") next
      if (!($10 in owned)) next
      idx = index($2, ":")
      if (idx > 0) {
        h = substr($2, idx + 1)
        if (h in want) seen[h] = 1
      }
    }
    END {
      if (want_n == 0) exit 1
      for (h in want) if (!(h in seen)) exit 1
      exit 0
    }
  ' "${proc_tables[@]}" 2>/dev/null
}

mita_binding_any_in_use(){
  local ports ss_flag ss_out conflict=''
  ports=$(mita_binding_ports)
  [ -n "$ports" ] || return 1
  [ "$mieru_protocol" = TCP ] && ss_flag='-ltn' || ss_flag='-lun'
  if command -v ss >/dev/null 2>&1; then
    ss_out=$(ss "$ss_flag" 2>/dev/null) || return 1
  elif command -v netstat >/dev/null 2>&1; then
    ss_out=$(netstat "$ss_flag" 2>/dev/null) || return 1
  else
    return 1
  fi
  conflict=$(printf '%s\n' "$ss_out" | awk -v ports_str="$ports" '
    BEGIN {
      n = split(ports_str, arr, "\n")
      for (i = 1; i <= n; i++) if (arr[i] != "") { order[++cnt] = arr[i]; want[arr[i]] = 1 }
    }
    {
      if (match($4, /:[0-9]+$/)) {
        p = substr($4, RSTART + 1)
        if (p in want) used[p] = 1
      }
    }
    END {
      for (i = 1; i <= cnt; i++) {
        if (order[i] in used) { print order[i]; exit 0 }
      }
      exit 1
    }
  ') || return 1
  if [ -n "$conflict" ]; then
    mita_conflict_port="$conflict"
    return 0
  fi
  return 1
}

mita_port_is_listening_family(){
  local port="$1" protocol="$2" family="$3" pid="${4:-}" port_hex table dual_table ss_flags ss_out
  case "$port" in ''|*[!0-9]*) return 1 ;; esac
  case "$family" in 4|6) ;; *) return 1 ;; esac
  printf -v port_hex '%04X' "$port"
  if [ -n "$pid" ]; then
    case "$pid" in ''|0|*[!0-9]*) return 1 ;; esac
    if command -v ss >/dev/null 2>&1; then
      if [ "$family" = 6 ]; then
        [ "$protocol" = TCP ] && ss_flags='-6ltnp' || ss_flags='-6lunp'
        ss_out=$(ss "$ss_flags" 2>/dev/null)
        if printf '%s\n' "$ss_out" | grep -q 'pid='; then
          printf '%s\n' "$ss_out" | awk -v suffix=":$port" -v pid="$pid" '
            $4 ~ (suffix "$") && $0 ~ ("(^|[^A-Za-z0-9_])pid=" pid "([,)]|$)") {found=1}
            END {exit !found}
          '
          return $?
        fi
      else
        [ "$protocol" = TCP ] && ss_flags='-4ltnp' || ss_flags='-4lunp'
        ss_out=$(ss "$ss_flags" 2>/dev/null)
        if printf '%s\n' "$ss_out" | grep -q 'pid='; then
          if printf '%s\n' "$ss_out" | awk -v suffix=":$port" -v pid="$pid" '
            $4 ~ (suffix "$") && $0 ~ ("(^|[^A-Za-z0-9_])pid=" pid "([,)]|$)") {found=1}
            END {exit !found}
          '; then
            return 0
          fi
        fi
        # IPv4 还可能由设置了 IPV6_V6ONLY=0 的双栈 IPv6 通配 socket 接收（核对同 PID）。
        [ "$protocol" = TCP ] && ss_flags='-6ltnpe' || ss_flags='-6lunpe'
        ss_out=$(ss "$ss_flags" 2>/dev/null)
        if printf '%s\n' "$ss_out" | grep -q 'pid='; then
          if printf '%s\n' "$ss_out" | awk -v p="$port" -v pid="$pid" '
            $0 ~ ("(^|[^A-Za-z0-9_])pid=" pid "([,)]|$)") {
              if ($4 == ("*:" p) && $0 !~ /v6only:1/) found=1
              if ($4 == ("[::]:" p) && $0 ~ /v6only:0/) found=1
            }
            END {exit !found}
          '; then
            return 0
          fi
          if printf '%s\n' "$ss_out" | awk -v p="$port" -v pid="$pid" '
            $0 ~ ("(^|[^A-Za-z0-9_])pid=" pid "([,)]|$)") && ($4 == ("[::]:" p) || $4 == ("*:" p)) && $0 ~ /v6only:1/ {found=1}
            END {exit !found}
          '; then
            return 1
          fi
          if [ "$(cat /proc/sys/net/ipv6/bindv6only 2>/dev/null)" = 0 ]; then
            printf '%s\n' "$ss_out" | awk -v p="$port" -v pid="$pid" '
              $0 ~ ("(^|[^A-Za-z0-9_])pid=" pid "([,)]|$)") && ($4 == ("[::]:" p) || $4 == ("*:" p)) && $0 !~ /v6only:1/ {found=1}
              END {exit !found}
            ' && return 0
          fi
          return 1
        fi
      fi
    fi
    if [ "$protocol" = TCP ]; then
      table="/proc/net/tcp"; [ "$family" = 6 ] && table="/proc/net/tcp6"
    else
      table="/proc/net/udp"; [ "$family" = 6 ] && table="/proc/net/udp6"
    fi
    mita_proc_table_has_pid_listener "$table" "$port_hex" "$protocol" "$pid" && return 0
    [ "$family" = 4 ] || return 1
    [ "$(cat /proc/sys/net/ipv6/bindv6only 2>/dev/null)" = 0 ] || return 1
    [ "$protocol" = TCP ] && dual_table=/proc/net/tcp6 || dual_table=/proc/net/udp6
    mita_proc_table_has_pid_listener "$dual_table" "$port_hex" "$protocol" "$pid" "00000000000000000000000000000000"
    return $?
  fi
  if [ "$protocol" = TCP ]; then
    table="/proc/net/tcp"
    [ "$family" = 6 ] && table="/proc/net/tcp6"
    awk -v suffix=":$port_hex" '$2 ~ (suffix "$" ) && $4 == "0A" {found=1} END {exit !found}' "$table" 2>/dev/null && return 0
  else
    table="/proc/net/udp"
    [ "$family" = 6 ] && table="/proc/net/udp6"
    awk -v suffix=":$port_hex" '$2 ~ (suffix "$" ) {found=1} END {exit !found}' "$table" 2>/dev/null && return 0
  fi
  # IPv4 还可能由设置了 IPV6_V6ONLY=0 的双栈 IPv6 通配 socket 接收（Go net 会主动覆写 sysctl bindv6only）。
  [ "$family" = 4 ] || return 1
  if command -v ss >/dev/null 2>&1; then
    [ "$protocol" = TCP ] && ss_flags='-ltnHe' || ss_flags='-lunHe'
    ss_out=$(ss "$ss_flags" 2>/dev/null)
    if printf '%s\n' "$ss_out" | awk -v p="$port" '
      $4 == ("*:" p) && $0 !~ /v6only:1/ {found=1}
      $4 == ("[::]:" p) && $0 ~ /v6only:0/ {found=1}
      END {exit !found}
    '; then
      return 0
    fi
    if printf '%s\n' "$ss_out" | awk -v p="$port" '
      ($4 == ("[::]:" p) || $4 == ("*:" p)) && $0 ~ /v6only:1/ {found=1}
      END {exit !found}
    '; then
      return 1
    fi
  fi
  [ "$(cat /proc/sys/net/ipv6/bindv6only 2>/dev/null)" = 0 ] || return 1
  [ "$protocol" = TCP ] && dual_table=/proc/net/tcp6 || dual_table=/proc/net/udp6
  awk -v port="$port_hex" -v tcp="$protocol" '
    $2 == "00000000000000000000000000000000:" port && (tcp != "TCP" || $4 == "0A") {found=1}
    END {exit !found}
  ' "$dual_table" 2>/dev/null
}

mita_policy_listener_is_ready(){
  local pid="${1:-}" need_v4=no need_v6=no ports p p_hex ports_hex='' bindv6only=''
  local ss4='' ss6='' ss4_flags='' ss6_flags='' inodes=''
  local -a proc_tables=()
  if [ -z "$pid" ]; then
    pid=$(mita_managed_service_pid) || return 1
  fi
  case "$pid" in ''|0|*[!0-9]*) return 1 ;; esac
  case "$effective_ipv_mode" in
    4) need_v4=yes ;;
    6) need_v6=yes ;;
    '4;6'|'6;4')
      v4v6 basic
      [ -n "$v4" ] || [ -n "$v6" ] || return 1
      [ -n "$v4" ] && need_v4=yes
      [ -n "$v6" ] && need_v6=yes
      ;;
    *) return 0 ;;
  esac
  ports=$(mita_binding_ports)
  [ -n "$ports" ] || return 1
  bindv6only=$(cat /proc/sys/net/ipv6/bindv6only 2>/dev/null)
  if command -v ss >/dev/null 2>&1; then
    if [ "$need_v4" = yes ]; then
      [ "$mieru_protocol" = TCP ] && ss4_flags='-4ltnp' || ss4_flags='-4lunp'
      [ "$mieru_protocol" = TCP ] && ss6_flags='-6ltnpe' || ss6_flags='-6lunpe'
      ss4=$(ss "$ss4_flags" 2>/dev/null)
      ss6=$(ss "$ss6_flags" 2>/dev/null)
    else
      [ "$mieru_protocol" = TCP ] && ss6_flags='-6ltnp' || ss6_flags='-6lunp'
      ss6=$(ss "$ss6_flags" 2>/dev/null)
    fi
    if printf '%s\n%s\n' "$ss4" "$ss6" | grep -q 'pid='; then
      printf '%s\n___AGSBX_SS6___\n%s\n' "$ss4" "$ss6" | awk \
        -v ports_str="$ports" -v pid="$pid" -v need_v4="$need_v4" -v need_v6="$need_v6" -v bindv6only="$bindv6only" '
        BEGIN {
          n = split(ports_str, arr, "\n")
          for (i = 1; i <= n; i++) if (arr[i] != "") want[arr[i]] = 1
          want_n = 0; for (p in want) want_n++
          sec = 4
        }
        $0 == "___AGSBX_SS6___" { sec = 6; next }
        $0 ~ ("(^|[^A-Za-z0-9_])pid=" pid "([,)]|$)") {
          if (match($4, /:[0-9]+$/)) {
            p = substr($4, RSTART + 1)
            if (!(p in want)) next
            if (sec == 4) {
              v4_ok[p] = 1
            } else {
              v6_ok[p] = 1
              if (need_v4 == "yes") {
                if ($4 == ("*:" p) && $0 !~ /v6only:1/) v4_ok[p] = 1
                else if ($4 == ("[::]:" p) && $0 ~ /v6only:0/) v4_ok[p] = 1
                if (($4 == ("[::]:" p) || $4 == ("*:" p)) && $0 ~ /v6only:1/) v6only_yes[p] = 1
                if (($4 == ("[::]:" p) || $4 == ("*:" p)) && $0 !~ /v6only:1/) v6_wild_open[p] = 1
              }
            }
          }
        }
        END {
          if (want_n == 0) exit 1
          for (p in want) {
            if (need_v4 == "yes" && !(p in v4_ok)) {
              if (!(bindv6only == "0" && (p in v6_wild_open) && !(p in v6only_yes))) exit 1
            }
            if (need_v6 == "yes" && !(p in v6_ok)) exit 1
          }
          exit 0
        }
      '
      return $?
    fi
  fi
  inodes=$(mita_pid_socket_inodes "$pid")
  [ -n "$inodes" ] || return 1
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    printf -v p_hex '%04X' "$p"
    ports_hex="${ports_hex:+${ports_hex}$'\n'}${p_hex}"
  done <<< "$ports"
  if [ "$mieru_protocol" = TCP ]; then
    [ -r /proc/net/tcp ] && proc_tables+=(/proc/net/tcp)
    [ -r /proc/net/tcp6 ] && proc_tables+=(/proc/net/tcp6)
  else
    [ -r /proc/net/udp ] && proc_tables+=(/proc/net/udp)
    [ -r /proc/net/udp6 ] && proc_tables+=(/proc/net/udp6)
  fi
  [ "${#proc_tables[@]}" -gt 0 ] || return 1
  awk -v ports_hex="$ports_hex" -v inodes_str="$inodes" -v proto="$mieru_protocol" \
      -v need_v4="$need_v4" -v need_v6="$need_v6" -v bindv6only="$bindv6only" '
    BEGIN {
      n = split(ports_hex, parr, "\n")
      for (i = 1; i <= n; i++) if (parr[i] != "") want[parr[i]] = 1
      want_n = 0; for (h in want) want_n++
      m = split(inodes_str, iarr, "\n")
      for (i = 1; i <= m; i++) if (iarr[i] != "") owned[iarr[i]] = 1
    }
    FNR > 1 {
      if (proto == "TCP" && $4 != "0A") next
      if (!($10 in owned)) next
      idx = index($2, ":")
      if (idx == 0) next
      h = substr($2, idx + 1)
      if (!(h in want)) next
      if (FILENAME ~ /6$/) {
        v6_ok[h] = 1
        if (need_v4 == "yes" && bindv6only == "0" && $2 == ("00000000000000000000000000000000:" h)) v4_ok[h] = 1
      } else {
        v4_ok[h] = 1
      }
    }
    END {
      if (want_n == 0) exit 1
      for (h in want) {
        if (need_v4 == "yes" && !(h in v4_ok)) exit 1
        if (need_v6 == "yes" && !(h in v6_ok)) exit 1
      }
      exit 0
    }
  ' "${proc_tables[@]}" 2>/dev/null
}

mita_verify_runtime_listeners(){
  local saved_port="$port_mieru" saved_range="$mieru_port_range" saved_proto="$mieru_protocol" pid rc=0
  if [ -z "$port_mieru" ] && [ -z "$mieru_port_range" ]; then
    port_mieru=$(cat "$HOME/agsbx/port_mieru" 2>/dev/null)
    mieru_port_range=$(cat "$HOME/agsbx/mieru_port_range" 2>/dev/null)
  fi
  if [ -z "$mieru_protocol" ]; then
    mieru_protocol=$(cat "$HOME/agsbx/mieru_protocol" 2>/dev/null)
    [ -n "$mieru_protocol" ] || mieru_protocol=TCP
  fi
  if ! command -v mita >/dev/null 2>&1 || ! systemctl is-active --quiet mita 2>/dev/null \
    || ! mita status 2>/dev/null | grep -q 'RUNNING'; then
    echo "错误：Mieru/Mita 未处于 RUNNING 状态。"
    rc=1
  elif ! pid=$(mita_managed_service_pid); then
    echo "错误：未能确认受管 Mita 服务的实际运行 PID。"
    rc=1
  elif ! mita_binding_is_listening "$pid"; then
    echo "错误：受管 Mita 服务（PID $pid）未监听预期的全部 ${mieru_protocol} 端口（${mieru_port_range:-$port_mieru}）。"
    rc=1
  elif ! mita_policy_listener_is_ready "$pid"; then
    echo "错误：受管 Mita 服务（PID $pid）未监听 ipv=${effective_ipv_mode:-默认} 所需的协议族。"
    rc=1
  fi
  port_mieru="$saved_port"
  mieru_port_range="$saved_range"
  mieru_protocol="$saved_proto"
  return "$rc"
}

mita_port_reserved_by_agsbx(){
  local candidate="$1" requested port_file
  if [ -f "$port_plan_file" ]; then port_plan_conflicts "$candidate" "$(printf '%s' "$mieru_protocol" | tr A-Z a-z)" port_mieru; return $?; fi
  for requested in "$port_vl_re" "$port_vm_ws" "$port_vw" "$port_hy2" "$port_xhy2" "$port_tu" "$port_xh" "$port_vx" "$port_an" "$port_ar" "$port_ss" "$port_so" "$port_xvcdn" "$port_xvargo" "$subpt"; do
    [ -n "$requested" ] && [ "$candidate" = "$requested" ] && return 0
  done
  for port_file in "$HOME/agsbx"/port_*; do
    [ -f "$port_file" ] || continue
    [ "$port_file" = "$HOME/agsbx/port_mieru" ] && continue
    [ "$(cat "$port_file" 2>/dev/null)" = "$candidate" ] && return 0
  done
  return 1
}

validate_mita_port_value(){
  valid_port "$1" && [ "$((10#$1))" -ge 1025 ] || {
    echo "错误：Mieru 端口必须在 1025-65535 之间。"; return 1;
  }
}

validate_mita_port_range(){
  local raw="${1//:/-}" r_start r_end span
  if ! [[ "$raw" =~ ^[0-9]{1,5}-[0-9]{1,5}$ ]]; then
    echo "错误：mierurange 必须为 起始端口-结束端口 格式（如 2012-2022）。"; return 1
  fi
  r_start=$((10#${raw%%-*}))
  r_end=$((10#${raw##*-}))
  if [ "$r_start" -lt 1025 ] || [ "$r_end" -gt 65535 ] || [ "$r_start" -ge "$r_end" ]; then
    echo "错误：mierurange 端口范围须在 1025-65535 之间且起始端口小于结束端口；单端口请使用 mierupt。"; return 1
  fi
  span=$((r_end - r_start + 1))
  if [ "$span" -gt 100 ]; then
    echo "错误：mierurange 跨度最多 100 个端口（当前 ${span} 个），避免 Mita 监听过多 socket 耗尽文件描述符。"; return 1
  fi
}

validate_mieru_mtu(){
  [[ "$1" =~ ^[0-9]{4}$ ]] && [ "$((10#$1))" -ge 1280 ] && [ "$((10#$1))" -le 1400 ] || {
    echo "错误：mierumtu 必须为 1280-1400 之间的整数。"; return 1
  }
}

validate_mieru_idle_timeout(){
  local raw="$1" rest h=0 m=0 s=0 total
  if ! [[ "$raw" =~ ^([0-9]{1,2}h)?([0-9]{1,4}m)?([0-9]{1,5}s)?$ ]] || [ -z "$raw" ]; then
    echo "错误：mieruidle 格式无效，仅支持如 600s、15m、1h30m 的时长写法。"; return 1
  fi
  rest="$raw"
  if [[ "$rest" == *h* ]]; then h=$((10#${rest%%h*})); rest=${rest#*h}; fi
  if [[ "$rest" == *m* ]]; then m=$((10#${rest%%m*})); rest=${rest#*m}; fi
  if [[ "$rest" == *s* ]]; then s=$((10#${rest%%s*})); fi
  total=$((h * 3600 + m * 60 + s))
  if [ "$total" -lt 60 ] || [ "$total" -gt 86400 ]; then
    echo "错误：mieruidle 须在 1m（60s）至 24h（86400s）之间。"; return 1
  fi
}

init_mita_port(){
  local port_file="$HOME/agsbx/port_mieru" candidate attempt
  if [ -n "$port_mieru" ]; then
    validate_mita_port_value "$port_mieru" >&2 || return 1
    port_mieru=$((10#$port_mieru))
    if mita_port_reserved_by_agsbx "$port_mieru"; then
      echo "错误：Mieru 端口 $port_mieru 已被其他 Airgosbx 协议保留。" >&2; return 1
    fi
    printf '%s\n' "$port_mieru" > "$port_file"
  elif [ ! -s "$port_file" ]; then
    for attempt in {1..100}; do
      candidate=$(get_free_port "$(printf '%s' "$mieru_protocol" | tr A-Z a-z)")
      if ! mita_port_reserved_by_agsbx "$candidate"; then
        printf '%s\n' "$candidate" > "$port_file"
        break
      fi
    done
    [ -s "$port_file" ] || { echo "错误：无法为 Mieru 分配空闲端口。" >&2; return 1; }
  fi
  cat "$port_file"
}

# 三态返回：0=active，1=未安装或 inactive，2=查询失败。
ufw_is_active(){
  local output first_line
  command -v ufw >/dev/null 2>&1 || return 1
  output=$(LC_ALL=C ufw status 2>/dev/null) || return 2
  first_line=$(printf '%s\n' "$output" | head -n 1)
  if printf '%s\n' "$first_line" | grep -qi '^Status:[[:space:]]*active'; then
    return 0
  elif printf '%s\n' "$first_line" | grep -qi '^Status:[[:space:]]*inactive'; then
    return 1
  fi
  return 2
}

# 三态返回：0=已放行，1=未放行，2=查询失败。
ufw_rule_is_allowed(){
  local rule="$1" port="${1%%/*}" output
  command -v ufw >/dev/null 2>&1 || return 2
  output=$(LC_ALL=C ufw status 2>/dev/null) || return 2
  printf '%s\n' "$output" | awk -v rule="$rule" -v port="$port" '($1 == rule || $1 == port) && $0 ~ /ALLOW/ && $0 !~ /ALLOW OUT/ {found=1} END {exit !found}'
}

# 三态返回：0=存在匹配规则（且未带有其他非 Airgosbx 注释），1=不存在，2=查询失败，3=存在但属于非 Airgosbx 注释规则。
ufw_rule_is_configured(){
  local rule="$1" output
  command -v ufw >/dev/null 2>&1 || return 2
  output=$(LC_ALL=C ufw show added 2>/dev/null) || return 2
  printf '%s\n' "$output" | awk -v rule="$rule" '
    $1 == "ufw" && $2 == "allow" && $3 == rule {
      if (index($0, "Airgosbx-Mieru") > 0) { managed=1 }
      else if (index($0, "comment ") > 0) { foreign=1 }
      else { bare=1 }
    }
    END {
      if (managed || bare) exit 0
      if (foreign) exit 3
      exit 1
    }
  '
}

cleanup_mieru_ufw(){
  local marker="$HOME/agsbx/mieru_ufw_rule" rule status
  [ -s "$marker" ] || return 0
  [ ! -L "$marker" ] && [ -f "$marker" ] || { echo "错误：Mieru UFW 归属标记文件异常，拒绝清理。"; return 1; }
  rule=$(cat "$marker" 2>/dev/null)
  [ -n "$rule" ] || return 0
  if ! command -v ufw >/dev/null 2>&1; then
    echo "错误：找不到 ufw，无法回收 Airgosbx 创建的 Mieru 防火墙规则。"
    return 1
  fi
  ufw_rule_is_configured "$rule"
  status=$?
  case "$status" in
    0)
      if ! ufw delete allow "$rule" >/dev/null 2>&1; then
        echo "错误：无法删除 Airgosbx 创建的 Mieru UFW 规则。"
        return 1
      fi
      ufw_rule_is_configured "$rule"
      status=$?
      if [ "$status" -ne 1 ]; then
        echo "错误：Mieru 的 UFW 规则未能确认完全删除（状态码 $status），已保留归属标记供重试。"
        return 1
      fi
      ;;
    1) ;;
    3)
      echo "错误：UFW 规则 $rule 带有非 Airgosbx 注释，拒绝删除并保留标记供人工核对。"
      return 1
      ;;
    *)
      echo "错误：无法查询 UFW 规则状态，已保留 Mieru 防火墙归属标记供重试。"
      return 1
      ;;
  esac
  rm -f -- "$marker"
}

ensure_mieru_ufw(){
  local protocol rule_port rule marker="$HOME/agsbx/mieru_ufw_rule" old_rule status
  mieru_ufw_added_this_call=no
  ufw_is_active
  status=$?
  if [ "$status" -eq 1 ]; then
    return 0
  elif [ "$status" -ne 0 ]; then
    echo "错误：无法确认 UFW 防火墙状态，拒绝跳过 Mieru 放行检查。"
    return 1
  fi
  protocol=$(printf '%s' "$mieru_protocol" | tr 'A-Z' 'a-z')
  if [ -n "$mieru_port_range" ]; then
    rule_port="${mieru_port_range//-/:}"
  else
    rule_port="$port_mieru"
  fi
  [ -n "$rule_port" ] || return 1
  rule="$rule_port/$protocol"
  old_rule=$(cat "$marker" 2>/dev/null)
  if [ -n "$old_rule" ] && [ "$old_rule" != "$rule" ]; then
    cleanup_mieru_ufw || return 1
  fi
  # 已有管理员规则时直接复用，不记录归属，del 时也不会删除它。
  ufw_rule_is_allowed "$rule"
  status=$?
  if [ "$status" -eq 0 ]; then
    return 0
  elif [ "$status" -ne 1 ]; then
    echo "错误：无法查询 UFW 当前规则，拒绝修改 Mieru 放行状态。"
    return 1
  fi
  if ! ufw allow "$rule" comment 'Airgosbx-Mieru' >/dev/null 2>&1; then
    echo "错误：UFW 已启用，但无法静默放行 Mieru 的 $rule。"
    return 1
  fi
  atomic_text_file "$marker" "$rule" || {
    ufw delete allow "$rule" >/dev/null 2>&1 || true
    echo "错误：无法写入 Mieru UFW 归属标记。"
    return 1
  }
  ufw_rule_is_allowed "$rule"; local allowed_status=$?
  ufw_rule_is_configured "$rule"; local configured_status=$?
  if [ "$allowed_status" -ne 0 ] || [ "$configured_status" -ne 0 ]; then
    ufw delete allow "$rule" >/dev/null 2>&1 || true
    ufw_rule_is_configured "$rule"
    if [ "$?" -eq 1 ]; then rm -f -- "$marker"; fi
    echo "错误：已执行 UFW 放行，但复查时未确认 Mieru 的 $rule。"
    return 1
  fi
  mieru_ufw_added_this_call=yes
}

reset_mita_config(){
  [ -f "$HOME/agsbx/mita_managed" ] || return 0
  command -v mita >/dev/null 2>&1 && mita stop >/dev/null 2>&1 || true
  if command -v mita >/dev/null 2>&1 || [ -e /lib/systemd/system/mita.service ] || [ -e /usr/lib/systemd/system/mita.service ] || [ -e /etc/systemd/system/mita.service ]; then
    systemctl stop mita >/dev/null 2>&1 || { echo "错误：Mita daemon 未停止，未删除配置。"; return 1; }
  fi
  # apply config 在不同 Mita 版本间曾有合并/替换差异；先清掉脚本拥有的内部配置，确保 rep 不残留旧端口和用户。
  rm -f /etc/mita/server.conf.pb
}

mita_apply_config_file(){
  local cfg="$1" ver
  ver=$(mita_installed_version)
  if [[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ "$(vercmp "$ver" 3.38.0)" != lt ]; then
    mita replace config "$cfg" 2>&1
  else
    mita apply config "$cfg" 2>&1
  fi
}

wait_mita_daemon(){
  local deadline=$((SECONDS + 12))
  while :; do
    if systemctl is-active --quiet mita && mita status >/dev/null 2>&1; then return 0; fi
    [ "$SECONDS" -lt "$deadline" ] || break
    agsbx_poll_sleep 0.25
  done
  return 1
}

wait_mita_running(){
  local deadline=$((SECONDS + 10))
  while :; do
    mita status 2>&1 | grep -q 'RUNNING' && return 0
    [ "$SECONDS" -lt "$deadline" ] || break
    agsbx_poll_sleep 0.25
  done
  return 1
}

init_mieru_traffic_seed(){
  local target_file="${1:-$HOME/agsbx/mieru_traffic_seed}" seed_file="$HOME/agsbx/mieru_traffic_seed" seed
  seed=$(cat "$seed_file" 2>/dev/null)
  case "$seed" in
    ''|*[!0-9]*) seed='' ;;
    *)
      if [ "${#seed}" -gt 10 ] || [ "$seed" -lt 1 ] || [ "$seed" -gt 2147483647 ]; then seed=''; fi
      ;;
  esac
  if [ -z "$seed" ]; then
    if command -v od >/dev/null 2>&1; then
      seed=$(od -An -N4 -tu4 /dev/urandom 2>/dev/null | tr -d '[:space:]')
    fi
    case "$seed" in ''|*[!0-9]*) seed=$(date +%s 2>/dev/null) ;; esac
    seed=$((seed % 2147483647 + 1))
  fi
  if [ "$target_file" != "$seed_file" ] || [ ! -s "$seed_file" ] || [ "$(cat "$seed_file" 2>/dev/null)" != "$seed" ]; then
    atomic_text_file "$target_file" "$seed" || { echo "错误：无法保存 Mieru Traffic Pattern 种子。" >&2; return 1; }
    [ "$(cat "$target_file" 2>/dev/null)" = "$seed" ] || { echo "错误：Mieru Traffic Pattern 种子回读校验失败。" >&2; return 1; }
  else
    chmod 600 "$seed_file" || return 1
  fi
  printf '%s' "$seed"
}

validate_mieru_traffic_pattern(){
  local pattern="$1"
  case "$pattern" in
    ''|*[!A-Za-z0-9+/_=-]*) return 1 ;;
  esac
}

export_mieru_traffic_pattern(){
  local pattern pattern_file="$HOME/agsbx/mieru_traffic_pattern"
  pattern=$(mita export traffic-pattern 2>/dev/null)
  if [ $? -ne 0 ] || ! validate_mieru_traffic_pattern "$pattern" || \
    ! mita explain traffic-pattern "$pattern" >/dev/null 2>&1; then
    echo "错误：Mita 未能导出单向混淆 Traffic Pattern（已保留既有 Traffic Pattern 文件未删除）。"
    return 1
  fi
  atomic_text_file "$pattern_file" "$pattern" || { echo "错误：无法保存 Mieru Traffic Pattern。"; return 1; }
  [ "$(cat "$pattern_file" 2>/dev/null)" = "$pattern" ] || { echo "错误：Mieru Traffic Pattern 回读校验不一致。"; return 1; }
}

append_mita_secondary_egress()(
  local target_json="${1:-$HOME/agsbx/mita.json}"
  secondary_select_protocol_context mieru || return 0
  local host="$sec_server" port="$sec_port" user="$sec_username" password="$sec_password" auth=''
  if [ "$secondary_mita_backend" = bridge ]; then
    host=127.0.0.1; port="$secondary_bridge_port"
    user="$secondary_bridge_user"; password="$secondary_bridge_pass"
  fi
  if [ -n "$user" ]; then
    printf -v auth ',"socks5Authentication":{"user":"%s","password":"%s"}' "$(json_escape "$user")" "$(json_escape "$password")"
  fi
  cat >> "$target_json" <<EOF || return 1
  ,"egress": {
    "proxies":[{"name":"$secondary_out_tag","protocol":"SOCKS5_PROXY_PROTOCOL","host":"$(json_escape "$host")","port":$port$auth}],
    "rules":[{"ipRanges":["*"],"domainNames":["*"],"action":"PROXY","proxyNames":["$secondary_out_tag"]}]
  }
EOF
)

mita_secondary_dependency_owned(){
  [ ! -L /etc/systemd/system/mita.service.d ] && \
    [ ! -L /etc/systemd/system/mita.service.d/agsbx-secondary.conf ] && \
    [ -f /etc/systemd/system/mita.service.d/agsbx-secondary.conf ] && \
    grep -Fxq '# AIRGOSBX_MITA_SECONDARY' /etc/systemd/system/mita.service.d/agsbx-secondary.conf
}

configure_mita_secondary_dependency(){
  local mode="$1" path=/etc/systemd/system/mita.service.d/agsbx-secondary.conf changed=no
  if [ -L "$path" ] || [ -L /etc/systemd/system/mita.service.d ]; then
    echo "错误：Mita 二级出站依赖路径是符号链接，拒绝修改。"; return 1
  fi
  if [ -e "$path" ] && ! mita_secondary_dependency_owned; then
    echo "错误：Mita 二级出站服务依赖文件已被其他配置占用，拒绝覆盖。"; return 1
  fi
  if [ "$mode" = bridge ]; then
    if ! pidof systemd >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
      echo "错误：Mita 二级出站桥接依赖需要 systemd 环境。"; return 1
    fi
    mkdir -p /etc/systemd/system/mita.service.d || return 1
    cat > "$path" <<'EOF'
# AIRGOSBX_MITA_SECONDARY
[Unit]
Wants=sb.service
After=sb.service
EOF
    [ $? -eq 0 ] || { echo "错误：无法写入 Mita 二级出站服务依赖。"; return 1; }
    changed=yes
  elif mita_secondary_dependency_owned; then
    rm -f -- "$path" || return 1
    rmdir /etc/systemd/system/mita.service.d 2>/dev/null || true
    changed=yes
  else
    return 0
  fi
  if [ "$changed" = yes ] && pidof systemd >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || { echo "错误：重载 Mita systemd 服务依赖失败。"; return 1; }
  fi
}

write_mita_config(){
  local mita_version="${1:-}" user_json pass_json traffic_seed binding_json adv_json='' stage='' staged_json
  local -a staged_files=()
  local fname fval
  if [ -n "$mieru_port_range" ]; then
    validate_mita_port_range "$mieru_port_range" || return 1
    binding_json="{\"portRange\": \"$(json_escape "$mieru_port_range")\", \"protocol\": \"$mieru_protocol\"}"
  else
    validate_mita_port_value "$port_mieru" || return 1
    binding_json="{\"port\": $port_mieru, \"protocol\": \"$mieru_protocol\"}"
  fi
  if mita_binding_any_in_use; then
    echo "错误：Mieru 的 ${mieru_protocol} 端口 ${mita_conflict_port:-$port_mieru} 已被其他程序占用。"; return 1
  fi
  validate_mieru_mtu "$mieru_mtu" || return 1
  [ -z "$mieru_idle_timeout" ] || validate_mieru_idle_timeout "$mieru_idle_timeout" || return 1
  validate_mieru_credential_bytes "Mieru 用户名" "$mieruuser" || return 1
  validate_mieru_credential_bytes "Mieru 密码" "$mierupass" || return 1
  user_json=$(json_escape "$mieruuser")
  pass_json=$(json_escape "$mierupass")
  stage=$(mktemp -d "$HOME/agsbx/.agsbx-mita-stage.XXXXXX") || { echo "错误：无法创建 Mieru 候选配置目录。"; return 1; }
  chmod 700 "$stage" || { rm -rf -- "$stage"; return 1; }
  traffic_seed=$(init_mieru_traffic_seed "$stage/mieru_traffic_seed") || { rm -rf -- "$stage"; return 1; }
  staged_json="$stage/mita.json"
  if ! cat > "$staged_json" <<EOF
{
EOF
  then
    rm -rf -- "$stage"; echo "错误：无法写入候选 mita.json。"; return 1
  fi
  if [ "$effective_ipv_mode" = 4 ] && [[ "$mita_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ "$(vercmp "$mita_version" 3.37.0)" != lt ]; then
    if ! cat >> "$staged_json" <<EOF
  "listenIPAddress": "0.0.0.0",
EOF
    then
      rm -rf -- "$stage"; echo "错误：无法写入候选 mita.json 监听地址。"; return 1
    fi
  fi
  if ! cat >> "$staged_json" <<EOF
  "portBindings": [
    $binding_json
  ],
  "users": [
    {"name": "$user_json", "password": "$pass_json"}
  ]
EOF
  then
    rm -rf -- "$stage"; echo "错误：无法写入候选 mita.json 端口与用户配置。"; return 1
  fi
  if [ -n "$effective_ipv_mode" ]; then
    if ! cat >> "$staged_json" <<EOF
  ,"dns": {"dualStack": "$mita_dns_policy"}
EOF
    then
      rm -rf -- "$stage"; echo "错误：无法写入候选 mita.json DNS 策略。"; return 1
    fi
  fi
  if ! append_mita_secondary_egress "$staged_json"; then
    rm -rf -- "$stage"; echo "错误：无法写入候选 mita.json 二级出站配置。"; return 1
  fi
  if [ "$mieru_hint" = true ]; then
    adv_json='"userHintIsMandatory": true'
  fi
  if [ -n "$mieru_idle_timeout" ]; then
    adv_json="${adv_json:+$adv_json, }\"tcpIdleTimeout\": \"$(json_escape "$mieru_idle_timeout")\""
  fi
  if [ -n "$adv_json" ]; then
    if ! cat >> "$staged_json" <<EOF
  ,"advancedSettings": {$adv_json}
EOF
    then
      rm -rf -- "$stage"; echo "错误：无法写入候选 mita.json 高级选项。"; return 1
    fi
  fi
  if ! cat >> "$staged_json" <<EOF
  ,"loggingLevel": "INFO",
  "mtu": $mieru_mtu,
  "trafficPattern": {
    "seed": $traffic_seed,
    "unlockAll": $mieru_unlock
  }
}
EOF
  then
    rm -rf -- "$stage"; echo "错误：无法完成候选 mita.json 写入。"; return 1
  fi
  if ! chmod 600 "$staged_json" || [ ! -s "$staged_json" ] \
    || [ "$(head -n 1 "$staged_json" 2>/dev/null)" != "{" ] \
    || [ "$(tail -n 1 "$staged_json" 2>/dev/null)" != "}" ]; then
    rm -rf -- "$stage"; echo "错误：候选 mita.json 完整性校验失败。"; return 1
  fi
  staged_files=(mita.json mieru_traffic_seed)
  for fname in mieru_user mieru_pass mieru_protocol mieru_mtu mieru_mux mieru_hs mieru_unlock mieru_hint; do
    case "$fname" in
      mieru_user) fval="$mieruuser" ;;
      mieru_pass) fval="$mierupass" ;;
      mieru_protocol) fval="$mieru_protocol" ;;
      mieru_mtu) fval="$mieru_mtu" ;;
      mieru_mux) fval="$mieru_mux" ;;
      mieru_hs) fval="$mieru_hs" ;;
      mieru_unlock) fval="$mieru_unlock" ;;
      mieru_hint) fval="$mieru_hint" ;;
    esac
    if ! printf '%s\n' "$fval" > "$stage/$fname" || ! chmod 600 "$stage/$fname" \
      || [ "$(cat "$stage/$fname" 2>/dev/null)" != "$fval" ]; then
      rm -rf -- "$stage"; echo "错误：无法写入或回读校验 Mieru 候选状态文件：$fname。"; return 1
    fi
    staged_files+=("$fname")
  done
  if [ -n "$mieru_idle_timeout" ]; then
    if ! printf '%s\n' "$mieru_idle_timeout" > "$stage/mieru_idle" || ! chmod 600 "$stage/mieru_idle" \
      || [ "$(cat "$stage/mieru_idle" 2>/dev/null)" != "$mieru_idle_timeout" ]; then
      rm -rf -- "$stage"; echo "错误：无法写入或回读校验 Mieru 候选状态文件：mieru_idle。"; return 1
    fi
    staged_files+=(mieru_idle)
  fi
  if [ -n "$mieru_port_range" ]; then
    if ! printf '%s\n' "$mieru_port_range" > "$stage/mieru_port_range" || ! chmod 600 "$stage/mieru_port_range" \
      || [ "$(cat "$stage/mieru_port_range" 2>/dev/null)" != "$mieru_port_range" ]; then
      rm -rf -- "$stage"; echo "错误：无法写入或回读校验 Mieru 候选状态文件：mieru_port_range。"; return 1
    fi
    staged_files+=(mieru_port_range)
  else
    if ! printf '%s\n' "$port_mieru" > "$stage/port_mieru" || ! chmod 600 "$stage/port_mieru" \
      || [ "$(cat "$stage/port_mieru" 2>/dev/null)" != "$port_mieru" ]; then
      rm -rf -- "$stage"; echo "错误：无法写入或回读校验 Mieru 候选状态文件：port_mieru。"; return 1
    fi
    staged_files+=(port_mieru)
  fi
  for fname in "${staged_files[@]}" mieru_idle mieru_port_range port_mieru; do
    if [ -L "$HOME/agsbx/$fname" ] || { [ -e "$HOME/agsbx/$fname" ] && [ ! -f "$HOME/agsbx/$fname" ]; }; then
      rm -rf -- "$stage"; echo "错误：Mieru 目标状态路径异常，拒绝覆盖：$HOME/agsbx/$fname。"; return 1
    fi
  done
  for fname in "${staged_files[@]}"; do
    if ! mv -f -- "$stage/$fname" "$HOME/agsbx/$fname"; then
      rm -rf -- "$stage"; echo "错误：切换 Mieru 配置文件失败：$fname。"; return 1
    fi
  done
  if [ -z "$mieru_idle_timeout" ]; then
    rm -f -- "$HOME/agsbx/mieru_idle" || { rm -rf -- "$stage"; return 1; }
  fi
  if [ -n "$mieru_port_range" ]; then
    rm -f -- "$HOME/agsbx/port_mieru" || { rm -rf -- "$stage"; return 1; }
  else
    rm -f -- "$HOME/agsbx/mieru_port_range" || { rm -rf -- "$stage"; return 1; }
  fi
  rm -rf -- "$stage"
}

rollback_added_mieru_ufw(){
  if [ "${mieru_ufw_added_this_call:-no}" = yes ]; then
    cleanup_mieru_ufw >/dev/null 2>&1 || true
    mieru_ufw_added_this_call=no
  fi
}

installmita(){
  local apply_out status_out mita_version bind_desc
  section "启用 Mita 内核"
  validate_mita_platform || return 1
  [ "${mieru_inputs_configured:-no}" = yes ] || configure_mieru_inputs
  if [ "$rep_mode" = yes ] && [ -f "$HOME/agsbx/mita_managed" ] && command -v mita >/dev/null 2>&1; then
    echo "rep 模式：复用现有 Mita 系统包，只重建并验证 Mieru 配置。"
  else
    upmita || return 1
  fi
  mita_version=$(mita_installed_version)
  if secondary_protocol_is_selected mieru; then
    if ! [[ "$mita_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || [ "$(vercmp "$mita_version" 3.40.0)" = lt ]; then
      echo "错误：Mita 二级出站需要 3.40.0+（修复了 egress 私有 IP 绕过漏洞与 SOCKS5 UDP 兼容问题）；请先运行 agsbx upm 升级 Mita。"
      return 1
    fi
    secondary_ensure_bridge mita || return 1
  fi
  if [ -n "$mieru_idle_timeout" ]; then
    if ! [[ "$mita_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || [ "$(vercmp "$mita_version" 3.39.0)" = lt ]; then
      echo "错误：mieruidle (tcpIdleTimeout) 需要 Mita 3.39.0+；请先运行 agsbx upm 升级 Mita。"
      return 1
    fi
  fi
  if [ "$mieru_protocol" = UDP ] && [[ "$mita_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ "$(vercmp "$mita_version" 3.40.0)" = lt ]; then
    echo "提示：当前 Mita v$mita_version 低于 3.40.0，UDP 模式在高负载下存在已知会话卡死问题，建议运行 agsbx upm 升级。"
  fi
  # 官方包安装后可能已自动拉起 daemon；先停机清旧状态，避免旧监听干扰端口检查与新配置应用。
  reset_mita_config || return 1
  if [ -z "$mieru_port_range" ]; then
    port_mieru=$(init_mita_port) || return 1
  fi
  insmierucred || return 1
  write_mita_config "$mita_version" || return 1
  configure_mita_secondary_dependency "${secondary_mita_backend:-none}" || return 1
  ensure_mieru_ufw || return 1
  systemctl enable mita >/dev/null 2>&1 || { rollback_added_mieru_ufw; echo "错误：无法设置 Mita 开机启动。"; return 1; }
  systemctl start mita >/dev/null 2>&1 || { rollback_added_mieru_ufw; echo "错误：Mita daemon 启动失败。"; return 1; }
  if ! wait_mita_daemon; then
    rollback_added_mieru_ufw
    echo "错误：Mita daemon 未就绪，请运行 journalctl -u mita -n 30 --no-pager 检查。"; return 1
  fi
  apply_out=$(mita_apply_config_file "$HOME/agsbx/mita.json")
  if [ $? -ne 0 ]; then
    rollback_added_mieru_ufw
    echo "错误：Mita 配置写入失败；为避免暴露连接凭据，此处不打印原始配置错误。"; return 1
  fi
  mita stop >/dev/null 2>&1 || true
  if ! mita start >/dev/null 2>&1; then
    rollback_added_mieru_ufw
    echo "错误：Mieru 代理启动失败，请运行 mita describe config 检查。"; return 1
  fi
  if ! wait_mita_running; then
    rollback_added_mieru_ufw
    status_out=$(mita status 2>&1)
    echo "错误：Mieru 代理未进入 RUNNING 状态：$status_out"; return 1
  fi
  if ! mita_verify_runtime_listeners; then
    mita stop >/dev/null 2>&1 || true
    rollback_added_mieru_ufw
    return 1
  fi
  export_mieru_traffic_pattern || { mita stop >/dev/null 2>&1 || true; rollback_added_mieru_ufw; return 1; }
  rm -f -- "$HOME/agsbx/mita_cleanup_pending"
  bind_desc="${mieru_port_range:-$port_mieru}"
  echo "Mieru/Mita 已启动：${mieru_protocol} $bind_desc ✓"
  echo "请确认云平台安全组及其他非 UFW 防火墙已放行 ${mieru_protocol} 端口 $bind_desc。"
  check_ntp_sync_status
  if [ "$ntp_sync_state" = unsynced ]; then
    echo "警告：检测到系统时钟未通过 NTP 同步（$ntp_sync_detail）；Mieru 要求两端时间差在数分钟内，否则客户端将无法连接。"
  elif [ "$ntp_sync_state" = unknown ]; then
    echo "提示：未能确认系统 NTP 同步状态；Mieru 加密依赖系统时钟，请确保 VPS 与客户端时间同步。"
  fi
}

# 仅检查本脚本或 Mita 系统包自身必须清干净的受管残留；外部管理员自建文件不计入失败。
mita_managed_residue_present(){
  mita_package_present \
    || mita_secondary_dependency_owned \
    || [ -e /etc/mita/server.conf.pb ] \
    || [ -s "$HOME/agsbx/mieru_ufw_rule" ] \
    || { pidof systemd >/dev/null 2>&1 && systemctl is-active --quiet mita 2>/dev/null; }
}

mita_report_preserved_external_items(){
  local -a preserved=()
  [ -e /etc/mita ] && preserved+=('/etc/mita')
  [ -e /var/lib/mita ] && preserved+=('/var/lib/mita')
  [ -e /var/run/mita ] && preserved+=('/var/run/mita')
  [ -e /var/spool/mail/mita ] && preserved+=('/var/spool/mail/mita')
  [ -e /etc/systemd/system/mita.service.d ] && preserved+=('/etc/systemd/system/mita.service.d')
  [ -e /etc/systemd/system/mita.service ] && preserved+=('/etc/systemd/system/mita.service')
  [ -e /etc/sysctl.d/mieru_tcp_bbr.conf ] && preserved+=('/etc/sysctl.d/mieru_tcp_bbr.conf')
  id -u mita >/dev/null 2>&1 && preserved+=('系统用户 mita')
  if command -v getent >/dev/null 2>&1 && getent group mita >/dev/null 2>&1; then
    preserved+=('系统用户组 mita')
  fi
  if [ "${#preserved[@]}" -gt 0 ]; then
    echo "提示：以下非 Airgosbx 专属或非空 Mita 相关项目已保留，请按需人工核对："
    local item
    for item in "${preserved[@]}"; do
      printf '  - %s\n' "$item"
    done
  fi
}

uninstall_mita_managed(){
  local res_file="$HOME/agsbx/mita_created_resources" created_user=unknown created_group=unknown
  cleanup_mieru_ufw || return 1
  if [ ! -f "$HOME/agsbx/mita_managed" ] && [ ! -f "$HOME/agsbx/mita_cleanup_pending" ]; then
    return 0
  fi
  configure_mita_secondary_dependency none || return 1
  detect_mita_package_target || { echo "错误：无法识别 Mita 包管理器，已保留 Mita 以免误删。"; return 1; }
  reset_mita_config || return 1
  systemctl disable mita >/dev/null 2>&1 || true
  if [ "$mita_pkg_type" = deb ] && dpkg-query -W mita >/dev/null 2>&1; then
    dpkg -P mita >/dev/null 2>&1 || { echo "错误：Mita deb 包卸载失败，已保留归属标记。"; return 1; }
  elif [ "$mita_pkg_type" = rpm ] && rpm -q mita >/dev/null 2>&1; then
    rpm -e mita >/dev/null 2>&1 || { echo "错误：Mita rpm 包卸载失败，已保留归属标记。"; return 1; }
  fi
  # 标准包文件交由 dpkg/rpm 卸载；此处只清理受管运行态套接字与空目录，绝不 rm -rf 外部设置或邮件目录。
  [ ! -S /var/run/mita.sock ] || rm -f -- /var/run/mita.sock 2>/dev/null || true
  rmdir /etc/mita 2>/dev/null || true
  rmdir /var/lib/mita 2>/dev/null || true
  rmdir /var/run/mita 2>/dev/null || true
  rmdir /etc/systemd/system/mita.service.d 2>/dev/null || true
  if [ -f "$res_file" ] && [ ! -L "$res_file" ] && [ "$(sed -n '1p' "$res_file" 2>/dev/null)" = AIRGOSBX_MITA_RESOURCES_V1 ]; then
    created_user=$(sed -n 's/^created_user=//p' "$res_file" 2>/dev/null | head -n 1)
    created_group=$(sed -n 's/^created_group=//p' "$res_file" 2>/dev/null | head -n 1)
  fi
  if [ "$created_user" = yes ] && id -u mita >/dev/null 2>&1; then
    if ! pgrep -u mita >/dev/null 2>&1 && [ ! -e /etc/mita ] && [ ! -e /var/lib/mita ] && [ ! -s /var/spool/mail/mita ]; then
      userdel mita >/dev/null 2>&1 || true
    fi
  fi
  if [ "$created_group" = yes ] && command -v getent >/dev/null 2>&1 && getent group mita >/dev/null 2>&1; then
    if ! id -u mita >/dev/null 2>&1; then
      groupdel mita >/dev/null 2>&1 || true
    fi
  fi
  if pidof systemd >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl reset-failed mita >/dev/null 2>&1 || true
  fi
  hash -r 2>/dev/null || true
  if mita_managed_residue_present; then
    echo "错误：检测到未清理完成的 Airgosbx 受管 Mita 残留，已保留归属标记供再次卸载。"
    return 1
  fi
  rm -f -- "$HOME/agsbx/mita_managed" "$HOME/agsbx/mita_created_resources" "$HOME/agsbx/mita_cleanup_pending"
  mita_report_preserved_external_items
  echo "已卸载由 Airgosbx 管理的 Mita。"
}
install_socat_if_needed(){
command -v socat >/dev/null 2>&1 && return 0
is_root || return 1
if command -v apk >/dev/null 2>&1; then
apk add socat >/dev/null 2>&1
elif command -v apt >/dev/null 2>&1; then
apt update >/dev/null 2>&1 && apt install socat -y >/dev/null 2>&1
elif command -v yum >/dev/null 2>&1; then
yum install socat -y >/dev/null 2>&1
elif command -v dnf >/dev/null 2>&1; then
dnf install socat -y >/dev/null 2>&1
fi
command -v socat >/dev/null 2>&1
}
certificate_fingerprint(){
  local file="${1:-${tls_cert_file:-$(cat "$HOME/agsbx/cert_file_path" 2>/dev/null)}}" fingerprint
  [ -s "$file" ] || return 1
  fingerprint=$(openssl x509 -noout -fingerprint -sha256 -in "$file" 2>/dev/null | awk -F= '{print $2}' | tr -d ':' | tr A-F a-f)
  [[ "$fingerprint" =~ ^[0-9a-f]{64}$ ]] || return 1
  printf '%s' "$fingerprint"
}

neutralize_legacy_acme_reload(){
  local identifier="$1" config line encoded decoded expected content
  valid_ip "$identifier" || valid_domain "$identifier" || return 1
  config="$HOME/agsbx/acme/${identifier}_ecc/$identifier.conf"
  [ -f "$config" ] && [ ! -L "$config" ] || { echo "错误：ACME 当前证书的续期配置缺失。"; return 1; }
  line=$(sed -n '/^Le_ReloadCmd=/p' "$config")
  case "$line" in
    "Le_ReloadCmd='true'") return 0 ;;
    "Le_ReloadCmd='__ACME_BASE64__START_"*"__ACME_BASE64__END_'")
      encoded=${line#"Le_ReloadCmd='__ACME_BASE64__START_"}
      encoded=${encoded%"__ACME_BASE64__END_'"}
      [[ "$encoded" =~ ^[A-Za-z0-9+/=]+$ ]] || return 1
      decoded=$(printf '%s' "$encoded" | base64 -d 2>/dev/null) || return 1
      ;;
    *) echo "错误：ACME 重载钩子格式无法确认，保留原配置。"; return 1 ;;
  esac
  expected="if pidof systemd >/dev/null 2>&1; then systemctl restart xr 2>/dev/null; systemctl restart sb 2>/dev/null; elif command -v rc-service >/dev/null 2>&1; then rc-service xray restart 2>/dev/null; rc-service sing-box restart 2>/dev/null; else kill -15 \$(pgrep -f 'agsbx/xray') \$(pgrep -f 'agsbx/sing-box') 2>/dev/null; sleep 2; [ -x $HOME/agsbx/xray ] && nohup $HOME/agsbx/xray run -c $HOME/agsbx/xr.json > $HOME/agsbx/xray.log 2>&1 & [ -x $HOME/agsbx/sing-box ] && nohup $HOME/agsbx/sing-box run -c $HOME/agsbx/sb.json > $HOME/agsbx/sing-box.log 2>&1 & fi; true"
  [ "$decoded" = true ] && return 0
  [ "$decoded" = "$expected" ] || { echo "错误：ACME 有自定义重载钩子，未自动覆盖。"; return 1; }
  content=$(awk '!/^Le_ReloadCmd=/' "$config") || return 1
  content="$content
Le_ReloadCmd='true'
"
  atomic_text_file "$config" "$content"
}

migrate_certificate_jobs(){
  local source identifier
  source=$(cat "$HOME/agsbx/cert_source" 2>/dev/null)
  case "$source" in
    caddy) setup_caddy_cert_reload ;;
    acme-*)
      identifier=$(cat "$HOME/agsbx/cert_identifier") || return 1
      neutralize_legacy_acme_reload "$identifier" && register_acme_cron ;;
    *) return 0 ;;
  esac
}

write_cert_fingerprint(){
  local fingerprint
  fingerprint=$(certificate_fingerprint) || return 1
  atomic_text_file "$HOME/agsbx/cert_sha256.txt" "$fingerprint"
}
record_tls_cert_paths(){
tls_cert_file="$1"
tls_key_file="$2"
echo "$tls_cert_file" > "$HOME/agsbx/cert_file_path"
echo "$tls_key_file" > "$HOME/agsbx/key_file_path"
}
record_cert_source(){
echo "$1" > "$HOME/agsbx/cert_source"
echo "$2" > "$HOME/agsbx/cert_identifier"
}
validate_certificate_bundle(){
local cert_file="$1" key_file="$2" source="$3" identifier cert_public key_public check_output
shift 3
[ -s "$cert_file" ] && [ -s "$key_file" ] || return 1
openssl x509 -noout -in "$cert_file" >/dev/null 2>&1 || return 1
openssl pkey -noout -in "$key_file" >/dev/null 2>&1 || return 1
cert_public=$(openssl x509 -pubkey -noout -in "$cert_file" 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256 2>/dev/null)
key_public=$(openssl pkey -in "$key_file" -pubout -outform DER 2>/dev/null | openssl dgst -sha256 2>/dev/null)
[ -n "$cert_public" ] && [ "$cert_public" = "$key_public" ] || return 1
# 是否仍可使用与是否到了续期窗口分开判断；续期时间交给原签发客户端。
openssl x509 -checkend 0 -noout -in "$cert_file" >/dev/null 2>&1 || return 1
if [ "$source" != selfsigned ]; then
  openssl x509 -noout -ext subjectAltName -in "$cert_file" 2>/dev/null | grep -Eq 'DNS:|IP Address:' || return 1
fi
for identifier in "$@"; do
  case "$identifier" in
    \*.*)
      valid_domain "${identifier#\*.}" || return 1
      openssl x509 -noout -ext subjectAltName -in "$cert_file" 2>/dev/null \
        | tr ',' '\n' \
        | sed -n 's/.*DNS:[[:space:]]*//p' \
        | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' \
        | grep -Fqx -- "$identifier" || return 1
      ;;
    *)
      if valid_ip "$identifier"; then
        check_output=$(LC_ALL=C openssl x509 -checkip "$identifier" -noout -in "$cert_file" 2>/dev/null) || return 1
        printf '%s\n' "$check_output" | grep -Fq 'does match certificate' || return 1
      elif valid_domain "$identifier"; then
        check_output=$(LC_ALL=C openssl x509 -checkhost "$identifier" -noout -in "$cert_file" 2>/dev/null) || return 1
        printf '%s\n' "$check_output" | grep -Fq 'does match certificate' || return 1
      else
        return 1
      fi
      ;;
  esac
done
}
register_acme_cron(){
  local script_path
  script_path=$(managed_script_path) || return 1
  write_managed_cron AIRGOSBX_CERT_RENEW \
    "30 */6 * * * umask 077 && /bin/bash $script_path __cert_renew > $HOME/agsbx/cert_renewal.log 2>&1" \
    "30 2 * * * /bin/bash $HOME/agsbx/acme.sh --cron --home $HOME/agsbx/acme > /dev/null 2>&1"
}

# 只读取证书时间，不把进入续期窗口当成证书失效。日期先转 ISO 格式以兼容 GNU/BusyBox date。
certificate_lifetime_seconds(){
  local dates before after begin_epoch end_epoch
  dates=$(LC_ALL=C openssl x509 -in "$1" -noout -dates 2>/dev/null) || return 1
  dates=$(printf '%s\n' "$dates" | LC_ALL=C awk '
    BEGIN {split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", names, " "); for(i=1;i<=12;i++) months[names[i]]=i}
    /^notBefore=|^notAfter=/ {
      sub(/^[^=]*=/, ""); n=split($0,a,/[[:space:]]+/)
      if(n!=5 || !(a[1] in months) || a[5]!="GMT") exit 1
      printf "%04d-%02d-%02d %s\n",a[4],months[a[1]],a[2],a[3]; count++
    }
    END {if(count!=2) exit 1}') || return 1
  before=${dates%%$'\n'*}; after=${dates#*$'\n'}
  begin_epoch=$(date -u -d "$before" +%s 2>/dev/null) \
    && end_epoch=$(date -u -d "$after" +%s 2>/dev/null) || return 1
  [[ "$begin_epoch" =~ ^[0-9]+$ ]] && [[ "$end_epoch" =~ ^[0-9]+$ ]] \
    && [ "$end_epoch" -gt "$begin_epoch" ] || return 1
  printf '%s\n' "$((end_epoch - begin_epoch))"
}
# ca/caddy 是来源标记；订阅仍须实际校验证书链与 SAN，不能仅凭标记认定可信。
cert_trusted(){ [ "$1" = "ca" ] || [ "$1" = "caddy" ]; }

verify_trusted_certificate_chain(){
  local cert_file="$1" identifier="$2"
  if valid_ip "$identifier"; then
    openssl verify -purpose sslserver -verify_ip "$identifier" -untrusted "$cert_file" "$cert_file" >/dev/null 2>&1
  elif valid_domain "$identifier"; then
    openssl verify -purpose sslserver -verify_hostname "$identifier" -untrusted "$cert_file" "$cert_file" >/dev/null 2>&1
  else
    return 1
  fi
}

# 订阅必须同时通过证书身份、私钥配对和系统信任库校验，不能只相信磁盘上的 ca 标记。
validate_public_certificate(){
  validate_certificate_bundle "$1" "$2" subscription "$3" || return 1
  # 订阅客户端按 URL 校验 SAN，不接受只有 CN 的域名匹配。
  if valid_ip "$3"; then
    openssl x509 -noout -ext subjectAltName -in "$1" 2>/dev/null | grep -q 'IP Address:' || return 1
  else
    openssl x509 -noout -ext subjectAltName -in "$1" 2>/dev/null | grep -q 'DNS:' || return 1
  fi
  verify_trusted_certificate_chain "$1" "$3"
}

# 纯读取：用于发布前校验与 list 展示，不签发证书、不修改任何状态。
subscription_certificate_host(){
  local mode cert key identifier candidate
  mode=$(cat "$HOME/agsbx/cert_mode" 2>/dev/null)
  cert_trusted "$mode" || { echo "错误：订阅分享必须使用公信 CA 证书；请启用 sub=y 并通过 ACME 申请 IP 或域名证书。" >&2; return 1; }
  cert=$(cat "$HOME/agsbx/cert_file_path") && key=$(cat "$HOME/agsbx/key_file_path") \
    && identifier=$(cat "$HOME/agsbx/cert_identifier") || return 1
  { valid_ip "$identifier" || valid_domain "$identifier"; } \
    && validate_public_certificate "$cert" "$key" "$identifier" \
    || { echo "错误：订阅证书未通过公信证书链、有效期或地址匹配校验，未输出分享链接。" >&2; return 1; }
  candidate="${1:-$(cat "$HOME/agsbx/cdnym" 2>/dev/null)}"
  if [ -n "$candidate" ]; then
    valid_domain "$candidate" || { echo "错误：已保存的 CDN 域名无效，未输出订阅链接。" >&2; return 1; }
    # CDN 接入域名可能与 Caddy/ACME 证书不同；不匹配时使用证书本身的已验证身份。
    if validate_certificate_bundle "$cert" "$key" subscription "$candidate"; then identifier="$candidate"; fi
  fi
  if valid_ipv6 "$identifier"; then printf '[%s]' "$identifier"; else printf '%s' "$identifier"; fi
}

# 校验 HTTP/1.0 的完整响应，正文必须与将要发布的文件逐字节一致。
subscription_response_matches(){
  local expected="$1" response="$2" status line lower length='' headers=0 ended=no wanted actual size
  [ -s "$expected" ] && [ -s "$response" ] || return 1
  size=$(wc -c < "$expected") || return 1
  {
    IFS= read -r status || return 1
    status=${status%$'\r'}
    case "$status" in 'HTTP/1.0 200 '*|'HTTP/1.1 200 '*) ;; *) return 1 ;; esac
    while IFS= read -r line; do
      line=${line%$'\r'}
      [ -n "$line" ] || { ended=yes; break; }
      headers=$((headers + 1))
      [ "$headers" -le 64 ] && [ "${#line}" -le 8192 ] || return 1
      lower=$(printf '%s' "$line" | tr A-Z a-z)
      case "$lower" in
        content-length:*)
          [ -z "$length" ] || return 1
          [[ "$lower" =~ ^content-length:[[:space:]]*([0-9]{1,10})[[:space:]]*$ ]] || return 1
          length=${BASH_REMATCH[1]}
          [ "$((10#$length))" -eq "$size" ] || return 1 ;;
        transfer-encoding:*) return 1 ;;
      esac
    done
    [ "$ended" = yes ] || return 1
    actual=$(sha256sum) && wanted=$(sha256sum < "$expected") || return 1
    [ "${actual%% *}" = "${wanted%% *}" ]
  } < "$response"
}

subscription_response_headers(){
  local response="$1" expected_status="$2" encrypted="$3" status line lower found=no
  {
    IFS= read -r status || return 1
    status=${status%$'\r'}
    [[ "$status" =~ ^HTTP/1\.[01][[:space:]]([0-9]{3})[[:space:]] ]] && [ "${BASH_REMATCH[1]}" = "$expected_status" ] || return 1
    while IFS= read -r line; do
      line=${line%$'\r'}
      [ -n "$line" ] || break
      lower=$(printf '%s' "$line" | tr A-Z a-z)
      case "$lower" in
        subscription-encryption:*)
          [ "$found" = no ] && [[ "$lower" =~ ^subscription-encryption:[[:space:]]*true[[:space:]]*$ ]] || return 1
          found=yes ;;
        www-authenticate:*) return 1 ;;
      esac
    done
    [ "$found" = "$encrypted" ]
  } < "$response"
}

# 仅由 HTTPS 校验调用，host/port/args/temporary 为调用者的局部变量；密码只走 stdin。
subscription_https_request(){
  local method="$1" path="$2" credential="${3:-none}" body=''
  export -n body 2>/dev/null || true
  if [ "$credential" = correct ]; then body="$subscription_password"
  elif [ "$credential" = wrong ]; then
    body=invalid-password-0000
    [ "$body" != "$subscription_password" ] || body=invalid-password-0001
  fi
  {
    printf '%s %s HTTP/1.0\r\nHost: %s:%s\r\nConnection: close\r\n' "$method" "$path" "$host" "$port"
    if [ "$method" = POST ]; then printf 'Content-Type: text/plain\r\nContent-Length: %s\r\n' "${#body}"; fi
    printf '\r\n'
    [ "$method" != POST ] || printf '%s' "$body"
  } | timeout -k 1 10 openssl s_client "${args[@]}" > "$temporary/response" 2> "$temporary/tls-error"
}

# 只连接 VPS 自身，校验证书、匿名密文下载及密码 POST；不把 Token/密码放进进程参数。
verify_subscription_https(){
  local token="$1" host verify_host port endpoint temporary file expected failed=yes request_path
  local -a args
  load_subscription_auth || return 1
  command -v timeout >/dev/null 2>&1 || { echo "错误：缺少 timeout，无法限制订阅 HTTPS 下载校验时间。"; return 1; }
  [[ "$token" =~ ^[A-Za-z0-9_-]{16,128}$ ]] || return 1
  host=$(subscription_certificate_host) || return 1
  verify_host=${host#[}; verify_host=${verify_host%]}
  port=$(cat "$HOME/agsbx/subport.log") && valid_port "$port" || return 1
  temporary=$(mktemp -d "$HOME/agsbx/.subscription-check.XXXXXX") || return 1
  chmod 700 "$temporary" || { rmdir "$temporary"; return 1; }
  # 公网监听配置为 :: 不代表 VPS 的 IPv6 回环地址可连接；以完整 HTTPS 校验选择地址。
  # 只改变连接地址，保留证书身份与 Host；选定后所有订阅检查固定使用同一地址。
  for endpoint in "127.0.0.1:$port" "[::1]:$port"; do
    args=(-connect "$endpoint" -alpn http/1.1 -verify_return_error -quiet -ign_eof)
    if valid_ip "$verify_host"; then args+=(-verify_ip "$verify_host")
    else args+=(-servername "$verify_host" -verify_hostname "$verify_host"); fi
    if subscription_https_request GET /index.html \
      && subscription_response_matches "$HOME/websbx/index.html" "$temporary/response" \
      && subscription_response_headers "$temporary/response" 200 no; then
      failed=no
      break
    fi
  done
  if [ "$failed" = yes ]; then
    echo "错误：订阅查看页在 VPS 的 IPv4、IPv6 回环地址上均未通过匿名 HTTPS 下载及正文校验，停止发布。"
  fi
  for file in jhsub.txt clmi.yaml; do
    [ "$failed" = no ] || break
    expected="$HOME/websbx/$token/$file"
    [ "$file" != clmi.yaml ] || [ -e "$expected" ] || continue
    if [ ! -s "$expected" ]; then echo "错误：待发布的 $file 缺失或为空。"; failed=yes; break; fi
    # 旧 raw 地址在开启时也必须只返回同一密文，不能通过静态路径泄露私有原文。
    if ! subscription_https_request GET "/$token/$file" \
      || ! subscription_response_matches "$expected" "$temporary/response" \
      || ! subscription_response_headers "$temporary/response" 200 no; then
      echo "错误：$file 的静态 HTTPS 下载与发布文件不一致，停止发布。"; failed=yes; break
    fi
    [ "$subscription_auth_mode" = yes ] || continue
    request_path="/cgi-bin/sub/$token/$file"
    if ! subscription_https_request GET "$request_path" \
      || ! subscription_response_matches "$expected" "$temporary/response" \
      || ! subscription_response_headers "$temporary/response" 200 yes \
      || ! subscription_https_request HEAD "$request_path" \
      || ! subscription_response_headers "$temporary/response" 200 yes; then
      echo "错误：$file 的加密订阅 GET/HEAD 或加密标记检查失败，停止发布。"; failed=yes; break
    fi
    if ! subscription_https_request POST "$request_path" wrong \
      || ! subscription_response_headers "$temporary/response" 403 no \
      || ! subscription_https_request POST "$request_path" none \
      || ! subscription_response_headers "$temporary/response" 400 no; then
      echo "错误：$file 的浏览器访问未拒绝无密码或错误密码，停止发布。"; failed=yes; break
    fi
    if ! subscription_https_request POST "$request_path" correct \
      || ! subscription_response_matches "$HOME/agsbx/sub_plain/$token/$file" "$temporary/response" \
      || ! subscription_response_headers "$temporary/response" 200 no; then
      echo "错误：$file 的正确密码 POST 或原文校验失败，停止发布。"; failed=yes; break
    fi
  done
  rm -rf -- "$temporary" || return 1
  [ "$failed" = no ]
}
# Caddy 保留原生 ARI/比例调度；按证书实际总寿命提高比例，确保至少提前 7 天进入续期窗口。
ensure_caddy_renewal_floor(){
  local cert="$1" config="$HOME/agsbx/Caddyfile" lifetime current desired stage count
  lifetime=$(certificate_lifetime_seconds "$cert") || { echo "错误：无法读取 Caddy 证书有效期，未调整续期策略。"; return 1; }
  # 预留六小时巡检和十分钟原生检查间隔，不将仍有效的证书标成失效。
  if [ "$lifetime" -le 627000 ]; then
    echo "错误：Caddy 域名证书总寿命不足七天安全窗口；保留原生调度，不能套用七天兜底。"; return 1
  fi
  [ -f "$config" ] && [ ! -L "$config" ] || return 1
  count=$(grep -Ec '^[[:space:]]*renewal_window_ratio[[:space:]]+' "$config")
  case "$count" in
    0) current=0.3333333333333333 ;;
    1)
      # 只认可本函数放在 tls 块首行的标记，不能把 pki 内部 CA 的同名选项当成公网证书策略。
      current=$(awk '
        /^[[:space:]]*renewal_window_ratio[[:space:]]+/ {
          if(previous !~ /^[[:space:]]*tls[[:space:]]+[^[:space:]{}]+[[:space:]]*\{[[:space:]]*$/ || $0 !~ /# AIRGOSBX_RENEWAL_FLOOR$/) exit 1
          print $2; found=1
        }
        {previous=$0}
        END {if(!found) exit 1}' "$config") || {
        echo "错误：检测到自定义 Caddy 续期选项，无法确认其作用域；原配置保留，未自动覆盖。"; return 1
      } ;;
    *) echo "错误：Caddy 配置有多个续期比例，未自动覆盖自定义策略。"; return 1 ;;
  esac
  [[ "$current" =~ ^(0?\.[0-9]+|0)$ ]] || { echo "错误：无法识别现有 Caddy 续期比例。"; return 1; }
  desired=$(LC_ALL=C awk -v current="$current" -v lifetime="$lifetime" 'BEGIN {
    if(current<=0 || current>=1) exit 1
    floor=627000/lifetime
    if(current<floor) printf "%.10f", floor+0.0000000001
  }') || return 1
  # 常规 90 天证书的默认比例约提前 30 天，已满足下限，无需改配置或重载。
  [ -n "$desired" ] || return 0
  command -v timeout >/dev/null 2>&1 || { echo "错误：缺少 timeout，未调整 Caddy 续期策略。"; return 1; }
  stage=$(mktemp -d "$HOME/agsbx/.caddy-renewal.XXXXXX") || return 1
  if ! awk -v ratio="$desired" -v existing="$count" '
    existing==1 && /^[[:space:]]*renewal_window_ratio[[:space:]]+/ && /# AIRGOSBX_RENEWAL_FLOOR$/ {print "    renewal_window_ratio " ratio " # AIRGOSBX_RENEWAL_FLOOR"; changed++; next}
    existing==0 && /^[[:space:]]*tls[[:space:]]+[^[:space:]{}]+[[:space:]]*$/ {
      print $0 " {"; print "    renewal_window_ratio " ratio " # AIRGOSBX_RENEWAL_FLOOR"; print "  }"; changed++; next
    }
    existing==0 && /^[[:space:]]*tls[[:space:]]+[^[:space:]{}]+[[:space:]]*\{[[:space:]]*$/ {
      print; print "    renewal_window_ratio " ratio " # AIRGOSBX_RENEWAL_FLOOR"; changed++; next
    }
    {print}
    END {if(changed!=1) exit 1}' "$config" > "$stage/Caddyfile" \
    || ! chmod 600 "$stage/Caddyfile" \
    || ! timeout -k 2 30 "$HOME/agsbx/caddy" validate --config "$stage/Caddyfile" --adapter caddyfile >/dev/null 2>&1; then
    rm -rf -- "$stage"
    echo "错误：七天续期兜底未通过当前 Caddy 的配置检查；原配置保留。调整此比例需要支持 renewal_window_ratio 的 Caddyfile 版本。"
    return 1
  fi
  if ! cp -p "$config" "$stage/previous" || ! mv -f "$stage/Caddyfile" "$config"; then rm -rf -- "$stage"; return 1; fi
  if agsbx_component_running caddy && ! kctl reload caddy; then
    if ! mv -f "$stage/previous" "$config"; then
      echo "错误：Caddy 续期配置恢复失败，备份保留在 $stage。"; return 1
    fi
    kctl reload caddy || { echo "错误：原配置已恢复，但重新加载失败。"; rm -rf -- "$stage"; return 1; }
    rm -rf -- "$stage"; return 1
  fi
  rm -rf -- "$stage"
  echo "Caddy 续期比例已提高为 $desired；保留更早的原生调度，并加入七天安全下限。"
}

# 每六小时检查续期安全窗口和共享证书指纹，不另建后台重试进程。
register_caddy_cert_cron(){
  local script_path
  script_path=$(managed_script_path) || return 1
  write_managed_cron AIRGOSBX_CERT_RELOAD \
    "20 */6 * * * umask 077 && /bin/bash $script_path __cert_reload > $HOME/agsbx/caddy_cert_maintenance.log 2>&1" \
    "20 3 * * * /bin/bash $HOME/agsbx/caddy_cert_reload.sh > /dev/null 2>&1"
}

setup_caddy_cert_reload(){
  register_caddy_cert_cron || return 1
  # 注册时只建立基线，不能启动管理员已停止的内核。
  local cf fp
  cf=$(cat "$HOME/agsbx/cert_file_path") || return 1
  ensure_caddy_renewal_floor "$cf" || return 1
  fp=$(certificate_fingerprint "$cf") || return 1
  printf '%s\n' "$fp" | ip_policy_atomic_write "$HOME/agsbx/.caddy_cert_fp" 600
}

reload_shared_certificate(){
  local cf kf identifier fp previous core cfg old tmp
  cf=$(cat "$HOME/agsbx/cert_file_path") && kf=$(cat "$HOME/agsbx/key_file_path") \
    && identifier=$(cat "$HOME/agsbx/cert_identifier") || return 1
  validate_certificate_bundle "$cf" "$kf" reload "$identifier" || return 1
  if [ -s "$HOME/agsbx/subtoken.log" ] && [ -d "$HOME/websbx" ]; then subscription_certificate_host >/dev/null || return 1; fi
  fp=$(certificate_fingerprint "$cf") || return 1
  previous=$(cat "$HOME/agsbx/.caddy_cert_fp" 2>/dev/null)
  previous=${previous#*=}; previous=${previous//:/}; previous=$(printf '%s' "$previous" | tr A-F a-f)
  [ "$fp" != "$previous" ] || return 0
  for core in xray sing-box; do
    [ "$core" = xray ] && cfg=xr.json || cfg=sb.json
    grep -Fq "$cf" "$HOME/agsbx/$cfg" 2>/dev/null || continue
    agsbx_component_running "$core" || continue
    # Sing-box 原生监听证书文件变化；Xray 的受管实例确认重启成功后再提交指纹。
    if [ "$core" = xray ]; then kctl restart xray || return 1; fi
  done
  write_cert_fingerprint || return 1
  printf '%s\n' "$fp" | ip_policy_atomic_write "$HOME/agsbx/.caddy_cert_fp" 600
}
show_tls_cert_summary(){
cert_result="$1"
cert_domain="$2"
cert_file=${tls_cert_file:-$(cat "$HOME/agsbx/cert_file_path" 2>/dev/null)}
key_file=${tls_key_file:-$(cat "$HOME/agsbx/key_file_path" 2>/dev/null)}
cert_sni=$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)
cert_mode_now=$(cat "$HOME/agsbx/cert_mode" 2>/dev/null)
cert_source_now=$(cat "$HOME/agsbx/cert_source" 2>/dev/null)
cert_issuer=$(openssl x509 -noout -issuer -in "$cert_file" 2>/dev/null | sed 's/^issuer=//')
cert_subject=$(openssl x509 -noout -subject -in "$cert_file" 2>/dev/null | sed 's/^subject=//')
cert_key_algo=$(openssl x509 -noout -text -in "$cert_file" 2>/dev/null | awk '
  /Public Key Algorithm:/ {
    alg = $0; sub(/^.*Public Key Algorithm:[[:space:]]*/, "", alg)
  }
  /Public-Key:/ && match($0, /\([0-9]+ bit\)/) {
    bits = substr($0, RSTART + 1, RLENGTH - 2)
  }
  /ASN1 OID:/ {
    oid = $0; sub(/^.*ASN1 OID:[[:space:]]*/, "", oid)
  }
  /NIST CURVE:/ {
    curve = $0; sub(/^.*NIST CURVE:[[:space:]]*/, "", curve)
  }
  END {
    if (alg == "id-ecPublicKey") {
      if (curve != "" && oid != "") print "ECDSA " curve " (" oid ")"
      else if (oid != "") print "ECDSA (" oid ")"
      else if (bits != "") print "ECDSA (" bits ")"
      else print "ECDSA"
    } else if (alg == "rsaEncryption") {
      print (bits != "" ? "RSA (" bits ")" : "RSA")
    } else if (alg != "") {
      print (bits != "" ? alg " (" bits ")" : alg)
    }
  }
')
cert_not_before=$(openssl x509 -noout -startdate -in "$cert_file" 2>/dev/null | sed 's/^notBefore=//')
cert_not_after=$(openssl x509 -noout -enddate -in "$cert_file" 2>/dev/null | sed 's/^notAfter=//')
cert_serial=$(openssl x509 -noout -serial -in "$cert_file" 2>/dev/null | sed 's/^serial=//')
cert_fingerprint=$(openssl x509 -noout -fingerprint -sha256 -in "$cert_file" 2>/dev/null | awk -F= '{print $2}')
subsection "TLS 证书信息"
kv_row "证书结果：" "$cert_result" 18
[ -n "$cert_domain" ] && kv_row "申请标识：" "$cert_domain" 18
[ -n "$cert_sni" ] && kv_row "SNI/CN：" "$cert_sni" 18
[ -n "$cert_mode_now" ] && kv_row "证书模式：" "$cert_mode_now" 18
[ -n "$cert_source_now" ] && kv_row "证书来源：" "$cert_source_now" 18
# 签发方式：把内部 cert_mode 翻译成人类可读来源，明确区分「ACME 命令申请」与「Caddy 自动托管申请」。
case "$cert_mode_now" in
  ca)
    case "$cert_source_now" in
      external)   kv_row "签发方式：" "外部导入的受信任证书" 18 ;;
      acme-ip)    kv_row "签发方式：" "acme.sh + Let's Encrypt IP 短期证书" 18 ;;
      acme-http)  kv_row "签发方式：" "acme.sh + HTTP-01" 18 ;;
      acme-alpn)  kv_row "签发方式：" "acme.sh + TLS-ALPN-01" 18 ;;
      acme-dns)   kv_row "签发方式：" "acme.sh + Cloudflare DNS-01" 18 ;;
      *)          kv_row "签发方式：" "ACME 命令申请或外部导入证书" 18 ;;
    esac
    ;;
  caddy)      kv_row "签发方式：" "Caddy(naive) 自动托管申请（Caddy 内置 ACME，自动续期）" 18 ;;
  selfsigned) kv_row "签发方式：" "OpenSSL 本地自签（无需域名，有效期 100 年）" 18 ;;
  *)          kv_row "签发方式：" "未知" 18 ;;
esac
kv_row "颁发机构：" "${cert_issuer:-未知}" 18
kv_row "密钥算法：" "${cert_key_algo:-未知}" 18
kv_row "证书主体：" "${cert_subject:-未知}" 18
kv_row "有效期开始：" "${cert_not_before:-未知}" 18
kv_row "有效期结束：" "${cert_not_after:-未知}" 18
kv_row "证书序列号：" "${cert_serial:-未知}" 18
kv_row "SHA256 指纹：" "${cert_fingerprint:-未知}" 18
kv_row "证书文件：" "$cert_file" 18
kv_row "私钥文件：" "$key_file" 18
kv_row "指纹文件：" "$HOME/agsbx/cert_sha256.txt" 18
case "$cert_source_now" in acme-*) kv_row "ACME 工作目录：" "$HOME/agsbx/acme" 18 ;; esac
[ "$cert_mode_now" = "caddy" ] && kv_row "Caddy 证书目录：" "$HOME/agsbx/caddy_storage/caddy/certificates" 18
hr
}
# 统一后量子状态输出：inline 顶格左对齐（跟在部署/启停单行提示后）；section 按独立分区 kv_row 对齐。
pqc_emit_line(){
  local mode="$1" core_label="$2" value="$3" width="${4:-18}"
  if [ "$mode" = inline ]; then
    printf '%s 后量子加密：%s\n' "$core_label" "$value"
  else
    kv_row "${core_label}：" "$value" "$width"
  fi
}

has_pqc_checked_cores(){
  [ -s "$HOME/agsbx/xr.json" ] || [ -s "$HOME/agsbx/sb.json" ] || \
    [ -s "$HOME/agsbx/Caddyfile" ] || [ -s "$HOME/agsbx/argoport.log" ] || \
    agsbx_component_running cloudflared
}

# 检测 Caddy 后量子 TLS 握手状态（只读，不修改 Caddyfile，不影响主流程返回值）。
# 优先用支持 ML-KEM 的本机 OpenSSL 向 127.0.0.1/[::1]:443 发起真实 TLS 1.3 握手实测；
# 若系统 OpenSSL 过旧不支持 ML-KEM，则回退为“Caddy 版本 + Go 版本 + 生效配置 + 进程环境”四项兜底核验。
show_caddy_pqc_status(){
  local label_width="${1:-18}" sni="${2:-}" mode="${3:-section}"
  local caddy_bin="$HOME/agsbx/caddy" caddy_cfg="$HOME/agsbx/Caddyfile"
  local caddy_ver_raw="" caddy_ver="" go_ver_raw="" go_ver="" build_info=""
  local caddy_ok=unknown go_ok=unknown
  local adapted_json="" cfg_adapt_ok=yes cfg_tls13_blocked=no cfg_curves_custom=no cfg_curves_blocked=no
  local caddy_running=no caddy_pid="" proc_godebug="" godebug_blocked=no godebug_secp_disabled=no
  local openssl_ver="" openssl_has_mlkem=no tls_groups_out="" probe_groups="" g=""
  local probe_state=skipped negotiated_group="" endpoint="" probe_out=""
  local pqc_default_desc="X25519MLKEM768" curve_list="" reason="" ver_info="" extra="" note=""

  # 未配置且无 Caddy 二进制时不输出，避免干扰未启用 NaiveProxy 的部署。
  [ -s "$caddy_cfg" ] || [ -s "$caddy_bin" ] || return 0

  if [ ! -x "$caddy_bin" ]; then
    pqc_emit_line "$mode" "Caddy" "${C_YELLOW}未就绪${C_RESET}（未检测到可执行 Caddy 内核）" "$label_width"
    return 0
  fi

  build_info=$("$caddy_bin" build-info 2>/dev/null)
  caddy_ver_raw=$("$caddy_bin" version 2>/dev/null | awk '{print $1; exit}')
  caddy_ver=$(printf '%s' "$caddy_ver_raw" | sed -E 's/^v//; s/[^0-9.].*$//')
  if [[ ! "$caddy_ver" =~ ^[0-9]+(\.[0-9]+)*$ ]] && [ -n "$build_info" ]; then
    caddy_ver=$(printf '%s\n' "$build_info" | awk '($1=="mod" || $1=="dep") && $2=="github.com/caddyserver/caddy/v2"{print $3; exit}' | sed -E 's/^v//; s/[^0-9.].*$//')
  fi
  [[ "$caddy_ver" =~ ^[0-9]+(\.[0-9]+)*$ ]] || caddy_ver=""

  go_ver_raw=$(printf '%s\n' "$build_info" | awk '$1=="go"{print $2; exit}')
  go_ver=$(printf '%s' "$go_ver_raw" | sed -E 's/^go//; s/[^0-9.].*$//')
  [[ "$go_ver" =~ ^[0-9]+(\.[0-9]+)*$ ]] || go_ver=""

  if [ -n "$caddy_ver" ]; then
    if [ "$(vercmp "$caddy_ver" "2.10.0")" != "lt" ]; then caddy_ok=yes; else caddy_ok=no; fi
  fi
  if [ -n "$go_ver" ]; then
    if [ "$(vercmp "$go_ver" "1.24.0")" != "lt" ]; then go_ok=yes; else go_ok=no; fi
    if [ "$(vercmp "$go_ver" "1.26.0")" != "lt" ]; then
      pqc_default_desc="X25519MLKEM768 等混合后量子算法"
    fi
  fi

  ver_info="Caddy ${caddy_ver:+v$caddy_ver}"
  [ -n "$caddy_ver" ] || ver_info="Caddy 版本未知"
  [ -n "$go_ver" ] && ver_info="${ver_info} / Go ${go_ver}"

  if [ ! -s "$caddy_cfg" ]; then
    if [ "$caddy_ok" = yes ] && [ "$go_ok" = yes ]; then
      pqc_emit_line "$mode" "Caddy" "${C_DIM}内核已支持但未启用${C_RESET}（${ver_info}；尚未生成 Caddyfile）" "$label_width"
    else
      pqc_emit_line "$mode" "Caddy" "${C_DIM}未配置${C_RESET}（${ver_info}）" "$label_width"
    fi
    return 0
  fi

  # 解析实际生效配置（caddy adapt），排查是否被手动锁死 TLS 1.2 或写死不含 ML-KEM 的 curves。
  adapted_json=$("$caddy_bin" adapt --config "$caddy_cfg" --adapter caddyfile 2>/dev/null)
  if [ -z "$adapted_json" ]; then
    cfg_adapt_ok=no
  else
    if printf '%s' "$adapted_json" | grep -qE '"protocol_max"[[:space:]]*:[[:space:]]*"tls1\.[012]"'; then
      cfg_tls13_blocked=yes
    fi
    while IFS= read -r curve_list; do
      [ -n "$curve_list" ] || continue
      cfg_curves_custom=yes
      if ! printf '%s' "$curve_list" | grep -qi 'mlkem'; then
        cfg_curves_blocked=yes
      fi
    done < <(printf '%s' "$adapted_json" | grep -oE '"curves"[[:space:]]*:[[:space:]]*\[[^]]*\]')
  fi

  # 检查正在运行的 Caddy 进程环境是否被注入 GODEBUG=tlsmlkem=0。
  caddy_pid=$(agsbx_component_pids caddy | head -1)
  if [ -n "$caddy_pid" ]; then
    caddy_running=yes
    if [ -r "/proc/$caddy_pid/environ" ]; then
      proc_godebug=$(tr '\0' '\n' < "/proc/$caddy_pid/environ" 2>/dev/null | awk -F= '$1=="GODEBUG"{sub(/^[^=]*=/,""); print; exit}')
      if printf '%s' "$proc_godebug" | grep -qE '(^|,)tlsmlkem=0(,|$)'; then
        godebug_blocked=yes
      fi
      if printf '%s' "$proc_godebug" | grep -qE '(^|,)tlssecpmlkem=0(,|$)'; then
        godebug_secp_disabled=yes
      fi
    fi
  fi

  # 汇总已发现的明确阻塞项（任一项都会导致默认后量子握手无法生效）。
  if [ "$caddy_ok" = no ]; then
    reason="${reason:+${reason}；}Caddy 版本低于 v2.10（当前 v${caddy_ver}），请更新内核（naivebuild=dl 或 naivebuild=build）"
  fi
  if [ "$go_ok" = no ]; then
    reason="${reason:+${reason}；}编译用 Go 版本低于 1.24（当前 Go ${go_ver}），请更新内核（naivebuild=dl 或 naivebuild=build）"
  fi
  if [ "$cfg_adapt_ok" = no ]; then
    reason="${reason:+${reason}；}Caddyfile 配置解析失败，请检查 $caddy_cfg"
  fi
  if [ "$cfg_tls13_blocked" = yes ]; then
    reason="${reason:+${reason}；}Caddyfile 将最高 TLS 版本限制在 1.3 以下"
  fi
  if [ "$cfg_curves_blocked" = yes ]; then
    reason="${reason:+${reason}；}Caddyfile 手动限制了 curves 且未包含 ML-KEM"
  fi
  if [ "$godebug_blocked" = yes ]; then
    reason="${reason:+${reason}；}运行中 Caddy 进程带有 GODEBUG=tlsmlkem=0，请执行 agsbx restart caddy"
  fi

  # 若 Caddy 运行中且本机 OpenSSL 支持 ML-KEM 混合组，直接向本机 443 发起真实 TLS 1.3 握手实测。
  [ -n "$sni" ] || sni=$(cat "$HOME/agsbx/naive_domain" 2>/dev/null)
  if command -v openssl >/dev/null 2>&1; then
    openssl_ver=$(openssl version 2>/dev/null | awk '{print $2}')
    tls_groups_out=$(openssl list -tls-groups 2>/dev/null)
    for g in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024; do
      if printf '%s\n' "$tls_groups_out" | grep -qiE "(^|[^A-Za-z0-9_])${g}([^A-Za-z0-9_]|$)"; then
        probe_groups="${probe_groups:+${probe_groups}:}${g}"
      fi
    done
    if [ -n "$probe_groups" ]; then
      openssl_has_mlkem=yes
      probe_groups="${probe_groups}:X25519"
    fi
  fi

  if [ "$caddy_running" = yes ] && [ "$openssl_has_mlkem" = yes ] && command -v timeout >/dev/null 2>&1 && valid_domain "$sni"; then
    probe_state=connect_failed
    for endpoint in "127.0.0.1:443" "[::1]:443"; do
      probe_out=$(timeout -k 1 5 openssl s_client -connect "$endpoint" -servername "$sni" -tls1_3 -groups "$probe_groups" </dev/null 2>&1)
      if printf '%s\n' "$probe_out" | grep -qE 'New, TLSv1\.3|Protocol[[:space:]]*:[[:space:]]*TLSv1\.3'; then
        negotiated_group=$(printf '%s\n' "$probe_out" | awk -F: '
          /Negotiated TLS1\.3 group/ { val=$2; gsub(/^[[:space:]]+|[[:space:]]+$/, "", val); if (val != "") { print val; exit } }
        ')
        if [ -z "$negotiated_group" ]; then
          negotiated_group=$(printf '%s\n' "$probe_out" | awk -F: '
            /(Server|Peer) Temp Key/ { val=$2; sub(/,.*$/, "", val); gsub(/^[[:space:]]+|[[:space:]]+$/, "", val); if (val != "") { print val; exit } }
          ')
        fi
        if printf '%s' "$negotiated_group" | grep -qi 'mlkem'; then
          probe_state=pqc_ok
        else
          probe_state=classical_fallback
        fi
        break
      fi
    done
  fi

  # 按证据等级输出直观状态结论（严格区分真实握手实测、配置显式启用与版本/默认策略推测）。
  if [ "$probe_state" = pqc_ok ]; then
    if [ "$cfg_curves_custom" = yes ] && [ "$cfg_curves_blocked" = no ]; then
      extra="；Caddyfile 已显式配置 curves"
    elif [ "$godebug_secp_disabled" = yes ]; then
      extra="；注：进程设置了 tlssecpmlkem=0"
    fi
    pqc_emit_line "$mode" "Caddy" "${C_GREEN}实测已启用 ✓${C_RESET}（本机 TLS 1.3 握手实测：${negotiated_group}；${ver_info}${extra}）" "$label_width"
  elif [ "$probe_state" = classical_fallback ]; then
    pqc_emit_line "$mode" "Caddy" "${C_RED}实测未启用 ✗${C_RESET}（本机 TLS 1.3 握手回退为 ${negotiated_group:-古典曲线}；${reason:-${ver_info}}）" "$label_width"
  elif [ -n "$reason" ]; then
    pqc_emit_line "$mode" "Caddy" "${C_RED}未就绪 ✗${C_RESET}（${reason}）" "$label_width"
  elif [ "$caddy_running" != yes ]; then
    if [ "$caddy_ok" = yes ] && [ "$go_ok" = yes ]; then
      pqc_emit_line "$mode" "Caddy" "${C_YELLOW}进程未运行${C_RESET}（按版本推测支持 ${pqc_default_desc}，未实测；${ver_info}）" "$label_width"
    else
      pqc_emit_line "$mode" "Caddy" "${C_YELLOW}进程未运行且无法确认版本${C_RESET}（${ver_info}）" "$label_width"
    fi
  elif [ "$caddy_ok" = yes ] && [ "$go_ok" = yes ]; then
    if [ "$godebug_secp_disabled" = yes ]; then
      pqc_default_desc="X25519MLKEM768"
      extra="；注：进程设置了 tlssecpmlkem=0"
    fi
    if [ "$openssl_has_mlkem" != yes ]; then
      note="本机 OpenSSL${openssl_ver:+ $openssl_ver} 不支持 ML-KEM，未做握手实测"
    elif [ "$probe_state" = connect_failed ]; then
      note="本机 443 回环探测未连通，未完成握手实测"
    else
      note="未做本机握手实测"
    fi
    if [ "$cfg_curves_custom" = yes ]; then
      pqc_emit_line "$mode" "Caddy" "${C_GREEN}已配置（未实测）${C_RESET}（${ver_info}，Caddyfile 已显式含 ML-KEM${extra}；${note}）" "$label_width"
    else
      pqc_emit_line "$mode" "Caddy" "${C_GREEN}推测支持（未实测）${C_RESET}（${ver_info}，按默认策略推测开启 ${pqc_default_desc}${extra}；${note}）" "$label_width"
    fi
  else
    pqc_emit_line "$mode" "Caddy" "${C_YELLOW}无法确认${C_RESET}（${ver_info}，且未完成本机握手实测）" "$label_width"
  fi
  return 0
}

# 共用只读助手：读取运行中 Go 进程的 GODEBUG，排查是否被外部环境禁用了 ML-KEM。
pqc_check_proc_godebug(){
  local pid="$1" proc_godebug=""
  pqc_godebug_blocked=no
  pqc_godebug_secp_disabled=no
  if [ -n "$pid" ] && [ -r "/proc/$pid/environ" ]; then
    proc_godebug=$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | awk -F= '$1=="GODEBUG"{sub(/^[^=]*=/,""); print; exit}')
    if printf '%s' "$proc_godebug" | grep -qE '(^|,)tlsmlkem=0(,|$)'; then
      pqc_godebug_blocked=yes
    fi
    if printf '%s' "$proc_godebug" | grep -qE '(^|,)tlssecpmlkem=0(,|$)'; then
      pqc_godebug_secp_disabled=yes
    fi
  fi
}

# 共用只读助手：在系统 OpenSSL 支持 ML-KEM 时，对本机标准 TCP TLS 端口发起 TLS 1.3 握手实测。
pqc_probe_local_tls13(){
  local port="$1" sni="${2:-}" tls_groups_out="" probe_groups="" g="" endpoint="" probe_out=""
  local -a sni_args=()
  pqc_probe_state=skipped
  pqc_probe_group=""
  pqc_probe_openssl_ver=""
  pqc_openssl_has_mlkem=no

  if command -v openssl >/dev/null 2>&1; then
    pqc_probe_openssl_ver=$(openssl version 2>/dev/null | awk '{print $2}')
    tls_groups_out=$(openssl list -tls-groups 2>/dev/null)
    for g in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024; do
      if printf '%s\n' "$tls_groups_out" | grep -qiE "(^|[^A-Za-z0-9_])${g}([^A-Za-z0-9_]|$)"; then
        probe_groups="${probe_groups:+${probe_groups}:}${g}"
      fi
    done
    if [ -n "$probe_groups" ]; then
      pqc_openssl_has_mlkem=yes
      probe_groups="${probe_groups}:X25519"
    fi
  fi

  [ "$pqc_openssl_has_mlkem" = yes ] && command -v timeout >/dev/null 2>&1 && valid_port "$port" || return 0
  if valid_domain "$sni"; then
    sni_args=(-servername "$sni")
  fi
  pqc_probe_state=connect_failed
  for endpoint in "127.0.0.1:$port" "[::1]:$port"; do
    probe_out=$(timeout -k 1 5 openssl s_client -connect "$endpoint" "${sni_args[@]}" -tls1_3 -groups "$probe_groups" </dev/null 2>&1)
    if printf '%s\n' "$probe_out" | grep -qE 'New, TLSv1\.3|Protocol[[:space:]]*:[[:space:]]*TLSv1\.3'; then
      pqc_probe_group=$(printf '%s\n' "$probe_out" | awk -F: '
        /Negotiated TLS1\.3 group/ { val=$2; gsub(/^[[:space:]]+|[[:space:]]+$/, "", val); if (val != "") { print val; exit } }
      ')
      if [ -z "$pqc_probe_group" ]; then
        pqc_probe_group=$(printf '%s\n' "$probe_out" | awk -F: '
          /(Server|Peer) Temp Key/ { val=$2; sub(/,.*$/, "", val); gsub(/^[[:space:]]+|[[:space:]]+$/, "", val); if (val != "") { print val; exit } }
        ')
      fi
      if printf '%s' "$pqc_probe_group" | grep -qi 'mlkem'; then
        pqc_probe_state=pqc_ok
      else
        pqc_probe_state=classical_fallback
      fi
      break
    fi
  done
}

# 检测 Xray 后量子加密状态（覆盖 VLESS Encryption mlkem768x25519plus 与标准 TLS/QUIC 层）。
show_xray_pqc_status(){
  local label_width="${1:-18}" mode="${2:-section}"
  local xr_bin="$HOME/agsbx/xray" xr_cfg="$HOME/agsbx/xr.json"
  local xr_out="" xr_ver="" go_ver="" go_ok=unknown pqc_default_desc="X25519MLKEM768"
  local has_vless_enc=no has_legacy_vlpt=no has_std_tls=no cfg_tls_blocked=no curve_list=""
  local xr_pid="" xr_running=no probe_port="" probe_sni="" ver_info="" reason="" detail=""

  [ -s "$xr_cfg" ] || return 0
  if [ ! -x "$xr_bin" ]; then
    pqc_emit_line "$mode" "Xray" "${C_YELLOW}未就绪${C_RESET}（未检测到可执行 Xray 内核）" "$label_width"
    return 0
  fi

  xr_out=$("$xr_bin" version 2>/dev/null)
  xr_ver=$(printf '%s\n' "$xr_out" | awk '/^Xray/{print $2; exit}' | sed -E 's/^v//; s/[^0-9.].*$//')
  go_ver=$(printf '%s\n' "$xr_out" | grep -oE 'go[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1 | sed 's/^go//')
  [[ "$xr_ver" =~ ^[0-9]+(\.[0-9]+)*$ ]] || xr_ver=""
  [[ "$go_ver" =~ ^[0-9]+(\.[0-9]+)*$ ]] || go_ver=""

  if [ -n "$go_ver" ]; then
    if [ "$(vercmp "$go_ver" "1.24.0")" != "lt" ]; then go_ok=yes; else go_ok=no; fi
    if [ "$(vercmp "$go_ver" "1.26.0")" != "lt" ]; then
      pqc_default_desc="X25519MLKEM768 等混合后量子算法"
    fi
  fi
  ver_info="Xray ${xr_ver:+v$xr_ver}"
  [ -n "$xr_ver" ] || ver_info="Xray 版本未知"
  [ -n "$go_ver" ] && ver_info="${ver_info} / Go ${go_ver}"

  grep -q '"decryption"[[:space:]]*:[[:space:]]*"mlkem768x25519plus\.' "$xr_cfg" 2>/dev/null && has_vless_enc=yes
  if awk '
    /"tag"[[:space:]]*:[[:space:]]*"reality-vision"/ { in_vl=1 }
    in_vl && /"decryption"[[:space:]]*:[[:space:]]*"none"/ { found=1; exit }
    in_vl && /"streamSettings"/ { exit }
    END { exit !found }
  ' "$xr_cfg" 2>/dev/null; then
    has_legacy_vlpt=yes
  fi
  grep -q '"security"[[:space:]]*:[[:space:]]*"tls"' "$xr_cfg" 2>/dev/null && has_std_tls=yes
  if grep -qE '"maxVersion"[[:space:]]*:[[:space:]]*"1\.[012]"' "$xr_cfg" 2>/dev/null; then
    cfg_tls_blocked=yes
  fi
  while IFS= read -r curve_list; do
    [ -n "$curve_list" ] || continue
    if ! printf '%s' "$curve_list" | grep -qi 'mlkem'; then
      cfg_tls_blocked=yes
    fi
  done < <(grep -oE '"curvePreferences"[[:space:]]*:[[:space:]]*\[[^]]*\]' "$xr_cfg" 2>/dev/null)

  xr_pid=$(agsbx_component_pids xray | head -1)
  if [ -n "$xr_pid" ]; then xr_running=yes; fi
  pqc_check_proc_godebug "$xr_pid"

  pqc_probe_state=skipped; pqc_probe_group=""; pqc_probe_openssl_ver=""; pqc_openssl_has_mlkem=no
  if [ "$xr_running" = yes ] && [ "$has_std_tls" = yes ]; then
    if core_config_has_inbound_tag "$xr_cfg" "vlessenc-xhttp-cdn"; then
      probe_port=$(cat "$HOME/agsbx/port_xvcdn" 2>/dev/null)
      probe_sni=$(cat "$HOME/agsbx/cdnym" 2>/dev/null)
      [ -n "$probe_sni" ] || probe_sni=$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)
    elif core_config_has_inbound_tag "$xr_cfg" "sub-https-proxy"; then
      probe_port=$(cat "$HOME/agsbx/subport.log" 2>/dev/null)
      probe_sni=$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)
    fi
    if valid_port "$probe_port"; then
      pqc_probe_local_tls13 "$probe_port" "$probe_sni"
    fi
  fi

  if [ "$go_ok" = no ]; then
    reason="${reason:+${reason}；}编译用 Go 版本低于 1.24（当前 Go ${go_ver}），请执行 agsbx upx 升级"
  fi
  if [ "$cfg_tls_blocked" = yes ]; then
    reason="${reason:+${reason}；}xr.json 手动限制了 TLS 版本或不含 ML-KEM 的 curvePreferences"
  fi
  if [ "$pqc_godebug_blocked" = yes ]; then
    reason="${reason:+${reason}；}运行中 Xray 进程带有 GODEBUG=tlsmlkem=0，请执行 agsbx restart xray"
  fi

  if [ "$pqc_probe_state" = classical_fallback ]; then
    pqc_emit_line "$mode" "Xray" "${C_RED}TLS 实测未启用 ✗${C_RESET}（本机 TLS 1.3 握手回退为 ${pqc_probe_group:-古典曲线}；${reason:-${ver_info}}）" "$label_width"
  elif [ -n "$reason" ]; then
    pqc_emit_line "$mode" "Xray" "${C_RED}存在异常 ✗${C_RESET}（${reason}）" "$label_width"
  elif [ "$xr_running" != yes ]; then
    local stopped_enc_note=""
    [ "$has_vless_enc" = yes ] && stopped_enc_note="；已配置 VLESS ENC mlkem768x25519plus"
    pqc_emit_line "$mode" "Xray" "${C_YELLOW}进程未运行${C_RESET}（${ver_info}${stopped_enc_note}）" "$label_width"
  else
    [ "$has_vless_enc" = yes ] && detail="已配置 VLESS ENC mlkem768x25519plus"
    if [ "$pqc_probe_state" = pqc_ok ]; then
      detail="${detail:+${detail}；}本机 TLS 1.3 握手实测：${pqc_probe_group}"
    elif [ "$go_ok" = yes ]; then
      if [ "$pqc_godebug_secp_disabled" = yes ]; then
        pqc_default_desc="X25519MLKEM768"
      fi
      detail="${detail:+${detail}；}TLS 层按版本推测支持 ${pqc_default_desc}（未实测"
      if [ "$pqc_openssl_has_mlkem" != yes ] && valid_port "$probe_port"; then
        detail="${detail}：本机 OpenSSL${pqc_probe_openssl_ver:+ $pqc_probe_openssl_ver} 不支持 ML-KEM"
      elif [ "$pqc_probe_state" = connect_failed ]; then
        detail="${detail}：本机回环探测未连通"
      fi
      detail="${detail}）"
    fi
    [ "$pqc_godebug_secp_disabled" = yes ] && detail="${detail:+${detail}；}注：进程设置了 tlssecpmlkem=0"
    if [ "$has_legacy_vlpt" = yes ]; then
      pqc_emit_line "$mode" "Xray" "${C_YELLOW}部分未升级 !${C_RESET}（${detail:+${detail}；}旧 vlpt 仍为 decryption=none，可执行 agsbx rep 升级；${ver_info}）" "$label_width"
    elif [ "$pqc_probe_state" = pqc_ok ]; then
      pqc_emit_line "$mode" "Xray" "${C_GREEN}实测已启用 ✓${C_RESET}（${detail}；${ver_info}）" "$label_width"
    elif [ "$has_vless_enc" = yes ]; then
      pqc_emit_line "$mode" "Xray" "${C_GREEN}已配置 ✓${C_RESET}（${detail}；${ver_info}）" "$label_width"
    elif [ "$go_ok" = yes ]; then
      pqc_emit_line "$mode" "Xray" "${C_GREEN}推测支持（未实测）${C_RESET}（${detail}；${ver_info}）" "$label_width"
    else
      pqc_emit_line "$mode" "Xray" "${C_YELLOW}无法确认${C_RESET}（${ver_info}）" "$label_width"
    fi
  fi
  return 0
}

# 检测 Sing-box 后量子加密状态（覆盖标准 TLS/QUIC、SS-2022 密钥强度，并如实标注 Any-Reality 边界）。
show_singbox_pqc_status(){
  local label_width="${1:-18}" mode="${2:-section}"
  local sb_bin="$HOME/agsbx/sing-box" sb_cfg="$HOME/agsbx/sb.json"
  local sb_out="" sb_ver="" go_ver="" go_ok=unknown pqc_default_desc="X25519MLKEM768"
  local has_std_tls=no has_arpt=no has_ss256=no has_ss128=no cfg_tls_blocked=no curve_list=""
  local sb_pid="" sb_running=no probe_port="" probe_sni="" ver_info="" reason="" detail="" extra=""

  [ -s "$sb_cfg" ] || return 0
  if [ ! -x "$sb_bin" ]; then
    pqc_emit_line "$mode" "Sing-box" "${C_YELLOW}未就绪${C_RESET}（未检测到可执行 Sing-box 内核）" "$label_width"
    return 0
  fi

  sb_out=$("$sb_bin" version 2>/dev/null)
  sb_ver=$(printf '%s\n' "$sb_out" | awk '/^sing-box version/{print $3; exit}' | sed -E 's/^v//; s/[^0-9.].*$//')
  go_ver=$(printf '%s\n' "$sb_out" | grep -oE 'go[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1 | sed 's/^go//')
  [[ "$sb_ver" =~ ^[0-9]+(\.[0-9]+)*$ ]] || sb_ver=""
  [[ "$go_ver" =~ ^[0-9]+(\.[0-9]+)*$ ]] || go_ver=""

  if [ -n "$go_ver" ]; then
    if [ "$(vercmp "$go_ver" "1.24.0")" != "lt" ]; then go_ok=yes; else go_ok=no; fi
    if [ "$(vercmp "$go_ver" "1.26.0")" != "lt" ]; then
      pqc_default_desc="X25519MLKEM768 等混合后量子算法"
    fi
  fi
  ver_info="Sing-box ${sb_ver:+v$sb_ver}"
  [ -n "$sb_ver" ] || ver_info="Sing-box 版本未知"
  [ -n "$go_ver" ] && ver_info="${ver_info} / Go ${go_ver}"

  if core_config_has_inbound_tag "$sb_cfg" "hy2-sb" \
    || core_config_has_inbound_tag "$sb_cfg" "tuic5-sb" \
    || core_config_has_inbound_tag "$sb_cfg" "anytls-sb" \
    || core_config_has_inbound_tag "$sb_cfg" "sub-https-proxy"; then
    has_std_tls=yes
  fi
  core_config_has_inbound_tag "$sb_cfg" "anyreality-sb" && has_arpt=yes
  grep -q '"method"[[:space:]]*:[[:space:]]*"2022-blake3-aes-256-gcm"' "$sb_cfg" 2>/dev/null && has_ss256=yes
  grep -q '"method"[[:space:]]*:[[:space:]]*"2022-blake3-aes-128-gcm"' "$sb_cfg" 2>/dev/null && has_ss128=yes

  if grep -qE '"max_version"[[:space:]]*:[[:space:]]*"1\.[012]"' "$sb_cfg" 2>/dev/null; then
    cfg_tls_blocked=yes
  fi
  while IFS= read -r curve_list; do
    [ -n "$curve_list" ] || continue
    if ! printf '%s' "$curve_list" | grep -qi 'mlkem'; then
      cfg_tls_blocked=yes
    fi
  done < <(grep -oE '"curve_preferences"[[:space:]]*:[[:space:]]*\[[^]]*\]' "$sb_cfg" 2>/dev/null)

  sb_pid=$(agsbx_component_pids sing-box | head -1)
  if [ -n "$sb_pid" ]; then sb_running=yes; fi
  pqc_check_proc_godebug "$sb_pid"

  pqc_probe_state=skipped; pqc_probe_group=""; pqc_probe_openssl_ver=""; pqc_openssl_has_mlkem=no
  if [ "$sb_running" = yes ] && [ "$has_std_tls" = yes ]; then
    probe_sni=$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)
    if core_config_has_inbound_tag "$sb_cfg" "anytls-sb"; then
      probe_port=$(cat "$HOME/agsbx/port_an" 2>/dev/null)
    elif core_config_has_inbound_tag "$sb_cfg" "sub-https-proxy"; then
      probe_port=$(cat "$HOME/agsbx/subport.log" 2>/dev/null)
    fi
    if valid_port "$probe_port"; then
      pqc_probe_local_tls13 "$probe_port" "$probe_sni"
    fi
  fi

  if [ "$go_ok" = no ] && [ "$has_std_tls" = yes ]; then
    reason="${reason:+${reason}；}编译用 Go 版本低于 1.24（当前 Go ${go_ver}），请执行 agsbx ups 升级"
  fi
  if [ "$cfg_tls_blocked" = yes ]; then
    reason="${reason:+${reason}；}sb.json 手动限制了 TLS 版本或不含 ML-KEM 的 curve_preferences"
  fi
  if [ "$pqc_godebug_blocked" = yes ] && [ "$has_std_tls" = yes ]; then
    reason="${reason:+${reason}；}运行中 Sing-box 进程带有 GODEBUG=tlsmlkem=0，请执行 agsbx restart sb"
  fi

  [ "$has_ss256" = yes ] && extra="${extra:+${extra}；}已配置 SS-2022 256 位密钥"
  [ "$has_ss128" = yes ] && extra="${extra:+${extra}；}SS-2022 沿用旧 128 位密钥"
  [ "$has_arpt" = yes ] && extra="${extra:+${extra}；}注：Any-Reality 受限于上游 REALITY"
  [ "$pqc_godebug_secp_disabled" = yes ] && extra="${extra:+${extra}；}注：进程设置了 tlssecpmlkem=0"

  if [ "$pqc_probe_state" = classical_fallback ]; then
    pqc_emit_line "$mode" "Sing-box" "${C_RED}实测未启用 ✗${C_RESET}（本机 TLS 1.3 握手回退为 ${pqc_probe_group:-古典曲线}；${reason:-${ver_info}}）" "$label_width"
  elif [ -n "$reason" ]; then
    pqc_emit_line "$mode" "Sing-box" "${C_RED}存在异常 ✗${C_RESET}（${reason}）" "$label_width"
  elif [ "$sb_running" != yes ]; then
    pqc_emit_line "$mode" "Sing-box" "${C_YELLOW}进程未运行${C_RESET}（${ver_info}${extra:+；${extra}}）" "$label_width"
  elif [ "$pqc_probe_state" = pqc_ok ]; then
    pqc_emit_line "$mode" "Sing-box" "${C_GREEN}实测已启用 ✓${C_RESET}（本机 TLS 1.3 握手实测：${pqc_probe_group}；${ver_info}${extra:+；${extra}}）" "$label_width"
  elif [ "$has_std_tls" = yes ] && [ "$go_ok" = yes ]; then
    if [ "$pqc_godebug_secp_disabled" = yes ]; then
      pqc_default_desc="X25519MLKEM768"
    fi
    detail="按版本推测 TLS/QUIC 默认支持 ${pqc_default_desc}"
    if [ "$pqc_openssl_has_mlkem" != yes ] && valid_port "$probe_port"; then
      detail="${detail}；本机 OpenSSL${pqc_probe_openssl_ver:+ $pqc_probe_openssl_ver} 不支持 ML-KEM 实测"
    elif [ "$pqc_probe_state" = connect_failed ]; then
      detail="${detail}；本机回环探测未连通"
    else
      detail="${detail}；未做握手实测（QUIC/UDP 入站无法用 TCP s_client 实测）"
    fi
    pqc_emit_line "$mode" "Sing-box" "${C_GREEN}推测支持（未实测）${C_RESET}（${detail}；${ver_info}${extra:+；${extra}}）" "$label_width"
  elif [ "$has_ss256" = yes ] && [ "$has_arpt" != yes ]; then
    pqc_emit_line "$mode" "Sing-box" "${C_GREEN}已配置 ✓${C_RESET}（${extra}；无 TLS 握手实测项；${ver_info}）" "$label_width"
  elif [ "$has_arpt" = yes ]; then
    pqc_emit_line "$mode" "Sing-box" "${C_YELLOW}受限于上游${C_RESET}（${extra}；${ver_info}）" "$label_width"
  elif [ "$has_ss128" = yes ]; then
    pqc_emit_line "$mode" "Sing-box" "${C_YELLOW}建议升级密钥${C_RESET}（${extra}；${ver_info}）" "$label_width"
  else
    pqc_emit_line "$mode" "Sing-box" "${C_DIM}当前无公网 TLS/PQC 入站${C_RESET}（${ver_info}）" "$label_width"
  fi
  return 0
}

# 检测 Cloudflared (Argo) 后量子加密状态（只读检查进程 GODEBUG、版本与内层 ENC 叠加情况）。
show_cloudflared_pqc_status(){
  local label_width="${1:-18}" mode="${2:-section}"
  local cf_bin="$HOME/agsbx/cloudflared" cf_pid="" cf_ver="" cf_go="" argo_port="" inner_note=""
  if [ ! -s "$HOME/agsbx/argoport.log" ] && ! agsbx_component_running cloudflared; then
    return 0
  fi
  if [ ! -x "$cf_bin" ]; then
    pqc_emit_line "$mode" "Argo" "${C_YELLOW}未就绪${C_RESET}（未检测到可执行 cloudflared 内核）" "$label_width"
    return 0
  fi
  cf_ver=$("$cf_bin" --version 2>/dev/null | awk '{print $3; exit}')
  cf_go=$(grep -oE 'GOVersion:[[:space:]]*go[0-9]+\.[0-9]+(\.[0-9]+)?' "$HOME/agsbx/argo.log" 2>/dev/null | tail -1 | awk '{print $NF}')
  cf_pid=$(agsbx_component_pids cloudflared | head -1)
  pqc_check_proc_godebug "$cf_pid"

  argo_port=$(cat "$HOME/agsbx/argoport.log" 2>/dev/null)
  if [ -n "$argo_port" ] && [ -s "$HOME/agsbx/xr.json" ]; then
    if [ -s "$HOME/agsbx/port_xvargo" ] && [ "$(cat "$HOME/agsbx/port_xvargo" 2>/dev/null)" = "$argo_port" ]; then
      inner_note="＋内层 VLESS ENC mlkem768x25519plus"
    elif [ -s "$HOME/agsbx/port_vw" ] && [ "$(cat "$HOME/agsbx/port_vw" 2>/dev/null)" = "$argo_port" ]; then
      inner_note="＋内层 VLESS ENC mlkem768x25519plus"
    fi
  fi

  if [ "$pqc_godebug_blocked" = yes ]; then
    pqc_emit_line "$mode" "Argo" "${C_RED}存在异常 ✗${C_RESET}（运行中 cloudflared 带有 GODEBUG=tlsmlkem=0，请重启 Argo 服务）" "$label_width"
  elif [ -n "$cf_pid" ]; then
    if [ -n "$inner_note" ]; then
      pqc_emit_line "$mode" "Argo" "${C_GREEN}内层已配置 / 外层推测支持${C_RESET}（CF 边缘按默认策略推测 X25519MLKEM768，未实测${inner_note}；cloudflared${cf_ver:+ $cf_ver}${cf_go:+ / $cf_go}，未见 GODEBUG 禁用项）" "$label_width"
    else
      pqc_emit_line "$mode" "Argo" "${C_GREEN}推测支持（未实测）${C_RESET}（CF 边缘按默认策略推测支持 X25519MLKEM768，未做边缘握手实测；cloudflared${cf_ver:+ $cf_ver}${cf_go:+ / $cf_go}，未见 GODEBUG 禁用项）" "$label_width"
    fi
  else
    pqc_emit_line "$mode" "Argo" "${C_YELLOW}进程未运行${C_RESET}（cloudflared${cf_ver:+ $cf_ver}${inner_note}）" "$label_width"
  fi
  return 0
}

# 汇总输出当前已配置内核的后量子加密状态（只读，不中断主流程）。
show_all_pqc_status(){
  local label_width="${1:-18}"
  show_xray_pqc_status "$label_width"
  show_singbox_pqc_status "$label_width"
  [ ! -s "$HOME/agsbx/Caddyfile" ] || show_caddy_pqc_status "$label_width"
  show_cloudflared_pqc_status "$label_width"
  return 0
}
setup_selfsigned_certificate(){
  [ "$sub" != yes ] || { echo "错误：订阅分享不能使用自签证书，必须复用或申请公信 CA 证书。"; return 1; }
  local directory="$HOME/agsbx/openssl" cert="$HOME/agsbx/openssl/cert.pem" key="$HOME/agsbx/openssl/private.key" identifier tmp
  identifier=$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)
  if [ -e "$cert" ] || [ -e "$key" ]; then
    [ -n "$identifier" ] && validate_certificate_bundle "$cert" "$key" selfsigned "$identifier" \
      || { echo "错误：已有自签证书无效，已保留原证书，请明确更换证书后重试。"; return 1; }
  else
    # 纯 REALITY 或失败安装可能从未创建证书；允许首次创建，但不能掩盖旧证书丢失。
    if [ "$rep_mode" = yes ]; then
      local saved_cert_state
      for saved_cert_state in cert_mode cert_source cert_identifier cert_file_path key_file_path acmecer/cert.pem acmecer/private.key; do
        if [ -e "$HOME/agsbx/$saved_cert_state" ] || [ -L "$HOME/agsbx/$saved_cert_state" ]; then
          echo "错误：rep 检测到旧证书记录但证书文件缺失，拒绝用新自签证书替换；请恢复原证书或完整重装。"
          return 1
        fi
      done
    fi
    mkdir -p "$directory" || return 1
    tmp=$(mktemp -d "$directory/.new.XXXXXX") || return 1
    identifier="$(openssl rand -hex 8).invalid"
    if ! openssl ecparam -genkey -name secp384r1 -out "$tmp/key" \
      || ! openssl req -new -x509 -days 36500 -key "$tmp/key" -out "$tmp/cert" -subj "/CN=$identifier" -addext "subjectAltName=DNS:$identifier" \
      || ! validate_certificate_bundle "$tmp/cert" "$tmp/key" selfsigned "$identifier"; then
      rm -rf -- "$tmp"; return 1
    fi
    mv "$tmp/key" "$key" && mv "$tmp/cert" "$cert" || { rm -rf -- "$tmp"; return 1; }
    rmdir "$tmp"
  fi
  printf '%s\n' "$identifier" > "$HOME/agsbx/sni.txt" || return 1
  printf '%s\n' selfsigned > "$HOME/agsbx/cert_mode" || return 1
  record_cert_source selfsigned "$identifier"
  record_tls_cert_paths "$cert" "$key"
  write_cert_fingerprint
}
ensure_official_acme(){
local mode="$1" directory="$HOME/agsbx" metadata acme_ref old_ref old_version new_version
local need_hook=no old_ok=no stage='' failure='' file rollback_ok=yes
local -a files=(acme.sh acme_upstream_ref) changed=()
# 每次申请或续期都查询官方 latest 正式发布；主脚本与已安装的 DNS hook 同步更新。
if [ "$mode" = dns ] || [ -e "$directory/dnsapi/dns_cf.sh" ] || [ -L "$directory/dnsapi/dns_cf.sh" ] \
  || [ -e "$directory/dnsapi/.dns_cf_ref" ] || [ -L "$directory/dnsapi/.dns_cf_ref" ]; then
  need_hook=yes
  files+=(dnsapi/dns_cf.sh dnsapi/.dns_cf_ref)
fi
if [ -L "$directory/dnsapi" ] || { [ -e "$directory/dnsapi" ] && [ ! -d "$directory/dnsapi" ]; }; then
  echo "错误：ACME DNS hook 目录异常，未更新客户端。"; return 1
fi
for file in "${files[@]}"; do
  if [ -L "$directory/$file" ] || { [ -e "$directory/$file" ] && [ ! -f "$directory/$file" ]; }; then
    echo "错误：ACME 文件类型异常：$file，未更新客户端。"; return 1
  fi
done
# API 或下载暂时失败时，仅复用通过静态检查且主脚本/hook 版本标记一致的完整旧版。
old_ref=$(cat "$directory/acme_upstream_ref" 2>/dev/null)
old_version=$(sed -n -e 's/^VER="\([0-9][0-9.]*\)"$/\1/p' -e 's/^VER=\([0-9][0-9.]*\)$/\1/p' "$directory/acme.sh" 2>/dev/null)
if [ -s "$directory/acme.sh" ] && head -n 1 "$directory/acme.sh" | grep -q '^#!/' \
  && bash -n "$directory/acme.sh" 2>/dev/null \
  && [[ "$old_version" =~ ^[0-9]+(\.[0-9]+){1,3}$ ]] \
  && { [[ "$old_ref" =~ ^[0-9a-f]{40}$ ]] || [ "${old_ref#v}" = "$old_version" ]; }; then
  old_ok=yes
fi
if [ "$need_hook" = yes ] && { [ ! -s "$directory/dnsapi/dns_cf.sh" ] \
  || [ "$(cat "$directory/dnsapi/.dns_cf_ref" 2>/dev/null)" != "$old_ref" ] \
  || ! head -n 1 "$directory/dnsapi/dns_cf.sh" | grep -q '^#!/' \
  || ! grep -Eq '^dns_cf_add\(\)[[:space:]]*\{' "$directory/dnsapi/dns_cf.sh" \
  || ! grep -Eq '^dns_cf_rm\(\)[[:space:]]*\{' "$directory/dnsapi/dns_cf.sh" \
  || ! bash -n "$directory/dnsapi/dns_cf.sh" 2>/dev/null; }; then
  old_ok=no
fi
if [ "$mode" = ip ] && ! grep -q -- '--certificate-profile' "$directory/acme.sh" 2>/dev/null; then old_ok=no; fi
while :; do
  if ! metadata=$(release_json acmesh-official/acme.sh latest) \
    || ! acme_ref=$(release_tag "$metadata") \
    || ! [[ "$acme_ref" =~ ^v?[0-9]+(\.[0-9]+){1,3}$ ]] \
    || ! printf '%s\n' "$metadata" | grep -Eq '^[[:space:]]*"draft":[[:space:]]*false[[:space:]]*,?[[:space:]]*$' \
    || ! printf '%s\n' "$metadata" | grep -Eq '^[[:space:]]*"prerelease":[[:space:]]*false[[:space:]]*,?[[:space:]]*$'; then
    failure="无法确认 acme.sh 官方最新正式版"; break
  fi
  [ "$old_ok" != yes ] || [ "$old_ref" != "$acme_ref" ] || return 0
  echo "准备更新 acme.sh 至官方最新正式版 $acme_ref。"
  stage=$(mktemp -d "$directory/.acme-update.XXXXXX") || { failure="无法创建 ACME 更新暂存目录"; break; }
  mkdir -p "$stage/new/dnsapi" "$stage/old/dnsapi" || { failure="无法准备 ACME 更新目录"; break; }
  if ! fetch_file "https://raw.githubusercontent.com/acmesh-official/acme.sh/$acme_ref/acme.sh" "$stage/new/acme.sh"; then
    failure="无法下载官方 acme.sh $acme_ref"; break
  fi
  new_version=$(sed -n -e 's/^VER="\([0-9][0-9.]*\)"$/\1/p' -e 's/^VER=\([0-9][0-9.]*\)$/\1/p' "$stage/new/acme.sh")
  if ! head -n 1 "$stage/new/acme.sh" | grep -q '^#!/' \
    || [ "$new_version" != "${acme_ref#v}" ] || ! bash -n "$stage/new/acme.sh" \
    || { [ "$mode" = ip ] && ! grep -q -- '--certificate-profile' "$stage/new/acme.sh"; }; then
    failure="下载的 acme.sh 版本、格式或语法检查失败"; break
  fi
  if [ "$need_hook" = yes ]; then
    if ! fetch_file "https://raw.githubusercontent.com/acmesh-official/acme.sh/$acme_ref/dnsapi/dns_cf.sh" "$stage/new/dnsapi/dns_cf.sh" \
      || ! head -n 1 "$stage/new/dnsapi/dns_cf.sh" | grep -q '^#!/' \
      || ! grep -Eq '^dns_cf_add\(\)[[:space:]]*\{' "$stage/new/dnsapi/dns_cf.sh" \
      || ! grep -Eq '^dns_cf_rm\(\)[[:space:]]*\{' "$stage/new/dnsapi/dns_cf.sh" \
      || ! bash -n "$stage/new/dnsapi/dns_cf.sh"; then
      failure="同一正式版的 Cloudflare DNS hook 下载或检查失败"; break
    fi
    printf '%s\n' "$acme_ref" > "$stage/new/dnsapi/.dns_cf_ref" \
      && chmod 700 "$stage/new/dnsapi/dns_cf.sh" && chmod 600 "$stage/new/dnsapi/.dns_cf_ref" \
      && mkdir -p "$directory/dnsapi" || { failure="无法准备 DNS hook 和版本标记"; break; }
  fi
  printf '%s\n' "$acme_ref" > "$stage/new/acme_upstream_ref" \
    && chmod 700 "$stage/new/acme.sh" && chmod 600 "$stage/new/acme_upstream_ref" \
    || { failure="无法准备 acme.sh 和版本标记"; break; }
  # 先备份所有目标，再替换；任一文件或标记替换失败都恢复本次改动。
  for file in "${files[@]}"; do
    if [ -e "$directory/$file" ] && ! cp -p "$directory/$file" "$stage/old/$file"; then
      failure="无法备份原 ACME 文件：$file"; break
    fi
  done
  [ -z "$failure" ] || break
  for file in "${files[@]}"; do
    changed+=("$file")
    mv -f "$stage/new/$file" "$directory/$file" || { failure="无法替换 ACME 文件：$file"; break; }
  done
  [ -z "$failure" ] || break
  rm -rf -- "$stage"
  return 0
done
for file in "${changed[@]}"; do
  if [ -e "$stage/old/$file" ]; then
    mv -f "$stage/old/$file" "$directory/$file" || rollback_ok=no
  else
    rm -f -- "$directory/$file" || rollback_ok=no
  fi
done
if [ "$rollback_ok" != yes ]; then
  echo "错误：$failure，且恢复旧文件失败；备份保留在 $stage，已停止 ACME 操作。"
  return 1
fi
[ -z "$stage" ] || rm -rf -- "$stage"
if [ "$old_ok" = yes ]; then
  echo "警告：$failure；本次继续使用已有完整版本 $old_ref，下次申请或续期再检查更新。"
  return 0
fi
echo "错误：$failure，且没有完整可用的旧版 acme.sh，已停止 ACME 操作。"
return 1
}
setup_external_certificate(){
local acme_cert_file="$HOME/agsbx/acmecer/cert.pem"
local acme_key_file="$HOME/agsbx/acmecer/private.key"
local cert_identifier
mkdir -p "$HOME/agsbx/acmecer"
if [ ! -s "$certcrt" ] || [ ! -s "$certkey" ]; then
  echo "错误：certcrt 与 certkey 必须同时指向有效的证书和私钥文件。"
  return 1
fi
openssl x509 -noout -in "$certcrt" >/dev/null 2>&1 || {
  echo "错误：certcrt 不是 OpenSSL 可识别的 PEM 证书。"
  return 1
}
openssl pkey -noout -in "$certkey" >/dev/null 2>&1 || {
  echo "错误：certkey 不是 OpenSSL 可识别的私钥。"
  return 1
}
cert_identifier=$(printf '%s' "$certym" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
if [ -z "$cert_identifier" ]; then
  cert_identifier=$(openssl x509 -noout -ext subjectAltName -in "$certcrt" 2>/dev/null | tr ',' '\n' | sed -n 's/.*DNS:[[:space:]]*//p' | head -n 1 | tr -d '[:space:]')
fi
if [ -z "$cert_identifier" ]; then
  cert_identifier=$(openssl x509 -noout -ext subjectAltName -in "$certcrt" 2>/dev/null | tr ',' '\n' | sed -n 's/.*IP Address:[[:space:]]*//p' | head -n 1 | tr -d '[:space:]')
fi
if [ -z "$cert_identifier" ]; then
  cert_identifier=$(openssl x509 -noout -subject -in "$certcrt" 2>/dev/null | sed -n 's/.*CN[[:space:]]*=[[:space:]]*\([^,]*\).*/\1/p' | tr -d '[:space:]')
fi
if [ -z "$cert_identifier" ]; then
  echo "错误：无法从外部证书提取 SAN/CN；请同时设置 certym 指定客户端 SNI。"
  return 1
fi
if ! valid_ip "$cert_identifier" && ! valid_domain "$cert_identifier"; then
  echo "错误：外部证书需要一个具体的域名或 IP 作为 SNI；泛域名证书请通过 certym 指定实际子域名。"
  return 1
fi
if ! validate_certificate_bundle "$certcrt" "$certkey" external "$cert_identifier"; then
  echo "错误：外部证书已过期、与私钥不匹配，或不包含 certym=$cert_identifier。"
  return 1
fi
if ! verify_trusted_certificate_chain "$certcrt" "$cert_identifier"; then
  echo "错误：外部证书未通过系统信任库或身份校验；请使用完整的受信任服务器证书链。"
  return 1
fi
cp "$certcrt" "$acme_cert_file" && cp "$certkey" "$acme_key_file" || return 1
chmod 600 "$acme_key_file" 2>/dev/null
echo "$cert_identifier" > "$HOME/agsbx/sni.txt"
echo "ca" > "$HOME/agsbx/cert_mode"
record_cert_source "external" "$cert_identifier"
record_tls_cert_paths "$acme_cert_file" "$acme_key_file"
tls_cert_source="外部导入的受信任证书"
}
reuse_existing_trusted_certificate(){
local wanted_type="$1"
shift
local acme_cert_file="$HOME/agsbx/acmecer/cert.pem"
local acme_key_file="$HOME/agsbx/acmecer/private.key"
local source identifier validation_source
[ "$(cat "$HOME/agsbx/cert_mode" 2>/dev/null)" = ca ] || return 1
[ -s "$acme_cert_file" ] && [ -s "$acme_key_file" ] || return 1
source=$(cat "$HOME/agsbx/cert_source" 2>/dev/null)
[ -n "$source" ] || source=acme-http
identifier=$(cat "$HOME/agsbx/cert_identifier" 2>/dev/null)
[ -n "$identifier" ] || identifier=$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)
case "$source" in
  acme-ip|acme-http|acme-alpn|acme-dns) ;;
  external) verify_trusted_certificate_chain "$acme_cert_file" "$identifier" || return 1 ;;
  *) return 1 ;;
esac
[ "$sub" != yes ] || validate_public_certificate "$acme_cert_file" "$acme_key_file" "$identifier" || return 1
validation_source="$source"
[ "$sub" != yes ] || validation_source=subscription
if [ "$#" -eq 0 ]; then
  case "$wanted_type" in
    ip) valid_ip "$identifier" || return 1 ;;
    domain) valid_domain "$identifier" || return 1 ;;
  esac
  validate_certificate_bundle "$acme_cert_file" "$acme_key_file" "$validation_source" || return 1
else
  validate_certificate_bundle "$acme_cert_file" "$acme_key_file" "$validation_source" "$@" || return 1
fi
tls_cert_file="$acme_cert_file"
tls_key_file="$acme_key_file"
echo "ca" > "$HOME/agsbx/cert_mode"
record_cert_source "$source" "$identifier"
record_tls_cert_paths "$acme_cert_file" "$acme_key_file"
atomic_text_file "$HOME/agsbx/sni.txt" "$identifier" || return 1
case "$source" in acme-*) register_acme_cron ;; esac
tls_cert_source="本地已有且有效的受信任证书"
echo "检测到本地已有有效证书，直接复用，避免重复申请触发 CA 限制。"
}
choose_acme_ca(){
local requested choice
requested=$(printf '%s' "${acmeca:-}" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
if [ "${acme_force_menu:-no}" = yes ]; then
  requested=""
fi
case "$requested" in
  ''|auto|interactive)
    if [ ! -t 0 ]; then
      if [ "$requested" = interactive ]; then
        echo "错误：acmeca=interactive 需要交互终端，当前为非交互环境。"
        return 1
      fi
      acme_ca_selected=auto
      return 0
    fi
    subsection "请选择 acme.sh 证书签发 CA 机构"
    echo "  [1] Let's Encrypt（免费免 EAB；支持 IP / HTTP-01 / TLS-ALPN-01 / DNS-01）"
    echo "  [2] ZeroSSL（免费，需邮箱自动获取或手填 EAB；支持 HTTP-01 / DNS-01）"
    echo "  [3] SSL.com（需官网账户 EAB 与邮箱；支持 HTTP-01 / DNS-01）"
    echo "  [0] 终止本次安装"
    printf "  请输入数字 [0-3]：" >&2
    if ! read -r choice; then return 2; fi
    requested=$(printf '%s' "$choice" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
    ;;
esac
case "$requested" in
  1|letsencrypt|le) acme_ca_selected=letsencrypt ;;
  2|zerossl) acme_ca_selected=zerossl ;;
  3|sslcom|ssl.com) acme_ca_selected=sslcom ;;
  0|abort|quit) return 2 ;;
  *)
    echo "错误：不支持的 CA 选项：${requested:-空}；请选择 1(Let's Encrypt) / 2(ZeroSSL) / 3(SSL.com) 或 0 终止。"
    return 1
    ;;
esac
}
choose_acme_mode(){
local selected_ca="$1" ca_label requested choice
case "$selected_ca" in
  auto) ca_label="默认优先级" ;;
  letsencrypt) ca_label="Let's Encrypt" ;;
  zerossl) ca_label="ZeroSSL" ;;
  sslcom) ca_label="SSL.com" ;;
  *) echo "错误：未知 ACME CA：$selected_ca"; return 1 ;;
esac
requested=$(printf '%s' "$acmemode" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
if [ "${acme_force_menu:-no}" != yes ]; then
  if [ -z "$requested" ]; then
    case "$(printf '%s' "$certdns" | tr -d '[:space:]' | tr 'A-Z' 'a-z')" in
      cf|cloudflare) requested=dns ;;
    esac
  fi
  [ -z "$requested" ] && [ -n "$certip" ] && requested=ip
  [ -z "$requested" ] && [ -n "$certym" ] && requested=http
else
  requested=""
fi
if [ -z "$requested" ]; then
  if [ ! -t 0 ] || [ "$selected_ca" = auto ]; then
    echo "错误：非交互运行启用了 ACME，但未设置 acmemode/certip/certym/certdns。"
    return 1
  fi
  subsection "当前 CA：${ca_label} — 请选择 acme.sh 证书申请方式"
  if [ "$selected_ca" = letsencrypt ]; then
    echo "  [1] IP 短期证书：HTTP-01，需公网 80/TCP 可达"
    echo "  [2] 域名证书：HTTP-01，域名需指向本机且 80/TCP 可达"
    echo "  [3] 域名证书：TLS-ALPN-01，域名需指向本机且 443/TCP 可达"
    echo "  [4] Cloudflare DNS-01：无需开放 80/443，可申请泛域名"
    echo "  [b] 返回重新选择 CA 机构"
    echo "  [0] 终止本次安装"
    printf "  请输入选项 [0-4/b]：" >&2
    if ! read -r choice; then return 2; fi
    requested=$(printf '%s' "$choice" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
    case "$requested" in
      1|ip|ip-http) acme_mode_selected=ip ;;
      2|http|standalone|domain) acme_mode_selected=http ;;
      3|alpn|tls-alpn) acme_mode_selected=alpn ;;
      4|dns|cf|cloudflare) acme_mode_selected=dns ;;
      b|back) return 3 ;;
      0|abort|quit) return 2 ;;
      *) echo "错误：不支持的选项：${requested:-空}；请输入 1-4、b 或 0。"; return 1 ;;
    esac
  else
    echo "  [1] 域名证书：HTTP-01，域名需指向本机且 80/TCP 可达"
    echo "  [2] Cloudflare DNS-01：无需开放 80/443，可申请泛域名"
    note_line "提示：IP 短期证书与 TLS-ALPN-01 仅支持 Let's Encrypt。"
    echo "  [b] 返回重新选择 CA 机构"
    echo "  [0] 终止本次安装"
    printf "  请输入选项 [0-2/b]：" >&2
    if ! read -r choice; then return 2; fi
    requested=$(printf '%s' "$choice" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
    case "$requested" in
      1|http|standalone|domain) acme_mode_selected=http ;;
      2|dns|cf|cloudflare) acme_mode_selected=dns ;;
      b|back) return 3 ;;
      0|abort|quit) return 2 ;;
      *) echo "错误：不支持的选项：${requested:-空}；请输入 1-2、b 或 0。"; return 1 ;;
    esac
  fi
  return 0
fi
case "$requested" in
  1|ip|ip-http) acme_mode_selected=ip ;;
  2|http|standalone|domain) acme_mode_selected=http ;;
  3|alpn|tls-alpn) acme_mode_selected=alpn ;;
  4|dns|cf|cloudflare) acme_mode_selected=dns ;;
  0|abort|quit) return 2 ;;
  *)
    echo "错误：不支持的 acmemode=$requested；可选 ip/http/alpn/dns。"
    return 1
    ;;
esac
if { [ "$acme_mode_selected" = ip ] || [ "$acme_mode_selected" = alpn ]; } && [ "$selected_ca" != auto ] && [ "$selected_ca" != letsencrypt ]; then
  echo "错误：$ca_label 不支持 $acme_mode_selected 模式；IP 短期证书与 TLS-ALPN-01 仅支持 Let's Encrypt。"
  return 1
fi
}
# 只更新 ZeroSSL 自己的 EAB 字段，保留既有账户记录；不把密钥放进外部进程参数或环境。
persist_zerossl_eab(){
  local directory="$HOME/agsbx" part path temporary
  validate_zerossl_eab_inputs || return 1
  [ -n "$zerossl_eab_kid" ] && [ -n "$zerossl_eab_hmac" ] || return 1
  for part in acme ca acme.zerossl.com v2 DV90; do
    directory="$directory/$part"
    [ ! -L "$directory" ] || { echo "错误：ZeroSSL 账户目录不能是符号链接。"; return 1; }
    if [ -e "$directory" ]; then
      [ -d "$directory" ] && [ "$(stat -c '%u' "$directory")" = 0 ] || return 1
    else mkdir -m 700 "$directory" || return 1; fi
    chmod 700 "$directory" || return 1
  done
  path="$directory/ca.conf"
  [ ! -L "$path" ] && { [ ! -e "$path" ] || { [ -f "$path" ] && [ "$(stat -c '%u' "$path")" = 0 ]; }; } || return 1
  temporary=$(mktemp "$directory/.agsbx-eab.XXXXXX") || return 1
  if [ -f "$path" ] && ! sed '/^CA_EAB_KEY_ID=/d; /^CA_EAB_HMAC_KEY=/d' "$path" > "$temporary"; then
    rm -f -- "$temporary"; return 1
  fi
  if ! printf "\nCA_EAB_KEY_ID='%s'\nCA_EAB_HMAC_KEY='%s'\n" "$zerossl_eab_kid" "$zerossl_eab_hmac" >> "$temporary" \
    || ! chmod 600 "$temporary" || ! mv -f -- "$temporary" "$path"; then
    rm -f -- "$temporary"; return 1
  fi
}

# 沿用 ZeroSSL 的路径边界检查与原子替换规则保存 SSL.com EAB，避免重复追加与符号链接风险。
persist_sslcom_eab(){
  local directory="$HOME/agsbx" part path temporary
  [ -n "$sslcom_eab_kid" ] && [ -n "$sslcom_eab_hmac" ] || return 1
  for part in acme ca acme.ssl.com sslcom-dv-ecc; do
    directory="$directory/$part"
    [ ! -L "$directory" ] || { echo "错误：SSL.com 账户目录不能是符号链接。"; return 1; }
    if [ -e "$directory" ]; then
      [ -d "$directory" ] && [ "$(stat -c '%u' "$directory")" = 0 ] || return 1
    else mkdir -m 700 "$directory" || return 1; fi
    chmod 700 "$directory" || return 1
  done
  path="$directory/ca.conf"
  [ ! -L "$path" ] && { [ ! -e "$path" ] || { [ -f "$path" ] && [ "$(stat -c '%u' "$path")" = 0 ]; }; } || return 1
  temporary=$(mktemp "$directory/.agsbx-eab.XXXXXX") || return 1
  if [ -f "$path" ] && ! sed '/^CA_EAB_KEY_ID=/d; /^CA_EAB_HMAC_KEY=/d' "$path" > "$temporary"; then
    rm -f -- "$temporary"; return 1
  fi
  if ! printf "\nCA_EAB_KEY_ID='%s'\nCA_EAB_HMAC_KEY='%s'\n" "$sslcom_eab_kid" "$sslcom_eab_hmac" >> "$temporary" \
    || ! chmod 600 "$temporary" || ! mv -f -- "$temporary" "$path"; then
    rm -f -- "$temporary"; return 1
  fi
}

# Caddy 签发失败时关闭受管启动项，保留服务定义、配置、账户和证书。
caddy_certificate_autostart(){
  local enabled="$1" before after line expected state
  if managed_service_state caddy; then
    if pidof systemd >/dev/null 2>&1; then
      if [ "$enabled" = yes ]; then systemctl enable "$managed_sd" >/dev/null
      else systemctl --quiet disable "$managed_sd"; fi
    else
      if [ "$enabled" = yes ]; then rc-update add "$managed_rc" default
      else rc-update del "$managed_rc" default; fi
    fi
    return $?
  else
    state=$?
    [ "$state" = 1 ] || { echo "错误：Caddy 服务归属无法确认，未修改开机启动。"; return 1; }
  fi
  # 无 init 系统时只替换本脚本已知的 Caddy 启动行，不处理其他程序的任务。
  expected=$(component_cron_line caddy) || return 1
  before=$(mktemp) && after=$(mktemp) || return 1
  read_crontab_or_empty "$before" || { rm -f -- "$before" "$after"; return 1; }
  while IFS= read -r line || [ -n "$line" ]; do
    [ "$line" != "$expected" ] && [ "$line" != "$expected # AIRGOSBX_CORE" ] || continue
    if legacy_naive_cron_matches "$line"; then
      # 旧任务同时启动 Sing-box 与 Caddy；失败时仍保留 Sing-box 的开机启动。
      line="$(component_cron_line sing-box) # AIRGOSBX_CORE"
    fi
    printf '%s\n' "$line" >> "$after" || { rm -f -- "$before" "$after"; return 1; }
  done < "$before"
  if [ "$enabled" = yes ]; then
    printf '%s # AIRGOSBX_CORE\n' "$expected" >> "$after" || { rm -f -- "$before" "$after"; return 1; }
  fi
  crontab "$after" || { rm -f -- "$before" "$after"; return 1; }
  rm -f -- "$before" "$after"
}

stop_failed_caddy_issuance(){
  local status=0
  stop_managed_service caddy || status=1
  caddy_certificate_autostart no || status=1
  if agsbx_component_running caddy; then
    echo "错误：Caddy 仍在运行，未能确认终止后台申请；请检查受管服务。"; return 1
  fi
  [ "$status" = 0 ] || { echo "错误：Caddy 停止或关闭开机启动失败，请检查服务状态。"; return 1; }
  echo "已停止受管 Caddy 并关闭其开机启动；保留账户、配置和证书，等待手动处理。"
}

caddy_shared_paths_match(){
  local config mismatched=no
  for config in xr.json sb.json; do
    [ -s "$HOME/agsbx/$config" ] || continue
    # 只检查本脚本目录中的证书字段；不改写用户配置或 Caddy 的 CA 存储。
    if ! awk -F '"' -v root="$HOME/agsbx/" -v cert="$tls_cert_file" -v key="$tls_key_file" '
      {for(i=2;i<=NF;i+=2) {
        field=$i; value=$(i+2)
        if(index(value,root)!=1) continue
        if((field=="certificateFile" || field=="certificate_path") && value!=cert) bad=1
        if((field=="keyFile" || field=="key_path") && value!=key) bad=1
      }}
      END {exit bad ? 1 : 0}' "$HOME/agsbx/$config"; then
      echo "$config 仍引用旧证书路径，需要用原协议参数执行 agsbx rep 重建配置（保留 Caddy）。"
      mismatched=yes
    fi
  done
  [ "$mismatched" = no ]
}

recover_caddy_certificate(){
  local identifier="$1" cert key
  valid_domain "$identifier" || return 1
  [ -s "$HOME/agsbx/Caddyfile" ] && [ -d "$HOME/agsbx/caddy_storage" ] || return 1
  while IFS= read -r -d '' cert; do
    key="${cert%.*}.key"
    validate_certificate_bundle "$cert" "$key" caddy "$identifier" || continue
    atomic_text_file "$HOME/agsbx/cert_mode" caddy \
      && record_cert_source caddy "$identifier" && record_tls_cert_paths "$cert" "$key" \
      && atomic_text_file "$HOME/agsbx/sni.txt" "$identifier" || return 1
    tls_cert_ready=yes
    return 0
  done < <(find "$HOME/agsbx/caddy_storage" -type f -iname "$identifier.crt" -print0 2>/dev/null)
  return 1
}

# 接回已签发但尚未完成安装的证书；返回 2 表示没有可复用证书，返回 1 表示安装失败。
recover_acme_certificate(){
  local identifier="$1" source="$2" directory="$HOME/agsbx/acme/${1}_ecc" webroot
  shift 2
  local cert="$directory/fullchain.cer" key="$directory/$identifier.key"
  validate_certificate_bundle "$cert" "$key" "$source" "$@" \
    && validate_public_certificate "$cert" "$key" "$identifier" || return 2
  [ -f "$directory/$identifier.conf" ] && [ ! -L "$directory/$identifier.conf" ] || {
    echo "错误：已有有效 ACME 证书，但续期配置缺失；已保留证书，不重新下单。"; return 1
  }
  if grep -q '^Le_ReloadCmd=' "$directory/$identifier.conf"; then
    neutralize_legacy_acme_reload "$identifier" || return 1
  fi
  if valid_ip "$identifier"; then source=acme-ip
  else
    webroot=$(sed -n "s/^Le_Webroot='\([^']*\)'$/\1/p" "$directory/$identifier.conf")
    case "$webroot" in dns_cf) source=acme-dns ;; alpn) source=acme-alpn ;; no) source=acme-http ;; esac
  fi
  ensure_official_acme "${source#acme-}" || return 1
  mkdir -p "$HOME/agsbx/acmecer" || return 1
  # 安装证书只复制现有产物并登记后续复制路径，不创建新订单。
  bash 8>&- "$HOME/agsbx/acme.sh" --home "$HOME/agsbx/acme" --install-cert -d "$identifier" --ecc \
    --fullchain-file "$HOME/agsbx/acmecer/cert.pem" --key-file "$HOME/agsbx/acmecer/private.key" --reloadcmd true \
    >> "$HOME/agsbx/acme_issue.log" 2>&1 || return 1
  validate_certificate_bundle "$HOME/agsbx/acmecer/cert.pem" "$HOME/agsbx/acmecer/private.key" "$source" "$@" || return 1
  chmod 600 "$HOME/agsbx/acmecer/private.key" || return 1
  atomic_text_file "$HOME/agsbx/cert_mode" ca \
    && record_cert_source "$source" "$identifier" \
    && record_tls_cert_paths "$HOME/agsbx/acmecer/cert.pem" "$HOME/agsbx/acmecer/private.key" \
    && atomic_text_file "$HOME/agsbx/sni.txt" "$identifier" && register_acme_cron || return 1
  tls_cert_source="恢复 ACME 已签发证书（未重新申请）"
  echo "$tls_cert_source"
}

# 仅保存等待截止时间；不保存邮箱、账户密钥或完整 CA 响应。
acme_ca_retry_ready(){
  local ca="$1" path="$HOME/agsbx/acme/.retry_after_$1" until now
  case "$ca" in letsencrypt|zerossl|sslcom) ;; *) return 1 ;; esac
  [ -e "$path" ] || [ -L "$path" ] || return 0
  [ -f "$path" ] && [ ! -L "$path" ] && until=$(cat "$path") \
    && [[ "$until" =~ ^[0-9]{1,12}$ ]] && now=$(date +%s) || {
    echo "跳过 $ca：限流等待记录异常，请保留账户并检查 $path。"; return 1
  }
  if [ "$now" -lt "$until" ]; then
    echo "跳过 $ca：仍在限流等待期，最早重试时间为 $(date -u -d "@$until" '+%Y-%m-%d %H:%M:%S UTC' 2>/dev/null || printf '%s' "$until")。"
    return 1
  fi
}

record_acme_rate_limit(){
  local ca="$1" log="$2" retry seconds until now
  case "$ca" in letsencrypt|zerossl|sslcom) ;; *) return 1 ;; esac
  grep -Eiq 'rateLimited|rate[ -]limit|too many (new|certificates|failed|requests)' "$log" || return 0
  now=$(date +%s) || return 1
  retry=$(sed -nE 's/.*retry after ([0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}).*/\1/p' "$log" | tail -1)
  until=''
  [ -z "$retry" ] || until=$(date -u -d "${retry/T/ }" +%s 2>/dev/null)
  if ! [[ "$until" =~ ^[0-9]{1,12}$ ]]; then
    seconds=$(sed -nE 's/.*[Rr]etry-[Aa]fter:[[:space:]]*([0-9]+)[[:space:]]*\r?$/\1/p' "$log" | tail -1)
    if [[ "$seconds" =~ ^[0-9]{1,9}$ ]]; then until=$((now + 10#$seconds)); fi
  fi
  if ! [[ "$until" =~ ^[0-9]{1,12}$ ]] || [ "$until" -le "$now" ]; then
    until=$((now + 86400))
    echo "$ca 返回限流但未提供可识别的恢复时间；本地先暂停 24 小时，实际恢复以 CA 为准。"
  else
    echo "$ca 返回限流，已记录 CA 指定的最早重试时间。"
  fi
  atomic_text_file "$HOME/agsbx/acme/.retry_after_$ca" "$until"
}

renew_managed_acme_certificate(){
  local identifier source mode api ca log status conf cert lifetime floor_seconds threshold fingerprint now
  local attempt_file previous_identifier previous_fingerprint previous_time extra floor_attempt=no
  local -a renew_args
  identifier=$(cat "$HOME/agsbx/cert_identifier") && source=$(cat "$HOME/agsbx/cert_source") || return 1
  valid_domain "$identifier" || valid_ip "$identifier" || return 1
  case "$source" in acme-ip|acme-http|acme-alpn|acme-dns) mode=${source#acme-} ;; *) return 1 ;; esac
  conf="$HOME/agsbx/acme/${identifier}_ecc/$identifier.conf"
  [ -f "$conf" ] && [ ! -L "$conf" ] || return 1
  api=$(sed -n "s/^Le_API='\([^']*\)'$/\1/p" "$conf")
  case "$api" in
    https://acme-v02.api.letsencrypt.org/directory) ca=letsencrypt ;;
    https://acme.zerossl.com/v2/DV90) ca=zerossl ;;
    https://acme.ssl.com/sslcom-dv-ecc) ca=sslcom ;;
    *) echo "错误：无法确认原签发 CA，保留证书与账户，未发起续期。"; return 1 ;;
  esac
  register_acme_cron || return 1
  acme_ca_retry_ready "$ca" || return 1
  command -v timeout >/dev/null 2>&1 || { echo "错误：缺少 timeout，未启动续期。"; return 1; }
  neutralize_legacy_acme_reload "$identifier" && ensure_official_acme "$mode" || return 1
  renew_args=(--home "$HOME/agsbx/acme" --renew -d "$identifier" --ecc)
  cert="$HOME/agsbx/acme/${identifier}_ecc/fullchain.cer"
  floor_seconds=604800
  [ "$source" != acme-ip ] || floor_seconds=86400
  # 六小时检查一次，提前预留一个检查周期，避免跨过 7 天 / 24 小时底线才首次触发。
  threshold=$((floor_seconds + 21600))
  if lifetime=$(certificate_lifetime_seconds "$cert"); then
    if [ "$lifetime" -le "$threshold" ]; then
      echo "提示：证书总有效期不足安全窗口，不强制重复签发；保留客户端原续期判断。"
    elif ! openssl x509 -in "$cert" -noout -checkend "$threshold" >/dev/null 2>&1; then
      # 使用 ACME 工作区的最新证书，避免部署副本未更新时对已续出的证书再次下单。
      fingerprint=$(certificate_fingerprint "$cert") && now=$(date +%s) || return 1
      attempt_file="$HOME/agsbx/acme/.renew_floor_attempt"
      if [ -e "$attempt_file" ] || [ -L "$attempt_file" ]; then
        [ -f "$attempt_file" ] && [ ! -L "$attempt_file" ] || return 1
        previous_identifier='' previous_fingerprint='' previous_time='' extra=''
        read -r previous_identifier previous_fingerprint previous_time extra < "$attempt_file" || [ -n "$previous_time" ] || return 1
        { valid_ip "$previous_identifier" || valid_domain "$previous_identifier"; } || return 1
        [[ "$previous_fingerprint" =~ ^[0-9a-f]{64}$ ]] && [[ "$previous_time" =~ ^[0-9]{1,12}$ ]] && [ -z "$extra" ] || return 1
        if [ "$previous_identifier" = "$identifier" ] && [ "$now" -lt "$((previous_time + 21600))" ]; then
          echo "该域名或 IP 最近六小时内已尝试过兜底续期，本次不重复下单。"; return 1
        fi
      fi
      floor_attempt=yes
      renew_args+=(--force)
      echo "进入续期安全窗口：至少提前 $((floor_seconds / 86400)) 天启动兜底续期，并预留六小时检查间隔。"
    fi
  else
    echo "警告：无法读取证书有效期，本次只能使用客户端原续期判断。"
  fi
  log=$(mktemp "$HOME/agsbx/acme/.renew.XXXXXX") || return 1
  if [ "$floor_attempt" = yes ] && ! atomic_text_file "$attempt_file" "$identifier $fingerprint $now"; then
    rm -f -- "$log"; return 1
  fi
  # 保留更早的原生调度，仅安全窗口内强制本次 --renew；不改持久化 --days，不切换 CA。
  timeout -k 2 600 bash 8>&- "$HOME/agsbx/acme.sh" "${renew_args[@]}" > "$log" 2>&1
  status=$?
  cat "$log" >> "$HOME/agsbx/acme_issue.log" || { rm -f -- "$log"; return 1; }
  chmod 600 "$HOME/agsbx/acme_issue.log" || { rm -f -- "$log"; return 1; }
  if [ "$status" != 0 ] && [ "$status" != 2 ]; then
    record_acme_rate_limit "$ca" "$log" || { rm -f -- "$log"; return 1; }
    rm -f -- "$log"
    echo "本次 ACME 续期失败或超时，已结束；未启动后台重试。详情见 $HOME/agsbx/acme_issue.log。"
    return 1
  fi
  rm -f -- "$log"
  recover_acme_certificate "$identifier" "$source" "$identifier" || return 1
  reload_shared_certificate
}

maintain_certificate(){
  local source identifier remaining=60 cert directory candidate=''
  source=$(cat "$HOME/agsbx/cert_source" 2>/dev/null)
  if [ "$source" = caddy ] || [ -s "$HOME/agsbx/Caddyfile" ]; then
    identifier=$(cat "$HOME/agsbx/naive_domain") && valid_domain "$identifier" || return 1
    if ! agsbx_component_running caddy; then
      kctl start caddy || { stop_failed_caddy_issuance; return 1; }
    fi
    while [ "$remaining" -gt 0 ]; do
      if recover_caddy_certificate "$identifier"; then
        caddy_certificate_autostart yes || return 1
        if ! caddy_shared_paths_match; then
          echo "Caddy 证书已就绪，但共享 TLS 配置尚未更新；本次不记录重载成功，请保留证书并完成上述 rep。"
          return 1
        fi
        reload_shared_certificate && setup_caddy_cert_reload || return 1
        show_tls_cert_summary "已接回 Caddy 证书" "$identifier"
        return 0
      fi
      sleep 1; remaining=$((remaining - 1))
    done
    stop_failed_caddy_issuance || return 1
    echo "60 秒内证书仍未就绪；请先检查 DNS、端口与 CA 错误，再手动执行 agsbx cert。"
    return 1
  fi
  if [ -z "$source" ] && [ -d "$HOME/agsbx/acme" ]; then
    while IFS= read -r -d '' cert; do
      directory=${cert%/*}; identifier=${directory##*/}; identifier=${identifier%_ecc}
      { valid_ip "$identifier" || valid_domain "$identifier"; } || continue
      validate_certificate_bundle "$cert" "$directory/$identifier.key" recovery "$identifier" \
        && validate_public_certificate "$cert" "$directory/$identifier.key" "$identifier" || continue
      if [ -n "$candidate" ]; then
        echo "发现多份有效 ACME 证书，不能自动选取；请用明确域名的证书方案恢复，保留现有文件。"; return 1
      fi
      candidate="$identifier"
    done < <(find "$HOME/agsbx/acme" -mindepth 2 -maxdepth 2 -type f -name fullchain.cer -print0 2>/dev/null)
    if [ -n "$candidate" ]; then
      recover_acme_certificate "$candidate" acme-http "$candidate" && reload_shared_certificate
      return $?
    fi
  fi
  case "$source" in
    acme-*) renew_managed_acme_certificate ;;
    external) echo "外部证书须由原签发工具续期，再通过原路径更新；无需卸载 Airgosbx。" ;;
    *) echo "未找到可维护的证书来源。请保留 ACME 工作目录，并使用明确的证书方案恢复部署。"; return 1 ;;
  esac
}

setup_acme_certificate(){
local mode="$1" ca_server="$2"
local acme_script="$HOME/agsbx/acme.sh"
local acme_home="$HOME/agsbx/acme"
local acme_log="$HOME/agsbx/acme_issue.log"
local input retry_input identifier source required_port cf_prompted=no index recovery_status attempt_log
local ca_label ca_status
local ca_timeout register_timeout=15 default_ca_server zerossl_ca_conf sslcom_ca_conf
local -a identifiers issue_args register_args
case "$ca_server" in
  letsencrypt) ca_label="Let's Encrypt" ;;
  zerossl) ca_label="ZeroSSL" ;;
  sslcom) ca_label="SSL.com" ;;
  *) echo "错误：acmeca 仅支持 letsencrypt/zerossl/sslcom。"; return 1 ;;
esac
if { [ "$mode" = ip ] || [ "$mode" = alpn ]; } && [ "$ca_server" != letsencrypt ]; then
  echo "错误：$ca_label 不支持 $mode 模式；IP 短期证书与 TLS-ALPN-01 仅支持 Let's Encrypt。"; return 1
fi
if [ "$ca_server" = zerossl ] || [ "${acme_force_menu:-no}" != yes ]; then
  validate_zerossl_eab_inputs || return 1
  if [ -n "${zerossl_eab_kid:-}" ]; then
    case "$mode" in http|dns) ;; *) echo "错误：当前 ACME 方式不使用 ZeroSSL，未处理 EAB 凭据。"; return 1 ;; esac
  fi
fi
mkdir -p "$HOME/agsbx/acmecer" "$acme_home"
chmod 700 "$acme_home" 2>/dev/null
case "$mode" in
  ip)
    input=$(printf '%s' "$certip" | tr ',' ' ')
    if [ -z "$(printf '%s' "$input" | tr -d '[:space:]')" ]; then
      if [ ! -t 0 ]; then
        echo "错误：IP 证书模式缺少 certip。"
        return 1
      fi
      printf "请输入一个或两个公网 IP（空格分隔）：" >&2
      read -r input
    elif [ "${acme_force_menu:-no}" = yes ] && [ -t 0 ]; then
      printf "请输入一个或两个公网 IP（空格分隔，回车沿用 %s）：" "$input" >&2
      read -r retry_input
      [ -z "$(printf '%s' "$retry_input" | tr -d '[:space:]')" ] || input="$retry_input"
    fi
    read -r -a identifiers <<< "$input"
    if [ "${#identifiers[@]}" -lt 1 ] || [ "${#identifiers[@]}" -gt 2 ]; then
      echo "错误：certip 只能包含一个或两个公网 IP。"
      return 1
    fi
    for index in "${!identifiers[@]}"; do
      identifier="${identifiers[$index]}"
      identifier=${identifier#[}
      identifier=${identifier%]}
      valid_ip "$identifier" || {
        echo "错误：certip 中包含无效 IP：$identifier"
        return 1
      }
      identifiers[$index]="$identifier"
    done
    certip="${identifiers[*]}"
    required_port=80
    source=acme-ip
    ;;
  http|alpn|dns)
    identifier=$(printf '%s' "$certym" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
    if [ -z "$identifier" ]; then
      if [ ! -t 0 ]; then
        echo "错误：$mode 模式缺少 certym。"
        return 1
      fi
      printf "请输入申请证书的域名：" >&2
      read -r identifier
      identifier=$(printf '%s' "$identifier" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
    elif [ "${acme_force_menu:-no}" = yes ] && [ -t 0 ]; then
      printf "请输入申请证书的域名（回车沿用 %s）：" "$identifier" >&2
      read -r retry_input
      retry_input=$(printf '%s' "$retry_input" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
      [ -z "$retry_input" ] || identifier="$retry_input"
    fi
    if [ "${identifier#\*.}" != "$identifier" ]; then
      if [ "$mode" != dns ]; then
        echo "错误：泛域名证书只能通过 DNS-01 申请。"
        return 1
      fi
      certwild=y
      identifier=${identifier#\*.}
    fi
    valid_domain "$identifier" || {
      echo "错误：certym=$identifier 不是有效域名。"
      return 1
    }
    certym="$identifier"
    identifiers=("$identifier")
    case "$mode" in
      http) required_port=80; source=acme-http ;;
      alpn) required_port=443; source=acme-alpn ;;
      dns)
        required_port=""
        source=acme-dns
        if { [ -z "$certwild" ] || [ "${acme_force_menu:-no}" = yes ]; } && [ -t 0 ]; then
          printf "是否同时申请 *.$identifier 泛域名证书？[y/N]：" >&2
          read -r certwild
        fi
        is_yes "$certwild" && identifiers+=("*.$identifier")
        ;;
    esac
    ;;
  *)
    echo "错误：未知 ACME 模式：$mode"
    return 1
    ;;
esac
# 先恢复本地已签发结果，再检查端口、DNS 凭据或创建新订单。
recover_acme_certificate "${identifiers[0]}" "$source" "${identifiers[@]}"
recovery_status=$?
case "$recovery_status" in 0) return 0 ;; 1) return 1 ;; esac
if [ -n "$required_port" ] && [ -n "${port_plan_file:-}" ] && [ -f "$port_plan_file" ] \
  && port_plan_conflicts "$required_port" tcp "acme-${mode}-renewal"; then
  local plan_conflict_key
  plan_conflict_key=$(awk -v port="$required_port" '$1 == port && $3 !~ /^acme-.*-renewal$/ && ($2 == "tcp" || $2 == "both") {print $3; exit}' "$port_plan_file" 2>/dev/null)
  echo "错误：$mode 模式在首次签发与后续自动续期均需独占 ${required_port}/TCP，但本轮端口计划已将该端口分配给 ${plan_conflict_key:-其他服务}。"
  echo "请改选 Cloudflare DNS-01（acmemode=dns），或调整对应协议端口避免占用 ${required_port}/TCP。"
  return 1
fi
if [ -n "$required_port" ] && port_is_listening "$required_port"; then
  echo "错误：$mode 模式需要独占 $required_port/TCP，但该端口当前已被占用。"
  echo "脚本不会停止现有服务；请释放端口，或改选 Cloudflare DNS-01。"
  return 1
fi
if [ "$mode" != dns ]; then
  install_socat_if_needed || {
    echo "错误：$mode 模式需要 socat，自动安装失败。"
    return 1
  }
fi
if [ "$mode" = dns ]; then
  CF_Token=${CF_Token:-}
  CF_Account_ID=${CF_Account_ID:-}
  CF_Zone_ID=${CF_Zone_ID:-}
  CF_Key=${CF_Key:-}
  CF_Email=${CF_Email:-}
  if [ -z "$CF_Token" ] && { [ -z "$CF_Key" ] || [ -z "$CF_Email" ]; }; then
    if [ ! -t 0 ]; then
      echo "错误：Cloudflare DNS-01 缺少 CF_Token，或 CF_Key + CF_Email。"
      return 1
    fi
    printf "请输入 Cloudflare API Token（Zone.DNS 编辑权限，输入不回显）：" >&2
    read -r -s CF_Token
    echo >&2
    cf_prompted=yes
  fi
  if [ -z "$CF_Token" ] && { [ -z "$CF_Key" ] || [ -z "$CF_Email" ]; }; then
    echo "错误：Cloudflare DNS-01 凭据不完整。"
    return 1
  fi
  if [ "$cf_prompted" = yes ]; then
    printf "Cloudflare Account ID（可选，回车自动发现 Zone）：" >&2
    read -r CF_Account_ID
    printf "Cloudflare Zone ID（可选，回车自动发现）：" >&2
    read -r CF_Zone_ID
  fi
  # 凭据仅由下面的 ACME 子进程按需继承。
  echo "ACME 验证方式：Cloudflare DNS-01；域名须由 Cloudflare 权威 DNS 托管，无需 A/AAAA 指向本机。"
elif [ "$mode" = alpn ]; then
  echo "ACME 验证方式：TLS-ALPN-01；域名须指向本机，公网 443/TCP 必须可达。"
else
  echo "ACME 验证方式：HTTP-01；申请标识须指向本机，公网 80/TCP 必须可达。"
fi
ensure_official_acme "$mode" || return 1
ca_timeout=$(printf '%s' "$acmetimeout" | tr -d '[:space:]')
if [ -z "$ca_timeout" ]; then
  if [ "$mode" = dns ]; then
    ca_timeout=120
  else
    ca_timeout=60
  fi
fi
case "$ca_timeout" in
  ''|*[!0-9]*)
    echo "错误：acmetimeout 必须是 5-600 之间的整数秒。"
    return 1
    ;;
esac
if [ "$ca_timeout" -lt 5 ] || [ "$ca_timeout" -gt 600 ]; then
  echo "错误：acmetimeout=$ca_timeout 超出允许范围 5-600 秒。"
  return 1
fi
command -v timeout >/dev/null 2>&1 || {
  echo "错误：系统缺少 timeout 命令，无法安全控制 ACME 注册与签发超时。"
  return 1
}

echo "本次尝试 CA：$ca_label（注册最多 ${register_timeout} 秒，签发最多 ${ca_timeout} 秒）。"
printf '\n===== 本次申请：%s（CA：%s / 方式：%s） =====\n' "$(date -u '+%Y-%m-%d %H:%M:%S UTC')" "$ca_label" "$mode" >> "$acme_log" || return 1
chmod 600 "$acme_log" || return 1
acme_ca_retry_ready "$ca_server" || return 10

if [ "$ca_server" = zerossl ]; then
  zerossl_ca_conf="$acme_home/ca/acme.zerossl.com/v2/DV90/ca.conf"
  if [ -n "${zerossl_eab_kid:-}" ]; then
    persist_zerossl_eab || { echo "错误：无法安全保存 ZeroSSL EAB 凭据。"; return 10; }
    unset zerossl_eab_kid zerossl_eab_hmac
    echo "ZeroSSL：使用手动提供的 EAB 凭据（不回显）。"
  fi
  if [ -z "$acmem" ] && ! { grep -Eq "^CA_EAB_KEY_ID='[^']+'$" "$zerossl_ca_conf" 2>/dev/null \
    && grep -Eq "^CA_EAB_HMAC_KEY='[^']+'$" "$zerossl_ca_conf" 2>/dev/null; }; then
    if [ -t 0 ]; then
      printf "ZeroSSL：填写可收信的邮箱即可自动获取 EAB，无需邮箱密码（回车返回 CA 选择）：" >&2
      read -r acmem
      acmem=$(printf '%s' "$acmem" | tr -d '[:space:]')
    fi
    if [ -z "$acmem" ]; then
      echo "ZeroSSL 未就绪：没有完整 EAB 凭据，也未提供 acmem 邮箱。"
      printf '\n===== ZeroSSL 未就绪：缺少 EAB 凭据与注册邮箱 =====\n' >> "$acme_log"
      return 10
    fi
  fi
fi
if [ "$ca_server" = sslcom ]; then
  sslcom_ca_conf="$acme_home/ca/acme.ssl.com/sslcom-dv-ecc/ca.conf"
  if ! { grep -q '^CA_EAB_KEY_ID=' "$sslcom_ca_conf" 2>/dev/null && grep -q '^CA_EAB_HMAC_KEY=' "$sslcom_ca_conf" 2>/dev/null; } \
    && { [ -z "$sslcom_eab_kid" ] || [ -z "$sslcom_eab_hmac" ]; } && [ -t 0 ]; then
    echo "SSL.com 需要官网账户的 Account/ACME Key 与 HMAC Key（Dashboard → api credentials）。"
    if [ -z "$sslcom_eab_kid" ]; then
      printf "SSL.com EAB Key ID（回车返回 CA 选择）：" >&2
      read -r sslcom_eab_kid
    fi
    if [ -n "$sslcom_eab_kid" ] && [ -z "$sslcom_eab_hmac" ]; then
      printf "SSL.com EAB HMAC Key（输入不回显）：" >&2
      read -r -s sslcom_eab_hmac
      echo >&2
    fi
  fi
  if ! { grep -q '^CA_EAB_KEY_ID=' "$sslcom_ca_conf" 2>/dev/null && grep -q '^CA_EAB_HMAC_KEY=' "$sslcom_ca_conf" 2>/dev/null; }; then
    if [ -n "$sslcom_eab_kid" ] && [ -n "$sslcom_eab_hmac" ] && [ -z "$acmem" ] && [ -t 0 ]; then
      printf "SSL.com 首次注册邮箱（回车返回 CA 选择）：" >&2; read -r acmem
      acmem=$(printf '%s' "$acmem" | tr -d '[:space:]')
    fi
    if [ -z "$acmem" ]; then
      echo "SSL.com 未就绪：首次注册缺少 acmem 邮箱。"
      printf '\n===== SSL.com 未就绪：首次注册缺少邮箱 =====\n' >> "$acme_log"
      return 10
    fi
    if [ -z "$sslcom_eab_kid" ] || [ -z "$sslcom_eab_hmac" ]; then
      echo "SSL.com 未就绪：缺少 SSL.com EAB 凭据。"
      printf '\n===== SSL.com 未就绪：缺少 EAB 凭据 =====\n' >> "$acme_log"
      return 10
    fi
    case "$sslcom_eab_kid" in
      *[!A-Za-z0-9_-]*)
        echo "错误：SSL.com EAB Key ID 含有非法字符。"
        return 10
        ;;
    esac
    case "$sslcom_eab_hmac" in
      *[!A-Za-z0-9_=-]*)
        echo "错误：SSL.com EAB HMAC Key 不是有效的 Base64URL 字符串。"
        return 10
        ;;
    esac
    persist_sslcom_eab || {
      echo "错误：无法安全写入 SSL.com EAB 配置。"
      return 10
    }
    unset sslcom_eab_kid sslcom_eab_hmac
  fi
  if ! grep -q '^CA_EAB_KEY_ID=' "$sslcom_ca_conf" 2>/dev/null || ! grep -q '^CA_EAB_HMAC_KEY=' "$sslcom_ca_conf" 2>/dev/null; then
    echo "SSL.com 未就绪：缺少 acmem 或 SSL.com EAB 凭据。"
    printf '\n===== SSL.com 未就绪：缺少邮箱或 EAB 凭据 =====\n' >> "$acme_log"
    return 10
  fi
fi

if [ -n "$acmem" ] && ! [[ "$acmem" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$ ]]; then
  echo "错误：acmem 必须是邮箱地址，不需要邮箱密码。"; return 1
fi
echo "正在尝试 $ca_label（注册最多 ${register_timeout} 秒，签发最多 ${ca_timeout} 秒）..."
printf '\n===== CA 尝试：%s；注册超时：%s 秒；签发超时：%s 秒 =====\n' "$ca_label" "$register_timeout" "$ca_timeout" >> "$acme_log"
register_args=(bash "$acme_script" --home "$acme_home" --register-account --server "$ca_server")
[ -n "$acmem" ] && register_args+=(-m "$acmem")
[ "$ca_server" = sslcom ] && register_args+=(--ecc)
attempt_log=$(mktemp "$acme_home/.attempt.XXXXXX") || return 1
timeout -k 2 "$register_timeout" "${register_args[@]}" 8>&- > "$attempt_log" 2>&1
ca_status=$?
cat "$attempt_log" >> "$acme_log" || { rm -f -- "$attempt_log"; return 1; }
if [ "$ca_status" -ne 0 ]; then
  record_acme_rate_limit "$ca_server" "$attempt_log" || { rm -f -- "$attempt_log"; return 1; }
fi
rm -f -- "$attempt_log"
chmod 600 "$acme_home/account.conf" 2>/dev/null
if [ "$ca_status" -ne 0 ]; then
  if [ "$ca_status" -eq 124 ] || [ "$ca_status" -eq 137 ]; then
    echo "$ca_label 注册超时，详情见 $acme_log。"
  else
    echo "$ca_label 账户注册失败，详情见 $acme_log。"
  fi
  return 10
fi

issue_args=(--home "$acme_home" --issue --server "$ca_server" --keylength ec-384)
case "$mode" in
  ip)
    issue_args+=(--standalone --certificate-profile shortlived --days 4)
    ;;
  http) issue_args+=(--standalone) ;;
  alpn) issue_args+=(--alpn) ;;
  dns) issue_args+=(--dns dns_cf) ;;
esac
for identifier in "${identifiers[@]}"; do
  issue_args+=(-d "$identifier")
done
attempt_log=$(mktemp "$acme_home/.attempt.XXXXXX") || return 1
if [ "$mode" = dns ]; then
  ( export CF_Token CF_Account_ID CF_Zone_ID CF_Key CF_Email; timeout -k 2 "$ca_timeout" bash 8>&- "$acme_script" "${issue_args[@]}" ) > "$attempt_log" 2>&1
else
  timeout -k 2 "$ca_timeout" bash 8>&- "$acme_script" "${issue_args[@]}" > "$attempt_log" 2>&1
fi
ca_status=$?
cat "$attempt_log" >> "$acme_log" || { rm -f -- "$attempt_log"; return 1; }
if [ "$ca_status" != 0 ] && [ "$ca_status" != 2 ]; then
  record_acme_rate_limit "$ca_server" "$attempt_log" || { rm -f -- "$attempt_log"; return 1; }
fi
rm -f -- "$attempt_log"
chmod 600 "$acme_home/account.conf" 2>/dev/null
if [ "$ca_status" -eq 2 ]; then
  echo "ACME 报告无需重新签发，将核对并恢复已有证书。"
  recover_acme_certificate "${identifiers[0]}" "$source" "${identifiers[@]}" && return 0
  echo "错误：ACME 已跳过申请，但没有可恢复的有效证书；请保留账户与日志，不强制重签或切换 CA。"
  return 1
elif [ "$ca_status" -ne 0 ]; then
  if [ "$ca_status" -eq 124 ] || [ "$ca_status" -eq 137 ]; then
    echo "$ca_label 在 ${ca_timeout} 秒内未完成签发，详情见 $acme_log。"
  else
    echo "$ca_label 签发失败，详情见 $acme_log。"
  fi
  return 10
fi

default_ca_server="$ca_server"
[ "$ca_server" = sslcom ] && default_ca_server="https://acme.ssl.com/sslcom-dv-ecc"
bash 8>&- "$acme_script" --home "$acme_home" --set-default-ca --server "$default_ca_server" >> "$acme_log" 2>&1 || true
atomic_text_file "$HOME/agsbx/acme_ca" "$default_ca_server" || return 1
echo "$ca_label 签发成功。"
unset zerossl_eab_kid zerossl_eab_hmac
identifier="${identifiers[0]}"
if ! recover_acme_certificate "$identifier" "$source" "${identifiers[@]}"; then
  echo "错误：CA 已完成签发，但本地证书安装或校验失败；已保留 ACME 工作目录，请勿卸载重装。详情见 $acme_log"
  return 1
fi
unset CF_Token CF_Key CF_Email CF_Account_ID CF_Zone_ID
tls_cert_source="ACME 申请成功（$ca_label）"
}
setup_tls_certificate(){
  local reuse_cert reuse_key reuse_identifier wanted wanted_type mode_hint dns_requested=no reuse_allowed=yes acme_requested=no choose_status retry_choice index
  local -a wanted_identifiers
  if [ "$tls_cert_ready" = yes ]; then
    [ -s "$tls_cert_file" ] && [ -s "$tls_key_file" ] || {
      echo "错误：TLS 就绪标记与证书文件不一致，已停止生成配置。"
      return 1
    }
    if [ "$sub" = yes ] && ! { cert_trusted "$(cat "$HOME/agsbx/cert_mode" 2>/dev/null)" \
      && validate_public_certificate "$tls_cert_file" "$tls_key_file" "$(cat "$HOME/agsbx/cert_identifier" 2>/dev/null)"; }; then
      tls_cert_ready=no
    else
      if [ "${tls_caddy_reuse_notice_shown:-no}" != yes ] \
        && [ "$(cat "$HOME/agsbx/cert_mode" 2>/dev/null)" = caddy ]; then
        echo "TLS证书模式：复用 Caddy(naive) 已签发的真实证书"
        tls_caddy_reuse_notice_shown=yes
      fi
      return 0
    fi
  fi
  # Caddy 切换签发者后存储路径可能改变，先接回已签出的有效证书。
  if [ -s "$HOME/agsbx/Caddyfile" ] && [ -s "$HOME/agsbx/naive_domain" ]; then
    reuse_identifier=$(cat "$HOME/agsbx/naive_domain")
    if ! recover_caddy_certificate "$reuse_identifier"; then
      echo "错误：Caddy 证书尚未就绪；请先执行 agsbx cert，保留账户和证书存储。"
      return 1
    fi
  fi
  # Caddy 内置 ACME 仍保持最高优先级；新进程复用磁盘上的既有证书时重新校验一次，
  # 同一进程内刚由 installcaddy 校验通过的证书则由 tls_cert_ready 直接复用。
  if [ "$(cat "$HOME/agsbx/cert_mode" 2>/dev/null)" = caddy ]; then
    reuse_cert=$(cat "$HOME/agsbx/cert_file_path" 2>/dev/null)
    reuse_key=$(cat "$HOME/agsbx/key_file_path" 2>/dev/null)
    reuse_identifier=$(cat "$HOME/agsbx/cert_identifier" 2>/dev/null)
    [ -n "$reuse_identifier" ] || reuse_identifier=$(cat "$HOME/agsbx/naive_domain" 2>/dev/null)
    if [ -n "$reuse_identifier" ] && validate_certificate_bundle "$reuse_cert" "$reuse_key" caddy "$reuse_identifier" \
      && { [ "$sub" != yes ] || validate_public_certificate "$reuse_cert" "$reuse_key" "$reuse_identifier"; }; then
      tls_cert_file="$reuse_cert"
      tls_key_file="$reuse_key"
      record_cert_source caddy "$reuse_identifier" && record_tls_cert_paths "$reuse_cert" "$reuse_key" \
        && atomic_text_file "$HOME/agsbx/sni.txt" "$reuse_identifier" && write_cert_fingerprint || return 1
      echo "TLS证书模式：复用 Caddy(naive) 已签发的真实证书"
      tls_caddy_reuse_notice_shown=yes
      show_tls_cert_summary "复用 Caddy(naive) 已签发证书" "$(cat "$HOME/agsbx/naive_domain" 2>/dev/null)"
      tls_cert_ready=yes
      return 0
    fi
    if [ "$rep_mode" = yes ] && [ "$sub" != yes ]; then
      echo "错误：rep 保留的 Caddy 证书未通过有效期、SAN 或私钥匹配校验。"
      echo "请先执行 agsbx cert 维护已有证书；保留 Caddy 账户和存储，不要卸载重装。"
      return 1
    fi
  fi
  # 订阅优先复用已有 CA；GUI 中的申请/导入方案仅在没有可复用 CA 时生效。
  if [ "$sub" = yes ] && reuse_existing_trusted_certificate '' && write_cert_fingerprint; then
    echo "TLS证书模式：订阅与节点复用已有公信 CA 证书"
    show_tls_cert_summary "$tls_cert_source" "$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)"
    tls_cert_ready=yes
    return 0
  fi
  # 调用位置已经确认需要 TLS；协议标志在装配过程中会变成展示名称，不能据此跳过证书。
  if ! command -v openssl >/dev/null 2>&1; then
    echo "错误：系统未安装 openssl，无法准备 TLS 证书。"
    echo "请先安装 openssl 后重试：apt install openssl 或 yum install openssl"
    exit 1
  fi
  # 显式导入的证书优先于独立 acme.sh 证书；缺一项或校验失败时直接终止，避免悄悄换成其他证书。
  if [ -n "$certcrt" ] || [ -n "$certkey" ]; then
    if setup_external_certificate && write_cert_fingerprint; then
      echo "TLS证书模式：外部导入的受信任证书"
      show_tls_cert_summary "$tls_cert_source" "$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)"
      tls_cert_ready=yes
      return 0
    fi
    echo "错误：外部证书导入失败，终止安装。"
    exit 1
  fi
  wanted=""
  wanted_type=""
  mode_hint=$(printf '%s' "$acmemode" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
  case "$mode_hint" in
    1|ip|ip-http) wanted_type=ip ;;
    2|http|standalone|domain|3|alpn|tls-alpn|4|dns|cf|cloudflare) wanted_type=domain ;;
  esac
  case "$mode_hint" in 4|dns|cf|cloudflare) dns_requested=yes ;; esac
  case "$(printf '%s' "$certdns" | tr -d '[:space:]' | tr 'A-Z' 'a-z')" in
    cf|cloudflare) wanted_type=domain; dns_requested=yes ;;
  esac
  if [ -n "$certip" ]; then
    wanted_type=ip
    read -r -a wanted_identifiers <<< "$(printf '%s' "$certip" | tr ',' ' ')"
    if [ "${#wanted_identifiers[@]}" -lt 1 ] || [ "${#wanted_identifiers[@]}" -gt 2 ]; then
      reuse_allowed=no
    fi
    for index in "${!wanted_identifiers[@]}"; do
      wanted="${wanted_identifiers[$index]}"
      wanted=${wanted#[}
      wanted=${wanted%]}
      wanted_identifiers[$index]="$wanted"
    done
  elif [ -n "$certym" ]; then
    wanted_type=domain
    wanted=$(printf '%s' "$certym" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
    if [ "${wanted#\*.}" != "$wanted" ]; then
      if [ "$dns_requested" = yes ]; then
        wanted=${wanted#\*.}
        wanted_identifiers=("$wanted" "*.$wanted")
      else
        reuse_allowed=no
      fi
    else
      wanted_identifiers=("$wanted")
      if [ "$dns_requested" = yes ] && is_yes "$certwild"; then
        wanted_identifiers+=("*.$wanted")
      fi
    fi
  elif [ "$dns_requested" = yes ] && is_yes "$certwild"; then
    reuse_allowed=no
  fi
  if [ "$sub" != yes ] && [ "$reuse_allowed" = yes ] && reuse_existing_trusted_certificate "$wanted_type" "${wanted_identifiers[@]}" && write_cert_fingerprint; then
    echo "TLS证书模式：复用本地受信任证书"
    show_tls_cert_summary "$tls_cert_source" "$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)"
    tls_cert_ready=yes
    return 0
  fi
  if [ "$rep_mode" = yes ] && [ "$sub" != yes ] && [ "$(cat "$HOME/agsbx/cert_mode" 2>/dev/null)" = ca ]; then
    echo "错误：rep 保留的 ACME/外部受信任证书未通过复用验证。"
    echo "请先执行 agsbx cert 维护已有证书；外部证书由原签发工具更新，不要卸载重装。"
    return 1
  fi
  is_yes "$alns" && acme_requested=yes
  [ -n "$acmemode" ] && acme_requested=yes
  [ -n "$certip" ] && acme_requested=yes
  [ -n "$certym" ] && acme_requested=yes
  [ -n "$certdns" ] && acme_requested=yes
  if [ "$sub" = yes ]; then
    acme_requested=yes
    echo "订阅分享需要公信 CA 证书，未找到可复用证书，将申请 IP 或域名证书。"
    # CDN 回源已经给出了明确域名；无显式方案时默认申请此域名的 HTTP-01 证书。
    if [ -n "$cdnym" ] && [ -z "$certym" ] && [ -z "$certip" ] && [ -z "$acmemode" ]; then certym="$cdnym"; fi
  fi
  if [ "$acme_requested" = yes ]; then
    acme_force_menu=no
    while :; do
      choose_acme_ca
      choose_status=$?
      if [ "$choose_status" -eq 2 ]; then
        echo "已取消 ACME 证书申请，安装终止。"
        exit 1
      elif [ "$choose_status" -ne 0 ]; then
        if [ -t 0 ]; then
          echo "请重新选择有效的 ACME CA 机构。"
          acmeca=""
          continue
        fi
        echo "错误：无法确定 ACME CA 机构，安装终止。"
        exit 1
      fi
      choose_acme_mode "$acme_ca_selected"
      choose_status=$?
      if [ "$choose_status" -eq 2 ]; then
        echo "已取消 ACME 证书申请，安装终止。"
        exit 1
      elif [ "$choose_status" -eq 3 ]; then
        acmeca=""
        acmemode=""
        acme_force_menu=yes
        continue
      elif [ "$choose_status" -ne 0 ]; then
        if [ -t 0 ]; then
          echo "请重新选择 CA 机构与 ACME 申请方式。"
          acmeca=""
          acmemode=""
          acme_force_menu=yes
          continue
        fi
        echo "错误：无法确定 ACME 申请方式，安装终止。"
        exit 1
      fi
      if [ "$acme_ca_selected" = auto ]; then
        local -a non_interactive_cas
        local ca_candidate ca_try_status
        case "$acme_mode_selected" in
          ip|alpn)
            non_interactive_cas=(letsencrypt)
            echo "非交互环境：$acme_mode_selected 模式仅使用 Let's Encrypt。"
            ;;
          *)
            non_interactive_cas=(letsencrypt zerossl sslcom)
            echo "非交互环境按默认优先级尝试 CA：Let's Encrypt → ZeroSSL → 已配置的 SSL.com。"
            ;;
        esac
        for ca_candidate in "${non_interactive_cas[@]}"; do
          setup_acme_certificate "$acme_mode_selected" "$ca_candidate"
          ca_try_status=$?
          if [ "$ca_try_status" -eq 0 ] && write_cert_fingerprint; then
            echo "TLS证书模式：ACME 受信任证书（$ca_candidate / $acme_mode_selected）"
            show_tls_cert_summary "$tls_cert_source" "$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)"
            tls_cert_ready=yes
            return 0
          fi
          [ "$ca_try_status" -eq 10 ] || break
        done
        echo "ACME 证书申请失败；按安全策略不会自动降级为自签证书，安装终止。"
        exit 1
      fi
      if setup_acme_certificate "$acme_mode_selected" "$acme_ca_selected" && write_cert_fingerprint; then
        echo "TLS证书模式：ACME 受信任证书（$acme_ca_selected / $acme_mode_selected）"
        show_tls_cert_summary "$tls_cert_source" "$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)"
        tls_cert_ready=yes
        return 0
      fi
      echo "ACME 证书申请失败；不自动切换其他 CA，也不会降级为自签证书。"
      if [ ! -t 0 ]; then
        echo "错误：非交互运行无法重新选择 CA 或申请方式，安装终止。"
        exit 1
      fi
      echo "已返回 CA 机构选择菜单（可重新自由选择其他 CA 或申请方式，输入 0 可终止安装）。"
      acmeca=""
      acmemode=""
      acme_force_menu=yes
    done
  fi
  if setup_selfsigned_certificate; then
    echo "TLS证书模式：自签证书 ($(cat "$HOME/agsbx/sni.txt" 2>/dev/null))"
    show_tls_cert_summary "OpenSSL 自签证书可用" "$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)"
    tls_cert_ready=yes
  else
    echo "错误：TLS 证书生成失败，终止安装。"
    exit 1
  fi
}
#============================================================
# [第5.5段] Hysteria 2 端口跳跃防火墙控制函数
#   setup_port_hopping()   - 创建专属 AGSBX_HY2 自定义链并追加 DNAT 规则
#   cleanup_port_hopping() - 彻底清除专属链及其所有规则
#============================================================
remove_legacy_hopping_persistence(){
  local path content temporary
  for path in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/iptables/rules-save /etc/ip6tables/rules-save /var/lib/iptables/rules-save /var/lib/ip6tables/rules-save; do
    [ -e "$path" ] || [ -L "$path" ] || continue
    [ -f "$path" ] || continue
    if grep -q 'AGSBX_HY2' "$path"; then :
    elif [ "$?" = 1 ]; then continue
    else echo "错误：无法读取防火墙持久化文件：$path"; return 1; fi
    [ ! -L "$path" ] || { echo "错误：历史跳跃规则位于符号链接中，已保留：$path"; return 1; }
    [ "$(stat -c '%u' "$path")" = 0 ] || return 1
    content=$(awk '
      $1 == ":AGSBX_HY2" {next}
      $1 == "-A" && $2 == "AGSBX_HY2" {next}
      $0 == "-A PREROUTING -p udp -j AGSBX_HY2" {next}
      $0 == "-A PREROUTING -p udp -m udp -j AGSBX_HY2" {next}
      $0 == "-A PREROUTING -p udp -m addrtype --dst-type LOCAL -j AGSBX_HY2" {next}
      $0 == "-A PREROUTING -p udp -m udp -m addrtype --dst-type LOCAL -j AGSBX_HY2" {next}
      $0 == "-A PREROUTING -m addrtype --dst-type LOCAL -p udp -j AGSBX_HY2" {next}
      $0 == "-A PREROUTING -m addrtype --dst-type LOCAL -p udp -m udp -j AGSBX_HY2" {next}
      {for(i=1;i<NF;i++) if (($i == "-j" || $i == "-g") && $(i+1) == "AGSBX_HY2") bad=1; print}
      END {exit bad}
    ' "$path") || { echo "错误：$path 有自定义跳跃链引用，已保留文件。"; return 1; }
    temporary=$(mktemp "${path%/*}/.agsbx-firewall.XXXXXX") || return 1
    if ! cp -p -- "$path" "$temporary" || ! printf '%s\n' "$content" > "$temporary" || ! mv -f -- "$temporary" "$path"; then
      rm -f -- "$temporary"; return 1
    fi
  done
}

hopping_systemd_unit='/etc/systemd/system/agsbx-hopping.service'
hopping_systemd_marker='# AIRGOSBX_HOPPING_SERVICE_V1'

hopping_service_owned(){
  [ -f "$hopping_systemd_unit" ] && [ ! -L "$hopping_systemd_unit" ] \
    && grep -Fxq "$hopping_systemd_marker" "$hopping_systemd_unit" 2>/dev/null
}

hopping_family_command(){
  case "$1" in
    v4) printf 'iptables' ;;
    v6) printf 'ip6tables' ;;
    *) return 1 ;;
  esac
}

hopping_family_marker_path(){
  case "$1" in
    v4|v6) printf '%s/agsbx/hopping_managed_%s' "$HOME" "$1" ;;
    *) return 1 ;;
  esac
}

hopping_family_marker_value(){
  case "$1" in
    v4) printf 'AIRGOSBX_HOPPING_V2_IPV4' ;;
    v6) printf 'AIRGOSBX_HOPPING_V2_IPV6' ;;
    *) return 1 ;;
  esac
}

hopping_family_has_explicit_marker(){
  local family="$1" path expected
  path=$(hopping_family_marker_path "$family") || return 1
  expected=$(hopping_family_marker_value "$family") || return 1
  [ -f "$path" ] && [ ! -L "$path" ] \
    && [ "$(stat -c '%u' "$path" 2>/dev/null)" = 0 ] \
    && [ "$(cat "$path" 2>/dev/null)" = "$expected" ]
}

hopping_has_legacy_only_markers(){
  [ ! -e "$HOME/agsbx/hopping_managed_v4" ] && [ ! -e "$HOME/agsbx/hopping_managed_v6" ] \
    && { { [ -f "$HOME/agsbx/hopping_managed" ] && [ ! -L "$HOME/agsbx/hopping_managed" ] \
      && [ "$(cat "$HOME/agsbx/hopping_managed" 2>/dev/null)" = AIRGOSBX_HOPPING_V1 ]; } \
      || [ -s "$HOME/agsbx/shyjpt" ] || [ -s "$HOME/agsbx/xhyjpt" ]; }
}

hopping_any_managed_marker_exists(){
  [ -f "$HOME/agsbx/hopping_managed_v4" ] || [ -f "$HOME/agsbx/hopping_managed_v6" ] \
    || [ -f "$HOME/agsbx/hopping_managed" ] || [ -s "$HOME/agsbx/shyjpt" ] || [ -s "$HOME/agsbx/xhyjpt" ]
}

# 核对 AGSBX_HY2 链内规则与所有引用该链的 PREROUTING 规则均符合本脚本格式，避免误清空外部同名链。
hopping_chain_rules_match_managed(){
  local command="$1" chain_rules nat_rules
  chain_rules=$("$command" -t nat -S AGSBX_HY2 2>/dev/null) || return 1
  nat_rules=$("$command" -t nat -S 2>/dev/null) || return 1
  printf '%s\n' "$chain_rules" | awk '
    $0 == "-N AGSBX_HY2" {next}
    $0 ~ /^-A AGSBX_HY2 -p udp (-m udp )?--dport [0-9]+(:[0-9]+)? -j DNAT --to-destination :[0-9]+$/ {next}
    {bad=1}
    END {exit bad}
  ' || return 1
  printf '%s\n' "$nat_rules" | awk '
    {
      refs=0
      for (i=1; i<NF; i++) {
        if (($i == "-j" || $i == "-g") && $(i+1) == "AGSBX_HY2") refs=1
      }
      if (!refs) next
      if ($0 == "-A PREROUTING -p udp -j AGSBX_HY2") next
      if ($0 == "-A PREROUTING -p udp -m udp -j AGSBX_HY2") next
      if ($0 == "-A PREROUTING -p udp -m addrtype --dst-type LOCAL -j AGSBX_HY2") next
      if ($0 == "-A PREROUTING -p udp -m udp -m addrtype --dst-type LOCAL -j AGSBX_HY2") next
      if ($0 == "-A PREROUTING -m addrtype --dst-type LOCAL -p udp -j AGSBX_HY2") next
      if ($0 == "-A PREROUTING -m addrtype --dst-type LOCAL -p udp -m udp -j AGSBX_HY2") next
      bad=1
    }
    END {exit bad}
  '
}

# 按协议族独立判定归属：优先认本族 v2 标记；仅当双族均无 v2 标记且存在旧版标记时，才结合链内容核对旧版归属。
hopping_family_is_owned(){
  local family="$1" command
  command=$(hopping_family_command "$family") || return 1
  if hopping_family_has_explicit_marker "$family"; then
    return 0
  fi
  if hopping_has_legacy_only_markers; then
    if command -v "$command" >/dev/null 2>&1 && "$command" -t nat -S AGSBX_HY2 >/dev/null 2>&1; then
      hopping_chain_rules_match_managed "$command" || return 1
    fi
    return 0
  fi
  return 1
}

hopping_remove_prerouting_jumps(){
  local command="$1"
  while "$command" -t nat -C PREROUTING -p udp -m addrtype --dst-type LOCAL -j AGSBX_HY2 >/dev/null 2>&1; do
    "$command" -t nat -D PREROUTING -p udp -m addrtype --dst-type LOCAL -j AGSBX_HY2 || return 1
  done
  while "$command" -t nat -C PREROUTING -m addrtype --dst-type LOCAL -p udp -j AGSBX_HY2 >/dev/null 2>&1; do
    "$command" -t nat -D PREROUTING -m addrtype --dst-type LOCAL -p udp -j AGSBX_HY2 || return 1
  done
  while "$command" -t nat -C PREROUTING -p udp -j AGSBX_HY2 >/dev/null 2>&1; do
    "$command" -t nat -D PREROUTING -p udp -j AGSBX_HY2 || return 1
  done
}

# 仅撤回单次 setup_port_hopping 调用新增的规则、跳转、新建链与新建标记。
hopping_rollback_round_changes(){
  local ipt_ports="$1" target_port="$2" rules_list="$3" jumps_list="$4" chains_list="$5" markers_list="$6"
  local rb_fam rb_cmd rb_marker
  for rb_fam in $rules_list; do
    rb_cmd=$(hopping_family_command "$rb_fam") || continue
    "$rb_cmd" -t nat -D AGSBX_HY2 -p udp --dport "$ipt_ports" -j DNAT --to-destination ":$target_port" >/dev/null 2>&1 || true
  done
  for rb_fam in $jumps_list; do
    rb_cmd=$(hopping_family_command "$rb_fam") || continue
    "$rb_cmd" -t nat -D PREROUTING -p udp -m addrtype --dst-type LOCAL -j AGSBX_HY2 >/dev/null 2>&1 || true
  done
  for rb_fam in $chains_list; do
    rb_cmd=$(hopping_family_command "$rb_fam") || continue
    hopping_remove_prerouting_jumps "$rb_cmd" >/dev/null 2>&1 || true
    "$rb_cmd" -t nat -F AGSBX_HY2 >/dev/null 2>&1 || true
    "$rb_cmd" -t nat -X AGSBX_HY2 >/dev/null 2>&1 || true
  done
  for rb_marker in $markers_list; do
    rm -f -- "$rb_marker" >/dev/null 2>&1 || true
  done
}

install_hopping_systemd_service(){
  local script_path="$1" tmp_unit
  if [ -e "$hopping_systemd_unit" ] || [ -L "$hopping_systemd_unit" ]; then
    hopping_service_owned || { echo "错误：$hopping_systemd_unit 已被外部占用，拒绝覆盖。"; return 1; }
  fi
  tmp_unit=$(mktemp /etc/systemd/system/.agsbx-hopping.XXXXXX) || return 1
  if ! cat > "$tmp_unit" <<EOF
$hopping_systemd_marker
[Unit]
Description=Airgosbx Hysteria2 Port Hopping Rules
After=network.target network-online.target
Wants=network-online.target
Before=xr.service sb.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash "$script_path" __restore_hops
[Install]
WantedBy=multi-user.target
EOF
  then
    rm -f -- "$tmp_unit"
    return 1
  fi
  if ! chmod 644 "$tmp_unit" || ! mv -f -- "$tmp_unit" "$hopping_systemd_unit"; then
    rm -f -- "$tmp_unit"
    return 1
  fi
  systemctl daemon-reload >/dev/null 2>&1 || return 1
  systemctl --quiet enable agsbx-hopping.service >/dev/null 2>&1 || return 1
  remove_managed_cron AIRGOSBX_HOPPING || return 1
}

remove_hopping_systemd_service(){
  if [ -e "$hopping_systemd_unit" ] || [ -L "$hopping_systemd_unit" ]; then
    hopping_service_owned || { echo "错误：$hopping_systemd_unit 归属不明，拒绝删除。"; return 1; }
    if pidof systemd >/dev/null 2>&1; then
      systemctl --quiet disable agsbx-hopping.service >/dev/null 2>&1 || true
    fi
    rm -f -- "$hopping_systemd_unit" || return 1
    if pidof systemd >/dev/null 2>&1; then
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
  fi
}

setup_port_hopping(){
  local hop_ports="$1" target_port="$2" command path family marker_path marker_value
  local init_this_call=no ipt_ports script_path family_existed
  local -a families=() created_chains=() created_markers=() added_jumps=() added_rules=()
  local existed_v4=no existed_v6=no
  [ -n "$hop_ports" ] || return 0
  hop_ports=${hop_ports//:/-}
  xray_range_valid "$hop_ports" 1 65535 && valid_port "$target_port" || return 1
  ipt_ports="${hop_ports//-/:}"
  hopping_check_external_udp_conflict "$hop_ports" "$target_port" "Hysteria2 跳跃端口" || return 1
  command -v iptables >/dev/null 2>&1 || { echo "错误：跳跃规则需要 iptables。"; return 1; }
  families+=(v4)
  if command -v ip6tables >/dev/null 2>&1; then
    families+=(v6)
  elif [ -n "$v6" ]; then
    echo "错误：IPv6 跳跃规则需要 ip6tables。"
    return 1
  fi

  [ -n "$HOPPING_INITED" ] || init_this_call=yes

  # 写入任何防火墙规则前，一次性预检全部协议族、addrtype 支持与持久化归属。
  if [ "$init_this_call" = yes ]; then
    if ! hopping_any_managed_marker_exists; then
      for path in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/iptables/rules-save /etc/ip6tables/rules-save /var/lib/iptables/rules-save /var/lib/ip6tables/rules-save; do
        if [ -f "$path" ] && grep -q 'AGSBX_HY2' "$path"; then
          echo "错误：发现归属不明的历史跳跃规则，请先核对：$path"
          return 1
        fi
      done
    fi
    if [ "${HOPPING_RESTORE_ONLY:-no}" != yes ] && pidof systemd >/dev/null 2>&1 && is_root; then
      if [ -e "$hopping_systemd_unit" ] || [ -L "$hopping_systemd_unit" ]; then
        hopping_service_owned || { echo "错误：$hopping_systemd_unit 已被外部占用，未修改防火墙规则。"; return 1; }
      fi
    fi
    for family in "${families[@]}"; do
      command=$(hopping_family_command "$family") || return 1
      "$command" -t nat -S >/dev/null 2>&1 || { echo "错误：无法访问 $command nat 表，未修改防火墙规则。"; return 1; }
      if ! "$command" -m addrtype --help >/dev/null 2>&1; then
        echo "错误：$command 不支持 addrtype 扩展（-m addrtype --dst-type LOCAL），拒绝套用无目的范围限制的跳跃规则。"
        return 1
      fi
      if "$command" -t nat -S AGSBX_HY2 >/dev/null 2>&1; then
        if ! hopping_family_is_owned "$family" || ! hopping_chain_rules_match_managed "$command"; then
          echo "错误：检测到归属不明或含外部规则的 $command AGSBX_HY2 链，未修改任何防火墙规则。"
          return 1
        fi
        if [ "$family" = v4 ]; then existed_v4=yes; else existed_v6=yes; fi
      fi
    done
  else
    for family in "${families[@]}"; do
      command=$(hopping_family_command "$family") || return 1
      if ! hopping_family_has_explicit_marker "$family" || ! "$command" -t nat -S AGSBX_HY2 >/dev/null 2>&1; then
        echo "错误：本轮跳跃链状态异常（$command），拒绝追加规则。"
        return 1
      fi
    done
  fi

  for family in "${families[@]}"; do
    command=$(hopping_family_command "$family") || { hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"; return 1; }
    marker_path=$(hopping_family_marker_path "$family") || { hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"; return 1; }
    marker_value=$(hopping_family_marker_value "$family") || { hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"; return 1; }
    if [ "$init_this_call" = yes ]; then
      [ "$family" = v4 ] && family_existed="$existed_v4" || family_existed="$existed_v6"
      if [ "$family_existed" = yes ]; then
        "$command" -t nat -F AGSBX_HY2 || { hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"; return 1; }
      else
        "$command" -t nat -N AGSBX_HY2 || { hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"; return 1; }
        created_chains+=("$family")
      fi
      if ! hopping_family_has_explicit_marker "$family"; then
        atomic_text_file "$marker_path" "$marker_value" || { hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"; return 1; }
        created_markers+=("$marker_path")
      fi
      if ! "$command" -t nat -C PREROUTING -p udp -m addrtype --dst-type LOCAL -j AGSBX_HY2 >/dev/null 2>&1; then
        if ! "$command" -t nat -I PREROUTING -p udp -m addrtype --dst-type LOCAL -j AGSBX_HY2 >/dev/null 2>&1; then
          hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"
          echo "错误：$command 内核缺少 xt_addrtype 支持（无法套用 -m addrtype --dst-type LOCAL），已撤回本轮跳跃规则，拒绝回退为无目的范围限制规则。"
          return 1
        fi
        added_jumps+=("$family")
      fi
      # 升级旧部署时移除旧版无 --dst-type LOCAL 限定的 PREROUTING 跳转。
      while "$command" -t nat -C PREROUTING -p udp -j AGSBX_HY2 >/dev/null 2>&1; do
        "$command" -t nat -D PREROUTING -p udp -j AGSBX_HY2 || { hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"; return 1; }
      done
    fi
    if ! "$command" -t nat -A AGSBX_HY2 -p udp --dport "$ipt_ports" -j DNAT --to-destination ":$target_port" \
      || ! "$command" -t nat -C AGSBX_HY2 -p udp --dport "$ipt_ports" -j DNAT --to-destination ":$target_port" >/dev/null 2>&1; then
      hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"
      return 1
    fi
    added_rules+=("$family")
  done

  if ! atomic_text_file "$HOME/agsbx/hopping_managed" AIRGOSBX_HOPPING_V2; then
    hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"
    return 1
  fi
  if [ "${HOPPING_RESTORE_ONLY:-no}" != yes ]; then
    if ! remove_legacy_hopping_persistence; then
      hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"
      return 1
    fi
    script_path=$(managed_script_path) || { hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"; return 1; }
    if pidof systemd >/dev/null 2>&1 && is_root; then
      install_hopping_systemd_service "$script_path" || { hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"; return 1; }
    else
      write_managed_cron AIRGOSBX_HOPPING "@reboot /bin/bash $script_path __restore_hops" || { hopping_rollback_round_changes "$ipt_ports" "$target_port" "${added_rules[*]}" "${added_jumps[*]}" "${created_chains[*]}" "${created_markers[*]}"; return 1; }
    fi
  fi
  HOPPING_INITED=yes
  echo "Hysteria2 跳跃规则已确认：$hop_ports -> $target_port（限定本机目的流量 LOCAL）"
}

cleanup_port_hopping(){
  local family command marker_path
  local explicit_v4=no explicit_v6=no legacy_only=no owned_service=no has_any_marker=no
  hopping_family_has_explicit_marker v4 && explicit_v4=yes
  hopping_family_has_explicit_marker v6 && explicit_v6=yes
  hopping_has_legacy_only_markers && legacy_only=yes
  hopping_service_owned && owned_service=yes
  hopping_any_managed_marker_exists && has_any_marker=yes
  if [ "$explicit_v4" = no ] && [ "$explicit_v6" = no ] && [ "$legacy_only" = no ] \
    && [ "$owned_service" = no ] && [ "$has_any_marker" = no ]; then
    return 0
  fi
  # 先核对持久化服务归属，避免先清防火墙再因外部同名服务失败。
  if [ -e "$hopping_systemd_unit" ] || [ -L "$hopping_systemd_unit" ]; then
    hopping_service_owned || { echo "错误：$hopping_systemd_unit 归属不明，拒绝清理跳跃规则。"; return 1; }
  fi
  for family in v4 v6; do
    local family_explicit=no
    [ "$family" = v4 ] && family_explicit="$explicit_v4" || family_explicit="$explicit_v6"
    if [ "$family_explicit" != yes ] && [ "$legacy_only" != yes ]; then
      continue
    fi
    command=$(hopping_family_command "$family") || return 1
    marker_path=$(hopping_family_marker_path "$family") || return 1
    if ! command -v "$command" >/dev/null 2>&1; then
      if [ "$family_explicit" = yes ] || [ "$family" = v4 ]; then
        echo "错误：无法清理 $family 跳跃规则，缺少 $command，已保留归属标记。"
        return 1
      fi
      continue
    fi
    "$command" -t nat -S >/dev/null 2>&1 || { echo "错误：无法读取 $command nat 表，已保留归属标记。"; return 1; }
    if "$command" -t nat -S AGSBX_HY2 >/dev/null 2>&1; then
      if ! hopping_chain_rules_match_managed "$command"; then
        echo "错误：$command AGSBX_HY2 链包含非受管规则或外部引用，已停止清理并保留归属标记。"
        return 1
      fi
      hopping_remove_prerouting_jumps "$command" || return 1
      "$command" -t nat -F AGSBX_HY2 && "$command" -t nat -X AGSBX_HY2 || return 1
      if "$command" -t nat -S AGSBX_HY2 >/dev/null 2>&1; then
        echo "错误：$command AGSBX_HY2 链未能确认删除，已保留归属标记。"
        return 1
      fi
    fi
    rm -f -- "$marker_path" || return 1
  done
  remove_hopping_systemd_service || return 1
  remove_managed_cron AIRGOSBX_HOPPING || return 1
  remove_legacy_hopping_persistence || return 1
  unset HOPPING_INITED
  rm -f -- "$HOME/agsbx/hopping_managed"
}
# XDNS 固定 TXT、MTU=80；8字节会话标识和填充经 base32 编码后仍须容纳域名。
parse_xdns_resolver(){
  local endpoint="$1" part compact
  local -a octets
  xdns_resolver_host='' xdns_resolver_port=''
  if [[ "$endpoint" =~ ^\[([0-9A-Fa-f:]+)\]:([0-9]{1,5})$ ]]; then
    xdns_resolver_host=${BASH_REMATCH[1]}; xdns_resolver_port=${BASH_REMATCH[2]}
    compact="$xdns_resolver_host"
    case "$compact" in *:::*|*::*::*) return 1 ;; esac
    case "$compact" in :*) [[ "$compact" = ::* ]] || return 1 ;; esac
    case "$compact" in *:) [[ "$compact" = *:: ]] || return 1 ;; esac
    if [[ "$compact" = *::* ]]; then
      compact=${compact/::/:}; compact=${compact#:}; compact=${compact%:}
      IFS=: read -r -a octets <<< "$compact"
      [ "${#octets[@]}" -le 7 ] || return 1
    else
      case "$compact" in :*|*:) return 1 ;; esac
      IFS=: read -r -a octets <<< "$compact"
      [ "${#octets[@]}" -eq 8 ] || return 1
    fi
    for part in "${octets[@]}"; do [[ "$part" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1; done
  elif [[ "$endpoint" =~ ^([0-9.]+):([0-9]{1,5})$ ]]; then
    xdns_resolver_host=${BASH_REMATCH[1]}; xdns_resolver_port=${BASH_REMATCH[2]}
    valid_ipv4 "$xdns_resolver_host" || return 1
    IFS=. read -r -a octets <<< "$xdns_resolver_host"
    for part in "${octets[@]}"; do [[ "$part" =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1; done
    [[ "$xdns_resolver_host" != *. ]] || return 1
  else return 1
  fi
  valid_port "$xdns_resolver_port" || return 1
  xdns_resolver_port=$((10#$xdns_resolver_port))
}

require_xray_special_version(){
  local version
  version=$("$1" version 2>/dev/null | awk '/^Xray/{print $2; exit}')
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ "$(vercmp "$version" 26.7.28)" != lt ] \
    || { echo "错误：XDNS/XICMP 配套配置要求 Xray >=26.7.28，请先更新核心。"; return 1; }
}

validate_xray_special_version(){
  # 仅限制新版配套配置，旧部署仍可按原版本回滚。
  if grep -Eq 'agsbx-profile-x(dns|icmp)-v1' "$2"; then require_xray_special_version "$1" || return 1; fi
  if grep -Fq 'agsbx-profile-xdrive-v1' "$2"; then require_xray_xdrive_support "$1" || return 1; fi
  return 0
}

# XDRIVE 于 2026-09-19 合并；v26.9.9 尚不支持，不能用日期版本号猜测能力。
# 官方字段依据：https://github.com/XTLS/Xray-core/pull/6748
# 最小配置的 -test 在 server.Start 前退出，不启动存储后端、不创建目录或联网。
require_xray_xdrive_support(){
  # 空目录覆盖环境中的配置目录，确保探测只加载这份无凭据配置。
  env 'xray.location.confdir=' "$1" run -test -c stdin: >/dev/null 2>&1 <<'EOF' && return 0
{
  "log": {"loglevel": "none"},
  "inbounds": [{
    "listen": "127.0.0.1", "port": 1, "protocol": "vless",
    "settings": {"clients": [{"id": "00000000-0000-4000-8000-000000000001"}], "decryption": "none"},
    "streamSettings": {"network": "xdrive", "xdriveSettings": {"service": "local", "remoteFolder": "/agsbx-xdrive-capability-probe"}}
  }],
  "outbounds": [{"protocol": "freedom"}]
}
EOF
  echo "错误：此 Xray 核心未通过 XDRIVE 能力检查；需要包含官方 XDRIVE 实现的核心，v26.9.9 不支持。" >&2
  return 1
}

xdrive_private_file(){
  local target="$1" maximum="${2:-16384}" owner mode size
  [ -f "$target" ] && [ ! -L "$target" ] && [ -r "$target" ] || return 1
  owner=$(stat -c '%u' -- "$target" 2>/dev/null) && [ "$owner" = "$EUID" ] || return 1
  mode=$(stat -c '%a' -- "$target" 2>/dev/null) || return 1
  case "$mode" in 400|600) ;; *) return 1 ;; esac
  size=$(stat -c '%s' -- "$target" 2>/dev/null) || return 1
  [[ "$size" =~ ^[0-9]+$ ]] && [ "$size" -gt 0 ] && [ "$size" -le "$maximum" ]
}

validate_xdrive_inputs(){
  local extra field
  # 已发布的 v26.9.9 不含此功能；缺核心时提前停止，避免默认下载后才发现不兼容。
  [ -x "$HOME/agsbx/xray" ] || {
    echo "错误：XDRIVE 需要先在 $HOME/agsbx/xray 准备支持该功能的核心与部署依赖，再用完整参数执行 rep；不自动下载开发版核心。"
    return 1
  }
  require_xray_xdrive_support "$HOME/agsbx/xray" || return 1
  xdriveservice=${xdriveservice:-'Google Drive'}
  xdrive_client_id='' xdrive_client_secret='' xdrive_refresh_token=''
  valid_plain_text "${xdrivefolder:-}" 2048 && [ -n "${xdrivefolder:-}" ] \
    || { echo "错误：XDRIVE 必须提供不含控制字符的 xdrivefolder。"; return 1; }
  case "$xdriveservice" in
    'Google Drive')
      [[ "$xdrivefolder" =~ ^[A-Za-z0-9_-]{1,256}$ ]] \
        || { echo "错误：Google Drive 的 xdrivefolder 必须是文件夹 ID，不是名称或 URL。"; return 1; }
      [ -z "${xdriveclientfolder:-}" ] || { echo "错误：xdriveclientfolder 仅适用于 local 后端。"; return 1; }
      valid_plain_text "${xdriveauthfile:-}" 4096 || { echo "错误：xdriveauthfile 路径太长或包含控制字符。"; return 1; }
      case "${xdriveauthfile:-}" in /*) ;; *) echo "错误：请用 xdriveauthfile 指定 VPS 上凭据文件的绝对路径。"; return 1 ;; esac
      xdrive_private_file "$xdriveauthfile" \
        || { echo "错误：XDRIVE 凭据文件须为当前用户所有、权限 600 或 400 的非链接普通文件，大小不超过 16 KiB。"; return 1; }
      # 先拒绝 NUL/非 ASCII 字节，避免 Bash read 丢弃 NUL 后悄悄改变凭据。
      [ "$(LC_ALL=C tr -d '\012\040-\176' < "$xdriveauthfile" | wc -c)" -eq 0 ] \
        || { echo "错误：XDRIVE 凭据文件只接受 ASCII 文本及 LF 换行。"; return 1; }
      if ! {
        IFS= read -r xdrive_client_id && IFS= read -r xdrive_client_secret \
          && { IFS= read -r xdrive_refresh_token || [ -n "$xdrive_refresh_token" ]; } \
          && ! { IFS= read -r extra || [ -n "$extra" ]; }
      } < "$xdriveauthfile"; then
        echo "错误：XDRIVE 凭据文件必须恰有三行，依次为 ClientID、ClientSecret、RefreshToken。"
        return 1
      fi
      for field in xdrive_client_id xdrive_client_secret xdrive_refresh_token; do
        [ -n "${!field}" ] && valid_plain_text "${!field}" 4096 \
          && [[ "${!field}" != *[[:space:]]* ]] \
          || { echo "错误：XDRIVE 三项凭据均须非空、不含空白且每项不超过 4096 字符。"; return 1; }
      done
      ;;
    local)
      [ -z "${xdriveauthfile:-}" ] || { echo "错误：local 后端不使用 xdriveauthfile。"; return 1; }
      xdriveclientfolder=${xdriveclientfolder:-$xdrivefolder}
      local norm_path real_path home_clean agsbx_clean websbx_clean
      for field in xdrivefolder xdriveclientfolder; do
        valid_plain_text "${!field}" 2048 || return 1
        case "${!field}" in /*) ;; *) echo "错误：local 的两端目录均须使用绝对路径。"; return 1 ;; esac
        case "${!field}" in /|*//*|*/../*|*/./*|*/..|*/.) echo "错误：local 须使用独立的数据目录，不能指向根目录或含重复斜杠、. / .. 路径段。"; return 1 ;; esac
      done
      # 校验 VPS 端目录：排除 systemd PrivateTmp=true 隔离区、ProtectSystem=full 只读区、系统虚拟目录与 Airgosbx 清理目录。
      norm_path="${xdrivefolder%/}"
      if [ -e "$norm_path" ] && [ ! -d "$norm_path" ]; then
        echo "错误：XDRIVE local 路径已存在且不是目录：$norm_path"; return 1
      fi
      real_path="$norm_path"
      if command -v readlink >/dev/null 2>&1; then
        real_path=$(readlink -m -- "$norm_path" 2>/dev/null || readlink -f -- "$norm_path" 2>/dev/null || printf '%s' "$norm_path")
      fi
      real_path="${real_path%/}"
      home_clean="${HOME%/}"
      agsbx_clean="${home_clean}/agsbx"
      websbx_clean="${home_clean}/websbx"
      local check_path
      for check_path in "$norm_path" "$real_path"; do
        case "$check_path" in
          /tmp|/tmp/*|/var/tmp|/var/tmp/*)
            echo "错误：xr.service 启用了 PrivateTmp=true，/tmp 与 /var/tmp 对服务隔离，外部同步工具无法共享数据；请改用专用持久目录（如 /var/lib/xdrive 或 /srv/xdrive）。"
            return 1 ;;
          /usr|/usr/*|/etc|/etc/*|/boot|/boot/*|/efi|/efi/*|/lib|/lib/*|/lib64|/lib64/*|/bin|/bin/*|/sbin|/sbin/*)
            echo "错误：xr.service 启用了 ProtectSystem=full，系统目录 $check_path 对服务为只读，无法用作 XDRIVE local 数据目录。"
            return 1 ;;
          /proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*)
            echo "错误：系统运行/虚拟目录 $check_path 不能用作 XDRIVE local 数据目录。"
            return 1 ;;
          "$agsbx_clean"|"$agsbx_clean"/*|"$websbx_clean"|"$websbx_clean"/*|/root/agsbx|/root/agsbx/*|/root/websbx|/root/websbx/*|"$home_clean"/.agsbx-*|"$home_clean"/.agsbx-*/*)
            echo "错误：XDRIVE local 目录 $check_path 位于 Airgosbx 部署/清理范围内，可能被 rep 或 del 影响并触发目录归属冲突，请改用独立目录。"
            return 1 ;;
        esac
      done
      ;;
    *) echo "错误：xdriveservice 仅支持 'Google Drive' 或 local，暂不支持 template。"; return 1 ;;
  esac
  return 0
}

render_xdrive_settings(){
  local folder="$1"
  printf '{"service":"%s","remoteFolder":"%s"' "$(json_escape "$xdriveservice")" "$(json_escape "$folder")"
  if [ "$xdriveservice" = 'Google Drive' ]; then
    printf ',"secrets":["%s","%s","%s"]' "$(json_escape "$xdrive_client_id")" \
      "$(json_escape "$xdrive_client_secret")" "$(json_escape "$xdrive_refresh_token")"
  fi
  printf '}'
}

render_xdrive_client(){
  case "$enkey" in mlkem768x25519plus.*) ;; *) echo "错误：XDRIVE 缺少配套 VLESS Encryption 公钥。" >&2; return 1 ;; esac
  cat <<EOF
{
  "log": {"loglevel": "none"},
  "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"auth": "noauth", "udp": true}}],
  "outbounds": [{
    "tag": "xdrive", "protocol": "vless",
    "settings": {"address": "127.0.0.1", "port": 1, "id": "$(json_escape "$uuid")", "encryption": "$(json_escape "$enkey")"},
    "streamSettings": {"network": "xdrive", "security": "none", "xdriveSettings": $1},
    "mux": {"enabled": true, "concurrency": 8}
  }]
}
EOF
}

require_xicmp_capability(){
  local key cap rest
  # 服务沿用 root 身份，不给二进制附加文件能力；容器缺少原始套接字能力时提前拒绝。
  while read -r key cap rest; do
    if [ "$key" = CapEff: ]; then
      [[ "$cap" =~ ^[0-9A-Fa-f]{8,16}$ ]] && (( (16#${cap: -8} & 8192) != 0 )) && return 0
      break
    fi
  done < /proc/self/status
  echo "错误：XICMP 需要当前运行环境提供 CAP_NET_RAW；未修改系统 Ping 设置。"
  return 1
}

restore_xicmp_state(){
  [ -e "$HOME/agsbx/xicmp_enabled" ] || return 0
  local prev_xicmp
  [ -f "$HOME/agsbx/xicmp_echo_ignore_all.prev" ] && [ ! -L "$HOME/agsbx/xicmp_echo_ignore_all.prev" ] \
    || { echo "错误：旧 XICMP 原状态记录缺失或不安全，已保留。"; return 1; }
  prev_xicmp=$(cat "$HOME/agsbx/xicmp_echo_ignore_all.prev") || return 1
  case "$prev_xicmp" in
    0|1) sysctl -w net.ipv4.icmp_echo_ignore_all="$prev_xicmp" >/dev/null 2>&1 || return 1 ;;
    *) echo "错误：XICMP 原状态记录无效，已保留。"; return 1 ;;
  esac
  rm -f "$HOME/agsbx/xicmp_enabled" "$HOME/agsbx/xicmp_echo_ignore_all.prev"
}

render_xray_special_client(){
  local kind="$1" address="$2" port=1 mtu=1350 mask domain resolver
  case "$kind" in xdns|xicmp) ;; *) return 1 ;; esac
  grep -Fq "agsbx-profile-${kind}-v1" "$HOME/agsbx/xr.json" || {
    echo "错误：旧 $kind 配置须先通过 rep 重建，不能套用新版客户端模板。" >&2; return 1;
  }
  case "$enkey" in mlkem768x25519plus.*) ;; *) echo "错误：缺少配套 VLESS Encryption 公钥。" >&2; return 1 ;; esac
  if [ "$kind" = xdns ]; then
    domain=$(cat "$HOME/agsbx/xdns_domain") && resolver=$(cat "$HOME/agsbx/xdns_resolver") || return 1
    valid_domain "$domain" && [ "${#domain}" -le 100 ] && parse_xdns_resolver "$resolver" || return 1
    address="$xdns_resolver_host"; port="$xdns_resolver_port"; mtu=80
    mask="{\"type\":\"xdns\",\"settings\":{\"resolvers\":[\"${domain}:txt+udp://${resolver}\"]}}"
  else
    valid_ip "$address" || return 1
    mask='{"type":"xicmp","settings":{"dgram":false}}'
  fi
  cat <<EOF
{
  "log": {"loglevel": "warning"},
  "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"auth": "noauth", "udp": true}}],
  "outbounds": [{
    "tag": "$kind", "protocol": "vless",
    "settings": {"address": "$(json_escape "$address")", "port": $port, "id": "$(json_escape "$uuid")", "encryption": "$(json_escape "$enkey")"},
    "streamSettings": {
      "network": "kcp", "security": "none",
      "kcpSettings": {"mtu": $mtu, "tti": 50, "uplinkCapacity": 5, "downlinkCapacity": 20, "congestion": true},
      "finalmask": {"udp": [$mask]}
    }
  }]
}
EOF
}

reality_key_value_valid(){
  local val="$1"
  [ -n "$val" ] && [ "${#val}" -ge 32 ] && [ "${#val}" -le 128 ] || return 1
  case "$val" in *[!A-Za-z0-9+/_=-]*) return 1 ;; esac
}

reality_short_id_valid(){
  local val="$1"
  [[ "$val" =~ ^[0-9a-fA-F]{2,16}$ ]] && [ "$((${#val} % 2))" -eq 0 ]
}

# 整组校验/生成 Xray 或 Sing-box 的 REALITY 密钥三件套（private_key / public_key / short_id），
# 使用加密随机源生成 short_id，三档全部解析并验证通过后再原子落盘。
ensure_reality_keypair(){
  local core="$1" dir priv_file pub_file sid_file key_pair priv pub sid any_existing=no
  case "$core" in
    xray) dir="$HOME/agsbx/xrk" ;;
    sing-box) dir="$HOME/agsbx/sbk" ;;
    *) return 1 ;;
  esac
  [ ! -L "$dir" ] || { echo "错误：REALITY 密钥目录不能是符号链接：$dir"; return 1; }
  mkdir -p -m 700 "$dir" || return 1
  chmod 700 "$dir" || return 1
  priv_file="$dir/private_key"; pub_file="$dir/public_key"; sid_file="$dir/short_id"
  local f
  for f in "$priv_file" "$pub_file" "$sid_file"; do
    if [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$f" ]; }; then
      echo "错误：REALITY 密钥文件路径异常：$f"; return 1
    fi
    [ -e "$f" ] && any_existing=yes
  done
  if [ -f "$priv_file" ] && [ -f "$pub_file" ] && [ -f "$sid_file" ]; then
    priv=$(cat "$priv_file" 2>/dev/null)
    pub=$(cat "$pub_file" 2>/dev/null)
    sid=$(cat "$sid_file" 2>/dev/null)
    if reality_key_value_valid "$priv" && reality_key_value_valid "$pub" && reality_short_id_valid "$sid"; then
      chmod 600 "$priv_file" "$pub_file" "$sid_file" || return 1
      if [ "$core" = xray ]; then
        private_key_x="$priv"; public_key_x="$pub"; short_id_x="$sid"
      else
        private_key_s="$priv"; public_key_s="$pub"; short_id_s="$sid"
      fi
      return 0
    fi
  fi
  [ "$any_existing" = no ] || echo "提示：检测到不完整或损坏的 $core REALITY 密钥组，正在重新生成完整三件套……"
  if [ "$core" = xray ]; then
    key_pair=$("$HOME/agsbx/xray" x25519 2>/dev/null) || { echo "错误：Xray x25519 密钥生成失败。"; return 1; }
    priv=$(printf '%s\n' "$key_pair" | awk -F':' 'tolower($1) ~ /private[[:space:]]*key/ {v=$2; gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); print v; exit}')
    # 兼容新版 Xray 输出 Password 与旧版输出 Public key / PublicKey。
    pub=$(printf '%s\n' "$key_pair" | awk -F':' 'tolower($1) ~ /(password|public[[:space:]]*key)/ {v=$2; gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); print v; exit}')
  else
    key_pair=$("$HOME/agsbx/sing-box" generate reality-keypair 2>/dev/null) || { echo "错误：Sing-box REALITY 密钥生成失败。"; return 1; }
    priv=$(printf '%s\n' "$key_pair" | awk -F':' 'tolower($1) ~ /private[[:space:]]*key/ {v=$2; gsub(/^[[:space:]"]+|[[:space:]"]+$/, "", v); print v; exit}')
    pub=$(printf '%s\n' "$key_pair" | awk -F':' 'tolower($1) ~ /public[[:space:]]*key/ {v=$2; gsub(/^[[:space:]"]+|[[:space:]"]+$/, "", v); print v; exit}')
  fi
  sid=$(openssl rand -hex 4 2>/dev/null | tr 'A-F' 'a-f') || sid=''
  if [ -z "$sid" ] && [ "$core" = sing-box ]; then
    sid=$("$HOME/agsbx/sing-box" generate rand --hex 4 2>/dev/null | tr 'A-F' 'a-f') || sid=''
  fi
  if ! reality_key_value_valid "$priv" || ! reality_key_value_valid "$pub" || ! reality_short_id_valid "$sid"; then
    echo "错误：$core REALITY 密钥生成或解析不完整，已停止生成配置。"
    return 1
  fi
  atomic_text_file "$priv_file" "$priv" \
    && atomic_text_file "$pub_file" "$pub" \
    && atomic_text_file "$sid_file" "$sid" \
    || { echo "错误：无法原子保存 $core REALITY 密钥组。"; return 1; }
  if [ "$(cat "$priv_file" 2>/dev/null)" != "$priv" ] \
    || [ "$(cat "$pub_file" 2>/dev/null)" != "$pub" ] \
    || [ "$(cat "$sid_file" 2>/dev/null)" != "$sid" ]; then
    echo "错误：$core REALITY 密钥组回读校验不一致。"; return 1
  fi
  if [ "$core" = xray ]; then
    private_key_x="$priv"; public_key_x="$pub"; short_id_x="$sid"
  else
    private_key_s="$priv"; public_key_s="$pub"; short_id_s="$sid"
  fi
}

installxray(){
section "启用 Xray 内核"
mkdir -p "$HOME/agsbx/xrk"
if [ ! -e "$HOME/agsbx/xray" ]; then
upxray || return 1
fi
[ -x "$HOME/agsbx/xray" ] || { echo "错误：Xray 内核不存在或不可执行。"; return 1; }
local xray_version
xray_version=$("$HOME/agsbx/xray" version 2>/dev/null | awk '/^Xray/{print $2}')
[[ "$xray_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ "$(vercmp "$xray_version" 26.3.27)" != lt ] \
  || { echo "错误：当前配置需要 Xray 26.3.27 或更新版本；请先更新核心。"; return 1; }
if [ "$xdns" = yes ] || [ "$xicp" = yes ]; then require_xray_special_version "$HOME/agsbx/xray" || return 1; fi
[ "$xdrp" != yes ] || require_xray_xdrive_support "$HOME/agsbx/xray" || return 1
# 兼容旧脚本遗留状态；新版 XICMP 会识别系统 Echo，无需关闭全局 Ping。
restore_xicmp_state || return 1
if [ "$xdrp" = yes ]; then
  [ ! -L "$HOME/agsbx/xr.json" ] && { [ ! -e "$HOME/agsbx/xr.json" ] || [ -f "$HOME/agsbx/xr.json" ]; } \
    || { echo "错误：XDRIVE 的 Xray 配置路径不是安全的普通文件。"; return 1; }
  [ ! -e "$HOME/agsbx/xr.json" ] || chmod 600 "$HOME/agsbx/xr.json" || return 1
fi
cat > "$HOME/agsbx/xr.json" <<EOF
{
  "log": {
  "loglevel": "none"
  },
  "inbounds": [
EOF
insuuid || return 1
if [ -n "$xhp" ] || [ -n "$vlp" ]; then
if [ -z "$ym_vl_re" ]; then
ym_vl_re=$(get_reality_domain)
fi
atomic_text_file "$HOME/agsbx/ym_vl_re" "$ym_vl_re" || return 1
echo "Reality域名：$ym_vl_re"
ensure_reality_keypair xray || return 1
fi
if [ -n "$xhp" ] || [ -n "$vlp" ] || [ -n "$vxp" ] || [ -n "$vwp" ] || [ "$xvcdn" = yes ] || [ "$xvargo" = yes ] || [ "$xdns" = yes ] || [ "$xicp" = yes ] || [ "$xdrp" = yes ]; then
[ ! -L "$HOME/agsbx/xrk/dekey" ] && [ ! -L "$HOME/agsbx/xrk/enkey" ] || { echo "错误：ENC 密钥文件不能是符号链接。"; return 1; }
if [ ! -e "$HOME/agsbx/xrk/dekey" ] && [ ! -e "$HOME/agsbx/xrk/enkey" ]; then
vlkey=$("$HOME/agsbx/xray" vlessenc) || { echo "错误：无法生成 VLESS Encryption 密钥。"; return 1; }
dekey=$(echo "$vlkey" | grep '"decryption":' | sed -n '2p' | cut -d' ' -f2- | tr -d '"')
enkey=$(echo "$vlkey" | grep '"encryption":' | sed -n '2p' | cut -d' ' -f2- | tr -d '"')
case "$dekey:$enkey" in mlkem768x25519plus.*:mlkem768x25519plus.*) ;; *) echo "错误：核心输出的 ENC 密钥格式无法识别。"; return 1 ;; esac
printf '%s\n' "$dekey" > "$HOME/agsbx/xrk/dekey" && printf '%s\n' "$enkey" > "$HOME/agsbx/xrk/enkey" || return 1
fi
dekey=$(cat "$HOME/agsbx/xrk/dekey") && enkey=$(cat "$HOME/agsbx/xrk/enkey") || return 1
case "$dekey:$enkey" in mlkem768x25519plus.*:mlkem768x25519plus.*) ;; *) echo "错误：现有 ENC 密钥不完整，已停止生成配置。"; return 1 ;; esac
chmod 600 "$HOME/agsbx/xrk/dekey" "$HOME/agsbx/xrk/enkey" || return 1
fi

if [ -n "$xhp" ]; then
xhp=xhpt
port_xh=$(init_port "$port_xh" port_xh) || return 1
prepare_xray_profile xh || return 1
local path_xh
path_xh=$(transport_path xh) && [ -n "$path_xh" ] || { echo "错误：无法读取 xh 传输路径。"; return 1; }
echo "VLESS Encryption＋XHTTP＋REALITY＋Vision 端口：$port_xh（extra=$xhextra，FM=$xhfm）"
cat >> "$HOME/agsbx/xr.json" <<EOF
    {
      "tag":"xhttp-reality",
      "listen": "${public_listen_address}",
      "port": ${port_xh},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "$(json_escape "$uuid")",
            "email": "agsbx-profile-xh-v2",
            "flow": "xtls-rprx-vision"
          }
        ],
        "decryption": "${dekey}"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "reality",
        "realitySettings": {
          "dest": "${ym_vl_re}:443",
          "serverNames": [
            "${ym_vl_re}"
          ],
          "privateKey": "$private_key_x",
          "shortIds": ["$short_id_x"]
        },
        "xhttpSettings": {
          "path": "$(json_escape "$path_xh")",
          "mode": "$direct_server_mode"$direct_server_extra
        }$direct_server_fm
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    },
EOF
else
xhp=xhptargo
fi
if [ -n "$vxp" ]; then
vxp=vxpt
port_vx=$(init_port "$port_vx" port_vx) || return 1
prepare_xray_profile vx || return 1
local path_vx
path_vx=$(transport_path vx) && [ -n "$path_vx" ] || { echo "错误：无法读取 vx 传输路径。"; return 1; }
echo "Vlessenc-xhttp-vision端口：$port_vx"
if [ -n "$cdnym" ]; then
atomic_text_file "$HOME/agsbx/cdnym" "$cdnym" || return 1
echo "80系CDN或者回源CDN的host域名 (确保IP已解析在CF域名)：$cdnym"
fi
cat >> "$HOME/agsbx/xr.json" <<EOF
    {
      "tag":"vless-xhttp",
      "listen": "${public_listen_address}",
      "port": ${port_vx},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "$(json_escape "$uuid")",
            "email": "agsbx-profile-vx-v2",
            "flow": "xtls-rprx-vision"
          }
        ],
        "decryption": "${dekey}"
      },
      "streamSettings": {
        "network": "xhttp",
        "xhttpSettings": {
          "path": "$(json_escape "$path_vx")",
          "mode": "$direct_server_mode"$direct_server_extra
        }$direct_server_fm
      },
        "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    },
EOF
else
vxp=vxptargo
fi
if [ -n "$vwp" ]; then
vwp=vwpt
port_vw=$(init_port "$port_vw" port_vw) || return 1
prepare_xray_profile vw || return 1
local path_vw
path_vw=$(transport_path vw) && [ -n "$path_vw" ] || { echo "错误：无法读取 vw 传输路径。"; return 1; }
echo "Vlessenc-ws-vision端口：$port_vw"
if [ -n "$cdnym" ]; then
atomic_text_file "$HOME/agsbx/cdnym" "$cdnym" || return 1
echo "80系CDN或者回源CDN的host域名 (确保IP已解析在CF域名)：$cdnym"
fi
cat >> "$HOME/agsbx/xr.json" <<EOF
    {
      "tag":"vless-ws",
      "listen": "${public_listen_address}",
      "port": ${port_vw},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "$(json_escape "$uuid")",
            "email": "agsbx-profile-vw-v2",
            "flow": "xtls-rprx-vision"
          }
        ],
        "decryption": "${dekey}"
      },
      "streamSettings": {
        "network": "ws",
        "wsSettings": {
          "path": "$(json_escape "$path_vw")"
        }$direct_server_fm
      },
        "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    },
EOF
else
vwp=vwptargo
fi
if [ -n "$vlp" ]; then
vlp=vlpt
port_vl_re=$(init_port "$port_vl_re" port_vl_re)
prepare_xray_profile vl || return 1
echo "VLESS Encryption＋TCP/RAW＋REALITY＋Vision 端口：$port_vl_re（FM=$vlfm）"
cat >> "$HOME/agsbx/xr.json" <<EOF
        {
            "tag":"reality-vision",
            "listen": "${public_listen_address}",
            "port": $port_vl_re,
            "protocol": "vless",
            "settings": {
                "clients": [
                    {
                        "id": "$(json_escape "$uuid")",
                        "email": "agsbx-profile-vl-v2",
                        "flow": "xtls-rprx-vision"
                    }
                ],
                "decryption": "${dekey}"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "dest": "${ym_vl_re}:443",
                    "serverNames": [
                      "${ym_vl_re}"
                    ],
                    "privateKey": "$private_key_x",
                    "shortIds": ["$short_id_x"]
                }$direct_server_fm
            },
          "sniffing": {
          "enabled": true,
          "destOverride": ["http", "tls", "quic"],
          "metadataOnly": false
      }
    },
EOF
else
vlp=vlptargo
fi
if [ "$xhyp" = yes ]; then
xhyp=xhypt
port_xhy2=$(init_port "$port_xhy2" port_xhy2)
setup_tls_certificate || return 1
prepare_xray_profile hy || return 1
[ -s "$tls_cert_file" ] && [ -s "$tls_key_file" ] || {
  echo "错误：Xray-Hysteria2 所需的 TLS 证书或私钥不可用，未写入入站。"
  return 1
}
echo "Xray-Hysteria2 端口：$port_xhy2（UDP FM=$xhyfm）"
cat >> "$HOME/agsbx/xr.json" <<EOF
    {
      "port": ${port_xhy2},
      "protocol": "hysteria",
      "tag": "hy2-xr",
      "settings": {
        "version": 2,
        "clients": [{"auth": "$(json_escape "$uuid")", "email": "agsbx-profile-hy-v2"}]
      },
      "streamSettings": {
        "network": "hysteria",
        "security": "tls",
        "tlsSettings": {
          "alpn": ["h3"],
          "certificates": [{"certificateFile": "$tls_cert_file", "keyFile": "$tls_key_file"}]
        },
        "hysteriaSettings": {"version": 2}$direct_server_fm
      }
    },
EOF
else
xhyp=xhyptargo
fi
if [ "$xdns" = yes ]; then
valid_domain "$xdnsym" && [ "${#xdnsym}" -le 100 ] && parse_xdns_resolver "$xdnsres" || return 1
atomic_text_file "$HOME/agsbx/xdns_domain" "$xdnsym" || return 1
atomic_text_file "$HOME/agsbx/xdns_resolver" "$xdnsres" || return 1
printf '%s\n' "$port_xdns" > "$HOME/agsbx/port_xdns" || return 1
echo "Vless-kcp-xdns-fm端口：$port_xdns"
cat >> "$HOME/agsbx/xr.json" <<EOF || return 1
    {
      "tag": "vless-kcp-xdns",
      "listen": "${public_listen_address}",
      "port": ${port_xdns},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "$(json_escape "$uuid")",
            "email": "agsbx-profile-xdns-v1"
          }
        ],
        "decryption": "${dekey}"
      },
      "streamSettings": {
        "network": "kcp",
        "kcpSettings": {
          "mtu": 80,
          "tti": 50,
          "uplinkCapacity": 5,
          "downlinkCapacity": 20,
          "congestion": true
        },
        "finalmask": {
          "udp": [
            {
              "type": "xdns",
              "settings": {
                "domains": ["${xdnsym}:txt"]
              }
            }
          ]
        }
      }
    },
EOF
fi
if [ "$xicp" = yes ]; then
require_xicmp_capability || return 1
echo "正在生成 XICMP 配置（不修改系统 Ping；启动结果随后检查）。"
# 字符串 "0" 在 Xray PortList 中保留一个随机端口；数值 0 会生成空列表。
# mKCP 的底层 UDP 只绑定回环，实际公网承载由 XICMP 原始套接字负责。
cat >> "$HOME/agsbx/xr.json" <<EOF || return 1
    {
      "tag": "vless-kcp-xicmp",
      "listen": "127.0.0.1",
      "port": "0",
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "$(json_escape "$uuid")",
            "email": "agsbx-profile-xicmp-v1"
          }
        ],
        "decryption": "${dekey}"
      },
      "streamSettings": {
        "network": "kcp",
        "kcpSettings": {
          "mtu": 1350,
          "tti": 50,
          "uplinkCapacity": 5,
          "downlinkCapacity": 20,
          "congestion": true
        },
        "finalmask": {
          "udp": [
            {
              "type": "xicmp",
              "settings": {}
            }
          ]
        }
      }
    },
EOF
fi
if [ "$xdrp" = yes ]; then
local xdrive_server_settings='' xdrive_client_settings='' xdrive_client_json=''
export -n xdrive_server_settings xdrive_client_settings xdrive_client_json 2>/dev/null || true
xdrive_server_settings=$(render_xdrive_settings "$xdrivefolder") || return 1
xdrive_client_settings=$(render_xdrive_settings "${xdriveclientfolder:-$xdrivefolder}") || return 1
xdrive_client_json=$(render_xdrive_client "$xdrive_client_settings") || return 1
atomic_text_file "$HOME/agsbx/xdrive-client.json" "$xdrive_client_json" || return 1
env 'xray.location.confdir=' "$HOME/agsbx/xray" run -test -c "$HOME/agsbx/xdrive-client.json" >/dev/null 2>&1 \
  || { echo "错误：核心无法解析 XDRIVE 客户端配置，已停止部署；原始错误输出已隐藏。"; return 1; }
# XDRIVE 不打开监听套接字；地址和端口仅满足 Xray 通用入站解析要求。
# 不设置 streamSettings.address/port，以免覆盖存储服务的 HTTPS 目标。
cat >> "$HOME/agsbx/xr.json" <<EOF || return 1
    {
      "tag": "vless-xdrive",
      "listen": "127.0.0.1",
      "port": 1,
      "protocol": "vless",
      "settings": {
        "clients": [{"id": "$(json_escape "$uuid")", "email": "agsbx-profile-xdrive-v1"}],
        "decryption": "${dekey}"
      },
      "streamSettings": {"network": "xdrive", "security": "none", "xdriveSettings": $xdrive_server_settings}
    },
EOF
unset xdrive_client_id xdrive_client_secret xdrive_refresh_token xdrive_server_settings xdrive_client_settings xdrive_client_json
echo "已生成 VLESS Encryption + XDRIVE 配置；不新增公网监听端口。"
fi
if [ "$xvcdn" = yes ]; then
port_xvcdn=$(init_port "$port_xvcdn" port_xvcdn) || return 1
atomic_text_file "$HOME/agsbx/cdnym" "$cdnym" || return 1
setup_tls_certificate || return 1
[ -s "$tls_cert_file" ] && [ -s "$tls_key_file" ] || return 1
prepare_xray_profile xvd || return 1
local path_xvd
path_xvd=$(transport_path xvd) && [ -n "$path_xvd" ] || { echo "错误：无法读取 xvd 传输路径。"; return 1; }
echo "VLESS Encryption＋XHTTP＋TLS＋Vision CDN 端口：$port_xvcdn（客户端模式=$direct_client_mode）"
cat >> "$HOME/agsbx/xr.json" <<EOF
    {
      "tag": "vlessenc-xhttp-cdn",
      "listen": "${public_listen_address}",
      "port": ${port_xvcdn},
      "protocol": "vless",
      "settings": {
        "clients": [{"id": "$(json_escape "$uuid")", "email": "agsbx-profile-xvd-v2", "flow": "xtls-rprx-vision"}],
        "decryption": "${dekey}"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "tls",
        "tlsSettings": {
          "alpn": ["h2", "http/1.1"],
          "certificates": [{"certificateFile": "$tls_cert_file", "keyFile": "$tls_key_file"}]
        },
        "xhttpSettings": {
          "path": "$(json_escape "$path_xvd")",
          "mode": "$direct_server_mode"$direct_server_extra
        }
      }
    },
EOF
fi
if [ "$xvargo" = yes ]; then
port_xvargo=$(init_port "$port_xvargo" port_xvargo) || return 1
prepare_xray_profile xva || return 1
local path_xva
path_xva=$(transport_path xva) && [ -n "$path_xva" ] || { echo "错误：无法读取 xva 传输路径。"; return 1; }
echo "VLESS Encryption＋XHTTP＋Vision Argo 回环端口：$port_xvargo（HTTP / packet-up）"
# 客户端到 Cloudflare 为 HTTPS；cloudflared 到同机回环端口为 HTTP。
# VLESS Encryption 保留端到端加密；本地不添加需要 cloudflared 解码的 FM。
cat >> "$HOME/agsbx/xr.json" <<EOF
    {
      "tag": "vlessenc-xhttp-argo",
      "listen": "127.0.0.1",
      "port": ${port_xvargo},
      "protocol": "vless",
      "settings": {
        "clients": [{"id": "$(json_escape "$uuid")", "email": "agsbx-profile-xva-v2", "flow": "xtls-rprx-vision"}],
        "decryption": "${dekey}"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "none",
        "xhttpSettings": {
          "path": "$(json_escape "$path_xva")",
          "mode": "packet-up"$direct_server_extra
        }
      }
    },
EOF
fi
# ------------------------------------------------------------
# 🎯 任务 H 模块 C：Xray-core TLS 卸载 Inbound 注入段
# - 功能描述：订阅使用 Trojan TLS fallback，固定回落到本机 HTTP 服务。
# - dokodemo-door 的原始连接拷贝路径不适合终止此 TLS，可能绕过响应加密。
# - 端口机制：
#   - subport (外部 HTTPS 端口，持久化于 subport.log)：供客户端从公网拉取订阅。
#   - subport_real (本地回源端口，持久化于 subport_real.log)：只监听在 127.0.0.1，防外网直连。
# - 关联映射：此处 dokodemo-door 反代的目标端口与最尾部 (L3120之后) 启动 busybox httpd 监听的真实端口强关联一致。
# ------------------------------------------------------------
if [ "$sub" = yes ] && [ "$subscription_core" = xray ]; then
subport=$(init_port "$subpt" subport.log)
subport_real=$(init_subport_real "$subport")
echo "Xray-core TLS fallback 订阅服务端口：$subport (内部回源端口：$subport_real)"
setup_tls_certificate || return 1
[ -s "$tls_cert_file" ] && [ -s "$tls_key_file" ] || return 1
local sub_tls_guard
sub_tls_guard=$(openssl rand -hex 32) || return 1
[[ "$sub_tls_guard" =~ ^[0-9a-f]{64}$ ]] || return 1
cat >> "$HOME/agsbx/xr.json" <<EOF
    {
      "tag": "sub-https-proxy",
      "listen": "${public_listen_address}",
      "port": ${subport},
      "protocol": "trojan",
      "settings": {
        "clients": [{"password": "${sub_tls_guard}", "email": "subscription-fallback-guard"}],
        "fallbacks": [{"dest": "127.0.0.1:${subport_real}", "xver": 0}]
      },
      "streamSettings": {
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {
          "alpn": [
            "http/1.1"
          ],
          "certificates": [
            {
              "certificateFile": "$tls_cert_file",
              "keyFile": "$tls_key_file"
            }
          ]
        }
      }
    },
EOF
fi
}

installsb(){
section "启用 Sing-box 内核"
local min_sb_ver="1.12.0" local_sb_ver sb_version_state sub_tls_guard
if [ ! -e "$HOME/agsbx/sing-box" ]; then
upsingbox || return 1
else
  # 1.12.0 只是最低准入门槛，不是目标下载版本；upsingbox 不传版本时始终获取最新稳定版。
  # 当前脚本生成的配置要求稳定版 Sing-box >= 1.12.0。
  # 低于门槛或版本不可识别时先升级；升级失败或升级后仍不合格则停止，不能继续生成配置。
  local_sb_ver=$("$HOME/agsbx/sing-box" version 2>/dev/null | awk '/version/{print $NF}' | tr -d 'v')
  if printf '%s' "$local_sb_ver" | grep -Eq '^[0-9]+(\.[0-9]+){2}$'; then
    sb_version_state=$(vercmp "$local_sb_ver" "$min_sb_ver")
    if [ "$sb_version_state" = lt ]; then
      echo "检测到本地已有的 Sing-box 版本为 v$local_sb_ver（低于最低合格版本 v$min_sb_ver）。"
      echo "系统正在自动执行无人值守的平滑升级，以满足 Sing-box 1.12.0+ 配置要求..."
      upsingbox || return 1
    fi
  else
    echo "无法识别本地已有的 Sing-box 版本信息。"
    echo "系统正在自动执行无人值守的平滑升级，以满足 Sing-box 1.12.0+ 配置要求..."
    upsingbox || return 1
  fi
fi
local_sb_ver=$("$HOME/agsbx/sing-box" version 2>/dev/null | awk '/version/{print $NF}' | tr -d 'v')
if ! printf '%s' "$local_sb_ver" | grep -Eq '^[0-9]+(\.[0-9]+){2}$' || [ "$(vercmp "$local_sb_ver" "$min_sb_ver")" = lt ]; then
  echo "错误：当前 Sing-box 版本 v${local_sb_ver:-未知} 未达到最低合格版本 v$min_sb_ver，已停止生成配置。"
  return 1
fi
# 1.12/1.13 需显式隔离 DNS 缓存；1.14 起内核始终按服务器隔离，旧字段已弃用，新配置不再输出。
singbox_dns_cache_fields=''
singbox_dns_response_rules=yes
if [ "$(vercmp "$local_sb_ver" 1.14.0)" = lt ]; then
  singbox_dns_cache_fields=', "independent_cache": true'
  singbox_dns_response_rules=no
fi
if secondary_protocol_is_selected naive && [ ! -s "$HOME/agsbx/sing-box" ]; then
  secondary_error "Naive 二级出站依赖 Sing-box sidecar，但内核未成功下载或不可用。"
  return 1
fi
if [ "$secondary_need_singbox" = yes ]; then
  secondary_each secondary_probe_singbox_if_needed || {
    secondary_error "当前 Sing-box 版本无法完整加载 A → B 配置；未生成降级或直连配置。"
    return 1
  }
fi
cat > "$HOME/agsbx/sb.json" <<EOF
{
  "log": {
    "disabled": false,
    "level": "warn",
    "timestamp": true
  },
  "inbounds": [
EOF
insuuid || return 1
if [ "$sub" = yes ] && [ "$subscription_core" = singbox ]; then
subport=$(init_port "$subpt" subport.log)
subport_real=$(init_subport_real "$subport")
echo "Sing-box TLS fallback 订阅服务端口：$subport (内部回源端口：$subport_real)"
setup_tls_certificate || return 1
if [ ! -s "$tls_cert_file" ] || [ ! -s "$tls_key_file" ]; then
  echo "错误：Sing-box 订阅入站所需的 TLS 证书或私钥不可用。"
  return 1
fi
sub_tls_guard=$("$HOME/agsbx/sing-box" generate rand --hex 32 2>/dev/null)
if [ "${#sub_tls_guard}" -ne 64 ] || ! printf '%s' "$sub_tls_guard" | grep -Eq '^[0-9a-fA-F]+$'; then
  echo "错误：无法生成 Sing-box 订阅 fallback 防护凭据。"
  return 1
fi
cat >> "$HOME/agsbx/sb.json" <<EOF
    {
      "type": "trojan",
      "tag": "sub-https-proxy",
      "listen": "${public_listen_address}",
      "listen_port": ${subport},
      "users": [
        {
          "name": "subscription-fallback-guard",
          "password": "${sub_tls_guard}"
        }
      ],
      "tls": {
        "enabled": true,
        "alpn": ["http/1.1"],
        "certificate_path": "$tls_cert_file",
        "key_path": "$tls_key_file"
      },
      "fallback": {
        "server": "127.0.0.1",
        "server_port": ${subport_real}
      }
    },
EOF
fi
if [ -n "$hyp" ]; then
hyp=hypt
insobfspass || return 1
port_hy2=$(init_port "$port_hy2" port_hy2)
echo "Hysteria2端口：$port_hy2"
setup_tls_certificate || return 1
cat >> "$HOME/agsbx/sb.json" <<EOF
    {
        "type": "hysteria2",
        "tag": "hy2-sb",
        "listen": "${public_listen_address}",
        "listen_port": ${port_hy2},
        "users": [
            {
                "password": "$(json_escape "$uuid")"
            }
        ],
        "ignore_client_bandwidth":false,
        "obfs": {
            "type": "salamander",
            "password": "$(json_escape "$obfs_pass")"
        },
        "tls": {
            "enabled": true,
            "alpn": [
                "h3"
            ],
            "certificate_path": "$tls_cert_file",
            "key_path": "$tls_key_file"
        }
    },
EOF
else
hyp=hyptargo
fi
if [ -n "$tup" ]; then
tup=tupt
port_tu=$(init_port "$port_tu" port_tu)
echo "Tuic端口：$port_tu"
setup_tls_certificate || return 1
cat >> "$HOME/agsbx/sb.json" <<EOF
        {
            "type":"tuic",
            "tag": "tuic5-sb",
            "listen": "${public_listen_address}",
            "listen_port": ${port_tu},
            "users": [
                {
                    "uuid": "$(json_escape "$uuid")",
                    "password": "$(json_escape "$uuid")"
                }
            ],
            "congestion_control": "bbr",
            "tls":{
                "enabled": true,
                "alpn": [
                    "h3"
                ],
                "certificate_path": "$tls_cert_file",
                "key_path": "$tls_key_file"
            }
        },
EOF
else
tup=tuptargo
fi
if [ -n "$anp" ]; then
anp=anpt
port_an=$(init_port "$port_an" port_an)
echo "Anytls端口：$port_an"
setup_tls_certificate || return 1
cat >> "$HOME/agsbx/sb.json" <<EOF
        {
            "type":"anytls",
            "tag":"anytls-sb",
            "listen":"${public_listen_address}",
            "listen_port":${port_an},
            "users":[
                {
                  "password":"$(json_escape "$uuid")"
                }
            ],
            "padding_scheme":[],
            "tls":{
                "enabled": true,
                "certificate_path": "$tls_cert_file",
                "key_path": "$tls_key_file"
            }
        },
EOF
else
anp=anptargo
fi
if [ -n "$arp" ]; then
arp=arpt
if [ -z "$ym_vl_re" ]; then
ym_vl_re=$(get_reality_domain)
fi
atomic_text_file "$HOME/agsbx/ym_vl_re" "$ym_vl_re" || return 1
echo "Reality域名：$ym_vl_re"
ensure_reality_keypair sing-box || return 1
port_ar=$(init_port "$port_ar" port_ar) || return 1
echo "Any-Reality端口：$port_ar"
cat >> "$HOME/agsbx/sb.json" <<EOF
        {
            "type":"anytls",
            "tag":"anyreality-sb",
            "listen":"${public_listen_address}",
            "listen_port":${port_ar},
            "users":[
                {
                  "password":"$(json_escape "$uuid")"
                }
            ],
            "padding_scheme":[],
            "tls": {
            "enabled": true,
            "server_name": "${ym_vl_re}",
             "reality": {
              "enabled": true,
              "handshake": {
              "server": "${ym_vl_re}",
              "server_port": 443
             },
             "private_key": "$private_key_s",
             "short_id": ["$short_id_s"]
            }
          }
        },
EOF
else
arp=arptargo
fi
if [ -n "$ssp" ]; then
ssp=sspt
if [ ! -e "$HOME/agsbx/sskey" ] && [ ! -L "$HOME/agsbx/sskey" ]; then
sskey=$("$HOME/agsbx/sing-box" generate rand 32 --base64) && \
  ss2022_key_valid 2022-blake3-aes-256-gcm "$sskey" || {
  echo "错误：Shadowsocks-2022 密钥生成失败，未写入密钥文件。"; return 1
}
atomic_text_file "$HOME/agsbx/sskey" "$sskey" || return 1
fi
load_ss_key || return 1
port_ss=$(init_port "$port_ss" port_ss) || return 1
echo "Shadowsocks-2022端口：$port_ss"
cat >> "$HOME/agsbx/sb.json" <<EOF
        {
            "type": "shadowsocks",
            "tag":"ss-2022",
            "listen": "${public_listen_address}",
            "listen_port": $port_ss,
            "method": "$ss_method",
            "password": "$sskey"
    },
EOF
else
ssp=ssptargo
fi

# Caddy 解密 Naive 后仅通过独立凭据认证的回环 HTTP 代理转交；不开放任何新的公网监听。
if secondary_protocol_is_selected naive; then
validate_naive_credentials || return 1
naive_sidecar_user_json=$(json_escape "$naive_secondary_user")
naive_sidecar_pass_json=$(json_escape "$naive_secondary_pass")
cat >> "$HOME/agsbx/sb.json" <<EOF
    {
      "type": "http",
      "tag": "naive-secondary-in",
      "listen": "127.0.0.1",
      "listen_port": ${naive_secondary_port},
      "users": [
        {
          "username": "$naive_sidecar_user_json",
          "password": "$naive_sidecar_pass_json"
        }
      ]
    },
EOF
echo "Naive 二级代理本地转交端口：127.0.0.1:${naive_secondary_port}（HTTP CONNECT，仅 TCP）"
fi
append_secondary_bridge_inbound || return 1
}

installcaddy(){
section "启用 Caddy(naive) 内核"
# 关键参数（域名/伪装站/账号/密码）两种来源任选：环境变量预置，或交互终端按提示输入。
# naive=<域名> 既是开关也是域名；若传入的不是合法域名(如 naive=on)，交互终端会提示补输。
# NaiveProxy 必须有真实域名 + DNS 指向本机（不同于 reality 可裸 IP）。
local interactive_naive=0
if ! valid_domain "$naive"; then
if tty_is_interactive; then
interactive_naive=1
while :; do
printf "请输入 NaiveProxy 域名（须已将 DNS A/AAAA 指向本机，直接回车=放弃）："
if ! tty_read_line naive || [ -z "$naive" ]; then
  echo "已放弃 NaiveProxy 安装。"; return 1
fi
valid_domain "$naive" && break
echo "域名格式不正确，请重输。"
done
else
echo "错误：naive=$naive 不是合法域名。NaiveProxy 需要已解析到本机的真实域名，例如 naive=proxy.example.com。已跳过。"
return 1
fi
fi
# 交互模式(域名为现场输入)下，仅就伪装站给出可选提示；账号/密码统一交由 insnaivecred 处理，
# 避免与其重复提问（此前这里与 insnaivecred 各问一次用户名/密码，回车取默认时会被连问两遍）。
if [ "$interactive_naive" = 1 ]; then
if [ -z "$naivesite" ]; then
  printf "伪装站域名（直接回车=默认 mirror.us.leaseweb.net）："
  tty_read_line naivesite || naivesite=''
fi
fi
# 在更新内核或覆盖配置前先确认 Airgosbx 专属服务名没有被其他软件占用。
if pidof systemd >/dev/null 2>&1 && is_root; then
  if { systemctl cat agsbx-caddy.service >/dev/null 2>&1 && [ ! -e /etc/systemd/system/agsbx-caddy.service ]; } || \
     [ -L /etc/systemd/system/agsbx-caddy.service ] || \
     { [ -e /etc/systemd/system/agsbx-caddy.service ] && ! grep -Fq "ExecStart=$HOME/agsbx/caddy run" /etc/systemd/system/agsbx-caddy.service; }; then
    echo "错误：agsbx-caddy.service 已存在但不属于 Airgosbx，已拒绝覆盖。"
    return 1
  fi
elif command -v rc-service >/dev/null 2>&1 && is_root; then
  if [ -L /etc/init.d/agsbx-caddy ] || \
     { [ -e /etc/init.d/agsbx-caddy ] && ! grep -Fq "command=\"$HOME/agsbx/caddy\"" /etc/init.d/agsbx-caddy; }; then
    echo "错误：OpenRC agsbx-caddy 服务已存在但不属于 Airgosbx，已拒绝覆盖。"
    return 1
  fi
fi
# 获取/编译 Caddy 二进制。已有内核默认复用；显式指定 naivebuild 或交互确认后，才更新到当时的最新版。
if [ -s "$HOME/agsbx/caddy" ]; then
  echo "检测到现有 Caddy(naive) 内核：$("$HOME/agsbx/caddy" version 2>/dev/null | head -1)"
  local refresh_caddy=no refresh_answer
  if [ -n "$naivebuild" ]; then
    refresh_caddy=yes
  elif tty_is_interactive; then
    printf "是否重新获取并校验当前最新版 Caddy(naive)？[y/N]："
    if tty_read_line refresh_answer; then
      case "$refresh_answer" in y|Y|yes|YES) refresh_caddy=yes ;; esac
    fi
  fi
  if [ "$refresh_caddy" = yes ]; then
    upcaddy || { echo "Caddy 最新版更新失败，原内核已保留，已停止本次 NaiveProxy 配置生成。"; return 1; }
  else
    echo "继续复用现有 Caddy(naive) 内核；如需非交互更新，可显式指定 naivebuild=dl 或 naivebuild=build。"
  fi
else
  upcaddy || { echo "NaiveProxy 内核未就位，已跳过 Caddy 配置。"; return 1; }
fi
insnaivecred || return 1
validate_naive_credentials || return 1
local naiveuser_caddy naivepass_caddy naive_upstream_user naive_upstream_pass
local naive_forward_matcher='' naive_connect_rule=''
naiveuser_caddy=$(caddyfile_quote "$naiveuser")
naivepass_caddy=$(caddyfile_quote "$naivepass")
if secondary_protocol_is_selected naive; then
  naive_forward_matcher=' @naive_connect'
  naive_connect_rule='@naive_connect method CONNECT'
  naive_upstream_user=$(uri_percent_encode "$naive_secondary_user")
  naive_upstream_pass=$(uri_percent_encode "$naive_secondary_pass")
fi
# [80/443端口占用预检] Caddy 自管 ACME 与 Naive 入站需要这些端口；占用则告警，最终由服务启动结果判定成败。
if command -v ss >/dev/null 2>&1 && ss -tuln 2>/dev/null | grep -qE ':(80|443)([[:space:]]|$)'; then
printf '%s\n' "${C_YELLOW}警告：检测到 80 或 443 端口已被占用，Caddy 证书申请或 NaiveProxy 启动可能失败。${C_RESET}"
echo "如有其它服务占用端口（如 nginx 或独立 Caddy），请先确认归属；Airgosbx 不会接管不属于自己的服务。"
fi
# 生成 Caddyfile（硬化模板：代理优先、私网 ACL、统一伪装响应、净化回源请求头）
local naivemail="${acmem:-admin@$naive}"
local naivesite="${naivesite:-mirror.us.leaseweb.net}"
local naivesite_regex
local caddyfile_tmp="$HOME/agsbx/.Caddyfile.new"
local caddy_admin_socket="$HOME/agsbx/caddy-admin.sock"
local caddy_admin_address="unix/$caddy_admin_socket"
# 容错：伪装站允许带或不带 scheme，统一剥离后由模板固定以 https 回源（伪装站须支持 HTTPS）
naivesite="${naivesite#http://}"; naivesite="${naivesite#https://}"
valid_domain "$naivesite" || { echo "错误：naivesite 必须是 HTTPS 伪装站域名，不含端口、路径或配置片段。"; return 1; }
local naive_norm naivesite_norm
naive_norm=$(printf '%s' "${naive%.}" | tr 'A-Z' 'a-z')
naivesite_norm=$(printf '%s' "${naivesite%.}" | tr 'A-Z' 'a-z')
if [ "$naivesite_norm" = "$naive_norm" ]; then
  echo "错误：naivesite 不能与 naive 相同（会形成反向代理回源循环）。"
  return 1
fi
[[ "$naivemail" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$ ]] || { echo "错误：ACME 邮箱格式无效。"; return 1; }
# Location 改写使用 RE2 正则；域名中的点必须转义，避免被解释为任意字符。
naivesite_regex="${naivesite//./\\.}"
# 持久化域名：供后续 agsbx list 渲染节点卡片时读取（彼时 naive 环境变量已不在作用域）
atomic_text_file "$HOME/agsbx/naive_domain" "$naive" || return 1
cat > "$caddyfile_tmp" <<EOF
{
  # 认证代理请求必须最先进入 forward_proxy；未认证请求再落到后面的统一伪装站路由。
  order forward_proxy first
  # 管理 API 仅绑定在 /root/agsbx 的权限化 Unix socket；不再暴露默认 localhost:2019。
  admin ${caddy_admin_address}|0600
  storage file_system "$HOME/agsbx/caddy_storage"
  log {
    exclude http.log.error
  }
}
:443, $naive {
  tls $naivemail {
    key_type p384
  }
  encode

  # 1. 防收录标记与基础指纹收敛；保留 Caddy 默认 Server 头以对齐常见 Caddy 站点外观。
  header {
    X-Robots-Tag "noindex, nofollow, noarchive"
    -X-Powered-By
  }

  # 2. 未认证落入的 CONNECT 探测在本机直接返回 405，不透传到外部伪装站。
  @unauth_connect method CONNECT
  handle @unauth_connect {
    respond 405
  }

  # 3. 本地拦截 robots.txt 请求，防止合规搜索引擎索引 SNI 域名（保持连接复用，不强制 close）。
  handle /robots.txt {
    respond 200 {
      body "User-agent: *
Disallow: /"
    }
  }

  # 4. NaiveProxy 代理核心组件（已由全局 order forward_proxy first 排在最前）
  # 二级模式仅允许 CONNECT 进入代理，普通网站请求继续进入下面的伪装站。
  $naive_connect_rule
  forward_proxy${naive_forward_matcher} {
    basic_auth $naiveuser_caddy $naivepass_caddy
    hide_ip
    hide_via
    probe_resistance
EOF
if secondary_protocol_is_selected naive; then
cat >> "$caddyfile_tmp" <<EOF

    # Caddy 只负责 Naive/TLS 解密；目标地址通过唯一的回环 HTTP upstream 交给 Sing-box。
    # upstream 失败会直接失败，不保留 Caddy 直拨目标的回退路径。
    upstream http://${naive_upstream_user}:${naive_upstream_pass}@127.0.0.1:${naive_secondary_port}
EOF
else
cat >> "$caddyfile_tmp" <<'EOF'

    # 未启用二级出站时保留 Caddy 本地 ACL（Go net.IPNet 会自动将 IPv4-mapped IPv6 归入对应 IPv4 规则）；
    # 二级模式的目标解析与私网拦截由配套 B 入口承担。
    acl {
      deny 0.0.0.0/8
      deny 10.0.0.0/8
      deny 100.64.0.0/10
      deny 127.0.0.0/8
      deny 169.254.0.0/16
      deny 172.16.0.0/12
      deny 192.168.0.0/16
      deny 224.0.0.0/4
      deny 240.0.0.0/4
      deny ::/128
      deny ::1/128
      deny fc00::/7
      deny fe80::/10
      deny ff00::/8
      deny localhost
      deny *.localhost
      allow all
    }
EOF
fi
cat >> "$caddyfile_tmp" <<EOF
  }

  # 5. 未认证的普通网站请求仅放行只读方法，反代到真实 Linux 镜像并剥离认证头，保留原始 URI 与查询参数。
  @disallowed_site_method {
    not {
      method GET HEAD OPTIONS
    }
  }
  handle @disallowed_site_method {
    respond 405
  }
  reverse_proxy https://$naivesite {
    header_up Host {upstream_hostport}
    header_up -Forwarded
    header_up -Via
    header_up -X-Forwarded-*
    header_up -X-Real-IP
    header_up -X-Client-IP
    header_up -Proxy-Connection
    header_up -Proxy-Authorization
    header_up -Authorization
    header_up -Cookie
    header_up -Origin
    header_up -Referer
    header_down -Server
    header_down -X-Powered-By
    header_down -Set-Cookie
    # 源站常把 /debian 等目录规范化为带源站域名的绝对 Location；统一改回 Naive 自定义域名。
    header_down Location "^https?://${naivesite_regex}([/?#].*)?$" "https://$naive\$1"
  }
}
EOF
# 先用目标 Caddy 内核完整适配并预配模块；通过后再原子替换正式配置，失败时不注册服务、不覆盖旧配置。
# rep 会复用已安装的 Caddy；若旧版收尾加固曾将其权限收紧为 600，这里先恢复执行权限再校验。
if [ ! -x "$HOME/agsbx/caddy" ]; then
chmod 700 "$HOME/agsbx/caddy" 2>/dev/null || {
printf '%s\n' "${C_RED}错误：当前 Caddy(naive) 内核缺少执行权限且无法恢复，已终止 Caddy 安装。${C_RESET}"
return 1
}
fi
if ! "$HOME/agsbx/caddy" validate --config "$caddyfile_tmp" --adapter caddyfile >/dev/null 2>&1; then
printf '%s\n' "${C_RED}错误：新 Caddyfile 与当前 Caddy(naive) 内核不兼容，已终止 Caddy 安装。${C_RESET}"
"$HOME/agsbx/caddy" validate --config "$caddyfile_tmp" --adapter caddyfile 2>&1 | head -5
echo "待检查配置保留在：$caddyfile_tmp"
return 1
fi
chmod 600 "$caddyfile_tmp" && mv -f -- "$caddyfile_tmp" "$HOME/agsbx/Caddyfile" \
  || { echo "错误：无法原子替换正式 Caddyfile，已终止 Caddy 安装。"; return 1; }
# 服务注册三后端（systemd / openrc / 裸 nohup），对齐 xr/argo 既有写法；root 运行 + NoNewPrivileges 收敛。
local caddy_systemd_after="After=network.target network-online.target"
local caddy_systemd_wants="Wants=network-online.target"
local caddy_openrc_sidecar=""
if secondary_protocol_is_selected naive; then
  # 软依赖只约束开机顺序；Sing-box 故障时 Caddy 仍须保留 TLS/伪装站并让代理请求失败关闭。
  caddy_systemd_after="After=network.target network-online.target sb.service"
  caddy_systemd_wants="Wants=network-online.target sb.service"
  caddy_openrc_sidecar="    use sing-box
    after sing-box"
fi
if pidof systemd >/dev/null 2>&1 && is_root; then
local caddy_unit="/etc/systemd/system/agsbx-caddy.service"
local caddy_unit_tmp="$HOME/agsbx/.agsbx-caddy.service.new"
local legacy_caddy_unit="/etc/systemd/system/caddy.service"
if [ -L "$caddy_unit" ] || { [ -e "$caddy_unit" ] && ! service_file_owned "$caddy_unit" caddy systemd; }; then
  echo "错误：$caddy_unit 已存在但不属于 Airgosbx，已拒绝覆盖。"
  return 1
fi
if service_file_owned "$legacy_caddy_unit" caddy systemd; then
  systemctl stop caddy >/dev/null 2>&1 || true
  if systemctl is-active --quiet caddy; then
    echo "错误：旧版 Airgosbx caddy.service 无法停止，已保留原 Unit 并终止迁移。"
    return 1
  fi
  systemctl disable caddy >/dev/null 2>&1 || { echo "错误：无法禁用旧版 Airgosbx caddy.service，已终止迁移。"; return 1; }
  rm -f -- "$legacy_caddy_unit" || { echo "错误：无法移除旧版 Airgosbx caddy.service。"; return 1; }
fi
cat > "$caddy_unit_tmp" <<EOF
[Unit]
Description=Airgosbx Caddy NaiveProxy Service
$caddy_systemd_after
$caddy_systemd_wants
StartLimitIntervalSec=0
[Service]
Type=notify
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
PrivateTmp=true
ProtectSystem=full
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
UMask=0077
LimitNOFILE=1048576
LimitNPROC=512
TimeoutStartSec=0
TimeoutStopSec=5s
WorkingDirectory=$HOME/agsbx
UnsetEnvironment=GODEBUG
ExecStartPre=-/bin/rm -f $caddy_admin_socket
ExecStart=$HOME/agsbx/caddy run --config $HOME/agsbx/Caddyfile
ExecReload=$HOME/agsbx/caddy reload --config $HOME/agsbx/Caddyfile --address $caddy_admin_address --force
RestartPreventExitStatus=1
Restart=on-failure
RestartSec=5s
StandardOutput=journal
StandardError=journal
[Install]
WantedBy=multi-user.target
EOF
mv -f "$caddy_unit_tmp" "$caddy_unit" || { echo "错误：无法安装 $caddy_unit。"; return 1; }
systemctl daemon-reload >/dev/null 2>&1 || { echo "错误：systemctl daemon-reload 失败。"; return 1; }
systemctl enable agsbx-caddy >/dev/null 2>&1 || { echo "错误：无法启用 agsbx-caddy.service。"; return 1; }
if ! systemctl restart agsbx-caddy >/dev/null 2>&1 || ! systemctl is-active --quiet agsbx-caddy; then
  echo "错误：agsbx-caddy.service 启动失败，请运行 journalctl -u agsbx-caddy -n 30 --no-pager 查看日志。"
  stop_failed_caddy_issuance
  return 1
fi
elif command -v rc-service >/dev/null 2>&1 && is_root; then
local caddy_init="/etc/init.d/agsbx-caddy"
local caddy_init_tmp="$HOME/agsbx/.agsbx-caddy.init.new"
local legacy_caddy_init="/etc/init.d/caddy"
if [ -L "$caddy_init" ] || { [ -e "$caddy_init" ] && ! service_file_owned "$caddy_init" caddy openrc; }; then
  echo "错误：$caddy_init 已存在但不属于 Airgosbx，已拒绝覆盖。"
  return 1
fi
if service_file_owned "$legacy_caddy_init" caddy openrc; then
  if rc-service caddy status >/dev/null 2>&1; then
    rc-service caddy stop >/dev/null 2>&1 || { echo "错误：无法停止旧版 Airgosbx OpenRC caddy 服务，已保留原服务并终止迁移。"; return 1; }
  fi
  if rc-service caddy status >/dev/null 2>&1 || agsbx_component_running caddy; then
    echo "错误：旧版 Airgosbx OpenRC caddy 服务未能确认停止，已保留原服务并终止迁移。"
    return 1
  fi
  if command -v rc-update >/dev/null 2>&1 && rc-update show default 2>/dev/null | awk '$1 == "caddy" {found=1} END {exit !found}'; then
    rc-update del caddy default >/dev/null 2>&1 || { echo "错误：无法禁用旧版 Airgosbx OpenRC caddy 服务，已终止迁移。"; return 1; }
  fi
  rm -f -- "$legacy_caddy_init" || { echo "错误：无法移除旧版 Airgosbx OpenRC caddy 服务。"; return 1; }
fi
cat > "$caddy_init_tmp" <<EOF
#!/sbin/openrc-run
description="Airgosbx Caddy NaiveProxy Service"
command="$HOME/agsbx/caddy"
command_args="run --config $HOME/agsbx/Caddyfile"
command_background=yes
pidfile="/run/agsbx-caddy.pid"
start_pre() {
    unset GODEBUG
    rm -f "$caddy_admin_socket"
}
depend() {
need net
$caddy_openrc_sidecar
}
EOF
mv -f "$caddy_init_tmp" "$caddy_init" || { echo "错误：无法安装 $caddy_init。"; return 1; }
chmod 700 "$caddy_init" || { echo "错误：无法设置 $caddy_init 权限。"; return 1; }
rc-update add agsbx-caddy default >/dev/null 2>&1 || { echo "错误：无法启用 OpenRC agsbx-caddy 服务。"; return 1; }
rc-service agsbx-caddy stop >/dev/null 2>&1 || true
if ! rc-service agsbx-caddy start 8>&- >/dev/null 2>&1 || ! agsbx_component_running caddy; then
  echo "错误：OpenRC agsbx-caddy 服务启动失败，请查看 $HOME/agsbx/caddy.log 或系统日志。"
  stop_failed_caddy_issuance
  return 1
fi
else
rm -f "$caddy_admin_socket"
stop_component_processes caddy || return 1
env -u GODEBUG nohup "$HOME/agsbx/caddy" run --config "$HOME/agsbx/Caddyfile" 8>&- > "$HOME/agsbx/caddy.log" 2>&1 &
if ! wait_agsbx_component caddy; then
  echo "错误：Caddy 后台进程启动失败，请查看 $HOME/agsbx/caddy.log。"
  stop_failed_caddy_issuance
  return 1
fi
fi
# 等待并完整校验 Caddy 证书生成情况
local detect_sec=60
local caddy_cert=""
local caddy_key=""
local caddy_cert_valid=no
printf "正在等待 Caddy 自动托管申请证书（最长 60 秒，签发成功将立刻退出）"
while [ $detect_sec -gt 0 ]; do
  printf "."
  # 同一签发目录中的证书与私钥必须配对；旧签发者的过期文件不能挡住新证书。
  while IFS= read -r -d '' caddy_cert; do
    caddy_key="${caddy_cert%.*}.key"
    if validate_certificate_bundle "$caddy_cert" "$caddy_key" caddy "$naive"; then
      caddy_cert_valid=yes
      break
    fi
  done < <(find "$HOME/agsbx/caddy_storage" -type f -iname "$naive.crt" -print0 2>/dev/null)
  if [ "$caddy_cert_valid" = yes ]; then
    echo " [成功]"
    break
  fi
  sleep 1
  detect_sec=$((detect_sec - 1))
done
echo

if [ "$caddy_cert_valid" = yes ]; then
  echo "caddy" > "$HOME/agsbx/cert_mode" || return 1
  record_cert_source "caddy" "$naive" || return 1
  echo "$caddy_cert" > "$HOME/agsbx/cert_file_path" || return 1
  echo "$caddy_key" > "$HOME/agsbx/key_file_path" || return 1
  echo "$naive" > "$HOME/agsbx/sni.txt" || return 1
  # 本次运行已经完成有效期、SAN 和私钥匹配校验；缓存结果，避免后续 TLS 节点重复校验。
  tls_cert_file="$caddy_cert"
  tls_key_file="$caddy_key"
  write_cert_fingerprint || return 1
  tls_cert_ready=yes
  # 调用 show_tls_cert_summary 展示详细证书信息并标记来源
  show_tls_cert_summary "Caddy 自动托管申请成功" "$naive"
  # 注册续期联动重载：Caddy 自动续期后，复用该证书的 xray/sing-box 能加载到新证书
  setup_caddy_cert_reload || return 1
else
  printf '%s\n' "${C_RED}错误：60 秒内未检测到通过有效期、SAN 与私钥匹配校验的 Caddy TLS 证书。${C_RESET}"
  stop_failed_caddy_issuance || return 1
  echo "请先检查 Caddy 日志中的 CA 错误、80/443 端口及 DNS；处理后手动执行 agsbx cert，最多再尝试 60 秒。"
  echo "不要为申请证书卸载重装；本次安装已终止，未保留后台签发重试。"
  return 1
fi

echo "NaiveProxy(Caddy) 已部署：https://$naive"
}

#============================================================
# [第7段] 附加协议与出站/路由配置生成函数
#------------------------------------------------------------
# 🎯 架构说明：
# - 本大段包含 xrsbvm() (Vmess-ws)、xrsbso() (Socks5) 协议写入，以及 xrsbout() (JSON最终闭合、DNS及路由规则写入、服务启动运行)。
# - 关联性：由第 8 段 (安装编排主函数 ins()) 调用以完成 Xray/Sing-box 底层配置文件的最终组装落地与后台拉起运行。
#============================================================
xrsbvm(){
if [ -n "$vmp" ]; then
vmp=vmpt
port_vm_ws=$(init_port "$port_vm_ws" port_vm_ws) || return 1
local path_vm
path_vm=$(transport_path vm) && [ -n "$path_vm" ] || { echo "错误：无法读取 vm 传输路径。"; return 1; }
echo "Vmess-ws端口：$port_vm_ws"
if [ -n "$cdnym" ]; then
atomic_text_file "$HOME/agsbx/cdnym" "$cdnym" || return 1
echo "80系CDN或者回源CDN的host域名 (确保IP已解析在CF域名)：$cdnym"
fi
if [ -e "$HOME/agsbx/xr.json" ]; then
prepare_xray_profile vm || return 1
cat >> "$HOME/agsbx/xr.json" <<EOF
        {
            "tag": "vmess-xr",
            "listen": "${public_listen_address}",
            "port": ${port_vm_ws},
            "protocol": "vmess",
            "settings": {
                "clients": [
                    {
                        "id": "$(json_escape "$uuid")",
                        "email": "agsbx-profile-vm-v2"
                    }
                ]
            },
            "streamSettings": {
                "network": "ws",
                "security": "none",
                "wsSettings": {
                  "path": "$(json_escape "$path_vm")"
            }$direct_server_fm
        },
            "sniffing": {
            "enabled": true,
            "destOverride": ["http", "tls", "quic"],
            "metadataOnly": false
            }
         },
EOF
else
cat >> "$HOME/agsbx/sb.json" <<EOF
{
        "type": "vmess",
        "tag": "vmess-sb",
        "listen": "${public_listen_address}",
        "listen_port": ${port_vm_ws},
        "users": [
            {
                "uuid": "$(json_escape "$uuid")",
                "alterId": 0
            }
        ],
        "transport": {
            "type": "ws",
            "path": "$(json_escape "$path_vm")",
            "max_early_data":2048,
            "early_data_header_name": "Sec-WebSocket-Protocol"
        }
    },
EOF
fi
else
vmp=vmptargo
fi
}

xrsbso(){
if [ -n "$sop" ]; then
sop=sopt
port_so=$(init_port "$port_so" port_so) || return 1
inssockscred || return 1
echo "Socks5端口：$port_so"
if [ -e "$HOME/agsbx/xr.json" ]; then
cat >> "$HOME/agsbx/xr.json" <<EOF
        {
         "tag": "socks5-xr",
         "port": ${port_so},
         "listen": "${public_listen_address}",
         "protocol": "socks",
         "settings": {
            "auth": "password",
             "accounts": [
               {
               "user": "$socks_user",
               "pass": "$socks_pass"
               }
            ],
            "udp": true
          },
            "sniffing": {
            "enabled": true,
            "destOverride": ["http", "tls", "quic"],
            "metadataOnly": false
            }
         },
EOF
else
cat >> "$HOME/agsbx/sb.json" <<EOF
    {
      "tag": "socks5-sb",
      "type": "socks",
      "listen": "${public_listen_address}",
      "listen_port": ${port_so},
      "users": [
      {
      "username": "$socks_user",
      "password": "$socks_pass"
      }
     ]
    },
EOF
fi
else
sop=soptargo
fi
}

#============================================================
# [阶段一/阶段二] Xray / Sing-box / Naive 二级代理出站
#------------------------------------------------------------
# secpN 选择 A VPS 上哪些入站协议的后续流量改走 B N；按 inbound tag 精确匹配。
# 客户端接入 A 的直连/CDN/Argo 方式不变。
# 未被 secp 选中的协议继续沿用原有出站规则（直连或 WARP）。
# B 节点 URL 只解析一次并归一化，再分别渲染两套内核配置，避免协议段内重复拼装出站 JSON。
#============================================================
# 多 B 仅保存受控标量字段；数组索引与变量名均来自脚本白名单，不执行导入内容。
secondary_context_fields=(
  secp secuot secondary_protocols secondary_xray_backend secondary_mita_backend
  secondary_need_singbox secondary_bridge_required secondary_bridge_port secondary_bridge_user secondary_bridge_pass
  secondary_xray_tags secondary_singbox_tags secondary_singbox_remote_dns_tags
  sec_scheme sec_outbound_type sec_server sec_port sec_username sec_password sec_has_auth sec_method
  sec_label sec_source_format sec_network sec_tls_enabled sec_uuid sec_security sec_sni sec_flow sec_fp
  sec_public_key sec_short_id sec_transport sec_path sec_host sec_service_name sec_grpc_mode sec_grpc_authority
  sec_spider_x sec_alpn sec_insecure sec_pin_sha256 sec_obfs sec_obfs_password sec_ports sec_hop_interval
  sec_wg_private_key sec_wg_public_key sec_wg_preshared_key sec_wg_address sec_wg_allowed_ips
  sec_wg_reserved sec_wg_mtu sec_wg_keepalive sec_wg_dns
)
secondary_ids=() secondary_context_values=()

secondary_context_save(){
  local field offset=0 base=$((${1:?} * ${#secondary_context_fields[@]}))
  for field in "${secondary_context_fields[@]}"; do
    secondary_context_values[base+offset]=${!field-}
    offset=$((offset + 1))
  done
}

secondary_context_load(){
  local field offset=0 base=$((${1:?} * ${#secondary_context_fields[@]}))
  secondary_current_id="$1"
  secondary_out_tag="secondary-out-b$1"
  secondary_bridge_tag="secondary-bridge-in-b$1"
  secondary_dns_tag="secondary-dns-b$1"
  for field in "${secondary_context_fields[@]}"; do
    export -n "$field" 2>/dev/null || true
    printf -v "$field" '%s' "${secondary_context_values[base+offset]-}"
    offset=$((offset + 1))
  done
}

secondary_context_aggregate(){
  local id all_protocols='' all_xray='' all_singbox='' all_remote='' need=no bridge=no mita=none xray=none
  secondary_any_wireguard=no secondary_any_dns=no
  for id in "${secondary_ids[@]}"; do
    secondary_context_load "$id"
    all_protocols="${all_protocols:+$all_protocols,}$secondary_protocols"
    [ -z "$secondary_xray_tags" ] || all_xray="${all_xray:+$all_xray, }$secondary_xray_tags"
    [ -z "$secondary_singbox_tags" ] || all_singbox="${all_singbox:+$all_singbox, }$secondary_singbox_tags"
    [ -z "$secondary_singbox_remote_dns_tags" ] || all_remote="${all_remote:+$all_remote, }$secondary_singbox_remote_dns_tags"
    [ "$secondary_need_singbox" != yes ] || need=yes
    [ "$secondary_bridge_required" != yes ] || bridge=yes
    case "$secondary_xray_backend:$xray" in bridge:*|*:bridge) xray=bridge ;; native:*) xray=native ;; esac
    [ "$secondary_mita_backend" = none ] || [ -z "$secondary_mita_backend" ] || mita="$secondary_mita_backend"
    if [ -n "$secondary_singbox_tags" ]; then
      [ "$sec_outbound_type" != wireguard ] || { secondary_any_wireguard=yes; secondary_any_dns=yes; }
      valid_ip "$sec_server" || secondary_any_dns=yes
    fi
  done
  secondary_current_id='' secondary_out_tag='' secondary_bridge_tag='' secondary_dns_tag=''
  secp="$all_protocols" secondary_protocols="$all_protocols"
  secondary_xray_tags="$all_xray" secondary_singbox_tags="$all_singbox" secondary_singbox_remote_dns_tags="$all_remote"
  secondary_need_singbox="$need" secondary_bridge_required="$bridge" secondary_mita_backend="$mita"
  secondary_xray_backend="$xray"
}

secondary_each(){
  local id result=0
  for id in "${secondary_ids[@]}"; do
    secondary_context_load "$id"
    "$@" || { result=$?; break; }
    secondary_context_save "$id"
  done
  secondary_context_aggregate
  return "$result"
}

secondary_select_protocol_context(){
  local id
  for id in "${secondary_ids[@]}"; do
    secondary_context_load "$id"
    secondary_protocol_is_selected "$1" && return 0
  done
  secondary_context_aggregate
  return 1
}

secondary_validate_input_names(){
  local name suffix prefix
  for prefix in secp securl secuot; do
    while IFS= read -r name; do
      [ "$name" != "$prefix" ] || continue
      suffix=${name#"$prefix"}
      case "$suffix" in [1-9]|1[0-6]) ;; *) secondary_error "不支持参数 $name；二级代理编号只允许 1–16，且不能带前导零。"; return 1 ;; esac
    done < <(compgen -A variable "$prefix")
  done
}

secondary_input_selects_naive(){
  local name value
  for name in secp secp{1..16}; do
    value=$(printf '%s' "${!name-}" | tr 'A-Z' 'a-z' | tr -d '[:space:]')
    case ",$value," in *,naive,*) return 0 ;; esac
  done
  return 1
}

secondary_plan_bridge_port(){
  [ -z "$secondary_bridge_port" ] || printf '%s tcp secondary-bridge-b%s\n' "$secondary_bridge_port" "$secondary_current_id" >> "$port_plan_file"
}

secondary_validate_warp_selection(){
  local protocol core
  local -a choices=()
  case "$wap" in yes|warp) ;; *) return 0 ;; esac
  IFS=',' read -r -a choices <<< "$secondary_protocols"
  for protocol in "${choices[@]}"; do
    # Naive/Mieru 的实际入站内核是 Caddy/Mita；本机 Sing-box 仅承载二级转交。
    # warp=s/x 不覆盖这两个独立内核，因此不会与其 B 选择冲突。
    case "$protocol" in naive|mieru) continue ;; esac
    core=$(secondary_protocol_core "$protocol")
    case "$core:$warp" in
      xr:|xr:*x*|sb:|sb:*s*)
        secondary_error "B${secondary_current_id} 的 $protocol 流量已配置经 $core 内核的 WARP 出站；请先取消该 WARP 出站，再选择二级代理。B 的 WireGuard URL 不等于 WARP。"
        return 1 ;;
    esac
  done
}

secondary_error(){
  printf '%s\n' "${C_RED}二级代理配置错误：$1${C_RESET}"
  return 1
}

secondary_valid_text(){
  valid_plain_text "$1" "${2:-1024}"
}

secondary_valid_ascii(){
  LC_ALL=C grep -q '^[ -~]*$' <<< "$1"
}

secondary_add_protocol(){
  local protocol="$1"
  case ",${secondary_protocols}," in
    *",${protocol},"*) ;;
    *) secondary_protocols="${secondary_protocols:+$secondary_protocols,}$protocol" ;;
  esac
}

# 只读取归一化后的选择结果；Naive 不参与 xr/sb 分组展开，必须由用户显式选择。
secondary_protocol_is_selected(){
  case ",${secondary_protocols}," in
    *",$1,"*) return 0 ;;
    *) return 1 ;;
  esac
}

secondary_saved_protocol_is_selected(){
  local saved
  [ -s "$HOME/agsbx/secondary_secp" ] || return 1
  saved=$(tr -d '[:space:]' < "$HOME/agsbx/secondary_secp" 2>/dev/null)
  case ",$saved," in
    *",$1,"*) return 0 ;;
    *) return 1 ;;
  esac
}

secondary_protocol_is_active(){
  case "$1" in
    xhpt)     [ "$xhp" = yes ] ;;
    vlpt)     [ "$vlp" = yes ] ;;
    vxpt)     [ "$vxp" = yes ] ;;
    vwpt)     [ "$vwp" = yes ] ;;
    xhypt)    [ "$xhyp" = yes ] ;;
    xdns)     [ "$xdns" = yes ] ;;
    xicmp)    [ "$xicp" = yes ] ;;
    xdrive)   [ "$xdrp" = yes ] ;;
    xvcdnpt)  [ "$xvcdn" = yes ] ;;
    xvargopt) [ "$xvargo" = yes ] ;;
    shypt)    [ "$hyp" = yes ] ;;
    tupt)     [ "$tup" = yes ] ;;
    anpt)     [ "$anp" = yes ] ;;
    arpt)     [ "$arp" = yes ] ;;
    vmpt)     [ "$vmp" = yes ] ;;
    sspt)     [ "$ssp" = yes ] ;;
    sopt)     [ "$sop" = yes ] ;;
    naive)    [ -n "$naive" ] ;;
    mieru)    [ "$mierup" = yes ] ;;
    *) return 1 ;;
  esac
}

determine_secondary_common_core(){
  local has_xray_fixed=no has_singbox_fixed=no
  if [ "$xhp" = yes ] || [ "$vlp" = yes ] || [ "$vxp" = yes ] || [ "$vwp" = yes ] || \
    [ "$xhyp" = yes ] || [ "$xdns" = yes ] || [ "$xicp" = yes ] || [ "$xdrp" = yes ] || \
    [ "$xvcdn" = yes ] || [ "$xvargo" = yes ]; then
    has_xray_fixed=yes
  fi
  if [ "$hyp" = yes ] || [ "$tup" = yes ] || [ "$anp" = yes ] || [ "$arp" = yes ] || \
    [ "$ssp" = yes ]; then
    has_singbox_fixed=yes
  fi
  if [ "$has_singbox_fixed" = yes ] && [ "$has_xray_fixed" = no ]; then
    secondary_common_core=sb
  else
    secondary_common_core=xr
  fi
}

secondary_protocol_core(){
  case "$1" in
    xhpt|vlpt|vxpt|vwpt|xhypt|xdns|xicmp|xdrive|xvcdnpt|xvargopt) printf 'xr' ;;
    shypt|tupt|anpt|arpt|sspt) printf 'sb' ;;
    # Naive 入站仍由 Caddy 驱动；这里的 sb 仅表示本地转交和二级出站由 Sing-box 承载。
    naive) printf 'sb' ;;
    mieru) printf 'mita' ;;
    vmpt|sopt) printf '%s' "$secondary_common_core" ;;
    *) return 1 ;;
  esac
}

secondary_expand_group(){
  local group="$1" protocol matched=no
  for protocol in xhpt vlpt vxpt vwpt xhypt xdns xicmp xdrive xvcdnpt xvargopt shypt tupt anpt arpt vmpt sspt sopt; do
    secondary_protocol_is_active "$protocol" || continue
    [ "$(secondary_protocol_core "$protocol")" = "$group" ] || continue
    matched=yes
    secondary_add_protocol "$protocol"
  done
  [ "$matched" = yes ] || secondary_error "secp=$group 没有匹配到本次启用的 $group 内核协议。"
}

normalize_secondary_selectors(){
  local raw token normalized
  local -a tokens
  determine_secondary_common_core
  raw=$(printf '%s' "$secp" | tr -d '[:space:]')
  [ -n "$raw" ] || { secondary_error "secp 不能为空或只包含空白字符。"; return 1; }
  case "$raw" in ,*|*,|*,,*) secondary_error "secp 中存在空选择项，请使用逗号分隔有效协议名。"; return 1 ;; esac
  secondary_protocols=''
  IFS=',' read -r -a tokens <<< "$raw"
  for token in "${tokens[@]}"; do
    normalized=$(printf '%s' "$token" | tr 'A-Z' 'a-z')
    case "$normalized" in
      xdnspt) normalized=xdns ;;
      xicmppt) normalized=xicmp ;;
    esac
    case "$normalized" in
      xr|sb) secondary_expand_group "$normalized" || return 1 ;;
      naive)
        [ -n "$naive" ] && valid_domain "$naive" || {
          secondary_error "secp=naive 必须同时提供合法的 naive=<域名>。"
          return 1
        }
        secondary_add_protocol naive
        ;;
      mieru|mita)
        [ "$mierup" = yes ] || { secondary_error "secp=mieru 需要同时启用 mieru=y。"; return 1; }
        secondary_add_protocol mieru
        ;;
      ca|all)
        secondary_error "不支持 secp=$normalized；NaiveProxy 二级出站请显式使用 secp=naive。"
        return 1
        ;;
      ss|shadowsocks|socks5|http|https)
        secondary_error "secp 需要 A 入站选择名；SS/SOCKS5 入站用 sspt/sopt，B 的地址填 securl。"
        return 1
        ;;
      xhpt|vlpt|vxpt|vwpt|xhypt|xdns|xicmp|xdrive|xvcdnpt|xvargopt|shypt|tupt|anpt|arpt|vmpt|sspt|sopt)
        secondary_protocol_is_active "$normalized" || {
          secondary_error "secp=$normalized 已被选择，但本次没有启用对应协议变量。"
          return 1
        }
        secondary_add_protocol "$normalized"
        ;;
      *)
        secondary_error "未知 secp 选择项：$token（支持协议名、xr、sb，以及显式的 naive）。"
        return 1
        ;;
    esac
  done
  [ -n "$secondary_protocols" ] || { secondary_error "secp 没有匹配到任何可用协议。"; return 1; }
  secp="$secondary_protocols"
}

secondary_split_hostport(){
  local authority="$1" host port suffix normalized_host
  if [[ "$authority" == \[* ]]; then
    case "$authority" in *']:'*) ;; *) secondary_error "IPv6 地址必须使用 [IPv6]:端口 格式。"; return 1 ;; esac
    host=${authority#\[}
    host=${host%%\]*}
    suffix=${authority#*\]}
    port=${suffix#:}
    [ "$authority" = "[$host]:$port" ] || { secondary_error "B 节点地址包含不支持的路径或字符。"; return 1; }
    valid_ipv6 "$host" || { secondary_error "方括号内必须是纯 IPv6 地址。"; return 1; }
  else
    case "$authority" in *:*) ;; *) secondary_error "B 节点 URL 必须显式包含端口。"; return 1 ;; esac
    host=${authority%:*}
    port=${authority##*:}
    case "$host" in *:*) secondary_error "IPv6 地址必须放在方括号中。"; return 1 ;; esac
  fi
  case "$port" in ''|*[!0-9]*) secondary_error "B 节点端口必须是数字。"; return 1 ;; esac
  [ "${#port}" -le 5 ] || { secondary_error "B 节点端口超出 1-65535。"; return 1; }
  port=$((10#$port))
  [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || { secondary_error "B 节点端口超出 1-65535。"; return 1; }
  [ -n "$host" ] || { secondary_error "B 节点服务器地址为空。"; return 1; }
  case "$host" in *%*) secondary_error "当前不支持带 zone-id 的 IPv6 地址。"; return 1 ;; esac
  if ! valid_ipv4 "$host" && ! valid_ipv6 "$host" && ! valid_domain "$host"; then
    secondary_error "B 节点服务器地址不是有效的 IPv4、IPv6 或域名。"
    return 1
  fi
  case "$host" in 0.0.0.0|::) secondary_error "B 节点服务器地址不能是未指定地址 $host。"; return 1 ;; esac
  if valid_ipv6 "$host"; then
    normalized_host=$(secondary_normalize_ipv6 "$host") || { secondary_error "B 节点 IPv6 地址格式无效。"; return 1; }
    [ "$normalized_host" != 0000:0000:0000:0000:0000:0000:0000:0000 ] || {
      secondary_error "B 节点服务器地址不能是未指定 IPv6。"; return 1;
    }
  fi
  sec_server="$host"
  sec_port="$port"
}

secondary_normalize_ipv4(){
  local input="$1" first second third fourth
  valid_ipv4 "$input" || return 1
  IFS='.' read -r first second third fourth <<< "$input"
  printf '%d.%d.%d.%d' "$((10#$first))" "$((10#$second))" "$((10#$third))" "$((10#$fourth))"
}

# 将不含 IPv4 尾缀的 IPv6 展开为八组小写十六进制，供防递归做等价地址比较。
secondary_normalize_ipv6(){
  local input lower left right missing group normalized_group output=''
  local -a left_groups=() right_groups=() groups=()
  input="$1"
  valid_ipv6 "$input" || return 1
  lower=$(printf '%s' "$input" | tr 'A-F' 'a-f')
  if [[ "$lower" == *::* ]]; then
    left=${lower%%::*}
    right=${lower#*::}
    [ -z "$left" ] || IFS=':' read -r -a left_groups <<< "$left"
    [ -z "$right" ] || IFS=':' read -r -a right_groups <<< "$right"
    missing=$((8 - ${#left_groups[@]} - ${#right_groups[@]}))
    [ "$missing" -ge 1 ] || return 1
    groups=("${left_groups[@]}")
    while [ "$missing" -gt 0 ]; do groups+=(0); missing=$((missing - 1)); done
    groups+=("${right_groups[@]}")
  else
    IFS=':' read -r -a groups <<< "$lower"
    [ "${#groups[@]}" -eq 8 ] || return 1
  fi
  [ "${#groups[@]}" -eq 8 ] || return 1
  for group in "${groups[@]}"; do
    [ -n "$group" ] || return 1
    printf -v normalized_group '%04x' "$((16#$group))"
    output="${output:+$output:}$normalized_group"
  done
  printf '%s' "$output"
}

secondary_server_is_local_address(){
  local candidate="$1" local_address normalized_candidate normalized_local
  command -v ip >/dev/null 2>&1 || return 1
  if valid_ipv4 "$candidate"; then
    normalized_candidate=$(secondary_normalize_ipv4 "$candidate") || return 1
    while IFS= read -r local_address; do
      local_address=${local_address%/*}
      normalized_local=$(secondary_normalize_ipv4 "$local_address") || continue
      [ "$normalized_candidate" = "$normalized_local" ] && return 0
    done < <(ip -o -4 addr show 2>/dev/null | awk '{print $4}')
  else
    normalized_candidate=$(secondary_normalize_ipv6 "$candidate") || return 1
    while IFS= read -r local_address; do
      local_address=${local_address%/*}
      normalized_local=$(secondary_normalize_ipv6 "$local_address") || continue
      [ "$normalized_candidate" = "$normalized_local" ] && return 0
    done < <(ip -o -6 addr show 2>/dev/null | awk '{print $4}')
  fi
  return 1
}

# Naive 的字面 IP 做本机地址检查；域名交给 Sing-box 的出站解析器，不冻结 DNS 结果。
# 这些静态检查不覆盖域名运行时返回的 IP，不能声称具备逐次解析结果的防回环校验。
# RFC1918/ULA 不在此一刀切禁止，保留 A/B 通过受信私网互联的部署能力。
secondary_validate_naive_server(){
  secondary_protocol_is_selected naive || return 0
  local first second normalized_v4 normalized_v6
  # 数字 IPv4 也可能匹配宽松的域名格式，必须先走 IP 校验，再处理真正的域名。
  if valid_ipv4 "$sec_server"; then
    sec_server=$(secondary_normalize_ipv4 "$sec_server") || return 1
    IFS='.' read -r first second _ _ <<< "$sec_server"
    if [ "$first" -eq 0 ] || [ "$first" -eq 127 ] || \
      { [ "$first" -eq 169 ] && [ "$second" -eq 254 ]; } || [ "$first" -ge 224 ]; then
      secondary_error "secp=naive 的 B 地址不能使用本机、链路本地、组播或保留 IPv4：$sec_server"
      return 1
    fi
  elif valid_ipv6 "$sec_server"; then
    sec_server=$(secondary_normalize_ipv6 "$sec_server") || {
      secondary_error "无法规范化 B 节点 IPv6 地址。"
      return 1
    }
    case "$sec_server" in
      0000:0000:0000:0000:0000:0000:0000:000[01]|0000:0000:0000:0000:0000:ffff:*|fe[89ab]*:*|ff*:*)
        secondary_error "secp=naive 的 B 地址不能使用本机、链路本地、组播或未指定 IPv6：$sec_server"
        return 1
        ;;
    esac
  elif valid_domain "$sec_server"; then
    return 0
  else
    secondary_error "secp=naive 的 B 地址必须是 IPv4 或 [IPv6]。"
    return 1
  fi

  # 提前复用本轮公网 IP 探测结果（仅基本公网地址，不做外部地理查询）；在停止旧服务前阻止 B 明确指回 A 自身形成递归。
  v4v6 basic
  normalized_v4=$(secondary_normalize_ipv4 "$v4" 2>/dev/null)
  normalized_v6=$(secondary_normalize_ipv6 "$v6" 2>/dev/null)
  [ -n "$normalized_v4" ] && [ "$sec_server" = "$normalized_v4" ] && {
    secondary_error "B 地址与 A VPS 的公网 IPv4 相同，已停止以防递归。"
    return 1
  }
  [ -n "$normalized_v6" ] && [ "$sec_server" = "$normalized_v6" ] && {
    secondary_error "B 地址与 A VPS 的公网 IPv6 相同，已停止以防递归。"
    return 1
  }
  secondary_server_is_local_address "$sec_server" && {
    secondary_error "B 地址属于 A VPS 的本地接口，已停止以防递归：$sec_server"
    return 1
  }
  # B 地址通过全部拒绝条件即为合法远端；必须显式成功，不能继承上一个“不是本机地址”的状态 1。
  return 0
}

secondary_init_naive_sidecar(){
  secondary_protocol_is_selected naive || return 0
  local port_file="$HOME/agsbx/naive_secondary_port" pass_file="$HOME/agsbx/naive_secondary_pass"
  local unprivileged_start upper
  unprivileged_start=$(sysctl -n net.ipv4.ip_unprivileged_port_start 2>/dev/null)
  case "$unprivileged_start" in ''|*[!0-9]*) unprivileged_start=1024 ;; esac
  [ "$unprivileged_start" -gt 200 ] || {
    secondary_error "当前系统允许普通进程绑定全部可用低位端口，无法安全建立 Naive TCP sidecar。"
    return 1
  }
  upper=$((unprivileged_start - 1))
  [ "$upper" -le 1023 ] || upper=1023
  naive_secondary_port=$(cat "$port_file" 2>/dev/null)
  case "$naive_secondary_port" in
    ''|*[!0-9]*) naive_secondary_port='' ;;
  esac
  if [ -z "$naive_secondary_port" ] || [ "$naive_secondary_port" -lt 200 ] || \
    [ "$naive_secondary_port" -gt "$upper" ] || [ "$naive_secondary_port" -eq 443 ] || \
    port_requested_for_deployment "$naive_secondary_port" tcp || port_is_listening "$naive_secondary_port"; then
    naive_secondary_port=$(get_free_privileged_port "$upper") || {
      secondary_error "未找到可用且受权限保护的 Naive 回环端口。"
      return 1
    }
    printf '%s\n' "$naive_secondary_port" > "$port_file"
  fi

  naive_secondary_user="agsbx-sidecar"
  if [ ! -s "$pass_file" ]; then
    tr -dc 'a-zA-Z0-9' </dev/urandom | head -c 32 > "$pass_file"
  fi
  naive_secondary_pass=$(cat "$pass_file" 2>/dev/null)
  if [ "${#naive_secondary_pass}" -ne 32 ]; then
    secondary_error "Naive sidecar 内部密码状态无效。"
    return 1
  fi
  case "$naive_secondary_pass" in *[!A-Za-z0-9]*) secondary_error "Naive sidecar 内部密码包含非法字符。"; return 1 ;; esac
  chmod 600 "$port_file" "$pass_file" 2>/dev/null
}

validate_naive_credentials(){
  [ -n "$naiveuser" ] && [ -n "$naivepass" ] || {
    echo "错误：Naive 公网认证的用户名和密码不能为空。"
    return 1
  }
  secondary_valid_text "$naiveuser" 255 && secondary_valid_text "$naivepass" 1024 || {
    echo "错误：Naive 凭据过长或包含控制字符，不能安全写入 Caddyfile/JSON。"
    return 1
  }
  case "$naiveuser" in
    *:*) echo "错误：Naive 用户名不能包含冒号，否则 HTTP Basic 认证无法无歧义转交。"; return 1 ;;
  esac
  # Caddy 双引号分词仅反转义 \"，不反转义 \\；禁止反斜线避免 Caddyfile 解析结果与导出凭据不一致。
  case "$naiveuser$naivepass" in
    *\\*) echo '错误：Naive 用户名和密码不能包含反斜线 \，以免 Caddyfile 解析结果与导出凭据不一致。'; return 1 ;;
  esac
  # Caddy 在分词前替换环境变量；引号不能保护 {$，未闭合的表达式也可能跨行替换。
  if [[ "$naiveuser" == *'{$'* || "$naivepass" == *'{$'* ]]; then
    echo '错误：Naive 用户名和密码不能包含连续的 {$，以免被 Caddy 当作环境变量替换。'
    return 1
  fi
  return 0
}

secondary_parse_userinfo(){
  local userinfo="$1" encoding="${2:-uri}" user_raw pass_raw
  [ -n "$userinfo" ] || { sec_has_auth=no; sec_username=''; sec_password=''; return 0; }
  case "$userinfo" in *:*) ;; *) secondary_error "代理认证信息必须使用 用户名:密码 格式。"; return 1 ;; esac
  user_raw=${userinfo%%:*}
  pass_raw=${userinfo#*:}
  if [ "$encoding" = raw ]; then
    # Base64 包裹的是原始凭据，字面 % 及其后字符不能再进行 URI 解码。
    sec_username="$user_raw"
    sec_password="$pass_raw"
  else
    sec_username=$(uri_percent_decode "$user_raw") || { secondary_error "代理用户名包含无效百分号编码。"; return 1; }
    sec_password=$(uri_percent_decode "$pass_raw") || { secondary_error "代理密码包含无效百分号编码。"; return 1; }
  fi
  [ -n "$sec_username" ] && [ -n "$sec_password" ] || { secondary_error "代理用户名和密码都不能为空。"; return 1; }
  secondary_valid_text "$sec_username" 255 && secondary_valid_text "$sec_password" 1024 && \
    secondary_valid_ascii "$sec_username" && secondary_valid_ascii "$sec_password" || {
    secondary_error "SOCKS/HTTP 二级代理认证仅支持可打印 ASCII，且认证信息不能过长。"
    return 1
  }
  sec_has_auth=yes
}

# 每次导入清空全部规范字段；不能继承上一个 URL 或调用环境中的 TLS/密钥选项。
secondary_reset_endpoint(){
  export -n sec_username sec_password sec_uuid sec_wg_private_key sec_wg_preshared_key sec_obfs_password 2>/dev/null || true
  sec_scheme='' sec_outbound_type='' sec_server='' sec_port='' sec_username='' sec_password=''
  sec_has_auth=no sec_method='' sec_label='' sec_source_format=uri sec_network=tcp_udp sec_tls_enabled=false
  sec_uuid='' sec_security=none sec_sni='' sec_flow='' sec_fp='' sec_public_key='' sec_short_id=''
  sec_transport=tcp sec_path='' sec_host='' sec_service_name='' sec_grpc_mode=gun sec_grpc_authority=''
  sec_spider_x='' sec_alpn='' sec_insecure=false sec_pin_sha256='' sec_obfs='' sec_obfs_password=''
  sec_ports='' sec_hop_interval=''
  sec_wg_private_key='' sec_wg_public_key='' sec_wg_preshared_key='' sec_wg_address=''
  sec_wg_allowed_ips='0.0.0.0/0,::/0' sec_wg_reserved='' sec_wg_mtu=1280 sec_wg_keepalive=0 sec_wg_dns=''
  sec_query_keys=() sec_query_values=()
}

secondary_query_has(){
  local key
  for key in "${sec_query_keys[@]}"; do [ "$key" != "$1" ] || return 0; done
  return 1
}

secondary_query_value(){
  local index
  for ((index=0; index<${#sec_query_keys[@]}; index++)); do
    if [ "${sec_query_keys[index]}" = "$1" ]; then printf '%s' "${sec_query_values[index]}"; return 0; fi
  done
  return 0
}

# 各协议只开放已实现的字段；先拆分原始分隔符，再分别解码名称和值一次。
# insecure/allowInsecure 是已有客户端会同时输出的别名，仅允许规范值相同的组合。
secondary_parse_query(){
  local scheme="$1" query="$2" allowed item raw_key key value index duplicate seen_raw='|'
  sec_query_keys=() sec_query_values=()
  case "$scheme" in
    socks5) allowed='|remarks|udp|method|' ;;
    ss|http|https) allowed='|remarks|' ;;
    vless) allowed='|remarks|type|security|sni|fp|alpn|insecure|encryption|flow|pbk|sid|spx|path|host|serviceName|mode|authority|headerType|' ;;
    trojan) allowed='|remarks|type|security|sni|fp|alpn|insecure|path|host|serviceName|mode|authority|headerType|' ;;
    hysteria2) allowed='|remarks|security|sni|alpn|insecure|pinSHA256|obfs|obfs-password|mport|' ;;
    wireguard) allowed='|remarks|publickey|address|allowedips|presharedkey|reserved|mtu|keepalive|dns|' ;;
    *) secondary_error "无法识别上游参数类型。"; return 1 ;;
  esac
  [ -n "$query" ] || { secondary_error "代理 URL 的 query 不能为空。"; return 1; }
  case "$query" in '&'*|*'&'|*'&&'*) secondary_error "代理 URL 的 query 包含空参数。"; return 1 ;; esac
  while [ -n "$query" ]; do
    item=${query%%&*}
    case "$query" in *'&'*) query=${query#*&} ;; *) query='' ;; esac
    case "$item" in *=*) ;; *) secondary_error "代理参数必须使用 名称=值 格式。"; return 1 ;; esac
    raw_key=$(uri_percent_decode "${item%%=*}") && value=$(uri_percent_decode "${item#*=}") || {
      secondary_error "代理参数包含无效百分号编码或控制字符。"; return 1;
    }
    [[ "$raw_key" =~ ^[A-Za-z][A-Za-z0-9_-]{0,63}$ ]] && secondary_valid_text "$value" 4096 || {
      secondary_error "代理参数名无效，或参数值过长、包含控制字符。"; return 1;
    }
    case "$seen_raw" in *"|$raw_key|"*) secondary_error "代理 URL 不能重复指定同一参数。"; return 1 ;; esac
    seen_raw="$seen_raw$raw_key|"
    key="$raw_key"
    case "$scheme:$key" in vless:allowInsecure|trojan:allowInsecure|hysteria2:allowInsecure) key=insecure ;; esac
    case "$allowed" in *"|$key|"*) ;; *) secondary_error "该代理 URL 包含未支持的参数，已拒绝以免丢失连接或安全设置。"; return 1 ;; esac
    if [ "$key" = insecure ]; then
      case "$value" in 0|false) value=false ;; 1|true) value=true ;; *) secondary_error "insecure 参数只支持 0、1、false 或 true。"; return 1 ;; esac
    fi
    duplicate=no
    for ((index=0; index<${#sec_query_keys[@]}; index++)); do
      [ "${sec_query_keys[index]}" = "$key" ] || continue
      if [ "$key" = insecure ] && [ "${sec_query_values[index]}" = "$value" ]; then duplicate=yes; break; fi
      secondary_error "代理 URL 的同义参数存在冲突。"; return 1
    done
    [ "$duplicate" != yes ] || continue
    sec_query_keys+=("$key") sec_query_values+=("$value")
    if [ "$key" = remarks ] && [ "${sec_fragment_present:-no}" != yes ]; then sec_label="$value"; fi
  done
  return 0
}

secondary_query_forbids(){
  local key
  for key in "$@"; do
    if secondary_query_has "$key"; then secondary_error "代理参数与所选安全或传输类型不相容。"; return 1; fi
  done
  return 0
}

secondary_uint_valid(){
  [[ "$1" =~ ^[0-9]{1,5}$ ]] && [ "$((10#$1))" -ge "$2" ] && [ "$((10#$1))" -le "$3" ]
}

secondary_text_bytes_valid(){
  local LC_ALL=C
  secondary_valid_text "$1" "$2"
}

# 密钥保持二进制语义；复用规范 Base64 的 32 字节检查，不经过会拒绝控制字节的文本解码器。
secondary_key32_normalize(){
  local key="$1"
  case "$key" in ''|*[!A-Za-z0-9+/_=-]*) return 1 ;; esac
  [[ "$key" != *[+/]* || "$key" != *[-_]* ]] || return 1
  key=${key//-/+}; key=${key//_/\/}
  [ "${#key}" -ne 43 ] || key="$key="
  ss2022_key_valid 2022-blake3-aes-256-gcm "$key" || return 1
  printf '%s' "$key"
}

secondary_header_host_valid(){
  local host="$1" port='' suffix='' has_port=no
  [ -n "$host" ] && [ "${#host}" -le 320 ] || return 1
  if [[ "$host" == \[* ]]; then
    suffix=${host#*\]}; host=${host#\[}; host=${host%%\]*}
    case "$host" in :*) [[ "$host" == ::* ]] || return 1 ;; esac
    case "$host" in *:) [[ "$host" == *:: ]] || return 1 ;; esac
    valid_ipv6 "$host" || return 1
    case "$suffix" in '') return 0 ;; :*) port=${suffix#:}; has_port=yes ;; *) return 1 ;; esac
  else
    case "$host" in *:*) port=${host##*:}; host=${host%:*}; has_port=yes ;; esac
    valid_domain "$host" || valid_ipv4 "$host" || return 1
  fi
  [ "$has_port" = no ] || valid_port "$port"
}

secondary_alpn_valid(){
  local item remainder="$1"
  case "$remainder" in ''|,*|*,|*,,*) return 1 ;; esac
  while [ -n "$remainder" ]; do
    item=${remainder%%,*}; case "$remainder" in *,*) remainder=${remainder#*,} ;; *) remainder='' ;; esac
    secondary_valid_ascii "$item" && [ "${#item}" -le 255 ] || return 1
    case "$item" in *[[:space:]]*) return 1 ;; esac
  done
}

secondary_port_list_normalize(){
  local input="$1" item first last output='' count=0
  case "$input" in ''|,*|*,|*,,*) return 1 ;; esac
  while [ -n "$input" ]; do
    item=${input%%,*}; case "$input" in *,*) input=${input#*,} ;; *) input='' ;; esac
    [[ "$item" =~ ^[0-9]{1,5}(-[0-9]{1,5})?$ ]] || return 1
    first=${item%%-*}; last=${item##*-}
    valid_port "$first" && valid_port "$last" || return 1
    first=$((10#$first)); last=$((10#$last)); [ "$first" -le "$last" ] || return 1
    item="$first"; [ "$first" = "$last" ] || item="$first-$last"
    output="${output:+$output,}$item"; count=$((count + 1)); [ "$count" -le 64 ] || return 1
  done
  printf '%s' "$output"
}

secondary_cidr_list_normalize(){
  local input="$1" mode="${2:-cidr}" item ip prefix max output=''
  case "$input" in ''|,*|*,|*,,*) return 1 ;; esac
  while [ -n "$input" ]; do
    item=${input%%,*}; case "$input" in *,*) input=${input#*,} ;; *) input='' ;; esac
    ip=${item%%/*}; prefix=''; [ "$ip" = "$item" ] || prefix=${item#*/}
    case "$ip" in *:)
      [[ "$ip" == *:: ]] || return 1 ;; esac
    case "$ip" in :*) [[ "$ip" == ::* ]] || return 1 ;; esac
    if valid_ipv4 "$ip"; then ip=$(secondary_normalize_ipv4 "$ip") || return 1; max=32
    elif valid_ipv6 "$ip"; then ip=$(secondary_normalize_ipv6 "$ip") || return 1; max=128
    else return 1; fi
    if [ "$mode" = ip ]; then
      [ "$item" = "${item%%/*}" ] || return 1
      item="$ip"
    else
      [ "${item%%/*}" != "$item" ] || prefix="$max"
      secondary_uint_valid "$prefix" 0 "$max" || return 1
      item="$ip/$((10#$prefix))"
    fi
    output="${output:+$output,}$item"
  done
  printf '%s' "$output"
}

secondary_validate_ss_method(){
  case "$sec_method" in
    aes-128-gcm|aes-256-gcm|chacha20-ietf-poly1305|2022-blake3-aes-128-gcm|2022-blake3-aes-256-gcm|2022-blake3-chacha20-poly1305) ;;
    *) secondary_error "SS 二级出站只支持已列明的 AEAD 和 Shadowsocks-2022 加密方法。"; return 1 ;;
  esac
}

secondary_validate_ss_key(){
  case "$sec_method" in aes-128-gcm|aes-256-gcm|chacha20-ietf-poly1305) return 0 ;; esac
  ss2022_key_valid "$sec_method" "$sec_password" || {
    secondary_error "SS 密钥须为规范的标准 Base64；aes-128 方法解码后为 16 字节，其余两种 2022 方法为 32 字节。"
    return 1
  }
}

secondary_parse_ss_url(){
  local body="$1" userinfo hostport decoded credentials method_raw password_raw query
  case "$body" in *\?*) query=${body#*\?}; body=${body%%\?*}; secondary_parse_query ss "$query" || return 1 ;; esac
  if [[ "$body" == *@* ]]; then
    body=${body%/}
    hostport=${body##*@}
    userinfo=${body%@*}
    case "$userinfo" in *@*) secondary_error "SS 用户信息中的 @ 必须进行百分号编码。"; return 1 ;; esac
    if [[ "$userinfo" == *:* ]]; then
      method_raw=${userinfo%%:*}
      password_raw=${userinfo#*:}
      sec_method=$(uri_percent_decode "$method_raw") || { secondary_error "SS method 包含无效百分号编码。"; return 1; }
      sec_password=$(uri_percent_decode "$password_raw") || { secondary_error "SS 密钥包含无效百分号编码。"; return 1; }
      sec_source_format=sip002
    else
      decoded=$(base64_decode_compat "$userinfo") || { secondary_error "SS SIP002 userinfo Base64 解码失败。"; return 1; }
      case "$decoded" in *:*) ;; *) secondary_error "SS userinfo 缺少 method:password。"; return 1 ;; esac
      sec_method=${decoded%%:*}
      sec_password=${decoded#*:}
      case "$sec_method" in 2022-*) secondary_error "AEAD-2022 的 SIP002 userinfo 不能使用 Base64URL。"; return 1 ;; esac
      sec_source_format=sip002-base64
    fi
  else
    decoded=$(base64_decode_compat "$body") || { secondary_error "旧式 SS URL Base64 解码失败。"; return 1; }
    secondary_valid_text "$decoded" 4096 || { secondary_error "旧式 SS URL 解码结果包含控制字符或过长。"; return 1; }
    case "$decoded" in *:*@*) ;; *) secondary_error "旧式 SS URL 缺少 method:password@server:port。"; return 1 ;; esac
    credentials=${decoded%@*}
    hostport=${decoded##*@}
    sec_method=${credentials%%:*}
    sec_password=${credentials#*:}
    sec_source_format=legacy
  fi
  secondary_valid_text "$sec_method" 64 && secondary_text_bytes_valid "$sec_password" 512 || {
    secondary_error "SS method 或密钥过长、为空或包含控制字符。"
    return 1
  }
  [ -n "$sec_method" ] && [ -n "$sec_password" ] || { secondary_error "SS method 和密钥不能为空。"; return 1; }
  secondary_validate_ss_method || return 1
  secondary_validate_ss_key || return 1
  secondary_split_hostport "$hostport" || return 1
  sec_scheme=ss
  sec_outbound_type=shadowsocks
  sec_username=''
  sec_has_auth=no
  sec_tls_enabled=false
  sec_network=tcp_udp
}

secondary_parse_socks_query(){
  local value
  secondary_parse_query socks5 "$1" || return 1
  if secondary_query_has udp; then
    value=$(secondary_query_value udp)
    case "$value" in 0) sec_network=tcp ;; 1) sec_network=tcp_udp ;;
      *) secondary_error "SOCKS URL 的 udp 参数只能为 0 或 1。"; return 1 ;;
    esac
  fi
  if secondary_query_has method && [ "$(secondary_query_value method)" != auto ]; then
    secondary_error "SOCKS URL 的 method 参数仅支持 auto。"; return 1
  fi
  return 0
}

secondary_parse_socks_url(){
  local body="$1" authority userinfo='' decoded query encoding=uri source_format=uri
  sec_network=tcp_udp
  case "$body" in
    *\?*)
      query=${body#*\?}
      body=${body%%\?*}
      secondary_parse_socks_query "$query" || return 1
      ;;
  esac
  if [[ "$body" == *@* ]]; then
    authority=${body##*@}
    userinfo=${body%@*}
    case "$userinfo" in *@*) secondary_error "URI 认证信息中的 @ 必须进行百分号编码。"; return 1 ;; esac
    [ -n "$userinfo" ] || { secondary_error "SOCKS URL 的认证信息为空。"; return 1; }
    if [[ "$userinfo" != *:* ]]; then
      userinfo=$(uri_percent_decode "$userinfo") || { secondary_error "SOCKS userinfo Base64 的外层百分号编码无效。"; return 1; }
      userinfo=$(base64_decode_compat "$userinfo") || { secondary_error "SOCKS userinfo Base64 解码失败。"; return 1; }
      encoding=raw
      source_format=base64-userinfo
    else
      case "$userinfo" in */*) secondary_error "URI 认证信息中的 / 必须进行百分号编码。"; return 1 ;; esac
    fi
    authority=${authority%/}
    case "$authority" in */*) secondary_error "SOCKS URL 只允许空路径或结尾的 /。"; return 1 ;; esac
  elif [[ "$body" == *:* ]]; then
    authority=${body%/}
    case "$authority" in */*) secondary_error "SOCKS URL 只允许空路径或结尾的 /。"; return 1 ;; esac
  else
    # 整体编码中的 / 属于 Base64 字符集，不能按 URI 路径截掉。
    body=$(uri_percent_decode "$body") || { secondary_error "SOCKS URL Base64 的外层百分号编码无效。"; return 1; }
    decoded=$(base64_decode_compat "$body") || { secondary_error "SOCKS URL Base64 解码失败。"; return 1; }
    case "$decoded" in *:*@*) ;; *) secondary_error "SOCKS URL 解码后须为 用户名:密码@服务器:端口。"; return 1 ;; esac
    userinfo=${decoded%@*}
    authority=${decoded##*@}
    encoding=raw
    source_format=base64
  fi
  secondary_parse_userinfo "$userinfo" "$encoding" || return 1
  if [ "$sec_has_auth" = yes ] && ! secondary_valid_text "$sec_password" 255; then
    secondary_error "SOCKS5 用户名和密码分别不能超过 255 字节。"
    return 1
  fi
  secondary_split_hostport "$authority" || return 1
  sec_scheme=socks5
  sec_outbound_type=socks
  sec_tls_enabled=false
  sec_method=''
  sec_source_format="$source_format"
}

secondary_parse_generic_url(){
  local scheme="$1" body="$2" authority userinfo='' has_userinfo=no query
  case "$body" in *\?*) query=${body#*\?}; body=${body%%\?*}; secondary_parse_query "$scheme" "$query" || return 1 ;; esac
  body=${body%/}
  case "$body" in */*) secondary_error "$scheme URL 只允许空路径或结尾的 /。"; return 1 ;; esac
  authority="$body"
  if [[ "$authority" == *@* ]]; then
    has_userinfo=yes
    userinfo=${authority%@*}
    authority=${authority##*@}
    case "$userinfo" in *@*) secondary_error "认证信息中的 @ 必须进行百分号编码。"; return 1 ;; esac
  fi
  [ "$has_userinfo" = no ] || [ -n "$userinfo" ] || { secondary_error "$scheme URL 的认证信息为空。"; return 1; }
  secondary_parse_userinfo "$userinfo" || return 1
  if [ "$scheme" = http ] || [ "$scheme" = https ]; then
    case "$sec_username" in *:*) secondary_error "HTTP Basic 用户名不能包含冒号。"; return 1 ;; esac
  fi
  secondary_split_hostport "$authority" || return 1
  sec_scheme="$scheme"
  case "$scheme" in
    http)   sec_outbound_type=http; sec_security=none; sec_tls_enabled=false; sec_network=tcp ;;
    https)  sec_outbound_type=http; sec_security=tls; sec_tls_enabled=true; sec_sni="$sec_server"; sec_network=tcp ;;
  esac
  sec_method=''
  sec_source_format=uri
}

secondary_load_tls_options(){
  sec_sni=$(secondary_query_value sni)
  sec_alpn=$(secondary_query_value alpn)
  sec_fp=$(secondary_query_value fp)
  sec_insecure=$(secondary_query_value insecure); sec_insecure=${sec_insecure:-false}
  if [ "$sec_security" = none ]; then
    secondary_query_forbids sni alpn fp insecure pbk sid spx || return 1
    return 0
  fi
  sec_tls_enabled=true
  if secondary_query_has sni && [ -z "$sec_sni" ]; then secondary_error "TLS SNI 不能显式设为空。"; return 1; fi
  sec_sni=${sec_sni:-$sec_server}
  { valid_domain "$sec_sni" || valid_ip "$sec_sni"; } && [ "${#sec_sni}" -le 253 ] || {
    secondary_error "TLS SNI 必须是有效域名或 IP。"; return 1;
  }
  if secondary_query_has alpn && ! secondary_alpn_valid "$sec_alpn"; then
    secondary_error "ALPN 必须为非空、无空白的可打印 ASCII 项，以逗号分隔。"; return 1
  fi
  if [ "$sec_scheme" = vless ] || [ "$sec_scheme" = trojan ]; then
    if ! secondary_query_has fp; then sec_fp=chrome; fi
    case "$sec_fp" in chrome|firefox|safari|ios|android|edge|360|qq|random|randomized) ;;
      *) secondary_error "TLS 指纹不在当前支持范围内。"; return 1 ;;
    esac
  fi
  if [ "$sec_security" = reality ]; then
    secondary_query_forbids insecure || return 1
    sec_public_key=$(secondary_query_value pbk)
    [[ "$sec_public_key" =~ ^[A-Za-z0-9_-]{43}$ ]] && secondary_key32_normalize "$sec_public_key" >/dev/null || {
      secondary_error "Reality 必须提供有效的 32 字节 Base64URL 公钥。"; return 1;
    }
    sec_short_id=$(secondary_query_value sid)
    [[ "$sec_short_id" =~ ^[0-9A-Fa-f]{0,16}$ ]] && [ "$((${#sec_short_id} % 2))" -eq 0 ] || {
      secondary_error "Reality short ID 必须为空或最多 16 个偶数位十六进制字符。"; return 1;
    }
    sec_short_id=$(printf '%s' "$sec_short_id" | tr A-F a-f)
    sec_spider_x=$(secondary_query_value spx)
    secondary_text_bytes_valid "$sec_spider_x" 2048 && [[ -z "$sec_spider_x" || "$sec_spider_x" == /* ]] || {
      secondary_error "Reality spx 必须为空或以 / 开头的路径，且不能过长。"; return 1;
    }
  else
    secondary_query_forbids pbk sid spx || return 1
  fi
  return 0
}

# VLESS/Trojan 的 userinfo 是独立认证字段，不套用 SOCKS 的 username:password 约定。
secondary_parse_tls_proxy_url(){
  local scheme="$1" body="$2" query authority auth value
  sec_scheme="$scheme"; sec_outbound_type="$scheme"
  [ "$scheme" != trojan ] || sec_security=tls
  case "$body" in *\?*) query=${body#*\?}; body=${body%%\?*}; secondary_parse_query "$scheme" "$query" || return 1 ;; esac
  case "$body" in *@*) ;; *) secondary_error "VLESS/Trojan URL 必须包含认证信息。"; return 1 ;; esac
  auth=${body%@*}; authority=${body##*@}; authority=${authority%/}
  case "$auth" in *@*|*/*) secondary_error "代理认证信息中的 @ 或 / 必须进行百分号编码。"; return 1 ;; esac
  auth=$(uri_percent_decode "$auth") || { secondary_error "代理认证信息的百分号编码无效。"; return 1; }
  [ -n "$auth" ] && secondary_text_bytes_valid "$auth" 1024 || { secondary_error "代理认证信息为空、过长或包含控制字符。"; return 1; }
  secondary_split_hostport "$authority" || return 1
  sec_has_auth=yes
  if [ "$scheme" = vless ]; then
    [[ "$auth" =~ ^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$ ]] || {
      secondary_error "VLESS 认证信息必须是规范 UUID。"; return 1;
    }
    sec_uuid=$(printf '%s' "$auth" | tr A-F a-f)
    if secondary_query_has encryption && [ "$(secondary_query_value encryption)" != none ]; then
      secondary_error "当前 VLESS 二级导入仅支持 encryption=none；不能丢弃其他加密设置。"; return 1
    fi
    sec_flow=$(secondary_query_value flow)
    case "$sec_flow" in ''|xtls-rprx-vision) ;; *) secondary_error "当前仅支持空 flow 或 xtls-rprx-vision。"; return 1 ;; esac
  else
    sec_password="$auth"
  fi
  if secondary_query_has security; then sec_security=$(secondary_query_value security); fi
  case "$scheme:$sec_security" in vless:none|vless:tls|vless:reality|trojan:tls) ;;
    *) secondary_error "VLESS 仅支持 none/TLS/Reality，Trojan 必须使用 TLS。"; return 1 ;;
  esac
  if secondary_query_has type; then sec_transport=$(secondary_query_value type); fi
  case "$sec_transport" in raw) sec_transport=tcp ;; tcp|ws|grpc) ;; *) secondary_error "此代理仅支持 TCP/RAW、WebSocket 或 gRPC 传输。"; return 1 ;; esac
  case "$sec_transport" in
    tcp)
      secondary_query_forbids path host serviceName mode authority || return 1
      if secondary_query_has headerType && [ "$(secondary_query_value headerType)" != none ]; then
        secondary_error "TCP 二级导入不支持额外 headerType 伪装。"; return 1
      fi
      ;;
    ws)
      secondary_query_forbids serviceName mode authority headerType || return 1
      sec_path=$(secondary_query_value path); secondary_query_has path || sec_path=/
      [[ "$sec_path" == /* ]] && secondary_text_bytes_valid "$sec_path" 2048 || { secondary_error "WebSocket path 必须以 / 开头且不能过长。"; return 1; }
      sec_host=$(secondary_query_value host)
      if secondary_query_has host && ! secondary_header_host_valid "$sec_host"; then secondary_error "WebSocket Host 必须是有效主机名或 IP，可带端口。"; return 1; fi
      ;;
    grpc)
      secondary_query_forbids path host headerType || return 1
      sec_service_name=$(secondary_query_value serviceName)
      [ -n "$sec_service_name" ] && secondary_text_bytes_valid "$sec_service_name" 1024 || { secondary_error "gRPC 必须提供非空且不过长的 serviceName。"; return 1; }
      if secondary_query_has mode; then sec_grpc_mode=$(secondary_query_value mode); fi
      case "$sec_grpc_mode" in gun|multi|guna) ;; *) secondary_error "gRPC mode 仅支持 gun、multi 或 guna。"; return 1 ;; esac
      sec_grpc_authority=$(secondary_query_value authority)
      [ -z "$sec_grpc_authority" ] || secondary_header_host_valid "$sec_grpc_authority" || { secondary_error "gRPC authority 必须是有效主机名或 IP，可带端口。"; return 1; }
      ;;
  esac
  if [ -n "$sec_flow" ] && { [ "$sec_transport" != tcp ] || [ "$sec_security" = none ]; }; then
    secondary_error "Vision 仅支持带 TLS 或 Reality 的 TCP/RAW 传输。"; return 1
  fi
  secondary_load_tls_options
}

secondary_parse_hysteria2_url(){
  local body="$1" query auth='' authority host ports first authority_multi=no
  sec_scheme=hysteria2 sec_outbound_type=hysteria2 sec_security=tls
  case "$body" in *\?*) query=${body#*\?}; body=${body%%\?*}; secondary_parse_query hysteria2 "$query" || return 1 ;; esac
  if [[ "$body" == *@* ]]; then
    auth=${body%@*}; body=${body##*@}
    [ -n "$auth" ] || { secondary_error "Hysteria2 的认证字段不能显式为空。"; return 1; }
  fi
  case "$auth" in *@*|*/*) secondary_error "Hysteria2 认证信息中的 @ 或 / 必须进行百分号编码。"; return 1 ;; esac
  sec_password=$(uri_percent_decode "$auth") || { secondary_error "Hysteria2 认证信息百分号编码无效。"; return 1; }
  secondary_text_bytes_valid "$sec_password" 1024 || { secondary_error "Hysteria2 认证信息过长或包含控制字符。"; return 1; }
  [ -z "$sec_password" ] || sec_has_auth=yes
  authority=${body%/}
  if [[ "$authority" == \[* ]]; then
    case "$authority" in *']:'*) ports=${authority##*]:}; host=${authority%:*} ;; *']') host="$authority"; ports=443 ;; *) secondary_error "Hysteria2 IPv6 端点格式无效。"; return 1 ;; esac
  else
    case "$authority" in *:*) host=${authority%:*}; ports=${authority##*:} ;; *) host="$authority"; ports=443 ;; esac
  fi
  case "$ports" in *,*|*-*) authority_multi=yes ;; esac
  ports=$(secondary_port_list_normalize "$ports") || { secondary_error "Hysteria2 端口必须是有效端口或以逗号分隔的端口/范围。"; return 1; }
  if secondary_query_has mport; then
    [ "$authority_multi" = no ] || { secondary_error "Hysteria2 不能同时在端点和 mport 中指定端口跳跃。"; return 1; }
    ports=$(secondary_port_list_normalize "$(secondary_query_value mport)") || { secondary_error "Hysteria2 mport 范围无效。"; return 1; }
    sec_ports="$ports"
  elif [ "$authority_multi" = yes ]; then sec_ports="$ports"; fi
  first=${ports%%,*}; first=${first%%-*}
  secondary_split_hostport "$host:$first" || return 1
  if secondary_query_has security && [ "$(secondary_query_value security)" != tls ]; then secondary_error "Hysteria2 必须使用 TLS。"; return 1; fi
  sec_obfs=$(secondary_query_value obfs); sec_obfs_password=$(secondary_query_value obfs-password)
  if secondary_query_has obfs || secondary_query_has obfs-password; then
    [ "$sec_obfs" = salamander ] && [ -n "$sec_obfs_password" ] && secondary_text_bytes_valid "$sec_obfs_password" 1024 || {
      secondary_error "Hysteria2 仅支持 salamander，且须同时提供非空 obfs-password。"; return 1;
    }
  fi
  sec_pin_sha256=$(secondary_query_value pinSHA256)
  if secondary_query_has pinSHA256; then
    [[ "$sec_pin_sha256" =~ ^[0-9A-Fa-f]{64}$ || "$sec_pin_sha256" =~ ^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$ ]] || {
      secondary_error "pinSHA256 必须是 64 位十六进制，或 32 组以冒号分隔的十六进制字节。"; return 1;
    }
    sec_pin_sha256=${sec_pin_sha256//:/}
    sec_pin_sha256=$(printf '%s' "$sec_pin_sha256" | tr A-F a-f)
  fi
  secondary_load_tls_options
}

# WireGuard URL 采用 v2rayN 的 userinfo/private-key 与小写参数布局；不推测其他厂商格式。
secondary_parse_wireguard_url(){
  local body="$1" query authority key value item count=0 reserved=''
  sec_scheme=wireguard sec_outbound_type=wireguard
  case "$body" in *\?*) query=${body#*\?}; body=${body%%\?*}; secondary_parse_query wireguard "$query" || return 1 ;; esac
  case "$body" in *@*) ;; *) secondary_error "WireGuard URL 必须包含私钥和端点。"; return 1 ;; esac
  key=${body%@*}; authority=${body##*@}; authority=${authority%/}
  case "$key" in *@*) secondary_error "WireGuard 私钥格式无效。"; return 1 ;; esac
  key=$(uri_percent_decode "$key") && sec_wg_private_key=$(secondary_key32_normalize "$key") || {
    secondary_error "WireGuard 私钥必须是规范的 32 字节 Base64。"; return 1;
  }
  sec_has_auth=yes
  secondary_split_hostport "$authority" || return 1
  sec_wg_public_key=$(secondary_key32_normalize "$(secondary_query_value publickey)") || { secondary_error "WireGuard 必须提供有效的 32 字节公钥。"; return 1; }
  if secondary_query_has presharedkey; then
    sec_wg_preshared_key=$(secondary_key32_normalize "$(secondary_query_value presharedkey)") || { secondary_error "WireGuard 预共享密钥必须是规范的 32 字节 Base64。"; return 1; }
  fi
  sec_wg_address=$(secondary_cidr_list_normalize "$(secondary_query_value address)") || { secondary_error "WireGuard 必须提供有效的隧道 IP/CIDR 地址，以逗号分隔。"; return 1; }
  if secondary_query_has allowedips; then
    sec_wg_allowed_ips=$(secondary_cidr_list_normalize "$(secondary_query_value allowedips)") || { secondary_error "WireGuard allowedips 必须是有效 IP/CIDR 列表。"; return 1; }
  fi
  if secondary_query_has dns; then
    sec_wg_dns=$(secondary_cidr_list_normalize "$(secondary_query_value dns)" ip) || { secondary_error "WireGuard dns 仅支持以逗号分隔的 IP 地址。"; return 1; }
  fi
  if secondary_query_has mtu; then
    value=$(secondary_query_value mtu)
    secondary_uint_valid "$value" 576 9000 || { secondary_error "WireGuard MTU 必须是 576-9000 的整数。"; return 1; }
    sec_wg_mtu=$((10#$value))
  fi
  if [[ "$sec_wg_address" == *:* ]] && [ "$sec_wg_mtu" -lt 1280 ]; then secondary_error "包含 IPv6 隧道地址时 WireGuard MTU 不能小于 1280。"; return 1; fi
  if secondary_query_has keepalive; then
    value=$(secondary_query_value keepalive)
    secondary_uint_valid "$value" 0 65535 || { secondary_error "WireGuard keepalive 必须是 0-65535 的秒数。"; return 1; }
    sec_wg_keepalive=$((10#$value))
  fi
  if secondary_query_has reserved; then
    value=$(secondary_query_value reserved)
    case "$value" in ''|,*|*,|*,,*) secondary_error "WireGuard reserved 必须包含三个逗号分隔的字节。"; return 1 ;; esac
    while [ -n "$value" ]; do
      item=${value%%,*}; case "$value" in *,*) value=${value#*,} ;; *) value='' ;; esac
      secondary_uint_valid "$item" 0 255 || { secondary_error "WireGuard reserved 的每个字节必须为 0-255。"; return 1; }
      reserved="${reserved:+$reserved,}$((10#$item))"; count=$((count + 1))
    done
    [ "$count" -eq 3 ] || { secondary_error "WireGuard reserved 必须恰好包含三个字节。"; return 1; }
    sec_wg_reserved="$reserved"
  fi
  return 0
}

parse_secondary_url(){
  local raw="$1" body scheme rest label_raw='' sec_fragment_present=no
  secondary_reset_endpoint
  [ -n "$raw" ] || { secondary_error "B 节点 URL 不能为空。"; return 1; }
  [ "${#raw}" -le 4096 ] && secondary_valid_text "$raw" 4096 || {
    secondary_error "B 节点 URL 过长或包含控制字符。"
    return 1
  }
  body=${raw%%#*}
  if [ "$body" != "$raw" ]; then
    sec_fragment_present=yes
    label_raw=${raw#*#}
    case "$label_raw" in *'#'*) secondary_error "URL fragment 中的 # 必须进行百分号编码。"; return 1 ;; esac
  fi
  sec_label=$(uri_percent_decode "$label_raw") || { secondary_error "URL 节点名称包含无效百分号编码。"; return 1; }
  secondary_valid_text "$sec_label" 4096 || { secondary_error "URL 节点名称包含控制字符。"; return 1; }
  case "$body" in *://*) ;; *) secondary_error "B 节点 URL 缺少协议头。"; return 1 ;; esac
  scheme=$(printf '%s' "${body%%://*}" | tr 'A-Z' 'a-z')
  rest=${body#*://}
  case "$scheme" in
    ss) secondary_parse_ss_url "$rest" ;;
    socks|socks5) secondary_parse_socks_url "$rest" ;;
    http|https) secondary_parse_generic_url "$scheme" "$rest" ;;
    vless|trojan) secondary_parse_tls_proxy_url "$scheme" "$rest" ;;
    hysteria2|hy2) secondary_parse_hysteria2_url "$rest" ;;
    wireguard|wg) secondary_parse_wireguard_url "$rest" ;;
    *) secondary_error "不支持的 B 节点 URL（支持 SS、SOCKS5、HTTP(S)、VLESS、Trojan、Hysteria2 和 WireGuard）。"; return 1 ;;
  esac
}

# 只读保存的依赖标记；不把运行期 shell 变量当成重启/回滚时的事实来源。
secondary_saved_ids(){
  local id seen=',' values p numbered_present=no
  if [ ! -e "$HOME/agsbx/secondary_ids" ] && [ ! -L "$HOME/agsbx/secondary_ids" ]; then
    for p in "$HOME/agsbx"/secondary_b*_*; do
      [ -e "$p" ] || [ -L "$p" ] || continue
      numbered_present=yes
      break
    done
    # 存在编号型二级代理文件却缺失 secondary_ids，明确视为状态损坏，不静默回退为旧格式或无转接。
    [ "$numbered_present" = no ] || return 1
    if [ -L "$HOME/agsbx/secondary_secp" ] || { [ -e "$HOME/agsbx/secondary_secp" ] && [ ! -f "$HOME/agsbx/secondary_secp" ]; }; then
      return 1
    fi
    if [ -s "$HOME/agsbx/secondary_secp" ]; then
      printf '0\n'
      return 0
    fi
    for p in "$HOME/agsbx/secondary_secp" "$HOME/agsbx/secondary_meta" "$HOME/agsbx/secondary_backends" "$HOME/agsbx/secondary_bridge_port" "$HOME/agsbx/secondary_bridge_pass"; do
      [ -e "$p" ] || [ -L "$p" ] || continue
      return 1
    done
    return 0
  fi
  [ ! -L "$HOME/agsbx/secondary_ids" ] && [ -f "$HOME/agsbx/secondary_ids" ] || return 1
  values=$(cat "$HOME/agsbx/secondary_ids") || return 1
  [ -n "$values" ] || return 1
  while IFS= read -r id; do
    case "$id" in [1-9]|1[0-6]) ;; *) return 1 ;; esac
    case "$seen" in *",$id,"*) return 1 ;; esac
    seen="$seen$id,"
    p=$(secondary_saved_path "$id" secp)
    [ -f "$p" ] && [ ! -L "$p" ] && [ -s "$p" ] || return 1
  done <<< "$values"
  printf '%s\n' "$values"
}

secondary_saved_path(){
  if [ "$1" = 0 ]; then printf '%s/agsbx/secondary_%s' "$HOME" "$2"
  else printf '%s/agsbx/secondary_b%s_%s' "$HOME" "$1" "$2"; fi
}

# 校验单个二级代理 backends 状态文件完整性，防止空白文件或缺少关键字段被误判为无需转接。
secondary_validate_backends_file(){
  local path="$1" id="$2" line key val seen_xray=no seen_mita=no any_line=no
  if [ -L "$path" ] || { [ -e "$path" ] && [ ! -f "$path" ]; }; then
    return 1
  fi
  if [ ! -e "$path" ]; then
    # 编号型配置必须有 backends 文件；旧格式（id=0）若已有 bridge_port 也必须有 backends。
    if [ "$id" != 0 ] || [ -e "$(secondary_saved_path "$id" bridge_port)" ] || [ -L "$(secondary_saved_path "$id" bridge_port)" ]; then
      return 1
    fi
    return 0
  fi
  [ -s "$path" ] || return 1
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    any_line=yes
    case "$line" in
      *=*) key="${line%%=*}"; val="${line#*=}" ;;
      *) return 1 ;;
    esac
    case "$key" in
      xray)
        case "$val" in none|native|bridge) seen_xray=yes ;; *) return 1 ;; esac ;;
      mita)
        case "$val" in none|native|bridge) seen_mita=yes ;; *) return 1 ;; esac ;;
      dns)
        [ -n "$val" ] || return 1 ;;
      *) return 1 ;;
    esac
  done < "$path"
  [ "$any_line" = yes ] || return 1
  if [ "$id" != 0 ]; then
    [ "$seen_xray" = yes ] && [ "$seen_mita" = yes ] || return 1
  fi
  return 0
}

# 三态返回：0=需要转接，1=确定无需转接，2=二级代理状态损坏（禁止宣告就绪）。
secondary_bridge_requirement(){
  local source="$1" ids id path need_bridge=no
  case "$source" in xray|mita) ;; *) return 2 ;; esac
  ids=$(secondary_saved_ids) || return 2
  [ -n "$ids" ] || return 1
  for id in $ids; do
    path=$(secondary_saved_path "$id" backends)
    secondary_validate_backends_file "$path" "$id" || return 2
    if [ -f "$path" ] && grep -Fxq "$source=bridge" "$path" 2>/dev/null; then
      need_bridge=yes
    fi
  done
  [ "$need_bridge" = yes ] && return 0 || return 1
}

secondary_saved_uses_bridge(){
  local rc
  secondary_bridge_requirement "$1"
  rc=$?
  # 状态损坏时 fail-closed 视为需要转接，并由调用方/ensure_bridge 拒绝宣告就绪。
  [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ]
}

secondary_has_xray_selection(){
  local protocol
  local -a choices
  IFS=',' read -r -a choices <<< "$secondary_protocols"
  for protocol in "${choices[@]}"; do
    [ "$(secondary_protocol_core "$protocol")" = xr ] && return 0
  done
  return 1
}

secondary_finalize_backends(){
  secondary_each secondary_finalize_backends_one
}

secondary_finalize_backends_one(){
  local protocol
  local -a choices
  secondary_xray_backend=none
  secondary_mita_backend=none
  secondary_need_singbox=no
  secondary_bridge_required=no
  [ "$secondary_prepared" = yes ] || return 0
  IFS=',' read -r -a choices <<< "$secondary_protocols"
  for protocol in "${choices[@]}"; do
    [ "$(secondary_protocol_core "$protocol")" != sb ] || secondary_need_singbox=yes
  done
  if secondary_has_xray_selection; then
    # 原生能力由 VPS 上实际的内核解析器确认；不根据 GUI 或协议名字猜版本。
    [ -x "$HOME/agsbx/xray" ] || upxray || return 1
    if secondary_probe_xray_outbound "$HOME/agsbx/xray"; then
      secondary_xray_backend=native
    else
      secondary_xray_backend=bridge
      secondary_bridge_required=yes
      secondary_need_singbox=yes
    fi
  fi
  if secondary_protocol_is_selected mieru; then
    # Mita 原生 SOCKS5 把目标域名交给 B；其他协议或 TCP-only 要由本机桥承载。
    if [ "$sec_scheme" = socks5 ] && [ "$sec_network" = tcp_udp ]; then
      secondary_mita_backend=native
    else
      secondary_mita_backend=bridge
      secondary_bridge_required=yes
      secondary_need_singbox=yes
    fi
  fi
  if [ "$secondary_need_singbox" = yes ]; then
    secondary_singbox_supported || { secondary_error "${secondary_capability_error:-A → B 的协议参数不能由当前 Sing-box 适配器完整表达，已停止。}"; return 1; }
    require_service_slot sing-box || return 1
  fi
  if [ "$secondary_xray_backend" != none ]; then echo "A 的 Xray → B${secondary_current_id}：$secondary_xray_backend（bridge 表示经 A 本机 Sing-box）。"; fi
  if [ "$secondary_mita_backend" != none ]; then echo "A 的 Mita → B${secondary_current_id}：$secondary_mita_backend。"; fi
}

secondary_init_bridge(){
  local secondary_allocated_bridge_ports=','
  secondary_each secondary_init_bridge_one
}

secondary_init_bridge_one(){
  export -n secondary_bridge_pass 2>/dev/null || true
  secondary_bridge_port=''
  secondary_bridge_user='agsbx-core-bridge'
  secondary_bridge_pass=''
  [ "$secondary_bridge_required" = yes ] || return 0
  local threshold upper attempt candidate state_file port_file="$HOME/agsbx/secondary_b${secondary_current_id}_bridge_port" pass_file="$HOME/agsbx/secondary_b${secondary_current_id}_bridge_pass"
  for state_file in "$port_file" "$pass_file"; do
    if [ -L "$state_file" ] || { [ -e "$state_file" ] && [ ! -f "$state_file" ]; }; then
      secondary_error "内核转接状态文件类型异常，拒绝读取或覆盖。"; return 1
    fi
  done
  threshold=$(sysctl -n net.ipv4.ip_unprivileged_port_start 2>/dev/null)
  case "$threshold" in ''|*[!0-9]*) secondary_error "无法确认本机转接端口的权限保护。"; return 1 ;; esac
  [ "$threshold" -gt 200 ] || { secondary_error "本机低位端口未受权限保护，无法安全建立内核转接。"; return 1; }
  upper=$((threshold - 1)); [ "$upper" -le 1023 ] || upper=1023
  for attempt in {1..20}; do
    candidate=$(get_free_privileged_port "$upper") || return 1
    [ "$candidate" != "$naive_secondary_port" ] || continue
    case "$secondary_allocated_bridge_ports" in *",$candidate,"*) continue ;; esac
    secondary_bridge_port="$candidate"; break
  done
  valid_port "$secondary_bridge_port" || { secondary_error "无法分配独立的本机转接端口。"; return 1; }
  secondary_allocated_bridge_ports="$secondary_allocated_bridge_ports$secondary_bridge_port,"
  atomic_text_file "$port_file" "$secondary_bridge_port" || return 1
  if [ ! -s "$pass_file" ]; then
    secondary_bridge_pass=$(openssl rand -hex 24) || return 1
    atomic_text_file "$pass_file" "$secondary_bridge_pass" || return 1
  else secondary_bridge_pass=$(cat "$pass_file") || return 1; fi
  [[ "$secondary_bridge_pass" =~ ^[0-9a-f]{48}$ ]] || { secondary_error "内核转接凭据状态无效。"; return 1; }
  chmod 600 "$port_file" "$pass_file" || return 1
}

append_secondary_bridge_inbound(){
  secondary_each append_secondary_bridge_inbound_one
}

append_secondary_bridge_inbound_one(){
  [ "$secondary_bridge_required" = yes ] || return 0
  cat >> "$HOME/agsbx/sb.json" <<EOF
    {
      "type": "socks", "tag": "$secondary_bridge_tag",
      "listen": "127.0.0.1", "listen_port": $secondary_bridge_port,
      "users": [{"username": "$secondary_bridge_user", "password": "$secondary_bridge_pass"}]
    },
EOF
}

secondary_wait_bridge(){
  local port attempt ids id path ready found=no source="${1:-}"
  ids=$(secondary_saved_ids) || return 1
  for id in $ids; do
    path=$(secondary_saved_path "$id" backends)
    secondary_validate_backends_file "$path" "$id" || return 1
    [ -f "$path" ] || continue
    if [ -n "$source" ]; then grep -Fxq "$source=bridge" "$path" || continue
    else grep -Eq '^(xray|mita)=bridge$' "$path" || continue; fi
    found=yes
    path=$(secondary_saved_path "$id" bridge_port)
    [ -f "$path" ] && [ ! -L "$path" ] || return 1
    port=$(cat "$path") || return 1
    valid_port "$port" || return 1
    ready=no
    local deadline=$((SECONDS + 10))
    while :; do
      if component_owns_listener sing-box "$port" tcp; then ready=yes; break; fi
      [ "$SECONDS" -lt "$deadline" ] || break
      agsbx_poll_sleep 0.25
    done
    [ "$ready" = yes ] || return 1
  done
  [ "$found" = yes ]
}

secondary_ensure_bridge(){
  local req_rc
  secondary_bridge_requirement "$1"
  req_rc=$?
  case "$req_rc" in
    1) return 0 ;;
    2)
      echo "错误：二级代理状态文件缺失或损坏（secondary_ids/backends），拒绝宣告转接就绪；请用完整部署参数执行 rep 重建。"
      return 1 ;;
    0) ;;
  esac
  [ -s "$HOME/agsbx/sb.json" ] || { echo "错误：A 本机 Sing-box 转接配置缺失；不会回退直连目标。"; return 1; }
  if ! agsbx_component_running sing-box; then kctl start sb || return 1; fi
  secondary_wait_bridge "$1" || { echo "错误：A 本机 Sing-box 转接尚未就绪。"; return 1; }
}

show_secondary_backend_status(){
  local source mode bridge_port id ids path label invalid=no
  if [ ! -e "$HOME/agsbx/secondary_secp" ] && [ ! -e "$HOME/agsbx/secondary_ids" ]; then
    secondary_saved_ids >/dev/null 2>&1 || { warn_line "检测到残缺的二级代理状态文件，依赖检查将失败关闭。"; return 1; }
    return 0
  fi
  show_secondary_dns_policy_status
  ids=$(secondary_saved_ids) || { warn_line "二级代理编号状态损坏，依赖检查将失败关闭。"; return 1; }
  for id in $ids; do
    label="B$id"; [ "$id" != 0 ] || label='B1（旧配置）'
    path=$(secondary_saved_path "$id" backends)
    if ! secondary_validate_backends_file "$path" "$id"; then
      kv_row "二级链路：" "A → $label（backends 状态文件缺失或损坏，失败关闭）" 18 "$C_RED"
      invalid=yes
      continue
    fi
    [ -f "$path" ] || continue
    bridge_port=$(cat "$(secondary_saved_path "$id" bridge_port)" 2>/dev/null)
    for source in xray mita; do
      mode=$(sed -n "s/^$source=//p" "$path")
      case "$mode" in
        native) kv_row "二级链路：" "A 的 $source → $label（原生客户端）" 18 "$C_GREEN" ;;
        bridge)
          if component_owns_listener sing-box "$bridge_port" tcp; then
            kv_row "二级链路：" "A 的 $source → A 本机 Sing-box → $label（转接监听就绪，未主动探测 B）" 18 "$C_GREEN"
          else
            kv_row "二级链路：" "A 的 $source → A 本机 Sing-box → $label（转接未就绪，失败关闭）" 18 "$C_YELLOW"
          fi ;;
        none|'') ;;
        *) kv_row "二级链路：" "A 的 $source → $label（保存的客户端模式无效）" 18 "$C_RED"; invalid=yes ;;
      esac
    done
  done
  [ "$invalid" = no ]
}

secondary_saved_out_tag_for_protocol(){
  local ids id saved
  ids=$(secondary_saved_ids) || return 1
  for id in $ids; do
    saved=$(cat "$(secondary_saved_path "$id" secp)" 2>/dev/null) || return 1
    case ",$saved," in
      *",$1,"*)
        if [ "$id" = 0 ]; then printf secondary-out; else printf 'secondary-out-b%s' "$id"; fi
        return 0 ;;
    esac
  done
  return 1
}

show_secondary_configuration(){
  local ids id path selected scheme server port uot label
  [ -s "$HOME/agsbx/secondary_secp" ] || return 0
  ids=$(secondary_saved_ids) || { secondary_error "保存的 B 编号状态无效。"; return 1; }
  subsection "二级代理出站配置"
  for id in $ids; do
    path=$(secondary_saved_path "$id" meta)
    [ -f "$path" ] || { secondary_error "B$id 端点元数据缺失。"; return 1; }
    selected=$(cat "$(secondary_saved_path "$id" secp)") || return 1
    scheme=$(sed -n '1p' "$path"); server=$(sed -n '2p' "$path")
    port=$(sed -n '3p' "$path"); uot=$(sed -n '4p' "$path")
    valid_ipv6 "$server" && server="[$server]"
    label="B$id"; [ "$id" != 0 ] || label='B1（旧配置）'
    node_title "💣【 二级代理出站 $label 】A VPS 经 B VPS 访问目标服务器："
    kv_row "生效范围：" "$selected（A VPS 入站协议）" 12
    kv_row "上游端点：" "$scheme://$server:$port（认证信息已隐藏）" 12
    [ "$scheme" != ss ] || kv_row "SS UoT：" "${uot:-off}（Naive 仅转交目标 TCP）" 12
    echo
  done
  show_secondary_dns_policy_status
}

secondary_clear_numbered_state(){
  local id suffix
  for id in {1..16}; do
    for suffix in secp meta backends bridge_port bridge_pass; do
      rm -f -- "$HOME/agsbx/secondary_b${id}_$suffix" || return 1
    done
  done
  rm -f -- "$HOME/agsbx/secondary_ids"
}

show_secondary_dns_policy_status(){
  [ -s "$HOME/agsbx/secondary_secp" ] || return 0
  if grep -Fxq 'dns=remote-forward-v1' "$HOME/agsbx/secondary_backends" 2>/dev/null; then
    kv_row "二级 DNS：" "配置生成时采用域名转交 B / WireGuard 隧道 DNS 策略（未做在线泄漏检测）" 18
  else
    kv_row "二级 DNS：" "现有配置未带本轮检查版本标记；update/重启不会应用配置与订阅修正" 18 "$C_YELLOW"
    if secondary_saved_protocol_is_selected naive; then
      note_line "现有 Naive 二级链路不支持 rep；应用本轮配置修正需按原参数重新部署，不能只更新脚本。"
    else
      note_line "应用本轮配置修正需带完整部署参数执行 rep，并更新所用订阅；rep 会重建协议配置。"
    fi
  fi
}

prepare_secondary_proxy(){
  local id name protocol prior=''
  local -a input_selectors=() input_urls=() input_uot=() choices=()
  [ "$secondary_prepared" = yes ] && return 0
  secondary_validate_input_names || return 1
  if [ "$secondary_legacy_input" = yes ] && [ "${secp1+x}${securl1+x}${secuot1+x}" != '' ]; then
    secondary_error "旧 secp/securl/secuot 与编号 1 参数不能同时设置；请统一使用其中一种 B1 写法。"; return 1
  fi
  secondary_ids=() secondary_context_values=()
  for id in {1..16}; do
    name="secp$id"; input_selectors[id]=${!name-}
    name="securl$id"; input_urls[id]=${!name-}
    name="secuot$id"; input_uot[id]=${!name-off}
    if [ "$id" = 1 ] && [ "$secondary_legacy_input" = yes ]; then
      input_selectors[id]="$secp" input_urls[id]="$securl" input_uot[id]="$secuot"
      [ -n "$secp$securl" ] || [ "$secuot" != off ] || continue
    else
      name="secp$id"; prior=${!name+x}
      name="securl$id"; prior="$prior${!name+x}"
      name="secuot$id"; prior="$prior${!name+x}"
      [ -n "$prior" ] || continue
    fi
    [ -n "${input_selectors[id]}" ] || { secondary_error "B$id 必须提供非空 secp$id 选择项。"; return 1; }
    secondary_ids+=("$id")
  done
  prior=''
  for id in "${secondary_ids[@]}"; do
    secondary_context_load "$id"
    secp=${input_selectors[id]} securl=${input_urls[id]} secuot=${input_uot[id]}
    secondary_xray_backend=none secondary_mita_backend=none secondary_need_singbox=no secondary_bridge_required=no
    prepare_secondary_proxy_one || return 1
    secondary_validate_warp_selection || return 1
    IFS=',' read -r -a choices <<< "$secondary_protocols"
    for protocol in "${choices[@]}"; do
      case ",$prior," in *",$protocol,"*) secondary_error "入站 $protocol 被重复分配给多个 B；每个入站只能选择一个二级出站。"; return 1 ;; esac
      prior="${prior:+$prior,}$protocol"
    done
    secondary_context_save "$id"
    name="securl$id"; unset "$name" 'input_urls[id]'
  done
  unset securl
  if [ "${#secondary_ids[@]}" = 0 ]; then
    secondary_prepared=no
    secondary_context_aggregate
    return 0
  fi
  secondary_prepared=yes
  secondary_context_aggregate
}

prepare_secondary_proxy_one(){
  local protocol
  local -a selected_protocols
  case "$secuot" in off|on) ;; *) secondary_error "secuot 仅支持 off 或 on，默认 off。"; return 1 ;; esac
  [ -n "$secp" ] || {
    [ -z "$securl" ] || { secondary_error "设置 securl 时必须同时设置 secp。"; return 1; }
    [ "$secuot" = off ] || { secondary_error "设置 secuot=on 时必须同时设置 secp 和 SS 上游。"; return 1; }
    return 0
  }
  normalize_secondary_selectors || return 1
  case ",$secondary_protocols," in
    *,xdns,*)
      valid_domain "$xdnsym" || {
        secondary_error "secp 包含 xdns，但没有同时提供有效的 xdnsym=域名。"
        return 1
      }
      ;;
  esac
  if [ -z "$securl" ]; then
    [ -t 0 ] || {
      secondary_error "非交互环境无法读取 B 节点 URL，请同时传入 securl='完整URL'。"
      return 1
    }
    subsection "配置二级代理出站"
    kv_row "已选协议：" "B${secondary_current_id} → $secp" 12
    printf '  请粘贴 B%s 的完整 URL（SS/SOCKS5/HTTP(S)/VLESS/Trojan/Hysteria2/WireGuard，输入隐藏）：' "$secondary_current_id"
    IFS= read -r -s securl
    echo
  fi
  parse_secondary_url "$securl" || return 1
  unset securl
  if [ "$secuot" = on ]; then
    [ "$sec_scheme" = ss ] || { secondary_error "secuot=on 仅适用于 SS 上游，B 须支持 UoT v2。"; return 1; }
  fi
  secondary_validate_naive_server || return 1
  secondary_prepared=yes
  secondary_display_host="$sec_server"
  valid_ipv6 "$sec_server" && secondary_display_host="[$sec_server]"
  echo "B${secondary_current_id} 二级代理出站已解析：$sec_scheme://$secondary_display_host:$sec_port（认证信息已隐藏）"
  echo "应用二级出站的 A VPS 入站协议：$secp"
  if [ "$sec_network" = tcp ]; then echo "该上游只转发目标 TCP；选中入口的目标 UDP 请求会拒绝，不回退直连。"; fi
  if [ "$sec_scheme" = ss ]; then echo "SS UDP over TCP：$secuot（off 使用原生 UDP；on 要求 B 支持 UoT v2）"; fi
  if secondary_protocol_is_selected naive; then echo "Naive 经本机 Sing-box 将目标 TCP 和域名交给 B；第三方节点的 DNS 与访问限制须由供应商确认。"; fi
}

persist_secondary_proxy_state(){
  [ "${#secondary_ids[@]}" -gt 0 ] || return 0
  secondary_each persist_secondary_proxy_state_one || return 1
  atomic_text_file "$HOME/agsbx/secondary_secp" "$secondary_protocols" && \
    atomic_text_file "$HOME/agsbx/secondary_backends" 'dns=remote-forward-v1' && \
    atomic_text_file "$HOME/agsbx/secondary_ids" "$(printf '%s\n' "${secondary_ids[@]}")"
}

persist_secondary_proxy_state_one(){
  atomic_text_file "$(secondary_saved_path "$secondary_current_id" secp)" "$secondary_protocols" && \
    atomic_text_file "$(secondary_saved_path "$secondary_current_id" meta)" "$(printf '%s\n%s\n%s\n%s' "$sec_scheme" "$sec_server" "$sec_port" "$secuot")" && \
    atomic_text_file "$(secondary_saved_path "$secondary_current_id" backends)" "$(printf 'xray=%s\nmita=%s\ndns=remote-forward-v1' "${secondary_xray_backend:-none}" "${secondary_mita_backend:-none}")"
}

secondary_tag_for_protocol(){
  local core="$1" protocol="$2"
  case "$core:$protocol" in
    xr:xhpt) printf 'xhttp-reality' ;;
    xr:vlpt) printf 'reality-vision' ;;
    xr:vxpt) printf 'vless-xhttp' ;;
    xr:vwpt) printf 'vless-ws' ;;
    xr:xhypt) printf 'hy2-xr' ;;
    xr:xdns) printf 'vless-kcp-xdns' ;;
    xr:xicmp) printf 'vless-kcp-xicmp' ;;
    xr:xdrive) printf 'vless-xdrive' ;;
    xr:xvcdnpt) printf 'vlessenc-xhttp-cdn' ;;
    xr:xvargopt) printf 'vlessenc-xhttp-argo' ;;
    xr:vmpt) printf 'vmess-xr' ;;
    xr:sopt) printf 'socks5-xr' ;;
    sb:shypt) printf 'hy2-sb' ;;
    sb:tupt) printf 'tuic5-sb' ;;
    sb:anpt) printf 'anytls-sb' ;;
    sb:arpt) printf 'anyreality-sb' ;;
    sb:vmpt) printf 'vmess-sb' ;;
    sb:sspt) printf 'ss-2022' ;;
    sb:sopt) printf 'socks5-sb' ;;
    sb:naive) printf 'naive-secondary-in' ;;
    *) return 1 ;;
  esac
}

secondary_append_runtime_tag(){
  local core="$1" tag="$2" current
  if [ "$core" = xr ]; then current="$secondary_xray_tags"; else current="$secondary_singbox_tags"; fi
  case ",$current," in *",\"$tag\","*) return 0 ;; esac
  if [ "$core" = xr ]; then
    secondary_xray_tags="${current:+$current, }\"$tag\""
  else
    secondary_singbox_tags="${current:+$current, }\"$tag\""
  fi
}

secondary_build_runtime_tags(){
  secondary_each secondary_build_runtime_tags_one
}

secondary_build_runtime_tags_one(){
  local protocol core tag config_file current
  local -a protocols
  secondary_xray_tags=''
  secondary_singbox_tags=''
  secondary_singbox_remote_dns_tags=''
  [ "$secondary_prepared" = yes ] || return 0
  IFS=',' read -r -a protocols <<< "$secondary_protocols"
  for protocol in "${protocols[@]}"; do
    core=$(secondary_protocol_core "$protocol")
    [ "$core" != mita ] || continue
    tag=$(secondary_tag_for_protocol "$core" "$protocol") || {
      secondary_error "无法将 secp=$protocol 映射到 $core 内核入站 tag。"
      return 1
    }
    if [ "$core" = xr ]; then config_file="$HOME/agsbx/xr.json"; else config_file="$HOME/agsbx/sb.json"; fi
    core_config_has_inbound_tag "$config_file" "$tag" || {
      secondary_error "secp=$protocol 对应的 $core 入站 tag=$tag 未实际生成，已停止以防错误路由。"
      return 1
    }
    secondary_append_runtime_tag "$core" "$tag"
    # 普通入站与本机桥使用统一的二级路由；Naive 另用 TCP 专用规则。
    if [ "$core" = sb ] && [ "$protocol" != naive ]; then
      current="$secondary_singbox_remote_dns_tags"
      case ",$current," in
        *",\"$tag\","*) ;;
        *) secondary_singbox_remote_dns_tags="${current:+$current, }\"$tag\"" ;;
      esac
    fi
  done
  if [ "$secondary_bridge_required" = yes ]; then
    core_has_inbound sing-box "$secondary_bridge_tag" || {
      secondary_error "A 本机 Sing-box 转接入口没有生成。"; return 1;
    }
    secondary_append_runtime_tag sb "$secondary_bridge_tag"
    secondary_singbox_remote_dns_tags="${secondary_singbox_remote_dns_tags:+$secondary_singbox_remote_dns_tags, }\"$secondary_bridge_tag\""
  fi
}

# 以下渲染函数只输出一个 JSON 对象，既用于最终配置，也用于 VPS 上的内核能力检查。
# sec_* 必须来自 parse_secondary_url；未知协议/参数不能静默退化成其他出站。
secondary_json_csv_strings(){
  local input="$1" mode="${2:-text}" item separator=''
  local -a items=()
  [ -z "$input" ] || IFS=',' read -r -a items <<< "$input"
  printf '['
  for item in "${items[@]}"; do
    case "$mode" in ports) item=${item/-/:} ;; addresses) item=${item%/*} ;; esac
    printf '%s"%s"' "$separator" "$(json_escape "$item")"
    separator=,
  done
  printf ']'
}

secondary_hex_sha256_base64(){
  local value="$1" bytes='' pair
  [ "${#value}" -eq 64 ] || return 1
  case "$value" in *[!0-9a-fA-F]*) return 1 ;; esac
  while [ -n "$value" ]; do
    pair=${value:0:2}
    bytes="$bytes\\x$pair"
    value=${value:2}
  done
  printf '%b' "$bytes" | base64 | tr -d '\r\n'
}

secondary_xray_native_candidate(){
  secondary_capability_error=''
  case "$sec_outbound_type" in socks|http|shadowsocks|vless|trojan|hysteria2|wireguard) ;;
    *) secondary_capability_error='Xray 没有该协议的二级出站渲染器。'; return 1 ;; esac
  if [ "${secuot:-off}" = on ]; then
    secondary_capability_error='该 SS UoT v2 配置由 Sing-box 承载。'; return 1
  fi
  if [ "${sec_insecure:-false}" = true ]; then
    secondary_capability_error='Xray 不采用忽略 TLS 证书验证的旧字段。'; return 1
  fi
  if [ "${sec_security:-none}" = reality ] && [ -n "${sec_alpn:-}" ]; then
    secondary_capability_error='Xray REALITY 配置没有独立的 ALPN 参数。'; return 1
  fi
  if [ "${sec_transport:-tcp}" = grpc ]; then
    case "${sec_grpc_mode:-gun}" in gun|multi) ;;
      *) secondary_capability_error='Xray 渲染器不支持该 gRPC 模式。'; return 1 ;; esac
  fi
  return 0
}

secondary_singbox_native_candidate(){
  secondary_capability_error=''
  case "$sec_outbound_type" in socks|http|shadowsocks|vless|trojan|hysteria2|wireguard) ;;
    *) secondary_capability_error='Sing-box 没有该协议的二级出站渲染器。'; return 1 ;; esac
  case "${sec_flow:-}" in ''|xtls-rprx-vision) ;;
    *) secondary_capability_error='Sing-box 不支持该 VLESS flow。'; return 1 ;; esac
  if [ -n "${sec_spider_x:-}" ]; then
    secondary_capability_error='Sing-box 不能完整保留 REALITY spx 参数。'; return 1
  fi
  if [ "${sec_transport:-tcp}" = grpc ]; then
    if [ "${sec_grpc_mode:-gun}" != gun ] || [ -n "${sec_grpc_authority:-}" ]; then
      secondary_capability_error='Sing-box 不能完整保留该 gRPC mode/authority。'; return 1
    fi
  fi
  if [ "${secuot:-off}" = on ] && [ "$sec_outbound_type" != shadowsocks ]; then
    secondary_capability_error='UoT v2 仅支持本轮的 SS 二级出站。'; return 1
  fi
  if [ "$sec_outbound_type" = hysteria2 ]; then
    case "${sec_fp:-}" in ''|chrome) ;;
      *) secondary_capability_error='Sing-box Hysteria2 不能保留该 TLS 指纹选项。'; return 1 ;; esac
  fi
  return 0
}

secondary_singbox_supported(){
  secondary_singbox_native_candidate
}

secondary_render_xray_stream(){
  local transport="${sec_transport:-tcp}" security="${sec_security:-none}" fields='' tls_fields='' mask_fields=''
  local sni fp alpn password public_key short_id path host service authority multi=false
  local authority_json pin_json spider_json udp_json hop_json
  sni=$(json_escape "${sec_sni:-$sec_server}")
  fp=$(json_escape "${sec_fp:-}")
  alpn=$(secondary_json_csv_strings "${sec_alpn:-}")
  path=$(json_escape "${sec_path:-/}")
  host=$(json_escape "${sec_host:-}")
  case "$transport" in
    tcp|raw) transport=tcp ;;
    ws)
      fields=",\"wsSettings\":{\"path\":\"$path\""
      [ -z "${sec_host:-}" ] || fields="$fields,\"headers\":{\"Host\":\"$host\"}"
      fields="$fields}"
      ;;
    grpc)
      service=$(json_escape "${sec_service_name:-}")
      authority=$(json_escape "${sec_grpc_authority:-}")
      authority_json="\"$authority\""
      [ "${sec_grpc_mode:-gun}" != multi ] || multi=true
      [ "${secondary_probe_invalid:-}" != grpc-authority ] || authority_json='{}'
      [ "${secondary_probe_invalid:-}" != grpc-multi ] || multi='{}'
      fields=",\"grpcSettings\":{\"serviceName\":\"$service\",\"authority\":$authority_json,\"multiMode\":$multi}"
      ;;
    *) return 1 ;;
  esac
  case "$security" in
    none) ;;
    tls)
      tls_fields="\"serverName\":\"$sni\""
      [ -z "${sec_fp:-}" ] || tls_fields="$tls_fields,\"fingerprint\":\"$fp\""
      [ -z "${sec_alpn:-}" ] || tls_fields="$tls_fields,\"alpn\":$alpn"
      if [ -n "${sec_pin_sha256:-}" ]; then
        pin_json="[\"$(json_escape "$sec_pin_sha256")\"]"
        [ "${secondary_probe_invalid:-}" != pin ] || pin_json='{}'
        tls_fields="$tls_fields,\"pinnedPeerCertSha256\":$pin_json"
      fi
      fields="$fields,\"tlsSettings\":{$tls_fields}"
      ;;
    reality)
      public_key=$(json_escape "${sec_public_key:-}")
      short_id=$(json_escape "${sec_short_id:-}")
      # publicKey 是仍受支持的旧名称；保持与较早内核的配置兼容。
      fields="$fields,\"realitySettings\":{\"serverName\":\"$sni\",\"fingerprint\":\"${fp:-chrome}\",\"publicKey\":\"$public_key\",\"shortId\":\"$short_id\""
      if [ -n "${sec_spider_x:-}" ]; then
        spider_json="\"$(json_escape "$sec_spider_x")\""
        [ "${secondary_probe_invalid:-}" != spider ] || spider_json='{}'
        fields="$fields,\"spiderX\":$spider_json"
      fi
      fields="$fields}"
      ;;
    *) return 1 ;;
  esac
  if [ "$sec_outbound_type" = hysteria2 ]; then
    transport=hysteria
    password=$(json_escape "$sec_password")
    fields="$fields,\"hysteriaSettings\":{\"version\":2,\"auth\":\"$password\"}"
    if [ "${sec_obfs:-}" = salamander ]; then
      udp_json="[{\"type\":\"salamander\",\"settings\":{\"password\":\"$(json_escape "$sec_obfs_password")\"}}]"
      [ "${secondary_probe_invalid:-}" != hy2-obfs ] || udp_json='{}'
      mask_fields="\"udp\":$udp_json"
    fi
    if [ -n "${sec_ports:-}" ]; then
      hop_json="{\"ports\":\"$(json_escape "$sec_ports")\"}"
      [ "${secondary_probe_invalid:-}" != hy2-ports ] || hop_json='[]'
      mask_fields="${mask_fields:+$mask_fields,}\"quicParams\":{\"udpHop\":$hop_json}"
    fi
    [ -z "$mask_fields" ] || fields="$fields,\"finalmask\":{$mask_fields}"
  fi
  printf '{"network":"%s","security":"%s"%s}' "$transport" "$security" "$fields"
}

secondary_render_xray_outbound(){
  local tag="${1:-secondary-out}" backend="${2:-native}" address password username method settings stream endpoint dns
  # 仅供本函数的反向检查调用；普通渲染始终清空该局部标志。
  local secondary_probe_invalid="${3:-}" no_kernel_tun=true
  tag=$(json_escape "$tag")
  if [ "$backend" = bridge ]; then
    [ -n "${secondary_bridge_port:-}" ] && [ -n "${secondary_bridge_user:-}" ] && [ -n "${secondary_bridge_pass:-}" ] || return 1
    printf '{"tag":"%s","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":%s,"users":[{"user":"%s","pass":"%s"}]}]}}' \
      "$tag" "$secondary_bridge_port" "$(json_escape "$secondary_bridge_user")" "$(json_escape "$secondary_bridge_pass")"
    return 0
  fi
  [ "$backend" = native ] && secondary_xray_native_candidate || return 1
  address=$(json_escape "$sec_server")
  password=$(json_escape "$sec_password")
  username=$(json_escape "$sec_username")
  method=$(json_escape "$sec_method")
  case "$sec_outbound_type" in
    socks|http)
      settings="\"address\":\"$address\",\"port\":$sec_port"
      [ "$sec_has_auth" != yes ] || settings="$settings,\"users\":[{\"user\":\"$username\",\"pass\":\"$password\"}]"
      settings="{\"servers\":[{$settings}]}"
      ;;
    shadowsocks)
      settings="{\"servers\":[{\"address\":\"$address\",\"port\":$sec_port,\"method\":\"$method\",\"password\":\"$password\"}]}"
      ;;
    vless)
      settings="{\"vnext\":[{\"address\":\"$address\",\"port\":$sec_port,\"users\":[{\"id\":\"$(json_escape "$sec_uuid")\",\"encryption\":\"none\",\"flow\":\"$(json_escape "${sec_flow:-}")\"}]}]}"
      ;;
    trojan)
      settings="{\"servers\":[{\"address\":\"$address\",\"port\":$sec_port,\"password\":\"$password\"}]}"
      ;;
    hysteria2) settings="{\"version\":2,\"address\":\"$address\",\"port\":$sec_port}" ;;
    wireguard)
      endpoint="$sec_server:$sec_port"
      valid_ipv6 "$sec_server" && endpoint="[$sec_server]:$sec_port"
      dns=$(secondary_json_csv_strings "${sec_wg_dns:-1.1.1.1,1.0.0.1,2606:4700:4700::1111,2606:4700:4700::1001}")
      [ "$secondary_probe_invalid" != wg-no-kernel ] || no_kernel_tun='{}'
      [ "$secondary_probe_invalid" != wg-dns ] || dns='{}'
      settings="{\"secretKey\":\"$(json_escape "$sec_wg_private_key")\",\"address\":$(secondary_json_csv_strings "$sec_wg_address" addresses),\"noKernelTun\":$no_kernel_tun,\"mtu\":${sec_wg_mtu:-1280},\"reserved\":[${sec_wg_reserved:-0,0,0}],\"remoteDNS\":$dns,\"peers\":[{\"endpoint\":\"$(json_escape "$endpoint")\",\"publicKey\":\"$(json_escape "$sec_wg_public_key")\",\"allowedIPs\":$(secondary_json_csv_strings "${sec_wg_allowed_ips:-0.0.0.0/0,::/0}"),\"keepAlive\":${sec_wg_keepalive:-0}"
      [ -z "${sec_wg_preshared_key:-}" ] || settings="$settings,\"preSharedKey\":\"$(json_escape "$sec_wg_preshared_key")\""
      printf '{"tag":"%s","protocol":"wireguard","settings":%s}]}}' "$tag" "$settings"
      return 0
      ;;
    *) return 1 ;;
  esac
  stream=$(secondary_render_xray_stream) || return 1
  method="$sec_outbound_type"
  [ "$method" != hysteria2 ] || method=hysteria
  printf '{"tag":"%s","protocol":"%s","settings":%s,"streamSettings":%s}' "$tag" "$method" "$settings" "$stream"
}

secondary_render_singbox_tls(){
  local fields pin
  fields="\"enabled\":true,\"server_name\":\"$(json_escape "${sec_sni:-$sec_server}")\",\"insecure\":${sec_insecure:-false}"
  [ -z "${sec_alpn:-}" ] || fields="$fields,\"alpn\":$(secondary_json_csv_strings "$sec_alpn")"
  if [ -n "${sec_fp:-}" ] && [ "$sec_outbound_type" != hysteria2 ]; then
    fields="$fields,\"utls\":{\"enabled\":true,\"fingerprint\":\"$(json_escape "$sec_fp")\"}"
  fi
  if [ "${sec_security:-none}" = reality ]; then
    fields="$fields,\"reality\":{\"enabled\":true,\"public_key\":\"$(json_escape "$sec_public_key")\",\"short_id\":\"$(json_escape "$sec_short_id")\"}"
  fi
  if [ -n "${sec_pin_sha256:-}" ]; then
    # URI pinSHA256 钉住完整 DER 证书，不能误用仅钉住 SPKI 公钥的字段。
    pin=$(secondary_hex_sha256_base64 "$sec_pin_sha256") || return 1
    fields="$fields,\"certificate_sha256\":[\"$(json_escape "$pin")\"]"
  fi
  printf '{%s}' "$fields"
}

secondary_render_singbox_resolver(){
  if ! valid_ip "$sec_server"; then
    printf ',"domain_resolver":{"server":"%s","strategy":"%s"}' "${secondary_dns_tag:-secondary-dns}" "$(json_escape "${ip_policy_sing_strategy:-prefer_ipv4}")"
  fi
}

secondary_render_singbox_outbound(){
  local tag="${1:-secondary-out}" fields tls transport
  secondary_singbox_native_candidate || return 1
  [ "$sec_outbound_type" != wireguard ] || return 1
  fields="\"type\":\"$(json_escape "$sec_outbound_type")\",\"tag\":\"$(json_escape "$tag")\",\"server\":\"$(json_escape "$sec_server")\",\"server_port\":$sec_port"
  case "$sec_outbound_type" in
    socks|http)
      [ "$sec_outbound_type" != socks ] || fields="$fields,\"version\":\"5\""
      [ "$sec_has_auth" != yes ] || fields="$fields,\"username\":\"$(json_escape "$sec_username")\",\"password\":\"$(json_escape "$sec_password")\""
      ;;
    shadowsocks)
      fields="$fields,\"method\":\"$(json_escape "$sec_method")\",\"password\":\"$(json_escape "$sec_password")\""
      [ "${secuot:-off}" != on ] || fields="$fields,\"udp_over_tcp\":{\"enabled\":true,\"version\":2}"
      ;;
    vless)
      fields="$fields,\"uuid\":\"$(json_escape "$sec_uuid")\""
      [ -z "${sec_flow:-}" ] || fields="$fields,\"flow\":\"$(json_escape "$sec_flow")\""
      ;;
    trojan|hysteria2) fields="$fields,\"password\":\"$(json_escape "$sec_password")\"" ;;
    *) return 1 ;;
  esac
  [ "${sec_network:-tcp_udp}" != tcp ] || [ "$sec_outbound_type" = http ] || fields="$fields,\"network\":\"tcp\""
  if [ "$sec_outbound_type" = hysteria2 ]; then
    if [ -n "${sec_ports:-}" ]; then
      # server_ports 与 server_port 互斥，重建公共字段后追加认证及跳端口配置。
      fields="\"type\":\"hysteria2\",\"tag\":\"$(json_escape "$tag")\",\"server\":\"$(json_escape "$sec_server")\",\"password\":\"$(json_escape "$sec_password")\",\"server_ports\":$(secondary_json_csv_strings "$sec_ports" ports)"
      [ "${sec_network:-tcp_udp}" != tcp ] || fields="$fields,\"network\":\"tcp\""
    fi
    [ -z "${sec_obfs:-}" ] || fields="$fields,\"obfs\":{\"type\":\"$(json_escape "$sec_obfs")\",\"password\":\"$(json_escape "$sec_obfs_password")\"}"
  fi
  if [ "${sec_tls_enabled:-false}" = true ]; then
    tls=$(secondary_render_singbox_tls) || return 1
    fields="$fields,\"tls\":$tls"
  fi
  case "${sec_transport:-tcp}" in
    tcp|raw) ;;
    ws)
      transport="\"type\":\"ws\",\"path\":\"$(json_escape "${sec_path:-/}")\""
      [ -z "${sec_host:-}" ] || transport="$transport,\"headers\":{\"Host\":\"$(json_escape "$sec_host")\"}"
      fields="$fields,\"transport\":{$transport}"
      ;;
    grpc) fields="$fields,\"transport\":{\"type\":\"grpc\",\"service_name\":\"$(json_escape "${sec_service_name:-}")\"}" ;;
    *) return 1 ;;
  esac
  fields="$fields$(secondary_render_singbox_resolver)"
  printf '{%s}' "$fields"
}

secondary_render_singbox_wireguard_endpoint(){
  local tag="${1:-secondary-out}" fields peer
  secondary_singbox_native_candidate && [ "$sec_outbound_type" = wireguard ] || return 1
  fields="\"type\":\"wireguard\",\"tag\":\"$(json_escape "$tag")\",\"system\":false,\"mtu\":${sec_wg_mtu:-1280},\"address\":$(secondary_json_csv_strings "$sec_wg_address"),\"private_key\":\"$(json_escape "$sec_wg_private_key")\""
  peer="\"address\":\"$(json_escape "$sec_server")\",\"port\":$sec_port,\"public_key\":\"$(json_escape "$sec_wg_public_key")\",\"allowed_ips\":$(secondary_json_csv_strings "${sec_wg_allowed_ips:-0.0.0.0/0,::/0}"),\"persistent_keepalive_interval\":${sec_wg_keepalive:-0},\"reserved\":[${sec_wg_reserved:-0,0,0}]"
  [ -z "${sec_wg_preshared_key:-}" ] || peer="$peer,\"pre_shared_key\":\"$(json_escape "$sec_wg_preshared_key")\""
  printf '{%s,"peers":[{%s}]%s}' "$fields" "$peer" "$(secondary_render_singbox_resolver)"
}

# 只在 VPS 部署准备阶段调用。配置与凭据经 stdin 传入，检查输出不回显。
# 正向检查通过后，反向检查还要求内核拒绝错误类型，防止旧版静默忽略新字段。
secondary_probe_xray_json(){
  local binary="$1" outbound="$2"
  printf '{"log":{"loglevel":"none"},"outbounds":[%s]}' "$outbound" | \
    "$binary" run -test -format json -c stdin: >/dev/null 2>&1
}

secondary_probe_xray_outbound(){
  local binary="${1:-$HOME/agsbx/xray}" outbound invalid probe
  local -a probes=()
  secondary_xray_native_candidate && [ -x "$binary" ] || return 1
  outbound=$(secondary_render_xray_outbound secondary-out native) || return 1
  secondary_probe_xray_json "$binary" "$outbound" || return 1
  [ -z "${sec_spider_x:-}" ] || probes+=(spider)
  if [ "${sec_transport:-tcp}" = grpc ]; then
    [ -z "${sec_grpc_authority:-}" ] || probes+=(grpc-authority)
    [ "${sec_grpc_mode:-gun}" != multi ] || probes+=(grpc-multi)
  fi
  [ -z "${sec_pin_sha256:-}" ] || probes+=(pin)
  if [ "$sec_outbound_type" = hysteria2 ]; then
    [ -z "${sec_obfs:-}" ] || probes+=(hy2-obfs)
    [ -z "${sec_ports:-}" ] || probes+=(hy2-ports)
  elif [ "$sec_outbound_type" = wireguard ]; then
    probes+=(wg-no-kernel wg-dns)
  fi
  for probe in "${probes[@]}"; do
    invalid=$(secondary_render_xray_outbound secondary-out native "$probe") || return 1
    secondary_probe_xray_json "$binary" "$invalid" && return 1
  done
  return 0
}

secondary_probe_singbox_outbound(){
  local binary="${1:-$HOME/agsbx/sing-box}" object section version
  secondary_singbox_native_candidate && [ -x "$binary" ] || return 1
  if [ -n "${sec_pin_sha256:-}" ]; then
    # 完整证书指纹字段从 1.15 起提供；不能让旧内核忽略 pin 后只保留 insecure。
    version=$("$binary" version 2>/dev/null | awk '/version/{print $NF; exit}' | sed 's/^v//')
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ "$(vercmp "$version" 1.15.0)" != lt ] || return 1
  fi
  if [ "$sec_outbound_type" = wireguard ]; then
    object=$(secondary_render_singbox_wireguard_endpoint) || return 1
    section="\"endpoints\":[$object],\"outbounds\":[{\"type\":\"direct\",\"tag\":\"probe-direct\"}]"
  else
    object=$(secondary_render_singbox_outbound) || return 1
    section="\"outbounds\":[$object]"
  fi
  printf '{"log":{"disabled":true},"dns":{"servers":[{"type":"udp","tag":"%s","server":"1.1.1.1"}]},%s}' "${secondary_dns_tag:-secondary-dns}" "$section" | \
    "$binary" check -c /dev/stdin >/dev/null 2>&1
}

secondary_probe_singbox_if_needed(){
  [ "$secondary_need_singbox" != yes ] || secondary_probe_singbox_outbound "$HOME/agsbx/sing-box"
}

append_xray_secondary_outbound(){
  secondary_each append_xray_secondary_outbound_one
}

append_xray_secondary_outbound_one(){
  local object
  [ -n "$secondary_xray_tags" ] || return 0
  object=$(secondary_render_xray_outbound "$secondary_out_tag" "${secondary_xray_backend:-native}") || return 1
  printf '    ,\n    %s\n' "$object" >> "$HOME/agsbx/xr.json"
}

append_singbox_secondary_outbound(){
  secondary_each append_singbox_secondary_outbound_one
}

append_singbox_secondary_outbound_one(){
  local object
  [ -n "$secondary_singbox_tags" ] || return 0
  # WireGuard 使用顶层 endpoints 数组，由配置装配层添加。
  [ "$sec_outbound_type" != wireguard ] || return 0
  object=$(secondary_render_singbox_outbound "$secondary_out_tag") || return 1
  printf '    ,\n    %s\n' "$object" >> "$HOME/agsbx/sb.json"
}

append_xray_secondary_rules(){
  [ -n "$secondary_xray_tags" ] || return 0
  # 这些规则始终位于按 IP 分流之前，目标域名直接交给所属 B。
  if [ "$sec_network" = tcp ]; then
    printf '      {"type":"field","inboundTag":[%s],"network":"udp","outboundTag":"secondary-udp-reject"},\n' "$secondary_xray_tags" >> "$HOME/agsbx/xr.json" || return 1
  fi
  printf '      {"type":"field","inboundTag":[%s],"outboundTag":"%s"},\n' "$secondary_xray_tags" "$secondary_out_tag" >> "$HOME/agsbx/xr.json"
}

append_singbox_secondary_endpoint(){
  [ -n "$secondary_singbox_tags" ] && [ "$sec_outbound_type" = wireguard ] || return 0
  [ "$secondary_endpoint_written" != yes ] || printf ',\n' >> "$HOME/agsbx/sb.json" || return 1
  secondary_render_singbox_wireguard_endpoint "$secondary_out_tag" >> "$HOME/agsbx/sb.json" || return 1
  secondary_endpoint_written=yes
}

append_singbox_secondary_rules(){
  [ -n "$secondary_singbox_tags" ] || return 0
  if [ "$sec_network" = tcp ]; then
    printf '      {"inbound":[%s],"network":"udp","action":"reject"},\n' "$secondary_singbox_tags" >> "$HOME/agsbx/sb.json" || return 1
  fi
  if [ "$sec_outbound_type" = wireguard ]; then
    printf '      {"inbound":[%s],"action":"resolve","strategy":"%s"},\n' "$secondary_singbox_tags" "${ip_policy_sing_strategy:-prefer_ipv4}" >> "$HOME/agsbx/sb.json" || return 1
  fi
  if [ -n "$secondary_singbox_remote_dns_tags" ]; then
    printf '      {"inbound":[%s],"action":"route","outbound":"%s"},\n' "$secondary_singbox_remote_dns_tags" "$secondary_out_tag" >> "$HOME/agsbx/sb.json" || return 1
  fi
  if secondary_protocol_is_selected naive; then
    printf '      {"inbound":["naive-secondary-in"],"network":"tcp","action":"route","outbound":"%s"},\n      {"inbound":["naive-secondary-in"],"action":"reject"},\n' "$secondary_out_tag" >> "$HOME/agsbx/sb.json" || return 1
  fi
}

validate_generated_core_config(){
  local core="$1" binary config output
  case "$core" in
    xray)
      binary="$HOME/agsbx/xray"
      config="$HOME/agsbx/xr.json"
      [ -x "$binary" ] && [ -s "$config" ] || { echo "错误：Xray 内核或配置文件不存在。"; return 1; }
      validate_xray_special_version "$binary" "$config" || return 1
      if grep -Fq 'agsbx-profile-xicmp-v1' "$config"; then require_xicmp_capability || return 1; fi
      output=$("$binary" run -test -c "$config" 2>&1) || {
        echo "错误：Xray 配置检查失败，未注册服务。"
        if grep -Fq 'agsbx-profile-xdrive-v1' "$config"; then
          echo "XDRIVE 配置含存储凭据，已隐藏核心原始错误输出；请核对核心能力与配置字段。"
        else
          printf '%s\n' "$output" | tail -n 5
        fi
        return 1
      }
      ;;
    sing-box)
      binary="$HOME/agsbx/sing-box"
      config="$HOME/agsbx/sb.json"
      [ -x "$binary" ] && [ -s "$config" ] || { echo "错误：Sing-box 内核或配置文件不存在。"; return 1; }
      output=$("$binary" check -c "$config" 2>&1) || {
        echo "错误：Sing-box 配置检查失败，未注册服务。"
        printf '%s\n' "$output" | tail -n 5
        return 1
      }
      ;;
    *) return 1 ;;
  esac
}

start_agsbx_core(){
  local core="$1" binary config service init_name description unit_path init_path core_pid sd_bridge='' rc_bridge=''
  case "$core" in
    xray)
      binary="$HOME/agsbx/xray"; config="$HOME/agsbx/xr.json"; service="xr"; init_name="xray"; description="xr service"
      ;;
    sing-box)
      binary="$HOME/agsbx/sing-box"; config="$HOME/agsbx/sb.json"; service="sb"; init_name="sing-box"; description="sb service"
      ;;
    *) return 1 ;;
  esac

  validate_generated_core_config "$core" || return 1
  require_service_slot "$core" || return 1
  if [ "$core" = xray ]; then
    local bridge_req_rc=1
    secondary_bridge_requirement xray
    bridge_req_rc=$?
    if [ "$bridge_req_rc" -eq 2 ]; then
      echo "错误：二级代理状态文件缺失或损坏，拒绝启动 Xray 服务。"
      return 1
    elif [ "$bridge_req_rc" -eq 0 ]; then
      secondary_ensure_bridge xray || return 1
      sd_bridge=$'Wants=sb.service\nAfter=sb.service'
      rc_bridge='need sing-box'
    fi
  fi
  if pidof systemd >/dev/null 2>&1 && is_root; then
    unit_path="/etc/systemd/system/${service}.service"
    cat > "$unit_path" <<EOF
[Unit]
Description=$description
After=network.target network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
$sd_bridge
[Service]
Type=simple
NoNewPrivileges=yes
PrivateTmp=true
ProtectSystem=full
UMask=0077
LimitNOFILE=1048576
TimeoutStartSec=0
TimeoutStopSec=10s
UnsetEnvironment=GODEBUG
ExecStart=$binary run -c $config
Restart=on-failure
RestartSec=5s
StandardOutput=journal
StandardError=journal
[Install]
WantedBy=multi-user.target
EOF
    if [ $? -ne 0 ]; then
      echo "错误：无法写入 $unit_path。"
      return 1
    fi
    systemctl daemon-reload >/dev/null 2>&1 || { echo "错误：systemctl daemon-reload 失败。"; return 1; }
    systemctl enable "$service" >/dev/null 2>&1 || { echo "错误：无法启用 ${service}.service。"; return 1; }
    systemctl start "$service" >/dev/null 2>&1 || { echo "错误：无法启动 ${service}.service。"; return 1; }
    systemctl is-active --quiet "$service" || { echo "错误：${service}.service 启动后未保持 active。"; return 1; }
  elif command -v rc-service >/dev/null 2>&1 && is_root; then
    init_path="/etc/init.d/$init_name"
    cat > "$init_path" <<EOF
#!/sbin/openrc-run
description="$description"
command="$binary"
command_args="run -c $config"
command_background=yes
pidfile="/run/${init_name}.pid"
start_pre() {
    unset GODEBUG
}
depend() {
need net
$rc_bridge
}
EOF
    if [ $? -ne 0 ]; then
      echo "错误：无法写入 $init_path。"
      return 1
    fi
    chmod 700 "$init_path" || { echo "错误：无法设置 $init_path 执行权限。"; return 1; }
    rc-update add "$init_name" default >/dev/null 2>&1 || { echo "错误：无法启用 OpenRC $init_name 服务。"; return 1; }
    rc-service "$init_name" start 8>&- >/dev/null 2>&1 || { echo "错误：无法启动 OpenRC $init_name 服务。"; return 1; }
  else
    env -u GODEBUG nohup "$binary" run -c "$config" 8>&- > "$HOME/agsbx/${core}.log" 2>&1 &
    core_pid=$!
    agsbx_poll_sleep 0.2
    kill -0 "$core_pid" >/dev/null 2>&1 || { echo "错误：$core 后台进程启动失败。"; return 1; }
  fi
  wait_agsbx_component "$core" || { echo "错误：$core 启动后未检测到对应进程。"; return 1; }
}

append_singbox_wireguard_dns(){
  # 保留独立调用入口，但所有组合共用一个 DNS 块；参数可同时包含普通落地入口。
  append_singbox_landing_dns "${1:-}"
}

# 所有 B 共用一个 DNS 块，但服务器、隧道 detour 与入站规则按 B 隔离。
secondary_wireguard_dns_addresses(){
  local servers="${sec_wg_dns:-}" address
  if [ -z "$servers" ]; then
    case "$sec_wg_address" in
      *.*) servers='1.1.1.1,1.0.0.1' ;;
      *) servers='2606:4700:4700::1111,2606:4700:4700::1001' ;;
    esac
  fi
  IFS=',' read -r -a dns_addresses <<< "$servers"
  [ "${#dns_addresses[@]}" -gt 0 ] || return 1
  for address in "${dns_addresses[@]}"; do valid_ip "$address" || return 1; done
}

append_secondary_dns_servers(){
  local address index=0
  local -a dns_addresses=()
  [ -n "$secondary_singbox_tags" ] || return 0
  if ! valid_ip "$sec_server"; then
    printf '      ,{"type":"https","tag":"%s","server":"%s","server_port":443,"path":"/dns-query","tls":{"enabled":true,"server_name":"cloudflare-dns.com"}}\n' "$secondary_dns_tag" "$secondary_dns_address" >> "$HOME/agsbx/sb.json" || return 1
  fi
  [ "$sec_outbound_type" = wireguard ] || return 0
  secondary_wireguard_dns_addresses || return 1
  for address in "${dns_addresses[@]}"; do
    index=$((index + 1))
    printf '      ,{"type":"udp","tag":"secondary-tunnel-dns-b%s-%s","server":"%s","detour":"%s"}\n' "$secondary_current_id" "$index" "$address" "$secondary_out_tag" >> "$HOME/agsbx/sb.json" || return 1
  done
}

secondary_dns_rule_emit(){
  printf '      %s%s\n' "$secondary_dns_rule_separator" "$1" >> "$HOME/agsbx/sb.json" || return 1
  secondary_dns_rule_separator=','
}

append_secondary_dns_rules(){
  local index server
  local -a dns_addresses=()
  [ -n "$secondary_singbox_tags" ] && [ "$sec_outbound_type" = wireguard ] || return 0
  secondary_wireguard_dns_addresses || return 1
  for ((index=1; index<=${#dns_addresses[@]}; index++)); do
    server="secondary-tunnel-dns-b$secondary_current_id-$index"
    if [ "$singbox_dns_response_rules" = yes ]; then
      secondary_dns_rule_emit "{\"inbound\":[$secondary_singbox_tags],\"action\":\"evaluate\",\"server\":\"$server\",\"timeout\":\"5s\"}" || return 1
      secondary_dns_rule_emit "{\"inbound\":[$secondary_singbox_tags],\"match_response\":true,\"response_rcode\":\"NOERROR\",\"ip_accept_any\":true,\"action\":\"respond\"}" || return 1
    else
      secondary_dns_rule_emit "{\"inbound\":[$secondary_singbox_tags],\"ip_accept_any\":true,\"action\":\"route\",\"server\":\"$server\"}" || return 1
    fi
  done
  # 本 B 的全部 DNS 失败便停止连接，不能进入其他 B 或普通落地解析规则。
  secondary_dns_rule_emit "{\"inbound\":[$secondary_singbox_tags],\"action\":\"reject\",\"method\":\"drop\"}"
}

append_singbox_landing_dns(){
  local tags="${1:-}" secondary_dns_address='1.1.1.1' secondary_dns_rule_separator=''
  [ -n "$tags" ] || [ "$secondary_any_dns" = yes ] || return 0
  if [ "$effective_ipv_mode" = 6 ] || { [ -z "$v4" ] && [ -n "$v6" ]; }; then
    secondary_dns_address='2606:4700:4700::1111'
  fi
  printf '  ,"dns":{"servers":[{"type":"local","tag":"local-dns"}\n' >> "$HOME/agsbx/sb.json" || return 1
  if [ -n "$tags" ]; then
    printf '      ,{"type":"https","tag":"landing-google","server":"dns.google","server_port":443,"path":"/dns-query","domain_resolver":"local-dns","tls":{"enabled":true,"server_name":"dns.google"}}\n' >> "$HOME/agsbx/sb.json" || return 1
  fi
  secondary_each append_secondary_dns_servers || return 1
  printf '    ],"rules":[\n' >> "$HOME/agsbx/sb.json" || return 1
  secondary_each append_secondary_dns_rules || return 1
  if [ -n "$tags" ]; then
    if [ "$singbox_dns_response_rules" = yes ]; then
      secondary_dns_rule_emit "{\"inbound\":[$tags],\"action\":\"evaluate\",\"server\":\"landing-google\",\"timeout\":\"5s\"}" || return 1
      secondary_dns_rule_emit "{\"inbound\":[$tags],\"match_response\":true,\"response_rcode\":\"NOERROR\",\"ip_accept_any\":true,\"action\":\"respond\"}" || return 1
    else
      secondary_dns_rule_emit "{\"inbound\":[$tags],\"ip_accept_any\":true,\"action\":\"route\",\"server\":\"landing-google\"}" || return 1
    fi
    secondary_dns_rule_emit "{\"inbound\":[$tags],\"action\":\"route\",\"server\":\"local-dns\"}" || return 1
  fi
  printf '    ],"final":"local-dns"%s}\n' "$singbox_dns_cache_fields" >> "$HOME/agsbx/sb.json"
}

xrsbout(){
local landing_xray=no landing_singbox_tags='' tag destination strategy xray_config_ready=no
# 同一份清单用于 B 端两套内核；解析后的实际目标不能访问这些私网范围。
local landing_private_ips='"10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"'
secondary_build_runtime_tags || return 1
if grep -Eq '"tag"[[:space:]]*:[[:space:]]*"socks5-xr"' "$HOME/agsbx/xr.json" 2>/dev/null; then
  landing_xray=yes
fi
for tag in ss-2022 socks5-sb; do
  if grep -Eq "\"tag\"[[:space:]]*:[[:space:]]*\"$tag\"" "$HOME/agsbx/sb.json" 2>/dev/null; then
    landing_singbox_tags="${landing_singbox_tags:+$landing_singbox_tags, }\"$tag\""
  fi
done
if [ -e "$HOME/agsbx/xr.json" ]; then
sed -i '$ s/,[[:space:]]*$//' "$HOME/agsbx/xr.json" 2>/dev/null || sed -i '$s/,$//' "$HOME/agsbx/xr.json"
cat >> "$HOME/agsbx/xr.json" <<EOF
  ],
EOF
if [ "$landing_xray" = yes ]; then
  # Xray 的 DNS 是内核级配置；同实例的普通入站也使用这份顺序，secp 入站仍优先转交 B。
  cat >> "$HOME/agsbx/xr.json" <<EOF
  "dns": {
    "servers": [
      "https+local://dns.google/dns-query",
      "localhost"
    ]
  },
EOF
else
  cat >> "$HOME/agsbx/xr.json" <<EOF
  "dns": {
    "servers": [
      "https+local://dns.google/dns-query",
      "https+local://cloudflare-dns.com/dns-query",
      "8.8.8.8",
      "1.1.1.1"
    ]
  },
EOF
fi
cat >> "$HOME/agsbx/xr.json" <<EOF
  "outbounds": [
    {
      "protocol": "freedom",
      "tag": "direct",
      "settings": {
      "domainStrategy":"${xryx}"
     }
    }
EOF
append_xray_secondary_outbound || return 1
if [ -n "$secondary_xray_tags" ]; then
  cat >> "$HOME/agsbx/xr.json" <<EOF
    ,{"protocol": "blackhole", "tag": "secondary-udp-reject"}
EOF
fi
if [ "$landing_xray" = yes ]; then
  cat >> "$HOME/agsbx/xr.json" <<EOF
    ,{"protocol": "blackhole", "tag": "landing-reject"}
EOF
  # 先按原有路由选 direct/WARP，再固定最终 IP；内部回流后检查同一 IP，不重新解析域名。
  for destination in direct warp-out; do
    [ "$destination" = "$x1outtag" ] || [ "$destination" = "$x2outtag" ] || continue
    strategy="$xryx"; [ "$destination" != warp-out ] || strategy="$wxryx"
    cat >> "$HOME/agsbx/xr.json" <<EOF
    ,{
      "protocol": "loopback",
      "tag": "landing-resolve-$destination",
      "targetStrategy": "$strategy",
      "settings": {"inboundTag": "landing-resolved-$destination"}
    }
EOF
  done
fi
# 普通 HTTPS 由固定 fallback 处理；防护凭据即使被使用，也不开放通用 Trojan 代理。
if [ "$subscription_core" = xray ]; then
cat >> "$HOME/agsbx/xr.json" <<EOF
    ,
    {"protocol": "blackhole", "tag": "subscription-reject"}
EOF
fi
# WARP 隧道两端 (xr/sb) 均显式锁定 mtu=1280（官方 WARP 客户端取值）：
# 内核默认 1420/1408 在 IPv6 外层封装下逼近 1500 上限，途经 PMTUD 黑洞时大包静默丢失，
# 表现为"能握手、小流量正常、大流量卡死"，内层 IPv6 (s6/x6) 模式受害最深。
if [ "$wap" = warp ]; then
cat >> "$HOME/agsbx/xr.json" <<EOF
    ,
    {
      "tag": "x-warp-out",
      "protocol": "wireguard",
      "settings": {
        "secretKey": "${pvk}",
        "mtu": 1280,
        "address": [
          "172.16.0.2/32",
          "${wpv6}/128"
        ],
        "peers": [
          {
            "publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            "allowedIPs": [
              "0.0.0.0/0",
              "::/0"
            ],
            "endpoint": "${xendip}:2408"
          }
        ],
        "reserved": ${res}
        }
    },
    {
      "tag":"warp-out",
      "protocol":"freedom",
        "settings":{
        "domainStrategy":"${wxryx}"
       },
       "proxySettings":{
       "tag":"x-warp-out"
     }
    }
EOF
fi
cat >> "$HOME/agsbx/xr.json" <<EOF
  ],
  "routing": {
    "domainStrategy": "IPOnDemand",
    "rules": [
EOF
if [ "$subscription_core" = xray ]; then
cat >> "$HOME/agsbx/xr.json" <<EOF
      {
        "type": "field",
        "inboundTag": ["sub-https-proxy"],
        "outboundTag": "subscription-reject"
      },
EOF
fi
secondary_each append_xray_secondary_rules || return 1
if [ "$landing_xray" = yes ]; then
  cat >> "$HOME/agsbx/xr.json" <<EOF
      {
        "type": "field",
        "inboundTag": ["landing-resolved-direct", "landing-resolved-warp-out"],
        "ip": [$landing_private_ips],
        "outboundTag": "landing-reject"
      },
EOF
  for destination in direct warp-out; do
    [ "$destination" = "$x1outtag" ] || [ "$destination" = "$x2outtag" ] || continue
    cat >> "$HOME/agsbx/xr.json" <<EOF
      {
        "type": "field",
        "inboundTag": ["landing-resolved-$destination"],
        "outboundTag": "$destination"
      },
EOF
  done
  cat >> "$HOME/agsbx/xr.json" <<EOF
      {
        "type": "field",
        "inboundTag": ["socks5-xr"],
        "ip": [${xip}],
        "network": "tcp,udp",
        "outboundTag": "landing-resolve-$x1outtag"
      },
      {
        "type": "field",
        "inboundTag": ["socks5-xr"],
        "network": "tcp,udp",
        "outboundTag": "landing-resolve-$x2outtag"
      },
EOF
fi
cat >> "$HOME/agsbx/xr.json" <<EOF
      {
        "type": "field",
        "ip": [ ${xip} ],
        "network": "tcp,udp",
        "outboundTag": "${x1outtag}"
      },
      {
        "type": "field",
        "network": "tcp,udp",
        "outboundTag": "${x2outtag}"
      }
    ]
  }
}
EOF
validate_generated_core_config xray || return 1
xray_config_ready=yes
fi
if [ -e "$HOME/agsbx/sb.json" ]; then
sed -i '$ s/,[[:space:]]*$//' "$HOME/agsbx/sb.json" 2>/dev/null || sed -i '$s/,$//' "$HOME/agsbx/sb.json"
cat >> "$HOME/agsbx/sb.json" <<EOF
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
EOF
append_singbox_secondary_outbound || return 1
cat >> "$HOME/agsbx/sb.json" <<EOF
  ]
EOF
if [ "$wap" = warp ] || [ "$secondary_any_wireguard" = yes ]; then
local secondary_endpoint_written=no
cat >> "$HOME/agsbx/sb.json" <<EOF
  ,
  "endpoints": [
EOF
if [ "$wap" = warp ]; then
cat >> "$HOME/agsbx/sb.json" <<EOF
    {
      "type": "wireguard",
      "tag": "warp-out",
      "mtu": 1280,
      "address": [
        "172.16.0.2/32",
        "${wpv6}/128"
      ],
      "private_key": "${pvk}",
      "peers": [
        {
          "address": "${sendip}",
          "port": 2408,
          "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
          "allowed_ips": [
            "0.0.0.0/0",
            "::/0"
          ],
          "reserved": $res
        }
      ]
    }
EOF
secondary_endpoint_written=yes
fi
secondary_each append_singbox_secondary_endpoint || return 1
printf '\n  ]\n' >> "$HOME/agsbx/sb.json" || return 1
fi
append_singbox_landing_dns "$landing_singbox_tags" || return 1
cat >> "$HOME/agsbx/sb.json" <<EOF
  ,"route": {
EOF
if [ -n "$landing_singbox_tags" ] || [ "$secondary_any_dns" = yes ]; then
  # 1.14+ 在多 DNS 配置下要求拨号器有明确的默认解析器，包括空 direct 出站。
  # 此处不为下面的 resolve 动作指定 server，目标域名仍经过落地 DNS 回退规则。
  printf '    "default_domain_resolver": "local-dns",\n' >> "$HOME/agsbx/sb.json" || return 1
fi
cat >> "$HOME/agsbx/sb.json" <<EOF
    "rules": [
EOF
if [ "$subscription_core" = singbox ]; then
cat >> "$HOME/agsbx/sb.json" <<EOF
      {
        "inbound": ["sub-https-proxy"],
        "action": "route",
        "outbound": "direct"
      },
EOF
fi
cat >> "$HOME/agsbx/sb.json" <<EOF
      {
        "action": "sniff"
      },
EOF
secondary_each append_singbox_secondary_rules || return 1
cat >> "$HOME/agsbx/sb.json" <<EOF
      {
        "action": "resolve",
        "strategy": "${sbyx}"
      },
EOF
if [ -n "$landing_singbox_tags" ]; then
  # 这次 resolve 的同一地址集合用于 ACL 和最终拨号；检查后不得再解析一次。
  cat >> "$HOME/agsbx/sb.json" <<EOF
      {
        "inbound": [$landing_singbox_tags],
        "ip_cidr": [$landing_private_ips],
        "action": "reject"
      },
EOF
fi
cat >> "$HOME/agsbx/sb.json" <<EOF
      {
        "ip_cidr": [ ${sip} ],
        "outbound": "${s1outtag}"
      },
      {
        "outbound": "${s2outtag}"
      }
    ]
  }
}
EOF
start_agsbx_core sing-box || return 1
fi
[ "$xray_config_ready" != yes ] || start_agsbx_core xray || return 1
}
#============================================================
# [第8段] 全流程安装编排主函数
#------------------------------------------------------------
# 🎯 架构说明:
# - 本大段定义了安装编排的总发动机函数 ins()。负责协调内核下载、UUID分配、防火墙端口跳跃控制、Xray/Sing-box Inbound装配、配置文件最终闭合、Argo 隧道守护以及系统快捷键注入。
# - 关联性: 由第 12 段 (主入口流程决策) 在判定为新安装或重置时调用，是串联整个 3300 行脚本全流程安装逻辑的核心中枢。
#============================================================
argo_origin_from_state(){
  argoscheme=http; argoxtls=''; argo_origin_host=localhost
  case "$(cat "$HOME/agsbx/vlvm" 2>/dev/null)" in
    Vlessenc-xhttp-tls-vision-fm) argoscheme=https; argoxtls='--no-tls-verify ' ;;
    Vlessenc-xhttp-vision) argo_origin_host=127.0.0.1 ;;
  esac
}

cloudflared_supports_token_file(){
  [ -x "$HOME/agsbx/cloudflared" ] \
    && "$HOME/agsbx/cloudflared" tunnel run --help 2>&1 | grep -Fq -- '--token-file'
}

write_argo_systemd_service(){
require_service_slot cloudflared || return 1
cat > /etc/systemd/system/argo.service <<EOF
[Unit]
Description=argo service
After=network.target network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
Type=simple
NoNewPrivileges=yes
PrivateTmp=true
ProtectSystem=full
UMask=0077
LimitNOFILE=1048576
TimeoutStartSec=0
TimeoutStopSec=10s
UnsetEnvironment=GODEBUG
ExecStart=$HOME/agsbx/cloudflared tunnel --no-autoupdate --edge-ip-version auto --protocol http2 run --token-file "$argo_token_file"
Restart=on-failure
RestartSec=5s
StandardOutput=journal
StandardError=journal
[Install]
WantedBy=multi-user.target
EOF
}

write_argo_openrc_service(){
require_service_slot cloudflared || return 1
cat > /etc/init.d/argo <<EOF
#!/sbin/openrc-run
description="argo service"
command="$HOME/agsbx/cloudflared"
command_args="tunnel --no-autoupdate --edge-ip-version auto --protocol http2 run --token-file $argo_token_file"
pidfile="/run/argo.pid"
command_background="yes"
start_pre() {
    unset GODEBUG
}
depend() {
need net
}
EOF
[ $? -eq 0 ] || return 1
chmod 700 /etc/init.d/argo
}

argo_cron_line_is_managed(){
  local line="$1" prefix suffix token scheme host extra expected
  case "$line" in *'# AIRGOSBX_ARGO') return 0 ;; @reboot*) ;; *) return 1 ;; esac
  prefix='@reboot sleep 10 && /bin/sh -c "nohup $HOME/agsbx/cloudflared tunnel --no-autoupdate --edge-ip-version auto --protocol http2 run --token '
  suffix=' > $HOME/agsbx/argo.log 2>&1 &"'
  if [[ "$line" == "$prefix"*"$suffix" ]]; then
    token=${line#"$prefix"}; token=${token%"$suffix"}
    [[ "$token" =~ ^[A-Za-z0-9_+/=-]+$ ]] && return 0
  fi
  expected='@reboot sleep 10 && /bin/sh -c "nohup $HOME/agsbx/cloudflared tunnel --no-autoupdate --edge-ip-version auto --protocol http2 run --token-file $HOME/agsbx/sbargotoken.log > $HOME/agsbx/argo.log 2>&1 &"'
  [ "$line" != "$expected" ] || return 0
  for scheme in http https; do
    extra=''; [ "$scheme" != https ] || extra='--no-tls-verify '
    for host in localhost 127.0.0.1; do
      expected='@reboot sleep 10 && /bin/sh -c "nohup $HOME/agsbx/cloudflared tunnel --url '"$scheme"'://'"$host"':$(cat $HOME/agsbx/argoport.log) '"$extra"'--edge-ip-version auto --no-autoupdate --protocol http2 > $HOME/agsbx/argo.log 2>&1 &"'
      [ "$line" != "$expected" ] || return 0
    done
  done
  case "$line" in *'agsbx/cloudflared'*) return 2 ;; *) return 1 ;; esac
}

inspect_argo_noinit_cron(){
  local cron_tmp line found_fixed=no found_temporary=no
  argo_cron_mode=none
  argo_cron_legacy=no
  cron_tmp=$(mktemp) || return 1
  read_crontab_or_empty "$cron_tmp" || { rm -f "$cron_tmp"; return 1; }
  while IFS= read -r line || [ -n "$line" ]; do
    if argo_cron_line_is_managed "$line"; then :
    elif [ "$?" = 2 ]; then rm -f "$cron_tmp"; echo "错误：Argo 启动项无法安全识别。"; return 1
    else continue; fi
    case "$line" in
      *" --token "*) found_fixed=yes; argo_cron_legacy=yes ;;
      *" --token-file "*) found_fixed=yes ;;
      *" --url "*) found_temporary=yes ;;
      *) rm -f "$cron_tmp"; echo "错误：发现无法识别的 Airgosbx Argo cron 启动项。"; return 1 ;;
    esac
  done < "$cron_tmp"
  rm -f "$cron_tmp"
  if [ "$found_fixed" = yes ] && [ "$found_temporary" = yes ]; then
    echo "错误：同时发现固定和临时 Argo cron 启动项，拒绝猜测当前模式。"
    return 1
  elif [ "$found_fixed" = yes ]; then
    argo_cron_mode=fixed
  elif [ "$found_temporary" = yes ]; then
    argo_cron_mode=temporary
  fi
}

secure_existing_argo_token_file(){
  local owner
  [ -d "$HOME/agsbx" ] && [ ! -L "$HOME/agsbx" ] \
    || { echo "错误：Argo token 目录不安全。"; return 1; }
  [ -s "$argo_token_file" ] && [ -f "$argo_token_file" ] && [ ! -L "$argo_token_file" ] \
    || { echo "错误：Argo token 文件缺失或不是安全的普通文件。"; return 1; }
  owner=$(stat -c '%u' "$argo_token_file" 2>/dev/null) || return 1
  [ "$owner" = "$(id -u)" ] \
    || { echo "错误：Argo token 文件属主不正确。"; return 1; }
  chmod 600 "$argo_token_file"
}

filter_managed_argo_cron(){
  local source="$1" destination="$2" line
  : > "$destination" || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    if argo_cron_line_is_managed "$line"; then continue
    elif [ "$?" = 2 ]; then return 1; fi
    printf '%s\n' "$line" >> "$destination" || return 1
  done < "$source"
}

write_argo_noinit_cron(){
  local cron_tmp filtered_tmp
  cron_tmp=$(mktemp) || return 1
  filtered_tmp=$(mktemp) || { rm -f "$cron_tmp"; return 1; }
  if ! read_crontab_or_empty "$cron_tmp" \
    || ! filter_managed_argo_cron "$cron_tmp" "$filtered_tmp" \
    || ! echo '@reboot sleep 10 && /bin/sh -c "unset GODEBUG; nohup $HOME/agsbx/cloudflared tunnel --no-autoupdate --edge-ip-version auto --protocol http2 run --token-file $HOME/agsbx/sbargotoken.log > $HOME/agsbx/argo.log 2>&1 &" # AIRGOSBX_ARGO' >> "$filtered_tmp" \
    || ! crontab "$filtered_tmp" >/dev/null 2>&1; then
    rm -f "$cron_tmp" "$filtered_tmp"
    return 1
  fi
  rm -f "$cron_tmp" "$filtered_tmp"
}

argo_origin_core(){
  local vlvm_mode
  vlvm_mode=$(cat "$HOME/agsbx/vlvm" 2>/dev/null)
  case "$vlvm_mode" in
    XrayVlessArgo|Vless|Vlessenc-xhttp-tls-vision-fm|Vlessenc-xhttp-vision)
      printf 'xray'; return 0 ;;
    Vmess)
      if core_has_inbound xray vmess-xr; then printf 'xray'; return 0; fi
      if core_has_inbound sing-box vmess-sb; then printf 'sing-box'; return 0; fi
      ;;
  esac
  if core_has_inbound xray vlessenc-xhttp-argo || core_has_inbound xray vless-xhttp-argo; then
    printf 'xray'; return 0
  fi
  if core_has_inbound sing-box vmess-sb; then
    printf 'sing-box'; return 0
  fi
  if core_has_inbound xray vmess-xr || core_has_inbound xray vless-ws; then
    printf 'xray'; return 0
  fi
  return 1
}

argo_extract_temp_domain(){
  local since_epoch="${1:-}" domain=''
  if [ -z "$since_epoch" ] && [ -n "${argo_active_temp_domain:-}" ]; then
    printf '%s' "$argo_active_temp_domain"
    return 0
  fi
  if [ "${argo_persistent_backend:-}" = systemd ] && command -v journalctl >/dev/null 2>&1; then
    if [[ "$since_epoch" =~ ^[0-9]+$ ]]; then
      domain=$(journalctl -u argo --since "@$since_epoch" -n 50 --no-pager 2>/dev/null | grep -oE '[a-zA-Z0-9.-]+\.trycloudflare\.com' | tail -n 1)
    else
      domain=$(journalctl -u argo -n 50 --no-pager 2>/dev/null | grep -oE '[a-zA-Z0-9.-]+\.trycloudflare\.com' | tail -n 1)
    fi
  fi
  if [ -z "$domain" ] && [ -f "$HOME/agsbx/argo.log" ] && [ ! -L "$HOME/agsbx/argo.log" ]; then
    domain=$(grep -oE '[a-zA-Z0-9.-]+\.trycloudflare\.com' "$HOME/agsbx/argo.log" 2>/dev/null | tail -n 1)
  fi
  [ -n "$domain" ] || return 1
  printf '%s' "$domain"
}

migrate_argo_persistent_startup(){
  local legacy_inline=no init_backend=none init_mode=none exec_line=''
  argo_persistent_mode=none
  argo_persistent_backend=none
  argo_cron_mode=none
  argo_cron_legacy=no

  if command -v crontab >/dev/null 2>&1; then
    inspect_argo_noinit_cron || return 1
  fi

  if pidof systemd >/dev/null 2>&1; then
    if service_file_owned /etc/systemd/system/argo.service cloudflared systemd; then
      init_backend=systemd
      exec_line=$(awk '/^[[:space:]]*ExecStart=/{print; exit}' /etc/systemd/system/argo.service 2>/dev/null)
      case "$exec_line" in
        *' --token '*) init_mode=fixed; legacy_inline=yes ;;
        *' --token-file '*) init_mode=fixed ;;
        *' --url '*) init_mode=temporary ;;
        *)
          echo "错误：发现无法识别的 Airgosbx Argo systemd 启动项。"
          return 1 ;;
      esac
    fi
  elif command -v rc-service >/dev/null 2>&1; then
    if service_file_owned /etc/init.d/argo cloudflared openrc; then
      init_backend=openrc
      exec_line=$(awk '/^[[:space:]]*command(_args)?=/{printf "%s ", $0}' /etc/init.d/argo 2>/dev/null)
      case "$exec_line" in
        *' --token '*) init_mode=fixed; legacy_inline=yes ;;
        *' --token-file '*) init_mode=fixed ;;
        *' --url '*) init_mode=temporary ;;
        *)
          echo "错误：发现无法识别的 Airgosbx Argo OpenRC 启动项。"
          return 1 ;;
      esac
    fi
  fi

  if [ "$init_mode" != none ] && [ "$argo_cron_mode" != none ]; then
    echo "错误：同时发现 Airgosbx Argo init 服务与 cron 启动项，拒绝猜测当前模式。"
    return 1
  elif [ "$init_mode" != none ]; then
    argo_persistent_mode="$init_mode"
    argo_persistent_backend="$init_backend"
  elif [ "$argo_cron_mode" != none ]; then
    argo_persistent_mode="$argo_cron_mode"
    argo_persistent_backend=cron
    legacy_inline="$argo_cron_legacy"
  else
    return 0
  fi

  [ "$argo_persistent_mode" != temporary ] || return 0

  # 固定隧道迁移前置校验：先确认 token 文件与 cloudflared --token-file 能力，均通过后再替换现有启动项。
  secure_existing_argo_token_file \
    || { echo "错误：固定 Argo 启动项缺少安全 token 文件，已保留原启动配置未覆盖。"; return 1; }
  cloudflared_supports_token_file \
    || { echo "错误：当前 Cloudflared 不支持 --token-file，已保留原启动配置未覆盖。"; return 1; }

  case "$argo_persistent_backend" in
  systemd)
    write_argo_systemd_service || return 1
    systemctl daemon-reload >/dev/null 2>&1 || return 1
    ;;
  openrc)
    write_argo_openrc_service || return 1
    ;;
  cron)
    write_argo_noinit_cron || return 1
    ;;
  *)
    echo "错误：固定 Argo 持久化载体无法识别。"
    return 1
    ;;
  esac
}

ins(){
local argo_pid ins_started_at=$SECONDS phase_started_at=$SECONDS
install_required_xray=no
install_required_singbox=no
install_required_caddy=no
install_required_mita=no
install_required_argo=no
install_required_subscription=no
if [ "$rep_mode" = yes ]; then
  install_required_caddy="${rep_preserved_caddy_running:-no}"
else
  [ -n "$naive" ] && install_required_caddy=yes
fi
[ "$mierup" = yes ] && install_required_mita=yes
[ -n "$argo" ] && [ -n "$vmag" ] && install_required_argo=yes
[ "$sub" = yes ] && install_required_subscription=yes
if [ "$mierup" = yes ]; then
  validate_mita_platform || return 1
  configure_mieru_inputs
fi
secondary_finalize_backends || return 1
secondary_init_naive_sidecar || return 1
secondary_init_bridge || return 1
persist_secondary_proxy_state || return 1
plan_deployment_ports || return 1
agsbx_write_install_marker || return 1
prepare_transport_paths || return 1
if [ -n "$name" ]; then
  sxname="${name}-"
  atomic_text_file "$HOME/agsbx/name" "$sxname" || return 1
  echo
  echo "所有节点名称前缀：$name"
else
  sxname=''
fi
printf '端口与路径准备完成（耗时 %s 秒）。\n' "$((SECONDS - phase_started_at))"
if [ "$rep_mode" != yes ]; then
  enable_system_bbr
  configure_system_journald_limit
fi
# Mieru/Mita 是独立系统服务，不参与 Xray/Sing-box 内核归属判断；设置 mieru=y（或预设 mierupt）时单独安装。
# Mita 若依赖本机 Sing-box，待下面的内核配置与转接就绪后再应用其代理配置。
# Naive 二级出站的 Caddy 与 Sing-box 必须引用同一个持久化回环端口。
secondary_init_naive_sidecar || exit 1
# Caddy 必须先启动以获取证书；先落盘不含密码的链路契约，确保后续 sidecar 失败也能被状态页识别为失败关闭。
if secondary_protocol_is_selected naive; then persist_secondary_proxy_state || return 1; fi
# NaiveProxy（Caddy）优先装配：先让 Caddy 起来并自动托管签发真实域名证书，
# 之后 hy2/tuic/anytls/xhy2 等 TLS 节点在 setup_tls_certificate 中复用该证书（SNI=naive 域名）。
# 仅当显式设置 naive=<域名> 时执行，与 xray/sing-box 隔离并存；Caddy 用独立端口(443)，不与代理内核抢占。
if [ -n "$naive" ] && [ "$rep_mode" = yes ]; then
  echo "rep 模式：保留现有 Naive/Caddy 服务、配置和证书，不重新安装或重载 Caddy。"
elif [ -n "$naive" ]; then
  if secondary_protocol_is_selected naive; then
    installcaddy || { secondary_error "Naive 二级出站依赖 Caddy，配置失败后已停止安装。"; exit 1; }
  else
    installcaddy || { echo "NaiveProxy(Caddy) 配置或证书校验失败，已停止安装。"; exit 1; }
  fi
fi
# 先满足订阅的公信 CA 要求，再生成任意核心配置，所有 TLS 入口复用同一份最终证书。
if [ "$sub" = yes ]; then
  setup_tls_certificate || return 1
  subscription_certificate_host "$cdnym" >/dev/null || return 1
fi
local need_xray=no need_singbox=no
# 先按阶段一既有规则决定原生协议归属，再额外加入 Naive sidecar 的 Sing-box 需求；
# 这样仅启用 vmpt/sopt 时仍默认落在 Xray，不会因 sidecar 被悄悄迁移到 Sing-box。
if [ "$xhp" = yes ] || [ "$vlp" = yes ] || [ "$vxp" = yes ] || [ "$vwp" = yes ] || \
  [ "$xhyp" = yes ] || [ "$xdns" = yes ] || [ "$xicp" = yes ] || [ "$xdrp" = yes ] || [ "$xvcdn" = yes ] || [ "$xvargo" = yes ]; then
  need_xray=yes
fi
if [ "$hyp" = yes ] || [ "$tup" = yes ] || [ "$anp" = yes ] || [ "$arp" = yes ] || [ "$ssp" = yes ]; then
  need_singbox=yes
fi
if [ "$vmp" = yes ] || [ "$sop" = yes ]; then
  determine_secondary_common_core
  if [ "$secondary_common_core" = sb ]; then need_singbox=yes; else need_xray=yes; fi
fi
secondary_protocol_is_selected naive && need_singbox=yes
[ "$secondary_need_singbox" != yes ] || need_singbox=yes
subscription_core=''
if [ "$sub" = yes ]; then
  if [ "$need_xray" = yes ]; then
    subscription_core=xray
  else
    subscription_core=singbox
    need_singbox=yes
  fi
fi
install_required_xray="$need_xray"
install_required_singbox="$need_singbox"

if [ "$need_xray" = yes ] || [ "$need_singbox" = yes ]; then
  if [ "$need_xray" = yes ] && [ "$need_singbox" = no ]; then
    installxray || return 1
    xrsbvm || return 1
    xrsbso || return 1
    warpsx || return 1
    xrsbout || return 1
    hyp="shyptargo"; tup="tuptargo"; anp="anptargo"; arp="arptargo"; ssp="ssptargo"
  elif [ "$need_xray" = no ] && [ "$need_singbox" = yes ]; then
    installsb || return 1
    xrsbvm || return 1
    xrsbso || return 1
    warpsx || return 1
    xrsbout || return 1
    xhp="xhptargo"; vlp="vlptargo"; vxp="vxptargo"; vwp="vwptargo"; xhyp="xhyptargo"; xdns="xdnstargo"; xicp="xicptargo"; xdrp="xdrivetargo"; xvcdn="xvcdnptargo"; xvargo="xvargoptargo"
  else
    installsb || return 1
    installxray || return 1
    xrsbvm || return 1
    xrsbso || return 1
    warpsx || return 1
    xrsbout || return 1
  fi
fi

# B 节点凭据只保留在 xr.json/sb.json；状态卡仅落盘无密码的协议、地址与端口。
persist_secondary_proxy_state || return 1
if [ "$mierup" = yes ]; then installmita || return 1; fi

# 双内核 Hysteria 2 跳跃端口规则解耦挂载（按本轮已确认入站与端口计划绑定，不依赖历史 port_* 文件）
# 注意：installsb/installxray 已将 hyp/xhyp 分别改写为 hypt/xhypt，此处不可判断 =yes。
# Sing-box 驱动的 Hysteria 2：shyjpt -> port_hy2
if [ -n "$shyjpt" ] && [ "$hyp" = hypt ] && [ -s "$HOME/agsbx/sb.json" ]; then
  local_hy2_port=$(port_plan_port_for_key port_hy2) || {
    echo "错误：未在本轮端口计划中找到 Sing-box Hysteria2 主端口，拒绝挂载 shyjpt。"; return 1
  }
  setup_port_hopping "$shyjpt" "$local_hy2_port" || return 1
  echo "$shyjpt" > "$HOME/agsbx/shyjpt" || return 1
fi
# Xray 驱动的 Hysteria 2：xhyjpt -> port_xhy2
if [ -n "$xhyjpt" ] && [ "$xhyp" = xhypt ] && [ -s "$HOME/agsbx/xr.json" ]; then
  local_xhy2_port=$(port_plan_port_for_key port_xhy2) || {
    echo "错误：未在本轮端口计划中找到 Xray Hysteria2 主端口，拒绝挂载 xhyjpt。"; return 1
  }
  setup_port_hopping "$xhyjpt" "$local_xhy2_port" || return 1
  echo "$xhyjpt" > "$HOME/agsbx/xhyjpt" || return 1
fi

if [ -n "$argo" ] && [ -n "$vmag" ]; then
local argo_fixed=no argo_token_tmp
if { [ -n "${ARGO_DOMAIN}" ] && [ -z "${ARGO_AUTH}" ]; } \
  || { [ -z "${ARGO_DOMAIN}" ] && [ -n "${ARGO_AUTH}" ]; }; then
  echo "错误：固定 Argo 隧道必须同时提供 agn 域名和 agk token。"
  return 1
fi
if [ -n "${ARGO_DOMAIN}" ] && [ -n "${ARGO_AUTH}" ]; then
  argo_fixed=yes
  case "$ARGO_AUTH" in
  *$'\n'*|*$'\r'*) echo "错误：Argo token 不得包含换行符。"; return 1 ;;
  esac
fi
section "启用 Cloudflared 内核"
if [ ! -e "$HOME/agsbx/cloudflared" ]; then
local metadata tag expected actual stage asset="cloudflared-linux-$cpu"
metadata=$(release_json cloudflare/cloudflared latest) && tag=$(release_tag "$metadata") \
  && expected=$(release_asset_digest "$metadata" "$asset") || { echo "错误：无法确认 Cloudflared 资产及 SHA256。"; return 1; }
stage=$(mktemp "$HOME/agsbx/.cloudflared.XXXXXX") || return 1
echo "正在下载 Cloudflared 内核：$tag（$asset）……"
if ! fetch_file "https://github.com/cloudflare/cloudflared/releases/download/$tag/$asset" "$stage" progress; then rm -f "$stage"; return 1; fi
actual=$(sha256sum "$stage" | awk '{print $1}')
if [ "$expected" != "$actual" ] || ! chmod 700 "$stage" || ! "$stage" --version >/dev/null 2>&1; then
  rm -f "$stage"; echo "错误：Cloudflared 完整性或可执行性检查失败。"; return 1
fi
echo "Cloudflared SHA256 校验通过 ✓ ($actual)"
mv -f -- "$stage" "$HOME/agsbx/cloudflared" || { rm -f "$stage"; return 1; }
fi
if [ "$argo" = "vmpt" ]; then argoport=$(cat "$HOME/agsbx/port_vm_ws" 2>/dev/null); echo "Vmess" > "$HOME/agsbx/vlvm"; elif [ "$argo" = "vwpt" ]; then argoport=$(cat "$HOME/agsbx/port_vw" 2>/dev/null); echo "Vless" > "$HOME/agsbx/vlvm"; elif [ "$argo" = "xvargopt" ]; then argoport=$(cat "$HOME/agsbx/port_xvargo" 2>/dev/null); echo "Vlessenc-xhttp-vision" > "$HOME/agsbx/vlvm"; fi; echo "$argoport" > "$HOME/agsbx/argoport.log"
# 新 XHTTP 使用回环 HTTP；旧 HTTPS 部署的 res/回滚仍从原状态恢复。
argo_origin_from_state
if [ "$argo_fixed" = yes ]; then
if ! cloudflared_supports_token_file; then
  echo "错误：当前 Cloudflared 不支持 --token-file（需 2025.4.0 或更高版本）。"
  echo "为避免 token 暴露在进程参数中，脚本不会回退到 --token。"
  return 1
fi
[ -d "$HOME/agsbx" ] && [ ! -L "$HOME/agsbx" ] \
  || { echo "错误：Argo token 目录不安全。"; return 1; }
[ ! -L "$argo_token_file" ] || { echo "错误：拒绝将 Argo token 写入符号链接。"; return 1; }
argo_token_tmp=$(mktemp "$HOME/agsbx/.sbargotoken.XXXXXX") || { echo "错误：无法创建 Argo token 临时文件。"; return 1; }
if ! printf '%s' "$ARGO_AUTH" > "$argo_token_tmp" \
  || ! chmod 600 "$argo_token_tmp" \
  || ! mv -f -- "$argo_token_tmp" "$argo_token_file"; then
  rm -f -- "$argo_token_tmp"
  echo "错误：无法安全保存 Argo token。"
  return 1
fi
unset ARGO_AUTH
argoname='固定'
if pidof systemd >/dev/null 2>&1 && is_root; then
write_argo_systemd_service || { echo "错误：无法写入 argo.service。"; return 1; }
systemctl daemon-reload >/dev/null 2>&1 || { echo "错误：Argo systemd daemon-reload 失败。"; return 1; }
systemctl enable argo >/dev/null 2>&1 || { echo "错误：无法启用 argo.service。"; return 1; }
systemctl start argo >/dev/null 2>&1 || { echo "错误：无法启动 argo.service。"; return 1; }
systemctl is-active --quiet argo || { echo "错误：argo.service 启动后未保持 active。"; return 1; }
elif command -v rc-service >/dev/null 2>&1 && is_root; then
write_argo_openrc_service || { echo "错误：无法写入 OpenRC argo 服务。"; return 1; }
rc-update add argo default >/dev/null 2>&1 || { echo "错误：无法启用 OpenRC argo 服务。"; return 1; }
rc-service argo start 8>&- >/dev/null 2>&1 || { echo "错误：无法启动 OpenRC argo 服务。"; return 1; }
else
env -u GODEBUG nohup "$HOME/agsbx/cloudflared" tunnel --no-autoupdate --edge-ip-version auto --protocol http2 run --token-file "$argo_token_file" 8>&- > "$HOME/agsbx/argo.log" 2>&1 &
argo_pid=$!
agsbx_poll_sleep 0.25
kill -0 "$argo_pid" >/dev/null 2>&1 || { echo "错误：Cloudflared Argo 后台进程启动失败。"; return 1; }
fi
echo "${ARGO_DOMAIN}" > "$HOME/agsbx/sbargoym.log"
[ "$argo" = "xvargopt" ] && echo "固定隧道回源需配置为 http://127.0.0.1:${argoport}（HTTP，无需 noTLSVerify 或 HTTP/2 回源）。"
else
argoname='临时'
env -u GODEBUG nohup "$HOME/agsbx/cloudflared" tunnel --url "${argoscheme}://${argo_origin_host}:${argoport}" ${argoxtls}--edge-ip-version auto --no-autoupdate --protocol http2 8>&- > "$HOME/agsbx/argo.log" 2>&1 &
argo_pid=$!
agsbx_poll_sleep 0.25
kill -0 "$argo_pid" >/dev/null 2>&1 || { echo "错误：临时 Argo 后台进程启动失败。"; return 1; }
fi
echo "申请Argo$argoname隧道中……请稍等"
if [ "$argo_fixed" = yes ]; then
  argodomain=$(cat "$HOME/agsbx/sbargoym.log" 2>/dev/null)
else
  # [弹性轮询解析] 使用最大 15 秒截止时间轮询提取已分配的 trycloudflare 域名；若后台进程提前退出则立即停止等待。
  local argo_deadline=$((SECONDS + 15))
  while :; do
    argodomain=$(grep -oE '[a-zA-Z0-9.-]+\.trycloudflare\.com' "$HOME/agsbx/argo.log" 2>/dev/null | head -n1)
    [ -n "$argodomain" ] && break
    kill -0 "$argo_pid" >/dev/null 2>&1 || break
    [ "$SECONDS" -lt "$argo_deadline" ] || break
    agsbx_poll_sleep 0.4
  done
fi
if [ -n "${argodomain}" ]; then
  if [ "$argo_fixed" = yes ]; then
    echo "Argo 固定隧道进程已启动（域名：$argodomain；端到端连通性请以 Cloudflare Dashboard 隧道状态与客户端实测为准）。"
  else
    echo "Argo 临时隧道已建立并分配域名：$argodomain（实际端到端连通性仍需客户端实测）。"
  fi
else
  echo "Argo$argoname隧道申请失败，请稍后再试"
  return 1
fi
fi
# NaiveProxy（Caddy）已在本函数开头优先装配并签发证书（供 TLS 节点复用），此处不再重复。
# 下方按组件重试就绪检查，无需所有安装都固定等待 5 秒。
echo
verify_install_required_components no || return 1
# 把 agsbx 装进 /usr/local/bin（root 默认 PATH 内）：安装完当前 SSH 会话即可直接用 agsbx，
# 无需改 PATH、无需退出重连。旧版装在 $HOME/bin 并往 .bashrc 注入 PATH，因子进程改不了父 shell 环境才被迫要重登录。
# 首次安装/完整重装时清理旧版残留；rep 不处理用户 shell 配置或旧快捷方式。
install_script_shortcut current || return 1
refresh_runtime_cron || return 1
migrate_certificate_jobs || return 1
[ -z "$port_plan_file" ] || rm -f -- "$port_plan_file"
printf '安装编排完成（耗时 %s 秒；不含前置检查和订阅输出）。\n' "$((SECONDS - ins_started_at))"
}
#============================================================
# [第9段] 状态查询与节点大卡片渲染函数
#------------------------------------------------------------
# 🎯 架构说明:
# - 本大段包含 airgosbxstatus() (核心服务运行状态轮询)、cip() (所有订阅生成、Clash 动态片段拼接、卡片高维度精美排版打印)。
# - 关联性: 由第 12 段 (主入口) 在初始化完毕或第 11 段 (upx/ups内核更新/list查看) 时调用，是负责对用户渲染输出的最强表现层。
#============================================================
airgosbxstatus(){
local proc_snap mita_status mita_ver
proc_snap=$(agsbx_snapshot_component_pids)
subsection "当前内核运行状态"

# 内核状态判定助手：进程是否在跑，叠加"配置 × 二进制"两个独立条件，共五种输出。
#   运行中        ：进程在（优先级最高，与配置/二进制无关）
#   启用失败/未运行：配置在 + 二进制在，但进程不在 → 配置已生成却没跑起来，指向日志
#   未下载        ：配置在 + 二进制不在 → 本次启用了该内核但下载失败
#   已下载但未启用：配置不在 + 二进制在 → rep 只重置配置、不删二进制，残留内核本次未配置
#   未配置        ：配置不在 + 二进制不在 → 本次未启用且无内核，中性提示
# $1显示名 $2二进制 $3配置文件(判定本应运行) $4进程匹配 $5版本类型 $6日志路径
kstat(){
  local name="$1" bin="$2" cfg="$3" pat="$4" kind="$5" log="$6" ver=""
  # ① 进程在 → 运行中（复用单次 /proc 快照）
  if agsbx_snapshot_first_pid "$proc_snap" "${bin##*/}" >/dev/null 2>&1; then
    case "$kind" in
      xray) ver=$("$bin" version 2>/dev/null | awk '/^Xray/{print $2}') ;;
      sb)   ver=$("$bin" version 2>/dev/null | awk '/version/{print $NF}') ;;
      argo) ver=$("$bin" version 2>/dev/null | awk '{print $3}') ;;
      caddy) ver=$("$bin" version 2>/dev/null | awk '{print $1}' | sed 's/^v//') ;;
    esac
    kv_row "${name}：" "${C_GREEN}运行中${C_RESET}${ver:+（v${ver}）}" 18
    return
  fi
  # ② 进程不在 → 按"配置是否存在 × 二进制是否存在"四象限细分
  if [ -s "$cfg" ]; then
    if [ -s "$bin" ]; then
      kv_row "${name}：" "${C_RED}启用失败/未运行${C_RESET}（配置已生成但进程不在，查日志：$log）" 18
    else
      kv_row "${name}：" "${C_YELLOW}未下载${C_RESET}（内核下载失败，请重试 upx/ups）" 18
    fi
  else
    if [ -s "$bin" ]; then
      kv_row "${name}：" "${C_DIM}已下载但未启用（内核已存在，本次未配置该协议）${C_RESET}" 18
    else
      kv_row "${name}：" "${C_DIM}未配置（本次未启用且无内核）${C_RESET}" 18
    fi
  fi
}
kstat "Sing-box"    "$HOME/agsbx/sing-box"    "$HOME/agsbx/sb.json"      'agsbx/sing-box'    sb   "$HOME/agsbx/sing-box.log"
kstat "Xray"        "$HOME/agsbx/xray"        "$HOME/agsbx/xr.json"      'agsbx/xray'        xray "$HOME/agsbx/xray.log"
kstat "Caddy"       "$HOME/agsbx/caddy"       "$HOME/agsbx/Caddyfile"    'agsbx/caddy'       caddy "$HOME/agsbx/caddy.log"
kstat "Cloudflared" "$HOME/agsbx/cloudflared" "$HOME/agsbx/argoport.log" 'agsbx/cloudflared' argo "$HOME/agsbx/argo.log"
if [ -f "$HOME/agsbx/mita_managed" ]; then
  if [ ! -s "$HOME/agsbx/mita.json" ]; then
    kv_row "Mita：" "${C_DIM}已安装但未启用（rep 会按本次变量重建全部非 Caddy 协议；重新启用请带齐原协议与订阅参数再加 mieru=y 执行 agsbx rep）${C_RESET}" 18
  else
    mita_status=$(mita status 2>&1)
    mita_ver=$(mita_installed_version)
    if printf '%s' "$mita_status" | grep -q 'RUNNING'; then
      kv_row "Mita：" "${C_GREEN}运行中${C_RESET}${mita_ver:+（v${mita_ver}）}" 18
    elif printf '%s' "$mita_status" | grep -q 'IDLE'; then
      kv_row "Mita：" "${C_YELLOW}已停止${C_RESET}（${mita_ver:+v${mita_ver}；}daemon 在线，代理未监听）" 18
    else
      kv_row "Mita：" "${C_RED}启用失败/未运行${C_RESET}（daemon 不可用，检查：systemctl status mita）" 18
    fi
  fi
else
  kv_row "Mita：" "${C_DIM}未配置（本次未启用且无受管内核）${C_RESET}" 18
fi
if secondary_saved_protocol_is_selected naive; then
  local caddy_online=no sb_online=no sidecar_ready=no sidecar_port sidecar_out_tag
  if agsbx_snapshot_first_pid "$proc_snap" caddy >/dev/null 2>&1; then caddy_online=yes; fi
  if agsbx_snapshot_first_pid "$proc_snap" sing-box >/dev/null 2>&1; then sb_online=yes; fi
  sidecar_port=$(cat "$HOME/agsbx/naive_secondary_port" 2>/dev/null)
  sidecar_out_tag=$(secondary_saved_out_tag_for_protocol naive)
  if [ -n "$sidecar_port" ] && \
    grep -Fq "@127.0.0.1:$sidecar_port" "$HOME/agsbx/Caddyfile" 2>/dev/null && \
    grep -q '"tag"[[:space:]]*:[[:space:]]*"naive-secondary-in"' "$HOME/agsbx/sb.json" 2>/dev/null && \
    [ -n "$sidecar_out_tag" ] && grep -q "\"tag\"[[:space:]]*:[[:space:]]*\"$sidecar_out_tag\"" "$HOME/agsbx/sb.json" 2>/dev/null && \
    port_is_listening "$sidecar_port"; then
    sidecar_ready=yes
  fi
  if [ "$caddy_online" = yes ] && [ "$sb_online" = yes ] && [ "$sidecar_ready" = yes ]; then
    kv_row "Naive 二级链路：" "${C_GREEN}本地转交就绪${C_RESET}（Caddy → Sing-box → B；未主动探测 B）" 18
  elif [ "$caddy_online" = yes ]; then
    kv_row "Naive 二级链路：" "${C_YELLOW}失败关闭${C_RESET}（伪装站在线；sidecar/配置未就绪；不会回退直连）" 18
  elif [ "$sb_online" = yes ]; then
    kv_row "Naive 二级链路：" "${C_YELLOW}Naive 入站不可用${C_RESET}（Sing-box sidecar 在线，Caddy 未运行）" 18
  else
    kv_row "Naive 二级链路：" "${C_RED}未运行${C_RESET}" 18
  fi
fi
show_secondary_backend_status
if has_pqc_checked_cores; then
  subsection "后量子加密状态"
  show_all_pqc_status 18
fi
}
# 从磁盘已保存的 xr.json / sb.json 路由规则准确判定各内核默认出站是否走 WARP（both / v4 / v6 / direct）。
core_warp_route_mode(){
  local core="$1" cfg=''
  case "$core" in
    xray)     cfg="$HOME/agsbx/xr.json" ;;
    sing-box) cfg="$HOME/agsbx/sb.json" ;;
    *) printf direct; return 0 ;;
  esac
  [ -s "$cfg" ] || { printf direct; return 0; }
  if [ "$core" = xray ]; then
    LC_ALL=C awk '
      function check_rule(r) {
        if (r !~ /"inboundTag"/ && r ~ /"outboundTag"[[:space:]]*:[[:space:]]*"warp-out"/) {
          if (r !~ /"ip"[[:space:]]*:/) { has_v4 = 1; has_v6 = 1 }
          else {
            if (r ~ /0\.0\.0\.0\/0/) has_v4 = 1
            if (r ~ /::\/0/) has_v6 = 1
          }
        }
      }
      /"routing"[[:space:]]*:/ { in_route = 1 }
      !in_route { next }
      /"rules"[[:space:]]*:/ { in_rules = 1; next }
      !in_rules { next }
      !in_obj && /\{/ {
        if (/\}/) { check_rule($0); next }
        in_obj = 1; obj = $0; next
      }
      in_obj {
        obj = obj " " $0
        if (/\}/) { in_obj = 0; check_rule(obj) }
      }
      END {
        if (has_v4 && has_v6) print "both"
        else if (has_v4) print "v4"
        else if (has_v6) print "v6"
        else print "direct"
      }
    ' "$cfg" 2>/dev/null
  else
    LC_ALL=C awk '
      function check_rule(r) {
        if (r !~ /"inbound"/ && r !~ /"action"/ && r ~ /"outbound"[[:space:]]*:[[:space:]]*"warp-out"/) {
          if (r !~ /"ip_cidr"[[:space:]]*:/) { has_v4 = 1; has_v6 = 1 }
          else {
            if (r ~ /0\.0\.0\.0\/0/) has_v4 = 1
            if (r ~ /::\/0/) has_v6 = 1
          }
        }
      }
      /"route"[[:space:]]*:/ { in_route = 1 }
      !in_route { next }
      /"rules"[[:space:]]*:/ { in_rules = 1; next }
      !in_rules { next }
      !in_obj && /\{/ {
        if (/\}/) { check_rule($0); next }
        in_obj = 1; obj = $0; next
      }
      in_obj {
        obj = obj " " $0
        if (/\}/) { in_obj = 0; check_rule(obj) }
      }
      END {
        if (has_v4 && has_v6) print "both"
        else if (has_v4) print "v4"
        else if (has_v6) print "v6"
        else print "direct"
      }
    ' "$cfg" 2>/dev/null
  fi
}

# 从已保存配置读取 WARP WireGuard 隧道内网 IPv4 / IPv6（v4 优先）。
warp_saved_addresses(){
  local cfg addrs='' wv4='' wv6=''
  for cfg in "$HOME/agsbx/xr.json" "$HOME/agsbx/sb.json"; do
    [ -s "$cfg" ] || continue
    addrs=$(LC_ALL=C awk '
      /"tag"[[:space:]]*:[[:space:]]*"(x-)?warp-out"/ { in_warp = 1; next }
      in_warp && /"address"[[:space:]]*:/ { in_addr = 1; next }
      in_addr && /\]/ { exit }
      in_addr {
        if (match($0, /"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?"/)) {
          v4 = substr($0, RSTART + 1, RLENGTH - 2); sub(/\/.*/, "", v4)
        } else if (match($0, /"[0-9a-fA-F]*:[0-9a-fA-F:]+(\/[0-9]+)?"/)) {
          v6 = substr($0, RSTART + 1, RLENGTH - 2); sub(/\/.*/, "", v6)
        }
      }
      END { if (v4 != "" || v6 != "") printf "%s|%s", v4, v6 }
    ' "$cfg" 2>/dev/null)
    if [ -n "$addrs" ]; then
      wv4=${addrs%%|*}
      wv6=${addrs#*|}
      break
    fi
  done
  if [ -n "$wv4" ] && [ -n "$wv6" ]; then
    printf 'Cloudflare 动态出口（内网 IPv4: %s，IPv6: %s）' "$wv4" "$wv6"
  elif [ -n "$wv4" ]; then
    printf 'Cloudflare 动态出口（内网 IPv4: %s）' "$wv4"
  elif [ -n "$wv6" ]; then
    printf 'Cloudflare 动态出口（内网 IPv6: %s）' "$wv6"
  else
    printf 'Cloudflare 动态出口'
  fi
}

# 生成节点标题右侧的出站方式徽章：精确区分直连 / WARP（含单栈分流） / 二级代理 B<n>。
protocol_outbound_badge(){
  local proto="$1" core="$2" ids id saved label warp_mode='direct'
  if [ -s "$HOME/agsbx/secondary_secp" ] && ids=$(secondary_saved_ids 2>/dev/null); then
    for id in $ids; do
      saved=$(tr -d '[:space:]' < "$(secondary_saved_path "$id" secp)" 2>/dev/null) || continue
      case ",$saved," in
        *",$proto,"*)
          if [ "$id" = 0 ]; then label='B1'; else label="B$id"; fi
          printf '%s[出站：二级代理 %s]%s' "${C_YELLOW}${C_BOLD}" "$label" "$C_RESET"
          return 0 ;;
      esac
    done
  fi
  case "$core" in
    xray)     warp_mode="${cip_xray_warp_mode:-direct}" ;;
    sing-box) warp_mode="${cip_sb_warp_mode:-direct}" ;;
    *)        warp_mode='direct' ;;
  esac
  case "$warp_mode" in
    both) printf '%s[出站：WARP]%s' "$C_YELLOW" "$C_RESET" ;;
    v4)   printf '%s[出站：WARP(IPv4) / 直连(IPv6)]%s' "$C_YELLOW" "$C_RESET" ;;
    v6)   printf '%s[出站：WARP(IPv6) / 直连(IPv4)]%s' "$C_YELLOW" "$C_RESET" ;;
    *)    printf '%s[出站：直连]%s' "$C_GREEN" "$C_RESET" ;;
  esac
}

cip(){
local cip_mode="${1:-show}" cip_geo_mode="${2:-basic}" node_links='' clash_config='' subtoken='' server_host render_cert_hash special_protocol special_client
local cip_xray_warp_mode='' cip_sb_warp_mode=''
cip_xray_warp_mode=$(core_warp_route_mode xray)
cip_sb_warp_mode=$(core_warp_route_mode sing-box)
if [ "$cip_mode" = publish ]; then
  [ "$sub" != yes ] || setup_tls_certificate || return 1
elif [ "$cip_mode" = refresh ]; then
  sub=''
  if subtoken=$(subscription_recovery_token 2>/dev/null) && load_subscription_auth; then
    sub=yes
  fi
elif [ "$cip_mode" = refresh-local ]; then
  sub=''
else
  sub=''
  if [ -e "$HOME/agsbx/sub_publish_pending" ] || [ -L "$HOME/agsbx/sub_publish_pending" ]; then
    echo "订阅发布尚未完成，未输出分享链接；agsbx res 可使用已保存的文件、保护状态和证书继续校验。"
  elif [ -s "$HOME/agsbx/subtoken.log" ] && [ -d "$HOME/websbx" ]; then sub=yes; fi
fi
render_cert_hash=$(certificate_fingerprint 2>/dev/null)
local direct_xh_options='' direct_xh_title='' direct_vl_options='' direct_vl_title='' direct_vl_export_yaml=no
# 同一进程重复展示时，不能复用上次定义的可选协议订阅函数。
unset -f clvlpt clvlpt1 clvmpt clvmpt1 clxhypt clxhypt1 clmierupt clmierupt1
ipbest(){
# 优先复用 v4v6() 已探测到的地址，两者皆空时才重新发起外网探测
first_family="$ip_policy_preferred_family"
if [ "$first_family" = 6 ]; then
  serip="${v6:-$v4}"
  second_family=4
else
  serip="${v4:-$v6}"
  second_family=6
fi
if [ -z "$serip" ]; then
  serip=$(ip_probe_public_addr "$first_family" || ip_probe_public_addr "$second_family" || :)
fi
if [ -z "$serip" ] && [ "$cip_mode" != publish ] && [ -f "$HOME/agsbx/server_ip.log" ] && [ ! -L "$HOME/agsbx/server_ip.log" ]; then
  local saved_serip
  saved_serip=$(cat "$HOME/agsbx/server_ip.log" 2>/dev/null | sed -n '1{s/[[:space:]]//g;p;}')
  saved_serip=${saved_serip#[}; saved_serip=${saved_serip%]}
  if valid_ip "$saved_serip"; then
    serip="$saved_serip"
    warn_line "外部公网 IP 探测暂时不可用，已沿用上次保存的公网地址：${serip}"
  fi
fi
serip=$(printf '%s\n' "$serip" | sed -n '1{s/[[:space:]]//g;p;}')
valid_ip "$serip" || { echo "错误：无法取得有效的 VPS 公网地址。"; return 1; }
if echo "$serip" | grep -q ':'; then
server_ip="[$serip]"
else
server_ip="$serip"
fi
if [ "$cip_mode" = publish ]; then atomic_text_file "$HOME/agsbx/server_ip.log" "$server_ip" || return 1; fi
}
ipchange(){
if [ "$cip_geo_mode" = full ]; then
  v4v6 full
else
  v4v6 basic
fi
w4=''; w6=''
if [ -z "$v4" ]; then
vps_ipv4='无IPV4'
vps_ipv6="$v6"
elif [ -n "$v4" ] && [ -n "$v6" ]; then
vps_ipv4="$v4"
vps_ipv6="$v6"
else
vps_ipv4="$v4"
vps_ipv6='无IPV6'
fi
if echo "$v6" | grep -q '^2a09'; then
w6="【WARP】"
fi
if echo "$v4" | grep -q '^104.28'; then
w4="【WARP】"
fi
airgosbxstatus
subsection "当前服务器本地 IP 情况"
kv_row "IPv4 地址：" "${vps_ipv4}${w4:+ $w4}" 16
kv_row "IPv6 地址：" "${vps_ipv6}${w6:+ $w6}" 16
local out_printed=no sec_ids sec_id sec_meta sec_srv sec_label warp_desc
if [ "$cip_xray_warp_mode" != direct ] || [ "$cip_sb_warp_mode" != direct ]; then
  warp_desc=$(warp_saved_addresses)
  kv_sub_row "出站 IP：" "WARP" "$warp_desc" 16 16 "$C_YELLOW"
  out_printed=yes
fi
if [ -s "$HOME/agsbx/secondary_secp" ] && sec_ids=$(secondary_saved_ids 2>/dev/null); then
  for sec_id in $sec_ids; do
    sec_meta=$(secondary_saved_path "$sec_id" meta)
    [ -f "$sec_meta" ] || continue
    sec_srv=$(sed -n '2p' "$sec_meta" 2>/dev/null)
    [ -n "$sec_srv" ] || continue
    valid_ipv6 "$sec_srv" && sec_srv="[$sec_srv]"
    if [ "$sec_id" = 0 ]; then sec_label='二级代理 B1(旧)'; else sec_label="二级代理 B$sec_id"; fi
    if [ "$out_printed" = no ]; then
      kv_sub_row "出站 IP：" "$sec_label" "$sec_srv" 16 16 "$C_YELLOW"
      out_printed=yes
    else
      kv_sub_row "" "$sec_label" "$sec_srv" 16 16 "$C_YELLOW"
    fi
  done
fi
if [ "$cip_geo_mode" = full ]; then
  show_ip_diagnostic_details 16 16
elif [ "$cip_mode" != refresh ] && [ "$cip_mode" != refresh-local ]; then
  note_line "多来源地理位置、RIR 对照与 IP 风险诊断按需执行：agsbx check full（或 agsbx list full）。"
fi
if [ "$ippz" = "4" ]; then
if [ -z "$v4" ]; then
ipbest
else
server_ip="$v4"
if [ "$cip_mode" = publish ]; then atomic_text_file "$HOME/agsbx/server_ip.log" "$server_ip" || return 1; fi
fi
elif [ "$ippz" = "6" ]; then
if [ -z "$v6" ]; then
ipbest
else
server_ip="[$v6]"
if [ "$cip_mode" = publish ]; then atomic_text_file "$HOME/agsbx/server_ip.log" "$server_ip" || return 1; fi
fi
else
ipbest
fi
}
ipchange || return 1
uuid=$(cat "$HOME/agsbx/uuid" 2>/dev/null)
server_host=${server_ip#[}; server_host=${server_host%]}
sxname=$(cat "$HOME/agsbx/name" 2>/dev/null)
valid_plain_text "$uuid" 256 && valid_plain_text "$sxname" 1025 || { echo "错误：节点凭据或名称状态无效。"; return 1; }
xvvmcdnym=$(cat "$HOME/agsbx/cdnym" 2>/dev/null)
show_secondary_configuration || return 1
section "Airgosbx 节点配置"
local printed_protocol=no has_secondary_entry=no has_special_tunnel=no
proto_gap(){
  case "$printed_protocol" in
    no) echo ;;
    sub_first) ;;
    yes) printf '\n\n' ;;
  esac
  printed_protocol=yes
}
case "$server_ip" in
104.28*|\[2a09*) echo; warn_line "检测到有 WARP 的 IP 作为客户端地址（104.28 或 2a09 开头），请把客户端地址手动更换为 VPS 本地 IPv4 或 IPv6 地址。" ;;
esac
ym_vl_re=$(cat "$HOME/agsbx/ym_vl_re" 2>/dev/null)
if [ -e "$HOME/agsbx/xray" ]; then
private_key_x=$(cat "$HOME/agsbx/xrk/private_key" 2>/dev/null)
public_key_x=$(cat "$HOME/agsbx/xrk/public_key" 2>/dev/null)
short_id_x=$(cat "$HOME/agsbx/xrk/short_id" 2>/dev/null)
enkey=$(cat "$HOME/agsbx/xrk/enkey" 2>/dev/null)
fi
if [ -e "$HOME/agsbx/sing-box" ]; then
private_key_s=$(cat "$HOME/agsbx/sbk/private_key" 2>/dev/null)
public_key_s=$(cat "$HOME/agsbx/sbk/public_key" 2>/dev/null)
short_id_s=$(cat "$HOME/agsbx/sbk/short_id" 2>/dev/null)
fi
# 旧参数仅用于 update 后尚未重建的入站；新直连/CDN/Tunnel 都读取配套 profile。
xh_extra='{"noGRPCHeader":false,"noSSEHeader":false,"xPaddingObfsMode":true,"xPaddingBytes":"100-1000","xPaddingKey":"cf_clearance","xPaddingHeader":"Referer","xPaddingPlacement":"queryInHeader","xPaddingMethod":"repeat-x","uplinkHTTPMethod":"POST","sessionPlacement":"path","sessionKey":"","seqPlacement":"path","seqKey":"","uplinkDataPlacement":"body","uplinkDataKey":"","uplinkChunkSize":0,"scMaxEachPostBytes":1000000,"scMinPostsIntervalMs":"10-50","scMaxBufferedPosts":30,"scStreamUpServerSecs":"20-80","maxConcurrency":"16-32","maxConnections":"0-0","cMaxReuseTimes":"64-128","hMaxReusableSecs":"1800-3000","hKeepAlivePeriod":45,"downloadTargetHost":"","downloadTargetPort":0,"downloadServerName":"","downloadHTTPHost":""}'
# 旧 TCP 入站的历史链保持原样；新建/rep 的 fragment 只存在于客户端参数中。
legacy_direct_tcp_fm="{\"tcp\":[{\"type\":\"fragment\",\"settings\":{\"packets\":\"tlshello\",\"length\":\"100-200\",\"delay\":\"10-20\",\"maxSplit\":\"3-6\"}},{\"type\":\"sudoku\",\"settings\":{\"password\":\"$uuid\",\"paddingMin\":16,\"paddingMax\":64}}]}"
# 旧 XHTTP FM 同样只供兼容展示，不再写入新的 CDN/Tunnel 入站。
fm_xh_config="{\"tcp\":[{\"type\":\"sudoku\",\"settings\":{\"password\":\"$uuid\",\"paddingMin\":16,\"paddingMax\":64}}],\"udp\":[{\"type\":\"noise\",\"settings\":{\"reset\":\"30-60\",\"noise\":[{\"rand\":\"32-128\",\"randRange\":\"0-255\",\"delay\":\"10-20\"}]}}]}"
local profile_key profile_tag legacy_extra legacy_fm profile_spec
for profile_spec in xh:xhttp-reality vl:reality-vision vx:vless-xhttp vw:vless-ws vm:vmess-xr hy:hy2-xr xvd:vlessenc-xhttp-cdn xva:vlessenc-xhttp-argo; do
  profile_key=${profile_spec%%:*}; profile_tag=${profile_spec#*:}
  local "profile_${profile_key}_options=" "profile_${profile_key}_mode=auto" "profile_${profile_key}_suffix=" "profile_${profile_key}_fm=" "profile_${profile_key}_transport=xhttp"
  core_has_inbound xray "$profile_tag" || continue
  legacy_extra=''; legacy_fm=''
  case "$profile_key" in
    xh|xvd|xva) legacy_extra="$xh_extra"; legacy_fm="$fm_xh_config" ;;
    vx) legacy_extra="$xh_extra" ;;
    vl) legacy_fm="$legacy_direct_tcp_fm" ;;
  esac
  load_xray_profile "$profile_key" "$legacy_extra" "$legacy_fm" || return 1
  printf -v "profile_${profile_key}_options" '%s' "$direct_url_options"
  printf -v "profile_${profile_key}_mode" '%s' "$direct_client_mode"
  printf -v "profile_${profile_key}_suffix" '%s' "$direct_fm_label"
  printf -v "profile_${profile_key}_transport" '%s' "xhttp$direct_extra_label"
  printf -v "profile_${profile_key}_fm" '%s' "$direct_fm_encoded"
done
direct_xh_options="$profile_xh_options"
direct_xh_title="${sxname}vlessenc-${profile_xh_transport}-reality-vision${profile_xh_suffix}-$hostname"
direct_vl_options="$profile_vl_options"
local vl_has_enc=no vl_enc_param='none'
if core_has_inbound xray reality-vision && awk '
  /"tag"[[:space:]]*:[[:space:]]*"reality-vision"/ { in_vl=1 }
  in_vl && /"decryption"[[:space:]]*:[[:space:]]*"mlkem768x25519plus\./ { found=1; exit }
  in_vl && /"streamSettings"/ { exit }
  END { exit !found }
' "$HOME/agsbx/xr.json" 2>/dev/null; then
  vl_has_enc=yes
fi
if [ "$vl_has_enc" = yes ]; then
  direct_vl_title="${sxname}vlessenc-tcp-reality-vision${profile_vl_suffix}-$hostname"
else
  direct_vl_title="${sxname}vless-tcp-reality-vision${profile_vl_suffix}-$hostname"
fi
[ -n "$profile_vl_fm" ] || direct_vl_export_yaml=yes
# 配套状态全部读取成功后才重建聚合链接，避免状态损坏时清空旧节点文件。
node_links=''
local link_path='' vm_b64=''
# ─── 常规代理节点：Xray → Sing-box → 通用协议 → 独立服务端（不同协议空 2 行，同协议 CDN 变体空 1 行） ───
if core_has_inbound xray xhttp-reality; then
proto_gap
node_title "💣【 $direct_xh_title 】" "$(protocol_outbound_badge xhpt xray)"
port_xh=$(cat "$HOME/agsbx/port_xh" 2>/dev/null) && valid_port "$port_xh" || { echo "错误：xhpt 端口状态缺失或无效，未生成链接。"; return 1; }
[ -n "$uuid" ] && [ -n "$server_ip" ] && [ -n "$ym_vl_re" ] \
  && reality_key_value_valid "$public_key_x" && reality_short_id_valid "$short_id_x" \
  || { echo "错误：Xray REALITY 公钥、Short ID 或 SNI 缺失，拒绝输出不完整的 xhpt 节点。"; return 1; }
case "$enkey" in mlkem768x25519plus.*) ;; *) echo "错误：xhpt 缺少有效 VLESS Encryption 公钥，拒绝输出不完整节点。"; return 1 ;; esac
link_path=$(transport_path xh) && [ -n "$link_path" ] || { echo "错误：xhpt 传输路径状态缺失，拒绝输出不完整节点。"; return 1; }
vl_xh_link="vless://$(uri_percent_encode "$uuid")@$server_ip:$port_xh?encryption=$(uri_percent_encode "$enkey")&flow=xtls-rprx-vision&security=reality&sni=$(uri_percent_encode "$ym_vl_re")&fp=chrome&pbk=$(uri_percent_encode "$public_key_x")&sid=$(uri_percent_encode "$short_id_x")&type=xhttp&path=$(uri_percent_encode "$link_path")&mode=$profile_xh_mode${direct_xh_options}#$(uri_percent_encode "$direct_xh_title")"
append_node_link "$vl_xh_link" || return 1
echo "$vl_xh_link"
if [ "$sub" = yes ]; then
note_line "xhpt 的完整 ENC/extra/FM 参数包含在上方 VLESS URL 和聚合订阅中；当前 Clash 模板不输出这个 ENC 节点。"
fi
fi
if core_has_inbound xray reality-vision; then
proto_gap
if [ "$vl_has_enc" = yes ]; then
  case "$enkey" in
    mlkem768x25519plus.*) vl_enc_param="$enkey" ;;
    *) echo "错误：vlpt 已启用 VLESS Encryption，但缺少有效 ENC 公钥。"; return 1 ;;
  esac
fi
node_title "💣【 $direct_vl_title 】" "$(protocol_outbound_badge vlpt xray)"
port_vl_re=$(cat "$HOME/agsbx/port_vl_re" 2>/dev/null) && valid_port "$port_vl_re" || { echo "错误：vlpt 端口状态缺失或无效，未生成链接。"; return 1; }
[ -n "$uuid" ] && [ -n "$server_ip" ] && [ -n "$ym_vl_re" ] \
  && reality_key_value_valid "$public_key_x" && reality_short_id_valid "$short_id_x" \
  || { echo "错误：Xray REALITY 公钥、Short ID 或 SNI 缺失，拒绝输出不完整的 vlpt 节点。"; return 1; }
vl_link="vless://$(uri_percent_encode "$uuid")@$server_ip:$port_vl_re?encryption=$(uri_percent_encode "$vl_enc_param")&flow=xtls-rprx-vision&security=reality&sni=$(uri_percent_encode "$ym_vl_re")&fp=chrome&pbk=$(uri_percent_encode "$public_key_x")&sid=$(uri_percent_encode "$short_id_x")&type=tcp&headerType=none${direct_vl_options}#$(uri_percent_encode "$direct_vl_title")"
append_node_link "$vl_link" || return 1
echo "$vl_link"
if [ "$sub" = yes ] && [ "$direct_vl_export_yaml" = yes ]; then
clvlpt(){
cat <<EOF
- name: "$(json_escape "$direct_vl_title")"
  type: vless
  server: "$(json_escape "$server_host")"
  port: $port_vl_re
  uuid: "$(json_escape "$uuid")"
EOF
if [ "$vl_has_enc" = yes ]; then
  printf '  encryption: "%s"\n' "$(json_escape "$vl_enc_param")"
fi
cat <<EOF
  network: tcp
  udp: true
  tls: true
  flow: xtls-rprx-vision
  servername: $ym_vl_re
  reality-opts:
    public-key: $public_key_x
    short-id: $short_id_x
  client-fingerprint: chrome
EOF
}
clvlpt1(){
printf -- '- "%s"\n' "$(json_escape "$direct_vl_title")"
}
[ "$vl_has_enc" != yes ] || note_line "vlpt 已启用 VLESS Encryption（mlkem768x25519plus）；Clash/Mihomo 订阅需使用支持 VLESS Encryption 的新版内核。"
elif [ "$sub" = yes ]; then
note_line "带 FM 的 vlpt 请使用完整 VLESS URL 或聚合订阅；当前 Clash 模板不输出缺少掩码的节点。"
fi
fi
if core_has_inbound xray vlessenc-xhttp-cdn; then
proto_gap
node_title "💣【 VLESS Encryption＋${profile_xvd_transport}＋TLS＋Vision CDN$profile_xvd_suffix 】" "$(protocol_outbound_badge xvcdnpt xray)"
port_xvcdn=$(cat "$HOME/agsbx/port_xvcdn" 2>/dev/null) && valid_port "$port_xvcdn" || { echo "错误：xvcdnpt 端口状态缺失或无效，未生成链接。"; return 1; }
xvvmcdnym=$(cat "$HOME/agsbx/cdnym" 2>/dev/null)
valid_domain "$xvvmcdnym" || { echo "错误：CDN 域名状态缺失，无法生成正确的 Host/SNI。"; return 1; }
case "$enkey" in mlkem768x25519plus.*) ;; *) echo "错误：xvcdnpt 缺少有效 VLESS Encryption 公钥。"; return 1 ;; esac
link_path=$(transport_path xvd) && [ -n "$link_path" ] || { echo "错误：xvd 传输路径状态缺失，拒绝输出不完整节点。"; return 1; }
vl_xvcdn_link="vless://$(uri_percent_encode "$uuid")@$xvvmcdnym:$port_xvcdn?encryption=$(uri_percent_encode "$enkey")&flow=xtls-rprx-vision&security=tls&alpn=h2&sni=$(uri_percent_encode "$xvvmcdnym")&host=$(uri_percent_encode "$xvvmcdnym")&type=xhttp&path=$(uri_percent_encode "$link_path")&mode=$profile_xvd_mode${profile_xvd_options}#$(uri_percent_encode "${sxname}vlessenc-${profile_xvd_transport}-tls-vision-cdn${profile_xvd_suffix}-$hostname")"
append_node_link "$vl_xvcdn_link" || return 1
echo "$vl_xvcdn_link"
[ "$sub" != yes ] || note_line "CDN ENC 节点使用完整 VLESS URL/聚合订阅；不输出缺少 ENC/extra/FM 的 Clash 节点。"
fi
if core_has_inbound xray vless-xhttp; then
proto_gap
node_title "💣【 VLESS Encryption＋${profile_vx_transport}＋Vision$profile_vx_suffix 】" "$(protocol_outbound_badge vxpt xray)"
port_vx=$(cat "$HOME/agsbx/port_vx" 2>/dev/null) && valid_port "$port_vx" || { echo "错误：vxpt 端口状态缺失或无效，未生成链接。"; return 1; }
case "$enkey" in mlkem768x25519plus.*) ;; *) echo "错误：vxpt 缺少有效 VLESS Encryption 公钥。"; return 1 ;; esac
link_path=$(transport_path vx) && [ -n "$link_path" ] || { echo "错误：vx 传输路径状态缺失，拒绝输出不完整节点。"; return 1; }
vl_vx_link="vless://$(uri_percent_encode "$uuid")@$server_ip:$port_vx?encryption=$(uri_percent_encode "$enkey")&flow=xtls-rprx-vision&security=none&type=xhttp&path=$(uri_percent_encode "$link_path")&mode=$profile_vx_mode${profile_vx_options}#$(uri_percent_encode "${sxname}vlessenc-${profile_vx_transport}-vision${profile_vx_suffix}-$hostname")"
append_node_link "$vl_vx_link" || return 1
echo "$vl_vx_link"
if [ -f "$HOME/agsbx/cdnym" ] && [ -z "$profile_vx_fm" ]; then
echo
node_title "💣【 VLESS Encryption＋${profile_vx_transport}＋Vision CDN$profile_vx_suffix 】" "$(protocol_outbound_badge vxpt xray)"
xvvmcdnym=$(cat "$HOME/agsbx/cdnym" 2>/dev/null)
valid_domain "$xvvmcdnym" || { echo "错误：CDN 域名状态无效，未生成 vxpt CDN 链接。"; return 1; }
vl_vx_cdn_link="vless://$(uri_percent_encode "$uuid")@$xvvmcdnym:$port_vx?encryption=$(uri_percent_encode "$enkey")&flow=xtls-rprx-vision&security=none&type=xhttp&host=$(uri_percent_encode "$xvvmcdnym")&path=$(uri_percent_encode "$link_path")&mode=$profile_vx_mode${profile_vx_options}#$(uri_percent_encode "${sxname}vlessenc-${profile_vx_transport}-vision-cdn${profile_vx_suffix}-$hostname")"
append_node_link "$vl_vx_cdn_link" || return 1
echo "$vl_vx_cdn_link"
fi
fi
if core_has_inbound xray vless-ws; then
proto_gap
node_title "💣【 Vlessenc-ws-vision 】（支持 ENC 加密）" "$(protocol_outbound_badge vwpt xray)"
port_vw=$(cat "$HOME/agsbx/port_vw" 2>/dev/null) && valid_port "$port_vw" || { echo "错误：vwpt 端口状态缺失或无效，未生成链接。"; return 1; }
case "$enkey" in mlkem768x25519plus.*) ;; *) echo "错误：vwpt 缺少有效 VLESS Encryption 公钥。"; return 1 ;; esac
link_path=$(transport_path vw) && [ -n "$link_path" ] || { echo "错误：vw 传输路径状态缺失，拒绝输出不完整节点。"; return 1; }
vl_vw_link="vless://$(uri_percent_encode "$uuid")@$server_ip:$port_vw?encryption=$(uri_percent_encode "$enkey")&flow=xtls-rprx-vision&security=none&type=ws&path=$(uri_percent_encode "$link_path")${profile_vw_options}#$(uri_percent_encode "${sxname}vlessenc-ws-vision${profile_vw_suffix}-$hostname")"
append_node_link "$vl_vw_link" || return 1
echo "$vl_vw_link"
if [ -f "$HOME/agsbx/cdnym" ] && [ -z "$profile_vw_fm" ]; then
echo
node_title "💣【 Vlessenc-ws-vision-cdn 】（支持 ENC 加密）" "$(protocol_outbound_badge vwpt xray)"
xvvmcdnym=$(cat "$HOME/agsbx/cdnym" 2>/dev/null)
valid_domain "$xvvmcdnym" || { echo "错误：CDN 域名状态无效，未生成 vwpt CDN 链接。"; return 1; }
vl_vw_cdn_link="vless://$(uri_percent_encode "$uuid")@icook.hk:$port_vw?encryption=$(uri_percent_encode "$enkey")&flow=xtls-rprx-vision&type=ws&host=$(uri_percent_encode "$xvvmcdnym")&path=$(uri_percent_encode "$link_path")#$(uri_percent_encode "${sxname}vlessenc-ws-vision-cdn-$hostname")"
append_node_link "$vl_vw_cdn_link" || return 1
echo "$vl_vw_cdn_link"
note_line "默认地址 icook.hk 可自行更换优选 IP 域名；如是回源端口需手动修改 443 或 80 系端口。"
fi
fi
if core_has_inbound xray hy2-xr; then
proto_gap
node_title "💣【 Xray-Hysteria2 】" "$(protocol_outbound_badge xhypt xray)"
port_xhy2=$(cat "$HOME/agsbx/port_xhy2" 2>/dev/null) && valid_port "$port_xhy2" || { echo "错误：xhypt 端口状态缺失或无效，未生成链接。"; return 1; }
cert_hash="$render_cert_hash"
[[ "$cert_hash" =~ ^[0-9a-f]{64}$ ]] || { echo "错误：当前证书指纹无效，拒绝生成 TLS 链接。"; return 1; }
ran_sni=$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)
cert_mode=$(cat "$HOME/agsbx/cert_mode" 2>/dev/null)
# 读取 Xray 专属的跳跃端口配置，格式化为客户端标准的中划线分隔
xby_mport=""
xby_hop=$(cat "$HOME/agsbx/xhyjpt" 2>/dev/null)
[ -z "$xby_hop" ] && xby_hop="$xhyjpt"
if [ -n "$xby_hop" ]; then
  xby_mport="&mport=$(echo "$xby_hop" | tr ':' '-')"
fi
if cert_trusted "$cert_mode" && [ -n "$ran_sni" ]; then
xhy2_link="hysteria2://$(uri_percent_encode "$uuid")@$server_ip:$port_xhy2?security=tls&alpn=h3&sni=$(uri_percent_encode "$ran_sni")&insecure=0&allowInsecure=0${xby_mport}${profile_hy_options}#$(uri_percent_encode "${sxname}xray-hy2${profile_hy_suffix}-$hostname")"
else
xhy2_link="hysteria2://$(uri_percent_encode "$uuid")@$server_ip:$port_xhy2?security=tls&pinSHA256=$(uri_percent_encode "$cert_hash")&alpn=h3&sni=$(uri_percent_encode "$ran_sni")&insecure=1&allowInsecure=1${xby_mport}${profile_hy_options}#$(uri_percent_encode "${sxname}xray-hy2${profile_hy_suffix}-$hostname")"
fi
append_node_link "$xhy2_link" || return 1
echo "$xhy2_link"
[ -z "$xby_hop" ] || note_line "Xray-Hysteria2 跳跃端口已启用：$xby_hop"
if [ "$sub" = yes ] && [ -z "$profile_hy_fm" ]; then
clxhypt(){
local xby_hop_clean=$(echo "$xby_hop" | tr ':' '-')
local cl_skip_cert="false"
cert_trusted "$cert_mode" && cl_skip_cert="false"
cat <<EOF
- name: "$(json_escape "${sxname}xray-hy2-$hostname")"
  type: hysteria2
  server: "$(json_escape "$server_host")"
  port: $port_xhy2
  ports: "$xby_hop_clean"
  password: "$(json_escape "$uuid")"
  alpn:
    - h3
  sni: "${ran_sni:-www.bing.com}"
  skip-cert-verify: $cl_skip_cert
$(if ! cert_trusted "$cert_mode"; then printf '  fingerprint: "%s"\n' "$cert_hash"; fi)
  fast-open: true
EOF
}
clxhypt1(){
printf -- '- "%s"\n' "$(json_escape "${sxname}xray-hy2-$hostname")"
}
fi
fi
if core_has_inbound sing-box hy2-sb; then
proto_gap
node_title "💣【 Hysteria2 】" "$(protocol_outbound_badge shypt sing-box)"
port_hy2=$(cat "$HOME/agsbx/port_hy2" 2>/dev/null) && valid_port "$port_hy2" || { echo "错误：shypt 端口状态缺失或无效，未生成链接。"; return 1; }
obfs_pass=$(cat "$HOME/agsbx/obfs_pass" 2>/dev/null)
cert_hash="$render_cert_hash"
[[ "$cert_hash" =~ ^[0-9a-f]{64}$ ]] || { echo "错误：当前证书指纹无效，拒绝生成 TLS 链接。"; return 1; }
ran_sni=$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)
cert_mode=$(cat "$HOME/agsbx/cert_mode" 2>/dev/null)
# 读取 Sing-box 专属的跳跃端口配置，格式化为客户端标准的中划线分隔
sby_mport=""
sby_hop=$(cat "$HOME/agsbx/shyjpt" 2>/dev/null)
[ -z "$sby_hop" ] && sby_hop="$shyjpt"
if [ -n "$sby_hop" ]; then
  sby_mport="&mport=$(echo "$sby_hop" | tr ':' '-')"
fi
if cert_trusted "$cert_mode" && [ -n "$ran_sni" ]; then
if [ -n "$obfs_pass" ]; then
hy2_link="hysteria2://$(uri_percent_encode "$uuid")@$server_ip:$port_hy2?security=tls&alpn=h3&sni=$(uri_percent_encode "$ran_sni")&insecure=0&allowInsecure=0&obfs=salamander&obfs-password=$(uri_percent_encode "$obfs_pass")${sby_mport}#$(uri_percent_encode "${sxname}hy2-$hostname")"
else
hy2_link="hysteria2://$(uri_percent_encode "$uuid")@$server_ip:$port_hy2?security=tls&alpn=h3&sni=$(uri_percent_encode "$ran_sni")&insecure=0&allowInsecure=0${sby_mport}#$(uri_percent_encode "${sxname}hy2-$hostname")"
fi
else
if [ -n "$obfs_pass" ]; then
hy2_link="hysteria2://$(uri_percent_encode "$uuid")@$server_ip:$port_hy2?pinSHA256=$cert_hash&alpn=h3&sni=$(uri_percent_encode "$ran_sni")&insecure=1&allowInsecure=1&obfs=salamander&obfs-password=$(uri_percent_encode "$obfs_pass")${sby_mport}#$(uri_percent_encode "${sxname}hy2-$hostname")"
else
hy2_link="hysteria2://$(uri_percent_encode "$uuid")@$server_ip:$port_hy2?pinSHA256=$cert_hash&alpn=h3&sni=$(uri_percent_encode "$ran_sni")&insecure=1&allowInsecure=1${sby_mport}#$(uri_percent_encode "${sxname}hy2-$hostname")"
fi
fi
append_node_link "$hy2_link" || return 1
echo "$hy2_link"
[ -z "$sby_hop" ] || note_line "Hysteria2 跳跃端口已启用：$sby_hop"
if [ "$sub" = yes ]; then
clhypt(){
local sby_hop_clean=$(echo "$sby_hop" | tr ':' '-')
local cl_skip_cert="false"
cert_trusted "$cert_mode" && cl_skip_cert="false"
local cl_obfs=""
[ -z "$obfs_pass" ] || cl_obfs=$(printf '  obfs: salamander\n  obfs-password: "%s"' "$(json_escape "$obfs_pass")")
cat <<EOF
- name: "$(json_escape "${sxname}hy2-$hostname")"
  type: hysteria2
  server: "$(json_escape "$server_host")"
  port: $port_hy2
  ports: "$sby_hop_clean"
  password: "$(json_escape "$uuid")"
  alpn:
    - h3
  sni: "${ran_sni:-www.bing.com}"
  skip-cert-verify: $cl_skip_cert
$(if ! cert_trusted "$cert_mode"; then printf '  fingerprint: "%s"\n' "$cert_hash"; fi)
  fast-open: true
$(printf '%s' "$cl_obfs")
EOF
}
clhypt1(){
printf -- '- "%s"\n' "$(json_escape "${sxname}hy2-$hostname")"
}
fi
fi
if core_has_inbound sing-box tuic5-sb; then
proto_gap
node_title "💣【 Tuic 】" "$(protocol_outbound_badge tupt sing-box)"
port_tu=$(cat "$HOME/agsbx/port_tu" 2>/dev/null) && valid_port "$port_tu" || { echo "错误：tupt 端口状态缺失或无效，未生成链接。"; return 1; }
cert_hash="$render_cert_hash"
[[ "$cert_hash" =~ ^[0-9a-f]{64}$ ]] || { echo "错误：当前证书指纹无效，拒绝生成 TLS 链接。"; return 1; }
ran_sni=$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)
cert_mode=$(cat "$HOME/agsbx/cert_mode" 2>/dev/null)
if cert_trusted "$cert_mode" && [ -n "$ran_sni" ]; then
tuic5_link="tuic://$(uri_percent_encode "$uuid"):$(uri_percent_encode "$uuid")@$server_ip:$port_tu?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=$(uri_percent_encode "$ran_sni")&insecure=0&allow_insecure=0&allowInsecure=0#$(uri_percent_encode "${sxname}tuic-$hostname")"
else
tuic5_link="tuic://$(uri_percent_encode "$uuid"):$(uri_percent_encode "$uuid")@$server_ip:$port_tu?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=$(uri_percent_encode "$ran_sni")&insecure=0&allow_insecure=0&allowInsecure=0#$(uri_percent_encode "${sxname}tuic-$hostname")"
fi
append_node_link "$tuic5_link" || return 1
if ! cert_trusted "$cert_mode"; then warn_line "此节点使用自签证书；客户端须先信任该证书，请勿仅关闭证书验证。"; fi
echo "$tuic5_link"
if [ "$sub" = yes ]; then
cltupt(){
local cl_skip_cert="false"
cert_trusted "$cert_mode" && cl_skip_cert="false"
cat <<EOF
- name: "$(json_escape "${sxname}tuic5-$hostname")"
  server: "$(json_escape "$server_host")"
  port: $port_tu
  type: tuic
  uuid: "$(json_escape "$uuid")"
  password: "$(json_escape "$uuid")"
  alpn:
    - h3
  disable-sni: false
  reduce-rtt: true
  udp-relay-mode: native
  congestion-controller: bbr
  sni: "${ran_sni:-www.bing.com}"
  skip-cert-verify: $cl_skip_cert
$(if ! cert_trusted "$cert_mode"; then printf '  fingerprint: "%s"\n' "$cert_hash"; fi)
EOF
}
cltupt1(){
printf -- '- "%s"\n' "$(json_escape "${sxname}tuic5-$hostname")"
}
fi
fi
if core_has_inbound sing-box anytls-sb; then
proto_gap
node_title "💣【 AnyTLS 】" "$(protocol_outbound_badge anpt sing-box)"
port_an=$(cat "$HOME/agsbx/port_an" 2>/dev/null) && valid_port "$port_an" || { echo "错误：anpt 端口状态缺失或无效，未生成链接。"; return 1; }
ran_sni=$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)
cert_mode=$(cat "$HOME/agsbx/cert_mode" 2>/dev/null)
if cert_trusted "$cert_mode" && [ -n "$ran_sni" ]; then
an_link="anytls://$(uri_percent_encode "$uuid")@$server_ip:$port_an?sni=$(uri_percent_encode "$ran_sni")&insecure=0&allowInsecure=0#$(uri_percent_encode "${sxname}anytls-$hostname")"
else
an_link="anytls://$(uri_percent_encode "$uuid")@$server_ip:$port_an?sni=$(uri_percent_encode "$ran_sni")&insecure=0&allowInsecure=0#$(uri_percent_encode "${sxname}anytls-$hostname")"
fi
append_node_link "$an_link" || return 1
if ! cert_trusted "$cert_mode"; then warn_line "此节点使用自签证书；请先信任证书或固定指纹 $render_cert_hash，勿仅关闭验证。"; fi
echo "$an_link"
fi
if core_has_inbound sing-box anyreality-sb; then
proto_gap
node_title "💣【 Any-Reality 】" "$(protocol_outbound_badge arpt sing-box)"
port_ar=$(cat "$HOME/agsbx/port_ar" 2>/dev/null) && valid_port "$port_ar" || { echo "错误：arpt 端口状态缺失或无效，未生成链接。"; return 1; }
[ -n "$uuid" ] && [ -n "$server_ip" ] && [ -n "$ym_vl_re" ] \
  && reality_key_value_valid "$public_key_s" && reality_short_id_valid "$short_id_s" \
  || { echo "错误：Sing-box REALITY 公钥、Short ID 或 SNI 缺失，拒绝输出不完整的 arpt 节点。"; return 1; }
ar_link="anytls://$(uri_percent_encode "$uuid")@$server_ip:$port_ar?security=reality&sni=$(uri_percent_encode "$ym_vl_re")&fp=chrome&pbk=$(uri_percent_encode "$public_key_s")&sid=$(uri_percent_encode "$short_id_s")&type=tcp&headerType=none#$(uri_percent_encode "${sxname}any-reality-$hostname")"
append_node_link "$ar_link" || return 1
echo "$ar_link"
fi
if core_has_inbound xray vmess-xr || core_has_inbound sing-box vmess-sb; then
proto_gap
local vm_core='sing-box'
core_has_inbound xray vmess-xr && vm_core='xray'
node_title "💣【 Vmess-ws 】" "$(protocol_outbound_badge vmpt "$vm_core")"
port_vm_ws=$(cat "$HOME/agsbx/port_vm_ws" 2>/dev/null) && valid_port "$port_vm_ws" || { echo "错误：vmpt 端口状态缺失或无效，未生成链接。"; return 1; }
local link_path_vm=''
link_path_vm=$(transport_path vm) && [ -n "$link_path_vm" ] || { echo "错误：vm 传输路径状态缺失，拒绝输出不完整节点。"; return 1; }
if [ -n "$profile_vm_fm" ]; then
# v2rayN 的标准 VMess URI 解析器读取 fm；旧 Base64 VMess 格式没有配套字段。
vm_link="vmess://$(uri_percent_encode "$uuid")@$server_ip:$port_vm_ws?encryption=auto&security=none&type=ws&path=$(uri_percent_encode "$link_path_vm")${profile_vm_options}#$(uri_percent_encode "${sxname}vmess-ws-fm-$hostname")"
else
vm_b64=$(vmess_payload "${sxname}vm-ws-$hostname" "$server_host" "$port_vm_ws" "www.bing.com" "$link_path_vm" "" "") || return 1
vm_link="vmess://$vm_b64"
fi
append_node_link "$vm_link" || return 1
echo "$vm_link"
if [ "$sub" = yes ] && [ -z "$profile_vm_fm" ]; then
clvmpt(){
cat <<EOF
- name: "$(json_escape "${sxname}vmess-ws-$hostname")"
  type: vmess
  server: "$(json_escape "$server_host")"
  port: $port_vm_ws
  uuid: "$(json_escape "$uuid")"
  alterId: 0
  cipher: auto
  udp: true
  tls: false
  network: ws
  servername: www.bing.com
  ws-opts:
    path: "$link_path_vm"
    headers:
      Host: www.bing.com
EOF
}
clvmpt1(){
printf -- '- "%s"\n' "$(json_escape "${sxname}vmess-ws-$hostname")"
}
fi
if [ -f "$HOME/agsbx/cdnym" ] && [ -z "$profile_vm_fm" ]; then
echo
node_title "💣【 Vmess-ws-cdn 】" "$(protocol_outbound_badge vmpt "$vm_core")"
xvvmcdnym=$(cat "$HOME/agsbx/cdnym" 2>/dev/null)
valid_domain "$xvvmcdnym" || { echo "错误：CDN 域名状态无效，未生成 vmpt CDN 链接。"; return 1; }
vm_b64=$(vmess_payload "${sxname}vm-ws-cdn-$hostname" "icook.hk" "$port_vm_ws" "$xvvmcdnym" "$link_path_vm" "" "") || return 1
vm_cdn_link="vmess://$vm_b64"
append_node_link "$vm_cdn_link" || return 1
echo "$vm_cdn_link"
note_line "默认地址 icook.hk 可自行更换优选 IP 域名；如是回源端口需手动修改 443 或 80 系端口。"
if [ "$sub" = yes ]; then
clvmcdnpt(){
cat <<EOF
- name: "$(json_escape "${sxname}vmess-ws-cdn-$hostname")"
  type: vmess
  server: icook.hk
  port: $port_vm_ws
  uuid: "$(json_escape "$uuid")"
  alterId: 0
  cipher: auto
  udp: true
  tls: false
  network: ws
  servername: "$xvvmcdnym"
  ws-opts:
    path: "$link_path_vm"
    headers:
      Host: "$xvvmcdnym"
EOF
}
clvmcdnpt1(){
printf -- '- "%s"\n' "$(json_escape "${sxname}vmess-ws-cdn-$hostname")"
}
fi
fi
fi
# NaiveProxy 同时提供原生与 Shadowrocket URI；Mihomo 没有 Naive 类型，不伪装成普通 HTTP 代理。
if [ -s "$HOME/agsbx/naive_domain" ]; then
proto_gap
naivedomain=$(cat "$HOME/agsbx/naive_domain" 2>/dev/null)
naiveuser=$(cat "$HOME/agsbx/naive_user" 2>/dev/null)
naivepass=$(cat "$HOME/agsbx/naive_pass" 2>/dev/null)
valid_domain "$naivedomain" && [ -n "$naiveuser" ] && [ -n "$naivepass" ] \
  || { echo "错误：NaiveProxy 域名或账号密码状态缺失，拒绝输出不完整节点。"; return 1; }
naiveuser_uri=$(uri_percent_encode "$naiveuser")
naivepass_uri=$(uri_percent_encode "$naivepass")
naive_h2_title=$(uri_percent_encode "${sxname}naive-h2-$hostname")
naive_h3_title=$(uri_percent_encode "${sxname}naive-h3-$hostname")
naive_h2_link="naive+https://${naiveuser_uri}:${naivepass_uri}@$naivedomain:443?padding=1&security=tls&sni=$naivedomain&insecure=0&allowInsecure=0#${naive_h2_title}"
naive_h3_link="naive+quic://${naiveuser_uri}:${naivepass_uri}@$naivedomain:443?padding=1&congestion_control=bbr&security=tls&sni=$naivedomain&insecure=0&allowInsecure=0#${naive_h3_title}"
# Shadowrocket 使用 http2/http3 scheme 和 padding 参数，不启用 tfo（对齐官方抗指纹建议）。
naive_sr_h2_link="http2://${naiveuser_uri}:${naivepass_uri}@$naivedomain:443?security=tls&sni=$naivedomain&insecure=0&allowInsecure=0&padding=1#${naive_h2_title}"
naive_sr_h3_link="http3://${naiveuser_uri}:${naivepass_uri}@$naivedomain:443?security=tls&sni=$naivedomain&insecure=0&allowInsecure=0&padding=1#${naive_h3_title}"
append_node_link "$naive_h2_link" || return 1
append_node_link "$naive_h3_link" || return 1
append_node_link "$naive_sr_h2_link" || return 1
append_node_link "$naive_sr_h3_link" || return 1
node_title "💣【 NaiveProxy 】（Caddy 转发代理）" "$(protocol_outbound_badge naive caddy)"
kv_row "账号：" "$naiveuser" 10
kv_row "密码：" "$naivepass" 10
echo "  原生分享（HTTPS · H2，TCP）："
echo "$naive_h2_link"
echo "  原生分享（QUIC · H3，UDP）："
echo "$naive_h3_link"
echo "  Shadowrocket 单节点（HTTP2，TCP）："
echo "$naive_sr_h2_link"
echo "  Shadowrocket 单节点（HTTP3，UDP）："
echo "$naive_sr_h3_link"
note_line "以上四条链接参与 jh.txt / jhsub.txt 聚合订阅，不写入 clmi.yaml；H3 需放行 UDP/443。"
fi
# Mieru 同时导出原生 URI 与 Mihomo YAML，保留传输、端口/端口段、复用、握手与单向 Traffic Pattern。
if [ -s "$HOME/agsbx/mita.json" ] && [ -s "$HOME/agsbx/mieru_user" ] && [ -s "$HOME/agsbx/mieru_pass" ] \
  && { [ -s "$HOME/agsbx/port_mieru" ] || [ -s "$HOME/agsbx/mieru_port_range" ]; }; then
proto_gap
mieruuser=$(cat "$HOME/agsbx/mieru_user")
mierupass=$(cat "$HOME/agsbx/mieru_pass")
port_mieru=$(cat "$HOME/agsbx/port_mieru" 2>/dev/null)
mieru_port_range=$(cat "$HOME/agsbx/mieru_port_range" 2>/dev/null)
mieru_protocol=$(cat "$HOME/agsbx/mieru_protocol" 2>/dev/null)
[ -n "$mieru_protocol" ] || mieru_protocol=TCP
mieru_mtu=$(cat "$HOME/agsbx/mieru_mtu" 2>/dev/null)
[ -n "$mieru_mtu" ] || mieru_mtu=1400
mieru_mux=$(cat "$HOME/agsbx/mieru_mux" 2>/dev/null)
[ -n "$mieru_mux" ] || mieru_mux=MULTIPLEXING_LOW
mieru_hs=$(cat "$HOME/agsbx/mieru_hs" 2>/dev/null)
[ -n "$mieru_hs" ] || mieru_hs=HANDSHAKE_STANDARD
mieru_unlock=$(cat "$HOME/agsbx/mieru_unlock" 2>/dev/null)
[ -n "$mieru_unlock" ] || mieru_unlock=false
mieru_hint=$(cat "$HOME/agsbx/mieru_hint" 2>/dev/null)
[ -n "$mieru_hint" ] || mieru_hint=false
mieru_idle=$(cat "$HOME/agsbx/mieru_idle" 2>/dev/null)
mieru_traffic_pattern=$(cat "$HOME/agsbx/mieru_traffic_pattern" 2>/dev/null)
mieru_address=${server_ip#[}
mieru_address=${mieru_address%]}
mieru_port_param="${mieru_port_range:-$port_mieru}"
mieru_profile="${sxname}mieru-${hostname}"
[ -n "$mieru_profile" ] || mieru_profile=default
mieru_link="mierus://$(uri_percent_encode "$mieruuser"):$(uri_percent_encode "$mierupass")@$server_ip?profile=$(uri_percent_encode "$mieru_profile")&mtu=$mieru_mtu&multiplexing=$mieru_mux&handshake-mode=$mieru_hs&port=$mieru_port_param&protocol=$mieru_protocol"
if validate_mieru_traffic_pattern "$mieru_traffic_pattern"; then
  mieru_link+="&traffic-pattern=$(uri_percent_encode "$mieru_traffic_pattern")"
  mieru_traffic_display="$mieru_traffic_pattern"
else
  mieru_traffic_display="未配置（rep 会按本次变量重建全部非 Caddy 协议；请带齐原协议与订阅参数并加上 mieru=y 执行 agsbx rep）"
fi
if { [ "$cip_mode" = publish ] || [ "$cip_mode" = refresh ]; } && ! validate_mieru_traffic_pattern "$mieru_traffic_pattern"; then
  echo "错误：Mieru Traffic Pattern 缺失或格式异常，拒绝发布缺少单向混淆参数的订阅；rep 会按本次变量重建全部非 Caddy 协议，请带齐原协议与订阅参数并加上 mieru=y 执行 agsbx rep。"
  return 1
fi
append_node_link "$mieru_link" || return 1
if [ "$sub" = yes ] && validate_mieru_traffic_pattern "$mieru_traffic_pattern"; then
  if [ -n "$mieru_port_range" ]; then
    validate_mita_port_range "$mieru_port_range" || { echo "错误：Mieru 订阅端口段无效。"; return 1; }
  else
    validate_mita_port_value "$port_mieru" || { echo "错误：Mieru 订阅端口无效。"; return 1; }
  fi
  case "$mieru_protocol" in TCP|UDP) ;; *) echo "错误：Mieru 订阅传输方式必须为 TCP 或 UDP。"; return 1 ;; esac
clmierupt(){
cat <<EOF
- name: "$(json_escape "${sxname}mieru-$hostname")"
  type: mieru
  server: "$(json_escape "$mieru_address")"
$(if [ -n "$mieru_port_range" ]; then printf '  port-range: "%s"' "$(json_escape "$mieru_port_range")"; else printf '  port: %s' "$port_mieru"; fi)
  transport: $mieru_protocol
  username: "$(json_escape "$mieruuser")"
  password: "$(json_escape "$mierupass")"
  multiplexing: $mieru_mux
  handshake-mode: $mieru_hs
  traffic-pattern: "$(json_escape "$mieru_traffic_pattern")"
  udp: true
EOF
}
clmierupt1(){
printf -- '- "%s"\n' "$(json_escape "${sxname}mieru-$hostname")"
}
fi
node_title "💣【 Mieru 】" "$(protocol_outbound_badge mieru mita)"
kv_row "类型：" "Mieru" 19
kv_row "地址：" "$mieru_address" 19
if [ -n "$mieru_port_range" ]; then
  kv_row "端口段：" "$mieru_port_range" 19
else
  kv_row "端口：" "$port_mieru" 19
fi
kv_row "用户名：" "$mieruuser" 19
kv_row "密码：" "$mierupass" 19
kv_row "Transport / MTU：" "$(printf '%s' "$mieru_protocol" | tr 'A-Z' 'a-z') / $mieru_mtu" 19
kv_row "复用 / 握手：" "$mieru_mux / $mieru_hs" 19
kv_row "服务端选项：" "unlockAll=$mieru_unlock；userHint=$mieru_hint${mieru_idle:+；tcpIdleTimeout=$mieru_idle}" 19
kv_row "Traffic Pattern：" "$mieru_traffic_display" 19
note_line "Traffic Pattern 为单向发包塑形（非握手配对密钥）：服务端控制下行，链接中的参数控制客户端上行。"
echo "  分享链接："
echo "$mieru_link"
fi
# ─── Cloudflare Argo 隧道节点 ───
argodomain=$(cat "$HOME/agsbx/sbargoym.log" 2>/dev/null)
if [ -z "$argodomain" ]; then
  argodomain=$(argo_extract_temp_domain 2>/dev/null || true)
fi
if [ -n "$argodomain" ]; then
vlvm=$(cat "$HOME/agsbx/vlvm" 2>/dev/null)
if [ "$vlvm" = "Vmess" ]; then
      local argo_path_vm=''
      argo_path_vm=$(transport_path vm) && [ -n "$argo_path_vm" ] || { echo "错误：Argo VMess 缺少传输路径状态。"; return 1; }
      vm_b64=$(vmess_payload "${sxname}vmess-ws-tls-argo-$hostname-443" "icook.hk" "443" "$argodomain" "$argo_path_vm" "tls" "$argodomain") || return 1
      vmatls_link1="vmess://$vm_b64"
      append_node_link "$vmatls_link1" || return 1
      vm_b64=$(vmess_payload "${sxname}vmess-ws-tls-argo-$hostname-8443" "icook.hk" "8443" "$argodomain" "$argo_path_vm" "tls" "$argodomain") || return 1
      vmatls_link2="vmess://$vm_b64"
      append_node_link "$vmatls_link2" || return 1
      vm_b64=$(vmess_payload "${sxname}vmess-ws-tls-argo-$hostname-2053" "icook.hk" "2053" "$argodomain" "$argo_path_vm" "tls" "$argodomain") || return 1
      vmatls_link3="vmess://$vm_b64"
      append_node_link "$vmatls_link3" || return 1
      vm_b64=$(vmess_payload "${sxname}vmess-ws-tls-argo-$hostname-2083" "icook.hk" "2083" "$argodomain" "$argo_path_vm" "tls" "$argodomain") || return 1
      vmatls_link4="vmess://$vm_b64"
      append_node_link "$vmatls_link4" || return 1
      vm_b64=$(vmess_payload "${sxname}vmess-ws-tls-argo-$hostname-2087" "icook.hk" "2087" "$argodomain" "$argo_path_vm" "tls" "$argodomain") || return 1
      vmatls_link5="vmess://$vm_b64"
      append_node_link "$vmatls_link5" || return 1
      vm_b64=$(vmess_payload "${sxname}vmess-ws-tls-argo-$hostname-2096" "2606:4700::0" "2096" "$argodomain" "$argo_path_vm" "tls" "$argodomain") || return 1
      vmatls_link6="vmess://$vm_b64"
      append_node_link "$vmatls_link6" || return 1
      vm_b64=$(vmess_payload "${sxname}vmess-ws-argo-$hostname-80" "icook.hk" "80" "$argodomain" "$argo_path_vm" "" "") || return 1
      vma_link7="vmess://$vm_b64"
      append_node_link "$vma_link7" || return 1
      vm_b64=$(vmess_payload "${sxname}vmess-ws-argo-$hostname-8080" "icook.hk" "8080" "$argodomain" "$argo_path_vm" "" "") || return 1
      vma_link8="vmess://$vm_b64"
      append_node_link "$vma_link8" || return 1
      vm_b64=$(vmess_payload "${sxname}vmess-ws-argo-$hostname-8880" "icook.hk" "8880" "$argodomain" "$argo_path_vm" "" "") || return 1
      vma_link9="vmess://$vm_b64"
      append_node_link "$vma_link9" || return 1
      vm_b64=$(vmess_payload "${sxname}vmess-ws-argo-$hostname-2052" "icook.hk" "2052" "$argodomain" "$argo_path_vm" "" "") || return 1
      vma_link10="vmess://$vm_b64"
      append_node_link "$vma_link10" || return 1
      vm_b64=$(vmess_payload "${sxname}vmess-ws-argo-$hostname-2082" "icook.hk" "2082" "$argodomain" "$argo_path_vm" "" "") || return 1
      vma_link11="vmess://$vm_b64"
      append_node_link "$vma_link11" || return 1
      vm_b64=$(vmess_payload "${sxname}vmess-ws-argo-$hostname-2086" "icook.hk" "2086" "$argodomain" "$argo_path_vm" "" "") || return 1
      vma_link12="vmess://$vm_b64"
      append_node_link "$vma_link12" || return 1
      vm_b64=$(vmess_payload "${sxname}vmess-ws-argo-$hostname-2095" "2400:cb00:2049::0" "2095" "$argodomain" "$argo_path_vm" "" "") || return 1
      vma_link13="vmess://$vm_b64"
      append_node_link "$vma_link13" || return 1
      if [ "$sub" = yes ]; then
      clvmargopt(){
      cat <<EOF
- name: "$(json_escape "${sxname}vmess-ws-tls-argo-$hostname-443")"
  type: vmess
  server: icook.hk
  port: 443
  uuid: "$(json_escape "$uuid")"
  alterId: 0
  cipher: auto
  udp: true
  tls: true
  network: ws
  servername: "$argodomain"
  ws-opts:
    path: "$argo_path_vm"
    headers:
      Host: "$argodomain"
- name: "$(json_escape "${sxname}vmess-ws-argo-$hostname-80")"
  type: vmess
  server: icook.hk
  port: 80
  uuid: "$(json_escape "$uuid")"
  alterId: 0
  cipher: auto
  udp: true
  tls: false
  network: ws
  servername: "$argodomain"
  ws-opts:
    path: "$argo_path_vm"
    headers:
      Host: "$argodomain"
EOF
      }
      clvmargopt1(){
      printf -- '- "%s"\n' "$(json_escape "${sxname}vmess-ws-tls-argo-$hostname-443")"
      printf -- '- "%s"\n' "$(json_escape "${sxname}vmess-ws-argo-$hostname-80")"
      }
      fi
elif [ "$vlvm" = "Vless" ]; then
case "$enkey" in mlkem768x25519plus.*) ;; *) echo "错误：Argo VLESS-WS 缺少有效 VLESS Encryption 公钥。"; return 1 ;; esac
link_path=$(transport_path vw) && [ -n "$link_path" ] || { echo "错误：Argo VLESS-WS 缺少传输路径状态。"; return 1; }
vwatls_link1="vless://$(uri_percent_encode "$uuid")@icook.hk:443?encryption=$(uri_percent_encode "$enkey")&flow=xtls-rprx-vision&type=ws&host=$(uri_percent_encode "$argodomain")&path=$(uri_percent_encode "$link_path")&security=tls&sni=$(uri_percent_encode "$argodomain")&fp=chrome&insecure=0&allowInsecure=0#$(uri_percent_encode "${sxname}vlessenc-ws-tls-vision-argo-$hostname")"
append_node_link "$vwatls_link1" || return 1
vwa_link2="vless://$(uri_percent_encode "$uuid")@icook.hk:80?encryption=$(uri_percent_encode "$enkey")&flow=xtls-rprx-vision&type=ws&host=$(uri_percent_encode "$argodomain")&path=$(uri_percent_encode "$link_path")&security=none#$(uri_percent_encode "${sxname}vlessenc-ws-vision-argo-$hostname")"
append_node_link "$vwa_link2" || return 1
elif [ "$vlvm" = "Vlessenc-xhttp-tls-vision-fm" ] || [ "$vlvm" = "Vlessenc-xhttp-vision" ]; then
case "$enkey" in mlkem768x25519plus.*) ;; *) echo "错误：Argo XHTTP 缺少有效 VLESS Encryption 公钥。"; return 1 ;; esac
link_path=$(transport_path xva) && [ -n "$link_path" ] || { echo "错误：Argo XHTTP 缺少传输路径状态。"; return 1; }
vwa_xvargo_link="vless://$(uri_percent_encode "$uuid")@$argodomain:443?encryption=$(uri_percent_encode "$enkey")&flow=xtls-rprx-vision&security=tls&alpn=h2&sni=$(uri_percent_encode "$argodomain")&host=$(uri_percent_encode "$argodomain")&type=xhttp&path=$(uri_percent_encode "$link_path")&mode=$profile_xva_mode${profile_xva_options}#$(uri_percent_encode "${sxname}vlessenc-${profile_xva_transport}-vision-argo${profile_xva_suffix}-$hostname")"
append_node_link "$vwa_xvargo_link" || return 1
fi
if [ -s "$argo_token_file" ]; then
nametn="已安全保存（不显示）"
else
nametn=""
fi
[ "$printed_protocol" = no ] || echo
subsection "Cloudflare Argo 隧道节点"
local argo_badge='' argo_vm_core='sing-box'
if [ "$vlvm" = "Vlessenc-xhttp-tls-vision-fm" ] || [ "$vlvm" = "Vlessenc-xhttp-vision" ]; then
argo_badge=$(protocol_outbound_badge xvargopt xray)
kv_row "绑定协议：" "$vlvm（端口 $(cat "$HOME/agsbx/argoport.log" 2>/dev/null)）" 14
kv_row "Argo 域名：" "$argodomain" 14
[ -z "$nametn" ] || kv_row "固定 Token：" "$nametn" 14
echo
node_title "💣【 VLESS Encryption＋${profile_xva_transport}＋Vision Argo${profile_xva_suffix} 】" "$argo_badge"
echo "$vwa_xvargo_link"
[ "$sub" != yes ] || note_line "Argo ENC 节点通过完整 VLESS URL/聚合订阅导入，不生成缺失 ENC 参数的 Clash 节点。"
else
if [ "$vlvm" = "Vless" ]; then
  argo_badge=$(protocol_outbound_badge vwpt xray)
else
  core_has_inbound xray vmess-xr && argo_vm_core='xray'
  argo_badge=$(protocol_outbound_badge vmpt "$argo_vm_core")
fi
kv_row "绑定协议：" "${vlvm}-ws（端口 $(cat "$HOME/agsbx/argoport.log" 2>/dev/null)）" 14
kv_row "Argo 域名：" "$argodomain" 14
[ -z "$nametn" ] || kv_row "固定 Token：" "$nametn" 14
echo
node_title "💣【 443 端口 ${vlvm}-ws-tls-argo 】（优选 IP 与 443 系端口可自行替换）" "$argo_badge"
echo "${vmatls_link1}${vwatls_link1}"
echo
node_title "💣【 80 端口 ${vlvm}-ws-argo 】（优选 IP 与 80 系端口可自行替换）" "$argo_badge"
echo "${vma_link7}${vwa_link2}"
fi
printed_protocol=yes
fi
# ─── 二级代理入口（不入订阅）：Shadowsocks-2022 / Socks5 ───
if core_has_inbound sing-box ss-2022 \
  || core_has_inbound xray socks5-xr \
  || core_has_inbound sing-box socks5-sb; then
  has_secondary_entry=yes
fi
if [ "$has_secondary_entry" = yes ]; then
  [ "$printed_protocol" = no ] || echo
  subsection "二级代理入口（不入订阅）"
  printed_protocol=sub_first
  if core_has_inbound sing-box ss-2022; then
  proto_gap
  node_title "💣【 Shadowsocks-2022 】" "$(protocol_outbound_badge sspt sing-box)"
  load_ss_key || return 1
  port_ss=$(cat "$HOME/agsbx/port_ss" 2>/dev/null) && valid_port "$port_ss" || { echo "错误：SS 端口状态无效，未生成链接。"; return 1; }
  port_ss=$((10#$port_ss))
  ss_link="ss://$(uri_percent_encode "$ss_method"):$(uri_percent_encode "$sskey")@$server_ip:$port_ss"
  ss_link=$(secondary_share_link "$ss_link" "${sxname}Shadowsocks-2022-$hostname") || return 1
  echo "$ss_link"
  if [ "$ss_method" = "2022-blake3-aes-128-gcm" ]; then
    note_line "当前复用已有 128 位旧密钥（2022-blake3-aes-128-gcm）；如需升级为 256 位后量子安全等级，可删除 $HOME/agsbx/sskey 后执行 sspt=... agsbx rep。"
  fi
  note_line "在 A VPS 配置 secp 时粘贴上方完整 URL；此入口不加入聚合或 Clash/Mihomo 订阅。"
  note_line "默认使用原生 TCP/UDP；需要 UoT 时在 A 显式选择 secuot=on，仅支持 Sing-box 出站与兼容的 B。"
  if secondary_saved_protocol_is_selected sspt; then
    note_line "此 SS 入口已选入二级出站；目标 DNS 与目标连接经 B，A 不使用本机 DNS 回退解析目标。"
  else
    note_line "配套新配置中的最终 SS 入口负责 DNS 回退与私网拦截：Google DoH → 本机系统 DNS。"
  fi
  note_line "用作 B 入口时，将此 URL 填入 A 的 securl；用作 A 入口时也可选入 secp。更新脚本不会迁移已有配置。"
  fi
  if core_has_inbound xray socks5-xr || core_has_inbound sing-box socks5-sb; then
  proto_gap
  local so_core='sing-box'
  core_has_inbound xray socks5-xr && so_core='xray'
  node_title "💣【 Socks5 】" "$(protocol_outbound_badge sopt "$so_core")"
  port_so=$(cat "$HOME/agsbx/port_so" 2>/dev/null) && valid_port "$port_so" || { echo "错误：SOCKS5 端口状态无效，未生成链接。"; return 1; }
  load_socks_credentials || return 1
  socks_link="socks5://$(uri_percent_encode "$socks_user"):$(uri_percent_encode "$socks_pass")@$server_ip:$port_so"
  socks_link=$(secondary_share_link "$socks_link" "${sxname}Socks5-$hostname") || return 1
  warn_line "SOCKS5 本身不加密；其独立凭据仍需在受信网络或加密隧道中使用。"
  kv_row "客户端地址：" "$server_ip" 16
  kv_row "客户端端口：" "$port_so" 16
  kv_row "客户端用户名：" "$socks_user" 16
  kv_row "客户端密码：" "$socks_pass" 16
  echo "  分享链接："
  echo "$socks_link"
  note_line "在 A VPS 配置 secp 时粘贴上方完整 URL；此入口不加入聚合或 Clash/Mihomo 订阅。"
  if secondary_saved_protocol_is_selected sopt; then
    note_line "此 SOCKS5 入口已选入二级出站；目标 DNS 与目标连接经 B，A 不使用本机 DNS 回退解析目标。"
  else
    note_line "配套新配置中的最终 SOCKS5 入口负责 DNS 回退与私网拦截：Google DoH → 本机系统 DNS。"
  fi
  note_line "用作 B 入口时，将此 URL 填入 A 的 securl；用作 A 入口时也可选入 secp。更新脚本不会迁移已有配置。"
  fi
fi
# ─── 专用隧道与 JSON 配置（不入订阅）：XDRIVE / XDNS / XICMP ───
if core_has_inbound xray vless-xdrive \
  || core_has_inbound xray vless-kcp-xdns \
  || core_has_inbound xray vless-kcp-xicmp; then
  has_special_tunnel=yes
fi
if [ "$has_special_tunnel" = yes ]; then
  [ "$printed_protocol" = no ] || echo
  subsection "专用隧道与 JSON 配置（不入订阅）"
  printed_protocol=sub_first
  if core_has_inbound xray vless-xdrive; then
    proto_gap
    node_title "💣【 VLESS Encryption + XDRIVE 】" "$(protocol_outbound_badge xdrive xray)"
    if xdrive_private_file "$HOME/agsbx/xdrive-client.json" 65536; then
      kv_row "客户端配置：" "$HOME/agsbx/xdrive-client.json（权限 600；含节点及存储凭据，仅交给可信客户端）" 14
    else
      warn_line "XDRIVE 客户端文件缺失或权限不安全；可用完整参数执行 rep 重建，不影响现有服务端配置。"
      [ "$cip_mode" != publish ] || return 1
    fi
    note_line "两端均需包含 XDRIVE 功能的 Xray 核心；客户端 SOCKS 入口为 127.0.0.1:10808。"
    note_line "此配置不在终端展开，不加入通用 URL/Clash 订阅；更改存储参数须用完整参数执行 rep。"
    note_line "Google Drive 两端须能读写同一专用文件夹；local 两端目录须由外部同步工具映射到同一数据目录。"
    note_line "核心运行状态不代表存储认证、同步或隧道连通已验证。"
  fi
  for special_protocol in xdns xicmp; do
    core_has_inbound xray "vless-kcp-$special_protocol" || continue
    proto_gap
    node_title "💣【 VLESS Encryption + mKCP + $special_protocol 】" "$(protocol_outbound_badge "$special_protocol" xray)"
    if ! grep -Fq "agsbx-profile-${special_protocol}-v1" "$HOME/agsbx/xr.json"; then
      warn_line "旧版 $special_protocol 尚未迁移，请使用同版本脚本和 GUI 通过 rep 重建；不再输出不完整的分享链接。"
      continue
    fi
    special_client=$(render_xray_special_client "$special_protocol" "$server_host") || return 1
    if [ "$cip_mode" = publish ]; then
      atomic_text_file "$HOME/agsbx/${special_protocol}-client.json" "$special_client" || return 1
      kv_row "客户端配置：" "$HOME/agsbx/${special_protocol}-client.json（含节点凭据）" 14
    fi
    note_line "两端使用 Xray >=26.7.28；以下 JSON 在客户端使用，SOCKS 入口为 127.0.0.1:10808。"
    note_line "此节点不加入通用 URL/Clash 订阅，请完整导入 JSON，保留 mKCP 和 FinalMask 参数。"
    if [ "$special_protocol" = xdns ]; then
      note_line "XDNS：先将专用域名 NS 委派到 VPS，开放 UDP/53；解析器须可从客户端访问。两端固定 TXT、MTU=80。"
    else
      note_line "XICMP：两端须具备原始套接字权限及 IPv4/IPv6 套接字支持，防火墙须放行对应 ICMP；不关闭系统 Ping。"
    fi
    printf '%s\n' "$special_client"
  done
fi
if [ "$sub" = yes ] && [ "$cip_mode" = publish ]; then
get_func() {
  local f=$1
  declare -F "$f" >/dev/null 2>&1 || return 1
  local out
  out=$("$f") || return 1
  [ -n "$out" ] && printf "%s\n" "$out"
}
# 当前 Mihomo 已有 ENC/XHTTP 能力，但本脚本尚未建立其完整 extra/FM 版本映射。
# 这类节点暂只导出完整 URL，不能生成遗漏 ENC 或掩码参数的 YAML。
# 订阅仅描述客户端连接 A 的入站；A 上的二级出站不改变节点、DNS 或代理组。
# 规则以 GEOSITE 先行并为 GEOIP 加 no-resolve，避免代理域名在规则匹配阶段触发本地 DNS 解析；
# 顶层与 DNS 均关闭 ipv6，优先使用 IPv4 并避免双栈客户端通过 AAAA 查询绕过 Fake-IP。
local clash_renderers clash_node clash_name clash_names=''
clxy=''
for clash_renderers in clvlpt:clvlpt1 clvmpt:clvmpt1 clvmcdnpt:clvmcdnpt1 \
  clhypt:clhypt1 clxhypt:clxhypt1 cltupt:cltupt1 \
  clvmargopt:clvmargopt1 clmierupt:clmierupt1; do
  clash_node=$(get_func "${clash_renderers%%:*}") && clash_name=$(get_func "${clash_renderers#*:}") || continue
  clxy="${clxy}${clash_node}"$'\n'
  clash_names="${clash_names}${clash_name}"$'\n'
done
clgz=$(printf '%s' "$clash_names" | sed '2,$s/^/    /')
if [ -n "$clxy" ] && [ -n "$clgz" ]; then
clash_config=$(cat <<EOF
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
$clxy

proxy-groups:
- name: 负载均衡
  type: load-balance
  url: https://www.gstatic.com/generate_204
  interval: 300
  strategy: round-robin
  proxies:
    $clgz
- name: 自动选择
  type: url-test
  url: https://www.gstatic.com/generate_204
  interval: 300
  tolerance: 50
  proxies:
    $clgz
- name: 🌍选择代理节点
  type: select
  proxies:
    - 负载均衡
    - 自动选择
    - DIRECT
    $clgz
rules:
  - GEOSITE,private,DIRECT
  - GEOSITE,cn,DIRECT
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT,no-resolve
  - MATCH,🌍选择代理节点
EOF
)
fi
fi
if [ "$sub" = yes ]; then
  if [ "$cip_mode" = refresh ]; then
    [ -n "$subtoken" ] || subtoken=$(subscription_recovery_token 2>/dev/null || cat "$HOME/agsbx/subtoken.log" 2>/dev/null)
  else
    subtoken=$(cat "$HOME/agsbx/subtoken.log" 2>/dev/null)
  fi
  if [ "$cip_mode" = publish ]; then
    if [ -n "$subid" ]; then subtoken="$subid"
    elif [ "$subtoken" = "$uuid" ] || ! [[ "$subtoken" =~ ^[A-Za-z0-9_-]{16,128}$ ]]; then
      subtoken=$(openssl rand -hex 32) || return 1
    fi
  fi
  [[ "$subtoken" =~ ^[A-Za-z0-9_-]{16,128}$ ]] || { echo "错误：旧订阅令牌过短或含路径字符，请用 sub=y agsbx rep 迁移。"; return 1; }
  subport_show=$(cat "$HOME/agsbx/subport.log") && subport_real=$(cat "$HOME/agsbx/subport_real.log") || return 1
  valid_port "$subport_show" && valid_port "$subport_real" || return 1
  clash_sub_info=''
  if subdomain=$(subscription_certificate_host); then
    suburl="https://${subdomain}:${subport_show}/${subtoken}"
    if { { [ "$cip_mode" = publish ] || [ "$cip_mode" = refresh ]; } && [ -n "$clash_config" ]; } \
      || { [ "$cip_mode" != publish ] && [ "$cip_mode" != refresh ] && [ -f "$HOME/websbx/$subtoken/clmi.yaml" ]; }; then
      clash_sub_info="Clash 订阅地址：${suburl}/clmi.yaml"
    fi
  else
    [ "$cip_mode" != publish ] && [ "$cip_mode" != refresh ] || return 1
    echo "现有订阅未满足公信 CA 要求，已隐藏分享链接；请用 sub=y 并指定 ACME 方式执行 agsbx rep 迁移。"
    sub=''
  fi
  if [ "$cip_mode" != publish ] && ! load_subscription_auth; then
    echo "现有订阅的密码保护状态缺失或异常，已隐藏分享链接；请核对保存状态，或用完整参数执行 rep 并明确指定 subauth。"
    sub=''
  fi
fi
if [ "$cip_mode" = publish ] || [ "$cip_mode" = refresh ] || [ "$cip_mode" = refresh-local ]; then
  publish_node_outputs "$cip_mode" || return 1
fi
if [ "$sub" = yes ]; then
[ "$printed_protocol" = no ] || echo
subsection "HTTPS 订阅分发"
printed_protocol=yes
if [ "$subscription_auth_mode" = yes ]; then
if subscription_http_tree_valid; then
  if [ -n "$clash_sub_info" ]; then
    echo "  Clash 订阅地址："
    echo "https://${subdomain}:${subport_show}/cgi-bin/sub/${subtoken}/clmi.yaml"
  else
    note_line "本次没有可完整导出的 Mihomo 节点，请使用聚合协议订阅。"
  fi
  echo "  聚合订阅地址："
  echo "https://${subdomain}:${subport_show}/cgi-bin/sub/${subtoken}/jhsub.txt"
  echo "  网页查看："
  echo "https://${subdomain}:${subport_show}/index.html#${subtoken}/jhsub.txt"
else
  warn_line "加密订阅或浏览器入口尚未就绪，未输出新链接；请执行 agsbx res 迁移，保留原订阅密码、Token 与证书。"
fi
kv_row "订阅密码：" "$subscription_password" 14 "$C_YELLOW"
note_line "订阅与网页共用此密码；客户端需支持订阅内容解密。"
else
if [ -n "$clash_sub_info" ]; then
  echo "  Clash 订阅地址："
  echo "${suburl}/clmi.yaml"
else
  note_line "本次没有可完整导出的 Mihomo 节点，请使用聚合协议链接。"
fi
echo "  聚合订阅地址："
echo "${suburl}/jhsub.txt"
if subscription_http_tree_valid; then
  echo "  网页查看："
  echo "https://${subdomain}:${subport_show}/index.html#${subtoken}/jhsub.txt"
else
  warn_line "网页查看入口尚未更新，请执行 agsbx res。"
fi
kv_row "密码保护：" "关闭（可直接使用以上 HTTPS 链接订阅，无需填写用户名或密码）" 14
fi
note_line "clmi.yaml 仅包含可完整导出的 Mihomo 节点（含 Mieru，不含 Naive）；jhsub.txt 包含 Mieru 与 Naive 链接（Naive 另附 Shadowrocket http2/http3 格式）。"
note_line "订阅地址使用共享 CA 证书覆盖的域名或 IP；域名应解析到订阅服务，客户端保持证书验证开启。"
fi
if [ -s "$HOME/agsbx/jh.txt" ]; then
[ "$printed_protocol" = no ] || [ "$sub" = yes ] || echo
subsection "本地聚合文件"
kv_row "聚合节点文件：" "$HOME/agsbx/jh.txt" 16
kv_row "查看命令：" "cat $HOME/agsbx/jh.txt" 16
fi
# 安全加固：仅对受管条目收紧敏感文件权限，不改动用户额外放置的非受管文件。
if [ "$cip_mode" = publish ]; then
  for permission_path in "$HOME/agsbx"/* "$HOME/agsbx"/.[!.]* "$HOME/agsbx"/..?*; do
    [ -e "$permission_path" ] || [ -L "$permission_path" ] || continue
    permission_entry=${permission_path##*/}
    agsbx_entry_is_managed "$permission_entry" || continue
    if [ "$rep_mode" = yes ] && rep_entry_is_preserved "$permission_entry"; then continue; fi
    if [ -d "$permission_path" ]; then
      find "$permission_path" -type d -exec chmod 700 {} + 2>/dev/null
      find "$permission_path" -type f -exec chmod 600 {} + 2>/dev/null
    fi
    [ -f "$permission_path" ] && chmod 600 "$permission_path" 2>/dev/null
  done
  if [ "$rep_mode" = yes ]; then
    chmod 700 "$HOME/agsbx/xray" "$HOME/agsbx/sing-box" "$HOME/agsbx/cloudflared" 2>/dev/null
  else
    chmod 700 "$HOME/agsbx/xray" "$HOME/agsbx/sing-box" "$HOME/agsbx/cloudflared" "$HOME/agsbx/caddy" 2>/dev/null
  fi
  [ ! -f "$HOME/agsbx/acme.sh" ] || chmod 700 "$HOME/agsbx/acme.sh" || return 1
fi
[ "$cip_mode" = publish ] || [ "$cip_mode" = refresh ] || [ "$cip_mode" = refresh-local ] || showmode
return 0
}
#============================================================
# [第10段] 系统清理、卸载与内核服务重启自愈函数
#------------------------------------------------------------
# 🎯 架构说明:
# - 本大段包含 cleandel() (系统级清理服务与进程、清洗除 ACME 定时检查外的 crontab 任务)、xrestart()/sbrestart() (Xray/Sing-box的重启自愈与前后台运行方式平滑自适应)。
# - 关联性: 为后续第 11 段 (命令路由) 处理 del(卸载)、rep(重置协议) 或 res(重启) 提供底层物理清理与状态复原支撑。
#============================================================
rep_entry_is_preserved(){
  if [ "$rep_manage_certificate" = yes ]; then
    # 回滚仅切换线上生效的证书副本（acmecer）与部署指针，保留外部 CA 账户、已签发历史与限流退避记录。
    case "$1" in acmecer) return 1 ;; esac
  fi
  case "$1" in
    .airgosbx-install|caddy|caddy*|.caddy*|Caddyfile|naive_*|acme|acme.sh|acme_ca|acme_issue.log|acme_upstream_ref|acmecer|dnsapi|ca.conf|cert_renewal.log|sbx_update)
      return 0 ;;
    *) return 1 ;;
  esac
}

rep_validate_preserved_certificate(){
  local mode source cert_file key_file identifier
  # 订阅允许升级为 CA；签发/复用在快照完成且进入安装编排后执行。
  [ "$sub" != yes ] || return 0
  if [ "$sub" != yes ] && [ "$hyp" != yes ] && [ "$xhyp" != yes ] \
    && [ "$tup" != yes ] && [ "$anp" != yes ] \
    && [ "$xvcdn" != yes ]; then
    return 0
  fi
  mode=$(cat "$HOME/agsbx/cert_mode" 2>/dev/null)
  if [ "$rep_preserved_caddy" = yes ] && [ "$mode" != caddy ]; then
    echo "错误：检测到需要保留的 Caddy，但证书状态未完成；请先执行 agsbx cert 恢复证书记录。"
    return 1
  fi
  case "$mode" in
    caddy)
      if [ "$rep_preserved_caddy" != yes ]; then
        echo "错误：检测到 Caddy 证书状态，但缺少可安全保留的 Caddy 配置；请恢复原配置，保留证书存储。"
        return 1
      fi
      cert_file=$(cat "$HOME/agsbx/cert_file_path" 2>/dev/null)
      key_file=$(cat "$HOME/agsbx/key_file_path" 2>/dev/null)
      identifier=$(cat "$HOME/agsbx/cert_identifier" 2>/dev/null)
      [ -n "$identifier" ] || identifier="$rep_preserved_naive_domain"
      if ! valid_domain "$identifier" \
        || ! validate_certificate_bundle "$cert_file" "$key_file" caddy "$identifier"; then
        echo "错误：rep 保留的 Caddy 证书未通过有效期、SAN 或私钥匹配校验。"
        echo "请先执行 agsbx cert 维护已有证书；保留 Caddy 账户和存储，不要卸载重装。"
        return 1
      fi
      tls_cert_source="rep 前置校验通过的 Caddy 证书"
      ;;
    ca)
      cert_file=$(cat "$HOME/agsbx/cert_file_path" 2>/dev/null)
      key_file=$(cat "$HOME/agsbx/key_file_path" 2>/dev/null)
      [ -n "$cert_file" ] || cert_file="$HOME/agsbx/acmecer/cert.pem"
      [ -n "$key_file" ] || key_file="$HOME/agsbx/acmecer/private.key"
      source=$(cat "$HOME/agsbx/cert_source" 2>/dev/null)
      identifier=$(cat "$HOME/agsbx/cert_identifier" 2>/dev/null)
      [ -n "$identifier" ] || identifier=$(cat "$HOME/agsbx/sni.txt" 2>/dev/null)
      case "$source" in
        acme-ip|acme-http|acme-alpn|acme-dns|external) ;;
        *)
          echo "错误：rep 保留的受信任证书来源无法识别；请核对 cert_source 与原证书文件，不要删除账户或证书。"
          return 1 ;;
      esac
      if { ! valid_ip "$identifier" && ! valid_domain "$identifier"; } \
        || ! validate_certificate_bundle "$cert_file" "$key_file" "$source" "$identifier"; then
        echo "错误：rep 保留的 ACME/外部证书未通过有效期、SAN 或私钥匹配校验。"
        echo "请先执行 agsbx cert 维护已有证书；外部证书由原签发工具更新，不要卸载重装。"
        return 1
      fi
      if [ "$source" = external ]; then
        verify_trusted_certificate_chain "$cert_file" "$identifier" || { echo "错误：外部证书未通过系统信任库或身份校验。"; return 1; }
      fi
      # 停服前预检保留 ACME 证书的独立续期端口，避免本轮显式端口配置导致后续自动续期冲突。
      local preserved_acme_port=''
      case "$source" in
        acme-ip|acme-http) preserved_acme_port=80 ;;
        acme-alpn) preserved_acme_port=443 ;;
      esac
      if [ -n "$preserved_acme_port" ] && port_requested_for_deployment "$preserved_acme_port" tcp; then
        echo "错误：rep 保留的 $source 证书后续自动续期需独占 ${preserved_acme_port}/TCP，与本轮配置的端口冲突，未停止现有部署。"
        echo "请调整本轮端口避开 ${preserved_acme_port}/TCP，或改用 Cloudflare DNS-01 证书。"
        return 1
      fi
      tls_cert_source="rep 前置校验通过的本地受信任证书"
      ;;
    selfsigned|"")
      return 0
      ;;
    *)
      echo "错误：无法识别现有证书模式 $mode；请核对证书记录并保留现有文件，不要卸载重装。"
      return 1
      ;;
  esac
  tls_cert_file="$cert_file"
  tls_key_file="$key_file"
  write_cert_fingerprint || {
    echo "错误：rep 无法记录已验证证书的 SHA-256 指纹。"
    return 1
  }
  tls_cert_ready=yes
  echo "rep 前置检查：现有 $mode 证书已重新验证，本次运行后续直接复用且不重复校验。"
}

# 返回 0=旧部署存在订阅状态，1=不存在，2=无法确认启动项状态。
rep_old_deployment_has_subscription(){
  local state_path query_status
  for state_path in "$HOME/agsbx/subtoken.log" "$HOME/agsbx/sub_publish_pending" \
    "$HOME/agsbx/subport.log" "$HOME/agsbx/subport_real.log" \
    "$HOME/agsbx/sub_auth_mode" "$HOME/agsbx/sub_password" \
    "$HOME/agsbx/sub_format" "$HOME/agsbx/sub_httpd.conf" \
    "$HOME/agsbx/sub_gateway.sh" "$HOME/agsbx/sub_http_start.sh" \
    "$HOME/agsbx/sub_helper.sh" "$HOME/agsbx/sub_plain"; do
    if [ -e "$state_path" ] || [ -L "$state_path" ]; then
      return 0
    fi
  done
  if subscription_http_managed_is_running; then
    return 0
  fi
  if command -v apk >/dev/null 2>&1; then
    if subscription_startup_owned /etc/local.d/alpinesubsbx.start; then
      return 0
    fi
  elif command -v crontab >/dev/null 2>&1; then
    if subscription_cron_has_managed_startup; then
      return 0
    else
      query_status=$?
      [ "$query_status" -eq 1 ] || return 2
    fi
  fi
  return 1
}

rep_validate_preserved_scope(){
  local option value sub_check_status
  rep_manage_certificate=no
  [ "$sub" != yes ] || rep_manage_certificate=yes
  rep_old_has_subscription=no
  rep_manage_websbx=no
  rep_websbx_touched=no
  if rep_old_deployment_has_subscription; then
    rep_old_has_subscription=yes
  else
    sub_check_status=$?
    if [ "$sub_check_status" -ne 1 ]; then
      echo "错误：无法安全检查旧订阅启动项状态，未停止现有部署。"
      return 1
    fi
  fi
  if [ "$sub" = yes ] || [ "$rep_old_has_subscription" = yes ]; then
    rep_manage_websbx=yes
    if [ -e "$HOME/websbx" ] || [ -L "$HOME/websbx" ]; then
      if ! subscription_tree_is_owned; then
        echo "错误：websbx 目录含有非受管内容，未停止现有部署；请先清理无关文件后再执行 agsbx rep。"
        return 1
      fi
    fi
  fi
  for option in naive naiveuser naivepass naivebuild naivesite alns acmemode acmeca certip certym certwild certcrt certkey acmem acmetimeout certdns CF_Token CF_Key CF_Email CF_Account_ID CF_Zone_ID zerossl_eab_kid zerossl_eab_hmac sslcom_eab_kid sslcom_eab_hmac; do
    if [ "$rep_manage_certificate" = yes ]; then
      case "$option" in naive|naiveuser|naivepass|naivebuild|naivesite) ;; *) continue ;; esac
    fi
    value=${!option-}
    if [ -n "$value" ]; then
      echo "错误：agsbx rep 不允许设置 $option；Naive/Caddy 保留不变，证书参数仅在启用订阅时接受。"
      echo "证书维护请先使用 agsbx cert；rep 保留现有 Naive/Caddy 配置，不要为证书问题卸载重装。"
      return 1
    fi
  done
  if secondary_input_selects_naive; then
      echo "错误：agsbx rep 不允许新增或重建 Naive 二级链路；请先执行 agsbx del。"
      return 1
  fi
  if secondary_saved_protocol_is_selected naive; then
    echo "错误：现有部署使用 Naive 二级链路，rep 无法在不改动 Caddyfile 的前提下安全重建其 Sing-box sidecar。"
    echo "请先执行 agsbx del，再重新运行脚本。"
    return 1
  fi

  rep_preserved_caddy=no
  rep_preserved_caddy_running=no
  if [ -s "$HOME/agsbx/Caddyfile" ] || agsbx_component_running caddy; then
    rep_preserved_naive_domain=$(cat "$HOME/agsbx/naive_domain" 2>/dev/null)
    if ! valid_domain "$rep_preserved_naive_domain"; then
      echo "错误：检测到需要保留的 Caddy，但 naive_domain 缺失或无效；为避免误改，请先执行 agsbx del。"
      return 1
    fi
    rep_preserved_caddy=yes
    naive="$rep_preserved_naive_domain"
    agsbx_component_running caddy && rep_preserved_caddy_running=yes
  fi
  rep_validate_preserved_certificate || return 1
}

rep_service_is_enabled(){
  local service="$1" systemd_name openrc_name component="$1"
  if [ "$service" = mita ]; then [ -f "$HOME/agsbx/mita_managed" ] || return 1
  else
    [ "$component" != argo ] || component=cloudflared
    managed_service_state "$component" || return 1
  fi
  case "$service" in
    xray) systemd_name=xr; openrc_name=xray ;;
    sing-box) systemd_name=sb; openrc_name=sing-box ;;
    argo) systemd_name=argo; openrc_name=argo ;;
    mita) systemd_name=mita; openrc_name=mita ;;
    *) return 1 ;;
  esac
  if pidof systemd >/dev/null 2>&1; then
    systemctl is-enabled --quiet "$systemd_name"
  elif command -v rc-update >/dev/null 2>&1; then
    rc-update show default 2>/dev/null | awk -v name="$openrc_name" '$1 == name {found=1} END {exit !found}'
  else
    return 1
  fi
}

rep_snapshot_mutable_entries(){
  local destination="$1" path entry_name
  mkdir -p "$destination" || return 1
  for path in "$HOME/agsbx"/* "$HOME/agsbx"/.[!.]* "$HOME/agsbx"/..?*; do
    [ -e "$path" ] || [ -L "$path" ] || continue
    entry_name=${path##*/}
    agsbx_entry_is_managed "$entry_name" || continue
    rep_entry_is_preserved "$entry_name" && continue
    cp -a -- "$path" "$destination/" || return 1
  done
}

rep_remove_mutable_entries(){
  local agsbx_dir="$HOME/agsbx" path entry_name
  [ -n "$HOME" ] && [ "$HOME" != / ] && [ "$agsbx_dir" = "$HOME/agsbx" ] || {
    echo "错误：rep 回滚目录边界检查失败。"
    return 1
  }
  [ -d "$agsbx_dir" ] || return 0
  for path in "$agsbx_dir"/* "$agsbx_dir"/.[!.]* "$agsbx_dir"/..?*; do
    [ -e "$path" ] || [ -L "$path" ] || continue
    entry_name=${path##*/}
    agsbx_entry_is_managed "$entry_name" || continue
    rep_entry_is_preserved "$entry_name" && continue
    rm -rf -- "$path" || return 1
  done
}

rep_begin_transaction(){
  local unit path component
  rep_backup_dir=$(mktemp -d "$HOME/.agsbx-rep-rollback.XXXXXX") || {
    echo "错误：无法创建 rep 回滚快照目录。"
    return 1
  }
  chmod 700 "$rep_backup_dir" || { rep_remove_backup >/dev/null 2>&1 || true; return 1; }
  mkdir -p "$rep_backup_dir/agsbx" "$rep_backup_dir/systemd" "$rep_backup_dir/openrc" \
    "$rep_backup_dir/local.d" "$rep_backup_dir/mita" "$rep_backup_dir/shortcuts" \
    || { rep_remove_backup >/dev/null 2>&1 || true; return 1; }
  rep_snapshot_mutable_entries "$rep_backup_dir/agsbx" \
    || { rep_remove_backup >/dev/null 2>&1 || true; return 1; }

  rep_websbx_touched=no
  if [ "$rep_manage_websbx" = yes ] && [ -e "$HOME/websbx" ] && ! cp -a -- "$HOME/websbx" "$rep_backup_dir/websbx"; then
    rep_remove_backup >/dev/null 2>&1 || true; return 1
  fi
  for unit in xr.service sb.service argo.service; do
    path="/etc/systemd/system/$unit"
    case "$unit" in xr.service) component=xray ;; sb.service) component=sing-box ;; argo.service) component=cloudflared ;; esac
    service_file_owned "$path" "$component" systemd || continue
    if [ -e "$path" ] && ! cp -a -- "$path" "$rep_backup_dir/systemd/"; then
      rep_remove_backup >/dev/null 2>&1 || true; return 1
    fi
  done
  for unit in xray sing-box argo; do
    path="/etc/init.d/$unit"
    component="$unit"; [ "$component" != argo ] || component=cloudflared
    service_file_owned "$path" "$component" openrc || continue
    if [ -e "$path" ] && ! cp -a -- "$path" "$rep_backup_dir/openrc/"; then
      rep_remove_backup >/dev/null 2>&1 || true; return 1
    fi
  done
  if subscription_startup_owned /etc/local.d/alpinesubsbx.start && ! cp -a -- /etc/local.d/alpinesubsbx.start "$rep_backup_dir/local.d/"; then
    rep_remove_backup >/dev/null 2>&1 || true; return 1
  fi
  if [ -f "$HOME/agsbx/mita_managed" ] && [ -e /etc/mita/server.conf.pb ] && ! cp -a -- /etc/mita/server.conf.pb "$rep_backup_dir/mita/"; then
    rep_remove_backup >/dev/null 2>&1 || true; return 1
  fi
  if [ -L /etc/systemd/system/mita.service.d ] || [ -L /etc/systemd/system/mita.service.d/agsbx-secondary.conf ]; then
    echo "错误：Mita 二级出站依赖路径是符号链接，拒绝纳入事务快照。"
    rep_remove_backup >/dev/null 2>&1 || true
    return 1
  fi
  if mita_secondary_dependency_owned; then
    if ! cp -a -- /etc/systemd/system/mita.service.d/agsbx-secondary.conf "$rep_backup_dir/mita/agsbx-secondary.conf"; then
      rep_remove_backup >/dev/null 2>&1 || true
      return 1
    fi
  fi
  if shortcut_is_owned "$HOME/bin/agsbx" && ! cp -a -- "$HOME/bin/agsbx" "$rep_backup_dir/shortcuts/home-bin-agsbx"; then
    rep_remove_backup >/dev/null 2>&1 || true; return 1
  fi
  if shortcut_is_owned /usr/local/bin/agsbx && ! cp -a -- /usr/local/bin/agsbx "$rep_backup_dir/shortcuts/usr-local-bin-agsbx"; then
    rep_remove_backup >/dev/null 2>&1 || true; return 1
  fi
  if shortcut_is_owned /usr/bin/agsbx && ! cp -a -- /usr/bin/agsbx "$rep_backup_dir/shortcuts/usr-bin-agsbx"; then
    rep_remove_backup >/dev/null 2>&1 || true; return 1
  fi
  if ! read_crontab_or_empty "$rep_backup_dir/crontab"; then
    rep_remove_backup >/dev/null 2>&1 || true
    return 1
  fi
  if [ "$crontab_read_state" = present ]; then
    : > "$rep_backup_dir/had_crontab"
  fi
  [ -f "$rep_backup_dir/crontab" ] || { rep_remove_backup >/dev/null 2>&1 || true; return 1; }
  if ! split_managed_cron_lines "$rep_backup_dir/crontab" "$rep_backup_dir/crontab.managed" '' all; then
    rep_remove_backup >/dev/null 2>&1 || true
    return 1
  fi
  chmod -R go-rwx "$rep_backup_dir" 2>/dev/null \
    || { rep_remove_backup >/dev/null 2>&1 || true; return 1; }

  rep_old_xray_running=no; agsbx_component_running xray && rep_old_xray_running=yes
  rep_old_singbox_running=no; agsbx_component_running sing-box && rep_old_singbox_running=yes
  rep_old_argo_running=no; agsbx_component_running cloudflared && rep_old_argo_running=yes
  rep_old_mita_daemon_running=no
  [ -f "$HOME/agsbx/mita_managed" ] && systemctl is-active --quiet mita && rep_old_mita_daemon_running=yes
  rep_old_mita_running=no

  [ -f "$HOME/agsbx/mita_managed" ] && command -v mita >/dev/null 2>&1 && mita status 2>/dev/null | grep -q RUNNING && rep_old_mita_running=yes
  rep_old_mita_managed=no; [ -f "$HOME/agsbx/mita_managed" ] && rep_old_mita_managed=yes
  rep_old_subscription_running=no; subscription_http_managed_is_running && rep_old_subscription_running=yes
  rep_old_xray_enabled=no; rep_service_is_enabled xray && rep_old_xray_enabled=yes
  rep_old_singbox_enabled=no; rep_service_is_enabled sing-box && rep_old_singbox_enabled=yes
  rep_old_argo_enabled=no; rep_service_is_enabled argo && rep_old_argo_enabled=yes
  rep_old_mita_enabled=no; rep_service_is_enabled mita && rep_old_mita_enabled=yes

  rep_transaction_active=yes
  trap 'rep_transaction_exit_handler $?' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
}

ip_policy_restore_transaction(){
  [ "$rep_ip_policy_changed" = yes ] || return 0
  ip_policy_restore_base || return 1
  if [ -d "$ip_policy_dir" ]; then ip_policy_remove_state || return 1; fi
  if [ -d "$rep_backup_dir/agsbx/ip_policy" ] && [ -e "$rep_backup_dir/agsbx/ip_policy/mode" ]; then
    cp -a -- "$rep_backup_dir/agsbx/ip_policy" "$ip_policy_dir" || return 1
    ip_policy_load_runtime || return 1
    ip_policy_reapply_previous_mode "$effective_ipv_mode" || return 1
  else
    ip_policy_configure_runtime ''
  fi
  reset_v4v6_probe
}

rep_restore_merged_crontab(){
  local backup_dir="$1" current_cron unmanaged_cron merged_cron line
  [ -f "$backup_dir/crontab.managed" ] || { echo "错误：缺少回滚受管排程快照，已保留现有 crontab。"; return 1; }
  current_cron=$(mktemp) || return 1
  unmanaged_cron=$(mktemp) || { rm -f -- "$current_cron"; return 1; }
  merged_cron=$(mktemp) || { rm -f -- "$current_cron" "$unmanaged_cron"; return 1; }
  if ! read_crontab_or_empty "$current_cron"; then
    rm -f -- "$current_cron" "$unmanaged_cron" "$merged_cron"
    echo "错误：回滚无法读取当前 crontab，已保留现有任务与回滚快照。"
    return 1
  fi
  if ! split_managed_cron_lines "$current_cron" '' "$unmanaged_cron" all; then
    rm -f -- "$current_cron" "$unmanaged_cron" "$merged_cron"
    echo "错误：当前 crontab 含无法安全识别的旧受管项，已保留现有任务与回滚快照。"
    return 1
  fi
  if ! cp -f -- "$unmanaged_cron" "$merged_cron"; then
    rm -f -- "$current_cron" "$unmanaged_cron" "$merged_cron"
    return 1
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    if ! grep -Fxq -- "$line" "$merged_cron" 2>/dev/null; then
      printf '%s\n' "$line" >> "$merged_cron" || { rm -f -- "$current_cron" "$unmanaged_cron" "$merged_cron"; return 1; }
    fi
  done < "$backup_dir/crontab.managed"
  if [ -s "$merged_cron" ]; then
    if ! crontab "$merged_cron" >/dev/null 2>&1; then
      rm -f -- "$current_cron" "$unmanaged_cron" "$merged_cron"
      echo "错误：无法写回合并后的 crontab，已保留回滚快照。"
      return 1
    fi
  elif [ "$crontab_read_state" = present ]; then
    if [ ! -e "$backup_dir/had_crontab" ]; then
      crontab -r >/dev/null 2>&1 || crontab "$merged_cron" >/dev/null 2>&1 || {
        rm -f -- "$current_cron" "$unmanaged_cron" "$merged_cron"; return 1
      }
    else
      crontab "$merged_cron" >/dev/null 2>&1 || {
        rm -f -- "$current_cron" "$unmanaged_cron" "$merged_cron"; return 1
      }
    fi
  fi
  rm -f -- "$current_cron" "$unmanaged_cron" "$merged_cron"
}

rep_restore_snapshot_files(){
  local unit component path backend saved websbx_restore_failed=no
  rep_remove_mutable_entries || return 1
  mkdir -p "$HOME/agsbx" || return 1
  cp -a -- "$rep_backup_dir/agsbx/." "$HOME/agsbx/" || return 1
  if [ "$rep_mita_cleanup_pending" = yes ]; then
    if [ -f "$rep_backup_dir/pending_mita/mita_managed" ]; then
      cp -a -- "$rep_backup_dir/pending_mita/mita_managed" "$HOME/agsbx/mita_managed" || return 1
    else
      touch "$HOME/agsbx/mita_managed" && chmod 600 "$HOME/agsbx/mita_managed" || return 1
    fi
    if [ -f "$rep_backup_dir/pending_mita/mita_created_resources" ]; then
      cp -a -- "$rep_backup_dir/pending_mita/mita_created_resources" "$HOME/agsbx/mita_created_resources" || true
    fi
    if [ -f "$rep_backup_dir/pending_mita/mieru_ufw_rule" ] && [ ! -s "$HOME/agsbx/mieru_ufw_rule" ]; then
      cp -a -- "$rep_backup_dir/pending_mita/mieru_ufw_rule" "$HOME/agsbx/mieru_ufw_rule" || true
    fi
    atomic_text_file "$HOME/agsbx/mita_cleanup_pending" AIRGOSBX_MITA_CLEANUP_PENDING_V1 || true
    echo "警告：回滚期间新增的 Mita 卸载未完成，已保留 $HOME/agsbx/mita_managed 与待清理标记供后续重试。"
  fi

  if [ "$rep_websbx_touched" = yes ]; then
    if ! remove_subscription_tree; then
      echo "警告：回滚期间无法清理 websbx，将继续恢复其他核心服务。"
      websbx_restore_failed=yes
    elif [ -e "$rep_backup_dir/websbx" ] && ! cp -a -- "$rep_backup_dir/websbx" "$HOME/websbx"; then
      echo "警告：回滚期间无法恢复 websbx 快照，将继续恢复其他核心服务。"
      websbx_restore_failed=yes
    fi
  fi

  for backend in systemd openrc; do
    for component in xray sing-box cloudflared; do
      managed_service_names "$component" || return 1
      if [ "$backend" = systemd ]; then unit="$managed_sd.service"; path="/etc/systemd/system/$unit"
      else unit="$managed_rc"; path="/etc/init.d/$unit"; fi
      saved="$rep_backup_dir/$backend/$unit"
      if [ -e "$path" ] || [ -L "$path" ]; then
        if ! service_file_owned "$path" "$component" "$backend"; then
          [ ! -e "$saved" ] || { echo "错误：恢复期间服务归属发生变化，已保留：$path"; return 1; }
          continue
        fi
        rm -f -- "$path" || return 1
      fi
      [ ! -e "$saved" ] || cp -a -- "$saved" "$path" || return 1
    done
  done
  path=/etc/local.d/alpinesubsbx.start
  saved="$rep_backup_dir/local.d/alpinesubsbx.start"
  if [ -e "$saved" ]; then
    if [ -e "$path" ] || [ -L "$path" ]; then subscription_startup_owned "$path" || return 1; fi
    cp -a -- "$saved" "$path" || return 1
  elif subscription_startup_owned "$path"; then
    rm -f -- "$path" || return 1
  fi
  if [ "$rep_old_mita_managed" = yes ]; then
    rm -f /etc/mita/server.conf.pb || return 1
  fi
  if [ "$rep_old_mita_managed" = yes ] && [ -e "$rep_backup_dir/mita/server.conf.pb" ]; then
    mkdir -p /etc/mita || return 1
    cp -a -- "$rep_backup_dir/mita/server.conf.pb" /etc/mita/server.conf.pb || return 1
  fi
  if [ -L /etc/systemd/system/mita.service.d ] || [ -L /etc/systemd/system/mita.service.d/agsbx-secondary.conf ] || \
    [ -L "$rep_backup_dir/mita/agsbx-secondary.conf" ]; then
    echo "错误：Mita 二级出站依赖恢复路径是符号链接，已停止恢复。"; return 1
  fi
  if [ -f "$rep_backup_dir/mita/agsbx-secondary.conf" ]; then
    if [ -e /etc/systemd/system/mita.service.d/agsbx-secondary.conf ] && ! mita_secondary_dependency_owned; then return 1; fi
    mkdir -p /etc/systemd/system/mita.service.d || return 1
    cp -a -- "$rep_backup_dir/mita/agsbx-secondary.conf" /etc/systemd/system/mita.service.d/agsbx-secondary.conf || return 1
  elif mita_secondary_dependency_owned; then
    rm -f -- /etc/systemd/system/mita.service.d/agsbx-secondary.conf || return 1
  fi

  for unit in home-bin-agsbx usr-local-bin-agsbx usr-bin-agsbx; do
    case "$unit" in home-bin-agsbx) path="$HOME/bin/agsbx" ;; usr-local-bin-agsbx) path=/usr/local/bin/agsbx ;; usr-bin-agsbx) path=/usr/bin/agsbx ;; esac
    saved="$rep_backup_dir/shortcuts/$unit"
    if [ -e "$path" ] || [ -L "$path" ]; then
      if ! shortcut_is_owned "$path"; then
        [ ! -e "$saved" ] || { echo "错误：快捷命令归属已变化，未覆盖：$path"; return 1; }
        continue
      fi
      rm -f -- "$path" || return 1
    fi
    if [ -e "$saved" ]; then mkdir -p "${path%/*}" && cp -a -- "$saved" "$path" || return 1; fi
  done

  rep_restore_merged_crontab "$rep_backup_dir" || return 1
  rep_argo_persistence_ready=yes
  rep_subscription_persistence_ready=yes
  migrate_argo_persistent_startup || rep_argo_persistence_ready=no
  if [ "$websbx_restore_failed" = yes ]; then
    rep_subscription_persistence_ready=no
  elif [ "$rep_old_has_subscription" = yes ]; then
    migrate_subscription_persistent_startup restore || rep_subscription_persistence_ready=no
  fi
  migrate_certificate_jobs || return 1
}

rep_restore_argo_runtime(){
  local action="${1:-start}" restored_argo_port
  case "$action" in start|restart) ;; *) return 1 ;; esac
  case "$argo_persistent_mode" in
  fixed)
    secure_existing_argo_token_file \
      || { echo "错误：无法从安全 token 文件恢复固定隧道。"; return 1; }
    cloudflared_supports_token_file \
      || { echo "错误：旧 Cloudflared 不支持从 token 文件安全恢复固定隧道。"; return 1; }
    case "$argo_persistent_backend" in
    systemd)
      write_argo_systemd_service || return 1
      systemctl daemon-reload >/dev/null 2>&1 || return 1
      systemctl "$action" argo >/dev/null 2>&1 || return 1
      ;;
    openrc)
      write_argo_openrc_service || return 1
      rc-service argo "$action" 8>&- >/dev/null 2>&1 || return 1
      ;;
    cron)
      env -u GODEBUG nohup "$HOME/agsbx/cloudflared" tunnel --no-autoupdate --edge-ip-version auto --protocol http2 run \
        --token-file "$argo_token_file" 8>&- > "$HOME/agsbx/argo.log" 2>&1 &
      ;;
    *) echo "错误：固定 Argo 持久化载体无法识别。"; return 1 ;;
    esac
    ;;
  temporary)
    case "$argo_persistent_backend" in
    systemd) systemctl "$action" argo >/dev/null 2>&1 || return 1 ;;
    openrc) rc-service argo "$action" 8>&- >/dev/null 2>&1 || return 1 ;;
    cron)
      restored_argo_port=$(cat "$HOME/agsbx/argoport.log" 2>/dev/null)
      argo_origin_from_state
      env -u GODEBUG nohup "$HOME/agsbx/cloudflared" tunnel --url "${argoscheme}://${argo_origin_host}:${restored_argo_port}" \
        $argoxtls --edge-ip-version auto --no-autoupdate --protocol http2 8>&- > "$HOME/agsbx/argo.log" 2>&1 &
      ;;
    *) echo "错误：临时 Argo 持久化载体无法识别。"; return 1 ;;
    esac
    ;;
  *)
    echo "错误：Argo 持久化模式无法识别，拒绝猜测恢复方式。"
    return 1
    ;;
  esac
  wait_agsbx_component cloudflared
}

rep_restore_runtime(){
  local failed=no restored_hops restored_port
  [ "$rep_argo_persistence_ready" = yes ] || failed=yes
  [ "$rep_subscription_persistence_ready" = yes ] || failed=yes
  if pidof systemd >/dev/null 2>&1; then systemctl daemon-reload >/dev/null 2>&1 || failed=yes; fi

  if [ "$rep_old_xray_enabled" = yes ]; then
    if pidof systemd >/dev/null 2>&1; then systemctl enable xr >/dev/null 2>&1 || failed=yes
    elif command -v rc-update >/dev/null 2>&1; then rc-update add xray default >/dev/null 2>&1 || failed=yes; fi
  fi
  if [ "$rep_old_singbox_enabled" = yes ]; then
    if pidof systemd >/dev/null 2>&1; then systemctl enable sb >/dev/null 2>&1 || failed=yes
    elif command -v rc-update >/dev/null 2>&1; then rc-update add sing-box default >/dev/null 2>&1 || failed=yes; fi
  fi
  if [ "$rep_old_argo_enabled" = yes ]; then
    if pidof systemd >/dev/null 2>&1; then systemctl enable argo >/dev/null 2>&1 || failed=yes
    elif command -v rc-update >/dev/null 2>&1; then rc-update add argo default >/dev/null 2>&1 || failed=yes; fi
  fi
  if [ "$rep_old_mita_enabled" = yes ] && pidof systemd >/dev/null 2>&1; then
    systemctl enable mita >/dev/null 2>&1 || failed=yes
  fi

  if [ "$rep_old_singbox_running" = yes ]; then
    validate_generated_core_config sing-box && kctl start sb || failed=yes
  fi
  if [ "$rep_old_xray_running" = yes ]; then
    validate_generated_core_config xray && kctl start xray || failed=yes
  fi
  if [ "$rep_old_argo_running" = yes ]; then
    if [ "$rep_argo_persistence_ready" = yes ]; then rep_restore_argo_runtime || failed=yes
    else failed=yes
    fi
  fi
  if [ "$rep_old_mita_daemon_running" = yes ]; then
    if systemctl start mita >/dev/null 2>&1 && wait_mita_daemon; then
      if [ "$rep_old_mita_running" = yes ]; then
        if ! mita status 2>/dev/null | grep -q RUNNING; then
          mita start >/dev/null 2>&1 && wait_mita_running || failed=yes
        fi
        if [ "$failed" = no ] && [ -s "$HOME/agsbx/mita.json" ]; then
          mita_verify_runtime_listeners || failed=yes
        fi
      else
        if mita status 2>/dev/null | grep -q RUNNING; then
          mita stop >/dev/null 2>&1 || failed=yes
        fi
        if mita status 2>/dev/null | grep -q RUNNING; then failed=yes; fi
      fi
    else failed=yes; fi
  fi
  if [ -s "$HOME/agsbx/mieru_ufw_rule" ]; then
    port_mieru=$(cat "$HOME/agsbx/port_mieru" 2>/dev/null)
    mieru_port_range=$(cat "$HOME/agsbx/mieru_port_range" 2>/dev/null)
    mieru_protocol=$(cat "$HOME/agsbx/mieru_protocol" 2>/dev/null)
    [ -n "$mieru_protocol" ] || mieru_protocol=TCP
    ensure_mieru_ufw || failed=yes
  fi

  cleanup_port_hopping || failed=yes
  unset HOPPING_INITED
  restored_hops=$(cat "$HOME/agsbx/shyjpt" 2>/dev/null); restored_port=$(cat "$HOME/agsbx/port_hy2" 2>/dev/null)
  if [ -n "$restored_hops" ] && [ -n "$restored_port" ]; then setup_port_hopping "$restored_hops" "$restored_port" || failed=yes; fi
  restored_hops=$(cat "$HOME/agsbx/xhyjpt" 2>/dev/null); restored_port=$(cat "$HOME/agsbx/port_xhy2" 2>/dev/null)
  if [ -n "$restored_hops" ] && [ -n "$restored_port" ]; then setup_port_hopping "$restored_hops" "$restored_port" || failed=yes; fi
  if [ -e "$HOME/agsbx/xicmp_enabled" ]; then
    # 仅恢复旧版事务快照；新版配置不创建此标记，也不修改全局 Ping。
    sysctl -w net.ipv4.icmp_echo_ignore_all=1 >/dev/null 2>&1 || failed=yes
  fi

  if [ "$rep_old_subscription_running" = yes ]; then
    if [ "$rep_subscription_persistence_ready" = yes ]; then
      if [ -e "$HOME/agsbx/sub_publish_pending" ] || [ -L "$HOME/agsbx/sub_publish_pending" ]; then
        echo "恢复的订阅仍处于待发布状态，保持关闭；可用 agsbx res 继续校验。"
        failed=yes
      else
        start_restored_subscription_http || failed=yes
      fi
    else
      failed=yes
    fi
  fi
  [ "$failed" = no ]
}

rep_remove_backup(){
  case "$rep_backup_dir" in
    "$HOME"/.agsbx-rep-rollback.*)
      [ ! -e "$rep_backup_dir" ] || rm -rf -- "$rep_backup_dir"
      ;;
    *) echo "警告：rep 快照路径边界异常，未自动删除：$rep_backup_dir"; return 1 ;;
  esac
}

rep_rollback_transaction(){
  local external_restore_failed=no pending_mita_dir='' item
  rep_mita_cleanup_pending=no
  rep_transaction_active=restoring
  echo "rep 新部署失败，正在恢复旧部署……"
  if [ "$rep_old_mita_managed" = no ] && { [ -f "$HOME/agsbx/mita_managed" ] || [ -f "$HOME/agsbx/mita_cleanup_pending" ]; }; then
    if ! uninstall_mita_managed; then
      external_restore_failed=yes
      rep_mita_cleanup_pending=yes
      pending_mita_dir="$rep_backup_dir/pending_mita"
      mkdir -p -m 700 "$pending_mita_dir" 2>/dev/null || true
      for item in mita_managed mita_created_resources mieru_ufw_rule; do
        [ -f "$HOME/agsbx/$item" ] && cp -a -- "$HOME/agsbx/$item" "$pending_mita_dir/$item" 2>/dev/null || true
      done
    fi
  fi
  if ! cleanup_mieru_ufw || ! cleandel rep; then
    echo "错误：新部署未能安全停止，未覆盖运行文件；恢复快照保留在：$rep_backup_dir"
    return 1
  fi
  if ! ip_policy_restore_transaction; then
    echo "错误：系统 IP 状态恢复失败；恢复快照保留在：$rep_backup_dir"
    return 1
  fi
  if rep_restore_snapshot_files && rep_restore_runtime && [ "$external_restore_failed" = no ]; then
    echo "旧部署已恢复。"
    if [ "$rep_old_subscription_running" = yes ]; then
      echo "订阅已用快照中的原启动助手恢复；原格式、链接和密码均未改变，沿用原客户端设置。"
    fi
    rep_remove_backup || true
    return 0
  fi
  echo "错误：旧部署自动恢复不完整。回滚快照保留在：$rep_backup_dir"
  return 1
}

rep_transaction_exit_handler(){
  if [ "$rep_transaction_active" = yes ]; then
    rep_rollback_transaction || true
  fi
}

rep_commit_transaction(){
  [ "$rep_transaction_active" = yes ] || return 0
  rep_transaction_active=no
  trap - EXIT INT TERM
  rep_remove_backup || echo "警告：rep 已成功，但旧快照未能自动删除，请按上方路径人工检查。"
  echo "rep 新部署已通过本地启动检查，事务提交完成。"
  return 0
}

cleandel(){
local cleanup_mode="${1:-del}" cron_tmp filtered_tmp component path
case "$cleanup_mode" in del|rep) ;; *) echo "错误：未知清理模式 $cleanup_mode。"; return 1 ;; esac
for component in xray sing-box cloudflared; do
  stop_managed_service "$component" yes || return 1
done
if [ "$cleanup_mode" = del ]; then
  stop_managed_service caddy yes || return 1
  for path in /etc/systemd/system/caddy.service /etc/init.d/caddy; do
    if service_file_owned "$path" caddy systemd; then
      systemctl stop caddy && systemctl --quiet disable caddy && rm -f -- "$path" || return 1
    elif service_file_owned "$path" caddy openrc; then
      rc-service caddy stop && rc-update del caddy default && rm -f -- "$path" || return 1
    fi
  done
fi
if [ "$cleanup_mode" = del ] || [ "$rep_manage_websbx" = yes ]; then
  stop_subscription_http || return 1
fi
restore_xicmp_state || return 1
cleanup_port_hopping || return 1
if [ "$cleanup_mode" = del ]; then
  cleanup_system_net_tuning || return 1
  cleanup_system_journald_limit || return 1
fi
if [ -f "$HOME/agsbx/mita_managed" ] && { command -v mita >/dev/null 2>&1 || [ -e /lib/systemd/system/mita.service ] || [ -e /usr/lib/systemd/system/mita.service ] || [ -e /etc/systemd/system/mita.service ]; }; then
  if command -v mita >/dev/null 2>&1 && systemctl is-active --quiet mita; then
    mita stop >/dev/null 2>&1 || echo "提示：Mita RPC 停止失败，继续停止受管 daemon。"
  fi
  systemctl stop mita >/dev/null 2>&1 && systemctl disable mita >/dev/null 2>&1 || return 1
fi
cron_tmp=$(mktemp) || { echo "错误：无法创建 crontab 清理临时文件。"; return 1; }
if ! read_crontab_or_empty "$cron_tmp"; then
  rm -f "$cron_tmp"
  echo "错误：无法安全读取现有 crontab，已停止清理以避免覆盖用户任务。"
  return 1
fi
filtered_tmp=$(mktemp) || { rm -f "$cron_tmp"; return 1; }
if ! filter_component_cron "$cron_tmp" "$filtered_tmp" "$cleanup_mode"; then
  rm -f "$cron_tmp" "$filtered_tmp"
  echo "错误：无法安全清理 crontab，已保留部署文件。"
  return 1
fi
if { [ "$crontab_read_state" = present ] || [ -s "$filtered_tmp" ]; } \
  && ! crontab "$filtered_tmp" >/dev/null 2>&1; then
  rm -f "$cron_tmp" "$filtered_tmp"
  echo "错误：无法安全清理 crontab，已保留部署文件。"
  return 1
fi
rm -f "$cron_tmp" "$filtered_tmp"
# 快捷命令由 del 入口在全部组件与文件清理成功后删除。
if [ "$cleanup_mode" = del ]; then
  remove_subscription_tree || return 1
elif [ "${rep_transaction_active:-no}" != restoring ] && [ "$rep_manage_websbx" = yes ]; then
  remove_subscription_tree || return 1
fi
if pidof systemd >/dev/null 2>&1; then
systemctl daemon-reload >/dev/null 2>&1 || return 1
elif command -v rc-service >/dev/null 2>&1; then
  if subscription_startup_owned /etc/local.d/alpinesubsbx.start; then
    rm -f /etc/local.d/alpinesubsbx.start || return 1
  fi
fi
[ "$cleanup_mode" = del ] && rm -f "$HOME/agsbx/caddy-admin.sock"
if [ "$cleanup_mode" = rep ]; then
  local clean_deadline=$((SECONDS + 3)) clean_left='' clean_snap=''
  while :; do
    clean_left=''
    clean_snap=$(agsbx_snapshot_component_pids)
    if agsbx_snapshot_first_pid "$clean_snap" xray >/dev/null 2>&1 \
      || agsbx_snapshot_first_pid "$clean_snap" sing-box >/dev/null 2>&1 \
      || agsbx_snapshot_first_pid "$clean_snap" cloudflared >/dev/null 2>&1 \
      || { [ "$rep_manage_websbx" = yes ] && subscription_http_is_running; }; then
      clean_left=core
    elif [ -f "$HOME/agsbx/mita_managed" ] && command -v mita >/dev/null 2>&1 \
      && mita status 2>/dev/null | grep -q RUNNING; then
      clean_left=mita
    fi
    [ -z "$clean_left" ] && break
    [ "$SECONDS" -lt "$clean_deadline" ] || break
    agsbx_poll_sleep 0.2
  done
  if [ "$clean_left" = core ]; then
    echo "错误：rep 清理后仍有旧的 Xray、Sing-box、Argo 或订阅进程运行。"
    return 1
  elif [ "$clean_left" = mita ]; then
    echo "错误：rep 清理后 Mieru 代理仍在运行。"
    return 1
  fi
fi
return 0
}
xrestart(){
kctl restart xray
}
sbrestart(){
kctl restart sb
}
# 内核生命周期统一入口：start / stop / restart / reload，自适应 systemd / openrc / 裸 nohup 三种后端。
# 用法：kctl <动作> <内核>，内核 ∈ xray｜sb｜caddy（all 在已配置 Naive 时也包含 Caddy）。
# 关键约束：
#   · stop/start 在 systemd/openrc 下必须经服务管理器，否则 Restart 策略会立刻把内核重新拉起，停不掉、端口释放不了。
#   · reload：Xray/Sing-box 使用可检查启动结果的 restart；Caddy 保留原生热重载。
kctl(){
  local action="$1" kernel="$2" name bin cfg pat sd rc log
  local caddy_admin_address="unix/$HOME/agsbx/caddy-admin.sock"
  case "$kernel" in
    xray|x)      name="Xray";     bin="$HOME/agsbx/xray";     cfg="$HOME/agsbx/xr.json"; pat='agsbx/xray';     sd="xr"; rc="xray";     log="$HOME/agsbx/xray.log" ;;
    sb|sing-box) name="Sing-box"; bin="$HOME/agsbx/sing-box"; cfg="$HOME/agsbx/sb.json"; pat='agsbx/sing-box'; sd="sb"; rc="sing-box"; log="$HOME/agsbx/sing-box.log" ;;
    caddy)       name="Caddy";     bin="$HOME/agsbx/caddy";     cfg="$HOME/agsbx/Caddyfile"; pat='agsbx/caddy';    sd="agsbx-caddy"; rc="agsbx-caddy"; log="$HOME/agsbx/caddy.log" ;;
    *)           echo "未知内核：$kernel（可选 xray｜sb｜caddy｜all）"; return 1 ;;
  esac
  if [ ! -s "$bin" ]; then echo "${name}：内核未下载，无法执行 ${action}。"; return 1; fi
  require_service_slot "${bin##*/}" || return 1
  sd="$managed_sd"; rc="$managed_rc"
  if [ "$action" != stop ]; then
    command -v ss >/dev/null 2>&1 || { echo "错误：缺少 ss，无法确认监听状态；未启动或重启内核。"; return 1; }
    [ -s "$cfg" ] || { echo "${name}：尚未配置。"; return 1; }
    case "$kernel" in xray|x) validate_generated_core_config xray || return 1 ;; sb|sing-box) validate_generated_core_config sing-box || return 1 ;; esac
    case "$kernel" in xray|x) secondary_ensure_bridge xray || return 1 ;; esac
  fi
  # Sing-box 的 SIGHUP 没有完成确认；旧实例退出后新监听仍可能失败，不能以发信号成功代替重载成功。
  if [ "$action" = reload ]; then
    case "$kernel" in
      xray|x) echo "Xray 不支持配置热重载，改为经检查的重启；连接会短暂中断。"; action=restart ;;
      sb|sing-box)
        agsbx_component_running sing-box || { echo "Sing-box：进程未运行，请使用 start。"; return 1; }
        echo "Sing-box reload 改为经检查的重启，完成后验证进程与监听；连接会短暂中断。"
        action=restart
        ;;
    esac
  fi
  # Caddy：start/restart/reload 前先做配置语法预检，坏配置直接拦截，不推上线、不动正在运行的服务
  if [ "$kernel" = caddy ] && { [ "$action" = start ] || [ "$action" = restart ] || [ "$action" = reload ]; } && [ -s "$cfg" ]; then
    if ! "$bin" validate --config "$cfg" >/dev/null 2>&1; then
      echo "Caddy：配置校验未通过，已拦截 ${action}（不影响正在运行的服务）："
      "$bin" validate --config "$cfg" 2>&1 | grep -iE 'error|invalid' | head -3
      return 1
    fi
  fi
  # 启动参数：xray/sing-box 用 run -c，caddy 用 run --config
  local runflag="-c"; [ "$kernel" = caddy ] && runflag="--config"
  case "$action" in
    start|restart)
      if pidof systemd >/dev/null 2>&1; then
        if ! systemctl "$action" "$sd" >/dev/null 2>&1; then
          echo "${name}：systemctl ${action} ${sd} 失败 ✗"
          echo "    journalctl -u $sd -n 30 --no-pager"
          return 1
        fi
      elif command -v rc-service >/dev/null 2>&1; then
        if ! rc-service "$rc" "$action" 8>&- >/dev/null 2>&1; then
          echo "${name}：OpenRC ${action} ${rc} 失败 ✗"
          return 1
        fi
      else
        if [ "$action" = start ] && agsbx_component_running "${bin##*/}"; then
          echo "${name}：进程已在运行，继续检查监听。"
        else
          stop_component_processes "${bin##*/}" || return 1
          [ "$kernel" = caddy ] && rm -f "$HOME/agsbx/caddy-admin.sock"
          env -u GODEBUG nohup "$bin" run "$runflag" "$cfg" 8>&- > "$log" 2>&1 &
        fi
      fi
      wait_agsbx_component "${bin##*/}" && wait_component_listeners "${bin##*/}" || return 1
      if { pidof systemd >/dev/null 2>&1 && systemctl is-active --quiet "$sd"; } || \
         { ! pidof systemd >/dev/null 2>&1 && agsbx_component_running "${bin##*/}"; }; then
        [ "$action" = start ] && echo "${name}：已启动 ✓" || echo "${name}：已重启 ✓"
      else
        echo "${name}：${action} 后进程未起来 ✗，请查看日志定位原因："
        if pidof systemd >/dev/null 2>&1; then
          echo "    journalctl -u $sd -n 30 --no-pager"
        else
          echo "    tail -n 30 $log"
        fi
        return 1
      fi ;;
    stop)
      if pidof systemd >/dev/null 2>&1; then
        systemctl stop "$sd" >/dev/null 2>&1 || { echo "${name}：systemctl stop ${sd} 失败 ✗"; return 1; }
      elif command -v rc-service >/dev/null 2>&1; then
        rc-service "$rc" stop >/dev/null 2>&1 || { echo "${name}：OpenRC stop ${rc} 失败 ✗"; return 1; }
      else
        stop_component_processes "${bin##*/}" || return 1
      fi
      local stop_deadline=$((SECONDS + 5))
      while agsbx_component_running "${bin##*/}"; do
        [ "$SECONDS" -lt "$stop_deadline" ] || break
        agsbx_poll_sleep 0.2
      done
      if agsbx_component_running "${bin##*/}"; then
        echo "${name}：停止命令已执行，但进程仍在运行 ✗"
        return 1
      fi
      [ "$kernel" = caddy ] && rm -f "$HOME/agsbx/caddy-admin.sock"
      echo "${name}：已停止（占用端口已释放）。" ;;
    reload)
      if [ "$kernel" = caddy ]; then
        # caddy 原生热重载（配置已在上方预检通过）：systemd 下走 systemctl reload，否则直接 caddy reload
        if pidof systemd >/dev/null 2>&1; then
          systemctl reload "$sd" >/dev/null 2>&1 || {
            echo "Caddy：systemctl reload ${sd} 失败 ✗"
            echo "    journalctl -u $sd -n 30 --no-pager"
            return 1
          }
        else
          "$bin" reload --config "$cfg" --address "$caddy_admin_address" >/dev/null 2>&1 || {
            echo "Caddy：通过权限化管理 socket 热重载失败 ✗，请查看 $log"
            return 1
          }
        fi
        echo "Caddy：配置校验通过，已热重载（连接不断）✓"
      else
        echo "${name}：不支持未经状态确认的热重载，请使用 restart。"; return 1
      fi ;;
    *) echo "未知动作：$action（可选 start｜stop｜restart｜reload）"; return 1 ;;
  esac
  if secondary_saved_protocol_is_selected naive; then
    if [ "$sd" = sb ] && [ "$action" = stop ]; then
      echo "提示：Naive 二级链路已失败关闭；Caddy 伪装站仍可继续访问，不会回退为 A VPS 直连目标。"
    elif [ "$kernel" = caddy ] && { [ "$action" = start ] || [ "$action" = restart ] || [ "$action" = reload ]; } && \
      ! { agsbx_component_running sing-box && wait_component_listeners sing-box; }; then
      echo "提示：Sing-box 本地转接未就绪；Caddy 伪装站可用，但 Naive 二级代理保持失败关闭。"
    elif [ "$sd" = sb ] && { [ "$action" = start ] || [ "$action" = restart ] || [ "$action" = reload ]; } && \
      agsbx_component_running sing-box; then
      echo "提示：Sing-box 本地转接已启动并通过监听检查；Caddy 可转交新请求（尚未验证 B 的连通性）。"
    fi
  fi
  if [ "$sd" = sb ] && [ "$action" = stop ]; then
    if secondary_saved_uses_bridge xray || secondary_saved_uses_bridge mita; then
      echo "提示：依赖 A 本机 Sing-box 转接的入站已失去 A → B 通路；不会自动改成直连目标。"
    fi
  fi
}

# 解析 mita.json 关键字段（支持单行与多行缩进），供 reload 前拦截不可热重载字段并同步旁存状态。
mita_json_inspect_fields(){
  local json_file="$1"
  [ -f "$json_file" ] && [ ! -L "$json_file" ] && [ -s "$json_file" ] || return 1
  awk '
    function unescape_json(s,   out, i, c, n) {
      out = ""
      n = length(s)
      for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (c == "\\" && i < n) {
          i++
          c = substr(s, i, 1)
          if (c == "n") out = out "\n"
          else if (c == "r") out = out "\r"
          else if (c == "t") out = out "\t"
          else out = out c
        } else {
          out = out c
        }
      }
      return out
    }
    function extract_str(text, key,   pat, m, rest, i, ch, esc, val) {
      pat = "\"" key "\"[[:space:]]*:[[:space:]]*\""
      if (!match(text, pat)) return ""
      rest = substr(text, RSTART + RLENGTH)
      esc = 0; val = ""
      for (i = 1; i <= length(rest); i++) {
        ch = substr(rest, i, 1)
        if (esc) { val = val "\\" ch; esc = 0; continue }
        if (ch == "\\") { esc = 1; continue }
        if (ch == "\"") return unescape_json(val)
        val = val ch
      }
      return ""
    }
    function extract_num(text, key,   pat, rest) {
      pat = "\"" key "\"[[:space:]]*:[[:space:]]*[0-9]+"
      if (!match(text, pat)) return ""
      rest = substr(text, RSTART, RLENGTH)
      sub(/^[^:]*:[[:space:]]*/, "", rest)
      return rest
    }
    function extract_bool(text, key,   pat, rest) {
      pat = "\"" key "\"[[:space:]]*:[[:space:]]*(true|false)"
      if (!match(text, pat)) return ""
      rest = substr(text, RSTART, RLENGTH)
      sub(/^[^:]*:[[:space:]]*/, "", rest)
      return rest
    }
    function extract_bracket_block(text, key, open_ch, close_ch,   pat, open_re, depth, in_str, esc, i, ch, start_pos) {
      open_re = (open_ch == "[") ? "\\[" : "[{]"
      pat = "\"" key "\"[[:space:]]*:[[:space:]]*" open_re
      if (!match(text, pat)) return ""
      start_pos = RSTART + RLENGTH - 1
      depth = 0; in_str = 0; esc = 0
      for (i = start_pos; i <= length(text); i++) {
        ch = substr(text, i, 1)
        if (in_str) {
          if (esc) { esc = 0; continue }
          if (ch == "\\") { esc = 1; continue }
          if (ch == "\"") in_str = 0
          continue
        }
        if (ch == "\"") { in_str = 1; continue }
        if (ch == open_ch) depth++
        else if (ch == close_ch) {
          depth--
          if (depth == 0) return substr(text, start_pos, i - start_pos + 1)
        }
      }
      return ""
    }
    {
      buf = buf $0 "\n"
    }
    END {
      trimmed = buf
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", trimmed)
      if (substr(trimmed, 1, 1) != "{" || substr(trimmed, length(trimmed), 1) != "}") exit 1
      pb = extract_bracket_block(buf, "portBindings", "[", "]")
      users = extract_bracket_block(buf, "users", "[", "]")
      adv = extract_bracket_block(buf, "advancedSettings", "{", "}")
      tp = extract_bracket_block(buf, "trafficPattern", "{", "}")
      eg = extract_bracket_block(buf, "egress", "{", "}")
      if (pb == "" || users == "") exit 1
      port_val = extract_num(pb, "port")
      range_val = extract_str(pb, "portRange")
      proto_val = extract_str(pb, "protocol")
      listen_val = extract_str(buf, "listenIPAddress")
      mtu_val = extract_num(buf, "mtu")
      seed_val = extract_num(tp, "seed")
      unlock_val = extract_bool(tp, "unlockAll")
      has_egress = (eg != "" ? "yes" : "no")
      hint_val = extract_bool(adv, "userHintIsMandatory")
      if (hint_val == "") hint_val = "false"
      idle_val = extract_str(adv, "tcpIdleTimeout")
      user_name = extract_str(users, "name")
      user_pass = extract_str(users, "password")
      user_count = gsub(/"name"[[:space:]]*:/, "&", users)
      gsub(/\r|\n/, "", user_name)
      gsub(/\r|\n/, "", user_pass)
      printf "port=%s\n", port_val
      printf "port_range=%s\n", range_val
      printf "protocol=%s\n", proto_val
      printf "listen_ip=%s\n", listen_val
      printf "mtu=%s\n", mtu_val
      printf "seed=%s\n", seed_val
      printf "unlock=%s\n", unlock_val
      printf "has_egress=%s\n", has_egress
      printf "user_hint=%s\n", hint_val
      printf "tcp_idle=%s\n", idle_val
      printf "user_count=%s\n", user_count
      printf "user_name=%s\n", user_name
      printf "user_pass=%s\n", user_pass
    }
  ' "$json_file"
}

mita_sync_after_reload(){
  local new_user="$1" new_pass="$2" new_hint="$3" new_idle="$4" refresh_tmp=''
  atomic_text_file "$HOME/agsbx/mieru_user" "$new_user" \
    && [ "$(cat "$HOME/agsbx/mieru_user" 2>/dev/null)" = "$new_user" ] \
    || { echo "错误：热重载后同步 mieru_user 失败。"; return 1; }
  atomic_text_file "$HOME/agsbx/mieru_pass" "$new_pass" \
    && [ "$(cat "$HOME/agsbx/mieru_pass" 2>/dev/null)" = "$new_pass" ] \
    || { echo "错误：热重载后同步 mieru_pass 失败。"; return 1; }
  atomic_text_file "$HOME/agsbx/mieru_hint" "$new_hint" \
    && [ "$(cat "$HOME/agsbx/mieru_hint" 2>/dev/null)" = "$new_hint" ] \
    || { echo "错误：热重载后同步 mieru_hint 失败。"; return 1; }
  if [ -n "$new_idle" ]; then
    atomic_text_file "$HOME/agsbx/mieru_idle" "$new_idle" \
      && [ "$(cat "$HOME/agsbx/mieru_idle" 2>/dev/null)" = "$new_idle" ] \
      || { echo "错误：热重载后同步 mieru_idle 失败。"; return 1; }
  else
    rm -f -- "$HOME/agsbx/mieru_idle" || return 1
  fi
  if ! export_mieru_traffic_pattern; then
    echo "警告：热重载后未能刷新 Mieru Traffic Pattern，已保留原有文件。"
  fi
  refresh_tmp=$(mktemp) || { echo "错误：热重载后无法创建临时文件以同步分享输出。"; return 1; }
  if [ -s "$HOME/agsbx/subtoken.log" ] && [ -d "$HOME/websbx" ] \
    && [ ! -e "$HOME/agsbx/sub_publish_pending" ] && [ ! -L "$HOME/agsbx/sub_publish_pending" ]; then
    if ! cip refresh > "$refresh_tmp" 2>&1; then
      grep -E '错误|警告' "$refresh_tmp" || tail -n 10 "$refresh_tmp"
      rm -f -- "$refresh_tmp"
      echo "错误：Mieru 已热重载，但同步受影响订阅失败，请检查上方输出后重试。"
      return 1
    fi
    echo "Mieru：已同步更新本地凭据状态、分享链接与 HTTPS 订阅 ✓"
  elif [ -s "$HOME/agsbx/jh.txt" ]; then
    if ! cip refresh-local > "$refresh_tmp" 2>&1; then
      grep -E '错误|警告' "$refresh_tmp" || tail -n 10 "$refresh_tmp"
      rm -f -- "$refresh_tmp"
      echo "错误：Mieru 已热重载，但同步本地聚合文件失败。"
      return 1
    fi
    echo "Mieru：已同步更新本地凭据状态与聚合分享文件 ✓"
  fi
  rm -f -- "$refresh_tmp"
}

# Mita 的 systemd daemon 与 Mieru 代理监听是两层状态；启停命令控制代理本身，stop 后 daemon 保持在线以便再次 start。
mitactl(){
  local action="$1" status_out
  if [ ! -f "$HOME/agsbx/mita_managed" ]; then
    echo "Mita：不属于 Airgosbx 管理，已拒绝操作。"; return 1
  fi
  if ! command -v mita >/dev/null 2>&1; then
    echo "Mita：系统包不存在，无法执行 ${action}。"; return 1
  fi
  if [ "$action" = reload ]; then
    # 无副作用前置检查：未运行或非 RUNNING 时不启用/启动任何服务或桥接。
    if [ ! -s "$HOME/agsbx/mita.json" ]; then
      echo "Mita：已安装但没有 Mieru 配置；rep 会按本次变量重建全部非 Caddy 协议，请带齐原协议与订阅参数并加上 mieru=y 执行 agsbx rep。"; return 1
    fi
    if ! pidof systemd >/dev/null 2>&1 || ! systemctl is-active --quiet mita 2>/dev/null; then
      echo "Mieru：Mita daemon 未运行，无法 reload，请改用 start。"; return 1
    fi
    status_out=$(mita status 2>&1)
    if ! printf '%s' "$status_out" | grep -q 'RUNNING'; then
      echo "Mieru：代理未运行，无法 reload，请改用 start。"; return 1
    fi
    local parsed_new key val
    local new_port='' new_range='' new_proto='' new_listen='' new_mtu='' new_seed='' new_unlock='' new_egress='no'
    local new_hint='false' new_idle='' new_ucount='0' new_user='' new_pass=''
    parsed_new=$(mita_json_inspect_fields "$HOME/agsbx/mita.json") || {
      echo "Mieru：mita.json 结构异常或缺少 portBindings/users，已拒绝热重载并保留原配置。"; return 1
    }
    while IFS= read -r line; do
      key="${line%%=*}"; val="${line#*=}"
      case "$key" in
        port) new_port="$val" ;;
        port_range) new_range="$val" ;;
        protocol) new_proto="$val" ;;
        listen_ip) new_listen="$val" ;;
        mtu) new_mtu="$val" ;;
        seed) new_seed="$val" ;;
        unlock) new_unlock="$val" ;;
        has_egress) new_egress="$val" ;;
        user_hint) new_hint="$val" ;;
        tcp_idle) new_idle="$val" ;;
        user_count) new_ucount="$val" ;;
        user_name) new_user="$val" ;;
        user_pass) new_pass="$val" ;;
      esac
    done <<< "$parsed_new"
    validate_mieru_credential_bytes "Mieru 用户名" "$new_user" || return 1
    validate_mieru_credential_bytes "Mieru 密码" "$new_pass" || return 1
    [ -z "$new_idle" ] || validate_mieru_idle_timeout "$new_idle" || return 1
    local cur_port cur_range cur_proto cur_mtu cur_seed cur_unlock cur_egress='no'
    local -a non_reloadable=()
    cur_port=$(cat "$HOME/agsbx/port_mieru" 2>/dev/null)
    cur_range=$(cat "$HOME/agsbx/mieru_port_range" 2>/dev/null)
    cur_proto=$(cat "$HOME/agsbx/mieru_protocol" 2>/dev/null)
    [ -n "$cur_proto" ] || cur_proto=TCP
    cur_mtu=$(cat "$HOME/agsbx/mieru_mtu" 2>/dev/null)
    cur_seed=$(cat "$HOME/agsbx/mieru_traffic_seed" 2>/dev/null)
    cur_unlock=$(cat "$HOME/agsbx/mieru_unlock" 2>/dev/null)
    secondary_saved_protocol_is_selected mieru && cur_egress=yes
    [ "$new_port" = "$cur_port" ] && [ "$new_range" = "$cur_range" ] || non_reloadable+=("端口/端口段")
    [ "$new_proto" = "$cur_proto" ] || non_reloadable+=("传输协议")
    [ -z "$cur_mtu" ] || [ "$new_mtu" = "$cur_mtu" ] || non_reloadable+=("MTU")
    [ -z "$cur_seed" ] || [ "$new_seed" = "$cur_seed" ] || non_reloadable+=("trafficPattern.seed")
    [ -z "$cur_unlock" ] || [ "$new_unlock" = "$cur_unlock" ] || non_reloadable+=("trafficPattern.unlockAll")
    [ "$new_egress" = "$cur_egress" ] || non_reloadable+=("二级出站 egress")
    local reload_backup='' prev_json='' live_parsed live_listen='' live_port='' live_range='' live_proto='' live_mtu='' live_egress=''
    reload_backup=$(mktemp -d "$HOME/agsbx/.agsbx-mita-reload.XXXXXX") || { echo "错误：无法创建 Mieru 热重载备份目录。"; return 1; }
    chmod 700 "$reload_backup" || { rm -rf -- "$reload_backup"; return 1; }
    if [ -f /etc/mita/server.conf.pb ]; then
      cp -a -- /etc/mita/server.conf.pb "$reload_backup/server.conf.pb" || { rm -rf -- "$reload_backup"; echo "错误：无法备份当前 Mita 配置。"; return 1; }
    fi
    if mita describe config > "$reload_backup/prev.json" 2>/dev/null && [ -s "$reload_backup/prev.json" ]; then
      chmod 600 "$reload_backup/prev.json" 2>/dev/null || true
      prev_json="$reload_backup/prev.json"
      if live_parsed=$(mita_json_inspect_fields "$prev_json" 2>/dev/null); then
        while IFS= read -r line; do
          key="${line%%=*}"; val="${line#*=}"
          case "$key" in
            port) live_port="$val" ;;
            port_range) live_range="$val" ;;
            protocol) live_proto="$val" ;;
            listen_ip) live_listen="$val" ;;
            mtu) live_mtu="$val" ;;
            has_egress) live_egress="$val" ;;
          esac
        done <<< "$live_parsed"
        [ "$new_listen" = "$live_listen" ] || non_reloadable+=("listenIPAddress")
        if [ -n "$live_port$live_range" ] && { [ "$new_port" != "$live_port" ] || [ "$new_range" != "$live_range" ]; }; then
          non_reloadable+=("运行中端口绑定")
        fi
        if [ -n "$live_proto" ] && [ "$new_proto" != "$live_proto" ]; then
          non_reloadable+=("运行中传输协议")
        fi
        if [ -n "$live_mtu" ] && [ "$new_mtu" != "$live_mtu" ]; then
          non_reloadable+=("运行中 MTU")
        fi
        if [ -n "$live_egress" ] && [ "$new_egress" != "$live_egress" ]; then
          non_reloadable+=("运行中 egress")
        fi
      fi
    fi
    if [ "${#non_reloadable[@]}" -gt 0 ]; then
      rm -rf -- "$reload_backup"
      echo "Mieru：检测到不支持热重载的字段变更（${non_reloadable[*]}），已保留原配置未写入；请带齐原协议与订阅参数并加上 mieru=y 执行 agsbx rep。"
      return 1
    fi
    if ! mita_apply_config_file "$HOME/agsbx/mita.json" >/dev/null 2>&1 \
      || ! mita reload >/dev/null 2>&1 \
      || ! wait_mita_running \
      || ! mita_verify_runtime_listeners; then
      echo "Mieru：热重载失败，正在恢复原有生效配置……"
      if [ -n "$prev_json" ] && mita_apply_config_file "$prev_json" >/dev/null 2>&1; then
        mita reload >/dev/null 2>&1 || true
      elif [ -f "$reload_backup/server.conf.pb" ]; then
        cp -a -- "$reload_backup/server.conf.pb" /etc/mita/server.conf.pb 2>/dev/null || true
      fi
      rm -rf -- "$reload_backup"
      echo "Mieru：已尝试恢复原配置；如需变更端口、端口段、监听地址或传输设置，请带齐原协议与订阅参数并加上 mieru=y 执行 agsbx rep（rep 会按本次变量重建全部非 Caddy 协议）。"
      return 1
    fi
    rm -rf -- "$reload_backup"
    if [ "${new_ucount:-0}" -gt 1 ]; then
      echo "提示：检测到 mita.json 包含 ${new_ucount} 个用户，旁存凭据与分享链接将同步首个用户。"
    fi
    mita_sync_after_reload "$new_user" "$new_pass" "$new_hint" "$new_idle" || return 1
    echo "Mieru：已同步 mita.json 并按官方方式热重载用户与日志设置 ✓"
    return 0
  fi
  [ "$action" = stop ] || secondary_ensure_bridge mita || return 1
  if [ "$action" != stop ] && [ ! -s "$HOME/agsbx/mita.json" ]; then
    echo "Mita：已安装但没有 Mieru 配置；rep 会按本次变量重建全部非 Caddy 协议，请带齐原协议与订阅参数并加上 mieru=y 执行 agsbx rep。"; return 1
  fi
  case "$action" in
    start|restart)
      systemctl enable mita >/dev/null 2>&1 || true
      systemctl start mita >/dev/null 2>&1 || { echo "Mita daemon 启动失败。"; return 1; }
      wait_mita_daemon || { echo "Mita daemon 未就绪。"; return 1; } ;;
  esac
  status_out=$(mita status 2>&1)
  case "$action" in
    start)
      if printf '%s' "$status_out" | grep -q 'RUNNING'; then
        mita_verify_runtime_listeners || return 1
        echo "Mieru：已在运行 ✓"
      elif mita start >/dev/null 2>&1 && wait_mita_running && mita_verify_runtime_listeners; then
        echo "Mieru：已启动 ✓"
      else
        echo "Mieru：启动或监听验收失败，请运行 mita describe config 检查。"; return 1
      fi ;;
    stop)
      if ! systemctl is-active --quiet mita || printf '%s' "$status_out" | grep -q 'IDLE'; then
        echo "Mieru：已停止。"
      elif mita stop >/dev/null 2>&1; then
        echo "Mieru：已停止（代理端口已释放，daemon 保持在线）。"
      else
        echo "Mieru：停止失败。"; return 1
      fi ;;
    restart)
      printf '%s' "$status_out" | grep -q 'RUNNING' && mita stop >/dev/null 2>&1
      if mita start >/dev/null 2>&1 && wait_mita_running && mita_verify_runtime_listeners; then
        echo "Mieru：已重启 ✓"
      else
        echo "Mieru：重启或监听验收失败，请运行 mita describe config 检查。"; return 1
      fi ;;
    *) echo "未知动作：$action（可选 start｜stop｜restart｜reload）"; return 1 ;;
  esac
}

# 内核资源 / 流量监控：纯读 /proc + ss，零依赖、不改动任何配置，兼容 busybox(无 ps -o 的精简系统)。
# 全部运行中内核共享一次 /proc 进程快照、一次约 1 秒并行 CPU 采样与一次 ESTABLISHED TCP 快照；
# CPU% 按 /proc/uptime 实际经过时间校正并校验 starttime 防止 PID 重用误算。
showstats(){
local clk; clk=$(getconf CLK_TCK 2>/dev/null)
case "$clk" in ''|0|*[!0-9]*) clk=100 ;; esac
# 字节数转人类可读单位（B/KiB/MiB/GiB）
human(){ awk -v b="${1:-0}" 'BEGIN{u="B KiB MiB GiB TiB";n=split(u,a," ");i=1;while(b>=1024&&i<n){b/=1024;i++}printf (i==1?"%.0f %s":"%.2f %s"),b,a[i]}'; }
proc_stat_sample(){
  local target_pid="$1"
  [ -r "/proc/$target_pid/stat" ] || return 1
  LC_ALL=C awk '
    {
      idx = 0
      for (i = length($0); i >= 2; i--) {
        if (substr($0, i - 1, 2) == ") ") { idx = i + 1; break }
      }
      if (idx == 0) exit 1
      rest = substr($0, idx)
      n = split(rest, f, /[[:space:]]+/)
      if (n < 20) exit 1
      printf "%.0f %s\n", (f[12] + f[13]), f[20]
    }
  ' "/proc/$target_pid/stat" 2>/dev/null
}
section "Airgosbx 内核资源 / 流量监控"
printf '\n%s\n' "${C_GREEN}${C_BOLD}【内核进程】${C_RESET}"
printf "  ${C_CYAN}%-12s %-7s %-7s %-11s %-9s %-6s${C_RESET}\n" Core PID CPU% Mem-RSS Uptime Conn
printf "  ${C_DIM}%-12s %-7s %-7s %-11s %-9s %-6s${C_RESET}\n" "------------" "-------" "-------" "-----------" "---------" "------"
local any=0 idx=0 kv k label bin cfg pid mita_stat_out proc_snap='' active_pids=''
local t0='' t1='' elapsed='0' b0 st0 b1 st1 cpu rss up conn sample_line
local estab_snap='' ss_estab_ok=no conn_counts='' c_pid c_val
local -a st_key=() st_label=() st_state=() st_pid=() st_b0=() st_st0=() st_s0_ok=() st_b1=() st_st1=() st_s1_ok=()
proc_snap=$(agsbx_snapshot_component_pids)
for kv in "xray:Xray:$HOME/agsbx/xray:$HOME/agsbx/xr.json" \
  "sing-box:Sing-box:$HOME/agsbx/sing-box:$HOME/agsbx/sb.json" \
  "caddy:Caddy:$HOME/agsbx/caddy:$HOME/agsbx/Caddyfile" \
  "cloudflared:Cloudflared:$HOME/agsbx/cloudflared:$HOME/agsbx/argoport.log" \
  "mita:Mita:$HOME/agsbx/mita_managed:$HOME/agsbx/mita.json"; do
  IFS=: read -r k label bin cfg <<< "$kv"
  st_key[$idx]="$k"
  st_label[$idx]="$label"
  st_pid[$idx]=""
  st_b0[$idx]=""
  st_st0[$idx]=""
  st_s0_ok[$idx]="no"
  st_b1[$idx]=""
  st_st1[$idx]=""
  st_s1_ok[$idx]="no"
  if [ "$k" = mita ]; then
    if [ ! -f "$bin" ]; then
      st_state[$idx]="not_configured"
    elif [ ! -s "$cfg" ]; then
      st_state[$idx]="disabled"
    else
      if command -v mita >/dev/null 2>&1; then
        mita_stat_out=$(mita status 2>&1)
        if printf '%s' "$mita_stat_out" | grep -q 'IDLE'; then
          st_state[$idx]="mita_idle"
          idx=$((idx + 1))
          continue
        fi
      fi
      pid=$(mita_managed_service_pid 2>/dev/null || true)
      if [ -n "$pid" ] && [ -d "/proc/$pid" ]; then
        st_state[$idx]="running"
        st_pid[$idx]="$pid"
        active_pids="${active_pids:+$active_pids }$pid"
        any=1
      else
        st_state[$idx]="stopped"
      fi
    fi
  else
    pid=$(agsbx_snapshot_first_pid "$proc_snap" "$k" 2>/dev/null || true)
    if [ -n "$pid" ] && [ -d "/proc/$pid" ]; then
      st_state[$idx]="running"
      st_pid[$idx]="$pid"
      active_pids="${active_pids:+$active_pids }$pid"
      any=1
    elif [ -s "$cfg" ]; then
      st_state[$idx]="stopped"
    elif [ -s "$bin" ]; then
      st_state[$idx]="disabled"
    else
      st_state[$idx]="not_configured"
    fi
  fi
  idx=$((idx + 1))
done

if [ "$any" = 1 ]; then
  t0=$(awk '{print $1}' /proc/uptime 2>/dev/null)
  for ((idx=0; idx<${#st_key[@]}; idx++)); do
    [ "${st_state[$idx]}" = running ] || continue
    pid="${st_pid[$idx]}"
    if sample_line=$(proc_stat_sample "$pid") && read -r b0 st0 <<< "$sample_line" \
      && [[ "$b0" =~ ^[0-9]+$ ]] && [[ "$st0" =~ ^[0-9]+$ ]]; then
      st_b0[$idx]="$b0"
      st_st0[$idx]="$st0"
      st_s0_ok[$idx]="yes"
    fi
  done
  sleep 1
  # 紧接采样周期结束立即采集 t1 与第二次 /proc/<pid>/stat，避免后续 ss 耗时拉偏 CPU% 窗口。
  t1=$(awk '{print $1}' /proc/uptime 2>/dev/null)
  for ((idx=0; idx<${#st_key[@]}; idx++)); do
    [ "${st_state[$idx]}" = running ] || continue
    pid="${st_pid[$idx]}"
    if [ -d "/proc/$pid" ] && sample_line=$(proc_stat_sample "$pid") && read -r b1 st1 <<< "$sample_line" \
      && [[ "$b1" =~ ^[0-9]+$ ]] && [[ "$st1" =~ ^[0-9]+$ ]]; then
      st_b1[$idx]="$b1"
      st_st1[$idx]="$st1"
      st_s1_ok[$idx]="yes"
    fi
  done
  elapsed=$(awk -v t0="${t0:-0}" -v t1="${t1:-0}" 'BEGIN{d=t1-t0; if (t0>0 && t1>0 && d>0.05) printf "%.4f", d; else printf "0"}')
  if command -v ss >/dev/null 2>&1; then
    if estab_snap=$(ss -H -tnp state established 2>/dev/null); then
      if [ -z "$estab_snap" ] || printf '%s\n' "$estab_snap" | grep -q 'pid='; then
        ss_estab_ok=yes
        conn_counts=$(printf '%s\n' "$estab_snap" | awk -v pids="$active_pids" '
          BEGIN {
            n = split(pids, arr, /[[:space:]]+/)
            for (i = 1; i <= n; i++) if (arr[i] != "") { target[arr[i]] = 1; cnt[arr[i]] = 0 }
          }
          {
            for (p in target) {
              if ($0 ~ ("(^|[^A-Za-z0-9_])pid=" p "([,)]|$)")) cnt[p]++
            }
          }
          END {
            for (p in target) printf "%s|%d\n", p, cnt[p]
          }
        ')
      fi
    fi
  fi
fi

for ((idx=0; idx<${#st_key[@]}; idx++)); do
  k="${st_key[$idx]}"
  label="${st_label[$idx]}"
  case "${st_state[$idx]}" in
    not_configured)
      printf "  %-12s ${C_DIM}%s${C_RESET}\n" "$label" "未配置"
      continue ;;
    disabled)
      printf "  %-12s ${C_DIM}%s${C_RESET}\n" "$label" "未启用"
      continue ;;
    mita_idle)
      printf "  %-12s ${C_YELLOW}%s${C_RESET}\n" "$label" "已停止（daemon 在线，代理未监听）"
      continue ;;
    stopped)
      printf "  %-12s ${C_RED}%s${C_RESET}\n" "$label" "未运行"
      continue ;;
  esac
  pid="${st_pid[$idx]}"
  if [ "${st_s1_ok[$idx]}" != yes ]; then
    printf "  %-12s %-7s ${C_YELLOW}%-7s${C_RESET} %-11s %-9s %-6s\n" "$label" "$pid" "已退出" "-" "-" "-"
    continue
  fi
  b1="${st_b1[$idx]}"
  st1="${st_st1[$idx]}"
  if [ "${st_s0_ok[$idx]}" = yes ] && [ "$st1" != "${st_st0[$idx]}" ]; then
    printf "  %-12s %-7s ${C_YELLOW}%-7s${C_RESET} %-11s %-9s %-6s\n" "$label" "$pid" "PID变更" "-" "-" "-"
    continue
  fi
  if [ "${st_s0_ok[$idx]}" = yes ]; then
    cpu=$(awk -v b0="${st_b0[$idx]}" -v b1="$b1" -v c="$clk" -v el="$elapsed" '
      BEGIN {
        if (el <= 0.05 || c <= 0 || b1 < b0) { printf "N/A"; exit }
        printf "%.1f%%", (b1 - b0) * 100.0 / (c * el)
      }
    ')
  else
    cpu="N/A"
  fi
  rss=$(awk '/^VmRSS/{print $2; exit}' "/proc/$pid/status" 2>/dev/null)
  if [[ "$rss" =~ ^[0-9]+$ ]]; then
    rss=$(awk -v kb="$rss" 'BEGIN{printf "%.1f MiB", kb/1024}')
  else
    rss="-"
  fi
  up=$(awk -v su="${t1:-0}" -v st="$st1" -v c="$clk" '
    BEGIN {
      if (su <= 0 || c <= 0) { printf "-"; exit }
      s = su - st / c
      if (s < 0) s = 0
      d = int(s / 86400); h = int((s % 86400) / 3600); m = int((s % 3600) / 60)
      if (d > 0) printf "%dd%dh", d, h
      else if (h > 0) printf "%dh%dm", h, m
      else printf "%dm", m
    }
  ')
  conn='N/A'
  if [ "$ss_estab_ok" = yes ]; then
    conn='0'
    while IFS='|' read -r c_pid c_val; do
      if [ "$c_pid" = "$pid" ]; then conn="$c_val"; break; fi
    done <<< "$conn_counts"
  fi
  if [ "$k" = mita ] && [ "$(cat "$HOME/agsbx/mieru_protocol" 2>/dev/null)" = UDP ] && { [ "$conn" = 0 ] || [ "$conn" = N/A ]; }; then
    conn='UDP'
  fi
  printf "  %-12s %-7s %-7s %-11s %-9s %-6s\n" "$label" "$pid" "$cpu" "$rss" "$up" "$conn"
done
[ "$any" = 0 ] && note_line "各内核进程均未运行。"
if has_pqc_checked_cores; then
  echo
  printf '%s\n' "${C_GREEN}${C_BOLD}【后量子加密】${C_RESET}"
  show_all_pqc_status 12
fi
echo
printf '%s\n' "${C_GREEN}${C_BOLD}【系统概况】${C_RESET}"
kv_row "系统负载：" "$(awk '{print $1", "$2", "$3}' /proc/loadavg 2>/dev/null)（1 / 5 / 15 分钟）" 12
kv_row "内存使用：" "$(awk '/^MemTotal/{t=$2}/^MemAvailable/{a=$2}END{if(t)printf "已用 %.0f MiB / 共 %.0f MiB（可用 %.0f MiB）",(t-a)/1024,t/1024,a/1024; else printf "未知"}' /proc/meminfo 2>/dev/null)" 12
echo
printf '%s\n' "${C_GREEN}${C_BOLD}【网卡流量】${C_RESET}${C_DIM}入站=接收(下行)／出站=发送(上行)，自系统开机累计，多数 VPS 据此计费${C_RESET}"
printf "  ${C_CYAN}%-10s %-16s %-16s${C_RESET}\n" NIC "RX-Inbound" "TX-Outbound"
printf "  ${C_DIM}%-10s %-16s %-16s${C_RESET}\n" "----------" "----------------" "----------------"
# 逐网卡列出 RX/TX（/proc/net/dev：把 ifname: 的冒号换成空格后重新分列，$2=接收字节 $10=发送字节）。
# 过滤回环及常见虚拟网卡，避免污染计费口径；awk 内置 h() 直接转人类可读单位，保证对齐。
awk 'function h(b,  u,a,i,n){u="B KiB MiB GiB TiB";n=split(u,a," ");i=1;while(b>=1024&&i<n){b/=1024;i++}return sprintf((i==1?"%.0f %s":"%.2f %s"),b,a[i])}
NR>2{sub(/:/," "); ifc=$1; if(ifc=="lo"||ifc~/^(docker|veth|br-|virbr|tailscale|wg|tun|cni)/)next; printf "  %-10s %-16s %-16s\n",ifc,h($2),h($10); trx+=$2;ttx+=$10;c++}
END{if(c>1)printf "  %-10s %-16s %-16s\n","Total",h(trx),h(ttx); if(c==0)print "  （未发现可计费网卡）"}' /proc/net/dev 2>/dev/null
# Cloudflare TCP 互联实时快照：单次 ss -tinH 按官方公布 IP 段匹配当前 ESTABLISHED TCP 连接的累计收发（不含 UDP 流量）
if command -v ss >/dev/null 2>&1; then
  local cf_ranges cf_filt cf_conn=0 cf_out=0 cf_in=0 r
  cf_ranges="104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 162.158.0.0/15 173.245.48.0/20 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 198.41.128.0/17 131.0.72.0/22 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 197.234.240.0/22 2606:4700::/32 2400:cb00::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32"
  cf_filt=""; for r in $cf_ranges; do cf_filt="${cf_filt:+$cf_filt or }dst $r"; done; cf_filt="( $cf_filt )"
  # bytes_sent=本机发出=出站；bytes_received=本机收到=入站
  read -r cf_conn cf_out cf_in <<< "$(ss -tinH state established "$cf_filt" 2>/dev/null | awk '
    /^[^[:space:]]/ { c++ }
    /bytes_sent:|bytes_received:/ {
      for (i = 1; i <= NF; i++) {
        if ($i ~ /^bytes_sent:/) { split($i, a, ":"); s += a[2] }
        if ($i ~ /^bytes_received:/) { split($i, a, ":"); r += a[2] }
      }
    }
    END { printf "%d %.0f %.0f\n", c + 0, s + 0, r + 0 }
  ')"
  printf "  ${C_YELLOW}↳ 其中 Cloudflare TCP 互联${C_RESET}：活跃 %s 条 TCP 连接，入站↓ %s ／ 出站↑ %s\n" "${cf_conn:-0}" "$(human "${cf_in:-0}")" "$(human "${cf_out:-0}")"
  note_line "此行为当前活跃 ESTABLISHED TCP 连接的累计快照（非自开机口径，仅统计 TCP，不含 WARP/QUIC 等 UDP 流量）；按 Cloudflare 官方 IP 段匹配，仅供占比参考。"
fi
hr
note_line "口径：网卡累计=自开机起（计费参考）；CPU%=单次共同 ~1 秒并行采样（按实际经过时间校正，多核可 >100%）；连接=各内核当前 TCP ESTABLISHED 数（UDP 不计入）。"
echo
}

#============================================================
# [第11段] 命令路由与运行状态分发路由段
#------------------------------------------------------------
# 🎯 架构说明:
# - 本大段处理传入脚本的 `$1` 参数并路由分发到特定行为: `del`(卸载整个 agsbx 目录)、`rep`(重置配置)、`list`(卡片打印)、`upx/ups`(内核更新) 或 `res`(内核服务快速重启)。
# - 关联性: 为终端控制台调用或 systemd/OpenRC 守护指令提供物理分发网关。
#============================================================
# 只读环境检测提前返回：不要求已安装、不创建目录、不持锁、不修改任何系统状态。
if [ "$1" = "check" ] || [ "$1" = "env" ]; then
  show_vps_env_check "${2:-local}" || exit 1
  exit 0
fi
prepare_runtime_operation "$1" || exit 1
# 首次部署或半完成部署必须先有管理入口；失败后仍可执行 del/list。
# 在 rep 快照之前补齐缺失入口，避免回滚再次把入口恢复为缺失状态。
case "$1" in
  ''|rep)
    # 已安装后的无参数调用持有共享锁，仅展示状态，不在此补写文件。
    if [ "$1" = rep ] || { ! agsbx_installed && [ "$ip_policy_recovery_only" != yes ]; }; then
      management_entry=$(managed_script_path) || exit 1
      if [ ! -e "$management_entry" ]; then
        install_script_shortcut current || { echo "错误：无法准备 agsbx 管理入口，尚未开始部署。"; exit 1; }
      fi
    fi
    ;;
esac
case "$1" in
  del)
    if ip_policy_has_incomplete_state; then
      ip_policy_configure_runtime ''
    else
      ip_policy_load_runtime || exit 1
    fi
    ;;
  ''|rep)
    if ip_policy_has_incomplete_state && [ "$ipv_request_set" = yes ]; then
      ip_policy_configure_runtime ''
    else
      ip_policy_load_runtime || exit 1
    fi
    ;;
  *) ip_policy_load_runtime >/dev/null 2>&1 || ip_policy_configure_runtime '' ;;
esac
case "$1" in
  '')
    if [ "$ip_policy_recovery_only" = yes ]; then
      ip_policy_cancel_and_restore yes || exit 1
      exit 0
    elif agsbx_installed || agsbx_running; then
      if [ "$ipv_request_set" = yes ] && [ -z "$ipv_request_mode" ]; then
        ip_policy_cancel_and_restore yes || exit 1
        exit 0
      elif [ "$ipv_request_set" = yes ] && [ -n "$ipv_request_mode" ]; then
        echo "错误：已安装状态切换非空 ipv 必须与配置重建同步，请使用协议变量加 agsbx rep。"
        exit 1
      fi
    fi
    ;;
  *)
    # list/status/start/stop/update 等命令不应用本次 ipv，只读取已保存模式供展示或地址选择。
    ;;
esac

case "$1" in
  cert)
    maintain_certificate
    exit $? ;;
  __cert_renew)
    renew_managed_acme_certificate
    exit $? ;;
  __cert_reload)
    cert_maintenance_status=0
    if [ "$(cat "$HOME/agsbx/cert_source" 2>/dev/null)" = caddy ]; then
      register_caddy_cert_cron || cert_maintenance_status=1
      ensure_caddy_renewal_floor "$(cat "$HOME/agsbx/cert_file_path" 2>/dev/null)" || cert_maintenance_status=1
    fi
    # 调度调整失败也不能阻止仍有效的新证书交给共享核心使用。
    reload_shared_certificate || cert_maintenance_status=1
    exit "$cert_maintenance_status" ;;
  __restore_hops)
    HOPPING_RESTORE_ONLY=yes
    for hop_spec in shyjpt:port_hy2 xhyjpt:port_xhy2; do
      hop_value=$(cat "$HOME/agsbx/${hop_spec%:*}" 2>/dev/null)
      hop_target=$(cat "$HOME/agsbx/${hop_spec#*:}" 2>/dev/null)
      [ -z "$hop_value" ] || setup_port_hopping "$hop_value" "$hop_target" || exit 1
    done
    exit 0 ;;
esac
if [ "$1" = "del" ]; then
agsbx_verify_uninstall_ownership || exit 1
ip_policy_cancel_and_restore || exit 1
cleandel del || exit 1
uninstall_mita_managed || exit 1
# 只删除受管清册内的文件与空目录；未知内容保留并列出，不自动清理无归属记录的历史 agsb 目录。
remove_managed_agsbx_dir || { echo "错误：部署目录受管内容未完全删除。"; exit 1; }
for shortcut in "$HOME/bin/agsbx" /usr/local/bin/agsbx /usr/bin/agsbx; do
  if shortcut_is_owned "$shortcut"; then rm -f -- "$shortcut" || exit 1; fi
done
echo "卸载完成；未改动无归属记录的旧目录、非受管内容和 shell 配置。"
echo "欢迎继续使用 Airgosbx 小钢炮脚本 💣"
showmode
exit
elif [ "$1" = "rep" ]; then
[ -n "$HOME" ] && [ "$HOME" != / ] && [ -d "$HOME/agsbx" ] \
  || { echo "错误：rep 目录边界检查失败。"; exit 1; }
# 在已持有排他锁后读取旧订阅保护状态，避免并发操作完成后沿用过时开关；发布时启用且密码留空仍重新随机生成。
if [ "$sub" = yes ] && [ "$subauth_requested" = no ] && [ -z "$subpass" ]; then
  for subscription_state_path in "$HOME/agsbx/sub_auth_mode" "$HOME/agsbx/sub_password" "$HOME/agsbx/sub_httpd.conf" \
    "$HOME/agsbx/subtoken.log" "$HOME/agsbx/sub_publish_pending" "$HOME/websbx"; do
    if [ -e "$subscription_state_path" ] || [ -L "$subscription_state_path" ]; then
      load_subscription_auth || { echo "错误：旧订阅保护状态不完整；请用完整部署参数执行 rep，并明确指定 subauth=y 或 subauth=n。"; exit 1; }
      if [ -e "$HOME/agsbx/sub_publish_pending" ] || [ -L "$HOME/agsbx/sub_publish_pending" ]; then
        load_subscription_pending_record \
          && subscription_verify_pending_state "$subscription_pending_token" \
          || { echo "错误：检测到未完成或状态不一致的订阅发布记录；请用完整部署参数执行 rep，并明确指定 subauth=y 或 subauth=n。"; exit 1; }
      fi
      subauth="$subscription_auth_mode"
      unset subscription_password
      break
    fi
  done
  unset subscription_state_path
fi
validate_deployment_inputs || exit 1
for required_command in ip ss openssl crontab sha256sum; do
  command -v "$required_command" >/dev/null 2>&1 || { echo "错误：rep 缺少 $required_command，未停止现有部署。"; exit 1; }
done
preflight_service_slots || exit 1
rep_validate_preserved_scope || exit 1
prepare_secondary_proxy || exit 1
rep_mode=yes
rep_begin_transaction || exit 1
rep_ip_policy_changed="$ipv_request_set"
apply_requested_ip_policy || exit 1
cleandel rep || exit 1
cleanup_mieru_ufw || exit 1
reset_mita_config || exit 1
configure_mita_secondary_dependency none || exit 1
secondary_clear_numbered_state || { echo "错误：rep 无法清理旧的编号二级代理状态。"; exit 1; }
rm -rf "$HOME/agsbx"/{sb.json,xr.json,sbargoym.log,sbargotoken.log,argo.log,argoport.log,cdnym,name,secondary_secp,secondary_meta,secondary_backends,secondary_bridge_port,secondary_bridge_pass,direct_xh_profile,direct_vl_profile,xray_xh_profile,xray_vl_profile,xray_vx_profile,xray_vw_profile,xray_vm_profile,xray_hy_profile,xray_xvd_profile,xray_xva_profile,mita.json,mieru_user,mieru_pass,port_mieru,mieru_port_range,mieru_protocol,mieru_mtu,mieru_mux,mieru_hs,mieru_unlock,mieru_hint,mieru_idle,mieru_traffic_seed,mieru_traffic_pattern,mieru_ufw_rule,shyjpt,xhyjpt,socks_user,socks_pass,transport_vm,transport_vw,transport_vx,transport_xh,transport_xvd,transport_xva} \
  || { echo "错误：rep 无法清理旧的可变协议状态。"; exit 1; }
rm -f -- "$HOME/agsbx/xdns-client.json" "$HOME/agsbx/xicmp-client.json" "$HOME/agsbx/xdns_domain" "$HOME/agsbx/xdns_resolver" \
  "$HOME/agsbx/xdrive-client.json" \
  || { echo "错误：rep 无法清理旧 XDNS/XICMP/XDRIVE 客户端状态。"; exit 1; }
echo "Airgosbx重置协议完成，开始更新相关协议变量……"
echo
elif [ "$1" = "list" ]; then
case "${2:-}" in
  ''|basic) cip show basic ;;
  full|net) cip show full ;;
  *) echo "用法：agsbx list [full]（不带参数快速查看节点与订阅；list full 附带多来源 IP 诊断）"; exit 1 ;;
esac
exit $?
elif [ "$1" = "upx" ] || [ "$1" = "downx" ]; then
# upx [版本]=升级(不带=最新)；downx <版本>=降级。方向校验：升级拒绝更低版本、降级拒绝更高版本，防用反命令。
reqver="$2"
if [ "$1" = "downx" ] && [ -z "$reqver" ]; then echo "用法：agsbx downx <版本号>，例如 agsbx downx v26.2.6（升级到最新请用 agsbx upx）"; exit 1; fi
curver=$("$HOME/agsbx/xray" version 2>/dev/null | awk '/^Xray/{print $2}')
if [ -n "$reqver" ] && [ -n "$curver" ]; then
  rel=$(vercmp "$reqver" "$curver")
  if [ "$1" = "upx" ] && [ "$rel" = "lt" ]; then echo "错误：目标版本 ${reqver#v} 低于当前运行的 v${curver}，这是降级。请改用：agsbx downx ${reqver}"; exit 1; fi
  if [ "$1" = "downx" ] && [ "$rel" = "gt" ]; then echo "错误：目标版本 ${reqver#v} 高于当前运行的 v${curver}，这是升级。请改用：agsbx upx ${reqver}"; exit 1; fi
fi
# 先在暂存区下载+预检；仅当通过、新内核已就位后才停掉旧进程重启。失败则原内核继续运行，全程不中断。
upxray "$reqver" || exit 1
cip
exit $?
elif [ "$1" = "ups" ] || [ "$1" = "downs" ]; then
# ups [版本]=升级(不带=最新)；downs <版本>=降级。同样做版本方向校验。
reqver="$2"
if [ "$1" = "downs" ] && [ -z "$reqver" ]; then echo "用法：agsbx downs <版本号>，例如 agsbx downs v1.11.0（升级到最新请用 agsbx ups）"; exit 1; fi
curver=$("$HOME/agsbx/sing-box" version 2>/dev/null | awk '/version/{print $NF}')
if [ -n "$reqver" ] && [ -n "$curver" ]; then
  rel=$(vercmp "$reqver" "$curver")
  if [ "$1" = "ups" ] && [ "$rel" = "lt" ]; then echo "错误：目标版本 ${reqver#v} 低于当前运行的 v${curver}，这是降级。请改用：agsbx downs ${reqver}"; exit 1; fi
  if [ "$1" = "downs" ] && [ "$rel" = "gt" ]; then echo "错误：目标版本 ${reqver#v} 高于当前运行的 v${curver}，这是升级。请改用：agsbx ups ${reqver}"; exit 1; fi
fi
upsingbox "$reqver" || exit 1
cip
exit $?
elif [ "$1" = "upm" ] || [ "$1" = "upmita" ]; then
reqver="$2"
if [ ! -f "$HOME/agsbx/mita_managed" ]; then
  echo "Mita：不属于 Airgosbx 管理，已拒绝升级。"; exit 1
fi
validate_mita_platform || exit 1
curver=$(mita_installed_version)
if [ -n "$reqver" ] && [ -n "$curver" ]; then
  rel=$(vercmp "$reqver" "$curver")
  if [ "$rel" = "lt" ]; then
    echo "错误：目标版本 ${reqver#v} 低于当前已安装的 v${curver}；upm 仅用于升级或重装同版本。"
    exit 1
  fi
fi
mita_was_enabled=no; systemctl is-enabled --quiet mita 2>/dev/null && mita_was_enabled=yes
mita_was_daemon=no; systemctl is-active --quiet mita 2>/dev/null && mita_was_daemon=yes
mita_was_running=no; mita_was_idle=no
if [ "$mita_was_daemon" = yes ] && command -v mita >/dev/null 2>&1; then
  mita_pre_status=$(mita status 2>&1)
  if printf '%s' "$mita_pre_status" | grep -q 'RUNNING'; then
    mita_was_running=yes
  else
    mita_was_idle=yes
  fi
fi
upm_backup_dir=$(mktemp -d "$HOME/agsbx/.agsbx-upm-backup.XXXXXX") || { echo "错误：无法创建 Mita 升级前恢复备份目录。"; exit 1; }
chmod 700 "$upm_backup_dir" || { rm -rf -- "$upm_backup_dir"; exit 1; }
if [ -f /etc/mita/server.conf.pb ]; then
  cp -a -- /etc/mita/server.conf.pb "$upm_backup_dir/server.conf.pb" || { rm -rf -- "$upm_backup_dir"; echo "错误：无法备份 /etc/mita/server.conf.pb。"; exit 1; }
fi
if [ -f "$HOME/agsbx/mita.json" ]; then
  cp -a -- "$HOME/agsbx/mita.json" "$upm_backup_dir/mita.json" || { rm -rf -- "$upm_backup_dir"; echo "错误：无法备份 $HOME/agsbx/mita.json。"; exit 1; }
fi
mita_had_secondary_dep=no
if mita_secondary_dependency_owned; then
  mita_had_secondary_dep=yes
  cp -a -- /etc/systemd/system/mita.service.d/agsbx-secondary.conf "$upm_backup_dir/agsbx-secondary.conf" || { rm -rf -- "$upm_backup_dir"; echo "错误：无法备份 Mita 二级出站依赖文件。"; exit 1; }
fi
atomic_text_file "$upm_backup_dir/state.txt" "$(printf 'old_version=%s\nwas_enabled=%s\nwas_daemon=%s\nwas_running=%s\nwas_idle=%s\nhad_secondary_dep=%s' "${curver:-unknown}" "$mita_was_enabled" "$mita_was_daemon" "$mita_was_running" "$mita_was_idle" "$mita_had_secondary_dep")" \
  || { rm -rf -- "$upm_backup_dir"; echo "错误：无法写入 Mita 升级前状态快照。"; exit 1; }
upm_fail(){
  echo "错误：$1"
  echo "提示：升级前备份与状态快照已保留在：$upm_backup_dir（包含 state.txt 与原配置备份，可供核查或恢复）。"
  exit 1
}
upmita "$reqver" || upm_fail "Mita 安装或升级未完成。"
newver=$(mita_installed_version)
if [ -z "$newver" ] || { [ -n "$upmita_target_version" ] && [ "$newver" != "$upmita_target_version" ]; }; then
  upm_fail "升级后实际检测版本为 ${newver:-未知}，与目标版本 v${upmita_target_version:-未知} 不一致。"
fi
if [ -n "$curver" ] && [ "$(vercmp "$newver" "$curver")" = lt ]; then
  upm_fail "升级后检测到版本回退（v${curver} -> v${newver}）。"
fi
if [ "$mita_had_secondary_dep" = yes ] && ! mita_secondary_dependency_owned; then
  configure_mita_secondary_dependency bridge || upm_fail "升级后恢复 Mita 二级出站 systemd 依赖失败。"
fi
if [ "$mita_was_enabled" = yes ]; then
  systemctl enable mita >/dev/null 2>&1 && systemctl is-enabled --quiet mita 2>/dev/null \
    || upm_fail "升级后未能恢复 Mita 开机自启状态（enabled）。"
else
  systemctl disable mita >/dev/null 2>&1 || true
  if systemctl is-enabled --quiet mita 2>/dev/null; then
    upm_fail "升级后未能恢复 Mita 非自启状态（disabled）。"
  fi
fi
if [ "$mita_was_running" = yes ]; then
  if [ -s "$HOME/agsbx/mita.json" ]; then
    secondary_ensure_bridge mita || upm_fail "升级后 Mita 二级出站桥接未就绪。"
  fi
  systemctl start mita >/dev/null 2>&1 && wait_mita_daemon || upm_fail "升级后 Mita daemon 未就绪。"
  if [ ! -s /etc/mita/server.conf.pb ]; then
    if [ -s "$HOME/agsbx/mita.json" ]; then
      mita_apply_config_file "$HOME/agsbx/mita.json" >/dev/null 2>&1 || upm_fail "升级后恢复 Mita 配置失败。"
    elif [ -f "$upm_backup_dir/server.conf.pb" ]; then
      cp -a -- "$upm_backup_dir/server.conf.pb" /etc/mita/server.conf.pb || upm_fail "升级后无法恢复原 server.conf.pb。"
    fi
  fi
  if ! mita status 2>/dev/null | grep -q 'RUNNING'; then
    mita start >/dev/null 2>&1 && wait_mita_running || upm_fail "升级后 Mieru 代理未能恢复 RUNNING 状态。"
  fi
  if [ -s "$HOME/agsbx/mita.json" ]; then
    mita_verify_runtime_listeners || upm_fail "升级后 Mieru 监听验收未通过（PID/端口/协议族），请运行 mita describe config 检查。"
    export_mieru_traffic_pattern || upm_fail "升级后 Mieru Traffic Pattern 导出失败。"
  fi
elif [ "$mita_was_idle" = yes ]; then
  systemctl start mita >/dev/null 2>&1 && wait_mita_daemon || upm_fail "升级后未能恢复 Mita daemon 在线状态（原为 daemon 在线 / 代理 IDLE）。"
  if [ ! -s /etc/mita/server.conf.pb ]; then
    if [ -s "$HOME/agsbx/mita.json" ]; then
      mita_apply_config_file "$HOME/agsbx/mita.json" >/dev/null 2>&1 || upm_fail "升级后恢复 IDLE 状态配置失败。"
    elif [ -f "$upm_backup_dir/server.conf.pb" ]; then
      cp -a -- "$upm_backup_dir/server.conf.pb" /etc/mita/server.conf.pb || upm_fail "升级后无法恢复原 server.conf.pb。"
    fi
  fi
  if mita status 2>/dev/null | grep -q 'RUNNING'; then
    mita stop >/dev/null 2>&1 || upm_fail "升级后 Mieru 代理被自动拉起，但无法停止回原 IDLE 状态。"
  fi
  if ! systemctl is-active --quiet mita 2>/dev/null || mita status 2>/dev/null | grep -q 'RUNNING'; then
    upm_fail "升级后未能验证恢复为 daemon 在线且代理 IDLE 状态。"
  fi
else
  if systemctl is-active --quiet mita 2>/dev/null; then
    command -v mita >/dev/null 2>&1 && mita stop >/dev/null 2>&1 || true
    systemctl stop mita >/dev/null 2>&1 || upm_fail "升级后无法恢复停止 Mita daemon。"
  fi
  if systemctl is-active --quiet mita 2>/dev/null; then
    upm_fail "升级后未能验证 Mita daemon 保持停止状态。"
  fi
fi
rm -rf -- "$upm_backup_dir"
echo "Mita 升级与状态验收完成 ✓（v${curver:-未安装} -> v${newver}；enabled=${mita_was_enabled}，daemon=${mita_was_daemon}，proxy=$(if [ "$mita_was_running" = yes ]; then printf RUNNING; elif [ "$mita_was_idle" = yes ]; then printf IDLE; else printf STOPPED; fi)）"
cip
exit $?
elif [ "$1" = "status" ] || [ "$1" = "stats" ] || [ "$1" = "top" ]; then
showstats
exit
elif [ "$1" = "res" ]; then
res_failed=0
res_argo_migration_ok=yes
res_sub_migration_ok=yes
res_sb_ok=yes
res_xray_ok=yes
res_caddy_ok=yes
res_argo_ok=yes
res_sub_ok=yes
argo_temp_domain_changed=no
old_argo_temp_domain=''
new_argo_temp_domain=''
migrate_argo_persistent_startup || { res_argo_migration_ok=no; res_failed=1; }
migrate_subscription_persistent_startup || { res_sub_migration_ok=no; res_failed=1; }
for component in sing-box xray caddy; do
  case "$component" in xray) cfg=xr.json; target=xray ;; sing-box) cfg=sb.json; target=sb ;; caddy) cfg=Caddyfile; target=caddy ;; esac
  [ -s "$HOME/agsbx/$cfg" ] || continue
  if ! kctl restart "$target"; then
    res_failed=1
    case "$component" in
      sing-box) res_sb_ok=no ;;
      xray) res_xray_ok=no ;;
      caddy) res_caddy_ok=no ;;
    esac
  fi
done
# 先重启 Argo 并确认临时隧道新域名，以便后续按需同步刷新分享内容与订阅。
if [ "$argo_persistent_mode" != none ]; then
  argo_dep_core=$(argo_origin_core 2>/dev/null || true)
  argo_dep_ready=no
  case "$argo_dep_core" in
    xray) [ "$res_xray_ok" = yes ] && argo_dep_ready=yes ;;
    sing-box) [ "$res_sb_ok" = yes ] && argo_dep_ready=yes ;;
    *) [ "$res_sb_ok" = yes ] && [ "$res_xray_ok" = yes ] && argo_dep_ready=yes ;;
  esac
  if [ "$res_argo_migration_ok" = yes ] && [ "$argo_dep_ready" = yes ]; then
    if [ "$argo_persistent_mode" = temporary ]; then
      old_argo_temp_domain=$(argo_extract_temp_domain 2>/dev/null || true)
    fi
    argo_restart_epoch=$(date +%s 2>/dev/null || true)
    if ! stop_managed_service cloudflared || ! rep_restore_argo_runtime; then
      res_argo_ok=no
      res_failed=1
    elif [ "$argo_persistent_mode" = temporary ]; then
      argo_deadline=$((SECONDS + 15))
      while :; do
        new_argo_temp_domain=$(argo_extract_temp_domain "$argo_restart_epoch" 2>/dev/null || true)
        [ -n "$new_argo_temp_domain" ] && break
        agsbx_component_running cloudflared || break
        [ "$SECONDS" -lt "$argo_deadline" ] || break
        agsbx_poll_sleep 0.4
      done
      if [ -n "$new_argo_temp_domain" ]; then
        argo_active_temp_domain="$new_argo_temp_domain"
        echo "临时 Argo 隧道已建立并分配域名：$new_argo_temp_domain（端到端连通性仍需客户端实测）。"
        if [ "$new_argo_temp_domain" != "$old_argo_temp_domain" ] \
          || { [ -s "$HOME/agsbx/jh.txt" ] && ! grep -Fq "$new_argo_temp_domain" "$HOME/agsbx/jh.txt" 2>/dev/null; }; then
          argo_temp_domain_changed=yes
        fi
      else
        echo "错误：临时 Argo 进程已启动，但在 15 秒内未获取到新的 trycloudflare.com 域名。"
        res_argo_ok=no
        res_failed=1
      fi
    fi
  else
    res_argo_ok=no
    res_failed=1
  fi
fi
# HTTPS 订阅恢复仅依赖实际承载 sub-https-proxy 的 TLS 核心与订阅自身状态，不被无关组件失败牵连。
sub_dep_core=$(subscription_tls_core 2>/dev/null || true)
sub_dep_ready=no
case "$sub_dep_core" in
  xray) [ "$res_xray_ok" = yes ] && sub_dep_ready=yes ;;
  sing-box) [ "$res_sb_ok" = yes ] && sub_dep_ready=yes ;;
  *)
    if [ "${subscription_persistent_present:-no}" != yes ]; then
      sub_dep_ready=yes
    elif [ "$res_sb_ok" = yes ] && [ "$res_xray_ok" = yes ]; then
      sub_dep_ready=yes
    fi ;;
esac
if [ "$argo_temp_domain_changed" = yes ]; then
  res_refresh_tmp=$(mktemp) || { res_sub_ok=no; res_failed=1; }
  if [ -n "${res_refresh_tmp:-}" ]; then
    if [ "$res_sub_migration_ok" != yes ] || { [ "${subscription_persistent_present:-no}" = yes ] && [ "$sub_dep_ready" != yes ]; }; then
      echo "提示：临时 Argo 域名已变更，但订阅依赖核心或状态未就绪，仅更新本地聚合文件并保持订阅关闭。"
      res_sub_ok=no; res_failed=1
      if ! cip refresh-local > "$res_refresh_tmp" 2>&1; then
        grep -E '错误|警告' "$res_refresh_tmp" || tail -n 10 "$res_refresh_tmp"
        res_failed=1
      fi
    else
      if ! cip refresh > "$res_refresh_tmp" 2>&1; then
        grep -E '错误|警告' "$res_refresh_tmp" || tail -n 10 "$res_refresh_tmp"
        res_sub_ok=no; res_failed=1
      else
        echo "临时 Argo 域名已变更，已同步更新分享内容与订阅。"
      fi
    fi
    rm -f -- "$res_refresh_tmp"
  fi
elif [ "$res_sub_migration_ok" = yes ] && [ "$sub_dep_ready" = yes ]; then
  restart_managed_subscription_http || { res_sub_ok=no; res_failed=1; }
elif [ "${subscription_persistent_present:-no}" = yes ]; then
  echo "错误：承载订阅 TLS 的核心（${sub_dep_core:-未知}）或订阅状态未就绪，订阅保持关闭。"
  res_sub_ok=no
  res_failed=1
fi
if [ "$res_failed" != 0 ]; then
  echo "重启未全部完成（sing-box=$res_sb_ok, xray=$res_xray_ok, caddy=$res_caddy_ok, argo=$res_argo_ok, subscription=$res_sub_ok），请检查上方错误。"
  exit 1
fi
migrate_certificate_jobs || exit 1
echo "所有已配置组件均已重启。"
cip
exit $?
elif [ "$1" = "update" ]; then
install_script_shortcut update || exit 1
echo "脚本已更新；配置与运行内核保持原样。"
show_secondary_dns_policy_status
exit 0
elif [ "$1" = "start" ] || [ "$1" = "stop" ] || [ "$1" = "restart" ] || [ "$1" = "reload" ]; then
# 内核生命周期：agsbx <动作> [内核]，内核省略=all；已配置 Naive 时按依赖顺序一并处理 Caddy，Mita 仍显式操作。
action="$1"; target="${2:-all}"
case "$target" in
  all)
    lifecycle_failed=0
    if [ "$action" = stop ]; then lifecycle_order="caddy xray sb"; else lifecycle_order="sb xray caddy"; fi
    for target in $lifecycle_order; do
      case "$target" in xray) cfg=xr.json ;; sb) cfg=sb.json ;; caddy) cfg=Caddyfile ;; esac
      [ -s "$HOME/agsbx/$cfg" ] || continue
      kctl "$action" "$target" || lifecycle_failed=1
    done
    exit "$lifecycle_failed"
    ;;
  xray|x)      kctl "$action" xray ;;
  sb|sing-box) kctl "$action" sb ;;
  caddy)       kctl "$action" caddy ;;
  mita|mieru)  mitactl "$action" ;;
  *)           echo "未知内核：$target（可选 xray｜sb｜caddy｜mita｜all，省略=all）"; exit 1 ;;
esac
exit
fi
#============================================================
# [第12段] 脚本主入口流程决策段 (最尾部逻辑控制区)
#------------------------------------------------------------
# 🎯 架构说明:
# - 本段为脚本的物理大门。校验系统当前是否已安装 agsbx，如果未安装则校验协议变量合法性后拉起 ins() 安装编排；如果已存在安装，则进入交互式节点状态卡片。
# - 关联性: 必须置于脚本最尾部，以确保其调用前面所有段落声明的工具函数与安装函数时已由 Shell 完全预加载完毕。
#============================================================
if [ "$rep_mode" = yes ] || ! agsbx_installed; then
if [ "$rep_mode" != yes ]; then
  validate_deployment_inputs || exit 1
  preflight_service_slots || exit 1
  show_deps_check deploy
  ensure_deps || exit 1
  prepare_secondary_proxy || exit 1
  apply_requested_ip_policy || exit 1
fi

# WARP 对端 (engage.cloudflareclient.com) 出口协议栈选择：
# 默认优先 IPv4 外层封装；ipv=6 或 ipv="6;4" 时优先 IPv6，对应栈不可用才回退另一栈。
# 此前无条件优先 IPv6 对端，叠加未设 MTU，是 warp=s6x6 等内层 IPv6 模式"连接不通畅"的主要诱因。
# 仅探测基本公网地址供 WARP 外层协议栈选择，避免部署前阻塞于第三方地理 API。
v4v6 basic
warp_outer_first="$ip_policy_preferred_family"
if { [ "$warp_outer_first" = 6 ] && [ -n "$v6" ]; } || { [ -z "$v4" ] && [ -n "$v6" ]; }; then
  sendip="2606:4700:d0::a29f:c001"
  xendip="[2606:4700:d0::a29f:c001]"
else
  sendip="162.159.192.1"
  xendip="162.159.192.1"
fi
echo "开始准备本次 Airgosbx 部署……"
show_vps_info deploy
ins || { echo "Airgosbx 安装编排失败。"; exit 1; }
cip publish || { echo "Airgosbx 节点与订阅生成失败。"; exit 1; }
if ! verify_install_required_components yes; then
  echo "Airgosbx 必需组件检查失败，安装未完成。"
  exit 1
fi
rep_commit_transaction || exit 1
printf '\n%s\n' "${C_GREEN}${C_BOLD}Airgosbx 必需组件的本地启动检查通过；客户端连通性仍需确认。${C_RESET}"
showmode
else
printf '\n%s\n' "${C_GREEN}${C_BOLD}Airgosbx 脚本已安装${C_RESET}"
airgosbxstatus
showmode
exit
fi

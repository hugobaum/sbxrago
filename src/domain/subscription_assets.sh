# Airgosbx dev2 — L4A Subscription Asset & Offline Boot-Helper Closure (P5/S5.1)
# Pure asset generator with zero runtime dependency on app/releases/ or dev2 source tree.
# Generates:
# - Browser subscription unlock page ($HOME/websbx/index.html) compatible with plain-v1 & aes-v1
# - BusyBox httpd.conf for closed (pending), aes-v1 (loopback-only), and plain-v1 (loopback-only)
# - Clean-environment CGI wrapper ($HOME/websbx/cgi-bin/sub)
# - Self-contained CGI handler (sub/gateway.sh) with fail-closed 503 on pending/drift
# - Self-contained offline boot helper (sub/http-start.sh) surviving app/releases/ pruning

[ -n "${_AGSBX_MOD_DOMAIN_SUB_ASSETS_LOADED:-}" ] && return 0
_AGSBX_MOD_DOMAIN_SUB_ASSETS_LOADED=1

# Validate that a path embedded into generated shell scripts is safe and contains no quotes/metachars
_agsbx_sub_assets_safe_path() {
  local p="${1:-}"
  agsbx_fs_is_safe_abs_path "$p" || return 1
  case "$p" in
    *"'"*|*'"'*|*'`'*|*'$'*|*\\*|*';'*|*'|'*|*'&'*|*'<'*|*'>'*|*' '*|*$'\t'*)
      return 1
      ;;
  esac
  return 0
}

# Resolve portable Bash binary path for CGI wrapper & standalone boot helper
_agsbx_sub_assets_bash_bin() {
  if [ -x '/bin/bash' ] && [ ! -d '/bin/bash' ]; then
    printf '/bin/bash\n'
  elif [ -x '/usr/bin/bash' ] && [ ! -d '/usr/bin/bash' ]; then
    printf '/usr/bin/bash\n'
  else
    command -v bash 2>/dev/null || printf '/bin/bash\n'
  fi
}

# --- 1. Browser Subscription Unlock Page (v1-compatible plain-v1 & aes-v1) ---
# Args: $1=auth_mode (yes|no), $2=cipher_format (aes-v1|plain-v1)
agsbx_sub_assets_browser_page() {
  local auth_mode="${1:-yes}"
  local cipher_fmt="${2:-aes-v1}"

  case "$auth_mode:$cipher_fmt" in
    yes:aes-v1|no:plain-v1) ;;
    *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac

  cat <<EOF_HTML_HEAD
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'">
<title>Airgosbx 订阅查看</title>
<style>
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#ffffff;--fg:#1c2430;--muted:#5b6778;--line:#d9e0e8;--accent:#2357b8;--err:#b42318;--ok:#127a46}
@media(prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1a2029;--fg:#e8edf5;--muted:#9aa6b8;--line:#2d3645;--accent:#5e97ff;--err:#f97066;--ok:#32d583}}
*{box-sizing:border-box}
body{margin:0;padding:24px 16px;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--fg)}
.wrap{max-width:780px;margin:0 auto;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:24px}
h1{margin:0 0 8px;font-size:20px}
p.hint{margin:0 0 18px;color:var(--muted);font-size:14px}
.row{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px}
input[type=password]{flex:1;min-width:220px;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:transparent;color:var(--fg);font:14px monospace}
button{padding:10px 16px;border:1px solid var(--accent);border-radius:8px;background:var(--accent);color:#fff;font-weight:600;cursor:pointer}
button.sec{background:transparent;color:var(--accent)}
button:disabled{opacity:.55;cursor:not-allowed}
.status{min-height:22px;margin:8px 0 14px;font-size:14px;color:var(--muted)}
.status.err{color:var(--err)}
.status.ok{color:var(--ok)}
textarea{width:100%;min-height:280px;padding:12px;border:1px solid var(--line);border-radius:8px;background:transparent;color:var(--fg);font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;resize:vertical}
.hidden{display:none}
</style>
</head>
<body data-protected="${auth_mode}" data-cipher="${cipher_fmt}">
<main class="wrap">
  <h1>Airgosbx 订阅内容</h1>
  <p class="hint" id="hint"></p>
  <form id="auth-form" class="row hidden" autocomplete="off">
    <input id="pass" type="password" minlength="16" maxlength="128" placeholder="请输入订阅密码 (16-128 位)" required>
    <button type="submit" id="unlock-btn">验证并加载</button>
  </form>
  <div id="status" class="status"></div>
  <div id="actions" class="row hidden">
    <button type="button" id="copy-btn">复制全部</button>
    <button type="button" class="sec" id="dl-btn">下载文件</button>
  </div>
  <textarea id="out" class="hidden" readonly spellcheck="false"></textarea>
</main>
<script>
(function(){
  var body=document.body;
  var protectedMode=body.getAttribute("data-protected")==="yes";
  var cipherFormat=body.getAttribute("data-cipher")||"plain-v1";
  var hintEl=document.getElementById("hint");
  var formEl=document.getElementById("auth-form");
  var passEl=document.getElementById("pass");
  var btnEl=document.getElementById("unlock-btn");
  var statusEl=document.getElementById("status");
  var actionsEl=document.getElementById("actions");
  var copyBtn=document.getElementById("copy-btn");
  var dlBtn=document.getElementById("dl-btn");
  var outEl=document.getElementById("out");
  var rawHash=(location.hash||"").replace(/^#/,"").replace(/^\/+/,"");
  var targetPattern=/^[A-Za-z0-9_-]{16,128}\/(jhsub\.txt|clmi\.yaml)$/;
  var passPattern=/^[A-Za-z0-9._~-]{16,128}$/;

  function setStatus(msg,kind){
    statusEl.textContent=msg;
    statusEl.className="status"+(kind?" "+kind:"");
  }
  function showPayload(text){
    outEl.value=text;
    outEl.classList.remove("hidden");
    actionsEl.classList.remove("hidden");
  }
  function currentFileName(){
    var idx=rawHash.lastIndexOf("/");
    return idx>=0?rawHash.slice(idx+1):"jhsub.txt";
  }

  if(!targetPattern.test(rawHash)){
    hintEl.textContent="链接格式无效：请使用脚本生成的完整订阅链接（包含 #token/jhsub.txt 或 #token/clmi.yaml）。";
    setStatus("未找到有效的订阅目标路径。","err");
    return;
  }

  copyBtn.addEventListener("click",function(){
    if(!outEl.value){return;}
    if(navigator.clipboard&&navigator.clipboard.writeText){
      navigator.clipboard.writeText(outEl.value).then(function(){
        setStatus("已复制到剪贴板。","ok");
      },function(){
        outEl.select();
        setStatus("自动复制失败，已全选内容，请手动复制。","err");
      });
    }else{
      outEl.select();
      setStatus("已全选内容，请手动复制。","ok");
    }
  });

  dlBtn.addEventListener("click",function(){
    if(!outEl.value){return;}
    var blob=new Blob([outEl.value],{type:"text/plain;charset=utf-8"});
    var url=URL.createObjectURL(blob);
    var a=document.createElement("a");
    a.href=url;
    a.download=currentFileName();
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function(){URL.revokeObjectURL(url);},1000);
  });

  if(!protectedMode){
    hintEl.textContent="当前订阅为兼容明文模式 ("+cipherFormat+")，正在加载内容。";
    setStatus("正在加载订阅内容…","");
    fetch("/cgi-bin/sub/"+rawHash,{method:"GET",credentials:"omit",redirect:"error",referrerPolicy:"no-referrer",cache:"no-store"})
      .then(function(res){
        if(res.status===503){throw new Error("订阅服务正在切换或暂时关闭 (503)，请稍后重试。");}
        if(!res.ok){throw new Error("加载失败 (HTTP "+res.status+")。");}
        return res.text();
      })
      .then(function(txt){
        showPayload(txt);
        setStatus("订阅加载成功。","ok");
      })
      .catch(function(err){
        setStatus(err&&err.message?err.message:"加载订阅失败。","err");
      });
    return;
  }

  hintEl.textContent="当前订阅已启用密码保护 ("+cipherFormat+")。密码仅通过 HTTPS POST 正文校验，不会写入网址。";
  formEl.classList.remove("hidden");
  formEl.addEventListener("submit",function(ev){
    ev.preventDefault();
    var pwd=passEl.value||"";
    if(!passPattern.test(pwd)){
      setStatus("密码格式无效：需为 16-128 位 [A-Za-z0-9._~-]。","err");
      return;
    }
    btnEl.disabled=true;
    setStatus("正在验证密码…","");
    fetch("/cgi-bin/sub/"+rawHash,{
      method:"POST",
      redirect:"error",
      credentials:"omit",
      referrerPolicy:"no-referrer",
      cache:"no-store",
      headers:{"Content-Type":"text/plain; charset=UTF-8"},
      body:pwd
    }).then(function(res){
      if(res.status===403){throw new Error("密码错误或已失效 (403)。");}
      if(res.status===400){throw new Error("密码长度或格式不符合要求 (400)。");}
      if(res.status===503){throw new Error("订阅正在更新或一致性校验未通过，服务保持关闭 (503)。");}
      if(res.status===404){throw new Error("订阅路径不存在或已轮换 (404)。");}
      if(!res.ok){throw new Error("验证失败 (HTTP "+res.status+")。");}
      return res.text();
    }).then(function(txt){
      passEl.value="";
      showPayload(txt);
      setStatus("验证通过，已加载订阅内容。","ok");
    }).catch(function(err){
      outEl.value="";
      outEl.classList.add("hidden");
      actionsEl.classList.add("hidden");
      setStatus(err&&err.message?err.message:"验证失败。","err");
    }).then(function(){
      btnEl.disabled=false;
    });
  });
})();
</script>
</body>
</html>
EOF_HTML_HEAD
  return 0
}

# --- 2. BusyBox httpd.conf Generator ---
# Args: $1=state (closed | aes-v1 | plain-v1), $2=out_var
_agsbx_sub_assets_httpd_conf_into() {
  case "${1:-closed}" in
    closed)
      printf -v "$2" '# AIRGOSBX_SUBSCRIPTION_CLOSED_PENDING\nD:*\n'
      ;;
    aes-v1)
      printf -v "$2" '# AIRGOSBX_SUBSCRIPTION_CIPHER_V1\nA:127.0.0.1\nD:*\n'
      ;;
    plain-v1)
      printf -v "$2" '# AIRGOSBX_SUBSCRIPTION_AUTH_DISABLED\nA:127.0.0.1\nD:*\n'
      ;;
    *)
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
  return 0
}

# Args: $1=state (closed | aes-v1 | plain-v1)
agsbx_sub_assets_httpd_conf() {
  local _hc_out=''
  _agsbx_sub_assets_httpd_conf_into "${1:-closed}" _hc_out || return $?
  printf '%s' "$_hc_out"
  return 0
}

# --- 3. Clean-Environment CGI Wrapper ($HOME/websbx/cgi-bin/sub) ---
# Args: $1=gateway_script_path
agsbx_sub_assets_cgi_wrapper() {
  local gateway_path="${1:-${AGSBX_FILE_SUB_GATEWAY:-}}"
  local bash_bin=''

  _agsbx_sub_assets_safe_path "$gateway_path" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  bash_bin=$(_agsbx_sub_assets_bash_bin)
  _agsbx_sub_assets_safe_path "$bash_bin" || bash_bin='/bin/bash'

  cat <<EOF_CGI_WRAP
#!/bin/sh
# AIRGOSBX_SUBSCRIPTION_CGI_WRAPPER_V2
unset BASH_ENV ENV CDPATH IFS
exec env -i \\
  PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \\
  REQUEST_METHOD="\${REQUEST_METHOD:-}" \\
  PATH_INFO="\${PATH_INFO:-}" \\
  CONTENT_TYPE="\${CONTENT_TYPE:-}" \\
  CONTENT_LENGTH="\${CONTENT_LENGTH:-}" \\
  SCRIPT_NAME="\${SCRIPT_NAME:-}" \\
  '${bash_bin}' --noprofile --norc '${gateway_path}'
EOF_CGI_WRAP
  return 0
}

# --- 4. Self-Contained CGI Handler (sub/gateway.sh) ---
# Zero runtime sourcing from app/releases/ or src/. Strictly fail-closed (503) on pending,
# missing fields, generation mismatch, digest mismatch, or symlink/permission violation.
# Args: $1=sub_dir, $2=secrets_dir, $3=websbx_dir
agsbx_sub_assets_gateway_handler() {
  local sub_dir="${1:-${AGSBX_DIR_SUB:-}}"
  local secrets_dir="${2:-${AGSBX_DIR_SECRETS:-}}"
  local websbx_dir="${3:-${AGSBX_WEBSBX_DIR:-}}"
  local bash_bin=''

  _agsbx_sub_assets_safe_path "$sub_dir" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  _agsbx_sub_assets_safe_path "$secrets_dir" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  _agsbx_sub_assets_safe_path "$websbx_dir" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  bash_bin=$(_agsbx_sub_assets_bash_bin)
  _agsbx_sub_assets_safe_path "$bash_bin" || bash_bin='/bin/bash'

  printf '#!%s\n' "$bash_bin"
  printf '# AIRGOSBX_SUBSCRIPTION_GATEWAY_V2\n'
  printf "SUB_DIR='%s'\n" "$sub_dir"
  printf "SECRETS_DIR='%s'\n" "$secrets_dir"
  printf "WEBSBX_DIR='%s'\n" "$websbx_dir"

  cat <<'EOF_GW_BODY'
umask 077
unset BASH_ENV ENV CDPATH

GW_STAT_STYLE=''
GW_SHA_TOOL=''

gw_send_err() {
  local status_line="${1:-503 Service Unavailable}"
  local msg="${2:-service unavailable}"
  local body_len=0
  body_len=$(( ${#msg} + 1 ))
  printf 'Status: %s\r\n' "$status_line"
  printf 'Content-Type: text/plain; charset=utf-8\r\n'
  printf 'Cache-Control: no-store\r\n'
  printf 'X-Content-Type-Options: nosniff\r\n'
  printf 'Content-Length: %s\r\n' "$body_len"
  printf '\r\n'
  printf '%s\n' "$msg"
  exit 0
}

gw_sha256_file_into() {
  local LC_ALL=C
  local _f="${1:-}" _out_var="${2:-}"
  local _raw='' _out=''
  local _re_sha='^[0-9a-f]{64}$'
  [ -f "$_f" ] && [ -r "$_f" ] || return 1
  [ "$_f" = /proc/self/fd/7 ] || [ ! -L "$_f" ] || return 1
  if [ -z "$GW_SHA_TOOL" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      GW_SHA_TOOL='sha256sum'
    elif command -v shasum >/dev/null 2>&1; then
      GW_SHA_TOOL='shasum'
    else
      return 1
    fi
  fi
  if [ "$GW_SHA_TOOL" = 'sha256sum' ]; then
    _raw=$(sha256sum -- "$_f" 2>/dev/null) || return 1
  else
    _raw=$(shasum -a 256 -- "$_f" 2>/dev/null) || return 1
  fi
  _out="${_raw%%[[:space:]]*}"
  case "$_out" in
    *[A-Z]*) _out=$(printf '%s' "$_out" | LC_ALL=C tr 'A-Z' 'a-z') ;;
  esac
  [[ "$_out" =~ $_re_sha ]] || return 1
  printf -v "$_out_var" '%s' "$_out"
  return 0
}

gw_sha256_pair_into() {
  local LC_ALL=C
  local _f1="${1:-}" _f2="${2:-}" _v1="${3:-}" _v2="${4:-}"
  local _raw='' _l1='' _l2='' _h1='' _h2=''
  local _re_sha='^[0-9a-f]{64}$'
  [ -f "$_f1" ] && [ -r "$_f1" ] && [ -f "$_f2" ] && [ -r "$_f2" ] || return 1
  [ "$_f1" = /proc/self/fd/7 ] || [ ! -L "$_f1" ] || return 1
  [ ! -L "$_f2" ] || return 1
  if [ -z "$GW_SHA_TOOL" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      GW_SHA_TOOL='sha256sum'
    elif command -v shasum >/dev/null 2>&1; then
      GW_SHA_TOOL='shasum'
    else
      return 1
    fi
  fi
  if [ "$GW_SHA_TOOL" = 'sha256sum' ]; then
    _raw=$(sha256sum -- "$_f1" "$_f2" 2>/dev/null) || return 1
  else
    _raw=$(shasum -a 256 -- "$_f1" "$_f2" 2>/dev/null) || return 1
  fi
  {
    IFS= read -r _l1 || return 1
    IFS= read -r _l2 || return 1
  } <<EOF_GW_SHA_PAIR
$_raw
EOF_GW_SHA_PAIR
  _h1="${_l1%%[[:space:]]*}"
  _h2="${_l2%%[[:space:]]*}"
  case "$_h1" in *[A-Z]*) _h1=$(printf '%s' "$_h1" | LC_ALL=C tr 'A-Z' 'a-z') ;; esac
  case "$_h2" in *[A-Z]*) _h2=$(printf '%s' "$_h2" | LC_ALL=C tr 'A-Z' 'a-z') ;; esac
  [[ "$_h1" =~ $_re_sha ]] && [[ "$_h2" =~ $_re_sha ]] || return 1
  printf -v "$_v1" '%s' "$_h1"
  printf -v "$_v2" '%s' "$_h2"
  return 0
}

gw_sha256_str_into() {
  local LC_ALL=C
  local _s="${1:-}" _out_var="${2:-}"
  local _raw='' _out=''
  local _re_sha='^[0-9a-f]{64}$'
  if [ -z "$GW_SHA_TOOL" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      GW_SHA_TOOL='sha256sum'
    elif command -v shasum >/dev/null 2>&1; then
      GW_SHA_TOOL='shasum'
    else
      return 1
    fi
  fi
  if [ "$GW_SHA_TOOL" = 'sha256sum' ]; then
    _raw=$(printf '%s' "$_s" | sha256sum 2>/dev/null) || return 1
  else
    _raw=$(printf '%s' "$_s" | shasum -a 256 2>/dev/null) || return 1
  fi
  _out="${_raw%%[[:space:]]*}"
  case "$_out" in
    *[A-Z]*) _out=$(printf '%s' "$_out" | LC_ALL=C tr 'A-Z' 'a-z') ;;
  esac
  [[ "$_out" =~ $_re_sha ]] || return 1
  printf -v "$_out_var" '%s' "$_out"
  return 0
}

gw_stat_batch_into() {
  local _out_var="$1"
  shift || return 1
  local _res=''
  if [ -z "$GW_STAT_STYLE" ] || [ "$GW_STAT_STYLE" = 'gnu' ]; then
    if _res=$(stat -c '%u %a' -- "$@" 2>/dev/null); then
      GW_STAT_STYLE='gnu'
      printf -v "$_out_var" '%s' "$_res"
      return 0
    fi
    [ "$GW_STAT_STYLE" != 'gnu' ] || return 1
  fi
  if _res=$(stat -f '%u %Lp' -- "$@" 2>/dev/null); then
    GW_STAT_STYLE='bsd'
    printf -v "$_out_var" '%s' "$_res"
    return 0
  fi
  return 1
}

# Batch ownership, non-symlink (full parent chain), type, and mode check.
# Args: "file|dir:yes|no:/abs/path" ...
gw_check_safe_batch() {
  local _spec='' _kind='' _rest='' _strict='' _p='' _parent=''
  local _paths=() _stricts=()
  local _stat_out='' _line='' _idx=0 _uid='' _perm=''
  local _re_num='^[0-9]+$'
  local _re_oct='^[0-7]{3,4}$'

  for _spec in "$@"; do
    _kind="${_spec%%:*}"
    _rest="${_spec#*:}"
    _strict="${_rest%%:*}"
    _p="${_rest#*:}"

    [ -n "$_p" ] && [ ! -L "$_p" ] || return 1
    _parent="${_p%/*}"
    while [ -n "$_parent" ]; do
      [ ! -L "$_parent" ] || return 1
      _parent="${_parent%/*}"
    done
    if [ "$_kind" = 'dir' ]; then
      [ -d "$_p" ] || return 1
    else
      [ -f "$_p" ] && [ ! -d "$_p" ] || return 1
    fi
    _paths+=( "$_p" )
    _stricts+=( "$_strict" )
  done
  [ "${#_paths[@]}" -gt 0 ] || return 0
  gw_stat_batch_into _stat_out "${_paths[@]}" || return 1
  while IFS= read -r _line || [ -n "$_line" ]; do
    [ "$_idx" -lt "${#_paths[@]}" ] || return 1
    _uid="${_line%% *}"
    _perm="${_line##* }"
    [[ "$_uid" =~ $_re_num ]] && [[ "$_perm" =~ $_re_oct ]] || return 1
    [ "$_uid" = '0' ] || return 1
    if [ "${_stricts[$_idx]}" = 'yes' ]; then
      [ $(( 8#$_perm & 077 )) -eq 0 ] || return 1
    else
      [ $(( 8#$_perm & 022 )) -eq 0 ] || return 1
    fi
    _idx=$(( _idx + 1 ))
  done <<EOF_GW_STAT
$_stat_out
EOF_GW_STAT
  [ "$_idx" -eq "${#_paths[@]}" ]
}

# Pure-Bash strict KV1 validator & reader (zero eval, zero source, zero external awk)
gw_kv_validate_and_read_into() {
  local LC_ALL=C || return 1
  local _f="${1:-}"
  local _req_schema="${2:-sub_config}"
  local _out_var="${3:-}"
  local _want="# AIRGOSBX_KV_V1 schema=${_req_schema} version=1"
  local _line='' _lineno=0 _k='' _v='' _seen='|' _buf=''
  local _re_k='^[a-z][a-z0-9_.]*$'

  [ -f "$_f" ] && [ ! -L "$_f" ] && [ -r "$_f" ] || return 1
  while IFS= read -r _line || [ -n "$_line" ]; do
    _lineno=$(( _lineno + 1 ))
    if [ "$_lineno" -eq 1 ]; then
      [ "$_line" = "$_want" ] || return 1
      continue
    fi
    [ -n "$_line" ] || return 1
    [[ "$_line" != *[[:cntrl:]]* ]] || return 1
    case "$_line" in
      *=*)
        _k="${_line%%=*}"
        _v="${_line#*=}"
        ;;
      *) return 1 ;;
    esac
    [[ "$_k" =~ $_re_k ]] || return 1
    case "$_seen" in
      *"|${_k}|"*) return 1 ;;
    esac
    _seen="${_seen}${_k}|"
    _buf="${_buf}${_k}=${_v}"$'\n'
  done < "$_f"
  [ "$_lineno" -ge 1 ] || return 1
  printf -v "$_out_var" '%s' "$_buf"
  return 0
}

gw_check_exact_open_httpd_conf() {
  local _f="${1:-}" _exp_l1="${2:-}"
  local _l1='' _l2='' _l3='' _l4=''
  {
    IFS= read -r _l1 || return 1
    IFS= read -r _l2 || return 1
    IFS= read -r _l3 || return 1
    if IFS= read -r _l4 || [ -n "$_l4" ]; then return 1; fi
  } < "$_f"
  [ "$_l1" = "$_exp_l1" ] && [ "$_l2" = 'A:127.0.0.1' ] && [ "$_l3" = 'D:*' ]
}

gw_send_file() {
  local fpath="${1:-}"
  local method="${2:-GET}"
  local hdr1="${3:-}"
  local hdr2="${4:-}"
  local already_pinned="${5:-no}"
  local fsize='' digest='' expected="$exp_pub_sha" current=''

  # Pin the inode before checking it. A rotation may replace the same token path
  # while a request is waiting for its POST body.
  if [ "$already_pinned" != 'yes' ]; then
    if [ ! -f "$fpath" ] || [ -L "$fpath" ] || [ ! -r "$fpath" ] || [ ! -s "$fpath" ]; then
      gw_send_err '503 Service Unavailable' 'subscription payload unavailable'
    fi
    [ "$method" != POST ] || expected="$exp_plain_sha"
    exec 7< "$fpath" || gw_send_err '503 Service Unavailable' 'payload unavailable'
    gw_sha256_file_into /proc/self/fd/7 digest || gw_send_err '503 Service Unavailable' 'payload unreadable'
    [ "$digest" = "$expected" ] || gw_send_err '503 Service Unavailable' 'payload changed'
  fi

  fsize=$(wc -c < /proc/self/fd/7 2>/dev/null) || gw_send_err '503 Service Unavailable' 'payload stat failed'
  fsize="${fsize//[[:space:]]/}"
  case "$fsize" in
    ''|*[!0-9]*|0) gw_send_err '503 Service Unavailable' 'payload size invalid' ;;
  esac

  gw_kv_validate_and_read_into "${SUB_DIR}/config.kv" sub_config current || gw_send_err '503 Service Unavailable' 'configuration changed'
  if [ "$current" != "$cfg_dump" ] || [ -e "${SUB_DIR}/pending.kv" ] || [ -L "${SUB_DIR}/pending.kv" ]; then
    gw_send_err '503 Service Unavailable' 'subscription update pending'
  fi
  printf 'Status: 200 OK\r\n'
  printf 'Content-Type: text/plain; charset=utf-8\r\n'
  printf 'Cache-Control: no-store\r\n'
  printf 'X-Content-Type-Options: nosniff\r\n'
  [ -z "$hdr1" ] || printf '%s\r\n' "$hdr1"
  [ -z "$hdr2" ] || printf '%s\r\n' "$hdr2"
  printf 'Content-Length: %s\r\n' "$fsize"
  printf '\r\n'
  if [ "$method" != 'HEAD' ]; then
    cat <&7 || exit 0
  fi
  exit 0
}

# 1. Fail-closed immediately whenever sub/pending.kv exists (or is a symlink)
if [ -e "${SUB_DIR}/pending.kv" ] || [ -L "${SUB_DIR}/pending.kv" ]; then
  gw_send_err '503 Service Unavailable' 'subscription update pending'
fi

# 2. Validate storage & docroot safety in a single batched stat
gw_check_safe_batch \
  "dir:yes:${SUB_DIR}" \
  "file:yes:${SUB_DIR}/config.kv" \
  "file:yes:${SUB_DIR}/httpd.conf" \
  "dir:no:${WEBSBX_DIR}" \
  "file:no:${WEBSBX_DIR}/.airgosbx-subscription" \
  || gw_send_err '503 Service Unavailable' 'subscription storage or docroot unsafe'

cfg_dump=''
gw_kv_validate_and_read_into "${SUB_DIR}/config.kv" 'sub_config' cfg_dump || gw_send_err '503 Service Unavailable' 'subscription config corrupt'

cfg_token=''
cfg_auth_mode=''
cfg_format=''
cfg_cipher_suite=''
cfg_gen=''
cfg_pub_state=''
cfg_auth_sha=''
cfg_jh_sha=''
cfg_jh_plain_sha=''
cfg_clmi_sha=''
cfg_clmi_plain_sha=''
cfg_has_clmi=''

while IFS= read -r kv_line; do
  [ -n "$kv_line" ] || continue
  kv_k="${kv_line%%=*}"
  kv_v="${kv_line#*=}"
  case "$kv_k" in
    token)             cfg_token="$kv_v" ;;
    auth_mode)         cfg_auth_mode="$kv_v" ;;
    format)            cfg_format="$kv_v" ;;
    cipher_suite)      cfg_cipher_suite="$kv_v" ;;
    generation)        cfg_gen="$kv_v" ;;
    public_state)      cfg_pub_state="$kv_v" ;;
    auth_sha256)       cfg_auth_sha="$kv_v" ;;
    jhsub_sha256)      cfg_jh_sha="$kv_v" ;;
    jhsub_plain_sha256) cfg_jh_plain_sha="$kv_v" ;;
    clmi_sha256)       cfg_clmi_sha="$kv_v" ;;
    clmi_plain_sha256) cfg_clmi_plain_sha="$kv_v" ;;
    has_clmi)          cfg_has_clmi="$kv_v" ;;
  esac
done <<EOF_GW_CFG
$cfg_dump
EOF_GW_CFG

re_tok='^[A-Za-z0-9_-]{16,128}$'
re_gen='^[A-Za-z0-9_.-]{8,128}$'
re_sha='^[0-9a-f]{64}$'
re_pass='^[A-Za-z0-9._~-]{16,128}$'

if [ "$cfg_pub_state" != 'open' ]; then
  gw_send_err '503 Service Unavailable' 'subscription public entry closed'
fi
if ! [[ "$cfg_token" =~ $re_tok ]] || ! [[ "$cfg_gen" =~ $re_gen ]] || ! [[ "$cfg_jh_sha" =~ $re_sha ]]; then
  gw_send_err '503 Service Unavailable' 'subscription metadata incomplete'
fi

expected_httpd_marker=''
case "$cfg_has_clmi" in
  yes) [[ "$cfg_clmi_sha" =~ $re_sha && "$cfg_clmi_plain_sha" =~ $re_sha ]] || gw_send_err '503 Service Unavailable' 'missing YAML digests' ;;
  no) [ "$cfg_clmi_sha:$cfg_clmi_plain_sha" = none:none ] || gw_send_err '503 Service Unavailable' 'invalid YAML metadata' ;;
  *) gw_send_err '503 Service Unavailable' 'missing YAML state' ;;
esac
case "${cfg_auth_mode}:${cfg_format}:${cfg_cipher_suite}" in
  yes:aes-v1:aes-128-cbc-evp-md5-iv16)
    expected_httpd_marker='# AIRGOSBX_SUBSCRIPTION_CIPHER_V1'
    if ! [[ "$cfg_auth_sha" =~ $re_sha ]] || ! [[ "$cfg_jh_plain_sha" =~ $re_sha ]]; then
      gw_send_err '503 Service Unavailable' 'auth digest metadata invalid'
    fi
    ;;
  no:plain-v1:plain-v1)
    expected_httpd_marker='# AIRGOSBX_SUBSCRIPTION_AUTH_DISABLED'
    if [ "$cfg_auth_sha" != 'none' ] || [ "$cfg_jh_plain_sha" != "$cfg_jh_sha" ] || [ "$cfg_clmi_sha" != "$cfg_clmi_plain_sha" ]; then
      gw_send_err '503 Service Unavailable' 'plain mode auth metadata inconsistent'
    fi
    ;;
  *)
    gw_send_err '503 Service Unavailable' 'unsupported cipher metadata'
    ;;
esac

# 3. Verify generation marker & httpd.conf parity (fail closed on closed/drifted rules)
marker_l1=''
marker_l2=''
{
  IFS= read -r marker_l1 || true
  IFS= read -r marker_l2 || true
} < "${WEBSBX_DIR}/.airgosbx-subscription"
if [ "$marker_l1" != 'AIRGOSBX_SUBSCRIPTION_V2' ] || [ "$marker_l2" != "generation=${cfg_gen}" ]; then
  gw_send_err '503 Service Unavailable' 'subscription generation mismatch'
fi

gw_check_safe_batch \
  "dir:no:${WEBSBX_DIR}/${cfg_token}" \
  "file:no:${WEBSBX_DIR}/${cfg_token}/httpd.conf" \
  || gw_send_err '503 Service Unavailable' 'token dir or httpd.conf unsafe'

gw_check_exact_open_httpd_conf "${SUB_DIR}/httpd.conf" "$expected_httpd_marker" \
  && gw_check_exact_open_httpd_conf "${WEBSBX_DIR}/${cfg_token}/httpd.conf" "$expected_httpd_marker" \
  || gw_send_err '503 Service Unavailable' 'httpd access policy closed or drifted'

# 4. Parse & validate PATH_INFO (/<token>/<jhsub.txt|clmi.yaml>)
req_path="${PATH_INFO:-}"
re_path='^/([A-Za-z0-9_-]{16,128})/(jhsub\.txt|clmi\.yaml)$'
if ! [[ "$req_path" =~ $re_path ]]; then
  gw_send_err '404 Not Found' 'not found'
fi
req_token="${BASH_REMATCH[1]}"
req_file="${BASH_REMATCH[2]}"
if [ "$req_token" != "$cfg_token" ]; then
  gw_send_err '404 Not Found' 'not found'
fi

exp_pub_sha="$cfg_jh_sha"
exp_plain_sha="$cfg_jh_plain_sha"
if [ "$req_file" = 'clmi.yaml' ]; then
  if [ "$cfg_has_clmi" != 'yes' ] || ! [[ "$cfg_clmi_sha" =~ $re_sha ]]; then
    gw_send_err '404 Not Found' 'clmi subscription not published'
  fi
  exp_pub_sha="$cfg_clmi_sha"
  exp_plain_sha="$cfg_clmi_plain_sha"
fi

# 5. Validate public payload + auth storage consistency in one batched stat before servicing ANY method
pub_file="${WEBSBX_DIR}/${cfg_token}/${req_file}"
req_method="${REQUEST_METHOD:-GET}"
stored_pass=''
if [ "$cfg_auth_mode" = 'yes' ]; then
  pass_file="${SECRETS_DIR}/sub.pass"
  plain_dir="${SUB_DIR}/plain/${cfg_token}"
  gw_check_safe_batch \
    "file:no:${pub_file}" \
    "file:yes:${pass_file}" \
    "dir:yes:${plain_dir}" \
    "file:yes:${plain_dir}/.complete" \
    "file:yes:${plain_dir}/password.sha256" \
    || gw_send_err '503 Service Unavailable' 'public payload or auth storage unsafe'
else
  gw_check_safe_batch "file:no:${pub_file}" \
    || gw_send_err '503 Service Unavailable' 'public payload unsafe'
  if [ -e "${SECRETS_DIR}/sub.pass" ] || [ -L "${SECRETS_DIR}/sub.pass" ]; then
    gw_send_err '503 Service Unavailable' 'stale password file present in plain mode'
  fi
fi

# Pin FD 7 for GET/HEAD so pub_file is hashed once on the exact served inode.
# In aes-v1 mode batch pub_file and pass_file into a single sha256sum call.
pub_pinned='no'
cur_pub_sha=''
cur_auth_sha=''
if [ "$req_method" = 'GET' ] || [ "$req_method" = 'HEAD' ]; then
  [ -s "$pub_file" ] || gw_send_err '503 Service Unavailable' 'subscription payload unavailable'
  exec 7< "$pub_file" || gw_send_err '503 Service Unavailable' 'payload unavailable'
  pub_pinned='yes'
  if [ "$cfg_auth_mode" = 'yes' ]; then
    gw_sha256_pair_into /proc/self/fd/7 "$pass_file" cur_pub_sha cur_auth_sha || gw_send_err '503 Service Unavailable' 'public payload or auth unreadable'
  else
    gw_sha256_file_into /proc/self/fd/7 cur_pub_sha || gw_send_err '503 Service Unavailable' 'public payload unreadable'
  fi
else
  if [ "$cfg_auth_mode" = 'yes' ]; then
    gw_sha256_pair_into "$pub_file" "$pass_file" cur_pub_sha cur_auth_sha || gw_send_err '503 Service Unavailable' 'public payload or auth unreadable'
  else
    gw_sha256_file_into "$pub_file" cur_pub_sha || gw_send_err '503 Service Unavailable' 'public payload unreadable'
  fi
fi
if [ "$cur_pub_sha" != "$exp_pub_sha" ]; then
  gw_send_err '503 Service Unavailable' 'public payload digest mismatch'
fi

if [ "$cfg_auth_mode" = 'yes' ]; then
  IFS= read -r stored_pass < "$pass_file" || true
  stored_pass="${stored_pass%$'\r'}"
  if ! [[ "$stored_pass" =~ $re_pass ]] || [ "$stored_pass" = "$cfg_token" ]; then
    gw_send_err '503 Service Unavailable' 'subscription password invalid'
  fi
  if [ "$cur_auth_sha" != "$cfg_auth_sha" ]; then
    gw_send_err '503 Service Unavailable' 'subscription auth digest mismatch'
  fi
  comp_line=''
  IFS= read -r comp_line < "${plain_dir}/.complete" || true
  if [ "$comp_line" != "AIRGOSBX_SUBSCRIPTION_PLAIN_V2 generation=${cfg_gen}" ]; then
    gw_send_err '503 Service Unavailable' 'plain store generation mismatch'
  fi
  plain_pass_sha=''
  IFS= read -r plain_pass_sha < "${plain_dir}/password.sha256" || true
  if [ "$plain_pass_sha" != "$cfg_auth_sha" ]; then
    gw_send_err '503 Service Unavailable' 'plain store auth mismatch'
  fi
fi

# 6. Dispatch HTTP method
case "$req_method" in
  GET|HEAD)
    if [ "$cfg_auth_mode" = 'yes' ]; then
      gw_send_file "$pub_file" "$req_method" 'subscription-encryption: true' "X-Airgosbx-Sub-Format: ${cfg_format}" "$pub_pinned"
    else
      gw_send_file "$pub_file" "$req_method" "X-Airgosbx-Sub-Format: ${cfg_format}" '' "$pub_pinned"
    fi
    ;;
  POST)
    if [ "$cfg_auth_mode" != 'yes' ]; then
      gw_send_err '405 Method Not Allowed' 'password auth not enabled'
    fi
    ct_raw="${CONTENT_TYPE:-}"
    ct_norm="${ct_raw//[[:blank:]]/}"
    case "$ct_norm" in
      'text/plain'|'text/plain;charset=utf-8'|'text/plain;charset=UTF-8') ;;
      *)
        ct_norm=$(printf '%s' "$ct_norm" | LC_ALL=C tr 'A-Z' 'a-z')
        case "$ct_norm" in
          'text/plain'|'text/plain;charset=utf-8') ;;
          *) gw_send_err '415 Unsupported Media Type' 'text/plain required' ;;
        esac
        ;;
    esac
    clen="${CONTENT_LENGTH:-}"
    case "$clen" in
      ''|*[!0-9]*) gw_send_err '400 Bad Request' 'invalid content length' ;;
    esac
    if [ "${#clen}" -gt 3 ] || [ "$(( 10#$clen ))" -lt 16 ] || [ "$(( 10#$clen ))" -gt 128 ]; then
      gw_send_err '400 Bad Request' 'password length out of range'
    fi
    posted_pass=''
    posted_pass=$(head -c "$(( 10#$clen ))" 2>/dev/null) || gw_send_err '400 Bad Request' 'failed reading request body'
    if [ "${#posted_pass}" -ne "$(( 10#$clen ))" ] || ! [[ "$posted_pass" =~ $re_pass ]]; then
      gw_send_err '400 Bad Request' 'invalid password syntax'
    fi
    posted_sha=''
    gw_sha256_str_into "$posted_pass" posted_sha || gw_send_err '503 Service Unavailable' 'hash error'
    if [ "$posted_sha" != "$cfg_auth_sha" ] || [ "$posted_pass" != "$stored_pass" ]; then
      gw_send_err '403 Forbidden' 'invalid password'
    fi

    plain_file="${SUB_DIR}/plain/${cfg_token}/${req_file}"
    plain_sha_file="${plain_file}.sha256"
    gw_check_safe_batch \
      "file:yes:${plain_file}" \
      "file:yes:${plain_sha_file}" \
      || gw_send_err '503 Service Unavailable' 'plaintext payload or digest file missing'
    rec_plain_sha=''
    IFS= read -r rec_plain_sha < "$plain_sha_file" || true
    if ! [[ "$exp_plain_sha" =~ $re_sha ]] || [ "$rec_plain_sha" != "$exp_plain_sha" ]; then
      gw_send_err '503 Service Unavailable' 'plaintext digest mismatch'
    fi
    # gw_send_file pins FD 7 on plain_file and verifies SHA-256 == exp_plain_sha on the served inode
    gw_send_file "$plain_file" 'POST' "X-Airgosbx-Sub-Format: ${cfg_format}" '' 'no'
    ;;
  *)
    gw_send_err '405 Method Not Allowed' 'method not allowed'
    ;;
esac
EOF_GW_BODY
  return 0
}

# --- 5. Standalone Offline Boot Helper (sub/http-start.sh) ---
# Completely decoupled from app/releases/, src/, and /usr/local/bin/agsbx.
# Survives `agsbx update` and old release pruning; supports `--check` dry-run mode.
# Args: $1=sub_dir, $2=secrets_dir, $3=websbx_dir, $4=httpd_bin
agsbx_sub_assets_boot_helper() {
  local sub_dir="${1:-${AGSBX_DIR_SUB:-}}"
  local secrets_dir="${2:-${AGSBX_DIR_SECRETS:-}}"
  local websbx_dir="${3:-${AGSBX_WEBSBX_DIR:-}}"
  local httpd_bin="${4:-}"
  local bash_bin=''

  _agsbx_sub_assets_safe_path "$sub_dir" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  _agsbx_sub_assets_safe_path "$secrets_dir" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  _agsbx_sub_assets_safe_path "$websbx_dir" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  _agsbx_sub_assets_safe_path "$httpd_bin" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  _agsbx_sub_assets_safe_path "${AGSBX_LOCK_FILE:-}" || return 2
  bash_bin=$(_agsbx_sub_assets_bash_bin)
  _agsbx_sub_assets_safe_path "$bash_bin" || bash_bin='/bin/bash'

  printf '#!%s\n' "$bash_bin"
  printf '# AIRGOSBX_SUBSCRIPTION_BOOT_HELPER_V2\n'
  printf '# Standalone offline starter.\n'
  printf "SUB_DIR='%s'\n" "$sub_dir"
  printf "SECRETS_DIR='%s'\n" "$secrets_dir"
  printf "WEBSBX_DIR='%s'\n" "$websbx_dir"
  printf "HTTPD_BIN='%s'\n" "$httpd_bin"
  printf "LOCK_FILE='%s'\n" "$AGSBX_LOCK_FILE"

  cat <<'EOF_BOOT_BODY'
umask 077
unset BASH_ENV ENV CDPATH
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

BH_STAT_STYLE=''
BH_SHA_TOOL=''

bh_fail() {
  printf '[agsbx-sub-boot] ERROR: %s\n' "${1:-verification failed}" >&2
  exit 1
}

bh_sha256_file_into() {
  local LC_ALL=C
  local _f="${1:-}" _out_var="${2:-}"
  local _raw='' _out=''
  local _re_sha='^[0-9a-f]{64}$'
  [ -f "$_f" ] && [ ! -L "$_f" ] && [ -r "$_f" ] || return 1
  if [ -z "$BH_SHA_TOOL" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      BH_SHA_TOOL='sha256sum'
    elif command -v shasum >/dev/null 2>&1; then
      BH_SHA_TOOL='shasum'
    else
      return 1
    fi
  fi
  if [ "$BH_SHA_TOOL" = 'sha256sum' ]; then
    _raw=$(sha256sum -- "$_f" 2>/dev/null) || return 1
  else
    _raw=$(shasum -a 256 -- "$_f" 2>/dev/null) || return 1
  fi
  _out="${_raw%%[[:space:]]*}"
  case "$_out" in
    *[A-Z]*) _out=$(printf '%s' "$_out" | LC_ALL=C tr 'A-Z' 'a-z') ;;
  esac
  [[ "$_out" =~ $_re_sha ]] || return 1
  printf -v "$_out_var" '%s' "$_out"
  return 0
}

bh_stat_batch_into() {
  local _out_var="$1"
  shift || return 1
  local _res=''
  if [ -z "$BH_STAT_STYLE" ] || [ "$BH_STAT_STYLE" = 'gnu' ]; then
    if _res=$(stat -c '%u %a' -- "$@" 2>/dev/null); then
      BH_STAT_STYLE='gnu'
      printf -v "$_out_var" '%s' "$_res"
      return 0
    fi
    [ "$BH_STAT_STYLE" != 'gnu' ] || return 1
  fi
  if _res=$(stat -f '%u %Lp' -- "$@" 2>/dev/null); then
    BH_STAT_STYLE='bsd'
    printf -v "$_out_var" '%s' "$_res"
    return 0
  fi
  return 1
}

bh_check_batch() {
  local _spec='' _kind='' _rest='' _strict='' _p='' _parent=''
  local _paths=() _stricts=()
  local _stat_out='' _line='' _idx=0 _uid='' _perm=''
  local _re_num='^[0-9]+$'
  local _re_oct='^[0-7]{3,4}$'

  for _spec in "$@"; do
    _kind="${_spec%%:*}"
    _rest="${_spec#*:}"
    _strict="${_rest%%:*}"
    _p="${_rest#*:}"

    [ -n "$_p" ] && [ ! -L "$_p" ] || return 1
    _parent="${_p%/*}"
    while [ -n "$_parent" ]; do
      [ ! -L "$_parent" ] || return 1
      _parent="${_parent%/*}"
    done
    if [ "$_kind" = 'dir' ]; then
      [ -d "$_p" ] || return 1
    else
      [ -f "$_p" ] && [ ! -d "$_p" ] || return 1
    fi
    _paths+=( "$_p" )
    _stricts+=( "$_strict" )
  done
  [ "${#_paths[@]}" -gt 0 ] || return 0
  bh_stat_batch_into _stat_out "${_paths[@]}" || return 1
  while IFS= read -r _line || [ -n "$_line" ]; do
    [ "$_idx" -lt "${#_paths[@]}" ] || return 1
    _uid="${_line%% *}"
    _perm="${_line##* }"
    [[ "$_uid" =~ $_re_num ]] && [[ "$_perm" =~ $_re_oct ]] || return 1
    [ "$_uid" = '0' ] || return 1
    if [ "${_stricts[$_idx]}" = 'yes' ]; then
      [ $(( 8#$_perm & 077 )) -eq 0 ] || return 1
    else
      [ $(( 8#$_perm & 022 )) -eq 0 ] || return 1
    fi
    _idx=$(( _idx + 1 ))
  done <<EOF_BH_STAT
$_stat_out
EOF_BH_STAT
  [ "$_idx" -eq "${#_paths[@]}" ]
}

bh_kv_read_into() {
  local LC_ALL=C || return 1
  local _f="${1:-}"
  local _out_var="${2:-}"
  local _want='# AIRGOSBX_KV_V1 schema=sub_config version=1'
  local _line='' _lineno=0 _k='' _v='' _seen='|' _buf=''
  local _re_k='^[a-z][a-z0-9_.]*$'

  [ -f "$_f" ] && [ ! -L "$_f" ] && [ -r "$_f" ] || return 1
  while IFS= read -r _line || [ -n "$_line" ]; do
    _lineno=$(( _lineno + 1 ))
    if [ "$_lineno" -eq 1 ]; then
      [ "$_line" = "$_want" ] || return 1
      continue
    fi
    [ -n "$_line" ] || return 1
    [[ "$_line" != *[[:cntrl:]]* ]] || return 1
    case "$_line" in
      *=*)
        _k="${_line%%=*}"
        _v="${_line#*=}"
        ;;
      *) return 1 ;;
    esac
    [[ "$_k" =~ $_re_k ]] || return 1
    case "$_seen" in
      *"|${_k}|"*) return 1 ;;
    esac
    _seen="${_seen}${_k}|"
    _buf="${_buf}${_k}=${_v}"$'\n'
  done < "$_f"
  [ "$_lineno" -ge 1 ] || return 1
  printf -v "$_out_var" '%s' "$_buf"
  return 0
}

bh_check_exact_open_httpd_conf() {
  local _f="${1:-}" _exp_l1="${2:-}"
  local _l1='' _l2='' _l3='' _l4=''
  {
    IFS= read -r _l1 || return 1
    IFS= read -r _l2 || return 1
    IFS= read -r _l3 || return 1
    if IFS= read -r _l4 || [ -n "$_l4" ]; then return 1; fi
  } < "$_f"
  [ "$_l1" = "$_exp_l1" ] && [ "$_l2" = 'A:127.0.0.1' ] && [ "$_l3" = 'D:*' ]
}

# 1. Fail closed whenever pending.kv exists
if [ "${1:-}" = --boot ]; then
  [ ! -L "$LOCK_FILE" ] && [ -f "$LOCK_FILE" ] || bh_fail "unsafe lock"
  exec 8>>"$LOCK_FILE" || bh_fail "cannot open lock"
  flock -n 8 || bh_fail "operation in progress"
fi
if [ -e "${SUB_DIR}/pending.kv" ] || [ -L "${SUB_DIR}/pending.kv" ]; then
  bh_fail "refusing to start while ${SUB_DIR}/pending.kv exists"
fi

# 2. Verify httpd binary (may be a standard system symlink like /bin/busybox -> busybox or regular ELF; check executable)
if [ ! -x "$HTTPD_BIN" ] || [ -d "$HTTPD_BIN" ]; then
  bh_fail "httpd binary missing or not executable: ${HTTPD_BIN}"
fi

# 3. Verify private sub/ files & strict docroot isolation in one batched stat (zero symlinks!)
bh_check_batch \
  "dir:yes:${SUB_DIR}" \
  "file:yes:${SUB_DIR}/config.kv" \
  "file:yes:${SUB_DIR}/httpd.conf" \
  "file:yes:${SUB_DIR}/gateway.sh" \
  "dir:no:${WEBSBX_DIR}" \
  "file:no:${WEBSBX_DIR}/.airgosbx-subscription" \
  "file:no:${WEBSBX_DIR}/index.html" \
  "dir:no:${WEBSBX_DIR}/cgi-bin" \
  "file:no:${WEBSBX_DIR}/cgi-bin/sub" \
  || bh_fail "unsafe or missing subscription state/docroot files"
[ -x "${SUB_DIR}/gateway.sh" ] || bh_fail "gateway.sh is not executable"
[ -x "${WEBSBX_DIR}/cgi-bin/sub" ] || bh_fail "cgi-bin/sub not executable"

links=$(LC_ALL=C find "$WEBSBX_DIR" "$SUB_DIR" -type l 2>/dev/null) || bh_fail "cannot inspect subscription directories"
[ -z "$links" ] || bh_fail "symlink detected in subscription directories"

cfg_dump=''
bh_kv_read_into "${SUB_DIR}/config.kv" cfg_dump || bh_fail "corrupt ${SUB_DIR}/config.kv"

cfg_token=''
cfg_port=''
cfg_auth_mode=''
cfg_format=''
cfg_cipher_suite=''
cfg_gen=''
cfg_pub_state=''
cfg_auth_sha=''
cfg_jh_sha=''
cfg_jh_plain_sha=''
cfg_clmi_sha=''
cfg_clmi_plain_sha=''
cfg_has_clmi=''

while IFS= read -r kv_line; do
  [ -n "$kv_line" ] || continue
  kv_k="${kv_line%%=*}"
  kv_v="${kv_line#*=}"
  case "$kv_k" in
    token)              cfg_token="$kv_v" ;;
    backend_port)       cfg_port="$kv_v" ;;
    auth_mode)          cfg_auth_mode="$kv_v" ;;
    format)             cfg_format="$kv_v" ;;
    cipher_suite)       cfg_cipher_suite="$kv_v" ;;
    generation)         cfg_gen="$kv_v" ;;
    public_state)       cfg_pub_state="$kv_v" ;;
    auth_sha256)        cfg_auth_sha="$kv_v" ;;
    jhsub_sha256)       cfg_jh_sha="$kv_v" ;;
    jhsub_plain_sha256) cfg_jh_plain_sha="$kv_v" ;;
    clmi_sha256)        cfg_clmi_sha="$kv_v" ;;
    clmi_plain_sha256)  cfg_clmi_plain_sha="$kv_v" ;;
    has_clmi)           cfg_has_clmi="$kv_v" ;;
  esac
done <<EOF_BH_CFG
$cfg_dump
EOF_BH_CFG

re_tok='^[A-Za-z0-9_-]{16,128}$'
re_gen='^[A-Za-z0-9_.-]{8,128}$'
re_sha='^[0-9a-f]{64}$'
re_pass='^[A-Za-z0-9._~-]{16,128}$'

[ "$cfg_pub_state" = 'open' ] || bh_fail "subscription public_state is '${cfg_pub_state}' (must be open)"
[[ "$cfg_token" =~ $re_tok ]] || bh_fail "invalid token in config.kv"
[[ "$cfg_gen" =~ $re_gen ]] || bh_fail "invalid generation in config.kv"
[[ "$cfg_jh_sha" =~ $re_sha ]] || bh_fail "invalid jhsub_sha256 in config.kv"
case "$cfg_port" in
  ''|*[!0-9]*) bh_fail "invalid backend_port: ${cfg_port}" ;;
esac
if [ "${#cfg_port}" -gt 5 ] || [ "$(( 10#$cfg_port ))" -lt 1 ] || [ "$(( 10#$cfg_port ))" -gt 65535 ]; then
  bh_fail "backend_port out of range: ${cfg_port}"
fi

exp_marker=''
case "$cfg_has_clmi" in
  yes) [[ "$cfg_clmi_sha" =~ $re_sha && "$cfg_clmi_plain_sha" =~ $re_sha ]] || bh_fail "missing YAML digests" ;;
  no) [ "$cfg_clmi_sha:$cfg_clmi_plain_sha" = none:none ] || bh_fail "invalid YAML metadata" ;;
  *) bh_fail "missing YAML state" ;;
esac
case "${cfg_auth_mode}:${cfg_format}:${cfg_cipher_suite}" in
  yes:aes-v1:aes-128-cbc-evp-md5-iv16)
    exp_marker='# AIRGOSBX_SUBSCRIPTION_CIPHER_V1'
    [[ "$cfg_auth_sha" =~ $re_sha ]] && [[ "$cfg_jh_plain_sha" =~ $re_sha ]] || bh_fail "invalid aes-v1 digests"
    ;;
  no:plain-v1:plain-v1)
    exp_marker='# AIRGOSBX_SUBSCRIPTION_AUTH_DISABLED'
    [ "$cfg_auth_sha" = 'none' ] || bh_fail "invalid plain-v1 auth_sha256"
    [ "$cfg_jh_plain_sha" = "$cfg_jh_sha" ] && [ "$cfg_clmi_sha" = "$cfg_clmi_plain_sha" ] || bh_fail "plain digest mismatch"
    ;;
  *)
    bh_fail "unsupported auth/format/cipher tuple"
    ;;
esac

# 4. Verify docroot ownership marker, allowlisted entries, httpd.conf, token dir & auth store
ml1=''
ml2=''
{
  IFS= read -r ml1 || true
  IFS= read -r ml2 || true
} < "${WEBSBX_DIR}/.airgosbx-subscription"
if [ "$ml1" != 'AIRGOSBX_SUBSCRIPTION_V2' ] || [ "$ml2" != "generation=${cfg_gen}" ]; then
  bh_fail "docroot generation mismatch"
fi

for entry in "${WEBSBX_DIR}/cgi-bin"/* "${WEBSBX_DIR}/cgi-bin"/.[!.]* "${WEBSBX_DIR}/cgi-bin"/..?*; do
  [ ! -e "$entry" ] || [ "${entry##*/}" = sub ] || bh_fail "unexpected CGI entry"
done

tok_count=0
for ent in "${WEBSBX_DIR}"/* "${WEBSBX_DIR}"/.[!.]* "${WEBSBX_DIR}"/..?*; do
  [ -e "$ent" ] || [ -L "$ent" ] || continue
  base="${ent##*/}"
  case "$base" in
    .airgosbx-subscription|index.html|cgi-bin) ;;
    "$cfg_token") tok_count=$(( tok_count + 1 )) ;;
    *) bh_fail "unexpected entry in docroot" ;;
  esac
done
[ "$tok_count" -eq 1 ] || bh_fail "token directory absent in docroot"

tok_dir="${WEBSBX_DIR}/${cfg_token}"
pdir="${SUB_DIR}/plain/${cfg_token}"
batch_nodes=(
  "dir:no:${tok_dir}"
  "file:no:${tok_dir}/jhsub.txt"
  "file:no:${tok_dir}/httpd.conf"
)
if [ "$cfg_has_clmi" = 'yes' ]; then
  batch_nodes+=( "file:no:${tok_dir}/clmi.yaml" )
fi
if [ "$cfg_auth_mode" = 'yes' ]; then
  batch_nodes+=(
    "file:yes:${SECRETS_DIR}/sub.pass"
    "dir:yes:${pdir}"
    "file:yes:${pdir}/.complete"
    "file:yes:${pdir}/password.sha256"
    "file:yes:${pdir}/jhsub.txt"
    "file:yes:${pdir}/jhsub.txt.sha256"
  )
  if [ "$cfg_has_clmi" = 'yes' ]; then
    batch_nodes+=(
      "file:yes:${pdir}/clmi.yaml"
      "file:yes:${pdir}/clmi.yaml.sha256"
    )
  fi
fi
bh_check_batch "${batch_nodes[@]}" || bh_fail "unsafe or missing token/auth subscription files"

for ent in "${tok_dir}"/* "${tok_dir}"/.[!.]* "${tok_dir}"/..?*; do
  [ -e "$ent" ] || [ -L "$ent" ] || continue
  base="${ent##*/}"
  case "$base" in
    jhsub.txt|httpd.conf) ;;
    clmi.yaml)
      [ "$cfg_has_clmi" = 'yes' ] || bh_fail "unexpected clmi.yaml when has_clmi=no"
      ;;
    *) bh_fail "unexpected entry in token dir: ${base}" ;;
  esac
done

bh_check_exact_open_httpd_conf "${SUB_DIR}/httpd.conf" "$exp_marker" \
  && bh_check_exact_open_httpd_conf "${tok_dir}/httpd.conf" "$exp_marker" \
  || bh_fail "httpd.conf marker mismatch, closed, or drifted"

cur_jh_sha=''
bh_sha256_file_into "${tok_dir}/jhsub.txt" cur_jh_sha || bh_fail "cannot hash jhsub.txt"
[ "$cur_jh_sha" = "$cfg_jh_sha" ] || bh_fail "jhsub.txt digest mismatch"

if [ "$cfg_has_clmi" = 'yes' ]; then
  [[ "$cfg_clmi_sha" =~ $re_sha ]] || bh_fail "invalid clmi_sha256"
  cur_clmi_sha=''
  bh_sha256_file_into "${tok_dir}/clmi.yaml" cur_clmi_sha || bh_fail "cannot hash clmi.yaml"
  [ "$cur_clmi_sha" = "$cfg_clmi_sha" ] || bh_fail "clmi.yaml digest mismatch"
else
  [ ! -e "${tok_dir}/clmi.yaml" ] || bh_fail "stale clmi.yaml present"
fi

# 5. Verify auth secrets & plain store parity
if [ "$cfg_auth_mode" = 'yes' ]; then
  cur_pass=''
  IFS= read -r cur_pass < "${SECRETS_DIR}/sub.pass" || true
  cur_pass="${cur_pass%$'\r'}"
  [[ "$cur_pass" =~ $re_pass ]] && [ "$cur_pass" != "$cfg_token" ] || bh_fail "invalid secrets/sub.pass"
  cur_auth_sha=''
  bh_sha256_file_into "${SECRETS_DIR}/sub.pass" cur_auth_sha || bh_fail "cannot hash password"
  [ "$cur_auth_sha" = "$cfg_auth_sha" ] || bh_fail "secrets/sub.pass digest mismatch"

  comp=''
  IFS= read -r comp < "${pdir}/.complete" || true
  [ "$comp" = "AIRGOSBX_SUBSCRIPTION_PLAIN_V2 generation=${cfg_gen}" ] || bh_fail "plain store generation mismatch"
  psha=''
  IFS= read -r psha < "${pdir}/password.sha256" || true
  [ "$psha" = "$cfg_auth_sha" ] || bh_fail "plain password.sha256 mismatch"
  cur_pj=''
  bh_sha256_file_into "${pdir}/jhsub.txt" cur_pj || bh_fail "cannot hash plain jhsub.txt"
  [ "$cur_pj" = "$cfg_jh_plain_sha" ] || bh_fail "plain jhsub.txt digest mismatch"
  rec_pj=''
  IFS= read -r rec_pj < "${pdir}/jhsub.txt.sha256" || true
  [ "$rec_pj" = "$cur_pj" ] || bh_fail "plain jhsub.txt metadata mismatch"
  if [ "$cfg_has_clmi" = 'yes' ]; then
    cur_pc=''
    bh_sha256_file_into "${pdir}/clmi.yaml" cur_pc || bh_fail "cannot hash plain clmi.yaml"
    [ "$cur_pc" = "$cfg_clmi_plain_sha" ] || bh_fail "plain clmi.yaml digest mismatch"
    rec_pc=''
    IFS= read -r rec_pc < "${pdir}/clmi.yaml.sha256" || true
    [ "$rec_pc" = "$cur_pc" ] || bh_fail "plain clmi.yaml metadata mismatch"
  fi
else
  if [ -e "${SECRETS_DIR}/sub.pass" ] || [ -L "${SECRETS_DIR}/sub.pass" ]; then
    bh_fail "stale secrets/sub.pass present in plain-v1 mode"
  fi
fi

if [ "${1:-}" = '--check' ]; then
  printf 'SUB_BOOT_CHECK_OK generation=%s format=%s backend_port=%s\n' "$cfg_gen" "$cfg_format" "$cfg_port"
  exit 0
fi

unset cur_pass
[ ! -e "${SUB_DIR}/pending.kv" ] && [ ! -L "${SUB_DIR}/pending.kv" ] || bh_fail "subscription update pending"
if [ "${1:-}" = --boot ]; then
  pid_dir="${SUB_DIR%/*}/run/pids"
  bh_check_batch "dir:yes:${pid_dir}" || bh_fail "unsafe PID directory"
  pid_file="${pid_dir}/sub_httpd.pid"
  [ ! -L "$pid_file" ] && [ ! -d "$pid_file" ] || bh_fail "unsafe PID file"
  if [ -f "$pid_file" ]; then
    read -r old_pid old_start < "$pid_file" || bh_fail "unreadable PID file"
    if [[ "$old_pid" =~ ^[1-9][0-9]*$ ]] && [ -r "/proc/${old_pid}/stat" ]; then
      old_live=$(awk '{ sub(/^.*\) /, ""); print $20 }' "/proc/${old_pid}/stat") || bh_fail "cannot inspect PID"
      [ "$old_live" != "$old_start" ] || exit 0
    fi
  fi
  start=$(awk '{ sub(/^.*\) /, ""); print $20 }' "/proc/$$/stat") || bh_fail "cannot read start time"
  [[ "$start" =~ ^[0-9]+$ ]] || bh_fail "invalid start time"
  tmp=$(mktemp "${pid_dir}/.sub-pid.XXXXXX") || bh_fail "cannot stage PID"
  printf '%s %s\n' "$$" "$start" > "$tmp" && mv -f -- "$tmp" "$pid_file" || bh_fail "cannot record PID"
fi
exec "$HTTPD_BIN" httpd -f -c "${SUB_DIR}/httpd.conf" -p "127.0.0.1:${cfg_port}" -h "$WEBSBX_DIR" 8>&- 9>&-
EOF_BOOT_BODY
  return 0
}

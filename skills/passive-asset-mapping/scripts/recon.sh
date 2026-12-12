#!/usr/bin/env bash
# recon.sh — 被动资产测绘一键数据收集
# 用法: bash recon.sh <主域名> [备用域名...]
#   例: bash recon.sh school.example example.com
#
# 配置(环境变量,均有默认值):
#   SHODAN_BIN   shodan 可执行路径   默认 shodan(走 PATH)
#   PYTHON_BIN   Python 路径         默认 python3
#   RECON_ROOT   输出根目录          默认 $PWD/recon(**不放仓库内**)
#                **别把输出目录指到仓库内**:recon/ 下是第三方目标的资产数据,误提交等于泄露
#                默认落在当前工作目录,与 SKILL.md 的「会话内 recon/<目标>/」一致,
#                也让 workspace-write 沙箱能正常写入;需要长期保存时显式指定 RECON_ROOT。
#   DNS_TOOL     dns_tool.py 路径    默认本脚本同目录
#
# 边界:只查 Shodan 索引 / DNS 解析 / 证书日志,不连目标服务器、不做 TCP/UDP 探测、不验证漏洞。
#       DNS 子域名字典查询与逐子域解析属主动 DNS 查询,须在授权范围内运行(见仓库 SECURITY.md)。

# pipefail:让 `cmd | tee` 里 cmd 的失败不再被 tee 的 exit 0 吞掉。
# 不启用 -e:无结果(grep 空、shodan 零命中)是合法结果,不能让脚本直接中断;
# 改为显式记录每个失败步骤,收尾统一判定并以非零码退出。
set -uo pipefail

FAILED=0
FAILED_STEPS=()
note_failure() {
  FAILED=$((FAILED + 1))
  FAILED_STEPS+=("$1")
  echo "[失败] $1" >&2
}

# timeout 不是 POSIX 工具,macOS 默认没有(coreutils 里的 gtimeout 才等价)。
# 检测不到就用 perl 的 alarm 实现等价的硬超时,避免步骤在 macOS 上直接失败。
if command -v timeout >/dev/null 2>&1; then
  _HAVE_TIMEOUT=1
elif command -v perl >/dev/null 2>&1; then
  _HAVE_TIMEOUT=2
else
  _HAVE_TIMEOUT=0
fi
run_timeout() {
  # 用法: run_timeout <秒数> <命令...>
  local _sec="$1"; shift
  case "$_HAVE_TIMEOUT" in
    1) timeout "$_sec" "$@" ;;
    2) perl -e 'alarm shift; exec @ARGV' "$_sec" "$@" ;;
    *) "$@" ;;   # 无 timeout 无 perl:退化为直接执行,不做超时(仍可跑通)
  esac
}

DOMAIN="${1:-}"
if [ -z "$DOMAIN" ]; then
  echo "用法: bash recon.sh <主域名> [备用域名...]"
  echo "例:   bash recon.sh school.example example.com"
  exit 1
fi
shift
EXTRA_DOMAINS=("$@")

# 域名先过白名单:它会被拼进输出路径与请求 URL,
# 放任 ../../x 或 a&b=1 这类输入会造成越界写入和参数注入。
valid_domain() {
  case "$1" in
    ""|.*|-*|*.|*[!A-Za-z0-9.-]*) return 1 ;;
  esac
  [ "${#1}" -le 253 ] || return 1
  # 按 DNS 标签校验:每段 1-63 字符、首尾不能是连字符(挡掉 a..b 这类无效形态)
  local _ifs="$IFS" _label
  IFS=.
  for _label in $1; do
    IFS="$_ifs"
    { [ "${#_label}" -ge 1 ] && [ "${#_label}" -le 63 ]; } || return 1
    case "$_label" in
      -*|*-) return 1 ;;
    esac
  done
  IFS="$_ifs"
  return 0
}
if ! valid_domain "$DOMAIN"; then
  echo "[错误] 域名不合法: $DOMAIN" >&2
  echo "       只允许字母、数字、点和连字符;每段 1-63 字符,首尾不能是连字符。" >&2
  exit 2
fi
if [ "${#EXTRA_DOMAINS[@]}" -gt 0 ]; then
  for _d in "${EXTRA_DOMAINS[@]}"; do
    if ! valid_domain "$_d"; then
      echo "[错误] 备用域名不合法: $_d" >&2
      exit 2
    fi
  done
fi

SHODAN="${SHODAN_BIN:-shodan}"
PYTHON="${PYTHON_BIN:-python3}"
ROOT="${RECON_ROOT:-$PWD/recon}"
HERE="$(cd "$(dirname "$0")" && pwd)"
DNS_TOOL="${DNS_TOOL:-$HERE/dns_tool.py}"

# 不往 PATH 里插目录:脚本里调用 shodan/python 都用完整引用("$SHODAN"/"$PYTHON"),
# 不需要前置 PATH;否则 dirname "$SHODAN" 会被塞进 PATH,后续裸调用(grep/awk/python3)
# 可能被该目录下的同名文件劫持,与"所有二进制用 which/完整路径"的设计相悖。

OUT="$ROOT/$DOMAIN"

# 与 gen_report.py 等价的防线:拒绝把第三方资产数据输出到 skill 仓库内部,
# 否则这些数据可能被 git add 误提交(本脚本最担心的泄露场景)。
# 先做字符串层判定(不产生副作用),通过后再 mkdir;避免"路径非法时已留空目录"的副作用。
if [ -d "$HERE/../../.." ]; then
  _REPO="$(cd "$HERE/../../.." && pwd -P)"
  _OUT_DIR="$(dirname "$OUT")"
  # 用字符串拼接解析绝对路径(不依赖目录是否已存在);末尾补 / 统一前缀比较。
  case "$_OUT_DIR" in
    /*) _OUT_ABS="$_OUT_DIR" ;;
    *)  _OUT_ABS="$(pwd -P)/$_OUT_DIR" ;;
  esac
  # 归一化交给独立脚本(见 normpath_real.py):用 os.path.realpath 解析符号链接,
  # 防止 RECON_ROOT 被设成指向仓库内部的符号链接时被纯字符串 normpath 放行。
  # 解析失败必须中止(exit),不能 || echo 原样放行——那会让 ../ 未折叠的路径绕过防线。
  if ! _OUT_ABS="$("$PYTHON" "$HERE/normpath_real.py" "$_OUT_ABS" 2>/dev/null)"; then
    echo "[错误] 无法解析输出目录(路径归一化失败): $OUT" >&2
    exit 3
  fi
  case "$_OUT_ABS/" in
    "$_REPO"/*|"$_REPO"/)
      echo "[错误] 输出目录不能位于 skill 仓库内部: $OUT" >&2
      echo "       第三方资产数据必须放仓库之外,避免误提交。" >&2
      exit 3
      ;;
  esac
fi

mkdir -p "$OUT/hosts" || { echo "[错误] 无法创建输出目录: $OUT" >&2; exit 1; }

# 失败清单在启动时先写「进行中」占位,而不是只在收尾写:
# 若脚本中途被杀/超时,残留的旧空清单会被 gen_report 误判成「零索引」。
# 这里先落一个明确的进行中标记,收尾再重写终态(空=全部成功,或列出失败步骤)。
printf '进行中(采集未完成,勿据此下结论)\n' > "$OUT/_failed_steps.txt"

cd "$OUT" || exit 1

EXTRA_LABEL="无"
if [ "${#EXTRA_DOMAINS[@]}" -gt 0 ]; then
  EXTRA_LABEL="${EXTRA_DOMAINS[*]}"
fi

echo "############################################################"
echo "# 目标: $DOMAIN   备用域: $EXTRA_LABEL"
echo "# 输出: $OUT"
echo "# Shodan: $SHODAN   Python: $PYTHON"
echo "############################################################"
echo

# 检查 shodan 可用性
if ! command -v "$SHODAN" >/dev/null 2>&1 && [ ! -x "$SHODAN" ]; then
  echo "[警告] 找不到 Shodan CLI ($SHODAN),将跳过 Shodan 相关步骤。"
  echo "       设置 SHODAN_BIN 指向可执行文件,或安装后加入 PATH。"
  SHODAN=""
fi

# ---------- 1. Shodan 资产规模 ----------
if [ -n "$SHODAN" ]; then
  echo "===== [1/8] Shodan 资产规模 ====="
  # 保留 shodan 的 stderr 到文件,失败时能定位原因(额度/权限/网络),而不是静默变空。
  if run_timeout 30 "$SHODAN" domain "$DOMAIN" >dns_shodan.txt 2>dns_shodan.err; then
    cat dns_shodan.txt
  else
    note_failure "shodan domain (见 dns_shodan.err)"
    echo "  (无输出,原因见 dns_shodan.err)"
  fi
  echo
  : > counts.txt
  for q in "hostname:*.$DOMAIN" "$DOMAIN"; do
    printf '%-42s -> ' "$q"
    if run_timeout 20 "$SHODAN" count "$q" 2>/dev/null >.count.tmp; then
      tr -d '\r\n' < .count.tmp
    else
      printf '调用失败'
      note_failure "shodan count ($q)"
    fi
    echo
    printf '%-42s -> ' "$q" >> counts.txt
    cat .count.tmp >> counts.txt 2>/dev/null
    printf '\n' >> counts.txt
  done
  rm -f .count.tmp

  # ---------- 2. 分布统计 ----------
  echo "===== [2/8] 端口/产品/组织分布 ====="
  Q="hostname:*.$DOMAIN"
  run_timeout 30 "$SHODAN" stats --facets port:20 "$Q" >facets_port.txt 2>facets_port.err \
    || note_failure "shodan stats port (见 facets_port.err)"
  cat facets_port.txt
  echo "---"
  run_timeout 30 "$SHODAN" stats --facets product:20 "$Q" >facets_product.txt 2>facets_product.err \
    || note_failure "shodan stats product (见 facets_product.err)"
  cat facets_product.txt
  echo "---"
  run_timeout 30 "$SHODAN" stats --facets org:10,country:10,os:10 "$Q" >facets_misc.txt 2>facets_misc.err \
    || note_failure "shodan stats misc (见 facets_misc.err)"
  cat facets_misc.txt
  echo

  # ---------- 3. 主机清单 ----------
  echo "===== [3/8] 主机清单 ====="
  run_timeout 40 "$SHODAN" search \
    --fields ip_str,hostnames,port,os,product,http.title,timestamp \
    --limit 100 "$Q" >hosts_raw.txt 2>hosts_raw.err \
    || note_failure "shodan search (见 hosts_raw.err)"
  cat hosts_raw.txt
  echo

  # ---------- 4. 逐台画像 ----------
  echo "===== [4/8] 逐台主机画像 (host 免费) ====="
  # 提取 IPv4 并过滤掉每段 >255 的伪 IP(版本号、时间戳等),避免把垃圾当主机查询
  grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' hosts_raw.txt 2>/dev/null \
    | awk -F. '$1<=255&&$2<=255&&$3<=255&&$4<=255' | sort -u > ip_list.txt
  if [ -s ip_list.txt ]; then
    while IFS= read -r ip; do
      [ -z "$ip" ] && continue
      printf '  画像 %-18s ... ' "$ip"
      if run_timeout 25 "$SHODAN" host "$ip" > "hosts/$ip.txt" 2>/dev/null && [ -s "hosts/$ip.txt" ]; then
        echo "OK"
      else
        echo "空/失败"
        note_failure "shodan host $ip"
      fi
    done < ip_list.txt
  else
    echo "  (Shodan 无 IPv4 索引,跳过)"
  fi
  echo
else
  echo "===== [1-4/8] 跳过 Shodan 步骤(未找到 CLI) ====="
  note_failure "Shodan CLI 不可用,步骤 1-4 未执行(不能据此判断零索引)"
  : > counts.txt
  : > hosts_raw.txt
  : > ip_list.txt
  echo
fi

# ---------- 5. DNS 子域解析(主动 DNS 查询) ----------
echo "===== [5/8] DNS 子域解析 ====="
if "$PYTHON" "$DNS_TOOL" resolve "$DOMAIN" >subdomains.txt 2>subdomains.err; then
  cat subdomains.txt
else
  note_failure "DNS resolve (见 subdomains.err)"; cat subdomains.err >&2
fi
echo "--- 字典查询 ---"
if "$PYTHON" "$DNS_TOOL" scan "$DOMAIN" >subdomains_extended.txt 2>subdomains_extended.err; then
  cat subdomains_extended.txt
else
  note_failure "DNS scan (见 subdomains_extended.err)"; cat subdomains_extended.err >&2
fi
echo

# ---------- 6. 域级基线 ----------
echo "===== [6/8] 域级 DNS 基线 ====="
if "$PYTHON" "$DNS_TOOL" baseline "$DOMAIN" >dns_baseline.txt 2>dns_baseline.err; then
  cat dns_baseline.txt
else
  note_failure "DNS baseline (见 dns_baseline.err)"; cat dns_baseline.err >&2
fi
if [ "${#EXTRA_DOMAINS[@]}" -gt 0 ]; then
  for extra in "${EXTRA_DOMAINS[@]}"; do
    echo
    echo "### 备用域: $extra"
    if "$PYTHON" "$DNS_TOOL" baseline "$extra" >"dns_baseline_${extra}.txt" 2>"dns_baseline_${extra}.err"; then
      cat "dns_baseline_${extra}.txt"
    else
      note_failure "DNS baseline ($extra)"
    fi
    if "$PYTHON" "$DNS_TOOL" scan "$extra" >"subdomains_${extra}.txt" 2>"subdomains_${extra}.err"; then
      cat "subdomains_${extra}.txt"
    else
      note_failure "DNS scan ($extra)"
    fi
  done
fi
echo

# ---------- 7. 反向解析 ----------
echo "===== [7/8] PTR 反向解析 ====="
if [ -s ip_list.txt ]; then
  # mapfile 是 bash 4 内建,macOS 自带 bash 3.2 没有;改用 POSIX 兼容的 read 循环,
  # 避免在 set -u 下因数组未定义而中途退出。
  IPS=()
  while IFS= read -r _ip; do
    [ -n "$_ip" ] && IPS+=("$_ip")
  done < ip_list.txt
  if "$PYTHON" "$DNS_TOOL" ptr "${IPS[@]}" >reverse.txt 2>reverse.err; then
    cat reverse.txt
  else
    note_failure "DNS ptr (见 reverse.err)"; cat reverse.err >&2
  fi
else
  echo "  (无 IP,跳过)" | tee reverse.txt
fi
echo

# ---------- 8. 证书透明度日志 ----------
# 域名已过白名单,可安全拼进查询串。
DOMAINS=("$DOMAIN")
if [ "${#EXTRA_DOMAINS[@]}" -gt 0 ]; then
  DOMAINS+=("${EXTRA_DOMAINS[@]}")
fi

echo "===== [8/8] 证书透明度日志 (CT) ====="
CURL="$(command -v curl.exe || command -v curl || true)"
if [ -z "$CURL" ]; then
  echo "[警告] 找不到 curl,跳过 CT 步骤。" | tee "${DOMAIN//./_}_ct.txt"
  note_failure "curl 不可用,步骤 8 未执行"
else
  for d in "${DOMAINS[@]}"; do
    tag="${d//./_}"
    echo "--- Cert Spotter: $d ---"
    if ! "$CURL" -sS --max-time 50 \
      "https://api.certspotter.com/v1/issuances?domain=$d&include_subdomains=true&expand=dns_names" \
      -o "${tag}_certspotter.json" 2>"${tag}_certspotter.err"; then
      note_failure "Cert Spotter 查询 ($d, 见 ${tag}_certspotter.err)"
    fi
    # 解析交给独立脚本(不内联 python -c,符合 SKILL.md 自订规则);
    # 脚本显式按 UTF-8 读 JSON,中文 Windows 下不会抛 UnicodeDecodeError。
    if "$PYTHON" "$HERE/parse_ct.py" "${tag}_certspotter.json" > "${tag}_ct.txt" 2>"${tag}_parse_ct.err"; then
      cat "${tag}_ct.txt"
    else
      note_failure "Cert Spotter 解析 ($d, 见 ${tag}_parse_ct.err)"
      cat "${tag}_parse_ct.err" >&2
    fi
  done
fi
echo

# ---------- 收尾 ----------
echo "============================================================"
if [ "$FAILED" -eq 0 ]; then
  echo "数据收集完成,全部保存在: $OUT"
  # 全部成功:把启动时的「进行中」占位重写为空,gen_report 据此判定完整。
  : > "$OUT/_failed_steps.txt"
else
  echo "数据收集【不完整】,产物保存在: $OUT"
  echo "以下 $FAILED 个步骤失败,相关结论不可采信:"
  # 把失败步骤落盘成状态文件,gen_report 读到后会在对应章节标注「数据缺失」,
  # 避免独立运行时把「采集失败」误读成「零索引/无资产」。
  {
    for s in "${FAILED_STEPS[@]}"; do echo "  - $s"; done
  } > "$OUT/_failed_steps.txt"
  for s in "${FAILED_STEPS[@]}"; do echo "  - $s"; done
  echo "警告:失败步骤产生的空文件 != 目标无资产。排查后再下结论。"
fi
echo
echo "下一步(需人工,脚本不替你做):"
echo "  1. 搜索引擎溯源:搜 '$DOMAIN 教务 缴费 统一身份认证',新子域回到 resolve 解析"
echo "  2. 核对 PTR 轮转、DMARC/CAA、IPv6 段"
echo "  3. 生成报告: bash gen_report.sh $DOMAIN"
echo "  4. 检查额度: shodan info"
echo "  5. 数据只留在授权范围内;$OUT 下是第三方资产数据,不要提交进仓库"
echo "============================================================"
if [ -n "$SHODAN" ]; then
  echo "最终额度:"
  "$SHODAN" info 2>/dev/null | head -2
fi

# 有步骤失败则以非零码退出,杜绝"失败被读成零索引"。
[ "$FAILED" -eq 0 ] || exit 3

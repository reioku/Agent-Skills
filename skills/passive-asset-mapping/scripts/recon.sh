#!/usr/bin/env bash
# recon.sh — 被动资产测绘一键数据收集
# 用法: bash recon.sh <主域名> [备用域名...]
#   例: bash recon.sh example.edu.cn example.com
#
# 配置(环境变量,均有默认值):
#   SHODAN_BIN   shodan 可执行路径   默认 shodan(走 PATH)
#   PYTHON_BIN   Python 路径         默认 python3
#   RECON_ROOT   输出根目录          默认 ./recon
#                **别把输出目录指到仓库内**:recon/ 下是第三方目标的资产数据,误提交等于泄露
#   DNS_TOOL     dns_tool.py 路径    默认本脚本同目录
#
# 边界:只查 Shodan 索引 / DNS 解析 / 证书日志,不连目标服务器、不做 TCP/UDP 探测、不验证漏洞。
#       DNS 子域字典查询与逐子域解析属主动 DNS 查询,须在授权范围内运行(见仓库 SECURITY.md)。

set -u
DOMAIN="${1:-}"
if [ -z "$DOMAIN" ]; then
  echo "用法: bash recon.sh <主域名> [备用域名...]"
  echo "例:   bash recon.sh example.edu.cn example.com"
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
  return 0
}
if ! valid_domain "$DOMAIN"; then
  echo "[错误] 域名不合法: $DOMAIN" >&2
  echo "       只允许字母、数字、点和连字符,且不能以点或连字符开头/结尾。" >&2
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
ROOT="${RECON_ROOT:-./recon}"
HERE="$(cd "$(dirname "$0")" && pwd)"
DNS_TOOL="${DNS_TOOL:-$HERE/dns_tool.py}"

# 只有给了完整路径时才往 PATH 里插目录;否则 dirname "shodan" = "." 会把当前目录塞进 PATH,
# 后续调用的 python/sh 就可能被同目录下的同名文件劫持。
case "$SHODAN" in
  */*) export PATH="$(dirname "$SHODAN"):$PATH" ;;
esac

OUT="$ROOT/$DOMAIN"
mkdir -p "$OUT/hosts"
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
  {
    echo "### shodan domain $DOMAIN"
    timeout 30 "$SHODAN" domain "$DOMAIN" 2>/dev/null
  } | tee dns_shodan.txt
  echo
  for q in "hostname:*.$DOMAIN" "$DOMAIN"; do
    printf '%-42s -> ' "$q"
    timeout 20 "$SHODAN" count "$q" 2>/dev/null | tr -d '\r\n'
    echo
  done | tee counts.txt
  echo

  # ---------- 2. 分布统计 ----------
  echo "===== [2/8] 端口/产品/组织分布 ====="
  Q="hostname:*.$DOMAIN"
  timeout 30 "$SHODAN" stats --facets port:20 "$Q" 2>/dev/null | tee facets_port.txt
  echo "---"
  timeout 30 "$SHODAN" stats --facets product:20 "$Q" 2>/dev/null | tee facets_product.txt
  echo "---"
  timeout 30 "$SHODAN" stats --facets org:10,country:10,os:10 "$Q" 2>/dev/null | tee facets_misc.txt
  echo

  # ---------- 3. 主机清单 ----------
  echo "===== [3/8] 主机清单 ====="
  timeout 40 "$SHODAN" search \
    --fields ip_str,hostnames,port,os,product,http.title,timestamp \
    --limit 100 "$Q" 2>/dev/null | tee hosts_raw.txt
  echo

  # ---------- 4. 逐台画像 ----------
  echo "===== [4/8] 逐台主机画像 (host 免费) ====="
  grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' hosts_raw.txt 2>/dev/null | sort -u > ip_list.txt
  if [ -s ip_list.txt ]; then
    while IFS= read -r ip; do
      [ -z "$ip" ] && continue
      printf '  画像 %-18s ... ' "$ip"
      timeout 25 "$SHODAN" host "$ip" > "hosts/$ip.txt" 2>/dev/null
      if [ -s "hosts/$ip.txt" ]; then echo "OK"; else echo "空"; fi
    done < ip_list.txt
  else
    echo "  (Shodan 无 IPv4 索引,跳过)"
  fi
  echo
else
  echo "===== [1-4/8] 跳过 Shodan 步骤(未找到 CLI) ====="
  : > counts.txt
  : > hosts_raw.txt
  : > ip_list.txt
  echo
fi

# ---------- 5. DNS 子域解析(主动 DNS 查询) ----------
echo "===== [5/8] DNS 子域解析 ====="
"$PYTHON" "$DNS_TOOL" resolve "$DOMAIN" | tee subdomains.txt
echo "--- 字典查询 ---"
"$PYTHON" "$DNS_TOOL" scan "$DOMAIN" | tee subdomains_extended.txt
echo

# ---------- 6. 域级基线 ----------
echo "===== [6/8] 域级 DNS 基线 ====="
"$PYTHON" "$DNS_TOOL" baseline "$DOMAIN" | tee dns_baseline.txt
if [ "${#EXTRA_DOMAINS[@]}" -gt 0 ]; then
  for extra in "${EXTRA_DOMAINS[@]}"; do
    echo
    echo "### 备用域: $extra"
    "$PYTHON" "$DNS_TOOL" baseline "$extra" | tee "dns_baseline_${extra}.txt"
    "$PYTHON" "$DNS_TOOL" scan "$extra" | tee "subdomains_${extra}.txt"
  done
fi
echo

# ---------- 7. 反向解析 ----------
echo "===== [7/8] PTR 反向解析 ====="
if [ -s ip_list.txt ]; then
  # shellcheck disable=SC2046
  "$PYTHON" "$DNS_TOOL" ptr $(tr '\n' ' ' < ip_list.txt) | tee reverse.txt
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
else
  for d in "${DOMAINS[@]}"; do
    tag="${d//./_}"
    echo "--- Cert Spotter: $d ---"
    "$CURL" -sS --max-time 50 \
      "https://api.certspotter.com/v1/issuances?domain=$d&include_subdomains=true&expand=dns_names" \
      -o "${tag}_certspotter.json"
    "$PYTHON" -c "
import json,sys
try:
    d=json.load(open(sys.argv[1]))
    print('记录数:',len(d))
    subs=set()
    for r in d:
        ns=r.get('dns_names',[])
        subs.update(n.lower() for n in ns)
        print((r.get('not_before') or '?')[:10],'~',(r.get('not_after') or '?')[:10],'|',','.join(ns)[:120])
    print('唯一域名(%d):'%len(subs),sorted(subs))
except Exception as e:
    print('ERR',e)
" "${tag}_certspotter.json" | tee "${tag}_ct.txt"
  done
fi
echo

# ---------- 收尾 ----------
echo "============================================================"
echo "数据收集完成,全部保存在: $OUT"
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

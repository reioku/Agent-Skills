#!/usr/bin/env bash
# gen_report.sh — 报告生成包装器
# 用法: bash gen_report.sh <域名> [输出目录]
# 配置: PYTHON_BIN (默认 python3), RECON_ROOT (默认 $PWD/recon,不放仓库内)
DOMAIN="${1:-}"
if [ -z "$DOMAIN" ]; then
  echo "用法: bash gen_report.sh <域名> [输出目录]"
  exit 1
fi
shift
PYTHON="${PYTHON_BIN:-python3}"
HERE="$(cd "$(dirname "$0")" && pwd)"
GEN="$HERE/gen_report.py"

# Git Bash 的 /x/ 路径 Python 不认,转成 X:\ 形式(支持任意盘符)
to_win() {
  local p="$1"
  if [[ "$p" =~ ^/([a-zA-Z])/(.*)$ ]]; then
    local drive="${BASH_REMATCH[1]}"
    local rest="${BASH_REMATCH[2]}"
    echo "${drive^^}:\\${rest}" | tr '/' '\\'
  else
    echo "$p"
  fi
}

if [ $# -gt 0 ]; then
  OUTDIR="$(to_win "$1")"
  exec "$PYTHON" "$GEN" "$DOMAIN" "$OUTDIR"
else
  exec "$PYTHON" "$GEN" "$DOMAIN"
fi

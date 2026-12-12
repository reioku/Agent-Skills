#!/usr/bin/env bash
# 双实现一致性校验:Python 与 Node 两套脚本在同一输入下必须产出逐字节相同的文件。
# README 与 references 里"输出逐字节一致"这句话由本脚本保证。
#
# 用法(在仓库任意位置执行均可):
#   bash tests/parity.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPTS="$HERE/../skills/network-traffic-forensics/scripts"

if command -v python3 >/dev/null 2>&1; then PY=python3
elif command -v python >/dev/null 2>&1; then PY=python
else echo "需要在 PATH 里找到 python3 或 python" >&2; exit 1; fi

command -v node >/dev/null 2>&1 || { echo "需要在 PATH 里找到 node" >&2; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# sha256sum 是 GNU 工具,macOS 只有 shasum -a 256
sha() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# 合成夹具:已知明文 + 8 字节重复密钥 XOR 得到密文,再拆成 6 个 hex 分片。
"$PY" - "$TMP" <<'PY'
import pathlib, sys

d = pathlib.Path(sys.argv[1])
key = b"50746829"
pt = b"CONF-2026-12-01|flag{parity_check}"
ct = bytes(b ^ key[i % len(key)] for i, b in enumerate(pt))

(d / "prefix_hex.txt").write_text(b"CONF-2026-12-01|".hex(), encoding="ascii")
(d / "ct.bin").write_bytes(ct)

h = ct.hex()
rows = ["tcp.srcport\thttp.file_data"]
for i in range(0, len(h), 24):
    rows.append("500%02d\t%s" % (i // 24, h[i:i + 24]))
(d / "chunks.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
PY

echo "== reassemble-exfil:python vs node =="
"$PY" "$SCRIPTS/reassemble-exfil.py" \
    --tsv "$TMP/chunks.tsv" --key tcp.srcport --value http.file_data \
    --out "$TMP/py.bin" --decode-chain --decode-out "$TMP/py_dec" > "$TMP/py.log"
node "$SCRIPTS/reassemble-exfil.mjs" \
    --tsv "$TMP/chunks.tsv" --key tcp.srcport --value http.file_data \
    --out "$TMP/js.bin" --decode-chain --decode-out "$TMP/js_dec" > "$TMP/js.log"

cmp -s "$TMP/py.bin" "$TMP/js.bin" || { echo "FAIL: exfil.bin 不一致" >&2; exit 1; }
diff -r "$TMP/py_dec" "$TMP/js_dec" >/dev/null || {
  echo "FAIL: 解码链条产物不一致" >&2
  diff -r "$TMP/py_dec" "$TMP/js_dec" >&2
  exit 1
}
echo "   ok  sha256=$(sha "$TMP/py.bin")"

echo "== reassemble-exfil --dir 混合命名排序:python vs node =="
mkdir -p "$TMP/mixed"
printf 'A' > "$TMP/mixed/1.bin"
printf 'B' > "$TMP/mixed/2.bin"
printf 'C' > "$TMP/mixed/10.bin"
printf 'D' > "$TMP/mixed/part-a.bin"
for order in asc desc; do
  "$PY" "$SCRIPTS/reassemble-exfil.py" --dir "$TMP/mixed" --ext .bin \
      --sort "$order" --out "$TMP/m_py_$order.bin" > "$TMP/m_py_$order.log"
  node "$SCRIPTS/reassemble-exfil.mjs" --dir "$TMP/mixed" --ext .bin \
      --sort "$order" --out "$TMP/m_js_$order.bin" > "$TMP/m_js_$order.log"
  cmp -s "$TMP/m_py_$order.bin" "$TMP/m_js_$order.bin" || {
    echo "FAIL: --dir --sort $order 排序结果不一致" >&2
    exit 1
  }
done
echo "   ok  asc=$(cat "$TMP/m_py_asc.bin") desc=$(cat "$TMP/m_py_desc.bin")"

echo "== xor-decrypt:python vs node =="
"$PY" "$SCRIPTS/xor-decrypt.py" \
    --known-plaintext-hex "$(cat "$TMP/prefix_hex.txt")" \
    --cipher "$TMP/ct.bin" --out "$TMP/py.txt" > "$TMP/pyx.log"
node "$SCRIPTS/xor-decrypt.mjs" \
    --known-plaintext-hex "$(cat "$TMP/prefix_hex.txt")" \
    --cipher "$TMP/ct.bin" --out "$TMP/js.txt" > "$TMP/jsx.log"

cmp -s "$TMP/py.txt" "$TMP/js.txt" || { echo "FAIL: 解密产物不一致" >&2; exit 1; }
grep -q 'flag{parity_check}' "$TMP/py.txt" || { echo "FAIL: 明文未还原" >&2; exit 1; }
echo "   ok  sha256=$(sha "$TMP/py.txt")"

echo "== reassemble-exfil 数字键分歧形态:python vs node =="
# 覆盖 +5 / 1e3 / 0x10 / 前导零 / 小数 / 空串,这些形态曾在两版判定上分歧。
# 修复后统一按「纯十进制整数/小数」判定,分歧键走自然排序,两版必须逐字节一致。
"$PY" - "$TMP" <<'PY'
import pathlib, sys
d = pathlib.Path(sys.argv[1])
# 每行 key 用会触发分歧的形态,value 用可区分的字母,验证排序顺序一致
rows = ["key\tvalue"]
for k, v in [("+5", "A"), ("1e3", "B"), ("0x10", "C"), ("007", "D"), ("1.5", "E"), ("", "F"), (" 12", "G")]:
    rows.append("%s\t%s" % (k, v))
(d / "edge_keys.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
PY
"$PY" "$SCRIPTS/reassemble-exfil.py" \
    --tsv "$TMP/edge_keys.tsv" --key key --value value \
    --keep-empty --out "$TMP/edge_py.bin" > "$TMP/edge_py.log"
node "$SCRIPTS/reassemble-exfil.mjs" \
    --tsv "$TMP/edge_keys.tsv" --key key --value value \
    --keep-empty --out "$TMP/edge_js.bin" > "$TMP/edge_js.log"
cmp -s "$TMP/edge_py.bin" "$TMP/edge_js.bin" || {
  echo "FAIL: 数字键分歧形态下重组顺序不一致" >&2
  echo "  py=$(cat "$TMP/edge_py.bin")" >&2
  echo "  js=$(cat "$TMP/edge_js.bin")" >&2
  exit 1
}
echo "   ok  顺序=$(cat "$TMP/edge_py.bin")"

echo "全部通过"

#!/usr/bin/env python3
"""Rebuild an exfiltration payload from ordered capture fragments, then try common decode chains.

Pure standard library (no third-party packages). Mirrors scripts/reassemble-exfil.mjs.

Usage:
  python3 reassemble-exfil.py --tsv chunks.tsv --key tcp.srcport --value http.file_data \\
      --out out/exfil.bin --decode-chain --decode-out out/decoded
  python3 reassemble-exfil.py --dir out/chunks --ext .bin --out out/exfil.bin --decode-chain
"""

import argparse
import base64
import hashlib
import os
import re
import sys

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
# 数字键判定:纯十进制整数/小数,不含正负号、科学计数法、十六进制。
# 必须与 .mjs 版 _isDecimal 完全一致,否则两版排序分歧、字节序不一致。
_DECIMAL_RE = re.compile(r"^\d+(?:\.\d+)?$")


def natural_key(value):
    """Sort key that mirrors naturalCompare() in the .mjs implementation.

    Numeric runs are zero-padded so plain string comparison reproduces the
    Node comparator for both numeric and mixed (e.g. "1.bin" vs "part-a.bin")
    names. Returning mixed int/str elements would raise TypeError on Python 3.
    """
    parts = re.findall(r"\d+|\D+", str(value))
    return [p.zfill(20) if p.isdigit() else p for p in parts]


MAX_DECODE_BYTES = 32 * 1024 * 1024  # 所有候选解码结果合计上限
MAX_CANDIDATES = 512  # 候选数量上限
MAX_JOINED_BYTES = 64 * 1024 * 1024  # 重组后载荷总量上限,与 read_pcap/reasm 对齐


def _repo_root():
    """返回本脚本所在 skill 仓库的根目录绝对路径(解析符号链接)。"""
    return os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))


def assert_outside_repo(path):
    """拒绝把解密/重组产物写到 skill 仓库内部。

    取证产物是明文凭据、外传载荷,落进仓库工作区后一句 git add . 就进历史。
    防线放在代码里,而不是靠"记得不提交"的自律。

    用 realpath 而非 normpath/abspath:后者不解析符号链接。攻击者
    `ln -s 仓库/out /tmp/link` 再 `--out /tmp/link/plain.bin`,abspath 会得到
    看似在仓库外的路径,但写文件时 OS 跟随链接,明文实际落进仓库。
    realpath 会解析已存在的链接组件,从而正确拦截。
    """
    target = os.path.realpath(os.path.abspath(path))
    root = _repo_root()
    try:
        inside = os.path.commonpath([target, root]) == root
    except ValueError:  # Windows 上不同盘符
        inside = False
    if inside:
        print("拒绝:输出不能落在 skill 仓库内部: " + path, file=sys.stderr)
        print("取证产物是明文凭据/载荷,必须放仓库之外,避免误提交进 git 历史。", file=sys.stderr)
        sys.exit(3)


def decode_chain(buf):
    """Breadth-first decode attempts. Returns list of (label, bytes, depth).

    对不可信输入设总量与数量上限:超过就跳过后续候选,避免解码链把内存放大。
    """
    out = [("raw", buf, 0)]
    seen = {hashlib.sha256(buf).digest()}
    total = len(buf)
    frontier = [(buf, "raw")]
    for depth in range(1, 4):
        if not frontier:
            break
        nxt = []
        for data, label in frontier:
            text = data.decode("latin-1")
            compact = re.sub(r"\s+", "", text)
            tries = []
            if len(compact) > 4 and len(compact) % 2 == 0 and HEX_RE.match(compact):
                tries.append(("hex", bytes.fromhex(compact)))
            if len(compact) > 8 and len(compact) % 4 == 0 and B64_RE.match(compact):
                try:
                    tries.append(("base64", base64.b64decode(compact, validate=True)))
                except Exception:
                    pass
            if len(compact) > 8 and len(compact) % 4 == 0 and B64URL_RE.match(compact):
                try:
                    tries.append(("base64url", base64.urlsafe_b64decode(compact)))
                except Exception:
                    pass
            for kind, decoded in tries:
                sig = hashlib.sha256(decoded).digest()
                if sig in seen:
                    continue
                if len(out) >= MAX_CANDIDATES or total + len(decoded) > MAX_DECODE_BYTES:
                    continue
                seen.add(sig)
                total += len(decoded)
                item = (label + "__" + kind, decoded, depth)
                out.append(item)
                nxt.append((decoded, item[0]))
        frontier = nxt
    return out


def preview(buf, limit=240):
    # 载荷是攻击者可控的,打到 stdout 前剥掉控制字符(含 ANSI 转义、退格等),
    # 避免终端注入;只保留可打印 ASCII 与换行/制表。
    text = buf.decode("latin-1")
    text = "".join(ch if (32 <= ord(ch) <= 126 or ch in "\r\n\t") else "." for ch in text)
    return text[:limit]


def printable_ratio(buf):
    if not buf:
        return 0.0
    ok = sum(1 for b in buf if (32 <= b <= 126) or b in (9, 10, 13))
    return ok / len(buf)


def safe_name(label):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", label)


def main(argv=None):
    ap = argparse.ArgumentParser(add_help=True, description="Reassemble and decode exfil fragments")
    ap.add_argument("--tsv")
    ap.add_argument("--dir")
    ap.add_argument("--key")
    ap.add_argument("--value")
    ap.add_argument("--ext")
    ap.add_argument("--out")
    ap.add_argument("--separator", default="")
    ap.add_argument("--sort", choices=["asc", "desc"], default="asc")
    ap.add_argument("--no-header", action="store_true")
    ap.add_argument("--keep-empty", action="store_true")
    ap.add_argument("--decode-chain", action="store_true")
    ap.add_argument("--decode-out")
    ap.add_argument("--pick")
    args = ap.parse_args(argv)

    if not args.tsv and not args.dir:
        ap.error("one of --tsv or --dir is required")

    pieces = []
    if args.tsv:
        try:
            with open(args.tsv, "r", encoding="utf-8", errors="replace") as fh:
                lines = [ln for ln in fh.read().splitlines() if ln.strip() != ""]
        except OSError as e:
            print("error: 无法读取 TSV 文件: %s" % e, file=sys.stderr)
            return 1
        if not lines:
            print("error: tsv is empty", file=sys.stderr)
            return 1
        header = None
        body = lines
        if not args.no_header:
            header = [h.strip() for h in lines[0].split("\t")]
            body = lines[1:]
        if header is None:
            print("error: tsv has no header; pass --no-header with numeric column order", file=sys.stderr)
            return 1
        try:
            key_idx = [h.lower() for h in header].index(args.key.lower())
            val_idx = [h.lower() for h in header].index(args.value.lower())
        except ValueError:
            print("error: column not found. header=%r key=%s value=%s" % (header, args.key, args.value), file=sys.stderr)
            return 1
        rows = []
        for line in body:
            cols = line.split("\t")
            key = cols[key_idx].strip() if key_idx < len(cols) else ""
            val = cols[val_idx] if val_idx < len(cols) else ""
            if args.keep_empty or val != "":
                rows.append((key, val))
        # 数字键判定必须与 Node 版严格一致,否则两版重组顺序会分裂、字节序不一致。
        # 只把「纯十进制整数/小数」当数字键(不含正负号/科学计数法/十六进制),
        # 那些形态在分片序号场景里是异常值,应走自然排序。
        numeric = bool(rows) and all(k != "" and _DECIMAL_RE.match(k) for k, _ in rows)
        if numeric:
            rows.sort(key=lambda r: float(r[0]), reverse=(args.sort == "desc"))
        else:
            rows.sort(key=lambda r: natural_key(r[0]), reverse=(args.sort == "desc"))
        pieces = [v.encode("utf-8") for _, v in rows]
        print("source=%s rows=%d sortedBy=%s:%s" % (args.tsv, len(rows), "numeric" if numeric else "natural", args.key))
    else:
        try:
            names = [n for n in os.listdir(args.dir) if os.path.isfile(os.path.join(args.dir, n))]
        except OSError as e:
            print("error: 无法读取目录: %s" % e, file=sys.stderr)
            return 1
        if args.ext:
            names = [n for n in names if n.lower().endswith(args.ext.lower())]
        names.sort(key=natural_key, reverse=(args.sort == "desc"))
        pieces = []
        for n in names:
            with open(os.path.join(args.dir, n), "rb") as fh:
                pieces.append(fh.read())
        print("source=%s files=%d" % (args.dir, len(names)))

    sep = args.separator.encode("utf-8") if args.separator else b""
    # 用 b"".join 而非逐片 += 累加:后者是平方复杂度,大载荷会拖垮分析机。
    parts = []
    for i, piece in enumerate(pieces):
        parts.append(piece)
        if sep and i < len(pieces) - 1:
            parts.append(sep)
    joined = b"".join(parts)
    if len(joined) > MAX_JOINED_BYTES:
        print("error: 重组后载荷 %d 字节超过上限 %d,拒绝写入" % (len(joined), MAX_JOINED_BYTES), file=sys.stderr)
        return 1

    out_path = args.out or "exfil.bin"
    assert_outside_repo(out_path)
    parent = os.path.dirname(os.path.abspath(out_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "wb") as fh:
        fh.write(joined)
    digest = hashlib.sha256(joined).hexdigest()
    print("out=%s bytes=%d sha256=%s" % (out_path, len(joined), digest))
    print("printableRatio=%.3f" % printable_ratio(joined))

    if args.decode_chain:
        candidates = decode_chain(joined)
        candidates.sort(key=lambda c: (c[2], -printable_ratio(c[1])))
        print("--- decode chain (depth 0 = raw, deepest = most decoded layer) ---")
        for label, data, depth in candidates:
            print("[depth %d] %s bytes=%d printableRatio=%.3f" % (depth, label, len(data), printable_ratio(data)))
            print("  " + preview(data).replace("\n", " "))
            if args.decode_out and (not args.pick or label == args.pick):
                assert_outside_repo(args.decode_out)
                os.makedirs(args.decode_out, exist_ok=True)
                fp = os.path.join(args.decode_out, safe_name(label) + ".bin")
                with open(fp, "wb") as fh:
                    fh.write(data)
                print("  wrote=" + fp)
        if args.pick and not any(c[0] == args.pick for c in candidates):
            print("error: pick label not found: %s" % args.pick, file=sys.stderr)
            return 1
        if candidates:
            print("deepestCandidate=" + candidates[-1][0])
    return 0


if __name__ == "__main__":
    sys.exit(main())

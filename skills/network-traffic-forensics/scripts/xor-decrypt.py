#!/usr/bin/env python3
"""Derive a repeating XOR key from known plaintext and decrypt a ciphertext buffer.

Pure standard library (no third-party packages). Mirrors scripts/xor-decrypt.mjs.

Usage:
  python3 xor-decrypt.py --known-plaintext-file prefix.bin --cipher ct.bin --out pt.bin
  python3 xor-decrypt.py --known-plaintext "CONF-2026-12-01|" --cipher ct.bin --key-length 8

The derived key is not printed by default (it is sensitive evidence). Add --print-key
when you actually need to read the key in the terminal or quote it in a report.
"""

import argparse
import hashlib
import os
import re
import sys


def printable_ratio(buf):
    if not buf:
        return 0.0
    ok = sum(1 for b in buf if (32 <= b <= 126) or b in (9, 10, 13))
    return ok / len(buf)


def preview(buf, limit=240):
    # 解密结果是攻击者可控的,打到 stdout 前剥掉控制字符,避免终端注入。
    text = buf.decode("latin-1")
    text = "".join(ch if (32 <= ord(ch) <= 126 or ch in "\r\n\t") else "." for ch in text)
    return text[:limit]


def _repo_root():
    return os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))


def assert_outside_repo(path):
    """拒绝把解密产物写到 skill 仓库内部,防止明文凭据被 git add 误提交。

    用 realpath 而非 normpath/abspath:后者只做字符串折叠,不解析符号链接。
    若攻击者 `ln -s 仓库/out /tmp/link` 再 `--out /tmp/link/plain.bin`,
    abspath 会得到 /tmp/link/plain.bin(看似在仓库外),但写文件时 OS 跟随链接,
    明文实际落进仓库。realpath 会解析已存在的链接组件,从而正确拦截。
    """
    target = os.path.realpath(os.path.abspath(path))
    root = _repo_root()
    try:
        inside = os.path.commonpath([target, root]) == root
    except ValueError:
        inside = False
    if inside:
        print("拒绝:输出不能落在 skill 仓库内部: " + path, file=sys.stderr)
        print("解密产物是明文凭据,必须放仓库之外,避免误提交进 git 历史。", file=sys.stderr)
        sys.exit(3)


def xor_with_key(buf, key):
    kl = len(key)
    return bytes(b ^ key[i % kl] for i, b in enumerate(buf))


def detect_period(derived, max_period=None):
    """Smallest p such that derived[i] == derived[i % p] for all i."""
    limit = len(derived) if not max_period else min(len(derived), max_period)
    for p in range(1, limit + 1):
        if all(derived[i] == derived[i % p] for i in range(p, len(derived))):
            return p
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(add_help=True, description="Known-plaintext XOR key derivation")
    ap.add_argument("--known-plaintext")
    ap.add_argument("--known-plaintext-file")
    ap.add_argument("--known-plaintext-hex")
    ap.add_argument("--cipher", required=True)
    ap.add_argument("--key-length", type=int)
    ap.add_argument("--out")
    ap.add_argument("--max-length", type=int, default=64)
    # 密钥本身就是敏感材料:默认不打印,避免随手进入终端历史、截图或交付报告。
    # --no-print-key 保留为兼容旧命令的空开关(默认已不打印)。
    ap.add_argument("--print-key", action="store_true", help="把推导出的 keyHex/keyAscii 打印到 stdout")
    ap.add_argument("--no-print-key", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    plain = b""
    try:
        if args.known_plaintext_file:
            with open(args.known_plaintext_file, "rb") as fh:
                plain = fh.read()
        elif args.known_plaintext_hex:
            plain = bytes.fromhex(re.sub(r"\s+", "", args.known_plaintext_hex))
        elif args.known_plaintext is not None:
            plain = args.known_plaintext.encode("utf-8")
    except ValueError as e:
        print("error: --known-plaintext-hex 不是合法十六进制: %s" % e, file=sys.stderr)
        return 1
    except OSError as e:
        print("error: 无法读取已知明文文件: %s" % e, file=sys.stderr)
        return 1

    if not plain:
        print("error: known plaintext is empty; cannot derive a key", file=sys.stderr)
        return 1

    try:
        with open(args.cipher, "rb") as fh:
            cipher = fh.read()
    except OSError as e:
        print("error: 无法读取密文文件: %s" % e, file=sys.stderr)
        return 1
    if not cipher:
        print("error: ciphertext is empty", file=sys.stderr)
        return 1

    span = min(len(plain), len(cipher))
    derived = bytes(cipher[i] ^ plain[i] for i in range(span))

    if args.key_length is not None and args.key_length <= 0:
        print("error: --key-length must be a positive integer, got %r" % args.key_length, file=sys.stderr)
        return 1

    if args.key_length:
        if len(plain) < args.key_length:
            print("error: known plaintext (%d bytes) is shorter than --key-length %d; supply more known plaintext" % (len(plain), args.key_length), file=sys.stderr)
            return 1
        key = derived[:args.key_length]
    else:
        period = detect_period(derived, args.max_length)
        if period is None:
            print("error: no repeating period found in the derived key bytes; pass --key-length explicitly", file=sys.stderr)
            return 1
        key = derived[:period]
        ratio = printable_ratio(xor_with_key(cipher, key))
        print("detectedKeyLength=%d derivedKeyBytes=%d printableRatio=%.3f" % (period, len(derived), ratio))
        if len(derived) < period * 2:
            print("warning: known plaintext covers less than 2 key periods, the detected length may be a divisor of the true key length")

    decrypted = xor_with_key(cipher, key)
    if args.print_key:
        print("keyHex=" + key.hex())
        print("keyAscii=" + preview(key))
    print("cipherBytes=%d printableRatio=%.3f" % (len(cipher), printable_ratio(decrypted)))
    print("sha256=" + hashlib.sha256(decrypted).hexdigest())
    print("preview: " + preview(decrypted).replace("\n", " "))
    if args.out:
        assert_outside_repo(args.out)
        parent = os.path.dirname(os.path.abspath(args.out))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out, "wb") as fh:
            fh.write(decrypted)
        print("out=" + args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

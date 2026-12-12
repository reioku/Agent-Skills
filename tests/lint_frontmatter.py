#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SKILL.md frontmatter 校验:只允许已知键,挡回会被部分平台拒绝的字段。

背景:license 等键在部分 skill 运行时的 frontmatter 解析器里不被识别,
会导致加载失败;许可信息已由仓库根 LICENSE 覆盖,frontmatter 里冗余。
本脚本不依赖任何外部 skill-creator 安装,CI 直接跑。

用法: python3 tests/lint_frontmatter.py
退出码: 0 全部通过;1 存在非法/缺失字段。
"""
import glob
import os
import re
import sys

ALLOWED = {"name", "description", "metadata"}
REQUIRED = {"name", "description"}

root = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
files = sorted(glob.glob(os.path.join(root, "skills", "*", "SKILL.md")))
if not files:
    print("未找到任何 SKILL.md")
    sys.exit(1)

bad = 0
for path in files:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    rel = os.path.relpath(path, root)
    m = re.match(r"\A---\s*\n(.*?)\n---\s*\n", text, re.S)
    if not m:
        print("[FAIL] %s: 缺少 frontmatter 分隔" % rel)
        bad += 1
        continue
    keys = []
    for line in m.group(1).splitlines():
        km = re.match(r"^([A-Za-z][A-Za-z0-9_-]*)\s*:", line)
        if km:
            keys.append(km.group(1))
    unknown = [k for k in keys if k not in ALLOWED]
    missing = [k for k in REQUIRED if k not in keys]
    if unknown or missing:
        if unknown:
            print("[FAIL] %s: 非法键 %s (允许: %s)" % (rel, ", ".join(unknown), ", ".join(sorted(ALLOWED))))
        if missing:
            print("[FAIL] %s: 缺少必需键 %s" % (rel, ", ".join(missing)))
        bad += 1
    else:
        print("[OK] %s" % rel)

if bad:
    print("frontmatter 校验失败: %d 个文件不合规" % bad)
    sys.exit(1)
print("frontmatter 校验通过: %d 个文件" % len(files))

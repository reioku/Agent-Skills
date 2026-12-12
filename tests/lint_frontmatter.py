#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SKILL.md frontmatter 校验。

检查项(与 README 的约定保持一致):
  1. 只允许已知键,挡回部分平台解析器不认识的字段
  2. 必需键 name / description 存在
  3. name 与所在目录名一致、kebab-case、≤64 字符
  4. description ≤1024 字符

ALLOWED 里的 license / allowed-tools 是 Agent Skills 规范中的合法字段:
许可信息虽有仓库根 LICENSE 覆盖,仍允许声明;allowed-tools 用于最小权限声明。

本脚本不依赖任何外部 skill-creator 安装,CI 直接跑。

用法: python3 tests/lint_frontmatter.py
退出码: 0 全部通过;1 存在非法/缺失字段。
"""
import glob
import os
import re
import sys

ALLOWED = {"name", "description", "license", "allowed-tools", "metadata"}
REQUIRED = {"name", "description"}
NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
NAME_MAX = 64
DESC_MAX = 1024

root = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
files = sorted(glob.glob(os.path.join(root, "skills", "*", "SKILL.md")))
if not files:
    print("未找到任何 SKILL.md")
    sys.exit(1)


def parse_frontmatter(text):
    """返回 {key: value}。支持 `key: value`、`key: >` 与 `key: |` 折行写法。"""
    m = re.match(r"\A---\s*\n(.*?)\n---\s*\n", text, re.S)
    if not m:
        return None
    data = {}
    cur = None
    for line in m.group(1).splitlines():
        top = re.match(r"^([A-Za-z][A-Za-z0-9_-]*)\s*:\s*(.*)$", line)
        if top and not line[:1].isspace():
            cur = top.group(1)
            data[cur] = [top.group(2)]
        elif cur is not None and line.strip():
            data[cur].append(line.strip())
    out = {}
    for key, parts in data.items():
        value = " ".join(p for p in parts if p).strip()
        # 去掉块标量指示符(| / > 及可选的 - + 修饰)
        value = re.sub(r"^[|>][+-]?\s*", "", value)
        out[key] = value
    return out


bad = 0
for path in files:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    rel = os.path.relpath(path, root)
    meta = parse_frontmatter(text)
    if meta is None:
        print("[FAIL] %s: 缺少 frontmatter 分隔" % rel)
        bad += 1
        continue

    problems = []
    unknown = [k for k in meta if k not in ALLOWED]
    missing = [k for k in REQUIRED if k not in meta]
    if unknown:
        problems.append("非法键 %s (允许: %s)" % (", ".join(unknown), ", ".join(sorted(ALLOWED))))
    if missing:
        problems.append("缺少必需键 %s" % ", ".join(missing))

    name = meta.get("name", "")
    if name:
        if len(name) > NAME_MAX:
            problems.append("name 过长 (%d > %d)" % (len(name), NAME_MAX))
        if not NAME_RE.match(name):
            problems.append("name 不是 kebab-case: %r" % name)
        expected = os.path.basename(os.path.dirname(path))
        if name != expected:
            problems.append("name 与目录名不一致: %r != %r" % (name, expected))

    desc = meta.get("description", "")
    if desc and len(desc) > DESC_MAX:
        problems.append("description 过长 (%d > %d)" % (len(desc), DESC_MAX))

    if problems:
        for p in problems:
            print("[FAIL] %s: %s" % (rel, p))
        bad += 1
    else:
        print("[OK] %s (name=%s, description=%d 字符)" % (rel, name, len(desc)))

if bad:
    print("frontmatter 校验失败: %d 个文件不合规" % bad)
    sys.exit(1)
print("frontmatter 校验通过: %d 个文件" % len(files))

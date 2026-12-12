#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SKILL.md frontmatter 校验。

检查项(与 README 的约定、Agent Skills 规范保持一致):
  1. 只允许规范里的已知键,挡回平台解析器不认识的字段
  2. 必需键 name / description 存在
  3. name 与所在目录名一致、kebab-case、≤64 字符
  4. description ≤1024 字符
  5. compatibility ≤500 字符(规范里的可选字段,声明环境要求)

ALLOWED 里的 license / allowed-tools / compatibility 都是 Agent Skills 规范中的
合法字段:许可信息虽有仓库根 LICENSE 覆盖仍允许声明;allowed-tools 用于最小权限
声明;compatibility 用于写环境要求(如「需要 bash 4+ 与 jq」)。

本脚本不依赖任何外部 skill-creator 安装,CI 直接跑;validate() 同时被
tests/test_tools.py 直接调用,所以判定逻辑集中在这一个函数里。

用法: python3 tests/lint_frontmatter.py
退出码: 0 全部通过;1 存在非法/缺失字段。
"""
import glob
import os
import re
import sys

ALLOWED = {"name", "description", "license", "allowed-tools", "compatibility", "metadata"}
REQUIRED = {"name", "description"}
NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
NAME_MAX = 64
DESC_MAX = 1024
COMPAT_MAX = 500


def parse_frontmatter(text):
    """返回 {key: value}。支持 `key: value`、`key: >` 与 `key: |` 折行写法。"""
    m = re.match(r"\A---\s*\n(.*?)\n---\s*\n", text, re.S)
    if not m:
        return None
    data = {}
    cur = None
    dup = set()
    for line in m.group(1).splitlines():
        top = re.match(r"^([A-Za-z][A-Za-z0-9_-]*)\s*:\s*(.*)$", line)
        if top and not line[:1].isspace():
            cur = top.group(1)
            # 重复键:Agent Skills 规范要求重复/非法 YAML 拒绝加载,校验器应与之对齐。
            if cur in data:
                dup.add(cur)
            data[cur] = [top.group(2)]
        elif cur is not None and line.strip():
            data[cur].append(line.strip())
    out = {}
    for key, parts in data.items():
        value = " ".join(p for p in parts if p).strip()
        # 去掉块标量指示符(| / > 及可选的 - + 修饰)
        value = re.sub(r"^[|>][+-]?\s*", "", value)
        out[key] = value
    # 重复键不进 out(避免静默覆盖),交由 validate 报错。
    if dup:
        out["__dup_keys__"] = ", ".join(sorted(dup))
    return out


def validate(meta, dirname):
    """返回问题列表;空列表表示合规。dirname 用于核对 name 与目录名一致。"""
    problems = []
    unknown = [k for k in meta if k not in ALLOWED]
    missing = [k for k in REQUIRED if k not in meta]
    if "__dup_keys__" in meta:
        problems.append("重复键 %s (规范要求重复 YAML 拒绝加载)" % meta["__dup_keys__"])
        del meta["__dup_keys__"]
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
        if dirname and name != dirname:
            problems.append("name 与目录名不一致: %r != %r" % (name, dirname))

    desc = meta.get("description", "")
    # 空 description 也要拦:description 是唯一触发依据,空串等于技能装不上还拿绿灯。
    # 之前用 `if desc and ...` 会让 description: "" 静默通过,这是校验漏洞。
    # 只在键存在(即不在 missing 里)时才额外判空,避免与「缺少必需键」重复报。
    if "description" in meta and not desc.strip():
        problems.append("description 为空")
    elif len(desc) > DESC_MAX:
        problems.append("description 过长 (%d > %d)" % (len(desc), DESC_MAX))

    compat = meta.get("compatibility", "")
    if compat and len(compat) > COMPAT_MAX:
        problems.append("compatibility 过长 (%d > %d)" % (len(compat), COMPAT_MAX))

    return problems


def main():
    root = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    files = sorted(glob.glob(os.path.join(root, "skills", "*", "SKILL.md")))
    if not files:
        print("未找到任何 SKILL.md")
        return 1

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

        dirname = os.path.basename(os.path.dirname(path))
        problems = validate(meta, dirname)
        if problems:
            for p in problems:
                print("[FAIL] %s: %s" % (rel, p))
            bad += 1
        else:
            print("[OK] %s (name=%s, description=%d 字符)"
                  % (rel, meta.get("name"), len(meta.get("description", ""))))

    if bad:
        print("frontmatter 校验失败: %d 个文件不合规" % bad)
        return 1
    print("frontmatter 校验通过: %d 个文件" % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main())

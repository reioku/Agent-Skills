#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""解析 Cert Spotter 返回的 JSON(certspotter.json),输出可读的 CT 记录摘要。

单独成文件而非内联 `python -c`:
- 符合 SKILL.md「命令含内联 python 被安全策略拦截:把逻辑写成 .py 文件再运行」的自订规则;
- 便于显式指定 UTF-8 编码,避免中文 Windows 下 open() 按 GBK 读 JSON 抛 UnicodeDecodeError。

用法:
  python3 parse_ct.py <certspotter.json>
"""
import json
import sys


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    path = sys.argv[1]
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        print("ERR: 文件不存在: %s" % path, file=sys.stderr)
        return 1
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        print("ERR: 无法解析 %s: %s" % (path, e), file=sys.stderr)
        return 1

    print("记录数:", len(data))
    subs = set()
    for r in data:
        ns = r.get("dns_names", [])
        subs.update(n.lower() for n in ns)
        print((r.get("not_before") or "?")[:10], "~", (r.get("not_after") or "?")[:10],
              "|", ",".join(ns)[:120])
    print("唯一域名(%d):" % len(subs), sorted(subs))
    return 0


if __name__ == "__main__":
    sys.exit(main())

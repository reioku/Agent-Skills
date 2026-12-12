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

    # Cert Spotter 正常返回 list[dict];但出错/额度耗尽/上游变更时可能返回 dict
    # (如 {"error": "..."})或其它非 list 结构。这里不假设结构,逐条防御性解析,
    # 畸形条目静默跳过而非抛 AttributeError 崩掉整个解析。
    if isinstance(data, dict):
        # dict 形式通常是错误响应,不是记录列表;报错并退出,不要当作零记录。
        print("ERR: Cert Spotter 返回了错误对象而非记录列表: %s" % str(data)[:200], file=sys.stderr)
        return 1
    if not isinstance(data, list):
        print("ERR: 未知的 CT 返回结构: %r" % type(data).__name__, file=sys.stderr)
        return 1

    print("记录数:", len(data))
    subs = set()
    for r in data:
        if not isinstance(r, dict):
            continue  # 跳过非 dict 条目,不崩
        ns = r.get("dns_names", [])
        # dns_names 应为 list[str];若上游返回单个字符串,按单元素处理,
        # 而不是按字符迭代把 "abc" 拆成 a,b,c。
        if isinstance(ns, str):
            ns = [ns]
        elif not isinstance(ns, list):
            continue
        names = [str(n) for n in ns if isinstance(n, str)]
        subs.update(n.lower() for n in names)
        print((r.get("not_before") or "?")[:10], "~", (r.get("not_after") or "?")[:10],
              "|", ",".join(names)[:120])
    print("唯一域名(%d):" % len(subs), sorted(subs))
    return 0


if __name__ == "__main__":
    sys.exit(main())

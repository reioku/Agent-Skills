#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把路径归一化为解析符号链接后的绝对路径,供 recon.sh 判定输出目录是否落在仓库内。

单独成文件而非内联 `python -c`:
- 符合 SKILL.md「命令含内联 python 被安全策略拦截:把逻辑写成 .py 文件再运行」的自订规则;
- os.path.normpath 只做纯字符串折叠(./ 与 ../),**不解析符号链接**。若 RECON_ROOT
  被设成指向仓库内部的符号链接,normpath 会放行,数据实际写进仓库。realpath 会先解析
  链接再折叠。gen_report.py 与取证脚本(xor-decrypt / reassemble-exfil)的写入防线
  也都用 realpath,强度一致——任何一处用 normpath 都会成为符号链接绕过的缺口。

用法:
  python3 normpath_real.py <路径>       # 成功:stdout 打印归一化绝对路径,exit 0
                                        # 失败:stderr 报错,exit 1(调用方须 abort 而非放行)
"""
import os
import sys


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    path = sys.argv[1]
    try:
        resolved = os.path.realpath(path)
    except Exception as e:
        print("ERR: 无法解析路径 %r: %s" % (path, e), file=sys.stderr)
        return 1
    print(resolved)
    return 0


if __name__ == "__main__":
    sys.exit(main())

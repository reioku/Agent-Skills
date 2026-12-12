# 贡献指南

感谢你对 Agent-Skills 的关注。这是一个安全工具的 Skill 仓库，贡献前请先了解本仓库的几处**硬约束**——它们不是风格偏好，而是安全边界。

## 核心原则

1. **只读、被动、不越权**：所有脚本默认不做主动探测、不写仓库内部、不碰目标凭据。改动脚本时，先确认它符合 `skills/*/SKILL.md` 里声明的边界。
2. **双实现逐字节一致**：凡是有 Python 与 Node 双实现的脚本（`reassemble-exfil`、`xor-decrypt`），两版必须对同一输入产出逐字节相同的输出。改一处必须同步改另一处，并补 `tests/parity.sh` 的覆盖。
3. **畸形输入不崩溃**：任何非法参数、截断文件、超限输入都只应返回一行错误 + 非零退出码，**不得抛 traceback**。
4. **第三方数据按数据处理**：Shodan 标题、DNS TXT、证书 SAN 等目标侧可控内容，进报告时必须过围栏与脱敏，不得裸放进正文。

## 提交前自检

在本地跑一遍 CI 的全部检查（`ci.yml` 里有的都过一遍）：

```bash
# 单元测试
python3 -m unittest discover -s tests -p "test_*.py" -v

# frontmatter 校验
python3 tests/lint_frontmatter.py

# 双实现一致性
bash tests/parity.sh

# 语法检查
git ls-files -z '*.py' | xargs -0 -r python -m py_compile
git ls-files -z '*.mjs' | xargs -0 -r -n1 node --check
git ls-files -z '*.sh' | xargs -0 -r -n1 bash -n
```

## 文档示例地址约定

文档、注释、测试夹具里的 IPv4/IPv6 示例**只能用保留段**，禁止用真实公网地址（会引导读者照抄打到真实目标）：

- IPv4 文档段：`203.0.113.0/24`、`198.51.100.0/24`、`192.0.2.0/24`（RFC 5737）
- IPv4 内网段：`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`（RFC 1918）
- 域名示例：`example.com`、`example.org`（RFC 2606）
- IPv6 文档段：`2001:db8::/32`（RFC 3849）

CI 有专门的「文档示例地址保留段检查」步骤，违反会红。

## 资源上限

所有解析器、解码器、重组逻辑都要有资源上限（单包 64 MiB、流重组 64 MiB、解码链 32 MiB、流数 100000 等）。新增解析路径时，先想清楚「恶意输入能把它撑多大」，并设上限。

## 提交规范

- 提交信息用 `type(scope): 描述` 格式（`fix` / `docs` / `test` / `chore` / `refactor`）。
- 涉及安全边界的改动，提交信息里写清楚「改了什么防线、为什么」。
- 不提交任何真实目标的数据、凭据、抓包文件。

## 报告安全问题

不要开公开 issue 讨论可能的安全漏洞。请直接联系维护者，或在 `SECURITY.md` 指定的渠道报告。

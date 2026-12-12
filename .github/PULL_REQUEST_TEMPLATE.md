## 这个 PR 做了什么

<!-- 一句话说明改动目的 -->

## 自查清单(技能类仓库必勾)

- [ ] 不含真实目标数据(真实域名、真实 IP、真实案件 pcap、客户名)
- [ ] 不含任何可用凭据(API key、token、口令、私钥、Cookie);如需示例,用前 4 字符 + 长度 + 哈希
- [ ] 示例地址使用文档保留段(RFC 5737、RFC 3849、IANA 示例域名)或本地管理位 MAC
- [ ] 改了 `skills/*/SKILL.md` 时有对应说明;新增 skill 时 `name` 与目录名一致且为 kebab-case
- [ ] 本地跑过 `bash tests/parity.sh`、`python3 tests/lint_frontmatter.py` 与 `python3 -m unittest discover -s tests -p "test_*.py"`(或等 CI 绿灯)

## 备注

<!-- 影响范围、后续计划、已知限制 -->

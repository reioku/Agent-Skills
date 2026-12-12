# Agent-Skills

[![CI](https://github.com/reioku/Agent-Skills/actions/workflows/ci.yml/badge.svg)](https://github.com/reioku/Agent-Skills/actions/workflows/ci.yml)
[![CodeQL](https://img.shields.io/badge/CodeQL-enabled-success)](https://github.com/reioku/Agent-Skills/security/code-scanning)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/reioku/Agent-Skills/blob/main/LICENSE)

安全分析与取证场景的 **Agent Skill** 集合:抓包取证(`network-traffic-forensics`)与被动资产测绘(`passive-asset-mapping`),附零依赖(纯标准库)的解析代码资产。

A collection of **Agent Skills** for security analysis and forensics: network traffic forensics (`network-traffic-forensics`) and passive asset mapping (`passive-asset-mapping`), with zero-dependency (stdlib-only) parsing libraries.

> **定位 / What it is** — 把"怎么分析流量 / 怎么摸清资产面"固化成可复用的 skill,而不是每次从零写命令。每个 skill 自带流程、可证伪判据与确定性脚本,Python/Node 双实现逐字节一致。
> Turns "how to analyze traffic / map an asset surface" into reusable skills — each with a procedure, falsifiable criteria, and deterministic scripts; the Python/Node implementations produce byte-identical output.

**为什么可信 / Why trust it**:
- 零第三方运行时依赖,攻击面最小;供应链安全到位(action 钉 SHA、最小权限)。 / Zero runtime dependencies; supply-chain hardened (pinned action SHAs, least-privilege CI).
- 每个脚本带资源上限与输入白名单,防畸形输入 OOM 与注入。 / Every script enforces resource caps and input allowlists against malformed input.
- 35+ 单元测试 + 双实现逐字节一致(CI 强制校验)。 / 35+ unit tests plus byte-identical dual implementations, enforced in CI.

仓库根目录与远端 `reioku/Agent-Skills` 一一对应;下文相对路径一律以仓库根为起点,不含本机绝对路径。
The repository root maps 1:1 to the remote `reioku/Agent-Skills`; relative paths below start from the repo root.

## 目录结构

```
agent-skills/                      ← 仓库根
├── skills/                         ← 每个 skill 一个目录,统一放这里
│   ├── network-traffic-forensics/
│   │   ├── SKILL.md                ← 唯一入口(frontmatter 决定触发)
│   │   ├── references/             ← 9 份按需加载的参考手册
│   │   └── scripts/                ← 外传重组 / XOR 密钥推导(Python 3 与 Node 双实现)
│   └── passive-asset-mapping/
│       ├── SKILL.md                ← 被动资产测绘入口
│       ├── references/             ← 6 份参考手册(环境/Shodan/DNS/CT/判读/报告)
│       └── scripts/                ← dns_tool / 一键测绘 / 报告生成(环境变量注入路径)
├── libs/                           ← 代码资产,与 skill 解耦,按需引用
│   ├── plib.py                     ← 零依赖 pcap/IP/TCP/UDP/DNS/HTTP + lz4 + protobuf + SLS 解码
│   └── README.md
├── docs/                           ← 说明性文档,不参与 skill 加载
│   ├── DESIGN.md                   ← 设计决策与「为什么」(零依赖/双实现/资源上限等取舍)
│   ├── workflow-intake.md          ← 从其它会话回收工作流的提示词
│   ├── eval-example-with-skill.md  ← 评测样例:带 skill 一路
│   └── eval-example-baseline.md    ← 评测样例:无 skill 基线
├── README.md  LICENSE  NOTICE  SECURITY.md
├── .gitignore  .gitattributes
├── tests/parity.sh                 ← 双实现一致性校验
├── tests/lint_frontmatter.py       ← SKILL.md frontmatter 校验(name/长度/未知键/compatibility)
├── tests/test_tools.py             ← 单元测试(畸形 pcap / 重组上限 / 域名白名单 / 密钥默认不打印)
└── .github/
    ├── workflows/ci.yml            ← CI:语法检查 + frontmatter + 单测 + 一致性校验
    ├── dependabot.yml              ← 每周检查钉住的 action 是否该升级
    └── PULL_REQUEST_TEMPLATE.md    ← PR 自查清单(不含真实目标数据/凭据)
```

## 新增一个 skill

1. 建目录 `skills/<skill-name>/`,里面放 `SKILL.md`(必须)、`references/`、`scripts/`。
2. frontmatter 至少要有 `name` 与 `description`;`name` 必须与目录名一致且为 kebab-case。
3. **`description` 是唯一的触发依据**,必须写清三件事:
   - **What** — 一句话说清能力边界
   - **When** — 用户会怎么说(含中英文实际会用的短语)
   - **Near misses** — 哪些相邻请求**不该**触发它
4. 正文只放执行规则(流程、输出契约、失败处理)。背景、协议清单、长表格拆进 `references/`,
   主文件用相对路径引用,避免每次触发都把全文灌进上下文。
5. 自查清单:
   - 主文件 ≤ 500 行
   - `references/` 里提到的链接都能解析
   - 没有 README.md / CHANGELOG.md / install.sh 这类给人看的文件(挤占模型上下文)
   - 不写 ALWAYS / NEVER / MUST,写"为什么这么做"和"不这么做的后果"
6. 提交:

```bash
git add skills/<skill-name>
git commit -m "feat: add <skill-name> skill"
git tag v1.2.0        # 新增 skill 属于次版本号,按需调整;git tag 是版本真源
git push -u origin main --tags
```

`npx skills add` 会自动发现 `skills/<name>/SKILL.md`,所以新增完别人一条命令就能装上。

## 安装

### 用 skills CLI(跨 agent 一条命令)

> 供应链提示:CLI 是 npm 上的第三方包。下面的命令**锁定了版本**,升级前请自行审阅其变更;
> 更保守的做法是用「手动复制 / 本机开发」两节的办法,只取本仓库的文本文件。

```bash
# 看看仓库里有什么(先审阅再安装)
npx skills@1.10.1 add reioku/Agent-Skills --list

# 全局安装,指定 agent
npx skills@1.10.1 add reioku/Agent-Skills --skill network-traffic-forensics -g -a claude-code -a codex -a cursor -a copilot

# Windows 上符号链接需要开发者模式或管理员权限,不行就加 --copy
npx skills@1.10.1 add reioku/Agent-Skills --skill network-traffic-forensics -g -a claude-code --copy
```

### 手动复制

| Agent | 项目级 | 用户级 |
|---|---|---|
| Claude Code | `.claude/skills/` | `~/.claude/skills/` |
| Codex | `.agents/skills/` | `~/.agents/skills/` |
| Cursor | `.agents/skills/`、`.cursor/skills/` | `~/.cursor/skills/` |
| GitHub Copilot | `.github/skills/`、`.agents/skills/`、`.claude/skills/` | `~/.copilot/skills/`、`~/.agents/skills/` |
| Gemini CLI | `.gemini/skills/` 或 `.agents/skills/` | `~/.gemini/skills/` 或 `~/.agents/skills/` |
| MiniMax Code | `<repo>/.minimax/skills/` | `~/.minimax/skills/` |

`.agents/skills/` 是共享目录,多数 agent 也认它;一个项目要服务所有 agent 就同时放 `.claude/skills/`。

### 本机开发(MiniMax Code)

把仓库里的 skill 目录通过目录联接挂到 `%USERPROFILE%\.minimax\skills\`,改源即生效,不用重装。
仓库放哪都行,下面 `<repo>` 指本仓库根目录:

```powershell
cmd /c "mklink /J %USERPROFILE%\.minimax\skills\network-traffic-forensics <repo>\skills\network-traffic-forensics"
cmd /c "mklink /J %USERPROFILE%\.minimax\skills\passive-asset-mapping  <repo>\skills\passive-asset-mapping"
```

## 打包一份可移植副本(拷到云电脑)

```powershell
Compress-Archive -Path "skills\network-traffic-forensics" -DestinationPath "$env:TEMP\network-traffic-forensics-v1.2.0.zip" -Force
```

zip 不入库(`.gitignore` 已排除 `*.zip`),需要时现打,避免仓库里堆二进制。

## network-traffic-forensics 做什么

从抓包文件出发,还原"谁在什么时候、和谁、用什么协议、传了什么",并给出可追溯的证据链:

- **环境三档**:A 有 tshark / B 只有 python3 / C 都没有。沙箱无 scapy/dpkt/tshark 且 PyPI 不可达时走纯标准库路线
- 流程:基线 → 定向过滤 → 物证提取 → 外传链还原 → 密钥推导 → C2 判定 → 时间线 → 交付
- **可证伪判据**:残留恒 0、字节守恒、零命中作为证据、合成 pcap 端到端自测
- 自带两个确定性脚本(Python 3 与 Node 双实现,输出逐字节一致,由 `tests/parity.sh` 在 CI 里校验):
  - `reassemble-exfil` — 分片重组 + 多层解码链,按解码深度排序候选,`--pick` 精确取层
  - `xor-decrypt` — 已知明文推导重复 XOR 密钥,**周期检测**判定真实密钥长度;密钥默认不打印(避免随手进终端历史和交付稿),需要时加 `--print-key`

## passive-asset-mapping 做什么

从域名/组织名出发,只用被动数据源还原公网资产面,产出带置信度和来源标注的资产清单与暴露面评估:

- **四路数据源交叉**:Shodan 索引 / DNS 正反解 / 证书透明度日志 / 搜索引擎收录。零索引只当观测结果,不当安全结论
- **一键脚本**:`recon.sh <域> [备用域...]` 自动跑完规模摸底、分布统计、主机画像、子域查询、PTR、CT 六类收集
- **通用 DNS 工具**:`dns_tool.py` 的 resolve/scan/baseline/ptr/txt 五个子命令,域名参数化(修掉了中文 GBK 解码、fe80::1 误抓、CNAME 遮蔽三个坑)
- **报告生成**:`gen_report.py` 读测绘输出生成 Markdown 骨架;判断与横向对比人工填
- **判读框架**:区分"暴露面真收敛"/"信息化程度低"/"观测盲区"三种零索引的安全含义,列出常见误判

不做 TCP/UDP 探测、不连目标页面、不做 TLS 握手、不验证漏洞;DNS 层会发起解析类查询(含子域字典查询),使用前须确认授权范围。主动扫描需资产所有者书面授权。

```bash
# 配置(都有默认值,按本机实际路径改;别把输出目录指到仓库里)
export SHODAN_BIN=shodan          # 指向 shodan 可执行文件
export PYTHON_BIN=python3
export RECON_ROOT="$HOME/recon"

# 一键测绘 + 生成报告(在仓库根目录执行)
bash skills/passive-asset-mapping/scripts/recon.sh school.example
bash skills/passive-asset-mapping/scripts/gen_report.sh school.example
```

> 文档约定:所有示例地址都用保留值,不指向任何真实目标——域名用 RFC 2606 的
> `school.example` / `example.com`,IP 用 RFC 5737 的 `203.0.113.0/24`、`198.51.100.0/24`、
> `192.0.2.0/24`,IPv6 用 RFC 3849 的 `2001:db8::/32`。取证场景里「内网主机外传」的示例
> 会用 RFC 1918 内网段(如 `10.0.3.x`)作外传源,同样不指向真实第三方。照抄示例只会打到
> 空地址或你自己的内网,不会骚扰真人。

## 快速上手(network-traffic-forensics)

```bash
# 1. 固定原件 + 读元信息
sha256sum capture.pcap | tee out/sha256.txt
tshark -r capture.pcap -q -z io,phs

# 2. 抽字段(云电脑已抽好的 TSV 直接用)
tshark -r capture.pcap -Y 'http.request.method == "POST"' -T fields \\
  -e tcp.srcport -e http.file_data -E header=y -E separator=, > out/chunks.tsv

# 3. 重组 + 解码链
python3 skills/network-traffic-forensics/scripts/reassemble-exfil.py \\
  --tsv out/chunks.tsv --key tcp.srcport --value http.file_data \\
  --out out/exfil.bin --decode-chain --decode-out out/decoded

# 4. 已知明文推导密钥并解密
python3 skills/network-traffic-forensics/scripts/xor-decrypt.py \\
  --known-plaintext-file out/prefix.bin --cipher out/decoded/raw__hex__base64.bin \\
  --out out/plain.txt
```

## libs/

`plib.py` 是零依赖(纯标准库)的 pcap/IP/TCP/UDP/DNS/HTTP 解析库,附带 lz4 块解压、protobuf 字段读取、
阿里云 SLS 上报体解码与 TCP 流重组。适合在没有 tshark 的环境里做第一层解析。

> 说明:配套的 `tlslib.py`(ClientHello / SNI / JA3 / h2 帧)当前**未包含在本仓库**,
> 需要时从你的工作区补入 `libs/`。

## 使用边界与免责

本仓库是安全分析与取证的**工具与方法**集合,不是攻击工具。

- 只对你有权处理的资产使用:自己的系统、书面授权范围、或公开的演练/教学材料。
- 抓包与流量分析会接触真实凭据与个人数据:仅在授权范围内留存,报告里脱敏,用完按所在组织的数据保留策略销毁。
- 被动测绘仍会向 DNS 与第三方 API 发起查询;子域字典查询属于 DNS 层主动查询,是否允许由使用者按授权自行判断。
- 本仓库按 MIT 许可"按现状"提供,不附带任何担保;因使用造成的后果由使用者承担。
- 发现仓库内的安全或合规问题,见 `SECURITY.md`(内含本仓库已启用的密钥扫描、CodeQL、分支规则集清单)。

## 许可与致谢

本仓库代码以 MIT 许可发布(见 `LICENSE`)。

`skills/network-traffic-forensics/SKILL.md` 中的 tshark 命令词表参考了
[`plurigrid/asi`](https://github.com/plurigrid/asi) 的 `performing-network-packet-capture-analysis`(MIT),
见 `NOTICE`。仅参考通用命令语法,未复制任何文件或文本。

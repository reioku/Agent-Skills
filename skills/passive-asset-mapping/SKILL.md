---
name: passive-asset-mapping
description: |
  Map an organization's internet-facing assets from passive sources and DNS queries: Shodan index
  queries, DNS resolution (forward/reverse), certificate transparency logs, and search-engine
  discovery. Produce a confidence-tagged asset inventory plus an exposure assessment with
  explicit limitations. Load this skill when the user mentions 资产测绘 / 资产梳理 / 被动测绘 /
  信息收集 / 子域枚举 / Shodan / CT 日志 / 证书透明度 / 暴露面 / 影子资产, hands over a domain
  or IP to investigate, asks "这所学校/公司网上有哪些资产" or "查一下某个域的安全状况", or wants
  a read-only reconnaissance report. Do NOT use it for active scanning, vulnerability scanning,
  port scanning against a target, penetration testing, or any operation that sends packets to
  the target (those need written authorization); not for network traffic capture analysis
  (that is network-traffic-forensics); not for website/app traffic analytics (PV/UV/埋点).
compatibility: Requires bash 4+ (or POSIX sh with perl for timeouts), Python 3.8+, curl; Shodan CLI optional (set SHODAN_BIN). recon.sh 已在 macOS 兼容(mapfile/timeout 有降级)。
metadata:
  version: 1.0.2
---

# Passive asset mapping

从一个域名/组织名出发,用被动数据源还原它的公网资产面,产出带置信度和来源标注的资产清单与暴露面评估。
不向目标发起 TCP/UDP 探测:只查 Shodan 已有索引、DNS 解析、证书透明度日志、搜索引擎公开收录;DNS 层会发出解析类查询(含子域字典查询)。

## Inputs to collect

- **授权确认(第一步)**:先问清"这个目标是否在你的授权范围内",得到明确答复再开始;没有授权就只做通用讲解,不对具体目标做资产盘点
- 目标标识:主域名(必需),备用域名/旧域、已知 IP 段、关联实体(如母体机构)可选
- 边界:不做 TCP/UDP 探测、不验证漏洞;DNS 解析与子域字典查询属于 DNS 层主动查询,须在授权范围内进行
- 交付形态:对话结论 / 资产清单 / Markdown 报告文件
- 环境路径:Shodan CLI 与脚本的位置(见 `references/environment-setup.md`),由 `SHODAN_BIN` / `PYTHON_BIN` / `RECON_ROOT` 三个环境变量注入,不写死本机路径

## 核心原则(先读,决定所有判断)

1. **零索引不是安全结论**。Shodan 查不到只说明"这个引擎此刻没收录",不等于目标无资产。IPv6、CDN 源站、干净 banner、通配符证书都会造成"隐形"。判断必须多源交叉(DNS + CT + 搜索引擎)。判据见 `references/interpretation.md`。
2. **区分被动与主动**。只用被动源与 DNS 解析,不连目标页面、不做 TLS 握手、不发 TCP/UDP 探测、不验证漏洞。注意子域字典查询与逐子域解析都是**主动 DNS 查询**,报告里要把这条边界写清楚,别写成"未向目标发包"。
3. **每个结论带来源与置信度**。资产清单标注数据来源(Shodan/DNS/CT/搜索)和置信度(高/中/低),不把推测写成事实。
4. **OS 指纹不可信**。Shodan 的 Windows/XP 之类是 TCP 协议栈推测,同主机常自相矛盾,不能当漏洞证据。

## Procedure

工作约定:所有产物写进会话内 `recon/<目标>/` 或用户指定目录;原始数据保留,不覆盖。

1. **环境自检**
   确认 `shodan --version`、Python、DNS 工具可用;查 `shodan info` 看额度。
   没有 Shodan 额度时 `count`/`stats`/`host`/`domain` 多数仍可用,`search` 带过滤器需额度。
   环境搭建与额度规则见 `references/environment-setup.md`。

2. **DNS 与规模摸底**
   `shodan domain <域>` 拿 DNS 记录;`shodan count` 统计 `hostname:*.域` 规模;
   `dns_tool.py baseline <域>` 取全类型记录(A/AAAA/NS/MX/SOA/TXT/CAA/DMARC)。
   重点看:根域是否被 CNAME 遮蔽(会导致 MX/TXT/SPF/DMARC 读不到)、NS 是否自有、DMARC 策略、有无 CAA。
   命令与坑见 `references/dns-playbook.md`。

3. **资产清单导出**
   `shodan search --fields ... "hostname:*.域"` 导主机清单;对清单里的 IP 逐个 `shodan host` 画像(免费)。
   Shodan 零索引时,转用 `dns_tool.py scan <域>` 字典查询 + 搜索引擎溯源补资产(主动 DNS 查询,确认授权范围内再做)。
   Shodan 命令与过滤器词表见 `references/shodan-queries.md`。

4. **子域与关联实体**
   字典查询子域、PTR 反解已知 IP(连查 5 次看是否轮转=共享主机)、核查与关联实体是否共用 IP/证书/NS。
   搜索公开收录的系统入口(教务/缴费/统一身份认证等),字典外的系统往往靠这里挖出来。
   见 `references/dns-playbook.md` 与 `references/ct-and-search.md`。

5. **证书透明度日志**
   Cert Spotter / crt.sh 查历史证书,提取历史子域、签发 CA、证书类型(DV/OV)、有效期演变。
   全是 `*.域` 通配符时,CT 里看不到具体子域——这既是好防御也让测绘失真,要写明。
   见 `references/ct-and-search.md`。

6. **交叉验证与判读**
   对每条"隐形"结论找原因:IPv6 盲区 / CDN 隐藏源站 / banner 无特征 / 通配符切断关联 / 查询方式错。
   区分"暴露面真收敛"和"信息化程度低"和"观测盲区"——三者的安全含义完全不同。
   判据与横向对比方法见 `references/interpretation.md`。

7. **交付**
   生成资产清单表(带来源/置信度)+ 评估报告。报告骨架可用 `scripts/gen_report.py` 自动生成,
   但判断、横向对比、局限声明需人工填。模板与输出契约见 `references/report-template.md`。

> 一键脚本 `scripts/recon.sh <域> [备用域...]` 可自动跑完第 2–5 步的数据收集,
> `scripts/gen_report.sh <域>` 生成报告骨架。脚本路径配置见 `references/environment-setup.md`。

## Output contract

- 目录:`recon/<目标>/` 下保留 `counts.txt`、`facets_*.txt`、`hosts_raw.txt`、`hosts/<IP>.txt`、
  `subdomains*.txt`、`dns_baseline.txt`、`reverse.txt`、`*_ct.txt` 等原始数据
- 报告必含:目标与方法声明、资产清单表(列:资产/类型/解析或归属/置信度/数据来源)、
  关键发现、与同类目标横向对比(可选)、局限与边界
- 每个结论可追溯到具体命令与数据文件;只有结论没有证据的不写
- 必须声明:被动快照、非安全审计、OS 指纹不可信、未做 TCP/UDP 探测与漏洞验证(DNS 解析类查询已发出)
- 区分"被动可观测到的"与"实际可能存在的",不用观测结果替代安全结论

## Failure handling

- **Shodan 零索引**:换 DNS 字典 + CT + 搜索引擎,不要据此断言"无资产"
- **`search` 报 403 / `Requires membership`**:账户等级不够;用 count/stats/host 等免费项,或说明需学术/付费升级
- **查组件命中极少**:裸关键词只匹配 banner 字面,改用 `http.component:<名字>` / `product:<名字>`
- **一堆子域指向 fe80::1**:多半是 nslookup 输出解析抓错了 DNS 服务器地址;只解析"名称:"之后的段
- **中文 nslookup 输出匹配不到**:输出是 GBK 编码,用 `decode("gbk","replace")`
- **NS/MX/TXT 读不到**:根域 CNAME 遮蔽,或 nslookup 这类记录不带"名称:"行,改取答案段原文
- **Python 不认 Git Bash 的 /d/ 路径**:转换成 `D:\` 形式再传给 Python
- **命令含内联 python 被安全策略拦截**:把逻辑写成 .py 文件再运行
- **ct.sh/crt.sh 超时**:换 Cert Spotter,或多试几次;两个源至少有一个能出数据

## 参考手册

按需读,不要一次全读:

| 文件 | 什么时候读 |
|---|---|
| `references/environment-setup.md` | 开局:装 Shodan CLI、配 key、额度规则、脚本路径配置 |
| `references/shodan-queries.md` | 用 Shodan 命令、选过滤器、理解额度消耗时 |
| `references/dns-playbook.md` | DNS 解析、子域查询、PTR、中文编码与 CNAME 遮蔽的坑 |
| `references/ct-and-search.md` | 查证书日志、搜索引擎溯源、发现字典外系统时 |
| `references/interpretation.md` | 判读"隐形"原因、置信度分级、区分安全含义、横向对比 |
| `references/report-template.md` | 写报告、资产清单表、输出契约时 |

## scripts/

| 脚本 | 用途 |
|---|---|
| `dns_tool.py` | 通用 DNS 工具:resolve / scan / baseline / ptr / txt,域名参数化 |
| `recon.sh` | 一键数据收集(Shodan + DNS + CT + PTR),需要 Shodan CLI 环境 |
| `gen_report.py` / `gen_report.sh` | 读取测绘输出生成 Markdown 报告骨架 |

## Examples

输入:`school.example`,用户问"这所学校外网有哪些资产,安全状况如何"。
输出:`recon/school.example/` 下全套原始数据 + 报告:Shodan 索引数、去重 IP 数、端口/产品分布、
子域清单(带来源)、CT 历史子域、DMARC/CAA 状态;结论区分"暴露面收敛"与"信息化程度低",
列出局限(被动快照、未验证漏洞),并写明 DNS 层解析类查询已发出、未做 TCP/UDP 探测。

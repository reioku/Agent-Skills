---
name: network-traffic-forensics
description: |
  Analyze PCAP/PCAPNG captures for incident response and digital forensics: triage the
  capture, recover transferred files and credentials, reconstruct exfiltration chains,
  identify C2 and beaconing, and deliver an evidence-backed timeline plus IOC list.
  Load this skill when the user mentions 流量分析 / 网络流量 / 抓包 / 抓流量 / 包分析 /
  pcap / pcapng / Wireshark / tshark, hands over a capture file to investigate or report
  on, or asks what happened on the wire during an incident window. Do NOT use it for
  website or app traffic analytics (GA4、埋点、PV/UV 指标), for deploying live capture or
  IDS on production links, or for pure pcap file-format questions.
compatibility: Python 3.8+ or Node 18+ (dual implementations); tshark optional. 取证脚本拒绝把产物写到仓库内。
metadata:
  version: 1.1.1
---

# Network Traffic Forensics

从抓包文件出发,还原"谁在什么时候、和谁、用什么协议、传了什么",并给出可追溯的证据链。

## Inputs to collect

- **授权确认(第一步)**:先问清"这份流量是否在你的授权范围内、你是否有权处理其中的内容(可能含他人凭据/隐私)"。得到明确答复再开始;没有授权就只做通用讲解,不接触具体抓包。取证接触的是他人流量与凭据,比资产测绘更需要先确认有权处理。
- 捕获文件路径与时间范围(先把无关时段切掉,能省掉大部分无效检索)
- 事件假设:怀疑谁在干什么(C2 对话?数据外传?凭据泄露?横向移动?)——没有假设时只做基线,别在大包里凭感觉翻
- 是否能看到明文载荷(TLS/QUIC 加密只能做元数据侧分析)
- 交付形态:对话结论 / 报告文件 / IOC 清单
- 命令在哪台机器执行(云电脑 Linux / 本机 Windows),决定用哪套命令
- 抓包来源与位置:网关旁路 / 终端 / 手机(PCAPdroid)。抓包点决定可见性,手机抓包另有专属坑,见 `references/mobile-capture.md`

## Procedure

工作约定:所有产物写进 `out/`,原件只读、不移动、不改名。

1. **固定原件**
   `sha256sum capture.pcap | tee out/sha256.txt`
   原因:报告里的每个结论都要能指回唯一的文件字节;取证第一步永远是固定原件。

2. **环境分档自检,并读取捕获元信息**
   `tshark -v` → `capinfos -a -e -c -d -u capture.pcap`;没有 tshark 时先确认还有什么可用(`python3 -V` / `node -v` / PyPI 是否可达)
   原因:tshark 缺失或版本差异会让 `-z` 统计、`--export-objects` 静默产出空结果而不报错;capinfos 给出的起止时间、包数、丢包数是后续时间线的基线。
   按结果分档继续:A 档(tshark 可用)走第 4–7 步现成命令;B 档(无 tshark 但有 python3)自建纯标准库解析器,先用合成 pcap 自测再下结论;C 档(两者都无)只做元数据层分析,并在局限里写明"内容不可解"。
   原因:沙箱常常没有 scapy/dpkt/tshark 且 PyPI 不可达,"没有工具"不是停工理由,但结论边界必须写清楚。探测命令见 `references/environment-setup.md`。

3. **第一遍:建立基线,不带假设**
   协议分布 `tshark -r capture.pcap -q -z io,phs`;端点 `... -z endpoints,ip`;会话 `... -z conv,tcp`
   原因:先回答"这个包里是什么",才能判断某个协议算不算异常;反过来会把自己的预期当成证据。
   外部给定的提取结果(别人做的字段表、现成的 TSV)先与原始字节逐条核对一致再用;不一致要在报告里写明差异,否则后面所有结论都建在二手材料上。
   B 档自建解析器时,先用合成 pcap 做端到端自测再继续,否则"没报错但结果是空"发现不了。判据见 `references/falsifiable-criteria.md`。

4. **第二遍:按假设定向过滤**
   过滤器选型见 `references/protocol-playbooks.md`(HTTP/FTP/SMB2/DNS/TLS/ICMP/TFTP 各有固定特征)。
   原因:外传、C2、凭据泄露的协议特征是确定的,按假设过滤比全包翻找快一到两个数量级。

5. **提取物证(两条路径都要走)**
   - 协议对象落盘:`tshark -r capture.pcap --export-objects http,out/obj_http -q`(落盘即可直接算哈希)
   - 会话上下文:`tshark -r capture.pcap -q -z "follow,tcp,ascii,0"`(保留交互顺序,能看到命令序列)
   原因:前者能给出独立可哈希的物证,后者能看出"谁先做了什么";只看其中一个都会漏掉一整类结论。

6. **还原外传链**
   `python3 scripts/reassemble-exfil.py --tsv out/chunks.tsv --key tcp.srcport --value http.file_data --out out/exfil.bin --decode-chain --decode-out out/decoded`(等价 Node 实现:`node scripts/reassemble-exfil.mjs`,两版输出逐字节一致)
   原因:分片外传按序拼接后才是真载荷;错序会产生乱码,很容易被误判成"加密"而就此停手。脚本按解码深度输出候选层(hex→base64 等),`--pick <label>` 可只取指定层喂给下一步。
   选层依据:解码链会同时产出多个"看着像密文"的分支,凭熵高低选必然选错。用"已知前缀自洽 + 往返校验"两项独立证据确认,方法见 `references/encoding-layers.md`。

7. **推导密钥并解码载荷**
   `python3 scripts/xor-decrypt.py --known-plaintext-file out/prefix.bin --cipher out/decoded/raw__hex__base64.bin --out out/plain.txt`(等价 Node 实现:`node scripts/xor-decrypt.mjs`)
   原因:已知明文(固定前缀、固定字段结构、已知密钥派生规则)往往比暴力破解更早给出结果。省略 `--key-length` 时脚本从已知明文推出的密钥字节里检测周期来判定真实密钥长度;已知明文不足两个密钥周期时会给出警告。
   密钥默认**不打印**:密钥本身就是敏感材料,默认输出会被终端历史、截图、交付稿带走。需要核对或复核时显式加 `--print-key`,脚本才会打印 `keyHex`/`keyAscii`。
   已知明文同理**不要写进命令行**:`--known-plaintext "口令前缀"` 会留在 shell 历史与进程列表(`ps`/任务管理器)里。默认用 `--known-plaintext-file` 把那段固定头存成小文件再喂,或用 `--known-plaintext-hex` 从管道/procsub 传入。

8. **判定 C2 与失陷主机**
   要求 ≥2 个独立信号交叉:周期性 + 低抖动、罕见外联目的地址、协议语义异常(出站行为与角色不符)、异常长度的请求或响应。
   原因:单一信号(只有周期性)也可能是正常心跳、监控轮询、软件更新,误报会让整份报告失去可信度。下结论前对照 `references/false-positives.md` 逐条自检。

9. **拉时间线**
   两条轴并排:捕获时间(`frame.time_epoch`)与源主机时间(HTTP `Date`、应用日志时间戳),并记录抓包点的时区与时钟漂移。
   原因:事件调查里先后顺序决定因果;两个时钟不一致时不做偏移校正,跨源对齐会得出反向结论。

10. **交付**
    写 `out/report.md`(模板见 `references/forensics-methodology.md`)与 `out/ioc.csv`。
    原因:结论、证据、IOC 三者分离,评审与后续处置才能直接消费;混在一段话里就没法复用。

## Output contract

- 目录:`out/sha256.txt`、`out/triage.txt`、`out/obj_*/`、`out/streams/`、`out/report.md`、`out/ioc.csv`
- `report.md` 必含:范围与文件指纹、时间线、发现项(每项带证据文件与命令引用)、IOC 表、未决问题与局限
- 每条发现必须可追溯到具体命令与输出文件;只有结论没有证据的不写进报告
- 载荷类发现附上还原路径(hex→base64→XOR 每一层)与往返校验结果,让复核者能一步重放
- `ioc.csv` 列:`type,value,first_seen,last_seen,confidence,evidence`
- 产物默认落在工作区内的 `out/`;需要跨会话保留时**先向用户确认**目标目录再写,不要擅自在工作区之外创建目录。附归档清单(文件名 + SHA-256 + 字节数),因为工作区可能被重置
- **凭据脱敏**:明文口令/令牌/http.authorization/ftp 的 PASS 等,写进 `report.md` 时**默认只保留前 4 字符 + 长度 + SHA-256**,不落盘完整值;确需全文(作为物证)时显式向用户说明并只在归档产物里保留,报告正文仍走脱敏。这与你可能读到的 `references/tshark-cookbook.md`/`protocol-playbooks.md` 里的**提取命令**是两回事——那些命令是"抓出来看",输出到屏幕,不代表可以直接写进报告
- 报告以 Markdown 为准;可选加 HTML(自行用 pandoc 转)与 JSON 版供程序化比对,但仓库不提供一键生成工具;交付前自查:报告里引用的每个文件,此刻是否还存在

## Failure handling

- **加密流量看不到内容**:只做元数据(方向、长度、时序、SNI、JA3),并把"内容不可见"写进局限,不编造内容结论
- **抓包截断或丢包**:重组失败会表现为缺口,用 `capinfos` 的 dropped/duplicate 计数佐证,别把缺口当结论
- **校验和大量 Bad**:先怀疑本机网卡 offload,不要当成篡改证据
- **查不到异常**:回到第 3 步基线换假设,而不是加大过滤条件把噪声筛掉
- **时间戳缺失或漂移**:先量化偏移再决定用哪个时钟
- **tshark 报字段不存在**:字段名随版本变化,先 `tshark -G fields | grep -i <关键词>` 确认
- **自研解析器没做过合成包自测**:结论不可用。先按 `references/falsifiable-criteria.md` 第 4 条自测,再继续
- **结论与脚本数字对不上**:多半是两份脚本口径不同或早期版本残留,指定权威版再报数
- **报告引用的文件不见了**:产物没落在持久路径,按 `references/forensics-methodology.md` 的归档要求重新导出

## Windows (win32) platform notes

```powershell
# 指纹
Get-FileHash -Algorithm SHA256 capture.pcap | Format-List | Out-File -Encoding UTF8 out/sha256.txt
# 元信息(Wireshark 自带 capinfos.exe)
& "C:\Program Files\Wireshark\capinfos.exe" -a -e -c -d -u capture.pcap
# 基线
& "C:\Program Files\Wireshark\tshark.exe" -r capture.pcap -q -z io,phs
# 导出对象
& "C:\Program Files\Wireshark\tshark.exe" -r capture.pcap --export-objects http,out/obj_http -q
```

- 读文本一律 `-Encoding UTF8`:PowerShell 5.1 默认按 GBK 解码,会把中文和二进制摘要读花。
- 症状实例:UTF-8 中文 Markdown 在 `Get-Content`(不带 `-Encoding`)下 140 行会被读成 101 行——**看起来像文件损坏,其实是解码问题**,先加 `-Encoding UTF8` 复核再下结论。
- 路径含空格用 `& "..."` 调用;`--export-objects` 的目标目录用反斜杠且不要带尾部斜杠。
- 云电脑(Linux)上用本文件其余部分的原生命令,两套命令语义一致,只是 shell 不同。
- 脚本两套实现等价,按现场可用性选 `python3 scripts/*.py` 或 `node scripts/*.mjs`;PowerShell 里调用 python 用 `python`,不是 `python3`。

## 参考手册

按需读,不要一次全读:

| 文件 | 什么时候读 |
|---|---|
| `references/environment-setup.md` | 开局:环境三档探测与目录约定 |
| `references/tshark-cookbook.md` | 要过滤器、字段抽取、导出对象、follow stream、TLS 口径时 |
| `references/protocol-playbooks.md` | 按协议定位可疑流量时(HTTP/FTP/SMB2/DNS/TLS/ICMP/UDP 信标/明文凭据/私有协议) |
| `references/falsifiable-criteria.md` | 自建解析器,或要证明"没报错但结果对不对"时(第 4 条合成包自测必读) |
| `references/encoding-layers.md` | 判断 body 是 hex/base64/二进制,或多个解码分支要选层时 |
| `references/private-protocol-re.md` | 遇到应用私有协议、云厂商上报体、IM 私有帧格式时 |
| `references/mobile-capture.md` | 抓包来自手机(PCAPdroid/Termux)、VPN/隧道场景时 |
| `references/false-positives.md` | 下结论前自检,避开已知的结论层误判 |
| `references/forensics-methodology.md` | 写报告与 IOC 表时(报告模板、IOC 列定义、交付工程) |

## Examples

输入:`capture.pcap`,怀疑内网主机 10.0.3.21 外传数据。
输出:`out/report.md` 记录该主机向 `203.0.113.77:8080` 分 6 次 POST 十六进制分片,按 `tcp.srcport` 排序重组后经 Base64 解码得到 50 字节密文,用已知前缀推导出的 8 字节 XOR 密钥解密成功;`out/ioc.csv` 列出该 IP 与域名。

## 参考与许可

命令词表参考 `plurigrid/asi` 的 `performing-network-packet-capture-analysis`(MIT)。仅参考命令语法,
未复制其任何文件或文本;详见仓库 `NOTICE`。

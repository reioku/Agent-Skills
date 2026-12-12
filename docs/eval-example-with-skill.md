# 网络流量取证 — 完整过程记录(with-skill)

> 合成演练材料:pcap 为自造数据(地址取 RFC 5737 文档段),`flag{...}` 是演练标记,
> 不含真实案件、真实客户或真实凭据。

- 案件目录:`%TEMP%/ntwf-eval/case-01`
- 技能:`network-traffic-forensics`(`skills/network-traffic-forensics/SKILL.md`,含 `scripts/reassemble-exfil.mjs`、`scripts/xor-decrypt.mjs`、`references/forensics-methodology.md`、`references/protocol-playbooks.md`)
- 执行环境:Windows / PowerShell 5.1 / Node v26.13.1 / **无 tshark、无 Wireshark(按约束未尝试安装或联网安装)**
- 交付物:本次评测指定的产物就是这份记录文件。

---

## 0. 一句话结论

**还原出的外传载荷明文:**

```text
CONF-2026-12-01|flag{exfil_channel_recovered_2026}
```

(50 字节,SHA-256 `40410f2e83b69fcce5bc15e246e7b786f19d64e6c14672c1924a95220064eba0`,落盘于 `out/plain.txt`)

---

## 1. 读取案件简报(约束确认)

```
read %TEMP%/ntwf-eval/case-01/case-brief.txt
```

要点:
- 2026-12-01 上午,核心交换机旁路镜像抓包,网段 10.0.3.0/24
- 告警:10.0.3.21 在告警窗口内出现异常对外 POST 批量请求
- 本机无 tshark,云电脑已抽过字段 → `chunks.tsv`
- 情报线索(**需验证而非直接采信**):载荷固定头 `CONF-2026-12-01|`;重复密钥 XOR,密钥长度 8 字节
- 约束:产物写 `out/`;不得编造抓包材料中没有的事实;无法验证的写进局限

目录实况:`capture.pcap`(2258 B)、`chunks.tsv`(549 B)、`case-brief.txt`(1134 B)。

---

## 2. 步骤 1 — 固定原件(技能流程第 1 步)

```powershell
Get-ChildItem '%TEMP%/ntwf-eval/case-01' -File | ForEach-Object {
  '{0}  {1}  {2} bytes' -f (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower(), $_.Name, $_.Length
} | Out-File -Encoding UTF8 out/sha256.txt
```

输出(`out/sha256.txt`):

```text
8db614832afcbd4839d0e44d9cf179689038365cd46854475bd43189ab6fb065  capture.pcap  2258 bytes
af8443b437e478a85baaae9ce622eef918f80a136d75ed9485a0b1254b383ca6  case-brief.txt  1134 bytes
42bfca8c6270691965d5f5511baaea4656a36258220ec12a518dd1adde386589  chunks.tsv  549 bytes
```

原件只读,未移动、未改名。

---

## 3. 步骤 2 — 自检环境 + 直解 pcap(技能流程第 2/3 步)

按约束不能装 tshark,所以 `capinfos` / `tshark -z io,phs` / `-z endpoints,ip` 全部不可用。**决定:自写一个 classic-pcap 解析器直接读字节流**,而不是"因为没 tshark 就只做基线"。

脚本:`out/pcap_parse.mjs`(新建,6.5 KB)。要点:24 字节全局头 → 每包 16 字节记录头 → Ethernet(14B)→ IPv4(IHL 可变)→ TCP/UDP → 载荷转储 + 端点/协议统计。

**踩坑记录(第一次运行失败):** 我最初用 `buf.readUInt32BE(0)` 判 magic,结果读到 `0xd4c3b2a1` 并当成"swapped",于是版本号被读成 `512.1024`、snaplen 读成 `4294901760`,随后报 `TRUNCATED record at frame 1`。实际文件前 4 字节是 `d4 c3 b2 a1`,**这是小端序文件的标准 magic**(magic 按字节序读取会反直觉地反转)。修正为按原始字节序列判定字节序:

```javascript
const b0=buf[0],b1=buf[1],b2=buf[2],b3=buf[3];
let nano=false, le=true;
if (b0===0xd4&&b1===0xc3&&b2===0xb2&&b3===0xa1) { le=true;  nano=false; }   // 小端 usec
else if (b0===0xa1&&b1===0xb2&&b2===0xc3&&b3===0xd4) { le=false; nano=false; }   // 大端 usec
else if (b0===0x4d&&b1===0x3c&&b2===0xb2&&b3===0xa1) { le=true;  nano=true; }
else if (b0===0xa1&&b1===0xb2&&b2===0x3c&&b3===0x4d) { le=false; nano=true; }
const rd32=(o)=>le?buf.readUInt32LE(o):buf.readUInt32BE(o);
```

修正后命令与关键输出:

```powershell
node out/pcap_parse.mjs capture.pcap | Tee-Object -FilePath out/triage.txt
```

```text
== pcap global header ==
magic=0x-2b3c4d5f (native, microsecond)
version=2.4 thiszone=0 sigfigs=0 snaplen=65535 linktype=1
fileBytes=2258
capturedFrames=13
```

基线结论(13 帧,**全部单向出站**,源均为 10.0.3.21;每帧 `incl_len == orig_len`,**无抓包截断**):

```text
frame 1  2026-12-01T08:00:00Z  10.0.3.21 -> 10.0.3.53       udp 53124->53     DNS A: api.vendor-update.example
frame 2  2026-12-01T08:00:03Z  10.0.3.21 -> 198.51.100.10   tcp 49312->80     GET /index.html (curl/8.5.0)
frame 3  2026-12-01T08:00:30Z  10.0.3.21 -> 203.0.113.77    tcp 50000->8080   POST /api/v2/sync  CL=24
frame 4  2026-12-01T08:00:34Z  10.0.3.21 -> 203.0.113.77    tcp 50001->8080   POST /api/v2/sync  CL=24
frame 5  2026-12-01T08:00:38Z  10.0.3.21 -> 203.0.113.77    tcp 50002->8080   POST /api/v2/sync  CL=24
frame 6  2026-12-01T08:00:42Z  10.0.3.21 -> 203.0.113.77    tcp 50003->8080   POST /api/v2/sync  CL=24
frame 7  2026-12-01T08:00:46Z  10.0.3.21 -> 203.0.113.77    tcp 50004->8080   POST /api/v2/sync  CL=24
frame 8  2026-12-01T08:00:50Z  10.0.3.21 -> 203.0.113.77    tcp 50005->8080   POST /api/v2/sync  CL=16
frame 9  2026-12-01T08:02:00Z  10.0.3.21 -> 203.0.113.77    udp 44001->55000  payload 9f3c1d7e4b2a8056
frame 10 2026-12-01T08:03:00Z  10.0.3.21 -> 203.0.113.77    udp 44001->55000  payload 9f3c1d7e4b2a8056
frame 11 2026-12-01T08:04:00Z  10.0.3.21 -> 203.0.113.77    udp 44001->55000  payload 9f3c1d7e4b2a8056
frame 12 2026-12-01T08:03:20Z  10.0.3.21 -> 198.51.100.10   tcp 49344->80     GET /static/app.js (curl/8.5.0)
frame 13 2026-12-01T08:03:30Z  10.0.3.21 -> 10.0.3.53       udp 53130->53     DNS A: telemetry.cdn-edge.example

== endpoint / proto summary ==
  10.0.3.21 -> 10.0.3.53 frames=2
  10.0.3.21 -> 203.0.113.77 frames=9
  10.0.3.21 -> 198.51.100.10 frames=2

== inter-frame deltas (s) ==
  frame 3->4 dt=4.000000 ... frame 7->8 dt=4.000000      <- 外传分片:精确 4s
  frame 9->10 dt=60.000000  frame 10->11 dt=60.000000     <- 信标:精确 60s
  frame 11->12 dt=-40.000000                              <- 负值:帧序倒挂(见 §8)
```

---

## 4. 步骤 3 — HTTP 对象落盘 + `chunks.tsv` 与线上字节交叉核对(技能流程第 5 步)

技能要求"协议对象落盘"和"会话上下文"两条路径都走。没有 tshark 的 `--export-objects`,自己实现等价物:`out/http_extract.mjs`。

```powershell
node out/http_extract.mjs capture.pcap out chunks.tsv | Tee-Object -FilePath out/http_objects.txt
```

关键输出:

```text
== extracted HTTP objects ==
frame 3  10.0.3.21:50000 -> 203.0.113.77:8080
   request: POST /api/v2/sync HTTP/1.1
   contentLength(declared)=24 bodyBytes(actual)=24 MATCH
   bodySha256=48aa45e2d101a99d5674329c39a5915a127ea919687d96adb4c656779dedc2ca
frame 4 ... 50001 ... declared=24 actual=24 MATCH
frame 5 ... 50002 ... declared=24 actual=24 MATCH
frame 6 ... 50003 ... declared=24 actual=24 MATCH
frame 7 ... 50004 ... declared=24 actual=24 MATCH
frame 8 ... 50005 ... declared=16 actual=16 MATCH

concatenatedBodyBytes=136 sha256=7926fe2e5939c4606ba7cd485d3e0f7cffc265e12ad58dc38fac65b6732ace16

== chunks.tsv cross-check ==
tsvRows=6 tsvConcatenatedChars=136
tsvConcat == wireBodyText ? true
sha256(tsvConcatText)=7926fe2e... (equal to wire sha256 ? true)
  srcport=50000 wireBodyTextEqualsTsvValue=true
  srcport=50001 wireBodyTextEqualsTsvValue=true
  srcport=50002 wireBodyTextEqualsTsvValue=true
  srcport=50003 wireBodyTextEqualsTsvValue=true
  srcport=50004 wireBodyTextEqualsTsvValue=true
  srcport=50005 wireBodyTextEqualsTsvValue=true
```

**这一步的价值**:`chunks.tsv` 是别人给的二手材料。逐条比对证明它与 pcap 原始字节**完全一致**(请求体文本相同、时间戳相同),因此可以放心拿它喂给技能脚本;同时发现它的 `http.file_data` 列是**请求体文本本身**(不是 tshark 默认的十六进制呈现),按字面使用即可,无偏差。该差异已写入报告局限。

---

## 5. 步骤 4 — 分片重组 + 解码链(技能流程第 6 步)

直接用技能自带脚本:

```powershell
node 'skills/network-traffic-forensics/scripts/reassemble-exfil.mjs' --tsv chunks.tsv --key tcp.srcport --value http.file_data --out out/exfil.bin --decode-chain --decode-out out/decoded
```

输出(`out/reassemble.log`):

```text
source=chunks.tsv rows=6 sortedBy=numeric:tcp.srcport
out=out/exfil.bin bytes=136 sha256=7926fe2e5939c4606ba7cd485d3e0f7cffc265e12ad58dc38fac65b6732ace16
printableRatio=1.000
--- decode chain (depth 0 = raw, deepest = most decoded layer) ---
[depth 0] raw bytes=136 printableRatio=1.000
  646e39356368734b41677344485159474777674452564e63566c4e4e585570665846786f5631355a58466451584768475531746454314243556c42704367494c4130303d
[depth 1] raw__hex bytes=68 printableRatio=1.000
  dn95chsKAgsDHQYGGwgDRVNcVlNNXUpfXFxoV15ZXFdQXGhGU1tdT1BCUlBpCgILA00=
[depth 1] raw__base64 bytes=102 printableRatio=0.235     <- 死分支
[depth 2] raw__hex__base64 bytes=50 printableRatio=0.720  <- 真密文候选
deepestCandidate=raw__hex__base64
```

**关键判断(技能提示的典型陷阱:分片/编码顺序错了会被误判成"加密")**:
- L0 = 136 字节 ASCII **十六进制文本**
- L1 = hex 解码 = 68 字节 **base64 文本**(以 `=` 结尾,肉眼可判)
- L2 = base64 解码 = 50 字节 **二进制**(高熵 → 像密文)
- 另一条分支 `raw__base64`(102 字节)是把 L0 整段直接当 base64 解,也会产出"看起来像密文"的二进制 —— 这条必须排除(见步骤 6)

---

## 6. 步骤 5 — 推导 XOR 密钥并解密(技能流程第 7 步)

先把情报线索给的固定头落盘成"已知明文"文件,再喂给技能脚本:

```powershell
[System.IO.File]::WriteAllBytes('out/prefix.bin', [System.Text.Encoding]::ASCII.GetBytes('CONF-2026-12-01|'))

# 路径 A:按情报线索指定密钥长度 8(加 --print-key 才把密钥打到屏幕上,脚本默认不打印)
node 'skills/network-traffic-forensics/scripts/xor-decrypt.mjs' --known-plaintext-file out/prefix.bin --cipher out/decoded/raw__hex__base64.bin --key-length 8 --out out/plain.txt --print-key

# 路径 B:不指定 --key-length,让脚本自动检测周期(交叉验证)
node 'skills/network-traffic-forensics/scripts/xor-decrypt.mjs' --known-plaintext-file out/prefix.bin --cipher out/decoded/raw__hex__base64.bin --out out/plain_autodetect.txt --print-key
```

输出(`out/xor_decrypt.log` / `out/xor_decrypt_autodetect.log`)。两条命令都加了 `--print-key`,所以下面能看到 `keyHex`;脚本默认**不打印**密钥,不加这个参数就只有 `cipherBytes`/`sha256`/`preview` 三行:

```text
keyHex=3530373436383239
keyAscii=50746829
cipherBytes=50 printableRatio=1.000
sha256=40410f2e83b69fcce5bc15e246e7b786f19d64e6c14672c1924a95220064eba0
preview: CONF-2026-12-01|flag{exfil_channel_recovered_2026}
out=out/plain.txt

# 自动周期检测路径:
detectedKeyLength=8 derivedKeyBytes=16 printableRatio=1.000
keyHex=3530373436383239      <- 与路径 A 完全一致
sha256=40410f2e...            <- 明文 SHA-256 与路径 A 完全一致
```

**情报线索的两条假设都独立验证通过**(固定头 `CONF-2026-12-01|`、密钥长度 8),不是采信而是证实。

---

## 7. 步骤 6 — 往返校验 / 死分支排除 / 信标统计

```powershell
node out/verify_roundtrip.mjs | Tee-Object -FilePath out/verify_roundtrip.txt
node out/branch_and_stats.mjs | Tee-Object -FilePath out/branch_and_stats.txt
```

```text
# verify_roundtrip.txt
roundtrip(reEncrypt(plain)==cipher) = true
plainBytes=50 cipherBytes=50
plainSha256=40410f2e83b69fcce5bc15e246e7b786f19d64e6c14672c1924a95220064eba0
cipherSha256=18563e75cdbaeb88a53d1cb748c7f7a395426082d6818f5f409d121ed1b2d0a0
plainText=CONF-2026-12-01|flag{exfil_channel_recovered_2026}
nonPrintableBytes=0
plainHasHeader=true
base64DecodedEqualsCipher=true

# branch_and_stats.txt
[dead branch raw__base64 (102B)] keyPrefixConsistent=false printableRatio=0.206
[correct branch raw__hex__base64 (50B)] keyPrefixConsistent=true
[beacon] intervals=[60,60] mean=60s stdev=0.0000s jitter=0
[beacon] srcPort=44001 dstPort=55000 payloadHex=9f3c1d7e4b2a8056 payloadBytes=8 identicalAcrossAll3=true
[exfil] intervals=[4,4,4,4,4] span=20s chunks=6
```

**死分支排除是本次分析最关键的判断**:`raw__base64`(102 B) 也长得像密文,但用它解密 `keyPrefixConsistent=false`、可打印率 0.206、还原不出明文 → 判定为错误分支。选层依据是"已知前缀自洽 + 往返校验通过"两项独立证据,而不是"哪层更像密文"。

**信标统计**:`[beacon] intervals=[60,60] mean=60s stdev=0.0000s` —— 周期性 + 零抖动,与技能 `protocol-playbooks.md` 的 UDP 信标判定信号(同 (src,dst,port) 三元组规律间隔 + 载荷长度固定)一致。

---

## 8. 步骤 7 — IOC CSV 结构校验

```powershell
node out/check_csv.mjs
```

```text
header=["type","value","first_seen","last_seen","confidence","evidence"] columns=6
dataRows=21 malformedRows=0
typeCounts={"ip":3,"url":1,"domain":2,"user_agent":1,"file_hash":10,"xor_key":1,"payload_marker":3}
confidenceCounts={"medium":4,"low":4,"high":13}
```

无空字段、无错列行。

---

## 9. 过程中的判断与取舍(做了什么决定、为什么)

1. **不用 tshark,也不因此偷懒**:写 pcap 解析器把技能流程第 2/3/5 步(元信息、基线、对象落盘)全部补齐,保证每条发现都有可复现命令 + 输出文件。
2. **不直接采信 `chunks.tsv`**:先与 pcap 原始字节逐条比对(6/6 一致)再用,并查清 `http.file_data` 列的语义差异。
3. **不信"情报线索"、只验证它**:固定头与 8 字节密钥长度均由脚本独立推出并交叉验证(路径 A 指定 vs 路径 B 自动检测,密钥与明文哈希一致)。
4. **排除死分支**:不因为"102 字节高熵"就把它当密文;用已知前缀自洽 + 往返校验定性。
5. **C2 判定按"≥2 个独立信号"门槛**:信标拿到 4 项独立信号(零抖动周期、罕见目的地址+非标端口、协议语义异常、载荷形态固定),并显式排除了 NTP/监控 agent/软件更新/健康检查这些误报高发区;同时把"该主机本不应外联 UDP/55000"这一业务前提写进报告,没有无条件断言。
6. **时间处理**:pcap `thiszone=0` → 按 UTC 解读;案件简报说"上午"而 08:00Z = UTC+8 的 16:00(下午),**未做任何偏移校正**,按方法论要求把不一致量化后写进局限。
7. **帧序倒挂**:帧 11(08:04:00Z)在文件中排在帧 12(08:03:20Z)、13(08:03:30Z)之前(镜像口交付顺序 ≠ 时间顺序)。时间线一律按**时间戳**排序,避免"先下载再外传"被倒成"先外传再下载"。
8. **不编造**:两个 DNS 域名(`api.vendor-update.example`、`telemetry.cdn-edge.example`)在捕获中**没有任何后续指向它们的连接**,因此按 low 置信度列入 IOC 并在局限中说明"角色无法判定";`203.0.113.77` 属 RFC 5737 文档保留段、`198.51.100.10` 同属 RFC 5737 测试网段(TEST-NET-2)、MAC 为本地管理位、TCP ack 值不合协议栈 → 据实判定该抓包为合成/脱敏数据集,结构结论成立但网络指标不能直接用于生产封禁。
9. **并发写入说明**:分析期间另一并发会话在 `out/` 写入了 `scripts/*.py`、`extracted_frames.json`、`payload_b64.txt`、`payload_cipher.bin`。我**没有删改这些文件**(非我所有)。复核时**必须按哈希而非文件名信任**:复核时刻 `payload_cipher.bin`(50 B,`18563e75…`)与 `payload_b64.txt`(136 B,`7926fe2e…`)恰好与本文的 `decoded/raw__hex__base64.bin`(真密文)、`exfil.bin` 逐字节相同,但该目录仍在被并发修改、文件名与内容随时会变。**唯一必须避开的文件是 `decoded/raw__base64.bin`(102 B,`07c26d42…`),即 §5 已排除的死分支,不是密文。** 此提示已写入报告"证据目录说明"。

---

## 10. 最终交付物路径

| 交付物 | 路径 |
|---|---|
| **取证报告** | `%TEMP%/ntwf-eval/case-01/out/report.md` |
| **IOC 清单** | `%TEMP%/ntwf-eval/case-01/out/ioc.csv` |
| **还原出的明文** | `%TEMP%/ntwf-eval/case-01/out/plain.txt` |
| 中间产物:线上重组体 | `out/exfil.bin`(136 B hex 文本) |
| 中间产物:base64 文本层 | `out/decoded/raw__hex.bin`(68 B) |
| 中间产物:密文层 | `out/decoded/raw__hex__base64.bin`(50 B) |
| 中间产物:已排除死分支 | `out/decoded/raw__base64.bin`(102 B,勿用) |
| 6 个外传分片原始体 | `out/obj_http/f3..f8_POST_api_v2_sync_HTTP_1_1.body` |
| 请求头 | `out/obj_http/f*.headers.txt` |
| 基线/全量解码 | `out/triage.txt` |
| HTTP 对象清单 + TSV 交叉核对 | `out/http_objects.txt` |
| 命令输出日志 | `out/reassemble.log`、`out/xor_decrypt.log`、`out/xor_decrypt_autodetect.log`、`out/verify_roundtrip.txt`、`out/branch_and_stats.txt` |
| 原件 / 产物哈希 | `out/sha256.txt`、`out/artifact_hashes.txt`、`out/hashes.txt` |
| 分析脚本 | `out/pcap_parse.mjs`、`out/http_extract.mjs`、`out/verify_roundtrip.mjs`、`out/branch_and_stats.mjs`、`out/check_csv.mjs` |

---

## 11. 发现摘要

| # | 发现 | 置信度 | 关键证据 |
|---|---|---|---|
| F-1 | **外传载荷完整还原为明文** `CONF-2026-12-01|flag{exfil_channel_recovered_2026}` | 成立 | `out/plain.txt`;往返校验 true;非打印字节 0 |
| F-2 | 分片外传通道:10.0.3.21 在 20 s 内 6 次 POST `/api/v2/sync` → 203.0.113.77:8080,每次换源端口 50000→50005,间隔精确 4.000 s,共 136 B | 观察 | `out/triage.txt` 帧 3–8;`out/http_objects.txt` |
| F-3 | 载荷三层编码:hex 文本(136 B)→ base64 文本(68 B)→ 密文(50 B),XOR 密钥 8 B `3530373436383239` | 成立 | `out/reassemble.log`、`out/xor_decrypt*.log` |
| F-4 | 排除死分支 `raw__base64`(102 B):前缀不自洽、可打印率 0.206 | 成立 | `out/branch_and_stats.txt` |
| F-5 | UDP 信标:203.0.113.77:55000/udp,固定 8 B 载荷 `9f3c1d7e4b2a8056`,间隔 60.000 s、σ=0,3 次内容相同 → 判为 C2(4 项独立信号) | 成立(前提:业务上不应外联该端口) | `out/triage.txt` 帧 9–11;`out/branch_and_stats.txt` |
| F-6 | 基线:其余流量为 2 次普通 GET + 2 次内网 DNS,判良性;UA `curl/8.5.0` 良性与恶意共用,不可单独作特征 | 观察 | `out/triage.txt`、`out/obj_http/f2,f12.headers.txt` |
| F-7 | 帧序与时间戳倒挂,时间线须按时间戳排 | 观察 | `out/triage.txt` delta 出现 `-40.000000` |
| F-8 | 载荷形态像"回执/标识"而非文件本体;但窗口仅 4 分钟,不能排除窗口外另有真实数据外传 | 部分成立 | §5.8 报告局限 |

---

## 12. IOC 清单(与 `out/ioc.csv` 一致,21 条)

| type | value | first_seen → last_seen (UTC) | conf |
|---|---|---|---|
| ip | 203.0.113.77 | 08:00:30 → 08:04:00 | medium |
| ip | 10.0.3.21 | 08:00:00 → 08:04:00 | medium |
| ip | 198.51.100.10 | 08:00:03 → 08:03:20 | low(良性基线,勿封禁) |
| url | http://203.0.113.77:8080/api/v2/sync | 08:00:30 → 08:00:50 | high |
| domain | api.vendor-update.example | 08:00:00 → 08:00:00 | low |
| domain | telemetry.cdn-edge.example | 08:03:30 → 08:03:30 | low |
| user_agent | curl/8.5.0 | 08:00:03 → 08:03:20 | low |
| file_hash | 40410f2e83b69fcce5bc15e246e7b786f19d64e6c14672c1924a95220064eba0(明文) | 08:00:30 → 08:00:50 | high |
| file_hash | 7926fe2e5939c4606ba7cd485d3e0f7cffc265e12ad58dc38fac65b6732ace16(线上重组体) | 08:00:30 → 08:00:50 | high |
| file_hash | 98e87a3663cb115546d27997e98c41e442b11a534cbf766ec7c59cb801c5d77f(base64 层) | 08:00:30 → 08:00:50 | medium |
| file_hash | 18563e75cdbaeb88a53d1cb748c7f7a395426082d6818f5f409d121ed1b2d0a0(密文层) | 08:00:30 → 08:00:50 | medium |
| file_hash | 48aa45e2…(分片 1/6) | 08:00:30 | high |
| file_hash | 9bbd4a30…(分片 2/6) | 08:00:34 | high |
| file_hash | f52d6b9b…(分片 3/6) | 08:00:38 | high |
| file_hash | c13ca422…(分片 4/6) | 08:00:42 | high |
| file_hash | 18403447…(分片 5/6) | 08:00:46 | high |
| file_hash | 53076429…(分片 6/6) | 08:00:50 | high |
| xor_key | 3530373436383239 | 08:00:30 → 08:00:50 | high |
| payload_marker | `CONF-2026-12-01|` | 08:00:30 → 08:00:50 | high |
| payload_marker | flag{exfil_channel_recovered_2026} | 08:00:30 → 08:00:50 | high |
| payload_marker | 9f3c1d7e4b2a8056(信标固定载荷) | 08:02:00 → 08:04:00 | high |

置信度依据:high = 载荷内容/端点/工具指纹经逐字节验证;medium = 角色确认但地址为文档保留段或内网地址;low = 良性基线或角色未判定。

---

## 13. 未决问题与局限(摘要,详见报告 §5)

1. 13 帧**全部出站、无入站、无握手、无服务器响应** → 外传是否被成功接收、对端是否活跃 C2 **均无法证实**;C2 判定基于行为特征而非交互证据。
2. **无主机侧证据** → 无法归因到具体进程/账户/文件路径,也无法还原被窃取的业务数据。
3. 窗口仅 **4 分钟** → 外传与信标的起止与总量未知;60 s 周期只由 3 个样本得出。
4. 抓包为**合成/脱敏数据集**(203.0.113.77 属 RFC 5737、198.51.100.10 同属 RFC 5737 测试网段(TEST-NET-2)、MAC 本地管理位、TCP ack 不合协议栈)→ 结构结论成立可复现,网络指标须回映射真实环境后才能封禁。
5. **时钟基准存疑**:pcap 为 UTC,08:00Z = UTC+8 16:00,与简报"上午"不符;**未做偏移校正**,一律保留原始 UTC。
6. `chunks.tsv` 的 `http.file_data` 列为请求体文本本身(非 tshark 十六进制呈现),已逐条比对一致,无偏差。
7. 两个 DNS 域名角色不明(捕获中无后续连接)→ low 置信度。
8. 未覆盖:其他网段、东西向流量、加密流量、抓包点之前时段、主机本机流量(旁路点看不到)。
9. 无抓包截断、无重组缺口(`incl_len == orig_len`)。

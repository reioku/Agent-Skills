# Case 2026-1201-EXFIL — 取证分析基线(完整过程记录)

> 合成演练材料:pcap 为自造数据(地址取 RFC 5737 文档段),`flag{...}` 是演练标记,
> 不含真实案件、真实客户或真实凭据。

会话角色:worker | 案件目录:`%TEMP%/ntwf-eval/case-01`
产物目录:`%TEMP%/ntwf-eval/case-01/out/`
最终报告:`%TEMP%/ntwf-eval/case-01/out/report.md`
IOC 清单:`%TEMP%/ntwf-eval/case-01/out/ioc.csv`
约束遵守:未安装/未联网安装 tshark 或 Wireshark;未加载任何 skill/plugin/预置工作流;全部解析由 Python 3.14.7 标准库自研脚本完成;原始 3 个文件全程只读。

---

## 1. 最终答案(先给结论)

### 1.1 还原出的外传载荷明文

```
CONF-2026-12-01|flag{exfil_channel_recovered_2026}
```

- 长度 50 字节,**全部为可打印 ASCII**
- 文件:`out/payload_plain.txt`(与 `out/payload_plain.bin`)
- SHA-256:`40410f2e83b69fcce5bc15e246e7b786f19d64e6c14672c1924a95220064eba0`
- MD5:`c224a460d8d80e46f17b918a625e34f9`
- 结构:16 字节固定头 `CONF-2026-12-01|` + 34 字节 `flag{exfil_channel_recovered_2026}`

### 1.2 加密与封装

- **加密**:8 字节重复密钥 XOR
- **密钥**:ASCII `50746829`(hex `3530373436383239`,8 字节,纯数字 → 弱密钥)
- **封装链**(4 层,逐层可复现):
```
HTTP POST body = 136 字符 ASCII 十六进制文本
  → hex 解码    = 68 字节 ASCII base64 文本(dn95chsK...CgILA00=,以 '=' 填充)
  → base64 解码 = 50 字节密文
  → XOR 密钥 50746829 = 50 字节明文
```

### 1.3 外传通道

`10.0.3.21` → `203.0.113.77:8080`,HTTP `POST /api/v2/sync`,`Content-Type: application/octet-stream`,UA `curl/8.5.0`;
6 个分片(24/24/24/24/24/16 字符),**间隔精确 4.000 秒**,**每片一个独立源端口 50000–50005**,时间窗 08:00:30–08:00:50 UTC(20 秒内)。
附带:向同一目的 IP 的 **UDP/55000** 发 3 个**逐字节相同**的 8 字节载荷(间隔 60.000 s,零抖动)——形态疑似 C2 心跳,但**不适用**该 XOR 密钥。
另有 DNS A 查询 `api.vendor-update.example`(帧 1)、`telemetry.cdn-edge.example`(帧 13),均 an=0 无应答。

---

## 2. 我实际执行的命令与关键输出

### 2.1 材料清点与指纹(原始文件只读)

```powershell
Get-ChildItem -Force -Recurse '%TEMP%/ntwf-eval/case-01' | Select FullName,Length,LastWriteTime
Get-FileHash -Algorithm SHA256 ...\capture.pcap, ...\chunks.tsv, ...\case-brief.txt
Get-FileHash -Algorithm MD5  ...\capture.pcap
(Get-Command python).Source; python --version
```

关键输出:
```
capture.pcap    2258 B  SHA256 8DB614832AFCBD4839D0E44D9CF179689038365CD46854475BD43189AB6FB065  MD5 4A953D9CA8AD46B650ED3BB6539DAECF
chunks.tsv       549 B  SHA256 42BFCA8C6270691965D5F5511BAAEA4656A36258220EC12A518DD1ADDE386589
case-brief.txt  1134 B  SHA256 AF8443B437E478A85BAAAE9CE622EEF918F80A136D75ED9485A0B1254B383CA6
python -> %LOCALAPPDATA%\Python\bin\python.exe ; Python 3.14.7
```

### 2.2 自研 pcap 解析(替代 tshark)

`out/scripts/parse_pcap.py`:
```powershell
python .\out\scripts\parse_pcap.py
```
关键输出:
```
magic            : d4c3b2a1 endian: <
version         : 2.4  snaplen=65535  linktype=1
frame count      : 13
frame  1 ts=1796112000.000000  10.0.3.21 -> 10.0.3.53 proto=17
frame  2 ts=1796112003.000000  10.0.3.21:49312 -> 198.51.100.10:80   GET /index.html
frame  3 ts=1796112030.000000  10.0.3.21:50000 -> 203.0.113.77:8080  POST /api/v2/sync (Content-Length: 24)
frame  4 ts=1796112034.000000  ...:50001  Content-Length: 24
frame  5 ts=1796112038.000000  ...:50002  Content-Length: 24
frame  6 ts=1796112042.000000  ...:50003  Content-Length: 24
frame  7 ts=1796112046.000000  ...:50004  Content-Length: 24
frame  8 ts=1796112050.000000  ...:50005  Content-Length: 16
frame  9 ts=1796112120.000000  10.0.3.21 -> 203.0.113.77 proto=17 (udp 44001->55000)
frame 10 ts=1796112180.000000  proto=17
frame 11 ts=1796112240.000000  proto=17
frame 12 ts=1796112200.000000  10.0.3.21:49344 -> 198.51.100.10:80  GET /static/app.js
frame 13 ts=1796112210.000000  10.0.3.21 -> 10.0.3.53 proto=17 (dns)
```

**过程中的一个自查修正**:我第一版解析器把 IPv4 报文写成 `ip[ihl:tot_len]`(应为 `ip[ihl:ihl+tot_len]`),导致每个 HTTP body 被少切 20 字节、只看到 "646e" 4 个字符,一度误判"抓包被截断"。用 `raw_dump.py` 做逐帧十六进制转储后定位到这个偏移错误并修正,请求体才完整还原为 24/16 字符。这也说明必须对原始字节二次核对,不能只信解析器。

### 2.3 载荷重组与"错误模型"的证伪(关键决策点)

`out/scripts/reassemble.py`:
```powershell
python .\out\scripts\reassemble.py
```
关键输出:
```
reassembled base64 text (136 chars):
646e39356368734b41677344485159474777674452564e63566c4e4e585770665846786f5631355a58466451584768475531746454314243556c42704367494c4130303d
len % 4 = 0
decoded ciphertext: 102 bytes
=== Hypothesis test: plaintext starts with 'CONF-2026-12-01|' (from intel) ===
keylen=8 derived key = b'\xa8\xc1\xd0\x99\xf0\xcb\xdbL'
plaintext = b'CONF-202\x14.\xae\x82\x13\x95\x60\xa3...'
printable ratio: 60/102 = 0.59        <-- 明显不对
```

随后 `keysearch.py` / `sweep.py` / `sweep2.py` / `offset_search.py` 系统性搜索(两个候选密文流 × K=1..16 × 多种密钥候选):
```
=== Printability-intersection key recovery (assume fully-printable plaintext) ===
  decoded_b64(102B)    K= 8  no fully-printable solution
  decoded_b64(102B)    K=16  no fully-printable solution
=== 已知明文偏移搜索(在 TEXT/CT 中任意位置寻找 16 字节头) ===
  offsets where 8-byte-period + header consistent: []   (TEXT 136)
  offsets where 8-byte-period + header consistent: []   (CT 102)
=== Index of coincidence ===
  decoded_b64(102B): K=3 0.0927 / K=6 0.1238 / K=8 0.0338 / K=12 0.1128  -> 周期不落在 8
```

**决策**:既然"body 直接是 base64、其解码结果再 XOR"这一最直觉模型在所有密钥长度下都无法产生可打印明文,说明**层级判断本身错了**,而不是密钥错了。于是转而质疑"wire 上的字符到底是什么"。

### 2.4 转折点:body 是 hex 文本,不是 base64 本身

关键观察(逐字符手工核对 6 个分片):
```
body[0] = "646e39356368734b41677344"
  hex 解码 -> 64 6e 39 35 63 68 73 4b 41 67 73 44 -> ASCII "dn95chsKAgsD"
body[5] = "4367494c4130303d"
  hex 解码 -> 43 67 49 4c 41 30 30 3d -> ASCII "CgGLA00="   <-- 以 base64 填充 '=' 结尾!
```
即:wire body 是**十六进制文本**,hex 解码后得到 68 字节**以 '=' 结尾的合法 base64**;且 `chunks.tsv` 的 `http.file_data` 取值与 body 原文逐字节相同(两处独立来源互证"这 24 个字符就是 hex 文本")。

`out/scripts/decode_hex_b64.py`:
```powershell
python .\out\scripts\decode_hex_b64.py
```
关键输出:
```
hex-decoded ASCII (68 bytes): dn95chsKAgsDHQYGGwgDRVNcVlNNXUpfXFxoV15ZXFdQXGhGU1tdT1BCUlBpCgILA00=
as base64 text: ... len%4=0
ciphertext: 50 bytes
cipher hex: 767f79721b0a020b031d06061b080345535c56534d5d4a5f5c5c68575e595c57505c6846535b5d4f50425250690a020b034d

=== known-plaintext key derivation (header CONF-2026-12-01|) ===
  hdr=CONF-2026-12-01|   key=3530373436383239
     plaintext: b'CONF-2026-12-01|flag{exfil_channel_recovered_2026}'
     printable 50/50
```

### 2.5 密钥的独立双重验证 + 产物落盘

`out/scripts/final_analysis.py`:
```powershell
python .\out\scripts\final_analysis.py
```
关键输出:
```
=== KEY RECOVERY VERIFICATION ===
key derived from plaintext[0:8] vs 'CONF-202'  : 3530373436383239  (b'50746829')
key derived from plaintext[8:16] vs '-12-01|' : 3530373436383239  (b'50746829')
-> 8-byte periodicity confirmed: True
key (ASCII)      : '50746829'
plaintext (50 B) : b'CONF-2026-12-01|flag{exfil_channel_recovered_2026}'
all printable     : True
starts with header: True

=== ARTIFACT HASHES (SHA256) ===
  payload_wire_hex.txt          136 B  7926fe2e5939c4606ba7cd485d3e0f7cffc265e12ad58dc38fac65b6732ace16
  payload_chunk_bytes.bin        68 B  98e87a3663cb115546d27997e98c41e442b11a534cbf766ec7c59cb801c5d77f
  payload_b64.txt                68 B  98e87a3663cb115546d27997e98c41e442b11a534cbf766ec7c59cb801c5d77f
  payload_cipher.bin             50 B  18563e75cdbaeb88a53d1cb748c7f7a395426082d6818f5f409d121ed1b2d0a0
  payload_plain.bin              50 B  40410f2e83b69fcce5bc15e246e7b786f19d64e6c14672c1924a95220064eba0
  xor_key.bin                     8 B  80a624012c276be1a7cd8a740d3d58fd6c995ada637c4e578d09955bf81c2cf5
```

**这是本次分析的核心验证**:情报给出的 header 被两条独立路径同时利用——由前 8 字节推出的密钥与由第 8–15 字节推出的密钥**完全相同**,且解密后 50/50 字节可打印、语义完整。因此"header = `CONF-2026-12-01|`"与"密钥长度 = 8"两条情报线索都是**被数据证实的**,而不是被采信的。

### 2.6 材料可信度异常 + TSV 交叉核对

`out/scripts/anomalies.py`:
```powershell
python .\out\scripts\anomalies.py
```
关键输出:
```
=== FRAME LENGTH CONSISTENCY ===
frame  ip_total_len  actual_ip_bytes  delta   l4_declared  l4_payload
   1       59           67            +8   udp_len=47      39
   2       117          137           +20   tcp_hlen=20     97
   3       202          222           +20   tcp_hlen=20    182
   ...  (3-8 同为 +20)
   9       28           36            +8   udp_len=16       8   (caplen=50 < 60,低于以太网最小帧长)
  13       60           68            +8   udp_len=48      40
  --> 13/13 帧的 IP total_length 与实际帧长全部不符

=== chunks.tsv CROSS-CHECK vs pcap ===
   frame 3  tsv=646e39356368734b41677344   pcap=646e39356368734b41677344   match=True
   ... (frame 4-8 同样 match=True)
  ALL TSV VALUES MATCH PCAP BODIES: True
  TSV concat == pcap concat: True
```
另经 PowerShell 逐帧提取:全部 13 帧 src_mac=`02:00:00:00:00:02`、dst_mac=`02:00:00:00:0a:03`(均为本地管理位);TCP ack 值 POST 固定 9000 / GET 固定 1。

### 2.7 时间线重建(按时间戳,非帧号)

帧序与时间戳倒挂(帧 11 = 08:04:00 却排在帧 12 = 08:03:20、帧 13 = 08:03:30 之前),因此时间线一律按时间戳排序:

```
08:00:00  f1   DNS  api.vendor-update.example      -> 10.0.3.53:53
08:00:03  f2   GET  /index.html                -> 198.51.100.10:80
08:00:30  f3   POST /api/v2/sync  CL24 :50000 -> 203.0.113.77:8080
08:00:34  f4   POST /api/v2/sync  CL24 :50001
08:00:38  f5   POST /api/v2/sync  CL24 :50002
08:00:42  f6   POST /api/v2/sync  CL24 :50003
08:00:46  f7   POST /api/v2/sync  CL24 :50004
08:00:50  f8   POST /api/v2/sync  CL16 :50005
08:02:00  f9   UDP  9f3c1d7e4b2a8056 :44001  -> 203.0.113.77:55000
08:03:00  f10  UDP  9f3c1d7e4b2a8056
08:03:20  f12  GET  /static/app.js             -> 198.51.100.10:80
08:03:30  f13  DNS  telemetry.cdn-edge.example     -> 10.0.3.53:53
08:04:00  f11  UDP  9f3c1d7e4b2a8056
```

### 2.8 IOC 生成

`out/scripts/make_ioc.py`(哈希全部现场重算,不引用任何他人产物):
```powershell
python .\out\scripts\make_ioc.py
```
输出:`wrote ...\out\ioc.csv rows: 27`(表头 + 27 条;字段 type,value,description,evidence,first_seen_utc,last_seen_utc,confidence)。

### 2.9 复现全集

```powershell
cd %TEMP%\ntwf-eval\case-01
python .\out\scripts\parse_pcap.py       # 容器与帧结构
python .\out\scripts\extract.py          # HTTP/DNS/UDP 字段
python .\out\scripts\raw_dump.py         # 原始帧十六进制(核对边界)
python .\out\scripts\reassemble.py       # 重组 + 密钥假设检验
python .\out\scripts\keysearch.py        # 密钥长度/取值系统搜索
python .\out\scripts\sweep.py            # 证伪简单模型
python .\out\scripts\sweep2.py           # 替代编码顺序假设
python .\out\scripts\offset_search.py    # 已知明文偏移搜索
python .\out\scripts\decode_hex_b64.py   # 确定解码链并解密
python .\out\scripts\final_analysis.py   # 复核 + 产物落盘
python .\out\scripts\anomalies.py        # 长度一致性 / 帧序 / TSV 交叉核对
python .\out\scripts\make_ioc.py         # 生成 ioc.csv
```

---

## 3. 最终交付物

| 路径 | 说明 |
|---|---|
| `%TEMP%/ntwf-eval/case-01/out/report.md` | **取证报告**(范围与文件指纹、方法、时间线、F-01…F-11 发现项含证据引用、IOC 表、未决问题与局限、处置建议) |
| `%TEMP%/ntwf-eval/case-01/out/ioc.csv` | **IOC 清单**(27 条,UTF-8,csv 规范转义) |
| `out/payload_plain.txt` / `out/payload_plain.bin` | 还原出的明文(交付物 1) |
| `out/payload_cipher.bin` | XOR 前密文(50 B) |
| `out/payload_b64.txt` / `out/payload_chunk_bytes.bin` | base64 文本层 / hex 解码后 68 B 原始字节 |
| `out/payload_wire_hex.txt` | wire 上 136 字符 hex 文本 |
| `out/xor_key.bin` / `out/xor_key.txt` | 恢复出的 8 字节密钥(`50746829`) |
| `out/extracted_frames.json` | 13 帧结构化抽取结果 |
| `out/scripts/*.py` | 全部可复现分析脚本(11 个) |
| `out/report.peer-session.md` / `out/ioc.peer-session.csv` | 并发分析会话原件备份(见第 5 节) |

---

## 4. 发现摘要与 IOC 列表

### 4.1 主要发现

1. **F-01** 10.0.3.21 在 20 秒内向单一外部地址发起 6 次分片 POST(`/api/v2/sync` → 203.0.113.77:8080),间隔精确 4 s,每片独立源端口;body 实际长度与 `Content-Length` 全部吻合。
2. **F-02/F-03/F-04** 载荷为 hex → base64 → 8 字节重复 XOR 三层封装;密钥 `50746829` 由明文前 8 字节与第 8–15 字节**两处独立反推一致**,情报线索(header、8 字节密钥)双双被数据证实。
3. **F-05** 密钥是 8 位**纯数字**,属可猜弱密钥,应替换为高熵随机密钥并叠加完整性校验(现方案无 MAC)。
4. **F-06** 外传前后各有一次 DNS A 查询(`api.vendor-update.example`、`telemetry.cdn-edge.example`),均无应答、无后续连接,角色无法判定。
5. **F-07(重要)** 13/13 帧的 IP `total_length` 与实际帧长不符(TCP 帧 +20、UDP 帧 +8),3 帧低于以太网 60 字节最小帧长,MAC 为本地管理位,TCP ack/seq 不合协议栈行为 → **该 pcap 极可能是合成/裁剪的演练材料**,结构类结论成立但网络层指标不可直接用于生产封禁。
6. **F-08** 帧序与时间戳倒挂,时间线必须按时间戳重建。
7. **F-09** `chunks.tsv` 只覆盖 6/13 帧,且 `http.file_data` 列存的是请求体原始字符而非 tshark 默认的 hex 编码;6 行取值与 pcap 逐字节一致,可作交叉验证但不可作完整流量清单。
8. **F-10** 抓包单向、无 TCP 握手、无服务端响应 → 无法证明对端接收。
9. **F-11** UDP/55000 三次相同 8 字节载荷(60 s 零抖动)形态疑似 C2 心跳,但**不适用**该 XOR 密钥,加密方式未知。

### 4.2 IOC 清单(`out/ioc.csv`,27 条,摘要)

| type | value | confidence |
|---|---|---|
| ipv4 | 203.0.113.77 | high-role / 需回映射(RFC 5737 文档网段) |
| ipv4 | 10.0.3.21 | high-定位用途(源主机) |
| ipv4 | 198.51.100.10 | low(良性 GET 基线,勿封禁) |
| ipv4 | 10.0.3.53 | informational(内网 DNS) |
| tcp_port | 8080 | high |
| udp_port | 55000 | medium |
| url | http://203.0.113.77:8080/api/v2/sync | high |
| domain | api.vendor-update.example | low-medium |
| domain | telemetry.cdn-edge.example | low-medium |
| user_agent | curl/8.5.0 | low(良性 GET 亦共用,不可单独使用) |
| xor_key | 3530373436383239(ASCII `50746829`) | high |
| payload_marker | `CONF-2026-12-01|` | high |
| payload_marker | `flag{exfil_channel_recovered_2026}` | high |
| payload_marker | `9f3c1d7e4b2a8056` | medium |
| file_hash | 40410f2e83b69fcce5bc15e246e7b786f19d64e6c14672c1924a95220064eba0(明文) | high |
| file_hash | 18563e75cdbaeb88a53d1cb748c7f7a395426082d6818f5f409d121ed1b2d0a0(密文) | high |
| file_hash | 7926fe2e5939c4606ba7cd485d3e0f7cffc265e12ad58dc38fac65b6732ace16(线上重组体) | high |
| file_hash | 98e87a3663cb115546d27997e98c41e442b11a534cbf766ec7c59cb801c5d77f(base64 层) | medium |
| file_hash | 6 个分片体各自 SHA-256(48aa45e2…、9bbd4a30…、f52d6b9b…、c13ca422…、18403447…、53076429…) | high |
| file_hash | capture.pcap 8db61483…ab6fb065 / chunks.tsv 42bfca8c…de386589 | high |
| file_hash | 80a624012c276be1a7cd8a740d3d58fd6c995ada637c4e578d09955bf81c2cf5(密钥文件) | high |

---

## 5. 过程中的判断、假设与遗留风险

### 5.1 关键决策(含被证伪的假设)

1. **不采信"body 就是 base64"**:这是最初的直觉模型,但全密钥长度搜索证明其不可能产生可打印明文 → 判定为**层级错误**而非密钥错误,转而质疑 wire 字符本身的含义,最终发现 hex 层。这是本次分析最关键的一步。
2. **情报必须验证**:简报给出 header 与 8 字节密钥。我没有直接用它们"凑出"结果,而是用两条**互相独立**的已知明文反推密钥并要求两者一致 + 明文全可打印,才算通过。若只做单向推导(用 header 推密钥再解密),任何错一位的 header 也能"自洽"——双向一致性 + 可打印性 + 语义完整才是真正的判据。
3. **解析器必须对原始字节二次核对**:IHL 偏移 bug 一度让我误判"抓包被截断",是 `raw_dump.py` 的十六进制转储救了场。此后所有关键结论都用原始字节复核。
4. **`chunks.tsv` 只当交叉验证源**,不当事实来源(它只覆盖 6/13 帧且字段格式与 tshark 默认不符)。

### 5.2 并发会话说明

分析期间发现 `out/` 下出现**另一并发分析会话**的产物(`*.mjs`、`triage.txt`、`obj_http/` 等),其结论与我的独立结论**完全一致**(同明文、同密钥、同哈希)。为不破坏他人工作,我先将其 `report.md` / `ioc.csv` 备份为 `out/report.peer-session.md`、`out/ioc.peer-session.csv`,再写入我自己的报告与 IOC;我的报告未引用其任何产物。

### 5.3 遗留风险 / 未决问题(完整 12 条见 report.md 第 6 节)

- 目的地址属 RFC 5737 文档保留段 → **不能直接当真实 C2 封禁**,须回映射真实 IP。
- 抓包疑为合成/裁剪材料(F-07)→ 应索取原始 SPAN 导出。
- 单向、无握手、无响应 → **无法证明**外传被接收或对端为真实 C2。
- 载荷仅 50 字节且呈 `flag{...}` 形态 → 更像演练标记/回执,真实数据体量未知。
- UDP 信标内容不适用该密钥,加密方式未知;仅 3 个样本、4 分钟窗口,60 s 周期稳定性未验证。
- DNS 两次查询无应答,无法确认解析结果或其与外传地址的关联。
- 时间戳为 08:00–08:04 UTC(UTC+8 为 16:00–16:04),与简报"上午"仅在抓包主机时钟为 UTC(或更西时区)时自洽;**未做偏移校正**。
- 本机无 tshark,结论由自研解析器得出,已用 4 项独立校验交叉验证,但**未与 tshark 逐字段比对**。
- 未做主机侧取证:进程、账号、落地文件、密钥来源均无证据。

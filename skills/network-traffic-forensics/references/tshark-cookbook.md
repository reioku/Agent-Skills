# tshark 命令速查

## 命令骨架

```
tshark -r <file> -Y "<显示过滤器>" -T fields -e <字段> [-e <字段>...]
         -T fields   输出字段值(可多列,默认 tab 分隔)
         -Y         显示过滤器(不是 tcpdump 语法,别混用)
         -q         安静模式,只输出你要求的内容
         -e         指定输出字段,可重复
         -E header=y separator=,  加上表头/改分隔符(便于后续处理)
```

多字段输出时,字段值本身含 tab 会串列,取单个字段最稳;必须多列时用 `-E separator=\t` 并确认源字段不含 tab。

## Triage 基线

```bash
tshark -r capture.pcap -q -z io,phs            # 协议层级:谁占带宽、哪些协议异常
tshark -r capture.pcap -q -z endpoints,ip     # 端点排行:谁在说话
tshark -r capture.pcap -q -z conv,tcp        # 会话排行:哪对通信量最大
tshark -r capture.pcap -q -z io,stat,0,"COUNT(frame)frame"   # 按秒分桶,看活跃时段
```

## 显示过滤器速查

| 目的 | 过滤器 |
|---|---|
| HTTP 全部 | `http` |
| HTTP 请求行 | `http.request` |
| POST 请求 | `http.request.method == "POST"` |
| 特定主机 | `ip.addr == 10.0.3.21` |
| 特定会话 | `tcp.stream eq 12` |
| 特定端口 | `tcp.port == 8080` |
| 大包 | `tcp.len > 1000` |
| 失败连接 | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| 重传/乱序 | `tcp.analysis.retransmission || tcp.analysis.out_of_order` |
| DNS 查询 | `dns.flags.response == 0` |
| DNS 响应 | `dns.flags.response == 1` |
| TLS 握手 | `tls.handshake.type == 1` |
| FTP 控制命令 | `ftp.request.command` |
| SMB2 | `smb2` |
| ICMP 回显 | `icmp.type == 8` |
| 裸 TCP 载荷 | `tcp.payload` |

组合过滤比层层嵌套更快:`(http || dns) && ip.addr == 10.0.3.21`。

## 常用字段抽取模板

```bash
# HTTP 请求摘要(带时间戳、源、目的)
tshark -r capture.pcap -Y "http.request" -T fields \
  -e frame.time_epoch -e ip.src -e ip.dst -e http.request.method \
  -e http.host -e http.request.uri -e http.content_length \
  -E header=y -E separator=, -E quote=d

# HTTP 请求体(十六进制)
tshark -r capture.pcap -Y "http.request.method == \"POST\"" -T fields -e http.file_data

# 全部 TCP 载荷(hex,适合做外传分片分析)
tshark -r capture.pcap -Y "tcp.payload" -T fields \
  -e frame.number -e frame.time_epoch -e ip.src -e ip.dst \
  -e tcp.srcport -e tcp.dstport -e tcp.stream -e tcp.seq -e tcp.payload \
  -E header=y -E separator=, -E quote=d

# DNS 查询名(找隧道/异常长域名)
tshark -r capture.pcap -Y "dns.flags.response == 0" -T fields -e dns.qry.name | sort | uniq -c | sort -rn | head -50

# TLS SNI 与 JA3
tshark -r capture.pcap -Y "tls.handshake.type == 1" -T fields \
  -e tls.handshake.extensions_server_name -e tls.handshake.ja3_full | sort | uniq -c | sort -rn

# 明文凭据
tshark -r capture.pcap -Y "ftp.request.command == \"USER\" || ftp.request.command == \"PASS\" || http.authorization" \
  -T fields -e ftp.request.arg -e http.authorization

> 上面的命令输出的是**完整明文凭据**。这些是"抓出来看"的提取命令,输出只到屏幕;
> 写进 `report.md` 时按 SKILL.md 的 Output contract 脱敏:只保留前 4 字符 + 长度 + SHA-256,
> 不落盘完整值。

# SMB2 文件名(外传/落地文件名)
tshark -r capture.pcap -Y "smb2.cmd == 11" -T fields -e smb2.filename -e ip.src -e ip.dst
```

字段名随 tshark 版本变化,报 "Invalid field" 时先查:`tshark -G fields | grep -i <关键词>`。

## 导出对象(把文件从包里取出来)

```bash
tshark -r capture.pcap --export-objects http,out/obj_http -q
tshark -r capture.pcap --export-objects smb,out/obj_smb   -q
tshark -r capture.pcap --export-objects tftp,out/obj_tftp -q
tshark -r capture.pcap --export-objects dicom,out/obj_dicom -q
```

- 支持的协议名随版本变化,先 `tshark --export-objects help` 确认。
- 导出的对象按 HTTP 路径或 SMB 文件名命名,可能带非法字符,导出后先 `ls -la` 看落了什么。
- 导出失败常见原因:TLS 内容不可见、TCP 流有缺口导致重组不全。
- 每个导出物立刻算哈希:`find out/obj_http -type f -exec sha256sum {} +`——这才是可引用的物证。

## Follow stream(保留交互上下文)

```bash
tshark -r capture.pcap -q -z "follow,tcp,ascii,0"   # 0 = tcp.stream 序号
tshark -r capture.pcap -q -z "follow,tcp,raw,0"     # 原始字节,便于直接喂给脚本
tshark -r capture.pcap -q -z "follow,tcp,hex,0"
```

- ascii 适合读 FTP/SMTP/IMAP 命令行交互;raw 适合把流喂给解码脚本。
- 先用 `-Y "tcp.stream eq N"` 找到目标流号再 follow,不要盲试 0。
- FTP 控制通道要看命令序列(RETR/STOR/PASV/CWD),数据通道另算一个 stream。

## 时序与时间线

```bash
# 每 60 秒一桶统计包数与字节
tshark -r capture.pcap -q -z "io,stat,60,COUNT(frame)frame,SUM(frame.len)frame"

# 导出每包时间戳做时间线
tshark -r capture.pcap -T fields -e frame.number -e frame.time_epoch -e frame.time_relative \
  -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e frame.len -E header=y -E separator=,
```

- `frame.time` 是抓包点时间,`frame.time_relative` 相对抓包开始;跨源对齐时用 epoch 再统一时区。
- `frame.time_delta_displayed` 在相邻包间不是等间隔时可用,判断周期性。

## 常见坑

- **校验和 Bad 的一片**:本机抓包时网卡 offload 会让 TCP/IP 校验和算错,不代表抓包被篡改;`tcp.checksum.status == "Bad"` 的比例过高时先排除 offload。
- **TCP 流乱序/重传**:重组结果会带洞,`tcp.analysis.retransmission` 与 `tcp.analysis.out_of_order` 用来定位。
- **pcapng 多接口**:一个文件里可能含多个接口和不同链路层,统计前先 `capinfos` 看接口数;必要时用 `editcap` 拆分。
- **大文件**:`tshark -r` 是全量解析,数 GB 的包建议先用 `editcap` 按时间切片,再逐段分析。
- **重组需要两遍**:复杂流式过滤(依赖 TCP 重组)加 `-2`,慢但更准。

## 切片与合并

```bash
editcap -A "2026-12-01 00:00:00" -B "2026-12-01 01:00:00" in.pcap slice.pcap
mergecap -w merged.pcap a.pcap b.pcap
capinfos -a -e -c -d -u -I in.pcap     # -I 列出每个接口
```

## TLS 口径与易错点

- **JA3 口径必须固定**:版本取十进制 `771`,各字段用 `-` 连接,**排除 SNI 与 GREASE**。自定义分隔符算出的哈希在公开库查不到,不同工具对不上就是口径不同,不是数据不同。
- **握手头是 1 字节类型 + 3 字节长度**,不是 4 字节长度字段;按 `>I` 读会让 SNI 全部解析失败。
- **SNI 扩展偏移**:`[list_len:2][type:1][name_len:2][host]`,`name_len` 在 `[3:5]`,host 从 `[5]` 起;错一位就丢首字符。
- **逐扩展 try/except**:短扩展(如 supported_groups 只有 1 字节)抛异常足以毁掉整批解析。
- **服务端方向重组基准**必须用 SYN-ACK 里的 `seq + 1`;用客户端 ISN 当服务端基准会导致整流零填充。
- **base 只在首次 SYN/SYN-ACK 设定**,后续 SYN 重传不得覆盖它,否则该流解析不出 ClientHello。
- **TCP 重组用所有带载荷的段**,只取 PSH+ACK 段会造出"抓包空洞"的假象。
- **先验 link-type**:PCAPdroid 等工具产出的是 101(raw),按以太网解析全错。
- **TLS1.3 明文长度公式**:`密文长度 − 1 − 16`(1 字节内容类型 + 16 字节 AEAD tag),可据此反推 h2 帧结构。

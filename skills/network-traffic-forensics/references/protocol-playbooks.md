# 协议排查手册

每节给出:过滤器 → 抽取命令 → 判定信号 → 常见误报。
所有命令假定 `capture.pcap` 为输入。

## HTTP / HTTPS

```bash
tshark -r capture.pcap -Y "http.request" -T fields -e ip.src -e ip.dst -e http.host -e http.request.uri -e http.user_agent
tshark -r capture.pcap -Y "http.request.method == \"POST\"" -T fields -e http.content_type -e http.content_length -e http.file_data
tshark -r capture.pcap --export-objects http,out/obj_http -q
```

- **判定信号**:同一源主机短时间内向多个不同目的 POST 长度相近的十六进制/Base64 载荷;请求 URI 无业务语义(`/upload`、`/api/v2/x`);User-Agent 为空或非常规。
- **常见误报**:软件更新、遥测上报、心跳 API、大文件正常上传。用"目的地址是否在业务白名单"来区分,不要只看 POST 数量。
- **HTTP 分块外传**:`http.content_length` 为 0 但有 `Transfer-Encoding: chunked` 时,每个 chunk 独立成行,用 `http.chunk_size` 与 `http.chunk_data` 还原顺序。

## FTP

```bash
# 控制通道命令序列
tshark -r capture.pcap -Y "ftp.request.command" -T fields -e frame.number -e ip.src -e ftp.request.command -e ftp.request.arg
# 数据通道
tshark -r capture.pcap -Y "ftp-data" -T fields -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e tcp.len
```

- **判定信号**:控制通道出现 `USER/PASS`(明文凭据)、`RETR`/`STOR`、`CWD` 指向可疑目录;数据通道连接数与命令数不匹配(说明有隐藏传输)。
- **常见误报**:正常运维备份、自动化部署。看 `CWD` 路径与后续读取的文件名是否敏感。
- FTP 的 PASV/PORT 会暴露真实数据连接地址,`ftp.request.arg` 里的端口号要单独抽出来做会话关联。

## SMB2

```bash
tshark -r capture.pcap -Y "smb2.cmd == 11" -T fields -e smb2.filename -e ip.src -e ip.dst
tshark -r capture.pcap -Y "smb2.cmd == 9" -T fields -e smb2.share -e ip.src -e ip.dst
tshark -r capture.pcap --export-objects smb,out/obj_smb -q
```

- **判定信号**:写入到可执行目录、`$RECYCLE.BIN`、启动项;大文件写入后紧跟外联。
- **常见误报**:软件分发、备份、Windows 更新。注意区分 `smb2.cmd == 11`(CREATE)与 `== 9`(TREE CONNECT)。

## DNS

```bash
tshark -r capture.pcap -Y "dns.flags.response == 0" -T fields -e ip.src -e dns.qry.name -e dns.qry.type | sort | uniq -c | sort -rn | head -50
tshark -r capture.pcap -Y "dns" -T fields -e dns.qry.type | sort | uniq -c
```

- **判定信号**:子域标签异常长(>40 字符)、高熵、同一域下大量唯一子域;查询 TXT/MX 承载数据;固定周期查询同一长域名。
- **常见误报**:CDN、反垃圾邮件 RBL 查询、DNS 预解析。先算"唯一子域名占比"再下结论。
- DoH/DoT 走 443/853,内容不可见;只能看到连接目的,发现大量 443 长连接但无 SNI 时值得怀疑。

## TLS / SSL

```bash
tshark -r capture.pcap -Y "tls.handshake.type == 1" -T fields -e ip.src -e ip.dst -e tls.handshake.extensions_server_name -e tls.handshake.ja3_full
tshark -r capture.pcap -Y "tls.handshake.type == 11" -T fields -e x509sat.printableString -e x509ce.dNSName
```

- **判定信号**:SNI 指向非常规域名或直接是 IP;证书自签且有效期异常;同一 JA3 反复连接多个不同 SNI。
- **常见误报**:CDN 共享 IP、云厂商负载均衡。JA3 需要 Wireshark 3.5+,老版本字段名不同。
- **内容不可见时不要猜**:加密流只能给元数据结论,并在报告局限里写明。

## ICMP

```bash
tshark -r capture.pcap -Y "icmp.type == 8" -T fields -e ip.src -e ip.dst -e data.data | head -40
tshark -r capture.pcap -Y "icmp" -T fields -e ip.src -e ip.dst -e icmp.type | sort | uniq -c | sort -rn | head -20
```

- **判定信号**:载荷长度非 32/56 字节等常规值且内容高熵;同一对主机之间大量等长 ICMP。
- **常见误报**:ping 压测、网络探测。要区分"扫描"与"通道":扫描是单向多目标,通道是双向少目标。

## UDP 未知协议与信标

```bash
tshark -r capture.pcap -Y "udp.port == 55000" -T fields -e frame.number -e frame.time_epoch -e ip.src -e ip.dst -e data.data | head -30
tshark -r capture.pcap -q -z "io,stat,10,COUNT(frame)frame"
```

- **判定信号**:同一 (src,dst,port) 三元组出现规律间隔、载荷长度固定或缓慢递增(常见心跳渐变)、载荷解码出明文口令。
- **常见误报**:NTP、STUN、游戏、监控 agent。先把已知端口排除再谈"未知信标"。

## 裸 TCP / 私有协议

```bash
tshark -r capture.pcap -Y "tcp.port == 4444" -T fields -e frame.number -e frame.time_epoch -e ip.src -e ip.dst -e tcp.stream -e tcp.payload | head -30
tshark -r capture.pcap -q -z "follow,tcp,raw,0"
```

- 私有协议没有 dissector 时,`data.data` / `tcp.payload` 给十六进制载荷;按会话 follow 出完整流再离线分析。

## 凭据与明文协议

```bash
tshark -r capture.pcap -Y "http.authorization || ftp.request.command == \"USER\" || ftp.request.command == \"PASS\"" \
  -T fields -e ip.src -e http.authorization -e ftp.request.arg
tshark -r capture.pcap -Y "telnet || rdp || mysql || redis || memcached" -T fields -e ip.src -e ip.dst -e tcp.dstport | sort | uniq -c | sort -rn | head -20
```

- 明文协议的凭据是直接可用的事实,写进报告时按"已泄露凭据"处理并给出轮换建议,不要只当线索。
- **脱敏**:上面命令输出的是完整凭据,只用于现场取证查看;写进 `report.md` 按 SKILL.md 的 Output contract 脱敏(前 4 字符 + 长度 + SHA-256),不落盘完整口令/令牌。
- RDP/Telnet 的加密强度、MySQL 握手里的版本与认证插件,都能说明暴露面。

## 横向移动 vs 正常东西向

```bash
tshark -r capture.pcap -q -z conv,tcp | head -40
tshark -r capture.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e ip.src -e ip.dst -e tcp.dstport | sort | uniq -c | sort -rn | head -30
```

- 判定横向移动看:认证成功后的密集访问、新主机首次出现即有管理协议连接、非业务时段的会话。
- 常见误报:扫描器、资产发现、备份作业。

## 私有协议与云上报体

应用自研协议、IM 私有帧格式、云厂商上报体不走标准 dissector,完整步骤见 `private-protocol-re.md`。三类常见载体的入口与定性:

| 载体 | 入口判据 | 关键定性 |
|---|---|---|
| 阿里云 SLS 上报体 | HTTP 头 `Content-Type: application/x-protobuf` + `x-log-compresstype: lz4` | 解码链 lz4 → protobuf `LogGroup` → `Log.content`(0x12 分隔 kv)→ `base_data` JSON;**STS 令牌明文走 HTTP = 凭据泄露高危** |
| 自研 UDP 可靠传输协议 | 固定载荷前缀(magic)+ 双向令牌互认 | 帧边界靠"残留恒为 0"反推;ACK 令牌 100% 命中对端 DATA 令牌才确认字段语义 |
| QQ MSF(IM 投递链路) | TCP 流中 cmd/cat/seq/f16/uin 字段 | 载荷为 TEA 密文,包内不可解;"正文是否内联"在包内无法证实,需零逆向旁证或运行时 hook |

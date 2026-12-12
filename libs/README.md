# libs

与 skill 解耦的代码资产。skill 只引用它们,不把它们打包进 skill 目录。

## plib.py

零依赖(纯标准库)pcap 解析库:

- `read_pcap` / `strip_link` — 读 pcap,按 link-type 剥离链路层(注意 raw 101 与以太网 1 的区别)
- `parse_ip` / `parse_l4` — IPv4 + TCP/UDP 头解析
- `Direction` / `Flow` / `build_flows` — TCP 流重组(方向基准只认首次 SYN/SYN-ACK)
- `parse_dns` / `dns_queries_from_flow` — DNS 解析
- `parse_http_head` / `http_bodies_from_flow` — HTTP 头与 body 提取
- `lz4_decompress_block` — lz4 块解压自实现(token 高 4 位=字面量长度,低 4 位=匹配长度)
- `protobuf_fields` / `kv_from_012_stream` / `decode_sls_body` — protobuf 与阿里云 SLS 上报体解码
- `entropy` / `hexdump` / `selfcheck` — 辅助工具与自检

## 缺失说明

`tlslib.py`(TLS ClientHello / SNI / JA3 / h2 帧结构)当前**未包含**。
需要时从你自己的工具目录补入本目录;该文件不入库,避免维护两份实现。

## 使用提醒

本库用于第一层解析。得出结论前请按 skill 的
`../skills/network-traffic-forensics/references/falsifiable-criteria.md` 做合成 pcap 端到端自测,
确认"没报错"不等于"解析对了"。

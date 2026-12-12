# Shodan 命令与过滤器词表

统一约定:先把 shodan 可执行路径设进环境变量或直接写全路径。

## 账户与额度

```bash
shodan info          # 账户信息、Query/Scan credits
shodan myip          # 出口 IP
shodan version
```

## 资产规模(免费)

```bash
shodan count "hostname:*.school.example"    # 某域命中总数
shodan count "school.example"               # 关键词全网总数
shodan count "product:nginx"                # 过滤器统计
```

## 分布统计(免费)

```bash
shodan stats --facets port:20 "hostname:*.school.example"
shodan stats --facets product:20 "hostname:*.school.example"
shodan stats --facets org:10,country:10,os:10 "query"
```

facets 常用维度:`port` / `product` / `org` / `country` / `city` / `os` / `version`。
端口分布里的非常规端口(如 SSH 跑在 24442)是值得关注的点;组织分布能看出暴露集中在谁家。

## 单 IP 画像(免费,最实用)

```bash
shodan host 203.0.113.8
```

返回:开放端口、服务与版本、证书主体、HTTP 标题、地理位置、组织、抓取时间。
这是 0 额度账户的主力命令——查单个目标的开放端口、是否暴露敏感服务、证书绑的域名、网页标题。

## 域名资产(需 membership)

```bash
shodan domain school.example
```

返回 A/AAAA/MX/NS/SOA/TXT 全部记录。零索引域名会返回空。

## 全网搜索(消耗额度)

```bash
shodan search "hostname:*.school.example" \
  --fields ip_str,hostnames,port,os,product,http.title,timestamp --limit 100
shodan search "http.component:Flask" --fields ip_str,port,org --limit 10
```

## 过滤器词表要点

- 查组件**别用裸关键词**:`flask` 只有 330 条,`http.component:Flask` 有 24 万条。裸词只做 banner 字面匹配。
- HTTP 类有效过滤器:`http.component`、`http.component_category`、`http.server_hash`。
- **不存在** `server` / `http.server` 过滤器,写了也返回 0。
- 常用:`product:`、`version:`、`os:`、`port:`、`hostname:`、`org:`、`country:`、`ssl.cert.subject.cn:`、`http.title:`、`has_vuln:`(付费)。
- 通配符证书会让 `hostname:` 关联失效——证书 SAN 没写具体子域,Shodan 建不起关联。

## 查询语法速查

| 目的 | 写法 |
|---|---|
| 某域全部主机 | `hostname:*.school.example` |
| 某产品 | `product:nginx` / `product:mongodb` |
| 某框架组件 | `http.component:Flask` |
| 某端口 | `hostname:*.域 port:443` |
| 同证书主机 | `ssl.cert.subject.cn:*.school.example` |
| 单 IP 记录 | `ip:203.0.113.53` |

## 逐台画像的批量提取

```bash
# 先取主机清单里的 IP
grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' hosts_raw.txt | sort -u > ip_list.txt

# 逐个画像
while read -r ip; do shodan host "$ip" > "hosts/$ip.txt"; done < ip_list.txt

# 提取关键行
grep -E "^(Hostnames|City|Country|Organization|Updated|Number of open ports)|^ +[0-9]+/(tcp|udp)|HTTP title|Cert Subject" hosts/203.0.113.53.txt
```

## 输出解读注意

- Shodan 数据是**周期性快照**,可能滞后数周。报告里要写明抓取时间。
- HTTP 标题被平台遮蔽成 `**********` 是隐私保护机制,不是查询失败。
- OS 指纹是 TCP 协议栈推测,同主机不同端口抓取常自相矛盾,不能当结论。
- Shodan 把地理位置标成某出口节点(如 CERNET2 标上海)不代表实际物理位置。

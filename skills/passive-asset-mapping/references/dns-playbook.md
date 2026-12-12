# DNS 测绘手册

## 三个必踩的坑(血泪教训)

### 坑一:中文 Windows 的 nslookup 输出是 GBK

Python 必须 `decode("gbk", "replace")`,用 utf-8 会匹配不到"名称:"。

### 坑二:抓错行会把 DNS 服务器地址当解析结果

nslookup 输出开头有:

```
服务器:  UnKnown
Address:  fe80::1
名称:    www.example.com
Address:  203.0.113.53
```

如果直接 `grep "Address:" | tail -1`,查一个不存在的子域时会把 **DNS 服务器自己的 fe80::1**
当成解析结果——曾因此误判"12 个子域指向 fe80::1",实际全是 NXDOMAIN。
**正确做法**:只解析"名称:"(或"Name:")之后的答案段。

### 坑三:CNAME 遮蔽

根域做 CNAME 时,MX/SOA/TXT 会返回 CNAME 而非真实记录。这不是查询失败,
而是说明该域**没有自有邮件系统**(SPF/DMARC 无从设置)。要作为发现写进报告。
另外 nslookup 查 NS/MX/SOA/TXT 时输出不带"名称:"行,这类记录要直接取答案段原文。

## 用 dns_tool.py(skill 自带,域名参数化)

```bash
# 解析指定子域(裸词自动补全域名)
python dns_tool.py resolve school.example www mail oa jwxt1

# 170 词高校系统名字典查询(去重后 169 词,主动 DNS 查询,授权范围内再做)
python dns_tool.py scan school.example

# 根域全类型记录 A/AAAA/NS/MX/SOA/TXT/CAA + DMARC
python dns_tool.py baseline school.example example.com

# 反向解析 PTR
python dns_tool.py ptr 203.0.113.8 198.51.100.1

# 任意名称的 TXT(SPF/DMARC)
python dns_tool.py txt _dmarc.school.example
```

脚本在 `scripts/dns_tool.py`,纯标准库,调系统 nslookup。并发查询偶有超时波动,
关键结果要串行复核 2～3 次。字典是高校导向的,测企业/高中时按需增删词条。

## 手工 nslookup 命令

```bash
# 正向
nslookup www.school.example
nslookup -type=AAAA www.school.example
nslookup -type=MX school.example
nslookup -type=TXT _dmarc.school.example
nslookup -type=CAA school.example

# 反向
nslookup -type=PTR 203.0.113.53
```

## PTR 轮转池判读

对同一 IP 连续查 5 次 PTR,若返回不同主机名,说明是**共享主机**(一台服务器挂多个站点),
单个主机名不能代表该 IP 的全部业务。

## 判读要点

| 现象 | 含义 |
|---|---|
| 根域 MX/TXT 返回 CNAME | 无自有邮件/SPF/DMARC;证书 CAA 也读不到 |
| DMARC `p=none` | 只监控不拦截,域名有仿冒钓鱼空间 |
| DMARC `p=quarantine/reject` | 有实际拦截动作,正面信号 |
| 无 CAA | 任何 CA 都能给该域签证书 |
| NS 指向外部机构 | 解析权不在自己手里(如二级学院依赖母体) |
| NS 是随机字符串 | 疑似域名停放/交易平台接管 |
| 所有子域通配解析到同一 IP | 域名停放的典型特征 |
| 自有双栈权威 DNS | 正面信号,冗余扎实 |
| 公网 A 记录返回内网地址(如 172.16.x) | 配置错误,正常用户访问失败且泄露内部编址 |
| 多个子域解析到 fe80::1 | 先怀疑解析抓错行,用不存在域名复现验证 |
| A 与 AAAA 并存 | 双栈部署,不是"迁移到 IPv6" |

## IPv6 特别说明

Shodan 对 IPv6 覆盖极低(地址空间太大无法穷举)。DNS 里查到的 AAAA 地址,
Shodan 往往查不到——这**不代表 IPv6 资产不存在或不暴露**,
只代表该引擎看不见。评估暴露面时必须把 DNS 里的 IPv6 单独列出并说明这个盲区。

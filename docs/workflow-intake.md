# 流量分析工作流回收提示词

用途:把你在其他对话/其他工具(Qwen、Trae、Codex、Chatbox、云电脑上的会话)里做过的流量分析经验,
回灌进本仓库的 `skills/network-traffic-forensics/`。

用法:把下面任意一段原样粘贴到**对应的那个对话**里,让它把结论整理成指定结构,
然后把它的回复整段贴回给我。我会据此改 SKILL.md 和 references/。

---

## 提示词 A — 回收"你实际做过的分析流程"(最优先)

```
请回顾你在本次对话/近期会话里帮我做过的网络流量分析(抓包、包分析、外传取证类)任务,
按下面结构输出,不要写总结性散文:

1. 任务输入清单:出现过哪些材料(pcap/pcapng/日志/截图/题目描述),各自什么形态。
2. 完整操作序列:对每类任务,按时间顺序列出你实际执行的命令或脚本(原样保留命令与参数),
   并标注每一步是为了得到什么信息。
3. 判定依据:每一步你看了哪些字段/输出才下结论,哪些信号被你判为"异常",哪些被你排除。
4. 踩过的坑:哪些命令报错、哪些字段不存在、哪些现象是误报(例如校验和 offload、时间戳漂移、
   协议自动识别错误),以及你当时怎么绕过去的。
5. 产出物形态:最后交付了什么(报告字段、IOC 表格列名、目录结构、文件命名)。
6. 复用了哪些固定资产:脚本、模板、字典、笔记路径。

按"每类任务一个小节"的组织方式输出,一条命令一行,总长度不限但不要注水。
```

## 提示词 B — 回收"常见场景与题型清单"

```
列出你在流量分析里实际遇到过或解决过的全部场景类型,每种一行,格式:

| 场景名 | 识别特征(在包里长什么样) | 关键过滤器/命令 | 解法 | 产出 |

至少覆盖:明文协议凭据泄露、HTTP 分片外传、Base64/hex 嵌套编码、重复 XOR 加密、
已知明文推导密钥、DNS 隧道、ICMP 隐蔽信道、ICMP/UDP 信标、SMB 文件落地、
TLS 元数据分析、流量中夹带文件与图片隐写、时序与信道分析。
没遇到过的场景写"未遇到过",不要编。
```

## 提示词 C — 回收"输出偏好"

```
根据你在流量分析任务里给我交付过的成果,总结我的固定偏好,每条一行:
- 报告结构(标题层级、必备章节、是否需要时间线表格)
- IOC 清单的列名与格式
- 文件与目录命名约定
- 命令与结论的呈现方式(是否要带原始输出、要不要可复制的命令块)
- 语言习惯(报告语言、术语中英混排规则)
- 哪些内容你会明确要求"不要写进报告"
拿不准的标"不确定",不要替我猜。
```

## 提示词 D — 采集云电脑环境事实(可直接在云电脑会话里跑)

```
在当前机器上执行并把**原始输出**贴给我(不要改写、不要总结):

uname -a; cat /etc/os-release | head -3; echo "--- tshark ---"; tshark -v | head -3
echo "--- wireshark ---"; which wireshark; capinfos -v 2>&1 | head -2
echo "--- editcap/mergecap ---"; which editcap mergecap
echo "--- python ---"; python3 -V; pip3 list 2>/dev/null | grep -iE "scapy|pyshark|cryptography"
echo "--- node ---"; node -v
echo "--- cpu/mem ---"; nproc; free -h | head -2
echo "--- disk ---"; df -h | head -5
echo "--- where pcap live ---"; ls -la ~/cases 2>/dev/null; ls -la ~/pcap 2>/dev/null; ls -la /data 2>/dev/null
echo "--- home dirs ---"; ls -la ~ | head -30

如果某条命令不存在,把"not found"也原样贴出来,这本身就是有用信息。
```

---

## 回传后我会做什么

- 提示词 A 的输出 → 改写进 SKILL.md 的 Procedure 与 references/protocol-playbooks.md(命令层与判定层)。
- 提示词 B 的输出 → 补进 protocol-playbooks.md 的场景表,替换掉我按通用经验写的条目。
- 提示词 C 的输出 → 改写 references/forensics-methodology.md 的报告模板与 IOC 列定义。
- 提示词 D 的输出 → 固化进 references/environment-setup.md,让云电脑上的命令一次跑通。

如果你更想省事:只要跑提示词 A + D 两段,覆盖度就有八成;B、C 是锦上添花。

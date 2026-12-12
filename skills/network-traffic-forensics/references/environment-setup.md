# 环境准备与执行约定

## 云电脑(Linux,主环境)

> 下面这几条会动系统权限(setuid / capabilities),**由人工执行,不要交给 agent 自动跑**;
> 只在你有 root 或管理员权限、且这台机器允许的前提下做。分析现成 pcap **不需要**任何提权。

```bash
# 安装
sudo apt update && sudo apt install -y tshark wireshark-common
# 免交互设置(避免弹出协议选择界面)——会让 dumpcap 带 setuid root
echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections
# 只读文件分析无需 root;实时抓包需要
tshark -v | head -2
capinfos -h | head -2
```

- 实时抓包需要 root,或给 `dumpcap` 加 capabilities(同属提权操作,人工确认后执行):`sudo setcap cap_net_raw,cap_net_admin+eip "$(which dumpcap)"`。只分析现成 pcap 时不需要这一步。
- Docker 内分析:`docker run --rm -v "$PWD":/data ghcr.io/wireshark/wireshark-cli tshark -r /data/capture.pcap -q -z io,phs`。
  - 注意:上面的 `wireshark-cli` 是浮动 tag(会随上游更新变化),只作一次性试跑。**需要可复现/审计的场景必须钉死 digest**:先 `docker pull ghcr.io/wireshark/wireshark-cli`,再按 `docker images --digests` 查到的 `@sha256:...` 把上面命令的镜像换成 `ghcr.io/wireshark/wireshark-cli@sha256:<摘要>`。浮动 tag 等于把供应链放到最松,与"action 钉 SHA"同一原则。

## 本机 Windows(备用)

```powershell
# Wireshark 安装后自带 tshark.exe / capinfos.exe / editcap.exe
& "C:\Program Files\Wireshark\tshark.exe" -v
& "C:\Program Files\Wireshark\capinfos.exe" -a -e -c -d -u capture.pcap
```

- 装 Wireshark 时勾选 "TShark" 组件;抓包需要 Npcap。
- PowerShell 5.1 读文件默认 GBK,一律加 `-Encoding UTF8`;二进制内容用 `[System.IO.File]::ReadAllBytes()`。
- 路径含空格一律 `& "..."` 调用,否则 PowerShell 会在空格处截断。

## 目录约定

```
case-dir/
├── capture.pcap        # 原件,只读
├── out/                # 全部产物
│   ├── sha256.txt
│   ├── triage.txt
│   ├── obj_http/       # 导出对象
│   ├── streams/        # follow stream 输出
│   ├── chunks.tsv      # 字段抽取表
│   ├── exfil.bin
│   ├── report.md
│   └── ioc.csv
└── scripts/            # 本 skill 自带脚本(软链或复制过来)
```

## 性能与规模

- 数 GB 的 pcap:`tshark -r` 会全量解析,先 `editcap` 按时间切片再逐段分析。
- 大文件导对象:`--export-objects` 的目标目录准备几 GB 空间。
- 字段抽取优先于逐包交互;`-z io,stat` 分桶比拉全量包快得多。
- 需要 TCP 重组的过滤加 `-2`,慢但能拿到完整 body。

## 可选增强

- Python 侧:`pip install "scapy==2.6.1" "pyshark==0.6"`(仅在需要写自定义解析时用,skill 自带脚本不依赖 Python)。版本同样要钉死:浮动安装等于把供应链放最松,升级前先审阅变更。
- 域名信誉/注册信息:属于外部情报,必须标注为外部来源并单独给出引用。
- 时间对齐:`capinfos` 给的起止时间用于判断捕获是否完整;若首尾缺失,先说明覆盖不完整再做结论。

## 输出注意

- 导出的物证、抽取的字段表、脚本产物都要落在 `out/`,并在报告里按相对路径引用,保证他人能复现。
- 抓包里出现的凭据按"已泄露"处理:报告里只保留前 4 字符、长度与哈希,**不要**把可直接使用的口令/令牌落盘或写进中间产物;确需留证时先和用户确认存放位置与保留期限。

## 运行时三档(P0 前置事实)

动手前先确认这台机器有什么,结论边界完全由它决定:

```bash
which tshark && tshark -v | head -2 || echo "NO TSHARK"
python3 -V 2>/dev/null || echo "NO PYTHON3"
node -v 2>/dev/null || echo "NO NODE"
python3 -c "import scapy" 2>/dev/null && echo "scapy OK" || echo "NO SCAPY"
pip3 download scapy -d /tmp/x 2>&1 | tail -1   # 探测 PyPI 是否可达
```

| 档 | 条件 | 路线 |
|---|---|---|
| A | tshark 可用 | 直接用 tshark 过滤与导出对象(`tshark-cookbook.md`) |
| B | 无 tshark,但有 python3(且 PyPI 可能不可达) | **自建纯标准库解析器**,先按 `falsifiable-criteria.md` 第 4 条做合成 pcap 自测再下结论 |
| C | 两者都无 | 只做元数据层分析(文件指纹、时间、端点、协议分布),报告局限里写明"内容不可解" |

本 skill 自带脚本 **Python 3 与 Node 两套等价实现**,按现场可用性二选一:

```bash
python3 scripts/reassemble-exfil.py --tsv chunks.tsv --key tcp.srcport --value http.file_data --out out/exfil.bin --decode-chain --decode-out out/decoded
python3 scripts/xor-decrypt.py --known-plaintext-file out/prefix.bin --cipher out/decoded/raw__hex__base64.bin --out out/plain.txt
# 等价 Node 实现
node scripts/reassemble-exfil.mjs --tsv chunks.tsv --key tcp.srcport --value http.file_data --out out/exfil.bin --decode-chain --decode-out out/decoded
node scripts/xor-decrypt.mjs --known-plaintext-file out/prefix.bin --cipher out/decoded/raw__hex__base64.bin --out out/plain.txt
```

两套实现输出逐字节一致(同一 sha256),由仓库的 `tests/parity.sh` 在 CI 里校验。

`xor-decrypt` 默认不打印密钥(密钥属敏感材料,默认输出容易进终端历史/截图/交付稿);要核对密钥时给两套实现都加 `--print-key`,旧命令里的 `--no-print-key` 仍然可用但已无作用。

## Termux(手机端分析)

- `tcpdump` 在**主仓库**(4.99.7);`tshark` 在 **root-repo**(装 root-repo 本身要 root,但**读现成 pcap 不需要 root**)。
- 最优路径常常不是 tshark,而是零依赖 Python(`pkg install python` 即可):PyPI 未必可达,tshark 的 Lua 依赖在 Termux 上容易缺。

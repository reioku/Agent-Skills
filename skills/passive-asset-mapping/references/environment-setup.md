# 环境搭建与额度规则

## 为什么要独立环境

Shodan CLI 是 Python 包。装进系统环境会污染依赖,新版 Python 的 venv 又默认缺 `pkg_resources`
(Shodan 启动脚本依赖它),所以固定用独立 venv + 补装 setuptools 的方案。

## Windows 安装(本机默认配置)

```bash
# 1. 建独立 venv(路径随你,别放进仓库目录)
python -m venv "$HOME/.venvs/shodan"
# 升级 pip 只是 venv 引导步骤(确保 pip 够新、能解析下面的钉版依赖),
# 与「钉第三方依赖版本」不是一回事;真正要被审计的是下面 shodan/setuptools 的版本。
"$HOME/.venvs/shodan/Scripts/python.exe" -m pip install --upgrade pip -q
# shodan 也钉版本:与"action 钉 SHA"同一供应链原则,浮动安装等于把供应链放最松。
# 升级前先审阅该版本的变更(见下方「升级 Shodan」)。
"$HOME/.venvs/shodan/Scripts/python.exe" -m pip install "shodan==1.31.0" -q

# 2. 补 pkg_resources(Shodan 启动脚本依赖 pkg_resources)
"$HOME/.venvs/shodan/Scripts/python.exe" -m pip install -q "setuptools==80.9.0"
"$HOME/.venvs/shodan/Scripts/shodan.exe" --version

# 3. 写密钥。密钥会落成明文文件(~/.shodan/api_key),按密码对待:
#    - 不要提交进仓库、不要贴进聊天记录/工单/截图
#    - 优先环境变量,其次交互输入;命令行参数会留在 shell history
export SHODAN_API_KEY='你的API_KEY'
"$HOME/.venvs/shodan/Scripts/shodan.exe" info
```

运行时会有一条 `pkg_resources is deprecated` 警告,是 Shodan 包自身问题,忽略。

## 把密钥目录挪到别处(可选)

Shodan 把密钥写在用户目录 `~/.shodan/api_key`。想放别处可以用目录 junction:

```powershell
New-Item -ItemType Junction -Path "$env:USERPROFILE\.shodan" -Target "<另一个盘的目录>"
```

注意这**只是路径重定向,不加密内容**:密钥在新位置依然是明文,记得收紧该目录权限
(只给当前用户读)。更省事的做法是不重定向,让密钥留在用户目录。

## 加入 PATH(可选)

```powershell
# 先备份,便于回滚
[Environment]::GetEnvironmentVariable("Path", "User") | Set-Content "$env:TEMP\PATH.backup.txt"

$p = [Environment]::GetEnvironmentVariable("Path", "User")
[Environment]::SetEnvironmentVariable("Path", $p + ";" + (Join-Path $HOME ".venvs\shodan\Scripts"), "User")
```

这条命令会**永久改写用户 PATH 且不幂等**(重复执行会一直往后追加)。其实脚本都支持
`SHODAN_BIN` 全路径,不改 PATH 也能用,推荐优先用环境变量。

## 换台机器:跨平台路径

skill 自带的 `scripts/` 里路径通过环境变量注入,不写死:

| 变量 | 含义 | 默认 |
|---|---|---|
| `SHODAN_BIN` | shodan 可执行文件路径 | `shodan`(走 PATH) |
| `PYTHON_BIN` | Python 路径 | `python3` |
| `RECON_ROOT` | 输出根目录 | `$PWD/recon`（即会话工作目录下的 `recon/`;仓库内路径会被脚本拒绝） |

例(Linux/macOS):

```bash
export SHODAN_BIN=~/.venvs/shodan/bin/shodan
export PYTHON_BIN=python3
export RECON_ROOT=~/recon
# 在仓库根目录执行
bash skills/passive-asset-mapping/scripts/recon.sh school.example
```

例(本机 Windows/Git Bash):

```bash
export SHODAN_BIN="$HOME/.venvs/shodan/Scripts/shodan.exe"
export PYTHON_BIN="python"            # Windows 上一般没有 python3
export RECON_ROOT="$HOME/recon"       # 别指向仓库内目录
bash skills/passive-asset-mapping/scripts/recon.sh school.example
```

不设 `RECON_ROOT` 时,产物默认落到**当前工作目录**的 `recon/<目标>/`,与 `SKILL.md` 的约定一致;
在受限沙箱(只能写工作区)里这样能直接跑通,需要跨会话保留时再显式指定 `RECON_ROOT`。

**平台依赖**:`recon.sh` 用到 GNU 的 `timeout`、`mapfile`(bash 4+),`tests/parity.sh` 用到 `sha256sum`。
macOS 默认没有这些命令,需要 `brew install coreutils` 并把 `gtimeout` 链接为 `timeout`;
工具缺失时脚本会把这些步骤记为「失败」并在收尾时以非零码退出,不会伪装成成功。

## 额度规则(实测)

| 操作 | 消耗 |
|---|---|
| `count` / `stats` / `host` / `info` / `myip` / `version` | 不扣 |
| `domain` | 学术会员后不扣 |
| `search` 无过滤器 + 第一页 | 不扣 |
| `search` 带过滤器 / 第 2 页起 | 每 100 条扣 1 credit |
| 0 额度账户的 `search` / `domain` | 返回 403 `Requires membership or higher` |

学术邮箱注册可升级为 Membership,每月 100 query + 100 scan credits。
学生免费 key 升级前通常是 0 额度,`count`/`stats`/`host` 仍可用,足够做规模摸底和单 IP 画像。

## 脚本依赖

- `recon.sh`:需要 shodan CLI + Python + curl.exe(Windows 自带)
- `gen_report.py`:纯标准库,不需要 Shodan
- `dns_tool.py`:纯标准库,调系统 `nslookup`,不需要额外包

没有 Shodan 时,dns_tool.py 和 CT 日志查询仍可单独使用,只是少了 Shodan 索引这一路数据源。

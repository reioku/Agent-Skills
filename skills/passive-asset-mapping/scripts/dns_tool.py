#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""通用 DNS 查询工具：把 dns_parse / subdomain_scan / dns_baseline / dns_full 合并为一个接受域名参数的工具。

子命令：
  resolve   <域名> [子域...]   解析 A/AAAA，裸词自动补全目标域名
  scan      <域名>            170 词字典批量子域查询(去重后实际发 169 个)
  baseline  <域名...>         根域全类型记录 (A/AAAA/NS/MX/SOA/TXT/CAA + DMARC)
  ptr       <IP...>           反向解析 PTR
  reverse   <IP...>           ptr 的别名
  txt       <名称...>         查询任意名称的 TXT 记录 (SPF/DMARC 等)

nslookup 输出先按 UTF-8 解码、失败再回退 GBK；只解析"名称:"之后的答案段，
避免把 DNS 服务器自身的 fe80::1 当作结果。所有名称/参数先过白名单校验，
防止把 "-type=ns" 这类以连字符开头的值注入 nslookup 当作选项。
"""
import ipaddress
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

# 取绝对路径:CreateProcess 会在当前目录先找同名可执行文件,
# 在不可信目录里运行时裸 "nslookup" 可能被同名文件劫持。
NSLOOKUP = shutil.which("nslookup")

# 域名与 IP 分开校验:
# - 域名:按标签校验,每段 1-63、不以 - 开头/结尾、总长 ≤253
# - IP:交给标准库 ipaddress 判定。手写正则会放过 "aaaa:bbbb" 这种
#   纯十六进制无冒号的串(看着像 IPv6,其实不是),标准库不会。
LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
# DNS 记录名(如 _dmarc、_acme-challenge、_domainkey、_sip._tcp)允许以
# 下划线开头的 label;否则 DMARC/DKIM/SRV 这类查询名会被当非法直接不发,
# 造成「发布了严格 DMARC 的域名被写成没有 DMARC」的结论级错误。
# 仍然拒绝以连字符开头的 label(那是 nslookup 的选项注入面)。
RECORD_LABEL_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")  # 只用来识别"看起来像 IP"的输入

IP_RE = re.compile(
    r"^\s*(?:Address(?:es)?:\s*)?"
    r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,})\s*$"
)

WORDS = """
www web main index home portal portal2 eportal
jw jwxt jwgl jiaowu edu jwc jwxt2 xt nginx
zs zsjy zsb zhaosheng admissions zsxx
xxgk xxgk2 info news xw xwzx tzgg notice
oa office oa2 seeyon cw cwc caiwu finance
xsc xsb xuesheng student xs xsh yx yxw
lib library ts tsjy tushuguan opac
mail mail2 email exmail mx pop smtp
vpn webvpn vpn2 sslvpn wg dzwl
cas sso auth login unified uaa passport idp
kczx kc ks exam jxpgzx jxpg
netedu net network wl xyh xyk xy
gjj hqc qj jgh bgs party tuan
jg dwbgs marx jjh hmxy szpjzx tyxy
jszy sjc jsfzzx tzb ccyjy xzfy fxy
yjs yjsc yj yjsxy sfw
zb zbb bidding cg cgbuy
jxjy cj cjxy jxjyxy
web2 new old test temp dev beta demo
ftp download file files img image cdn static
dns dns1 dns2 ns ns1 ns2
monitor nms zabbix nagios
git gitlab svn
api app mobile wap m
sso2 sap hr rsj rsc ky kyc
yxt ykt xgxt xgb jxjy sx sxx
""".split()


def decode_output(raw):
    """UTF-8 优先(非中文系统),失败回退 GBK(中文 Windows nslookup)。"""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("gbk", "replace")


def valid_domain(value):
    """按 DNS 标签校验域名:每段 1-63 字符、首尾不能是连字符、总长 ≤253。"""
    if not value or len(value) > 253 or value.startswith(".") or value.endswith("."):
        return False
    return all(LABEL_RE.match(label) for label in value.split("."))


def valid_record_name(value):
    """校验 DNS 记录名(可含 _ 开头的 label):用于 DMARC/DKIM/SRV 等查询名。

    与 valid_domain 的区别只在 label 首字符:允许下划线(_dmarc、_sip._tcp),
    仍拒绝连字符开头(那是 nslookup 的选项注入面)。
    """
    if not value or len(value) > 253 or value.startswith(".") or value.endswith("."):
        return False
    return all(RECORD_LABEL_RE.match(label) for label in value.split("."))


def _valid_ip(value):
    """标准库判定 IPv4/IPv6:比手写正则严格(会拒掉 aaaa:bbbb、999.0.0.1)。"""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def check_target(value):
    """校验域名/IP,拒绝以连字符开头的参数注入(如 -type=ns)。"""
    if not value or len(value) > 253:
        ok = False
    elif IPV4_RE.match(value) or ":" in value:
        ok = _valid_ip(value)
    else:
        ok = valid_domain(value)
    if not ok:
        print("[错误] 非法域名/IP(域名按标签校验;IP 须为合法 IPv4/IPv6;不以 - 开头): %r" % value,
              file=sys.stderr)
        return False
    return True


def nslookup(name, rtype=None, timeout=10, is_record_name=False):
    """返回解码后的行列表。缺工具或调用异常时返回 None(而非空列表),
    以便上层区分「环境不可用」与「查询成功但无记录」。

    is_record_name=True 时按 DNS 记录名(允许 _ 开头 label,如 _dmarc)校验。
    """
    if is_record_name:
        if not valid_record_name(name):
            return []
    elif not check_target(name):
        return []
    if not NSLOOKUP:
        print("[错误] 找不到 nslookup,请先安装 DNS 工具(dnsutils / bind-utils)", file=sys.stderr)
        return None
    cmd = [NSLOOKUP]
    if rtype:
        cmd += ["-type=" + rtype]
    cmd.append(name)
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout)
    except Exception as e:
        print("[错误] nslookup 调用失败: %s" % e, file=sys.stderr)
        return None
    out = decode_output(proc.stdout).replace("\r", "")
    if proc.returncode != 0:
        # BIND 的 nslookup 在名字不存在(NXDOMAIN)时返回 1,那是正常结果,
        # 不是环境故障。区分「真失败」与「NXDOMAIN 零命中」:
        # 输出里出现 NXDOMAIN / can't find / Non-existent 时,按空结果返回 []。
        if _looks_like_nxdomain(out):
            return out.split("\n")
        # 既非零退出、又不像 NXDOMAIN(SERVFAIL / 权限拒绝 / 工具崩溃)才判失败。
        print("[错误] nslookup 返回非零 %d: %s" % (proc.returncode, name), file=sys.stderr)
        return None
    return out.split("\n")


def _looks_like_nxdomain(out):
    """判定 nslookup 非零退出是否只是「名字不存在」而非环境/服务端故障。"""
    low = out.lower()
    markers = (
        "nxdomain",
        "can't find",
        "cannot find",
        "non-existent domain",
        "nonexistent domain",
        "no answer",
        "server can't find",
        "** server can't find",
    )
    return any(m in low for m in markers)


def answers(lines):
    """只取"名称:"/"Name:"之后的答案段 IP 与 text。"""
    start = None
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith("名称:") or s.startswith("Name:"):
            start = i + 1
            break
    if start is None:
        return []
    out = []
    for line in lines[start:]:
        s = line.strip()
        m = IP_RE.match(line)
        if m:
            out.append(m.group(1))
        elif s.startswith("text =") or s.startswith('"v=spf') or s.startswith('"v=DMARC'):
            out.append(s)
        elif s and not line.startswith((" ", "\t")) and not s.startswith("名称"):
            break
    return out


def resolve_one(name):
    lines = nslookup(name)
    if lines is None:
        return name, None
    return name, answers(lines)


def cmd_resolve(domain, subs):
    if not subs:
        subs = ["www", "mail", "oa", "jw", "zs", "dns1", "dns2"]
    print("=== 解析 %s ===" % domain)
    failed = 0
    for token in subs:
        fqdn = token if "." in token else token + "." + domain
        if not check_target(fqdn):
            continue
        lines = nslookup(fqdn)
        if lines is None:
            failed += 1
            print("%-36s (查询失败)" % fqdn)
            continue
        ips = answers(lines)
        print("%-36s %s" % (fqdn, "  ".join(ips) if ips else "(无 A/AAAA)"))
    if failed:
        print("[警告] %d 次查询失败,结果不完整" % failed, file=sys.stderr)


def cmd_scan(domain):
    hosts = [w + "." + domain for w in sorted(set(WORDS))]
    print("=== 扫描 %s 共 %d 个子域 ===" % (domain, len(hosts)))
    found = []
    failed = 0
    with ThreadPoolExecutor(max_workers=12) as ex:
        for host, ips in ex.map(resolve_one, hosts):
            if ips is None:
                failed += 1
            elif ips:
                found.append((host, ips))
    for host, ips in sorted(found):
        print("%-40s %s" % (host, "  ".join(ips)))
    print()
    print("命中 %d / %d" % (len(found), len(hosts)))
    if failed:
        print("[警告] %d 次查询因 nslookup 不可用/异常而失败,结果不完整" % failed, file=sys.stderr)


def raw_answer_lines(lines):
    """对 NS/MX/SOA/TXT 等不带"名称:"行的记录，取第一个 ":" 之后的答案段。"""
    out = []
    for line in lines:
        s = line.strip()
        if not s:
            continue
        if s.startswith("服务器:") or s.startswith("Server:") or s.startswith("Address:"):
            continue
        if s.startswith("非权威应答") or s.startswith("Non-authoritative"):
            continue
        if s.startswith("***"):
            continue
        out.append(s)
    return out


def cmd_baseline(domains):
    failed = 0
    for d in domains:
        print("=" * 70)
        print("DOMAIN:", d)
        for t in ["A", "AAAA", "NS", "MX", "SOA", "TXT", "CAA"]:
            lines = nslookup(d, t)
            if lines is None:
                failed += 1
                print("--- %-5s %s ---" % (t, d))
                print("  (查询失败)")
                continue
            if t in ("A", "AAAA"):
                res = answers(lines)
                print("--- %-5s %s ---" % (t, d))
                print("  " + (" | ".join(res) if res else "(空)"))
            else:
                res = raw_answer_lines(lines)
                print("--- %-5s %s ---" % (t, d))
                for r in res:
                    print("  " + r)
                if not res:
                    print("  (空/被CNAME遮蔽/不支持)")
        lines = nslookup("_dmarc." + d, "TXT", is_record_name=True)
        print("--- DMARC %s ---" % d)
        if lines is None:
            failed += 1
            print("  (查询失败)")
        else:
            res = answers(lines)
            print("  " + (" | ".join(res) if res else "(空)"))
    if failed:
        print("[警告] %d 次查询失败,结果不完整" % failed, file=sys.stderr)


def cmd_ptr(ips):
    print("=== 反向解析 ===")
    failed = 0
    for ip in ips:
        if not check_target(ip):
            continue
        lines = nslookup(ip, "PTR")
        if lines is None:
            failed += 1
            print("%-40s (查询失败)" % ip)
            continue
        names = []
        for line in lines:
            if "name =" in line.lower():
                names.append(line.split("name =", 1)[1].strip())
        print("%-40s %s" % (ip, "; ".join(names) if names else "(无 PTR)"))
    if failed:
        print("[警告] %d 次查询失败,结果不完整" % failed, file=sys.stderr)


def cmd_txt(names):
    print("=== TXT 记录 ===")
    failed = 0
    for n in names:
        if not check_target(n):
            continue
        lines = nslookup(n, "TXT")
        if lines is None:
            failed += 1
            print("%-40s (查询失败)" % n)
            continue
        res = answers(lines)
        print("%-40s %s" % (n, " | ".join(res) if res else "(空)"))
    if failed:
        print("[警告] %d 次查询失败,结果不完整" % failed, file=sys.stderr)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    # 环境级错误(工具缺失)必须先于任何子命令,以非 0 退出,
    # 否则 recon.sh 会误把「环境不可用」当成「零命中/无记录」。
    if not NSLOOKUP:
        print("[错误] 找不到 nslookup,请先安装 DNS 工具(dnsutils / bind-utils)", file=sys.stderr)
        sys.exit(1)
    cmd, target = sys.argv[1], sys.argv[2]
    rest = sys.argv[3:]
    if cmd == "resolve":
        cmd_resolve(target, rest)
    elif cmd == "scan":
        cmd_scan(target)
    elif cmd == "baseline":
        cmd_baseline([target] + rest)
    elif cmd in ("ptr", "reverse"):
        cmd_ptr([target] + rest)
    elif cmd == "txt":
        cmd_txt([target] + rest)
    else:
        print("未知子命令: %s" % cmd)
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()

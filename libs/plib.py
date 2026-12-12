#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""plib.py - 自研 pcap / IP / TCP / UDP / DNS / HTTP 基础解析库（纯标准库，零第三方依赖）

口径约定（与本工具链历史结论一致，勿随意改）：
  * PCAPdroid 抓包为 link-type 101 (RAW IP)，无以太网头；link-type 1 按 Ethernet 剥壳
  * TCP 重组：客户端方向 base = SYN 的 seq + 1；服务端方向 base = SYN-ACK 里的 seq + 1
    （用客户端 ISN 去基准服务端流 -> 整流被零填充，TLS/HTTP 全线解析失败，
      曾表现为「ServerHello 找不到」）
  * 重组相对偏移从 0 起算（base = ISN + 1），否则流首会多出一个 0x00 字节，记录头全部错位
  * 交付脚本不硬编码沙箱绝对路径：一律 os.path.dirname(os.path.abspath(__file__)) + argv[1]

自检：python3 plib.py capture.pcap
"""

import os
import sys
import math
import struct
import socket
from collections import defaultdict

LINKTYPE_RAW = 101
LINKTYPE_ETHERNET = 1


# --------------------------------------------------------------- pcap 读取
MAX_PACKET = 64 * 1024 * 1024  # 单包上限:超过即视为畸形文件,避免一次分配耗尽内存


def read_pcap(path):
    """逐包产出 (ts, linktype, raw_bytes)。支持大小端与纳秒/微秒时间戳。

    流式读取:每次只保留一个包的记录,不把整份文件读进内存,
    因此大抓包也不会因为「读入整文件」而打爆内存。但注意:内存占用受
    单包上限(64 MiB)、流重组上限、流数量上限共同约束,不是「无上限」。
    """
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            raise ValueError("文件过小，不是 pcap")
        magic = head[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian, nano = "<", False
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian, nano = ">", False
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian, nano = "<", True
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian, nano = ">", True
        else:
            raise ValueError("不是 pcap 文件 (magic=%s)" % magic.hex())
        linktype = struct.unpack(endian + "I", head[20:24])[0]
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                break
            ts_s, ts_f, incl, _orig = struct.unpack(endian + "IIII", rec)
            if incl > MAX_PACKET:
                raise ValueError("包长度异常 (%d 字节)，疑似畸形 pcap" % incl)
            pkt = f.read(incl)
            ts = ts_s + (ts_f / 1e9 if nano else ts_f / 1e6)
            yield ts, linktype, pkt
            # 截断包:只取实际存在的字节并停止,不静默产出短包后继续
            if len(pkt) < incl:
                break


# ------------------------------------------------------- 链路层 / PCAPdroid 扩展
TRAILER_MAGIC = 0x01072021


def strip_link(linktype, pkt):
    """返回 (ip_bytes, appname, uid)。appname 非空表示开了 PCAPdroid extensions。"""
    appname, uid = None, None
    if linktype in (LINKTYPE_RAW, 12):
        ipb = pkt
    elif linktype == LINKTYPE_ETHERNET:
        if len(pkt) < 14:
            return b"", None, None
        etype = struct.unpack("!H", pkt[12:14])[0]
        if etype not in (0x0800, 0x86DD):
            return b"", None, None
        ipb = pkt[14:]
    elif linktype == 0:
        ipb = pkt[4:]
    elif linktype == 113:
        ipb = pkt[16:]
    elif linktype == 276:
        ipb = pkt[20:]
    else:
        return b"", None, None

    # PCAPdroid extensions：尾部 magic(4) + uid(4) + appname(20)，其后是 4B FCS
    # 扫描时对每个 i 都先确认 magic+uid+appname 三段完整落在 tail 内再解包，
    # 避免 i 接近末尾时切片静默截断、读到不完整的 appname。
    tail = ipb[-64:]
    for i in range(4, max(4, len(tail) - 32)):
        if len(tail) < i + 28:
            break
        if struct.unpack("<I", tail[i:i + 4])[0] == TRAILER_MAGIC:
            uid = struct.unpack("<i", tail[i + 4:i + 8])[0]
            appname = tail[i + 8:i + 28].split(b"\x00")[0].decode("utf-8", "replace")
            ipb = ipb[:len(ipb) - len(tail) + i]
            break
    return ipb, appname, uid


# --------------------------------------------------------------- IP / L4
def parse_ip(buf):
    if len(buf) < 20:
        return None
    v = buf[0] >> 4
    if v == 4:
        ihl = (buf[0] & 0x0F) * 4
        if ihl < 20 or len(buf) < ihl:
            return None
        tot = struct.unpack("!H", buf[2:4])[0]
        proto = buf[9]
        frag = struct.unpack("!H", buf[6:8])[0]
        if frag & 0x1FFF:
            return None
        src = socket.inet_ntop(socket.AF_INET, buf[12:16])
        dst = socket.inet_ntop(socket.AF_INET, buf[16:20])
        payload = buf[ihl:tot] if tot <= len(buf) else buf[ihl:]
        return dict(ver=4, proto=proto, src=src, dst=dst, payload=payload)
    if v == 6:
        if len(buf) < 40:
            return None
        plen = struct.unpack("!H", buf[4:6])[0]
        src = socket.inet_ntop(socket.AF_INET6, buf[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, buf[24:40])
        nh, p = buf[6], 40
        for _ in range(8):
            if nh in (0, 43, 60):
                if p + 2 > len(buf):
                    return None
                nh, p = buf[p], p + buf[p + 1] * 8 + 8
            elif nh == 44:
                return None
            elif nh == 51:
                # AH 头长度字段在第 2 字节,和上面两个分支一样必须先确认够长再读
                if p + 2 > len(buf):
                    return None
                nh, p = buf[p], p + (buf[p + 1] + 2) * 4
            else:
                break
        return dict(ver=6, proto=nh, src=src, dst=dst, payload=buf[p:p + plen])
    return None


def parse_l4(proto, pl):
    if proto == 6 and len(pl) >= 20:
        sport, dport = struct.unpack("!HH", pl[0:4])
        seq = struct.unpack("!I", pl[4:8])[0]
        ack = struct.unpack("!I", pl[8:12])[0]
        doff = (pl[12] >> 4) * 4
        flags = pl[13]
        if doff < 20:
            return None
        return dict(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags, data=pl[doff:])
    if proto == 17 and len(pl) >= 8:
        sport, dport, ulen = struct.unpack("!HHH", pl[0:6])
        end = ulen if 8 <= ulen <= len(pl) else len(pl)
        return dict(sport=sport, dport=dport, data=pl[8:end])
    return None


# --------------------------------------------------------------- 流重组
MAX_REASM = 64 * 1024 * 1024  # 单方向重组上限:超出即视为异常,不零填充到 GB 级
MAX_FLOWS = 100000  # 流数上限:恶意 pcap 用海量小流可耗尽内存,超过即停止聚合


class Direction(object):
    """单方向重组状态。base 决定相对偏移起点。"""

    def __init__(self):
        self.base = None
        self.segs = {}
        self.syn_seq = None
        self.synack_seq = None
        self.first_ts = None
        self.last_ts = None
        self.nbytes = 0
        self.syn_times = []
        self.seg_ts = {}
        self.dropped_segs = 0  # 超出上限而丢弃的分段数,供上层提示"结果不完整"

    def add(self, seq, data, ts):
        if self.first_ts is None:
            self.first_ts = ts
        self.last_ts = ts
        if data:
            self.segs[seq] = data
            self.seg_ts[seq] = ts
            self.nbytes += len(data)

    def reasm(self):
        if not self.segs:
            return b""
        base = self.base
        if base is None:
            base = min(self.segs)
        self.dropped_segs = 0
        buf = bytearray()
        for seq in sorted(self.segs):
            data = self.segs[seq]
            off = (seq - base) & 0xFFFFFFFF
            # 伪造的 seq 可以把单方向"零填充"推到数百 MB。超过上限的分段丢弃并计数,
            # 让调用方能够提示结果不完整,而不是静默 OOM 或产出大片空字节。
            if off > MAX_REASM or off + len(data) > MAX_REASM:
                self.dropped_segs += 1
                continue
            if off + len(data) > len(buf):
                buf.extend(b"\x00" * (off + len(data) - len(buf)))
            buf[off:off + len(data)] = data
        return bytes(buf)


class Flow(object):
    def __init__(self, proto, key):
        self.proto = proto
        self.key = key
        self.client = None
        self.server = None
        self.dirs = {}
        self.syns = 0
        self.first_ts = None
        self.last_ts = None
        self.pkts = 0
        self.app = None

    def dir_of(self, src, sport, dst, dport):
        dk = (src, sport, dst, dport)
        if dk not in self.dirs:
            self.dirs[dk] = Direction()
        return self.dirs[dk]

    def client_dir(self):
        if not self.client:
            return None
        c = self.client
        s = self.server
        if s is None:
            return None
        return self.dirs.get((c[0], c[1], s[0], s[1]))

    def server_dir(self):
        if not self.client or not self.server:
            return None
        c, s = self.client, self.server
        return self.dirs.get((s[0], s[1], c[0], c[1]))

    @property
    def bytes(self):
        return sum(d.nbytes for d in self.dirs.values())

    def syn_times(self):
        ts = []
        for d in self.dirs.values():
            if d.syn_seq is not None:
                ts.append(d.first_ts)
        return sorted([t for t in ts if t is not None])

    def label(self):
        if self.server:
            return "%s:%d" % (self.server[0], self.server[1])
        return "-"


def build_flows(path, want_packets=False):
    """读 pcap 并聚合成 Flow 列表。

    单包、单方向重组、lz4 解压都有 64 MiB 级上限,但「流数量」本身也是攻击面:
    恶意 pcap 用海量小流(每流一个小包)仍可耗尽内存。这里对流数设硬上限
    (MAX_FLOWS),超过即停止聚合并丢弃后续包,与其它资源上限对齐。
    """
    flows = {}
    order = []
    packets = []
    for ts, linktype, pkt in read_pcap(path):
        ipb, appname, _uid = strip_link(linktype, pkt)
        if not ipb:
            continue
        ip = parse_ip(ipb)
        if not ip:
            continue
        l4 = parse_l4(ip["proto"], ip["payload"])
        if not l4:
            continue
        if ip["proto"] != 6:
            continue          # 本函数只聚合 TCP 流；UDP 由 udp_authoritative.py 单独处理
        sport, dport = l4["sport"], l4["dport"]
        ck = tuple(sorted([(ip["src"], sport), (ip["dst"], dport)]))
        key = (ip["proto"],) + ck
        fl = flows.get(key)
        if fl is None:
            if len(flows) >= MAX_FLOWS:
                continue  # 流数达上限,丢弃后续包,不再创建新流(防海量小流耗尽内存)
            fl = Flow(ip["proto"], key)
            flows[key] = fl
            order.append(key)
        fl.pkts += 1
        if fl.first_ts is None:
            fl.first_ts = ts
        fl.last_ts = ts
        if appname and not fl.app:
            fl.app = appname

        d = fl.dir_of(ip["src"], sport, ip["dst"], dport)
        syn = bool(l4["flags"] & 0x02)
        ackf = bool(l4["flags"] & 0x10)
        if syn and not ackf:
            d.syn_seq = l4["seq"]
            d.syn_times.append(ts)
            if d.base is None:
                d.base = (l4["seq"] + 1) & 0xFFFFFFFF
            fl.client = (ip["src"], sport)
            fl.server = (ip["dst"], dport)
            fl.syns += 1
        elif syn and ackf:
            d.synack_seq = l4["seq"]
            if d.base is None:
                d.base = (l4["seq"] + 1) & 0xFFFFFFFF
        if l4["data"]:
            d.add(l4["seq"], l4["data"], ts)
        if want_packets:
            packets.append((ts, ip, l4))
    fls = [flows[k] for k in order]
    if want_packets:
        return fls, packets
    return fls


# --------------------------------------------------------------- DNS
def parse_dns_name(msg, off, depth=0):
    labels = []
    while off < len(msg) and depth < 16:
        ln = msg[off]
        if ln == 0:
            return ".".join(labels), off + 1
        if ln & 0xC0 == 0xC0:
            # 压缩指针要两个字节;报文在指针中间被截断时停在当前位置,
            # 不能读 msg[off + 1](那里已经是报文之外,会 IndexError)。
            if off + 2 > len(msg):
                return ".".join(labels), off + 1
            ptr = ((ln & 0x3F) << 8) | msg[off + 1]
            sub, _ = parse_dns_name(msg, ptr, depth + 1)
            if sub:
                labels.append(sub)
            return ".".join(labels), off + 2
        off += 1
        labels.append(msg[off:off + ln].decode("latin1", "replace"))
        off += ln
    return ".".join(labels), off


def parse_dns(msg):
    """返回 [(name, qtype, qclass)]。"""
    if len(msg) < 12:
        return []
    qd = struct.unpack("!H", msg[4:6])[0]
    off = 12
    out = []
    for _ in range(qd):
        if off >= len(msg):
            break
        nm, off = parse_dns_name(msg, off)
        if off + 4 > len(msg):
            break
        qtype, qclass = struct.unpack("!HH", msg[off:off + 4])
        off += 4
        out.append((nm, qtype, qclass))
    return out


def dns_queries_from_flow(fl):
    """从流里收集 DNS 查询名（UDP/53 与 TCP/53 都算）。

    dk = (src_ip, sport, dst_ip, dport)，因此端口在下标 1 与 3。
    只要任一端口是 53 就算 DNS；TCP/53 的负载前 2 字节是长度前缀，
    解析前需剥掉（UDP 无前缀，直接解析）。
    """
    names = []
    for dk, d in fl.dirs.items():
        sport, dport = dk[1], dk[3]
        if sport != 53 and dport != 53:
            continue
        for seq, data in d.segs.items():
            if len(data) < 12:
                continue
            msg = data
            # TCP/53 的负载带 2 字节长度前缀；UDP/53 无前缀。
            # fl.proto 是 IP 协议号(6=TCP, 17=UDP)。
            if fl.proto == 6 and len(data) > 2:
                msg = data[2:]
            for nm, _t, _c in parse_dns(msg):
                if nm:
                    names.append(nm)
    return names


# --------------------------------------------------------------- HTTP
def parse_http_head(data):
    """识别明文 HTTP 请求/响应头。"""
    if len(data) < 12:
        return None
    head = data.split(b"\r\n\r\n", 1)[0]
    try:
        text = head.decode("latin1")
    except Exception:
        return None
    lines = text.split("\r\n")
    if not lines:
        return None
    first = lines[0]
    is_req = first.startswith("GET ") or first.startswith("POST ") or first.startswith("HEAD ") \
        or first.startswith("PUT ") or first.startswith("DELETE ") or first.startswith("OPTIONS ")
    is_resp = first.startswith("HTTP/1.")
    if not (is_req or is_resp):
        return None
    hdrs = {}
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        hdrs[k.strip().lower()] = v.strip()
    out = dict(is_request=is_req, first=first, headers=hdrs, raw=text)
    if is_req:
        parts = first.split(" ")
        if len(parts) >= 2:
            out["method"] = parts[0]
            out["uri"] = parts[1]
            out["host"] = hdrs.get("host")
    else:
        out["status"] = first.split(" ")[1] if len(first.split(" ")) > 1 else ""
        out["content_type"] = hdrs.get("content-type")
    return out


def http_bodies_from_flow(fl):
    """抓明文 HTTP 请求/响应体（非 TLS 流才可能有）。"""
    hits = []
    for dk, d in fl.dirs.items():
        for seq, data in d.segs.items():
            h = parse_http_head(data)
            if h:
                hits.append((dk, h))
    return hits


# --------------------------------------------------------------- lz4 / protobuf / SLS
MAX_LZ4_OUT = 64 * 1024 * 1024  # 解压输出上限:与其它解析上限对齐,防解压炸弹


def lz4_decompress_block(src, max_out=MAX_LZ4_OUT):
    """LZ4 block 解压（自实现，沙箱无 lz4 模块）。
    token 高 4 位 = 字面量长度，低 4 位 = 匹配长度（+4 最小匹配）。

    解压比无界:一个构造的压缩块可展开成巨大 buffer。超过 max_out 即截断返回,
    与 read_pcap / reasm / decode_chain 的资源上限保持一致,防止 OOM。
    """
    out = bytearray()
    i = 0
    n = len(src)
    while i < n:
        token = src[i]
        i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                if i >= n:
                    return bytes(out)
                b = src[i]
                i += 1
                lit += b
                if b != 255:
                    break
        out += src[i:i + lit]
        i += lit
        if len(out) > max_out:
            break
        if i + 2 > n:
            break
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        mlen = token & 0x0F
        if mlen == 15:
            while True:
                if i >= n:
                    return bytes(out)
                b = src[i]
                i += 1
                mlen += b
                if b != 255:
                    break
        mlen += 4
        if offset == 0:
            break
        start = len(out) - offset
        if start < 0:
            break
        for k in range(mlen):
            out.append(out[start + k])
            if len(out) > max_out:
                break
    return bytes(out)


def read_varint(buf, i):
    shift = 0
    val = 0
    while i < len(buf):
        b = buf[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, i
        shift += 7
        if shift > 63:
            break
    return val, i


def protobuf_fields(buf):
    """极简 protobuf 扫描，返回 [(field_no, wire_type, value)]。"""
    out = []
    i = 0
    while i < len(buf):
        key, i = read_varint(buf, i)
        fn, wt = key >> 3, key & 7
        if fn == 0:
            break
        if wt == 0:
            v, i = read_varint(buf, i)
        elif wt == 2:
            ln, i = read_varint(buf, i)
            v = buf[i:i + ln]
            i += ln
        elif wt == 5:
            v = buf[i:i + 4]
            i += 4
        elif wt == 1:
            v = buf[i:i + 8]
            i += 8
        else:
            break
        out.append((fn, wt, v))
    return out


def kv_from_012_stream(data):
    """按「每项前有 0x12 分隔」的实测布局拆 key-value。
    容错：优先按 protobuf field2 扫描，失败则扫 0x12 标记 + 变长长度。"""
    pairs = []
    fields = protobuf_fields(data)
    f2 = [v for (fn, wt, v) in fields if fn == 2 and wt == 2]
    if len(f2) >= 2:
        for k in range(0, len(f2) - 1, 2):
            try:
                kk = f2[k].decode("utf-8")
                vv = f2[k + 1].decode("utf-8")
            except Exception:
                continue
            pairs.append((kk, vv))
        if pairs:
            return pairs, "protobuf-field2"
    # 回退：扫 0x12 + 长度前缀
    i = 0
    chunks = []
    while i < len(data):
        if data[i] == 0x12:
            ln, j = read_varint(data, i + 1)
            if 0 < ln <= 4096 and j + ln <= len(data):
                chunks.append(data[j:j + ln])
                i = j + ln
                continue
        i += 1
    for k in range(0, len(chunks) - 1, 2):
        try:
            pairs.append((chunks[k].decode("utf-8"), chunks[k + 1].decode("utf-8")))
        except Exception:
            continue
    return pairs, "scan-0x12"


def decode_sls_body(body):
    """解析 SLS 上报体：protobuf LogGroup -> Log -> content 里的 kv。
    返回 dict(ok, logs, kv, raw_head)。"""
    res = dict(ok=False, logs=[], kv=[], raw_head=body[:64].hex(), note="")
    try:
        fields = protobuf_fields(body)
    except Exception as e:
        res["note"] = "protobuf 扫描异常: %s" % e
        return res
    logs_raw = [v for (fn, wt, v) in fields if fn == 1 and wt == 2]
    for lg in logs_raw:
        try:
            lfields = protobuf_fields(lg)
        except Exception:
            continue
        content = None
        for (fn, wt, v) in lfields:
            if fn in (2, 4) and wt == 2:
                content = v
                break
        if content is None:
            continue
        pairs, how = kv_from_012_stream(content)
        res["logs"].append(dict(size=len(lg), kv=pairs, how=how))
        res["kv"].extend(pairs)
    res["ok"] = bool(res["logs"])
    if not res["ok"]:
        res["note"] = "未解出 LogGroup.Log.content（布局可能与记忆不一致，见 raw_head）"
    return res


# --------------------------------------------------------------- 小工具
def fmt_bytes(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return "%.1f%s" % (n, u)
        n /= 1024.0
    return "%.1fTB" % n


def entropy(data):
    """每字节比特熵。"""
    if not data:
        return 0.0
    freq = defaultdict(int)
    for b in data:
        freq[b] += 1
    n = float(len(data))
    e = 0.0
    for c in freq.values():
        p = c / n
        e -= p * math.log(p, 2)
    return e


def hexdump(data, limit=64):
    head = data[:limit]
    s = head.hex()
    return " ".join(s[i:i + 2] for i in range(0, len(s), 2))


def selfcheck(path):
    flows = build_flows(path)
    print("流数量: %d" % len(flows))
    total = 0
    for fl in flows:
        total += fl.bytes
    print("总负载字节: %s" % fmt_bytes(total))
    for fl in sorted(flows, key=lambda x: -x.bytes)[:10]:
        print("  %-28s proto=%d bytes=%s dur=%.3fs syns=%d"
              % (fl.label(), fl.proto, fmt_bytes(fl.bytes),
                 (fl.last_ts - fl.first_ts) if fl.first_ts else 0, fl.syns))
    return flows


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 1
    path = argv[1]
    if not os.path.isfile(path):
        print("找不到文件: %s" % path)
        return 1
    selfcheck(path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

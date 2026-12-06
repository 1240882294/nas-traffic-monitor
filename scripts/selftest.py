#!/usr/bin/env python3
"""离线自检：不依赖网卡权限，验证解析、方向/作用域判定、拦截判定是否正常。

用法： python3 scripts/selftest.py
"""
from __future__ import annotations

import os
import socket
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.capture import parse_frame  # noqa: E402
from app.flows import FlowTable  # noqa: E402
from app.logwatch import parse_line  # noqa: E402

PASS = 0
FAIL = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  \033[32m✓\033[0m {name}")
    else:
        FAIL += 1
        print(f"  \033[31m✗\033[0m {name} {detail}")


class FakeLocal:
    """精确 IP 集合；模拟一个 /24 网段：同网段视为本机可达（lan）。"""

    def __init__(self, ips, subnet="192.168.1."):
        self.ips = set(ips)
        self.subnet = subnet

    def is_local(self, ip):
        return ip in self.ips or ip.startswith(self.subnet)


def eth(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02" + struct.pack("!H", ethertype) + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    total = 20 + len(payload)
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst)) + payload


def tcp(sport: int, dport: int, flags: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 8192, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def ipv6(src: str, dst: str, nxt: int, payload: bytes) -> bytes:
    return struct.pack("!IHBB16s16s", 6 << 28, len(payload), nxt, 64,
                       socket.inet_pton(socket.AF_INET6, src),
                       socket.inet_pton(socket.AF_INET6, dst)) + payload


NAS = "192.168.1.10"
LAN_CLIENT = "192.168.1.23"
REMOTE = "203.0.113.45"


def test_parse():
    print("\n[1] 报文解析")
    p = parse_frame(eth(ipv4(LAN_CLIENT, NAS, 6, tcp(52344, 445, 0x18, b"x" * 100))))
    check("IPv4/TCP 解析", p is not None and p[0] == "tcp" and p[3] == 52344 and p[4] == 445, str(p))
    check("长度按 IP 总长计算", p and p[5] == 20 + 20 + 100, str(p and p[5]))

    p = parse_frame(eth(ipv4(REMOTE, NAS, 17, udp(5353, 53, b"dns"))))
    check("IPv4/UDP 解析", p is not None and p[0] == "udp" and p[4] == 53, str(p))

    p = parse_frame(eth(ipv6("2001:db8::1", "2001:db8::2", 6, tcp(40000, 443, 0x02)), 0x86DD))
    check("IPv6/TCP 解析", p is not None and p[0] == "tcp" and p[4] == 443, str(p))

    p = parse_frame(eth(ipv4(REMOTE, NAS, 1, b"\x08\x00" + b"\x00" * 6)))
    check("ICMP 解析", p is not None and p[0] == "icmp" and p[7] == 8, str(p))

    p = parse_frame(eth(struct.pack("!HH", 100, 0x0800) + ipv4(LAN_CLIENT, NAS, 6, tcp(1, 2, 0x02)), 0x8100))
    check("VLAN 标签处理", p is not None and p[0] == "tcp", str(p))


def test_handshake():
    print("\n[2] 出站连接握手与流量记账")
    t = FlowTable(FakeLocal({NAS}))
    t.on_packet(1000.0, "tcp", NAS, REMOTE, 50122, 443, 60, 0x02, None, "eth0")
    flows = list(t.flows.values())
    check("SYN 建流", len(flows) == 1 and flows[0].direction == "outbound", str(len(flows)))
    check("作用域为公网", flows and flows[0].scope == "wan", flows[0].scope if flows else "")
    check("状态为握手中", flows and flows[0].status == "pending")

    t.on_packet(1000.1, "tcp", REMOTE, NAS, 443, 50122, 60, 0x12, None, "eth0")
    check("SYN-ACK 后建立", flows[0].status == "established", flows[0].status)

    t.on_packet(1000.2, "tcp", NAS, REMOTE, 50122, 443, 5000, 0x18, None, "eth0")
    t.on_packet(1000.3, "tcp", REMOTE, NAS, 443, 50122, 9000, 0x18, None, "eth0")
    check("流出字节统计", flows[0].bytes_out == 5060, str(flows[0].bytes_out))
    check("流入字节统计", flows[0].bytes_in == 9060, str(flows[0].bytes_in))
    check("总量汇总", t.total_out == 5060 and t.total_in == 9060, f"{t.total_in}/{t.total_out}")


def test_blocked():
    print("\n[3] 外网入站访问被拦截（无任何回应）")
    events = []
    t = FlowTable(FakeLocal({NAS}), on_blocked=events.append)
    t.on_packet(2000.0, "tcp", REMOTE, NAS, 40000, 445, 60, 0x02, None, "eth0")
    flow = list(t.flows.values())[0]
    check("入站方向识别", flow.direction == "inbound", flow.direction)
    check("公网作用域", flow.scope == "wan", flow.scope)
    t.maintenance(now=2003.0)
    check("超时前仍为握手中", flow.status == "pending", flow.status)
    t.maintenance(now=2010.0)
    check("超时后判定被拦截", flow.status == "blocked", flow.status)
    check("产生拦截事件", len(events) == 1 and events[0]["dst_port"] == 445, str(events))


def test_refused():
    print("\n[4] 入站访问被拒绝（本机回 RST）")
    events = []
    t = FlowTable(FakeLocal({NAS}), on_blocked=events.append)
    t.on_packet(3000.0, "tcp", REMOTE, NAS, 41000, 23, 60, 0x02, None, "eth0")
    t.on_packet(3000.05, "tcp", NAS, REMOTE, 23, 41000, 40, 0x14, None, "eth0")
    flow = list(t.flows.values())[0]
    check("状态为被拒绝", flow.status == "refused", flow.status)
    check("产生拒绝事件", len(events) == 1 and "RST" in events[0]["reason"], str(events))

    # 内网设备连 NAS 的关闭端口不应记为“被拦截”
    events2 = []
    t2 = FlowTable(FakeLocal({NAS}), on_blocked=events2.append)
    t2.on_packet(3100.0, "tcp", LAN_CLIENT, NAS, 42000, 23, 60, 0x02, None, "eth0")
    t2.on_packet(3100.05, "tcp", NAS, LAN_CLIENT, 23, 42000, 40, 0x14, None, "eth0")
    check("内网 RST 不计入拦截", len(events2) == 0, str(events2))


def test_scope():
    print("\n[5] 内网 / 公网作用域与 UDP")
    events = []
    t = FlowTable(FakeLocal({NAS}), on_blocked=events.append)
    t.on_packet(4000.0, "udp", REMOTE, NAS, 12345, 123, 76, 0, None, "eth0")
    flow = list(t.flows.values())[0]
    t.maintenance(now=4025.0)
    check("UDP 无回应标记", flow.status == "no-reply", flow.status)
    check("记录为拦截事件", len(events) == 1, str(len(events)))

    t2 = FlowTable(FakeLocal({NAS}))
    t2.on_packet(5000.0, "tcp", LAN_CLIENT, NAS, 52001, 445, 1500, 0x18, None, "eth0")
    f = list(t2.flows.values())[0]
    check("内网设备访问 NAS = 入站", f.direction == "inbound", f.direction)
    check("作用域为内网", f.scope == "lan", f.scope)
    rows = t2.take_series()
    check("内部流量另记 lan_in", any(r[1] == "lan_in" and r[3] == 1500 for r in rows), str(rows))
    check("全量入站同样计数", any(r[1] == "inbound" and r[3] == 1500 for r in rows), str(rows))


def test_series():
    print("\n[6] 趋势与速率")
    t = FlowTable(FakeLocal({NAS}))
    t.on_packet(6000.0, "tcp", REMOTE, NAS, 40000, 443, 1000, 0x18, None, "eth0")
    t.on_packet(6000.5, "tcp", NAS, REMOTE, 443, 40000, 2000, 0x18, None, "eth0")
    rows = t.take_series()
    check("生成分钟序列", any(r[1] == "inbound" and r[3] == 1000 for r in rows), str(rows))
    check("生成 10 秒桶", any(b == 6000 for b in t.traffic), str(list(t.traffic)))
    check("脏数据可落库", len(t.take_dirty()) == 1)
    check("取走后不重复", len(t.take_series()) == 0)
    series = t.series(60)
    check("趋势点结构完整", series and "lan_in" in series[-1] and "outbound" in series[-1], str(series[-1]))


def test_iptables_log():
    print("\n[7] iptables 日志解析")
    line = ("Dec  6 12:00:00 nas kernel: NAS-DROP: IN=eth0 OUT= MAC=aa:bb "
            "SRC=45.155.205.233 DST=192.168.1.10 LEN=60 PROTO=TCP SPT=54321 DPT=445 SYN")
    ev = parse_line(line)
    check("解析 DROP 记录", ev and ev["src_ip"] == "45.155.205.233" and ev["dst_port"] == 445, str(ev))
    check("标记为防火墙丢弃", ev and "丢弃" in ev["reason"], str(ev))
    check("忽略非拦截日志", parse_line("foo SRC=1.2.3.4 DPT=80 PROTO=TCP ACCEPT") is None)


def test_geo():
    print("\n[8] IP 归属地")
    from app.geoip import (GeoResolver, db_candidates, format_region,
                           format_zxipv6, zx_candidates)

    cn = format_region("114.114.114.114", "中国|江苏省|南京市|南京新锋信息|CN")
    check("国内标签去掉行政后缀", cn["label"] == "江苏 南京 · 南京新锋信息", cn["label"])
    check("国内标记为公网", cn["kind"] == "public", cn["kind"])
    us = format_region("8.8.8.8", "United States|Louisiana|Monroe|Level 3 Parent, LLC|US")
    check("国外标签翻译国家名", us["label"].startswith("美国 Monroe"), us["label"])
    de = format_region("51.15.228.9", "Germany|State of Berlin|0|0|DE")
    check("没有城市时用州兜底", de["label"] == "德国 Berlin", de["label"])
    unknown = format_region("1.1.1.1", "0|0|0|0|0")
    check("空记录返回未知", unknown["kind"] == "unknown", str(unknown))

    v6 = format_zxipv6("2400:3200::1", "中国\t浙江省\t杭州市", "阿里云计算有限公司")
    check("IPv6 库解析省市与运营商", v6["label"] == "浙江 杭州 · 阿里云计算有限公司", v6["label"])
    v6 = format_zxipv6("2a00:1450::1", "德国\tHessen州\tFrankfurt Am Main", "Google Inc 服务器网段")
    check("IPv6 库解析境外城市", v6["label"].startswith("德国 Frankfurt"), v6["label"])
    v6 = format_zxipv6("2606:4700::1", "全球", "Cloudflare Inc Anycast网段")
    check("IPv6 Anycast 标注为全球", v6["label"].startswith("全球"), v6["label"])

    r = GeoResolver()
    for ip, want in (("192.168.1.10", "局域网"), ("127.0.0.1", "本机"),
                     ("169.254.1.1", "链路本地"), ("100.64.0.1", "运营商内网"),
                     ("203.0.113.45", "文档地址"), ("198.18.0.1", "基准测试")):
        item = r.lookup(ip)
        check(f"{ip} 判定为{want}", item["kind"] == "private" and item["label"] == want,
              f"{item['kind']}/{item['label']}")

    db = next((p for p in db_candidates() if os.path.isfile(p)), "")
    if not db:
        print("  · 跳过离线库查询（未找到 xdb，可用 scripts/fetch_geoip.py 下载）")
        return
    r.start()
    item = r.lookup("223.5.5.5")
    check("离线库可查询公网 IP", item["kind"] == "public" and "阿里" in item["label"], str(item))
    check("离线库状态可读", r.status()["ready"] and r.status()["size"] > 0, str(r.status()))
    zx = next((p for p in zx_candidates() if os.path.isfile(p)), "")
    if zx:
        item = r.lookup("2408:8000::1")
        check("IPv6 库可查询联通段", item["source"] == "zxipv6" and "联通" in item["label"], str(item))
        item = r.lookup("2001:db8::1")
        check("IPv6 文档段判定为文档地址",
              item["kind"] == "private" and item["label"] == "文档地址", str(item))
        item = r.lookup("::ffff:223.5.5.5")
        check("IPv4-mapped 地址按 IPv4 解析",
              item["kind"] == "public" and "阿里" in item["label"], str(item))
    else:
        print("  · 跳过 IPv6 库测试（未找到 zxipv6wry.db）")


if __name__ == "__main__":
    test_parse()
    test_handshake()
    test_blocked()
    test_refused()
    test_scope()
    test_series()
    test_iptables_log()
    test_geo()
    print(f"\n结果：{PASS} 通过，{FAIL} 失败")
    sys.exit(1 if FAIL else 0)

#!/usr/bin/env python3
"""离线自检：不依赖网卡权限，验证解析、方向/作用域判定、拦截判定是否正常。

用法： python3 scripts/selftest.py
"""
from __future__ import annotations

import os
import socket
import struct
import sys
import time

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
LAN_OTHER_SEGMENT = "192.168.2.50"  # 跨 VLAN 私网：不算公网
REMOTE = "8.8.8.8"                   # 真公网：算公网
DOC_ADDR = "203.0.113.45"            # 文档保留地址：不算公网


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


def test_public_scope():
    """公网口径：只有真公网 IP 算 wan，跨网段私网/保留/CGNAT 一律算 lan。"""
    print("\n[5b] 公网作用域判定（WAN_PUBLIC_ONLY）")

    def scope_of(peer):
        t = FlowTable(FakeLocal({NAS}))
        # 对端发起到 NAS 的包，peer 是对端
        t.on_packet(4500.0, "tcp", peer, NAS, 50000, 443, 60, 0x02, None, "eth0")
        return list(t.flows.values())[0].scope

    check("真公网 IPv4 = 公网", scope_of("8.8.8.8") == "wan", scope_of("8.8.8.8"))
    check("真公网 IPv6 = 公网", scope_of("2400:3200::1") == "wan", scope_of("2400:3200::1"))
    check("跨 VLAN 私网 = 内网", scope_of(LAN_OTHER_SEGMENT) == "lan", scope_of(LAN_OTHER_SEGMENT))
    check("10.x 私网 = 内网", scope_of("10.0.0.5") == "lan", scope_of("10.0.0.5"))
    check("172.16 私网 = 内网", scope_of("172.16.5.5") == "lan", scope_of("172.16.5.5"))
    check("169.254 链路本地 = 内网", scope_of("169.254.1.1") == "lan", scope_of("169.254.1.1"))
    check("100.64 CGNAT = 内网", scope_of("100.64.0.1") == "lan", scope_of("100.64.0.1"))
    check("文档保留地址 = 内网", scope_of(DOC_ADDR) == "lan", scope_of(DOC_ADDR))
    check("IPv6 ULA = 内网", scope_of("fc00::1") == "lan", scope_of("fc00::1"))

    # 公网被算作 wan 时才会计入拦截判定：跨网段私网 SYN 无回应不应报“公网拦截”
    events = []
    t = FlowTable(FakeLocal({NAS}), on_blocked=events.append)
    t.on_packet(4600.0, "tcp", LAN_OTHER_SEGMENT, NAS, 50001, 445, 60, 0x02, None, "eth0")
    t.maintenance(now=4610.0)
    check("跨网段私网 SYN 无回应不当公网拦截", len(events) == 0, str(events))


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


def test_summary():
    print("\n[8] 日/月汇总与滚动清理")
    import tempfile
    from datetime import date, timedelta

    from app.storage import Store

    tmp = tempfile.mkdtemp()
    st = Store(os.path.join(tmp, "selftest.db"))
    now = time.time()
    minute = int(now // 60 * 60) - 3600
    st.add_series([(minute, "inbound", "tcp", 1000, 2),
                   (minute, "outbound", "tcp", 400, 1),
                   (minute, "lan_in", "tcp", 600, 1)])
    today = date.today().isoformat()
    rows = st.summary("day")
    row = next((r for r in rows if r["key"] == today), None)
    check("当天汇总自动生成", row is not None, str(rows))
    check("入站/出站分开累计", bool(row) and row["inbound"] == 1000 and row["outbound"] == 400, str(row))
    check("内网流量单独记录", bool(row) and row["lan_in"] == 600, str(row))
    check("协议分布不含内网重复计数", bool(row) and row["tcp"] == 1400, str(row))

    months = st.summary("month")
    check("月视图由天折叠",
          any(m["key"] == today[:7] and m["inbound"] == 1000 for m in months), str(months))

    flow = {"key": "k1", "proto": "tcp", "client_ip": "5.6.7.8", "client_port": 40000,
            "server_ip": "192.168.1.10", "server_port": 443, "direction": "inbound",
            "scope": "wan", "service": "HTTPS", "status": "established", "iface": "eth0",
            "bytes_in": 10, "bytes_out": 20, "pkts_in": 1, "pkts_out": 1,
            "first_seen": now, "last_seen": now}
    st.upsert_flows([flow])
    st.upsert_flows([flow])
    row = next((r for r in st.summary("day") if r["key"] == today), None)
    check("连接数只统计新连接", bool(row) and row["conns"] == 1, str(row))

    st.add_blocked({"ts": now, "proto": "tcp", "src_ip": "45.1.1.1", "src_port": 5000,
                    "dst_ip": "192.168.1.10", "dst_port": 445, "direction": "inbound",
                    "service": "SMB", "reason": "拒绝连接(RST)"})
    st.add_blocked({"ts": now, "proto": "tcp", "src_ip": "192.168.1.10", "src_port": 50111,
                    "dst_ip": "5.6.7.8", "dst_port": 443, "direction": "outbound",
                    "service": "HTTPS", "reason": "拒绝连接(RST)"})
    blocked = st.query_blocked(now - 60)
    check("被拒记录带方向与对端 IP",
          len(blocked) == 2 and all(b["direction"] for b in blocked), str(blocked[:1]))
    tops = st.top_blocked(now - 3600)
    check("出站被拒按对端 IP 统计", any(t["ip"] == "5.6.7.8" for t in tops), str(tops))
    row = next((r for r in st.summary("day") if r["key"] == today), None)
    check("被拒次数进入当天汇总", bool(row) and row["blocked"] == 2, str(row))

    st.add_blocked({"ts": now, "proto": "udp", "src_ip": "45.1.1.1", "src_port": 5001,
                    "dst_ip": "192.168.1.10", "dst_port": 161, "direction": "inbound",
                    "service": "SNMP", "reason": "无响应"})
    top = next((t for t in st.top_blocked(now - 3600) if t["ip"] == "45.1.1.1"), None)
    check("拦截来源带端口号列表",
          bool(top) and top["ports"] == 2 and 445 in top["port_list"], str(top))
    hit = st.query_blocked(now - 3600, query="161")
    check("按端口号搜索拦截记录", [b["dst_port"] for b in hit] == [161], str(hit[:1]))
    hit = st.query_blocked(now - 3600, query="SMB")
    check("按服务名搜索拦截记录", [b["dst_port"] for b in hit] == [445], str(hit[:1]))
    hit = st.query_blocked(now - 3600, proto="udp")
    check("按协议过滤拦截记录", hit and all(b["proto"] == "udp" for b in hit), str(hit[:1]))
    ports = [b["dst_port"] for b in st.query_blocked(now - 3600, order="port")]
    check("按目标端口排序", ports == sorted(ports), str(ports))
    hits = [b["hits"] for b in st.query_blocked(now - 3600, order="hits")]
    check("按尝试次数排序", hits == sorted(hits, reverse=True), str(hits))

    # TOP 榜要带回「被访问的端口」与协议构成
    def _row(key, cip, cport, sip, sport, proto, direction, nbytes):
        return {"key": key, "proto": proto, "client_ip": cip, "client_port": cport,
                "server_ip": sip, "server_port": sport, "direction": direction,
                "scope": "wan", "service": "", "status": "established", "iface": "eth0",
                "bytes_in": nbytes, "bytes_out": nbytes // 4, "pkts_in": 3, "pkts_out": 2,
                "first_seen": now - 60, "last_seen": now - 5}

    st.upsert_flows([
        _row("s1", "45.1.1.1", 41001, "192.168.1.10", 445, "tcp", "inbound", 90_000_000),
        _row("s2", "45.1.1.1", 41002, "192.168.1.10", 5000, "tcp", "inbound", 10_000_000),
        _row("s3", "45.1.1.1", 41003, "192.168.1.10", 53, "udp", "inbound", 5_000_000),
        _row("d1", "192.168.1.10", 51001, "8.8.8.8", 53, "udp", "outbound", 7_000_000),
    ])
    top = next((t for t in st.top_talkers(now - 3600, "src") if t["ip"] == "45.1.1.1"), None)
    check("来源榜带被访问端口",
          bool(top) and 445 in top["port_list"] and 53 in top["port_list"], str(top))
    check("来源榜带协议构成",
          bool(top) and top["protos"] == ["tcp", "udp"] and top["conns"] == 3, str(top))
    dst = next((t for t in st.top_talkers(now - 3600, "dst") if t["ip"] == "8.8.8.8"), None)
    check("去向榜带目标端口与协议",
          bool(dst) and dst["port_list"] == [53] and dst["protos"] == ["udp"], str(dst))

    old_day = (date.today() - timedelta(days=100)).isoformat()
    mid_day = (date.today() - timedelta(days=3)).isoformat()
    st.seed_daily([(old_day, "inbound", "tcp", 999, 1),
                   (mid_day, "inbound", "tcp", 777, 1)],
                  [(old_day, 5, 1), (mid_day, 2, 0)])
    st.add_series([(int(now) - 3 * 86400, "inbound", "udp", 50, 1)])
    st.prune(now)
    rows = st.summary("day")
    check("超过 90 天的汇总被覆盖", all(r["key"] != old_day for r in rows), str(rows[:2]))
    check("48 小时内的日汇总仍在", any(r["key"] == mid_day for r in rows), str(rows[:3]))
    with st.lock:
        left = st.conn.execute("SELECT COUNT(*) AS c FROM series WHERE bucket < ?",
                               (int(now) - 48 * 3600,)).fetchone()["c"]
        flows_left = st.conn.execute("SELECT COUNT(*) AS c FROM flows").fetchone()["c"]
    check("超过 48 小时的分钟序列被清理", left == 0, str(left))
    check("48 小时内的连接仍可追溯", flows_left == 5, str(flows_left))
    st.close()


def test_migrate():
    print("\n[9] 旧版数据库升级")
    import sqlite3
    import tempfile

    from app.storage import Store

    tmp = tempfile.mkdtemp()
    path = os.path.join(tmp, "old.db")
    conn = sqlite3.connect(path)
    conn.executescript("""
    CREATE TABLE flows (
        key TEXT PRIMARY KEY, proto TEXT, client_ip TEXT, client_port INTEGER,
        server_ip TEXT, server_port INTEGER, direction TEXT, service TEXT,
        status TEXT, iface TEXT, bytes_in INTEGER, bytes_out INTEGER,
        pkts_in INTEGER, pkts_out INTEGER, first_seen REAL, last_seen REAL);
    CREATE TABLE blocked (
        id INTEGER PRIMARY KEY AUTOINCREMENT, first_ts REAL NOT NULL, ts REAL NOT NULL,
        proto TEXT, src_ip TEXT, src_port INTEGER, dst_port INTEGER, service TEXT,
        reason TEXT, iface TEXT, hits INTEGER DEFAULT 1);
    INSERT INTO blocked (first_ts, ts, proto, src_ip, src_port, dst_port, service, reason, hits)
        VALUES (1, 1, 'tcp', '1.2.3.4', 5000, 22, 'SSH', '旧记录', 3);
    """)
    conn.commit()
    conn.close()

    st = Store(path)
    cols = {r["name"] for r in st.conn.execute("PRAGMA table_info(blocked)")}
    check("旧库自动补 direction / dst_ip 列", "direction" in cols and "dst_ip" in cols, str(cols))
    rows = st.query_blocked(0)
    check("旧记录默认按入站解读", rows and rows[0]["direction"] == "inbound", str(rows[:1]))
    check("升级后汇总表可用", st.summary("day") == [], str(st.summary("day")))
    st.close()


def test_geo():
    print("\n[10] IP 归属地")
    from app.geoip import (GeoResolver, format_region, format_zxipv6,
                           legacy_v4_files, v4_candidates, zx_candidates)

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

    # IPv4 只认一个库（用桩对象，不依赖真实库文件）
    class _StubXdb:
        def __init__(self, region, layout="v3"):
            self.region, self.layout = region, layout
            self.version, self.ip_version, self.size, self.created_at = 3, 4, 1, 0

        def search(self, ip):
            return self.region

        def close(self):
            pass

    order = GeoResolver()
    order._db = _StubXdb("中国|江苏省|南京市|自备库运营商|CN")
    order._db_path = "/tmp/ip2region.xdb"
    item = order._offline_lookup("223.5.5.5")
    check("IPv4 库可解析公网 IP", item["label"] == "江苏 南京 · 自备库运营商", str(item))
    order._db.region = "0|0|0|0|0"
    check("库返回空记录时视为未收录", order._offline_lookup("223.5.5.5") is None, "")
    order._db.region = None
    check("库没收录时返回空，交给在线补查", order._offline_lookup("223.5.5.5") is None, "")

    cand = v4_candidates()
    check("IPv4 候选优先找 ip2region.xdb", cand[0].endswith("/ip2region.xdb"), cand[0])
    check("IPv4 候选不再包含 ip2region_v4.xdb",
          all(not p.endswith("ip2region_v4.xdb") for p in cand), str(cand))
    check("旧库残留只用于提示清理", any(p.endswith("ip2region_v4.xdb") for p in legacy_v4_files()),
          str(legacy_v4_files()))

    # 缓存清理：全量 vs 只清离线来源
    import tempfile as _tf
    from app.storage import Store as _Store
    st = _Store(os.path.join(_tf.mkdtemp(), "geo.db"))
    st.put_geo([
        {"ip": "1.1.1.1", "label": "A", "kind": "public", "source": "xdb"},
        {"ip": "1.1.1.2", "label": "B", "kind": "public", "source": "online"},
        {"ip": "192.168.1.2", "label": "局域网", "kind": "private", "source": "local"},
    ])
    check("按来源清理只删离线结果", st.clear_geo(("xdb",)) == 1
          and len(st.get_geo(["1.1.1.1", "1.1.1.2", "192.168.1.2"])) == 2, "")
    check("全量清理删掉所有归属地缓存", st.clear_geo() == 2
          and st.get_geo(["1.1.1.2", "192.168.1.2"]) == {}, "")
    st.close()

    db = next((p for p in v4_candidates() if os.path.isfile(p)), "")
    if not db:
        print("  · 跳过离线库查询（未找到 ip2region.xdb，把它放进数据目录后重跑）")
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


def test_app_traffic():
    print("\n[12] 应用流量账本与身份识别")
    import tempfile as _tf
    from app.storage import Store as _Store
    from app.identity import IdentityResolver

    # --- 身份识别：手动别名 > NAS 自身 > 容器 > 未知 ---
    class _Local:
        _ips = {"192.168.1.10", "127.0.0.1"}
        def is_local(self, ip):
            return ip in self._ips or ip.startswith("192.168.1.")

    aliases = {"8.8.8.8": "谷歌DNS"}
    idn = IdentityResolver(_Local(), docker_sock="/nonexistent.sock",
                           docker_enabled=False, alias_getter=lambda ip: aliases.get(ip, ""))
    idn.refresh(force=True)
    check("手动别名优先", idn.resolve("8.8.8.8")["name"] == "谷歌DNS"
          and idn.resolve("8.8.8.8")["kind"] == "alias", "")
    check("本机 IP 识别为 NAS 自身", idn.resolve("192.168.1.10")["kind"] == "nas", "")
    check("未知 IP 回退为 IP 本身", idn.resolve("1.2.3.4")["name"] == "1.2.3.4", "")

    # --- 应用账本方向判定（复用 FlowTable，注入容器身份）---
    from app.flows import FlowTable
    class _ContainerId:
        def is_container_ip(self, ip):
            return ip == "172.17.0.5"
    tbl = FlowTable(_Local(), identity=_ContainerId())
    base = 1700000000.0
    # 出站：NAS → 公网
    tbl._account_app(base, "tcp", "192.168.1.10", "8.8.8.8", 51000, 443, 1000,
                     True, False, "wan")
    # 入站：公网 → NAS
    tbl._account_app(base, "tcp", "8.8.8.8", "192.168.1.10", 443, 51000, 500,
                     False, True, "wan")
    # 容器出站
    tbl._account_app(base, "udp", "172.17.0.5", "1.1.1.1", 40000, 53, 200,
                     False, False, "wan")
    by_key = tbl.app_ledger
    check("出站账本按目的端口记账",
          by_key.get(("192.168.1.10", "8.8.8.8", "tcp", 443, "outbound", "wan")) == [1000, 1], "")
    check("入站账本按源端口记账",
          by_key.get(("192.168.1.10", "8.8.8.8", "tcp", 51000, "inbound", "wan")) == [500, 1], "")
    check("容器 IP 识别为本机侧",
          by_key.get(("172.17.0.5", "1.1.1.1", "udp", 53, "outbound", "wan")) == [200, 1], "")

    # --- 账本落库 + 按自然天查询 ---
    st = _Store(os.path.join(_tf.mkdtemp(), "app.db"))
    rows = tbl.take_app_ledger()
    check("账本取出后内存清空", rows and not tbl.app_ledger, "")
    st.add_app_ledger(rows)
    apps = st.app_apps("2023-11-01")
    check("应用排行按本机 IP 汇总", len(apps) == 2
          and any(a["ip"] == "192.168.1.10" for a in apps), str(apps))
    peers = st.app_peers("192.168.1.10", "2023-11-01")
    check("IP 对明细含端口与方向", len(peers) == 2
          and all(p["port"] in (443, 51000) for p in peers), str(peers))
    hist = st.app_history("2023-11-01")
    check("历史按天聚合", len(hist) == 1 and hist[0]["bytes_total"] == 1700, str(hist))

    # --- 别名 CRUD ---
    st.set_alias("172.17.0.5", "Jellyfin", "影音容器")
    check("别名写入", st.get_alias("172.17.0.5") == "Jellyfin", "")
    st.set_alias("172.17.0.5", "Jellyfin2")
    check("别名覆盖更新", st.get_alias("172.17.0.5") == "Jellyfin2", "")
    st.delete_alias("172.17.0.5")
    check("别名删除", st.get_alias("172.17.0.5") == "", "")
    st.close()


if __name__ == "__main__":
    test_parse()
    test_handshake()
    test_blocked()
    test_refused()
    test_scope()
    test_public_scope()
    test_series()
    test_iptables_log()
    test_summary()
    test_migrate()
    test_geo()
    test_app_traffic()
    print(f"\n结果：{PASS} 通过，{FAIL} 失败")
    sys.exit(1 if FAIL else 0)

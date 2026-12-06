"""演示数据：仅当数据库为空且显式开启 SEED_DEMO=1 时写入，用于先预览界面。

生产部署请保持 SEED_DEMO=0（默认），否则会看到虚构的 IP。
"""
from __future__ import annotations

import datetime as dt
import random
import time

DEMO_NOTE = "演示数据"


def _flow(proto, cip, cport, sip, sport, direction, scope, status, b_in, b_out,
          first, last, service, iface="eth0"):
    return {
        "key": "%.3f|%s|%s:%d|%s:%d" % (first, proto, cip, cport, sip, sport),
        "proto": proto, "client_ip": cip, "client_port": cport,
        "server_ip": sip, "server_port": sport,
        "direction": direction, "scope": scope,
        "service": service, "status": status, "iface": iface,
        "bytes_in": b_in, "bytes_out": b_out,
        "pkts_in": max(1, b_in // 1200), "pkts_out": max(1, b_out // 1200),
        "first_seen": first, "last_seen": last,
    }


def seed_if_empty(store) -> bool:
    try:
        row = store.conn.execute("SELECT COUNT(*) AS c FROM flows").fetchone()
        if row and row["c"]:
            return False
    except Exception:
        return False

    now = time.time()
    rnd = random.Random(20241206)
    nas = "192.168.1.10"

    flows = [
        # ---------------- 内网设备访问 NAS（scope=lan）----------------
        _flow("tcp", "192.168.1.23", 52344, nas, 445, "inbound", "lan", "established",
              4_612_884_480, 186_220_544, now - 5400, now - 8, "SMB"),
        _flow("tcp", "192.168.1.23", 52410, nas, 445, "inbound", "lan", "established",
              862_140_416, 41_238_912, now - 2600, now - 30, "SMB"),
        _flow("tcp", "192.168.1.35", 61022, nas, 5001, "inbound", "lan", "established",
              128_882_688, 18_446_720, now - 1800, now - 4, "Synology DSM"),
        _flow("tcp", "192.168.1.41", 49812, nas, 2049, "inbound", "lan", "established",
              2_408_832_512, 96_468_992, now - 7200, now - 120, "NFS"),
        _flow("tcp", "192.168.1.77", 53001, nas, 548, "inbound", "lan", "established",
              986_710_016, 22_020_096, now - 3600, now - 65, "AFP"),
        _flow("tcp", "192.168.1.50", 49188, nas, 32400, "inbound", "lan", "established",
              0, 1_284_505_600, now - 4200, now - 15, "Plex"),
        _flow("tcp", "192.168.1.66", 52001, nas, 445, "inbound", "lan", "established",
              1_073_741_824, 33_554_432, now - 5400, now - 200, "SMB"),
        _flow("tcp", "192.168.1.24", 55012, nas, 445, "inbound", "lan", "closed",
              218_103_808, 8_388_608, now - 9000, now - 8000, "SMB"),
        _flow("tcp", nas, 50210, "192.168.1.50", 8009, "outbound", "lan", "established",
              64_487_424, 12_582_912, now - 4000, now - 300, "AirPlay"),
        _flow("icmp", "192.168.1.1", 0, nas, 0, "inbound", "lan", "active",
              16_384, 16_384, now - 86400, now - 120, "ICMP"),

        # ---------------- 外网访问 NAS（scope=wan，入站）----------------
        _flow("tcp", "203.0.113.45", 51002, nas, 32400, "inbound", "wan", "established",
              42_991_616, 3_884_062_720, now - 3000, now - 2, "Plex"),
        _flow("tcp", "198.51.100.7", 33214, nas, 443, "inbound", "wan", "established",
              18_874_368, 264_241_152, now - 900, now - 20, "HTTPS"),
        _flow("tcp", "203.0.113.88", 44102, nas, 5001, "inbound", "wan", "established",
              7_340_032, 52_428_800, now - 600, now - 45, "Synology DSM"),
        _flow("udp", "203.0.113.66", 41600, nas, 443, "inbound", "wan", "active",
              146_800_640, 88_080_384, now - 1200, now - 3, "QUIC/HTTPS"),

        # ---------------- 被拦截 / 被拒绝（均为外网入站）----------------
        _flow("tcp", "45.155.205.233", 48322, nas, 22, "inbound", "wan", "blocked",
              0, 0, now - 2400, now - 2392, "SSH"),
        _flow("tcp", "45.155.205.233", 48330, nas, 445, "inbound", "wan", "blocked",
              0, 0, now - 2300, now - 2292, "SMB"),
        _flow("tcp", "47.100.44.19", 60211, nas, 3389, "inbound", "wan", "blocked",
              0, 0, now - 1500, now - 1492, "RDP"),
        _flow("tcp", "198.51.100.7", 40444, nas, 23, "inbound", "wan", "refused",
              0, 0, now - 800, now - 800, "Telnet"),
        _flow("tcp", "185.220.101.4", 51088, nas, 5000, "inbound", "wan", "blocked",
              0, 0, now - 360, now - 352, "Synology DSM"),
        _flow("udp", "193.32.126.11", 1900, nas, 123, "inbound", "wan", "no-reply",
              0, 0, now - 500, now - 480, "NTP"),

        # ---------------- NAS 主动访问外网（scope=wan，出站）----------------
        _flow("tcp", nas, 50122, "142.250.66.78", 443, "outbound", "wan", "established",
              186_646_528, 2_147_483_648, now - 6800, now - 12, "HTTPS"),
        _flow("tcp", nas, 50130, "51.15.220.9", 443, "outbound", "wan", "established",
              24_117_248, 862_140_416, now - 5000, now - 40, "HTTPS"),
        _flow("tcp", nas, 50144, "104.18.32.7", 443, "outbound", "wan", "established",
              9_437_184, 214_748_160, now - 1100, now - 6, "HTTPS"),
        _flow("udp", nas, 53110, "223.5.5.5", 53, "outbound", "wan", "active",
              1_048_576, 786_432, now - 3000, now - 5, "DNS"),
        _flow("udp", nas, 123, "203.107.6.88", 123, "outbound", "wan", "active",
              49_152, 36_864, now - 7200, now - 60, "NTP"),
        _flow("udp", nas, 51413, "203.0.113.140", 51413, "outbound", "wan", "active",
              1_610_612_736, 3_221_225_472, now - 2600, now - 10, "BT"),
        _flow("tcp", nas, 50160, "198.51.100.7", 443, "outbound", "wan", "established",
              2_088_960, 31_457_280, now - 700, now - 30, "HTTPS"),
    ]
    store.upsert_flows(flows)

    # 分钟级流量序列：近 70 分钟。lan_* 是内网部分，inbound/outbound 为全量。
    series = []
    for i in range(70, 0, -1):
        bucket = int((now - i * 60) // 60) * 60
        wave = 1 + 0.35 * (i % 7) / 7
        lan_in = int(4_600_000 * wave * rnd.uniform(0.55, 1.5))
        lan_out = int(1_500_000 * wave * rnd.uniform(0.5, 1.6))
        wan_in = int(420_000 * wave * rnd.uniform(0.4, 1.8))
        wan_out = int(320_000 * wave * rnd.uniform(0.3, 2.2))
        for direction, total in (("inbound", lan_in + wan_in),
                                 ("outbound", lan_out + wan_out),
                                 ("lan_in", lan_in), ("lan_out", lan_out)):
            series.append((bucket, direction, "tcp", int(total * 0.88), int(total * 0.88 / 1400)))
            series.append((bucket, direction, "udp", int(total * 0.12), int(total * 0.12 / 900)))
    store.add_series(series)

    # 日汇总：近 40 天的历史归档（明细早已滚出 48 小时窗口，只剩总量）
    daily = []
    stats = []
    for i in range(40, 0, -1):
        d = (dt.date.today() - dt.timedelta(days=i)).isoformat()
        wave = 1 + 0.4 * ((i % 7) / 7)
        base_in = int((28 + i % 6 * 5) * 1024 ** 3 * wave * rnd.uniform(0.6, 1.35))
        base_out = int((7 + i % 4 * 2) * 1024 ** 3 * wave * rnd.uniform(0.55, 1.5))
        lan_ratio = rnd.uniform(0.40, 0.62)
        for direction, total in (("inbound", base_in), ("outbound", base_out),
                                 ("lan_in", int(base_in * lan_ratio)),
                                 ("lan_out", int(base_out * lan_ratio))):
            daily.append((d, direction, "tcp", int(total * 0.86), int(total * 0.86 / 1400)))
            daily.append((d, direction, "udp", int(total * 0.11), int(total * 0.11 / 900)))
            daily.append((d, direction, "icmp", int(total * 0.03), int(total * 0.03 / 120)))
        stats.append((d, rnd.randint(120, 480), rnd.randint(0, 26)))
    store.seed_daily(daily, stats)

    for i, (ip, port, proto, service, hits, reason) in enumerate([
        ("45.155.205.233", 22, "tcp", "SSH", 18, "无回应(可能被防火墙丢弃)"),
        ("45.155.205.233", 445, "tcp", "SMB", 9, "无回应(可能被防火墙丢弃)"),
        ("47.100.44.19", 3389, "tcp", "RDP", 12, "无回应(可能被防火墙丢弃)"),
        ("185.220.101.4", 5000, "tcp", "Synology DSM", 6, "无回应(可能被防火墙丢弃)"),
        ("198.51.100.7", 23, "tcp", "Telnet", 3, "拒绝连接(RST)"),
        ("193.32.126.11", 123, "udp", "NTP", 4, "单向访问(UDP/ICMP 无回应)"),
        ("89.248.165.73", 8080, "tcp", "HTTP-Proxy", 7, "无回应(可能被防火墙丢弃)"),
        ("45.155.205.233", 21, "tcp", "FTP", 5, "无回应(可能被防火墙丢弃)"),
    ]):
        ts = now - 300 - i * 420
        store.add_blocked({
            "ts": ts, "proto": proto, "src_ip": ip, "src_port": 40000 + i * 137,
            "dst_ip": nas, "dst_port": port, "direction": "inbound",
            "service": service, "reason": reason, "iface": "eth0",
        })
        if hits > 1:
            with store.lock:
                store.conn.execute("UPDATE blocked SET hits=? WHERE src_ip=? AND dst_port=?",
                                   (hits, ip, port))
                store.conn.commit()
    return True

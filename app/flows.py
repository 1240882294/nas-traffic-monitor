"""连接跟踪表：把原始数据包聚合成“连接”，判定方向、作用域、协议与状态。

两条正交的坐标
--------------
* 方向 direction：谁先发起。目标是本机 → 入站（对方访问 NAS）；
  源在本机 → 出站（NAS 访问对方）。这条轴回答“入站还是出站”。
* 作用域 scope：两端是否同一网段。同网段为 lan（内网互访），否则为 wan
  （互联网 / 其他 VLAN / VPN）。这条轴回答“数据在内网还是出去了”。

被拦截判定
----------
TCP 收到 SYN 后 BLOCK_TIMEOUT 秒内本机没有任何回应（既无 SYN-ACK 也无 RST），
说明包被防火墙 DROP 或被安全组丢弃；本机回 RST 则记为“被拒绝”。只对
“来自其他网段的入站访问”记录拦截事件，避免内网设备互扫造成噪声。
"""
from __future__ import annotations

import ipaddress
import threading
import time
from dataclasses import dataclass

from . import config as cfg
from .netinfo import is_public

# 常见服务端口，便于一眼看出“访问的是什么”
SERVICE_MAP = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 81: "HTTP-Alt", 88: "Kerberos",
    110: "POP3", 111: "RPC", 123: "NTP", 135: "MS-RPC", 137: "NetBIOS", 138: "NetBIOS",
    139: "SMB", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 500: "IPSec", 514: "Syslog", 548: "AFP", 587: "SMTP", 623: "IPMI",
    631: "IPP", 636: "LDAPS", 873: "Rsync", 902: "VMware", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL", 1521: "Oracle", 1883: "MQTT",
    1900: "SSDP", 2049: "NFS", 2082: "cPanel", 2181: "ZooKeeper", 2375: "Docker",
    3000: "Grafana", 3128: "Squid", 3260: "iSCSI", 3306: "MySQL", 3389: "RDP",
    3478: "STUN", 3690: "SVN", 4000: "Emby", 5000: "Synology DSM", 5001: "Synology DSM",
    5060: "SIP", 5353: "mDNS", 5432: "PostgreSQL", 5672: "RabbitMQ", 5900: "VNC",
    5985: "WinRM", 6379: "Redis", 7000: "AirPlay", 8000: "HTTP-Alt", 8006: "Proxmox",
    8080: "HTTP-Proxy", 8081: "HTTP-Alt", 8123: "HomeAssistant", 8443: "HTTPS-Alt",
    8686: "Emby", 8888: "HTTP-Alt", 9000: "Portainer", 9090: "Prometheus",
    9091: "Transmission", 9092: "Kafka", 9200: "Elasticsearch", 9443: "HTTPS-Alt",
    9696: "qBittorrent", 10000: "Webmin", 11211: "Memcached", 12345: "NetBus",
    27017: "MongoDB", 32400: "Plex", 51413: "BT", 61613: "ActiveMQ",
}

PROTO_LABEL = {"tcp": "TCP", "udp": "UDP", "icmp": "ICMP", "other": "OTHER"}

STATUS_LABEL = {
    "active": "传输中",
    "pending": "握手中",
    "established": "已建立",
    "closed": "已结束",
    "reset": "被重置",
    "refused": "被拒绝",
    "blocked": "被拦截",
    "timeout": "连接超时",
    "no-reply": "无响应",
}


def is_multicast(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return bool(addr.is_multicast) or ip == "255.255.255.255"


def service_of(port: int) -> str:
    return SERVICE_MAP.get(port, "")


@dataclass
class Flow:
    key: str
    proto: str
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    direction: str          # inbound | outbound
    scope: str              # lan | wan
    iface: str
    first_seen: float
    last_seen: float
    status: str = "active"
    bytes_in: int = 0       # 流入 NAS 的字节（L3 长度）
    bytes_out: int = 0      # 流出 NAS 的字节
    pkts_in: int = 0
    pkts_out: int = 0
    service: str = ""
    flag_note: str = ""
    synack_seen: bool = False
    closed: bool = False
    dirty: bool = True

    @property
    def bytes_total(self) -> int:
        return self.bytes_in + self.bytes_out

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "proto": self.proto,
            "direction": self.direction,
            "scope": self.scope,
            "status": self.status,
            "status_label": STATUS_LABEL.get(self.status, self.status),
            "client_ip": self.client_ip,
            "client_port": self.client_port,
            "server_ip": self.server_ip,
            "server_port": self.server_port,
            "service": self.service or service_of(self.server_port),
            "bytes_in": self.bytes_in,
            "bytes_out": self.bytes_out,
            "bytes_total": self.bytes_total,
            "pkts_in": self.pkts_in,
            "pkts_out": self.pkts_out,
            "first_seen": round(self.first_seen, 3),
            "last_seen": round(self.last_seen, 3),
            "duration": round(max(0.0, self.last_seen - self.first_seen), 2),
            "iface": self.iface,
            "note": self.flag_note,
        }


class FlowTable:
    """线程安全的连接表。抓包线程写入，HTTP 线程读取快照。"""

    MAX_BUCKETS = 6 * 3600 // 10  # 10 秒粒度保留 6 小时

    def __init__(self, local_nets, on_blocked=None, identity=None):
        self.lock = threading.RLock()
        self.local = local_nets
        self.on_blocked = on_blocked
        self.identity = identity  # 应用身份识别（可选，未加载时按 IP 展示）
        self.flows: dict[str, Flow] = {}
        self.traffic: dict[int, dict[tuple[str, str], list[int]]] = {}
        self.per_sec: dict[int, list[int]] = {}
        self.pending_series: dict[tuple[int, str, str], list[int]] = {}
        # 应用账本：键 (local_ip, peer_ip, proto, port, direction, scope) -> [bytes, pkts]
        # 与连接表正交，按 IP 对维度累计，落库线程定期取出写入 app_ledger。
        self.app_ledger: dict[tuple, list[int]] = {}
        # 应用实时速率：sec -> (local_ip, direction) -> bytes，用于按应用看每秒速度
        self.app_per_sec: dict[int, dict[tuple[str, str], int]] = {}
        self.total_in = 0
        self.total_out = 0
        self.total_pkts = 0
        self.started_at = time.time()
        self.ignored = 0

    # ------------------------------------------------------------------ 写入
    def on_packet(self, ts: float, proto: str, src: str, dst: str,
                  sport: int, dport: int, size: int, flags: int = 0,
                  icmp_type: int | None = None, iface: str = "") -> None:
        src_local = self.local.is_local(src)
        dst_local = self.local.is_local(dst)
        if not src_local and not dst_local:
            return
        if cfg.IGNORE_MULTICAST and is_multicast(dst):
            return

        direction = "inbound" if dst_local else "outbound"
        # 作用域判定：默认按“对端 IP 是否公网”划分，而不是按网段。
        # 这样跨 VLAN / 私有段 / CGNAT / 链路本地都算内网，只有真正可路由的
        # 公网地址才算 wan，界面上“仅公网”才是名副其实的公网流量。
        # WAN_PUBLIC_ONLY=0 可退回旧的“跨本地网段即公网”口径。
        if cfg.WAN_PUBLIC_ONLY:
            peer = src if dst_local else dst
            scope = "wan" if is_public(peer) else "lan"
        else:
            scope = "lan" if (src_local and dst_local) else "wan"

        with self.lock:
            flow = self._lookup(proto, src, sport, dst, dport)
            if flow is None:
                flow = self._create(ts, proto, src, sport, dst, dport,
                                    direction, scope, iface, flags, icmp_type)
            else:
                self._advance(flow, ts, proto, flags, icmp_type)
            self._account(flow, ts, proto, size, src_local, dst_local)
            # 应用账本：按“本机侧 IP / 对端 IP / 端口 / 协议 / 方向 / 作用域”聚合
            if cfg.APP_TRAFFIC_ENABLED:
                self._account_app(ts, proto, src, dst, sport, dport, size,
                                  src_local, dst_local, scope)

    def _local_peer(self, src: str, dst: str,
                    src_local: bool, dst_local: bool) -> tuple[str, str, str]:
        """判定应用账本的 (本机侧IP, 对端IP, 方向)。

        容器网桥抓包时，容器 IP 不在本机网段集合里，需要用 identity 识别成“本机侧”。
        返回 (local_ip, peer_ip, direction)；无法判定时 peer 为空。
        """
        src_self = src_local or (self.identity and self.identity.is_container_ip(src))
        dst_self = dst_local or (self.identity and self.identity.is_container_ip(dst))
        if src_self and not dst_self:
            return src, dst, "outbound"
        if dst_self and not src_self:
            return dst, src, "inbound"
        if src_self and dst_self:
            # 两端都属本机侧（本机↔容器、或同网段互访）：以网卡侧为 local。
            # 优先取非容器的那个作为 local（通常是 NAS 物理口 IP）。
            if self.identity and self.identity.is_container_ip(src) and not self.identity.is_container_ip(dst):
                return dst, src, "inbound"
            if self.identity and self.identity.is_container_ip(dst) and not self.identity.is_container_ip(src):
                return src, dst, "outbound"
            return dst, src, "inbound"
        return "", "", ""

    def _lookup(self, proto, src, sport, dst, dport) -> Flow | None:
        f = self.flows.get((proto, src, sport, dst, dport))
        if f is not None:
            return f
        return self.flows.get((proto, dst, dport, src, sport))

    def _create(self, ts, proto, src, sport, dst, dport, direction, scope,
                iface, flags, icmp_type) -> Flow:
        # key 里带开始时间：同一 5 元组重连时生成新记录，旧记录留在库里作为历史
        key = "%.3f|%s|%s:%d|%s:%d" % (ts, proto, src, sport, dst, dport)
        status = "active"
        if proto == "tcp":
            status = "pending" if (flags & 0x02) and not (flags & 0x10) else "active"
        elif proto == "icmp" and icmp_type == 8:
            status = "pending"
        flow = Flow(
            key=key, proto=proto,
            client_ip=src, client_port=sport,
            server_ip=dst, server_port=dport,
            direction=direction, scope=scope, iface=iface,
            first_seen=ts, last_seen=ts, status=status,
            service=service_of(dport),
        )
        self.flows[(proto, src, sport, dst, dport)] = flow
        return flow

    def _advance(self, flow: Flow, ts: float, proto: str,
                 flags: int, icmp_type: int | None) -> None:
        flow.last_seen = ts
        flow.dirty = True
        if proto == "tcp":
            syn = flags & 0x02
            ack = flags & 0x10
            rst = flags & 0x04
            fin = flags & 0x01
            if syn and ack:
                # 收到 SYN-ACK 说明握手成功（入站是本机回，出站是对端回）
                flow.synack_seen = True
                if flow.status in ("pending", "blocked", "refused"):
                    flow.status = "established"
                    flow.flag_note = ""
            elif rst:
                if flow.status == "pending" and not flow.synack_seen:
                    flow.status = "refused"
                    # 入站被本机/防火墙拒绝、出站被对端拒绝，都留一条可追溯的端口记录
                    if flow.scope == "wan":
                        self._emit_blocked(flow, "拒绝连接(RST)", ts)
                else:
                    flow.status = "reset"
                flow.closed = True
            elif fin and flow.status in ("established", "active"):
                flow.status = "closed"
                flow.closed = True
        elif proto == "icmp":
            if icmp_type == 0 and flow.status == "pending":
                flow.status = "active"

    def _account(self, flow: Flow, ts: float, proto: str, size: int,
                 src_local: bool, dst_local: bool) -> None:
        if dst_local:
            flow.bytes_in += size
            flow.pkts_in += 1
        else:
            flow.bytes_out += size
            flow.pkts_out += 1
        flow.dirty = True

        # 流量口径看“包往哪走”，不看连接是谁发起的：
        # 一条入站连接里 NAS 回传的数据同样属于出站流量
        pkt_dir = "inbound" if dst_local else "outbound"
        self.total_pkts += 1
        if pkt_dir == "inbound":
            self.total_in += size
        else:
            self.total_out += size

        bucket = int(ts // 10) * 10
        self._bump(bucket, pkt_dir, proto, size)
        if flow.scope == "lan":
            self._bump(bucket, "lan_in" if pkt_dir == "inbound" else "lan_out", proto, size)

        sec = int(ts)
        slot = self.per_sec.get(sec)
        if slot is None:
            slot = [0, 0]
            self.per_sec[sec] = slot
        if pkt_dir == "inbound":
            slot[0] += size
        else:
            slot[1] += size

        b60 = int(ts // 60) * 60
        directions = [pkt_dir]
        if flow.scope == "lan":
            directions.append("lan_in" if pkt_dir == "inbound" else "lan_out")
        for direction in directions:
            skey = (b60, direction, proto)
            cell = self.pending_series.get(skey)
            if cell is None:
                self.pending_series[skey] = [size, 1]
            else:
                cell[0] += size
                cell[1] += 1

    def _account_app(self, ts: float, proto: str, src: str, dst: str,
                     sport: int, dport: int, size: int,
                     src_local: bool, dst_local: bool, scope: str) -> None:
        """按 IP 对维度累计应用账本（内存增量，落库线程定期取出）。"""
        local, peer, direction = self._local_peer(src, dst, src_local, dst_local)
        if not peer:
            return
        # 端口取“服务端口”：无论进出，有业务含义的都是目的端口
        # （出站=NAS 访问的公网服务端口，入站=NAS 监听的服务端口，如 443/80）
        port = dport
        key = (local, peer, proto, int(port or 0), direction, scope)
        cell = self.app_ledger.get(key)
        if cell is None:
            self.app_ledger[key] = [size, 1]
        else:
            cell[0] += size
            cell[1] += 1

        sec = int(ts)
        slot = self.app_per_sec.setdefault(sec, {})
        rkey = (local, direction)
        slot[rkey] = slot.get(rkey, 0) + size

    def _bump(self, bucket: int, direction: str, proto: str, size: int) -> None:
        per_dir = self.traffic.get(bucket)
        if per_dir is None:
            per_dir = {}
            self.traffic[bucket] = per_dir
        cell = per_dir.get((direction, proto))
        if cell is None:
            per_dir[(direction, proto)] = [size, 1]
        else:
            cell[0] += size
            cell[1] += 1

    def _emit_blocked(self, flow: Flow, reason: str, ts: float) -> None:
        if self.on_blocked is None:
            return
        try:
            self.on_blocked({
                "ts": ts,
                "proto": flow.proto,
                "src_ip": flow.client_ip,
                "src_port": flow.client_port,
                "dst_ip": flow.server_ip,
                "dst_port": flow.server_port,
                "direction": flow.direction,
                "reason": reason,
                "service": flow.service or service_of(flow.server_port),
                "iface": flow.iface,
            })
        except Exception:
            pass

    # -------------------------------------------------------------- 维护任务
    def maintenance(self, now: float | None = None) -> None:
        now = now or time.time()
        expired: list[str] = []
        with self.lock:
            for key, flow in list(self.flows.items()):
                idle = now - flow.last_seen
                if flow.status == "pending" and now - flow.first_seen >= cfg.BLOCK_TIMEOUT:
                    if flow.synack_seen:
                        flow.status = "established"
                    elif flow.direction == "inbound" and flow.scope == "wan":
                        flow.status = "blocked"
                        flow.closed = True
                        flow.flag_note = "无任何回应"
                        self._emit_blocked(flow, "无回应(可能被防火墙丢弃)", now)
                    else:
                        flow.status = "timeout"
                        flow.closed = True
                    flow.dirty = True
                elif flow.status == "pending" and flow.proto == "icmp" and idle >= cfg.NOREPLY_TIMEOUT:
                    flow.status = "no-reply"
                    flow.closed = True
                    flow.dirty = True
                elif (flow.direction == "inbound" and flow.status == "active"
                      and flow.scope == "wan" and flow.bytes_out == 0
                      and idle >= cfg.NOREPLY_TIMEOUT):
                    flow.status = "no-reply"
                    flow.closed = True
                    flow.dirty = True
                    self._emit_blocked(flow, "单向访问(UDP/ICMP 无回应)", now)
                elif flow.status == "established" and idle >= cfg.FLOW_IDLE_TCP * 2:
                    flow.status = "closed"
                    flow.closed = True
                    flow.dirty = True

                limit = cfg.FLOW_IDLE_UDP if flow.proto == "udp" else cfg.FLOW_IDLE_TCP
                if flow.closed and idle >= max(limit, 30):
                    expired.append(key)
                elif idle >= max(limit, 300):
                    flow.status = "closed"
                    flow.closed = True
                    flow.dirty = True
                    expired.append(key)

            for key in expired:
                self.flows.pop(key, None)

            cutoff = int(now // 10) * 10 - self.MAX_BUCKETS * 10
            for bucket in [b for b in self.traffic if b < cutoff]:
                self.traffic.pop(bucket, None)
            for sec in [s for s in self.per_sec if s < int(now) - 120]:
                self.per_sec.pop(sec, None)
            for sec in [s for s in self.app_per_sec if s < int(now) - 120]:
                self.app_per_sec.pop(sec, None)
            if len(self.pending_series) > 5000:
                self.pending_series.clear()

    # -------------------------------------------------------------- 读取接口
    def rates(self, window: float = 10.0) -> tuple[float, float]:
        """返回 (入站 B/s, 出站 B/s)，用最近 window 秒的整秒统计计算。"""
        now = int(time.time())
        start = now - int(window) + 1
        bytes_in = bytes_out = 0
        with self.lock:
            for sec in range(start, now + 1):
                slot = self.per_sec.get(sec)
                if slot:
                    bytes_in += slot[0]
                    bytes_out += slot[1]
        return bytes_in / window, bytes_out / window

    def active_count(self) -> int:
        with self.lock:
            return sum(1 for f in self.flows.values()
                       if not f.closed and f.status in ("active", "established", "pending"))

    def take_dirty(self) -> list[dict]:
        """取出需要落库的连接（含已结束但状态有变化的），并清除脏标记。"""
        with self.lock:
            rows = []
            for flow in self.flows.values():
                if flow.dirty:
                    flow.dirty = False
                    rows.append(flow.to_dict())
            return rows

    def take_series(self) -> list[tuple[int, str, str, int, int]]:
        with self.lock:
            rows = [(b, d, p, v[0], v[1]) for (b, d, p), v in self.pending_series.items()]
            self.pending_series.clear()
            return rows

    def take_app_ledger(self) -> list[tuple]:
        """取出应用账本增量，转成落库行 (day, local, peer, proto, port, dir, scope, bytes, pkts, ts)。"""
        import time as _time
        from datetime import datetime as _dt
        with self.lock:
            if not self.app_ledger:
                return []
            day = _dt.fromtimestamp(_time.time()).strftime("%Y-%m-%d")
            now = _time.time()
            rows = [(day, k[0], k[1], k[2], k[3], k[4], k[5], v[0], v[1], now)
                    for k, v in self.app_ledger.items()]
            self.app_ledger.clear()
            return rows

    def app_rates(self, window: float = 6.0) -> dict[str, dict]:
        """按本机侧 IP 返回实时速率 {ip: {in: B/s, out: B/s}}。"""
        now = int(__import__("time").time())
        start = now - int(window) + 1
        out: dict[str, dict] = {}
        with self.lock:
            for sec in range(start, now + 1):
                slot = self.app_per_sec.get(sec)
                if not slot:
                    continue
                for (ip, direction), nbytes in slot.items():
                    cell = out.setdefault(ip, {"in": 0.0, "out": 0.0})
                    cell["out" if direction == "outbound" else "in"] += nbytes
        for ip in out:
            out[ip]["in"] /= window
            out[ip]["out"] /= window
        return out

    def prime(self, bucket: int, direction: str, nbytes: int) -> None:
        """用历史分钟数据预热内存趋势，重启后界面不会瞬间空白。"""
        with self.lock:
            cell = self.traffic.setdefault(bucket, {})
            key = (direction, "other")
            cell[key] = [cell.get(key, [0, 0])[0] + nbytes, 0]

    def series(self, seconds: int, max_points: int = 150) -> list[dict]:
        """内存 10 秒桶生成趋势，返回全部 / 内网两套口径。"""
        now = int(time.time())
        start = int(now // 10) * 10 - seconds
        with self.lock:
            buckets = sorted(b for b in self.traffic if b >= start)
            data = {b: dict(self.traffic[b]) for b in buckets}
        keys = ("inbound", "outbound", "lan_in", "lan_out", "tcp", "udp", "icmp")
        points = []
        for b in range(start, int(now // 10) * 10 + 1, 10):
            cell = data.get(b, {})
            row = {"ts": b}
            row.update({k: 0 for k in keys})
            for (direction, proto), (nbytes, _pkts) in cell.items():
                if direction in row:
                    row[direction] += nbytes
                if proto in ("tcp", "udp", "icmp"):
                    row[proto] += nbytes
            points.append(row)
        if len(points) > max_points:
            step = len(points) // max_points + 1
            merged = []
            for i in range(0, len(points), step):
                chunk = points[i:i + step]
                row = dict(chunk[0])
                for key in keys:
                    row[key] = sum(c[key] for c in chunk)
                merged.append(row)
            points = merged
        return points

    def stats(self) -> dict:
        with self.lock:
            return {
                "total_in": self.total_in,
                "total_out": self.total_out,
                "total_pkts": self.total_pkts,
                "tracked_flows": len(self.flows),
                "started_at": self.started_at,
                "ignored": self.ignored,
            }

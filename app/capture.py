"""数据包捕获：AF_PACKET 原始套接字，无需 libpcap，容器内只要有 NET_RAW 权限即可。

只做最小解析（以太网 -> IPv4/IPv6 -> TCP/UDP/ICMP），把结果交给 FlowTable。
"""
from __future__ import annotations

import select
import socket
import struct
import threading
import time

from . import config as cfg

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_STATISTICS = 6

PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMP = 1
PROTO_ICMPV6 = 58

VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)


def parse_frame(data: bytes):
    """返回 (proto, src, dst, sport, dport, size, flags, icmp_type) 或 None。"""
    if len(data) < 14:
        return None
    ethertype = struct.unpack_from("!H", data, 12)[0]
    off = 14
    guard = 0
    while ethertype in VLAN_TPIDS and len(data) >= off + 4 and guard < 3:
        ethertype = struct.unpack_from("!H", data, off + 2)[0]
        off += 4
        guard += 1

    if ethertype == 0x0800:  # IPv4
        if len(data) < off + 20:
            return None
        vihl = data[off]
        ihl = (vihl & 0x0F) * 4
        if ihl < 20:
            return None
        total = struct.unpack_from("!H", data, off + 2)[0] or (len(data) - off)
        frag = struct.unpack_from("!H", data, off + 6)[0]
        proto_num = data[off + 9]
        src = socket.inet_ntoa(data[off + 12:off + 16])
        dst = socket.inet_ntoa(data[off + 16:off + 20])
        l4 = off + ihl
        more_frag = frag & 0x2000
        frag_off = frag & 0x1FFF
        if frag_off:  # 非首片分片里没有端口信息，跳过
            return None
        if more_frag:
            return None

        if proto_num == PROTO_TCP and len(data) >= l4 + 20:
            sport, dport = struct.unpack_from("!HH", data, l4)
            flags = data[l4 + 13]
            return ("tcp", src, dst, sport, dport, total, flags, None)
        if proto_num == PROTO_UDP and len(data) >= l4 + 8:
            sport, dport = struct.unpack_from("!HH", data, l4)
            return ("udp", src, dst, sport, dport, total, 0, None)
        if proto_num == PROTO_ICMP and len(data) >= l4 + 4:
            icmp_type = data[l4]
            return ("icmp", src, dst, 0, 0, total, 0, icmp_type)
        return None

    if ethertype == 0x86DD:  # IPv6
        if len(data) < off + 40:
            return None
        payload_len = struct.unpack_from("!H", data, off + 4)[0]
        next_header = data[off + 6]
        src = socket.inet_ntop(socket.AF_INET6, data[off + 8:off + 24])
        dst = socket.inet_ntop(socket.AF_INET6, data[off + 24:off + 40])
        l4 = off + 40
        total = 40 + payload_len
        hops = 0
        while next_header in (0, 43, 60) and hops < 4 and len(data) >= l4 + 8:
            next_header = data[l4]
            ext_len = (data[l4 + 1] + 1) * 8
            l4 += ext_len
            hops += 1
        if next_header == 44:  # 分片头，跳过
            return None
        if next_header == PROTO_TCP and len(data) >= l4 + 20:
            sport, dport = struct.unpack_from("!HH", data, l4)
            flags = data[l4 + 13]
            return ("tcp", src, dst, sport, dport, total, flags, None)
        if next_header == PROTO_UDP and len(data) >= l4 + 8:
            sport, dport = struct.unpack_from("!HH", data, l4)
            return ("udp", src, dst, sport, dport, total, 0, None)
        if next_header == PROTO_ICMPV6 and len(data) >= l4 + 4:
            icmp_type = data[l4]
            return ("icmp", src, dst, 0, 0, total, 0, icmp_type)
        return None
    return None


class Sniffer(threading.Thread):
    def __init__(self, ifaces: list[str], table, local_nets):
        super().__init__(name="sniffer", daemon=True)
        self.ifaces = ifaces
        self.table = table
        self.local = local_nets
        # 不能用 _stop 命名：threading.Thread 内部有 _stop() 方法，
        # 覆盖后线程结束时 is_alive() 会调用它并抛 TypeError
        self._stop_evt = threading.Event()
        self.sockets: list[socket.socket] = []
        self.sock_iface: dict[int, str] = {}
        self.error = ""
        self.drops = 0
        self.captured = 0
        self.parse_errors = 0
        self.last_stats = 0.0

    def stop(self) -> None:
        self._stop_evt.set()

    def open(self) -> None:
        for name in self.ifaces:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, cfg.SO_RCVBUF_MB * 1024 * 1024)
            except OSError:
                pass
            try:
                s.bind((name, 0))
            except OSError as exc:
                s.close()
                self.error = f"{name}: {exc}"
                continue
            s.setblocking(False)
            self.sockets.append(s)
            self.sock_iface[s.fileno()] = name
        if not self.sockets:
            raise RuntimeError(self.error or "没有可用的网卡")

    def _read_stats(self) -> None:
        for s in self.sockets:
            try:
                raw = s.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
                _pkts, drops = struct.unpack("II", raw)
                self.drops += drops
            except OSError:
                pass

    def run(self) -> None:
        try:
            self.open()
        except Exception as exc:  # 权限不足等
            self.error = str(exc)
            return
        table = self.table
        while not self._stop_evt.is_set():
            try:
                ready, _, _ = select.select(self.sockets, [], [], 1.0)
            except (OSError, ValueError):
                break
            if not ready:
                now = time.time()
                if now - self.last_stats > 60:
                    self._read_stats()
                    self.last_stats = now
                continue
            for s in ready:
                iface = self.sock_iface.get(s.fileno(), "")
                while True:
                    try:
                        data = s.recv(cfg.SNAP_LEN)
                    except BlockingIOError:
                        break
                    except OSError:
                        break
                    if not data:
                        break
                    parsed = parse_frame(data)
                    if parsed is None:
                        continue
                    proto, src, dst, sport, dport, size, flags, icmp_type = parsed
                    self.captured += 1
                    try:
                        table.on_packet(time.time(), proto, src, dst, sport, dport,
                                        size, flags, icmp_type, iface)
                    except Exception as exc:
                        self.parse_errors += 1
                        if self.parse_errors <= 3:
                            import logging
                            logging.getLogger("trafficmon").warning(
                                "packet handler error: %s", exc)
                        continue
            self.local.refresh()
        for s in self.sockets:
            try:
                s.close()
            except OSError:
                pass

    def info(self) -> dict:
        return {
            "ifaces": self.ifaces,
            "captured": self.captured,
            "drops": self.drops,
            "parse_errors": self.parse_errors,
            "error": self.error,
            "running": self.is_alive() and not self._stop_evt.is_set(),
        }

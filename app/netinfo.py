"""网卡与本机地址发现：用于判断一个数据包是“来”还是“去”。"""
from __future__ import annotations

import fcntl
import ipaddress
import socket
import struct
import threading
import time

SIOCGIFADDR = 0x8915
SIOCGIFNETMASK = 0x891B

SKIP_IFACES = ("lo", "docker", "veth", "br-", "virbr", "tun", "tap", "cni", "flannel", "kube")


def is_public(ip: str) -> bool:
    """IP 是否为公网（全局可路由）地址。

    用标准库的 is_global：RFC1918 私网、回环、链路本地(169.254/fe80)、
    运营商级 NAT(100.64/10)、文档/基准地址(203.0.113/198.18)、组播、
    IPv6 ULA(fc00::/7) 等全部判为 False，只有真正能在公网上路由的地址为 True。
    IPv4-mapped IPv6（::ffff:x.x.x.x）先还原成 IPv4 再判断。
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return bool(addr.is_global)


def list_interfaces() -> list[str]:
    try:
        return [name for _, name in socket.if_nameindex()]
    except OSError:
        return []


def _ioctl_ipv4(name: str, req: int) -> str | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        packed = fcntl.ioctl(s.fileno(), req, struct.pack("256s", name.encode()[:15]))
        return socket.inet_ntoa(packed[20:24])
    except OSError:
        return None
    finally:
        s.close()


def ipv4_of(name: str) -> str | None:
    return _ioctl_ipv4(name, SIOCGIFADDR)


def _ipv6_of(name: str) -> list[str]:
    out = []
    try:
        with open("/proc/net/if_inet6", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 6 or parts[5] != name:
                    continue
                raw = bytes.fromhex(parts[0])
                addr = ipaddress.IPv6Address(raw)
                # 跳过 link-local（fe80::/10）：它不用于判断远端来源
                if addr.ipv4_mapped:
                    out.append(str(addr.ipv4_mapped))
                elif not addr.is_link_local:
                    out.append(str(addr))
    except OSError:
        pass
    return out


class LocalNetworks:
    """缓存本机地址集合与网段，定期刷新以适应 DHCP 变化。"""

    def __init__(self, extra_nets=None, refresh: float = 60.0):
        self._lock = threading.Lock()
        self._ips: set[str] = set()
        self._extra_nets: list[ipaddress._BaseNetwork] = list(extra_nets or [])
        self._auto_nets: list[ipaddress._BaseNetwork] = []
        self._cache: dict[str, bool] = {}
        self._ifaces: dict[str, list[str]] = {}
        self._refresh = refresh
        self._last = 0.0
        self.refresh(force=True)

    def refresh(self, force: bool = False) -> None:
        now = time.time()
        if not force and now - self._last < self._refresh:
            return
        ifaces: dict[str, list[str]] = {}
        ips: set[str] = {"127.0.0.1", "::1"}
        nets: list[ipaddress._BaseNetwork] = []
        for name in list_interfaces():
            if name.startswith(SKIP_IFACES):
                continue
            found = []
            v4 = ipv4_of(name)
            if v4:
                found.append(v4)
                mask = _ioctl_ipv4(name, SIOCGIFNETMASK)
                if mask:
                    try:
                        net = ipaddress.ip_network(f"{v4}/{mask}", strict=False)
                        if net.prefixlen >= 8:
                            nets.append(net)
                    except ValueError:
                        pass
            found.extend(_ipv6_of(name))
            if found:
                ifaces[name] = found
                ips.update(found)
        with self._lock:
            self._ips = ips
            self._ifaces = ifaces
            self._auto_nets = nets
            self._cache.clear()
            self._last = now

    def is_local(self, ip: str) -> bool:
        cached = self._cache.get(ip)
        if cached is not None:
            return cached
        value = self._compute(ip)
        if len(self._cache) > 50000:
            self._cache.clear()
        self._cache[ip] = value
        return value

    def _compute(self, ip: str) -> bool:
        with self._lock:
            if ip in self._ips:
                return True
            nets = self._extra_nets + self._auto_nets
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for net in nets:
            if net.version == addr.version and addr in net:
                return True
        return False

    def interfaces(self) -> dict[str, list[str]]:
        with self._lock:
            return {k: list(v) for k, v in self._ifaces.items()}

    def primary_ifaces(self) -> list[str]:
        """自动模式下挑选真正承载业务的网卡。"""
        candidates = []
        for name, addrs in self.interfaces().items():
            if any(":" not in a for a in addrs):
                candidates.append(name)
        return candidates or list(self.interfaces().keys())

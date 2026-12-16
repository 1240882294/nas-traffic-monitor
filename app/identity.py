"""应用身份识别：把一个 IP 解析成可读的“应用/容器”名称。

解析优先级（高 → 低）：
  1. 用户手动别名（存在 SQLite，界面可编辑）—— 最高优先，覆盖一切自动结果
  2. NAS 自身 —— 本机网卡上的 IPv4/IPv6，统一标为“NAS 自身”
  3. Docker 容器 —— 通过挂载的 docker.sock 读取容器 IP → 名称/镜像
  4. 未知 —— 回退成 IP 本身，前端再按内网/公网展示

设计要点：
* docker.sock 不可用时优雅降级，只影响“自动识别”，抓包与统计完全不受影响。
* 容器重启后 IP 会变，周期性刷新映射；手动别名长期有效。
* 每个 IP 的解析结果带缓存，避免每个数据包都查一遍。
"""
from __future__ import annotations

import ipaddress
import json
import logging
import socket
import threading
import time

log = logging.getLogger("trafficmon")

DEFAULT_SOCK = "/var/run/docker.sock"


class DockerDiscovery:
    """通过 Unix socket 调用 Docker Engine API，返回 {ip: 名称} 映射。"""

    def __init__(self, sock_path: str = DEFAULT_SOCK, timeout: float = 2.0):
        self.sock_path = sock_path
        self.timeout = timeout
        self.ok = False
        self.error = ""
        self.last_sync = 0.0
        self.containers: dict[str, dict] = {}

    def available(self) -> bool:
        import os
        return os.path.exists(self.sock_path)

    def _get(self, path: str):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self.sock_path)
            req = (f"GET {path} HTTP/1.1\r\nHost: docker\r\n"
                   "Accept: application/json\r\nConnection: close\r\n\r\n")
            s.sendall(req.encode("utf-8"))
            chunks = []
            while True:
                part = s.recv(65536)
                if not part:
                    break
                chunks.append(part)
            raw = b"".join(chunks)
        finally:
            s.close()
        header, sep, body = raw.partition(b"\r\n\r\n")
        if not sep:
            raise RuntimeError("Docker API 响应无消息头")
        first = header.split(b"\r\n", 1)[0].decode("utf-8", "replace")
        if " 200 " not in first:
            raise RuntimeError("Docker API: " + first)
        # Docker 通常是普通响应体，兼容 chunked
        if b"chunked" in header.lower():
            body = self._dechunk(body)
        return json.loads(body.decode("utf-8") or "[]")

    @staticmethod
    def _dechunk(body: bytes) -> bytes:
        out = bytearray()
        i = 0
        while i < len(body):
            j = body.find(b"\r\n", i)
            if j < 0:
                break
            try:
                size = int(body[i:j].split(b";", 1)[0], 16)
            except ValueError:
                break
            i = j + 2
            if size == 0:
                break
            out.extend(body[i:i + size])
            i += size + 2
        return bytes(out)

    @staticmethod
    def _container_meta(item: dict) -> tuple[str, str]:
        """从 containers/json 的一条记录里取 (显示名, 镜像名)。"""
        names = item.get("Names") or []
        if names:
            name = str(names[0]).lstrip("/")
        else:
            name = (item.get("Id") or "")[:12] or "未命名容器"
        image = str(item.get("Image") or "")
        return name, image

    def sync(self, force: bool = False, max_age: float = 30.0) -> bool:
        now = time.time()
        if not force and now - self.last_sync < max_age:
            return self.ok
        if not self.available():
            self.ok = False
            self.error = "未挂载 docker.sock"
            self.containers = {}
            self.last_sync = now
            return False
        try:
            items = self._get("/containers/json?all=1")
            mapping: dict[str, dict] = {}
            for item in items:
                name, image = self._container_meta(item)
                settings = item.get("NetworkSettings") or {}
                networks = settings.get("Networks") or {}
                for net in networks.values():
                    for key in ("IPAddress", "GlobalIPv6Address"):
                        ip = net.get(key)
                        if ip:
                            mapping[ip] = {"name": name, "image": image}
                # 兼容顶层字段（老版本 API）
                for key in ("IPAddress", "GlobalIPv6Address"):
                    ip = settings.get(key)
                    if ip and ip not in ("0.0.0.0", "::"):
                        mapping[ip] = {"name": name, "image": image}
            self.containers = mapping
            self.ok = True
            self.error = ""
        except Exception as exc:
            self.ok = False
            self.error = str(exc)
            self.containers = {}
            log.debug("docker discovery failed: %s", exc)
        self.last_sync = now
        return self.ok

    def status(self) -> dict:
        return {
            "available": self.available(),
            "ok": self.ok,
            "error": self.error,
            "containers": len(self.containers),
            "last_sync": round(self.last_sync, 1),
            "socket": self.sock_path,
        }


class IdentityResolver:
    """把 IP 解析成 {name, kind, image}，带缓存与手动别名覆盖。"""

    NAS_LABEL = "NAS 自身"

    def __init__(self, local_nets, docker_sock: str = DEFAULT_SOCK,
                 docker_enabled: bool = True, alias_getter=None):
        self.local = local_nets
        self.alias_getter = alias_getter  # callable(ip) -> str
        self.docker = DockerDiscovery(docker_sock) if docker_enabled else None
        self._lock = threading.RLock()
        self._cache: dict[str, dict] = {}
        self._local_ips: set[str] = set()

    def _refresh_locals(self) -> None:
        """取本机精确 IP（不是网段），用于标记 NAS 自身。"""
        with self._lock:
            self._local_ips = set(getattr(self.local, "_ips", set()) or set())

    def refresh(self, force: bool = False) -> None:
        self._refresh_locals()
        if self.docker:
            before = set(self.docker.containers)
            self.docker.sync(force=force)
            if set(self.docker.containers) != before:
                # 容器 IP 变了，清缓存让新映射生效
                with self._lock:
                    self._cache.clear()

    def invalidate_aliases(self) -> None:
        """手动别名变更后调用，清掉受影响的缓存。"""
        with self._lock:
            self._cache.clear()

    def resolve(self, ip: str) -> dict:
        if not ip:
            return {"name": "未知", "kind": "unknown", "image": ""}
        cached = self._cache.get(ip)
        if cached:
            return dict(cached)

        result: dict
        # 1. 手动别名最高优先
        alias = ""
        if self.alias_getter:
            try:
                alias = self.alias_getter(ip) or ""
            except Exception:
                alias = ""
        if alias:
            result = {"name": alias, "kind": "alias", "image": ""}
        elif ip in self._local_ips:
            result = {"name": self.NAS_LABEL, "kind": "nas", "image": ""}
        elif self.docker and self.docker.ok and ip in self.docker.containers:
            meta = self.docker.containers[ip]
            result = {"name": meta.get("name") or ip, "kind": "container",
                      "image": meta.get("image") or ""}
        else:
            result = {"name": ip, "kind": "unknown", "image": ""}

        with self._lock:
            self._cache[ip] = result
        return dict(result)

    def resolve_many(self, ips) -> dict[str, dict]:
        return {str(ip): self.resolve(str(ip)) for ip in ips}

    def is_container_ip(self, ip: str) -> bool:
        """IP 是否为某个 Docker 容器的地址（用于网桥抓包时识别本机侧）。"""
        return bool(self.docker and self.docker.ok and ip in self.docker.containers)

    def status(self) -> dict:
        return {
            "docker": self.docker.status() if self.docker else {"enabled": False},
            "local_ips": sorted(self._local_ips),
        }

"""可选：读取 iptables 的 LOG 输出，精确识别被防火墙丢弃的访问。

iptables 的 LOG 目标会把命中规则的包头写进内核日志，典型一行：

    Dec  6 12:00:00 nas kernel: NAS-DROP: IN=eth0 OUT= MAC=... SRC=45.1.2.3
      DST=192.168.1.10 LEN=60 ... PROTO=TCP SPT=54321 DPT=445 ... SYN

只要按 SRC / DST / PROTO / SPT / DPT 解析出来，就能补上“抓包看不到回包”
之外的确定性证据（抓包只能推断，LOG 是防火墙自己说的）。
"""
from __future__ import annotations

import logging
import os
import re
import threading
import time

log = logging.getLogger("trafficmon")

FIELDS = {
    "src": re.compile(r"\bSRC=([0-9a-fA-F:.]+)"),
    "dst": re.compile(r"\bDST=([0-9a-fA-F:.]+)"),
    "proto": re.compile(r"\bPROTO=(\w+)"),
    "spt": re.compile(r"\bSPT=(\d+)"),
    "dpt": re.compile(r"\bDPT=(\d+)"),
}


def parse_line(line: str) -> dict | None:
    if "SRC=" not in line or "DPT=" not in line:
        return None
    upper = line.upper()
    if "DROP" not in upper and "REJECT" not in upper and "DENY" not in upper:
        # 允许用户用自定义前缀（如 NAS-DROP:），前缀里通常带 DROP
        return None
    proto = FIELDS["proto"].search(line)
    src = FIELDS["src"].search(line)
    dst = FIELDS["dst"].search(line)
    spt = FIELDS["spt"].search(line)
    dpt = FIELDS["dpt"].search(line)
    if not (src and dst and dpt):
        return None
    proto_name = (proto.group(1).lower() if proto else "tcp")
    if proto_name not in ("tcp", "udp", "icmp"):
        proto_name = "other"
    action = "拒绝" if "REJECT" in upper else "丢弃"
    return {
        "src_ip": src.group(1),
        "dst_ip": dst.group(1),
        "proto": proto_name,
        "src_port": int(spt.group(1)) if spt else 0,
        "dst_port": int(dpt.group(1)),
        "reason": f"防火墙{action}(iptables)",
    }


class LogWatcher(threading.Thread):
    """从文件末尾开始跟踪，支持日志轮转（文件变小则从头读）。"""

    def __init__(self, path: str, on_event, local_check=None):
        super().__init__(name="logwatch", daemon=True)
        self.path = path
        self.on_event = on_event
        self.local_check = local_check
        self._stop = threading.Event()
        self.available = False
        self.lines = 0
        self.events = 0
        try:
            self.available = bool(path) and os.path.exists(path)
        except OSError:
            self.available = False

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        if not self.available:
            log.info("iptables 日志未启用（%s 不存在），仅使用抓包推断", self.path)
            return
        log.info("正在跟踪 iptables 日志: %s", self.path)
        pos = os.path.getsize(self.path)
        while not self._stop.is_set():
            try:
                size = os.path.getsize(self.path)
                if size < pos:
                    pos = 0
                if size == pos:
                    self._stop.wait(1.0)
                    continue
                with open(self.path, "r", encoding="utf-8", errors="ignore") as fh:
                    fh.seek(pos)
                    chunk = fh.read()
                    pos = fh.tell()
                for line in chunk.splitlines():
                    self.lines += 1
                    if self.lines > 5_000_000:
                        self.lines = 0
                    ev = parse_line(line)
                    if not ev:
                        continue
                    # 只关心“访问本机”的丢弃记录
                    if self.local_check and not self.local_check(ev["dst_ip"]):
                        continue
                    ev["ts"] = time.time()
                    ev["iface"] = "iptables"
                    ev["service"] = ""
                    try:
                        self.on_event(ev)
                        self.events += 1
                    except Exception:
                        pass
            except Exception as exc:
                log.debug("logwatch: %s", exc)
                self._stop.wait(2.0)

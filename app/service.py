"""服务装配：抓包线程 + 落库线程 + 维护线程。"""
from __future__ import annotations

import logging
import socket
import threading
import time

from . import config as cfg
from .capture import Sniffer
from .flows import FlowTable
from .geoip import GeoResolver
from .logwatch import LogWatcher
from .netinfo import LocalNetworks
from .storage import Store

log = logging.getLogger("trafficmon")


class Service:
    def __init__(self) -> None:
        self.local = LocalNetworks(cfg.extra_nets())
        self.store = Store()
        self.table = FlowTable(self.local, on_blocked=self.store.add_blocked)

        ifaces = cfg.CAPTURE_IFACES
        if not ifaces or ifaces == ["auto"]:
            ifaces = self.local.primary_ifaces()
        self.ifaces = ifaces
        self.sniffer = Sniffer(ifaces, self.table, self.local)
        self.logwatch = LogWatcher(cfg.IPTABLES_LOG, self.store.add_blocked, self.local.is_local)
        self.geo = GeoResolver(on_result=self._geo_persist)
        self.started_at = time.time()
        self.hostname = cfg.NODE_NAME or socket.gethostname()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    # ------------------------------------------------------------------ 启动
    def start(self) -> None:
        if cfg.SEED_DEMO:
            from .demo import seed_if_empty
            if seed_if_empty(self.store):
                log.info("已写入演示数据（SEED_DEMO=1）")
        self._prime_history()
        backfilled = self.store.backfill_daily()
        if backfilled:
            log.info("已从分钟序列回填日汇总：%d 行", backfilled)
        self.geo.start()
        self._invalidate_geo_cache()
        self.sniffer.start()
        self.logwatch.start()
        self._spawn(self._flush_loop, "flusher")
        self._spawn(self._maint_loop, "maintainer")
        log.info("monitoring interfaces: %s", ", ".join(self.ifaces) or "(none)")

    # 归属地缓存版本：1.4.4 起 IPv4 只保留自备库，升级时把旧缓存全部清一遍
    GEO_CACHE_REV = "4"

    def _invalidate_geo_cache(self) -> None:
        """库变了（换库 / 更新 / 升级到单库）时清掉旧的归属地缓存。"""
        try:
            sig = self.geo.signature()
            rev = self.GEO_CACHE_REV
            old_rev = self.store.get_meta("geo_cache_rev")
            old_sig = self.store.get_meta("geo_signature")
            if old_rev != rev:
                # 首次运行或换了取值规则：全量清理一次，之后再按文件指纹增量判断
                removed = self.store.clear_geo()
                self.store.set_meta("geo_cache_rev", rev)
                if sig:
                    self.store.set_meta("geo_signature", sig)
                if removed:
                    log.info("归属地缓存已重置（规则升级），清理 %d 条", removed)
                return
            if not sig or old_sig == sig:
                return
            removed = self.store.clear_geo(("xdb",)) if old_sig else 0
            self.store.set_meta("geo_signature", sig)
            if removed:
                log.info("归属地库已变化，清理旧缓存 %d 条", removed)
        except Exception as exc:
            log.debug("geo cache invalidate failed: %s", exc)

    def _prime_history(self) -> None:
        now = time.time()
        rows = self.store.series(now - 6 * 3600, now - 60, 60)
        for row in rows:
            for direction in ("inbound", "outbound", "lan_in", "lan_out"):
                value = row.get(direction) or 0
                if value:
                    self.table.prime(row["ts"], direction, value)

    def _spawn(self, target, name: str) -> None:
        t = threading.Thread(target=target, name=name, daemon=True)
        t.start()
        self._threads.append(t)

    def _flush_loop(self) -> None:
        while not self._stop.is_set():
            try:
                rows = self.table.take_dirty()
                if rows:
                    self.store.upsert_flows(rows)
                series = self.table.take_series()
                if series:
                    self.store.add_series(series)
            except Exception as exc:  # 数据库写失败不能让采集停掉
                log.warning("flush failed: %s", exc)
            self._stop.wait(2.0)

    def _maint_loop(self) -> None:
        last_prune = 0.0
        while not self._stop.is_set():
            try:
                self.table.maintenance()
                if time.time() - last_prune > 600:
                    self.store.prune()
                    last_prune = time.time()
            except Exception as exc:
                log.warning("maintenance failed: %s", exc)
            self._stop.wait(1.0)

    def flush_now(self) -> None:
        try:
            rows = self.table.take_dirty()
            if rows:
                self.store.upsert_flows(rows)
            series = self.table.take_series()
            if series:
                self.store.add_series(series)
        except Exception as exc:
            log.warning("flush failed: %s", exc)

    # -------------------------------------------------------------- 归属地
    def _geo_persist(self, item: dict) -> None:
        try:
            self.store.put_geo([item])
        except Exception as exc:
            log.debug("geo cache write failed: %s", exc)

    def geo_map(self, ips) -> dict[str, dict]:
        """批量取归属地：内存 → SQLite → 离线库/在线补查。解析不到的先不返回。"""
        ips = {str(i) for i in ips if i}
        if not ips or not self.geo.enabled:
            return {}
        out = self.geo.get_many(ips)
        missing = ips - out.keys()
        if missing:
            cached = self.store.get_geo(missing)
            for item in cached.values():
                self.geo.remember(item)
            out.update(cached)
            missing -= cached.keys()
        if missing:
            fresh = self.geo.resolve_many(missing)
            if fresh:
                self.store.put_geo(list(fresh.values()))
                out.update(fresh)
        return out

    def stop(self) -> None:
        self._stop.set()
        self.sniffer.stop()
        self.logwatch.stop()
        self.geo.stop()
        self.flush_now()
        self.store.close()

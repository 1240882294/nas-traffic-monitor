"""SQLite 持久化：连接明细、被拦截记录、分钟级流量序列。"""
from __future__ import annotations

import os
import sqlite3
import threading
import time

from . import config as cfg

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
    key         TEXT PRIMARY KEY,
    proto       TEXT NOT NULL,
    client_ip   TEXT NOT NULL,
    client_port INTEGER NOT NULL,
    server_ip   TEXT NOT NULL,
    server_port INTEGER NOT NULL,
    direction   TEXT NOT NULL,
    scope       TEXT NOT NULL DEFAULT 'wan',
    service     TEXT,
    status      TEXT,
    iface       TEXT,
    bytes_in    INTEGER DEFAULT 0,
    bytes_out   INTEGER DEFAULT 0,
    pkts_in     INTEGER DEFAULT 0,
    pkts_out    INTEGER DEFAULT 0,
    first_seen  REAL,
    last_seen   REAL
);
CREATE INDEX IF NOT EXISTS idx_flows_last ON flows(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_flows_dir ON flows(direction, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_flows_scope ON flows(scope, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_flows_client ON flows(client_ip);
CREATE INDEX IF NOT EXISTS idx_flows_server ON flows(server_ip);

CREATE TABLE IF NOT EXISTS blocked (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    first_ts  REAL NOT NULL,
    ts        REAL NOT NULL,
    proto     TEXT,
    src_ip    TEXT,
    src_port  INTEGER,
    dst_port  INTEGER,
    service   TEXT,
    reason    TEXT,
    iface     TEXT,
    hits      INTEGER DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_blocked_ts ON blocked(ts DESC);
CREATE INDEX IF NOT EXISTS idx_blocked_ip ON blocked(src_ip, ts DESC);

CREATE TABLE IF NOT EXISTS series (
    bucket    INTEGER NOT NULL,
    direction TEXT NOT NULL,
    proto     TEXT NOT NULL,
    bytes     INTEGER NOT NULL,
    pkts      INTEGER NOT NULL,
    PRIMARY KEY (bucket, direction, proto)
);
CREATE INDEX IF NOT EXISTS idx_series_bucket ON series(bucket);

CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);

CREATE TABLE IF NOT EXISTS geo (
    ip       TEXT PRIMARY KEY,
    label    TEXT,
    country  TEXT,
    province TEXT,
    city     TEXT,
    isp      TEXT,
    kind     TEXT,
    source   TEXT,
    updated  REAL
);
"""

FLOW_COLUMNS = ("key", "proto", "client_ip", "client_port", "server_ip", "server_port",
                "direction", "scope", "service", "status", "iface", "bytes_in",
                "bytes_out", "pkts_in", "pkts_out", "first_seen", "last_seen")


class Store:
    def __init__(self, path: str = cfg.DB_PATH):
        self.path = path
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False, timeout=15)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA temp_store=MEMORY")
            self.conn.executescript(SCHEMA)
            self._migrate()
            self.conn.commit()

    def _migrate(self) -> None:
        """给旧版本数据库补 scope 列，避免升级后报错。"""
        cols = {row["name"] for row in self.conn.execute("PRAGMA table_info(flows)")}
        if "scope" not in cols:
            self.conn.execute("ALTER TABLE flows ADD COLUMN scope TEXT NOT NULL DEFAULT 'wan'")

    # ------------------------------------------------------------------ 写入
    def upsert_flows(self, rows: list[dict]) -> None:
        if not rows:
            return
        sql = f"""
        INSERT INTO flows ({','.join(FLOW_COLUMNS)})
        VALUES ({','.join('?' * len(FLOW_COLUMNS))})
        ON CONFLICT(key) DO UPDATE SET
            bytes_in=excluded.bytes_in, bytes_out=excluded.bytes_out,
            pkts_in=excluded.pkts_in, pkts_out=excluded.pkts_out,
            last_seen=excluded.last_seen, status=excluded.status,
            service=excluded.service, direction=excluded.direction,
            scope=excluded.scope
        """
        values = [tuple(r.get(c) for c in FLOW_COLUMNS) for r in rows]
        with self.lock:
            self.conn.executemany(sql, values)
            self.conn.commit()

    def add_series(self, rows: list[tuple[int, str, str, int, int]]) -> None:
        if not rows:
            return
        with self.lock:
            self.conn.executemany(
                """INSERT INTO series (bucket, direction, proto, bytes, pkts)
                   VALUES (?,?,?,?,?)
                   ON CONFLICT(bucket, direction, proto) DO UPDATE SET
                     bytes=bytes+excluded.bytes, pkts=pkts+excluded.pkts""",
                rows,
            )
            self.conn.commit()

    def add_blocked(self, ev: dict) -> None:
        ts = float(ev.get("ts") or time.time())
        key = (ev.get("src_ip"), int(ev.get("dst_port") or 0), ev.get("proto"))
        with self.lock:
            row = self.conn.execute(
                """SELECT id FROM blocked
                   WHERE src_ip=? AND dst_port=? AND proto=? AND ts>?
                   ORDER BY ts DESC LIMIT 1""",
                (key[0], key[1], key[2], ts - 60),
            ).fetchone()
            if row:
                self.conn.execute(
                    "UPDATE blocked SET ts=?, hits=hits+1, reason=? WHERE id=?",
                    (ts, ev.get("reason"), row["id"]),
                )
            else:
                self.conn.execute(
                    """INSERT INTO blocked
                       (first_ts, ts, proto, src_ip, src_port, dst_port, service, reason, iface, hits)
                       VALUES (?,?,?,?,?,?,?,?,?,1)""",
                    (ts, ts, ev.get("proto"), key[0], int(ev.get("src_port") or 0),
                     key[1], ev.get("service"), ev.get("reason"), ev.get("iface")),
                )
            self.conn.commit()

    # ------------------------------------------------------------------ 查询
    def _raw_totals(self, since: float) -> dict:
        with self.lock:
            rows = self.conn.execute(
                """SELECT direction, SUM(bytes) AS bytes, SUM(pkts) AS pkts
                   FROM series WHERE bucket >= ? GROUP BY direction""",
                (int(since),),
            ).fetchall()
        out = {"inbound": 0, "outbound": 0, "lan_in": 0, "lan_out": 0,
               "pkts_in": 0, "pkts_out": 0}
        for row in rows:
            d = row["direction"]
            if d in out:
                out[d] = row["bytes"] or 0
            if d == "inbound":
                out["pkts_in"] = row["pkts"] or 0
            elif d == "outbound":
                out["pkts_out"] = row["pkts"] or 0
        return out

    def totals(self, since: float, scope: str = "all") -> dict:
        raw = self._raw_totals(since)
        if scope == "lan":
            inb, outb = raw["lan_in"], raw["lan_out"]
        elif scope == "wan":
            inb = max(0, raw["inbound"] - raw["lan_in"])
            outb = max(0, raw["outbound"] - raw["lan_out"])
        else:
            inb, outb = raw["inbound"], raw["outbound"]
        return {
            "inbound": inb, "outbound": outb,
            "lan_in": raw["lan_in"], "lan_out": raw["lan_out"],
            "pkts_in": raw["pkts_in"], "pkts_out": raw["pkts_out"],
        }

    def _flow_filter(self, since, direction, proto, status, query, scope):
        where = ["last_seen >= ?"]
        args: list = [since]
        if direction in ("inbound", "outbound"):
            where.append("direction = ?")
            args.append(direction)
        if scope in ("lan", "wan"):
            where.append("scope = ?")
            args.append(scope)
        if proto in ("tcp", "udp", "icmp"):
            where.append("proto = ?")
            args.append(proto)
        if status == "denied":
            where.append("status IN ('blocked','refused','no-reply')")
        elif status in ("established", "blocked", "refused", "active", "no-reply", "closed"):
            where.append("status = ?")
            args.append(status)
        if query:
            like = f"%{query.strip()}%"
            where.append("(client_ip LIKE ? OR server_ip LIKE ? OR service LIKE ? "
                         "OR CAST(client_port AS TEXT) LIKE ? OR CAST(server_port AS TEXT) LIKE ?)")
            args.extend([like, like, like, like, like])
        return " AND ".join(where), args

    def count_flows(self, since: float, direction: str = "all", proto: str = "all",
                    status: str = "all", query: str = "", scope: str = "all") -> int:
        clause, args = self._flow_filter(since, direction, proto, status, query, scope)
        with self.lock:
            row = self.conn.execute(
                f"SELECT COUNT(*) AS n FROM flows WHERE {clause}", args).fetchone()
        return row["n"] if row else 0

    def blocked_count(self, since: float) -> int:
        with self.lock:
            row = self.conn.execute(
                "SELECT COALESCE(SUM(hits),0) AS n FROM blocked WHERE ts >= ?", (since,)
            ).fetchone()
        return int(row["n"]) if row else 0

    def query_flows(self, since: float, direction: str = "all", proto: str = "all",
                    status: str = "all", query: str = "", limit: int = 100,
                    order: str = "last", scope: str = "all") -> list[dict]:
        clause, args = self._flow_filter(since, direction, proto, status, query, scope)
        order_sql = {
            "bytes": "bytes_in + bytes_out DESC",
            "last": "last_seen DESC",
            "in": "bytes_in DESC",
            "out": "bytes_out DESC",
        }.get(order, "last_seen DESC")
        sql = f"""SELECT * FROM flows WHERE {clause}
                  ORDER BY {order_sql} LIMIT ?"""
        args.append(max(1, min(int(limit), 1000)))
        with self.lock:
            rows = self.conn.execute(sql, args).fetchall()
        result = []
        for row in rows:
            d = dict(row)
            d["bytes_total"] = (d["bytes_in"] or 0) + (d["bytes_out"] or 0)
            d["duration"] = round(max(0.0, (d["last_seen"] or 0) - (d["first_seen"] or 0)), 2)
            result.append(d)
        return result

    def query_blocked(self, since: float, limit: int = 100, query: str = "") -> list[dict]:
        where = ["ts >= ?"]
        args: list = [since]
        if query:
            like = f"%{query.strip()}%"
            where.append("(src_ip LIKE ? OR service LIKE ?)")
            args.extend([like, like])
        args.append(max(1, min(int(limit), 500)))
        sql = f"""SELECT * FROM blocked WHERE {' AND '.join(where)}
                  ORDER BY ts DESC LIMIT ?"""
        with self.lock:
            rows = self.conn.execute(sql, args).fetchall()
        return [dict(r) for r in rows]

    def series(self, start: int, end: int, step: int) -> list[dict]:
        step = max(60, int(step))
        with self.lock:
            rows = self.conn.execute(
                """SELECT (bucket / ?) * ? AS b, direction, SUM(bytes) AS bytes,
                          SUM(pkts) AS pkts
                   FROM series WHERE bucket >= ? AND bucket <= ?
                   GROUP BY b, direction ORDER BY b""",
                (step, step, int(start), int(end)),
            ).fetchall()
        buckets: dict[int, dict] = {}
        for row in rows:
            item = buckets.setdefault(row["b"], {"ts": row["b"], "inbound": 0, "outbound": 0,
                                                 "lan_in": 0, "lan_out": 0,
                                                 "tcp": 0, "udp": 0, "icmp": 0})
            item[row["direction"]] = row["bytes"] or 0
        return [buckets[k] for k in sorted(buckets)]

    def proto_split(self, since: float, scope: str = "all") -> list[dict]:
        """按协议统计流量。全部方向行已包含内网流量，lan_ 行是内网的重复记录，
        因此 wan = 全部 - 内网，避免重复计数。"""
        with self.lock:
            rows = self.conn.execute(
                """SELECT proto, direction, SUM(bytes) AS bytes FROM series
                   WHERE bucket >= ? GROUP BY proto, direction""", (int(since),)
            ).fetchall()
        total: dict[str, int] = {}
        lan: dict[str, int] = {}
        for row in rows:
            direction = row["direction"]
            nbytes = row["bytes"] or 0
            proto = row["proto"]
            if direction.startswith("lan_"):
                lan[proto] = lan.get(proto, 0) + nbytes
            elif direction in ("inbound", "outbound"):
                total[proto] = total.get(proto, 0) + nbytes
        if scope == "lan":
            result = lan
        elif scope == "wan":
            result = {k: max(0, v - lan.get(k, 0)) for k, v in total.items()}
        else:
            result = total
        return [{"proto": k, "bytes": v} for k, v in
                sorted(result.items(), key=lambda kv: kv[1], reverse=True) if v > 0]

    def top_talkers(self, since: float, kind: str, limit: int = 8,
                    scope: str = "all") -> list[dict]:
        if kind == "src":
            sql = """SELECT client_ip AS ip, SUM(bytes_in + bytes_out) AS bytes,
                            SUM(bytes_in) AS bytes_in, SUM(bytes_out) AS bytes_out,
                            COUNT(*) AS conns
                     FROM flows WHERE direction='inbound' AND last_seen >= ?"""
            args: list = [since]
        else:
            sql = """SELECT server_ip AS ip, SUM(bytes_in + bytes_out) AS bytes,
                            SUM(bytes_in) AS bytes_in, SUM(bytes_out) AS bytes_out,
                            COUNT(*) AS conns
                     FROM flows WHERE direction='outbound' AND last_seen >= ?"""
            args = [since]
        if scope in ("lan", "wan"):
            sql += " AND scope = ?"
            args.append(scope)
        sql += " GROUP BY ip ORDER BY bytes DESC LIMIT ?"
        args.append(limit)
        with self.lock:
            rows = self.conn.execute(sql, args).fetchall()
        total = sum((r["bytes"] or 0) for r in rows) or 1
        out = []
        for row in rows:
            d = dict(row)
            d["share"] = round((d["bytes"] or 0) / total * 100, 1)
            out.append(d)
        return out

    def top_blocked(self, since: float, limit: int = 8) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                """SELECT src_ip AS ip, SUM(hits) AS hits, COUNT(DISTINCT dst_port) AS ports,
                          MAX(ts) AS last_ts
                   FROM blocked WHERE ts >= ? GROUP BY src_ip
                   ORDER BY hits DESC LIMIT ?""", (since, limit)
            ).fetchall()
        total = sum((r["hits"] or 0) for r in rows) or 1
        out = []
        for row in rows:
            d = dict(row)
            d["share"] = round((d["hits"] or 0) / total * 100, 1)
            out.append(d)
        return out

    # -------------------------------------------------------------- 归属地缓存
    def get_geo(self, ips) -> dict[str, dict]:
        ips = [ip for ip in dict.fromkeys(ips) if ip]
        if not ips:
            return {}
        out: dict[str, dict] = {}
        with self.lock:
            for i in range(0, len(ips), 400):
                chunk = ips[i:i + 400]
                marks = ",".join("?" * len(chunk))
                rows = self.conn.execute(
                    f"SELECT ip, label, country, province, city, isp, kind, source "
                    f"FROM geo WHERE ip IN ({marks})", chunk).fetchall()
                for row in rows:
                    out[row["ip"]] = dict(row)
        return out

    def put_geo(self, items) -> None:
        rows = []
        now = time.time()
        for item in items:
            if not item or not item.get("ip") or not item.get("label"):
                continue
            rows.append((item["ip"], item["label"], item.get("country", ""),
                         item.get("province", ""), item.get("city", ""),
                         item.get("isp", ""), item.get("kind", "public"),
                         item.get("source", ""), now))
        if not rows:
            return
        with self.lock:
            self.conn.executemany(
                """INSERT INTO geo (ip, label, country, province, city, isp, kind, source, updated)
                   VALUES (?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(ip) DO UPDATE SET
                     label=excluded.label, country=excluded.country,
                     province=excluded.province, city=excluded.city, isp=excluded.isp,
                     kind=excluded.kind, source=excluded.source, updated=excluded.updated""",
                rows,
            )
            self.conn.commit()

    # ------------------------------------------------------------------ 维护
    def prune(self, now: float | None = None) -> None:
        now = now or time.time()
        with self.lock:
            self.conn.execute("DELETE FROM flows WHERE last_seen < ?",
                              (now - cfg.RETENTION_DAYS * 86400,))
            self.conn.execute("DELETE FROM blocked WHERE ts < ?",
                              (now - cfg.BLOCK_RETENTION_DAYS * 86400,))
            self.conn.execute("DELETE FROM series WHERE bucket < ?",
                              (int(now - cfg.SERIES_RETENTION_DAYS * 86400),))
            self.conn.commit()

    def close(self) -> None:
        with self.lock:
            try:
                self.conn.commit()
                self.conn.close()
            except sqlite3.Error:
                pass

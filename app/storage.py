"""SQLite 持久化：连接明细（48h）、被拒记录（48h）、分钟序列（48h）、日/月汇总（90d）。"""
from __future__ import annotations

import os
import sqlite3
import threading
import time
from datetime import date, datetime, timedelta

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
CREATE INDEX IF NOT EXISTS idx_flows_client ON flows(client_ip);
CREATE INDEX IF NOT EXISTS idx_flows_server ON flows(server_ip);

CREATE TABLE IF NOT EXISTS blocked (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    first_ts  REAL NOT NULL,
    ts        REAL NOT NULL,
    proto     TEXT,
    src_ip    TEXT,
    src_port  INTEGER,
    dst_ip    TEXT,
    dst_port  INTEGER,
    direction TEXT NOT NULL DEFAULT 'inbound',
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

-- 按天累计的总量：由分钟序列增量写回，明细被清理后依然保留
CREATE TABLE IF NOT EXISTS daily (
    day       TEXT NOT NULL,
    direction TEXT NOT NULL,
    proto     TEXT NOT NULL,
    bytes     INTEGER NOT NULL DEFAULT 0,
    pkts      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, direction, proto)
);
CREATE INDEX IF NOT EXISTS idx_daily_day ON daily(day);

-- 按天的连接数与被拒次数：连接数在首次写入连接时累加
CREATE TABLE IF NOT EXISTS daily_stats (
    day      TEXT PRIMARY KEY,
    conns    INTEGER NOT NULL DEFAULT 0,
    blocked  INTEGER NOT NULL DEFAULT 0,
    updated  REAL
);

-- 应用流量账本：按“本机侧 IP + 对端 IP + 端口 + 协议 + 方向”按天聚合，
-- 滚动保留 APP_HISTORY_DAYS 天；名称在展示时再解析，改名后历史同步生效。
CREATE TABLE IF NOT EXISTS app_ledger (
    day        TEXT NOT NULL,
    local_ip   TEXT NOT NULL,
    peer_ip    TEXT NOT NULL,
    proto      TEXT NOT NULL,
    port       INTEGER NOT NULL DEFAULT 0,
    direction  TEXT NOT NULL DEFAULT 'outbound',
    scope      TEXT NOT NULL DEFAULT 'wan',
    bytes      INTEGER NOT NULL DEFAULT 0,
    pkts       INTEGER NOT NULL DEFAULT 0,
    last_seen  REAL,
    PRIMARY KEY (day, local_ip, peer_ip, proto, port, direction, scope)
);
CREATE INDEX IF NOT EXISTS idx_app_ledger_day ON app_ledger(day);
CREATE INDEX IF NOT EXISTS idx_app_ledger_local ON app_ledger(local_ip, day);

-- 用户手动别名：把任意 IP 命名成“容器名/应用名”，覆盖自动识别结果
CREATE TABLE IF NOT EXISTS aliases (
    ip       TEXT PRIMARY KEY,
    name     TEXT NOT NULL,
    note     TEXT,
    updated  REAL
);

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


def day_of(ts: float) -> str:
    """时间戳 → 本地时区的 YYYY-MM-DD，汇总表与查询统一用这个口径。"""
    return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d")


def today() -> str:
    return date.today().strftime("%Y-%m-%d")


def month_of(day: str) -> str:
    return day[:7]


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
        """给旧版本数据库补列，升级后不会因为缺列报错。"""
        cols = {row["name"] for row in self.conn.execute("PRAGMA table_info(flows)")}
        if "scope" not in cols:
            self.conn.execute("ALTER TABLE flows ADD COLUMN scope TEXT NOT NULL DEFAULT 'wan'")

        bcols = {row["name"] for row in self.conn.execute("PRAGMA table_info(blocked)")}
        if "direction" not in bcols:
            self.conn.execute(
                "ALTER TABLE blocked ADD COLUMN direction TEXT NOT NULL DEFAULT 'inbound'")
        if "dst_ip" not in bcols:
            self.conn.execute("ALTER TABLE blocked ADD COLUMN dst_ip TEXT")
            # 旧记录只可能是入站拦截，对端即本机；留空由界面显示成“本机”
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_blocked_dst ON blocked(dst_ip, ts DESC)")
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_flows_scope ON flows(scope, last_seen DESC)")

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
            known = self._existing_keys([r["key"] for r in rows])
            self.conn.executemany(sql, values)
            fresh = [r for r in rows if r["key"] not in known]
            if fresh:
                self._bump_conns(fresh)
            self.conn.commit()

    def _existing_keys(self, keys: list[str]) -> set[str]:
        """找出已经落库的连接，剩下的就是首次出现的新连接。"""
        out: set[str] = set()
        with self.lock:
            for i in range(0, len(keys), 400):
                chunk = keys[i:i + 400]
                marks = ",".join("?" * len(chunk))
                rows = self.conn.execute(
                    f"SELECT key FROM flows WHERE key IN ({marks})", chunk).fetchall()
                out.update(r["key"] for r in rows)
        return out

    def _bump_conns(self, rows: list[dict]) -> None:
        per_day: dict[str, int] = {}
        for r in rows:
            ts = r.get("first_seen") or time.time()
            per_day[day_of(ts)] = per_day.get(day_of(ts), 0) + 1
        self.conn.executemany(
            """INSERT INTO daily_stats (day, conns, blocked, updated) VALUES (?,?,0,?)
               ON CONFLICT(day) DO UPDATE SET conns = conns + excluded.conns,
                                              updated = excluded.updated""",
            [(d, n, time.time()) for d, n in per_day.items()],
        )

    def _add_daily(self, rows: list[tuple[int, str, str, int, int]]) -> None:
        """分钟序列同时累加到当天的日汇总里；明细删除后汇总仍然存在。"""
        agg: dict[tuple[str, str, str], list[int]] = {}
        for bucket, direction, proto, nbytes, pkts in rows:
            key = (day_of(bucket), direction, proto)
            cell = agg.get(key)
            if cell is None:
                agg[key] = [int(nbytes or 0), int(pkts or 0)]
            else:
                cell[0] += int(nbytes or 0)
                cell[1] += int(pkts or 0)
        if not agg:
            return
        self.conn.executemany(
            """INSERT INTO daily (day, direction, proto, bytes, pkts) VALUES (?,?,?,?,?)
               ON CONFLICT(day, direction, proto) DO UPDATE SET
                 bytes = bytes + excluded.bytes, pkts = pkts + excluded.pkts""",
            [(d, dr, p, v[0], v[1]) for (d, dr, p), v in agg.items()],
        )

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
            self._add_daily(rows)
            self.conn.commit()

    # -------------------------------------------------------------- 应用账本
    def add_app_ledger(self, rows: list[tuple]) -> None:
        """写入应用账本增量。每行：(day, local, peer, proto, port, dir, scope, bytes, pkts, ts)。"""
        if not rows:
            return
        with self.lock:
            self.conn.executemany(
                """INSERT INTO app_ledger
                   (day, local_ip, peer_ip, proto, port, direction, scope, bytes, pkts, last_seen)
                   VALUES (?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(day, local_ip, peer_ip, proto, port, direction, scope) DO UPDATE SET
                     bytes=bytes+excluded.bytes, pkts=pkts+excluded.pkts,
                     last_seen=excluded.last_seen""",
                rows,
            )
            self.conn.commit()

    def app_apps(self, since_day: str, scope: str = "all") -> list[dict]:
        """按本机侧 IP 汇总应用排行（名称在 service 层解析）。"""
        where = ["day >= ?"]
        args: list = [since_day]
        if scope in ("lan", "wan"):
            where.append("scope = ?")
            args.append(scope)
        sql = f"""SELECT local_ip AS ip,
                         SUM(CASE WHEN direction='inbound' THEN bytes ELSE 0 END) AS bytes_in,
                         SUM(CASE WHEN direction='outbound' THEN bytes ELSE 0 END) AS bytes_out,
                         SUM(bytes) AS bytes_total,
                         SUM(pkts) AS pkts,
                         COUNT(DISTINCT peer_ip) AS peers,
                         MAX(last_seen) AS last_seen
                  FROM app_ledger WHERE {' AND '.join(where)}
                  GROUP BY local_ip ORDER BY bytes_total DESC"""
        with self.lock:
            rows = self.conn.execute(sql, args).fetchall()
        return [dict(r) for r in rows]

    def app_peers(self, local_ip: str, since_day: str, scope: str = "all",
                  limit: int = 200, direction: str = "all", q: str = "") -> list[dict]:
        """某应用的 IP 对明细：对端 + 端口 + 协议 + 方向 + 累计字节。"""
        where = ["local_ip = ?", "day >= ?"]
        args: list = [local_ip, since_day]
        if scope in ("lan", "wan"):
            where.append("scope = ?")
            args.append(scope)
        if direction in ("inbound", "outbound"):
            where.append("direction = ?")
            args.append(direction)
        if q:
            where.append("(peer_ip LIKE ? OR CAST(port AS TEXT) LIKE ?)")
            args.extend([f"%{q.strip()}%"] * 2)
        sql = f"""SELECT peer_ip, proto, port, direction, scope,
                         SUM(bytes) AS bytes, SUM(pkts) AS pkts, MAX(last_seen) AS last_seen
                  FROM app_ledger WHERE {' AND '.join(where)}
                  GROUP BY peer_ip, proto, port, direction, scope
                  ORDER BY bytes DESC LIMIT ?"""
        args.append(max(1, min(int(limit), 2000)))
        with self.lock:
            rows = self.conn.execute(sql, args).fetchall()
        return [dict(r) for r in rows]

    def app_history(self, since_day: str, scope: str = "all",
                    local_ip: str = "") -> list[dict]:
        """按自然天的应用流量历史，用于 7 天曲线。"""
        where = ["day >= ?"]
        args: list = [since_day]
        if scope in ("lan", "wan"):
            where.append("scope = ?")
            args.append(scope)
        if local_ip:
            where.append("local_ip = ?")
            args.append(local_ip)
        sql = f"""SELECT day,
                         SUM(CASE WHEN direction='inbound' THEN bytes ELSE 0 END) AS bytes_in,
                         SUM(CASE WHEN direction='outbound' THEN bytes ELSE 0 END) AS bytes_out,
                         SUM(bytes) AS bytes_total
                  FROM app_ledger WHERE {' AND '.join(where)}
                  GROUP BY day ORDER BY day"""
        with self.lock:
            rows = self.conn.execute(sql, args).fetchall()
        return [dict(r) for r in rows]

    # -------------------------------------------------------------- 别名
    def get_alias(self, ip: str) -> str:
        with self.lock:
            row = self.conn.execute("SELECT name FROM aliases WHERE ip=?", (ip,)).fetchone()
        return row["name"] if row else ""

    def list_aliases(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT ip, name, note, updated FROM aliases ORDER BY updated DESC").fetchall()
        return [dict(r) for r in rows]

    def set_alias(self, ip: str, name: str, note: str = "") -> None:
        with self.lock:
            self.conn.execute(
                """INSERT INTO aliases (ip, name, note, updated) VALUES (?,?,?,?)
                   ON CONFLICT(ip) DO UPDATE SET name=excluded.name, note=excluded.note,
                                                updated=excluded.updated""",
                (ip, name.strip(), (note or "").strip(), time.time()))
            self.conn.commit()

    def delete_alias(self, ip: str) -> None:
        with self.lock:
            self.conn.execute("DELETE FROM aliases WHERE ip=?", (ip,))
            self.conn.commit()

    def seed_daily(self, rows: list[tuple[str, str, str, int, int]],
                   stats: list[tuple[str, int, int]] | None = None) -> None:
        """直接写日汇总（day 已是 YYYY-MM-DD），供演示数据与外部导入使用。"""
        with self.lock:
            if rows:
                self.conn.executemany(
                    """INSERT INTO daily (day, direction, proto, bytes, pkts) VALUES (?,?,?,?,?)
                       ON CONFLICT(day, direction, proto) DO UPDATE SET
                         bytes = bytes + excluded.bytes, pkts = pkts + excluded.pkts""",
                    rows,
                )
            if stats:
                self.conn.executemany(
                    """INSERT INTO daily_stats (day, conns, blocked, updated) VALUES (?,?,?,?)
                       ON CONFLICT(day) DO UPDATE SET conns = conns + excluded.conns,
                         blocked = blocked + excluded.blocked, updated = excluded.updated""",
                    [(d, c, b, time.time()) for d, c, b in stats],
                )
            self.conn.commit()

    def add_blocked(self, ev: dict) -> None:
        ts = float(ev.get("ts") or time.time())
        key = (ev.get("src_ip"), int(ev.get("dst_port") or 0), ev.get("proto"))
        direction = ev.get("direction") or "inbound"
        with self.lock:
            row = self.conn.execute(
                """SELECT id FROM blocked
                   WHERE src_ip=? AND dst_port=? AND proto=? AND direction=? AND ts>?
                   ORDER BY ts DESC LIMIT 1""",
                (key[0], key[1], key[2], direction, ts - 60),
            ).fetchone()
            if row:
                self.conn.execute(
                    "UPDATE blocked SET ts=?, hits=hits+1, reason=?, dst_ip=COALESCE(?, dst_ip)"
                    " WHERE id=?",
                    (ts, ev.get("reason"), ev.get("dst_ip"), row["id"]),
                )
            else:
                self.conn.execute(
                    """INSERT INTO blocked
                       (first_ts, ts, proto, src_ip, src_port, dst_ip, dst_port,
                        direction, service, reason, iface, hits)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,1)""",
                    (ts, ts, ev.get("proto"), key[0], int(ev.get("src_port") or 0),
                     ev.get("dst_ip"), key[1], direction,
                     ev.get("service"), ev.get("reason"), ev.get("iface")),
                )
            self.conn.execute(
                """INSERT INTO daily_stats (day, conns, blocked, updated) VALUES (?,0,1,?)
                   ON CONFLICT(day) DO UPDATE SET blocked = blocked + 1,
                                                  updated = excluded.updated""",
                (day_of(ts), time.time()),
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

    def query_blocked(self, since: float, limit: int = 100, query: str = "",
                      proto: str = "all", order: str = "last") -> list[dict]:
        """被拦截记录查询。q 同时匹配 IP、端口、服务名，端口按字符串匹配，
        这样输入 "443" 能同时命中 443 和 4443 这类包含关系。"""
        where = ["ts >= ?"]
        args: list = [since]
        if query:
            like = f"%{query.strip()}%"
            where.append("(src_ip LIKE ? OR dst_ip LIKE ? OR service LIKE ?"
                         " OR CAST(src_port AS TEXT) LIKE ? OR CAST(dst_port AS TEXT) LIKE ?)")
            args.extend([like] * 5)
        if proto in ("tcp", "udp", "icmp"):
            where.append("proto = ?")
            args.append(proto)
        order_sql = {
            "hits": "hits DESC, ts DESC",
            "port": "dst_port ASC, ts DESC",
            "proto": "proto ASC, ts DESC",
        }.get(order, "ts DESC")
        args.append(max(1, min(int(limit), 1000)))
        sql = f"""SELECT * FROM blocked WHERE {' AND '.join(where)}
                  ORDER BY {order_sql} LIMIT ?"""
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
                    scope: str = "all", per_ip: int = 3) -> list[dict]:
        """来源 / 去向排行。除流量与连接数，还带回被访问的服务端口和协议构成，
        这样一眼能看出「这个 IP 连的是 SSH 还是 Web」。"""
        ip_col = "client_ip" if kind == "src" else "server_ip"
        direction = "inbound" if kind == "src" else "outbound"
        sql = f"""SELECT {ip_col} AS ip, server_port AS port, proto,
                         SUM(bytes_in + bytes_out) AS bytes,
                         SUM(bytes_in) AS bytes_in, SUM(bytes_out) AS bytes_out,
                         COUNT(*) AS conns
                  FROM flows WHERE direction = ? AND last_seen >= ?"""
        args: list = [direction, since]
        if scope in ("lan", "wan"):
            sql += " AND scope = ?"
            args.append(scope)
        sql += " GROUP BY ip, server_port, proto"
        with self.lock:
            rows = self.conn.execute(sql, args).fetchall()

        buckets: dict[str, dict] = {}
        for row in rows:
            ip = row["ip"] or ""
            item = buckets.setdefault(ip, {"ip": ip, "bytes": 0, "bytes_in": 0,
                                           "bytes_out": 0, "conns": 0,
                                           "port_hits": {}, "proto_hits": {}})
            item["bytes"] += row["bytes"] or 0
            item["bytes_in"] += row["bytes_in"] or 0
            item["bytes_out"] += row["bytes_out"] or 0
            item["conns"] += row["conns"] or 0
            if row["port"]:
                item["port_hits"][row["port"]] = item["port_hits"].get(row["port"], 0) + (row["conns"] or 0)
            if row["proto"]:
                item["proto_hits"][row["proto"]] = item["proto_hits"].get(row["proto"], 0) + (row["conns"] or 0)

        items = sorted(buckets.values(), key=lambda x: x["bytes"], reverse=True)[:limit]
        total = sum((i["bytes"] or 0) for i in items) or 1
        for item in items:
            ports = sorted(item.pop("port_hits").items(), key=lambda kv: (-kv[1], kv[0]))
            item["port_list"] = [p for p, _ in ports[:per_ip]]
            item["port_rest"] = max(0, len(ports) - per_ip)
            protos = sorted(item.pop("proto_hits").items(), key=lambda kv: (-kv[1], kv[0]))
            item["protos"] = [p for p, _ in protos]
            item["share"] = round((item["bytes"] or 0) / total * 100, 1)
        return items

    def top_blocked(self, since: float, limit: int = 8, per_ip: int = 4) -> list[dict]:
        """被拦截来源排行。按 IP 汇总，同时带回该 IP 被尝试最多的前几个端口，
        避免只显示「N 个端口」这种看不出重点的信息。"""
        with self.lock:
            rows = self.conn.execute(
                """SELECT CASE WHEN direction='outbound' THEN COALESCE(dst_ip,'')
                               ELSE src_ip END AS ip,
                          dst_port AS port, SUM(hits) AS hits, MAX(ts) AS last_ts
                   FROM blocked WHERE ts >= ?
                   GROUP BY ip, dst_port""", (since,)
            ).fetchall()
        buckets: dict[str, dict] = {}
        for row in rows:
            ip = row["ip"] or ""
            item = buckets.setdefault(ip, {"ip": ip, "hits": 0, "last_ts": 0,
                                           "port_counts": []})
            item["hits"] += row["hits"] or 0
            item["last_ts"] = max(item["last_ts"], row["last_ts"] or 0)
            item["port_counts"].append((int(row["port"] or 0), row["hits"] or 0))

        items = sorted(buckets.values(), key=lambda x: x["hits"], reverse=True)[:limit]
        total = sum((i["hits"] or 0) for i in items) or 1
        out = []
        for item in items:
            # 先按被尝试次数降序，次数相同按端口号升序，稳定的「重点端口在前」
            ports = sorted(item.pop("port_counts"), key=lambda p: (-p[1], p[0]))
            item["ports"] = len(ports)
            item["port_list"] = [p for p, _ in ports[:per_ip]]
            item["port_rest"] = max(0, len(ports) - per_ip)
            item["share"] = round((item["hits"] or 0) / total * 100, 1)
            out.append(item)
        return out

    # -------------------------------------------------------------- 日 / 月汇总
    def _normalize_range(self, period: str, start: str, end: str) -> tuple[str, str]:
        """把「按天 / 按月」的起止统一换成 day 的闭区间。"""
        if period == "month":
            first = (date.today() - timedelta(days=cfg.SUMMARY_DAYS)).strftime("%Y-%m")
            s = (start or first)[:7] + "-01"
            m = (end or today())[:7]
            y, mo = int(m[:4]), int(m[5:7])
            nxt = date(y + (mo // 12), mo % 12 + 1, 1)
            e = (nxt - timedelta(days=1)).strftime("%Y-%m-%d")
            return s, e
        s = (start or (date.today() - timedelta(days=cfg.SUMMARY_DAYS)).isoformat())[:10]
        e = (end or today())[:10]
        return s, e

    def summary(self, period: str = "day", start: str = "", end: str = "",
                limit: int = 400) -> list[dict]:
        """按天聚合的归档；按月时把天再折叠一次，口径完全一致。"""
        period = "month" if period == "month" else "day"
        s_day, e_day = self._normalize_range(period, start, end)
        with self.lock:
            rows = self.conn.execute(
                """SELECT day, direction, proto, bytes, pkts FROM daily
                   WHERE day >= ? AND day <= ? ORDER BY day""",
                (s_day, e_day),
            ).fetchall()
            stats = self.conn.execute(
                """SELECT day, conns, blocked FROM daily_stats
                   WHERE day >= ? AND day <= ?""",
                (s_day, e_day),
            ).fetchall()

        buckets: dict[str, dict] = {}

        def bucket(key: str) -> dict:
            item = buckets.get(key)
            if item is None:
                item = {"key": key, "inbound": 0, "outbound": 0, "lan_in": 0, "lan_out": 0,
                        "pkts_in": 0, "pkts_out": 0, "tcp": 0, "udp": 0, "icmp": 0,
                        "other": 0, "conns": 0, "blocked": 0}
                buckets[key] = item
            return item

        for row in rows:
            key = row["day"] if period == "day" else row["day"][:7]
            item = bucket(key)
            direction = row["direction"]
            nbytes = row["bytes"] or 0
            if direction in ("inbound", "outbound"):
                item[direction] += nbytes
                item["pkts_in" if direction == "inbound" else "pkts_out"] += row["pkts"] or 0
                proto = row["proto"] if row["proto"] in ("tcp", "udp", "icmp") else "other"
                item[proto] += nbytes
            elif direction in ("lan_in", "lan_out"):
                item[direction] += nbytes

        for row in stats:
            key = row["day"] if period == "day" else row["day"][:7]
            item = bucket(key)
            item["conns"] += row["conns"] or 0
            item["blocked"] += row["blocked"] or 0

        out = sorted(buckets.values(), key=lambda x: x["key"], reverse=True)
        for item in out:
            item["total"] = item["inbound"] + item["outbound"]
        return out[:max(1, min(int(limit), 400))]

    def summary_totals(self, rows: list[dict]) -> dict:
        keys = ("inbound", "outbound", "lan_in", "lan_out", "pkts_in", "pkts_out",
                "tcp", "udp", "icmp", "other", "conns", "blocked", "total")
        return {k: sum((r.get(k) or 0) for r in rows) for k in keys}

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

    def clear_geo(self, sources=None) -> int:
        """清归属地缓存，返回删除条数；sources 为空表示全部清空。"""
        sources = [s for s in (sources or []) if s]
        with self.lock:
            if sources:
                marks = ",".join("?" * len(sources))
                cur = self.conn.execute(f"DELETE FROM geo WHERE source IN ({marks})", sources)
            else:
                cur = self.conn.execute("DELETE FROM geo")
            self.conn.commit()
        return cur.rowcount or 0

    # ------------------------------------------------------------------ 元数据
    def get_meta(self, key: str, default: str = "") -> str:
        with self.lock:
            row = self.conn.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        return row["v"] if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO meta (k, v) VALUES (?,?) "
                "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, value))
            self.conn.commit()

    # ------------------------------------------------------------------ 维护
    def backfill_daily(self) -> int:
        """从分钟序列回填日汇总：升级到 1.4 后首次启动、或 daily 表为空时执行。"""
        with self.lock:
            if self.conn.execute("SELECT 1 FROM daily LIMIT 1").fetchone():
                return 0
            rows = self.conn.execute(
                "SELECT bucket, direction, proto, bytes, pkts FROM series").fetchall()
            if not rows:
                return 0
            self._add_daily([(r["bucket"], r["direction"], r["proto"],
                              r["bytes"], r["pkts"]) for r in rows])
            for row in self.conn.execute(
                    """SELECT date(first_seen,'unixepoch','localtime') AS d, COUNT(*) AS c
                       FROM flows GROUP BY d""").fetchall():
                if not row["d"]:
                    continue
                self.conn.execute(
                    """INSERT INTO daily_stats (day, conns, blocked, updated) VALUES (?,?,0,?)
                       ON CONFLICT(day) DO UPDATE SET conns = conns + excluded.conns""",
                    (row["d"], row["c"], time.time()))
            for row in self.conn.execute(
                    """SELECT date(ts,'unixepoch','localtime') AS d, SUM(hits) AS n
                       FROM blocked GROUP BY d""").fetchall():
                if not row["d"]:
                    continue
                self.conn.execute(
                    """INSERT INTO daily_stats (day, conns, blocked, updated) VALUES (?,0,?,?)
                       ON CONFLICT(day) DO UPDATE SET blocked = blocked + excluded.blocked""",
                    (row["d"], row["n"] or 0, time.time()))
            self.conn.commit()
            return len(rows)

    def prune(self, now: float | None = None) -> None:
        """滚动清理：明细 48 小时、汇总 90 天、应用账本 7 天，到点即删，磁盘占用恒定。"""
        now = now or time.time()
        detail_cut = now - cfg.DETAIL_HOURS * 3600
        cutoff_day = (date.today() - timedelta(days=cfg.SUMMARY_DAYS)).isoformat()
        app_cutoff_day = (date.today() - timedelta(days=cfg.APP_HISTORY_DAYS - 1)).isoformat()
        with self.lock:
            self.conn.execute("DELETE FROM flows WHERE last_seen < ?", (detail_cut,))
            self.conn.execute("DELETE FROM blocked WHERE ts < ?", (detail_cut,))
            self.conn.execute("DELETE FROM series WHERE bucket < ?", (int(detail_cut),))
            self.conn.execute("DELETE FROM daily WHERE day < ?", (cutoff_day,))
            self.conn.execute("DELETE FROM daily_stats WHERE day < ?", (cutoff_day,))
            self.conn.execute("DELETE FROM app_ledger WHERE day < ?", (app_cutoff_day,))
            self.conn.commit()
            try:
                # 删除后把 WAL 收回主库，避免 wal 文件长期占着空间不释放
                self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass

    def size(self) -> int:
        try:
            return os.path.getsize(self.path)
        except OSError:
            return 0

    def oldest_day(self) -> str:
        with self.lock:
            row = self.conn.execute("SELECT MIN(day) AS d FROM daily").fetchone()
        return (row["d"] if row and row["d"] else "") or ""

    def close(self) -> None:
        with self.lock:
            try:
                self.conn.commit()
                self.conn.close()
            except sqlite3.Error:
                pass

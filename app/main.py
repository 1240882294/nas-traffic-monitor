"""FastAPI 入口：采集线程 + 查询接口 + 静态看板。"""
from __future__ import annotations

import csv
import io
import logging
import os
import time
from contextlib import asynccontextmanager
from datetime import date, datetime, timedelta

from fastapi import FastAPI, Query, Request, Body
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from . import config as cfg
from .flows import PROTO_LABEL, STATUS_LABEL, service_of
from .service import Service

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("trafficmon")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

RANGES = {"15m": 900, "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800}
SCOPES = ("all", "lan", "wan")


@asynccontextmanager
async def lifespan(app: FastAPI):
    service = Service()
    service.start()
    app.state.svc = service
    try:
        yield
    finally:
        service.stop()


app = FastAPI(title="NAS 流量哨兵", version="1.4.4", lifespan=lifespan,
              docs_url="/api/docs", openapi_url="/api/openapi.json")


@app.middleware("http")
async def no_cache(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/api"):
        response.headers["Cache-Control"] = "no-store"
    return response


def svc(request: Request) -> Service:
    return request.app.state.svc


def _start_of_today() -> float:
    now = datetime.now()
    return now.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


def _split(point: dict, scope: str) -> tuple[float, float]:
    """把一条趋势点拆成 (入站, 出站)，按作用域过滤。"""
    inbound = point.get("inbound") or 0
    outbound = point.get("outbound") or 0
    lan_in = point.get("lan_in") or 0
    lan_out = point.get("lan_out") or 0
    if scope == "lan":
        return lan_in, lan_out
    if scope == "wan":
        return max(0.0, inbound - lan_in), max(0.0, outbound - lan_out)
    return inbound, outbound


def _rates(service: Service, scope: str) -> tuple[float, float]:
    """用最近两个 10 秒桶估算实时速率（B/s）。"""
    points = service.table.series(20, max_points=6)
    tail = points[-2:] if len(points) >= 2 else points
    if not tail:
        return 0.0, 0.0
    bin_bytes = out_bytes = 0.0
    for p in tail:
        i, o = _split(p, scope)
        bin_bytes += i
        out_bytes += o
    span = max(10.0, float(len(tail) * 10))
    return bin_bytes / span, out_bytes / span


@app.get("/api/health")
def health(request: Request):
    s = svc(request)
    info = s.sniffer.info()
    ok = info["running"] and not info["error"]
    return JSONResponse(
        status_code=200 if ok else 503,
        content={"ok": ok, "capture": info, "uptime": round(time.time() - s.started_at, 1)},
    )


@app.get("/api/meta")
def meta(request: Request):
    s = svc(request)
    return {
        "node": s.hostname,
        "ifaces": s.ifaces,
        "local_addrs": s.local.interfaces(),
        "started_at": s.started_at,
        "now": time.time(),
        "version": app.version,
        "ranges": list(RANGES.keys()),
        "proto_labels": PROTO_LABEL,
        "status_labels": STATUS_LABEL,
        "geo": s.geo.status(),
        "retention": {
            "detail_hours": cfg.DETAIL_HOURS,
            "summary_days": cfg.SUMMARY_DAYS,
            "app_history_days": cfg.APP_HISTORY_DAYS,
        },
        "app_traffic": {
            "enabled": cfg.APP_TRAFFIC_ENABLED,
            "identity": s.identity.status() if cfg.APP_TRAFFIC_ENABLED else {"enabled": False},
        },
        "storage": {
            "path": s.store.path,
            "size": s.store.size(),
            "oldest": s.store.oldest_day(),
        },
    }


def _with_geo(service: Service, flows=None, blocked=None, tops=()) -> dict[str, dict]:
    """给连接/拦截/排行补上归属地字段。"""
    ips: set[str] = set()
    for f in flows or ():
        ips.add(f.get("client_ip"))
        ips.add(f.get("server_ip"))
    for b in blocked or ():
        ips.add(b.get("src_ip"))
        ips.add(b.get("dst_ip"))
    for group in tops:
        for item in group or ():
            ips.add(item.get("ip"))
    geo = service.geo_map(ips)
    for f in flows or ():
        f["client_geo"] = geo.get(f.get("client_ip") or "") or {}
        f["server_geo"] = geo.get(f.get("server_ip") or "") or {}
    for b in blocked or ():
        # 出站被拒时，值得追溯的是对端而不是本机
        peer = b.get("dst_ip") if b.get("direction") == "outbound" else b.get("src_ip")
        b["peer_ip"] = peer or b.get("src_ip") or ""
        b["geo"] = geo.get(peer or "") or {}
    for group in tops:
        for item in group or ():
            item["geo"] = geo.get(item.get("ip") or "") or {}
    return geo


@app.get("/api/dashboard")
def dashboard(
    request: Request,
    rng: str = Query("15m", alias="range"),
    tab: str = "all",
    proto: str = "all",
    status: str = "all",
    scope: str = "all",
    q: str = "",
    limit: int = 80,
    order: str = "",
):
    s = svc(request)
    s.flush_now()
    now = time.time()
    seconds = RANGES.get(rng, 900)
    since = now - seconds
    day_start = _start_of_today()
    scope = scope if scope in SCOPES else "all"

    window = s.store.totals(since, scope)
    lan_window = s.store.totals(since, "lan")
    today = s.store.totals(day_start, scope)
    rate_in, rate_out = _rates(s, scope)
    info = s.sniffer.info()

    # 趋势图：6 小时内用内存 10 秒桶（更平滑），更长区间回落到数据库分钟桶
    if seconds <= 6 * 3600:
        points = s.table.series(seconds, max_points=150)
    else:
        step = max(300, int(seconds / 120 / 60) * 60)
        points = s.store.series(since, now, step)

    direction = tab if tab in ("inbound", "outbound") else "all"
    order_by = order or ("last" if tab == "all" else "bytes")
    flows = []
    if tab != "blocked":
        flows = s.store.query_flows(since, direction=direction, proto=proto,
                                    status=status, query=q, limit=limit,
                                    order=order_by, scope=scope)

    # 被拦截明细按 DETAIL_HOURS 追溯（默认 48 小时），与顶部时间范围解耦：
    # 切到「被拦截」就是想查这两天的记录，不该被 15 分钟这类区间限制。
    top_since = now - 86400          # TOP 榜固定看最近 24 小时
    detail_since = now - cfg.DETAIL_HOURS * 3600
    # 拦截记录全部来自外网，选择“仅内网”时清空，避免口径矛盾
    blocked_window = 0 if scope == "lan" else s.store.blocked_count(since)
    blocked_day = 0 if scope == "lan" else s.store.blocked_count(now - 86400)
    top_blocked = [] if scope == "lan" else s.store.top_blocked(top_since)
    blocked = (s.store.query_blocked(detail_since, limit=200, query=q,
                                     proto=proto, order=order)
               if tab == "blocked" and scope != "lan" else [])
    top_src = s.store.top_talkers(since, "src", scope=scope)
    top_dst = s.store.top_talkers(since, "dst", scope=scope)
    _with_geo(s, flows=flows, blocked=blocked, tops=(top_src, top_dst, top_blocked))

    return {
        "node": s.hostname,
        "now": now,
        "range": rng,
        "scope": scope,
        "seconds": seconds,
        "summary": {
            "in_bytes": window["inbound"],
            "out_bytes": window["outbound"],
            "lan_bytes": lan_window["inbound"] + lan_window["outbound"],
            "lan_in": lan_window["inbound"],
            "lan_out": lan_window["outbound"],
            "rate_in": rate_in,
            "rate_out": rate_out,
            "active_conns": s.table.active_count(),
            "window_conns": s.store.count_flows(since, direction, proto, status, q, scope),
            "blocked": blocked_window,
            "blocked_24h": blocked_day,
            "today_in": today["inbound"],
            "today_out": today["outbound"],
            "since_start_in": s.table.total_in,
            "since_start_out": s.table.total_out,
        },
        "capture": {
            "ifaces": info["ifaces"],
            "captured": info["captured"],
            "drops": info["drops"],
            "running": info["running"],
            "error": info["error"],
            "uptime": round(now - s.started_at, 1),
            "tracked": s.table.stats()["tracked_flows"],
            "iptables_log": bool(s.logwatch and s.logwatch.available),
        },
        "proto_split": s.store.proto_split(since, scope),
        "series": points,
        "top_src": top_src,
        "top_dst": top_dst,
        "top_blocked": top_blocked,
        "flows": flows,
        "blocked": blocked,
        "geo": s.geo.status(),
        "window": {"since": since, "until": now},
    }


@app.get("/api/flows")
def api_flows(request: Request, rng: str = Query("1h", alias="range"),
              direction: str = "all", proto: str = "all", status: str = "all",
              scope: str = "all", q: str = "", limit: int = 200, order: str = "last"):
    s = svc(request)
    since = time.time() - RANGES.get(rng, 3600)
    flows = s.store.query_flows(since, direction, proto, status, q,
                                limit, order, scope)
    _with_geo(s, flows=flows)
    return {"flows": flows, "geo": s.geo.status()}


@app.get("/api/blocked")
def api_blocked(request: Request, rng: str = Query("24h", alias="range"),
                q: str = "", proto: str = "all", order: str = "last", limit: int = 200):
    s = svc(request)
    # 与界面一致：直接按 DETAIL_HOURS 追溯，rng 仅在用户主动传更短区间时收窄
    span = min(RANGES.get(rng, cfg.DETAIL_HOURS * 3600), cfg.DETAIL_HOURS * 3600)
    since = time.time() - span
    blocked = s.store.query_blocked(since, limit=limit, query=q, proto=proto, order=order)
    _with_geo(s, blocked=blocked)
    return {"blocked": blocked}


@app.get("/api/summary")
def api_summary(request: Request, period: str = "day", start: str = "",
                end: str = "", limit: int = 400):
    """日 / 月汇总。明细只留 48 小时，更早的日期只有这里的总量。"""
    s = svc(request)
    s.flush_now()
    period = "month" if period == "month" else "day"
    rows = s.store.summary(period, start, end, limit)
    detail_from = (datetime.now() - timedelta(hours=cfg.DETAIL_HOURS)).strftime("%Y-%m-%d")
    if period == "day":
        for row in rows:
            row["detail"] = row["key"] >= detail_from
    return {
        "period": period,
        "rows": rows,
        "totals": s.store.summary_totals(rows),
        "retention": {"detail_hours": cfg.DETAIL_HOURS, "summary_days": cfg.SUMMARY_DAYS},
        "detail_from": detail_from,
        "oldest": s.store.oldest_day(),
        "today": datetime.now().strftime("%Y-%m-%d"),
        "now": time.time(),
    }


def _resolve_app(s: Service, ip: str) -> dict:
    """把 IP 解析成应用身份，并带上手动别名标记。"""
    if not cfg.APP_TRAFFIC_ENABLED:
        return {"name": ip, "kind": "unknown", "image": "", "custom": False}
    info = s.identity.resolve(ip)
    alias = s.store.get_alias(ip)
    info["custom"] = bool(alias)
    return info


@app.get("/api/apps")
def api_apps(request: Request, scope: str = "all", days: int = 1):
    """应用流量排行：按本机侧 IP 聚合累计 + 实时速率 + 身份名称。"""
    s = svc(request)
    s.flush_now()
    scope = scope if scope in SCOPES else "all"
    days = max(1, min(int(days), cfg.APP_HISTORY_DAYS))
    since_day = (date.today() - timedelta(days=days - 1)).isoformat()
    rates = s.table.app_rates() if cfg.APP_TRAFFIC_ENABLED else {}
    rows = s.store.app_apps(since_day, "all" if scope == "wan" else scope) if cfg.APP_TRAFFIC_ENABLED else []

    # scope=wan 口径：wan = 全部 - 内网。需要分别取两套数据相减。
    if scope == "wan":
        wan_rows = s.store.app_apps(since_day, "wan")
        rows = wan_rows
    apps = []
    for r in rows:
        ip = r["ip"]
        ident = _resolve_app(s, ip)
        rate = rates.get(ip, {"in": 0.0, "out": 0.0})
        apps.append({
            "ip": ip,
            "name": ident["name"],
            "kind": ident["kind"],
            "image": ident.get("image", ""),
            "custom": ident.get("custom", False),
            "bytes_in": r["bytes_in"],
            "bytes_out": r["bytes_out"],
            "bytes_total": r["bytes_total"],
            "pkts": r["pkts"],
            "peers": r["peers"],
            "last_seen": r["last_seen"],
            "rate_in": rate["in"],
            "rate_out": rate["out"],
        })
    return {
        "apps": apps,
        "days": days,
        "scope": scope,
        "identity": s.identity.status() if cfg.APP_TRAFFIC_ENABLED else {"enabled": False},
        "aliases": s.store.list_aliases() if cfg.APP_TRAFFIC_ENABLED else [],
        "history_days": cfg.APP_HISTORY_DAYS,
        "now": time.time(),
    }


@app.get("/api/app-detail")
def api_app_detail(request: Request, ip: str = "", scope: str = "all",
                   direction: str = "all", days: int = 1, q: str = "", limit: int = 200):
    """某应用的 IP 对明细：对端 + 端口 + 协议 + 方向 + 累计字节。"""
    s = svc(request)
    s.flush_now()
    scope = scope if scope in SCOPES else "all"
    direction = direction if direction in ("inbound", "outbound") else "all"
    days = max(1, min(int(days), cfg.APP_HISTORY_DAYS))
    since_day = (date.today() - timedelta(days=days - 1)).isoformat()
    rows = s.store.app_peers(ip, since_day, "all" if scope == "wan" else scope,
                             limit=limit, direction=direction, q=q) if ip and cfg.APP_TRAFFIC_ENABLED else []
    if scope == "wan":
        rows = s.store.app_peers(ip, since_day, "wan", limit=limit, direction=direction, q=q) if ip else []
    peers = []
    for r in rows:
        peer_ident = _resolve_app(s, r["peer_ip"])
        peers.append({
            "peer_ip": r["peer_ip"],
            "peer_name": peer_ident["name"],
            "peer_kind": peer_ident["kind"],
            "proto": r["proto"],
            "port": r["port"],
            "service": service_of(r["port"]) if r["proto"] != "icmp" else "ICMP",
            "direction": r["direction"],
            "scope": r["scope"],
            "bytes": r["bytes"],
            "pkts": r["pkts"],
            "last_seen": r["last_seen"],
        })
    return {
        "ip": ip,
        "app": _resolve_app(s, ip) if ip else {"name": "", "kind": "unknown"},
        "peers": peers,
        "scope": scope,
        "days": days,
        "now": time.time(),
    }


@app.get("/api/app-history")
def api_app_history(request: Request, ip: str = "", scope: str = "all", days: int = 7):
    """应用流量按自然天的历史，用于 7 天曲线；ip 为空表示全部应用合计。"""
    s = svc(request)
    scope = scope if scope in SCOPES else "all"
    days = max(1, min(int(days), cfg.APP_HISTORY_DAYS))
    since_day = (date.today() - timedelta(days=days - 1)).isoformat()
    rows = s.store.app_history(since_day, "all" if scope == "wan" else scope, ip) if cfg.APP_TRAFFIC_ENABLED else []
    if scope == "wan":
        rows = s.store.app_history(since_day, "wan", ip)
    return {"rows": rows, "ip": ip, "scope": scope, "days": days,
            "history_days": cfg.APP_HISTORY_DAYS}


@app.post("/api/alias")
def api_set_alias(request: Request, payload: dict = Body(...)):
    """设置/修改手动别名。body: {ip, name, note?}"""
    s = svc(request)
    ip = str(payload.get("ip") or "").strip()
    name = str(payload.get("name") or "").strip()
    if not ip or not name:
        return JSONResponse(status_code=400, content={"error": "ip 和 name 不能为空"})
    s.set_alias(ip, name, str(payload.get("note") or ""))
    return {"ok": True, "ip": ip, "name": name}


@app.delete("/api/alias")
def api_delete_alias(request: Request, ip: str = ""):
    s = svc(request)
    s.delete_alias(ip)
    return {"ok": True, "ip": ip}


@app.get("/api/export.csv")
def export_csv(request: Request, rng: str = Query("24h", alias="range"),
               direction: str = "all", tab: str = "all", scope: str = "all",
               period: str = "day", q: str = ""):
    s = svc(request)
    since = time.time() - RANGES.get(rng, 86400)
    buf = io.StringIO()
    buf.write("\ufeff")
    writer = csv.writer(buf)
    if tab == "summary":
        writer.writerow(["日期" if period != "month" else "月份", "入站字节", "出站字节",
                         "合计字节", "内网入", "内网出", "TCP", "UDP", "ICMP",
                         "连接数", "拦截次数"])
        for row in s.store.summary(period, limit=400):
            writer.writerow([row["key"], row["inbound"], row["outbound"], row["total"],
                             row["lan_in"], row["lan_out"], row["tcp"], row["udp"],
                             row["icmp"], row["conns"], row["blocked"]])
    elif tab == "blocked":
        writer.writerow(["最后尝试时间", "首次尝试时间", "次数", "方向", "对端IP", "对端归属地",
                         "对端端口", "本端端口", "协议", "服务", "原因"])
        rows = s.store.query_blocked(time.time() - cfg.DETAIL_HOURS * 3600,
                                     limit=5000, query=q)
        _with_geo(s, blocked=rows)
        for ev in rows:
            outbound = ev.get("direction") == "outbound"
            writer.writerow([
                datetime.fromtimestamp(ev["ts"]).strftime("%Y-%m-%d %H:%M:%S"),
                datetime.fromtimestamp(ev["first_ts"]).strftime("%Y-%m-%d %H:%M:%S"),
                ev["hits"], "出站" if outbound else "入站",
                ev.get("peer_ip") or ev.get("src_ip"),
                (ev.get("geo") or {}).get("label", ""),
                ev["dst_port"] if outbound else ev["src_port"],
                ev["src_port"] if outbound else ev["dst_port"],
                ev["proto"], ev["service"] or "", ev["reason"] or "",
            ])
    else:
        writer.writerow(["方向", "作用域", "客户端IP", "客户端端口", "客户端归属地",
                         "服务端IP", "服务端端口", "服务端归属地",
                         "协议", "服务", "状态", "流入字节", "流出字节", "总字节",
                         "包数", "首次时间", "最后时间", "持续秒"])
        rows = s.store.query_flows(since, direction=direction, limit=5000,
                                   order="last", scope=scope)
        _with_geo(s, flows=rows)
        for f in rows:
            writer.writerow([
                "入站" if f["direction"] == "inbound" else "出站",
                "内网" if f["scope"] == "lan" else "公网",
                f["client_ip"], f["client_port"], (f.get("client_geo") or {}).get("label", ""),
                f["server_ip"], f["server_port"], (f.get("server_geo") or {}).get("label", ""),
                f["proto"].upper(), f["service"] or "", STATUS_LABEL.get(f["status"], f["status"]),
                f["bytes_in"], f["bytes_out"], f["bytes_total"], f["pkts_in"] + f["pkts_out"],
                datetime.fromtimestamp(f["first_seen"]).strftime("%Y-%m-%d %H:%M:%S"),
                datetime.fromtimestamp(f["last_seen"]).strftime("%Y-%m-%d %H:%M:%S"),
                f["duration"],
            ])
    name = f"traffic-{datetime.now().strftime('%Y%m%d-%H%M%S')}.csv"
    return Response(content=buf.getvalue().encode("utf-8"),
                    media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"),
                        headers={"Cache-Control": "no-cache"})


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

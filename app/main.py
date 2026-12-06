"""FastAPI 入口：采集线程 + 查询接口 + 静态看板。"""
from __future__ import annotations

import csv
import io
import logging
import os
import time
from contextlib import asynccontextmanager
from datetime import datetime

from fastapi import FastAPI, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from . import config as cfg
from .flows import PROTO_LABEL, STATUS_LABEL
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


app = FastAPI(title="NAS 流量哨兵", version="1.0.0", lifespan=lifespan,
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
    }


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

    blocked_since = now - max(seconds, 86400)
    # 拦截记录全部来自外网入站，选择“仅内网”时清空，避免口径矛盾
    blocked_window = 0 if scope == "lan" else s.store.blocked_count(since)
    blocked_day = 0 if scope == "lan" else s.store.blocked_count(now - 86400)
    top_blocked = [] if scope == "lan" else s.store.top_blocked(blocked_since)
    blocked = (s.store.query_blocked(blocked_since, limit=120, query=q)
               if tab == "blocked" and scope != "lan" else [])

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
        "top_src": s.store.top_talkers(since, "src", scope=scope),
        "top_dst": s.store.top_talkers(since, "dst", scope=scope),
        "top_blocked": top_blocked,
        "flows": flows,
        "blocked": blocked,
        "window": {"since": since, "until": now},
    }


@app.get("/api/flows")
def api_flows(request: Request, rng: str = Query("1h", alias="range"),
              direction: str = "all", proto: str = "all", status: str = "all",
              scope: str = "all", q: str = "", limit: int = 200, order: str = "last"):
    s = svc(request)
    since = time.time() - RANGES.get(rng, 3600)
    return {"flows": s.store.query_flows(since, direction, proto, status, q,
                                         limit, order, scope)}


@app.get("/api/blocked")
def api_blocked(request: Request, rng: str = Query("24h", alias="range"),
                q: str = "", limit: int = 200):
    s = svc(request)
    since = time.time() - RANGES.get(rng, 86400)
    return {"blocked": s.store.query_blocked(since, limit, q)}


@app.get("/api/export.csv")
def export_csv(request: Request, rng: str = Query("24h", alias="range"),
               direction: str = "all", tab: str = "all", scope: str = "all"):
    s = svc(request)
    since = time.time() - RANGES.get(rng, 86400)
    buf = io.StringIO()
    buf.write("\ufeff")
    writer = csv.writer(buf)
    if tab == "blocked":
        writer.writerow(["最后尝试时间", "首次尝试时间", "次数", "来源IP", "来源端口",
                         "目标端口", "协议", "服务", "原因"])
        for ev in s.store.query_blocked(since, limit=5000):
            writer.writerow([
                datetime.fromtimestamp(ev["ts"]).strftime("%Y-%m-%d %H:%M:%S"),
                datetime.fromtimestamp(ev["first_ts"]).strftime("%Y-%m-%d %H:%M:%S"),
                ev["hits"], ev["src_ip"], ev["src_port"], ev["dst_port"],
                ev["proto"], ev["service"] or "", ev["reason"] or "",
            ])
    else:
        writer.writerow(["方向", "作用域", "客户端IP", "客户端端口", "服务端IP", "服务端端口",
                         "协议", "服务", "状态", "流入字节", "流出字节", "总字节",
                         "包数", "首次时间", "最后时间", "持续秒"])
        for f in s.store.query_flows(since, direction=direction, limit=5000,
                                     order="last", scope=scope):
            writer.writerow([
                "入站" if f["direction"] == "inbound" else "出站",
                "内网" if f["scope"] == "lan" else "公网",
                f["client_ip"], f["client_port"], f["server_ip"], f["server_port"],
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

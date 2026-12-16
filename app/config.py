"""运行配置：全部通过环境变量注入，便于在 docker-compose 中调整。"""
from __future__ import annotations

import ipaddress
import os


def _env(name: str, default: str) -> str:
    v = os.getenv(name)
    return default if v is None or v.strip() == "" else v.strip()


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(_env(name, str(default)))
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    return _env(name, "1" if default else "0").lower() in ("1", "true", "yes", "on")


def _env_list(name: str, default: str) -> list[str]:
    raw = _env(name, default)
    return [x.strip() for x in raw.split(",") if x.strip()]


# ---- 抓包 ----------------------------------------------------------------
# auto = 自动挑选有 IPv4 地址的物理网卡（排除 lo / docker0 / veth）
CAPTURE_IFACES = _env_list("CAPTURE_IFACES", "auto")
SNAP_LEN = _env_int("SNAP_LEN", 2048)
SO_RCVBUF_MB = _env_int("SO_RCVBUF_MB", 16)

# 额外的“本机网络段”（例如宿主机 bridge、VPN 网段），逗号分隔 CIDR
EXTRA_LOCAL_NETS = _env_list("EXTRA_LOCAL_NETS", "")

# 是否忽略组播/广播（mDNS、SSDP 等噪声），默认开启
IGNORE_MULTICAST = _env_bool("IGNORE_MULTICAST", True)

# “仅公网”作用域的判定口径：
#   1 = 按对端 IP 是否是公网可路由地址（推荐）。跨 VLAN / 私有段 / CGNAT /
#       链路本地一律算内网，不再误计入“公网流量”。
#   0 = 旧行为：按“对端是否在本地网段集合里”判定（会把跨网段内网算成公网）。
WAN_PUBLIC_ONLY = _env_bool("WAN_PUBLIC_ONLY", True)

# ---- 判定规则 ------------------------------------------------------------
# SYN 发出后多少秒没有任何回应 -> 判定为“被拦截”
BLOCK_TIMEOUT = _env_float("BLOCK_TIMEOUT", 8.0)
# UDP / ICMP 单向包无回应多久后标记“未响应”
NOREPLY_TIMEOUT = _env_float("NOREPLY_TIMEOUT", 20.0)
# 空闲多久后把连接从内存表清理（TCP / UDP）
FLOW_IDLE_TCP = _env_float("FLOW_IDLE_TCP", 300.0)
FLOW_IDLE_UDP = _env_float("FLOW_IDLE_UDP", 60.0)

# ---- 存储 ----------------------------------------------------------------
# 数据库放在挂载卷里就是持久化；容器重建、镜像升级都不会丢
DB_PATH = _env("DB_PATH", "/data/traffic.db")

# 明细保留小时数：连接记录（IP + 端口）、被拒记录、分钟序列都按这个时长回滚，
# 到点即删，所以“最近 48 小时”可以精确回溯谁在什么时候用了哪个端口。
DETAIL_HOURS = _env_int("DETAIL_HOURS", 48)

# 汇总保留天数：按天/按月归档的流量总量，滚动保留 90 天（约三个月），
# 更早的一天会被自动覆盖，磁盘占用恒定不会一直涨。
SUMMARY_DAYS = _env_int("SUMMARY_DAYS", 90)

# ---- 应用流量账本 ---------------------------------------------------------
# 是否开启按“应用/容器/IP 对”的细粒度流量账本
APP_TRAFFIC_ENABLED = _env_bool("APP_TRAFFIC_ENABLED", True)
# 应用账本保留天数：按自然天滚动，保留今天往前 N 天，第 N+1 天自动覆盖，默认 7 天
APP_HISTORY_DAYS = _env_int("APP_HISTORY_DAYS", 7)
# docker.sock 路径：挂载后自动识别每个容器的 IP→名称；识别不到的可在界面手动改名
DOCKER_SOCKET = _env("DOCKER_SOCKET", "/var/run/docker.sock")
DOCKER_DISCOVERY = _env_bool("DOCKER_DISCOVERY", True)

# 兼容 1.3 及更早版本的 RETENTION_DAYS / BLOCK_RETENTION_DAYS / SERIES_RETENTION_DAYS：
# 旧 .env 不改也能启动，取值折算成小时（最多按 48 小时算的上限不强制）。
if "DETAIL_HOURS" not in os.environ:
    _legacy = _env_int("RETENTION_DAYS", 0)
    if _legacy:
        DETAIL_HOURS = _legacy * 24

# ---- 服务 ----------------------------------------------------------------
HOST = _env("HOST", "0.0.0.0")
PORT = _env_int("PORT", 8787)
NODE_NAME = _env("NODE_NAME", "")  # 留空则用主机名
REFRESH_SECONDS = _env_float("REFRESH_SECONDS", 2.0)

# ---- 可选：iptables 日志 ------------------------------------------------
# 宿主机把 `iptables -j LOG` 的输出写入文件后挂载进来，可精确识别“被防火墙丢弃”的包
IPTABLES_LOG = _env("IPTABLES_LOG", "/var/log/iptables.log")

# ---- IP 归属地 ------------------------------------------------------------
# 总开关；关闭后界面不再显示归属地，也不再产生任何查询
GEO_ENABLED = _env_bool("GEO_ENABLED", True)
# IPv4 归属地库（ip2region.xdb，用户自备）：指定文件或所在目录；留空自动找 /data、/opt/geo
GEO_DB_PATH = _env("GEO_DB_PATH", "")
# IPv6 库缺失时自动下载（约 2.6 MB，写入数据目录，只需一次）；IPv4 库不下载
GEO_AUTO_DOWNLOAD = _env_bool("GEO_AUTO_DOWNLOAD", True)

# zxipv6wry（ZX IPv6 库，约 2.6 MB，覆盖全球 IPv6 国别与国内省市）
GEO_ZXIPV6 = _env_bool("GEO_ZXIPV6", True)
# 手动指定 zxipv6wry.db 文件或目录；留空自动查找 /data、/opt/geo
GEO_ZXIPV6_PATH = _env("GEO_ZXIPV6_PATH", "")
# 自定义 zxipv6wry 下载地址（留空用内置镜像列表）
GEO_ZXIPV6_URL = _env("GEO_ZXIPV6_URL", "")
# 离线库未收录的公网 IP，是否调用在线接口补查（ip-api.com，批量 100 个/次）
GEO_ONLINE = _env_bool("GEO_ONLINE", True)
GEO_ONLINE_TIMEOUT = _env_float("GEO_ONLINE_TIMEOUT", 3.0)

# ---- 演示模式 ------------------------------------------------------------
# 首次启动且数据库为空时写入一批演示数据，方便先看界面；正式使用请保持 0
SEED_DEMO = _env_bool("SEED_DEMO", False)


def extra_nets() -> list[ipaddress._BaseNetwork]:
    nets = []
    for item in EXTRA_LOCAL_NETS:
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            pass
    return nets

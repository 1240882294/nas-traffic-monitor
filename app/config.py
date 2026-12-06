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

# ---- 判定规则 ------------------------------------------------------------
# SYN 发出后多少秒没有任何回应 -> 判定为“被拦截”
BLOCK_TIMEOUT = _env_float("BLOCK_TIMEOUT", 8.0)
# UDP / ICMP 单向包无回应多久后标记“未响应”
NOREPLY_TIMEOUT = _env_float("NOREPLY_TIMEOUT", 20.0)
# 空闲多久后把连接从内存表清理（TCP / UDP）
FLOW_IDLE_TCP = _env_float("FLOW_IDLE_TCP", 300.0)
FLOW_IDLE_UDP = _env_float("FLOW_IDLE_UDP", 60.0)

# ---- 存储 ----------------------------------------------------------------
DB_PATH = _env("DB_PATH", "/data/traffic.db")
RETENTION_DAYS = _env_int("RETENTION_DAYS", 7)
SERIES_RETENTION_DAYS = _env_int("SERIES_RETENTION_DAYS", 30)
BLOCK_RETENTION_DAYS = _env_int("BLOCK_RETENTION_DAYS", 30)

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
# 指定 ip2region xdb 文件（或所在目录）；留空则自动在 /data、/opt/geo 下查找
GEO_DB_PATH = _env("GEO_DB_PATH", "")
# 找不到离线库时自动下载（约 11 MB，写入数据库同目录，只需一次）
GEO_AUTO_DOWNLOAD = _env_bool("GEO_AUTO_DOWNLOAD", True)

# GeoLite2-City（MaxMind，约 50 MB，覆盖 IPv4 + IPv6，国外城市比 ip2region 准）
GEO_GEOLITE2 = _env_bool("GEO_GEOLITE2", True)
# 手动指定 mmdb 文件或目录；留空自动查找 /data、/opt/geo
GEO_GEOLITE2_PATH = _env("GEO_GEOLITE2_PATH", "")
# 自定义 mmdb 下载地址（留空用内置镜像列表）
GEO_GEOLITE2_URL = _env("GEO_GEOLITE2_URL", "")
# 自定义 ip2region 下载地址（留空用内置镜像列表）
GEO_IP2REGION_URL = _env("GEO_IP2REGION_URL", "")
# 国内 IP 是否额外走一次在线核对，进一步纠正省市（默认关闭，离线优先）
GEO_VERIFY_CN = _env_bool("GEO_VERIFY_CN", False)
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

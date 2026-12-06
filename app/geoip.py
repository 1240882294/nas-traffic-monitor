"""IP 归属地解析。

策略（按优先级）：
1. 本机 / 局域网 / 保留地址 —— 直接本地判定，不出网；
2. ip2region 离线库（xdb 格式，单文件约 11 MB，覆盖全球 IPv4）—— 微秒级查询；
3. 离线库缺失或未收录时，可选调用在线接口补查（默认开启，可关）；
4. 所有结果写入 SQLite 缓存并常驻内存，重启后无需重新查询。

离线库获取顺序：GEO_DB_PATH → /data → /opt/geo，缺失时按 GEO_AUTO_DOWNLOAD 自动下载。
"""
from __future__ import annotations

import ipaddress
import json
import logging
import mmap
import os
import queue
import struct
import threading
import time
import urllib.request
from collections import OrderedDict

from . import config as cfg

log = logging.getLogger("trafficmon.geo")

# xdb v3 结构常量
HEADER_LEN = 256
VEC_COLS = 256
VEC_SIZE = 8
IDX_SIZE_V4 = 14   # 4(start) + 4(end) + 2(len) + 4(ptr)
IDX_SIZE_V6 = 38   # 16 + 16 + 2 + 4

DB_NAME_V4 = "ip2region_v4.xdb"
DB_NAME_V6 = "ip2region_v6.xdb"
DB_NAME_LEGACY = "ip2region.xdb"

# 下载镜像，按顺序尝试（国内优先走 jsDelivr / ghproxy）
MIRRORS = (
    "https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb",
    "https://fastly.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb",
    "https://ghfast.top/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
    "https://ghproxy.net/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
    "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
)

MIN_DB_BYTES = 4 * 1024 * 1024

# 常见国家/地区英文名 -> 中文，避免界面上出现 "United States"
COUNTRY_CN = {
    "china": "中国", "united states": "美国", "united states of america": "美国",
    "japan": "日本", "south korea": "韩国", "korea": "韩国", "republic of korea": "韩国",
    "singapore": "新加坡", "hong kong": "中国香港", "taiwan": "中国台湾",
    "macao": "中国澳门", "macau": "中国澳门", "germany": "德国", "france": "法国",
    "united kingdom": "英国", "netherlands": "荷兰", "russia": "俄罗斯",
    "canada": "加拿大", "australia": "澳大利亚", "india": "印度", "brazil": "巴西",
    "vietnam": "越南", "thailand": "泰国", "malaysia": "马来西亚",
    "indonesia": "印度尼西亚", "philippines": "菲律宾", "turkey": "土耳其",
    "italy": "意大利", "spain": "西班牙", "sweden": "瑞典", "switzerland": "瑞士",
    "ireland": "爱尔兰", "poland": "波兰", "ukraine": "乌克兰", "finland": "芬兰",
    "norway": "挪威", "denmark": "丹麦", "belgium": "比利时", "austria": "奥地利",
    "mexico": "墨西哥", "argentina": "阿根廷", "chile": "智利", "south africa": "南非",
    "egypt": "埃及", "united arab emirates": "阿联酋", "israel": "以色列",
    "saudi arabia": "沙特阿拉伯", "new zealand": "新西兰", "romania": "罗马尼亚",
    "czechia": "捷克", "czech republic": "捷克", "portugal": "葡萄牙", "greece": "希腊",
    "hungary": "匈牙利", "bulgaria": "保加利亚", "lithuania": "立陶宛",
    "latvia": "拉脱维亚", "estonia": "爱沙尼亚", "kazakhstan": "哈萨克斯坦",
    "pakistan": "巴基斯坦", "bangladesh": "孟加拉国", "sri lanka": "斯里兰卡",
    "mongolia": "蒙古", "cambodia": "柬埔寨", "myanmar": "缅甸", "nepal": "尼泊尔",
}

# 在线接口（zh-CN）偶尔返回繁体国名，统一转简体
TRAD_FIX = {
    "澳大利亞": "澳大利亚", "美國": "美国", "德國": "德国", "法國": "法国",
    "韓國": "韩国", "俄羅斯": "俄罗斯", "英國": "英国", "荷蘭": "荷兰",
    "義大利": "意大利", "波蘭": "波兰", "泰國": "泰国", "馬來西亞": "马来西亚",
    "印度尼西亞": "印度尼西亚", "菲律賓": "菲律宾", "新西蘭": "新西兰",
    "中國香港": "中国香港", "中國臺灣": "中国台湾", "中國澳門": "中国澳门",
    "香港": "中国香港", "臺灣": "中国台湾", "澳門": "中国澳门",
}

PROV_SUFFIX = ("特别行政区", "维吾尔自治区", "壮族自治区", "回族自治区", "自治区", "省", "市")
EN_PREFIX = ("State of ", "Province of ", "Region of ", "Oblast of ", "Federal State of ")


# --------------------------------------------------------------------- 工具
def _clean(value: str | None) -> str:
    """ip2region 用 '0' 表示未知字段。"""
    if not value:
        return ""
    value = value.strip()
    return "" if value in ("0", "-", "未知") else value


def _short_province(name: str) -> str:
    for suf in PROV_SUFFIX:
        if name.endswith(suf) and len(name) > len(suf):
            return name[: -len(suf)]
    return name


def _is_private(ip: ipaddress._BaseAddress) -> tuple[bool, str]:
    """返回 (是否内网/保留, 标签)。"""
    if ip.is_loopback:
        return True, "本机"
    if ip.is_unspecified:
        return True, "本机"
    if ip.is_link_local:
        return True, "链路本地"
    if ip.is_multicast:
        return True, "组播"
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
        return True, "运营商内网"
    if ip.is_private:
        return True, "局域网"
    if ip.is_reserved:
        return True, "保留地址"
    return False, ""


def _geo(ip: str, label: str, kind: str, source: str, country: str = "",
         province: str = "", city: str = "", isp: str = "") -> dict:
    return {"ip": ip, "label": label, "kind": kind, "source": source,
            "country": country, "province": province, "city": city, "isp": isp}


def _foreign_country(name: str) -> str:
    key = name.strip().lower()
    return COUNTRY_CN.get(key, name.strip())


def _has_cjk(text: str) -> bool:
    return any("\u4e00" <= ch <= "\u9fff" for ch in text)


def _strip_en_prefix(name: str) -> str:
    for prefix in EN_PREFIX:
        if name.startswith(prefix):
            return name[len(prefix):]
    return name


def compose_label(country: str, province: str, city: str, isp: str) -> str:
    """把国家/省/市/运营商拼成界面用的短标签，中英文规则一致。"""
    country = _clean(country)
    country = TRAD_FIX.get(country, country)
    province, city, isp = _clean(province), _clean(city), _clean(isp)

    bits: list[str] = []
    if country in ("中国", "China"):
        country = "中国"
        prov = _short_province(province)
        if prov:
            bits.append(prov)
        city_s = _short_province(city)
        # 省份已是中文时忽略英文城市名，避免 “北京 Beijing” 这类重复
        if city_s and city_s != prov and not (_has_cjk(prov) and not _has_cjk(city_s)):
            bits.append(city_s)
        label = " ".join(bits) or "中国"
    else:
        country_cn = _foreign_country(country) if country else ""
        if country_cn:
            bits.append(country_cn)
        city_s = _short_province(city)
        if city_s and city_s != country:
            bits.append(city_s)
        elif province and province != country:
            # 没有城市时才用州/省兜底，避免出现 "美国 Louisiana Monroe" 这种长标签
            bits.append(_strip_en_prefix(_short_province(province)))
        label = " ".join(bits)

    if isp:
        label = f"{label} · {isp}" if label else isp
    return label


def format_region(ip: str, region: str, layout: str = "v3") -> dict:
    """把 ip2region 的 '国家|省|市|ISP|国家代码' 转成界面用的短标签。"""
    parts = (region or "").split("|")
    if len(parts) < 5:
        return _geo(ip, "", "unknown", "xdb")
    if layout == "v3":
        country, province, city, isp = parts[0], parts[1], parts[2], parts[3]
    else:  # 老版本：国家|区域|省|市|ISP
        country, province, city, isp = parts[0], parts[2], parts[3], parts[4]
    label = compose_label(country, province, city, isp)
    if not label:
        return _geo(ip, "", "unknown", "xdb")
    return _geo(ip, label, "public", "xdb", _clean(country),
                _clean(province), _clean(city), _clean(isp))


# ------------------------------------------------------------------ xdb 读取
class XdbReader:
    """ip2region xdb v2/v3 只读查询器（mmap，线程安全）。"""

    def __init__(self, path: str):
        self.path = path
        self._fh = open(path, "rb")
        try:
            self._mm = mmap.mmap(self._fh.fileno(), 0, access=mmap.ACCESS_READ)
        except Exception:
            self._fh.close()
            raise
        if len(self._mm) < HEADER_LEN + VEC_COLS * VEC_COLS * VEC_SIZE:
            raise ValueError("文件太小，不是有效的 xdb")
        self.version, self.policy, self.created_at = struct.unpack_from("<HHI", self._mm, 0)
        self.ip_version = struct.unpack_from("<H", self._mm, 16)[0] or 4
        self.index_size = IDX_SIZE_V6 if self.ip_version == 6 else IDX_SIZE_V4
        self.ip_bytes = 16 if self.ip_version == 6 else 4
        self.layout = "v3" if self.version >= 3 else "v2"
        if self.version < 2 or self.version > 3:
            raise ValueError(f"不支持的 xdb 版本 {self.version}")

    @property
    def size(self) -> int:
        return len(self._mm)

    def search(self, ip: str) -> str | None:
        try:
            packed = ipaddress.ip_address(ip).packed
        except ValueError:
            return None
        if len(packed) != self.ip_bytes:
            return None
        idx = packed[0] * VEC_COLS * VEC_SIZE + packed[1] * VEC_SIZE
        try:
            s_ptr, e_ptr = struct.unpack_from("<II", self._mm, HEADER_LEN + idx)
        except struct.error:
            return None
        if not s_ptr or not e_ptr:
            return None
        n = self.ip_bytes
        low, high = 0, (e_ptr - s_ptr) // self.index_size
        while low <= high:
            mid = (low + high) >> 1
            ptr = s_ptr + mid * self.index_size
            start = self._mm[ptr:ptr + n]
            end = self._mm[ptr + n:ptr + 2 * n]
            if packed < start:
                high = mid - 1
            elif packed > end:
                low = mid + 1
            else:
                d_len, d_ptr = struct.unpack_from("<HI", self._mm, ptr + 2 * n)
                if not d_len:
                    return None
                return self._mm[d_ptr:d_ptr + d_len].decode("utf-8", "replace")
        return None

    def close(self) -> None:
        try:
            self._mm.close()
        finally:
            self._fh.close()


# --------------------------------------------------------------- 离线库下载
def db_candidates() -> list[str]:
    """按优先级给出可能的离线库路径。"""
    paths: list[str] = []
    custom = cfg.GEO_DB_PATH
    if custom:
        if os.path.isdir(custom):
            paths.extend([os.path.join(custom, DB_NAME_V4), os.path.join(custom, DB_NAME_LEGACY)])
        else:
            paths.append(custom)
    data_dir = os.path.dirname(os.path.abspath(cfg.DB_PATH)) or "/data"
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    paths.extend([
        os.path.join(data_dir, DB_NAME_V4),
        f"/opt/geo/{DB_NAME_V4}",
        os.path.join(here, "data", DB_NAME_V4),
        os.path.join(data_dir, DB_NAME_LEGACY),
        f"/opt/geo/{DB_NAME_LEGACY}",
    ])
    seen, out = set(), []
    for p in paths:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def download_db(dest: str, log_fn=log) -> str | None:
    """从镜像下载离线库到 dest，成功返回路径。"""
    os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
    tmp = dest + ".part"
    for url in MIRRORS:
        try:
            log_fn.info("下载归属地库：%s", url)
            req = urllib.request.Request(url, headers={"User-Agent": "nas-traffic-monitor"})
            with urllib.request.urlopen(req, timeout=60) as resp, open(tmp, "wb") as fh:
                total = 0
                while True:
                    chunk = resp.read(262144)
                    if not chunk:
                        break
                    fh.write(chunk)
                    total += len(chunk)
            if total < MIN_DB_BYTES:
                raise ValueError(f"文件过小（{total} 字节）")
            try:
                probe = XdbReader(tmp)
                probe.close()
            except Exception as exc:
                raise ValueError(f"文件校验失败：{exc}")
            os.replace(tmp, dest)
            log_fn.info("归属地库已就绪：%s（%.1f MB）", dest, total / 1048576)
            return dest
        except Exception as exc:
            log_fn.warning("镜像不可用 %s：%s", url.split("/")[2], exc)
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
    return None


# ------------------------------------------------------------------ 在线补查
IPWHO_URL = ("https://ipwho.is/{ip}?lang=zh-CN"
             "&fields=success,country,region,city,connection.isp")


def _ipapi_batch(ips: list[str], timeout: float) -> list[dict]:
    """主通道：ip-api.com 批量接口，一次最多 100 个 IP（仅 HTTP）。"""
    payload = json.dumps([{"query": ip} for ip in ips]).encode()
    req = urllib.request.Request(
        "http://ip-api.com/batch?lang=zh-CN&fields=status,query,country,regionName,city,isp",
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "nas-traffic-monitor"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    out = []
    for item in data if isinstance(data, list) else []:
        if item.get("status") != "success":
            continue
        country = _clean(item.get("country"))
        province = _clean(item.get("regionName"))
        city = _clean(item.get("city"))
        isp = _clean(item.get("isp"))
        label = compose_label(country, province, city, isp)
        if label:
            out.append(_geo(item.get("query") or "", label, "public", "online",
                            country, province, city, isp))
    return out


def _ipwho_one(ip: str, timeout: float) -> dict | None:
    """备用通道：ipwho.is，HTTPS，逐个查询。"""
    req = urllib.request.Request(
        IPWHO_URL.format(ip=ip),
        headers={"User-Agent": "nas-traffic-monitor", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    if not isinstance(data, dict) or not data.get("success", True):
        return None
    conn = data.get("connection") or {}
    country = _clean(data.get("country"))
    province = _clean(data.get("region"))
    city = _clean(data.get("city"))
    isp = _clean(conn.get("isp"))
    label = compose_label(country, province, city, isp)
    if not label:
        return None
    return _geo(ip, label, "public", "online", country, province, city, isp)


def _online_batch(ips: list[str], timeout: float) -> list[dict]:
    """先试批量接口，失败（例如只放行 HTTPS）再逐个走备用通道。"""
    try:
        items = _ipapi_batch(ips, timeout)
        if items:
            return items
    except Exception as exc:
        log.debug("ip-api 批量查询失败：%s", exc)
    out = []
    for ip in ips[:8]:
        try:
            item = _ipwho_one(ip, timeout)
        except Exception as exc:
            log.debug("ipwho 查询失败 %s：%s", ip, exc)
            break
        if item:
            out.append(item)
    return out


# ---------------------------------------------------------------- 解析器主体
class GeoResolver:
    def __init__(self, on_result=None) -> None:
        self.enabled = cfg.GEO_ENABLED
        self._lock = threading.RLock()
        self._mem: OrderedDict[str, dict] = OrderedDict()
        self._neg: dict[str, float] = {}
        self._db: XdbReader | None = None
        self._db_path = ""
        self._db_err = ""
        self._queue: queue.Queue[str] = queue.Queue(maxsize=1024)
        self._workers: list[threading.Thread] = []
        self._on_result = on_result
        self._rate: list[float] = []
        self._downloading = False
        self._started = False

    # ---------------------------------------------------------------- 生命周期
    def start(self) -> None:
        if not self.enabled or self._started:
            return
        self._started = True
        if not self._load_db() and cfg.GEO_AUTO_DOWNLOAD:
            t = threading.Thread(target=self._download_worker, name="geo-download", daemon=True)
            t.start()
        if cfg.GEO_ONLINE:
            for i in range(2):
                t = threading.Thread(target=self._online_worker, name=f"geo-online-{i}", daemon=True)
                t.start()
                self._workers.append(t)

    def _download_worker(self) -> None:
        self._downloading = True
        try:
            for path in db_candidates():
                if os.path.exists(path):
                    continue
                # 只往可写目录里下载：优先 /data，其次 /opt/geo
                if not os.access(os.path.dirname(path) or ".", os.W_OK):
                    continue
                if download_db(path):
                    self._load_db()
                    return
                self._db_err = "下载失败，可手动放置 xdb 到 /data"
                return
        finally:
            self._downloading = False

    def _load_db(self) -> bool:
        for path in db_candidates():
            if not os.path.isfile(path):
                continue
            try:
                self._db = XdbReader(path)
                self._db_path = path
                self._db_err = ""
                log.info("归属地库已加载：%s（ip2region v%d, IPv%d, %.1f MB）",
                         path, self._db.version, self._db.ip_version, self._db.size / 1048576)
                return True
            except Exception as exc:
                self._db_err = f"{os.path.basename(path)}：{exc}"
                log.warning("归属地库不可用 %s：%s", path, exc)
        return False

    def stop(self) -> None:
        for _ in self._workers:
            try:
                self._queue.put_nowait("")
            except queue.Full:
                pass
        if self._db:
            try:
                self._db.close()
            except Exception:
                pass

    # ---------------------------------------------------------------- 查询
    def _remember(self, item: dict) -> None:
        with self._lock:
            self._mem[item["ip"]] = item
            self._mem.move_to_end(item["ip"])
            while len(self._mem) > 20000:
                self._mem.popitem(last=False)

    def remember(self, item: dict) -> None:
        self._remember(item)

    def get_many(self, ips) -> dict[str, dict]:
        out: dict[str, dict] = {}
        for ip in ips:
            with self._lock:
                hit = self._mem.get(ip)
            if hit:
                out[ip] = hit
        return out

    def lookup(self, ip: str) -> dict:
        """单次同步查询：内网判定 + 离线库；未收录返回 unknown，并排队在线补查。"""
        ip = (ip or "").strip()
        if not ip:
            return _geo("", "", "unknown", "none")
        with self._lock:
            hit = self._mem.get(ip)
        if hit:
            return hit

        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return _geo(ip, "", "unknown", "none")

        private, tag = _is_private(addr)
        if private:
            item = _geo(ip, tag, "private", "local")
            self._remember(item)
            return item

        if self._db is not None:
            region = self._db.search(ip)
            if region:
                item = format_region(ip, region, self._db.layout)
                if item["label"]:
                    self._remember(item)
                    return item

        self._queue_online(ip)
        return _geo(ip, "", "unknown", "pending")

    def resolve_many(self, ips) -> dict[str, dict]:
        out: dict[str, dict] = {}
        for ip in ips:
            item = self.lookup(ip)
            if item["kind"] != "unknown":
                out[ip] = item
        return out

    def _queue_online(self, ip: str) -> None:
        if not cfg.GEO_ONLINE:
            return
        now = time.time()
        with self._lock:
            if self._neg.get(ip, 0) > now:
                return
            self._neg[ip] = now + 900
        try:
            self._queue.put_nowait(ip)
        except queue.Full:
            pass

    # ---------------------------------------------------------------- 在线线程
    def _allow(self, limit: int = 12, window: float = 60.0) -> bool:
        now = time.time()
        self._rate = [t for t in self._rate if now - t < window]
        if len(self._rate) >= limit:
            return False
        self._rate.append(now)
        return True

    def _online_worker(self) -> None:
        while True:
            try:
                first = self._queue.get(timeout=1.0)
            except queue.Empty:
                continue
            if not first:
                return
            batch = [first]
            while len(batch) < 100:
                try:
                    nxt = self._queue.get_nowait()
                except queue.Empty:
                    break
                if not nxt:
                    return
                batch.append(nxt)
            if not self._allow():
                time.sleep(2.0)
                continue
            try:
                items = _online_batch(batch, cfg.GEO_ONLINE_TIMEOUT)
            except Exception as exc:
                log.debug("在线归属地查询失败：%s", exc)
                continue
            for item in items:
                if not item.get("label"):
                    continue
                self._remember(item)
                if self._on_result:
                    try:
                        self._on_result(item)
                    except Exception:
                        pass

    # ---------------------------------------------------------------- 状态
    def status(self) -> dict:
        db = self._db
        created = ""
        if db and db.created_at:
            created = time.strftime("%Y-%m-%d", time.localtime(db.created_at))
        return {
            "enabled": self.enabled,
            "ready": db is not None,
            "db": f"ip2region v{db.version} · IPv{db.ip_version}" if db else "",
            "path": self._db_path,
            "created": created,
            "size": db.size if db else 0,
            "online": bool(cfg.GEO_ONLINE),
            "downloading": self._downloading,
            "cached": len(self._mem),
            "error": self._db_err,
        }

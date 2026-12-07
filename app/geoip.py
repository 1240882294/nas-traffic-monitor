"""IP 归属地解析。

数据源（与 Lucky「IP 地址库」模块中的同名库一致）：
1. ip2region.xdb —— IPv4 **主库**，用户自备的离线库，优先使用；
2. ip2region_v4.xdb —— IPv4 **兜底库**，镜像内置 / 自动下载的官方库，
   主库没收录的 IP 再查它；
3. zxipv6wry.db —— IPv6，ZX 公网 IPv6 库，国家/地区 + 国内省市 + 运营商；
4. 以上都没收录时，可选在线补查（默认开启，可关）。

查询策略：
- 内网 / 保留地址本地判定，不出网；
- IPv4 先查主库、查不到再查兜底库；IPv6 走 zxipv6wry；
- 结果写入 SQLite 缓存并常驻内存，重启后无需重新查询；离线库文件变了
  （换库 / 更新）会自动清掉由离线库产生的旧缓存，避免标签停在旧数据上。

离线库查找顺序：
- 主库：GEO_DB_PATH → <数据目录>/ip2region.xdb → /opt/geo/ip2region.xdb
- 兜底库：GEO_FALLBACK_DB_PATH → <数据目录>/ip2region_v4.xdb → /opt/geo/ip2region_v4.xdb
缺失时按 GEO_AUTO_DOWNLOAD 自动下载兜底库。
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

DB_NAME_PRIMARY = "ip2region.xdb"    # 自备主库（优先）
DB_NAME_V4 = "ip2region_v4.xdb"      # 官方兜底库（镜像内置 / 自动下载）
DB_NAME_V6 = "ip2region_v6.xdb"
DB_NAME_LEGACY = DB_NAME_PRIMARY     # 兼容旧代码里的名字
DB_NAME_ZXIPV6 = "zxipv6wry.db"

# ip2region 下载镜像，按顺序尝试（国内优先走 jsDelivr / ghproxy）
MIRRORS = (
    "https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb",
    "https://fastly.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb",
    "https://ghfast.top/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
    "https://ghproxy.net/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
    "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
)

# zxipv6wry.db 由 xjx79/ipv6wry.db 每日跟随 ZX 官网更新（约 2.6 MB）
ZXIPV6_MIRRORS = (
    "https://cdn.jsdelivr.net/gh/xjx79/ipv6wry.db@master/ipv6wry.db",
    "https://fastly.jsdelivr.net/gh/xjx79/ipv6wry.db@master/ipv6wry.db",
    "https://gh-proxy.com/https://raw.githubusercontent.com/xjx79/ipv6wry.db/master/ipv6wry.db",
    "https://ghfast.top/https://raw.githubusercontent.com/xjx79/ipv6wry.db/master/ipv6wry.db",
    "https://raw.githubusercontent.com/xjx79/ipv6wry.db/master/ipv6wry.db",
)

MIN_DB_BYTES = 4 * 1024 * 1024
MIN_ZX_BYTES = 256 * 1024

# RFC 5737 / 2544 等文档与测试网段：不影响真实流量，单独标注避免误判成某个国家
RESERVED_NETS = (
    (ipaddress.ip_network("192.0.2.0/24"), "文档地址"),
    (ipaddress.ip_network("198.51.100.0/24"), "文档地址"),
    (ipaddress.ip_network("203.0.113.0/24"), "文档地址"),
    (ipaddress.ip_network("198.18.0.0/15"), "基准测试"),
    (ipaddress.ip_network("192.0.0.0/24"), "保留地址"),
    (ipaddress.ip_network("240.0.0.0/4"), "保留地址"),
    (ipaddress.ip_network("2001:db8::/32"), "文档地址"),
)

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
    for net, tag in RESERVED_NETS:
        if ip.version == net.version and ip in net:
            return True, tag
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


# --------------------------------------------------------------- IPv6 库读取
def split_location(loc: str) -> tuple[str, str, str]:
    """zxipv6wry 的定位字段用制表符分隔：国家 / 省 / 市。"""
    raw = (loc or "").replace("|", "\t")
    parts = [p.strip() for p in raw.split("\t") if p.strip()]
    if not parts:
        return "", "", ""
    return parts[0], (parts[1] if len(parts) > 1 else ""), (parts[2] if len(parts) > 2 else "")


def format_zxipv6(ip: str, loc: str, isp: str) -> dict:
    """把 zxipv6wry 的「定位 / 运营商」转成界面用的短标签。"""
    country, province, city = split_location(loc)
    if not country:
        return _geo(ip, "", "unknown", "zxipv6")
    label = compose_label(country, province, city, isp)
    if not label:
        return _geo(ip, "", "unknown", "zxipv6")
    return _geo(ip, label, "public", "zxipv6", country, province, city, isp)


class Zxipv6Reader:
    """ZX IPv6 库（zxipv6wry.db，IPDB 格式）只读查询器。

    文件结构：32 字节文件头 + 记录区 + 索引区。
    - 头 0..3    "IPDB"
    - 头 4..5    版本号（1 = 每条记录 2 个字段）
    - 头 6       偏移宽度（3 字节）
    - 头 7       IP 宽度（8 = 取 IPv6 前 64 位建索引）
    - 头 8..15   记录数
    - 头 16..23  索引区起始偏移
    - 头 24      地址字段数（版本 2 起）
    索引项：8 字节前缀 + N 字节小端偏移。
    记录：连续 N 个以 \0 结尾的 UTF-8 字符串，0x02 开头表示重定向。
    """

    def __init__(self, path: str):
        self.path = path
        self._fh = open(path, "rb")
        try:
            self._mm = mmap.mmap(self._fh.fileno(), 0, access=mmap.ACCESS_READ)
        except Exception:
            self._fh.close()
            raise
        mm = self._mm
        if len(mm) < 32 or mm[0:4] != b"IPDB":
            self.close()
            raise ValueError("文件头不是 IPDB")
        self.version = struct.unpack_from("<H", mm, 4)[0]
        self.off_len = mm[6]
        self.ip_len = mm[7]
        if self.ip_len != 8:
            self.close()
            raise ValueError(f"不支持的 IP 宽度 {self.ip_len}（需 IPv6 库）")
        if not 1 <= self.off_len <= 8:
            self.close()
            raise ValueError(f"无效的偏移宽度 {self.off_len}")
        self.count = struct.unpack_from("<Q", mm, 8)[0]
        self.base = struct.unpack_from("<Q", mm, 16)[0]
        self.seg_len = mm[24] if self.version != 1 else 2
        self.index_size = 8 + self.off_len
        real = (len(mm) - self.base) // self.index_size if len(mm) > self.base else 0
        if real < self.count:
            self.count = real
        if self.count <= 0:
            self.close()
            raise ValueError("索引区为空")
        self.created_at = self._parse_created()

    @property
    def size(self) -> int:
        return len(self._mm)

    def _index(self, i: int) -> tuple[int, int]:
        pos = self.base + i * self.index_size
        ip = struct.unpack_from("<Q", self._mm, pos)[0]
        off = int.from_bytes(self._mm[pos + 8:pos + 8 + self.off_len], "little")
        return ip, off

    def _cstring(self, start: int) -> tuple[str, int]:
        end = self._mm.find(b"\x00", start)
        if end < 0:
            return "", len(self._mm)
        return self._mm[start:end].decode("utf-8", "replace"), end + 1

    def _read_record(self, pos: int) -> tuple[str, str]:
        out: list[str] = []
        for _ in range(self.seg_len):
            if pos >= len(self._mm):
                break
            typ = self._mm[pos]
            if typ == 2:  # 重定向：3 字节小端偏移
                target = int.from_bytes(self._mm[pos + 1:pos + 4], "little")
                text, _ = self._cstring(target)
                out.append(text)
                pos += 4
            elif typ == 1:  # 已废弃，跳过标志位
                text, pos = self._cstring(pos + 1)
                out.append(text)
            else:
                text, pos = self._cstring(pos)
                out.append(text)
        while len(out) < 2:
            out.append("")
        return out[0], out[1]

    def _parse_created(self) -> int:
        """版本记录里带 'ZX公网IPv6库 20210511版'，取出日期。"""
        try:
            loc, isp = self._read_record(self._index(self.count - 1)[1])
        except Exception:
            return 0
        run = ""
        for ch in f"{loc} {isp}":
            if ch.isdigit():
                run += ch
                if len(run) == 8:
                    try:
                        return int(time.mktime(time.strptime(run, "%Y%m%d")))
                    except Exception:
                        run = ""
            else:
                run = ""
        return 0

    def search(self, ip: str) -> tuple[str, str] | None:
        """返回 (定位, 运营商)；IPv6 只比较前 64 位。"""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version != 6:
            return None
        needle = int(addr) >> 64
        lo, hi = 0, self.count - 1
        if needle < self._index(0)[0]:
            return None
        if needle >= self._index(hi)[0]:
            return self._read_record(self._index(hi)[1])
        while lo + 1 < hi:
            mid = (lo + hi) >> 1
            if self._index(mid)[0] <= needle:
                lo = mid
            else:
                hi = mid
        return self._read_record(self._index(lo)[1])

    def close(self) -> None:
        try:
            self._mm.close()
        finally:
            self._fh.close()


# --------------------------------------------------------------- 离线库路径
def _dedupe(paths: list[str]) -> list[str]:
    seen, out = set(), []
    for p in paths:
        if p and p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _data_dir() -> str:
    return os.path.dirname(os.path.abspath(cfg.DB_PATH)) or "/data"


def _here() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def primary_candidates() -> list[str]:
    """IPv4 主库（自备库，优先使用）的候选路径。"""
    paths: list[str] = []
    custom = cfg.GEO_DB_PATH
    if custom:
        paths.append(os.path.join(custom, DB_NAME_PRIMARY) if os.path.isdir(custom) else custom)
    data_dir, here = _data_dir(), _here()
    paths.extend([
        os.path.join(data_dir, DB_NAME_PRIMARY),
        f"/opt/geo/{DB_NAME_PRIMARY}",
        os.path.join(here, "data", DB_NAME_PRIMARY),
    ])
    return _dedupe(paths)


def db_candidates() -> list[str]:
    """IPv4 兜底库（主库没收录时使用）的候选路径。"""
    paths: list[str] = []
    custom = cfg.GEO_FALLBACK_DB_PATH
    if custom:
        paths.append(os.path.join(custom, DB_NAME_V4) if os.path.isdir(custom) else custom)
    data_dir, here = _data_dir(), _here()
    paths.extend([
        os.path.join(data_dir, DB_NAME_V4),
        f"/opt/geo/{DB_NAME_V4}",
        os.path.join(here, "data", DB_NAME_V4),
    ])
    return _dedupe(paths)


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


def zx_candidates() -> list[str]:
    """zxipv6wry.db 的可能路径。"""
    paths: list[str] = []
    custom = cfg.GEO_ZXIPV6_PATH
    if custom:
        if os.path.isdir(custom):
            paths.append(os.path.join(custom, DB_NAME_ZXIPV6))
        else:
            paths.append(custom)
    data_dir = os.path.dirname(os.path.abspath(cfg.DB_PATH)) or "/data"
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    paths.extend([
        os.path.join(data_dir, DB_NAME_ZXIPV6),
        f"/opt/geo/{DB_NAME_ZXIPV6}",
        os.path.join(here, "data", DB_NAME_ZXIPV6),
    ])
    seen, out = set(), []
    for p in paths:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _mirror_list(url: str, defaults: tuple[str, ...]) -> tuple[str, ...]:
    if url:
        return (url,) + tuple(u for u in defaults if u != url)
    return defaults


def download_zxipv6(dest: str, log_fn=log) -> str | None:
    """下载 zxipv6wry.db（约 2.6 MB），成功返回路径。"""
    os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
    tmp = dest + ".part"
    for url in _mirror_list(cfg.GEO_ZXIPV6_URL, ZXIPV6_MIRRORS):
        try:
            log_fn.info("下载 IPv6 归属地库：%s", url)
            req = urllib.request.Request(url, headers={"User-Agent": "nas-traffic-monitor"})
            with urllib.request.urlopen(req, timeout=90) as resp, open(tmp, "wb") as fh:
                total = 0
                while True:
                    chunk = resp.read(262144)
                    if not chunk:
                        break
                    fh.write(chunk)
                    total += len(chunk)
            if total < MIN_ZX_BYTES:
                raise ValueError(f"文件过小（{total} 字节）")
            probe = Zxipv6Reader(tmp)
            probe.close()
            os.replace(tmp, dest)
            log_fn.info("IPv6 归属地库已就绪：%s（%.1f MB）", dest, total / 1048576)
            return dest
        except Exception as exc:
            log_fn.warning("IPv6 库镜像不可用 %s：%s",
                           url.split("/")[2] if "://" in url else url, exc)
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
        self._primary: XdbReader | None = None   # 自备主库，优先
        self._db: XdbReader | None = None        # 官方兜底库
        self._zx: Zxipv6Reader | None = None
        self._primary_path = ""
        self._db_path = ""
        self._zx_path = ""
        self._db_err = ""
        self._queue: queue.Queue[str] = queue.Queue(maxsize=1024)
        self._workers: list[threading.Thread] = []
        self._on_result = on_result
        self._rate: list[float] = []
        self._downloading = 0
        self._started = False

    # ---------------------------------------------------------------- 生命周期
    def start(self) -> None:
        if not self.enabled or self._started:
            return
        self._started = True
        self._load_db()
        missing = self._db is None or (cfg.GEO_ZXIPV6 and self._zx is None)
        if missing and cfg.GEO_AUTO_DOWNLOAD:
            t = threading.Thread(target=self._download_worker, name="geo-download", daemon=True)
            t.start()
        if cfg.GEO_ONLINE:
            for i in range(2):
                t = threading.Thread(target=self._online_worker, name=f"geo-online-{i}", daemon=True)
                t.start()
                self._workers.append(t)

    def _download_worker(self) -> None:
        self._downloading += 1
        try:
            if self._db is None:
                for path in db_candidates():
                    if os.path.exists(path):
                        continue
                    if not os.access(os.path.dirname(path) or ".", os.W_OK):
                        continue
                    if download_db(path):
                        self._load_xdb(path)
                        break
                    self._db_err = "ip2region 下载失败，可手动放置 xdb 到 /data"
                    break
            if self._zx is None and cfg.GEO_ZXIPV6:
                for path in zx_candidates():
                    if os.path.exists(path):
                        continue
                    if not os.access(os.path.dirname(path) or ".", os.W_OK):
                        continue
                    if download_zxipv6(path):
                        self._load_zx(path)
                        break
                    if not self._db_err:
                        self._db_err = "IPv6 库下载失败，可手动放置 zxipv6wry.db 到 /data"
                    break
        finally:
            self._downloading = max(0, self._downloading - 1)

    def _load_xdb(self, path: str, primary: bool = False) -> bool:
        role = "主库" if primary else "兜底库"
        try:
            reader = XdbReader(path)
        except Exception as exc:
            self._db_err = f"{os.path.basename(path)}：{exc}"
            log.warning("%s不可用 %s：%s", role, path, exc)
            return False
        if reader.ip_version != 4:
            reader.close()
            self._db_err = f"{os.path.basename(path)}：不是 IPv4 库（IPv{reader.ip_version}）"
            log.warning("%s不是 IPv4 库，已跳过：%s", role, path)
            return False
        # 同一个文件既当主库又当兜底没有意义，只保留主库那一份
        other_path = self._db_path if primary else self._primary_path
        if other_path and os.path.abspath(other_path) == os.path.abspath(path):
            return True
        if primary:
            old, self._primary, self._primary_path = self._primary, reader, path
        else:
            old, self._db, self._db_path = self._db, reader, path
        if old is not None:
            try:
                old.close()
            except Exception:
                pass
        created = time.strftime("%Y-%m-%d", time.localtime(reader.created_at)) if reader.created_at else ""
        log.info("ip2region %s 已加载：%s（v%d, %s, %.1f MB）",
                 role, path, reader.version, created or "日期未知", reader.size / 1048576)
        return True

    def _load_zx(self, path: str) -> bool:
        if not cfg.GEO_ZXIPV6:
            return False
        try:
            reader = Zxipv6Reader(path)
        except Exception as exc:
            self._db_err = f"{os.path.basename(path)}：{exc}"
            log.warning("IPv6 归属地库不可用 %s：%s", path, exc)
            return False
        old, self._zx = self._zx, reader
        self._zx_path = path
        if old is not None:
            try:
                old.close()
            except Exception:
                pass
        created = ""
        if reader.created_at:
            created = time.strftime("%Y-%m-%d", time.localtime(reader.created_at))
        log.info("zxipv6wry 已加载：%s（%d 条, %s, %.1f MB）",
                 path, reader.count, created or "日期未知", reader.size / 1048576)
        return True

    def _load_db(self) -> bool:
        if self._primary is None:
            for path in primary_candidates():
                if os.path.isfile(path) and self._load_xdb(path, primary=True):
                    break
        if self._db is None:
            for path in db_candidates():
                if os.path.isfile(path) and self._load_xdb(path):
                    break
        if self._zx is None and cfg.GEO_ZXIPV6:
            for path in zx_candidates():
                if os.path.isfile(path) and self._load_zx(path):
                    break
        return self._primary is not None or self._db is not None or self._zx is not None

    def stop(self) -> None:
        for _ in self._workers:
            try:
                self._queue.put_nowait("")
            except queue.Full:
                pass
        for reader in (self._primary, self._db, self._zx):
            if reader:
                try:
                    reader.close()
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

        if addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped

        private, tag = _is_private(addr)
        if private:
            item = _geo(ip, tag, "private", "local")
            self._remember(item)
            return item

        item = self._offline_lookup(ip)
        if item is not None:
            self._remember(item)
            return item

        self._queue_online(ip)
        return _geo(ip, "", "unknown", "pending")

    def _offline_lookup(self, ip: str) -> dict | None:
        """按协议版本分工：IPv4 查 ip2region，IPv6 查 zxipv6wry。"""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None

        # IPv4-mapped IPv6（::ffff:1.2.3.4）按 IPv4 处理
        if addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped

        probe = str(addr)
        if addr.version == 6:
            if self._zx is not None:
                part = self._zx.search(probe)
                if part:
                    got = format_zxipv6(ip, part[0], part[1])
                    if got["label"]:
                        return got
            return None

        # IPv4：先查自备主库，没收录再查官方兜底库
        for reader in (self._primary, self._db):
            if reader is None:
                continue
            region = reader.search(probe)
            if region:
                got = format_region(ip, region, reader.layout)
                if got["label"]:
                    return got
        return None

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
    def signature(self) -> str:
        """离线库指纹（文件名 + 大小 + 修改时间），用于判断是否需要清理旧缓存。"""
        bits: list[str] = []
        for path, reader in ((self._primary_path, self._primary), (self._db_path, self._db)):
            if reader is None or not path:
                continue
            try:
                st = os.stat(path)
            except OSError:
                continue
            bits.append(f"{os.path.basename(path)}:{st.st_size}:{int(st.st_mtime)}")
        return "|".join(bits)

    def paths(self) -> dict[str, str]:
        return {"primary": self._primary_path, "fallback": self._db_path, "zxipv6": self._zx_path}

    def status(self) -> dict:
        sources: list[dict] = []
        created = ""
        total = 0
        parts: list[str] = []

        def add(name: str, role: str, path: str, reader) -> None:
            nonlocal created, total
            r_created = ""
            if reader.created_at:
                r_created = time.strftime("%Y-%m-%d", time.localtime(reader.created_at))
                created = max(created, r_created)
            total += reader.size
            item = {"name": name, "role": role, "path": path,
                    "size": reader.size, "created": r_created}
            if role:
                word = {"primary": "自备库，优先", "fallback": "官方库，兜底"}.get(role, "")
                item["note"] = f"{word} · xdb v{getattr(reader, 'version', '?')}" if word else ""
            sources.append(item)

        v4_roles: list[str] = []
        primary_created = ""
        if self._primary is not None:
            add("ip2region", "primary", self._primary_path, self._primary)
            primary_created = sources[-1]["created"]
            v4_roles.append("主库")
        if self._db is not None:
            add("ip2region", "fallback", self._db_path, self._db)
            v4_roles.append("兜底")
        if v4_roles:
            parts.append(f"ip2region {'+'.join(v4_roles)}")
        if self._zx is not None:
            add("zxipv6", "", self._zx_path, self._zx)
            parts.append("ZX IPv6")
        return {
            "enabled": self.enabled,
            "ready": bool(sources),
            "db": " + ".join(parts),
            "primary": self._primary_path,
            "fallback": self._db_path,
            "path": self._primary_path or self._db_path or self._zx_path,
            "created": primary_created or created,
            "size": total,
            "sources": sources,
            "online": bool(cfg.GEO_ONLINE),
            "downloading": self._downloading > 0,
            "cached": len(self._mem),
            "error": self._db_err,
        }

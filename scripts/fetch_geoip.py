#!/usr/bin/env python3
"""下载离线归属地库（ip2region + GeoLite2）。

容器镜像构建时会自动调用；也可以在内网机器上手动执行，然后把生成的
ip2region_v4.xdb / GeoLite2-City.mmdb 放进 /data 目录（compose 的挂载卷），
无需容器联网。

用法：
    python3 scripts/fetch_geoip.py                  # 两个库都下，保存到 /opt/geo
    python3 scripts/fetch_geoip.py --all --dir ./data
    python3 scripts/fetch_geoip.py --lib ip2region  # 只下 ip2region（约 11 MB）
    python3 scripts/fetch_geoip.py --lib geolite2   # 只下 GeoLite2（约 50 MB）
    python3 scripts/fetch_geoip.py --force          # 已存在也重新下载（用于更新）

两个库的作用：
    ip2region  国内省市 + 运营商，中文，体积小
    GeoLite2   国外城市 + IPv6，MaxMind 官方数据，约 50 MB
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.geoip import (  # noqa: E402
    DB_NAME_GEOLITE,
    DB_NAME_V4,
    MIN_DB_BYTES,
    MIN_MMDB_BYTES,
    download_db,
    download_mmdb,
)


def _exists(path: str, min_bytes: int) -> bool:
    return os.path.isfile(path) and os.path.getsize(path) >= min_bytes


def main() -> int:
    ap = argparse.ArgumentParser(description="下载离线归属地库")
    ap.add_argument("--dir", default="/opt/geo", help="保存目录（默认 /opt/geo）")
    ap.add_argument("--lib", choices=["all", "ip2region", "geolite2"], default="all",
                    help="要下载的库，默认 all")
    ap.add_argument("--force", action="store_true", help="已存在也重新下载（更新数据）")
    args = ap.parse_args()

    os.makedirs(args.dir, exist_ok=True)
    targets = ["ip2region", "geolite2"] if args.lib == "all" else [args.lib]
    ok = 0

    if "ip2region" in targets:
        dest = os.path.join(args.dir, DB_NAME_V4)
        if _exists(dest, MIN_DB_BYTES) and not args.force:
            print(f"已存在，跳过：{dest}（{os.path.getsize(dest) / 1048576:.1f} MB）")
            ok += 1
        elif download_db(dest):
            ok += 1
        else:
            print("ip2region 下载失败：可手动下载 ip2region_v4.xdb 放到该目录", file=sys.stderr)

    if "geolite2" in targets:
        dest = os.path.join(args.dir, DB_NAME_GEOLITE)
        if _exists(dest, MIN_MMDB_BYTES) and not args.force:
            print(f"已存在，跳过：{dest}（{os.path.getsize(dest) / 1048576:.1f} MB）")
            ok += 1
        elif download_mmdb(dest):
            ok += 1
        else:
            print("GeoLite2 下载失败：可手动下载 GeoLite2-City.mmdb 放到该目录", file=sys.stderr)

    return 0 if ok == len(targets) else 1


if __name__ == "__main__":
    raise SystemExit(main())

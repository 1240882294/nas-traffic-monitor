#!/usr/bin/env python3
"""下载离线归属地库（ip2region IPv4 + ZX IPv6）。

容器镜像构建时会自动调用；也可以在内网机器上手动执行，然后把生成的
ip2region_v4.xdb / zxipv6wry.db 放进 /data 目录（compose 的挂载卷），
无需容器联网。

用法：
    python3 scripts/fetch_geoip.py                  # 两个库都下，保存到 /opt/geo
    python3 scripts/fetch_geoip.py --all --dir ./data
    python3 scripts/fetch_geoip.py --lib ip2region  # 只下 IPv4 库（约 11 MB）
    python3 scripts/fetch_geoip.py --lib zxipv6     # 只下 IPv6 库（约 2.6 MB）
    python3 scripts/fetch_geoip.py --force          # 已存在也重新下载（用于更新）

两个库的作用（与 Lucky「IP 地址库」中的同名库一致）：
    ip2region  IPv4，国内省市 + 运营商，中文，11 MB
    zxipv6wry  IPv6，国别 + 国内省市 + 运营商，2.6 MB
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.geoip import (  # noqa: E402
    DB_NAME_V4,
    DB_NAME_ZXIPV6,
    MIN_DB_BYTES,
    MIN_ZX_BYTES,
    download_db,
    download_zxipv6,
)


def _exists(path: str, min_bytes: int) -> bool:
    return os.path.isfile(path) and os.path.getsize(path) >= min_bytes


def main() -> int:
    ap = argparse.ArgumentParser(description="下载离线归属地库")
    ap.add_argument("--dir", default="/opt/geo", help="保存目录（默认 /opt/geo）")
    ap.add_argument("--lib", choices=["all", "ip2region", "zxipv6"], default="all",
                    help="要下载的库，默认 all")
    ap.add_argument("--force", action="store_true", help="已存在也重新下载（更新数据）")
    args = ap.parse_args()

    os.makedirs(args.dir, exist_ok=True)
    targets = ["ip2region", "zxipv6"] if args.lib == "all" else [args.lib]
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

    if "zxipv6" in targets:
        dest = os.path.join(args.dir, DB_NAME_ZXIPV6)
        if _exists(dest, MIN_ZX_BYTES) and not args.force:
            print(f"已存在，跳过：{dest}（{os.path.getsize(dest) / 1048576:.1f} MB）")
            ok += 1
        elif download_zxipv6(dest):
            ok += 1
        else:
            print("zxipv6wry 下载失败：可手动下载 zxipv6wry.db 放到该目录", file=sys.stderr)

    return 0 if ok == len(targets) else 1


if __name__ == "__main__":
    raise SystemExit(main())

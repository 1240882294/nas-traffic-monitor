#!/usr/bin/env python3
"""下载 IPv6 离线归属地库（zxipv6wry.db）。

IPv4 库（ip2region.xdb）改为用户自备：镜像不再内置，也不联网下载，
把它放进挂载的 data 目录即可，容器启动时自动加载。

用法：
    python3 scripts/fetch_geoip.py                  # 下载 IPv6 库到 /opt/geo
    python3 scripts/fetch_geoip.py --dir ./data     # 保存到指定目录
    python3 scripts/fetch_geoip.py --force          # 已存在也重新下载（用于更新）
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.geoip import (  # noqa: E402
    DB_NAME_V4,
    DB_NAME_ZXIPV6,
    MIN_ZX_BYTES,
    download_zxipv6,
)


def _exists(path: str, min_bytes: int) -> bool:
    return os.path.isfile(path) and os.path.getsize(path) >= min_bytes


def main() -> int:
    ap = argparse.ArgumentParser(description="下载 IPv6 离线归属地库")
    ap.add_argument("--dir", default="/opt/geo", help="保存目录（默认 /opt/geo）")
    ap.add_argument("--force", action="store_true", help="已存在也重新下载（更新数据）")
    args = ap.parse_args()

    os.makedirs(args.dir, exist_ok=True)
    dest = os.path.join(args.dir, DB_NAME_ZXIPV6)
    if _exists(dest, MIN_ZX_BYTES) and not args.force:
        print(f"已存在，跳过：{dest}（{os.path.getsize(dest) / 1048576:.1f} MB）")
        rc = 0
    else:
        rc = 0 if download_zxipv6(dest) else 1
        if rc:
            print("zxipv6wry 下载失败：可手动下载 zxipv6wry.db 放到该目录", file=sys.stderr)

    v4 = os.path.join(args.dir, DB_NAME_V4)
    if not os.path.isfile(v4):
        print(f"提示：IPv4 库需自备，把 ip2region.xdb 放进数据目录即可（{v4} 不存在，跳过）")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""下载 ip2region 离线归属地库。

容器镜像构建时会自动调用；也可以在内网机器上手动执行，然后把生成的
ip2region_v4.xdb 放进 /data 目录（compose 的挂载卷）即可，无需联网。

用法：
    python3 scripts/fetch_geoip.py                # 下载到 /opt/geo
    python3 scripts/fetch_geoip.py --dir ./data   # 下载到指定目录
    python3 scripts/fetch_geoip.py --force        # 已存在也重新下载

下载源按顺序尝试：jsDelivr → ghfast → ghproxy → raw.githubusercontent
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.geoip import DB_NAME_V4, MIN_DB_BYTES, download_db  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="下载 ip2region 离线归属地库")
    ap.add_argument("--dir", default="/opt/geo", help="保存目录（默认 /opt/geo）")
    ap.add_argument("--force", action="store_true", help="已存在也重新下载")
    args = ap.parse_args()

    dest = os.path.join(args.dir, DB_NAME_V4)
    if os.path.isfile(dest) and not args.force:
        size = os.path.getsize(dest)
        if size >= MIN_DB_BYTES:
            print(f"已存在，跳过：{dest}（{size / 1048576:.1f} MB）")
            return 0

    if download_db(dest):
        print(f"完成：{dest}")
        return 0

    print("下载失败：可手动下载 ip2region_v4.xdb 后放到该目录", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

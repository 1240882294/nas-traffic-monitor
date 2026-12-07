# 绿联云（UGREEN NAS）部署指南

本文以绿联云为例，其他品牌只需替换路径，步骤完全相同。

- 项目目录：`/volume1/docker/monitor`
- 镜像地址：`ghcr.io/1240882294/nas-traffic-monitor:latest`
- 访问地址：`http://NAS的IP:8787`

---

## 一、只需要改这一行

compose 文件里 **95% 的内容可以直接照抄**，唯一必须按你机器修改的是 `volumes` 里的宿主机路径：

```yaml
    volumes:
      - /volume1/docker/monitor/data:/data
        └──────────┬──────────┘ └─┬─┘
              ★ 改这里           不要改
```

| 位置 | 含义 | 是否要改 |
| --- | --- | --- |
| 冒号**左边** `/volume1/docker/monitor/data` | NAS 上的真实目录，数据库落在这里 | ✅ **必须改成你自己的路径** |
| 冒号**右边** `/data` | 容器内挂载点，与 `DB_PATH=/data/traffic.db` 绑定 | ❌ 不要改 |

常见品牌的实际路径：

| 设备 | 建议路径 |
| --- | --- |
| 绿联云 UGOS | `/volume1/docker/monitor/data` |
| 群晖 DSM | `/volume1/docker/nas-traffic-monitor/data` |
| 威联通 QTS | `/share/Container/nas-traffic-monitor/data` |
| unRAID | `/mnt/user/appdata/nas-traffic-monitor/data` |
| 普通 Linux | `/opt/nas-traffic-monitor/data` |

> 目录不需要提前创建，Docker 会自动建；建议先建好，方便在文件管理器里看到 `traffic.db`。
>
> **数据保留**：连接与端口的明细保留 48 小时、日月汇总保留 90 天，过期自动删除，所以 `traffic.db` 会稳定在几十 MB 左右，不会越跑越大。想查更早的日期，看页面中部的「流量汇总」即可。

---

## 二、完整 compose 文件

保存为 `/volume1/docker/monitor/docker-compose.yml`（完整版也见仓库根目录 [`docker-compose.ugreen.yml`](../docker-compose.ugreen.yml)）：

```yaml
services:
  nas-traffic-monitor:
    # 镜像由 GitHub Actions 构建，amd64 / arm64 双架构
    image: ghcr.io/1240882294/nas-traffic-monitor:latest
    container_name: nas-traffic-monitor
    restart: unless-stopped

    # 必须 host 网络：bridge 模式下只能抓到容器自己的流量
    network_mode: host

    # NET_RAW 用于原始套接字抓包，NET_ADMIN 用于读取网卡信息
    cap_add:
      - NET_RAW
      - NET_ADMIN

    environment:
      TZ: Asia/Shanghai
      # auto = 自动挑选带 IPv4 的物理网卡；抓不到流量时改成 eth0 / eth1
      CAPTURE_IFACES: "auto"
      # Web 看板端口（host 网络下即 NAS 本机端口）
      PORT: "8787"
      # 容器内数据库路径，与 volumes 右侧的 /data 对应，不要单独改
      DB_PATH: /data/traffic.db
      # 额外视为“内网”的网段（VPN、旁路镜像口），多个用逗号分隔；不需要就留空
      EXTRA_LOCAL_NETS: ""
      # 明细（连接 IP、端口、被拒记录）保留 48 小时
      DETAIL_HOURS: "48"
      # 日/月汇总保留 90 天，更早的自动覆盖
      SUMMARY_DAYS: "90"
      # 1 = 首次启动写入演示数据，仅用于预览界面；正式使用保持 0
      SEED_DEMO: "0"
      IPTABLES_LOG: /var/log/iptables.log

      # ---- IP 归属地（选项，默认即可）----
      GEO_ENABLED: "1"          # 1 = 显示 IP 所属省市与运营商
      GEO_AUTO_DOWNLOAD: "1"    # 1 = 兜底库缺失时自动下载（ip2region 11 MB + zxipv6wry 2.6 MB）
      GEO_ZXIPV6: "1"           # 1 = 启用 zxipv6wry：IPv6 归属地（国别 + 国内省市）
      GEO_ONLINE: "1"           # 1 = 所有离线库都没收录时在线补查；0 = 完全离线
      # 自备 IPv4 库：把 ip2region.xdb 放进下面 volumes 的目录即可，无需改这里
      GEO_DB_PATH: ""           # 主库（优先），留空自动找 <数据目录>/ip2region.xdb
      GEO_FALLBACK_DB_PATH: ""  # 兜底库，主库查不到时才用，留空用镜像内置库

    volumes:
      # ★★★ 只有这一行需要修改：左边换成你的目录，右边保持 /data ★★★
      - /volume1/docker/monitor/data:/data

    ulimits:
      nofile:
        soft: 8192
        hard: 8192

    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/health', timeout=3)"]
      interval: 30s
      timeout: 5s
      start_period: 20s
      retries: 3
```

### 逐项说明

| 配置 | 作用 | 改动建议 |
| --- | --- | --- |
| `image` | 镜像来源 | 国内拉不动时换 `ghcr.nju.edu.cn/…`（见第五节） |
| `network_mode: host` | 共享宿主机网络栈，才能看到 NAS 的真实流量 | 不要改成 bridge |
| `cap_add: NET_RAW` | 打开原始套接字 | 必须保留 |
| `cap_add: NET_ADMIN` | 读取网卡地址与掩码 | 必须保留 |
| `CAPTURE_IFACES` | 抓哪张网卡 | 先 `auto`，失败再写 `eth0` |
| `PORT` | Web 端口 | 被占用时改，如 `"18787"` |
| `DB_PATH` | 容器内数据库路径 | 与 `/data` 绑定，不要单独改 |
| `DETAIL_HOURS` | 明细（IP、端口、被拒记录）保留小时数 | 默认 `"48"`，想多看几天可设 `"72"` |
| `SUMMARY_DAYS` | 日/月汇总保留天数 | 默认 `"90"`，磁盘紧张可改 `"60"` |
| `SEED_DEMO` | 是否灌入演示数据 | 正式使用必须是 `"0"` |
| `GEO_ENABLED` | 是否显示 IP 归属地 | 默认 `"1"`；设为 `"0"` 彻底关闭 |
| `GEO_AUTO_DOWNLOAD` | 离线库缺失时自动下载 | 默认 `"1"`；纯内网无法出网时设 `"0"`，改用离线放入 |
| `GEO_ZXIPV6` | 是否启用 zxipv6wry | 默认 `"1"`；设 `"0"` 后 IPv6 只能靠在线补查 |
| `GEO_ONLINE` | 所有离线库都没收录时在线补查 | 默认 `"1"`；介意 IP 外发设 `"0"`，极少数 IP 会显示为空 |
| `GEO_DB_PATH` | IPv4 主库（自备库，优先） | 默认留空，自动加载数据目录下的 `ip2region.xdb` |
| `GEO_FALLBACK_DB_PATH` | IPv4 兜底库 | 默认留空，用镜像内置的 `ip2region_v4.xdb` |
| `volumes` 左值 | **宿主机数据目录** | ★ 必须改成你自己的路径 |
| `logging` | 限制容器日志体积 | 建议保留，防止写满系统盘 |

---

## 三、部署

### 方式 A：界面操作（推荐）

1. 电脑浏览器打开绿联云管理页 → **Docker** → **项目**
2. 新建项目，路径填 `/volume1/docker/monitor`
3. 把上面 YAML 粘进去 → **部署**

### 方式 B：SSH 命令行

```bash
# 1. 建目录
mkdir -p /volume1/docker/monitor/data
cd /volume1/docker/monitor

# 2. 写入 compose 文件（粘贴上面内容后保存）
vi docker-compose.yml

# 3. 启动
docker compose up -d

# 4. 看日志
docker compose logs -f
```

看到这一行说明抓包已就位：

```
monitoring interfaces: eth0
```

---

## 四、验证

```bash
# 健康检查
curl http://127.0.0.1:8787/api/health

# 容器状态（应显示 healthy）
docker ps --filter name=nas-traffic-monitor
```

浏览器打开 `http://NAS的IP:8787`，左上角出现「实时」绿点、卡片开始跳数字即为正常。

想先看看界面长什么样：把 `SEED_DEMO` 改成 `"1"`，`docker compose up -d` 重建，会灌入一批演示数据；看完改回 `"0"`，删掉 `data` 目录再重启即可清空。

---

## 五、更新地址库

IP 段每月都在变，建议隔几个月更新一次（在 NAS 的 SSH 里执行）：

```bash
docker exec -it nas-traffic-monitor python scripts/fetch_geoip.py --dir /data --all --force
docker restart nas-traffic-monitor
```

旧版遗留的 `GeoLite2-City.mmdb`（约 50 MB）已不再使用，可执行 `rm -f /volume1/docker/monitor/data/GeoLite2-City.mmdb` 删除。

想换成自己的 IPv4 库：把 `ip2region.xdb` 拷进 `/volume1/docker/monitor/data`，重启容器即可——它会作为**主库优先查询**，主库没收录的 IP 再回落到镜像内置的官方库；看板「采集状态 → IP 归属地库」会显示 `ip2region 主库+兜底`，鼠标悬停可看两份库的路径与日期。

`--all` 会同时更新 ip2region（11 MB，IPv4）和 zxipv6wry（2.6 MB，IPv6）；`--lib ip2region` / `--lib zxipv6` 只更新其中一个。下载慢时可先在有网的电脑上跑同一条命令（`--dir ./data`），再把两个文件丢进 `/volume1/docker/monitor/data`，重启容器即可——容器优先加载 `/data` 下的库。

## 六、常见问题

**拉取镜像报 `denied` / `unauthorized`**

镜像包默认是私有的，需要先改成公开：

<https://github.com/users/1240882294/packages/container/nas-traffic-monitor/settings> → Danger Zone → Change visibility → Public

**拉取超时（国内网络）**

只改 `image` 一行，换成镜像代理：

```yaml
    image: ghcr.nju.edu.cn/1240882294/nas-traffic-monitor:latest
```

备用：`ghcr.m.daocloud.io/1240882294/nas-traffic-monitor:latest`。两者都要求包已公开。

**容器起来了但没数据**

```bash
docker logs nas-traffic-monitor 2>&1 | grep "monitoring interfaces"
```

- 输出为空或显示 `docker0` → 把 `CAPTURE_IFACES` 改成 `eth0`
- 双网口机型 → 改成 `eth0,eth1`
- 确认没有把 `network_mode` 改成 bridge

**8787 端口被占用**

改 `PORT: "18787"`，同时访问地址跟着变成 `http://NAS的IP:18787`。

**改了路径后历史数据不见了**

数据库在旧目录里。把旧目录下的 `traffic.db*` 复制到新目录，再重启容器。

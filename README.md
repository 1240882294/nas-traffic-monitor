# NAS 流量哨兵

被动式 NAS 入站 / 出站流量监测与访问审计，单个 Docker 容器，自带中文 Web 看板。

它回答三个问题：

1. **谁在访问我的 NAS**——来源 IP、**IP 归属地（省市 + 运营商）**、端口、协议、服务、传了多少字节；
2. **NAS 的数据去了哪里**——出站目的地的归属地、内网设备之间的传输量；
3. **谁被拦在门外**——被防火墙丢弃、被服务拒绝、只发不收的访问尝试，同样带归属地。

流量按**天 / 月归档并保留 90 天**，连接与端口的明细**保留 48 小时**，过期自动覆盖，磁盘占用不会无限增长。

![界面预览](docs/preview.png)

<sub>截图使用 `SEED_DEMO=1` 的演示数据。更多：<a href="docs/summary.png">流量汇总</a> · <a href="docs/chart.png">趋势图</a> · <a href="docs/blocked.png">拦截明细</a> · <a href="docs/mobile.png">手机端</a></sub>

> **只想在 NAS 上跑起来？** 不用克隆仓库、不用改 `.env`：复制 [`docker-compose.ugreen.yml`](docker-compose.ugreen.yml) 全文，**只改 `volumes` 里冒号左边的路径**，粘进 NAS 的 Docker 界面即可。完整文本见下方 [方式 A-2](#方式-a-2nas-专用-compose整段复制即可)。

---

## 一、它是怎么工作的

容器用 Linux `AF_PACKET` 原始套接字在指定网卡上**旁路抓包**，不接管流量、不做代理、不修改任何网络行为，对 NAS 的正常业务零影响。

| 能力 | 实现方式 |
| --- | --- |
| 方向（入站/出站） | 谁先发起：目标是本机 = 入站，源是本机 = 出站。每条连接只有一个方向 |
| 作用域（内网/公网） | 两端是否同一网段：同网段 = 内网，否则 = 公网（互联网、其他 VLAN、VPN） |
| 连接聚合 | 按 `协议 + 源IP:端口 + 目的IP:端口` 归并成一条连接，双向字节分别累计 |
| 流量统计 | 按 IP 包总长度（L3 字节）累计；入站 = 进入 NAS，出站 = 离开 NAS，与连接方向无关 |
| 协议识别 | TCP / UDP / ICMP（含 IPv6、VLAN 标签、分片首包处理） |
| 服务识别 | 内置 100+ 常见端口（SMB、NFS、DSM 5001、Plex、SSH、RDP…） |
| IP 归属地 | IPv4 只用你自备的 `ip2region.xdb`（镜像不内置、不联网下载，放一份完整的离线库即可），IPv6 走 zxipv6wry。解析到**省 / 市 / 运营商**，内网地址自动标注「局域网」，默认不发任何请求 |
| 连接状态 | `SYN-ACK` → 已建立；`RST` → 被拒绝；只有 `SYN` 且超时无任何回应 → **被拦截**；UDP 单向无回包 → 无响应 |
| 持久化 | SQLite（WAL 模式），连接明细 + 分钟级流量序列 + 拦截记录 |

方向和范围是两个独立的维度，所以：

- 家里电脑通过 SMB 往 NAS 传文件 → **入站 + 内网**；
- NAS 把电影串流给客厅电视 → **出站 + 内网**；
- 手机在外网看 NAS 上的照片 → **入站 + 公网**；
- NAS 同步备份到云盘 → **出站 + 公网**。

界面右上角的 `全部网络 / 内网 / 公网` 开关会同时作用于卡片、趋势图、TOP 榜和明细表。

### “被拦截”的判定边界（重要）

没有防火墙日志时，只能根据“对方发了 SYN、本机在 8 秒内一个字都没回”推断为**被拦截**（对应 iptables `DROP`）；本机回了 `RST` 则记为**被拒绝**（对应 `REJECT` 或端口未监听）。

这是推断，不是判决。想拿到防火墙的“口供”，见 [第六节](#六精确识别被拦截的访问可选)。

---

## 二、快速开始

NAS 上需要：Docker + Docker Compose。镜像已由 GitHub Actions 构建好（amd64 / arm64 双架构），NAS 上**不需要编译**，也不需要装 Python。

### 方式 A：直接用 GitHub 上的镜像（推荐）

```bash
git clone https://github.com/your-github-username/nas-traffic-monitor.git
cd nas-traffic-monitor
cp .env.example .env
```

编辑 `.env`，只改两处：

```ini
GITHUB_OWNER=your-github-username   # 你的 GitHub 用户名，必须全小写
CAPTURE_IFACES=auto                 # 不确定网卡名就留 auto
```

启动：

```bash
docker compose up -d
docker compose logs -f
```

`docker-compose.yml` 里的镜像地址就是：

```yaml
image: ghcr.io/${GITHUB_OWNER}/nas-traffic-monitor:${IMAGE_TAG:-latest}
```

也就是拉取 `ghcr.io/<你的用户名>/nas-traffic-monitor:latest`，全程不构建。

看到下面这行就说明抓包已就位：

```
monitoring interfaces: eth0
```

浏览器打开 `http://<NAS的IP>:8787`。

> 首次部署想先看界面长什么样：`.env` 里设 `SEED_DEMO=1`，会写入一批演示数据（仅当数据库为空时）。正式使用请改回 `0`。

> 不想用 `.env`？见下方「方式 A-2」，整段复制即可。

### 方式 A-2：NAS 专用 compose（整段复制即可）

参数全部写死在文件里，不依赖 `.env`，适合直接在 NAS 的 Docker「项目 / Compose」界面里粘贴。

**全文件只有一行需要改**——`volumes` 里冒号左边那半段：

```yaml
    volumes:
      # ★★★ 这一行就是需要修改的地方：冒号左边换成你的目录，右边保持 /data ★★★
      - /volume1/docker/monitor/data:/data
```

| 品牌 | 把冒号左边换成 |
| --- | --- |
| 绿联云 UGOS | `/volume1/docker/monitor/data`（默认值，路径相同就不用改） |
| 群晖 DSM | `/volume1/docker/nas-traffic-monitor/data` |
| 威联通 QTS | `/share/Container/nas-traffic-monitor/data` |
| unRAID | `/mnt/user/appdata/nas-traffic-monitor/data` |
| 普通 Linux | `/opt/nas-traffic-monitor/data` |

冒号右边的 `/data`、`DB_PATH` 都**不要动**，它们必须对得上。

完整文件（与仓库根目录 [`docker-compose.ugreen.yml`](docker-compose.ugreen.yml) 完全一致，可整段复制）：

```yaml
# ============================================================
# NAS 流量哨兵 —— Docker Compose（绿联云 / 群晖 / 威联通 / unRAID / 普通 Linux 通用）
#
# ★ 全文件只有一行需要按你的机器修改 ★
#     volumes 里的  /volume1/docker/monitor/data
#     把它换成你 NAS 上实际的数据目录；冒号右边的 /data 千万不要改。
#
#   绿联云        /volume1/docker/monitor/data
#   群晖          /volume1/docker/nas-traffic-monitor/data
#   威联通        /share/Container/nas-traffic-monitor/data
#   unRAID        /mnt/user/appdata/nas-traffic-monitor/data
#   普通 Linux    /opt/nas-traffic-monitor/data
# ============================================================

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
      # 容器内数据库路径，与下面 volumes 的右侧 /data 对应，不要单独改
      DB_PATH: /data/traffic.db
      # 额外视为“内网”的网段（VPN、旁路镜像口），多个用逗号分隔；不需要就留空
      EXTRA_LOCAL_NETS: ""
      # 明细（连接 IP、端口、被拒记录）保留 48 小时
      DETAIL_HOURS: "48"
      # 日/月汇总保留 90 天，更早的自动覆盖
      SUMMARY_DAYS: "90"
      # 1 = 首次启动写入演示数据，仅用于预览界面；正式使用保持 0
      SEED_DEMO: "0"
      # 可选：宿主机 iptables 日志，用于精确识别被防火墙丢弃的访问
      IPTABLES_LOG: /var/log/iptables.log
      # ---- IP 归属地 ----
      # 1 = 在界面上显示每个 IP 的省市与运营商
      GEO_ENABLED: "1"
      # 1 = IPv6 库缺失时自动下载（zxipv6wry 2.6 MB）；IPv4 库不下载
      GEO_AUTO_DOWNLOAD: "1"
      # 1 = 启用 zxipv6wry：IPv6 归属地（国别 + 国内省市）
      GEO_ZXIPV6: "1"
      # 1 = 所有离线库都没收录的公网 IP 走在线补查；介意 IP 外发可设 0
      GEO_ONLINE: "1"
      # IPv4 库（ip2region.xdb，自备）：留空自动加载数据目录下的文件
      GEO_DB_PATH: ""
      # IPv6 库路径，一般不用填；留空自动查找 /data、/opt/geo
      GEO_ZXIPV6_PATH: ""

    volumes:
      # ★★★ 这一行就是需要修改的地方：冒号左边换成你的目录，右边保持 /data ★★★
      - /volume1/docker/monitor/data:/data
      # 若已在 NAS 上配置 iptables 日志，取消下一行注释
      # - /var/log/iptables.log:/var/log/iptables.log:ro

    ulimits:
      nofile:
        soft: 8192
        hard: 8192

    # 限制日志体积，避免长期运行占满系统盘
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

保存后启动：

```bash
docker compose -f docker-compose.ugreen.yml up -d
docker compose -f docker-compose.ugreen.yml logs -f
```

看到 `monitoring interfaces: eth0` 即抓包就位，浏览器打开 `http://<NAS的IP>:8787`。绿联云界面逐步操作见 [绿联云部署指南](docs/deploy-ugreen.md)。

### 方式 B：本地从源码构建

不想依赖 ghcr.io（或想改代码）：

```bash
docker compose -f docker-compose.build.yml up -d --build
```

国内网络拉不动基础镜像时：

```bash
docker compose -f docker-compose.build.yml build \
  --build-arg BASE_IMAGE=docker.m.daocloud.io/library/python:3.11-slim \
  --build-arg PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
docker compose -f docker-compose.build.yml up -d
```

### 方式 C：部署到你自己的 GitHub 仓库

仓库里已带好 `.github/workflows/docker-publish.yml`，推送代码即自动出镜像，无需任何手工构建。

**1. 在 GitHub 网页新建仓库**（例如 `nas-traffic-monitor`），不要勾选初始化 README。

**2. 本地关联并推送：**

```bash
cd nas-traffic-monitor
git remote add origin https://github.com/<你的用户名>/nas-traffic-monitor.git
git add -A
git commit -m "feat: NAS 流量哨兵"
git push -u origin main
```

**3. 等待 Actions 完成**：仓库页 `Actions` → `Build and publish image`，约 3–6 分钟（首次含 arm64 交叉编译会慢一些）。

**4. 确认镜像已生成**：仓库页右侧 `Packages` → `nas-traffic-monitor`，地址形如：

```
ghcr.io/<你的用户名>/nas-traffic-monitor:latest
```

**5. 之后的日常更新**：`git push` 一次，镜像自动更新；NAS 上 `docker compose pull && docker compose up -d` 即可升级。

#### workflow 做了什么

| 步骤 | 说明 |
| --- | --- |
| 触发 | 推送 `main`、打 `v*` 标签、或手动 `Run workflow` |
| 架构 | `linux/amd64` + `linux/arm64`（群晖/威联通 ARM 机型可直接用） |
| 标签 | 推 `main` 时打 `latest` 与 `sha-xxxxxxx`；打 `v1.4.4` 这类 git tag 时才额外生成 `1.4.4`、`1.4` |
| 认证 | 用内置 `GITHUB_TOKEN` 登录 GHCR，不需要配任何 Secret |
| 缓存 | `type=gha`，二次构建通常 1 分钟内 |

#### 镜像可见性的坑

- **公开仓库**：GHCR 包默认继承仓库可见性，但**首次推送后仍是私有**。到 `Packages` → 包设置 → `Change visibility` 改成 `Public`，NAS 上才能免登录拉取。
- **私有仓库**：镜像保持私有，每台 NAS 都要先登录一次：

```bash
echo <你的GitHub个人访问令牌> | docker login ghcr.io -u <你的用户名> --password-stdin
```

令牌只需 `read:packages` 权限（拉取）或 `write:packages`（推送）。

#### 不想用 GitHub？也可以推到 Docker Hub

把 workflow 里的 `REGISTRY` 改成 `docker.io`、`IMAGE_NAME` 改成 `<用户名>/nas-traffic-monitor`，再加两个 Secret（`DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN`），`login-action` 的账号密码换成这两个 Secret 即可。

### 各平台注意

| 平台 | 要点 |
| --- | --- |
| 绿联云 UGOS | Docker → **项目** → 新建，路径填 `/volume1/docker/monitor`；只有一个 `volumes` 路径需要改。完整步骤见 **[绿联云部署指南](docs/deploy-ugreen.md)**（含逐行注释与路径对照表） |
| 群晖 DSM | 用 SSH 执行 compose；Container Manager 建容器时选 **host 网络**、勾选 **NET_RAW**。网卡名常见 `ovs_eth0` / `bond0`，以 `ip a` 为准 |
| 威联通 QTS | Container Station 里同样选 host 网络；老机型内核需 4.x 以上 |
| unRAID | 模板中 Network Type 选 `host`，Extra Parameters 加 `--cap-add=NET_RAW` |
| 普通 Linux | 直接 compose 即可；SELinux 开启时可加 `--security-opt label=disable` |

**必须用 host 网络**。用 bridge 网络时，容器只能看到自己的 loopback，看不到 NAS 的真实流量。

---

## 三、界面怎么读

**顶部五张卡片**

| 卡片 | 含义 |
| --- | --- |
| 入站流量 | 选定区间内**流入 NAS** 的字节总数（对方上传、你从外部拉取都算） |
| 出站流量 | 选定区间内**流出 NAS** 的字节总数（下载、串流、上传备份都算） |
| 活跃连接 | 此刻仍在传输/握手中的会话数 |
| 被拦截访问 | 近 24 小时被丢弃 + 被拒绝 + 无响应的次数（按 IP + 端口合并计数） |
| 内网流量 | 同网段设备与 NAS 之间的流量合计，含 ↓ 入 / ↑ 出，已经包含在入站/出站里 |

**右上角网络范围开关**：`全部网络` / `内网` / `公网`，切换后所有图表与列表同步过滤。

**趋势图**：青色 = 入站、紫色 = 出站；鼠标悬停看具体时刻数值；可切 15 分钟 / 1 小时 / 6 小时 / 24 小时。

**协议分布**：TCP / UDP / ICMP 的流量占比。

**三张 TOP 榜**：谁在主动访问 NAS、NAS 把数据发给了谁、被拦截次数最多的来源 IP。

- 来源榜与去向榜：每个公网 IP 下方是归属地，再下一行是 **协议徽章 + 端口号**（`TCP` `:443` `:5000`，超过三个折叠成 `+N`）。来源榜显示的是对方访问的 **NAS 服务端口**，去向榜显示的是 NAS 连接的 **目标端口**，连接数右对齐在同一行，所以没有归属地的内网 IP 不会多出空行。
- 被拦截榜：端口直接列在归属地右侧（`:22 :445 :21`），按被尝试次数排序，鼠标悬停可看完整清单。

**流量汇总**（页面中部）

- 按天 / 按月切换，表格列出每一天（或每个月）的入站、出站、合计、内网、连接数、拦截次数；
- 左上日期框可直接**定位到某一天**，输入后自动选中并滚动到该行；超出保留期会给出提示；
- 点击任意一行，上方信息条会显示该时段的构成：入站 / 出站 / 合计 / 内网、TCP-UDP-ICMP 占比、连接与被拒次数；
- 「导出汇总」按当前粒度导出 CSV。

> 汇总只保留 **90 天**，明细（IP、端口、被拒记录）只保留 **48 小时**。所以 48 小时以外的日期只能看到总量，看不到具体 IP——这是有意的取舍：既够追溯，又不会把磁盘写满。

**IP 归属地**：明细表、三张 TOP 榜里，每个公网 IP 下面都会显示 `省 市 · 运营商`（如 `广东 深圳 · 电信`、`美国 Redmond · Microsoft`）。内网 / 本机 / 链路本地地址不再重复标注。右侧「采集状态」卡片里的 **IP 归属地库** 会显示当前离线库版本与大小，鼠标悬停可看路径与数据日期。

**明细表**

| 标签页 | 内容 |
| --- | --- |
| 全部连接 | 当前条件下所有会话，按最近活动排序 |
| 入站访问 | 对方主动连 NAS 的会话（可从“公网”范围筛选出外网访问） |
| 出站去向 | NAS 主动连出去的会话（同步、下载、备份、更新） |
| 被拦截 | 最近 48 小时的拦截/拒绝记录（入站与出站），含对端 IP、端口与尝试次数。支持按协议过滤、按「最近尝试 / 尝试次数 / 目标端口」排序，搜索框可输入 **IP、端口号或服务名** |

「被拦截」视图与顶部时间范围解耦：它始终覆盖完整的明细保留窗口（`DETAIL_HOURS`，默认 48 小时），切到该标签页就是为了追这两天的记录，不会被 15 分钟这类区间限制。

表头两个流量列以 **NAS 为中心**：`↓ 流入` 是进入 NAS 的字节，`↑ 流出` 是离开 NAS 的字节，与连接方向无关，避免读反。

> 明细表的流量是**这条连接生命周期的累计值**，而顶部卡片是**所选区间内的流量**。一条持续数小时的 SMB 长连接会显示几 GB，但它只把最近几分钟的增量计入 15 分钟卡片。

点击任意 IP 可直接按该 IP 过滤；右上角可导出当前筛选结果为 CSV（Excel 可直接打开，含「客户端归属地」「服务端归属地」两列）。

### 归属地是怎么来的

IPv4 只认**一个**库：你自备的 `ip2region.xdb`。镜像不再内置 IPv4 库，也不会联网下载；IPv6 仍由 `zxipv6wry` 负责。

| 库 | 体积 | 负责 | 说明 |
| --- | --- | --- | --- |
| **ip2region.xdb** | 约 10 MB | IPv4 | 自备离线库，放进 `data` 目录即被加载；缺失时 IPv4 只走在线补查 |
| **zxipv6wry.db** | 2.6 MB | IPv6 | ZX 公网 IPv6 库，国别 + 国内省市 + 运营商 |

查询顺序：

| 场景 | 行为 |
| --- | --- |
| 内网 / 回环 / 链路本地 / 100.64 / 文档测试段 | 本地判定，显示「局域网」「本机」「文档地址」等，**不查询、不出网** |
| IPv4 公网 | 查 `ip2region.xdb`：省 / 市 / 运营商，如 `浙江 杭州 · 阿里云` |
| IPv6 公网 | zxipv6wry：国别 / 省市 / 运营商，如 `中国 · 中国联通169骨干网`、`德国 Frankfurt Am Main · Google Inc 服务器网段` |
| IPv4-mapped IPv6（`::ffff:1.2.3.4`） | 自动按 IPv4 查询，不会误判成保留地址 |
| 库没收录 | `GEO_ONLINE=1` 时先批量调 ip-api.com（一次 100 个），不通再逐个走 HTTPS 的 ipwho.is |
| 已查过的 IP | 写入 SQLite `geo` 表 + 内存缓存，重启不重查 |

#### 放置 / 更换 IPv4 库

1. 把 `ip2region.xdb` 放进 compose 里映射到 `/data` 的那个目录（就是 `traffic.db` 所在的目录）；
2. `docker restart nas-traffic-monitor`；
3. 看板「采集状态 → IP 归属地库」应显示 `ip2region · 10.0 MB`，鼠标悬停可看到路径、版本与数据日期。

不用改任何环境变量——启动时自动按 `<数据目录>/ip2region.xdb` 找库。文件放在别处时，再把 `GEO_DB_PATH` 指过去（填文件或目录都行）。文件名必须是 `ip2region.xdb`，改了名字要同步改 `GEO_DB_PATH`。

换库或更新库后，旧的归属地缓存会自动清掉，界面上的标签立刻按新库重算；从 1.4.3 及更早升级上来时也会全量清一次，不会残留旧库的解析结果。

> 早期版本会在镜像里预置、或自动下载 `ip2region_v4.xdb`。1.4.4 起不再使用它，代码也不会加载；`data` 目录里如果还留着这个文件，可以删掉腾出 11 MB：`rm -f ./data/ip2region_v4.xdb`。

说明两点：

- **境外地址的精度取决于库本身**。ip2region 的境外数据来自 IP 注册地，个别地址会与真实机房所在地不一致（例如 `45.155.205.233` 显示荷兰，实际在俄罗斯）；这是纯离线库的固有局限，需要更细的境外定位只能换商业库或开启在线补查。
- `zxipv6wry.db` 的公开镜像更新较慢（当前为 2021 版），但 IPv6 前缀分配变化不大，日常够用。如果你 Lucky 里的那份更新，直接复制到挂载的 `data` 目录覆盖即可，容器优先加载 `/data` 下的文件。

**怎么更新地址库**（建议隔几个月更一次）：

```bash
docker exec -it nas-traffic-monitor python scripts/fetch_geoip.py --dir /data --force
docker restart nas-traffic-monitor
```

- 这条命令只更新 **IPv6** 库（zxipv6wry 2.6 MB）；IPv4 库由你自己维护，直接下载新的 `ip2region.xdb` 覆盖即可；
- 下载慢时，先在有网的电脑上下载 `zxipv6wry.db`，丢进挂载的 `data` 目录再重启——容器优先加载 `/data`。

**清理旧版残留**：v1.2 曾在 `data` 目录下载过 `GeoLite2-City.mmdb`（约 50 MB），新版已不再使用，可以直接删除：

```bash
rm -f ./data/GeoLite2-City.mmdb
```

**IPv6 库下载慢**：给 `GEO_ZXIPV6_URL` 指定可达的镜像地址即可，格式就是直链。

## 四、环境变量

### compose 变量（写在 `.env`，影响 docker compose 本身）

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `GITHUB_OWNER` | 无（必填） | 你的 GitHub 用户名，全小写；决定镜像地址 `ghcr.io/<owner>/nas-traffic-monitor` |
| `IMAGE_TAG` | `latest` | 镜像标签，可指定 `v1.0.0` / `sha-xxxxxxx` 回滚到旧版本 |
| `DATA_DIR` | `./data` | 数据库落地目录，群晖建议 `/volume1/docker/nas-traffic-monitor/data` |

### 应用变量（写在 `.env` 或 `environment` 里）

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `CAPTURE_IFACES` | `auto` | 抓包网卡，多个用逗号分隔；`auto` 自动挑选有 IPv4 的物理网卡 |
| `PORT` | `8787` | Web 端口（host 网络下即宿主机端口） |
| `DB_PATH` | `/data/traffic.db` | SQLite 路径，建议挂载出来 |
| `EXTRA_LOCAL_NETS` | 空 | 额外视为“内网”的网段，如 `10.8.0.0/24`（VPN 客户端段）；加入后这些访问会算作内网 |
| `WAN_PUBLIC_ONLY` | `1` | “仅公网”判定口径：`1`=按对端 IP 是否公网可路由（推荐，跨 VLAN/私网/CGNAT/链路本地都不算公网）；`0`=旧行为，只要跨本地网段就算公网 |
| `IGNORE_MULTICAST` | `1` | 忽略 mDNS/SSDP 等组播广播噪声 |
| `SO_RCVBUF_MB` | `16` | 抓包套接字内核缓冲（MB），高吞吐时可调大 |
| `BLOCK_TIMEOUT` | `8` | SYN 后多少秒无回应判定为被拦截 |
| `NOREPLY_TIMEOUT` | `20` | UDP/ICMP 单向无回包多久标记无响应 |
| `FLOW_IDLE_TCP` / `FLOW_IDLE_UDP` | `300` / `60` | 连接空闲多久后从内存移除（明细仍保留在库里） |
| `DETAIL_HOURS` | `48` | 明细保留小时数：连接记录（IP + 端口）、被拒记录、分钟曲线 |
| `SUMMARY_DAYS` | `90` | 日 / 月汇总保留天数，更早的自动覆盖 |
| `APP_TRAFFIC_ENABLED` | `1` | 应用流量账本：按容器/IP 对/端口/协议统计，见界面「应用流量」标签 |
| `APP_HISTORY_DAYS` | `7` | 应用账本按自然天滚动保留天数，第 N+1 天自动覆盖 |
| `DOCKER_DISCOVERY` | `1` | `1`=通过 docker.sock 自动识别容器名/IP；`0`=关闭，全部在界面手动命名 |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | docker.sock 路径；需在 compose 里挂载（只读）才能自动识别容器 |
| `IPTABLES_LOG` | `/var/log/iptables.log` | 可选的 iptables 日志文件 |
| `GEO_ENABLED` | `1` | 是否显示 IP 归属地；`0` 关闭全部归属地查询 |
| `GEO_AUTO_DOWNLOAD` | `1` | IPv6 库缺失时自动下载（zxipv6wry 2.6 MB，仅一次）；IPv4 库从不下载 |
| `GEO_ZXIPV6` | `1` | 是否启用 zxipv6wry（IPv6 归属地）；`0` 关闭后 IPv6 只走在线补查 |
| `GEO_ZXIPV6_PATH` | 空 | 手动指定 zxipv6wry.db 文件或目录；留空自动查找 `/data`、`/opt/geo` |
| `GEO_ZXIPV6_URL` | 空 | 自定义 zxipv6wry 下载直链（默认用内置镜像） |
| `GEO_ONLINE` | `1` | 离线库未收录的公网 IP（含 IPv6）是否在线补查（ip-api / ipwho.is）；`0` = 完全离线 |
| `GEO_ONLINE_TIMEOUT` | `3` | 在线补查超时（秒） |
| `GEO_DB_PATH` | 空 | IPv4 库路径（文件或目录）；留空自动加载 `<数据目录>/ip2region.xdb` |
| `SEED_DEMO` | `0` | 首次启动写入演示数据 |
| `TZ` | `Asia/Shanghai` | 时区，影响“今日流量”和表格时间 |

---

## 五、资源占用与性能

- 常驻内存约 60–120 MB（取决于活跃会话数），CPU 在千兆满速时约 10–25%（ARM 机型更高）。
- 单进程 Python 解析，**建议总流量不超过 500 Mbps**；万兆 NAS 建议只抓特定网段/端口，或改用 nftables 计数方案。
- 磁盘占用有上限：明细按 48 小时滚、汇总按 90 天滚，长期运行大致稳定在几十 MB 量级（取决于连接数），不会逐年膨胀。
- 界面「采集状态」里的**内核丢包**是真实指标。持续出现丢包说明抓不过来，可：
  - 调大 `SO_RCVBUF_MB`（默认 16）；
  - 用 `EXTRA_LOCAL_NETS` 缩小关注范围；
  - 只抓业务网卡，不要抓 Docker bridge。

---

## 六、精确识别“被拦截”的访问（可选）

抓包推断有个盲区：如果 NAS 前面还有路由器 NAT、反向代理或 CDN，包可能根本没到 NAS 网卡。此时让防火墙自己记账最准。

在 NAS 上（或前置路由器上）给 `DROP` 规则加一条 LOG：

```bash
# 1. 找到 INPUT 链里 DROP 规则的行号
iptables -L INPUT -n --line-numbers

# 2. 在它前面插一条 LOG（注意把 3 换成实际行号）
iptables -I INPUT 3 -m limit --limit 60/min -j LOG \
  --log-prefix "NAS-DROP: " --log-level 4
```

让 rsyslog 单独落盘 `/etc/rsyslog.d/10-iptables.conf`：

```
:msg,contains,"NAS-DROP:" /var/log/iptables.log
& stop
```

```bash
systemctl restart rsyslog
```

然后在 `docker-compose.yml` 里挂载并启用：

```yaml
volumes:
  - ${DATA_DIR:-./data}:/data
  - /var/log/iptables.log:/var/log/iptables.log:ro
```

重启容器后，命中的丢弃记录会以 **「防火墙丢弃(iptables)」** 的原因写入“被拦截”页，与抓包推断的记录在 60 秒内自动合并计数。

> 群晖的 iptables 日志默认进 `/var/log/messages`，可以直接挂载该文件，`IPTABLES_LOG=/var/log/messages`。

---

## 七、隐私与安全

- 所有数据只存在本机 `./data/traffic.db`，不上传、无遥测。
- 归属地默认走**本地离线库**，不产生任何外部请求。只有当某个公网 IP 两个库都没收录、且 `GEO_ONLINE=1`（默认开启）时，才会把这一个 IP 发到 `ip-api.com` / `ipwho.is` 换取省市信息；介意可设 `GEO_ONLINE=0`，此时极少数未收录的 IP 会显示为空（IPv6 由 zxipv6wry 离线解析，不受影响）。
- 只记录五元组和字节数，**不抓取任何包内容**（不解析 HTTP 正文、账号密码等）。
- 看板默认无登录认证，**不要直接暴露到公网**。只在局域网访问，或放在反向代理 + Basic Auth 后面。

---

## 七点五、应用流量（按容器 / IP 对 / 端口 / 协议）

看板顶部切到「**应用流量**」标签，可以从"哪个应用用了多少网流量"的视角分析，与总览的全局口径互相独立、互不干扰。

**它能做什么**
- **应用排行**：按本机侧 IP 汇总，每个应用显示实时收发速度（↓/↑ B/s）、累计入/出、对端数量。
- **IP 对实时明细**：点选应用后，列出它和每个对端通信的 **IP、端口、服务名、协议、方向、累计字节**——即"哪个 IP 到哪个 IP、走哪个端口、什么协议"。
- **流量历史**：按自然天滚动保留 **7 天**（`APP_HISTORY_DAYS`），第 8 天自动覆盖最早一天，磁盘占用恒定。
- **只记入站与出站**：账本按包的实际方向（流入/流出本机侧）记录，沿用右上角"全部/内网/公网"口径。
- **手动改名**：识别不到的容器或任意 IP，在底部「名称管理」里手动命名，改名后历史记录同步显示新名字。

**容器名称怎么来的**
1. **自动识别（推荐）**：compose 里挂载了 `docker.sock`（只读）时，程序读取每个容器的 IP→名称/镜像，容器一启动就自动对号。
2. **手动兜底**：没挂载 docker.sock、容器用 host 网络（IP 就是 NAS 自身）或识别不准时，在「名称管理」里给 IP 改名即可。

**为什么物理网卡看不到容器 IP？**
容器走 bridge 网络时，从物理网卡看过去，容器流量已被 NAT 成 NAS 的 IP，看不到容器真实 IP。程序会自动把 `docker0`/`br-*` 网桥口一并抓上，从而在网桥上看到容器真实 IP 并识别名称。如果容器用的是 **host 网络**（共享 NAS IP），则无论怎么抓都只看到 NAS 自身，此时按端口区分、手动命名即可。

**和总览数字对不上？**
- 总览是全局总量口径，应用账本是"按本机侧 IP 归属"的切面；同一条公网流量在网桥口和物理口各出现一次，账本按 IP 去重归属，可能与总览存在口径差异。
- 想只算公网，把右上切到"公网"；想看某应用，点应用卡片进入明细。
- 账本是增量累计写入，容器重建换 IP 后会成为新条目，旧 IP 的历史仍在库里，可用手动别名把它们归到同一名字下便于连续分析。

---

## 八、常见问题

**页面一直没数据？**
1. `docker compose logs` 看是否有 `monitoring interfaces`；
2. 确认是 host 网络（`docker inspect` 里 `NetworkMode` 为 `host`）；
3. 确认网卡选对：群晖/威联通常见 `ovs_eth0`、`bond0`；
4. 在 NAS 上 `ping` 或 `curl` 一下，看「已捕获数据包」是否增长。

**为什么看到 127.0.0.1、169.254.x.x？**
本机服务互调、DHCP 自动地址，属于正常现象，可在筛选里搜索排除。

**入站流量很大，但我没在上传？**
入站 = 进入 NAS 的字节。你从 NAS 下载文件时，数据从 NAS 流出（出站）；别人往 NAS 传文件、或 NAS 从外网拉数据，才计入入站。

**为什么局域网电脑访问 NAS 也算“入站”？**
“入站/出站”只描述**谁发起连接**，不区分内外网。局域网电脑连 NAS 的 SMB 就是入站 + 内网。想看纯外部访问，把右上角切到“公网”。

**“公网”里为什么还看到内网 IP / 跨网段的流量？**
`WAN_PUBLIC_ONLY=1`（默认）下，“仅公网”已改为按**对端 IP 是否公网可路由**判定：RFC1918 私网、跨 VLAN、CGNAT(100.64)、链路本地(169.254)、IPv6 ULA 等都不算公网，只有真正能在互联网路由的地址才算。若旧版本升级后仍看到跨网段流量被算成公网，确认已设 `WAN_PUBLIC_ONLY=1` 并重启容器。想恢复旧的“跨网段即公网”口径可设 `0`。

**内网流量卡片和入站/出站加起来对不上？**
内网流量是同一批流量的另一个切面（按网段划分），已经包含在入站/出站里，不是额外相加的第四类流量。

**「应用流量」里为什么只看到"NAS 自身"，没有容器名？**
说明没有识别到容器 IP。检查：① compose 是否已挂载 `docker.sock`（只读）且容器实际在用；② 容器是否是 host 网络（共享 NAS IP，无法从 IP 区分，只能手动命名）；③ 重启容器让映射刷新（最多 30 秒自动刷新一次）。仍识别不到就在「名称管理」里手动改名。

**应用账本能保存多久？**
按自然天滚动保留 7 天（`APP_HISTORY_DAYS` 可调），每天的数据累加，第 8 天自动覆盖最早一天。想更长可把该值调大，但磁盘占用相应增加。

**为什么某些连接显示“被拦截”，但服务其实是开的？**
抓包点不在真实路径上（OVS/bond/前置代理），或者对方是扫描器只发了 SYN。结合「被拦截」页的来源 IP 和端口判断。

**归属地显示空白或「未知」？**
1. 该 IP 是内网地址（已有「内网」标签，不再重复显示归属地）；
2. 是 IPv6 而 `GEO_ZXIPV6=0`——设回 `1` 并下载 zxipv6wry.db 即可离线解析 IPv6；
3. `ip2region.xdb` 没放进数据目录：看「采集状态 → IP 归属地库」，把库文件放好后重启容器。

**归属地会不会拖慢看板？**
不会。离线查询是内存 mmap 二分，单次微秒级；结果写入 SQLite 并在内存缓存，同一个 IP 只查一次。在线补查在后台线程做，不阻塞页面刷新。

**重启容器后历史还在吗？**
在。`./data` 已挂载，连接明细和曲线都会保留，趋势图会从数据库回填近 6 小时。

**`docker compose up` 报“请在 .env 中设置 GITHUB_OWNER”？**
没建 `.env`，或里面还是 `your-github-username`。执行 `cp .env.example .env` 并填入真实用户名（全小写）。

**拉取镜像报 `unauthorized` / `denied` / `manifest unknown`？**
按顺序排查：
1. `manifest unknown` → 仓库还没跑过 Actions，或仓库名/用户名拼错；
2. `denied` → 包还是私有。打开 `https://github.com/<用户名>?tab=packages` → 该包 → `Package settings` → `Change visibility` → `Public`；
3. 私有仓库 → 每台 NAS 先 `docker login ghcr.io -u <用户名> --password-stdin`，令牌勾选 `read:packages`；
4. 国内网络拉不动 ghcr.io → 改用 `docker-compose.build.yml` 本地构建，或给 Docker 配代理。

**Actions 里的构建步骤失败？**
先看是不是把项目放进了子目录（仓库根目录必须直接有 `Dockerfile`）。其次看 arm64 步骤是否因 QEMU 超时，重跑一次通常就好。

---

## 九、HTTP 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/dashboard?range=15m&tab=all&scope=all&proto=all&q=` | 看板一次取全量数据 |
| GET | `/api/flows?range=1h&direction=inbound&scope=wan` | 连接明细 |
| GET | `/api/blocked?range=24h` | 拦截记录 |
| GET | `/api/summary?period=day&start=2026-11-01&end=2026-12-06` | 日 / 月汇总（`period=day\|month`） |
| GET | `/api/export.csv?range=24h&tab=all&scope=all` | 导出 CSV（`tab=summary` 导出汇总） |
| GET | `/api/health` | 健康检查（抓包异常时返回 503） |
| GET | `/api/meta` | 节点、网卡、本机地址 |

`range` 支持 `15m` / `1h` / `6h` / `24h` / `7d`；`tab` 支持 `all` / `inbound` / `outbound` / `blocked`；`scope` 支持 `all` / `lan` / `wan`。

---

## 十、本地开发与自检

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# 不抓包，仅跑逻辑自检（74 项）
python3 scripts/selftest.py

# 本地起服务（需要 root 才能抓包）
sudo CAPTURE_IFACES=eth0 DB_PATH=./data/dev.db python3 -m uvicorn app.main:app --port 8787
```

目录结构：

```
.github/workflows/
  docker-publish.yml  推送即构建 amd64/arm64 镜像并发布到 GHCR
app/
  capture.py   原始套接字抓包 + 协议解析
  flows.py     连接表、方向判定、状态与被拦截判定
  storage.py   SQLite 读写与聚合查询
  logwatch.py  iptables 日志解析（可选）
  demo.py      演示数据
  main.py      FastAPI 接口 + 静态看板
  static/      前端（原生 JS + Canvas，无外部 CDN 依赖）
scripts/
  selftest.py       离线自检
  setup-github.sh   一键改 .env + 关联远程仓库 + 推送
docker-compose.yml        拉取 ghcr.io 上的镜像（生产用）
docker-compose.build.yml  本地源码构建（离线/改代码用）
```

## License

MIT

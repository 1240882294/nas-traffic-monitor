# 国内网络可改用镜像源：
#   --build-arg BASE_IMAGE=docker.m.daocloud.io/library/python:3.11-slim
#   --build-arg PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
ARG BASE_IMAGE=python:3.11-slim
FROM ${BASE_IMAGE}

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Asia/Shanghai \
    DB_PATH=/data/traffic.db \
    PORT=8787

WORKDIR /app

ARG PIP_INDEX_URL=https://pypi.org/simple
COPY requirements.txt .
RUN pip install --no-cache-dir -i ${PIP_INDEX_URL} -r requirements.txt

COPY app ./app
COPY scripts ./scripts

# 预置 IP 归属地离线库：
#   ip2region_v4.xdb 约 11 MB，IPv4 国内省市 + 运营商
#   zxipv6wry.db     约 2.6 MB，IPv6 国别 + 国内省市
# 下载失败不影响构建：容器启动后会在 /data 下自动重试，或改用在线补查。
RUN python scripts/fetch_geoip.py --dir /opt/geo --all || echo "warn: 归属地离线库未预置，运行时将自动下载"

RUN mkdir -p /data

# 抓包需要 CAP_NET_RAW，容器内以 root 运行以打开原始套接字
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/health', timeout=3)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8787", "--no-access-log"]

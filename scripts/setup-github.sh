#!/usr/bin/env bash
# 一键把本项目推送到你的 GitHub，并配置好 .env
#
# 用法：
#   ./scripts/setup-github.sh <github用户名> [仓库名]
#
# 例：
#   ./scripts/setup-github.sh octocat
#   ./scripts/setup-github.sh octocat nas-traffic-sentry
#
# 说明：
#   - 用户名会转成小写（ghcr.io 镜像地址必须全小写）
#   - 若已安装并登录 gh CLI，会自动创建远程仓库；否则需要你在网页先建空仓库
#   - 推送后 GitHub Actions 会自动构建 amd64/arm64 镜像到 ghcr.io

set -euo pipefail

OWNER_RAW="${1:-}"
REPO="${2:-nas-traffic-monitor}"

if [ -z "$OWNER_RAW" ]; then
  echo "用法：./scripts/setup-github.sh <github用户名> [仓库名]" >&2
  exit 1
fi

OWNER="$(printf '%s' "$OWNER_RAW" | tr '[:upper:]' '[:lower:]')"

cd "$(dirname "$0")/.."
ROOT="$(pwd)"

echo "==> 仓库目录：$ROOT"
echo "==> GitHub 用户：$OWNER"
echo "==> 仓库名：$REPO"

# ---------------------------------------------------------------- 1. 写 .env
if [ ! -f .env ]; then
  cp .env.example .env
  echo "==> 已从 .env.example 创建 .env"
fi

if grep -q '^GITHUB_OWNER=' .env; then
  # 兼容 macOS / GNU sed
  sed -i.bak "s|^GITHUB_OWNER=.*|GITHUB_OWNER=$OWNER|" .env && rm -f .env.bak
else
  printf '\nGITHUB_OWNER=%s\n' "$OWNER" >> .env
fi
echo "==> .env 已写入 GITHUB_OWNER=$OWNER"

# ---------------------------------------------------------------- 2. Git 仓库
if [ ! -d .git ]; then
  git init -q -b main
  echo "==> 已初始化 git 仓库（main 分支）"
fi

git add -A
if ! git diff --cached --quiet; then
  git -c user.name="${GIT_AUTHOR_NAME:-NAS Traffic Monitor}" \
      -c user.email="${GIT_AUTHOR_EMAIL:-nas-traffic-monitor@users.noreply.github.com}" \
      commit -q -m "feat: NAS 流量哨兵（入站/出站监测与访问审计）"
  echo "==> 已创建初始提交"
else
  echo "==> 没有新改动需要提交"
fi

REMOTE="https://github.com/$OWNER/$REPO.git"
if git remote get-url origin >/dev/null 2>&1; then
  git remote set-url origin "$REMOTE"
else
  git remote add origin "$REMOTE"
fi
echo "==> remote origin -> $REMOTE"

# ---------------------------------------------------------------- 3. 推送
if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  if ! gh repo view "$OWNER/$REPO" >/dev/null 2>&1; then
    echo "==> 远程仓库不存在，正在创建…"
    gh repo create "$OWNER/$REPO" --public --source=. --remote=origin --push
  else
    git push -u origin main
  fi
else
  echo
  echo "未检测到已登录的 gh CLI，请先在 GitHub 网页创建空仓库："
  echo "  https://github.com/new?name=$REPO"
  echo "然后执行："
  echo "  git push -u origin main"
  exit 0
fi

# ---------------------------------------------------------------- 4. 后续提示
cat <<EOF

============================================================
推送完成。接下来：

1. 打开 https://github.com/$OWNER/$REPO/actions
   等待 "Build and publish image" 跑完（约 3-6 分钟）

2. 打开 https://github.com/$OWNER/$REPO/pkgs/container/$REPO
   → Package settings → Change visibility → Public
   （公开后 NAS 上才能免登录拉取）

3. 在 NAS 上：
   cp .env.example .env
   # 确认 GITHUB_OWNER=$OWNER
   docker compose up -d

镜像地址：ghcr.io/$OWNER/$REPO:latest
============================================================
EOF

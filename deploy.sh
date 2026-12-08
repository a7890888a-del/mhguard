#!/bin/sh
# mhguard 一键部署（在目标机上执行）
#
#   sh deploy.sh                       # 装到 /opt/mhguard，端口 8899
#   DIR=/data/mhguard PORT=9000 sh deploy.sh
#   TG_TOKEN=123:abc TG_CHAT_ID=-1001 sh deploy.sh
#
# 需要：docker + docker compose，且当前用户有权限操作 nftables（脚本用 docker 的 NET_ADMIN 解决）
set -eu

DIR="${DIR:-/opt/mhguard}"
PORT="${PORT:-8899}"
SRC="$(cd "$(dirname "$0")" && pwd)"

say() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || die "需要 docker"

say "1/4 准备目录 $DIR"
mkdir -p "$DIR/data" "$DIR/web"
if [ "$SRC" != "$DIR" ]; then
  cp "$SRC/app.py" "$DIR/app.py"
  cp "$SRC/web/index.html" "$DIR/web/index.html"
  cp "$SRC/Dockerfile" "$DIR/Dockerfile"
  cp "$SRC/docker-compose.yml" "$DIR/docker-compose.yml"
else
  echo "（源目录即目标目录，跳过复制）"
fi

say "2/4 生成配置"
TOKEN_FILE="$DIR/data/admin_token.txt"
if [ -f "$DIR/.env" ]; then
  echo "沿用已有 $DIR/.env"
else
  if command -v openssl >/dev/null 2>&1; then
    ADMIN_TOKEN=$(openssl rand -hex 16)
  else
    ADMIN_TOKEN=$(head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-32)
  fi
  {
    echo "WEB_PORT=$PORT"
    echo "ADMIN_TOKEN=$ADMIN_TOKEN"
    echo "TG_TOKEN=${TG_TOKEN:-}"
    echo "TG_CHAT_ID=${TG_CHAT_ID:-}"
  } > "$DIR/.env"
  echo "$ADMIN_TOKEN" > "$TOKEN_FILE"
  chmod 600 "$TOKEN_FILE" "$DIR/.env"
fi
ADMIN_TOKEN=$(grep '^ADMIN_TOKEN=' "$DIR/.env" | cut -d= -f2)

# compose 里 tg 凭据通过 .env 注入；应用本身也从 config 读，二者都支持
say "3/4 构建镜像"
cd "$DIR"
docker compose build --quiet 2>/dev/null || docker compose build

say "4/4 启动"
docker compose up -d

sleep 3
docker ps --filter name=mhguard --format '  {{.Names}}  {{.Status}}'

IP=$(hostname -I 2>/dev/null | awk '{print $1}')
[ -z "$IP" ] && IP="<本机IP>"

printf '\n\033[1;32mmhguard 已启动\033[0m\n'
printf '  Web 控制台 : http://%s:%s/?token=%s\n' "$IP" "$PORT" "$ADMIN_TOKEN"
printf '  目录       : %s\n' "$DIR"
printf '  查看日志   : docker logs -f mhguard\n'
printf '  令牌文件   : %s\n' "$TOKEN_FILE"
printf '\n下一步：在 Web 里填 Telegram Bot Token 和 Chat ID，然后点“测试 TG 通知”。\n'

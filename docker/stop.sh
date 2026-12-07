#!/usr/bin/env bash
# WatchVuln 一键停止：停掉三个容器并移除 compose 网络，保留数据/配置/镜像。
# 用法：sudo bash docker/stop.sh
# 恢复：cd /opt/watchvuln && sudo docker compose up -d
set -euo pipefail

TARGET="${WV_HOME:-/opt/watchvuln}"
log() { printf '%s\n' "$*"; }
die() { printf '[错误] %s\n' "$*" >&2; exit 1; }

# 定位 docker-compose.yml：优先 WV_HOME，其次脚本所在项目根目录（便于未安装时直接跑）
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$TARGET/docker-compose.yml" ]; then
  WORKDIR="$TARGET"
elif [ -f "$SCRIPT_DIR/docker-compose.yml" ]; then
  WORKDIR="$(cd "$SCRIPT_DIR/.." && pwd)"
else
  die "找不到 docker-compose.yml（已尝试 $TARGET 与项目根目录）。可用 WV_HOME 指定安装目录。"
fi

if ! command -v docker >/dev/null 2>&1; then
  die "未检测到 docker 命令，无需停止。"
fi

if docker compose version >/dev/null 2>&1; then
  COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE=(docker-compose)
else
  die "缺少 Docker Compose，无法停止服务。"
fi

log "停止 WatchVuln 服务（目录: $WORKDIR）..."
cd "$WORKDIR"

# 列出将要停止的容器（若一个都没有则提示但仍执行 down 以清理残留网络）
RUNNING="$("${COMPOSE[@]}" ps -q 2>/dev/null || true)"
if [ -z "$RUNNING" ]; then
  log "当前没有运行中的 WatchVuln 容器。"
fi

"${COMPOSE[@]}" down

echo
log "============================================================"
log " 已停止 WatchVuln 容器并移除网络。"
log " 数据、配置与镜像均已保留："
log "   数据目录:   $TARGET/data"
log "   配置文件:   $TARGET/data/config.yaml"
log "   数据库:     $TARGET/data/vuln_v3.sqlite3"
log " 重新启动:   cd $WORKDIR && sudo docker compose up -d"
log "============================================================"

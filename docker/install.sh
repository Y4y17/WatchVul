#!/usr/bin/env bash
# WatchVuln Linux 一键部署：自动识别发行版 / 安装 Docker / 构建镜像 / 启动三个服务。
# 用法：sudo bash docker/install.sh
set -euo pipefail

TARGET="${WV_HOME:-/opt/watchvuln}"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TZ_VALUE="${TZ:-Asia/Shanghai}"
WEB_PORT="${HOST_WEB_PORT:-5173}"
API_PORT="${HOST_API_PORT:-8787}"

log() { printf '%s\n' "$*"; }
die() { printf '[错误] %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "请用 root 运行：sudo bash docker/install.sh"
[ -d "$SRC" ] || die "找不到源码目录: $SRC"

# ---------- 识别发行版 ----------
PKG=""
if [ -f /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  case "${ID:-}" in
    ubuntu|debian|linuxmint|raspbian|pop) PKG="apt" ;;
    centos|rocky|almalinux|rhel|fedora|ol) PKG="dnf" ;;
  esac
fi
if [ -z "$PKG" ]; then
  if command -v apt-get >/dev/null 2>&1; then PKG="apt"
  elif command -v dnf >/dev/null 2>&1; then PKG="dnf"
  elif command -v yum >/dev/null 2>&1; then PKG="yum"
  else die "无法识别包管理器，请手动安装 Docker 与 Docker Compose"; fi
fi
log "[1/6] 发行版包管理器: $PKG"

# ---------- 安装 Docker ----------
if ! command -v docker >/dev/null 2>&1; then
  log "[2/6] 未检测到 Docker，正在安装..."
  if [ "$PKG" = "apt" ]; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io docker-compose-plugin
  else
    $PKG install -y docker docker-compose-plugin || $PKG install -y docker
  fi
  systemctl enable --now docker
else
  log "[2/6] Docker 已安装"
fi

if docker compose version >/dev/null 2>&1; then
  COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE=(docker-compose)
else
  die "缺少 Docker Compose v2。请安装 docker-compose-plugin 后重试"
fi

# ---------- 容器 DNS 自检 ----------
# 构建阶段需要访问 deb.debian.org / proxy.golang.org / registry.npmjs.org。
# 若宿主机 DNS 未正确透传到容器，会出现 "Temporary failure resolving"。
DOCKER_DAEMON_JSON=/etc/docker/daemon.json
if [ ! -s "$DOCKER_DAEMON_JSON" ]; then
  log "      未检测到 Docker daemon 配置，写入公共 DNS 并重启 Docker..."
  mkdir -p /etc/docker
  cat > "$DOCKER_DAEMON_JSON" <<'EOF'
{
  "dns": ["223.5.5.5", "114.114.114.114", "8.8.8.8"]
}
EOF
  systemctl restart docker
  log "      Docker DNS 已配置: 223.5.5.5 / 114.114.114.114 / 8.8.8.8"
elif ! grep -q '"dns"' "$DOCKER_DAEMON_JSON"; then
  log "      $DOCKER_DAEMON_JSON 已存在但未配置 dns，自动补充（原文件备份为 .bak）..."
  cp "$DOCKER_DAEMON_JSON" "$DOCKER_DAEMON_JSON.bak"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$DOCKER_DAEMON_JSON" <<'PY'
import json, sys
p = sys.argv[1]
try:
    with open(p, encoding='utf-8') as f:
        data = json.load(f)
    if not isinstance(data, dict):
        data = {}
except Exception:
    data = {}
data['dns'] = ['223.5.5.5', '114.114.114.114', '8.8.8.8']
with open(p, 'w', encoding='utf-8') as f:
    json.dump(data, f, indent=2, ensure_ascii=False)
    f.write('\n')
PY
    systemctl restart docker
    log "      已补充公共 DNS 并重启 Docker"
  else
    log "      [警告] 系统缺少 python3，无法自动修改；请手动加入 dns 字段后执行 systemctl restart docker:"
    log '             {"dns": ["223.5.5.5", "114.114.114.114", "8.8.8.8"]}'
  fi
fi

# ---------- 准备目录 ----------
mkdir -p "$TARGET/data/ai_docs" "$TARGET/data/backups" "$TARGET/data/logs"
log "[3/6] 部署目录: $TARGET"

# 导入随压缩包携带的数据（配置 / 数据库快照 / 文档 / 备份）
# 使用 -n（no-clobber）避免覆盖已经存在的配置或数据
if [ -d "$SRC/data" ]; then
  log "      导入随包数据: $SRC/data"
  cp -a -n "$SRC/data/." "$TARGET/data/"
fi

if [ ! -f "$TARGET/data/config.yaml" ]; then
  [ -f "$SRC/config.yaml" ] || die "$SRC/config.yaml 不存在，无法初始化配置"
  cp "$SRC/config.yaml" "$TARGET/data/config.yaml"
  log "      已复制默认 config.yaml（请检查模型地址与推送配置）"
fi
if [ ! -f "$TARGET/data/vuln_v3.sqlite3" ]; then
  : > "$TARGET/data/vuln_v3.sqlite3"
  log "      已创建空数据库，采集器首次启动会自动建表"
fi
# 自愈历史损坏配置：旧版 Web 保存配置时曾把布尔写成 "true"/"false" 字符串，
# Go 的 yaml 解析会整份失败，导致采集器启动即退出（日志 cannot unmarshal !!str ... into bool）。
# 由于上面用 -n 导入不会覆盖已存在的 config.yaml，这里就地修复（备份原文件）。
CONFIG_FILE="$TARGET/data/config.yaml"
BOOL_RE='^([[:space:]]*(enable_cve_filter|no_github_search|no_start_message|no_sleep|diff_mode|skip_tls_verify|enabled|full_scan|include_plugin|generate_doc)):[[:space:]]*"?(true|false)"?[[:space:]]*$'
if grep -qE "$BOOL_RE" "$CONFIG_FILE"; then
  log "      检测到 config.yaml 中存在带引号的布尔值（历史 Web 保存 bug），自动修复..."
  cp "$CONFIG_FILE" "$CONFIG_FILE.bak"
  sed -i -E "s/$BOOL_RE/\1: \3/" "$CONFIG_FILE"
fi
chmod 700 "$TARGET/data"
chmod 600 "$CONFIG_FILE"

# ---------- 复制源码 ----------
if [ "$SRC" != "$TARGET/app" ]; then
  log "[4/6] 复制源码到 $TARGET/app ..."
  rm -rf "$TARGET/app.next"
  mkdir -p "$TARGET/app.next"
  tar -C "$SRC" \
    --exclude='.git' --exclude='.workbuddy' --exclude='node_modules' --exclude='*/node_modules' \
    --exclude='dist' --exclude='*/dist' --exclude='*.sqlite3' --exclude='*.exe' \
    --exclude='backups' --exclude='logs' --exclude='ai_docs' --exclude='./data' \
    -cf - . | tar -C "$TARGET/app.next" -xf -
  rm -rf "$TARGET/app.old"
  [ ! -d "$TARGET/app" ] || mv "$TARGET/app" "$TARGET/app.old"
  mv "$TARGET/app.next" "$TARGET/app"
  rm -rf "$TARGET/app.old"
else
  log "[4/6] 源码已在目标目录，跳过复制"
fi

cp "$SRC/docker/docker-compose.yml" "$TARGET/docker-compose.yml"
# AI 深度报告手动触发脚本（安装阶段不执行，部署完成后按需运行）
cp "$SRC/docker/run-ai.sh" "$TARGET/run-ai.sh"
chmod +x "$TARGET/run-ai.sh"
if [ ! -f "$TARGET/.env" ]; then
  cat > "$TARGET/.env" <<EOF
TZ=$TZ_VALUE
HOST_WEB_PORT=$WEB_PORT
HOST_API_PORT=$API_PORT
EOF
fi

# ---------- 构建并启动 ----------
log "[5/6] 构建镜像（首次较慢，需要下载 Go/Node 基础镜像与依赖）..."
cd "$TARGET"
"${COMPOSE[@]}" build

log "[6/6] 启动服务..."
"${COMPOSE[@]}" up -d

# ---------- AI 深度报告：安装阶段不跑，部署完成后手动触发 ----------
# 原因：模型服务可能尚在重启/重载，安装时跑容易整批降级；且初始化耗时不应阻塞部署。
# 部署完成、数据库有漏洞后，执行：bash run-ai.sh
# 该脚本会读取数据库 → 本地粗筛 → 模型精判 → 抓参考链接 → 生成报告 → 落库待审核。

echo
echo "============================================================"
echo " WatchVuln 已部署到 $TARGET"
echo " 控制台:     http://服务器IP:${WEB_PORT}/"
echo " API:        http://服务器IP:${API_PORT}/api/health"
echo " 配置:       $TARGET/data/config.yaml"
echo " 数据库:     $TARGET/data/vuln_v3.sqlite3"
echo " 文档目录:   $TARGET/data/ai_docs"
echo " 查看日志:   ${COMPOSE[*]} logs -f"
echo " 重启服务:   ${COMPOSE[*]} restart"
echo " 停止服务:   ${COMPOSE[*]} down"
echo "============================================================"
echo "AI 深度报告（安装后按需手动执行，不影响安装）："
echo "   cd $TARGET && bash run-ai.sh"
echo "   读取数据库 → 粗筛 → 模型精判 → 抓参考链接 → 生成报告 → 待审核"
echo "============================================================"
echo "注意：如果内网大模型跑在宿主机上，config.yaml 里不要写 127.0.0.1，"
echo "      请改用 host.docker.internal（compose 已配置该映射）。"

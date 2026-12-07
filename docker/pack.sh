#!/usr/bin/env bash
# 生成用于 Linux 安装的离线压缩包 watchvuln-linux.tar.gz
# 用法：bash docker/pack.sh
# 产物包含：完整源码 + 当前 config.yaml + 数据库一致性快照（可选 ai_docs）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/watchvuln-linux.tar.gz"
BUILD="$ROOT/.pack-tmp"
APP="$BUILD/watchvuln-linux"

log() { printf '%s\n' "$*"; }
die() { printf '[错误] %s\n' "$*" >&2; exit 1; }

rm -rf "$BUILD"
mkdir -p "$APP/data/ai_docs" "$APP/data/backups"

log "[1/4] 复制源码..."
tar -C "$ROOT" \
  --exclude='./.git' --exclude='./.workbuddy' --exclude='./.pack-tmp' --exclude='./_*' \
  --exclude='./node_modules' --exclude='dashboard/node_modules' \
  --exclude='dashboard/dist' --exclude='dashboard/preview-*.png' \
  --exclude='*.sqlite3' --exclude='*.sqlite3-wal' --exclude='*.sqlite3-shm' \
  --exclude='*.exe' --exclude='./backups' --exclude='./logs' --exclude='error.txt' \
  --exclude='./ai_docs' --exclude='./data' \
  --exclude='./watchvuln-linux.tar.gz' \
  -cf - . | tar -C "$APP" -xf -

log "[2/4] 写入配置与数据快照..."
[ -f "$ROOT/config.yaml" ] || die "缺少 config.yaml"
cp "$ROOT/config.yaml" "$APP/data/config.yaml"

if [ -f "$ROOT/vuln_v3.sqlite3" ]; then
  python - "$ROOT/vuln_v3.sqlite3" "$APP/data/vuln_v3.sqlite3" <<'PY'
import sqlite3, sys
src_path, dst_path = sys.argv[1], sys.argv[2]
src = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True, timeout=30)
dst = sqlite3.connect(dst_path, timeout=30)
try:
    src.backup(dst)
finally:
    dst.close()
    src.close()
print("      数据库一致性快照已生成（含 WAL 中未落盘数据）")
PY
else
  log "      未找到 vuln_v3.sqlite3，安装脚本将创建空库"
fi

if [ -d "$ROOT/ai_docs" ]; then
  cp -a "$ROOT/ai_docs/." "$APP/data/ai_docs/" 2>/dev/null || true
fi

cat > "$APP/INSTALL.txt" <<'EOF'
WatchVuln Linux 一键安装包
==========================

1. 上传到 Linux 任意目录并解压：
     tar -xzf watchvuln-linux.tar.gz
     cd watchvuln-linux

2. 一键安装（需要 root）：
     sudo bash docker/install.sh

   脚本会自动安装 Docker、构建镜像、启动采集器 / API / Web 三个服务。
   随包携带的 config.yaml 与数据库快照会自动导入 /opt/watchvuln/data/。

3. 访问：
     http://服务器IP:5173/       默认账号 admin / admin123
     http://服务器IP:8787/api/health

4. 重要提醒：
   - 压缩包内 config.yaml 含钉钉 Token / AI API Key，请勿外传。
   - 若内网大模型跑在 Linux 宿主机本机，config.yaml 的 base_url
     必须写成 http://host.docker.internal:端口/v1，不能写 127.0.0.1。
   - 若模型在局域网其他机器（如 192.168.0.88:30000），原样保留即可。
   - 端口可用环境变量覆盖：HOST_WEB_PORT=8080 HOST_API_PORT=8888。

5. 运维命令（在 /opt/watchvuln 下执行）：
     docker compose logs -f
     docker compose restart
     docker compose down

详细文档见 docker/README.md 与 dashboard/README.md。
EOF

log "[3/4] 打包..."
rm -f "$OUT"
tar -C "$BUILD" -czf "$OUT" watchvuln-linux

log "[4/4] 清理并校验..."
rm -rf "$BUILD"
[ -s "$OUT" ] || die "压缩包生成失败"
log "完成: $OUT"
du -h "$OUT"
log "顶层结构:"
tar -tzf "$OUT" | grep -E '^watchvuln-linux/(INSTALL.txt|config.yaml|docker/|data/|go.mod|main.go|dashboard/package.json)' | head -20

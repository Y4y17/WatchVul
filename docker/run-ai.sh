#!/usr/bin/env bash
# WatchVuln — 安装后手动触发 AI 深度报告生成
#
# 流程：读取数据库全量漏洞 → 本地宽口径粗筛 → 模型精判 → 抓取参考链接 →
#       生成深度报告（六字段 + 技术深度分析 + POC 标注）→ 落库为待审核文档。
# 不采集、不推送，只生成可审核文档；已有文档的漏洞默认跳过，不覆盖审核结果。
#
# 用法（部署完成后）：
#   cd /opt/watchvuln && bash run-ai.sh
#   bash run-ai.sh --max 50          # 最多生成 50 份（0=不限）
#   bash run-ai.sh --scan 200        # 最多扫描前 200 条漏洞
#   bash run-ai.sh --force           # 强制重新生成（会复位审核状态）
#   WV_BOOTSTRAP_MAX=0 bash run-ai.sh  # 环境变量同样生效
set -euo pipefail

TARGET="${WV_HOME:-/opt/watchvuln}"
MAX_DOCS="${WV_BOOTSTRAP_MAX:-20}"
MAX_SCAN="${WV_BOOTSTRAP_MAX_SCAN:-0}"
FORCE="${WV_BOOTSTRAP_FORCE:-0}"

log() { printf '%s\n' "$*"; }
die() { printf '[错误] %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --max)    MAX_DOCS="${2:?--max 需要一个数字}"; shift 2 ;;
    --scan)   MAX_SCAN="${2:?--scan 需要一个数字}"; shift 2 ;;
    --force)  FORCE=1; shift ;;
    -h|--help)
      sed -n '2,13p' "${BASH_SOURCE[0]}"
      exit 0 ;;
    *) die "未知参数: $1（用 --help 查看用法）" ;;
  esac
done

[ -f "$TARGET/docker-compose.yml" ] || die "找不到 $TARGET/docker-compose.yml，请确认已执行 install.sh"
DB="$TARGET/data/vuln_v3.sqlite3"
[ -f "$DB" ] || die "找不到数据库 $DB"

if docker compose version >/dev/null 2>&1; then
  COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE=(docker-compose)
else
  die "缺少 Docker Compose，请先安装 docker-compose-plugin"
fi

ARGS=(--config /data/config.yaml --ai-bootstrap --ai-bootstrap-max "$MAX_DOCS")
if [ "$MAX_SCAN" -gt 0 ] 2>/dev/null; then
  ARGS+=(--ai-bootstrap-max-scan "$MAX_SCAN")
fi
if [ "$FORCE" = "1" ]; then
  ARGS+=(--ai-bootstrap-force)
fi

mkdir -p "$TARGET/data/logs" "$TARGET/data/ai_docs"

echo "============================================================"
log " AI 深度报告初始化（手动触发）"
log " 安装目录:   $TARGET"
log " 最多生成:   ${MAX_DOCS} 份（0=不限）"
log " 最多扫描:   ${MAX_SCAN} 条（0=全量）"
log " 强制重生成: ${FORCE}"
log " 报告目录:   $TARGET/data/ai_docs"
log " 运行日志:   $TARGET/data/logs/ai-bootstrap.log"
echo "============================================================"

cd "$TARGET"
if "${COMPOSE[@]}" run --rm -T collector "${ARGS[@]}" 2>&1 | tee "$TARGET/data/logs/ai-bootstrap.log"; then
  echo
  log "[完成] 报告已写入 $TARGET/data/ai_docs 并落库为待审核。"
  log "        可在 Web「AI 情报」页在线查看/编辑/审核。"
else
  echo
  die "初始化未完全成功，详情见 $TARGET/data/logs/ai-bootstrap.log"
fi

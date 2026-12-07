#!/usr/bin/env bash
# WatchVuln AI 文档生成一键联调测试
# ------------------------------------------------------------------
# 用真实 config.yaml 里的内网大模型，跑通「粗筛→精判→六字段文档→落库」，
# 结果写入 web_ai_docs，可在 Web「AI 情报」页看到并审核。不推送、不发钉钉。
#
# 用法：
#   bash docker/test-ai.sh                        # 在项目根目录跑，用项目 config.yaml 与数据库
#   WV_CONFIG=/opt/watchvuln/data/config.yaml bash docker/test-ai.sh
#   WV_LIVE_DB=/opt/watchvuln/data/vuln_v3.sqlite3 bash docker/test-ai.sh
#   WV_TIMEOUT=300 bash docker/test-ai.sh         # 单请求超时（秒），模型慢时调大
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="${WV_CONFIG:-$ROOT/config.yaml}"
log() { printf '%s\n' "$*"; }
die() { printf '[错误] %s\n' "$*" >&2; exit 1; }

[ -f "$CONFIG" ] || die "找不到配置文件: $CONFIG（可用 WV_CONFIG 指定）"
command -v go >/dev/null 2>&1 || die "本机未安装 Go；请在带 Go 的构建机执行，并用 WV_LIVE_DB 指向数据库文件"

cd "$ROOT"

# 从 config.yaml 读取 db_conn 作为默认数据库路径（避免依赖调用方猜）
DB_FROM_CFG="$(python3 - "$CONFIG" <<'PY' 2>/dev/null || true
import re, sys
text = open(sys.argv[1], encoding='utf-8').read()
m = re.search(r'^\s*db_conn:\s*["\']?([^"\'\s#]+)', text, re.M)
if not m:
    sys.exit(0)
v = m.group(1)
for p in ('sqlite3://', 'sqlite://'):
    v = v.replace(p, '')
print(v)
PY
)"
DB_TARGET="${WV_LIVE_DB:-${DB_FROM_CFG:-vuln_v3.sqlite3}}"
if [ "$DB_TARGET" = "vuln_v3.sqlite3" ] && [ -f "$ROOT/$DB_TARGET" ]; then
  DB_TARGET="$ROOT/$DB_TARGET"
fi
[ -f "$DB_TARGET" ] || die "找不到数据库: $DB_TARGET（可用 WV_LIVE_DB 指定）"

# 读取 AI 超时，模型冷启动慢时可临时调高本次测试超时（不改配置文件）
TIMEOUT="${WV_TIMEOUT:-}"
export WV_AI_LIVE=1
export WV_CONFIG="$CONFIG"
export WV_LIVE_DB="$DB_TARGET"
if [ -n "$TIMEOUT" ]; then
  export WV_LIVE_TIMEOUT="$TIMEOUT"
fi

log "============================================================"
log " WatchVuln AI 文档生成联调测试（真实模型，会写入一条测试记录）"
log " 配置文件: $CONFIG"
log " 数据库:   $DB_TARGET"
log " 说明:     不推送钉钉/飞书；测试记录可在 Web「AI 情报」页审核或删除"
log "============================================================"
echo

go test ./ctrl -run TestAILiveIngestIntoDB -v -count=1

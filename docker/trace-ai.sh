#!/usr/bin/env bash
# WatchVuln AI 全流程「可观测」本地测试
# ------------------------------------------------------------------
# 从数据库读取全量漏洞 → 本地词典粗筛 → 逐条调用真实模型精判 →
# 逐条生成六字段报告 → 逐条落库。每一步的输入输出全部打印到终端。
#
# 用来直观验证「一条命中漏洞 = 一次精判 + 一份独立报告 + 一条落库记录」。
# 测试在数据库【副本】上运行，绝不修改你的真实 vuln_v3.sqlite3。
#
# 用法：
#   bash docker/trace-ai.sh                        # 默认生成 2 份报告演示
#   WV_TRACE_MAX_DOCS=5 bash docker/trace-ai.sh    # 生成 5 份
#   WV_CONFIG=/opt/watchvuln/data/config.yaml WV_LIVE_DB=/opt/watchvuln/data/vuln_v3.sqlite3 bash docker/trace-ai.sh
#   WV_TRACE_TIMEOUT=120 bash docker/trace-ai.sh   # 模型冷启动慢时调高单请求超时
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="${WV_CONFIG:-$ROOT/config.yaml}"
log() { printf '%s\n' "$*"; }
die() { printf '[错误] %s\n' "$*" >&2; exit 1; }

[ -f "$CONFIG" ] || die "找不到配置文件: $CONFIG（可用 WV_CONFIG 指定）"
command -v go >/dev/null 2>&1 || die "本机未安装 Go；请在带 Go 的构建机执行"

cd "$ROOT"

# 从 config.yaml 读取 db_conn 作为默认数据库路径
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

MAX_DOCS="${WV_TRACE_MAX_DOCS:-2}"
MAX_SCAN="${WV_TRACE_MAX_SCAN:-0}"

log "============================================================"
log " AI 全流程可观测测试（真实模型，数据库副本，不改真实库）"
log " 配置文件: $CONFIG"
log " 数据库:   $DB_TARGET"
log " 生成报告: $MAX_DOCS 份（每份对应一条漏洞）"
log " 说明:     每一步输入输出都会打印；不推送、不写真实库"
log "============================================================"
echo

export WV_TRACE=1
export WV_CONFIG="$CONFIG"
export WV_LIVE_DB="$DB_TARGET"
export WV_TRACE_MAX_DOCS="$MAX_DOCS"
export WV_TRACE_MAX_SCAN="$MAX_SCAN"
if [ -n "${WV_TRACE_TIMEOUT:-}" ]; then
  export WV_TRACE_TIMEOUT="$WV_TRACE_TIMEOUT"
fi

# 完整日志同时存一份到文件，方便回看
LOGFILE="$ROOT/ai_trace_output.log"
go test ./ctrl -run TestAIBootstrapObservablePipeline -v -count=1 -timeout 30m 2>&1 | tee "$LOGFILE"
log ""
log "完整输出已保存到: $LOGFILE"

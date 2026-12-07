// 通用工具函数

// 严重度 -> CSS 变量 class
export function sevClass(severity) {
  switch (severity) {
    case '严重': return 'sev-critical'
    case '高危': return 'sev-high'
    case '中危': return 'sev-medium'
    case '低危': return 'sev-low'
    default: return 'sev-other'
  }
}

// 严重度 -> 英文代号（用于极简标签）
export function sevCode(severity) {
  switch (severity) {
    case '严重': return 'CRIT'
    case '高危': return 'HIGH'
    case '中危': return 'MED'
    case '低危': return 'LOW'
    case '未评级': return 'N/A'
    default: return '—'
  }
}

// 数字补零格式化（仪表盘读数风格）
export function pad(n, len = 3) {
  return String(n ?? 0).padStart(len, '0')
}

// 时间格式化：YYYY-MM-DD HH:MM:SS -> MM/DD HH:MM
export function shortTime(v) {
  if (!v) return '—'
  const m = String(v).match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})/)
  return m ? `${m[2]}/${m[3]} ${m[4]}:${m[5]}` : String(v).slice(0, 16)
}

// 文件大小格式化
export function formatBytes(n) {
  const v = Number(n) || 0
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
}

// 截断文本
export function truncate(s, n = 90) {
  if (!s) return ''
  return s.length > n ? s.slice(0, n) + '…' : s
}

// 相对时间
export function relativeTime(iso) {
  if (!iso) return '—'
  const diff = (Date.now() - new Date(iso).getTime()) / 1000
  if (diff < 60) return `${Math.floor(diff)}s ago`
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`
  return `${Math.floor(diff / 86400)}d ago`
}

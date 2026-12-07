// 统一 API 层：所有请求走 /api，携带 Cookie 凭证
import { useCallback, useEffect, useRef, useState } from 'react'

export async function request(path, { method = 'GET', body, signal } = {}) {
  const res = await fetch(`/api${path}`, {
    method,
    credentials: 'same-origin',
    signal,
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  let json
  try {
    json = await res.json()
  } catch {
    throw new Error(`HTTP ${res.status} 响应异常`)
  }
  if (!res.ok || json.ok === false) {
    const err = new Error(json.error || `HTTP ${res.status}`)
    err.code = json.code
    err.status = res.status
    if (json.retry_after != null) err.retry_after = json.retry_after
    if (json.remaining != null) err.remaining = json.remaining
    throw err
  }
  return json.data
}

export const api = {
  get: (path, signal) => request(path, { signal }),
  post: (path, body) => request(path, { method: 'POST', body }),
  patch: (path, body) => request(path, { method: 'PATCH', body }),
  put: (path, body) => request(path, { method: 'PUT', body }),
  del: (path) => request(path, { method: 'DELETE' }),
}

/** 下载二进制/文本文件：自动解析错误 JSON，文件名由响应头决定 */
export async function download(path, fallbackName = 'download') {
  const res = await fetch(`/api${path}`, { credentials: 'same-origin' })
  const type = res.headers.get('content-type') || ''
  if (!res.ok || type.includes('application/json')) {
    const json = await res.json().catch(() => ({}))
    throw new Error(json.error || `HTTP ${res.status}`)
  }
  const disposition = res.headers.get('content-disposition') || ''
  // 优先取 RFC 5987 的 UTF-8 文件名（中文名），再回退到 ASCII filename。
  const star = disposition.match(/filename\*=UTF-8''([^;]+)/i)
  const match = disposition.match(/filename="?([^";]+)"?/i)
  let filename = fallbackName
  if (star) {
    try { filename = decodeURIComponent(star[1].trim()) } catch { filename = star[1].trim() }
  } else if (match) {
    filename = match[1]
  }
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  return filename
}

export function qs(params) {
  const sp = new URLSearchParams()
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== '' && v != null && v !== undefined) sp.set(k, String(v))
  }
  const s = sp.toString()
  return s ? `?${s}` : ''
}

/** 声明式查询：依赖变化自动重新拉取，支持手动 reload 与轮询 */
export function useQuery(fetcher, deps = [], { interval = 0 } = {}) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(true)
  const [nonce, setNonce] = useState(0)
  const fetcherRef = useRef(fetcher)
  fetcherRef.current = fetcher

  const reload = useCallback(() => setNonce((n) => n + 1), [])

  useEffect(() => {
    let alive = true
    setLoading(true)
    fetcherRef.current()
      .then((d) => { if (alive) { setData(d); setError(null) } })
      .catch((e) => { if (alive) setError(e.message || String(e)) })
      .finally(() => { if (alive) setLoading(false) })
    return () => { alive = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, nonce])

  useEffect(() => {
    if (!interval) return undefined
    const timer = setInterval(() => {
      fetcherRef.current().then((d) => { setData(d); setError(null) }).catch(() => {})
    }, interval)
    return () => clearInterval(timer)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [interval, ...deps])

  return { data, error, loading, reload, setData }
}

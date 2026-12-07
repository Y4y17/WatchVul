/**
 * WatchVuln 控制台 · 生产静态 Web 服务
 * ---------------------------------------------------------------
 * 零第三方依赖：托管 dashboard/dist，并把 /api 反向代理到本地 API（8787）。
 * 用于 Windows 服务化部署，替代开发期的 Vite dev server。
 */
import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const DIST = path.resolve(__dirname, '..', 'dist')
const PORT = Number(process.env.WEB_PORT || 5173)
const API_HOST = process.env.API_HOST || '127.0.0.1'
const API_PORT = Number(process.env.API_PORT || 8787)

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.map': 'application/json; charset=utf-8',
}

function proxy(req, res) {
  const upstream = http.request({
    hostname: API_HOST,
    port: API_PORT,
    method: req.method,
    path: req.url,
    headers: { ...req.headers, host: `${API_HOST}:${API_PORT}` },
  }, (up) => {
    res.writeHead(up.statusCode || 502, up.headers)
    up.pipe(res)
  })
  upstream.on('error', (err) => {
    res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' })
    res.end(JSON.stringify({ ok: false, error: `API 不可用: ${err.message}` }))
  })
  req.pipe(upstream)
}

const server = http.createServer((req, res) => {
  if (req.url === '/api' || req.url.startsWith('/api/')) return proxy(req, res)

  let pathname
  try {
    pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname)
  } catch {
    res.writeHead(400).end('Bad Request')
    return
  }

  let file = path.resolve(DIST, `.${pathname}`)
  if (file !== DIST && !file.startsWith(`${DIST}${path.sep}`)) {
    res.writeHead(403).end('Forbidden')
    return
  }
  if (!fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    file = path.join(DIST, 'index.html')
  }
  if (!fs.existsSync(file)) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' })
    res.end('未找到构建产物，请先执行 npm run build')
    return
  }

  const ext = path.extname(file).toLowerCase()
  res.writeHead(200, {
    'Content-Type': MIME[ext] || 'application/octet-stream',
    'Cache-Control': ext === '.html' ? 'no-store' : 'public, max-age=3600',
  })
  fs.createReadStream(file).pipe(res)
})

const HOST = process.env.HOST || '127.0.0.1'
server.listen(PORT, HOST, () => {
  console.log(`[web] WatchVuln 控制台: http://${HOST}:${PORT}`)
  console.log(`[web] 静态目录: ${DIST}`)
  console.log(`[web] API 代理: http://${API_HOST}:${API_PORT}`)
})

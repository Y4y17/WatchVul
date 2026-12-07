/**
 * 本地截图脚本：登录仪表盘并截取核心页面，用于 README 展示。
 * 仅在本地运行，产物输出到 .github/assets/。
 * 运行：node screenshot.mjs
 */
import { chromium } from 'playwright-core'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'

const CHROME = path.join(os.homedir(), 'AppData', 'Local', 'ms-playwright', 'chromium-1228', 'chrome-win64', 'chrome.exe')
const BASE = 'http://127.0.0.1:5173'
const OUT = path.resolve('..', '.github', 'assets')
fs.mkdirSync(OUT, { recursive: true })

const PAGES = [
  { file: 'dashboard-home.png', url: '/#/dashboard', name: '01-总览' },
  { file: 'dashboard-vulns.png', url: '/#/vulns', name: '02-漏洞库' },
  { file: 'dashboard-ai-intel.png', url: '/#/ai-intel', name: '03-AI情报' },
  { file: 'dashboard-logs.png', url: '/#/logs', name: '04-日志中心' },
  { file: 'dashboard-sources.png', url: '/#/sources', name: '05-数据源' },
]

const browser = await chromium.launch({ executablePath: CHROME, headless: true })
const ctx = await browser.newContext({ viewport: { width: 1600, height: 950 }, deviceScaleFactor: 2 })
const page = await ctx.newPage()

// 登录
await page.goto(BASE + '/#/login', { waitUntil: 'networkidle' })
await page.fill('input[autocomplete="username"]', 'admin')
await page.fill('input[type="password"]', 'admin123')
await page.click('.login-submit')
await page.waitForTimeout(2500)
console.log('logged in, url =', page.url())

for (const p of PAGES) {
  try {
    await page.goto(BASE + p.url, { waitUntil: 'networkidle' })
    await page.waitForTimeout(1800)
    await page.screenshot({ path: path.join(OUT, p.file) })
    console.log('saved', p.file)
  } catch (e) {
    console.log('failed', p.file, e.message)
  }
}
await browser.close()

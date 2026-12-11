/**
 * AI 报告 ZIP 导出结构测试
 * ---------------------------------------------------------------
 * 校验：批量/单条导出的目录结构、命名规则、重名避免、ZIP 包可被标准工具解压。
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'

import { buildAIDocExportFiles } from './api.js'
import { createZip } from './xlsx.js'

const row = (over = {}) => ({
  id: 1,
  cve: 'CVE-2026-149140',
  vuln_key: 'CNVD-2026-0001',
  title: 'SGLang through 1.0.0 contains a denial of service',
  product: 'SGLang',
  doc_json: JSON.stringify({ product: 'SGLang', name: 'SGLang through 1.0.0 contains a denial of service' }),
  doc_markdown: '# 测试报告\n内容',
  ...over,
})

test('批量导出结构：漏洞报告/产品名/产品名-漏洞名-编号.md', () => {
  const files = buildAIDocExportFiles([
    row(),
    row({ id: 2, cve: 'CVE-2026-0002', doc_json: JSON.stringify({ product: 'LangChain', name: 'LangChain 注入' }) }),
  ])
  assert.equal(files.length, 2)
  assert.equal(files[0].name, '漏洞报告/SGLang/SGLang-SGLang through 1.0.0 contains a denial o-CVE-2026-149140.md')
  assert.ok(files[1].name.startsWith('漏洞报告/LangChain/LangChain-LangChain 注入-'))
  assert.equal(Buffer.from(files[0].data).toString('utf8'), '# 测试报告\n内容')
})

test('单条导出结构：产品名/产品名-漏洞名-编号.md', () => {
  const files = buildAIDocExportFiles([row()], { root: '' })
  assert.equal(files.length, 1)
  assert.ok(files[0].name.startsWith('SGLang/SGLang-SGLang through 1.0.0 contains a denial o-'))
  assert.ok(files[0].name.endsWith('-CVE-2026-149140.md'))
})

test('同一产品文件名重复时自动加序号，不覆盖', () => {
  const dup = row()
  const files = buildAIDocExportFiles([dup, dup, dup])
  assert.equal(new Set(files.map((f) => f.name)).size, 3)
  assert.match(files[1].name, /-2\.md$/)
  assert.match(files[2].name, /-3\.md$/)
})

test('产品名缺失时兜底为编号，文件名结构稳定', () => {
  const files = buildAIDocExportFiles([row({ product: '', doc_json: '{}' })])
  assert.ok(files[0].name.startsWith('漏洞报告/CVE-2026-149140/CVE-2026-149140-'))
})

test('生成的 ZIP 可由系统 unzip 解压且路径完整', () => {
  if (process.platform === 'win32') return // Windows 无内置 unzip，跳过
  const files = buildAIDocExportFiles([row()])
  const zip = createZip(files)
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'wv-aizip-'))
  const zipPath = path.join(tmp, 'report.zip')
  fs.writeFileSync(zipPath, zip)
  try {
    execFileSync('unzip', ['-t', zipPath], { stdio: 'pipe' })
    execFileSync('unzip', ['-o', zipPath], { cwd: tmp, stdio: 'pipe' })
    const extracted = path.join(tmp, files[0].name)
    assert.equal(fs.readFileSync(extracted, 'utf8'), '# 测试报告\n内容')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

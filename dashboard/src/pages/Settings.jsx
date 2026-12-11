import { useEffect, useState } from 'react'
import { api, useQuery } from '../api.js'
import {
  PageHead, Button, Field, TextInput, TextArea, Switch, Panel, Toast, Pill, Modal,
} from '../components/ui.jsx'

const BOOLEAN_FIELDS = [
  { key: 'enable_cve_filter', label: 'CVE 跨源去重', desc: '同一 CVE 只推送一次' },
  { key: 'no_github_search', label: '关闭 GitHub 检索', desc: '关闭后不搜索公开利用链接' },
  { key: 'no_start_message', label: '关闭启动通知', desc: '不推送"初始化完成"消息' },
  { key: 'no_sleep', label: '关闭夜间休眠', desc: '设为开启则 24 小时不间断巡检' },
  { key: 'diff_mode', label: '增量模式', desc: '仅检查更新并推送后退出' },
  { key: 'skip_tls_verify', label: '跳过 TLS 校验', desc: '仅调试时使用' },
]

const TABS = [
  { key: 'params', label: '运行参数', code: 'PARAMETERS' },
  { key: 'ai', label: 'AI 筛选', code: 'AI FILTER' },
  { key: 'pushers', label: '推送渠道', code: 'NOTIFICATIONS' },
  { key: 'raw', label: 'config.yaml', code: 'RAW CONFIG' },
]

function arrayToText(arr) { return (arr || []).join('\n') }
function textToArray(text) { return String(text || '').split(/[\n,]/).map((s) => s.trim()).filter(Boolean) }

function PusherFields({ meta, values, onChange }) {
  if (!meta) return null
  return meta.fields.map((f) => (
    <Field key={f.key} label={f.label} hint={f.secret ? '掩码值表示保持原凭证不变' : undefined}>
      <TextInput
        type={f.secret ? 'password' : 'text'}
        value={values[f.key] ?? ''}
        onChange={(v) => onChange(f.key, v)}
        placeholder={f.secret ? '••••••••' : ''}
      />
    </Field>
  ))
}

export default function Settings({ user }) {
  const isAdmin = user.role === 'admin'
  const [tab, setTab] = useState('params')
  const [toast, setToast] = useState('')
  const [busy, setBusy] = useState(false)

  /* --- 运行参数 --- */
  const paramsQuery = useQuery(() => api.get('/settings'), [])
  const [form, setForm] = useState(null)
  useEffect(() => { if (paramsQuery.data) setForm({ ...paramsQuery.data }) }, [paramsQuery.data])

  /* --- AI 筛选 --- */
  const aiQuery = useQuery(() => api.get('/ai/config'), [])
  const [aiForm, setAiForm] = useState(null)
  const [aiTest, setAiTest] = useState(null)
  const [testingAI, setTestingAI] = useState(false)
  useEffect(() => { if (aiQuery.data) setAiForm({ ...aiQuery.data }) }, [aiQuery.data])
  const setAI = (key, value) => setAiForm((f) => ({ ...f, [key]: value }))

  const saveAI = async () => {
    setBusy(true)
    try {
      await api.patch('/ai/config', {
        enabled: !!aiForm.enabled,
        push_only_related: aiForm.push_only_related !== false,
        base_url: aiForm.base_url,
        model: aiForm.model,
        api_key: aiForm.api_key,
        timeout_sec: Number(aiForm.timeout_sec) || 30,
        min_confidence: Number(aiForm.min_confidence) || 0.6,
        full_scan: !!aiForm.full_scan,
        include_plugin: !!aiForm.include_plugin,
        generate_doc: !!aiForm.generate_doc,
        doc_dir: aiForm.doc_dir,
        keywords: textToArray(aiForm.keywords_text ?? arrayToText(aiForm.keywords)),
      })
      setToast('AI 筛选配置已保存，采集器在线时自动热加载')
      aiQuery.reload()
    } catch (e) {
      setToast(`保存失败：${e.message}`)
    } finally {
      setBusy(false)
    }
  }

  const testAI = async () => {
    setTestingAI(true)
    setAiTest(null)
    try {
      const r = await api.post('/ai/test', aiForm)
      setAiTest({ ok: true, text: `连通成功：${r.endpoint}（HTTP ${r.status}）` })
    } catch (e) {
      setAiTest({ ok: false, text: e.message })
    } finally {
      setTestingAI(false)
    }
  }

  /* --- 推送渠道 --- */
  const pusherQuery = useQuery(() => api.get('/pushers'), [])
  const typesQuery = useQuery(() => api.get('/pusher-types'), [])
  const [pushers, setPushers] = useState([])
  const [editor, setEditor] = useState(null)
  const [editorForm, setEditorForm] = useState({})
  useEffect(() => { if (pusherQuery.data) setPushers(pusherQuery.data.items) }, [pusherQuery.data])
  const types = typesQuery.data?.items || []

  /* --- 原始配置 --- */
  const rawQuery = useQuery(() => api.get('/config/raw'), [])
  const [rawText, setRawText] = useState('')
  useEffect(() => { if (rawQuery.data) setRawText(rawQuery.data.text) }, [rawQuery.data])

  const set = (key, value) => setForm((f) => ({ ...f, [key]: value }))

  /* --- 保存运行参数 --- */
  const saveParams = async () => {
    setBusy(true)
    try {
      const payload = {
        interval: form.interval,
        sources: form.sources,
        cve_cvss_min: Number(form.cve_cvss_min) || 7,
        white_keywords: textToArray(form.white_text),
        black_keywords: textToArray(form.black_text),
        proxy: form.proxy,
        cnvd_cookie: form.cnvd_cookie ?? '',
      }
      for (const f of BOOLEAN_FIELDS) payload[f.key] = !!form[f.key]
      await api.patch('/settings', payload)
      setToast('运行参数已保存，采集器在线时自动热加载')
      paramsQuery.reload()
    } catch (e) {
      setToast(`保存失败：${e.message}`)
    } finally {
      setBusy(false)
    }
  }

  /* --- 推送渠道 --- */
  const openCreate = () => {
    setEditor({ index: -1 })
    setEditorForm({ type: 'dingding' })
  }
  const openEdit = (p) => {
    setEditor({ index: p.index })
    setEditorForm({ ...p })
  }
  const savePusher = async () => {
    setBusy(true)
    try {
      const payload = { ...editorForm }
      delete payload.index
      delete payload.label
      if (editor.index < 0) await api.post('/pushers', payload)
      else await api.patch(`/pushers/${editor.index}`, payload)
      setToast('推送渠道已保存，采集器在线时自动热加载')
      setEditor(null)
      pusherQuery.reload()
    } catch (e) {
      setToast(`保存失败：${e.message}`)
    } finally {
      setBusy(false)
    }
  }
  const deletePusher = async (p) => {
    setBusy(true)
    try {
      await api.del(`/pushers/${p.index}`)
      setToast('推送渠道已删除')
      pusherQuery.reload()
    } catch (e) {
      setToast(`删除失败：${e.message}`)
    } finally {
      setBusy(false)
    }
  }

  /* --- 原始配置 --- */
  const saveRaw = async () => {
    setBusy(true)
    try {
      await api.put('/config/raw', { text: rawText })
      setToast('config.yaml 已保存（原文件已备份为 config.yaml.bak）')
      rawQuery.reload()
      paramsQuery.reload()
      pusherQuery.reload()
    } catch (e) {
      setToast(`保存失败：${e.message}`)
    } finally {
      setBusy(false)
    }
  }
  const restoreRaw = async () => {
    setBusy(true)
    try {
      const r = await api.post('/config/restore')
      setRawText(r.text)
      setToast('已从 config.yaml.bak 恢复配置')
      rawQuery.reload()
      paramsQuery.reload()
      pusherQuery.reload()
    } catch (e) {
      setToast(`恢复失败：${e.message}`)
    } finally {
      setBusy(false)
    }
  }
  const downloadRaw = () => {
    const blob = new Blob([rawText], { type: 'text/yaml;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'config.yaml'
    a.click()
    URL.revokeObjectURL(url)
  }

  /* --- 测试推送：下发命令，由 Go 采集器执行并回写结果 --- */
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState(null)
  const testPush = async () => {
    setTesting(true)
    setTestResult(null)
    try {
      const cmd = await api.post('/pushers/test', {})
      setToast(`测试命令 #${cmd.id} 已下发，等待采集器执行…`)
      for (let i = 0; i < 30; i += 1) {
        await new Promise((resolve) => setTimeout(resolve, 1000))
        const item = await api.get(`/commands/${cmd.id}`)
        if (item.status === 'done') {
          setTestResult({ ok: true, text: item.result || '测试消息已发送' })
          setToast('测试推送完成')
          break
        }
        if (item.status === 'failed') {
          setTestResult({ ok: false, text: item.error || '未知错误' })
          setToast(`测试推送失败：${item.error || '未知错误'}`)
          break
        }
      }
    } catch (e) {
      setToast(`测试推送失败：${e.message}`)
    } finally {
      setTesting(false)
    }
  }

  const editorMeta = types.find((t) => t.type === editorForm.type)
  const pusherError = pusherQuery.error || typesQuery.error
  const rawError = rawQuery.error

  return (
    <>
      <PageHead
        code="CONFIGURATION / SYSTEM"
        title="系统设置"
        subtitle="运行参数、推送渠道与 config.yaml 原文 · 采集器在线时自动热加载"
        actions={
          tab === 'params' ? (
            <Button variant="accent" onClick={saveParams} disabled={busy || !isAdmin || !form}>保存参数</Button>
          ) : tab === 'ai' ? (
            <>
              <Button onClick={testAI} disabled={testingAI || !isAdmin || !aiForm}>{testingAI ? '测试中…' : '测试连通性'}</Button>
              <Button variant="accent" onClick={saveAI} disabled={busy || !isAdmin || !aiForm}>保存 AI 配置</Button>
            </>
          ) : tab === 'pushers' ? (
            <Button variant="accent" onClick={openCreate} disabled={!isAdmin}>+ 添加渠道</Button>
          ) : (
            <>
              <Button onClick={downloadRaw} disabled={!rawText}>↓ 下载</Button>
              <Button onClick={restoreRaw} disabled={busy || !isAdmin}>↶ 恢复备份</Button>
              <Button variant="accent" onClick={saveRaw} disabled={busy || !isAdmin}>保存 YAML</Button>
            </>
          )
        }
      />
      {!isAdmin && <p className="notice-line mono">⊘ 只读/操作员角色无法修改系统配置。</p>}
      <p className="notice-line mono">✓ 所有变更都写入 ../config.yaml；采集器在线时约 2 秒内自动热加载，下一次巡检即按新配置运行。</p>

      <div className="settings-tabs" role="tablist">
        {TABS.map((t) => (
          <button
            key={t.key}
            role="tab"
            aria-selected={tab === t.key}
            className={`settings-tab ${tab === t.key ? 'is-active' : ''}`}
            onClick={() => { setTab(t.key); if (t.key === 'raw') rawQuery.reload() }}
          >
            <span>{t.label}</span>
            <small className="mono">{t.code}</small>
          </button>
        ))}
      </div>

      {/* ---------- 运行参数 ---------- */}
      {tab === 'params' && (
        <>
          {paramsQuery.error && <p className="form-error" role="alert">加载失败：{paramsQuery.error}</p>}
          {!form ? <p className="panel-empty mono">LOADING CONFIG…</p> : (
            <div className="settings-grid">
              <Panel title="巡检参数" code="SCHEDULER">
                <Field label="检查周期" hint="如 15m、30m、1h">
                  <TextInput value={form.interval} onChange={(v) => set('interval', v)} disabled={!isAdmin} />
                </Field>
                <Field label="CVE 最低推送评分" hint="CVSS 达到该分数才推送；未评分的漏洞不受限制">
                  <TextInput type="number" value={form.cve_cvss_min ?? 7} onChange={(v) => set('cve_cvss_min', v)} disabled={!isAdmin} />
                </Field>
                <Field label="启用的数据源" hint="逗号分隔，例如 avd, nvd, venustech">
                  <TextInput value={form.sources.join(', ')} onChange={(v) => set('sources', textToArray(v))} disabled={!isAdmin} />
                </Field>
                <Field label="产品白名单" hint="每行一个，留空表示不启用">
                  <TextArea value={arrayToText(form.white_text ?? form.white_keywords)} onChange={(v) => set('white_text', v)} disabled={!isAdmin} rows={3} />
                </Field>
                <Field label="产品黑名单" hint="每行一个，标题命中则不推送">
                  <TextArea value={arrayToText(form.black_text ?? form.black_keywords)} onChange={(v) => set('black_text', v)} disabled={!isAdmin} rows={3} />
                </Field>
                <Field label="上游代理" hint="留空表示直连，支持 socks5:// 或 http(s)://">
                  <TextInput value={form.proxy} onChange={(v) => set('proxy', v)} disabled={!isAdmin} />
                </Field>
                <Field
                  label="CNVD Cookie"
                  hint="启用 cnvd 数据源必填。浏览器登录 CNVD 后 F12 → Network → 任意请求复制 Cookie 请求头；掩码表示保持原值，失效时采集器会推送钉钉提醒更换"
                >
                  <TextInput
                    type="password"
                    value={form.cnvd_cookie ?? ''}
                    onChange={(v) => set('cnvd_cookie', v)}
                    disabled={!isAdmin}
                    placeholder="SESSION=xxx; __jsluid_s=yyy"
                  />
                </Field>
              </Panel>

              <Panel title="行为开关" code="BEHAVIOR">
                <div className="switch-list">
                  {BOOLEAN_FIELDS.map((f) => (
                    <div className="switch-row" key={f.key}>
                      <div><strong>{f.label}</strong><p>{f.desc}</p></div>
                      <Switch checked={!!form[f.key]} onChange={(v) => set(f.key, v)} disabled={!isAdmin} />
                    </div>
                  ))}
                </div>
              </Panel>

              <Panel title="连接信息" code="RUNTIME" className="panel-wide">
                <dl className="kv-list mono">
                  <div><dt>数据库</dt><dd>{form.db_conn}</dd></div>
                  <div><dt>配置文件</dt><dd>../config.yaml</dd></div>
                  <div><dt>已配置推送渠道</dt><dd>{(form.pushers || []).length} 个</dd></div>
                </dl>
              </Panel>
            </div>
          )}
        </>
      )}

      {/* ---------- AI 筛选 ---------- */}
      {tab === 'ai' && (
        <>
          {aiQuery.error && <p className="form-error" role="alert">加载失败：{aiQuery.error}</p>}
          <p className="notice-line mono">
            流程：本地词典粗筛（零成本）→ 内网大模型语义精判 → AI 相关漏洞打标并生成情报文档。开启「仅推送 AI 相关」后，非 AI 漏洞照常入库和生成报告，但不会推送。
          </p>
          {aiTest && <p className={`notice-line mono ${aiTest.ok ? 'is-ok' : 'is-error'}`}>{aiTest.text}</p>}
          {!aiForm ? <p className="panel-empty mono">LOADING AI CONFIG…</p> : (
            <div className="settings-grid">
              <Panel title="模型接入" code="MODEL ENDPOINT">
                <div className="switch-list">
                  <div className="switch-row">
                    <div><strong>启用 AI 筛选</strong><p>开启后进行 AI 语义判定并生成情报文档；与「仅推送 AI 相关」配合可过滤普通漏洞推送</p></div>
                    <Switch checked={!!aiForm.enabled} onChange={(v) => setAI('enabled', v)} disabled={!isAdmin} />
                  </div>
                </div>
                <Field label="模型地址" hint="OpenAI 兼容地址；写到 /v1 或只写端口都可以">
                  <TextInput value={aiForm.base_url} onChange={(v) => setAI('base_url', v)} disabled={!isAdmin} placeholder="http://10.0.0.5:8000/v1" />
                </Field>
                <Field label="模型名称" hint="例如 qwen2.5:14b / deepseek-v3">
                  <TextInput value={aiForm.model} onChange={(v) => setAI('model', v)} disabled={!isAdmin} />
                </Field>
                <Field label="API Key" hint="内网模型无需鉴权可留空；掩码表示保持原值">
                  <TextInput type="password" value={aiForm.api_key} onChange={(v) => setAI('api_key', v)} disabled={!isAdmin} placeholder="••••••••" />
                </Field>
                <Field label="超时（秒）">
                  <TextInput type="number" value={aiForm.timeout_sec} onChange={(v) => setAI('timeout_sec', v)} disabled={!isAdmin} />
                </Field>
              </Panel>

              <Panel title="筛选策略" code="SCREENING POLICY">
                <div className="switch-list">
                  <div className="switch-row">
                    <div><strong>仅推送 AI 相关漏洞</strong><p>开启后非 AI 相关漏洞只入库和生成报告（待审核），不推送钉钉；需保持「启用 AI 筛选」开启</p></div>
                    <Switch checked={aiForm.push_only_related !== false} onChange={(v) => setAI('push_only_related', v)} disabled={!isAdmin} />
                  </div>
                  <div className="switch-row">
                    <div><strong>可接入 AI 的产品也算</strong><p>例如能配置 AI 插件、接入大模型的应用</p></div>
                    <Switch checked={!!aiForm.include_plugin} onChange={(v) => setAI('include_plugin', v)} disabled={!isAdmin} />
                  </div>
                  <div className="switch-row">
                    <div><strong>生成 Markdown 文档</strong><p>异步生成六字段文档并写入本地目录</p></div>
                    <Switch checked={!!aiForm.generate_doc} onChange={(v) => setAI('generate_doc', v)} disabled={!isAdmin} />
                  </div>
                  <div className="switch-row">
                    <div><strong>全量精判</strong><p>开启后所有漏洞都送模型，调用量大，一般不建议</p></div>
                    <Switch checked={!!aiForm.full_scan} onChange={(v) => setAI('full_scan', v)} disabled={!isAdmin} />
                  </div>
                </div>
                <Field label="最低置信度" hint="0–1，低于此值不判定为 AI 相关">
                  <TextInput type="number" value={aiForm.min_confidence} onChange={(v) => setAI('min_confidence', v)} disabled={!isAdmin} />
                </Field>
                <Field label="文档输出目录" hint="相对采集器运行目录">
                  <TextInput value={aiForm.doc_dir} onChange={(v) => setAI('doc_dir', v)} disabled={!isAdmin} />
                </Field>
              </Panel>

              <Panel title="本地粗筛词典" code="KEYWORD DICTIONARY" className="panel-wide">
                <TextArea
                  value={aiForm.keywords_text ?? arrayToText(aiForm.keywords)}
                  onChange={(v) => setAI('keywords_text', v)}
                  disabled={!isAdmin}
                  rows={8}
                />
                <p className="form-hint">
                  每行一个关键词。留空表示使用内置词典（Dify / AnythingLLM / AiFlowy / Ollama / PyTorch / 大模型 等）。命中词典只是候选，最终相关性由模型确认；模型不可用时按词典降级判定。
                </p>
              </Panel>
            </div>
          )}
        </>
      )}

      {/* ---------- 推送渠道 ---------- */}
      {tab === 'pushers' && (
        <>
          {pusherError && <p className="form-error" role="alert">加载失败：{pusherError}</p>}
          <div className="pusher-intro">
            <Pill tone="accent">{pushers.length} 个渠道</Pill>
            <span className="mono">支持钉钉 / 飞书 / 企业微信 / Telegram / Slack 等 12 种推送方式，可同时使用</span>
            <Button variant="accent" onClick={testPush} disabled={!isAdmin || testing || !pushers.length}>
              {testing ? '等待采集器执行…' : '↗ 发送测试推送'}
            </Button>
          </div>
          {testResult && (
            <p className={`notice-line mono ${testResult.ok ? 'is-ok' : 'is-error'}`}>
              {testResult.ok ? '成功：' : '失败：'}{testResult.text}
            </p>
          )}
          {!isAdmin && <p className="notice-line mono">仅管理员可触发测试推送。</p>}
          <div className="pusher-grid">
            {pushers.map((p) => (
              <div className="pusher-card" key={p.index}>
                <div className="pusher-card-head">
                  <span className="pusher-icon mono">{p.type.slice(0, 2).toUpperCase()}</span>
                  <div>
                    <h3>{p.label || p.type}</h3>
                    <p className="mono">{p.type}</p>
                  </div>
                  <div className="pusher-card-actions">
                    <button onClick={() => openEdit(p)} disabled={!isAdmin}>编辑</button>
                    <button className="is-danger" onClick={() => deletePusher(p)} disabled={!isAdmin || busy}>删除</button>
                  </div>
                </div>
                <dl className="pusher-fields mono">
                  {(types.find((t) => t.type === p.type)?.fields || []).map((f) => (
                    <div key={f.key}><dt>{f.label}</dt><dd>{p[f.key] ? (f.secret ? '••••••••' : p[f.key]) : '—'}</dd></div>
                  ))}
                </dl>
              </div>
            ))}
          </div>
          {!pushers.length && !pusherQuery.loading && <p className="panel-empty mono">尚未配置推送渠道</p>}
        </>
      )}

      {/* ---------- 原始配置 ---------- */}
      {tab === 'raw' && (
        <>
          {rawError && <p className="form-error" role="alert">加载失败：{rawError}</p>}
          <div className="raw-editor-wrap">
            <div className="raw-editor-head mono">
              <span>../config.yaml</span>
              <span>{rawText.split('\n').length} LINES · {rawText.length} CHARS</span>
            </div>
            <textarea
              className="raw-editor"
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              disabled={!isAdmin}
              spellCheck={false}
              aria-label="config.yaml 原文"
            />
            <div className="raw-editor-foot mono">
              <span>保存前自动备份为 config.yaml.bak · 校验失败将拒绝写入</span>
              <span>TAB 字符与缺少 sources/interval/pusher 会导致校验失败</span>
            </div>
          </div>
        </>
      )}

      {/* ---------- 渠道编辑弹窗 ---------- */}
      {editor && (
        <Modal
          title={editor.index < 0 ? '添加推送渠道' : `编辑 · ${editorForm.label || editorForm.type}`}
          subtitle="NOTIFICATION CHANNEL"
          onClose={() => setEditor(null)}
          footer={
            <>
              <Button onClick={() => setEditor(null)}>取消</Button>
              <Button variant="accent" onClick={savePusher} disabled={busy}>保存渠道</Button>
            </>
          }
        >
          <Field label="推送类型">
            <select
              className="form-input"
              value={editorForm.type}
              onChange={(e) => setEditorForm({ type: e.target.value })}
              disabled={editor.index >= 0}
            >
              {types.map((t) => <option key={t.type} value={t.type}>{t.label} · {t.type}</option>)}
            </select>
          </Field>
          <PusherFields
            meta={editorMeta}
            values={editorForm}
            onChange={(key, value) => setEditorForm((f) => ({ ...f, [key]: value }))}
          />
          <p className="modal-note mono">配置会写入 config.yaml，采集器在线时保存后自动热加载。</p>
        </Modal>
      )}

      <Toast message={toast} onClose={() => setToast('')} />
    </>
  )
}

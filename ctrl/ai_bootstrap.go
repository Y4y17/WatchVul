package ctrl

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/zema1/watchvuln/ent"
	"github.com/zema1/watchvuln/ent/vulninformation"
	"github.com/zema1/watchvuln/grab"
)

// AIBootstrapStats 记录初始化全流程测试的统计结果。
type AIBootstrapStats struct {
	Scanned       int    `json:"scanned"`        // 全量读取的漏洞数
	KeywordHits   int    `json:"keyword_hits"`   // 本地词典命中数
	AIRelevant    int    `json:"ai_relevant"`    // 判定为 AI 相关的漏洞数
	DocsGenerated int    `json:"docs_generated"` // 成功生成并落库的文档数（含降级文档）
	DocsFailed    int    `json:"docs_failed"`    // 生成或落库失败的文档数
	DocsRecovered int    `json:"docs_recovered"` // 补偿轮成功把降级文档替换为 AI 报告的数量
	ModelCalls    int    `json:"model_calls"`    // 实际调用模型的次数
	Duration      string `json:"duration"`       // 总耗时
}

// bootstrapRetryItem 记录需要补偿重试的降级文档。
type bootstrapRetryItem struct {
	v   *grab.VulnInfo
	key string
}

// BootstrapOptions 控制初始化测试的扫描与生成上限。
type BootstrapOptions struct {
	MaxScan int    // 最多扫描多少条漏洞（0 = 全量），用于缩短部署时耗时
	MaxDocs int    // 最多生成多少份文档（0 = 不限）
	Force   bool   // 已存在文档时是否强制重新生成
	DocDir  string // 文档输出目录，空值沿用配置
}

// RunAIBootstrap 在平台部署完成后跑一遍真实 AI 全流程：
//
//	读取数据库全量漏洞 → 本地词典粗筛 → 模型精判（失败降级词典）→
//	六字段文档生成 → 保存 .md → 写入 web_ai_docs（待审核）
//
// 设计要点：
//   - 不采集、不推送，只处理数据库里已有的漏洞，不会发钉钉/飞书消息。
//   - MaxScan / MaxDocs 控制耗时上限（0 表示不限）。
//   - 单条失败只记录、继续下一条，整体不会因个别漏洞中断。
//   - 已存在 web_ai_docs 记录的漏洞默认跳过，避免每次部署覆盖审核过的文档；
//     Force=true 时强制重新生成（审核状态会复位为 pending）。
func (w *WatchVulnApp) RunAIBootstrap(ctx context.Context, opts BootstrapOptions) (*AIBootstrapStats, error) {
	started := time.Now()
	stats := &AIBootstrapStats{}

	if w.db == nil {
		return nil, fmt.Errorf("数据库未初始化，无法执行 AI 初始化测试")
	}
	cfg := w.cfg().AIFilter
	if len(cfg.Keywords) == 0 {
		cfg.Keywords = DefaultAIKeywords
	}
	if opts.DocDir != "" {
		cfg.DocDir = opts.DocDir
	}

	// 0. 模型就绪探测：服务端重启/模型重载期间路由会短暂 404，
	// 先用最小预热请求等待其恢复，避免整批漏洞撞上同一窗口而全量降级。
	// 探测失败不中止流程——后续单条仍会重试，最终走本地降级摘要。
	if cfg.Enabled && cfg.BaseURL != "" {
		if err := waitForAIReady(ctx, cfg, func(format string, args ...any) {
			w.log.Infof("[AI 初始化] "+format, args...)
		}); err != nil {
			w.log.Warnf("[AI 初始化] 模型就绪探测未通过：%s（继续处理，仍失败者将降级）", err)
		}
	}

	// 1. 读取全量漏洞（按创建时间倒序，优先处理新漏洞）
	vulns, err := w.db.VulnInformation.Query().
		Order(vulninformation.ByCreateTime(sql.OrderDesc())).
		All(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取全量漏洞失败: %w", err)
	}
	if opts.MaxScan > 0 && len(vulns) > opts.MaxScan {
		vulns = vulns[:opts.MaxScan]
	}
	stats.Scanned = len(vulns)
	w.log.Infof("[AI 初始化] 扫描漏洞 %d 条", stats.Scanned)

	// 2. 已有的文档记录：默认跳过已生成过的漏洞
	existing := map[string]bool{}
	if !opts.Force && w.bridge != nil && w.bridge.db != nil {
		rows, err := w.bridge.db.Query(`SELECT vuln_key FROM web_ai_docs`)
		if err == nil {
			for rows.Next() {
				var key string
				if rows.Scan(&key) == nil {
					existing[key] = true
				}
			}
			rows.Close()
		}
	}

	// 3. 逐条粗筛 → 精判 → 生成文档 → 落库
	degradedItems := make([]bootstrapRetryItem, 0)
	for i, vi := range vulns {
		if err := ctx.Err(); err != nil {
			return stats, fmt.Errorf("初始化测试被取消: %w", err)
		}
		if opts.MaxDocs > 0 && stats.DocsGenerated+stats.DocsFailed >= opts.MaxDocs {
			w.log.Infof("[AI 初始化] 已达到本次文档生成上限 %d，剩余 %d 条仅做粗筛", opts.MaxDocs, len(vulns)-i)
			break
		}
		v := vulnInfoFromEnt(vi)
		if !opts.Force && existing[v.UniqueKey] {
			continue
		}

		hits := localAIHits(v, cfg)
		if len(hits) == 0 && !cfg.FullScan {
			continue
		}
		stats.KeywordHits++

		// 记录模型调用次数：判定阶段（模型已配置时）会调用一次
		if cfg.BaseURL != "" {
			stats.ModelCalls++
		}
		judgment := w.screenAI(ctx, v, hits)
		if !judgment.Related {
			continue
		}
		stats.AIRelevant++

		// 文档生成阶段（generate_doc=true）再调用一次模型
		if cfg.GenerateDoc && cfg.BaseURL != "" {
			stats.ModelCalls++
		}
		doc, markdown, docPath, degraded, genErr := w.buildBootstrapDoc(ctx, v, judgment, cfg)
		if degraded {
			degradedItems = append(degradedItems, bootstrapRetryItem{v: v, key: v.UniqueKey})
		}
		if genErr != nil {
			stats.DocsFailed++
			w.log.Warnf("[AI 初始化] 文档生成失败 %s: %s", v.UniqueKey, genErr)
			if w.bridge != nil {
				w.bridge.SaveAIDoc(v.UniqueKey, v.Title, string(v.Severity), v.CVE, judgment, nil, "", "", cfg.Model, genErr.Error())
			}
			continue
		}

		if w.bridge != nil {
			w.bridge.SaveAIDoc(v.UniqueKey, v.Title, string(v.Severity), v.CVE, judgment, doc, markdown, docPath, cfg.Model, "")
		}
		stats.DocsGenerated++
		w.log.Infof("[AI 初始化] 文档已生成 %s: %s", v.UniqueKey, docPath)
	}

	// 4. 补偿轮：第一轮因模型失败而降级的文档，等服务端恢复后再试一次。
	// 成功的会覆盖库里的降级文档（SaveAIDoc 会递增版本、复位审核状态为待审核）。
	if len(degradedItems) > 0 && cfg.GenerateDoc && cfg.BaseURL != "" {
		delay := cfg.CompensateDelaySec
		if delay <= 0 {
			delay = 15
		}
		w.log.Infof("[AI 初始化] %d 份文档降级为本地摘要，等待 %d 秒后补偿重试", len(degradedItems), delay)
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(delay) * time.Second):
		}
		if ctx.Err() == nil {
			for _, item := range degradedItems {
				w.log.Infof("[AI 初始化] 补偿重试 %s", item.key)
				stats.ModelCalls += 2 // 精判 + 文档生成
				hits := localAIHits(item.v, cfg)
				j2 := w.screenAI(ctx, item.v, hits)
				if !j2.Related {
					w.log.Infof("[AI 初始化] 补偿后模型判定不相关，保留原降级文档 %s", item.key)
					continue
				}
				doc2, md2, path2, deg2, err2 := w.buildBootstrapDoc(ctx, item.v, j2, cfg)
				if err2 != nil || deg2 {
					// deg2 为 true 但 err2 为 nil 表示模型调用成功、输出却仍不可用（解析失败/内容为空），
					// 不能把 <nil> 直接打进日志，否则看不出补偿为何失败。
					if err2 != nil {
						w.log.Warnf("[AI 初始化] 补偿仍失败 %s: %v", item.key, err2)
					} else {
						w.log.Warnf("[AI 初始化] 补偿仍失败 %s: 模型输出仍不可用，保留本地降级文档", item.key)
					}
					continue
				}
				if w.bridge != nil {
					w.bridge.SaveAIDoc(item.key, item.v.Title, string(item.v.Severity), item.v.CVE, j2, doc2, md2, path2, cfg.Model, "")
				}
				stats.DocsRecovered++
				w.log.Infof("[AI 初始化] 补偿成功 %s: %s", item.key, path2)
			}
		}
	}

	stats.Duration = time.Since(started).Round(time.Millisecond).String()
	return stats, nil
}

// buildBootstrapDoc 生成文档并保存 Markdown 文件；模型不可用/生成失败时降级为本地模板文档，
// 保证初始化流程一定能产出可审核的内容。POC 一律只取真实数据，不编造。
func (w *WatchVulnApp) buildBootstrapDoc(ctx context.Context, v *grab.VulnInfo, j AIJudgment, cfg AIFilterConfig) (*AIDocument, string, string, bool, error) {
	var doc *AIDocument
	var err error
	var refs []RefSnippet
	if cfg.GenerateDoc && cfg.BaseURL != "" {
		// 先抓取参考链接正文（严格超时、失败降级），供模型做深度分析并整合/生成 POC。
		refs = fetchReferenceTexts(ctx, v.References, cfg, func(format string, args ...any) {
			w.log.Warnf("[AI 初始化] "+format, args...)
		})
		if len(refs) > 0 {
			w.log.Infof("[AI 初始化] %s 抓取到 %d 个参考链接正文（共 %d 字符）",
				v.UniqueKey, len(refs), len([]rune(FormatRefsForPrompt(refs))))
		}
		doc, err = w.generateAIDocWithRefs(ctx, v, j, refs)
	}
	degraded := err != nil || doc == nil
	if err != nil {
		w.log.Warnf("[AI 初始化] 模型生成文档失败 %s，降级为本地模板: %s", v.UniqueKey, err)
	}
	if doc == nil {
		// 降级时也把已抓取的参考原文传给模板，保证深度分析章节齐全（明确标注为本地摘要）。
		doc = localFallbackDoc(v, j, refs...)
	}

	markdown := renderAIDocMarkdown(*doc, v, j)
	docPath := ""
	if cfg.DocDir != "" {
		docPath, err = saveAIDocFile(cfg.DocDir, v, markdown, doc)
		if err != nil {
			return nil, "", "", false, fmt.Errorf("保存 Markdown 失败: %w", err)
		}
	}
	return doc, markdown, docPath, degraded, nil
}

// localFallbackDoc 用数据库里的真实字段拼出文档，不调用模型、不编造内容。
// refs 为已抓取到的参考链接正文，用于在模型不可用时仍产出完整的深度分析章节。
// 所有深度字段都明确标注「本地降级摘要、未经 AI 分析」，内容严格取自真实字段，
// 保证审核员能一眼识别质量级别，同时不会让降级报告缺失章节。
func localFallbackDoc(v *grab.VulnInfo, j AIJudgment, refs ...RefSnippet) *AIDocument {
	product := j.Product
	if product == "" || product == "ai" {
		product = v.CVE
	}
	if product == "" {
		product = "官方未披露"
	}
	version := "官方未披露"
	if v.Cpe != "" {
		version = v.Cpe
	}
	detail := v.Description
	if detail == "" {
		detail = "暂无详细描述，请参考情报元数据与参考链接。"
	}
	poc := strings.TrimSpace(v.Poc)
	if poc == "" {
		poc = "暂无公开 POC"
	}
	fix := strings.TrimSpace(v.Solutions)
	if fix == "" {
		fix = "建议参考官方公告获取修复方案。"
	}

	doc := &AIDocument{
		Name:            v.Title,
		Product:         product,
		AffectedVersion: version,
		Detail:          detail,
		POC:             poc,
		Fix:             fix,
	}

	// 降级深度分析：按关键词把原文句子归类，不改写、不推断、不编造。
	// 每类都带统一前缀说明这是本地摘要，避免被误认为 AI 深度分析。
	const prefix = "【本地降级摘要，未经 AI 分析】"
	sentences := splitSentences(v.Description)
	doc.RootCause = prefix + pickSentences(sentences, []string{"because", "due to", "since", "默认", "由于", "因为", "缺陷", "flaw", "weakness"}, 2, detail)
	doc.AttackPath = prefix + pickSentences(sentences, []string{"attack", "exploit", "forge", "bypass", "unauthenticated", "攻击者", "利用", "绕过", "伪造", "注入"}, 2, detail)
	doc.Impact = prefix + pickSentences(sentences, []string{"allow", "lead to", "result in", "impact", "disclose", "execute", "导致", "允许", "影响", "泄露", "执行"}, 2, detail)
	detectionFix := strings.TrimRight(strings.TrimSpace(fix), "。.;；")
	doc.Detection = prefix + "修复建议：" + detectionFix + "。建议结合官方公告与资产清单核查受影响版本，并关注相关 IOC。"
	for _, r := range refs {
		if r.URL != "" {
			doc.RefsUsed = append(doc.RefsUsed, r.URL)
		}
	}
	return doc
}

// splitSentences 把描述按中英文句号/分号切成句子（仅用于降级摘要归类）。
// RE2 不支持后行断言，先把 ". " 替换成 "。"，再统一按标点切分。
func splitSentences(text string) []string {
	norm := strings.ReplaceAll(text, ". ", "。")
	re := regexp.MustCompile(`[。；;]`)
	parts := re.Split(norm, -1)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// pickSentences 从句子里挑最多 limit 句含任意关键词的原文；没有则用 fallback 截断。
func pickSentences(sentences []string, kws []string, limit int, fallback string) string {
	if limit <= 0 {
		limit = 2
	}
	picked := make([]string, 0, limit)
	for _, s := range sentences {
		lower := strings.ToLower(s)
		for _, kw := range kws {
			if strings.Contains(lower, strings.ToLower(kw)) {
				picked = append(picked, s)
				break
			}
		}
		if len(picked) >= limit {
			break
		}
	}
	if len(picked) == 0 {
		return clipText(strings.TrimSpace(fallback), 300)
	}
	return strings.Join(picked, " ")
}

// vulnInfoFromEnt 把 ent 实体转换成采集器通用结构，供 AI 判定/文档生成复用。
func vulnInfoFromEnt(vi *ent.VulnInformation) *grab.VulnInfo {
	return &grab.VulnInfo{
		UniqueKey:    vi.Key,
		Title:        vi.Title,
		Description:  vi.Description,
		Severity:     grab.SeverityLevel(vi.Severity),
		CVE:          vi.Cve,
		Disclosure:   vi.Disclosure,
		Solutions:    vi.Solutions,
		References:   vi.References,
		Tags:         vi.Tags,
		GithubSearch: vi.GithubSearch,
		CvssScore:    vi.CvssScore,
		CvssVector:   vi.CvssVector,
		Cpe:          vi.Cpe,
		Poc:          vi.Poc,
		From:         vi.From,
	}
}

// PrintAIBootstrapSummary 输出初始化测试的可读摘要，供 install.sh 和终端直接展示。
func PrintAIBootstrapSummary(s *AIBootstrapStats) {
	fmt.Println("============================================================")
	fmt.Println(" AI 情报初始化全流程测试完成")
	fmt.Printf(" 全量漏洞: %d  词典命中: %d  AI 相关: %d\n", s.Scanned, s.KeywordHits, s.AIRelevant)
	fmt.Printf(" 生成文档: %d  失败: %d  模型调用: %d  耗时: %s\n",
		s.DocsGenerated, s.DocsFailed, s.ModelCalls, s.Duration)
	fmt.Println(" 文档已写入 web_ai_docs（待审核），可在 Web「AI 情报」页查看")
	fmt.Println("============================================================")
}

// EnsureEnvDocDir 让 DocDir 支持通过环境变量 WV_BOOTSTRAP_DOC_DIR 覆盖；
// 空值沿用 config.yaml 的配置（由 saveAIDocFile 兜底为 ai_docs）。
func EnsureEnvDocDir(dir string) string {
	if d := strings.TrimSpace(os.Getenv("WV_BOOTSTRAP_DOC_DIR")); d != "" {
		return d
	}
	return dir
}

package ctrl

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/zema1/watchvuln/grab"
)

// AIEvent 记录一次模型调用的完整输入输出，供本地联调/诊断使用。
// 生产环境不注入钩子（nil），不会产生任何开销。
type AIEvent struct {
	Stage    string // judge=相关性精判 / doc=文档生成
	VulnKey  string // 漏洞唯一键，用于一一对应
	Endpoint string
	Model    string
	System   string // 系统提示词
	User     string // 用户提示词
	Response string // 模型原始返回内容
	Err      string // 调用错误（如有）
}

var (
	aiTraceMu   sync.RWMutex
	aiTraceHook func(AIEvent)
)

// SetAITraceHook 注入/移除 AI 调用观测钩子。传 nil 关闭。仅供测试与诊断使用。
func SetAITraceHook(fn func(AIEvent)) {
	aiTraceMu.Lock()
	aiTraceHook = fn
	aiTraceMu.Unlock()
}

func emitAITrace(ev AIEvent) {
	aiTraceMu.RLock()
	fn := aiTraceHook
	aiTraceMu.RUnlock()
	if fn != nil {
		fn(ev)
	}
}

// DefaultAIKeywords 是本地零成本粗筛词典。命中只是"候选"，最终相关性由大模型确认。
// 覆盖面按最宽口径：AI 原生产品、AI 框架中间件、以及可以配置/接入 AI 的产品信号词。
var DefaultAIKeywords = []string{
	// AI 原生产品与平台
	"dify", "anythingllm", "aiflowy", "ollama", "openai", "chatgpt", "claude", "anthropic",
	"gemini", "copilot", "midjourney", "stable diffusion", "huggingface", "hugging face",
	"langchain", "langgraph", "llamaindex", "vllm", "comfyui", "automatic1111", "text-generation-webui",
	"perplexity", "replicate", "anyscale", "ray serve", "ray dashboard", "gradio", "streamlit",
	"qwen", "deepseek", "通义", "豆包", "文心", "kimi", "智谱", "chatglm", "glm-", "baichuan",
	"minimax", "moonshot", "ernie", "paddle", "fastchat", "open-webui", "lobechat", "one-api",
	"new-api", "xinference", "localai", "llama.cpp", "gpt4all", "lm studio", "cursor",
	// AI 框架 / 运行时 / 数据基础设施
	"tensorflow", "pytorch", "torchserve", "transformers", "keras", "scikit-learn", "sklearn",
	"xgboost", "lightgbm", "mxnet", "onnx", "onnxruntime", "jax", "deepspeed", "megatron",
	"triton inference", "nvidia", "cuda", "cudnn", "tensorrt", "bert", "llama", "gpt-",
	"diffusion", "embedding", "milvus", "pinecone", "chromadb", "weaviate", "qdrant", "faiss",
	"autogen", "crewai", "semantic kernel", "haystack", "mcp server", "ai agent", "llm",
	// 可配置 AI 的信号词（产品本身未必是 AI 产品）
	"大模型", "人工智能", "机器学习", "深度学习", "智能助手", "模型接入", "ai 插件", "ai plugin",
	"ai assistant", "ai copilot", "ai model", "ai service", "ai engine", " ai ", "aigc",
	"generative ai", "machine learning", "deep learning", "neural network", "inference",
}

type AIJudgment struct {
	Related    bool    `json:"related"`
	Confidence float64 `json:"confidence"`
	Product    string  `json:"product"`
	Category   string  `json:"category"`
	Reason     string  `json:"reason"`
	Source     string  `json:"source"`
}

type AIDocument struct {
	Name            string `json:"name"`
	Product         string `json:"product"`
	AffectedVersion string `json:"affected_version"`
	Detail          string `json:"detail"`
	POC             string `json:"poc"`
	Fix             string `json:"fix"`
	// 以下为深度分析字段（参考链接整合）。老文档为空，读取时自动兼容。
	RootCause    string   `json:"root_cause,omitempty"`    // 漏洞成因
	AttackPath   string   `json:"attack_path,omitempty"`   // 攻击路径
	Impact       string   `json:"impact,omitempty"`        // 影响面
	Detection    string   `json:"detection,omitempty"`     // 检测与缓解建议
	POCGenerated bool     `json:"poc_generated,omitempty"` // POC 是否由 AI 生成（非公开）
	RefsUsed     []string `json:"refs_used,omitempty"`     // 实际参考的链接
}

// hasDeepAnalysis 判断文档是否包含深度分析内容（用于决定是否渲染扩展章节）。
func (d AIDocument) hasDeepAnalysis() bool {
	return strings.TrimSpace(d.RootCause) != "" || strings.TrimSpace(d.AttackPath) != "" ||
		strings.TrimSpace(d.Impact) != "" || strings.TrimSpace(d.Detection) != "" || len(d.RefsUsed) > 0
}

type aiChatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

type aiClient struct {
	baseURL string
	apiKey  string
	model   string
	http    *http.Client
	stage   string // 观测用：judge / doc
	vulnKey string // 观测用：漏洞唯一键
	// retry404Attempts 是 404（模型服务路由未就绪）时的最大尝试次数。
	// 0 表示走默认 3 次快速重试；非 0 时使用长退避序列，覆盖服务端重启/重载窗口。
	retry404Attempts int
}

// aiHTTPError 保留 HTTP 状态码，供重试策略区分「服务未就绪(404)」与瞬时错误(429/5xx)。
type aiHTTPError struct {
	Status int
	Body   string
}

func (e *aiHTTPError) Error() string {
	return fmt.Sprintf("模型返回 HTTP %d: %s", e.Status, e.Body)
}

// retry404Delay 404 专用的退避序列：2/5/10/15/20/20… 秒。
// 6 次尝试累计等待约 52 秒，足以覆盖 uvicorn/sglang 重启与模型重载窗口。
func retry404Delay(attempt int) time.Duration {
	seq := []int{2, 5, 10, 15, 20, 20, 20, 20}
	if attempt >= 0 && attempt < len(seq) {
		return time.Duration(seq[attempt]) * time.Second
	}
	return 20 * time.Second
}

func newAIClient(cfg AIFilterConfig) *aiClient {
	return &aiClient{
		baseURL:          strings.TrimSpace(cfg.BaseURL),
		apiKey:           strings.TrimSpace(cfg.APIKey),
		model:            cfg.Model,
		http:             &http.Client{Timeout: time.Duration(cfg.TimeoutSec) * time.Second},
		retry404Attempts: cfg.Retry404Attempts,
	}
}

// newAIDocClient 用于文档生成：输出更长（六字段+深度分析+POC），
// 因此使用配置的 3 倍超时且至少 90 秒，避免深度报告因模型生成慢而超时降级。
func newAIDocClient(cfg AIFilterConfig) *aiClient {
	c := newAIClient(cfg)
	timeout := time.Duration(cfg.TimeoutSec) * 3 * time.Second
	if timeout < 90*time.Second {
		timeout = 90 * time.Second
	}
	c.http = &http.Client{Timeout: timeout}
	return c
}

// waitForAIReady 在批量生成之前，用一个最小的预热请求探测模型是否就绪。
// 服务端重启/模型重载时 /v1/chat/completions 会短暂返回 404（路由未就绪），
// 此时轮询等待，避免整批漏洞都撞上同一个窗口而全量降级。
// 返回 nil 表示就绪；超时返回错误，调用方可选择继续（降级）或中止。
func waitForAIReady(ctx context.Context, cfg AIFilterConfig, logf func(format string, args ...any)) error {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return nil // 未配置模型，无需探测
	}
	waitSec := cfg.ReadyWaitSec
	if waitSec <= 0 {
		waitSec = 90
	}
	// 探测请求本身要快速返回；长等待交给外层轮询，不启用 404 长重试。
	probe := newAIClient(cfg)
	probe.retry404Attempts = 0
	probe.stage = "ready"
	deadline := time.Now().Add(time.Duration(waitSec) * time.Second)
	attempt := 0
	var lastErr error
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, lastErr = probe.chat(ctx, "你是一个助手，请简短回答。", "只回复：OK")
		if lastErr == nil {
			if logf != nil {
				logf("模型已就绪（预热请求成功，第 %d 次探测）", attempt+1)
			}
			return nil
		}
		if time.Now().After(deadline) {
			break
		}
		d := time.Duration(2+attempt*2) * time.Second // 2/4/6/8… 秒，上限 15 秒
		if d > 15*time.Second {
			d = 15 * time.Second
		}
		if logf != nil {
			logf("模型未就绪（第 %d 次）：%s，%s 后重试", attempt+1, lastErr, d)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d):
		}
		attempt++
	}
	return fmt.Errorf("模型在 %d 秒内未就绪: %w", waitSec, lastErr)
}

func (c *aiClient) endpoint() string {
	base := strings.TrimRight(c.baseURL, "/")
	if base == "" {
		return ""
	}
	if strings.HasSuffix(base, "/chat/completions") {
		return base
	}
	if strings.HasSuffix(base, "/v1") {
		return base + "/chat/completions"
	}
	return base + "/v1/chat/completions"
}

func (c *aiClient) chat(ctx context.Context, system, user string) (result string, retErr error) {
	endpoint := c.endpoint()
	// 观测钩子：无论成功失败，都把本次调用的完整输入输出交出去。
	// 未注入钩子时 emitAITrace 内部只做一次读锁检查，开销可忽略。
	ev := AIEvent{
		Stage: c.stage, VulnKey: c.vulnKey, Endpoint: endpoint,
		Model: c.model, System: system, User: user,
	}
	defer func() {
		ev.Response = result
		if retErr != nil {
			ev.Err = retErr.Error()
		}
		emitAITrace(ev)
	}()

	if endpoint == "" {
		return "", fmt.Errorf("AI 模型地址未配置")
	}
	payload, err := json.Marshal(map[string]any{
		"model": c.model,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
		"temperature": 0.1,
		// 深度报告需输出六字段 + 深度分析 + POC，1600 会被截断。
		"max_tokens": 3000,
	})
	if err != nil {
		return "", err
	}
	// 404 = 服务端路由未就绪（重启/模型重载窗口），改用长退避重试；
	// 429/5xx/网络抖动仍走原 3 次快速重试，避免单次抖动就降级。
	maxAttempts := 3
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		lastErr = nil
		// 每次重试必须重建 request：bytes.Reader 发送后已被消费，
		// 复用同一个 req 会导致重试时 Body 长度为 0（prompt 大时更易触发）。
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if reqErr != nil {
			return "", reqErr
		}
		req.Header.Set("Content-Type", "application/json")
		if c.apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.apiKey)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = err
		} else {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if readErr != nil {
				lastErr = readErr
			} else if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				lastErr = &aiHTTPError{Status: resp.StatusCode, Body: clipText(string(body), 300)}
				// 路由未就绪：把本次调用的重试上限提高到配置值（默认 6 次）。
				if resp.StatusCode == http.StatusNotFound && c.retry404Attempts > maxAttempts {
					maxAttempts = c.retry404Attempts
				}
			} else {
				return parseAIChatBody(body)
			}
		}
		if attempt < maxAttempts-1 {
			// 404 用长退避（覆盖重启窗口），其它错误保持原 1/2 秒快速重试。
			delay := time.Duration(attempt+1) * time.Second
			if he, ok := lastErr.(*aiHTTPError); ok && he.Status == http.StatusNotFound && c.retry404Attempts > 3 {
				delay = retry404Delay(attempt)
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(delay):
			}
		}
	}
	return "", lastErr
}

func parseAIChatBody(body []byte) (string, error) {
	var parsed aiChatResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("解析模型响应失败: %w", err)
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return "", fmt.Errorf("模型错误: %s", parsed.Error.Message)
	}
	if len(parsed.Choices) == 0 || parsed.Choices[0].Message.Content == "" {
		return "", fmt.Errorf("模型返回内容为空")
	}
	return parsed.Choices[0].Message.Content, nil
}

func clipText(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

func extractJSONObject(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "```"); i >= 0 {
		s = strings.TrimPrefix(strings.TrimSpace(s[i+3:]), "json")
		if j := strings.Index(s, "```"); j >= 0 {
			s = s[:j]
		}
	}
	start := strings.Index(s, "{")
	end := strings.LastIndex(s, "}")
	if start < 0 || end <= start {
		return ""
	}
	return s[start : end+1]
}

// firstJSONObject 从任意文本中截取第一个「括号配对」的 JSON 对象。
// 相比 extractJSONObject 的「首个 { 到最后一个 }」，不会被模型夹带的说明文字里的 } 干扰。
func firstJSONObject(s string) string {
	start := strings.Index(s, "{")
	if start < 0 {
		return ""
	}
	inString, escaped, depth := false, false, 0
	for i := start; i < len(s); i++ {
		c := s[i]
		if inString {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return ""
}

// decodeAIJSONObject 把模型输出解析为 JSON 对象。模型（尤其是被提示词里的 JSON 示例影响时）
// 常见三类脏输出，这里逐层兼容：
//  1. 整个 JSON 被当作字符串二次编码："{\"name\":...}" 或 {\"name\":...}，甚至多层；
//  2. 字符串值里带未转义的换行/制表符；
//  3. 对象末尾多余逗号，或 JSON 前后夹带说明文字。
func decodeAIJSONObject(raw string, dst any) error {
	layers := aiJSONLayers(raw)
	var firstErr error
	for _, text := range layers {
		// 先解析成 RawMessage map 做校验，避免失败时把 dst 写成半截状态。
		var probe map[string]json.RawMessage
		if err := json.Unmarshal([]byte(text), &probe); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		return json.Unmarshal([]byte(text), dst)
	}
	if firstErr != nil {
		return firstErr
	}
	return fmt.Errorf("模型输出中没有可用的 JSON 对象: %s", clipText(raw, 200))
}

// aiJSONLayers 生成待尝试的 JSON 文本候选：原始对象 / 修正后的对象 / 逐层解包后的对象。
func aiJSONLayers(raw string) []string {
	layers := make([]string, 0, 8)
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			layers = append(layers, s)
		}
	}

	candidates := []string{
		extractJSONObject(raw),
		firstJSONObject(raw),
		strings.TrimSpace(raw),
	}
	for _, candidate := range candidates {
		s := candidate
		for depth := 0; depth < 4 && s != ""; depth++ {
			add(s)
			normalized := normalizeJSONText(s)
			add(normalized)
			next, ok := unwrapJSONStringLiteral(s)
			if !ok {
				next, ok = unwrapJSONStringLiteral(normalized)
			}
			if !ok {
				break
			}
			s = next
		}
	}
	return layers
}

// unwrapJSONStringLiteral 解开一层 JSON 字符串包装。
// 兼容带外层引号的 "\"{...}\"" 与不带外层引号的 "{\"name\":...}"。
func unwrapJSONStringLiteral(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	if !strings.HasPrefix(s, `"`) {
		// 形如 {\"key\":...} 的二次编码；补上外层引号后按 JSON 字符串解码。
		if !strings.HasPrefix(s, `{\`) && !strings.HasPrefix(s, `[\`) {
			return "", false
		}
		s = `"` + s + `"`
	}
	var inner string
	if err := json.Unmarshal([]byte(s), &inner); err != nil {
		return "", false
	}
	inner = strings.TrimSpace(inner)
	if inner == "" || (inner[0] != '{' && inner[0] != '[') {
		return "", false
	}
	return inner, true
}

// normalizeJSONText 修正模型输出里最常见的两种 JSON 语法噪声：
// 字符串值内未转义的控制字符，以及 } / ] 前的多余逗号。
func normalizeJSONText(s string) string {
	buf := make([]byte, 0, len(s))
	inString, escaped := false, false
	lastComma, lastCommaSrc := -1, -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inString {
			switch {
			case escaped:
				escaped = false
				buf = append(buf, c)
			case c == '\\':
				escaped = true
				buf = append(buf, c)
			case c == '"':
				inString = false
				buf = append(buf, c)
			case c == '\n':
				buf = append(buf, '\\', 'n')
			case c == '\r':
				buf = append(buf, '\\', 'r')
			case c == '\t':
				buf = append(buf, '\\', 't')
			default:
				buf = append(buf, c)
			}
			continue
		}
		switch c {
		case '"':
			inString = true
			buf = append(buf, c)
		case ',':
			lastComma, lastCommaSrc = len(buf), i
			buf = append(buf, c)
		case '}', ']':
			if lastComma >= 0 && strings.TrimSpace(s[lastCommaSrc+1:i]) == "" {
				buf = append(buf[:lastComma], buf[lastComma+1:]...)
			}
			lastComma, lastCommaSrc = -1, -1
			buf = append(buf, c)
		default:
			if c != ' ' && c != '\n' && c != '\r' && c != '\t' {
				lastComma, lastCommaSrc = -1, -1
			}
			buf = append(buf, c)
		}
	}
	return string(buf)
}

// localAIHits 用本地词典做毫秒级粗筛，返回命中的关键词（最多 8 个）。
func localAIHits(v *grab.VulnInfo, cfg AIFilterConfig) []string {
	parts := []string{v.Title, v.Description, strings.Join(v.Tags, " "), v.Cpe, strings.Join(v.References, " ")}
	text := strings.ToLower(strings.Join(parts, " "))
	var hits []string
	seen := map[string]bool{}
	for _, kw := range cfg.Keywords {
		key := strings.ToLower(strings.TrimSpace(kw))
		if key == "" || seen[key] {
			continue
		}
		if strings.Contains(text, key) {
			seen[key] = true
			hits = append(hits, kw)
			if len(hits) >= 8 {
				break
			}
		}
	}
	return hits
}

const aiJudgeSystem = `你是漏洞情报分析员，判断漏洞是否与 AI 相关。
判定采用宽口径，满足任一条件即判为相关：
1. 受影响产品是 AI 原生产品/平台，例如 Dify、AnythingLLM、AiFlowy、ChatGPT、Ollama、vLLM、LangChain、Hugging Face、通义千问、DeepSeek。
2. 受影响产品属于 AI/ML 技术栈，例如 PyTorch、TensorFlow、Transformers、Milvus、ONNX、CUDA、Triton。
3. 产品本身不是 AI 产品，但可以配置或接入 AI 能力（AI 插件、模型接入、AI 助手、LLM 集成）。
4. 漏洞成因或影响与 AI 组件、模型服务、推理框架直接相关。
注意：描述里偶然出现 "AI" 字样、或仅提及公司使用了 AI，不构成关联；必须有明确的产品或组件关系。
只输出 JSON 对象本身，不要输出其它文字；不要给整个 JSON 加外层引号，也不要把字段名和引号用反斜杠转义（{\"key\"} 是错误示范）。格式：
{"related": true, "confidence": 0.9, "product": "产品名", "category": "ai-native|ai-framework|ai-plugin|ai-component|none", "reason": "简短理由"}`

func (w *WatchVulnApp) screenAI(ctx context.Context, v *grab.VulnInfo, hits []string) AIJudgment {
	cfg := w.cfg().AIFilter
	if !cfg.FullScan && len(hits) == 0 {
		return AIJudgment{Related: false, Confidence: 0, Category: "none", Reason: "本地词典未命中", Source: "local-no-hit"}
	}
	client := newAIClient(cfg)
	client.stage = "judge"
	client.vulnKey = v.UniqueKey
	if client.baseURL == "" {
		if len(hits) > 0 {
			return AIJudgment{
				Related: true, Confidence: 0.5, Product: hits[0], Category: "keyword",
				Reason: "本地词典命中；模型未配置，使用词典判定", Source: "keyword-fallback",
			}
		}
		return AIJudgment{Related: false, Category: "none", Source: "local-no-hit"}
	}

	user := fmt.Sprintf(`漏洞标题：%s
漏洞描述：%s
标签：%s
CPE：%s
参考链接：%s
本地词典命中：%s`,
		clipText(v.Title, 400), clipText(v.Description, 1600),
		clipText(strings.Join(v.Tags, ", "), 300), clipText(v.Cpe, 800),
		clipText(strings.Join(v.References, " "), 800),
		clipText(strings.Join(hits, ", "), 300))

	raw, err := client.chat(ctx, aiJudgeSystem, user)
	if err != nil {
		w.log.Warnf("AI 判定失败 %s: %s，回退到本地词典", v.UniqueKey, err)
		if len(hits) > 0 {
			return AIJudgment{
				Related: true, Confidence: 0.5, Product: hits[0], Category: "keyword",
				Reason: "模型调用失败，回退词典判定", Source: "keyword-fallback",
			}
		}
		return AIJudgment{Related: false, Category: "none", Reason: "模型调用失败且词典未命中", Source: "error"}
	}
	var judgment AIJudgment
	if err := decodeAIJSONObject(raw, &judgment); err != nil {
		w.log.Warnf("AI 判定输出无法解析 %s: %v，原文: %s", v.UniqueKey, err, clipText(raw, 300))
		if len(hits) > 0 {
			return AIJudgment{
				Related: true, Confidence: 0.5, Product: hits[0], Category: "keyword",
				Reason: "模型输出解析失败，回退词典判定", Source: "keyword-fallback",
			}
		}
		return AIJudgment{Related: false, Category: "none", Reason: "模型输出解析失败", Source: "error"}
	}
	if judgment.Related && judgment.Confidence < cfg.MinConfidence {
		judgment.Related = false
		judgment.Reason = fmt.Sprintf("置信度 %.2f 低于阈值 %.2f", judgment.Confidence, cfg.MinConfidence)
	}
	if judgment.Product == "" && len(hits) > 0 {
		judgment.Product = hits[0]
	}
	judgment.Source = "model"
	return judgment
}

const aiDocSystem = `你是资深安全研究员，基于给定漏洞信息与参考链接原文，生成结构化的中文漏洞情报文档。
严格规则：
- 只能使用给定信息（包括抓取到的参考资料），不得编造事实、版本、链接。
- "detail" 字段：漏洞概述，简洁准确。
- "root_cause" 字段：分析漏洞成因（如输入未校验、权限缺失、沙箱逃逸、配置默认值不安全等），基于给定信息推断，注明推断语气。
- "attack_path" 字段：描述攻击者可能的利用路径与前提条件，基于事实推演。
- "impact" 字段：影响面（受影响产品/版本、可造成的后果、攻击复杂度）。
- "detection" 字段：检测思路与缓解/修复建议，优先用给定的修复方案；没有就写通用建议并注明"建议参考官方公告"。
- "affected_version" 字段：优先使用 CPE 中标注受影响的范围；没有就写"官方未披露"。
- "poc" 字段：
  * 若给定信息（含参考资料）中明确存在可用的 POC/EXP 内容或链接，原样提取填写，并设 "poc_generated": false。
  * 若没有公开 POC，但漏洞信息足够推断，请基于漏洞成因编写一份完整、可执行的中文 POC（含复现步骤、关键请求/参数/.payload 要点），并设 "poc_generated": true。
  * 无论哪种，POC 开头必须写醒目提示：公开POC写"> 公开 POC（来源见参考链接）"，AI生成的写"> ⚠️ 该 POC 由 AI 生成，未经实测验证，仅供授权环境下的安全研究与复现验证"。
- "refs_used" 字段：列出你实际参考到的链接 URL 数组；没有参考就空数组。
- 每个字段不输出 Markdown 标题符号（POC 内的提示引用符除外）。
只输出 JSON 对象本身，不要输出其它文字；不要给整个 JSON 加外层引号，也不要把字段名和引号用反斜杠转义（{\"key\"} 是错误示范）；字段值里的换行用 \n 转义。格式：
{"name":"漏洞名称","product":"产品信息","affected_version":"影响版本","detail":"漏洞详细信息","root_cause":"漏洞成因","attack_path":"攻击路径","impact":"影响面","detection":"检测与缓解建议","poc":"漏洞复现 POC","poc_generated":false,"fix":"漏洞修复意见","refs_used":[]}`

// generateAIDoc 保持原有三参数签名（兼容现有调用与测试），不抓取参考链接。
func (w *WatchVulnApp) generateAIDoc(ctx context.Context, v *grab.VulnInfo, judgment AIJudgment) (*AIDocument, error) {
	return w.generateAIDocWithRefs(ctx, v, judgment, nil)
}

// generateAIDocWithRefs 生成六字段 + 深度分析文档；refs 为已抓取的参考链接正文（可为空）。
func (w *WatchVulnApp) generateAIDocWithRefs(ctx context.Context, v *grab.VulnInfo, judgment AIJudgment, refs []RefSnippet) (*AIDocument, error) {
	cfg := w.cfg().AIFilter
	client := newAIDocClient(cfg)
	client.stage = "doc"
	client.vulnKey = v.UniqueKey
	user := fmt.Sprintf(`漏洞标题：%s
严重度：%s
CVE：%s
披露日期：%s
漏洞描述：%s
修复方案：%s
CPE：%s
CVSS 向量：%s
参考链接：%s
公开利用线索：%s
AI 判定：%s（%s）
%s`,
		clipText(v.Title, 400), string(v.Severity), v.CVE, v.Disclosure,
		clipText(v.Description, 2400), clipText(v.Solutions, 1200),
		clipText(v.Cpe, 1600), v.CvssVector,
		clipText(strings.Join(v.References, " "), 1600),
		clipText(strings.Join(append(append([]string{}, v.GithubSearch...), v.Poc), " "), 1200),
		judgment.Product, judgment.Reason,
		FormatRefsForPrompt(refs))

	raw, err := client.chat(ctx, aiDocSystem, user)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("模型输出为空")
	}
	var doc AIDocument
	if err := decodeAIJSONObject(raw, &doc); err != nil {
		return nil, fmt.Errorf("解析文档失败: %w", err)
	}
	if doc.Name == "" {
		doc.Name = v.Title
	}
	if doc.Product == "" {
		doc.Product = judgment.Product
	}
	if strings.TrimSpace(doc.POC) == "" {
		doc.POC = "暂无公开 POC"
		doc.POCGenerated = false
	}
	// 兜底：模型按新规则应在 POC 里写提示语；若 AI 生成却漏写，补上醒目提示。
	// 已有任意"AI 生成"提示时不重复添加（模型可能已在开头写过）。
	if doc.POCGenerated && !strings.Contains(doc.POC, "AI 生成") {
		doc.POC = "> ⚠️ 该 POC 由 AI 生成，未经实测验证，仅供授权环境下的安全研究与复现验证\n" + doc.POC
	}
	if len(doc.RefsUsed) == 0 && len(refs) > 0 {
		// 模型未填时也记录实际抓取的链接，便于追溯
		for _, r := range refs {
			doc.RefsUsed = append(doc.RefsUsed, r.URL)
		}
	}
	return &doc, nil
}

func renderAIDocMarkdown(doc AIDocument, v *grab.VulnInfo, judgment AIJudgment) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", doc.Name)
	b.WriteString("## 漏洞名称\n\n")
	fmt.Fprintf(&b, "%s\n\n", doc.Name)
	b.WriteString("## 产品信息\n\n")
	fmt.Fprintf(&b, "%s\n\n", doc.Product)
	b.WriteString("## 漏洞影响版本\n\n")
	fmt.Fprintf(&b, "%s\n\n", doc.AffectedVersion)
	b.WriteString("## 漏洞详细信息\n\n")
	fmt.Fprintf(&b, "%s\n\n", doc.Detail)
	b.WriteString("## 漏洞复现 POC\n\n")
	pocBody := strings.TrimSpace(doc.POC)
	if doc.POCGenerated {
		// 剥掉模型可能在正文里自带的提示行，统一用加粗高亮，避免重复。
		lines := strings.Split(pocBody, "\n")
		clean := make([]string, 0, len(lines))
		for _, ln := range lines {
			if strings.Contains(ln, "AI 生成") && strings.HasPrefix(strings.TrimSpace(ln), ">") {
				continue
			}
			clean = append(clean, ln)
		}
		pocBody = strings.TrimSpace(strings.Join(clean, "\n"))
		pocBody = "> ⚠️ **安全提示：以下 POC 由 AI 基于漏洞信息生成，未经实测验证，仅供授权环境下的安全研究与复现验证。**\n\n" + pocBody
	}
	fmt.Fprintf(&b, "%s\n\n", pocBody)
	b.WriteString("## 漏洞修复意见\n\n")
	fmt.Fprintf(&b, "%s\n\n", doc.Fix)

	// 深度分析章节（有内容才渲染，老文档不受影响）
	if doc.hasDeepAnalysis() {
		b.WriteString("## 技术深度分析\n\n")
		if s := strings.TrimSpace(doc.RootCause); s != "" {
			fmt.Fprintf(&b, "### 漏洞成因\n\n%s\n\n", s)
		}
		if s := strings.TrimSpace(doc.AttackPath); s != "" {
			fmt.Fprintf(&b, "### 攻击路径\n\n%s\n\n", s)
		}
		if s := strings.TrimSpace(doc.Impact); s != "" {
			fmt.Fprintf(&b, "### 影响面\n\n%s\n\n", s)
		}
		if s := strings.TrimSpace(doc.Detection); s != "" {
			fmt.Fprintf(&b, "### 检测与缓解建议\n\n%s\n\n", s)
		}
		if len(doc.RefsUsed) > 0 {
			b.WriteString("### 参考来源\n\n")
			for _, r := range doc.RefsUsed {
				fmt.Fprintf(&b, "- %s\n", r)
			}
			b.WriteString("\n")
		}
	}

	b.WriteString("## 情报元数据\n\n")
	fmt.Fprintf(&b, "- 严重度：%s\n", string(v.Severity))
	if v.CVE != "" {
		fmt.Fprintf(&b, "- CVE：%s\n", v.CVE)
	}
	if v.Disclosure != "" {
		fmt.Fprintf(&b, "- 披露日期：%s\n", v.Disclosure)
	}
	if v.CvssVector != "" {
		fmt.Fprintf(&b, "- CVSS：%s（%.1f）\n", v.CvssVector, v.CvssScore)
	}
	fmt.Fprintf(&b, "- AI 判定：%s / %s（置信度 %.2f，依据：%s）\n", judgment.Category, judgment.Source, judgment.Confidence, judgment.Reason)
	if doc.POCGenerated {
		b.WriteString("- POC 来源：⚠️ AI 生成（未经实测验证）\n")
	} else {
		b.WriteString("- POC 来源：公开信息 / 未提供\n")
	}
	if len(v.References) > 0 {
		b.WriteString("- 参考链接：\n")
		for _, ref := range v.References {
			fmt.Fprintf(&b, "  - %s\n", ref)
		}
	}
	if len(v.GithubSearch) > 0 {
		b.WriteString("- 利用线索：\n")
		for _, ref := range v.GithubSearch {
			fmt.Fprintf(&b, "  - %s\n", ref)
		}
	}
	return b.String()
}

// saveAIDocFile 按「产品名-漏洞名-漏洞编号.md」保存报告。
// doc 为空时退化为旧的「编号.md」命名，保持对历史调用点的兼容。
func saveAIDocFile(dir string, v *grab.VulnInfo, markdown string, doc ...*AIDocument) (string, error) {
	if dir == "" {
		dir = "ai_docs"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	name := buildDocFileName(v, doc...)
	path := filepath.Join(dir, name+".md")
	if err := os.WriteFile(path, []byte(markdown), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// buildDocFileName 生成「产品名-漏洞名-漏洞编号」文件名（不含 .md）。
// 规则（用户确认）：
//   - 三段依次为：产品名 / AI 中文漏洞名 / 漏洞编号；
//   - 产品名与漏洞名各按字节上限截断（UTF-8 安全，不切断汉字），编号始终完整保留；
//   - 非法文件名字符统一替换为下划线；任一段为空时用占位符，保证三段结构稳定。
func buildDocFileName(v *grab.VulnInfo, doc ...*AIDocument) string {
	cve := strings.TrimSpace(v.CVE)
	if cve == "" {
		cve = strings.TrimSpace(v.UniqueKey)
	}
	id := sanitizeFilePart(cve)
	if id == "" {
		id = fmt.Sprintf("vuln-%d", time.Now().UnixNano())
	}

	// 未提供 doc（历史调用点）时退化为旧的「编号」命名。
	if len(doc) == 0 || doc[0] == nil {
		return id
	}

	product := strings.TrimSpace(doc[0].Product)
	vulnName := strings.TrimSpace(doc[0].Name)
	// 产品名降级时可能被写成 "ai" 占位，或直接用 CVE 兜底（会和末尾编号重复）。
	// 这时从标题里取第一个词作为产品线索（如 "Tianji through 2.1.0..." → "Tianji"）。
	if product == "" || product == "ai" || product == cve {
		product = firstWord(v.Title)
	}
	if product == "" {
		product = "unknown"
	}
	if vulnName == "" {
		vulnName = v.Title
	}
	if vulnName == "" {
		vulnName = "vuln"
	}

	product = truncateUTF8(sanitizeFilePart(product), 40)
	vulnName = truncateUTF8(sanitizeFilePart(vulnName), 40)
	if product == "" {
		product = "unknown"
	}
	if vulnName == "" {
		vulnName = "vuln"
	}
	return product + "-" + vulnName + "-" + id
}

// sanitizeFilePart 清洗文件名片段：去掉路径分隔符与控制字符，其余非法字符替换为下划线。
// 逐 rune 处理，中文等 UTF-8 字符会被完整保留。
func sanitizeFilePart(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f: // 控制字符
			b.WriteRune('_')
		case strings.ContainsRune(`\/:*?"<>|`, r): // Windows/Linux 通用非法字符
			b.WriteRune('_')
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// firstWord 取标题第一个单词，用作降级场景的产品名线索（如 "Tianji through..." → "Tianji"）。
func firstWord(title string) string {
	fields := strings.Fields(strings.TrimSpace(title))
	articles := map[string]bool{"a": true, "an": true, "the": true}
	for _, f := range fields {
		w := strings.Trim(f, `(),.:;[]"'/-`)
		if w == "" || articles[strings.ToLower(w)] {
			continue
		}
		return w
	}
	return ""
}

// truncateUTF8 按字节上限截断字符串，保证不切断 UTF-8 多字节字符（如中文）。
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := s[:maxBytes]
	// 从末尾回退，直到是合法 UTF-8 且不含被截断的字节。
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return strings.TrimRight(cut, " -_")
}

// pushAIDocResult 是推送链路同步生成报告的结果。
// Degraded=true 表示模型输出不可用、报告降级为本地模板，这种文档必须人工审核后才会推送。
type pushAIDocResult struct {
	Doc      *AIDocument
	Markdown string
	DocPath  string
	Degraded bool
}

// generatePushAIDoc 在推送前同步生成情报文档。
// 未配置模型时返回 Degraded=true，调用方保持原有推送逻辑，不阻断未启用 AI 的部署。
func (w *WatchVulnApp) generatePushAIDoc(ctx context.Context, v *grab.VulnInfo, j AIJudgment) *pushAIDocResult {
	cfg := w.cfg().AIFilter
	if !cfg.GenerateDoc || cfg.BaseURL == "" {
		return &pushAIDocResult{Degraded: true}
	}
	timeout := time.Duration(cfg.TimeoutSec) * 3 * time.Second
	if timeout < 90*time.Second {
		timeout = 90 * time.Second
	}
	docCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	refs := fetchReferenceTexts(docCtx, v.References, cfg, func(format string, args ...any) {
		w.log.Warnf("参考链接抓取失败 %s: "+format, append([]any{v.UniqueKey}, args...)...)
	})
	doc, err := w.generateAIDocWithRefs(docCtx, v, j, refs)
	degraded := err != nil || doc == nil
	if degraded {
		if err != nil {
			w.log.Warnf("AI 文档生成失败 %s，降级为本地模板: %s", v.UniqueKey, err)
		}
		doc = localFallbackDoc(v, j, refs...)
	}
	markdown := renderAIDocMarkdown(*doc, v, j)
	docPath := ""
	if cfg.DocDir != "" {
		var pathErr error
		docPath, pathErr = saveAIDocFile(cfg.DocDir, v, markdown, doc)
		if pathErr != nil {
			w.log.Warnf("AI 文档写文件失败 %s: %s", v.UniqueKey, pathErr)
		}
	}
	return &pushAIDocResult{Doc: doc, Markdown: markdown, DocPath: docPath, Degraded: degraded}
}

var pushSummaryEscaper = strings.NewReplacer(
	`\`, `\\`, `_`, `\_`, `*`, `\*`, `[`, `\[`, `]`, `\]`,
	`(`, `\(`, `)`, `\)`, `~`, `\~`, "`", "\\`", `>`, `\>`,
	`#`, `\#`, `+`, `\+`, `-`, `\-`, `=`, `\=`, `|`, `\|`,
	`{`, `\{`, `}`, `\}`, `!`, `\!`,
)

// renderAIDocPushSummary 把报告摘要拼进原漏洞推送消息。
// AI 相关漏洞使用醒目前缀，便于在推送里一眼识别。
func renderAIDocPushSummary(j AIJudgment, doc *AIDocument) string {
	return renderAIDocPushSummaryWithEscaping(j, doc, true)
}

// renderAIDocPushSummaryPlain 供原始消息/webhook 通道使用，不做 Markdown 转义。
func renderAIDocPushSummaryPlain(j AIJudgment, doc *AIDocument) string {
	return renderAIDocPushSummaryWithEscaping(j, doc, false)
}

func renderAIDocPushSummaryWithEscaping(j AIJudgment, doc *AIDocument, escape bool) string {
	if doc == nil {
		return ""
	}
	var b strings.Builder
	if j.Related {
		b.WriteString("> 🔥 **AI 相关漏洞 · 情报报告**\n\n")
	} else {
		b.WriteString("> 🤖 **AI 情报报告**\n\n")
	}
	add := func(label, text string) {
		text = strings.TrimSpace(text)
		if text == "" {
			return
		}
		text = strings.ReplaceAll(text, "\r", " ")
		text = strings.ReplaceAll(text, "\n", " ")
		value := clipText(text, 180)
		if escape {
			value = pushSummaryEscaper.Replace(value)
		}
		fmt.Fprintf(&b, "- **%s**：%s\n", label, value)
	}
	add("漏洞概述", doc.Detail)
	add("漏洞成因", doc.RootCause)
	add("影响面", doc.Impact)
	add("修复建议", doc.Detection)
	if doc.Detection == "" {
		add("修复建议", doc.Fix)
	}
	pocSource := "公开 POC"
	if doc.POCGenerated {
		pocSource = "AI 生成 POC（未经实测）"
	}
	fmt.Fprintf(&b, "- **POC 来源**：%s\n", pocSource)
	return strings.TrimRight(b.String(), "\n")
}

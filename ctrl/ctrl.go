package ctrl

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	entSql "entgo.io/ent/dialect/sql"
	_ "github.com/go-sql-driver/mysql"
	"github.com/google/go-github/v53/github"
	"github.com/hashicorp/go-multierror"
	"github.com/jackc/pgx/v5/stdlib"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/kataras/golog"
	"github.com/pkg/errors"
	"golang.org/x/sync/errgroup"
	"modernc.org/sqlite"

	"github.com/zema1/watchvuln/ent"
	"github.com/zema1/watchvuln/ent/migrate"
	"github.com/zema1/watchvuln/ent/vulninformation"
	"github.com/zema1/watchvuln/grab"
	"github.com/zema1/watchvuln/push"
)

func init() {
	sql.Register("sqlite3", &sqlite.Driver{})
	sql.Register("postgres", &stdlib.Driver{})
}

const (
	// InitPageLimit must >= UpdatePageLimit !
	InitPageLimit = 3
	// UpdatePageLimit 采集器每轮最多拉取的页数。NVD 全量采集（含低危/未评级）后
	// 7 天窗口内 CVE 总量可超过 2000 条（单页上限），放宽到 3 页（6000 条）避免漏采。
	UpdatePageLimit = 3
)

type appRuntime struct {
	config     *WatchVulnAppConfig
	textPusher push.TextPusher
	rawPusher  push.RawPusher
	grabbers   []grab.Grabber
}

type WatchVulnApp struct {
	runtimeMu sync.RWMutex
	runtime   appRuntime
	reloadCh  chan struct{}

	log          *golog.Logger
	db           *ent.Client
	githubClient *github.Client
	prs          []*github.PullRequest

	bridge      *Bridge
	bridgeMu    sync.RWMutex
	bridgeState string
	bridgeErr   string
	collectMu   sync.Mutex
}

func (w *WatchVulnApp) runtimeSnapshot() appRuntime {
	w.runtimeMu.RLock()
	defer w.runtimeMu.RUnlock()
	return w.runtime
}

func (w *WatchVulnApp) cfg() *WatchVulnAppConfig { return w.runtimeSnapshot().config }
func (w *WatchVulnApp) text() push.TextPusher    { return w.runtimeSnapshot().textPusher }
func (w *WatchVulnApp) raw() push.RawPusher      { return w.runtimeSnapshot().rawPusher }
func (w *WatchVulnApp) grabbersSnapshot() []grab.Grabber {
	return w.runtimeSnapshot().grabbers
}

func (w *WatchVulnApp) setGrabbers(grabbers []grab.Grabber) {
	w.runtimeMu.Lock()
	w.runtime.grabbers = grabbers
	w.runtimeMu.Unlock()
}

// ReloadConfig 原子替换运行配置。失败时保留旧配置，不影响正在运行的采集器。
func (w *WatchVulnApp) ReloadConfig(ctx context.Context, next *WatchVulnAppConfig) error {
	if next == nil {
		return fmt.Errorf("empty config")
	}
	next.Init()
	if next.IntervalParsed <= 0 {
		d, err := time.ParseDuration(next.Interval)
		if err != nil {
			return fmt.Errorf("invalid interval %q: %w", next.Interval, err)
		}
		next.IntervalParsed = d
	}
	if next.IntervalParsed < time.Minute {
		return fmt.Errorf("interval is too small, at least 1m")
	}
	// db_conn / diff / test 属于启动模式，热加载时不改变已有连接与运行模式。
	old := w.runtimeSnapshot()
	next.DBConn = old.config.DBConn
	next.DiffMode = old.config.DiffMode
	next.Test = old.config.Test
	next.Version = old.config.Version

	textPusher, rawPusher, err := next.GetPusher()
	if err != nil {
		return err
	}
	grabbers, err := newGrabbers(next.Sources, next.CNVDCookie, w.pushCNVDAlert)
	if err != nil {
		return err
	}

	w.runtimeMu.Lock()
	w.runtime = appRuntime{
		config:     next,
		textPusher: textPusher,
		rawPusher:  rawPusher,
		grabbers:   grabbers,
	}
	w.runtimeMu.Unlock()

	if w.bridge != nil {
		w.bridge.SetRuntime(next.IntervalParsed, len(next.Sources))
	}
	select {
	case w.reloadCh <- struct{}{}:
	default:
	}
	w.log.Infof("配置已热加载: interval=%s sources=%d pushers=%d",
		next.IntervalParsed, len(next.Sources), len(next.Pusher))
	return nil
}

func newGrabbers(sources []string, cnvdCookie string, onCNVDCookieInvalid func(string)) ([]grab.Grabber, error) {
	var grabs []grab.Grabber
	for _, part := range sources {
		part = strings.ToLower(strings.TrimSpace(part))
		switch part {
		case "chaitin":
			grabs = append(grabs, grab.NewChaitinCrawler())
		case "avd":
			grabs = append(grabs, grab.NewAVDCrawler())
		case "nox", "ti":
			grabs = append(grabs, grab.NewTiCrawler())
		case "oscs":
			grabs = append(grabs, grab.NewOSCSCrawler())
		case "seebug":
			grabs = append(grabs, grab.NewSeebugCrawler())
		case "threatbook":
			grabs = append(grabs, grab.NewThreatBookCrawler())
		case "struts2", "structs2":
			grabs = append(grabs, grab.NewStruts2Crawler())
		case "kev":
			grabs = append(grabs, grab.NewKEVCrawler())
		case "venustech":
			grabs = append(grabs, grab.NewVenustechCrawler())
		case "nvd":
			grabs = append(grabs, grab.NewNVDCrawler())
		case "cnvd":
			grabs = append(grabs, grab.NewCNVDCrawler(cnvdCookie, onCNVDCookieInvalid))
		default:
			return nil, fmt.Errorf("invalid grab source %s", part)
		}
	}
	return grabs, nil
}

func NewApp(config *WatchVulnAppConfig) (*WatchVulnApp, error) {
	config.Init()
	drvName, connStr, err := config.DBConnForEnt()
	if err != nil {
		return nil, err
	}
	textPusher, rawPusher, err := config.GetPusher()
	if err != nil {
		return nil, err
	}
	drv, err := entSql.Open(drvName, connStr)
	if err != nil {
		return nil, errors.Wrap(err, "failed opening connection to db")
	}
	db := drv.DB()
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(time.Minute * 1)
	db.SetMaxIdleConns(1)
	dbClient := ent.NewClient(ent.Driver(drv))
	bridge := NewBridge(config.DBConn, config.Version, config.IntervalParsed, len(config.Sources))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
	defer cancel()
	if err := dbClient.Schema.Create(ctx, migrate.WithDropIndex(true), migrate.WithDropColumn(true)); err != nil {
		return nil, errors.Wrap(err, "failed creating schema resources")
	}

	// CNVD Cookie 失效提醒回调：回调闭包引用 app 自身，先声明后赋值。
	var appRef *WatchVulnApp
	onCNVDCookieInvalid := func(reason string) {
		if appRef != nil {
			appRef.pushCNVDAlert(reason)
		}
	}
	grabs, err := newGrabbers(config.Sources, config.CNVDCookie, onCNVDCookieInvalid)
	if err != nil {
		return nil, err
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	githubClient := github.NewClient(&http.Client{
		Timeout:   time.Second * 10,
		Transport: tr,
	})

	app := &WatchVulnApp{
		runtime: appRuntime{
			config:     config,
			textPusher: textPusher,
			rawPusher:  rawPusher,
			grabbers:   grabs,
		},
		reloadCh:     make(chan struct{}, 1),
		log:          golog.Child("[ctrl]"),
		db:           dbClient,
		githubClient: githubClient,
		bridge:       bridge,
		bridgeState:  "idle",
	}
	appRef = app
	return app, nil
}

// pushCNVDAlert 在 CNVD Cookie 失效时通过所有文本推送渠道（钉钉等）发出提醒。
func (w *WatchVulnApp) pushCNVDAlert(reason string) {
	msg := fmt.Sprintf("⚠️ CNVD 数据源 Cookie 已失效（%s）\n\n请登录 Web 控制台 → 系统设置 → 运行参数，更新「CNVD Cookie」后保存，采集器会自动热加载。\n\n获取方式：浏览器登录 CNVD 后，F12 打开开发者工具 → Network → 任意请求 → 复制 Cookie 请求头内容。", reason)
	go func() {
		if err := w.text().PushText(msg); err != nil {
			w.log.Errorf("push CNVD cookie alert failed: %v", err)
		} else {
			w.log.Warnf("CNVD cookie alert pushed: %s", reason)
		}
	}()
}

func (w *WatchVulnApp) setBridgeState(state, errText string) {
	w.bridgeMu.Lock()
	w.bridgeState = state
	w.bridgeErr = errText
	w.bridgeMu.Unlock()
}

func (w *WatchVulnApp) bridgeStatus() (string, string) {
	w.bridgeMu.RLock()
	defer w.bridgeMu.RUnlock()
	return w.bridgeState, w.bridgeErr
}

// testPushFromWeb 由 Web 控制台的命令表触发，只发一条测试消息。
func (w *WatchVulnApp) testPushFromWeb() (string, error) {
	w.bridge.BeginPush("", "Web 连通性测试", "")
	defer w.bridge.EndPush()

	title := "WatchVuln 连通性测试"
	content := fmt.Sprintf("## WatchVuln 连通性测试\n\n这是一条由 Web 控制台触发的测试消息。\n\n- 时间：%s\n- 版本：%s\n",
		time.Now().Format("2006-01-02 15:04:05"), w.cfg().Version)

	var errs []string
	if err := w.text().PushMarkdown(title, content); err != nil {
		errs = append(errs, err.Error())
	}
	if err := w.raw().PushRaw(push.NewRawTextMessage("WatchVuln Web 连通性测试\n" + time.Now().Format("2006-01-02 15:04:05"))); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) != 0 {
		return "", fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return "测试消息已发送至全部已配置渠道", nil
}

// collectNowFromWeb 由 Web 控制台的命令表触发，立即执行一次巡检。
func (w *WatchVulnApp) collectNowFromWeb(commandID int64) (string, error) {
	stats, err := w.collectAndPush(context.Background(), "manual", commandID)
	if err != nil {
		return "", err
	}
	return "巡检完成 · " + stats.summary(), nil
}

// aiBootstrapFromWeb 处理 Web 下发的 AI 深度报告初始化命令。
// payload 可带 max_docs / max_scan / force，缺省时走配置默认（最多 20 份、全量扫描）。
func (w *WatchVulnApp) aiBootstrapFromWeb(commandID int64, payload string) (string, error) {
	var p struct {
		MaxDocs int  `json:"max_docs"`
		MaxScan int  `json:"max_scan"`
		Force   bool `json:"force"`
	}
	if strings.TrimSpace(payload) != "" {
		if err := json.Unmarshal([]byte(payload), &p); err != nil {
			w.log.Warnf("[AI 初始化] 解析命令参数失败（使用默认值）: %s", err)
		}
	}
	if p.MaxDocs < 0 {
		p.MaxDocs = 0
	}
	stats, err := w.RunAIBootstrap(context.Background(), BootstrapOptions{
		MaxDocs: p.MaxDocs,
		MaxScan: p.MaxScan,
		Force:   p.Force,
		DocDir:  EnsureEnvDocDir(""),
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("AI 报告生成完成 · 扫描 %d 条，生成 %d 份（补偿 %d 份），耗时 %s",
		stats.Scanned, stats.DocsGenerated, stats.DocsRecovered, stats.Duration), nil
}

func (w *WatchVulnApp) Run(ctx context.Context) error {
	if *w.cfg().DiffMode {
		w.log.Info("running in diff mode, skip init vuln database")
		_, _ = w.collectAndPush(ctx, "diff", 0)
		w.log.Info("diff finished")
		return nil
	}

	if w.cfg().Test {
		w.log.Info("running in test mode, the mocked message will be sent")
		if err := w.testPushMessage(); err != nil {
			return err
		}
		w.log.Infof("test finished")
		return nil
	}

	// 心跳与 Web 桥接必须先于 initData 启动：全量初始化要并行拉取全部数据源的历史数据，
	// 在容器网络受限时可能耗时数分钟。若等到初始化后才注册心跳，Web 端会因 15 秒无心跳
	// 而把采集器误判为离线（表现为"采集器没启动"）。
	if w.bridge != nil && w.bridge.enabled {
		golog.Default.AddOutput(w.bridge)
		w.bridge.SetTestPushHandler(w.testPushFromWeb)
		w.bridge.SetCollectNowHandler(w.collectNowFromWeb)
		w.bridge.SetAIBootstrapHandler(w.aiBootstrapFromWeb)
		go w.bridge.Run(ctx, w.bridgeStatus)
	}

	w.log.Infof("initialize local database..")
	success, fail := w.initData(ctx)
	w.setGrabbers(success)
	localCount, err := w.db.VulnInformation.Query().Count(ctx)
	if err != nil {
		return err
	}
	w.log.Infof("system init finished, local database has %d vulns", localCount)
	if !*w.cfg().NoStartMessage {
		providers := make([]*grab.Provider, 0, 10)
		failed := make([]*grab.Provider, 0, 10)
		for _, p := range w.grabbersSnapshot() {
			providers = append(providers, p.ProviderInfo())
		}
		for _, p := range fail {
			failed = append(failed, p.ProviderInfo())
		}
		msg := &push.InitialMessage{
			Version:        w.cfg().Version,
			VulnCount:      localCount,
			Interval:       w.cfg().IntervalParsed.String(),
			Provider:       providers,
			FailedProvider: failed,
		}
		// 初始化通知推送失败不应终止采集器：容器网络抖动、钉钉/内网机器人临时不可达都很常见，
		// 此前直接 return err 会让进程在启动阶段退出，配合 restart 策略表现为反复重启/无法启动。
		if err := w.text().PushMarkdown("WatchVuln 初始化完成", push.RenderInitialMsg(msg)); err != nil {
			w.log.Errorf("推送初始化消息失败（已忽略，采集器继续运行）: %s", err)
		}
		if err := w.raw().PushRaw(push.NewRawInitialMessage(msg)); err != nil {
			w.log.Errorf("推送初始化原始数据失败（已忽略，采集器继续运行）: %s", err)
		}
	}

	w.log.Infof("ticking every %s", w.cfg().Interval)

	defer func() {
		msg := "注意: WatchVuln 进程退出"
		if err = w.text().PushText(msg); err != nil {
			w.log.Error(err)
		}
		if err = w.raw().PushRaw(push.NewRawTextMessage(msg)); err != nil {
			w.log.Error(err)
		}
		time.Sleep(time.Second)
	}()

	ticker := time.NewTicker(w.cfg().IntervalParsed)
	defer func() { ticker.Stop() }()
	for {
		next := time.Now().Add(w.cfg().IntervalParsed)
		w.log.Infof("next checking at %s\n", next.Format("2006-01-02 15:04:05"))
		w.bridge.MarkNextRun(next)

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w.reloadCh:
			ticker.Stop()
			ticker = time.NewTicker(w.cfg().IntervalParsed)
			w.log.Infof("巡检周期已热更新为 %s", w.cfg().IntervalParsed)
			continue
		case <-ticker.C:
			hour := time.Now().Hour()
			if hour >= 0 && hour < 7 && !*w.cfg().NoSleep {
				// we must sleep in this time
				w.log.Infof("sleeping..")
				w.setBridgeState("sleeping", "")
				w.bridge.MarkSleeping()
				continue
			}
			w.setBridgeState("idle", "")
			_, _ = w.collectAndPush(ctx, "schedule", 0)
		}
	}
}

// flattenCollectErrors 把 multierror 的多行详情压成单行。
// 日志桥按换行拆条，多行错误的后续行会丢掉 WARN 级别、看起来像警告被截断。
func flattenCollectErrors(err error) string {
	if err == nil {
		return ""
	}
	var merr *multierror.Error
	if errors.As(err, &merr) && len(merr.Errors) > 0 {
		parts := make([]string, 0, len(merr.Errors))
		for _, e := range merr.Errors {
			if e == nil {
				continue
			}
			parts = append(parts, strings.Join(strings.Fields(strings.ReplaceAll(e.Error(), "\n", " ")), " "))
		}
		if len(parts) > 0 {
			return strings.Join(parts, " | ")
		}
	}
	return strings.Join(strings.Fields(strings.ReplaceAll(err.Error(), "\n", " ")), " ")
}

// skipPushByAIRelation 判断是否因「仅推送 AI 相关漏洞」而跳过推送。
// AI 总开关关闭时没有判定结果，不启用该门槛。
func skipPushByAIRelation(cfg AIFilterConfig, judgment AIJudgment) bool {
	return cfg.Enabled && cfg.PushOnlyRelated != nil && *cfg.PushOnlyRelated && !judgment.Related
}

// skipCVEByCVSS 判断带 CVE 编号的漏洞是否因评分低于阈值而不推送。
// 未评分（CvssScore == 0）的漏洞保持原有行为，避免误伤不提供评分的数据源。
func skipCVEByCVSS(v *grab.VulnInfo, min float64) bool {
	if min <= 0 || v == nil || v.CVE == "" || v.CvssScore <= 0 {
		return false
	}
	return v.CvssScore < min
}

// collectAndPush 一次巡检。用 collectMu 保证定时巡检与 Web 手动触发不会并发。
func (w *WatchVulnApp) collectAndPush(ctx context.Context, trigger string, commandID int64) (stats *collectStats, runErr error) {
	if !w.collectMu.TryLock() {
		w.log.Warn("skip collect: another collect is already running")
		return nil, fmt.Errorf("已有巡检任务正在执行")
	}
	defer w.collectMu.Unlock()
	w.prs = nil
	w.setBridgeState("collecting", "")
	w.bridge.MarkRunStart()

	stats = &collectStats{Sources: map[string]int{}}
	started := time.Now()
	runID := w.bridge.StartCollectRun(trigger, commandID)
	defer func() {
		stats.duration = time.Since(started)
		if count, err := w.db.VulnInformation.Query().Count(ctx); err == nil {
			w.bridge.SetVulnCount(count)
			stats.VulnCount = count
		}
		w.bridge.FinishCollectRun(runID, stats, runErr)
		w.bridge.MarkRunEnd(runErr, time.Now().Add(w.cfg().IntervalParsed))
		w.setBridgeState("idle", "")
	}()

	vulns, err := w.collectUpdate(ctx)
	if err != nil {
		runErr = err
		w.log.Errorf("failed to get updates, %s", flattenCollectErrors(err))
	}
	stats.Found = len(vulns)
	w.log.Infof("found %d new vulns in this ticking", len(vulns))
	for _, v := range vulns {
		sourceName := "unknown"
		if v.Creator != nil {
			if p := v.Creator.ProviderInfo(); p != nil {
				sourceName = p.Name
			}
		}
		stats.Sources[sourceName]++
		if w.cfg().NoFilter || v.Creator.IsValuable(v) {
			dbVuln, err := w.db.VulnInformation.Query().Where(vulninformation.Key(v.UniqueKey)).First(ctx)
			if err != nil {
				w.log.Errorf("failed to query %s from db %s", v.UniqueKey, err)
				continue
			}
			if dbVuln.Pushed {
				stats.SkippedPushed++
				w.log.Infof("%s has been pushed, skipped", v)
				continue
			}
			if v.CVE != "" && *w.cfg().EnableCVEFilter {
				// 同一个 cve 已经有其它源推送过了
				others, err := w.db.VulnInformation.Query().
					Where(vulninformation.And(vulninformation.Cve(v.CVE), vulninformation.Pushed(true))).All(ctx)
				if err != nil {
					w.log.Errorf("failed to query %s from db %s", v.UniqueKey, err)
					continue
				}
				if len(others) != 0 {
					stats.SkippedDuplicate++
					ids := make([]string, 0, len(others))
					for _, o := range others {
						ids = append(ids, o.Key)
					}
					w.log.Infof("found new cve but other source has already pushed, others: %v", ids)
					continue
				}
			}

			// CVE 漏洞按 CVSS 评分过滤：低于阈值不推送；未评分的漏洞不受限制。
			if skipCVEByCVSS(v, w.cfg().CVECVSSMin) {
				stats.SkippedFiltered++
				w.log.Infof("skipped %s as CVSS %.1f < %.1f", v, v.CvssScore, w.cfg().CVECVSSMin)
				continue
			}

			// 如果配置了软件列表黑名单，不推送在黑名单内的漏洞
			if len(w.cfg().BlackKeywords) != 0 {
				shouldContinue := false
				for _, p := range w.cfg().BlackKeywords {
					if strings.Contains(strings.ToLower(v.Title), strings.ToLower(p)) {
						w.log.Infof("skipped %s as in product filter list", v)
						shouldContinue = true
					}
					// 黑名单就不检查 description 里的内容了, 容易漏推送
					// if strings.Contains(strings.ToLower(v.Description), strings.ToLower(p)) {
					// 	w.log.Infof("skipped %s as in product filter list", v)
					// 	continue
					// }
				}
				if shouldContinue {
					stats.SkippedFiltered++
					continue
				}
			}

			// 如果配置了软件列表白名单，仅推送在白名单内的漏洞
			if len(w.cfg().WhiteKeywords) != 0 {
				found := false
				for _, p := range w.cfg().WhiteKeywords {
					if strings.Contains(strings.ToLower(v.Title), strings.ToLower(p)) {
						found = true
						break
					}
					if strings.Contains(strings.ToLower(v.Description), strings.ToLower(p)) {
						found = true
						break
					}
				}
				if !found {
					stats.SkippedFiltered++
					w.log.Infof("skipped %s as not in product filter list", v)
					continue
				}
			}

			// 仅推送披露日期在1年以内的
			if v.Disclosure != "" {
				disclosureTime, err := time.Parse("2006-01-02", v.Disclosure)
				if err == nil {
					if time.Since(disclosureTime) > time.Hour*24*365 {
						stats.SkippedFiltered++
						w.log.Infof("skipped %s as disclosure date %s older than 1 year", v, v.Disclosure)
						continue
					}
				}
			}

			// AI 分析：相关性判定 + 为每条满足推送条件的漏洞同步生成情报报告。
			// 报告成功 → 自动审核并在推送时附上摘要；报告降级 → 待审核且暂不推送。
			aiCfg := w.cfg().AIFilter
			var judgment AIJudgment
			if aiCfg.Enabled {
				judgment = w.screenAI(ctx, v, localAIHits(v, aiCfg))
				if judgment.Related {
					stats.AIFound++
					w.log.Infof("AI related: %s → %s / %s (%.2f, %s)", v, judgment.Product, judgment.Category, judgment.Confidence, judgment.Source)
					v.Tags = append(append([]string{}, v.Tags...), "AI相关")
				} else {
					w.log.Infof("%s not AI related (%s); report will be generated without AI highlight", v, judgment.Reason)
				}
			}

			var aiResult *pushAIDocResult
			if aiCfg.Enabled && aiCfg.BaseURL != "" && aiCfg.GenerateDoc {
				aiResult = w.generatePushAIDoc(ctx, v, judgment)
				if aiResult.Degraded {
					stats.AIDegraded++
					w.bridge.SaveAIDoc(v.UniqueKey, v.Title, string(v.Severity), v.CVE, judgment,
						aiResult.Doc, aiResult.Markdown, aiResult.DocPath, aiCfg.Model, "")
					w.log.Warnf("AI 报告降级为本地模板，%s 保持待审核，暂不推送", v.UniqueKey)
					continue
				}
				stats.AIGenerated++
			}

			// AI 相关性推送门槛：非 AI 相关漏洞照常入库并生成报告（待审核），但不推送。
			// ai_filter 总开关关闭时没有判定结果，保持原有全量推送行为。
			if skipPushByAIRelation(aiCfg, judgment) {
				stats.SkippedNonAI++
				if aiResult != nil {
					w.bridge.SaveAIDoc(v.UniqueKey, v.Title, string(v.Severity), v.CVE,
						judgment, aiResult.Doc, aiResult.Markdown, aiResult.DocPath, aiCfg.Model, "")
				}
				w.log.Infof("skipped push %s as AI not related (%s); report kept for review", v, judgment.Reason)
				continue
			}

			// find cve pr in nuclei repo
			if v.CVE != "" && !*w.cfg().NoGithubSearch {
				links, err := w.FindGithubPoc(ctx, v.CVE)
				if err != nil {
					w.log.Warn(err)
				}
				w.log.Infof("%s found %d links from github, %v", v.CVE, len(links), links)
				if len(links) != 0 {
					v.GithubSearch = grab.MergeUniqueString(v.GithubSearch, links)
					_, err = dbVuln.Update().SetGithubSearch(v.GithubSearch).Save(ctx)
					if err != nil {
						w.log.Warnf("failed to save %s references,  %s", v.UniqueKey, err)
					}
				}
			}
			w.log.Infof("Pushing %s", v)

			aiSummary, rawAISummary := "", ""
			if aiResult != nil {
				aiSummary = renderAIDocPushSummary(judgment, aiResult.Doc)
				rawAISummary = renderAIDocPushSummaryPlain(judgment, aiResult.Doc)
			}

			// 默认重试3次，如果有多种推送方式，禁用重置机制，避免出现一个成功一个失败，重试的话，成功那个会被重复推送
			i := 0
			pushOK := false
			for {
				if err := w.pushVuln(v, aiSummary, rawAISummary, judgment.Related); err == nil {
					pushOK = true
					stats.Pushed++
					// 如果两种推送都成功，才标记为已推送
					_, err = dbVuln.Update().SetPushed(true).Save(ctx)
					if err != nil {
						w.log.Errorf("failed to save pushed %s status, %s", v.UniqueKey, err)
					}
					if aiResult != nil {
						w.bridge.SaveAIDocAutoApproved(v.UniqueKey, v.Title, string(v.Severity), v.CVE,
							judgment, aiResult.Doc, aiResult.Markdown, aiResult.DocPath, aiCfg.Model)
						w.log.Infof("AI 情报文档已生成并自动推送 %s: %s", v.UniqueKey, aiResult.DocPath)
					}
					w.log.Infof("pushed %s successfully", v)
					break
				} else {
					w.log.Errorf("failed to push %s, %s", v.UniqueKey, err)
				}
				i++
				if i > w.cfg().PushRetryCount {
					stats.PushFailed++
					break
				}
				w.log.Infof("retry to push %s after 30s", v.UniqueKey)
				time.Sleep(time.Second * 30)
			}
			if !pushOK && aiResult != nil {
				// 报告本身可用，但推送失败：保留待审核状态，便于在仪表盘重试/审核。
				w.bridge.SaveAIDoc(v.UniqueKey, v.Title, string(v.Severity), v.CVE,
					judgment, aiResult.Doc, aiResult.Markdown, aiResult.DocPath, aiCfg.Model, "")
				w.log.Warnf("AI 报告已生成但推送失败，%s 保持待审核", v.UniqueKey)
			}
		} else {
			stats.SkippedFiltered++
			w.log.Infof("skipped %s as not valuable", v)
		}
	}
	return stats, nil
}

func (w *WatchVulnApp) pushVuln(vul *grab.VulnInfo, aiSummary, rawAISummary string, aiRelated bool) error {
	w.bridge.BeginPush(vul.UniqueKey, vul.Title, string(vul.Severity))
	defer w.bridge.EndPush()

	var pushErr *multierror.Error
	// 标题带等级徽章，钉钉通知预览里一眼可辨严重程度。
	title := push.SeverityIcon(vul.Severity) + " " + vul.Title
	if aiRelated {
		title = "🔥 AI相关 · " + title
	}

	// RenderVulnInfo 会截断/转义字段，使用副本避免污染原始漏洞数据。
	textVuln := *vul
	message := push.RenderVulnInfo(&textVuln)
	if aiSummary != "" {
		message += "\n\n" + aiSummary
	}
	if err := w.text().PushMarkdown(title, message); err != nil {
		pushErr = multierror.Append(pushErr, err)
	}

	// 原始消息通道也带上摘要，便于 webhook 消费方拿到同样的情报。
	rawVuln := *vul
	if rawAISummary != "" {
		rawVuln.Description += "\n\n【AI 情报报告摘要】\n" + rawAISummary
	}
	if err := w.raw().PushRaw(push.NewRawVulnInfoMessage(&rawVuln)); err != nil {
		pushErr = multierror.Append(pushErr, err)
	}

	return pushErr.ErrorOrNil()
}

func (w *WatchVulnApp) Close() {
	_ = w.db.Close()
}

func (w *WatchVulnApp) initData(ctx context.Context) ([]grab.Grabber, []grab.Grabber) {
	var eg errgroup.Group
	eg.SetLimit(len(w.grabbersSnapshot()))
	var success []grab.Grabber
	var fail []grab.Grabber
	for _, grabber := range w.grabbersSnapshot() {
		gb := grabber
		eg.Go(func() error {
			source := gb.ProviderInfo()
			w.log.Infof("start to init data from %s", source.Name)
			initVulns, err := gb.GetUpdate(ctx, InitPageLimit)
			if err != nil {
				fail = append(fail, gb)
				return errors.Wrap(err, source.Name)
			}

			for _, data := range initVulns {
				if _, err = w.createOrUpdate(ctx, source, data); err != nil {
					fail = append(fail, gb)
					return errors.Wrap(errors.Wrap(err, data.String()), source.Name)
				}
			}
			success = append(success, gb)
			return nil
		})
	}
	err := eg.Wait()
	if err != nil {
		w.log.Error(errors.Wrap(err, "init data"))
	}
	return success, fail
}

func (w *WatchVulnApp) collectUpdate(ctx context.Context) ([]*grab.VulnInfo, error) {
	grabbers := w.grabbersSnapshot()
	var eg errgroup.Group
	eg.SetLimit(len(grabbers))

	var mu sync.Mutex
	var newVulns []*grab.VulnInfo
	var sourceErrs *multierror.Error
	failed := 0

	for _, grabber := range grabbers {
		gb := grabber
		eg.Go(func() error {
			source := gb.ProviderInfo()
			data, err := gb.GetUpdate(ctx, UpdatePageLimit)
			if err != nil {
				mu.Lock()
				failed++
				sourceErrs = multierror.Append(sourceErrs, errors.Wrap(err, source.Name))
				mu.Unlock()
				return nil
			}
			w.log.Infof("collected %d vulns from %s", len(data), source.Name)

			for _, item := range data {
				isNew, err := w.createOrUpdate(ctx, source, item)
				if err != nil {
					mu.Lock()
					failed++
					sourceErrs = multierror.Append(sourceErrs, errors.Wrap(err, source.Name))
					mu.Unlock()
					return nil
				}
				if isNew {
					w.log.Infof("found new vuln: %s", item)
					mu.Lock()
					newVulns = append(newVulns, item)
					mu.Unlock()
				}
			}
			return nil
		})
	}
	_ = eg.Wait()
	// 单个源失败（例如 seebug 的 WAF 挑战）不应让整轮采集被判为失败，
	// 更不能丢掉其它源已经采到的漏洞；只有全部源都失败才向上报错。
	if sourceErrs != nil {
		if failed >= len(grabbers) {
			return newVulns, sourceErrs.ErrorOrNil()
		}
		w.log.Warnf("部分数据源采集失败（不影响其它源，%d 个）: %s", failed, flattenCollectErrors(sourceErrs.ErrorOrNil()))
	}
	return newVulns, nil
}

func (w *WatchVulnApp) createOrUpdate(ctx context.Context, source *grab.Provider, data *grab.VulnInfo) (bool, error) {
	vuln, err := w.db.VulnInformation.Query().
		Where(vulninformation.Key(data.UniqueKey)).
		First(ctx)
	// not exist
	if err != nil {
		data.Reason = append(data.Reason, grab.ReasonNewCreated)
		newVuln, err := w.db.VulnInformation.
			Create().
			SetKey(data.UniqueKey).
			SetTitle(data.Title).
			SetDescription(data.Description).
			SetSeverity(string(data.Severity)).
			SetCve(data.CVE).
			SetDisclosure(data.Disclosure).
			SetSolutions(data.Solutions).
			SetReferences(data.References).
			SetPushed(false).
			SetTags(data.Tags).
			SetCvssScore(data.CvssScore).
			SetCvssVector(data.CvssVector).
			SetCpe(data.Cpe).
			SetPoc(data.Poc).
			SetFrom(data.From).
			Save(ctx)
		if err != nil {
			return false, err
		}
		w.log.Infof("vuln %s(%s) created from %s", newVuln.Title, newVuln.Key, source.Name)
		return true, nil
	}

	// 如果一个漏洞之前是低危，后来改成了严重，这种可能也需要推送, 走一下高价值的判断逻辑
	asNewVuln := false
	if string(data.Severity) != vuln.Severity {
		w.log.Infof("%s from %s change severity from %s to %s", data.Title, data.From, vuln.Severity, data.Severity)
		data.Reason = append(data.Reason, fmt.Sprintf("%s: %s => %s", grab.ReasonSeverityUpdated, vuln.Severity, data.Severity))
		asNewVuln = true
	}
	for _, newTag := range data.Tags {
		found := false
		for _, dbTag := range vuln.Tags {
			if newTag == dbTag {
				found = true
				break
			}
		}
		// tag 有更新
		if !found {
			w.log.Infof("%s from %s add new tag %s", data.Title, data.From, newTag)
			data.Reason = append(data.Reason, fmt.Sprintf("%s: %v => %v", grab.ReasonTagUpdated, vuln.Tags, data.Tags))
			asNewVuln = true
			break
		}
	}

	// update
	newVuln, err := vuln.Update().SetKey(data.UniqueKey).
		SetTitle(data.Title).
		SetDescription(data.Description).
		SetSeverity(string(data.Severity)).
		SetCve(data.CVE).
		SetDisclosure(data.Disclosure).
		SetSolutions(data.Solutions).
		SetReferences(data.References).
		SetTags(data.Tags).
		SetCvssScore(data.CvssScore).
		SetCvssVector(data.CvssVector).
		SetCpe(data.Cpe).
		SetPoc(data.Poc).
		SetFrom(data.From).
		Save(ctx)
	if err != nil {
		return false, err
	}
	w.log.Debugf("vuln %d updated from %s %s", newVuln.ID, newVuln.Key, source.Name)
	return asNewVuln, nil
}

func (w *WatchVulnApp) FindGithubPoc(ctx context.Context, cveId string) ([]string, error) {
	var eg errgroup.Group
	var results []string
	var mu sync.Mutex

	eg.Go(func() error {
		links, err := w.findGithubRepo(ctx, cveId)
		if err != nil {
			return errors.Wrap(err, "find github repo")
		}
		mu.Lock()
		defer mu.Unlock()
		results = append(results, links...)
		return nil
	})
	eg.Go(func() error {
		links, err := w.findNucleiPR(ctx, cveId)
		if err != nil {
			return errors.Wrap(err, "find nuclei PR")
		}
		mu.Lock()
		defer mu.Unlock()
		results = append(results, links...)
		return nil
	})
	err := eg.Wait()
	return results, err
}

func (w *WatchVulnApp) findGithubRepo(ctx context.Context, cveId string) ([]string, error) {
	w.log.Infof("finding github repo of %s", cveId)
	re, err := regexp.Compile(fmt.Sprintf("(?i)[\b/_]%s[\b/_]", cveId))
	if err != nil {
		return nil, err
	}
	lastYear := time.Now().AddDate(-1, 0, 0).Format("2006-01-02")
	query := fmt.Sprintf(`language:Python language:JavaScript language:C language:C++ language:Java language:PHP language:Ruby language:Rust language:C# created:>%s %s`, lastYear, cveId)
	result, _, err := w.githubClient.Search.Repositories(ctx, query, &github.SearchOptions{
		ListOptions: github.ListOptions{Page: 1, PerPage: 100},
	})
	if err != nil {
		return nil, err
	}
	var links []string
	for _, repo := range result.Repositories {
		if re.MatchString(repo.GetHTMLURL()) {
			links = append(links, repo.GetHTMLURL())
		}
	}
	return links, nil
}

func (w *WatchVulnApp) findNucleiPR(ctx context.Context, cveId string) ([]string, error) {
	w.log.Infof("finding nuclei PR of %s", cveId)
	if w.prs == nil {
		// 检查200个pr
		for page := 1; page < 2; page++ {
			prs, _, err := w.githubClient.PullRequests.List(ctx, "projectdiscovery", "nuclei-templates", &github.PullRequestListOptions{
				State:       "all",
				ListOptions: github.ListOptions{Page: page, PerPage: 100},
			})
			if err != nil {
				if len(w.prs) == 0 {
					return nil, err
				} else {
					w.log.Warnf("list nuclei pr failed: %v", err)
					continue
				}
			}
			w.prs = append(w.prs, prs...)
		}
	}

	var links []string
	re, err := regexp.Compile(fmt.Sprintf("(?i)[\b/_]%s[\b/_]", cveId))
	if err != nil {
		return nil, err
	}
	for _, pr := range w.prs {
		if re.MatchString(pr.GetTitle()) || re.MatchString(pr.GetBody()) {
			links = append(links, pr.GetHTMLURL())
		}
	}
	return links, nil
}

func (w *WatchVulnApp) testPushMessage() error {
	// push start message
	providers := make([]*grab.Provider, 0, 10)
	failed := make([]*grab.Provider, 0, 10)
	for _, p := range w.grabbersSnapshot() {
		providers = append(providers, p.ProviderInfo())
	}
	msg := &push.InitialMessage{
		Version:        w.cfg().Version,
		VulnCount:      1024,
		Interval:       w.cfg().IntervalParsed.String(),
		Provider:       providers,
		FailedProvider: failed,
	}
	if err := w.text().PushMarkdown("WatchVuln 初始化完成", push.RenderInitialMsg(msg)); err != nil {
		return err
	}
	if err := w.raw().PushRaw(push.NewRawInitialMessage(msg)); err != nil {
		return err
	}
	w.log.Infof("start message pushed")

	// push a mocked vuln
	v := &grab.VulnInfo{
		Title:        "Watchvuln 代码执行漏洞",
		CVE:          "CVE-2033-9096",
		Severity:     "严重",
		Tags:         []string{"POC公开", "源码公开", "技术细节公开"},
		Disclosure:   "2033-06-30",
		From:         "https://github.com/zema1",
		Reason:       []string{"created"},
		Description:  "Watchvuln 存在代码执行漏洞，只要你想二开，那么就一定需要执行它原本的代码",
		GithubSearch: []string{"https://github.com/search?q=watchvuln&ref=opensearch&type=repositories"},
		References:   []string{"https://github.com/zema1/watchvuln/issues/127"},
		Solutions:    "1. 升级到最新版本\n2. 赞助作者",
	}
	if err := w.pushVuln(v, "", "", false); err != nil {
		return err
	}
	w.log.Infof("mocked vuln message pushed")

	// push stop message
	info := "WatchVuln 测试结束，进程即将退出"
	if err := w.text().PushText(info); err != nil {
		return err
	}
	if err := w.raw().PushRaw(push.NewRawTextMessage(info)); err != nil {
		return err
	}
	w.log.Infof("stop message pushed")
	return nil
}

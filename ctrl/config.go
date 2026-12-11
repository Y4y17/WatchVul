package ctrl

import (
	"encoding/json"
	"entgo.io/ent/dialect"
	"fmt"
	"github.com/kataras/golog"
	"github.com/zema1/watchvuln/push"
	"net/url"
	"os"
	"time"
)

// AIFilterConfig 控制「AI 相关漏洞」的语义筛选与文档生成。
// 本地关键词做零成本粗筛，只有候选才送大模型精判；文档生成异步执行。
type AIFilterConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// PushOnlyRelated 为 true 时，只有 AI 判定相关的漏洞才推送；
	// 非相关漏洞照常入库并生成报告（待审核），但不会推送。nil 表示默认开启。
	PushOnlyRelated *bool    `yaml:"push_only_related" json:"push_only_related"`
	BaseURL         string   `yaml:"base_url" json:"base_url"`
	APIKey          string   `yaml:"api_key" json:"api_key"`
	Model           string   `yaml:"model" json:"model"`
	TimeoutSec      int      `yaml:"timeout_sec" json:"timeout_sec"`
	Keywords        []string `yaml:"keywords" json:"keywords"`
	DocDir          string   `yaml:"doc_dir" json:"doc_dir"`
	GenerateDoc     bool     `yaml:"generate_doc" json:"generate_doc"`
	IncludePlugin   bool     `yaml:"include_plugin" json:"include_plugin"`
	FullScan        bool     `yaml:"full_scan" json:"full_scan"`
	MinConfidence   float64  `yaml:"min_confidence" json:"min_confidence"`
	// FetchRefs 控制是否抓取参考链接正文供模型深度分析；nil 表示默认开启。
	FetchRefs *bool `yaml:"fetch_refs" json:"fetch_refs"`
	// RefTimeoutSec 单个参考链接抓取超时（秒），默认 8 秒。
	RefTimeoutSec int `yaml:"ref_timeout_sec" json:"ref_timeout_sec"`
	// MaxRefs 单条漏洞最多抓取几个参考链接，默认 4。
	MaxRefs int `yaml:"max_refs" json:"max_refs"`
	// ReadyWaitSec 模型就绪探测最长等待（秒），默认 90。
	// 服务端重启/模型重载期间路由会短暂返回 404，探测成功后再开始批量生成。
	ReadyWaitSec int `yaml:"ready_wait_sec" json:"ready_wait_sec"`
	// Retry404Attempts 遇到 404（服务未就绪）时单条调用的最大尝试次数，默认 6。
	// 退避序列约 2/5/10/15/20 秒，总窗口约 50 秒；其它错误仍走原 3 次快速重试。
	Retry404Attempts int `yaml:"retry_404_attempts" json:"retry_404_attempts"`
	// CompensateDelaySec 失败项补偿轮开始前等待（秒），默认 15。
	CompensateDelaySec int `yaml:"compensate_delay_sec" json:"compensate_delay_sec"`
}

type WatchVulnAppConfig struct {
	DBConn          string   `yaml:"db_conn" json:"db_conn"`
	Sources         []string `yaml:"sources" json:"sources"`
	Interval        string   `yaml:"interval" json:"interval"`
	EnableCVEFilter *bool    `yaml:"enable_cve_filter" json:"enable_cve_filter"`
	// CVECVSSMin 是带 CVE 编号漏洞的最低推送评分，默认 7.0；未评分（0）的漏洞不受此限制。
	CVECVSSMin     float64             `yaml:"cve_cvss_min" json:"cve_cvss_min"`
	NoGithubSearch *bool               `yaml:"no_github_search" json:"no_github_search"`
	NoStartMessage *bool               `yaml:"no_start_message" json:"no_start_message"`
	NoSleep        *bool               `yaml:"no_sleep" json:"no_sleep"`
	DiffMode       *bool               `yaml:"diff_mode" json:"diff_mode"`
	WhiteKeywords  []string            `yaml:"white_keywords" json:"white_keywords"`
	BlackKeywords  []string            `yaml:"black_keywords" json:"black_keywords"`
	AIFilter       AIFilterConfig      `yaml:"ai_filter" json:"ai_filter"`
	Pusher         []map[string]string `yaml:"pusher" json:"pusher"`
	Proxy          string              `yaml:"proxy" json:"proxy"`
	// CNVDCookie 是 CNVD 数据源使用的用户浏览器 Cookie 串（形如
	// "SESSION=xxx; __jsluid_s=yyy"）。加速乐挑战由程序自动求解，
	// 该 Cookie 仅作为登录态/会话基座；失效时程序会推送钉钉提醒更换。
	CNVDCookie    string `yaml:"cnvd_cookie" json:"cnvd_cookie"`
	SkipTLSVerify bool   `yaml:"skip_tls_verify" json:"skip_tls_verify"`
	Test          bool   `yaml:"test" json:"test"`

	NoFilter       bool          `yaml:"-" json:"-"`
	Version        string        `yaml:"-" json:"-"`
	IntervalParsed time.Duration `json:"-" yaml:"-"`
	PushRetryCount int           `yaml:"-" json:"-"`
}

const dbExample = `
sqlite3://vuln_v3.sqlite3
mysql://user:pass@host:port/dbname
postgres://user:pass@host:port/dbname
`

func (c *WatchVulnAppConfig) Init() {
	if c.EnableCVEFilter == nil {
		t := true
		c.EnableCVEFilter = &t
	}
	if c.CVECVSSMin <= 0 {
		c.CVECVSSMin = 7
	}
	if c.NoGithubSearch == nil {
		c.NoGithubSearch = new(bool)
	}
	if c.NoStartMessage == nil {
		c.NoStartMessage = new(bool)
	}
	if c.NoSleep == nil {
		c.NoSleep = new(bool)
	}
	if c.DiffMode == nil {
		c.DiffMode = new(bool)
	}
	if c.Interval == "" {
		c.Interval = "1h"
	}
	if len(c.Sources) == 0 {
		c.Sources = []string{"avd", "chaitin", "nox", "oscs", "threatbook", "seebug", "struts2", "kev", "venustech", "nvd"}
	}
	if c.AIFilter.PushOnlyRelated == nil {
		// 默认开启「仅推送 AI 相关漏洞」，显式配置为 false 可恢复全量推送
		on := true
		c.AIFilter.PushOnlyRelated = &on
	}
	if c.AIFilter.TimeoutSec <= 0 {
		c.AIFilter.TimeoutSec = 30
	}
	if c.AIFilter.DocDir == "" {
		c.AIFilter.DocDir = "ai_docs"
	}
	if c.AIFilter.Model == "" {
		c.AIFilter.Model = "qwen2.5:14b"
	}
	if c.AIFilter.MinConfidence <= 0 {
		c.AIFilter.MinConfidence = 0.6
	}
	if len(c.AIFilter.Keywords) == 0 {
		c.AIFilter.Keywords = DefaultAIKeywords
	}
	// 参考链接抓取默认开启，但严格限时、限量，失败静默降级。
	if c.AIFilter.FetchRefs == nil {
		t := true
		c.AIFilter.FetchRefs = &t
	}
	if c.AIFilter.RefTimeoutSec <= 0 {
		c.AIFilter.RefTimeoutSec = 8
	}
	if c.AIFilter.MaxRefs <= 0 {
		c.AIFilter.MaxRefs = 4
	}
	// 模型抖动容错：就绪探测窗口、404 专用退避次数、降级补偿轮等待。
	if c.AIFilter.ReadyWaitSec <= 0 {
		c.AIFilter.ReadyWaitSec = 90
	}
	if c.AIFilter.Retry404Attempts <= 0 {
		c.AIFilter.Retry404Attempts = 6
	}
	if c.AIFilter.CompensateDelaySec <= 0 {
		c.AIFilter.CompensateDelaySec = 15
	}

	if c.Proxy != "" {
		fmt.Println(c.Proxy)
		must(os.Setenv("HTTP_PROXY", c.Proxy))
		must(os.Setenv("HTTPS_PROXY", c.Proxy))
	}
	if os.Getenv("HTTPS_PROXY") != "" {
		must(os.Setenv("HTTP_PROXY", os.Getenv("HTTPS_PROXY")))
	}

	if c.SkipTLSVerify {
		// 这个环境变量仅内部使用，go 本身并不支持
		must(os.Setenv("GO_SKIP_TLS_CHECK", "1"))
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func (c *WatchVulnAppConfig) DBConnForEnt() (string, string, error) {
	u, err := url.Parse(c.DBConn)
	if err != nil {
		return "", "", fmt.Errorf("failed to parse db_conn: %w, expected:%s", err, dbExample)
	}
	switch u.Scheme {
	case dialect.SQLite:
		query := `cache=shared&_pragma=foreign_keys(1)`
		if u.RawQuery != "" {
			query = u.RawQuery
		}
		return dialect.SQLite, fmt.Sprintf("file:%s%s?%s", u.Host, u.Path, query), nil
	case dialect.MySQL:
		path := ""
		if u.Path != "" {
			path = u.Path[1:]
		}
		query := `charset=utf8mb4&parseTime=True&loc=Local`
		if u.RawQuery != "" {
			query = u.RawQuery
		}
		return dialect.MySQL, fmt.Sprintf("%s@tcp(%s)/%s?%s", u.User.String(), u.Host, path, query), nil
	case dialect.Postgres:
		path := ""
		if u.Path != "" {
			path = u.Path[1:]
		}
		query := `sslmode=disable`
		if u.RawQuery != "" {
			query = u.RawQuery
		}
		return dialect.Postgres, fmt.Sprintf("postgresql://%s@%s/%s?%s", u.User.String(), u.Host, path, query), nil
	default:
		return "", "", fmt.Errorf("unsupported db_conn: %s, expected:%s", c.DBConn, dbExample)
	}
}

func (c *WatchVulnAppConfig) GetPusher() (push.TextPusher, push.RawPusher, error) {
	var textPusher []push.TextPusher
	var rawPusher []push.RawPusher

	for _, config := range c.Pusher {
		pushType := config["type"]

		switch pushType {
		case push.TypeDingDing:
			dingConfig := unmarshal[push.DingDingConfig](config)
			if dingConfig.AccessToken == "" || dingConfig.SignSecret == "" {
				continue
			}
			textPusher = append(textPusher, push.NewDingDing(&dingConfig))
		case push.TypeLark:
			larkConfig := unmarshal[push.LarkConfig](config)
			if larkConfig.SignSecret == "" || larkConfig.AccessToken == "" {
				continue
			}
			textPusher = append(textPusher, push.NewLark(&larkConfig))
		case push.TypeWechatWork:
			wechatConfig := unmarshal[push.WechatWorkConfig](config)
			if wechatConfig.Key == "" {
				continue
			}
			textPusher = append(textPusher, push.NewWechatWork(&wechatConfig))
		case push.TypeWebhook:
			webhookConfig := unmarshal[push.WebhookConfig](config)
			if webhookConfig.URL == "" {
				continue
			}
			rawPusher = append(rawPusher, push.NewWebhook(&webhookConfig))
		case push.TypeLanxin:
			lanxinConfig := unmarshal[push.LanxinConfig](config)
			if lanxinConfig.Domain == "" || lanxinConfig.AccessToken == "" || lanxinConfig.SignSecret == "" {
				continue
			}
			textPusher = append(textPusher, push.NewLanxin(&lanxinConfig))
		case push.TypeBark:
			barkConfig := unmarshal[push.BarkConfig](config)
			if barkConfig.URL == "" {
				continue
			}
			textPusher = append(textPusher, push.NewBark(&barkConfig))
		case push.TypeServerChan:
			serverchanConfig := unmarshal[push.ServerChanConfig](config)
			if serverchanConfig.Key == "" {
				continue
			}
			textPusher = append(textPusher, push.NewServerChan(&serverchanConfig))
		case push.TypePushPlus:
			pushplusConfig := unmarshal[push.PushPlusConfig](config)
			if pushplusConfig.Token == "" {
				continue
			}
			textPusher = append(textPusher, push.NewPushPlus(&pushplusConfig))
		case push.TypeWPush:
			wpushConfig := unmarshal[push.WPushConfig](config)
			if wpushConfig.APIKey == "" {
				continue
			}
			textPusher = append(textPusher, push.NewWPush(&wpushConfig))
		case push.TypeTelegram:
			telegramConfig := unmarshal[push.TelegramConfig](config)
			if telegramConfig.BotToken == "" || telegramConfig.ChatIDs == "" {
				continue
			}
			tgPusher, err := push.NewTelegram(&telegramConfig)
			if err != nil {
				return nil, nil, fmt.Errorf("init telegram error %w", err)
			}
			textPusher = append(textPusher, tgPusher)
		case push.TypeCtInternal:
			ctInternalConfig := unmarshal[push.CtInternalConfig](config)
			if ctInternalConfig.Token == "" || ctInternalConfig.GroupChat == "" {
				continue
			}
			textPusher = append(textPusher, push.NewCtInternal(&ctInternalConfig))
		case push.TypeSlack:
			slackConfig := unmarshal[push.SlackConfig](config)
			if slackConfig.WebhookURL == "" {
				continue
			}
			textPusher = append(textPusher, push.NewSlack(&slackConfig))
		default:
			return nil, nil, fmt.Errorf("unsupported push type: %s", pushType)
		}
		golog.Infof("add pusher: %s", pushType)
	}
	if len(textPusher) == 0 && len(rawPusher) == 0 {
		msg := `
you must setup at least one pusher, eg: 
use dingding: %s --dt DINGDING_ACCESS_TOKEN --ds DINGDING_SECRET
use wechat:   %s --wk WECHATWORK_KEY
use webhook:  %s --webhook WEBHOOK_URL`
		return nil, nil, fmt.Errorf(msg, os.Args[0], os.Args[0], os.Args[0])
	}
	pusherCount := len(textPusher) + len(rawPusher)
	if pusherCount > 1 {
		golog.Infof("multi pusher detected, push retry will be disabled")
		c.PushRetryCount = 0
	} else {
		c.PushRetryCount = 2
	}
	// 固定一个推送的间隔 1s，避免 dingding 等推送过快的问题
	interval := time.Second
	return push.NewMultiTextPusherWithInterval(interval, textPusher...), push.NewMultiRawPusherWithInterval(interval, rawPusher...), nil
}

func unmarshal[T any](config map[string]string) T {
	data, _ := json.Marshal(config)
	var res T
	_ = json.Unmarshal(data, &res)
	return res
}

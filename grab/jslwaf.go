package grab

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/dop251/goja"
	"github.com/dop251/goja_nodejs/eventloop"
	"github.com/imroc/req/v3"
	"github.com/kataras/golog"
	"github.com/pkg/errors"
)

// JSLWAFSolver 是通用「加速乐」(JiaSuLe) WAF cookie 求解器。
// Seebug 与 CNVD 等站点使用同一套加速乐 JS 挑战（X-Via-JSL / __jsl_clearance_s），
// 这里把原 SeebugCrawler.wafBypass 的求解逻辑提取为可复用实现。
type JSLWAFSolver struct {
	log        *golog.Logger
	mainClient *req.Client        // cookie 最终写回的主客户端
	newClient  func() *req.Client // 构造与主客户端同配置、独立 jar 的客户端
	mu         sync.Mutex         // 避免并发重试同时重算 cookie，互相覆盖 jar
}

func NewJSLWAFSolver(log *golog.Logger, mainClient *req.Client, newClient func() *req.Client) *JSLWAFSolver {
	return &JSLWAFSolver{
		log:        log,
		mainClient: mainClient,
		newClient:  newClient,
	}
}

// Install 为主客户端挂上「非 200 → 重算 cookie 并重试」的重试钩子。
func (s *JSLWAFSolver) Install(client *req.Client) {
	client.AddCommonRetryCondition(func(resp *req.Response, err error) bool {
		if err != nil {
			return !errors.Is(err, context.Canceled)
		}
		if resp.StatusCode == 200 {
			return false
		}
		// 知道创宇「验证码保护」页：IP 被边缘层标记，重算 cookie 无效，
		// 立即停止重试，由调用方检测并通知用户。
		if strings.Contains(resp.String(), "验证码保护") {
			return false
		}
		return true
	}).AddCommonRetryHook(func(resp *req.Response, err error) {
		if err != nil {
			return
		}
		if resp.StatusCode != 200 {
			s.log.Warnf("computing cloud waf cookie")
			if err := s.Solve(resp.Request.Context(), resp.Request.URL.String()); err != nil {
				resp.Err = err
				s.log.Errorf("bypass waf error, %s", err)
			}
		}
	})
}

var scriptRegexp = regexp.MustCompile(`(?m)<script>(.*?)</script>`)

// jslGoParam 是加速乐二阶段脚本内嵌 go({...}) 的求解参数。
// 脚本本身的逻辑是：在 chars 中取两个字符拼进 bts 前后缀之间，
// 用 ha 指定的哈希算法碰撞出 ct，命中即为正确的 clearance cookie 值。
type jslGoParam struct {
	Bts   []string `json:"bts"`
	Chars string   `json:"chars"`
	Ct    string   `json:"ct"`
	Ha    string   `json:"ha"`
	Tn    string   `json:"tn"` // cookie 名，一般固定 __jsl_clearance_s
}

// jslGoCookie 从二阶段脚本里提取 go({...}) 参数并用原生哈希碰撞求解。
// 这是确定性算法，比在 JS 环境里执行混淆脚本可靠得多；
// 脚本执行（goja）产出的 cookie 在部分站点（如 CNVD）会被服务端
// 判定环境指纹可疑并弹验证码，因此优先走这条路。
func jslGoCookie(script string) (name, value string, ok bool) {
	idx := strings.Index(script, "};go(")
	if idx < 0 {
		return "", "", false
	}
	start := strings.Index(script[idx:], "{")
	if start < 0 {
		return "", "", false
	}
	dec := json.NewDecoder(strings.NewReader(script[idx+start:]))
	var p jslGoParam
	if err := dec.Decode(&p); err != nil {
		return "", "", false
	}
	if len(p.Bts) < 2 || p.Ct == "" || p.Ha == "" {
		return "", "", false
	}
	var hasher func() hash.Hash
	switch strings.ToLower(p.Ha) {
	case "md5":
		hasher = md5.New
	case "sha1":
		hasher = sha1.New
	case "sha256":
		hasher = sha256.New
	default:
		return "", "", false
	}
	name = p.Tn
	if name == "" {
		name = "__jsl_clearance_s"
	}
	ct := strings.ToLower(p.Ct)
	for _, i := range p.Chars {
		for _, j := range p.Chars {
			cand := p.Bts[0] + string(i) + string(j) + p.Bts[1]
			h := hasher()
			h.Write([]byte(cand))
			if hex.EncodeToString(h.Sum(nil)) == ct {
				return name, cand, true
			}
		}
	}
	return "", "", false
}

// Solve 针对具体失败页面求解 JS cookie（挑战脚本与路径绑定，不能统一用首页）。
func (s *JSLWAFSolver) Solve(ctx context.Context, pageURL string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	u, _ := url.Parse(pageURL)
	jar, _ := cookiejar.New(nil)
	// 复用主客户端的有效 cookie（如 __jsluid_s），但丢弃已失效的 clearance cookie，
	// 否则重算出的 clearance 与服务端会话不匹配，会一直返回 521。
	if oldJar := s.mainClient.GetClient().Jar; oldJar != nil {
		seed := make([]*http.Cookie, 0)
		for _, c := range oldJar.Cookies(u) {
			if !strings.Contains(c.Name, "jsl_clearance") {
				seed = append(seed, c)
			}
		}
		jar.SetCookies(u, seed)
	}
	client := s.newClient().SetCookieJar(jar)

	getScriptContent := func() (*req.Response, string, error) {
		resp, err := client.NewRequest().SetContext(ctx).Get(pageURL)
		if err != nil {
			return nil, "", err
		}
		// get scripts content
		matches := scriptRegexp.FindStringSubmatch(resp.String())
		if len(matches) != 2 {
			return nil, "", fmt.Errorf("invalid response, %s", resp.String())
		}
		return resp, matches[1], nil
	}

	window := map[string]interface{}{
		"navigator": map[string]interface{}{
			"userAgent":     client.Headers.Get("User-Agent"),
			"appVersion":    strings.TrimPrefix(client.Headers.Get("User-Agent"), "Mozilla/"),
			"platform":      "Win32",
			"language":      "zh-CN",
			"languages":     []string{"zh-CN", "zh", "en"},
			"cookieEnabled": true,
			"javaEnabled":   func() bool { return false },
		},
		"screen": map[string]interface{}{
			"width": 1920, "height": 1080,
			"availWidth": 1920, "availHeight": 1040,
			"colorDepth": 24, "pixelDepth": 24,
		},
		"history": map[string]interface{}{
			"length":  2,
			"back":    func() {},
			"forward": func() {},
			"go":      func(_ int) {},
		},
		// 挑战脚本常把 cookie 赋值放进 setTimeout 里延迟执行，
		// 求解场景没有真实事件循环，立即同步执行即可。
		"setTimeout":  func(fn goja.Callable, _ int) { _, _ = fn(goja.Undefined(), nil) },
		"setInterval": func(fn goja.Callable, _ int) {},
	}
	document := map[string]interface{}{
		"cookie":   "",
		"referrer": "",
	}
	{
		loc, _ := url.Parse(pageURL)
		window["location"] = map[string]interface{}{
			"href":     pageURL,
			"pathname": loc.Path,
			"search":   loc.RawQuery,
			"reload":   func() {},
			"replace":  func(_ string) {},
		}
	}
	window["document"] = document

	loop := eventloop.NewEventLoop()
	defer loop.StopNoWait()
	go func() {
		<-ctx.Done()
		loop.StopNoWait()
	}()

	loop.Run(func(vm *goja.Runtime) {
		globals := vm.GlobalObject()
		_ = globals.Set("window", window)
		_ = globals.Set("document", document)
		_ = globals.Set("location", window["location"])
		// 加速乐二阶段脚本会访问裸 navigator/screen/history/setTimeout。
		_ = globals.Set("navigator", window["navigator"])
		_ = globals.Set("screen", window["screen"])
		_ = globals.Set("history", window["history"])
		_ = globals.Set("setTimeout", window["setTimeout"])
		_ = globals.Set("setInterval", window["setInterval"])
	})
	_, scripts, err := getScriptContent()
	if err != nil {
		return err
	}
	loop.Run(func(runtime *goja.Runtime) {
		_, err = runtime.RunScript("waf1.js", scripts)
		if err != nil {
			s.log.Error(err)
		}
	})
	if err != nil {
		return err
	}

	// got computed cookie, like __jsl_clearance_s=1682243210.209|-1|rH5ImJeO2qt0QSZPgIZw4vndVsw%3D;max-age=3600;path=/
	// insert to cookiejar
	cookies, err := s.cookieFromDocument(document)
	if err != nil {
		return err
	}
	jar.SetCookies(u, cookies)

	// resend request, get the second script
	_, scripts, err = getScriptContent()
	if err != nil {
		// 若第二次请求已经正常（没有挑战脚本），复用已算出的 cookie 即可。
		if len(jar.Cookies(u)) > 0 {
			s.mainClient.SetCookieJar(jar)
			return nil
		}
		return err
	}

	// 优先走确定性哈希碰撞求解（详见 jslGoCookie），失败再回退 goja 执行脚本。
	if cname, cvalue, ok := jslGoCookie(scripts); ok {
		jar.SetCookies(u, []*http.Cookie{{Name: cname, Value: cvalue, Path: "/"}})
		s.mainClient.SetCookieJar(jar)
		return ctx.Err()
	}

	cookieStr := ""
	for _, cookie := range jar.Cookies(u) {
		cookieStr += fmt.Sprintf("%s=%s; ", cookie.Name, cookie.Value)
	}
	document["cookie"] = cookieStr

	loop.Run(func(runtime *goja.Runtime) {
		_, err = runtime.RunScript("waf2.js", scripts)
		if err != nil {
			s.log.Error(err)
		}
	})
	if err != nil {
		return err
	}

	cookies, err = s.cookieFromDocument(document)
	if err != nil {
		return err
	}
	jar.SetCookies(u, cookies)
	s.mainClient.SetCookieJar(jar)
	return ctx.Err()
}

func (s *JSLWAFSolver) cookieFromDocument(doc map[string]interface{}) ([]*http.Cookie, error) {
	cookieStr, ok := doc["cookie"].(string)
	if !ok {
		return nil, fmt.Errorf("invalid cookie value, %+v", doc)
	}
	cookieHelper := &http.Response{
		Header: map[string][]string{"Set-Cookie": {cookieStr}},
	}
	cookies := cookieHelper.Cookies()
	return cookies, nil
}

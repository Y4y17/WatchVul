# 配置文件

Watchvuln 从 `v2.0.0` 版本开始支持从文件加载配置, 使用时需要使用 `-c` 参数指定配置文件路径, 如:

```
./watchvuln -c /path/to/config.yaml
./watchvuln -c /path/to/config.json
```

同时为了简化开发和减低理解成本，我们约定，**如果指定了配置文件，那么命令行指定的任何参数将不再生效**

## 文件格式

支持 `yaml` 和 `json` 两种格式的配置文件，这两个格式本质上是互通的，你可以选择自己喜欢的后缀。
一般，你只需将 `config.example.yaml` 的内容改一下即可，一个最简单的配置大概如下:

```yaml
db_conn: sqlite3://vuln_v3.sqlite3
sources: [ "avd","nox","oscs","threatbook","seebug","struts2","kev" ]
interval: 30m
pusher:
  - type: dingding
    access_token: "xxxx"
    sign_secret: "yyyy"
```

聪明的你一定发现了，配置文件里的字段和命令行参数是一一对应的，这里就不再赘述了。

## CNVD 数据源

`sources` 里加入 `"cnvd"` 即可启用 CNVD（国家信息安全漏洞共享平台）抓取。

CNVD 的加速乐 WAF 挑战由程序自动求解，但站点对非浏览器会话指纹会强制弹验证码，
因此必须配置你自己的浏览器 Cookie：

```yaml
sources: [ "cnvd", "avd", "nvd" ]
cnvd_cookie: "SESSION=xxx; __jsluid_s=yyy; __jsl_clearance_s=zzz"
```

获取方式：浏览器登录 CNVD 后按 F12 打开开发者工具 → Network → 点任意请求 →
复制请求头里 `Cookie:` 后面的整串内容。

- 建议同时在 Web 控制台「系统设置 → 运行参数」里配置，保存后自动热加载。
- Cookie 失效（返回验证码/风控页）时，采集器会**推送钉钉通知**提醒更换，
  同一 Cookie 失效 12 小时内最多提醒一次，避免刷屏。
- `__jsl_clearance_s` 过期无需手动更换，程序会自动重算；只有登录态类
  Cookie（SESSION 等）过期才需要重新复制。

实际上，配置文件的出现主要是为了解决多推送的问题，比如你有两个钉钉群需要推送，那么可以写成这样

```yaml
db_conn: sqlite3://vuln_v3.sqlite3
sources: [ "avd","nox","oscs","threatbook","seebug","struts2","kev" ]
interval: 30m
pusher:
  - type: dingding
    access_token: "xxxx"
    sign_secret: "yyyy"
   
  - type: dingding
    access_token: "pppp"
    sign_secret: "qqqq"
```

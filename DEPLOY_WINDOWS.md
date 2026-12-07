# WatchVuln 本地部署 & 钉钉推送配置指南（Windows）

> 适用：本机 Windows 直接跑二进制 + 钉钉群机器人推送 + 已启用 NVD 数据源

---

## 一、整体流程（4 步）

1. 在钉钉里创建一个群机器人，拿到 `access_token` 和加签 `secret`
2. 用 `--test` 模式验证推送通道
3. 正式运行，第一次初始化建库（约 1 分钟）
4. 每天自动检查并推送新漏洞

---

## 二、创建钉钉群机器人（拿 token）

### 前置条件
- 钉钉电脑版/手机版，需要是**群主或管理员**（才有权限添加机器人）
- 建议新建一个专门的群（如「安全告警」）

### 步骤
1. 打开你的钉钉群 → 右上角 **「...」/「设置」**
2. 找到 **「机器人」→「添加机器人」**
3. 选择 **「自定义（通过 Webhook 接入自定义服务）」**（加签安全设置方式）
4. 机器人名字随便起（如 `漏洞监控`）
5. 安全设置：**勾选「加签」**，会生成一个 `加签 Secret`，**复制保存**（以 `SEC` 开头的一串字符）
6. 创建完成后，会有一个 **Webhook 地址**（形如）：
   ```
   https://oapi.dingtalk.com/robot/send?access_token=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
   ```
7. 从这个 URL 里把 **`access_token=` 后面的那串**（去掉 `access_token=` 本身）复制保存

### 你要拿到手的两样东西（都记下来）
| 名称 | 样子 | 说明 |
|------|------|------|
| `ACCESS_TOKEN` | `xxxxxxxx...`（约 64 位） | 来自 webhook URL 的 access_token 参数值 |
| `SECRET` | `SEC` 开头的一串字符 | 安全设置「加签」生成的那串 |

---

## 三、验证推送通道（test 模式）

打开 **CMD**（win+R 输入 `cmd` 回车），先切到程序所在目录：

```bat
cd /d E:\CSPEC\watchvuln-main
```

然后跑测试（把下面的 token/secret 替换成你的）：

```bat
watchvuln.exe --test --dt 你的ACCESS_TOKEN --ds 你的SECRET
```

看到群里收到 **3 条测试消息** 就是通了。收不到就检查 token/secret 是否填反或复制错。

---

## 四、正式运行（前台，第一次会初始化）

**推荐用配置文件方式**（token 已固化，一次配置以后不用再输）：

```bat
cd /d E:\CSPEC\watchvuln-main
watchvuln.exe -c config.yaml
```

> 你也可以继续用命令行参数指定 token：
> ```bat
> watchvuln.exe --dt 你的ACCESS_TOKEN --ds 你的SECRET
> ```

**首次运行会做的事：**
- 在当前目录创建数据库 `vuln_v3.sqlite3`
- 从各数据源（包含 NVD）抓取建库，**约 1 分钟**
- 完成后群内收到一条「WatchVuln 初始化完成」的提示
- 之后每隔一段（默认 30 分钟）自动巡检一次

### 常用运行参数
| 参数 | 作用 | 示例 |
|------|------|------|
| `--dt` / `--ds` | 钉钉 access_token / 加签 secret | `--dt xxx --ds SECxxx` |
| `-i` | 检查间隔 | `-i 15m`（15分钟）、`-i 1h` |
| `-s` | 指定数据源 | `-s nvd`（只推 NVD）、`-s avd,nvd` |
| `--nf` | 关闭高价值过滤，全部漏洞都推（慎用） | `--nf` |
| `--ns` | 关闭深夜休眠，24 小时都跑 | `--ns` |
| `-d` | debug 日志，排查问题用 | `-d` |

> 注意：0:00–7:00 默认休眠不推送，加 `--ns` 可禁用。

---

## 五、只启用 NVD / 指定数据源

默认已包含 `nvd`。如果只想要 NVD：

```bat
watchvuln.exe --sources nvd --dt 你的ACCESS_TOKEN --ds 你的SECRET
```

所有可选源：`avd, chaitin, nox/ti, oscs, seebug, threatbook, struts2, kev, venustech, nvd`

---

## 六、窗口关了程序就退，怎么常驻

前台跑时，最小化 CMD 窗口即可，关闭窗口会退出。若想长期挂机不被误关，可在运行后用 `--diff` 定时方式，或后续配置**计划任务开机自启**（需要时我可以帮你配）。

---

## 七、常见问题

| 现象 | 处理 |
|------|------|
| 群里收到「初始化完成」但没推送具体漏洞 | 说明当前周期没有新增的高价值漏洞，属正常 |
| 提示 `you must setup at least one pusher` | token 没配好，`--dt`/`--ds` 缺了 |
| 收不到任何消息 | 先跑 `--test` 排查；确认机器人已在群里 |
| 想只看 NVD 的 | 加 `-s nvd` |

---

*数据库文件 `vuln_v3.sqlite3` 会保存在你运行命令的目录（这里是 `E:\CSPEC\watchvuln-main`），升级或重跑前最好先备份它。*
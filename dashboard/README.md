# WatchVuln 本地漏洞运营控制台

一个带用户管理、角色权限与完整 CRUD 的本地 Web 系统，直接读写 `vuln_v3.sqlite3` 与 `config.yaml`。所有搜索、筛选、分页、表单都连接真实 API，不是静态演示页。

延续极简仪器面板风格：暖调近黑底 `#0b0a09`、单一朱红橙强调色、IBM Plex Mono + Noto Sans SC。

---

## 一、快速启动

双击 **`启动仪表盘.bat`**，脚本会自动：

1. 安装依赖（首次）
2. 构建前端
3. 启动 API 服务（8787）
4. 启动 Web 服务（5173）并打开浏览器

访问 **http://127.0.0.1:5173/**

**默认账号：`admin` / `admin123`**（登录后请在“用户管理 → 修改我的密码”中立即修改）

> 需要 Node.js 22+（使用内置 `node:sqlite`）。后端零第三方依赖，字体本地打包，完全离线可用。

手动运行：

```bash
# 终端 1：API 服务
node --no-warnings server/api.js
# 终端 2：前端（开发模式）
npm run dev
# 终端 2：前端（生产静态模式，先 npm run build）
npm run serve
```

### Windows 服务化部署

工程目录新增 `dashboard/service/`：

1. 下载 `nssm.exe` 放到项目根目录的 `tools/nssm.exe`（或加入 PATH）。
2. **以管理员身份**运行 `dashboard/service/install-service.bat`。
3. 脚本会自动构建前端（若 `dist/` 不存在），并安装 3 个开机自启服务：
   - `WatchVulnCollector` — `watchvuln.exe` 采集器
   - `WatchVulnAPI` — API 服务（8787）
   - `WatchVulnWeb` — 生产静态 Web（5173），依赖 API 服务
4. 日志写入项目根目录 `logs/`，支持按大小/时间轮转，进程异常退出后自动重启。

运维脚本：`service-status.bat`（查看状态）、`uninstall-service.bat`（卸载服务）。服务化后不再依赖 CMD 窗口，可避免 QuickEdit 选中导致采集挂起。

### Linux Docker 一键部署

宿主机无需安装 Go / Node.js，只需 Docker。推荐先在开发机执行 `bash docker/pack.sh` 生成离线包 `watchvuln-linux.tar.gz`（含源码、当前配置与数据库一致性快照），上传解压后安装：

```bash
tar -xzf watchvuln-linux.tar.gz
cd watchvuln-linux
sudo bash docker/install.sh
```

也可直接在项目目录安装（不携带现有数据）：

```bash
cd /path/to/watchvuln-main
sudo bash docker/install.sh
```

脚本自动识别发行版、安装 Docker、创建 `/opt/watchvuln`、初始化数据与配置、构建镜像并启动采集器 / API / Web 三个容器。默认控制台 `http://服务器IP:5173/`、API `http://服务器IP:8787/api/health`；可用 `WV_HOME`、`HOST_WEB_PORT`、`HOST_API_PORT`、`TZ` 环境变量调整。详见 [`docker/README.md`](../docker/README.md)。容器内访问宿主机服务时用 `host.docker.internal` 代替 `127.0.0.1`（含内网大模型地址）。

### 测试 AI 文档生成链路

配置好 `ai_filter` 后，一键验证内网模型能否完成「粗筛 → 精判 → 六字段文档 → 落库」：

```bash
# 在带 Go 的构建机执行；日志会打印完整 Markdown，测试记录写入 web_ai_docs
bash docker/test-ai.sh

# 指向已部署环境的数据与配置
WV_CONFIG=/opt/watchvuln/data/config.yaml \
WV_LIVE_DB=/opt/watchvuln/data/vuln_v3.sqlite3 \
WV_TIMEOUT=90 bash docker/test-ai.sh
```

测试记录漏洞键为 `CVE-2099-99999_NVD`，生成后到「AI 情报」页即可在线查看/审核；不推送钉钉/飞书。脚本需要本机有 Go（Docker 容器内无 Go），所以是在构建机跑、通过 `WV_LIVE_DB` 指向目标数据库。

---

## 二、功能模块

| 模块 | 路由 | 功能 |
|------|------|------|
| **情报总览** | `/` | 漏洞总量、近 24h / 7d 新增、已推送数、等级分布、处置工作流、7 日趋势、漏洞清单 |
| **漏洞管理** | `/vulns` | 全文搜索、多维筛选、排序分页、详情展开、**工单闭环**（优先级/截止日期/负责人/状态/备注/处置历史/评论）、**批量处置**、按当前筛选条件导出 CSV/XLSX；详情展示 CVSS 评分与向量、CPE 影响产品、POC/EXP 线索 |
| **推送记录** | `/pushes` | 逐渠道真实送达记录（成功/失败、耗时、错误原因）、搜索、等级/状态/渠道筛选、历史推断记录切换 |
| **运行状态** | `/runtime` | 采集器在线/离线心跳、PID/版本、上次与下次巡检、数据源数、本地漏洞数、最近错误，5 秒自动刷新；**「立即巡检」手动触发全量采集并轮询结果**；最近巡检摘要 |
| **日志中心** | `/logs` | Go 采集器日志实时镜像入库，全文搜索、等级筛选、3 秒自动刷新、分页 |
| **巡检历史** | `/runs` | 每次巡检的触发方式/耗时/候选数/推送数/各阶段跳过数；详情弹窗展示来源分布与错误；支持筛选分页 |
| **深层报表** | `/reports` | 时间范围对比、数据源有效性、推送漏斗、处置 SLA 四类报表，支持 7/14/30/90 天切换 |
| **AI 情报** | `/ai-intel` | 大模型语义筛选出的 AI 相关漏洞清单、判定置信度/类别/来源；**文档在线审核**（渲染预览 / Markdown 原文 / 六字段编辑三视图、单条与批量通过或驳回、审核意见留痕、审核后锁定）；通过后进入「待同步」队列，不触发钉钉推送 |
| **数据源** | `/sources` | 10 个采集源卡片、启停开关（写回 config.yaml）、从配置同步、入库数量统计 |
| **用户管理** | `/users` | 用户增删改查、角色分配、启用禁用、密码重置、搜索筛选、修改自己密码 |
| **系统设置** | `/settings` | 四个标签页：**运行参数**（周期/数据源/黑白名单/代理/6 个开关）、**AI 筛选**（模型地址/密钥/词典/阈值/策略 + 连通性测试）、**推送渠道**（12 种渠道增删改查 + 一键发送测试推送）、**config.yaml**（原文编辑、保存、下载、备份恢复） |
| **审计日志** | `/audit` | 登录、配置变更、用户操作、漏洞处置记录；搜索、操作类型筛选、分页、按当前条件导出 CSV；显示保留策略并支持管理员立即清理 |
| **安全中心** | `/security` | 登录失败计数与锁定状态、会话列表（来源 IP/客户端/活跃时间）、吊销单个或全部其它会话、管理员解除锁定 |
| **数据管理** | `/data` | 按等级导出 CSV/XLSX、SQLite 一致性备份的创建/下载/恢复/删除、恢复前自动快照、Schema 版本与迁移历史、自动备份计划 |

### 角色权限

| 角色 | 可查看 | 可操作 |
|------|--------|--------|
| **管理员** | 全部 | 全部（含用户管理、系统设置、数据源开关） |
| **操作员** | 除用户/系统设置/数据管理外的全部 | 漏洞处置、数据源开关、手动触发巡检、导出 CSV |
| **只读** | 全部 | 无写操作（CSV 导出仍可用） |

权限在服务端强制校验（`server/auth.js` 的 `hasPerm`），前端仅做界面适配。

---

## 三、数据模型

沿用采集器的 `vuln_informations` 表，另建 13 张 Web 系统表：

| 表 | 用途 | 写入方 |
|----|------|--------|
| `web_users` | 账号、密码 scrypt 哈希、角色、状态 | Web |
| `web_sessions` | 会话记录（HMAC 签名 Cookie、IP、客户端、活跃时间，可撤销） | Web |
| `web_login_attempts` | 登录失败计数与锁定状态（账号+IP / IP 双桶） | Web |
| `web_audit_logs` | 审计日志 | Web |
| `web_vuln_meta` | 工单状态、负责人、优先级、截止日期、备注 | Web |
| `web_vuln_worklog` | 处置历史与评论（字段变更前后值） | Web |
| `web_sources` | 数据源元数据与启停状态 | Web |
| `web_settings` | 会话密钥等系统键值 | Web |
| `web_collector_status` | 采集器心跳、PID、巡检时间、最近错误 | Go |
| `web_logs` | Go 运行日志镜像 | Go |
| `web_push_logs` | 逐渠道真实推送结果、耗时、错误 | Go |
| `web_commands` | Web 下发给采集器的命令与执行结果 | Web / Go |
| `web_collect_runs` | 每次巡检的统计结果与来源分布 | Go |

> 所有新增表都写入同一个 `vuln_v3.sqlite3`。Go 采集器通过 `ctrl/bridge.go` 写入状态与日志，Web 侧只读这些表；双方用 `busy_timeout` + SQLite WAL 避免锁冲突。

Schema 由 `web_schema_migrations` 表统一管理，启动时按顺序执行未完成迁移（事务化，失败自动回滚）。当前版本：`v5 ai-doc-review`；`v1` 为基础表，`v2` 增加会话元数据与登录限速表，`v3` 为 `vuln_informations` 补齐 CVSS/CPE/POC 字段，`v4` 新增 AI 情报表 `web_ai_docs`，`v5` 为文档增加审核状态/审核人/意见/同步状态/版本号。可在数据管理页查看版本、迁移历史与待执行数量。新增迁移只需向 `MIGRATIONS` 数组追加版本号与 `up()`。

### Go 采集器桥接层

使用本功能需要用**最新源码重新编译** `watchvuln.exe`：

```bash
go build -o watchvuln.exe .
```

桥接层仅在 `db_conn` 为 SQLite 时启用（MySQL/PostgreSQL 部署时自动禁用，不影响采集）。启动后：

- 每 2 秒更新一次心跳（Web 端 15 秒无心跳判定为离线）
- 运行日志实时镜像到 `web_logs`，日志洪峰时自动丢弃，绝不阻塞采集
- 每个推送渠道的成败单独写入 `web_push_logs`
- 每 2 秒轮询一次 `web_commands`，支持 `test_push`（发送测试推送）与 `collect_now`（立即巡检）。长命令在独立协程执行，不阻塞心跳；巡检与定时巡检互斥，避免并发写库
- 每次巡检写入 `web_collect_runs`，统计候选数、成功推送数、三类跳过数、推送失败数、耗时与逐来源发现量

---

## 四、API 接口

公开：

- `GET /api/health` — 健康检查
- `POST /api/auth/login` — 登录

需认证（Cookie）：

- `GET /api/auth/me` · `POST /api/auth/logout` · `POST /api/auth/change-password`
- `GET /api/auth/sessions?all=1` · `DELETE /api/auth/sessions` · `DELETE /api/auth/sessions/:tokenHash`
- `GET /api/security/policy` · `GET /api/security/login-attempts` · `DELETE /api/security/login-attempts/:bucket`
- `GET /api/overview`
- `GET /api/vulns?q=&severity=&source=&pushed=&status=&assignee=&sort=&page=&pageSize=`
- `GET /api/vulns/export?q=&severity=&source=&...` — 按相同筛选条件导出带 BOM 的 CSV
- `GET /api/vulns/export-xlsx?q=&severity=&source=&...` — 按相同筛选条件导出零依赖生成的 XLSX
- `GET /api/vulns/:id`（含处置历史与 CVSS/CPE/POC）· `PATCH /api/vulns/:id/meta`
- `GET /api/vulns/:id/worklog` · `POST /api/vulns/:id/comments` · `POST /api/vulns/batch`
- `GET /api/sources` · `PATCH /api/sources/:id` · `POST /api/sources/sync`
- `GET /api/pushes?q=&severity=&status=&channel=&mode=real|legacy&page=&pageSize=`
- `GET /api/collector/status` — 采集器心跳与运行状态
- `POST /api/collector/collect` — 下发立即巡检命令（操作员/管理员），采集器离线时返回 409
- `GET /api/logs?q=&level=&after=&page=&pageSize=` — 运行日志
- `GET /api/collect-runs?trigger=&status=&q=&page=&pageSize=` · `GET /api/collect-runs/:id` — 巡检历史与详情
- `POST /api/pushers/test` — 下发测试推送命令（仅管理员），返回命令 id
- `GET /api/commands/:id` — 查询命令执行结果
- `GET /api/users` · `POST /api/users` · `PATCH /api/users/:id` · `DELETE /api/users/:id` · `POST /api/users/:id/reset-password`
- `GET /api/settings` · `PATCH /api/settings`
- `GET /api/pusher-types` · `GET /api/pushers` · `POST /api/pushers` · `PATCH /api/pushers/:index` · `DELETE /api/pushers/:index`
- `GET /api/config/raw` · `PUT /api/config/raw` · `POST /api/config/restore`
- `GET /api/backups` · `POST /api/backups` · `GET /api/backups/:name` · `DELETE /api/backups/:name` · `POST /api/backups/:name/restore`（采集器在线时拒绝恢复）
- `GET /api/audit?q=&action=&page=&pageSize=` · `GET /api/actions`
- `GET /api/audit/export?q=&action=&...` — 按当前条件导出审计 CSV，带 BOM 与公式注入防护
- `GET /api/system/audit-retention` · `POST /api/system/audit-retention/prune` — 审计保留策略与立即清理（管理员）
- `GET /api/reports?days=7` — 时间对比、数据源有效性、推送漏斗、处置 SLA
- `GET /api/ai/docs?q=&category=&review_status=&related=1&page=` — AI 情报清单与筛选分页
- `GET /api/ai/docs/:id` · `GET /api/ai/docs/:id/download` — 文档详情与 Markdown 下载
- `PATCH /api/ai/docs/:id` — 编辑六字段（仅待审核），自动重算 Markdown、同步本地 .md、版本号 +1
- `POST /api/ai/docs/:id/review` · `POST /api/ai/docs/batch-review` — 单条/批量通过或驳回，写入审计日志
- `GET /api/ai/stats` — 判定总数、相关数、平均置信度、待审核/已通过/待同步数、类别/来源分布
- `GET /api/ai/config` · `PATCH /api/ai/config` · `POST /api/ai/test` — AI 配置读写与模型连通性测试
- `GET /api/system/schema` — Schema 版本与迁移历史
- `GET /api/system/backup-schedule` · `POST /api/system/backup-schedule/run` — 自动备份计划与立即执行

写操作均带角色权限校验与审计记录。

---

## 五、目录结构

```
dashboard/
├── 启动仪表盘.bat          # 一键启动
├── service/
│   ├── install-service.bat # 以 NSSM 安装 3 个 Windows 服务
│   ├── uninstall-service.bat
│   └── service-status.bat
├── server/
│   ├── api.js              # 路由与业务逻辑
│   ├── web.js              # 生产静态 Web + /api 反向代理
│   ├── db.js               # SQLite 连接、版本化迁移、工具函数
│   ├── auth.js             # 认证、登录限速、会话治理、角色权限
│   ├── backup.js           # VACUUM INTO 备份、ATTACH 恢复、定时备份调度
│   ├── xlsx.js             # 零依赖 XLSX 生成器（ZIP + OOXML，公式注入防护）
│   ├── reports.js          # 深层报表聚合查询
│   ├── api.test.js         # node:test 集成测试
│   └── config.js           # config.yaml 读写 + 12 种推送渠道解析 + 备份校验
├── vite.config.js          # /api 代理到 8787
├── index.html
└── src/
    ├── main.jsx            # 入口 + 本地字体
    ├── App.jsx             # 鉴权与路由分发
    ├── api.js              # 请求封装 + useQuery
    ├── theme.js            # 主题初始化、切换与本地持久化
    ├── utils.js            # 格式化
    ├── components/
    │   ├── Layout.jsx      # 侧边栏 + 顶栏 + 采集器状态徽标
    │   └── ui.jsx          # 通用组件库
    ├── pages/
    │   ├── Login.jsx
    │   ├── Dashboard.jsx
    │   ├── Vulns.jsx
    │   ├── Sources.jsx
    │   ├── Pushes.jsx
    │   ├── Runtime.jsx     # 采集器运行状态
    │   ├── Logs.jsx        # 日志中心
    │   ├── Runs.jsx        # 巡检历史
    │   ├── Users.jsx
    │   ├── Settings.jsx
    │   ├── Audit.jsx       # 审计搜索/导出/保留策略
    │   ├── Security.jsx    # 限速与会话治理
    │   ├── Reports.jsx     # 深层报表
    │   └── Data.jsx        # 导出与数据库备份/恢复
    └── styles/
        ├── tokens.css      # 设计令牌
        ├── base.css        # 重置与排版
        ├── components.css  # 仪表盘组件
        └── console.css     # 控制台扩展
```

**Go 侧对应文件**（项目根目录）：

```
main.go            # config.yaml 内容摘要监听与热加载入口
ctrl/ai.go         # 本地词典粗筛、大模型精判、六字段文档生成与降级
ctrl/ai_test.go    # AI 判定/文档生成单元测试（mock 模型）
ctrl/bridge.go     # 心跳、日志镜像、推送明细、命令轮询、AI 情报表写入
ctrl/ctrl.go       # 运行时快照原子替换、桥接层与采集循环、AI 筛选接入
ctrl/reload_test.go# 配置热加载单元测试
push/observer.go   # 渠道级推送观察钩子
```

**数据链路**：浏览器 → Vite `/api` 代理 → Node `api.js` → `node:sqlite` → `vuln_v3.sqlite3` / `config.yaml`；
Go 采集器 → `ctrl/bridge.go` → 同一 SQLite 的状态/日志/推送表。

---

## 六、注意事项

1. **配置自动热加载**：数据源开关、系统设置、黑白名单、推送渠道写入 `config.yaml` 后，采集器会在约 2 秒内检测到内容变化并原子替换运行配置，周期变更会立即重建定时器；解析失败时保持旧配置并记录日志。`db_conn` / `diff_mode` / `test` 属于启动模式，仍需重启才生效。
2. **凭证掩码**：非管理员看到的 token/secret 为掩码；管理员可见完整值。保存时若保留掩码值则维持原凭证不变。
3. **推送渠道**：与 Go 采集器支持的 12 种类型一一对应（ dingding / lark / wechatwork / lanxin / webhook / bark / serverchan / pushplus / wpush / telegram / slack / ct ）。可同时启用多个，至少需要保留一个。
4. **原文编辑安全**：保存 config.yaml 前自动备份为 `config.yaml.bak`；若缺少 `sources` / `interval` / `pusher`、含 Tab 字符或推送类型非法，将拒绝写入并提示错误。可一键从备份恢复。
5. **推送记录来源**：新版本按渠道记录真实送达结果。未启动桥接版本前，页面自动回退到依据 `pushed` 标记的历史推断记录，并显示提示。可在筛选栏切换两种模式。
6. **测试推送**：由 Web 下发命令，采集器最多 2 秒内执行并回写结果；如果采集器离线，命令会保持 `pending`，页面等待 30 秒后提示超时。测试消息会真实发往所有已配置渠道。
7. **日志镜像**：只镜像启动桥接层之后产生的日志；之前 CMD 窗口的历史日志不会补录。
8. **默认密码**：首次启动自动创建 `admin / admin123`，请尽快修改。
9. **本地监听**：API 与前端均只监听 `127.0.0.1`，不对外网暴露。
10. **立即巡检**：通过 `web_commands` 下发给采集器，与定时巡检互斥；执行期间心跳保持在线。采集器离线时按钮禁用，避免命令堆积。
11. **CSV 导出**：使用与漏洞列表完全相同的筛选条件，UTF-8 BOM + 公式注入防护，可直接在 Excel 打开。
12. **数据库恢复**：必须先停止 `watchvuln.exe`，防止采集器写入冲突；恢复前自动生成 `safety-*.sqlite3` 快照。备份文件保存在项目根目录的 `backups/`，恢复通过 `ATTACH` 表级复制完成，不替换数据库文件。
13. **处置工单**：所有字段变更都会写入 `web_vuln_worklog`（记录前后值），评论单独成条；批量操作最多 500 条，且会逐条写入历史。
14. **列迁移**：`web_vuln_meta` 的 `priority` / `due_at` 与 `web_sessions` 的 `ip` / `user_agent` / `last_seen_at` 已纳入版本化迁移（v1/v2），老数据库可平滑升级。
15. **登录限速**：15 分钟内同一「账号+IP」失败 5 次锁定 15 分钟，同一 IP 失败 20 次锁定 30 分钟；锁定期间返回 `429 RATE_LIMITED` 与剩余秒数。阈值可用环境变量 `WV_LOGIN_MAX_FAIL` / `WV_LOGIN_LOCK_MIN` / `WV_LOGIN_IP_MAX_FAIL` / `WV_LOGIN_IP_LOCK_MIN` / `WV_LOGIN_WINDOW_MIN` 调整。
16. **会话治理**：会话记录来源 IP、客户端与最近活跃时间（30 秒节流写入）；管理员可在安全中心查看全部会话、吊销任意会话或一键吊销其它会话，普通用户只能管理自己的会话。登录成功会清零该账号+IP 的失败计数。
17. **自动备份**：API 进程内默认每日 `03:00` 创建 `auto-*` 快照，保留最近 7 份；可用 `WV_BACKUP_ENABLED`、`WV_BACKUP_TIME`、`WV_BACKUP_KEEP`、`WV_BACKUP_INTERVAL_MIN` 调整。管理员可在数据管理页查看计划并立即触发。
18. **Windows 服务**：`install-service.bat` 依赖 NSSM，安装后采集器/API/Web 均开机自启、异常自动重启、日志轮转；卸载用 `uninstall-service.bat`。生产 Web 使用 `npm run serve` 对应的静态服务，不再依赖 Vite dev server。
19. **自动化测试**：`npm test` 使用 `node:test` 对临时数据库执行登录、限速、会话吊销、Schema 版本、备份计划、XLSX、报表与审计导出的集成测试；Go 侧保留 `grab/nvd_test.go` 与 `grab/nvd_detail_test.go` 单元测试。
20. **XLSX 导出**：与 CSV 共用同一套筛选条件，服务端用 ZIP + OOXML 直接生成 `.xlsx`，不引入第三方依赖；单元格写入强制使用 inline string，避免 `=`/`+`/`-`/`@` 公式注入。
21. **漏洞富化信息**：NVD 抓取时提取 CVSS v3/v4 评分与向量、CPE 厂商/产品/版本、POC/EXP 参考线索，经 ent 模型写入 `vuln_informations`，Schema 版本 v3 负责老库补列；前端漏洞详情按标签与链接展示。老数据字段为空时自动隐藏对应区块。
22. **深层报表**：`/reports` 按时间范围对比新增/处置量，统计各数据源有效率与最近发现时间，展示「发现 → 入库 → 推送 → 送达」漏斗和处置 SLA 分桶；所有数据来自本地 SQLite，不依赖外部服务。
23. **审计保留**：默认保留 180 天，API 启动时与每 24 小时自动清理一次；`WV_AUDIT_KEEP_DAYS=0` 表示永久保留。审计导出沿用列表筛选条件，所有导出与清理动作本身也会写入审计日志。
24. **明暗主题**：首次按系统偏好选择，手动切换后写入浏览器本地存储并在刷新后保持；浅色使用暖调纸张色与深色文字，不做简单反色。登录页与控制台顶栏均提供切换入口。
25. **闲置自动退出**：默认 30 分钟无鼠标/键盘活动即失效，最后 1 分钟弹出提醒；服务端同时按 `last_seen_at` 拒绝过期会话，`WV_SESSION_IDLE_MIN=0` 可关闭，`WV_SESSION_IDLE_MIN=15` 等可调整。
26. **界面精修**：全局字阶下调一档，左侧导航宽度缩至 212px，统一面板/表格圆角与阴影，减少大字号造成的压迫感；登录页改为带品牌导轨的克制居中卡片。
27. **配置热加载细节**：运行时状态以不可变快照整体替换，巡检与推送读到的是同一份配置；热加载失败（非法 interval、未知数据源、无有效推送渠道等）不会破坏当前运行。
28. **AI 相关漏洞筛选**：`ai_filter.enabled` 打开后，在现有过滤链之后插入语义判定——本地词典（`Dify` / `AnythingLLM` / `AiFlowy` / `Ollama` / `PyTorch` / `大模型` 等，可在设置页编辑）零成本粗筛，只有候选才调用内网大模型（OpenAI 兼容 `/v1/chat/completions`）做精判。判定口径为宽口径：AI 原生产品、AI 框架/基础设施、以及能配置或接入 AI 的产品均算相关。不相关的漏洞继续沿用原有流程。
29. **情报文档生成**：判定为 AI 相关的漏洞会打上 `AI相关` 标签推送，并在后台异步生成六字段文档（漏洞名称/产品信息/影响版本/详细信息/复现 POC/修复意见），落库到 `web_ai_docs` 并写入 `ai_docs/*.md`。**POC 只取自真实来源，找不到时固定写「暂无公开 POC」，绝不编造利用代码。** 影响版本优先使用 CPE，修复意见优先使用源数据中的解决方案。
30. **AI 降级与隔离**：模型地址未配置、调用失败或输出无法解析时，命中词典的候选按词典判定并以 `keyword-fallback` 标记，同时写日志告警；文档生成在独立 goroutine + 超时上下文中执行，失败只记录状态，不影响推送。默认 `full_scan=false`，避免全量调用拖慢巡检。
31. **文档在线审核**：每份 AI 文档初始为「待审核」，操作员及以上可执行审核（管理员、操作员均可）。详情页提供渲染预览、Markdown 原文与六字段编辑三视图；编辑后自动重算 Markdown 并覆盖 `doc_dir` 下的本地 .md 文件。审核动作支持单条与批量通过/驳回，意见可选填写，审核人/时间/动作写入审计日志。
32. **审核后锁定**：文档一旦通过或驳回即锁定内容不可编辑；系统重新生成该漏洞文档时，审核状态、审核人、意见、同步状态自动复位，`doc_version` 递增，必须重新审核。**审核通过仅将 `sync_status` 置为 `pending`（待同步），不发送钉钉/飞书等任何推送，也不调用外部平台**——为后续同步到其它漏洞库平台预留状态与接口位置。
33. **CVE 评分门槛**：`cve_cvss_min`（默认 `7.0`）控制带 CVE 编号漏洞的最低推送评分，CVSS 低于该值不推送；未提供评分（0）的漏洞不受此限制，仍按原有规则处理。可在「设置 → 运行参数」修改。
33. **权限边界**：查看文档需要 `vuln.read`（管理员/操作员/只读），编辑与审核需要 `vuln.write`（管理员/操作员）；只读用户调用审核接口返回 403。

---

## 七、自检结果

| 项目 | 结果 |
|------|------|
| `npm run build` | ✅ 通过 |
| 登录 / 会话 / 未授权拦截 | ✅ 401 拦截，登录签发 HttpOnly Cookie |
| 角色权限 | ✅ 操作员创建用户 403、改配置 403、编辑漏洞 200 |
| 14 个页面渲染 | ✅ 无白屏、无 JS 异常 |
| 漏洞搜索 | ✅ 615 条 → 输入 CVE 后 1 条 |
| 用户 CRUD / 审计 | ✅ 创建、登录、删除、审计记录完整 |
| 推送渠道 CRUD | ✅ 飞书渠道新增并写入 config.yaml、删除还原；12 种类型元数据齐全 |
| config.yaml 原文 | ✅ 1275 字符正确加载；非法内容被拒绝且原文件未改动；自动备份 |
| 设置页三标签 | ✅ 浏览器实测渲染正常，凭证掩码显示，无 JS 异常 |
| Go 桥接层 | ✅ 编译通过；心跳写入、日志镜像、逐渠道推送明细、命令回写全链路验证 |
| 运行状态 / 日志中心 | ✅ 浏览器实测渲染正常，自动刷新与筛选可用 |
| 手动巡检 | ✅ 命令下发后 36 秒完成并回写「发现 0 条候选漏洞」，期间心跳保持在线；重复下发返回 409 |
| CSV 导出 | ✅ 筛选后导出 218 KB，BOM 与中文表头正确 |
| 备份 / 恢复 | ✅ 创建 → 下载 → 恢复 → 删除全链路通过；恢复前后漏洞数 799 → 799；在线时恢复返回 409 |
| 处置工单 | ✅ 字段变更逐项写入历史、评论入库、批量更新 2 条成功；详情时间线渲染正常 |
| 巡检统计 | ✅ 手动命令回报「候选 0 · 推送 0 · …」，`web_collect_runs` 正确回写触发方式/耗时/来源 JSON；历史页与详情弹窗渲染正常 |
| 登录限速 | ✅ 连续 5 次错误后第 6 次返回 429 + 剩余秒数；管理员解除后恢复 401 常规响应 |
| 会话治理 | ✅ 列表展示 IP/客户端/活跃时间；吊销指定会话后该会话 401、当前会话 200；吊销其它 22 个会话后当前会话仍在线 |
| Schema 版本 | ✅ 启动时顺序执行 v1/v2/v3/v4/v5 迁移并写入 `web_schema_migrations`；当前版本 5、pending 0；数据管理页展示迁移历史 |
| 自动化集成测试 | ✅ `npm test` 全通过（临时 DB），覆盖认证、5 次失败锁定、429、解锁、会话吊销、闲置失效、schema、备份计划、XLSX、报表与审计导出 |
| 生产静态服务 | ✅ `npm run serve` 托管 dist 并代理 `/api`，首页/静态资源 200，健康检查透传正常 |
| 定时备份 | ✅ 默认每日 03:00、保留 7 份；API 返回下次执行时间，数据管理页可查看并立即触发 |
| XLSX 导出 | ✅ 集成测试确认返回 `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`；ZIP/XML 结构校验通过，中文与注入样例安全写入 |
| 漏洞富化信息 | ✅ `go test ./grab -run TestNVDDetailExtraction -v` 通过；CVSS/CPE/POC 经 v3 迁移与 ent 模型入库，详情弹窗按区块展示 |
| 深层报表 | ✅ 集成测试验证 `/reports?days=7` 返回 funnel/sources 等结构；前端 7/14/30/90 天切换渲染正常 |
| 审计导出 / 保留 | ✅ 集成测试验证 `/audit/export` 返回带 BOM CSV、`/system/audit-retention` 返回保留天数与记录数；清理动作写回审计 |
| 配置热加载 | ✅ `go test ./ctrl -run TestReloadConfig -v` 通过；成功时原子替换配置/推送器/采集源并重建定时器，失败时保留旧配置；`watchvuln.exe` 已重编译 |
| AI 判定与文档 | ✅ `go test ./ctrl -run 'TestLocalAIHits\|TestScreenAI\|TestGenerateAIDoc' -v` 通过；mock 模型验证精判、降级与六字段文档渲染；无 POC 时固定输出「暂无公开 POC」 |
| 真实模型联调（不落库） | 需先配置 `ai_filter`，再运行 `WV_AI_LIVE=1 go test ./ctrl -run TestAILiveWithConfiguredModel -v -count=1`；不写库、不推送，用样例 Dify 漏洞验证本地粗筛 → 模型精判 → 六字段文档全流程 |
| AI 文档落库联调（一键） | `bash docker/test-ai.sh` 用真实模型跑通「粗筛→精判→六字段文档→保存 .md→写入 web_ai_docs→回读校验」，结果可在 Web「AI 情报」页审核。支持 `WV_CONFIG` / `WV_LIVE_DB` / `WV_TIMEOUT` 覆盖。测试记录漏洞键 `CVE-2099-99999_NVD`，可随时删除。不推送钉钉/飞书。模型偶发 404/429/5xx 已内置 3 次重试 |
| AI 情报 API | ✅ `npm test` 覆盖 `/api/ai/config` 读写、`/api/ai/docs` 筛选/详情、Markdown 下载、`/api/ai/stats`，以及六字段编辑与本地文件同步、单条/批量审核、审核后锁定、只读用户 403、操作员可审核 |
| 文档审核状态复位 | ✅ `go test ./ctrl -run TestSaveAIDocResetsReviewState -v` 通过；重新生成后 `review_status` 回到 pending、`sync_status` 回到 not_synced、`doc_version` 递增，Go 侧兼容旧库补列 |
| 明暗主题 | ✅ 无头浏览器实测登录页与控制台在深色/浅色下均无 JS 异常；浅色文字对比度与背景层次正常，选择持久化 |
| 闲置自动退出 | ✅ 集成测试将 `last_seen_at` 回拨后 `/auth/me` 返回 401；`/api/security/policy` 返回 30 分钟策略；前端最后 1 分钟提示并自动登出 |
| 界面精修 | ✅ 截图确认左侧导航收窄、字号更紧凑、表格/卡片圆角与阴影统一，登录页改为品牌导轨居中卡片 |
| 响应式 | ✅ 桌面 1440px / 移动端 760px 断点适配 |

预览截图：`preview-login.png`（登录页）、`preview-console.png`（总览页）、`preview-pushers.png`（推送渠道）、`preview-config.png`（YAML 编辑器）、`preview-runtime.png`（运行状态）、`preview-data.png`（数据管理）、`preview-vulns.png`（漏洞管理）、`preview-runs.png`（巡检历史）、`preview-runs-detail.png`（巡检详情）。

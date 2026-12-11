# WatchVuln Linux 一键部署（Docker Compose）

宿主机**不需要安装 Go 或 Node.js**，只需要 Docker。脚本会自动识别 Debian/Ubuntu 与 RHEL/CentOS/Rocky/AlmaLinux 系并安装缺失的 Docker。

## 方式 A：使用离线压缩包（推荐，含配置与数据）

在 Windows 开发机上打包：

```bash
bash docker/pack.sh
```

生成 `watchvuln-linux.tar.gz`，内含完整源码、当前 `config.yaml`、数据库一致性快照（用 SQLite backup API 生成，包含 WAL 中未落盘数据）以及 `ai_docs`。上传到 Linux 后：

```bash
tar -xzf watchvuln-linux.tar.gz
cd watchvuln-linux
sudo bash docker/install.sh
```

解压包里的 `data/` 会被安装脚本自动导入 `/opt/watchvuln/data/`；已存在的文件不会被覆盖，所以重装不会丢失你在服务器上改过的配置。

## 方式 B：直接复制项目目录安装

把整个项目复制到 Linux（例如 `/tmp/watchvuln-main`），然后：

```bash
cd /tmp/watchvuln-main
sudo bash docker/install.sh
```

安装脚本会依次完成：

1. 检测发行版，必要时安装 Docker 与 Compose 插件并启动 docker 服务
2. 创建 `/opt/watchvuln/data/{ai_docs,backups,logs}`
3. 导入随包数据（若压缩包内有 `data/`）；否则初始化 `config.yaml` 与空的 `vuln_v3.sqlite3`（已存在则保留）
4. 复制源码到 `/opt/watchvuln/app`，写入 `.env` 与 `docker-compose.yml`
5. 构建 `watchvuln-collector:local` / `watchvuln-web:local` 镜像
6. 后台启动三个服务：采集器、API、生产静态 Web

完成后访问：

- 控制台：`http://服务器IP:5173/`
- 健康检查：`http://服务器IP:8787/api/health`
- 默认账号：`admin / admin123`（登录后立即改密码）

## 从现有 Windows 环境迁移数据

先放好两个文件，再执行安装脚本，这样历史漏洞、用户、AI 文档和审核记录都会保留：

```bash
sudo mkdir -p /opt/watchvuln/data/ai_docs /opt/watchvuln/data/backups
sudo cp vuln_v3.sqlite3 /opt/watchvuln/data/
sudo cp config.yaml /opt/watchvuln/data/
# 如有 ai_docs 目录也一并复制
sudo cp -r ai_docs/. /opt/watchvuln/data/ai_docs/
sudo bash docker/install.sh
```

脚本检测到文件已存在就不会覆盖。

## 容器与端口

| 容器 | 作用 | 内部端口 | 宿主机端口 |
| --- | --- | --- | --- |
| `watchvuln-collector` | Go 采集器 + AI 筛选 + 推送 | — | — |
| `watchvuln-api` | 控制台 API | 8787 | 8787（可用 `HOST_API_PORT` 改） |
| `watchvuln-web` | 静态前端 + `/api` 反向代理 | 5173 | 5173（可用 `HOST_WEB_PORT` 改） |

三个容器共享挂载 `./data:/data`：采集器写库和配置，API/Web 读同一份数据，不需要额外通信端口。

自定义端口：

```bash
sudo env HOST_WEB_PORT=8080 HOST_API_PORT=8888 bash docker/install.sh
```

## 网络与内网模型

- 如果大模型在**局域网其它机器**（如 `192.168.0.88:30000`），`config.yaml` 原样保留即可。
- 如果大模型跑在**宿主机本机**，把 `base_url` 改成 `http://host.docker.internal:30000/v1`。Compose 已配置 `host-gateway` 映射。
- 容器无法直接访问宿主机的 `127.0.0.1`，这是最常见的配置错误。

## 推送过滤规则

- `cve_cvss_min: 7.0`：带 CVE 编号且已标注 CVSS 评分的漏洞，评分低于 7.0 不推送；未评分的漏洞不受限制。
- `ai_filter.enabled` 开启 AI 语义判定与情报文档生成；`ai_filter.push_only_related: true`（默认）时，**只有 AI 判定相关的漏洞才推送**，非相关漏洞照常入库并生成待审核报告，但不推钉钉。设为 `false` 可恢复全量推送。

可在 Web「设置 → 运行参数」修改评分门槛，「设置 → AI 筛选」管理 AI 判定；保存后采集器约 2 秒热加载。

## 测试 AI 文档生成链路

在**带 Go 的构建机**（容器内无 Go）执行，`WV_LIVE_DB` 指向目标数据库即可把测试记录写进已部署环境：

```bash
bash docker/test-ai.sh
# 或指向服务器数据
WV_CONFIG=/opt/watchvuln/data/config.yaml \
WV_LIVE_DB=/opt/watchvuln/data/vuln_v3.sqlite3 \
WV_TIMEOUT=90 bash docker/test-ai.sh
```

流程：读真实 `ai_filter` 配置 → 样例 Dify 漏洞本地粗筛 → 模型精判 → 抓取参考链接 → 生成**深度报告**（六字段 + 技术深度分析 + POC 标注）→ 保存 `.md` → 写入 `web_ai_docs` → 回读校验。不推送钉钉/飞书。测试记录键 `CVE-2099-99999_NVD`，可在 Web「AI 情报」页审核或删除。模型偶发 404/429/5xx 已内置 3 次重试。

## AI 深度报告（正式版功能）

平台判定为 AI 相关后，除六字段外还会生成**技术深度分析**：漏洞成因、攻击路径、影响面、检测与缓解建议、参考来源。

- **参考链接整合**：生成前抓取漏洞的参考链接正文（`fetch_refs: true`，单链接 `ref_timeout_sec: 8` 秒、最多 `max_refs: 4` 条）。有公开分析/POC 就提取整合；没有则让 AI 基于真实信息生成，并在报告中**高亮标注「POC 由 AI 生成、未经实测」**，绝不编造来源。抓取失败静默降级，不阻塞。
- **文件名格式**：`产品名-漏洞名-漏洞编号.md`（例：`Tianji-Tianji LemonSqueezy计费Webhook认证绕过漏洞-CVE-2026-142323.md`）。产品名与漏洞名各按 40 字节截断（不切断汉字），编号完整保留。Web「AI 情报」页下载的文件名与此一致。
- **降级保障**：模型不可用时自动用真实字段 + 已抓取的参考原文生成**完整章节**的本地摘要，并明确标注「本地降级摘要，未经 AI 分析」，不会缺章节。
- **安装阶段不跑 AI**：`install.sh` 只做部署，不再自动初始化。原因是模型服务可能尚在重启/重载，安装时跑容易整批降级；初始化耗时也不应阻塞部署。部署完成、数据库有漏洞后，**按需手动触发**。

- **Web 端触发（推荐）**：进入「AI 情报」页，点右上角 **「✦ 生成报告」**，设置最多生成份数后点「开始生成」。命令通过 Web → 采集器通道下发（`web_commands` 表），页面会显示进度，完成后自动刷新文档清单。需要管理员或操作员权限。**采集器必须在线**（可在「运行状态」页确认，离线时按钮会提示）。

- **脚本触发（等价）**：也可在服务器上执行：

```bash
cd /opt/watchvuln
bash run-ai.sh                       # 默认最多 20 份；读取数据库→粗筛→精判→抓链接→生成报告→落库待审核
bash run-ai.sh --max 50              # 最多生成 50 份（0=不限）
bash run-ai.sh --scan 200            # 最多扫描前 200 条漏洞（0=全量）
bash run-ai.sh --force               # 强制重生成已存在文档（审核状态复位为 pending）
```

  日志在 `data/logs/ai-bootstrap.log`，报告在 `data/ai_docs/`，Web「AI 情报」页可在线审核。首次建议等采集器拉过一轮漏洞后再运行。

- **模型抖动容错**（`run-ai.sh` 生效）：批量生成前先用最小请求探测模型就绪（等 `ready_wait_sec: 90` 秒），避开服务重启/重载窗口；单条遇 404 用长退避重试（2/5/10/15/20 秒，最多 `retry_404_attempts: 6` 次）；首轮仍有降级文档时，等待 `compensate_delay_sec: 15` 秒后**自动补偿重试一轮**，成功的会覆盖降级文档。429/5xx 仍走原 3 次快速重试。

  底层命令（等价，便于自定义）：

```bash
cd /opt/watchvuln
docker compose run --rm -T collector --config /data/config.yaml --ai-bootstrap --ai-bootstrap-max 50
```

## 日常运维

在 `/opt/watchvuln` 目录执行：

```bash
docker compose ps                 # 状态
docker compose logs -f collector  # 采集器/AI 判定日志
docker compose logs -f api        # API 日志
docker compose restart            # 重启全部
docker compose down               # 停止（数据保留）
docker compose up -d              # 再次启动
```

一键停止（停容器、移除网络，保留数据/配置/镜像）：

```bash
sudo bash docker/stop.sh          # 在解压目录运行，自动定位 /opt/watchvuln
# 恢复：cd /opt/watchvuln && sudo docker compose up -d
# 指定其它安装目录：WV_HOME=/your/path sudo bash docker/stop.sh
```

升级：把新代码复制进来后重新运行 `sudo bash docker/install.sh`，`data/` 不会被覆盖；镜像会重新构建。

备份：直接复制 `/opt/watchvuln/data/vuln_v3.sqlite3` 与 `config.yaml`，或用控制台「数据管理 → 创建备份」。

## 常见问题

- **构建时报 `Temporary failure resolving 'deb.debian.org'`**：容器 DNS 解析失败，不是代码问题。安装脚本会在 `/etc/docker/daemon.json` 不存在时自动写入公共 DNS 并重启 Docker；若该文件已存在且不含 `dns` 字段，请手动加入 `{"dns":["223.5.5.5","114.114.114.114","8.8.8.8"]}` 后执行 `sudo systemctl restart docker`，再重新构建。采集器运行时镜像已改为从 builder 直接复制 CA 证书与时区数据，不再执行 `apt-get`；Go 依赖走 `goproxy.cn`。
- **`go mod download` 显示 CANCELED**：通常是同一轮构建中另一个 stage 失败后 BuildKit 取消了并行任务，修好上面的失败项后会自动重跑。
- **`docker compose: command not found`**：脚本会尝试通过包管理器安装 `docker-compose-plugin`；RHEL 系若软件源没有该包，请按 Docker 官方文档安装 Compose v2 后重跑。
- **页面能打开但一直 502 / 无数据**：说明 API 容器没起来，先 `docker compose logs -f api`；确认 `VULN_DB` / `WV_CONFIG` 指向 `/data`。
- **采集器离线 / 手动巡检报"采集器离线"**：先执行下面的三段式诊断：
  ```bash
  cd /opt/watchvuln
  docker compose ps                          # ① collector 是否 Up
  docker compose logs --tail=100 collector   # ② 启动日志：是否卡在 init data / 推送失败
  grep -nE ':[[:space:]]*"(true|false)"[[:space:]]*$' data/config.yaml  # ③ 布尔是否被写成字符串
  ```
  三种常见结果：
  1. `collector` 状态是 `Restarting` 或反复 `Exited`：看日志中的 `failed to init config` / `cannot unmarshal ... into bool`，说明 `config.yaml` 布尔带引号（旧版 Web 保存 bug）。重跑 `install.sh` 会自动修复，或手动 `sed -i -E 's/: "(true|false)"$/:\1/' data/config.yaml` 后 `docker compose restart collector`。
  2. 日志停在 `start to init data from ...` 很久：全量初始化正在拉取所有数据源，容器网络受限时外网源会超时。心跳已提前到初始化之前启动，Web 现在会显示在线（状态 `initializing`），耐心等待或把 `sources` 缩减为 `nvd` 等可达源。
  3. 日志有 `推送初始化消息失败`：新版本已忽略该错误继续运行；旧版本会直接退出。升级到新包即可。
  另需确认 `config.yaml` 的 `db_conn` 为 `sqlite3://vuln_v3.sqlite3`（相对 `/data`），与 API 的 `VULN_DB=/data/vuln_v3.sqlite3` 指向同一文件。
- **AI 没有产生文档 / 报告只有六字段**：确认 `ai_filter.enabled: true`、`generate_doc: true`、模型地址在容器内可达；文档生成用 `timeout_sec` 的 3 倍（至少 90 秒）超时。若报告缺「技术深度分析」，多为模型调用失败触发了本地降级（见 `data/logs/ai-bootstrap.log` 的 404/超时记录）或 `fetch_refs: false`。404 通常是模型服务重启/重载期间路由未就绪（响应体 `{"detail":"Not Found"}`），`run-ai.sh` 已内置就绪探测与长退避重试；若仍持续 404，请检查模型服务端日志。判定与文档日志在 collector 容器里。
- **权限问题**：`data/` 为 700、`config.yaml` 为 600，容器以 root 运行挂载卷，一般无需额外处理；启用 SELinux 的发行版如遇拒绝访问，可在卷挂载后追加 `:z`。

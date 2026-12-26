# ShadowOrbit

ShadowOrbit 用一台 Panel 管理多台 Linux 节点。Panel 内嵌 React 页面，配置和账本保存在 SQLite。每台节点只运行一个 Agent 容器，由它主动通过 WebSocket 连接 Panel，并管理两条相互独立的通道。

| 角色 | 能做什么 |
| --- | --- |
| 访客 | 在 `/` 查看公开状态、地区、维护安排和流量进度 |
| 管理员 | 在 `/admin` 管理节点、用户、授权、订阅、计费、告警和内核。专用通道由 `snell-server` 和 `shadow-tls` 提供 |
| 普通用户 | 使用分配的订阅访问已授权入口。`sing-box` 提供 SS2022、ShadowTLS v3、原生 UDP 和 UDP over TCP |

首次安装从[部署 Panel](#部署-panel)开始。已有系统请先看[升级与回退](#升级与回退)，特别是两个持久化目录和升级顺序。

## 部署 Panel

需要 Linux、Docker Engine、Compose v2、curl 和一个可用的 HTTPS 域名。以下命令在仓库根目录开始，示例使用 `v1.4.0`。安装前在 [Releases](https://github.com/saitomikuya/shadoworbit/releases) 确认目标版本、镜像来源和清单摘要。两个组件请使用同一发布版本。

### 获取镜像

可从 [v1.4.0 发布页](https://github.com/saitomikuya/shadoworbit/releases/tag/v1.4.0) 下载 `SHA256SUMS` 和与主机匹配的 `shadoworbit-v1.4.0-linux-amd64.tar.gz` 或 `shadoworbit-v1.4.0-linux-arm64.tar.gz`。每个包同时包含 Panel 和 Agent。在下载目录运行 `sha256sum --check --ignore-missing SHA256SUMS`，确认对应文件显示 `OK`，再运行 `docker load -i 文件名.tar.gz`。请在每台目标主机分别导入对应架构的包。

| 组件 | 导入后的本地名称及 Docker Hub 发布目标 | GHCR 仓库 |
| --- | --- | --- |
| Panel | `saitomikuya/shadoworbit:v1.4.0` | `ghcr.io/saitomikuya/shadoworbit` |
| Agent | `saitomikuya/shadoworbit-agent:v1.4.0` | `ghcr.io/saitomikuya/shadoworbit-agent` |

从镜像站直接拉取时，先在发布页核实各站可用标签。归档文件的 SHA-256 和多架构镜像的清单摘要用途不同。不要将文件校验值填到镜像地址中。

[Compose 文件](deploy/docker-compose.yml) 默认只监听主机的 `127.0.0.1:8080`，将 `./data` 挂载到 `/app/data`。可用 `SHADOWORBIT_PANEL_IMAGE` 指定已发布的完整镜像地址或本地构建的镜像。固定内容时使用 `仓库名@sha256:摘要`。如果目标仓库还没有该版本，先按[构建与测试](#构建与测试)构建本地镜像。

```bash
cd deploy
mkdir -p data
chmod 700 data
read -rs -p '设定初始管理员密码 ' ADMIN_INITIAL_PASS
printf '\n'
export ADMIN_INITIAL_PASS
docker compose -f docker-compose.yml up -d --wait --wait-timeout 120
unset ADMIN_INITIAL_PASS
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
docker compose exec -T snell-panel /app/panel --version
```

新库必须显式设置独立的初始密码。空值和内置示例值会被拒绝。已有库继续使用原密码，更改 `ADMIN_INITIAL_PASS` 无法重置它。首次确认登录后，可在未设置该变量的环境中重新创建容器，移除容器环境里的初始密码。密码哈希会保留在数据库中。

`/healthz` 用于确认进程可响应。`/readyz` 还会检查必要的数据库设置和最近一次成功巡检。首次巡检尚未成功时返回 503，Compose 以就绪状态作为健康检查。

### HTTPS 与访问日志

反向代理需要把浏览器使用的 Host 和 HTTPS 协议信息传给 Panel，支持 `/api/v1/public/ws` 和 `/api/v1/agent/ws` 的 WebSocket 升级。不要缓存订阅、登录响应或管理接口。订阅地址本身包含访问凭据，应同时检查代理、CDN、分析工具和错误日志的记录策略。

Caddy 示例采用默认反向代理行为。替换域名，保持本站未启用访问日志。

```caddyfile
panel.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

使用 Nginx 时，可在启用 HTTPS 的 `server` 块里加入下列设置。不要在其他日志中记录原始请求路径、Cookie 或 Authorization。

```nginx
access_log off;
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 120s;
    proxy_cache off;
}
```

管理员从 `https://panel.example.com/admin` 登录。浏览器使用同源 HttpOnly、SameSite=Strict 会话，HTTPS 下设置 Secure。浏览器写请求带 `X-ShadowOrbit-Request: 1`。命令行仍可通过登录接口取得 Bearer 令牌。改密成功后所有旧会话失效。遇到临时网络错误可重新验证，连续登录失败后按页面提示等待。

### Panel 配置

环境变量在启动时读取。路径指容器内路径。一个数据目录只运行一个 Panel 实例。

| 变量 | 默认值或要求 |
| --- | --- |
| `ADMIN_INITIAL_PASS` | 新库必填，旧库无需设置 |
| `LISTEN_ADDR`、`DB_PATH` | 发行镜像使用 `:8080`、`/app/data/panel.db` |
| `TZ` | Compose 设为 `Asia/Shanghai`。决定计费日和图表时区，升级时保持一致 |
| `JWT_SECRET` | 留空时生成并持久化。自行指定时至少 32 字节，恢复时保留原值 |
| `SHADOWORBIT_READERS` | 文件库默认 2 个只读连接，可设 0–8。0 关闭读写分离，写事务仍串行 |
| `GITHUB_API_URL` | 上游版本信息接口，默认 `https://api.github.com` |
| `WEBHOOK_BLOCK_PRIVATE_IPS` | 默认 `true`（并拒绝重定向）。仅在确需回调内网/本机地址时设为 `false` |
| `BACKUP_RECIPIENT`、`BACKUP_IDENTITY_FILE` | 备份用 age 公钥，验证与恢复用私钥文件路径。日常运行无需挂载私钥 |

## 部署 Agent

先在「节点管理」创建节点，选择需要启用的通道并填写端口、密钥和握手地址。创建时可选择全部用户、指定用户或暂不授权。保存前核对分组展开后的成员。部署命令中的令牌仅供该节点使用。

在节点主机用 Bash 执行。示例写入权限受限的环境文件，避免将令牌直接写入命令历史。主机网络模式下应提前检查端口占用，仅开放实际使用的服务端口。管理连接由 Agent 主动发起。

```bash
umask 077
mkdir -p /var/lib/node-agent
read -rs -p '节点令牌 ' NODE_TOKEN
printf '\n'
printf 'PANEL_URL=wss://panel.example.com\nNODE_TOKEN=%s\n' "$NODE_TOKEN" > agent.env
unset NODE_TOKEN
docker run -d --name shadoworbit-agent --restart unless-stopped \
  --network host --env-file ./agent.env \
  -v /var/lib/node-agent:/var/lib/node-agent \
  saitomikuya/shadoworbit-agent:v1.4.0
docker exec shadoworbit-agent /usr/local/bin/node-agent --version
docker exec shadoworbit-agent /usr/local/bin/node-agent --healthcheck
```

在「节点管理」核对在线状态、已应用修订号、两条通道健康情况及入账确认。仅进程健康不能证明用户能传输。请再用受控账户验证连通性和用量增长。「系统设置」中的 `agent_docker_image` 决定新安装命令引用的镜像，已有节点不会自动换镜像。已有数据库会保留旧镜像设置。使用离线包时，确认安装命令指定了当前主机已导入的 Agent 标签。

| 变量 | 用途 |
| --- | --- |
| `PANEL_URL`、`NODE_TOKEN` | 管理端地址和节点令牌。可填写 `wss://panel.example.com`，自动补齐 Agent 路径 |
| `DATA_DIR` | 默认 `/var/lib/node-agent`，包含上次配置、待确认流量及运行状态。一个目录只给一个 Agent 使用 |
| `IFACE` | 默认选路由网卡。多网卡时指定实际计费网卡 |
| `LOCAL_DNS_PORT`、`STATS_PORT` | 初始回环 DNS 端口 1053，连接后采用下发配置。统计接口默认 `127.0.0.1:10085` |
| `DNS_CACHE_SIZE`、`PUBLIC_IP_REFRESH_INTERVAL` | DNS 缓存容量和公网地址后台刷新间隔。间隔默认 `3m`，`off` 关闭后台刷新 |
| `SNELL_BIN`、`SHADOW_TLS_BIN`、`SING_BOX_BIN` | 默认分别为 `snell-server`、`shadow-tls`、`sing-box` |
| `SING_BOX_LOG_LEVEL`、`GITHUB_PROXY` | 默认 `warn`。可指定可信的 GitHub 下载代理，校验仍然生效 |
| `TLS_SKIP_VERIFY` | 默认 `false`。证书问题应先检查系统时间、域名和证书链 |
| `PROC_NET_DEV_PATH`、`PROC_NET_ROUTE_PATH` | 默认读取 `/proc/net/dev` 和 `/proc/net/route`，用于测试或非标准挂载 |

## 授权、订阅与状态

在「用户与订阅管理」设置用户有效期、流量配额、重置日及节点授权。用户停用、过期、已达配额、没有可用入口都可能影响订阅。一个负载均衡分组可以包含多台实际节点，授权节点数与订阅入口数可能不同。

- 管理员使用 `/s/admin/<token>/ShadowOrbit.conf` 获取 Surge 的 Snell 配置。管理员凭据与普通用户独立。
- 普通用户使用 `/s/u/<token>/ShadowOrbit.yaml` 等链接。在页面选择 Mihomo、Surge 或 Shadowrocket，支持完整配置、节点列表和规则模板，具体组合以客户端选项为准。
- 订阅保留用量响应头。重置订阅 Token 会使原链接失效。编辑名称、配额或节点授权不需要重置密钥。
- 公开页面支持名称与地区筛选、异常筛选、卡片和桌面表格。启用仅百分比模式后隐藏精确流量。节点名、地区、公告、维护原因均可公开，请避免填写内部信息。
- 「维护中」只改变状态展示，按选择临时静音离线、恢复、进程故障或高负载等通知。维护不会自动停服务、取消授权或移除订阅。健康数据尚未上报时显示「待上报」。

### 流量与账期

三个视角分别用于回答不同问题，不能相加作为供应商账单。页面按 IEC 单位转换，`1 KiB = 1,024 B`，`1 GiB = 1,073,741,824 B`。

| 查看位置 | 数据来源 | 如何理解 |
| --- | --- | --- |
| 节点周期与累计用量 | 主机网卡收发差值 | 可能含协议开销和其他进程。计费方向按节点设置，实际费用以供应商为准 |
| 普通用户 | sing-box 用户上下行计数 | 用于配额和节点分摊。用户配额为 0 表示不限额 |
| 管理员 | Snell 进程读写量估算 | 只提供双向合计，不能推算精确上下行 |

重置日填 0 关闭周期重置。填 29–31 时，短月使用当月最后一天。Panel 恢复时补结算已到期的周期。流量总额为 0 且配置了保护阈值时，页面显示阈值进度。两者均为 0 才显示不限额。

Agent 在重载或正常退出前读取最终用户计数。上报按采集分钟保存，支持确认的 Panel 在账本事务提交后回复，重复批次不会重复入账。断网时保留本地待发送文件，默认最多保存 10,080 个时间窗口。超过上限时后续数据合并到末尾窗口，时间精度会下降。旧 Agent 沿用旧协议，升级前无法获得新协议的确认保证。

正常的用户统计轮询间隔为 10 秒。成功采样后会同步写入本地文件。主机掉电、强制终止、统计接口失效或磁盘写入失败，都可能使上次成功采集之后的用量无法恢复。Agent 启动时检测到上次未正常结清会发出「流量采集异常」，节点页提示核对用量 24 小时。不要删除 `pending_traffic.json` 或手动重放已确认的上报。

「流量统计」按面板时区筛选，图表与首屏明细来自同一快照，默认将同节点、同用户相隔不超过 5 分钟的记录合并。分页快照最长保留 5 分钟，过期后从首屏刷新。默认保留 10,000 条分钟明细，清理后仅能查询尚存记录，累计和账期总数独立保存。核账时先检查最早保留时间及是否仍有待补报批次。

接口 `GET /api/v1/admin/traffic/logs` 使用 `next_before` 继续翻页，下一次查询保留原筛选条件。仅请求明细时，首页可先返回已经确定顺序的记录。`matched=-1` 表示仍在计算总条数，继续翻页以 `has_more` 为准。需要精确条数和图表时传入 `include_summary=true`，管理页面首屏默认使用此选项。收到 HTTP 409 后从第一页重新查询。

## DNS、通知和内核

本地 DNS 分流、云端 DNS 记录和内核下载分别配置。没有管理云域名的需求时，可保持云解析关闭。

### DNS 分流与云解析

本地规则兼容 `MoeClub/haproxy_docker` 的常用写法。`abc.com` 匹配根域及子域，`^abc.com` 或 `@abc.com` 仅匹配根域，`*.abc.com` 仅匹配子域。`#` 和 `//` 表示注释。上游可指定 IP 和端口。此外支持与 DNS 解锁互斥的 SOCKS5 代理分流模式（共用规则组与额外规则）：`sing-box` 通过原生 SOCKS5 出站转发匹配域名的 TCP/UDP 流量，`snell-server` 在宿主机 `127.0.0.1:53` 与 `127.0.0.1:80/443` 空闲时由 Agent 自动按需绑定本地 53 端口并启用内置 SNI/HTTP 转发器分流 HTTP/HTTPS 流量。修改规则后，用「DNS 规则」的诊断工具选择节点、域名和 A 或 AAAA，查看命中路径及剩余 TTL。可以只清除这一条缓存。检查操作不会主动向上游查询或返回用户查询历史。

华为云 DDNS 与负载均衡需要能列出公网 Zone、读取记录集，并在目标 Zone 创建、修改和删除受管记录的 AK/SK。先用独立测试域名确认权限。仅执行「测试连接」不能证明有写入权限。

- 云端记录由后台队列核对。检查面板显示的上次成功时间、重试时间和记录回读结果，DNS 缓存仍需等待 TTL。
- 默认受管标记是 `Managed by ShadowOrbit DNS LB`。遇到未受管的同名冲突记录时会停止覆盖。先核对域名、线路、A/AAAA 和归属，再由管理员决定迁移方式。
- 更换域名或停用前先保存原记录，按历史记录逐项核查。平台不会代替管理员清理不明归属的记录。故障切换演练请使用独立记录，并保留恢复地址。

### Webhook 与告警

在「系统设置」的 Webhook 页添加通道，选择订阅事件，在受控接收地址点击「发送测试」。支持飞书、钉钉、企业微信、Server 酱和自定义 JSON。先核对接收端实际收到的内容，再启用正式订阅。

投递失败会有限次重试，成功后才进入冷却期。恢复事件会停止过期的故障重试。待投递队列位于内存，进程退出可能丢失排队中的通知。查看最近一次投递状态、下次重试和接收端响应，不要把完整 Webhook 地址发到公开日志。

CPU 和内存告警分别设置，阈值 0 表示关闭，默认持续时间 180 秒。连续超限才告警，缺样会重算持续时间。恢复需要降到触发线以下 5 个百分点并保持一段时间。流量采集异常是独立事件，选择性订阅的旧通道需要手动勾选。

### 内核升级

内核中心会核对 HTTPS 来源、SHA-256、平台、版本和配置。发行镜像对应的固定校验值在 [SHA256SUMS](internal/kernelmeta/SHA256SUMS)。手动添加其他版本时请通过可信渠道独立核对摘要。sing-box 必须支持 `with_v2ray_api`，安装后会验证统计接口。只有新版 Agent 支持受校验的在线更新，请先升级 Agent 容器。

先选一台低负载节点，等内核健康且修订号一致，再用测试账户检查双向数据及用户计量。批量更新逐台进行，失败、断开或超时会停止推进。检查节点的更新结果与回滚状态，必要时恢复旧镜像和原数据目录。

## 备份与恢复

Panel 的 SQLite 使用 WAL，数据库、订阅令牌和云端凭据都需要保护。不要在服务运行中只复制 `panel.db`。以下示例从 `deploy` 目录运行，`IMAGE` 指向支持备份命令的新 Panel 镜像。旧库也可用新镜像的独立备份命令读取，备份命令不会启动服务或迁移源库。

### 创建加密快照

建议在离线主机生成一次密钥，私钥和备份分开保存。这里只把公钥输出到 `recipient.txt`。已有密钥时请跳过生成步骤，保留原私钥。

```bash
IMAGE=${SHADOWORBIT_PANEL_IMAGE:-saitomikuya/shadoworbit:v1.4.0}
umask 077
mkdir -p offline backups
docker run --rm --network none -v "$PWD/offline:/key" "$IMAGE" \
  --backup-keygen /key/panel.key > recipient.txt
```

常规备份只需要公钥。确保目标磁盘足以容纳临时数据库快照和加密文件，目标目录应位于支持硬链接的本地文件系统。

```bash
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
ARCHIVE="panel-$STAMP.age"
docker run --rm --network none \
  -v "$PWD/data:/source" -v "$PWD/backups:/backup" "$IMAGE" \
  --db /source/panel.db --age-recipient "$(cat recipient.txt)" \
  --backup "/backup/$ARCHIVE"
```

命令从一致性快照生成 age 加密归档，输出版本、时间、库结构版本、字节数和 SHA-256。运行目录的临时快照可能含明文。备份中不包含 Agent 数据目录、外部环境变量、证书或反向代理配置。

### 先验证，再恢复到新目录

在持有私钥的可信环境运行。令 `ARCHIVE` 指向实际归档文件名。验证会检查解密、清单、摘要、SQLite 完整性和外键。目标数据库或同名 WAL、SHM 已存在时，恢复会拒绝覆盖。

```bash
docker run --rm --network none \
  -v "$PWD/offline:/key:ro" -v "$PWD/backups:/backup:ro" "$IMAGE" \
  --age-identity /key/panel.key --verify-backup "/backup/$ARCHIVE"

mkdir -m 700 restored
docker run --rm --network none \
  -v "$PWD/offline:/key:ro" -v "$PWD/backups:/backup:ro" \
  -v "$PWD/restored:/restore" "$IMAGE" \
  --age-identity /key/panel.key --restore "/backup/$ARCHIVE" --db /restore/panel.db
```

先在隔离网络用副本验证健康检查、登录、节点授权、订阅和账本。防止演练环境触发真实云解析或通知。切换时停止原服务，保留完整的旧目录，再把经核对的目录挂载到 `/app/data`。不要把旧 WAL 或 SHM 混入新库。

## 升级与回退

本版在原账本上增加确认序列、跨账期用量、维护计划和云解析变更记录，迁移到结构版本 10。升级前保存当前镜像摘要、Compose 参数、时区、外部密钥和恢复点。

1. 用新镜像的备份命令保存旧库，验证可恢复。需要精确切换点时先停 Panel，再做最后一次备份。逐台更换 Agent 前，正常停止旧容器并保存整个 `/var/lib/node-agent`。
2. **先更新 Panel**。在 `deploy` 目录指定固定的 `SHADOWORBIT_PANEL_IMAGE`，执行 `docker compose pull` 和 `docker compose up -d --wait --wait-timeout 120`。使用本地镜像时跳过拉取。确认 `/readyz` 返回 200，登录后台，核对用户和节点。浏览器升级后需重新登录。
3. **再逐台更新 Agent**。保持原 `NODE_TOKEN`、数据卷、网络模式、服务端口和统计端口。优先检查一台节点，确认修订已应用、待补报批次逐步归零，普通用户可传输且账本增长，再继续下一台。旧版 Agent 在过渡期可连接新版 Panel。
4. 检查到期与配额、DNS 记录、通知和订阅。未明确轮换时保留现有令牌。不要用第二个 Agent 进程同时打开同一份流量文件。

**回退顺序**　先停止变更并保存升级后的账本及所有待确认批次。单节点失败时仅恢复该节点，确认没有未确认批次后再换旧程序。旧程序可能无法理解新批次。Panel 必须回退时，使用原镜像配合升级前已验证的数据库，先隔离启动并核对增量。回到较早的备份会丢失其后的变更，已被 Agent 确认清除的用量也不会自动重传。无法核对差额时保留现场，优先修复当前版本。

## 排障速查

| 现象 | 先检查 |
| --- | --- |
| 容器反复重启、就绪检查失败 | `docker compose ps`、`docker compose logs --tail=80 snell-panel`，检查首次密码、数据目录权限、磁盘余量、结构版本与最近巡检 |
| 登录后又回到登录页 | 确认访问域名、Host、HTTPS 转发、Cookie 和代理缓存。改密后重新登录其他设备 |
| 节点离线、已发送但未应用 | 对照节点令牌、WebSocket 代理、Agent 健康检查、端口冲突、内核版本和失败修订。离线节点会尝试使用缓存配置 |
| 数据正常传输但用户用量不更新 | 检查统计接口、用户授权、连接确认状态、磁盘空间与本地待发批次。近期异常退出时保留数据并对照供应商统计 |
| 历史少于累计用量 | 检查计费时区、起止范围、最早明细、保留上限及手动校准历史 |
| DNS 或通知失败 | 核对受管标记、Zone 权限、TTL、通道订阅、重试时间和接收端响应。只分享脱敏错误 |

## 构建与测试

从仓库根目录运行。Go 模块要求 1.26.12 或更高版本。当前 CI 通过 Go 自动工具链选择加载模块要求的版本，两个 Dockerfile 使用 Go 1.26.12，前端使用 Node.js 22、npm 锁文件。构建 Panel 之前必须生成 `web/dist`。启用竞态检测需要可用的 C 编译器。

```bash
(cd web && npm ci && npm run build)
go mod verify
go vet ./...
go test -race -count=1 -timeout 20m ./...
go test -tags e2e -race -count=1 -timeout 60m ./tests/e2e/...
python3 -B -m unittest discover -s .github/scripts -p 'test_*.py'
mkdir -p tmp
go build -o ./tmp/panel ./cmd/panel
(cd web && npx playwright install chromium firefox webkit && \
  PANEL_BINARY="$PWD/../tmp/panel" npm run test:ui)
```

Linux 主机可本地构建并运行双镜像联测。`ARCH` 请填本机架构 `amd64` 或 `arm64`。测试在独立回环网络中使用临时凭据和测试数据，覆盖 TCP、两种 UDP、重载、离线补报、正常重启和强制终止。

```bash
ARCH=amd64
REV=$(git rev-parse HEAD)
for target in panel agent; do
  docker buildx build --load --platform "linux/$ARCH" \
    --build-arg VERSION=local --build-arg COMMIT="$REV" \
    -f "deploy/Dockerfile.$target" -t "shadoworbit-$target:local" .
done
bash tests/images/run.sh shadoworbit-panel:local shadoworbit-agent:local "linux/$ARCH" local "$REV"
export SHADOWORBIT_PANEL_IMAGE=shadoworbit-panel:local
```

如需演练滚动升级，在联测脚本的五个参数之后追加旧版 Panel 和 Agent 的完整镜像引用。脚本会从隔离空库创建用户，保留数据库、节点数据和客户端凭据，依次替换 Panel 和 Agent，并核对每个阶段的订阅与用量。第七个参数使用与第二个参数相同的新 Agent 镜像可检查旧 Panel 下的兼容模式及重新协商。测试数据在退出时清理。

### 发布流程

[当前工作流](.github/workflows/ci-release.yml) 与 [双仓库发布模板](deploy/ci-release.yml) 保持同步，在构建、竞态、端到端和浏览器测试通过后构建两个架构，并在实机镜像联测通过后推送到 GHCR（`vX.Y.Z` 标签在配置 `DOCKERHUB_TOKEN` 时同时发布到 Docker Hub）。正式发布前也可先按上面的命令在本地执行浏览器测试和各架构容器联测。

[双仓库发布模板](deploy/ci-release.yml) 供具备工作流修改权限的维护者使用。将该文件替换到 `.github/workflows/ci-release.yml`，核对变更并提交到主分支。模板生效后，新版本先运行构建、竞态、浏览器和端到端测试。主分支验证通过后更新 GHCR 的 `main`。`vX.Y.Z` 标签同时生成固定版本标记和完整提交标记。需要 Docker Hub 时，在 GitHub Actions Secrets 配置具有对应仓库读写权限的 `DOCKERHUB_TOKEN`，账号默认取仓库所有者，可通过仓库变量 `DOCKERHUB_USERNAME` 指定。未配置令牌时只发布到 GHCR。

两个架构按摘要拉取并联测通过后才更新 `latest`。对已存在的版本，重试会核对提交并复用清单。升级可变标签中途失败时，脚本会尝试恢复原摘要。若仓库之前没有相应标签或其间已被其他发布修改，按工作流日志人工核对。配置好缺失的凭据后，可在该标签仍对应 `main` 最新提交时重新运行工作流。

## 许可证

详见 [LICENSE](LICENSE)。

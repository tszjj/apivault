# API Vault

**API Vault 是一个纯 API 资产管理的轻量级开源工具**：用单个 Go 可执行文件内嵌管理页面与数据库迁移脚本，数据落在单个 SQLite 文件（WAL 模式）里，同时对外提供**管理页面（SPA）**、**REST 管理接口**和 **MCP（Streamable HTTP）接口**，让 AI Agent 可以检索与登记你的 API 资产。

> English documentation: [README.en.md](README.en.md)

它不是调试器、不是 API 网关、不是监控系统——只做一件事：把"我们有哪些 API、文档在哪、端点怎么调、凭据是什么（加密保存、默认脱敏）"管理清楚，并安全地开放给 Agent 查询。

## 目录

- [核心能力](#核心能力)
- [架构](#架构)
- [快速开始](#快速开始)
- [接入 MCP 客户端](#接入-mcp-客户端)
- [配置](#配置)
- [管理接口摘要](#管理接口摘要)
- [部署](#部署)
- [安全说明](#安全说明)
- [审计与可观测性](#审计与可观测性)
- [常见状态码与故障排查](#常见状态码与故障排查)
- [开发与测试](#开发与测试)
- [项目结构](#项目结构)
- [范围与待确认项](#范围与待确认项)
- [已知限制](#已知限制)
- [许可证](#许可证)

---

## 核心能力

| 能力 | 说明 |
|---|---|
| **超管管理页面** | 内嵌 Vue 3 SPA（登录/初始化、资产列表、资产详情、Token 管理、审计日志、设置），单账号密码登录，会话 Cookie（HttpOnly + SameSite=Strict） |
| **资产登记** | 服务（名称、官网、控制台、文档、备注、标签）、端点（方法/URL/参数说明）、凭据（`key` / `bearer` / `basic`，可设到期日与到期提醒） |
| **凭据保护** | AES-256-GCM 加密落库（每条独立随机 nonce，AAD 绑定固定上下文与密钥版本）；页面默认脱敏（`前3字符****后4字符`），点击"显示"调用 `reveal` 才返回明文，30 秒后自动隐藏并写审计；导入导出只携带密文 |
| **MCP 端点** | 单一路径 `POST /mcp`，MCP Streamable HTTP 无状态传输（`Stateless=true`，逐请求鉴权，适配 2026-07-28 协议并向后兼容旧版客户端）；6 个工具：`search_apis`、`get_api`、`add_service`、`add_endpoint`、`add_credential`、`list_tags`（只增与查，无删改） |
| **MCP Token** | `avt_` 前缀的高熵随机 Token，库内只存前缀与 SHA-256 哈希，明文仅创建时展示一次；可重命名、开关"允许读取凭据明文"与"允许登记凭据"、吊销即时生效；按 Token 令牌桶限流，未认证请求另按客户端 IP 预鉴权限速 |
| **审计日志** | 管理端写操作、凭据明文读取、认证事件（初始化/登录/登出/改密）、MCP 每次工具调用（含失败）均写审计，业务写与审计同事务；没有任何删除/修改审计的接口；审计摘要不含凭据明文 |
| **单二进制交付** | 前端构建产物与迁移脚本经 `//go:embed` 内嵌；`CGO_ENABLED=0`；Windows / Linux（amd64、arm64）单文件直接运行，运行时零外部依赖 |
| **备份与迁移** | `apivault backup --out` 基于 `VACUUM INTO` 做一致性热备份；JSON 全量导出/导入（可选是否含密文凭据）；启动时自动按版本迁移 |

## 架构

```
浏览器（超管页面）                         AI Agent（Claude / Cursor / 其他 MCP 客户端）
   │  Cookie 会话（sid）                          │  Authorization: Bearer avt_...
   ▼                                              ▼
┌──────────────────────── 单进程 apivault（默认 127.0.0.1:8080）────────────────────────┐
│  中间件：RequestID / 安全响应头 / 访问日志 / 鉴权 / CSRF / 限流 / 请求体 1 MiB 上限       │
│                                                                                        │
│   /                → 内嵌 SPA 静态资源（History 路由回退 index.html）                    │
│   /api/v1/*        → 管理 REST Handler ──┐                                             │
│   /mcp             → MCP 无状态 Streamable HTTP ┤                                        │
│   /healthz,/readyz → 存活/就绪探针           ▼                                          │
│                                    service 层（校验、幂等、事务、审计、脱敏）              │
│                                              │                                         │
│                                    store 层（SQL 仓储，全部参数化查询）                   │
│                                              ▼                                         │
│                              SQLite 文件（WAL；写连接 1、读连接池 N；外键级联）           │
│  配置：环境变量 > 二进制同目录 config.json > 默认值；主密钥仅存于环境变量与进程内存         │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

- 页面、REST、MCP 三条入口共用同一 service 层，所以校验规则、幂等语义、脱敏与审计行为完全一致。
- 程序本身只提供 HTTP；公网部署必须经 Caddy / Nginx 终止 TLS（见 [部署](#部署)）。

## 快速开始

### 方式 A：下载发布产物（推荐）

从 GitHub Releases 下载对应平台的文件，并用 `SHA256SUMS.txt` 校验：

| 平台 | 产物 |
|---|---|
| Windows x64 | `apivault-windows-amd64.exe` |
| Linux x64 | `apivault-linux-amd64` |
| Linux arm64 | `apivault-linux-arm64` |
| 服务器部署包（推荐） | `apivault-<版本>-release.tar.gz`（含安装器，见 [部署](#部署)） |

校验示例（Linux）：`sha256sum -c SHA256SUMS.txt`；PowerShell：`Get-FileHash .\apivault-windows-amd64.exe -Algorithm SHA256` 后与 `SHA256SUMS.txt` 对照。

### 方式 B：从源码构建

需要 Go 1.27+（见 `go.mod`）。仓库已包含构建好的前端产物（`internal/web/dist`），直接编译即可：

```bash
# Linux / macOS
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=0.1.0" -o bin/apivault ./cmd/apivault
```

```powershell
# Windows PowerShell
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags "-s -w -X main.version=0.1.0" -o bin/apivault.exe ./cmd/apivault
```

> 修改前端源码后需重新构建前端（需要 Node 24）：`cd web && npm install && npm run build`，产物输出到 `internal/web/dist`。

### 1. 生成主密钥（只做一次）

```bash
./bin/apivault keygen
# 输出一行 base64 字符串（32 字节随机数），例如：q9m...（仅示例，勿使用）
```

**主密钥是凭据加密的唯一根密钥**：请离线妥善保管（密码管理器 / 密钥库），不要写进数据库、仓库或备份文件。丢失主密钥后已加密的凭据无法恢复。

### 2. 设置环境变量并启动

Linux / macOS：

```bash
export APIVAULT_MASTER_KEY="<keygen 输出>"
export APIVAULT_DATA_DIR="./data"
./bin/apivault serve
```

Windows PowerShell：

```powershell
$env:APIVAULT_MASTER_KEY = "<keygen 输出>"
$env:APIVAULT_DATA_DIR = ".\data"
.\bin\apivault.exe serve
```

启动后默认监听 `127.0.0.1:8080`，数据写入 `./data/apivault.db`（可用 `APIVAULT_DATA_DIR` / `APIVAULT_DB_PATH` 修改）。

### 3. 首次初始化

首次启动且尚未初始化时，进程会在启动日志中打印一次性 `setup_token=...`（在完成初始化之前，每次启动都会为本次进程生成并输出一个新的 token，旧 token 随进程退出失效；初始化完成后不再输出）。打开浏览器访问 <http://127.0.0.1:8080>：

1. 页面自动识别为"初始化"状态；
2. 输入日志里的 setup token，并设置管理员密码（至少 10 位，且同时包含字母与数字）；
3. 初始化完成后自动进入登录页；`/api/v1/auth/setup` 此后返回 410。

也可以在**首次启动前**设置 `APIVAULT_ADMIN_INITIAL_PASSWORD` 环境变量直接完成初始化（仍需满足密码策略），启动成功后请立即移除该变量。

### 4. 页面功能

- **资产列表（`/`）**：关键词搜索（服务名/官网/文档/备注/标签/端点名与 URL）、标签筛选、分页；删除服务时展示级联影响（受影响端点数、凭据数）并二次确认。
- **资产详情（`/services/:id`）**：编辑服务字段与标签；端点表格增删改；凭据区默认脱敏，点击"显示"调用 `reveal` 获取明文（30 秒后或离开页面自动隐藏）并可复制；即将到期的凭据高亮提示。
- **Token 管理（`/tokens`）**：新建后仅展示一次明文（`avt_...`）并可复制；两个开关——"允许读取凭据明文"（`allow_cred_read`，开启后该 Token 调 `get_api` 会拿到明文）与"允许登记凭据"（`allow_cred_write`，开启后该 Token 才可调用 `add_credential`）——默认均关闭；重命名；吊销需确认；展示最后使用时间。
- **审计日志（`/audit`）**：按时间范围、来源类型（admin / mcp）/ Token 名 / 动作筛选，分页查看。
- **设置（`/settings`）**：修改密码（需原密码，其他会话全部失效）、导出 JSON（可选是否包含密文凭据）、导入 JSON（本地预检 + 二次确认）、到期提醒天数、数据库路径与版本信息。

### 5. 创建 MCP Token 并验证

在页面 **Token 管理** 新建 Token，保存一次性展示的明文 `avt_...`。MCP 端点验证（在 `POST /mcp` 上调用 `tools/list`）：

```bash
curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H "Authorization: Bearer avt_你的Token" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

> 通过鉴权后（`Authorization: Bearer` 有效）若 `Accept` 不含 `text/event-stream`，SDK 会返回 400（MCP Streamable HTTP 规范要求 `Accept` 同时包含 `application/json` 与 `text/event-stream`；该检查在鉴权之后才发生）；服务端始终返回纯 JSON。标准 MCP 客户端会自动处理。`GET /mcp` 返回 405（仅支持 POST）。

## 接入 MCP 客户端

MCP 端点为 `POST <管理地址>/mcp`，使用 Streamable HTTP 无状态传输，鉴权头为 `Authorization: Bearer avt_...`。浏览器以外的 MCP 客户端通常不发送 `Origin` 头，可直接连接；若你的客户端会发送 `Origin`，需把该 Origin 加入 `APIVAULT_ALLOWED_MCP_ORIGINS` 白名单，否则返回 403。

**`/mcp` 请求处理顺序**：RequestID → `Origin` 白名单 → **未认证请求按客户端 IP 预鉴权限速** → Bearer 鉴权 → 按 Token 令牌桶限流 → 注入 Caller → MCP SDK。

- **未认证请求预鉴权限速**：位于 `Origin` 校验之后、Bearer 鉴权之前，用于抵御未认证洪泛。速率与突发默认沿用 `APIVAULT_RATE_LIMIT_RPM` / `APIVAULT_RATE_LIMIT_BURST`（可用 `APIVAULT_UNAUTH_RATE_LIMIT_RPM` / `APIVAULT_UNAUTH_RATE_LIMIT_BURST` 单独覆盖）。
- **超限响应**：HTTP 429，响应体 `{"error":{"code":"RATE_LIMITED","message":"..."}}`，并带 `Retry-After: 1`；**该路径不写审计**（限流本身不得放大审计表写入量）。
- **正常客户端不受影响**：鉴权成功的请求会**归还**该 IP 的预鉴权额度。
- **NAT 出口提示**：多个客户端共用同一 NAT 出口 IP 时，突发额度可能互相影响；确需时按上调高上述两个环境变量。

通用 JSON 配置（多数支持远程 HTTP MCP 的客户端都接受 `mcpServers` + `url` + `headers` 的写法，例如 Cursor 的 `~/.cursor/mcp.json` 或项目内 `.cursor/mcp.json`）：

```json
{
  "mcpServers": {
    "apivault": {
      "url": "https://apivault.example.com/mcp",
      "headers": {
        "Authorization": "Bearer avt_你的Token"
      }
    }
  }
}
```

各客户端配置位置与字段存在差异，请以对应版本文档为准：

- **Cursor**：全局 `~/.cursor/mcp.json`（Windows：`%USERPROFILE%\.cursor\mcp.json`）或项目内 `.cursor/mcp.json`，使用上方 `mcpServers` 结构。
- **Claude Code**：可用命令行注册远程 HTTP MCP 服务器：
  ```bash
  claude mcp add --transport http apivault https://apivault.example.com/mcp \
    --header "Authorization: Bearer avt_你的Token"
  ```
- **Claude Desktop**：配置位于 `%APPDATA%\Claude\claude_desktop_config.json`（Windows）或 `~/Library/Application Support/Claude/claude_desktop_config.json`（macOS）。不同版本对远程 HTTP MCP 的支持方式不同（设置页 Connectors 或配置文件），若版本仅支持本地 stdio 服务器，可用社区桥接工具把远程 HTTP 端点转为 stdio；具体字段以客户端文档为准。
- **VS Code（`.vscode/mcp.json`）**：
  ```json
  {
    "servers": {
      "apivault": {
        "type": "http",
        "url": "https://apivault.example.com/mcp",
        "headers": { "Authorization": "Bearer avt_你的Token" }
      }
    }
  }
  ```

本仓库 v1 **不提供** `apivault mcp-stdio` 子命令（列为 P1 规划）；请优先使用上述原生远程 HTTP 配置。

可用工具：

| 工具 | 作用 | 说明 |
|---|---|---|
| `search_apis` | 按关键词 / 标签搜索服务 | 返回 `id/name/tags/website/docs_url/endpoint_count/updated_at`，不返回凭据信息；`limit` 1–100，默认 20 |
| `get_api` | 按 `id` 或 `name` 取服务详情 | 含端点列表与凭据脱敏值；仅当 Token 开启"允许读取凭据明文"时返回 `value` 明文（对 Agent 不做脱敏）并标记 `plaintext_exposed: true`，同时写审计 |
| `add_service` | 登记服务 | 按名称（忽略大小写与首尾空白）幂等，已存在返回 `created: false` 与已有记录 |
| `add_endpoint` | 登记端点 | `service` 可传服务名或数字字符串 id；`(service, method, url)` 幂等，不自动创建服务 |
| `add_credential` | 登记凭据 | 需 Token 开启"允许登记凭据"（`allow_cred_write`，默认关闭）；入参 `service`/`name`/`type`/`secret`（明文，服务端加密落库）/`notes?`/`expires_at?`；`type` ∈ `key`/`bearer`/`basic`；未授权时返回可读错误（不泄露内部细节）；响应只回显脱敏值 `masked`，不回显明文；写审计 `mcp.add_credential`（摘要不含明文） |
| `list_tags` | 列出标签及服务数量 | 按数量降序、同数量按字母序 |

MCP 工具**只增与查**：没有删除、修改、Token 管理或审计查询工具，Agent 无法删除或修改任何资产（`add_credential` 也只做新增登记）。

限流分两层：按 Token 的令牌桶默认 60 次/分钟、突发 20（可配置），超限返回 HTTP 429 与 `Retry-After`；未认证请求另按客户端 IP 预鉴权限速（见上文），超限返回 HTTP 429 与 `Retry-After: 1`。

## 配置

优先级：**环境变量 > 二进制同目录的 `config.json` > 默认值**。非法配置会拒绝启动并输出原因（不会回显主密钥）。

| 环境变量 | `config.json` 键 | 默认值 | 说明 |
|---|---|---|---|
| `APIVAULT_LISTEN_ADDR` | `listen_addr` | `127.0.0.1:8080` | 监听地址 `host:port`；Docker 镜像内默认 `0.0.0.0:8080` |
| `APIVAULT_DATA_DIR` | `data_dir` | `./data` | 数据目录（不存在时自动创建） |
| `APIVAULT_DB_PATH` | `db_path` | `<DATA_DIR>/apivault.db` | SQLite 文件路径 |
| `APIVAULT_MASTER_KEY` | `master_key` | 无（必填） | base64 编码的 32 字节主密钥，由 `apivault keygen` 生成；不打印明文 |
| `APIVAULT_COOKIE_SECURE` | `cookie_secure` | `false` | 经 HTTPS 反代时应设为 `true`，会话 Cookie 增加 `Secure` 属性 |
| `APIVAULT_ALLOWED_MCP_ORIGINS` | `allowed_mcp_origins` | 空 | 逗号分隔的 MCP Origin 白名单（如 `https://app.example.com`）；为空时拒绝任何携带 `Origin` 头的 `/mcp` 请求 |
| `APIVAULT_RATE_LIMIT_RPM` | `rate_limit_rpm` | `60` | MCP 每 Token 每分钟请求数（1–1000000） |
| `APIVAULT_RATE_LIMIT_BURST` | `rate_limit_burst` | `20` | MCP 令牌桶突发容量（1–100000） |
| `APIVAULT_UNAUTH_RATE_LIMIT_RPM` | `unauth_rate_limit_rpm` | `0`（沿用 `APIVAULT_RATE_LIMIT_RPM`） | 未认证 MCP 请求按客户端 IP 的预鉴权限速（次/分钟，0–1000000）；`0` 表示沿用 `APIVAULT_RATE_LIMIT_RPM`，负值拒绝启动 |
| `APIVAULT_UNAUTH_RATE_LIMIT_BURST` | `unauth_rate_limit_burst` | `0`（沿用 `APIVAULT_RATE_LIMIT_BURST`） | 上述按 IP 限速的突发容量（0–100000）；`0` 表示沿用 `APIVAULT_RATE_LIMIT_BURST`，负值拒绝启动 |
| `APIVAULT_EXPIRY_WARN_DAYS` | `expiry_warn_days` | `14` | 凭据到期提醒的初始阈值（1–365）；初始化后以数据库设置为准 |
| `APIVAULT_ADMIN_INITIAL_PASSWORD` | `admin_initial_password` | 空 | 仅首次启动初始化管理员密码用；初始化后应立即移除 |
| `APIVAULT_TRUST_PROXY` | `trust_proxy` | `false` | 是否信任 `X-Forwarded-For`（取第一个值）作为客户端 IP，用于登录限速与审计；仅在可信反代之后开启 |
| `APIVAULT_LOG_LEVEL` | `log_level` | `info` | `debug` / `info` / `warn` / `error` |
| `APIVAULT_READ_POOL_SIZE` | `read_pool_size` | `4` | SQLite 读连接池大小（1–64）；写连接固定为 1 |

`config.json` 为可选的 JSON 文件，**与可执行文件位于同一目录**（不是当前工作目录），键名为去掉 `APIVAULT_` 前缀的小写形式：

```json
{
  "listen_addr": "127.0.0.1:8080",
  "data_dir": "/var/lib/apivault",
  "cookie_secure": true,
  "trust_proxy": true,
  "allowed_mcp_origins": ["https://app.example.com"],
  "rate_limit_rpm": 60,
  "rate_limit_burst": 20,
  "expiry_warn_days": 14,
  "log_level": "info",
  "read_pool_size": 4
}
```

> 不建议把 `master_key` 写进 `config.json`；主密钥请通过环境变量或受保护的环境文件注入。

### 子命令

| 命令 | 说明 |
|---|---|
| `apivault serve` | 启动服务（默认子命令，可省略 `serve`） |
| `apivault keygen` | 生成主密钥，仅输出一行 base64 |
| `apivault version` | 输出 `apivault <version> (<commit>, <date>)` |
| `apivault backup --out <path>` | 对当前数据库执行 `VACUUM INTO` 一致性备份（需能加载配置，包括主密钥与数据目录；目标文件已存在时会被先删除覆盖，不能指向数据库文件本身） |
| `apivault mcp-stdio` | **P1 规划，v1 未提供** |
| `apivault service install\|uninstall\|start\|stop` | **P1 规划，v1 未提供**（Windows 服务化见 [docs/DEPLOY.md](docs/DEPLOY.md)） |

## 管理接口摘要

前缀 `/api/v1`，JSON 请求/响应，请求体上限 1 MiB；除 `POST /auth/setup`、`POST /auth/login`、`GET /auth/status`、`GET /healthz`、`GET /readyz` 外均需登录会话。所有非 GET 的 `/api/v1/*` 请求必须带 `X-Requested-With: XMLHttpRequest`；若带 `Origin` 头，其**协议与主机**都必须与本次请求的实际访问一致（协议判定见[安全说明](#安全说明)）。错误格式统一为 `{"error":{"code":"...","message":"..."}}`；所有 429 响应都带 `Retry-After`（管理端 60 秒，MCP 1 秒）。

| 分组 | 接口 |
|---|---|
| 认证 | `GET /auth/status`、`POST /auth/setup`、`POST /auth/login`、`POST /auth/logout`、`GET /auth/me`、`PUT /auth/password` |
| 资产 | `GET/POST /services`、`GET/PUT/DELETE /services/{id}`、`POST /services/{id}/endpoints`、`PUT/DELETE /endpoints/{id}`、`POST /services/{id}/credentials`、`PUT/DELETE /credentials/{id}`、`POST /credentials/{id}/reveal` |
| Token | `GET/POST /tokens`、`PATCH/DELETE /tokens/{id}` |
| 审计与设置 | `GET /audit`、`GET/PUT /settings`、`GET /settings/export`、`POST /settings/import` |
| 探针 | `GET /healthz`（存活，恒 200，无鉴权）、`GET /readyz`（DB 可读 + 主密钥已加载 + 迁移完成，否则 503） |

完整字段、状态码与校验规则见 [`docs/技术契约.md`](docs/技术契约.md) §4–§6 与 `API管理工具技术需求.md` §6。

## 部署

程序内置仅 HTTP；**公网访问必须经 Caddy / Nginx 终止 TLS**，并设置 `APIVAULT_COOKIE_SECURE=true`、`APIVAULT_TRUST_PROXY=true`。详细步骤、升级与备份说明见 **[docs/DEPLOY.md](docs/DEPLOY.md)**。

### 发行包一键部署（云端 agent / 运维脚本）

Release 附带自包含部署包 `apivault-<版本>-release.tar.gz`：内含三平台二进制、`SHA256SUMS.txt`、幂等安装器 `install.sh`（校验和验证 → 服务账号/目录 → 主密钥生成或保留 → systemd 单元 → `/healthz`+`/readyz` 健康自检 → 失败自动回滚）、`agent-deploy.json` 机器可读部署清单。云端解包后一条命令完成部署：

```bash
tar xzf apivault-0.1.0-release.tar.gz && cd apivault-0.1.0-release
sudo bash install.sh --listen 127.0.0.1:8080 --cookie-secure --trust-proxy
```

重复执行安全（升级自动在线备份、主密钥与配置原样保留）；卸载 `sudo bash uninstall.sh`。面向 agent 的完整规范见 `release/AGENT_DEPLOY.md`。

### systemd（Linux）

```bash
sudo useradd --system --home-dir /var/lib/apivault --shell /usr/sbin/nologin apivault
sudo install -d -o apivault -g apivault -m 0750 /var/lib/apivault
sudo install -d -o root -g apivault -m 0750 /etc/apivault
sudo install -m 0755 apivault /usr/local/bin/apivault
sudo install -m 0644 deploy/apivault.service /etc/systemd/system/apivault.service
sudo install -m 0600 -o root -g root /dev/null /etc/apivault/apivault.env
# 编辑 /etc/apivault/apivault.env：
#   APIVAULT_MASTER_KEY=<keygen 输出>
#   APIVAULT_DATA_DIR=/var/lib/apivault
#   APIVAULT_LISTEN_ADDR=127.0.0.1:8080
#   APIVAULT_COOKIE_SECURE=true
#   APIVAULT_TRUST_PROXY=true
sudo systemctl daemon-reload
sudo systemctl enable --now apivault
journalctl -u apivault -f
```

单元文件已启用 `ProtectSystem=strict`、`ReadWritePaths=/var/lib/apivault`、`NoNewPrivileges=true`、`UMask=0077` 等加固项，见 [`deploy/apivault.service`](deploy/apivault.service)。

### Windows 服务化（`sc.exe`）

```powershell
# 以管理员身份运行；首次先手动 `apivault.exe serve` 完成初始化
sc.exe create apivault binPath= "\"C:\apivault\apivault.exe\" serve" start= auto DisplayName= "API Vault"
sc.exe description apivault "API Vault - API asset management server"
sc.exe start apivault
```

> **注意**：v1 二进制尚未实现 Windows 服务控制管理器（SCM）回调（`service` 子命令为 P1 规划），直接用 `sc.exe` 注册时 SCM 会因超时未收到服务状态回报而报 `Error 1053`。v1 推荐用 [NSSM](https://nssm.cc/) 或 WinSW 把 `apivault.exe serve` 包装为服务（示例：`nssm install apivault C:\apivault\apivault.exe serve`），或使用"任务计划程序 → 计算机启动时"运行；配置可放在 `apivault.exe` 同目录的 `config.json`（注意该文件包含主密钥时需限制 NTFS 权限）。详见 [docs/DEPLOY.md](docs/DEPLOY.md)。

### Docker / Docker Compose

```bash
# 1. 生成主密钥
docker run --rm --entrypoint /apivault ghcr.io/OWNER/REPO:latest keygen
# 2. 注入主密钥并启动（compose 内默认只绑定 127.0.0.1:8080，数据在命名卷 apivault-data）
export APIVAULT_MASTER_KEY="<keygen 输出>"
docker compose up -d
docker compose logs -f apivault   # 首次启动可看到 setup_token
```

镜像为多阶段构建（`node:24-alpine` 构建前端 → `golang:1.27-alpine` 构建二进制 → `gcr.io/distroless/static-debian12:nonroot` 运行时），非 root（uid 65532）运行，`EXPOSE 8080`、`VOLUME /data`，镜像内默认 `APIVAULT_LISTEN_ADDR=0.0.0.0:8080`。release 时由 CI 构建 `linux/amd64` 与 `linux/arm64` 多架构镜像推送 GHCR。示例见 [`Dockerfile`](Dockerfile) 与 [`docker-compose.yml`](docker-compose.yml)。

### TLS 反向代理

- **Caddy**：[`deploy/Caddyfile`](deploy/Caddyfile)（自动 HTTPS、`request_body max_size 1MB`、转发 `X-Forwarded-For`/`X-Forwarded-Proto`）。
- **Nginx**：[`deploy/nginx.conf`](deploy/nginx.conf)（TLS、HTTP→HTTPS 跳转、`client_max_body_size 1m`、转发 `X-Forwarded-For`/`X-Forwarded-Proto`/`X-Real-IP`、保留原始 `Host`）。

两种反代下都应设置 `APIVAULT_COOKIE_SECURE=true` 与 `APIVAULT_TRUST_PROXY=true`，并让程序只监听 `127.0.0.1:8080`。

> **必须透传 `X-Forwarded-Proto`**：管理端写请求的 Origin 同源校验同时比较协议与主机（见[安全说明](#安全说明)）。反代终止 TLS 时，若未设置 `APIVAULT_TRUST_PROXY=true` 或反代未透传 `X-Forwarded-Proto`，浏览器在 `https://` 页面发起的写请求会被判"协议不一致"而返回 403。上述两个示例文件均已透传该头。

### 备份、升级与导入导出

- 升级前备份：`apivault backup --out /var/lib/apivault/backup-$(date +%F).db`（WAL 模式下不要直接复制 `apivault.db` 文件）。
- 升级：替换二进制（或拉取新镜像）后重启，服务启动时自动执行数据库迁移；迁移前若检测到旧版本数据库会自动生成 `*.pre-v<旧版本>.bak` 快照。
- JSON 导出：设置页或 `GET /api/v1/settings/export?include_credentials=true|false`；`include_credentials=true` 仅导出密文与 nonce，跨实例迁移需同时迁移主密钥，否则导入后的凭据显示"主密钥不匹配"（不可解密，不崩溃）。

## 安全说明

- **主密钥**：仅从 `APIVAULT_MASTER_KEY`（或受保护的 `config.json`）读取，只在进程内存中使用；不写数据库、不写日志、不写导出文件、不回显错误信息。丢失无法找回凭据；v1 不支持密钥轮换（密文已含 `key_version` 字段为后续预留）。
- **凭据**：AES-256-GCM 加密落库；接口与页面默认只返回脱敏值；明文仅在创建/更新、页面显式"显示"（`POST /api/v1/credentials/{id}/reveal`，响应 `Cache-Control: no-store`，写审计 `credential.reveal`）或 MCP `get_api` 且 Token 开启 `allow_cred_read` 时返回并写审计；日志、审计摘要与导出中不出现明文。
- **Token**：只存前缀与 SHA-256 哈希，明文仅创建时展示一次；可吊销（软删除 `revoked_at`，立即失效）；审计只记 Token 名称；按 Token 令牌桶限流（默认 60 RPM / 突发 20）；未认证 `/mcp` 请求另按客户端 IP 预鉴权限速（详见 [接入 MCP 客户端](#接入-mcp-客户端)）。
- **会话**：Cookie `sid` 为 `HttpOnly; SameSite=Strict; Path=/`，服务端只存 SHA-256 十六进制；绝对有效期 12 小时、空闲 2 小时滑动过期；修改密码后其他会话全部失效。滑动刷新（`last_seen_at` 与空闲过期时间）采用**最小写间隔 60 秒**的限频写，不再每个请求都写库；语义不变——绝对有效期 12 小时不延长、空闲 2 小时基准不变，代价是滑动续期点最多滞后 60 秒。
- **登录防护**：密码至少 10 位且同时含字母与数字；argon2id（m=64MiB, t=3, p=2）存储；同一 IP 15 分钟内失败 5 次后锁定至窗口结束（429，响应带 `Retry-After: 60`）。
- **CSRF / XSS**：SameSite=Strict Cookie + 自定义头 `X-Requested-With` + Origin 同源校验（**协议与主机同时比较**，见下）；前端不使用 `v-html`、不在 `localStorage`/`sessionStorage` 保存敏感数据、无外链 CDN；安全响应头包含 CSP、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`。
- **Origin 同源校验含协议**：管理端写请求的 Origin 校验同时比较**协议**与**主机**。有效协议的取值：TLS 直连为 `https`；当 `APIVAULT_TRUST_PROXY=true` 且请求带 `X-Forwarded-Proto` 时取其首个值；否则为 `http`。**部署前提（重要）**：在 Caddy / Nginx 等反代终止 TLS 的场景，**必须**设置 `APIVAULT_TRUST_PROXY=true` **并由反代透传 `X-Forwarded-Proto`**，否则浏览器在 `https://` 页面发起的写请求会被判"协议不一致"而返回 403。
- **MCP 防护**：Bearer Token 逐请求鉴权；`Origin` 必须在 `APIVAULT_ALLOWED_MCP_ORIGINS` 白名单内（未配置时拒绝任何带 `Origin` 的请求）；请求体上限 1 MiB；MCP 工具只增与查，无删改/Token/审计工具。
- **传输与部署**：默认监听 `127.0.0.1:8080`；公网必须经 HTTPS 反代，开启 `APIVAULT_COOKIE_SECURE=true`；仅在可信反代之后才设置 `APIVAULT_TRUST_PROXY=true`；服务以非 root 用户运行；`/data` 目录与备份文件权限应限制为仅服务账号可读（含加密凭据与主密钥保护同等重要）。
- **审计**：无任何删除或修改审计的接口；业务写操作与审计同事务。审计动作包括管理端写操作、凭据明文读取、认证事件与 MCP 工具调用（详见[审计与可观测性](#审计与可观测性)）。
- **依赖**：`go.mod`/`go.sum` 锁定版本，CI 执行 `go vet`、`go test -race` 与 `govulncheck`。

威胁模型与已知边界：v1 为单管理员、单进程独占 SQLite 文件；不防具备宿主机/进程内存读取权限的攻击者；不提供多实例共享同一数据库。完整部署安全清单见 [docs/DEPLOY.md](docs/DEPLOY.md)。

## 审计与可观测性

审计动作一览：

| 动作 | 何时写入 | 摘要 |
|---|---|---|
| `service.*` / `endpoint.*` / `credential.*` / `token.*` / `settings.update` / `data.export` / `data.import` | 管理端对应写操作（失败也写，`status="error"`） | 参数摘要，敏感键值替换为 `***` |
| `credential.reveal` | 页面显式"显示"凭据明文 | `credential_id=N plaintext_exposed=true` |
| `auth.setup` | 初始化成功 | `ip=` 与 `result=ok` |
| `auth.login` | 登录成功 / 失败 | `ip=` 与 `result=ok`/`error` |
| `auth.logout` | 登出 | `ip=` 与 `result=ok`/`error` |
| `auth.password_change` | 修改密码成功 / 失败 | `ip=` 与 `result=ok`/`error` |
| `mcp.<工具名>` | 每次 MCP 工具调用（含失败） | 参数摘要（敏感键替换为 `***`） |
| `mcp.auth` | MCP 鉴权失败 | 失败原因（不含 Token 内容） |

要点：

- **认证事件摘要只含 `ip=` 与 `result=`**，不含密码、密码长度或任何可用于推断密码的派生特征。
- **被限速（429）的登录请求不写审计**，因此登录失败审计量受既有 IP 限速（15 分钟 5 次）约束，是有界的。
- **`mcp.auth` 按客户端 IP 采样**：同一 IP 在 **60 秒窗口内只写 1 条**，其余请求仅在 debug 日志中计数（不记录 Token 内容）。目的是防止未认证洪泛放大 `audit_logs` 写入量（SQLite 写连接固定为 1）。
- **未认证 `/mcp` 限速路径不写审计**（限流本身不得放大审计写入）。
- 审计表无任何删除/修改接口；业务写与审计同事务（失败回滚时审计用独立事务补写）。

## 常见状态码与故障排查

| 现象 | 含义与处理 |
|---|---|
| HTTP 429 `{"error":{"code":"RATE_LIMITED",...}}` + `Retry-After: 60` | **管理端**限速（登录失败锁定：同一 IP 15 分钟内失败 5 次）。按 `Retry-After` 等待后重试；确认 `APIVAULT_TRUST_PROXY` 与反代一致，避免所有用户被记成反代 IP。 |
| HTTP 429 `{"error":{"code":"RATE_LIMITED",...}}` + `Retry-After: 1` | **MCP** 限速：可能是按 Token 的令牌桶超限，也可能是未认证请求按客户端 IP 的预鉴权限速超限。按 `Retry-After` 重试；必要时调高 `APIVAULT_RATE_LIMIT_RPM` / `APIVAULT_RATE_LIMIT_BURST` 或 `APIVAULT_UNAUTH_RATE_LIMIT_RPM` / `APIVAULT_UNAUTH_RATE_LIMIT_BURST`。 |
| HTTP 403 `FORBIDDEN` | 管理端写请求的 Origin 同源校验失败（协议或主机不一致）。反代终止 TLS 时必须设置 `APIVAULT_TRUST_PROXY=true` 并透传 `X-Forwarded-Proto`（见[安全说明](#安全说明)）。 |
| HTTP 401 `UNAUTHORIZED`（`/mcp`） | 缺少/无效/已吊销的 `Authorization: Bearer <token>`。 |
| HTTP 405 | `GET /mcp` 不支持，仅支持 `POST`。 |
| HTTP 400（`/mcp`） | 通过鉴权后 `Accept` 不含 `text/event-stream`（MCP Streamable HTTP 规范要求同时含 `application/json`）。 |

所有 429 响应都带 `Retry-After`（管理端 60 秒，MCP 1 秒）。

## 开发与测试

要求：Go 1.27+（以 `go.mod` 为准）；仅修改前端时需要 Node 24。

```bash
# 前端（Vue 3 + Vite），产物输出到 internal/web/dist
cd web
npm install
npm run build
cd ..

# 静态检查与构建
go vet ./...
go build ./...

# 单元测试（Linux / macOS / 有 gcc 的环境可加 -race）
go test -race ./...

# 端到端测试（tests/ 下通过真实二进制验证管理与 MCP 接口，需先构建 bin/apivault 或 .exe）
go test ./tests/... -v
# 或使用脚本一键构建并运行（PowerShell）：.\scripts\run-tests.ps1
# 基准测试（1,000 服务 / 10,000 端点，默认跳过，需显式开启）：.\scripts\bench.ps1
```

Windows PowerShell（本地无 gcc 时不加 `-race`）：

```powershell
cd web; npm install; npm run build; cd ..
go vet ./...
go test ./...
$env:CGO_ENABLED = "0"; go build -o bin/apivault.exe ./cmd/apivault
go test ./tests/... -v
```

CI（`.github/workflows/ci.yml`）：Linux 作业跑 `go vet`、`go test -race`、前端构建与 `go build`（并对发行包脚本做 `bash -n` 语法与 LF 门禁）；Windows 作业跑 `go vet`、`go test`（无 `-race`）与 `CGO_ENABLED=0` 构建；`govulncheck` 作业做依赖漏洞扫描；推送 `v*` tag 时构建三平台产物、生成 `SHA256SUMS.txt`、打包自包含部署包（`apivault-*-release.tar.gz` / `.zip`）发布 Release，并推送多架构镜像到 GHCR。

## 项目结构

```
cmd/apivault/               程序入口与子命令（serve / keygen / version / backup）
internal/config/            配置加载与校验（环境变量 > config.json > 默认值）
internal/crypto/            主密钥、AES-256-GCM、Token/密码哈希、脱敏
internal/store/             SQL 仓储与事务（SQLite，WAL，写连接 1 / 读连接池 N）
internal/migrate/           内嵌迁移 SQL 与迁移执行器
internal/audit/             审计写入与查询
internal/service/           业务逻辑（校验、幂等、事务、审计、脱敏）
internal/httpapi/           管理 REST、会话与中间件、静态资源与 SPA 回退
internal/mcpserver/         MCP 无状态端点、6 个工具、Origin 校验与限流
internal/web/               //go:embed 前端产物（dist/）与占位/嵌入入口
internal/model/             领域模型与导入导出结构
internal/apperr/            统一错误类型
web/                        前端源码（Vue 3 + Vite）
tests/                      端到端测试（真实二进制 + 官方 MCP SDK 客户端）
deploy/                     systemd / Caddy / Nginx 部署示例
docs/                       技术契约、部署文档、安全审计报告、QA 缺陷清单
Dockerfile / docker-compose.yml / .dockerignore
.github/workflows/ci.yml    CI 与 Release 工作流
```

## 范围与待确认项

按技术需求 §15，v1 明确的行为与范围如下：

- **Agent 可登记凭据（需显式授权）**：v1 提供第 6 个 MCP 工具 `add_credential`，由 Token 的 `allow_cred_write` 开关授权（默认 `0` 关闭，**开启后该 Token 才可调用**）；未授权时返回可读错误且不写入任何数据。
- **凭据纳入 v1，对 Agent 不做脱敏读取**：`allow_cred_read` 开启（默认 `0`）时 `get_api` 直接返回凭据明文（`value`）并标记 `plaintext_exposed: true`，同时写审计；关闭时仅返回脱敏值。
- **Agent 侧只增不改不删**：MCP 工具集只有新增与查询类工具，**不提供任何删除或修改工具**，Agent 无法删除或修改任何资产。
- **导入语义为全量覆盖**：`POST /api/v1/settings/import` 单事务内清空并重建资产数据及到期提醒天数；不导入管理员密码、MCP Token、会话、审计日志；不提供"合并导入"。
- **Windows 服务化内置子命令（`apivault service ...`）为 P1**：v1 仅提供 `sc.exe`/NSSM 文档方案。
- **`mcp-stdio` 子命令为 P1**：v1 未提供，请使用远程 HTTP 方式接入。
- **MCP 仅暴露 Tools**：未注册任何 Resource 或 Prompt；`resources/list`、`prompts/list` 由 SDK 返回空集合（不返回任何条目）。
- **主密钥轮换不在 v1 范围内**。
- 非目标：调试器/请求重放、网关/代理/Mock、监控告警、用量费用报表、多用户与 RBAC、OAuth、MCP 删改工具、OpenAPI/Postman 导入、GraphQL/gRPC 建模、多实例共享同一 SQLite 文件。

## 已知限制

- **审计表无保留策略（v1 未实现）**：v1 **未实现** `audit_logs` 的自动保留/清理策略，审计表会随写入单调增长。请按需定期导出（设置页可导出资产，但**审计不随导出一并清空**），或在停机窗口处理；如需保留策略请记入后续需求。
- **跨 IP 的分布式爆破无总量上界**：登录失败审计对**单个 IP** 有界（15 分钟 5 次），但**跨 IP 的分布式爆破**其 `auth.login` 失败审计总量仍无上界。建议在反代层对 `/mcp` 与登录入口做 IP 级限速/黑名单。
- **会话滑动续期最多滞后 60 秒**：滑动刷新采用 60 秒最小写间隔，代价是会话的滑动续期点最多滞后 60 秒（绝对有效期与空闲基准不变）。
- **MCP 未认证限速按出口 IP 计**：多个客户端共用同一 NAT 出口 IP 时，突发额度可能互相影响；可调高 `APIVAULT_UNAUTH_RATE_LIMIT_RPM` / `APIVAULT_UNAUTH_RATE_LIMIT_BURST`。
- **主密钥不可轮换**：v1 不支持密钥轮换（密文已含 `key_version` 字段为后续预留）。
- **单进程独占 SQLite**：不提供多实例共享同一数据库文件。

## 许可证

拟采用 [MIT License](https://opensource.org/licenses/MIT)（最终许可由项目维护者确认）。

## 参考

- [`docs/技术契约.md`](docs/技术契约.md)：冻结的接口契约（模块、API、表结构、MCP 工具、错误格式）
- [`docs/DEPLOY.md`](docs/DEPLOY.md)：Linux / Windows / Docker 部署、反代、升级与备份、常见问题
- [`docs/安全审计报告.md`](docs/安全审计报告.md)：独立安全审计结论与证据
- `API管理工具技术需求.md`：完整技术需求

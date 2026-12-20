# API 资产管理工具 · 技术需求（v1.0）

> 版本：v1.0（由业务需求 v0.3 转化，2026-12-20）
> 定位：**纯 API 资产管理**的轻量级开源工具（GitHub），不做调试器、网关、监控
> 形态：**单个 Go 可执行文件**内嵌前端与迁移脚本，数据落在单个 SQLite 文件；同时对外提供管理页面、REST 管理接口、MCP（Streamable HTTP）接口
> 读者：开发、测试、部署与评审人员

---

## 1. 范围与技术目标

### 1.1 交付范围

| 能力 | 技术承载 |
|---|---|
| 轻量存储 | 单文件 SQLite（WAL），无外部数据库、无 CGO，支持 Windows / Linux 云服务器 |
| Agent 登记与查询 | `/mcp` 端点，MCP Streamable HTTP（无状态）、Bearer Token 鉴权、6 个工具（5 查询/登记 + `add_credential` 凭据登记）、调用审计 |
| 超管管理 | 内嵌 SPA（5 个页面）+ `/api/v1/*` REST 接口，单账号密码登录、会话管理 |
| 凭据保护 | AES-256-GCM 加密落库，默认脱敏，按 Token 开关控制明文读取 |
| 交付形态 | 单二进制（Windows / Linux amd64+arm64）、Docker 镜像（GHCR）、systemd / Windows 服务化文档或命令 |

### 1.2 量化指标

| 指标 | 目标 | 验证方式 |
|---|---|---|
| 空闲内存 | < 100 MB RSS | 部署后观察（基准数据：1,000 服务 / 10,000 端点） |
| 二进制体积 | < 30 MB（含内嵌前端） | release 构建产物检查 |
| 冷启动 | < 1 s 开始监听 | 启动耗时日志 |
| 搜索接口 | 本地 p95 < 100 ms（基准数据集） | 基准测试脚本 |
| MCP 工具调用 | 本地 p95 < 200 ms（不含网络） | 基准测试脚本 |
| 外部依赖 | 运行时 0 个外部服务 | 单文件目录直接运行验证 |
| 平台矩阵 | Windows 10+/Server 2019+ x64；Linux amd64/arm64；Docker linux/amd64+arm64 | CI 构建 + 双平台各部署一次 |

### 1.3 非目标（明确不做）

调试器/请求重放、网关/代理/Mock、监控告警、用量费用报表、多用户与 RBAC、OAuth 授权流程、MCP 删改工具、OpenAPI/Postman 导入、GraphQL/gRPC 专用建模、多实例共享同一 SQLite 文件（v1 单进程独占数据库）。

---

## 2. 技术选型与约束

### 2.1 选型结论

| 层 | 选型 | 约束/说明 |
|---|---|---|
| 语言 | Go 1.24+ | 单二进制、`CGO_ENABLED=0` 交叉编译 |
| 数据库驱动 | `modernc.org/sqlite`（纯 Go） | 禁用任何 CGO 依赖 |
| HTTP 服务 | 标准库 `net/http`（Go 1.22+ 路由）+ 少量中间件 | 控制第三方依赖数量 |
| MCP SDK | `github.com/modelcontextprotocol/go-sdk`（≥ v1.7.0；选型时锁定实测通过的稳定版本，2026-12-20 核实已至 1.9.x） | 开启 `Stateless = true` 以支持 2026-07-28 无状态协议；SDK 负责向后协商 2025-11-25 及更早版本 |
| 凭据加密 | 标准库 `crypto/aes` + `crypto/cipher`（GCM） | 禁止自研密码算法 |
| 密码哈希 | `golang.org/x/crypto/argon2`（argon2id，PHC 字符串存储） | 参数见 §5 |
| Token 哈希 | 标准库 `crypto/sha256` | 高熵随机 Token，无需慢哈希 |
| 日志 | 标准库 `log/slog` | 结构化输出，禁止打印密钥/明文 |
| 前端 | 轻量 SPA（Vue 3 + Vite，原生 CSS 或极简组件库） | 构建产物 `embed.FS` 内嵌；禁止运行时外链 CDN |
| 测试 | `testing` + `httptest` + 临时 SQLite | 开启 `-race` |

> 原业务需求"待确认 1（Go/Node）"按本表落定为 **Go 方案 A**；如评审要求改用 Node，需整体重写 §2–§4、§11，其余章节结构可复用。

### 2.2 依赖与代码约束

- 运行时第三方 Go 依赖控制在必要范围：SQLite 驱动、MCP SDK、argon2、可选路由/限流库；不得引入重型 Web 框架或 ORM（SQL 显式手写，参数化占位符）；
- 前端构建期依赖不得进入运行时；产物目录 `web/dist` 通过 `//go:embed` 打入二进制；
- 所有 SQL 使用预编译/占位参数，禁止字符串拼接值；
- 时间统一存 UTC、RFC3339 文本；ID 使用 SQLite `INTEGER PRIMARY KEY`。

---

## 3. 系统架构

### 3.1 运行形态

单进程、单地址监听，三条入口复用同一服务层与存储层：

```
浏览器（超管页面）
   │  Cookie 会话
   ▼
┌──────────────── 单进程 apivault ────────────────┐
│  中间件：RequestID / 访问日志 / 安全头 / 鉴权 /     │
│          限流 / 请求体大小限制                     │
│                                                   │
│  /            → 内嵌 SPA 静态资源                 │
│  /api/v1/*    → 管理 REST Handler ─┐              │
│  /mcp         → MCP Stateless HTTP ┤              │
│  /healthz,/readyz                  ▼              │
│                              service 层（校验、幂等、 │
│                              事务、审计、脱敏）      │
│                                     │             │
│                              store 层（SQL 仓储）  │
│                                     ▼             │
│                         SQLite 文件（WAL，写连接 1、 │
│                         读连接池 N）                │
│  配置（环境变量/同目录配置文件）+ 主密钥（环境变量）  │
└───────────────────────────────────────────────────┘
```

### 3.2 目录结构与分层约束

```
cmd/apivault/main.go              # 入口与子命令分发
internal/config/                  # 配置加载与校验
internal/store/                   # SQL 仓储、事务
internal/migrate/                 # 迁移执行器 + 内嵌 SQL
internal/crypto/                  # 主密钥、AES-GCM、Token/密码哈希
internal/service/                 # 业务逻辑（页面与 MCP 共用）
internal/httpapi/                 # 管理 REST + 会话中间件
internal/mcpserver/               # MCP 工具注册与调用
internal/audit/                   # 审计写入与查询
internal/web/                     # //go:embed 前端产物与 SPA 回退
migrations/*.sql                  # 顺序编号 SQL
web/                              # 前端源码（独立构建）
deploy/                           # Dockerfile、compose、systemd、nginx/caddy 示例
```

- Handler 不得直接访问数据库；所有写操作经 service 层并在同一事务内写审计；
- MCP 工具与页面操作调用同一 service 方法，保证幂等、校验、脱敏、审计行为一致；
- 审计写入失败时业务写操作必须回滚（审计与业务同事务）。

---

## 4. 数据层技术需求

### 4.1 SQLite 配置

- 打开即设置：`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;`
- 连接池：写连接池 `MaxOpenConns(1)`；读连接池独立，`MaxOpenConns` 默认 4（可配置）；读连接同样执行 `foreign_keys=ON`；
- 启动时自动建库、按版本执行迁移；迁移前先将现有数据库文件做在线备份（副本命名 `*.pre-v{N}.bak`）；
- 数据库文件默认权限 0600（Linux）；路径由配置决定，父目录不存在时自动创建。

### 4.2 逻辑模型与表结构

```sql
CREATE TABLE schema_migrations (
  version    INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL
);

CREATE TABLE services (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  name         TEXT NOT NULL,
  name_key     TEXT NOT NULL UNIQUE,          -- lower(trim(name))，用于唯一与幂等
  website      TEXT NOT NULL DEFAULT '',
  console_url  TEXT NOT NULL DEFAULT '',
  docs_url     TEXT NOT NULL DEFAULT '',
  notes        TEXT NOT NULL DEFAULT '',
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL
);

CREATE TABLE service_tags (
  service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
  tag        TEXT NOT NULL,                    -- 规范化：trim
  PRIMARY KEY (service_id, tag)
);
CREATE INDEX idx_service_tags_tag ON service_tags(tag);

CREATE TABLE endpoints (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  service_id  INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  method      TEXT NOT NULL CHECK (method IN ('GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS')),
  url         TEXT NOT NULL,
  params_desc TEXT NOT NULL DEFAULT '',
  notes       TEXT NOT NULL DEFAULT '',
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL,
  UNIQUE (service_id, method, url)             -- 幂等键
);
CREATE INDEX idx_endpoints_service ON endpoints(service_id);

CREATE TABLE credentials (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  service_id  INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
  type        TEXT NOT NULL CHECK (type IN ('key','bearer','basic')),
  name        TEXT NOT NULL,
  ciphertext  BLOB NOT NULL,                   -- AES-256-GCM 密文（含认证标签）
  nonce       BLOB NOT NULL,                   -- 12 字节随机 nonce
  key_version INTEGER NOT NULL DEFAULT 1,
  expires_at  TEXT,                            -- RFC3339，可空
  notes       TEXT NOT NULL DEFAULT '',
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);
CREATE INDEX idx_credentials_service ON credentials(service_id);
CREATE INDEX idx_credentials_expires ON credentials(expires_at);

CREATE TABLE mcp_tokens (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  name             TEXT NOT NULL,
  token_prefix     TEXT NOT NULL UNIQUE,       -- 明文前 8 字符，用于检索
  token_hash       BLOB NOT NULL,              -- SHA-256(完整 Token)
  allow_cred_read  INTEGER NOT NULL DEFAULT 0,
  allow_cred_write INTEGER NOT NULL DEFAULT 0, -- Agent 登记凭据授权（add_credential），默认关闭
  created_at       TEXT NOT NULL,
  last_used_at     TEXT,
  revoked_at       TEXT
);

CREATE TABLE audit_logs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ts          TEXT NOT NULL,
  source_type TEXT NOT NULL CHECK (source_type IN ('admin','mcp','system')),
  source_name TEXT NOT NULL DEFAULT '',        -- Token 名 / 'admin' / 'system'
  action      TEXT NOT NULL,                   -- 如 service.create / mcp.search_apis / credential.reveal
  object_type TEXT NOT NULL DEFAULT '',
  object_id   TEXT NOT NULL DEFAULT '',
  summary     TEXT NOT NULL DEFAULT '',        -- 已脱敏参数摘要，最长 500 字符
  status      TEXT NOT NULL DEFAULT 'ok',      -- ok / error
  duration_ms INTEGER NOT NULL DEFAULT 0,
  request_id  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_audit_ts ON audit_logs(ts);
CREATE INDEX idx_audit_source ON audit_logs(source_type, source_name);

CREATE TABLE sessions (
  id_hash      TEXT PRIMARY KEY,               -- SHA-256(cookie 值) 十六进制
  created_at   TEXT NOT NULL,
  expires_at   TEXT NOT NULL,
  last_seen_at TEXT NOT NULL
);

CREATE TABLE settings (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
```

保留 settings 键：`admin_password_hash`、`admin_password_updated_at`、`setup_completed`、`expiry_warn_days`。

- 标签查询：使用 `service_tags` 关联，不使用 JSON 字段；
- 搜索：v1 用 `LIKE '%' || lower(?) || '%'` 匹配 `services.name / website / docs_url / notes` 与标签、端点名称/URL，不引入 FTS 扩展（基准数据下可满足性能目标；数据量超 5 万服务再评估 FTS5）；
- 凭据到期：`expires_at <= now + expiry_warn_days` 的凭据在列表返回 `expiring: true`。

### 4.3 迁移规范

- 文件名 `0001_init.sql`、`0002_xxx.sql` 顺序递增，只增不改，禁止修改已发布迁移；
- 每个迁移在单事务内执行并写入 `schema_migrations`；
- 启动日志输出当前版本与执行结果；失败立即终止进程并返回非零退出码。

### 4.4 备份、导出与导入

- **热备份**：WAL 模式下禁止直接复制主文件；提供 `apivault backup --out <path>`（或管理页触发）执行 `VACUUM INTO '<path>'` 生成一致的单文件快照；
- **JSON 全量导出**：`GET /api/v1/settings/export?include_credentials=false`，结构：

```json
{
  "schemaVersion": 1,
  "exportedAt": "2026-12-20T10:00:00Z",
  "appVersion": "0.1.0",
  "services": [
    {
      "name": "...", "website": "...", "consoleUrl": "...", "docsUrl": "...",
      "notes": "...", "tags": ["..."],
      "endpoints": [{"name": "...", "method": "GET", "url": "...", "paramsDesc": "...", "notes": "..."}],
      "credentials": [
        {"type": "key", "name": "...", "ciphertext": "<base64>", "nonce": "<base64>",
         "keyVersion": 1, "expiresAt": null, "notes": "..."}
      ]
    }
  ],
  "settings": {"expiryWarnDays": 14}
}
```

- `include_credentials=true` 仅导出密文与 nonce，不导出明文；导入端主密钥不同则无法解密，导入后凭据标记为不可用（解密失败时不崩溃、页面提示"主密钥不匹配"）；
- **导入**：`POST /api/v1/settings/import`，校验 `schemaVersion == 1` 与字段结构，单事务内全量覆盖资产数据（services / endpoints / tags / credentials）及 `expiryWarnDays`；**不导入**管理员密码、MCP Token、会话、审计日志；页面需二次确认；
- 导出/导入同样写审计（摘要不含凭据内容）。

---

## 5. 加密、密钥与凭据处理

### 5.1 主密钥

- 环境变量 `APIVAULT_MASTER_KEY`（标准 base64 编码 32 字节），由 `apivault keygen` 生成；
- 启动校验：缺失、长度错误或解码失败一律拒绝启动；不提供默认密钥、不生成后自动落盘到数据库；
- 主密钥绝不写入数据库、日志、导出文件、错误信息；仅存在于进程内存；
- v1 密钥轮换不在范围内，但密文带 `key_version` 字段为后续轮换预留。

### 5.2 凭据加解密

- 算法：AES-256-GCM；每条记录独立 12 字节随机 nonce（`crypto/rand`）；
- AAD（附加认证数据）绑定固定上下文与密钥版本：`"apivault:credential:v1" || key_version`，不绑定自增 id，确保携带密文的 JSON 导出/导入到同主密钥的另一实例后仍可解密；
- 存储格式：`ciphertext` 为 GCM Seal 输出（含 16 字节 tag），`nonce` 单独存列；
- 明文只在以下路径短暂进入内存：创建/更新凭据请求体、页面或 MCP 的显式读取；
- 脱敏规则：`len(plain) <= 8` 返回 `****`，否则返回 `前3字符 + "****" + 后4字符`；`basic` 类型对整串按同一规则处理。

### 5.3 令牌与密码

| 对象 | 生成 | 存储与校验 |
|---|---|---|
| 超管密码 | 首次设置/修改时由用户输入 | argon2id：memory 64 MiB、iterations 3、parallelism 2、salt 16B、key 32B，PHC 格式存储；校验用常量时间比较 |
| 会话 Cookie | 32 字节随机，base64url | 仅存 SHA-256 十六进制到 `sessions`；滑动过期 |
| MCP Token | 32 字节随机，base64url（≥ 43 字符）；格式 `avt_<随机>` | 展示一次；库内只存 `token_prefix`（前 8 字符）与 `token_hash = SHA-256(token)`；校验先定位再常量时间比较，同时检查 `revoked_at IS NULL` |

- 密码策略：长度 ≥ 10，且同时包含字母与数字；登录失败计数按 IP 限速（见 §6.1）；
- MCP Token 页面可重命名、切换凭据开关、吊销（写 `revoked_at`，不做物理删除）。

---

## 6. 管理端接口技术需求

### 6.1 认证与会话

- 首次启动未设置密码时，进程生成一次性 setup token 并打印到启动日志（仅一次），`POST /api/v1/auth/setup` 携带 `setup_token` 与新密码完成初始化；此后该接口返回 410；也支持 `APIVAULT_ADMIN_INITIAL_PASSWORD` 首次启动直接初始化（设置后 `setup_completed=true`）；
- 登录：`POST /api/v1/auth/login`，成功后下发 `sid` Cookie：`HttpOnly; SameSite=Strict; Path=/`，HTTPS 反代场景由 `APIVAULT_COOKIE_SECURE=true` 开启 `Secure`；
- 会话：绝对有效期 12 h，空闲 2 h 过期；`last_seen_at` 与空闲到期时间按**最小写间隔 60 s 限频刷新**（窗口内只读不写，避免每个请求占用唯一写连接；绝对期不延长、空闲 2 h 基准不变，滑动续期点最多滞后 60 s）；登出、改密、删除 Token 不强制销会话（改密时删除该管理员全部其他会话）；
- CSRF：Cookie 会话的所有非 GET 请求必须带 `X-Requested-With: XMLHttpRequest`，且 `Origin`（如存在）必须与本次访问**同源**——主机一致**且协议一致**；有效协议取 TLS 直连的 `https`、`APIVAULT_TRUST_PROXY=true` 且请求带 `X-Forwarded-Proto` 时的该头值，否则为 `http`；不满足返回 403；反代终止 TLS 的部署必须启用 `APIVAULT_TRUST_PROXY` 并透传 `X-Forwarded-Proto`；
- 登录限速：同一 IP 15 分钟内失败 5 次后返回 429 并锁定至窗口结束；内存记录即可（重启清零可接受）；429 响应携带 `Retry-After: 60`。
- 认证事件审计：初始化（`auth.setup`）、登录成功/失败（`auth.login`）、登出（`auth.logout`）、改密（`auth.password_change`）均写审计，摘要只含 IP 与结果，**不含密码**；被限速（429）的登录请求不写审计，因此失败审计量受 15 分钟 5 次限速约束而有界。

### 6.2 通用约定

- 前缀 `/api/v1`；请求/响应 `Content-Type: application/json; charset=utf-8`；请求体上限 1 MiB；
- 成功响应直接返回数据对象或列表包装；分页响应：`{"items":[],"total":0,"page":1,"page_size":20}`；
- 错误响应：`{"error":{"code":"VALIDATION_ERROR","message":"..."}}`，不返回堆栈和 SQL；
- 状态码约定：400 校验失败、401 未登录/凭证无效、403 禁止/CSRF、404 不存在、409 唯一冲突、410 已结束、429 限流、500 内部错误；
- 时间字段统一输出 UTC RFC3339 字符串。

### 6.3 接口清单

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/v1/auth/setup` | 首次初始化超管密码 |
| POST | `/api/v1/auth/login` | 登录，下发会话 Cookie |
| POST | `/api/v1/auth/logout` | 注销当前会话 |
| GET | `/api/v1/auth/status` | 公开：`{"setup_complete":bool}`，供前端判断是否需要初始化 |
| GET | `/api/v1/auth/me` | 当前登录状态（未登录返回 401） |
| PUT | `/api/v1/auth/password` | 修改密码（需原密码），使其他会话失效 |
| GET | `/api/v1/services` | 列表；参数 `q`、`tag`、`page`、`page_size`（≤100）；返回每项含端点数量、标签、含凭据数量与是否临近到期 |
| POST | `/api/v1/services` | 新建服务；名称唯一冲突返回 409 |
| GET | `/api/v1/services/{id}` | 服务详情 + 端点列表 + 凭据（脱敏） |
| PUT | `/api/v1/services/{id}` | 更新服务字段与标签（整体替换标签集合） |
| DELETE | `/api/v1/services/{id}` | 删除服务，级联端点与凭据；响应返回受影响端点数/凭据数 |
| POST | `/api/v1/services/{id}/endpoints` | 新增端点 |
| PUT | `/api/v1/endpoints/{id}` | 更新端点 |
| DELETE | `/api/v1/endpoints/{id}` | 删除端点 |
| POST | `/api/v1/services/{id}/credentials` | 新增凭据（请求体含明文，立即加密，响应脱敏） |
| PUT | `/api/v1/credentials/{id}` | 更新凭据（留空密文字段表示不修改明文） |
| DELETE | `/api/v1/credentials/{id}` | 删除凭据 |
| POST | `/api/v1/credentials/{id}/reveal` | 返回明文，响应 `Cache-Control: no-store`，写审计 `credential.reveal` |
| GET | `/api/v1/tokens` | Token 列表（含开关、最后使用时间，不含哈希） |
| POST | `/api/v1/tokens` | 新建 Token，返回明文一次 |
| PATCH | `/api/v1/tokens/{id}` | 重命名、修改 `allow_cred_read` / `allow_cred_write` |
| DELETE | `/api/v1/tokens/{id}` | 吊销（`revoked_at`） |
| GET | `/api/v1/audit` | 审计分页；筛选 `from`、`to`、`source_type`、`source_name`、`action`；默认按时间倒序 |
| GET | `/api/v1/settings` | 读取设置（不含哈希等敏感键） |
| PUT | `/api/v1/settings` | 更新 `expiryWarnDays`（范围 1–365） |
| GET | `/api/v1/settings/export` | JSON 导出 |
| POST | `/api/v1/settings/import` | JSON 导入（全量覆盖，事务） |
| GET | `/healthz` | 存活探针，恒 200，无鉴权 |
| GET | `/readyz` | 就绪探针：DB ping + 主密钥已加载 + 迁移完成 |

### 6.4 校验规则

- 服务名：trim 后 1–100 字符；`name_key = lower(name)` 唯一；URL 字段允许为空，非空时须为 `http://` 或 `https://` 开头；
- 标签：每服务 ≤ 20 个，单个 trim 后 1–50 字符，去重；
- 端点：名称 1–100 字符；`method` 大写枚举；`url` trim 后 1–2048 字符，须为 `http(s)://` 开头或 `/` 开头的相对路径；`(service_id, method, url)` 唯一，冲突 409；
- 凭据：`type` 枚举 3 种；名称 1–100 字符；明文非空且 ≤ 8 KiB；`expires_at` 可空，非空须为合法 RFC3339 且晚于创建时间；
- 列表查询参数非法时返回 400，不静默降级。

---

## 7. MCP 接口技术需求

### 7.1 传输与协议

- 端点：单一路径 `POST /mcp`，Streamable HTTP 传输；按官方 SDK 配置 `Stateless = true`，支持协议版本 2026-07-28（无状态、逐请求 `_meta`、`server/discover`），并对旧版客户端通过 SDK 自动协商回退（2025-11-25 及更早）；
- 响应使用 `application/json`；不提供长连接 SSE 推送与订阅能力（工具集无服务端通知需求）；`GET /mcp` 返回 405；
- 服务端无会话状态，每个请求独立鉴权；不依赖 `Mcp-Session-Id` 或粘性会话，天然适配多副本前的负载均衡（同一实例独占数据库）；
- 可选 stdio 子命令（P1）：`apivault mcp-stdio --url <管理地址>/mcp --token <token>`，作为本地代理转发至 Streamable HTTP 端点，确保仍走统一鉴权、限流与审计，不直连数据库。

### 7.2 鉴权与防护

- 所有 MCP 请求必须携带 `Authorization: Bearer <token>`；缺失、格式错误、不存在或已吊销返回 HTTP 401，附 `WWW-Authenticate: Bearer`；Token 停用后立即失效；
- Origin 校验：请求带 `Origin` 头时必须在 `APIVAULT_ALLOWED_MCP_ORIGINS` 白名单内，否则 403（防 DNS rebinding）；未配置白名单时拒绝任何带 `Origin` 的请求，不带 `Origin` 的非浏览器客户端放行；
- 限流：按 Token 令牌桶，默认 60 次/分钟、突发 20，可配置；超限返回 HTTP 429 + `Retry-After`；
- **未认证请求预鉴权限速**：鉴权之前先按客户端 IP 做令牌桶限速（默认沿用按 Token 的参数，`APIVAULT_UNAUTH_RATE_LIMIT_RPM` / `_BURST` 可单独配置，0 表示沿用）；超限返回 HTTP 429 + `Retry-After: 1`，**该路径不写审计**；鉴权成功的请求归还该 IP 的额度，正常客户端不受影响；
- **鉴权失败审计按 IP 采样**：`mcp.auth` 在同一 IP 的 60 秒窗口内只写 1 条，其余仅计数（防止未认证洪泛放大审计表写入量与单写连接争用）；
- 请求体上限 1 MiB；工具入参大小限制在服务层校验；
- 每次 `tools/call` 写一条审计（成功/失败都写），字段见 §7.5。

### 7.3 工具定义（v1 共 6 个，只增与查）

所有工具返回：`content[0].text`（简短中文摘要）+ `structuredContent`（稳定 JSON 结构）；业务失败置 `isError: true` 并在文本中给出可操作原因（不泄露内部细节）。工具描述需包含字段说明与调用示例。

**1) `search_apis`**

```json
{
  "type": "object",
  "properties": {
    "keyword": {"type": "string", "maxLength": 100, "description": "匹配服务名、备注、官网/文档、标签、端点名与URL"},
    "tag": {"type": "string", "maxLength": 50, "description": "按标签精确过滤"},
    "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20}
  },
  "additionalProperties": false
}
```

- 返回 `{"items":[{"id","name","tags":[],"website","docs_url","endpoint_count","updated_at"}]}`；按更新时间倒序；空关键词且无 tag 时返回最近更新的 `limit` 条；**不返回凭据信息**。

**2) `get_api`**

```json
{
  "type": "object",
  "properties": {
    "id": {"type": "integer", "minimum": 1},
    "name": {"type": "string", "maxLength": 100, "description": "服务名（去首尾空白、不区分大小写）"}
  },
  "additionalProperties": false
}
```

- `id` 与 `name` 至少提供一个；同时提供时以 `id` 为准；
- 返回服务字段、标签、端点列表、凭据列表（含 `id/type/name/expires_at/expiring/masked`）；
- 凭据明文规则：
  - 调用方 Token 的 `allow_cred_read = 0`：仅返回脱敏值；
  - `allow_cred_read = 1`：返回 `value` 明文（不脱敏）+ `plaintext_exposed: true`，并在审计记录 `credential_plaintext_read=true`；
- 服务不存在：`isError: true`，文本"未找到服务"。

**3) `add_service`**

```json
{
  "type": "object",
  "properties": {
    "name": {"type": "string", "minLength": 1, "maxLength": 100},
    "website": {"type": "string", "maxLength": 2048},
    "console_url": {"type": "string", "maxLength": 2048},
    "docs_url": {"type": "string", "maxLength": 2048},
    "notes": {"type": "string", "maxLength": 4000},
    "tags": {"type": "array", "items": {"type": "string", "maxLength": 50}, "maxItems": 20}
  },
  "required": ["name"],
  "additionalProperties": false
}
```

- 幂等：按 `name_key` 查找，已存在则返回已有记录，`created: false`（文本提示"服务已存在"）；不存在则创建，`created: true`；
- 标签与字段校验失败返回 `isError: true`，不产生部分写入。

**4) `add_endpoint`**

```json
{
  "type": "object",
  "properties": {
    "service": {"type": "string", "maxLength": 100, "description": "所属服务名（也可传数字字符串 id）"},
    "name": {"type": "string", "minLength": 1, "maxLength": 100},
    "method": {"type": "string", "enum": ["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"], "default": "GET"},
    "url": {"type": "string", "minLength": 1, "maxLength": 2048},
    "params_desc": {"type": "string", "maxLength": 4000},
    "notes": {"type": "string", "maxLength": 4000}
  },
  "required": ["service", "name", "url"],
  "additionalProperties": false
}
```

- 服务不存在返回 `isError: true`（不自动建服务）；
- 幂等：`(service_id, upper(method), trim(url))` 已存在则返回已有端点，`created: false`；否则创建 `created: true`。

**5) `list_tags`**

```json
{"type": "object", "properties": {}, "additionalProperties": false}
```

- 返回 `{"tags":[{"tag":"...","service_count":3}]}`，按数量降序、同数量按字母序。

**6) `add_credential`**

```json
{
  "type": "object",
  "properties": {
    "service": {"type": "string", "maxLength": 100, "description": "所属服务名（或数字 id）"},
    "name": {"type": "string", "minLength": 1, "maxLength": 100, "description": "凭据名称"},
    "type": {"type": "string", "enum": ["key", "bearer", "basic"], "description": "凭据类型"},
    "secret": {"type": "string", "minLength": 1, "maxLength": 8192, "description": "凭据明文，服务端加密落库"},
    "notes": {"type": "string", "maxLength": 4000},
    "expires_at": {"type": ["string", "null"], "description": "到期时间（RFC3339），可空"}
  },
  "required": ["service", "name", "type", "secret"],
  "additionalProperties": false
}
```

- **授权前置**：调用方 Token 的 `allow_cred_write` 必须为 1（默认 0），否则返回 `isError: true`，文案"该 Token 未获授权登记凭据（allow_cred_write 未开启）"；
- 服务不存在返回 `isError: true`（不自动建服务）；`type` 非法、`secret` 为空或超长、`expires_at` 非未来时间同样返回 `isError: true`；
- 凭据明文立即加密落库（AES-256-GCM），**响应只回显脱敏值**（`masked`），不回显明文；写入审计 `mcp.add_credential`，摘要中 `secret` 为 `***`；
- 返回 `{"summary":"...","credential":{"id","type","name","masked","expires_at","expiring","notes"}}`。

未注册的工具名按 JSON-RPC `-32601` 处理。

### 7.4 无删改约束

- 工具集中不包含任何删除、修改、Token 管理、审计查询工具；`add_credential` 只做**新增**登记，Agent 无法删除或修改任何资产；
- 不暴露任何 Resource/Prompt（v1 仅 Tools）；SDK 默认方法未实现时按规范返回 Method Not Found。

### 7.5 审计与脱敏

- 每条 `tools/call` 记录：`ts`、`source_type='mcp'`、`source_name=<Token 名称>`、`action='mcp.<tool>'`、对象类型/ID、参数摘要、`status`、`duration_ms`、`request_id`；
- 参数摘要：JSON 序列化后截断至 500 字符；**敏感键名按精确集合匹配**（`secret`、`secrets`、`password`、`passwd`、`pwd`、`token`、`access_token`、`refresh_token`、`api_key`、`apikey`、`key`、`private_key`、`secret_key`、`credential`、`credentials`、`authorization`、`cookie`、`session`、`sid`、`master_key`、`old_password`、`new_password`）替换为 `***`；其余键名（含 `keyword`）保留原值；**任何情况下不记录凭据明文**（包括 `get_api` 返回的明文）；
- `last_used_at` 在每次成功鉴权后更新（按 Token 节流写，最小间隔 10 s）。

---

## 8. 前端技术需求

- 静态资源构建后嵌入二进制，由 Go 服务 `/` 提供；`/api/*`、`/mcp`、`/healthz`、`/readyz` 之外的无扩展名路径回退到 `index.html`（History 路由）；带哈希的静态资源设置长缓存，`index.html` 不缓存；
- 页面与路由：登录/初始化、资产列表（`/`）、资产详情/编辑（`/services/:id`）、Token 管理（`/tokens`）、审计日志（`/audit`）、设置（`/settings`）；
- 功能要求：
  - 资产列表：关键词 + 标签筛选、分页或增量加载、展开端点、删除二次确认并展示级联影响（端点数/凭据数）；
  - 资产详情：服务字段与标签编辑；端点表格增删改；凭据区默认脱敏，点击"显示"调用 `reveal` 接口获取明文并可复制，离开页面或 30 s 后重新隐藏；
  - Token 管理：新建后仅展示一次明文并提供复制；开关即时保存；吊销需确认；展示最后使用时间；
  - 审计日志：时间范围、来源类型、Token 名筛选 + 分页；
  - 设置：改密（需原密码）、导出（可选是否含密文凭据）、导入（文件选择 + 结构预检 + 二次确认）、显示数据库路径与版本、到期提醒天数；
- 响应式：可用宽度 ≥ 360 px；中文界面（v1 仅 zh-CN）；
- 安全：不在 `localStorage/sessionStorage` 存任何 Token、密码或明文凭据；响应头设置 `Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`；前端错误提示统一从 `error.message` 渲染，禁止 `v-html`/`innerHTML` 渲染服务端内容。

---

## 9. 配置、运行与可观测性

### 9.1 配置项

优先级：环境变量 > 二进制同目录 `config.json` > 默认值。启动时打印生效配置（敏感值打码）并校验，非法配置拒绝启动。

| 配置项（环境变量） | 默认值 | 说明 |
|---|---|---|
| `APIVAULT_LISTEN_ADDR` | `127.0.0.1:8080` | 监听地址；Docker 镜像内默认 `0.0.0.0:8080` |
| `APIVAULT_DATA_DIR` | `./data` | 数据目录 |
| `APIVAULT_DB_PATH` | `<DATA_DIR>/apivault.db` | SQLite 文件路径 |
| `APIVAULT_MASTER_KEY` | 无（必填） | base64 32 字节主密钥；不打印明文 |
| `APIVAULT_COOKIE_SECURE` | `false` | 反代 HTTPS 时设为 true |
| `APIVAULT_ALLOWED_MCP_ORIGINS` | 空 | 逗号分隔的 Origin 白名单 |
| `APIVAULT_RATE_LIMIT_RPM` | `60` | MCP 每 Token 每分钟请求数 |
| `APIVAULT_RATE_LIMIT_BURST` | `20` | 突发容量 |
| `APIVAULT_UNAUTH_RATE_LIMIT_RPM` | `0`（沿用 `APIVAULT_RATE_LIMIT_RPM`） | 未认证 MCP 请求按客户端 IP 的预鉴权限速（次/分钟），0–1000000 |
| `APIVAULT_UNAUTH_RATE_LIMIT_BURST` | `0`（沿用 `APIVAULT_RATE_LIMIT_BURST`） | 上述限速的突发容量，0–100000 |
| `APIVAULT_EXPIRY_WARN_DAYS` | `14` | 到期提醒初始阈值 |
| `APIVAULT_ADMIN_INITIAL_PASSWORD` | 空 | 仅首次启动初始化用，设置后应移除 |
| `APIVAULT_TRUST_PROXY` | `false` | 是否信任 `X-Forwarded-For` 作为客户端 IP（用于限速） |
| `APIVAULT_LOG_LEVEL` | `info` | `debug/info/warn/error` |
| `APIVAULT_READ_POOL_SIZE` | `4` | SQLite 读连接数 |

### 9.2 子命令

`apivault` 默认 `serve`；另提供 `keygen`（生成主密钥）、`version`、`backup --out`、`mcp-stdio --url --token`、`service install|uninstall|start|stop`（Windows，P1）。

### 9.3 日志与探针

- `slog` 输出到 stdout/stderr；字段含 `ts/level/msg/request_id`；访问日志记录方法、路径（不含查询串敏感值）、状态码、耗时、客户端 IP；
- 禁止输出：主密钥、MCP Token 明文、凭据明文、会话 Cookie、请求体中的凭据字段；错误日志可包含内部错误但响应体不得回显；
- 进程收到 SIGINT/SIGTERM 后停止接收新请求，等待进行中请求最多 15 s，执行 WAL checkpoint 并关闭数据库后退出；
- `/healthz` 恒定 200；`/readyz` 校验 DB 可读、迁移版本完整、主密钥已加载，否则 503。

---

## 10. 安全技术需求汇总

| 风险 | 技术措施 |
|---|---|
| SQL 注入 | 全部参数化查询；动态排序字段使用白名单映射 |
| XSS | 框架自动转义 + CSP + 禁止渲染原始 HTML |
| CSRF | SameSite=Strict Cookie + 自定义头 + Origin 校验 |
| 暴力破解 | 登录 IP 限速锁定；密码策略；argon2id 慢哈希 |
| Token 泄露 | 只存哈希与前缀；页面仅展示一次；可吊销；审计只记 Token 名 |
| 凭据明文泄露 | 加密落库；默认脱敏；明文读取需 Token 开关 + 显式操作 + 审计；`no-store` 响应头；日志/审计/导出均不落明文 |
| 越权访问 | 管理端仅会话鉴权；MCP 仅 Bearer Token；接口按路由分组挂中间件，默认拒绝 |
| 重放/滥用 | MCP 与登录限流；请求体大小限制；请求超时（读 10 s / 写 30 s） |
| DNS rebinding | MCP Origin 白名单校验；默认监听 127.0.0.1，公网需显式配置并配合 HTTPS 反代 |
| 审计篡改 | 无任何删除/修改审计的接口；业务写与审计同事务 |
| 未认证洪泛放大 | 未认证 `/mcp` 按 IP 预鉴权限速（429 + `Retry-After`，该路径不写审计）；鉴权失败审计按 IP 60 秒采样；登录失败审计受 15 分钟 5 次限速约束 |
| 依赖与供应链 | 锁定 `go.sum`；CI 执行 `go vet` 与依赖漏洞扫描（`govulncheck`） |
| 传输安全 | 程序内仅提供 HTTP；部署文档明确要求公网经 Caddy/Nginx 终止 TLS，提供示例配置与安全清单 |

---

## 11. 构建、部署与发布技术需求

- **构建**：`CGO_ENABLED=0`，通过 `GOOS/GOARCH` 交叉编译 `windows/amd64`、`linux/amd64`、`linux/arm64`；`-trimpath -ldflags "-s -w -X main.version=... -X main.commit=... -X main.date=..."`；构建前先构建前端并复制到 `internal/web/dist`；CI 断言二进制 < 30 MB；产物附 SHA-256 校验和；
- **Docker**：多阶段构建（Node 构建前端 → Go 构建 → distroless 或 scratch 运行时）；非 root 用户运行；`VOLUME /data`；`EXPOSE 8080`；默认 `LISTEN_ADDR=0.0.0.0:8080`；镜像推送 `ghcr.io/<owner>/<repo>:<version>` 与 `:latest`，`linux/amd64` + `linux/arm64` 多架构；提供 `docker-compose.yml` 示例（环境变量注入主密钥、挂载卷、`restart: unless-stopped`）；
- **systemd**：`deploy/apivault.service` 示例，含 `EnvironmentFile`、`User`、`Restart=on-failure`、`ProtectSystem=strict`、`ReadWritePaths=/var/lib/apivault`、`NoNewPrivileges=true`；
- **Windows 服务**：P1，内置 `service` 子命令完成注册/启动/停止/卸载（依赖 `golang.org/x/sys/windows/svc` 或 `kardianos/service`），文档提供等价 `sc.exe` 手动方案；
- **反代示例**：`deploy/Caddyfile`、`deploy/nginx.conf`（TLS、`client_max_body_size 1m`、转发 `X-Forwarded-For`/`X-Forwarded-Proto`），说明此时应设置 `APIVAULT_COOKIE_SECURE=true`；MCP 客户端配置示例（远程 URL + Bearer 头）；
- **数据升级**：镜像/二进制升级后启动自动执行迁移；文档说明升级前执行 `backup`。

---

## 12. 测试与验收技术需求

### 12.1 自动化测试

- 单元测试覆盖：加密（加解密往返、AAD 篡改失败、随机 nonce）、Token/密码哈希与校验、service 校验与幂等、脱敏规则；
- 存储测试使用临时目录真实 SQLite（含 WAL），验证迁移从空库到最新、外键级联、唯一约束、并发读写（`-race`）；
- 接口测试用 `httptest`：管理端鉴权/CSRF/限流/校验/错误码/分页/导入事务回滚；MCP 用官方 SDK 客户端测试 initialize/discover、6 个工具、幂等重复调用、`add_credential` 授权闸门、未授权 401、限流 429、Origin 拒绝、明文开关与审计断言；
- 关键包（crypto、service、httpapi、mcpserver）行覆盖率 ≥ 70%；
- CI：GitHub Actions，`linux` 与 `windows` 跑 `go vet ./...`、`go test -race ./...`；tag 时构建三平台产物与多架构镜像。

### 12.2 专项验证清单

- 日志、审计、JSON 导出、错误响应中全文检索测试凭据明文，必须为 0 命中；
- 修改密文/nonce 任一字节后解密失败且不泄露细节；
- 吊销 Token 后下一次调用立即 401；关闭 `allow_cred_read` 后 `get_api` 不再返回明文；
- 未认证 `/mcp` 洪泛：连续无效 Token 请求必须出现 429 + `Retry-After`，且新增 `mcp.auth` 审计行数有上界（按 IP 采样）；
- 认证事件审计：登录/登出/改密后审计出现 `auth.login`/`auth.logout`/`auth.password_change`，且摘要不含密码；
- `add_credential` 授权：`allow_cred_write=0` 时调用被拒且不产生数据，置 1 后可登记凭据且响应与审计均不含明文；
- 基准数据集（1,000 服务 / 10,000 端点）跑搜索与 MCP 调用耗时，校验 §1.2 指标；
- 双平台部署验证：Windows 与 Linux 各起一次，导入/导出一致；
- MCP 真实客户端验收：至少 2 个支持远程 MCP 的客户端（如 Claude Desktop/Code、Cursor）完成"登记服务 → 登记端点 → 搜索 → 取详情"闭环；验证旧版客户端可回退协商；
- 前端页面在 360 px 与桌面宽度下走通 5 个页面主流程，凭据自动隐藏与删除二次确认生效。

---

## 13. 里程碑技术交付物

| 阶段 | 技术交付物 | 技术验收 |
|---|---|---|
| M1 | SQLite schema 与迁移、加密模块、管理 REST、内嵌前端 5 页面、Windows/Linux 单文件构建 | 双平台部署成功；页面完成服务/端点/凭据增删改查、改密、导出导入；自动化测试通过 |
| M2 | `/mcp` 无状态端点、5 工具、Token 管理、限流、审计流水 | 官方 SDK 客户端与 2 个真实 MCP 客户端完成登记→搜索→详情闭环；明文开关与审计断言通过 |
| M3 | 开源发布：中英 README、部署文档（systemd / Windows 服务 / 反代 / Docker）、GHCR 多架构镜像、`v0.1.0` | 新用户按文档 10 分钟内完成部署并接入自己的 Agent；release 产物校验和与体积达标 |

---

## 14. 风险与约束说明

- **SQLite 单机写串行**：写连接数固定为 1，高写入量下会排队；按目标场景（个人/小团队资产管理）可接受，不做分库或外置数据库；
- **无状态 MCP 与旧版客户端**：依赖官方 Go SDK 的版本协商与回退；每次升级 SDK 必须重跑旧版协议与 2026-07-28 双版本测试；
- **前端与 MCP 共用限流/审计路径**：MCP 工具必须复用 service 层，禁止绕过 service 直接写库；
- **凭据导出依赖同一主密钥**：跨实例迁移需同时迁移主密钥；文档需明确提示；
- **Windows 服务化为 P1**：若工期紧张，可仅交付 `sc.exe` 文档方案，内置子命令顺延。

---

## 15. 待确认事项（开发启动前需拍板）

1. **凭据登记入口（已确认并已实现）**：业务确认"允许 Agent 登记凭据，v1 中就需要增加 `add_credential` 工具"——v1 交付第 6 个 MCP 工具 `add_credential`（见 §7.3 第 6 项），由 Token 的 `allow_cred_write` 授权（默认 0 关闭，开启后方可调用）；Agent 侧**只增不改不删**（见 §7.4）；

2. **凭据是否纳入 v1（已确认）**：业务确认"对 Agent 无需脱敏读取，维持不可删除、不可修改口径"——v1 纳入凭据；`allow_cred_read=1` 时 `get_api` 直接返回明文（对 Agent 不做脱敏），关闭时仅返回脱敏值；MCP 工具集不提供任何删除/修改能力；

3. **导入语义**：当前定义为资产数据全量覆盖（不含管理员/Token/审计）；如需"合并导入（按名称幂等）"需另加规格与用例；
4. **Windows 服务化实现方式**：内置子命令（引入第三方依赖）还是仅文档方案；
5. **管理员初始密码传递方式**：首次启动日志输出一次性 setup token 与 `APIVAULT_ADMIN_INITIAL_PASSWORD` 环境变量两种均实现，还是只保留其一。

---

## 参考

- [MCP Streamable HTTP 规范（2026-07-28）](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
- [MCP Streamable HTTP 传输说明（2025-11-25，旧版兼容基线）](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
- [modelcontextprotocol/go-sdk v1.7.0 发布说明（支持 2026-07-28 无状态协议，Stateless=true）](https://github.com/johnkerl/miller/pull/2224)
- 业务需求 v0.3 中竞品调查与 MCP 生态资料（2026-12-20 核实）

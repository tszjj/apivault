# QA 缺陷清单与端到端测试结论

> 测试线：qa-dev ｜ 依据：`docs/技术契约.md`、`API管理工具技术需求.md` §1.2 / §6 / §7 / §10 / §12
> 测试对象：`bin/apivault.exe`（`go build ./cmd/apivault`，内嵌 `internal/web/dist` 前端产物）
> 测试环境：Windows x64，PowerShell，本地 Go 1.27.5（`.tools/env.ps1`）；本机无 gcc，**不使用 `-race`**
> 测试方式：黑盒端到端——每个用例自行构建/启动真实二进制（随机空闲端口、独立临时数据目录、随机主密钥），通过 `/api/v1/*`、`/mcp`（官方 `github.com/modelcontextprotocol/go-sdk/mcp` 客户端）与直接文件/数据库检查验证
> 最近一次全量执行：2026-12-20 19:27（`go test ./tests/ -v -count=1 -timeout 600s`，总耗时 24.8s）

> **后续变更说明（2026-12-20 晚间，本清单为当时的测试快照）**：独立第二审计（`docs/安全审计报告-独立复核.md`）后实施了 F1–F8 修复（未认证 `/mcp` IP 预鉴权限速与鉴权失败审计按 IP 采样、会话滑动刷新 60 s 限频写、Origin 协议校验、429 带 `Retry-After`、审计脱敏精确键名集合、认证事件审计），并按需求 §15 业务确认新增第 6 个 MCP 工具 `add_credential`（授权闸门 `allow_cred_write`）；新增用例见 `tests/security_hardening_test.go`、`tests/inprocess_hardening_test.go`、`tests/inprocess_mcp_limit_test.go` 与 `tests/mcp_test.go:TestMcpAddCredential`。**本清单中"5 个工具"与 `mcp.auth ≥2 条`的表述为当时快照**，现分别变为 6 个工具与"按 IP 采样后同 IP 窗口内 1 条"。

---

## 1. 缺陷汇总

| 级别 | 含义 | 数量 | 未关闭 |
|---|---|---|---|
| S1 | 阻断（无法验收 / 数据丢失 / 安全明文泄露） | 0 | 0 |
| S2 | 严重（核心流程失败 / 安全条款失效） | 0 | 0 |
| S3 | 一般（次要功能 / 文案 / 体验） | 0 | 0 |
| S4 | 建议 | 0 | 0 |

**本轮端到端 / MCP / 安全 / 基准测试未发现产品缺陷（0 个）。** 缺陷编号 `BUG-001` 起预留，后续复测如发现问题按同一格式追加。

缺陷记录模板（供后续复测使用）：编号、级别（S1–S4）、所属线（core-dev / api-dev / web-dev / ops-audit）、复现步骤/命令、期望、实际、证据摘要（脱敏）。

### 1.1 观察项（非缺陷，不阻塞验收）

| 编号 | 观察内容 | 结论/建议 |
|---|---|---|
| OBS-001 | `resources/list`、`prompts/list` 返回成功空列表（`resources: []` / `prompts: []`），而非 JSON-RPC `-32601` Method Not Found。 | go-sdk v1.9.1 `mcp.NewServer` 默认注册并返回空集合（`mcpserver.New` 使用 SDK 默认能力，见 `internal/mcpserver/server.go:69-73`）；未暴露任何 Resource/Prompt，实质满足"v1 仅 Tools"。无需修复；若严格对齐技术需求 §7.4 字面表述，可在 README/审计报告说明。验证：`TestMcpToolLoop`。 |
| OBS-002 | MCP `add_endpoint` 传入小写 `method:"post"` 会被 SDK 按工具 JSON Schema 的 `enum`（大写）校验拒绝并返回 `isError:true`，不会走到服务层的大小写规范化；管理端 REST `POST/PUT` 端点接受小写并规范化为大写。 | 与技术需求 §7.3 / 契约 §5 公布的 schema 一致，非缺陷；幂等键仍验证为 `(service_id, upper(method), trim(url))`（`TestEndpointsCRUD`、`TestMcpToolLoop`）。 |
| OBS-003 | MCP 工具结果 `content[0].text` 为简短中文摘要，完整数据（含 `allow_cred_read=true` 时的明文 `value`）位于 `structuredContent`；摘要文本不含凭据明文。 | 符合技术需求 §7.3"content[0].text（简短中文摘要）+ structuredContent（稳定 JSON 结构）"。验证：`TestMcpPlaintextToggle`、`TestNoPlaintextLeakEverywhere`。 |
| OBS-004 | `GET /mcp`（带有效 Token）返回 405 符合契约，但该请求仍会经过 Bearer 鉴权与令牌桶限流，消耗一次配额。 | 影响可忽略；如后续优化可把限流放到方法判断之后。 |
| OBS-005 | `APIVAULT_RATE_LIMIT_RPM` 配置校验范围为 1–1,000,000（超出拒绝启动），该上限未写入 `docs/技术契约.md` 配置表。 | 建议 ops-audit 在 README/部署文档配置表中注明取值范围，或由主管决定是否补入契约。 |

### 1.2 测试侧误报修正记录（透明记录，非产品缺陷）

初轮执行出现的 4 个失败经复核均为测试断言理解偏差，已修正测试代码（未修改任何实现文件），修正后全绿：

1. `TestCredentialsCRUD`：原断言要求所有 `credential.reveal` 审计均为 `status=ok`，但失败 reveal（404）按契约 §2.5 也写审计且 `status=error`（实现正确）。已改为区分成功/失败记录并校验成功记录含 `plaintext_exposed=true`。
2. `TestErrorsAndPaths`：对 `PUT /api/v1/settings` 的非法请求误用了 `POST`，服务端正确返回 405。已修正测试方法为 `PUT`。
3. `TestMcpToolLoop`：MCP `add_endpoint` 幂等测试使用小写 `method:"post"` 被工具 JSON Schema 枚举拒绝（见 OBS-002）。已改为 `POST` + URL 首尾空白验证幂等。
4. `TestMcpPlaintextToggle`：误要求 `content[0].text` 摘要包含凭据明文；契约规定摘要为简短文本、数据在 `structuredContent`（见 OBS-003）。已改为断言 `structuredContent` 含明文且摘要非空。
5. `TestMcpToolLoop`（二轮）：原断言要求 `resources/list` 返回 `-32601`，实际为 SDK 默认空列表（见 OBS-001）。已改为"返回错误或空列表，且不得有任何条目"。

---

## 2. 测试结果（2026-12-20 19:27 全量执行）

执行命令：

```powershell
. 'd:\AI Project\codebuddy\API\.tools\env.ps1'
go build -o bin/apivault.exe ./cmd/apivault
go test ./tests/ -v -count=1 -timeout 600s
```

统计：**25 个顶层用例：24 通过 / 0 失败 / 1 跳过**（基准用例默认跳过，用 `scripts/bench.ps1` 单独运行）；`go vet ./...` 通过；测试结束后无残留 `apivault` 进程与临时目录。

| 用例 | 结果 | 耗时 | 覆盖要点 |
|---|---|---|---|
| `TestSetupFlow` | PASS | 1.68s | 未初始化状态、启动日志 `setup_token`、错误/空 token→403、弱密码→400、正确初始化→200、重复→410、初始化后登录、日志无密码/主密钥 |
| `TestAuthSessionCSRF` | PASS | 1.82s | 未登录→401、伪造 sid→401、错密码→401、登录 Cookie 属性（HttpOnly/SameSite=Strict/Path=/；Max-Age=43200；默认无 Secure；`COOKIE_SECURE=true` 加 Secure）、`/me`、缺/错 `X-Requested-With`→403、异源 Origin→403、同源 Origin→201、改密（旧密码错误、弱新密码、当前会话保留、其他会话失效且旧 Cookie 重放 401、旧密码失效）、登出清 Cookie 且重放 401 |
| `TestLoginRateLimit` | PASS | 1.57s | 失败 4 次后成功登录清零计数（两轮）、连续失败 5 次后第 6 次（含正确密码）→429、会话接口不受影响 |
| `TestLoginRateLimitTrustProxy` | PASS | 1.93s | `TRUST_PROXY=true` 按 `X-Forwarded-For` 首值限速且不同 IP 互不影响；`TRUST_PROXY=false` 时伪造 XFF 不能绕过限速 |
| `TestServicesCRUD` | PASS | 1.82s | 创建/标签 trim+去重保序/空标签 `[]`、重名（大小写/空白）→409、详情、更新整体替换标签、重名更新→409、非法更新→400、列表排序（`updated_at DESC, id DESC`）、q 匹配（名称/notes/website 大小写/docs/标签/端点名/端点 URL）与无结果、tag 精确匹配、q+tag 组合、分页（page/page_size/total/无重复）、rune 边界（100 中文字符、20 标签、50 字符标签允许）、非法分页→400、校验规则、404 |
| `TestEndpointsCRUD` | PASS | 0.66s | 小写 method 规范化、url trim、默认 GET、重复 `(service,method,url)`→409、不同方法/不同服务允许、非法 method/URL/名称→400、服务不存在→404/非数字→400、更新与冲突、详情按 id 升序与计数、删除/重复删除 404 |
| `TestCredentialsCRUD` | PASS | 0.66s | 创建响应无明文/无密文/nonce、脱敏规则（≤8→`****`，9→前3+`****`+后4）、到期判断（3 天 expiring / 60 天不 expiring）、类型/名称/secret 非空/8 KiB 上限（8192 允许、8193 拒绝）/expires_at 非法或过期→400、详情与列表计数及 `expiring`、留空 secret 更新保留原明文、替换明文、清除到期日、失败更新不影响原值、reveal 明文+`Cache-Control: no-store`、删除、审计（reveal `plaintext_exposed=true`、create/update/delete 留痕、无明文） |
| `TestCredentialExpiryNormalization` | PASS | 0.89s | `+08:00` 偏移的 `expires_at` 规范化为 UTC `Z` 且时间点不变、expiring 正确 |
| `TestDeleteCascade` | PASS | 0.67s | 删除服务返回 `{endpoints_deleted:3, credentials_deleted:2}`、端点/凭据随之 404、其他服务不受影响、`service.delete` 审计 |
| `TestTokensFlow` | PASS | 0.70s | 创建 201+`no-store`+仅一次明文（`avt_` 前缀、≥47 字符、prefix=前 8 字符）、默认开关 false、列表无明文/哈希（hex/base64 均不含）、名称校验、PATCH 开关与改名、吊销（`revoked_at`）、重复吊销幂等、吊销后 PATCH→409、吊销后 MCP 立即 401+`WWW-Authenticate: Bearer`、`mcp.auth` 审计（error/空 source_name/无 Token 内容）、日志无明文 |
| `TestAudit` | PASS | 0.64s | 默认分页与 id 倒序、ts RFC3339、request_id 非空、9 类写操作均留痕且来源 `admin/admin`、响应头 `X-Request-Id`(16 hex) 与审计 `request_id` 对应、失败写操作 `status=error`、source_type/source_name/from/to 筛选、非法时间→400、分页与非法分页→400 |
| `TestSettings` | PASS | 0.72s | 默认 14、schema_version=1、app_version 非空、db_path 一致、无密码哈希字段、更新持久化、边界 1/365 合法、0/366/-1/非数字/小数/null/未知字段→400 且不改变原值、到期阈值联动（14→30→1 与 20 天后到期凭据）、`settings.update` 审计、未登录→401 |
| `TestExportImport` | PASS | 0.73s | 不含凭据导出无 ciphertext/nonce/明文、含凭据导出有 base64 ciphertext 与 12 字节 nonce、camelCase 字段、导出无明文；导入全量覆盖（改名/新增/移除/标签端点凭据/expiry）、计数 `{2,2,1}`、导入凭据同主密钥 reveal 还原、Token/会话/审计保留；回滚：schemaVersion=2/0、端点非法、服务名空白、重复服务名、非法 JSON/未知字段均 400 且状态不变（服务集合、expiry、凭据明文均未变）、`data.import` 成功与失败留痕；空数据导入全量清空 |
| `TestErrorsAndPaths` | PASS | 0.70s | JSON `Content-Type` 含 charset=utf-8、17 类非正整数 id→400、12 类不存在→404、截断 JSON/数组/类型错误/未知字段/空体/设置与 Token 未知字段→400、请求体 >1 MiB→400、未知 API 路径 404、SQL 注入类 q 输入参数化且无泄露、特殊字符名称可读写、错误体无 SQL/堆栈 |
| `TestStaticAssetsAndProbes` | PASS | 0.60s | `/` HTML、CSP（default-src/img-src/style-src，无 unsafe-eval）、X-Content-Type-Options/X-Frame-Options/Referrer-Policy、X-Request-Id 16 hex、无外部 http(s) 资源、`/assets/*` 可达且长缓存+正确 Content-Type、SPA 回退 5 条路由、缺失扩展名资源 404、index.html 不长缓存、`/healthz`=ok、`/readyz`=ready、不暴露内部文件 |
| `TestMcpToolLoop` | PASS | 0.76s | go-sdk 客户端 initialize（默认最新无状态协议）、tools/list 恰好 5 个工具（含描述与 inputSchema）、`list_tags` 初始空、`add_service` 创建+幂等（同名/大小写/空白，created=false 不覆盖不新增）、`add_endpoint` 创建+幂等（数字 id、URL 空白）+默认 GET、`search_apis`（keyword/tag/limit/端点 URL/无结果 `[]`）、`get_api`（name trim 大小写不敏感、id 优先、端点升序、未知服务 isError+“未找到”）、非法入参 12 类→isError 且无部分写入、未注册工具→JSON-RPC 错误（-32601 类）、无 Resource/Prompt 条目、2025-11-25 回退会话可用、审计 5 类 `mcp.*` 记录（含 source_name/request_id/error 记录）且无 Token 明文、`last_used_at` 更新 |
| `TestMcpPlaintextToggle` | PASS | 0.70s | 默认 `allow_cred_read=false`：`plaintext_exposed=false`、无 `value`、masked 正确；`search_apis` 不含明文；PATCH 开启后 `value` 为明文且 `plaintext_exposed=true`、masked 保留；关闭后不再返回明文；4 条 `mcp.get_api` 审计、开启读取的记录摘要含 `credential_plaintext_read`、审计/日志无明文 |
| `TestMcpAuthAndOrigin` | PASS | 0.66s | 缺失/非 Bearer/空 Bearer/无效 Token→401+`WWW-Authenticate: Bearer`、有效 initialize 200+`X-Request-Id`、未配置白名单时任何 Origin→403 JSON、Origin 校验先于鉴权、`GET /mcp`→405、`mcp.auth` 审计（error/source_name 空）、审计不含 Token/凭据、吊销后立即 401 |
| `TestMcpOriginAllowlist` | PASS | 0.68s | 白名单（逗号分隔、去空白/尾部斜杠）精确匹配：允许项（含 `/` 变体）200；相似/前缀/不同端口/不同协议 403；无 Origin 放行 |
| `TestMcpRateLimit` | PASS | 0.69s | `RPM=1/Burst=1` 独立实例：第 1 次 200，第 2/3 次 429+数字 `Retry-After`、不同 Token 互不影响、持续超额保持 429 |
| `TestNoPlaintextLeakEverywhere` | PASS | 0.79s | 3 条凭据 + 更新明文 + 管理端 reveal + MCP `allow_cred_read=true` 明文读取后，全文检索：MCP `search_apis` 结果、4 类错误响应（含请求体带明文）、含/不含凭据导出、全量审计接口、服务日志（另查管理员密码/主密钥/会话 sid/Token 明文）、SQLite 主文件与 WAL/SHM 文件——凭据明文 **0 命中** |
| `TestTamperedCiphertext` | PASS | 0.69s | 直接 `UPDATE credentials` 翻转密文/nonce 首字节：reveal→500 `DECRYPTION_FAILED`（不泄露明文/密文/GCM 细节）、服务详情 200 且 masked=`****`、探针正常、MCP `get_api`（开启读取）`plaintext_exposed=false` 且无 value、可继续写操作、失败 reveal 审计 `status=error`、审计/日志无明文 |
| `TestStartupMasterKeyValidation` | PASS | 0.92s | 缺失/空/非法 base64/16 字节/48 字节主密钥均在 15s 内非零退出、输出有错误说明且不打印密钥值；`keygen` 单行合法 base64(32 字节)、两次不同、可用于启动；`version` 输出以 `apivault ` 开头 |
| `TestCrossInstanceImportEncryption` | PASS | 2.23s | 实例 A 导出含密文；同主密钥实例 B 导入后 reveal 还原原明文；不同主密钥实例 C 导入不崩溃、masked=`****`、reveal→500 `DECRYPTION_FAILED`、探针与写操作正常、审计/日志无明文 |
| `TestBackupSubcommand` | PASS | 0.80s | 停服后 `apivault backup --out` 生成有效 SQLite 文件（文件头 `SQLite format 3`）且可查询到服务记录 |
| `TestBenchSearchAndGetAPI` | SKIP | 0.00s | 默认跳过；`RUN_BENCH=1`（`scripts/bench.ps1`）运行基准（见 §5） |

---

## 3. 覆盖矩阵（技术需求 §12.2 / 契约 §8）

| 验收项 | 自动化证据 |
|---|---|
| 日志、审计、JSON 导出、错误响应全文检索凭据明文 0 命中 | `TestNoPlaintextLeakEverywhere`（含数据库文件与 WAL）、`TestCredentialsCRUD`、`TestTokensFlow`、`TestMcpPlaintextToggle` |
| 修改密文/nonce 任一字节后解密失败且不泄露细节 | `TestTamperedCiphertext`（另含 MCP 降级与审计 error） |
| 吊销 Token 后下一次调用立即 401；关闭 `allow_cred_read` 后 `get_api` 不再返回明文 | `TestTokensFlow`、`TestMcpAuthAndOrigin`、`TestMcpPlaintextToggle` |
| 基准数据集（1,000 服务 / 10,000 端点）搜索与 MCP 调用耗时校验 §1.2 | `TestBenchSearchAndGetAPI` + `scripts/bench.ps1`（结果见 §5） |
| 初始化/登录/CSRF/鉴权/改密；服务/端点/凭据 CRUD、唯一冲突、分页筛选、删除级联；reveal 脱敏与审计；Token 增改吊销；导出/导入（含密文跨实例同主密钥可 reveal、错误主密钥不崩溃）；审计筛选 | `TestSetupFlow`、`TestAuthSessionCSRF`、`TestLoginRateLimit*`、`TestServicesCRUD`、`TestEndpointsCRUD`、`TestCredentialsCRUD`、`TestDeleteCascade`、`TestTokensFlow`、`TestAudit`、`TestSettings`、`TestExportImport`、`TestCrossInstanceImportEncryption` |
| MCP：initialize/discover、5 工具、幂等重复调用、未授权 401、限流 429、Origin 拒绝、明文开关与审计断言 | `TestMcpToolLoop`（默认最新协议 + 2025-11-25 回退）、`TestMcpPlaintextToggle`、`TestMcpAuthAndOrigin`、`TestMcpOriginAllowlist`、`TestMcpRateLimit` |
| 参数化非法输入；默认端口可配置等 | `TestErrorsAndPaths`、`TestStaticAssetsAndProbes`、`TestServicesCRUD` 校验规则、`TestEndpointsCRUD`、`TestCredentialsCRUD` |
| 静态首页、CSP/安全头、SPA 回退、探针 | `TestStaticAssetsAndProbes` |
| 主密钥启动校验、keygen/version/backup | `TestStartupMasterKeyValidation`、`TestBackupSubcommand` |

---

## 4. 安全专项结论摘要

- **凭据明文**：加密落库（DB/WAL 无明文）、默认脱敏、MCP 明文仅 `allow_cred_read=true` 时出现在 `structuredContent`、reveal 带 `Cache-Control: no-store`、日志/审计/导出/错误响应 0 命中——符合 §10。
- **鉴权与 CSRF**：管理端未登录 401、CSRF 精确校验 `X-Requested-With` 与同源 `Origin`；MCP Bearer 缺失/格式错/无效/吊销均 401 + `WWW-Authenticate: Bearer`；Origin 白名单默认拒绝。
- **限流**：登录按 IP（支持/不信任代理两种模式）15 分钟 5 次后 429 且成功登录清零；MCP 按 Token 令牌桶 429 + `Retry-After`，不波及其他 Token。
- **错误处理**：所有错误响应为统一 `{"error":{"code","message"}}`；全局断言不含 `goroutine`/`panic`/`sqlite`/`SELECT ` 等内部细节；非业务错误不暴露。
- **导入事务**：schemaVersion 非法、条目非法、重复名称、非法 JSON 均整批回滚（服务集合、设置、凭据明文经复验未变）。
- **主密钥**：缺失/非法/长度错误拒绝启动且不打印密钥；密钥不落日志、导出、审计。

---

## 5. 基准测试结论（2026-12-20，`scripts/bench.ps1`）

运行方式：

```powershell
# 默认规模：1000 服务 / 每服务 10 端点 = 10000 端点，迭代 50 次
.\scripts\bench.ps1
# 小规模快速验证
.\scripts\bench.ps1 -Services 200 -EndpointsPerService 10 -Iter 20
```

实测（**实际规模 1,000 服务 / 10,000 端点**，4 并发通过管理 API 造数据 4.9s，本机 Windows 与并行开发任务同时运行）：

| 指标 | p50 | p95 | max | 需求目标（§1.2） | 测试断言上限 | 结论 |
|---|---|---|---|---|---|---|
| 管理端 `GET /api/v1/services?q=服务名` | 20.5 ms | **25.0 ms** | 27.0 ms | 本地 p95 < 100 ms | 200 ms | 达标 |
| 管理端 `GET /api/v1/services?q=bench`（宽匹配，total=1000） | 4.0 ms | 6.5 ms | 7.0 ms | — | 200 ms | 达标 |
| 管理端 `GET /api/v1/services?tag=支付` | 2.5 ms | 3.9 ms | 5.0 ms | — | 200 ms | 达标 |
| MCP `search_apis`（SDK 客户端） | 19.3 ms | **22.5 ms** | 23.7 ms | 本地 p95 < 200 ms | 200 ms | 达标 |
| MCP `get_api`（按 id，每服务 10 端点） | 1.1 ms | **1.8 ms** | 2.1 ms | 本地 p95 < 200 ms | 500 ms | 达标 |
| MCP `get_api`（按名称，大小写不敏感） | 1.0 ms | 1.5 ms | 2.0 ms | — | — | 达标 |

> 另一轮同等规模执行（机器较空闲时）结果更优：HTTP q=服务名 p95 13.5 ms、MCP `search_apis` p95 13.0 ms、`get_api` p95 1.5 ms。两轮均满足 §1.2 指标。

---

## 6. 测试资产清单

| 文件 | 说明 |
|---|---|
| `tests/helpers_test.go` | 项目根定位、`go build` 构建二进制（可 `APIVAULT_TEST_BIN` 覆盖）、进程启动/就绪等待/日志抓取/清理（Windows `taskkill /T /F` + 临时目录重试删除）、HttpOnly Cookie Jar 客户端（自动 `X-Requested-With`/JSON/原始请求体）、断言工具（统一错误体、明文泄露扫描、内部细节泄露扫描）、领域辅助函数 |
| `tests/e2e_test.go` | 管理端主流程、鉴权会话、CSRF、登录限速、服务/端点/凭据/删除级联、Token、审计、设置、导入导出、错误与路径校验、静态资源与探针 |
| `tests/mcp_test.go` | go-sdk MCP 客户端夹具、工具闭环、幂等、明文开关、401/Origin/405/429、审计 |
| `tests/security_test.go` | 明文全量检索、篡改密文/nonce、主密钥启动校验+keygen/version、跨实例导入加密、backup 子命令 |
| `tests/bench_test.go` | 可选基准测试（`RUN_BENCH=1`，默认跳过） |
| `scripts/run-tests.ps1` | 一键构建并运行 `go test ./tests/ -v -timeout 600s`（支持 `-Run` 过滤） |
| `scripts/bench.ps1` | 一键运行基准测试（可调 `-Services/-EndpointsPerService/-Concurrency/-Iter/-DataDir`） |

---

## 7. 已知限制与未自动化项

- 本机无 gcc，未执行 `go test -race`；并发正确性依据 CI（Linux）与本次并发基准/多会话用例间接验证。
- Linux amd64/arm64 构建与运行、Docker 镜像、systemd/反代部署不在本机自动化范围（见 ops-audit 交付物与 CI）。
- 真实第三方 MCP 客户端（Claude Desktop/Code、Cursor）人工验收未在本机执行；已用官方 go-sdk 客户端覆盖默认最新协议（2026-07-28 无状态）与 2025-11-25 回退协商。
- 前端 5 页面在 360px/桌面宽度的人工走查为 UI 验收项；本套件验证了内嵌产物（`index.html` 引用的 `/assets/*` JS/CSS）可达、缓存头、CSP 与 SPA 回退。
- 会话 12h 绝对过期 / 2h 空闲过期、登录限速 15 分钟窗口自然恢复需时间推进，由 core-dev 包内单元测试覆盖（本套件覆盖改密踢出、登出、伪造/重放、限速锁定与清零）。

---

## 8. 复测结论与需要主管动作

- **复测结论**：2026-12-20 对当前工作区实现全量执行通过（24 通过 / 0 失败 / 1 跳过；基准全规模达标）。无 S1–S4 缺陷需要派单，无待销项。
- **需要主管动作 / 建议**：
  1. 无阻塞项。
  2. 建议将 OBS-005（`APIVAULT_RATE_LIMIT_RPM` 合法范围 1–1,000,000）同步到 README/配置表（ops-audit）或契约。
  3. 若其他线在复测后继续修改 `internal/`、`cmd/`、`internal/web/dist/`，建议在集成快照冻结后重跑 `scripts/run-tests.ps1` 与 `scripts/bench.ps1` 作为发布门禁证据。

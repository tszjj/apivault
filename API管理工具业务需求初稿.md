# API 资产管理工具 · 业务需求（v0.3 定稿方向）

> 版本：v0.3（按 2026-12-20 需求方明确指示重写）
> 定位：**纯 API 资产管理**，轻量级开源项目（GitHub），不做调试器
> 三大核心：① 轻量数据库、Windows/Linux 云服务器可部署 ② 对外提供 Agent 可用的 MCP 增加/查询接口 ③ 超管增删改查页面

---

## 1. 一句话定位

**一个单文件即可跑起来的 API 资产台账：超管用网页管理，AI Agent 通过 MCP 登记和查询，数据落在一个轻量 SQLite 文件里。**

### 1.1 与同类项目的差异（沿用 v0.2 调查结论）

- 调试客户端（Bruno 48.9k★ / Hoppscotch 81.2k★ / Yaak 19.7k★，均 MIT，2026-12-20 核实）：本项目**不做调试**，避开饱和赛道；
- LLM 网关（New API 53.8k★ 等）：不做代理/分发，不进入；
- 监控（Uptime Kuma 95.7k★）：不做；
- Key 签发平台（Unkey 等）：方向相反，它们管"发出的 Key"，本项目管"持有的 API 资产"；
- **本项目独特点（定性判断）**：资产台账 + 原生 MCP 接口。让 Agent 成为登记员和查询员——"帮我把这个 API 记下来""我有哪些图像类 API？Key 是什么？"——这是现有调试客户端和网关都不覆盖的场景。

---

## 2. 核心一：轻量化存储与跨平台部署

### 2.1 数据库

- **SQLite 单文件**，零外部数据库依赖，零安装；
- 驱动必须选**纯实现、无 CGO** 方案（如 Go 的 modernc.org/sqlite，或 Node 的内置 node:sqlite），保证 Windows/Linux 交叉编译无障碍；
- 开启 WAL 模式，支持管理页面与 MCP 接口并发读写；
- 数据库文件路径可配置；备份 = 复制单个文件，另提供 JSON 全量导出/导入；
- 启动自动建表与版本迁移，升级不丢数据。

### 2.2 部署形态（Windows / Linux 云服务器）

| 形态 | 说明 | 优先级 |
|---|---|---|
| 单可执行文件 | 前端静态资源内嵌，Windows（exe）与 Linux（amd64/arm64）各一个二进制，下载即跑 | P0 |
| Windows 服务化 | 提供注册为 Windows 服务的说明或内置命令（如借助系统服务管理器），开机自启 | P1 |
| Linux systemd | 提供 unit 文件示例 | P0（文档） |
| Docker 镜像 | 发布到 GHCR，docker-compose 一键起 | P0 |

- 配置全部走环境变量或同目录配置文件（端口、数据目录、主密钥、管理员初始密码）；
- 首次启动引导设置超管密码；
- 资源目标（开发时验证）：空闲内存 < 100MB，二进制 < 30MB；
- 公网部署建议反代 HTTPS（文档给 Caddy/Nginx 示例），程序自身 HTTP 即可。

---

## 3. 核心二：MCP 接口（Agent 增加与查询）

### 3.1 协议与传输（已按 2026-12-20 时点核实）

- 实现 **MCP 官方协议**，远程传输采用 **Streamable HTTP**（官方规范 2026-07-28 版已转向无状态核心，天然适合云服务器部署）；
- 兼容主流客户端：Claude Desktop/Code、Cursor、Copilot、千问等支持 MCP 的 Agent；
- 可选提供 **stdio 模式**（同一二进制加子命令），供本地 Agent 直连（P1）；
- 优先使用官方 SDK（TypeScript/Python/Go 均有官方或社区 SDK；⚠️ Go 官方 SDK 维护状态未核实，选型时确认）。

### 3.2 工具集（v1 共 5 个，宁少勿滥）

| 工具名 | 作用 | 关键参数 |
|---|---|---|
| `search_apis` | 按关键词/标签/服务名搜索资产 | keyword、tag、limit（默认 20） |
| `get_api` | 取单条资产完整信息（含端点列表） | id 或 服务名 |
| `add_service` | 登记一个服务（名称、官网、文档链接、备注、标签） | name 必填，其余可选 |
| `add_endpoint` | 在指定服务下登记端点（名称、方法、URL、备注） | service、name、method、url |
| `list_tags` | 列出全部标签及数量，帮 Agent 了解库内结构 | 无 |

约定：

- **写入幂等**：同名服务/同服务同 URL+方法的端点重复添加时返回已存在记录并提示，不产生重复数据；
- **删除/修改不开放给 MCP**（v1 只增与查，破坏性操作仅限超管页面）；
- 工具描述写清楚字段含义与示例，让 Agent 无需额外提示即可正确调用；
- 返回结构化 JSON + 简短人类可读摘要。

### 3.3 凭据经 MCP 的边界（安全默认）

- 查询结果**默认脱敏**（`sk-****abcd`），不返回明文；
- 是否允许 Agent 登记凭据、是否允许取明文，由超管在设置页按 Token 粒度开关，**默认均关闭**；
- 开启明文返回的 Token 单独标记，页面显著提示风险。

### 3.4 MCP 鉴权

- 每个接入方一个 **Bearer Token**（超管页面生成/吊销，可命名备注"给某某 Agent 用"）；
- Token 只存哈希；请求限速；调用记录写审计（时间、Token 名、工具名、参数摘要，不落凭据明文）；
- v1 不做 OAuth 2.1 完整授权流程（规范支持，留作 v2；个人工具 Bearer Token 足够）。

---

## 4. 核心三：超管管理页面

### 4.1 角色

- v1 仅一个角色：**超管**（单账号密码登录，会话管理，登录失败限速）；
- 不做多用户/RBAC（明确出范围）。

### 4.2 页面清单（5 个页面）

| 页面 | 功能 |
|---|---|
| 资产列表 | 服务卡片/表格视图，全文搜索、标签筛选；展开看端点；新增/编辑/删除（删除需二次确认，服务删除连带端点提示影响面） |
| 资产详情/编辑 | 服务字段 + 端点子表的增删改；凭据区默认脱敏，点击显示/复制明文 |
| Token 管理 | 生成/吊销 MCP Token，设置每个 Token 的凭据读写开关，查看调用记录 |
| 审计日志 | 页面操作与 MCP 调用统一流水，按时间/来源筛选 |
| 设置 | 修改密码、数据导出/导入（JSON）、数据库文件位置显示、到期提醒阈值 |

### 4.3 资产数据模型

```
Service：id、名称(唯一)、官网、控制台链接、文档链接、备注、标签[]、创建/更新时间
Endpoint：id、service_id、名称、方法、URL、参数说明(文本)、备注
Credential：id、service_id、类型(Key/Bearer/Basic)、名称、密文、可选到期日、备注
McpToken：id、名称、哈希、凭据读开关、凭据写开关、创建时间、最后使用时间
AuditLog：id、时间、来源(页面/Token名)、动作、对象、摘要
```

- 凭据 AES-256-GCM 加密落库，主密钥环境变量注入、不入库；
- 到期日临近的凭据在列表高亮（不做外部推送）；
- 中文界面，响应式（手机能应急查 Key）。

---

## 5. 明确不做清单

调试器/请求重放、网关/代理/Mock、监控告警、用量费用报表、多用户与 RBAC、OAuth 授权流程、MCP 删改工具、OpenAPI/Postman 导入（v2 候选）、GraphQL/gRPC 资产类型（v1 只登记 REST 类，字段通用其实不限）。

---

## 6. 里程碑

| 阶段 | 范围 | 验收 |
|---|---|---|
| M1 | SQLite 存储 + 超管页面（列表/编辑/凭据）+ Windows/Linux 单文件跑通 | 双平台各部署一次，迁入自己在用的 API |
| M2 | MCP Streamable HTTP + 5 工具 + Token 管理 + 审计 | 在 Claude/Cursor 等任一 MCP 客户端完成"登记→搜索→取详情"闭环 |
| M3 | 开源发布：中英 README、部署文档（含 Windows 服务化）、Docker/GHCR、v0.1.0 | 陌生人 10 分钟跑起来并接上自己的 Agent |

---

## 7. 技术选型建议（待确认）

- **方案 A（推荐）**：Go 单二进制 + modernc.org/sqlite（纯 Go 无 CGO）+ 内嵌前端；跨平台交叉编译一条命令出 Windows/Linux 包，最贴合"轻量"；MCP 用官方 Go SDK（⚠️维护状态选型时核实，备选社区成熟实现）；
- **方案 B**：Node.js + 内置 node:sqlite + 官方 TypeScript SDK（MCP 生态最成熟）；跨平台靠 Node 运行时或打包器，部署略重于 A；
- 前端：轻组件库即可，5 个页面不引重型后台框架。

---

## 8. 待确认（2 个）

1. 技术栈：A（Go，部署最轻）还是 B（Node，MCP SDK 最成熟）？
2. 凭据是否纳入 v1？（本文按"纳入但默认对 Agent 关闭"编写；若 v1 先不管 Key，可再砍掉加密与凭据页，进一步减重）

---

## Sources

- [MCP Streamable HTTP 官方规范（2026-07-28 版）](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
- [MCP 2026-07-28 规范发布报道（IT之家，2026-07-29）](https://m.ithome.com/html/983102.htm)
- [MCP TypeScript SDK（npm，2026-10-24）](https://www.npmjs.com/package/@modelcontextprotocol/sdk/v/1.32.0)
- [MCP 2026 Roadmap: Stateless Transport, Auth & Agents（Ginger Labs，2026-06-23）](https://gingerlabs.ai/blog/mcp-2026-roadmap-stateless-transport-agent-communication-enterprise-authentication)
- [Understanding MCP Server Transports（DEV，2026-10-05）](https://dev.to/zoricic/understanding-mcp-server-transports-stdio-sse-and-http-streamable-5b1p)
- 竞品星数与许可证：v0.2 调查（2026-12-20 GitHub 仓库/API 核实），见上一节引用

*协议版本与 SDK 状态会随时间演进，开发启动时以官方文档为准复核。*

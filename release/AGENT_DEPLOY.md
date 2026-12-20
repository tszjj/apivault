# AGENT_DEPLOY — 云端 agent 自动部署规范

> 本文件面向执行自动部署的 agent（如云服务器上的运维 agent / LLM agent）。
> 目标：拿到本发行包后，无需人工交互即可完成安装、自检与失败回滚。
> 包内其余文档：`README.txt`（快速说明）、`deploy/`（systemd 单元与反代配置）。

## 1. 包结构

```
apivault-v<版本>-release/
├── apivault-linux-amd64        # Linux x64 二进制（CGO_ENABLED=0，内嵌前端）
├── apivault-linux-arm64        # Linux arm64 二进制
├── apivault-windows-amd64.exe  # Windows x64 二进制（仅参考，服务器部署不使用）
├── SHA256SUMS.txt              # 全部二进制的 SHA-256（sha256sum 兼容格式）
├── VERSION                     # 版本号（一行，如 0.1.0）
├── agent-deploy.json           # 机器可读部署清单（本节的超集，含真实校验和）
├── install.sh                  # 幂等安装器（本文件 §3）
├── uninstall.sh                # 卸载器
├── deploy/apivault.service     # systemd 单元（进程加固）
├── deploy/Caddyfile            # Caddy TLS 反代示例
├── deploy/nginx.conf           # Nginx TLS 反代示例
└── AGENT_DEPLOY.md             # 本文件
```

优先以 `agent-deploy.json` 为准驱动部署步骤；本文件是同一流程的人类可读版本。

## 2. agent-deploy.json 模式

```json
{
  "package": "apivault",
  "version": "<版本>",
  "generated_at": "<UTC 时间>",
  "artifacts": [
    { "name": "apivault-linux-amd64", "sha256": "<64 位十六进制>",
      "target_path": "/usr/local/bin/apivault" },
    { "name": "apivault-linux-arm64", "sha256": "…", "target_path": "/usr/local/bin/apivault" }
  ],
  "service": { "type": "systemd", "name": "apivault" },
  "install": {
    "command": "sudo bash install.sh",
    "flags": {
      "--listen": "监听地址，默认 127.0.0.1:8080",
      "--data-dir": "数据目录，默认 /var/lib/apivault",
      "--cookie-secure": "经 HTTPS 反代时必加",
      "--trust-proxy": "经反代且透传 X-Forwarded-Proto 时必加",
      "--mcp-origin": "允许的 MCP Origin（可重复）",
      "--admin-password": "首次初始化的管理员密码（可选；初始化后建议从 env 移除）",
      "--no-start": "只安装不启动"
    },
    "non_interactive": true,
    "idempotent": true,
    "auto_rollback": true
  },
  "probes": {
    "healthz": "http://127.0.0.1:<port>/healthz   期望 HTTP 200",
    "readyz":  "http://127.0.0.1:<port>/readyz    期望 HTTP 200",
    "timeout_seconds": 60
  },
  "uninstall": "sudo bash uninstall.sh [--purge]"
}
```

## 3. 部署流程（agent 应按此顺序执行）

1. **上传/解包**：将 `apivault-v*-release.tar.gz` 上传至服务器任意临时目录，
   `tar xzf apivault-v*.tar.gz && cd apivault-v*-release/`。
2. **前置检查**（任一不满足即中止并报告，不改动系统）：
   - `id -u` == 0（或所有命令加 sudo）；
   - `command -v systemctl` 成功（仅支持 systemd 发行版）；
   - `uname -m` ∈ {x86_64, aarch64}；
   - 磁盘剩余空间 ≥ 200 MB；目标端口未被占用（如需）。
3. **执行安装**：
   ```bash
   sudo bash install.sh --listen 127.0.0.1:8080 --cookie-secure --trust-proxy
   ```
   - 公网直连（不经反代）时省略两个开关，并确认防火墙仅放行必要端口。
   - 经反代时：同时部署 `deploy/Caddyfile` 或 `deploy/nginx.conf`，确认反代透传
     `X-Forwarded-Proto`（缺失会导致 https 页面写请求 403）。
4. **验证安装器退出码**：
   - `0` 且输出包含「健康自检通过」→ 成功，进入 §5。
   - 非 `0` → 安装器已自动回滚（保留上一版二进制与全部数据/配置），收集
     `journalctl -u apivault -n 100 --no-pager` 输出后报告失败原因。
5. **独立复核**（安装器自检之外，agent 再验证一次）：
   ```bash
   systemctl is-active apivault                     # 期望 active
   curl -fsS http://127.0.0.1:<port>/healthz        # 期望 200
   curl -fsS http://127.0.0.1:<port>/readyz         # 期望 200
   /usr/local/bin/apivault version                  # 与 VERSION 文件一致
   ```
6. **交付摘要**：向调用方报告 —— 版本号、监听地址、数据目录、
   环境文件路径、首次初始化入口（Web 控制台）、MCP 端点（`/mcp`，Bearer Token 鉴权），
   以及 **主密钥已生成于 `/etc/apivault/apivault.env`、必须提醒使用者离线备份**。

## 4. 幂等与回滚语义（install.sh 内置，agent 无需重复实现）

| 场景 | 行为 |
|---|---|
| 首次安装 | 创建 `apivault` 系统账号（0750 数据目录）、`keygen` 生成主密钥写入 env 文件（0600）、安装单元并启动 |
| 重复执行 | 账号/目录/env 文件与主密钥原样保留；仅替换二进制与 systemd 单元 |
| 升级 | 服务在运行时先 `apivault backup --out <data>/backups/pre-upgrade-*.db` 在线备份；旧二进制保留为 `/usr/local/bin/apivault.prev` |
| 健康自检失败 | 自动恢复 `.prev` 二进制并重启；数据与配置零改动；退出码 1 |
| 卸载 | `uninstall.sh` 保留数据与密钥；`--purge` 连数据一起删除（危险，需显式指定） |

## 5. 已知边界（agent 应向使用者转述）

- 本安装器仅覆盖 Linux + systemd；Docker 部署请用镜像 `ghcr.io/tszjj/apivault` 与
  仓库根目录 `docker-compose.yml`；Windows 服务化为 P1 规划，未实现。
- `install.sh` 的 systemd 单元已做进程加固（ProtectSystem=strict 等），
  修改监听地址/数据目录后需同步修改单元内 `ReadWritePaths`。
- 未认证请求限速与审计采样已内置；如经反代仍遭分布式暴力尝试，建议在反代层再加 IP 限速。
- 主密钥丢失 = 加密凭据全部不可恢复；泄露 = 等同凭据泄露。永远不要把
  `APIVAULT_MASTER_KEY` 写进仓库、镜像、compose 文件或日志。

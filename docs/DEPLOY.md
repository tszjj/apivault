# API Vault 部署指南

> 适用版本：v0.1.x（v1）。程序为单个 Go 二进制（内嵌前端与迁移脚本），运行时只依赖一个可写的 SQLite 数据目录；没有外部数据库、没有 Node、没有其他常驻服务。
> 程序**只提供 HTTP**，任何公网/团队访问都应经 Caddy 或 Nginx 终止 TLS。

## 目录

- [1. 部署前检查清单](#1-部署前检查清单)
- [2. 安装包与目录规划](#2-安装包与目录规划)
- [3. Linux 部署（systemd）](#3-linux-部署systemd)
- [4. Windows 部署（服务化）](#4-windows-部署服务化)
- [5. Docker / Docker Compose](#5-docker--docker-compose)
- [6. TLS 反向代理（Caddy / Nginx）](#6-tls-反向代理caddy--nginx)
- [7. 首次初始化与 MCP 接入](#7-首次初始化与-mcp-接入)
- [8. 主密钥管理](#8-主密钥管理)
- [9. 备份与恢复](#9-备份与恢复)
- [10. 升级](#10-升级)
- [11. 日志与探针](#11-日志与探针)
- [12. 常见问题（FAQ）](#12-常见问题faq)
- [13. 安全检查清单](#13-安全检查清单)

---

## 1. 部署前检查清单

- [ ] 已用 `apivault keygen` 生成主密钥，并离线备份到密码管理器/密钥库（**唯一不可再生资产**）。
- [ ] 确定 数据目录（Linux 推荐 `/var/lib/apivault`，Windows 推荐 `C:\ProgramData\apivault`）与监听地址（默认 `127.0.0.1:8080`）。
- [ ] 公网/团队访问已准备域名与 TLS 证书（Caddy 自动申请或 Nginx + 已有证书）。
- [ ] 反代场景已规划设置 `APIVAULT_COOKIE_SECURE=true`、`APIVAULT_TRUST_PROXY=true`，**并确认反代透传 `X-Forwarded-Proto`**（缺失会导致 https 页面写请求 403）。
- [ ] 已确认没有把主密钥写入仓库、镜像、`docker-compose.yml` 文件或备份脚本明文参数中。
- [ ] 数据目录与备份仅服务账号可读（SQLite 文件含加密凭据；主密钥丢失/泄露的影响级别等同于凭据本身）。

## 2. 安装包与目录规划

| 产物 | 平台 |
|---|---|
| `apivault-windows-amd64.exe` | Windows x64 |
| `apivault-linux-amd64` | Linux x64 |
| `apivault-linux-arm64` | Linux arm64 |
| `SHA256SUMS.txt` | 校验和（`sha256sum -c` 或 PowerShell `Get-FileHash` 对照） |

建议目录布局：

| 用途 | Linux | Windows |
|---|---|---|
| 可执行文件 | `/usr/local/bin/apivault` | `C:\apivault\apivault.exe` |
| 数据目录（SQLite + 备份） | `/var/lib/apivault`（`apivault:apivault`，`0750`） | `C:\ProgramData\apivault`（仅服务账号与 Administrators） |
| 环境/配置文件 | `/etc/apivault/apivault.env`（`0600`，root） | `C:\apivault\config.json`（NTFS 仅 SYSTEM/Administrators 可读） |
| 反向代理 | `/etc/caddy/Caddyfile` 或 `/etc/nginx/conf.d/apivault.conf` | 视反代所在主机而定 |

**子命令一览**：`apivault serve`（默认）、`apivault keygen`、`apivault version`、`apivault backup --out <path>`。`mcp-stdio` 与 `service install|...` 为 P1 规划，v1 未实现。

**`config.json` 读取位置**：与可执行文件同目录（不是当前工作目录）。优先级为 环境变量 > `config.json` > 默认值。全部配置项均支持环境变量与 `config.json`（键名为去掉 `APIVAULT_` 前缀的小写形式）：`listen_addr`、`data_dir`、`db_path`、`master_key`、`cookie_secure`、`allowed_mcp_origins`、`rate_limit_rpm`、`rate_limit_burst`、`unauth_rate_limit_rpm`、`unauth_rate_limit_burst`、`expiry_warn_days`、`admin_initial_password`、`trust_proxy`、`log_level`、`read_pool_size`。

> 未认证限速的两个配置项 `APIVAULT_UNAUTH_RATE_LIMIT_RPM` / `APIVAULT_UNAUTH_RATE_LIMIT_BURST`（`config.json` 键：`unauth_rate_limit_rpm` / `unauth_rate_limit_burst`）环境变量与 `config.json` 均可配置，默认 `0`，即沿用 `APIVAULT_RATE_LIMIT_RPM` / `APIVAULT_RATE_LIMIT_BURST`。

### 2.1 发行包与 agent 自动部署

GitHub Release 除裸二进制外还提供自包含部署包：

| 产物 | 用途 |
|---|---|
| `apivault-<版本>-release.tar.gz` | 云服务器部署包（推荐）：三平台二进制 + `install.sh`/`uninstall.sh` + systemd 单元 + 反代配置 + `SHA256SUMS.txt` + `VERSION` + `agent-deploy.json`（机器可读部署清单）+ `AGENT_DEPLOY.md`（agent 操作规范） |
| `apivault-<版本>-release.zip` | 同目录的 zip（Windows 友好） |

本地打包：`powershell ./scripts/package-release.ps1 -Version v<版本>`（三平台交叉编译；CI 打 tag 时自动执行并随 Release 发布）。

云端部署（agent 或人工等价执行，约 1 分钟）：

```bash
sha256sum apivault-<版本>-release.tar.gz          # 与 Release 页校验和对照
tar xzf apivault-<版本>-release.tar.gz && cd apivault-<版本>-release
sudo bash install.sh --listen 127.0.0.1:8080      # 经 HTTPS 反代时加 --cookie-secure --trust-proxy
```

`install.sh` 行为要点（非交互、幂等、失败自动回滚）：

- 校验所选架构二进制的 SHA-256 后再安装；仅支持 systemd 发行版（x86_64 / aarch64）。
- 首次安装：创建 `apivault` 系统账号与 0750 数据目录，`apivault keygen` 生成主密钥写入 `/etc/apivault/apivault.env`（0600），安装并启动 systemd 单元（进程加固），轮询 `/healthz` + `/readyz`（60 s 超时）后输出摘要。
- 升级（重复执行）：数据目录、环境文件与主密钥原样保留；服务运行中先 `apivault backup` 在线备份到 `<数据目录>/backups/pre-upgrade-*.db`；旧二进制保留为 `/usr/local/bin/apivault.prev`。
- 健康自检失败：自动恢复上一版二进制并重启，打印最近 30 行 `journalctl`，退出码 1；数据与配置零改动。
- 可选参数：`--data-dir`、`--mcp-origin <url>`（可重复）、`--admin-password`（仅首次初始化）、`--no-start`。
- 卸载：`sudo bash uninstall.sh`（保留数据与密钥；`--purge` 连数据一起删除，不可恢复）。

面向部署 agent 的完整流程、前置检查清单与复核步骤见包内 `AGENT_DEPLOY.md` 与 `agent-deploy.json`。

## 3. Linux 部署（systemd）

### 3.1 安装

```bash
# 1) 校验并安装二进制
sha256sum -c SHA256SUMS.txt          # 在下载目录执行，确认 apivault-linux-amd64: OK
sudo install -m 0755 apivault-linux-amd64 /usr/local/bin/apivault
apivault version

# 2) 创建服务账号与目录（数据目录权限 0750，新建文件由 UMask=0077 约束为 0600）
sudo useradd --system --home-dir /var/lib/apivault --shell /usr/sbin/nologin apivault
sudo install -d -o apivault -g apivault -m 0750 /var/lib/apivault
sudo install -d -o root -g apivault -m 0750 /etc/apivault

# 3) 生成主密钥（输出一行 base64，妥善保存）
apivault keygen

# 4) 写入环境文件（仅 root 可读写）
sudo install -m 0600 -o root -g root /dev/null /etc/apivault/apivault.env
sudo tee /etc/apivault/apivault.env >/dev/null <<'EOF'
APIVAULT_MASTER_KEY=<替换为 keygen 输出>
APIVAULT_DATA_DIR=/var/lib/apivault
APIVAULT_LISTEN_ADDR=127.0.0.1:8080
APIVAULT_COOKIE_SECURE=true
APIVAULT_TRUST_PROXY=true
APIVAULT_LOG_LEVEL=info
EOF

# 5) 安装并启动 systemd 单元
sudo install -m 0644 deploy/apivault.service /etc/systemd/system/apivault.service
sudo systemctl daemon-reload
sudo systemctl enable --now apivault
sudo systemctl status apivault --no-pager
journalctl -u apivault -f
```

首次启动且未设置 `APIVAULT_ADMIN_INITIAL_PASSWORD` 时，日志中会出现 `setup_token=...`（在完成初始化之前，每次启动都会为本次进程生成并输出一个新的 token，进程退出即失效；初始化完成后不再输出），用它打开页面完成初始化（见 [§7](#7-首次初始化与-mcp-接入)）。

`deploy/apivault.service` 要点：

| 指令 | 作用 |
|---|---|
| `EnvironmentFile=/etc/apivault/apivault.env` | 注入主密钥等配置，不进入命令行（`ps` 不可见） |
| `User=apivault` / `Group=apivault` | 非 root 运行 |
| `Restart=on-failure`、`RestartSec=3` | 异常退出自动拉起（正常 SIGTERM 停止不重启） |
| `ProtectSystem=strict` + `ReadWritePaths=/var/lib/apivault` | 整个文件系统只读，仅数据目录可写（如改变数据目录，请同步修改 `ReadWritePaths`） |
| `NoNewPrivileges=true`、`CapabilityBoundingSet=`、`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` 等 | 降权与攻击面收敛 |
| `UMask=0077` | 新建数据库、`-wal`、`-shm`、备份文件默认 0600 |
| `KillSignal=SIGTERM`、`TimeoutStopSec=20` | 优雅关闭：程序最多等待 15 s 处理进行中请求后关闭数据库 |

> 语法离线检查：`systemd-analyze verify deploy/apivault.service`（部分发行版的该命令对 `Documentation=` URL 等有提示，不影响运行）。

### 3.2 防火墙与监听

- `APIVAULT_LISTEN_ADDR=127.0.0.1:8080` 时只需放行反代端口（`80`/`443`）。
- 若不经反代直接监听局域网（不推荐，明文 HTTP）：`APIVAULT_LISTEN_ADDR=0.0.0.0:8080`，并放行 `8080`；此时 `APIVAULT_COOKIE_SECURE=false`、`APIVAULT_TRUST_PROXY=false`。

### 3.3 验证

```bash
curl -fsS http://127.0.0.1:8080/healthz            # 输出 ok
curl -fsS http://127.0.0.1:8080/readyz             # 输出 {"status":"ready"}
```

## 4. Windows 部署（服务化）

### 4.1 准备

```powershell
# 校验
(Get-FileHash .\apivault-windows-amd64.exe -Algorithm SHA256).Hash
# 与 SHA256SUMS.txt 中 apivault-windows-amd64.exe 一行对照

# 安装目录
New-Item -ItemType Directory -Force C:\apivault, C:\ProgramData\apivault | Out-Null
Copy-Item .\apivault-windows-amd64.exe C:\apivault\apivault.exe
C:\apivault\apivault.exe version
```

配置写在 `C:\apivault\config.json`（与 `apivault.exe` 同目录，优先级低于环境变量）：

```json
{
  "listen_addr": "127.0.0.1:8080",
  "data_dir": "C:\\ProgramData\\apivault",
  "cookie_secure": true,
  "trust_proxy": true,
  "log_level": "info"
}
```

`config.json` 若包含 `master_key` 请限制 NTFS 权限（见 4.3）。首次初始化可直接在控制台运行一次（带上主密钥环境变量）完成：

```powershell
$env:APIVAULT_MASTER_KEY = "<keygen 输出>"
C:\apivault\apivault.exe keygen          # 若尚未生成
C:\apivault\apivault.exe serve           # 看到 setup_token 后浏览器打开 http://127.0.0.1:8080
```

### 4.2 `sc.exe` 服务注册（模板）

```powershell
# 以管理员身份运行 PowerShell
sc.exe create apivault binPath= "\"C:\apivault\apivault.exe\" serve" start= auto DisplayName= "API Vault"
sc.exe description apivault "API Vault - API asset management server"
sc.exe start apivault
sc.exe query apivault
# 卸载：
sc.exe stop apivault
sc.exe delete apivault
```

> **重要说明（v1 限制）**：`sc.exe` 只能注册服务，无法向进程注入环境变量；而普通控制台程序不是服务控制管理器（SCM）感知程序，v1 二进制未实现 SCM 回调（`service install|start|stop|uninstall` 子命令为 P1 规划）。直接用 `sc.exe` 启动时，SCM 会等待服务回报 `SERVICE_RUNNING` 超时并报 **`Error 1053: The service did not respond to the start or control request in a timely fashion`**，随后进程被终止。
> 因此 v1 上 `sc.exe create` 仅作为"登记 + 等价命令"参考；要让服务真正稳定运行，请使用下面的 **NSSM / WinSW 包装** 或 **任务计划程序**。P1 的 `apivault service install` 落地后，`sc.exe` 注册方式即可直接使用。

### 4.3 推荐方案 A：NSSM 包装（v1 可用）

```powershell
# 下载 NSSM（https://nssm.cc/）并放到 C:\nssm\nssm.exe
C:\nssm\nssm.exe install apivault C:\apivault\apivault.exe serve
C:\nssm\nssm.exe set apivault AppDirectory C:\apivault
C:\nssm\nssm.exe set apivault AppEnvironmentExtra "APIVAULT_MASTER_KEY=<keygen 输出>" "APIVAULT_DATA_DIR=C:\ProgramData\apivault"
C:\nssm\nssm.exe set apivault AppStdout C:\apivault\logs\apivault.log
C:\nssm\nssm.exe set apivault AppStderr C:\apivault\logs\apivault.log
C:\nssm\nssm.exe set apivault AppRotateFiles 1
C:\nssm\nssm.exe set apivault AppRotateBytes 10485760
C:\nssm\nssm.exe set apivault Start SERVICE_AUTO_START
C:\nssm\nssm.exe set apivault ObjectName ".\apivault-svc"      # 可选：专用低权限账号
C:\nssm\nssm.exe start apivault
```

注意：
- `AppEnvironmentExtra` 会把主密钥存放在服务注册表配置中，需保证本机管理员权限受控；也可改用 `C:\apivault\config.json` 的 `master_key`（同样需限制文件 ACL）。
- 首次日志中的 `setup_token` 会出现在 `C:\apivault\logs\apivault.log`（或 `nssm` 界面配置的日志文件）中；未完成初始化前每次重启都会输出新的 token，初始化完成后不再输出。
- 限制配置/数据目录 ACL，仅 SYSTEM、Administrators 与服务账号可读：

```powershell
icacls C:\apivault\config.json /inheritance:r /grant:r "SYSTEM:(R)" "Administrators:(R)"
icacls C:\ProgramData\apivault /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
```

### 4.4 备选方案 B：任务计划程序（无第三方工具）

```powershell
$action  = New-ScheduledTaskAction -Execute "C:\apivault\apivault.exe" -Argument "serve" -WorkingDirectory "C:\apivault"
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName "API Vault" -Action $action -Trigger $trigger -Principal $principal
```

主密钥请写入 `C:\apivault\config.json`（先按上文 `icacls` 收紧权限），或设为系统级环境变量：
`[Environment]::SetEnvironmentVariable("APIVAULT_MASTER_KEY", "<keygen 输出>", "Machine")`（设置后需重启任务或主机生效）。

### 4.5 Windows 防火墙与探针

```powershell
Get-NetFirewallRule -DisplayName "API Vault*" -ErrorAction SilentlyContinue
# 反代同机部署时无需放行 8080；仅放行 443（及 80 用于跳转/ACME）
Invoke-RestMethod http://127.0.0.1:8080/healthz
Invoke-RestMethod http://127.0.0.1:8080/readyz
```

## 5. Docker / Docker Compose

> 说明：当前开发环境无 Docker，`Dockerfile` / `docker-compose.yml` 仅做静态审查，未在本机实跑；以下命令按 Docker 官方用法编写。

镜像特性：多阶段构建（`node:24-alpine` → `golang:1.27-alpine`，`CGO_ENABLED=0` → `gcr.io/distroless/static-debian12:nonroot`）；镜像内二进制位于 `/apivault`；非 root（uid/gid 65532）运行；`APIVAULT_LISTEN_ADDR=0.0.0.0:8080`、`APIVAULT_DATA_DIR=/data`、`APIVAULT_DB_PATH=/data/apivault.db`；`VOLUME /data`、`EXPOSE 8080`。distroless 无 shell/curl，因此镜像内不提供 `HEALTHCHECK`，请由外部探针访问 `/healthz`、`/readyz`。

### 5.1 使用 GHCR 镜像 + Compose

```bash
# 1) 生成主密钥（一次性；也可用本机二进制 apivault keygen）
docker run --rm --entrypoint /apivault ghcr.io/tszjj/apivault:latest keygen

# 2) 注入主密钥并启动（compose 文件在仓库根目录，先把 image 改为实际镜像）
export APIVAULT_MASTER_KEY="<keygen 输出>"
docker compose up -d
docker compose logs -f apivault        # 首次启动查看 setup_token

# 3) 验证
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
```

Compose 默认：
- 端口仅绑定 `127.0.0.1:8080:8080`（不直接暴露公网）；如确需局域网直连改为 `"8080:8080"`；
- 数据位于命名卷 `apivault-data`（容器内 `/data`）；
- `restart: unless-stopped`、`no-new-privileges:true`；
- `APIVAULT_MASTER_KEY` 通过 `${APIVAULT_MASTER_KEY:?…}` 从宿主环境变量注入，未设置时 `docker compose up` 会直接报错退出，避免误用空密钥。

### 5.2 本地构建与运行

```bash
docker build -t apivault:local \
  --build-arg VERSION=0.1.0 \
  --build-arg COMMIT=$(git rev-parse --short HEAD) \
  --build-arg DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ) .

docker volume create apivault-data
docker run -d --name apivault --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -e APIVAULT_MASTER_KEY="$APIVAULT_MASTER_KEY" \
  -v apivault-data:/data \
  apivault:local
```

### 5.3 容器 + 反代注意点

- 反代与容器同机：反代 upstream 指向 `127.0.0.1:8080`；Docker Desktop（Windows/macOS）同样可用 `127.0.0.1:8080`。
- 反代在另一容器：需放到同一 Docker 网络，upstream 改为 `apivault:8080`，并给容器 `ports` 去掉宿主绑定（或在内部网络内暴露 8080）。
- 经 HTTPS 反代时在 compose 环境变量里设置 `APIVAULT_COOKIE_SECURE=true`、`APIVAULT_TRUST_PROXY=true`（`docker-compose.yml` 已支持 `${APIVAULT_COOKIE_SECURE:-false}` 等变量）。
- **不要**对同一 `/data` 卷启动多个副本：SQLite 单进程独占，写连接固定为 1。
- 数据目录权限：命名卷内文件由 uid 65532 写入；改用宿主目录挂载时需 `chown -R 65532:65532 <dir>`。

### 5.4 镜像内备份

```bash
docker compose exec apivault /apivault backup --out /data/backup-$(date +%F).db
# 或在不进入容器的情况下，用同镜像/同卷的一次性容器：
docker run --rm --entrypoint /apivault -v apivault-data:/data \
  -e APIVAULT_MASTER_KEY="$APIVAULT_MASTER_KEY" -e APIVAULT_DATA_DIR=/data \
  ghcr.io/tszjj/apivault:latest backup --out /data/backup-manual.db
```

`backup` 同样需要有效配置（包括 `APIVAULT_MASTER_KEY`）；备份文件留在卷内，再用 `docker cp` 或卷挂载取出。

## 6. TLS 反向代理（Caddy / Nginx）

反代需满足：
1. 终止 TLS（443），80 跳转 443（ACME 验证路径除外）；
2. **保留客户端原始 `Host`**（含端口）——程序的 CSRF 校验要求 `Origin` 的 host 与 `Host` 一致；
3. 传递 `X-Forwarded-For`（客户端 IP）、`X-Forwarded-Proto`（`https`）、可加 `X-Real-IP`；
4. 请求体上限 1 MiB（与程序限制一致）；
5. 不修改 `/api/v1/*` 与 `/mcp` 的请求/响应体，不缓存 `/api/`、`/mcp`。

> **必须透传 `X-Forwarded-Proto`（重要）**：管理端写请求的 Origin 同源校验现在同时比较**协议**与**主机**。有效协议的判定为：TLS 直连 → `https`；`APIVAULT_TRUST_PROXY=true` 且请求带 `X-Forwarded-Proto` → 取其首个值；否则 → `http`。
> 因此，在 Caddy / Nginx 等**反代终止 TLS** 的场景，**必须**同时满足：
> - 程序侧设置 `APIVAULT_TRUST_PROXY=true`；
> - 反代侧透传 `X-Forwarded-Proto`（见 §6.1 / §6.2 示例，已包含）。
>
> 任一条件缺失，浏览器在 `https://` 页面发起的写请求都会被判为"协议不一致"并返回 **403 FORBIDDEN**（`{"error":{"code":"FORBIDDEN","message":"请求来源 Origin 协议与实际访问协议不一致"}}`）。

### 6.1 Caddy

使用 [`deploy/Caddyfile`](../deploy/Caddyfile)：替换 `apivault.example.com` 为实际域名，`upstream` 为 `127.0.0.1:8080`（或容器名 `apivault:8080`），放到 `/etc/caddy/Caddyfile` 后：

```bash
sudo systemctl reload caddy
```

Caddy 会自动申请/续期证书并自动追加 `X-Forwarded-For`、`X-Forwarded-Proto`；示例中显式写出以便审阅。需要 Caddy ≥ 2.7 支持 `request_body { max_size 1MB }`（更早版本可删除该块，程序自身仍以 1 MiB 拒绝超限请求）。

### 6.2 Nginx

使用 [`deploy/nginx.conf`](../deploy/nginx.conf)：替换 `server_name` 与证书路径，放到 `/etc/nginx/conf.d/apivault.conf` 后：

```bash
sudo nginx -t && sudo systemctl reload nginx
```

要点已写在示例中：`client_max_body_size 1m;`、`proxy_set_header Host $http_host;`（保留端口，保证 Origin 同源校验正确）、`X-Forwarded-For $proxy_add_x_forwarded_for`、`X-Forwarded-Proto $scheme`（**必需**：Origin 同源校验会比较协议）。

### 6.3 对应环境变量

> 全部配置项均支持环境变量与 `config.json`（键名为去掉 `APIVAULT_` 前缀的小写形式）；下表列出与反代部署最相关的几项。

| 变量 | 反代场景取值 | 说明 |
|---|---|---|
| `APIVAULT_COOKIE_SECURE` | `true` | 会话 Cookie 带 `Secure`，仅 HTTPS 发送 |
| `APIVAULT_TRUST_PROXY` | `true` | 取 `X-Forwarded-For` 第一个值作为客户端 IP（登录限速、审计、MCP 限速审计按真实 IP）；同时启用 `X-Forwarded-Proto` 参与 Origin **协议**同源校验。**仅当程序只监听回环/私有网络且反代可信时开启**，否则客户端可伪造该头 |
| `APIVAULT_ALLOWED_MCP_ORIGINS` | 可选 | 浏览器型 MCP 客户端才会带 `Origin`；非浏览器 Agent 不需要。配置为逗号分隔的精确 Origin（如 `https://app.example.com`） |
| `APIVAULT_LISTEN_ADDR` | `127.0.0.1:8080` | 只让反代访问 |
| `APIVAULT_UNAUTH_RATE_LIMIT_RPM` | 可选（默认 `0`，沿用 `APIVAULT_RATE_LIMIT_RPM`） | 未认证 `/mcp` 请求按客户端 IP 的预鉴权限速（次/分钟，0–1000000）；`0` = 沿用 `APIVAULT_RATE_LIMIT_RPM`，负值拒绝启动。环境变量与 `config.json`（键 `unauth_rate_limit_rpm`）均可配置 |
| `APIVAULT_UNAUTH_RATE_LIMIT_BURST` | 可选（默认 `0`，沿用 `APIVAULT_RATE_LIMIT_BURST`） | 上述按 IP 限速的突发容量（0–100000）；`0` = 沿用 `APIVAULT_RATE_LIMIT_BURST`，负值拒绝启动。环境变量与 `config.json`（键 `unauth_rate_limit_burst`）均可配置 |

> 若客户端同时经反代访问并做了 Cookie 重写/多级代理，请确认 `Origin` 与 `Host` 的一致性（例如统一使用无端口的标准 443 域名）。

## 7. 首次初始化与 MCP 接入

1. 启动后查看日志中的 `setup_token=...`（`journalctl -u apivault`、`docker compose logs apivault`、NSSM 日志文件；未初始化前每次启动都会生成新 token，重启后旧 token 失效），或使用预先设置的 `APIVAULT_ADMIN_INITIAL_PASSWORD` 免 token 初始化（初始化后务必移除该变量/配置，且不要在日志/脚本参数中回显）。
2. 浏览器访问管理地址 → 输入 setup token 与新密码（≥10 位且同时含字母与数字）→ 登录。
3. 在 **Token 管理** 新建 MCP Token，复制一次性明文 `avt_...`。
4. 配置 MCP 客户端（示例见 [README.md](../README.md#接入-mcp-客户端)），端点 `https://<域名>/mcp`，请求头 `Authorization: Bearer avt_...`。
5. 用 `tools/list` 验证；再在页面登记一个服务与端点，让 Agent 执行 `search_apis` / `get_api` 验证闭环。
6. 在 **审计日志** 中确认出现 `mcp.search_apis`、`mcp.get_api` 等记录（无凭据明文）。

### 7.1 MCP 工具与 Token 授权

v1 提供 **6 个 MCP 工具**（只增与查，无任何删除/修改工具）：`search_apis`、`get_api`、`add_service`、`add_endpoint`、`add_credential`、`list_tags`。

Token 上有两个授权开关（默认均为关闭，需在 **Token 管理** 页显式开启）：

| 开关 | 默认 | 作用 |
|---|---|---|
| `allow_cred_read`（允许读取凭据明文） | 关闭 | 开启后该 Token 调用 `get_api` 直接返回凭据明文（对 Agent 不做脱敏）并写审计；关闭时只返回脱敏值 |
| `allow_cred_write`（允许登记凭据） | 关闭 | 开启后该 Token 才可调用 `add_credential` 登记凭据；未开启时调用返回可读错误且不写入任何数据 |

`add_credential` 入参：`service`（服务名或数字 id）、`name`、`type`（`key`/`bearer`/`basic`）、`secret`（明文，服务端加密落库）、`notes?`、`expires_at?`；响应只回显脱敏值 `masked`，不回显明文，并写审计 `mcp.add_credential`（摘要不含明文）。

> 按最小权限原则：仅在确需 Agent 登记凭据的 Token 上开启 `allow_cred_write`；开启 `allow_cred_read` 的 Token 应定期审查审计中的 `mcp.get_api` 明文读取记录。

### 7.2 未认证洪泛防护

`/mcp` 的请求处理顺序为：RequestID → `Origin` 白名单 → **未认证请求按客户端 IP 预鉴权限速** → Bearer 鉴权 → 按 Token 令牌桶限流 → 注入 Caller → MCP SDK。

- **未认证请求按客户端 IP 预鉴权限速**：速率与突发默认沿用 `APIVAULT_RATE_LIMIT_RPM` / `APIVAULT_RATE_LIMIT_BURST`（即 60 次/分钟、突发 20），可用 `APIVAULT_UNAUTH_RATE_LIMIT_RPM` / `APIVAULT_UNAUTH_RATE_LIMIT_BURST` 单独覆盖（环境变量与 `config.json` 均可配置；负值拒绝启动）。
- **超限响应**：HTTP 429，响应体 `{"error":{"code":"RATE_LIMITED","message":"请求过于频繁，请稍后重试"}}`，带 `Retry-After: 1`。**该路径不写审计**（限流本身不得放大审计表写入量）。
- **正常客户端不受影响**：鉴权成功的请求会归还该 IP 的预鉴权额度。
- **鉴权失败审计按 IP 采样**：`mcp.auth`（MCP 鉴权失败）在**同一 IP 的 60 秒窗口内只写 1 条**，其余请求仅在 debug 日志中计数（不记录 Token 内容）。这避免了未认证洪泛放大 `audit_logs` 写入量（SQLite 写连接固定为 1）。
- **NAT 出口提示**：多个客户端共用同一 NAT 出口 IP 时，突发额度可能互相影响；确需时按上调高上述两个环境变量。

## 8. 主密钥管理

- 主密钥来源：环境变量 `APIVAULT_MASTER_KEY`（推荐）或 `config.json` 的 `master_key`；必须是 base64 编码的 32 字节（`apivault keygen` 输出）。
- 缺失、长度错误或解码失败一律拒绝启动；程序不会自动生成或把主密钥写入数据库。
- 主密钥不会出现在：数据库、日志（含 debug）、导出文件、错误信息、`/api/v1/settings` 响应中。
- **备份与迁移**：JSON 导出（`include_credentials=true`）与数据库备份都只含密文；在另一实例恢复时必须使用**同一主密钥**，否则凭据解密失败（页面显示"主密钥不匹配"/`****`，不崩溃）。主密钥请与数据备份分开存放。
- **密钥轮换**：v1 **不支持**主密钥轮换（密文表含 `key_version` 字段，AAD 绑定版本，为后续版本预留）。更换主密钥将导致既有凭据无法解密；如确需更换，只能在页面重新录入全部凭据（或导出不含凭据的 JSON，换钥后重新导入并补录凭据）。
- **主密钥泄露处置**：立即停止服务 → 用新主密钥初始化新数据目录 → 导出不含凭据的 JSON 导入 → 重新录入所有凭据明文 → 吊销全部旧 MCP Token → 修改管理员密码 → 排查日志与访问来源。

## 9. 备份与恢复

### 9.1 SQLite 一致性热备份（`backup`）

WAL 模式下**不要直接复制 `apivault.db`**（可能缺少 `-wal` 中尚未 checkpoint 的数据或得到不一致快照）。使用：

```bash
# Linux（服务运行中可执行；读取相同配置：环境文件里的 APIVAULT_MASTER_KEY / APIVAULT_DATA_DIR）
sudo -u apivault bash -c 'set -a; . /etc/apivault/apivault.env; set +a; apivault backup --out /var/lib/apivault/backup-$(date +%F-%H%M).db'

# 校验备份文件
ls -l /var/lib/apivault/*.bak 2>/dev/null; ls -l /var/lib/apivault/backup-*.db
```

说明：
- `backup --out <path>` 通过 `VACUUM INTO` 生成一致的单文件快照；等价的手工命令也可在 `sqlite3` 中执行 `VACUUM INTO '/path/backup.db';`。
- 备份文件包含加密凭据与元数据，**拿到备份 + 主密钥即可解密凭据**，请按敏感文件保护与传输（权限 0600；`backup` 会在生成后把文件权限收紧为 0600，生成瞬间受进程 `UMask=0077` 保护）。
- 目标路径若已存在同名文件，`backup` 会先删除旧文件再生成新快照（即覆盖）；请确认不会误覆盖重要文件，定时备份建议使用带日期的新文件名。
- 不能把 `--out` 指向当前数据库文件本身（程序会拒绝）。
- 建议：每日定时备份 + 备份文件异地/离线留存；备份脚本里不要写死主密钥参数（从环境文件读取）。

### 9.2 从备份恢复

```bash
sudo systemctl stop apivault
sudo -u apivault cp /var/lib/apivault/backup-2026-12-20.db /var/lib/apivault/apivault.db
sudo -u apivault rm -f /var/lib/apivault/apivault.db-wal /var/lib/apivault/apivault.db-shm
sudo systemctl start apivault
curl -fsS http://127.0.0.1:8080/readyz
```

恢复后需使用与备份时相同的主密钥；若在另一实例恢复，管理员密码、MCP Token、会话、审计日志均保留在数据库内，但旧 Token 需确认是否需要吊销。

### 9.3 JSON 导出/导入

- 导出：`GET /api/v1/settings/export?include_credentials=true|false`，或页面 **设置 → 导出**。`include_credentials=true` 只导出密文与 nonce，不含明文。
- 导入：`POST /api/v1/settings/import`（页面 **设置 → 导入**，先本地预检再二次确认）。单事务内**全量覆盖**资产数据（服务/端点/标签/凭据）与到期提醒天数；不导入管理员密码、Token、会话、审计。
- 导入到新实例：同主密钥可正常解密；不同主密钥导入不会失败，但凭据显示"主密钥不匹配"（解密失败，页面提示）。

### 9.4 启动时自动快照

数据库迁移前，若检测到现有数据库为旧版本且已有数据，程序会先生成 `<db>.pre-v<旧版本>.bak` 再迁移；这是迁移安全网，不替代定期备份。

## 10. 升级

1. 备份：`apivault backup --out <新文件名>`（见 §9.1），并记录当前 `apivault version`。
2. 替换二进制：停止服务 → 覆盖 `/usr/local/bin/apivault`（或 `C:\apivault\apivault.exe`）→ 启动；Docker 场景拉取新镜像并 `docker compose up -d`。
3. 启动日志会输出迁移版本与执行结果；迁移失败会以非零退出码终止，此时用 §9.2 回滚到备份。
4. 验证 `curl -fsS http://127.0.0.1:8080/readyz`，页面登录并抽查一个服务详情与 MCP `tools/list`。
5. 升级不要跳过中间大版本的迁移脚本（迁移按编号顺序自动执行）；已发布迁移只增不改。
6. 旧数据库若出现 `*.pre-v*.bak` 文件且确认新版本稳定后可归档清理。

## 11. 日志与探针

- 日志为 `slog` 结构化输出到 stdout/stderr，由 systemd `journald`、Docker 日志或 NSSM 重定向收集。`APIVAULT_LOG_LEVEL=debug|info|warn|error`。
- 日志不包含主密钥、管理员密码、MCP Token 明文、凭据明文、会话 Cookie 值、请求体凭据；访问日志含方法、路径、状态码、耗时、客户端 IP、`request_id`。
- 未初始化前每次启动日志都会包含一个新的 `setup_token=...`（进程退出即失效）：初始化完成后请按敏感日志处理（限制日志读取权限，必要时轮转日志）。
- 探针：
  - `GET /healthz`：存活探针，恒 200（无鉴权）；
  - `GET /readyz`：就绪探针，校验 DB 可读、主密钥已加载、迁移完成，否则 503（无鉴权）。
- 建议的外部检查：`*/1min curl -fsS http://127.0.0.1:8080/readyz` 或 systemd `WatchdogSec` 方式监控进程存活。

### 11.1 审计运维

审计动作与摘要口径：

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

- 认证事件摘要**只含** `ip=` 与 `result=`，不含密码或其长度特征。
- 被限速（429）的登录请求**不写审计**，因此登录失败审计量受既有 IP 限速（15 分钟 5 次）约束，是有界的。
- `mcp.auth` 按客户端 IP **采样**：同一 IP 在 60 秒窗口内只写 1 条，其余仅在 debug 日志中计数。
- 未认证 `/mcp` 限速路径**不写审计**。

> **已知限制：审计表无保留策略（v1 未实现）**
> v1 **未实现** `audit_logs` 的自动保留/清理策略，审计表会随写入单调增长（SQLite 写连接固定为 1，写入吞吐有限）。运维建议：
> - 按需定期导出（设置页可导出资产，但**审计不随导出一并清空**），或在停机窗口处理；
> - 如需保留策略（如按时间或条数滚动清理），请记入后续需求——v1 未提供该能力；
> - **跨 IP 的分布式爆破**：`auth.login` 失败审计对单 IP 有界（15 分钟 5 次），但跨 IP 分布式爆破的失败审计总量仍无上界。建议在反代层对 `/mcp` 与登录入口做 IP 级限速/黑名单。

## 12. 常见问题（FAQ）

**Q1：启动直接退出，提示 `APIVAULT_MASTER_KEY 无效`？**
A：主密钥必须是通过 `apivault keygen` 生成的标准 base64 字符串（解码后恰为 32 字节）。检查是否复制完整、是否混入引号/换行；PowerShell 中 `$env:APIVAULT_MASTER_KEY = "..."` 不要带多余空格。环境变量读取失败不会回显密钥内容。

**Q2：访问页面 502 / connection refused？**
A：确认服务已监听（`systemctl status apivault`、`curl http://127.0.0.1:8080/healthz`）、反代 upstream 地址正确（容器场景 `127.0.0.1` 是否可达）、端口占用（`ss -lntp | grep 8080`）。

**Q3：反代 HTTPS 下登录成功后仍显示未登录？**
A：多为 Cookie `Secure` 与访问协议不匹配：HTTPS 反代应设置 `APIVAULT_COOKIE_SECURE=true` 且浏览器以 `https://` 访问；若暂未上 HTTPS 则保持 `false`。

**Q4：页面操作返回 403 `FORBIDDEN`？**
A：CSRF / Origin 同源校验失败。检查反代是否保留了原始 `Host`（Nginx 用 `$http_host`）、是否改写了 `Origin`，以及浏览器是否通过同一域名访问（不要混用 IP 与域名）。前端请求已自动带 `X-Requested-With: XMLHttpRequest`。
**若响应信息为"请求来源 Origin 协议与实际访问协议不一致"**：反代终止 TLS 的场景下必须设置 `APIVAULT_TRUST_PROXY=true` **并**由反代透传 `X-Forwarded-Proto`（见 §6），否则 https 页面的写请求会被判协议不一致而 403。

**Q5：MCP 请求返回 403？**
A：请求带了 `Origin` 头但不在 `APIVAULT_ALLOWED_MCP_ORIGINS` 中（未配置时任何带 `Origin` 的请求都会被拒绝）。将客户端发送的 Origin 精确加入白名单（逗号分隔），或使用不带 `Origin` 的原生 MCP 客户端。

**Q6：MCP 请求返回 401？**
A：缺少/格式错误的 `Authorization: Bearer <token>`，Token 不存在或已被吊销。Token 明文只在创建时展示一次，丢失请吊销后新建。

**Q7：MCP 返回 429？**
A：两种可能，均带 `Retry-After`：
- 按 Token 的令牌桶超限（默认 60 次/分钟、突发 20）——按 `Retry-After` 重试，可调整 `APIVAULT_RATE_LIMIT_RPM` / `APIVAULT_RATE_LIMIT_BURST`；
- 未认证请求按客户端 IP 的预鉴权限速超限——同样按 `Retry-After` 重试，可调整 `APIVAULT_UNAUTH_RATE_LIMIT_RPM` / `APIVAULT_UNAUTH_RATE_LIMIT_BURST`（默认沿用按 Token 的参数）。注意多个客户端共用同一 NAT 出口 IP 时突发额度会互相影响。

**Q8：导入后凭据都显示不可用/`****`？**
A：导入实例的主密钥与导出时不同。密文与 nonce 依赖同一主密钥解密；请恢复正确主密钥，或重新录入凭据。程序不会因此崩溃。

**Q9：登录被锁定 429？**
A：同一 IP 15 分钟内失败 5 次会锁定到窗口结束，响应带 `Retry-After: 60`。等待窗口结束，或重启进程（失败计数在内存中）；确认 `APIVAULT_TRUST_PROXY` 配置与反代一致，避免所有用户被记成反代 IP。

**Q10：`backup --out` 失败？**
A：常见原因：目标路径不可写/被占用（`ReadWritePaths` 未包含目标目录，systemd `ProtectSystem=strict` 下请把备份写到数据目录内或调整 `ReadWritePaths`）；`--out` 指向了数据库文件本身；配置缺少主密钥导致 `config.Load` 校验失败（执行前加载环境文件）。注意目标文件已存在时会被删除覆盖，无需担心"文件已存在"报错。

**Q11：Windows 上 `sc.exe start apivault` 报 1053？**
A：见 [§4.2](#42-scexe-服务注册模板) 的说明，v1 使用 NSSM/WinSW 或任务计划程序包装。

**Q12：可以用多个实例共享同一份 SQLite 文件吗？**
A：不可以。v1 为单进程独占数据库（写连接固定为 1）。多副本需要各自独立的数据库文件。程序无会话粘滞需求（MCP 无状态），但不支持多实例共库。

**Q13：忘记管理员密码怎么办？**
A：v1 没有重置密码命令；如确需重置，只能备份后重建数据库（资产可通过 JSON 导出/导入迁移，Token 需重建）。管理员密码策略与账号信息存放在 `settings` 表（argon2id 哈希）。

**Q14：Agent 调用 `add_credential` 被拒？**
A：调用方 Token 的 `allow_cred_write` 未开启（默认关闭）。在 **Token 管理** 页为该 Token 打开"允许登记凭据"后重试；未开启时调用不会写入任何数据。

**Q15：审计表越来越大怎么办？**
A：v1 **未实现** `audit_logs` 的自动保留/清理策略，审计表会随写入单调增长（详见 §11.1）。按需定期导出或在停机窗口处理。

## 13. 安全检查清单

部署完成与例行巡检时逐项确认：

- [ ] 主密钥仅存在于受保护的环境文件/环境变量/ACL 受限配置文件中；已离线备份；未出现在仓库、镜像层、日志、脚本参数中。
- [ ] 公网/团队访问全程 HTTPS（Caddy/Nginx 终止 TLS）；程序只监听 `127.0.0.1:8080`；`APIVAULT_COOKIE_SECURE=true`。
- [ ] 反代可信时才开启 `APIVAULT_TRUST_PROXY=true`；反代保留原始 `Host` 并传递 `X-Forwarded-For`/**`X-Forwarded-Proto`**；`client_max_body_size 1m`。**缺 `X-Forwarded-Proto` 会导致 https 页面的写请求被判"协议不一致"而 403。**
- [ ] 初始化已完成；`APIVAULT_ADMIN_INITIAL_PASSWORD` 已移除；首次 `setup_token` 所属日志已按敏感信息处理/轮转。
- [ ] 管理员密码强口令且未复用；登录失败锁定生效。
- [ ] MCP Token 按用途分发、最小权限（默认不开"允许读取凭据明文"与"允许登记凭据"，仅确需的 Token 开启并定期审查审计中的 `mcp.get_api` 明文读取记录）；离职/暴露即时吊销。
- [ ] 审计日志定期查阅（`credential.reveal`、`mcp.auth` 失败、`auth.login`/`auth.logout`/`auth.password_change`、`token.*`）；审计无删除接口，妥善备份数据库。
- [ ] 已了解审计表**无自动保留策略**（v1 未实现）：按需定期导出或在停机窗口处理；反代层对 `/mcp` 与登录入口做 IP 级限速/黑名单（防跨 IP 分布式爆破）。
- [ ] 数据目录、备份文件权限仅服务账号可读；备份文件离线/异地保存，且与主密钥分开存放。
- [ ] 服务以非 root 运行（systemd `User=apivault` 或容器 uid 65532）；systemd 加固项保持启用。
- [ ] 已配置每日备份（`apivault backup --out`）并演练过一次恢复。
- [ ] 升级前已备份；关注 CI 的 `govulncheck` 结果与依赖更新。
- [ ] 凭据到期提醒天数设置合理，临近到期凭据已轮换。

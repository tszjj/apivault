#!/usr/bin/env bash
# API Vault 发行包安装器（Linux · systemd）
#
# 面向云端部署 agent 与运维人员：非交互、幂等、失败自动回滚。
#
# 用法（在发行包解压目录内，root 执行）：
#   sudo bash install.sh
#   sudo bash install.sh --listen 127.0.0.1:8080
#   sudo bash install.sh --cookie-secure --trust-proxy --mcp-origin https://vault.example.com
#   sudo bash install.sh --listen 127.0.0.1:8080 --admin-password 'S3cret!pass' --no-start
#
# 幂等性：重复执行安全——已存在的服务账号/目录/环境文件（含主密钥）原样保留，
# 仅替换二进制与 systemd 单元；升级前自动在线备份数据库。
# 回滚：安装后健康自检（/healthz + /readyz）失败时，自动恢复上一版二进制并重启服务。
#
# 安装内容：
#   /usr/local/bin/apivault            可执行文件（内嵌前端与迁移脚本）
#   /etc/systemd/system/apivault.service  systemd 单元（进程加固，来自包内 deploy/）
#   /etc/apivault/apivault.env         环境文件（0600，含主密钥；root 属主）
#   /var/lib/apivault                  数据目录（SQLite + 备份，0750，apivault 属主）

set -euo pipefail

# ------------------------------------------------------------------ 常量 ---
SERVICE_NAME="apivault"
SERVICE_USER="apivault"
SERVICE_GROUP="apivault"
BIN_PATH="/usr/local/bin/apivault"
ENV_DIR="/etc/apivault"
ENV_FILE="${ENV_DIR}/apivault.env"
DATA_DIR="/var/lib/apivault"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
LISTEN_ADDR="127.0.0.1:8080"
COOKIE_SECURE="false"
TRUST_PROXY="false"
ADMIN_PASSWORD=""
MCP_ORIGINS=""
START_SERVICE="1"

# ------------------------------------------------------------------ 参数 ---
usage() {
  sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --listen)          LISTEN_ADDR="$2"; shift 2 ;;
    --data-dir)        DATA_DIR="$2"; shift 2 ;;
    --cookie-secure)   COOKIE_SECURE="true"; shift ;;
    --trust-proxy)     TRUST_PROXY="true"; shift ;;
    --mcp-origin)      MCP_ORIGINS="${MCP_ORIGINS:+${MCP_ORIGINS},}$2"; shift 2 ;;
    --admin-password)  ADMIN_PASSWORD="$2"; shift 2 ;;
    --no-start)        START_SERVICE="0"; shift ;;
    --help|-h)         usage ;;
    *) echo "错误: 未知参数 $1（--help 查看用法）" >&2; exit 2 ;;
  esac
done

log()  { printf '[install] %s\n' "$*"; }
fail() { printf '[install] 错误: %s\n' "$*" >&2; exit 1; }

# --------------------------------------------------------------- 前置检查 ---
[ "$(id -u)" -eq 0 ] || fail "请以 root 执行（sudo bash install.sh）"
command -v systemctl >/dev/null 2>&1 || fail "未检测到 systemd，本安装器仅支持 systemd 系统"

PKG_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PKG_DIR"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)  BINARY="apivault-linux-amd64" ;;
  aarch64|arm64) BINARY="apivault-linux-arm64" ;;
  *) fail "不支持的架构: $ARCH（支持 x86_64 / aarch64）" ;;
esac
[ -f "$BINARY" ] || fail "包内缺少二进制 $BINARY（请使用完整发行包）"

# 校验和验证（SHA256SUMS.txt 由打包器生成，格式为 sha256sum 兼容的 "<hash>  <name>"）
if [ -f SHA256SUMS.txt ]; then
  grep "  ${BINARY}\$" SHA256SUMS.txt | sha256sum -c - >/dev/null \
    || fail "二进制校验和不匹配: $BINARY（包可能损坏或被篡改，请重新获取）"
  log "校验和验证通过: $BINARY"
else
  log "警告: 包内无 SHA256SUMS.txt，跳过校验和验证"
fi

command -v "$SERVICE_NAME" >/dev/null 2>&1 && WAS_INSTALLED=1 || WAS_INSTALLED=0

# 服务账号（幂等）
if id "$SERVICE_USER" >/dev/null 2>&1; then
  log "服务账号已存在: $SERVICE_USER"
else
  useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
  log "已创建服务账号: $SERVICE_USER"
fi

# 目录（幂等；0750，新建数据库文件由单元内 UMask=0077 收敛为 0600）
install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0750 "$DATA_DIR" "$DATA_DIR/backups"
install -d -o root -g "$SERVICE_GROUP" -m 0750 "$ENV_DIR"

# ---------------------------------------------------- 升级前在线备份 ---
if [ "$WAS_INSTALLED" -eq 1 ] && systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
  BK="${DATA_DIR}/backups/pre-upgrade-$(date +%Y%m%d-%H%M%S).db"
  if "$BIN_PATH" backup --out "$BK" >/dev/null 2>&1; then
    chown "$SERVICE_USER":"$SERVICE_GROUP" "$BK"; chmod 0600 "$BK"
    log "升级前已在线备份数据库: $BK"
  else
    log "警告: 在线备份失败（继续安装；离线备份可用 cp 数据目录方式补做）"
  fi
fi

# ------------------------------------------------------------- 环境文件 ---
if [ -f "$ENV_FILE" ]; then
  log "环境文件已存在，保留原配置与主密钥: $ENV_FILE"
else
  KEY="$("$BINARY" keygen)" || fail "生成主密钥失败"
  {
    printf 'APIVAULT_MASTER_KEY=%s\n' "$KEY"
    printf 'APIVAULT_DATA_DIR=%s\n' "$DATA_DIR"
    printf 'APIVAULT_LISTEN_ADDR=%s\n' "$LISTEN_ADDR"
    printf 'APIVAULT_COOKIE_SECURE=%s\n' "$COOKIE_SECURE"
    printf 'APIVAULT_TRUST_PROXY=%s\n' "$TRUST_PROXY"
    [ -n "$MCP_ORIGINS" ] && printf 'APIVAULT_ALLOWED_MCP_ORIGINS=%s\n' "$MCP_ORIGINS"
    [ -n "$ADMIN_PASSWORD" ] && printf 'APIVAULT_ADMIN_INITIAL_PASSWORD=%s\n' "$ADMIN_PASSWORD"
    printf '# 首次初始化后建议移除 ADMIN_INITIAL_PASSWORD 行，并离线备份主密钥\n'
  } > "$ENV_FILE"
  chmod 0600 "$ENV_FILE"; chown root:root "$ENV_FILE"
  log "已生成环境文件与主密钥: $ENV_FILE（务必离线备份 APIVAULT_MASTER_KEY，丢失后凭据不可恢复）"
fi

# --------------------------------------------------------- 二进制与单元 ---
PREV_BIN="${BIN_PATH}.prev"
if [ "$WAS_INSTALLED" -eq 1 ] && [ -f "$BIN_PATH" ]; then
  cp -f "$BIN_PATH" "$PREV_BIN"
  log "已保留上一版二进制: $PREV_BIN（供回滚）"
fi
install -m 0755 "$BINARY" "${BIN_PATH}.new"
mv -f "${BIN_PATH}.new" "$BIN_PATH"
[ -f "$PKG_DIR/deploy/apivault.service" ] || fail "包内缺少 deploy/apivault.service"
install -m 0640 "$PKG_DIR/deploy/apivault.service" "$UNIT_FILE"
log "已安装二进制与 systemd 单元"

systemctl daemon-reload
systemctl enable "$SERVICE_NAME" >/dev/null 2>&1

# ------------------------------------------------------------ 启动与自检 ---
VERSION_OUTPUT="$("$BIN_PATH" version 2>/dev/null || echo unknown)"
if [ "$START_SERVICE" -eq 1 ]; then
  systemctl restart "$SERVICE_NAME"
  log "服务已重启，开始健康自检（/healthz + /readyz）…"

  PORT="${LISTEN_ADDR##*:}"
  PROBE=""
  if command -v curl >/dev/null 2>&1; then PROBE="curl"
  elif command -v wget >/dev/null 2>&1; then PROBE="wget"
  fi

  health_ok() {
    case "$PROBE" in
      curl) curl -fsS -o /dev/null --max-time 3 "http://127.0.0.1:${PORT}/$1" ;;
      wget) wget -qO /dev/null -T 3 "http://127.0.0.1:${PORT}/$1" ;;
      *)    systemctl is-active --quiet "$SERVICE_NAME" ;;
    esac
  }

  DEADLINE=$((SECONDS + 60))
  until health_ok healthz && health_ok readyz; do
    if [ "$SECONDS" -ge "$DEADLINE" ]; then
      echo "---- 最近日志（journalctl -n 30）----" >&2
      journalctl -u "$SERVICE_NAME" -n 30 --no-pager >&2 || true
      # ---- 自动回滚 ----
      if [ -f "$PREV_BIN" ]; then
        log "健康自检失败，回滚到上一版二进制…"
        systemctl stop "$SERVICE_NAME" || true
        mv -f "$PREV_BIN" "$BIN_PATH"
        systemctl start "$SERVICE_NAME" || true
        log "回滚完成；请根据上方日志排查后重试。数据与配置未改动。"
      else
        log "健康自检失败（无上一版可回滚）。请查看上方日志排查。"
      fi
      exit 1
    fi
    sleep 2
  done
  log "健康自检通过: /healthz OK, /readyz OK"
else
  log "已安装但未启动（--no-start）。手动启动: sudo systemctl enable --now ${SERVICE_NAME}"
fi

# ------------------------------------------------------------------ 摘要 ---
cat <<EOF

============================================================
 API Vault 安装完成
   版本      : ${VERSION_OUTPUT}
   服务      : systemctl status ${SERVICE_NAME} / journalctl -u ${SERVICE_NAME} -f
   监听地址  : $(grep -E '^APIVAULT_LISTEN_ADDR=' "$ENV_FILE" 2>/dev/null | cut -d= -f2- || echo "$LISTEN_ADDR")
   数据目录  : ${DATA_DIR}
   环境文件  : ${ENV_FILE}（含主密钥，0600）
   探针      : /healthz  /readyz
 下一步:
   1. 浏览器打开 Web 控制台完成首次初始化（设置管理员密码）。
   2. 控制台创建 MCP Token 后，客户端以 Bearer Token 访问 /mcp。
   3. 公网访问请经 Caddy/Nginx 终止 TLS，透传 X-Forwarded-Proto
      （包内 deploy/Caddyfile、deploy/nginx.conf 为现成配置）。
============================================================
EOF

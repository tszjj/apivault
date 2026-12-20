#!/usr/bin/env bash
# API Vault 卸载器（Linux · systemd）
#
# 用法（root 执行）：
#   sudo bash uninstall.sh            # 停止并移除服务与二进制，保留数据与配置
#   sudo bash uninstall.sh --purge    # 额外删除数据目录与环境文件（含主密钥，不可恢复！）
#
# 保留项（默认）：/var/lib/apivault（数据库与备份）、/etc/apivault/apivault.env（主密钥）。
# 建议在 --purge 前先离线备份主密钥，并确认已不再需要任何凭据数据。

set -euo pipefail

SERVICE_NAME="apivault"
SERVICE_USER="apivault"
BIN_PATH="/usr/local/bin/apivault"
ENV_DIR="/etc/apivault"
ENV_FILE="${ENV_DIR}/apivault.env"
DATA_DIR="/var/lib/apivault"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
PURGE="0"

while [ $# -gt 0 ]; do
  case "$1" in
    --purge)      PURGE="1"; shift ;;
    --help|-h)    sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "错误: 未知参数 $1" >&2; exit 2 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "[uninstall] 请以 root 执行" >&2; exit 1; }

if systemctl list-unit-files | grep -q "^${SERVICE_NAME}\.service"; then
  systemctl disable --now "$SERVICE_NAME" 2>/dev/null || true
fi
rm -f "$UNIT_FILE"
systemctl daemon-reload
rm -f "$BIN_PATH" "${BIN_PATH}.prev"
echo "[uninstall] 已移除服务与二进制"

if [ "$PURGE" -eq 1 ]; then
  rm -rf "$DATA_DIR" "$ENV_FILE"
  rmdir "$ENV_DIR" 2>/dev/null || true
  echo "[uninstall] 已删除数据目录与环境文件（--purge）"
else
  echo "[uninstall] 已保留数据目录 $DATA_DIR 与配置 $ENV_FILE（如需彻底删除: sudo bash uninstall.sh --purge）"
fi

id "$SERVICE_USER" >/dev/null 2>&1 && userdel "$SERVICE_USER" 2>/dev/null || true
echo "[uninstall] 完成"

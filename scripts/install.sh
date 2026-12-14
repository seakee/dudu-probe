#!/usr/bin/env bash
# ==============================================================================
# dudu-probe 一键安装 / 升级 / 卸载 / 常驻守护管理脚本
# 支持系统: Linux (systemd / OpenRC / OpenWrt procd / QNAP QTS), macOS (launchd)
#
# 用法示例:
#   curl -fsSL https://raw.githubusercontent.com/seakee/dudu-probe/main/scripts/install.sh | sudo bash -s -- \
#     --server "https://api.example.com" \
#     --key "probe_xxxx" \
#     --secret "sec_yyyy"
#
#   升级: curl -fsSL .../install.sh | sudo bash -s -- upgrade
#   卸载: curl -fsSL .../install.sh | sudo bash -s -- uninstall
# ==============================================================================
set -euo pipefail

REPO="${DUDU_PROBE_REPO:-seakee/dudu-probe}"
BINARY_NAME="dudu-probe"
INSTALL_BIN="/usr/local/bin/${BINARY_NAME}"
CONFIG_DIR="/etc/dudu-probe"
CONFIG_FILE="${CONFIG_DIR}/config.json"
SYSTEMD_UNIT="/etc/systemd/system/dudu-probe.service"
OPENRC_INIT="/etc/init.d/dudu-probe"
LAUNCHD_PLIST="/Library/LaunchDaemons/com.seakee.dudu-probe.plist"
LAUNCHD_LOG="/var/log/dudu-probe.log"
LAUNCHD_ERR="/var/log/dudu-probe.err"
QPKG_CONF="/etc/config/qpkg.conf"
QPKG_GETCFG="/sbin/getcfg"
QPKG_SETCFG="/sbin/setcfg"
QPKG_RMCFG="/sbin/rmcfg"
QPKG_BIN="/sbin/qpkg"
QPKG_CLI="/sbin/qpkg_cli"
QPKG_SUP_PID_FILE="/var/run/dudu-probe-supervisor.pid"
QPKG_DIR=""
TMP_DIR=""
TMP_BIN_STAGE=""

cleanup_tmp() {
  if [[ -n "${TMP_BIN_STAGE:-}" && -f "${TMP_BIN_STAGE}" ]]; then
    rm -f "${TMP_BIN_STAGE}"
  fi
  if [[ -n "${TMP_DIR:-}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup_tmp EXIT

ACTION="install"
SERVER_URL="${DUDU_PROBE_SERVER:-}"
NODE_KEY="${DUDU_PROBE_KEY:-}"
SECRET="${DUDU_PROBE_SECRET:-}"
INTERVAL="${DUDU_PROBE_INTERVAL:-10}"
VERSION="${DUDU_PROBE_VERSION:-latest}"
MIRROR="${DUDU_PROBE_MIRROR:-}"
INSECURE="false"

info()  { printf "\033[1;34m[INFO]\033[0m %s\n" "$*"; }
ok()    { printf "\033[1;32m[ OK ]\033[0m %s\n" "$*"; }
warn()  { printf "\033[1;33m[WARN]\033[0m %s\n" "$*"; }
err()   { printf "\033[1;31m[ERR ]\033[0m %s\n" "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    install|upgrade|uninstall|status|restart)
      ACTION="$1"
      shift
      ;;
    --server|-s)
      SERVER_URL="${2:-}"
      shift 2
      ;;
    --key|-k)
      NODE_KEY="${2:-}"
      shift 2
      ;;
    --secret|-p)
      SECRET="${2:-}"
      shift 2
      ;;
    --interval|-i)
      INTERVAL="${2:-10}"
      shift 2
      ;;
    --version|-v)
      VERSION="${2:-latest}"
      shift 2
      ;;
    --mirror|-m)
      MIRROR="${2:-}"
      shift 2
      ;;
    --insecure)
      INSECURE="true"
      shift
      ;;
    *)
      err "未知参数: $1"
      ;;
  esac
done

require_root() {
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    err "请使用 root 权限或 sudo 运行此脚本"
  fi
}

detect_platform() {
  local os arch
  os="$(uname -s | tr 'A-Z' 'a-z')"
  arch="$(uname -m)"

  case "$os" in
    linux)  OS="linux" ;;
    darwin) OS="darwin" ;;
    *)      err "暂不支持的操作系统: $os" ;;
  esac

  case "$arch" in
    x86_64|amd64)   ARCH="amd64" ;;
    aarch64|arm64)  ARCH="arm64" ;;
    i386|i686)      ARCH="386" ;;
    armv7*|armv6*)  ARCH="arm" ;;
    mipsel|mipsle)  ARCH="mipsle" ;;
    *)              err "暂不支持的 CPU 架构: $arch" ;;
  esac
}
is_qnap_qts() {
  [[ "$(uname -s)" == "Linux" && -f "$QPKG_CONF" && -x "$QPKG_GETCFG" && -x "$QPKG_SETCFG" ]]
}

resolve_qpkg_dir() {
  if [[ -n "${QPKG_DIR:-}" ]]; then
    printf "%s" "$QPKG_DIR"
    return
  fi
  local existing
  existing="$("$QPKG_GETCFG" dudu-probe Install_Path -f "$QPKG_CONF" 2>/dev/null || true)"
  if [[ -n "$existing" ]]; then
    QPKG_DIR="$existing"
    printf "%s" "$QPKG_DIR"
    return
  fi
  local pub
  pub="$("$QPKG_GETCFG" Public path -f /etc/config/smb.conf 2>/dev/null || true)"
  if [[ -n "$pub" && -d "${pub%/Public}/.qpkg" ]]; then
    QPKG_DIR="${pub%/Public}/.qpkg/dudu-probe"
    printf "%s" "$QPKG_DIR"
    return
  fi
  local d
  for d in /share/CACHEDEV*_DATA/.qpkg /share/MD*_DATA/.qpkg /share/HDA_DATA/.qpkg; do
    if [[ -d "$d" ]]; then
      QPKG_DIR="${d}/dudu-probe"
      printf "%s" "$QPKG_DIR"
      return
    fi
  done
  QPKG_DIR="/etc/config/dudu-probe"
  printf "%s" "$QPKG_DIR"
}

stop_service() {
  if [[ "$(uname -s)" == "Darwin" && -f "$LAUNCHD_PLIST" ]]; then
    launchctl unload "$LAUNCHD_PLIST" >/dev/null 2>&1 || true
  elif command -v systemctl >/dev/null 2>&1 && [[ -f "$SYSTEMD_UNIT" ]]; then
    systemctl stop dudu-probe >/dev/null 2>&1 || true
  elif command -v rc-service >/dev/null 2>&1 && [[ -f "$OPENRC_INIT" ]]; then
    rc-service dudu-probe stop >/dev/null 2>&1 || true
  elif [[ "$(uname -s)" == "Linux" && -f /etc/rc.common && -f "$OPENRC_INIT" ]]; then
    "$OPENRC_INIT" stop >/dev/null 2>&1 || true
  elif is_qnap_qts; then
    local qdir
    qdir="$(resolve_qpkg_dir)"
    if [[ -x "${qdir}/dudu-probe.sh" ]]; then
      "${qdir}/dudu-probe.sh" stop >/dev/null 2>&1 || true
    fi
  fi
}

uninstall_probe() {
  require_root
  info "正在停止并卸载 dudu-probe ..."
  stop_service
  if command -v systemctl >/dev/null 2>&1 && [[ -f "$SYSTEMD_UNIT" ]]; then
    systemctl disable dudu-probe >/dev/null 2>&1 || true
    rm -f "$SYSTEMD_UNIT"
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  if command -v rc-update >/dev/null 2>&1 && [[ -f "$OPENRC_INIT" ]]; then
    rc-update del dudu-probe default >/dev/null 2>&1 || true
  elif [[ "$(uname -s)" == "Linux" && -f /etc/rc.common && -f "$OPENRC_INIT" ]]; then
    "$OPENRC_INIT" disable >/dev/null 2>&1 || true
  elif is_qnap_qts; then
    local qdir
    qdir="$(resolve_qpkg_dir)"
    if [[ -x "$QPKG_RMCFG" ]]; then
      "$QPKG_RMCFG" dudu-probe -f "$QPKG_CONF" >/dev/null 2>&1 || true
    fi
    if [[ -x "$QPKG_BIN" ]]; then
      "$QPKG_BIN" --set-rc-seq >/dev/null 2>&1 || true
    fi
    rm -rf "$qdir"
  fi
  rm -f "$OPENRC_INIT" "$LAUNCHD_PLIST" "$INSTALL_BIN" "$LAUNCHD_LOG" "$LAUNCHD_ERR"
  rm -rf "$CONFIG_DIR"
  ok "dudu-probe 已彻底卸载"
}

download_binary() {
  detect_platform
  local tag="$VERSION"
  local prefix=""
  if [[ -n "$MIRROR" ]]; then
    prefix="${MIRROR%/}/"
  fi

  if [[ "$tag" == "latest" ]]; then
    info "正在查询 GitHub 最新 Release 版本..."
    if [[ -n "$prefix" ]]; then
      local effective_url
      effective_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' --connect-timeout 10 "${prefix}https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
      if [[ "$effective_url" == *"/releases/tag/"* ]]; then
        tag="${effective_url##*/releases/tag/}"
        tag="${tag%%\?*}"
      fi
    fi
    if [[ -z "$tag" || "$tag" == "latest" ]]; then
      tag="$(curl -fsSL --connect-timeout 8 "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null | grep -Eo '"tag_name": *"[^"]+"' | head -n1 | cut -d'"' -f4 || true)"
    fi
    if [[ -z "$tag" || "$tag" == "latest" ]]; then
      local effective_url
      effective_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' --connect-timeout 10 "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
      if [[ "$effective_url" == *"/releases/tag/"* ]]; then
        tag="${effective_url##*/releases/tag/}"
        tag="${tag%%\?*}"
      fi
    fi
    if [[ -z "$tag" || "$tag" == "latest" ]]; then
      err "无法获取最新版本号，请使用 --version 指定版本（如 v1.0.0）"
    fi
  fi
  VERSION="$tag"

  local ver_num="${tag#v}"
  local tarball="${BINARY_NAME}_${ver_num}_${OS}_${ARCH}.tar.gz"
  local direct_url="https://github.com/${REPO}/releases/download/${tag}/${tarball}"
  local url="${prefix}${direct_url}"
  cleanup_tmp
  TMP_DIR="$(mktemp -d)"

  info "正在下载 ${url} ..."
  if ! curl -fL --retry 3 --connect-timeout 15 -o "${TMP_DIR}/${tarball}" "$url"; then
    if [[ -n "$prefix" ]]; then
      warn "镜像下载失败，回退直连 GitHub: ${direct_url}"
      if ! curl -fL --retry 3 --connect-timeout 15 -o "${TMP_DIR}/${tarball}" "$direct_url"; then
        err "安装包下载失败: ${direct_url}"
      fi
    else
      err "安装包下载失败: ${url}"
    fi
  fi
  tar -xzf "${TMP_DIR}/${tarball}" -C "$TMP_DIR"

  local bin_path
  bin_path="$(find "$TMP_DIR" -type f -name "$BINARY_NAME" | head -n1)"
  if [[ -z "$bin_path" ]]; then
    err "解压后未找到 ${BINARY_NAME} 可执行文件"
  fi

  mkdir -p "$(dirname "$INSTALL_BIN")"
  if [[ "$ACTION" != "upgrade" ]]; then
    stop_service
  fi
  if is_qnap_qts; then
    local qdir
    qdir="$(resolve_qpkg_dir)"
    mkdir -p "$qdir"
    TMP_BIN_STAGE="${qdir}/${BINARY_NAME}.tmp.$$"
    cp -f "$bin_path" "$TMP_BIN_STAGE"
    chmod 0755 "$TMP_BIN_STAGE"
    mv -f "$TMP_BIN_STAGE" "${qdir}/${BINARY_NAME}"
    TMP_BIN_STAGE=""
    ln -sf "${qdir}/${BINARY_NAME}" "$INSTALL_BIN"
  else
    TMP_BIN_STAGE="${INSTALL_BIN}.tmp.$$"
    cp -f "$bin_path" "$TMP_BIN_STAGE"
    chmod 0755 "$TMP_BIN_STAGE"
    mv -f "$TMP_BIN_STAGE" "$INSTALL_BIN"
    TMP_BIN_STAGE=""
  fi
  ok "已安装二进制至 ${INSTALL_BIN} ($(${INSTALL_BIN} -version))"
  cleanup_tmp
  TMP_DIR=""
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/}"
  s="${s//$'\r'/}"
  printf "%s" "$s"
}

write_config() {
  mkdir -p "$CONFIG_DIR"
  chmod 0700 "$CONFIG_DIR"
  local qcfg=""
  if is_qnap_qts; then
    local qdir
    qdir="$(resolve_qpkg_dir)"
    mkdir -p "$qdir"
    qcfg="${qdir}/config.json"
    if [[ ! -f "$CONFIG_FILE" && -f "$qcfg" ]]; then
      ln -sf "$qcfg" "$CONFIG_FILE"
    fi
  fi

  if [[ "$ACTION" == "upgrade" && -f "$CONFIG_FILE" && -z "$SERVER_URL" ]]; then
    if [[ -n "$qcfg" && ! -f "$qcfg" ]]; then
      cp -f "$CONFIG_FILE" "$qcfg"
      chmod 0600 "$qcfg"
      ln -sf "$qcfg" "$CONFIG_FILE"
    fi
    local upgrade_target="$CONFIG_FILE"
    if [[ -n "$qcfg" && -f "$qcfg" ]]; then
      upgrade_target="$qcfg"
    fi
    if sed -e 's/"http_timeout_sec": 10/"http_timeout_sec": 15/' -e 's/"enable_gzip": false/"enable_gzip": true/' "$upgrade_target" >"${upgrade_target}.tmp" 2>/dev/null; then
      mv -f "${upgrade_target}.tmp" "$upgrade_target"
      chmod 0600 "$upgrade_target"
    else
      rm -f "${upgrade_target}.tmp" 2>/dev/null || true
    fi
    info "升级模式：保留现有配置文件 ${CONFIG_FILE}"
    return
  fi

  if [[ -z "$SERVER_URL" || -z "$NODE_KEY" || -z "$SECRET" ]]; then
    if [[ -f "$CONFIG_FILE" ]]; then
      if [[ -n "$qcfg" && ! -f "$qcfg" ]]; then
        cp -f "$CONFIG_FILE" "$qcfg"
        chmod 0600 "$qcfg"
        ln -sf "$qcfg" "$CONFIG_FILE"
      fi
      info "未传入新凭证，保留现有配置文件 ${CONFIG_FILE}"
      return
    fi
    err "首次安装必须提供 --server、--key 和 --secret 参数"
  fi

  if ! [[ "$INTERVAL" =~ ^[0-9]+$ ]] || [[ "$INTERVAL" -lt 2 ]]; then
    err "--interval 必须为大于等于 2 的正整数"
  fi

  local esc_server esc_key esc_secret
  esc_server="$(json_escape "$SERVER_URL")"
  esc_key="$(json_escape "$NODE_KEY")"
  esc_secret="$(json_escape "$SECRET")"

  local target_cfg="$CONFIG_FILE"
  if [[ -n "$qcfg" ]]; then
    target_cfg="$qcfg"
  fi

  cat >"$target_cfg" <<EOF
{
  "server_url": "${esc_server}",
  "node_key": "${esc_key}",
  "secret": "${esc_secret}",
  "report_interval_sec": ${INTERVAL},
  "http_timeout_sec": 15,
  "insecure_tls": ${INSECURE},
  "enable_gzip": true,
  "host_root": "/"
}
EOF
  chmod 0600 "$target_cfg"
  if [[ -n "$qcfg" ]]; then
    ln -sf "$qcfg" "$CONFIG_FILE"
  fi
  ok "配置文件已写入 ${CONFIG_FILE}"
}

setup_service() {
  if [[ "$(uname -s)" == "Darwin" ]]; then
    mkdir -p "$(dirname "$LAUNCHD_PLIST")"
    cat >"$LAUNCHD_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.seakee.dudu-probe</string>
  <key>ProgramArguments</key>
  <array>
    <string>${INSTALL_BIN}</string>
    <string>-config</string>
    <string>${CONFIG_FILE}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>StandardOutPath</key>
  <string>${LAUNCHD_LOG}</string>
  <key>StandardErrorPath</key>
  <string>${LAUNCHD_ERR}</string>
</dict>
</plist>
EOF
    launchctl unload "$LAUNCHD_PLIST" >/dev/null 2>&1 || true
    launchctl load -w "$LAUNCHD_PLIST"
    ok "macOS launchd 服务已启动并设为常驻"
  elif command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    cat >"$SYSTEMD_UNIT" <<EOF
[Unit]
Description=Dudu Server Probe Agent
Documentation=https://github.com/${REPO}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=${INSTALL_BIN} -config ${CONFIG_FILE}
Restart=always
RestartSec=5s
KillMode=process
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable dudu-probe
    if [[ "$ACTION" == "upgrade" ]] && grep -q 'dudu-probe\.service' /proc/self/cgroup 2>/dev/null; then
      if command -v systemd-run >/dev/null 2>&1; then
        systemd-run --quiet systemctl restart dudu-probe
      else
        systemctl --no-block restart dudu-probe
      fi
    else
      systemctl restart dudu-probe
    fi
    ok "systemd 服务已启动并设置为开机自启 (systemctl status dudu-probe)"
  elif command -v rc-service >/dev/null 2>&1; then
    mkdir -p "$(dirname "$OPENRC_INIT")"
    cat >"$OPENRC_INIT" <<EOF
#!/sbin/openrc-run
name="dudu-probe"
description="Dudu Server Probe Agent"
command="${INSTALL_BIN}"
command_args="-config ${CONFIG_FILE}"
command_background=true
pidfile="/run/\${RC_SVCNAME}.pid"
respawn_delay=5
respawn_max=0
EOF
    chmod +x "$OPENRC_INIT"
    rc-update add dudu-probe default
    rc-service dudu-probe restart
    ok "OpenRC 服务已启动并设为开机自启"
  elif [[ "$(uname -s)" == "Linux" && -f /etc/rc.common && -d /etc/init.d ]]; then
    if [[ "$ACTION" != "upgrade" || ! -f "$OPENRC_INIT" ]]; then
      cat >"$OPENRC_INIT" <<EOF
#!/bin/sh /etc/rc.common
START=99
USE_PROCD=1
start_service() {
    procd_open_instance
    procd_set_param command ${INSTALL_BIN} -config ${CONFIG_FILE}
    procd_set_param respawn
    procd_close_instance
}
EOF
      chmod +x "$OPENRC_INIT"
    fi
    "$OPENRC_INIT" enable
    if "$OPENRC_INIT" running >/dev/null 2>&1; then
      "$OPENRC_INIT" restart
    else
      "$OPENRC_INIT" start
    fi
    ok "OpenWrt procd 服务已启动并设为开机自启"
  elif is_qnap_qts; then
    local qdir qsh qdate qbuild qrc
    qdir="$(resolve_qpkg_dir)"
    qsh="${qdir}/dudu-probe.sh"
    mkdir -p "$qdir"
    cat >"$qsh" <<EOF
#!/bin/sh
QPKG_CONF="${QPKG_CONF}"
QPKG_GETCFG="${QPKG_GETCFG}"
QPKG_NAME="dudu-probe"
QPKG_DIR="${qdir}"
BIN="\${QPKG_DIR}/${BINARY_NAME}"
CFG="\${QPKG_DIR}/config.json"
LOG="\${QPKG_DIR}/dudu-probe.log"
SUP_PID_FILE="${QPKG_SUP_PID_FILE}"

ensure_links() {
  mkdir -p "$(dirname "$INSTALL_BIN")" "${CONFIG_DIR}"
  chmod 0700 "${CONFIG_DIR}"
  ln -sf "\$BIN" "${INSTALL_BIN}"
  ln -sf "\$CFG" "${CONFIG_FILE}"
}

stop_all() {
  sup_pid=""
  if [ -f "\$SUP_PID_FILE" ]; then
    sup_pid="\$(cat "\$SUP_PID_FILE" 2>/dev/null || true)"
    if [ -n "\$sup_pid" ] && kill -0 "\$sup_pid" >/dev/null 2>&1; then
      kill "\$sup_pid" >/dev/null 2>&1 || true
    fi
    rm -f "\$SUP_PID_FILE"
  fi
  for p in \$(pidof ${BINARY_NAME} 2>/dev/null || true); do
    kill "\$p" >/dev/null 2>&1 || true
  done
  sleep 1
  if [ -n "\$sup_pid" ] && kill -0 "\$sup_pid" >/dev/null 2>&1; then
    kill -9 "\$sup_pid" >/dev/null 2>&1 || true
  fi
  for p in \$(pidof ${BINARY_NAME} 2>/dev/null || true); do
    kill -9 "\$p" >/dev/null 2>&1 || true
  done
}

start_all() {
  if [ -x "\$QPKG_GETCFG" ] && [ -f "\$QPKG_CONF" ]; then
    enabled="\$("\$QPKG_GETCFG" "\$QPKG_NAME" Enable -u -d FALSE -f "\$QPKG_CONF" 2>/dev/null || echo FALSE)"
    if [ "\$enabled" != "TRUE" ]; then
      echo "\$QPKG_NAME is disabled."
      exit 1
    fi
  fi
  ensure_links
  if [ -n "\$(pidof ${BINARY_NAME} 2>/dev/null || true)" ]; then
    return 0
  fi
  (
    STOP_REQ=0
    CHILD_PID=""
    on_term() {
      STOP_REQ=1
      if [ -n "\$CHILD_PID" ]; then
        kill "\$CHILD_PID" >/dev/null 2>&1 || true
      fi
    }
    trap on_term TERM INT HUP
    while [ "\$STOP_REQ" -eq 0 ]; do
      if [ -f "\$LOG" ] && [ "\$(wc -c <"\$LOG" 2>/dev/null || echo 0)" -gt 5242880 ]; then
        mv -f "\$LOG" "\${LOG}.1"
      fi
      "\$BIN" -config "\$CFG" >>"\$LOG" 2>&1 &
      CHILD_PID=\$!
      wait "\$CHILD_PID" >/dev/null 2>&1 || true
      CHILD_PID=""
      if [ "\$STOP_REQ" -ne 0 ]; then
        break
      fi
      sleep 5 &
      CHILD_PID=\$!
      wait "\$CHILD_PID" >/dev/null 2>&1 || true
      CHILD_PID=""
    done
  ) </dev/null >/dev/null 2>&1 &
  echo \$! >"\$SUP_PID_FILE"
}

case "\${1:-}" in
  start)
    start_all
    ;;
  stop)
    stop_all
    ;;
  restart)
    stop_all
    start_all
    ;;
  status)
    pids="\$(pidof ${BINARY_NAME} 2>/dev/null || true)"
    if [ -n "\$pids" ]; then
      echo "dudu-probe is running (pid: \$pids)"
      exit 0
    else
      echo "dudu-probe is stopped"
      exit 1
    fi
    ;;
  *)
    echo "Usage: \$0 {start|stop|restart|status}"
    exit 1
    ;;
esac
EOF
    chmod 0755 "$qsh"
    qdate="$("$QPKG_GETCFG" dudu-probe Date -d "" -f "$QPKG_CONF" 2>/dev/null || true)"
    if [[ -z "$qdate" || "$qdate" == "null" ]]; then
      qdate="$(date +%Y-%m-%d)"
    fi
    qbuild="$(date +%Y%m%d)"
    qrc="$("$QPKG_GETCFG" dudu-probe RC_Number -d "" -f "$QPKG_CONF" 2>/dev/null || true)"
    if [[ -z "$qrc" || "$qrc" == "null" ]]; then
      qrc="199"
    fi
    "$QPKG_SETCFG" dudu-probe Name dudu-probe -f "$QPKG_CONF"
    "$QPKG_SETCFG" dudu-probe Display_Name "Dudu Probe Agent" -f "$QPKG_CONF"
    "$QPKG_SETCFG" dudu-probe Class null -f "$QPKG_CONF"
    "$QPKG_SETCFG" dudu-probe Status complete -f "$QPKG_CONF"
    "$QPKG_SETCFG" dudu-probe Build "$qbuild" -f "$QPKG_CONF"
    "$QPKG_SETCFG" dudu-probe Version "${VERSION}" -f "$QPKG_CONF"
    "$QPKG_SETCFG" dudu-probe Author "seakee" -f "$QPKG_CONF"
    "$QPKG_SETCFG" dudu-probe QPKG_File "dudu-probe.qpkg" -f "$QPKG_CONF"
    "$QPKG_SETCFG" dudu-probe Date "$qdate" -f "$QPKG_CONF"
    "$QPKG_SETCFG" dudu-probe Shell "$qsh" -f "$QPKG_CONF"
    "$QPKG_SETCFG" dudu-probe Install_Path "$qdir" -f "$QPKG_CONF"
    "$QPKG_SETCFG" dudu-probe RC_Number "$qrc" -f "$QPKG_CONF"
    "$QPKG_SETCFG" dudu-probe Enable TRUE -f "$QPKG_CONF"
    if [[ -x "$QPKG_BIN" ]]; then
      "$QPKG_BIN" --set-rc-seq >/dev/null 2>&1 || true
    fi
    if [[ -x "$QPKG_CLI" ]]; then
      "$QPKG_CLI" --check_official 0 >/dev/null 2>&1 || true
    fi
    "$qsh" restart
    ok "QNAP QTS 常驻服务已启动并设为开机自启 (${qsh})"
  else
    warn "未检测到受支持的 init 系统，请手动后台运行: ${INSTALL_BIN} -config ${CONFIG_FILE}"
  fi
}
status_service() {
  if [[ "$(uname -s)" == "Darwin" ]]; then
    launchctl list | grep com.seakee.dudu-probe || info "dudu-probe 未在运行"
  elif command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl status dudu-probe --no-pager
  elif command -v rc-service >/dev/null 2>&1 && [[ -f "$OPENRC_INIT" ]]; then
    rc-service dudu-probe status
  elif [[ "$(uname -s)" == "Linux" && -f /etc/rc.common && -f "$OPENRC_INIT" ]]; then
    "$OPENRC_INIT" status || true
  elif is_qnap_qts; then
    local qdir
    qdir="$(resolve_qpkg_dir)"
    if [[ -x "${qdir}/dudu-probe.sh" ]]; then
      "${qdir}/dudu-probe.sh" status || true
    else
      info "dudu-probe 未在运行"
    fi
  else
    pgrep -fl dudu-probe || info "dudu-probe 未在运行"
  fi
}

restart_service() {
  require_root
  if [[ "$(uname -s)" == "Darwin" && -f "$LAUNCHD_PLIST" ]]; then
    launchctl unload "$LAUNCHD_PLIST" >/dev/null 2>&1 || true
    launchctl load -w "$LAUNCHD_PLIST"
  elif command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl restart dudu-probe
  elif command -v rc-service >/dev/null 2>&1 && [[ -f "$OPENRC_INIT" ]]; then
    rc-service dudu-probe restart
  elif [[ "$(uname -s)" == "Linux" && -f /etc/rc.common && -f "$OPENRC_INIT" ]]; then
    "$OPENRC_INIT" restart
  elif is_qnap_qts; then
    local qdir
    qdir="$(resolve_qpkg_dir)"
    if [[ -x "${qdir}/dudu-probe.sh" ]]; then
      "${qdir}/dudu-probe.sh" restart
    else
      err "未检测到已注册的 QNAP QTS 服务"
    fi
  else
    err "未检测到已注册的系统服务"
  fi
  ok "dudu-probe 已重启"
}

case "$ACTION" in
  uninstall)
    uninstall_probe
    ;;
  status)
    status_service
    ;;
  restart)
    restart_service
    ;;
  install|upgrade)
    require_root
    download_binary
    write_config
    setup_service
    ;;
esac

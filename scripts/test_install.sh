#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SH="${SCRIPT_DIR}/install.sh"

bash -n "${INSTALL_SH}"

TEST_ROOT="$(mktemp -d)"
trap 'rm -rf "${TEST_ROOT}"' EXIT

FAKE_BIN="${TEST_ROOT}/fake-bin"
WORK_TMP="${TEST_ROOT}/work-tmp"
ARCHIVE_SRC="${TEST_ROOT}/archive-src/dudu-probe_1.0.0_darwin_amd64"
ARCHIVE_FILE="${TEST_ROOT}/dudu-probe_1.0.0_darwin_amd64.tar.gz"
STATE_FILE="${TEST_ROOT}/launchctl.log"

mkdir -p "${FAKE_BIN}" "${WORK_TMP}" "${ARCHIVE_SRC}"

cat >"${ARCHIVE_SRC}/dudu-probe" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "-version" ]]; then
  echo "dudu-probe v1.0.0-test"
  exit 0
fi
exit 0
EOF
chmod 0755 "${ARCHIVE_SRC}/dudu-probe"
tar -C "${TEST_ROOT}/archive-src" -czf "${ARCHIVE_FILE}" "dudu-probe_1.0.0_darwin_amd64"

cat >"${FAKE_BIN}/uname" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  -s) echo "Darwin" ;;
  -m) echo "x86_64" ;;
  *) echo "Darwin" ;;
esac
EOF

cat >"${FAKE_BIN}/id" <<'EOF'
#!/usr/bin/env bash
echo "0"
EOF

cat >"${FAKE_BIN}/curl" <<EOF
#!/usr/bin/env bash
set -euo pipefail
out=""
while [[ \$# -gt 0 ]]; do
  case "\$1" in
    -o)
      out="\$2"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done
cp "${ARCHIVE_FILE}" "\${out}"
EOF

cat >"${FAKE_BIN}/launchctl" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"${STATE_FILE}"
if [[ "\${1:-}" == "list" ]]; then
  echo "12345 0 com.seakee.dudu-probe"
fi
EOF

cat >"${FAKE_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "unexpected systemctl call on Darwin" >&2
exit 99
EOF

cat >"${FAKE_BIN}/rc-service" <<'EOF'
#!/usr/bin/env bash
echo "unexpected rc-service call on Darwin" >&2
exit 99
EOF
cat >"${FAKE_BIN}/tr" <<'EOF'
#!/usr/bin/env bash
# Simulate BusyBox tr without CONFIG_FEATURE_TR_CLASSES (where [:upper:] fails)
if [[ "${1:-}" == "[:upper:]" ]]; then
  echo "Linlx"
  exit 0
fi
exec /usr/bin/tr "$@"
EOF
cat >"${FAKE_BIN}/install" <<'EOF'
#!/usr/bin/env bash
echo "unexpected GNU install call (missing on OpenWrt BusyBox)" >&2
exit 99
EOF

chmod 0755 "${FAKE_BIN}/uname" "${FAKE_BIN}/id" "${FAKE_BIN}/curl" "${FAKE_BIN}/launchctl" "${FAKE_BIN}/systemctl" "${FAKE_BIN}/rc-service" "${FAKE_BIN}/tr" "${FAKE_BIN}/install"
PATCHED_INSTALL="${TEST_ROOT}/install-under-test.sh"
sed \
  -e "s|^INSTALL_BIN=.*|INSTALL_BIN=\"${TEST_ROOT}/usr/local/bin/dudu-probe\"|" \
  -e "s|^CONFIG_DIR=.*|CONFIG_DIR=\"${TEST_ROOT}/etc/dudu-probe\"|" \
  -e "s|^OPENRC_INIT=.*|OPENRC_INIT=\"${TEST_ROOT}/nonexistent-init-dir/dudu-probe\"|" \
  -e "s|^LAUNCHD_PLIST=.*|LAUNCHD_PLIST=\"${TEST_ROOT}/Library/LaunchDaemons/com.seakee.dudu-probe.plist\"|" \
  -e "s|^LAUNCHD_LOG=.*|LAUNCHD_LOG=\"${TEST_ROOT}/var/log/dudu-probe.log\"|" \
  -e "s|^LAUNCHD_ERR=.*|LAUNCHD_ERR=\"${TEST_ROOT}/var/log/dudu-probe.err\"|" \
  -e 's|\${EUID:-\$(id -u)}|\$(id -u)|' \
  "${INSTALL_SH}" >"${PATCHED_INSTALL}"
chmod 0755 "${PATCHED_INSTALL}"

mkdir -p "${TEST_ROOT}/var/log"
touch "${TEST_ROOT}/var/log/dudu-probe.log" "${TEST_ROOT}/var/log/dudu-probe.err"

run_installer() {
  PATH="${FAKE_BIN}:${PATH}" TMPDIR="${WORK_TMP}" \
    bash "${PATCHED_INSTALL}" "$@"
}

run_installer install \
  --version "v1.0.0" \
  --server "http://127.0.0.1:8000" \
  --key "probe_test" \
  --secret "sec_test" \
  --interval 15

test -x "${TEST_ROOT}/usr/local/bin/dudu-probe"
test -f "${TEST_ROOT}/etc/dudu-probe/config.json"
test -f "${TEST_ROOT}/Library/LaunchDaemons/com.seakee.dudu-probe.plist"
test ! -e "${TEST_ROOT}/nonexistent-init-dir/dudu-probe"
test -z "$(find "${WORK_TMP}" -mindepth 1 -maxdepth 1 -print -quit)"

run_installer status | grep -q "com.seakee.dudu-probe"
run_installer restart
run_installer upgrade --version "v1.0.0"
grep -q '"report_interval_sec": 15' "${TEST_ROOT}/etc/dudu-probe/config.json"
test -z "$(find "${WORK_TMP}" -mindepth 1 -maxdepth 1 -print -quit)"

run_installer uninstall
for removed in \
  "${TEST_ROOT}/usr/local/bin/dudu-probe" \
  "${TEST_ROOT}/etc/dudu-probe" \
  "${TEST_ROOT}/Library/LaunchDaemons/com.seakee.dudu-probe.plist" \
  "${TEST_ROOT}/var/log/dudu-probe.log" \
  "${TEST_ROOT}/var/log/dudu-probe.err"; do
  if [[ -e "${removed}" ]]; then
    echo "expected uninstall to remove ${removed}" >&2
    exit 1
  fi
done

# Verify mirror download fallback & OpenWrt procd custom init preservation during upgrade
MIRROR_TEST_ROOT="$(mktemp -d)"
trap 'rm -rf "${TEST_ROOT}" "${MIRROR_TEST_ROOT}"' EXIT
mkdir -p "${MIRROR_TEST_ROOT}/bin" "${MIRROR_TEST_ROOT}/etc/init.d" "${MIRROR_TEST_ROOT}/etc/dudu-probe" "${MIRROR_TEST_ROOT}/usr/local/bin" "${MIRROR_TEST_ROOT}/tmp"

cat >"${MIRROR_TEST_ROOT}/bin/uname" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  -s) echo "Linux" ;;
  -m) echo "x86_64" ;;
  *) echo "Linux" ;;
esac
EOF
cat >"${MIRROR_TEST_ROOT}/bin/id" <<'EOF'
#!/usr/bin/env bash
echo "0"
EOF
cat >"${MIRROR_TEST_ROOT}/bin/curl" <<EOF
#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
while [[ \$# -gt 0 ]]; do
  case "\$1" in
    -o) out="\$2"; shift 2 ;;
    -w) shift 2 ;;
    --connect-timeout|--retry) shift 2 ;;
    -*) shift ;;
    *) url="\$1"; shift ;;
  esac
done
if [[ "\$url" == *"bad-mirror.example"* ]]; then
  exit 35
fi
cp "${ARCHIVE_FILE}" "\${out}"
EOF
chmod 0755 "${MIRROR_TEST_ROOT}/bin/uname" "${MIRROR_TEST_ROOT}/bin/id" "${MIRROR_TEST_ROOT}/bin/curl"
cp "${FAKE_BIN}/tr" "${FAKE_BIN}/install" "${MIRROR_TEST_ROOT}/bin/"

touch "${MIRROR_TEST_ROOT}/etc/rc.common"
cat >"${MIRROR_TEST_ROOT}/etc/dudu-probe/config.json" <<'EOF'
{"server_url":"http://127.0.0.1:8000","node_key":"k","secret":"s"}
EOF
OPENWRT_LOG="${MIRROR_TEST_ROOT}/openwrt-init.log"
cat >"${MIRROR_TEST_ROOT}/etc/init.d/dudu-probe" <<EOF
#!/usr/bin/env bash
# custom marker: procd_set_param group nogroup
echo "\$*" >>"${OPENWRT_LOG}"
if [[ "\${1:-}" == "running" ]]; then
  exit 0
fi
exit 0
EOF
chmod 0755 "${MIRROR_TEST_ROOT}/etc/init.d/dudu-probe"

OPENWRT_INSTALL="${MIRROR_TEST_ROOT}/install-openwrt.sh"
sed \
  -e "s|/run/systemd/system|${MIRROR_TEST_ROOT}/no-systemd|g" \
  -e "s|/etc/rc.common|${MIRROR_TEST_ROOT}/etc/rc.common|g" \
  -e "s|-d /etc/init.d|-d ${MIRROR_TEST_ROOT}/etc/init.d|g" \
  -e "s|^INSTALL_BIN=.*|INSTALL_BIN=\"${MIRROR_TEST_ROOT}/usr/local/bin/dudu-probe\"|" \
  -e "s|^CONFIG_DIR=.*|CONFIG_DIR=\"${MIRROR_TEST_ROOT}/etc/dudu-probe\"|" \
  -e "s|^OPENRC_INIT=.*|OPENRC_INIT=\"${MIRROR_TEST_ROOT}/etc/init.d/dudu-probe\"|" \
  -e 's|\${EUID:-\$(id -u)}|\$(id -u)|' \
  "${INSTALL_SH}" >"${OPENWRT_INSTALL}"
chmod 0755 "${OPENWRT_INSTALL}"

PATH="${MIRROR_TEST_ROOT}/bin:${PATH}" TMPDIR="${MIRROR_TEST_ROOT}/tmp" \
  bash "${OPENWRT_INSTALL}" upgrade --mirror "https://bad-mirror.example" --version "v1.0.0"

grep -q "procd_set_param group nogroup" "${MIRROR_TEST_ROOT}/etc/init.d/dudu-probe"
if grep -q "^stop$" "${OPENWRT_LOG}"; then
  echo "expected upgrade not to call stop_service before atomic binary swap" >&2
  exit 1
fi
grep -q "^restart$" "${OPENWRT_LOG}"
test -x "${MIRROR_TEST_ROOT}/usr/local/bin/dudu-probe"

# Verify systemd upgrade writes KillMode=process, avoids stop_service, and restarts via systemd-run in service cgroup
SYSTEMD_TEST_ROOT="$(mktemp -d)"
trap 'rm -rf "${TEST_ROOT}" "${MIRROR_TEST_ROOT}" "${SYSTEMD_TEST_ROOT}"' EXIT
mkdir -p "${SYSTEMD_TEST_ROOT}/bin" "${SYSTEMD_TEST_ROOT}/run/systemd/system" "${SYSTEMD_TEST_ROOT}/etc/systemd/system" "${SYSTEMD_TEST_ROOT}/etc/dudu-probe" "${SYSTEMD_TEST_ROOT}/usr/local/bin" "${SYSTEMD_TEST_ROOT}/tmp"
cp "${MIRROR_TEST_ROOT}/bin/uname" "${MIRROR_TEST_ROOT}/bin/id" "${MIRROR_TEST_ROOT}/bin/curl" "${FAKE_BIN}/tr" "${FAKE_BIN}/install" "${SYSTEMD_TEST_ROOT}/bin/"
SYSTEMD_LOG="${SYSTEMD_TEST_ROOT}/systemd.log"
cat >"${SYSTEMD_TEST_ROOT}/bin/systemctl" <<EOF
#!/usr/bin/env bash
echo "systemctl \$*" >>"${SYSTEMD_LOG}"
exit 0
EOF
cat >"${SYSTEMD_TEST_ROOT}/bin/systemd-run" <<EOF
#!/usr/bin/env bash
echo "systemd-run \$*" >>"${SYSTEMD_LOG}"
exit 0
EOF
chmod 0755 "${SYSTEMD_TEST_ROOT}/bin/systemctl" "${SYSTEMD_TEST_ROOT}/bin/systemd-run"
cat >"${SYSTEMD_TEST_ROOT}/etc/dudu-probe/config.json" <<'EOF'
{"server_url":"http://127.0.0.1:8000","node_key":"k","secret":"s"}
EOF
echo "0::/system.slice/dudu-probe.service" >"${SYSTEMD_TEST_ROOT}/cgroup"
SYSTEMD_INSTALL="${SYSTEMD_TEST_ROOT}/install-systemd.sh"
sed \
  -e "s|/run/systemd/system|${SYSTEMD_TEST_ROOT}/run/systemd/system|g" \
  -e "s|/proc/self/cgroup|${SYSTEMD_TEST_ROOT}/cgroup|g" \
  -e "s|^INSTALL_BIN=.*|INSTALL_BIN=\"${SYSTEMD_TEST_ROOT}/usr/local/bin/dudu-probe\"|" \
  -e "s|^CONFIG_DIR=.*|CONFIG_DIR=\"${SYSTEMD_TEST_ROOT}/etc/dudu-probe\"|" \
  -e "s|^SYSTEMD_UNIT=.*|SYSTEMD_UNIT=\"${SYSTEMD_TEST_ROOT}/etc/systemd/system/dudu-probe.service\"|" \
  -e 's|\${EUID:-\$(id -u)}|\$(id -u)|' \
  "${INSTALL_SH}" >"${SYSTEMD_INSTALL}"
chmod 0755 "${SYSTEMD_INSTALL}"

PATH="${SYSTEMD_TEST_ROOT}/bin:${PATH}" TMPDIR="${SYSTEMD_TEST_ROOT}/tmp" \
  bash "${SYSTEMD_INSTALL}" upgrade --version "v1.0.0"

grep -q "^KillMode=process$" "${SYSTEMD_TEST_ROOT}/etc/systemd/system/dudu-probe.service"
if grep -q "systemctl stop dudu-probe" "${SYSTEMD_LOG}"; then
  echo "expected systemd upgrade not to invoke systemctl stop before binary swap" >&2
  exit 1
fi
grep -q "^systemd-run --quiet systemctl restart dudu-probe$" "${SYSTEMD_LOG}"
test -x "${SYSTEMD_TEST_ROOT}/usr/local/bin/dudu-probe"

# Verify QNAP QTS install/upgrade writes complete QPKG metadata, invokes rc/check hooks, and guards start/stop cleanly
QTS_TEST_ROOT="$(mktemp -d)"
trap 'rm -rf "${TEST_ROOT}" "${MIRROR_TEST_ROOT}" "${SYSTEMD_TEST_ROOT}" "${QTS_TEST_ROOT}"' EXIT
mkdir -p \
  "${QTS_TEST_ROOT}/bin" \
  "${QTS_TEST_ROOT}/sbin" \
  "${QTS_TEST_ROOT}/etc/config" \
  "${QTS_TEST_ROOT}/etc/dudu-probe" \
  "${QTS_TEST_ROOT}/usr/local/bin" \
  "${QTS_TEST_ROOT}/var/run" \
  "${QTS_TEST_ROOT}/qpkg/dudu-probe" \
  "${QTS_TEST_ROOT}/tmp"

cp "${MIRROR_TEST_ROOT}/bin/uname" "${MIRROR_TEST_ROOT}/bin/id" "${FAKE_BIN}/tr" "${FAKE_BIN}/install" "${QTS_TEST_ROOT}/bin/"

# Fake pidof that inspects our fake dudu-probe child pid file if present
QTS_PROBE_PID_FILE="${QTS_TEST_ROOT}/var/run/fake-probe.pid"
cat >"${QTS_TEST_ROOT}/bin/pidof" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "dudu-probe" && -f "${QTS_PROBE_PID_FILE}" ]]; then
  pid="\$(cat "${QTS_PROBE_PID_FILE}" 2>/dev/null || true)"
  if [[ -n "\$pid" ]] && kill -0 "\$pid" 2>/dev/null; then
    echo "\$pid"
    exit 0
  fi
fi
exit 1
EOF

# Replace archive binary with a long-running fake dudu-probe for QTS start/stop test
QTS_ARCHIVE_SRC="${QTS_TEST_ROOT}/archive-src/dudu-probe_1.0.0_linux_amd64"
QTS_ARCHIVE_FILE="${QTS_TEST_ROOT}/dudu-probe_1.0.0_linux_amd64.tar.gz"
mkdir -p "${QTS_ARCHIVE_SRC}"
cat >"${QTS_ARCHIVE_SRC}/dudu-probe" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "-version" ]]; then
  echo "dudu-probe v1.0.0"
  exit 0
fi
echo "\$\$" >"${QTS_PROBE_PID_FILE}"
trap 'rm -f "${QTS_PROBE_PID_FILE}"; exit 0' TERM INT
while true; do sleep 1; done
EOF
chmod 0755 "${QTS_ARCHIVE_SRC}/dudu-probe"
tar -C "${QTS_TEST_ROOT}/archive-src" -czf "${QTS_ARCHIVE_FILE}" "dudu-probe_1.0.0_linux_amd64"

cat >"${QTS_TEST_ROOT}/bin/curl" <<EOF
#!/usr/bin/env bash
out=""
while [[ \$# -gt 0 ]]; do
  case "\$1" in
    -o) out="\$2"; shift 2 ;;
    *) shift ;;
  esac
done
cp "${QTS_ARCHIVE_FILE}" "\$out"
EOF

QTS_CONF="${QTS_TEST_ROOT}/etc/config/qpkg.conf"
QTS_HOOK_LOG="${QTS_TEST_ROOT}/qts-hooks.log"
cat >"${QTS_CONF}" <<EOF
[dudu-probe]
Name = dudu-probe
Install_Path = ${QTS_TEST_ROOT}/qpkg/dudu-probe
Date = 2026-11-27
RC_Number = 188
Enable = FALSE
Incomplete_Conf = 1
EOF

cat >"${QTS_TEST_ROOT}/sbin/getcfg" <<'EOF'
#!/usr/bin/env bash
section="$1"
field="$2"
shift 2
default_val=""
file=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -d) default_val="$2"; shift 2 ;;
    -f) file="$2"; shift 2 ;;
    -u) shift ;;
    *) shift ;;
  esac
done
if [[ ! -f "$file" ]]; then
  echo "$default_val"
  exit 0
fi
val="$(awk -v sec="[$section]" -v key="$field" '
  $0 == sec { in_sec = 1; next }
  /^\[/ { in_sec = 0 }
  in_sec {
    sub(/^[ \t]+/, "")
    if (index($0, key " =") == 1 || index($0, key "=") == 1) {
      sub(/^[^=]+=[ \t]*/, "")
      print
      found = 1
      exit
    }
  }
' "$file")"
if [[ -n "$val" ]]; then
  echo "$val"
else
  echo "$default_val"
fi
EOF

cat >"${QTS_TEST_ROOT}/sbin/setcfg" <<'EOF'
#!/usr/bin/env bash
section="$1"
field="$2"
value="$3"
shift 3
file=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -f) file="$2"; shift 2 ;;
    *) shift ;;
  esac
done
touch "$file"
tmp="${file}.tmp.$$"
awk -v sec="[$section]" -v key="$field" -v val="$value" '
  BEGIN { in_sec = 0; seen_sec = 0; updated = 0 }
  $0 == sec {
    in_sec = 1; seen_sec = 1; print; next
  }
  /^\[/ {
    if (in_sec && !updated) {
      print key " = " val
      updated = 1
    }
    in_sec = 0
    print
    next
  }
  in_sec && ($0 ~ "^[ \t]*" key "[ \t]*=") {
    if (!updated) {
      print key " = " val
      updated = 1
    }
    next
  }
  { print }
  END {
    if (!seen_sec) {
      print ""
      print sec
      print key " = " val
    } else if (in_sec && !updated) {
      print key " = " val
    }
  }
' "$file" >"$tmp"
mv -f "$tmp" "$file"
EOF

cat >"${QTS_TEST_ROOT}/sbin/rmcfg" <<'EOF'
#!/usr/bin/env bash
section="$1"
shift
file=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -f) file="$2"; shift 2 ;;
    *) shift ;;
  esac
done
tmp="${file}.tmp.$$"
awk -v sec="[$section]" '
  $0 == sec { skip = 1; next }
  /^\[/ { skip = 0 }
  !skip { print }
' "$file" >"$tmp"
mv -f "$tmp" "$file"
EOF

# Mimic real QTS /sbin/qpkg --set-rc-seq returning non-zero count (e.g., 35)
cat >"${QTS_TEST_ROOT}/sbin/qpkg" <<EOF
#!/usr/bin/env bash
echo "qpkg \$*" >>"${QTS_HOOK_LOG}"
exit 35
EOF

cat >"${QTS_TEST_ROOT}/sbin/qpkg_cli" <<EOF
#!/usr/bin/env bash
echo "qpkg_cli \$*" >>"${QTS_HOOK_LOG}"
exit 0
EOF

chmod 0755 \
  "${QTS_TEST_ROOT}/bin/pidof" \
  "${QTS_TEST_ROOT}/bin/curl" \
  "${QTS_TEST_ROOT}/sbin/getcfg" \
  "${QTS_TEST_ROOT}/sbin/setcfg" \
  "${QTS_TEST_ROOT}/sbin/rmcfg" \
  "${QTS_TEST_ROOT}/sbin/qpkg" \
  "${QTS_TEST_ROOT}/sbin/qpkg_cli"

cat >"${QTS_TEST_ROOT}/qpkg/dudu-probe/config.json" <<'EOF'
{"server_url":"http://127.0.0.1:8000","node_key":"k","secret":"s"}
EOF

QTS_INSTALL="${QTS_TEST_ROOT}/install-qts.sh"
sed \
  -e "s|/run/systemd/system|${QTS_TEST_ROOT}/no-systemd|g" \
  -e "s|/etc/rc.common|${QTS_TEST_ROOT}/no-openwrt|g" \
  -e "s|^INSTALL_BIN=.*|INSTALL_BIN=\"${QTS_TEST_ROOT}/usr/local/bin/dudu-probe\"|" \
  -e "s|^CONFIG_DIR=.*|CONFIG_DIR=\"${QTS_TEST_ROOT}/etc/dudu-probe\"|" \
  -e "s|^QPKG_CONF=.*|QPKG_CONF=\"${QTS_CONF}\"|" \
  -e "s|^QPKG_GETCFG=.*|QPKG_GETCFG=\"${QTS_TEST_ROOT}/sbin/getcfg\"|" \
  -e "s|^QPKG_SETCFG=.*|QPKG_SETCFG=\"${QTS_TEST_ROOT}/sbin/setcfg\"|" \
  -e "s|^QPKG_RMCFG=.*|QPKG_RMCFG=\"${QTS_TEST_ROOT}/sbin/rmcfg\"|" \
  -e "s|^QPKG_BIN=.*|QPKG_BIN=\"${QTS_TEST_ROOT}/sbin/qpkg\"|" \
  -e "s|^QPKG_CLI=.*|QPKG_CLI=\"${QTS_TEST_ROOT}/sbin/qpkg_cli\"|" \
  -e "s|^QPKG_SUP_PID_FILE=.*|QPKG_SUP_PID_FILE=\"${QTS_TEST_ROOT}/var/run/dudu-probe-supervisor.pid\"|" \
  -e 's|\${EUID:-\$(id -u)}|\$(id -u)|' \
  "${INSTALL_SH}" >"${QTS_INSTALL}"
chmod 0755 "${QTS_INSTALL}"

PATH="${QTS_TEST_ROOT}/bin:${PATH}" TMPDIR="${QTS_TEST_ROOT}/tmp" \
  bash "${QTS_INSTALL}" upgrade --version "v1.0.0"

grep -q '^QPKG_File = dudu-probe\.qpkg$' "${QTS_CONF}"
grep -q '^Class = null$' "${QTS_CONF}"
grep -q '^Date = 2026-11-27$' "${QTS_CONF}"
grep -q '^RC_Number = 188$' "${QTS_CONF}"
grep -q '^Build = [0-9]\{8\}$' "${QTS_CONF}"
grep -q '^Enable = TRUE$' "${QTS_CONF}"
grep -q '^qpkg --set-rc-seq$' "${QTS_HOOK_LOG}"
grep -q '^qpkg_cli --check_official 0$' "${QTS_HOOK_LOG}"

sleep 1
PATH="${QTS_TEST_ROOT}/bin:${PATH}" "${QTS_TEST_ROOT}/qpkg/dudu-probe/dudu-probe.sh" status | grep -q "dudu-probe is running"
SUP_PID="$(cat "${QTS_TEST_ROOT}/var/run/dudu-probe-supervisor.pid")"
kill -0 "${SUP_PID}"

PATH="${QTS_TEST_ROOT}/bin:${PATH}" "${QTS_TEST_ROOT}/qpkg/dudu-probe/dudu-probe.sh" stop
if kill -0 "${SUP_PID}" 2>/dev/null; then
  echo "expected QTS supervisor to exit cleanly on stop" >&2
  exit 1
fi
if PATH="${QTS_TEST_ROOT}/bin:${PATH}" "${QTS_TEST_ROOT}/qpkg/dudu-probe/dudu-probe.sh" status >/dev/null 2>&1; then
  echo "expected dudu-probe to remain stopped after stop" >&2
  exit 1
fi

"${QTS_TEST_ROOT}/sbin/setcfg" dudu-probe Enable FALSE -f "${QTS_CONF}"
if PATH="${QTS_TEST_ROOT}/bin:${PATH}" "${QTS_TEST_ROOT}/qpkg/dudu-probe/dudu-probe.sh" start >/dev/null 2>&1; then
  echo "expected dudu-probe.sh start to refuse launch when Enable=FALSE" >&2
  exit 1
fi

PATH="${QTS_TEST_ROOT}/bin:${PATH}" TMPDIR="${QTS_TEST_ROOT}/tmp" \
  bash "${QTS_INSTALL}" uninstall
test ! -d "${QTS_TEST_ROOT}/qpkg/dudu-probe"
if grep -q '^\[dudu-probe\]$' "${QTS_CONF}"; then
  echo "expected uninstall to remove [dudu-probe] section from qpkg.conf" >&2
  exit 1
fi
test "$(grep -c '^qpkg --set-rc-seq$' "${QTS_HOOK_LOG}")" -eq 2

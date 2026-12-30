#!/usr/bin/env bash
# Adds this Linux computer to Sentinel-AI. Run from the unpacked folder:
#   sudo ./install.sh                 install
#   sudo ./install.sh --server ADDR   ADDR = network address of the Sentinel-AI computer, when its name is not found
#   ./install.sh --test               only check that the Sentinel-AI computer answers; changes nothing
#   sudo ./install.sh --remove        stop sending logs and put the old Filebeat settings back
# It downloads Filebeat from Elastic (artifacts.elastic.co) and checks the file. It opens no port and holds no password.
set -euo pipefail
VERSION=9.5.2
HERE=$(cd "$(dirname "$0")" && pwd)
ACTION=install SERVER=""
while [ $# -gt 0 ]; do
  case "$1" in
    --server) [ $# -ge 2 ] || { echo "--server needs an address" >&2; exit 2; }; SERVER=$2; shift ;;
    --test) ACTION=test ;;
    --remove) ACTION=remove ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
stop() { echo "STOPPED: $*" >&2; exit 1; }
case "$SERVER" in *[!0-9.]*) echo "--server needs an address like 192.168.1.20" >&2; exit 2 ;; esac
NAME=$(tr -d '\r\n ' < "$HERE/server.txt")  # the name in the server's certificate; it is always checked
MARK="# added by Sentinel-AI"

check_connection() {
  command -v openssl >/dev/null || stop "openssl is missing; install it with your package manager"
  if timeout 10 openssl s_client -connect "${SERVER:-$NAME}:5044" -servername "$NAME" -CAfile "$HERE/server-ca.pem" -verify_hostname "$NAME" -verify_return_error </dev/null >/dev/null 2>&1; then
    echo "OK    encrypted connection to $NAME${SERVER:+ at $SERVER}"; return 0
  fi
  echo "      no verified connection to $NAME${SERVER:+ at $SERVER}"
  return 1
}
HELP="the Sentinel-AI computer did not answer. Is it on, in the same network, and is its address right (--server)?"
if [ "$ACTION" = test ]; then check_connection || stop "$HELP"; echo "RESULT: OK (nothing was changed)"; exit 0; fi

[ "$(id -u)" = 0 ] || stop "run this with sudo"
command -v systemctl >/dev/null && command -v journalctl >/dev/null || stop "this needs a Linux system with systemd"
if [ "$ACTION" = remove ]; then
  systemctl disable --now filebeat 2>/dev/null || true
  rm -f /etc/audit/rules.d/sentinel.rules /etc/filebeat/sentinel-ca.pem
  sed -i "/$MARK\$/d" /etc/hosts
  if [ -f /etc/filebeat/filebeat.yml.before-sentinel ]; then mv /etc/filebeat/filebeat.yml.before-sentinel /etc/filebeat/filebeat.yml; fi
  if command -v augenrules >/dev/null; then augenrules --load >/dev/null 2>&1 || true; fi
  echo "RESULT: OK, no more logs are sent. Filebeat and auditd are still installed; remove them with your package manager."
  exit 0
fi

check_connection || stop "$HELP"
if command -v apt-get >/dev/null; then KIND=deb; elif command -v rpm >/dev/null; then KIND=rpm; else stop "only .deb and .rpm systems are supported (Ubuntu, Debian, Kali, Fedora, RHEL)"; fi
case "$KIND-$(uname -m)" in
  deb-x86_64) ARCH=amd64 ;; deb-aarch64) ARCH=arm64 ;; rpm-x86_64) ARCH=x86_64 ;; rpm-aarch64) ARCH=aarch64 ;;
  *) stop "no Filebeat package for $(uname -m)" ;;
esac

if command -v filebeat >/dev/null; then
  echo "OK    Filebeat is already installed: $(filebeat version | cut -c1-40)"
  if [ -f /etc/filebeat/filebeat.yml ] && systemctl is-active --quiet filebeat && ! grep -q "sentinel-auth" /etc/filebeat/filebeat.yml; then
    stop "Filebeat already sends logs somewhere else on this computer, so it was left unchanged"
  fi
else
  FILE="filebeat-$VERSION-$ARCH.$KIND"; TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
  command -v curl >/dev/null || stop "curl is missing; install it with your package manager"
  echo "      downloading $FILE from artifacts.elastic.co"
  curl -fsSL -o "$TMP/$FILE" "https://artifacts.elastic.co/downloads/beats/filebeat/$FILE"
  curl -fsSL -o "$TMP/$FILE.sha512" "https://artifacts.elastic.co/downloads/beats/filebeat/$FILE.sha512"
  (cd "$TMP" && sha512sum -c "$FILE.sha512") || stop "the downloaded file is damaged"
  if [ "$KIND" = deb ]; then dpkg -i "$TMP/$FILE"; else rpm -i "$TMP/$FILE"; fi
  echo "OK    Filebeat $VERSION installed"
fi

if ! command -v auditctl >/dev/null; then
  if [ "$KIND" = deb ]; then apt-get install -y auditd || true; elif command -v dnf >/dev/null; then dnf install -y audit || true; fi
fi
if command -v auditctl >/dev/null; then
  install -m 0640 "$HERE/sentinel-audit.rules" /etc/audit/rules.d/sentinel.rules
  systemctl enable --now auditd >/dev/null 2>&1 || true
  if augenrules --load >/dev/null 2>&1 && auditctl -l | grep -q sentinel_; then echo "OK    audit rules loaded"
  else echo "WARN  audit rules are saved but not active yet; restart the computer"; fi
else
  echo "WARN  auditd could not be installed. Logins and system errors are sent, commands and file changes are not."
fi

if [ -n "$SERVER" ]; then sed -i "/$MARK\$/d" /etc/hosts; echo "$SERVER $NAME $MARK" >> /etc/hosts; fi
if [ -f /etc/filebeat/filebeat.yml ] && [ ! -f /etc/filebeat/filebeat.yml.before-sentinel ]; then cp -p /etc/filebeat/filebeat.yml /etc/filebeat/filebeat.yml.before-sentinel; fi
install -m 0644 "$HERE/server-ca.pem" /etc/filebeat/sentinel-ca.pem
sed "s|@SERVER@|$NAME|" "$HERE/filebeat.template.yml" > /etc/filebeat/filebeat.yml
chown root:root /etc/filebeat/filebeat.yml; chmod 0600 /etc/filebeat/filebeat.yml
filebeat test config || stop "Filebeat does not accept the settings"
filebeat test output || stop "Filebeat cannot reach the Sentinel-AI computer"
systemctl enable filebeat >/dev/null 2>&1
systemctl restart filebeat
sleep 5
systemctl is-active --quiet filebeat || stop "Filebeat did not stay running; see: journalctl -u filebeat"
echo "RESULT: OK. $(hostname) should appear under Monitored Computers in a few minutes."

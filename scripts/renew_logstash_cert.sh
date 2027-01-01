#!/bin/sh
# New Logstash certificate that other computers can check: adds this PC's name and addresses to the local names.
# Signed by the existing project CA, so clients that already trust the CA need no change. The old files are kept as *.bak-<time>.
# Usage (Git Bash):  sh scripts/renew_logstash_cert.sh <address> [more addresses]
# Then:              cd "phase-1/Sentinel AI" && docker compose restart logstash
# Not run in our set-up yet: needed only when another computer sends logs here. It reads the CA key and replaces the live
# certificate, so the project owner runs it on purpose.
# Based on our group member's script (repository Umair1103/Sentinel-AI, commit b0b8500).
set -eu
[ $# -gt 0 ] || { echo "give at least one LAN address of this PC"; exit 1; }
C="$(cd "$(dirname "$0")/.." && pwd)/phase-1/Sentinel AI/elasticsearch/config/certs"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
H=$(hostname)
SAN="DNS:logstash,DNS:sentinel-logstash,DNS:localhost,DNS:host.docker.internal,DNS:$H,DNS:$H.local,IP:127.0.0.1"
for a in "$@"; do SAN="$SAN,IP:$a"; done
openssl pkcs12 -in "$C/extracted/ca/ca.p12" -passin pass: -nocerts -nodes -out "$W/ca.key" 2>/dev/null
openssl genrsa -out "$W/new.rsa" 2048 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in "$W/new.rsa" -out "$W/logstash.key"
openssl req -new -key "$W/logstash.key" -subj "//CN=logstash" -out "$W/req.csr"
printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$SAN" > "$W/ext"
openssl x509 -req -in "$W/req.csr" -CA "$C/logstash/elasticsearch-ca.pem" -CAkey "$W/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
  -days 825 -sha256 -extfile "$W/ext" -out "$W/logstash.crt" 2>/dev/null
openssl verify -CAfile "$C/logstash/elasticsearch-ca.pem" "$W/logstash.crt"
T=$(date +%Y%m%d%H%M%S)
for f in crt key; do cp "$C/logstash/logstash.$f" "$C/logstash/logstash.$f.bak-$T"; cat "$W/logstash.$f" > "$C/logstash/logstash.$f"; done
openssl x509 -in "$C/logstash/logstash.crt" -noout -enddate -ext subjectAltName

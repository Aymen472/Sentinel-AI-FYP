#!/usr/bin/env bash
# Builds dist/sentinel-linux-endpoint.tar.gz for other Linux computers. It holds no password and no private key.
#   bash endpoints/linux/build_package.sh [name of the Sentinel-AI computer, as in its certificate]
set -euo pipefail
cd "$(dirname "$0")"
CA="../../phase-1/Sentinel AI/elasticsearch/config/certs/logstash/elasticsearch-ca.pem"
if grep -q "PRIVATE KEY" "$CA"; then echo "the CA file holds a private key" >&2; exit 1; fi
N=sentinel-linux-endpoint; mkdir -p "dist/$N"
for f in install.sh filebeat.template.yml sentinel-audit.rules README.md; do tr -d '\r' < "$f" > "dist/$N/$f"; done
tr -d '\r' < "$CA" > "dist/$N/server-ca.pem"
NAME=${1:-$(hostname)}
openssl x509 -in "$(dirname "$CA")/logstash.crt" -noout -checkhost "$NAME" | grep -q "does match" || { echo "$NAME is not in the server certificate" >&2; exit 1; }
printf '%s\n' "$NAME" > "dist/$N/server.txt"
tar czf "dist/$N.tar.gz" -C dist --owner=0 --group=0 --mode='u=rwX,go=rX,a+X' "$N"
ls -l "dist/$N.tar.gz"

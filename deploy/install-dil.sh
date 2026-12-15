#!/bin/sh
# Install/upgrade onetime-dil (DIL-lite public download links) on a Debian/Ubuntu host.
# Run as root from the repo root. Idempotent: never overwrites an existing config.
set -eu
apt-get install -y -qq python3 >/dev/null
id onetime-dil >/dev/null 2>&1 || useradd --system --home-dir /var/lib/onetime-dil \
  --no-create-home --shell /usr/sbin/nologin onetime-dil
install -d -m 755 /opt/onetime-dil/onetime_drop/dil
install -m 644 onetime_drop/__init__.py /opt/onetime-dil/onetime_drop/
install -m 644 onetime_drop/dil/*.py /opt/onetime-dil/onetime_drop/dil/
install -d -m 750 -o root -g onetime-dil /etc/onetime-dil
install -d -m 700 -o onetime-dil -g onetime-dil /var/lib/onetime-dil
FRESH=0
if [ ! -f /etc/onetime-dil/dil.toml ]; then
  install -m 640 -o root -g onetime-dil deploy/dil.example.toml /etc/onetime-dil/dil.toml
  FRESH=1
fi
chgrp onetime-dil /etc/onetime-dil/dil.toml && chmod 640 /etc/onetime-dil/dil.toml
install -m 755 deploy/onetime-dil-wrapper.sh /usr/local/bin/onetime-dil
install -m 644 deploy/onetime-dil.service /etc/systemd/system/onetime-dil.service
systemctl daemon-reload
systemctl enable onetime-dil >/dev/null 2>&1
if [ "$FRESH" = 1 ]; then
  echo "Installed. Edit /etc/onetime-dil/dil.toml, add the reverse-proxy route"
  echo "(deploy/traefik-dil.example.yaml), then: systemctl start onetime-dil"
  exit 0
fi
systemctl restart onetime-dil
systemctl is-active onetime-dil

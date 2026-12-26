#!/bin/sh
# ai-interceptor installer (Debian/Ubuntu with Apache 2.4). Run as root.
#   ./install.sh [path/to/ai-interceptor-binary]
# Installs binary, user, directories, systemd units and an example config. Does NOT touch your vhost:
# add "Include /etc/ai-interceptor/apache-vhost.conf" yourself, start in mode "shadow", check, then "enforce".
set -eu
BIN="${1:-target/x86_64-unknown-linux-musl/release/ai-interceptor}"
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ -x "$BIN" ] || { echo "binary not found: $BIN (cargo build --release --target x86_64-unknown-linux-musl)"; exit 1; }
for p in ipset iptables ip6tables curl gzip; do command -v $p >/dev/null || { echo "missing: $p (apt install ipset iptables curl gzip)"; exit 1; }; done

id aii >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin aii
install -m 0755 "$BIN" /usr/bin/ai-interceptor
install -d -m 0750 -o aii -g aii /var/lib/ai-interceptor /var/lib/ai-interceptor/lists
install -d -m 0750 -o aii -g aii /var/log/ai-interceptor
install -d -m 0755 /etc/ai-interceptor
[ -f /etc/ai-interceptor/config.json ] || install -m 0640 -g aii config/example.json /etc/ai-interceptor/config.json
install -m 0644 packaging/apache/ai-interceptor.conf /etc/ai-interceptor/apache-vhost.conf
install -m 0644 packaging/logrotate/ai-interceptor /etc/logrotate.d/ai-interceptor   # logs kept 14 days
for l in allow deny observe; do [ -f /etc/ai-interceptor/$l.list ] || install -m 0644 config/$l.list /etc/ai-interceptor/$l.list; done
install -m 0644 packaging/systemd/ai-interceptor-*.service packaging/systemd/ai-interceptor-*.timer /etc/systemd/system/
install -m 0644 packaging/systemd/ai-interceptor.tmpfiles /etc/tmpfiles.d/ai-interceptor.conf
systemd-tmpfiles --create /etc/tmpfiles.d/ai-interceptor.conf
command -v a2enmod >/dev/null && a2enmod -q rewrite headers >/dev/null || true
systemctl daemon-reload
su -s /bin/sh aii -c "/usr/bin/ai-interceptor lists" || true
systemctl enable --now ai-interceptor-enforce.service ai-interceptor-watch.timer ai-interceptor-lists.timer
echo
echo "installed. next:"
echo "  1. edit /etc/ai-interceptor/config.json (always_allow, bots, paths) – mode stays \"shadow\""
echo "  2. Include /etc/ai-interceptor/apache-vhost.conf in your <VirtualHost *:443>, apachectl configtest && systemctl reload apache2"
echo "  3. watch: ai-interceptor status · tail -f /var/log/ai-interceptor/events.log · ai-interceptor replay /var/log/apache2/access.log"
echo "  4. when it looks right: \"mode\": \"enforce\" (picked up within 10 s)"

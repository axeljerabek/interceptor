#!/bin/sh
# Builds dist/ai-interceptor_<version>_amd64.deb (static binary, runs on any x86_64 Linux).
set -eu
cd "$(dirname "$0")"
cargo build --release --target x86_64-unknown-linux-musl
V=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
R=dist/deb; rm -rf "$R"; mkdir -p "$R/DEBIAN" "$R/usr/bin" "$R/etc/ai-interceptor" "$R/lib/systemd/system" "$R/usr/lib/tmpfiles.d" "$R/usr/share/doc/ai-interceptor"
install -m 0755 target/x86_64-unknown-linux-musl/release/ai-interceptor "$R/usr/bin/"
install -m 0640 config/example.json "$R/etc/ai-interceptor/config.json"
install -m 0644 packaging/apache/ai-interceptor.conf "$R/etc/ai-interceptor/apache-vhost.conf"
mkdir -p "$R/etc/logrotate.d"; install -m 0644 packaging/logrotate/ai-interceptor "$R/etc/logrotate.d/ai-interceptor"
install -m 0644 config/allow.list "$R/etc/ai-interceptor/allow.list"
install -m 0644 config/deny.list "$R/etc/ai-interceptor/deny.list"
install -m 0644 config/observe.list "$R/etc/ai-interceptor/observe.list"
install -m 0644 packaging/systemd/ai-interceptor-*.service packaging/systemd/ai-interceptor-*.timer "$R/lib/systemd/system/"
install -m 0644 packaging/systemd/ai-interceptor.tmpfiles "$R/usr/lib/tmpfiles.d/ai-interceptor.conf"
install -m 0644 README.md "$R/usr/share/doc/ai-interceptor/"
cat > "$R/DEBIAN/control" <<CTL
Package: ai-interceptor
Version: $V
Architecture: amd64
Maintainer: ai-interceptor maintainers
Depends: ipset, iptables, curl, gzip
Recommends: apache2
Section: net
Priority: optional
Description: Zero-trust request gate for Apache
 Lets verified crawlers (published networks only) and real browsers in; keeps AI agents,
 scripts, fake bots, scraper swarms and exploit probes out. Includes a firewall service,
 a guard agent (every 2 minutes) and an automatic emergency brake.
CTL
printf '/etc/ai-interceptor/config.json\n/etc/ai-interceptor/apache-vhost.conf\n/etc/ai-interceptor/allow.list\n/etc/ai-interceptor/deny.list\n/etc/ai-interceptor/observe.list\n' > "$R/DEBIAN/conffiles"
cat > "$R/DEBIAN/postinst" <<'PI'
#!/bin/sh
set -e
id aii >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin aii
install -d -m 0750 -o aii -g aii /var/lib/ai-interceptor /var/lib/ai-interceptor/lists /var/log/ai-interceptor
chgrp aii /etc/ai-interceptor/config.json || true
systemd-tmpfiles --create /usr/lib/tmpfiles.d/ai-interceptor.conf || true
systemctl daemon-reload || true
su -s /bin/sh aii -c "/usr/bin/ai-interceptor lists" >/dev/null 2>&1 || true
systemctl enable --now ai-interceptor-enforce.service ai-interceptor-watch.timer ai-interceptor-lists.timer || true
echo "ai-interceptor installed in shadow mode. Include /etc/ai-interceptor/apache-vhost.conf in your vhost."
PI
cat > "$R/DEBIAN/prerm" <<'PR'
#!/bin/sh
set -e
systemctl disable --now ai-interceptor-enforce.service ai-interceptor-watch.timer ai-interceptor-lists.timer 2>/dev/null || true
PR
chmod 0755 "$R/DEBIAN" "$R/DEBIAN/postinst" "$R/DEBIAN/prerm"; find "$R" -type d -exec chmod 0755 {} +
dpkg-deb --build --root-owner-group "$R" "dist/ai-interceptor_${V}_amd64.deb"
echo "dist/ai-interceptor_${V}_amd64.deb"

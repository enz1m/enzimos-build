#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Switch the disposable guest to the installer kiosk in demo mode.
set -uo pipefail
here=$(dirname "$0")
if [[ -f $here/enzimos-installer-ui ]]; then
    install -m0755 "$here/enzimos-installer-ui" /usr/bin/enzimos-installer-ui
    cp -r "$here/data/usr/." /usr/ && chmod 0755 /usr/lib/enzimos-installer-ui/installer-session
    printf 'ENZIMOS_REVIEW_UI_BUILD %s\n' "$(sha256sum /usr/bin/enzimos-installer-ui | cut -c1-16)"
fi
cat > /etc/greetd/config.toml <<'CONF'
# REVIEW VM: the enzimOS Installer preview instead of the greeter.
[terminal]
vt = 1

[default_session]
command = "env XDG_STATE_HOME=/var/cache/enzimos-greeter ENZIMOS_INSTALLER_ARGS=--demo /usr/lib/enzimos-installer-ui/installer-session"
user = "greeter"
CONF
systemctl restart greetd
for _ in $(seq 240); do
    if pgrep -u greeter -x enzimos-install >/dev/null || pgrep -u greeter -f /usr/bin/enzimos-installer-ui >/dev/null; then
        sleep 5; printf '\nENZIMOS_REVIEW_UI_UP\n'; break
    fi
    sleep 1
done
pgrep -f /usr/bin/enzimos-installer-ui >/dev/null || { printf 'ENZIMOS_REVIEW_UI_MISSING\n'; tail -40 /var/cache/enzimos-greeter/enzimos-installer/compositor.log 2>/dev/null; journalctl -b --no-pager -u greetd | tail -20; }
sleep infinity

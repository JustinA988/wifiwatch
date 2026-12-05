#!/usr/bin/env bash
# Reverse everything install.sh did.   Usage: sudo /opt/wifiwatch/uninstall.sh  (or ./uninstall.sh)
set -uo pipefail

PREFIX=/opt/wifiwatch
[ "$(id -u)" -eq 0 ] || exec sudo bash "$0" "$@"

USER_NAME="$(cat "$PREFIX/install-user.txt" 2>/dev/null || echo "${SUDO_USER:-root}")"
USER_HOME="$(getent passwd "$USER_NAME" | cut -d: -f6)"

rm -f /usr/local/bin/wifiwatch /etc/sudoers.d/wifiwatch "$USER_HOME/.config/autostart/wifiwatch.desktop"
echo "==> Removed launcher, sudoers rule and autostart entry"

if [ -s "$PREFIX/apt-installed.txt" ]; then
    pkgs=$(sort -u "$PREFIX/apt-installed.txt" | tr '\n' ' ')
    echo "==> Removing packages install.sh added: $pkgs"
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq $pkgs
fi

rm -rf "$PREFIX"
echo "==> Removed $PREFIX"

read -r -p "Also delete your WiFiWatch config and event log (~/.config/wifiwatch, ~/.local/share/wifiwatch)? [y/N] " a </dev/tty || a=n
if [[ "$a" =~ ^[Yy] ]]; then
    rm -rf "$USER_HOME/.config/wifiwatch" "$USER_HOME/.local/share/wifiwatch"
    echo "==> Deleted config and logs"
fi
echo "WiFiWatch uninstalled."

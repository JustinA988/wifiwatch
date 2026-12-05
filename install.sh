#!/usr/bin/env bash
# Install WiFiWatch into /opt/wifiwatch with its own venv.   Usage: ./install.sh
set -euo pipefail

PREFIX=/opt/wifiwatch
LAUNCHER=/usr/local/bin/wifiwatch
SUDOERS=/etc/sudoers.d/wifiwatch
SRC="$(cd "$(dirname "$0")" && pwd)"

[ "$(id -u)" -eq 0 ] || exec sudo bash "$0" "$@"

USER_NAME="${SUDO_USER:-$(logname 2>/dev/null || echo root)}"
USER_HOME="$(getent passwd "$USER_NAME" | cut -d: -f6)"
AUTOSTART="$USER_HOME/.config/autostart/wifiwatch.desktop"

ask() {  # ask "question" -> 0 for yes
    local a
    read -r -p "$1 [y/N] " a </dev/tty || a=n
    [[ "$a" =~ ^[Yy] ]]
}

install_pkgs() {  # install missing apt packages and remember them for uninstall.sh
    local missing=()
    for p in "$@"; do dpkg -s "$p" >/dev/null 2>&1 || missing+=("$p"); done
    [ ${#missing[@]} -eq 0 ] && return
    echo "==> Installing: ${missing[*]}"
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}"
    printf '%s\n' "${missing[@]}" >> "$PREFIX/apt-installed.txt"
}

mkdir -p "$PREFIX"
install_pkgs arp-scan iw python3-venv

echo "==> Creating venv in $PREFIX/venv"
rm -rf "$PREFIX/venv"
# System site-packages lets the venv reuse Kali's own python3-scapy.
python3 -m venv --system-site-packages "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install -q --upgrade pip
"$PREFIX/venv/bin/pip" install -q "$SRC"
install -m 755 "$SRC/uninstall.sh" "$PREFIX/uninstall.sh"
echo "$USER_NAME" > "$PREFIX/install-user.txt"

echo "==> Installing launcher $LAUNCHER"
cat > "$LAUNCHER" <<'EOF'
#!/bin/sh
# WiFiWatch launcher. Re-runs itself as root (arp-scan and monitor mode need it);
# --demo needs no root. -I keeps Python from importing anything from the current directory.
case "$1" in
    --demo|-h|--help) exec /opt/wifiwatch/venv/bin/python -I -m wifiwatch "$@" ;;
esac
[ "$(id -u)" -eq 0 ] || exec sudo /usr/local/bin/wifiwatch "$@"
exec /opt/wifiwatch/venv/bin/python -I -m wifiwatch "$@"
EOF
chmod 755 "$LAUNCHER"

echo
if [ "$USER_NAME" != root ] && ask "Start WiFiWatch fullscreen when $USER_NAME logs in? This adds a sudoers rule so $USER_NAME can run only the wifiwatch launcher as root without a password (tradeoff: any program running as $USER_NAME could start WiFiWatch as root, but nothing else)."; then
    install_pkgs wmctrl
    tmp="$(mktemp)"
    printf '%s ALL=(root) NOPASSWD: %s\nDefaults!%s env_keep += "COLORTERM"\n' "$USER_NAME" "$LAUNCHER" "$LAUNCHER" > "$tmp"
    if visudo -cf "$tmp" >/dev/null; then
        install -m 440 "$tmp" "$SUDOERS"
    else
        echo "!! sudoers rule failed validation, skipped (you'll be asked for your password at login)"
    fi
    rm -f "$tmp"

    cat > "$PREFIX/autostart.sh" <<'EOF'
#!/bin/sh
# Opens a fullscreen terminal running WiFiWatch (used by the XDG autostart entry).
if command -v xfce4-terminal >/dev/null; then
    exec xfce4-terminal --fullscreen --hide-menubar --hide-toolbar --title WiFiWatch -x wifiwatch
elif command -v qterminal >/dev/null; then
    qterminal -e wifiwatch &
    sleep 3; command -v wmctrl >/dev/null && wmctrl -r :ACTIVE: -b add,fullscreen
    wait
else
    exec x-terminal-emulator -e wifiwatch
fi
EOF
    chmod 755 "$PREFIX/autostart.sh"
    install -d -o "$USER_NAME" -g "$(id -gn "$USER_NAME")" "$(dirname "$AUTOSTART")"
    cat > "$AUTOSTART" <<EOF
[Desktop Entry]
Type=Application
Name=WiFiWatch
Comment=Wi-Fi health & security dashboard
Exec=$PREFIX/autostart.sh
X-GNOME-Autostart-enabled=true
EOF
    chown "$USER_NAME:" "$AUTOSTART"
    echo "==> Autostart enabled ($AUTOSTART)"
fi

echo
echo "Done. Run:  wifiwatch          (real monitoring, asks for sudo password unless autostart was enabled)"
echo "       or:  wifiwatch --demo   (fake data, no root needed)"
echo "Uninstall:  sudo $PREFIX/uninstall.sh"

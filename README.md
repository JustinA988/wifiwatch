# WiFiWatch

A one-screen Wi-Fi health & security dashboard for Kali Linux. Built to sit on a spare
laptop next to your main PC: one glance from across the desk tells you if something is wrong.

![WiFiWatch screenshot](docs/screenshot.svg)

- **Big status banner** – green `ALL GOOD`, yellow `WARNING` or red `ALERT`, filling the full width.
- **Latency** – pings your router, `1.1.1.1` and `8.8.8.8` every second: current ms, average,
  jitter, loss over 60 s, 5-minute graph, and a diagnosis: *Local Wi-Fi issue* vs *ISP / internet issue*.
- **Wi-Fi link** – SSID, BSSID, channel, band, frequency, signal (bar + 5-minute graph), bitrate.
  Logs roams and disconnects.
- **Devices** – everyone on your subnet (arp-scan + `ip neigh`), with vendor, last seen, a `NEW`
  tag for unknown MACs and a note when a MAC is randomized (usually a phone).
- **Security** – plug in a USB adapter that supports monitor mode and attack detection turns on
  by itself: deauth/disassoc floods against your AP and evil-twin APs copying your SSID.
- **Event log** – timestamped, colour-coded, repeats collapsed ("loss to 1.1.1.1 recovered after 2m 14s"),
  also written to `~/.local/share/wifiwatch/events.log`.
- **Sounds** – short tones for new warnings and alerts, with a 60 s cooldown per alert type.

It is **passive**: it pings, reads interface state, ARP-scans your own subnet and *listens*
with the monitor adapter. It never sends deauth frames, never injects packets, and never touches
other networks.

## Install

```bash
git clone https://github.com/JustinA988/wifiwatch.git
cd wifiwatch
./install.sh
```

The installer (asks for your sudo password):

1. installs missing apt packages (`arp-scan`, `iw`, `python3-venv`),
2. creates `/opt/wifiwatch/venv` and installs WiFiWatch + Textual into it
   (Scapy comes from Kali's own `python3-scapy`),
3. installs the `wifiwatch` command in `/usr/local/bin`,
4. asks whether to **start WiFiWatch fullscreen at login** (see [Root and sudo](#root-and-sudo)).

You can delete the cloned folder afterwards. To remove everything: `sudo /opt/wifiwatch/uninstall.sh`.

## Run

```bash
wifiwatch           # real monitoring (re-runs itself with sudo)
wifiwatch --demo    # fake data that cycles through good / warning / alert, no root or Wi-Fi needed
```

Run it in a fullscreen terminal (F11 in most terminals). It is designed for 1366×768 and 1920×1080.

Without installing (e.g. to try it on another machine):

```bash
python3 -m venv --system-site-packages .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/python -m wifiwatch --demo
sudo .venv/bin/python -m wifiwatch
```

## Keys

| Key | Action |
|-----|--------|
| `q` / `Ctrl+C` | quit (stops sniffing and puts the adapter back in managed mode) |
| `k` | mark the selected device as known and give it a label |
| `a` | trust the selected access point (BSSID) in the Security panel |
| `m` | mute / unmute sounds (banner shows `MUTED`) |
| `c` | clear the on-screen log (the log file is kept) |
| `Tab` / arrows | move between the device and access-point lists |

## What the colours mean

| Panel | Yellow (WARN) | Red (ALERT) |
|-------|---------------|-------------|
| Latency | loss ≥ 5 % over 60 s, or latency ≥ 20 ms (router) / ≥ 100 ms (internet) | a target unreachable for 10 s |
| Wi-Fi | signal below −70 dBm | signal below −80 dBm, or disconnected |
| Devices | an unknown device is present (until you press `k` or it leaves) | (a new device logs an ALERT event once) |
| Security | – | 10+ deauth/disassoc frames in 10 s for your AP, or an untrusted BSSID advertising your SSID |

The banner shows the worst of the four panels plus a short reason on the right.

## Config

`~/.config/wifiwatch/config.json` is created on first run. All keys:

```json
{
  "ping_targets": ["router", "1.1.1.1", "8.8.8.8"],
  "ping_interval_s": 1,
  "wifi_interval_s": 2,
  "neigh_interval_s": 10,
  "arp_scan_interval_s": 60,
  "adapter_check_interval_s": 10,
  "thresholds": {
    "loss_warn_pct": 5,
    "router_latency_warn_ms": 20,
    "internet_latency_warn_ms": 100,
    "unreachable_alert_s": 10,
    "signal_warn_dbm": -70,
    "signal_alert_dbm": -80,
    "device_gone_min": 10,
    "deauth_alert_count": 10,
    "deauth_window_s": 10,
    "alert_cooldown_s": 60
  },
  "known_devices": {"aa:bb:cc:dd:ee:ff": "phone"},
  "trusted_bssids": ["aa:bb:cc:00:11:22"],
  "muted": false,
  "sound": true
}
```

- `"router"` in `ping_targets` means "the auto-detected default gateway". Restart after editing.
- `k` and `a` write `known_devices` / `trusted_bssids` back to this file.
- **First run:** the access point you're connected to is trusted automatically, and the devices
  found by the first scan are saved as known (so you aren't greeted by a dozen alerts). If you
  think something nasty was already on your network at that moment, clear `known_devices` and
  review each device.

## Root and sudo

`arp-scan` and monitor mode need root, so the `wifiwatch` launcher re-runs itself with `sudo`.
Your config and log still live in *your* home directory (the app detects `SUDO_USER`), and
sounds are played as your user so they reach your desktop's audio.

If you enable autostart, the installer adds `/etc/sudoers.d/wifiwatch`:

```
youruser ALL=(root) NOPASSWD: /usr/local/bin/wifiwatch
```

**Tradeoff:** any program running as your user could start WiFiWatch as root without a
password. It can't run anything else as root: the launcher is root-owned, runs Python in
isolated mode (`-I`), accepts only `--demo`/`--help`, ping targets from the config are validated,
and files written as root into your home refuse to follow symlinks.

## Monitor-mode adapter

- Any USB adapter whose `iw phy … info` lists `monitor` under *Supported interface modes*
  works (e.g. Alfa AWUS036ACH/ACM, Panda PAU09, TP-Link TL-WN722N v1).
- Every 10 s WiFiWatch looks for a Wi-Fi interface **on a different radio** than the one you're
  connected with. The connected card is never touched.
- When found, it tells NetworkManager to leave it alone, switches it to monitor mode on your AP's
  frequency (following your AP if it changes channel) and starts listening. Unplug it any time;
  the panel goes back to "Attack detection off".
- On quit (and on `SIGTERM`/`SIGHUP`, e.g. closing the terminal) it is switched back to managed mode
  and handed back to NetworkManager.
- Mesh systems and dual-band routers advertise your SSID from several BSSIDs: each extra one shows
  as `ROGUE` until you select it and press `a`. The monitor adapter only listens on your AP's current
  channel, so it sees twins on that channel.

## Tests

```bash
.venv/bin/pip install -e '.[test]'
.venv/bin/python -m pytest
```

Parsers are tested against captured outputs in `tests/samples/`; detection is tested with
Scapy-built deauth, disassoc, beacon and probe-response frames.

## Notes and simple choices

- Latency "too slow" uses the average of the last 5 replies (one spike doesn't warn). Packet
  loss needs at least 10 samples before it can warn.
- `ip neigh` entries count as "seen" only when `REACHABLE`, `DELAY` or `PROBE` (not `STALE`).
- A device's "new device" ALERT fires once per run; it stays yellow until marked known or gone
  (10 min unseen).
- An untrusted BSSID counts as present for 30 s after its last beacon.
- Sound: `paplay`, then `aplay`, then the terminal bell. Tones are generated into
  `~/.local/share/wifiwatch/` on first run. `m` mutes for the session; set `"muted": true` to start muted.
- arp-scan scans the subnet of the default-route interface.

## Uninstall

```bash
sudo /opt/wifiwatch/uninstall.sh
```

Removes `/opt/wifiwatch`, the launcher, the sudoers rule, the autostart entry and any apt packages
the installer added, then asks whether to delete your config and log.

## License

MIT

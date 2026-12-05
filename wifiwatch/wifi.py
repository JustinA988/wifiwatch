"""Wi-Fi link: SSID, BSSID, channel, signal and bitrate of the connected interface."""
import re
import threading
from collections import deque

from .events import ALERT, INFO, OK, WARN, run
from .latency import default_gateway

HISTORY = 150  # samples (5 min at the default 2 s interval)


def parse_iw_dev(output):
    """[{name, phy, type}] from `iw dev`. Skips unnamed (P2P) interfaces."""
    out, phy, cur = [], None, None
    for line in output.splitlines():
        s = line.strip()
        if re.match(r"^phy#\d+$", s):
            phy = "phy" + s[4:]
        elif s.startswith("Interface "):
            cur = {"name": s.split()[1], "phy": phy, "type": None}
            out.append(cur)
        elif s.startswith("Unnamed/non-netdev"):
            cur = None
        elif s.startswith("type ") and cur is not None:
            cur["type"] = s.split()[1]
    return out


def parse_iw_link(output):
    """Dict from `iw dev <if> link`. {'connected': False} when not associated."""
    m = re.search(r"Connected to ([0-9a-fA-F:]{17})", output)
    if not m:
        return {"connected": False}
    link = {"connected": True, "bssid": m.group(1).lower(), "ssid": None, "freq": None,
            "signal": None, "bitrate": None}
    if (m := re.search(r"^\s*SSID: (.*)$", output, re.M)):
        link["ssid"] = m.group(1).strip()
    if (m := re.search(r"freq:\s*([\d.]+)", output)):
        link["freq"] = int(float(m.group(1)))
    if (m := re.search(r"signal:\s*(-?\d+)", output)):
        link["signal"] = int(m.group(1))
    if (m := re.search(r"tx bitrate:\s*([\d.]+)\s*MBit/s", output)):
        link["bitrate"] = float(m.group(1))
    return link


def parse_proc_wireless(output, iface):
    """Signal level (dBm) for iface from /proc/net/wireless, or None."""
    for line in output.splitlines()[2:]:
        parts = line.split()
        if parts and parts[0].rstrip(":") == iface and len(parts) >= 4:
            try:
                return int(float(parts[3]))
            except ValueError:
                return None
    return None


def freq_to_channel(freq):
    if not freq:
        return None
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5000 <= freq < 5925:
        return (freq - 5000) // 5
    if 5925 <= freq <= 7125:
        return (freq - 5950) // 5
    return None


def band(freq):
    if not freq:
        return ""
    return "2.4 GHz" if freq < 3000 else "5 GHz" if freq < 5925 else "6 GHz"


def pick_interface(ifaces, route_dev, connected):
    """Prefer the default-route interface, then any connected one, then any managed one."""
    managed = [i["name"] for i in ifaces if i["type"] == "managed"]
    if route_dev in managed:
        return route_dev
    for name in managed:
        if name in connected:
            return name
    return managed[0] if managed else None


class WifiMonitor:
    def __init__(self, cfg, events):
        self.cfg = cfg
        self.events = events
        self.iface = None
        self.link = {"connected": False}
        self.error = None
        self.signal_hist = deque(maxlen=HISTORY)
        self.rate_hist = deque(maxlen=HISTORY)
        self.lock = threading.Lock()
        self._seen = False

    def update(self, iface, link):
        with self.lock:
            prev = self.link
            self.iface, self.link, self.error = iface, link, None
            if link["connected"]:
                if link["signal"] is not None:
                    self.signal_hist.append(link["signal"])
                if link["bitrate"] is not None:
                    self.rate_hist.append(link["bitrate"])
        ev = self.events
        if link["connected"]:
            self._trust_first_bssid(link["bssid"])
            if prev.get("connected") and prev["bssid"] != link["bssid"]:
                ev.emit(INFO, f"roamed {prev['bssid']} -> {link['bssid']} (ch {freq_to_channel(link['freq'])})")
        if self._seen or link["connected"]:
            ev.condition("disconnect:wifi", not link["connected"], ALERT, "Wi-Fi disconnected", "Wi-Fi reconnected")
        self._seen = True
        sig = link.get("signal")
        if not link["connected"]:
            return  # signal conditions stay as they were until we reconnect
        ev.condition("weak:wifi", sig is not None and sig < self.cfg.t("signal_warn_dbm"), WARN,
                     f"weak Wi-Fi signal {sig} dBm", "Wi-Fi signal recovered")
        ev.condition("vweak:wifi", sig is not None and sig < self.cfg.t("signal_alert_dbm"), ALERT,
                     f"very weak Wi-Fi signal {sig} dBm", "very weak signal recovered")

    def _trust_first_bssid(self, bssid):
        # First run: the AP we're connected to is trusted, so evil-twin detection has a baseline.
        with self.cfg.lock:
            if self.cfg["trusted_bssids"]:
                return
            self.cfg["trusted_bssids"].append(bssid)
            self.cfg.save()
        self.events.emit(INFO, f"trusted current access point {bssid}")

    def level(self):
        if self.error:
            return OK  # "unavailable" is shown, not alarmed
        if not self.link["connected"]:
            return ALERT if self._seen else OK
        sig = self.link["signal"]
        if sig is not None and sig < self.cfg.t("signal_alert_dbm"):
            return ALERT
        if sig is not None and sig < self.cfg.t("signal_warn_dbm"):
            return WARN
        return OK

    def problems(self):
        if self.error:
            return []
        if not self.link["connected"]:
            return ["Wi-Fi disconnected"] if self._seen else []
        sig = self.link["signal"]
        return [f"weak signal {sig} dBm"] if self.level() != OK else []

    # --- real polling -------------------------------------------------------
    def start(self, stop):
        threading.Thread(target=self._loop, args=(stop,), daemon=True, name="wifi").start()

    def _loop(self, stop):
        while not stop.is_set():
            try:
                self.poll()
            except FileNotFoundError:
                self.error = "iw not found"
                self.events.once("noiw", WARN, "iw not found: Wi-Fi panel unavailable")
            except Exception as e:
                self.error = f"unavailable ({e.__class__.__name__})"
                self.events.once("wifierr", WARN, f"Wi-Fi poll failed: {e}")
            stop.wait(self.cfg["wifi_interval_s"])

    def poll(self):
        ifaces = parse_iw_dev(run(["iw", "dev"], timeout=5))
        connected = set()
        links = {}
        for i in ifaces:
            if i["type"] == "managed":
                links[i["name"]] = parse_iw_link(run(["iw", "dev", i["name"], "link"], timeout=5))
                if links[i["name"]]["connected"]:
                    connected.add(i["name"])
        iface = pick_interface(ifaces, default_gateway()[1], connected)
        if not iface:
            self.error = "no Wi-Fi interface"
            self.events.once("noiface", WARN, "no managed Wi-Fi interface found")
            return
        link = links[iface]
        if link["connected"] and link["signal"] is None:
            try:
                with open("/proc/net/wireless") as f:
                    link["signal"] = parse_proc_wireless(f.read(), iface)
            except OSError:
                pass
        self.update(iface, link)

    def snapshot(self):
        with self.lock:
            return self.iface, dict(self.link), list(self.signal_hist), list(self.rate_hist), self.error


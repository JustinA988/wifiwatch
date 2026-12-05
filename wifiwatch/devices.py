"""Devices on the local subnet: arp-scan every 60 s, `ip neigh` every 10 s."""
import re
import threading
import time

from .events import ALERT, INFO, OK, WARN, run
from .latency import default_gateway

_ARP_RE = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})\s*(.*)$")
_NEIGH_RE = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s.*\blladdr\s+([0-9a-fA-F:]{17})\s+(.*)$")
LIVE_STATES = {"REACHABLE", "DELAY", "PROBE"}  # STALE/FAILED don't prove the device is there now


def _vendor(text):
    text = re.sub(r"\s*\(DUP: \d+\)", "", text).strip()
    return "" if text.startswith("(Unknown") else text


def parse_arp_scan(output):
    """[(ip, mac, vendor)] from `arp-scan` output (header/footer lines are ignored)."""
    out = []
    for line in output.splitlines():
        m = _ARP_RE.match(line.strip())
        if m:
            out.append((m.group(1), m.group(2).lower(), _vendor(m.group(3))))
    return out


def parse_ip_neigh(output):
    """[(ip, mac, '')] for live entries from `ip -4 neigh`."""
    out = []
    for line in output.splitlines():
        m = _NEIGH_RE.match(line.strip())
        if m and (set(m.group(3).split()) & LIVE_STATES):
            out.append((m.group(1), m.group(2).lower(), ""))
    return out


def is_randomized(mac):
    """Locally administered bit set: usually a phone's private/random MAC."""
    return bool(int(mac.split(":")[0], 16) & 0x02)


class DeviceMonitor:
    def __init__(self, cfg, events):
        self.cfg = cfg
        self.events = events
        self.devices = {}  # mac -> {"ip", "vendor", "first", "last"}
        self.alerted = set()
        self.learning = not cfg["known_devices"]  # first run: adopt the first scan as known
        self.error = None
        self.arp_error = None
        self.lock = threading.Lock()

    def observe(self, entries, now):
        new = []
        with self.lock:
            for ip, mac, vendor in entries:
                d = self.devices.setdefault(mac, {"ip": ip, "vendor": "", "first": now, "last": now})
                d["ip"], d["last"] = ip, now
                if vendor:
                    d["vendor"] = vendor
        if self.learning and entries:
            self.learning = False
            with self.cfg.lock:
                for _ip, mac, vendor in entries:
                    self.cfg["known_devices"].setdefault(mac, vendor)
                self.cfg.save()
            self.events.emit(INFO, f"first run: {len(entries)} current devices saved as known")
            return
        known = self.cfg["known_devices"]
        for ip, mac, _v in entries:
            if mac not in known and mac not in self.alerted:
                self.alerted.add(mac)
                new.append((ip, mac))
        for ip, mac in new:
            note = " (random MAC, likely a phone)" if is_randomized(mac) else ""
            self.events.emit(ALERT, f"new device {mac} ({ip}){note}", key=f"newdevice:{mac}")

    def mark_known(self, mac, label):
        with self.cfg.lock:
            self.cfg["known_devices"][mac] = label
            self.cfg.save()
        self.events.emit(INFO, f"marked {mac} as known: {label or '(no label)'}")

    def rows(self, now):
        """Sorted list of dicts for the table: unknown first, then present, then gone."""
        gone_after = self.cfg.t("device_gone_min") * 60
        known = self.cfg["known_devices"]
        with self.lock:
            items = [(mac, dict(d)) for mac, d in self.devices.items()]
        rows = []
        for mac, d in items:
            rows.append({"mac": mac, "ip": d["ip"], "vendor": d["vendor"], "last": d["last"],
                         "label": known.get(mac, ""), "new": mac not in known,
                         "gone": now - d["last"] > gone_after, "random": is_randomized(mac)})
        rows.sort(key=lambda r: (r["gone"], not r["new"], tuple(int(p) for p in r["ip"].split("."))))
        return rows

    def level(self, now):
        # Stays yellow until an unknown device is marked known (k) or leaves.
        return WARN if any(r["new"] and not r["gone"] for r in self.rows(now)) else OK

    def problems(self, now):
        n = sum(1 for r in self.rows(now) if r["new"] and not r["gone"])
        return [f"{n} unknown device{'s' if n > 1 else ''}"] if n else []

    # --- real polling -------------------------------------------------------
    def start(self, stop):
        threading.Thread(target=self._loop, args=(stop,), daemon=True, name="devices").start()

    def _loop(self, stop):
        next_arp = 0
        while not stop.is_set():
            now = time.time()
            if now >= next_arp:
                next_arp = now + self.cfg["arp_scan_interval_s"]
                self._arp_scan()
            try:
                self.observe(parse_ip_neigh(run(["ip", "-4", "neigh"], timeout=5)), time.time())
                self.error = None
            except Exception as e:
                self.error = "ip neigh unavailable"
                self.events.once("neigherr", WARN, f"ip neigh failed: {e}")
            stop.wait(self.cfg["neigh_interval_s"])

    def _arp_scan(self):
        try:
            dev = default_gateway()[1]
            out = run(["arp-scan", "--localnet", "--retry=2"] + (["-I", dev] if dev else []), timeout=60)
            self.arp_error = None
            self.observe(parse_arp_scan(out), time.time())
        except FileNotFoundError:
            self.arp_error = "arp-scan not installed"
            self.events.once("noarp", WARN, "arp-scan not installed: using ip neigh only")
        except Exception as e:
            self.arp_error = "arp-scan unavailable (needs root)"
            self.events.once("arperr", WARN, f"arp-scan failed ({e.__class__.__name__}): using ip neigh only")

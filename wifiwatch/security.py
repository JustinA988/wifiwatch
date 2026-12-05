"""Attack detection with a second, monitor-mode adapter. Receive-only: nothing here transmits."""
import logging
import shutil
import threading
import time
from collections import deque

from .events import ALERT, INFO, OK, WARN, run
from .wifi import parse_iw_dev

TWIN_ACTIVE_S = 30  # a rogue BSSID counts as present this long after its last beacon


def parse_phy_monitor(output):
    """True if `iw phy <phy> info` lists 'monitor' under 'Supported interface modes'."""
    in_modes = False
    for line in output.splitlines():
        s = line.strip()
        if s.startswith("Supported interface modes"):
            in_modes = True
        elif in_modes:
            if not s.startswith("*"):
                break
            if s[1:].strip() == "monitor":
                return True
    return False


class DeauthCounter:
    """Timestamps of deauth/disassoc frames aimed at or from our AP."""

    def __init__(self, window_s=10, threshold=10):
        self.window = window_s
        self.threshold = threshold
        self.times = deque()
        self.lock = threading.Lock()

    def add(self, ts):
        with self.lock:
            self.times.append(ts)
            while self.times and self.times[0] < ts - 60:
                self.times.popleft()

    def count(self, now, window=None):
        w = self.window if window is None else window
        with self.lock:
            return sum(1 for t in self.times if now - w < t <= now)

    def per_minute(self, now):
        return self.count(now, 60)

    def flooding(self, now):
        return self.count(now) >= self.threshold


class TwinDetector:
    """BSSIDs seen advertising our SSID; any not in the trusted list is a possible evil twin."""

    def __init__(self):
        self.seen = {}  # bssid -> last seen
        self.lock = threading.Lock()

    def observe(self, bssid, ssid, my_ssid, now):
        if not my_ssid or ssid != my_ssid or not bssid:
            return
        with self.lock:
            self.seen[bssid.lower()] = now

    def rogues(self, trusted, now):
        with self.lock:
            return sorted(b for b, t in self.seen.items() if b not in trusted and now - t < TWIN_ACTIVE_S)

    def rows(self, trusted, now):
        with self.lock:
            items = list(self.seen.items())
        return sorted(({"bssid": b, "trusted": b in trusted, "last": t} for b, t in items),
                      key=lambda r: (r["trusted"], r["bssid"]))


def classify(pkt):
    """('deauth', src, bssid, None) | ('beacon', src, bssid, ssid) | None for a Scapy frame."""
    from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Deauth, Dot11Disas, Dot11Elt, Dot11ProbeResp
    if not pkt.haslayer(Dot11):
        return None
    d = pkt[Dot11]
    src, bssid = (d.addr2 or "").lower(), (d.addr3 or "").lower()
    if pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
        return ("deauth", src, bssid, None)
    if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
        elt = pkt.getlayer(Dot11Elt)
        while elt is not None and elt.ID != 0:
            elt = elt.payload.getlayer(Dot11Elt)
        ssid = elt.info.decode("utf-8", "replace") if elt is not None else ""
        return ("beacon", src, bssid, ssid)
    return None


class SecurityMonitor:
    def __init__(self, cfg, events, wifi):
        self.cfg = cfg
        self.events = events
        self.wifi = wifi
        self.deauth = DeauthCounter(cfg.t("deauth_window_s"), cfg.t("deauth_alert_count"))
        self.twins = TwinDetector()
        self.adapter = None  # interface in monitor mode, or None = detection off
        self.freq = None
        self.error = None
        self.sniffer = None
        self.failed = set()  # adapters we couldn't switch; not retried until replugged
        self.thread = None
        self.demo = False

    # --- detection (fed by the sniffer or by demo mode) ---------------------
    def my_bssids(self):
        cur = self.wifi.link.get("bssid")
        return set(self.cfg["trusted_bssids"]) | ({cur} if cur else set())

    def handle(self, pkt):
        try:
            info = classify(pkt)
        except Exception:
            return  # malformed frame
        if info:
            self.ingest(*info, now=time.time())

    def ingest(self, kind, src, bssid, ssid, now):
        if kind == "deauth":
            mine = self.my_bssids()
            if src in mine or bssid in mine:
                self.deauth.add(now)
        elif kind == "beacon":
            self.twins.observe(bssid, ssid, self.wifi.link.get("ssid"), now)

    def check(self, now):
        ev = self.events
        n = self.deauth.count(now)
        ev.condition("deauth", self.adapter is not None and self.deauth.flooding(now), ALERT,
                     f"deauth flood: {n} frames in {self.deauth.window}s against your AP", "deauth flood stopped")
        rogues = self.twins.rogues(set(self.cfg["trusted_bssids"]), now)
        for b in rogues:
            ev.condition(f"twin:{b}", True, ALERT,
                         f"evil twin: '{self.wifi.link.get('ssid')}' advertised by untrusted {b} (press a to trust)",
                         f"untrusted AP {b} gone")
        with self.twins.lock:
            seen = list(self.twins.seen)
        for b in seen:
            if b not in rogues:
                ev.condition(f"twin:{b}", False, ALERT, "", f"untrusted AP {b} gone")

    def level(self, now):
        if not self.adapter:
            return OK
        if self.deauth.flooding(now) or self.twins.rogues(set(self.cfg["trusted_bssids"]), now):
            return ALERT
        return OK

    def problems(self, now):
        if not self.adapter:
            return []
        out = []
        if self.deauth.flooding(now):
            out.append("deauth attack")
        if self.twins.rogues(set(self.cfg["trusted_bssids"]), now):
            out.append("evil twin AP")
        return out

    def trust(self, bssid):
        with self.cfg.lock:
            if bssid not in self.cfg["trusted_bssids"]:
                self.cfg["trusted_bssids"].append(bssid)
                self.cfg.save()
        self.events.emit(INFO, f"trusted access point {bssid}")

    # --- adapter handling ---------------------------------------------------
    def start(self, stop):
        logging.getLogger("scapy").setLevel(logging.ERROR)
        self.thread = threading.Thread(target=self._loop, args=(stop,), daemon=True, name="security")
        self.thread.start()

    def _loop(self, stop):
        next_scan = 0
        while not stop.is_set():
            try:
                if time.time() >= next_scan:
                    next_scan = time.time() + self.cfg["adapter_check_interval_s"]
                    self.poll()
                self.check(time.time())
            except Exception as e:
                self.error = f"unavailable ({e.__class__.__name__})"
                self.events.once(f"secerr:{e.__class__.__name__}", WARN, f"attack detection error: {e}")
            stop.wait(1)

    def find_adapter(self, ifaces):
        """A monitor-capable interface on a different phy than the connected card."""
        conn = self.wifi.iface
        conn_phy = next((i["phy"] for i in ifaces if i["name"] == conn), None)
        for i in ifaces:
            if i["name"] == conn or i["phy"] == conn_phy or i["name"] in self.failed:
                continue  # never touch the card we're connected with
            if i["name"] == self.adapter or parse_phy_monitor(run(["iw", "phy", i["phy"], "info"], timeout=5)):
                return i["name"]
        return None

    def poll(self):
        try:
            ifaces = parse_iw_dev(run(["iw", "dev"], timeout=5))
        except FileNotFoundError:
            self.error = "iw not found"
            return
        names = {i["name"] for i in ifaces}
        self.failed &= names
        if not self.failed and not self.adapter:
            self.error = None
        if self.adapter and self.adapter not in names:
            self._stop_sniffer()
            self.events.emit(INFO, f"adapter {self.adapter} removed: attack detection off")
            self.adapter = None
        if self.adapter and self.sniffer is not None and not self.sniffer.running:
            self.events.emit(WARN, f"sniffer on {self.adapter} stopped")
            self.failed.add(self.adapter)
            self._teardown()
        if not self.adapter:
            name = self.find_adapter(ifaces)
            if name:
                self._setup(name)
        elif self.wifi.link.get("freq") and self.wifi.link["freq"] != self.freq:
            self._set_freq(self.wifi.link["freq"])  # follow our AP to its new channel

    def _setup(self, name):
        try:
            if shutil.which("nmcli"):  # stop NetworkManager from fighting over the adapter
                _quiet(["nmcli", "device", "set", name, "managed", "no"])
            run(["ip", "link", "set", name, "down"])
            run(["iw", "dev", name, "set", "type", "monitor"])
            run(["ip", "link", "set", name, "up"])
            self.adapter, self.freq, self.error = name, None, None
            if self.wifi.link.get("freq"):
                self._set_freq(self.wifi.link["freq"])
            self._start_sniffer()
            self.events.emit(INFO, f"attack detection on ({name}, monitor mode)")
        except Exception as e:
            self.error = f"{name}: could not enable monitor mode (needs root)"
            self.events.once(f"setup:{name}", WARN, f"could not put {name} in monitor mode: {e}")
            self._stop_sniffer()
            self._restore(name)
            self.failed.add(name)
            self.adapter = None

    def _set_freq(self, freq):
        run(["iw", "dev", self.adapter, "set", "freq", str(freq)])
        if self.freq is not None:
            self.events.emit(INFO, f"monitor adapter followed AP to {freq} MHz")
        self.freq = freq

    def _start_sniffer(self):
        from scapy.sendrecv import AsyncSniffer
        self.sniffer = AsyncSniffer(iface=self.adapter, prn=self.handle, store=False)
        self.sniffer.start()

    def _stop_sniffer(self):
        if self.sniffer is not None:
            try:
                self.sniffer.stop(join=True)
            except Exception:
                pass  # already dead (adapter unplugged)
        self.sniffer = None

    def _restore(self, name):
        for cmd in (["ip", "link", "set", name, "down"], ["iw", "dev", name, "set", "type", "managed"],
                    ["ip", "link", "set", name, "up"]):
            _quiet(cmd)
        if shutil.which("nmcli"):
            _quiet(["nmcli", "device", "set", name, "managed", "yes"])

    def _teardown(self):
        self._stop_sniffer()
        if self.adapter:
            self._restore(self.adapter)
        self.adapter = None

    def shutdown(self):
        """Called on exit: stop sniffing and put the adapter back in managed mode."""
        if self.demo:
            return
        if self.thread:
            self.thread.join(timeout=20)  # let an in-progress setup finish first
        self._teardown()


def _quiet(cmd):
    try:
        run(cmd, timeout=10)
    except Exception:
        pass

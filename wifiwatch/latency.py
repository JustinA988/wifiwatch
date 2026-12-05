"""Latency: ping the router and internet targets once per second."""
import re
import subprocess
import threading
import time
from collections import deque

from .events import ALERT, INFO, OK, WARN, run, worst

_TIME_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms")
_ROUTE_RE = re.compile(r"^default\s+via\s+(\S+)(?:.*?\sdev\s+(\S+))?", re.M)
HISTORY_S = 300  # graph covers 5 minutes
WINDOW_S = 60    # stats cover the last minute
MIN_SAMPLES_FOR_LOSS = 10  # one lost ping right after start isn't "10% loss"


def parse_ping(output):
    """Round-trip ms from `ping -c 1` output, or None if no reply."""
    m = _TIME_RE.search(output)
    return float(m.group(1)) if m else None


def parse_default_route(output):
    """(gateway, dev) from `ip route show default`, or (None, None)."""
    m = _ROUTE_RE.search(output)
    return (m.group(1), m.group(2)) if m else (None, None)


def default_gateway():
    try:
        return parse_default_route(run(["ip", "-4", "route", "show", "default"], timeout=3))
    except Exception:
        return None, None


class Target:
    def __init__(self, name, host, warn_ms):
        self.name = name
        self.host = host
        self.warn_ms = warn_ms
        self.samples = deque()  # (ts, ms or None)
        self.error = None
        self.lock = threading.Lock()

    def record(self, ms, now):
        with self.lock:
            self.samples.append((now, ms))
            while self.samples and self.samples[0][0] < now - HISTORY_S:
                self.samples.popleft()

    def stats(self, now):
        with self.lock:
            samples = list(self.samples)
        recent = [ms for ts, ms in samples if ts >= now - WINDOW_S]
        ok = [ms for ms in recent if ms is not None]
        last_ok = max((ts for ts, ms in samples if ms is not None), default=None)
        down_for = 0.0
        if samples and samples[-1][1] is None:
            down_for = now - (last_ok if last_ok is not None else samples[0][0])
        return {
            "current": samples[-1][1] if samples else None,
            "avg": sum(ok) / len(ok) if ok else None,
            "jitter": sum(abs(a - b) for a, b in zip(ok, ok[1:])) / (len(ok) - 1) if len(ok) > 1 else None,
            "loss": 100.0 * (len(recent) - len(ok)) / len(recent) if len(recent) >= MIN_SAMPLES_FOR_LOSS else 0.0,
            "recent_ms": sum(ok[-5:]) / len(ok[-5:]) if ok else None,  # smooths one-off spikes
            "down_for": down_for,
            "history": [ms for ts, ms in samples if ms is not None],
        }


class LatencyMonitor:
    def __init__(self, cfg, events):
        self.cfg = cfg
        self.events = events
        t = cfg["thresholds"]
        self.targets = []
        for host in cfg["ping_targets"]:
            if host == "router":
                self.targets.append(Target("router", None, t["router_latency_warn_ms"]))
            else:
                self.targets.append(Target(host, host, t["internet_latency_warn_ms"]))

    def _loss_bad(self, s):
        return s["loss"] >= self.cfg.t("loss_warn_pct")

    @staticmethod
    def _slow(s, target):
        return s["recent_ms"] is not None and s["recent_ms"] >= target.warn_ms

    def levels(self, now):
        out = []
        for tg in self.targets:
            s = tg.stats(now)
            lvl = ALERT if s["down_for"] >= self.cfg.t("unreachable_alert_s") else (
                WARN if self._loss_bad(s) or self._slow(s, tg) else OK)
            out.append((tg, s, lvl))
        return out

    def diagnosis(self, now):
        router_bad = internet_bad = False
        for tg, _s, lvl in self.levels(now):
            if lvl == OK:
                continue
            if tg.name == "router":
                router_bad = True
            else:
                internet_bad = True
        if router_bad:
            return "Local Wi-Fi issue"
        if internet_bad:
            return "ISP / internet issue"
        return None

    def level(self, now):
        return worst(lvl for _t, _s, lvl in self.levels(now))

    def problems(self, now):
        d = self.diagnosis(now)
        return [d] if d else []

    def check(self, tg, now):
        """Turn the target's current numbers into start/recovery events."""
        s = tg.stats(now)
        ev = self.events
        ev.condition(f"down:{tg.name}", s["down_for"] >= self.cfg.t("unreachable_alert_s"), ALERT,
                     f"{tg.name} unreachable", f"{tg.name} reachable again")
        ev.condition(f"loss:{tg.name}", self._loss_bad(s), WARN,
                     f"packet loss to {tg.name} at {s['loss']:.0f}%", f"loss to {tg.name} recovered")
        ev.condition(f"slow:{tg.name}", self._slow(s, tg), WARN,
                     f"latency to {tg.name} at {s['recent_ms'] or 0:.0f} ms", f"latency to {tg.name} recovered")
        d = self.diagnosis(now)
        ev.condition("diag:local", d == "Local Wi-Fi issue", INFO, "diagnosis: local Wi-Fi issue", "local Wi-Fi issue cleared")
        ev.condition("diag:isp", d == "ISP / internet issue", INFO, "diagnosis: ISP / internet issue", "ISP / internet issue cleared")

    # --- real polling -------------------------------------------------------
    def start(self, stop):
        for tg in self.targets:
            threading.Thread(target=self._loop, args=(tg, stop), daemon=True, name=f"ping-{tg.name}").start()

    def _loop(self, tg, stop):
        next_gw = 0
        while not stop.is_set():
            t0 = time.time()
            try:
                if tg.name == "router" and t0 >= next_gw:
                    tg.host = default_gateway()[0]
                    next_gw = t0 + 10
                tg.record(self.ping(tg.host) if tg.host else None, time.time())
                tg.error = None if tg.host else "no default gateway"
            except FileNotFoundError:
                tg.error = "ping unavailable"
                self.events.once("noping", WARN, "ping not found: latency unavailable")
            except Exception as e:  # never let one target kill the thread
                tg.error = f"unavailable ({e.__class__.__name__})"
                self.events.once(f"pingerr:{tg.name}", WARN, f"ping {tg.name} failed: {e}")
            if not tg.error or tg.error == "no default gateway":
                self.check(tg, time.time())
            stop.wait(max(0.0, self.cfg["ping_interval_s"] - (time.time() - t0)))

    @staticmethod
    def ping(host):
        try:
            out = subprocess.run(["ping", "-n", "-c", "1", "-W", "1", host],
                                 capture_output=True, text=True, timeout=3).stdout
        except subprocess.TimeoutExpired:
            return None
        return parse_ping(out)

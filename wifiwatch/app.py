"""WiFiWatch: one-screen Wi-Fi health & security dashboard (Textual UI + entry point)."""
import argparse
import asyncio
import os
import signal
import threading
import time

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import DataTable, Footer, Input, Label, RichLog, Sparkline, Static

from . import bigtext, demo
from .alerts import Alerter
from .config import Config, data_dir, ensure_dir, give_to_user, open_nofollow
from .devices import DeviceMonitor
from .events import ALERT, NAMES, OK, WARN, EventLog, worst
from .latency import LatencyMonitor
from .security import SecurityMonitor
from .wifi import WifiMonitor, band, freq_to_channel

GREEN, YELLOW, RED = "#2ea043", "#d4a20b", "#d23232"
CLASS = {OK: "ok", WARN: "warn", ALERT: "alert"}
VALUE = {OK: "bold #e8e8e8", WARN: f"bold {YELLOW}", ALERT: f"bold {RED}"}
BANNER = {OK: "ALL GOOD", WARN: "WARNING", ALERT: "ALERT"}
DIM = "#7a7a7a"

CSS = f"""
Screen {{ background: #0c0c0c; color: #c8c8c8; }}
#banner {{ height: 5; padding: 1 2; background: {GREEN}; color: #0c0c0c; }}
#banner.warn {{ background: {YELLOW}; color: #0c0c0c; }}
#banner.alert {{ background: {RED}; color: #ffffff; }}
#big {{ width: auto; text-style: bold; }}
#detail {{ width: 1fr; height: 3; content-align: right middle; text-align: right; text-style: bold; }}
.panel {{ border: round {GREEN}; border-title-color: {GREEN}; border-title-style: bold;
          border-subtitle-color: {DIM}; padding: 0 1; }}
.panel.warn {{ border: round {YELLOW}; border-title-color: {YELLOW}; }}
.panel.alert {{ border: round {RED}; border-title-color: {RED}; }}
#top {{ height: auto; }}
#top > .panel {{ width: 1fr; height: auto; }}
#mid {{ height: 1fr; min-height: 8; }}
#mid > .panel {{ width: 1fr; height: 1fr; }}
#log {{ height: 1fr; min-height: 6; border: round #3a3a3a; border-title-color: {DIM}; background: #0c0c0c;
        padding: 0 1; scrollbar-size-vertical: 1; }}
.row {{ height: 1; margin-top: 1; }}
.label {{ width: 34; }}
.stats {{ width: 28; padding-left: 1; color: {DIM}; }}
Sparkline {{ height: 1; width: 1fr; }}
Sparkline > .sparkline--min-color {{ color: #4a4a4a; }}
Sparkline > .sparkline--max-color {{ color: #b0b0b0; }}
DataTable {{ height: 1fr; background: #0c0c0c; scrollbar-size-vertical: 1; }}
DataTable > .datatable--header {{ background: #0c0c0c; color: {DIM}; }}
#aps {{ margin-top: 1; }}
Footer {{ background: #1a1a1a; }}
LabelPrompt {{ align: center middle; }}
#prompt {{ width: 64; height: auto; border: round #888888; background: #1a1a1a; padding: 1 2; }}
"""


def ago(seconds):
    if seconds < 15:
        return "now"
    if seconds < 60:
        return "<1m"
    m = int(seconds // 60)
    return f"{m}m" if m < 60 else f"{m // 60}h{m % 60:02d}m"


def ms(v):
    return "—" if v is None else f"{v:.0f}" if v >= 10 else f"{v:.1f}"


class LabelPrompt(ModalScreen):
    BINDINGS = [Binding("escape", "cancel", "cancel")]

    def __init__(self, mac, default):
        super().__init__()
        self.mac, self.default = mac, default

    def compose(self) -> ComposeResult:
        with Vertical(id="prompt"):
            yield Label(f"Label for {self.mac}  (Enter to save, Esc to cancel)")
            yield Input(value=self.default, id="label-input")

    def on_input_submitted(self, event):
        self.dismiss(event.value.strip())

    def action_cancel(self):
        self.dismiss(None)


class WiFiWatch(App):
    TITLE = "WiFiWatch"
    CSS = CSS
    ENABLE_COMMAND_PALETTE = False  # keep the footer to our five keys
    BINDINGS = [
        Binding("q", "quit", "quit"),
        Binding("k", "mark_known", "mark known"),
        Binding("a", "trust_ap", "trust AP"),
        Binding("m", "mute", "mute"),
        Binding("c", "clear_log", "clear log"),
        Binding("ctrl+c", "quit", "quit", show=False, priority=True),
    ]

    def __init__(self, cfg, events, alerter, latency, wifi, devices, security):
        super().__init__()
        self.cfg, self.events, self.alerter = cfg, events, alerter
        self.latency, self.wifi, self.devices, self.security = latency, wifi, devices, security
        alerter.bell = self.bell

    # --- layout -------------------------------------------------------------
    def compose(self) -> ComposeResult:
        with Horizontal(id="banner"):
            yield Static(id="big")
            yield Static(id="detail")
        with Horizontal(id="top"):
            with Vertical(id="latency", classes="panel"):
                yield Static(id="diag")
                for i, _tg in enumerate(self.latency.targets):
                    with Horizontal(classes="row"):
                        yield Static(id=f"lat-{i}", classes="label")
                        yield Sparkline([], id=f"lat-spark-{i}")
                        yield Static(id=f"lat-stats-{i}", classes="stats")
            with Vertical(id="wifi", classes="panel"):
                yield Static(id="wifi-head")
                with Horizontal(classes="row"):
                    yield Static(id="wifi-sig", classes="label")
                    yield Sparkline([], id="wifi-sig-spark")
                with Horizontal(classes="row"):
                    yield Static(id="wifi-rate", classes="label")
                    yield Sparkline([], id="wifi-rate-spark")
        with Horizontal(id="mid"):
            with Vertical(id="devices", classes="panel"):
                yield DataTable(id="devtable", cursor_type="row", show_row_labels=False)
            with Vertical(id="security", classes="panel"):
                yield Static(id="sec-info")
                yield DataTable(id="aps", cursor_type="row", show_row_labels=False)
        yield RichLog(id="log", max_lines=2000, wrap=True, min_width=20)
        yield Footer()

    def on_mount(self):
        self.query_one("#latency").border_title = "LATENCY"
        self.query_one("#wifi").border_title = "WI-FI LINK"
        self.query_one("#security").border_title = "SECURITY"
        self.query_one("#log").border_title = "EVENT LOG"
        self.query_one("#devtable").add_columns("", "name", "ip", "mac", "vendor / note", "seen")
        self.query_one("#aps").add_columns("bssid advertising your SSID", "status", "seen")
        try:  # closing the terminal window or `kill` should still restore the adapter
            loop = asyncio.get_running_loop()
            for sig in (signal.SIGTERM, signal.SIGHUP):
                loop.add_signal_handler(sig, self.exit)
        except (AttributeError, NotImplementedError, RuntimeError):
            pass  # not on Windows
        self.set_interval(0.25, self.drain_events)
        self.set_interval(1, self.refresh_ui)
        self.refresh_ui()

    # --- updates ------------------------------------------------------------
    def drain_events(self):
        log = self.query_one("#log", RichLog)
        while not self.events.queue.empty():
            ts, level, msg, key = self.events.queue.get_nowait()
            style = {OK: DIM, WARN: f"bold {YELLOW}", ALERT: f"bold {RED}"}[level]
            log.write(Text.assemble((time.strftime("%H:%M:%S", time.localtime(ts)), DIM),
                                    (f"  {NAMES[level]:5}  ", style), (msg, "#e0e0e0" if level else "#a8a8a8")))
            self.alerter.notify(level, key, ts)

    def refresh_ui(self):
        now = time.time()
        levels = {
            "latency": self.update_latency(now),
            "wifi": self.update_wifi(),
            "devices": self.update_devices(now),
            "security": self.update_security(now),
        }
        for pid, lvl in levels.items():
            self.query_one(f"#{pid}").set_classes(f"panel {CLASS[lvl]}")
        lvl = worst(levels.values())
        problems = (self.latency.problems(now) + self.wifi.problems() + self.devices.problems(now)
                    + self.security.problems(now))
        lines = problems[: 2 if self.alerter.muted else 3] + (["MUTED"] if self.alerter.muted else [])
        self.query_one("#banner").set_classes(CLASS[lvl])
        self.query_one("#big", Static).update("\n".join(bigtext.render(BANNER[lvl])))
        self.query_one("#detail", Static).update("\n".join(lines))

    def update_latency(self, now):
        rows = self.latency.levels(now)
        for i, (tg, s, lvl) in enumerate(rows):
            label = Text.assemble((f"{tg.name:<10}", "#a8a8a8"), (f"{ms(s['current']):>6} ms", VALUE[lvl]))
            if tg.error:
                label = Text.assemble((f"{tg.name:<10}", "#a8a8a8"), (tg.error, DIM))
            self.query_one(f"#lat-{i}", Static).update(label)
            self.query_one(f"#lat-spark-{i}", Sparkline).data = s["history"][-300:] or [0]
            loss_style = VALUE[WARN] if s["loss"] >= self.cfg.t("loss_warn_pct") else DIM
            self.query_one(f"#lat-stats-{i}", Static).update(Text.assemble(
                f"avg {ms(s['avg'])}  jit {ms(s['jitter'])}  ", (f"{s['loss']:.0f}% loss", loss_style)))
        diag = self.latency.diagnosis(now)
        lvl = worst(lvl for _t, _s, lvl in rows)
        self.query_one("#diag", Static).update(Text(diag or "", style=VALUE[lvl]) if diag else Text(""))
        return lvl

    def update_wifi(self):
        iface, link, sig_hist, rate_hist, error = self.wifi.snapshot()
        panel = self.query_one("#wifi")
        panel.border_subtitle = iface or ""
        lvl = self.wifi.level()
        head = self.query_one("#wifi-head", Static)
        if error:
            head.update(Text(error, style=DIM))
        elif not link["connected"]:
            head.update(Text("not connected" if self.wifi._seen else "waiting for data…",
                             style=VALUE[lvl] if lvl else DIM))
        else:
            ch = freq_to_channel(link["freq"])
            head.update(Text.assemble((link["ssid"] or "(hidden)", "bold #ffffff"),
                                      (f"   ch {ch}  ·  {band(link['freq'])}  ·  {link['freq']} MHz", "#a8a8a8"),
                                      ("\nBSSID ", DIM), (link["bssid"], "#a8a8a8")))
        sig = link.get("signal")
        if link.get("connected") and sig is not None:
            filled = max(0, min(10, round((sig + 90) / 6)))  # -90 dBm = empty, -30 dBm = full
            self.query_one("#wifi-sig", Static).update(Text.assemble(
                ("signal ", "#a8a8a8"), (f"{sig:>4} dBm ", VALUE[lvl]),
                ("█" * filled, VALUE[lvl] if lvl else "#d0d0d0"), ("░" * (10 - filled), "#3a3a3a")))
        else:
            self.query_one("#wifi-sig", Static).update(Text("signal    —", style=DIM))
        rate = link.get("bitrate")
        self.query_one("#wifi-rate", Static).update(Text.assemble(
            ("bitrate ", "#a8a8a8"), (f"{rate:.0f} Mb/s" if rate else "—", "bold #e8e8e8")))
        self.query_one("#wifi-sig-spark", Sparkline).data = [s + 100 for s in sig_hist] or [0]
        self.query_one("#wifi-rate-spark", Sparkline).data = rate_hist or [0]
        return lvl

    def update_devices(self, now):
        rows = self.devices.rows(now)
        present = [r for r in rows if not r["gone"]]
        panel = self.query_one("#devices")
        panel.border_title = f"DEVICES ({len(present)})"
        panel.border_subtitle = self.devices.arp_error or self.devices.error or ""
        table_rows = []
        for r in rows:
            tag = Text("NEW", style=f"bold {RED}") if r["new"] and not r["gone"] else Text("")
            note = r["vendor"] or ("random MAC (phone?)" if r["random"] else "")
            style = DIM if r["gone"] else "#d8d8d8"
            table_rows.append((r["mac"], [tag, Text(r["label"] or "?" if r["new"] else r["label"], style=style),
                                          Text(r["ip"], style=style), Text(r["mac"], style=DIM),
                                          Text(note, style=DIM),
                                          Text(f"gone {ago(now - r['last'])}" if r["gone"] else ago(now - r["last"]),
                                               style=DIM)]))
        refill(self.query_one("#devtable", DataTable), table_rows)
        return self.devices.level(now)

    def update_security(self, now):
        sec = self.security
        info = self.query_one("#sec-info", Static)
        aps = self.query_one("#aps", DataTable)
        if not sec.adapter:
            msg = sec.error or "Attack detection off — plug in a monitor-mode adapter"
            info.update(Text(msg, style=DIM))
            aps.display = False
            return OK
        aps.display = True
        lvl = sec.level(now)
        trusted = set(self.cfg["trusted_bssids"])
        flood = sec.deauth.flooding(now)
        rogues = sec.twins.rogues(trusted, now)
        ch = freq_to_channel(sec.freq)
        info.update(Text.assemble(
            ("adapter ", "#a8a8a8"), (f"{sec.adapter} (monitor) ✓", "#e8e8e8"),
            (f"   ch {ch}" if ch else "", DIM), "\n",
            ("deauth  ", "#a8a8a8"), (f"{sec.deauth.per_minute(now)}/min", VALUE[ALERT if flood else OK]),
            ("     twins  ", "#a8a8a8"), (str(len(rogues)), VALUE[ALERT if rogues else OK])))
        refill(aps, [(r["bssid"], [Text(r["bssid"]),
                                   Text("trusted", style=DIM) if r["trusted"] else Text("ROGUE", style=f"bold {RED}"),
                                   Text(ago(now - r["last"]), style=DIM)])
                     for r in sec.twins.rows(trusted, now)])
        return lvl

    # --- keys ---------------------------------------------------------------
    def action_mark_known(self):
        mac = selected_key(self.query_one("#devtable", DataTable))
        if not mac:
            self.notify("Select a device first (Tab to the devices list, arrows to move)")
            return
        row = next((r for r in self.devices.rows(time.time()) if r["mac"] == mac), None)
        default = (row and (row["label"] or row["vendor"])) or ""

        def done(label):
            if label is not None:
                self.devices.mark_known(mac, label)
                self.refresh_ui()
        self.push_screen(LabelPrompt(mac, default), done)

    def action_trust_ap(self):
        bssid = selected_key(self.query_one("#aps", DataTable)) if self.security.adapter else None
        if not bssid:
            self.notify("Select an access point in the Security panel first")
            return
        self.security.trust(bssid)
        self.refresh_ui()

    def action_mute(self):
        self.alerter.muted = not self.alerter.muted
        self.events.emit(OK, "sound muted" if self.alerter.muted else "sound unmuted")
        self.refresh_ui()

    def action_clear_log(self):
        self.query_one("#log", RichLog).clear()


def selected_key(table):
    if not table.row_count:
        return None
    try:
        return table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
    except Exception:
        return None


def refill(table, rows):
    """Replace table contents only when they changed, keeping the cursor on the same row key."""
    sig = [(k, tuple(c.plain for c in cells)) for k, cells in rows]
    if getattr(table, "_wifiwatch_sig", None) == sig:
        return
    table._wifiwatch_sig = sig
    old = selected_key(table)
    table.clear()
    for k, cells in rows:
        table.add_row(*cells, key=k)
    keys = [k for k, _ in rows]
    # Unless you're browsing the list, the cursor sits on the top row: the NEW device / ROGUE AP.
    if old in keys and table.has_focus:
        table.move_cursor(row=keys.index(old))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="wifiwatch", description="One-screen Wi-Fi health & security dashboard.")
    ap.add_argument("--demo", action="store_true", help="run on fake data (no root, Wi-Fi or adapter needed)")
    args = ap.parse_args(argv)

    if args.demo:
        cfg = Config(None, demo.demo_config_data())  # in memory: demo never touches your config
        events = EventLog(None)
    else:
        log_path = os.path.join(ensure_dir(data_dir()), "events.log")
        os.close(open_nofollow(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND))
        give_to_user(log_path)
        events = EventLog(log_path)
        try:
            cfg = Config.load()
        except (ValueError, OSError) as e:
            cfg = Config(None)  # don't overwrite a file the user is halfway through editing
            events.emit(WARN, f"config.json unreadable ({e}): using defaults, changes won't be saved")
    try:
        sound_dir = ensure_dir(data_dir())
    except OSError:
        sound_dir = None
    alerter = Alerter(sound_dir, cfg.t("alert_cooldown_s"), cfg["sound"], cfg["muted"])

    # A crash inside any background thread (e.g. Scapy when the adapter is yanked) is logged, never printed.
    threading.excepthook = lambda a: events.once(f"thread:{a.exc_type.__name__}", WARN,
                                                 f"background error: {a.exc_type.__name__}: {a.exc_value}")

    latency = LatencyMonitor(cfg, events)
    wifi = WifiMonitor(cfg, events)
    devices = DeviceMonitor(cfg, events)
    security = SecurityMonitor(cfg, events, wifi)
    stop = threading.Event()
    events.emit(OK, "WiFiWatch started" + (" in demo mode" if args.demo else ""))
    if args.demo:
        demo.start(stop, latency, wifi, devices, security)
    else:
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            events.emit(WARN, "not running as root: arp-scan and attack detection need root (use the wifiwatch launcher)")
        for mon in (latency, wifi, devices, security):
            mon.start(stop)
    try:
        WiFiWatch(cfg, events, alerter, latency, wifi, devices, security).run()
    finally:
        stop.set()
        security.shutdown()
        events.emit(OK, "WiFiWatch stopped")


if __name__ == "__main__":
    main()

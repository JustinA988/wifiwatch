import json

from wifiwatch import bigtext
from wifiwatch.alerts import Alerter
from wifiwatch.config import Config
from wifiwatch.devices import DeviceMonitor
from wifiwatch.events import ALERT, OK, WARN, EventLog, fmt_duration, worst
from wifiwatch.latency import LatencyMonitor
from wifiwatch.wifi import WifiMonitor


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def drain(ev):
    out = []
    while not ev.queue.empty():
        out.append(ev.queue.get_nowait())
    return out


def test_worst_state_wins():
    assert worst([OK, OK]) == OK
    assert worst([OK, WARN, OK]) == WARN
    assert worst([WARN, ALERT, OK]) == ALERT
    assert worst([]) == OK


def test_alert_cooldown_per_type():
    a = Alerter(None, cooldown_s=60)
    assert a.should_play(WARN, "loss:1.1.1.1", 0)
    assert not a.should_play(WARN, "loss:8.8.8.8", 30)   # same type within 60 s
    assert a.should_play(ALERT, "down:router", 30)       # different type
    assert a.should_play(WARN, "loss:1.1.1.1", 61)
    assert not a.should_play(OK, "info", 500)            # INFO never beeps
    a.muted = True
    assert not a.should_play(ALERT, "deauth", 1000)


def test_condition_logs_start_and_recovery_once():
    clock = Clock()
    ev = EventLog(None, clock=clock)
    for _ in range(5):
        ev.condition("loss:1.1.1.1", True, WARN, "packet loss to 1.1.1.1 at 12%", "loss to 1.1.1.1 recovered")
    clock.t += 134
    ev.condition("loss:1.1.1.1", False, WARN, "x", "loss to 1.1.1.1 recovered")
    ev.condition("loss:1.1.1.1", False, WARN, "x", "loss to 1.1.1.1 recovered")
    msgs = [(lvl, msg) for _ts, lvl, msg, _k in drain(ev)]
    assert msgs == [(WARN, "packet loss to 1.1.1.1 at 12%"), (OK, "loss to 1.1.1.1 recovered after 2m 14s")]


def test_fmt_duration():
    assert fmt_duration(45) == "45s" and fmt_duration(134) == "2m 14s" and fmt_duration(3780) == "1h 3m"


def test_event_file(tmp_path):
    ev = EventLog(str(tmp_path / "events.log"))
    ev.emit(ALERT, "new device aa")
    assert "ALERT  new device aa" in (tmp_path / "events.log").read_text()


def test_latency_levels_and_diagnosis():
    cfg = Config(None)
    lat = LatencyMonitor(cfg, EventLog(None))
    router, one, eight = lat.targets
    for i in range(30):
        router.record(3.0, i)
        one.record(None if i % 5 == 0 else 20.0, i)   # 20% loss
        eight.record(150.0, i)                         # slow
    lv = {t.name: lvl for t, _s, lvl in lat.levels(29)}
    assert lv == {"router": OK, "1.1.1.1": WARN, "8.8.8.8": WARN}
    assert lat.diagnosis(29) == "ISP / internet issue"
    for i in range(30, 45):
        router.record(None, i)
    assert lat.diagnosis(44) == "Local Wi-Fi issue"
    assert lat.level(44) == ALERT  # router unreachable 15 s


def test_router_latency_threshold_is_stricter():
    lat = LatencyMonitor(Config(None), EventLog(None))
    router, one, _ = lat.targets
    for i in range(10):
        router.record(25.0, i)
        one.record(25.0, i)
    lv = {t.name: lvl for t, _s, lvl in lat.levels(9)}
    assert lv["router"] == WARN and lv["1.1.1.1"] == OK


def test_wifi_signal_levels_and_roam():
    cfg = Config(None)
    ev = EventLog(None)
    w = WifiMonitor(cfg, ev)
    link = {"connected": True, "bssid": "aa:aa:aa:aa:aa:01", "ssid": "MyNet", "freq": 5180, "signal": -60, "bitrate": 400.0}
    w.update("wlan0", link)
    assert w.level() == OK and cfg["trusted_bssids"] == ["aa:aa:aa:aa:aa:01"]  # first-run trust
    w.update("wlan0", dict(link, signal=-75))
    assert w.level() == WARN
    w.update("wlan0", dict(link, signal=-85, bssid="aa:aa:aa:aa:aa:02"))
    assert w.level() == ALERT
    w.update("wlan0", {"connected": False})
    assert w.level() == ALERT
    msgs = [m for _t, _l, m, _k in drain(ev)]
    assert any(m.startswith("roamed") for m in msgs) and "Wi-Fi disconnected" in msgs


def test_devices_first_run_learn_then_alert_once(tmp_path):
    cfg = Config(str(tmp_path / "c.json"))
    ev = EventLog(None)
    d = DeviceMonitor(cfg, ev)
    d.observe([("192.168.1.1", "a0:63:91:11:22:00", "NETGEAR")], 0)
    assert "a0:63:91:11:22:00" in cfg["known_devices"] and d.level(0) == OK
    drain(ev)
    for t in (10, 20):
        d.observe([("192.168.1.44", "08:00:27:be:ef:01", "")], t)
    alerts = [m for _t, lvl, m, _k in drain(ev) if lvl == ALERT]
    assert alerts == ["new device 08:00:27:be:ef:01 (192.168.1.44)"]
    assert d.level(20) == WARN
    d.mark_known("08:00:27:be:ef:01", "esp32")
    assert d.level(20) == OK
    assert json.loads((tmp_path / "c.json").read_text())["known_devices"]["08:00:27:be:ef:01"] == "esp32"
    assert d.rows(20 + 11 * 60)[0]["gone"]


def test_config_rejects_option_like_targets(tmp_path):
    p = tmp_path / "config.json"
    p.write_text(json.dumps({"ping_targets": ["router", "-f", "9.9.9.9"], "thresholds": {"loss_warn_pct": 2}}))
    cfg = Config.load(str(p))
    assert cfg["ping_targets"] == ["router", "9.9.9.9"]
    assert cfg.t("loss_warn_pct") == 2 and cfg.t("unreachable_alert_s") == 10  # defaults filled in


def test_bigtext_rows_align():
    rows = bigtext.render("ALL GOOD")
    assert len(rows) == 3 and len({len(r) for r in rows}) == 1

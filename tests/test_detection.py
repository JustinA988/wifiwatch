from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Deauth, Dot11Disas, Dot11Elt, Dot11ProbeResp, RadioTap

from wifiwatch.config import Config
from wifiwatch.events import ALERT, OK, EventLog
from wifiwatch.security import DeauthCounter, SecurityMonitor, classify

AP = "a0:63:91:11:22:33"
MESH = "a0:63:91:11:22:34"
EVIL = "66:66:66:66:66:66"
CLIENT = "11:22:33:44:55:66"
OTHER_AP = "00:11:22:33:44:55"


class FakeWifi:
    iface = "wlan0"
    link = {"connected": True, "bssid": AP, "ssid": "MyNet", "freq": 5180}


def deauth(src, bssid, dst=CLIENT, disas=False):
    body = Dot11Disas() if disas else Dot11Deauth(reason=7)
    return RadioTap() / Dot11(type=0, subtype=12 if not disas else 10, addr1=dst, addr2=src, addr3=bssid) / body


def beacon(bssid, ssid, probe=False):
    body = Dot11ProbeResp() if probe else Dot11Beacon()
    return (RadioTap() / Dot11(type=0, subtype=5 if probe else 8, addr1="ff:ff:ff:ff:ff:ff", addr2=bssid, addr3=bssid)
            / body / Dot11Elt(ID=0, info=ssid.encode()) / Dot11Elt(ID=1, info=b"\x82\x84"))


def monitor(trusted=(AP,)):
    sec = SecurityMonitor(Config(None, {"trusted_bssids": list(trusted)}), EventLog(None), FakeWifi())
    sec.adapter = "wlan1"
    return sec


def feed(sec, pkt, now):
    sec.ingest(*classify(pkt), now=now)


def test_classify_frames():
    assert classify(deauth(AP, AP)) == ("deauth", AP, AP, None)
    assert classify(deauth(CLIENT, AP, dst=AP, disas=True)) == ("deauth", CLIENT, AP, None)
    assert classify(beacon(EVIL, "MyNet")) == ("beacon", EVIL, EVIL, "MyNet")
    assert classify(beacon(EVIL, "MyNet", probe=True)) == ("beacon", EVIL, EVIL, "MyNet")


def test_deauth_counter_window_and_threshold():
    c = DeauthCounter(window_s=10, threshold=10)
    for i in range(9):
        c.add(100 + i * 0.5)
    assert not c.flooding(105)
    c.add(105)
    assert c.flooding(105)          # 10 in 10 s
    assert not c.flooding(116)      # all older than the window
    assert c.per_minute(116) == 10


def test_deauth_only_counts_my_ap():
    sec = monitor()
    for i in range(12):
        feed(sec, deauth(OTHER_AP, OTHER_AP), 100 + i * 0.1)  # someone else's network: ignored
    assert sec.deauth.count(101.5) == 0 and sec.level(101.5) == OK
    for i in range(6):
        feed(sec, deauth(AP, AP), 100 + i * 0.1)                     # spoofed from my AP
        feed(sec, deauth(CLIENT, AP, dst=AP, disas=True), 100 + i * 0.1)  # toward my AP
    assert sec.deauth.count(101) == 12
    assert sec.level(101) == ALERT and "deauth attack" in sec.problems(101)
    sec.check(101)
    assert sec.events.is_active("deauth")


def test_evil_twin_matching():
    sec = monitor(trusted=(AP,))
    feed(sec, beacon(AP, "MyNet"), 100)            # my AP: fine
    feed(sec, beacon(OTHER_AP, "Neighbour"), 100)  # other SSID: ignored
    assert sec.level(100) == OK
    feed(sec, beacon(EVIL, "MyNet", probe=True), 101)
    assert sec.twins.rogues({AP}, 101) == [EVIL]
    assert sec.level(101) == ALERT
    sec.trust(EVIL)                                 # the "a" key
    assert sec.level(101) == OK and EVIL in sec.cfg["trusted_bssids"]


def test_mesh_node_trusted():
    sec = monitor(trusted=(AP, MESH))
    feed(sec, beacon(MESH, "MyNet"), 100)
    assert sec.level(100) == OK


def test_no_adapter_is_calm():
    sec = monitor()
    sec.adapter = None
    for i in range(20):
        feed(sec, deauth(AP, AP), 100)
    assert sec.level(100) == OK and sec.problems(100) == []

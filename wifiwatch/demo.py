"""--demo: feeds fake data through the real monitors, cycling good -> warn -> alert states."""
import random
import threading
import time

CYCLE_S = 120
AP = "a0:63:91:11:22:33"
MESH = "a0:63:91:11:22:34"
ROGUE = "a0:63:91:11:22:99"
KNOWN = {
    "a0:63:91:11:22:00": ("192.168.1.1", "router", "Netgear"),
    "3c:22:fb:10:20:30": ("192.168.1.10", "main pc", "Apple"),
    "b8:27:eb:44:55:66": ("192.168.1.11", "pi-hole", "Raspberry Pi"),
    "da:a1:19:77:88:99": ("192.168.1.20", "phone", ""),
    "f0:9f:c2:01:02:03": ("192.168.1.30", "printer", "Ubiquiti"),
    "18:b4:30:aa:bb:cc": ("192.168.1.31", "thermostat", "Nest Labs"),
}


def demo_config_data():
    return {"known_devices": {m: label for m, (_ip, label, _v) in KNOWN.items()}, "trusted_bssids": [AP, MESH]}


def start(stop, latency, wifi, devices, security):
    security.demo = True
    threading.Thread(target=_loop, args=(stop, latency, wifi, devices, security), daemon=True, name="demo").start()


def _loop(stop, latency, wifi, devices, security):
    t0 = time.time()
    new_mac = None
    while not stop.is_set():
        now = time.time()
        t = (now - t0) % CYCLE_S
        isp = 20 <= t < 40
        local = 40 <= t < 55

        # Latency: ISP trouble, then everything unreachable.
        for tg in latency.targets:
            router = tg.name == "router"
            tg.host = "192.168.1.1" if router else tg.host
            ms = random.gauss(3, 0.8) if router else random.gauss(18, 3)
            if isp and not router:
                ms = None if random.random() < 0.15 else random.gauss(160, 30)
            if local:
                ms = None
            tg.record(None if ms is None else max(0.3, ms), now)
            latency.check(tg, now)

        # Wi-Fi: signal collapses during the local outage, a roam happens near the end.
        bssid = MESH if t >= 105 else AP
        signal = -84 if local else int(random.gauss(-52, 2))
        wifi.update("wlan0", {"connected": True, "bssid": bssid, "ssid": "MyNet", "freq": 5180,
                              "signal": signal, "bitrate": 866.7 if not local else 6.0})

        # Devices: the known ones are always around; a stranger joins at 60 s and leaves at 100 s.
        entries = [(ip, mac, vendor) for mac, (ip, _l, vendor) in KNOWN.items()]
        if 60 <= t < 100:
            if new_mac is None:
                new_mac = "44:17:93:be:%02x:%02x" % (random.randint(0, 255), random.randint(0, 255))
            entries.append(("192.168.1.44", new_mac, "Espressif Inc."))
        elif new_mac and t >= 100:
            with devices.lock:
                devices.devices.pop(new_mac, None)
            new_mac = None
        devices.observe(entries, now)

        # Security: fake adapter, a deauth burst, then an evil twin.
        security.adapter, security.freq = "wlan1", 5180
        if 70 <= t < 80:
            for _ in range(3):
                security.ingest("deauth", AP, AP, None, now)
        security.ingest("beacon", AP, AP, "MyNet", now)
        security.ingest("beacon", MESH, MESH, "MyNet", now)
        if 85 <= t < 95:
            security.ingest("beacon", ROGUE, ROGUE, "MyNet", now)
        security.check(now)

        stop.wait(1)

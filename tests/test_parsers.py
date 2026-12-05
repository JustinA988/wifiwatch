from wifiwatch.devices import is_randomized, parse_arp_scan, parse_ip_neigh
from wifiwatch.latency import parse_default_route, parse_ping
from wifiwatch.security import parse_phy_monitor
from wifiwatch.wifi import band, freq_to_channel, parse_iw_dev, parse_iw_link, parse_proc_wireless, pick_interface


def test_ping(sample):
    assert parse_ping(sample("ping_ok.txt")) == 18.4
    assert parse_ping(sample("ping_lost.txt")) is None
    assert parse_ping("64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time<1 ms") == 1.0


def test_default_route(sample):
    assert parse_default_route(sample("ip_route.txt")) == ("192.168.1.1", "wlan0")
    assert parse_default_route("") == (None, None)


def test_iw_link_connected(sample):
    link = parse_iw_link(sample("iw_link_connected.txt"))
    assert link == {"connected": True, "bssid": "a0:63:91:11:22:33", "ssid": "MyNet", "freq": 5180,
                    "signal": -52, "bitrate": 780.0}
    assert freq_to_channel(link["freq"]) == 36 and band(link["freq"]) == "5 GHz"


def test_iw_link_disconnected(sample):
    assert parse_iw_link(sample("iw_link_disconnected.txt")) == {"connected": False}


def test_channels():
    assert freq_to_channel(2412) == 1 and band(2412) == "2.4 GHz"
    assert freq_to_channel(2484) == 14
    assert freq_to_channel(5955) == 1 and band(5955) == "6 GHz"


def test_iw_dev(sample):
    ifaces = parse_iw_dev(sample("iw_dev.txt"))
    assert ifaces == [{"name": "wlan1", "phy": "phy1", "type": "managed"},
                      {"name": "wlan0", "phy": "phy0", "type": "managed"}]
    assert pick_interface(ifaces, "wlan0", set()) == "wlan0"
    assert pick_interface(ifaces, "eth0", {"wlan0"}) == "wlan0"


def test_proc_net_wireless(sample):
    assert parse_proc_wireless(sample("proc_net_wireless.txt"), "wlan0") == -52
    assert parse_proc_wireless(sample("proc_net_wireless.txt"), "wlan9") is None


def test_ip_neigh(sample):
    # STALE and FAILED entries are skipped; MACs are lower-cased.
    assert parse_ip_neigh(sample("ip_neigh.txt")) == [
        ("192.168.1.1", "a0:63:91:11:22:00", ""),
        ("192.168.1.10", "3c:22:fb:10:20:30", ""),
        ("192.168.1.11", "b8:27:eb:44:55:66", ""),
    ]


def test_arp_scan(sample):
    rows = parse_arp_scan(sample("arp_scan.txt"))
    assert rows[0] == ("192.168.1.1", "a0:63:91:11:22:00", "NETGEAR")
    assert rows[1] == ("192.168.1.20", "da:a1:19:77:88:99", "")
    assert rows[3] == ("192.168.1.30", "f0:9f:c2:01:02:03", "Ubiquiti Inc")  # DUP marker stripped
    assert rows[4] == ("192.168.1.44", "de:ad:be:ef:00:01", "")
    assert len(rows) == 5


def test_randomized_mac():
    assert is_randomized("da:a1:19:77:88:99")
    assert not is_randomized("a0:63:91:11:22:00")


def test_phy_monitor(sample):
    assert parse_phy_monitor(sample("iw_phy_monitor.txt")) is True
    # "monitor" only under software modes doesn't count
    assert parse_phy_monitor(sample("iw_phy_nomonitor.txt")) is False

"""Config file, user paths and safe file writes."""
import copy
import json
import os
import re
import threading

DEFAULTS = {
    "ping_targets": ["router", "1.1.1.1", "8.8.8.8"],  # "router" = auto-detected gateway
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
        "alert_cooldown_s": 60,
    },
    "known_devices": {},   # MAC -> label
    "trusted_bssids": [],  # BSSIDs allowed to advertise your SSID
    "muted": False,
    "sound": True,
}

_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]*$")


def _sudo_ids():
    """(uid, gid, home) of the user who ran sudo, or None."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0 or not os.environ.get("SUDO_USER"):
        return None
    import pwd
    pw = pwd.getpwnam(os.environ["SUDO_USER"])
    return pw.pw_uid, pw.pw_gid, pw.pw_dir


def user_home():
    # Running as root via sudo still keeps config/logs in the real user's home.
    ids = _sudo_ids()
    return ids[2] if ids else os.path.expanduser("~")


def config_dir():
    return os.path.join(user_home(), ".config", "wifiwatch")


def data_dir():
    return os.path.join(user_home(), ".local", "share", "wifiwatch")


def give_to_user(path):
    ids = _sudo_ids()
    if ids:
        os.chown(path, ids[0], ids[1])


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)
    # As root we write into a user-owned tree: refuse symlinked dirs so this can't be
    # used to make root write elsewhere.
    if _sudo_ids() and os.path.realpath(path) != os.path.abspath(path):
        raise RuntimeError(f"{path} is a symlink, refusing to write as root")
    give_to_user(path)
    return path


def open_nofollow(path, flags, mode=0o644):
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), mode)


def valid_host(h):
    return isinstance(h, str) and bool(_HOST_RE.match(h))


class Config:
    """Dict-like config. path=None keeps it in memory (demo mode)."""

    def __init__(self, path=None, data=None):
        self.path = path
        self.lock = threading.RLock()  # collector threads and the UI both change it
        self.data = copy.deepcopy(DEFAULTS)
        if data:
            self._merge(data)

    def _merge(self, loaded):
        for k, v in loaded.items():
            if k == "thresholds" and isinstance(v, dict):
                self.data["thresholds"].update(v)
            elif k in DEFAULTS:
                self.data[k] = v
        # Keys are lower-case MACs everywhere.
        self.data["known_devices"] = {str(k).lower(): str(v) for k, v in dict(self.data["known_devices"]).items()}
        self.data["trusted_bssids"] = [str(b).lower() for b in self.data["trusted_bssids"]]
        # Targets go straight to `ping` as root: reject anything that could be an option.
        self.data["ping_targets"] = [t for t in self.data["ping_targets"] if valid_host(t)]

    @classmethod
    def load(cls, path=None):
        path = path or os.path.join(config_dir(), "config.json")
        cfg = cls(path)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                cfg._merge(json.load(f))
        cfg.save()  # writes defaults on first run, fills in keys added by newer versions
        return cfg

    def __getitem__(self, k):
        return self.data[k]

    def t(self, name):
        return self.data["thresholds"][name]

    def save(self):
        if not self.path:
            return
        with self.lock:
            ensure_dir(os.path.dirname(self.path))
            tmp = self.path + ".tmp"
            fd = open_nofollow(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.data, f, indent=2, sort_keys=True)
            os.replace(tmp, self.path)
            give_to_user(self.path)

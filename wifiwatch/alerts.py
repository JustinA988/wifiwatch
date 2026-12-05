"""Alert sounds: generated WAV tones, played with paplay/aplay, terminal bell as last resort."""
import math
import os
import shutil
import struct
import subprocess
import wave

from .config import give_to_user
from .events import ALERT, WARN

RATE = 22050
TONES = {
    WARN: [(660, 0.18)],                                   # one soft beep
    ALERT: [(880, 0.15), (0, 0.06), (1320, 0.15), (0, 0.06), (880, 0.15), (0, 0.06), (1320, 0.15)],
}


def write_wav(path, tones):
    frames = bytearray()
    for freq, dur in tones:
        n = int(RATE * dur)
        for i in range(n):
            fade = min(1.0, i / 200, (n - i) / 200)  # avoid clicks
            v = 0.4 * fade * math.sin(2 * math.pi * freq * i / RATE) if freq else 0.0
            frames += struct.pack("<h", int(v * 32767))
    with wave.open(path, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(RATE)
        w.writeframes(bytes(frames))


class Alerter:
    def __init__(self, sound_dir, cooldown_s=60, sound=True, muted=False, bell=None):
        self.cooldown = cooldown_s
        self.sound = sound
        self.muted = muted
        self.bell = bell
        self.last = {}  # alert type -> last time a sound played
        self.files = {}
        if sound and sound_dir:
            for lvl, name in ((WARN, "warn.wav"), (ALERT, "alert.wav")):
                path = os.path.join(sound_dir, name)
                try:
                    if not os.path.exists(path):
                        write_wav(path, TONES[lvl])
                        give_to_user(path)
                    self.files[lvl] = path
                except OSError:
                    pass

    def should_play(self, level, key, now):
        """True if this WARN/ALERT event should make a sound (60 s cooldown per alert type)."""
        if level < WARN or self.muted or not self.sound:
            return False
        kind = key.split(":")[0]
        if now - self.last.get(kind, -1e18) < self.cooldown:
            return False
        self.last[kind] = now
        return True

    def notify(self, level, key, now):
        if self.should_play(level, key, now):
            self.play(level)

    def play(self, level):
        path = self.files.get(level)
        for player in ("paplay", "aplay"):
            exe = shutil.which(player)
            if path and exe:
                cmd = [exe, path] if player == "paplay" else [exe, "-q", path]
                try:
                    subprocess.Popen(_as_desktop_user(cmd), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    return
                except OSError:
                    continue
        if self.bell:
            self.bell()


def _as_desktop_user(cmd):
    # Root can't reach the desktop user's PulseAudio/PipeWire session; play as that user.
    uid = os.environ.get("SUDO_UID")
    if not hasattr(os, "geteuid") or os.geteuid() != 0 or not uid or not shutil.which("runuser"):
        return cmd
    return ["runuser", "-u", os.environ["SUDO_USER"], "--", "env", f"XDG_RUNTIME_DIR=/run/user/{uid}"] + cmd

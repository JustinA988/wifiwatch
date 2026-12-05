"""Status levels, the event log, and repeat-collapsing conditions."""
import os
import queue
import subprocess
import threading
import time

from .config import open_nofollow

OK, WARN, ALERT = 0, 1, 2
INFO = OK  # log level name for OK events
NAMES = {OK: "INFO", WARN: "WARN", ALERT: "ALERT"}


def worst(levels):
    return max(levels, default=OK)


def fmt_duration(s):
    s = int(round(s))
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m {s % 60}s"
    return f"{s // 3600}h {s % 3600 // 60}m"


def run(cmd, timeout=10):
    """Run a command (no shell) and return stdout. Raises on missing tool, failure or timeout."""
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=True).stdout


class EventLog:
    """Thread-safe. Collectors call emit()/condition(); the UI drains `queue`."""

    def __init__(self, path=None, clock=time.time):
        self.path = path
        self.clock = clock
        self.queue = queue.Queue()
        self._lock = threading.Lock()
        self._file_lock = threading.Lock()
        self._active = {}  # condition key -> start time
        self._once = set()

    def emit(self, level, msg, key=None):
        ts = self.clock()
        if self.path:
            line = f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts))}  {NAMES[level]:5}  {msg}\n"
            try:
                with self._file_lock:  # several collector threads log at once
                    fd = open_nofollow(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
                    with os.fdopen(fd, "a", encoding="utf-8") as f:
                        f.write(line)
            except OSError:
                pass  # the on-screen log still works
        self.queue.put((ts, level, msg, key or msg))

    def once(self, key, level, msg):
        """Log a message only the first time `key` is seen (e.g. 'tool unavailable')."""
        with self._lock:
            if key in self._once:
                return
            self._once.add(key)
        self.emit(level, msg, key)

    def condition(self, key, active, level, start_msg, end_msg):
        """Log when a condition starts and when it ends (with its duration), never in between."""
        with self._lock:
            started = self._active.get(key)
            if active and started is None:
                self._active[key] = self.clock()
            elif not active and started is not None:
                del self._active[key]
            else:
                return
        if active:
            self.emit(level, start_msg, key)
        else:
            self.emit(INFO, f"{end_msg} after {fmt_duration(self.clock() - started)}", key)

    def is_active(self, key):
        return key in self._active

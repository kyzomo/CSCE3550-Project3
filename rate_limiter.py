"""
rate_limiter.py

A simple time-window rate limiter: each IP address can make at most
MAX_REQUESTS requests in any WINDOW_SECONDS window.

Only requests that are allowed get counted, so a client that is being
blocked can't keep the window full forever.
"""

import threading
import time

MAX_REQUESTS = 10
WINDOW_SECONDS = 1.0

# ip address -> list of times (in seconds) of its recent allowed requests
request_times = {}
lock = threading.Lock()


def allow(ip):
    """Return True if this request is allowed, False if over the limit."""
    now = time.monotonic()

    with lock:
        # forget requests that are older than the window
        recent = []
        for t in request_times.get(ip, []):
            if now - t < WINDOW_SECONDS:
                recent.append(t)

        if len(recent) >= MAX_REQUESTS:
            request_times[ip] = recent
            return False

        recent.append(now)
        request_times[ip] = recent
        return True


def reset():
    """Clear all the counts (used by the tests)."""
    with lock:
        request_times.clear()

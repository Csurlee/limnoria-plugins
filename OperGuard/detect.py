"""Counting and similarity for OperGuard's detectors. No supybot import."""
import difflib
from collections import deque

MAX_KEYS = 2000


class Windows:
    """Timed events per key: add one, get back those still inside the window."""

    def __init__(self):
        self._events = {}  # key -> (seconds, deque of (time, value))

    def add(self, key, value, now, seconds):
        events = self._events[key][1] if key in self._events else deque(maxlen=200)
        self._events[key] = (seconds, events)
        events.append((now, value))
        while events and now - events[0][0] > seconds:
            events.popleft()
        if len(self._events) > MAX_KEYS:
            self._prune(now)
        return [v for _, v in events]

    def reset(self, key):
        self._events.pop(key, None)

    def _prune(self, now):
        for key, (seconds, events) in list(self._events.items()):
            if not events or now - events[-1][0] > seconds:
                del self._events[key]


def similar(a, b, percent):
    if a == b:
        return True
    matcher = difflib.SequenceMatcher(None, a, b, autojunk=False)
    return (matcher.real_quick_ratio() * 100 >= percent
            and matcher.quick_ratio() * 100 >= percent
            and matcher.ratio() * 100 >= percent)


def is_caps(text, percent, min_length):
    letters = [c for c in text if c.isalpha()]
    if len(letters) < min_length:
        return False
    return sum(c.isupper() for c in letters) * 100 >= percent * len(letters)


def mentions(text, nicks):
    """How many different nicks of `nicks` the line names."""
    wanted = {n.lower() for n in nicks}
    words = {w.strip(",:;.!?@()<>\"'").lower() for w in text.split()}
    return len(words & wanted)

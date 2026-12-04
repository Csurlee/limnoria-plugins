"""Turns journal lines from the eventfeed ZNC module into channel messages.
No supybot imports, so it can be tested on its own."""
import fnmatch
import json
import time

# Repeats of one message (a client opening two connections, a password
# guesser) are said once per window.
REPEAT_SECS = 60
# Never more than this many lines per minute, whatever happens.
MAX_PER_MINUTE = 10


def clean(value, limit=40):
    """Usernames of failed logins are chosen by whoever is knocking: strip
    control characters (IRC colours, newlines) and cap the length."""
    text = "".join(c for c in str(value) if c.isprintable())
    return text[:limit] or "?"


def parse(line):
    try:
        event = json.loads(line)
    except ValueError:
        return None
    return event if isinstance(event, dict) else None


def _matches(user, ip, patterns):
    who = "%s@%s" % (user, ip)
    return any(fnmatch.fnmatchcase(who.lower(), p.lower()) for p in patterns)


def format_event(event, ignore_logins=(), ignore_failed=()):
    """The message for one event, or None to stay quiet."""
    kind = event.get("event")
    user = clean(event.get("user", ""))
    network = event.get("network") or ""
    network = clean(network) if network else ""
    ip = clean(event.get("ip", ""), 45)
    where = " (network: %s)" % network if network else ""
    if kind == "login":
        who = "%s@%s" % (user, ip)
        if any(fnmatch.fnmatchcase(who.lower(), p.lower()) for p in ignore_logins):
            return None
        return "[znc] %s connected to ZNC%s from %s" % (user, where, ip)
    if kind == "failed_login":
        if _matches(user, ip, ignore_failed):
            return None
        return "[znc] WARNING: failed login for '%s' from %s" % (user, ip)
    if kind == "irc_connected":
        return "[znc] %s is connected to %s" % (user, network or "IRC")
    if kind == "irc_disconnected":
        return "[znc] %s lost the connection to %s" % (user, network or "IRC")
    return None


class Throttle:
    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._said = {}
        self._sent = []
        self._dropped = 0

    def filter(self, message):
        """The lines to send for this message (possibly none)."""
        now = self._clock()
        self._said = {m: t for m, t in self._said.items() if now - t < REPEAT_SECS}
        self._sent = [t for t in self._sent if now - t < 60]
        if message in self._said:
            return []
        if len(self._sent) >= MAX_PER_MINUTE:
            self._dropped += 1
            return []
        self._said[message] = now
        self._sent.append(now)
        lines = [message]
        if self._dropped:
            lines.insert(0, "[znc] %d more events were not shown" % self._dropped)
            self._dropped = 0
        return lines

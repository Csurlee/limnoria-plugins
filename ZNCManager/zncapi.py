"""Talking to ZNC's modules and reading their answers.

No supybot imports, so it can be tested against a real ZNC on its own.
Reply texts below were recorded from ZNC 1.9.0.

ZNC handles a client's lines in order, so a PING sent right after a command
is answered only after the module's last reply line: that PONG ends the
answer.
"""
import itertools
import re
import threading
import time

TIMEOUT_SECS = 15

_RE_NETWORK = re.compile(r'^[A-Za-z0-9_-]{1,32}$')
_RE_SERVER = re.compile(r'^[A-Za-z0-9._:\[\]-]{1,253}$')
_RE_PORT = re.compile(r'^\+?[0-9]{1,5}$')
_RE_CHANNEL = re.compile(r'^[#&][^\s,\x00-\x1f]{1,49}$')
# colours, bold and friends (*lastseen puts usernames in bold)
_RE_FORMATTING = re.compile(r'\x03(\d{1,2}(,\d{1,2})?)?|[\x02\x0f\x11\x16\x1d\x1e\x1f]')


def valid_network(name):
    return bool(_RE_NETWORK.match(name))


def valid_server(name):
    return bool(_RE_SERVER.match(name)) and not name.startswith(('-', ':'))


def valid_port(port):
    return bool(_RE_PORT.match(port)) and 0 < int(port.lstrip('+')) < 65536


def valid_channel(name):
    return bool(_RE_CHANNEL.match(name))


class ZNCError(Exception):
    """ZNC refused a command or did not answer."""


class Talker:
    """One command at a time: send(module_or_None, text) puts a line on the
    wire (None: a PING with that token); the owner passes what comes back to
    feed_reply() and feed_pong(). run() must not be called on the thread that
    delivers those."""

    def __init__(self, send, timeout=TIMEOUT_SECS):
        self._send = send
        self._timeout = timeout
        self._lock = threading.Lock()
        self._tokens = itertools.count(1)
        self._state = threading.Lock()
        self._waiting = None  # (module, token, lines, event)

    def run(self, module, command):
        """The reply lines of *<module> to command."""
        if '\r' in command or '\n' in command:
            raise ZNCError('line break in command')
        with self._lock:
            token = 'zncm-%d-%d' % (int(time.time()), next(self._tokens))
            lines, done = [], threading.Event()
            with self._state:
                self._waiting = (module, token, lines, done)
            try:
                self._send(module, command)
                self._send(None, token)
                if not done.wait(self._timeout):
                    raise ZNCError('no answer from ZNC')
            finally:
                with self._state:
                    self._waiting = None
            return lines

    def expect(self, module, command, success):
        """Run command; the reply must match the success pattern. Returns the
        matching line, else raises ZNCError with what ZNC said."""
        lines = self.run(module, command)
        for line in lines:
            if re.search(success, line):
                return line
        said = ' / '.join(lines) or 'no reply (is *%s loaded?)' % module
        raise ZNCError(said[:200])

    def feed_reply(self, module, text):
        with self._state:
            if self._waiting and self._waiting[0] == module.lower():
                self._waiting[2].append(_RE_FORMATTING.sub('', text))

    def feed_pong(self, token):
        with self._state:
            if self._waiting and self._waiting[1] == token:
                self._waiting[3].set()


def parse_table(lines):
    """Rows of a ZNC text table as dicts. Cells are cut at the positions of
    the +----+ border, because tree rows contain '|' inside a cell."""
    border = next((l for l in lines if l.startswith('+-')), None)
    if border is None:
        return []
    cuts = [i for i, c in enumerate(border) if c == '+']
    rows = [[l[a + 1:b].strip() for a, b in zip(cuts, cuts[1:])]
            for l in lines if l.startswith('|')]
    if not rows:
        return []
    return [dict(zip(rows[0], row)) for row in rows[1:]]


def user_connections(lines):
    """*status ListAllUserNetworks as
    {username: {'clients': n, 'networks': {name: on_irc}}}."""
    users, current = {}, None
    for row in parse_table(lines):
        first = row.get('Username', '')
        if first and not first.startswith(('`-', '|-')):
            current = users.setdefault(first, {'clients': 0, 'networks': {}})
        if current is None:
            continue
        clients = row.get('Clients', '')
        current['clients'] += int(clients) if clients.isdigit() else 0
        network = row.get('Network', '')
        if network and network != 'N/A':
            current['networks'][network] = row.get('On IRC', '').lower() == 'yes'
    return users


def last_seen(lines):
    """*lastseen Show as {username: unix time, None for 'never'}. A user with
    an unreadable date is left out."""
    seen = {}
    for line in lines:
        name, sep, value = line.partition(': ')
        if not sep:
            continue
        if value.strip() == 'never':
            seen[name] = None
            continue
        try:
            seen[name] = time.mktime(time.strptime(value.strip(), '%a %b %d %H:%M:%S %Y'))
        except ValueError:
            pass
    return seen


def blocked_users(lines):
    """*blockuser List as a set of lower-case usernames."""
    if not lines or lines[0].strip() != 'Blocked users:':
        return set()
    return {l.strip().lower() for l in lines[1:] if l.strip()}

"""SQLite record of every ban, shun and kill. No supybot import.

Used on the bot's main thread only."""
import re
import sqlite3

_PART = re.compile(r"(\d+)([smhdw])")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def seconds(duration):
    """"30m" -> 1800; None for permanent or unreadable."""
    if duration.isdigit():
        return int(duration) or None
    parts = _PART.findall(duration)
    if not parts or "".join(n + u for n, u in parts) != duration:
        return None
    return sum(int(n) * _UNIT[u] for n, u in parts) or None


class History:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        with self.db:
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY AUTOINCREMENT,"
                " network TEXT, time REAL, type TEXT, mask TEXT, nick TEXT, channel TEXT,"
                " by TEXT, reason TEXT, expires REAL, lifted_at REAL, lifted_by TEXT)")
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS notes (entry INTEGER, time REAL, by TEXT,"
                " text TEXT)")
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS invites (network TEXT, time REAL,"
                " host TEXT, account TEXT, channel TEXT, counted INTEGER)")
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS chanlog (network TEXT, time REAL,"
                " channel TEXT, text TEXT)")
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS connects (network TEXT, time REAL,"
                " nick TEXT, user TEXT, host TEXT, ip TEXT, subnet TEXT,"
                " account TEXT)")
            self.db.execute(
                "CREATE INDEX IF NOT EXISTS connects_ip ON connects (network, ip)")
            self.db.execute(
                "CREATE INDEX IF NOT EXISTS connects_subnet ON connects (network, subnet)")
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS audit (network TEXT, time REAL,"
                " kind TEXT, text TEXT)")

    def close(self):
        self.db.close()

    def log(self, network, channel, text, now):
        with self.db:
            self.db.execute("INSERT INTO chanlog VALUES (?,?,?,?)",
                            (network, now, channel, text))

    def events(self, network, channel, limit):
        """The newest entries for a channel, oldest first."""
        rows = self.db.execute(
            "SELECT time, text FROM chanlog WHERE network=? AND channel=?"
            " ORDER BY time DESC, rowid DESC LIMIT ?",
            (network, channel, limit)).fetchall()
        return rows[::-1]

    def add_invite(self, network, host, account, channel, counted, now):
        with self.db:
            self.db.execute("INSERT INTO invites VALUES (?,?,?,?,?,?)",
                            (network, now, host, account, channel, int(counted)))

    def invited_by(self, network, host, account):
        """When this user's last invite that counted was, or None."""
        return self.db.execute(
            "SELECT max(time) FROM invites WHERE network=? AND counted=1"
            " AND (host=? OR (account=? AND account!=''))",
            (network, host, account)).fetchone()[0]

    def invited_to(self, network, channel):
        """When anyone last invited me to this channel, or None."""
        return self.db.execute(
            "SELECT max(time) FROM invites WHERE network=? AND channel=?",
            (network, channel)).fetchone()[0]

    def add(self, network, kind, mask, nick, channel, by, reason, expires, now):
        """A newer entry for the same type and mask replaces the active one."""
        with self.db:
            self._end("network=? AND type=? AND mask=?", (network, kind, mask),
                      now, "replaced")
            return self.db.execute(
                "INSERT INTO entries (network, time, type, mask, nick, channel, by,"
                " reason, expires) VALUES (?,?,?,?,?,?,?,?,?)",
                (network, now, kind, mask, nick, channel, by, reason, expires)).lastrowid

    def _end(self, where, args, now, by):
        self.db.execute(
            f"UPDATE entries SET lifted_at=?, lifted_by=? WHERE lifted_at IS NULL"
            f" AND {where}", (now, by) + args)

    def lift(self, network, kind, mask, by, now):
        with self.db:
            self._end("network=? AND type=? AND mask=?", (network, kind, mask), now, by)

    def sweep(self, now, keep_days):
        """Close expired entries; delete those closed more than keep_days ago."""
        with self.db:
            self.db.execute(
                "UPDATE entries SET lifted_at=expires, lifted_by='expired'"
                " WHERE lifted_at IS NULL AND expires<=?", (now,))
            if keep_days >= 0:
                old = now - keep_days * 86400
                self.db.execute(
                    "DELETE FROM notes WHERE entry IN"
                    " (SELECT id FROM entries WHERE lifted_at<=?)", (old,))
                self.db.execute("DELETE FROM entries WHERE lifted_at<=?", (old,))
                self.db.execute("DELETE FROM chanlog WHERE time<=?", (old,))
                self.db.execute("DELETE FROM audit WHERE time<=?", (old,))

    def get(self, network, ident):
        return self.db.execute("SELECT * FROM entries WHERE network=? AND id=?",
                               (network, ident)).fetchone()

    def active(self, network):
        return self.db.execute(
            "SELECT * FROM entries WHERE network=? AND lifted_at IS NULL"
            " ORDER BY id DESC", (network,)).fetchall()

    def search(self, network, text):
        like = "%" + re.sub(r"([\\%_])", r"\\\1", text) + "%"
        return self.db.execute(
            "SELECT * FROM entries WHERE network=? AND (nick LIKE ? ESCAPE '\\'"
            " OR mask LIKE ? ESCAPE '\\' OR reason LIKE ? ESCAPE '\\')"
            " ORDER BY id DESC", (network, like, like, like)).fetchall()

    def set_expires(self, ident, expires):
        with self.db:
            self.db.execute("UPDATE entries SET expires=? WHERE id=?", (expires, ident))

    def note(self, ident, by, text, now):
        with self.db:
            self.db.execute("INSERT INTO notes VALUES (?,?,?,?)", (ident, now, by, text))

    def notes(self, ident):
        return self.db.execute("SELECT * FROM notes WHERE entry=? ORDER BY time",
                               (ident,)).fetchall()

    # --- the connect log ---

    def add_connect(self, network, info, subnet, now):
        with self.db:
            self.db.execute("INSERT INTO connects VALUES (?,?,?,?,?,?,?,?)",
                            (network, now, info["nick"], info["user"], info["host"],
                             info["ip"], subnet, info["account"]))

    def sweep_connects(self, now, days):
        if days >= 0:
            with self.db:
                self.db.execute("DELETE FROM connects WHERE time<=?",
                                (now - days * 86400,))

    def last_connect(self, network, ip, before):
        """The newest connection from this IP at or before a time, or None."""
        return self.db.execute(
            "SELECT * FROM connects WHERE network=? AND ip=? AND time<=?"
            " ORDER BY time DESC LIMIT 1", (network, ip, before)).fetchone()

    def connects_of(self, network, nick):
        """Connections under this nick, newest first."""
        return self.db.execute(
            "SELECT * FROM connects WHERE network=? AND nick=? COLLATE NOCASE"
            " ORDER BY time DESC LIMIT 20", (network, nick)).fetchall()

    def connects_near(self, network, ip, subnet):
        """Connections from this IP or its subnet, newest first."""
        return self.db.execute(
            "SELECT * FROM connects WHERE network=? AND (ip=? OR subnet=?)"
            " ORDER BY time DESC LIMIT 200", (network, ip, subnet)).fetchall()

    def recent_bans(self, network, since):
        """GZLINE entries made since a time that no operator lifted by hand."""
        return self.db.execute(
            "SELECT * FROM entries WHERE network=? AND type='GZLINE' AND time>=?"
            " AND (lifted_by IS NULL OR lifted_by IN ('expired','replaced'))"
            " ORDER BY id DESC", (network, since)).fetchall()

    def bans_of_ip(self, network, ip):
        return self.db.execute(
            "SELECT * FROM entries WHERE network=? AND mask=? ORDER BY id DESC"
            " LIMIT 5", (network, "*@" + ip)).fetchall()

    # --- the oper audit ---

    def add_audit(self, network, kind, text, now):
        with self.db:
            self.db.execute("INSERT INTO audit VALUES (?,?,?,?)",
                            (network, now, kind, text))

    def audit(self, network, limit):
        """The newest audit entries, oldest first."""
        rows = self.db.execute(
            "SELECT time, kind, text FROM audit WHERE network=?"
            " ORDER BY time DESC, rowid DESC LIMIT ?", (network, limit)).fetchall()
        return rows[::-1]

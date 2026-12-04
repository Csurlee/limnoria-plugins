"""Announces ZNC logins and IRC connections reported by the eventfeed module.

The bot reads them with journalctl, so its system account must be allowed to
read the journal (group adm or systemd-journal)."""
import collections
import pwd
import subprocess
import threading
import time

import supybot.callbacks as callbacks
import supybot.ircmsgs as ircmsgs
import supybot.log as log
import supybot.schedule as schedule
import supybot.world as world

from . import events

# Events wait here until the bot is in the channel (after a ZNC restart the
# connect events arrive before the bot is back).
MAX_PENDING = 50


class ZNCWatch(callbacks.Plugin):
    """Announces who connects to the ZNC bouncer."""

    threaded = False

    def __init__(self, irc):
        super().__init__(irc)
        self._pending = collections.deque(maxlen=MAX_PENDING)
        self._throttle = events.Throttle()
        self._stop = threading.Event()
        self._process = None
        world.SupyThread(target=self._follow, name="ZNCWatch journal",
                         daemon=True).start()
        self._event_name = "ZNCWatch-send-%s" % id(self)
        schedule.addPeriodicEvent(self._send_pending, 5, name=self._event_name,
                                  now=False)

    def die(self):
        self._stop.set()
        if self._process is not None:
            self._process.terminate()
        try:
            schedule.removeEvent(self._event_name)
        except KeyError:
            pass
        super().die()

    def _journal_command(self):
        uid = pwd.getpwnam(self.registryValue("zncSystemUser")).pw_uid
        return ["journalctl", "--follow", "--lines=0", "--output=cat",
                "_UID=%d" % uid, "SYSLOG_IDENTIFIER=znc-events"]

    def _follow(self):
        while not self._stop.is_set():
            try:
                self._process = subprocess.Popen(
                    self._journal_command(), stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, text=True, errors="replace")
                for line in self._process.stdout:
                    self._handle_line(line)
                self._process.wait()
            except (OSError, KeyError) as e:
                log.warning("ZNCWatch: cannot read the journal: %s", e)
            if not self._stop.is_set():
                log.warning("ZNCWatch: journal reader stopped, restarting")
                self._stop.wait(30)

    def _handle_line(self, line):
        event = events.parse(line)
        if event is None:
            return
        message = events.format_event(
            event, self.registryValue("ignoreLogins"),
            self.registryValue("ignoreFailedLogins"))
        if message:
            self._pending.extend(self._throttle.filter(message))

    def _send_pending(self):
        network = self.registryValue("network")
        channel = self.registryValue("channel")
        if not (network and channel and self._pending):
            return
        irc = world.getIrc(network)
        if irc is None or channel not in irc.state.channels:
            return
        while self._pending:
            irc.queueMsg(ircmsgs.privmsg(channel, self._pending.popleft()))


Class = ZNCWatch

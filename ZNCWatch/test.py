import json

from supybot import conf, ircmsgs
from supybot.test import PluginTestCase

from . import events


class ZNCWatchTestCase(PluginTestCase):
    plugins = ('ZNCWatch',)

    def _message(self, ignore=(), ignore_failed=(), **event):
        return events.format_event(events.parse(json.dumps(event)), ignore, ignore_failed)

    def test_ignored_failed_login_is_quiet_only_for_that_user_and_ip(self):
        ignore_failed = ["admin@192.0.2.1"]
        self.assertIsNone(self._message(
            ignore_failed=ignore_failed, event="failed_login", user="admin", ip="192.0.2.1"))
        self.assertIsNotNone(self._message(
            ignore_failed=ignore_failed, event="failed_login", user="admin", ip="192.0.2.9"))
        self.assertIsNotNone(self._message(
            ignore_failed=ignore_failed, event="failed_login", user="root", ip="192.0.2.1"))
        # The login ignore list does not cover failures.
        self.assertIsNotNone(self._message(
            ["admin@192.0.2.1"], event="failed_login", user="admin", ip="192.0.2.1"))

    def test_login_shows_user_network_and_ip(self):
        self.assertEqual(
            self._message(event="login", user="alice", network="libera", ip="192.0.2.5"),
            "[znc] alice connected to ZNC (network: libera) from 192.0.2.5")

    def test_ignored_login_is_quiet_but_failure_is_not(self):
        ignore = ["bot@192.0.2.1"]
        self.assertIsNone(self._message(ignore, event="login", user="bot", ip="192.0.2.1"))
        self.assertIsNotNone(self._message(ignore, event="login", user="bot", ip="192.0.2.9"))
        self.assertIsNotNone(self._message(ignore, event="failed_login", user="bot",
                                           ip="192.0.2.1"))

    def test_hostile_username_cannot_inject(self):
        message = self._message(event="failed_login", ip="192.0.2.5",
                                user="a\r\nQUIT :x\x03" + "z" * 100)
        self.assertNotIn("\r", message)
        self.assertNotIn("\n", message)
        self.assertNotIn("\x03", message)
        self.assertLess(len(message), 120)

    def test_bad_lines_are_ignored(self):
        self.assertIsNone(events.parse("not json"))
        self.assertIsNone(events.parse("[1]"))
        self.assertIsNone(events.format_event({"event": "other"}))

    def test_repeats_and_floods_are_limited(self):
        now = [0.0]
        throttle = events.Throttle(clock=lambda: now[0])
        self.assertEqual(throttle.filter("a"), ["a"])
        self.assertEqual(throttle.filter("a"), [])
        sent = sum(len(throttle.filter("m%d" % i)) for i in range(20))
        self.assertEqual(sent, events.MAX_PER_MINUTE - 1)
        now[0] = 61.0
        self.assertEqual(throttle.filter("a"),
                         ["[znc] 11 more events were not shown", "a"])

    def test_event_is_sent_once_the_bot_is_in_the_channel(self):
        group = conf.supybot.plugins.ZNCWatch
        group.network.setValue(self.irc.network)
        group.channel.setValue("#relay")
        self.addCleanup(group.channel.setValue, "")
        plugin = self.irc.getCallback("ZNCWatch")
        plugin._handle_line(json.dumps(
            {"event": "irc_connected", "user": "alice", "network": "libera"}))
        plugin._send_pending()
        self.assertEqual(len(plugin._pending), 1)  # not joined yet: kept
        self.irc.feedMsg(ircmsgs.join("#relay", prefix=self.irc.prefix))
        while self.irc.takeMsg():
            pass
        plugin._send_pending()
        sent = self.irc.takeMsg()
        self.assertEqual(sent.args, ("#relay", "[znc] alice is connected to libera"))
        self.assertEqual(len(plugin._pending), 0)

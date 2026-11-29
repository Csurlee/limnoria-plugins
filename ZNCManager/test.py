import re
import time

from supybot import conf, ircmsgs
from supybot.test import PluginTestCase

from . import zncapi

STATUS_BORDER = '+----------+---------+---------+--------+'


def status_table(rows):
    line = '| %-8s | %-7s | %-7s | %-6s |'
    return ([STATUS_BORDER, line % ('Username', 'Network', 'Clients', 'On IRC'),
             STATUS_BORDER] + [line % row for row in rows] + [STATUS_BORDER])


class ZNCManagerTestCase(PluginTestCase):
    plugins = ('ZNCManager',)

    def setUp(self):
        super().setUp()
        self.cb = self.irc.getCallback('ZNCManager')
        self.cb._db_execute('DELETE FROM accounts')
        self.cb._db_execute('UPDATE vhosts SET username=NULL')
        conf.supybot.plugins.ZNCManager.zncNetwork.setValue(self.irc.network)
        self.addCleanup(conf.supybot.plugins.ZNCManager.zncNetwork.setValue, '')
        self.sent = []
        self.replies = {}
        self.cb._talker = zncapi.Talker(self._fake_send, timeout=1)
        self._last = None

    def _fake_send(self, module, text):
        if module is None:  # the PING: answer the command, then PONG
            for line in self._last:
                self.cb._talker.feed_reply(self._module, line)
            self.cb._talker.feed_pong(text)
            return
        self.sent.append((module, text))
        self._module = module
        self._last = next((reply for pattern, reply in self.replies.items()
                           if re.match(pattern, text)), [])

    def _account(self, name, age_days, host='home.example', nick=None):
        then = time.time() - age_days * 86400
        self.cb._db_execute(
            "INSERT INTO accounts (username, email, network, server, port, "
            "requestor_nick, requestor_host, status, created_at, updated_at, last_seen) "
            "VALUES (?, '', 'n', 's', '1', ?, ?, 'confirmed', ?, ?, ?)",
            (name, nick or name, host, then, then, then))

    def _names(self):
        return sorted(r['username'] for r in self.cb._db_execute(
            'SELECT username FROM accounts'))

    def _cleanup_replies(self, seen, rows, blocked=()):
        self.replies = {
            'ListAllUserNetworks': status_table(rows),
            'Show': seen,
            'List': ['Blocked users:'] + list(blocked),
            'DelUser (\\S+)': ['User x deleted!'],
        }

    def test_cleanup_uses_znc_data(self):
        for name in ('idle', 'attached', 'recent', 'blocked', 'unknown', 'neverin'):
            self._account(name, 90)
        old = time.strftime('%a %b %d %H:%M:%S %Y', time.localtime(time.time() - 90 * 86400))
        new = time.strftime('%a %b %d %H:%M:%S %Y')
        self._cleanup_replies(
            ['idle: ' + old, 'attached: ' + old, 'recent: ' + new, 'blocked: ' + old,
             '\x02neverin\x0f: never'],
            [('idle', 'N/A', '0', ''), ('attached', 'N/A', '0', ''),
             ('|-', 'libera', '1', 'Yes'), ('recent', 'N/A', '0', ''),
             ('blocked', 'N/A', '0', ''), ('neverin', 'N/A', '0', '')],
            blocked=['blocked'])
        self.assertEqual(sorted(self.cb._stale_check_task()), ['idle', 'neverin'])
        self.assertEqual(self._names(), ['attached', 'blocked', 'recent', 'unknown'])

    def test_cleanup_deletes_nothing_if_znc_cannot_be_read(self):
        self._account('idle', 90)
        self.replies = {'ListAllUserNetworks': ['No such module [status]']}
        self.assertRaises(zncapi.ZNCError, self.cb._stale_check_task)
        self.assertEqual(self._names(), ['idle'])

    def test_failed_create_is_reported(self):
        self.replies = {'AddUser': ['Error: User bob already exists!']}
        with self.assertRaisesRegex(zncapi.ZNCError, 'already exists'):
            self.cb._provision_account('bob', 'pw', 'net', 'irc.example', '6667')
        self.assertEqual(len(self.sent), 1)

    def test_no_answer_is_a_failure(self):
        self.cb._talker = zncapi.Talker(lambda *a: None, timeout=0.05)
        self.assertRaises(zncapi.ZNCError, self.cb._delete_znc_user, 'bob')

    def test_password_changes_only_for_managed_accounts(self):
        self.assertRaises(zncapi.ZNCError, self.cb._reset_password, 'boss')
        self.assertRaises(zncapi.ZNCError, self.cb._set_blocked, 'boss', True)
        self.assertEqual(self.sent, [])

    def test_bad_input_never_reaches_znc(self):
        for kwargs in ({'server': 'irc.example 6667 pw'}, {'network': 'a b'},
                       {'port': '70000'}, {'channel': 'nohash'}):
            self.assertRaises(zncapi.ZNCError, self.cb._check, **kwargs)

    def test_znc_replies_are_taken_before_the_bot_sees_them(self):
        reply = ircmsgs.IrcMsg(':*status!status@znc.in PRIVMSG me :hello')
        self.assertIsNone(self.cb.inFilter(self.irc, reply))
        person = ircmsgs.IrcMsg(':someone!u@host PRIVMSG me :hello')
        self.assertIs(self.cb.inFilter(self.irc, person), person)
        conf.supybot.plugins.ZNCManager.zncNetwork.setValue('elsewhere')
        self.assertIs(self.cb.inFilter(self.irc, reply), reply)

    def test_commands_need_the_znc_network(self):
        conf.supybot.plugins.ZNCManager.zncNetwork.setValue('')
        self.assertRaisesRegex(zncapi.ZNCError, 'zncNetwork',
                               self.cb._send_to_znc, 'status', 'x')

    def test_purge_needs_the_same_host(self):
        self._account(self.nick, 1, host='some.other.host')
        # the test harness grants every capability; take admin away
        self.cb._is_admin = lambda irc, msg: False
        self.addCleanup(self.cb.__dict__.pop, '_is_admin', None)
        self.assertRegexp('zncmanager purge ' + self.nick, 'only purge your own')
        self.assertEqual(self._names(), [self.nick])

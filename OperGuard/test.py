"""Limnoria tests for OperGuard: acts only on listed networks and only for
verified IRC operators, never on operators, itself or exempt IPs, and sends
the exact raw messages."""
import os

import supybot.conf as conf
import supybot.ircdb as ircdb
import supybot.ircmsgs as ircmsgs
from supybot.test import ChannelPluginTestCase

from . import history

CFG = conf.supybot.plugins.OperGuard

OPER = "boss!admin@staff.example"
VICTIM_IP = "192.0.2.50"
OPER_ONLY = "only IRC operators can use this."
NOTICED = ("WHOIS", "GZLINE", "SHUN", "KILL", "SAMODE", "PRIVMSG")


class OperGuardTestCase(ChannelPluginTestCase):
    plugins = ("OperGuard",)

    def setUp(self):
        super().setUp()
        self._plugin = self.irc.getCallback("OperGuard")
        self._saved = [(v, v()) for v in (CFG.networks, CFG.operChannel, CFG.autoBan,
                                          CFG.autoBanDuration, CFG.autoBanReasons,
                                          CFG.exempt)]
        self._default_networks = list(CFG.networks())
        CFG.networks.setValue([self.irc.network])
        db = self._plugin._history.db
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='invites'").fetchone():
            with db:
                db.execute("DELETE FROM invites")
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='chanlog'").fetchone():
            with db:
                db.execute("DELETE FROM chanlog")
        self._drain()

    def tearDown(self):
        for value, old in self._saved:
            value.setValue(old)
        super().tearDown()

    # ---- helpers ----

    def _drain(self):
        out = []
        while (m := self.irc.takeMsg()) is not None:
            if m.command in NOTICED:
                out.append(m)
        return out

    def _command(self, text, prefix=OPER):
        self.irc.feedMsg(ircmsgs.privmsg(self.nick, text, prefix=prefix))
        return self._drain()

    def _numeric(self, number, *args):
        self.irc.feedMsg(ircmsgs.IrcMsg(command=number, args=(self.nick,) + args,
                                        prefix="irc.example"))

    def _whois(self, nick, user="u", host="host.example", ip=VICTIM_IP, oper=False):
        self._numeric("311", nick, user, host, "*", "real name")
        if oper:
            self._numeric("313", nick, "is an IRC Operator")
        if ip is not None:
            self._numeric("378", nick, f"is connecting from *@{host} {ip}")
        self._numeric("318", nick, "End of /WHOIS list.")
        return self._drain()

    def _as_oper(self, command):
        """Issue command as a verified operator, return what follows."""
        sent = self._command(command)
        self.assertEqual([m.args for m in sent], [("boss", "boss")])
        return self._whois("boss", "admin", "staff.example", oper=True)

    def _raw(self, msgs):
        return [(m.command,) + tuple(m.args) for m in msgs
                if m.command not in ("WHOIS", "PRIVMSG")]

    def _said(self, msgs):
        return " | ".join(m.args[1] for m in msgs if m.command == "PRIVMSG")

    def _assert_refused(self, msgs, why):
        self.assertEqual(self._raw(msgs), [])
        self.assertIn(why, self._said(msgs))

    def _kick(self, reason="SpamGuard: spam", by=None, victim="spammer"):
        self.irc.feedMsg(ircmsgs.join(self.channel, prefix=f"{victim}!u@host.example"))
        self.irc.feedMsg(ircmsgs.IrcMsg(command="KICK",
                                        args=(self.channel, victim, reason),
                                        prefix=by or self.prefix))
        return self._drain()

    # ---- unlisted network ----

    def test_unlisted_network_does_nothing(self):
        CFG.networks.setValue(["othernet"])
        CFG.autoBan.setValue(True)
        for command in ("operban x", "opershun x", "operkill x",
                        f"unoperban {VICTIM_IP}", f"unopershun {VICTIM_IP}"):
            self.assertEqual(self._command(command), [], command)
        self.assertEqual(self._kick(), [])
        self.irc.feedMsg(ircmsgs.join("#new", prefix=self.prefix))
        self.assertEqual(self._drain(), [])

    def test_default_network_list_is_empty(self):
        self.assertEqual(self._default_networks, [])

    # ---- the channel log ----

    def test_chanlog_tells_an_oper_why_i_did_not_join(self):
        self._admin_invite("#small")
        self._listed("#small", 80, "nt")
        said = self._said(self._as_oper("chanlog #small"))
        self.assertIn("not joining", said)
        self.assertIn("it is not registered", said)

    def test_chanlog_shows_bans_and_kicks_of_that_channel_only(self):
        CFG.autoBan.setValue(True)
        self._kick()
        self._whois("spammer")
        said = self._said(self._as_oper("chanlog %s" % self.channel))
        self.assertIn("GZLINE of spammer", said)
        self.assertIn("nothing", self._said(self._as_oper("chanlog #elsewhere")).lower())

    def test_chanlog_is_for_opers(self):
        sent = self._command("chanlog #small")
        self.assertEqual([m.command for m in sent], ["WHOIS"])
        self._assert_refused(self._whois("boss", "admin", "staff.example"), OPER_ONLY)

    # ---- caller checks ----

    def test_non_oper_is_refused_for_every_command(self):
        for command in ("operban x", "opershun x", "operkill x",
                        f"unoperban {VICTIM_IP}", f"unopershun {VICTIM_IP}"):
            sent = self._command(command)
            self.assertEqual([m.command for m in sent], ["WHOIS"], command)
            done = self._whois("boss", "admin", "staff.example")
            self._assert_refused(done, OPER_ONLY)
            self.assertNotIn("WHOIS", [m.command for m in done], command)

    def test_mismatched_host_is_refused_even_if_whois_says_oper(self):
        for who in (("admin", "other.example"), ("intruder", "staff.example")):
            self._command("operban x")
            done = self._whois("boss", *who, oper=True)
            self._assert_refused(done, OPER_ONLY)
            self.assertNotIn("WHOIS", [m.command for m in done])

    def test_caller_without_whois_data_is_refused(self):
        self._command("operban x")
        self._numeric("318", "boss", "End of /WHOIS list.")
        self._assert_refused(self._drain(), OPER_ONLY)

    # ---- protected targets ----

    def test_operator_target_is_never_acted_on(self):
        for command in ("operban", "opershun", "operkill"):
            self._as_oper(f"{command} other")
            self._assert_refused(self._whois("other", oper=True), "IRC operator or a service")

    def test_bot_itself_is_never_acted_on(self):
        for command in ("operban", "opershun", "operkill"):
            self._as_oper(f"{command} {self.nick.upper()}")
            self._assert_refused(self._whois(self.nick.upper()), "that is me")

    def test_exempt_ips_are_never_acted_on(self):
        CFG.exempt.setValue(["127.0.0.0/8", "198.51.100.7", "2001:db8::/32"])
        for command in ("operban", "opershun", "operkill"):
            for ip in ("127.0.0.5", "198.51.100.7", "2001:db8::9"):
                self._as_oper(f"{command} friend")
                self._assert_refused(self._whois("friend", ip=ip), "exempt list")

    # ---- exact raw messages ----

    def test_operban(self):
        self._as_oper("operban bad")
        done = self._whois("bad")
        self.assertEqual(self._raw(done),
                         [("GZLINE", f"*@{VICTIM_IP}", "1h", "no reason given (by boss)")])
        line = str([m for m in done if m.command == "GZLINE"][0]).strip()
        self.assertEqual(line, f"GZLINE *@{VICTIM_IP} 1h :no reason given (by boss)")

    def test_operban_with_duration_and_reason(self):
        self._as_oper("operban bad 7d spam flood")
        self.assertEqual(self._raw(self._whois("bad")),
                         [("GZLINE", f"*@{VICTIM_IP}", "7d", "spam flood (by boss)")])

    def test_invalid_duration_is_part_of_the_reason(self):
        self._as_oper("operban bad 99999d")
        self.assertEqual(self._raw(self._whois("bad")),
                         [("GZLINE", f"*@{VICTIM_IP}", "1h", "99999d (by boss)")])

    def test_opershun(self):
        self._as_oper("opershun bad 30m noisy")
        self.assertEqual(self._raw(self._whois("bad")),
                         [("SHUN", f"*@{VICTIM_IP}", "30m", "noisy (by boss)")])

    def test_operkill(self):
        self._as_oper("operkill bad go away")
        self.assertEqual(self._raw(self._whois("Bad")),
                         [("KILL", "Bad", "go away (by boss)")])

    def test_unoperban_and_unopershun(self):
        self.assertEqual(self._raw(self._as_oper(f"unoperban {VICTIM_IP}")),
                         [("GZLINE", f"-*@{VICTIM_IP}")])
        self.assertEqual(self._raw(self._as_oper("unopershun 2001:db8::9")),
                         [("SHUN", "-*@2001:db8::9")])

    def test_bad_ip_sends_nothing(self):
        for command in ("unoperban", "unopershun"):
            for bad in ("*", "*@*", "192.0.2.0/24", "host.example", "192.0.2.999"):
                self._assert_refused(self._as_oper(f"{command} {bad}"), "plain IP address")

    def test_target_with_unusable_ip_sends_nothing(self):
        for ip in (None, "*"):
            self._as_oper("operban bad")
            self._assert_refused(self._whois("bad", ip=ip), "cannot see")

    def test_missing_nick_sends_nothing(self):
        for command in ("operban", "opershun", "operkill"):
            self._as_oper(f"{command} ghost")
            self._numeric("401", "ghost", "No such nick/channel")
            self._numeric("318", "ghost", "End of /WHOIS list.")
            self._assert_refused(self._drain(), "no such nick")

    def test_left_out_argument_sends_nothing(self):
        for command in ("operban", "opershun", "operkill", "unoperban", "unopershun"):
            self.irc.feedMsg(ircmsgs.privmsg(self.nick, command, prefix=OPER))
            sent = []
            while (m := self.irc.takeMsg()) is not None:
                sent.append(m)
            # only the usage help: no WHOIS, nothing raw
            self.assertEqual([m.command for m in sent], ["NOTICE"], command)
            self.assertIn(command, sent[0].args[1])

    # ---- automatic ban on the bot's own kick ----

    def test_auto_ban_is_off_by_default(self):
        self.assertEqual(self._kick(), [])

    def test_auto_ban_on_listed_reason_prefixes(self):
        CFG.autoBan.setValue(True)
        CFG.autoBanDuration.setValue("2h")
        for i, reason in enumerate(('SpamGuard: "x" - a!b@c', "SHILD: host listed")):
            victim = f"spammer{i}"
            ip = f"192.0.2.{60 + i}"
            self.assertEqual([m.args for m in self._kick(reason, victim=victim)],
                             [(victim, victim)])
            self.assertEqual(self._raw(self._whois(victim, ip=ip)),
                             [("GZLINE", f"*@{ip}", "2h", f"Spam in {self.channel}")])

    def test_auto_ban_ignores_other_reasons_and_other_kickers(self):
        CFG.autoBan.setValue(True)
        self.assertEqual(self._kick("behave yourself"), [])
        self.assertEqual(self._kick("not SpamGuard: really"), [])
        self.assertEqual(self._kick(by="someop!u@op.example"), [])

    def test_auto_ban_skips_protected_targets(self):
        CFG.autoBan.setValue(True)
        for who in ({"oper": True}, {"ip": "127.0.0.1"}, {"ip": None}):
            self.assertEqual([m.command for m in self._kick()], ["WHOIS"])
            self.assertEqual(self._whois("spammer", **who), [], who)

    def test_auto_ban_not_twice_within_60_seconds(self):
        CFG.autoBan.setValue(True)
        self._kick()
        self.assertEqual(len(self._raw(self._whois("spammer"))), 1)
        self.assertEqual([m.command for m in self._kick()], ["WHOIS"])
        self.assertEqual(self._raw(self._whois("spammer")), [])
        self._plugin._recent[(self.irc.network, VICTIM_IP)] -= 61
        self._kick()
        self.assertEqual(len(self._raw(self._whois("spammer"))), 1)

    # ---- SAMODE on join ----

    def _samode_after_join(self, channel, prefix=None):
        self.irc.feedMsg(ircmsgs.join(channel, prefix=prefix or self.prefix))
        return self._raw(self._drain())

    def test_samode_in_every_joined_channel_including_oper_channel(self):
        CFG.operChannel.setValue("#Opers")
        for channel in ("#opers", "#new"):
            self.assertEqual(self._samode_after_join(channel),
                             [("SAMODE", channel, "+o", self.nick)])

    def test_no_samode_when_someone_else_joins(self):
        self.assertEqual(self._samode_after_join(self.channel, "x!u@host.example"), [])

    # ---- invites and channel ops ----

    def _invite(self, channel="#guest"):
        self.irc.feedMsg(ircmsgs.IrcMsg(command="INVITE", args=(self.nick, channel),
                                        prefix="guest!u@__no_testcap__.example"))
        out = []
        while (m := self.irc.takeMsg()) is not None:
            out.append(m)
        return out

    def test_invite_ignored_unless_enabled(self):
        self.assertNotIn("JOIN", [m.command for m in self._invite()])

    def test_invite_joins_reports_ops_and_greets_once(self):
        for value, new in ((CFG.acceptInvites, True), (CFG.operChannel, "#opers"),
                           (conf.supybot.protocols.irc.queuing.rateLimit.join, 0)):
            self.addCleanup(value.setValue, value())
            value.setValue(new)
        done = self._invite()
        self.assertIn(("#guest",), [m.args for m in done if m.command == "JOIN"])
        self.assertIn("invited by guest", self._said(done))
        for value, new in ((CFG.watch, True), (CFG.floodPermit, 5),
                           (CFG.capsPermit, -1)):
            self.addCleanup(value.setValue, value())
            value.setValue(new)
        self.irc.feedMsg(ircmsgs.join("#guest", prefix=self.prefix))
        first = self._drain()
        self.assertIn(("SAMODE", "#guest", "+o", self.nick), self._raw(first))
        greeting = self._said(first)
        self.assertIn("floods", greeting)
        self.assertNotIn("caps", greeting)  # that detector is off
        self.assertEqual(len([m for m in first if m.command == "PRIVMSG"
                              and m.args[0] == "#guest"]), 1)
        self.assertIn("unkline", greeting)
        self.irc.feedMsg(ircmsgs.join("#guest", prefix=self.prefix))
        self.assertNotIn("unkline", self._said(self._drain()))

    def _unkline(self, prefix):
        self.irc.feedMsg(ircmsgs.privmsg(self.nick, "unkline spammer", prefix=prefix))
        return self._drain()

    def test_only_an_op_of_that_channel_lifts_an_automatic_ban(self):
        history = self._plugin._history
        net, now = self.irc.network, self._plugin._now()
        history.add(net, "GZLINE", "*@192.0.2.9", "spammer", self.channel, "flood",
                    "flood in %s" % self.channel, now + 600, now)
        history.add(net, "GZLINE", "*@192.0.2.10", "spammer", self.channel, "boss",
                    "bad (by boss)", now + 600, now)
        self.assertEqual(self._raw(self._unkline("nobody!u@h.example")), [])
        self.irc.feedMsg(ircmsgs.join(self.channel, prefix="chanop!u@h.example"))
        self.irc.feedMsg(ircmsgs.mode(self.channel, ("+o", "chanop"),
                                      prefix="irc.example"))
        self._drain()
        self.assertEqual(self._raw(self._unkline("chanop!u@h.example")),
                         [("GZLINE", "-*@192.0.2.9")])


    # ---- proxy check ----

    def _proxy(self, ip, prefix="irc.example", opened=(1080,), enabled=True):
        for value, new in ((CFG.proxyCheck, enabled), (CFG.operChannel, "#opers")):
            self.addCleanup(value.setValue, value())
            value.setValue(new)
        tried = []
        self._plugin._background = lambda work: work()
        self._plugin._port_open = lambda addr, port: (tried.append(addr)
                                                      or port in opened)
        self.irc.feedMsg(ircmsgs.IrcMsg(command="NOTICE", prefix=prefix, args=(
            self.nick, "\x0314connect.LOCAL_CLIENT_CONNECT \x0303[info]\x03 Client "
            "connecting: bad (u@host.example) [%s] [class: clients]" % ip)))
        return self._said(self._drain()), tried

    def test_proxy_check_reports_an_open_port_and_does_not_ban(self):
        said, tried = self._proxy("8.8.8.8")
        self.assertIn("bad (8.8.8.8) has open port(s) 1080. Not banned.", said)
        self.assertEqual(set(tried), {"8.8.8.8"})

    def test_proxy_check_says_nothing_for_a_clean_address(self):
        self.assertEqual(self._proxy("8.8.4.4", opened=())[0], "")

    def test_proxy_check_skips_local_addresses(self):
        for ip in ("10.0.0.5", "127.0.0.1", "192.168.1.2"):
            self.assertEqual(self._proxy(ip)[1], [], ip)

    def test_proxy_check_ignores_a_notice_from_a_user(self):
        self.assertEqual(self._proxy("8.8.8.8", prefix="x!u@h.example")[1], [])

    def test_proxy_check_is_off_by_default(self):
        self.assertEqual(self._proxy("8.8.8.8", enabled=False)[1], [])


    def _limited_invite(self, users, modes):
        for value, new in ((CFG.acceptInvites, True), (CFG.operChannel, "#opers"),
                           (CFG.inviteRegisteredOnly, True), (CFG.inviteMinUsers, 51),
                           (conf.supybot.protocols.irc.queuing.rateLimit.join, 0)):
            self.addCleanup(value.setValue, value())
            value.setValue(new)
        asked = self._invite("#big")
        self.assertIn(("#big",), [m.args for m in asked if m.command == "LIST"])
        self._numeric("322", "#big", str(users), "[+%s] topic" % modes)
        self._numeric("323", "End of /LIST")
        out = []
        while (m := self.irc.takeMsg()) is not None:
            out.append(m)
        return out

    def test_invite_to_a_big_registered_channel_is_accepted(self):
        done = self._limited_invite(51, "nrt")
        self.assertIn(("#big",), [m.args for m in done if m.command == "JOIN"])

    def test_invite_refused_when_too_small_or_unregistered(self):
        done = self._limited_invite(50, "nt")
        self.assertNotIn("JOIN", [m.command for m in done])
        self.assertIn("it is not registered and it has 50 users and needs 51",
                      self._said(done))

    def _admin_invite(self, channel):
        for value, new in ((CFG.acceptInvites, True), (CFG.operChannel, "#opers"),
                           (CFG.inviteRegisteredOnly, True), (CFG.inviteMinUsers, 51),
                           (conf.supybot.protocols.irc.queuing.rateLimit.join, 0)):
            self.addCleanup(value.setValue, value())
            value.setValue(new)
        self.irc.feedMsg(ircmsgs.IrcMsg(command="INVITE", args=(self.nick, channel),
                                        prefix="adm!a@admin.example"))
        out = []
        while (m := self.irc.takeMsg()) is not None:
            out.append(m)
        return out

    def _listed(self, channel, users, modes):
        self._numeric("322", channel, str(users), "[+%s] topic" % modes)
        self._numeric("323", "End of /LIST")
        out = []
        while (m := self.irc.takeMsg()) is not None:
            out.append(m)
        return out

    def test_admin_invite_to_an_unregistered_channel_is_refused(self):
        sent = self._admin_invite("#small")
        self.assertNotIn("JOIN", [m.command for m in sent])
        done = self._listed("#small", 80, "nt")
        self.assertNotIn("JOIN", [m.command for m in done])
        self.assertNotIn("NOTICE", [m.command for m in done])
        self.assertEqual({m.args[0] for m in done if m.command == "PRIVMSG"},
                         {"#opers"})  # the inviter hears nothing
        self.assertIn("it is not registered", self._said(done))
        self.assertIn("Last invite before this: none", self._said(done))

    def test_admin_invite_needs_no_users_and_a_kick_is_final(self):
        self._admin_invite("#small")
        done = self._listed("#small", 5, "nrt")
        self.assertIn(("#small",), [m.args for m in done if m.command == "JOIN"])
        channels = conf.supybot.networks.get(self.irc.network).channels()
        self.assertIn("#small", channels)
        self.assertEqual(self._samode_after_join("#small"),
                         [("SAMODE", "#small", "+o", self.nick)])
        self._plugin.do376(self.irc, None)  # a reconnect must not make it home
        self.assertNotIn("#small", self._plugin._home[self.irc.network])
        self.irc.feedMsg(ircmsgs.IrcMsg(command="KICK", args=("#small", self.nick),
                                        prefix="adm!a@admin.example"))
        self.assertNotIn("#small", channels)

    def test_admin_invite_back_to_a_home_channel_joins_at_once(self):
        self._plugin._home[self.irc.network] = {"#homechan"}
        sent = self._admin_invite("#HomeChan")
        self.assertIn(("#HomeChan",), [m.args for m in sent if m.command == "JOIN"])
        self.assertNotIn("LIST", [m.command for m in sent])
        self.assertTrue(CFG.selfOp.getSpecific(self.irc.network, "#HomeChan")())

SPAM = "spam!u@bad.example"


class Harness:
    """Shared by the test cases below: a fake clock, settings that are put
    back, and fake server replies."""

    def setUp(self):
        super().setUp()
        self._plugin = self.irc.getCallback("OperGuard")
        self._clock = 1000.0
        self._plugin._now = lambda: self._clock
        self._db = conf.supybot.directories.data.dirize("OperGuard.db")
        self._plugin._history.close()
        if os.path.exists(self._db):
            os.remove(self._db)
        self._plugin._history = history.History(self._db)
        self._saved = []
        self._set(networks=[self.irc.network], watch=True, operChannel="#opers")
        self._drain()

    def tearDown(self):
        for value, old in reversed(self._saved):
            value.setValue(old)
        super().tearDown()

    def _set(self, **values):
        for name, new in values.items():
            value = CFG.get(name)
            self._saved.append((value, value()))
            value.setValue(new)

    def _drain(self):
        out = []
        while (m := self.irc.takeMsg()) is not None:
            if m.command in NOTICED:
                out.append(m)
        return out

    def _say(self, text, prefix=SPAM, channel=None, tags=None):
        msg = ircmsgs.privmsg(channel or self.channel, text, prefix=prefix)
        msg.server_tags.update(tags or {})
        self.irc.feedMsg(msg)
        return self._drain()

    def _join(self, prefix, *extended, channel=None):
        self.irc.feedMsg(ircmsgs.IrcMsg(
            command="JOIN", args=(channel or self.channel,) + extended, prefix=prefix))
        return self._drain()

    def _part(self, prefix, channel=None):
        self.irc.feedMsg(ircmsgs.part(channel or self.channel, prefix=prefix))
        return self._drain()

    def _numeric(self, number, *args):
        self.irc.feedMsg(ircmsgs.IrcMsg(command=number, args=(self.nick,) + args,
                                        prefix="irc.example"))

    def _answer(self, nick, ip="192.0.2.70", channels=None, oper=False, registered=False):
        self._numeric("311", nick, "u", "bad.example", "*", "real")
        if oper:
            self._numeric("313", nick, "is an IRC Operator")
        if registered:
            self._numeric("307", nick, "is identified for this nick")
        if channels:
            self._numeric("319", nick, channels)
        self._numeric("378", nick, f"is connecting from *@bad.example {ip}")
        self._numeric("318", nick, "End of /WHOIS list.")
        return self._drain()

    def _asked(self, msgs):
        return sorted(m.args[0] for m in msgs if m.command == "WHOIS")

    def _bans(self, msgs):
        return [m.args for m in msgs if m.command == "GZLINE"]

    def _fires(self, steps, who=("spam",)):
        """Every step but the last is quiet; the last one asks about `who`."""
        for step in steps[:-1]:
            self.assertEqual(self._asked(step()), [])
        self.assertEqual(self._asked(steps[-1]()), sorted(who))

    def _lines(self, *texts, **kw):
        return [lambda t=t: self._say(t, **kw) for t in texts]



class AttackTestCase(Harness, ChannelPluginTestCase):
    """Joining a channel on my own when it suddenly fills up."""

    plugins = ("OperGuard",)

    def setUp(self):
        super().setUp()
        self._set(attackJoin=True, attackUsers=15, attackSeconds=30,
                  attackLeaveAfter=600)
        join = conf.supybot.protocols.irc.queuing.rateLimit.join
        self.addCleanup(join.setValue, join())
        join.setValue(0)
        self._plugin.do376(self.irc, None)
        self._clock += 200  # past the warm-up after connecting
        self._all()

    def _all(self):
        out = []
        while (m := self.irc.takeMsg()) is not None:
            out.append(m)
        return out

    def _census(self, after=10, **channels):
        """One round: the bot asks for the channel list and gets this one."""
        self._clock += after
        self._plugin._census(self.irc)
        sent = self._all()
        if not [m for m in sent if m.command == "LIST"]:
            return sent
        for name, users in channels.items():
            self._numeric("322", "#" + name, str(users), "[+nt] topic")
        self._numeric("323", "End of /LIST")
        return sent + self._all()

    def _joined_it(self, msgs):
        return ("#raid",) in [m.args for m in msgs if m.command == "JOIN"]

    def _attack(self):
        self._census(raid=3)
        return self._census(raid=20)

    def test_a_sudden_crowd_makes_me_join_once(self):
        self._census(raid=3)
        self.assertFalse(self._joined_it(self._census(raid=17)))  # 14 new
        done = self._census(raid=18)  # 15 new within 30 s
        self.assertTrue(self._joined_it(done))
        self.assertIn("#raid", " ".join(m.args[1] for m in done if m.command == "PRIVMSG"))
        self.assertFalse(self._joined_it(self._census(raid=40)))

    def test_a_new_channel_that_fills_at_once_counts(self):
        self._census(calm=5)
        self.assertTrue(self._joined_it(self._census(calm=5, raid=16)))

    def test_slow_growth_is_not_an_attack(self):
        for users in (3, 8, 13, 18, 23, 28):
            self.assertFalse(self._joined_it(self._census(after=15, raid=users)))

    def test_nothing_right_after_connecting(self):
        self._plugin.do376(self.irc, None)
        self.assertFalse(self._joined_it(self._attack()))

    def test_off_by_default(self):
        self._set(attackJoin=False)
        self.assertNotIn("LIST", [m.command for m in self._attack()])

    def test_op_one_short_greeting_and_a_kick_keeps_me_out(self):
        self._attack()
        self.irc.feedMsg(ircmsgs.join("#raid", prefix=self.prefix))
        done = self._all()
        self.assertIn(("#raid", "+o", self.nick),
                      [m.args for m in done if m.command == "SAMODE"])
        said = [m.args[1] for m in done if m.command == "PRIVMSG" and m.args[0] == "#raid"]
        self.assertEqual(len(said), 1)
        self.irc.feedMsg(ircmsgs.IrcMsg(command="KICK", args=("#raid", self.nick),
                                        prefix="op!o@host.example"))
        self._all()
        self._census(after=60, raid=3)
        self.assertFalse(self._joined_it(self._census(raid=30)))
        self._plugin.do376(self.irc, None)  # a restart changes nothing
        self._census(after=10 ** 7, raid=3)
        self.assertFalse(self._joined_it(self._census(raid=30)))

    def test_an_invite_lets_me_back_in_after_a_kick(self):
        self.irc.feedMsg(ircmsgs.IrcMsg(command="KICK", args=("#Raid", self.nick),
                                        prefix="op!o@host.example"))
        self._census(raid=3)
        self.assertFalse(self._joined_it(self._census(raid=30)))
        self._set(acceptInvites=True, inviteRegisteredOnly=False, inviteMinUsers=0)
        self.irc.feedMsg(ircmsgs.IrcMsg(command="INVITE", args=(self.nick, "#Raid"),
                                        prefix="adm!a@admin.example"))
        self._all()
        self.assertFalse(CFG.unwanted.getSpecific(self.irc.network, "#raid")())

    def test_i_leave_when_it_has_been_quiet(self):
        self._attack()
        self.irc.feedMsg(ircmsgs.join("#raid", prefix=self.prefix))
        self._all()
        self.assertNotIn("PART", [m.command for m in self._census(after=300, raid=20)])
        done = self._census(after=301, raid=20)
        self.assertIn("#raid", [m.args[0] for m in done if m.command == "PART"])

    def test_an_invite_waiting_for_its_list_is_not_answered_by_mine(self):
        self._set(acceptInvites=True, inviteRegisteredOnly=True)
        self._plugin._census(self.irc)
        self.irc.feedMsg(ircmsgs.IrcMsg(command="INVITE", args=(self.nick, "#mine"),
                                        prefix="adm!a@admin.example"))
        self._all()
        self._numeric("323", "End of /LIST")  # the census ends first
        self.assertEqual([m for m in self._all() if m.command == "NOTICE"], [])
        self._numeric("322", "#mine", "9", "[+nrt] topic")
        self._numeric("323", "End of /LIST")
        self.assertIn(("#mine",), [m.args for m in self._all() if m.command == "JOIN"])


class InviteLimitTestCase(Harness, ChannelPluginTestCase):
    """One invite per user per week, explained to the opers only."""

    plugins = ("OperGuard",)

    def setUp(self):
        super().setUp()
        self._set(acceptInvites=True, inviteRegisteredOnly=False,
                  inviteMinUsers=0, inviteDays=7, operChannel="#opers")
        join = conf.supybot.protocols.irc.queuing.rateLimit.join
        self.addCleanup(join.setValue, join())
        join.setValue(0)

    def _ask(self, channel, host="one.example", nick="guest", account=None, after=60):
        self._clock += after
        msg = ircmsgs.IrcMsg(command="INVITE", args=(self.nick, channel),
                             prefix="%s!u@%s__no_testcap__" % (nick, host))
        if account:
            msg.server_tags["account"] = account
        self.irc.feedMsg(msg)
        out = []
        while (m := self.irc.takeMsg()) is not None:
            out.append(m)
        return out

    def _joined_it(self, msgs):
        return "JOIN" in [m.command for m in msgs]

    def test_a_second_invite_within_a_week_only_tells_the_opers(self):
        self.assertTrue(self._joined_it(self._ask("#one")))
        done = self._ask("#two")
        self.assertFalse(self._joined_it(done))
        self.assertEqual([(m.command, m.args[0]) for m in done], [("PRIVMSG", "#opers")])
        self.assertIn("one invite in 7 days", done[0].args[1])
        self.assertIn("Last invite for #two before this: none", done[0].args[1])
        self.assertTrue(self._joined_it(self._ask("#two", after=7 * 86400)))

    def test_a_new_nick_or_host_does_not_get_round_it(self):
        self._ask("#one", account="guest")
        self.assertFalse(self._joined_it(self._ask("#two", nick="other")))
        self.assertFalse(self._joined_it(
            self._ask("#three", host="two.example", account="guest")))

    def test_the_opers_see_when_the_channel_was_last_invited(self):
        self._ask("#one")
        self._ask("#two", host="two.example")
        done = self._ask("#one", host="two.example")
        self.assertRegex(done[0].args[1], r"before this: \d{4}-\d\d-\d\d \d\d:\d\d")

    def test_a_flood_of_invites_is_reported_once_an_hour(self):
        self._ask("#one")
        self.assertEqual(len(self._ask("#two", after=1)), 1)
        self.assertEqual(self._ask("#three", after=1), [])
        self.assertEqual(len(self._ask("#four", after=3600)), 1)

    def test_bot_admins_are_not_limited(self):
        for channel in ("#one", "#two"):
            self._clock += 60
            self.irc.feedMsg(ircmsgs.IrcMsg(command="INVITE", args=(self.nick, channel),
                                            prefix="adm!a@admin.example"))
            out = []
            while (m := self.irc.takeMsg()) is not None:
                out.append(m)
            self.assertTrue(self._joined_it(out))


class DetectorTestCase(Harness, ChannelPluginTestCase):
    plugins = ("OperGuard",)

    # ---- message detectors: permit 2, so the third one fires ----

    def test_flood(self):
        self._set(floodPermit=2)
        self._fires(self._lines("a", "b", "c"))
        done = self._answer("spam")
        self.assertEqual(self._bans(done),
                         [("*@192.0.2.70", "1h", f"flood in {self.channel}")])
        self.assertEqual(
            [m.args for m in done if m.command == "PRIVMSG"],
            [("#opers", "GZLINE *@192.0.2.70 for 1h: spam!u@bad.example, "
                        f"flood in {self.channel}")])

    def test_flood_window_expires(self):
        self._set(floodPermit=2, floodSeconds=10)
        self._say("a")
        self._say("b")
        self._clock += 11
        self.assertEqual(self._asked(self._say("c")), [])

    def test_slow_flood(self):
        self._set(slowFloodPermit=2, slowFloodSeconds=100)
        steps = self._lines("a", "b", "c")

        def later(step):
            self._clock += 40
            return step()
        self._fires([lambda s=s: later(s) for s in steps])

    def test_repeat(self):
        self._set(repeatPermit=2)
        self.assertEqual(self._asked(self._say("buy cheap things now")), [])
        self.assertEqual(self._asked(self._say("something else entirely")), [])
        self._fires(self._lines("buy cheap things now!", "BUY cheap things now"))

    def test_short_lines_never_repeat(self):
        self._set(repeatPermit=0)
        self.assertEqual(self._asked(self._say("lol")), [])

    def test_slow_repeat(self):
        self._set(slowRepeatPermit=2, slowRepeatSeconds=600)
        for _ in range(2):
            self.assertEqual(self._asked(self._say("visit my channel")), [])
            self._clock += 200
        self.assertEqual(self._asked(self._say("visit my channel")), ["spam"])

    def test_mass_repeat_bans_every_sender(self):
        self._set(massRepeatPermit=2)
        self._fires([lambda n=n: self._say("join the other network",
                                           prefix=f"bot{n}!u@h{n}.example")
                     for n in range(3)], who=("bot0", "bot1", "bot2"))

    def test_mass_repeat_counts_users_not_lines(self):
        self._set(massRepeatPermit=2)
        for n in (1, 1, 1, 2):
            self.assertEqual(self._asked(self._say("same words here",
                                                   prefix=f"a{n}!u@h.example")), [])

    def test_same_line_in_many_channels(self):
        self._set(spreadPermit=2)
        self._join(self.prefix, channel="#b")
        self._join(self.prefix, channel="#c")
        self._fires([lambda c=c: self._say("free nitro at evil.example", channel=c)
                     for c in (self.channel, "#b", "#c")])

    def test_one_channel_is_not_many(self):
        self._set(spreadPermit=1)
        for _ in range(4):
            self.assertEqual(self._asked(self._say("free nitro at evil.example")), [])

    def test_caps(self):
        self._set(capsPermit=2)
        self.assertEqual(self._asked(self._say("this line is quite calm")), [])
        self.assertEqual(self._asked(self._say("OK YES")), [])
        self._fires(self._lines("LOOK AT THIS NOW", "READ THIS RIGHT NOW",
                                "COME AND SEE IT"))

    def test_highlight(self):
        self._set(highlightPermit=1, highlightNicks=3)
        for nick in ("ann", "bob", "cat"):
            self._join(f"{nick}!u@{nick}.example")
        self.assertEqual(self._asked(self._say("ann bob hello")), [])
        self._fires(self._lines("ann, bob: cat hi", "cat bob ann"))

    def test_ctcp_and_notice(self):
        self._set(ctcpPermit=1, noticePermit=1, floodPermit=0)
        self._fires(self._lines("\x01VERSION\x01", "\x01PING 1\x01"))

        def notice():
            self.irc.feedMsg(ircmsgs.notice(self.channel, "hello all",
                                            prefix="n!u@n.example"))
            return self._drain()
        self._fires([notice, notice], who=("n",))

    def test_action_is_text_not_ctcp(self):
        self._set(ctcpPermit=0)
        self.assertEqual(self._asked(self._say("\x01ACTION waves\x01")), [])

    def test_lethal(self):
        self._set(lethalPermit=0, lethalPatterns=["evil.example/join"])
        self.assertEqual(self._asked(self._say("evil.example is bad")), [])
        self.assertEqual(self._asked(self._say("go to EVIL.example/JOIN")), ["spam"])

    # ---- join detectors ----

    def test_cycle(self):
        self._set(cyclePermit=2)

        def round_():
            done = self._join(SPAM)
            self._part(SPAM)
            return done
        self._fires([round_, round_, lambda: self._join(SPAM)])

    def test_nick_change(self):
        self._set(nickChangePermit=2)
        self._join("n0!u@bad.example")

        def rename(old, new):
            self.irc.feedMsg(ircmsgs.IrcMsg(command="NICK", args=(new,),
                                            prefix=f"{old}!u@bad.example"))
            return self._drain()
        self._fires([lambda i=i: rename(f"n{i}", f"n{i + 1}") for i in range(3)],
                    who=("n3",))

    def test_join_say_leave(self):
        self._set(joinSayLeavePermit=1)

        def round_():
            self._join(SPAM)
            self._say("check my site")
            return self._part(SPAM)
        self._fires([round_, round_])

    def test_join_say_leave_needs_speech_and_haste(self):
        self._set(joinSayLeavePermit=0, joinSayLeaveStay=30)
        self._join(SPAM)
        self.assertEqual(self._asked(self._part(SPAM)), [])
        self._join(SPAM)
        self._say("hi")
        self._clock += 31
        self.assertEqual(self._asked(self._part(SPAM)), [])

    def test_join_say_quit_is_seen_but_cannot_be_banned(self):
        # known limit: after a QUIT the server has no address to give
        self._set(joinSayLeavePermit=0)
        self._join(SPAM)
        self._say("bye all")
        self.irc.feedMsg(ircmsgs.quit("x", prefix=SPAM))
        self.assertEqual(self._asked(self._drain()), ["spam"])
        self._numeric("401", "spam", "No such nick/channel")
        self.assertEqual(self._bans(self._drain()), [])

    def test_similar_nicks(self):
        self._set(similarNickPermit=2)
        self.assertEqual(self._asked(self._join("zed!u@z.example")), [])
        self._fires([lambda n=n: self._join(f"spambot{n}!u@h{n}.example")
                     for n in (1, 2, 3)], who=("spambot1", "spambot2", "spambot3"))

    def test_similar_hosts(self):
        self._set(similarHostPermit=2)
        self._fires([lambda n=n: self._join(f"{n}!u@same.example")
                     for n in ("ann", "bob", "cat")], who=("ann", "bob", "cat"))

    def test_similar_real_names(self):
        self._set(similarNamePermit=2)
        self._fires([lambda n=n: self._join(f"{n}!u@{n}.example", "*", "best pills 24")
                     for n in ("ann", "bob", "cat")], who=("ann", "bob", "cat"))

    # ---- off, watched, exempt ----

    def test_an_exempt_flooder_is_reported_to_the_opers_once(self):
        self._set(floodPermit=0, operChannel="#opers")
        was = CFG.exempt()
        self.addCleanup(CFG.exempt.setValue, was)
        CFG.exempt.setValue(["192.0.2.0/24"])
        done = []
        for nick in ("ann", "bob"):
            self._say("hi", prefix=nick + "!u@bad.example")
            done += self._answer(nick)
        self.assertEqual(self._bans(done), [])
        told = [m.args[1] for m in done if m.command == "PRIVMSG"]
        self.assertEqual(len(told), 1)
        self.assertEqual({m.args[0] for m in done if m.command == "PRIVMSG"}, {"#opers"})
        self.assertIn("ann", told[0])
        self.assertIn("192.0.2.70 is on the exempt list", told[0])
        rows = self.irc.getCallback("OperGuard")._history.events(
            self.irc.network, self.channel.lower(), 10)
        self.assertIn("exempt list", rows[-1]["text"])

    def test_every_detector_is_off_by_default(self):
        for n in range(30):
            self.assertEqual(self._asked(self._join(f"bot{n}!u@same.example", "*", "x")), [])
            self.assertEqual(self._asked(self._say("SAME SPAM LINE HERE",
                                                   prefix=f"bot{n}!u@same.example")), [])

    def test_unwatched_channel_and_per_channel_switch(self):
        self._set(watch=False, floodPermit=0)
        self.assertEqual(self._asked(self._say("a")), [])
        CFG.watch.get("#loud").setValue(True)
        try:
            self._join(self.prefix, channel="#loud")
            self.assertEqual(self._asked(self._say("a")), [])
            self.assertEqual(self._asked(self._say("a", channel="#loud")), ["spam"])
        finally:
            CFG.watch.unregister("#loud")

    def _mode(self, mode, nick):
        self.irc.feedMsg(ircmsgs.IrcMsg(command="MODE", args=(self.channel, mode, nick),
                                        prefix="ChanServ!s@services.example"))

    def test_ops_and_halfops_are_never_judged(self):
        self._set(floodPermit=0)
        for mode in ("+o", "+h"):
            self._join(SPAM)
            self._mode(mode, "spam")
            self.assertEqual(self._asked(self._say("a")), [], mode)
            self._part(SPAM)

    def test_owner_and_admin_are_never_banned(self):
        self._set(floodPermit=0)
        for prefix in ("~", "&", "@", "%", "~@"):
            self.assertEqual(self._asked(self._say("a")), ["spam"])
            done = self._answer("spam", channels=f"#x {prefix}{self.channel}")
            self.assertEqual(self._bans(done), [], prefix)

    def test_owner_from_names_is_skipped(self):
        self._set(floodPermit=0)
        self.irc.state.supported["PREFIX"] = dict(zip("qaohv", "~&@%+"))
        self.irc.feedMsg(ircmsgs.IrcMsg(
            command="353", args=(self.nick, "=", self.channel, "~spam &other"),
            prefix="irc.example"))
        self.assertEqual(self._asked(self._say("a")), [])
        self.assertEqual(self._asked(self._say("a", prefix="other!u@o.example")), [])

    def test_voiced_and_registered_are_skippable(self):
        self._set(floodPermit=0)
        self._join("v!u@v.example")
        self._mode("+v", "v")
        self.assertEqual(self._asked(self._say("a", prefix="v!u@v.example")), [])
        self.assertEqual(self._asked(self._say("a", tags={"account": "regular"})), [])
        self._set(exemptVoiced=False, exemptRegistered=False)
        self.assertEqual(self._asked(self._say("a", prefix="v!u@v.example")), ["v"])
        self.assertEqual(self._asked(self._say("a", tags={"account": "regular"})), ["spam"])

    def test_voiced_and_registered_found_by_whois(self):
        self._set(floodPermit=0)
        self._say("a")
        self.assertEqual(self._bans(self._answer("spam", channels=f"+{self.channel}")), [])
        self._say("a")
        self.assertEqual(self._bans(self._answer("spam", registered=True)), [])

    def test_operators_services_bot_and_exempt_ips(self):
        self._set(floodPermit=0, exempt=["192.0.2.70"])
        self._say("a")
        self.assertEqual(self._bans(self._answer("spam", oper=True)), [])
        self._say("a")
        self.assertEqual(self._bans(self._answer("spam")), [])
        self.assertEqual(self._asked(self._say("a", prefix=self.prefix)), [])

    def test_one_whois_and_one_ban_for_a_continuing_flood(self):
        self._set(floodPermit=0)
        self.assertEqual(self._asked(self._say("a")), ["spam"])
        self.assertEqual(self._asked(self._say("b")), [])
        self.assertEqual(len(self._bans(self._answer("spam"))), 1)
        self._say("c")
        self.assertEqual(self._answer("spam"), [])

    def test_unanswered_whois_does_not_block_the_nick(self):
        self._set(floodPermit=0)
        self._say("a")
        self._clock += 21
        self.assertEqual(self._asked(self._say("b")), ["spam"])

    # ---- defence mode ----

    def test_defence_lowers_permits_for_a_while(self):
        self._set(floodPermit=2, defencePermit=1, defenceDuration=600)
        for nick in ("a", "b"):
            for _ in range(2):
                self._say("x", prefix=f"{nick}!u@{nick}.example")
            done = self._say("x", prefix=f"{nick}!u@{nick}.example")
        self.assertIn("defence mode",
                      " ".join(m.args[1] for m in done if m.command == "PRIVMSG"))
        self.assertEqual([m.command for m in done if m.command == "SAMODE"], [])
        self._fires(self._lines("x", "x", prefix="c!u@c.example"), who=("c",))
        self._clock += 601
        self.assertEqual(self._asked(self._say("x", prefix="d!u@d.example")), [])
        self.assertEqual(self._asked(self._say("x", prefix="d!u@d.example")), [])

    # ---- lifting by nick, missing nick ----

    def _oper(self, command):
        self._say(command, prefix=OPER, channel=self.nick)
        self._numeric("311", "boss", "admin", "staff.example", "*", "r")
        self._numeric("313", "boss", "is an IRC Operator")
        self._numeric("318", "boss", "End of /WHOIS list.")
        return self._drain()

    def test_unban_by_nick(self):
        self._set(floodPermit=0)
        for command in ("operunban", "unoperban"):
            self._clock += 61
            self._say("a")
            self._answer("spam")
            self.assertEqual(self._bans(self._oper(f"{command} SPAM")),
                             [("-*@192.0.2.70",)])
            self.assertEqual(self._bans(self._oper(f"{command} spam")), [])

    def test_offline_nick_gets_one_reply(self):
        for numbers in (("402",), ("401",), ("401", "318")):
            self._say("operban ghost", prefix=OPER, channel=self.nick)
            self._numeric("311", "boss", "admin", "staff.example", "*", "r")
            self._numeric("313", "boss", "is an IRC Operator")
            self._numeric("318", "boss", "End of /WHOIS list.")
            self.assertEqual(self._asked(self._drain()), ["ghost"])
            for number in numbers:
                self._numeric(number, "ghost", "No such nick/server")
            said = [m.args[1] for m in self._drain() if m.command == "PRIVMSG"]
            self.assertEqual(said, ["boss: not done, no such nick."], numbers)

    def test_ip_replies_stay_out_of_other_channels(self):
        for where, to in ((self.channel, "boss"), ("#opers", "#opers")):
            if where == "#opers":
                self._join(self.prefix, channel="#opers")
            self._say(f"{self.nick}: unoperban 192.0.2.9", prefix=OPER, channel=where)
            self._numeric("311", "boss", "admin", "staff.example", "*", "r")
            self._numeric("313", "boss", "is an IRC Operator")
            self._numeric("318", "boss", "End of /WHOIS list.")
            said = [m.args for m in self._drain() if m.command == "PRIVMSG"]
            self.assertEqual([a[0] for a in said], [to])


class HistoryTestCase(Harness, ChannelPluginTestCase):
    plugins = ("OperGuard",)

    def _as_boss(self, command, channel=None):
        """Issue command as an operator; what the bot then sends."""
        where = channel or self.nick
        self._say(command if where == self.nick else f"{self.nick}: {command}",
                  prefix=OPER, channel=where)
        self._numeric("311", "boss", "admin", "staff.example", "*", "r")
        self._numeric("313", "boss", "is an IRC Operator")
        self._numeric("318", "boss", "End of /WHOIS list.")
        return self._drain()

    def _replies(self, command, channel=None):
        return [m.args[1] for m in self._as_boss(command, channel) if m.command == "PRIVMSG"]

    def _ban(self, nick, ip, command="operban", text="1h spam wave"):
        self._as_boss(f"{command} {nick} {text}")
        return self._answer(nick, ip=ip)

    def _rows(self):
        return self._plugin._history.db.execute(
            "SELECT * FROM entries ORDER BY id").fetchall()

    def test_every_action_is_recorded(self):
        self._ban("ann", "192.0.2.1")
        self._ban("bob", "192.0.2.2", "opershun")
        self._ban("cat", "192.0.2.3", "operkill", "rude")
        self._set(floodPermit=0)
        self._say("a")
        self._answer("spam", ip="192.0.2.4")
        self.assertEqual(
            [(r["id"], r["type"], r["mask"], r["nick"], r["by"], r["time"]) for r in self._rows()],
            [(1, "GZLINE", "*@192.0.2.1", "ann", "boss", 1000.0),
             (2, "SHUN", "*@192.0.2.2", "bob", "boss", 1000.0),
             (3, "KILL", "*@192.0.2.3", "cat", "boss", 1000.0),
             (4, "GZLINE", "*@192.0.2.4", "spam", "flood", 1000.0)])
        self.assertEqual(self._rows()[0]["expires"], 4600.0)
        self.assertEqual(self._rows()[3]["channel"], self.channel)
        # a killed user is not an active entry
        self.assertEqual([r["id"] for r in self._plugin._history.active(self.irc.network)],
                         [4, 2, 1])

    def test_survives_a_restart(self):
        self._ban("ann", "192.0.2.1")
        self._plugin._history.close()
        self._plugin._history = history.History(self._db)
        self.assertEqual(self._bans(self._as_boss("operunban ann")), [("-*@192.0.2.1",)])
        self.assertEqual(self._rows()[0]["lifted_by"], "boss")
        self.assertEqual(self._rows()[0]["lifted_at"], 1000.0)

    def test_list_search_show_note(self):
        self._ban("ann", "192.0.2.1")
        self._ban("bob", "192.0.2.2", text="1h 100% flood")
        listed = self._replies("operlist")
        self.assertEqual(len(listed), 2)
        self.assertIn("#2 GZLINE *@192.0.2.2 bob by boss", listed[0])
        self.assertIn("60 min left", listed[0])
        for text, found in (("ANN", "#1"), ("192.0.2.2", "#2"), ("100%", "#2")):
            said = self._replies(f"opersearch {text}")
            self.assertEqual(len(said), 1, text)
            self.assertIn(found, said[0])
        self.assertEqual(self._replies("opersearch _"), ["boss: nothing found."])
        self.assertEqual(self._replies("opernote 1 seen before"), ["boss: noted on #1."])
        shown = self._replies("opershow 1")
        self.assertIn("#1 GZLINE", shown[0])
        self.assertEqual(shown[1], "boss: note by boss: seen before")
        self.assertEqual(self._replies("opershow 99"), ["boss: no entry #99."])

    def test_long_list_is_cut(self):
        for n in range(1, 8):
            self._ban(f"u{n}", f"192.0.2.{n}")
        said = self._replies("operlist")
        self.assertEqual(len(said), 6)
        self.assertIn("2 more", said[-1])

    def test_change_expiry_and_lift(self):
        self._ban("ann", "192.0.2.1", "opershun")
        done = self._as_boss("operexpire 1 2d")
        self.assertEqual([m.args for m in done if m.command == "SHUN"],
                         [("-*@192.0.2.1",),
                          ("*@192.0.2.1", "2d", "spam wave (by boss)")])
        self.assertEqual(self._rows()[0]["expires"], 1000.0 + 2 * 86400)
        self.assertEqual(self._bans(self._as_boss("operexpire 1 soon")), [])
        done = self._as_boss("operlift 1")
        self.assertEqual([m.args for m in done if m.command == "SHUN"], [("-*@192.0.2.1",)])
        for command in ("operlift 1", "operexpire 1 1h"):
            done = self._as_boss(command)
            self.assertEqual([m.command for m in done if m.command != "WHOIS"], ["PRIVMSG"])

    def test_expired_entries_and_purge(self):
        self._ban("ann", "192.0.2.1")
        self._clock += 3601
        self.assertEqual(self._replies("operlist"), ["boss: nothing found."])
        self.assertEqual(self._rows()[0]["lifted_by"], "expired")
        self._set(historyKeepDays=-1)
        self._clock += 400 * 86400
        self._replies("operlist")
        self.assertEqual(len(self._rows()), 1)
        self._set(historyKeepDays=30)
        self._ban("bob", "192.0.2.2", text="1h x")
        self.assertEqual([r["nick"] for r in self._rows()], ["bob"])

    def test_active_entries_are_never_purged(self):
        self._set(historyKeepDays=0)
        self._ban("ann", "192.0.2.1", text="7d x")
        self._clock += 86400
        self.assertEqual(len(self._replies("operlist")), 1)

    def test_non_oper_sees_nothing(self):
        self._ban("ann", "192.0.2.1")
        for command in ("operlist", "opersearch ann", "opershow 1", "opernote 1 x",
                        "operexpire 1 1d", "operlift 1"):
            self._say(command, prefix=OPER, channel=self.nick)
            self._numeric("311", "boss", "admin", "staff.example", "*", "r")
            self._numeric("318", "boss", "End of /WHOIS list.")
            done = self._drain()
            self.assertEqual([m.args[1] for m in done],
                             ["boss: only IRC operators can use this."], command)
        self.assertEqual(self._plugin._history.notes(1), [])

    def test_addresses_only_in_private_or_the_oper_channel(self):
        self._ban("ann", "192.0.2.1")
        for command in ("operlist", "opershow 1", "opersearch ann"):
            done = self._as_boss(command, channel=self.channel)
            self.assertEqual({m.args[0] for m in done if "192.0.2.1" in str(m)},
                             {"boss"}, command)
        self._join(self.prefix, channel="#opers")
        done = self._as_boss("operlist", channel="#opers")
        self.assertEqual({m.args[0] for m in done if "192.0.2.1" in str(m)}, {"#opers"})

    # ---- clones ----

    def _clone(self, nick, ip="192.0.2.80", **kw):
        sent = self._join(f"{nick}!u@c.example")
        if "WHOIS" not in [m.command for m in sent]:
            return []
        return self._bans(self._answer(nick, ip=ip, **kw))

    def test_clones(self):
        self._set(clonePermit=2)
        self.assertEqual(self._clone("a"), [])
        self.assertEqual(self._clone("b"), [])
        self.assertEqual(self._clone("x", ip="192.0.2.81"), [])
        self.assertEqual(self._clone("c"),
                         [("*@192.0.2.80", "1h", f"clones in {self.channel}")])

    def test_clones_off_by_default_and_exempt_not_counted(self):
        for n in "abcd":
            self.assertEqual(self._asked(self._join(f"{n}!u@c.example")), [])
        self._set(clonePermit=0, exempt=["192.0.2.80"])
        self.assertEqual(self._clone("e"), [])
        self.assertEqual(self._plugin._clones, {})
        self.assertEqual(self._clone("f", ip="192.0.2.90", oper=True), [])

    def test_clone_that_left_is_not_counted(self):
        self._set(clonePermit=1)
        self.assertEqual(self._clone("a"), [])
        self._part("a!u@c.example")
        self.assertEqual(self._clone("b"), [])
        self.assertEqual(len(self._clone("c")), 1)

    # ---- bot accounts ----

    def _account(self, name="robot", capability=None):
        user = ircdb.users.newUser()
        user.name = name
        if capability:
            user.addCapability(capability)
        ircdb.users.setUser(user)
        self.addCleanup(lambda: ircdb.users.hasUser(user.id)
                        and ircdb.users.delUser(user.id))
        return user

    def _who(self, prefix):
        try:
            return ircdb.users.getUser(prefix).name
        except KeyError:
            return None

    BOT = "helper!u@anywhere.example__no_testcap__"

    def test_listed_services_account_is_the_bot_account(self):
        self._account()
        self._set(botAccounts=[f"{self.irc.network}/RoboAcct=robot"])
        self._say("hi", prefix=self.BOT, tags={"account": "roboacct"})
        self.assertEqual(self._who(self.BOT), "robot")
        self.assertEqual(ircdb.users.getUser("robot").capabilities, set())
        # the same hostmask, no longer logged in
        self._say("hi", prefix=self.BOT)
        self.assertEqual(self._who(self.BOT), None)

    def test_logout_quit_and_nick_change_end_the_login(self):
        self._account()
        self._set(botAccounts=[f"{self.irc.network}/roboacct=robot"])
        for message in (
                ircmsgs.IrcMsg(command="ACCOUNT", args=("*",), prefix=self.BOT),
                ircmsgs.quit("bye", prefix=self.BOT),
                ircmsgs.IrcMsg(command="NICK", args=("other",), prefix=self.BOT)):
            self._say("hi", prefix=self.BOT, tags={"account": "roboacct"})
            self.assertEqual(self._who(self.BOT), "robot")
            self.irc.feedMsg(message)
            self.assertEqual(self._who(self.BOT), None, message.command)

    def test_never_recognised(self):
        self._account()
        before = ircdb.users.numUsers()
        spoof = "robot!u@anywhere.example__no_testcap__"
        net = self.irc.network
        self._set(botAccounts=[])
        self._say("hi", prefix=spoof, tags={"account": "robot"})
        self.assertEqual(self._who(spoof), None, "nothing is listed")
        self._set(botAccounts=[f"{net}/robot=robot", "othernet/elsewhere=robot",
                               f"{net}/ghost=nosuchaccount"])
        for tags in ({}, {"account": "*"}, {"account": "someoneelse"},
                     {"account": "elsewhere"}, {"account": "ghost"}):
            self._say("hi", prefix=spoof, tags=tags)
            self.assertEqual(self._who(spoof), None, tags)
        self.assertEqual(ircdb.users.numUsers(), before)

    def test_an_owner_is_never_logged_in(self):
        self._account("boss2", capability="owner")
        self._set(botAccounts=[f"{self.irc.network}/roboacct=boss2"])
        self._say("hi", prefix=self.BOT, tags={"account": "roboacct"})
        self.assertEqual(self._who(self.BOT), None)

    def test_listed_bot_is_never_judged(self):
        self._set(floodPermit=0, exemptRegistered=False,
                  botAccounts=[f"{self.irc.network}/roboacct=robot"])
        self.assertEqual(self._asked(self._say("a", tags={"account": "roboacct"})), [])
        self.assertEqual(self._asked(self._say("a", tags={"account": "other"})), ["spam"])

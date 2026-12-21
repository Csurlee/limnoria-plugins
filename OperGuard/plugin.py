"""All raw GLINE/GZLINE/KILL/SHUN messages of this bot are built here."""

import ipaddress
import re
import socket
import time

from supybot import callbacks, conf, ircdb, ircmsgs, ircutils, log, schedule, world
from supybot.commands import optional, wrap

from . import detect, evasion, history

DURATION = re.compile(r"^[1-9]\d{0,3}[mhdw]$")
RANKS = "~&@%"  # owner, admin, op, halfop
SCANS_AT_ONCE = 10
CENSUS_SECONDS = 10  # how often the channel list is read
WARM_UP = 120  # after connecting everyone is still coming back


class OperGuard(callbacks.Plugin):
    """Network bans for IRC operators: operban, unoperban, operunban, operkill,
    opershun and unopershun, their history (operlist, opersearch, opershow,
    opernote, operexpire, operlift), spam and clone detection in watched
    channels, and login of listed bot accounts by their services account."""

    threaded = False

    def __init__(self, irc):
        super().__init__(irc)
        self._now = time.time
        self._whois = {}  # (network, nick) -> {"data": {...}, "waiting": [fn]}
        self._switched = {}  # (network, channel) -> SpamGuard settings I switched on
        self._home = {}  # network -> channels it already had when it connected
        self._recent = {}  # (network, ip) -> time of the last automatic ban
        self._history = history.History(
            conf.supybot.directories.data.dirize("OperGuard.db"))
        self._clones = {}  # (network, channel, nick) -> IP
        self._authed = {}  # (network, hostmask) -> bot account logged in by us
        self._windows = detect.Windows()
        self._present = {}  # (network, channel, nick) -> [join time, spoke]
        self._pending = {}  # (network, nick) -> when we began to punish it
        self._incident = {}  # (network, channel, nick) -> time
        self._defence = {}  # (network, channel) -> until
        self._scanned = {}  # (network, ip) -> time of the last proxy check
        self._scanning = 0
        self._invites = {}  # (network, channel) -> waiting for the channel list
        self._exempt_told = {}  # (network, channel, refusal) -> when the opers heard
        self._too_many = {}  # (network, host) -> when the opers were last told
        self._lists = {}  # network -> [(invite key, or None for mine, time)]
        self._counts = {}  # network -> the channel list being read
        self._history_of = {}  # network -> [(time, {channel: users})]
        self._connected = {}  # network -> time of the end of MOTD
        self._attacked = {}  # (network, channel) -> time of the last incident
        self._stay_out = {}  # (network, channel) -> until
        self._evaded = {}  # (network, ip) -> when the opers last heard of it
        self._filtered = {}  # spamfilter text -> when I last added it
        self._connects_swept = 0
        schedule.addPeriodicEvent(self._census_all, CENSUS_SECONDS,
                                  "OperGuard.census", now=False)

    def _active(self, irc):
        return irc.network in self.registryValue("networks")

    # --- WHOIS, the only source of "is an oper" and of a real IP ---

    def _lookup(self, irc, nick, callback):
        key = (irc.network, ircutils.toLower(nick))
        entry = self._whois.get(key)
        if entry is None or self._now() - entry["at"] > 20:
            entry = self._whois[key] = {"data": {}, "waiting": [], "at": self._now()}
            irc.queueMsg(ircmsgs.whois(nick, nick))
        entry["waiting"].append(callback)

    def _entry(self, irc, msg):
        return self._whois.get((irc.network, ircutils.toLower(msg.args[1])))

    def do307(self, irc, msg):  # registered nick
        entry = self._entry(irc, msg)
        if entry:
            entry["data"]["registered"] = True

    do330 = do307  # logged in as

    def do311(self, irc, msg):
        entry = self._entry(irc, msg)
        if entry:
            entry["data"].update(nick=msg.args[1], user=msg.args[2], host=msg.args[3])

    def do313(self, irc, msg):
        entry = self._entry(irc, msg)
        if entry:
            entry["data"]["oper"] = True

    def do319(self, irc, msg):
        entry = self._entry(irc, msg)
        if entry:
            entry["data"].setdefault("channels", []).extend(msg.args[-1].split())

    def do378(self, irc, msg):
        entry = self._entry(irc, msg)
        if entry:
            entry["data"]["ip"] = msg.args[-1].split()[-1]

    def do318(self, irc, msg):
        entry = self._whois.pop((irc.network, ircutils.toLower(msg.args[1])), None)
        if entry:
            for callback in entry["waiting"]:
                try:
                    callback(entry["data"])
                except Exception:
                    log.exception("OperGuard: after WHOIS of %s", msg.args[1])

    # A nick that is not online: 401, or 402 (the nick is read as a server
    # name), and no 318 need follow.
    do401 = do402 = do318

    # --- guards ---

    def _refusal(self, irc, target):
        """Why this WHOIS result must not be acted on, or None."""
        if not target.get("host"):
            return "no such nick"
        if target.get("oper"):
            return "that is an IRC operator or a service"
        if ircutils.strEqual(target["nick"], irc.nick):
            return "that is me"
        try:
            address = ipaddress.ip_address(target.get("ip", ""))
        except ValueError:
            return "I cannot see that user's IP address (am I opered?)"
        for item in self.registryValue("exempt"):
            if address in ipaddress.ip_network(item, strict=False):
                return "%s is on the exempt list" % address
        return None

    def _channel_prefix(self, target, channel):
        for item in target.get("channels", []):
            name = item.lstrip("~&@%+!?*^")
            if ircutils.strEqual(name, channel):
                return item[:len(item) - len(name)]
        return ""

    # --- sending ---

    def _say(self, irc, to, text):
        irc.queueMsg(ircmsgs.privmsg(to, text))

    def _greeting(self, irc, channel):
        """One line: what I do here, from the detectors that are on."""
        def get(name):
            return self.registryValue(name, channel, irc.network)

        on = []
        if get("watch"):
            for names, what in (
                    (("flood", "cycle", "nickChange"), "floods"),
                    (("repeat", "massRepeat", "spread"), "repeats"),
                    (("caps",), "caps"), (("highlight",), "mass highlights"),
                    (("ctcp", "notice"), "CTCP/notice spam")):
                if any(get(name + "Permit") >= 0 for name in names):
                    on.append(what)
        if not on:
            return "Hi, I'm %s. Kick me and I stay out." % irc.nick
        return ("Hi, I'm %s: %s get a %s network ban. Voice your bots. Ops: "
                "/msg %s unkline <nick>. Kick me and I stay out."
                % (irc.nick, ", ".join(on),
                   self.registryValue("autoBanDuration"), irc.nick))

    def _log(self, irc, channel, text):
        """Remember what happened in a channel, for chanlog."""
        self._history.log(irc.network, ircutils.toLower(channel), text, self._now())

    def _when(self, at):
        return "none" if at is None else time.strftime("%Y-%m-%d %H:%M",
                                                      time.localtime(at))

    def _report(self, irc, text):
        channel = self.registryValue("operChannel")
        if channel:
            self._say(irc, channel, text)

    def _send(self, irc, command, *args):
        """A decision of mine goes out at once: queueMsg would put it behind
        the lookups waiting in the one-message-per-second queue."""
        log.info("OperGuard: %s %s", command, " ".join(args))
        irc.sendMsg(ircmsgs.IrcMsg(command=command, args=args))

    def _swept(self):
        self._history.sweep(self._now(), self.registryValue("historyKeepDays"))
        return self._history

    def _record(self, irc, kind, mask, nick, channel, by, reason, lasts):
        now = self._now()
        self._history.add(irc.network, kind, mask, nick, channel, by, reason,
                          None if lasts is None else now + lasts, now)
        self._swept()

    def _set_ban(self, irc, command, nick, ip, duration, reason, channel, by):
        mask = "*@%s" % ip
        self._send(irc, command, mask, duration, reason)
        if channel:
            self._log(irc, channel, "%s of %s (%s) for %s: %s" % (
                command, nick, ip, duration, reason))
        self._record(irc, command, mask, nick, channel, by, reason,
                     history.seconds(duration))

    def _lift_ban(self, irc, command, mask, by):
        self._send(irc, command, "-" + mask)
        self._history.lift(irc.network, command, mask, by, self._now())
        self._swept()

    # --- the one automatic action ---

    def _punish(self, irc, nick, channel, why, detector=False):
        """GZLINE nick's IP if the guards allow, once per IP per 60 s."""
        pending = (irc.network, ircutils.toLower(nick))
        if self._now() - self._pending.get(pending, 0) < 20:
            return  # already asking about this nick
        self._pending[pending] = self._now()

        def found(target):
            self._pending.pop(pending, None)
            self._act(irc, nick, target, channel, why, detector)

        self._lookup(irc, nick, found)

    def _act(self, irc, nick, target, channel, why, detector):
        refusal = self._refusal(irc, target)
        if not refusal and detector:
            prefix = self._channel_prefix(target, channel)
            if any(c in RANKS for c in prefix):
                refusal = "channel operator"
            elif "+" in prefix and self.registryValue("exemptVoiced", channel, irc.network):
                refusal = "voiced"
            elif target.get("registered") and self.registryValue(
                    "exemptRegistered", channel, irc.network):
                refusal = "logged in to services"
        if refusal:
            log.info("OperGuard: no network ban for %s: %s", nick, refusal)
            if refusal.endswith("exempt list"):
                self._tell_exempt(irc, nick, channel, why, refusal)
            return
        ip = target["ip"]
        key = (irc.network, ip)
        if self._now() - self._recent.get(key, 0) < 60:
            return
        self._recent[key] = self._now()
        duration = self.registryValue("autoBanDuration")
        self._set_ban(irc, "GZLINE", target["nick"], ip, duration,
                      "%s in %s" % (why, channel), channel, why)
        self._report(irc, "GZLINE *@%s for %s: %s!%s@%s, %s in %s" % (
            ip, duration, target["nick"], target["user"], target["host"],
            why, channel))

    def _tell_exempt(self, irc, nick, channel, why, refusal):
        """The opers should see what I let pass; one line per address."""
        key = (irc.network, ircutils.toLower(channel), refusal)
        told = self._exempt_told.get(key)
        if told is not None and self._now() - told < 600:
            return
        self._exempt_told[key] = self._now()
        text = "not banning %s for %s in %s: %s" % (nick, why, channel, refusal)
        self._log(irc, channel, text)
        self._report(irc, text)

    # --- commands ---

    def _as_oper(self, irc, msg, action):
        """Run action(reply) only if the caller is an IRC operator now.

        reply(text, private=True) is for text that holds an IP address: it
        goes to the oper channel if asked there, else to the caller alone."""
        if not self._active(irc):
            return
        to = msg.args[0] if irc.isChannel(msg.args[0]) else msg.nick
        caller = msg.prefix
        in_oper_channel = ircutils.strEqual(to, self.registryValue("operChannel"))

        def reply(text, private=False):
            where = msg.nick if private and not in_oper_channel else to
            self._say(irc, where, "%s: %s" % (msg.nick, text))

        def checked(who):
            same = who.get("host") and caller.split("!", 1)[-1] == "%s@%s" % (
                who["user"], who["host"])
            if not (same and who.get("oper")):
                reply("only IRC operators can use this.")
                return
            action(reply)

        self._lookup(irc, msg.nick, checked)

    def _split(self, text, default):
        words = (text or "").split()
        if words and DURATION.match(words[0]):
            return words[0], " ".join(words[1:])
        return default, " ".join(words)

    def _ban(self, irc, msg, command, nick, text):
        def action(reply):
            duration, reason = self._split(text, "1h")
            reason = "%s (by %s)" % (reason or "no reason given", msg.nick)

            def found(target):
                refusal = self._refusal(irc, target)
                if refusal:
                    reply("not done, %s." % refusal, private=True)
                    return
                self._set_ban(irc, command, target["nick"], target["ip"],
                              duration, reason,
                              msg.args[0] if irc.isChannel(msg.args[0]) else "",
                              msg.nick)
                reply("%s *@%s for %s sent." % (command, target["ip"], duration),
                      private=True)

            self._lookup(irc, nick, found)

        self._as_oper(irc, msg, action)

    def _remove(self, irc, msg, command, what):
        def action(reply):
            try:
                masks = ["*@%s" % ipaddress.ip_address(what)]
            except ValueError:
                masks = []
                if command == "GZLINE" and ircutils.isNick(what, strictRfc=False):
                    masks = sorted({
                        e["mask"] for e in self._swept().active(irc.network)
                        if e["type"] == command and ircutils.strEqual(e["nick"], what)})
            if not masks:
                reply("give a plain IP address%s." % (
                    " or a nick I banned" if command == "GZLINE" else ""))
                return
            for mask in masks:
                self._lift_ban(irc, command, mask, msg.nick)
                reply("removal of %s %s sent." % (command, mask), private=True)

        self._as_oper(irc, msg, action)

    def operban(self, irc, msg, args, nick, text):
        """<nick> [<duration like 30m, 2h, 7d>] [<reason>]

        Bans the nick's IP from the whole network (GZLINE). IRC operators only.
        """
        self._ban(irc, msg, "GZLINE", nick, text)

    operban = wrap(operban, ["somethingWithoutSpaces", optional("text")])

    def opershun(self, irc, msg, args, nick, text):
        """<nick> [<duration>] [<reason>]

        Silences the nick's IP network-wide (SHUN). IRC operators only.
        """
        self._ban(irc, msg, "SHUN", nick, text)

    opershun = wrap(opershun, ["somethingWithoutSpaces", optional("text")])

    def unoperban(self, irc, msg, args, what):
        """<ip|nick>

        Removes a network ban: of an IP, or the one I set for a nick. IRC
        operators only.
        """
        self._remove(irc, msg, "GZLINE", what)

    unoperban = wrap(unoperban, ["somethingWithoutSpaces"])

    def operunban(self, irc, msg, args, what):
        """<nick|ip>

        The same as unoperban. IRC operators only.
        """
        self._remove(irc, msg, "GZLINE", what)

    operunban = wrap(operunban, ["somethingWithoutSpaces"])

    def unopershun(self, irc, msg, args, ip):
        """<ip>

        Removes a shun. IRC operators only.
        """
        self._remove(irc, msg, "SHUN", ip)

    unopershun = wrap(unopershun, ["somethingWithoutSpaces"])

    def unkline(self, irc, msg, args, nick):
        """<nick>

        Lifts an automatic ban the bot set for a user of a channel you are op
        in. Ask in private.
        """
        if not self._active(irc):
            return
        mine = [c for c, state in irc.state.channels.items() if msg.nick in state.ops]
        found = [e for e in self._swept().active(irc.network)
                 if e["type"] == "GZLINE" and ircutils.strEqual(e["nick"], nick)
                 # automatic bans only: an operator's own ban stays
                 and e["reason"] == "%s in %s" % (e["by"], e["channel"])
                 and any(ircutils.strEqual(e["channel"], c) for c in mine)]
        for entry in found:
            self._log(irc, entry["channel"], "ban of %s lifted by %s (unkline)" % (
                nick, msg.nick))
            self._lift_ban(irc, "GZLINE", entry["mask"], msg.nick)
            self._report(irc, "%s lifted the ban on %s from %s" % (
                msg.nick, nick, entry["channel"]))
        self._say(irc, msg.nick, "ban on %s lifted." % nick if found else
                  "I have no ban of %s from a channel you are op in." % nick)

    unkline = wrap(unkline, ["somethingWithoutSpaces"])

    def operkill(self, irc, msg, args, nick, reason):
        """<nick> [<reason>]

        Disconnects a user from the network (KILL). IRC operators only.
        """
        def action(reply):
            def found(target):
                refusal = self._refusal(irc, target)
                if refusal:
                    reply("not done, %s." % refusal, private=True)
                    return
                text = "%s (by %s)" % (reason or "no reason given", msg.nick)
                self._send(irc, "KILL", target["nick"], text)
                self._record(irc, "KILL", "*@%s" % target["ip"], target["nick"],
                             msg.args[0] if irc.isChannel(msg.args[0]) else "",
                             msg.nick, text, 0)
                reply("KILL %s sent." % target["nick"])

            self._lookup(irc, nick, found)

        self._as_oper(irc, msg, action)

    operkill = wrap(operkill, ["somethingWithoutSpaces", optional("text")])

    # --- history ---

    def _describe(self, entry):
        if entry["lifted_at"] is not None:
            state = "ended (%s)" % entry["lifted_by"]
        elif entry["expires"] is None:
            state = "permanent"
        else:
            state = "%d min left" % max(0, (entry["expires"] - self._now()) // 60)
        return "#%d %s %s %s%s by %s, %s, %s: %s" % (
            entry["id"], entry["type"], entry["mask"], entry["nick"],
            " in %s" % entry["channel"] if entry["channel"] else "", entry["by"],
            time.strftime("%Y-%m-%d %H:%M", time.gmtime(entry["time"])), state,
            entry["reason"])

    def _listing(self, reply, entries):
        if not entries:
            reply("nothing found.")
        for entry in entries[:5]:
            reply(self._describe(entry), private=True)
        if len(entries) > 5:
            reply("%d more; narrow it with opersearch." % (len(entries) - 5),
                  private=True)

    def _with_entry(self, irc, msg, ident, action):
        def checked(reply):
            entry = self._swept().get(irc.network, ident)
            if entry is None:
                reply("no entry #%d." % ident)
                return
            action(reply, entry)

        self._as_oper(irc, msg, checked)

    def chanlog(self, irc, msg, args, channel, lines):
        """<#channel> [<lines>]

        What I did in a channel: invites, joins, kicks and bans. 10 lines,
        at most 30. IRC operators only.
        """
        def action(reply):
            found = self._swept().events(
                irc.network, ircutils.toLower(channel), min(lines or 10, 30))
            if not found:
                reply("nothing logged for %s." % channel, private=True)
            for row in found:
                reply("%s %s" % (self._when(row["time"]), row["text"]), private=True)

        self._as_oper(irc, msg, action)

    chanlog = wrap(chanlog, ["channel", optional("positiveInt")])

    def operlist(self, irc, msg, args):
        """takes no arguments

        Lists the active bans and shuns, newest first. IRC operators only.
        """
        self._as_oper(irc, msg, lambda reply: self._listing(
            reply, self._swept().active(irc.network)))

    operlist = wrap(operlist)

    def opersearch(self, irc, msg, args, text):
        """<text>

        Searches all entries by nick, mask or reason. IRC operators only.
        """
        self._as_oper(irc, msg, lambda reply: self._listing(
            reply, self._swept().search(irc.network, text)))

    opersearch = wrap(opersearch, ["text"])

    def opershow(self, irc, msg, args, ident):
        """<id>

        Shows one entry and its notes. IRC operators only.
        """
        def action(reply, entry):
            reply(self._describe(entry), private=True)
            for note in self._history.notes(ident):
                reply("note by %s: %s" % (note["by"], note["text"]), private=True)

        self._with_entry(irc, msg, ident, action)

    opershow = wrap(opershow, ["positiveInt"])

    def opernote(self, irc, msg, args, ident, text):
        """<id> <text>

        Adds a note to an entry. IRC operators only.
        """
        def action(reply, entry):
            self._history.note(ident, msg.nick, text, self._now())
            reply("noted on #%d." % ident)

        self._with_entry(irc, msg, ident, action)

    opernote = wrap(opernote, ["positiveInt", "text"])

    def operexpire(self, irc, msg, args, ident, duration):
        """<id> <duration like 30m, 2h, 7d>

        Lets an active ban or shun run that long from now. IRC operators only.
        """
        def action(reply, entry):
            if entry["lifted_at"] is not None or entry["type"] == "KILL":
                reply("#%d is not active." % ident)
                return
            if not DURATION.match(duration):
                reply("give a duration like 30m, 2h or 7d.")
                return
            # removed first: adding over an existing line may not shorten it
            self._send(irc, entry["type"], "-" + entry["mask"])
            self._send(irc, entry["type"], entry["mask"], duration, entry["reason"])
            self._history.set_expires(ident, self._now() + history.seconds(duration))
            self._history.note(ident, msg.nick, "expiry set to %s from now" % duration,
                               self._now())
            reply("#%d now ends in %s." % (ident, duration))

        self._with_entry(irc, msg, ident, action)

    operexpire = wrap(operexpire, ["positiveInt", "somethingWithoutSpaces"])

    def operlift(self, irc, msg, args, ident):
        """<id>

        Removes an active ban or shun. IRC operators only.
        """
        def action(reply, entry):
            if entry["lifted_at"] is not None or entry["type"] == "KILL":
                reply("#%d is not active." % ident)
                return
            self._lift_ban(irc, entry["type"], entry["mask"], msg.nick)
            reply("removal of #%d sent." % ident)

        self._with_entry(irc, msg, ident, action)

    operlift = wrap(operlift, ["positiveInt"])

    def operaudit(self, irc, msg, args, lines):
        """[<lines>]

        What other operators did, from the server's notices (needs the audit
        setting). 10 lines, at most 30. IRC operators only.
        """
        def action(reply):
            rows = self._swept().audit(irc.network, min(lines or 10, 30))
            if not rows:
                reply("nothing logged.", private=True)
            for row in rows:
                reply("%s %s: %s" % (self._when(row["time"]), row["kind"], row["text"]),
                      private=True)

        self._as_oper(irc, msg, action)

    operaudit = wrap(operaudit, [optional("positiveInt")])

    def operwho(self, irc, msg, args, what):
        """<nick|ip>

        Other nicks, idents and services accounts seen from the same IP or
        its /24 (IPv6: /64), and the bans on those IPs. IRC operators only.
        """
        def action(reply):
            history = self._swept()
            try:
                ip = str(ipaddress.ip_address(what))
            except ValueError:
                mine = history.connects_of(irc.network, what)
                if not mine:
                    reply("never seen %s connect." % what, private=True)
                    return
                ip = mine[0]["ip"]
            rows = history.connects_near(irc.network, ip, evasion.subnet(ip))
            if not rows:
                reply("never seen %s connect." % what, private=True)
                return
            seen = []
            for row in rows:
                who = (row["nick"].lower(), row["user"], row["ip"], row["account"])
                if who not in seen:
                    seen.append(who)
            for nick, user, where, account in seen[:8]:
                reply("%s!%s %s%s" % (nick, user, where,
                                      " account " + account if account else ""),
                      private=True)
            if len(seen) > 8:
                reply("%d more." % (len(seen) - 8), private=True)
            for where in sorted({s[2] for s in seen})[:8]:
                for entry in history.bans_of_ip(irc.network, where):
                    reply("ban #%d %s *@%s%s" % (
                        entry["id"], entry["type"], where,
                        " (ended)" if entry["lifted_at"] is not None else ""),
                          private=True)

        self._as_oper(irc, msg, action)

    operwho = wrap(operwho, ["somethingWithoutSpaces"])

    # --- bot accounts ---

    def _bot_account(self, irc, account):
        """The bot account listed for this services account, or None."""
        if not account or account == "*":
            return None
        for item in self.registryValue("botAccounts"):
            where, _, name = item.partition("=")
            network, _, services = where.partition("/")
            if network == irc.network and ircutils.strEqual(services, account):
                return name or None
        return None

    def _logout(self, key):
        name = self._authed.pop(key, None)
        if name is None:
            return
        try:
            user = ircdb.users.getUser(name)
        except KeyError:
            return
        user.auth = [(when, mask) for when, mask in user.auth if mask != key[1]]
        ircdb.users.invalidateCache(hostmask=key[1])
        ircdb.users.setUser(user, flush=False)

    def _login(self, irc, prefix, account):
        """Log prefix in as the bot account its services account is listed
        for, and out again when it no longer is. Creates no account and no
        capability."""
        key = (irc.network, prefix)
        name = self._bot_account(irc, account)
        if self._authed.get(key) != name:
            self._logout(key)
        if name is None:
            return
        try:
            user = ircdb.users.getUser(name)
        except KeyError:
            log.warning("OperGuard: botAccounts names no such account: %s", name)
            return
        if user._checkCapability("owner"):
            log.warning("OperGuard: %s is an owner, never logged in this way", name)
            return
        try:
            ircdb.users.getUser(prefix)
            return  # already known by hostmask or login
        except KeyError:
            pass
        try:
            user.addAuth(prefix)
        except ValueError:
            log.warning("OperGuard: %s is secure and %s is not its host", name, prefix)
            return
        ircdb.users.setUser(user, flush=False)
        self._authed[key] = name

    def inFilter(self, irc, msg):
        # before the command is read, judged by this very line's account tag
        if msg.command == "PRIVMSG" and ircutils.isUserHostmask(msg.prefix):
            self._login(irc, msg.prefix, msg.server_tags.get("account"))
        # handled here and then dropped, or the Admin plugin would join an
        # admin's invite whatever the invite rules say
        if (msg.command == "INVITE" and self._active(irc)
                and self.registryValue("acceptInvites")
                and ircutils.strEqual(msg.args[0], irc.nick)):
            self.doInvite(irc, msg)
            return None
        return msg

    def doAccount(self, irc, msg):
        key = (irc.network, msg.prefix)
        if key in self._authed and self._bot_account(irc, msg.args[0]) != self._authed[key]:
            self._logout(key)

    def die(self):
        schedule.removeEvent("OperGuard.census")
        for key in list(self._authed):
            self._logout(key)
        self._history.close()
        super().die()

    # --- detection ---

    def _watched(self, irc, channel):
        return (self._active(irc) and irc.isChannel(channel)
                and self.registryValue("watch", channel, irc.network))

    def _skipped(self, irc, msg, nick, channel, account=None):
        """Cheap exemptions; opers, services and exempt IPs need the WHOIS."""
        if ircutils.strEqual(nick, irc.nick):
            return True
        state = irc.state.channels.get(channel)
        if state:
            if nick in state.ops or nick in state.halfops:
                return True
            if nick in state.voices and self.registryValue(
                    "exemptVoiced", channel, irc.network):
                return True
        if account is None:
            account = msg.server_tags.get("account")
        if account is None and msg.nick == nick:
            account = irc.state.nicksToAccounts.get(nick)
        if self._bot_account(irc, account):
            return True
        return bool(account and account != "*" and self.registryValue(
            "exemptRegistered", channel, irc.network))

    def _permit(self, irc, channel, name):
        permit = self.registryValue(name + "Permit", channel, irc.network)
        if permit > 0 and self._defence.get(
                (irc.network, ircutils.toLower(channel)), 0) > self._now():
            permit = max(0, permit - self.registryValue(
                "defenceReduction", channel, irc.network))
        return permit

    def _count(self, irc, channel, name, key, value):
        """Record value for a detector; (permit, values in the window), or
        (-1, []) when the detector is off."""
        permit = self._permit(irc, channel, name)
        if permit < 0:
            return -1, []
        return permit, self._windows.add(
            (name, irc.network, ircutils.toLower(channel), key), value, self._now(),
            self.registryValue(name + "Seconds", channel, irc.network))

    def _detected(self, irc, channel, name, key, nicks):
        self._windows.reset((name, irc.network, ircutils.toLower(channel), key))
        new = False
        for nick in nicks:
            mark = (irc.network, ircutils.toLower(channel), ircutils.toLower(nick))
            if self._now() - self._incident.get(mark, 0) >= 60:
                self._incident[mark] = self._now()
                new = True
            self._punish(irc, nick, channel, name, detector=True)
        if new:
            self._incident_in(irc, channel)

    def _incident_in(self, irc, channel):
        where = (irc.network, ircutils.toLower(channel))
        if where in self._attacked:
            self._attacked[where] = self._now()
        permit = self.registryValue("defencePermit", channel, irc.network)
        if permit < 0:
            return
        seen = self._windows.add(
            ("defence",) + where, 1, self._now(),
            self.registryValue("defenceSeconds", channel, irc.network))
        if len(seen) > permit:
            seconds = self.registryValue("defenceDuration", channel, irc.network)
            if self._defence.get(where, 0) <= self._now():
                self._report(irc, "defence mode in %s for %d s: permits lowered" % (
                    channel, seconds))
            self._defence[where] = self._now() + seconds

    def _line(self, irc, msg, kind):
        """kind: "text", "ctcp" or "notice"."""
        if not ircutils.isUserHostmask(msg.prefix):
            return
        channel = msg.args[0].lstrip("~&@%+")
        nick = msg.nick
        if not self._watched(irc, channel):
            return
        seen = self._present.get(
            (irc.network, ircutils.toLower(channel), ircutils.toLower(nick)))
        if seen:
            seen[1] = True
        if self._skipped(irc, msg, nick, channel):
            return
        host = msg.prefix.split("!", 1)[1].lower()
        raw = msg.args[1]
        if ircmsgs.isAction(msg):
            raw = ircmsgs.unAction(msg)
        raw = ircutils.stripFormatting(raw)
        text = " ".join(raw.lower().split())

        def plain(name):
            permit, seen = self._count(irc, channel, name, host, 1)
            if permit >= 0 and len(seen) > permit:
                self._detected(irc, channel, name, host, [nick])

        def setting(name):
            return self.registryValue(name, channel, irc.network)

        if kind != "text":
            plain(kind)
            return
        plain("flood")
        plain("slowFlood")
        permit, seen = self._count(irc, channel, "groupFlood", "", nick.lower())
        if permit >= 0 and len(set(seen)) > permit:
            self._detected(irc, channel, "groupFlood", "", sorted(set(seen)))
        if any(p and p.lower() in text for p in setting("lethalPatterns")):
            plain("lethal")
        if detect.is_caps(raw, setting("capsPercent"), setting("capsMinLength")):
            plain("caps")
        if (setting("repeatCharsPermit") >= 0
                and detect.longest_run(raw) >= setting("repeatCharsRun")):
            plain("repeatChars")
        if (setting("mojibakePermit") >= 0
                and detect.mojibake_score(raw) >= setting("mojibakeScore")):
            plain("mojibake")
        state = irc.state.channels.get(channel)
        others = [u for u in state.users if not ircutils.strEqual(u, nick)] if state else []
        if detect.mentions(raw, others) >= setting("highlightNicks"):
            plain("highlight")

        if len(text) < setting("repeatMinLength"):
            return
        percent = setting("repeatSimilarity")
        for name in ("repeat", "slowRepeat"):
            permit, seen = self._count(irc, channel, name, host, text)
            if permit >= 0 and sum(
                    detect.similar(text, old, percent) for old in seen) > permit:
                self._detected(irc, channel, name, host, [nick])

        permit, seen = self._count(irc, channel, "massRepeat", "", (nick, text))
        if permit >= 0:
            senders = {n for n, old in seen if detect.similar(text, old, percent)}
            if len(senders) > permit:
                self._detected(irc, channel, "massRepeat", "", sorted(senders))

        # the same line in many channels: one window per user, not per channel
        permit = self._permit(irc, channel, "spread")
        if permit >= 0:
            key = ("spread", irc.network, host)
            seen = self._windows.add(
                key, (ircutils.toLower(channel), text), self._now(),
                setting("spreadSeconds"))
            channels = {c for c, old in seen if detect.similar(text, old, percent)}
            if len(channels) > permit:
                self._windows.reset(key)
                self._detected(irc, channel, "spread", host, [nick])
        self._campaign(irc, channel, nick, host, text, percent)

    def _campaign(self, irc, channel, nick, host, text, percent):
        """A similar line from many hosts in many watched channels."""
        permit = self.registryValue("campaignPermit")
        if permit < 0:
            return
        key = ("campaign", irc.network)
        seen = self._windows.add(
            key, (host, ircutils.toLower(channel), nick, text), self._now(),
            self.registryValue("campaignSeconds"))
        group = [s for s in seen if detect.similar(text, s[3], percent)]
        hosts = {s[0] for s in group}
        channels = {s[1] for s in group}
        if (len(hosts) <= permit
                or len(channels) < self.registryValue("campaignChannels")):
            return
        self._windows.reset(key)
        last = {s[0]: s for s in group}
        for _, where, who, _ in last.values():
            self._punish(irc, who, where, "campaign", detector=True)
        self._campaign_filter(irc, text, len(hosts), len(channels))

    def _campaign_filter(self, irc, text, hosts, channels):
        action = self.registryValue("spamfilterAction")
        if action == "off":
            return
        args = evasion.spamfilter_args(
            text, self.registryValue("spamfilterMinLength"))
        about = "campaign from %d hosts in %d channels" % (hosts, channels)
        if args is None:
            self._report(irc, about + ": its text is too short, too long or holds "
                         "a wildcard, so no spamfilter")
            return
        line = "SPAMFILTER " + " ".join(args)
        if action == "suggest":
            self._report(irc, "%s. To block the text: /%s" % (about, line))
            return
        told = self._filtered.get(args[-1])
        if told is not None and self._now() - told < 3600:
            return
        self._filtered[args[-1]] = self._now()
        self._send(irc, "SPAMFILTER", *args)
        self._history.add_audit(irc.network, "spamfilter", "I added: " + line,
                                self._now())
        self._report(irc, "%s. I added a spamfilter: /%s . Remove it with /%s" % (
            about, line, line.replace("add", "del", 1)))

    def doPrivmsg(self, irc, msg):
        ctcp = msg.args[1].startswith("\x01") and not ircmsgs.isAction(msg)
        self._line(irc, msg, "ctcp" if ctcp else "text")

    def doNotice(self, irc, msg):
        self._connect_notice(irc, msg)
        self._audit_notice(irc, msg)
        self._line(irc, msg, "notice")

    def _joined(self, irc, msg, channel):
        """The join detectors, for someone else joining a watched channel."""
        nick = msg.nick
        where = (irc.network, ircutils.toLower(channel))
        self._present[where + (ircutils.toLower(nick),)] = [self._now(), False]
        account, name = None, ""
        if len(msg.args) > 2:  # extended-join
            account, name = msg.args[1], msg.args[2]
        if self._skipped(irc, msg, nick, channel, account):
            return
        host = msg.prefix.split("!", 1)[1].lower()
        self._count_clone(irc, nick, channel)

        permit, seen = self._count(irc, channel, "cycle", host, 1)
        if permit >= 0 and len(seen) > permit:
            self._detected(irc, channel, "cycle", host, [nick])

        permit, seen = self._count(irc, channel, "raid", "", nick.lower())
        if permit >= 0 and len(set(seen)) > permit:
            self._detected(irc, channel, "raid", "", sorted(set(seen)))

        percent = self.registryValue("joinSimilarity", channel, irc.network)
        for detector, value, same in (
                ("similarNick", nick.lower(),
                 lambda a, b: detect.similar(a, b, percent)),
                ("similarHost", host.split("@", 1)[1], lambda a, b: a == b),
                ("similarName", name.lower(),
                 lambda a, b: detect.similar(a, b, percent))):
            if not value:
                continue
            permit, seen = self._count(irc, channel, detector, "", (nick, value))
            if permit >= 0:
                group = {n for n, old in seen if same(value, old)}
                if len(group) > permit:
                    self._detected(irc, channel, detector, "", sorted(group))

    def _count_clone(self, irc, nick, channel):
        """More than clonePermit users from one IP in the channel."""
        if self._permit(irc, channel, "clone") < 0:
            return
        member = (irc.network, ircutils.toLower(channel), ircutils.toLower(nick))

        def found(target):
            state = irc.state.channels.get(channel)
            if self._refusal(irc, target) or not state or nick not in state.users:
                return  # exempt, an operator, unseen, or gone again
            ip = target["ip"]
            self._clones[member] = ip
            here = sum(1 for key, other in self._clones.items()
                       if key[:2] == member[:2] and other == ip)
            permit = self._permit(irc, channel, "clone")
            if 0 <= permit < here:
                self._incident_in(irc, channel)
                self._act(irc, nick, target, channel, "clones", True)

        self._lookup(irc, nick, found)

    def _gone(self, network, channel, nick):
        key = (network, ircutils.toLower(channel), ircutils.toLower(nick))
        self._clones.pop(key, None)
        return self._present.pop(key, None)

    def _left(self, irc, msg, nick, channel):
        seen = self._gone(irc.network, channel, nick)
        if not seen or not seen[1] or not self._watched(irc, channel):
            return
        if self._now() - seen[0] > self.registryValue(
                "joinSayLeaveStay", channel, irc.network):
            return
        if self._skipped(irc, msg, nick, channel):
            return
        host = msg.prefix.split("!", 1)[1].lower()
        permit, rounds = self._count(irc, channel, "joinSayLeave", host, 1)
        if permit >= 0 and len(rounds) > permit:
            self._detected(irc, channel, "joinSayLeave", host, [nick])

    def doPart(self, irc, msg):
        for channel in msg.args[0].split(","):
            self._left(irc, msg, msg.nick, channel)
            if ircutils.strEqual(msg.nick, irc.nick):  # told to leave
                self._home.get(irc.network, set()).discard(ircutils.toLower(channel))

    def doQuit(self, irc, msg):
        self._logout((irc.network, msg.prefix))
        for network, channel, nick in list(self._present):
            if network == irc.network and nick == ircutils.toLower(msg.nick):
                self._left(irc, msg, msg.nick, channel)

    def doNick(self, irc, msg):
        old, new = msg.nick, msg.args[0]
        self._logout((irc.network, msg.prefix))
        if not self._active(irc) or irc.nick in (old, new):
            return
        for network, channel, nick in list(self._present):
            if network == irc.network and nick == ircutils.toLower(old):
                self._present[(network, channel, ircutils.toLower(new))] = \
                    self._present.pop((network, channel, nick))
                ip = self._clones.pop((network, channel, nick), None)
                if ip:
                    self._clones[(network, channel, ircutils.toLower(new))] = ip
        host = msg.prefix.split("!", 1)[1].lower()
        for channel, state in list(irc.state.channels.items()):
            if (new not in state.users or not self._watched(irc, channel)
                    or self._skipped(irc, msg, new, channel)):
                continue
            permit, seen = self._count(irc, channel, "nickChange", host, 1)
            if permit >= 0 and len(seen) > permit:
                self._detected(irc, channel, "nickChange", host, [new])

    # --- automatic actions ---

    def doJoin(self, irc, msg):
        channel = msg.args[0]
        if not self._active(irc):
            return
        if ircutils.strEqual(msg.nick, irc.nick):
            mask = self._snomask()
            if mask and ircutils.strEqual(channel, self.registryValue("operChannel")):
                # ask the server for the notices the features on need
                irc.queueMsg(ircmsgs.IrcMsg(command="MODE",
                                            args=(irc.nick, "+s", mask)))
            for members in (self._present, self._clones):  # stale after a rejoin
                for key in list(members):
                    if key[:2] == (irc.network, ircutils.toLower(channel)):
                        del members[key]
            if self.registryValue("selfOp", channel, irc.network):
                irc.queueMsg(ircmsgs.IrcMsg(command="SAMODE",
                                            args=(channel, "+o", irc.nick)))
            if (ircutils.toLower(channel) in [c for n, c in self._attacked
                                               if n == irc.network]):
                self._say(irc, channel, "Hi, I'm %s: many users joined at once, "
                          "so I'm watching for a while. Kick me and I stay out."
                          % irc.nick)
            elif (self.registryValue("invited", channel, irc.network)
                    and not self.registryValue("greeted", channel, irc.network)):
                self.setRegistryValue("greeted", True, channel, irc.network)
                self._say(irc, channel, self._greeting(irc, channel))
        elif self._watched(irc, channel):
            self._joined(irc, msg, channel)

    # --- what the server's connect notices feed ---

    def _wants_connects(self):
        return bool(self.registryValue("proxyCheck")
                    or self.registryValue("evasionAction") != "off"
                    or self.registryValue("subnetPermit") >= 0)

    def _snomask(self):
        """The server notices the features that are on need, or ""."""
        letters = ("c" if self._wants_connects() else "") + (
            "bkOsS" if self.registryValue("audit") else "")
        return "+" + letters if letters else ""

    def _connect_notice(self, irc, msg):
        # only the server itself: a user's prefix is nick!user@host
        if "!" in msg.prefix or not (self._active(irc) and self._wants_connects()):
            return
        info = evasion.parse_connect(ircutils.stripFormatting(msg.args[1]))
        if not info:
            return
        try:
            address = ipaddress.ip_address(info["ip"])
        except ValueError:
            return
        exempt = any(address in ipaddress.ip_network(net, strict=False)
                     for net in self.registryValue("exempt"))
        now, subnet = self._now(), evasion.subnet(info["ip"])
        self._history.add_connect(irc.network, info, subnet, now)
        if now - self._connects_swept > 600:
            self._connects_swept = now
            self._history.sweep_connects(now, self.registryValue("connectKeepDays"))
        counted = address.is_global and not exempt
        if counted and self.registryValue("evasionAction") != "off":
            self._evasion(irc, info, subnet)
        if (counted and not info["account"]
                and self.registryValue("subnetPermit") >= 0):
            self._subnet_flood(irc, info, subnet)
        if self.registryValue("proxyCheck"):
            self._proxy_start(irc, info, address, exempt)

    def _evasion(self, irc, info, subnet):
        """A banned user's subnet, and the same ident or a like nick."""
        since = self._now() - self.registryValue("evasionDays") * 86400
        percent = self.registryValue("evasionSimilarity")
        for entry in self._history.recent_bans(irc.network, since):
            ip = entry["mask"][2:]
            if ip == info["ip"] or evasion.subnet(ip) != subnet:
                continue
            old = self._history.last_connect(irc.network, ip, entry["time"])
            why = evasion.evasion_match(
                info["nick"], info["user"], entry["nick"],
                old["user"] if old else "", detect.similar, percent)
            if not why:
                continue
            key = (irc.network, info["ip"])
            if self._now() - self._evaded.get(key, 0) < 600:
                return
            self._evaded[key] = self._now()
            self._report(irc, "ban evasion: %s!%s@%s (%s) is in the subnet of ban "
                         "#%d (%s, %s): %s" % (info["nick"], info["user"], info["host"],
                                              info["ip"], entry["id"], entry["nick"],
                                              ip, why))
            if self.registryValue("evasionAction") == "ban":
                self._evasion_ban(irc, info["nick"], entry["id"])
            return

    def _evasion_ban(self, irc, nick, entry_id):
        def found(target):
            refusal = self._refusal(irc, target)
            if refusal:
                self._report(irc, "not banning %s for ban evasion: %s" % (nick, refusal))
                return
            ip = target["ip"]
            if self._now() - self._recent.get((irc.network, ip), 0) < 60:
                return
            self._recent[(irc.network, ip)] = self._now()
            duration = self.registryValue("autoBanDuration")
            self._set_ban(irc, "GZLINE", target["nick"], ip, duration,
                          "ban evasion of #%d" % entry_id, "", "evasion")
            self._report(irc, "GZLINE *@%s for %s: %s!%s@%s, ban evasion of #%d" % (
                ip, duration, target["nick"], target["user"], target["host"], entry_id))

        self._lookup(irc, nick, found)

    def _subnet_flood(self, irc, info, subnet):
        """More than subnetPermit different IPs of one subnet within a window."""
        key = ("subnet", irc.network, subnet)
        seen = self._windows.add(key, info["ip"], self._now(),
                                 self.registryValue("subnetSeconds"))
        ips = set(seen)
        if len(ips) <= self.registryValue("subnetPermit"):
            return
        self._windows.reset(key)
        text = "subnet flood: %d IPs of %s connected within %d s" % (
            len(ips), subnet, self.registryValue("subnetSeconds"))
        if self.registryValue("subnetAction") != "ban":
            self._report(irc, text)
        elif evasion.overlaps(subnet, self.registryValue("exempt")):
            self._report(irc, text + "; not banned, it holds an exempt address")
        else:
            duration = self.registryValue("subnetBanDuration")
            self._set_ban(irc, "GZLINE", "", subnet, duration,
                          "connect flood from %s" % subnet, "", "subnet")
            self._report(irc, "GZLINE *@%s for %s: %s" % (subnet, duration, text))

    # --- what other operators do ---

    def _audit_notice(self, irc, msg):
        if "!" in msg.prefix or not (self._active(irc) and self.registryValue("audit")):
            return
        text = evasion.message(ircutils.stripFormatting(msg.args[1]))
        kind = evasion.notice_kind(text)
        if not kind:
            return
        self._history.add_audit(irc.network, kind, text, self._now())
        self._swept()
        if ircutils.strEqual(evasion.actor(text), irc.nick):
            return  # kept, but I need not hear about my own work
        line = "oper audit: " + text
        known = self.registryValue("auditOpers")
        if kind == "oper" and known and evasion.oper_block(text) not in known:
            line = "unknown operator! " + line
        self._report(irc, line)

    # --- open proxy check: report only, never bans ---

    def _proxy_start(self, irc, info, address, exempt):
        nick, ip = info["nick"], info["ip"]
        if exempt or not address.is_global:
            log.info("OperGuard: no proxy check of %s (%s): local or exempt", nick, ip)
            return
        key, now = (irc.network, ip), self._now()
        if now - self._scanned.get(key, 0) < 3600 or self._scanning >= SCANS_AT_ONCE:
            return
        self._scanned[key] = now
        self._scanning += 1
        self._background(lambda: self._proxy_check(irc, nick, ip))

    def _background(self, work):
        world.SupyThread(target=work, name="OperGuard proxy check",
                         daemon=True).start()

    def _port_open(self, ip, port):
        try:
            with socket.create_connection((ip, port), timeout=2):
                return True
        except OSError:
            return False

    def _proxy_check(self, irc, nick, ip):
        try:
            ports = [int(p) for p in self.registryValue("proxyPorts")]
            found = [str(p) for p in ports if self._port_open(ip, p)]
            log.info("OperGuard: proxy check of %s (%s): open %s", nick, ip,
                     ", ".join(found) or "none")
            if found:
                self._report(irc, "proxy check: %s (%s) has open port(s) %s. "
                             "Not banned." % (nick, ip, ", ".join(found)))
        finally:
            self._scanning -= 1

    def do376(self, irc, msg):  # end of MOTD: remember the home channels
        self._connected[irc.network] = self._now()
        for store in (self._lists, self._counts, self._history_of):
            store.pop(irc.network, None)
        for key in [k for k in self._attacked if k[0] == irc.network]:
            del self._attacked[key]
        channels = conf.supybot.networks.get(irc.network).channels()
        self._home[irc.network] = {
            ircutils.toLower(c) for c in channels
            if self.registryValue("selfOp", c, irc.network)
            and not self.registryValue("invited", c, irc.network)}

    do422 = do376  # no MOTD

    def doInvite(self, irc, msg):

        channel = msg.args[1]
        if not (self._active(irc) and self.registryValue("acceptInvites")
                and irc.isChannel(channel)
                and (channel not in irc.state.channels
                     or (irc.network, ircutils.toLower(channel)) in self._attacked)
                and not ircdb.checkIgnored(msg.prefix)):
            return
        if ircutils.toLower(channel) in self._home.get(irc.network, ()):
            group = conf.supybot.networks.get(irc.network)
            irc.queueMsg(group.channels.join(channel))
            return
        admin = ircdb.checkCapability(msg.prefix, "admin")
        # invites are remembered on disk; nothing is ever said to the inviter
        now, name = self._now(), ircutils.toLower(channel)
        host = ircutils.hostFromHostmask(msg.prefix).lower()
        account = (msg.server_tags.get("account") or "").lower()
        before = self._when(self._history.invited_to(irc.network, name))
        days = self.registryValue("inviteDays")
        last = self._history.invited_by(irc.network, host, account)
        if not admin and days and last is not None and now - last < days * 86400:
            told = self._too_many.get((irc.network, host))
            if told is None or now - told >= 3600:
                self._too_many[(irc.network, host)] = now
                self._history.add_invite(irc.network, host, account, name, False, now)
                why = ("not joining %s, invited by %s: one invite in %d days, "
                       "their last was %s. Last invite for %s before this: %s." % (
                           channel, msg.prefix, days, self._when(last), channel,
                           before))
                self._log(irc, channel, why)
                self._report(irc, why)
            return
        self._history.add_invite(irc.network, host, account, name, True, now)
        least = 0 if admin else self.registryValue("inviteMinUsers")
        if not (least or self.registryValue("inviteRegisteredOnly")):
            self._accept(irc, channel, msg.prefix)
            return
        key = (irc.network, ircutils.toLower(channel))
        waiting = self._invites.get(key)
        if waiting and self._now() - waiting["at"] < 30:
            return
        self._invites[key] = {"channel": channel, "by": msg.prefix,
                              "at": self._now(), "users": 0, "modes": "",
                              "least": least, "before": before}
        self._list(irc, key, channel)

    # --- the channel list: for invites, and to see a channel being flooded ---

    def _list(self, irc, key, *args):
        """Ask for the list and remember what for: replies come in order."""
        self._lists.setdefault(irc.network, []).append((key, self._now()))
        irc.queueMsg(ircmsgs.IrcMsg(command="LIST", args=args))

    def _census_all(self):
        for irc in world.ircs:
            try:
                self._census(irc)
            except Exception:
                log.exception("OperGuard: channel census on %s", irc.network)

    def _census(self, irc):
        if not (self._active(irc) and self.registryValue("attackJoin")):
            return
        waiting = [item for item in self._lists.get(irc.network, [])
                   if self._now() - item[1] < 60]
        self._lists[irc.network] = waiting
        if not any(key is None for key, _ in waiting):
            self._counts[irc.network] = {}
            self._list(irc, None)

    def _counted(self, irc, counts):
        now, network = self._now(), irc.network
        window = self.registryValue("attackSeconds")
        past = [(at, seen) for at, seen in self._history_of.get(network, [])
                if now - at <= window]
        self._history_of[network] = past + [(now, counts)]
        warm = now - self._connected.get(network, 0) >= WARM_UP
        for name, users in counts.items():
            key = (network, ircutils.toLower(name))
            gained = users - min((seen.get(name, 0) for _, seen in past),
                                 default=users)
            if not warm or gained < self.registryValue("attackUsers"):
                continue
            if key in self._attacked:
                self._attacked[key] = now
            elif (name not in irc.state.channels
                    and now >= self._stay_out.get(key, 0)
                    and not self.registryValue("unwanted", name, network)):
                self._defend(irc, name, gained)
        self._leave_quiet(irc)

    def _defend(self, irc, channel, gained):
        key = (irc.network, ircutils.toLower(channel))
        self._attacked[key] = self._now()
        self._stay_out[key] = self._now() + 600  # no hammering a closed channel
        self.setRegistryValue("selfOp", True, channel, irc.network)
        if "Channel" in conf.supybot.plugins._children:
            conf.supybot.plugins.Channel.alwaysRejoin.getSpecific(
                irc.network, channel).setValue(False)
        self._raid_watch(irc, channel, True)
        irc.queueMsg(ircmsgs.join(channel))
        self._log(irc, channel, "joining uninvited: %d new users" % gained)
        self._report(irc, "%d new users in %s within %d s: joining" % (
            gained, channel, self.registryValue("attackSeconds")))

    def _raid_watch(self, irc, channel, on):
        """The raid and group-flood detectors in a channel I joined by myself:
        my own, and SpamGuard's when it is loaded. Only what I switched on is
        switched off again."""
        key = (irc.network, ircutils.toLower(channel))
        if on:
            if not self.registryValue("raidOnJoin"):
                return
            for name, value, off in (
                    ("watch", True, False),
                    ("raidPermit", self.registryValue("raidOnPermit"), -1),
                    ("groupFloodPermit",
                     self.registryValue("groupFloodOnPermit"), -1)):
                if self.registryValue(name, channel, irc.network) == off:
                    self.setRegistryValue(name, value, channel, irc.network)
                    self._switched.setdefault(key, set()).add(
                        ("own", name, off))
            for name in ("enabled", "raidEnabled"):
                setting = self._raid_setting(irc, channel, name)
                if setting is not None and not setting():
                    setting.setValue(True)
                    self._switched.setdefault(key, set()).add(
                        ("spamguard", name, False))
            return
        for owner, name, off in self._switched.pop(key, ()):
            if owner == "own":
                self.setRegistryValue(name, off, channel, irc.network)
                continue
            setting = self._raid_setting(irc, channel, name)
            if setting is not None:
                setting.setValue(off)

    def _raid_setting(self, irc, channel, name):
        if "SpamGuard" not in conf.supybot.plugins._children:
            return None  # not loaded: nothing to switch
        return getattr(conf.supybot.plugins.SpamGuard, name).getSpecific(
            irc.network, channel)

    def _leave_quiet(self, irc):
        after = self.registryValue("attackLeaveAfter")
        for key, last in list(self._attacked.items()):
            if key[0] == irc.network and self._now() - last >= after:
                del self._attacked[key]
                self._raid_watch(irc, key[1], False)
                irc.queueMsg(ircmsgs.part(key[1], "it is quiet again"))
                self._log(irc, key[1], "left: quiet again")
                self._report(irc, "left %s: quiet again" % key[1])

    def do322(self, irc, msg):  # one channel of a LIST
        queue = self._lists.get(irc.network)
        if queue and queue[0][0] is None:
            self._counts.setdefault(irc.network, {})[
                ircutils.toLower(msg.args[1])] = int(msg.args[2])
            return
        entry = self._invites.get((irc.network, ircutils.toLower(msg.args[1])))
        if entry:
            entry["users"] = int(msg.args[2])
            modes = re.match(r"\[\+(\S*)", ircutils.stripFormatting(msg.args[3]))
            entry["modes"] = modes.group(1).rstrip("]") if modes else ""

    def do323(self, irc, msg):  # end of LIST
        queue = self._lists.get(irc.network)
        asked = queue.pop(0)[0] if queue else False
        if asked is None:
            self._counted(irc, self._counts.pop(irc.network, {}))
            return
        for key, entry in list(self._invites.items()):
            if key[0] != irc.network or (asked and key != asked):
                continue
            del self._invites[key]
            why = []
            if (self.registryValue("inviteRegisteredOnly")
                    and "r" not in entry["modes"]):
                why.append("it is not registered")
            least = entry["least"]
            if entry["users"] < least:
                why.append("it has %d users and needs %d" % (entry["users"], least))
            if not why:
                self._accept(irc, entry["channel"], entry["by"])
                continue
            reason = " and ".join(why)
            why = "not joining %s, invited by %s: %s. Last invite before this: %s." % (
                entry["channel"], entry["by"], reason, entry["before"])
            self._log(irc, entry["channel"], why)
            self._report(irc, why)

    def _accept(self, irc, channel, by):
        self.setRegistryValue("selfOp", True, channel, irc.network)
        self.setRegistryValue("invited", True, channel, irc.network)
        self.setRegistryValue("unwanted", False, channel, irc.network)
        # a kick means leave: no rejoin
        if "Channel" in conf.supybot.plugins._children:
            conf.supybot.plugins.Channel.alwaysRejoin.getSpecific(
                irc.network, channel).setValue(False)
        group = conf.supybot.networks.get(irc.network)
        group.channels().add(channel)
        self._raid_watch(irc, channel, True)
        irc.queueMsg(group.channels.join(channel))
        self._log(irc, channel, "joined, invited by %s" % by)
        self._report(irc, "joined %s, invited by %s" % (channel, by))
        # already here because of an attack: no join will follow to greet on
        if self._attacked.pop((irc.network, ircutils.toLower(channel)), None):
            irc.queueMsg(ircmsgs.IrcMsg(command="SAMODE",
                                        args=(channel, "+o", irc.nick)))

    def doKick(self, irc, msg):
        if not self._active(irc):
            return
        channel, victim = msg.args[0], msg.args[1]
        self._gone(irc.network, channel, victim)
        key = (irc.network, ircutils.toLower(channel))
        if ircutils.strEqual(victim, irc.nick):
            # they do not want me here: never come back uninvited
            self._log(irc, channel, "I was kicked by %s (%s)" % (
                msg.prefix, msg.args[2] if len(msg.args) > 2 else ""))
            mine = (self._attacked.pop(key, None) is not None
                    or self.registryValue("invited", channel, irc.network))
            if mine:  # a channel I joined myself, not one I was set in
                self._raid_watch(irc, channel, False)
            self.setRegistryValue("unwanted", True, channel, irc.network)
        if (ircutils.strEqual(victim, irc.nick)
                and (self.registryValue("invited", channel, irc.network)
                     or not self.registryValue("selfOp", channel, irc.network))):
            # kicked from a channel I was invited to: forget it
            conf.supybot.networks.get(irc.network).channels().discard(channel)
        if not (self.registryValue("autoBan") and ircutils.strEqual(msg.nick, irc.nick)):
            return
        reason = msg.args[2] if len(msg.args) > 2 else ""
        if reason.startswith(tuple(self.registryValue("autoBanReasons"))):
            self._punish(irc, victim, channel, "Spam")


Class = OperGuard

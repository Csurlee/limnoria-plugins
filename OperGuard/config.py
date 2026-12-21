import supybot.conf as conf
import supybot.registry as registry


def configure(advanced):
    conf.registerPlugin("OperGuard", True)


OperGuard = conf.registerPlugin("OperGuard")

# Empty by default, so loading the plugin does nothing on any network.
conf.registerGlobalValue(OperGuard, "networks",
    registry.SpaceSeparatedListOfStrings([], """Networks where the bot is an
    IRC operator and OperGuard may act."""))
conf.registerGlobalValue(OperGuard, "operChannel",
    registry.String("", """Channel automatic actions are reported in. Empty: no report."""))
conf.registerGlobalValue(OperGuard, "autoBan",
    registry.Boolean(False, """Turn a Shild/SpamGuard kick by this bot into a
    network-wide GZLINE."""))
conf.registerGlobalValue(OperGuard, "autoBanDuration",
    registry.String("1h", """Length of automatic bans."""))
conf.registerGlobalValue(OperGuard, "autoBanReasons",
    registry.SpaceSeparatedListOfStrings(["SpamGuard:", "SHILD:"], """Kick
    reason prefixes that count as a spam kick."""))
conf.registerGlobalValue(OperGuard, "exempt",
    registry.SpaceSeparatedListOfStrings(["127.0.0.0/8"], """IPs or networks
    that are never banned, killed or shunned."""))

conf.registerGlobalValue(OperGuard, "historyKeepDays",
    registry.Integer(-1, """Delete ended history entries after this many days.
    -1 keeps them."""))
conf.registerGlobalValue(OperGuard, "botAccounts",
    registry.SpaceSeparatedListOfStrings([], """Services accounts that are bot
    accounts of mine, as network/servicesaccount=account. A user logged in to
    one is treated as that account. Owner accounts are refused."""))

conf.registerGlobalValue(OperGuard, "acceptInvites",
    registry.Boolean(False, """Join any channel anyone invites the bot to, on
    the listed networks, and report it to operChannel."""))
conf.registerGlobalValue(OperGuard, "raidOnJoin",
    registry.Boolean(True, """In a channel I join by myself, because of an invite
    or an attack, watch it and switch on my raid and group flood detectors (and
    SpamGuard's switch and raid detector, if SpamGuard is loaded). I switch off
    again what I switched on when I leave or am kicked."""))
conf.registerGlobalValue(OperGuard, "raidOnPermit",
    registry.Integer(7, """The raid permit I set in a channel I join by myself,
    if it was off."""))
conf.registerGlobalValue(OperGuard, "groupFloodOnPermit",
    registry.Integer(7, """The group flood permit I set in a channel I join by
    myself, if it was off."""))
conf.registerGlobalValue(OperGuard, "inviteRegisteredOnly",
    registry.Boolean(False, """Accept an invite only to a channel registered
    with services (mode +r)."""))
conf.registerGlobalValue(OperGuard, "inviteMinUsers",
    registry.NonNegativeInteger(0, """Fewest users a channel needs for an
    invite to be accepted. 0: no minimum."""))
conf.registerGlobalValue(OperGuard, "inviteDays",
    registry.NonNegativeInteger(7, """A user who is not a bot admin may invite
    me once in this many days. 0: no limit."""))
conf.registerChannelValue(OperGuard, "selfOp",
    registry.Boolean(True, """Give myself op on joining (SAMODE). Set False for
    channels I was invited to, so their own ops stay in charge."""))

conf.registerChannelValue(OperGuard, "invited",
    registry.Boolean(False, """Set by the bot on a channel it joined because it
    was invited: a kick there is final."""))

conf.registerChannelValue(OperGuard, "greeted",
    registry.Boolean(False, """Set by the bot once it has introduced itself in
    a channel it was invited to."""))

conf.registerChannelValue(OperGuard, "unwanted",
    registry.Boolean(False, """Set by the bot when it is kicked: it does not
    join this channel on its own again. An invite clears it."""))

conf.registerGlobalValue(OperGuard, "attackJoin",
    registry.Boolean(False, """Join, uninvited, a channel that suddenly fills
    with users, watch it, and leave when it is quiet again."""))
conf.registerGlobalValue(OperGuard, "attackUsers",
    registry.PositiveInteger(15, """This many new users make an attack."""))
conf.registerGlobalValue(OperGuard, "attackSeconds",
    registry.PositiveInteger(30, """...when they arrive within this time."""))
conf.registerGlobalValue(OperGuard, "attackLeaveAfter",
    registry.PositiveInteger(600, """Leave a channel joined for an attack after
    this many seconds without a new incident."""))

conf.registerGlobalValue(OperGuard, "proxyCheck",
    registry.Boolean(False, """Port-scan the public IP of each new connection
    for open proxies and report hits to operChannel. Never bans."""))
conf.registerGlobalValue(OperGuard, "proxyPorts",
    registry.SpaceSeparatedListOfStrings(["1080", "3128", "8080", "8118", "23"],
    """TCP ports the proxy check tries."""))

# --- spam detection, per channel ---

conf.registerChannelValue(OperGuard, "watch",
    registry.Boolean(False, """Run the spam detectors in this channel."""))

# name -> (default window in seconds, what is counted)
DETECTORS = {
    "flood": (10, "lines by one user"),
    "slowFlood": (120, "lines by one user over a long window"),
    "repeat": (60, "similar lines by one user"),
    "slowRepeat": (600, "similar lines by one user over a long window"),
    "massRepeat": (60, "different users sending a similar line"),
    "spread": (60, "channels one user sends a similar line to"),
    "caps": (30, "mostly-capitals lines by one user"),
    "highlight": (30, "lines by one user that name many nicks"),
    "ctcp": (30, "channel CTCPs by one user"),
    "notice": (30, "channel notices by one user"),
    "cycle": (60, "joins by one user@host"),
    "nickChange": (60, "nick changes by one user@host"),
    "joinSayLeave": (300, "quick join, speak and leave rounds by one user@host"),
    "similarNick": (30, "joining users with similar nicks"),
    "similarHost": (30, "joining users with the same host"),
    "similarName": (30, "joining users with similar real names"),
    "lethal": (60, "lines by one user that match lethalPatterns (0: one line)"),
    "raid": (15, "different users joining"),
    "groupFlood": (15, "different users talking"),
    "repeatChars": (30, "lines by one user with a long run of one repeated character"),
    "mojibake": (30, "garbled-encoding lines by one user"),
}

for _name, (_seconds, _what) in DETECTORS.items():
    conf.registerChannelValue(OperGuard, _name + "Permit",
        registry.Integer(-1, f"""Most {_what} allowed within {_name}Seconds; one
        more is banned. -1 turns this detector off."""))
    conf.registerChannelValue(OperGuard, _name + "Seconds",
        registry.PositiveInteger(_seconds, f"""Window for {_name}Permit."""))

conf.registerChannelValue(OperGuard, "clonePermit",
    registry.Integer(-1, """Most users from one IP among those joining; one more
    is banned. -1 turns clone detection off."""))
conf.registerChannelValue(OperGuard, "repeatSimilarity",
    registry.PositiveInteger(85, """Percent two lines must match to count as the
    same line."""))
conf.registerChannelValue(OperGuard, "repeatMinLength",
    registry.PositiveInteger(6, """Shorter lines never count as repeats."""))
conf.registerChannelValue(OperGuard, "joinSimilarity",
    registry.PositiveInteger(80, """Percent two nicks or real names must match to
    count as similar."""))
conf.registerChannelValue(OperGuard, "capsPercent",
    registry.PositiveInteger(70, """Share of capital letters that makes a line
    a capitals line."""))
conf.registerChannelValue(OperGuard, "capsMinLength",
    registry.PositiveInteger(10, """Fewest letters before capitals are judged."""))
conf.registerChannelValue(OperGuard, "repeatCharsRun",
    registry.PositiveInteger(10, """Length of one repeated character in a row
    that makes a line a repeated-characters line."""))
conf.registerChannelValue(OperGuard, "mojibakeScore",
    registry.PositiveInteger(2, """Garbled-encoding score at which a line counts
    as mojibake."""))
conf.registerChannelValue(OperGuard, "highlightNicks",
    registry.PositiveInteger(5, """Nicks named in one line that make it a
    highlight line."""))
conf.registerChannelValue(OperGuard, "joinSayLeaveStay",
    registry.PositiveInteger(30, """Leaving within this many seconds of joining,
    after speaking, is one join-say-leave round."""))
conf.registerChannelValue(OperGuard, "lethalPatterns",
    registry.CommaSeparatedListOfStrings([], """Texts (any case) that get a line
    counted by the lethal detector, separated by commas."""))
conf.registerChannelValue(OperGuard, "exemptRegistered",
    registry.Boolean(True, """Never judge users logged in to services."""))
conf.registerChannelValue(OperGuard, "exemptVoiced",
    registry.Boolean(True, """Never judge voiced users."""))
conf.registerChannelValue(OperGuard, "defencePermit",
    registry.Integer(-1, """Incidents allowed in a channel within defenceSeconds;
    one more starts defence mode. -1 turns it off."""))
conf.registerChannelValue(OperGuard, "defenceSeconds",
    registry.PositiveInteger(120, """Window for defencePermit."""))
conf.registerChannelValue(OperGuard, "defenceDuration",
    registry.PositiveInteger(600, """How long defence mode lasts."""))
conf.registerChannelValue(OperGuard, "defenceReduction",
    registry.PositiveInteger(1, """How much every permit drops in defence mode."""))


class EvasionAction(registry.OnlySomeStrings):
    validStrings = ("off", "report", "ban")


class SubnetAction(registry.OnlySomeStrings):
    validStrings = ("report", "ban")


class SpamfilterAction(registry.OnlySomeStrings):
    validStrings = ("off", "suggest", "add")


# --- connect-based features: they read the server's connect notices ---

conf.registerGlobalValue(OperGuard, "connectKeepDays",
    registry.Integer(14, """Keep the log of connections this many days. -1 keeps
    it for ever. Only written when a connect-based feature is on."""))
conf.registerGlobalValue(OperGuard, "evasionAction",
    EvasionAction("off", """Ban evasion: a
    new connection from the subnet of a recent ban, with the same ident or a
    like nick. report tells operChannel, ban also bans the new IP."""))
conf.registerGlobalValue(OperGuard, "evasionDays",
    registry.PositiveInteger(30, """How many days back a ban counts for evasion."""))
conf.registerGlobalValue(OperGuard, "evasionSimilarity",
    registry.PositiveInteger(80, """Percent two nicks must match to be alike."""))
conf.registerGlobalValue(OperGuard, "subnetPermit",
    registry.Integer(-1, """Most different IPs of one /24 (IPv6: /64) that may
    connect within subnetSeconds; one more is a flood. -1 turns it off."""))
conf.registerGlobalValue(OperGuard, "subnetSeconds",
    registry.PositiveInteger(60, """Window for subnetPermit."""))
conf.registerGlobalValue(OperGuard, "subnetAction",
    SubnetAction("report", """report tells
    operChannel; ban also bans the whole subnet for subnetBanDuration."""))
conf.registerGlobalValue(OperGuard, "subnetBanDuration",
    registry.String("15m", """Length of a subnet ban."""))

# --- a spam campaign across channels ---

conf.registerGlobalValue(OperGuard, "campaignPermit",
    registry.Integer(-1, """Most different hosts that may send a similar line
    within campaignSeconds; one more is a campaign and each is banned. -1 turns
    it off."""))
conf.registerGlobalValue(OperGuard, "campaignSeconds",
    registry.PositiveInteger(120, """Window for campaignPermit."""))
conf.registerGlobalValue(OperGuard, "campaignChannels",
    registry.PositiveInteger(2, """Fewest watched channels the lines must come
    from."""))
conf.registerGlobalValue(OperGuard, "spamfilterAction",
    SpamfilterAction("suggest", """What a
    campaign's text becomes: suggest reports the SPAMFILTER line to operChannel,
    add also sends it (a blocking filter for the network)."""))
conf.registerGlobalValue(OperGuard, "spamfilterMinLength",
    registry.PositiveInteger(20, """Shorter campaign texts never become a
    spamfilter."""))

# --- the oper audit ---

conf.registerGlobalValue(OperGuard, "audit",
    registry.Boolean(False, """Keep and report the server's notices about
    operators joining, kills, server bans and spamfilters."""))
conf.registerGlobalValue(OperGuard, "auditOpers",
    registry.SpaceSeparatedListOfStrings([], """Oper blocks that are expected.
    An oper-up of any other block is reported as unknown. Empty: not checked."""))

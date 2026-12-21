"""Reading connect and oper notices, subnets and spamfilter lines for
OperGuard. No supybot import."""
import ipaddress
import re

CONNECT = re.compile(
    r"Client connecting: (\S+) \((\S+)@(\S+)\) \[([0-9A-Fa-f.:]+)\](.*)")
TAG = re.compile(r"\[([A-Za-z-]+): ([^\]]*)\]")
OPER_UP = re.compile(
    r"^(\S+) is now an IRC Operator(?: \[oper-block: ([^\]]*)\])?")
KILL = re.compile(r"\bkill(?:ed|s)?\b", re.I)
BAN = re.compile(r"\b(?:g-?z?-?line|k-?line|z-?line|shun|q-?line|tkl)\b", re.I)
SPAMFILTER = re.compile(r"\bspamfilter\b", re.I)

# idents that name no one: a match on them is no match
GENERIC_IDENTS = {"user", "ident", "unknown", "root", "guest", "irc", "webchat",
                  "mibbit", "kiwiirc", "web", "u", "~u", "~user"}

SPAMFILTER_TYPES = "cpnN"
SPAMFILTER_MAX = 200


def parse_connect(text):
    """The fields of a server's connect notice, or None."""
    found = CONNECT.search(text)
    if not found:
        return None
    nick, user, host, ip, rest = found.groups()
    tags = dict(TAG.findall(rest))
    account = tags.get("account", "")
    return {"nick": nick, "user": user, "host": host, "ip": ip,
            "account": "" if account in ("", "*", "0") else account}


def subnet(ip):
    """The /24 (IPv4) or /64 (IPv6) an address is in, as text; None if not an IP."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    width = 24 if address.version == 4 else 64
    return str(ipaddress.ip_network("%s/%d" % (address, width), strict=False))


def generic_ident(user):
    name = user.lower().lstrip("~")
    return len(name) < 2 or name in GENERIC_IDENTS or name.isdigit()


def evasion_match(new_nick, new_user, ban_nick, ban_user, similar, percent):
    """Why a new connection from a banned subnet is the banned user again, or
    None. The subnet is checked by the caller; it is never enough alone."""
    if (new_user and ban_user and new_user.lower().lstrip("~")
            == ban_user.lower().lstrip("~") and not generic_ident(new_user)):
        return "same ident %s" % new_user
    if ban_nick and similar(new_nick.lower(), ban_nick.lower(), percent):
        return "nick like %s" % ban_nick
    return None


EVENT = re.compile(r"^\S+\.\S+ \[\w+\] ")


def message(text):
    """A server notice without the event id and level in front of it."""
    return EVENT.sub("", text.strip(), count=1)


def notice_kind(text):
    """What kind of oper event a server notice reports, or None."""
    if CONNECT.search(text):
        return None
    if OPER_UP.search(text):
        return "oper"
    if SPAMFILTER.search(text):
        return "spamfilter"
    if KILL.search(text):
        return "kill"
    if BAN.search(text):
        return "ban"
    return None


def actor(text):
    """The first word of a notice, without any !user@host: who did it."""
    word = text.split(None, 1)[0] if text.split() else ""
    return word.split("!", 1)[0]


def oper_block(text):
    found = OPER_UP.search(text)
    return found.group(2) if found and found.group(2) else ""


def spamfilter_args(text, min_length):
    """The SPAMFILTER arguments that block exactly this text, or None when the
    text is too short, too long or could act as a wildcard."""
    text = " ".join(text.split())
    if (len(text) < min_length or len(text) > SPAMFILTER_MAX
            or "*" in text or "?" in text
            or any(ord(c) < 32 or ord(c) == 127 for c in text)):
        return None
    return ("add", "-simple", SPAMFILTER_TYPES, "block", "-", "-", text)


def overlaps(network, nets):
    """Does an address or network overlap any of the networks in nets."""
    other = ipaddress.ip_network(network, strict=False)
    return any(other.overlaps(ipaddress.ip_network(n, strict=False)) for n in nets)

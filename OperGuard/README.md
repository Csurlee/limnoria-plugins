# OperGuard

For a network where the bot is an IRC operator (UnrealIRCd 6.2.8). Does nothing
until the network is in `plugins.OperGuard.networks`.

## Commands (IRC operators only)

| Command | Does |
|---|---|
| `operban <nick> [time] [reason]` | GZLINE on the nick's IP |
| `opershun <nick> [time] [reason]` | SHUN |
| `operkill <nick> [reason]` | KILL |
| `unoperban <ip or nick>`, `operunban` | remove a GZLINE |
| `unopershun <ip>` | remove a SHUN |
| `chanlog <#channel> [lines]` | what the bot did there: invites, refusals, joins, kicks, bans |
| `operlist` | active entries |
| `opersearch <text>` | all entries by nick, mask or reason |
| `opershow <id>`, `opernote <id> <text>` | one entry and its notes |
| `operexpire <id> <time>`, `operlift <id>` | change or end an entry |

Replies that show an IP go to the oper channel if asked there, else privately.

## Invites and channel ops

With `acceptInvites`, anyone can `/invite` the bot. It joins, reports to
`operChannel`, ops itself there and does not rejoin after a kick. The first time
it joins it says which protections are on, who is exempt and how to lift a ban. An op
of a channel can `/msg <bot> unkline <nick>` to lift an automatic ban set from
that channel.

`inviteRegisteredOnly` and `inviteMinUsers` limit invites to registered channels
of a given size. A user who is not a bot admin gets one invite in `inviteDays`
(7), counted by host and services account. The bot never answers the inviter: why
it did not join, and when the channel was last invited, go to `operChannel`.

In every channel the bot joins by itself, an invite or an attack, it starts
watching the channel (`watch`) and switches on its own raid and group flood
detectors (see "Raid, group flood" below), and SpamGuard's switch and raid
detector when SpamGuard is loaded. It switches off again only what it switched on
when it leaves or is kicked. `raidOnJoin` (on by default) turns this off.

## Attacked channels

With `attackJoin`, the bot reads the channel list every 10 s. A channel that
gains `attackUsers` users within `attackSeconds` is joined uninvited, watched and
reported to `operChannel`. It leaves after `attackLeaveAfter` quiet seconds; after a
kick it never comes back on its own, only if invited. Nothing is judged in the first 2 minutes after
connecting.

## Proxy check

With `proxyCheck`, the bot asks the server for connect notices (snomask `c`)
and tries `proxyPorts` on each new public IP, once an hour at most. A hit is
reported to `operChannel`. An open port is not proof of a proxy, so nothing is
banned. Private and `exempt` addresses are never scanned.

## Detectors

Set `watch` True in a channel, then a `<name>Permit` (-1 is off; one more than the
permit is banned) and, if wanted, `<name>Seconds`:
`flood`, `slowFlood`, `repeat`, `slowRepeat`, `massRepeat`, `spread` (same line in
many channels), `caps`, `highlight`, `ctcp`, `notice`, `cycle`, `nickChange`,
`joinSayLeave`, `similarNick`, `similarHost`, `similarName`, `lethal` (with
`lethalPatterns`). `clonePermit` counts users per IP among those joining.
`defencePermit` lowers all permits for a while after repeated incidents.

Never judged: IRC operators, services, the bot, exempt IPs, channel owners,
admins, ops and halfops, listed bot accounts; registered and voiced users unless
`exemptRegistered` / `exemptVoiced` are False.

When an automatic ban is skipped only because the address is exempt, `operChannel` and
`chanlog` say so, once per channel and address in 10 minutes.

A user who has already quit cannot be banned (the server no longer gives an
address), so `joinSayLeave` only bans rounds that end with a PART.

## Raid, group flood, repeated characters, mojibake

Four more detectors, all off by default (`-1`), set per channel like the others:

- `raid`: different users joining within `raidSeconds` (15). Counts joins, not lines.
- `groupFlood`: different users talking within `groupFloodSeconds` (15): a burst
  from many nicks at once. Answered with a SHUN, not a GZLINE (see below).
- `repeatChars`: lines by one user with a long run of one repeated character, such
  as `aaaaaaaaaaaa`. A run of `repeatCharsRun` (10) or more makes the line count.
- `mojibake`: lines by one user that look garbled by an encoding mix-up. A line
  counts when its garbled-encoding score reaches `mojibakeScore` (2).

In a channel the bot joins by itself, an invite or an attack, it switches on the
`raid` and `groupFlood` permits, to `raidOnPermit` and `groupFloodOnPermit` (7
each), but only where the permit was off (-1). Seven means the 8th distinct nick is
acted on. When the bot leaves or is kicked, it switches off again only what it
switched on. It does the same when it shuts down, before the configuration is
saved, so a restart never leaves a channel on watch. Setting `raidOnJoin` to False
stops the switching.

**A group flood gets a SHUN, not a GZLINE.** Many different people talking at once
can be real users in a lively channel, so the user stays connected but cannot speak
(`groupFloodShun`, on by default; False gives it a GZLINE like the other detectors).
The shun lasts `autoBanDuration`, passes the same guards as every automatic ban
(exempt IPs, ops, voiced and registered users) and the same limit of one ban per IP
in 60 seconds. `unopershun <ip>` lifts it. Every other detector sends a GZLINE.

## What the oper channel is told

Every automatic ban is one line in `operChannel`, sent at once:

```
GZLINE *@203.0.113.7 for 10m: ava_m!ava@host, raid in #test (one of 16)
SHUN *@203.0.113.7 for 10m: ava_m!ava@host, groupFlood in #test (one of 8). Said: "hello" / "hello"
```

- The command and the banned mask, the length, then nick!user@host, the detector and
  the channel.
- `(one of N)`: when a detector caught a group (`raid`, `groupFlood`, the
  `similar...` detectors), N is how many nicks were in it. It is said once, for that
  ban only.
- `Said:` the user's last two lines in that channel from the last 120 seconds, each
  cut to 50 characters. Control characters (colour, bold, bell, line breaks) are
  removed, so a line cannot fake a second report line. Join detectors have no lines.
  The lines are kept in memory only: three per nick, at most 2000 nicks, never written
  to disk, and forgotten after 120 seconds.
- A ban that a guard refuses is not a ban line: an exempt address gets
  "not banning X for D in #channel: reason" once per channel and address in 10
  minutes.
- Every ban is also in `chanlog` and in the history database.

## How fast it acts

The bot needs the user's IP, so it sends a WHOIS first. Limnoria sends normal
messages one per second, so lookups for a big group queue up. Everything that
decides something goes around that queue: bans (GZLINE, SHUN, KILL, SPAMFILTER and
their removals) and the report to `operChannel` use the fast queue, which is not
throttled and does not wait behind lookups.

- The first ban leaves as soon as the first WHOIS answer is in, about one second
  after the detector fires. On 2026-12-21 a live test with 16 users showed about 20
  seconds before this change: the ban sat behind 15 lookups.
- The lookups for the rest of the group go on at one per second. When users share an
  IP, the first ban closes all their connections, so the later lookups answer
  "no such nick". Limnoria logs those as "Unhandled error message from server" and
  that is harmless.
- Bursts stay small: every ban needs a lookup first, so automatic bans cannot send more
  than about two fast messages per second.

## Testing it on a real server

Unit tests cannot show speed or queueing; a live test did. Use test users that
share one IP, so one ban takes them all down.

1. Take the test IP off `exempt`, set `autoBanDuration` to `2m`, and restart the bot
   (the configuration is saved at shutdown, so edit the file only while it is stopped).
2. Connect at least 16 users from that IP, joined to one channel the bot is not in. The
   attack detector needs `attackUsers` (15) new users within `attackSeconds` (30),
   and nothing is judged in the first 2 minutes after the bot connects. UnrealIRCd
   throttles reconnects, about 3 new connections a minute per IP, so start them
   about 20 seconds apart.
3. Let them join at once, then talk one line each. Watch `operChannel` from a client
   on another IP.
4. Restore `exempt` and `autoBanDuration`.

## Connections, returning bans, floods, campaigns, audit

These read the server's own notices, so the bot asks for the snomasks they need
when it joins `operChannel` (`c` for connects; `bkOsS` for the audit). All are
off or report-only by default. The connect log (`connectKeepDays`, 14) is only
written while a connect-based feature is on.

- **Ban evasion** (`evasionAction` off/report/ban, `evasionDays`,
  `evasionSimilarity`): a new connection in the /24 (IPv6 /64) of a GZLINE
  that no operator lifted, with the same non-generic ident or a nick like the
  banned one. The subnet alone, a generic ident alone or a like nick alone
  never match. `ban` bans the new IP only, through the same guards as every
  automatic ban.
- **Subnet connect flood** (`subnetPermit`, `subnetSeconds`, `subnetAction`,
  `subnetBanDuration`): more than `subnetPermit` different public IPs of one
  /24 (/64) within the window. Exempt addresses, private addresses and clients
  logged in to services are not counted. A subnet ban is one entry, never
  wider than /24 (/64), and is not sent when the subnet holds an exempt address.
- **Campaign across channels** (`campaignPermit`, `campaignSeconds`,
  `campaignChannels`): a similar line from more than `campaignPermit` hosts in
  at least `campaignChannels` watched channels. Every host goes through the
  normal ban path. One host in many channels is still the `spread` detector.
- **Spamfilter from a campaign** (`spamfilterAction` off/suggest/add,
  `spamfilterMinLength`): `suggest` (default) tells `operChannel` the exact
  `SPAMFILTER add -simple cpnN block - - <text>` line. `add` sends it, once per
  text per hour; remove it with `SPAMFILTER del` and the same arguments. Text
  that is short, over 200 characters, holds `*` or `?`, or holds a control
  character is never used.
- **Oper audit** (`audit`, `auditOpers`): oper-ups, kills, server bans and
  spamfilter notices are kept and reported; my own are kept only. With
  `auditOpers` set, an oper-up of any other block is flagged. `operaudit [n]`
  lists them.
- **`operwho <nick|ip>`**: other nicks, idents and accounts from that IP and its
  subnet in the connect log, and the bans on those IPs. Private reply.

## Other settings

- `operChannel`: automatic actions are reported there.
- `autoBanDuration`: length of every automatic ban.
- `historyKeepDays`: -1 keeps history (`runtime/data/OperGuard.db`).
- `botAccounts`: `network/servicesaccount=account`. A user logged in to that
  services account is treated as that bot account, with the capabilities it
  already has. Owner accounts are refused.

## Not verified on a real server

The notice texts of oper-ups, kills, server bans and spamfilters (only the
connect and oper-up lines were read from a real server log; the rest are
matched by keyword), the `SPAMFILTER add` line (taken from the server's own
help text), and the snomask letters.

The numeric for an offline nick (401 and 402 are both handled), the WHOIS rank
prefixes, and GZLINE/SHUN removal and re-adding.

Seen on a real server on 2026-12-21: a group flood and a raid from 16 users, the
GZLINE leaving about a second after detection, and the `Said:` part of the report.
Not yet seen live: the SHUN answer to a group flood, the report arriving at once
(both covered by unit tests), and the shutdown switch-off.

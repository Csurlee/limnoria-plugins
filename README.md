# Limnoria Plugins

A small collection of standalone [Limnoria](https://github.com/progval/Limnoria) plugins. Each one lives in its own directory and has no dependency on the others — copy just the one you want into your bot's plugins folder. The exception is [ChanFix](#chanfix), a service that runs on its own.

| Plugin | What it does |
|---|---|
| [ZNCManager](#zncmanager) | Self-service ZNC bouncer account requests/provisioning over IRC |
| [GitHubWatch](#githubwatch) | Polls GitHub repos and announces new pushes/issues/PRs to a channel |
| [ZNCWatch](#zncwatch) | Announces ZNC logins, failed logins and IRC connections to a channel |
| [OperGuard](#operguard) | Network bans, spam detection and proxy checks for a bot with IRC operator status (UnrealIRCd) |
| [ChanFix](ChanFix/README.md) | Gives a channel its ops back when it has none (standalone service for UnrealIRCd, not a Limnoria plugin) |

---

## OperGuard

For a network where your bot is an IRC operator. It gives IRC operators network ban commands with a
searchable history, detects spam and clones and answers with a network ban (GZLINE), lets the bot be
invited to channels, and can scan new connections for open proxies. Ideas come from
[ozone](https://github.com/Libera-Chat/ozone), [ChanTracker](https://github.com/ncoevoet/ChanTracker)
and [HOPM](https://github.com/ircd-hybrid/hopm); the code is its own.

### Requirements

- Limnoria (tested with 2026.10.04) on Python 3.11 or newer. No extra Python packages.
- **UnrealIRCd 6** (tested on 6.2.8 only). The raw commands and numerics are UnrealIRCd's.
- The bot must be an **IRC operator** allowed to GZLINE, SHUN, KILL and SAMODE. You need access to the
  server configuration for that.
- For the proxy check: outgoing TCP from the bot's host to the scanned ports, and your users' consent
  to being port-scanned.

An example for `unrealircd.conf`, logging the bot in by its TLS client certificate:

```
operclass botguard { parent globop; permissions { sacmd; } }

oper mybot {
    auto-login yes;
    class opers;
    operclass botguard;
    mask { certfp "<SHA-256 fingerprint of the bot's certificate>"; }
}
```

`sacmd` allows all SA commands. A password oper block works too, if the bot sends `OPER` on connect.

### Installation

```bash
cp -r OperGuard /path/to/limnoria/plugins/
```

```
load OperGuard
config plugins.OperGuard.exempt 127.0.0.0/8 <your own and web chat gateway addresses>
config plugins.OperGuard.operChannel #opers
config plugins.OperGuard.networks <network name>
```

Set `exempt` first: an automatic ban on a gateway address cuts off everyone behind it. The bot does
nothing on a network that is not listed in `networks`.

### Commands

For IRC operators only, except `unkline`. `list OperGuard` and `help <command>` explain them in IRC.

| Command | Does |
|---|---|
| `operban <nick> [time] [reason]` | GZLINE on the nick's IP |
| `opershun <nick> [time] [reason]` | SHUN |
| `operkill <nick> [reason]` | KILL |
| `operunban <ip or nick>`, `unoperban`, `unopershun <ip>` | undo |
| `operlist`, `opersearch <text>`, `opershow <id>` | active bans and history |
| `chanlog <#channel> [lines]` | what the bot did in a channel: invites, refusals, joins, kicks, bans |
| `opernote <id> <text>`, `operexpire <id> <time>`, `operlift <id>` | manage one entry |
| `unkline <nick>` | a channel op lifts an automatic ban set from their channel |

Replies that show an IP go to the oper channel if asked there, otherwise privately.

### Spam detection

Off by default. Turn on `watch`, then give each detector a permit (`-1` is off; one more than the
permit is banned). For all channels use `config`, for one channel `config channel #chan`:

```
config plugins.OperGuard.watch True
config channel #opers plugins.OperGuard.watch False
config plugins.OperGuard.floodPermit 5
config plugins.OperGuard.repeatPermit 3
config plugins.OperGuard.autoBanDuration 10m
```

Detectors: `flood`, `slowFlood`, `repeat`, `slowRepeat`, `massRepeat`, `spread`, `caps`,
`highlight`, `ctcp`, `notice`, `cycle`, `nickChange`, `joinSayLeave`, `similarNick`, `similarHost`,
`similarName`, `lethal` (with `lethalPatterns`), `raid` (different users joining), `groupFlood`
(different users talking), `repeatChars` (with `repeatCharsRun`) and `mojibake` (with `mojibakeScore`),
plus `clonePermit` and `defencePermit`. Each `<name>Permit` has a matching `<name>Seconds` window, and
-1 turns a detector off. In a channel the bot joins by itself (an invite or an attack) it starts watching
it and switches `raid` and `groupFlood` on, then off again when it leaves or shuts down. A group
flood is answered with a SHUN (the user can stay but cannot speak, `groupFloodShun`), every other
detector with a GZLINE. Bans and the report to the oper channel go out at once, not behind the
bot's lookups, and each report shows the user's last two lines and how many users were in the group.

OperGuard needs no other plugin. The full list of features and settings is in
[OperGuard/README.md](OperGuard/README.md).

Never judged: IRC operators, services, the bot, exempt IPs, channel ops and above, and by default
registered and voiced users. Start with long windows or short bans and watch the oper channel.

When an automatic ban is skipped only because the address is exempt, the oper channel and `chanlog` say
so, once per channel and address in 10 minutes.

`autoBan True` also turns a kick by this bot into a GZLINE when the kick reason starts with one of
`autoBanReasons`, so it can back up another anti-spam plugin.

### Invites

With `acceptInvites True`, anyone can `/invite` the bot. It joins, ops itself, reports to the oper
channel, introduces itself once in one line, and after a kick never comes back on its own, only when
invited. Detectors apply there if `watch` is on.

`inviteRegisteredOnly` and `inviteMinUsers` limit invites to registered channels of a given size. A
user who is not a bot admin gets one invite in `inviteDays` (7, `0` for no limit), counted by host
and services account. A refused invite uses up that week too. The bot never answers the inviter: why
it did not join, and when the channel was last invited, go to the oper channel.

### Attacked channels

```
config plugins.OperGuard.attackJoin True
```

The bot then reads the channel list every 10 s. A channel that gains `attackUsers` (15) users within
`attackSeconds` (30) is joined uninvited, watched and reported to the oper channel. The bot leaves
after `attackLeaveAfter` (600) quiet seconds, and after a kick never returns on its own. Nothing is
judged in the first 2 minutes after connecting. It is off by default, and a busy channel after an
event can trigger it too.

### Proxy check

```
config plugins.OperGuard.proxyCheck True
```

Then make the bot rejoin the oper channel (or restart it) so it subscribes to the server's connect
notices. It tries `proxyPorts` (1080 3128 8080 8118 23) on each new public IP, at most once an hour
per address, and reports hits to the oper channel. **It never bans**: an open port is not proof of a
proxy. Private and `exempt` addresses are not scanned. The port scan is covered by unit tests; it has
not yet been run against public addresses on a live network.

---

## ZNCManager

A plugin for managing ZNC IRC bouncer accounts directly from IRC. Users can request accounts in a channel; admins confirm or deny them. Inactive accounts are automatically removed after a configurable number of days.

## Requirements

- Limnoria IRC bot
- ZNC 1.9 with the `controlpanel` module for the bot's ZNC user, and `lastseen` and `blockuser`
  loaded globally
- The Limnoria bot must be connected to IRC **through ZNC** as an admin-level ZNC user

## Installation

Copy the `ZNCManager` directory into your Limnoria plugins folder:

```bash
cp -r ZNCManager /path/to/limnoria/plugins/
```

Then load it in IRC:

```
load ZNCManager
```

## Configuration

```
config plugins.ZNCManager.zncNetwork     <bot network that connects through ZNC>
config plugins.ZNCManager.requestChannel #channel
config plugins.ZNCManager.adminChannel   #adminchannel
config plugins.ZNCManager.zncHost        your.znc.host
config plugins.ZNCManager.zncPort        1234
config plugins.ZNCManager.zncSSLPort     (optional)
config plugins.ZNCManager.controlpanelPrefix *
config plugins.ZNCManager.inactiveDays   30
config plugins.ZNCManager.maxRequestsPerHost 1
config plugins.ZNCManager.maxRequestsPerDay  10
config plugins.ZNCManager.bindHosts      (space-separated list, optional)
config plugins.ZNCManager.defaultModules (space-separated list, optional)
```

Optional SMTP (leave `smtp.host` empty to disable email):

```
config plugins.ZNCManager.smtp.host     smtp.gmail.com
config plugins.ZNCManager.smtp.port     587
config plugins.ZNCManager.smtp.user     you@gmail.com
config plugins.ZNCManager.smtp.password yourpassword
config plugins.ZNCManager.smtp.from     you@gmail.com
```

## Commands

### User commands

| Command | Description |
|---|---|
| `!request <username> <email> <network> <server> <port>` | Request a ZNC account. Use `+port` for SSL (e.g. `+6697`) |
| `!status <username>` | Check the status of a request |
| `!purge <username>` | Delete your own ZNC account (same nick and host as the request) |

### Admin commands

| Command | Description |
|---|---|
| `!confirm <username>` | Approve a request and provision the ZNC account |
| `!deny <username> [reason]` | Deny a pending request |
| `!deluser <username>` | Delete a confirmed account |
| `!pending` | List all pending requests |
| `!listusers` | List all confirmed accounts with last-seen dates |
| `!adddenied <network>` | Block a network name from being requested |
| `!removedenied <network>` | Remove a network from the block list |
| `!listdenied` | Show the blocked network list |
| `!checkstale` | Manually trigger inactive account cleanup |
| `!info <user>` | Attached clients, networks, last login, block state, vhost |
| `!online` | Who has a client attached right now |
| `!audit` | Compare ZNC's users with the bot's accounts |
| `!resetpass <user>` | New password, sent by email (else told to you in private) |
| `!block <user>` / `!unblock <user>` | Suspend an account without deleting it |
| `!addnetwork <user> <network> <server> <port> [#channels]` | Add a network |
| `!delnetwork <user> <network>` | Remove a network |
| `!addchan` / `!delchan <user> <network> <#channel>` | Manage channels |
| `!reconnect <user> <network>` | Reconnect a stuck network |
| `!setvhost <user> <slot>` | Move an account to another free vhost |

If another loaded plugin has a command of the same name, use `zncmanager <command>`.
`resetpass`, `block`, `unblock` and `setvhost` work only on accounts the bot manages.

Admins are Limnoria users with `owner`, `admin`, or op (`+o`) in the configured admin channel.

## How it works

1. A user runs `!request` in the request channel
2. The bot validates input, checks rate limits and the denied-network list, and stores the request
3. Admins are notified in the admin channel
4. An admin runs `!confirm` — the bot sends provisioning commands to ZNC's `*controlpanel` module and posts the credentials in the admin channel
5. A daily task removes accounts that ZNC itself has not seen for more than `inactiveDays` days
   (attached and blocked accounts are kept; if ZNC cannot be read, nothing is deleted)

Commands can be typed on any network the bot is on; the ZNC work is always sent over
`zncNetwork`, and success is reported only when ZNC confirms it.

---

## GitHubWatch

A plugin that polls one or more GitHub repos and announces new pushes, opened issues, and opened/merged pull requests to a channel. Uses the repo-level [Events API](https://docs.github.com/en/rest/activity/events) — one request per repo per poll covers all three activity types together. Runs its own dedicated background thread for polling, so a slow GitHub API response never stalls the bot's IRC connection.

Genuinely standalone: no dependency on any other plugin, in this repo or elsewhere — only needs `supybot` and `aiohttp`.

### Requirements

- Limnoria IRC bot
- `aiohttp` (`pip install aiohttp`)

### Installation

Copy the `GitHubWatch` directory into your Limnoria plugins folder:

```bash
cp -r GitHubWatch /path/to/limnoria/plugins/
```

Then load it in IRC:

```
load GitHubWatch
```

### Configuration

```
config plugins.GitHubWatch.repos               "owner/repo1 owner/repo2"
config plugins.GitHubWatch.channel              #channel
config network <network> plugins.GitHubWatch.channel #channel   (per-network override, optional)
config plugins.GitHubWatch.pollIntervalSecs     120
config plugins.GitHubWatch.maxCommitsShown      3
config plugins.GitHubWatch.announcePushes       True
config plugins.GitHubWatch.announceIssues       True
config plugins.GitHubWatch.announcePullRequests True
```

Ships inert by default — `repos` is empty, so nothing is announced until configured.

A **private** repo needs a token (the Events API returns `repo_not_found`, not a 403, for a private repo polled unauthenticated). Unauthenticated GitHub allows 60 requests/hour/IP; with a token it's 5000/hour. Put the token in a gitignored `secrets.json` next to the bot's runtime directory (path set by `plugins.GitHubWatch.secretsPath`, default `secrets.json`):

```json
{"github_token": "ghp_..."}
```

or set the `SHILD_GITHUB_TOKEN` environment variable instead (takes precedence over the file — the env var's name is a holdover from the private bot this plugin was originally built for; it works identically here).

### Commands

| Command | Description |
|---|---|
| `!githubwatchstatus` | Per-repo poll health — last poll result, last announced event per type |

### Notes

- Each event type (pushes, issues, PRs) tracks its own polling cursor — GitHub allocates event ids from structurally different numeric ranges per type, so a single combined "highest id seen" cursor across all types would silently miss lower-id-range types forever once a higher-id-range type (pushes are usually the most frequent) had been seen once. See `github.py`'s `relevant_events()` docstring for the full explanation.
- Only `opened` issues and `opened`/merged-`closed` pull requests are announced — the API fires an event for every state change (labeled, assigned, etc.), which would be noise for an IRC channel.
- State (per-repo, per-event-type polling cursor) persists to a JSON file (`plugins.GitHubWatch.statePath`, default `github_watch_state.json`) so a restart doesn't replay or lose history.

## License

MIT

---

## ZNCWatch

Announces in a channel when someone logs in to your ZNC (with user, network and IP address), when
a login fails, and when ZNC connects to or loses an IRC network.

It has two parts: the ZNC module `znc/eventfeed.py` writes each event to the system journal, and
the plugin reads the journal with `journalctl`.

1. Copy `ZNCWatch/znc/eventfeed.py` to `<znc datadir>/modules/` (ZNC needs `modpython`), then as
   a ZNC admin: `/msg *status LoadMod --type=global eventfeed`
2. The bot's system account must be able to read the journal (group `adm` or `systemd-journal`).
3. Copy `ZNCWatch` into the bot's plugins folder, `load ZNCWatch`, then set:

```
config plugins.ZNCWatch.network <bot network name>
config plugins.ZNCWatch.channel #yourchannel
config plugins.ZNCWatch.ignoreLogins botuser@192.0.2.1
```

Failed logins are always announced, except entries in `ignoreFailedLogins` (`user@ip`, wildcards
allowed). Use it only for something you run yourself that probes ZNC, such as a nightly vulnerability
scan, and keep each entry as narrow as possible:

```
config plugins.ZNCWatch.ignoreFailedLogins admin@192.0.2.1 maint@192.0.2.1
```

Everyone in that channel sees usernames and IP addresses. Repeated messages are said once per
minute, and at most 10 lines per minute are sent.

## ChanFix

Not a Limnoria plugin: a small standalone service for UnrealIRCd 6 (needs Bun) that gives an
unregistered channel its regular ops back, with `requestop` and `canfix` commands. See [ChanFix/README.md](ChanFix/README.md).

# ChanFix

A small service for **UnrealIRCd 6** that gives a channel its ops back. It links to the server like
NickServ and ChanServ do (it is not a bot in your channels), learns who the regular operators are,
and ops them again when the channel has none. Inspired by
[Undernet's Chanfix](https://www.undernet.org/help/faq_chanfix.php).

**Registered channels (`+r`) are never touched.** ChanServ looks after those.

## How it decides
- Every 5 minutes, each NickServ account that is op in an unregistered channel with 4 or more users
  gets one point. People who are not logged in earn nothing.
- A channel earns nothing until it has existed for 2 days (`minAgeDays`), so short-lived channels stay
  out of the database. A channel that empties and is created again waits anew.
- A score that is not refreshed for 14 days is dropped.
- A **regular** has at least 6 points (30 minutes) and at least 30% of the channel's best score.
- A channel with no op goes into a queue, and one channel is fixed every 2 seconds: up to 5 regulars
  who are present are opped, best first.
- The channel is told when it is queued, when it is fixed, or that it is waiting for a regular.
- A fixed channel cannot be fixed again for 5 minutes.
- Automatic fixes never remove modes, bans or ops.

## Commands
Send them with `/msg ChanFix <command>`.

| Command | Who | What it does |
|---|---|---|
| `canfix #channel` | logged in | lists the accounts that may ask for a fix, with when each was first and last op (UTC) |
| `requestop #channel` | logged in | asks for a fix; see below |
| `requestop #channel notify` | logged in | the same, and calls the regulars who are online but outside |
| `score #channel` | IRC operators | shows the scores |
| `fix #channel` | IRC operators | ops the channel's present regulars now |

## REQUESTOP
You must be one of the channel's ten best scorers and a regular. It is refused while a regular, or
anyone with a score at least as high as yours, is op.

If someone else holds op, or modes or bans keep people out, an accepted request first removes:
- all ops (owner, admin, op, halfop)
- the modes `+i +k +l +m +M +R +z +L`
- all bans

That needs **36 points (about 3 hours as op)**. The channel and the report channel are told who asked.
Then the regulars who are there get op.

> **Know this before you install it.** An operator who never logs in to NickServ has no score, so
> ChanFix cannot tell them from a stranger: a logged-in user with 36 points can have their ops removed.
> Tell your channel operators to log in, or register the channel with ChanServ.

## Needs
- [Bun](https://bun.sh) (tested with 1.3.11); no other dependencies
- UnrealIRCd 6 (tested with 6.2.8)
- Services that set accounts (tested with Anope 2.0.21)

## Install
**1. Add to `unrealircd.conf`**, with your own long random password, then rehash:

    listen { ip *; port 7000; options { serversonly; } }   // skip if you already have one
    link chanfix.example.net { incoming { mask <address of ChanFix>; } password "<link password>"; class servers; }
    ulines { chanfix.example.net; }

Keep port 7000 reachable only by your services.

**2. Configure:**

    cp config.example.json config.json
    chmod 600 config.json        # it holds the link password

**3. Run:**

    bun src/main.ts config.json

With Docker Compose, next to your IRC server:

    chanfix:
      image: oven/bun:1.3.11
      restart: unless-stopped
      user: "1000:1000"
      working_dir: /app
      command: ["bun", "src/main.ts", "config.json"]
      volumes:
        - ./chanfix:/app:ro
        - ./chanfix/data:/app/data   # set "database": "/app/data/chanfix.db"

## Settings
| Key | Default | Meaning |
|---|---|---|
| `uplink.host`, `uplink.port` | | your server's link port |
| `uplink.scoreMs` | 300000 | how often points are given |
| `uplink.fixMs` | 30000 | how often it looks for channels with no op |
| `uplink.queueMs` | 2000 | time between two fixes |
| `service.name`, `service.sid`, `service.password` | | must match the `link` block; `sid` is unique on the network |
| `service.channel` | none | report channel; ChanFix sits there as op |
| `service.cooldownSec` | 300 | wait before a channel can be fixed again |
| `service.helpChannel` | `#help` | named in refusal messages |
| `database` | `chanfix.db` | where scores are kept |
| `rules.minUsers` | 4 | smaller channels are not scored |
| `rules.expireDays` | 14 | unused scores are dropped |
| `rules.minScore`, `rules.topShare` | 6, 0.3 | what makes a regular |
| `rules.maxOps` | 5 | most users opped in one fix |
| `rules.clearScore` | 36 | points needed to remove ops, modes and bans |

## Test
    bun test ./test/unit.test.ts

## Limits
Not tested with several linked servers or a TLS link. The queue and waiting times are kept in memory and
start empty after a restart; scores are saved.

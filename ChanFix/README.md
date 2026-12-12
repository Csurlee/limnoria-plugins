# ChanFix

A small services server for UnrealIRCd 6. It gives an unregistered channel its regular ops back
when it has no op left. Registered channels (+r) are left to ChanServ. Inspired by
[Undernet's Chanfix](https://www.undernet.org/help/faq_chanfix.php).

## How it decides
- Every 5 minutes, each NickServ account that is op in an unregistered channel with 4+ users gets a point.
- Scores not refreshed for 14 days are dropped.
- A channel with no op: up to 5 present accounts with at least 6 points (30 minutes) and at least
  30% of the top score are opped, best first.
- IRC operators: `/msg ChanFix score #channel`, `/msg ChanFix fix #channel`.

With `service.channel` set (for example `#opers`), ChanFix sits there as op and reports each fix.

Opless channels wait in a queue and one is fixed every 2 seconds (`uplink.queueMs`). The channel is
told when it is queued, when it is fixed, or that it is waiting for a regular operator.

A fixed channel cannot be fixed again for 5 minutes (`service.cooldownSec`), so it can't be overloaded
with repeat fixes.

Logged-in users can ask with `/msg ChanFix requestop #channel`. It works for one of the channel's ten
top scorers with a high enough score, when the channel has no op. It never removes ops or modes.
`/msg ChanFix canfix #channel` lists the accounts that may ask.

## Needs
Bun, UnrealIRCd 6 (tested 6.2.8), services that set accounts (tested with Anope 2.0.21).

In `unrealircd.conf`, plus a `serversonly` listener:

    link chanfix.example.net { incoming { mask <address of this service>; } password "<link password>"; class servers; }
    ulines { chanfix.example.net; }

## Run
    cp config.example.json config.json   # set host, port, name and password; chmod 600
    bun src/main.ts config.json

## Test
    bun test ./test/unit.test.ts

## Limits
It never removes modes or bans, has no REQUESTOP "contact" option, and was not tested with several linked servers.

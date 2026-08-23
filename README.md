# ZNCManager

A [Limnoria](https://github.com/progval/Limnoria) plugin for managing ZNC IRC bouncer accounts directly from IRC. Users can request accounts in a channel; admins confirm or deny them. Inactive accounts are automatically removed after a configurable number of days.

## Requirements

- Limnoria IRC bot
- ZNC bouncer with the `controlpanel` module loaded globally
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
| `!purge <username>` | Delete your own ZNC account |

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

Admins are Limnoria users with `owner`, `admin`, or op (`+o`) in the configured admin channel.

## How it works

1. A user runs `!request` in the request channel
2. The bot validates input, checks rate limits and the denied-network list, and stores the request
3. Admins are notified in the admin channel
4. An admin runs `!confirm` — the bot sends provisioning commands to ZNC's `*controlpanel` module and posts the credentials in the admin channel
5. A daily task removes accounts that have been inactive for more than `inactiveDays` days

## License

MIT

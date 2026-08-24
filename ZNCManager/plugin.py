import os
import re
import time
import random
import string
import sqlite3
import smtplib
import threading
import calendar
import subprocess
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

import supybot.conf as conf
import supybot.world as world
import supybot.ircdb as ircdb
import supybot.ircmsgs as ircmsgs
import supybot.ircutils as ircutils
import supybot.schedule as schedule
import supybot.callbacks as callbacks
from supybot.commands import wrap, optional, rest, getopts


_RE_USERNAME = re.compile(r'^[A-Za-z][A-Za-z0-9_]{0,15}$')
_RE_EMAIL    = re.compile(r'^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$')
_RE_PORT     = re.compile(r'^\+?\d+$')

_VHOST_ULA_PREFIX = 'fd10:0:10'
_VHOST_VIP_PREFIX = '2a02:8070:2780:18e0'
_VHOST_ULA_START  = 0x13
_VHOST_VIP_START  = 0xcc03
_VHOST_SLOT_START = 3
_VHOST_COUNT      = 20
_IDENT_HELPER     = '/usr/local/bin/znc-set-ident'


def _day_start():
    """Unix timestamp of 00:00:00 UTC today."""
    t = time.gmtime()
    return calendar.timegm((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0, 0))


def _randpw(length=16):
    chars = string.ascii_letters + string.digits
    return ''.join(random.SystemRandom().choice(chars) for _ in range(length))


class ZNCManager(callbacks.Plugin):
    """ZNC account management: request, confirm, deny, purge, and auto-cleanup."""

    threaded = True

    def __init__(self, irc):
        self.__parent = super(ZNCManager, self)
        self.__parent.__init__(irc)
        self._db_lock = threading.Lock()
        self._db = None
        self._open_db()
        try:
            schedule.addPeriodicEvent(
                self._stale_check_task, 86400, 'ZNCManager_stale', now=False)
        except AssertionError:
            pass

    # ------------------------------------------------------------------
    # Database helpers
    # ------------------------------------------------------------------

    def _db_path(self):
        data_dir = conf.supybot.directories.data()
        return os.path.join(data_dir, 'ZNCManager.db')

    def _open_db(self):
        path = self._db_path()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.isolation_level = None
        self._db.row_factory = sqlite3.Row
        c = self._db.cursor()
        c.executescript("""
            CREATE TABLE IF NOT EXISTS accounts (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                username       TEXT    UNIQUE NOT NULL COLLATE NOCASE,
                email          TEXT,
                network        TEXT    NOT NULL,
                server         TEXT    NOT NULL,
                port           TEXT    NOT NULL,
                requestor_nick TEXT    NOT NULL,
                requestor_host TEXT    NOT NULL,
                status         TEXT    NOT NULL DEFAULT 'pending',
                admin_nick     TEXT,
                password       TEXT,
                created_at     REAL    NOT NULL,
                updated_at     REAL    NOT NULL,
                last_seen      REAL,
                vhost_slot     INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_accounts_username
                ON accounts(username COLLATE NOCASE);
            CREATE INDEX IF NOT EXISTS idx_accounts_status
                ON accounts(status);
            CREATE TABLE IF NOT EXISTS denied_networks (
                network TEXT PRIMARY KEY COLLATE NOCASE
            );
            CREATE TABLE IF NOT EXISTS host_requests (
                host          TEXT PRIMARY KEY,
                request_count INTEGER NOT NULL DEFAULT 1,
                last_request  REAL    NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vhosts (
                slot     INTEGER PRIMARY KEY,
                ula_ip   TEXT NOT NULL,
                vip      TEXT NOT NULL,
                service  TEXT NOT NULL,
                username TEXT
            );
        """)
        # Migration: add vhost_slot to existing installs
        try:
            c.execute("ALTER TABLE accounts ADD COLUMN vhost_slot INTEGER")
        except sqlite3.OperationalError:
            pass
        c.close()
        self._populate_vhosts()

    def _populate_vhosts(self):
        for i in range(_VHOST_COUNT):
            slot = _VHOST_SLOT_START + i
            ula  = '{}::{:x}'.format(_VHOST_ULA_PREFIX, _VHOST_ULA_START + i)
            vip  = '{}::{:x}'.format(_VHOST_VIP_PREFIX, _VHOST_VIP_START + i)
            svc  = 'oidentd-slot{}'.format(slot)
            self._db_execute(
                "INSERT OR IGNORE INTO vhosts (slot, ula_ip, vip, service, username) "
                "VALUES (?, ?, ?, ?, NULL)",
                (slot, ula, vip, svc))

    def _db_execute(self, sql, params=()):
        with self._db_lock:
            c = self._db.cursor()
            c.execute(sql, params)
            result = c.fetchall()
            c.close()
            return result

    def _db_one(self, sql, params=()):
        rows = self._db_execute(sql, params)
        return rows[0] if rows else None

    def die(self):
        try:
            schedule.removeEvent('ZNCManager_stale')
        except Exception:
            pass
        try:
            self._db.close()
        except Exception:
            pass
        self.__parent.die()

    # ------------------------------------------------------------------
    # ZNC controlpanel helpers
    # ------------------------------------------------------------------

    def _cp(self, irc, cmd):
        prefix = self.registryValue('controlpanelPrefix')
        target = '{}controlpanel'.format(prefix)
        irc.sendMsg(ircmsgs.privmsg(target, cmd))

    def _provision_account(self, irc, username, password, network, server, port,
                           bind_host=None):
        realname = self.registryValue('defaultRealName').replace('{username}', username)
        quitmsg  = self.registryValue('defaultQuitMsg')
        self._cp(irc, 'AddUser {} {}'.format(username, password))
        self._cp(irc, 'Set RealName {} {}'.format(username, realname))
        self._cp(irc, 'Set Ident {} {}'.format(username, username))
        self._cp(irc, 'Set DenySetRealName {} true'.format(username))
        self._cp(irc, 'Set DenySetIdent {} true'.format(username))
        self._cp(irc, 'Set DenyAddNetwork {} true'.format(username))
        self._cp(irc, 'Set DenyLoadMod {} true'.format(username))
        self._cp(irc, 'Set DenySetBindHost {} true'.format(username))
        self._cp(irc, 'Set QuitMsg {} {}'.format(username, quitmsg))

        if bind_host:
            self._cp(irc, 'Set BindHost {} {}'.format(username, bind_host))
        else:
            bind_hosts = list(self.registryValue('bindHosts'))
            if bind_hosts:
                chosen = random.choice(bind_hosts)
                self._cp(irc, 'Set BindHost {} {}'.format(username, chosen))

        self._cp(irc, 'AddNetwork {} {}'.format(username, network))
        self._cp(irc, 'AddServer {} {} {} {}'.format(username, network, server, port))

        for mod in self.registryValue('defaultModules'):
            self._cp(irc, 'LoadModule {} {}'.format(username, mod))

        for mod in self.registryValue('defaultNetModules'):
            self._cp(irc, 'LoadNetModule {} {} {}'.format(username, network, mod))

    def _delete_znc_user(self, irc, username):
        self._cp(irc, 'DelUser {}'.format(username))

    # ------------------------------------------------------------------
    # oidentd vhost helper
    # ------------------------------------------------------------------

    def _update_oidentd_slot(self, slot, ident):
        try:
            result = subprocess.run(
                ['sudo', _IDENT_HELPER, str(slot), ident],
                capture_output=True, text=True, timeout=15)
            if result.returncode != 0:
                self.log.warning(
                    'ZNCManager: znc-set-ident slot %s failed: %s', slot, result.stderr.strip())
            else:
                self.log.info(
                    'ZNCManager: oidentd slot %s updated to %s', slot, ident)
        except Exception as e:
            self.log.warning('ZNCManager: oidentd update error: %s', e)

    def _release_vhost_slot(self, username):
        row = self._db_one(
            "SELECT slot FROM vhosts WHERE username=? COLLATE NOCASE", (username,))
        if row:
            slot = row['slot']
            placeholder = 'slot{}'.format(slot)
            self._db_execute(
                "UPDATE vhosts SET username=NULL WHERE slot=?", (slot,))
            world.SupyThread(
                target=self._update_oidentd_slot,
                args=(slot, placeholder)).start()

    # ------------------------------------------------------------------
    # Permission helpers
    # ------------------------------------------------------------------

    def _is_admin(self, irc, msg):
        if ircdb.checkCapability(msg.prefix, 'owner'):
            return True
        if ircdb.checkCapability(msg.prefix, 'admin'):
            return True
        admin_chan = self.registryValue('adminChannel')
        if admin_chan:
            cap = ircdb.makeChannelCapability(admin_chan, 'op')
            if ircdb.checkCapability(msg.prefix, cap):
                return True
        return False

    # ------------------------------------------------------------------
    # IRC event handlers
    # ------------------------------------------------------------------

    def doJoin(self, irc, msg):
        self._update_last_seen(msg.nick)

    def doPrivmsg(self, irc, msg):
        if ircutils.isChannel(msg.args[0]):
            self._update_last_seen(msg.nick)

    def _update_last_seen(self, nick):
        self._db_execute(
            "UPDATE accounts SET last_seen=?, updated_at=? "
            "WHERE status='confirmed' AND username=? COLLATE NOCASE",
            (time.time(), time.time(), nick))

    def doNotice(self, irc, msg):
        prefix = self.registryValue('controlpanelPrefix')
        src = msg.nick or ''
        if src.lower() == '{}controlpanel'.format(prefix).lower():
            text = msg.args[1] if len(msg.args) > 1 else ''
            if 'error' in text.lower():
                self.log.warning('ZNCManager: controlpanel error: %s', text)
            else:
                self.log.debug('ZNCManager: controlpanel: %s', text)

    # ------------------------------------------------------------------
    # Stale user cleanup
    # ------------------------------------------------------------------

    def _stale_check_task(self):
        cutoff = time.time() - self.registryValue('inactiveDays') * 86400
        rows = self._db_execute(
            "SELECT username FROM accounts "
            "WHERE status='confirmed' AND last_seen IS NOT NULL AND last_seen < ?",
            (cutoff,))
        if not rows:
            return
        pruned = []
        for row in rows:
            username = row['username']
            self._release_vhost_slot(username)
            for irc in world.ircs:
                self._delete_znc_user(irc, username)
                break
            self._db_execute(
                "DELETE FROM accounts WHERE username=? COLLATE NOCASE",
                (username,))
            pruned.append(username)
        if pruned:
            admin_chan = self.registryValue('adminChannel')
            msg_text = 'Pruned {} inactive account(s): {}'.format(
                len(pruned), ', '.join(pruned))
            self.log.info('ZNCManager: %s', msg_text)
            if admin_chan:
                for irc in world.ircs:
                    irc.queueMsg(ircmsgs.privmsg(admin_chan, msg_text))
                    break

    # ------------------------------------------------------------------
    # Email helper
    # ------------------------------------------------------------------

    def _send_email(self, to_addr, subject, body):
        host = self.registryValue('smtp.host')
        if not host:
            return
        port     = self.registryValue('smtp.port')
        user     = self.registryValue('smtp.user')
        password = self.registryValue('smtp.password')
        from_addr = self.registryValue('smtp.from') or user
        try:
            msg = MIMEMultipart()
            msg['From']    = from_addr
            msg['To']      = to_addr
            msg['Subject'] = subject
            msg.attach(MIMEText(body, 'plain'))
            with smtplib.SMTP(host, port, timeout=15) as smtp:
                smtp.ehlo()
                smtp.starttls()
                if user:
                    smtp.login(user, password)
                smtp.sendmail(from_addr, [to_addr], msg.as_string())
        except Exception as e:
            self.log.warning('ZNCManager: email send failed: %s', e)

    # ------------------------------------------------------------------
    # User commands
    # ------------------------------------------------------------------

    def vhosts(self, irc, msg, args):
        """(no arguments)

        List available vhost slots. Use the slot number with !request to
        pick a specific vhost. Admins see full assignment info.
        """
        if self._is_admin(irc, msg):
            rows = self._db_execute(
                "SELECT slot, vip, username FROM vhosts ORDER BY slot")
            if not rows:
                irc.reply('No vhosts configured.')
                return
            parts = ['slot{}: {} — {}'.format(
                r['slot'], r['vip'], r['username'] or 'free') for r in rows]
        else:
            rows = self._db_execute(
                "SELECT slot, vip FROM vhosts WHERE username IS NULL ORDER BY slot")
            if not rows:
                irc.reply('No vhost slots are currently available.')
                return
            parts = ['slot{}: {}'.format(r['slot'], r['vip']) for r in rows]
            irc.reply('Available vhosts ({} free):'.format(len(rows)))

        for i in range(0, len(parts), 3):
            irc.reply(' | '.join(parts[i:i+3]), prefixNick=False)

    vhosts = wrap(vhosts, [])

    def request(self, irc, msg, args, username, email, network, server, port, slot):
        """<username> <email> <network> <server> <port> [<slot>]

        Request a ZNC account. Port may be prefixed with + for SSL
        (e.g. +6697). Optionally specify a vhost slot number from !vhosts.
        Example: !request Alice alice@example.com libera irc.libera.chat +6697 5
        """
        req_chan  = self.registryValue('requestChannel')
        admin_chan = self.registryValue('adminChannel')

        if not _RE_USERNAME.match(username):
            irc.reply(
                'Invalid username. Must start with a letter, max 16 characters, '
                'letters/digits/underscores only.',
                prefixNick=True)
            return
        if not _RE_EMAIL.match(email):
            irc.reply('Invalid email address.', prefixNick=True)
            return
        if not _RE_PORT.match(port):
            irc.reply(
                'Invalid port. Use digits, optionally prefixed with + for SSL '
                '(e.g. 6667 or +6697).',
                prefixNick=True)
            return

        # Denied network check
        denied = self._db_one(
            "SELECT 1 FROM denied_networks WHERE network=? COLLATE NOCASE",
            (network,))
        if denied:
            irc.reply(
                'Requests for network \'{}\' are not accepted.'.format(network),
                prefixNick=True)
            return

        # Per-host limit
        host = msg.host
        max_per_host = self.registryValue('maxRequestsPerHost')
        host_row = self._db_one(
            "SELECT request_count FROM host_requests WHERE host=?", (host,))
        if host_row and host_row['request_count'] >= max_per_host:
            irc.reply(
                'Your host has already reached the maximum of {} request(s).'
                .format(max_per_host),
                prefixNick=True)
            return

        # Daily limit
        day_start = _day_start()
        today_count = self._db_one(
            "SELECT COUNT(*) as cnt FROM accounts WHERE created_at >= ?",
            (day_start,))
        if today_count and today_count['cnt'] >= self.registryValue('maxRequestsPerDay'):
            irc.reply(
                'Daily request limit reached. Please try again tomorrow.',
                prefixNick=True)
            return

        # Username taken
        existing = self._db_one(
            "SELECT status FROM accounts WHERE username=? COLLATE NOCASE",
            (username,))
        if existing:
            irc.reply(
                'Username \'{}\' is already taken or pending.'.format(username),
                prefixNick=True)
            return

        # Vhost slot resolution
        vhost_row = None
        if slot is not None:
            slot_num = re.sub(r'[^0-9]', '', str(slot))
            if not slot_num:
                irc.reply(
                    'Invalid slot number. Use !vhosts to see available slots.',
                    prefixNick=True)
                return
            slot_num = int(slot_num)
            vhost_row = self._db_one(
                "SELECT slot, ula_ip, vip FROM vhosts "
                "WHERE slot=? AND username IS NULL", (slot_num,))
            if not vhost_row:
                irc.reply(
                    'Slot {} is not available. Use !vhosts to see free slots.'
                    .format(slot_num),
                    prefixNick=True)
                return
        else:
            vhost_row = self._db_one(
                "SELECT slot, ula_ip, vip FROM vhosts "
                "WHERE username IS NULL ORDER BY slot LIMIT 1")

        now = time.time()
        self._db_execute(
            "INSERT INTO accounts "
            "(username, email, network, server, port, requestor_nick, requestor_host, "
            "status, created_at, updated_at, vhost_slot) "
            "VALUES (?,?,?,?,?,?,?,'pending',?,?,?)",
            (username, email, network, server, port, msg.nick, host, now, now,
             vhost_row['slot'] if vhost_row else None))

        if vhost_row:
            self._db_execute(
                "UPDATE vhosts SET username=? WHERE slot=?",
                (username, vhost_row['slot']))

        if host_row:
            self._db_execute(
                "UPDATE host_requests SET request_count=request_count+1, "
                "last_request=? WHERE host=?", (now, host))
        else:
            self._db_execute(
                "INSERT INTO host_requests (host, request_count, last_request) "
                "VALUES (?, 1, ?)", (host, now))

        vhost_info = ' vhost: {}'.format(vhost_row['vip']) if vhost_row else ''
        irc.reply(
            'Success! Your new ZNC with ident ({}){} will now be handled by a '
            'staff member. You will receive a response via email within 12 hours, '
            'usually sooner. Please check your spam folder as well!'.format(
                username, vhost_info),
            prefixNick=True)

        if admin_chan:
            irc.queueMsg(ircmsgs.privmsg(
                admin_chan,
                '[ZNC REQUEST] {} requests account \'{}\' ({}) on {}/{}:{}{} '
                '— !confirm {} or !deny {}'.format(
                    msg.nick, username, email, network, server, port,
                    ' vhost={}'.format(vhost_row['vip']) if vhost_row else '',
                    username, username)))

        body = (
            'Hello {},\n\n'
            'We have received your ZNC bouncer account request.\n\n'
            'Your request is now being reviewed by our staff and will be '
            'processed shortly. You will receive another email once your '
            'account is ready.\n\n'
            '--- Request details ---\n'
            'Username: {}\n'
            'Network:  {}\n'
            'Server:   {}:{}\n'
            '{}'
            '\nPlease check your spam folder if you do not receive a '
            'follow-up email within 12 hours.\n'
        ).format(username, username, network, server, port,
                 'Vhost:    {}\n'.format(vhost_row['vip']) if vhost_row else '')
        world.SupyThread(
            target=self._send_email,
            args=(email, 'Your ZNC request has been received', body)
        ).start()

    request = wrap(request, ['something', 'something', 'something',
                              'something', 'something', optional('something')])

    def status(self, irc, msg, args, username):
        """<username>

        Show the status of a ZNC account request.
        """
        row = self._db_one(
            "SELECT a.status, a.admin_nick, a.created_at, v.vip "
            "FROM accounts a LEFT JOIN vhosts v ON a.vhost_slot = v.slot "
            "WHERE a.username=? COLLATE NOCASE", (username,))
        if not row:
            irc.reply('No request found for \'{}\'.'.format(username))
            return
        status = row['status']
        admin  = row['admin_nick'] or 'unknown'
        ts     = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(row['created_at']))
        vip    = ' | vhost: {}'.format(row['vip']) if row['vip'] else ''
        if status == 'pending':
            irc.reply('\'{}\' — pending since {}{}.'.format(username, ts, vip))
        elif status == 'confirmed':
            irc.reply('\'{}\' — confirmed by {} on {}{}.'.format(
                username, admin, ts, vip))
        elif status == 'denied':
            irc.reply('\'{}\' — denied by {} on {}.'.format(username, admin, ts))
        else:
            irc.reply('\'{}\' — status: {}{}.'.format(username, status, vip))

    status = wrap(status, ['something'])

    def purge(self, irc, msg, args, username):
        """<username>

        Delete your own ZNC account. Admins may purge any account.
        """
        row = self._db_one(
            "SELECT requestor_nick, requestor_host, status FROM accounts "
            "WHERE username=? COLLATE NOCASE", (username,))
        if not row:
            irc.reply('No account found for \'{}\'.'.format(username))
            return
        if row['status'] != 'confirmed':
            irc.reply(
                'Account \'{}\' is not confirmed yet. '
                'Use !deny to cancel a pending request (admins only).'.format(username))
            return
        is_owner = ircutils.strEqual(msg.nick, row['requestor_nick'])
        if not is_owner and not self._is_admin(irc, msg):
            irc.reply('You can only purge your own account.', prefixNick=True)
            return
        host = row['requestor_host']
        self._release_vhost_slot(username)
        self._delete_znc_user(irc, username)
        self._db_execute(
            "DELETE FROM accounts WHERE username=? COLLATE NOCASE", (username,))
        self._db_execute(
            "DELETE FROM host_requests WHERE host=?", (host,))
        irc.reply('Account \'{}\' has been deleted.'.format(username))

    purge = wrap(purge, ['something'])

    # ------------------------------------------------------------------
    # Admin commands
    # ------------------------------------------------------------------

    def confirm(self, irc, msg, args, username):
        """<username>

        Approve a pending ZNC account request and provision the account.
        """
        if not self._is_admin(irc, msg):
            irc.reply('This command is restricted to admins.', prefixNick=True)
            return
        row = self._db_one(
            "SELECT a.username, a.email, a.network, a.server, a.port, "
            "a.vhost_slot, v.ula_ip, v.vip, v.slot "
            "FROM accounts a LEFT JOIN vhosts v ON a.vhost_slot = v.slot "
            "WHERE a.username=? COLLATE NOCASE AND a.status='pending'", (username,))
        if not row:
            irc.reply(
                'No pending request found for \'{}\'.'.format(username))
            return

        password   = _randpw(16)
        bind_host  = row['ula_ip']  # None if no vhost slot assigned
        self._provision_account(
            irc, row['username'], password,
            row['network'], row['server'], row['port'],
            bind_host=bind_host)

        if row['slot'] is not None:
            world.SupyThread(
                target=self._update_oidentd_slot,
                args=(row['slot'], row['username'])).start()

        now = time.time()
        self._db_execute(
            "UPDATE accounts SET status='confirmed', admin_nick=?, password=?, "
            "last_seen=?, updated_at=? WHERE username=? COLLATE NOCASE",
            (msg.nick, password, now, now, username))

        znc_host = self.registryValue('zncHost')
        znc_port = self.registryValue('zncPort')
        znc_ssl  = self.registryValue('zncSSLPort')
        if znc_ssl:
            port_info = 'SSL: {}:{}'.format(znc_host, znc_ssl)
        elif znc_port:
            port_info = '{}:{}'.format(znc_host, znc_port)
        else:
            port_info = znc_host

        vhost_info = ' | vhost: {}'.format(row['vip']) if row['vip'] else ''
        irc.reply(
            'Confirmed {}. Login — {} | user: {} | pass: {}{}'.format(
                username, port_info, row['username'], password, vhost_info))

        req_chan = self.registryValue('requestChannel')
        if req_chan:
            irc.queueMsg(ircmsgs.privmsg(
                req_chan,
                '{} has been accepted by @{}. Please check your email for your '
                'BNC details.'.format(username, msg.nick)))

        email = row['email']
        if email:
            if znc_ssl:
                port_line    = 'Port: {} (SSL)\n'.format(znc_ssl)
                pass_format  = '{}/{}:{}'.format(username, row['network'], password)
            elif znc_port:
                port_line    = 'Port: {}\n'.format(znc_port)
                pass_format  = '{}/{}:{}'.format(username, row['network'], password)
            else:
                port_line    = ''
                pass_format  = '{}/{}:{}'.format(username, row['network'], password)
            vhost_line = 'Vhost:    {}\n'.format(row['vip']) if row['vip'] else ''
            body = (
                'Hello {},\n\n'
                'Your ZNC bouncer account has been approved.\n\n'
                '--- Connection details ---\n'
                'Server:   {}\n'
                '{}'
                'Username: {}\n'
                'Password: {}\n'
                '{}'
                '\n--- How to connect ---\n'
                'Server password: {}\n\n'
                'If your client has separate fields:\n'
                '  Username: {}\n'
                '  Password: {}\n\n'
                'Having trouble? Ask in the channel where you requested your account.\n'
            ).format(
                username, znc_host, port_line, username, password,
                vhost_line, pass_format, username, password)
            world.SupyThread(
                target=self._send_email,
                args=(email, 'Your ZNC account is ready', body)
            ).start()

    confirm = wrap(confirm, ['something'])

    def adduser(self, irc, msg, args, username, email, network, server, port, channels):
        """<username> <email> <network> <server> <port> <#channel1 #channel2 ...>

        Instantly create and provision a ZNC account without a request.
        Channels are joined automatically. Admin only.
        """
        if not self._is_admin(irc, msg):
            irc.reply('This command is restricted to admins.', prefixNick=True)
            return

        if not _RE_USERNAME.match(username):
            irc.reply(
                'Invalid username. Must start with a letter, max 16 chars, '
                'letters/digits/underscores only.',
                prefixNick=True)
            return
        if not _RE_EMAIL.match(email):
            irc.reply('Invalid email address.', prefixNick=True)
            return
        if not _RE_PORT.match(port):
            irc.reply('Invalid port.', prefixNick=True)
            return

        existing = self._db_one(
            "SELECT status FROM accounts WHERE username=? COLLATE NOCASE",
            (username,))
        if existing:
            irc.reply(
                'Username \'{}\' is already taken.'.format(username),
                prefixNick=True)
            return

        chan_list = [c for c in channels.split() if c.startswith(('#', '&'))]

        vhost_row = self._db_one(
            "SELECT slot, ula_ip, vip FROM vhosts "
            "WHERE username IS NULL ORDER BY slot LIMIT 1")

        password = _randpw(16)
        now = time.time()

        self._db_execute(
            "INSERT INTO accounts "
            "(username, email, network, server, port, requestor_nick, requestor_host, "
            "status, admin_nick, password, created_at, updated_at, last_seen, vhost_slot) "
            "VALUES (?,?,?,?,?,?,?,'confirmed',?,?,?,?,?,?)",
            (username, email, network, server, port, msg.nick, msg.host,
             msg.nick, password, now, now, now,
             vhost_row['slot'] if vhost_row else None))

        if vhost_row:
            self._db_execute(
                "UPDATE vhosts SET username=? WHERE slot=?",
                (username, vhost_row['slot']))
            world.SupyThread(
                target=self._update_oidentd_slot,
                args=(vhost_row['slot'], username)).start()

        self._provision_account(
            irc, username, password, network, server, port,
            bind_host=vhost_row['ula_ip'] if vhost_row else None)

        for chan in chan_list:
            self._cp(irc, 'AddChan {} {} {}'.format(username, network, chan))

        znc_host = self.registryValue('zncHost')
        znc_port = self.registryValue('zncPort')
        znc_ssl  = self.registryValue('zncSSLPort')
        if znc_ssl:
            port_info = 'SSL: {}:{}'.format(znc_host, znc_ssl)
        elif znc_port:
            port_info = '{}:{}'.format(znc_host, znc_port)
        else:
            port_info = znc_host

        vhost_info = ' | vhost: {}'.format(vhost_row['vip']) if vhost_row else ''
        chan_info = ' | channels: {}'.format(' '.join(chan_list)) if chan_list else ''
        irc.reply(
            'Created {}. Login — {} | user: {} | pass: {}{}{}'.format(
                username, port_info, username, password, vhost_info, chan_info))

        if email:
            world.SupyThread(
                target=self._send_email,
                args=(email, 'Your ZNC account is ready', (
                    'Hello {},\n\n'
                    'Your ZNC bouncer account has been created.\n\n'
                    '--- Connection details ---\n'
                    'Server:   {}\n'
                    'Username: {}\n'
                    'Password: {}\n'
                    '{}'
                    '{}'
                    '\nServer password: {}/{}\n'
                ).format(
                    username, znc_host, username, password,
                    'Port: {} (SSL)\n'.format(znc_ssl) if znc_ssl else
                    'Port: {}\n'.format(znc_port) if znc_port else '',
                    'Vhost: {}\n'.format(vhost_row['vip']) if vhost_row else '',
                    username, password))
            ).start()

    adduser = wrap(adduser, ['something', 'something', 'something',
                              'something', 'something', rest('something')])

    def deny(self, irc, msg, args, username, reason):
        """<username> [<reason>]

        Deny a pending ZNC account request.
        """
        if not self._is_admin(irc, msg):
            irc.reply('This command is restricted to admins.', prefixNick=True)
            return
        row = self._db_one(
            "SELECT requestor_host FROM accounts WHERE username=? COLLATE NOCASE "
            "AND status='pending'", (username,))
        if not row:
            irc.reply('No pending request found for \'{}\'.'.format(username))
            return
        host = row['requestor_host']
        # Release vhost slot reserved during request
        self._db_execute(
            "UPDATE vhosts SET username=NULL WHERE username=? COLLATE NOCASE",
            (username,))
        self._db_execute(
            "DELETE FROM accounts WHERE username=? COLLATE NOCASE", (username,))
        self._db_execute(
            "DELETE FROM host_requests WHERE host=?", (host,))

        req_chan = self.registryValue('requestChannel')
        deny_msg = '{} — request denied by @{}{}.'.format(
            username, msg.nick,
            ': {}'.format(reason) if reason else '')
        irc.reply(deny_msg)
        if req_chan and req_chan != msg.args[0]:
            irc.queueMsg(ircmsgs.privmsg(req_chan, deny_msg))

    deny = wrap(deny, ['something', optional('text')])

    def deluser(self, irc, msg, args, username):
        """<username>

        Delete a confirmed ZNC account and remove it from the database.
        """
        if not self._is_admin(irc, msg):
            irc.reply('This command is restricted to admins.', prefixNick=True)
            return
        row = self._db_one(
            "SELECT status, requestor_host FROM accounts WHERE username=? COLLATE NOCASE",
            (username,))
        if not row:
            irc.reply('No account found for \'{}\'.'.format(username))
            return
        self._release_vhost_slot(username)
        self._delete_znc_user(irc, username)
        self._db_execute(
            "DELETE FROM accounts WHERE username=? COLLATE NOCASE", (username,))
        if row['requestor_host']:
            self._db_execute(
                "DELETE FROM host_requests WHERE host=?", (row['requestor_host'],))
        irc.reply('Account \'{}\' deleted.'.format(username))

    deluser = wrap(deluser, ['something'])

    def pending(self, irc, msg, args):
        """(no arguments)

        List all pending ZNC account requests.
        """
        if not self._is_admin(irc, msg):
            irc.reply('This command is restricted to admins.', prefixNick=True)
            return
        rows = self._db_execute(
            "SELECT a.username, a.requestor_nick, a.network, a.email, "
            "a.created_at, v.vip "
            "FROM accounts a LEFT JOIN vhosts v ON a.vhost_slot = v.slot "
            "WHERE a.status='pending' ORDER BY a.created_at")
        if not rows:
            irc.reply('No pending requests.')
            return
        parts = []
        for r in rows:
            ts = time.strftime('%m-%d %H:%M', time.gmtime(r['created_at']))
            vip = ' [{}]'.format(r['vip']) if r['vip'] else ''
            parts.append('{} ({}, {}, {}){} @ {}'.format(
                r['username'], r['requestor_nick'], r['email'], r['network'], vip, ts))
        irc.replies(parts, joiner=' | ', prefixNick=False)

    pending = wrap(pending, [])

    def listusers(self, irc, msg, args):
        """(no arguments)

        List all confirmed ZNC accounts.
        """
        if not self._is_admin(irc, msg):
            irc.reply('This command is restricted to admins.', prefixNick=True)
            return
        rows = self._db_execute(
            "SELECT a.username, a.network, a.admin_nick, a.last_seen, v.vip "
            "FROM accounts a LEFT JOIN vhosts v ON a.vhost_slot = v.slot "
            "WHERE a.status='confirmed' ORDER BY a.username")
        if not rows:
            irc.reply('No confirmed accounts.')
            return
        parts = []
        for r in rows:
            seen = (time.strftime('%Y-%m-%d', time.gmtime(r['last_seen']))
                    if r['last_seen'] else 'never')
            vip = ' [{}]'.format(r['vip']) if r['vip'] else ''
            parts.append('{} ({}, confirmed by {}, last seen: {}){}'.format(
                r['username'], r['network'], r['admin_nick'] or '?', seen, vip))
        irc.replies(parts, joiner=' | ', prefixNick=False)

    listusers = wrap(listusers, [])

    def adddenied(self, irc, msg, args, network):
        """<network>

        Add a network name to the denied list.
        """
        if not self._is_admin(irc, msg):
            irc.reply('This command is restricted to admins.', prefixNick=True)
            return
        self._db_execute(
            "INSERT OR REPLACE INTO denied_networks (network) VALUES (?)",
            (network.lower(),))
        irc.reply('Network \'{}\' added to deny list.'.format(network))

    adddenied = wrap(adddenied, ['something'])

    def removedenied(self, irc, msg, args, network):
        """<network>

        Remove a network name from the denied list.
        """
        if not self._is_admin(irc, msg):
            irc.reply('This command is restricted to admins.', prefixNick=True)
            return
        self._db_execute(
            "DELETE FROM denied_networks WHERE network=? COLLATE NOCASE",
            (network,))
        irc.reply('Network \'{}\' removed from deny list.'.format(network))

    removedenied = wrap(removedenied, ['something'])

    def listdenied(self, irc, msg, args):
        """(no arguments)

        List all networks on the deny list.
        """
        rows = self._db_execute("SELECT network FROM denied_networks ORDER BY network")
        if not rows:
            irc.reply('Deny list is empty.')
            return
        irc.reply('Denied networks: {}'.format(', '.join(r['network'] for r in rows)))

    listdenied = wrap(listdenied, [])

    def checkstale(self, irc, msg, args):
        """(no arguments)

        Manually trigger inactive account cleanup.
        """
        if not self._is_admin(irc, msg):
            irc.reply('This command is restricted to admins.', prefixNick=True)
            return
        self._stale_check_task()
        irc.reply('Stale account check complete.')

    checkstale = wrap(checkstale, [])


Class = ZNCManager

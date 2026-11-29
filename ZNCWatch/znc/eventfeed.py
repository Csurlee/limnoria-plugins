"""ZNC global module (modpython): reports logins and IRC connections to the
system journal as JSON, for the ZNCWatch Limnoria plugin.

Install: copy to <znc datadir>/modules/ and run
    /msg *status LoadMod --type=global eventfeed
"""
import json
import socket

import znc

IDENTIFIER = "znc-events"


def emit(**event):
    # A datagram straight to the journal: no openlog(), which would change
    # the syslog identity of the whole ZNC process.
    line = "<86>%s: %s" % (IDENTIFIER, json.dumps(event))
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(line.encode("utf-8", "replace"), "/dev/log")
    except OSError:
        pass  # never disturb ZNC over a lost report


class eventfeed(znc.Module):
    description = "Reports logins and IRC connections to the system journal"
    module_types = [znc.CModInfo.GlobalModule]

    def _event(self, kind, **extra):
        user = self.GetUser()
        network = self.GetNetwork()
        extra.setdefault("user", str(user.GetUsername()) if user else "")
        extra.setdefault("network", str(network.GetName()) if network else "")
        emit(event=kind, **extra)

    def OnClientLogin(self):
        self._event("login", ip=str(self.GetClient().GetRemoteIP()))

    def OnFailedLogin(self, username, remote_ip):
        emit(event="failed_login", user=str(username), network="", ip=str(remote_ip))

    def OnIRCConnected(self):
        self._event("irc_connected")

    def OnIRCDisconnected(self):
        self._event("irc_disconnected")

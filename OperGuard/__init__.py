"""OperGuard: network-wide actions for a bot that holds IRC operator status
(UnrealIRCd). IRC operators can ask the bot to ban, kill or shun, and it can
optionally turn a Shild/SpamGuard kick into a network ban."""

import supybot.world
from importlib import reload

__version__ = "0.1"
__author__ = supybot.authors.unknown
__contributors__ = {}
__url__ = ""

from . import detect
from . import evasion
from . import history
from . import config
from . import plugin
reload(detect)
reload(evasion)
reload(history)
reload(plugin)

if supybot.world.testing:
    from . import test

Class = plugin.Class
configure = config.configure

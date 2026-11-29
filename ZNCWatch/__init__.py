"""
ZNCWatch: announces ZNC logins, failed logins and IRC connections.
"""

import supybot
from supybot import world

__version__ = "0.1.0"
__author__ = supybot.authors.unknown
__contributors__ = {}
__url__ = "https://github.com/Csurlee/limnoria-plugins"

from . import events
from . import config
from . import plugin
from importlib import reload

reload(events)
reload(config)
reload(plugin)

if world.testing:
    from . import test

Class = plugin.Class
configure = config.configure

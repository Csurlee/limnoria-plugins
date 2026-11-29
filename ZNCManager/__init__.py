from supybot import world

from . import zncapi
from . import config
from . import plugin
from importlib import reload
reload(zncapi)
reload(plugin)

if world.testing:
    from . import test

Class = plugin.Class
configure = config.configure

import supybot.conf as conf
import supybot.registry as registry


def configure(advanced):
    from supybot.questions import something, yn
    conf.registerPlugin('ZNCManager', True)


ZNCManager = conf.registerPlugin('ZNCManager')

conf.registerGlobalValue(ZNCManager, 'requestChannel',
    registry.String('', """Channel where users submit !request commands."""))

conf.registerGlobalValue(ZNCManager, 'adminChannel',
    registry.String('', """Channel where admins receive request notifications and
    issue !confirm / !deny commands."""))

conf.registerGlobalValue(ZNCManager, 'zncHost',
    registry.String('', """Hostname of the ZNC server, shown to users."""))

conf.registerGlobalValue(ZNCManager, 'zncPort',
    registry.String('', """Non-SSL port of the ZNC server, shown to users."""))

conf.registerGlobalValue(ZNCManager, 'zncSSLPort',
    registry.String('', """SSL port of the ZNC server, shown to users."""))

conf.registerGlobalValue(ZNCManager, 'controlpanelPrefix',
    registry.String('*', """Prefix used by ZNC module names (e.g. * gives
    *controlpanel)."""))

conf.registerGlobalValue(ZNCManager, 'zncNetwork',
    registry.String('', """Name of the bot network that connects through ZNC
    (as a ZNC admin). All ZNC commands are sent there."""))

conf.registerGlobalValue(ZNCManager, 'inactiveDays',
    registry.PositiveInteger(30, """Days of inactivity before an account is
    automatically removed."""))

conf.registerGlobalValue(ZNCManager, 'maxRequestsPerHost',
    registry.PositiveInteger(1, """Maximum ZNC account requests allowed per
    connecting host."""))

conf.registerGlobalValue(ZNCManager, 'maxRequestsPerDay',
    registry.PositiveInteger(10, """Maximum total requests accepted per calendar
    day."""))

conf.registerGlobalValue(ZNCManager, 'bindHosts',
    registry.SpaceSeparatedSetOfStrings(set(), """Space-separated list of
    bind-hosts to assign randomly to new accounts. Leave empty to skip."""))

conf.registerGlobalValue(ZNCManager, 'defaultModules',
    registry.SpaceSeparatedSetOfStrings(set(), """Space-separated list of ZNC
    user-level modules to load for every new account."""))

conf.registerGlobalValue(ZNCManager, 'defaultNetModules',
    registry.SpaceSeparatedSetOfStrings(set(), """Space-separated list of ZNC
    network-level modules to load for every new account."""))

conf.registerGlobalValue(ZNCManager, 'defaultRealName',
    registry.String('{username}', """RealName set for new ZNC accounts.
    Use {username} as a placeholder for the account name."""))

conf.registerGlobalValue(ZNCManager, 'defaultQuitMsg',
    registry.String('Bye', """Quit message set for new ZNC accounts."""))

conf.registerGroup(ZNCManager, 'smtp')

conf.registerGlobalValue(ZNCManager.smtp, 'host',
    registry.String('', """SMTP server hostname. Leave empty to disable email
    entirely."""))

conf.registerGlobalValue(ZNCManager.smtp, 'port',
    registry.PositiveInteger(587, """SMTP server port."""))

conf.registerGlobalValue(ZNCManager.smtp, 'user',
    registry.String('', """SMTP login username."""))

conf.registerGlobalValue(ZNCManager.smtp, 'password',
    registry.String('', """SMTP login password."""))

conf.registerGlobalValue(ZNCManager.smtp, 'from',
    registry.String('', """From address used in outgoing email."""))

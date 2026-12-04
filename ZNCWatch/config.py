import supybot.conf as conf
import supybot.registry as registry


def configure(advanced):
    conf.registerPlugin('ZNCWatch', True)


ZNCWatch = conf.registerPlugin('ZNCWatch')

# All global on purpose: Limnoria can drop a per-network value that nothing
# has read since the bot started.
conf.registerGlobalValue(ZNCWatch, 'network',
    registry.String('', """Bot network the announcements are sent on."""))

conf.registerGlobalValue(ZNCWatch, 'channel',
    registry.String('', """Channel for the announcements. Everyone in it sees
    usernames and IP addresses. Empty disables announcing."""))

conf.registerGlobalValue(ZNCWatch, 'ignoreLogins',
    registry.SpaceSeparatedListOfStrings([], """user@ip patterns (wildcards
    allowed) whose successful logins are not announced, such as the bot's
    own. Failed logins are always announced unless they match
    ignoreFailedLogins."""))

conf.registerGlobalValue(ZNCWatch, 'ignoreFailedLogins',
    registry.SpaceSeparatedListOfStrings([], """user@ip patterns (wildcards
    allowed) whose failed logins are not announced, such as a vulnerability
    scanner you run yourself. Keep each entry as narrow as possible: any
    failed login that matches nothing here is still announced."""))

conf.registerGlobalValue(ZNCWatch, 'zncSystemUser',
    registry.String('znc', """System account ZNC runs as. Journal lines from
    any other account are ignored, so nobody else can fake events."""))

"""Installation tokens and the channels each one is granted.

The shared key is the operator's: it reaches every channel and the token administration. Each other bearer is an
installation token that reaches only the channels granted to it. Redis keeps a token's SHA-256 digest, never the
token itself, so the operator sees a token once, when it is issued."""
import hashlib
import secrets

from redis.exceptions import ResponseError

from polyagent_channels import identity, persistence
from polyagent_channels.identity import MAX_IDENTIFIER_LENGTH, is_identifier, validate_topics

TOKEN_KEY = 'channels:token:'
TOKEN_NAME_KEY = 'channels:token-name:'
GRANTS_KEY = 'channels:grants:'
NOT_GRANTED = identity.CHANNEL_NOT_GRANTED
TOKEN_EXISTS = 'token_exists'
TOKEN_UNKNOWN = 'token_unknown'
TOO_MANY_CHANNELS = 'too_many_channels'
ADMIN_ONLY = 'admin_only'
MAX_GRANTED_CHANNELS = 256
# Each script checks that the name exists, or does not, in the same atomic call that changes it.
ISSUE = """
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
redis.call('SET', KEYS[1], ARGV[1])
redis.call('SET', KEYS[2], ARGV[2])
redis.call('DEL', KEYS[3])
for index = 3, #ARGV do redis.call('SADD', KEYS[3], ARGV[index]) end
return 1
"""
# The grant set after the change holds at most ARGV[3] channels, or nothing changes.
CHANGE_GRANTS = """
local digest = redis.call('GET', KEYS[1])
if not digest then return false end
local grants = ARGV[2] .. digest
if ARGV[1] == 'SADD' then
  local added, seen = 0, {}
  for index = 4, #ARGV do
    if not seen[ARGV[index]] then
      seen[ARGV[index]] = true
      added = added + 1 - redis.call('SISMEMBER', grants, ARGV[index])
    end
  end
  if redis.call('SCARD', grants) + added > tonumber(ARGV[3]) then return {err = 'too_many_channels'} end
end
for index = 4, #ARGV do redis.call(ARGV[1], grants, ARGV[index]) end
return digest
"""
DELETE = """
local digest = redis.call('GET', KEYS[1])
if not digest then return 0 end
redis.call('DEL', KEYS[1], ARGV[1] .. digest, ARGV[2] .. digest)
return 1
"""


class AccessRefused(PermissionError):
    """A bearer reached a channel, session or operation it is not granted; the text is the client's error code."""


class TokenConflict(ValueError):
    """An administration request names a token that exists, or one that does not."""


class EveryChannel:
    """The shared key: every channel, every session and the token administration."""

    def permits(self, channel):
        return True

    def require_admin(self):
        return None

    def owner(self):
        return persistence.SHARED_KEY_OWNER

    def channels(self):
        return None

    def lease_grants(self):
        return None

    def visible(self, record):
        return True

    def shown(self, record):
        return record

    async def current(self):
        return self


class GrantedChannels:
    """An installation token, by its digest, and the channels granted to it when the grant was read."""

    def __init__(self, digest, channels):
        self._digest = digest
        self._granted = frozenset(channels)

    def permits(self, channel):
        return channel in self._granted

    def require_admin(self):
        raise AccessRefused(ADMIN_ONLY)

    def owner(self):
        """The digest, not the name: a revoked name issued again starts with no sessions."""
        return 'token:' + self._digest

    def channels(self):
        return sorted(self._granted)

    def lease_grants(self):
        return self._granted

    def visible(self, record):
        """A session is visible when it announced a topic on a granted channel; one with no topics is not."""
        return bool(self.shown(record)['topics'])

    def shown(self, record):
        """The record with only its topics on granted channels, so that no other room's topic is named."""
        return {**record, 'topics': [topic for topic in record.get('topics') or [] if self.permits(topic.split('/')[0])]}

    async def current(self):
        """The grant now; a revoked token reaches nothing."""
        return await digest_access(self._digest) or GrantedChannels(self._digest, [])


def require_channel(access, channel):
    if not access.permits(channel):
        raise AccessRefused(NOT_GRANTED)


def token_digest(token):
    return hashlib.sha256(token.encode('ascii')).hexdigest()


async def token_access(token):
    """The grant of a token when the request arrives, or None for a token that was never issued or was revoked."""
    return await digest_access(token_digest(token))


async def digest_access(digest):
    """A token revoked between the two reads has no grants left, so it reaches no channel."""
    if await persistence.redis.get(TOKEN_KEY + digest) is None:
        return None
    return GrantedChannels(digest, await persistence.redis.smembers(GRANTS_KEY + digest))


def validate_token_name(name):
    if not is_identifier(name):
        raise ValueError(f'name must use 1..{MAX_IDENTIFIER_LENGTH} ASCII letters, digits, _ or -')


def validate_channels(channels):
    if (not isinstance(channels, list) or len(channels) > MAX_GRANTED_CHANNELS
            or not all(is_identifier(channel) for channel in channels)):
        raise ValueError(f'channels must be a list of at most {MAX_GRANTED_CHANNELS} channel names')


async def issue_token(name, channels):
    """Create a token for NAME granted CHANNELS and return it; this is the only time the token is visible."""
    validate_token_name(name)
    validate_channels(channels)
    token = secrets.token_urlsafe(48)
    digest = token_digest(token)
    keys = (TOKEN_NAME_KEY + name, TOKEN_KEY + digest, GRANTS_KEY + digest)
    if not await persistence.redis.eval(ISSUE, len(keys), *keys, digest, name, *channels):
        raise TokenConflict(TOKEN_EXISTS)
    return {'name': name, 'channels': sorted(set(channels)), 'token': token}


async def grant_channels(name, channels):
    return await change_grants(name, channels, 'SADD')


async def withdraw_channels(name, channels):
    return await change_grants(name, channels, 'SREM')


async def change_grants(name, channels, command):
    validate_token_name(name)
    validate_channels(channels)
    try:
        digest = await persistence.redis.eval(CHANGE_GRANTS, 1, TOKEN_NAME_KEY + name, command, GRANTS_KEY,
                                              MAX_GRANTED_CHANNELS, *channels)
    except ResponseError as error:
        if str(error) != TOO_MANY_CHANNELS:
            raise
        raise ValueError(TOO_MANY_CHANNELS + f': a token holds at most {MAX_GRANTED_CHANNELS} channels') from None
    if digest is None:
        raise TokenConflict(TOKEN_UNKNOWN)
    return await token_record(name, digest)


async def revoke_token(name):
    """Delete the token: its next request is refused."""
    validate_token_name(name)
    if not await persistence.redis.eval(DELETE, 1, TOKEN_NAME_KEY + name, TOKEN_KEY, GRANTS_KEY):
        raise TokenConflict(TOKEN_UNKNOWN)
    return {'name': name, 'revoked': True}


async def list_tokens():
    names = sorted([key.removeprefix(TOKEN_NAME_KEY) async for key in persistence.redis.scan_iter(match=TOKEN_NAME_KEY + '*', count=100)])
    records = [await token_record(name, await persistence.redis.get(TOKEN_NAME_KEY + name)) for name in names]
    return {'tokens': [record for record in records if record is not None]}


async def token_record(name, digest):
    if digest is None:
        return None
    return {'name': name, 'channels': sorted(await persistence.redis.smembers(GRANTS_KEY + digest))}


def announced_topics(access, topics):
    """Split valid announced topics into those on granted channels and those refused."""
    validate_topics(topics)
    granted = [topic for topic in topics if access.permits(topic.split('/')[0])]
    return granted, [topic for topic in topics if topic not in granted]

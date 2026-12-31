"""Redis Streams persistence and shared message validation."""
import asyncio
import json
import logging
import os
import re
import time
from importlib.resources import files

from polyagent_channels import identity
from polyagent_channels.identity import (DEFAULT_CONVERSATION, MAX_IDENTIFIER_LENGTH, MAX_SESSION_TOPICS, is_cursor_form,
                                         is_identifier, validate_member_label, validate_sender, validate_session_id,
                                         validate_topics, within_cursor_range)

from redis.asyncio import Redis
from redis.exceptions import RedisError, ResponseError, WatchError


DEFAULT_REDIS_URL = 'redis://127.0.0.1:6379/0'
DEFAULT_RETENTION_DAYS = 7
DEFAULT_MAX_STORAGE_BYTES = 1073741824
LISTENING_SESSION_CAPACITY = 256
REDIS_POOL_CONNECTIONS = LISTENING_SESSION_CAPACITY * MAX_SESSION_TOPICS


def retention_days():
    value = os.environ.get('CHANNEL_RETENTION_DAYS', str(DEFAULT_RETENTION_DAYS))
    if not re.fullmatch(r'[0-9]+', value):
        raise ValueError('CHANNEL_RETENTION_DAYS must be a nonnegative integer (0 disables expiration)')
    return int(value)


def max_storage_bytes():
    value = os.environ.get('CHANNEL_MAX_STORAGE_BYTES', str(DEFAULT_MAX_STORAGE_BYTES))
    if not re.fullmatch(r'[0-9]+', value) or not 0 < int(value) <= 2**53 - 1:
        raise ValueError('CHANNEL_MAX_STORAGE_BYTES must be a positive integer <= 9007199254740991')
    return int(value)


# Import loads the bundled Lua script. configure_storage() reads the environment and creates the Redis client at startup.
MAX_STORAGE_BYTES = DEFAULT_MAX_STORAGE_BYTES
LIFECYCLE = files('polyagent_channels').joinpath('lifecycle.lua').read_text(encoding='utf-8')
STORAGE_KEYS = ('channels:heads', 'channels:bytes', 'channels:version', 'channels:clock')
RETENTION_DAYS = DEFAULT_RETENTION_DAYS
RETENTION_SWEEP_SECONDS = 60
MAX_TEXT = 8 * 1024 * 1024
READ_CURSOR = '0-0'
READ_TIMEOUT = 0
MAX_READ_TIMEOUT = 60
MAX_READ_LIMIT = 100
SESSION_STATES = ('connected', 'waiting', 'active', 'closed')
LISTENING_STATES = ('waiting', 'active')
AWAY_STATE = 'away'
MAX_SESSION_TTL = 600
SESSION_KEY = 'channels:session:'
REMEMBERED_KEY = 'channels:remembered:'
REMEMBERED_SESSION_DAYS = 7
REMEMBERED_SESSION_SECONDS = REMEMBERED_SESSION_DAYS * 86_400
MAX_CLIENT_LABEL_BYTES = 64
SHARED_KEY_OWNER = 'key:shared'
SESSION_NOT_OWNED = identity.SESSION_NOT_OWNED
SESSION_CONTENDED = 'session_contended'
RELEASED_OWNER = 'released'
# Marks each stored copy of a session as released, creating no record for a session that has none.
RELEASE = """
local released = 0
for _, key in ipairs(KEYS) do
  if redis.call('EXISTS', key) == 1 then
    redis.call('HSET', key, 'owner', ARGV[1])
    released = 1
  end
end
return released
"""
LEASE_ATTEMPTS = 8
STORAGE_STATE_REPLIES = frozenset({
    'Invalid message lifecycle arguments', 'Unsupported message storage version', 'Message clock must be empty',
    'Invalid message byte counter', 'Missing message clock', 'Stream ID exhausted',
})
# Lua error() adds the script position; Redis and redis-py add the script SHA and source suffix.
STORAGE_TYPE_ERROR = re.compile(
    r'user_script:[0-9]+: Unexpected storage key type script: [0-9a-f]{40}, on @user_script:[0-9]+\.')
redis = None


def configure_storage():
    """Read the storage settings and create the Redis client; the service calls this once when it starts."""
    global redis, RETENTION_DAYS, MAX_STORAGE_BYTES
    RETENTION_DAYS, MAX_STORAGE_BYTES = retention_days(), max_storage_bytes()
    redis = Redis.from_url(os.environ.get('REDIS_URL', DEFAULT_REDIS_URL), decode_responses=True,
                           max_connections=REDIS_POOL_CONNECTIONS, socket_connect_timeout=3, socket_timeout=65)


def storage_address():
    """Display the Redis target without credentials, using database 0 if none is specified."""
    settings = redis.connection_pool.connection_kwargs
    database = settings.get('db', 0)
    if 'path' in settings:
        return f"unix:{settings['path']}/{database}"
    return f"{settings.get('host', '')}:{settings.get('port', '')}/{database}"


async def ping_storage():
    await redis.ping()


async def close_storage():
    await redis.aclose()


class SessionNotOwned(PermissionError):
    """Another bearer announced this session ID while it is remembered."""


class SessionContended(RuntimeError):
    """Announcements of one session ID kept changing it while this one checked its owner."""


class StorageStateError(RedisError):
    """Service-owned Redis metadata needs operator repair (see the REFERENCE.md recovery table)."""

    def __init__(self, phrase):
        super().__init__(f'storage state: {phrase}')


def storage_state_phrase(message):
    if message in STORAGE_STATE_REPLIES:
        return message
    if STORAGE_TYPE_ERROR.fullmatch(message):
        return 'Unexpected storage key type'
    return None


def retention_cutoff():
    return max(0, int(time.time() * 1000) - RETENTION_DAYS * 86_400_000) if RETENTION_DAYS else 0


async def lifecycle(key='', fields=None, reply_to=None, conversation_id=''):
    arguments = ['append' if fields is not None else 'cleanup', key,
                 str(retention_cutoff()), str(MAX_STORAGE_BYTES), reply_to or '', conversation_id]
    if fields is not None:
        arguments.extend(value for pair in fields.items() for value in pair)
    try:
        result = await redis.eval(LIFECYCLE, len(STORAGE_KEYS), *STORAGE_KEYS, *arguments)
    except ResponseError as error:
        phrase = storage_state_phrase(str(error))
        if phrase is None:
            raise
        raise StorageStateError(phrase) from None
    if result[0] == 'oversized':
        raise ValueError('message exceeds CHANNEL_MAX_STORAGE_BYTES')
    if result[0] == 'reply':
        raise ValueError('reply_to must exist in the same channel and conversation')
    return result[1]


async def sweep_history():
    while True:
        try:
            await lifecycle()
        except RedisError as error:
            # Only canonical storage states carry text; other Redis errors log their class alone.
            reason = error if isinstance(error, StorageStateError) else type(error).__name__
            logging.getLogger(__name__).error('Message retention sweep failed: %s; retry in %s seconds', reason, RETENTION_SWEEP_SECONDS)
        await asyncio.sleep(RETENTION_SWEEP_SECONDS)


def channel_key(channel):
    if not is_identifier(channel):
        raise ValueError(f'Invalid channel: use 1..{MAX_IDENTIFIER_LENGTH} ASCII letters, digits, _ or -')
    return 'channel:' + channel


def validate_cursor(cursor):
    if not is_cursor_form(cursor):
        raise ValueError('Invalid cursor: expected milliseconds-sequence (e.g. 0-0)')
    if not within_cursor_range(cursor):
        raise ValueError('Cursor component exceeds unsigned 64-bit range')


def validate_conversation(conversation_id):
    channel_key(conversation_id)


async def server_time_ms():
    seconds, microseconds = await redis.time()
    return seconds * 1000 + microseconds // 1000


async def channel_cursor(channel: str) -> dict:
    """Observe the current stream end without changing retained messages."""
    rows = await redis.xrevrange(channel_key(channel), count=1)
    return {'cursor': rows[0][0] if rows else '0-0', 'time_ms': await server_time_ms()}


async def lease_session(session_id: str, state: str, ttl_seconds: int,
                        client: str | None = None, name: str | None = None, topics: list[str] | None = None,
                        owner: str = SHARED_KEY_OWNER, granted: frozenset | None = None) -> dict:
    """Record a bounded, asserted observation, not model liveness or verified identity. The first bearer to announce
    a session ID owns it while it is remembered; another bearer's announcement of it is refused until the operator
    releases it. GRANTED, the owner's channels (None for every channel), bounds the topics kept from earlier
    announcements when this one names none."""
    validate_session_id(session_id)
    if not isinstance(state, str) or state not in SESSION_STATES:
        raise ValueError('state must be ' + ', '.join(SESSION_STATES[:-1]) + ' or ' + SESSION_STATES[-1])
    if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= MAX_SESSION_TTL:
        raise ValueError(f'ttl_seconds must be an integer in 1..{MAX_SESSION_TTL}')
    if client is not None and (not isinstance(client, str) or not client.strip()
                               or len(client.encode('utf-8')) > MAX_CLIENT_LABEL_BYTES):
        raise ValueError(f'client must be nonempty and <={MAX_CLIENT_LABEL_BYTES} UTF-8 bytes')
    if name is not None:
        validate_member_label(name, 'name')
    record = {'session_id': session_id, 'state': state, 'ttl_seconds': ttl_seconds}
    if client is not None:
        record['client'] = client
    if name is not None:
        record['name'] = name
    if topics is not None:
        validate_topics(topics)
        record['topics'] = json.dumps(topics)
    record['owner'] = owner
    for _ in range(LEASE_ATTEMPTS):
        try:
            return await store_lease(session_id, record, ttl_seconds, granted)
        except WatchError:
            continue
    raise SessionContended(SESSION_CONTENDED)


async def store_lease(session_id, record, ttl_seconds, granted):
    key = SESSION_KEY + session_id
    remembered = REMEMBERED_KEY + session_id
    async with redis.pipeline(transaction=True) as transaction:
        await transaction.watch(remembered)
        owner, known, topics = await transaction.hmget(remembered, 'owner', 'session_id', 'topics')
        if recorded_owner(owner, known) not in (None, record['owner']):
            raise SessionNotOwned(SESSION_NOT_OWNED)
        transaction.multi()
        kept = granted_topics(topics, granted)
        if 'topics' not in record and kept is not None:
            transaction.hset(remembered, 'topics', kept)
        # The remembered copy outlives the lease, so a session that stops renewing during a long turn stays addressable.
        transaction.hset(remembered, mapping=record)
        transaction.expire(remembered, REMEMBERED_SESSION_SECONDS)
        transaction.copy(remembered, key, replace=True)
        transaction.expire(key, ttl_seconds)
        transaction.hgetall(key)
        transaction.pttl(key)
        transaction.time()
        results = await transaction.execute()
    return session_record(*results[-3:])


def recorded_owner(owner, known):
    """The owner of a remembered record, None when there is none or the operator released it. A record stored before
    owners were kept was announced with the shared key, so it stays the shared key's until it is released."""
    if owner == RELEASED_OWNER:
        return None
    if owner is not None or known is None:
        return owner
    return SHARED_KEY_OWNER


def granted_topics(stored, granted):
    """The stored topics JSON limited to GRANTED channels, or None when every stored topic may stay."""
    if stored is None or granted is None:
        return None
    return json.dumps([topic for topic in json.loads(stored) if topic.split('/')[0] in granted])


def session_record(fields, remaining_ms, now):
    seconds, microseconds = now
    expires_at_ms = seconds * 1000 + microseconds // 1000 + remaining_ms
    ttl_seconds = int(fields['ttl_seconds'])
    shown = {field: value for field, value in fields.items() if field != 'owner'}
    return {**shown, 'client': fields.get('client'), 'name': fields.get('name'),
            'topics': json.loads(fields['topics']) if 'topics' in fields else None,
            'ttl_seconds': ttl_seconds, 'last_seen_ms': expires_at_ms - ttl_seconds * 1000,
            'expires_at_ms': expires_at_ms}


def remembered_record(fields, remaining_ms, now):
    """The remembered lifetime replaces the lease's, so last_seen_ms is the time of the last announcement."""
    return session_record({**fields, 'ttl_seconds': str(REMEMBERED_SESSION_SECONDS)}, remaining_ms, now)


async def list_sessions(viewer) -> dict:
    """List unexpired lease observations and away sessions that VIEWER may see, as it may see them; absent sessions
    may simply be disconnected. Names and away rows are decided among those sessions only, so a session the viewer
    cannot see neither takes a name nor hides an away row."""
    lease_keys = [key async for key in redis.scan_iter(match=SESSION_KEY + '*', count=100)]
    remembered_keys = [key async for key in redis.scan_iter(match=REMEMBERED_KEY + '*', count=100)]
    stored, now = await stored_sessions(lease_keys + remembered_keys)
    live = visible_records(viewer, [session_record(fields, remaining_ms, now)
                                    for fields, remaining_ms in unexpired(stored[:len(lease_keys)])])
    remembered = visible_records(viewer, [remembered_record(fields, remaining_ms, now)
                                          for fields, remaining_ms in unexpired(stored[len(lease_keys):])])
    listed = {**away_records(live, remembered), **open_records(live)}
    return {'sessions': [listed[key] for key in sorted(listed)]}


def visible_records(viewer, records):
    return {record['session_id']: viewer.shown(record) for record in records if viewer.visible(record)}


async def release_session(session_id: str) -> dict:
    """Forget which bearer owns SESSION_ID, so that the next bearer to announce it owns it."""
    validate_session_id(session_id)
    released = await redis.eval(RELEASE, 2, REMEMBERED_KEY + session_id, SESSION_KEY + session_id, RELEASED_OWNER)
    return {'session_id': session_id, 'released': bool(released)}


async def stored_sessions(keys):
    async with redis.pipeline(transaction=True) as transaction:
        queue_session_reads(transaction, keys)
        transaction.time()
        results = await transaction.execute()
    return list(zip(results[:-1:2], results[1:-1:2])), results[-1]


def queue_session_reads(transaction, keys):
    for key in keys:
        transaction.hgetall(key)
        transaction.pttl(key)


def unexpired(stored):
    return [(fields, remaining_ms) for fields, remaining_ms in stored if fields and remaining_ms > 0]


def open_records(records):
    return {session_id: record for session_id, record in records.items() if record['state'] != 'closed'}


def away_records(live, remembered):
    """A named session whose lease lapsed while it listened, unless a session announced its name since."""
    taken = {record['name'] for record in open_records(live).values()}
    latest = latest_by_name(remembered.values())
    return {session_id: {**record, 'state': AWAY_STATE} for session_id, record in remembered.items()
            if session_id not in live and record['state'] in LISTENING_STATES
            and record['name'] not in taken and latest.get(record['name']) is record}


def latest_by_name(records):
    """The last announcement under each name, whatever its state; equal times resolve by session ID."""
    ordered = sorted(records, key=lambda record: (record['last_seen_ms'], record['session_id']))
    return {record['name']: record for record in ordered if record['name'] is not None}


async def publish(channel: str, text: str, session_id: str, reply_to: str | None = None,
                  conversation_id: str = DEFAULT_CONVERSATION, sender: str | None = None, to: str | None = None) -> dict:
    """Publish with an asserted routing session, not a verified person identity."""
    validate_session_id(session_id)
    if sender is None:
        sender = session_id
    validate_sender(sender)
    if to is not None:
        validate_member_label(to, 'to')
    key = channel_key(channel)
    validate_conversation(conversation_id)
    if not isinstance(text, str) or not text:
        raise ValueError('text must be a nonempty string')
    if len(text.encode('utf-8')) > MAX_TEXT:
        raise ValueError(f'text exceeds {MAX_TEXT // (1024 * 1024)} MiB UTF-8 limit')
    if reply_to is not None:
        validate_cursor(reply_to)
    fields = {'session_id': session_id, 'sender': sender, 'channel': channel, 'conversation_id': conversation_id, 'text': text}
    if reply_to is not None:
        fields['reply_to'] = reply_to
    if to is not None:
        fields['to'] = to
    message_id = await lifecycle(key, fields, reply_to, conversation_id)
    return {**fields, 'reply_to': reply_to, 'id': message_id, 'cursor': message_id}


async def receive(channel: str, cursor: str = READ_CURSOR, timeout: int = READ_TIMEOUT, limit: int = MAX_READ_LIMIT,
                  conversation_id: str | None = None) -> dict:
    """Read one bounded stream page, optionally filtered; cursor includes skipped rows."""
    key = channel_key(channel)
    validate_cursor(cursor)
    if conversation_id is not None:
        validate_conversation(conversation_id)
    if not 0 <= timeout <= MAX_READ_TIMEOUT or not 1 <= limit <= MAX_READ_LIMIT:
        raise ValueError(f'timeout must be 0..{MAX_READ_TIMEOUT}; limit must be 1..{MAX_READ_LIMIT}')
    await lifecycle(key)
    rows = await redis.xread({key: cursor}, count=limit, block=timeout * 1000 if timeout else None)
    cutoff = retention_cutoff()
    messages = []
    for _, entries in rows:
        for message_id, fields in entries:
            cursor = message_id
            if int(message_id.split('-')[0]) < cutoff:
                continue
            message = {**fields, 'session_id': fields.get('session_id'), 'agent_id': fields.get('agent_id'),
                       'conversation_id': fields.get('conversation_id'), 'to': fields.get('to'),
                       'id': message_id, 'cursor': message_id, 'reply_to': fields.get('reply_to')}
            if conversation_id is None or message['conversation_id'] == conversation_id:
                messages.append(message)
    return {'messages': messages, 'cursor': cursor}

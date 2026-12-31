"""Installation tokens reach only their granted channels; the shared key reaches every channel and the administration.

These tests use the mocked storage of conftest; the Redis-backed token store runs in test_redis_lifecycle.py."""
import asyncio
import json
from unittest.mock import AsyncMock

import pytest
from starlette.testclient import TestClient

from polyagent_channels import access, auth, persistence
from polyagent_channels.auth import CredentialAuth

TOKEN = 'synthetic-installation-token-0123456789abcdef'
MCP_ACCEPT = {'Accept': 'application/json, text/event-stream'}
OWNER = 'token:' + access.token_digest(TOKEN)


GRANTS = {access.token_digest(TOKEN): ['room-x']}


@pytest.fixture
def token_client(server_module, monkeypatch):
    async def lookup(digest):
        return access.GrantedChannels(digest, GRANTS[digest]) if digest in GRANTS else None
    monkeypatch.setattr(access, 'digest_access', lookup)
    with TestClient(CredentialAuth(server_module.inner, 'synthetic-admin-key', server_module.MAX_BODY)) as client:
        client.headers['Authorization'] = 'Bearer ' + TOKEN
        yield client


def tool_call(name, arguments):
    return {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': name, 'arguments': arguments}}


@pytest.mark.parametrize('method,path,body', [
    ('GET', '/channels/room-y/messages', None),
    ('POST', '/channels/room-y/messages', {'session_id': 'synthetic-session', 'text': 'hello'}),
    ('GET', '/channels/room-y/cursor', None),
])
def test_token_is_refused_on_a_channel_it_was_not_granted(token_client, method, path, body):
    response = token_client.request(method, path, json=body)
    assert (response.status_code, response.json()) == (403, {'error': 'channel_not_granted'})


@pytest.mark.parametrize('method,path,body', [
    ('GET', '/channels/room-x/messages', None),
    ('POST', '/channels/room-x/messages', {'session_id': 'synthetic-session', 'text': 'hello'}),
    ('GET', '/channels/room-x/cursor', None),
])
def test_token_reaches_its_granted_channel(token_client, storage, method, path, body):
    storage.xrevrange.return_value = []
    storage.time.return_value = (1700, 0)
    assert token_client.request(method, path, json=body).status_code == 200


def test_token_subscription_to_another_channel_ends_with_the_refusal(token_client):
    with token_client.websocket_connect('/channels/room-y/subscribe') as websocket:
        assert websocket.receive_json() == {'error': 'channel_not_granted'}


@pytest.mark.parametrize('payload', [
    tool_call('receive', {'channel': 'room-y'}),
    tool_call('publish', {'channel': 'room-y', 'text': 'hello', 'session_id': 'synthetic-session'}),
    tool_call('receive', {}),
    tool_call('receive', {'channel': ['room-x']}),
    [tool_call('receive', {'channel': 'room-x'}), tool_call('receive', {'channel': 'room-y'})],
])
def test_token_tool_call_naming_another_or_no_readable_channel_is_refused(token_client, storage, payload):
    storage.reset_mock()
    response = token_client.post('/mcp', headers=MCP_ACCEPT, json=payload)
    assert (response.status_code, response.json(), storage.xread.await_count, storage.eval.await_count) == (
        403, {'error': 'channel_not_granted'}, 0, 0)


def test_token_tool_call_on_its_granted_channel_runs(token_client):
    response = token_client.post('/mcp', headers=MCP_ACCEPT, json=tool_call(
        'publish', {'channel': 'room-x', 'text': 'hello', 'session_id': 'synthetic-session'}))
    assert not response.json()['result']['isError']


@pytest.mark.parametrize('withdrawn,error', [(False, False), (True, True)], ids=['granted', 'withdrawn-while-waiting'])
def test_a_waiting_tool_receive_answers_only_while_still_granted(token_client, storage, withdrawn, error):
    async def read_while_waiting(*arguments, **options):
        if withdrawn:
            GRANTS[access.token_digest(TOKEN)] = []
        return [('channel:room-x', [('1-0', {'conversation_id': 'main', 'text': 'arrived while waiting'})])]
    storage.xread.side_effect = read_while_waiting
    try:
        response = token_client.post('/mcp', headers=MCP_ACCEPT, json=tool_call('receive', {'channel': 'room-x', 'timeout': 1}))
    finally:
        GRANTS[access.token_digest(TOKEN)] = ['room-x']
    result = response.json()['result']
    assert (result['isError'], 'arrived while waiting' in json.dumps(result), 'channel_not_granted' in json.dumps(result)) == (
        error, not error, error)


def test_token_lists_tools_without_naming_a_channel(token_client):
    response = token_client.post('/mcp', headers=MCP_ACCEPT, json={'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'})
    assert response.status_code == 200


def test_shared_key_reaches_every_channel(client, headers):
    assert client.get('/channels/room-y/messages', headers=headers).status_code == 200


def test_unknown_or_revoked_token_is_unauthorized(token_client):
    assert token_client.get('/status', headers={'Authorization': 'Bearer ' + 'r' * 40}).status_code == 401


def test_token_lookup_failure_is_storage_unavailable(server_module, monkeypatch):
    from redis.exceptions import ConnectionError as RedisConnectionError

    async def failing(token):
        raise RedisConnectionError('synthetic')
    monkeypatch.setattr(auth, 'token_access', failing)
    with TestClient(CredentialAuth(server_module.inner, 'synthetic-admin-key', server_module.MAX_BODY)) as client:
        response = client.get('/status', headers={'Authorization': 'Bearer ' + TOKEN})
    assert (response.status_code, response.json()) == (503, {'error': 'Redis unavailable'})


@pytest.mark.parametrize('bearer,expected', [('shared', {'channels': None}), ('token', {'channels': ['room-x']})])
def test_access_reports_the_granted_channels(token_client, bearer, expected):
    headers = {'Authorization': 'Bearer synthetic-admin-key'} if bearer == 'shared' else {}
    assert token_client.get('/access', headers=headers).json() == expected


@pytest.mark.parametrize('bearer,viewer', [('token', ['room-x']), ('shared', None)])
def test_sessions_are_listed_as_the_bearer_may_see_them(token_client, monkeypatch, server_module, bearer, viewer):
    listing = AsyncMock(return_value={'sessions': []})
    monkeypatch.setattr(server_module, 'list_sessions', listing)
    headers = {'Authorization': 'Bearer synthetic-admin-key'} if bearer == 'shared' else {}
    token_client.get('/sessions', headers=headers)
    assert listing.await_args.args[0].channels() == viewer


def test_a_withdrawn_grant_refuses_what_a_waiting_read_found(token_client, storage):
    async def read_while_withdrawn(*arguments, **options):
        GRANTS[access.token_digest(TOKEN)] = []
        return []
    storage.xread.side_effect = read_while_withdrawn
    try:
        response = token_client.get('/channels/room-x/messages', params={'timeout': 1})
    finally:
        GRANTS[access.token_digest(TOKEN)] = ['room-x']
    assert (response.status_code, response.json()) == (403, {'error': 'channel_not_granted'})


def test_a_subscription_ends_once_its_grant_is_withdrawn(token_client, storage):
    reads = []
    async def read(*arguments, **options):
        reads.append(1)
        if len(reads) == 2:
            GRANTS[access.token_digest(TOKEN)] = []
        return [('channel:room-x', [(f'{len(reads)}-0', {'conversation_id': 'main', 'text': 'row'})])]
    storage.xread.side_effect = read
    try:
        with token_client.websocket_connect('/channels/room-x/subscribe') as websocket:
            first, second = websocket.receive_json(), websocket.receive_json()
    finally:
        GRANTS[access.token_digest(TOKEN)] = ['room-x']
    assert (first['id'], second) == ('1-0', {'error': 'channel_not_granted'})


def stored(**fields):
    return {'session_id': 'synthetic-session', 'state': 'waiting', 'ttl_seconds': '90', **fields}


def test_token_announcement_stores_only_granted_topics_and_names_the_rest(token_client, session_storage):
    _, transaction = session_storage
    transaction.execute.return_value = [1, True, stored(topics='["room-x/main"]', owner=OWNER),
                                        90000, (1700, 123000)]
    response = token_client.post('/sessions', json={'session_id': 'synthetic-session', 'state': 'waiting',
                                                   'ttl_seconds': 90, 'topics': ['room-x/main', 'room-y/main']})
    mapping = transaction.hset.call_args.kwargs['mapping']
    assert (response.status_code, response.json()['refused_topics'], mapping['topics'], mapping['owner'],
            'owner' in response.json()) == (200, ['room-y/main'], json.dumps(['room-x/main']), OWNER, False)


def test_announcing_a_session_another_bearer_owns_is_refused(token_client, session_storage):
    _, transaction = session_storage
    transaction.hmget.return_value = ['token:another-installation', 'synthetic-session', None]
    response = token_client.post('/sessions', json={'session_id': 'synthetic-session', 'state': 'waiting', 'ttl_seconds': 90})
    assert (response.status_code, response.json(), transaction.execute.await_count) == (403, {'error': 'session_not_owned'}, 0)


def test_a_session_contended_beyond_the_retries_is_a_conflict(token_client, session_storage):
    from redis.exceptions import WatchError

    _, transaction = session_storage
    transaction.execute.side_effect = WatchError()
    response = token_client.post('/sessions', json={'session_id': 'synthetic-session', 'state': 'waiting', 'ttl_seconds': 90})
    assert (response.status_code, response.json()) == (409, {'error': 'session_contended'})


@pytest.mark.parametrize('current,known,owner,status', [
    ('token:another-installation', 'synthetic-session', 'key:shared', 403), ('key:shared', 'synthetic-session', OWNER, 403),
    (OWNER, 'synthetic-session', OWNER, 200), (None, None, OWNER, 200),
    (None, 'synthetic-session', OWNER, 403), (None, 'synthetic-session', 'key:shared', 200),
    ('released', 'synthetic-session', OWNER, 200)],
    ids=['other-token', 'shared-key-session', 'own', 'new', 'stored-before-owners-to-token', 'stored-before-owners-to-shared',
         'released'])
def test_a_session_stays_with_the_bearer_that_announced_it_first(session_storage, current, known, owner, status):
    from polyagent_channels.persistence import SessionNotOwned

    _, transaction = session_storage
    transaction.hmget.return_value = [current, known, None]
    transaction.execute.return_value = [1, True, stored(owner=owner), 90000, (1700, 123000)]
    try:
        asyncio.run(persistence.lease_session('synthetic-session', 'waiting', 90, owner=owner))
        outcome = 200
    except SessionNotOwned:
        outcome = 403
    assert outcome == status


@pytest.mark.parametrize('granted,kept', [(frozenset({'room-x'}), [(('channels:remembered:synthetic-session', 'topics',
                                                                         '["room-x/main"]'), {})]), (None, [])],
                         ids=['token', 'shared-key'])
def test_an_announcement_without_topics_keeps_only_granted_earlier_ones(session_storage, granted, kept):
    _, transaction = session_storage
    transaction.hmget.return_value = [OWNER, 'synthetic-session', '["room-x/main", "room-y/main"]']
    transaction.execute.return_value = [1, True, 1, True, stored(owner=OWNER), 90000, (1700, 123000)]
    asyncio.run(persistence.lease_session('synthetic-session', 'waiting', 90, owner=OWNER, granted=granted))
    assert [(call.args, call.kwargs) for call in transaction.hset.call_args_list if 'mapping' not in call.kwargs] == kept


def test_granting_beyond_the_channel_limit_changes_nothing_and_says_so(client, headers, storage):
    from redis.exceptions import ResponseError

    storage.eval.side_effect = ResponseError('too_many_channels')
    response = client.post('/admin/tokens/synthetic-installation', headers=headers, json={'grant': ['room-z']})
    assert (response.status_code, response.json()['error'].split(':')[0]) == (400, 'too_many_channels')


def test_lease_that_keeps_meeting_changes_reports_contention(session_storage):
    from redis.exceptions import WatchError

    from polyagent_channels.persistence import SessionContended

    _, transaction = session_storage
    transaction.execute.side_effect = WatchError()
    with pytest.raises(SessionContended, match='session_contended'):
        asyncio.run(persistence.lease_session('synthetic-session', 'waiting', 90))


def test_shared_key_releases_a_session_for_its_next_announcer(client, headers, storage):
    storage.eval.return_value = 1
    response = client.delete('/admin/sessions/synthetic-session/owner', headers=headers)
    assert (response.json(), storage.eval.await_args.args[1:]) == (
        {'session_id': 'synthetic-session', 'released': True},
        (2, 'channels:remembered:synthetic-session', 'channels:session:synthetic-session', 'released'))


def test_lease_retries_when_the_session_changed_while_it_was_checked(session_storage):
    from redis.exceptions import WatchError

    _, transaction = session_storage
    transaction.execute.side_effect = [WatchError(), [1, True, stored(owner='key:shared'), 90000, (1700, 123000)]]
    record = asyncio.run(persistence.lease_session('synthetic-session', 'waiting', 90))
    assert (record['session_id'], transaction.watch.await_count) == ('synthetic-session', 2)


@pytest.mark.parametrize('method,path,body', [
    ('GET', '/admin/tokens', None),
    ('POST', '/admin/tokens', {'name': 'another', 'channels': ['room-y']}),
    ('POST', '/admin/tokens/synthetic-installation', {'grant': ['room-y']}),
    ('DELETE', '/admin/tokens/synthetic-installation', None),
])
def test_token_cannot_administer_tokens(token_client, storage, method, path, body):
    storage.reset_mock()
    response = token_client.request(method, path, json=body)
    assert (response.status_code, response.json(), storage.eval.await_count) == (403, {'error': 'admin_only'}, 0)


def test_shared_key_issues_a_token_shown_once_and_not_cached(client, headers, storage):
    storage.eval.return_value = 1
    response = client.post('/admin/tokens', headers=headers, json={'name': 'synthetic-installation', 'channels': ['room-x']})
    body = response.json()
    stored_digest = storage.eval.call_args.args[5]
    assert (response.status_code, body['channels'], response.headers['cache-control'], len(body['token']) >= 32,
            stored_digest == access.token_digest(body['token']), body['token'] in map(str, storage.eval.call_args.args)) == (
        200, ['room-x'], 'no-store', True, True, False)


def test_issuing_an_existing_name_conflicts(client, headers, storage):
    storage.eval.return_value = 0
    response = client.post('/admin/tokens', headers=headers, json={'name': 'synthetic-installation', 'channels': []})
    assert (response.status_code, response.json()) == (409, {'error': 'token_exists'})


@pytest.mark.parametrize('body', [{'name': 'bad/name', 'channels': []}, {'name': 'ok', 'channels': ['bad/room']},
                                  {'name': 'ok', 'channels': 'room-x'}, {'name': 'ok'}])
def test_issuing_rejects_invalid_names_and_channels(client, headers, storage, body):
    storage.reset_mock()
    response = client.post('/admin/tokens', headers=headers, json=body)
    assert (response.status_code, storage.eval.await_count) == (400, 0)


@pytest.mark.parametrize('body', [{}, {'grant': ['a'], 'withdraw': ['b']}, {'other': ['a']}, []])
def test_changing_grants_needs_exactly_one_change(client, headers, storage, body):
    storage.reset_mock()
    response = client.post('/admin/tokens/synthetic-installation', headers=headers, json=body)
    assert (response.status_code, storage.eval.await_count) == (400, 0)


def test_changing_grants_of_an_unknown_token_conflicts(client, headers, storage):
    storage.eval.return_value = None
    response = client.post('/admin/tokens/synthetic-installation', headers=headers, json={'grant': ['room-y']})
    assert (response.status_code, response.json()) == (409, {'error': 'token_unknown'})

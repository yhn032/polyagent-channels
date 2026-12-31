"""HTTP, WebSocket and official MCP transports over shared channel operations."""
import contextlib
import functools
import inspect
import json
import logging

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from redis.exceptions import RedisError
from starlette.applications import Starlette
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Mount, Route, WebSocketRoute
from starlette.websockets import WebSocketDisconnect, WebSocketState

from polyagent_channels.harness import download, setup_help
from polyagent_channels.stdio_tools import ANNOUNCEMENT_NOTICE, PEER_TRUST
from polyagent_channels.client_config import SERVICE_URL_FORM, TRANSPORT_TRUST, ConfigError, service_url
from polyagent_channels.identity import DEFAULT_CONVERSATION, MAX_IDENTIFIER_LENGTH, MAX_MEMBER_LABEL_BYTES, MAX_SESSION_ID_LENGTH, MAX_SESSION_TOPICS
from polyagent_channels.auth import ACCESS_SCOPE, ERRORS, CredentialAuth, load_key
from polyagent_channels import access
from polyagent_channels.access import AccessRefused, TokenConflict, require_channel
from polyagent_channels.persistence import (
    MAX_TEXT,
    READ_CURSOR,
    READ_TIMEOUT,
    MAX_READ_TIMEOUT,
    MAX_READ_LIMIT,
    SESSION_STATES,
    LISTENING_STATES,
    AWAY_STATE,
    REMEMBERED_SESSION_DAYS,
    MAX_SESSION_TTL,
    MAX_CLIENT_LABEL_BYTES,
    SESSION_CONTENDED,
    SESSION_NOT_OWNED,
    SessionContended,
    SessionNotOwned,
    StorageStateError,
    lifecycle,
    channel_key,
    channel_cursor,
    close_storage,
    configure_storage,
    lease_session,
    list_sessions,
    release_session,
    ping_storage,
    publish,
    receive,
    storage_address,
    sweep_history,
    validate_cursor,
)

MAX_BODY = MAX_TEXT + 65536
CLIENT_DATA_REFUSED = 'Subscribers send no data'
ADDRESS_REFUSED = 'The address this request reports, its origin with X-Forwarded-Prefix as the path, is refused. Form: ' + SERVICE_URL_FORM
logger = logging.getLogger(__name__)
HELP = f"""Polyagent Channels protocol reference
GET /help, /help/reference, /health, /harness and /harness.sha256 are public.
GET /harness and /harness.sha256 return 503 when the artifact is unavailable.
GET /help returns 400 when the address the request reports, its origin with X-Forwarded-Prefix
as the path, is refused, and 503 when the artifact is unavailable.
All other HTTP/MCP requests and WebSocket handshakes require
Authorization: Bearer <container-owned shared key or installation token>. {TRANSPORT_TRUST}
A token reaches only the channels granted to it: on any other channel the message,
cursor and MCP tools/call requests are refused with 403 {access.NOT_GRANTED}, and a
subscription receives {{"error":"{access.NOT_GRANTED}"}} and is closed with 1008.
GET /access returns {{"channels":[...]}} granted to the bearer, or {{"channels":null}}
for the shared key, which reaches every channel.
GET /status authenticates and returns {{"status":"ready"}} when Redis answers.
Service readiness does not establish reception or an online peer.
{PEER_TRUST}

POST /channels/{{channel}}/messages accepts JSON:
{{"session_id":"native-session-id","text":"Hello","conversation_id":"work"}}
session_id is required: 1..{MAX_SESSION_ID_LENGTH} ASCII letters/digits/._:- (no slash). Optional sender
defaults to session_id and must be non-whitespace, <={MAX_MEMBER_LABEL_BYTES} UTF-8 bytes. Optional
to names a recipient and has the same limit as sender. Optional reply_to references
retained history in this channel/conversation. conversation_id
defaults to {DEFAULT_CONVERSATION}. Message fields are session_id,sender,channel,
conversation_id,text,reply_to,to,id,cursor; absent to is null when reading.
Rows missing identity/conversation fields remain readable without a conversation
filter; absent session_id,agent_id,conversation_id are null. Missing conversation_id
excludes a row from filtered reads and reply targets; missing identity alone does
not exclude a reply target. Channels/conversations allow 1..{MAX_IDENTIFIER_LENGTH} ASCII letters,
digits,_,-. Text must be nonempty and <={MAX_TEXT // (1024 * 1024)} MiB UTF-8;
JSON is capped at {MAX_TEXT // (1024 * 1024)} MiB +{(MAX_BODY - MAX_TEXT) // 1024} KiB.

GET /channels/{{channel}}/messages accepts cursor,timeout,limit,conversation_id.
Defaults are cursor={READ_CURSOR}, timeout={READ_TIMEOUT}, limit={MAX_READ_LIMIT}. timeout=0..{MAX_READ_TIMEOUT}; limit=1..{MAX_READ_LIMIT} scanned
rows. Omit conversation_id for all conversations. The response is
{{"messages":[...],"cursor":"..."}}. Save its cursor even after empty filtered pages.
Reads exclude the cursor; 0-0 requests retained history.
GET /channels/{{channel}}/cursor returns the latest stream cursor (or 0-0) and
Redis time_ms. It does not read messages or prove peer presence.
WS /channels/{{channel}}/subscribe accepts cursor and conversation_id. Save message
and heartbeat cursors, then reconnect from the saved cursor. A subscriber sends
no data: a data frame ends the subscription, with an error and close 1008, or
with close 1009 alone when it exceeds the service's frame size limit.
MCP Streamable HTTP: /mcp exposes publish and receive with the fields and
defaults above.
POST /mcp requires Content-Length; oversize checks precede authentication.

POST /sessions announces an asserted session. {ANNOUNCEMENT_NOTICE}
{{"session_id":"native-id","state":"connected","ttl_seconds":600,
 "client":"claude","name":"Research","topics":["general/main"]}}
Required fields: session_id,state,ttl_seconds. States are {','.join(SESSION_STATES)}.
TTL is 1..{MAX_SESSION_TTL} seconds. Optional client is nonblank and <={MAX_CLIENT_LABEL_BYTES} UTF-8 bytes;
optional name is nonblank and <={MAX_MEMBER_LABEL_BYTES} UTF-8 bytes. Optional topics is a list of at most
{MAX_SESSION_TOPICS} channel/conversation_id labels. Omitted client, name and topics retain their values;
topics is returned as a list, or null for an announcement without it.
GET /sessions lists unexpired, non-closed announcements. It also lists, with
state {AWAY_STATE}, a named session whose lease lapsed after it last announced
{' or '.join(LISTENING_STATES)}, for {REMEMBERED_SESSION_DAYS} days after that announcement, unless a session
announced the same name later or holds an unexpired non-closed lease with it.
An {AWAY_STATE} row's last_seen_ms is its last announcement; its ttl_seconds and
expires_at_ms describe that memory. The CLI peers command uses this list.
With a token, GET /sessions lists only sessions that announced a topic on a granted
channel, and POST /sessions stores only such topics, returning the others as
refused_topics, and each listed session shows only its topics on granted channels; names
and away rows are decided among those sessions. A session ID belongs to the first bearer
that announced it while it is remembered; another bearer's announcement of it is refused
with 403 {SESSION_NOT_OWNED}, and contended announcements with 409 {SESSION_CONTENDED}.
A waiting read, MCP receive included, and each subscription batch check the grant again
before they answer.

The shared key alone administers tokens ({access.ADMIN_ONLY} otherwise):
GET /admin/tokens lists names and channels; POST /admin/tokens {{"name":"n","channels":["c"]}}
returns the token once; POST /admin/tokens/{{name}} {{"grant":["c"]}} or {{"withdraw":["c"]}}
changes its channels; DELETE /admin/tokens/{{name}} revokes it; DELETE
/admin/sessions/{{session_id}}/owner releases a session ID to its next announcer. An unknown name is
409 {access.TOKEN_UNKNOWN}; issuing a name in use is 409 {access.TOKEN_EXISTS}.

HTTP errors: 400 invalid input, 401 unauthorized, 403 refused access, 409 token conflict, 411 missing MCP Content-Length,
413 oversized body, 503 Redis unavailable or storage state: <cause>
(operator repair; see REFERENCE.md). WebSocket validation/storage errors send an
error then close 1008/1011; unauthorized handshakes are refused. MCP failures
are tool errors. Raw Redis details and keys are not returned.

"""


class RequestTooLarge(ValueError):
    pass


async def read_json(request):
    payload = bytearray()
    async for chunk in request.stream():
        payload.extend(chunk)
        if len(payload) > MAX_BODY:
            raise RequestTooLarge()
    # The parser recurses once per nesting level, so a deeply nested body would otherwise become a server error.
    try:
        return json.loads(payload)
    except RecursionError:
        raise ValueError('JSON nesting is too deep') from None


async def read_message(request):
    message = await read_json(request)
    if not isinstance(message, dict):
        raise ValueError('Expected session_id, text and optional sender, reply_to, conversation_id, to')
    if set(message) - {'session_id', 'sender', 'text', 'reply_to', 'conversation_id', 'to'} or not {'session_id', 'text'} <= message.keys():
        raise ValueError('Expected session_id, text and optional sender, reply_to, conversation_id, to')
    return message


async def read_session(request):
    session = await read_json(request)
    if (not isinstance(session, dict) or set(session) - {'session_id', 'state', 'ttl_seconds', 'client', 'name', 'topics'}
            or not {'session_id', 'state', 'ttl_seconds'} <= session.keys()):
        raise ValueError('Expected session_id, state, ttl_seconds and optional client, name, topics')
    return session


def report_storage_failure(exc):
    """Log a storage state and return client text; raw Redis text never leaves the process."""
    if isinstance(exc, StorageStateError):
        logger.error('Channel request failed: %s', exc)
        return str(exc)
    return 'Redis unavailable'


def storage_masked_tool(operation):
    @functools.wraps(operation)
    async def tool(*arguments, **options):
        try:
            return await operation(*arguments, **options)
        except RedisError as exc:
            raise RedisError(report_storage_failure(exc)) from None
    return tool


def granted_after_wait(operation):
    """A read can wait; a grant withdrawn or a token revoked meanwhile refuses what arrived, as on HTTP."""
    @functools.wraps(operation)
    async def tool(*arguments, **options):
        page = await operation(*arguments, **options)
        channel = inspect.signature(operation).bind(*arguments, **options).arguments['channel']
        require_channel(await request_access(mcp.get_context().request_context.request).current(), channel)
        return page
    return tool


mcp = FastMCP('Polyagent Channels', stateless_http=True, json_response=True,
              transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))
mcp.tool()(storage_masked_tool(publish))
mcp.tool()(storage_masked_tool(granted_after_wait(receive)))
mcp_app = mcp.streamable_http_app()
NESTING_ERROR = {'jsonrpc': '2.0', 'id': 'server-error',
                 'error': {'code': -32700, 'message': 'Parse error: JSON nesting is too deep'}}


class NestedTooDeeply(ValueError):
    pass


def mcp_payload(body):
    """The parsed JSON-RPC body, or None for invalid JSON, which the MCP library reports itself."""
    try:
        return json.loads(body)
    except RecursionError:
        raise NestedTooDeeply() from None
    except ValueError:
        return None


def refuses_tool_call(caller, payload):
    """Whether a tools/call in the body names a channel the bearer is not granted; a call whose channel cannot be
    read is refused too, since the tools then read it some other way than this check."""
    calls = payload if isinstance(payload, list) else [payload]
    return any(not caller.permits(called_channel(call)) for call in calls
               if isinstance(call, dict) and call.get('method') == 'tools/call')


def called_channel(call):
    params = call.get('params')
    arguments = params.get('arguments') if isinstance(params, dict) else None
    channel = arguments.get('channel') if isinstance(arguments, dict) else None
    return channel if isinstance(channel, str) else None


async def request_messages(receive):
    """Collect the request body messages; CredentialAuth bounds the size of a POST /mcp body."""
    messages = [await receive()]
    while messages[-1].get('more_body'):
        messages.append(await receive())
    return messages


def replayed(messages, receive):
    """A receive callable that hands the collected messages on again before reading further ones."""
    pending = list(messages)

    async def receive_again():
        return pending.pop(0) if pending else await receive()
    return receive_again


class McpRequestGuard:
    """Checks a POST /mcp body before the MCP library reads it. The library answers only JSONDecodeError with 400,
    so a deeply nested body would end in its 500; and a tool call names its channel only in the body."""

    def __init__(self, application):
        self.application = application

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http' or scope['method'] != 'POST' or scope['path'] != '/mcp':
            return await self.application(scope, receive, send)
        messages = await request_messages(receive)
        try:
            payload = mcp_payload(b''.join(message.get('body', b'') for message in messages))
        except NestedTooDeeply:
            return await JSONResponse(NESTING_ERROR, status_code=400)(scope, receive, send)
        if payload is not None and refuses_tool_call(scope[ACCESS_SCOPE], payload):
            return await refused(access.NOT_GRANTED)(scope, receive, send)
        return await self.application(scope, replayed(messages, receive), send)


async def initialize_storage():
    try:
        await lifecycle()
    except StorageStateError:
        raise
    except RedisError as exc:
        raise RuntimeError(f'Storage initialization failed: {type(exc).__name__} at {storage_address()}') from None


@contextlib.asynccontextmanager
async def lifespan(app):
    try:
        # Before the task groups, so startup failures propagate without an exception group.
        await initialize_storage()
        async with mcp.session_manager.run(), anyio.create_task_group() as tasks:
            tasks.start_soon(sweep_history)
            try:
                yield
            finally:
                tasks.cancel_scope.cancel()
    finally:
        await close_storage()


async def help_page(request):
    """Print the request's origin with the prefix a proxy removed (RFC 9110 joins repeated lines) as its path."""
    headers = request.headers
    lines = headers.getlist('x-forwarded-prefix')
    prefix = ','.join(lines)
    origin = request.base_url
    try:
        address = service_url(str(origin.replace(path=prefix)))
    except ConfigError:
        return PlainTextResponse(ADDRESS_REFUSED, status_code=400)
    introduction = setup_help(address)
    if introduction is None:
        return PlainTextResponse('Harness artifact unavailable', status_code=503)
    return PlainTextResponse(introduction)


async def reference_page(request):
    return PlainTextResponse(HELP)


async def health(request):
    try:
        await ping_storage()
        return JSONResponse({'status': 'ready'})
    except RedisError:
        return JSONResponse({'error': 'Redis unavailable'}, status_code=503)


def request_access(connection):
    """The access CredentialAuth resolved for this HTTP request or WebSocket handshake."""
    return connection.scope[ACCESS_SCOPE]


def refused(error, status=403):
    return JSONResponse({'error': str(error)}, status_code=status)


async def messages(request):
    try:
        require_channel(request_access(request), request.path_params['channel'])
        if request.method == 'POST':
            return JSONResponse(await publish(request.path_params['channel'], **await read_message(request)))
        query_parameters = request.query_params
        page = await receive(request.path_params['channel'], query_parameters.get('cursor', READ_CURSOR),
                             int(query_parameters.get('timeout', READ_TIMEOUT)),
                             int(query_parameters.get('limit', MAX_READ_LIMIT)),
                             query_parameters.get('conversation_id'))
        # A read can wait; a grant withdrawn meanwhile refuses what arrived.
        require_channel(await request_access(request).current(), request.path_params['channel'])
        return JSONResponse(page)
    except AccessRefused as exc:
        return refused(exc)
    except RequestTooLarge:
        return JSONResponse({'error': ERRORS[413]}, status_code=413)
    except (ValueError, TypeError, UnicodeError) as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except RedisError as exc:
        return JSONResponse({'error': report_storage_failure(exc)}, status_code=503)


async def cursor(request):
    try:
        require_channel(request_access(request), request.path_params['channel'])
        return JSONResponse(await channel_cursor(request.path_params['channel']))
    except AccessRefused as exc:
        return refused(exc)
    except ValueError as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except RedisError as exc:
        return JSONResponse({'error': report_storage_failure(exc)}, status_code=503)


async def sessions(request):
    caller = request_access(request)
    try:
        if request.method == 'POST':
            return JSONResponse(await announce(caller, await read_session(request)))
        return JSONResponse(await list_sessions(caller))
    except SessionNotOwned as exc:
        return refused(exc)
    except SessionContended as exc:
        return refused(exc, 409)
    except RequestTooLarge:
        return JSONResponse({'error': ERRORS[413]}, status_code=413)
    except (ValueError, TypeError, UnicodeError) as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except RedisError as exc:
        return JSONResponse({'error': report_storage_failure(exc)}, status_code=503)


async def announce(caller, session):
    """Store only topics on granted channels; the response names any others, which no member list will show."""
    refused_topics = []
    if session.get('topics') is not None:
        session['topics'], refused_topics = access.announced_topics(caller, session['topics'])
    record = await lease_session(**session, owner=caller.owner(), granted=caller.lease_grants())
    return {**record, 'refused_topics': refused_topics}


def administration(handler):
    """A token administration route: the shared key only; its answers are never cached, since one carries a token."""
    @functools.wraps(handler)
    async def route(request):
        try:
            request_access(request).require_admin()
            return JSONResponse(await handler(request), headers={'Cache-Control': 'no-store'})
        except AccessRefused as exc:
            return refused(exc)
        except TokenConflict as exc:
            return refused(exc, 409)
        except RequestTooLarge:
            return JSONResponse({'error': ERRORS[413]}, status_code=413)
        except (ValueError, TypeError, UnicodeError) as exc:
            return JSONResponse({'error': str(exc)}, status_code=400)
        except RedisError as exc:
            return JSONResponse({'error': report_storage_failure(exc)}, status_code=503)
    return route


@administration
async def tokens(request):
    """List tokens, or issue one with {"name": ..., "channels": [...]}."""
    if request.method == 'GET':
        return await access.list_tokens()
    body = await read_json(request)
    if not isinstance(body, dict) or set(body) != {'name', 'channels'}:
        raise ValueError('Expected name and channels')
    return await access.issue_token(body['name'], body['channels'])


@administration
async def session_owner(request):
    """Release a session ID, for example one the shared key announced before its installation got a token."""
    return await release_session(request.path_params['session_id'])


@administration
async def token(request):
    """Change one token's grants with {"grant": [...]} or {"withdraw": [...]}, or revoke it with DELETE."""
    name = request.path_params['name']
    if request.method == 'DELETE':
        return await access.revoke_token(name)
    body = await read_json(request)
    if not isinstance(body, dict) or set(body) not in ({'grant'}, {'withdraw'}):
        raise ValueError('Expected grant or withdraw')
    if 'grant' in body:
        return await access.grant_channels(name, body['grant'])
    return await access.withdraw_channels(name, body['withdraw'])


async def granted(request):
    """The channels this bearer may use when the request arrived; null for the shared key, which may use every one."""
    return JSONResponse({'channels': request_access(request).channels()})


async def subscribe(websocket):
    await websocket.accept()
    async with anyio.create_task_group() as tasks:
        subscription = tasks.cancel_scope
        tasks.start_soon(end_on_client_frame, websocket, subscription)
        await follow_channel(websocket)
        subscription.cancel()
    # Only a data frame leaves both sides open: a close from either side, or a failed send, has already ended it.
    if websocket.client_state == websocket.application_state == WebSocketState.CONNECTED:
        await end_subscription(websocket, CLIENT_DATA_REFUSED, 1008)


async def end_on_client_frame(websocket, subscription):
    """A subscriber sends nothing; frames left unread would wait in the server's queue, so the first one ends it."""
    await websocket.receive()
    subscription.cancel()


async def follow_channel(websocket):
    try:
        channel = websocket.path_params['channel']
        cursor = websocket.query_params.get('cursor', READ_CURSOR)
        channel_key(channel)
        caller = request_access(websocket)
        require_channel(caller, channel)
        validate_cursor(cursor)
        while True:
            batch = await receive(channel, cursor, 30, conversation_id=websocket.query_params.get('conversation_id'))
            # A subscription lasts; each batch goes out only while the bearer is still granted the channel.
            caller = await caller.current()
            require_channel(caller, channel)
            cursor = batch['cursor']
            for message in batch['messages']:
                await websocket.send_json(message)
            if not batch['messages']:
                await websocket.send_json({'type': 'heartbeat', 'cursor': cursor})
    except WebSocketDisconnect:
        pass
    except AccessRefused as exc:
        await end_subscription(websocket, str(exc), 1008)
    except RedisError as exc:
        await end_subscription(websocket, report_storage_failure(exc), 1011)
    except ValueError as exc:
        await end_subscription(websocket, str(exc), 1008)


async def end_subscription(websocket, error, code):
    """Report the failure to a connected subscriber; one that has left ends quietly, as on the normal path."""
    with contextlib.suppress(WebSocketDisconnect):
        await websocket.send_json({'error': error})
        await websocket.close(code=code)




inner = Starlette(routes=[Route('/status', health),
    Route('/harness', download), Route('/harness.sha256', download), Route('/help', help_page), Route('/health', health),
    Route('/help/reference', reference_page),
    Route('/channels/{channel}/messages', messages, methods=['GET', 'POST']),
    Route('/channels/{channel}/cursor', cursor), Route('/sessions', sessions, methods=['GET', 'POST']),
    Route('/access', granted), Route('/admin/tokens', tokens, methods=['GET', 'POST']),
    Route('/admin/tokens/{name}', token, methods=['POST', 'DELETE']),
    Route('/admin/sessions/{session_id}/owner', session_owner, methods=['DELETE']),
    WebSocketRoute('/channels/{channel}/subscribe', subscribe), Mount('/', app=McpRequestGuard(mcp_app))], lifespan=lifespan)


def create_app():
    """Build the service when it starts: importing this module reads no settings and creates no key or client."""
    configure_storage()
    return CredentialAuth(inner, load_key(), MAX_BODY)

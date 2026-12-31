"""Operator command for installation tokens, run in the service container with the shared key.

`issue` prints the new token alone on stdout, so it can be piped into a client's `channels key --stdin` without
appearing on a screen; every other result goes to stdout as JSON."""
import argparse
import json
import os
import sys
from pathlib import Path

import httpx

from polyagent_channels.auth import DEFAULT_KEY_FILE


def command_parser():
    parser = argparse.ArgumentParser(prog='channels-admin', description='Issue installation tokens and grant them channels.')
    service = os.environ.get('CHANNEL_URL')
    parser.add_argument('--url', default=service, required=service is None,
                        help='Service address as seen from where this runs (default: CHANNEL_URL, which the service '
                             'container sets)')
    commands = parser.add_subparsers(dest='command', required=True)
    issue = commands.add_parser('issue', help='Create a token; prints only the token, once')
    issue.add_argument('name')
    issue.add_argument('--channel', action='append', default=[], help='Channel to grant; repeat for more')
    for name, text in (('grant', 'Grant channels to a token'), ('withdraw', 'Withdraw channels from a token')):
        change = commands.add_parser(name, help=text)
        change.add_argument('name')
        change.add_argument('--channel', action='append', required=True, help='Channel; repeat for more')
    revoke = commands.add_parser('revoke', help='Delete a token; its next request is refused')
    revoke.add_argument('name')
    commands.add_parser('list', help='List token names and their channels')
    release = commands.add_parser('release', help='Forget which bearer owns a session ID; the next to announce it owns it')
    release.add_argument('session_id')
    return parser


def shared_key():
    return Path(os.environ.get('CHANNEL_KEY_FILE', DEFAULT_KEY_FILE)).read_text().strip()


def run(options, client):
    if options.command == 'list':
        return client.get('/admin/tokens')
    if options.command == 'issue':
        return client.post('/admin/tokens', json={'name': options.name, 'channels': options.channel})
    if options.command == 'revoke':
        return client.delete('/admin/tokens/' + options.name)
    if options.command == 'release':
        return client.delete('/admin/sessions/' + options.session_id + '/owner')
    return client.post('/admin/tokens/' + options.name, json={options.command: options.channel})


def service_answer(response):
    """The service's JSON object, or None when another server at the address answered."""
    try:
        answer = response.json()
    except ValueError:
        return None
    return answer if isinstance(answer, dict) else None


def service_error(answer):
    return str(answer.get('error', '')) if answer is not None else 'no service answer'


def main(arguments=None):
    options = command_parser().parse_args(arguments)
    headers = {'Authorization': 'Bearer ' + shared_key()}
    with httpx.Client(base_url=options.url, headers=headers, timeout=10, follow_redirects=False) as client:
        response = run(options, client)
    answer = service_answer(response)
    if response.is_error or answer is None:
        print('channels-admin failed: HTTP ' + str(response.status_code) + ' ' + service_error(answer), file=sys.stderr)
        return 1
    if options.command == 'issue':
        print('issued ' + answer['name'] + ' for channels: ' + (', '.join(answer['channels']) or '(none)'), file=sys.stderr)
        print(answer['token'])
        return 0
    print(json.dumps(answer, ensure_ascii=False, indent=1))
    return 0


if __name__ == '__main__':
    sys.exit(main())

"""Optional GitHub App token broker: short-lived, repository-scoped tokens instead of a long-lived login.

The host keeps the App's private key and each project's binding (which repositories, which permissions)
in ~/.local/share/jail/github/, which no agent container mounts. A small sidecar per project gets that
project's key and binding read-only, signs a JWT, and exchanges it for an installation token limited to the
bound repository IDs and permissions. The agent container only asks the sidecar for "the token": nothing it
sends decides which repositories or permissions it gets. Tokens last an hour at most, are cached in the
sidecar's memory until five minutes before they expire, and are never written to disk or logged.

Signing uses the openssl command, present in the image and on the host, so no extra Python dependency.
"""

from __future__ import annotations
import base64
import datetime
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

API = 'https://api.github.com'
PORT = 8099
# Permissions a binding may request, and the default subset (GitHub's names).
PERMISSIONS = {
    'metadata': ('read',),
    'contents': ('read', 'write'),
    'pull_requests': ('read', 'write'),
    'issues': ('read', 'write'),
    'actions': ('read', 'write'),
    'checks': ('read', 'write'),
    'statuses': ('read', 'write'),
    'workflows': ('write',),
}
DEFAULT_PERMISSIONS = {'metadata': 'read', 'contents': 'write', 'pull_requests': 'write'}
REPO = re.compile(r'[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}')
LOGIN = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?')
REFRESH_MARGIN = 300


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def app_jwt(app_id, key_path, now=None):
    """An RS256 JWT for the App, valid ten minutes (backdated a minute for clock skew)."""
    now = int(time.time() if now is None else now)
    header = b64(json.dumps({'alg': 'RS256', 'typ': 'JWT'}).encode())
    claims = b64(json.dumps({'iat': now - 60, 'exp': now + 540, 'iss': str(app_id)}).encode())
    signing = f'{header}.{claims}'.encode()
    signature = subprocess.run(
        ['openssl', 'dgst', '-sha256', '-sign', str(key_path)], input=signing, capture_output=True, check=True
    ).stdout
    return f'{header}.{claims}.{b64(signature)}'


def request(method, url, token, body=None, opener=None):
    req = urllib.request.Request(
        url,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            'Authorization': f'Bearer {token}',
            'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'jail-github-broker',
        },
    )
    with (opener or urllib.request.urlopen)(req, timeout=20) as response:
        return json.loads(response.read())


def validate_binding(binding):
    """A binding must name repository IDs and only known permissions; refuse anything wider."""
    ids = binding.get('repository_ids')
    if not isinstance(ids, list) or not ids or not all(isinstance(i, int) and i > 0 for i in ids):
        raise ValueError('binding must list at least one repository ID; tokens are never issued for all repositories')
    perms = binding.get('permissions')
    if not isinstance(perms, dict) or not perms:
        raise ValueError('binding must list permissions')
    for name, level in perms.items():
        if level not in PERMISSIONS.get(name, ()):
            raise ValueError(f'permission {name}={level} is not allowed')
    for key in ('app_id', 'installation_id'):
        if not isinstance(binding.get(key), int) or binding[key] <= 0:
            raise ValueError(f'binding needs a numeric {key}')
    return binding


RANK = {'read': 1, 'write': 2}


def check_scope(reply, binding):
    """Refuse a token wider than the binding: all repositories, other repositories, or more permission."""
    if reply.get('repository_selection') == 'all':
        raise ValueError('GitHub returned a token for all repositories; refusing it')
    granted = {r.get('id') for r in reply.get('repositories', [])}
    if not granted or granted - set(binding['repository_ids']):
        raise ValueError('GitHub returned a token for repositories outside the binding; refusing it')
    for name, level in reply.get('permissions', {}).items():
        if RANK.get(level, 3) > RANK.get(binding['permissions'].get(name), 0):
            raise ValueError(f'GitHub returned {name}={level}, wider than the binding; refusing it')


def mint(binding, key_path, now=None, opener=None):
    """Exchange the App JWT for an installation token scoped to exactly the binding's repositories and permissions."""
    validate_binding(binding)
    body = {'repository_ids': binding['repository_ids'], 'permissions': binding['permissions']}
    url = f'{API}/app/installations/{binding["installation_id"]}/access_tokens'
    reply = request('POST', url, app_jwt(binding['app_id'], key_path, now), body, opener)
    check_scope(reply, binding)
    expires = datetime.datetime.fromisoformat(reply['expires_at'].replace('Z', '+00:00')).timestamp()
    return {'token': reply['token'], 'expires_at': reply['expires_at'], 'expires': expires}


class Cache:
    def __init__(self, binding, key_path, opener=None, clock=time.time):
        self.binding, self.key_path, self.opener, self.clock = binding, key_path, opener, clock
        self.current = None
        self.lock = threading.Lock()

    def get(self):
        with self.lock:
            if not self.current or self.current['expires'] - self.clock() < REFRESH_MARGIN:
                self.current = mint(self.binding, self.key_path, self.clock(), self.opener)
            return {'token': self.current['token'], 'expires_at': self.current['expires_at']}


REQUEST_TIMEOUT = 10  # seconds
MAX_HANDLERS = 32


def serve(binding_path='/run/jail-github/binding.json', key_path='/run/jail-github/app.pem', port=PORT, clients=()):
    """Serve the token and info to clients only: the agent container, at the address Jail pinned it to."""
    binding = validate_binding(json.loads(Path(binding_path).read_text()))
    cache = Cache(binding, key_path)

    class Handler(BaseHTTPRequestHandler):
        timeout = REQUEST_TIMEOUT  # a client that stops sending or reading frees its handler

        def do_GET(self):
            if self.path not in ('/token', '/info'):
                self.send_error(404)
                return
            try:
                if self.path == '/info':  # non-secret: lets the agent assign pull requests without @me
                    payload = json.dumps(
                        {'repositories': binding.get('repositories', []), 'assignee': binding.get('assignee')}
                    ).encode()
                else:
                    payload = json.dumps(cache.get()).encode()
                status = 200
            except Exception as exc:  # never include the token or key in errors
                payload = json.dumps({'error': type(exc).__name__}).encode()
                status = 502
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):  # no request log: nothing in it is useful and tokens stay out of logs
            pass

    allowed = frozenset(clients)

    class Server(ThreadingHTTPServer):
        slots = threading.BoundedSemaphore(MAX_HANDLERS)

        def verify_request(self, request, client_address):
            # Anything else that can route here (another container across Podman's networks) is closed
            # unanswered: the token is the project's.
            return client_address[0] in allowed

        def process_request(self, request, client_address):
            # At most MAX_HANDLERS threads; more connections wait in the listen queue instead of each taking one.
            self.slots.acquire()
            try:
                super().process_request(request, client_address)
            except BaseException:
                self.slots.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self.slots.release()

    with Server(('0.0.0.0', port), Handler) as server:
        server.serve_forever()


# Host side: protected state and the jail github commands.


def state_dir():
    return Path.home() / '.local/share/jail/github'


APP_NAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}')


def app_dir(app='default'):
    """Where a configured App's key and IDs live: today's single App is 'default', at the top level, so the
    previous version still finds it; others are under apps/<name>/."""
    if not APP_NAME.fullmatch(app):
        raise ValueError(f'{app!r} is not a GitHub App name')
    return state_dir() if app == 'default' else state_dir() / 'apps' / app


def write_private(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f'{path} must be a regular file')
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data if isinstance(data, bytes) else data.encode())
        os.chmod(temp, mode)
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def configure(app_id, installation_id, key_file, app='default'):
    key = Path(key_file).expanduser()
    if key.is_symlink() or not key.is_file():
        raise ValueError(f'{key} must be a regular file')
    data = key.read_bytes()
    if b'PRIVATE KEY-----' not in data:
        raise ValueError(f'{key} is not a PEM private key')
    if int(app_id) <= 0 or int(installation_id) <= 0:
        raise ValueError('App and installation IDs are positive numbers')
    folder = app_dir(app)
    write_private(folder / 'app.pem', data)
    write_private(
        folder / 'app.json', json.dumps({'app_id': int(app_id), 'installation_id': int(installation_id)}) + '\n'
    )
    return folder / 'app.pem'


def app_settings(app='default'):
    folder = app_dir(app)
    path = folder / 'app.json'
    if not path.is_file() or not (folder / 'app.pem').is_file():
        named = '' if app == 'default' else f' --app {app}'
        raise ValueError(
            f'No GitHub App {app!r} configured; run: jail github configure{named} --app-id N --installation-id N --key FILE'
        )
    return json.loads(path.read_text())


def parse_permissions(items):
    perms = dict(DEFAULT_PERMISSIONS)
    for item in items or ():
        name, _, level = item.partition('=')
        if level not in PERMISSIONS.get(name, ()):
            raise ValueError(f'permission {item} is not allowed')
        perms[name] = level
    return perms


def binding_path(project):
    return state_dir() / 'bindings' / (hashlib.sha256(str(project).encode()).hexdigest()[:16] + '.json')


def binding_revision(binding):
    return hashlib.sha256(json.dumps(binding, sort_keys=True).encode()).hexdigest() if binding else None


def home_grant(binding):
    return binding_revision(
        {
            'app': binding.get('app', 'default'),
            'app_id': binding['app_id'],
            'installation_id': binding['installation_id'],
            'repository_ids': sorted(set(binding['repository_ids'])),
            'permissions': binding['permissions'],
        }
    )


def bind(project, repos, permissions=(), assignee=None, opener=None, app='default'):
    """Resolve repository names to IDs through the installation, then store the project's binding."""
    if not repos:
        raise ValueError('name at least one repository, for example --repo owner/name')
    if any(not REPO.fullmatch(r) for r in repos):
        raise ValueError('repositories are owner/name')
    if assignee and not LOGIN.fullmatch(assignee):
        raise ValueError('assignee must be a GitHub login')
    settings = app_settings(app)
    perms = parse_permissions(permissions)
    jwt = app_jwt(settings['app_id'], app_dir(app) / 'app.pem')
    # An installation token limited to metadata is enough to list what the installation can see.
    probe = request(
        'POST',
        f'{API}/app/installations/{settings["installation_id"]}/access_tokens',
        jwt,
        {'permissions': {'metadata': 'read'}},
        opener,
    )['token']
    visible, page = {}, 1
    while True:
        rows = request('GET', f'{API}/installation/repositories?per_page=100&page={page}', probe, None, opener)[
            'repositories'
        ]
        visible.update({r['full_name'].lower(): r['id'] for r in rows})
        if len(rows) < 100:
            break
        page += 1
    missing = [r for r in repos if r.lower() not in visible]
    if missing:
        raise ValueError(
            f'the App installation cannot see {", ".join(missing)}; install it on those repositories first'
        )
    binding = validate_binding(
        {
            **settings,
            'project': str(project),
            'repositories': sorted(repos),
            'repository_ids': sorted(visible[r.lower()] for r in repos),
            'permissions': perms,
            'assignee': assignee,
            'app': app,
        }
    )
    from jail_env import project_lock, require_current_broker_controller
    from paths import launch_lock

    with project_lock(project), launch_lock():
        require_current_broker_controller()
        if app_settings(app) != settings:
            raise ValueError(f'GitHub App {app!r} changed during bind; run jail github bind again')
        write_private(binding_path(project), json.dumps(binding, indent=2) + '\n')
    return binding


def binding_for(project):
    path = binding_path(project)
    if path.is_symlink():
        raise ValueError(f'{path} must be a regular file')
    return validate_binding(json.loads(path.read_text())) if path.is_file() else None


def off(project):
    from jail_env import project_lock
    from paths import launch_lock

    with project_lock(project), launch_lock():
        binding_path(project).unlink(missing_ok=True)


def check_app(project, app):
    """The project's binding, refusing one made with a different App than the profile's (never switched)."""
    binding = binding_for(project)
    bound = (binding or {}).get('app', 'default')  # bindings from before named Apps used the single (default) App
    if binding and bound != app:
        raise ValueError(
            f'{project} is bound to GitHub App {bound!r}, but its profile uses {app!r}; '
            f'run jail github bind again (it uses the profile\'s App), or change the profile\'s github_app'
        )
    return binding


def broker_dir(project, state, app='default'):
    """The read-only folder mounted into the project's broker sidecar: its key and binding, nothing else.
    app is the one the project's profile uses; a binding made with another App is refused, never switched."""
    return stage_binding(state, check_app(project, app))


def stage_binding(state, binding):
    if not binding:
        return None
    app = binding.get('app', 'default')
    target = Path(state) / 'github'
    if target.is_symlink():
        raise ValueError(f'{target} must not be a symlink')
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    write_private(target / 'binding.json', json.dumps(binding) + '\n', 0o644)
    write_private(target / 'app.pem', (app_dir(app) / 'app.pem').read_bytes(), 0o600)
    return target


if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description='The GitHub token broker for one Jail agent container.')
    parser.add_argument('command', choices=['serve'])
    parser.add_argument('--client', required=True, type=ipaddress.ip_address, help="the agent container's address")
    serve(clients={str(parser.parse_args().client)})

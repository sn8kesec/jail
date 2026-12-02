"""The host side of `jail <harness> --acp`: connects an ACP client on the host to an agent in a Jail container.

ACP is JSON-RPC, one object per line. The agent may ask its client to read and write files and to run commands,
which the client does on the host: Toad checks neither its own advertised capabilities nor the path. So every
message is parsed and rebuilt from what Jail allows, and nothing is passed through as it came. Jail's own output
and the container's stderr never reach the protocol's stdout.
"""

from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import threading
from urllib.parse import quote, unquote, urlsplit

# Longer lines end the connection; Toad's own limit is 10 MiB.
MAX_LINE = 8 << 20
INVALID, REFUSED, BAD_PARAMS = -32600, -32601, -32602
# The plain values each client method may carry (ACP v1 schema); cwd, mcpServers and prompt are rebuilt in params.
PARAMS = {
    'initialize': (),
    'authenticate': ('methodId',),
    'logout': (),
    'session/new': (),
    'session/load': ('sessionId',),
    'session/resume': ('sessionId',),
    'session/list': ('cursor',),
    'session/close': ('sessionId',),
    'session/delete': ('sessionId',),
    'session/prompt': ('sessionId',),
    'session/cancel': ('sessionId',),
    'session/set_mode': ('sessionId', 'modeId'),
    'session/set_config_option': ('sessionId', 'configId', 'type', 'value'),
    '$/cancel_request': ('requestId',),
}


def claim_stdio():
    """Keep stdin and stdout for the protocol: returns private copies, which programs started later don't inherit.
    For them and for this process, stdin is empty and stdout is stderr."""
    sys.stdout.flush()
    own = os.dup(0), os.dup(1)
    empty = os.open(os.devnull, os.O_RDONLY)
    os.dup2(empty, 0)
    os.close(empty)
    os.dup2(2, 1)
    return own


def note(text):
    print(f'jail: acp: {text}', file=sys.stderr, flush=True)


def lines(fd):
    """The lines of a pipe, each at most MAX_LINE bytes."""
    pending, searched = bytearray(), 0
    while chunk := os.read(fd, 1 << 16):
        pending += chunk
        while (end := pending.find(b'\n', searched)) >= 0:
            if end > MAX_LINE:
                raise ValueError(f'a message is longer than {MAX_LINE} bytes')
            yield bytes(pending[:end])
            del pending[: end + 1]
            searched = 0
        searched = len(pending)
        if searched > MAX_LINE:
            raise ValueError(f'a message is longer than {MAX_LINE} bytes')
    if pending:
        yield bytes(pending)


def constant(name):
    raise ValueError(f'{name} is not JSON')


def valid_id(value):
    return isinstance(value, (str, int)) and not isinstance(value, bool)


def parse(line):
    """A JSON-RPC request, notification or response, or None."""
    try:
        data = json.loads(line, parse_constant=constant)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    if 'id' in data and data['id'] is not None and not valid_id(data['id']):
        return None
    if 'method' in data:
        # One kind only: clients differ on which wins when a message has both.
        return data if isinstance(data['method'], str) and not {'result', 'error'} & set(data) else None
    return data if 'id' in data and ('result' in data) != ('error' in data) else None


def encode(message):
    # ASCII only: Node's readline also ends a line at U+2028, so one inside a string could start a message of its own.
    data = json.dumps({'jsonrpc': '2.0', **message}, separators=(',', ':')).encode() + b'\n'
    if len(data) > MAX_LINE:
        raise ValueError(f'a message is longer than {MAX_LINE} bytes')
    return data


def without_meta(value):
    """The value without _meta, where extensions put what they add to the protocol, such as a command for the
    client to run."""
    if isinstance(value, dict):
        return {k: without_meta(v) for k, v in value.items() if k != '_meta'}
    return [without_meta(v) for v in value] if isinstance(value, list) else value


def texts(value, names):
    """Those of the names that are strings."""
    return {n: value[n] for n in names if isinstance(value.get(n), str)} if isinstance(value, dict) else {}


def initialized(result):
    """An agent's answer to initialize. A sign-in method may carry a command or the names of variables to send,
    which the client would use on the host, so only methods the agent runs itself are kept."""
    if not isinstance(result, dict):
        return {}
    offered = result.get('agentCapabilities')
    methods = result.get('authMethods')
    return {
        **({'protocolVersion': result['protocolVersion']} if isinstance(result.get('protocolVersion'), int) else {}),
        'agentInfo': texts(result.get('agentInfo'), ('name', 'title', 'version')),
        'agentCapabilities': {
            # The client's MCP servers and embedded content stay on the host (from_client), so aren't offered.
            k: v
            for k, v in (offered if isinstance(offered, dict) else {}).items()
            if k not in ('mcpCapabilities', 'promptCapabilities')
        },
        'authMethods': [
            texts(m, ('id', 'name', 'description'))
            for m in (methods if isinstance(methods, list) else [])
            if isinstance(m, dict) and m.get('type', 'agent') == 'agent'
        ],
    }


def refusal(ident, method):
    return {'id': ident, 'error': {'code': REFUSED, 'message': f'Jail does not allow {method[:80]}'}}


class Filter:
    """What may cross between the client and the agent. Each method returns (destination, message) pairs."""

    def __init__(self, project, inside):
        # Resolved before anything from the client: cwd is checked against it below.
        self.project, self.inside = Path(os.path.realpath(project)), PurePosixPath(inside)
        self.asked = {}  # the client's requests awaiting an answer
        self.permissions = set()  # the agent's
        self.lock = threading.Lock()

    def from_client(self, line):
        message = parse(line)
        if message is None:
            return [('client', {'id': None, 'error': {'code': INVALID, 'message': 'Not a JSON-RPC message'}})]
        ident = message.get('id')
        if 'method' not in message:
            with self.lock:
                if ident not in self.permissions:
                    return []
                self.permissions.discard(ident)
            result = message.get('result')
            chosen = texts(result.get('outcome') if isinstance(result, dict) else None, ('outcome', 'optionId'))
            if 'outcome' in chosen:
                return [('agent', {'id': ident, 'result': {'outcome': chosen}})]
            return [('agent', {'id': ident, 'error': {'code': INVALID, 'message': 'The client did not answer'}})]
        if message['method'] not in PARAMS:
            note(f'refused {message["method"][:80]!r} from the client')
            return [('client', refusal(ident, message['method']))] if ident is not None else []
        try:
            params = self.params(message)
        except ValueError as exc:
            note(exc)
            return (
                [('client', {'id': ident, 'error': {'code': BAD_PARAMS, 'message': f'Jail: {exc}'}})]
                if (ident is not None)
                else []
            )
        if ident is not None:
            with self.lock:
                self.asked[ident] = message['method']
        return [
            (
                'agent',
                {
                    **({'id': ident} if ident is not None else {}),
                    'method': message['method'],
                    'params': params,
                },
            )
        ]

    def params(self, message):
        """The parameters rebuilt from PARAMS. The rest, _meta included, may hold the host's commands or credentials."""
        method = message['method']
        params = message.get('params', {} if method in ('logout', 'session/list') else None)
        if not isinstance(params, dict):
            raise ValueError(f'{method} needs an object of parameters')
        if method == 'initialize':
            # No file, terminal, sign-in or elicitation callbacks, and no extension.
            version = params.get('protocolVersion')
            return {
                **({'protocolVersion': version} if isinstance(version, int) else {}),
                'clientCapabilities': {'fs': {'readTextFile': False, 'writeTextFile': False}, 'terminal': False},
                'clientInfo': texts(params.get('clientInfo'), ('name', 'title', 'version')),
            }
        kept = {k: params[k] for k in PARAMS[method] if params.get(k) is not None}
        if not all(isinstance(v, (str, int)) for v in kept.values()):
            raise ValueError(f'{method} has a parameter that is not a plain value')
        if method in ('session/new', 'session/load', 'session/resume'):
            if params.get('mcpServers'):
                note("the client's MCP servers were not passed to the agent")
            # The ACP v1 schema requires cwd in all three.
            return {**kept, 'cwd': self.folder(params.get('cwd')), 'mcpServers': []}
        if method == 'session/list' and params.get('cwd') is not None:
            return {**kept, 'cwd': self.folder(params['cwd'])}
        if method == 'session/prompt':
            prompt = params.get('prompt')
            if not isinstance(prompt, list):
                raise ValueError('session/prompt needs a list of content')
            return {**kept, 'prompt': [self.block(b) for b in prompt]}
        return kept

    def mapped(self, path):
        """A host path's place in the container, or None outside the project."""
        path = Path(os.path.realpath(path)) if isinstance(path, str) and os.path.isabs(path) else None
        if path is None or not path.is_relative_to(self.project):
            return None
        return str(self.inside / path.relative_to(self.project))

    def folder(self, cwd):
        path = self.mapped(cwd)
        if path is None:
            raise ValueError(f'the session folder must be in {self.project}')
        return path

    def block(self, block):
        """A prompt's content. A file the client read on the host becomes a link the agent opens in the container:
        a symlink the agent left in the project could have led the client to any host file."""
        kind = block.get('type') if isinstance(block, dict) else None
        if kind == 'text' and isinstance(block.get('text'), str):
            return {'type': 'text', 'text': block['text']}
        source = block.get('resource') if kind == 'resource' else block if kind == 'resource_link' else None
        uri = source.get('uri') if isinstance(source, dict) else None
        if not isinstance(uri, str):
            raise ValueError(
                'a prompt may hold text and links to files; Jail does not send other content from the host'
            )
        return {'type': 'resource_link', 'uri': self.link(uri), 'name': uri.rpartition('/')[2] or uri}

    def link(self, uri):
        """A file in the project by its path in the container; any other URI as it is."""
        parts = urlsplit(uri)
        if parts.scheme != 'file' or parts.netloc not in ('', 'localhost'):
            return uri
        path = self.mapped(unquote(parts.path))
        return 'file://' + quote(path) if path else uri

    def from_agent(self, line):
        message = parse(line)
        if message is None:
            note(f'ignored output that is not ACP: {line[:200]!r}')
            return []
        ident = message.get('id')
        if 'method' not in message:
            with self.lock:
                method = self.asked.pop(ident, None)
            if method is None:
                return []
            if 'error' in message:
                error = message['error'] if isinstance(message['error'], dict) else {}
                code, data = error.get('code'), error.get('data')
                reply = {
                    'code': code if isinstance(code, int) else INVALID,
                    'message': str(error.get('message', 'Agent error')),
                    **({'data': texts(data, ('reason', 'details', 'error'))} if isinstance(data, dict) else {}),
                }
                return [('client', {'id': ident, 'error': reply})]
            result = without_meta(message['result'])
            return [('client', {'id': ident, 'result': initialized(result) if method == 'initialize' else result})]
        method, params = message['method'], without_meta(message.get('params'))
        if method == 'session/update' and ident is None:
            return [('client', {'method': method, 'params': params})]
        if method == 'session/request_permission' and ident is not None:
            with self.lock:
                fresh = ident not in self.permissions
                self.permissions.add(ident)
            if fresh:
                return [('client', {'id': ident, 'method': method, 'params': params})]
        if ident is None:
            return []
        note(f'refused {method[:80]!r} from the agent')
        return [('agent', refusal(ident, method))]


class Bridge:
    """Runs the command that reaches the agent, with its stdin and stdout connected to the client through Filter."""

    def __init__(self, project, inside, stdio):
        self.filter, (self.requests_fd, self.out) = Filter(project, inside), stdio
        self.locks = {'client': threading.Lock(), 'agent': threading.Lock()}

    def start(self, command):
        self.child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        threading.Thread(target=self.requests, daemon=True).start()
        self.replies = threading.Thread(
            target=self.pump, args=(self.child.stdout.fileno(), self.filter.from_agent), daemon=True
        )
        self.replies.start()
        return self.child

    def requests(self):
        self.pump(self.requests_fd, self.filter.from_client)
        with self.locks['agent']:  # the client has hung up
            self.child.stdin.close()

    def pump(self, fd, screen):
        try:
            for line in lines(fd):
                if line.strip():
                    for destination, message in screen(line):
                        self.send(destination, encode(message))
        except (OSError, ValueError, RecursionError) as exc:
            note(exc)
            self.child.kill()

    def send(self, destination, data):
        with self.locks[destination]:
            if destination == 'agent' and self.child.stdin.closed:
                return
            fd = self.out if destination == 'client' else self.child.stdin.fileno()
            while data:
                try:
                    data = data[os.write(fd, data) :]
                except BrokenPipeError:
                    if destination == 'agent':  # it is ending; the command's own exit code says how
                        return
                    raise

    def finish(self):
        """Once the command has ended: everything the agent sent has gone to the client."""
        self.replies.join(timeout=10)


def run(command, project, inside, stdio):
    bridge = Bridge(project, inside, stdio)
    child = bridge.start(command)
    try:
        code = child.wait()
        bridge.finish()
    finally:
        if child.poll() is None:
            child.kill()
    return 128 - code if code < 0 else code

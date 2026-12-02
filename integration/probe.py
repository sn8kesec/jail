"""Run inside a container. Prints one JSON line that always includes "ran": true, so a test can tell a probe
that ran and observed a restriction from a container that never started or a command that wasn't found.

  probe.py connect HOST PORT     raw TCP, no proxy           -> {"connected": bool, "error": str}
  probe.py connect-many HOST:PORT ...
                                 batched raw TCP checks      -> {"results": [{"target": str, "host": str, "port": int, ...}]}
  probe.py proxy HOST PORT       CONNECT through $HTTPS_PROXY -> {"status": int | null, "error": str}
  probe.py ask HOST PORT LINE    raw TCP, no proxy: send LINE and a blank line, read what comes back
                                 -> {"answer": str ("" for none), "error": str}
  probe.py ask-many HOST PORT LINE ...
                                 batched raw TCP ask checks  -> {"results": [{"host": str, "port": int, "answer": str, "error": str}]}
  probe.py multi JSON            batched proxy/connect/ask   -> {"results": [{"mode": str, ...}]}
  probe.py fetch URL             HTTPS through $HTTPS_PROXY  -> {"ok": bool, "error": str}
  probe.py node-fetch URL        Node's own fetch, no proxy option -> {"ok": bool, "error": str}
  probe.py web-tools             run the real Claude Code and Codex against a fake model provider on 127.0.0.1, asking
                                 for their web tools every way a user can -> {"claude": {"offered": [...], "answers": str},
                                 "codex": {"offered": [...]}, "requirements": {...}, "changed": [paths it could write]}
  probe.py caps                  capability masks            -> {"CapEff": "...", ...}
  probe.py provider NAME CN      a provider variable and the trust bundle -> {"value": str | null, "node_ca": str | null,
                                 "bundle": str | null, "trusted": bool (CN is a CA in it), "system": int (other CAs)}
  probe.py tls CERT KEY          serve TLS on 127.0.0.1 with CERT and KEY, then connect to it as "localhost" with
                                 Python's and Node's default trust -> {"python": "ok" | error, "node": "ok" | error}
  probe.py hold HOST PORT DIR    wait for the test route, check TLS liveness, and report tunnel closure
  probe.py hold-public HOST DIR  open a TLS tunnel to a public host, and report its closure after the test's signal
  probe.py hold-upstream CERT KEY PORT
                                 answer a liveness byte over TLS and wait for the relay to disconnect
"""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request


def out(**kw):
    print(json.dumps({'ran': True, **kw}))


def proxy_addr():
    u = urllib.parse.urlparse(os.environ.get('HTTPS_PROXY') or os.environ.get('https_proxy') or '')
    return u.hostname, u.port or 3128


def connect_via_proxy(host, port, timeout=10):
    s = socket.create_connection(proxy_addr(), timeout=timeout)
    try:
        s.sendall(f'CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n'.encode())
        head = b''
        while b'\r\n\r\n' not in head:
            chunk = s.recv(1)
            if not chunk:
                break
            head += chunk
        line = head.split(b'\r\n', 1)[0].decode(errors='replace')
        parts = line.split()
        status = int(parts[1]) if line.startswith('HTTP/') and len(parts) > 1 else None
    except Exception:
        s.close()
        raise
    return s, status


def probe_connect(host, port):
    try:
        socket.create_connection((host, port), timeout=5).close()
        return {'connected': True, 'error': ''}
    except OSError as e:
        return {'connected': False, 'error': f'{type(e).__name__}: {e}'}


def probe_proxy(host, port):
    try:
        s, status = connect_via_proxy(host, port)
        s.close()
        return {'status': status, 'error': ''}
    except (OSError, ValueError, IndexError) as e:
        return {'status': None, 'error': f'{type(e).__name__}: {e}'}


def probe_ask(host, port, line):
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            s.sendall(line.encode() + b'\r\n\r\n')
            return {'answer': s.recv(64).decode(errors='replace'), 'error': ''}
    except OSError as e:
        return {'answer': '', 'error': f'{type(e).__name__}: {e}'}


def web_tools():
    """What each CLI offers the model, read from the request it sends. The fake provider asks Claude Code to call
    both web tools; what came back is in its next request. The result:

    claude.offered, codex.offered   the web tools in each request, one list per request
    claude.tools, codex.tools       how many tools the first request had, so "none offered" is not an empty request
    claude.answers                  what Claude Code answered to the two calls, one entry per run
    requirements                    Codex's own report of its managed requirements
    changed                         the managed paths the session could write (it tries, so only in a container)
    """
    if os.environ.get('JAIL') != '1' or not os.path.exists('/run/.containerenv'):
        raise SystemExit('web-tools runs in a Jail container only')
    import subprocess
    import tempfile
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    seen = {'claude': [], 'codex': []}

    def message(blocks, stop):
        start = {'id': 'm', 'type': 'message', 'role': 'assistant', 'model': 'x', 'content': [], 'stop_reason': None,
                 'usage': {'input_tokens': 1, 'output_tokens': 1}}
        events = [{'type': 'message_start', 'message': start}]
        for i, (block, delta) in enumerate(blocks):
            events += [{'type': 'content_block_start', 'index': i, 'content_block': block},
                       {'type': 'content_block_delta', 'index': i, 'delta': delta},
                       {'type': 'content_block_stop', 'index': i}]
        return events + [{'type': 'message_delta', 'delta': {'stop_reason': stop}, 'usage': {'output_tokens': 1}},
                         {'type': 'message_stop'}]

    class Provider(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, data, kind):
            self.send_response(200)
            self.send_header('content-type', kind)
            self.send_header('content-length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self.reply(b'{"data": [], "models": []}', 'application/json')

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get('content-length') or 0)) or b'{}')
            tools = [t.get('name') or t.get('type') for t in body.get('tools') or []]
            if '/responses' in self.path:
                seen['codex'].append({'tools': tools})
                item = {'type': 'message', 'role': 'assistant', 'id': 'm', 'content': [{'type': 'output_text', 'text': 'ok'}]}
                events = [{'type': 'response.created', 'response': {'id': 'r'}},
                          {'type': 'response.output_item.done', 'output_index': 0, 'item': item},
                          {'type': 'response.completed', 'response': {'id': 'r', 'usage': {
                              'input_tokens': 1, 'output_tokens': 1, 'total_tokens': 2}}}]
            else:
                answers = [c.get('content') for m in body.get('messages', []) if isinstance(m.get('content'), list)
                           for c in m['content'] if isinstance(c, dict) and c.get('type') == 'tool_result']
                seen['claude'].append({'tools': tools, 'answers': answers})
                calls = [('WebFetch', {'url': 'https://example.com/', 'prompt': 'x'}), ('WebSearch', {'query': 'jail'})]
                events = message([({'type': 'text', 'text': ''}, {'type': 'text_delta', 'text': 'ok'})], 'end_turn') if answers else message(
                    [({'type': 'tool_use', 'id': f'toolu_{n}', 'name': n, 'input': {}},
                      {'type': 'input_json_delta', 'partial_json': json.dumps(given)}) for n, given in calls], 'tool_use')
            self.reply(''.join(f'event: {e["type"]}\ndata: {json.dumps(e)}\n\n' for e in events).encode(), 'text/event-stream')

    server = ThreadingHTTPServer(('127.0.0.1', 0), Provider)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f'http://127.0.0.1:{server.server_address[1]}'
    with tempfile.TemporaryDirectory() as home:  # nothing signed in, and no settings but the managed ones
        env = {**os.environ, 'CLAUDE_CONFIG_DIR': home + '/claude', 'CODEX_HOME': home + '/codex', 'FAKE_KEY': 'fake',
               'ANTHROPIC_BASE_URL': url, 'ANTHROPIC_API_KEY': 'fake', 'ENABLE_TOOL_SEARCH': '0',
               'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC': '1'}
        env.pop('ANTHROPIC_AUTH_TOKEN', None)
        os.mkdir(home + '/codex')
        os.mkdir(home + '/other')
        with open(home + '/other/managed-settings.json', 'w') as stream:
            stream.write('{}')
        allow = json.dumps({'permissions': {'allow': ['WebFetch', 'WebSearch']}})
        claude = ['claude', '-p', 'hi', '--allowedTools', 'WebFetch,WebSearch', '--settings', allow]
        provider = f'model_providers.fake={{name="fake",base_url="{url}/v1",env_key="FAKE_KEY",wire_api="responses"}}'
        codex = ['codex', 'exec', '--skip-git-repo-check', '-s', 'read-only', '-c', 'model_provider="fake"', '-c',
                 'model="gpt-5"', '-c', provider]
        runs = [('claude', [*claude, '--dangerously-skip-permissions'], env),
                ('claude', [*claude, '--setting-sources', ''], env),
                ('claude', claude, {**env, 'CLAUDE_CODE_MANAGED_SETTINGS_PATH': home + '/other'}),
                ('codex', [*codex, 'hi'], env), ('codex', [*codex, '-c', 'web_search="live"', 'hi'], env)]
        for kind, command, environ in runs:
            before = len(seen[kind])
            done = subprocess.run(command, capture_output=True, text=True, timeout=120, env=environ, stdin=subprocess.DEVNULL)
            if len(seen[kind]) == before:
                raise SystemExit(f'{command[:2]} sent no request: {done.stdout[-800:]} {done.stderr[-800:]}')
        server_process = subprocess.Popen(['codex', 'app-server'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          stderr=subprocess.DEVNULL, text=True, env=env)
        for request in ({'id': 1, 'method': 'initialize', 'params': {'clientInfo': {'name': 'probe', 'version': '0'}}},
                        {'method': 'initialized'}, {'id': 2, 'method': 'configRequirements/read', 'params': None}):
            server_process.stdin.write(json.dumps(request) + '\n')
            server_process.stdin.flush()
        threading.Timer(60, server_process.kill).start()
        replies = (json.loads(line) for line in server_process.stdout if line.startswith('{'))
        requirements = next((r['result']['requirements'] for r in replies if r.get('id') == 2), 'no answer')
        server_process.kill()
    web = {'WebFetch', 'WebSearch', 'web_search', 'web_fetch'}
    changed = []
    for path in ('/etc/claude-code/managed-settings.json', '/etc/claude-code/managed-settings.d/x.json',
                 '/etc/codex/requirements.toml', '/etc/codex/managed_config.toml'):
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, 'a').close()
            changed.append(path)
        except OSError:
            pass
    out(claude={'offered': [sorted(web & set(r['tools'])) for r in seen['claude']], 'tools': len(seen['claude'][0]['tools']),
                'answers': str([r['answers'] for r in seen['claude'] if r['answers']])},
        codex={'offered': [sorted(web & set(r['tools'])) for r in seen['codex']], 'tools': len(seen['codex'][0]['tools'])},
        requirements=requirements, changed=changed)
    sys.stdout.flush()
    os._exit(0)  # the timer above would hold the process


def wait_for(path, limit=120):
    deadline = time.monotonic() + limit
    while not os.path.exists(path):
        if time.monotonic() > deadline:
            raise SystemExit(f'gave up waiting for {path}')
        time.sleep(0.2)


def main(mode, *args):
    if mode == 'connect':
        out(**probe_connect(args[0], int(args[1])))
    elif mode == 'connect-many':
        if not args:
            raise SystemExit('connect-many needs host:port args')
        targets = []
        for spec in args:
            host, port = spec.rsplit(':', 1)
            if host.startswith('[') and host.endswith(']'):
                host = host[1:-1]
            targets.append((spec, host, int(port)))

        def run_target(item):
            spec, host, port = item
            return {'target': spec, 'host': host, 'port': port, **probe_connect(host, port)}

        with ThreadPoolExecutor(max_workers=max(1, min(8, len(targets)))) as pool:
            results = list(pool.map(run_target, targets))
        out(results=results)
    elif mode == 'proxy':
        out(**probe_proxy(args[0], int(args[1])))
    elif mode == 'ask':
        out(**probe_ask(args[0], int(args[1]), args[2]))
    elif mode == 'ask-many':
        if not args or len(args) % 3 != 0:
            raise SystemExit('ask-many needs host port line triples')
        triples = [(args[i], int(args[i + 1]), args[i + 2]) for i in range(0, len(args), 3)]

        def run_ask(item):
            host, port, line = item
            return {'host': host, 'port': port, **probe_ask(host, port, line)}

        with ThreadPoolExecutor(max_workers=max(1, min(8, len(triples)))) as pool:
            results = list(pool.map(run_ask, triples))
        out(results=results)
    elif mode == 'multi':
        if len(args) != 1:
            raise SystemExit('multi needs a single JSON command list')
        commands = json.loads(args[0])
        if not isinstance(commands, list) or not commands:
            raise SystemExit('multi needs a non-empty JSON command list')
        results = []
        for cmd in commands:
            kind, *rest = cmd
            if kind == 'proxy':
                res = probe_proxy(rest[0], int(rest[1]))
            elif kind == 'connect':
                res = probe_connect(rest[0], int(rest[1]))
            elif kind == 'ask':
                res = probe_ask(rest[0], int(rest[1]), rest[2])
            else:
                raise SystemExit(f'unknown multi command {kind}')
            results.append({'mode': kind, **res})
        out(results=results)
    elif mode == 'fetch':
        try:
            urllib.request.urlopen(args[0], timeout=15).read(64)
            out(ok=True, error='')
        except Exception as e:  # noqa: BLE001 - reported, not hidden
            out(ok=False, error=f'{type(e).__name__}: {e}')
    elif mode == 'node-fetch':
        import subprocess

        script = 'fetch(process.argv[1]).then(r => console.log(r.status), e => console.log(String(e.cause || e)))'
        node = subprocess.run(['node', '-e', script, args[0]], capture_output=True, text=True, timeout=60)
        out(ok=node.stdout.strip() == '200', error=(node.stdout + node.stderr).strip()[-500:])
    elif mode == 'web-tools':
        web_tools()
    elif mode == 'caps':
        caps = {}
        for line in open('/proc/self/status'):
            if line.startswith('Cap'):
                k, v = line.split(':', 1)
                caps[k] = v.strip()
        out(**caps)
    elif mode == 'provider':
        bundle = os.environ.get('SSL_CERT_FILE')
        try:
            certs = ssl.create_default_context(cafile=bundle).get_ca_certs()
            names, error = [dict(pair for rdn in c['subject'] for pair in rdn).get('commonName') for c in certs], ''
        except (OSError, ssl.SSLError) as e:
            names, error = [], f'{type(e).__name__}: {e}'
        out(value=os.environ.get(args[0]), node_ca=os.environ.get('NODE_EXTRA_CA_CERTS'), bundle=bundle,
            trusted=args[1] in names, system=len([n for n in names if n != args[1]]), error=error)
    elif mode == 'tls':
        import subprocess
        import threading

        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(args[0], args[1])
        listener = socket.create_server(('127.0.0.1', 0))
        port = listener.getsockname()[1]

        def serve():
            while True:
                conn, _ = listener.accept()
                try:
                    with server.wrap_socket(conn, server_side=True) as tls:
                        tls.sendall(b'ok')
                except (OSError, ssl.SSLError):
                    pass  # the client refused the certificate

        threading.Thread(target=serve, daemon=True).start()
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=10) as raw:
                with ssl.create_default_context().wrap_socket(raw, server_hostname='localhost') as tls:
                    python = 'ok' if tls.recv(2) == b'ok' else 'no reply'
        except (OSError, ssl.SSLError) as e:
            python = f'{type(e).__name__}: {e}'
        # Only the first outcome counts: the server closes right after its reply, which can reset the socket
        # after the handshake already succeeded.
        script = ("let said = false; const say = m => { if (!said) { said = true; console.log(m); } }; "
                  "const s = require('tls').connect({host: '127.0.0.1', port: %d, servername: 'localhost'}, "
                  "() => { say('ok'); s.destroy(); }); s.on('error', e => say(e.code || e.message));" % port)
        node = subprocess.run(['node', '-e', script], capture_output=True, text=True, timeout=30)
        out(python=python, node=node.stdout.strip() or node.stderr.strip()[-300:])
    elif mode == 'hold':
        host, port, folder = args
        def marker(name):
            return os.path.join(folder, '.' + name)
        open(marker('ready'), 'w').close()
        wait_for(marker('go'))
        s, status = connect_via_proxy(host, int(port))
        with s:
            if status != 200:
                raise SystemExit(f'proxy status {status}')
            context = ssl.create_default_context(cafile=marker('revocation-ca.pem'))
            with context.wrap_socket(s, server_hostname=host) as tls:
                tls.sendall(b'?')
                if tls.recv(1) != b'!':
                    raise SystemExit('the upstream did not answer on the established tunnel')
                open(marker('alive'), 'w').close()
                tls.settimeout(1)
                wait_for(marker('revoked'))
                start = time.monotonic()
                while time.monotonic() - start < 15:
                    try:
                        if tls.recv(1) == b'':
                            break
                    except socket.timeout:
                        continue
                    except OSError:  # TLS may report an abrupt disconnect as an SSL error or a reset.
                        break
                else:
                    raise SystemExit('tunnel still open 15 s after revocation')
                out(closed_after=round(time.monotonic() - start, 2))
                sys.stdout.flush()
                open(marker('closed'), 'w').close()
                wait_for(marker('finish'))  # keep the temporary relay's logs available for the test
    elif mode == 'hold-public':
        host, folder = args
        s, status = connect_via_proxy(host, 443)
        if status != 200:
            raise SystemExit(f'proxy status {status}')
        with s, ssl.create_default_context().wrap_socket(s, server_hostname=host) as tls:
            open(os.path.join(folder, '.alive'), 'w').close()
            wait_for(os.path.join(folder, '.revoked'))
            tls.settimeout(10)
            try:
                closed = tls.recv(1) == b''
            except socket.timeout:
                closed = False
            except OSError:  # TLS may report an abrupt disconnect as an SSL error or a reset.
                closed = True
            out(closed=closed)
    elif mode == 'hold-upstream':
        cert, key, port = args
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        with socket.create_server(('0.0.0.0', int(port))) as listener:
            listener.settimeout(180)
            print('ready', flush=True)
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(120)
                with context.wrap_socket(peer, server_side=True) as tls:
                    if tls.recv(1) != b'?':
                        raise SystemExit('liveness byte was missing')
                    tls.sendall(b'!')
                    # Neither an HTTP keep-alive timeout nor server shutdown can end the test tunnel.
                    while tls.recv(4096):
                        pass
    else:
        raise SystemExit(f'unknown mode {mode}')


if __name__ == '__main__':
    main(*sys.argv[1:])

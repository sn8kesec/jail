"""Run inside a container. Prints one JSON line that always includes "ran": true, so a test can tell a probe
that ran and observed a restriction from a container that never started or a command that wasn't found.

  probe.py connect HOST PORT     raw TCP, no proxy           -> {"connected": bool, "error": str}
  probe.py proxy HOST PORT       CONNECT through $HTTPS_PROXY -> {"status": int | null, "error": str}
  probe.py ask HOST PORT LINE    raw TCP, no proxy: send LINE and a blank line, read what comes back
                                 -> {"answer": str ("" for none), "error": str}
  probe.py fetch URL             HTTPS through $HTTPS_PROXY  -> {"ok": bool, "error": str}
  probe.py caps                  capability masks            -> {"CapEff": "...", ...}
  probe.py provider NAME CN      a provider variable and the trust bundle -> {"value": str | null, "node_ca": str | null,
                                 "bundle": str | null, "trusted": bool (CN is a CA in it), "system": int (other CAs)}
  probe.py tls CERT KEY          serve TLS on 127.0.0.1 with CERT and KEY, then connect to it as "localhost" with
                                 Python's and Node's default trust -> {"python": "ok" | error, "node": "ok" | error}
  probe.py hold HOST PORT DIR    wait for the test route, check TLS liveness, and report tunnel closure
  probe.py hold-upstream CERT KEY PORT
                                 answer a liveness byte over TLS and wait for the relay to disconnect
"""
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
    s.sendall(f'CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n'.encode())
    head = b''
    while b'\r\n\r\n' not in head:
        chunk = s.recv(1)
        if not chunk:
            break
        head += chunk
    line = head.split(b'\r\n', 1)[0].decode(errors='replace')
    status = int(line.split()[1]) if line.startswith('HTTP/') and len(line.split()) > 1 else None
    return s, status


def wait_for(path, limit=120):
    deadline = time.monotonic() + limit
    while not os.path.exists(path):
        if time.monotonic() > deadline:
            raise SystemExit(f'gave up waiting for {path}')
        time.sleep(0.2)


def main(mode, *args):
    if mode == 'connect':
        host, port = args[0], int(args[1])
        try:
            socket.create_connection((host, port), timeout=5).close()
            out(connected=True, error='')
        except OSError as e:
            out(connected=False, error=f'{type(e).__name__}: {e}')
    elif mode == 'proxy':
        try:
            s, status = connect_via_proxy(args[0], int(args[1]))
            s.close()
            out(status=status, error='')
        except OSError as e:
            out(status=None, error=f'{type(e).__name__}: {e}')
    elif mode == 'ask':
        try:
            with socket.create_connection((args[0], int(args[1])), timeout=5) as s:
                s.sendall(args[2].encode() + b'\r\n\r\n')
                out(answer=s.recv(64).decode(errors='replace'), error='')
        except OSError as e:
            out(answer='', error=f'{type(e).__name__}: {e}')
    elif mode == 'fetch':
        try:
            urllib.request.urlopen(args[0], timeout=15).read(64)
            out(ok=True, error='')
        except Exception as e:  # noqa: BLE001 - reported, not hidden
            out(ok=False, error=f'{type(e).__name__}: {e}')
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

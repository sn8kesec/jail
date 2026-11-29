"""Opaque CONNECT relay. No request/body logging, no TLS interception.

The policy lives in a directory mounted read-only (/run/relay-policy/policy.json) so that the host's atomic
replacement is seen here: a bind-mounted single file would keep its old inode. It is re-read whenever it
changes; a malformed policy denies everything. Denials are written to stderr as one JSON line with only host,
port and reason, for `jail net blocked`.
"""

import ipaddress
import json
import os
import re
import select
import socket
import socketserver
import sys
import threading
import time
from pathlib import Path

POLICY_PATH = Path('/run/relay-policy/policy.json')
RECHECK = 1.0
TRANSLATION = tuple(ipaddress.ip_network(cidr) for cidr in ('64:ff9b::/96', '64:ff9b:1::/48', '2001::/32', '2002::/16'))
UNSUPPORTED_TRANSLATION = 'unsupported translation address'
PRIVATE = tuple(ipaddress.ip_network(cidr) for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'))
# Deprecated 6to4 relay anycast, 6bone, and documentation ranges vary across Python releases.
SPECIAL = tuple(ipaddress.ip_network(cidr) for cidr in ('192.88.99.0/24', '3ffe::/16', '3fff::/20'))
IDLE = 600  # seconds a tunnel may carry nothing, or a peer read nothing, before it's closed
_cache = {'key': None, 'rules': {}}
_lock = threading.Lock()


def destinations():
    """{(host, port): (private, expires)} for the current policy; raises ValueError if it can't be trusted."""
    path = POLICY_PATH
    try:
        info = path.stat()
        key = (info.st_ino, info.st_mtime_ns, info.st_size)
        with _lock:
            if _cache['key'] != key:
                rows = json.loads(path.read_text())['destinations']
                _cache['rules'] = {
                    (str(r['host']), int(r['port'])): (bool(r.get('private')), r.get('expires')) for r in rows
                }
                _cache['key'] = key
            return _cache['rules']
    except (OSError, ValueError, KeyError, TypeError) as exc:
        with _lock:
            _cache['key'] = None
        raise ValueError('policy unavailable') from exc


def live_rule(host, port, now=None):
    rule = destinations().get((host, port))
    if rule is None:
        return None
    private, expires = rule
    try:
        if expires is None or (time.time() if now is None else now) < float(expires):
            return private
    except (TypeError, ValueError) as exc:
        raise ValueError('policy unavailable') from exc
    return None


def allowed(host, port, now=None):
    return live_rule(host, port, now) is not None


def record(host, port, reason):
    # Metadata only: never headers, paths or bodies. Host is already restricted to [a-z0-9.-].
    sys.stderr.write(
        json.dumps({'event': 'deny', 'host': host, 'port': port, 'reason': reason, 'time': int(time.time())}) + '\n'
    )
    sys.stderr.flush()


def address_denial(address, private):
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        if any(ip in prefix for prefix in TRANSLATION):
            return UNSUPPORTED_TRANSLATION
        if ip.scope_id or ip.is_site_local:
            return 'unsafe address denied'
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
        or any(ip in prefix for prefix in SPECIAL)
    ):
        return 'unsafe address denied'
    if not ip.is_global and not (private and any(ip in prefix for prefix in PRIVATE)):
        return 'non-public address denied'
    return None


def permitted(host, port, address):
    """A policy that cannot be read counts as a deny."""
    try:
        rule = live_rule(host, port)
        return rule is not None and address_denial(address, rule) is None
    except ValueError:
        return False


def resolve(host, port):
    rule = live_rule(host, port)
    if rule is None:
        raise ValueError('destination denied')
    try:
        results = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError('destination unresolved') from exc
    accepted = []
    for result in results:
        denial = address_denial(result[4][0], rule)
        if denial == UNSUPPORTED_TRANSLATION:
            continue
        if denial:
            raise ValueError(denial)
        accepted.append(result)
    if not accepted:
        raise ValueError('destination has no supported address' if results else 'destination unresolved')
    return accepted


def read_exact(sock, size, deadline):
    data = b''
    while len(data) < size:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('TLS ClientHello timed out')
            sock.settimeout(remaining)
        piece = sock.recv(size - len(data))
        if not piece:
            raise EOFError('truncated TLS')
        data += piece
    return data


def client_hello(sock, host, deadline=None):
    # Inspect only unencrypted TLS routing metadata, never application contents.
    header = read_exact(sock, 5, deadline)
    if header[0] != 22 or header[1] != 3:
        raise ValueError('TLS required')
    length = int.from_bytes(header[3:5], 'big')
    if not 40 <= length <= 16384:
        raise ValueError('invalid TLS record')
    body = read_exact(sock, length, deadline)
    if body[0] != 1 or int.from_bytes(body[1:4], 'big') != len(body) - 4:
        raise ValueError('single ClientHello required')
    at = 38
    at += 1 + body[at]
    at += 2 + int.from_bytes(body[at : at + 2], 'big')
    at += 1 + body[at]
    total = int.from_bytes(body[at : at + 2], 'big')
    at += 2
    end = at + total
    if end != len(body):
        raise ValueError('invalid TLS extensions')
    names = []
    while at < end:
        kind = int.from_bytes(body[at : at + 2], 'big')
        count = int.from_bytes(body[at + 2 : at + 4], 'big')
        at += 4
        value = body[at : at + count]
        at += count
        if at > end or kind == 0xFE0D:
            raise ValueError('unverifiable encrypted hello')
        if kind == 0:
            if len(value) < 5 or int.from_bytes(value[:2], 'big') != len(value) - 2 or value[2] != 0:
                raise ValueError('invalid SNI')
            if int.from_bytes(value[3:5], 'big') != len(value) - 5:
                raise ValueError('invalid SNI length')
            names.append(value[5:].decode('ascii'))
    if names != [host]:
        raise ValueError('SNI differs from approved CONNECT host')
    return header + body


class Relay(socketserver.BaseRequestHandler):
    @staticmethod
    def deliver(target, data, host, port, address):
        """Send all of data, checking the policy at least once a second while the peer isn't reading. False when
        the destination was revoked meanwhile, or the peer read nothing for IDLE seconds."""
        view = memoryview(data)
        stalled = time.monotonic()
        while view:
            _, writable, _ = select.select([], [target], [], RECHECK)
            if not permitted(host, port, address):
                record(host, port, 'revoked')
                return False
            if not writable:
                if time.monotonic() - stalled > IDLE:
                    return False
                continue
            try:
                view = view[target.send(view) :]
            except BlockingIOError:
                continue
            stalled = time.monotonic()
        return True

    def handle(self):
        upstream = None
        acknowledged = False
        try:
            self.request.settimeout(5)
            header = b""
            while not header.endswith(b"\r\n\r\n"):
                if len(header) >= 8192:
                    raise ValueError("oversized request")
                chunk = self.request.recv(1)
                if not chunk:
                    return
                header += chunk
            line = header.split(b"\r\n", 1)[0].decode("ascii")
            match = re.fullmatch(r"CONNECT ([a-z0-9.-]+):([0-9]{1,5}) HTTP/1\.[01]", line)
            if not match:
                raise ValueError("CONNECT required")
            host, port = match[1], int(match[2])
            try:
                results = resolve(host, port)
            except ValueError as exc:
                record(host, port, str(exc))
                raise
            for family, kind, proto, _, addr in results:
                address = addr[0]
                if not permitted(host, port, address):
                    record(host, port, 'policy changed')
                    raise ValueError('policy changed')
                try:
                    upstream = socket.socket(family, kind, proto)
                    upstream.settimeout(10)
                    upstream.connect(addr)  # pin the validated IP; no second DNS lookup
                    break
                except OSError:
                    if upstream:
                        upstream.close()
                    upstream = None
            if upstream is None:
                raise ValueError("unreachable")
            acknowledged = True
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            # Require TLS before relaying; never allow plaintext HTTP in a tunnel.
            try:
                first = client_hello(self.request, host, deadline=time.monotonic() + 5)
            except (UnicodeError, IndexError):
                record(host, port, 'invalid TLS ClientHello')
                return
            except ValueError as exc:
                record(host, port, str(exc))
                return
            # Reading the hello can take up to the 5-second timeout: a deny that arrived meanwhile must stop the
            # first byte too, as the loop below stops every later one.
            if not permitted(host, port, address):
                record(host, port, 'revoked')
                return
            # Non-blocking from here on: a send to a peer that stops reading waits in select(), which wakes at
            # least once a second, never in sendall() for the whole socket timeout.
            self.request.setblocking(False)
            upstream.setblocking(False)
            if not self.deliver(upstream, first, host, port, address):
                return
            idle = time.monotonic()
            while True:
                # Wake at least once a second so a revoked or expired destination closes open tunnels too.
                ready, _, _ = select.select([self.request, upstream], [], [], RECHECK)
                if not permitted(host, port, address):
                    record(host, port, 'revoked')
                    return
                if not ready:
                    if time.monotonic() - idle > IDLE:
                        return
                    continue
                idle = time.monotonic()
                for source in ready:
                    try:
                        chunk = source.recv(65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        return
                    if not self.deliver(
                        upstream if source is self.request else self.request, chunk, host, port, address
                    ):
                        return

        except (OSError, ValueError, EOFError, IndexError):
            if acknowledged:
                return
            try:
                self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
        finally:
            if upstream:
                upstream.close()


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128
    max_handlers = 128

    def __init__(self, *args, clients=(), **kwargs):
        self.slots = threading.BoundedSemaphore(self.max_handlers)
        self.clients = frozenset(clients)
        super().__init__(*args, **kwargs)

    def verify_request(self, request, client_address):
        # Only the agent container, at the address Jail pinned it to. Anything else that can route here (another
        # container across Podman's networks) is closed unanswered, before it takes a slot.
        return client_address[0] in self.clients

    def process_request(self, request, client_address):
        # Backpressure before creating a thread; no unbounded waiting threads.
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


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="The allowlist relay for one Jail agent container.")
    parser.add_argument("--client", required=True, type=ipaddress.ip_address, help="the agent container's address")
    with Server(("0.0.0.0", 3128), Relay, clients={str(parser.parse_args().client)}) as server:
        server.serve_forever()

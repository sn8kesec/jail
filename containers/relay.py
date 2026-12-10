"""Opaque CONNECT relay. No request/body logging, no TLS interception.

The policy lives in a directory mounted read-only (/run/relay-policy/policy.json) so that the host's atomic
replacement is seen here: a bind-mounted single file would keep its old inode. It is re-read whenever it
changes; a malformed policy denies everything. Denials are written to stderr as one JSON line with only host,
port and reason, for `jail net blocked`. With --log, in a host folder mounted for it alone, the relay logs each tunnel
it admits in open mode and the mode of each policy file it reads, for `jail net log`. Whether a tunnel is logged is decided
when the relay admits it: one admitted in relay mode stays unlogged after a switch to open, and one admitted in open
mode gets its close row also after a switch back.
"""

import hashlib
import ipaddress
import json
import os
import re
import select
import socket
import socketserver
import stat
import sys
import threading
import time
import uuid
from pathlib import Path

POLICY_PATH = Path('/run/relay-policy/policy.json')
RECHECK = 1.0
TRANSLATION = tuple(ipaddress.ip_network(cidr) for cidr in ('64:ff9b::/96', '64:ff9b:1::/48', '2001::/32', '2002::/16'))
UNSUPPORTED_TRANSLATION = 'unsupported translation address'
PRIVATE = tuple(ipaddress.ip_network(cidr) for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'))
# Deprecated 6to4 relay anycast, 6bone, and documentation ranges vary across Python releases.
SPECIAL = tuple(ipaddress.ip_network(cidr) for cidr in ('192.88.99.0/24', '3ffe::/16', '3fff::/20'))
IDLE = 600  # seconds a tunnel may carry nothing, or a peer read nothing, before it's closed
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
LOG_BYTES = 5 * 1024 * 1024  # each relay keeps this much in its log and the same again in one older file
_cache = {'key': None, 'policy': None, 'digest': None}
_lock = threading.Lock()


def parse(data):
    """(mode, {(name, port): (private, expires)}, {denied (name, port)}) of a compiled policy. A name is a host, or
    *.SUFFIX for a suffix and every subdomain of it."""
    if data['schema'] != 4 or data['mode'] not in ('relay', 'open'):
        raise ValueError('unknown policy')
    for rows in (data['destinations'], data['denies']):
        # A list that is anything else must not read as an empty one: a deny would be gone.
        if not isinstance(rows, list) or not all(
            isinstance(r, dict) and type(r['port']) is int and type(r.get('private', False)) is bool for r in rows
        ):
            raise ValueError('malformed policy')
    rules = {
        (row_name(r), r['port']): (bool(r.get('private')) and 'host' in r, r.get('expires'))
        for r in data['destinations']
    }
    return data['mode'], rules, {(row_name(r), r['port']) for r in data['denies']}


def row_name(row):
    if ('host' in row) == ('suffix' in row):
        raise ValueError('unknown row')
    name = row['host'] if 'host' in row else row['suffix']
    if not isinstance(name, str):
        raise ValueError('not a name')
    if 'host' in row:
        if '*' in name:
            raise ValueError('not a host')
        return name
    if not public_name(name):
        raise ValueError('not a suffix')
    return '*.' + name


def matching(host):
    """The host, then every suffix rule that would decide it: whole labels only, and never a top-level domain."""
    labels = host.split('.')
    return [host, *('*.' + '.'.join(labels[i:]) for i in range(len(labels) - 1))]


def current_policy():
    """The current policy, as parse returns it; raises ValueError if it can't be trusted."""
    return policy_state()[0]


def policy_state():
    """(the current policy as parse returns it, the SHA-256 of the file it was read from); raises ValueError if it
    can't be trusted. The host compares that digest with the policy it published (jail net mode)."""
    path = POLICY_PATH
    try:
        info = path.stat()
        key = (info.st_ino, info.st_mtime_ns, info.st_size)
        with _lock:
            if _cache['key'] != key:
                data = path.read_bytes()
                _cache['policy'] = parse(json.loads(data))
                _cache['digest'] = hashlib.sha256(data).hexdigest()
                _cache['key'] = key
            return _cache['policy'], _cache['digest']
    except (OSError, ValueError, KeyError, TypeError) as exc:
        with _lock:
            _cache['key'] = None
        raise ValueError('policy unavailable') from exc


def public_name(host):
    """The names policy.host_port accepts; in open mode no compiled list has checked them already. No top-level
    domain starts with a digit, and a name whose last label does can be an IP address in another spelling."""
    labels = host.split('.')
    return (
        len(host) <= 253
        and len(labels) >= 2
        and all(LABEL.fullmatch(label) for label in labels)
        and not labels[-1][0].isdigit()
    )


def decide(host, port, now=None):
    """(whether private addresses are allowed, None, mode) for an allowed destination, else (None, the reason, mode),
    where mode is that of the policy read for it. A deny comes before every way a destination can be allowed."""
    mode, rules, denies = current_policy()
    # Only a well-formed name has subdomain rules, so nothing long or odd is taken apart; an exact rule needs no form.
    names = matching(host) if public_name(host) else [host]
    if any((name, port) in denies for name in names):
        return None, 'destination denied', mode
    for name in names:
        if (name, port) not in rules:
            continue
        private, expires = rules[name, port]
        try:
            if expires is None or (time.time() if now is None else now) < float(expires):
                return private, None, mode
        except (TypeError, ValueError) as exc:
            raise ValueError('policy unavailable') from exc
    if mode == 'open':
        if not public_name(host):
            return None, 'not a public hostname', mode
        if port == 443:
            return False, None, mode
    return None, 'destination denied', mode


def live_rule(host, port, now=None):
    return decide(host, port, now)[0]


def allowed(host, port, now=None):
    return live_rule(host, port, now) is not None


def record(host, port, reason):
    # Metadata only: never headers, paths or bodies. Host is already restricted to [a-z0-9.-].
    sys.stderr.write(
        json.dumps({'event': 'deny', 'host': host, 'port': port, 'reason': reason, 'time': int(time.time())}) + '\n'
    )
    sys.stderr.flush()


class ConnectionLog:
    """Allowed tunnels, as metadata only: an ID, when, which host and port, and at the end how many bytes went each way.
    Two files of LOG_BYTES at most. A tunnel is written when it opens as well, so one that is still open when the
    relay is stopped is on record. A log that can't be written is reported and never stops traffic."""

    def __init__(self, path, limit=LOG_BYTES):
        self.path, self.limit, self.lock = Path(path), limit, threading.Lock()
        self.last_mode = None

    def open(self):
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            os.close(fd)
            raise OSError('not a regular file')
        return fd, info.st_size

    def write(self, event, tunnel, host, port, **counts):
        self.append(
            lambda: {'event': event, 'tunnel': tunnel, 'time': int(time.time()), 'host': host, 'port': port, **counts}
        )

    def write_mode(self, mode, digest):
        """A row for the policy mode the relay now reads, and the SHA-256 of that policy file. True once written."""
        return self.append(
            lambda: {'time': int(time.time()), 'event': 'mode', 'mode': mode, 'policy': digest}, mode_row=(mode, digest)
        )

    def append(self, make, mode_row=None):
        """One row, made under the lock so rows go in time order, and the only place the files rotate."""
        try:
            with self.lock:
                if mode_row is not None and mode_row == self.last_mode:
                    return True
                line = (json.dumps(make()) + '\n').encode()
                fd, size = self.open()
                if size and size + len(line) > self.limit:
                    os.close(fd)
                    os.replace(self.path, self.path.with_name(self.path.name + '.1'))
                    self.last_mode = None  # The watcher must write a mode row into the new file.
                    fd, _ = self.open()
                try:
                    os.write(fd, line)
                finally:
                    os.close(fd)
                if mode_row is not None:
                    self.last_mode = mode_row
            return True
        except OSError as exc:
            sys.stderr.write(json.dumps({'event': 'log failed', 'error': str(exc)}) + '\n')
            sys.stderr.flush()
            return False


def note_mode(log):
    """Write a mode row when the policy file differs from the one the last row recorded: jail net mode looks for the
    row of the very file it published, and a refresh in the same mode writes a new file. A policy that can't be read
    writes nothing (the relay refuses all traffic meanwhile), and the next readable one is compared again; so is a
    row that could not be written."""
    try:
        (mode, _, _), digest = policy_state()
    except ValueError:
        return
    log.write_mode(mode, digest)


def watch_mode(log, stop):
    """Once a second until stop is set: the first row records the mode the relay started with. A switch and back within
    a second can go unrecorded; jail net mode waits for its own row and reports a timeout then."""
    while True:
        note_mode(log)
        if stop.wait(RECHECK):
            return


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
    return admit(host, port, address)[0]


def admit(host, port, address):
    """(whether the tunnel may go on, the mode of the policy that said so, None when it could not be read), from one
    read of the policy. Callers that only need the first use permitted: a tuple is always true."""
    try:
        rule, _, mode = decide(host, port)
    except ValueError:
        return False, None
    return rule is not None and address_denial(address, rule) is None, mode


def resolve(host, port):
    rule, refused, _ = decide(host, port)
    if refused:
        raise ValueError(refused)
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
    def deliver(self, target, data, host, port, address):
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
                sent = target.send(view)
            except BlockingIOError:
                continue
            view = view[sent:]
            if target is self.request:
                self.bytes_in += sent
            else:
                self.bytes_out += sent
            stalled = time.monotonic()
        return True

    def handle(self):
        upstream = None
        acknowledged = False
        tunnel = None
        self.bytes_in = self.bytes_out = 0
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
            # first byte too, as the loop below stops every later one. This read also decides whether the tunnel is
            # logged: only a tunnel admitted in open mode is, whatever the mode becomes while it runs.
            admitted, mode = admit(host, port, address)
            if not admitted:
                record(host, port, 'revoked')
                return
            if self.server.log and mode == 'open':
                tunnel = uuid.uuid4().hex[:12]
                self.server.log.write('open', tunnel, host, port)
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
            if tunnel:
                self.server.log.write('close', tunnel, host, port, bytes_in=self.bytes_in, bytes_out=self.bytes_out)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128
    max_handlers = 128

    def __init__(self, *args, clients=(), log=None, **kwargs):
        self.log = log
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
    parser.add_argument(
        "--log",
        type=ConnectionLog,
        help="the file tunnels admitted in open mode, and the mode of each policy read, are logged to",
    )
    args = parser.parse_args()
    if args.log:
        threading.Thread(target=watch_mode, args=(args.log, threading.Event()), daemon=True).start()
    with Server(("0.0.0.0", 3128), Relay, clients={str(args.client)}, log=args.log) as server:
        server.serve_forever()

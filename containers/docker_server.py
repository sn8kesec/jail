"""Which Docker server Jail would accept: your own rootless Docker Engine on this Linux machine. No launch uses this.

Jail runs on Podman only. These checks are what a Docker engine would have to pass first, and they start nothing.
prove() is about the server that answered it: a later Docker command opens its own connection, so an engine built on
this has to tie each command to the server proven here.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import http.client
import io
import json
import os
import platform
import re
import select
import socket
import stat
import struct
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import hosttools
from podman import WANTED_IDS


# Before 26.0.0-rc3 (and fixes to older lines), a container on an internal network could resolve public names through
# the daemon (CVE-2024-29018). A 26.0 prerelease is refused as a whole.
MIN_VERSION = (26, 0)
TIMEOUT = 10
MAX_INFO = 1 << 20
MAX_ID = 4096
MAX_LINKS = 40
SO_PEERPIDFD = 77  # Linux 6.5; Python has no name for it
ROOTLESS_GUIDE = 'https://docs.docker.com/engine/security/rootless/'


@dataclass(frozen=True)
class Server:
    """A Docker server proven to be this user's rootless dockerd on this machine."""

    socket: str
    pid: int
    info: dict
    ids: tuple  # (users, groups) mapped for the process that answered, read while it was connected

    def identity(self):
        parts = ['docker', self.info['ID'], self.info['DockerRootDir'], self.socket]
        return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def endpoint(connection):
    """The local socket of the selected Docker context. An explicit context wins over DOCKER_HOST."""
    if platform.system() != 'Linux':
        raise ValueError(
            'Jail uses Docker only as rootless Docker Engine on Linux. Docker Desktop is a separate product that '
            'Jail has not qualified; use Podman here'
        )
    if connection == 'default' and os.environ.get('DOCKER_HOST'):
        raise ValueError('Docker takes its default context from DOCKER_HOST, which is set; unset it, or name a context')
    host = None if connection else os.environ.get('DOCKER_HOST')
    if host and os.environ.get('DOCKER_CONTEXT'):
        # Docker's documentation and its CLI's code disagree on which one wins.
        raise ValueError('Both DOCKER_HOST and DOCKER_CONTEXT are set; unset one, or name a context')
    if not host:
        name = connection or os.environ.get('DOCKER_CONTEXT')
        env = {k: v for k, v in os.environ.items() if k not in ('DOCKER_HOST', 'DOCKER_CONTEXT')}
        try:
            docker = hosttools.find('docker')
        except FileNotFoundError as exc:
            raise ValueError('The Docker CLI is not installed') from exc
        try:
            result = subprocess.run(
                [docker, 'context', 'inspect', *(['--', name] if name else [])],
                capture_output=True,
                text=True,
                timeout=30,
                env=env,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError(f'Could not read the Docker context: {exc}') from exc
        if result.returncode:
            raise ValueError(f'Could not read the Docker context: {(result.stderr or "").strip()}')
        try:
            (row,) = json.loads(result.stdout)
            host = row['Endpoints']['docker']['Host']
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError('Docker returned no readable endpoint for the selected context') from exc
    if not isinstance(host, str) or not host.startswith('unix:///'):
        raise ValueError(f'Jail refuses the Docker endpoint {host!r}: only a local unix:// socket can be verified')
    path = Path(host.removeprefix('unix://'))
    try:
        if inside := hosttools.agent_folder(path):
            raise ValueError(f'Jail refuses the Docker socket {path}: it goes through {inside}, which agents can write')
        real = path.resolve(strict=True)
        info = real.lstat()
    except OSError as exc:
        raise ValueError(f'Could not check the Docker socket {path}: {exc.strerror or exc}') from exc
    if not stat.S_ISSOCK(info.st_mode):
        raise ValueError(f'The Docker endpoint {path} is not a socket')
    if info.st_uid != os.getuid():
        raise ValueError(
            f'The Docker socket {path} belongs to another user, so its server is not your rootless Docker Engine. '
            f'Jail refuses rootful Docker. Select your rootless context with --connection; see {ROOTLESS_GUIDE}'
        )
    if refuse_shared(path) != real:
        raise ValueError(f'The Docker socket {path} changed during this check')
    return str(real)


def refuse_shared(path):
    """Where this path leads, or ValueError when an account other than yours or root could change any folder or link
    on the way."""
    here, ahead, links = Path('/'), list(path.parts[1:]), 0
    try:
        while True:
            info = here.lstat()
            sticky = stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX
            # A socket's own mode says who may connect and a link's says nothing; their folders say who may replace them.
            exempt = sticky or stat.S_ISSOCK(info.st_mode) or stat.S_ISLNK(info.st_mode)
            if info.st_uid not in (0, os.getuid()) or (info.st_mode & 0o022 and not exempt):
                raise ValueError(f'Jail refuses {path}: another account can change {here}')
            if stat.S_ISLNK(info.st_mode):
                links += 1
                if links > MAX_LINKS:
                    raise ValueError(f'Jail refuses {path}: too many links')
                target = Path(os.readlink(here))
                here = Path('/') if target.is_absolute() else here.parent
                ahead = [*target.parts[target.is_absolute() :], *ahead]
                continue
            if not ahead:
                return here
            name = ahead.pop(0)
            here = here.parent if name == '..' else here / name
    except OSError as exc:
        raise ValueError(f'Could not check who can change {path}: {exc}') from exc


def process(stream, pid):
    """A file descriptor for the process at the other end. While ended() is false for it, /proc/<pid> is that process.
    Before Linux 6.5 (Debian 12) it is for the process that has the ID now, so a listener that ended earlier and whose
    ID went to another dockerd of yours isn't noticed."""
    try:
        return stream.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD)
    except OSError as exc:
        if exc.errno != errno.ENOPROTOOPT:
            raise
    return os.pidfd_open(pid)


def ended(handle):
    poll = select.poll()
    poll.register(handle, select.POLLIN)
    return bool(poll.poll(0))


@contextlib.contextmanager
def connected(path):
    """(connection, process ID at its other end, its process()). That process must run the installed dockerd program,
    as you, in this machine's process table: a forwarded socket (ssh, socat) is owned by you too. The kernel names the
    process that began listening, so a server that got its socket from systemd can't be identified and is refused."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream, contextlib.ExitStack() as after:
        try:
            stream.settimeout(TIMEOUT)
            stream.connect(path)
            raw = stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
            pid, uid, _ = struct.unpack('3i', raw)
            handle = None
            if pid > 0:
                handle = process(stream, pid)
                after.callback(os.close, handle)
            program = Path(os.readlink(f'/proc/{pid}/exe')) if pid > 0 else Path('no visible process')
            if pid <= 0 or uid != os.getuid() or program.name != 'dockerd':
                raise ValueError(
                    f'Jail refuses the Docker socket {path}: {program} (user {uid}) began listening on it, not your own '
                    'dockerd. The server may be on another machine, or may have got its socket from systemd'
                )
            installed = Path(hosttools.find('dockerd'))
            real = refuse_shared(installed)
            if not os.path.samefile(f'/proc/{pid}/exe', real):
                raise ValueError(f'Jail refuses the Docker server {program}: it is not the installed {installed}')
            found = real.lstat()
        except OSError as exc:
            raise ValueError(f'Could not identify the server on the Docker socket {path}: {exc}') from exc
        if inside := hosttools.agent_folder(installed):
            raise ValueError(f'Jail refuses the Docker server {installed}: it is in {inside}, which agents can write')
        if found.st_uid and found.st_nlink != 1:
            raise ValueError(
                f'Jail refuses the Docker server {installed}: the file has another name (a hard link), and an agent '
                'that can write that name can change the program'
            )
        yield stream, pid, handle


class Received:
    """A reply already read, as the socket http.client expects."""

    def __init__(self, data):
        self.data = data

    def makefile(self, *args):
        return io.BytesIO(self.data)


def ask_info(stream):
    """What `docker info` reads, asked on this connection, or None. One deadline covers the whole exchange."""
    deadline = time.monotonic() + TIMEOUT
    data = b''
    try:
        stream.sendall(b'GET /info HTTP/1.0\r\nHost: docker\r\n\r\n')
        while True:
            stream.settimeout(deadline - time.monotonic())  # ValueError once it has passed
            part = stream.recv(1 << 16)
            if not part:
                break
            data += part
            if len(data) > MAX_INFO:
                return None
        reply = http.client.HTTPResponse(Received(data))
        reply.begin()
        return json.loads(reply.read()) if reply.status == 200 else None
    except (OSError, ValueError, RecursionError, http.client.HTTPException):
        return None


def id_ranges(pid):
    """(user IDs, group IDs) the kernel maps for the daemon from 0 up without a gap."""
    counts = []
    for kind in ('uid_map', 'gid_map'):
        try:
            rows = [tuple(map(int, line.split())) for line in Path(f'/proc/{pid}/{kind}').read_text().splitlines()]
            end = 0
            for start, _, size in sorted(rows):
                if start > end:
                    break
                end = max(end, start + size)
        except (OSError, ValueError) as exc:
            raise ValueError(f"Could not read the Docker server's {kind}") from exc
        counts.append(end)
    return tuple(counts)


def check_server(info):
    """Refuse anything but a rootless Linux Docker Engine that is new enough."""
    if not isinstance(info, dict):
        raise ValueError('Docker returned unreadable engine info')
    if info.get('OSType') != 'linux':
        raise ValueError('A local Linux Docker Engine is required; Windows containers are not supported')
    if 'docker desktop' in str(info.get('OperatingSystem') or '').lower():
        raise ValueError(
            'This is Docker Desktop, a separate product whose server runs in a VM. Jail has not qualified it. On '
            f'Linux and WSL 2, use rootless Docker Engine: {ROOTLESS_GUIDE}'
        )
    options = info.get('SecurityOptions')
    names = {str(o).split(',')[0] for o in options} if isinstance(options, list) else set()
    if 'name=rootless' not in names:
        remap = ' (user namespace remapping still runs the server as root)' if 'name=userns' in names else ''
        raise ValueError(f'Jail requires rootless Docker Engine; this server is rootful{remap}. See {ROOTLESS_GUIDE}')
    version = str(info.get('ServerVersion') or '')
    match = re.match(r'(\d+)\.(\d+)', version)
    number = tuple(map(int, match.groups())) if match else (0, 0)
    if number < MIN_VERSION or (number == MIN_VERSION and '-' in version.partition('+')[0]):
        raise ValueError(
            f'Docker Engine {info.get("ServerVersion") or "of unknown version"} is not supported; Jail needs '
            f'{".".join(map(str, MIN_VERSION))} or newer'
        )


def check_provenance(info):
    """The ID the server reports must be the one in its data folder on this machine."""
    ident, root = info.get('ID'), info.get('DockerRootDir')
    if not isinstance(ident, str) or not ident or not isinstance(root, str) or not os.path.isabs(root):
        raise ValueError('Docker did not report the server identity (ID, DockerRootDir), so Jail cannot verify it')
    try:
        if inside := hosttools.agent_folder(Path(root) / 'engine-id'):
            raise ValueError(
                f'Jail refuses the Docker data folder {root}: it goes through {inside}, which agents can write'
            )
        real = refuse_shared(Path(root))
        if os.stat(real).st_uid != os.getuid():
            raise ValueError(f'The Docker data folder {root} belongs to another user')
        fd = os.open(real / 'engine-id', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            found = os.fstat(fd)
            if not stat.S_ISREG(found.st_mode):
                raise ValueError(f'{root}/engine-id is not a regular file')
            if found.st_uid != os.getuid() or found.st_mode & 0o022:
                raise ValueError(f'{root}/engine-id can be changed by another account')
            recorded = os.read(fd, MAX_ID + 1)
        finally:
            os.close(fd)
        if len(recorded) > MAX_ID:
            raise ValueError(f'{root}/engine-id is too long')
        recorded = recorded.decode().strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f'Could not verify the Docker server: {root}/engine-id is not readable here ({exc})') from exc
    if recorded != ident:
        raise ValueError(f'The Docker server is not the one whose data is in {root} on this machine')


def check_limits(info):
    """Without delegated cgroup v2 controllers, Docker accepts --memory and --pids-limit and ignores them."""
    missing = [key for key in ('MemoryLimit', 'PidsLimit') if info.get(key) is not True]
    if str(info.get('CgroupVersion')) != '2' or missing:
        raise ValueError(
            'Rootless Docker cannot enforce Jail\'s limits here: it needs cgroup v2 with the memory and pids '
            f'controllers delegated to your user ({", ".join(missing) or "cgroup v1"}). See '
            f'{ROOTLESS_GUIDE}tips/#limiting-resources'
        )


def check_ids(ids):
    """Refuse a server with too few IDs mapped for the files in Jail's images."""
    users, groups = ids
    if min(users, groups) < WANTED_IDS:
        raise ValueError(
            f'Docker maps {users} user and {groups} group IDs, fewer than the {WANTED_IDS} images need. Ask the '
            'administrator to add ranges for you to /etc/subuid and /etc/subgid, then restart your Docker service'
        )


def prove(connection=None) -> Server:
    """The server the selected context reaches, or ValueError. The only request sent to it is for its info. An engine
    must then name server.socket to Docker (--host unix://...), never the context."""
    path = endpoint(connection)
    with connected(path) as (stream, pid, handle):
        info = ask_info(stream)
        ids = None if info is None else id_ranges(pid)
        if ended(handle):
            raise ValueError(f'The Docker server on {path} ended during this check')
    if info is None:
        raise ValueError(f'The Docker server on {path} did not report itself readably')
    check_server(info)
    check_provenance(info)
    return Server(path, pid, info, ids)


def check_ready(server):
    """Refuse a proven server that can't hold Jail's limits or images. A writable project folder still has to be
    proven with a container: stock rootless Docker has no keep-id, so that is expected to fail there."""
    check_limits(server.info)
    check_ids(server.ids)

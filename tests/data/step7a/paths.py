"""Jail's host locations, and the checks that keep them and credential folders out of every container mount."""

from __future__ import annotations

import fcntl
import json
import os
import stat
from pathlib import Path


# Container paths a project cannot also be mounted over; such projects open at /workspace instead.
RESERVED = (
    '/bin',
    '/boot',
    '/dev',
    '/etc',
    '/home/agent',
    '/inputs',
    '/lib',
    '/lib64',
    '/opt',
    '/proc',
    '/project',
    '/root',
    '/run',
    '/sbin',
    '/scratch',
    '/srv',
    '/sys',
    '/tmp',
    '/usr',
    '/var',
    '/workspace',
)


def plain(path):
    p = Path(path).expanduser()
    if p.is_symlink():
        raise ValueError('Select a real path, not a symlink')
    return p.resolve()


CREDENTIAL_DIRS = ('.aws', '.azure', '.ssh', '.kube', '.gnupg')


def data_dir():
    """Jail's own host state: the installed controller, profile homes, project state. Never mounted whole."""
    return Path.home() / '.local/share/jail'


def config_dir():
    """Jail's host configuration (resources, and later profiles). Never mounted."""
    return Path.home() / '.config/jail'


def roots_file():
    """Custom state roots in use (e.g. jail-env --state-dir), saved so every later command protects them too."""
    return data_dir() / 'state-roots.json'


def protect_root(path):
    """Also refuse mounts overlapping this host-only folder, e.g. a custom jail-env --state-dir: it holds compiled
    relay policy, SSH state and staged broker keys, which must never sit under a writable container mount.
    Saved in ~/.local/share/jail/state-roots.json (itself protected), so it applies to every later command."""
    p = str(Path(path).expanduser().resolve())
    f = roots_file()
    f.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(f.with_suffix('.lock'), 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        roots = json.loads(f.read_text()) if f.exists() else []
        if p not in roots:
            tmp = f.with_suffix('.tmp')
            tmp.write_text(json.dumps(sorted(roots + [p])))
            os.replace(tmp, f)


def registered_roots():
    """Saved custom state roots that still exist; a root that's gone holds nothing to protect, and is saved again if reused."""
    extra = json.loads(roots_file().read_text()) if roots_file().exists() else []
    return [Path(r) for r in extra if Path(r).exists()]


def protected_roots():
    return [data_dir(), config_dir(), *registered_roots()]


def identities(path):
    """(device, inode) of a path and every ancestor that exists. For a path that doesn't exist yet, its nearest
    existing ancestor stands in. Comparing identities, not spellings, handles case-insensitive filesystems
    (~/.CONFIG/JAIL) and symlinked parents (~/.config -> /work/repo/config)."""
    p = Path(path).expanduser()
    while not p.exists() and p != p.parent:
        p = p.parent
    out = []
    p = p.resolve()
    for q in (p, *p.parents):
        st = q.stat()
        out.append((st.st_dev, st.st_ino))
    return out


def overlaps(a, b):
    """True if a is inside b or b is inside a, by filesystem identity."""
    ia, ib = identities(a), identities(b)
    a_exists, b_exists = Path(a).expanduser().exists(), Path(b).expanduser().exists()
    return (b_exists and ib[0] in ia) or (a_exists and ia[0] in ib)


def outside_protected(p, what='Project'):
    """Refuse a path that is inside, or contains, any of Jail's host-only folders, whatever its spelling."""
    for root in protected_roots():
        if overlaps(p, root):
            raise ValueError(f'{what} overlaps Jail\'s host-only state at {root}; select a different path')


def workspace(path, container_root=None):
    """The one check every entry point applies before mounting a directory into a container."""
    p = plain(path)
    if not p.is_dir() or any(x in str(p) for x in ('\n', '\r', ',')):
        raise ValueError('Select an existing directory without mount separators')
    home = Path.home().resolve()
    if p == Path(p.anchor) or p == home:
        raise ValueError('Select a project subdirectory, not a filesystem root or home directory')
    outside_protected(p)
    if any((p / name).exists() for name in CREDENTIAL_DIRS):
        raise ValueError('Project includes a host credential directory; select a narrower project')
    # Do not expose host sockets, devices, FIFOs or nested mounts to the container.
    # Symlink targets are not traversed or mounted separately.
    for directory, dirs, names in os.walk(p, followlinks=False):
        for name in dirs + names:
            child = Path(directory) / name
            if child.is_symlink():
                continue
            mode = child.lstat().st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                raise ValueError('Workspace contains a socket, FIFO or device')
            if stat.S_ISDIR(mode) and os.path.ismount(child):
                raise ValueError('Nested host mount is not supported')
    return p


def mount(source, destination, readonly=False):
    p = plain(source)
    if any(x in str(p) for x in (',', '\n', '\r')):
        raise ValueError('Unsupported mount separator')
    return ['--mount', f'type=bind,src={p},dst={destination}' + (',ro' if readonly else '')]

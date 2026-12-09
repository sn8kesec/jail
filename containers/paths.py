"""Jail's host locations, and the checks that keep them and credential folders out of every container mount."""

from __future__ import annotations

import contextlib
from contextvars import ContextVar
import errno
import fcntl
import hashlib
import json
import os
import re
import shlex
import stat
import unicodedata
from pathlib import Path

import wsl
from engine import EngineCommandError
from podman import connection_args, podman_connection_args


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


def printable(text):
    """Text for a terminal: control, bidi and other unprintable characters as escapes, so a name can't change what is
    shown around it."""
    return ''.join(c if c.isprintable() else c.encode('unicode_escape').decode() for c in str(text))


def resolved_path(path):
    resolved = Path(path).expanduser().resolve()
    if hasattr(fcntl, 'F_GETPATH') and resolved.is_dir():
        # macOS preserves the input case in realpath even on case-insensitive volumes.
        try:
            before = resolved.stat()
            fd = os.open(resolved, os.O_EVTONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError as exc:
            if exc.errno not in (errno.ENOENT, errno.ELOOP, errno.ENOTDIR):
                raise
            raise ValueError(f'{resolved} was replaced while Jail checked it; retry the command') from exc
        try:
            if not os.path.samestat(before, os.fstat(fd)):
                raise ValueError(f'{resolved} was replaced while Jail checked it; retry the command')
            return Path(os.fsdecode(fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024)).split(b'\0', 1)[0]))
        finally:
            os.close(fd)
    return resolved


def plain(path):
    p = Path(path).expanduser()
    if p.is_symlink():
        raise ValueError('Select a real path, not a symlink')
    return resolved_path(p)


CREDENTIAL_DIRS = ('.aws', '.azure', '.ssh', '.kube', '.gnupg')
# Credential folders and files that aren't one folder name, matched by a path's last names:
# cloud, Git, GitHub CLI, registry and package-publishing sign-ins, and Codex's and Claude Code's own.
CREDENTIAL_PATHS = (
    ('.config', 'gcloud'),
    ('.config', 'gh'),
    ('.config', 'containers', 'auth.json'),
    ('.docker', 'config.json'),
    ('.netrc',),
    ('.git-credentials',),
    ('.pypirc',),
    ('.cargo', 'credentials'),
    ('.cargo', 'credentials.toml'),
    ('.codex', 'auth.json'),
    ('.claude', '.credentials.json'),
)


def credential(path, is_dir):
    """Whether a path is a host credential folder or file, by its last names, in any case (as on macOS). A file
    named like a credential folder is just a file."""
    parts = tuple(part.lower() for part in Path(path).parts[-3:])  # the longest entry has three parts
    return bool(parts) and (
        (is_dir and parts[-1] in CREDENTIAL_DIRS) or any(parts[-len(s) :] == s for s in CREDENTIAL_PATHS)
    )


def home_credentials():
    """The credential folders and files in your home folder that exist (a symlink counts as its target)."""
    paths = (Path.home().joinpath(*parts) for parts in (*((name,) for name in CREDENTIAL_DIRS), *CREDENTIAL_PATHS))
    return [p for p in paths if p.exists()]


def outside_credentials(path, what='Project'):
    """Refuse a path that is, or sits inside, a credential folder or file: by name at any level, and, for those in
    your home folder, by identity, so a symlinked ~/.ssh counts too. What a path contains is
    workspace()'s walk."""
    p = Path(path)
    for q in (p, *p.parents):
        if credential(q, q != p or p.is_dir()):
            raise ValueError(f'{what} is or sits inside a host credential folder or file ({q}); select something else')
    for known in home_credentials():
        if identities(known)[0] in identities(p):
            raise ValueError(
                f'{what} is or sits inside {known}, a host credential folder or file; select something else'
            )


def data_dir():
    """Jail's own host state: the installed controller, profile homes, project state. Never mounted whole."""
    return Path.home() / '.local/share/jail'


def config_dir():
    """Jail's host configuration (resources, and later profiles). Never mounted."""
    return Path.home() / '.config/jail'


def state_root():
    """Where Jail keeps each project's host-only state: compiled relay policy, SSH keys, staged broker keys."""
    return data_dir() / 'env-projects'


def same_project(recorded, project):
    """Match an existing directory across filesystem case spellings, or a retired project by its exact path."""
    if str(recorded) == str(project):
        return True
    if not hasattr(fcntl, 'F_GETPATH'):
        return False
    if unicodedata.normalize('NFD', str(recorded)).casefold() != unicodedata.normalize('NFD', str(project)).casefold():
        return False
    first, second = Path(recorded), Path(project)
    return (
        not first.is_symlink()
        and not second.is_symlink()
        and first.is_dir()
        and second.is_dir()
        and first.samefile(second)
    )


_STOPPING = ContextVar('stopping_project', default=None)


@contextlib.contextmanager
def stopping_project(project):
    """Plain stop must remain available when another project's records are damaged."""
    unknown = set()
    token = _STOPPING.set((project, unknown))
    try:
        yield unknown
    finally:
        _STOPPING.reset(token)


def project_state_key(project):
    """Reuse an existing project's state when macOS supplies a different spelling of its path."""
    path = Path(project)
    if not hasattr(fcntl, 'F_GETPATH'):
        return hashlib.sha256(str(path).encode()).hexdigest()[:16]
    canonical = resolved_path(path) if path.is_dir() and not path.is_symlink() else path
    key = hashlib.sha256(str(canonical).encode()).hexdigest()[:16]
    root = data_dir()
    keys = set()
    known = set()
    damaged = set()
    stopping = _STOPPING.get()
    for pattern in ('env-projects/*/relay/project', 'policy/*.json', 'github/bindings/*.json'):
        for record in root.glob(pattern):
            relay = record.name == 'project'
            stored_key = record.parents[1].name if relay else record.stem
            if not re.fullmatch('[a-f0-9]{16}', stored_key):
                continue
            other_stop_record = stopping and stopping[0] == path and stored_key != key
            if state_path_symlink(record) or not record.is_file():
                if other_stop_record:
                    damaged.add(stored_key)
                    continue
                raise ValueError(f'Project record must be a regular file: {record}')
            try:
                content = record.read_text()
            except FileNotFoundError:
                continue  # Another project's container or binding was removed.
            except (OSError, UnicodeError):
                if other_stop_record:
                    damaged.add(stored_key)
                    continue
                raise
            try:
                if relay:
                    spelling = content.rstrip('\n')
                else:
                    record_data = json.loads(content)
                    if (
                        pattern == 'github/bindings/*.json'
                        and isinstance(record_data, dict)
                        and 'project' not in record_data
                    ):
                        if stored_key == key:
                            keys.add(key)
                        continue  # Older bindings may have only the path hash.
                    spelling = record_data['project']
                if not isinstance(spelling, str) or not Path(spelling).is_absolute():
                    raise ValueError('expected an absolute project path')
            except (ValueError, KeyError, TypeError) as exc:
                if other_stop_record:
                    damaged.add(stored_key)
                    continue
                raise ValueError(f'Cannot read project identity in {record}') from exc
            known.add(stored_key)
            if same_project(spelling, canonical):
                keys.add(stored_key)
    if stopping and stopping[0] == path:
        stopping[1].update(damaged - known)
    if len(keys) > 1:
        raise ValueError(f'Conflicting Jail state for {canonical}: reconcile project records before starting Jail')
    return next(iter(keys), key)


def state_path_symlink(path):
    home = Path.home()
    homes = (home, home.resolve())
    return next(
        (p for p in (path, *path.parents) if p.is_symlink() and any(p != h and p.is_relative_to(h) for h in homes)),
        None,
    )


def validate_state_root():
    if link := state_path_symlink(state_root()):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')


def same_folder(a, b):
    """Whether two spellings name one folder (a symlinked home, or another letter case)."""
    a, b = Path(a).expanduser().resolve(), Path(b).expanduser().resolve()
    while a != b and a.name == b.name and not a.exists() and not b.exists():
        a, b = a.parent, b.parent
    return a == b or (a.exists() and b.exists() and os.path.samefile(a, b))


def ssh_includes(path):
    """Patterns named by the Include lines of an SSH config file."""
    patterns = set()
    for line in path.read_text().splitlines() if path.is_file() else []:
        match = re.match(r'^\s*include(?:\s*=\s*|\s+)(.*)$', line, re.IGNORECASE)
        if match:
            patterns.update(shlex.split(match[1], comments=True))
    return patterns


def legacy_siblings(root):
    """External profile homes and Remote Control switches that aren't Jail's current copies."""
    if same_folder(root.parent, data_dir()):
        return []
    return [root.parent / 'homes', root.parent / 'remote']


def roots_file():
    """The state roots earlier versions used, custom ones included. Read only: nothing writes it any more."""
    return data_dir() / 'state-roots.json'


def legacy_roots():
    """Registered custom roots with files, external profile state, or a remaining SSH Include."""
    f = roots_file()
    if f.is_symlink() or (f.exists() and not f.is_file()):
        raise ValueError(f'{f} must be a regular file')
    listed = json.loads(f.read_text()) if f.exists() else []
    if not isinstance(listed, list) or not all(isinstance(r, str) and Path(r).is_absolute() for r in listed):
        raise ValueError(f'{f} is not a list of absolute folders')
    custom = [
        root
        for root in map(Path, listed)
        if not (same_folder(root.parent, data_dir()) and same_folder(root, state_root()))
    ]
    if not custom:
        return []
    ssh_dir = Path.home() / '.ssh'
    included_roots = [
        (ssh_dir / Path(pattern).expanduser()).parents[1]
        for pattern in ssh_includes(ssh_dir / 'config')
        if Path(pattern).parts[-2:] == ('*', 'ssh_config')
    ]
    return [
        root
        for root in custom
        if any(p.exists() or p.is_symlink() for p in (root, *legacy_siblings(root)))
        or any(same_folder(root, included) for included in included_roots)
    ]


def refuse_legacy_roots():
    roots = legacy_roots()
    if roots:
        raise ValueError(
            f'custom state roots must be retired before Jail starts a container: {", ".join(map(str, roots))}; '
            'jail doctor lists the steps'
        )


def protected_roots():
    """Jail's host-only folders. A custom state root an earlier version used stays protected until it's retired,
    with the profile homes and Remote Control switches beside it."""
    roots = [data_dir(), config_dir()]
    for root in legacy_roots():
        roots += [root, *legacy_siblings(root)]
    return list(dict.fromkeys(roots))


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


def passed_through(path):
    """(device, inode) of every folder a mount of this path goes through on its way there: each parent of it as
    resolved, and each folder in it as spelled (a symlink counts as its target), so a symlink on the way that
    leaves a folder still counts that folder. The path itself isn't included."""
    spelled = Path(os.path.abspath(Path(path).expanduser()))
    resolved = spelled.resolve()
    out = set()
    for q in (*resolved.parents, *spelled.parents):
        with contextlib.suppress(OSError):
            st = q.stat()
            out.add((st.st_dev, st.st_ino))
    return out


def running_containers(engine, *, name=None, allow_offline=False):
    """The inspect record of every running Jail container: shared project containers, their sidecars and --temp runs.
    Fails closed: a launch that can't list or inspect them doesn't start. A container that stops between listing
    and inspecting makes `inspect` fail, so that's tried again once with a fresh list before giving up.
    Status commands may opt in to treating a local engine known to be offline as empty."""
    filters = [f'name=^{re.escape(name)}$'] if name is not None else ['label=io.jail.env-project', 'label=jail.project']
    for attempt in range(2):
        ids = []
        for selection in filters:
            try:
                ids += engine.list_containers(filters=(selection,))
            except FileNotFoundError as exc:
                if allow_offline and engine.is_local_offline():
                    return []
                raise ValueError('Podman is not installed where Jail looks for it') from exc
            except EngineCommandError as exc:
                if allow_offline and engine.is_local_offline():
                    return []
                raise ValueError(f"Can't list running Jail containers: {exc}") from exc
        if not ids:
            return []
        try:
            return engine.inspect_containers(dict.fromkeys(ids))
        except EngineCommandError as exc:
            if attempt:
                raise ValueError(f"Can't inspect running Jail containers to check what they can write: {exc}") from exc


def container_name(info):
    return (info.get('Name') or info.get('Id', '')[:12]).lstrip('/')


def writable_binds(infos):
    """(container name, host folder) for each writable bind mount of these containers."""
    return [
        (container_name(info), m['Source'])
        for info in infos
        for m in info.get('Mounts') or []
        if m.get('Type') == 'bind' and m.get('RW') and m.get('Source')
    ]


def current_state_bind(source, expected):
    # The bind stays on its original directory if its host path is later replaced with a symlink.
    source = Path(source)
    if state_path_symlink(expected) or any(p.is_symlink() for p in (source, *source.parents)):
        return False
    spellings = (expected, expected.resolve())
    if source in spellings:
        return True
    if not any(str(source).casefold() == str(path).casefold() for path in spellings):
        return False
    return any(same_folder(source, path) for path in spellings)


def legacy_containers(infos):
    """Shared project containers and sidecars on this connection with a legacy state bind."""
    for info in infos:
        name = container_name(info)
        match = re.fullmatch(r'(jail-env-([0-9a-f]{16}))(-relay|-github)?', name)
        if not match:
            continue
        base, tag, role = match.groups()
        destination, folder = {
            None: ('/run/codex-policy', 'policy'),
            '-relay': ('/run/relay-policy', 'relay'),
            '-github': ('/run/jail-github', 'github'),
        }[role]
        expected = state_root() / tag / folder
        for m in info.get('Mounts') or []:
            source = m.get('Source')
            if (
                m.get('Type') == 'bind'
                and m.get('Destination') == destination
                and source
                and not current_state_bind(source, expected)
            ):
                yield base, name, source


def retire_project_hint(name, project=None):
    connection = connection_args()
    stop = shlex.join(['jail', 'stop', *connection])
    podman = shlex.join(['podman', *podman_connection_args()])
    target = shlex.quote(str(project)) if project is not None else '<project>'
    return (
        f'{stop} {target}, or {podman} rm -f {name} {name}-ssh {name}-relay {name}-github, '
        f'then {podman} network rm {name}-net {name}-out'
    )


def refuse_legacy_containers(infos):
    for base, name, source in legacy_containers(infos):
        raise ValueError(f'{name} uses legacy state at {source}; stop the project first: {retire_project_hint(base)}')


def hold(path):
    """Lock this file until the returned open file is closed."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock = open(path, 'a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
    except BaseException:
        lock.close()
        raise
    return lock


def launch_lock():
    """The host-wide lock every container launch holds from its mount check until the container runs. Returns the
    open, locked file; closing it lets go."""
    return hold(data_dir() / 'launch.lock')


def machine_lock():
    """The host-wide lock serializing local Podman machine creation and startup on macOS."""
    return hold(data_dir() / 'machine.lock')


def launch_gate(sources, engine, *, replacing=None):
    """Hold this until the new container is running (shown by `podman ps`), then close it. It refuses to mount
    anything when a running Jail container can write a folder on its way there, or, for a writable mount, when
    the new container could write a folder on the way to a running container's writable mount or Claude policy.

    Podman resolves a mount's path again when it mounts it, after Jail's checks: an agent that can write a parent
    could swap it for a symlink in between, and the new container would get another folder, host-only state
    included. The other direction keeps every running mount where `podman inspect` says it is: an outer project
    started beside an inner one could rename the inner folder, and a later check would look in the wrong place.
    Mounting a running container's own folder again is fine: neither agent can write its parents. Each source
    must still resolve to itself, and is checked against Jail's state and credentials again: an agent that exited
    before the gate could have swapped a folder on the way. The caller stops `replacing` and rechecks the
    sources under this lock before mounting them.

    The lock (shared by every Jail launch on this host) keeps two launches from passing their checks before
    either container is running, which would put one inside the other unchecked."""
    from config import MANAGED_SETTINGS, MANAGED_SOURCE

    lock = launch_lock()
    try:
        sources = [(what, Path(p), writable) for what, p, writable in sources]
        validate_state_root()
        refuse_legacy_roots()
        running = running_containers(engine)
        refuse_legacy_containers(running)
        others = [info for info in running if container_name(info) != replacing]
        for name, folder in writable_binds(others):
            folder = Path(folder)
            for what, p, writable in sources:
                if folder.exists():
                    inside = identities(folder)[0] in passed_through(p)
                    around = writable and identities(p)[0] in passed_through(folder)
                else:  # mounted from where this host can't see it, as in a Podman machine: compare spellings
                    inside = folder in Path(os.path.abspath(p)).parents
                    around = writable and Path(os.path.abspath(p)) in folder.parents
                if inside:
                    raise ValueError(
                        f'{what} {p} is inside {folder}, which the running container {name} can write; it could '
                        f'swap a folder on the way before the mount. Stop {name} first, or select a folder outside it'
                    )
                if around:
                    raise ValueError(
                        f'{what} {p} contains {folder}, which the running container {name} mounts writable; this '
                        f'container could move it from under {name}. Stop {name} first, or select a folder beside it'
                    )
        for info in others:
            for mount in info.get('Mounts') or []:
                source = mount.get('Source')
                if (
                    mount.get('Type') != 'bind'
                    or mount.get('Destination') not in (MANAGED_SETTINGS, MANAGED_SOURCE)
                    or not source
                ):
                    continue
                for what, p, writable in sources:
                    if writable and (p in Path(source).parents or identities(p)[0] in passed_through(source)):
                        raise ValueError(
                            f'{what} {p} contains the Claude managed settings file {source} used by '
                            f'{container_name(info)}. Stop that container first, or select a folder outside the file'
                        )
        recheck_mount_sources(sources)
    except BaseException:
        lock.close()
        raise
    return lock


def mount_source_identity(what, path):
    wsl.native(path, what)
    info = path.lstat()
    if what != 'Configuration input' and stat.S_ISDIR(info.st_mode):
        return info.st_dev, info.st_ino
    if what not in ('Project', 'Worktree') and stat.S_ISREG(info.st_mode):
        return None
    kind = {'Project': 'a directory', 'Worktree': 'a directory', 'Configuration input': 'a regular file'}
    raise ValueError(f'{what} {path} must be {kind.get(what, "a regular file or directory")}')


def mount_source_state(sources):
    """Record the kind of each source and the identity of every directory."""
    state = {}
    for what, source, _ in sources:
        path = Path(source)
        if path not in state:
            state[path] = mount_source_identity(what, path)
    return state


def recheck_mount_sources(sources, *, previous=None):
    # A container that stopped after planning may have swapped a folder before it exited.
    scanned = set()
    for what, p, _ in sources:
        p = Path(p)
        if p.resolve() != p:
            raise ValueError(
                f'{what} {p} now leads to {p.resolve()}: it changed after Jail checked it; nothing was started'
            )
        wsl.native(p, what)
        outside_protected(p, what)
        outside_credentials(p, what)
        if what in ('Project', 'Worktree') and not p.is_dir():
            raise ValueError(f'{what} {p} must be a directory')
        if what == 'Configuration input' and not p.is_file():
            raise ValueError(f'{what} {p} must be a regular file')
        if previous is None or p in scanned:
            continue
        scanned.add(p)
        expected = previous[p]
        info = p.lstat()
        if expected is None:
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f'{what} {p} must still be a regular file')
            continue
        if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != expected:
            raise ValueError(f'{what} {p} was replaced after Jail checked it')
        try:
            workspace(p)
        except ValueError as exc:
            if what == 'Worktree':
                import worktrees

                project = next(source for kind, source, _ in sources if kind == 'Project')
                raise ValueError(f'{what} {p}: {exc}. To start without it: {worktrees.words("remove", project, p)}')
            raise
        after = p.lstat()
        if (after.st_dev, after.st_ino) != expected:
            raise ValueError(f'{what} {p} was replaced while Jail checked it')


def workspace(path, container_root=None):
    """The one check every entry point applies before mounting a directory into a container."""
    return checked_workspace(path)[0]


def checked_workspace(path):
    """Return the canonical workspace and the identity of the directory that was scanned."""
    p = plain(path)
    try:
        root = p.lstat()
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise ValueError('Select an existing directory without mount separators') from exc
    if not stat.S_ISDIR(root.st_mode) or any(x in str(p) for x in ('\n', '\r', ',')):
        raise ValueError('Select an existing directory without mount separators')
    home = Path.home().resolve()
    if p == Path(p.anchor) or p == home:
        raise ValueError('Select a project subdirectory, not a filesystem root or home directory')
    wsl.native(p, 'Project', tree=True)
    outside_protected(p)
    outside_credentials(p)

    def replaced(folder):
        return ValueError(f'{folder} was replaced while Jail checked it; retry the command')

    def unreadable(folder, error):
        if isinstance(error, FileNotFoundError):
            return replaced(folder)
        return ValueError(
            f'Cannot check every folder in the project ({folder}); make it readable or select a narrower project'
        )

    known = {(st.st_dev, st.st_ino) for st in (k.stat() for k in home_credentials())}  # wherever they really are

    def walk(folder, checked, parent=None):
        # Open children relative to the scanned parent. A symlink must never redirect a directory open.
        name = folder if parent is None else folder.name
        try:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        except OSError as exc:
            raise unreadable(folder, exc) from exc
        try:
            if not os.path.samestat(checked, os.fstat(fd)):
                raise replaced(folder)
            directories = []
            try:
                with os.scandir(fd) as entries:
                    for entry in entries:
                        child = folder / entry.name
                        was_directory = entry.is_dir(follow_symlinks=False)
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except FileNotFoundError as exc:
                            if was_directory:
                                raise replaced(child) from exc
                            continue
                        mode = info.st_mode
                        is_dir = stat.S_ISDIR(mode)
                        if was_directory and not is_dir:
                            raise replaced(child)
                        if stat.S_ISLNK(mode):
                            continue
                        if not (stat.S_ISREG(mode) or is_dir):
                            raise ValueError('Workspace contains a socket, FIFO or device')
                        if is_dir and (info.st_dev != checked.st_dev or os.path.ismount(child)):
                            raise ValueError('Nested host mount is not supported')
                        if credential(child, is_dir) or (info.st_dev, info.st_ino) in known:
                            kind = 'directory' if is_dir else 'file'
                            relative = child.relative_to(p)
                            raise ValueError(
                                f'Project includes a host credential {kind} ({relative}); select a narrower project'
                            )
                        if is_dir:
                            directories.append((child, info))
            except OSError as exc:
                failed = folder / exc.filename if isinstance(exc.filename, str) else folder
                raise unreadable(failed, exc) from exc
            for child, info in directories:
                walk(child, info, fd)
            try:
                after = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except OSError as exc:
                raise unreadable(folder, exc) from exc
            if not os.path.samestat(checked, after):
                raise replaced(folder)
        finally:
            os.close(fd)

    walk(p, root)
    return p, (root.st_dev, root.st_ino)


def mount(source, destination, readonly=False, *, resolve_source=True):
    p = plain(source) if resolve_source else Path(source)
    wsl.native(p, 'Mount source', tree=True)
    if any(x in str(p) for x in (',', '\n', '\r')):
        raise ValueError('Unsupported mount separator')
    return ['--mount', f'type=bind,src={p},dst={destination}' + (',ro' if readonly else '')]

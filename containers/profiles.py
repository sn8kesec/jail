"""Profile homes: symlink-safe writes into them, and the Claude settings Jail manages there (privacy)."""

from __future__ import annotations

import contextlib
import ctypes
import fcntl
import hashlib
import json
import os
import re
import stat
import shlex
import sys
import uuid
from pathlib import Path

from paths import legacy_roots, overlaps, printable


PROXY = 'http://agent-proxy:3128'


def write_managed(path, text, mode=0o444):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError('Managed file must be regular: ' + str(path))
    temp = path.with_name(path.name + '.' + uuid.uuid4().hex)
    try:
        with temp.open('x') as stream:
            stream.write(text)
        temp.chmod(mode)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


# Profile homes are mounted writable into the container, so anything there may be a symlink planted by
# container code. Host writes into a home walk it one component at a time with O_NOFOLLOW and work
# relative to directory descriptors, so no symlink or swapped parent can redirect them outside it.
NOFOLLOW_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0)


def open_dir(root, rel, create=False):
    """A descriptor for root/rel, refusing symlinks at every step; root is host-owned state, or a directory
    descriptor already opened that way (it's duplicated, never closed here)."""
    fd = os.dup(root) if isinstance(root, int) else os.open(root, NOFOLLOW_DIR)
    try:
        for part in Path(rel).parts:
            if part in ('', '.', '..') or '/' in part:
                raise ValueError('Invalid profile path: ' + str(rel))
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            try:
                child = os.open(part, NOFOLLOW_DIR, dir_fd=fd)
            except OSError as exc:
                raise ValueError(f'{root}/{rel} must be a real directory, not a symlink or file') from exc
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_profile(root, rel, limit=1 << 20):
    """Contents of a regular file in a profile home, or None; never follows a symlink."""
    path = Path(rel)
    try:
        dirfd = open_dir(root, path.parent)
    except ValueError:
        return None
    try:
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0), dir_fd=dirfd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ValueError(f'{root}/{rel} must be a regular file') from exc
        with os.fdopen(fd, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError(f'{root}/{rel} must be a regular file')
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError(f'{root}/{rel} is too large')
        return data.decode()
    finally:
        os.close(dirfd)


def write_profile(root, rel, text, mode=0o600):
    """Atomically replace a file in a profile home without following symlinks anywhere on the way."""
    path = Path(rel)
    dirfd = open_dir(root, path.parent, create=True)
    try:
        temp = f'.{path.name}.{uuid.uuid4().hex}'
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=dirfd)
        try:
            with os.fdopen(fd, 'w') as stream:
                stream.write(text)
            os.rename(temp, path.name, src_dir_fd=dirfd, dst_dir_fd=dirfd)
        except BaseException:
            try:
                os.unlink(temp, dir_fd=dirfd)
            except OSError:
                pass
            raise
    finally:
        os.close(dirfd)


@contextlib.contextmanager
def profile_file(root, rel):
    """The open regular file at this place in a profile home and its stat, or None when nothing is there. ValueError
    for anything else, a symlink on the way included."""
    path = Path(rel)
    try:
        dirfd = open_dir(root, path.parent)
    except (FileNotFoundError, ValueError) as exc:
        if isinstance(exc, FileNotFoundError) or isinstance(exc.__cause__, FileNotFoundError):
            yield None
            return
        raise
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd)
    except FileNotFoundError:
        fd = None
    except OSError as exc:
        raise ValueError(f'{root}/{rel} must be a regular file') from exc
    finally:
        os.close(dirfd)
    if fd is None:
        yield None
        return
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f'{root}/{rel} must be a regular file')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            yield stream, info
    finally:
        os.close(fd)


def hash_profile(root, rel, sizes):
    """The SHA-256 of a file in a profile home, None when nothing is there, and '' for anything but a regular file of
    one of these sizes: a file that an agent grows meanwhile is not followed."""
    try:
        with profile_file(root, rel) as found:
            if found is None:
                return None
            stream, info = found
            if info.st_size not in sizes:
                return ''
            digest, left = hashlib.sha256(), info.st_size + 1
            while left > 0 and (chunk := stream.read(min(left, 1 << 20))):
                digest.update(chunk)
                left -= len(chunk)
            return digest.hexdigest()
    except ValueError:
        return ''


def write_beside(root, rel, temp, stream, sha256, mode=0o600):
    """Write a new file with this content and the name temp into the folder of rel in a profile home, without
    following symlinks anywhere on the way. It is gone again when it could not be written whole."""
    dirfd = open_dir(root, Path(rel).parent, create=True)
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=dirfd)
        try:
            digest = hashlib.sha256()
            with os.fdopen(fd, 'wb') as out:
                while chunk := stream.read(1 << 20):
                    digest.update(chunk)
                    out.write(chunk)
            if digest.hexdigest() != sha256:
                raise ValueError(f'the copy of {rel} changed before it was published')
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temp, dir_fd=dirfd)
            raise
    finally:
        os.close(dirfd)


def rename_beside(root, rel, name):
    """Move a file of a profile home to another name in its folder, which must be free. The name has to be one that
    nothing else can know, since no rename call refuses a name that was just taken."""
    path = Path(rel)
    dirfd = open_dir(root, path.parent)
    try:
        try:
            os.stat(name, dir_fd=dirfd, follow_symlinks=False)
        except FileNotFoundError:
            os.rename(path.name, name, src_dir_fd=dirfd, dst_dir_fd=dirfd)
        else:
            raise FileExistsError(f'{name} is there already')
    finally:
        os.close(dirfd)


def rename_exclusive(dirfd, source, destination):
    """Move a directory without replacing anything at its final name."""
    libc = ctypes.CDLL(None, use_errno=True)
    # Darwin RENAME_EXCL and Linux RENAME_NOREPLACE both reserve the destination atomically.
    name, flag = ('renameatx_np', 4) if sys.platform == 'darwin' else ('renameat2', 1)
    exclusive = getattr(libc, name, None)
    if exclusive is None:
        raise ValueError(f'This host cannot safely rename {source} without replacing {destination}')
    if exclusive(dirfd, os.fsencode(source), dirfd, os.fsencode(destination), flag) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), str(destination))


def link_beside(root, rel, name):
    """Give a file with this name in the folder of rel the name of rel, which must be free, and only that name."""
    path = Path(rel)
    dirfd = open_dir(root, path.parent)
    try:
        if stat.S_ISDIR(os.stat(name, dir_fd=dirfd, follow_symlinks=False).st_mode):
            rename_exclusive(dirfd, name, path.name)
            return
        os.link(name, path.name, src_dir_fd=dirfd, dst_dir_fd=dirfd, follow_symlinks=False)
        os.unlink(name, dir_fd=dirfd)
    finally:
        os.close(dirfd)


def in_profile(root, rel):
    """What has this name in a profile home, as a stat, or None. A link or a file among the folders to it is an error."""
    path = Path(rel)
    try:
        dirfd = open_dir(root, path.parent)
    except (FileNotFoundError, ValueError) as exc:
        if isinstance(exc, FileNotFoundError) or isinstance(exc.__cause__, FileNotFoundError):
            return None
        raise
    try:
        return os.stat(path.name, dir_fd=dirfd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    finally:
        os.close(dirfd)


def remove_profile(root, rel):
    """Remove a file of a profile home, or nothing when it is gone."""
    path = Path(rel)
    if not in_profile(root, rel):
        return
    dirfd = open_dir(root, path.parent)
    try:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path.name, dir_fd=dirfd)
    finally:
        os.close(dirfd)


def remove_empty_dir(root, rel):
    path = Path(rel)
    with contextlib.suppress(OSError, ValueError):
        dirfd = open_dir(root, path.parent)
        try:
            os.rmdir(path.name, dir_fd=dirfd)
        finally:
            os.close(dirfd)


def profile_runtime_link(root, rel, target):
    """Clients still open their standard home paths. The engine mounts only under the image-owned /run."""
    path = Path(rel)
    parent = open_dir(root, path.parent, create=True)
    try:
        try:
            os.symlink(target, path.name, dir_fd=parent)
            return
        except FileExistsError:
            pass
        if stat.S_ISLNK(os.stat(path.name, dir_fd=parent, follow_symlinks=False).st_mode):
            if os.readlink(path.name, dir_fd=parent) == target:
                return
            raise ValueError(f'{rel} must point to {target}')
        # Old versions created an empty mount point. Keep any existing user files.
        try:
            os.rmdir(path.name, dir_fd=parent)
        except OSError as exc:
            raise ValueError(f'Cannot migrate {rel}: move its contents aside before starting Jail') from exc
        os.symlink(target, path.name, dir_fd=parent)
    finally:
        os.close(parent)


@contextlib.contextmanager
def runtime_layout_for(state, target, switched):
    """Keep the converted directories only after the new controller becomes current."""
    undo = contextlib.ExitStack()
    try:
        restore_runtime_dirs(state, target, undo)
        yield
    except BaseException:
        if not switched():
            undo.close()
        raise


def runtime_links_to_restore(state, target):
    """An older controller needs ordinary mount points in profiles. Call under the launch lock."""
    import jail_env

    manifest = target / 'containers/build-images.json'
    if manifest.is_file() and json.loads(manifest.read_text()).get('runtimeDirectories'):
        return []
    root = state.parent / 'homes'
    homes = (
        [p for p in root.iterdir() if p.is_dir() and not p.is_symlink()]
        if root.is_dir() and not root.is_symlink()
        else []
    )
    homes.extend(p for group in broker_profile_homes(state).values() for p in group)
    links = []
    for home in homes:
        for rel, expected in (('.t3', '/run/jail-t3'), ('.claude/remote/run', '/run/jail-desktop')):
            item = in_profile(home, rel)
            if item and not (stat.S_ISDIR(item.st_mode) or stat.S_ISLNK(item.st_mode)):
                raise ValueError(f'Cannot downgrade with an unexpected file at {home / rel}')
            if item and stat.S_ISLNK(item.st_mode):
                fd = open_dir(home, Path(rel).parent)
                try:
                    if os.readlink(Path(rel).name, dir_fd=fd) != expected:
                        raise ValueError(f'Cannot downgrade with an unexpected link at {home / rel}')
                    links.append((home, Path(rel), expected))
                finally:
                    os.close(fd)
    if not links:
        return []
    legacy = []
    for pattern in (jail_env.MOUNTED_HOME, jail_env.PENDING_HOME, 'runtime-use-*.json'):
        for path in sorted(state.glob('*/' + pattern)):
            record = jail_env.read_home_record(state, path.parent.name, path.name)
            if not record:
                continue
            try:
                _, saved_project, _ = jail_env.saved_entry(path.parent / 'client_config')
            except (OSError, ValueError):
                saved_project = None
            project = record.get('project') or saved_project
            if pattern == jail_env.MOUNTED_HOME and not record.get('all_uses_tracked'):
                command = shlex.join(['jail', 'stop', '--confirm-all-engines-stopped', str(project or 'PROJECT')])
                legacy.append(f'{printable(command)} (state key {printable(path.parent.name)})')
                continue
            if not record.get('container') and pattern == jail_env.MOUNTED_HOME:
                continue
            if pattern == jail_env.PENDING_HOME or record.get('binding'):
                raise ValueError(
                    'Stop the shared projects with jail stop before rolling back their profile directories'
                )
            options = ['--connection', record['connection']] if record.get('connection') else []
            command = shlex.join(['jail', 'stop', *options, *([str(project)] if project else [])])
            raise ValueError(
                f'Stop the shared project on its original engine with {printable(command)} before downgrading. '
                'After an interrupted stop, use --confirm-original-engine. If its engine changed, stop every copy '
                'and run jail stop --confirm-all-engines-stopped for this project.'
            )
        if legacy:
            raise ValueError(
                'Earlier Jail versions could omit an engine. Stop these projects on all connections, '
                'including unnamed or retired connections, then run:\n' + '\n'.join(legacy)
            )
    # Older controllers kept no per-container record, but did record the engines using each relay.
    import policy

    for directory in sorted(state.glob('*/relay')):
        if policy.relay_engines(directory):
            raise ValueError(
                f'Stop the project on the relay engines listed in {directory / policy.ENGINES_NAME} before downgrading.'
            )
    if jail_env.running_containers(jail_env.backend()):
        raise ValueError('Stop running Jail containers before rolling back their profile directories')
    return links


def restore_runtime_dirs(state, target, undo=None):
    for home, rel, expected in runtime_links_to_restore(state, target):
        fd = open_dir(home, rel.parent)
        try:
            if os.readlink(rel.name, dir_fd=fd) != expected:
                raise ValueError(f'Profile link {rel} changed during rollback')
            if undo is not None:
                undo.callback(profile_runtime_link, home, rel, expected)
            os.unlink(rel.name, dir_fd=fd)
            os.mkdir(rel.name, mode=0o700, dir_fd=fd)
        finally:
            os.close(fd)


def make_profile_dir(root, rel):
    os.close(open_dir(root, rel, create=True))


@contextlib.contextmanager
def host_config_lock():
    """Serialize changes to ~/.ssh/config and Claude Desktop's settings across concurrent jail commands."""
    lock = Path.home() / '.local/share/jail/host-config.lock'
    lock.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with lock.open('a') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


QUIET_TRAFFIC = ('DISABLE_ERROR_REPORTING', 'DISABLE_AUTOUPDATER', 'DISABLE_BUG_COMMAND')


MANAGED_PROXY = 'JAIL_MANAGED_PROXY'
BLANKET = 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC'


def active(value):
    """How Claude Code reads a boolean env switch: empty, 0 and false mean off."""
    return value is not None and str(value).strip().lower() not in ('', '0', 'false', 'no', 'off')


def reconcile_privacy(env, remote, strict=None):
    """Set or clear the blanket flag, never touching a value you chose yourself.

    Jail only removes a flag it set (JAIL_MANAGED_FLAG) or one it lifted for Remote Control
    (JAIL_SUSPENDED_FLAG holds your original value, put back when Remote Control is off). Your own value,
    whatever it is (including an empty one, which turns the switch off), is kept as is. A profile counts as
    pre-change only if Jail had already configured it (its proxy is set) and the flag is "1", which is
    exactly what old Jail wrote; that is migrated once (JAIL_PRIVACY_V2). strict comes from the profile's
    privacy in ~/.config/jail/config.toml; None keeps the JAIL_STRICT_PRIVACY marker in settings.json."""
    if env.get('JAIL_PRIVACY_V2') != '1':
        if env.get('HTTPS_PROXY') == PROXY and env.get(BLANKET) == '1':
            env.pop(BLANKET)
        env['JAIL_PRIVACY_V2'] = '1'
    managed = env.pop('JAIL_MANAGED_FLAG', None) == '1'
    suspended = env.pop('JAIL_SUSPENDED_FLAG', None)
    if managed:
        env.pop(BLANKET, None)
    if suspended is not None:
        env[BLANKET] = suspended  # your original value, exactly
    yours = BLANKET in env and not managed
    if remote:  # Remote Control needs feature flags; set your value aside and put it back afterwards
        if yours and active(env[BLANKET]):
            env['JAIL_SUSPENDED_FLAG'] = env.pop(BLANKET)
        elif not yours:
            env.pop(BLANKET, None)
        return
    if strict is None:
        strict = env.get('JAIL_STRICT_PRIVACY') == '1'
    if not yours and strict:
        env[BLANKET] = '1'
        env['JAIL_MANAGED_FLAG'] = '1'


def configure_claude(home, remote=False, strict=None, relay=True):
    """Route Claude Code through the relay; Desktop SSH sessions read the proxy from settings. Without a relay
    (network_mode = "none") the values Jail recorded as its own (JAIL_MANAGED_PROXY) are taken out again. Returns the
    proxy variables that still name the relay then: yours, or from before Jail kept that record.

    Default: error reports, auto-updates and /bug stay off, but usage telemetry and feature flags are on,
    because account plugin sync (your skills) and Remote Control need them. Claude Code's telemetry
    carries no code, prompts or file paths, and the relay allowlist limits where it can go.

    Strict mode, per profile: privacy = "strict" in ~/.config/jail/config.toml (which wins when set), or
    "JAIL_STRICT_PRIVACY": "1" in this profile's ~/.claude/settings.json env,
    or set CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC yourself; Jail keeps either. Both mean no telemetry and
    no plugin sync, except while the host has Remote Control on, which needs feature flags (and so also
    resumes telemetry and plugin sync until it's turned off). Applied on every launch, including when the
    container is already running."""
    text = read_profile(home, '.claude/settings.json')
    data = json.loads(text) if text else {}
    if not isinstance(data, dict) or not isinstance(data.get('env', {}), dict):
        raise ValueError('Claude settings must be a JSON object with an object env')
    env = data.setdefault('env', {})
    reconcile_privacy(
        env, remote, strict
    )  # before the proxy update: it tells a profile Jail configured before from a new one
    proxy = dict(HTTPS_PROXY=PROXY, HTTP_PROXY=PROXY, NO_PROXY='localhost,127.0.0.1')
    recorded = str(env.pop(MANAGED_PROXY, '')).split(',')
    # A value that was already there is Jail's only if it is on record.
    managed = [k for k, v in proxy.items() if env.get(k) != v or k in recorded]
    if relay:
        env.update(proxy)
        if managed:
            env[MANAGED_PROXY] = ','.join(managed)
    else:
        for key in managed:
            if env.get(key) == proxy[key]:
                del env[key]
    for key in QUIET_TRAFFIC:
        env.setdefault(key, '1')
    write_profile(home, '.claude/settings.json', json.dumps(data, indent=2) + '\n')
    return [] if relay else [k for k, v in proxy.items() if v == PROXY and env.get(k) == v]


BROKER_HOMES = 'broker-homes'


def home_dir(state, profile='default', *, broker=None):
    """One home per profile for every project: sign-ins, settings, history and Desktop's engine."""
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}', profile):
        raise ValueError('Invalid profile name')
    home = state.parent / 'homes' / profile
    if broker is not None:
        tag, grant = broker
        if not re.fullmatch(r'[0-9a-f]{16}', tag) or not re.fullmatch(r'[0-9a-f]{64}', grant):
            raise ValueError('Invalid broker home scope')
        home = state.parent / BROKER_HOMES / profile / tag / grant
    # The home is mounted writable at /home/agent; it must never contain or sit inside the state root, which
    # holds relay policy, SSH keys and staged broker keys.
    for root in (state, *legacy_roots()):
        if overlaps(home, root):
            raise ValueError(f'Profile home {home} overlaps the state root {root}; choose another profile')
    return home


def broker_profile_homes(state):
    root = state.parent / BROKER_HOMES
    if root.is_symlink() or not root.is_dir():
        return {}
    result = {}
    for profile in root.iterdir():
        if profile.is_symlink() or not profile.is_dir():
            continue
        for project in profile.iterdir():
            if project.is_symlink() or not project.is_dir():
                continue
            for grant in project.iterdir():
                if grant.is_dir() and not grant.is_symlink():
                    result.setdefault(profile.name, []).append(grant)
    return result

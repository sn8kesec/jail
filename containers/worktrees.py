"""A project's Git worktrees outside its folder, mounted in its shared container where they are on the host.

Which ones is recorded in host-only state, and only after you named the folder. Git's own files lie in folders agents
can write, so they are read here as untrusted text and never by running Git: what they say proposes a worktree or
refuses one, and mounts nothing by itself.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path

import config
from paths import checked_workspace, overlaps, plain, printable, same_folder, state_path_symlink
from podman import connection_args
from profiles import open_dir, read_profile, write_managed

FILE = 'worktrees.json'
LIMIT = 4096  # bytes of a Git link file: one path
MANY = 1000  # worktrees of one repository
LOCK = "Jail: a prune in this project's container could drop this worktree. jail worktree unlock removes this lock.\n"
PROBE_TIMEOUT = 60
DAMAGED = 'remove it and add the worktrees again. Jail then no longer knows removed worktrees, whose programs it would not run'
GIT_WARNING = (
    'Host Git, build tools and editor tasks run in that folder can then run what an agent wrote there, as in the '
    'project itself.'
)
UNSUPPORTED = 'Jail mounts worktrees of a repository whose Git folder is .git in the project'


# ---- Git's files -----------------------------------------------------------------------------------------


@contextlib.contextmanager
def real_folder(path):
    """A descriptor for this absolute path, opened without following a symlink anywhere."""
    fd = open_dir(path.anchor, path.relative_to(path.anchor))
    try:
        yield fd
    finally:
        os.close(fd)


def line(fd, name):
    """The one line of a Git link file, or None. Git writes a newline after it and ignores that."""
    try:
        if not stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
            raise ValueError(f'Git\'s {name} must be a regular file')
    except FileNotFoundError:
        return None
    text = read_profile(fd, name, LIMIT)
    return None if text is None else text.rstrip('\r\n')


def based(base, text):
    """The path a link names: an absolute one, or one relative to the folder Git documents for that file. A .. after a
    name is refused: Git would follow a symlink there, and normpath doesn't."""
    parts = [p for p in Path(text).parts if p != '/']
    if '..' in parts[len(list(itertools.takewhile(lambda p: p == '..', parts))) :]:
        raise ValueError(f'Git records the path {printable(text)}, with .. after a name')
    return Path(os.path.normpath(base / text))


@contextlib.contextmanager
def admin_folders(project):
    """A descriptor for the folder with Git's record of each linked worktree of the project, or None."""
    with real_folder(project) as folder:
        try:
            info = os.stat('.git', dir_fd=folder, follow_symlinks=False)
        except FileNotFoundError:
            what = 'a bare repository' if {'HEAD', 'objects'} <= set(os.listdir(folder)) else 'not a Git repository'
            raise ValueError(f'{project} is {what}; {UNSUPPORTED}') from None
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(linked_project(project) or f'{project} has its Git folder elsewhere; {UNSUPPORTED}')
        git = open_dir(folder, '.git')
    try:
        if 'commondir' in (names := set(os.listdir(git))) or 'HEAD' not in names:
            raise ValueError(f'{project}/.git is not a whole Git folder; {UNSUPPORTED}')
        root = open_dir(git, 'worktrees') if 'worktrees' in names else None
    finally:
        os.close(git)
    try:
        yield root
    finally:
        if root is not None:
            os.close(root)


def branch(admin):
    head = line(admin, 'HEAD') or ''
    if head.startswith('ref: refs/heads/'):
        return head.removeprefix('ref: refs/heads/')
    return head[:12] if re.fullmatch('[0-9a-f]{40,64}', head) else '(unreadable)'


def linked(project, path):
    """The branch of a linked worktree of the project. Refused unless its files and Git's record of it name each
    other and the project's own Git folder, as plain paths: those are the paths Git follows in the container."""
    with real_folder(path) as folder:
        try:
            text = line(folder, '.git')
        except ValueError as exc:  # a folder, a symlink or a special file
            raise ValueError(f'{path} is not a linked Git worktree (its .git must be a file)') from exc
    if not text or not text.startswith('gitdir: '):
        raise ValueError(f'{path} is not a linked Git worktree')
    admin = based(path, text.removeprefix('gitdir: '))
    git = project / '.git'
    if admin.parent != git / 'worktrees':
        raise ValueError(
            f'{path} belongs to {printable(admin)}, not to a worktree record in {git}/worktrees; {UNSUPPORTED}, and not '
            'those of another repository, a bare one, a separate Git folder or a submodule'
        )
    with admin_folders(project) as root:
        if root is None:
            raise ValueError(f'{project} has no linked worktrees')
        fd = open_dir(root, admin.name)
        try:
            back, common = line(fd, 'gitdir'), line(fd, 'commondir')
            if not back or based(admin, back) != path / '.git':
                raise ValueError(f'{admin} records {printable(back)}, not {path}; run git worktree repair on the host')
            if not common or based(admin, common) != git:
                raise ValueError(f'{admin} belongs to another Git folder ({printable(common)})')
            return branch(fd)
        finally:
            os.close(fd)


def recorded_by_git(project):
    """What Git records about each linked worktree, for showing and locking. Agents can write all of it, so no path
    here is opened or even looked up."""
    found = []
    with admin_folders(project) as root:
        for name in sorted(os.listdir(root)) if root is not None else ():
            if len(found) >= MANY:
                raise ValueError(f'{project}/.git/worktrees has more than {MANY} entries')
            try:
                fd = open_dir(root, name)
            except ValueError:
                continue
            try:
                try:
                    back = line(fd, 'gitdir')
                    path = based(project / '.git/worktrees' / name, back) if back else None
                    on = branch(fd)
                except (OSError, ValueError):
                    continue
                if path is None or path.name != '.git':
                    continue
                found.append({'name': name, 'path': path.parent, 'branch': on, **lock_state(fd)})
            finally:
                os.close(fd)
    return found


def lock_state(admin):
    try:
        os.stat('locked', dir_fd=admin, follow_symlinks=False)
    except FileNotFoundError:
        return {'locked': False, 'ours': False}
    try:
        return {'locked': True, 'ours': read_profile(admin, 'locked', LIMIT) == LOCK}
    except (OSError, ValueError):
        return {'locked': True, 'ours': False}


def linked_project(project):
    """What to tell someone who opened a linked worktree as the project, or None. The paths come from its .git file,
    and nothing there is opened."""
    try:
        with real_folder(Path(project)) as folder:
            text = line(folder, '.git')
    except (OSError, ValueError):
        return None
    if not text or not text.startswith('gitdir: '):
        return None
    try:
        admin = based(Path(project), text.removeprefix('gitdir: '))
    except ValueError:
        return None
    git = admin.parent.parent
    if admin.parent.name != 'worktrees':
        return None
    said = f'{project} is a linked Git worktree, and its Git folder {printable(git)} is not mounted, so Git fails in it'
    if git.name != '.git':
        return f'{said}. {UNSUPPORTED}'
    main = printable(git.parent)
    return (
        f'{said}. Open its main worktree instead and mount this one there: '
        + shlex.join(['jail', 'worktree', 'add', str(project), '--project', main])
        + f'. Jail keeps network rules, the GitHub binding, the profile and the desktop entry per project folder: those '
        f'of {main} apply there, and nothing is moved'
    )


# ---- the host's record -----------------------------------------------------------------------------------


def read(base):
    """The recorded worktrees. A record that can't be read is an error, never an empty one."""
    path = base / FILE
    if link := state_path_symlink(path):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {'schema': 1, 'locks': True, 'worktrees': [], 'former': []}
    except (OSError, ValueError) as exc:
        raise ValueError(f'{path} cannot be read ({exc}); {DAMAGED}') from exc
    if not valid(data):
        raise ValueError(f'{path} is not a worktree record this Jail can read; {DAMAGED}')
    return data


def valid(data):
    return (
        isinstance(data, dict)
        and set(data) == {'schema', 'locks', 'worktrees', 'former'}
        and data['schema'] == 1
        and isinstance(data['locks'], bool)
        and all(isinstance(data[k], list) for k in ('worktrees', 'former'))
        and all(isinstance(p, str) and os.path.isabs(p) for p in data['former'])
        and all(
            isinstance(w, dict)
            and set(w) == {'path', 'device', 'inode', 'time'}
            and isinstance(w['path'], str)
            and os.path.isabs(w['path'])
            and all(type(w[k]) is int for k in ('device', 'inode', 'time'))
            for w in data['worktrees']
        )
    )


def save(base, data):
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    write_managed(base / FILE, json.dumps(data) + '\n', 0o600)


def agent_written(state):
    """Every worktree folder any project mounts or once mounted, where an agent may have left a program."""
    for path in state.glob(f'*/{FILE}'):
        try:
            data = read(path.parent)
            yield from [Path(p) for p in (*(w['path'] for w in data['worktrees']), *data['former'])]
        except (OSError, ValueError):  # what the last container mounted is still known
            with contextlib.suppress(OSError, ValueError, AttributeError, KeyError, TypeError):
                binding = json.loads((path.parent / 'policy/session.json').read_text())
                yield from [Path(w['path']) for w in binding.get('worktrees', [])]


def usable(project, item):
    """Raise unless the recorded folder is still the one that was approved, and still linked."""
    path = Path(item['path'])
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != (item['device'], item['inode']):
        raise ValueError('another folder is there now')
    if path.resolve() != path:
        raise ValueError(f'it now leads to {path.resolve()}')
    linked(project, path)


def current(project, base):
    """(what to mount, {path: why not} for the rest). A worktree that went away never stops a start."""
    mounts, gone = [], {}
    for item in read(base)['worktrees']:
        try:
            usable(project, item)
        except FileNotFoundError:
            gone[item['path']] = 'the folder is gone'
        except (OSError, ValueError) as exc:
            gone[item['path']] = printable(exc)
        else:
            mounts.append({k: item[k] for k in ('path', 'device', 'inode')})
    return mounts, gone


def words(action, project, path=None):
    """A jail worktree command that works from any folder."""
    named = [str(path)] if path else []
    return shlex.join(['jail', 'worktree', action, *named, '--project', str(project), *connection_args()])


def skipped(project, path, why):
    ways = ' or '.join(words(w, project, path) for w in ('add', 'remove'))
    return f'worktree {path} is not mounted: {why}. Run: {ways}'


def only_gone(started, mounts, gone):
    """Whether the container differs from what a start would mount only by worktrees that went away since."""
    return all(m in started for m in mounts) and all(s in mounts or s['path'] in gone for s in started)


def identities(mounts):
    return {Path(m['path']): (m['device'], m['inode']) for m in mounts}


def refuse_around(paths, files):
    """A provider, CA or managed settings file in a worktree would be a mount in a mount, and the agent could write it."""
    for path in paths:
        for source in files:
            if Path(source).exists() and overlaps(path, source):
                raise ValueError(f'worktree {path} contains {source}, which the profile mounts; move that file out')


@contextlib.contextmanager
def mark(path):
    """A new file in this folder with a random name and content, which no other folder has. Yields both."""
    name, text = f'.jail-probe-{uuid.uuid4().hex}', uuid.uuid4().hex
    with real_folder(path) as folder:
        try:
            with os.fdopen(
                os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=folder), 'w'
            ) as stream:
                os.fchmod(stream.fileno(), 0o644)
                stream.write(text)
            yield name, text
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(name, dir_fd=folder)


def check_shared(backend, image, project, mounts, approved=True):
    """Refuse a worktree the engine can't see, or where it sees another folder: a Podman machine shares only some of
    the host, and a remote engine has files of its own. A container without a network reads a file that is there for
    that moment. approved: whether jail worktree remove knows these already."""
    from launcher import CODEX_LABEL

    if mounts and not backend.image_exists(image):
        raise ValueError(f'the image installed with this Jail ({image[:19]}) is gone; run: jail setup')
    for item in mounts:
        path = Path(item['path'])
        without = f' To start without it: {printable(words("remove", project, path))}' if approved else ''
        run = (
            'run',
            '--rm',
            '--network=none',
            '--read-only',
            '--cap-drop=ALL',
            '--security-opt=no-new-privileges',
            '--security-opt=' + CODEX_LABEL,
            f'--user={os.getuid()}:{os.getgid()}',
            '--mount',
            f'type=bind,src={path},dst=/inputs/worktree,ro',
            '--entrypoint=/usr/bin/head',
            image,
            '-c',
            str(LIMIT),
        )
        try:
            with mark(path) as (name, expected):
                try:
                    seen = backend.run(*run, f'/inputs/worktree/{name}', check=False, timeout=PROBE_TIMEOUT)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise ValueError(
                        f'the engine did not answer whether it can see worktree {printable(path)}'
                    ) from exc
        except OSError as exc:  # of the file it reads
            raise ValueError(
                f'Jail cannot check that the engine sees worktree {printable(path)} ({printable(exc)}).{without}'
            ) from exc
        if seen.returncode or (seen.stdout or '').rstrip('\r\n') != expected:
            detail = printable((seen.stderr or '').strip()[-300:])
            raise ValueError(
                f'the engine cannot see worktree {printable(path)}, or sees another folder there{f" ({detail})" if detail else ""}. '
                f'Share its folder with the Podman machine or move it (git worktree move).{without}'
            )


# ---- Git's lock on worktrees outside the project -----------------------------------------------------------


def outside(project, mounted, found):
    """The worktrees that the container can't see, which a prune in it would drop."""
    return [w for w in found if str(w['path']) not in mounted and not w['path'].is_relative_to(project)]


def set_locks(project, lock):
    """Lock each worktree outside the project that has no lock (with lock), and take Jail's own lock off every other
    one. Mounted ones are locked too: a container that runs now may not have the mount, and the next one may skip it.
    Returns (locked, unlocked). Nothing here follows a link, and no other file is written."""
    locked, unlocked = [], []
    found = recorded_by_git(project)
    wanted = [w['name'] for w in outside(project, set(), found)] if lock else []
    with admin_folders(project) as root:
        for item in found:
            keep = item['name'] in wanted
            if keep == item['locked'] or (item['locked'] and not item['ours']):
                continue
            fd = open_dir(root, item['name'])
            try:
                if item['locked']:
                    if lock_state(fd)['ours']:  # git on the host may have replaced it since
                        os.unlink('locked', dir_fd=fd)
                        unlocked.append(item)
                    continue
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                try:
                    made = os.open('locked', flags, 0o644, dir_fd=fd)
                except FileExistsError:
                    continue
                try:
                    with os.fdopen(made, 'w') as stream:
                        stream.write(LOCK)
                except BaseException:  # a partial lock would no longer be known as Jail's
                    os.unlink('locked', dir_fd=fd)
                    raise
                locked.append(item)
            finally:
                os.close(fd)
    return locked, unlocked


# ---- jail worktree ---------------------------------------------------------------------------------------


def command(args):
    import jail_env

    project = plain(args.project)
    if not project.is_dir():
        raise ValueError('Select an existing directory')
    state = Path(jail_env.DEFAULT_STATE)
    jail_env.validate_state_root()
    base = state / jail_env.names(project)[0]
    action = {'list': show, 'add': add, 'remove': remove, 'unlock': unlock}[args.worktree_action]
    if args.worktree_action in ('list', 'add'):  # add takes the locks once you have answered
        return action(jail_env, project, base, args)
    with jail_env.engine_operation(), jail_env.project_lock(project):
        return action(jail_env, project, base, args)


def show(env, project, base, args):
    data = read(base)  # a damaged record is an error here, as at a start
    try:
        info, known = running_container(env, project), True
    except (OSError, ValueError, subprocess.SubprocessError):
        info, known = None, False
    rows = describe(project, base, info)['worktrees']
    for row in rows:
        unsure = not known and not row['problem']
        where = 'approved; Podman did not say whether the container has it' if unsure else row_state(row)
        print(f'{printable(row["path"])}  {where}')
    shown = {row['path'] for row in rows}
    if not known:
        for path in data['former']:
            if path not in shown:
                print(f'{printable(path)}  previously approved; Podman did not say whether the container has it')
                shown.add(path)
    for item in recorded_by_git(project):
        path = str(item['path'])
        if path in shown:
            continue
        where = 'in the project folder' if item['path'].is_relative_to(project) else 'not approved'
        lock = ", locked by Jail" if item['ours'] else ', locked' if item['locked'] else ''
        print(f'{printable(path)}  {where}{lock}, branch {printable(item["branch"])}')
    return 0


def candidate(env, project, base, path):
    """(record entry, branch) for a folder you named, or the reason it can't be mounted."""
    from launcher import project_target

    with admin_folders(project):  # a repository Jail doesn't support is said before anything else
        pass
    path = plain(path)
    if not path.is_dir():
        raise ValueError(f'{path} is not an existing folder')
    for named in (project, path):
        if not str(named).isprintable():
            raise ValueError(f'{printable(named)} has characters that the commands Jail prints cannot show')
    if not project_target(project):
        raise ValueError(f'{project} opens at /workspace in the container, where its worktrees cannot find it')
    if not project_target(path):
        raise ValueError(
            f'{path} is a path the container uses itself; move the worktree first (git worktree move, on the host)'
        )
    if path != project and path.is_relative_to(project):
        raise ValueError(f'{path} is in the project folder, which is mounted already')
    if overlaps(path, project):
        raise ValueError(f'{path} contains the project or is the project itself')
    for other in read(base)['worktrees']:
        if other['path'] != str(path) and overlaps(path, other['path']):
            raise ValueError(f'{path} overlaps {other["path"]}, another mounted worktree')
    on = linked(project, path)
    try:
        path, identity = checked_workspace(path)
    except ValueError as exc:
        raise ValueError(f'worktree {path}: {exc}') from exc
    settings = config.profile_settings(env.next_profile(project, base.parent))
    refuse_around([path], [plain(settings[k]) for k in ('provider_env', 'ca_file', 'managed_settings') if settings[k]])
    return {'path': str(path), 'device': identity[0], 'inode': identity[1], 'time': int(time.time())}, on


def approve(project, item, on, others, args):
    lines = [
        f'Mount this Git worktree of {project} in its container?',
        f'  folder  {printable(item["path"])}',
        f'  branch  {printable(on)}',
        'Every session of this project, on any profile, can change it until: '
        + printable(words('remove', project, item['path'])),
        GIT_WARNING,
        'Jail has not checked it for uncommitted changes.',
    ]
    if args.no_locks:
        lines.append(
            'A container that runs now may not have it yet: git worktree prune in it could then drop its record.'
        )
        lines.append('--no-locks also removes existing Jail locks for this repository, even if a container is running.')
    else:
        lines.append(
            'Jail locks it and every other worktree outside the project that has no lock, so git worktree prune in the '
            'container keeps their records. The lock also stops git worktree move and remove on this computer, until: '
            + words('unlock', project)
        )
    if others:
        lines.append(
            'These stay outside the container'
            + (', and git worktree prune in it would drop their records:' if args.no_locks else ':')
        )
    lines += [f'  {printable(w["path"])}' for w in others]
    print(*lines, sep='\n', file=sys.stderr, flush=True)
    if args.yes:
        return True
    if not sys.stdin.isatty():
        raise ValueError('run jail worktree add PATH --yes to approve it without a terminal')
    import cli

    cli.drop_typed()
    print('[y/N] ', end='', file=sys.stderr, flush=True)
    return input().strip().lower() in ('y', 'yes')


def add(env, project, base, args):
    item, on = candidate(env, project, base, args.path)
    mounted = {m['path'] for m in current(project, base)[0]} | {item['path']}
    others = outside(project, mounted, recorded_by_git(project))
    if not approve(project, item, on, others, args):
        env.say('nothing changed')
        return 1
    with env.engine_operation(), env.project_lock(project):
        return add_approved(env, project, base, args, item)


def add_approved(env, project, base, args, item):
    candidate(env, project, base, args.path)  # other commands may have run meanwhile
    try:
        env.engine()
        image = env.controller_image()
        ready = env.backend().image_exists(image)
    except (OSError, ValueError, subprocess.SubprocessError):
        ready = False
    if ready:
        known = any(w['path'] == item['path'] for w in read(base)['worktrees'])
        check_shared(env.backend(), image, project, [item], known)
    else:
        env.say('Podman is not ready, so the next start checks whether it can see this folder')
    usable(project, item)  # probed a while after it was checked
    data = read(base)
    # Locks first: a failure here leaves a lock that says how to remove it, never a mount without one.
    report(env, *set_locks(project, not args.no_locks))
    data['worktrees'] = [w for w in data['worktrees'] if w['path'] != item['path']] + [item]
    data['former'] = [p for p in data['former'] if p != item['path']]
    data['locks'] = not args.no_locks
    save(base, data)
    env.say(
        f'{printable(item["path"])} is mounted from the next start of {project}; a container that runs now is replaced '
        'then, once nothing runs in it or with --restart'
    )
    return 0


def remove(env, project, base, args):
    data = read(base)
    spelled = Path(os.path.abspath(Path(args.path).expanduser()))
    names = {str(spelled), str(spelled.resolve())}
    found = [w['path'] for w in data['worktrees'] if w['path'] in names or same_folder(w['path'], spelled)]
    if not found:
        raise ValueError(f'{spelled} is not a mounted worktree of {project}; see: ' + words('list', project))
    data['worktrees'] = [w for w in data['worktrees'] if w['path'] not in found]
    data['former'] = sorted({*data['former'], *found})
    save(base, data)
    try:
        if data['locks']:
            report(env, *set_locks(project, True))
    except (OSError, ValueError) as exc:
        env.say(
            f'could not update the locks on the worktrees ({printable(exc)}); one without a lock can lose its record '
            'to git worktree prune in the container'
        )
    else:
        if data['locks'] and not data['worktrees']:
            env.say(
                'locks stay after removal; once the project is stopped on every connection: ' + words('unlock', project)
            )
    env.say(
        f'removed {", ".join(printable(p) for p in found)}; a container that runs now keeps it until it is replaced: '
        + printable(shlex.join(['jail', 'stop', str(project), *connection_args()]))
    )
    return 0


def running_container(env, project):
    """The project's container if it runs. An engine that doesn't answer is an error, which env.inspect reads as none; so
    is one that is off or gone, since that says nothing about what it last ran."""
    found = env.running_containers(env.backend(), name=env.names(project)[1])
    return found[0] if found else None


def unlock(env, project, base, args):
    data = read(base)
    unlocked = set_locks(project, False)[1]
    if data['worktrees'] and data['locks']:
        save(base, {**data, 'locks': False})
    report(env, [], unlocked)
    if not unlocked:
        env.say('no worktree has a lock from Jail')
    return 0


def report(env, locked, unlocked):
    for what, items in (('locked', locked), ('unlocked', unlocked)):
        if items:
            env.say(f'{what} {", ".join(printable(w["path"]) for w in items)}')


def describe(project, base, info):
    """For jail status: each recorded worktree, whether the running container has it, and what stops the next start
    from mounting it."""
    try:
        mounts, gone = current(project, base)
    except (OSError, ValueError) as exc:
        return {'worktrees': [], 'problem': str(exc)}
    running = bool(info and info.get('State', {}).get('Running'))
    there = {m.get('Destination') for m in info.get('Mounts') or []} if running else set()
    rows = [{'path': m['path'], 'mounted': m['path'] in there, 'approved': True, 'problem': None} for m in mounts]
    rows += [{'path': p, 'mounted': p in there, 'approved': True, 'problem': why} for p, why in gone.items()]
    former = [p for p in read(base)['former'] if p in there]
    rows += [{'path': p, 'mounted': True, 'approved': False, 'problem': None} for p in former]
    return {'worktrees': rows, 'problem': None}


def row_state(row):
    if not row['approved']:
        return 'mounted, but removed: gone once the container is replaced'
    if row['problem']:
        return ('mounted; ' if row['mounted'] else '') + f'next start skips it: {row["problem"]}'
    return 'mounted' if row['mounted'] else 'approved, mounted from the next start'


def status_lines(found):
    rows = [f'{printable(w["path"])} ({row_state(w)})' for w in found['worktrees']]
    if found['problem']:
        rows.append(printable(found['problem']))
    return [f'{"worktrees" if not n else "":<14} {row}' for n, row in enumerate(rows)]

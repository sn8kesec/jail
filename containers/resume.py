"""jail resume: continue a Claude Code session from this computer, or one from the profile's Jail home, in Jail.

One session is copied per command, after you see what is copied and say yes. It goes to a folder only the host can
reach first; scanning, the question and the profile home all get those bytes. Claude then opens a fork of the copy, so
the session on this computer is never changed and no model is called by Jail.
"""

from __future__ import annotations

import contextlib
import copy
import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
import uuid
from contextvars import ContextVar
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import config
import sessions
import worktrees
from paths import (
    checked_workspace,
    credential,
    data_dir,
    home_credentials,
    overlaps,
    plain,
    printable,
    same_project,
    state_path_symlink,
)
from podman import connection_args
from profiles import (
    hash_profile,
    in_profile,
    link_beside,
    open_dir,
    profile_file,
    remove_empty_dir,
    remove_profile,
    rename_beside,
    write_beside,
    write_managed,
)

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 1
QUIET = 120  # seconds without a write before a session counts as finished
SETTLE = 3  # seconds between the copy and the second read
TRANSCRIPT = 1 << 30  # bytes
SIDE = (1 << 30, 20_000)  # bytes and files of a session's own folder
EXTRA = (200 * 1000 * 1000, 20_000)  # of its scratch files, and of project memory
DEPTH = 32
PROJECTS = '.claude/projects'
EXTRAS = '.jail-imports'
PARTS = ('tool-results', 'subagents')  # of a session's own folder; the rest stays on this computer
SHOWN = 10
# Otherwise Claude replays the prompt it recorded on the host, and may take up the permission mode recorded there.
OPENING = ('--system-prompt-snapshot', 'off', '--permission-mode', 'default')
SECRET_FILES = {'.credentials.json', '.env', '.git-credentials', '.netrc', '.npmrc', '.pypirc'}
EXAMPLES = {'.env.example', '.env.sample', '.env.template'}
KINDS = {
    'private key': rb'-----BEGIN [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----(?:\\[rn]|\s){0,8}[A-Za-z0-9+/=]{0,60}',
    'Anthropic key': rb'sk-ant-[A-Za-z0-9_-]{20,200}',
    'OpenAI key': rb'sk-(?!ant-)(?:[a-z]{2,12}-)?[A-Za-z0-9_-]{20,200}',
    'GitHub token': rb'(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{30,255})',
    'GitLab token': rb'glpat-[A-Za-z0-9_-]{20,100}',
    'AWS access key': rb'(?:AKIA|ASIA)[A-Z0-9]{16}\b',
    'Google API key': rb'AIza[A-Za-z0-9_-]{35}',
    'Slack token': rb'xox[abeoprs]-[A-Za-z0-9-]{10,250}',
    'Stripe key': rb'[sr]k_live_[A-Za-z0-9]{20,200}',
    'npm token': rb'npm_[A-Za-z0-9]{36}',
    'PyPI token': rb'pypi-AgEI[A-Za-z0-9_-]{40,500}',
    'Hugging Face token': rb'hf_[A-Za-z0-9]{30,100}',
    'xAI key': rb'xai-[A-Za-z0-9]{40,200}',
    'JSON web token': rb'eyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,2000}\.[A-Za-z0-9_-]{10,1000}',
}
SECRETS = {kind: re.compile(pattern) for kind, pattern in KINDS.items()}
# What may come right before a token: anything but a letter, digit or _, a JSON escape, or the end of a color code.
BEFORE = re.compile(rb'(?:(?<![A-Za-z0-9_])|\\[bfnrt]|\\u[0-9a-fA-F]{4}|[\[0-9;][mK])\Z')
ANYWHERE = ('private key', 'Anthropic key')  # shapes that nothing else has
OVERLAP = 8192  # bytes; longer than any of these matches


class Declined(Exception):
    pass


class Changed(ValueError):
    pass


# ---- Jail's record of each import --------------------------------------------------------------------------


def store():
    root = data_dir() / 'imports'
    if link := state_path_symlink(root):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    return root


def stage_dir(record):
    return store() / 'staging' / record


def side_dir(record, revision):
    return store() / 'side' / f'{record}-{revision}'


def records():
    """(record, None) for each import, or (None, why not) for a record that can't be read."""
    for path in sorted(store().glob('*.json')):
        try:
            if path.is_symlink():
                raise ValueError('it is a symlink')
            data = json.loads(path.read_text())
            if not valid(data, path.stem):
                raise ValueError('it is not a record this Jail can read')
        except (OSError, ValueError, RecursionError) as exc:
            yield None, f'{path} cannot be used ({printable(exc)})'
        else:
            yield data, None


TEXTS = ('id', 'tool', 'session', 'app', 'project', 'profile', 'home', 'config', 'folder')


def valid(data, name):
    return (
        isinstance(data, dict)
        and data.get('schema') == SCHEMA
        and all(isinstance(data.get(k), str) for k in TEXTS)
        and data['id'] == name
        and re.fullmatch('[0-9a-f]{12}', name) is not None
        and sessions.ID.fullmatch(data['session']) is not None
        and data.get('state') in ('staged', 'publishing', 'published', 'opened')
        and type(data.get('revision')) is int
        and isinstance(data.get('files'), dict)
        and all(isinstance(f, dict) and {'sha256', 'size', 'created'} <= set(f) for f in data['files'].values())
        and all(isinstance(data.get(k), list) for k in ('continuations', 'paths', 'others'))
        and all(
            isinstance(c, dict) and sessions.ID.fullmatch(str(c.get('id'))) and isinstance(c.get('cwd'), str)
            for c in data['continuations']
        )
        and all(k in data and isinstance(data[k], (dict, type(None))) for k in ('plan', 'base', 'side', 'source'))
        and (data['side'] is None or all(isinstance(data['side'].get(k), str) for k in ('source', 'target', 'digest')))
        and (data['plan'] is None or valid_plan(data['plan']))
    )


def valid_plan(plan):
    return (
        all(isinstance(plan.get(k), list) for k in ('files', 'tokens', 'folders'))
        and bool(plan['tokens'])
        and all(isinstance(t, str) for t in (*plan['tokens'], *plan['folders']))
        and isinstance(plan.get('before'), str)
        and 'side' in plan
        and (plan['side'] is None or isinstance(plan['side'], dict))
        and all(isinstance(v, str) for v in (plan['side'] or {}).values())
        and all(
            isinstance(f, dict) and {'path', 'sha256', 'size', 'staged', 'executable', 'action'} <= set(f)
            for f in plan['files']
        )
    )


def save(record):
    write_managed(store() / f'{record["id"]}.json', json.dumps(record) + '\n', 0o600)


@contextlib.contextmanager
def locked():
    """Whether this command has the lock of everything that imports and undoes."""
    root = store()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(root / '.lock', 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            yield True


@contextlib.contextmanager
def importing(report):
    """One import at a time, from its copy to its publishing. What an earlier one left half done is undone first."""
    with locked() as mine:
        if not mine:
            raise ValueError('another jail resume is copying a session; finish it first')
        recover(report)
        yield


def waiting():
    """The records of imports that did not finish: interrupted ones, and one that runs now."""
    return [r for r, _ in records() if r and r['plan'] is not None]


def unfinished(name):
    """Whether the record on disk still needs its staged copy."""
    for path in store().glob(f'{name}.json'):
        with contextlib.suppress(OSError, ValueError, RecursionError):
            data = json.loads(path.read_text())
            return not isinstance(data, dict) or data.get('plan') is not None
        return True
    return False


def recover(report):
    """Undo what an interrupted import left: files in a home, its staged copy, and copies that no record names."""
    kept, known, busy = set(), True, set()
    for record, problem in list(records()):  # it removes some
        if problem:
            report(problem)
            known = False
            continue
        if record['plan'] is not None:
            report(f'undoing the interrupted import of session {record["session"]}')
            if not undo(record, report, again=True):
                busy.add(record['id'])
        for side in (record['side'], (record['plan'] or {}).get('side')):
            if side and side.get('source'):
                kept.add(Path(side['source']))
    if known:  # an unreadable record may name one
        for folder in (store() / 'staging').glob('*'):
            if folder.name not in busy:
                shutil.rmtree(folder, ignore_errors=True)
        for folder in (store() / 'side').glob('*'):
            if folder not in kept:
                shutil.rmtree(folder, ignore_errors=True)


def hidden(token, number, kind):
    """The name of a file that Jail keeps beside a published one for a moment. Only the host knows the token, so no
    agent can take the name first."""
    return '.jail-' + hashlib.sha256(f'{token}\0{number}\0{kind}'.encode()).hexdigest()[:32]


def beside(rel, name):
    return str(Path(rel).parent / name)


def undo(record, report, again=False):
    """Back to what was there before this import: each file it created goes, and each it replaced comes back, unless
    an agent changed it since. The record, the backups and the side files go only once all of that is done; until then
    the next command tries again. Returns whether it is done."""
    plan, home, stage, problems = record['plan'], Path(record['home']), stage_dir(record['id']), []
    side = plan['side']
    try:
        if again:  # names an agent may have seen are not used twice
            plan['tokens'].append(uuid.uuid4().hex)
            save(record)
        for number, item in enumerate(plan['files']):
            if item['action'] not in ('create', 'replace'):
                continue
            try:
                put_back(record, number, item, report)
            except (OSError, ValueError) as exc:
                problems.append(f'{printable(item["path"])}: {printable(exc)}')
        if not problems:
            for rel in sorted(plan['folders'], key=len, reverse=True):
                remove_empty_dir(home, rel)
            put = {**record, 'plan': None, 'state': plan['before']}
            if record['files']:
                save(put)
            else:
                (store() / f'{record["id"]}.json').unlink(missing_ok=True)
            record.update(put)
    except (OSError, ValueError) as exc:
        problems.append(printable(exc))
    if problems:
        report(f'the import of session {record["session"]} could not be undone in {home}:')
        for problem in problems[:SHOWN]:
            report(f'  {problem}')
        report('its record and backups stay, and the next jail resume that copies or opens a session tries again')
        return False
    if side and side.get('source') and side['source'] != (record['side'] or {}).get('source'):
        shutil.rmtree(side['source'], ignore_errors=True)
    shutil.rmtree(stage, ignore_errors=True)
    return True


def put_back(record, number, item, report):
    """One file. Doing this again after an interruption changes nothing more."""
    home, rel, tokens = Path(record['home']), item['path'], record['plan']['tokens']
    old = record['files'].get(rel)
    jails = {item['sha256']: item['size'], **({old['sha256']: old['size']} if old else {})}
    for token in tokens:
        for kind in ('temp', 'undo-temp'):
            remove_profile(home, beside(rel, hidden(token, number, kind)))
        for kind in ('aside', 'undo-aside'):
            settle(home, rel, hidden(token, number, kind), jails, report)
    if hash_profile(home, rel, {item['size']}) != item['sha256']:
        return  # never written, or an agent's by now
    aside = hidden(tokens[-1], number, 'undo-aside')
    if item['action'] == 'create':
        rename_beside(home, rel, aside)
        if hash_profile(home, beside(rel, aside), {item['size']}) == item['sha256']:
            remove_profile(home, beside(rel, aside))
        else:
            settle(home, rel, aside, jails, report)
    elif old:
        temp = hidden(tokens[-1], number, 'undo-temp')
        with open(stage_dir(record['id']) / 'old' / str(number), 'rb') as stream:
            swap(home, item, old, stream, item, temp, aside, report, undoing=True)


def swap(home, item, new, stream, expected, temp, aside, report, undoing=False):
    """Put a file in the place of Jail's own, unchanged one. The name is never renamed over: what is there moves aside
    first, and goes back if it is not what Jail wrote."""
    rel, mode = item['path'], 0o700 if item['executable'] else 0o600
    jails = {f['sha256']: f['size'] for f in (new, expected)}
    write_beside(home, rel, temp, stream, new['sha256'], mode)
    try:
        rename_beside(home, rel, aside)
        if hash_profile(home, beside(rel, aside), {expected['size']}) != expected['sha256']:
            settle(home, rel, aside, jails, report)
            if undoing:
                return  # an agent's by now, so it stays
            raise ValueError(f'{printable(rel)} changed in the profile home during the import')
        try:
            link_beside(home, rel, temp)
        except FileExistsError:
            remove_profile(home, beside(rel, aside))  # Jail's own; the newer file is the agent's
            if undoing:
                return
            raise ValueError(f'{printable(rel)} was written in the profile home during the import') from None
        remove_profile(home, beside(rel, aside))
    finally:
        remove_profile(home, beside(rel, temp))


def settle(home, rel, aside, jails, report):
    """Give what was moved aside its name back. When the name is taken by now, Jail's own file goes and an agent's
    stays where it is."""
    there = in_profile(home, beside(rel, aside))
    if there is None:
        return
    if in_profile(home, rel) is None:
        try:
            return link_beside(home, rel, aside)
        except FileExistsError:
            pass
    now = in_profile(home, rel)
    same = now is not None and (now.st_dev, now.st_ino) == (there.st_dev, there.st_ino)  # it got only its name back
    if same or hash_profile(home, beside(rel, aside), set(jails.values())) in jails:
        remove_profile(home, beside(rel, aside))
    else:
        report(
            f'an agent wrote {printable(rel)} again while Jail had it aside, so both were left in {home}; the earlier '
            f'one is {printable(beside(rel, aside))}'
        )


def find_record(session, project, home):
    for record, _ in records():
        if (
            record
            and record['session'] == session
            and record['home'] == str(home)
            and same_project(record['project'], project)
        ):
            return record
    return None


def new_record(session, project, profile, home):
    return {
        'schema': SCHEMA,
        'id': uuid.uuid4().hex[:12],
        'tool': session.tool,
        'session': session.id,
        'app': session.app,
        'project': str(project),
        'profile': profile,
        'home': str(home),
        'config': str(sessions.claude_config()),
        'folder': session.folder,
        'state': 'staged',
        'revision': 0,
        'base': None,
        'source': None,
        'side': None,
        'files': {},
        'continuations': [],
        'paths': [],
        'others': [],
        'plan': None,
    }


# ---- the read-only mount of a session's own files --------------------------------------------------------------


# The import this command prepares the container for: nobody else's unfinished one is mounted.
_OWNER = ContextVar('owner', default=None)


def mounts(project, home, trees):
    """(what the project's container mounts read-only, why some of it is not): the files that imported transcripts
    name by their path on this computer. The copies are Jail's own, which no agent can change."""
    found, problems = {}, []
    for record, problem in records():
        if problem:
            problems.append(f'{problem}; its files are not mounted')
            continue
        if record['home'] != str(home) or not same_project(record['project'], project):
            continue
        try:
            side = record['plan']['side'] if record['plan'] and record['id'] == _OWNER.get() else record['side']
            if not side:
                continue
            side = {k: side[k] for k in ('source', 'target')}
            if Path(side['source']).parent != store() / 'side' or not stat.S_ISDIR(os.lstat(side['source']).st_mode):
                raise ValueError('its copy is gone')
            if blocked := refused_target(side['target'], project, [t['path'] for t in trees]):
                raise ValueError(blocked)
        except (OSError, ValueError) as exc:
            problems.append(f'the files of imported session {record["session"]} are not mounted: {printable(exc)}')
        else:
            found[side['target']] = side
    return list(found.values()), problems


def refused_target(target, project, others):
    """Why a container can't show a folder at this path, or None."""
    from launcher import project_target

    if not project_target(target) or any(x in target for x in (',', '\n', '\r')):
        return f'{target} is a path the container uses itself'
    for other in map(Path, (project, *others)):
        spelled = Path(target).is_relative_to(other) or other.is_relative_to(target)
        if spelled or overlaps(target, other):
            return f'{target} overlaps {other}, which is mounted'
    return None


def mount_words(sides):
    from paths import mount

    return [w for s in sides for w in mount(s['source'], s['target'], True, resolve_source=False)]


# ---- copying -----------------------------------------------------------------------------------------------


def read(fd, out):
    """(SHA-256, size) of an open file, copied to out when there is one."""
    digest, size = hashlib.sha256(), 0
    while chunk := os.pread(fd, 1 << 20, size):
        digest.update(chunk)
        size += len(chunk)
        if out is not None:
            out.write(chunk)
        if size > TRANSCRIPT:
            raise ValueError(f'a file of the session is larger than {TRANSCRIPT >> 30} GiB')
    return digest.hexdigest(), size


def new_file(path):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb')


def secret_file(name):
    name = name.lower()
    return name in SECRET_FILES or (name.startswith('.env.') and name not in EXAMPLES)


class Over(Exception):
    pass


def gather(fd, out, limits):
    """({path: (SHA-256, size, executable)}, {path: why it was left out}) of a folder, copied to out when there is one.
    Only regular files are: a link could lead anywhere, and a clone or worktree has a Git folder elsewhere."""
    found, left, total = {}, {}, [0]
    known = {(st.st_dev, st.st_ino) for st in (k.stat() for k in home_credentials())}  # hard links to them too

    def walk(folder, rel, depth):
        names = os.listdir(folder)
        if '.git' in names:
            left[rel] = 'Git checkout'
            return
        for name in sorted(names):
            path = os.path.join(rel, name)
            try:
                info = os.stat(name, dir_fd=folder, follow_symlinks=False)
            except FileNotFoundError:
                raise Changed(f'{path} went away') from None
            is_dir = stat.S_ISDIR(info.st_mode)
            named = credential(Path('/') / path, is_dir) or (not is_dir and secret_file(name))
            if named or (info.st_dev, info.st_ino) in known:
                left[path] = 'credential'
            elif is_dir:
                if depth >= DEPTH:
                    raise Over
                inner = open_dir(folder, name)
                try:
                    walk(inner, path, depth + 1)
                finally:
                    os.close(inner)
            elif not stat.S_ISREG(info.st_mode):
                left[path] = 'link' if stat.S_ISLNK(info.st_mode) else 'special file'
            else:
                opened = sessions.regular(name, folder)
                if not opened:
                    left[path] = 'unreadable'
                    continue
                try:
                    total[0] += opened[1].st_size
                    if total[0] > limits[0] or len(found) >= limits[1]:
                        raise Over
                    with new_file(Path(out) / path) if out is not None else contextlib.nullcontext() as stream:
                        found[path] = (*read(opened[0], stream), bool(info.st_mode & 0o100))
                finally:
                    os.close(opened[0])

    walk(fd, '', 0)
    return found, left


def read_folder(path, out, limits):
    """gather for a folder on this computer, or nothing when it isn't there. No symlink is followed to it."""
    try:
        fd = open_dir(path.anchor, path.relative_to(path.anchor))
    except (OSError, ValueError):
        return {}, {'': 'a link or a file is on the way to it'} if os.path.lexists(path) else {}
    try:
        if os.fstat(fd).st_uid != os.getuid():  # /tmp is everyone's
            return {}, {'': 'owned by another user'}
        return gather(fd, out, limits)
    finally:
        os.close(fd)


def read_all(session, places, out):
    """One whole read of everything that is copied, in {kind: ...}. A kind over its limit is None."""
    result = {}
    folder = open_dir(sessions.claude_config().resolve() / 'projects', session.folder)
    try:
        opened = sessions.regular(f'{session.id}.jsonl', folder)
        if not opened:
            raise ValueError(f'session {session.id} is gone, or its transcript is not a regular file')
        try:
            with new_file(out / 'transcript') if out else contextlib.nullcontext() as stream:
                result['transcript'] = read(opened[0], stream)
        finally:
            os.close(opened[0])
    finally:
        os.close(folder)
    for kind, (path, limits) in places.items():
        try:
            result[kind] = read_folder(path, out / kind if out else None, limits)
        except Over:
            if kind.startswith('session/'):
                raise ValueError(f'{path} has more files or bytes than Jail copies') from None
            result[kind] = None
    return result


def cut(path):
    """Drop a last row that was not written to its end. Returns (SHA-256, size)."""
    with open(path, 'r+b') as stream:
        size = stream.seek(0, os.SEEK_END)
        while size:
            start = max(0, size - (1 << 20))
            stream.seek(start)
            last = stream.read(size - start).rfind(b'\n')
            size = start + last + 1 if last >= 0 else start
            if last >= 0:
                break
        stream.truncate(size)
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest(), size


def stage(session, project, record, args, settle=None):
    """Copy the session to a host-only folder, or only read it for a dry run; twice alike. Returns what is there."""
    history = sessions.claude_config().resolve() / 'projects'
    places = {f'session/{p}': (history / session.folder / session.id / p, SIDE) for p in PARTS}
    if not args.no_scratch:
        places['scratch'] = (sessions.scratch_folder(session.folder, session.id), EXTRA)
    if args.memory:
        folders = [history / f / 'memory' for f in (session.folder, sessions.folder_name(project))]
        places['memory'] = (next((f for f in folders if f.is_dir()), folders[0]), EXTRA)
    out = None if args.dry_run else stage_dir(record['id'])
    if out:
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True, mode=0o700)
    folder = open_dir(history, session.folder)
    try:
        info = os.stat(f'{session.id}.jsonl', dir_fd=folder, follow_symlinks=False)  # it was listed a while ago
    except FileNotFoundError:
        raise ValueError(f'session {session.id} is gone') from None
    finally:
        os.close(folder)
    if not args.force:
        refuse_recent(info.st_mtime, places)
    try:
        first = read_all(session, places, out)
        time.sleep(SETTLE if settle is None else settle)
        same = read_all(session, places, None) == first
    except Changed:
        same = False
    if not same:
        raise ValueError(
            'the session is still being written, so Jail did not copy it. Close it and run the command again'
            + (' (or leave its scratch files out with --no-scratch)' if not args.no_scratch else '')
        )
    sha256, size = cut(out / 'transcript') if out else first['transcript']
    files = [{'kind': 'transcript', 'rel': '', 'sha256': sha256, 'size': size, 'executable': False}]
    left, over = [], []
    for kind in places:
        if first[kind] is None:
            over.append(kind)
            if out:
                shutil.rmtree(out / kind, ignore_errors=True)
            continue
        for rel, (sha, bytes_, executable) in sorted(first[kind][0].items()):
            files.append({'kind': kind, 'rel': rel, 'sha256': sha, 'size': bytes_, 'executable': executable})
        left += [(os.path.join(kind, rel), why) for rel, why in first[kind][1].items()]
    return SimpleNamespace(
        out=out, files=files, left=left, over=over, places={k: str(p) for k, (p, _) in places.items()},
        source={'sha256': first['transcript'][0], 'size': info.st_size, 'modified': info.st_mtime},
    )  # fmt: skip


def refuse_recent(newest, places):
    for kind, (path, _) in places.items():
        if kind.startswith('session/') and path.is_dir():
            newest = max([newest, *(p.lstat().st_mtime for p in path.glob('*'))])
    ago = int(time.time() - newest)
    if ago < QUIET:
        raise ValueError(
            f'the session was written {max(ago, 0)} seconds ago, so it may still be open. Close it and wait '
            f'{QUIET // 60} minutes, or pass --force'
        )


def tokens(data):
    """(kind, start, text) of each known shape. A shape that starts in the middle of a word is none, and a token can
    start inside such a word."""
    for kind, pattern in SECRETS.items():
        at = 0
        while match := pattern.search(data, at):
            start = match.start()
            if kind in ANYWHERE or BEFORE.search(data[max(0, start - 8) : start]):
                yield kind, start, match[0]
                at = match.end()
            else:
                at = start + 1


def secrets(streams):
    """{kind: how many different ones}. The values are never kept or shown."""
    found = {}
    for opened in streams:
        with opened as stream:
            data, last, skip = b'', False, 0
            while not last:
                chunk = stream.read(1 << 20)
                last = not chunk
                data += chunk
                done = len(data) if last else max(0, len(data) - OVERLAP)
                for kind, start, text in tokens(data):
                    if skip <= start < done:  # a later one may go on in the next read
                        found.setdefault(kind, set()).add(hashlib.sha256(text).digest())
                skip = min(8, done)  # bytes before the next token
                data = data[done - skip :]
    return {kind: len(values) for kind, values in sorted(found.items())}


# ---- publishing --------------------------------------------------------------------------------------------


def destination(item, record, revision, folder):
    """Where a staged file goes in the profile home. A later import has its own extras folder: an agent may have
    changed the first one's files."""
    if item['kind'] == 'transcript':
        return f'{PROJECTS}/{folder}/{record["session"]}.jsonl'
    if item['kind'].startswith('session/'):
        return f'{PROJECTS}/{folder}/{record["session"]}/{item["kind"].removeprefix("session/")}/{item["rel"]}'
    return f'{EXTRAS}/{extras_name(record["id"], revision)}/{item["kind"]}/{item["rel"]}'


def extras_name(record, revision):
    return record if revision == 1 else f'{record}-{revision}'


def decide(home, item, owned):
    """What publishing does with one file. Only a file that Jail created and that nobody changed since is replaced."""
    mine = owned.get(item['path'])
    now = hash_profile(home, item['path'], {item['size'], *([mine['size']] if mine else [])})
    if now is None:
        return 'create'
    if now == item['sha256']:
        return 'keep'
    if mine and mine['created'] and now == mine['sha256']:
        return 'replace'
    raise ValueError(
        f'the profile home already has another {printable(item["path"])}'
        + (', changed since Jail wrote it' if mine else '')
        + '; Jail replaces nothing it did not write. Move it away in the container, or reopen the continuation'
    )


def publish(record, report):
    """Copy the staged files into the home. What will be done is recorded first, so a failed or
    interrupted run can be undone."""
    home, plan, stage, token = (
        Path(record['home']),
        record['plan'],
        stage_dir(record['id']),
        record['plan']['tokens'][-1],
    )
    for number, item in enumerate(plan['files']):
        action = decide(home, item, record['files'])
        if action == 'replace':
            with profile_file(home, item['path']) as found, new_file(stage / 'old' / str(number)) as old:
                shutil.copyfileobj(found[0], old)
        item['action'] = action
    parents = {str(q) for item in plan['files'] for q in Path(item['path']).parents if str(q) != '.'}
    plan['folders'] = sorted(q for q in parents if not in_profile(home, q))
    record['state'] = 'publishing'
    save(record)
    for number, item in enumerate(plan['files']):
        if item['action'] == 'keep':
            continue
        if decide(home, item, record['files']) != item['action']:  # an agent may have written it meanwhile
            raise ValueError(f'{printable(item["path"])} changed in the profile home during the import')
        temp, rel = hidden(token, number, 'temp'), item['path']
        with open(item['staged'], 'rb') as stream:
            if item['action'] == 'replace':
                aside = hidden(token, number, 'aside')
                swap(home, item, item, stream, record['files'][rel], temp, aside, report)
                continue
            write_beside(home, rel, temp, stream, item['sha256'], 0o700 if item['executable'] else 0o600)
            try:
                link_beside(home, rel, temp)
            except FileExistsError:
                raise ValueError(f'{printable(rel)} was written in the profile home during the import') from None
    done = copy.deepcopy(record)
    for item in plan['files']:
        owned = record['files'].get(item['path'], {}).get('created', False)
        created = item['action'] != 'keep' or owned
        done['files'][item['path']] = {'sha256': item['sha256'], 'size': item['size'], 'created': created}
    done.update({k: plan[k] for k in ('base', 'source', 'side', 'revision', 'paths', 'others')})
    done['continuations'].append(plan['continuation'])
    done['plan'], done['state'] = None, 'published'
    save(done)
    record.update(done)  # from here on there is nothing to undo


def written(home, continuation):
    """Whether Claude has written this continuation."""
    rel = f'{PROJECTS}/{sessions.folder_name(continuation["cwd"])}/{continuation["id"]}.jsonl'
    try:
        with profile_file(home, rel) as found:
            return found is not None
    except ValueError:
        return False


# ---- the note ----------------------------------------------------------------------------------------------


def quoted(path):
    if not str(path).isprintable():
        raise ValueError(f'the path {printable(path)} has control characters, which a note to the agent must not hold')
    return json.dumps(str(path), ensure_ascii=False)


def note(record, trees):
    """What the agent is told at every launch. Every word is Jail's, but for quoted paths; nothing comes from the
    transcript."""
    lines = [
        f'This conversation moved from {record["app"]} on this user\'s computer into Jail, a container.',
        'Paths earlier in the conversation are those of that computer.',
    ]
    for host, here in record['paths']:
        lines.append(f'The path {quoted(host)} is now {quoted(here)}.')
    for tree in trees:
        lines.append(f'This Git worktree is mounted: {quoted(tree["path"])}.')
    mounted = {t['path'] for t in trees}
    for path in record['others']:
        if path not in mounted:
            lines.append(f'This Git worktree is not here: {quoted(path)}. Its record in Git must stay.')
    lines += [
        'Tools, MCP servers, sign-ins and background tasks of that computer are not here. Check that a command exists '
        'before relying on it, and that a file exists before saying what it holds.',
        'Never run git worktree prune or repair here: worktrees that are not mounted look deleted.',
        'Make new worktrees in a folder inside the project, such as .claude/worktrees. /tmp is memory and is lost.',
    ]
    return '\n'.join(lines)


# ---- choosing a session --------------------------------------------------------------------------------------


def home_of(env, project, state, profile):
    """The home the project's next container has on this profile."""
    import github_broker

    binding = github_broker.check_app(project, config.github_app(profile))
    return Path(env.expected_home(state, env.names(project)[0], profile, binding)['home'])


def main_worktree(named):
    """The project a folder stands for: the main worktree when it is a linked one."""
    try:
        with worktrees.real_folder(named) as folder:
            text = worktrees.line(folder, '.git')
    except (OSError, ValueError):
        return named
    if not text or not text.startswith('gitdir: '):
        return named
    admin = worktrees.based(named, text.removeprefix('gitdir: '))
    if admin.parent.name != 'worktrees' or admin.parent.parent.name != '.git':
        raise ValueError(worktrees.linked_project(named) or f'{named} has its Git folder elsewhere')
    main = admin.parent.parent.parent
    worktrees.linked(main, named)
    return main


def linked_folders(project):
    """The project's worktrees outside its folder, as Git records them."""
    try:
        found = worktrees.recorded_by_git(project)
    except (OSError, ValueError):
        return []
    # Agents can write these records, and a path with control characters could not be shown or named.
    return [w for w in found if not w['path'].is_relative_to(project) and str(w['path']).isprintable()]


def root_of(session, project, trees):
    """The project or worktree folder a session on this computer ran in, or None."""
    for root in (project, *(w['path'] for w in trees)):
        if session.cwd:
            cwd = Path(session.cwd)
            if '..' in cwd.parts or not cwd.is_relative_to(root):
                continue
        elif session.folder != sessions.folder_name(root):
            continue
        if root != project:
            try:
                worktrees.linked(project, root)
            except (OSError, ValueError):
                continue
        return root
    return None


def listing(env, project, home, args):
    """What there is to resume, newest first: sessions on this computer, their continuations in Jail, and sessions of
    the profile's Jail home."""
    trees, opened, rows, ours = linked_folders(project), env.opened_at(project), [], set()
    by_session = {}
    for record, problem in records():
        if problem:
            env.say(problem)
        elif record['home'] == str(home):
            ours |= {record['session'], *(c['id'] for c in record['continuations'])}
            if same_project(record['project'], project):
                by_session[record['session']] = record
    for session in sessions.host_sessions():
        root = root_of(session, project, trees)
        if root is None and not args.all and not named_by(args.session, session):
            continue
        record = by_session.pop(session.id, None)
        rows.append({'kind': 'host', 'session': session, 'root': root, 'record': record})
        rows += continuations(record, home, session.title)
    for record in by_session.values():  # the session on this computer is gone; what is in Jail is not
        rows += continuations(record, home, '')
    for session in sessions.home_sessions(home):
        cwd = Path(session.cwd) if session.cwd else None
        here = cwd and '..' not in cwd.parts and (cwd.is_relative_to(opened) or root_of(session, project, trees))
        if session.id not in ours and here and sessions.folder_name(session.cwd) == session.folder:
            rows.append({'kind': 'home', 'session': session, 'root': None, 'record': None})
    return sorted(rows, key=lambda r: r['session'].modified, reverse=True)


def continuations(record, home, title):
    rows = []
    for item in (record or {}).get('continuations', ()):
        if written(home, item):
            session = sessions.Session(
                'claude', item['id'], sessions.folder_name(item['cwd']), 'home', title, record['app'], item['cwd'],
                modified=item['time'],
            )  # fmt: skip
            rows.append({'kind': 'continuation', 'session': session, 'root': None, 'record': record, 'item': item})
    return rows


def named_by(selector, session, titled=True):
    return bool(selector) and (
        (len(selector) >= 4 and session.id.startswith(selector.lower()))
        or (titled and session.title != '' and session.title.strip().casefold() == selector.strip().casefold())
    )


def select(rows, selector):
    """The one row an ID, the start of one, or a title names. A title names a session, never its continuations."""
    found = [r for r in rows if named_by(selector, r['session'], r['kind'] != 'continuation')]
    if len(found) > 1:
        found = [r for r in found if r['kind'] != 'host' or r['root'] is not None] or found  # those of this project
    if len({r['session'].id for r in found}) == 1:  # a copy you made by hand in the Jail home has the same ID
        return next((r for r in found if r['kind'] == 'host'), found[0])
    if len(found) > 1:
        names = ', '.join(r['session'].id for r in found)
        raise ValueError(f'{printable(selector)} names several sessions: {names}')
    raise ValueError(
        f'no Claude session {printable(selector)} in {sessions.claude_config()} or in this profile\'s Jail home. Jail '
        'reads local Claude Code sessions only: chats, cloud tasks and other tools are not there. If the session ran '
        'through another tool, a handoff brief (--into, not in this version) will be the way'
    )


def shown(row):
    session = row['session']
    when = moment(session.modified)
    where = {'host': session.app, 'home': 'in Jail', 'continuation': 'continued in Jail'}[row['kind']]
    size = f'{session.size / 1e6:.1f} MB' if session.size else ''
    title = printable(session.title)[: sessions.TITLE] or '(no title)'
    parts = [session.id[:8], when, where, printable(session.cwd), printable(session.branch), size]
    return f'{title}\n      {"  ".join(p for p in parts if p)}'


def moment(seconds):
    """A time for a listing. An agent can give a file in its home any time, years out of range included."""
    try:
        return datetime.fromtimestamp(seconds).strftime('%Y-%m-%d %H:%M') if seconds else 'unknown'
    except (ValueError, OverflowError, OSError):
        return 'unknown'


def as_json(row):
    session = row['session']
    return {
        'kind': row['kind'], 'tool': session.tool, 'id': session.id, 'title': printable(session.title),
        'app': session.app, 'directory': printable(session.cwd), 'branch': printable(session.branch),
        'version': printable(session.version), 'account': None, 'size': session.size, 'modified': session.modified,
        'continues': row['record']['session'] if row['kind'] == 'continuation' else None,
    }  # fmt: skip


def answer(question):
    import cli

    cli.drop_typed()
    print(question, end=' ', file=sys.stderr, flush=True)
    return input().strip()


def ask(question):
    return answer(f'{question} [y/N]').lower() in ('y', 'yes')


def pick(rows, question):
    if not rows:
        raise ValueError('no session to resume here; jail resume --all --list shows those of other folders')
    if not sys.stdin.isatty():
        raise ValueError('name a session: jail resume SESSION (jail resume --list shows them)')
    for number, row in enumerate(rows, 1):
        print(f'{number:3}) {shown(row)}', file=sys.stderr)
    reply = answer(question)
    if not (reply.isascii() and reply.isdigit() and len(reply) < 6 and 1 <= int(reply) <= len(rows)):
        raise Declined
    return rows[int(reply) - 1]


# ---- jail resume ---------------------------------------------------------------------------------------------


def words(*more, project=None, profile=None):
    """A jail resume command that works from any folder."""
    named = [*(['--project', str(project)] if project else []), *(['--profile', profile] if profile else [])]
    return shlex.join(['jail', 'resume', *map(str, more), *named, *connection_args()])


def refuse_unsupported(args):
    if args.into:
        raise ValueError('--into (a handoff brief for another tool) is not in this version')
    if args.tool == 'codex':
        raise ValueError('jail resume opens Claude sessions only in this version; Codex sessions come later')
    if args.session and re.match(r'(https?|t3\w*)://', args.session, re.IGNORECASE):
        raise ValueError('links to T3 threads come in a later version; name the Claude session: jail resume --list')
    if args.worktree and args.no_worktrees:
        raise ValueError('choose --worktree or --no-worktrees, not both')


def command(args):
    import jail_env as env

    refuse_unsupported(args)
    named = plain(args.project)
    if not named.is_dir():
        raise ValueError('Select an existing directory')
    env.validate_state_root()
    project, state = main_worktree(named), Path(env.DEFAULT_STATE)
    profile = env.next_profile(project, state, args.profile)
    home = home_of(env, project, state, profile)
    reading = args.list or args.json or args.dry_run
    if waiting():
        with contextlib.nullcontext(False) if reading else locked() as mine:
            if mine:
                recover(env.say)
    for record in waiting() if reading else ():
        env.say(
            f'an interrupted import of session {record["session"]} is waiting; the next jail resume that copies or '
            'opens a session undoes it'
        )
    rows = listing(env, project, home, args)
    if args.list or args.json:
        if args.json:
            print(json.dumps([as_json(r) for r in rows], indent=2))
        else:
            print('\n'.join(f'    {shown(r)}' for r in rows) or 'no session to resume here')
        return 0
    target = SimpleNamespace(env=env, project=project, named=named, state=state, profile=profile, home=home, args=args)
    try:
        row = select(rows, args.session) if args.session else pick(rows, 'Resume which one?')
        if row['kind'] == 'home':
            return open_session(target, row['session'].cwd, ('--resume', row['session'].id))
        if row['kind'] == 'host' and not args.again:
            row = continued(row, home, args) or row
        if row['kind'] == 'continuation':
            if args.again:
                raise ValueError(f'--again is for the session it came from: {row["record"]["session"]}')
            return reopen(target, row['record'], row['item'])
        return bring(target, row)
    except (Declined, EOFError):
        env.say('nothing was copied or started')
        return 1


def advanced(record, session):
    source = record['source'] or {}
    return source.get('size') != session.size or source.get('modified') != session.modified


def continued(row, home, args):
    """The continuation to reopen in place of a session that was imported before, or None for a new one."""
    record = row['record']
    found = continuations(record, home, row['session'].title)
    if not record or args.dry_run:
        return None
    moved = advanced(record, row['session'])
    if not found:
        # A launch that failed after the files were published: its continuation is still to be written.
        waiting = record['continuations'][-1:] if record['state'] in ('published', 'opened') and not moved else []
        return {**row, 'kind': 'continuation', 'item': waiting[0]} if waiting else None
    if len(found) == 1 and not moved:
        return found[0]
    if args.yes or not sys.stdin.isatty():
        if len(found) > 1:
            names = ', '.join(r['session'].id for r in found)
            raise ValueError(f'this session continues in Jail more than once: name one of {names}, or pass --again')
        raise ValueError(
            'the session on this computer went on since it was copied. To reopen its continuation, name it: '
            f'{found[0]["session"].id}. For a new one, pass --again'
        )
    if moved:
        print('The session on this computer went on since it was copied.', file=sys.stderr)
    choice = pick([*found, row], 'Reopen which one? The last is a new continuation.')
    return None if choice is row else choice


def in_project(target, cwd):
    """The folder on this computer a container folder shows, as a path, when the container has it."""
    trees = worktrees.current(target.project, target.state / target.env.names(target.project)[0])[0]
    opened = target.env.opened_at(target.project)
    if Path(cwd).is_relative_to(opened):
        return target.project / Path(cwd).relative_to(opened)
    if any(Path(cwd).is_relative_to(t['path']) for t in trees):
        return Path(cwd)
    return None


def open_session(target, cwd, options, restart=None):
    """Open Claude through the same function as jail claude -i."""
    cwd = os.path.normpath(cwd)
    here = in_project(target, cwd)
    if here is None:
        add = shlex.join(['jail', 'worktree', 'add', cwd, '--project', str(target.project), *connection_args()])
        raise ValueError(f'{printable(cwd)} is not mounted in this project; if it is a worktree, run: {add}')
    if not here.is_dir():
        raise ValueError(f'{printable(here)} is gone, and Claude finds the session only in that folder')
    if target.args.dry_run:
        target.env.say(f'would open {options[1]} in {printable(cwd)}')
        return 0
    project, identity = checked_workspace(target.project)
    return target.env.run(
        'claude',
        project,
        target.state,
        interactive=True,
        arguments=(*options, *OPENING),
        profile=target.profile,
        restart=target.args.restart if restart is None else restart,
        project_identity=identity,
        cwd=cwd,
    )


def reopen(target, record, item, restart=None):
    """Open a continuation, or fork it from the base when Claude has not written it yet."""
    trees = worktrees.current(target.project, target.state / target.env.names(target.project)[0])[0]
    told = ('--append-system-prompt', note(record, trees))
    home = Path(record['home'])
    if written(home, item):
        options = ('--resume', item['id'], *told)
    else:
        base = record['base']
        if hash_profile(home, base['path'], {base['size']}) != base['sha256']:
            raise ValueError(
                f'the copy of session {record["session"]} in the profile home was changed; Jail opens no changed copy'
            )
        options = ('--resume', record['session'], '--fork-session', '--session-id', item['id'], *told)
    code = open_session(target, item['cwd'], options, restart)
    if not target.args.dry_run and record['state'] != 'opened' and written(home, item):
        mark_opened(record['id'])
    return code


def mark_opened(name):
    """Best effort: whether a continuation was opened is seen from its file."""
    with open(store() / '.lock', 'a') as lock, contextlib.suppress(BlockingIOError):
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for record, _ in records():
            if record and record['id'] == name and record['state'] == 'published':
                record['state'] = 'opened'
                save(record)


def next_image(target):
    """(the image the project's next container runs, its Claude Code version), each None when that is not known without
    starting or saving something."""
    import images

    env, project = target.env, target.project
    tag = env.names(project)[0]
    saved = images.read(target.state / tag)
    if saved is None and not env.started_before(target.state, tag):
        kind = images.configured(project, target.profile)
    else:
        kind = saved['target'] if saved else 'env'
    if kind != 'env':  # its CLIs are those of the checkout it was built from
        return (saved['image'] if saved else None), None
    forced = not env.installed(env.ROOT) and os.environ.get('JAIL_ENV_IMAGE')
    return env.controller_image(), None if forced else locked_version()


def locked_version():
    try:
        locked = json.loads((ROOT / 'containers/cli/package.json').read_text())['dependencies']
        return locked['@anthropic-ai/claude-code']
    except (OSError, ValueError, KeyError, TypeError):
        return None


def refuse_newer(version, image):
    mine, theirs = sessions.number(image), sessions.number(version)
    if mine and theirs and theirs > mine:
        raise ValueError(
            f'the session was written by Claude Code {version}, and the image has {image}, which may not read it. Run '
            'jail update; when it brings no newer Claude Code, wait for a Jail release that does'
        )


def refuse_live(session):
    for found, pid, _, record in sessions.live(sessions.claude_config().resolve()):
        if found == session.id:
            raise ValueError(
                f'the session is open in process {pid}; close it first. If that process is not Claude, its record is '
                f'left over: remove {printable(record)}'
            )


def bring(target, row):
    """Import a session from this computer, and open it."""
    env, args, session = target.env, target.args, row['session']
    if row['root'] is None:
        raise ValueError(
            f'session {session.id} ran in {printable(session.cwd) or "an unknown folder"}, which is not part of '
            f'{target.project}. Open the project it belongs to: '
            + words(session.id, project=printable(session.cwd) or 'DIR')
        )
    if args.yes and target.named != target.project:
        raise ValueError(
            f'{target.named} is a worktree of {target.project}, and --yes mounts only what you name: '
            + words(session.id, project=target.project)
        )
    if not args.yes and not args.dry_run and not sys.stdin.isatty():
        raise ValueError('run jail resume SESSION --yes to accept the plan without a terminal')
    refuse_live(session)
    with env.engine_operation():
        record = take(target, row)
        # The container was prepared a moment ago; another --restart would stop what started since.
        return 0 if record is None else reopen(target, record, record['continuations'][-1], restart=False)


def take(target, row):
    """The record of the published import, or None after a dry run, which writes nothing and takes no lock."""
    env, args, session = target.env, target.args, row['session']
    record = find_record(session.id, target.project, target.home)
    if args.dry_run:
        record = record or new_record(session, target.project, target.profile, target.home)
        review(target, row, record)
        return None
    with importing(env.say):
        record = find_record(session.id, target.project, target.home)
        record = record or new_record(session, target.project, target.profile, target.home)
        if record['plan']:
            raise ValueError('an earlier import of this session is not undone yet, for the reason above')
        try:
            staged, trees, plan = review(target, row, record)
            accept(target, session, record, staged, trees, plan)
            if root_of(session, target.project, linked_folders(target.project)) != row['root']:
                raise ValueError('The session no longer belongs to the selected project or worktree')
            prepare(target, record, staged, plan, trees)
        finally:
            if not unfinished(record['id']):
                shutil.rmtree(stage_dir(record['id']), ignore_errors=True)
    return record


def review(target, row, record):
    """Read everything and show the plan."""
    session = row['session']
    if root_of(session, target.project, linked_folders(target.project)) != row['root']:
        raise ValueError('The session no longer belongs to the selected project or worktree')
    staged = stage(session, target.project, record, target.args)
    trees = propose(target, session, row['root'], staged)
    plan = compose(target, session, record, staged, trees)
    show(target, session, record, staged, trees)
    return staged, trees, plan


def propose(target, session, root, staged):
    """The worktrees this session used or you named, whether each can be mounted, and what stays outside."""
    env, args, project = target.env, target.args, target.project
    base = target.state / env.names(project)[0]
    git = linked_folders(project)
    with staged_file(session, staged, staged.files[0]) as stream:
        staged.facts = sessions.facts(stream, [w['path'] for w in git])
    if not staged.facts['messages']:
        raise ValueError(f'session {session.id} has no messages to continue')
    staged.image, staged.image_version = next_image(target)
    refuse_newer(staged.facts['version'] or session.version, staged.image_version)
    mounted = {t['path'] for t in worktrees.current(project, base)[0]}
    named = [plain(p) for p in args.worktree]
    used = [w['path'] for w in git if w['path'] in staged.facts['named'] or w['path'] == root]
    found = SimpleNamespace(mounted=mounted, offered=[], refused={}, outside=[], git=git, root=root, approved=set())
    for path in dict.fromkeys([*named, *used]):
        if str(path) in mounted:
            continue
        try:
            item, branch = worktrees.candidate(env, project, base, path)
        except (OSError, ValueError) as exc:
            if path in named:
                raise
            found.refused[str(path)] = printable(exc)
            continue
        if args.no_worktrees:
            found.refused[str(path)] = 'left out with --no-worktrees'
        else:
            found.offered.append((item, branch, path in named))
    inside = (project, *(w['path'] for w in git))
    found.outside = [c for c in staged.facts['cwds'] if not any(Path(c).is_relative_to(i) for i in inside)]
    return found


def place_of(target, session, trees):
    """The container folder to open: the session's own when it is there and mounted, else the project's."""
    opened = target.env.opened_at(target.project)
    if trees.root != target.project and str(trees.root) not in trees.mounted | trees.approved:
        return opened
    cwd = Path(session.cwd or trees.root)
    # Claude names its folder after the real path, so a link on the way would be another session folder.
    if not cwd.is_dir() or cwd.resolve() != cwd:
        return opened if trees.root == target.project else str(trees.root)
    if trees.root == target.project:
        return os.path.normpath(os.path.join(opened, cwd.relative_to(target.project)))
    return str(cwd)


def compose(target, session, record, staged, trees):
    """The part of the plan that no answer changes."""
    revision = record['revision'] + 1
    paths, others = [], [str(w['path']) for w in trees.git if w['path'] in staged.facts['named']]
    original = Path(record['config']) / 'projects' / record['folder'] / record['session']
    side = None
    if any(f['kind'].startswith('session/') for f in staged.files):
        staged.no_side = refused_target(
            str(original), target.project, [*trees.mounted, *(i['path'] for i, _, _ in trees.offered)]
        )
        if not staged.no_side:
            side = {'target': str(original), 'digest': side_digest(staged)}
    else:
        staged.no_side = None
    if (opened := target.env.opened_at(target.project)) != str(target.project):
        paths.append((str(target.project), opened))
    for kind in ('scratch', 'memory'):
        if any(f['kind'] == kind for f in staged.files):
            paths.append((staged.places[kind], f'/home/agent/{EXTRAS}/{extras_name(record["id"], revision)}/{kind}'))
    for path in (original, target.project, *(p for p, _ in paths)):
        quoted(path)
    return {
        'revision': revision,
        'paths': paths,
        'others': [p for p in others if len(p) <= 300][:50],
        'side': side,
        'source': staged.source,
        'tokens': [uuid.uuid4().hex],
        'folders': [],
    }


def side_digest(staged):
    """What the side files are, so an unchanged set keeps its folder and the container its mount."""
    rows = sorted(
        [f['kind'], f['rel'], f['sha256'], f['size']] for f in staged.files if f['kind'].startswith('session/')
    )
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def show(target, session, record, staged, trees):
    """The plan, on stderr. Text from the transcript is made harmless for a terminal; none of it is a question."""
    project, facts = target.project, staged.facts
    out = [
        f'Continue this session in Jail?  {printable(session.title)[: sessions.TITLE]}',
        f'  session   {session.id}, {session.app}, {facts["messages"]} messages, Claude Code '
        f'{printable(facts["version"]) or "of unknown version"}',
        f'  project   {project}',
    ]
    if target.named != project or trees.root != project:
        out.append(
            f'  worktree  {printable(trees.root)}. Jail keeps network rules, the GitHub binding, the profile and the '
            f'desktop entry per project folder: those of {project} apply, and nothing is moved'
        )
    out.append(f'  profile   {target.profile}; its home is {target.home}')
    import profiles

    shared = profiles.BROKER_HOMES not in target.home.parts
    out.append(
        '            Every project on that profile can read what is copied there.'
        if shared
        else '            That home is of this project and GitHub grant alone.'
    )
    counts = {}
    for item in staged.files:
        counts.setdefault(item['kind'], []).append(item['size'])
    what = {'transcript': 'transcript', 'session/tool-results': 'tool results', 'session/subagents': 'subagents'}
    for kind, sizes in counts.items():
        out.append(f'  copy      {what.get(kind, kind)}: {len(sizes)} file(s), {sum(sizes) / 1e6:.1f} MB')
    if any(k.startswith('session/') for k in counts):
        place = Path(record['config']) / 'projects' / record['folder'] / record['session']
        out.append(
            f'  mount     Jail\'s copy of tool results and subagents, read-only, at {place}'
            if not staged.no_side
            else f'  missing   the mount of tool results and subagents: {printable(staged.no_side)}'
        )
    for kind in staged.over:
        out.append(f'  left out  {kind}: over {EXTRA[0] // 10**6} MB or {EXTRA[1]} files')
    for path, why in some(staged.left):
        out.append(f'  left out  {printable(path)}: {why}')
    for path in sorted(trees.mounted):
        out.append(f'  worktree  {path}: mounted already')
    for item, branch, _ in trees.offered:
        out.append(f'  worktree  {printable(item["path"])}, branch {printable(branch)}: asked for below')
    for path, why in trees.refused.items():
        out.append(f'  missing   worktree {printable(path)}: {why}')
    for path in some(trees.outside):
        out.append(f'  missing   {printable(path)}: another folder; resume it in its own project')
    if facts['servers']:
        out.append(f'  missing   MCP servers and app tools: {", ".join(sorted(facts["servers"]))}')
    if gone := missing_commands(target, staged.image, facts['commands']):
        out.append(f'  missing   commands the session ran: {", ".join(gone)}')
    elif facts['commands'] and gone is None:
        out.append('  unknown   whether the commands the session ran are in the image')
    if not (sessions.number(staged.image_version) and sessions.number(facts['version'] or session.version)):
        out.append("  unknown   whether the image's Claude Code is new enough to read it")
    if facts['unfinished'] or facts['background']:
        out.append(
            f'  stopped   {facts["unfinished"]} unfinished subagent(s) and {facts["background"]} command(s) it started '
            'in the background: none of them moves'
        )
    roots = [project, *trees.mounted, *(i['path'] for i, _, _ in trees.offered)]
    for path in unusable(roots):
        out.append(f'  unusable  {path}: built for macOS')
    for path in running_in(roots, session):
        out.append(f'  running   {path}')
    out += [
        'Settings, hooks, sign-ins and MCP setup are not copied. Project settings and hooks load as in jail claude -i. '
        'It opens in permission mode default; choose another in the session.',
        'The session on this computer is not changed. Jail cannot see every program that may still write it.',
    ]
    if trees.mounted or trees.offered:
        out.append('Worktrees were not checked for uncommitted changes. ' + worktrees.GIT_WARNING)
    out += [
        'The project\'s container is replaced if its mounts change; while something runs in it, only with --restart.',
    ]
    staged.secrets = secrets(staged_file(session, staged, f) for f in staged.files)
    if staged.secrets:
        counted = ', '.join(f'{n} {kind}' for kind, n in staged.secrets.items())
        out.append(f'Possible secrets in what is copied: {counted}. The search knows common shapes only.')
    else:
        out.append('No known secret shape was found in what is copied. The search knows common shapes only.')
    print(*out, sep='\n', file=sys.stderr, flush=True)


def some(items):
    items = list(items)
    if len(items) <= SHOWN:
        return items
    rest = len(items) - SHOWN
    last = (f'and {rest} more', 'not listed') if isinstance(items[0], tuple) else f'and {rest} more'
    return [*items[:SHOWN], last]


@contextlib.contextmanager
def staged_file(session, staged, item):
    """An open file of the staged copy; in a dry run, which has none, the file on this computer."""
    if staged.out:
        with open(staged_path(staged, item), 'rb') as stream:
            yield stream
        return
    path = sessions.claude_config().resolve() / 'projects' / session.folder / f'{session.id}.jsonl'
    if item['rel']:
        path = Path(staged.places[item['kind']]) / item['rel']
    with worktrees.real_folder(path.parent) as folder:
        opened = sessions.regular(path.name, folder)
        if not opened:
            raise ValueError(f'{printable(path)} went away')
        with os.fdopen(opened[0], 'rb') as stream:
            yield stream


def staged_path(staged, item):
    return staged.out / item['kind'] / item['rel'] if item['rel'] else staged.out / item['kind']


def missing_commands(target, image, names):
    """Those of these commands that the project's image lacks, or None when it can't be asked now."""
    names = sorted(names)[:200]
    if not names or target.args.dry_run:
        return None if names else []
    env = target.env
    script = 'for c; do command -v "$c" >/dev/null || printf "%s\\n" "$c"; done'
    try:
        if not image or not env.backend().image_exists(image):
            return None
        asked = env.backend().run(
            'run', '--rm', '--network=none', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges',
            f'--user={os.getuid()}:{os.getgid()}', '--entrypoint=/bin/sh', image, '-c', script, 'sh', *names,
            check=False, timeout=worktrees.PROBE_TIMEOUT,
        )  # fmt: skip
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    missing = set((asked.stdout or '').split())
    return None if asked.returncode else [n for n in names if n in missing]


def unusable(roots):
    """macOS environments in the mounted folders that Linux can't run."""
    if sys.platform != 'darwin':
        return []
    return [p for r in roots for n in ('.venv', 'venv', 'node_modules') if os.path.lexists(p := Path(r) / n)]


def running_in(roots, session):
    """Claude processes in those folders. Other programs are not looked for."""
    out = []
    for found, pid, cwd, _ in sessions.live(sessions.claude_config().resolve()):
        if found != session.id and any(cwd and Path(cwd).is_relative_to(r) for r in roots):
            out.append(f'Claude in {printable(cwd)} (process {pid}); it is not stopped')
    return out


def accept(target, session, record, staged, trees, plan):
    """Ask for each worktree, the possible secrets and the plan. --yes answers for the plan and for what you named."""
    args = target.args
    for item, branch, named in trees.offered:
        if args.yes and not named:
            target.env.say(
                f'worktree {printable(item["path"])} is left out: --yes takes only those named by --worktree'
            )
            continue
        answers = SimpleNamespace(yes=args.yes, no_locks=args.no_locks)
        others = worktrees.outside(target.project, trees.mounted | trees.approved | {item['path']}, trees.git)
        if worktrees.approve(target.project, item, branch, others, answers):
            trees.approved.add(item['path'])
    arrange(target, session, record, staged, trees, plan)
    print(f'It opens in {printable(plan["continuation"]["cwd"])}.', file=sys.stderr, flush=True)
    if staged.secrets and not args.allow_secrets:
        if args.yes:
            raise ValueError('possible secrets were found; look at the session, then pass --allow-secrets')
        if not ask('Copy the possible secrets into the profile home too?'):
            raise Declined
    if not args.yes and not ask('Copy the session and open it?'):
        raise Declined


def arrange(target, session, record, staged, trees, plan):
    """What goes where. A file in the profile home that Jail may not replace stops everything here."""
    cwd = place_of(target, session, trees)
    quoted(cwd)
    folder = sessions.folder_name(cwd)
    if len(folder) > sessions.LONGEST_FOLDER:
        raise ValueError(f'{cwd} is so long that Claude shortens its history folder, which Jail cannot name')
    plan['files'] = [
        {
            'path': destination(item, record, plan['revision'], folder),
            'staged': str(staged_path(staged, item)),
            'action': None,
            **{k: item[k] for k in ('sha256', 'size', 'executable')},
        }
        for item in staged.files
    ]
    base = plan['files'][0]
    plan['base'] = {k: base[k] for k in ('path', 'sha256', 'size')}
    plan['continuation'] = {'id': str(uuid.uuid4()), 'cwd': cwd, 'time': time.time(), 'base': base['sha256']}
    plan['before'] = record['state']
    if staged.no_side:  # the agent has only the copies in the home
        original = Path(record['config']) / 'projects' / record['folder'] / record['session']
        plan['paths'].append((str(original), f'/home/agent/{PROJECTS}/{folder}/{record["session"]}'))
    for item in plan['files']:
        decide(target.home, item, record['files'])


def prepare(target, record, staged, plan, trees):
    """The container first, with the mounts; only then the profile home. A refusal here leaves the home as it was."""
    env, project = target.env, target.project
    tag = env.names(project)[0]
    checked, identity = checked_workspace(project)
    record['plan'], record['state'] = plan, 'staged'
    owner, added = _OWNER.set(record['id']), []
    try:
        keep_side(record, staged)
        save(record)
        with env.project_lock(project):
            for item, _, _ in trees.offered:
                if item['path'] in trees.approved:
                    chosen = SimpleNamespace(path=item['path'], no_locks=target.args.no_locks)
                    worktrees.add_approved(env, project, target.state / tag, chosen, item)
                    added.append(item['path'])
            target.state.mkdir(parents=True, exist_ok=True, mode=0o700)
            env.ensure(
                checked,
                target.state,
                profile=target.profile,
                restart=target.args.restart,
                project_identity=identity,
            )
            mounted = env.settled_home(target.state, tag)
            if not mounted or mounted['home'] != record['home']:
                raise ValueError(
                    'the profile home changed meanwhile; nothing was copied into it. Run the command again'
                )
            publish(record, env.say)
    except BaseException:
        if record['plan']:
            undo(record, env.say)
        for path in added:
            remove = worktrees.words('remove', project, path)
            env.say(f'what you approved for worktree {path} stays, with the locks: see jail worktree list, or {remove}')
        raise
    finally:
        _OWNER.reset(owner)


def keep_side(record, staged):
    """Move the side files to where the container mounts them, unless the same ones are there already."""
    plan, stage = record['plan'], staged.out
    if not (side := plan['side']):
        return
    now = record['side']
    if now and (now['digest'], now['target']) == (side['digest'], side['target']):
        path = Path(now['source'])
        if path.parent != store() / 'side':
            raise ValueError('The saved session files have an unexpected location')
        if path.is_dir():
            try:
                files, omitted = read_folder(path, None, (len(PARTS) * SIDE[0], len(PARTS) * SIDE[1]))
            except Over:
                raise ValueError('The saved session files exceed the import limits') from None
            expected = {
                f['kind'].removeprefix('session/') + '/' + f['rel']: (f['sha256'], f['size'])
                for f in staged.files
                if f['kind'].startswith('session/')
            }
            if omitted or {rel: (sha, size) for rel, (sha, size, _) in files.items()} != expected:
                raise ValueError('The saved session files changed; restore their original contents before reuse')
            plan['side'] = dict(now)
            return
    kept = side_dir(record['id'], plan['revision'])
    side['source'] = str(kept)
    shutil.rmtree(kept, ignore_errors=True)
    kept.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.rename(stage / 'session', kept)
    for item in plan['files']:
        if Path(item['staged']).is_relative_to(stage / 'session'):
            item['staged'] = str(kept / Path(item['staged']).relative_to(stage / 'session'))

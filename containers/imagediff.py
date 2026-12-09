"""Compares the files Jail runs or reads in a custom image with those of its official base.

Both images are read as tar streams of containers that are created and never started, so no code of either runs.
Nothing is extracted: entries whose paths the rules below don't name are skipped, and the rest are kept as a digest
and metadata for the one comparison. These checks catch accidents. They don't make a hostile image safe.
"""

from __future__ import annotations

import fnmatch
import hashlib
import posixpath
import subprocess
import tarfile
import tempfile
import threading
import uuid
from collections import namedtuple

import engine as engine_mod
from podman import docker

TIMEOUT = 1800  # seconds for one export: about 60 for a 70,000-entry image on a busy Mac, more over a network
# Nothing here may differ, be missing or be added.
FROZEN = (
    '/opt/venv',
    '/opt/agent-environment',
    '/opt/jail-git-workflow',
    '/opt/jail-statusline',
    '/opt/t3',
    '/usr/local/lib/jail-cli',
    '/usr/local/lib/python3.*',
    '/usr/local/lib/libpython3*',
    '/run/jail-desktop',
    '/run/jail-t3',
    '/etc/claude-code',
    '/etc/codex',
    '/etc/ssh',
)
# These must be as the base has them, where it has them.
KEPT = (
    '/etc/gitconfig',
    '/usr/sbin/sshd',
    '/usr/lib/openssh/sftp-server',
    '/usr/bin/git',
    '/usr/bin/gh',
    '/usr/bin/bash',
    '/usr/bin/sh',
    '/usr/bin/dash',
    '/usr/bin/env',
)
# In every official image, from the start of an export to its end: without them, it stopped early.
COMPLETE = (
    '/opt/agent-environment',
    '/etc/passwd',
    '/etc/group',
    '/usr/bin/git',
    '/usr/local/bin/node',
    '/usr/local/lib/jail-cli',
    '/usr/sbin/sshd',
)
PRELOAD = '/etc/ld.so.preload'
ACCOUNTS = ('/etc/passwd', '/etc/group')
ACCOUNT_LIMIT = 1 << 20
BIN, EARLIER_BIN, SYSTEM_BIN = '/usr/local/bin', '/opt/venv/bin', '/usr/bin'
PYTHON = ('/opt/venv/', '/usr/local/lib/python3.')  # a build that runs Python leaves bytecode caches here

# link: a symlink's target, or of a hard link that couldn't be resolved. text: an account file's content.
Entry = namedtuple('Entry', 'kind mode owner link size digest text')


def frozen(path):
    parts = path.split('/')
    return any(fnmatch.fnmatchcase('/'.join(parts[: rule.count('/') + 1]), rule) for rule in FROZEN)


def wanted(path):
    return (
        frozen(path)
        or path in KEPT
        or path in ACCOUNTS
        or path in (PRELOAD, BIN)
        or path.startswith(BIN + '/')
        or posixpath.dirname(path) == SYSTEM_BIN  # names an added program in BIN may not take
    )


def kind(member):
    if member.isreg():
        return 'file'
    return {tarfile.DIRTYPE: 'folder', tarfile.SYMTYPE: 'symlink', tarfile.LNKTYPE: 'hard link'}.get(
        member.type, 'special file'
    )


def table(stream):
    """{path: Entry} of the wanted paths in a tar stream. A hard link reads as the file it names."""
    found = {}
    # No read-ahead, so what follows the end is left for export to see.
    with tarfile.open(fileobj=stream, mode='r|', bufsize=tarfile.BLOCKSIZE) as tar:
        while member := tar.next():
            tar.members = []  # tarfile keeps every entry otherwise
            path = posixpath.normpath('/' + member.name.lstrip('/'))
            if not wanted(path):
                continue
            what, size, digest, text = kind(member), 0, None, None
            link = member.linkname if what in ('symlink', 'hard link') else ''
            if what == 'hard link':
                target = found.get(posixpath.normpath('/' + link.lstrip('/')))
                if target:
                    found[path] = target
                    continue
            elif what == 'file':
                size, sha = member.size, hashlib.sha256()
                data = tar.extractfile(member)
                if path in ACCOUNTS:
                    text = data.read(ACCOUNT_LIMIT + 1)
                    sha.update(text)
                while chunk := data.read(1 << 20):
                    sha.update(chunk)
                digest = sha.hexdigest()
            found[path] = Entry(what, member.mode & 0o7777, (member.uid, member.gid), link, size, digest, text)
    return found


def rows(entry):
    if entry.text is None or len(entry.text) > ACCOUNT_LIMIT:
        raise ValueError('it is not a readable account file')
    return [row for row in entry.text.decode('utf-8', 'surrogateescape').split('\n') if row.strip()]


def accounts(path, before, after):
    """What a package that adds a system user may not do to an account file."""
    if before[:4] != after[:4]:
        return [f'{path} differs from the base in type, mode or owner']
    try:
        old, new = rows(before), rows(after)
    except ValueError as exc:
        return [f'{path}: {exc}']
    problems = [f'{path}: the base row for {r.split(":")[0]} was changed or removed' for r in old if r not in new]
    names = {r.split(':')[0] for r in old}
    reserved = {0} | {int(r.split(':')[2]) for r in old if r.split(':')[0] == 'agent'}
    for row in (r for r in new if r not in old):
        fields = row.split(':')
        if len(fields) < 3 or not (fields[2].isascii() and fields[2].isdigit()):
            problems.append(f'{path}: an added row is malformed')
        elif int(fields[2]) in reserved:
            problems.append(f'{path}: the added row for {fields[0]} reuses the ID of root or agent')
        elif fields[0] in names:
            problems.append(f'{path}: an added row reuses the name {fields[0]}')
    return problems


def bytecode(path, before, after):
    """Whether an added path is what importing a module in a build leaves: a .pyc in a __pycache__ folder."""
    if not path.startswith(PYTHON) or path in before:
        return False
    folder, name = posixpath.split(path)
    if name == '__pycache__':
        return after[path].kind == 'folder'
    return name.endswith('.pyc') and posixpath.basename(folder) == '__pycache__' and after[path].kind == 'file'


def added(path, before, after):
    """Why an added path isn't allowed, or None."""
    if frozen(path) and not bytecode(path, before, after):
        return f'{path} was added; nothing may be added there'
    if path == PRELOAD:
        return f'{path} was added'
    if path.startswith(BIN + '/'):
        name = path[len(BIN) + 1 :].split('/')[0]
        taken = [f for f in (EARLIER_BIN, BIN, SYSTEM_BIN) if f'{f}/{name}' in before]
        if taken:
            return f'{path} was added, but the base has {name} in {taken[0]}'
    return None


def compare(before, after):
    """The problems of an image's table against its base's; empty when Jail's own files are unchanged."""
    missing = [path for path in COMPLETE if path not in before]
    if missing:
        raise ValueError(f'the export of the base is incomplete: it has no {", ".join(missing)}')
    problems = []
    for path in sorted(before.keys() | after.keys()):
        old, new = before.get(path), after.get(path)
        # The rest of /usr/bin is read for its names only.
        checked = posixpath.dirname(path) != SYSTEM_BIN or path in KEPT
        if old is None:
            problem = added(path, before, after)
            problems += [problem] if problem else []
        elif not checked:
            continue
        elif new is None:
            problems.append(f'{path} is missing')
        elif 'hard link' in (old.kind, new.kind):
            problems.append(f'{path} is a hard link to a file Jail does not compare ({new.link or old.link})')
        elif path in ACCOUNTS:
            problems += accounts(path, old, new)
        elif old != new:
            problems.append(f'{path} differs from the base')
    return problems


def export(image):
    """The table of an image, read from a container of it that is created, never started, and removed."""
    active = engine_mod.default_engine(runner=docker)
    name = 'jail-image-read-' + uuid.uuid4().hex[:12]
    try:
        # Both images are read in the engine's plain ID mapping; keep-id would copy the image to change its owners.
        active.run('create', '--pull=never', '--network=none', '--userns=host', '--name', name, image)
        with tempfile.TemporaryFile('w+', errors='replace') as errors:
            run = subprocess.Popen(
                [*active.command_prefix(), 'export', name],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=errors,
            )
            timer = threading.Timer(TIMEOUT, run.kill)
            timer.start()
            broken = None
            try:
                found = table(run.stdout)
                while rest := run.stdout.read(1 << 20):
                    if rest.strip(b'\0'):  # tarfile takes a damaged header for the end
                        raise tarfile.ReadError('the export has data after its end')
            except (tarfile.TarError, EOFError) as exc:
                broken = exc
            finally:
                run.stdout.close()
                if broken is not None:
                    run.kill()
                code = run.wait()
                timer.cancel()
            if broken is not None or code:
                errors.seek(0)
                raise ValueError(
                    f'could not read the files of {image[:12]}: {errors.read().strip()[-300:] or broken or code}'
                )
        return found
    finally:
        active.remove_container(name, force=True)

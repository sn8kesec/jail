"""Finds coding sessions to continue, in the operator's own Claude history and in a profile home.

Nothing is copied here and nothing is written. Transcripts hold whatever a model, a tool or a web page wrote, and those
in a profile home were written by agents, so every value is untrusted: reads are bounded, no symlink below the history
folder is followed, rows this reader does not know are skipped, and no path a transcript names is opened.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import sys
from dataclasses import dataclass, replace
from pathlib import Path

from profiles import open_dir

ID = re.compile('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}')
VERSION = re.compile(r'(\d{1,6})\.(\d{1,6})\.(\d{1,6})')
EDGE = 256 * 1024  # bytes at each end of a transcript that a listing reads
ROW = 64 * 1024 * 1024  # longest row read from a copy; one can hold an image
SMALL = 256 * 1024  # bytes of a process or app record
FOLDERS, FILES = 5000, 20_000
LONGEST_FOLDER = 200  # Claude shortens and hashes a longer folder name
TITLE = 120
# How Claude Code was started, as it records it. T3 and cmux leave no mark of their own.
APPS = {
    'cli': 'Claude Code in a terminal (cmux included)',
    'sdk-cli': 'Claude Code in print mode',
    'sdk-ts': 'an app on the Claude SDK (T3 Code included)',
    'sdk-py': 'an app on the Claude SDK',
    'claude-desktop': 'Claude Desktop',
}


@dataclass(frozen=True)
class Session:
    """One session, whatever tool and app wrote it. Everything but place, id, folder and size is untrusted text."""

    tool: str
    id: str
    folder: str  # of the history folder, named after the directory the session started in
    place: str  # 'host', or 'home' for one written in Jail
    title: str = ''
    app: str = 'Claude Code'
    cwd: str = ''
    branch: str = ''
    account: str = ''  # Claude's transcripts name none
    version: str = ''
    size: int = 0
    modified: float = 0


def claude_config():
    """Claude's configuration folder on this computer, as Claude spells it in transcripts."""
    return Path(os.path.abspath(Path(os.environ.get('CLAUDE_CONFIG_DIR') or '~/.claude').expanduser()))


def folder_name(path):
    """The history folder Claude uses for a working directory. It counts as JavaScript does: a character outside the
    basic plane is two."""
    return ''.join(c if c.isascii() and c.isalnum() else '--' if ord(c) > 0xFFFF else '-' for c in str(path))


def scratch_folder(folder, session):
    """Where Claude keeps a session's scratch files on this computer."""
    root = Path('/private/tmp' if sys.platform == 'darwin' else '/tmp')
    return root / f'claude-{os.getuid()}' / folder / session


def number(version):
    """A CLI version as something to compare, or None."""
    match = VERSION.fullmatch(version) if isinstance(version, str) else None
    return tuple(map(int, match.groups())) if match else None


def text(row, key, limit=4096):
    """A string field of a row, or ''."""
    value = row.get(key)
    return value if isinstance(value, str) and len(value) <= limit and '\0' not in value else ''


def rows(lines):
    """The JSON objects among these lines."""
    for item in lines:
        try:
            row = json.loads(item)
        except (ValueError, RecursionError):
            continue
        if isinstance(row, dict):
            yield row


def edges(fd, size):
    """The whole rows in the first and in the last bytes of a transcript."""
    head = os.pread(fd, EDGE, 0)
    if size <= EDGE:
        return head.split(b'\n')
    start = max(EDGE, size - EDGE)
    first = head.split(b'\n')[:-1]
    return first + os.pread(fd, EDGE, start).split(b'\n')[1:]


def regular(name, folder):
    """A descriptor and the size of a regular file in this folder, or None. A FIFO planted there must not block."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    except OSError:
        return None
    info = os.fstat(fd)
    if stat.S_ISREG(info.st_mode):
        return fd, info
    os.close(fd)
    return None


def small(name, folder):
    """The JSON object in a small file of this folder, or {}."""
    found = regular(name, folder)
    if not found:
        return {}
    fd = found[0]
    try:
        data = os.pread(fd, SMALL + 1, 0)
    finally:
        os.close(fd)
    return next(rows([data]), {}) if len(data) <= SMALL else {}


def describe(fd, info, folder, session, place):
    """The neutral record of one transcript."""
    cwds, titles, seen = [], {}, {'branch': '', 'version': '', 'app': ''}
    for row in rows(edges(fd, info.st_size)):
        if text(row, 'cwd'):
            cwds.append(text(row, 'cwd'))
        seen['branch'] = text(row, 'gitBranch') or seen['branch']
        seen['version'] = text(row, 'version') or seen['version']
        seen['app'] = seen['app'] or text(row, 'entrypoint')
        for kind, key in (('custom-title', 'customTitle'), ('ai-title', 'aiTitle'), ('summary', 'summary')):
            if row.get('type') == kind:
                titles[kind] = text(row, key) or titles.get(kind, '')
    # A session can move to other folders later; the one its history folder is named after is where it started.
    cwd = next((c for c in cwds if folder_name(c) == folder), cwds[0] if cwds else '')
    return Session(
        tool='claude',
        id=session,
        folder=folder,
        place=place,
        title=next((titles[k] for k in ('custom-title', 'ai-title', 'summary') if titles.get(k)), ''),
        app=APPS.get(seen['app'], 'Claude Code'),
        cwd=os.path.normpath(cwd) if os.path.isabs(cwd) else '',
        branch=seen['branch'],
        version=seen['version'],
        size=info.st_size,
        modified=info.st_mtime,
    )


def entries(fd, limit):
    """At most this many names in a folder, sorted."""
    names = []
    with os.scandir(fd) as found:
        for entry in found:
            if len(names) >= limit:
                break
            names.append(entry.name)
    return sorted(names)


def claude_sessions(root, place, rel='projects'):
    """Every session in a Claude history folder. root is a resolved folder on the host, or a profile home's path."""
    try:
        projects = open_dir(root, rel)
    except (OSError, ValueError):
        return []
    found, read = [], 0
    try:
        for folder in entries(projects, FOLDERS):
            try:
                fd = open_dir(projects, folder)
            except (OSError, ValueError):
                continue
            try:
                for name in entries(fd, FILES):
                    session = name.removesuffix('.jsonl')
                    if session == name or not ID.fullmatch(session):
                        continue
                    if read >= FILES:
                        return found
                    opened = regular(name, fd)
                    if opened:
                        read += 1
                        try:
                            found.append(describe(*opened, folder, session, place))
                        finally:
                            os.close(opened[0])
            finally:
                os.close(fd)
    finally:
        os.close(projects)
    return found


def host_sessions():
    titles, config = desktop_titles(), claude_config().resolve()
    found = []
    for session in claude_sessions(config, 'host'):
        if title := titles.get(session.id):
            session = replace(session, title=session.title or title, app=APPS['claude-desktop'])
        found.append(session)
    return found


def home_sessions(home):
    return claude_sessions(home, 'home', '.claude/projects') if Path(home).is_dir() else []


def desktop_titles():
    """{session: title} from Claude Desktop's own index, as far as it is there."""
    root, found = Path.home() / 'Library/Application Support/Claude/claude-code-sessions', {}
    with contextlib.suppress(OSError, ValueError):
        top = open_dir(root.resolve(), '')
        try:
            for account in entries(top, 100):
                with contextlib.suppress(OSError, ValueError):
                    for group in folders(top, account):
                        for name in entries(group, FILES):
                            if name.startswith('local_') and name.endswith('.json'):
                                row = small(name, group)
                                if ID.fullmatch(text(row, 'cliSessionId')) and text(row, 'title'):
                                    found[row['cliSessionId']] = row['title']
        finally:
            os.close(top)
    return found


def folders(parent, name):
    """A descriptor for each folder in a folder, closed as the next is asked for."""
    outer = open_dir(parent, name)
    try:
        for inner in entries(outer, 100):
            with contextlib.suppress(OSError, ValueError):
                fd = open_dir(outer, inner)
                try:
                    yield fd
                finally:
                    os.close(fd)
    finally:
        os.close(outer)


def live(config):
    """(session, process, folder, record) of each Claude process that runs now, from the records Claude keeps of them."""
    found = []
    with contextlib.suppress(OSError, ValueError):
        fd = open_dir(config, 'sessions')
        try:
            for name in entries(fd, FILES):
                row = small(name, fd) if name.endswith('.json') else {}
                pid = row.get('pid')
                if type(pid) is int and 0 < pid < 1 << 31 and alive(pid):
                    found.append((text(row, 'sessionId'), pid, text(row, 'cwd'), config / 'sessions' / name))
        finally:
            os.close(fd)
    return found


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:  # someone else's, so it is there
        pass
    return True


# ---- what a copy of a transcript says ----------------------------------------------------------------------

SEGMENT = re.compile(r'(?:^|[;&|(\n])[ \t]*([A-Za-z0-9][A-Za-z0-9._+-]{0,39})(?=[ \t\n;&|)]|$)')
SERVER = re.compile(r'mcp__([A-Za-z0-9_.-]{1,64}?)__.+')


def facts(stream, needles=()):
    """What a session used, from a copy of its transcript. needles are paths to look for; only paths Jail already
    knows are looked for, and none that the transcript names is opened."""
    out = {'messages': 0, 'cwds': [], 'version': '', 'servers': set(), 'commands': set(), 'background': 0, 'named': []}
    waiting, patterns = {}, {n: named_path(n) for n in needles}
    while line := stream.readline(ROW):
        for needle, pattern in list(patterns.items()):
            if pattern.search(line):
                out['named'].append(needle)
                del patterns[needle]
        for row in rows([line]):
            out['messages'] += row.get('type') in ('user', 'assistant')
            cwd, version = text(row, 'cwd'), number(row.get('version'))
            if os.path.isabs(cwd) and (cwd := os.path.normpath(cwd)) not in out['cwds'] and len(out['cwds']) < 1000:
                out['cwds'].append(cwd)
            if version and version > (number(out['version']) or (0, 0, 0)):
                out['version'] = row['version']
            for block in blocks(row):
                use(block, out, waiting)
    out['unfinished'] = sum(name in ('Agent', 'Task') for name in waiting.values())
    return out


def named_path(path):
    """Matches a path in JSON text where the path ends, so /a/wt does not match /a/wt2."""
    spelled = {json.dumps(str(path), ensure_ascii=a)[1:-1].encode('utf-8', 'surrogateescape') for a in (True, False)}
    return re.compile(b'(?:' + b'|'.join(map(re.escape, sorted(spelled))) + rb')(?![A-Za-z0-9._-])')


def blocks(row):
    message = row.get('message')
    content = message.get('content') if isinstance(message, dict) else None
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []


def use(block, out, waiting):
    if block.get('type') == 'tool_result':
        waiting.pop(text(block, 'tool_use_id'), None)
    if block.get('type') != 'tool_use':
        return
    name, given = text(block, 'name'), block.get('input')
    given = given if isinstance(given, dict) else {}
    if len(waiting) < 10_000:
        waiting[text(block, 'id')] = name
    out['background'] += given.get('run_in_background') is True
    if (server := SERVER.fullmatch(name)) and len(out['servers']) < 100:
        out['servers'].add(server[1])
    if name == 'Bash' and len(out['commands']) < 500:
        out['commands'].update(SEGMENT.findall(text(given, 'command')))

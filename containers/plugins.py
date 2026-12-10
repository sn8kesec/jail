"""jail plugin: extra commands for a profile's sessions, from a pinned Git commit or a local folder.

Nothing of a plugin runs on the host. Its files are read once into a stage, checked and shown there, and stored under
the digest you approved. A profile's plugins are composed into one read-only folder, also named by its digest, that its
containers mount at /opt/jail-plugins. A plugin changes no network rule and sets no variable: it runs with what the
profile's sessions already have. Everything here is under ~/.local/share/jail/plugins, which no container can write.
"""

from __future__ import annotations

import contextlib
import difflib
import errno
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import uuid
from collections import namedtuple
from pathlib import Path
from urllib.parse import urlsplit

import config
import hosttools
import native_plugins
import policy
import wsl
from install import GIT_CA_DIRECTORY_LISTS, GIT_CA_PATHS, discard_stage, lock_tree, redact, verify_git_path
from paths import credential, data_dir, hold, mount, outside_credentials, outside_protected, plain, printable
from paths import state_path_symlink
from profiles import open_dir, write_managed
from session import HARNESSES, IMAGE_PATH, PLUGIN_BIN, PROVIDER_KEYS, provider_variables

TARGET = str(PLUGIN_BIN.parent)
MANIFEST = 'jail-plugin.toml'
MAX_FILES, MAX_FILE, MAX_TOTAL, MAX_DEPTH, MAX_MANIFEST = 500, 5 << 20, 20 << 20, 10, 64 << 10
FETCH_BYTES, FETCH_SECONDS, CHECK_SECONDS, CHECK_BYTES = 100 << 20, 120, 60, 1 << 20
DIFF_BYTES, DIFF_LINES = 256 << 10, 5000
PART = re.compile(r'[A-Za-z0-9._][A-Za-z0-9._+@=-]{0,99}')
COMMAND = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}')
VARIABLE = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,99}')
COMMIT = re.compile(r'[0-9a-f]{40}')
DIGEST = re.compile(r'[0-9a-f]{64}')
# Also refused: whatever the installed image has on PATH. These stay refused where an image lacks one.
RESERVED = {program for name, h in HARNESSES.items() for program in (name, (h.command or (name,))[0])} | set(
    'jail t3 t3code gh git github-login exec shell sh bash dash zsh fish ksh env sudo su doas ssh scp sftp sshd bwrap '
    'podman docker node npm npx corepack pnpm pnpx yarn bun deno uv uvx pipx perl ruby make cat ls cp mv rm ln chmod '
    'chown mkdir find grep sed awk xargs curl wget tar rg fd jq true false test kill ps id login passwd'.split()
)
RESERVED_FORM = re.compile(r'(python|pip|node)[0-9.]*|(git|gh|jail|docker-credential)-.*|ld[.-].*')

File = namedtuple('File', 'data executable')
Link = namedtuple('Link', 'target')  # only in a composed set, where Jail makes them
Entry = namedtuple('Entry', 'kind executable detail', defaults=(False, ''))


def say(message):
    print('jail: ' + message, file=sys.stderr)


def root(*parts):
    folder = data_dir().joinpath('plugins', *parts)
    if link := state_path_symlink(folder):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    return folder


def lock():
    """Held to read what is active and to change it, never while a question waits for an answer."""
    return hold(root('.lock'))


# ---- Contents ------------------------------------------------------------------------------------------


def tree_digest(entries):
    found = hashlib.sha256()
    for path, entry in sorted(entries.items()):
        kind = 'l' if isinstance(entry, Link) else 'x' if entry.executable else '-'
        data = entry.target.encode() if isinstance(entry, Link) else entry.data
        found.update(f'{path}\0{kind}\0{hashlib.sha256(data).hexdigest()}\n'.encode())
    return found.hexdigest()


def read_tree(folder):
    """What write_tree wrote. Links are read as themselves, and never followed."""
    entries = {}

    def walk(path, rel):
        for item in sorted(os.scandir(path), key=lambda e: e.name):
            name = f'{rel}{item.name}'
            info = item.stat(follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                walk(item.path, name + '/')
            elif stat.S_ISLNK(info.st_mode):
                entries[name] = Link(os.readlink(item.path))
            elif stat.S_ISREG(info.st_mode):
                entries[name] = File(Path(item.path).read_bytes(), bool(info.st_mode & 0o111))
            else:
                raise ValueError(f'{item.path} is not a regular file')

    if folder.is_symlink() or not folder.is_dir():
        raise ValueError(f'{folder} is not a folder')
    walk(folder, '')
    return entries


def fill(folder, entries):
    for path, entry in entries.items():
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        if isinstance(entry, Link):
            target.symlink_to(entry.target)
        else:
            with target.open('xb') as stream:
                stream.write(entry.data)
            target.chmod(0o755 if entry.executable else 0o644)
    lock_tree(folder, False)


def keep(parent, entries):
    """The read-only folder parent/<digest> with these entries, written whole or not at all. In the store, one that no
    longer holds them is replaced; a set is not, since a container may have it mounted."""
    digest = tree_digest(entries)
    folder = parent / digest
    if os.path.lexists(folder):
        try:
            return verified(folder, digest)
        except ValueError:
            if parent == root('sets'):
                raise
            drop(folder)
    if not os.path.lexists(folder):
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        stage = Path(tempfile.mkdtemp(prefix='.stage-', dir=parent))
        try:
            fill(stage, entries)
            os.rename(stage, folder)
        finally:
            discard_stage(stage)
    return verified(folder, digest)


def verified(folder, digest):
    try:
        good = DIGEST.fullmatch(digest) and tree_digest(read_tree(folder)) == digest
    except (OSError, ValueError):
        good = False
    if not good:
        remedy = 'run jail plugin add again with its source'
        if folder.parent == root('sets'):
            path = shlex.quote(str(folder))
            remedy = 'run jail stop in each project and end temporary runs, then: '
            # chmod would follow a link.
            remedy += f'rm -f {path}' if folder.is_symlink() else f'chmod -R u+rwX {path}; rm -rf {path}'
        raise ValueError(f'{folder} does not hold what was approved; {remedy}')
    return folder


def drop(folder):
    """Remove a stored plugin. A running container has its own set mounted, never this."""
    stage = folder.with_name('.stage-' + uuid.uuid4().hex)
    with contextlib.suppress(FileNotFoundError):
        os.rename(folder, stage)
        discard_stage(stage)


# ---- The manifest --------------------------------------------------------------------------------------


def checked_path(path, where):
    parts = path.split('/') if isinstance(path, str) else []
    good = all(PART.fullmatch(p) and p not in ('.', '..') and p.lower() != '.git' for p in parts)
    if not parts or not good or len(parts) > MAX_DEPTH:
        raise ValueError(
            f'{where}: {printable(path)} is not a path a plugin can have: up to {MAX_DEPTH} names of letters, digits '
            'and ._+@=- below its folder'
        )
    return path


def parse(data):
    """The checked manifest, every key present. What it asks for (image commands, network, variables) is only shown."""

    def bad(message):
        raise ValueError(f'{MANIFEST}: {message}')

    def only(table, where, *keys):
        if not isinstance(table, dict):
            bad(f'{where} must be a table')
        if unknown := sorted(set(table) - set(keys)):
            bad(f'unknown setting {where} {printable(unknown[0])}')

    def line(value):
        return config.one_line(value) and len(value) <= 200

    def named(section, key, valid):
        found = table.get(section, {}).get(key, [])
        if not isinstance(found, list) or len(found) > 100 or not all(line(v) and valid(v) for v in found):
            bad(f'[{section}] {key} must be a list of valid names')
        return list(dict.fromkeys(found))

    def host(text):
        try:
            return policy.host_port(text) is not None
        except ValueError:
            return False

    try:
        table = tomllib.loads(data.decode())
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError) as exc:
        bad(f'not valid TOML: {printable(exc)}')
    sections = {
        'files': ('include',),
        'requires': ('commands',),
        'network': ('hosts', 'presets'),
        'environment': ('variables',),
        'check': ('command',),
    }
    only(table, 'the top level:', 'schema', 'name', 'version', 'description', 'commands', *sections)
    for section, keys in sections.items():
        only(table.get(section, {}), f'[{section}]', *keys)
    if type(table.get('schema')) is not int or table['schema'] != 1:
        bad('schema must be 1')
    name = table.get('name')
    if not isinstance(name, str) or not config.PLUGIN_NAME.fullmatch(name):
        bad('name must be lowercase letters, digits and dashes')
    for key in ('version', 'description'):
        if not line(table.get(key)):
            bad(f'{key} must be one line of text')
    commands = table.get('commands')
    if not isinstance(commands, dict) or not commands or len(commands) > 100:
        bad('[commands] must name at least one command and its file')
    for command, path in commands.items():
        if not COMMAND.fullmatch(command):
            bad(f'[commands] {printable(command)!r} is not a command name: lowercase letters, digits and ._-')
        if command in RESERVED or RESERVED_FORM.fullmatch(command):
            bad(f'[commands] {command} is a reserved name')
        checked_path(path, f'{MANIFEST}: [commands] {command}')
    check = table.get('check', {}).get('command', [])
    if not isinstance(check, list) or len(check) > 50 or not all(isinstance(w, str) and w.isprintable() for w in check):
        bad('[check] command must be a list of words')
    if check and check[0] not in commands:
        bad('[check] command must start with one of the commands')
    return {
        'name': name,
        'version': table['version'],
        'description': table['description'],
        'commands': dict(commands),
        'include': [
            checked_path(p, f'{MANIFEST}: [files] include')
            for p in named('files', 'include', lambda v: isinstance(v, str))
        ],
        'requires': named('requires', 'commands', re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,63}').fullmatch),
        'hosts': named('network', 'hosts', host),
        'presets': named('network', 'presets', config.PROFILE_NAME.fullmatch),
        'variables': named('environment', 'variables', VARIABLE.fullmatch),
        'check': check,
    }


# ---- Reading a source ----------------------------------------------------------------------------------
# A source lists one folder at a time without following anything, and reads a regular file by its name in one.


class Folder:
    """A local folder, through descriptors that follow no link at any step."""

    def __init__(self, path, sub=''):
        top = plain(path)
        self.path = top / sub
        wsl.native(self.path, 'Plugin folder', tree=True)
        outside_protected(self.path, 'Plugin folder')
        outside_credentials(self.path, 'Plugin folder')
        if not top.is_dir():
            raise ValueError(f'{top} is not a folder')
        self.record = {'kind': 'folder', 'path': str(self.path)}
        self.fd = None
        self.fd = self.open('.')  # the same folder for every read, whatever the path leads to later

    def open(self, rel):
        try:
            if self.fd is not None:
                return open_dir(self.fd, rel)
            return open_dir('/', str(self.path.relative_to('/')))
        except ValueError as exc:
            if isinstance(exc.__cause__, PermissionError):
                raise ValueError(
                    f'{self.path / rel}: Jail must be allowed to list it and every folder above it'
                ) from exc
            raise ValueError(f'{self.path / rel} must be a real directory, not a symlink or file') from exc

    def close(self):
        os.close(self.fd)

    @staticmethod
    def kind(info):
        if stat.S_ISLNK(info.st_mode):
            return 'a link'
        if stat.S_ISDIR(info.st_mode):
            return 'folder'
        if not stat.S_ISREG(info.st_mode):
            return 'not a regular file'
        if info.st_nlink != 1:
            return 'a hard link'
        if info.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
            return 'a file with setuid, setgid or sticky bits'
        return 'file'

    def entries(self, rel):
        fd = self.open(rel)
        try:
            found = {}
            for name in os.listdir(fd):
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                kind = self.kind(info)
                if kind in ('file', 'folder') and credential(self.path / rel / name, kind == 'folder'):
                    kind = 'a credential file or folder'
                found[name] = Entry(kind, bool(info.st_mode & 0o111))
            return found
        finally:
            os.close(fd)

    def read(self, rel, name, limit):
        fd = self.open(rel)
        try:
            file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(file, 'rb') as stream:
                info = os.fstat(stream.fileno())
                if (kind := self.kind(info)) != 'file':  # swapped since it was listed
                    raise ValueError(f'{self.path / rel / name} is {kind}')
                return stream.read(limit + 1)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f'{self.path / rel / name} is a link') from exc
            raise
        finally:
            os.close(fd)


# What Git may use. Tests replace these in their own process; nothing else sets them.
GIT_PROTOCOLS = 'https'
GIT_SETTINGS = (
    'core.hooksPath=/dev/null',
    'core.fsmonitor=false',
    'core.askPass=',
    'credential.helper=',
    'http.followRedirects=false',
    'fetch.fsckObjects=true',
    'fetch.recurseSubmodules=false',
    'fetch.unpackLimit=1',
    'transfer.bundleURI=false',
    'gc.auto=0',
    'maintenance.auto=false',
)
PROXIES = ('HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy', 'NO_PROXY', 'no_proxy')


def checked_url(url):
    try:
        parts = urlsplit(url)
        good = (
            url.isascii()
            and url.isprintable()
            and not set(url) & set(' \\?#')
            and parts.scheme == 'https'
            and parts.netloc == parts.hostname
            and len(parts.path) > 1
            and policy.host_port(parts.netloc)
        )
    except ValueError:
        good = False
    if not good:
        raise ValueError(
            'a plugin comes from a local folder or an https:// Git address with a lowercase hostname, and no sign-in, '
            'port, query or fragment'
        )
    return url


KINDS = {'100644': 'file', '100755': 'file', '040000': 'folder', '120000': 'a link', '160000': 'a submodule'}


class Commit:
    """One commit of an HTTPS Git repository, read from Git's own objects: nothing is checked out, so no filter, hook or
    submodule takes part."""

    def __init__(self, url, ref, path, folder, helper=None):
        self.url, self.sub, self.folder, self.git = url, path, folder, hosttools.find('git')
        self.repo, self.deadline, self.sizes = folder / 'repo.git', time.monotonic() + FETCH_SECONDS, {}
        self.listed, self.helper, self.env = {}, helper, self.environment()
        self.run('init', '-q', '--bare', '--template=', '--object-format=sha1', str(self.repo), repo=False)
        say(f'fetching {ref or "the newest commit"} from {url}')
        self.run(
            'fetch',
            '--quiet',
            '--depth=1',
            '--no-tags',
            '--no-recurse-submodules',
            '--no-write-fetch-head',
            '--',
            url,
            f'{ref or "HEAD"}:refs/jail/plugin',
        )
        self.helper = None  # the sign-in was for the fetch
        self.commit = self.run('rev-parse', '--verify', 'refs/jail/plugin^{commit}').decode().strip()
        if not COMMIT.fullmatch(self.commit) or ref not in (None, self.commit):
            raise ValueError(f'{url} did not give commit {ref}')
        self.record = {'kind': 'git', 'url': url, 'commit': self.commit, 'path': path}

    def environment(self):
        env = {k: os.environ[k] for k in (*PROXIES, *GIT_CA_PATHS) if os.environ.get(k)}
        folders = hosttools.agent_folders()
        for key in GIT_CA_PATHS:
            value = env.get(key, '')
            for path in filter(None, value.split(os.pathsep) if key in GIT_CA_DIRECTORY_LISTS else [value]):
                verify_git_path(Path(path), key, folders)
        # HOME is the stage: curl reads ~/.netrc, and Git a configuration of its own.
        return env | {
            'PATH': os.environ.get('PATH', os.defpath),
            'HOME': str(self.folder),
            'LC_ALL': 'C',
            'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_CONFIG_GLOBAL': os.devnull,
            'GIT_ALLOW_PROTOCOL': GIT_PROTOCOLS,
            'GIT_TERMINAL_PROMPT': '0',
            'GIT_NO_LAZY_FETCH': '1',
            'GIT_NO_REPLACE_OBJECTS': '1',
        }

    def size(self):
        total = 0
        for base, _, names in os.walk(self.folder):
            for name in names:
                with contextlib.suppress(FileNotFoundError):
                    total += os.lstat(os.path.join(base, name)).st_size
        return total

    def run(self, *words, repo=True):
        """Git's output. It is stopped when time is up or the stage, its output included, has grown too large."""
        settings = [*GIT_SETTINGS, *([f'credential.https://github.com.helper={self.helper}'] if self.helper else [])]
        argv = [self.git, *(['--git-dir', str(self.repo)] if repo else []), *[w for s in settings for w in ('-c', s)]]
        files = [self.folder / f'.{uuid.uuid4().hex}.{kind}' for kind in ('out', 'err')]
        problem = None
        try:
            with files[0].open('xb') as out, files[1].open('xb') as err:
                process = subprocess.Popen(
                    [*argv, *words],
                    cwd=self.folder,
                    env=self.env,
                    stdin=subprocess.DEVNULL,
                    stdout=out,
                    stderr=err,
                    start_new_session=True,
                )
                try:
                    while process.poll() is None and not problem:
                        if time.monotonic() > self.deadline:
                            problem = f'took longer than {FETCH_SECONDS} seconds'
                        elif self.size() > FETCH_BYTES:
                            problem = f'is larger than {FETCH_BYTES >> 20} MiB'
                        else:
                            with contextlib.suppress(subprocess.TimeoutExpired):
                                process.wait(0.05)
                finally:
                    with contextlib.suppress(ProcessLookupError, PermissionError):
                        os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
            if not problem and self.size() > FETCH_BYTES:
                problem = f'is larger than {FETCH_BYTES >> 20} MiB'
            if problem:
                raise ValueError(f'{self.url} {problem}; nothing was kept')
            if process.returncode:
                text = files[1].read_text(errors='replace').strip()
                raise GitFailed(f'git {words[0]} failed: {printable(redact(text))[-300:]}')
            return files[0].read_bytes()
        finally:
            for file in files:
                file.unlink(missing_ok=True)

    def entries(self, rel):
        where = '/'.join(filter(None, (self.sub, '' if rel == '.' else rel)))
        found = {}
        for row in self.run('ls-tree', '-z', '--long', f'{self.commit}:{where}').split(b'\0')[:-1]:
            facts, _, name = row.partition(b'\t')
            mode, kind, blob, size = facts.decode().split()
            kind = KINDS.get(mode, 'not a regular file')
            name = name.decode(errors='surrogateescape')
            found[name] = Entry(kind, mode == '100755', blob)
            self.sizes[blob] = int(size) if size.isdigit() else 0
        self.listed[rel] = found
        return found

    def read(self, rel, name, limit):
        blob = self.listed[rel][name].detail
        if self.sizes[blob] > limit:
            return b'\0' * (limit + 1)
        return self.run('cat-file', 'blob', blob)


class GitFailed(ValueError):
    pass


def collect(source):
    """(manifest, {path: File}) of the files the manifest names, and no others."""
    listed, files = {}, {}

    def entries(rel):
        if rel not in listed:
            listed[rel] = source.entries(rel)
        return listed[rel]

    def take(path, limit=MAX_FILE, tree=True):
        if path in files:
            return
        checked_path(path, 'The plugin')
        base, _, name = path.rpartition('/')
        # Each folder on the way is a real one: a source opens only those, and lists what it holds.
        for depth in range(path.count('/')):
            parent = '/'.join(path.split('/')[:depth]) or '.'
            step = entries(parent).get(path.split('/')[depth])
            if step is None or step.kind != 'folder':
                raise ValueError(f'{path}: {path.split("/")[depth]} is {step.kind if step else "missing"}')
        entry = entries(base or '.').get(name)
        if entry is None:
            raise ValueError(f'{path} is missing')
        if entry.kind == 'folder' and tree:
            for child in sorted(entries(path)):
                take(f'{path}/{child}')
            return
        if entry.kind != 'file':
            raise ValueError(
                f'{path} is {"a folder" if entry.kind == "folder" else entry.kind}; a plugin has files only'
            )
        if len(files) >= MAX_FILES:
            raise ValueError(f'the plugin has more than {MAX_FILES} files')
        data = source.read(base or '.', name, limit)
        if len(data) > limit:
            raise ValueError(f'{path} is larger than {limit >> 10} KiB')
        files[path] = File(data, entry.executable)
        if sum(len(f.data) for f in files.values()) > MAX_TOTAL:
            raise ValueError(f'the plugin is larger than {MAX_TOTAL >> 20} MiB')

    take(MANIFEST, MAX_MANIFEST, tree=False)
    manifest = parse(files[MANIFEST].data)
    for path in manifest['commands'].values():
        take(path, tree=False)
        files[path] = File(files[path].data, True)
    for path in manifest['include']:
        take(path)
    spelled = {}
    for path in files:
        for depth in range(1, path.count('/') + 2):
            part = '/'.join(path.split('/')[:depth])
            if spelled.setdefault(part.lower(), part) != part:
                raise ValueError(f'{spelled[part.lower()]} and {part} differ only in case')
    return manifest, files


# ---- What is installed ---------------------------------------------------------------------------------


def installed():
    """{name: {'digest', 'source'}} of the approved plugins. A record that can't be read is an error, never none."""
    path = root('active.json')
    try:
        data = json.loads(path.read_text()) if os.path.lexists(path) else {'schema': 1, 'plugins': {}}
        names = data['plugins']
        good = data['schema'] == 1 and set(data) == {'schema', 'plugins'}
        good = good and all(
            config.PLUGIN_NAME.fullmatch(name)
            and set(entry) == {'digest', 'source'}
            and DIGEST.fullmatch(entry['digest'])
            and source_text(entry['source'])
            for name, entry in names.items()
        )
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        good = False
    if not good:
        raise ValueError(f'{path} is damaged; remove it, then add the plugins again')
    return names


def save(names):
    path = root('active.json')
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    write_managed(path, json.dumps({'schema': 1, 'plugins': names}, indent=2, sort_keys=True) + '\n', 0o600)


def found(names, name):
    if name not in names:
        raise ValueError(f'no plugin named {printable(name)}; see: jail plugin list')
    return names[name]


def stored(name, entry):
    """(manifest, files) of an installed plugin, as approved."""
    folder = root('store', entry['digest'])
    files = read_tree(verified(folder, entry['digest']))
    manifest = parse(files[MANIFEST].data)
    if manifest['name'] != name:
        raise ValueError(f'{folder} holds {manifest["name"]}, not {name}')
    return manifest, files


def damaged(name, entry):
    try:
        stored(name, entry)
    except (OSError, ValueError):
        return True
    return False


def compose(plugins):
    """The folder a container gets, from [(manifest, files)]: every plugin's files, and a link in bin per command. Two
    plugins with one command name are refused."""
    entries, owner = {}, {}
    for manifest, files in plugins:
        name = manifest['name']
        entries.update({f'plugins/{name}/{path}': entry for path, entry in files.items()})
        for command, path in manifest['commands'].items():
            if command in owner:
                raise ValueError(f'plugins {owner[command]} and {name} both have a command named {command}')
            owner[command] = name
            entries[f'bin/{command}'] = Link(f'../plugins/{name}/{path}')
    return entries


def enabled(profile):
    return config.profile_settings(profile)['plugins'] or []


def users(name):
    return sorted(p for p, s in ((config.load() or {}).get('profiles') or {}).items() if name in (s['plugins'] or ()))


def composed(names, active, replaced=None, partial=False):
    """What these plugins make together; replaced, {name: (manifest, files)}, stands in for what is stored. partial
    leaves out the ones that can't be used yet, so that several can be added back one after another."""
    chosen = []
    for name in names:
        if replaced and name in replaced:
            chosen.append(replaced[name])
        elif partial and (name not in active or damaged(name, active[name])):
            continue
        elif name in active:
            chosen.append(stored(name, active[name]))
        else:
            raise ValueError(
                f'{config.path()} enables plugin {name}, which is not installed; run jail plugin add, or take it out'
            )
    return compose(chosen)


def current(profile, write=True):
    """The digest of the profile's plugin set, its folder there when write is set; '' for a profile without plugins."""
    names = enabled(profile)
    if not names:
        return ''
    # So an update can't remove what is being read. Looking writes nothing, not even the lock file.
    with lock() if write or root('.lock').exists() else contextlib.nullcontext():
        entries = composed(names, installed())
        digest = tree_digest(entries)
        if write:
            keep(root('sets'), entries)
        elif os.path.lexists(root('sets') / digest):
            verified(root('sets') / digest, digest)
    return digest


def mounts(digest):
    """The container arguments for a set from current()."""
    return mount(verified(root('sets') / digest, digest), TARGET, True) if digest else []


# ---- What a profile lacks ------------------------------------------------------------------------------


def missing(manifest, profile):
    """What the plugin asks for and the profile doesn't give, each with the step that gives it. Nothing here grants."""
    settings = config.profile_settings(profile)
    table, where = policy.presets()[1], f'[profiles.{profile}] in {config.path()}'
    mode = settings['network_mode'] or 'relay'
    rows = []
    if mode == 'none' and (manifest['hosts'] or manifest['presets']):
        rows.append(f'network: profile {profile} sets network_mode = "none"')
    elif mode != 'none':
        names = policy.preset_names(settings['network'])
        reached = [(policy.name(d), int(d.get('port', 443))) for n in names for d in table[n]['destinations']]
        reached += [policy.host_port(h) for h in settings['allow_hosts'] or ()]

        def reaches(host, port):
            return (mode == 'open' and port == 443) or any(p == port and policy.covers(h, host) for h, p in reached)

        for preset in manifest['presets']:
            if preset not in table:
                rows.append(f'network preset {preset}: this Jail has none of that name')
            elif not all(reaches(policy.name(d), int(d.get('port', 443))) for d in table[preset]['destinations']):
                listed = ['default'] if settings['network'] is None else settings['network']
                wanted = ', '.join(config.quoted(n) for n in (*listed, preset))
                rows.append(f'network preset {preset}: set network = [{wanted}] in {where}')
        for host in manifest['hosts']:
            if not reaches(*policy.host_port(host)):
                project = '' if settings['network_strict'] else f', or run jail net allow {host} in the project'
                rows.append(f'host {host}: add it to allow_hosts of {where}{project}')
    if manifest['variables']:
        given, file = set(), settings['provider_env']
        if file:
            from jail_env import read_provider_input

            try:
                given = set(provider_variables(read_provider_input(plain(file), 'provider_env')))
            except (OSError, ValueError) as exc:
                rows.append(f'provider_env of {where} cannot be read: {printable(exc)}')
        for name in manifest['variables']:
            if name in given:
                continue
            if name in PROVIDER_KEYS:
                rows.append(f'variable {name}: put it in {file or f"a provider_env file, named in {where}"}')
            else:
                rows.append(f'variable {name}: Jail passes no such variable; set it in the session')
    return rows


def doctor():
    """jail doctor's row: the plugins the profiles enable, and what each still lacks."""
    profiles = {p: s['plugins'] for p, s in ((config.load() or {}).get('profiles') or {}).items() if s['plugins']}
    if not profiles:
        return 'n/a', 'no profile enables a plugin'
    lacks = []
    for profile, names in sorted(profiles.items()):
        current(profile, write=False)
        for name in names:
            rows = missing(stored(name, installed()[name])[0], profile)
            lacks += [f'{name} in profile {profile}: {row}' for row in rows]
    text = ', '.join(f'{p}: {" ".join(names)}' for p, names in sorted(profiles.items()))
    return ('pending', '; '.join(lacks)) if lacks else ('ok', text)


# ---- Checks in a disposable container ------------------------------------------------------------------

PROBE = """
import json, shutil, sys
want = json.loads(sys.argv[1])
found = lambda names: [n for n in names if shutil.which(n, path=want['path'])]
print(json.dumps({key: found(want[key]) for key in ('commands', 'requires')}))
"""


def bounded(backend, *words):
    """Run the engine for at most CHECK_SECONDS and CHECK_BYTES of output. A plugin writes the output, so none of it is
    kept beyond that, and it may hold any bytes."""
    process = subprocess.Popen(
        [*backend.command_prefix(), *words], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    kept, full = {}, threading.Event()

    def read(stream, name):
        data = b''
        while chunk := stream.read1(1 << 16):
            data += chunk
            if len(data) > CHECK_BYTES:
                full.set()
                process.kill()
                break
        kept[name] = data[:CHECK_BYTES].decode(errors='replace')

    readers = [
        threading.Thread(target=read, args=(stream, name), daemon=True)
        for stream, name in ((process.stdout, 'stdout'), (process.stderr, 'stderr'))
    ]
    for reader in readers:
        reader.start()
    try:
        process.wait(CHECK_SECONDS)
    except subprocess.TimeoutExpired:
        raise ValueError(f'the check did not finish in {CHECK_SECONDS} seconds') from None
    finally:
        process.kill()
        process.wait()
        for reader in readers:
            reader.join(5)
    if full.is_set():
        raise ValueError(f'the check printed more than {CHECK_BYTES >> 20} MiB')
    return subprocess.CompletedProcess(words, process.returncode, kept.get('stdout', ''), kept.get('stderr', ''))


def disposable(entry, *args, mounted=()):
    """Run in the installed image with no network, project, profile, credentials or host sockets."""
    import engine as engine_mod
    from jail_env import controller_image
    from launcher import CODEX_LABEL, ROOT
    from podman import docker

    backend = engine_mod.default_engine(runner=docker)
    name = 'jail-plugin-check-' + uuid.uuid4().hex[:12]
    try:
        return bounded(
            backend,
            'run',
            '--http-proxy=false',  # as podman.docker passes these two
            '--userns=keep-id',
            '--rm',
            '--log-driver=none',
            '--name',
            name,
            '--network=none',
            '--read-only',
            '--cap-drop=ALL',
            '--security-opt=no-new-privileges',
            '--security-opt=seccomp=' + str(ROOT / 'containers/codex-seccomp.json'),
            '--security-opt=' + CODEX_LABEL,
            f'--user={os.getuid()}:{os.getgid()}',
            '--pids-limit=256',
            '--memory=1g',
            '--tmpfs=/tmp:rw,nosuid,nodev,size=64m',
            '--tmpfs=/home/agent:rw,nosuid,nodev,size=64m,mode=1777',
            '--workdir=/home/agent',
            '-e',
            f'PATH={IMAGE_PATH}:{PLUGIN_BIN}',
            *mounted,
            '--entrypoint',
            entry,
            controller_image(),
            *args,
        )
    finally:
        backend.remove_container(name, force=True)


def ready():
    """The engine answers and has the installed image, before anything is fetched."""
    import engine as engine_mod
    import jail_env
    from podman import docker

    jail_env.ensure_engine()
    if not engine_mod.default_engine(runner=docker).image_exists(jail_env.controller_image()):
        raise ValueError('the Jail image is missing; run: jail setup')


def probe(manifest):
    """Refuse a command the image has; return the image commands the plugin asks for and the image lacks."""
    want = {'commands': list(manifest['commands']), 'requires': manifest['requires'], 'path': IMAGE_PATH}
    run = disposable('/opt/venv/bin/python', '-I', '-c', PROBE, json.dumps(want))
    try:
        has = json.loads(run.stdout) if run.returncode == 0 else None
        taken, there = has['commands'], has['requires']
    except (ValueError, KeyError, TypeError):
        raise ValueError(f'could not check the image: {printable((run.stderr or "").strip())[-300:]}') from None
    if taken:
        raise ValueError(f'the image already has {", ".join(taken)}; a plugin cannot provide it')
    return [c for c in manifest['requires'] if c not in there]


def run_check(manifest, files, stage):
    if not manifest['check']:
        return say('the plugin has no check of its own')
    folder = stage / 'set'
    fill(folder, compose([(manifest, files)]))
    command, *args = manifest['check']
    run = disposable(f'{PLUGIN_BIN}/{command}', *args, mounted=mount(folder, TARGET, True))
    if run.returncode:
        output = '\n'.join(map(printable, (run.stderr or run.stdout or '').strip().splitlines()))[-1500:]
        raise ValueError(f'the plugin failed its own check, so nothing was installed:\n{output}')
    say('the plugin passed its own check')


# ---- Approval ------------------------------------------------------------------------------------------


def approve(question):
    import cli

    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ValueError('this needs your approval at a terminal; nothing was changed')
    cli.drop_typed()  # an answer typed before the whole question was up is none
    print(question + ' [y/N] ', end='', file=sys.stderr, flush=True)
    try:
        return input().strip().lower() in ('y', 'yes')
    except EOFError:
        return False


def source_text(source):
    if source.get('kind') == 'git':
        inside = f', folder {source["path"]}' if source['path'] else ''
        return f'{source["url"]} at {source["commit"]}{inside}'
    if source.get('kind') == 'folder':
        return source['path']
    raise ValueError('unknown source')


def describe(manifest, files, source, digest):
    none = 'none'
    lines = [
        f'plugin       {manifest["name"]} {manifest["version"]}: {manifest["description"]}',
        f'source       {source_text(source)}',
        f'digest       {digest}',
        f'commands     {", ".join(f"{c} ({p})" for c, p in manifest["commands"].items())}',
        f'needs        {", ".join(manifest["requires"]) or none}',
        f'network      {", ".join((*manifest["presets"], *manifest["hosts"])) or none} (not granted)',
        f'variables    {", ".join(manifest["variables"]) or none} (not set)',
        f'check        {shlex.join(manifest["check"]) or none}',
        'files',
        *(f'  {len(f.data):>9}  {"x" if f.executable else "-"}  {path}' for path, f in sorted(files.items())),
    ]
    return '\n'.join(map(printable, lines))


def changes(old, new):
    """Every difference between two versions, as a diff where both are text. Only a newline ends a line, so no other
    character that a terminal breaks a line at can make two versions look the same."""

    def lines(file):
        try:
            text = file.data.decode() if file else ''
        except UnicodeDecodeError:
            return None
        return None if '\0' in text else text.split('\n')

    rows = []
    for path in sorted({*old, *new}):
        before, after = old.get(path), new.get(path)
        if before == after:
            continue
        what = 'removed' if not after else 'added' if not before else 'changed'
        rows.append(f'{what}: {path}')
        if before and after and before.executable != after.executable:
            rows.append(f'  now {"" if after.executable else "not "}executable')
        if max(len(f.data) for f in (before, after) if f) > DIFF_BYTES:
            rows.append(f'  larger than {DIFF_BYTES >> 10} KiB, so not shown here; read the staged file')
            continue
        a, b = lines(before), lines(after)
        if max(len(f.data.splitlines()) for f in (before, after) if f) > DIFF_LINES:
            rows.append(f'  more than {DIFF_LINES} lines, so not shown here; read the staged file')
            continue
        if a is None or b is None:
            rows.append('  binary contents')
            continue
        rows += difflib.unified_diff(a, b, 'before', 'after', lineterm='')
    # With backslashes doubled, no other text looks like an escape.
    return '\n'.join(printable(row.replace('\\', '\\\\')) for row in rows)


FORKS = (
    'The address does not prove who wrote this commit: GitHub also serves commits of forks under it. If you were given '
    'the commit ID, check that it is on a branch or tag of that repository.'
)
WARNING = (
    'A plugin runs with everything its profile has in Jail: the project, the sign-ins, provider variables and allowed '
    'hosts.'
)


@contextlib.contextmanager
def staging():
    root().mkdir(parents=True, exist_ok=True, mode=0o700)
    stage = Path(tempfile.mkdtemp(prefix='.stage-', dir=root()))
    try:
        yield stage
    finally:
        discard_stage(stage)


def fetch(url, ref, path, folder):
    folder.mkdir(mode=0o700)
    try:
        return Commit(url, ref, path, folder)
    except GitFailed as exc:
        private = 'could not read Username' in str(exc) or 'uthentication' in str(exc) or 'terminal prompts' in str(exc)
        if not private or urlsplit(url).hostname != 'github.com':
            raise
        say('GitHub asks for a sign-in: the repository is private, or is not there')
        if not approve("Let Git use gh's own sign-in for github.com in this one fetch?"):
            raise
    kept = [f'{k}={os.environ[k]}' for k in ('HOME', 'XDG_CONFIG_HOME', 'GH_CONFIG_DIR') if os.environ.get(k)]
    helper = '!' + shlex.join(['/usr/bin/env', *kept, hosttools.find('gh'), 'auth', 'git-credential'])
    shutil.rmtree(folder)
    folder.mkdir(mode=0o700)
    return Commit(url, ref, path, folder, helper)


def read_source(source, ref, path, stage):
    """The (manifest, files, source record) of what the operator named, with the files also in stage/files to read."""
    if ref is not None and not COMMIT.fullmatch(ref):
        raise ValueError('--ref takes a full 40-character commit ID')
    if path:
        checked_path(path, '--path')
    if source.startswith(('http:', 'https:')) or '://' in source or re.match(r'[^/]*@[^/]*:', source):
        reader = fetch(checked_url(source), ref, path or '', stage / 'git')
    elif ref is not None:
        raise ValueError('--ref is for a Git address; a folder has no commit to pin')
    else:
        reader = Folder(source, path or '')
    try:
        manifest, files = collect(reader)
    finally:
        if isinstance(reader, Folder):
            reader.close()
    fill(stage / 'files', files)
    return manifest, files, reader.record


def accept(manifest, files, source, stage, question, *shown):
    """Show the stage, ask, and return the very files that were shown, read back from the stage."""
    lacking = probe(manifest)
    digest = tree_digest(files)
    for row in shown:
        print(row, file=sys.stderr)
    print(describe(manifest, files, source, digest), file=sys.stderr)  # after the differences
    if source['kind'] == 'git':
        print(FORKS, file=sys.stderr)
    if lacking:
        print(f'the image has no {", ".join(lacking)}', file=sys.stderr)
    print(printable(f'source {source_text(source)}, digest {digest}'), file=sys.stderr)  # after a long file list
    print(f'Read the files in {stage / "files"} before you answer. {WARNING}', file=sys.stderr)
    if not approve(question):
        return None
    files = read_tree(stage / 'files')
    if tree_digest(files) != digest:
        raise ValueError('the staged files changed while they were shown; nothing was installed')
    run_check(manifest, files, stage)
    return files


def default_profile():
    return (config.load() or {}).get('default') or 'default'


def add(args):
    ready()
    with staging() as stage:
        manifest, files, source = read_source(args.source, args.ref, args.path, stage)
        name = manifest['name']
        if (old := installed().get(name)) and not damaged(name, old):
            raise ValueError(f'plugin {name} is installed already; use jail plugin update {name}, or remove it first')
        profile = default_profile()
        lacks = [f'profile {profile} lacks {row}' for row in missing(manifest, profile)]
        # A plugin that was removed can still be named in config.toml, so adding it can reach those profiles.
        affected = users(name)
        reach = [f'profiles that enable {name} already: {", ".join(affected)}'] if affected else []
        approved = accept(manifest, files, source, stage, f'Install {name}?', *reach, *lacks)
        if approved is None:
            say('nothing was installed')
            return 1
        with lock():
            active = installed()
            if active.get(name) != old:
                raise ValueError(f'plugin {name} was installed meanwhile; nothing was changed')
            validate_profiles(name, affected, active, (manifest, approved), partial=True)
            keep(root('store'), approved)
            save({**active, name: {'digest': tree_digest(approved), 'source': source}})
            if old:
                drop_unused(old['digest'])
    say(f'installed {name}; let a profile use it with: jail plugin enable {name} --profile PROFILE')
    return 0


def validate_profiles(name, affected, active, replacement, partial=False):
    """Every profile's whole set with the replacement in it, before anything changes."""
    if users(name) != affected:
        raise ValueError(f'the profiles that use {name} changed meanwhile; nothing was changed. Run the command again')
    for profile in affected:
        try:
            composed(enabled(profile), active, {name: replacement}, partial)
        except ValueError as exc:
            raise ValueError(f'profile {profile}: {exc}; nothing was changed') from exc


def update(args):
    old = dict(found(installed(), args.name))
    before = old['source']
    ready()
    with staging() as stage:
        git = before['kind'] == 'git'
        manifest, files, source = read_source(
            before['url'] if git else before['path'], args.ref, before['path'] if git else None, stage
        )
        name = manifest['name']
        if name != args.name:
            raise ValueError(f'the source now holds {name}, not {args.name}; nothing was changed')
        before = stored(name, old)[1]  # a damaged one is added again, not updated
        if tree_digest(files) == old['digest']:
            say(f'{name} has the approved files already; nothing was changed')
            return 0
        affected = users(name)
        validate_profiles(name, affected, installed(), (manifest, files))
        shown = [
            'changes',
            changes(before, files),
            f'profiles that get it: {", ".join(affected) or "none"}',
            *(f'profile {p} lacks {row}' for p in affected for row in missing(manifest, p)),
        ]
        approved = accept(manifest, files, source, stage, f'Update {name}?', *shown)
        if approved is None:
            say('nothing was changed')
            return 1
        with lock():
            active = installed()
            if active.get(name) != old:
                raise ValueError(f'plugin {name} changed meanwhile; nothing was changed. Run the command again')
            validate_profiles(name, affected, active, (manifest, approved))
            keep(root('store'), approved)
            save({**active, name: {'digest': tree_digest(approved), 'source': source}})
            drop_unused(old['digest'])
    say(f'updated {name}; a project gets it when its container next starts')
    return 0


def drop_unused(digest):
    """Remove a stored plugin once no record names it; a damaged record may name another plugin's."""
    if digest not in {e['digest'] for e in installed().values()}:
        drop(root('store', digest))


def remove(args):
    with lock():
        active = installed()
        entry = found(active, args.name)
        if profiles := users(args.name):
            raise ValueError(
                f'plugin {args.name} is enabled in {", ".join(profiles)}; first run: '
                + ', '.join(f'jail plugin disable {args.name} --profile {p}' for p in profiles)
            )
        save({n: e for n, e in active.items() if n != args.name})
        drop_unused(entry['digest'])
    say(f'removed {args.name}')
    return 0


def enable(args):
    profile = args.profile or default_profile()
    if profile != 'default' and profile not in ((config.load() or {}).get('profiles') or {}):
        raise ValueError(f'no profile named {printable(profile)} in {config.path()}; see: jail profile new')
    entry = found(installed(), args.name)
    manifest, files = stored(args.name, entry)

    def wanted(names):
        if args.name in names:
            raise ValueError(f'profile {profile} enables {args.name} already')
        return [*names, args.name]

    names = wanted(enabled(profile))
    composed(names, installed())
    print(describe(manifest, files, entry['source'], entry['digest']), file=sys.stderr)
    for row in missing(manifest, profile):
        print(f'profile {profile} lacks {row}', file=sys.stderr)
    print(f'profile {profile} then has: {", ".join(names)}. {WARNING}', file=sys.stderr)
    if not approve(f'Enable {args.name} in profile {profile}?'):
        say('nothing was changed')
        return 1

    def change(before):
        if wanted(before) != names:
            raise ValueError(f'profile {profile} changed meanwhile; nothing was changed. Run the command again')
        composed(names, active)
        return names

    with lock():
        active = installed()
        if active.get(args.name) != entry:
            raise ValueError(f'plugin {args.name} changed meanwhile; nothing was changed. Run the command again')
        config.set_plugins(profile, change)
    say(f'profile {profile} enables {args.name}; a project gets it when its container next starts')
    return 0


def disable(args):
    profile = args.profile or default_profile()

    def change(names):
        if args.name not in names:
            raise ValueError(f'profile {profile} does not enable {printable(args.name)}')
        return [n for n in names if n != args.name]

    config.set_plugins(profile, change)
    say(f'profile {profile} no longer enables {args.name}; a project loses it when its container next starts')
    return 0


def show(args):
    entry = found(installed(), args.name)
    print(describe(*stored(args.name, entry), entry['source'], entry['digest']))
    for profile in users(args.name):
        print(f'enabled in   {profile}')
    return 0


def list_plugins(args):
    for name, entry in sorted(installed().items()):
        version = 'damaged' if damaged(name, entry) else stored(name, entry)[0]['version']
        on = ', '.join(users(name)) or 'no profile'
        print(f'{name:20} {version}  {entry["digest"][:12]}  {on}  {printable(source_text(entry["source"]))}')
    return 0


def add_parser(sub):
    plugin = sub.add_parser('plugin', help='manage Jail commands and native agent plugins')
    actions = plugin.add_subparsers(dest='plugin_action', required=True)
    native_plugins.add_parser(actions)
    for name, text in (
        ('add', 'fetch a plugin, show it and install it once you approve'),
        ('list', 'the installed plugins'),
        ('show', "a plugin's source, commands and files"),
        ('update', 'fetch a plugin again, show what changed and install it once you approve'),
        ('remove', 'remove a plugin that no profile enables'),
        ('enable', 'let a profile use a plugin'),
        ('disable', 'stop a profile using a plugin'),
    ):
        action = actions.add_parser(name, help=text)
        if name == 'add':
            action.add_argument('source', help='an https:// Git address or a local folder')
            action.add_argument('--path', help='the folder of the plugin inside the source')
        elif name != 'list':
            action.add_argument('name')
        if name in ('add', 'update'):
            action.add_argument('--ref', help='a full commit ID (default: the newest commit)')
            action.add_argument('--connection')
        if name in ('enable', 'disable'):
            action.add_argument('--profile', help='default: the [defaults] profile of config.toml')


def command(args):
    from podman import engine_operation

    if args.plugin_action == 'native':
        return native_plugins.command(args)
    run = {'list': list_plugins}.get(args.plugin_action) or globals()[args.plugin_action]
    with engine_operation():
        return run(args)

"""~/.config/jail/config.toml: Jail's host configuration, by scope (host, defaults, profiles, projects).

Optional: without the file, Jail behaves exactly as before it existed. With it, parsing is strict: a
missing or unknown schema version, an unknown key, a malformed value or a reference to a profile the file
doesn't define is an error, never a fallback to another identity. The file lives in a folder no container
may mount (paths.config_dir, invariant 3).

  version = 1
  [host]
  resources = { reserve_gib = 1, min_vm_cpus = 4, min_vm_gib = 8 }     # same keys as resources.json
  [defaults]
  profile = "personal"
  [profiles.work]
  privacy = "strict"                       # or "standard"; unset keeps the profile's settings.json markers
  codex = { chatgpt_workspace = "<uuid>" }
  [projects."~/work/api"]
  profile = "work"

Which profile a project uses: --profile, then its [projects] entry, then [defaults] profile, then what
Jail did before (the shared container's last profile, or "default").
"""

from __future__ import annotations

import fcntl
import json
import math
import os
import re
import stat
import tempfile
import tomllib
import uuid
from pathlib import Path

import policy
from paths import config_dir

VERSION = 1
PROFILE_NAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}')
RESOURCE_KEYS = ('reserve_gib', 'pids', 'min_vm_cpus', 'min_vm_gib')
PRIVACY = ('standard', 'strict')


def path():
    return config_dir() / 'config.toml'


def fail(message):
    raise ValueError(f'{path()}: {message}')


def only(table, allowed, where):
    if not isinstance(table, dict):
        fail(f'{where} must be a table')
    for key in table:
        if key not in allowed:
            fail(f'unknown setting {where} {key}')


def number(value, where):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        fail(f'{where} must be a non-negative number')
    return value


def normal(project):
    """How a project path is compared: ~ expanded, symlinks resolved, trailing slashes dropped."""
    return str(Path(os.path.expanduser(str(project))).resolve())


def project_key(text):
    if not Path(os.path.expanduser(text)).is_absolute():
        fail(f'[projects."{text}"] must be an absolute path or start with ~')
    return normal(text)


def workspace_id(value):
    try:
        return str(uuid.UUID(value)) if isinstance(value, str) and len(value) == 36 else None
    except ValueError:
        return None


def validate(data):
    """The checked configuration: {'resources', 'default', 'profiles', 'projects'}."""
    only(data, ('version', 'host', 'defaults', 'profiles', 'projects'), 'the top level:')
    if type(data.get('version')) is not int or data['version'] != VERSION:
        fail(f'version must be {VERSION}')
    host = data.get('host', {})
    only(host, ('resources',), '[host]')
    resources = host.get('resources', {})
    only(resources, RESOURCE_KEYS, '[host] resources:')
    resources = {k: number(v, f'[host] resources.{k}') for k, v in resources.items()}
    for section in ('profiles', 'projects'):
        if not isinstance(data.get(section, {}), dict):
            fail(f'{section} must be a table of tables')
    profiles = {}
    for name, table in data.get('profiles', {}).items():
        where = f'[profiles.{name}]'
        if not PROFILE_NAME.fullmatch(name):
            fail(f'{where}: invalid profile name')
        only(table, ('privacy', 'codex', 'network', 'github_app', 'provider_env', 'ca_file', 'managed_settings'), where)
        privacy = table.get('privacy')
        if privacy is not None and privacy not in PRIVACY:
            fail(f'{where} privacy must be "standard" or "strict"')
        codex = table.get('codex', {})
        only(codex, ('chatgpt_workspace',), f'{where} codex:')
        workspace = codex.get('chatgpt_workspace')
        if workspace is not None and not workspace_id(workspace):
            fail(f'{where} codex.chatgpt_workspace must be a ChatGPT workspace ID')
        network = table.get('network')
        if network is not None:
            if not isinstance(network, list) or not network or not all(isinstance(n, str) for n in network):
                fail(f'{where} network must be a list of preset names, such as ["default", "github-extended"]')
            try:
                network = policy.preset_names(network)
            except ValueError as exc:
                fail(f'{where} network: {exc}')
        app = table.get('github_app')
        if app is not None and (not isinstance(app, str) or not PROFILE_NAME.fullmatch(app)):
            fail(f'{where} github_app must be the name of an App from jail github configure --app')
        files = {}
        for key in ('provider_env', 'ca_file', 'managed_settings'):
            value = table.get(key)
            if value is not None:
                if not isinstance(value, str) or not Path(os.path.expanduser(value)).is_absolute():
                    fail(f'{where} {key} must be an absolute path or start with ~')
                files[key] = os.path.expanduser(value)  # checked (exists, outside Jail's folders) where it's used
        profiles[name] = {
            'privacy': privacy,
            'workspace': workspace_id(workspace) if workspace else None,
            'network': network,
            'github_app': app,
            'provider_env': files.get('provider_env'),
            'ca_file': files.get('ca_file'),
            'managed_settings': files.get('managed_settings'),
        }

    def known(name, where):
        if not isinstance(name, str) or (name not in profiles and name != 'default'):
            fail(f'{where} names profile {name!r}, which has no [profiles.{name}] table')
        return name

    defaults = data.get('defaults', {})
    only(defaults, ('profile',), '[defaults]')
    default = known(defaults['profile'], '[defaults] profile') if 'profile' in defaults else None
    projects = {}
    for text, table in data.get('projects', {}).items():
        where = f'[projects."{text}"]'
        only(table, ('profile', 'allow_hosts'), where)
        key = project_key(text)
        if key in projects:
            fail(f'{where} names the same project as another [projects] entry')
        hosts = table.get('allow_hosts')
        if hosts is not None:
            if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
                fail(f'{where} allow_hosts must be a list of host names, such as ["api.example.com"]')
            try:
                hosts = [':'.join(map(str, policy.host_port(h))).removesuffix(':443') for h in hosts]
            except ValueError as exc:
                fail(f'{where} allow_hosts: {exc}')
        projects[key] = {
            'profile': known(table['profile'], f'{where} profile') if 'profile' in table else None,
            'allow_hosts': hosts,
        }
    return {'resources': resources, 'default': default, 'profiles': profiles, 'projects': projects}


def load():
    """The validated configuration, or None when there is no config.toml."""
    file = path()
    try:
        info = file.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        fail('must be a regular file, not a symlink or folder')
    try:
        data = tomllib.loads(file.read_text())
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        fail(f'not valid TOML: {exc}')
    return validate(data)


def resources():
    """[host] resources, which take precedence over the older resources.json."""
    config = load()
    return config['resources'] if config else {}


def profile_for(project, chosen=None):
    """(profile, source) for a project: source is 'flag', 'project', 'default' or None (nothing configured)."""
    config = load()  # read even with a flag, so a broken file is always reported
    if chosen:
        return chosen, 'flag'
    if not config:
        return None, None
    entry = config['projects'].get(normal(project))
    if entry and entry['profile']:
        return entry['profile'], 'project'
    if config['default']:
        return config['default'], 'default'
    return None, None


# Claude Code's managed-settings path on Linux. A profile's managed_settings file is mounted there read-only, so
# the agent can't change the policy its Claude Code enforces.
MANAGED_SETTINGS = '/etc/claude-code/managed-settings.json'


def _strict_constant(name):
    raise ValueError(f'{name} is not JSON')


def check_managed_settings(data, where):
    """Refuse a managed_settings file Claude Code couldn't read as a policy: it must be a strict JSON object
    (Python's parser alone would accept NaN and Infinity, which Claude Code refuses)."""
    try:
        value = json.loads(data, parse_constant=_strict_constant)
    except (UnicodeDecodeError, ValueError):
        value = None
    if not isinstance(value, dict):
        raise ValueError(f'{where}: must be a JSON object of Claude Code settings')


def refuse_writable_managed_settings(path, project, where):
    """The agent must not be able to edit its own policy: refuse a managed_settings file in or around the project,
    which the container mounts writable."""
    from paths import overlaps

    if overlaps(path, project):
        raise ValueError(f'{where}: is inside the project, where the agent could change it; keep it outside')


UNSET = {
    'privacy': None,
    'workspace': None,
    'network': None,
    'github_app': None,
    'provider_env': None,
    'ca_file': None,
    'managed_settings': None,
}


def profile_settings(profile):
    """{'privacy', 'workspace', 'network', 'github_app', 'provider_env', 'ca_file', 'managed_settings'} for a
    profile; None values when unset or unconfigured."""
    config = load()
    return (config or {}).get('profiles', {}).get(profile, UNSET)


def network(profile):
    """The profile's network presets (expanded), or None for the reviewed default set."""
    return profile_settings(profile)['network']


def github_app(profile):
    """Which configured GitHub App the profile's projects get tokens from."""
    return profile_settings(profile)['github_app'] or 'default'


def allow_hosts(project):
    """Extra hosts for the project's shared container from [projects], or None when the file doesn't set them."""
    entry = (load() or {}).get('projects', {}).get(normal(project))
    return entry['allow_hosts'] if entry else None


def strict_privacy(profile):
    """True or False when the profile sets privacy here, None to keep its settings.json markers."""
    privacy = profile_settings(profile)['privacy']
    return None if privacy is None else privacy == 'strict'


# ---- Writing (jail profile new|use) -------------------------------------------------------------------
# Edits are textual, so your comments and layout survive. Each one is checked by parsing and validating the
# result before it replaces the file atomically, under a lock; anything Jail can't place safely is refused
# with what to add by hand.


def quoted(text):
    """A TOML basic string. JSON's escapes are valid TOML; ensure_ascii=False keeps characters outside the BMP
    as themselves (TOML refuses JSON's surrogate-pair escapes), and DEL, which TOML forbids raw, is escaped."""
    return json.dumps(str(text), ensure_ascii=False).replace('\x7f', '\\u007F')


def edit(change):
    """Apply change(text) -> new text to config.toml under the lock; the result must validate."""
    file = path()
    folder = file.parent
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    if folder.is_symlink():
        fail('its folder must not be a symlink')
    with open(folder / '.config.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if file.is_symlink() or (file.exists() and not file.is_file()):
            fail('must be a regular file, not a symlink or folder')
        if file.exists():
            load()  # never rewrite a file that's already invalid, even when the edit would hide the problem
            text = file.read_text()
        else:
            text = f'version = {VERSION}\n'
        new = change(text)
        try:
            validate(tomllib.loads(new))
        except tomllib.TOMLDecodeError as exc:  # pragma: no cover - a bug in the edit, never user input
            fail(f'Jail could not update it safely ({exc}); edit it by hand')
        fd, temp = tempfile.mkstemp(prefix='.config.', dir=folder)
        try:
            with os.fdopen(fd, 'w') as stream:
                stream.write(new)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temp, 0o600)
            os.replace(temp, file)
        except BaseException:
            Path(temp).unlink(missing_ok=True)
            raise


def table_header(kind, key):
    """A regex for a [kind."key"] or [kind.key] header line, however it's quoted or spaced."""
    names = [re.escape(quoted(key)), re.escape("'" + key + "'")]
    if re.fullmatch(r'[A-Za-z0-9_-]+', key):
        names.append(re.escape(key))
    return re.compile(rf'^[ \t]*\[[ \t]*{kind}[ \t]*\.[ \t]*(?:{"|".join(names)})[ \t]*\][ \t]*(?:#.*)?$', re.M)


def add_profile(name):
    if not PROFILE_NAME.fullmatch(name) or name == 'default':
        raise ValueError(f'{name!r} is not a profile name you can create')

    def change(text):
        if name in (tomllib.loads(text).get('profiles') or {}):
            raise ValueError(f'profile {name} is already in {path()}')
        return text.rstrip('\n') + f'\n\n[profiles.{quoted(name)}]\n'

    edit(change)


def place(text, kind, key, setting, literal, replace=True):
    """text with [kind."key"] setting = literal: the line replaced (keeping its comment) when replace is set,
    added at the top of the table when missing, or the table added when there is none. An entry written
    in a form Jail can't edit (such as an inline table) is refused, naming what to set by hand."""
    data = tomllib.loads(text)
    same = (lambda k: normal(k) == normal(key)) if kind == 'projects' else (lambda k: k == key)
    keys = [k for k in (data.get(kind) or {}) if same(k)]
    if not keys:
        return text.rstrip('\n') + f'\n\n[{kind}.{quoted(key)}]\n{setting} = {literal}\n'
    if setting in data[kind][keys[0]] and not replace:
        return text
    header = table_header(kind, keys[0]).search(text)
    if not header:
        raise ValueError(f'{path()} has {kind} {key} in a form Jail can\'t edit; set its {setting} = {literal} by hand')
    end = re.compile(r'^[ \t]*\[', re.M).search(text, header.end())
    body = text[header.end() : end.start() if end else len(text)]
    line = re.compile(
        rf'^[ \t]*{re.escape(setting)}[ \t]*=[ \t]*(?:"(?:[^"\\\n]|\\.)*"|\'[^\'\n]*\')?[ \t]*(#.*)?$', re.M
    )
    if setting in data[kind][keys[0]]:
        if not line.search(body):
            raise ValueError(f'{path()} sets {kind} {key} {setting} in a form Jail can\'t edit; change it by hand')
        body = line.sub(lambda m: f'{setting} = {literal}' + (f'  {m[1]}' if m[1] else ''), body, 1)
    else:
        body = f'\n{setting} = {literal}' + body
    return text[: header.end()] + body + (text[end.start() :] if end else '')


def use_profile(project, profile):
    """Map a project to a profile: replace its [projects] entry's profile, or add an entry."""
    project = normal(project)

    def change(text):
        data = tomllib.loads(text)
        if profile != 'default' and profile not in (data.get('profiles') or {}):
            raise ValueError(f'profile {profile} is not in {path()}; create it with: jail profile new {profile}')
        return place(text, 'projects', project, 'profile', quoted(profile))

    edit(change)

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
  plugins = ["name"]                       # installed with jail plugin add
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
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

import policy
from paths import config_dir, resolved_path

VERSION = 1
PROFILE_NAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}')
PLUGIN_NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')
RESOURCE_KEYS = ('reserve_gib', 'pids', 'min_vm_cpus', 'min_vm_gib')
PRIVACY = ('standard', 'strict')
NETWORK_MODES = ('relay', 'open', 'none')
IMAGES = ('env', 'lean', 'dev')  # the official images (install.VARIANTS)
TEMPLATES_FILE = Path(__file__).resolve().parents[1] / 'profiles' / 'templates.json'
PROVIDERS_FILE = TEMPLATES_FILE.with_name('providers.json')
# What a template may set: nothing tied to one machine or account (a GitHub App, a provider file, a CA, a pin).
TEMPLATE_KEYS = ('privacy', 'network', 'network_mode', 'network_strict')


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
    return str(resolved_path(project))


def project_key(text):
    if not Path(os.path.expanduser(text)).is_absolute():
        fail(f'[projects."{text}"] must be an absolute path or start with ~')
    return normal(text)


def workspace_id(value):
    try:
        return str(uuid.UUID(value)) if isinstance(value, str) and len(value) == 36 else None
    except ValueError:
        return None


def configured_hosts(value, where):
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(h, str) for h in value):
        fail(f'{where} allow_hosts must be a list of host names, such as ["api.example.com"]')
    try:
        return [':'.join(map(str, policy.host_port(h))).removesuffix(':443') for h in value]
    except ValueError as exc:
        fail(f'{where} allow_hosts: {exc}')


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

    def image(table, where):
        if table.get('image') not in (None, *IMAGES):
            fail(f'{where} image must be one of {", ".join(IMAGES)}')
        return table.get('image')

    for section in ('profiles', 'projects'):
        if not isinstance(data.get(section, {}), dict):
            fail(f'{section} must be a table of tables')
    profiles = {}
    for name, table in data.get('profiles', {}).items():
        where = f'[profiles.{name}]'
        if not PROFILE_NAME.fullmatch(name):
            fail(f'{where}: invalid profile name')
        only(
            table,
            (
                'privacy',
                'codex',
                'network',
                'network_mode',
                'network_strict',
                'allow_hosts',
                'github_app',
                'provider_env',
                'ca_file',
                'managed_settings',
                'image',
                'plugins',
            ),
            where,
        )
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
            if not isinstance(network, list) or not all(isinstance(n, str) for n in network):
                fail(f'{where} network must be a list of preset names, such as ["default", "github-extended"]')
            if not network and not table.get('allow_hosts'):
                fail(f'{where} network must be a list with a preset, unless allow_hosts lists a host')
            try:
                network = policy.preset_names(network)
            except ValueError as exc:
                fail(f'{where} network: {exc}')
        mode = table.get('network_mode')
        if mode is not None and mode not in NETWORK_MODES:
            fail(f'{where} network_mode must be "relay", "open" or "none"')
        strict = table.get('network_strict')
        if strict is not None and type(strict) is not bool:
            fail(f'{where} network_strict must be true or false')
        if strict and mode == 'open':
            fail(f'{where} network_strict allows listed hosts only, so network_mode cannot be "open"')
        plugins = table.get('plugins')
        if plugins is not None and (
            not isinstance(plugins, list)
            or not all(isinstance(n, str) and PLUGIN_NAME.fullmatch(n) for n in plugins)
            or len(set(plugins)) != len(plugins)
        ):
            fail(f'{where} plugins must be a list of different plugin names, such as ["formatter"]')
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
            'network_mode': mode,
            'network_strict': strict,
            'allow_hosts': configured_hosts(table.get('allow_hosts'), where),
            'github_app': app,
            'image': image(table, where),
            'provider_env': files.get('provider_env'),
            'ca_file': files.get('ca_file'),
            'managed_settings': files.get('managed_settings'),
            'plugins': plugins,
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
        only(table, ('profile', 'allow_hosts', 'image'), where)
        key = project_key(text)
        if key in projects:
            fail(f'{where} names the same project as another [projects] entry')
        projects[key] = {
            'profile': known(table['profile'], f'{where} profile') if 'profile' in table else None,
            'allow_hosts': configured_hosts(table.get('allow_hosts'), where),
            'image': image(table, where),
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
MANAGED_SOURCE = '/run/jail-operator-settings.json'


def _strict_constant(name):
    raise ValueError(f'{name} is not JSON')


def check_managed_settings(data, where):
    """Refuse a managed_settings file Claude Code couldn't read as a policy: it must be a strict JSON object
    (Python's parser alone would accept NaN and Infinity, which Claude Code refuses)."""
    try:
        value = json.loads(data.decode('utf-8'), parse_constant=_strict_constant)
    except (UnicodeDecodeError, ValueError):
        value = None
    if not isinstance(value, dict):
        raise ValueError(f'{where}: must be a JSON object of Claude Code settings')
    return value


def refuse_writable_managed_settings(path, project, where):
    """The agent must not be able to edit its own policy: refuse a managed_settings file in or around the project,
    which the container mounts writable."""
    from paths import overlaps

    if overlaps(path, project):
        raise ValueError(f'{where}: is inside the project, where the agent could change it; keep it outside')


UNSET = dict.fromkeys(
    (
        'privacy',
        'workspace',
        'network',
        'network_mode',
        'network_strict',
        'allow_hosts',
        'github_app',
        'provider_env',
        'ca_file',
        'managed_settings',
        'image',
        'plugins',
    )
)


def profile_settings(profile):
    """A profile's settings, with None for each unset field."""
    config = load()
    return (config or {}).get('profiles', {}).get(profile, UNSET)


def github_app(profile):
    """Which configured GitHub App the profile's projects get tokens from."""
    return profile_settings(profile)['github_app'] or 'default'


def allow_hosts(project):
    """Extra hosts for the project's shared container from [projects], or None when the file doesn't set them."""
    entry = (load() or {}).get('projects', {}).get(normal(project))
    return entry['allow_hosts'] if entry else None


def network_mode(profile):
    """How the profile's containers reach the network: 'relay' unless it says otherwise."""
    return profile_settings(profile)['network_mode'] or 'relay'


def network_strict(profile):
    """Whether the profile's containers reach only its own presets and hosts, with no other source added."""
    return bool(profile_settings(profile)['network_strict'])


def image(project, profile):
    """The official image a project starts with when it has no saved choice, or None when the file doesn't set one."""
    entry = (load() or {}).get('projects', {}).get(normal(project)) or {}
    return entry.get('image') or profile_settings(profile)['image']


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


def edit(change, create=False):
    """Apply change(text) -> new text to config.toml under the lock; the result must validate. With create, only a file
    that isn't there yet is written."""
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
            if create:
                os.link(temp, file)  # unlike a replace, never over a file an editor made meanwhile
                os.unlink(temp)
            else:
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


def one_line(text):
    """Whether a catalog's text can be printed to a terminal as is: no line break or control character."""
    return isinstance(text, str) and bool(text.strip()) and text == text.strip() and text.isprintable()


def catalog(file, kind, bad):
    """The entries of a JSON file that ships with Jail, under kind, parsed as strictly as config.toml."""

    def no_repeats(pairs):
        # JSON keeps the last of two equal keys; here, as in config.toml, a repeated key is an error.
        table = dict(pairs)
        if len(table) != len(pairs):
            raise ValueError('a key is repeated')
        return table

    try:
        data = json.loads(file.read_text(), object_pairs_hook=no_repeats)
    except (OSError, ValueError) as exc:
        bad(f'cannot be read ({exc})')
    if not isinstance(data, dict) or type(data.get('schema')) is not int or data['schema'] != 1:
        bad(f'must be an object with schema 1 and a {kind} object')
    if not isinstance(data.get(kind), dict):
        bad(f'must be an object with schema 1 and a {kind} object')
    for key in data:
        if key not in ('schema', 'about', kind):
            bad(f'unknown key {key}')
    for name in data[kind]:
        if not PROFILE_NAME.fullmatch(name):
            bad(f'invalid {kind.removesuffix("s")} name {name!r}')
    return data[kind]


def templates():
    """The reviewed profile templates, {name: {'name', 'about', 'risk', 'settings'}} in the file's order. Each template's
    settings must be ones a [profiles] table accepts."""

    def bad(message):
        raise ValueError(f'{TEMPLATES_FILE}: {message}')

    found = {}
    for name, entry in catalog(TEMPLATES_FILE, 'templates', bad).items():
        if not isinstance(entry, dict) or set(entry) != {'about', 'risk', 'settings'}:
            bad(f'template {name} must have about, risk and settings, and nothing else')
        for key in ('about', 'risk'):
            if not one_line(entry[key]):
                bad(f'template {name} {key} must be one line of text')
        settings = entry['settings']
        if not isinstance(settings, dict) or not settings:
            bad(f'template {name} settings must be a table with at least one setting')
        for key, value in settings.items():
            if key not in TEMPLATE_KEYS:
                bad(f'template {name} may not set {key}; a template sets only {", ".join(TEMPLATE_KEYS)}')
            # The shapes setting_line writes. A null would pass validate() as "unset" and write nothing.
            if not isinstance(value, (str, bool)) and not (
                isinstance(value, list) and all(isinstance(v, str) for v in value)
            ):
                bad(f'template {name} {key} must be a string, true, false or a list of strings')
        try:
            validate({'version': VERSION, 'profiles': {name: settings}})
        except ValueError as exc:
            bad(f'template {name}: {str(exc).removeprefix(f"{path()}: ")}')
        found[name] = {'name': name, 'about': entry['about'], 'risk': entry['risk'], 'settings': settings}
    return found


def template(name):
    """One template by name, read and checked once; an unknown name is an error that says where to look."""
    found = templates()
    if name not in found:
        raise ValueError(f'no profile template named {name!r}; see: jail profile templates')
    return found[name]


def providers():
    """The reviewed provider presets, {name: entry} in the file's order. Each has only public facts: hosts, variable
    names with placeholders, and the provider's public addresses."""
    import session

    def bad(message):
        raise ValueError(f'{PROVIDERS_FILE}: {message}')

    def address(where, url, hosts):
        try:
            parts = urlsplit(url) if one_line(url) and ' ' not in url else None
            good = parts and parts.scheme == 'https' and parts.netloc == parts.hostname and parts.hostname in hosts
        except ValueError:
            good = False
        if not good or '?' in url or '#' in url:
            bad(f'{where} must be an https address on one of its hosts')

    found = {}
    for name, entry in catalog(PROVIDERS_FILE, 'providers', bad).items():
        where = f'provider {name}'
        needed = {'about', 'hosts', 'env', 'guides', 'read'}
        if not isinstance(entry, dict) or not needed <= set(entry) <= needed | {'codex_base_url'}:
            bad(f'{where} must have about, hosts, env, guides and read, and nothing else but codex_base_url')
        if not one_line(entry['about']):
            bad(f'{where} about must be one line of text')
        try:
            date.fromisoformat(entry['read'])
        except (TypeError, ValueError):
            bad(f'{where} read must be a date')
        hosts = entry['hosts']
        if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) for h in hosts):
            bad(f'{where} hosts must be a list of hostnames')
        for host in hosts:
            try:
                normal_form = policy.host_port(host) == (host, 443)
            except ValueError as exc:
                bad(f'{where} hosts: {exc}')
            if not normal_form:
                bad(f'{where} hosts: {host} must be a lowercase hostname without a port')
        env, guides, codex = entry['env'], entry['guides'], entry.get('codex_base_url')
        if not isinstance(guides, dict) or set(guides) != {'claude', *(['codex'] if 'codex_base_url' in entry else [])}:
            bad(f'{where} must have a claude guide, and a codex one only with codex_base_url')
        for url in guides.values():
            if not one_line(url) or ' ' in url or not url.startswith('https://'):
                bad(f'{where} guides must be https addresses')
        # Without its address, Claude Code sends the provider's key to Anthropic.
        if not isinstance(env, dict) or not {'ANTHROPIC_BASE_URL', 'ANTHROPIC_AUTH_TOKEN'} <= set(env):
            bad(f'{where} env needs ANTHROPIC_BASE_URL and ANTHROPIC_AUTH_TOKEN')
        for key, value in env.items():
            if key not in session.PROVIDER_KEYS or key == 'GH_TOKEN':
                bad(f'{where} env may not name {key}')
            if key == 'ANTHROPIC_BASE_URL':
                address(f'{where} {key}', value, hosts)
            elif (key, value) != ('ANTHROPIC_API_KEY', '') and not session.placeholder(value):
                bad(f'{where} env {key} must be a placeholder in angle brackets')
        if 'codex_base_url' in entry:
            address(f'{where} codex_base_url', codex, hosts)
        found[name] = {'name': name, **entry}
    return found


def provider(name):
    """One provider preset by name, read and checked once."""
    found = providers()
    if name not in found:
        raise ValueError(f'no provider preset named {name!r}; see: jail profile providers')
    return found[name]


def with_provider(profile, chosen, preset):
    """What a template, or none, becomes for a profile that uses one provider: ordinary settings, as in template(). A
    strict profile means one provider, so its presets go."""
    if not PROFILE_NAME.fullmatch(profile) or profile == 'default':
        raise ValueError(f'{profile!r} is not a profile name you can create')
    settings = dict(chosen['settings']) if chosen else {}
    if settings.get('network_mode') == 'none':
        raise ValueError(f'{chosen["name"]} reaches no model provider; leave out --provider')
    if settings.get('network_strict'):
        settings['network'] = []
    settings.update(allow_hosts=list(preset['hosts']), provider_env=key_file(profile))
    validate({'version': VERSION, 'profiles': {profile: settings}})
    replaced = ' (its network replaced)' if settings.get('network_strict') else ''
    source = f'{chosen["name"]} template{replaced} and the ' if chosen else ''
    return {
        'settings': settings,
        'source': f'{source}{preset["name"]} provider preset',
        'see': 'jail profile providers',
    }


def key_file(profile):
    return f'~/secure/{profile}.json'


def setting_line(key, value):
    """key = value as a TOML line, for the shapes a template's settings take: a string, a boolean or a list of
    strings."""
    if isinstance(value, bool):
        return f'{key} = {str(value).lower()}\n'
    if isinstance(value, str):
        return f'{key} = {quoted(value)}\n'
    return f'{key} = [{", ".join(quoted(v) for v in value)}]\n'


def profile_table(name, chosen=None):
    body = ''
    if chosen is not None:
        source = chosen.get('source') or f'{chosen["name"]} template'
        body = f'# From the {source} ({chosen.get("see", "jail profile templates")}).\n'
        body += ''.join(setting_line(key, value) for key, value in chosen['settings'].items())
    return f'\n\n[profiles.{quoted(name)}]\n{body}'


def start_with(name, chosen):
    """Create config.toml with one profile, from a template, as the default. Never changes a file already there."""
    table = profile_table(name, chosen)
    edit(lambda text: f'{text}\n[defaults]\nprofile = {quoted(name)}{table}', create=True)


def add_profile(name, chosen=None):
    """Add [profiles.name]: empty, or with the settings of chosen, a template from template(), written out so
    you can read and edit them. The caller resolves the template before it creates anything."""
    if not PROFILE_NAME.fullmatch(name) or name == 'default':
        raise ValueError(f'{name!r} is not a profile name you can create')

    def change(text):
        if name in (tomllib.loads(text).get('profiles') or {}):
            raise ValueError(f'profile {name} is already in {path()}')
        return text.rstrip('\n') + profile_table(name, chosen)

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
        rf'^[ \t]*{re.escape(setting)}[ \t]*=[ \t]*(?:"(?:[^"\\\n]|\\.)*"|\'[^\'\n]*\'|\[[^\]\n#]*\])?[ \t]*(#.*)?$',
        re.M,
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


def set_plugins(profile, change):
    """Replace a profile's plugins with change(the ones it has), read and written under one lock."""

    def write(text):
        profiles = tomllib.loads(text).get('profiles') or {}
        if profile != 'default' and profile not in profiles:
            raise ValueError(f'profile {profile} is not in {path()}; create it with: jail profile new {profile}')
        names = change(list((profiles.get(profile) or {}).get('plugins') or ()))
        return place(text, 'profiles', profile, 'plugins', f'[{", ".join(map(quoted, names))}]')

    edit(write)

"""Host-side relay policy: the network mode, reviewed presets, configured hosts, and project grants and denies.

Only host commands (jail net allow / deny) change a project's rules, which live in ~/.local/share/jail/policy/,
a folder no container mounts. The compiled policy goes into a directory mounted read-only into the relay
alone, replaced atomically so a running relay picks it up on its next check.
"""

from __future__ import annotations
import contextlib
import contextvars
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import time
import uuid
from pathlib import Path

from paths import data_dir, project_state_key as project_key, same_project, state_path_symlink

PRESETS_FILE = Path(__file__).resolve().parent / 'presets.json'
POLICY_NAME = 'policy.json'
ENGINES_NAME = 'engines.json'
SCHEMA_NAME = 'relay-schema'
# What a refresh of a running relay has to keep: raise it with any change there (a schema, a key, a record beside the
# policy). jail rollback leaves relays running only for a version whose form is at least this one.
POLICY_FORM = 1
FORM_NAME = 'policy-form'
MOUNT_VERIFY_TIMEOUT = 3.0
LOGS_KEPT = 20
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
DURATION = re.compile(r'([1-9][0-9]*)([smhd])')
UNITS = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}


# Second-level names that many country domains sell registrations under, as co.uk does. This refuses the common
# mistake only: it has no public suffix list, so github.io or k12.ca.us pass. Each shipped suffix is checked against
# that list in review, and its preset row records the result (public_suffix).
SECOND_LEVEL = {'asso', 'firm', 'gouv', 'info', 'muni', 'name', 'police', 'school'}


def presets():
    data = json.loads(PRESETS_FILE.read_text())
    for preset in data['presets'].values():
        for d in preset['destinations']:
            if 'suffix' in d:
                check_suffix(d['suffix'])
    return data['default'], data['presets']


def check_suffix(text):
    """Refuse a top-level domain, and the usual second-level ones of a country, as a preset's suffix."""
    try:
        host, _ = host_port(text)
    except ValueError:
        raise ValueError(f'{text}: not a name a preset can allow with its subdomains') from None
    labels = host.split('.')
    public = len(labels) == 2 and len(labels[1]) == 2 and (len(labels[0]) <= 3 or labels[0] in SECOND_LEVEL)
    if host != text or public:
        raise ValueError(f'{text}: not a name a preset can allow with its subdomains')


def name(row):
    """A row's destination as one name: a host, or *.SUFFIX for a suffix and every subdomain of it."""
    return '*.' + row['suffix'] if 'suffix' in row else row['host']


def named(text):
    return {'suffix': text[2:]} if text.startswith('*.') else {'host': text}


def covers(rule, text):
    """Whether a rule for one name also decides another. Whole labels only: *.example.com covers example.com and
    a.example.com, and not badexample.com."""
    if not rule.startswith('*.'):
        return rule == text
    inner, suffix = text.removeprefix('*.'), rule[2:]
    return inner == suffix or inner.endswith('.' + suffix)


def host_port(text):
    """Validate an exact public DNS name with an optional port; refuse wildcards and IP addresses."""
    text = text.strip().lower()
    if text.startswith('[') or text.count(':') > 1:
        address = text[1 : text.index(']')] if text.startswith('[') and ']' in text else text
        try:
            ipaddress.ip_address(address)
        except ValueError:
            raise ValueError(f'{text}: not a valid public hostname') from None
        raise ValueError(f'{text}: IP addresses are not allowed; use an exact hostname')
    host, _, port = text.partition(':')
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f'{text}: IP addresses are not allowed; use an exact hostname')
    if '*' in host:
        raise ValueError(f'{text}: wildcards are not allowed; list each exact hostname')
    labels = host.split('.')
    # The relay applies the same rules itself in open mode (relay.public_name).
    if len(host) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(l) for l in labels) or labels[-1][0].isdigit():
        raise ValueError(f'{text}: not a valid public hostname')
    if port and (not port.isdigit() or not 1 <= int(port) <= 65535):
        raise ValueError(f'{text}: invalid port')
    return host, int(port or 443)


def targets(target):
    """A preset's destinations, or a single host:port, as (name, port, reason) rows."""
    _, table = presets()
    if target in table:
        return [(name(d), int(d.get('port', 443)), d['reason']) for d in table[target]['destinations']]
    host, port = host_port(target)
    return [(host, port, 'granted with jail net allow')]


def user_content():
    """The destinations, as (name, port), that presets mark as places where anyone can publish."""
    _, table = presets()
    rows = [d for preset in table.values() for d in preset['destinations'] if d.get('user_content')]
    return {(name(d), int(d.get('port', 443))) for d in rows}


def suffix_rules():
    """[(project, name, port, 'allowed' or 'denied')] for each saved rule that names a suffix, which versions before
    suffix rules cannot read."""
    found = []
    for path in sorted(rules_dir().glob('*.json')):
        data = read_rules(path)
        for key, what in (('grants', 'allowed'), ('denies', 'denied')):
            rows = [(data['project'], name(r), r['port'], what) for r in data[key] if 'suffix' in r]
            found += dict.fromkeys(rows)
    return found


def duration(text):
    match = DURATION.fullmatch(text or '')
    if not match:
        raise ValueError(f'{text}: use a duration such as 30m, 2h or 1d')
    return int(match[1]) * UNITS[match[2]]


def rules_dir():
    return Path.home() / '.local/share/jail/policy'


def rules_path(project):
    return rules_dir() / (project_key(project) + '.json')


def log_dir(project):
    """Where the project's open-mode relays log allowed connections: host state that outlives each relay."""
    return data_dir() / 'net-logs' / project_key(project)


def make_log_dir(project):
    folder = log_dir(project)
    if link := state_path_symlink(folder):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    prune_logs(folder)
    return folder


def prune_logs(folder):
    """Keep the newest LOGS_KEPT logs of finished temporary runs. A run's session state goes after its relay, so a
    log whose session is still there is never deleted, and neither is the shared container's."""
    finished = {}
    with contextlib.suppress(OSError):  # a log that can't be removed never stops a start
        for path in folder.iterdir():
            match = re.fullmatch(r'([A-Za-z0-9-]+-temp-[A-Za-z0-9]+)\.jsonl(?:\.1)?', path.name)
            if match and not (data_dir() / 'sessions' / match[1]).exists():
                with contextlib.suppress(FileNotFoundError):  # another start of this project removed it
                    info = path.lstat()
                    if stat.S_ISREG(info.st_mode):
                        finished.setdefault(match[1], []).append((info.st_mtime_ns, path))
        newest = sorted(finished.values(), key=max, reverse=True)
        for files in newest[LOGS_KEPT:]:
            for _, path in sorted(files):
                path.unlink(missing_ok=True)


def load(project):
    path = rules_path(project)
    if not path.exists() and not path.is_symlink():
        return {'project': str(project), 'grants': [], 'denies': []}
    return read_rules(path)


def read_rules(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'{path} must be a regular file')
    data = json.loads(path.read_text())
    rows = (data.get('grants'), data.get('denies')) if isinstance(data, dict) else ()
    if not rows or not all(isinstance(r, list) for r in rows) or not isinstance(data.get('project'), str):
        raise ValueError(f'{path} is malformed')
    return data


def write_atomic(path, text, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f'{path} must be a regular file')
    temp = path.with_name(f'.{path.name}.{uuid.uuid4().hex}')
    try:
        with open(temp, 'x') as stream:
            stream.write(text)
        os.chmod(temp, mode)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def save(project, data):
    if same_project(data['project'], project):
        data = dict(data, project=str(project))
    write_atomic(rules_path(project), json.dumps(data, indent=2) + '\n')


@contextlib.contextmanager
def rules_lock(project):
    """Held across each read, change and save of a project's rules, so a concurrent allow can't write back a copy
    from before a deny and undo it."""
    path = rules_path(project).with_suffix('.lock')
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(path, 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def denied(data, host, port):
    """The deny that decides this name, None when there is none."""
    return next((d for d in data['denies'] if d['port'] == port and covers(name(d), host)), None)


def allow(project, target, seconds=None, now=None):
    """Grant a preset or host, permanently or for `seconds`. A deny always wins and must be removed first."""
    now = time.time() if now is None else now
    rows = targets(target)
    with rules_lock(project):
        data = load(project)
        blocked = [(f'{h}:{p}', d['source']) for h, p, _ in rows if (d := denied(data, h, p))]
        if blocked:
            by = ', '.join(dict.fromkeys(source for _, source in blocked))
            raise ValueError(
                f'{", ".join(h for h, _ in blocked)} is denied for this project (by jail net deny {by}); '
                'run jail net deny --remove first'
            )
        expires = now + seconds if seconds else None
        for host, port, reason in rows:
            data['grants'].append({**named(host), 'port': port, 'reason': reason, 'source': target, 'expires': expires})
        data['grants'] = [g for g in data['grants'] if not g['expires'] or g['expires'] > now]
        save(project, data)
    return rows


def deny(project, target, remove=False):
    rows = targets(target)
    with rules_lock(project):
        data = load(project)
        for host, port, _ in rows:
            data['denies'] = [d for d in data['denies'] if not (name(d) == host and d['port'] == port)]
            if not remove:
                data['denies'].append({**named(host), 'port': port, 'source': target})
                data['grants'] = [g for g in data['grants'] if not (g['port'] == port and covers(host, name(g)))]
        save(project, data)
    return rows


def drop(project, target):
    """Forget the saved grants and denies of one suffix, by its name, and nothing else; its (name, port, what) rows."""
    if not target.startswith('*.'):
        raise ValueError(f'{target}: name a suffix as jail net show does, such as *.example.org')
    with rules_lock(project):
        data = load(project)
        if not same_project(data['project'], project):
            raise ValueError(f"{rules_path(project)} holds the rules of {data['project']}; nothing was dropped")
        rows = []
        for key, what in (('grants', 'allowed'), ('denies', 'denied')):
            rows += [(target, r['port'], what) for r in data[key] if name(r) == target]
            data[key] = [r for r in data[key] if name(r) != target]
        if not rows:
            raise ValueError(f'no saved rule of this project names {target}')
        save(project, data)
    return rows


def withdraw(directory, project):
    """Leave a relay's policy directory without a policy, for a container that has no relay. A relay of it that still
    runs somewhere, as on another engine, then allows nothing; the record of those engines stays."""
    directory = Path(directory)
    for name in (POLICY_NAME, SCHEMA_NAME):
        (directory / name).unlink(missing_ok=True)
    note_project(directory, project)


def note_project(directory, project):
    meta = directory / 'project'
    if not meta.exists():
        write_atomic(meta, str(project) + '\n', 0o644)
    elif not meta.is_symlink() and meta.is_file():
        previous = meta.read_text().rstrip('\n')
        if previous != str(project) and same_project(previous, project):
            write_atomic(meta, str(project) + '\n', 0o644)


def relay_schema(directory):
    """The policy schema the folder's relay reads: the one its policy has, unless that is the schema 4 that stops an
    earlier relay (publish), recorded beside it then."""
    schema = read_compiled(directory)['schema']
    if schema == 4:
        try:
            recorded = (Path(directory) / SCHEMA_NAME).read_text().strip()
        except FileNotFoundError:
            return 4
        return int(recorded) if recorded in ('2', '3') else 4
    return schema


def refuses_all(directory):
    """Whether the folder's relay was given a policy it can't read, and so refuses everything."""
    return relay_schema(directory) != read_compiled(directory)['schema']


def read_compiled(directory):
    """A relay's current compiled policy. Anything other than a regular JSON object is an error, never a
    reason to fall back to a wider policy."""
    path = Path(directory) / POLICY_NAME
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'{path} must be a regular file')
    try:
        data = json.loads(path.read_text())
    except ValueError as exc:
        raise ValueError(f'{path} is not valid JSON') from exc
    if isinstance(data, dict) and data.get('schema') == 2:
        # A relay started before network modes, which still runs: an allowlist, with denied hosts left out of it.
        data = {**data, 'mode': 'relay', 'denies': []}

    def rows(value):
        kinds = ('host', 'suffix') if data.get('schema') == 4 else ('host',)
        return isinstance(value, list) and all(
            isinstance(r, dict)
            and [k for k in ('host', 'suffix') if k in r] in [[k] for k in kinds]
            and isinstance(r.get('host', r.get('suffix')), str)
            and type(r.get('port')) is int
            for r in value
        )

    if (
        not isinstance(data, dict)
        or data.get('schema') not in (2, 3, 4)
        or data.get('mode') not in ('relay', 'open')
        or not isinstance(data.get('project'), str)
        or not rows(data.get('destinations'))
        or not rows(data.get('denies'))
        or not isinstance(data.get('profile', ''), str)
        or type(data.get('strict', False)) is not bool
    ):
        raise ValueError(f'{path} is not a compiled relay policy')
    return data


def engine_id(engine):
    """(identity, connection) of the Podman engine in use, ('', None) when it can't be told. In a copied context:
    identifying an engine pins the rest of the operation to it, which only the GitHub broker asks for."""
    try:
        found = contextvars.copy_context().run(engine.identity)
    except (OSError, ValueError, subprocess.SubprocessError):
        return '', None
    return found.identity, found.connection


def pin_engine(engine):
    """As engine_id, and the rest of the engine operation stays on that connection, whatever the default becomes."""
    try:
        found = engine.identity()
    except (OSError, ValueError, subprocess.SubprocessError):
        return '', None
    return found.identity, found.connection


def relay_engines(directory):
    """{identity: connection} of the engines a relay was started on with this policy folder and not seen stopped. An
    engine nobody could identify, or a record nobody can read, is ''."""
    try:
        data = json.loads((Path(directory) / ENGINES_NAME).read_text())
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return {'': None}
    return data if isinstance(data, dict) else {'': None}


def note_engine(directory, engine):
    """Before a relay starts, so a relay that runs is always on record. The operation stays on the engine recorded."""
    identity, connection = pin_engine(engine)
    engines = {**relay_engines(directory), identity: connection}
    write_atomic(Path(directory) / ENGINES_NAME, json.dumps(engines))


def refuse_wider_mode(directory, engine, mode):
    """Refuse a start in open mode while a relay of this folder that started in another mode may still run on another
    engine: it reads the same policy, so it would open too, and without a log."""
    if mode != 'open':
        return
    others = {**relay_engines(directory)}
    if not others:
        return
    if identity := pin_engine(engine)[0]:
        others.pop(identity, None)
    # No policy at all is one withdrawn for network_mode = "none": that relay allows nothing until there is one again.
    before = read_compiled(directory)['mode'] if (Path(directory) / POLICY_NAME).exists() else None
    if others and before != mode:
        where = ', '.join(sorted(c or 'one Jail could not identify' for c in others.values()))
        raise ValueError(
            f'this project was also started on another Podman connection ({where}) and may still run there, with a '
            'relay that this start would open too. On that connection run jail stop for this project, then retry. '
            'If all copies of the project have stopped, run jail stop --confirm-all-engines-stopped PROJECT'
        )


def refuse_other_engines(directory, identity):
    """Refuse to switch the folder's relay while another engine is on record for it, in either direction: a relay of
    this folder there reads the same policy and would switch too. identity is the pinned engine's (pin_engine)."""
    others = {**relay_engines(directory)}
    if identity:
        others.pop(identity, None)
    if others:
        where = ', '.join(sorted(c or 'one Jail could not identify' for c in others.values()))
        raise ValueError(
            f'this project was also started on another Podman connection ({where}) and may still run there, with a '
            'relay that this switch would change too. On that connection run jail stop for this project, then retry. '
            'If all copies of the project have stopped, run jail stop --confirm-all-engines-stopped PROJECT'
        )


def forget_engine(directory, engine, checked):
    """Once the folder's relay and its container are gone from the engine in use, which must still be the one that
    was checked (its engine_id then). Only that engine's entry: a relay of the same name here may be another one, from
    before engines were on record."""
    engines = relay_engines(directory)
    if not engines:
        return
    identity = engine_id(engine)[0]
    if identity != checked[0]:
        raise ValueError('The Podman engine in use changed while Jail checked its containers; run the command again')
    if identity:
        engines.pop(identity, None)
    path = Path(directory) / ENGINES_NAME
    if engines:
        write_atomic(path, json.dumps(engines))
    else:
        path.unlink(missing_ok=True)


def verify_mounted(directory, relay, engine):
    """Confirm the live relay can see the compiled policy at the managed path."""
    path = Path(directory) / POLICY_NAME
    probe = (
        'import hashlib; from pathlib import Path; '
        'print(hashlib.sha256(Path("/run/relay-policy/policy.json").read_bytes()).hexdigest())'
    )
    # A Podman VM can briefly cache the old file entry after the host replaces the policy.
    deadline = time.monotonic() + MOUNT_VERIFY_TIMEOUT
    while True:
        if path.is_symlink() or not path.is_file():
            raise ValueError(f'{relay} has no verifiable policy file at {path}')
        expected = hashlib.sha256(path.read_bytes()).hexdigest()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        out = engine.exec(relay, '/opt/venv/bin/python', '-I', '-c', probe, timeout=remaining)
        if out.returncode == 0 and out.stdout.strip() == expected:
            return
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.25, remaining))
    raise ValueError(f'{relay} cannot see the current policy at {path}; stop and restart the project')


def preset_names(chosen=None):
    """The presets a relay allows: the reviewed default set, or a profile's list where "default" means that set."""
    default, table = presets()
    names = []
    for name in default if chosen is None else chosen:
        for n in default if name == 'default' else [name]:
            if n not in table:
                raise ValueError(f'unknown network preset {n!r}; see containers/presets.json')
            if n not in names:
                names.append(n)
    return names


def compile(project, extra_hosts=(), now=None, profile=None, *, mode='relay', strict=False, kept=None):
    """Combine the profile's presets and hosts with project hosts and grants, then apply project denies. The denies
    are also listed: open mode allows hosts no row names. mode is the relay's own, never looked up here, so a
    refresh can't change it except as strict does. Strict, as the profile says or as the relay started, leaves out
    every source but the profile's own presets and hosts, and is never open; denies still apply. kept is the presets a
    strict relay has: a profile that is gone, or lists none any more, would otherwise mean the default presets.

    A host reachable through any permanent source has no expiry; one granted only temporarily expires at
    its latest grant, so an expiring grant never removes access that was granted some other way."""
    chosen = None
    if profile is not None:
        import config

        settings = config.profile_settings(profile)
        chosen = settings['network']
        if strict and chosen is None and kept is not None:
            chosen = kept
        strict = strict or bool(settings['network_strict'])
        extra_hosts = (*(settings['allow_hosts'] or ()), *(() if strict else extra_hosts))
    names = preset_names(chosen)
    now = time.time() if now is None else now
    data = load(project)
    _, table = presets()
    found = {}

    def add(host, port, expires):
        key = (host, port)
        if key in found and found[key] is None:
            return
        found[key] = None if expires is None else max(expires, found.get(key) or 0)

    for preset in names:
        for d in table[preset]['destinations']:
            add(name(d), int(d.get('port', 443)), None)
    for host in extra_hosts:
        add(*host_port(host), None)
    for g in data['grants']:
        if not strict and (g['expires'] is None or g['expires'] > now):
            add(name(g), int(g['port']), g['expires'])
    rows = []
    for (host, port), expires in found.items():
        if denied(data, host, port):
            continue
        row = {**named(host), 'port': port, 'private': False}
        if expires is not None:
            row['expires'] = expires
        rows.append(row)
    denies = [{**named(name(d)), 'port': int(d['port'])} for d in data['denies']]
    compiled = {
        'schema': 4,
        'mode': mode,
        'project': str(project),
        'generated': now,
        'destinations': rows,
        'denies': denies,
    }
    if strict:
        compiled.update(strict=True, mode='relay' if mode == 'open' else mode)
    if profile is not None:  # refresh uses the same profile's current settings
        compiled.update(profile=profile, presets=names)
    return compiled


def recorded_form(directory):
    """The newest form written into a policy folder: 1 for one from before the record, which no newer form can be."""
    try:
        text = (Path(directory) / FORM_NAME).read_text().strip()
    except FileNotFoundError:
        return 1
    if not (text.isascii() and text.isdigit()):
        raise ValueError(f'{directory}/{FORM_NAME} is not a number')
    return int(text)


def require_strict(directory, strict):
    """After a new relay's policy is written: the profile is read again for it, and a profile that turned strict since
    the launch chose its mounts would give a strict relay beside a container that has the web tools."""
    if bool(read_compiled(directory).get('strict', False)) != strict:
        raise ValueError('network_strict changed while the container was starting; run the command again')


def publish(directory, project, extra_hosts=(), profile=None, *, mode='relay', schema=4, strict=False, kept=None):
    """Write the compiled policy into a relay's policy directory (mounted read-only into that relay only), using the
    profile and network mode the relay serves. Recording both in the same file keeps them in sync with the policy.
    An earlier schema refreshes a relay that started with one, in the form it reads: its destinations only (2), or
    with a mode and denies (3). Neither has suffix rows, so such a relay reaches less, never more. An open relay
    would go on allowing a denied suffix, so it gets schema 4, which makes it refuse everything until the deny goes;
    what it reads is recorded first."""
    directory = Path(directory)
    if directory.is_symlink():
        raise ValueError(f'{directory} must not be a symlink')
    if mode not in (('relay',) if schema == 2 else ('relay', 'open')):
        raise ValueError(f'a relay with a schema {schema} policy cannot run in {mode} mode')
    compiled = compile(project, extra_hosts, profile=profile, mode=mode, strict=strict, kept=kept)
    if schema < 4 and not (compiled['mode'] == 'open' and any('suffix' in d for d in compiled['denies'])):
        compiled['schema'] = schema
        for key in ('destinations', 'denies'):
            compiled[key] = [r for r in compiled[key] if 'host' in r]
        if schema == 2:
            del compiled['mode'], compiled['denies']
    # Before the policy: the newest form this folder's relay was given, which a version that knows less never lowers.
    write_atomic(directory / FORM_NAME, f'{max(recorded_form(directory), POLICY_FORM)}\n')
    record = directory / SCHEMA_NAME
    if compiled['schema'] != schema:
        write_atomic(record, f'{schema}\n')
    elif schema == 4:
        record.unlink(missing_ok=True)
    write_atomic(directory / POLICY_NAME, json.dumps(compiled), 0o644)
    if compiled['schema'] < 4:
        record.unlink(missing_ok=True)
    note_project(directory, project)

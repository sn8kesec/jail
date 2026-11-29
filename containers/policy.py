"""Host-side relay policy: reviewed presets plus per-project grants and denies, compiled for the relay.

Only host commands (jail net allow / deny) change a project's rules, which live in ~/.local/share/jail/policy/,
a folder no container mounts. The compiled policy goes into a directory mounted read-only into the relay
alone, replaced atomically so a running relay picks it up on its next check.
"""

from __future__ import annotations
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import time
import uuid
from pathlib import Path

PRESETS_FILE = Path(__file__).resolve().parent / 'presets.json'
POLICY_NAME = 'policy.json'
MOUNT_VERIFY_TIMEOUT = 3.0
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
DURATION = re.compile(r'([1-9][0-9]*)([smhd])')
UNITS = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}


def presets():
    data = json.loads(PRESETS_FILE.read_text())
    return data['default'], data['presets']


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
    if len(host) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(l) for l in labels) or labels[-1].isdigit():
        raise ValueError(f'{text}: not a valid public hostname')
    if port and (not port.isdigit() or not 1 <= int(port) <= 65535):
        raise ValueError(f'{text}: invalid port')
    return host, int(port or 443)


def targets(name):
    """A preset's destinations, or a single host:port, as (host, port, reason) rows."""
    _, table = presets()
    if name in table:
        return [(d['host'], int(d.get('port', 443)), d['reason']) for d in table[name]['destinations']]
    host, port = host_port(name)
    return [(host, port, 'granted with jail net allow')]


def duration(text):
    match = DURATION.fullmatch(text or '')
    if not match:
        raise ValueError(f'{text}: use a duration such as 30m, 2h or 1d')
    return int(match[1]) * UNITS[match[2]]


def project_key(project):
    return hashlib.sha256(str(project).encode()).hexdigest()[:16]


def rules_dir():
    return Path.home() / '.local/share/jail/policy'


def rules_path(project):
    return rules_dir() / (project_key(project) + '.json')


def load(project):
    path = rules_path(project)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f'{path} must be a regular file')
    if not path.exists():
        return {'project': str(project), 'grants': [], 'denies': []}
    data = json.loads(path.read_text())
    if not isinstance(data.get('grants'), list) or not isinstance(data.get('denies'), list):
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
    return any(d['host'] == host and d['port'] == port for d in data['denies'])


def allow(project, name, seconds=None, now=None):
    """Grant a preset or host, permanently or for `seconds`. A deny always wins and must be removed first."""
    now = time.time() if now is None else now
    rows = targets(name)
    with rules_lock(project):
        data = load(project)
        blocked = [f'{h}:{p}' for h, p, _ in rows if denied(data, h, p)]
        if blocked:
            raise ValueError(f'{", ".join(blocked)} is denied for this project; run jail net deny --remove first')
        expires = now + seconds if seconds else None
        for host, port, reason in rows:
            data['grants'].append({'host': host, 'port': port, 'reason': reason, 'source': name, 'expires': expires})
        data['grants'] = [g for g in data['grants'] if not g['expires'] or g['expires'] > now]
        save(project, data)
    return rows


def deny(project, name, remove=False):
    rows = targets(name)
    with rules_lock(project):
        data = load(project)
        for host, port, _ in rows:
            data['denies'] = [d for d in data['denies'] if not (d['host'] == host and d['port'] == port)]
            if not remove:
                data['denies'].append({'host': host, 'port': port, 'source': name})
                data['grants'] = [g for g in data['grants'] if not (g['host'] == host and g['port'] == port)]
        save(project, data)
    return rows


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
    rows = data.get('destinations') if isinstance(data, dict) else None
    if (
        not isinstance(data, dict)
        or data.get('schema') != 2
        or not isinstance(data.get('project'), str)
        or not isinstance(rows, list)
        or not all(isinstance(r, dict) and isinstance(r.get('host'), str) and type(r.get('port')) is int for r in rows)
        or not isinstance(data.get('profile', ''), str)
    ):
        raise ValueError(f'{path} is not a compiled relay policy')
    return data


def verify_mounted(directory, relay, run):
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
        out = run('exec', relay, '/opt/venv/bin/python', '-I', '-c', probe, check=False, timeout=remaining)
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


def compile(project, extra_hosts=(), now=None, chosen=None, profile=None):
    """The relay's destinations: presets (the profile's, else the default set), grants and --allow-host, minus denies.

    A host reachable through any permanent source has no expiry; one granted only temporarily expires at
    its latest grant, so an expiring grant never removes access that was granted some other way."""
    now = time.time() if now is None else now
    data = load(project)
    _, table = presets()
    found = {}

    def add(host, port, expires):
        key = (host, port)
        if key in found and found[key] is None:
            return
        found[key] = None if expires is None else max(expires, found.get(key) or 0)

    for name in preset_names(chosen):
        for d in table[name]['destinations']:
            add(d['host'], int(d.get('port', 443)), None)
    for host in extra_hosts:
        add(*host_port(host), None)
    for g in data['grants']:
        if g['expires'] is None or g['expires'] > now:
            add(g['host'], int(g['port']), g['expires'])
    rows = []
    for (host, port), expires in found.items():
        if denied(data, host, port):
            continue
        row = {'host': host, 'port': port, 'private': False}
        if expires is not None:
            row['expires'] = expires
        rows.append(row)
    compiled = {'schema': 2, 'project': str(project), 'generated': now, 'destinations': rows}
    if profile is not None:  # which profile's presets this is, so a later refresh recompiles the same way
        compiled.update(profile=profile, presets=preset_names(chosen))
    return compiled


def publish(directory, project, extra_hosts=(), profile=None):
    """Write the compiled policy into a relay's policy directory (mounted read-only into that relay only),
    with the presets of the profile the relay serves (its network in config.toml; else the default set). The
    profile is recorded inside the same atomically replaced file, so policy and record never disagree."""
    import config  # imported here: config itself uses this module

    directory = Path(directory)
    if directory.is_symlink():
        raise ValueError(f'{directory} must not be a symlink')
    chosen = config.network(profile) if profile is not None else None
    write_atomic(
        directory / POLICY_NAME, json.dumps(compile(project, extra_hosts, chosen=chosen, profile=profile)), 0o644
    )
    meta = directory / 'project'
    if not meta.exists():
        write_atomic(meta, str(project) + '\n', 0o644)

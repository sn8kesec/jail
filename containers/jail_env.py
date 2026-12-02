#!/usr/bin/env python3
"""Per-project Jail container shared by Claude Code, Codex and, optionally, their desktop apps.

The terminal enters it with podman exec; the desktop apps reach it over a key-only SSH alias
that exists only after `jail claude --apps`. Sign-ins, settings and history
live in one home per profile, shared by every project, so a rebuilt container loses nothing.

Host-only; never mounts host auth or Docker socket, and never copies host credentials.
"""

from __future__ import annotations
import argparse
import contextlib
import fcntl
import hashlib
from functools import cache
import json
import os
from pathlib import Path
import platform
import re
import shlex
import stat
import shutil
import subprocess
import sys
import threading
import time
import tomllib
import uuid

import config
import hosttools
from install import controller_dir, current_name, image_for, installed
from launcher import CODEX_LABEL, engine, engine_basic, limit_args, project_target
from paths import (
    checked_workspace,
    current_state_bind,
    data_dir,
    hold,
    launch_gate,
    launch_lock,
    machine_lock,
    mount,
    mount_source_identity,
    mount_source_state,
    outside_credentials,
    outside_protected,
    overlaps,
    plain,
    recheck_mount_sources,
    refuse_legacy_containers,
    refuse_legacy_roots,
    retire_project_hint,
    running_containers,
    state_path_symlink,
    validate_state_root,
    same_folder,
    workspace,
)
import engine as engine_mod
import podman
from podman import (
    broker_engine,
    docker,
    engine_operation,
    harden_podman_machine_subids,
    local_engine_offline,
)
from profiles import (
    BLANKET,
    BROKER_HOMES,
    NOFOLLOW_DIR,
    PROXY,
    QUIET_TRAFFIC,
    active,
    configure_claude,
    home_dir,
    host_config_lock,
    make_profile_dir,
    open_dir,
    read_profile,
    reconcile_privacy,
    write_managed,
    write_profile,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_STATE = Path.home() / '.local/share/jail/env-projects'
BUILD_TAG = os.environ.get('JAIL_ENV_IMAGE', 'localhost/jail:env')
LABEL = 'io.jail.env-project'
# The variables every session gets, whether it arrives by podman exec or by SSH (codex-sshd.conf).
SESSION_ENV = {
    'PATH': '/opt/venv/bin:/usr/local/bin:/usr/bin:/bin',
    'CODEX_HOME': '/home/agent/.codex',
    'HTTP_PROXY': 'http://agent-proxy:3128',
    'HTTPS_PROXY': 'http://agent-proxy:3128',
    'http_proxy': 'http://agent-proxy:3128',
    'https_proxy': 'http://agent-proxy:3128',
    'NO_PROXY': 'localhost,127.0.0.1',
    'JAIL': '1',
}
# Containers started by older jail-env code are replaced on the next start or connection. profiles.py was
# part of jail_env.py, so it counts too.
VERSION_LABEL = 'io.jail.env-version'
VERSION = hashlib.sha256(
    b''.join((ROOT / 'containers' / n).read_bytes() for n in ('jail_env.py', 'profiles.py', 'codex-sshd.conf'))
).hexdigest()[:12]
# Relay destinations come from the reviewed presets in containers/presets.json (containers/policy.py).
APPS = ('codex', 'claude')
# Codex's browser sign-in callback and T3 Code's loopback server; the only ports sshd forwards (codex-sshd.conf).
LOGIN_PORT = 1455
T3_PORT = 3773
# Claude Desktop's helper chmods a Unix socket under ~/.claude/remote/run, which a Mac-shared
# home (virtiofs) refuses, so that runtime-only folder lives on container-local tmpfs.
# notmpcopyup keeps it empty: Podman would otherwise copy stale helper folders from the home
# underneath into the tmpfs as container root, and the helper could not write its token there.
DESKTOP_RUN = 'type=tmpfs,destination=/home/agent/.claude/remote/run,tmpfs-mode=0700,tmpfs-size=64m,U=true,notmpcopyup'
MOUNTED_HOME = 'mounted-home.json'
PENDING_HOME = 'pending-home.json'
BROKER_BINDING_LABEL = 'io.jail.github-binding'
# A profile's provider_env and ca_file (config.toml), mounted read-only where session.py reads them, and its
# managed_settings where Claude Code reads its managed policy; the same as in --temp.
PROVIDER_FILES = {
    'provider_env': '/run/provider-env.json',
    'ca_file': '/run/operator-ca.pem',
    'managed_settings': config.MANAGED_SETTINGS,
}
# How every session starts in the container, so it gets them: podman exec here, and sshd's ForceCommand.
ENTER = ['/opt/venv/bin/python', '-I', '/opt/agent-environment/codex_session.py', 'enter', '--']


@cache
def controller_image():
    # Look up the snapshot's record only when a command needs its image.
    # An installed copy runs only its recorded image; JAIL_ENV_IMAGE is for a checkout.
    return (not installed(ROOT) and os.environ.get('JAIL_ENV_IMAGE')) or image_for('env', ROOT)


def quote(value):
    if '\n' in str(value) or '\r' in str(value):
        raise ValueError('SSH path contains a newline')
    return '"' + str(value).replace('\\', '\\\\').replace('"', '\\"') + '"'


def backend():
    """Active container engine bound to this module's runner (preserving test monkeypatches)."""
    return engine_mod.default_engine(runner=docker)


def engine_identity():
    if broker_engine is not podman.broker_engine:
        return broker_engine(docker)
    ident = backend().identity()
    return ident.identity, ident.connection


def engine_offline():
    if local_engine_offline is not podman.local_engine_offline:
        return local_engine_offline(docker)
    return backend().is_local_offline()


def inspect(name):
    result = backend().run('inspect', name, check=False)
    return json.loads(result.stdout)[0] if result.returncode == 0 else None


def destinations(apps, allow_hosts=()):
    """The default presets plus extra hosts, with no project rules (for display and tests)."""
    import policy

    for h in allow_hosts:  # the same check config.toml and the relay use: an exact host, with an optional port
        if h != h.strip().lower():
            raise ValueError('Additional destinations must be exact lowercase public DNS hostnames')
        policy.host_port(h)
    default, table = policy.presets()
    rows = [
        (d['host'], int(d.get('port', 443)))
        for name in default
        if name != 'anthropic' or 'claude' in apps
        for d in table[name]['destinations']
    ]
    rows += [policy.host_port(h) for h in allow_hosts]
    return {'destinations': [{'host': h, 'port': p, 'private': False} for h, p in dict.fromkeys(rows)]}


def publish_policy(project, state, allow_hosts=(), profile=None):
    """Compile the project's policy into the relay's directory: host-only state, mounted into the relay alone."""
    import policy

    relay = state / names(project)[0] / 'relay'
    if relay.is_symlink():
        raise ValueError('Relay policy directory must not be a symlink')
    relay.mkdir(parents=True, exist_ok=True, mode=0o700)
    policy.publish(relay, project, allow_hosts, profile)
    return relay


def login_command(project, state):
    """Codex browser sign-in without device code: the callback is tunnelled from the Mac."""
    tag, name = names(project)[:2]
    return [
        '/usr/bin/ssh',
        '-t',
        '-F',
        str(state / tag / 'client_config'),
        '-o',
        'ExitOnForwardFailure=yes',
        '-L',
        f'{LOGIN_PORT}:127.0.0.1:{LOGIN_PORT}',
        name,
        'cd /workspace && exec codex login',
    ]


def names(project):
    tag = hashlib.sha256(str(project).encode()).hexdigest()[:16]
    name = 'jail-env-' + tag
    return tag, name, name + '-relay', name + '-ssh', name + '-net'


REMOTE_TOOLS = ('claude', 'codex')
# Processes started inside the container for Remote Control; both only make outbound HTTPS requests to
# hosts the relay already allows (api.anthropic.com and claude.ai; chatgpt.com) and open no port.
REMOTE_COMMANDS = {
    # Wait until remote-off can find the detached process before releasing the project lock.
    'claude': """
user=$(id -u)
running() { pgrep -u "$user" -f '^claude remote-control' >/dev/null; }
if running; then exit 0; fi
setsid claude remote-control >>/tmp/claude-remote-control.log 2>&1 </dev/null &
pid=$!
for attempt in $(seq 50); do
    if running; then exit 0; fi
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 0.1
done
kill -KILL "$pid" 2>/dev/null || :
wait "$pid" 2>/dev/null || :
echo 'Claude Remote Control did not appear. See /tmp/claude-remote-control.log.' >&2
exit 1
""",
    'codex': 'codex remote-control start >/dev/null',
}
REMOTE_STOP = {
    'claude': [
        '/bin/sh',
        '-c',
        """
user=$(id -u)
pkill -u "$user" -f '^claude remote-control'
status=$?
[ "$status" -lt 2 ] || exit "$status"
for attempt in $(seq 50); do
    pgrep -u "$user" -f '^claude remote-control' >/dev/null
    case $? in
        1) exit 0 ;;
        0) sleep 0.1 ;;
        *) exit 2 ;;
    esac
done
exit 1
""",
    ],
    'codex': ['/usr/local/bin/node', '/usr/local/bin/codex', 'remote-control', 'stop', '--json'],
}


def remote_folder(state):
    """Host-only Remote Control opt-ins, beside the profile homes and never mounted into a container."""
    folder = state.parent / 'remote'
    for p in (folder, folder / 'projects'):
        if p.is_symlink():
            raise ValueError('Remote Control state must not be a symlink')
    return folder


def remote_path(state, project):
    """One project's Remote Control opt-in."""
    return remote_folder(state) / 'projects' / (names(project)[0] + '.json')


def read_remote(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError('Remote Control setting must be a regular file')
    if not path.exists():
        return ()
    text = read_profile(path.parent, path.name)
    if text is None:
        return ()
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f'Invalid Remote Control setting in {path}')
    tools = data.get('tools', [])
    if not isinstance(tools, list) or any(t not in REMOTE_TOOLS for t in tools):
        raise ValueError(f'Invalid Remote Control setting in {path}')
    return tuple(t for t in REMOTE_TOOLS if t in tools)


def last_profile(state, tag):
    """The profile a project's container last ran with, from its state folder in this root (None if it never
    started there)."""
    record = settled_home(state, tag)
    if record:
        return record['profile']
    try:
        return json.loads(saved_policy_session(state, tag)).get('profile', 'default')
    except (OSError, ValueError, AttributeError):
        return None


def read_home_record(state, tag, filename=MOUNTED_HOME):
    path = state / tag / filename
    if link := state_path_symlink(path):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    try:
        record = json.loads(path.read_text())
    except FileNotFoundError:
        return None
    if not isinstance(record, dict) or not isinstance(record.get('profile'), str):
        raise ValueError(f'Invalid Jail home record: {path}')
    scope = record.get('grant')
    home = home_dir(state, record['profile'], broker=(tag, scope) if scope is not None else None)
    if (
        state_path_symlink(home)
        or str(home.resolve()) != record.get('home')
        or (scope is not None) != bool(record.get('binding'))
    ):
        raise ValueError(f'Invalid Jail home record: {path}')
    return record


def expected_home(state, tag, profile, binding):
    from github_broker import binding_revision, home_grant

    grant = home_grant(binding) if binding else None
    home = home_dir(state, profile, broker=(tag, grant) if grant else None)
    if link := state_path_symlink(home):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    return {
        'profile': profile,
        'grant': grant,
        'binding': binding_revision(binding),
        'home': str(home.resolve()),
    }


def session_digest(session):
    return hashlib.sha256(session.encode()).hexdigest()


def settled_home(state, tag):
    record = read_home_record(state, tag)
    if record:
        try:
            session = saved_policy_session(state, tag)
        except FileNotFoundError:
            return None
        if record.get('session') == session_digest(session):
            return record
    return None


def matches_home(info, record):
    if not info or not record or not info.get('Id') or info['Id'] != record.get('container'):
        return False
    return matches_home_mount(info, record)


def matches_home_mount(info, record):
    sources = [m.get('Source') for m in info.get('Mounts') or [] if m.get('Destination') == '/home/agent']
    return bool(len(sources) == 1 and sources[0] and current_state_bind(sources[0], Path(record['home'])))


def project_home(project, state, profile):
    record = settled_home(state, names(project)[0])
    return Path(record['home']) if record and record['profile'] == profile else home_dir(state, profile)


def restore_policy_session(path, previous):
    if previous is None:
        path.unlink(missing_ok=True)
    else:
        write_managed(path, previous)


def saved_policy_session(state, tag):
    path = state / tag / 'policy/session.json'
    current = path.read_text()
    pending = read_home_record(state, tag, PENDING_HOME)
    mounted = read_home_record(state, tag)
    if pending and pending_policy_is_current(pending, mounted, current):
        previous = pending.get('previous_session')
        if previous is None:
            raise FileNotFoundError('No previous profile session')
        return previous
    return current


def pending_policy_is_current(pending, mounted, current):
    return (
        (mounted or {}).get('container') == pending.get('previous_container')
        and current is not None
        and pending.get('session') == session_digest(current)
    )


def recover_pending_home(project, state):
    tag = names(project)[0]
    pending = read_home_record(state, tag, PENDING_HOME)
    if pending:
        with remote_lock(state):
            mounted = read_home_record(state, tag)
            policy = state / tag / 'policy/session.json'
            if policy.is_file() and pending_policy_is_current(pending, mounted, policy.read_text()):
                restore_policy_session(policy, pending.get('previous_session'))
            errors = []
            for record in (pending, mounted):
                if record and (home := Path(record['home'])).is_dir():
                    profile = record['profile']
                    with teardown_step(errors, f'Could not restore Claude privacy for profile {profile}'):
                        claude = 'claude' in profile_remote(state, profile, home, ignore_pending=tag)
                        configure_claude(home, claude, config.strict_privacy(profile))
            if errors:
                raise ValueError('\n'.join(errors))
            (state / tag / PENDING_HOME).unlink()


@contextlib.contextmanager
def remote_lock(state):
    """Serializes a Remote Control switch change with the profile settings that follow from all the switches,
    across processes, so two projects turning it off at once can't leave a profile's privacy lifted."""
    folder = remote_folder(state)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (folder / '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def write_remote(path, tools):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_managed(path, json.dumps({'tools': [t for t in REMOTE_TOOLS if t in tools]}) + '\n', 0o600)


def remote_tools(state, project):
    return read_remote(remote_path(state, project))


def profile_remote(state, profile, home=None, *, ignore_pending=None):
    """Tools enabled for projects on this profile, optionally restricted to one of its homes."""
    folder = remote_folder(state) / 'projects'
    tools = set()
    for path in sorted(folder.glob('*.json')) if folder.is_dir() else []:
        pending = read_home_record(state, path.stem, PENDING_HOME) if path.stem != ignore_pending else None
        if pending and not project_starting(path.stem):
            pending = None
        record = pending or settled_home(state, path.stem)
        if record:
            uses_home = home is None or same_folder(home, Path(record['home']))
            same_profile = profile == record['profile']
        else:
            uses_home = home is None or same_folder(home, home_dir(state, profile))
            same_profile = profile == last_profile(state, path.stem)
        if same_profile and uses_home:
            tools.update(read_remote(path))
    return tuple(t for t in REMOTE_TOOLS if t in tools)


def set_remote(state, project, tools):
    path = remote_path(state, project)
    if tools:
        write_remote(path, tools)
    elif path.is_symlink() or path.exists():
        path.unlink()


def start_remote(project, tools):
    failed = set()
    for tool in tools:
        result = backend().exec(
            names(project)[1], *ENTER, 'sh', '-c', REMOTE_COMMANDS[tool], workdir=opened_at(project), check=False
        )
        if result.returncode:
            failed.add(tool)
            say(f'{NAMES[tool]} Remote Control did not start: ' + (result.stderr or result.stdout).strip()[-500:])
    return failed


@contextlib.contextmanager
def teardown_step(errors, label):
    try:
        yield
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as exc:
        detail = (exc.stderr or '').strip() if isinstance(exc, subprocess.CalledProcessError) else ''
        errors.append(f'{label}: {detail[-500:] if detail else exc}')


def stop_remote(container, tools):
    errors = []
    for tool in tools:
        with teardown_step(errors, f'Could not confirm {NAMES[tool]} Remote Control stopped'):
            result = backend().exec(container, *REMOTE_STOP[tool], check=False, timeout=75)
            if result.returncode:
                raise ValueError((result.stderr or result.stdout or 'stop failed').strip()[-500:])
            if tool == 'codex':
                status = json.loads(result.stdout or '{}')
                if not isinstance(status, dict) or status.get('status') not in ('stopped', 'notRunning'):
                    raise ValueError('Codex did not report a stopped daemon')
    return errors


def remote_off(project, state, tools, profile=None, *, confirm_original_engine=False):
    errors = []
    selected = tuple(tool for tool in REMOTE_TOOLS if tool in tools)
    tag, name, *_ = names(project)
    state_safe = False
    with teardown_step(errors, 'Could not validate Remote Control state'):
        validate_state_root()
        state_safe = True
    if state_safe:
        with teardown_step(errors, 'Could not clear Remote Control switch'):
            with remote_lock(state):
                current = None
                with teardown_step(errors, 'Could not read Remote Control switch'):
                    current = remote_tools(state, project)
                if current is not None or selected == REMOTE_TOOLS:
                    set_remote(state, project, tuple(tool for tool in current or () if tool not in selected))
    live = None
    with teardown_step(errors, 'Could not confirm the Remote Control container state'):
        mounted, pending = home_records(state, tag)
        records = broker_records(mounted, pending)
        check_broker_engine(project, name, records, confirm_original_engine=confirm_original_engine)
        running = running_containers(backend(), name=name, allow_offline=not records)
        live = next(iter(running), {})
        if live:
            container = live.get('Id')
            if not container:
                raise ValueError('Podman did not report a container ID')
            errors.extend(stop_remote(container, selected))
    if state_safe:
        with teardown_step(errors, 'Could not restore Claude privacy settings'):
            with remote_lock(state):
                for home, owner in remote_privacy_homes(project, state, live, profile):
                    with teardown_step(errors, 'Could not restore Claude privacy settings'):
                        if home.is_dir():
                            claude = 'claude' in profile_remote(state, owner, home)
                            configure_claude(home, claude, config.strict_privacy(owner))
    for error in errors:
        say(error)
    if not errors:
        say('Remote Control is off for ' + ', '.join(selected))
    return int(bool(errors))


def remote_privacy_homes(project, state, live, profile):
    tag = names(project)[0]
    record = settled_home(state, tag)
    pending = read_home_record(state, tag, PENDING_HOME)
    if live is None:
        if record and not pending:
            return [(Path(record['home']), record['profile'])]
        raise ValueError('Could not identify the last mounted profile home')
    if live:
        if matches_home(live, record):
            return [(Path(record['home']), record['profile'])]
        if pending and matches_home_mount(live, pending):
            return [(Path(pending['home']), pending['profile'])]
    profile = profile or last_profile(state, tag) or 'default'
    home = project_home(project, state, profile)
    if live and not matches_home_mount(live, {'home': str(home)}):
        raise ValueError("Could not verify the running project's home mount")
    homes = [(home, profile)]
    if pending:
        homes.append((Path(pending['home']), pending['profile']))
    return list(dict.fromkeys(homes))


@engine_operation()
def remote_control(
    project, state, action, tools=REMOTE_TOOLS, profile=None, *, confirm_original_engine=False, project_identity=None
):
    """Change the switch and process under the same project lock as startup."""
    with project_lock(project):
        if action == 'off':
            return remote_off(project, state, tools, profile, confirm_original_engine=confirm_original_engine)
        last = (saved(project, state) or ((), None, 'default'))[2]
        profile = profile or config.profile_for(project)[0] or last
        with remote_lock(state):
            current = remote_tools(state, project)
            wanted = tuple(t for t in REMOTE_TOOLS if t in current or t in tools)
            set_remote(state, project, wanted)
        # Use the chosen profile even if the project's configured mapping has changed.
        ensure(project, state, profile=profile, check=True, project_identity=project_identity)
        with remote_lock(state):
            home = project_home(project, state, profile)
            claude = 'claude' in profile_remote(state, profile, home)
            configure_claude(home, claude, config.strict_privacy(profile))
        failed = start_remote(project, [t for t in wanted if t in tools])
    if 'claude' in tools and 'claude' not in failed:
        say(
            'Claude Code Remote Control is running; open claude.ai/code or the Claude app to start a session in this project.'
        )
    if 'codex' in tools and 'codex' not in failed and sys.stdin.isatty():
        # Outside the lock: pairing waits for you, and a desktop connection must not wait with it.
        say('Codex Remote Control is running. Pair the ChatGPT app with this code (short-lived; do not share it):')
        backend().run(*exec_command(project, 'codex', ['remote-control', 'pair']), capture=False, check=False)
    return int(bool(failed))


def opened_at(project):
    """Where the project opens in the container: its Mac path, so history and paths match the Mac."""
    return project_target(project) or '/workspace'


def apps_enabled(project, state):
    return (state / names(project)[0] / 'ssh_config').is_file()


def stopped(name):
    info = inspect(name)
    return info is None or not info.get('State', {}).get('Running')


def status(project, state):
    tag, name, relay, bridge, network = names(project)
    info = inspect(name)
    return {
        'project': str(project),
        'alias': name,
        'running': bool(info and info.get('State', {}).get('Running')),
        'container': name,
        'state': str(state / tag),
        'image': info.get('Image') if info else None,
        'desktop_apps': apps_enabled(project, state),
        'opens_at': opened_at(project),
        'remote_control': list(remote_tools(state, project)),
    }


def say(message):
    print('jail: ' + message, file=sys.stderr, flush=True)


def refuse_github_token(files):
    """With the broker, a GH_TOKEN among the profile's provider variables would reach the agent beside the
    broker's short-lived tokens, so the container isn't started with both."""
    source = (files or {}).get(PROVIDER_FILES['provider_env'])
    if source:
        import session

        if 'GH_TOKEN' in session.provider_variables(read_provider_input(Path(source['source']), 'provider_env')):
            raise ValueError(
                'this project uses the GitHub token broker, but its profile\'s provider_env sets GH_TOKEN, which '
                'would reach the agent beside it; remove GH_TOKEN from that file, or turn the broker off (jail '
                'github off)'
            )


_READ_BINDING = object()


def start_github_broker(project, base, network, sidecar, app='default', *, egress, client, binding=_READ_BINDING):
    """The optional GitHub token broker: the project's key and binding, read-only, in a sidecar of its own. It
    reaches GitHub through the project's own egress network and serves only client, the agent's address."""
    import github_broker

    secrets = (
        github_broker.broker_dir(project, base, app)
        if binding is _READ_BINDING
        else github_broker.stage_binding(base, binding)
    )
    if not secrets:
        # Remove a copy left from an earlier binding, so `jail github off` takes the key away too.
        shutil.rmtree(base / 'github', ignore_errors=True)
        return None
    say('starting the GitHub token broker')
    broker = names(project)[1] + '-github'
    # Runs as you so it can read the 0600 key; it reaches api.github.com directly, not through the relay.
    backend().run(
        'run',
        '-d',
        '--name',
        broker,
        '--network=' + egress,
        *sidecar,
        '--memory=128m',
        '--user',
        f'{os.getuid()}:{os.getgid()}',
        *mount(secrets, '/run/jail-github', True),
        '--entrypoint=/opt/venv/bin/python',
        controller_image(),
        '-I',
        '/opt/agent-environment/github_broker.py',
        'serve',
        '--client',
        client,
    )
    backend().connect_network(network, broker)
    return inspect(broker)['NetworkSettings']['Networks'][network]['IPAddress']


def egress_network(name):
    """The project's own way out for its relay, broker and SSH bridge. Not Podman's shared default network:
    other containers there could reach the sidecars."""
    return name + '-out'


def broker_engine_matches(record, identity, info):
    if record.get('engine') == identity or matches_home(info, record):
        return True
    labels = (info.get('Config', {}).get('Labels') or {}) if info else {}
    return (
        'previous_container' in record
        and labels.get(BROKER_BINDING_LABEL) == record['binding']
        and matches_home_mount(info, record)
    )


def home_records(state, tag):
    return read_home_record(state, tag), read_home_record(state, tag, PENDING_HOME)


def broker_records(mounted, pending):
    return [r for r in (mounted, pending) if r and r.get('binding') and (r.get('container') or r is pending)]


def check_broker_engine(project, name, records, *, legacy_staged=False, confirm_original_engine=False):
    if not (records or legacy_staged):
        return
    actual_engine, _ = engine_identity()
    mismatched = [item for item in records if item.get('engine') != actual_engine]
    if mismatched:
        info = inspect(name)
        confirmed = {r.get('engine') for r in records if broker_engine_matches(r, actual_engine, info)}
        for item in mismatched:
            if item.get('engine') not in confirmed and (not confirm_original_engine or info):
                raise ValueError(broker_engine_error(project, item))


@engine_operation()
def stop(project, state, report=True, *, confirm_original_engine=False):
    tag, name, relay, bridge, network = names(project)
    record, pending = home_records(state, tag)
    records = broker_records(record, pending)
    staged = state / tag / 'github'
    if link := state_path_symlink(staged):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    legacy_staged = (staged / 'binding.json').is_file() or (staged / 'app.pem').is_file()
    check_broker_engine(
        project, name, records, legacy_staged=legacy_staged, confirm_original_engine=confirm_original_engine
    )
    legacy_sidecar = not records and bool(inspect(name + '-github'))
    if legacy_staged and not records and not legacy_sidecar and not confirm_original_engine:
        raise ValueError(legacy_broker_stop_message(project))
    errors = []
    has_broker = bool(records or legacy_sidecar or legacy_staged)
    broker = name + '-github'
    containers = (name, bridge, relay, broker)
    for item in containers:
        with teardown_step(errors, f'Could not remove {item}'):
            if inspect(item):
                backend().remove_container(item, force=True, check=True)
    offline = False
    for item in (network, egress_network(name)):
        with teardown_step(errors, f'Could not remove network {item}'):
            result = backend().run('network', 'rm', item, check=False)
            if result.returncode and backend().run('network', 'exists', item, check=False).returncode != 1:
                if not has_broker and engine_offline():
                    offline = True
                    break
                raise ValueError((result.stderr or 'network removal failed').strip())
    confirmed = set(containers) if offline else set()
    for item in () if offline else containers:
        with teardown_step(errors, f'Could not confirm {item} stopped'):
            if running_containers(backend(), name=item):
                raise ValueError('container is still running')
            confirmed.add(item)
    if name in confirmed and broker in confirmed and (has_broker or pending):
        with teardown_step(errors, 'Could not clear stopped project state'):
            if has_broker:
                for filename in ('binding.json', 'app.pem'):
                    (staged / filename).unlink(missing_ok=True)
            recover_pending_home(project, state)
            if record:
                write_managed(state / tag / MOUNTED_HOME, json.dumps({**record, 'container': None}), 0o600)
    if errors:
        raise ValueError('\n'.join(errors))
    if report:
        print(json.dumps({'stopped': name, 'persistent_state': str(state / tag)}))


def refuse_broker_rollback(target):
    from github_broker import state_dir as github_state

    capabilities = target / 'containers/broker-home-layout'
    if capabilities.is_file() and capabilities.read_text().strip() == '1':
        return
    bindings = github_state() / 'bindings'
    active = any(bindings.glob('*.json'))
    if not active:
        for path in DEFAULT_STATE.glob(f'*/{MOUNTED_HOME}'):
            record = read_home_record(DEFAULT_STATE, path.parent.name)
            if record and record.get('binding') and record.get('container'):
                active = True
                break
    if not active:
        for path in DEFAULT_STATE.glob(f'*/{PENDING_HOME}'):
            record = read_home_record(DEFAULT_STATE, path.parent.name, PENDING_HOME)
            if record and record.get('binding'):
                active = True
                break
    legacy = next(DEFAULT_STATE.glob('*/github/binding.json'), None)
    if active or legacy:
        raise ValueError(
            'The previous controller cannot isolate GitHub credentials; turn off the broker and stop its projects before rollback'
            + (
                f'. Staged broker state remains for {legacy.parent.parent.name} on its original engine'
                if legacy
                else ''
            )
        )


def broker_engine_error(project, record):
    connection = record.get('connection')
    options = ['--connection', connection] if connection else []
    stop = shlex.join(['jail', 'stop', *options, str(project)])
    confirm = shlex.join(['jail', 'stop', '--confirm-original-engine', str(project)])
    return (
        f'This broker project uses a different Podman engine. Run {stop} on the original engine. '
        f'If the original engine changed address and the project is already stopped, verify the engine and run {confirm}'
    )


def legacy_broker_stop_message(project):
    command = shlex.join(['jail', 'stop', '--confirm-original-engine', str(project)])
    return f'Could not verify the engine for staged legacy broker state. Select its original engine and run {command}'


def forget_retired_broker_engine(project, state):
    from github_broker import binding_for

    tag, name, *_ = names(project)
    with project_lock(project), launch_lock():
        if binding_for(project):
            raise ValueError('Turn the project binding off before retiring its Podman engine')
        if running_containers(backend(), name=name, allow_offline=True) or running_containers(
            backend(), name=name + '-github', allow_offline=True
        ):
            raise ValueError('A project container or broker is still running on this engine; stop it first')
        base = state / tag
        if link := state_path_symlink(base / 'github'):
            raise ValueError(f'Jail state path must not contain symlinks: {link}')
        record = read_home_record(state, tag)
        pending = read_home_record(state, tag, PENDING_HOME)
        if pending and pending.get('binding'):
            recover_pending_home(project, state)
        if record and record.get('binding'):
            write_managed(base / MOUNTED_HOME, json.dumps({**record, 'container': None}), 0o600)
        for part in ('binding.json', 'app.pem'):
            (base / 'github' / part).unlink(missing_ok=True)


def require_current_broker_controller():
    # A process may have loaded this controller before waiting on a concurrent rollback.
    if installed(ROOT) and current_name() != ROOT.name:
        raise ValueError('The installed Jail controller changed; rerun the command')


def prepare_accounts(base):
    for source, dest in (('/etc/passwd', 'passwd'), ('/etc/group', 'group')):
        text = (
            backend()
            .run(
                'run',
                '--rm',
                '--network=none',
                '--read-only',
                '--cap-drop=ALL',
                '--security-opt=no-new-privileges',
                '--entrypoint=cat',
                controller_image(),
                source,
            )
            .stdout
        )
        rows = [r for r in text.splitlines() if not r.startswith('agent:')]
        rows.append(
            f'agent:x:{os.getuid()}:{os.getgid()}::/home/agent:/bin/bash'
            if dest == 'passwd'
            else f'agent:x:{os.getgid()}:'
        )
        write_managed(base / dest, '\n'.join(rows) + '\n')


def server_identity(base):
    """The container sshd's host key and authorized client key, generated and kept on the host.

    They are mounted read-only into the container, and known_hosts is written from the host's own copy,
    so nothing the container can write decides which server the desktop apps trust."""
    sshd = base / 'sshd'
    if sshd.is_symlink():
        raise ValueError('SSH server state must not be a symlink')
    sshd.mkdir(mode=0o700, exist_ok=True)
    key = sshd / 'ssh_host_ed25519_key'
    for path in (key, key.with_name(key.name + '.pub'), sshd / 'authorized_keys'):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError('SSH server state must be regular files: ' + path.name)
    if not key.exists():
        subprocess.run(
            ['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'jail', '-f', str(key)], check=True
        )
    key.chmod(0o600)
    write_managed(sshd / 'authorized_keys', (base / 'client_key.pub').read_text(), 0o600)
    return sshd


def link_ssh(base, state, name, port, project, connection=None):
    pub = (base / 'sshd/ssh_host_ed25519_key.pub').read_text().strip()
    parts = pub.split()
    if len(pub.splitlines()) != 1 or len(parts) < 2 or parts[0] != 'ssh-ed25519':
        raise ValueError('Invalid SSH host public key')
    # Written from the host-held key on every start; the apps read only this file (UserKnownHostsFile).
    write_managed(base / 'known_hosts', name + ' ' + parts[0] + ' ' + parts[1] + '\n', 0o600)
    config = (
        f'Host {name}\n  HostName 127.0.0.1\n  Port {port}\n  User agent\n'
        f'  ProxyCommand {proxy_command(project, state, os.environ.get("JAIL_PODMAN_CONNECTION"), route=connection)}\n  SetEnv JAIL_PROJECT={quote(opened_at(project))}\n'
        f'  IdentityFile {quote(base / "client_key")}\n  IdentitiesOnly yes\n  ForwardAgent no\n  ServerAliveInterval 30\n  ServerAliveCountMax 6\n'
        f'  StrictHostKeyChecking yes\n  HostKeyAlias {name}\n  UserKnownHostsFile {quote(base / "known_hosts")}\n'
    )
    # client_config is private to jail; ssh_config, which ~/.ssh/config includes, exists only with the apps on.
    write_managed(base / 'client_config', config, 0o600)
    if apps_enabled(project, state):
        publish_apps(base, state, name, project)


def t3_home_dir(state, profile, tag, home=None):
    """One T3 Code server home per effective (profile home, project): T3 Code locks ~/.t3 and stores one
    environment-id there, so projects sharing a profile home cannot share ~/.t3, while profiles and custom
    state roots with distinct homes stay apart too."""
    home = (home or home_dir(state, profile)).resolve()
    if not re.fullmatch(r'[0-9a-f]{16}', tag):
        raise ValueError('Invalid project tag')
    default_home = (data_dir() / 'homes' / profile).resolve()
    scope = tag if home == default_home else hashlib.sha256(str(home).encode()).hexdigest()[:12] + '-' + tag
    t3_home = data_dir() / 't3-homes' / profile / scope
    roots_file = data_dir() / 'state-roots.json'
    saved_roots = json.loads(roots_file.read_text()) if roots_file.is_file() else []
    for root in (state, *(Path(r) for r in saved_roots if isinstance(r, str))):
        if overlaps(t3_home, root):
            raise ValueError(f'T3 home {t3_home} overlaps the state root {root}')
    for path in (data_dir(), t3_home.parent.parent, t3_home.parent, t3_home):
        if path.is_symlink() or (path.exists() and not path.is_dir()):
            raise ValueError('State directories must be directories, not symlinks')
        path.mkdir(mode=0o700, exist_ok=True)
    return t3_home


def publish_apps(base, state, name, project):
    """The SSH alias the ChatGPT app lists and the entry Claude Desktop shows; kept until turned off."""
    config = (base / 'client_config').read_text()
    if not (base / 'ssh_config').is_file() or (base / 'ssh_config').read_text() != config:
        write_managed(base / 'ssh_config', config, 0o600)
    with host_config_lock():
        register_desktop(project, name, state=state)
        ssh = Path.home() / '.ssh'
        ssh.mkdir(mode=0o700, exist_ok=True)
        cfg = ssh / 'config'
        if cfg.is_symlink() or (cfg.exists() and not cfg.is_file()):
            raise ValueError('SSH config must be a regular file, not a symlink')
        include = 'Include ' + quote(state / '*/ssh_config')
        text = cfg.read_text() if cfg.exists() else ''
        if include not in text.splitlines():
            if cfg.exists():
                shutil.copy2(cfg, ssh / ('config.before-agent-' + str(time.time_ns())))
            write_managed(cfg, include + '\n' + text, 0o600)


@engine_operation()
def start(
    project,
    state,
    allow_hosts=(),
    workspace_id=None,
    profile='default',
    replace=False,
    quiet=False,
    files=None,
    *,
    previous_sources=None,
):
    engine()
    if platform.machine().lower() not in ('arm64', 'aarch64', 'x86_64', 'amd64'):
        raise ValueError('The qualified Codex seccomp profile supports arm64/amd64 only')
    sources = [('Project', project, True)]
    sources.extend(('Configuration input', f['source'], False) for f in (files or {}).values())
    previous = mount_source_state(sources)
    if previous_sources is not None:
        previous.update(previous_sources)
    replacing = names(project)[1] if replace else None
    with project_lock(project), launch_gate(sources, backend(), replacing=replacing) as gate:
        start_locked(
            project, state, allow_hosts, workspace_id, profile, replace, quiet, files, sources, gate, previous=previous
        )


def start_locked(project, state, allow_hosts, workspace_id, profile, replace, quiet, files, sources, gate, *, previous):
    import github_broker

    tag, name, relay, bridge, network = names(project)
    base = state / tag
    link = base if base.is_symlink() else state_path_symlink(base)
    if link:
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    for rel in (
        'known_hosts',
        'ssh_config',
        'client_config',
        'client_key',
        'client_key.pub',
        MOUNTED_HOME,
        PENDING_HOME,
        'policy/client.pub',
        'policy/session.json',
        'policy/passwd',
        'policy/group',
        'relay/policy.json',
    ):
        path = base / rel
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError('Managed state must be a regular file: ' + rel)
    previous_records = (read_home_record(state, tag), read_home_record(state, tag, PENDING_HOME))
    app = config.github_app(profile)
    github = github_broker.check_app(project, app)
    selection = expected_home(state, tag, profile, github)
    home = Path(selection['home'])
    active_brokers = [
        r for r in previous_records if r and r.get('binding') and (r.get('container') or 'previous_container' in r)
    ]
    selected_engine, selected_connection = engine_identity() if github or active_brokers else (None, None)
    if selected_engine:
        engine()
    if active_brokers:
        broker_info = inspect(name)
        confirmed = {r.get('engine') for r in active_brokers if broker_engine_matches(r, selected_engine, broker_info)}
        for saved_home in active_brokers:
            if saved_home.get('engine') not in confirmed:
                raise ValueError(broker_engine_error(project, saved_home))
    staged = base / 'github'
    if not active_brokers and any((staged / part).is_file() for part in ('binding.json', 'app.pem')):
        if not inspect(name + '-github'):
            raise ValueError(legacy_broker_stop_message(project))
    if github:
        require_current_broker_controller()
        refuse_github_token(files)
    for p in (base / 'policy', home):
        if link := state_path_symlink(p):
            raise ValueError(f'Jail state path must not contain symlinks: {link}')
        p.mkdir(mode=0o700, parents=True, exist_ok=True)
    policy = base / 'policy'
    binding = {
        'backend': 'codex-openai',
        'workspace': '/workspace',
        'apps': sorted(APPS),
        'profile': profile,
        'allow_hosts': sorted(allow_hosts),
    }
    destinations(APPS, allow_hosts)  # validate before anything starts
    if workspace_id:
        if not re.fullmatch(r'[0-9a-fA-F-]{36}', workspace_id):
            raise ValueError('ChatGPT workspace ID must be a UUID')
        binding['chatgpt_workspace_id'] = workspace_id.lower()
    if files:
        binding['files'] = files
    wanted = json.dumps(binding)
    info = inspect(name)
    running = info and info['State']['Running']
    if running and not replace and up_to_date(info):
        record = settled_home(state, tag)
        if (
            read_home_record(state, tag, PENDING_HOME)
            or not matches_home(info, record)
            or any(record.get(k) != v for k, v in selection.items())
        ):
            raise ValueError(
                'Environment is running with a different profile home or GitHub binding; run jail stop first'
            )
        try:
            current = (policy / 'session.json').read_text()
        except OSError:
            current = None
        if current != wanted:
            raise ValueError('Environment is running with different settings; stop it first')
        if not quiet:
            say(f'{name} is already running for {project}')
        return
    image = controller_image()
    if backend().run('image', 'inspect', image, check=False).returncode:
        raise ValueError(f'Image {image} is missing; run: jail setup')
    existing = info or inspect(bridge) or inspect(relay) or inspect(name + '-github')
    if existing:
        recheck_mount_sources(sources, previous=previous)
        stop(project, state, report=False)
    if (replace or existing) and running_containers(backend(), name=name):
        raise ValueError(f'{name} is still running after the stop check; nothing was started')
    if existing:
        say(f'stopped the previous environment for {project}')
    recheck_mount_sources(sources)
    for item in (files or {}).values():
        path = Path(item['source'])
        data = read_provider_input(path, 'Configuration input')
        if hashlib.sha256(data).hexdigest() != item['sha256']:
            raise ValueError(f'Configuration input {path} changed before launch; retry the command')
    say(f'sharing {project} with the container at /workspace')
    key = base / 'client_key'
    if key.is_symlink():
        raise ValueError('SSH identity must not be a symlink')
    if not key.exists():
        subprocess.run(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
    key.chmod(0o600)
    write_managed(policy / 'client.pub', (base / 'client_key.pub').read_text())
    recover_pending_home(project, state)
    left = last_profile(state, tag)
    old_home = project_home(project, state, left) if left else None
    session_file = policy / 'session.json'
    old_session = session_file.read_text() if session_file.is_file() else None
    old_record = read_home_record(state, tag)
    pending = base / PENDING_HOME
    try:
        with remote_lock(state):
            remote = remote_tools(state, project)
            write_managed(
                pending,
                json.dumps(
                    {
                        **selection,
                        'connection': selected_connection,
                        'engine': selected_engine,
                        'session': session_digest(wanted),
                        'previous_container': (old_record or {}).get('container'),
                        'previous_session': old_session,
                    }
                ),
                0o600,
            )
            write_managed(session_file, wanted)
            configure_claude(home, 'claude' in profile_remote(state, profile, home), config.strict_privacy(profile))
            if old_home and old_home != home and old_home.is_dir():
                claude = 'claude' in profile_remote(state, left, old_home)
                configure_claude(old_home, claude, config.strict_privacy(left))
        # Legacy policy files lived in the agent's mount. Only the relay gets the current policy.
        (policy / 'relay-policy.json').unlink(missing_ok=True)
        relay_dir = publish_policy(project, state, allow_hosts, profile)
        prepare_accounts(policy)
        make_profile_dir(home, '.claude/remote/run')
        make_profile_dir(home, '.t3')
        t3_home = t3_home_dir(state, profile, tag, home)
        sshd = server_identity(base)
        say('starting the egress relay')
        # No network DNS: Podman would list the internal network's resolver first in the relay's
        # resolv.conf, and it answers only container names, so every public lookup failed.
        # The environment finds the relay through --add-host instead and gets no DNS of its own.
        backend().create_network(network, internal=True, disable_dns=True, labels={LABEL: ''})
        # The agent's address on it, fixed before anything starts, so the relay and the broker can serve it alone.
        client = backend().network_client_ip(network)
        egress = egress_network(name)
        backend().create_network(egress, disable_dns=True, labels={LABEL: ''})
        common = ['--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--label', LABEL]
        sidecar = [*common, '--pids-limit=256']
        backend().run(
            'run',
            '-d',
            '--name',
            relay,
            '--network=' + egress,
            *sidecar,
            '--user=1001:1001',
            *mount(relay_dir, '/run/relay-policy', True),
            '--entrypoint=/opt/venv/bin/python',
            controller_image(),
            '-I',
            '/opt/agent-environment/relay.py',
            '--client',
            client,
        )
        backend().connect_network(network, relay)
        proxy = inspect(relay)['NetworkSettings']['Networks'][network]['IPAddress']
        broker = start_github_broker(project, base, network, sidecar, app, egress=egress, client=client, binding=github)
        say("starting the container and checking Codex's sandbox")
        workdir = opened_at(project)
        agent_args = [
            'run',
            '-d',
            '--name',
            name,
            '--network',
            network,
            '--ip',
            client,
            '--add-host',
            'agent-proxy:' + proxy,
            *(['--add-host', 'jail-github-broker:' + broker] if broker else []),
            *common,
            '--label',
            f'{VERSION_LABEL}={VERSION}',
            *(['--label', f'{BROKER_BINDING_LABEL}={selection["binding"]}'] if broker else []),
            '--security-opt=seccomp=' + str(ROOT / 'containers/codex-seccomp.json'),
            '--security-opt=' + CODEX_LABEL,
            '--user',
            f'{os.getuid()}:{os.getgid()}',
            *limit_args(),
            '--tmpfs',
            '/tmp:rw,nosuid,nodev,size=512m',
            '--mount',
            DESKTOP_RUN,
            *mount(home, '/home/agent'),
            *mount(t3_home, '/home/agent/.t3'),
            *mount(sshd, '/run/jail-sshd', True),
            *mount(policy, '/run/codex-policy', True),
            *mount(policy / 'passwd', '/etc/passwd', True),
            *mount(policy / 'group', '/etc/group', True),
            *[w for target, f in (files or {}).items() for w in mount(f['source'], target, True, resolve_source=False)],
            *mount(project, '/workspace', resolve_source=False),
            *(mount(project, workdir, resolve_source=False) if workdir != '/workspace' else []),
            '--workdir=' + workdir,
            *[w for k, v in SESSION_ENV.items() for w in ('-e', f'{k}={v}')],
            '-e',
            'JAIL_PROJECT=' + workdir,
            controller_image(),
        ]
        # The relay and broker may take time to start. Scan again at the project mount, while cleanup can undo
        # whatever this launch already created.
        recheck_mount_sources(sources, previous=previous)
        backend().run(*agent_args)
        agent = inspect(name)
        if not agent or not agent['State']['Running']:
            raise ValueError('The container stopped during startup')
        address = agent['NetworkSettings']['Networks'][network]['IPAddress']
        backend().run(
            'run',
            '-d',
            '--name',
            bridge,
            '--network=' + egress,  # for its loopback publication; it serves the desktop apps, through sshd's key
            *sidecar,
            '--user=1001:1001',
            '-p',
            '127.0.0.1::2222',
            '--entrypoint=/opt/venv/bin/python',
            controller_image(),
            '-I',
            '/opt/agent-environment/port_bridge.py',
            '--target',
            address,
            '--port',
            '2222',
        )
        backend().connect_network(network, bridge)
        gate.close()  # Podman can see the new mounts before any readiness probes run.
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            info = inspect(name)
            if not info or not info['State']['Running']:
                raise ValueError('The container stopped during startup')
            # sshd starts only after Codex's sandbox preflight passes (containers/codex_session.py).
            if backend().exec(name, 'pgrep', '-x', 'sshd', check=False).returncode == 0:
                break
            time.sleep(0.2)
        else:
            raise ValueError('Codex startup timed out')
        publication = inspect(bridge)['NetworkSettings']['Ports']['2222/tcp'][0]
        if publication['HostIp'] != '127.0.0.1':
            raise ValueError('SSH publication must be loopback-only')
        link_ssh(base, state, name, publication['HostPort'], project, connection=selected_connection)
        say('waiting for SSH')
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            probe = subprocess.run(
                [
                    '/usr/bin/ssh',
                    '-F',
                    str(base / 'client_config'),
                    '-o',
                    'ProxyCommand=none',
                    '-o',
                    'BatchMode=yes',
                    '-o',
                    'ConnectTimeout=2',
                    name,
                    'true',
                ],
                capture_output=True,
                text=True,
            )
            if probe.returncode == 0:
                break
            if stopped(name):
                raise ValueError('The container stopped during startup')
            time.sleep(0.2)
        else:
            raise ValueError('SSH readiness failed: ' + probe.stderr[-1000:])
        record = {
            **selection,
            'container': agent.get('Id'),
            'connection': selected_connection,
            'engine': selected_engine,
            'session': session_digest(wanted),
        }
        if not matches_home(inspect(name), record):
            raise ValueError('Could not confirm the running container mounted the selected profile home')
        with remote_lock(state):
            write_managed(base / MOUNTED_HOME, json.dumps(record), 0o600)
            pending.unlink(missing_ok=True)
        if remote:
            say('starting Remote Control for ' + ', '.join(remote))
            start_remote(project, remote)
        say(f'ready: {name} for {project}')
    except BaseException as exc:
        # Keep the container's own output: it is removed below and holds the real cause.
        logs = None
        with contextlib.suppress(OSError, ValueError, subprocess.SubprocessError):
            if inspect(name):
                logs = backend().logs(name, tail=40)
        try:
            stop(project, state, report=False)
        except (OSError, ValueError, subprocess.SubprocessError) as cleanup:
            say(f'Could not finish failed startup cleanup for {name}: {cleanup}')
        output = (logs[0] + logs[1]).strip() if logs else ''
        if output and isinstance(exc, Exception):
            raise ValueError(f'{exc}. Container output:\n{output[-3000:]}') from exc
        raise


def up_to_date(info):
    """A running environment matches this jail-env code and the current image build."""
    if (info['Config'].get('Labels') or {}).get(VERSION_LABEL) != VERSION:
        return False
    image = backend().image_id(controller_image()) or ''
    return not image or info.get('Image', '').removeprefix('sha256:') == image


def saved(project, state):
    """The apps, extra hosts and workspace pin a project was last started with."""
    tag = names(project)[0]
    policy = state / tag / 'policy'
    try:
        binding = json.loads(saved_policy_session(state, tag))
        extra = binding.get('allow_hosts')
        if extra is None and (policy / 'relay-policy.json').is_file():
            # Started before the policy moved out of this folder: recover its extra hosts once.
            known = {d['host'] for d in destinations(APPS)['destinations']}
            extra = [
                r['host']
                for r in json.loads((policy / 'relay-policy.json').read_text())['destinations']
                if r['host'] not in known
            ]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return tuple(extra or ()), binding.get('chatgpt_workspace_id'), last_profile(state, tag) or 'default'


def proxy_command(project, state, connection=None, *, route=None):
    """SSH ProxyCommand: start the environment if needed, then carry the connection to its sshd."""
    # Desktop apps run ssh with a minimal PATH, so pin the interpreter and the Podman directory.
    podman = hosttools.search('podman')[0]
    if inside := hosttools.agent_folder(sys.executable):
        raise ValueError(
            f'{sys.executable} goes through {inside}, which agents can write; run jail with another Python'
        )
    folders = [*hosttools.TRUSTED, '/usr/bin', '/bin', '/usr/sbin', '/sbin']
    path = ':'.join(dict.fromkeys([*folders, *([str(Path(podman).parent)] if podman else [])]))
    words = ['/usr/bin/env', 'PATH=' + path]
    if connection:
        words.append('JAIL_PODMAN_CONNECTION=' + connection)
    elif route:
        # Keep the default image record key while selecting the same engine in a desktop process.
        words[1:1] = ['-u', 'CONTAINER_HOST', '-u', 'JAIL_PODMAN_CONNECTION']
        words.append('CONTAINER_CONNECTION=' + route)
    # Through the stable controller/current link when installed, so updates and pruned snapshots don't break it.
    script = controller_dir() / 'current/containers/jail_env.py' if installed(ROOT) else ROOT / 'containers/jail_env.py'
    words += [sys.executable, '-E', '-s', str(script), 'connect', '--project', str(project), '--state-dir', str(state)]
    if any('\n' in w or '\r' in w or '%' in w for w in words):
        raise ValueError('ProxyCommand path contains an unsupported character')
    return shlex.join(words)


def saved_proxy(text):
    """(project, Podman connection) of a saved entry's ProxyCommand, or None when it isn't one Jail wrote."""
    line = re.search(r'^  ProxyCommand (.+)$', text, re.MULTILINE)
    words = shlex.split(line[1]) if line else []
    if words[:1] != ['/usr/bin/env'] or words[-5:-4] != ['connect'] or words[-4:-3] != ['--project']:
        return None
    prefix = 'JAIL_PODMAN_CONNECTION='
    return Path(words[-3]), next((w.removeprefix(prefix) for w in words if w.startswith(prefix)), None)


def saved_entry(path):
    """(text, project, Podman connection) of a saved SSH entry, refusing one Jail didn't write for its folder."""
    if path.is_symlink() or not path.is_file():
        raise ValueError('not a regular file')
    text = path.read_text()
    found = saved_proxy(text)
    if not found or names(found[0])[0] != path.parent.name:
        raise ValueError('not an entry Jail wrote')
    return text, *found


def refresh_entries(state):
    """Rewrite the ProxyCommand of every saved desktop entry as this version writes it (jail setup), so an entry
    saved earlier stops using an interpreter, PATH or checkout this version wouldn't."""
    for folder in sorted(state.glob('*')) if state.is_dir() else []:
        paths = [folder / 'client_config', folder / 'ssh_config']
        if folder.is_symlink() or not re.fullmatch(r'[0-9a-f]{16}', folder.name):
            continue
        for path in (p for p in paths if p.is_symlink() or p.exists()):
            try:
                project = saved_entry(path)[1]
                hosttools.select(project)
                with project_lock(project):
                    # Again under the lock: a start may have rewritten it, with another connection.
                    text, same, connection = saved_entry(path)
                    mounted = settled_home(state, folder.name)
                    route = mounted.get('connection') if mounted and mounted.get('binding') else None
                    line = '  ProxyCommand ' + proxy_command(same, state, connection, route=route)
                    wanted = re.sub(r'^  ProxyCommand .+$', lambda _: line, text, flags=re.MULTILINE)
                    if wanted != text:
                        write_managed(path, wanted, 0o600)
                        say(f'updated the saved SSH entry {path}')
            except (OSError, ValueError) as exc:
                say(f'left the saved SSH entry {path} as it is ({exc}); run jail apps off, then on, in its project')
    return 0


def ensure_engine():
    try:
        engine()
        return
    except (subprocess.SubprocessError, OSError):
        if platform.system() != 'Darwin':
            raise
    with machine_lock():
        try:
            engine()
            return
        except (subprocess.SubprocessError, OSError):
            active = backend()
            state = active.machine_state()
            if state and state[0] == 'starting':
                if active.wait_for_starting_machine(engine_basic):
                    harden_podman_machine_subids(state[1])
                    engine()
                    return
                state = active.machine_state()
                if state and state[0] == 'starting':
                    raise ValueError(
                        f'Podman machine {state[1]} is still starting; wait a moment or run: '
                        f'podman machine stop {state[1]} && podman machine start {state[1]}'
                    ) from None
            if state and state[0] == 'stopped':
                say('starting the Podman machine')
                podman_start(state[1])
                harden_podman_machine_subids(state[1])
                engine()
                return
            if state and state[0] == 'running':
                harden_podman_machine_subids(state[1])
                engine()
                return
            raise


def podman_start(machine='podman-machine-default'):
    """podman machine start in a session of its own. The VM's processes (vfkit or krunkit, gvproxy) inherit
    it. A desktop app that gives up on a slow connection kills the connection command's whole process group;
    without this, that kill took the starting VM with it, and the next connection started it again."""
    with subprocess.Popen(
        [hosttools.find('podman'), 'machine', 'start', '--', machine],
        stdin=subprocess.DEVNULL,
        stdout=sys.stderr,
        start_new_session=True,
    ) as starter:
        starter.wait()


def relay(port):
    import socket
    import threading

    conn = socket.create_connection(('127.0.0.1', port), timeout=10)
    conn.settimeout(None)

    def upstream():
        while chunk := os.read(0, 65536):
            conn.sendall(chunk)
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    threading.Thread(target=upstream, daemon=True).start()
    while chunk := conn.recv(65536):
        view = memoryview(chunk)
        while view:
            view = view[os.write(1, view) :]
    return 0


@engine_operation()
def connect(project, state):
    """Used by the SSH alias: Desktop or ssh connecting is all it takes to run the environment."""
    if saved(project, state) is None:
        raise ValueError(f'Run jail claude {shlex.quote(str(project))} --apps once first')
    # stdin already carries the app's SSH handshake; a cold start's children (the readiness probe's ssh
    # reads stdin) must not consume it, or sshd answers "Invalid SSH identification string".
    client = os.dup(0)
    try:
        with open(os.devnull, 'rb') as null:
            os.dup2(null.fileno(), 0)
        ensure(project, state, check=True)
    finally:
        os.dup2(client, 0)
        os.close(client)
    return relay(int(inspect(names(project)[3])['NetworkSettings']['Ports']['2222/tcp'][0]['HostPort']))


def read_provider_input(path, what):
    # A running container may replace a project-local input before its replacement has the launch lock.
    try:
        parent = open_dir(path.anchor, path.parent.relative_to(path.anchor))
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, 'rb') as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError(f'{what}: {path} must be a regular file')
                return stream.read()
        finally:
            os.close(parent)
    except OSError as exc:
        raise ValueError(f'{what}: {path} must be a readable regular file') from exc


def provider_files(profile):
    """The profile's provider_env, ca_file and managed_settings, checked like --provider-env and --ca-file (regular
    files outside Jail's own folders), the provider file as the container will read it (session.provider_variables)
    and the managed settings as a JSON object, so a bad one is refused here rather than by every session:
    {container path: {'source', 'sha256'}}. The digest
    goes into the container's settings, so changing a file's contents, like its path, replaces the container."""
    import session

    files = {}
    for key, target in PROVIDER_FILES.items():
        value = config.profile_settings(profile)[key]
        if not value:
            continue
        where = f'profile {profile} {key} in {config.path()}'
        p = plain(value)
        outside_protected(p, where)
        outside_credentials(p, where)
        if not p.is_file():
            raise ValueError(f'{where}: {p} is not a file')
        data = read_provider_input(p, where)
        if key == 'provider_env':
            try:
                session.provider_variables(data)
            except ValueError as exc:
                raise ValueError(f'{where}: {exc}') from None
        if key == 'managed_settings':
            config.check_managed_settings(data, where)
        files[target] = {'source': str(p), 'sha256': hashlib.sha256(data).hexdigest()}
    return files


def mounted_files(project, state):
    """The provider and CA files the container was last started with (provider_files), from its settings."""
    try:
        binding = json.loads(saved_policy_session(state, names(project)[0]))
        return binding.get('files') or {}
    except (OSError, ValueError, AttributeError):
        return {}


_HELD = {}  # (lock path, thread) -> [the open, locked file, depth]


def project_starting(tag):
    """Whether a command holds the project's exclusive lock."""
    try:
        with (data_dir() / 'locks' / f'{tag}.lock').open('rb') as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except FileNotFoundError:
        pass
    return False


@contextlib.contextmanager
def project_lock(project):
    """The lock every start, stop, settings change and relay refresh of a project holds. Lock order: this lock,
    then the launch gate, then remote/.lock. A command that must keep several steps together (apps off with its
    stop, a Remote Control switch with the process) holds it around them; the steps take it again, which only
    counts up in the same thread."""
    key = (data_dir() / 'locks' / (names(project)[0] + '.lock'), threading.get_ident())
    if key in _HELD:
        _HELD[key][1] += 1
        try:
            yield
        finally:
            _HELD[key][1] -= 1
        return
    lock = hold(key[0])
    _HELD[key] = [lock, 1]
    try:
        yield
    finally:
        del _HELD[key]
        lock.close()


def started_under(info, project, state):
    """Whether the project's container was started under this state root, from where its policy folder is mounted."""
    policy = Path(state) / names(project)[0] / 'policy'
    sources = [m.get('Source', '') for m in info.get('Mounts') or [] if m.get('Destination') == '/run/codex-policy']

    return not sources or any(current_state_bind(source, policy) for source in sources)


@engine_operation()
def ensure(
    project,
    state,
    allow_hosts=None,
    workspace_id=None,
    profile=None,
    check=False,
    restart=False,
    *,
    project_identity=None,
):
    """Start the project's container unless an up-to-date one is running; settings default to the last start.
    Returns the profile it runs with. A running container that needs replacing (a profile switch, other extra
    hosts or pin, an older image) is replaced only when nothing else runs in it, or with restart. Everything is
    read and decided under the project lock, so a start in another process can't change it in between."""
    import github_broker

    validate_state_root()
    with project_lock(project):
        if project_identity is not None and mount_source_identity('Project', Path(project)) != project_identity:
            raise ValueError(f'Project {project} was replaced after Jail checked it')
        last = saved(project, state)
        previous = last or ((), None, 'default')
        chosen, source = config.profile_for(project, profile)
        profile = chosen or previous[2]
        if last and source in ('project', 'default') and profile != previous[2]:
            say(f'{project} uses profile {profile} from {config.path()} (it last ran with {previous[2]})')
        # The ChatGPT workspace pin belongs to the profile: Codex writes it into the profile's own config.toml.
        pinned = config.profile_settings(profile)['workspace']
        if workspace_id and pinned and workspace_id.lower() != pinned:
            raise ValueError(
                f'profile {profile} pins ChatGPT workspace {pinned} in {config.path()}; not {workspace_id}'
            )
        files = provider_files(profile)
        if managed := files.get(config.MANAGED_SETTINGS):
            config.refuse_writable_managed_settings(
                managed['source'], project, f'profile {profile} managed_settings in {config.path()}'
            )
        kept = previous[1] if profile == previous[2] else None  # never carry a pin over to another profile
        configured = config.allow_hosts(project)  # [projects] allow_hosts in config.toml, when the file sets them
        hosts = tuple(allow_hosts) if allow_hosts else tuple(configured) if configured is not None else previous[0]
        wanted = (hosts, workspace_id or pinned or kept, profile)
        name, bridge = names(project)[1], names(project)[3]
        github = github_broker.check_app(project, config.github_app(profile))
        tag = names(project)[0]
        record = settled_home(state, tag)
        mounted = read_home_record(state, tag)
        pending = read_home_record(state, tag, PENDING_HOME)
        if (
            github
            or (mounted and mounted.get('binding') and mounted.get('container'))
            or (pending and pending.get('binding'))
        ):
            ensure_engine()
            identity, _ = engine_identity()
            engine()
        else:
            identity = None
        info = inspect(name)
        if info and info['State']['Running'] and not started_under(info, project, state):
            raise ValueError(
                f'{project} runs with a different state mount. Stop the project: {retire_project_hint(name, project)}'
            )
        current = info and info['State']['Running'] and up_to_date(info) and not stopped(bridge)
        same_files = files == mounted_files(project, state)
        if github:
            refuse_github_token(files)
        selection = expected_home(state, tag, profile, github)
        same_home = not pending and matches_home(info, record)
        same_home = same_home and all(record.get(k) == v for k, v in selection.items())
        if same_home and github:
            same_home = broker_engine_matches(record, identity, info)
        if current and wanted == previous and same_files and same_home and not restart:
            reconcile(project, state, wanted[0], wanted[2])  # profile settings changes apply now
            admit(project, state)
            return wanted[2]
        refuse_legacy_roots()  # before anything is stopped or built; the launch gate checks again
        previous_sources = (
            mount_source_state([('Project', project, True)])
            if project_identity is None
            else {Path(project): project_identity}
        )
        ensure_engine()
        if check and project_identity is None:
            workspace(project)
        image = controller_image()
        if backend().run('image', 'inspect', image, check=False).returncode:
            if image != BUILD_TAG:
                raise ValueError(f'the image installed with this Jail ({image[:19]}) is gone; run: jail setup')
            with launch_lock():
                refuse_legacy_roots()
                refuse_legacy_containers(running_containers(backend()))
            say(f'building {image} (first time only)')
            backend().run(
                'build', '--target', 'env', '-f', ROOT / 'containers/Containerfile', '-t', image, ROOT, capture=False
            )
        if info and info['State']['Running'] and not restart:
            busy = active_sessions(name) or admitted_elsewhere(project, state)
            if busy:
                reason = replacement_reason(info, wanted, previous, same_files, same_home)
                raise ValueError(
                    f'the project container has to be replaced ({reason}), but '
                    f'{busy} process{"es are" if busy > 1 else " is"} still running in it (a terminal, a desktop app or '
                    'Remote Control). Finish them, or pass --restart to replace it now'
                )
        start(project, state, *wanted, replace=True, quiet=True, files=files, previous_sources=previous_sources)
        admit(project, state)
    return wanted[2]


# Every jail process that uses the shared container (a terminal session, a desktop app's connection, a sign-in)
# holds this lock shared from the moment ensure() lets it in until it exits, so a replacement in another
# process sees it even before its podman exec or SSH connection shows up in the container.
_ADMITTED = {}  # sessions lock path -> the open, shared-locked file


def sessions_lock(project, state):
    return state / (names(project)[0] + '.sessions.lock')


def admit(project, state):
    """Hold the project's sessions lock shared for the rest of this process (taken under the project lock,
    so no replacement can come between the decision to use the container and this)."""
    path = sessions_lock(project, state)
    if path in _ADMITTED:
        return
    stream = open(path, 'a')
    fcntl.flock(stream, fcntl.LOCK_SH)
    _ADMITTED[path] = stream


def admitted_elsewhere(project, state):
    """1 when another jail process is using the container (it holds the sessions lock), else 0."""
    path = sessions_lock(project, state)
    if path in _ADMITTED:  # this process's own admission doesn't count
        _ADMITTED.pop(path).close()
    with open(path, 'a') as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 1
        fcntl.flock(stream, fcntl.LOCK_UN)
    return 0


@engine_operation()
def login(project, state, allow_hosts=None, workspace_id=None, profile=None, restart=False, *, project_identity=None):
    """jail codex --login: the profile's Codex sign-in through the container's SSH tunnel."""
    state = Path(state)
    validate_state_root()
    state.mkdir(parents=True, exist_ok=True, mode=0o700)  # a first sign-in may come before any start
    ensure(project, state, allow_hosts, workspace_id, profile, restart=restart, project_identity=project_identity)
    print(
        'Open the printed URL in your browser on this Mac; the sign-in returns through the SSH tunnel.', file=sys.stderr
    )
    return subprocess.call(login_command(project, state))


def active_sessions(name):
    """How many processes run in the container besides its own sshd (process 1): terminals, desktop app
    connections, Remote Control. Unknown counts as busy, so work is never lost on a guess."""
    result = backend().top(name, 'pid', 'comm')
    lines = [line.split() for line in (result.stdout or '').splitlines() if line.strip()]
    # Only a well-formed listing whose process 1 is sshd can say "idle"; anything else counts as busy.
    if result.returncode or not lines or [w.upper() for w in lines[0][:2]] != ['PID', 'COMMAND']:
        return 1
    rows = [row for row in lines[1:] if len(row) >= 2]
    if len(rows) != len(lines) - 1 or ['1', 'sshd'] not in [row[:2] for row in rows]:
        return 1
    return sum(1 for row in rows if row[0] != '1')


def replacement_reason(info, wanted, previous, same_files=True, same_home=True):
    if not up_to_date(info):
        return 'it runs an older Jail image or version'
    if wanted[2] != previous[2]:
        return f'profile {previous[2]} to {wanted[2]}'
    if wanted[0] != previous[0]:
        return 'other extra hosts'
    if wanted[1] != previous[1]:
        return 'another ChatGPT pin'
    if not same_files:
        return "the profile's provider_env, ca_file or managed_settings changed"
    if not same_home:
        return 'the profile home or GitHub binding changed'
    return 'its desktop bridge stopped'


def reconcile(project, state, allow_hosts, profile):
    """Apply the profile's current settings to a running shared container: privacy, the relay's presets (the
    relay reloads them; open tunnels to removed destinations close), and a check that its GitHub binding still
    uses the profile's App."""
    with remote_lock(state):
        home = project_home(project, state, profile)
        claude = 'claude' in profile_remote(state, profile, home)
        configure_claude(home, claude, config.strict_privacy(profile))
    if (state / names(project)[0] / 'relay').is_dir():
        publish_policy(project, state, allow_hosts, profile)


def set_apps(project, state, on):
    base = state / names(project)[0]
    name = names(project)[1]
    with project_lock(project):
        if on:
            publish_apps(base, state, name, project)
        else:
            errors = []
            with teardown_step(errors, 'Could not remove the saved SSH entry'):
                if link := state_path_symlink(base):
                    raise ValueError(f'Jail state path must not contain symlinks: {link}')
                (base / 'ssh_config').unlink(missing_ok=True)
            with teardown_step(errors, 'Could not remove the Claude Desktop entry'):
                with host_config_lock():
                    register_desktop(project, name, remove=True, state=state)
            if errors:
                raise ValueError('\n'.join(errors))


@engine_operation()
def stop_project(project, state, *, apps, remote, stop_options):
    errors = []
    remote_status = 0
    with project_lock(project):
        if remote:
            with teardown_step(errors, 'Could not turn off Remote Control'):
                remote_status = remote_control(project, state, 'off', **stop_options)
        if apps:
            with teardown_step(errors, 'Could not remove desktop registration'):
                set_apps(project, state, False)
        with teardown_step(errors, 'Could not stop the project container'):
            stop(project, state, report=not apps, **stop_options)
    for error in errors:
        say(error)
    return int(bool(errors or remote_status))


def checklist(project, state):
    """What is set up and what is still yours to do, with the exact command or click for each."""
    profile = (saved(project, state) or ((), None, 'default'))[2]
    home = project_home(project, state, profile)
    name = names(project)[1]
    folder = opened_at(project)
    steps = [
        (
            (home / '.claude/.credentials.json').is_file(),
            'Claude Code sign-in (terminal)',
            'run: jail claude -i   then type /login',
        ),
        (
            (home / '.codex/auth.json').is_file(),
            'Codex sign-in (terminal and ChatGPT app)',
            'run: jail codex -i   and finish the browser sign-in it opens',
        ),
        (
            (home / '.config/gh/hosts.yml').is_file(),
            'GitHub sign-in (pushes and pull requests)',
            'run: jail shell   then: github-login',
        ),
    ]
    if read_home_record(state, names(project)[0]) and home.is_relative_to(state.parent.resolve() / BROKER_HOMES):
        steps[-1] = (True, 'GitHub App broker (pushes and pull requests)', 'set the binding on the host')
    if apps_enabled(project, state):
        steps.append(
            (
                None,
                'Claude Desktop',
                f'Code tab > environment menu (shows "Local") > SSH > "{desktop_name(project)}", folder {folder}. Desktop signs itself in.',
            )
        )
        steps.append(
            (
                None,
                'ChatGPT app',
                f'Settings > Connections > turn on {name}, folder {folder}. Uses the Codex sign-in above.',
            )
        )
        steps.append(
            (
                None,
                'T3 Code',
                f'Settings > Environments > Add Environment > SSH > {name}, folder {folder}; set Codex permission mode to Auto-accept edits or Auto. Uses the Claude Code and Codex sign-ins above.',
            )
        )
    return profile, steps


def guidance(project, state):
    profile, steps = checklist(project, state)
    lines = [
        f'jail: the Jail container for {project} is running. Claude Code and Codex share it'
        + (f' (profile {profile}).' if profile != 'default' else '.'),
        '  Open: jail claude -i   jail codex -i   jail shell',
    ]
    lines.append('  Left for you:' if any(done is not True for done, _, _ in steps) else '  Nothing left to set up.')
    for done, what, how in steps:
        mark = '\u2713' if done else ('\u25cb' if done is False else '\u2192')
        lines.append(f'   {mark} {what}' + ('' if done else f': {how}'))
    if apps_enabled(project, state):
        lines.append('  The desktop apps start this container by themselves. Remove them with: jail stop --apps')
    else:
        lines.append('  Desktop apps: add --apps to connect Claude Desktop, the ChatGPT app and T3 Code')
    return '\n'.join(lines)


def desktop_name(project):
    return 'Jail: ' + Path(project).name


def register_desktop(project, name, remove=False, state=None):
    """List the environment in Claude Desktop's SSH menu through sshConfigs in ~/.claude/settings.json."""
    path = Path.home() / '.claude/settings.json'
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f'{path} must be a regular file')
    text = path.read_text() if path.exists() else ''
    try:
        data = json.loads(text) if text.strip() else {}
    except ValueError:
        command = 'jail stop --apps' if remove else 'jail claude --apps'
        raise ValueError(f'{path} is not valid JSON; fix it, then run {command} again') from None
    if not isinstance(data, dict) or not isinstance(data.get('sshConfigs', []), list):
        raise ValueError(f'{path} must be a JSON object whose sshConfigs is a list')

    def stale(e):
        # Jail's own entries only: this one, and any whose project has had its apps turned off or removed.
        ident = e.get('id', '') if isinstance(e, dict) else ''
        return ident == name or (
            state is not None
            and ident.startswith('jail-env-')
            and not (state / ident.removeprefix('jail-env-') / 'ssh_config').is_file()
        )

    entries = [e for e in data.get('sshConfigs', []) if not stale(e)]
    if not remove:
        entries.append({'id': name, 'name': desktop_name(project), 'sshHost': name})
    if entries:
        data['sshConfigs'] = entries
    else:
        data.pop('sshConfigs', None)
    updated = json.dumps(data, indent=2) + '\n'
    if updated == text or (remove and not text):
        return
    path.parent.mkdir(mode=0o700, exist_ok=True)
    write_managed(path, updated, 0o600)


def signed_in(project, state):
    profile = (saved(project, state) or ((), None, 'default'))[2]
    return (project_home(project, state, profile) / '.codex/auth.json').is_file()


NAMES = {'claude': 'Claude Code', 'codex': 'Codex', 'shell': 'A shell', 'exec': 'A command'}


def exec_command(project, tool, arguments=(), *, container=None):
    """Enter the running container directly, through ENTER; no SSH is involved in terminal use."""
    argv = {
        'claude': ['claude', *arguments],
        'codex': ['codex', *arguments],
        'shell': ['bash', '-l', *arguments],
        'exec': list(arguments),
    }[tool]
    if not argv:
        raise ValueError('jail exec needs a command, for example: jail exec -- git status')
    return [
        'exec',
        '-i',
        *(['-t'] if sys.stdin.isatty() else []),
        '-w',
        opened_at(project),
        *[
            w
            for k in ('TERM', 'COLORTERM', 'TERM_PROGRAM')
            if os.environ.get(k)
            for w in ('-e', f'{k}={os.environ[k]}')
        ],
        container or names(project)[1],
        *ENTER,
        *argv,
    ]


@engine_operation()
def run(
    tool,
    project,
    state=DEFAULT_STATE,
    interactive=False,
    apps=None,
    arguments=(),
    allow_hosts=(),
    profile=None,
    remote=False,
    restart=False,
    *,
    project_identity=None,
):
    """jail claude|codex|shell|exec: start the project's container; -i opens the tool; --apps connects the apps."""
    validate_state_root()
    state = Path(state)
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    terminal = tool in ('shell', 'exec') or interactive
    checked = {'project_identity': project_identity} if project_identity is not None else {}
    with project_lock(project):  # the start and the desktop entry together, so an apps off lands before or after
        profile = ensure(project, state, allow_hosts, None, profile, check=True, restart=restart, **checked)
        if terminal:
            # An explicit restart can replace the admitted container after the lock is released.
            info = inspect(names(project)[1])
            container = info and info.get('Id')
            if not container:
                raise ValueError('Could not identify the project container for this session')
        if apps is not None:
            set_apps(project, state, apps)
    if remote and (code := remote_control(project, state, 'on', (tool,), profile, **checked)):
        return code
    # Codex's browser sign-in calls back to the container, so it runs through the private SSH tunnel.
    if (apps or (tool == 'codex' and interactive)) and not signed_in(project, state) and sys.stdin.isatty():
        say('Codex needs a one-time sign-in. Open the URL below in your browser on this Mac.')
        subprocess.call(login_command(project, state))
    if terminal:
        if tool != 'exec':
            print(
                f'\U0001f512 jail: {NAMES[tool]} is running in the Jail container for {project}.',
                file=sys.stderr,
                flush=True,
            )
        return (
            backend()
            .run(*exec_command(project, tool, arguments, container=container), capture=False, check=False)
            .returncode
        )
    print(guidance(project, state), file=sys.stderr)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        'command',
        choices=(
            'build',
            'start',
            'stop',
            'status',
            'connect',
            'login',
            'apps',
            'off',
            'shell',
            'cli',
            'remote-on',
            'remote-off',
            'refresh-entries',
        ),
    )
    ap.add_argument(
        '--tool', action='append', choices=REMOTE_TOOLS, help='remote-on/off: only this tool (default both)'
    )
    ap.add_argument('--project', default=None)
    ap.add_argument('--state-dir', default=str(DEFAULT_STATE), help=argparse.SUPPRESS)  # saved desktop entries pass it
    ap.add_argument('--allow-host', action='append', default=[])
    ap.add_argument('--profile')
    ap.add_argument('--confirm-original-engine', action='store_true')
    ap.add_argument('--remote', action='store_true', help=argparse.SUPPRESS)
    ap.add_argument('--chatgpt-workspace', help='pin Codex sign-in to this ChatGPT workspace ID')
    args, extra = ap.parse_known_args(argv)
    if args.confirm_original_engine and args.command not in ('stop', 'off'):
        ap.error('--confirm-original-engine is for stop only')
    if args.remote and args.command not in ('stop', 'off'):
        ap.error('--remote is for stop only')
    hosttools.start(args.project)
    if args.chatgpt_workspace and args.command != 'login':
        raise ValueError(
            f'--chatgpt-workspace is for login only, not {args.command}; pin a workspace for a profile with '
            'codex = { chatgpt_workspace = "..." } in config.toml'
        )
    if extra and extra[0] == '--':
        extra = extra[1:]
    if Path(args.state_dir).expanduser().is_symlink():
        raise ValueError('State root must not be a symlink')
    if not args.state_dir or not same_folder(args.state_dir, DEFAULT_STATE):
        raise ValueError(f'--state-dir {args.state_dir} is not supported: Jail keeps its state in {DEFAULT_STATE}')
    if args.command not in ('status', 'stop'):
        validate_state_root()
    state = DEFAULT_STATE.resolve()
    if args.command == 'refresh-entries':
        return refresh_entries(state)
    if args.command == 'build':
        engine()
        backend().run(
            'build', '--target', 'env', '-f', ROOT / 'containers/Containerfile', '-t', BUILD_TAG, ROOT, capture=False
        )
        return 0
    if not args.project:
        ap.error('--project is required')
    chosen = plain(args.project)
    # Refuse broad folders before walking them; the walk of a home directory can take minutes.
    if chosen == Path(chosen.anchor) or os.path.ismount(chosen) or chosen == Path.home().resolve():
        raise ValueError('Select a project subdirectory, not a filesystem mount root or home directory')
    for folder in (state, *(state.parent / n for n in ('homes', BROKER_HOMES, 'remote'))):
        if overlaps(chosen, folder):
            raise ValueError(f"Project overlaps Jail's host-only state at {folder}; select a different path")
    if args.command == 'start' and not (chosen / '.git').exists():
        repos = [c.name for c in chosen.iterdir() if (c / '.git').exists()] if chosen.is_dir() else []
        if len(repos) > 1:
            say(
                f'warning: {chosen} holds {len(repos)} repositories and all of them will be shared; pass one repository with --project to narrow it'
            )
    if args.command not in ('status', 'stop', 'off', 'remote-off', 'connect'):  # those mount nothing new
        project, project_identity = checked_workspace(chosen)
    if args.command not in ('status', 'stop'):
        state.mkdir(parents=True, exist_ok=True, mode=0o700)
    # A connection skips the full-tree check while its environment is already running.
    if args.command == 'connect':
        return connect(chosen, state)
    # Status, stop and off mount nothing, so they skip the tree walk and credential check; a project
    # that gained a credential directory since it started can still be stopped.
    if args.command in ('status', 'stop', 'off', 'remote-off'):
        stop_options = {'confirm_original_engine': True} if args.confirm_original_engine else {}
        if not chosen.is_dir() and not (state / names(chosen)[0]).is_dir():
            raise ValueError('Select an existing directory')
        if args.command == 'remote-off':
            return remote_control(chosen, state, 'off', tuple(args.tool or REMOTE_TOOLS))
        if args.command == 'status':
            print(json.dumps(status(chosen, state)))
            return 0
        if args.command == 'off' or args.remote:
            return stop_project(
                chosen, state, apps=args.command == 'off', remote=args.remote, stop_options=stop_options
            )
        with project_lock(chosen):
            stop(chosen, state, **stop_options)
        return 0
    if args.command == 'remote-on':
        return remote_control(project, state, 'on', tuple(args.tool or REMOTE_TOOLS), project_identity=project_identity)
    tool = {'shell': 'shell', 'cli': 'codex'}.get(args.command, 'codex')
    if args.command in ('start', 'apps'):
        return run(
            tool,
            project,
            state,
            apps=True if args.command == 'apps' else None,
            allow_hosts=args.allow_host,
            profile=args.profile,
            project_identity=project_identity,
        )
    if args.command == 'login':
        return login(
            project, state, args.allow_host, args.chatgpt_workspace, args.profile, project_identity=project_identity
        )
    return run(
        tool,
        project,
        state,
        interactive=True,
        arguments=extra,
        allow_hosts=args.allow_host,
        profile=args.profile,
        project_identity=project_identity,
    )


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, subprocess.CalledProcessError, OSError) as exc:
        detail = (getattr(exc, 'stderr', None) or '').strip()
        print('jail: ' + str(exc) + ('\n' + detail[-2000:] if detail else ''), file=sys.stderr)
        sys.exit(2)

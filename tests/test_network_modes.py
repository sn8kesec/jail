"""A profile's network mode: which containers get it, what the open relay allows and logs, and what an upgrade or
a rollback does to relays that run meanwhile."""
import contextlib
import importlib
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy',
           'relay', 'codex_session')
OPEN = 'version = 1\n[defaults]\nprofile = "w"\n[profiles.w]\nnetwork_mode = "open"\n'


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    saved = {n: sys.modules.pop(n) for n in MODULES if n in sys.modules}
    yield SimpleNamespace(**{n: importlib.import_module(n) for n in MODULES})
    for n in MODULES:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def write(text):
    path = Path.home() / '.config/jail/config.toml'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def compiled(folder):
    return json.loads((folder / 'policy.json').read_text())


def hosts(policy):
    return {d['host'] for d in policy['destinations']}


# ---- network_mode in config.toml ----------------------------------------------------------------------

@pytest.mark.parametrize('value', ['"unrestricted"', '"Open"', '""', 'true', '["open"]'])
def test_an_unknown_network_mode_is_an_error(jail, value):
    write(f'version = 1\n[profiles.w]\nnetwork_mode = {value}\n')
    with pytest.raises(ValueError, match='network_mode must be "relay", "open" or "none"'):
        jail.config.load()


def test_a_profile_uses_the_relay_unless_it_says_otherwise(jail):
    assert jail.config.network_mode('default') == 'relay'
    write(OPEN)
    assert jail.config.network_mode('w') == 'open' and jail.config.network_mode('other') == 'relay'


def test_the_open_template_sets_the_mode(jail, monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', 'personal', '--template', 'open'])
    assert jail.launcher.main() == 0
    assert jail.config.network_mode('personal') == 'open'


# ---- Which mode a run gets ----------------------------------------------------------------------------

@pytest.fixture
def dispatch(jail, monkeypatch, project, capsys):
    """What `jail claude PROJECT *flags` runs: 'shared', or the dry-run plan's JAIL_NETWORK for a run of its own."""
    def go(*flags):
        shared = []
        monkeypatch.setattr(jail.jail_env, 'run', lambda *a, **k: shared.append(a) or 0)
        words = ['jail', 'claude', str(project), *flags]
        monkeypatch.setattr(sys, 'argv', words)
        if '--temp' not in flags and '--network' in flags or '--temp' in flags:
            monkeypatch.setattr(sys, 'argv', [*words, '--dry-run'])
        assert jail.launcher.main() == 0
        return 'shared' if shared else json.loads(capsys.readouterr().out)['services']['agent']['environment']
    return go


@pytest.mark.parametrize('flags, mode', [
    (['--temp'], 'open'),
    (['--temp', '--network', 'relay'], 'relay'),
    (['--temp', '--network', 'none'], 'none'),
    (['--temp', '--network', 'unrestricted'], 'unrestricted'),
    (['--network', 'open'], 'open'),
])
def test_the_flag_comes_before_the_profiles_mode(dispatch, flags, mode):
    write(OPEN)
    env = dispatch(*flags)
    assert env['JAIL_NETWORK'] == mode
    assert ('NODE_USE_ENV_PROXY' in env) == (mode == 'open') and ('HTTPS_PROXY' in env) == (mode in ('open', 'relay'))


def test_without_a_profile_mode_a_temporary_run_uses_the_relay(dispatch):
    env = dispatch('--temp')
    assert env['JAIL_NETWORK'] == 'relay' and 'NODE_USE_ENV_PROXY' not in env


@pytest.mark.parametrize('mode, shared', [('relay', True), ('open', False), ('none', False)])
def test_asking_for_the_relay_never_starts_a_shared_container_in_another_mode(jail, monkeypatch, project, mode, shared):
    write(OPEN.replace('"open"', f'"{mode}"'))
    ran = []
    monkeypatch.setattr(jail.jail_env, 'run', lambda *a, **k: ran.append('shared') or 0)
    monkeypatch.setattr(jail.launcher, 'plan', lambda *a, **k: (_ for _ in ()).throw(ValueError(f'temp {a[9]}')))
    monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(project), '--network', 'relay'])
    if shared:
        assert jail.launcher.main() == 0 and ran == ['shared']
    else:
        with pytest.raises(ValueError, match='^temp relay$'):
            jail.launcher.main()
        assert not ran


@pytest.fixture
def shared(jail, monkeypatch, project, tmp_path, mounted_home):
    """ensure() for a running container last started with profile w; go(mode) says what it did."""
    env = jail.jail_env
    state = tmp_path / 'share/jail/env-projects'
    relay = state / env.names(project)[0] / 'relay'
    relay.mkdir(parents=True)
    (state.parent / 'homes/w/.claude').mkdir(parents=True)

    def go(started, configured, busy=0):
        write(OPEN.replace('"open"', f'"{configured}"'))
        session = relay.parent / 'policy/session.json'
        session.parent.mkdir(exist_ok=True)
        session.write_text(json.dumps({'profile': 'w', **({'network_mode': started} if started else {})}))
        info = mounted_home(env, project, state, 'w')
        events = []
        for name, value in (('inspect', lambda name: info), ('up_to_date', lambda info: True),
                            ('stopped', lambda name: False), ('ensure_engine', lambda: None),
                            ('started_under', lambda *a: True), ('active_sessions', lambda name: busy),
                            ('docker', lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout='', stderr='')),
                            ('start', lambda *a, **k: events.append(k['network_mode']))):
            monkeypatch.setattr(env, name, value)
        env.ensure(project, state)
        return events
    go.relay = relay
    return go


@pytest.mark.parametrize('started, configured', [('relay', 'open'), ('open', 'relay'), (None, 'open'), ('relay', 'none'),
                                                  ('open', 'none'), ('none', 'relay'), ('none', 'open')])
def test_a_changed_mode_replaces_the_shared_container(shared, started, configured):
    assert shared(started, configured) == [configured]


def test_a_changed_mode_waits_for_running_sessions(shared):
    with pytest.raises(ValueError, match=r'network mode relay to open.*--restart'):
        shared('relay', 'open', busy=1)


@pytest.mark.parametrize('mode', ['relay', 'open'])
def test_an_unchanged_mode_is_kept_by_a_reused_container(shared, mode):
    assert shared(mode, mode) == [] and compiled(shared.relay)['mode'] == mode


@pytest.mark.parametrize('running', ['reused', 'replaced'])
def test_an_asked_for_relay_is_refused_when_the_profile_changed_meanwhile(jail, shared, project, running):
    """The command saw a relay profile and chose the shared container; another process made the profile open before
    this one got the project lock. Neither a reuse nor a replacement may run open."""
    state = shared.relay.parents[1]
    assert shared('open' if running == 'reused' else 'relay', 'open') == ([] if running == 'reused' else ['open'])
    before = compiled(shared.relay) if running == 'reused' else None
    events = []
    jail.jail_env.start = lambda *a, **k: events.append('start')
    with pytest.raises(ValueError, match='--network relay was asked for.*"open"; nothing was started'):
        jail.jail_env.ensure(project, state, network='relay', restart=True)
    assert not events and (before is None or compiled(shared.relay) == before)


@pytest.mark.parametrize('flags', [[], ['--remote'], ['--login']])
def test_the_asked_for_mode_reaches_every_shared_admission(jail, monkeypatch, project, flags):
    """Remote Control and sign-in admit the container on their own."""
    env = jail.jail_env
    seen = []
    monkeypatch.setattr(env, 'ensure', lambda *a, **k: seen.append(k.get('network')) or 'default')
    monkeypatch.setattr(env, 'start_remote', lambda *a: set())
    monkeypatch.setattr(env, 'inspect', lambda name: None)
    env.home_dir(env.DEFAULT_STATE, 'default').mkdir(parents=True)
    monkeypatch.setattr(env, 'guidance', lambda *a: '')
    monkeypatch.setattr(env.subprocess, 'call', lambda *a, **k: 0)
    monkeypatch.setattr(sys, 'argv', ['jail', 'codex', str(project), '--network', 'relay', *flags])
    assert jail.launcher.main() == 0
    assert seen == ['relay'] * (2 if flags == ['--remote'] else 1)


def test_a_reused_relay_keeps_its_policy_form(jail, shared, project):
    """As a refresh does: a container this version still counts as current may run a relay that reads schema 2."""
    schema_2(shared.relay, project, 'github.com', profile='w')
    assert shared('relay', 'relay') == []
    assert compiled(shared.relay)['schema'] == 2 and 'mode' not in compiled(shared.relay)
    (shared.relay / 'policy.json').unlink()
    assert shared('relay', 'relay') == [] and compiled(shared.relay)['schema'] == 4


def test_a_container_from_before_modes_counts_as_relay(shared):
    assert shared(None, 'relay') == []


def identity(run):
    """The ID mapping a container is run with and its user: ('', ...) is the keep-id podman.docker adds."""
    run = list(map(str, run))
    ns = [w.partition('=')[2] for w in run if w.startswith('--userns')]
    users = [w.partition('=')[2] or run[i + 1] for i, w in enumerate(run) if w == '--user' or w.startswith('--user=')]
    assert len(users) == 1 and len(ns) < 2, run
    return ''.join(ns), users[0]


@pytest.mark.parametrize('mode', ['relay', 'open'])
def test_a_shared_start_gives_its_relay_the_mode_and_a_log_in_both_modes(tmp_path, monkeypatch, mode):
    """The relay runs as the engine's user, which owns its folders, whatever number this command has (on a macOS
    Podman machine or a remote connection, another one). Its ID mapping is the agent's, like every sidecar's: another
    one makes Podman copy the image. The log folder is the only thing it can write, in relay mode too, so jail net mode
    can switch it to open without a restart."""
    monkeypatch.setattr(os, 'getuid', lambda: 4242)
    monkeypatch.setattr(os, 'getgid', lambda: 4243)
    monkeypatch.syspath_prepend(str(ROOT / 'tests'))
    from test_invariants import start_shared
    write(f'version = 1\n[profiles.default]\nnetwork_mode = "{mode}"\n')
    sessions = []  # the fake start ends in a failure, which puts the previous session.json back
    profiles = importlib.import_module('profiles')
    real = profiles.write_managed
    monkeypatch.setattr(profiles, 'write_managed', lambda path, text, *a: (
        sessions.append(json.loads(text)) if path.name == 'session.json' else None) or real(path, text, *a))
    env, project, state, agent, calls = start_shared(tmp_path, monkeypatch, info={'host': {'idMappings': {
        'uidmap': [{'container_id': 0, 'host_id': 777, 'size': 1}, {'container_id': 1, 'host_id': 100000, 'size': 65536}],
        'gidmap': [{'container_id': 1, 'host_id': 100000, 'size': 65536}, {'container_id': 0, 'host_id': 778, 'size': 1}]}}})
    tag, _, relay = env.names(project)[:3]
    run = next(c for c in calls if c[:1] == ('run',) and '--name' in c and c[c.index('--name') + 1] == relay)
    assert identity(run) == ('', '777:778') and identity(agent)[0] == ''
    assert all(identity(c)[0] == '' for c in calls if c[:2] == ('run', '-d'))
    writable = [w for w in run if str(w).startswith('type=bind') and not w.endswith(',ro')]
    log = Path.home() / '.local/share/jail/net-logs' / tag
    assert writable == [f'type=bind,src={log.resolve()},dst=/run/relay-log']
    assert run[run.index('--log') + 1] == '/run/relay-log/shared.jsonl' and log.is_dir()
    assert not any('relay-log' in str(w) or 'net-logs' in str(w) for w in agent)
    assert compiled(state / tag / 'relay')['mode'] == mode
    assert sessions[0]['network_mode'] == mode
    assert log.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize('info', ['', '{}', '[]', '{"host": {"idMappings": {"uidmap": [], "gidmap": []}}}',
                                  '{"host": {"idMappings": {"uidmap": [{"container_id": 0}], "gidmap": null}}}',
                                  '{"host": {"idMappings": {"uidmap": [{"container_id": 0, "host_id": "7"}],'
                                  ' "gidmap": [{"container_id": 0, "host_id": 7}]}}}'])
def test_without_the_engines_mapping_the_relay_runs_as_this_user(jail, monkeypatch, fake_engine, info):
    """As the agent does. Where that is another user, the relay can't read its policy and refuses everything."""
    fake_engine.reply(stdout=info)
    assert jail.jail_env.engine_user() == f'{os.getuid()}:{os.getgid()}'


def test_each_temporary_open_relay_has_its_own_log(jail, monkeypatch, project, fake_engine):
    monkeypatch.setattr(os, 'getuid', lambda: 4242)
    for session in ('s-temp-1', 's-temp-2'):
        fake_engine.reply(stdout=json.dumps([{'NetworkSettings': {'Networks': {f'{session}-net': {'IPAddress': '10.89.0.7'}}},
                                              'subnets': [{'subnet': '10.89.0.0/24'}]}]))
        jail.launcher.start_relay(session, project, None, 'open')
        run = [c for c in fake_engine.calls if c[1] == 'run'][-1]
        assert run[run.index('--log') + 1] == f'/run/relay-log/{session}.jsonl' and run[-2] == '--client'
        doc = jail.launcher.plan('claude', project)
        assert identity(run) == identity(jail.launcher.run_args(doc, session)) == ('keep-id:uid=1001,gid=1001', '1001:1001')
        assert compiled(jail.paths.data_dir() / 'sessions' / session)['mode'] == 'open'


def test_a_symlinked_log_folder_is_refused(jail, project, tmp_path):
    folder = jail.policy.log_dir(project)
    folder.parent.mkdir(parents=True)
    folder.symlink_to(tmp_path)
    with pytest.raises(ValueError, match='must not contain symlinks'):
        jail.policy.make_log_dir(project)


@pytest.mark.parametrize('mode, value', [('open', '1'), ('relay', '1'), ('none', None)])
def test_every_session_with_a_relay_uses_the_proxy_in_node(jail, monkeypatch, tmp_path, mode, value):
    """enter starts terminal, SSH and Remote Control sessions alike; sshd drops the container's own variables. In relay
    mode too: jail net mode can switch the relay a running session uses, and agent-proxy-open, which only
    an open start adds, decides nothing any more."""
    cs = jail.codex_session
    monkeypatch.delenv('NODE_USE_ENV_PROXY', raising=False)
    monkeypatch.setenv('PATH', os.environ['PATH'])
    session = tmp_path / 'session.json'  # the project's: a start on another engine may say otherwise
    session.write_text(json.dumps({'network_mode': 'relay' if mode == 'open' else 'open'}))
    hosts = tmp_path / 'hosts'
    hosts.write_text('127.0.0.1 localhost # agent-proxy\nagent-proxy\n\n'
                     + ('10.89.0.2 agent-proxy\n' if mode != 'none' else '')
                     + ('10.89.0.2 agent-proxy-open\n' if mode == 'open' else ''))
    paths = {'/run/codex-policy/session.json': session, '/etc/hosts': hosts}
    monkeypatch.setattr(cs, 'Path', lambda p: paths.get(p) or Path(p))
    monkeypatch.setattr(cs, 'common', lambda: SimpleNamespace(provider_env=dict, with_plugins=str))
    monkeypatch.setattr(cs, 'client', lambda: SimpleNamespace(git_env=lambda env: {}))
    seen = []
    monkeypatch.setattr(cs.os, 'execvp', lambda *a: seen.append(os.environ.get('NODE_USE_ENV_PROXY')) or sys.exit(0))
    with pytest.raises(SystemExit):
        cs.enter(['--', 'node'])
    monkeypatch.delenv('NODE_USE_ENV_PROXY', raising=False)
    assert seen == [value]


def test_a_start_that_waited_out_a_rollback_is_refused(jail, monkeypatch, project):
    """The process still runs the version that was rolled back, and would publish a policy the new one can't read."""
    env = jail.jail_env
    monkeypatch.setattr(env, 'installed', lambda root: True)
    monkeypatch.setattr(env, 'current_name', lambda: 'older')
    with pytest.raises(ValueError, match='controller changed; rerun'):
        env.start_locked(project, env.DEFAULT_STATE, (), None, 'default', False, True, None, (), None, previous={},
                         mode='relay')


# ---- The compiled policy ------------------------------------------------------------------------------

@pytest.mark.parametrize('mode', ['relay', 'open'])
def test_a_denied_host_is_listed_as_a_deny_and_never_as_a_destination(jail, project, tmp_path, mode):
    jail.policy.allow(project, 'example.com')
    jail.policy.deny(project, 'github.com')
    jail.policy.publish(tmp_path, project, ('github.com',), mode=mode)
    data = jail.policy.read_compiled(tmp_path)
    assert (data['schema'], data['mode']) == (4, mode)
    assert 'github.com' not in hosts(data) and 'example.com' in hosts(data)
    assert data['denies'] == [{'host': 'github.com', 'port': 443}]


@pytest.mark.parametrize('mode, schema', [('none', 4), ('unrestricted', 4), ('none', 3), ('open', 2)])
def test_no_relay_is_given_a_mode_it_cannot_run(jail, project, tmp_path, mode, schema):
    with pytest.raises(ValueError, match='cannot run in'):
        jail.policy.publish(tmp_path, project, mode=mode, schema=schema)
    assert not (tmp_path / 'policy.json').exists()


@pytest.mark.parametrize('running, configured', [('relay', 'open'), ('open', 'relay'), ('relay', 'none')])
def test_a_refresh_keeps_the_mode_the_relay_started_with(jail, monkeypatch, project, tmp_path, running, configured):
    write(OPEN)
    jail.policy.publish(tmp_path, project, profile='w', mode=running)
    write(OPEN.replace('"open"', f'"{configured}"'))
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [tmp_path])
    jail.policy.deny(project, 'example.com')
    jail.network.refresh_policy(project)
    data = compiled(tmp_path)
    assert data['mode'] == running and {'host': 'example.com', 'port': 443} in data['denies']


def schema_2(folder, project, *hosts, **extra):
    folder.mkdir(parents=True, exist_ok=True)
    rows = [{'host': h, 'port': 443, 'private': False} for h in hosts]
    (folder / 'policy.json').write_text(json.dumps(
        {'schema': 2, 'project': str(project), 'generated': 1, 'destinations': rows, **extra}))
    (folder / 'project').write_text(f'{project}\n')


def test_a_relay_from_before_the_upgrade_is_refreshed_in_the_form_it_reads(jail, monkeypatch, project, tmp_path):
    """The old relay code reads only destinations, so a deny has to take the host out of them, also when the profile
    has been changed to open. The version a rollback returns to still reads the file."""
    write(OPEN)
    relay = tmp_path / 'relay'
    schema_2(relay, project, 'github.com', profile='w', presets=['github'])
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [relay])
    jail.policy.allow(project, 'example.com')
    jail.policy.deny(project, 'github.com')
    jail.network.refresh_policy(project)
    data = compiled(relay)
    assert data['schema'] == 2 and 'github.com' not in hosts(data) and 'example.com' in hosts(data)
    assert set(data) == {'schema', 'project', 'generated', 'destinations', 'profile', 'presets'}
    assert jail.policy.read_compiled(relay)['mode'] == 'relay'
    spec = importlib.util.spec_from_file_location('old_policy', ROOT / 'tests/data/step7a/policy.py')
    old = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    assert old.read_compiled(relay) == data


def test_net_show_names_the_mode(jail, monkeypatch, project, capsys):
    write(OPEN)
    monkeypatch.setattr(jail.jail_env, 'inspect', lambda name: None)
    monkeypatch.setattr(jail.network, 'require_current_shared_relay', lambda p: None)
    for flags in ([], ['--json']):
        monkeypatch.setattr(sys, 'argv', ['jail', 'net', 'show', '--project', str(project), *flags])
        assert jail.launcher.main() == 0
    text, _, data = capsys.readouterr().out.partition('{')
    assert 'network mode open' in text and 'any public hostname:443' in text
    assert json.loads('{' + data)['relays'][0]['mode'] == 'open'


# ---- What the open relay allows -----------------------------------------------------------------------

def use(jail, monkeypatch, tmp_path, mode='open', destinations=(), denies=(), **extra):
    path = tmp_path / 'policy.json'
    path.write_text(json.dumps({'schema': 4, 'mode': mode, 'destinations': destinations, 'denies': denies, **extra}))
    monkeypatch.setattr(jail.relay, 'POLICY_PATH', path)
    jail.relay._cache['key'] = None
    return jail.relay


@pytest.mark.parametrize('host, port, reason', [
    ('example.com', 443, None),
    ('a-b.c.example.co.uk', 443, None),
    ('xn--bcher-kva.example', 443, None),
    ('example.com', 8443, 'destination denied'),
    ('example.com', 80, 'destination denied'),
    ('listed.example.com', 8443, None),
    ('expired.example.com', 8443, 'destination denied'),
    ('denied.example.com', 443, 'destination denied'),
    ('both.example.com', 8443, 'destination denied'),
    ('1.1.1.1', 443, 'not a public hostname'),
    ('8.8.0x808', 443, 'not a public hostname'),
    ('0x7f.1', 443, 'not a public hostname'),
    ('2130706433', 443, 'not a public hostname'),
    ('localhost', 443, 'not a public hostname'),
    ('example.com.', 443, 'not a public hostname'),
    ('a..example.com', 443, 'not a public hostname'),
    ('-a.example.com', 443, 'not a public hostname'),
    ('x' * 64 + '.com', 443, 'not a public hostname'),
    ('.'.join(['a' * 60] * 5), 443, 'not a public hostname'),
])
def test_open_mode_allows_public_names_on_443_and_what_is_listed(jail, monkeypatch, tmp_path, host, port, reason):
    row = {'port': 8443, 'private': False}
    relay = use(jail, monkeypatch, tmp_path, destinations=[
        {**row, 'host': 'listed.example.com'}, {**row, 'host': 'expired.example.com', 'expires': time.time() - 1},
        {**row, 'host': 'both.example.com'}, {**row, 'host': 'denied.example.com', 'port': 443}],
        denies=[{'host': 'denied.example.com', 'port': 443}, {'host': 'both.example.com', 'port': 8443}])
    assert relay.decide(host, port)[1] == reason
    assert relay.permitted(host, port, '8.8.8.8') == (reason is None)
    if reason:
        with pytest.raises(ValueError, match=reason):
            relay.resolve(host, port)


@pytest.mark.parametrize('name', ['example.com', '1.1.1.1', '8.8.0x808', 'localhost', 'example.com.', 'a..b.com', '-x.com',
                                  '1.2.3.4.5', 'x' * 64 + '.com', 'xn--bcher-kva.example', 'a_b.com', 'x-.com', '9x.com'])
def test_the_relay_and_the_host_accept_the_same_names(jail, name):
    try:
        jail.policy.host_port(name)
        accepted = True
    except ValueError:
        accepted = False
    assert jail.relay.public_name(name) == accepted


@pytest.mark.parametrize('address', ['127.0.0.1', '10.0.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', 'fd00::1', '::1'])
def test_open_mode_refuses_names_that_resolve_inside(jail, monkeypatch, tmp_path, address):
    relay = use(jail, monkeypatch, tmp_path)
    monkeypatch.setattr(relay.socket, 'getaddrinfo', lambda h, p, **k: [(0, 0, 0, '', (address, p))])
    with pytest.raises(ValueError, match='address denied'):
        relay.resolve('host.containers.internal', 443)
    assert not relay.permitted('host.containers.internal', 443, address)


@pytest.mark.parametrize('damage', [{'schema': 2}, {'schema': 3}, {'schema': 5}, {'mode': 'unrestricted'}, {'mode': None},
                                    {'denies': None}, {'denies': [{'host': 'x.com'}]}, {'destinations': None}])
def test_a_policy_the_relay_cannot_trust_allows_nothing(jail, monkeypatch, tmp_path, damage):
    relay = use(jail, monkeypatch, tmp_path, **{'mode': 'open', **damage})
    with pytest.raises(ValueError, match='policy unavailable'):
        relay.decide('example.com', 443)
    assert not relay.permitted('example.com', 443, '8.8.8.8')


def test_relay_mode_still_allows_only_what_is_listed(jail, monkeypatch, tmp_path):
    relay = use(jail, monkeypatch, tmp_path, 'relay', [{'host': 'listed.example.com', 'port': 443}])
    assert relay.allowed('listed.example.com', 443) and not relay.allowed('example.com', 443)


# ---- The connection log -------------------------------------------------------------------------------

def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_an_allowed_tunnel_is_logged_when_it_opens_and_with_its_bytes_when_it_closes(jail, monkeypatch, tmp_path):
    from test_runtime import hello
    relay = use(jail, monkeypatch, tmp_path, denies=[{'host': 'denied.example.com', 'port': 443}])
    monkeypatch.setattr(relay, 'RECHECK', 0.05)
    monkeypatch.setattr(relay, 'address_denial', lambda address, private: None)
    upstream = socket.create_server(('127.0.0.1', 0))
    monkeypatch.setattr(relay, 'resolve', lambda h, p: [] if not relay.allowed(h, p) else [
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', upstream.getsockname())])
    log = tmp_path / 'shared.jsonl'
    raw = hello('echo.example.com')

    def far_end():
        conn, _ = upstream.accept()
        with conn:
            got = b''
            while len(got) < len(raw):
                got += conn.recv(65536)
            conn.sendall(b'reply')
            while conn.recv(65536):
                pass
    threading.Thread(target=far_end, daemon=True).start()
    with relay.Server(('127.0.0.1', 0), relay.Relay, clients={'127.0.0.1'}, log=relay.ConnectionLog(log)) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with socket.create_connection(server.server_address, timeout=5) as client:
                client.sendall(b'CONNECT denied.example.com:443 HTTP/1.1\r\n\r\n')
                assert b'403' in client.recv(64)
            assert not log.exists()
            with socket.create_connection(server.server_address, timeout=5) as client:
                client.sendall(b'CONNECT echo.example.com:443 HTTP/1.1\r\nUser-Agent: secret\r\n\r\n')
                assert b'200' in client.recv(64)
                client.sendall(raw)
                assert client.recv(64) == b'reply'
                assert [r['event'] for r in rows(log)] == ['open']  # on record while it is still open
            deadline = time.monotonic() + 5
            while len(rows(log)) < 2 and time.monotonic() < deadline:
                time.sleep(0.01)
        finally:
            server.shutdown()
            upstream.close()
    first, last = rows(log)
    assert set(first) == {'event', 'tunnel', 'time', 'host', 'port'} and first['tunnel'] == last['tunnel']
    assert re.fullmatch('[0-9a-f]{12}', first['tunnel'])
    assert set(last) == {*first, 'bytes_in', 'bytes_out'}
    assert (last['event'], last['host'], last['port']) == ('close', 'echo.example.com', 443)
    assert (last['bytes_in'], last['bytes_out']) == (len(b'reply'), len(raw))
    assert log.stat().st_mode & 0o777 == 0o600


def test_the_log_keeps_two_bounded_files(jail, tmp_path):
    path = tmp_path / 'r.jsonl'
    log = jail.relay.ConnectionLog(path, limit=500)
    for port in range(1, 41):
        log.write('open', 'a' * 12, 'example.com', port)
    assert sorted(p.name for p in tmp_path.iterdir()) == ['r.jsonl', 'r.jsonl.1']
    assert all(0 < p.stat().st_size <= 500 for p in tmp_path.iterdir())
    ports = [r['port'] for r in rows(tmp_path / 'r.jsonl.1') + rows(path)]
    assert ports == list(range(ports[0], 41))  # the newest, in order, across the two
    assert jail.relay.LOG_BYTES == 5 * 1024 * 1024


@pytest.mark.parametrize('kind', ['symlink', 'fifo', 'folder'])
def test_the_log_follows_nothing_and_a_failure_stops_no_traffic(jail, tmp_path, capsys, kind):
    path, other = tmp_path / 'r.jsonl', tmp_path / 'other'
    other.write_text('unchanged')
    if kind == 'symlink':
        path.symlink_to(other)
    elif kind == 'fifo':
        os.mkfifo(path)
    else:
        path.mkdir()
    jail.relay.ConnectionLog(path).write('open', 'a' * 12, 'example.com', 443)
    assert other.read_text() == 'unchanged'
    assert json.loads(capsys.readouterr().err)['event'] == 'log failed'


def net_log(jail, monkeypatch, project, *flags):
    monkeypatch.setattr(sys, 'argv', ['jail', 'net', 'log', '--project', str(project), *flags])
    return jail.launcher.main()


def test_net_log_merges_every_relays_files_and_shows_only_what_the_relay_writes(jail, monkeypatch, project, capsys):
    assert net_log(jail, monkeypatch, project) == 0
    assert ('a tunnel is logged when the relay admits it in open mode, and its close row follows even after a switch '
            'back') in capsys.readouterr().err
    folder = jail.policy.make_log_dir(project)
    row = {'event': 'open', 'tunnel': 'a' * 12, 'time': 5, 'host': 'example.com', 'port': 443}
    mode = {'time': 4, 'event': 'mode', 'mode': 'open', 'policy': 'f' * 64}
    bad = [{**row, 'tunnel': 'x\x1b'}, {**row, 'host': '\x1b[2Jevil'}, {**row, 'time': '5'}, {**row, 'event': 'x'},
           {**row, 'event': 'close'}, {**mode, 'mode': '\x1b[2J'}, {**mode, 'mode': 'none'}, {**mode, 'time': '4'}, ['x'], 7]
    (folder / 'shared.jsonl.1').write_text(json.dumps({**row, 'time': 1}) + '\n')
    (folder / 'shared.jsonl').write_text('\n'.join(map(json.dumps, [*bad, mode, {**row, 'path': '/secret'}]))
                                         + '\nnot json\n\xff')
    (folder / 's-temp-1.jsonl').write_text(json.dumps({**row, 'event': 'close', 'time': 3, 'bytes_in': 10, 'bytes_out': 2}))
    (folder / 'notes.txt').write_text(json.dumps(row))
    assert net_log(jail, monkeypatch, project, '--json') == 0
    shown = json.loads(capsys.readouterr().out)
    assert [(r['time'], r['event'], r['relay']) for r in shown] == [
        (1, 'open', 'shared'), (3, 'close', 's-temp-1'), (4, 'mode', 'shared'), (5, 'open', 'shared')]
    assert shown[2] == {'time': 4, 'event': 'mode', 'mode': 'open', 'relay': 'shared'}  # the digest stays in the file
    assert all('path' not in r for r in shown)
    assert net_log(jail, monkeypatch, project) == 0
    text = capsys.readouterr().out
    assert 'example.com:443  received 10, sent 2 bytes  (s-temp-1 aaaaaaaaaaaa)' in text and '\x1b' not in text
    assert re.search(r'^\S+ \S+  mode   open  \(shared\)$', text, re.M)


def test_net_log_pairs_tunnels_and_keeps_their_order_across_a_rotation(jail, monkeypatch, project, capsys):
    """Two tunnels to one host in one second, the rotation between them, and a clock set back."""
    path = jail.policy.make_log_dir(project) / 'shared.jsonl'
    log = jail.relay.ConnectionLog(path, limit=250)
    clock = iter([7, 7, 7, 3])
    monkeypatch.setattr(jail.relay.time, 'time', lambda: next(clock))
    for event, tunnel in (('open', 'b' * 12), ('open', 'a' * 12), ('close', 'b' * 12), ('close', 'a' * 12)):
        log.write(event, tunnel, 'example.com', 443, **({'bytes_in': 1, 'bytes_out': 1} if event == 'close' else {}))
    monkeypatch.undo()
    assert path.with_name('shared.jsonl.1').exists() and len(rows(path)) < 4
    folder = path.parent
    fresh = [(r['event'], r['tunnel'][0]) for r in rows(path.with_name('shared.jsonl.1')) + rows(path)]
    assert fresh[-1] == ('close', 'a')
    monkeypatch.setattr(jail.policy, 'log_dir', lambda p: folder)
    assert jail.network.log(project, True) == 0
    assert [(r['event'], r['tunnel'][0]) for r in json.loads(capsys.readouterr().out)] == fresh


def test_net_log_reads_a_file_once_when_it_is_rotated_meanwhile(jail, project, tmp_path, monkeypatch):
    path = tmp_path / 'r.jsonl'
    path.write_text('one\n')
    real = os.open

    def rotate(p, *a, **k):
        fd = real(p, *a, **k)
        if Path(p) == path:
            os.replace(path, path.with_name('r.jsonl.1'))
        return fd
    monkeypatch.setattr(jail.network.os, 'open', rotate)
    assert jail.network.log_lines(path) == ['one']


@pytest.mark.parametrize('kind', ['symlink', 'fifo'])
def test_net_log_reads_only_regular_files(jail, monkeypatch, project, tmp_path, kind):
    path = jail.policy.make_log_dir(project) / 'shared.jsonl'
    if kind == 'symlink':
        (tmp_path / 'other').write_text('{}')
        path.symlink_to(tmp_path / 'other')
    else:
        os.mkfifo(path)
    with pytest.raises((ValueError, OSError)):
        net_log(jail, monkeypatch, project)


def test_the_log_outlives_a_temporary_relay(jail, project, fake_engine):
    folder = jail.policy.make_log_dir(project)
    (folder / 's-temp-1.jsonl').write_text('{}\n')
    fake_engine.reply(returncode=1)
    jail.launcher.stop_relay('s-temp-1')
    assert (folder / 's-temp-1.jsonl').exists()


def test_a_start_deletes_all_but_the_newest_logs_of_finished_temporary_runs(jail, project, tmp_path):
    kept = jail.policy.LOGS_KEPT
    assert kept == 20
    folder = jail.policy.make_log_dir(project)
    for i in range(kept + 3):  # the oldest three go, with their older files
        for name in (f's-temp-{i}.jsonl', f's-temp-{i}.jsonl.1'):
            (folder / name).write_text('{}\n')
            os.utime(folder / name, (100 + i, 100 + i))
    os.utime(folder / 's-temp-2.jsonl.1', (9999, 9999))  # a run is as new as its newest file
    others = ['shared.jsonl', 'notes.txt', 's-temp-live.jsonl']
    for name in others:
        (folder / name).write_text('{}\n')
        os.utime(folder / name, (1, 1))
    (jail.policy.data_dir() / 'sessions/s-temp-live').mkdir(parents=True)
    (folder / 's-temp-dir.jsonl').mkdir()
    os.utime(folder / 's-temp-dir.jsonl', (500, 500))
    jail.policy.make_log_dir(project)
    left = {p.name for p in folder.iterdir()}
    assert {*others, 's-temp-dir.jsonl'} <= left
    runs = {n.split('.')[0] for n in left if re.fullmatch(r's-temp-[0-9]+\..*', n)}
    assert runs == {'s-temp-2', *(f's-temp-{i}' for i in range(4, kept + 3))}
    assert all((folder / f'{r}.jsonl.1').exists() for r in runs)


def test_a_log_that_cannot_be_deleted_never_stops_a_start(jail, project, monkeypatch):
    folder = jail.policy.make_log_dir(project)
    for i in range(jail.policy.LOGS_KEPT + 1):
        (folder / f's-temp-{i}.jsonl').write_text('{}\n')
    tried = []

    def refuse(path, missing_ok=False):
        tried.append(path.name)
        raise PermissionError(path)
    monkeypatch.setattr(jail.policy.Path, 'unlink', refuse)
    assert jail.policy.make_log_dir(project) == folder and tried


@pytest.mark.parametrize('kind', ['-net', '-out'])
def test_a_rollback_stops_while_a_temporary_runs_network_is_left(jail, world, capsys, kind):
    folder = world.sessions / (world.name + '-temp-1')
    folder.mkdir(parents=True)
    jail.policy.publish(folder, world.project, mode='open')
    jail.policy.note_engine(folder, None)
    for code in (0, 125):  # still there, and no answer
        world.exists[folder.name + kind] = code
        with pytest.raises(ValueError, match='could not be removed completely'):
            jail.network.stop_for_rollback(jail.launcher.stop_relay)
        assert folder.name + kind + ' may still exist' in capsys.readouterr().err
        assert jail.network.rollback_folders() == [folder]
    world.exists.clear()
    world.here['engine'] = 'other'  # where the network is gone, or never was
    with pytest.raises(ValueError, match='another Podman connection'):
        jail.network.stop_for_rollback(jail.launcher.stop_relay)
    assert folder.exists()
    world.here['engine'] = 'mac'
    jail.network.stop_for_rollback(jail.launcher.stop_relay)
    assert not folder.exists()


def test_a_temporary_run_that_could_not_be_removed_keeps_the_record_a_rollback_finds_it_by(jail, world, capsys):
    session = world.name + '-temp-1'
    folder = world.sessions / session
    for stuck in (session, session + '-relay'):
        folder.mkdir(parents=True, exist_ok=True)
        jail.policy.publish(folder, world.project, mode='open')
        world.up |= {stuck}
        world.stuck |= {stuck}
        jail.launcher.stop_relay(session)
        assert (folder / 'policy.json').exists() and 'may still exist' in capsys.readouterr().err
        assert jail.network.rollback_folders() == [folder]
        world.stuck.clear()
        world.up.clear()
        jail.launcher.stop_relay(session)
        assert not folder.exists()


def test_an_engine_that_does_not_answer_keeps_a_temporary_runs_record(jail, world):
    session = world.name + '-temp-1'
    folder = world.sessions / session
    folder.mkdir(parents=True)
    world.exists[session + '-relay'] = 125
    jail.launcher.stop_relay(session)
    assert folder.exists()


def test_the_engine_that_was_checked_is_the_one_whose_entry_goes(jail, world):
    world.folder.mkdir(parents=True)
    jail.policy.publish(world.folder, world.project)
    jail.policy.note_engine(world.folder, None)
    for step in (lambda: jail.network.stop_for_rollback(jail.launcher.stop_relay),
                 lambda: jail.jail_env.stop(world.project, jail.jail_env.DEFAULT_STATE, report=False)):
        seen = iter(['mac', 'other'])
        with pytest.MonkeyPatch.context() as patch:
            for lookup in ('engine_id', 'pin_engine'):
                patch.setattr(jail.policy, lookup, lambda engine: (next(seen), None))
            with pytest.raises(ValueError, match='changed while Jail checked'):
                step()
        assert jail.policy.relay_engines(world.folder) == {'mac': 'mac'}


def test_a_temporary_runs_record_goes_only_on_the_engine_it_ran_on(jail, world):
    session = world.name + '-temp-1'
    folder = world.sessions / session
    folder.mkdir(parents=True)
    jail.policy.note_engine(folder, None)
    for engine in ('other', ''):
        world.here['engine'] = engine
        jail.launcher.stop_relay(session)
        assert folder.exists()
    world.here['engine'] = 'mac'
    jail.launcher.stop_relay(session)
    assert not folder.exists()


@pytest.mark.parametrize('what', ['temporary', 'rollback', 'stop'])
def test_the_engine_is_asked_on_the_connection_that_was_identified(jail, world, monkeypatch, what):
    """The default connection may change between two commands; every probe has to stay on the one identified."""
    podman, routes = jail.jail_env.podman, []
    folder = world.sessions / (world.name + '-temp-1') if what == 'temporary' else world.folder
    folder.mkdir(parents=True)
    jail.policy.publish(folder, world.project)
    jail.policy.note_engine(folder, None)

    def pin(engine):
        podman._ENGINE_ROUTE.set(('--connection', 'mac'))
        return 'mac', 'mac'
    monkeypatch.setattr(jail.policy, 'pin_engine', pin)
    real = jail.jail_env.docker

    def docker(*args, **kw):
        if args[0] in ('rm', 'ps', 'container') or args[:1] == ('inspect',):
            routes.append((args, podman._ENGINE_ROUTE.get()))
        return real(*args, **kw)
    for module in (jail.jail_env, jail.launcher):
        monkeypatch.setattr(module, 'docker', docker)
    if what == 'temporary':
        jail.launcher.forget_session(folder.name)
    elif what == 'rollback':
        jail.network.stop_for_rollback(jail.launcher.stop_relay)
    else:
        jail.jail_env.stop(world.project, jail.jail_env.DEFAULT_STATE, report=False)
    # `jail stop` looks for an old broker before it needs to know the engine.
    asked = [r for a, r in routes if not str(a[-1]).endswith('-github')]
    assert asked and set(asked) == {('--connection', 'mac')}
    assert podman._ENGINE_ROUTE.get() is None  # and only for that operation


def test_a_run_on_an_engine_nobody_identified_is_forgotten_only_where_its_environment_names_it(jail, world, monkeypatch):
    for name in ('JAIL_PODMAN_CONNECTION', 'CONTAINER_HOST', 'CONTAINER_CONNECTION'):
        monkeypatch.delenv(name, raising=False)
    folder = world.sessions / (world.name + '-temp-1')
    folder.mkdir(parents=True)
    world.here['engine'] = ''
    jail.policy.note_engine(folder, None)
    jail.launcher.stop_relay(folder.name)
    assert folder.exists()
    monkeypatch.setenv('CONTAINER_HOST', 'unix:///unlisted.sock')
    world.here['engine'] = 'mac'
    jail.launcher.stop_relay(folder.name)
    assert folder.exists()
    world.here['engine'] = ''
    jail.launcher.stop_relay(folder.name)
    assert not folder.exists()


def test_a_rollback_never_settles_a_run_on_an_engine_nobody_identified(jail, world, monkeypatch):
    folder = world.sessions / (world.name + '-temp-1')
    folder.mkdir(parents=True)
    jail.policy.publish(folder, world.project)
    world.here['engine'] = ''
    jail.policy.note_engine(folder, None)
    monkeypatch.setenv('CONTAINER_HOST', 'unix:///another.sock')
    with pytest.raises(ValueError, match='one Jail could not identify'):
        jail.network.stop_for_rollback(jail.launcher.stop_relay)
    assert folder.exists()


class Default:
    """Podman's default connection, which changes each time it is looked up."""

    def __init__(self, jail, monkeypatch):
        self.podman, self.asked, self.info = jail.jail_env.podman, [], {'host': {'serviceIsRemote': False}}
        self.rows = [{'Name': 'other', 'Default': False}, {'Name': 'mac', 'Default': True}]
        monkeypatch.setattr(self.podman.hosttools, 'find', lambda name: name)
        monkeypatch.setattr(self.podman, 'subprocess', SimpleNamespace(run=self.run, SubprocessError=subprocess.SubprocessError))

    def run(self, argv, **kw):
        self.asked.append(argv[1:])
        if argv[1:4] == ['system', 'connection', 'list']:
            rows, self.rows = self.rows, [{'Name': 'other', 'Default': True}]
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(rows))
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(self.info))

    def route(self):
        return self.podman.command_prefix()[1:]


@pytest.mark.parametrize('system, remote, expected', [('Darwin', True, ['--connection', 'mac']), ('Linux', True, ['--connection', 'mac']),
                                                      ('Linux', False, ['--remote=false'])])
def test_an_operation_stays_on_the_engine_that_was_the_default_at_its_first_call(jail, monkeypatch, system, remote, expected):
    default = Default(jail, monkeypatch)
    default.info = {'host': {'serviceIsRemote': remote}}
    monkeypatch.setattr(default.podman.platform, 'system', lambda: system)
    assert default.route() == [] and default.asked == []  # outside an operation
    with default.podman.engine_operation():
        assert default.route() == expected
        with default.podman.engine_operation():
            assert default.route() == expected
        assert default.route() == expected
    assert len(default.asked) == (1 if system == 'Darwin' else 2)
    with default.podman.engine_operation():  # the next operation asks again
        assert default.route() == (['--connection', 'other'] if remote else expected)


@pytest.mark.parametrize('name, flags', [('JAIL_PODMAN_CONNECTION', ['--connection', 'x']), ('CONTAINER_HOST', []), ('CONTAINER_CONNECTION', [])])
def test_a_connection_the_environment_names_is_left_to_podman(jail, monkeypatch, name, flags):
    default = Default(jail, monkeypatch)
    monkeypatch.setenv(name, 'x')
    with default.podman.engine_operation():
        assert default.route() == flags and default.asked == []


@pytest.mark.parametrize('rows', [[], [{'Name': 'a', 'Default': False}]])
@pytest.mark.parametrize('system, remote, expected', [('Linux', False, ['--remote=false']), ('Linux', True, None),
                                                      ('Darwin', True, ['--connection', 'none'])])
def test_without_a_default_connection_the_route_is_fixed_too(jail, monkeypatch, rows, system, remote, expected):
    default = Default(jail, monkeypatch)
    default.rows, default.info = rows + [{'Name': 'podman-machine-default', 'Default': False}] * bool(rows), {'host': {'serviceIsRemote': remote}}
    monkeypatch.setattr(default.podman.platform, 'system', lambda: system)
    with default.podman.engine_operation():
        if expected is None:
            with pytest.raises(ValueError, match='remote mode without a default connection'):
                default.route()
        else:
            expected = [default.podman.NO_DEFAULT if w == 'none' else w for w in expected]
            assert default.route() == expected == default.route()


def test_what_lists_the_routes_is_on_none_of_them(jail, monkeypatch):
    default = Default(jail, monkeypatch)
    monkeypatch.setattr(default.podman.platform, 'system', lambda: 'Darwin')
    with default.podman.engine_operation():
        default.podman.docker('machine', 'list')
        default.podman.docker('system', 'connection', 'list')
        assert default.asked == [['machine', 'list'], ['system', 'connection', 'list']]
        default.podman.docker('system', 'df')
        assert default.asked[-1] == ['--connection', 'other', 'system', 'df']


@pytest.mark.parametrize('rows', [['a'], {'a': 1}, None])
@pytest.mark.parametrize('system', ['Linux', 'Darwin'])
def test_a_lookup_that_fails_stops_that_call_and_the_next_one_looks_again(jail, monkeypatch, system, rows):
    default = Default(jail, monkeypatch)
    monkeypatch.setattr(default.podman.platform, 'system', lambda: system)
    default.rows = rows
    with default.podman.engine_operation():
        with pytest.raises(ValueError, match="default connection"):
            default.route()
        default.info = {'host': {'serviceIsRemote': True}}
        assert default.route() == ['--connection', 'other']


@pytest.mark.parametrize('error', [OSError('gone'), subprocess.TimeoutExpired('podman', 30), subprocess.CalledProcessError(125, 'podman')])
def test_an_engine_that_does_not_answer_the_lookup_is_never_called_on_a_loose_route(jail, monkeypatch, error):
    default = Default(jail, monkeypatch)
    monkeypatch.setattr(default.podman.platform, 'system', lambda: 'Linux')
    real, commands = default.run, []

    def run(argv, **kw):
        commands.append(argv[1:])
        if argv[1] == 'info' and error:
            raise error
        return real(argv, **kw)
    monkeypatch.setattr(default.podman.subprocess, 'run', run)
    with default.podman.engine_operation():
        with pytest.raises(type(error)):
            default.podman.docker('run', 'x')
        assert not any('run' in c for c in commands)
        error = None
        default.podman.docker('run', 'x')
        assert commands[-1][:2] == ['--remote=false', 'run']


def test_a_sign_in_reaches_the_engine_of_its_operation(jail, monkeypatch, project):
    env, seen = jail.jail_env, []
    monkeypatch.setattr(env.subprocess, 'call', lambda argv, **kw: seen.append(kw['env']))
    for route, expected in ((('--connection', 'mac'), 'mac'), (('--remote=false',), None), ((), None)):
        monkeypatch.setattr(env.podman, 'default_route', lambda run: route)
        monkeypatch.delenv('CONTAINER_CONNECTION', raising=False)
        with env.podman.engine_operation():
            env.sign_in(project, env.DEFAULT_STATE)
        assert seen[-1].get('CONTAINER_CONNECTION') == expected and 'JAIL_PODMAN_CONNECTION' not in seen[-1]
        assert seen[-1]['PATH'] == os.environ['PATH']


@pytest.mark.parametrize('way', ['login', 'run'])
def test_both_ways_to_sign_in_stay_on_the_engine(jail, monkeypatch, project, way):
    env, seen = jail.jail_env, []

    def call(argv, **kw):
        seen.append(kw.get('env', {}).get('CONTAINER_CONNECTION'))
        raise KeyError('signed in')
    monkeypatch.setattr(env.subprocess, 'call', call)
    monkeypatch.setattr(env.podman, 'default_route', lambda run: ('--connection', 'mac'))
    monkeypatch.setattr(env, 'ensure', lambda *a, **k: 'default')
    monkeypatch.setattr(env, 'inspect', lambda name: {'Id': 'c'})
    monkeypatch.setattr(env, 'signed_in', lambda *a: False)
    monkeypatch.setattr(env.sys.stdin, 'isatty', lambda: True, raising=False)
    with pytest.raises(KeyError, match='signed in'):
        if way == 'login':
            env.login(project, env.DEFAULT_STATE)
        else:
            env.run('codex', project, env.DEFAULT_STATE, interactive=True)
    assert seen == ['mac']


@pytest.mark.parametrize('system', ['Darwin', 'Linux'])
def test_identifying_the_engine_first_fixes_the_route_too(jail, monkeypatch, system):
    default = Default(jail, monkeypatch)
    default.info = {'host': {'serviceIsRemote': True, 'hostname': 'h'}, 'store': {'graphRoot': '/g'}}
    monkeypatch.setattr(default.podman.platform, 'system', lambda: system)
    lists = []

    def run(argv, **kw):
        if 'list' in argv:
            lists.append(argv[1:])
            rows = [{'Name': n, 'URI': 'ssh://' + n, 'Default': n == ('mac' if len(lists) == 1 else 'other')} for n in ('mac', 'other')]
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(rows))
        return Default.run(default, argv, **kw)
    monkeypatch.setattr(default.podman.subprocess, 'run', run)
    with default.podman.engine_operation():
        identity, connection = default.podman.broker_engine(default.podman.docker)
        assert connection == 'mac' and default.route() == ['--connection', 'mac']
    with default.podman.engine_operation():  # as the same connection is identified when it is named
        default.podman._ENGINE_ROUTE.set(('--connection', 'mac'))
        assert default.podman.broker_engine(default.podman.docker) == (identity, 'mac')


@pytest.mark.parametrize('route, expected', [((), 'other'), (('--connection', 'mac'), 'mac'), (('--connection', 'mac-root'), 'mac'), (('--connection', 'gone'), None)])
def test_the_machine_that_recovers_is_the_one_the_operation_is_on(jail, monkeypatch, route, expected):
    podman = jail.jail_env.podman
    machines = [{'Name': n, 'Running': False} for n in (('mac', 'other') if expected else ('mac',))]
    rows = [{'Name': n, 'IsMachine': True, 'Default': n == 'other'} for n in ('mac', 'mac-root', 'other')]

    def run(*args, **kw):
        return subprocess.CompletedProcess(args, 0, stdout=json.dumps(machines if args[0] == 'machine' else rows))
    monkeypatch.setattr(podman.platform, 'system', lambda: 'Darwin')
    with podman.engine_operation():
        podman._ENGINE_ROUTE.set(route)
        assert podman.local_machine_state(run) == (('stopped', expected) if expected else None)


@pytest.mark.parametrize('name, rows, offline', [('server', [], False), ('none', [], True), (None, [], True),
                                                 ('none', [{'Name': 'mac', 'IsMachine': True, 'Default': True}], False),
                                                 (None, [{'Name': 'mac', 'IsMachine': True, 'Default': True}], True)])
def test_only_the_machine_an_operation_is_on_can_be_stopped(jail, monkeypatch, name, rows, offline):
    """server: a connection that went; none: there was no default at the first call, whatever was selected since."""
    podman = jail.jail_env.podman
    monkeypatch.setattr(podman.platform, 'system', lambda: 'Darwin')
    monkeypatch.setattr(podman.hosttools, 'search', lambda name: ('/podman', []))
    machines = [{'Name': r['Name'], 'Running': False} for r in rows]
    with podman.engine_operation():
        podman._ENGINE_ROUTE.set(('--connection', podman.NO_DEFAULT if name == 'none' else name) if name else ())
        run = lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=json.dumps(machines if a[0] == 'machine' else rows))
        assert podman.local_engine_offline(run) == offline


def test_a_build_and_an_install_are_each_one_operation(jail, monkeypatch):
    launcher, seen = jail.launcher, []

    def note(*args, **kw):
        seen.append(jail.jail_env.podman._ENGINE_ROUTE.get())
        raise KeyError('reached')
    for name in ('podman_machine', 'harden_podman_machine_subids'):
        monkeypatch.setattr(launcher, name, lambda: None)
    monkeypatch.setattr(launcher, 'engine', note)
    with pytest.raises(KeyError, match='reached'):
        launcher.setup(SimpleNamespace(source=None, commit=None, expected=('a', 'b')))
    monkeypatch.setattr(launcher, 'engine', note)
    monkeypatch.setattr(sys, 'argv', ['jail', 'build'])
    with pytest.raises(KeyError, match='reached'):
        launcher.main()
    assert seen == [(), ()]


def test_a_shared_start_a_temporary_teardown_and_a_rollback_are_each_one_operation(jail, monkeypatch, project):
    env, seen = jail.jail_env, []

    def probe(*args, **kw):
        seen.append(env.podman._ENGINE_ROUTE.get())
        raise KeyError('probe')
    monkeypatch.setattr(env, 'engine', probe)
    monkeypatch.setattr(jail.launcher, 'previous_name', probe)
    for step in (lambda: env.start(project, env.DEFAULT_STATE), jail.launcher.rollback):
        with pytest.raises(KeyError, match='probe'):
            step()
    monkeypatch.setattr(jail.launcher, 'backend', probe)
    jail.launcher.stop_relay('s')
    assert len(seen) == 6 and set(seen) == {()} and env.podman._ENGINE_ROUTE.get() is None


def test_an_open_start_never_opens_a_relay_that_may_run_on_another_engine(jail, world):
    folder = world.folder
    refuse = jail.policy.refuse_wider_mode
    refuse(folder, None, 'open')  # nothing was started
    folder.mkdir(parents=True)
    jail.policy.publish(folder, world.project, mode='relay')
    refuse(folder, None, 'open')  # no engine on record
    jail.policy.note_engine(folder, None)
    refuse(folder, None, 'open')  # this engine alone: its relay is replaced
    with pytest.MonkeyPatch.context() as patch:  # and the start stays on the connection that says so
        patch.setattr(jail.policy, 'engine_id', lambda engine: ('other', 'other'))
        refuse(folder, None, 'open')
    world.here['engine'] = 'other'
    refuse(folder, None, 'relay')
    with pytest.raises(ValueError, match='another Podman connection .mac.*run jail stop'):
        refuse(folder, None, 'open')
    world.here['engine'] = ''
    with pytest.raises(ValueError, match='another Podman connection'):
        refuse(folder, None, 'open')
    world.here['engine'] = 'other'
    jail.policy.publish(folder, world.project, mode='open')
    refuse(folder, None, 'open')  # it is open already
    (folder / 'policy.json').unlink()  # withdrawn for a container without a relay
    with pytest.raises(ValueError, match='another Podman connection'):
        refuse(folder, None, 'open')
    jail.policy.publish(folder, world.project, mode='open')
    refuse(folder, None, 'relay')  # narrows it


def test_a_start_asks_about_other_engines_before_it_changes_anything(jail, monkeypatch, project):
    env = jail.jail_env

    class Asked(Exception):
        pass

    def refuse(folder, engine, mode):
        assert mode == 'open' and folder == env.DEFAULT_STATE / env.names(project)[0] / 'relay'
        raise Asked
    monkeypatch.setattr(jail.policy, 'refuse_wider_mode', refuse)
    monkeypatch.setattr(env, 'require_current_controller', lambda: None)
    with pytest.raises(Asked):
        env.start_locked(project, env.DEFAULT_STATE, (), None, 'default', False, True, None, (), None, previous=None, mode='open')


@pytest.mark.parametrize('rows', [{}, '', None, 5, 'ab', [5], [{}], [{'host': 5, 'port': 443}], [{'host': 'a.b', 'port': '443'}],
                                  [{'host': 'a.b', 'port': 443, 'private': 'false'}]])
@pytest.mark.parametrize('key', ['denies', 'destinations'])
def test_a_malformed_list_in_a_policy_denies_everything(jail, tmp_path, monkeypatch, key, rows):
    path = tmp_path / 'policy.json'
    path.write_text(json.dumps({'schema': 4, 'mode': 'open', 'destinations': [], 'denies': [], key: rows}))
    monkeypatch.setattr(jail.relay, 'POLICY_PATH', path)
    jail.relay._cache.update(key=None, policy=None)
    with pytest.raises(ValueError, match='policy unavailable'):
        jail.relay.decide('example.com', 443)


@pytest.mark.parametrize('lock', ['project', 'launch'])
def test_rollback_checks_the_target_again_under_each_lock(jail, world, monkeypatch, lock):
    world.folder.mkdir(parents=True)
    jail.policy.publish(world.folder, world.project)
    world.up |= {world.name, world.relay}
    monkeypatch.setattr(jail.launcher, 'previous_name', lambda: 'old')
    monkeypatch.setattr(jail.launcher, 'readable_config', lambda name: None)
    switched = []
    monkeypatch.setattr(jail.launcher, 'rollback_controller', lambda: switched.append(True))
    good = {'project': 1, 'launch': 2}[lock]
    checks = []

    def recorded(name):
        checks.append(name)
        return {'env': 'sha256:0001'} if len(checks) <= good else None
    monkeypatch.setattr(jail.launcher, 'recorded_images', recorded)
    with pytest.raises(ValueError, match='nothing was changed'):
        jail.launcher.rollback()
    assert not switched and len(checks) == good + 1
    assert world.up == ({world.name, world.relay} if lock == 'project' else set())


# ---- Rollback -----------------------------------------------------------------------------------------

@pytest.fixture
def world(jail, monkeypatch, project):
    """Running containers on a fake engine; `rm` removes one unless it is stuck."""
    env = jail.jail_env
    up, stuck, calls, exists = set(), set(), [], {}

    def docker(*args, check=True, **kw):
        args = tuple(map(str, args))
        calls.append(args)
        out, code = '', 0
        if args[0] == 'rm' and args[-1] not in stuck:
            up.discard(args[-1])
        if args[0] == 'ps':
            out = '\n'.join(n for n in up if re.fullmatch(args[-1].removeprefix('name='), n))
        if args[:2] == ('container', 'inspect'):
            out = json.dumps([{'Id': n, 'Name': n} for n in args[2:]])
        if args[:2] in (('container', 'exists'), ('network', 'exists')):
            code = exists.get(args[-1], 0 if args[-1] in up else 1)
        if args[0] == 'inspect':
            out, code = (json.dumps([{'State': {'Running': True}}]), 0) if args[1] in up else ('', 125)
        return subprocess.CompletedProcess(args, code, stdout=out, stderr='')
    for module in (env, jail.launcher):
        monkeypatch.setattr(module, 'docker', docker)
    env.DEFAULT_STATE.mkdir(parents=True)
    tag, name, relay = env.names(project)[:3]
    here = {'engine': 'mac'}
    for lookup in ('engine_id', 'pin_engine'):
        monkeypatch.setattr(jail.policy, lookup, lambda engine: (here['engine'], here['engine'] or None))
    return SimpleNamespace(here=here, up=up, stuck=stuck, calls=calls, exists=exists, name=name, relay=relay, project=project,
                           folder=env.DEFAULT_STATE / tag / 'relay', sessions=jail.paths.data_dir() / 'sessions')


def test_rollback_stops_every_relay_with_a_newer_policy_and_its_container(jail, world):
    """The older version's jail net commands refuse to run on a policy they can't read; the running old relay of
    another project, refreshed in its own form, is left alone."""
    session = world.name + '-temp-1'
    world.folder.mkdir(parents=True)
    (world.sessions / session).mkdir(parents=True)
    jail.policy.publish(world.folder, world.project)
    jail.policy.publish(world.sessions / session, world.project, mode='open')
    schema_2(jail.jail_env.DEFAULT_STATE / 'f' / 'relay', '/elsewhere', 'github.com')
    world.up |= {world.name, world.relay, session, session + '-relay', 'jail-env-f', 'jail-env-f-relay'}
    jail.network.stop_for_rollback(jail.launcher.stop_relay)
    assert world.up == {'jail-env-f', 'jail-env-f-relay'}
    assert jail.network.rollback_folders() == []
    assert not (world.sessions / session).exists() and (world.folder / 'project').is_file()


def test_rollback_removes_a_stopped_projects_newer_policy(jail, world):
    world.folder.mkdir(parents=True)
    jail.policy.publish(world.folder, world.project)
    jail.network.stop_for_rollback(jail.launcher.stop_relay)
    assert not (world.folder / 'policy.json').exists() and not any(c[0] == 'rm' for c in world.calls)


@pytest.mark.parametrize('stuck', ['agent', 'relay', 'temp'])
def test_rollback_is_refused_when_a_container_cannot_be_stopped(jail, world, monkeypatch, stuck):
    import install
    base = install.controller_dir()
    for name in ('old', 'new'):
        (base / name).mkdir(parents=True)
    install.point_current('old')
    install.switch_controller('new')
    monkeypatch.setattr(jail.launcher, 'recorded_images', lambda name: {'env': 'sha256:0001'})
    session = world.name + '-temp-1'
    folder = world.sessions / session if stuck == 'temp' else world.folder
    folder.mkdir(parents=True)
    jail.policy.publish(folder, world.project)
    world.up |= {session, session + '-relay'} if stuck == 'temp' else {world.name, world.relay}
    world.stuck.add({'agent': world.name, 'relay': world.relay, 'temp': session}[stuck])
    with pytest.raises(ValueError, match='still running|could not be stopped'):
        jail.launcher.rollback()
    assert install.current_name() == 'new' and not any(c[0] == 'tag' for c in world.calls)
    world.stuck.clear()
    assert jail.launcher.rollback() == 0 and install.current_name() == 'old' and not world.up


def started(jail, world, kind, engine='mac'):
    """A shared or temporary relay's folder, as its start on that engine leaves it."""
    folder = world.folder if kind == 'shared' else world.sessions / (world.name + '-temp-1')
    folder.mkdir(parents=True, exist_ok=True)
    jail.policy.publish(folder, world.project)
    before, world.here['engine'] = world.here['engine'], engine
    jail.policy.note_engine(folder, None)
    world.here['engine'] = before
    return folder


@pytest.mark.parametrize('kind', ['shared', 'temp'])
@pytest.mark.parametrize('engine', ['linux-box', ''])
def test_rollback_is_refused_when_a_relay_may_run_on_another_engine(jail, world, kind, engine):
    """Nothing by that name runs here, which says nothing about the engine it was started on."""
    folder = started(jail, world, kind, engine)
    before = compiled(folder)
    with pytest.raises(ValueError, match='may still run there') as refused:
        jail.network.stop_for_rollback(jail.launcher.stop_relay)
    assert (engine or 'could not identify') in str(refused.value)
    assert compiled(folder) == before and jail.network.rollback_folders() == [folder]


@pytest.mark.parametrize('kind', ['shared', 'temp'])
def test_rollback_goes_ahead_when_the_owning_engine_shows_it_stopped(jail, world, kind):
    folder = started(jail, world, kind)
    jail.network.stop_for_rollback(jail.launcher.stop_relay)
    assert not (folder / 'policy.json').exists()


@pytest.mark.parametrize('engine', ['engine A', ''])
@pytest.mark.parametrize('kind', ['shared', 'temp'])
def test_stopping_an_unrecorded_relay_never_settles_another_engines(jail, world, kind, engine):
    """Engine B still has a same-named relay from before engines were on record, and engine A started a recorded one.
    Rollback on B stops B's; A's entry and the policy its relay reads stay, however often rollback is retried."""
    folder = started(jail, world, kind, engine)
    world.here['engine'] = 'engine B'
    name = world.name if kind == 'shared' else folder.name
    world.up |= {name, name + '-relay'}
    before = compiled(folder)
    for _ in range(2):
        with pytest.raises(ValueError, match='may still run there'):
            jail.network.stop_for_rollback(jail.launcher.stop_relay)
        assert not world.up and compiled(folder) == before
        assert jail.policy.relay_engines(folder) == {engine: engine or None}


@pytest.mark.parametrize('kind', ['shared', 'temp'])
@pytest.mark.parametrize('part', ['', '-relay'])
@pytest.mark.parametrize('state', ['running', 'stopped'])
def test_a_partial_stop_is_not_settled_by_a_retry_from_another_engine(jail, world, monkeypatch, kind, part, state):
    """Engine A stopped one container of the two and refused. Seen from engine B nothing runs, but A's does."""
    folder = started(jail, world, kind, 'engine A')
    world.here['engine'] = 'engine A'
    name = world.name if kind == 'shared' else folder.name
    world.up |= {name, name + '-relay'}
    world.stuck.add(name + part)
    if state == 'stopped':  # it exits but can't be removed, so it can be started again
        for module in (jail.jail_env, jail.network):
            monkeypatch.setattr(module, 'running_containers', lambda *a, **k: [])
        if kind == 'shared':  # whose removal the engine reports as done
            monkeypatch.setattr(jail.jail_env, 'teardown_step', lambda errors, label: contextlib.suppress(ValueError))
    with pytest.raises(ValueError, match='still running|could not be stopped'):
        jail.network.stop_for_rollback(jail.launcher.stop_relay)
    assert jail.policy.relay_engines(folder) == {'engine A': 'engine A'}
    left, world.here['engine'] = set(world.up), 'engine B'
    world.up.clear()  # what B shows
    with pytest.raises(ValueError, match='may still run there'):
        jail.network.stop_for_rollback(jail.launcher.stop_relay)
    assert (folder / 'policy.json').exists()
    world.here['engine'] = 'engine A'
    world.up |= left
    world.stuck.clear()
    jail.network.stop_for_rollback(jail.launcher.stop_relay)
    assert not world.up and not (folder / 'policy.json').exists()


def test_an_engine_nobody_can_identify_never_settles_an_unknown_one(jail, world):
    started(jail, world, 'shared', '')
    world.here['engine'] = ''
    with pytest.raises(ValueError, match='could not identify'):
        jail.network.stop_for_rollback(jail.launcher.stop_relay)


def test_stopping_here_leaves_a_relay_on_a_second_engine_on_record(jail, world):
    """The same project started on two connections shares one policy folder; jail stop on the other one clears it."""
    started(jail, world, 'shared', 'linux-box')
    started(jail, world, 'shared')
    world.up |= {world.name, world.relay}
    with pytest.raises(ValueError, match=r'\(linux-box\).*jail stop --connection'):
        jail.network.stop_for_rollback(jail.launcher.stop_relay)
    assert not world.up and (world.folder / 'policy.json').exists()
    world.here['engine'] = 'linux-box'
    jail.jail_env.stop(world.project, jail.jail_env.DEFAULT_STATE, report=False)
    world.here['engine'] = 'mac'
    jail.network.stop_for_rollback(jail.launcher.stop_relay)
    assert not (world.folder / 'policy.json').exists()


def test_a_stop_that_fails_keeps_the_engine_on_record(jail, world):
    started(jail, world, 'shared')
    world.up |= {world.relay}
    world.stuck.add(world.relay)
    with pytest.raises(ValueError, match='still running'):
        jail.jail_env.stop(world.project, jail.jail_env.DEFAULT_STATE, report=False)
    assert jail.policy.relay_engines(world.folder) == {'mac': 'mac'}


def test_a_damaged_engine_record_counts_as_unknown(jail, world):
    folder = started(jail, world, 'shared')
    for text in ('{', '[]'):
        (folder / 'engines.json').write_text(text)
        with pytest.raises(ValueError, match='could not identify'):
            jail.network.stop_for_rollback(jail.launcher.stop_relay)


@pytest.mark.parametrize('kind', ['shared', 'temp'])
def test_a_relays_engine_is_on_record_before_it_starts(jail, monkeypatch, tmp_path, project, kind):
    seen = []
    monkeypatch.setattr(jail.policy, 'note_engine', lambda folder, engine: seen.append(Path(folder)))

    class Started(Exception):
        pass

    def docker(*args, **kw):
        if args[0] == 'run' and '-d' in args:
            raise Started(list(seen))
        out = json.dumps([{'subnets': [{'subnet': '10.89.0.0/24'}]}]) if args[:2] == ('network', 'inspect') else ''
        return subprocess.CompletedProcess(args, 0, stdout=out, stderr='')
    env = jail.jail_env
    for module in (env, jail.launcher):
        monkeypatch.setattr(module, 'docker', docker)
    if kind == 'temp':
        with pytest.raises(Started) as ran:
            jail.launcher.start_relay('s-temp-1', project)
        folder = jail.paths.data_dir() / 'sessions/s-temp-1'
    else:
        for name, value in (('engine', lambda: None), ('inspect', lambda n: None), ('stop', lambda *a, **k: None),
                            ('prepare_accounts', lambda policy: None), ('server_identity', lambda base: base)):
            monkeypatch.setattr(env, name, value)
        with pytest.raises(Started) as ran:
            env.start(project, env.DEFAULT_STATE)
        folder = env.DEFAULT_STATE / env.names(project)[0] / 'relay'
    assert ran.value.args[0] == [folder]


def test_identifying_the_engine_never_pins_the_operation_to_it(jail, monkeypatch):
    from podman import _ENGINE_ROUTE, engine_operation

    def identity():
        _ENGINE_ROUTE.set(('--connection', 'x'))
        return SimpleNamespace(identity='id', connection='x')
    with engine_operation():
        assert jail.policy.engine_id(SimpleNamespace(identity=identity)) == ('id', 'x')
        assert _ENGINE_ROUTE.get() == ()

    def unknown():
        raise ValueError('needs a named Podman connection')
    assert jail.policy.engine_id(SimpleNamespace(identity=unknown)) == ('', None)


def test_rollback_checks_the_target_before_it_stops_anything(jail, world, monkeypatch):
    world.folder.mkdir(parents=True)
    jail.policy.publish(world.folder, world.project)
    world.up |= {world.name, world.relay}
    monkeypatch.setattr(jail.launcher, 'previous_name', lambda: 'old')
    monkeypatch.setattr(jail.launcher, 'recorded_images', lambda name: None)
    with pytest.raises(ValueError, match='nothing was changed'):
        jail.launcher.rollback()
    assert world.up == {world.name, world.relay}


def test_rollback_is_refused_when_a_project_started_meanwhile(jail, world, monkeypatch):
    """A start that waited for its project's lock can finish before the switch takes the launch lock."""
    import install
    base = install.controller_dir()
    for name in ('old', 'new'):
        (base / name).mkdir(parents=True)
    install.point_current('old')
    install.switch_controller('new')
    monkeypatch.setattr(jail.launcher, 'recorded_images', lambda name: {'env': 'sha256:0001'})
    monkeypatch.setattr(jail.network, 'stop_for_rollback',
                        lambda stop_relay, check: world.folder.mkdir(parents=True) or jail.policy.publish(world.folder, world.project))
    with pytest.raises(ValueError, match='started meanwhile'):
        jail.launcher.rollback()
    assert install.current_name() == 'new'


def test_rollback_holds_the_project_lock_but_not_the_launch_lock_while_it_stops_one(jail, world, monkeypatch):
    """A start takes the project lock first, then the launch lock; the other order here could deadlock with it."""
    import fcntl
    env = jail.jail_env
    world.folder.mkdir(parents=True)
    jail.policy.publish(world.folder, world.project)
    world.up |= {world.name, world.relay}
    held = {}

    def stop(project, state, report=True):
        world.up.clear()
        held['project'] = bool(env._HELD)
        with open(jail.paths.data_dir() / 'launch.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)  # raises when rollback holds it
            held['launch'] = False
    monkeypatch.setattr(env, 'stop', stop)
    monkeypatch.setattr(jail.launcher, 'previous_name', lambda: 'old')
    monkeypatch.setattr(jail.launcher, 'recorded_images', lambda name: {'env': 'sha256:0001'})
    monkeypatch.setattr(jail.launcher, 'rollback_controller', lambda: 0)
    assert jail.launcher.rollback() == 0
    assert held == {'project': True, 'launch': False}


@pytest.mark.parametrize('form, kept', [
    ('POLICY_FORM = 1', True),
    ('POLICY_FORM = 2', True),
    ('POLICY_FORM = 0', False),
    ("POLICY_FORM = '-1'", False),
    ("POLICY_FORM = 'x'", False),
    ('import sys\nsys.stdout.buffer.write(b"\\xff")\nPOLICY_FORM = 1', False),
    ('import sys\nprint(1)\nsys.exit(1)', False),
    ('raise ValueError', False),
    ('', False),
    (None, False)])
def test_rollback_stops_relays_only_for_a_version_that_cannot_keep_their_policies(jail, world, monkeypatch, form, kept):
    """A version without the marker, or whose code does not load, is one from before it."""
    target = jail.launcher.controller_dir() / 'old/containers'
    target.mkdir(parents=True)
    if form is not None:
        (target / 'policy.py').write_text(form + '\n')
    world.folder.mkdir(parents=True)
    jail.policy.publish(world.folder, world.project, mode='open')
    before = (world.folder / 'policy.json').read_bytes()
    world.up |= {world.name, world.relay}
    monkeypatch.setattr(jail.launcher, 'previous_name', lambda: 'old')
    monkeypatch.setattr(jail.launcher, 'recorded_images', lambda name: {'env': 'sha256:0001'})
    monkeypatch.setattr(jail.launcher, 'readable_config', lambda name: None)
    switched = []
    monkeypatch.setattr(jail.launcher, 'rollback_controller', lambda: switched.append(True))
    assert jail.launcher.rollback() == 0 and switched
    assert world.up == ({world.name, world.relay} if kept else set())
    assert kept == ((world.folder / 'policy.json').exists() and (world.folder / 'policy.json').read_bytes() == before)


def test_a_form_below_zero_says_nothing(jail):
    target = jail.launcher.controller_dir() / 'old/containers'
    target.mkdir(parents=True)
    (target / 'policy.py').write_text('POLICY_FORM = -1\n')
    assert jail.launcher.policy_form('old') == 0


def test_a_version_that_does_not_answer_in_time_is_one_from_before_the_form(jail, monkeypatch):
    def run(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw['timeout'])
    monkeypatch.setattr(jail.launcher.subprocess, 'run', run)
    assert jail.launcher.policy_form('old') == 0


@pytest.mark.parametrize('own, installed, kept', [
    (1, None, True), (1, 0, False), (1, 1, True), (1, 2, False), (2, 1, False)])
def test_a_rollback_from_a_checkout_counts_the_installed_version_too(jail, world, monkeypatch, own, installed, kept):
    """Either may have started the relays. An installed one that doesn't say (0) may be newer than the checkout."""
    monkeypatch.setattr(jail.policy, 'POLICY_FORM', own)
    monkeypatch.setattr(jail.launcher, 'current_name', lambda: 'new' if installed is not None else None)
    monkeypatch.setattr(jail.launcher, 'policy_form', {'new': installed, 'old': 1}.get)
    assert jail.launcher.keeps_policies('old') == kept


@pytest.mark.parametrize('recorded, kept', [(None, True), ('1', True), ('2', False), ('x', False), ('', False), ('-1', False)])
@pytest.mark.parametrize('kind', ['shared', 'temporary'])
def test_a_rollback_counts_the_form_each_relay_was_given(jail, world, monkeypatch, recorded, kept, kind):
    """A third checkout may have started it, or jail setup --from switched versions since."""
    folder = world.folder if kind == 'shared' else world.sessions / (world.name + '-temp-1')
    folder.mkdir(parents=True)
    jail.policy.publish(folder, world.project)
    record = folder / 'policy-form'
    assert record.read_text() == '1\n'
    record.unlink() if recorded is None else record.write_text(recorded)
    monkeypatch.setattr(jail.launcher, 'current_name', lambda: 'new')
    monkeypatch.setattr(jail.launcher, 'policy_form', lambda name: 1)
    assert jail.launcher.keeps_policies('old') == kept


@pytest.mark.parametrize('record, counts', [(None, False), ('1', False), ('2', True), ('x', True)])
def test_a_schema_2_relay_a_newer_version_refreshed_counts(jail, world, monkeypatch, record, counts):
    schema_2(world.folder, world.project, 'github.com')
    if record:
        (world.folder / 'policy-form').write_text(record)
    monkeypatch.setattr(jail.launcher, 'current_name', lambda: 'new')
    monkeypatch.setattr(jail.launcher, 'policy_form', lambda name: 1)
    assert jail.network.rollback_folders() == ([world.folder] if counts else [])
    assert jail.launcher.keeps_policies('old') != counts
    if counts:
        world.up |= {world.name, world.relay}
        jail.network.stop_for_rollback(jail.launcher.stop_relay)
        assert not world.up and not (world.folder / 'policy-form').exists()
        jail.policy.publish(world.folder, world.project)  # and the next start is not held up by the record


def test_a_rollback_ended_while_it_removes_a_temporary_runs_folder_leaves_no_form_record(jail, world, monkeypatch):
    folder = world.sessions / (world.name + '-temp-1')
    schema_2(folder, world.project, 'github.com')
    (folder / 'policy-form').write_text('x')

    def interrupted(path, **kw):
        (path / 'policy.json').unlink()
        raise KeyboardInterrupt
    def ended(name):
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):  # before its networks are gone, a retry still finds it
        jail.network.stop_for_rollback(ended)
    assert jail.network.rollback_folders() == [folder]
    monkeypatch.setattr(jail.launcher.shutil, 'rmtree', interrupted)
    with pytest.raises(KeyboardInterrupt):
        jail.network.stop_for_rollback(jail.launcher.stop_relay)
    assert not (folder / 'policy-form').exists()


def test_a_rollback_ended_between_its_removals_is_finished_by_the_next_one(jail, world, monkeypatch):
    schema_2(world.folder, world.project, 'github.com')
    (world.folder / 'policy-form').write_text('x')
    world.up |= {world.name, world.relay}
    unlink = Path.unlink

    def interrupted(path, **kw):
        if path.name in ('policy.json', 'policy-form'):
            unlink(path, **kw)
            raise KeyboardInterrupt
        unlink(path, **kw)
    with monkeypatch.context() as patch:
        patch.setattr(Path, 'unlink', interrupted)
        with pytest.raises(KeyboardInterrupt):
            jail.network.stop_for_rollback(jail.launcher.stop_relay)
    jail.network.stop_for_rollback(jail.launcher.stop_relay)
    jail.policy.publish(world.folder, world.project)


@pytest.mark.parametrize('schema', [2, 3])
def test_a_refresh_in_an_earlier_form_records_this_versions_form(jail, world, monkeypatch, schema):
    world.folder.mkdir(parents=True)
    monkeypatch.setattr(jail.policy, 'POLICY_FORM', 2)
    jail.policy.publish(world.folder, world.project, schema=schema)
    data = json.loads((world.folder / 'policy.json').read_text())
    assert data['schema'] == schema and (world.folder / 'policy-form').read_text().strip() == '2'
    assert {k for r in data['destinations'] for k in r} <= {'host', 'port', 'private', 'expires'}


def test_a_refresh_never_lowers_the_form_a_relay_was_given(jail, world, monkeypatch):
    world.folder.mkdir(parents=True)
    monkeypatch.setattr(jail.policy, 'POLICY_FORM', 2)
    jail.policy.publish(world.folder, world.project)
    monkeypatch.setattr(jail.policy, 'POLICY_FORM', 1)
    jail.policy.publish(world.folder, world.project)
    assert jail.policy.recorded_form(world.folder) == 2
    (world.folder / 'policy-form').write_text('x')
    with pytest.raises(ValueError, match='is not a number'):
        jail.policy.publish(world.folder, world.project)


def test_a_relay_of_a_newer_form_that_starts_meanwhile_stops_the_rollback(jail, world, monkeypatch):
    import install
    base = install.controller_dir()
    for name in ('old', 'new'):
        (base / name / 'containers').mkdir(parents=True)
        (base / name / 'containers/policy.py').write_text('POLICY_FORM = 1\n')
    install.point_current('old')
    install.switch_controller('new')
    monkeypatch.setattr(jail.launcher, 'readable_config', lambda name: None)
    monkeypatch.setattr(jail.launcher, 'recorded_images', lambda name: {'env': 'sha256:0001'})
    real = jail.launcher.launch_lock

    def lock():
        if not world.folder.exists():
            world.folder.mkdir(parents=True)
            jail.policy.publish(world.folder, world.project)
            (world.folder / 'policy-form').write_text('2')
        return real()
    monkeypatch.setattr(jail.launcher, 'launch_lock', lock)
    with pytest.raises(ValueError, match='started meanwhile'):
        jail.launcher.rollback()
    assert install.current_name() == 'new'


def test_removing_a_network_setting_for_a_rollback_says_what_widens(jail):
    base = jail.launcher.controller_dir()
    (base / 'old').mkdir(parents=True)
    shutil.copytree(ROOT / 'tests/data/step7a', base / 'old/containers')
    write(OPEN)
    with pytest.raises(ValueError, match='Stop the projects that use that setting first'):
        jail.launcher.readable_config('old')


@pytest.mark.parametrize('profile, strict, extra', [
    ('work', False, {'profile', 'presets'}), ('work', True, {'profile', 'presets', 'strict'}),
    (None, False, set()), (None, True, {'strict'})])
def test_a_change_to_the_policy_raises_its_form(jail, project, monkeypatch, profile, strict, extra):
    """A rollback trusts POLICY_FORM. If this fails, raise the form along with what changed."""
    write('version = 1\n[profiles.work]\nnetwork = ["github", "research"]\n')
    monkeypatch.setattr(jail.policy, 'load', lambda p: {
        'project': str(p),
        'grants': [{'host': 'c.example.com', 'port': 443, 'expires': 2000000000}, {'suffix': 'd.example.com', 'port': 443, 'expires': None}],
        'denies': [{'host': 'a.example.com', 'port': 443}, {'suffix': 'b.example.com', 'port': 443}]})
    made = jail.policy.compile(project, now=1000000000, profile=profile, strict=strict)
    assert (jail.policy.POLICY_FORM, made['schema']) == (1, 4)
    assert set(made) == {'schema', 'mode', 'project', 'generated', 'destinations', 'denies'} | extra
    assert {tuple(sorted(r)) for r in made['denies']} == {('host', 'port'), ('port', 'suffix')}
    rows = {('host', 'port', 'private')} | ({('port', 'private', 'suffix')} if profile else set())  # by the presets
    assert any(r.get('suffix') == 'd.example.com' for r in made['destinations']) != strict
    granted = set() if strict else {('expires', 'host', 'port', 'private'), ('port', 'private', 'suffix')}
    assert {tuple(sorted(r)) for r in made['destinations']} == rows | granted


def test_a_damaged_policy_counts_as_one_the_older_version_cannot_read(jail, world):
    world.folder.mkdir(parents=True)
    jail.policy.publish(world.folder, world.project)
    (world.folder / 'policy.json').write_text('not json')
    assert jail.network.rollback_folders() == [world.folder]


def test_an_older_version_refuses_a_config_with_a_network_mode(jail, tmp_path):
    """So jail rollback stops until the setting is removed, instead of the older version failing on every command."""
    base = jail.launcher.controller_dir()
    (base / 'old').mkdir(parents=True)
    shutil.copytree(ROOT / 'tests/data/step7a', base / 'old/containers')
    write(OPEN)
    with pytest.raises(ValueError, match="old can't read .*network_mode"):
        jail.launcher.readable_config('old')


def test_setup_preserves_a_live_temporary_run_with_an_older_policy_target(jail, world):
    session = world.name + '-temp-1'
    folder = world.sessions / session
    folder.mkdir(parents=True)
    jail.policy.publish(folder, world.project, mode='open')
    world.up.update((session, session + '-relay'))
    stopped = world.sessions / 'aaa-stopped'
    stopped.mkdir()
    jail.policy.publish(stopped, world.project, mode='open')
    stored = (stopped / 'policy.json').read_bytes()
    with pytest.raises(ValueError, match='End .* before installing'):
        jail.network.stop_for_rollback(jail.launcher.stop_relay, stopped_only=True)
    assert world.up == {session, session + '-relay'}
    assert (folder / 'policy.json').exists()
    assert (stopped / 'policy.json').read_bytes() == stored


# ---- jail net mode: the relay's side ------------------------------------------------------------------

def test_decide_says_which_mode_decided(jail, monkeypatch, tmp_path):
    relay = use(jail, monkeypatch, tmp_path, 'open', denies=[{'host': 'denied.example.com', 'port': 443}])
    assert relay.decide('example.com', 443) == (False, None, 'open')
    assert relay.decide('denied.example.com', 443) == (None, 'destination denied', 'open')  # a deny wins in open mode
    assert relay.admit('example.com', 443, '8.8.8.8') == (True, 'open')
    use(jail, monkeypatch, tmp_path, 'relay')
    assert relay.decide('example.com', 443) == (None, 'destination denied', 'relay')
    assert relay.admit('example.com', 443, '8.8.8.8') == (False, 'relay')
    assert relay.permitted('example.com', 443, '8.8.8.8') is False  # never a tuple, which would always be true
    (tmp_path / 'policy.json').write_text('{')
    relay._cache['key'] = None
    assert relay.admit('example.com', 443, '8.8.8.8') == (False, None)


@pytest.fixture
def tunnels(jail, monkeypatch, tmp_path):
    """A relay with a connection log, and open(host) that holds a TLS tunnel through it to an echoing upstream."""
    from test_runtime import hello
    relay = use(jail, monkeypatch, tmp_path, 'relay')
    monkeypatch.setattr(relay, 'RECHECK', 0.05)
    monkeypatch.setattr(relay, 'address_denial', lambda address, private: None)
    upstream = socket.create_server(('127.0.0.1', 0))
    monkeypatch.setattr(relay, 'resolve', lambda h, p: [] if not relay.allowed(h, p) else [
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', upstream.getsockname())])

    def serve():
        while True:
            try:
                conn, _ = upstream.accept()
            except OSError:
                return
            threading.Thread(target=echo, args=(conn,), daemon=True).start()

    def echo(conn):
        with conn:
            while data := conn.recv(65536):
                conn.sendall(b'ok' if data.startswith(b'\x16') else data)

    threading.Thread(target=serve, daemon=True).start()
    log = tmp_path / 'shared.jsonl'
    server = relay.Server(('127.0.0.1', 0), relay.Relay, clients={'127.0.0.1'}, log=relay.ConnectionLog(log))
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def open_tunnel(host):
        client = socket.create_connection(server.server_address, timeout=5)
        client.sendall(f'CONNECT {host}:443 HTTP/1.1\r\n\r\n'.encode())
        assert b'200' in client.recv(64)
        client.sendall(hello(host))
        assert client.recv(64) == b'ok'
        return client

    def logged(count):
        deadline = time.monotonic() + 5
        while (len(rows(log)) if log.exists() else 0) < count and time.monotonic() < deadline:
            time.sleep(0.01)
        return rows(log) if log.exists() else []
    yield SimpleNamespace(relay=relay, open=open_tunnel, log=log, logged=logged)
    server.shutdown()
    server.server_close()
    upstream.close()


def test_a_tunnel_admitted_in_relay_mode_is_never_logged(jail, monkeypatch, tmp_path, tunnels):
    """Relay rules allowed it, and its traffic is what relay mode allows, also once the relay is open."""
    listed = [{'host': 'listed.example.com', 'port': 443}]
    use(jail, monkeypatch, tmp_path, 'relay', listed)
    client = tunnels.open('listed.example.com')
    use(jail, monkeypatch, tmp_path, 'open', listed)
    client.sendall(b'more')
    assert client.recv(64) == b'more'
    client.close()
    time.sleep(0.3)
    assert not tunnels.log.exists()


@pytest.mark.parametrize('ending', ['revoked', 'closed'])
def test_a_tunnel_admitted_in_open_mode_has_its_close_row_after_a_switch_back(jail, monkeypatch, tmp_path, tunnels,
                                                                             ending):
    """Back in relay mode the host is unlisted, so the relay revokes the tunnel; or it is listed, and the tunnel
    ends on its own. Either way the open row gets its close row."""
    listed = [{'host': 'echo.example.com', 'port': 443}] if ending == 'closed' else []
    use(jail, monkeypatch, tmp_path, 'open', listed)
    client = tunnels.open('echo.example.com')
    assert [r['event'] for r in tunnels.logged(1)] == ['open']
    use(jail, monkeypatch, tmp_path, 'relay', listed)
    if ending == 'closed':
        client.sendall(b'still')
        assert client.recv(64) == b'still'
        client.close()
    else:
        client.settimeout(5)
        assert client.recv(64) == b''
        client.close()
    first, last = tunnels.logged(2)
    assert (first['event'], last['event'], first['tunnel']) == ('open', 'close', last['tunnel'])
    assert last['host'] == 'echo.example.com' and last['bytes_in'] > 0


def mode_rows(path):
    return [(r['mode'], r['policy']) for r in rows(path) if r['event'] == 'mode'] if path.exists() else []


def digest(path):
    import hashlib
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_the_watcher_writes_one_mode_row_per_change(jail, monkeypatch, tmp_path):
    relay = use(jail, monkeypatch, tmp_path, 'relay')
    path = tmp_path / 'shared.jsonl'
    log = relay.ConnectionLog(path)
    seen = []
    for mode in ('relay', 'relay', 'open', 'open', 'relay'):
        if mode != (seen[-1] if seen else 'relay'):
            use(jail, monkeypatch, tmp_path, mode)
        seen.append(mode)
        relay.note_mode(log)
        relay.note_mode(log)
    assert [m for m, _ in mode_rows(path)] == ['relay', 'open', 'relay']
    assert mode_rows(path)[-1][1] == digest(tmp_path / 'policy.json')
    assert all(set(r) == {'time', 'event', 'mode', 'policy'} for r in rows(path))


def test_a_refresh_in_the_same_mode_gets_a_row_for_its_own_file(jail, monkeypatch, tmp_path):
    """jail net mode confirms a switch by the row of the file it published; after jail net allow rewrites the policy,
    asking for the mode the relay is already in looks for the row of the new file."""
    relay = use(jail, monkeypatch, tmp_path, 'open')
    path = tmp_path / 'shared.jsonl'
    log = relay.ConnectionLog(path)
    relay.note_mode(log)
    use(jail, monkeypatch, tmp_path, 'open', destinations=[{'host': 'example.com', 'port': 22}])
    relay.note_mode(log)
    relay.note_mode(log)
    assert [m for m, _ in mode_rows(path)] == ['open', 'open']
    assert mode_rows(path)[-1][1] == digest(tmp_path / 'policy.json')


def test_the_watcher_records_a_switch_while_nothing_flows_and_outlives_an_unreadable_policy(jail, monkeypatch, tmp_path):
    relay = use(jail, monkeypatch, tmp_path, 'relay')
    monkeypatch.setattr(relay, 'RECHECK', 0.02)
    path = tmp_path / 'shared.jsonl'
    stop = threading.Event()
    watcher = threading.Thread(target=relay.watch_mode, args=(relay.ConnectionLog(path), stop), daemon=True)
    watcher.start()

    def wait(count):
        deadline = time.monotonic() + 5
        while len(mode_rows(path)) < count and time.monotonic() < deadline:
            time.sleep(0.01)
        return mode_rows(path)
    try:
        assert [m for m, _ in wait(1)] == ['relay']  # the mode it started with
        (tmp_path / 'policy.json').write_text('not json')
        time.sleep(0.2)
        assert watcher.is_alive() and len(mode_rows(path)) == 1
        use(jail, monkeypatch, tmp_path, 'open')
        assert wait(2)[-1] == ('open', digest(tmp_path / 'policy.json'))
        assert watcher.is_alive()
    finally:
        stop.set()
        watcher.join(5)
    assert not watcher.is_alive()


def test_a_mode_row_that_could_not_be_written_is_written_later(jail, monkeypatch, tmp_path):
    relay = use(jail, monkeypatch, tmp_path, 'open')
    path = tmp_path / 'shared.jsonl'
    path.mkdir()
    log = relay.ConnectionLog(path)
    relay.note_mode(log)
    path.rmdir()
    relay.note_mode(log)
    assert [m for m, _ in mode_rows(path)] == ['open']


def test_the_mode_row_is_written_again_after_the_log_rotates(jail, monkeypatch, tmp_path):
    """Open-mode tunnels can rotate the row out of both files; jail net mode needs it to see the switch is done."""
    relay = use(jail, monkeypatch, tmp_path, 'open')
    path = tmp_path / 'shared.jsonl'
    log = relay.ConnectionLog(path, limit=400)
    relay.note_mode(log)
    for n in range(12):
        log.write('open', n, 'example.com', 443)
        relay.note_mode(log)
    assert mode_rows(path)[-1] == ('open', digest(tmp_path / 'policy.json'))
    assert [r['event'] for r in rows(path)][:2] == ['open', 'mode']  # right after the row that rotated the file


def test_a_rotation_after_the_mode_write_does_not_lose_the_next_mode_row(jail, monkeypatch, tmp_path):
    relay = use(jail, monkeypatch, tmp_path, 'open')
    path = tmp_path / 'shared.jsonl'
    log = relay.ConnectionLog(path, limit=200)
    write_mode = log.write_mode

    def write_and_rotate(*args):
        written = write_mode(*args)
        log.write('open', 1, 'example.com', 443)
        return written

    with monkeypatch.context() as patch:
        patch.setattr(log, 'write_mode', write_and_rotate)
        relay.note_mode(log)
    assert not mode_rows(path)
    relay.note_mode(log)
    assert mode_rows(path) == [('open', digest(tmp_path / 'policy.json'))]


# ---- jail net mode: the host's side -------------------------------------------------------------------


def test_reconcile_keeps_a_switched_mode_and_a_reused_container_is_not_replaced(jail, shared, project, monkeypatch):
    """ensure() reuses the container and republishes its policy; jail net allow refreshes it; neither undoes the
    switch. Without a switch, the profile's mode is published as before."""
    assert shared('relay', 'relay') == [] and compiled(shared.relay)['mode'] == 'relay'
    jail.policy.publish(shared.relay, project, profile='w', mode='open')  # what jail net mode open did
    before = compiled(shared.relay)['generated']
    assert shared('relay', 'relay') == []  # no replacement reason
    assert compiled(shared.relay)['mode'] == 'open' and compiled(shared.relay)['generated'] != before
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [shared.relay])
    jail.policy.deny(project, 'example.com')
    jail.network.refresh_policy(project)
    assert compiled(shared.relay)['mode'] == 'open' and {'host': 'example.com', 'port': 443} in compiled(shared.relay)['denies']


class Terminal:
    """network's sys at a terminal: stdin and stdout are TTYs; what it prints still goes to the captured stderr."""
    stdin = SimpleNamespace(isatty=lambda: True)
    stdout = SimpleNamespace(isatty=lambda: True, flush=lambda: None)

    @property
    def stderr(self):
        return sys.stderr


@pytest.fixture
def live(jail, monkeypatch, project):
    """A running shared container of profile w, started in w.start(mode). Its relay is simulated: when Jail checks that
    the relay sees the policy (verify_mounted), the relay's own watcher reads it and logs a mode row, unless w.relay is
    off. w.answers are the answers to the confirmation, each read with the project lock state recorded in w.asked."""
    env, net, pol, relay_mod = jail.jail_env, jail.network, jail.policy, jail.relay
    write(OPEN.replace('"open"', '"relay"'))
    tag, name, relay = env.names(project)[:3]
    base = env.DEFAULT_STATE / tag
    w = SimpleNamespace(up={name, relay}, ids={name: 'agent-1'}, engine='mac', relay=True, answers=[], asked=[],
                        mounts=['/run/relay-policy', '/run/relay-log'], started=None, folder=base / 'relay',
                        name=name, relay_name=relay, tag=tag, during=None,
                        top=subprocess.CompletedProcess((), 0, stdout='PID COMMAND\n1 sshd\n', stderr=''))

    def inspect(n):
        if n not in w.up:
            return None
        return {'Id': w.ids.get(n, n), 'State': {'Running': True},
                'Config': {'Labels': {env.MODE_LABEL: w.started}},
                'Mounts': [{'Destination': d} for d in w.mounts] if n == relay else []}
    backend = SimpleNamespace(name='podman', identity=lambda: SimpleNamespace(identity=w.engine, connection='c'),
                              top=lambda n, *c: w.top)
    monkeypatch.setattr(env, 'inspect', inspect)
    monkeypatch.setattr(env, 'backend', lambda: backend)
    monkeypatch.setattr(net, 'running_containers', lambda engine, name=None, **k: [name] if name in w.up else [])
    monkeypatch.setattr(net, 'legacy_containers', lambda infos: [])
    log = pol.make_log_dir(project) / 'shared.jsonl'
    monkeypatch.setattr(relay_mod, 'POLICY_PATH', w.folder / 'policy.json')
    monkeypatch.setattr(net, 'MODE_WAIT', 0.3)

    def mounted(directory, name, engine):
        assert (directory, name) == (w.folder, relay)
        if w.relay:
            relay_mod.note_mode(w.connection_log)
    monkeypatch.setattr(pol, 'verify_mounted', mounted)

    def start(mode='relay'):
        w.started = mode
        (base / 'policy').mkdir(parents=True, exist_ok=True)
        (base / 'policy/session.json').write_text(json.dumps({'profile': 'w', 'network_mode': mode}))
        env.publish_policy(project, env.DEFAULT_STATE, (), 'w', mode)
        if mode != 'none':
            pol.note_engine(w.folder, backend)
            w.connection_log = relay_mod.ConnectionLog(log)
            relay_mod.note_mode(w.connection_log)  # the watcher's first row
        return w

    def answer(prompt):
        w.asked.append(env.project_starting(tag))
        if w.during:
            w.during()
            w.during = None
        return w.answers.pop(0)
    monkeypatch.setattr(jail.cli, 'drop_typed', lambda: None)
    monkeypatch.setattr('builtins.input', answer)
    w.start, w.log = start, log
    w.mode = lambda: compiled(w.folder)['mode']
    w.terminal = lambda: monkeypatch.setattr(net, 'sys', Terminal())
    return w


def net_mode(jail, monkeypatch, project, *words):
    """The exit code, or 1 and the refusal on stderr, as the jail entry point reports a ValueError."""
    monkeypatch.setattr(sys, 'argv', ['jail', 'net', 'mode', *words, '--project', str(project)])
    try:
        return jail.launcher.main()
    except ValueError as exc:
        print(f'jail: {exc}', file=sys.stderr)
        return 1


def test_switching_to_open_and_back_changes_only_the_policy(jail, monkeypatch, project, live, capsys):
    live.start('relay')
    jail.policy.deny(project, 'denied.example.com')
    jail.network.refresh_policy(project)
    jail.relay.note_mode(live.connection_log)  # the watcher's next pass reads the refreshed file
    assert net_mode(jail, monkeypatch, project, 'relay') == 0  # the refreshed file has its own row
    assert 'already runs in relay mode' in capsys.readouterr().err
    assert net_mode(jail, monkeypatch, project, 'open', '--yes') == 0
    assert live.mode() == 'open' and 'now runs in open mode until its next start' in capsys.readouterr().err
    assert mode_rows(live.log)[-1] == ('open', digest(live.folder / 'policy.json'))
    relay = jail.relay
    assert relay.decide('anything.example.com', 443)[1:] == (None, 'open')
    assert relay.decide('denied.example.com', 443)[1] == 'destination denied'  # a deny still answers 403
    session = json.loads((live.folder.parent / 'policy/session.json').read_text())
    assert session['network_mode'] == 'relay'  # the start record stays, so no session is refused
    assert net_mode(jail, monkeypatch, project, 'relay') == 0  # it only narrows: no question, no terminal
    # The second relay row is the refresh's: the relay writes one for each policy file it reads.
    assert live.mode() == 'relay' and [m for m, _ in mode_rows(live.log)] == ['relay', 'relay', 'open', 'relay']
    assert 'now runs in relay mode\n' in capsys.readouterr().err
    assert net_mode(jail, monkeypatch, project, 'relay') == 0
    assert 'already runs in relay mode' in capsys.readouterr().err and len(mode_rows(live.log)) == 4


def test_jail_net_mode_alone_says_what_runs_and_what_comes_next(jail, monkeypatch, project, live, capsys):
    live.start('relay')
    net_mode(jail, monkeypatch, project, 'open', '--yes')
    capsys.readouterr()
    assert net_mode(jail, monkeypatch, project) == 0
    assert capsys.readouterr().out == (
        'started           relay\nlive              open (switched with jail net mode)\n'
        'next start        relay (profile w)\n')
    live.up.discard(live.relay_name)
    assert net_mode(jail, monkeypatch, project) == 0
    assert 'live              unknown: its relay is not running\n' in capsys.readouterr().out
    live.up.clear()
    assert net_mode(jail, monkeypatch, project) == 0
    assert capsys.readouterr().out.startswith('shared container  not running\n')


def test_jail_net_mode_alone_says_a_container_without_a_relay_runs(jail, monkeypatch, project, live, capsys):
    live.start('none')
    live.up.discard(live.relay_name)
    assert net_mode(jail, monkeypatch, project) == 0
    assert capsys.readouterr().out.startswith('started           none\nlive              none (no relay)\n')


def setups():
    def strict(w, jail, project):
        write(OPEN.replace('"open"', '"relay"') + 'network_strict = true\n')

    def narrowed(w, jail, project):
        data = compiled(w.folder)
        (w.folder / 'policy.json').write_text(json.dumps({**data, 'strict': True}))

    def elsewhere(w, jail, project):
        (w.folder / 'engines.json').write_text(json.dumps({'mac': 'c', 'linux': 'remote-box'}))

    def unlogged(w, jail, project):
        w.mounts.remove('/run/relay-log')

    def older(w, jail, project):
        (w.folder / 'relay-schema').write_text('3\n')

    def stopped(w, jail, project):
        w.up.clear()
    return [
        ('relay', 'open', stopped, r'is not running.*network_mode in config\.toml.*--network open --temp'),
        ('relay', 'open', strict, 'strict'),
        ('relay', 'open', narrowed, 'strict'),
        ('none', 'open', None, 'started in none, so it has no relay'),
        ('relay', 'none', None, 'none needs a container without a relay'),
        ('open', 'relay', None, 'started in open mode; this version switches only containers that started in relay'),
        ('relay', 'open', elsewhere, r'another Podman connection \(remote-box\).*--confirm-all-engines-stopped'),
        ('relay', 'open', unlogged, 'Stop and start the project once'),
        ('relay', 'open', older, 'Stop and start the project once'),
    ]


@pytest.mark.parametrize('started, target, damage, message', setups())
def test_each_refusal_changes_nothing(jail, monkeypatch, project, live, capsys, started, target, damage, message):
    live.start(started)
    if damage:
        damage(live, jail, project)
    before = (live.folder / 'policy.json').read_bytes() if (live.folder / 'policy.json').exists() else None
    assert net_mode(jail, monkeypatch, project, target, '--yes') == 1
    assert re.search(message, capsys.readouterr().err)
    assert ((live.folder / 'policy.json').read_bytes() if before is not None else None) == before


def test_another_engine_on_record_refuses_the_switch_back_too(jail, monkeypatch, project, live, capsys):
    live.start('relay')
    assert net_mode(jail, monkeypatch, project, 'open', '--yes') == 0
    (live.folder / 'engines.json').write_text(json.dumps({'mac': 'c', '': None}))
    assert net_mode(jail, monkeypatch, project, 'relay') == 1
    assert 'one Jail could not identify' in capsys.readouterr().err and live.mode() == 'open'


def test_open_mode_asks_at_a_terminal_and_nowhere_else(jail, monkeypatch, project, live, capsys):
    live.start('relay')
    assert net_mode(jail, monkeypatch, project, 'open') == 1
    assert 'needs a terminal; pass --yes' in capsys.readouterr().err and live.mode() == 'relay'
    live.terminal()
    live.answers += ['n']
    assert net_mode(jail, monkeypatch, project, 'open') == 1
    assert live.mode() == 'relay' and 'nothing was switched' in capsys.readouterr().err
    live.answers += ['y']
    assert net_mode(jail, monkeypatch, project, 'open') == 0 and live.mode() == 'open'
    assert live.asked == [False, False]  # the question never holds the project lock
    out = capsys.readouterr().out
    assert 'any public hostname on port 443 that is not denied' in out and 'jail net log' in out
    assert 'set network_mode = "open" under [profiles.w]' in out and "returns to the profile's mode (relay)" in out


def test_the_confirmation_lists_what_runs_escaped_and_says_when_it_cannot(jail, monkeypatch, project, live, capsys):
    live.start('relay')
    live.terminal()
    jail.jail_env.set_remote(jail.jail_env.DEFAULT_STATE, project, {'claude'})
    live.top = subprocess.CompletedProcess((), 0, stdout='PID COMMAND\n1 sshd\n42 claude\n43 evil\x1b[2J\n', stderr='')
    live.answers += ['n']
    net_mode(jail, monkeypatch, project, 'open')
    out = capsys.readouterr().out
    assert '42  claude' in out and 'evil\\x1b[2J' in out and '\x1b' not in out
    assert 'Remote Control: claude' in out and 'Desktop apps:   off' in out
    live.top = subprocess.CompletedProcess((), 1, stdout='', stderr='no such container')
    live.answers += ['n']
    net_mode(jail, monkeypatch, project, 'open')
    assert 'Running in it: process list unavailable' in capsys.readouterr().out


def test_what_changed_during_the_question_is_checked_again_under_the_lock(jail, monkeypatch, project, live, capsys):
    """A replaced container is asked about again; one that turned strict meanwhile is refused after the answer."""
    live.start('relay')
    live.terminal()
    live.answers += ['y', 'y']
    live.during = lambda: live.ids.update({live.name: 'agent-2'})
    assert net_mode(jail, monkeypatch, project, 'open') == 0
    assert live.answers == [] and 'changed while you were asked' in capsys.readouterr().err
    assert net_mode(jail, monkeypatch, project, 'relay') == 0
    live.answers += ['y']
    live.during = lambda: write(OPEN.replace('"open"', '"relay"') + 'network_strict = true\n')
    assert net_mode(jail, monkeypatch, project, 'open') == 1
    assert 'strict' in capsys.readouterr().err and live.mode() == 'relay'


def test_a_relay_that_does_not_confirm_is_reported(jail, monkeypatch, project, live, capsys):
    live.start('relay')
    live.relay = False
    assert net_mode(jail, monkeypatch, project, 'open', '--yes') == 1
    err = capsys.readouterr().err
    assert 'published, but the relay has not confirmed it' in err and live.mode() == 'open'
    assert 'may already allow open-mode traffic' in err and 'jail net mode relay' in err


def test_a_switch_the_relay_never_confirmed_is_not_taken_for_done(jail, monkeypatch, project, live, capsys):
    """The published policy says open. A retry waits for the relay's row for that policy."""
    live.start('relay')
    live.relay = False
    assert net_mode(jail, monkeypatch, project, 'open', '--yes') == 1
    assert net_mode(jail, monkeypatch, project, 'open', '--yes') == 1
    assert 'already runs in open mode' not in capsys.readouterr().err
    live.relay = True
    assert net_mode(jail, monkeypatch, project, 'open', '--yes') == 0
    assert 'now runs in open mode' in capsys.readouterr().err
    assert mode_rows(live.log)[-1] == ('open', digest(live.folder / 'policy.json'))
    assert net_mode(jail, monkeypatch, project, 'open') == 0  # done: no question, so no terminal needed
    assert 'already runs in open mode' in capsys.readouterr().err


def test_a_strict_refusal_names_the_mode_the_relay_runs_in(jail, monkeypatch, project, live, capsys):
    live.start('relay')
    assert net_mode(jail, monkeypatch, project, 'open', '--yes') == 0
    write(OPEN.replace('"open"', '"relay"') + 'network_strict = true\n')
    assert net_mode(jail, monkeypatch, project, 'relay') == 1
    assert 'leaves it as it is, in open mode' in capsys.readouterr().err


def test_a_refusal_comes_before_asking_for_a_terminal(jail, monkeypatch, project, live, capsys):
    live.start('relay')
    live.up.clear()
    assert net_mode(jail, monkeypatch, project, 'open') == 1
    err = capsys.readouterr().err
    assert 'is not running' in err and 'terminal' not in err


def test_an_older_mode_row_never_confirms_a_switch(jail, monkeypatch, project, live, capsys):
    """A row for open mode from an earlier switch is of another policy."""
    live.start('relay')
    assert net_mode(jail, monkeypatch, project, 'open', '--yes') == 0
    assert net_mode(jail, monkeypatch, project, 'relay') == 0
    live.relay = False
    assert net_mode(jail, monkeypatch, project, 'open', '--yes') == 1


def test_a_row_of_another_policy_never_makes_a_retry_done(jail, monkeypatch, project, live, capsys):
    """The log outlives each relay: an open row of another file is no answer for the policy published now."""
    live.start('relay')
    live.relay = False
    assert net_mode(jail, monkeypatch, project, 'open', '--yes') == 1
    live.connection_log.write_mode('open', '0' * 64)
    capsys.readouterr()
    assert net_mode(jail, monkeypatch, project, 'open', '--yes') == 1
    assert 'already runs in open mode' not in capsys.readouterr().err


def test_a_profile_that_turns_strict_during_the_switch_is_refused_after_it(jail, monkeypatch, project, live, capsys):
    """config.toml has no lock: a strict profile compiles relay mode, and the command says so instead of waiting."""
    live.start('relay')
    real = jail.policy.publish

    def publish(*a, **k):
        write(OPEN.replace('"open"', '"relay"') + 'network_strict = true\n')
        return real(*a, **k)
    monkeypatch.setattr(jail.policy, 'publish', publish)
    assert net_mode(jail, monkeypatch, project, 'open', '--yes') == 1
    assert 'turned strict (network_strict) while Jail switched it, so the relay stays in relay mode' in (
        capsys.readouterr().err)


def test_a_profile_that_turns_strict_during_a_switch_back_still_ends_in_relay_mode(jail, monkeypatch, project, live,
                                                                                    capsys):
    live.start('relay')
    assert net_mode(jail, monkeypatch, project, 'open', '--yes') == 0
    real = jail.policy.publish

    def publish(*a, **k):
        write(OPEN.replace('"open"', '"relay"') + 'network_strict = true\n')
        return real(*a, **k)
    monkeypatch.setattr(jail.policy, 'publish', publish)
    assert net_mode(jail, monkeypatch, project, 'relay') == 0
    assert live.mode() == 'relay' and 'now runs in relay mode' in capsys.readouterr().err


def test_the_containers_label_says_which_mode_it_started_in(jail, monkeypatch, project, live, capsys):
    """Without a readable start record, started_mode guesses relay; the running container's label does not guess."""
    live.start('open')
    (live.folder.parent / 'policy/session.json').unlink()
    assert net_mode(jail, monkeypatch, project, 'relay') == 1
    assert 'started in open mode' in capsys.readouterr().err and live.mode() == 'open'


def test_a_relay_replaced_during_the_question_is_asked_about_again(jail, monkeypatch, project, live, capsys):
    live.start('relay')
    live.terminal()
    live.answers += ['y', 'y']
    live.during = lambda: live.ids.update({live.relay_name: 'relay-2'})
    assert net_mode(jail, monkeypatch, project, 'open') == 0
    assert live.answers == [] and 'changed while you were asked' in capsys.readouterr().err

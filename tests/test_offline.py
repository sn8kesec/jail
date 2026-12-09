"""network_mode = "none": a shared container without a relay or broker, and what every command that expects a relay does
then. That nothing is reachable from it is tested on real containers (integration: test_a_shared_container_without_*)."""
import hashlib
import contextlib
import importlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ('cli', 'config', 'doctor', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles',
           'policy', 'github_broker', 'codex_session')
PROXIES = ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'NO_PROXY')
BINDING = {'app_id': 1, 'installation_id': 2, 'repositories': ['o/r'], 'repository_ids': [7],
           'permissions': {'contents': 'write'}, 'assignee': None}


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    saved = {n: sys.modules.pop(n) for n in MODULES if n in sys.modules}
    yield SimpleNamespace(**{n: importlib.import_module(n) for n in MODULES})
    for n in MODULES:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def write(mode='none', name='w', extra=''):
    path = Path.home() / '.config/jail/config.toml'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'version = 1\n[defaults]\nprofile = "{name}"\n[profiles.{name}]\nnetwork_mode = "{mode}"\n{extra}')


def command(jail, monkeypatch, *words):
    monkeypatch.setattr(sys, 'argv', ['jail', *map(str, words)])
    return jail.launcher.main()


@pytest.fixture
def world(jail, monkeypatch, project):
    """The containers in `up` run; the shared one was last started in this mode, with profile w."""
    env = jail.jail_env
    up, calls, modes = set(), [], {}

    def docker(*args, **kw):
        args = tuple(map(str, args))
        calls.append(args)
        if args[0] == 'rm':
            up.discard(args[-1])
        return subprocess.CompletedProcess(args, 0, stdout='', stderr='')
    monkeypatch.setattr(env, 'docker', docker)
    monkeypatch.setattr(env, 'inspect', lambda name: {
        'Id': name, 'State': {'Running': True},
        'Config': {'Labels': {env.MODE_LABEL: modes[name]} if name in modes else {}}} if name in up else None)
    monkeypatch.setattr(jail.network, 'docker', docker)
    monkeypatch.setattr(jail.network, 'running_containers', lambda engine, name=None, **k: [name] if name in up else [])
    monkeypatch.setattr(jail.network, 'legacy_containers', lambda infos: [])
    monkeypatch.setattr(jail.policy, 'verify_mounted', lambda *a: None)
    tag, name, relay = env.names(project)[:3]
    base = env.DEFAULT_STATE / tag

    def started(mode='none', **extra):
        (base / 'policy').mkdir(parents=True, exist_ok=True)
        (base / 'policy/session.json').write_text(json.dumps({'profile': 'w', 'network_mode': mode, **extra}))
        env.publish_policy(project, env.DEFAULT_STATE, (), 'w', mode)
        up.add(name)
        modes[name] = mode
    return SimpleNamespace(up=up, calls=calls, modes=modes, name=name, relay=relay, broker=name + '-github', tag=tag,
                           folder=base / 'relay', started=started)


# ---- The shared start ---------------------------------------------------------------------------------

@pytest.mark.parametrize('mode', ['none', 'relay', 'open'])
def test_a_shared_start_without_a_network_starts_no_relay(tmp_path, monkeypatch, mode):
    """It keeps the internal network, the SSH bridge and its own sign-in; a relay left from before is removed before the
    agent starts, and the policy that relay read is gone."""
    monkeypatch.syspath_prepend(str(ROOT / 'tests'))
    from test_invariants import start_shared
    write(mode, 'default')
    state = Path.home() / '.local/share/jail/env-projects'
    folder = state / hashlib.sha256(str(tmp_path / 'work/repo').encode()).hexdigest()[:16] / 'relay'
    folder.mkdir(parents=True)
    for name in ('policy.json', 'relay-schema', 'engines.json') if mode != 'open' else ():  # which would refuse it
        (folder / name).write_text('{"elsewhere": null}')
    env, project, state, agent, calls = start_shared(tmp_path, monkeypatch)
    tag, name, relay, bridge, network = env.names(project)
    assert state / tag / 'relay' == folder
    started = [c[c.index('--name') + 1] for c in calls if c[:1] == ('run',) and '--name' in c]
    assert started == [*([relay] if mode != 'none' else []), name, bridge]
    removed = [i for i, c in enumerate(calls) if c[0] == 'rm' and c[-1] == relay]
    assert removed and removed[0] < calls.index(tuple(agent))
    assert any(c[:2] == ('network', 'create') and '--internal' in c and c[-1] == network for c in calls)
    assert agent[agent.index('--network') + 1] == network
    none = mode == 'none'
    assert any('agent-proxy' in str(w) for w in agent) != none
    # Only an open start adds it, as a marker of that start; no session reads it any more (codex_session.enter).
    assert any(str(w).startswith('agent-proxy-open:') for w in agent) == (mode == 'open')
    words = {str(w).partition('=')[0] for w in agent}
    assert env.container_mode({'Config': {'Labels': dict(w.split('=', 1) for w in agent if str(w).startswith('io.jail') and '=' in w)}}) == mode
    assert words.isdisjoint(PROXIES) == none and (none or words.issuperset(PROXIES))
    settings = json.loads((state.parent / 'homes/default/.claude/settings.json').read_text())
    assert ('HTTPS_PROXY' in settings['env']) != none
    assert (folder / 'policy.json').exists() != none and not (folder / 'relay-schema').exists()
    assert (folder / 'project').read_text().strip() == str(project)
    assert (json.loads((folder / 'engines.json').read_text()) == {'elsewhere': None}) == none
    broker = next(c for c in calls if c[0] == 'broker')
    assert broker[2]['binding'] is None  # which starts none and removes a staged key


@pytest.fixture
def engine(jail, monkeypatch, tmp_path):
    """The real ensure, start and stop against a fake engine's containers."""
    monkeypatch.syspath_prepend(str(ROOT / 'tests'))
    from test_lifecycle_races import World
    project = tmp_path / 'repo'
    (project / '.git').mkdir(parents=True)
    return World(jail, monkeypatch, project.resolve())


def test_switching_to_none_and_back_replaces_the_container(engine, capsys):
    """The relay goes and comes back with its policy. Saved Remote Control stays saved and waits for a network."""
    env, project, state = engine.env, engine.project, engine.state
    policy = state / engine.tag / 'relay/policy.json'
    write('relay')
    assert env.remote_control(project, state, 'on', ('claude',)) == 0
    assert engine.containers == engine.full() and engine.processes == {'claude'} and policy.exists()
    write('none')
    env.ensure(project, state)
    assert engine.containers == {engine.name, engine.bridge} and engine.processes == set()
    assert not policy.exists() and engine.switch() == ('claude',)
    assert 'Remote Control stays off' in capsys.readouterr().err
    env.ensure(project, state)  # reused
    assert engine.containers == {engine.name, engine.bridge} and not policy.exists()
    write('relay')
    env.ensure(project, state)
    assert engine.containers == engine.full() and engine.processes == {'claude'} and policy.exists()


@pytest.mark.parametrize('mode', ['relay', 'none'])
@pytest.mark.parametrize('kept', [[], ['NO_PROXY']])
def test_a_project_can_change_profile_whatever_the_new_home_kept(engine, monkeypatch, mode, kept):
    """The home it leaves gets its own settings, for its own profile."""
    env, project, state = engine.env, engine.project, engine.state
    write('relay')
    env.ensure(project, state)
    old = env.home_dir(state, env.last_profile(state, engine.tag))
    other = env.home_dir(state, 'other')
    other.mkdir(parents=True)
    asked, real = [], env.claude_settings
    monkeypatch.setattr(env, 'claude_settings', lambda home, profile, remote, mode=None: (
        asked.append((home, profile)), real(home, profile, remote), kept)[2])
    write(mode)
    env.ensure(project, state, profile='other', restart=True)
    assert asked == [(other, 'other'), (old, 'w')] and engine.name in engine.containers


def test_a_relay_or_broker_left_from_before_is_removed(engine):
    """As after a stop that failed halfway, with the container itself already gone."""
    write('none')
    engine.containers |= {engine.relay, engine.name + '-github'}
    engine.env.ensure(engine.project, engine.state)
    assert engine.containers == {engine.name, engine.bridge}


def test_a_start_that_cannot_remove_the_old_relay_is_refused(engine, monkeypatch):
    env, real = engine.env, engine.docker
    write('relay')
    env.ensure(engine.project, engine.state)
    monkeypatch.setattr(env, 'docker', lambda *a, **k: real('version') if a[:1] == ('rm',) and a[-1] == engine.relay
                        else real(*a, **k))
    monkeypatch.setattr(env, 'running_containers', lambda *a, name=None, **k: [engine.inspect(name)]
                        if name in engine.containers else [])
    write('none')
    with pytest.raises(ValueError, match='still running'):
        env.ensure(engine.project, engine.state)
    assert engine.name not in engine.containers


def test_remote_control_is_refused_before_its_switch_is_saved(jail, monkeypatch, project):
    env = jail.jail_env
    write()
    with pytest.raises(ValueError, match='"none".*no model can be reached.*Remote Control needs one'):
        command(jail, monkeypatch, 'remote', 'on', '--project', project)
    assert env.remote_tools(env.DEFAULT_STATE, project) == ()


def test_remote_stops_at_the_offline_container_that_was_admitted(jail, monkeypatch, opened, project):
    """The profile says none for the first admission and relay again for a second one, which is never asked."""
    env = jail.jail_env
    write('relay')
    for name in ('set_apps', 'remote_control'):
        monkeypatch.setattr(env, name, lambda *a, **k: pytest.fail('went on'))
    with pytest.raises(ValueError, match='Remote Control needs one'):
        env.run('claude', project, env.DEFAULT_STATE, apps=True, remote=True)


@pytest.mark.parametrize('admitted, now', [('none', 'relay'), ('relay', 'none')])
@pytest.mark.parametrize('step', ['start', 'reuse'])
def test_claude_settings_follow_the_mode_the_container_was_admitted_in(jail, engine, monkeypatch, admitted, now, step):
    env, seen = engine.env, []
    write(admitted)
    real = env.claude_settings

    def settings(home, profile, remote, mode=None):
        write(now)  # edited while the start runs
        seen.append(mode)
        return real(home, profile, remote, mode)
    if step == 'reuse':
        env.ensure(engine.project, engine.state)
    monkeypatch.setattr(env, 'claude_settings', settings)
    with contextlib.suppress(ValueError):  # a start may notice the edit later on
        env.ensure(engine.project, engine.state)
    assert seen and set(seen) == {admitted}
    path = env.home_dir(engine.state, 'w') / '.claude/settings.json'
    values = json.loads(path.read_text()).get('env', {}) if path.exists() else {}
    assert ('HTTPS_PROXY' in values) == (admitted == 'relay')


def test_remote_control_settings_follow_the_container_it_starts_in(engine, monkeypatch):
    env, seen = engine.env, []
    write('relay')
    env.ensure(engine.project, engine.state)
    real = env.set_remote

    def set_remote(*a):
        write('none')  # edited after the container was admitted
        return real(*a)
    monkeypatch.setattr(env, 'set_remote', set_remote)
    monkeypatch.setattr(env, 'claude_settings', lambda home, profile, remote, mode=None: seen.append(mode))
    monkeypatch.setattr(env, 'start_remote', lambda *a: [])
    env.remote_control(engine.project, engine.state, 'on', ('claude',))
    assert seen[-1] == 'relay'


def test_claude_settings_lose_only_the_proxy_jail_set(jail, tmp_path):
    configure, proxy = jail.profiles.configure_claude, jail.profiles.PROXY
    settings = tmp_path / '.claude/settings.json'

    def env():
        return json.loads(settings.read_text())['env']
    settings.parent.mkdir()
    settings.write_text(json.dumps({'env': {'NO_PROXY': 'localhost,127.0.0.1'}}))  # yours, and the same as Jail's
    assert configure(tmp_path, False, None, False) == [] and env()['NO_PROXY'] == 'localhost,127.0.0.1'
    for _ in range(2):  # Jail's own stay on record
        configure(tmp_path)
        assert env()['HTTPS_PROXY'] == env()['HTTP_PROXY'] == proxy
    assert configure(tmp_path, False, None, False) == []
    assert env()['NO_PROXY'] == 'localhost,127.0.0.1' and env()['DISABLE_AUTOUPDATER'] == '1'
    assert not {'HTTPS_PROXY', 'HTTP_PROXY', jail.profiles.MANAGED_PROXY} & set(env())
    configure(tmp_path)
    data = env() | {'HTTPS_PROXY': 'http://mine.example:1'}  # changed after Jail wrote it
    settings.write_text(json.dumps({'env': data}))
    configure(tmp_path, False, None, False)
    assert env()['HTTPS_PROXY'] == 'http://mine.example:1' and 'HTTP_PROXY' not in env()


def test_a_home_from_before_the_record_keeps_its_proxy_and_the_start_says_so(engine, capsys):
    env = engine.env
    home = env.home_dir(engine.state, 'w')
    (home / '.claude').mkdir(parents=True)
    old = {'HTTPS_PROXY': 'http://agent-proxy:3128', 'HTTP_PROXY': 'http://agent-proxy:3128', 'NO_PROXY': 'localhost,127.0.0.1'}
    (home / '.claude/settings.json').write_text(json.dumps({'env': old}))
    write('none')
    env.ensure(engine.project, engine.state)
    assert 'left HTTPS_PROXY and HTTP_PROXY in' in capsys.readouterr().err
    assert json.loads((home / '.claude/settings.json').read_text())['env'].items() >= old.items()


@pytest.mark.parametrize('mode, relay, kept', [('none', True, True), ('none', False, False), ('relay', True, True),
                                               ('open', True, True), (None, True, True),
                                               ('relay', False, False), (None, False, False)])
def test_no_session_gets_the_proxy_variables_sshd_sets(jail, monkeypatch, tmp_path, mode, relay, kept):
    """relay: what the container's own hosts file has, whatever a start on another engine wrote to the project's file."""
    cs = jail.codex_session
    session = tmp_path / 'session.json'
    session.write_text(json.dumps({'network_mode': mode}))
    hosts = tmp_path / 'hosts'
    hosts.write_text('127.0.0.1 localhost\n' + ('10.89.0.2 agent-proxy\n' if relay else ''))
    paths = {'/run/codex-policy/session.json': session, '/etc/hosts': hosts}
    monkeypatch.setenv('PATH', os.environ['PATH'])
    for key in PROXIES:
        monkeypatch.setenv(key, 'x')
    monkeypatch.setattr(cs, 'Path', lambda p: paths.get(p) or Path(p))
    monkeypatch.setattr(cs, 'common', lambda: SimpleNamespace(provider_env=lambda: {'MINE': '1'}, with_plugins=str))
    monkeypatch.setattr(cs, 'client', lambda: SimpleNamespace(git_env=lambda env: {}))
    seen = []
    monkeypatch.setattr(cs.os, 'execvp', lambda *a: seen.append(set(PROXIES) & set(os.environ)) or sys.exit(0))
    monkeypatch.setenv('MINE', '')
    with pytest.raises(SystemExit):
        cs.enter(['--', 'true'])
    assert seen == [set(PROXIES) if kept else set()]


def test_the_session_variables_dropped_are_the_ones_sshd_sets(jail):
    conf = (ROOT / 'containers/codex-sshd.conf').read_text()
    setenv = next(l for l in conf.splitlines() if l.startswith('SetEnv '))
    sshd = {w.split('=')[0] for w in setenv.split()[1:] if 'proxy' in w.split('=')[0].lower()}
    assert sshd == set(jail.jail_env.PROXY_ENV) == set(PROXIES) == {k for k in jail.jail_env.SESSION_ENV if 'proxy' in k.lower()}


def test_a_project_bound_to_the_broker_is_refused(jail, monkeypatch, project):
    env = jail.jail_env
    monkeypatch.setattr(jail.github_broker, 'check_app', lambda p, app: BINDING)
    monkeypatch.setattr(env, 'launch_gate', lambda *a, **k: pytest.fail('nothing may start'))
    write()
    with pytest.raises(ValueError, match='"none".*GitHub App broker.*jail github off'):
        env.ensure(project, env.DEFAULT_STATE)
    with pytest.raises(ValueError, match='"none".*GitHub App broker'):
        env.start_locked(project, env.DEFAULT_STATE, (), None, 'w', False, True, None, (), None, previous={}, mode='none')


# ---- Commands that need a model -----------------------------------------------------------------------

@pytest.fixture
def opened(jail, monkeypatch, world, project):
    """run() on a container that is already up; what it ran inside, and the sign-ins it tried."""
    env = jail.jail_env
    world.started()
    (env.home_dir(env.DEFAULT_STATE, 'w')).mkdir(parents=True)
    monkeypatch.setattr(env, 'ensure', lambda *a, **k: 'w')
    monkeypatch.setattr(env, 'set_apps', lambda *a: None)
    monkeypatch.setattr(env.sys.stdin, 'isatty', lambda: True, raising=False)
    monkeypatch.setattr(env.subprocess, 'call', lambda *a, **k: pytest.fail('no sign-in without a network'))
    write()


@pytest.mark.parametrize('words, said', [
    (['claude', '-i'], True), (['codex', '-i'], True), (['claude'], True), (['shell', '--apps'], True),
    (['shell'], False), (['exec', '--', 'true'], False)])
def test_starting_what_needs_a_model_says_it_cannot_reach_one(jail, monkeypatch, opened, project, capsys, words, said):
    split = words.index('--') if '--' in words else len(words)
    assert command(jail, monkeypatch, *words[:split], project, *words[split:]) == 0
    assert ('no model can be reached' in capsys.readouterr().err) == said


ASKS = {
    'login': lambda e: e.env.login(e.project, e.state),
    'run': lambda e: e.env.run('claude', e.project, e.state, remote=True),
    'remote': lambda e: e.env.remote_control(e.project, e.state, 'on', ('claude',)),
}


@pytest.mark.parametrize('ask', ASKS)
def test_what_needs_a_model_is_refused_before_the_container_is_replaced(engine, monkeypatch, ask):
    write('relay')
    engine.env.ensure(engine.project, engine.state)
    monkeypatch.setattr(engine.env.subprocess, 'call', lambda *a, **k: pytest.fail('no sign-in without a network'))
    write('none')
    with pytest.raises(ValueError, match='no model can be reached'):
        ASKS[ask](engine)
    assert engine.containers == engine.full() and engine.switch() == () and engine.processes == set()


@pytest.mark.parametrize('ask', ASKS)
def test_a_profile_that_became_none_before_the_start_is_caught_after_it(engine, monkeypatch, ask):
    """The first check saw a relay. The container that was admitted is asked before the switch is saved or anything
    starts in it."""
    env, real = engine.env, engine.env.ensure
    monkeypatch.setattr(env.subprocess, 'call', lambda *a, **k: pytest.fail('no sign-in without a network'))

    def ensure(*args, **kwargs):
        write('none')
        return real(*args, **kwargs)
    write('relay')
    monkeypatch.setattr(env, 'ensure', ensure)
    with pytest.raises(ValueError, match='no model can be reached'):
        ASKS[ask](engine)
    assert engine.containers == {engine.name, engine.bridge} and engine.switch() == () and engine.processes == set()


def test_the_guidance_names_nothing_that_needs_a_network(jail, monkeypatch, opened, project, capsys):
    command(jail, monkeypatch, 'codex', project)
    err = capsys.readouterr().err
    assert 'Open: jail shell   jail exec' in err and 'Nothing left to set up' in err
    for word in ('sign-in', '/login', 'github-login', '--apps'):
        assert word not in err, word


@pytest.mark.parametrize('tool, said', [('claude', True), ('exec', False)])
def test_a_temporary_run_says_so_too_and_keeps_network_none(jail, monkeypatch, project, capsys, tool, said):
    write()
    words = [tool, project, '--temp', *([] if said else ['--', 'true'])]
    assert command(jail, monkeypatch, *words[:3], '--dry-run', *words[3:]) == 0
    assert '--network=none' in json.loads(capsys.readouterr().out)['podman_run']
    monkeypatch.setattr(jail.launcher, 'refuse_legacy_roots', lambda: (_ for _ in ()).throw(ValueError('far enough')))
    with pytest.raises(ValueError, match='far enough'):
        command(jail, monkeypatch, *words)
    assert ('no model can be reached' in capsys.readouterr().err) == said


# ---- Commands that expect a relay ---------------------------------------------------------------------

def test_net_show_of_a_running_container_without_a_network(jail, monkeypatch, world, project, capsys):
    write('relay')  # a later change of the profile says nothing about what runs
    world.started()
    jail.policy.deny(project, 'example.com')
    assert command(jail, monkeypatch, 'net', 'show', '--project', project) == 0
    assert capsys.readouterr().out == (
        '# shared container, profile w, network mode none\nno relay and no route out\n'
        'example.com:443  (denied in runs with a relay)\n')
    command(jail, monkeypatch, 'net', 'show', '--json', '--project', project)
    data = json.loads(capsys.readouterr().out)
    assert data['destinations'] == [] and [(r['relay'], r['mode'], r['refuses_all']) for r in data['relays']] == [
        ('shared container', 'none', False)]


def test_net_show_of_the_next_start(jail, monkeypatch, world, project, capsys):
    write()
    world.started()
    world.up.clear()
    command(jail, monkeypatch, 'net', 'show', '--project', project)
    out = capsys.readouterr().out
    assert 'next start (nothing running), profile w, network mode none\nno relay and no route out' in out and ':443' not in out
    command(jail, monkeypatch, 'net', 'show', '--json', '--project', project)
    assert json.loads(capsys.readouterr().out)['destinations'] == []


def test_net_show_still_shows_a_temporary_relay_beside_it(jail, monkeypatch, world, project, capsys):
    world.started()
    session = jail.paths.data_dir() / 'sessions' / f'{world.name}-temp-1'
    session.mkdir(parents=True)
    jail.policy.publish(session, project)
    world.up.add(f'{world.name}-temp-1-relay')
    command(jail, monkeypatch, 'net', 'show', '--project', project)
    out = capsys.readouterr().out
    assert out.index('network mode none') < out.index(f'one-off {world.name}-temp-1') and 'github.com:443' in out


@pytest.mark.parametrize('action, words', [('allow', []), ('deny', []), ('deny', ['--remove'])])
def test_rules_are_saved_and_the_command_says_what_reads_them(jail, monkeypatch, world, project, capsys, action, words):
    write()
    world.started()
    assert command(jail, monkeypatch, 'net', action, 'example.com', '--project', project, *words) == 0
    err = capsys.readouterr().err
    assert 'no relay from its next start on; only temporary runs' in err and 'refuses all traffic' not in err
    assert not (world.folder / 'policy.json').exists()
    write('relay')
    assert command(jail, monkeypatch, 'net', action, 'example.com', '--project', project, *words) == 0
    assert 'no relay' not in capsys.readouterr().err


@pytest.mark.parametrize('mode', ['none', 'relay'])
def test_net_blocked_and_log_say_why_there_is_nothing(jail, monkeypatch, world, project, capsys, mode):
    write()
    world.started(mode)
    for action in ('blocked', 'log'):
        assert command(jail, monkeypatch, 'net', action, '--project', project) == 0
    err = capsys.readouterr().err
    assert 'nothing blocked recently' in err and 'no logged connections' in err
    assert ('has nothing that records' in err) == (mode == 'none')


@pytest.mark.parametrize('mode', ['none', 'relay'])
def test_status_names_the_mode(jail, monkeypatch, world, project, capsys, mode):
    write()
    world.started(mode)
    other = {'none': 'relay', 'relay': 'none'}[mode]
    world.started(other)  # on another engine, with this project's shared state
    world.modes[world.name] = mode
    command(jail, monkeypatch, 'status', project)
    assert ('no model can be reached' in capsys.readouterr().out) == (mode == 'none')
    command(jail, monkeypatch, 'status', '--json', project)
    assert json.loads(capsys.readouterr().out)['network_mode'] == mode
    real = jail.jail_env.inspect  # exited, and not removed
    monkeypatch.setattr(jail.jail_env, 'inspect', lambda n: {**(real(n) or {}), 'State': {'Running': False}})
    command(jail, monkeypatch, 'status', project)
    assert 'no model' not in capsys.readouterr().out


def test_status_and_net_show_name_a_switched_mode(jail, monkeypatch, world, project, capsys):
    """jail net mode changes the compiled policy only: the label and the start record keep the started mode."""
    write('relay')
    world.started('relay')
    world.up.add(world.relay)
    command(jail, monkeypatch, 'status', project)
    assert 'switched' not in capsys.readouterr().out
    jail.policy.publish(world.folder, project, profile='w', mode='open')
    command(jail, monkeypatch, 'status', project)
    assert 'network        open (started relay; switched)' in capsys.readouterr().out
    command(jail, monkeypatch, 'status', '--json', project)
    data = json.loads(capsys.readouterr().out)
    assert (data['network_mode'], data['network_mode_live']) == ('relay', 'open')
    command(jail, monkeypatch, 'net', 'show', '--project', project)
    assert capsys.readouterr().out.startswith(
        '# shared container, profile w, network mode open (started in relay; next start uses relay)\nany public hostname:443')
    command(jail, monkeypatch, 'net', 'show', '--json', '--project', project)
    shown = json.loads(capsys.readouterr().out)['relays'][0]
    assert (shown['mode'], shown['started'], shown['next_start']) == ('open', 'relay', 'relay')
    jail.policy.publish(world.folder, project, profile='w', mode='relay')
    command(jail, monkeypatch, 'net', 'show', '--json', '--project', project)
    assert 'started' not in json.loads(capsys.readouterr().out)['relays'][0]


def test_status_does_not_report_a_switch_without_a_mode_label(jail, monkeypatch, world, project, capsys):
    write('relay')
    world.started('relay')
    del world.modes[world.name]
    world.up.add(world.relay)
    command(jail, monkeypatch, 'status', project)
    assert 'switched' not in capsys.readouterr().out
    command(jail, monkeypatch, 'status', '--json', project)
    data = json.loads(capsys.readouterr().out)
    assert (data['network_mode'], data['network_mode_live']) == (None, 'relay')


def test_doctor_expects_no_relay(jail, world, monkeypatch):
    write()
    world.started()
    ok = ('ok', '1 running without a relay (network_mode = "none")')
    assert jail.doctor.relays() == ok
    world.started('relay')
    world.modes[world.name] = 'none'  # what this engine's container says, whatever another engine's start saved
    assert jail.doctor.relays() == ok
    world.started()
    for left in (world.relay, world.broker):
        world.up.add(left)
        status, detail = jail.doctor.relays()
        assert status == 'fail' and left in detail
        world.up.discard(left)
    world.started('relay')
    assert jail.doctor.relays()[0] == 'fail'
    world.up.add(world.relay)
    (world.folder.parent / 'policy/session.json').write_text('{"network_mode": "none"}')
    assert jail.doctor.relays() == ('ok', '1 running, each with its relay and a readable policy')


def test_a_reused_container_gets_no_policy(jail, world, monkeypatch, project):
    env = jail.jail_env
    write()
    world.started('relay')  # leaves a policy
    monkeypatch.setattr(env, 'claude_settings', lambda *a: None)
    env.reconcile(project, env.DEFAULT_STATE, (), 'w', 'none')
    assert not (world.folder / 'policy.json').exists() and (world.folder / 'project').is_file()


def test_a_strict_profile_without_a_network_stays_strict(jail, world, project):
    """It mounts the managed files; without a policy to read, its relay state is the one it started with."""
    env = jail.jail_env
    write(extra='network_strict = true\n')
    world.started(network_strict=True)
    assert env.started_mode(project, env.DEFAULT_STATE) == ('none', True)
    assert env.relay_strict(project, env.DEFAULT_STATE, True) is True
    assert env.relay_strict(project, env.DEFAULT_STATE, False) is False


# ---- Rollback -----------------------------------------------------------------------------------------

def test_rollback_leaves_a_container_without_a_network_alone(jail, world):
    world.started()
    assert jail.network.rollback_folders() == []
    jail.network.stop_for_rollback(lambda name: pytest.fail('nothing to stop'))
    assert world.up == {world.name}


@pytest.mark.parametrize('engine', ['linux-box', ''])
@pytest.mark.parametrize('policy', [False, True])
def test_rollback_still_knows_a_relay_on_another_engine(jail, world, monkeypatch, engine, policy):
    """The policy that relay read is gone (or is back, when its own engine started it again), and the record of where it
    may run stays. The container without a relay here keeps running, whether rollback refuses or goes ahead."""
    here = {'engine': engine}
    for lookup in ('engine_id', 'pin_engine'):
        monkeypatch.setattr(jail.policy, lookup, lambda e: (here['engine'], here['engine'] or None))
    world.started('relay')
    jail.policy.note_engine(world.folder, None)
    world.started()
    if policy:
        jail.policy.publish(world.folder, Path((world.folder / 'project').read_text().strip()))
    here['engine'] = 'mac'
    for _ in range(2):
        with pytest.raises(ValueError, match='may still run there'):
            jail.network.stop_for_rollback(lambda name: None)
        assert world.up == {world.name} and jail.network.rollback_folders() == [world.folder]
    if engine:
        here['engine'] = engine
        jail.policy.forget_engine(world.folder, None, (engine, engine))
        here['engine'] = 'mac'
        jail.network.stop_for_rollback(lambda name: None)
        assert world.up == {world.name} and jail.network.rollback_folders() == []


def test_rollback_settles_this_engines_own_leftover_record_without_a_stop(jail, world, monkeypatch):
    for lookup in ('engine_id', 'pin_engine'):
        monkeypatch.setattr(jail.policy, lookup, lambda e: ('mac', 'mac'))
    world.started()
    jail.policy.note_engine(world.folder, None)
    assert jail.network.rollback_folders() == [world.folder]
    jail.network.stop_for_rollback(lambda name: None)
    assert world.up == {world.name} and jail.network.rollback_folders() == []


def test_rollback_still_stops_a_relay_that_runs_beside_one(jail, world, monkeypatch):
    world.started()
    jail.policy.publish(world.folder, Path((world.folder / 'project').read_text().strip()))
    world.up.add(world.relay)
    stopped = []
    monkeypatch.setattr(jail.jail_env, 'stop', lambda *a, **k: stopped.append(a) or world.up.clear())
    jail.network.stop_for_rollback(lambda name: None)
    assert stopped and not world.up

"""Read profile settings and project allow_hosts from config.toml."""
import importlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    names = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy',
             'github_broker')
    saved = {n: sys.modules.pop(n) for n in names if n in sys.modules}
    yield type('Jail', (), {n: importlib.import_module(n) for n in
                            ('config', 'launcher', 'jail_env', 'network', 'policy', 'github_broker')})
    for n in names:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def write(text):
    path = Path.home() / '.config/jail/config.toml'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def hosts(compiled):
    return {d['host'] for d in compiled['destinations']}


# ---- network ----------------------------------------------------------------------------------------

def test_default_expands_and_extra_presets_add(jail):
    default, table = jail.policy.presets()
    assert jail.policy.preset_names(None) == default
    assert jail.policy.preset_names(['default', 'github-extended']) == [*default, 'github-extended']
    assert jail.policy.preset_names(['github', 'github']) == ['github']
    with pytest.raises(ValueError, match="unknown network preset 'nope'"):
        jail.policy.preset_names(['nope'])


@pytest.mark.parametrize('value, message', [
    ('"github"', 'must be a list'), ('[]', 'must be a list'), ('[1]', 'must be a list'),
    ('["github", "nope"]', "unknown network preset 'nope'"),
])
def test_bad_network_settings_are_errors(jail, value, message):
    write(f'version = 1\n[profiles.w]\nnetwork = {value}\n')
    with pytest.raises(ValueError, match=message):
        jail.config.load()


def test_a_narrow_profile_compiles_only_its_presets(jail, project):
    write('version = 1\n[profiles.w]\nnetwork = ["github"]\n')
    compiled = jail.policy.compile(project, profile='w')
    _, table = jail.policy.presets()
    assert hosts(compiled) == {d['host'] for d in table['github']['destinations']}
    assert hosts(jail.policy.compile(project, profile='other')) > hosts(compiled)


@pytest.mark.parametrize('value', ['"api.example.com"', '["*.example.com"]', '["127.0.0.1"]'])
def test_profile_allow_hosts_validates_exact_destinations(jail, value):
    write(f'version = 1\n[profiles.w]\nallow_hosts = {value}\n')
    with pytest.raises(ValueError, match=r'\[profiles.w\] allow_hosts'):
        jail.config.load()


def test_net_show_includes_profile_hosts_before_start(jail, project, monkeypatch):
    write('version = 1\n[defaults]\nprofile = "w"\n[profiles.w]\nallow_hosts = ["api.example.com"]\n')
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda project: [])
    monkeypatch.setattr(jail.network, 'require_current_shared_relay', lambda project: None)
    monkeypatch.setattr(jail.jail_env, 'inspect', lambda name: None)
    assert any(row['host'] == 'api.example.com' for row in jail.network.views(project)[0][2])


def test_jail_net_changes_recompile_each_relay_for_its_profile(jail, project, tmp_path, monkeypatch):
    """Each running relay records the profile it serves inside its policy; jail net allow recompiles it with
    that profile's current network settings."""
    write('version = 1\n[profiles.w]\nnetwork = ["github"]\nallow_hosts = ["provider.example.com:8443"]\n')
    shared, other = tmp_path / 'relay', tmp_path / 'session'
    for d, profile in ((shared, 'w'), (other, None)):
        d.mkdir()
        jail.policy.publish(d, project, profile=profile)
    assert jail.policy.read_compiled(shared)['profile'] == 'w' and 'profile' not in jail.policy.read_compiled(other)
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p, **k: [shared, other])
    jail.policy.allow(project, 'api.example.com')
    jail.network.refresh_policy(project)
    _, table = jail.policy.presets()
    github = {d['host'] for d in table['github']['destinations']}
    routes = {(d['host'], d['port']) for d in jail.policy.read_compiled(shared)['destinations']}
    assert routes == {(host, 443) for host in github | {'api.example.com'}} | {('provider.example.com', 8443)}
    legacy_hosts = hosts(jail.policy.read_compiled(other))
    assert legacy_hosts > github and 'provider.example.com' not in legacy_hosts

    jail.policy.deny(project, 'provider.example.com:8443')
    jail.network.refresh_policy(project)
    assert hosts(jail.policy.read_compiled(shared)) == github | {'api.example.com'}


def test_jail_net_finishes_when_the_home_folder_is_reached_through_a_symlink(jail, project, tmp_path, monkeypatch, fake_engine):
    """With a symlinked home (Fedora Atomic's /home -> /var/home), the state root has two spellings; jail net used to
    take its lock twice and wait on itself."""
    import threading
    env = jail.jail_env
    real = Path.home().resolve()
    link = tmp_path / 'home-link'; link.symlink_to(real)
    monkeypatch.setattr(env, 'DEFAULT_STATE', link / '.local/share/jail/env-projects')
    relay = env.publish_policy(project, env.DEFAULT_STATE)
    jail.policy.allow(project, 'api.example.com')
    worker = threading.Thread(target=jail.network.refresh_policy, args=(project,), daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive(), 'jail net waited on its own lock'
    assert 'api.example.com' in hosts(jail.policy.read_compiled(relay))
    running = {'State': {'Running': True}, 'Mounts': [{'Source': str(relay.resolve()), 'Destination': '/run/relay-policy'}]}
    monkeypatch.setattr(env, 'inspect', lambda name: running if name == env.names(project)[2] else None)
    assert [kind for kind, *_ in jail.network.views(project)] == ['shared container']


@pytest.mark.parametrize('damage', ['garbage', 'array', 'empty object', 'bad rows', 'schema', 'mode', 'no denies', 'symlink', 'folder'])
def test_a_damaged_relay_policy_is_an_error_not_a_wider_policy(jail, project, tmp_path, monkeypatch, damage):
    relay = tmp_path / 'relay'
    relay.mkdir()
    path = relay / 'policy.json'
    if damage == 'garbage':
        path.write_text('{')
    elif damage == 'array':
        path.write_text('[]')
    elif damage == 'empty object':
        path.write_text('{}')
    elif damage == 'bad rows':
        path.write_text(json.dumps({'schema': 2, 'project': str(project), 'destinations': [{'host': 'x'}]}))
    elif damage == 'schema':
        path.write_text(json.dumps({**jail.policy.compile(project), 'schema': 5}))
    elif damage == 'mode':
        path.write_text(json.dumps({**jail.policy.compile(project), 'mode': 'unrestricted'}))
    elif damage == 'no denies':
        compiled = jail.policy.compile(project)
        del compiled['denies']
        path.write_text(json.dumps(compiled))
    elif damage == 'symlink':
        (tmp_path / 'elsewhere.json').write_text('{}')
        path.symlink_to(tmp_path / 'elsewhere.json')
    else:
        path.mkdir()
    before = path.read_text() if path.is_file() and not path.is_symlink() else None
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p, **k: [relay])
    with pytest.raises(ValueError):
        jail.network.refresh_policy(project)
    if before is not None:
        assert path.read_text() == before


def test_refresh_waits_for_the_projects_start_lock(jail, project, monkeypatch):
    """A start for another profile holds this lock while it publishes; a refresh can't interleave with it."""
    import fcntl
    import threading
    env = jail.jail_env
    env.DEFAULT_STATE.mkdir(parents=True, exist_ok=True)
    done = []
    ready = threading.Event()
    real_flock = fcntl.flock

    def probe_flock(file, flags):
        if threading.current_thread() is not threading.main_thread() and flags == fcntl.LOCK_EX:
            try:
                return real_flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                ready.set()
        return real_flock(file, flags)

    monkeypatch.setattr(fcntl, 'flock', probe_flock)
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p, **k: done.append('refreshed') or [])

    def refresh():
        try:
            jail.network.refresh_policy(project)
        finally:
            ready.set()

    with env.project_lock(project):  # what a start holds
        worker = threading.Thread(target=refresh)
        worker.start()
        assert ready.wait(5)
        assert not done
    worker.join(5)
    assert done == ['refreshed']


def test_one_off_relays_use_the_profiles_network_settings(jail, monkeypatch, project):
    write(f'version = 1\n[profiles.w]\nnetwork = ["github"]\nallow_hosts = ["provider.example.com"]\n[projects.{json.dumps(str(project))}]\nprofile = "w"\n')
    launcher = jail.launcher
    published = []
    real = jail.policy.publish
    monkeypatch.setattr(jail.policy, 'publish', lambda d, p, extra=(), profile=None, **k: published.append(
        real(d, p, extra, profile, **k) or jail.policy.read_compiled(d)))
    for name in ('engine', 'ensure_image', 'stop_relay'):
        monkeypatch.setattr(launcher, name, lambda *a, **k: None)
    monkeypatch.setattr(importlib.import_module('podman'), 'default_route', lambda run: ())
    monkeypatch.setattr(launcher, 'limits', lambda: {'memory': 1 << 30, 'pids': 100})
    def docker(*a, **k):
        out = ''
        if a[0] == 'inspect':  # the relay's address on its own session network
            net = a[1].removesuffix('-relay') + '-net'
            out = json.dumps([{'NetworkSettings': {'Networks': {net: {'IPAddress': '10.0.0.2'}}}}])
        if a[:2] == ('network', 'inspect'):  # the session network's subnet, for the agent's pinned address
            out = json.dumps([{'subnets': [{'subnet': '10.0.0.0/24'}]}])
        return type('R', (), {'stdout': out, 'returncode': 0})()
    monkeypatch.setattr(launcher, 'docker', docker)

    class Started(Exception):
        pass

    def start(*a, **k):
        raise Started  # the container would start here; everything before it, relay included, has run
    monkeypatch.setattr(launcher.subprocess, 'Popen', start)
    monkeypatch.setattr(launcher.subprocess, 'run', lambda *a, **k: None)
    monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(project), '--temp'])
    with pytest.raises(Started):
        launcher.main()
    assert published and published[0]['profile'] == 'w' and published[0]['presets'] == ['github']
    assert 'provider.example.com' in hosts(published[0])


# ---- github_app ------------------------------------------------------------------------------------

def key(tmp_path, name='app'):
    pem = tmp_path / f'{name}.pem'
    pem.write_text(f'-----BEGIN RSA PRIVATE KEY-----\n{name}\n-----END RSA PRIVATE KEY-----\n')  # distinct per App
    return pem


def test_named_apps_live_beside_the_default_which_stays_where_it_was(jail, tmp_path):
    broker = jail.github_broker
    broker.configure(1, 2, key(tmp_path))
    broker.configure(3, 4, key(tmp_path, 'work'), 'work')
    assert (broker.state_dir() / 'app.json').is_file()
    assert broker.app_settings('work') == {'app_id': 3, 'installation_id': 4}
    assert broker.app_settings() == {'app_id': 1, 'installation_id': 2}
    with pytest.raises(ValueError, match="No GitHub App 'other' configured.*--app other"):
        broker.app_settings('other')
    with pytest.raises(ValueError, match='not a GitHub App name'):
        broker.app_dir('../x')


def binding(app=None):
    data = {'app_id': 3, 'installation_id': 4, 'project': '/p', 'repositories': ['o/r'], 'repository_ids': [7],
            'permissions': {'contents': 'write'}, 'assignee': None}
    return {**data, **({'app': app} if app else {})}


@pytest.mark.parametrize('bound, app, ok', [
    (None, 'default', True),     # bindings from before named Apps use the single App
    ('work', 'work', True),
    ('work', 'default', False),  # never minted with a different identity than the binding's
    (None, 'work', False),
])
def test_the_broker_only_stages_the_app_the_binding_was_made_with(jail, tmp_path, project, bound, app, ok):
    broker = jail.github_broker
    broker.configure(1, 2, key(tmp_path))
    broker.configure(3, 4, key(tmp_path, 'work'), 'work')
    path = broker.binding_path(project)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(binding(bound)))
    state = tmp_path / 'state'
    if ok:
        staged = broker.broker_dir(project, state, app)
        assert (staged / 'app.pem').read_bytes() == (broker.app_dir(app) / 'app.pem').read_bytes()
        assert (b'work' in (staged / 'app.pem').read_bytes()) == (app == 'work')
    else:
        with pytest.raises(ValueError, match='is bound to GitHub App'):
            broker.broker_dir(project, state, app)


def test_bad_github_app_settings_are_errors(jail):
    write('version = 1\n[profiles.w]\ngithub_app = "../x"\n')
    with pytest.raises(ValueError, match='github_app must be the name'):
        jail.config.load()


def test_bind_uses_the_projects_profiles_app_unless_told_otherwise(jail, monkeypatch, project):
    write(f'version = 1\n[profiles.w]\ngithub_app = "work"\n[projects.{json.dumps(str(project))}]\nprofile = "w"\n')
    seen = []
    monkeypatch.setattr(jail.github_broker, 'bind', lambda *a, **k: seen.append(k['app']) or {
        'repositories': ['o/r'], 'permissions': {'contents': 'write'}})
    for extra, expected in (([], 'work'), (['--app', 'other'], 'other')):
        monkeypatch.setattr(sys, 'argv', ['jail', 'github', 'bind', '--repo', 'o/r', '--project', str(project), *extra])
        assert jail.launcher.main() == 0
        assert seen[-1] == expected


def test_a_running_shared_container_picks_up_profile_changes(jail, tmp_path, monkeypatch, project, mounted_home):
    """Reuse: privacy, relay rules and the App check all follow config.toml without a restart."""
    env = jail.jail_env
    state = tmp_path / 'share/jail/env-projects'
    relay = state / env.names(project)[0] / 'relay'
    relay.mkdir(parents=True)
    (state.parent / 'homes/w/.claude').mkdir(parents=True)
    jail.policy.publish(relay, project, profile='w')
    monkeypatch.setattr(env, 'saved', lambda p, s: ((), None, 'w'))
    info = mounted_home(env, project, state, 'w', binding('work'))
    monkeypatch.setattr(env, 'inspect', lambda name: info)
    monkeypatch.setattr(env, 'broker_engine', lambda run: ('test-engine', None))
    monkeypatch.setattr(env, 'engine', lambda: None)
    monkeypatch.setattr(env, 'up_to_date', lambda info: True)
    monkeypatch.setattr(env, 'stopped', lambda name: False)
    monkeypatch.setattr(env, 'start', lambda *a, **k: pytest.fail('should reuse the running container'))
    write('version = 1\n[profiles.w]\nnetwork = ["github"]\nallow_hosts = ["provider.example.com"]\ngithub_app = "work"\n')
    jail.github_broker.binding_path(project).parent.mkdir(parents=True, exist_ok=True)
    jail.github_broker.binding_path(project).write_text(json.dumps(binding('default')))
    with pytest.raises(ValueError, match="bound to GitHub App 'default'"):
        env.ensure(project, state)
    jail.github_broker.binding_path(project).write_text(json.dumps(binding('work')))
    assert env.ensure(project, state) == 'w'
    compiled = jail.policy.read_compiled(relay)
    assert compiled['presets'] == ['github']
    assert 'provider.example.com' in hosts(compiled)


def test_allow_hosts_with_a_port_reach_a_real_start(jail):
    assert jail.jail_env.destinations(('claude',), ('x.example.com:8443',))['destinations'][-1] == {
        'host': 'x.example.com', 'port': 8443, 'private': False}
    with pytest.raises(ValueError, match='lowercase'):
        jail.jail_env.destinations(('claude',), ('X.example.com',))


def test_net_show_follows_the_profile(jail, monkeypatch, project, capsys):
    write(f'version = 1\n[profiles.w]\nnetwork = ["github"]\n[projects.{json.dumps(str(project))}]\nprofile = "w"\n'
          'allow_hosts = ["api.example.com"]\n')
    monkeypatch.setattr(jail.jail_env, 'inspect', lambda name: None)
    monkeypatch.setattr(jail.network, 'require_current_shared_relay', lambda p: None)
    monkeypatch.setattr(sys, 'argv', ['jail', 'net', 'show', '--project', str(project), '--json'])
    assert jail.launcher.main() == 0
    data = json.loads(capsys.readouterr().out)
    _, table = jail.policy.presets()
    assert {d['host'] for d in data['destinations']} == {d['host'] for d in table['github']['destinations']} | {'api.example.com'}
    assert data['relays'][0]['profile'] == 'w' and data['relays'][0]['relay'].startswith('next start')


# ---- [projects] allow_hosts ---------------------------------------------------------------------------

@pytest.fixture
def ensure(jail, tmp_path, monkeypatch):
    env = jail.jail_env
    state = tmp_path / 'share/jail/env-projects'
    state.mkdir(parents=True)
    started = []
    monkeypatch.setattr(env, 'inspect', lambda name: None)
    monkeypatch.setattr(env, 'ensure_engine', lambda: None)
    monkeypatch.setattr(env, 'docker', lambda *a, **k: type('R', (), {'returncode': 0})())
    monkeypatch.setattr(env, 'start', lambda project, state, *wanted, **k: started.append(wanted))

    def call(project, before, **kw):
        monkeypatch.setattr(env, 'saved', lambda p, s: before)
        env.ensure(project, state, **kw)
        return started[-1][0]
    return call


def test_allow_hosts_come_from_the_flag_then_config_then_the_last_start(ensure, project):
    before = (('old.example.com',), None, 'default')
    assert ensure(project, before) == ('old.example.com',)  # no config: as before
    write(f'version = 1\n[projects.{json.dumps(str(project))}]\nallow_hosts = ["api.example.com", "x.example.com:8443"]\n')
    assert ensure(project, before) == ('api.example.com', 'x.example.com:8443')
    assert ensure(project, before, allow_hosts=['flag.example.com']) == ('flag.example.com',)
    write(f'version = 1\n[projects.{json.dumps(str(project))}]\nallow_hosts = []\n')
    assert ensure(project, before) == ()  # an empty list in config.toml clears them


@pytest.mark.parametrize('value, message', [('"a.example.com"', 'must be a list'), ('["*.example.com"]', 'wildcards'),
                                            ('["1.2.3.4"]', 'IP addresses')])
def test_bad_allow_hosts_are_errors(jail, value, message):
    write(f'version = 1\n[projects."/p"]\nallow_hosts = {value}\n')
    with pytest.raises(ValueError, match=message):
        jail.config.load()


def running_relays(monkeypatch, env, running):
    monkeypatch.setattr(env, 'inspect', lambda name: {'State': {'Running': name in running}})


def test_net_show_ignores_stopped_containers_and_expired_grants(jail, monkeypatch, project, tmp_path, fake_engine):
    env = jail.jail_env
    relay = tmp_path / 'relay'
    relay.mkdir()
    jail.policy.publish(relay, project, profile='w')
    compiled = json.loads((relay / 'policy.json').read_text())
    compiled['destinations'] += [{'host': 'gone.example.com', 'port': 443, 'private': False, 'expires': 1}]
    (relay / 'policy.json').write_text(json.dumps(compiled))
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p, **k: [relay])
    running_relays(monkeypatch, env, {env.names(project)[2]})
    rows = jail.network.views(project)
    assert rows[0][0] == 'shared container' and 'gone.example.com' not in {d['host'] for d in rows[0][2]}
    running_relays(monkeypatch, env, set())
    assert jail.network.views(project)[0][0].startswith('next start')

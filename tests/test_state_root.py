"""Jail keeps its state in one folder. A custom state root an earlier version used stays protected, and stops
every start, until it's retired."""
import hashlib
import importlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
NAMES = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy',
         'doctor', 'validate')


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    saved = {n: sys.modules.pop(n) for n in NAMES if n in sys.modules}
    yield type('Jail', (), {n: importlib.import_module(n) for n in ('cli', 'launcher', 'jail_env', 'paths', 'doctor')})
    for n in NAMES:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / 'work/project'
    folder.mkdir(parents=True)
    return folder.resolve()


def listed(jail, *roots):
    """The list an earlier version wrote; it always named the default root too."""
    f = jail.paths.roots_file()
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps([str(jail.jail_env.DEFAULT_STATE), *map(str, roots)]))
    return f


def tree(folder):
    return sorted(str(p) for p in folder.rglob('*'))


# ---- --state-dir ------------------------------------------------------------------------------------

COMMANDS = ['start', 'stop', 'status', 'connect', 'login', 'apps', 'off', 'shell', 'cli', 'remote-on', 'remote-off',
            'build']


@pytest.mark.parametrize('command', COMMANDS)
@pytest.mark.parametrize('kind', ['missing', 'existing', 'symlink to the default', 'empty'])
def test_any_other_state_root_is_refused_before_anything_is_read_or_made(jail, project, tmp_path, monkeypatch, command, kind):
    other = tmp_path / 'other/state'
    if kind == 'existing':
        other.mkdir(parents=True)
    elif kind == 'symlink to the default':
        jail.jail_env.DEFAULT_STATE.mkdir(parents=True)
        other.parent.mkdir()
        other.symlink_to(jail.jail_env.DEFAULT_STATE)
    for name in ('docker', 'engine', 'ensure_engine', 'saved', 'checked_workspace', 'run'):
        monkeypatch.setattr(jail.jail_env, name, lambda *a, **k: pytest.fail('nothing may be read or started'))
    given = '' if kind == 'empty' else str(other)
    before = tree(tmp_path), tree(Path.home())
    with pytest.raises(ValueError, match='not supported|must not be a symlink'):
        jail.jail_env.main([command, '--project', str(project), '--state-dir', given])
    if command == 'connect':
        with pytest.raises(ValueError, match='not supported|must not be a symlink'):
            jail.cli.connect(type('A', (), {'project': str(project), 'state_dir': given})())
    assert (tree(tmp_path), tree(Path.home())) == before


@pytest.mark.parametrize('spelling', ['plain', 'dots', 'symlinked home', 'omitted'])
def test_the_default_root_works_through_both_entry_points(jail, project, tmp_path, monkeypatch, spelling):
    env, default = jail.jail_env, jail.jail_env.DEFAULT_STATE
    default.mkdir(parents=True)
    (tmp_path / 'link').symlink_to(Path.home())
    given = {'plain': str(default), 'dots': f'{default.parent}/../jail/env-projects', 'omitted': None,
             'symlinked home': str(tmp_path / 'link/.local/share/jail/env-projects')}[spelling]
    seen = []
    monkeypatch.setattr(env, 'connect', lambda p, s: seen.append((p, s)) or 0)
    words = ['--state-dir', given] if given else []
    assert env.main(['connect', '--project', str(project), *words]) == 0
    assert jail.cli.connect(type('A', (), {'project': str(project), 'state_dir': given})()) == 0
    assert seen == [(project, default.resolve())] * 2


def test_a_saved_desktop_entry_and_codex_login_still_name_the_default_root(jail, project, monkeypatch):
    env = jail.jail_env
    words = shlex.split(env.proxy_command(project, env.DEFAULT_STATE))
    args = words[words.index('connect'):]
    assert args == ['connect', '--project', str(project), '--state-dir', str(env.DEFAULT_STATE)]
    seen = []
    monkeypatch.setattr(env, 'connect', lambda p, s: seen.append(s) or 0)
    assert env.main(args) == 0
    monkeypatch.setattr(env, 'login', lambda p, s, *a, **k: seen.append(s) or 0)
    assert env.main(['login', '--project', str(project), '--state-dir', str(env.DEFAULT_STATE)]) == 0
    assert jail.cli.login(project, None) == 0
    assert all(jail.paths.same_folder(s, env.DEFAULT_STATE) for s in seen) and len(seen) == 3


@pytest.mark.parametrize('command', ['start', 'apps', 'shell', 'cli', 'login', 'remote-on'])
def test_shared_cli_refuses_project_replaced_after_the_initial_scan(jail, project, monkeypatch, command):
    env = jail.jail_env
    checked_workspace = env.checked_workspace

    def replace_after_scan(path):
        scanned, identity = checked_workspace(path)
        scanned.rename(scanned.with_name('old-project'))
        scanned.mkdir()
        return scanned, identity

    monkeypatch.setattr(env, 'checked_workspace', replace_after_scan)
    monkeypatch.setattr(env, 'docker', lambda *a, **k: pytest.fail('Podman was called for a changed project'))
    with pytest.raises(ValueError, match='was replaced after Jail checked it'):
        env.main([command, '--project', str(project)])


# ---- Roots an earlier version used ------------------------------------------------------------------

def test_nothing_writes_the_list_and_the_default_alone_is_no_legacy_root(jail, project, monkeypatch):
    env = jail.jail_env
    monkeypatch.setattr(env, 'run', lambda *a, **k: 0)
    env.main(['start', '--project', str(project)])
    assert not jail.paths.roots_file().exists()
    f = listed(jail, str(Path.home() / '.local/share/jail/../jail/env-projects'))
    before = f.read_text()
    env.main(['start', '--project', str(project)])
    assert f.read_text() == before and jail.paths.legacy_roots() == []


@pytest.mark.parametrize('left', ['root', 'homes', 'remote', 'broken symlink'])
def test_a_root_is_legacy_until_it_and_what_is_beside_it_are_gone(jail, tmp_path, left):
    root = tmp_path / 'ext/state'
    kept = {'root': root, 'homes': root.parent / 'homes', 'remote': root.parent / 'remote', 'broken symlink': root}[left]
    kept.parent.mkdir(parents=True)
    if left == 'broken symlink':
        kept.symlink_to(tmp_path / 'gone')
    else:
        kept.mkdir()
    listed(jail, root)
    assert jail.paths.legacy_roots() == [root]
    with pytest.raises(ValueError, match='jail doctor'):
        jail.paths.refuse_legacy_roots()
    kept.unlink() if kept.is_symlink() else kept.rmdir()
    assert jail.paths.legacy_roots() == []
    jail.paths.refuse_legacy_roots()


def test_a_root_in_jails_own_folder_shares_its_homes(jail):
    """Jail's own homes/ doesn't make a deleted root beside the default one count."""
    (jail.paths.data_dir() / 'homes').mkdir(parents=True)
    root = jail.paths.data_dir() / 'second'
    listed(jail, root)
    assert jail.paths.legacy_roots() == []
    root.mkdir()
    assert jail.paths.legacy_roots() == [root]


@pytest.mark.parametrize('content', ['{', '{}', '[1]', '[""]', '["relative"]', 'symlink', 'folder'])
def test_a_damaged_list_fails_closed(jail, project, tmp_path, content):
    f = jail.paths.roots_file()
    f.parent.mkdir(parents=True)
    if content == 'symlink':
        f.symlink_to(tmp_path / 'nowhere')
    elif content == 'folder':
        f.mkdir()
    else:
        f.write_text(content)
    with pytest.raises(ValueError):
        jail.paths.refuse_legacy_roots()
    with pytest.raises(ValueError):
        jail.paths.workspace(project)


def test_a_legacy_root_and_what_is_beside_it_stay_protected(jail, tmp_path):
    """The homes hold sign-ins."""
    root = tmp_path / 'ext/state'
    for folder in (root, root.parent / 'homes/work/.claude', root.parent / 'remote', tmp_path / 'ext/other'):
        folder.mkdir(parents=True)
    listed(jail, root)
    (root / 'key.pem').write_text('x')
    for bad in (root, root.parent, root.parent / 'homes', root.parent / 'homes/work', root.parent / 'remote'):
        with pytest.raises(ValueError, match='host-only state'):
            jail.paths.workspace(bad)
    with pytest.raises(ValueError, match='host-only state'):
        jail.launcher.plan('claude', tmp_path / 'ext/other', inputs=[root / 'key.pem'])
    assert jail.paths.workspace(tmp_path / 'ext/other') == (tmp_path / 'ext/other').resolve()
    with pytest.raises(ValueError, match='overlaps the state root'):
        listed(jail, root.parent / 'homes/default/private')
        (root.parent / 'homes/default/private').mkdir(parents=True)
        jail.jail_env.home_dir(tmp_path / 'ext/state2', 'default')


def test_a_legacy_root_stops_the_shared_container_before_anything_changes(jail, project, tmp_path, monkeypatch):
    env = jail.jail_env
    root = tmp_path / 'ext/state'
    (root.parent / 'homes').mkdir(parents=True)  # the root itself is gone
    listed(jail, root)
    monkeypatch.setattr(env, 'saved', lambda p, s: ((), None, 'default'))
    monkeypatch.setattr(env, 'inspect', lambda name: {'State': {'Running': True}})
    monkeypatch.setattr(env, 'up_to_date', lambda info: False)
    for name in ('ensure_engine', 'stop', 'start', 'docker'):
        monkeypatch.setattr(env, name, lambda *a, **k: pytest.fail('nothing may stop or start'))
    with pytest.raises(ValueError, match='jail doctor'):
        env.ensure(project, env.DEFAULT_STATE)


def test_a_legacy_root_still_lets_you_use_and_stop_what_runs(jail, project, tmp_path, monkeypatch, mounted_home):
    env = jail.jail_env
    (tmp_path / 'ext/state').mkdir(parents=True)
    env.DEFAULT_STATE.mkdir(parents=True)
    listed(jail, tmp_path / 'ext/state')
    monkeypatch.setattr(env, 'saved', lambda p, s: ((), None, 'default'))
    info = mounted_home(env, project, env.DEFAULT_STATE)
    monkeypatch.setattr(env, 'inspect', lambda name: info)
    monkeypatch.setattr(env, 'up_to_date', lambda info: True)
    monkeypatch.setattr(env, 'stopped', lambda name: False)
    monkeypatch.setattr(env, 'reconcile', lambda *a: None)
    assert env.ensure(project, env.DEFAULT_STATE) == 'default'
    calls = []
    monkeypatch.setattr(env, 'stop', lambda *a, **k: calls.append('stop'))
    assert env.main(['stop', '--project', str(project)]) == 0 and calls == ['stop']


def test_a_legacy_root_stops_a_one_off_run(jail, project, tmp_path, monkeypatch):
    (tmp_path / 'ext/state').mkdir(parents=True)
    listed(jail, tmp_path / 'ext/state')
    for name in ('engine', 'ensure_image', 'docker', 'start_relay'):
        monkeypatch.setattr(jail.launcher, name, lambda *a, **k: pytest.fail('nothing may start'))
    monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(project), '--temp'])
    with pytest.raises(ValueError, match='jail doctor'):
        jail.launcher.main()


# ---- Containers an earlier version started under one --------------------------------------------------

TAG = '0123456789abcdef'


def backed(docker):
    return importlib.import_module('engine').default_engine(runner=docker)


def running(*mounts, name='jail-env-' + TAG):
    def docker(*a, check=True, **k):
        if a[:2] == ('image', 'inspect'):
            return subprocess.CompletedProcess(a, 0, stdout='', stderr='')
        if a[:2] == ('ps', '-q'):
            return subprocess.CompletedProcess(a, 0, stdout='c1\n', stderr='')
        assert a[:3] == ('container', 'inspect', 'c1'), a
        info = [{'Id': 'c1', 'Name': '/' + name, 'Mounts': list(mounts)}]
        return subprocess.CompletedProcess(a, 0, stdout=json.dumps(info), stderr='')
    return docker


def policy_mount(source):
    return {'Type': 'bind', 'Source': str(source), 'Destination': '/run/codex-policy', 'RW': False}


@pytest.mark.parametrize('on_disk', [True, False])
def test_a_live_container_from_a_legacy_root_stops_every_start(jail, project, tmp_path, on_disk):
    """Even with the root deleted and the list gone: its policy mount says where it came from."""
    source = tmp_path / 'ext/state/tag/policy'
    if on_disk:
        source.mkdir(parents=True)
    jail.jail_env.DEFAULT_STATE.mkdir(parents=True)
    with pytest.raises(ValueError, match=f'podman rm -f jail-env-{TAG}'):
        jail.paths.launch_gate([('Project', project, True)], backed(running(policy_mount(source))))


@pytest.mark.parametrize('spelling', ['plain', 'symlinked', 'gone'])
def test_containers_under_the_state_root_dont(jail, project, tmp_path, monkeypatch, spelling):
    source = jail.jail_env.DEFAULT_STATE / TAG / 'policy'
    if spelling != 'gone':
        source.mkdir(parents=True)
    if spelling == 'symlinked':
        link = tmp_path / 'home-link'
        link.symlink_to(Path.home())
        monkeypatch.setattr(Path, 'home', lambda: link)
    jail.paths.launch_gate([('Project', project, True)], backed(running(policy_mount(source)))).close()


def test_the_gate_itself_refuses_a_legacy_root(jail, project, tmp_path):
    (tmp_path / 'ext/state').mkdir(parents=True)
    listed(jail, tmp_path / 'ext/state')
    with pytest.raises(ValueError, match='jail doctor'):
        jail.paths.launch_gate([('Project', project, True)], backed(lambda *a, **k: pytest.fail('asked the engine')))


# ---- Doctor and the project lock ----------------------------------------------------------------------

def test_doctor_lists_each_legacy_root_with_the_steps(jail, tmp_path, fake_engine):
    assert jail.doctor.state_roots()[0] == jail.doctor.NA
    roots = [tmp_path / 'a/state', tmp_path / 'b/state']
    for root in roots:
        root.mkdir(parents=True)
    listed(jail, *roots)
    status, detail = jail.doctor.state_roots()
    assert status == jail.doctor.FAIL and all(str(r) in detail for r in roots)
    assert all(step in detail for step in ('1. ', '2. ', '3. ', 'state-roots.json', 'Keep the default-root Include'))
    assert 'state roots' in [row[0] for row in jail.doctor.runtime()]


def test_a_read_only_state_root_never_blocks_a_deny(jail, project):
    """Refreshing a running relay takes the project lock and works with a read-only state root."""
    import os

    env = jail.jail_env
    env.DEFAULT_STATE.mkdir(parents=True)
    env.DEFAULT_STATE.chmod(0o500)
    try:
        if os.access(env.DEFAULT_STATE, os.W_OK):
            pytest.skip('running as a user who can write any folder')
        importlib.import_module('network').refresh_policy(project)
    finally:
        env.DEFAULT_STATE.chmod(0o700)



def test_custom_include_keeps_the_missing_root_protected(jail, tmp_path):
    root = tmp_path / 'ext/state'
    root.parent.mkdir()
    listed(jail, root)
    ssh = Path.home() / '.ssh/config'
    ssh.parent.mkdir()
    ssh.write_text(f'Include "{root}/*/ssh_config"\n')
    assert jail.paths.legacy_roots() == [root]
    with pytest.raises(ValueError, match='host-only state'):
        jail.paths.workspace(root.parent)
    ssh.write_text(f'# Include "{root}/*/ssh_config"\n')
    assert jail.paths.legacy_roots() == []


def test_a_custom_symlink_to_the_default_keeps_its_own_siblings_protected(jail, tmp_path):
    default = jail.jail_env.DEFAULT_STATE
    default.mkdir(parents=True)
    custom = tmp_path / 'ext/state'
    custom.parent.mkdir()
    custom.symlink_to(default)
    homes = custom.parent / 'homes'
    homes.mkdir()
    listed(jail, custom)
    assert jail.paths.legacy_roots() == [custom]
    with pytest.raises(ValueError, match='host-only state'):
        jail.paths.workspace(homes)


@pytest.mark.parametrize('suffix, destination', [('-relay', '/run/relay-policy'), ('-github', '/run/jail-github')])
def test_doctor_and_start_find_a_surviving_legacy_sidecar(jail, project, tmp_path, monkeypatch, suffix, destination):
    source = tmp_path / 'ext/state' / TAG / suffix[1:]
    name = 'jail-env-' + TAG + suffix
    docker = running(dict(policy_mount(source), Destination=destination), name=name)
    monkeypatch.setattr(importlib.import_module('podman'), 'docker', docker)
    status, detail = jail.doctor.state_roots()
    assert status == jail.doctor.FAIL
    assert f'{name} uses legacy state at {source}' in detail
    assert f'podman network rm jail-env-{TAG}-net jail-env-{TAG}-out' in detail
    with pytest.raises(ValueError, match=name):
        jail.paths.launch_gate([('Project', project, True)], backed(docker))


@pytest.mark.parametrize('via_connect', [False, True])
def test_a_masked_legacy_root_still_blocks_replacing_a_shared_container(jail, project, monkeypatch, via_connect):
    env = jail.jail_env
    source = env.DEFAULT_STATE / 'old' / TAG / 'policy'
    docker = running(policy_mount(source))
    monkeypatch.setattr(env, 'saved', lambda *a: ((), None, 'default'))
    monkeypatch.setattr(env, 'inspect', lambda name: {'State': {'Running': True}})
    monkeypatch.setattr(env, 'up_to_date', lambda info: False)
    monkeypatch.setattr(env, 'active_sessions', lambda name: 0)
    monkeypatch.setattr(env, 'engine', lambda: None)
    monkeypatch.setattr(env, 'docker', docker)
    monkeypatch.setattr(env, 'stop', lambda *a, **k: pytest.fail('replacement removed a working container'))
    with pytest.raises(ValueError, match='uses legacy state'):
        if via_connect:
            env.main(['connect', '--project', str(project)])
        else:
            env.ensure(project, env.DEFAULT_STATE, restart=True)


def test_a_one_off_image_volume_is_not_a_legacy_state_bind(jail, project):
    volume = dict(policy_mount('/var/lib/containers/storage/volumes/example/_data'), Type='volume')
    docker = running(volume, name='jail-session-example')
    jail.paths.launch_gate([('Project', project, True)], backed(docker)).close()


def test_net_deny_reports_a_legacy_relay_even_with_default_policy_present(jail, project, tmp_path, monkeypatch, capsys):
    env = jail.jail_env
    tag, _, relay, _, _ = env.names(project)
    folder = env.publish_policy(project, env.DEFAULT_STATE)
    source = tmp_path / 'ext/state' / tag / 'relay'
    source.mkdir(parents=True)
    docker = running(dict(policy_mount(source), Destination='/run/relay-policy'), name=relay)
    monkeypatch.setattr(env, 'docker', docker)
    network = importlib.import_module('network')
    policy = importlib.import_module('policy')
    policy.publish(source, project)
    args = type('A', (), {'project': str(project), 'action': 'deny', 'target': 'github.com', 'remove': False})
    with pytest.raises(ValueError, match='still uses legacy policy'):
        network.policy_command(args)
    assert 'denied' not in capsys.readouterr().err
    assert any(row['host'] == 'github.com' for row in policy.load(project)['denies'])
    assert any(row['host'] == 'github.com' for row in policy.read_compiled(source)['destinations'])
    assert all(row['host'] != 'github.com' for row in policy.read_compiled(folder)['destinations'])
    with pytest.raises(ValueError, match='still uses legacy policy'):
        network.views(project)



def test_legacy_source_replaced_by_a_symlink_still_reads_as_legacy(jail, project, tmp_path, monkeypatch):
    env = jail.jail_env
    tag, name, relay, _, _ = env.names(project)
    env.publish_policy(project, env.DEFAULT_STATE)
    old = tmp_path / 'old'
    old.symlink_to(env.DEFAULT_STATE)
    source = old / tag / 'relay'
    docker = running(dict(policy_mount(source), Destination='/run/relay-policy'), name=relay)
    monkeypatch.setattr(env, 'docker', docker)
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'test remote')
    with pytest.raises(ValueError, match='still uses legacy policy') as error:
        importlib.import_module('network').views(project)
    detail = str(error.value)
    assert f"jail stop --connection 'test remote' {shlex.quote(str(project))}" in detail
    assert f"podman --connection 'test remote' rm -f {name}" in detail
    assert f"podman --connection 'test remote' network rm {name}-net {name}-out" in detail


@pytest.mark.parametrize('engine', ['missing', 'only in a project', 'stopped machine', 'other machine running', 'starting machine', 'remote default', 'explicit connection'])
def test_network_commands_and_doctor_when_podman_cannot_list(jail, project, monkeypatch, capsys, engine):
    env = jail.jail_env
    podman = importlib.import_module('podman')
    monkeypatch.setattr(podman.platform, 'system', lambda: 'Darwin')
    found = {'missing': (None, []), 'only in a project': (None, ['refused'])}.get(engine, ('/bin/podman', []))
    monkeypatch.setattr(podman.hosttools, 'search', lambda name: found)
    for var in ('CONTAINER_HOST', 'CONTAINER_CONNECTION'):
        monkeypatch.delenv(var, raising=False)
    if engine == 'explicit connection':
        monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'test-connection')

    def docker(*args, **kwargs):
        if engine in ('missing', 'only in a project'):
            return podman.hosttools.find('podman')
        if args[:2] == ('machine', 'list'):
            machines = [{'Name': 'test-machine', 'Running': False, 'Starting': engine == 'starting machine'}]
            if engine == 'other machine running':
                machines.append({'Name': 'another-machine', 'Running': True, 'Starting': False})
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps(machines))
        if args[:3] == ('system', 'connection', 'list'):
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps([
                {'Name': 'test-machine-root', 'Default': True, 'IsMachine': engine != 'remote default'},
            ]))
        return subprocess.CompletedProcess(args, 125, stdout='', stderr='connection refused')

    monkeypatch.setattr(env, 'docker', docker)
    monkeypatch.setattr(podman, 'docker', docker)
    network = importlib.import_module('network')
    env.publish_policy(project, env.DEFAULT_STATE)
    args = type('A', (), {'project': str(project), 'action': 'deny', 'target': 'github.com', 'remove': False})
    if engine in ('missing', 'stopped machine', 'other machine running'):
        assert network.policy_command(args) == 0
        assert 'denied github.com' in capsys.readouterr().err
        assert network.views(project)[0][0] == 'next start (nothing running)'
        assert jail.doctor.state_roots()[0] == jail.doctor.NA
    else:
        failure = 'refusing to run podman' if engine == 'only in a project' else 'connection refused'
        with pytest.raises(ValueError, match=f'Rule saved for the next start.*{failure}'):
            network.policy_command(args)
        assert 'denied' not in capsys.readouterr().err
        with pytest.raises(ValueError, match=failure):
            network.views(project)
        assert jail.doctor.state_roots()[0] == jail.doctor.FAIL


@pytest.mark.parametrize('stop_result', [
    'stopped', 'renamed', 'edited', 'became a directory', 'still running',
    'unsafe before stop', 'unsafe after stop', 'unsafe during relay startup',
    'project replaced', 'project replaced before start', 'project became a file before start',
])
def test_replacement_rechecks_a_project_input_after_its_previous_container_stops(
    jail, project, tmp_path, monkeypatch, stop_result,
):
    env = jail.jail_env
    tag, name, relay, _, network = env.names(project)
    config_dir = project / 'certificates'
    config_dir.mkdir()
    ca = config_dir / 'ca.pem'
    ca.write_text('test CA')
    files = {'/run/operator-ca.pem': {'source': str(ca), 'sha256': hashlib.sha256(ca.read_bytes()).hexdigest()}}
    source = env.DEFAULT_STATE / tag / 'policy'
    bind = {'Type': 'bind', 'Source': str(project), 'Destination': '/workspace', 'RW': True}
    scan_running = running(policy_mount(source), bind, name=name)
    events = []
    containers, networks = set(), set()
    removed_networks = set()

    base = env.DEFAULT_STATE / tag
    base.mkdir(parents=True)
    (base / 'client_key').write_text('fixture')
    (base / 'client_key.pub').write_text('fixture')
    real_stop = env.stop

    def inspect(candidate):
        if candidate == name and not events:
            return {'State': {'Running': True}}
        if candidate in containers:
            return {'NetworkSettings': {'Networks': {network: {'IPAddress': '10.89.0.2'}}}}
        return None

    def docker(*args, **kwargs):
        output = ''
        if args[:2] == ('image', 'inspect') and stop_result == 'unsafe before stop':
            os.mkfifo(project / 'unsafe')
        if args[:2] == ('ps', '-q') and events and stop_result != 'still running':
            pass
        elif args[0] in ('system', 'info'):
            pass  # which engine this is; unknown here
        elif args[:2] == ('network', 'create'):
            networks.add(args[-1])
        elif args[:2] == ('network', 'inspect'):
            output = json.dumps([{'subnets': [{'subnet': '10.89.0.0/24'}]}])
        elif args[:2] == ('network', 'rm'):
            networks.remove(args[-1])
            removed_networks.add(args[-1])
        elif args[:2] == ('run', '-d'):
            assert args[args.index('--name') + 1] == relay, 'project container must not start'
            containers.add(relay)
            events.append('relay started')
        elif args[:2] == ('network', 'connect'):
            if stop_result == 'unsafe during relay startup':
                os.mkfifo(project / 'unsafe')
        elif args[:2] == ('rm', '-f'):
            containers.remove(args[-1])
            events.append('relay removed')
        else:
            return scan_running(*args, **kwargs)
        return subprocess.CompletedProcess(args, 0, stdout=output, stderr='')

    monkeypatch.setattr(env, 'docker', docker)
    monkeypatch.setattr(env, 'engine', lambda: None)
    monkeypatch.setattr(env, 'limit_args', lambda: [])
    monkeypatch.setattr(env, 'prepare_accounts', lambda policy: None)
    monkeypatch.setattr(env, 'server_identity', lambda base: base)
    monkeypatch.setattr(env, 'inspect', inspect)

    def replace_project():
        data = ca.read_bytes()
        project.rename(project.with_name('old-project'))
        config_dir.mkdir(parents=True)
        ca.write_bytes(data)

    def stop(*args, **kwargs):
        if events:
            return real_stop(*args, **kwargs)
        events.append('stop')
        if stop_result == 'renamed':
            config_dir.rename(tmp_path / 'old-certificates')
            config_dir.symlink_to(tmp_path / 'old-certificates')
        if stop_result == 'edited':
            ca.write_text('updated CA')
        if stop_result == 'became a directory':
            ca.unlink()
            ca.mkdir()
        if stop_result == 'unsafe after stop':
            os.mkfifo(project / 'unsafe')
        if stop_result == 'project replaced':
            replace_project()

    class ReadyToMount(Exception):
        pass

    def before_mount(message):
        if stop_result == 'stopped' and message.startswith('sharing '):
            raise ReadyToMount

    monkeypatch.setattr(env, 'stop', stop)
    monkeypatch.setattr(env, 'say', before_mount)
    previous = jail.paths.mount_source_state([('Project', project, True)])
    if stop_result == 'project replaced before start':
        replace_project()
    elif stop_result == 'project became a file before start':
        project.rename(project.with_name('old-project'))
        project.write_text('fixture')
    if stop_result == 'stopped':
        with pytest.raises(ReadyToMount):
            env.start(project, env.DEFAULT_STATE, replace=True, files=files, previous_sources=previous)
    else:
        match = {
            'renamed': 'changed after Jail checked it',
            'edited': 'changed before launch',
            'became a directory': 'must be a regular file',
            'still running': 'still running after the stop check',
            'unsafe before stop': 'Workspace contains a socket, FIFO or device',
            'unsafe after stop': 'Workspace contains a socket, FIFO or device',
            'unsafe during relay startup': 'Workspace contains a socket, FIFO or device',
            'project replaced': 'was replaced after Jail checked it',
            'project replaced before start': 'was replaced after Jail checked it',
            'project became a file before start': 'must be a directory',
        }[stop_result]
        with pytest.raises(ValueError, match=match):
            env.start(project, env.DEFAULT_STATE, replace=True, files=files, previous_sources=previous)
    if stop_result in ('unsafe after stop', 'unsafe during relay startup', 'project replaced'):
        assert events == ['stop', 'relay started', 'relay removed']
        assert removed_networks == {network, env.egress_network(name)}
        assert not (base / env.PENDING_HOME).exists()
    elif stop_result in ('unsafe before stop', 'project replaced before start', 'project became a file before start'):
        assert events == []
    else:
        assert events == ['stop']
    assert not containers and not networks



@pytest.mark.parametrize('mount_from_alternate', [False, True])
def test_symlink_in_default_state_never_validates_a_live_relay(jail, project, tmp_path, monkeypatch, mount_from_alternate):
    env = jail.jail_env
    tag, _, relay, _, _ = env.names(project)
    default = env.publish_policy(project, env.DEFAULT_STATE)
    alternate = tmp_path / 'alternate'
    env.DEFAULT_STATE.rename(alternate)
    env.DEFAULT_STATE.symlink_to(alternate)
    source = alternate / tag / 'relay' if mount_from_alternate else default
    docker = running(dict(policy_mount(source), Destination='/run/relay-policy'), name=relay)
    monkeypatch.setattr(env, 'docker', docker)
    network = importlib.import_module('network')
    policy = importlib.import_module('policy')
    args = type('A', (), {'project': str(project), 'action': 'deny', 'target': 'github.com', 'remove': False})
    with pytest.raises(ValueError, match='still uses legacy policy|Project record must be a regular file'):
        network.policy_command(args)
    assert any(row['host'] == 'github.com' for row in policy.read_compiled(alternate / tag / 'relay')['destinations'])



def test_deny_and_doctor_check_the_policy_the_relay_can_see(jail, project, tmp_path, monkeypatch):
    env = jail.jail_env
    _, _, relay, _, _ = env.names(project)
    folder = env.publish_policy(project, env.DEFAULT_STATE)
    scan = running(dict(policy_mount(folder), Destination='/run/relay-policy'), name=relay)
    mounted = folder

    def docker(*args, **kwargs):
        if args[:2] == ('exec', relay):
            checksum = hashlib.sha256((mounted / 'policy.json').read_bytes()).hexdigest()
            return subprocess.CompletedProcess(args, 0, stdout=checksum + '\n', stderr='')
        return scan(*args, **kwargs)

    monkeypatch.setattr(env, 'docker', docker)
    monkeypatch.setattr(importlib.import_module('podman'), 'docker', docker)
    network = importlib.import_module('network')
    policy = importlib.import_module('policy')
    assert jail.doctor.state_roots()[0] == jail.doctor.NA
    args = type('A', (), {'project': str(project), 'action': 'deny', 'target': 'github.com', 'remove': False})
    assert network.policy_command(args) == 0
    mounted = folder.rename(tmp_path / 'previous-relay')
    folder.mkdir()
    (folder / 'policy.json').write_bytes((mounted / 'policy.json').read_bytes())
    monkeypatch.setattr(policy, 'MOUNT_VERIFY_TIMEOUT', 0.05)
    args.target = 'api.github.com'
    with pytest.raises(ValueError, match='Rule saved for the next start.*cannot see the current policy'):
        network.policy_command(args)
    assert any(row['host'] == 'api.github.com' for row in policy.read_compiled(mounted)['destinations'])
    with pytest.raises(ValueError, match='cannot see the current policy'):
        network.views(project)
    assert jail.doctor.state_roots()[0] == jail.doctor.FAIL


def test_policy_verification_retries_when_the_relay_has_not_seen_a_publish(jail, tmp_path):
    policy = importlib.import_module('policy')
    path = tmp_path / 'policy.json'
    path.write_bytes(b'first')
    timeouts = []

    def docker(*args, timeout, check):
        timeouts.append(timeout)
        if len(timeouts) == 1:
            path.write_bytes(b'new policy')
            return subprocess.CompletedProcess(args, 1, stdout='', stderr='file not found')
        checksum = hashlib.sha256(path.read_bytes()).hexdigest()
        return subprocess.CompletedProcess(args, 0, stdout=checksum + '\n', stderr='')

    policy.verify_mounted(tmp_path, 'relay', backed(docker))
    assert len(timeouts) == 2
    assert 0 < timeouts[1] < timeouts[0] <= policy.MOUNT_VERIFY_TIMEOUT


def test_shared_entry_points_reject_a_symlink_in_the_default_state_parent(jail, project, tmp_path, monkeypatch):
    env = jail.jail_env
    target = tmp_path / 'alternate'
    target.mkdir()
    root = env.DEFAULT_STATE.parent
    root.parent.mkdir(parents=True)
    root.symlink_to(target)
    for operation in (
        lambda: env.main(['connect', '--project', str(project)]),
        lambda: env.run('claude', project),
        lambda: env.ensure(project, env.DEFAULT_STATE),
    ):
        with pytest.raises(ValueError, match='Jail state path must not contain symlinks'):
            operation()
    assert list(target.iterdir()) == []


def test_shared_start_rejects_a_symlinked_project_dir_below_a_symlinked_home(jail, project, tmp_path, monkeypatch):
    home = tmp_path / 'real-home'
    home.mkdir()
    alias = tmp_path / 'home-alias'
    alias.symlink_to(home)
    monkeypatch.setenv('HOME', str(alias))
    state = jail.paths.state_root().resolve()
    state.mkdir(parents=True)
    target = tmp_path / 'alternate'
    target.mkdir()
    env = jail.jail_env
    base = state / env.names(project)[0]
    base.symlink_to(target)
    jail.paths.validate_state_root()
    assert jail.paths.state_path_symlink(base) == base
    with pytest.raises(ValueError, match='Jail state path must not contain symlinks'):
        env.start_locked(project, state, (), None, 'default', False, True, None, (), None, previous={}, mode='relay')
    assert list(target.iterdir()) == []

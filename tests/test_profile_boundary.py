"""Host operations on agent-writable profile homes can't be redirected, and the SSH identity stays on the host."""
from pathlib import Path
import importlib.util
import json
import os
import threading

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load(name, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    spec = importlib.util.spec_from_file_location(name, ROOT / 'containers' / (name + '.py'))
    loaded = importlib.util.module_from_spec(spec); spec.loader.exec_module(loaded)
    return loaded


@pytest.fixture
def env(monkeypatch):
    return load('jail_env', monkeypatch)


@pytest.fixture
def home(tmp_path):
    path = tmp_path / 'homes/default'; path.mkdir(parents=True)
    return path


def test_restoring_a_directory_preserves_an_existing_empty_directory(env, home):
    profiles = __import__('profiles')
    (home / 'saved').mkdir()
    (home / 'destination').mkdir()
    before = (home / 'destination').stat().st_ino
    with pytest.raises(FileExistsError):
        profiles.link_beside(home, 'destination', 'saved')
    assert (home / 'destination').stat().st_ino == before
    assert (home / 'saved').is_dir()


def test_runtime_link_migrates_an_empty_mountpoint_and_survives_restart(env, home):
    old = home / '.t3'
    old.mkdir()
    env.profile_runtime_link(home, '.t3', '/run/jail-t3')
    env.profile_runtime_link(home, '.t3', '/run/jail-t3')
    assert os.readlink(old) == '/run/jail-t3'


def test_runtime_link_keeps_files_in_a_legacy_directory(env, home):
    old = home / '.t3'
    old.mkdir()
    (old / 'preferences').write_text('saved')
    with pytest.raises(ValueError, match='move its contents aside'):
        env.profile_runtime_link(home, '.t3', '/run/jail-t3')
    assert (old / 'preferences').read_text() == 'saved'


def test_runtime_migration_refuses_a_live_container_using_the_profile(env, home, tmp_path, monkeypatch):
    (home / '.t3').mkdir()
    running = [{'Name': 'older-project', 'Mounts': [{'Destination': '/home/agent', 'Source': str(home)}]}]
    monkeypatch.setattr(env, 'running_containers', lambda _: running)

    with pytest.raises(ValueError, match='Stop older-project'):
        env.check_runtime_mount_migration(tmp_path / 'env-projects', home)
    assert (home / '.t3').is_dir()


@pytest.mark.parametrize('kind', ['legacy', 'legacy-other-profile', 'pending', 'running'])
def test_runtime_migration_checks_records_from_other_engines(env, home, tmp_path, monkeypatch, kind):
    state = tmp_path / 'env-projects'
    project = tmp_path / 'other-project'
    base = state / env.names(project)[0]
    base.mkdir(parents=True)
    (home / '.t3').mkdir()
    monkeypatch.setattr(env, 'running_containers', lambda _: [])
    profile = 'other' if kind == 'legacy-other-profile' else 'default'
    record = {
        'profile': profile,
        'home': str(env.home_dir(state, profile)),
        'project': str(project),
        'connection': 'other',
        'all_uses_tracked': not kind.startswith('legacy'),
        'container': 'other-engine-container' if kind == 'running' else None,
    }
    file = base / {
        'legacy': env.MOUNTED_HOME,
        'legacy-other-profile': env.MOUNTED_HOME,
        'pending': env.PENDING_HOME,
        'running': env.runtime_use('other-engine-container'),
    }[kind]
    file.write_text(json.dumps(record))

    with pytest.raises(ValueError, match='Stop project .*other-project'):
        env.check_runtime_mount_migration(state, home)
    file.unlink()
    env.check_runtime_mount_migration(state, home)
    assert (home / '.t3').is_dir()


@pytest.mark.parametrize('home_engine', [None, 'other-engine', 'relay-engine'])
def test_runtime_migration_checks_relay_engines_without_matching_home_records(
    env, home, tmp_path, monkeypatch, home_engine
):
    import policy

    state = tmp_path / 'env-projects'
    project = tmp_path / 'relay-project'
    base = state / env.names(project)[0]
    relay = base / 'relay'
    relay.mkdir(parents=True)
    (relay / 'project').write_text(str(project) + '\n')
    (relay / policy.ENGINES_NAME).write_text(json.dumps({'relay-engine': 'remote'}))
    (home / '.t3').mkdir()
    monkeypatch.setattr(env, 'running_containers', lambda _: [])
    if home_engine:
        (base / env.MOUNTED_HOME).write_text(json.dumps({
            'profile': 'another',
            'home': str(env.home_dir(state, 'another')),
            'all_uses_tracked': True,
            'container': 'active',
            'engine': home_engine,
        }))

    if home_engine != 'relay-engine':
        with pytest.raises(ValueError, match='confirm-all-engines-stopped .*relay-project'):
            env.check_runtime_mount_migration(state, home)
    else:
        env.check_runtime_mount_migration(state, home)
    assert (home / '.t3').is_dir()


def test_unrelated_relay_records_do_not_block_broker_home_migration(env, tmp_path, monkeypatch):
    import policy

    state = tmp_path / 'env-projects'
    project = tmp_path / 'project'
    tag = env.names(project)[0]
    home = env.home_dir(state, broker=(tag, 'a' * 64))
    (home / '.t3').mkdir(parents=True)
    monkeypatch.setattr(env, 'running_containers', lambda _: [])
    for candidate in (tmp_path / 'unrelated', project):
        relay = state / env.names(candidate)[0] / 'relay'
        relay.mkdir(parents=True)
        (relay / 'project').write_text(str(candidate) + '\n')
        (relay / policy.ENGINES_NAME).write_text(json.dumps({'relay-engine': 'remote'}))
        if candidate != project:
            env.check_runtime_mount_migration(state, home)
    with pytest.raises(ValueError, match='confirm-all-engines-stopped'):
        env.check_runtime_mount_migration(state, home)


@pytest.mark.parametrize('broker', [False, True])
def test_downgrade_gives_recovery_command_for_the_record_type(env, tmp_path, broker):
    import profiles

    state = tmp_path / 'env-projects'
    project = tmp_path / 'project'
    tag = env.names(project)[0]
    grant = 'a' * 64 if broker else None
    home = env.home_dir(state, broker=(tag, grant) if broker else None)
    home.mkdir(parents=True)
    profiles.profile_runtime_link(home, '.t3', '/run/jail-t3')
    base = state / tag
    (base / 'relay').mkdir(parents=True)
    (base / 'relay/project').write_text(str(project) + '\n')
    (base / env.MOUNTED_HOME).write_text(json.dumps({
        'profile': 'default', 'home': str(home), 'container': 'active', 'connection': 'other',
        'binding': 'broker-binding' if broker else None, 'grant': grant,
        **({} if broker else {'all_uses_tracked': True}),
    }))

    with pytest.raises(ValueError, match='original engine') as error:
        profiles.runtime_links_to_restore(state, tmp_path / 'old')
    assert f'jail stop --connection other {project}' in str(error.value)
    option = '--confirm-original-engine' if broker else '--confirm-all-engines-stopped'
    other_option = '--confirm-all-engines-stopped' if broker else '--confirm-original-engine'
    assert f'{option} {project}' in str(error.value)
    assert other_option not in str(error.value)


@pytest.mark.parametrize('downgrade', [False, True])
def test_profile_migration_reports_pending_broker_before_ordinary_legacy_recovery(
    env, home, tmp_path, monkeypatch, downgrade
):
    import profiles

    state = tmp_path / 'env-projects'
    project = tmp_path / 'project'
    tag = env.names(project)[0]
    base = state / tag
    base.mkdir(parents=True)
    grant = 'a' * 64
    monkeypatch.setattr(env, 'running_containers', lambda _: [])
    (base / env.MOUNTED_HOME).write_text(json.dumps({'profile': 'default', 'home': str(home), 'project': str(project)}))
    (base / env.PENDING_HOME).write_text(json.dumps({
        'profile': 'default',
        'home': str(env.home_dir(state, broker=(tag, grant))),
        'project': str(project),
        'grant': grant,
        'binding': 'broker-binding',
        'connection': 'other',
    }))

    with pytest.raises(ValueError, match='GitHub broker') as exc:
        if downgrade:
            profiles.profile_runtime_link(home, '.t3', '/run/jail-t3')
            profiles.runtime_links_to_restore(state, tmp_path / 'old')
        else:
            (home / '.t3').mkdir()
            env.check_runtime_mount_migration(state, home)
    assert f'--confirm-original-engine {project}' in str(exc.value)
    assert '--confirm-all-engines-stopped' not in str(exc.value)


def test_planted_remote_symlink_cannot_redirect_directory_creation(env, home, tmp_path):
    """Mandatory regression 2: a .claude/remote symlink used to make the host create directories outside the profile."""
    outside = tmp_path / 'outside'; outside.mkdir()
    (home / '.claude').mkdir(); (home / '.claude/remote').symlink_to(outside)
    with pytest.raises(ValueError, match='not a symlink'):
        env.make_profile_dir(home, '.claude/remote/run')
    assert list(outside.iterdir()) == []


def test_planted_settings_symlinks_cannot_redirect_reads_or_writes(env, home, tmp_path):
    target = tmp_path / 'host-file'; target.write_text('{"secret": true}')
    (home / '.claude').symlink_to(tmp_path)  # parent swapped for a symlink
    with pytest.raises(ValueError, match='not a symlink'):
        env.configure_claude(home)
    assert target.read_text() == '{"secret": true}' and not (tmp_path / 'settings.json').exists()
    (home / '.claude').unlink(); (home / '.claude').mkdir()
    (home / '.claude/settings.json').symlink_to(target)  # the file itself
    with pytest.raises(ValueError, match='regular file'):
        env.configure_claude(home)
    assert target.read_text() == '{"secret": true}'


def test_special_files_in_the_profile_are_refused_without_blocking(env, home):
    (home / '.claude').mkdir(); os.mkfifo(home / '.claude/settings.json')
    with pytest.raises(ValueError, match='regular file'):
        env.configure_claude(home)


def test_profile_writes_are_atomic_and_keep_user_settings(env, home):
    (home / '.claude').mkdir(); (home / '.claude/settings.json').write_text(json.dumps({'theme': 'dark'}))
    env.configure_claude(home)
    data = json.loads((home / '.claude/settings.json').read_text())
    assert data['theme'] == 'dark' and data['env']['HTTPS_PROXY'] == env.PROXY
    assert oct((home / '.claude/settings.json').stat().st_mode)[-3:] == '600'
    assert [p.name for p in (home / '.claude').iterdir()] == ['settings.json']  # no temp files left
    with pytest.raises(ValueError, match='Invalid profile path'):
        env.write_profile(home, '../escape', 'x')


def test_ssh_identity_is_generated_on_the_host_and_pins_known_hosts(env, tmp_path, monkeypatch):
    """The container no longer writes the host key or authorized_keys; known_hosts comes from the host copy."""
    base = tmp_path / 'state/abc'; base.mkdir(parents=True)
    (base / 'client_key.pub').write_text('ssh-ed25519 AAAAclient jail\n')
    sshd = env.server_identity(base)
    assert oct((sshd / 'ssh_host_ed25519_key').stat().st_mode)[-3:] == '600'
    assert (sshd / 'authorized_keys').read_text() == 'ssh-ed25519 AAAAclient jail\n'
    monkeypatch.setattr(env, 'proxy_command', lambda project, state, connection=None, *, route=None: 'true')
    monkeypatch.setattr(env, 'apps_enabled', lambda project, state: False)
    env.link_ssh(base, base.parent, 'jail-env-abc', 1234, tmp_path / 'p')
    pub = (sshd / 'ssh_host_ed25519_key.pub').read_text().split()
    assert (base / 'known_hosts').read_text() == f'jail-env-abc {pub[0]} {pub[1]}\n'
    first = (sshd / 'ssh_host_ed25519_key').read_bytes()
    env.server_identity(base)
    assert (sshd / 'ssh_host_ed25519_key').read_bytes() == first  # stable across restarts
    (sshd / 'authorized_keys').unlink(); (sshd / 'authorized_keys').symlink_to(tmp_path / 'x')
    with pytest.raises(ValueError, match='regular files'):
        env.server_identity(base)


def test_sshd_reads_its_identity_only_from_the_read_only_host_mount():
    config = dict(line.split(' ', 1) for line in (ROOT / 'containers/codex-sshd.conf').read_text().splitlines() if line and not line.startswith('#'))
    assert config['HostKey'] == '/run/jail-sshd/ssh_host_ed25519_key'
    assert config['AuthorizedKeysFile'] == '/run/jail-sshd/authorized_keys'
    assert config['StrictModes'] == 'yes'


def test_concurrent_desktop_registrations_keep_every_entry(env, tmp_path, monkeypatch):
    """Two projects turning --apps on at once must not lose one of the Claude Desktop entries."""
    monkeypatch.setattr(env.Path, 'home', lambda: tmp_path)
    state = tmp_path / 'state'
    names = [f'jail-env-{i:04d}' for i in range(8)]
    for n in names:
        (state / n.removeprefix('jail-env-')).mkdir(parents=True); (state / n.removeprefix('jail-env-') / 'ssh_config').write_text('')
    def register(n):
        with env.host_config_lock():
            env.register_desktop(tmp_path / n, n, state=state)
    threads = [threading.Thread(target=register, args=(n,)) for n in names]
    for t in threads: t.start()
    for t in threads: t.join()
    entries = json.loads((tmp_path / '.claude/settings.json').read_text())['sshConfigs']
    assert sorted(e['id'] for e in entries) == names


def test_rollback_restores_both_runtime_directories_before_an_old_launch(env, home, tmp_path, monkeypatch):
    import jail_env
    import profiles

    state = tmp_path / 'env-projects'
    target = tmp_path / 'old-controller'
    monkeypatch.setattr(jail_env, 'backend', lambda: 'podman')
    monkeypatch.setattr(jail_env, 'running_containers', lambda backend: ['busy'])
    for rel, expected in (('.t3', '/run/jail-t3'), ('.claude/remote/run', '/run/jail-desktop')):
        profiles.profile_runtime_link(home, rel, expected)
    with pytest.raises(ValueError, match='Stop running'):
        profiles.restore_runtime_dirs(state, target)
    monkeypatch.setattr(jail_env, 'running_containers', lambda backend: [])
    for _ in range(2):
        profiles.restore_runtime_dirs(state, target)
    for rel in ('.t3', '.claude/remote/run'):
        assert (home / rel).is_dir() and not (home / rel).is_symlink()
        assert (home / rel).stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize('kind', ['file', 'link'])
def test_downgrade_refuses_unexpected_runtime_entries(env, home, tmp_path, kind):
    import profiles

    location = home / '.t3'
    if kind == 'link':
        location.symlink_to('/unexpected')
    else:
        location.write_text('keep')
    with pytest.raises(ValueError, match='unexpected'):
        profiles.restore_runtime_dirs(tmp_path / 'env-projects', tmp_path / 'old')
    assert location.is_symlink() if kind == 'link' else location.read_text() == 'keep'


def test_interrupted_unlink_restores_the_runtime_link(env, home, tmp_path, monkeypatch):
    import profiles

    rel = Path('.t3')
    expected = '/run/jail-t3'
    profiles.profile_runtime_link(home, rel, expected)
    monkeypatch.setattr(profiles, 'runtime_links_to_restore', lambda *_: [(home, rel, expected)])
    unlink = profiles.os.unlink

    def interrupt(*args, **kwargs):
        unlink(*args, **kwargs)
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(profiles.os, 'unlink', interrupt)
        with pytest.raises(KeyboardInterrupt), profiles.runtime_layout_for(tmp_path, tmp_path, lambda: False):
            pytest.fail('conversion should have been interrupted')
    assert (home / rel).readlink() == Path(expected)


def test_interrupt_leaving_a_committed_layout_keeps_the_directory(env, home, tmp_path, monkeypatch):
    import profiles

    rel = Path('.t3')
    expected = '/run/jail-t3'
    profiles.profile_runtime_link(home, rel, expected)
    monkeypatch.setattr(profiles, 'runtime_links_to_restore', lambda *_: [(home, rel, expected)])
    switched = False

    with pytest.raises(KeyboardInterrupt), profiles.runtime_layout_for(tmp_path, tmp_path, lambda: switched):
        switched = True
        raise KeyboardInterrupt
    assert (home / rel).is_dir() and not (home / rel).is_symlink()

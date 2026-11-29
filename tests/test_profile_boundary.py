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

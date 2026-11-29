"""The newer jail verbs reach the same handlers as their old forms, old forms say what replaces them,
and jail profile new|use edit config.toml safely."""
import importlib
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    names = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy')
    saved = {n: sys.modules.pop(n) for n in names if n in sys.modules}
    yield type('Jail', (), {n: importlib.import_module(n) for n in ('cli', 'config', 'launcher', 'jail_env')})
    for n in names:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def config_file():
    return Path.home() / '.config/jail/config.toml'


# ---- New verbs reach the old handlers ----------------------------------------------------------------

def record(calls, name, value=0):
    return lambda *a, **k: calls.append((name, a, k)) or value


@pytest.fixture
def run_jail(jail, monkeypatch, project):
    launcher, env = jail.launcher, jail.jail_env
    calls = []
    monkeypatch.setattr(launcher, 'policy_command', record(calls, 'policy_command'))
    monkeypatch.setattr(env, 'main', record(calls, 'jail_env.main'))
    monkeypatch.setattr(env, 'run', record(calls, 'jail_env.run'))
    monkeypatch.setattr(env, 'login', record(calls, 'jail_env.login'))

    def go(*words):
        monkeypatch.setattr(sys, 'argv', ['jail', *[str(project) if w == 'P' else w for w in words]])
        return launcher.main(), calls
    return go


@pytest.mark.parametrize('new, old_action, check', [
    (('net', 'allow', 'github', '--for', '1h'), 'allow', lambda a: a.target == 'github' and a.duration == '1h'),
    (('net', 'deny', 'example.com', '--remove'), 'deny', lambda a: a.remove),
    (('net', 'show', '--json'), 'policy', lambda a: a.json),
    (('net', 'blocked'), 'blocked', None),
])
def test_jail_net_reaches_the_policy_handler(run_jail, capsys, new, old_action, check):
    code, calls = run_jail(*new)
    args = calls[-1][1][0]
    assert code == 0 and calls[-1][0] == 'policy_command' and args.action == old_action
    assert not check or check(args)
    assert 'is now' not in capsys.readouterr().err


@pytest.mark.parametrize('words, expected', [
    (('apps', 'on', 'P', '--profile', 'w'), ('jail_env.run', lambda a, k: a[0] == 'codex' and k['apps'] is True and k['profile'] == 'w')),
    (('apps', 'off', 'P'), ('jail_env.main', lambda a, k: a[0][0] == 'off')),
    (('remote', 'on', '--project', 'P'), ('jail_env.main', lambda a, k: a[0][0] == 'remote-on' and '--tool' not in a[0])),
    (('remote', 'off', 'codex', '--project', 'P'), ('jail_env.main', lambda a, k: a[0][0] == 'remote-off' and a[0][-2:] == ['--tool', 'codex'])),
    (('connect', '--project', '/x', '--state-dir', '/s'), ('jail_env.main', lambda a, k: a[0] == ['connect', '--project', '/x', '--state-dir', '/s'])),
    (('codex', 'P', '--login'), ('jail_env.login', lambda a, k: k['profile'] is None and k['restart'] is False)),
    (('codex', 'P', '--login', '--profile', 'w', '--restart'), ('jail_env.login', lambda a, k: k['profile'] == 'w' and k['restart'])),
])
def test_new_verbs_reach_the_same_handlers(run_jail, words, expected):
    code, calls = run_jail(*words)
    name, check = expected
    hits = [(a, k) for n, a, k in calls if n == name]
    assert code == 0 and hits and check(*hits[-1]), calls


@pytest.mark.parametrize('words', [('claude', 'P', '--login'), ('codex', 'P', '--login', '--temp')])
def test_login_is_only_for_codex_in_the_shared_container(run_jail, words):
    with pytest.raises(ValueError, match='--login is for jail codex'):
        run_jail(*words)


def test_status_is_readable_and_names_the_profile_the_next_start_uses(jail, monkeypatch, project, capsys):
    env = jail.jail_env
    config_file().parent.mkdir(parents=True)
    config_file().write_text(f'version = 1\n[profiles.work]\n[projects.{json.dumps(str(project))}]\nprofile = "work"\n')
    monkeypatch.setattr(env, 'status', lambda p, s: {'project': str(p), 'running': True, 'container': 'jail-env-x',
                                                     'desktop_apps': False, 'remote_control': ['claude']})
    monkeypatch.setattr(env, 'saved', lambda p, s: ((), None, 'personal'))
    monkeypatch.setattr(sys, 'argv', ['jail', 'status', str(project)])
    assert jail.launcher.main() == 0
    out = capsys.readouterr().out
    assert 'running' in out and 'personal' in out and 'next start uses work' in out and 'remote control claude' in out


# ---- jail profile new|use edit config.toml ----------------------------------------------------------

def test_profile_new_then_use_writes_a_valid_file(jail, project):
    jail.config.add_profile('work')
    jail.config.use_profile(project, 'work')
    data = tomllib.loads(config_file().read_text())
    assert data['version'] == 1 and 'work' in data['profiles']
    assert jail.config.profile_for(project) == ('work', 'project')
    assert oct(config_file().stat().st_mode & 0o777) == '0o600'


def test_edits_keep_your_comments_and_replace_only_the_profile_line(jail, project, tmp_path):
    other = tmp_path / 'other'
    other.mkdir()
    config_file().parent.mkdir(parents=True)
    config_file().write_text(f'''# my Jail setup
version = 1
[profiles.work]   # work account
privacy = "strict"
[profiles.lab]
[projects.{json.dumps(str(project))}]
profile = "work"  # for now
[projects.{json.dumps(str(other))}]
profile = "lab"
''')
    jail.config.use_profile(project, 'lab')
    text = config_file().read_text()
    assert '# my Jail setup' in text and '# work account' in text and text.count('profile = "lab"') == 2
    assert jail.config.profile_for(project)[0] == 'lab' and jail.config.profile_for(other)[0] == 'lab'
    assert jail.config.load()['profiles']['work']['privacy'] == 'strict'


def test_use_finds_a_project_written_with_a_tilde(jail):
    project = Path.home() / 'src/api'
    project.mkdir(parents=True)
    config_file().parent.mkdir(parents=True)
    config_file().write_text("version = 1\n[profiles.a]\n[profiles.b]\n[projects.'~/src/api']\nprofile = 'a'\n")
    jail.config.use_profile(project, 'b')
    assert jail.config.profile_for(project)[0] == 'b' and config_file().read_text().count('[projects') == 1


@pytest.mark.parametrize('action, message', [
    (lambda c, p: c.use_profile(p, 'ghost'), 'jail profile new ghost'),
    (lambda c, p: c.add_profile('default'), 'not a profile name you can create'),
    (lambda c, p: c.add_profile('bad name'), 'not a profile name you can create'),
    (lambda c, p: (c.add_profile('w'), c.add_profile('w')), 'already in'),
])
def test_bad_edits_are_refused_and_leave_the_file_alone(jail, project, action, message):
    config_file().parent.mkdir(parents=True)
    config_file().write_text('version = 1\n')
    with pytest.raises(ValueError, match=message):
        action(jail.config, project)
    assert config_file().read_text() in ('version = 1\n', 'version = 1\n\n[profiles."w"]\n')


def test_an_entry_jail_cannot_place_is_left_for_you(jail, project):
    config_file().parent.mkdir(parents=True)
    config_file().write_text(f'version = 1\nprojects = {{ {json.dumps(str(project))} = {{ profile = "a" }} }}\n[profiles.a]\n')
    with pytest.raises(ValueError, match='by hand'):
        jail.config.use_profile(project, 'default')


def test_a_broken_file_is_never_overwritten(jail, project):
    config_file().parent.mkdir(parents=True)
    config_file().write_text('version = 1\n[profiles.w]\nprivacy = "loud"\n')
    with pytest.raises(ValueError, match='privacy must be'):
        jail.config.use_profile(project, 'default')
    assert 'loud' in config_file().read_text()


def test_profile_new_creates_and_seeds_the_home(jail, monkeypatch, tmp_path, capsys):
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / 'settings.json').write_text('{"theme": "dark"}')
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', 'work', '--settings-dir', str(seed)])
    assert jail.launcher.main() == 0
    home = Path.home() / '.local/share/jail/homes/work'
    assert json.loads((home / '.claude/settings.json').read_text()) == {'theme': 'dark'}
    assert not (home / '.codex/config.toml').exists()
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'list'])
    assert jail.launcher.main() == 0
    assert 'work' in capsys.readouterr().out


# ---- Review regressions ------------------------------------------------------------------------------

@pytest.mark.parametrize('original, edit', [
    ('version = 1\n[projects."/p"]\nprofile = "ghost"\n', lambda c: c.use_profile('/p', 'default')),
    ('version = 1\n[defaults]\nprofile = "work"\n', lambda c: c.add_profile('work')),
])
def test_an_invalid_file_is_refused_even_when_the_edit_would_repair_it(jail, original, edit):
    config_file().parent.mkdir(parents=True)
    config_file().write_text(original)
    with pytest.raises(ValueError, match='ghost|work'):
        edit(jail.config)
    assert config_file().read_text() == original


def test_project_paths_outside_the_basic_plane_are_saved(jail, tmp_path):
    project = tmp_path / '🚀 launch'
    project.mkdir()
    jail.config.use_profile(project, 'default')
    assert jail.config.profile_for(project) == ('default', 'project')


def test_the_comment_on_a_replaced_profile_line_stays(jail, project):
    config_file().parent.mkdir(parents=True)
    config_file().write_text(f'version = 1\n[profiles.a]\n[projects.{json.dumps(str(project))}]\nprofile = "a"  # why\n')
    jail.config.use_profile(project, 'default')
    assert 'profile = "default"  # why' in config_file().read_text()


def test_a_failed_write_leaves_the_file_and_no_temporary_behind(jail, monkeypatch):
    config_file().parent.mkdir(parents=True)
    config_file().write_text('version = 1\n')

    def broken(*a):
        raise OSError('disk full')
    monkeypatch.setattr(jail.config.os, 'replace', broken)
    with pytest.raises(OSError):
        jail.config.add_profile('work')
    assert config_file().read_text() == 'version = 1\n'
    assert [p.name for p in config_file().parent.iterdir() if p.name.startswith('.config.') and p.name != '.config.lock'] == []


def test_concurrent_edits_all_land(jail):
    script = (f'import sys; sys.path.insert(0, {str(ROOT / "containers")!r}); import config; '
              'config.add_profile(sys.argv[1])')
    procs = [subprocess.Popen([sys.executable, '-c', script, f'p{i}'], env=os.environ) for i in range(8)]
    assert all(p.wait(timeout=60) == 0 for p in procs)
    assert set(jail.config.load()['profiles']) == {f'p{i}' for i in range(8)}


def test_seeding_refuses_symlinks_and_leaves_no_profile_when_it_fails(jail, monkeypatch, tmp_path):
    secret = tmp_path / 'secret'
    secret.write_text('token')
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / 'settings.json').symlink_to(secret)
    for folder, message in ((seed, 'regular file'), (tmp_path / 'missing', 'not a folder')):
        monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', 'work', '--settings-dir', str(folder)])
        with pytest.raises(ValueError, match=message):
            jail.launcher.main()
        assert not config_file().exists() and not (Path.home() / '.local/share/jail/homes/work').exists()
    (seed / 'settings.json').unlink()
    (seed / 'settings.json').write_text('{}')
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', 'work', '--settings-dir', str(seed)])
    assert jail.launcher.main() == 0  # retrying after the fix works


def test_internal_jail_env_calls_print_no_notice(jail, monkeypatch, project, capsys):

    """jail stop and jail remote go through the real jail_env.main; only the jail-env script prints notices."""
    env = jail.jail_env
    calls = []
    monkeypatch.setattr(env, 'stop', lambda *a, **k: calls.append('stop'))
    monkeypatch.setattr(env, 'remote_control', lambda *a, **k: calls.append('remote') or 0)
    for words in (['stop', str(project)], ['remote', 'off', '--project', str(project)]):
        monkeypatch.setattr(sys, 'argv', ['jail', *words])
        assert jail.launcher.main() == 0
    assert calls == ['stop', 'remote'] and 'is now' not in capsys.readouterr().err


def test_a_settings_folder_swapped_for_a_symlink_after_the_checks_is_refused(jail, monkeypatch, tmp_path):
    """The folder passes plain() and the protected-folder check, then a component becomes a symlink to host
    settings before it's opened: the walk from / with O_NOFOLLOW refuses it."""
    real, host = tmp_path / 'real', tmp_path / 'host-settings'
    for d in (real, host):
        d.mkdir()
    (host / 'settings.json').write_text('{"host": "secret"}')
    swapped = tmp_path / 'swapped'
    swapped.mkdir()

    def checked_then_swapped(folder):
        swapped.rmdir()
        swapped.symlink_to(host)
        return swapped
    monkeypatch.setattr(jail.cli, 'plain', checked_then_swapped)
    monkeypatch.setattr(jail.cli, 'outside_protected', lambda *a: None)
    with pytest.raises(ValueError, match='real directory'):
        jail.cli.seed_files(str(swapped))


def test_a_failed_second_write_still_allows_a_retry(jail, monkeypatch, tmp_path):
    import profiles
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / 'settings.json').write_text('{"a": 1}')
    (seed / 'config.toml').write_text('model = "x"\n')
    real, writes = profiles.write_profile, []

    def flaky(root, rel, text, mode=0o600):
        writes.append(rel)
        if len(writes) == 2:
            raise OSError('disk full')
        return real(root, rel, text, mode)
    monkeypatch.setattr(profiles, 'write_profile', flaky)
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', 'work', '--settings-dir', str(seed)])
    with pytest.raises(OSError):
        jail.launcher.main()
    assert not config_file().exists()
    assert jail.launcher.main() == 0  # the retry adds the missing file and the config entry
    home = Path.home() / '.local/share/jail/homes/work'
    assert (home / '.claude/settings.json').is_file() and (home / '.codex/config.toml').read_text() == 'model = "x"\n'
    assert 'work' in jail.config.load()['profiles']


def test_an_empty_codex_config_is_a_valid_seed(jail, tmp_path):
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / 'config.toml').write_text('')
    assert jail.cli.seed_files(str(seed)) == {'.codex/config.toml': ''}


@pytest.mark.parametrize('command', ['start', 'apps', 'cli'])
def test_a_workspace_pin_outside_login_is_refused_not_ignored(jail, project, command):
    """Only login used --chatgpt-workspace; elsewhere it was accepted and dropped, so a pin silently didn't apply."""
    with pytest.raises(ValueError, match='--chatgpt-workspace is for login only'):
        jail.jail_env.main([command, '--project', str(project), '--chatgpt-workspace', '3f1c2a7e-0b4d-4c8e-9a61-2d5f7e8b9c10'])

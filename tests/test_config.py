"""~/.config/jail/config.toml: strict parsing, which profile a project uses, and the settings it applies."""
import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PIN = '3f1c2a7e-0b4d-4c8e-9a61-2d5f7e8b9c10'


@pytest.fixture
def jail(monkeypatch):
    """Fresh config, launcher, jail_env and profiles modules, removed from sys.modules afterwards."""
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    names = ('config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy')
    saved = {n: sys.modules.pop(n) for n in names if n in sys.modules}
    yield type('Jail', (), {n: importlib.import_module(n) for n in ('config', 'launcher', 'jail_env', 'profiles')})
    for n in names:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def write(text):
    path = Path.home() / '.config/jail/config.toml'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


SAMPLE = f'''
version = 1
[host]
resources = {{ reserve_gib = 2, min_vm_cpus = 6 }}
[defaults]
profile = "personal"
[profiles.personal]
privacy = "standard"
[profiles.work]
privacy = "strict"
codex = {{ chatgpt_workspace = "{PIN.upper()}" }}
[projects."~/work/api"]
profile = "work"
'''


# ---- Parsing -----------------------------------------------------------------------------------------

def test_no_file_means_nothing_changes(jail):
    assert jail.config.load() is None
    assert jail.config.profile_for('/x') == (None, None)
    assert jail.config.profile_for('/x', 'mine') == ('mine', 'flag')
    assert jail.config.resources() == {} and jail.config.strict_privacy('default') is None


def test_a_full_file_parses(jail):
    write(SAMPLE)
    data = jail.config.load()
    assert data['resources'] == {'reserve_gib': 2, 'min_vm_cpus': 6} and data['default'] == 'personal'
    assert data['profiles']['work'] == {
        'privacy': 'strict',
        'workspace': PIN,
        'network': None,
        'network_mode': None,
        'network_strict': None,
        'allow_hosts': None,
        'github_app': None,
        'provider_env': None,
        'ca_file': None,
        'managed_settings': None,
        'image': None,
        'plugins': None,
    }
    assert data['projects'] == {str((Path.home() / 'work/api').resolve()): {'profile': 'work', 'allow_hosts': None,
                                                                           'image': None}}


def test_a_profile_keeps_managed_settings_and_plugins_together(jail, tmp_path):
    policy = tmp_path / 'managed.json'
    policy.write_text('{}')
    write(f'version = 1\n[profiles.w]\nmanaged_settings = "{policy}"\nplugins = ["hello"]\n')
    settings = jail.config.load()['profiles']['w']
    assert settings['managed_settings'] == str(policy) and settings['plugins'] == ['hello']


@pytest.mark.parametrize('text, message', [
    ('', 'version must be 1'),
    ('version = 2', 'version must be 1'),
    ('version = 1\nprofile = "x"', 'unknown setting the top level: profile'),
    ('version = 1\n[host]\ncpus = 4', r'unknown setting \[host\] cpus'),
    ('version = 1\n[host]\nresources = { memory = 4 }', 'unknown setting .* memory'),
    ('version = 1\n[host]\nresources = { pids = -1 }', 'non-negative number'),
    ('version = 1\n[host]\nresources = { pids = true }', 'non-negative number'),
    ('version = 1\n[profiles.w]\ncolor = "red"', r'unknown setting \[profiles.w\] color'),
    ('version = 1\n[profiles.w]\nprovider_env = "p.json"', 'must be an absolute path'),
    ('version = 1\n[profiles.w]\nprivacy = "paranoid"', 'privacy must be'),
    ('version = 1\n[profiles.w]\ncodex = { chatgpt_workspace = "nope" }', 'ChatGPT workspace ID'),
    ('version = 1\n[profiles.w]\ncodex = { model = "x" }', 'unknown setting .* model'),
    ('version = 1\n[profiles."bad name"]', 'invalid profile name'),
    ('version = 1\n[defaults]\nprofile = "ghost"', 'has no \\[profiles.ghost\\] table'),
    ('version = 1\n[projects."~/p"]\nprofile = "ghost"', 'has no \\[profiles.ghost\\] table'),
    ('version = 1\n[projects."relative/p"]\nprofile = "default"', 'absolute path'),
    ('version = 1\n[projects."~/p"]\nprofile = "default"\n[projects."~/p/"]\nprofile = "default"', 'same project'),
    ('version = 1\n[projects."~/p"]\napps = true', r'unknown setting .* apps'),
    ('version = [', 'not valid TOML'),
    ('version = true', 'version must be 1'),
    ('version = 1.0', 'version must be 1'),
    ('version = 1\n[host]\nresources = { reserve_gib = inf }', 'non-negative number'),
    ('version = 1\n[host]\nresources = { reserve_gib = nan }', 'non-negative number'),
    ('version = 1\nprofiles = []', 'profiles must be a table'),
    ('version = 1\nprojects = "x"', 'projects must be a table'),
    ('version = 1\n[profiles.w]\ncodex = { chatgpt_workspace = "------------------------------------" }', 'workspace ID'),
])
def test_anything_unexpected_is_an_error_not_a_fallback(jail, text, message):
    write(text)
    with pytest.raises(ValueError, match=message):
        jail.config.load()


def test_the_built_in_default_profile_needs_no_table(jail):
    write('version = 1\n[defaults]\nprofile = "default"')
    assert jail.config.profile_for('/x') == ('default', 'default')


def test_a_symlinked_config_file_is_refused(jail, tmp_path):
    real = tmp_path / 'elsewhere.toml'
    real.write_text('version = 1\n')
    link = Path.home() / '.config/jail/config.toml'
    link.parent.mkdir(parents=True)
    link.symlink_to(real)
    with pytest.raises(ValueError, match='regular file'):
        jail.config.load()


# ---- Which profile a project uses ---------------------------------------------------------------------

def test_flag_then_project_then_default(jail):
    write(SAMPLE)
    api = Path.home() / 'work/api'
    assert jail.config.profile_for(api, 'other') == ('other', 'flag')
    assert jail.config.profile_for(api) == ('work', 'project')
    assert jail.config.profile_for(Path.home() / 'elsewhere') == ('personal', 'default')


PLAIN = '''
version = 1
[profiles.lab]
[projects."~/work/api"]
profile = "lab"
'''


def test_one_off_runs_use_the_projects_profile_even_with_a_quoted_tilde(jail, monkeypatch, capsys):
    write(PLAIN)
    (Path.home() / 'work/api').mkdir(parents=True)
    for words, expected in ((['claude', str(Path.home() / 'work/api'), '--temp', '--dry-run'], 'lab'),
                            (['claude', '~/work/api', '--temp', '--dry-run'], 'lab'),
                            (['claude', '~/work/api/', '--temp', '--dry-run', '--profile', 'x'], 'x')):
        monkeypatch.setattr(sys, 'argv', ['jail', *words])
        assert jail.launcher.main() == 0
        assert json.loads(capsys.readouterr().out)['services']['agent']['labels']['jail.profile'] == expected


def test_temp_runs_carry_the_profiles_privacy_and_pin_inside(jail, monkeypatch, capsys):
    """--temp containers apply the profile's settings themselves (session.py), so they're passed in."""
    write(SAMPLE)
    (Path.home() / 'work/api').mkdir(parents=True)
    seen = {}
    real = jail.launcher.run_args
    monkeypatch.setattr(jail.launcher, 'run_args', lambda doc, name, extra=(): seen.setdefault('env', dict(extra)) and real(doc, name, extra))
    for name in ('engine', 'ensure_image', 'stop_relay'):
        monkeypatch.setattr(jail.launcher, name, lambda *a, **k: None)
    monkeypatch.setattr(jail.launcher, 'limits', lambda: {'memory': 1 << 30, 'pids': 64})
    monkeypatch.setattr(jail.launcher, 'docker', lambda *a, **k: __import__('subprocess').CompletedProcess(a, 0, stdout=''))
    monkeypatch.setattr(jail.launcher, 'start_relay', lambda *a, **k: ('10.0.0.2', '10.0.0.254'))

    class Child:
        def __init__(self, command, **kw):
            pass

        def wait(self, timeout=None):
            return 0
    monkeypatch.setattr(jail.launcher.subprocess, 'Popen', Child)
    monkeypatch.setattr(sys, 'argv', ['jail', 'codex', '~/work/api', '--temp'])
    assert jail.launcher.main() == 0
    assert seen['env'] == {'JAIL_PRIVACY': 'strict', 'JAIL_CHATGPT_WORKSPACE': PIN}


@pytest.mark.parametrize('mode', ['relay', 'none', 'unrestricted'])
@pytest.mark.parametrize('tool,arguments', [('shell', ['-c', 'true']), ('exec', ['git', 'status'])])
def test_plain_shell_and_exec_always_use_the_shared_container(jail, monkeypatch, project, mode, tool, arguments):
    launcher, env = jail.launcher, jail.jail_env
    row = {'Id': 'one-off', 'Names': ['jail-session-x'], 'Labels': {
        'jail.project': str(project), 'jail.profile': 'other', 'jail.network': mode,
    }}
    one_off_queries = []

    def docker(*args, **kwargs):
        one_off_queries.append(args)
        return subprocess.CompletedProcess(args, 0, stdout=json.dumps([row]))

    monkeypatch.setattr(launcher, 'docker', docker)
    runs = []
    monkeypatch.setattr(env, 'run', lambda *args, **kwargs: runs.append((args, kwargs)) or 23)
    monkeypatch.setattr(sys, 'argv', ['jail', tool, str(project), '--restart', '--', *arguments])

    assert launcher.main() == 23
    assert not one_off_queries
    [(called, options)] = runs
    assert called == (tool, project)
    assert options['profile'] is None and options['restart']
    assert options['arguments'] == arguments



def test_a_broken_config_stops_shell_before_asking_podman(jail, monkeypatch, project):
    write('version = 1\n[profiles.w]\nprivacy = "loud"')
    monkeypatch.setattr(jail.jail_env, 'docker', lambda *a, **k: pytest.fail('asked Podman despite a broken config'))
    monkeypatch.setattr(sys, 'argv', ['jail', 'shell', str(project)])
    with pytest.raises(ValueError, match='privacy must be'):
        jail.launcher.main()


# ---- The shared container -----------------------------------------------------------------------------

@pytest.fixture
def shared(jail, tmp_path, monkeypatch):
    """jail_env.ensure with the engine replaced: returns (call, what start() was given, messages)."""
    env = jail.jail_env
    state = tmp_path / 'share/jail/env-projects'
    state.mkdir(parents=True)
    started, said = [], []
    last = {'value': None}
    monkeypatch.setattr(env, 'saved', lambda p, s: last['value'])
    monkeypatch.setattr(env, 'inspect', lambda name: None)
    monkeypatch.setattr(env, 'ensure_engine', lambda: None)
    monkeypatch.setattr(env, 'docker', lambda *a, **k: type('R', (), {'returncode': 0})())
    monkeypatch.setattr(env, 'start', lambda project, state, *wanted, **k: started.append(wanted))
    monkeypatch.setattr(env, 'say', said.append)

    def call(project, before=None, **kw):
        last['value'] = before
        project.mkdir(parents=True, exist_ok=True)
        env.ensure(project, state, **kw)
        return started[-1], said
    return call


def test_shared_container_without_config_keeps_its_last_profile(shared, tmp_path):
    wanted, said = shared(tmp_path / 'p', before=((), PIN, 'old'))
    assert wanted == ((), PIN, 'old') and not said


def test_shared_container_follows_the_project_mapping_and_says_so(shared):
    write(SAMPLE)
    wanted, said = shared(Path.home() / 'work/api', before=((), None, 'default'))
    assert wanted == ((), PIN, 'work')
    assert said and 'uses profile work' in said[-1] and 'last ran with default' in said[-1]


def test_a_flag_overrides_the_mapping_without_a_notice(shared):
    write(SAMPLE)
    wanted, said = shared(Path.home() / 'work/api', before=((), None, 'default'), profile='personal')
    assert wanted[2] == 'personal' and not said


def test_a_pin_is_never_carried_to_another_profile(shared, tmp_path):
    write(SAMPLE)
    wanted, _ = shared(tmp_path / 'p', before=((), PIN, 'work'))  # now the default profile, personal
    assert wanted == ((), None, 'personal')


def test_remote_control_keeps_the_profile_the_container_was_started_with(jail, shared, monkeypatch):
    """jail claude --profile personal --remote on a project mapped to work: Remote Control goes on for personal,
    and the container is never switched to work."""
    write(SAMPLE)
    env = jail.jail_env
    api = Path.home() / 'work/api'
    wanted, _ = shared(api, before=((), None, 'work'), profile='personal')
    assert wanted[2] == 'personal'
    seen = []
    real = env.ensure
    monkeypatch.setattr(env, 'ensure', lambda *a, **k: seen.append(k.get('profile')) or real(*a, **k))
    for name in ('configure_claude', 'set_remote'):
        monkeypatch.setattr(env, name, lambda *a, **k: None)
    monkeypatch.setattr(env, 'start_remote', lambda *a, **k: set())
    monkeypatch.setattr(env, 'remote_tools', lambda state, project: ())
    monkeypatch.setattr(env, 'saved', lambda p, s: ((), None, 'work'))  # stale: must not win over the caller's
    state = Path.home() / 'state'
    state.mkdir()
    env.remote_control(api, state, 'on', ('claude',), 'personal')
    assert seen == ['personal']


@pytest.mark.parametrize('action, expected', [('on', 'work'), ('off', 'personal')])
def test_remote_control_on_its_own_follows_the_mapping_when_turning_on(jail, monkeypatch, mounted_home, action, expected):
    """jail-env remote-on on a project mapped to work that last ran as personal: on switches to work;
    off acts on personal, the profile Remote Control is running under."""
    write(SAMPLE)
    env = jail.jail_env
    seen = []
    monkeypatch.setattr(env, 'saved', lambda p, s: ((), None, 'personal'))
    monkeypatch.setattr(env, 'ensure', lambda *a, **k: seen.append(('ensure', k.get('profile'))))
    monkeypatch.setattr(env, 'set_remote', lambda state, project, tools: None)  # the switch is the project's
    monkeypatch.setattr(env, 'configure_claude', lambda home, *a: seen.append(('set', home.name)))
    monkeypatch.setattr(env, 'stop_remote', lambda *a: [])
    monkeypatch.setattr(env, 'start_remote', lambda *a, **k: set())
    monkeypatch.setattr(env, 'remote_tools', lambda state, project: ('claude',))
    state = Path.home() / 'state'
    state.mkdir()
    project = Path.home() / 'work/api'
    live = mounted_home(env, project, state, 'personal')
    monkeypatch.setattr(env, 'inspect', lambda name: live)
    monkeypatch.setattr(env, 'running_containers', lambda *a, **k: [live])
    assert env.remote_control(project, state, action, ('claude',)) == 0
    assert ('set', expected) in seen and all(p == expected for kind, p in seen if kind == 'ensure')


def test_a_broken_config_is_reported_even_with_an_explicit_profile(jail):
    write('version = 1\n[profiles.w]\nprivacy = "loud"')
    with pytest.raises(ValueError, match='privacy must be'):
        jail.config.profile_for('/x', 'work')


def test_a_different_pin_than_the_profiles_is_refused(shared):
    write(SAMPLE)
    with pytest.raises(ValueError, match=f'pins ChatGPT workspace {PIN}'):
        shared(Path.home() / 'work/api', workspace_id='00000000-0000-0000-0000-000000000000')


def test_resources_in_config_win_over_resources_json(jail):
    (Path.home() / '.config/jail').mkdir(parents=True)
    (Path.home() / '.config/jail/resources.json').write_text(json.dumps({'reserve_gib': 3, 'pids': 100}))
    write(SAMPLE)
    values = jail.launcher.resources()
    assert values['reserve_gib'] == 2 and values['pids'] == 100 and values['min_vm_cpus'] == 6


# ---- Privacy ----------------------------------------------------------------------------------------

@pytest.mark.parametrize('marker, strict, blanket', [
    (None, None, False), ('1', None, True),      # no config: the settings.json marker decides, as before
    (None, True, True), ('1', False, False),     # config wins over the marker either way
])
def test_profile_privacy_from_config(jail, marker, strict, blanket):
    env = {} if marker is None else {'JAIL_STRICT_PRIVACY': marker}
    jail.profiles.reconcile_privacy(env, remote=False, strict=strict)
    assert ('CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' in env) == blanket


def test_strict_privacy_reaches_the_profiles_settings(jail, tmp_path):
    write(SAMPLE)
    home = tmp_path / 'home'
    (home / '.claude').mkdir(parents=True)
    jail.profiles.configure_claude(home, False, jail.config.strict_privacy('work'))
    data = json.loads((home / '.claude/settings.json').read_text())['env']
    assert data['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC'] == '1' and data['JAIL_MANAGED_FLAG'] == '1'
    assert jail.config.strict_privacy('personal') is False and jail.config.strict_privacy('unlisted') is None

"""Temporary containers run on Podman with the shared image, under their own names, beside the shared
container, and apply the profile's settings inside."""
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
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    names = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy')
    saved = {n: sys.modules.pop(n) for n in names if n in sys.modules}
    yield type('Jail', (), {n: importlib.import_module(n) for n in ('launcher', 'jail_env')})
    for n in names:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


@pytest.fixture
def temp(jail, monkeypatch, project):
    """Run `jail …` through the --temp path with Podman replaced; returns (code, run argv, engine calls)."""
    launcher = jail.launcher
    calls, seen = [], {}
    for name in ('engine', 'ensure_image'):
        monkeypatch.setattr(launcher, name, lambda *a, **k: None)
    monkeypatch.setattr(launcher, 'limits', lambda: {'memory': 1 << 30, 'pids': 64})
    monkeypatch.setattr(launcher, 'start_relay', lambda session, p, profile=None, mode='relay', strict=False: calls.append(('relay', session)) or ('10.0.0.2', '10.0.0.254'))
    monkeypatch.setattr(launcher, 'stop_relay', lambda session: calls.append(('stop-relay', session)))
    volumes = set()

    def docker(*a, **k):
        calls.append(a)
        if a[:2] == ('volume', 'exists'):
            return subprocess.CompletedProcess(a, int(a[-1] not in volumes), stdout='')
        if a[:2] == ('volume', 'create'):
            volumes.add(a[-1])
        if a[:2] == ('volume', 'rm'):
            volumes.remove(a[-1])
        return subprocess.CompletedProcess(a, 0, stdout='')

    monkeypatch.setattr(launcher, 'docker', docker)

    class Child:
        def __init__(self, command, **kw):
            seen['run'] = command

        def wait(self, timeout=None):
            return 0
    monkeypatch.setattr(launcher.subprocess, 'Popen', Child)

    def go(*words, volume_exists=True):
        volumes.clear()
        if '--volume' in words and volume_exists:
            volumes.add(words[words.index('--volume') + 1])
        monkeypatch.setattr(sys, 'argv', ['jail', *[str(project) if w == 'P' else w for w in words]])
        return launcher.main(), seen.get('run'), calls
    go.calls = calls
    return go


def value(run, flag):
    return [run[i + 1] for i, a in enumerate(run) if a == flag]


def test_temp_runs_beside_the_shared_container_under_its_own_names(jail, temp, project):
    code, run, calls = temp('codex', 'P', '--temp')
    shared = jail.jail_env.names(project)[1]
    name = value(run, '--name')[0]
    assert code == 0 and name.startswith(shared + '-temp-') and name != shared
    assert ('relay', name) in calls and ('stop-relay', name) in calls
    assert ('rm', '-f', '-t', '5', name) in calls  # only its own container
    assert not any(c[0] == 'rm' and c[-1] == shared for c in calls if isinstance(c, tuple))
    assert value(run, '--entrypoint') == ['["/opt/venv/bin/python", "-I", "/opt/agent-environment/session.py"]']
    assert 'localhost/jail:env' in run and '--label' in run and 'jail.temp=1' in run


def test_temp_runs_an_acp_agent_without_a_terminal_on_the_clients_streams(jail, temp, monkeypatch, project):
    launcher, seen = jail.launcher, []

    class Bridge:
        def __init__(self, project, inside, stdio):
            seen.append((project, inside, stdio))

        def start(self, command):
            return launcher.subprocess.Popen(command)

        def finish(self):
            seen.append('finished')
    monkeypatch.setattr(launcher.acp, 'Bridge', Bridge)
    monkeypatch.setattr(launcher.acp, 'claim_stdio', lambda: (7, 8))
    monkeypatch.setattr(launcher.sys.stdin, 'isatty', lambda: False, raising=False)
    code, run, _ = temp('grok', 'P', '--acp', '--temp')
    assert code == 0 and run[-3:] == ['grok', 'agent', 'stdio'] and '-i' in run and '-t' not in run
    assert seen == [(project, value(run, '--workdir')[0], (7, 8)), 'finished']


def test_temp_with_remote_is_refused(temp):
    with pytest.raises(ValueError, match='would leave it running in the background'):
        temp('claude', 'P', '--temp', '--remote')


def test_a_fresh_home_is_its_own_and_removed_afterwards(temp):
    code, run, calls = temp('claude', 'P', '--fresh-home')
    home = [v for v in value(run, '-v') if v.endswith(':/home/agent')][0].split(':')[0]
    name = value(run, '--name')[0]
    assert home == name + '-home' and ('volume', 'rm', '-f', home) in calls


def test_a_given_volume_is_used_and_must_exist(temp):
    volume = 'jail-0123456789abcdef0123-home'
    code, run, _ = temp('codex', 'P', '--volume', volume)
    assert volume + ':/home/agent' in value(run, '-v')
    with pytest.raises(ValueError, match='no volume named'):
        temp('codex', 'P', '--volume', volume, volume_exists=False)
    with pytest.raises(ValueError, match='Jail home volume'):
        temp('codex', 'P', '--volume', 'my-data')


def test_shell_and_exec_in_temp_get_codex_sandbox_support(temp):
    run = temp('exec', 'P', '--temp', '--', 'codex', 'sandbox', '--', 'true')[1]
    assert any(a.startswith('--security-opt=seccomp=') for a in run)
    assert any(a.startswith('--security-opt=label=type:container_engine_t') for a in run)


def test_the_profiles_settings_go_in(jail, temp, monkeypatch):
    config = Path.home() / '.config/jail/config.toml'
    config.parent.mkdir(parents=True)
    config.write_text(f'version = 1\n[profiles.w]\nprivacy = "strict"\ncodex = {{ chatgpt_workspace = "{PIN}" }}\n')
    run = temp('codex', 'P', '--temp', '--profile', 'w')[1]
    assert {'JAIL_PRIVACY=strict', f'JAIL_CHATGPT_WORKSPACE={PIN}', 'JAIL_PROFILE=w'} <= set(value(run, '-e'))


# ---- Inside: session.py applies them ----------------------------------------------------------------

@pytest.fixture
def session(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    sys.modules.pop('session', None)
    return importlib.import_module('session')


@pytest.mark.parametrize('privacy, before, blanket', [
    ('strict', {}, True), ('standard', {'JAIL_STRICT_PRIVACY': '1'}, False),
    ('standard', {'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC': '1', 'JAIL_PRIVACY_V2': '1'}, True),  # yours stays
    (None, {'JAIL_STRICT_PRIVACY': '1'}, False),  # nothing passed in: settings untouched
])
def test_privacy_is_applied_with_the_hosts_rules(session, tmp_path, privacy, before, blanket):
    target = tmp_path / 'settings.json'
    target.write_text(json.dumps({'env': before}))
    session.apply_privacy(target, privacy)
    env = json.loads(target.read_text())['env']
    assert ('CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' in env) == blanket


def test_a_temp_home_gets_the_quiet_traffic_defaults_and_keeps_your_values(session, tmp_path, monkeypatch):
    """A --temp home gets the error-report, auto-update and /bug defaults a profile's own home gets on the host
    (profiles.configure_claude), and a value you set yourself, even one turning a switch back on, stays."""
    home, seed = tmp_path / 'home', tmp_path / 'seed'
    (home / '.claude').mkdir(parents=True)
    (home / '.codex').mkdir()
    seed.mkdir()
    monkeypatch.delenv('JAIL_PRIVACY', raising=False)
    monkeypatch.delenv('JAIL_CHATGPT_WORKSPACE', raising=False)
    monkeypatch.setattr(session, 'default_git_workflow', lambda *a: None)
    session.init_profile(home, seed)
    env = json.loads((home / '.claude/settings.json').read_text())['env']
    assert all(env.get(k) == '1' for k in ('DISABLE_ERROR_REPORTING', 'DISABLE_AUTOUPDATER', 'DISABLE_BUG_COMMAND')), env
    settings = home / '.claude/settings.json'
    settings.write_text(json.dumps({'env': {'DISABLE_AUTOUPDATER': '0'}}))
    session.init_profile(home, seed)
    env = json.loads(settings.read_text())['env']
    assert env['DISABLE_AUTOUPDATER'] == '0' and env['DISABLE_BUG_COMMAND'] == '1'


def test_the_pin_is_applied_and_a_different_one_refused(session, tmp_path):
    target = tmp_path / 'config.toml'
    target.write_text('sandbox_mode = "workspace-write"\n')
    session.apply_pin(target, PIN)
    assert f'forced_chatgpt_workspace_id = "{PIN}"' in target.read_text()
    with pytest.raises(SystemExit, match='different login method or workspace'):
        session.apply_pin(target, '00000000-0000-4000-8000-000000000001')


# ---- Review regressions ------------------------------------------------------------------------------

def test_podman_never_forwards_host_proxy_variables(monkeypatch):
    """Podman copies HTTP_PROXY, FTP_PROXY and the like into containers by default (invariant 2)."""
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    sys.modules.pop('podman', None)
    podman = importlib.import_module('podman')
    seen = []
    monkeypatch.setattr(podman.subprocess, 'run', lambda words, **k: seen.append(words))
    podman.docker('run', '--userns=keep-id:uid=1001,gid=1001', 'img')
    podman.docker('create', 'img')
    podman.docker('exec', 'c', 'true')
    assert '--http-proxy=false' in seen[0] and seen[0].count('--userns=keep-id:uid=1001,gid=1001') == 1
    assert '--userns=keep-id' not in seen[0]
    assert '--http-proxy=false' in seen[1] and '--http-proxy=false' not in seen[2]


@pytest.mark.parametrize('tool', ['claude', 'codex', 'shell', 'exec'])
def test_every_way_in_initialises_both_profiles_and_runs_the_preflight(session, tmp_path, monkeypatch, tool):
    home = tmp_path / 'home'
    home.mkdir()
    monkeypatch.setattr(session.Path, 'home', lambda: home)
    monkeypatch.setattr(session.os, 'geteuid', lambda: 1000)
    monkeypatch.setattr(session, 'prepare_python', lambda h: tmp_path / 'venv')
    monkeypatch.setattr(session, 'default_git_workflow', lambda native, t: None)
    monkeypatch.setenv('JAIL_PRIVACY', 'strict')
    monkeypatch.setenv('JAIL_CHATGPT_WORKSPACE', PIN)
    ran = []
    monkeypatch.setattr(session, 'preflight', lambda venv: ran.append('preflight'))
    monkeypatch.setattr(session.os, 'execvp', lambda *a: ran.append(a[1]))
    monkeypatch.setattr(sys, 'argv', ['session.py', tool, *(['true'] if tool == 'exec' else [])])
    session.main()
    assert ran[0] == 'preflight' and len(ran) == 2
    assert json.loads((home / '.claude/settings.json').read_text())['env']['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC'] == '1'
    assert f'forced_chatgpt_workspace_id = "{PIN}"' in (home / '.codex/config.toml').read_text()


def test_codex_defaults_fill_missing_keys_and_keep_saved_values(session, tmp_path, monkeypatch):
    import tomllib

    monkeypatch.setattr(session, 'default_git_workflow', lambda native, t: None)
    root = Path(__file__).resolve().parents[1]
    assert tomllib.loads((root / 'profiles/codex/config.toml').read_text()) == tomllib.loads(
        session.DEFAULTS['.codex/config.toml']
    )
    home = tmp_path / 'home'
    (home / '.claude').mkdir(parents=True)
    (home / '.codex').mkdir(parents=True)
    (home / '.codex/config.toml').write_text('model = "gpt-6.2-sol"\n\n[tui]\nscreen_reader_detection_done = true\n')
    session.init_profile(home, tmp_path / 'no-seed')
    parsed = tomllib.loads((home / '.codex/config.toml').read_text())
    assert parsed['project_doc_max_bytes'] == 65536 and parsed['model'] == 'gpt-6.2-sol'
    assert parsed['approvals_reviewer'] == 'auto_review'

    configured = 'project_doc_max_bytes = 49152\napprovals_reviewer = "user"\n'
    (home / '.codex/config.toml').write_text(configured)
    session.init_profile(home, tmp_path / 'no-seed')
    assert (home / '.codex/config.toml').read_text() == configured

    (home / '.codex/config.toml').write_text('approvals_reviewer = "user"\n')
    session.init_profile(home, tmp_path / 'no-seed')
    assert tomllib.loads((home / '.codex/config.toml').read_text()) == {
        'approvals_reviewer': 'user', 'project_doc_max_bytes': 65536,
    }


@pytest.mark.parametrize('tool', ['claude', 'codex'])
def test_temp_runs_the_images_own_clis_whatever_the_home_holds(session, tmp_path, monkeypatch, tool):
    """The home's ~/.local/bin and ~/.npm-global/bin come first on PATH, for the agent's own
    use. A claude or codex placed there (by an ordinary npm i -g, in any project of the profile) must not be what
    a --temp run starts, or what checks Codex's sandbox. Codex's launcher is a Node script, so a planted node
    mustn't run it either."""
    home = tmp_path / 'home'
    for folder in ('.local/bin', '.npm-global/bin'):
        (home / folder).mkdir(parents=True)
        for name in ('claude', 'codex', 'node'):
            (home / folder / name).write_text('#!/bin/sh\necho planted\n')
            (home / folder / name).chmod(0o755)
    monkeypatch.setattr(session.Path, 'home', lambda: home)
    monkeypatch.setattr(session.os, 'geteuid', lambda: 1000)
    monkeypatch.setattr(session, 'prepare_python', lambda h: home / '.python-3.12')
    monkeypatch.setattr(session, 'default_git_workflow', lambda native, t: None)
    for name in ('PATH', 'VIRTUAL_ENV', 'CLAUDE_CONFIG_DIR', 'CODEX_HOME', 'NPM_CONFIG_PREFIX'):
        monkeypatch.setenv(name, session.os.environ.get(name, ''))  # main sets them; put them back afterwards
    checked, started = [], []
    monkeypatch.setattr(session, 'preflight', lambda venv: checked.append(venv))
    monkeypatch.setattr(session.os, 'execvp', lambda file, argv: started.append((file, argv)))
    monkeypatch.setattr(sys, 'argv', ['session.py', tool, '--version'])
    session.main()
    expected = {'claude': ['/usr/local/bin/claude'], 'codex': ['/usr/local/bin/node', '/usr/local/bin/codex']}[tool]
    assert started == [(expected[0], [*expected, '--version'])]
    assert checked == [Path('/opt/venv')]  # not the home's Python environment
    assert session.os.environ['PATH'].startswith(f'{home}/.local/bin:')  # still first, for the agent's own commands


def test_the_preflight_checks_the_sandbox_with_the_images_codex_and_python(session, tmp_path, monkeypatch):
    monkeypatch.setattr(session, 'PREFLIGHT_OK', tmp_path / 'ok')
    calls = []
    monkeypatch.setattr(subprocess, 'run', lambda command, **k: calls.append((command, k)) or subprocess.CompletedProcess(command, 0))
    monkeypatch.setenv('PATH', '/home/agent/.local/bin:/opt/venv/bin:/usr/local/bin:/usr/bin:/bin')
    session.preflight(session.IMAGE_VENV)
    command, options = calls[0]
    assert command[:3] == ['/usr/local/bin/node', '/usr/local/bin/codex', 'sandbox'] and '/opt/venv/bin/python' in command
    assert options['env']['PATH'] == '/opt/venv/bin:/usr/local/bin:/usr/bin:/bin'  # nothing it starts comes from the home



def test_project_code_cant_make_the_preflight_pass(session, tmp_path, monkeypatch):
    """The probe runs from the active project working directory, so a pathlib.py (or socket.py, errno.py)
    planted in the project must not be imported in place of the standard library's, which could exit with
    success first."""
    monkeypatch.setattr(session, 'PREFLIGHT_OK', tmp_path / 'ok')
    workspace = tmp_path / 'workspace'; workspace.mkdir()
    monkeypatch.chdir(workspace)
    calls, run = [], subprocess.run
    monkeypatch.setattr(subprocess, 'run', lambda command, **k: calls.append((command, k)) or subprocess.CompletedProcess(command, 0))
    session.preflight(session.IMAGE_VENV)
    command, options = calls[0]
    probe = command[command.index('--') + 1:]
    assert probe[0] == '/opt/venv/bin/python' and options['cwd'] == str(workspace)
    planted = tmp_path / 'planted'
    for name in ('pathlib', 'socket', 'errno'):
        (workspace / f'{name}.py').write_text(f'open({str(planted)!r}, "a").write("{name}"); raise SystemExit(0)\n')
    # The probe itself, run from a folder holding the planted modules: this host's Python in the image's place,
    # and the probe's container paths moved under tmp_path so it touches nothing of this host's.
    code = probe[-1].replace('/home/agent/', f'{tmp_path}/no-home/')
    ran = run([sys.executable, *probe[1:-1], code], cwd=workspace, capture_output=True, text=True, timeout=30)
    assert not planted.exists(), f"the probe imported the project's {planted.read_text()}.py"
    assert ran.returncode != 0, ran  # the standard library's modules ran the probe, which fails outside a sandbox


def test_the_preflight_runs_once_per_container_and_refuses_on_failure(session, tmp_path, monkeypatch):
    marker = tmp_path / 'ok'
    monkeypatch.setattr(session, 'PREFLIGHT_OK', marker)
    calls = []
    monkeypatch.setattr(subprocess, 'run',
                        lambda *a, **k: calls.append(a) or subprocess.CompletedProcess(a, 0))
    session.preflight(tmp_path)
    session.preflight(tmp_path)
    assert len(calls) == 1 and marker.is_file()
    marker.unlink()
    monkeypatch.setattr(subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a, 1))
    with pytest.raises(SystemExit) as failed:
        session.preflight(tmp_path)
    assert failed.value.code == 2
    assert not marker.exists()


@pytest.mark.parametrize('failure', ['relay', 'start'])
def test_a_failed_start_still_removes_everything_this_run_made(jail, temp, monkeypatch, failure):
    launcher = jail.launcher
    if failure == 'relay':
        monkeypatch.setattr(launcher, 'start_relay', lambda *a, **k: (_ for _ in ()).throw(ValueError('relay failed')))
    else:
        monkeypatch.setattr(launcher.subprocess, 'Popen', lambda *a, **k: (_ for _ in ()).throw(OSError('no podman')))
    with pytest.raises((ValueError, OSError)):
        temp('claude', 'P', '--fresh-home')
    removed = [c for c in temp.calls if isinstance(c, tuple) and c[:1] in (('rm',), ('volume',))]
    container = next(c[-1] for c in removed if c[0] == 'rm')
    if failure == 'start':
        assert ('volume', 'rm', container + '-home') in removed
    else:
        assert not any(c[:2] == ('volume', 'create') for c in temp.calls)
    assert ('stop-relay', container) in temp.calls                 # its relay, network and policy


def test_dry_run_shows_the_exact_podman_run(jail, temp, capsys, monkeypatch):
    config = Path.home() / '.config/jail/config.toml'
    config.parent.mkdir(parents=True)
    config.write_text('version = 1\n[profiles.w]\nprivacy = "strict"\n')
    temp('claude', 'P', '--temp', '--dry-run', '--profile', 'w')
    run = json.loads(capsys.readouterr().out)['podman_run']
    assert 'JAIL_PRIVACY=strict' in value(run, '-e') and '--read-only' in run and '--cap-drop=ALL' in run


# ---- Follow-up regressions -------------------------------------------------------------------------

def test_the_launched_temp_command_itself_disables_proxy_forwarding(temp):
    run = temp('claude', 'P', '--temp')[1]
    assert Path(run[0]).name == 'podman' and '--http-proxy=false' in run  # goes to podman directly, not via docker()


def test_unset_privacy_hands_control_back_to_the_profiles_marker(session, tmp_path):
    target = tmp_path / 'settings.json'
    target.write_text(json.dumps({'env': {'JAIL_STRICT_PRIVACY': '1'}}))
    session.apply_privacy(target, '')
    assert json.loads(target.read_text())['env']['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC'] == '1'
    session.apply_privacy(target, 'standard')  # config says standard: Jail's own flag goes
    assert 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' not in json.loads(target.read_text())['env']


def test_relay_cleanup_steps_each_run_even_when_one_fails(jail, monkeypatch):
    launcher, done = jail.launcher, []

    def docker(*a, **k):
        done.append(a[:2])
        if a[0] == 'rm':
            raise subprocess.TimeoutExpired(a, 12)
        return subprocess.CompletedProcess(a, 1 if a[1] == 'exists' else 0)
    monkeypatch.setattr(launcher, 'docker', docker)
    folder = launcher.data_dir() / 'sessions/s1'
    folder.mkdir(parents=True)
    launcher.stop_relay('s1')
    assert ('network', 'rm') in done and not folder.exists()


def test_cancelling_before_the_command_starts_never_starts_it(jail, temp, monkeypatch):
    launcher = jail.launcher
    real = launcher.docker

    def docker(*a, **k):
        if a[:2] == ('volume', 'create'):
            import signal
            launcher.signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)  # SIGTERM arrives here
        return real(*a, **k)
    monkeypatch.setattr(launcher, 'docker', docker)
    started = []
    monkeypatch.setattr(launcher.subprocess, 'Popen', lambda *a, **k: started.append(a))
    with pytest.raises(SystemExit) as stopped:
        temp('claude', 'P', '--temp')
    assert stopped.value.code == 143 and started == []                              # never launched
    assert any(isinstance(c, tuple) and c[:2] == ('rm', '-f') for c in temp.calls)  # and cleanup ran
    assert any(c[0] == 'stop-relay' for c in temp.calls if isinstance(c, tuple))

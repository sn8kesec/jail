"""Every jail command, flag and choice reaches the code it names, and the desktop apps' written ProxyCommand
lines and bin/jail keep working."""
import importlib
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def jail(monkeypatch):
    """Fresh launcher and jail_env modules, removed from sys.modules again afterwards."""
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    names = ('launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy')
    saved = {n: sys.modules.pop(n) for n in names if n in sys.modules}
    launcher, env = importlib.import_module('launcher'), importlib.import_module('jail_env')
    yield launcher, env
    for n in names:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def record(calls, name, value=0):
    def handler(*a, **k):
        calls.append((name, a, k))
        return value
    return handler


@pytest.fixture
def dispatch(jail, monkeypatch, project):
    """Run `jail …` with every handler replaced by a recorder; returns (exit code, recorded calls).
    'P' in the words stands for a real project directory."""
    launcher, env = jail
    calls = []
    for name in ('setup', 'link', 'ps', 'build_image', 'policy_command', 'github_command'):
        monkeypatch.setattr(launcher, name, record(calls, name))
    for name in ('engine', 'engine_basic', 'podman_machine'):
        monkeypatch.setattr(launcher, name, lambda: None)
    fake = {'services': {'agent': {'labels': {}, 'environment': {}, 'volumes': [], 'working_dir': '/workspace',
                                   'image': 'i', 'command': []}},
            'volumes': {'home': {'name': 'h'}, 'scratch': {'name': 's'}}}
    monkeypatch.setattr(launcher, 'plan', lambda *a, **k: calls.append(('plan', a, k)) or fake)
    monkeypatch.setattr(env, 'main', record(calls, 'jail_env.main'))
    monkeypatch.setattr(env, 'run', record(calls, 'jail_env.run'))
    monkeypatch.setattr(env, 'login', record(calls, 'jail_env.login'))

    def go(*words):
        monkeypatch.setattr(sys, 'argv', ['jail', *[str(project) if w == 'P' else w for w in words]])
        return launcher.main(), calls
    return go


def plan_arg(i, value):
    """plan(tool, project, profile, image, inputs, settings_dir, provider_env, ca_file, arguments, network, session)"""
    return lambda a, k: a[i] == value


JAIL_CASES = [
    # (words, handler, check)
    (('setup',), 'setup', lambda a, k: a[0].source is None),
    (('setup', '--from', '/src', '--allow-dirty'), 'setup', lambda a, k: a[0].source == '/src' and a[0].allow_dirty),
    (('link',), 'link', None),
    (('ps',), 'ps', None),
    (('build',), 'build_image', lambda a, k: a == ('localhost/jail:env',)),
    (('build', '--image', 'x', '--connection', 'c'), 'build_image', lambda a, k: a == ('x',)),
    (('github', 'configure', '--app-id', '1', '--installation-id', '2', '--key', 'k.pem'), 'github_command',
     lambda a, k: (a[0].github_action, a[0].app_id, a[0].installation_id, a[0].key) == ('configure', 1, 2, 'k.pem')),
    (('github', 'bind', '--repo', 'o/r', '--permission', 'issues=write', '--assignee', 'me', '--project', 'P'),
     'github_command', lambda a, k: a[0].repo == ['o/r'] and a[0].permission == ['issues=write'] and a[0].assignee == 'me'),
    (('github', 'status', '--project', 'P'), 'github_command', lambda a, k: a[0].github_action == 'status'),
    (('github', 'off', '--project', 'P'), 'github_command', lambda a, k: a[0].github_action == 'off'),
    (('stop', 'P'), 'jail_env.main', lambda a, k: a[0][0] == 'stop'),
    (('stop', 'P', '--remote'), 'jail_env.main', lambda a, k: a[0][0] == 'stop'),
    (('stop', 'P', '--apps', '--connection', 'c'), 'jail_env.main', lambda a, k: a[0][0] == 'off'),
    (('claude', 'P'), 'jail_env.run', lambda a, k: a[0] == 'claude' and not k['interactive']),
    (('codex', 'P', '-i'), 'jail_env.run', lambda a, k: a[0] == 'codex' and k['interactive']),
    (('claude', 'P', '--apps'), 'jail_env.run', lambda a, k: k['apps'] is True),
    (('codex', 'P', '--remote'), 'jail_env.run', lambda a, k: k['remote'] is True),
    (('claude', 'P', '--profile', 'work'), 'jail_env.run', lambda a, k: k['profile'] == 'work'),
    (('claude', 'P', '--network', 'relay'), 'jail_env.run', None),
    (('codex', 'P', '--', 'resume'), 'jail_env.run', lambda a, k: k['arguments'] == ['resume']),
    (('claude', '-i', 'P'), 'jail_env.run', lambda a, k: a[0] == 'claude' and k['interactive']),
    (('codex', '--profile', 'work', 'P', '--', 'resume'), 'jail_env.run',
     lambda a, k: a[0] == 'codex' and k['profile'] == 'work' and k['arguments'] == ['resume']),
    (('shell', 'P'), 'jail_env.run', lambda a, k: a[0] == 'shell' and k['arguments'] == []),
    (('exec', 'P', '--', 'git', 'status'), 'jail_env.run', lambda a, k: a[0] == 'exec' and k['arguments'] == ['git', 'status']),
    (('codex', 'P', '--network', 'none', '--dry-run'), 'plan', plan_arg(9, 'none')),
    (('codex', 'P', '--network', 'unrestricted', '--dry-run'), 'plan', plan_arg(9, 'unrestricted')),
    (('claude', 'P', '--input', '/in', '--dry-run'), 'plan', plan_arg(4, ['/in'])),
    (('claude', 'P', '--settings-dir', '/s', '--dry-run'), 'plan', plan_arg(5, '/s')),
    (('claude', 'P', '--provider-env', '/p', '--dry-run'), 'plan', plan_arg(6, '/p')),
    (('claude', 'P', '--ca-file', '/c', '--dry-run'), 'plan', plan_arg(7, '/c')),
    (('claude', 'P', '--image', 'x', '--dry-run'), 'plan', plan_arg(3, 'x')),
    (('claude', 'P', '--temp', '--connection', 'c', '--dry-run'), 'plan',
     lambda a, k: os.environ['JAIL_PODMAN_CONNECTION'] == 'c'),
]


@pytest.mark.parametrize('words, handler, check', JAIL_CASES, ids=[' '.join(c[0]) for c in JAIL_CASES])
def test_jail_entry_points(dispatch, words, handler, check):
    code, calls = dispatch(*words)
    assert code == 0
    hits = [(a, k) for name, a, k in calls if name == handler]
    assert hits, (words, calls)
    if check:
        assert check(*hits[-1]), (words, hits[-1])


def test_jail_stop_passes_both_teardown_flags_to_one_call(dispatch):
    _, calls = dispatch('stop', 'P', '--remote', '--apps')
    [arguments] = [call[1][0] for call in calls if call[0] == 'jail_env.main']
    assert arguments[0] == 'off' and '--remote' in arguments


@pytest.mark.parametrize(('words', 'handler', 'project_index'), [
    (('claude', 'P'), 'jail_env.run', 1),
    (('codex', 'P', '--login'), 'jail_env.login', 0),
])
def test_shared_commands_pass_the_checked_project_identity(dispatch, project, words, handler, project_index):
    code, calls = dispatch(*words)
    [(args, kwargs)] = [(a, k) for name, a, k in calls if name == handler]
    checked = project.stat()
    assert code == 0 and args[project_index] == project.resolve()
    assert kwargs['project_identity'] == (checked.st_dev, checked.st_ino)


@pytest.mark.parametrize('word', ['run', 'migrate', 'nonsense'])
def test_an_unknown_command_says_so_without_listing_run(dispatch, word, capsys):
    with pytest.raises(SystemExit):
        dispatch(word, 'claude')
    err = capsys.readouterr().err
    assert f"unknown command '{word}'" in err and "'run'," not in err



# ---- Help examples and the separator hint -------------------------------------------------------------

@pytest.mark.parametrize('words, examples', [
    ((), ['jail claude -i ', 'jail codex --login', 'jail claude -i -- --help', '--login is for Codex only']),
    (('claude',), ['jail claude -i ', 'jail claude -i -- --help', '--login is for jail codex only']),
    (('codex',), ['jail codex -i ', 'jail codex --login', 'jail codex -i -- --help']),
])
def test_help_shows_start_open_and_separator_examples(dispatch, capsys, words, examples):
    with pytest.raises(SystemExit) as exit:
        dispatch(*words, '--help')
    out = capsys.readouterr().out
    assert exit.value.code == 0
    assert 'examples:' in out and all(e in out for e in examples), out
    assert 'this run only' not in out


def test_tool_help_does_not_show_another_tools_examples(dispatch, capsys):
    with pytest.raises(SystemExit):
        dispatch('shell', '--help')
    assert 'examples:' not in capsys.readouterr().out


@pytest.mark.parametrize('tool', ['claude', 'codex'])
def test_bare_dispatch_and_arguments_after_the_separator_are_unchanged(dispatch, tool):
    code, calls = dispatch(tool, 'P')
    [(a, k)] = [(a, k) for name, a, k in calls if name == 'jail_env.run']
    assert code == 0 and a[0] == tool and k['arguments'] == [] and not k['interactive']
    trailing = ['--help', '--model', 'x', '-i', 'photo.png', '--', 'literal']
    code, calls = dispatch(tool, 'P', '-i', '--', *trailing)
    [(a, k)] = [(a, k) for name, a, k in calls if name == 'jail_env.run'][1:]
    assert code == 0 and k['interactive'] and k['arguments'] == trailing


@pytest.mark.parametrize('tool', ['claude', 'codex'])
def test_unknown_option_for_a_bundled_agent_adds_one_hint(dispatch, capsys, tool):
    with pytest.raises(SystemExit) as exit:
        dispatch(tool, 'P', '--model', 'secret-value')
    err = capsys.readouterr().err
    assert exit.value.code == 2
    assert 'unrecognized arguments: --model' in err
    assert err.count('go after --') == 1 and f'jail {tool} -i -- --help' in err
    hint = next(line for line in err.splitlines() if 'go after --' in line)
    assert '--model' not in hint and 'secret-value' not in hint


@pytest.mark.parametrize('tool', ['claude', 'codex'])
@pytest.mark.parametrize('extra', ['extra', '-', '-1', 'a prompt -flag'])
def test_an_extra_positional_for_a_bundled_agent_has_no_hint(dispatch, capsys, tool, extra):
    with pytest.raises(SystemExit) as exit:
        dispatch(tool, 'P', extra)
    err = capsys.readouterr().err
    assert exit.value.code == 2 and f'unrecognized arguments: {extra}' in err
    assert 'go after --' not in err


@pytest.mark.parametrize('tool', ['shell', 'exec'])
def test_unknown_option_for_shell_and_exec_has_no_hint(dispatch, capsys, tool):
    with pytest.raises(SystemExit) as exit:
        dispatch(tool, 'P', '--model')
    err = capsys.readouterr().err
    assert exit.value.code == 2 and 'unrecognized arguments: --model' in err
    assert 'go after --' not in err and err.rstrip().endswith('unrecognized arguments: --model')


# ---- Desktop entries already written on users' machines ----------------------------------------------

# The ProxyCommand format jail_env.proxy_command() writes today, as it sits in users' <state>/<tag>/ssh_config
# and client_config files. Whatever the code becomes, these command lines must keep working.
PROXY_COMMANDS = [
    '/usr/bin/env PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin {python} -E -s {script} connect --project {project} --state-dir {state}',
    '/usr/bin/env PATH=/usr/bin:/bin JAIL_PODMAN_CONNECTION=machine {python} -E -s {script} connect --project {project} --state-dir {state}',
]


def test_proxy_command_is_still_written_in_that_format(jail, tmp_path):
    _, env = jail
    words = shlex.split(env.proxy_command(tmp_path / 'p', tmp_path / 's'))
    script = next(i for i, w in enumerate(words) if w.endswith('containers/jail_env.py'))
    assert words[0] == '/usr/bin/env' and words[1].startswith('PATH=')
    assert words[script - 3:script] == [sys.executable, '-E', '-s']
    assert words[script + 1:] == ['connect', '--project', str(tmp_path / 'p'), '--state-dir', str(tmp_path / 's')]


def test_installed_proxy_command_uses_the_stable_path(jail, tmp_path, monkeypatch):
    _, env = jail
    monkeypatch.setattr(env, 'installed', lambda root=None: True)
    assert str(Path.home() / INSTALLED_SCRIPT) in shlex.split(env.proxy_command(tmp_path / 'p', tmp_path / 's'))


# Where installed entries point: a stable path through the `current` link, never a snapshot name.
INSTALLED_SCRIPT = '.local/share/jail/controller/current/containers/jail_env.py'


@pytest.mark.parametrize('template', PROXY_COMMANDS)
def test_written_proxy_commands_still_reach_connect(template, tmp_path):
    """Run each literal, with the installed script path spelled out, through the script's real __main__.
    connect then refuses a project whose desktop apps were never turned on, which proves the command line
    was accepted and reached connect."""
    current = Path.home() / '.local/share/jail/controller/current'
    current.parent.mkdir(parents=True)
    current.symlink_to(ROOT)  # stands in for an installed snapshot
    project, state = tmp_path / 'p', Path.home() / '.local/share/jail/env-projects'
    project.mkdir()
    line = template.format(python=shlex.quote(sys.executable), script=shlex.quote(str(Path.home() / INSTALLED_SCRIPT)),
                           project=shlex.quote(str(project)), state=shlex.quote(str(state)))
    r = subprocess.run(shlex.split(line), capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and '--apps once first' in r.stderr, (r.returncode, r.stderr[-1500:])


# ---- bin/ wrappers ----------------------------------------------------------------------------------

@pytest.fixture
def python_stub(tmp_path, monkeypatch):
    """Copies of bin/ and the python3 JAIL_PYTHON names for them: it runs -c snippets for real and records any script it is asked to run, with its flags."""
    folder = tmp_path / 'python-stub'
    folder.mkdir()
    argv = tmp_path / 'argv.json'
    stub = folder / 'python3'
    stub.write_text(f'#!/bin/sh\ncase " $* " in *" -c "*) exec {shlex.quote(sys.executable)} "$@";; esac\n'
                    f'exec {shlex.quote(sys.executable)} -c \'import json,sys; json.dump(sys.argv[1:], open(sys.argv[1], "w"))\' '
                    f'{shlex.quote(str(argv))} "$@"\n')
    stub.chmod(0o755)
    monkeypatch.setenv('JAIL_PYTHON', str(stub))
    copy = tmp_path / 'checkout'
    copy.mkdir()
    (copy / 'containers').symlink_to(ROOT / 'containers')
    shutil.copytree(ROOT / 'bin', copy / 'bin')

    def recorded():
        words = json.loads(argv.read_text())[1:]
        script = next(n for n, w in enumerate(words) if not w.startswith('-'))
        return words[:script], words[script:]
    recorded.bin = copy / 'bin'
    return recorded


@pytest.mark.parametrize('wrapper, args, script, handler, check', [
    ('jail', ['claude', 'P'], 'launcher.py', 'jail_env.run', lambda a, k: a[0] == 'claude'),
])
def test_bin_wrappers_reach_the_same_code(request, python_stub, project, wrapper, args, script, handler, check):
    r = subprocess.run([str(python_stub.bin / wrapper), *[str(project) if a == 'P' else a for a in args]],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    flags, (ran, *forwarded) = python_stub()
    assert flags == ['-E', '-s'], flags  # no PYTHON* variables or user site for the controller
    assert Path(ran).resolve() == (ROOT / 'containers' / script).resolve()
    go = request.getfixturevalue('dispatch')
    code, calls = go(*forwarded)
    hits = [(a, k) for name, a, k in calls if name == handler]
    assert code in (0, 7) and hits, (forwarded, calls)
    if check:
        assert check(*hits[-1])


@pytest.mark.parametrize('words', [('run', 'claude', 'P'), ('allow', 'github'), ('setup', '--rollback'),
                                   ('claude', 'P', '--new'), ('claude', 'P', '--network', 'bridge'), ('migrate',)])
def test_removed_forms_are_unknown(dispatch, words):
    """Forms from before the first public release are gone; each is a usage error, not a silent alias."""
    with pytest.raises(SystemExit) as exit:
        dispatch(*words)
    assert exit.value.code == 2

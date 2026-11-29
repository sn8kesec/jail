"""Which podman, git and Python Jail runs on the host. Agents write every file in a project, so a program
reached through one, by PATH, a symlinked folder or a symlinked file, is never run; nor is one a saved desktop
entry from an earlier version would have picked."""
import importlib
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy',
           'validate')


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    saved = {n: sys.modules.pop(n) for n in MODULES if n in sys.modules}
    yield importlib.import_module
    for n in MODULES:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def program(folder, name, body='exit 0'):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(f'#!/bin/sh\n{body}\n')
    (folder / name).chmod(0o755)
    return folder / name


def register(how, project, host_tools, env):
    """Make Jail know this project, each way it can."""
    if how == 'selected':
        host_tools.select(project)
    elif how == 'config.toml':
        path = Path.home() / '.config/jail/config.toml'
        path.parent.mkdir(parents=True)
        path.write_text(f'version = 1\n[projects."{project}"]\nprofile = "default"\n')
    else:
        state = Path.home() / '.local/share/jail'
        folder = state / 'env-projects' / env.names(project)[0] / 'relay' if how == 'started' else state / 'sessions/s'
        folder.mkdir(parents=True)
        (folder / 'project').write_text(f'{project}\n')


@pytest.mark.parametrize('how', ['selected', 'config.toml', 'started', 'a --temp session'])
def test_a_program_in_a_project_is_refused_before_it_runs(jail, host_tools, project, tmp_path, monkeypatch, how):
    marker = tmp_path / 'ran'
    program(project / 'tools', 'podman', f'echo ran >> {marker}')
    register(how, project, host_tools, jail('jail_env'))
    monkeypatch.setenv('PATH', str(project / 'tools'))
    with pytest.raises(ValueError, match='refusing to run podman from a folder agents can write'):
        jail('podman').docker('info')
    assert not marker.exists()


@pytest.mark.parametrize('link', ['file', 'folder', 'middle hop', 'relative', 'other case'])
def test_a_symlink_into_a_project_is_refused(jail, host_tools, project, tmp_path, monkeypatch, link):
    """The link itself is outside the project. An agent that can write any hop chooses what runs, even when the
    hop now leads back out to a real program."""
    planted = program(project / 'tools', 'podman')
    outside = tmp_path / 'outside'
    outside.mkdir()
    found = outside / 'podman'
    if link == 'file':
        found.symlink_to(planted)
    elif link == 'folder':
        outside = tmp_path / 'linked'
        outside.symlink_to(project / 'tools')
    elif link == 'middle hop':
        real = program(tmp_path / 'real', 'podman')
        planted.unlink()
        planted.symlink_to(real)
        found.symlink_to(planted)
    elif link == 'relative':
        found.symlink_to('../project/tools/podman')
    else:
        spelled = project.with_name('PROJECT')
        if not spelled.exists():
            pytest.skip('case-sensitive filesystem')
        outside = spelled / 'tools'
    host_tools.select(project)
    monkeypatch.setenv('PATH', str(outside))
    with pytest.raises(ValueError, match='refusing to run podman'):
        host_tools.find('podman')


def test_a_trusted_folder_comes_before_path_and_is_checked_too(host_tools, project, tmp_path, monkeypatch):
    trusted = program(tmp_path / 'trusted', 'podman')
    other = program(tmp_path / 'other', 'podman')
    monkeypatch.setattr(host_tools, 'TRUSTED', (str(trusted.parent),))
    monkeypatch.setenv('PATH', str(other.parent))
    assert host_tools.find('podman') == str(trusted)
    trusted.unlink()
    trusted.symlink_to(program(project, 'podman'))
    host_tools.select(project)
    assert host_tools.find('podman') == str(other)
    assert host_tools.search('podman')[1] == [f'{trusted} goes through {project}']


def test_a_package_managers_symlink_keeps_its_stable_path(host_tools, tmp_path, monkeypatch):
    """Homebrew links bin/podman to a versioned folder the next upgrade removes."""
    cellar = program(tmp_path / 'Cellar/podman/5.0/bin', 'podman')
    (tmp_path / 'bin').mkdir()
    (tmp_path / 'bin/podman').symlink_to(os.path.relpath(cellar, tmp_path / 'bin'))
    monkeypatch.setenv('PATH', str(tmp_path / 'bin'))
    assert host_tools.find('podman') == str(tmp_path / 'bin/podman')


@pytest.mark.parametrize('variable', ['VIRTUAL_ENV', 'CONDA_PREFIX'])
def test_an_active_environment_and_relative_path_entries_are_not_searched(host_tools, tmp_path, monkeypatch, variable):
    environment = program(tmp_path / 'env/bin', 'podman')
    monkeypatch.setenv(variable, str(tmp_path / 'env'))
    monkeypatch.setenv('PATH', f'{environment.parent}::.:bin')
    monkeypatch.chdir(tmp_path / 'env')
    with pytest.raises(FileNotFoundError):
        host_tools.find('podman')


def test_profile_homes_count_as_agent_folders(host_tools, monkeypatch):
    home = program(Path.home() / '.local/share/jail/homes/default/.local/bin', 'podman')
    monkeypatch.setenv('PATH', str(home.parent))
    with pytest.raises(ValueError, match='refusing to run podman'):
        host_tools.find('podman')


def test_the_home_folder_as_a_default_project_does_not_hide_programs(host_tools, monkeypatch):
    """`jail status` in ~ selects ~, which can never be a project; ~/.local/bin stays usable."""
    found = program(Path.home() / '.local/bin', 'podman')
    monkeypatch.setenv('PATH', str(found.parent))
    host_tools.select(Path.home())
    assert host_tools.find('podman') == str(found)


def test_the_programs_podman_and_git_start_come_from_outside_projects_too(host_tools, project, tmp_path, monkeypatch):
    """Podman runs ssh, and Git its credential helpers, by name."""
    trusted, other = tmp_path / 'trusted', tmp_path / 'other'
    trusted.mkdir()
    other.mkdir()
    (project / 'bin').mkdir()
    linked = tmp_path / 'linked'
    linked.symlink_to(project / 'bin')
    monkeypatch.setattr(host_tools, 'TRUSTED', (str(trusted),))
    monkeypatch.setenv('PATH', f'{project / "bin"}:{linked}::.:{other}')
    host_tools.start(project)
    assert os.environ['PATH'] == f'{trusted}:{other}'
    monkeypatch.setenv('PATH', str(project / 'bin'))
    monkeypatch.setattr(host_tools, 'TRUSTED', ())
    host_tools.start(project)
    assert os.environ['PATH'] == '/usr/bin:/bin'  # an empty PATH would search the current folder


@pytest.mark.parametrize('module', ['launcher', 'jail_env'])
def test_each_command_selects_its_project_first(jail, host_tools, project, monkeypatch, module):
    started = []
    monkeypatch.setattr(host_tools, 'start', lambda chosen=None: started.append(chosen) or (_ for _ in ()).throw(ValueError('stop')))
    monkeypatch.setattr(sys, 'argv', ['jail', 'status', str(project)])
    with pytest.raises(ValueError, match='stop'):
        jail('launcher').main() if module == 'launcher' else jail('jail_env').main(['stop', '--project', str(project)])
    assert started == [str(project)]


@pytest.mark.parametrize('call', ['init', 'mirror', 'archive'])
def test_git_is_resolved_the_same_way(jail, host_tools, project, monkeypatch, call):
    install = jail('install')
    if call != 'init':
        install.mirror_git('rev-parse', '--git-dir')
    program(project, 'git')
    host_tools.select(project)
    monkeypatch.setenv('PATH', str(project))
    with pytest.raises(ValueError, match='refusing to run git'):
        install.stage_commit('0' * 40) if call == 'archive' else install.mirror_git('status')


# ---- Saved desktop entries --------------------------------------------------------------------------------

OLD = ('Host {name}\n  HostName 127.0.0.1\n  Port 4022\n  User agent\n'
       '  ProxyCommand /usr/bin/env PATH={bad}:/usr/bin:/bin {connection}{python} -E -s {script} connect --project {project} --state-dir {state}\n'
       '  IdentitiesOnly yes\n')


def saved_entry(env, project, *, script, connection=''):
    """An entry as an earlier version wrote it: a PATH into the project first, and perhaps a checkout's script."""
    tag, name = env.names(project)[:2]
    folder = env.DEFAULT_STATE / tag
    folder.mkdir(parents=True)
    text = OLD.format(name=name, bad=shlex.quote(str(project / 'bin')), python=shlex.quote(str(project / 'bin/python3')),
                      script=shlex.quote(str(script)), project=shlex.quote(str(project)), state=env.DEFAULT_STATE,
                      connection=f'JAIL_PODMAN_CONNECTION={connection} ' if connection else '')
    for file in ('client_config', 'ssh_config'):
        (folder / file).write_text(text)
    return folder


@pytest.mark.parametrize('connection', ['', 'machine'])
def test_a_saved_desktop_entry_is_carried_across_an_upgrade(jail, host_tools, tmp_path, monkeypatch, connection):
    """jail setup runs the installed version's refresh-entries: an entry that ran a project's Python, PATH and
    checkout now runs the installed copy, and everything else in it, its connection included, stays."""
    env = jail('jail_env')
    project = tmp_path / 'my project'
    marker = tmp_path / 'ran'
    for name in ('python3', 'podman'):
        program(project / 'bin', name, f'echo {name} >> {marker}')
    folder = saved_entry(env, project, script=project / 'containers/jail_env.py', connection=connection)
    current = Path.home() / '.local/share/jail/controller/current'
    current.parent.mkdir(parents=True)
    current.symlink_to(ROOT)  # stands in for the installed snapshot
    monkeypatch.setattr(env, 'installed', lambda root=None: True)
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'the one setup ran with')
    assert env.main(['refresh-entries']) == 0
    for file in ('client_config', 'ssh_config'):
        text = (folder / file).read_text()
        assert '  Port 4022\n' in text and text.endswith('  IdentitiesOnly yes\n') and text.count('ProxyCommand') == 1
        words = shlex.split(next(l for l in text.splitlines() if 'ProxyCommand' in l))[1:]
        assert not any(str(project / 'bin') in w or str(project / 'containers') in w for w in words)
        assert str(current / 'containers/jail_env.py') in words and words[-3] == str(project)
        assert [w for w in words if w.startswith('JAIL_PODMAN')] == ([f'JAIL_PODMAN_CONNECTION={connection}'] if connection else [])
        r = subprocess.run(words, capture_output=True, text=True, timeout=60, cwd=project)
        assert r.returncode == 2 and '--apps once first' in r.stderr, r.stderr  # it reaches connect
    assert not marker.exists()
    before = (folder / 'ssh_config').stat().st_mtime_ns
    env.main(['refresh-entries'])
    assert (folder / 'ssh_config').stat().st_mtime_ns == before  # nothing left to change


@pytest.mark.parametrize('damage', ['another project', 'not ours', 'bad quoting', 'a symlink'])
def test_an_entry_jail_did_not_write_is_left_and_reported(jail, project, tmp_path, capsys, damage):
    env = jail('jail_env')
    folder = saved_entry(env, project, script='/x/jail_env.py')
    path = folder / 'ssh_config'
    if damage == 'another project':
        path.write_text(path.read_text().replace(str(project), str(tmp_path / 'else')))
    elif damage == 'not ours':
        path.write_text('Host x\n  ProxyCommand nc %h %p\n')
    elif damage == 'bad quoting':
        path.write_text("Host x\n  ProxyCommand /usr/bin/env 'x\n")
    else:
        path.unlink()
        (tmp_path / 'elsewhere').write_text('Host x\n')
        path.symlink_to(tmp_path / 'elsewhere')
    before = path.read_text()
    assert env.main(['refresh-entries']) == 0
    err = capsys.readouterr().err
    assert path.read_text() == before and f'left the saved SSH entry {path}' in err
    assert f'updated the saved SSH entry {folder / "client_config"}' in err  # the sound one is still rewritten


def test_refreshing_keeps_a_connection_a_start_saved_meanwhile(jail, project, monkeypatch):
    env = jail('jail_env')
    folder = saved_entry(env, project, script='/x/jail_env.py', connection='old')
    lock = env.project_lock

    def start_first(chosen):
        for path in folder.glob('*_config'):
            path.write_text(path.read_text().replace('CONNECTION=old', 'CONNECTION=new'))
        return lock(chosen)
    monkeypatch.setattr(env, 'project_lock', start_first)
    env.main(['refresh-entries'])
    for path in folder.glob('*_config'):
        assert 'JAIL_PODMAN_CONNECTION=new ' in path.read_text() and '/x/jail_env.py' not in path.read_text()


def test_refreshing_counts_the_entrys_own_project(jail, host_tools, project, monkeypatch):
    """Its project may be registered nowhere else."""
    env = jail('jail_env')
    folder = saved_entry(env, project, script='/x/jail_env.py')
    monkeypatch.setattr(sys, 'executable', str(program(project / '.venv/bin', 'python3')))
    env.main(['refresh-entries'])
    assert '.venv' not in (folder / 'ssh_config').read_text()


def test_a_link_named_program_does_not_drop_its_folder(host_tools, project, tmp_path, monkeypatch):
    folder = tmp_path / 'bin'
    folder.mkdir()
    (folder / 'program').symlink_to(project / 'x')
    monkeypatch.setenv('PATH', str(folder))
    host_tools.start(project)
    assert os.environ['PATH'] == str(folder)


def test_a_desktop_entry_is_never_saved_with_a_projects_python(jail, host_tools, project, monkeypatch):
    env = jail('jail_env')
    monkeypatch.setattr(sys, 'executable', str(program(project / '.venv/bin', 'python3')))
    host_tools.select(project)
    with pytest.raises(ValueError, match='run jail with another Python'):
        env.proxy_command(project, env.DEFAULT_STATE)

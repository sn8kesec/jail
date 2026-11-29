"""Host commands never import Python modules from the folder they're run in. You run `jail` from project
folders, and an agent can write those, so a planted pathlib.py there would run on the host."""
import importlib.util
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
# Modules the wrappers' inline Python and the rollback check import, or that those import later.
PLANTED = ('pathlib', 'fnmatch', 'ntpath', 'glob', 'tomllib', 'string', 'sitecustomize')
# The trusted interpreters the wrappers try before any name on PATH.
TRUSTED = ('/opt/homebrew/bin/python3.12', '/opt/homebrew/bin/python3', '/usr/local/bin/python3.12',
           '/usr/local/bin/python3', '/usr/bin/python3')


def plant(folder, marker):
    """A folder an agent wrote: each planted module records that it ran, then stops the program."""
    for name in PLANTED:
        (folder / f'{name}.py').write_text(
            f'open({str(marker)!r}, "a").write("{name}\\n")\nraise SystemExit("planted {name} ran")\n'
        )


@pytest.mark.parametrize('wrapper', ['bin/jail'])
def test_the_wrappers_import_nothing_from_the_folder_they_run_in(tmp_path, wrapper):
    project, marker = tmp_path / 'project', tmp_path / 'ran'
    project.mkdir()
    plant(project, marker)
    # PYTHONPATH pointing at the project too, as an .envrc or a careless shell profile could set it.
    env = {'PATH': f'{Path(sys.executable).parent}:/usr/bin:/bin', 'HOME': str(tmp_path / 'home'),
           'PYTHONPATH': f'{project}::.'}
    run = subprocess.run(['/bin/sh', str(ROOT / wrapper), '--help'], cwd=project, capture_output=True, text=True,
                         env=env, timeout=60)
    assert not marker.exists(), f'planted modules ran: {marker.read_text()}'
    assert run.returncode == 0 and 'usage' in run.stdout.lower(), run.stderr  # and the command still works


def test_the_rollback_config_check_imports_nothing_from_the_current_folder(tmp_path, monkeypatch):
    """jail rollback checks config.toml with the older version's parser; that runs from wherever you are."""
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    spec = importlib.util.spec_from_file_location('launcher', ROOT / 'containers/launcher.py')
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    older = launcher.controller_dir() / 'older/containers'
    older.mkdir(parents=True)
    (older / 'config.py').write_text('import tomllib\n\n\ndef load():\n    pass\n')
    launcher.config.path().parent.mkdir(parents=True)
    launcher.config.path().write_text('version = 1\n')
    project, marker = tmp_path / 'project', tmp_path / 'ran'
    project.mkdir()
    plant(project, marker)
    monkeypatch.chdir(project)
    launcher.readable_config('older')  # the older version reads the file: no error
    assert not marker.exists(), f'planted modules ran: {marker.read_text()}'


def trusted_python():
    for path in TRUSTED:
        if Path(path).is_file():
            check = subprocess.run([path, '-I', '-c', 'import sys;sys.exit(sys.version_info<(3,12))'],
                                   capture_output=True)
            if check.returncode == 0:
                return path
    return None


@pytest.mark.skipif(trusted_python() is None, reason='no trusted Python 3.12+ here for the wrappers to prefer')
@pytest.mark.parametrize('wrapper', ['bin/jail'])
def test_an_activated_project_venv_is_not_used_while_a_trusted_python_exists(tmp_path, wrapper):
    """A project's venv, first on PATH once activated, is agent-writable: its python3 (or a .pth file in its
    site-packages) would run on the host. The wrappers try trusted locations first."""
    venv, marker = tmp_path / 'project/.venv/bin', tmp_path / 'ran'
    venv.mkdir(parents=True)
    (venv / 'python3').write_text(f'#!/bin/sh\necho venv >> {marker}\nexec {sys.executable} "$@"\n')
    (venv / 'python3').chmod(0o755)
    env = {'PATH': f'{venv}:/usr/bin:/bin', 'HOME': str(tmp_path / 'home'), 'VIRTUAL_ENV': str(venv.parent)}
    run = subprocess.run(['/bin/sh', str(ROOT / wrapper), '--help'], cwd=venv.parent.parent, capture_output=True,
                         text=True, env=env, timeout=60)
    assert not marker.exists(), 'the project venv\'s python3 ran'
    assert run.returncode == 0 and 'usage' in run.stdout.lower(), run.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason='the installer ignores JAIL_PYTHON for direct-root runs')
def test_the_installers_python_check_imports_nothing_from_the_folder_it_runs_in(tmp_path):
    project, marker = tmp_path / 'project', tmp_path / 'ran'
    project.mkdir()
    plant(project, marker)
    python, probed = tmp_path / 'python', tmp_path / 'probed'
    python.write_text(
        f'#!/bin/sh\nprintf "%s\\n" "$1" > {shlex.quote(str(probed))}\n'
        f'exec {shlex.quote(sys.executable)} "$@"\n'
    )
    python.chmod(0o755)
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(tmp_path / 'home'), 'PYTHONPATH': f'{project}::.',
           'JAIL_PYTHON': str(python)}
    run = subprocess.run(['/bin/sh', str(ROOT / 'install.sh'), '--dry-run'], cwd=project, capture_output=True,
                         text=True, env=env, timeout=60, start_new_session=True)
    assert not marker.exists(), f'planted modules ran: {marker.read_text()}'
    assert probed.exists() and probed.read_text() == '-I\n', run.stderr


def wrappers_without_trusted_pythons(tmp_path):
    """Copies of bin/ whose trusted folders hold no Python, as on a machine with no Python 3.12 there."""
    copy = tmp_path / 'checkout'
    (copy / 'bin').mkdir(parents=True)
    (copy / 'containers').symlink_to(ROOT / 'containers')
    for wrapper in (ROOT / 'bin').iterdir():
        text = re.sub(r'for candidate in [^;]+; do', 'for candidate in /nowhere/python3; do', wrapper.read_text())
        (copy / 'bin' / wrapper.name).write_text(text)
        (copy / 'bin' / wrapper.name).chmod(0o755)
    return copy / 'bin'


@pytest.mark.parametrize('how', ['VIRTUAL_ENV', 'CONDA_PREFIX', 'PATH', 'a symlink on PATH'])
def test_a_python_on_path_is_never_run(tmp_path, how):
    """With no trusted Python 3.12, a python3 on PATH, which may be a project's, is refused before anything runs it,
    even a version probe, and jail says why."""
    env_dir, marker = tmp_path / 'project/.venv', tmp_path / 'ran'
    (env_dir / 'bin').mkdir(parents=True)
    for name in ('python3', 'python3.12', 'dirname'):
        (env_dir / 'bin' / name).write_text(f'#!/bin/sh\necho venv >> {marker}\nexec {sys.executable} "$@"\n')
        (env_dir / 'bin' / name).chmod(0o755)
    linked = tmp_path / 'linked'
    linked.symlink_to(env_dir / 'bin')
    bin_dir = wrappers_without_trusted_pythons(tmp_path)
    env = {'PATH': str(linked if how == 'a symlink on PATH' else env_dir / 'bin'), 'HOME': str(tmp_path / 'home'),
           **({how: str(env_dir)} if how in ('VIRTUAL_ENV', 'CONDA_PREFIX') else {})}
    run = subprocess.run(['/bin/sh', str(bin_dir / 'jail'), '--help'], capture_output=True, text=True, env=env,
                         timeout=60)
    assert not marker.exists(), 'the project\'s python3 ran'
    assert run.returncode == 1 and 'virtual or conda environment is never used' in run.stderr, run.stderr


def test_jail_python_names_the_interpreter(tmp_path):
    """JAIL_PYTHON is used as given: an absolute path outside the active environment, or a refusal before it runs."""
    marker, python = tmp_path / 'ran', tmp_path / 'env/bin/python3'
    python.parent.mkdir(parents=True)
    python.write_text(f'#!/bin/sh\necho python >> {marker}\nexec {sys.executable} "$@"\n')
    python.chmod(0o755)
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(tmp_path / 'home')}

    def jail(**more):
        return subprocess.run(['/bin/sh', str(ROOT / 'bin/jail'), '--help'], cwd=python.parent, capture_output=True,
                              text=True, env={**env, **more}, timeout=60)
    for refused in ({'JAIL_PYTHON': 'python3'}, {'JAIL_PYTHON': './python3'}, {'JAIL_PYTHON': str(tmp_path / 'none')},
                    {'JAIL_PYTHON': str(python), 'VIRTUAL_ENV': str(tmp_path / 'env')},
                    {'JAIL_PYTHON': str(python), 'CONDA_PREFIX': f'{tmp_path / "env"}/'}):
        run = jail(**refused)
        assert run.returncode == 1 and 'JAIL_PYTHON must be' in run.stderr and not marker.exists(), (refused, run.stderr)
    run = jail(JAIL_PYTHON=str(python))
    assert run.returncode == 0 and 'usage' in run.stdout.lower() and marker.exists(), run.stderr


@pytest.mark.parametrize('variable', ['VIRTUAL_ENV', 'CONDA_PREFIX'])
@pytest.mark.parametrize('wrapper', ['bin/jail'])
def test_no_host_command_comes_from_an_active_environment_or_a_relative_path(tmp_path, wrapper, variable):
    """The wrappers run dirname, and the controller runs git and podman, by name. An activated project
    environment is agent-writable and comes first on PATH, as does an empty or relative entry (the folder you run
    jail from), so every one of them is dropped from PATH before anything runs."""
    project, marker = tmp_path / 'project', tmp_path / 'ran'
    env_bin = project / '.venv/bin'
    env_bin.mkdir(parents=True)
    for folder in (env_bin, project):
        for tool in ('dirname', 'git', 'podman'):
            (folder / tool).write_text(f'#!/bin/sh\necho {tool} >> {marker}\nexit 0\n')
            (folder / tool).chmod(0o755)
    env = {'PATH': f'{env_bin}::.:{Path(sys.executable).parent}:/usr/bin:/bin', 'HOME': str(tmp_path / 'home'),
           variable: str(env_bin.parent)}
    run = subprocess.run(['/bin/sh', str(ROOT / wrapper), '--help'], cwd=project, capture_output=True, text=True,
                         env=env, timeout=60)
    assert not marker.exists(), f'planted commands ran: {marker.read_text()}'
    assert run.returncode == 0 and 'usage' in run.stdout.lower(), run.stderr


@pytest.mark.skipif(trusted_python() is None, reason='no trusted Python 3.12+ here for the wrappers to prefer')
@pytest.mark.parametrize('wrapper', ['bin/jail'])
def test_a_path_of_only_the_active_environment_never_becomes_empty(tmp_path, wrapper):
    """With every PATH entry inside the active environment, dropping them must not leave PATH empty: an empty PATH
    searches the current folder, where a project could plant dirname."""
    project, marker = tmp_path / 'project', tmp_path / 'ran'
    env_bin = project / '.venv/bin'
    env_bin.mkdir(parents=True)
    (project / 'dirname').write_text(f'#!/bin/sh\necho dirname >> {marker}\nexit 0\n'); (project / 'dirname').chmod(0o755)
    env = {'PATH': str(env_bin), 'HOME': str(tmp_path / 'home'), 'VIRTUAL_ENV': str(env_bin.parent)}
    run = subprocess.run(['/bin/sh', str(ROOT / wrapper), '--help'], cwd=project, capture_output=True, text=True,
                         env=env, timeout=60)
    assert not marker.exists(), 'the project\'s dirname ran'
    assert run.returncode == 0 and 'usage' in run.stdout.lower(), run.stderr

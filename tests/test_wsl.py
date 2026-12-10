"""WSL stays on its own Linux filesystem and cannot use a remote Podman engine."""

import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KERNEL = '6.6.87.2-microsoft-standard-wsl2'


@pytest.fixture
def mounts(tmp_path, monkeypatch):
    import wsl

    table = {'1': wsl.Mount(Path('/'), 'ext4', '8:0', '/')}

    def mount_id(path):
        path = Path(path).resolve()
        return max(
            (key for key, mount in table.items() if path.is_relative_to(mount.point)),
            key=lambda key: len(table[key].point.parts),
        )

    monkeypatch.setattr(wsl, 'release', lambda: KERNEL)
    monkeypatch.setattr(wsl, 'mount_table', lambda: table)
    monkeypatch.setattr(wsl, 'mount_id', mount_id)
    return table


def test_wsl_requires_effective_settings_and_native_ssh(tmp_path, monkeypatch, mounts):
    import wsl

    conf, init, binfmt = (tmp_path / name for name in ('wsl.conf', 'init', 'binfmt'))
    conf.write_text(
        '[boot]\nsystemd=true\n[automount]\nenabled=false\n[interop]\nenabled=false\nappendWindowsPath=false\n'
    )
    init.write_text('systemd\n')
    binfmt.mkdir()
    monkeypatch.setattr(wsl, 'WSL_CONF', conf)
    monkeypatch.setattr(wsl, 'INIT_COMM', init)
    monkeypatch.setattr(wsl, 'BINFMT', binfmt)
    monkeypatch.setattr(wsl.platform, 'machine', lambda: 'x86_64')
    monkeypatch.setattr(wsl.platform, 'freedesktop_os_release', lambda: {'ID': 'ubuntu', 'VERSION_ID': '24.04'})
    wsl.readiness()
    late = binfmt / 'WSLInterop-late'
    late.write_text('enabled\n')
    with pytest.raises(ValueError, match='Close other WSL distributions'):
        wsl.readiness()
    late.write_text('disabled\n')
    mounts['2'] = wsl.Mount(Path('/mnt/c'), '9p', '0:2', '/')
    with pytest.raises(ValueError, match='have not taken effect'):
        wsl.readiness()
    mounts.pop('2')
    conf.write_text(conf.read_text().replace('enabled=false', 'enabled=true', 1))
    with pytest.raises(ValueError, match=r'\[automount\] enabled=false'):
        wsl.readiness()


@pytest.mark.parametrize('filesystem', ['9p', 'fuse.unknown', 'ext4'])
def test_workspace_refuses_foreign_mounts_and_aliases(tmp_path, mounts, filesystem):
    from paths import checked_workspace
    from wsl import Mount

    foreign = tmp_path / 'sources'
    foreign.mkdir()
    project = foreign / 'app'
    project.mkdir()
    alias = tmp_path / 'linux-looking'
    alias.symlink_to(foreign, target_is_directory=True)
    mounts['2'] = Mount(foreign, filesystem, '0:2', '/')
    for path in (project, alias / 'app'):
        with pytest.raises(ValueError, match='outside the WSL distribution filesystem'):
            checked_workspace(path)


def test_native_project_and_regular_input_use_the_same_filesystem_check(tmp_path, mounts):
    from paths import checked_workspace, mount, recheck_mount_sources
    from wsl import Mount

    project = tmp_path / 'linux'
    project.mkdir()
    assert checked_workspace(project)[0] == project.resolve()
    file = tmp_path / 'readme'
    file.write_text('fixture')
    assert mount(file, '/inputs/0')
    mounts['2'] = Mount(file, '9p', '0:2', '/')
    with pytest.raises(ValueError, match='outside the WSL distribution filesystem'):
        recheck_mount_sources([('Input', file, False)])
    nested = project / 'nested'
    nested.mkdir()
    mounts['3'] = Mount(nested, 'ext4', '8:0', '/protected')
    with pytest.raises(ValueError, match='contains a nested mount'):
        checked_workspace(project)


def test_podman_runtime_tmpfs_is_distinct_from_wsl_shared_tmpfs(mounts, monkeypatch):
    import wsl

    runtime = Path(f'/run/user/{os.getuid()}')
    mounts['2'] = wsl.Mount(runtime, 'tmpfs', '0:2', '/')
    mounts['3'] = wsl.Mount(Path('/mnt/wsl'), 'tmpfs', '0:3', '/')
    # Both absolute locations are hypothetical on the offline test machine.
    monkeypatch.setattr(Path, 'exists', lambda path: True)
    monkeypatch.setattr(Path, 'resolve', lambda path, *args, **kwargs: path)
    wsl.native(runtime / 'containers', 'Podman runRoot', runtime=True)
    with pytest.raises(ValueError, match='outside the WSL distribution filesystem'):
        wsl.native('/mnt/wsl/containers', 'Podman runRoot', runtime=True)
    with pytest.raises(ValueError, match='outside the WSL distribution filesystem'):
        wsl.native(runtime / 'containers', 'Podman graphRoot')
    mounts['2'] = wsl.Mount(runtime, 'tmpfs', '0:3', '/')
    with pytest.raises(ValueError, match='outside the WSL distribution filesystem'):
        wsl.native(runtime / 'containers', 'Podman runRoot', runtime=True)


@pytest.mark.parametrize('variable', ['JAIL_PODMAN_CONNECTION', 'CONTAINER_CONNECTION', 'CONTAINER_HOST'])
def test_remote_environment_is_refused_before_podman_is_called(monkeypatch, mounts, fake_engine, variable):
    import podman

    monkeypatch.setenv(variable, 'example')
    with pytest.raises(ValueError, match=f'Unset {variable}'):
        podman.docker('info')
    assert not fake_engine.calls


def test_podman_uses_local_route_and_rejects_remote_info(monkeypatch, mounts):
    import podman

    monkeypatch.setattr(podman.hosttools, 'find', lambda name: name)
    assert podman.command_prefix() == ['podman', '--remote=false']
    with pytest.raises(ValueError, match='local Podman engine'):
        podman.check_engine_info(
            {
                'host': {'os': 'linux', 'security': {'rootless': True}, 'serviceIsRemote': True},
            }
        )


def test_recovery_command_passes_jail_parser(tmp_path, monkeypatch, mounts):
    import launcher
    import worktrees

    project = tmp_path / 'project'
    tree = tmp_path / 'worktree'
    command = worktrees.words('remove', project, tree)
    monkeypatch.setattr(sys, 'argv', shlex.split(command))
    seen = []
    monkeypatch.setattr(worktrees, 'command', lambda args: seen.append(args) or 0)
    assert launcher.main() == 0
    assert len(seen) == 1


def test_reusing_a_running_container_checks_wsl_before_admitting(tmp_path, monkeypatch, mounts, mounted_home):
    import jail_env

    project = tmp_path / 'project'
    project.mkdir()
    state = tmp_path / 'state'
    state.mkdir()
    info = mounted_home(jail_env, project, state)
    monkeypatch.setattr(jail_env, 'saved', lambda *args: ((), None, 'default'))
    monkeypatch.setattr(jail_env, 'inspect', lambda name: info)
    monkeypatch.setattr(jail_env, 'up_to_date', lambda live: True)
    monkeypatch.setattr(jail_env, 'admit', lambda *args: pytest.fail('A new session reached a running container'))

    def invalid_wsl():
        raise ValueError('WSL interop is enabled')

    monkeypatch.setattr(jail_env, 'engine', invalid_wsl)
    with pytest.raises(ValueError, match='WSL interop is enabled'):
        jail_env.ensure(project, state)


def test_host_path_and_symlinked_program_cannot_supply_windows_tool(tmp_path, monkeypatch, mounts):
    import hosttools
    from wsl import Mount

    windows, native = tmp_path / 'windows', tmp_path / 'native'
    windows.mkdir()
    native.mkdir()
    program = windows / 'podman'
    program.write_text('#!/bin/sh\nexit 42\n')
    program.chmod(0o755)
    (native / 'podman').symlink_to(program)
    mounts['2'] = Mount(windows, '9p', '0:2', '/')
    monkeypatch.setenv('PATH', os.pathsep.join(map(str, (windows, native))))
    assert hosttools.search('podman')[0] is None
    assert hosttools.safe_path() == str(native)


def test_non_wsl_never_checks_mountinfo(monkeypatch):
    import wsl

    def unexpected():
        pytest.fail('A native host must never read WSL mount data')

    monkeypatch.setattr(wsl, 'release', lambda: '')
    monkeypatch.setattr(wsl, 'mount_table', unexpected)
    wsl.readiness()
    wsl.native('/mnt/c/project', 'Project')
    assert not wsl.local_route()


@pytest.mark.parametrize('entry', ['bin/jail', 'install.sh'])
@pytest.mark.parametrize('filesystem', ['9p', 'fuse.unknown', 'missing'])
def test_shell_refuses_interpreter_before_even_the_version_probe(tmp_path, entry, filesystem):
    if entry == 'install.sh' and os.geteuid() == 0:
        pytest.skip('the root installer ignores JAIL_PYTHON entirely')
    kernel, init, distro = (tmp_path / name for name in ('kernel', 'init', 'os-release'))
    kernel.write_text(KERNEL + '\n')
    init.write_text('systemd\n')
    distro.write_text('ID=ubuntu\nVERSION_ID=24.04\n')
    python, marker = tmp_path / 'python', tmp_path / 'ran'
    python.write_text(f'#!/bin/sh\ntouch {shlex.quote(str(marker))}\nexit 0\n')
    python.chmod(0o755)
    output = 'exit 1' if filesystem == 'missing' else f"printf '%s\\n' '22 {filesystem}'"
    findmnt = tmp_path / 'findmnt'
    findmnt.write_text(f"""#!/bin/sh
if [ "$4" = / ]; then
  printf '%s\\n' '11 ext4'
  exit 0
fi
{output}
""")
    findmnt.chmod(0o755)
    source = (ROOT / entry).read_text()
    for real, fake in (
        ('/proc/sys/kernel/osrelease', kernel),
        ('/proc/1/comm', init),
        ('/etc/os-release', distro),
        ('/usr/bin/findmnt', findmnt),
        ('/usr/bin/readlink', tmp_path / 'readlink'),
    ):
        source = source.replace(real, shlex.quote(str(fake)))
    readlink = tmp_path / 'readlink'
    readlink.write_text(f'#!/bin/sh\nprintf "%s\\n" {shlex.quote(str(python))}\n')
    readlink.chmod(0o755)
    source = source.replace('SYSTEM="$(uname -s)"', 'SYSTEM=Linux').replace('MACHINE="$(uname -m)"', 'MACHINE=x86_64')
    wrapper = tmp_path / 'wrapper'
    wrapper.write_text(source)
    result = subprocess.run(
        ['/bin/sh', str(wrapper), '--dry-run' if entry == 'install.sh' else '--help'],
        env={**os.environ, 'JAIL_PYTHON': str(python), 'PATH': '/usr/bin:/bin'},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'distribution filesystem' in result.stderr, (result.stdout, result.stderr)
    assert not marker.exists()

"""Test the POSIX bootstrap against stub commands, with no controlling terminal unless a
test gives answers, for macOS, Ubuntu, Debian and Fedora. Real installs run in CI (bootstrap.yml)."""
import hashlib
import os
import pty
import pwd
import re
import select
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_ROOT = ROOT
REAL = ('sh', 'sed', 'grep', 'cat', 'dirname', 'tr', 'mkdir', 'env', 'chmod', 'awk', 'head', 'mktemp', 'rm',
        'readlink', 'cmp')
_REAL_PATHS = {tool: shutil.which(tool) for tool in REAL}
_REAL_ID = shlex.quote(shutil.which('id'))
_CURRENT_USER = pwd.getpwuid(os.getuid()).pw_name
_LN_SCRIPT = (
    f'#!{sys.executable}\nimport os, sys\n'
    'assert sys.argv[1:3] == ["-T", "--"] and len(sys.argv) == 5\n'
    'os.link(*sys.argv[3:])\n'
)
OS_RELEASE = {'ubuntu': 'ID=ubuntu\nVERSION_ID="24.04"\n', 'debian': 'ID=debian\nVERSION_ID="12"\n',
              'fedora': 'ID=fedora\nVERSION_ID=41\n', 'arch': 'ID=arch\n'}


# What each package provides, so a stub package manager can make an install real for the rest of the run.
PROVIDES = {'git': 'git', 'podman': 'podman', 'uidmap': 'newuidmap', 'python3': 'python3', 'python@3.12': 'python3'}


def replace_once(text, pattern, replacement):
    text, count = re.subn(pattern, lambda match: replacement, text, flags=re.MULTILINE)
    assert count == 1, pattern
    return text


def _build_install_sh_template(root):
    text = (root / 'install.sh').read_text()
    assert '__BOX_' not in text
    text = replace_once(text, r'^TOOL_PATH=.*$', 'TOOL_PATH=__BOX_BIN__')
    text = replace_once(text, r'^PRIVILEGED_PATH=.*$', 'PRIVILEGED_PATH=__BOX_PRIV__')
    text = replace_once(text, r'^PODMAN_PATH=.*$', 'PODMAN_PATH=__BOX_PODMAN__')
    text = replace_once(text, r'^PYTHON_CANDIDATES=.*$', 'PYTHON_CANDIDATES=__BOX_CANDIDATES__')
    text = replace_once(text, r'^ROOT_PYTHON_CANDIDATES=.*$', 'ROOT_PYTHON_CANDIDATES=__BOX_CANDIDATES__')
    text = replace_once(
        text,
        r'^system_root_home\(\) \{\n[\s\S]*?^\}',
        'system_root_home() {\n  printf "%s\\n" __BOX_ROOT_HOME__\n}',
    )
    values = '\n'.join(
        f'  {key}=__BOX_{key}__'
        for key in ('SYSTEM', 'MACHINE', 'OS_RELEASE', 'SUBIDS', 'USERNS', 'SYSCTL_D', 'IN_CONTAINER')
    )
    return replace_once(text, r'^system_inputs\(\) \{\n[\s\S]*?^\}', f'system_inputs() {{\n{values}\n}}')


_INSTALL_SH_TEMPLATE = _build_install_sh_template(_DEFAULT_ROOT)
_PLACEHOLDER_RE = re.compile(
    r'__BOX_(?:BIN|PRIV|PODMAN|CANDIDATES|ROOT_HOME|SYSTEM|MACHINE|OS_RELEASE|SUBIDS|USERNS|SYSCTL_D|IN_CONTAINER)__'
)


def piped_with_terminal(script, args, env, answer):
    """Run the script as curl | sh does (the script on stdin, a pipe) in a session whose controlling terminal
    is a new pseudo-terminal, answering every prompt there with answer. Returns the exit status, stderr and
    what the terminal showed."""
    master, slave = pty.openpty()
    name = os.ttyname(slave)
    proc = subprocess.Popen(['/bin/sh', '-s', '--', *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, start_new_session=True,
                            preexec_fn=lambda: os.close(os.open(name, os.O_RDWR)))  # a session leader's first tty is its own
    proc.stdin.write(script.read_bytes())
    proc.stdin.close()
    shown, deadline = b'', time.monotonic() + 60
    while proc.poll() is None and time.monotonic() < deadline:
        if select.select([master], [], [], 0.1)[0]:
            chunk = os.read(master, 4096)
            shown += chunk
            if b'[y/N]' in chunk:
                os.write(master, answer.encode() + b'\n')
    proc.wait(timeout=5)
    os.close(master)
    os.close(slave)
    return subprocess.CompletedProcess(proc.args, proc.returncode, proc.stdout.read().decode(),
                                       proc.stderr.read().decode() + '\n[terminal]\n' + shown.decode(errors='replace'))


@pytest.fixture
def box(tmp_path):
    """A fake machine: stub tools that record their arguments (package managers create what they install),
    and the real basics the script needs."""
    bin_dir, log = tmp_path / 'bin', tmp_path / 'calls.log'
    bin_dir.mkdir()
    for tool, path in _REAL_PATHS.items():
        (bin_dir / tool).symlink_to(path)
    # BSD ln has no -T. The fixture uses the same exclusive link behavior on both hosts.
    (bin_dir / 'ln').write_text(_LN_SCRIPT)
    (bin_dir / 'ln').chmod(0o755)

    def stub(name, body='exit 0'):
        path = bin_dir / name
        path.unlink(missing_ok=True)
        path.write_text(f'#!/bin/sh\necho "{name} $*" >> {log}\n{body}\n')
        path.chmod(0o755)

    installer = ('for p in "$@"; do case "$p" in -*|install|update) ;; *) case "$p" in '
                 + ' '.join(f'{pkg}) n={cmd};;' for pkg, cmd in PROVIDES.items()) + ' *) n=;; esac; '
                 f'[ -n "$n" ] && printf "#!/bin/sh\\nexit 0\\n" > {bin_dir}/$n && chmod +x {bin_dir}/$n;; esac; done')

    def homebrew_download(action='echo installer-ran'):
        brew = shlex.quote(str(bin_dir / 'brew'))
        executable = f'#!/bin/sh\necho "brew $*" >> {shlex.quote(str(log))}\n{installer}\n'
        payload = f'{action}\nprintf %s {shlex.quote(executable)} > {brew}\nchmod +x {brew}\n'
        return f'while [ $# -gt 1 ]; do [ "$1" = -o ] && printf %s {shlex.quote(payload)} > "$2"; shift; done'

    def render(script, *, system='Linux', machine='x86_64', container=0, edit=None):
        quoted_bin = shlex.quote(str(bin_dir))
        podman_path = shlex.quote(str(tmp_path / 'podman-bin'))
        candidates = shlex.quote(f'{bin_dir}/python3 {bin_dir}/python3.12')
        root_home = shlex.quote(str(tmp_path / 'root-home'))
        system_inputs = {
            'SYSTEM': system,
            'MACHINE': machine,
            'OS_RELEASE': tmp_path / 'os-release',
            'SUBIDS': tmp_path / 'etc',
            'USERNS': tmp_path / 'userns',
            'SYSCTL_D': tmp_path,
            'IN_CONTAINER': container,
        }
        # This fixture builds a separate installer. The production installer cannot select these inputs.
        template = _INSTALL_SH_TEMPLATE if ROOT is _DEFAULT_ROOT else _build_install_sh_template(ROOT)
        replacements = {
            '__BOX_BIN__': quoted_bin,
            '__BOX_PRIV__': quoted_bin,
            '__BOX_PODMAN__': podman_path,
            '__BOX_CANDIDATES__': candidates,
            '__BOX_ROOT_HOME__': root_home,
            '__BOX_SYSTEM__': shlex.quote(str(system_inputs['SYSTEM'])),
            '__BOX_MACHINE__': shlex.quote(str(system_inputs['MACHINE'])),
            '__BOX_OS_RELEASE__': shlex.quote(str(system_inputs['OS_RELEASE'])),
            '__BOX_SUBIDS__': shlex.quote(str(system_inputs['SUBIDS'])),
            '__BOX_USERNS__': shlex.quote(str(system_inputs['USERNS'])),
            '__BOX_SYSCTL_D__': shlex.quote(str(system_inputs['SYSCTL_D'])),
            '__BOX_IN_CONTAINER__': shlex.quote(str(system_inputs['IN_CONTAINER'])),
        }
        text = _PLACEHOLDER_RE.sub(lambda match: replacements[match.group(0)], template)
        if edit is not None:
            text = edit(text)
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text(text)
        return script

    def run(*args, system='Linux', distro='debian', have=(), subids=True, apparmor=0, managers=True, container=0,
            others='', missing=(), answer=None, curl=None,
            machine='x86_64', script=None, extra_env=None, uid=1001, edit=None, explicit_dir=True):
        (bin_dir / 'id').write_text(f'#!/bin/sh\n[ "$*" != -u ] || {{ echo {uid}; exit; }}\nexec {_REAL_ID} "$@"\n')
        (bin_dir / 'id').chmod(0o755)
        for name in have:
            if name == 'python3':  # its version checks aren't calls worth recording
                (bin_dir / name).write_text('#!/bin/sh\nexit 0\n')
                (bin_dir / name).chmod(0o755)
            else:
                stub(name)
        stub('sudo', '"$@"')
        stub('flock', 'shift; shift; "$@"')
        if managers:
            for name in ('apt-get', 'dnf', 'brew'):
                stub(name, installer)
            stub('uv', f'printf "#!/bin/sh\\nexit 0\\n" > {bin_dir}/python3.12 && chmod +x {bin_dir}/python3.12')
            stub('curl', curl if curl is not None else homebrew_download())
            for name in ('usermod', 'sysctl'):
                stub(name)
        for name in missing:  # tools a test wants absent, even though a stub would normally stand in
            (bin_dir / name).unlink(missing_ok=True)
        (tmp_path / 'os-release').write_text(OS_RELEASE[distro])
        etc = tmp_path / 'etc'
        etc.mkdir(exist_ok=True)
        for f in ('subuid', 'subgid'):
            (etc / f).write_text(others + (f'{_CURRENT_USER}:100000:65536\n' if subids else ''))
        if apparmor is not None:
            (tmp_path / 'userns').write_text(f'{apparmor}\n')
        (tmp_path / 'home').mkdir(exist_ok=True)
        (tmp_path / 'root-home').mkdir(exist_ok=True)
        env = {'PATH': str(bin_dir), 'HOME': str(tmp_path / 'home'), **(extra_env or {})}
        # A copy outside any checkout, as when it's downloaded (a copy in a checkout would use that checkout).
        script = render(script or tmp_path / 'download/install.sh', system=system, machine=machine,
                        container=container, edit=edit)
        flags = ['--dir', str(tmp_path / 'home/jail'), *args] if explicit_dir else list(args)
        if answer is not None:
            result = piped_with_terminal(script, flags, env, answer)
        else:
            result = subprocess.run(['/bin/sh', str(script), *flags],
                                    capture_output=True, text=True, env=env, timeout=60, start_new_session=True)
        calls = log.read_text().splitlines() if log.exists() else []
        return result, calls

    run.stub, run.tmp, run.homebrew_download = stub, tmp_path, homebrew_download
    return run


def test_with_no_terminal_it_only_lists_the_steps_and_changes_nothing(box):
    result, calls = box(distro='debian', managers=False)
    assert result.returncode == 1 and calls == []
    err = result.stderr
    assert 'debian 12' in err and 'apt-get install' in err and 'uv' in err and 'git clone' in err
    assert 'were not run' in err and 'with --yes' in err


def test_dry_run_lists_the_steps_and_exits_zero(box):
    result, calls = box('--dry-run', distro='fedora', managers=False)
    assert result.returncode == 0 and calls == [] and 'dnf install -y -q git podman python3' in result.stderr


def test_debian_gets_packages_then_python_from_uv(box):
    result, calls = box('--yes', '--prereqs-only', distro='debian', subids=False, have=('git',))
    assert result.returncode == 0, result.stderr
    assert calls[0].startswith(f'sudo {box.tmp}/bin/env -i PATH=') and calls[1] == 'apt-get update -qq'
    assert 'apt-get install -y -qq podman uidmap' in calls
    assert 'uv python install 3.12' in calls
    assert f'usermod --add-subuids 100000-165535 {_CURRENT_USER}' in calls
    assert f'usermod --add-subgids 100000-165535 {_CURRENT_USER}' in calls
    assert any(c.startswith('git clone') for c in calls)


def test_ubuntu_gets_python_from_its_packages_and_can_lift_the_apparmor_block(box):
    result, calls = box('--yes', '--lift-apparmor-userns', '--prereqs-only', distro='ubuntu', apparmor=1)
    assert result.returncode == 0, result.stderr
    assert 'apt-get install -y -qq git podman uidmap python3' in calls
    assert not any(c.startswith('uv') or c.startswith('curl') for c in calls)
    setting = box.tmp / '60-jail-userns.conf'
    assert setting.read_text() == '# Managed by Jail bootstrap\nkernel.apparmor_restrict_unprivileged_userns=0\n'
    assert (box.tmp / 'userns').read_text().strip() == '0'
    result, _ = box('--yes', '--undo-apparmor-userns', distro='ubuntu', apparmor=None)
    assert result.returncode == 0, result.stderr
    assert not setting.exists() and (box.tmp / 'userns').read_text() == '1\n'


@pytest.mark.parametrize('live', [0, 1])
def test_apparmor_pending_configuration_is_published_only_after_the_live_change(box, live):
    setting = box.tmp / '60-jail-userns.conf'
    pending = setting.with_suffix('.conf.pending')
    contents = '# Managed by Jail bootstrap\nkernel.apparmor_restrict_unprivileged_userns=0\n'
    pending.write_text(contents)
    result, _ = box('--yes', '--prereqs-only', '--lift-apparmor-userns', distro='ubuntu', apparmor=live)
    assert result.returncode == 0, result.stderr
    assert (box.tmp / 'userns').read_text() == '0\n'
    assert setting.read_text() == contents and not pending.exists()


def test_apparmor_lift_finishes_an_interrupted_managed_change(box):
    setting = box.tmp / '60-jail-userns.conf'
    contents = '# Managed by Jail bootstrap\nkernel.apparmor_restrict_unprivileged_userns=0\n'
    setting.write_text(contents)
    result, _ = box('--yes', '--prereqs-only', '--lift-apparmor-userns', distro='ubuntu', apparmor=1)
    assert result.returncode == 0, result.stderr
    assert (box.tmp / 'userns').read_text() == '0\n'
    assert setting.read_text() == contents


@pytest.mark.parametrize('symlink', [False, True])
def test_apparmor_leaves_existing_configuration_and_runtime_untouched(box, symlink):
    setting = box.tmp / '60-jail-userns.conf'
    previous = box.tmp / 'operator-setting' if symlink else setting
    previous.write_text('# operator setting\nkernel.apparmor_restrict_unprivileged_userns=1\n')
    if symlink:
        setting.symlink_to(previous)
    for flag in ('--lift-apparmor-userns', '--undo-apparmor-userns'):
        result, _ = box('--yes', '--prereqs-only', flag, distro='ubuntu', apparmor=1,
                        have=('python3', 'git', 'podman', 'newuidmap'))
        assert result.returncode != 0, result.stderr
        assert previous.read_text() == '# operator setting\nkernel.apparmor_restrict_unprivileged_userns=1\n'
        assert setting.is_symlink() == symlink and (box.tmp / 'userns').read_text() == '1\n'


def test_apparmor_undo_refuses_a_binary_edited_jail_file(box):
    setting = box.tmp / '60-jail-userns.conf'
    edited = b'# Managed by Jail bootstrap\0\nkernel.apparmor_restrict_unprivileged_userns=0\n'
    setting.write_bytes(edited)
    result, _ = box('--yes', '--undo-apparmor-userns', distro='ubuntu')
    assert result.returncode != 0 and 'not an unchanged Jail bootstrap setting' in result.stderr
    assert setting.read_bytes() == edited and (box.tmp / 'userns').read_text() == '0\n'


@pytest.mark.parametrize('failed_write', ['staging', 'runtime'])
def test_apparmor_lift_cleans_up_when_a_write_fails(box, failed_write):
    def fail_write(text):
        if failed_write == 'staging':
            original = r'        printf "%s\n%s\n" "$marker" "$config" > "$staged" || fail "could not write $file"'
            partial = r'      { printf "%s\n" "$marker" > "$staged"; false; } || fail "could not write $file"'
            return replace_once(text, rf'^{re.escape(original)}$', partial)
        original = r'      if ! printf "0\n" > "$setting"; then'
        return replace_once(text, rf'^{re.escape(original)}$', '      if ! false; then')

    result, _ = box('--yes', '--lift-apparmor-userns', '--prereqs-only', distro='ubuntu', apparmor=1,
                    have=('python3', 'git', 'podman', 'newuidmap'), edit=fail_write)
    assert result.returncode != 0, result.stderr
    expected = 'could not write' if failed_write == 'staging' else 'could not lift the runtime restriction'
    assert expected in result.stderr
    assert not (box.tmp / '60-jail-userns.conf').exists() and not list(box.tmp.glob('.jail-userns.*'))
    assert (box.tmp / 'userns').read_text() == '1\n'


def test_apparmor_restores_runtime_value_when_undo_cannot_remove_setting(box):
    setting = box.tmp / '60-jail-userns.conf'
    original = '# Managed by Jail bootstrap\nkernel.apparmor_restrict_unprivileged_userns=0\n'
    setting.write_text(original)
    real_rm = shlex.quote(shutil.which('rm'))
    box.stub('rm', f'[ "$2" != {shlex.quote(str(setting))} ] || exit 1\nexec {real_rm} "$@"')
    result, _ = box('--yes', '--undo-apparmor-userns', distro='ubuntu')
    assert result.returncode != 0 and f'could not remove {setting}' in result.stderr
    assert setting.read_text() == original and (box.tmp / 'userns').read_text() == '0\n'


@pytest.mark.parametrize('flags', [['--yes'], ['--dry-run', '--lift-apparmor-userns'], ['--yes', '--lift-apparmor-userns']])
def test_the_apparmor_change_needs_its_own_flag(box, flags):
    """--yes accepts every other step, never a permanent, machine-wide relaxation."""
    result, calls = box(*flags, '--prereqs-only', distro='ubuntu', apparmor=1)
    assert result.returncode == 0, result.stderr
    lifted = flags == ['--yes', '--lift-apparmor-userns']
    assert (box.tmp / '60-jail-userns.conf').exists() == lifted
    assert (box.tmp / 'userns').read_text().strip() == ('0' if lifted else '1')
    if lifted:
        assert '--undo-apparmor-userns' in result.stderr
    elif '--lift-apparmor-userns' not in flags:
        assert "Codex won't start in Jail here" in result.stderr and 'run this again with --lift-apparmor-userns' in result.stderr


def uv_archive(tmp_path, marker):
    """A stand-in for uv's release archive: its uv and uvx record that they ran."""
    folder = tmp_path / 'made/uv-x86_64-unknown-linux-gnu'
    folder.mkdir(parents=True)
    for name in ('uv', 'uvx'):
        (folder / name).write_text(f'#!/bin/sh\necho "pinned-{name} $*" >> {marker}\n')
        (folder / name).chmod(0o755)
    archive = tmp_path / 'uv.tar.gz'
    subprocess.run(['tar', '-czf', str(archive), '-C', str(folder.parent), folder.name], check=True)
    return archive


@pytest.mark.parametrize('matches', [True, False])
def test_uv_is_installed_only_when_its_archive_matches_its_checksum(box, tmp_path, monkeypatch, matches):
    """No mutable installer script runs, and an archive that isn't the pinned one is never unpacked."""
    archive = uv_archive(tmp_path, tmp_path / 'calls.log')
    text = (ROOT / 'install.sh').read_text()
    pinned = re.search(r'echo "([0-9a-f]{64}) x86_64-unknown-linux-gnu"', text).group(1)
    for tool in ('tar', 'mv', 'gzip', 'cp'):
        (tmp_path / 'bin' / tool).symlink_to(shutil.which(tool))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    checker = tmp_path / 'bin/sha256sum'  # macOS has no sha256sum -c
    checker.write_text(f'#!{sys.executable}\nimport hashlib,sys\nfor line in sys.stdin:\n'
                       ' want,name=line.rstrip("\\n").split("  ",1)\n'
                       ' sys.exit(hashlib.sha256(open(name,"rb").read()).hexdigest()!=want)\n')
    checker.chmod(0o755)
    if matches:
        copy = tmp_path / 'root'
        copy.mkdir()
        (copy / 'install.sh').write_text(text.replace(pinned, digest))
        monkeypatch.setattr(sys.modules[__name__], 'ROOT', copy)
    result, calls = box('--yes', '--prereqs-only', distro='debian', have=('git', 'podman', 'newuidmap'), missing=('uv',),
                        curl=f'while [ $# -gt 1 ]; do [ "$1" = -o ] && cp {archive} "$2"; shift; done')
    url = next(c for c in calls if c.startswith('curl'))
    assert re.search(r'https://github\.com/astral-sh/uv/releases/download/\d+\.\d+\.\d+/uv-x86_64-unknown-linux-gnu\.tar\.gz', url)
    installed = tmp_path / 'home/.local/bin/uv'
    if matches:
        assert result.returncode == 0 and 'pinned-uv python install 3.12' in calls, (calls, result.stderr)
        assert installed.is_file() and (installed.parent / 'uvx').is_file()
    else:
        assert result.returncode != 0 and not installed.exists() and not any('pinned-uv' in c for c in calls)
        assert "doesn't match its pinned SHA-256" in result.stderr


def test_a_machine_with_no_pinned_uv_stops_before_downloading(box):
    result, calls = box('--yes', '--prereqs-only', distro='debian', have=('git', 'podman', 'newuidmap'), missing=('uv',),
                        machine='riscv64')
    assert result.returncode == 1 and 'no pinned uv for this machine' in result.stderr
    assert not any(c.startswith('curl') for c in calls)


def test_fedora_uses_dnf(box):
    result, calls = box('--yes', '--prereqs-only', distro='fedora')
    assert result.returncode == 0, result.stderr
    assert 'dnf install -y -q git podman python3' in calls and not any(c.startswith('uv') for c in calls)


def test_macos_installs_what_is_missing_with_homebrew(box):
    result, calls = box('--yes', '--prereqs-only', system='Darwin', have=('podman', 'git'))
    assert result.returncode == 0, result.stderr
    assert calls[0] == 'brew install python@3.12' and calls[1].startswith('git clone')


def test_macos_recognizes_the_standalone_podman_install(box):
    podman = box.tmp / 'podman-bin/podman'
    podman.parent.mkdir()
    podman.write_text('#!/bin/sh\nexit 0\n')
    podman.chmod(0o755)
    result, calls = box('--yes', '--prereqs-only', system='Darwin', have=('git', 'python3'))
    assert result.returncode == 0, result.stderr
    assert not any(call.startswith('brew install') for call in calls)


def test_macos_without_homebrew_offers_its_official_installer(box):
    result, _ = box('--dry-run', system='Darwin', managers=False)
    assert 'Homebrew' in result.stderr and 'raw.githubusercontent.com/Homebrew/install' in result.stderr


@pytest.mark.parametrize('git', ['folder', 'file'])  # a clone, or a git worktree (where .git is a file)
def test_everything_present_and_a_checkout_there_needs_no_steps(box, git):
    checkout = box.tmp / 'home/jail'
    (checkout / 'bin').mkdir(parents=True)
    if git == 'folder':
        (checkout / '.git').mkdir()
    else:
        (checkout / '.git').write_text('gitdir: /elsewhere/jail/.git/worktrees/jail\n')
    (checkout / 'bin/jail').write_text('#!/bin/sh\nexit 0\n')
    (checkout / 'bin/jail').chmod(0o755)
    result, calls = box('--prereqs-only', distro='debian', have=('python3', 'git', 'podman', 'newuidmap'), managers=False)
    assert result.returncode == 0 and calls == [], (result.stderr, calls)
    assert 'using the existing checkout' in result.stderr


def test_a_folder_that_is_not_a_checkout_is_refused(box):
    (box.tmp / 'home/jail').mkdir(parents=True)
    result, _ = box('--prereqs-only', distro='debian', have=('python3', 'git', 'podman', 'newuidmap'), managers=False)
    assert result.returncode == 1 and "isn't a Jail checkout" in result.stderr


@pytest.mark.parametrize('launcher_present', [True, False])
def test_an_archive_without_an_executable_launcher_does_not_fall_back(box, launcher_present):
    archive = box.tmp / 'archive'
    (archive / 'bin').mkdir(parents=True)
    (archive / '.archive-commit').write_text('a' * 40 + '\n')
    if launcher_present:
        launcher = archive / 'bin/jail'
        launcher.write_text('#!/bin/sh\nexit 0\n')
        launcher.chmod(0o644)

    result, calls = box('--yes', '--prereqs-only', script=archive / 'install.sh',
                        have=('python3', 'git', 'podman', 'newuidmap'), managers=False, explicit_dir=False)

    assert result.returncode == 1 and 'source archive needs an executable bin/jail' in result.stderr
    assert calls == []


def test_an_unsupported_system_stops_early(box):
    result, calls = box(system='FreeBSD', managers=False)
    assert result.returncode == 1 and 'not supported' in result.stderr and calls == []


def install_doctor_stub(box):
    controller = box.tmp / 'home/.local/share/jail/controller'
    snapshot = controller / '0123456789ab'
    (snapshot / 'bin').mkdir(parents=True)
    (controller / 'current').symlink_to(snapshot.name)
    doctor = snapshot / 'bin/jail'
    doctor.write_text(f'#!/bin/sh\necho "installed-jail $*" >> {shlex.quote(str(box.tmp / "calls.log"))}\n')
    doctor.chmod(0o755)
    return controller


def test_the_whole_run_ends_with_setup_and_doctor(box):
    checkout = box.tmp / 'home/jail'
    (checkout / 'bin').mkdir(parents=True)
    (checkout / '.git').mkdir()
    log = box.tmp / 'calls.log'
    (checkout / 'bin/jail').write_text(f'#!/bin/sh\necho "checkout-jail $*" >> {log}\n')
    (checkout / 'bin/jail').chmod(0o755)
    linked = box.tmp / 'home/.local/bin'
    linked.mkdir(parents=True)
    (linked / 'jail').write_text(f'#!/bin/sh\necho "jail $*" >> {log}\n')
    (linked / 'jail').chmod(0o755)
    install_doctor_stub(box)
    result, calls = box('--yes', distro='debian', have=('python3', 'git', 'podman', 'newuidmap'), managers=False)
    assert result.returncode == 0, result.stderr
    assert calls == [f'checkout-jail setup --from {checkout}', 'installed-jail doctor'] and 'done.' in result.stderr


@pytest.mark.parametrize('prereqs', [True, False])
def test_bootstrap_uses_installed_migration_for_an_older_checkout(box, prereqs):
    checkout = box.tmp / 'home/jail'
    (checkout / '.git').mkdir(parents=True)
    (checkout / 'bin').mkdir()
    (checkout / 'bin/jail').write_text('#!/bin/sh\nexit 88\n')
    (checkout / 'bin/jail').chmod(0o755)
    current = install_doctor_stub(box) / 'current'
    (current / 'containers').mkdir()
    (current / 'containers/profile-downgrade-layout').write_text('1')
    result, calls = box('--prereqs-only' if prereqs else '--yes', distro='debian',
                        have=('python3', 'git', 'podman', 'newuidmap'), managers=False)
    assert result.returncode == 0, result.stderr
    if prereqs:
        assert f'{current.resolve()}/bin/jail setup --from {checkout}' in result.stderr and not calls
    else:
        assert calls == [f'installed-jail setup --from {checkout}', 'installed-jail doctor']


@pytest.mark.parametrize('asks', ["'--no-prompt'", '"--no-prompt"', '', "'--no-prompt-later'", "# not '--no-prompt' yet"])
def test_yes_tells_setup_not_to_ask_when_it_knows_the_flag(box, asks):
    """Also with a terminal there, which setup would otherwise ask on. An older checkout would fail on the flag."""
    checkout = box.tmp / 'home/jail'
    (checkout / 'bin').mkdir(parents=True)
    (checkout / '.git').mkdir()
    (checkout / 'containers').mkdir()
    (checkout / 'containers/launcher.py').write_text(
        (ROOT / 'containers/launcher.py').read_text().replace("'--no-prompt'", asks))
    log = shlex.quote(str(box.tmp / 'calls.log'))
    (checkout / 'bin/jail').write_text(f'#!/bin/sh\necho "checkout-jail $*" >> {log}\n')
    (checkout / 'bin/jail').chmod(0o755)
    install_doctor_stub(box)
    result, calls = box('--yes', have=('python3', 'git', 'podman', 'newuidmap'), managers=False, answer='y')
    assert result.returncode == 0, result.stderr
    assert calls[0] == f'checkout-jail setup --from {checkout}' + (' --no-prompt' if asks.strip('"\'') == '--no-prompt' else '')


def test_setup_gets_the_terminal_to_ask_on_when_the_script_is_piped(box):
    checkout = box.tmp / 'home/jail'
    (checkout / 'bin').mkdir(parents=True)
    (checkout / '.git').mkdir()
    log = shlex.quote(str(box.tmp / 'calls.log'))
    (checkout / 'bin/jail').write_text(f'#!/bin/sh\n[ -t 0 ] && echo "$* on a terminal" >> {log}\n')
    (checkout / 'bin/jail').chmod(0o755)
    install_doctor_stub(box)
    result, calls = box(have=('python3', 'git', 'podman', 'newuidmap'), managers=False, answer='y')
    assert result.returncode == 0, result.stderr
    assert calls[0] == f'setup --from {checkout} on a terminal'


def test_setup_requires_current_controller_for_doctor(box):
    checkout = box.tmp / 'home/jail'
    (checkout / 'bin').mkdir(parents=True)
    (checkout / '.git').mkdir()
    (checkout / 'bin/jail').write_text('#!/bin/sh\nexit 0\n')
    (checkout / 'bin/jail').chmod(0o755)
    controller = install_doctor_stub(box)
    snapshot = controller / '0123456789ab'
    outside = box.tmp / snapshot.name
    snapshot.rename(outside)
    (controller / 'current').unlink()
    (controller / 'current').symlink_to(outside)
    result, calls = box('--yes', have=('python3', 'git', 'podman', 'newuidmap'), managers=False)
    assert result.returncode != 0 and 'current' in result.stderr
    assert calls == []


def test_it_is_posix_shell():
    for shell in ('sh', 'dash'):
        if shutil.which(shell):
            assert subprocess.run([shell, '-n', str(ROOT / 'install.sh')]).returncode == 0


def test_a_dry_run_downloads_nothing(box):
    result, calls = box('--dry-run', system='Darwin')
    assert result.returncode == 0 and not any(c.startswith('curl') for c in calls)


@pytest.mark.parametrize('git', ['folder', 'file'])  # a clone, or a git worktree (where .git is a file)
def test_run_from_a_checkout_uses_that_checkout(box, tmp_path, git):
    checkout = tmp_path / 'checkout'
    (checkout / 'bin').mkdir(parents=True)
    (checkout / 'bin/jail').write_text('#!/bin/sh\nexit 0\n')
    (checkout / 'bin/jail').chmod(0o755)
    if git == 'folder':
        (checkout / '.git').mkdir()
    else:
        (checkout / '.git').write_text('gitdir: /elsewhere/jail/.git/worktrees/checkout\n')
    result, _ = box('--dry-run', script=checkout / 'install.sh', explicit_dir=False)
    assert f'using this checkout: {checkout}' in result.stderr, result.stderr
    result, _ = box('--dry-run', script=checkout / 'install.sh')
    assert result.returncode == 0 and 'Download Jail into' in result.stderr


def test_inside_a_container_the_hosts_apparmor_setting_is_left_alone(box):
    result, calls = box('--yes', '--prereqs-only', distro='ubuntu', apparmor=1, container=1)
    assert result.returncode == 0, result.stderr
    assert not (box.tmp / '60-jail-userns.conf').exists() and 'user namespaces' not in result.stderr


def test_a_new_id_block_never_overlaps_another_users(box):
    result, calls = box('--yes', '--prereqs-only', distro='debian', subids=False, have=('git', 'podman', 'newuidmap',
                        'python3'), others='alice:100000:65536\nbob:200000:65536\n')
    assert result.returncode == 0, result.stderr
    assert any(c.startswith('usermod --add-subuids 327680-393215') for c in calls), calls  # the block after bob's


def test_a_failed_download_runs_nothing_and_fails(box):
    result, calls = box('--yes', '--prereqs-only', distro='debian', have=('git', 'podman', 'newuidmap'), curl='exit 22',
                        missing=('uv',))
    assert result.returncode != 0 and 'installer-ran' not in calls and not any(c.startswith('uv ') for c in calls)


def test_a_cut_off_download_runs_nothing(box, tmp_path):
    text = (ROOT / 'install.sh').read_text()
    cut = tmp_path / 'cut.sh'
    cut.write_text(text[:text.index('  # ---- Jail itself')])  # stops after the prerequisites
    result = subprocess.run(['/bin/sh', str(cut), '--yes'], capture_output=True, text=True, timeout=30,
                            env={'PATH': str(box.tmp / 'bin'), 'HOME': str(tmp_path)})
    assert result.returncode != 0 and not (box.tmp / 'calls.log').exists()


def test_a_preview_with_everything_installed_never_runs_doctor(box):
    checkout = box.tmp / 'home/jail'
    (checkout / 'bin').mkdir(parents=True)
    (checkout / '.git').mkdir()
    log = box.tmp / 'calls.log'
    (checkout / 'bin/jail').write_text(f'#!/bin/sh\necho "checkout-jail $*" >> {log}\n')
    (checkout / 'bin/jail').chmod(0o755)
    (box.tmp / 'home/.local/bin').mkdir(parents=True)
    (box.tmp / 'home/.local/bin/jail').write_text(f'#!/bin/sh\necho "jail $*" >> {log}\n')
    (box.tmp / 'home/.local/bin/jail').chmod(0o755)
    for flags in (('--dry-run',), ()):
        result, calls = box(*flags, distro='debian', have=('python3', 'git', 'podman', 'newuidmap'), managers=False)
        assert calls == [] and result.returncode == (0 if flags else 1), (flags, result.stderr)


def test_setup_runs_without_local_bin_on_path_so_it_adds_it_for_new_terminals(box):
    checkout = box.tmp / 'home/jail'
    (checkout / 'bin').mkdir(parents=True)
    (checkout / '.git').mkdir()
    log = box.tmp / 'calls.log'
    (checkout / 'bin/jail').write_text(f'#!/bin/sh\necho "PATH=$PATH" >> {log}\n')
    (checkout / 'bin/jail').chmod(0o755)
    (box.tmp / 'home/.local/bin').mkdir(parents=True)
    (box.tmp / 'home/.local/bin/jail').write_text('#!/bin/sh\nexit 0\n')
    (box.tmp / 'home/.local/bin/jail').chmod(0o755)
    install_doctor_stub(box)
    result, calls = box('--yes', distro='debian', have=('python3', 'git', 'podman', 'newuidmap'), managers=False)
    assert result.returncode == 0, result.stderr
    path = next(c for c in calls if c.startswith('PATH='))
    assert '.local/bin' not in path


def test_setup_receives_the_original_local_bin_membership_without_using_that_path(box):
    checkout = box.tmp / 'home/jail'
    (checkout / 'bin').mkdir(parents=True)
    (checkout / '.git').mkdir()
    log = shlex.quote(str(box.tmp / 'calls.log'))
    entry = checkout / 'bin/jail'
    entry.write_text(f'#!/bin/sh\nprintf "membership=%s path=%s\\n" "$JAIL_BOOTSTRAP_BIN_ON_PATH" "$PATH" >> {log}\n')
    entry.chmod(0o755)
    install_doctor_stub(box)
    original_path = box.tmp / 'home/.local/bin'
    result, calls = box('--yes', have=('python3', 'git', 'podman', 'newuidmap'), managers=False,
                        extra_env={'PATH': str(original_path)})
    assert result.returncode == 0, result.stderr
    setup = next(call for call in calls if call.startswith('membership='))
    assert setup.startswith('membership=1 path=') and str(original_path) not in setup


def test_homebrew_runs_unattended_with_yes(box):
    result, calls = box('--yes', '--prereqs-only', system='Darwin', have=('git', 'podman', 'python3'), missing=('brew',))
    assert result.returncode == 0, result.stderr
    assert 'unattended' in result.stderr and 'NONINTERACTIVE=1 /bin/bash' in result.stderr
    assert 'installer-ran' in result.stdout  # the downloaded installer itself ran


def test_privileged_arguments_come_from_system_tools(box):
    prefix, marker = box.tmp / 'ordinary-tools', box.tmp / 'ran-ordinary-tool'
    prefix.mkdir()
    for name in ('id', 'grep', 'awk', 'sed', 'head', 'tr'):
        tool = prefix / name
        tool.write_text(f'#!/bin/sh\nprintf "%s\\n" {name} >> {shlex.quote(str(marker))}\nexit 1\n')
        tool.chmod(0o755)

    def edit(script):
        path = shlex.quote(f'{prefix}:{box.tmp / "bin"}')
        return replace_once(script, r'^TOOL_PATH=.*$', f'TOOL_PATH={path}')

    result, calls = box('--yes', '--prereqs-only', distro='ubuntu', subids=False,
                        have=('git', 'podman', 'newuidmap', 'python3'),
                        others='existing:100000:65536\n', edit=edit)
    assert result.returncode == 0, result.stderr
    assert not marker.exists()
    assert f'usermod --add-subuids 196608-262143 {_CURRENT_USER}' in calls
    assert f'usermod --add-subgids 196608-262143 {_CURRENT_USER}' in calls


def test_bootstrap_ignores_inherited_tool_and_fixture_paths(box):
    incoming = box.tmp / 'incoming-bin'
    incoming.mkdir()
    marker = box.tmp / 'unexpected-tool'
    for name in ('apt-get', 'sudo', 'git', 'python3'):
        command = incoming / name
        command.write_text(f'#!/bin/sh\n: > {shlex.quote(str(marker))}\n')
        command.chmod(0o755)
    flags = {'PATH': str(incoming), 'JAIL_INSTALL_UNAME': 'FreeBSD',
             'JAIL_INSTALL_SUBIDS': str(incoming), 'JAIL_INSTALL_PYTHONS': str(incoming / 'python3'),
             'JAIL_INSTALL_USERNS': str(incoming / 'userns'), 'JAIL_INSTALL_SYSCTL_D': str(incoming)}
    result, calls = box('--yes', '--prereqs-only', distro='ubuntu', extra_env=flags)
    assert result.returncode == 0, result.stderr
    assert 'ubuntu 24.04' in result.stderr and 'apt-get install -y -qq git podman uidmap python3' in calls
    assert not marker.exists() and 'JAIL_INSTALL_' not in (ROOT / 'install.sh').read_text()


def test_bootstrap_accepts_an_explicit_absolute_python(box):
    chosen = box.tmp / 'operator python'
    marker = box.tmp / 'chosen-python'
    chosen.write_text(f'#!/bin/sh\nprintf "%s\\n" "$1" > {shlex.quote(str(marker))}\n')
    chosen.chmod(0o755)
    result, calls = box('--yes', '--prereqs-only', distro='ubuntu', have=('git', 'podman', 'newuidmap'),
                        extra_env={'JAIL_PYTHON': str(chosen)})
    assert result.returncode == 0, result.stderr
    assert marker.read_text() == '-I\n'
    assert all('apt-get' not in call for call in calls)


def test_bootstrap_as_root_uses_the_system_root_home_and_ignores_caller_python(box):
    caller = box.tmp / 'ambient-home'
    trusted = box.tmp / 'root-home'
    marker = box.tmp / 'selected-python'
    for path, label in ((caller / 'chosen-python', 'override'),
                        (caller / '.local/bin/python3.12', 'ambient-home'),
                        (trusted / '.local/bin/python3.12', 'root-home')):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f'#!/bin/sh\nprintf "{label}:%s\\n" "$HOME" >> {shlex.quote(str(marker))}\n')
        path.chmod(0o755)
    result, calls = box('--yes', '--prereqs-only', distro='ubuntu', have=('git', 'podman', 'newuidmap'), uid=0,
                        extra_env={'HOME': str(caller), 'JAIL_PYTHON': str(caller / 'chosen-python')})
    assert result.returncode == 0, result.stderr
    assert f'using the system root home: {trusted}' in result.stderr
    assert 'ignoring JAIL_PYTHON for the root installer' in result.stderr
    selected = marker.read_text().splitlines()
    assert selected and set(selected) == {f'root-home:{trusted}'}
    assert not any('apt-get' in call for call in calls)


def test_full_bootstrap_requires_an_ordinary_user(box):
    result, calls = box('--yes', uid=0)
    assert result.returncode != 0
    assert 'run Jail setup as an ordinary user' in result.stderr
    assert not calls


def test_help_is_built_in():
    result = subprocess.run(['/bin/sh', '-c', f'cat {ROOT / "install.sh"} | sh -s -- --help'], capture_output=True,
                            text=True, timeout=30)
    assert result.returncode == 0 and 'Options:' in result.stdout and 'set -eu' not in result.stdout


def test_piped_homebrew_installer_gets_the_terminal_after_asking(box):
    log = box.tmp / 'calls.log'
    installer = f'[ -t 0 ] && echo "installer stdin: terminal" >> {log} || echo "installer stdin: not a terminal" >> {log}'
    result, calls = box('--prereqs-only', system='Darwin', have=('git', 'podman', 'python3'), missing=('brew',),
                        answer='y', curl=box.homebrew_download(installer))
    assert result.returncode == 0, result.stderr
    assert 'installer stdin: terminal' in calls and 'Run it? [y/N]' in result.stderr
    assert 'unattended' not in result.stderr


def test_a_no_at_the_terminal_stops_before_that_step(box):
    result, calls = box('--prereqs-only', system='Darwin', have=('git', 'podman', 'python3'), missing=('brew',),
                        answer='n')
    assert result.returncode == 1 and 'stopped before: Install Homebrew' in result.stderr
    assert not any(c.startswith('curl') for c in calls)


def test_id_blocks_past_two_to_the_31_are_printed_whole(box):
    result, calls = box('--yes', '--prereqs-only', distro='debian', subids=False, have=('git', 'podman', 'newuidmap',
                        'python3'), others='alice:2147418112:65536\n')
    assert result.returncode == 0, result.stderr
    assert any(c.startswith('usermod --add-subuids 2147483648-2147549183') for c in calls), calls


def test_used_up_id_space_stops_without_changing_anything(box):
    result, calls = box('--yes', '--prereqs-only', distro='debian', subids=False, have=('git', 'podman', 'newuidmap',
                        'python3'), others='alice:4294836224:65536\n')
    assert result.returncode == 1 and 'no free block of IDs' in result.stderr
    assert not any(c.startswith('usermod') for c in calls)


def test_the_wrappers_look_for_python_where_install_sh_puts_it():
    lists = [re.search(r'for candidate in ([^;]+); do', (ROOT / f).read_text()).group(1).replace('${HOME:-}', '$HOME')
             for f in ('bin/jail',)]
    installer = (ROOT / 'install.sh').read_text()
    candidates = re.search(r"^PYTHON_CANDIDATES='([^']+)'$", installer, re.MULTILINE).group(1)
    ours = re.search(r'for where in ([^;]+); do', installer).group(1)
    prefix = '${JAIL_PYTHON:+"$JAIL_PYTHON"} '
    assert ours.startswith(prefix)
    ours = ours.removeprefix(prefix).replace('$PYTHON_CANDIDATES', candidates)
    assert lists[0] == ours
    assert not any(not w.strip('"').startswith(('/', '$HOME/')) for w in ours.split())  # no name looked up on PATH
    for where in ('/opt/homebrew/bin/python3.12', '/usr/local/bin/python3.12', '"$HOME/.local/bin/python3.12"'):
        assert where in ours  # Homebrew's python@3.12 has only versioned names in its bin; uv's goes in ~/.local/bin

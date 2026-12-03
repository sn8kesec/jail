"""Real rootless-Podman checks of jail plugin. See integration/conftest.py for how to run them."""
import os
import pty
import select
import subprocess
import time
from pathlib import Path

import pytest

from conftest import inspect, names, run, ssh_options

NAME = 'it-hello'
SCRIPT = '#!/bin/sh\ncase "$1" in --help) echo usage: it-hello;; *) cat "$(dirname "$(readlink -f "$0")")/../lib/text";; esac\n'
MANIFEST = f'''schema = 1
name = "{NAME}"
version = "1"
description = "Prints a line"
[commands]
{NAME} = "bin/run"
[files]
include = ["lib"]
[check]
command = ["{NAME}", "--help"]
'''
# What a session sees, and what it can do to the plugin folder.
PROBE = '''
import os
assert os.environ["PATH"].split(":")[-1] == "/opt/jail-plugins/bin", os.environ["PATH"]
for path in ("/opt/jail-plugins/new", "/opt/jail-plugins/bin/new", "/opt/jail-plugins/plugins/it-hello/lib/text"):
    try:
        open(path, "w")
    except OSError as exc:
        print("refused", exc.errno)
    else:
        raise SystemExit(path + " is writable")
for change in (lambda: os.unlink("/opt/jail-plugins/bin/it-hello"), lambda: os.rename("/opt/jail-plugins", "/opt/x"),
               lambda: os.chmod("/opt/jail-plugins/bin", 0o777)):
    try:
        change()
    except OSError:
        continue
    raise SystemExit("the plugin folder could be changed")
print("read-only")
'''


def approved(*words):
    """Run jail plugin at a terminal, and answer y once the question is up."""
    ours, theirs = pty.openpty()
    process = subprocess.Popen(['jail', 'plugin', *map(str, words)], stdin=theirs, stdout=theirs, stderr=theirs)
    os.close(theirs)
    out, answered, deadline = b'', False, time.monotonic() + 300
    try:
        while time.monotonic() < deadline:
            if select.select([ours], [], [], 0.5)[0]:
                try:
                    chunk = os.read(ours, 4096)
                except OSError:  # Linux: the other side is closed
                    break
                if not chunk:
                    break
                out += chunk
            elif process.poll() is not None:
                break
            if not answered and out.rstrip().endswith(b'[y/N]'):
                os.write(ours, b'y\n')
                answered = True
        assert process.wait(30) == 0 and answered, out.decode(errors='replace')
    finally:
        process.kill()
        os.close(ours)
    return out.decode(errors='replace')


@pytest.fixture
def plugin_profile(project):
    """The project uses profile it-plugin, which enables an installed plugin. All of it is put back afterwards."""
    source = project.with_name(project.name + '-plugin')
    for name, text in (('jail-plugin.toml', MANIFEST), ('bin/run', SCRIPT), ('lib/text', 'first\n')):
        (source / name).parent.mkdir(parents=True, exist_ok=True)
        (source / name).write_text(text)
    config = Path.home() / '.config/jail/config.toml'
    before = config.read_bytes() if config.exists() else None
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(f'version = 1\n[profiles.it-plugin]\n[projects."{project}"]\nprofile = "it-plugin"\n')
    try:
        shown = approved('add', source)
        assert 'the plugin passed its own check' in shown, shown
        approved('enable', NAME, '--profile', 'it-plugin')
        yield project, source
    finally:
        run('jail', 'stop', str(project))
        run('jail', 'plugin', 'disable', NAME, '--profile', 'it-plugin')
        run('jail', 'plugin', 'remove', NAME)
        if before is None:
            config.unlink()
        else:
            config.write_bytes(before)
        run('rm', '-rf', str(source))


@pytest.mark.parametrize('temp', [False, True])
def test_a_plugin_runs_and_the_agent_cannot_change_it(plugin_profile, temp):
    project, _ = plugin_profile
    extra = ['--temp'] if temp else []
    assert run('jail', 'exec', str(project), *extra, '--', NAME, '--help', check=True, timeout=600).stdout.endswith('usage: it-hello\n')
    assert run('jail', 'exec', str(project), *extra, '--', NAME, check=True, timeout=600).stdout.endswith('first\n')
    seen = run('jail', 'exec', str(project), *extra, '--', 'python3', '-I', '-c', PROBE, check=True, timeout=600).stdout
    assert seen.strip().endswith('read-only') and seen.count('refused') == 3


def test_a_plugin_is_on_the_path_of_an_ssh_session(plugin_profile):
    project, _ = plugin_profile
    run('jail', 'claude', str(project), check=True, timeout=600)
    agent = names(project)['agent']
    assert run('ssh', *ssh_options(project), agent, f'{NAME} --help', check=True, timeout=120).stdout == 'usage: it-hello\n'


def test_an_update_waits_for_the_next_container_and_a_disabled_plugin_is_gone(plugin_profile):
    project, source = plugin_profile
    run('jail', 'claude', str(project), check=True, timeout=600)
    agent = names(project)['agent']
    first = inspect(agent)['Id']
    (source / 'lib/text').write_text('second\n')
    approved('update', NAME)
    held = run('podman', 'exec', agent, f'/opt/jail-plugins/bin/{NAME}', check=True).stdout
    assert held == 'first\n' and inspect(agent)['Id'] == first
    assert run('jail', 'exec', str(project), '--', NAME, check=True, timeout=600).stdout.endswith('second\n')
    assert inspect(agent)['Id'] != first
    run('jail', 'plugin', 'disable', NAME, '--profile', 'it-plugin', check=True)
    gone = run('jail', 'exec', str(project), '--', 'sh', '-c', f'command -v {NAME}; ls /opt/jail-plugins/bin', timeout=600)
    assert gone.returncode and NAME not in gone.stdout

"""Real rootless-Podman checks of jail image use. See integration/conftest.py for how to run them."""
import errno
import json
import os
import signal
import subprocess
import time
from pathlib import Path

import pytest

from conftest import inspect, names, run, wait_until


def bare(image):
    """An image ID as Jail saves it: Podman prints some with a sha256: prefix."""
    return image and image.removeprefix('sha256:')


def image_of(name):
    info = inspect(name)
    return info and bare(info['Image'])


@pytest.fixture(scope='session')
def lean():
    """The lean image, built and checked by the installed Jail. Its ID."""
    run('jail', 'build', '--target', 'lean', check=True, timeout=1800)
    found = run('podman', 'image', 'inspect', '--format', '{{.Id}}', 'localhost/jail:lean', check=True).stdout
    return bare(found.strip())


def selected(project):
    found = json.loads(run('jail', 'status', str(project), '--json', check=True).stdout)['selected_image']
    return {**found, 'running': bare(found['running'])}


def test_a_project_switches_to_lean_and_back(started, lean):
    """The project's own container changes image and answers over the same SSH path; its relay stays on the
    bundled one."""
    project, n = started
    bundled = image_of(n['agent'])
    assert selected(project)['target'] == 'env' and run('jail', 'exec', str(project), '--', 'gcc', '--version').returncode == 0
    run('jail', 'image', 'use', 'lean', str(project), check=True, timeout=600)
    assert image_of(n['agent']) == lean != bundled and image_of(n['relay']) == bundled
    assert selected(project) == {'target': 'lean', 'image': lean, 'saved': True, 'running': lean, 'problem': None}
    tools = run('jail', 'exec', str(project), '--', 'sh', '-c', 'command -v gcc; command -v soffice', check=True).stdout
    assert 'gcc' not in tools and 'soffice' in tools
    run('jail', 'image', 'use', 'env', str(project), check=True, timeout=600)
    assert image_of(n['agent']) == bundled
    assert 'jail-selected' not in run('podman', 'images', '--format', '{{.Repository}}', check=True).stdout


def test_a_switch_killed_before_its_save_is_undone_by_the_next_start(started, lean):
    """A pipe in place of the saved choice holds the switch at its save: the switch first reads that file there, after
    SSH answered, and cannot write its choice before that read ends."""
    project, n = started
    bundled = image_of(n['agent'])
    record = Path.home() / '.local/share/jail/env-projects' / n['tag'] / 'image.json'
    saved = record.with_name('image.json.kept')
    record.rename(saved)
    os.mkfifo(record, 0o600)
    switch = pipe = None
    try:
        switch = subprocess.Popen(['jail', 'image', 'use', 'lean', str(project)], start_new_session=True,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 300
        while pipe is None:
            try:
                pipe = os.open(record, os.O_WRONLY | os.O_NONBLOCK)  # ENXIO until the switch reads it
            except OSError as exc:
                assert exc.errno == errno.ENXIO, exc
                assert switch.poll() is None, switch.stderr.read()[-2000:]
                assert time.monotonic() < deadline, 'the switch did not get to its save'
                time.sleep(0.05)
        assert image_of(n['agent']) == lean
        os.killpg(switch.pid, signal.SIGKILL)
        assert switch.wait() == -signal.SIGKILL and record.is_fifo()  # it wrote nothing
    finally:
        if switch and switch.poll() is None:
            os.killpg(switch.pid, signal.SIGKILL)
            switch.wait()
        if pipe is not None:
            os.close(pipe)
        saved.replace(record)
    assert image_of(n['agent']) == lean and selected(project)['target'] == 'env'
    run('jail', 'claude', str(project), check=True, timeout=600)
    assert image_of(n['agent']) == bundled


def test_a_saved_image_that_is_gone_refuses_the_start(project, lean):
    """The saved choice names an image this engine doesn't have; the project never falls back to another image."""
    n = names(project)
    run('jail', 'image', 'use', 'lean', str(project), check=True, timeout=600)
    record = Path.home() / '.local/share/jail/env-projects' / n['tag'] / 'image.json'
    saved = json.loads(record.read_text())
    record.chmod(0o600)
    record.write_text(json.dumps({**saved, 'image': '0' * 64}))
    refused = run('jail', 'claude', str(project), timeout=600)
    assert refused.returncode != 0 and 'is gone; run: jail build --target lean' in refused.stderr, refused.stderr
    assert inspect(n['agent']) is None
    run('jail', 'image', 'use', 'env', str(project), check=True, timeout=600)
    run('jail', 'claude', str(project), check=True, timeout=600)
    wait_until(lambda: inspect(n['agent'])['State']['Running'], 'the project did not start on the bundled image')
    kept = f'localhost/jail-selected:lean-{lean[:12]}'  # the edited choice no longer named it
    run('podman', 'untag', kept, kept, check=True)


# ---- custom images -----------------------------------------------------------------------------------

@pytest.fixture
def custom(tmp_path):
    """Builds an image of the operator's own: an official one and one more step as root. Forgets it again."""
    made = []

    def build(name, base, step):
        tag = f'localhost/jail-test-{name}'
        (tmp_path / 'Containerfile').write_text(f'ARG BASE\nFROM ${{BASE}}\nUSER root\nRUN {step}\nUSER agent\n')
        made.append((name, tag))
        run('podman', 'build', '--build-arg', f'BASE={base}', '-t', tag, str(tmp_path), check=True, timeout=1800)
        return tag
    yield build
    for name, tag in made:
        run('jail', 'image', 'remove', name)
        run('podman', 'rmi', tag)


def test_a_custom_image_with_a_package_is_added_chosen_and_started(project, lean, custom):
    """The package adds a system user, and the build runs Python, which are what the checks allow for."""
    n = names(project)
    base = run('jail', 'image', 'base', 'lean', check=True).stdout.strip()
    assert base == lean
    tag = custom('packages', base, 'apt-get update && apt-get install -y --no-install-recommends tcpdump && '
                 "python3 -c 'import wave, mailbox' && rm -rf /var/lib/apt/lists/*")
    run('jail', 'image', 'add', 'packages', tag, check=True, timeout=2400)
    image = bare(run('podman', 'image', 'inspect', '--format', '{{.Id}}', tag, check=True).stdout.strip())
    run('jail', 'image', 'use', 'packages', str(project), check=True, timeout=600)
    found = selected(project)
    assert (found['target'], found['image'], found['note']) == ('custom:packages', image, None)
    run('jail', 'exec', str(project), '--', 'sh', '-c', 'test -x /usr/bin/tcpdump', check=True, timeout=600)
    assert image_of(n['agent']) == image
    refused = run('jail', 'image', 'remove', 'packages')
    assert refused.returncode != 0 and 'jail image use env' in refused.stderr, refused.stderr
    run('jail', 'image', 'use', 'env', str(project), check=True, timeout=600)
    run('jail', 'image', 'remove', 'packages', check=True)
    tags = run('podman', 'images', '--format', '{{.Repository}}:{{.Tag}}', check=True).stdout
    assert 'jail-custom' not in tags and 'jail-selected:custom-' not in tags


def test_a_custom_image_with_a_changed_cli_is_refused(lean, custom):
    tag = custom('changed', lean, 'echo >> /usr/local/lib/jail-cli/package.json')
    refused = run('jail', 'image', 'add', 'changed', tag, timeout=2400)
    assert refused.returncode != 0 and '/usr/local/lib/jail-cli/package.json differs' in refused.stderr, refused.stderr
    assert 'changed' not in run('jail', 'image', 'list', check=True).stdout
    left = run('podman', 'ps', '-a', '--filter', 'name=jail-image-', '--format', '{{.Names}}', check=True).stdout
    assert not left.strip(), left

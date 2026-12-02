"""Update, failed update, rollback and recovery on real rootless Podman. The update test installs its own Jail in a
throwaway home, so the installed one (its controller, profiles and settings) isn't touched; only the engine's image
store is shared, so the build cache is reused."""
import json
import os
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest
from conftest import (ALLOWED_HOST, HERE, in_jail, in_plain_container, inspect, names, opened_at, parse_probe, run,
                      wait_until)

LIVE_TAG = 'localhost/jail:env'
MARKER = '/opt/agent-environment/update-marker.txt'


def image_id(ref):
    r = run('podman', 'image', 'inspect', '--format', '{{.Id}}', ref)
    return r.stdout.strip() if r.returncode == 0 else ''


class Install:
    """A Jail installed in a home of its own from a checkout of its own, which tracks an upstream of its own."""

    def __init__(self, root):
        self.home, self.checkout, self.upstream = root / 'home', root / 'checkout', root / 'upstream.git'
        self.project = self.home / 'project'
        self.controller = self.home / '.local/share/jail/controller'
        for folder in (self.home, self.checkout, self.project):
            folder.mkdir(parents=True)
        real = Path.home()
        # bin/jail refuses a Python inside an active environment, and the tests may run in one.
        inherited = {k: v for k, v in os.environ.items() if k not in ('VIRTUAL_ENV', 'CONDA_PREFIX')}
        self.env = {
            **inherited,
            'HOME': str(self.home),
            # Podman keeps its images and settings where they were; Jail's own state follows HOME.
            'XDG_DATA_HOME': os.environ.get('XDG_DATA_HOME') or str(real / '.local/share'),
            'XDG_CONFIG_HOME': os.environ.get('XDG_CONFIG_HOME') or str(real / '.config'),
            'JAIL_PYTHON': os.path.realpath(sys._base_executable),
            'GIT_CONFIG_GLOBAL': os.devnull,
        }

    def run(self, *cmd, check=True, timeout=900):
        return run(*map(str, cmd), check=check, timeout=timeout, env=self.env)

    def jail(self, *args, **kw):
        return self.run(self.home / '.local/bin/jail', *args, **kw)

    def git(self, *args):
        return self.run('git', '-C', self.checkout, '-c', 'user.name=jail-it', '-c', 'user.email=jail-it@example.invalid',
                        *args).stdout.strip()

    def seed(self):
        """The upstream's first commit: this revision's files."""
        self.run('git', 'init', '-q', '--bare', '--initial-branch=main', self.upstream)
        self.run('git', 'init', '-q', '--initial-branch=main', self.checkout)
        self.run('sh', '-c', 'git -C "$1" archive HEAD | tar -x -C "$2"', 'sh', HERE.parent, self.checkout)
        assert (self.checkout / 'containers/launcher.py').is_file()
        self.git('remote', 'add', 'origin', self.upstream)
        return self.publish('v1')

    def publish(self, message):
        """Commit the checkout, push it, and return the name its installed snapshot will have."""
        self.git('add', '-A')
        self.git('commit', '-q', '-m', message)
        self.git('push', '-q', '-u', 'origin', 'main')
        return self.git('rev-parse', 'HEAD')[:12]

    def current(self):
        return os.readlink(self.controller / 'current')

    def image(self, name):
        return json.loads((self.controller / f'.images-{name}.json').read_text())['engines']['default']['env']

    def marker(self):
        """The update marker and the profile's own file, as the project's container sees them."""
        r = self.jail('exec', self.project, '--', 'sh', '-c',
                      f'cat {MARKER} 2>/dev/null || echo none; cat /home/agent/.update-kept')
        return r.stdout.split()[-2:]

    def tags(self):
        """Every image tag this install made."""
        prefix = f'{LIVE_TAG}-i{(self.controller / ".install-id").read_text().strip()}-'
        found = json.loads(run('podman', 'images', '--format', 'json', check=True).stdout or '[]')
        # Podman lists an image once per tag, with every one of its tags each time.
        return sorted({t for image in found for t in image.get('Names') or [] if t.startswith(prefix)})

    def attempts(self):
        """The tags of unfinished install attempts, as Jail's own list has them."""
        recorded = json.loads((self.controller / '.image-tags.json').read_text())
        return [t for tags in recorded.values() for t in tags if '-try' in t]

    def installed(self):
        return (self.home / '.local/bin/jail').exists()

    def stop(self):
        if self.installed():
            self.jail('stop', self.project)

    def untag(self):
        if (self.controller / '.install-id').exists():
            # Every tag is tried, so one that fails doesn't leave the rest in the shared image store.
            failed = []
            for tag in self.tags():
                r = run('podman', 'untag', tag, tag)
                if r.returncode and run('podman', 'image', 'exists', tag).returncode != 1:  # 1: already gone
                    failed.append(r.stderr)
            assert not failed, '\n'.join(failed)


@pytest.fixture
def install():
    if not sys.platform.startswith('linux'):
        pytest.skip('needs Podman running on this host, not in a Podman machine')
    # Jail refuses to start beside a container that uses another home's state.
    for label in ('io.jail.env-project', 'jail.project'):
        others = run('podman', 'ps', '--filter', f'label={label}', '--format', '{{.Names}}', check=True).stdout.split()
        assert not others, f'stop these Jail containers first: {others}'
    root = (Path.home() / 'jail-it' / f'update-{uuid.uuid4().hex[:8]}').resolve()
    live, made = image_id(LIVE_TAG), Install(root)
    try:
        yield made
    finally:
        problems = []
        for step in (made.stop, made.untag, lambda: restore(live), lambda: remove(root)):
            try:  # each on its own: a failed stop must not leave the shared tag on this test's image
                step()
            except (OSError, ValueError, AssertionError, subprocess.SubprocessError) as exc:
                problems.append(str(exc))
        assert not problems, '\n'.join(problems)


def restore(live):
    """A rollback moves this tag; the other tests and the installed Jail use it."""
    if live:
        run('podman', 'tag', live, LIVE_TAG, check=True)
    elif image_id(LIVE_TAG):
        run('podman', 'untag', LIVE_TAG, LIVE_TAG, check=True)


def remove(root):
    # In Podman's user namespace: installed snapshots are read-only, and a container's files may have a mapped owner.
    run('podman', 'unshare', 'rm', '-rf', '--', str(root), check=True)


def container(project):
    info = inspect(names(project)['agent'])
    assert info and info['State']['Running'], info
    return info['Id'], info['State']['StartedAt']


def test_update_failed_update_and_rollback_keep_a_working_install(install):
    """A fresh install, an update killed while it builds, the same update run again, an upstream version that fails
    its checks, a rollback, and an update to the fixed version. The profile's files and (until it is started again)
    the running container survive each step."""
    v1 = install.seed()
    install.run(install.checkout / 'bin/jail', 'setup', '--from', install.checkout, timeout=1200)
    assert install.current() == v1
    install.jail('doctor')
    first = install.image(v1)
    install.run('git', 'init', '-q', install.project)
    install.jail('claude', install.project)
    install.jail('exec', install.project, '--', 'sh', '-c', 'echo kept > /home/agent/.update-kept')
    assert install.marker() == ['none', 'kept']
    running = container(install.project)

    marker = install.checkout / 'containers' / Path(MARKER).name
    marker.write_text('v2\n')
    # A build step that runs long enough to be killed in. Only the step's own output has the computed number; Podman
    # also prints the command as it starts the step.
    containerfile = install.checkout / 'containers/Containerfile'
    plain, copied = containerfile.read_text(), 'COPY containers/ /opt/agent-environment/\n'
    assert plain.count(copied) >= 1  # The first is the standard image's; `lean` and `dev` have their own.
    containerfile.write_text(plain.replace(copied, copied + 'RUN echo building-$((40+2)) && sleep 30\n', 1))
    v2 = install.publish('v2')

    # Killed inside that step, as when the machine loses power.
    log = install.home.parent / 'killed.log'
    with log.open('wb') as stream:
        update = subprocess.Popen([str(install.home / '.local/bin/jail'), 'update', '--yes'], env=install.env,
                                  stdin=subprocess.DEVNULL, stdout=stream, stderr=stream, start_new_session=True)
        try:
            deadline = time.monotonic() + 600
            while 'building-42' not in log.read_text(errors='replace'):
                assert update.poll() is None and time.monotonic() < deadline, log.read_text(errors='replace')[-3000:]
                time.sleep(0.05)
            assert install.attempts() and list(install.controller.glob(f'.stage-{v2}-*'))
        finally:
            if update.poll() is None:
                os.killpg(update.pid, signal.SIGKILL)
                update.wait(timeout=30)
    assert update.returncode == -signal.SIGKILL, log.read_text(errors='replace')[-3000:]
    assert install.attempts() and list(install.controller.glob(f'.stage-{v2}-*'))  # it never finished or cleaned up
    assert not (install.controller / v2).exists()
    assert install.current() == v1 and container(install.project) == running
    install.jail('doctor')

    install.jail('update', '--yes')
    assert install.current() == v2
    second = install.image(v2)
    assert second != first
    assert not install.attempts(), install.attempts()  # the killed attempt's record is gone too
    assert not list(install.controller.glob('.stage-*'))  # and its staged files
    assert not [t for t in install.tags() if '-try' in t], install.tags()  # and its tag
    install.jail('doctor')
    assert container(install.project) == running  # an update leaves a running container alone
    install.jail('claude', install.project)
    assert install.marker() == ['v2', 'kept']
    running = container(install.project)

    broken = install.checkout / 'containers/codex_session.py'
    good = broken.read_text()
    broken.write_text(good + '\ndef broken(:\n')
    containerfile.write_text(plain)
    v3 = install.publish('v3, which does not compile')
    failed = install.jail('update', '--yes', check=False)
    assert failed.returncode, failed.stdout + failed.stderr
    # The new version's own check refused it, so a network or build failure doesn't count as this test's failure.
    assert 'failed its checks' in failed.stderr and 'codex_session.py does not compile' in failed.stderr, failed.stderr
    assert install.current() == v2 and not (install.controller / v3).exists()
    assert not list(install.controller.glob(f'.stage-{v3}-*'))
    assert not install.attempts() and not [t for t in install.tags() if v3 in t], install.tags()
    assert container(install.project) == running
    install.jail('doctor')

    # The tag names v1's image already, which the suite's own Jail uses too; a rollback has to move it.
    run('podman', 'tag', second, LIVE_TAG, check=True)
    install.jail('rollback')
    assert install.current() == v1 and install.image(v1) == first
    assert image_id(LIVE_TAG) == first
    install.jail('doctor')
    assert container(install.project) == running  # so does a rollback to a version that keeps its relay's policy
    # The version rolled back to refreshes that relay: the rule is added, and nothing else of its policy changes.
    policy = install.home / '.local/share/jail/env-projects' / names(install.project)['tag'] / 'relay/policy.json'
    before = json.loads(policy.read_text())
    install.jail('net', 'allow', 'rollback.example.com', '--project', install.project)
    after = json.loads(policy.read_text())
    assert [d for d in after['destinations'] if d not in before['destinations']] == [
        {'host': 'rollback.example.com', 'port': 443, 'private': False}]
    assert [d for d in before['destinations'] if d not in after['destinations']] == []
    for data in (before, after):
        del data['destinations'], data['generated']
    assert before == after
    install.jail('claude', install.project)
    assert install.marker() == ['none', 'kept']

    broken.write_text(good)
    v4 = install.publish('v4, fixed')
    install.jail('update', '--yes')
    assert install.current() == v4
    install.jail('doctor')
    install.jail('claude', install.project)
    assert install.marker() == ['v2', 'kept']


def test_a_lost_relay_leaves_no_network_and_doctor_names_the_recovery(started):
    """With the relay gone the container has no way out, doctor fails and says what to do, and doing it works."""
    project, n = started

    def probe(*args):
        """Straight into the container: jail exec might repair it first."""
        return parse_probe(run('podman', 'exec', '-w', opened_at(project), n['agent'], 'python3', '.jail-probe.py', *args))

    # The controls: the target is reachable from an ordinary container, and this probe reaches the proxy.
    assert in_plain_container('connect-many', '1.1.1.1:443')['results'][0]['connected']
    assert probe('proxy', ALLOWED_HOST, '443')['status'] == 200
    run('podman', 'kill', n['relay'], check=True)
    wait_until(lambda: not inspect(n['relay'])['State']['Running'], 'the relay is still running')
    assert probe('proxy', ALLOWED_HOST, '443')['status'] is None
    assert [r['connected'] for r in probe('connect-many', '1.1.1.1:443')['results']] == [False]

    doctor = run('jail', 'doctor', '--json', timeout=600)
    row = next(r for r in json.loads(doctor.stdout)['runtime'] if r['check'] == 'relays')
    assert doctor.returncode == 1 and row['status'] == 'fail', (doctor.returncode, row)
    assert n['relay'] in row['detail'] and 'jail stop' in row['detail'], row

    run('jail', 'stop', str(project), check=True)
    run('jail', 'claude', str(project), check=True, timeout=600)
    assert in_jail(project, 'proxy', ALLOWED_HOST, '443')['status'] == 200
    run('jail', 'doctor', check=True, timeout=600)


def test_a_project_starts_again_after_its_containers_were_killed(started):
    """What a host restart leaves: every container stopped, none of them cleaned up."""
    project, n = started
    before = inspect(n['agent'])['Id']
    run('podman', 'kill', n['agent'], n['relay'], n['bridge'], check=True)
    wait_until(lambda: not any(inspect(n[k])['State']['Running'] for k in ('agent', 'relay', 'bridge')),
               'a container is still running')
    run('jail', 'claude', str(project), check=True, timeout=600)
    info = [inspect(n[k]) for k in ('agent', 'relay', 'bridge')]
    assert all(i and i['State']['Running'] for i in info), info
    assert info[0]['Id'] != before
    assert in_jail(project, 'proxy', ALLOWED_HOST, '443')['status'] == 200
    run('jail', 'doctor', check=True, timeout=600)

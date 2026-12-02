"""Real-container integration tests.

These start real rootless Podman containers through the installed `jail` command, so they're kept out of
the fast suite: they live outside tests/, need JAIL_INTEGRATION=1, and expect `jail setup` to have run.
CI runs them in .github/workflows/integration.yml. Locally: JAIL_INTEGRATION=1 python -m pytest integration

Every negative check runs integration/probe.py inside the container, which always reports "ran": true, so a
container that never started (or a missing command) can't pass as "blocked". Network checks also have a
positive control: the same probe, from an ordinary Podman container, does reach the target.
"""
import hashlib
import json
import os
import shutil
import socket
import socketserver
import subprocess
import threading
import time
import uuid
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ALLOWED_HOST = 'api.github.com'
# A real request to it that GitHub answers 200 even when the shared runner's unauthenticated primary rate limit is
# used up (the endpoint doesn't count against it; secondary limits still apply). /zen counts, and failed with 403.
ALLOWED_PATH = '/rate_limit'
DENIED_HOST = 'example.com'
REVOCATION_HOST = 'jail-revocation.test'
REVOCATION_PORT = 8443


def pytest_collection_modifyitems(config, items):
    reason = None
    if os.environ.get('JAIL_INTEGRATION') != '1':
        reason = 'set JAIL_INTEGRATION=1 to run real-container tests'
    elif not shutil.which('podman') or not shutil.which('jail'):
        reason = 'needs podman and an installed jail (run jail setup)'
    if reason:
        for item in items:
            item.add_marker(pytest.mark.skip(reason=reason))


def run(*cmd, check=False, timeout=300, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
    if check and r.returncode:
        raise AssertionError(f'{cmd} failed ({r.returncode}):\n{r.stdout[-2000:]}\n{r.stderr[-4000:]}')
    return r


def wait_until(ready, problem, timeout=10):
    deadline = time.monotonic() + timeout
    while not ready():
        assert time.monotonic() < deadline, problem
        time.sleep(0.2)


def names(project):
    tag = hashlib.sha256(str(project).encode()).hexdigest()[:16]
    name = 'jail-env-' + tag
    return {'tag': tag, 'agent': name, 'relay': name + '-relay', 'bridge': name + '-ssh', 'network': name + '-net'}


def inspect(name):
    r = run('podman', 'inspect', name)
    return json.loads(r.stdout)[0] if r.returncode == 0 else None


def parse_probe(r):
    """The probe's JSON result; fails the test if the probe didn't run (startup error, missing command)."""
    for line in reversed(r.stdout.splitlines()):
        if line.startswith('{'):
            data = json.loads(line)
            if data.get('ran'):
                return data
    raise AssertionError(f'probe did not run (exit {r.returncode}):\n{r.stdout[-1500:]}\n{r.stderr[-2500:]}')


def in_jail(project, *args, new=False, extra=()):
    """Run the probe in the project's Jail container (shared, or a --temp one with new=True)."""
    r = run('jail', 'exec', str(project), *(['--temp'] if new else []), *extra, '--',
            'python3', '/workspace/.jail-probe.py', *args, timeout=600)
    return parse_probe(r)


def volumes():
    return {v['Name'] for v in json.loads(run('podman', 'volume', 'ls', '--format', 'json', check=True).stdout or '[]')}


def in_plain_container(*args, network='bridge'):
    """Positive control: the same probe from an ordinary rootless Podman container, outside Jail."""
    r = run('podman', 'run', '--rm', f'--network={network}', '--entrypoint', 'python3',
            '-v', f'{HERE / "probe.py"}:/probe.py:ro', 'localhost/jail:env', '/probe.py', *args, timeout=300)
    return parse_probe(r)


def snapshot():
    """Every container and network on the engine, by ID, so cleanup checks see anything a run leaves."""
    containers = {c['Id'] for c in json.loads(run('podman', 'ps', '-a', '--format', 'json', check=True).stdout or '[]')}
    networks = {n.get('id') or n.get('Id') or n.get('name') for n in
                json.loads(run('podman', 'network', 'ls', '--format', 'json', check=True).stdout or '[]')}
    return containers, networks


def host_ip():
    """This machine's address on its main interface (what a container would use to reach the host)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('1.1.1.1', 53))
        return s.getsockname()[0]
    finally:
        s.close()


@pytest.fixture(scope='session')
def host_listener():
    """A TCP listener on every host address, so 'can a container reach the host?' has a real target."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.sendall(b'host-listener\n')

    server = socketserver.ThreadingTCPServer(('0.0.0.0', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()


@pytest.fixture
def project():
    """A fresh git project containing the probe; its shared container is stopped afterwards."""
    path = Path.home() / 'jail-it' / uuid.uuid4().hex[:8]
    path.mkdir(parents=True)
    run('git', 'init', '-q', str(path), check=True)
    (path / 'README.md').write_text('integration test project\n')
    shutil.copy(HERE / 'probe.py', path / '.jail-probe.py')
    yield path
    run('jail', 'stop', str(path))
    shutil.rmtree(path, ignore_errors=True)


def ssh_options(project):
    """The SSH client settings Jail writes for the project, straight to the container's sshd (as Jail's own
    readiness check connects), so a test runs what a desktop app's session runs."""
    config = Path.home() / '.local/share/jail/env-projects' / names(project)['tag'] / 'client_config'
    return ['-F', str(config), '-o', 'ProxyCommand=none', '-o', 'BatchMode=yes']


def certificates(files, tls, hostname='localhost'):
    """A fresh CA, a server certificate it signed, and a self-signed certificate for the same host."""
    key = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes']
    run('openssl', 'req', '-x509', *key, '-days', '1', '-subj', '/CN=jail-it-ca',
        '-keyout', str(files / 'ca.key'), '-out', str(files / 'ca.pem'), check=True)
    run('openssl', 'req', *key, '-subj', f'/CN={hostname}', '-keyout', str(tls / 'server.key'),
        '-out', str(files / 'server.csr'), check=True)
    (files / 'server.ext').write_text(f'subjectAltName=DNS:{hostname}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n'
                                      'extendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid,issuer\n'
                                      'subjectKeyIdentifier=hash\n')
    run('openssl', 'x509', '-req', '-in', str(files / 'server.csr'), '-CA', str(files / 'ca.pem'),
        '-CAkey', str(files / 'ca.key'), '-set_serial', '1', '-days', '1', '-extfile', str(files / 'server.ext'),
        '-out', str(tls / 'server.pem'), check=True)
    run('openssl', 'req', '-x509', *key, '-days', '1', '-subj', f'/CN={hostname}', '-addext', f'subjectAltName=DNS:{hostname}',
        '-keyout', str(tls / 'other.key'), '-out', str(tls / 'other.pem'), check=True)


@pytest.fixture
def revocation_upstream(project):
    """A TLS server on a disposable internal network, with its key outside the agent's project mount."""
    files = project.with_name(project.name + '-upstream')
    tls = files / 'tls'
    tls.mkdir(parents=True)
    network = names(project)['agent'] + '-revocation'
    server = network + '-upstream'
    try:
        certificates(files, tls, REVOCATION_HOST)
        shutil.copyfile(files / 'ca.pem', project / '.revocation-ca.pem')
        run('podman', 'network', 'create', '--internal', network, check=True)
        run('podman', 'run', '-d', '--name', server, '--network', network, '--network-alias', REVOCATION_HOST,
            '--userns=keep-id', '--user', f'{os.getuid()}:{os.getgid()}',
            '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges',
            '-v', f'{tls}:/tls:ro', '-v', f'{HERE / "probe.py"}:/probe.py:ro',
            '--entrypoint', 'python3', 'localhost/jail:env', '/probe.py', 'hold-upstream',
            '/tls/server.pem', '/tls/server.key', str(REVOCATION_PORT), check=True)
        wait_until(lambda: 'ready' in run('podman', 'logs', server, timeout=5, check=True).stdout.splitlines(),
                   'the controlled TLS upstream did not start')
        address = inspect(server)['NetworkSettings']['Networks'][network]['IPAddress']
        yield network, address
    finally:
        run('podman', 'rm', '-f', '-t', '0', server)
        run('podman', 'network', 'rm', network)
        shutil.rmtree(files, ignore_errors=True)


IT_MANAGED_SETTINGS = '{"availableModels": ["jail-it-model"]}\n'


@pytest.fixture
def provider_profile(project):
    """config.toml maps the project to profile it-provider, which sets provider_env (AWS_REGION), ca_file (a
    fresh CA, common name jail-it-ca) and managed_settings (IT_MANAGED_SETTINGS). The files sit beside the
    project, where a Podman machine can mount them; the project gets the TLS server certificates of certificates()
    in .jail-tls/. Yields (project, the CA's common name); an existing config.toml is put back afterwards."""
    files = project.parent / (project.name + '-files')
    files.mkdir()
    (project / '.jail-tls').mkdir()
    (files / 'provider.json').write_text(json.dumps({'AWS_REGION': 'jail-it-region'}))
    (files / 'managed.json').write_text(IT_MANAGED_SETTINGS)
    certificates(files, project / '.jail-tls')
    config = Path.home() / '.config/jail/config.toml'
    before = config.read_bytes() if config.exists() else None
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(f'version = 1\n[profiles.it-provider]\nprovider_env = "{files / "provider.json"}"\n'
                      f'ca_file = "{files / "ca.pem"}"\nmanaged_settings = "{files / "managed.json"}"\n'
                      f'[projects."{project}"]\nprofile = "it-provider"\n')
    try:
        yield project, 'jail-it-ca'
    finally:
        run('jail', 'stop', str(project))  # before its profile goes away
        if before is None:
            config.unlink()
        else:
            config.write_bytes(before)
        shutil.rmtree(files, ignore_errors=True)


@pytest.fixture
def started(project):
    """The project's shared container, started through the real `jail claude` command."""
    r = run('jail', 'claude', str(project), timeout=600)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-4000:]
    return project, names(project)

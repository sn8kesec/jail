"""Host and engine contract tests.

Shared behavioral engine assertions are parametrized over `backend_factory` so future backends
(such as rootless Docker Engine) can plug into the same contract. Podman CLI argument and JSON
fixture checks live in a separate section below, followed by host-boundary contract checks.
"""

from __future__ import annotations

import importlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
# Keep hosttools from conftest.py's autouse fixture so TRUSTED = () stays patched; derive all
# remaining controller modules from containers/*.py so newly added modules cannot leak across tests.
MODULES = tuple(
    sorted(path.stem for path in (ROOT / 'containers').glob('*.py') if path.stem not in ('__init__', 'hosttools'))
)


def done(stdout: str = '', returncode: int = 0, stderr: str = '') -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(('podman',), returncode, stdout=stdout, stderr=stderr)


def podman_info(
    *,
    os_name: str = 'linux',
    arch: str = 'arm64',
    rootless: bool = True,
    cpus: object = 4,
    mem_total: object = 8 * (1 << 30),
    hostname: str = 'podman-vm',
    graph_root: str = '/var/home/core/.local/share/containers/storage',
    remote: bool = False,
    uid_sizes: tuple[int, ...] = (1, 1000000),
    gid_sizes: tuple[int, ...] = (1, 1000000),
) -> dict:
    def rows(sizes):
        out = [{'container_id': 0, 'host_id': 501, 'size': sizes[0]}] if sizes else []
        out += [{'container_id': 1, 'host_id': 100000, 'size': s} for s in sizes[1:]]
        return out

    return {
        'host': {
            'os': os_name,
            'arch': arch,
            'cpus': cpus,
            'memTotal': mem_total,
            'hostname': hostname,
            'serviceIsRemote': remote,
            'security': {'rootless': rootless},
            'idMappings': {'uidmap': rows(uid_sizes), 'gidmap': rows(gid_sizes)},
        },
        'store': {'graphRoot': graph_root},
    }


@pytest.fixture
def mod(monkeypatch, host_tools):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    saved = {name: sys.modules.pop(name) for name in MODULES if name in sys.modules}
    loaded = SimpleNamespace(**{name: importlib.import_module(name) for name in MODULES}, hosttools=host_tools)
    yield loaded
    for name in MODULES:
        sys.modules.pop(name, None)
    sys.modules.update(saved)


@pytest.fixture(params=['podman'])
def backend_factory(request, mod):
    """Return a factory(runner) -> Engine for each supported backend."""
    if request.param == 'podman':
        return lambda runner=None: mod.engine.PodmanEngine(runner=runner)
    raise AssertionError(f'unknown backend {request.param!r}')


# ---- Shared engine contract (parametrized over backend_factory) ------------------------------------


def test_engine_info_and_readiness_pass_for_rootless_linux_with_subids(backend_factory):
    payload = podman_info()
    backend = backend_factory(lambda *a, **k: done(json.dumps(payload)))
    details = backend.check_ready()
    assert details.os == 'linux'
    assert details.arch == 'arm64'
    assert details.rootless is True
    assert details.hostname == 'podman-vm'
    assert details.graph_root == '/var/home/core/.local/share/containers/storage'
    res = backend.resources()
    assert res.cpus == 4 and res.mem_total == 8 * (1 << 30)


@pytest.mark.parametrize(
    'overrides, match',
    [
        ({'os_name': 'darwin'}, 'Linux'),
        ({'rootless': False}, 'rootless'),
        ({'uid_sizes': (1,)}, '65536'),
        ({'gid_sizes': (1,)}, '65536'),
    ],
)
def test_engine_readiness_refuses_non_linux_rootful_or_short_subids(backend_factory, overrides, match):
    payload = podman_info(**overrides)
    backend = backend_factory(lambda *a, **k: done(json.dumps(payload)))
    with pytest.raises(ValueError, match=match):
        backend.check_ready()


def test_engine_readiness_is_independent_of_resource_parsing(backend_factory):
    """Unreadable or zero CPU/memory fields must not block readiness checks or hide a rootless error."""
    for overrides in ({'cpus': 'bad', 'mem_total': None}, {'cpus': 0, 'mem_total': 0}):
        payload = podman_info(**overrides)
        backend = backend_factory(lambda *a, **k: done(json.dumps(payload)))
        assert backend.check_ready().rootless is True
        with pytest.raises(ValueError, match='CPU or memory'):
            backend.resources()


def test_engine_info_reports_malformed_json_clearly(backend_factory):
    backend = backend_factory(lambda *a, **k: done('not-json'))
    with pytest.raises(ValueError, match='unreadable engine info'):
        backend.info()
    with pytest.raises(ValueError, match='unreadable engine info'):
        backend.check_id_mappings()


def test_engine_readiness_can_skip_subid_check_when_requested(backend_factory):
    payload = podman_info(uid_sizes=(1,), gid_sizes=(1,))
    backend = backend_factory(lambda *a, **k: done(json.dumps(payload)))
    assert backend.check_ready(check_ids=False).rootless is True


def test_engine_image_and_network_exists_distinguish_absent_from_engine_error(backend_factory):
    def runner(*args, **kwargs):
        ref = args[-1]
        if ref == 'present':
            return done(returncode=0)
        if ref == 'absent':
            return done(returncode=1)
        return done(returncode=125, stderr='cannot connect to engine')

    backend = backend_factory(runner)
    assert backend.image_exists('present') is True
    assert backend.image_exists('absent') is False
    with pytest.raises(ValueError, match='cannot connect to engine'):
        backend.image_exists('broken')

    assert backend.network_exists('present') is True
    assert backend.network_exists('absent') is False
    with pytest.raises(ValueError, match='cannot connect to engine'):
        backend.network_exists('broken')


def test_engine_inspect_container_distinguishes_missing_from_engine_error(backend_factory):
    def runner(*args, **kwargs):
        name = args[-1]
        if name == 'missing':
            return done(returncode=125, stderr='Error: no such container "missing"')
        if name == 'exit1_err':
            return done(returncode=1, stderr='Error: permission denied')
        if name == 'broken':
            return done(returncode=125, stderr='Error: connection refused')
        if name == 'garbled':
            return done('not-json', returncode=0)
        if name == 'bad_port':
            return done(
                json.dumps(
                    [
                        {
                            'Name': '/bad_port',
                            'State': {'Running': True},
                            'NetworkSettings': {
                                'Ports': {
                                    '2222/tcp': [
                                        {'HostIp': '127.0.0.1', 'HostPort': 'not-a-port'},
                                        {'HostIp': '127.0.0.1', 'HostPort': '43222'},
                                    ]
                                }
                            },
                        }
                    ]
                )
            )
        return done(
            json.dumps(
                [
                    {
                        'Name': '/c1',
                        'State': {'Running': True},
                        'Image': 'sha256:1234',
                        'Config': {'Labels': {'io.jail.env-version': 'v1'}},
                    }
                ]
            )
        )

    backend = backend_factory(runner)
    assert backend.inspect_container('missing') is None
    with pytest.raises(ValueError, match='permission denied'):
        backend.inspect_container('exit1_err')
    with pytest.raises(ValueError, match='connection refused'):
        backend.inspect_container('broken')
    with pytest.raises(ValueError, match='unreadable inspect output'):
        backend.inspect_container('garbled')
    with pytest.raises(ValueError, match='invalid port'):
        backend.published_port('bad_port', '2222/tcp')
    state = backend.inspect_container('c1')
    assert state is not None and state.name == 'c1' and state.running is True
    assert state.labels == {'io.jail.env-version': 'v1'}


def test_engine_bind_mount_preserves_resolve_source_protection(backend_factory, project, tmp_path):
    """Callers that validated a path pass resolve_source=False so a swapped symlink is not followed."""
    backend = backend_factory()
    rw = backend.bind_mount_args(project, '/workspace')
    ro = backend.bind_mount_args(project, '/run/codex-policy', readonly=True)
    assert rw == ['--mount', f'type=bind,src={project.resolve()},dst=/workspace']
    assert ro == ['--mount', f'type=bind,src={project.resolve()},dst=/run/codex-policy,ro']

    outside = tmp_path / 'outside'
    child = outside / 'sub'
    child.mkdir(parents=True)
    swapped = tmp_path / 'swapped'
    swapped.symlink_to(outside)
    unresolved = backend.bind_mount_args(swapped, '/workspace', resolve_source=False)
    assert unresolved == ['--mount', f'type=bind,src={swapped},dst=/workspace']
    with pytest.raises(ValueError, match='symlink'):
        backend.bind_mount_args(swapped, '/workspace', resolve_source=True)

    nested = swapped / 'sub'
    assert backend.bind_mount_args(nested, '/workspace', resolve_source=False) == [
        '--mount',
        f'type=bind,src={nested},dst=/workspace',
    ]
    assert backend.bind_mount_args(nested, '/workspace', resolve_source=True) == [
        '--mount',
        f'type=bind,src={child.resolve()},dst=/workspace',
    ]

    bad = project / 'a,b'
    bad.mkdir()
    with pytest.raises(ValueError, match='separator'):
        backend.bind_mount_args(bad, '/workspace')


def test_engine_contract_reports_its_own_failures(mod, backend_factory):
    backend = backend_factory(lambda *args, **kwargs: done(returncode=125, stderr='machine stopped\n'))
    for call in (backend.list_containers, lambda: backend.inspect_containers(['c1'])):
        with pytest.raises(mod.engine.EngineCommandError, match='^machine stopped$'):
            call()
    assert backend.inspect_containers(iter(())) == []
    unreadable = backend_factory(lambda *args, **kwargs: done('not json'))
    with pytest.raises(mod.engine.EngineCommandError, match='unreadable'):
        unreadable.inspect_containers(['c1'])


# ---- Podman adapter CLI and JSON contract -----------------------------------------------------------


def test_podman_identity_tracks_local_and_named_remote_connections(mod, monkeypatch):
    monkeypatch.setattr(mod.podman.platform, 'system', lambda: 'Linux')
    local_info = podman_info(hostname='workstation', graph_root='/home/u/.local/share/containers/storage', remote=False)
    local_backend = mod.engine.PodmanEngine(runner=lambda *a, **k: done(json.dumps(local_info)))
    ident = local_backend.identity()
    assert ident.engine == 'podman'
    assert ident.connection is None
    assert len(ident.identity) == 64

    monkeypatch.setattr(mod.podman.platform, 'system', lambda: 'Darwin')
    remote_info = podman_info(hostname='mac-vm', remote=True)
    connections = [
        {'Name': 'podman-machine-default', 'URI': 'ssh://core@127.0.0.1:50000/run/podman.sock', 'Default': True}
    ]

    def remote_runner(*args, **kwargs):
        if args[:3] == ('system', 'connection', 'list'):
            return done(json.dumps(connections))
        return done(json.dumps(remote_info))

    remote_backend = mod.engine.PodmanEngine(runner=remote_runner)
    remote_ident = remote_backend.identity()
    assert remote_ident.connection == 'podman-machine-default'
    assert remote_ident.identity != ident.identity


def test_podman_image_network_and_container_cli_arguments(mod):
    calls = []

    def runner(*args, check=True, capture=True):
        calls.append(args)
        if args[:2] == ('image', 'inspect'):
            if args[-1] == 'localhost/jail:env':
                return done('sha256:abcdef0123456789\n')
            return done('', returncode=1)
        if args[:2] == ('network', 'inspect'):
            return done(json.dumps([{'subnets': [{'subnet': '10.89.12.0/24'}]}]))
        if args[:2] == ('container', 'inspect'):
            if args[2] == 'jail-env-abc-relay':
                return done(
                    json.dumps(
                        [
                            {
                                'Name': 'jail-env-abc-relay',
                                'State': {'Running': True},
                                'NetworkSettings': {'Networks': {'jail-env-abc-net': {'IPAddress': '10.89.12.2'}}},
                            }
                        ]
                    )
                )
            if args[2] == 'jail-env-abc-ssh':
                return done(
                    json.dumps(
                        [
                            {
                                'Name': 'jail-env-abc-ssh',
                                'State': {'Running': True},
                                'NetworkSettings': {
                                    'Ports': {'2222/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '43222'}]}
                                },
                            }
                        ]
                    )
                )
            return done(returncode=125, stderr='no such container')
        if args[:2] == ('ps', '-q'):
            return done('c1\nc2\n')
        if args[:1] == ('logs',):
            return done('out\n', stderr='err\n')
        return done()

    backend = mod.engine.PodmanEngine(runner=runner)
    assert backend.image_id('localhost/jail:env') == 'abcdef0123456789'
    assert backend.image_id('localhost/jail:missing') is None
    backend.tag_image('abcdef0123456789', 'localhost/jail:env')
    assert backend.untag_image('localhost/jail:env') is True
    assert ('tag', 'abcdef0123456789', 'localhost/jail:env') in calls
    # Passing the tag twice removes only that tag (one-argument untag removes every tag).
    assert ('untag', 'localhost/jail:env', 'localhost/jail:env') in calls

    backend.create_network('jail-env-abc-net', internal=True, disable_dns=True, labels={'io.jail.env-project': ''})
    assert (
        'network',
        'create',
        '--internal',
        '--disable-dns',
        '--label',
        'io.jail.env-project',
        'jail-env-abc-net',
    ) in calls
    assert backend.network_client_ip('jail-env-abc-net') == '10.89.12.254'
    backend.connect_network('jail-env-abc-net', 'jail-env-abc-relay')
    assert backend.container_network_ip('jail-env-abc-relay', 'jail-env-abc-net') == '10.89.12.2'
    assert ('container', 'inspect', 'jail-env-abc-relay') in calls
    assert backend.published_port('jail-env-abc-ssh', '2222/tcp') == mod.engine.PublishedEndpoint(
        host_ip='127.0.0.1', host_port=43222
    )
    assert backend.remove_network('jail-env-abc-net') is True
    assert ('network', 'rm', 'jail-env-abc-net') in calls
    assert backend.list_containers(filters=('label=io.jail.env-project',)) == ['c1', 'c2']
    assert backend.logs('jail-env-abc', tail=20) == ('out\n', 'err\n')
    backend.remove_container('jail-env-abc', timeout=5)
    assert ('rm', '-f', '-t', '5', 'jail-env-abc') in calls


def test_podman_engine_run_applies_hardening_defaults(mod, monkeypatch):
    recorded = []
    monkeypatch.setattr(mod.podman.subprocess, 'run', lambda cmd, **kw: recorded.append(cmd) or done())
    backend = mod.engine.default_engine()
    backend.run('run', '--rm', 'localhost/jail:env', 'true')
    assert '--userns=keep-id' in recorded[0]
    assert '--http-proxy=false' in recorded[0]

    recorded.clear()
    backend.run('run', '--userns=host', '--http-proxy=true', 'localhost/jail:env', 'true')
    assert '--userns=keep-id' not in recorded[0]
    assert '--http-proxy=false' not in recorded[0]


# ---- Host contract ----------------------------------------------------------------------------------


def test_host_workspace_contract_enforces_mount_boundaries(mod, project, tmp_path):
    assert mod.paths.workspace(project) == project.resolve()

    with pytest.raises(ValueError, match='home directory'):
        mod.paths.workspace(Path.home())

    cred_project = tmp_path / 'has-aws'
    (cred_project / '.aws').mkdir(parents=True)
    with pytest.raises(ValueError, match='credential'):
        mod.paths.workspace(cred_project)

    fifo_project = tmp_path / 'has-fifo'
    fifo_project.mkdir()
    os.mkfifo(fifo_project / 'agent.pipe')
    with pytest.raises(ValueError, match='FIFO'):
        mod.paths.workspace(fifo_project)


def test_host_tool_lookup_refuses_executables_inside_selected_project(mod, project, monkeypatch):
    fake_bin = project / 'bin'
    fake_bin.mkdir()
    fake_podman = fake_bin / 'podman'
    fake_podman.write_text('#!/bin/sh\nexit 0\n')
    fake_podman.chmod(0o755)

    monkeypatch.setenv('PATH', str(fake_bin))
    mod.hosttools.select(project)
    found, refused = mod.hosttools.search('podman')
    assert found is None
    assert refused and str(project.resolve()) in refused[0]


def test_host_managed_write_refuses_symlinks_and_sets_mode(mod, tmp_path):
    target = tmp_path / 'secret.json'
    mod.profiles.write_managed(target, '{"ok": true}\n', 0o600)
    assert target.read_text() == '{"ok": true}\n'
    assert (target.stat().st_mode & 0o777) == 0o600

    link = tmp_path / 'link.json'
    link.symlink_to(target)
    with pytest.raises(ValueError, match='regular'):
        mod.profiles.write_managed(link, '{}', 0o600)


def test_host_proxy_command_pins_interpreter_and_connection(mod, project):
    state = mod.jail_env.DEFAULT_STATE
    line = mod.jail_env.proxy_command(project, state, connection='work-vm')
    words = shlex.split(line)
    assert words[0] == '/usr/bin/env'
    assert any(w.startswith('PATH=') for w in words)
    assert 'JAIL_PODMAN_CONNECTION=work-vm' in words
    assert sys.executable in words
    assert words[-5:] == ['connect', '--project', str(project), '--state-dir', str(state)]


def test_launcher_engine_vm_and_image_helpers_delegate_through_backend(mod, monkeypatch):
    calls = []

    def fake_docker(*args, **kwargs):
        calls.append(args)
        if args[:1] == ('info',):
            return done(json.dumps(podman_info(cpus=6, mem_total=12 * (1 << 30))))
        if args[:2] == ('image', 'inspect'):
            return done('sha256:deadbeef\n')
        return done()

    monkeypatch.setattr(mod.launcher, 'docker', fake_docker)
    mod.launcher.engine()
    assert mod.launcher.vm() == (6, 12 * (1 << 30))
    assert mod.launcher.image_id('localhost/jail:env') == 'deadbeef'
    assert mod.launcher.untag('localhost/jail:env') is True
    assert ('untag', 'localhost/jail:env', 'localhost/jail:env') in calls


def test_podman_exec_and_volume_lifecycle_contract(mod):
    calls = []
    volumes = {'jail-existing-home'}

    def runner(*args, **kwargs):
        calls.append((args, kwargs))
        if args[:2] == ('volume', 'exists'):
            name = args[2]
            if name == 'broken':
                return done(returncode=125, stderr='volume lookup failed')
            return done(returncode=0 if name in volumes else 1)
        if args[:2] == ('volume', 'create'):
            volumes.add(args[-1])
            return done()
        if args[:2] == ('volume', 'rm'):
            volumes.discard(args[-1])
            return done()
        return done('ok\n')

    backend = mod.engine.PodmanEngine(runner=runner)
    res = backend.exec('jail-env-abc', 'pgrep', '-x', 'sshd', workdir='/workspace', timeout=75)
    assert res.returncode == 0
    assert calls[0][0] == ('exec', '-w', '/workspace', 'jail-env-abc', 'pgrep', '-x', 'sshd')
    assert calls[0][1]['timeout'] == 75

    assert backend.volume_exists('jail-existing-home') is True
    assert backend.volume_exists('jail-missing-home') is False
    with pytest.raises(subprocess.CalledProcessError) as failed:
        backend.volume_exists('broken')
    assert failed.value.stderr == 'volume lookup failed'

    backend.create_volume('jail-new-home', labels={'jail.volume': 'home'})
    assert ('volume', 'create', '--label', 'jail.volume=home', 'jail-new-home') in [c[0] for c in calls]
    assert backend.volume_exists('jail-new-home') is True
    assert backend.remove_volume('jail-new-home', force=True, check=False) is True
    assert ('volume', 'rm', '-f', 'jail-new-home') in [c[0] for c in calls]


def test_jail_env_and_network_delegate_through_backend(mod, monkeypatch, project, capsys):
    calls = []

    class FakeBackend:
        def top(self, name, *columns):
            calls.append(('top', name, columns))
            return done('PID COMMAND\n1 sshd\n')

        def image_id(self, ref):
            calls.append(('image_id', ref))
            return 'cafebabe'

        def logs(self, name, *, tail=40):
            calls.append(('logs', name, tail))
            return '', json.dumps({'event': 'deny', 'host': 'example.com', 'port': 443, 'time': 1}) + '\n'

    fake = FakeBackend()
    monkeypatch.setattr(mod.jail_env, 'backend', lambda: fake)
    monkeypatch.setattr(mod.network.engine_mod, 'default_engine', lambda runner=None: fake)
    assert mod.jail_env.active_sessions('jail-env-abc') == 0
    info = {'Config': {'Labels': {mod.jail_env.VERSION_LABEL: mod.jail_env.VERSION}}, 'Image': 'sha256:cafebabe'}
    assert mod.jail_env.up_to_date(info) is True
    assert mod.network.blocked(project, as_json=True) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]['host'] == 'example.com'
    assert calls == [
        ('top', 'jail-env-abc', ('pid', 'comm')),
        ('image_id', mod.jail_env.controller_image()),
        ('logs', mod.jail_env.names(project)[2], 2000),
    ]


def test_stop_propagates_failed_container_removal_with_check_true(mod, monkeypatch, project, tmp_path):
    state = tmp_path / 'state'
    state.mkdir()
    _, name, *_ = mod.jail_env.names(project)

    def fake_docker(*args, check=True, capture=True, timeout=None):
        if args[:2] == ('rm', '-f') and args[-1] == name:
            if check:
                raise subprocess.CalledProcessError(125, ('podman', *args), stderr='device busy')
            return done(returncode=125, stderr='device busy')
        if args[:2] == ('network', 'rm'):
            return done(returncode=0)
        if args[:2] == ('ps', '-q'):
            return done('')
        return done()

    monkeypatch.setattr(mod.jail_env, 'docker', fake_docker)
    monkeypatch.setattr(mod.jail_env, 'inspect', lambda item: {'Id': 'cid'} if item == name else None)
    with pytest.raises(ValueError, match=f'Could not remove {name}: device busy'):
        mod.jail_env.stop(project, state, report=False)


def test_temp_run_survives_transient_ps_probe_failure(mod, monkeypatch, project, tmp_path):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'cfg'))
    ps_attempts = []
    removed_volumes = []

    def fake_docker(*args, check=True, capture=True, timeout=None):
        if args[:2] == ('ps', '-q'):
            if any(a.startswith('name=^') for a in args):
                ps_attempts.append(args)
                if len(ps_attempts) == 1:
                    return done(returncode=125, stderr='transient connection hiccup')
                return done('cid-123\n')
            return done('')
        if args[:2] == ('volume', 'exists'):
            return done(returncode=1)
        if args[:2] == ('volume', 'rm'):
            removed_volumes.append(args)
            return done()
        return done()

    class FakeChild:
        def __init__(self):
            self.waits = 0

        def wait(self, timeout=None):
            assert not removed_volumes
            self.waits += 1
            if self.waits == 1:
                raise subprocess.TimeoutExpired(['podman'], timeout)
            return 0

        def poll(self):
            return None if self.waits < 2 else 0

    monkeypatch.setattr(mod.launcher, 'docker', fake_docker)
    monkeypatch.setattr(mod.launcher, 'engine', lambda: None)
    monkeypatch.setattr(mod.launcher, 'ensure_image', lambda image: None)
    monkeypatch.setattr(mod.launcher, 'limits', lambda: {'cpus': '2', 'memory': '2g', 'pids': 256})
    monkeypatch.setattr(mod.launcher.subprocess, 'Popen', lambda cmd: FakeChild())
    monkeypatch.setattr(sys, 'argv', ['jail', 'codex', str(project), '--temp', '--network', 'none', '--fresh-home'])

    code = mod.launcher.main()
    assert code == 0
    assert len(ps_attempts) >= 2
    assert len(removed_volumes) == 1


def test_a_refusal_to_run_the_engine_is_never_read_as_offline(mod):
    """running_containers treats only the engine's own failure as possibly offline. A refusal to run Podman at all,
    such as one found in a project, always stops the command."""

    class Offline(mod.engine.PodmanEngine):
        def is_local_offline(self):
            return True

    def failed(*args, **kwargs):
        return done(returncode=125, stderr='machine stopped\n')

    assert mod.paths.running_containers(Offline(runner=failed), allow_offline=True) == []
    with pytest.raises(ValueError, match="Can't list running Jail containers: machine stopped"):
        mod.paths.running_containers(Offline(runner=failed))

    for refused in ('ps', 'container'):
        calls = []

        def refuse(*args, **kwargs):
            calls.append(args[0])
            if args[0] == refused:
                raise ValueError('refusing to run podman from a folder agents can write')
            return done('c1\n')

        with pytest.raises(ValueError, match='^refusing to run podman'):
            mod.paths.running_containers(Offline(runner=refuse), name='x', allow_offline=True)
        assert calls == ['ps', 'container'][: calls.index(refused) + 1]  # not tried again


@pytest.mark.parametrize(
    'reply',
    [[], [{'Id': 'c1' + 'f' * 62}], [{'Id': 'c1'}, {'Id': 'c3'}], [{'Id': 'c1'}, {'Id': 'c2'}, {'Id': 'c2'}], {}, [{}, {}]],
)
def test_a_listed_container_with_no_record_stops_the_launch_check(mod, reply):
    """An inspect that exits 0 but leaves one out would leave that container's mounts unchecked."""

    def docker(*args, **kwargs):
        return done('c1\nc2\n' if args[0] == 'ps' else json.dumps(reply))

    with pytest.raises(ValueError, match="Can't inspect running Jail containers.*no record of"):
        mod.paths.running_containers(mod.engine.default_engine(runner=docker), name='x')


def test_running_containers_lists_again_once_when_one_is_gone(mod):
    calls = []

    def docker(*args, check=True, **kwargs):
        calls.append(args)
        if args[0] == 'ps':
            return done('c1\nc2\n')
        if sum(c[0] == 'container' for c in calls) == 1:
            return done(returncode=125, stderr='no such container')
        return done(json.dumps([{'Id': 'c2' + '0' * 62, 'Name': '/two'}, {'Id': 'c1' + '0' * 62, 'Name': '/one'}]))

    found = mod.paths.running_containers(mod.engine.default_engine(runner=docker), name='jail-env-a.b')
    assert [c['Name'] for c in found] == ['/two', '/one']
    assert [c for c in calls if c[0] == 'container'] == [('container', 'inspect', 'c1', 'c2')] * 2
    assert calls[0] == ('ps', '-q', '--filter', 'name=^jail\\-env\\-a\\.b$')


def test_machine_state_reads_through_the_engine(mod, monkeypatch):
    monkeypatch.setattr(mod.podman.platform, 'system', lambda: 'Darwin')
    for name in ('JAIL_PODMAN_CONNECTION', 'CONTAINER_HOST', 'CONTAINER_CONNECTION'):
        monkeypatch.delenv(name, raising=False)

    def docker(*args, **kwargs):
        if args[:2] == ('machine', 'list'):
            return done(json.dumps([{'Name': 'vm', 'Running': False, 'Starting': True}]))
        return done(json.dumps([{'Name': 'vm', 'Default': True, 'IsMachine': True}]))

    backend = mod.engine.default_engine(runner=docker)
    assert backend.machine_state() == ('starting', 'vm')
    assert backend.wait_for_starting_machine(lambda: True) is True

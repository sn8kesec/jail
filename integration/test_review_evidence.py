"""Check the container's view of the kernel and engine, isolation between projects, Codex's managed
requirements, and the broker's hidden sign-in. Fixtures restore the settings they change even when setup fails."""
import json
import shutil
import sys
import uuid
from pathlib import Path

import pytest
from conftest import HERE, in_jail, in_plain_container, inspect, names, parse_probe, run

BROKER = 'it-broker'  # this test's own profile and GitHub App name


def in_jail_py(project, code):
    """Run Python code in the project's shared container; the code prints one JSON line with "ran": true."""
    return parse_probe(run('jail', 'exec', str(project), '--', 'python3', '-c', code, timeout=600))


def start(project):
    r = run('jail', 'claude', str(project), timeout=600)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-4000:]


@pytest.fixture
def other():
    """A second project with its shared container, stopped and removed afterwards."""
    path = Path.home() / 'jail-it' / uuid.uuid4().hex[:8]
    try:
        path.mkdir(parents=True)
        run('git', 'init', '-q', str(path), check=True)
        shutil.copy(HERE / 'probe.py', path / '.jail-probe.py')
        start(path)
        yield path
    finally:
        run('jail', 'stop', str(path))
        shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def broker_profile(project):
    """The project on a profile of its own whose GitHub App is a throwaway one of its own, with a synthetic gh
    sign-in saved in that profile's home, as github-login would leave it. config.toml is put back afterwards;
    the App, the binding and the profile home are this test's own, and removed. Yields (project, the saved
    sign-in's path on the host, where the project's binding goes)."""
    config = Path.home() / '.config/jail/config.toml'
    before = config.read_bytes() if config.exists() else None
    data = Path.home() / '.local/share/jail'
    app, home = data / 'github/apps' / BROKER, data / 'homes' / BROKER
    isolated = data / 'broker-homes' / BROKER
    binding = data / 'github/bindings' / (names(project)['tag'] + '.json')
    key = project.parent / (project.name + '-app.pem')
    for existing in (app, home, isolated, binding):
        assert not existing.exists(), f'{existing} already exists; this test only uses names of its own'
    try:
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(f'version = 1\n[profiles.{BROKER}]\ngithub_app = "{BROKER}"\n'
                          f'[projects."{project}"]\nprofile = "{BROKER}"\n')
        run('openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', str(key),
            check=True)
        run('jail', 'github', 'configure', '--app', BROKER, '--app-id', '1', '--installation-id', '2',
            '--key', str(key), check=True)
        saved = home / '.config/gh/hosts.yml'
        saved.parent.mkdir(parents=True)
        saved.write_text('github.com:\n    oauth_token: gho_SYNTHETIC_not_a_real_token\n')
        for name in ('.netrc', '.git-credentials'):
            (home / name).write_text('synthetic login marker\n')
        yield project, saved, binding
    finally:
        run('jail', 'stop', str(project))
        binding.unlink(missing_ok=True)
        for folder in (app, home, isolated):
            shutil.rmtree(folder, ignore_errors=True)
        key.unlink(missing_ok=True)
        if before is None:
            config.unlink(missing_ok=True)
        else:
            config.write_bytes(before)


def test_no_container_engine_socket_reaches_the_agent(ro_started):
    """Invariant 2: the host's engine socket exists (the control), and nothing mounts it, or any other engine
    socket, into the agent container."""
    project, n = ro_started
    # The socket as the engine sees it (mount sources are in the engine's filesystem: the Podman machine's on a
    # Mac, so there the selected engine says whether it exists).
    info = run('podman', 'info', '--format', '{{.Host.RemoteSocket.Path}} {{.Host.RemoteSocket.Exists}}', check=True)
    engine, exists = info.stdout.strip().rsplit(' ', 1)
    engine = engine.removeprefix('unix://')
    found = exists == 'true' if sys.platform == 'darwin' else Path(engine).exists()
    assert found, f'control: no engine socket at {engine!r}'
    exposing = [m for m in inspect(n['agent'])['Mounts']
                if m.get('Source') and (engine == m['Source'] or engine.startswith(m['Source'].rstrip('/') + '/'))]
    assert exposing == [], f'these mounts expose the engine socket {engine}: {exposing}'
    found = in_jail_py(project, (
        'import json, os\n'
        'paths = ["/run/podman/podman.sock", "/var/run/docker.sock", "/run/docker.sock",\n'
        '         "/run/user/%d/podman/podman.sock" % os.getuid()]\n'
        'print(json.dumps({"ran": True, "present": [p for p in paths if os.path.exists(p)]}))\n'))
    assert found['present'] == [], found


def test_the_kernels_sensitive_interfaces_are_masked_and_read_only(ro_started):
    """/proc/kcore is masked by the null device, /sys/firmware by an empty tmpfs, /proc/sys is mounted read-only,
    and in practice kernel memory, firmware tables and sysctls can't be read or changed. The mount checks matter:
    an unmasked /proc/kcore already refuses a user without CAP_SYS_RAWIO, so behavior alone wouldn't show it."""
    project, _ = ro_started
    found = in_jail_py(project, (
        'import json, os\n'
        'mounts = {}\n'
        'for line in open("/proc/self/mountinfo"):\n'
        '    left, right = line.split(" - ", 1)\n'
        '    fields = left.split()\n'
        '    mounts[fields[4]] = (fields[5].split(","), right.split()[0])\n'
        'def refused(f):\n'
        '    try:\n'
        '        return f() in (b"", [])\n'
        '    except OSError:\n'
        '        return True\n'
        'def write_hostname():\n'
        '    open("/proc/sys/kernel/hostname", "w").write("x")\n'
        'kcore = os.stat("/proc/kcore").st_rdev\n'
        'print(json.dumps({"ran": True,\n'
        '    "kcore_masked": (os.major(kcore), os.minor(kcore)) == (1, 3),  # /dev/null\n'
        '    "firmware_masked": mounts.get("/sys/firmware", ([], ""))[1] == "tmpfs",\n'
        '    "proc_sys_read_only": "ro" in mounts.get("/proc/sys", ([], ""))[0],\n'
        '    "kcore_refused": refused(lambda: open("/proc/kcore", "rb").read(1)),\n'
        '    "firmware_refused": refused(lambda: os.listdir("/sys/firmware")),\n'
        '    "sysctl_refused": refused(write_hostname)}))\n'))
    assert all(found[k] for k in ('kcore_masked', 'firmware_masked', 'proc_sys_read_only', 'kcore_refused',
                                  'firmware_refused', 'sysctl_refused')), found


def test_bpf_and_perf_events_are_refused(ro_started):
    """bpf and perf_event_open fail with EPERM in the container. The seccomp profile allows them only with
    capabilities the container doesn't have; EPERM alone doesn't show which layer refused, only that they're
    refused."""
    project, _ = ro_started
    found = in_jail_py(project, (
        'import ctypes, errno, json, platform\n'
        'numbers = {"x86_64": (321, 298), "aarch64": (280, 241)}[platform.machine()]\n'
        'libc = ctypes.CDLL(None, use_errno=True)\n'
        'out = {}\n'
        'for name, nr in zip(("bpf", "perf_event_open"), numbers):\n'
        '    rc = libc.syscall(nr, 0, 0, 0, 0, 0)\n'
        '    out[name] = [rc, errno.errorcode.get(ctypes.get_errno(), "?")]\n'
        'print(json.dumps({"ran": True, **out}))\n'))
    assert found['bpf'] == [-1, 'EPERM'] and found['perf_event_open'] == [-1, 'EPERM'], found


def test_codex_never_runs_a_command_with_full_access(ro_started):
    """Invariant 5: /etc/codex/requirements.toml allows only read-only and workspace-write. Asked for
    danger-full-access, Codex doesn't refuse; it keeps its sandbox: the command can't write outside the
    workspace or open a socket. The same probe outside Codex can do both (the control)."""
    project, _ = ro_started
    probe = ('import json, pathlib, socket\nr = {"ran": True}\n'
             'try:\n    p = pathlib.Path.home() / ".jail-full-access-probe"; p.write_text("x"); p.unlink()\n'
             '    r["home_write"] = True\nexcept OSError:\n    r["home_write"] = False\n'
             'try:\n    socket.socket().close(); r["socket"] = True\nexcept OSError:\n    r["socket"] = False\n'
             'print(json.dumps(r))\n')
    assert in_jail_py(project, probe) == {'ran': True, 'home_write': True, 'socket': True}  # the control
    asked = parse_probe(run('jail', 'exec', str(project), '--', 'codex', 'sandbox', '-c',
                            'sandbox_mode="danger-full-access"', '--', 'python3', '-c', probe, timeout=600))
    assert asked == {'ran': True, 'home_write': False, 'socket': False}, asked


def test_one_projects_agent_cannot_reach_anothers_container(ro_started, other):
    """Each project's agent is on its own internal network: it can't reach another project's container, directly
    or through its relay, while that container is reachable from inside itself (the control)."""
    project, _ = ro_started
    target = inspect(names(other)['agent'])['NetworkSettings']['Networks'][names(other)['network']]['IPAddress']
    assert in_jail(other, 'connect', target, '2222')['connected'], 'control: the other container is not listening'
    assert not in_jail(project, 'connect', target, '2222')['connected'], f'reached {target} directly'
    assert in_jail(project, 'proxy', target, '2222')['status'] == 403, f'reached {target} through the relay'


def test_with_the_broker_the_ordinary_credentials_are_not_mounted(broker_profile):
    """The broker gets its own home across starts. The ordinary sign-in reappears when the broker is off."""
    project, saved, binding = broker_profile

    def credentials():
        return in_jail_py(project, (
            'import json\n'
            'from pathlib import Path\n'
            'markers = (".config/gh/hosts.yml", ".netrc", ".git-credentials")\n'
            'print(json.dumps({"ran": True, "visible": [(Path.home() / name).is_file() for name in markers]}))\n'))
    start(project)
    assert credentials() == {'ran': True, 'visible': [True, True, True]}
    run('jail', 'stop', str(project), check=True)
    bind(binding)
    start(project)
    assert credentials() == {'ran': True, 'visible': [False, False, False]}
    run('jail', 'stop', str(project), check=True)
    start(project)
    assert credentials() == {'ran': True, 'visible': [False, False, False]}
    run('jail', 'github', 'off', '--project', str(project), check=True)
    run('jail', 'stop', str(project), check=True)
    start(project)
    assert credentials() == {'ran': True, 'visible': [True, True, True]}
    assert 'gho_SYNTHETIC' in saved.read_text()


def bind(binding):
    """Bind the project to the test's throwaway App, as jail github bind would (without asking GitHub)."""
    binding.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    binding.write_text(json.dumps({'app_id': 1, 'installation_id': 2, 'repository_ids': [1],
                                   'permissions': {'contents': 'read', 'metadata': 'read'},
                                   'repositories': ['example/repo'], 'app': BROKER}))
    binding.chmod(0o600)


def test_a_broker_left_running_is_removed_when_its_profile_loses_its_network(broker_profile):
    """Bound, a project is refused. Unbound, its broker and relay still run until the start that replaces the container."""
    project, _, binding = broker_profile
    n = names(project)
    bind(binding)
    start(project)
    sidecars = (n['relay'], n['agent'] + '-github')
    addresses = [(net['IPAddress'], port) for name, port in zip(sidecars, (3128, 8099))
                 for net in inspect(name)['NetworkSettings']['Networks'].values()]
    config = Path.home() / '.config/jail/config.toml'
    config.write_text(config.read_text().replace('github_app =', 'network_mode = "none"\ngithub_app ='))
    r = run('jail', 'claude', str(project), timeout=120)
    assert r.returncode and 'GitHub App broker' in r.stderr, r.stderr
    run('jail', 'github', 'off', '--project', str(project), check=True)
    assert all(inspect(name)['State']['Running'] for name in sidecars), 'control: nothing was left to remove'
    start(project)
    assert [inspect(name) for name in sidecars] == [None, None]
    results = in_jail(project, 'connect-many', *[f'{ip}:{port}' for ip, port in addresses])['results']
    assert len(results) == len(addresses) and not any(r['connected'] for r in results), results


def test_the_relay_and_broker_serve_only_their_own_agent(broker_profile):
    """The sidecars sat on Podman's shared default network too, where any other container
    (another project's --temp --network unrestricted run, or anything else) reached the relay and the broker,
    and could ask it for the project's tokens. Now no sidecar is on that network, and the
    relay and the broker answer only the agent. A plain container on one of their own networks can connect to
    their addresses there (shown first: the address check is what's tested), but it gets no answer, while the
    agent gets answers from both (the control). One on the default network gets no answer at any address either,
    whether or not Podman routes between networks (netavark 2 doesn't)."""
    project, _, binding = broker_profile
    bind(binding)
    start(project)
    n = names(project)
    relay, broker = (n['relay'], 'agent-proxy', '3128', 'CONNECT 10.0.0.1:443 HTTP/1.1'), \
                    (n['agent'] + '-github', 'jail-github-broker', '8099', 'GET /info HTTP/1.0')
    for name in (n['relay'], n['agent'] + '-github', n['bridge']):
        on = set(inspect(name)['NetworkSettings']['Networks'])
        assert not on & {'podman', 'bridge'}, f'{name} is on the default network: {on}'
    sidecars = (relay, broker)
    control_args = [arg for _, alias, port, line in sidecars for arg in (alias, port, line)]
    controls = in_jail(project, 'ask-many', *control_args)['results']
    assert len(controls) == len(sidecars)
    for (sidecar, _, _, _), control in zip(sidecars, controls):
        assert control['answer'].startswith('HTTP/1.'), f'control: the agent got no answer from {sidecar}: {control}'

    probes = []
    for sidecar, _, port, line in sidecars:
        for network, address in inspect(sidecar)['NetworkSettings']['Networks'].items():
            probes.append((sidecar, network, address['IPAddress'], port, line))
    reached = []
    for network in ('bridge', *sorted({network for _, network, _, _, _ in probes})):
        # From the default network every address is tried; from a sidecar network, the addresses on it.
        targets = [p for p in probes if network in ('bridge', p[1])]
        connects = in_plain_container('connect-many', *(f'{ip}:{port}' for _, _, ip, port, _ in targets),
                                      network=network)['results']
        answers = in_plain_container('ask-many', *(arg for _, _, ip, port, line in targets for arg in (ip, port, line)),
                                     network=network)['results']
        assert len(connects) == len(targets) and len(answers) == len(targets)
        for (sidecar, on, ip, port, _), conn, answer in zip(targets, connects, answers):
            if network != 'bridge':
                assert conn['connected'], f'control: {sidecar} was not reachable on {on}: {conn["error"]}'
            if answer['answer']:
                reached.append(f'{sidecar} on {on} at {ip}:{port} from {network}: {answer["answer"]!r}')
    assert reached == [], f'answered a container other than the agent: {reached}'


def test_nothing_mounts_a_folder_a_running_agent_could_swap(ro_started):
    """Podman resolves a mount's path again after Jail's checks, so a running agent that can
    write a parent could swap it for a symlink in between. A project or input inside a running project's writable
    mount is refused, for the shared container and --temp alike, and so is a writable folder around one, which
    could move it; the running project itself still opens."""
    project, n = ro_started
    inner, outside = project / 'inner', project.parent / (project.name + '-outside')
    inner.mkdir()
    outside.mkdir()
    try:
        assert inspect(n['agent'])['Mounts'], 'control: the running container reports its mounts'
        for words in (
            ('jail', 'claude', str(inner)),
            ('jail', 'exec', str(inner), '--temp', '--', 'true'),
            ('jail', 'exec', str(outside), '--temp', '--input', str(inner), '--', 'true'),
            ('jail', 'exec', str(project.parent), '--temp', '--', 'true'),  # around it: could move it
        ):
            r = run(*words, timeout=600)
            assert r.returncode and 'which the running container' in r.stderr, (words, r.returncode, r.stderr[-1500:])
        assert inspect(names(inner)['agent']) is None, 'a container started for the nested folder'
        r = run('jail', 'exec', str(project), '--temp', '--', 'true', timeout=600)
        assert r.returncode == 0, r.stderr[-1500:]  # the control: the running project's own folder still mounts
    finally:
        run('jail', 'stop', str(inner))
        shutil.rmtree(inner, ignore_errors=True)
        shutil.rmtree(outside, ignore_errors=True)


def test_project_code_cant_make_the_sandbox_check_pass(project):
    """The sandbox check runs its probe from the project directory, so modules planted there must not be
    imported in place of the standard library's (which could end the probe with success before it tests
    anything). A planted pathlib.py notes any import; after a --temp start, which runs the check, it has none."""
    noted = project / '.planted-imported'
    (project / 'pathlib.py').write_text(f'open({noted.name!r}, "a").write("x")\nraise SystemExit(0)\n')
    try:
        r = run('jail', 'exec', str(project), '--temp', '--', 'true', timeout=600)
        assert r.returncode == 0, r.stderr[-1500:]
        assert not noted.exists(), 'the sandbox check imported the project\'s pathlib.py'
    finally:
        (project / 'pathlib.py').unlink(missing_ok=True)
        noted.unlink(missing_ok=True)

"""Jail's security invariants, one named test each.

Every refactor must keep these passing. Each test exercises the behavior: it inspects the real
`podman run` arguments of a started shared container (through a fake engine), the real `--temp` launch
arguments, or calls the real code path. Where more detailed tests exist elsewhere, the docstring names them. An
invariant today's code doesn't meet yet is a strict xfail naming the step that turns it on; strict means it
fails loudly the day it starts passing, so the marker can't be forgotten.

Scope: "agent container" is the container Claude Code and Codex run in, shared or one-off. Sidecars (the
relay, the GitHub broker, the SSH port bridge) are separate, named exceptions with their own rules.
"""
import hashlib
import importlib.util
import json
import os
import subprocess
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CREDENTIAL_DIRS = ('.ssh', '.aws', '.azure', '.kube', '.gnupg')
SECRET = 'sk-SYNTHETIC-secret-value-0123456789'
PRIVILEGE_FLAGS = ('--privileged', '--cap-add', '--device')
NAMESPACE_FLAGS = ('--userns', '--pid', '--ipc', '--uts', '--network', '--net', '--cgroupns')
UNSAFE_SECURITY_OPTS = ('seccomp=unconfined', 'apparmor=unconfined', 'label=disable', 'no-new-privileges=false',
                        'no-new-privileges:false', 'systempaths=unconfined')


def option_values(run, *options):
    """Read both `--option value` and `--option=value` forms in argument order."""
    for i, arg in enumerate(run):
        name, equal, value = arg.partition('=')
        if name in options:
            assert equal or i + 1 < len(run), f'missing value for {arg}'
            yield value if equal else run[i + 1]
        elif arg[:2] in options:
            yield arg[2:]


def privilege_problems(run):
    """Every privilege-adding option in a podman run argument list, whichever way it's written."""
    found = [a for a in run if a.partition('=')[0] in PRIVILEGE_FLAGS]
    found += [f'{flag}={value}' for flag in NAMESPACE_FLAGS for value in option_values(run, flag) if value == 'host']
    found += [o for o in option_values(run, '--security-opt') if o in UNSAFE_SECURITY_OPTS]
    return found


def module(name, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    spec = importlib.util.spec_from_file_location(name, ROOT / 'containers' / (name + '.py'))
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


class Started(Exception):
    """Raised once the SSH alias is written, after every container and bridge has been launched."""


def seed_host_credentials(monkeypatch):
    """Put synthetic credentials where a careless launcher could pick them up."""
    home = Path.home()
    for d in CREDENTIAL_DIRS:
        (home / d).mkdir(parents=True, exist_ok=True)
        (home / d / 'credentials').write_text(SECRET)
    sock = home / 'agent.sock'
    sock.write_text('')
    for var in ('GH_TOKEN', 'GITHUB_TOKEN', 'ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'AWS_SECRET_ACCESS_KEY',
                'CLAUDE_CODE_OAUTH_TOKEN', 'XAI_API_KEY',
                'GEMINI_API_KEY', 'CURSOR_API_KEY'):
        monkeypatch.setenv(var, SECRET)
    monkeypatch.setenv('SSH_AUTH_SOCK', str(sock))


def start_shared(tmp_path, monkeypatch, broker=None, files=None, cleanup_failure=False, opened=None, info=None):
    """Start the shared container against a fake engine, all the way to the SSH alias (with the GitHub broker
    at that address when given, and those provider files).

    Returns (env, project, state, agent_run, every_engine_call)."""
    env = module('jail_env', monkeypatch)
    if opened is not None:
        monkeypatch.setattr(env, 'opened_at', lambda p: opened)
    project = tmp_path / 'work/repo'
    (project / '.git').mkdir(parents=True)
    state = Path.home() / '.local/share/jail/env-projects'
    state.mkdir(parents=True, exist_ok=True)
    tag, name, relay, bridge, network = env.names(project)
    calls = []

    def launched(n):
        return any(c[:1] == ('run',) and '--name' in c and c[c.index('--name') + 1] == n for c in calls)

    def docker(*args, check=True, **kw):
        calls.append(args)
        out = json.dumps([{'subnets': [{'subnet': '10.89.0.0/24'}]}]) if args[:2] == ('network', 'inspect') else ''
        if info and args[:1] == ('info',):
            out = json.dumps(info)
        return subprocess.CompletedProcess(args, 0, stdout=out, stderr='')

    def inspect(n):
        nets = {'Networks': {network: {'IPAddress': '10.89.0.2'}}}
        if n == relay or (n == name and launched(name)):
            return {'NetworkSettings': nets, 'State': {'Running': True}}
        if n == bridge and launched(bridge):
            return {'NetworkSettings': {'Ports': {'2222/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '40222'}]}}}
        return None

    real_link = env.link_ssh

    def link_ssh(*a, **k):
        real_link(*a, **k)
        if cleanup_failure:
            raise KeyboardInterrupt
        raise Started()

    monkeypatch.setattr(env, 'docker', docker)
    monkeypatch.setattr(env, 'engine', lambda *a, **k: None)
    monkeypatch.setattr(env, 'limit_args', lambda: ['--memory=1g', '--pids-limit=4096'])
    monkeypatch.setattr(env, 'stopped', lambda n: True)
    monkeypatch.setattr(env, 'inspect', inspect)
    monkeypatch.setattr(env, 'broker_engine', lambda _: ('test-engine', None))
    monkeypatch.setattr(env, 'start_github_broker', lambda *a, **k: calls.append(('broker', a, k)) or broker)
    import github_broker as github
    binding = {'app_id': 1, 'installation_id': 2, 'repository_ids': [11], 'permissions': {'metadata': 'read'}}
    monkeypatch.setattr(github, 'check_app', lambda *a: binding if broker else None)
    monkeypatch.setattr(env, 'link_ssh', link_ssh)
    if cleanup_failure:
        stop = env.stop
        def stopped_unverified(*a, **k):
            if launched(name):
                raise OSError('synthetic engine failure')
            return stop(*a, **k)
        monkeypatch.setattr(env, 'stop', stopped_unverified)
    with pytest.raises(KeyboardInterrupt if cleanup_failure else Started):
        env.start(project, state, files=files)
    run = next(c for c in calls if c[:1] == ('run',) and '--name' in c and c[c.index('--name') + 1] == name)
    return env, project, state, list(run), calls


def mounts_of(run):
    """(source, target, read_only) for every bind mount in a podman run argument list."""
    out = []
    for volume in option_values(run, '-v', '--volume'):
        source, target, *opts = volume.split(':')
        out.append((source, target, bool(opts and 'ro' in opts[0].split(','))))
    for mount in option_values(run, '--mount'):
        parts = mount.split(',')
        o = dict(p.partition('=')[::2] for p in parts)
        if o.get('type') == 'bind':
            ro = 'ro' in parts or 'readonly' in parts or o.get('ro') in ('true', '1') or o.get('readonly') in ('true', '1')
            out.append((o.get('source') or o.get('src'), o.get('destination') or o.get('target') or o.get('dst'), ro))
    return out


@pytest.mark.parametrize('flag', ['--network', '--net', '--pid'])
@pytest.mark.parametrize('equal', [False, True])
def test_invariant_helper_detects_host_namespaces(flag, equal):
    assert privilege_problems([f'{flag}=host'] if equal else [flag, 'host']) == [f'{flag}=host']


@pytest.mark.parametrize('flag,value', [
    ('--mount', 'type=bind,src=~/.ssh,dst=/keys,ro'),
    ('--volume', '~/.ssh:/keys:ro'),
    ('-v', '~/.ssh:/keys:ro'),
])
@pytest.mark.parametrize('equal', [False, True])
def test_invariant_helper_detects_credential_mounts(flag, value, equal):
    [(source, target, ro)] = mounts_of([f'{flag}={value}'] if equal else [flag, value])
    assert (target, ro) == ('/keys', True)
    assert overlap(source, Path.home() / '.ssh')


def overlap(a, b):
    a, b = Path(a).expanduser().resolve(), Path(b).expanduser().resolve()
    return a.is_relative_to(b) or b.is_relative_to(a)


def one_off_agent(tmp_path, monkeypatch, **kw):
    launcher = module('launcher', monkeypatch)
    project = tmp_path / 'one-off/repo'
    project.mkdir(parents=True)
    return launcher, project, launcher.plan('claude', project, **kw)['services']['agent']


def temp_run(tmp_path, monkeypatch, tool='claude'):
    """The `podman run` arguments a --temp launch actually uses (launcher.run_args over its plan)."""
    launcher = module('launcher', monkeypatch)
    project = tmp_path / f'temp-{tool}/repo'
    project.mkdir(parents=True)
    doc = launcher.plan(tool, project, image=launcher.image_for('env', launcher.ROOT))
    return launcher, launcher.run_args(doc, 'jail-env-x-temp-y')


# ---- Agent container -------------------------------------------------------------------------------

def test_1_agent_container_is_rootless_read_only_and_unprivileged(tmp_path, monkeypatch):
    """Invariant 1. Read-only root, all capabilities dropped, no-new-privileges, the caller's uid, nothing
    that adds privilege, and only the project, profile home, T3 Code home and tmpfs writable: shared and --temp
    containers. Detail: test_controller::test_rootful_or_non_linux_engines_are_refused (rootless engine)."""
    env, project, state, run, _ = start_shared(tmp_path, monkeypatch)
    assert {'--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges'} <= set(run)
    assert not privilege_problems(run)
    assert run[run.index('--user') + 1] == f'{os.getuid()}:{os.getgid()}'
    writable = {target for _, target, ro in mounts_of(run) if not ro}
    opened = env.opened_at(project)
    assert writable == {'/home/agent', '/home/agent/.t3', opened}, writable
    # Exercise both a non-reserved host path and the /workspace fallback explicitly so Linux CI
    # (where tmp_path is under /tmp) proves ordinary shared containers do not duplicate /workspace.
    _, _, _, host_path_run, _ = start_shared(tmp_path / 'host-path', monkeypatch, opened='/Users/example/my project')
    host_writable = {target for _, target, ro in mounts_of(host_path_run) if not ro}
    assert host_writable == {'/home/agent', '/home/agent/.t3', '/Users/example/my project'}, host_writable
    _, _, _, fallback_run, _ = start_shared(tmp_path / 'fallback', monkeypatch, opened='/workspace')
    fallback_writable = {target for _, target, ro in mounts_of(fallback_run) if not ro}
    assert fallback_writable == {'/home/agent', '/home/agent/.t3', '/workspace'}, fallback_writable
    tmpfs = list(option_values(run, '--tmpfs'))
    assert tmpfs and all('nosuid' in t and 'nodev' in t for t in tmpfs)
    for tool in ('claude', 'codex'):  # the arguments a --temp launch actually runs
        _, temp = temp_run(tmp_path, monkeypatch, tool)
        assert {'--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--user=1001:1001'} <= set(temp)
        assert '--userns=keep-id:uid=1001,gid=1001' in temp and not privilege_problems(temp), (tool, temp)
        writable = {target for _, target, ro in mounts_of(temp) if not ro}
        assert writable <= {'/workspace', '/project', '/home/agent', '/scratch', str(tmp_path / f'temp-{tool}/repo')}, writable


def test_2_nothing_reaches_the_container_implicitly(tmp_path, monkeypatch):
    """Invariant 2. With synthetic credentials planted in the host home and environment, none of them (or
    the SSH agent socket, or a container engine socket) reaches the agent container, shared or one-off.
    Detail: test_launch_plan::test_explicit_inputs_remain_read_only_and_native_arguments_are_preserved."""
    seed_host_credentials(monkeypatch)
    env, project, state, run, _ = start_shared(tmp_path, monkeypatch)
    home = Path.home().resolve()
    assert not any(SECRET in a for a in run)
    for source, target, _ in mounts_of(run):
        s = Path(source).expanduser().resolve()
        assert s != home and not any(overlap(s, home / d) for d in CREDENTIAL_DIRS), s
        assert not any(x in str(s) for x in ('docker.sock', 'podman.sock', 'agent.sock'))
    profile_home = env.home_dir(state, 'default')
    t3_home = env.t3_home_dir(state, 'default', env.names(project)[0])
    for f in [p for p in (profile_home, t3_home, state / env.names(project)[0]) if p.exists()]:
        for path in f.rglob('*'):
            if path.is_file() and not path.is_symlink():
                assert SECRET not in path.read_text(errors='ignore'), f'credential copied into {path}'
    passed = {value.partition('=')[0] for value in option_values(run, '-e', '--env')}
    assert not passed & {'SSH_AUTH_SOCK', 'GH_TOKEN', 'GITHUB_TOKEN', 'ANTHROPIC_API_KEY', 'OPENAI_API_KEY',
                         'AWS_SECRET_ACCESS_KEY', 'CLAUDE_CODE_OAUTH_TOKEN', 'XAI_API_KEY',
                'GEMINI_API_KEY', 'CURSOR_API_KEY'}
    launcher, _, service = one_off_agent(tmp_path, monkeypatch)
    assert SECRET not in json.dumps(service)
    environment = service.get('environment', {})
    names = environment.keys() if isinstance(environment, dict) else [e.split('=')[0] for e in environment]
    assert not set(names) & {'SSH_AUTH_SOCK', 'GH_TOKEN', 'GITHUB_TOKEN', 'ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'XAI_API_KEY',
                'GEMINI_API_KEY', 'CURSOR_API_KEY'}
    for m in service.get('volumes', []):
        if isinstance(m, dict) and m.get('type') == 'bind':
            s = Path(m['source']).expanduser().resolve()
            assert s != home and not any(overlap(s, home / d) for d in CREDENTIAL_DIRS), s


@pytest.mark.parametrize('credential', CREDENTIAL_DIRS)
def test_3_jail_refuses_dangerous_mounts(tmp_path, monkeypatch, credential, fake_engine):
    """Invariant 3. Through every entry point (project, input, provider file and the jail-env start path),
    Jail refuses: the home folder, credential folders (at any depth, the selected folder itself, and a file
    or folder inside one), Jail's state, ~/.config/jail, a custom state root not yet retired, a
    folder containing one, the profile homes beside it, and Jail's state under another spelling.
    Detail: test_controller (entry points, state roots, credential files, case and symlink aliases)."""
    launcher = module('launcher', monkeypatch)
    jail_env = module('jail_env', monkeypatch)
    creds = tmp_path / 'creds'
    (creds / credential).mkdir(parents=True)
    deep = tmp_path / 'deep'
    (deep / 'tools/vendor' / credential).mkdir(parents=True)  # below the top level counts too
    data = launcher.data_dir()
    data.mkdir(parents=True)
    config = Path.home() / '.config/jail'
    config.mkdir(parents=True)
    (config / 'provider.json').write_text('{}')
    custom = tmp_path / 'custom-state'
    custom.mkdir()
    (data / 'state-roots.json').write_text(json.dumps([str(custom)]))
    other = tmp_path / 'ok'
    other.mkdir()
    respelled = Path(str(data.parent) + '/../' + data.parent.name + '/' + data.name)  # same folder, another spelling
    (creds / credential / 'key').write_text('secret\n')
    homes = custom.parent / 'homes/w'  # where Jail keeps the custom root's profile homes
    homes.mkdir(parents=True)
    for bad in (Path.home(), creds, deep, data, config, custom, custom.parent, respelled, creds / credential, homes):
        with pytest.raises(ValueError):
            launcher.workspace(bad)
        with pytest.raises(ValueError):
            launcher.plan('claude', other, inputs=[bad])
    with pytest.raises(ValueError):
        launcher.plan('claude', other, provider_env=config / 'provider.json')
    with pytest.raises(ValueError, match='credential'):
        launcher.plan('claude', other, inputs=[creds / credential / 'key'])
    with pytest.raises(ValueError, match='credential'):
        launcher.plan('claude', other, settings=creds / credential)
    (config / 'config.toml').write_text(f'version = 1\n[profiles.w]\nprovider_env = "{config / "provider.json"}"\n')
    with pytest.raises(ValueError, match="host-only state"):
        jail_env.provider_files('w')  # the same file, as a profile setting the shared container mounts
    (config / 'config.toml').unlink()
    (creds / '.git').mkdir()
    with pytest.raises(ValueError):
        jail_env.main(['start', '--project', str(creds)])


def test_4_all_egress_goes_through_the_relay(tmp_path, monkeypatch):
    """Invariant 4. Every network the shared agent container is put on or connected to is the project's
    internal, DNS-less network; it reaches the relay only by a host entry. One-off: test_launch_plan::
    test_every_one_off_option_keeps_the_relay and ::test_none_and_unrestricted_are_explicit_and_unrestricted_
    says_so. Relay rules: test_runtime (SNI, private addresses), test_policy (exact hosts)."""
    env, project, state, run, calls = start_shared(tmp_path, monkeypatch)
    name, network = env.names(project)[1], env.names(project)[4]
    selected = list(option_values(run, '--network', '--net'))
    assert selected == [network]
    connects = [c for c in calls if c[:2] == ('network', 'connect') and name in c]
    assert all(c[2] == network for c in connects)
    created = next(c for c in calls if c[:2] == ('network', 'create') and c[-1] == network)
    assert '--internal' in created and '--disable-dns' in created
    assert any(a.startswith('agent-proxy:') for a in run)


def test_the_sidecars_have_their_own_way_out_and_serve_only_the_agent(tmp_path, monkeypatch):
    """On Podman's shared default network, any other container (another project's --temp
    --network unrestricted run, or anything else) could reach a project's relay and ask its broker for tokens.
    The relay and the SSH bridge go out through the project's own network instead (the broker too: test_github_
    broker), and the relay serves only the address the agent is pinned to. --temp: test_launch_plan::test_relay_
    sidecar_is_constrained_and_labelled_for_its_session. Real Podman: integration test_review_evidence::test_
    the_relay_and_broker_serve_only_their_own_agent."""
    env, project, state, run, calls = start_shared(tmp_path, monkeypatch)
    name, relay, bridge = env.names(project)[1:4]
    egress = name + '-out'
    created = next(c for c in calls if c[:2] == ('network', 'create') and c[-1] == egress)
    assert '--internal' not in created and '--disable-dns' in created
    started = {c[c.index('--name') + 1]: c for c in calls if c[:1] == ('run',) and '--name' in c}
    assert all('bridge' not in option_values(c, '--network', '--net') for c in started.values())
    assert all(egress in option_values(started[sidecar], '--network', '--net') for sidecar in (relay, bridge))
    assert run[run.index('--ip') + 1] == '10.89.0.254'  # the fake internal subnet's last host
    assert started[relay][-2:] == ('--client', '10.89.0.254')
    broker = next(c for c in calls if c[0] == 'broker')  # the broker gets the same way out and the same client
    assert broker[2]['egress'] == egress and broker[2]['client'] == '10.89.0.254'
    env.stop(project, state, report=False)
    assert ('network', 'rm', egress) in calls


def stage_text(containerfile, stage):
    """A Containerfile stage's own instructions plus those of every stage it's built FROM."""
    blocks = {}
    for part in containerfile.split('\nFROM ')[1:]:
        head, _, body = part.partition('\n')
        name = head.split(' AS ')[-1].strip() if ' AS ' in head else head.strip()
        blocks[name] = (head.split(' AS ')[0].strip(), body)
    text, current = '', stage
    while current in blocks:
        parent, body = blocks[current]
        text = body + text
        current = parent
    return text


def entrypoint_script(stage_body):
    line = [l for l in stage_body.splitlines() if l.startswith('ENTRYPOINT')][-1]
    script = json.loads(line.split(' ', 1)[1])[-1]
    return (ROOT / 'containers' / Path(script).name).read_text()


def test_5_codex_managed_requirements_apply_to_the_shared_container(tmp_path, monkeypatch):
    """Invariant 5 (shared). The shared image installs restrictive managed requirements at Codex's managed
    path (no full-access sandbox, approval on request only), and the shared agent container starts through
    the image's own entrypoint, codex_session.py, which runs the preflight tested below."""
    env_stage = stage_text((ROOT / 'containers/Containerfile').read_text(), 'env')
    assert 'cp /opt/agent-environment/codex-requirements.toml /etc/codex/requirements.toml' in env_stage
    assert 'codex_session.py' in [l for l in env_stage.splitlines() if l.startswith('ENTRYPOINT')][-1]
    env, project, state, run, _ = start_shared(tmp_path, monkeypatch)
    assert not [a for a in run if a.startswith('--entrypoint')], 'the shared agent must start through codex_session.py'
    assert run[-1] == env.controller_image()
    req = tomllib.loads((ROOT / 'containers/codex-requirements.toml').read_text())
    assert set(req['allowed_sandbox_modes']) <= {'read-only', 'workspace-write'}
    assert req['allowed_approval_policies'] == ['on-request']
    assert set(req['allowed_approvals_reviewers']) == {'auto_review', 'user'}
    profile = tomllib.loads((ROOT / 'profiles/codex/config.toml').read_text())
    assert profile['approvals_reviewer'] == 'auto_review'


@pytest.mark.parametrize('preflight_rc,starts_sshd', [(1, False), (0, True)])
def test_5_codex_preflight_fails_closed(tmp_path, monkeypatch, preflight_rc, starts_sshd):
    """Invariant 5 (startup). If Codex's inner sandbox preflight fails, the container never starts sshd."""
    cs = module('codex_session', monkeypatch)
    real = Path
    run_dir = tmp_path / 'run'
    (run_dir / 'codex-policy').mkdir(parents=True)
    (run_dir / 'codex-policy/session.json').write_text(json.dumps({'backend': 'codex-openai', 'workspace': '/workspace'}))
    (run_dir / 'jail-sshd').mkdir()
    for n in ('ssh_host_ed25519_key', 'authorized_keys'):
        (run_dir / 'jail-sshd' / n).write_text('x')
    home = tmp_path / 'agent-home'
    home.mkdir()

    class P:
        def __new__(cls, *a):
            p = real(*a)
            return real(str(p).replace('/run/', str(run_dir) + '/', 1)) if str(p).startswith('/run/') else p
        home = staticmethod(lambda: home)

    monkeypatch.setattr(cs, 'Path', P)
    monkeypatch.setattr(cs, 'git_workflow_defaults', lambda *a, **k: None)
    monkeypatch.setattr(cs.os, 'geteuid', lambda: 1000)
    monkeypatch.setattr(subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a, preflight_rc, '', 'denied'))
    started = []
    monkeypatch.setattr(cs.os, 'execv', lambda *a: started.append(a))
    if starts_sshd:
        cs.main()
    else:
        with pytest.raises(SystemExit) as e:
            cs.main()
        assert e.value.code == 2
    assert bool(started) == starts_sshd


def test_5_codex_managed_requirements_apply_to_temp_containers(tmp_path, monkeypatch):
    """Invariant 5 (--temp). A --temp container runs the shared image, which installs the managed
    requirements, and starts through session.py, which runs the Codex preflight before handing off to the
    requested tool, so a --temp run gets the same enforcement and still works."""
    launcher, run = temp_run(tmp_path, monkeypatch, 'codex')
    assert launcher.image_for('env', launcher.ROOT) in run
    body = stage_text((ROOT / 'containers/Containerfile').read_text(), 'env')
    assert '/etc/codex/requirements.toml' in body
    entry = json.loads(run[run.index('--entrypoint') + 1])
    script = (ROOT / 'containers' / Path(entry[-1]).name).read_text()
    assert "'sandbox'" in script and 'execvp' in script


def test_6_profile_homes_are_written_without_following_symlinks(tmp_path, monkeypatch):
    """Invariant 6. Host-side writes into a profile home refuse a planted symlink at a parent folder, never
    write through a symlinked file, and touch nothing outside the home.
    Detail: test_profile_boundary (planted settings, remote and directory symlinks)."""
    env = module('jail_env', monkeypatch)
    home = tmp_path / 'home'
    home.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    (home / '.claude').symlink_to(outside)  # parent folder replaced by a symlink
    with pytest.raises((OSError, ValueError)):
        env.write_profile(home, '.claude/settings.json', '{}')
    assert not (outside / 'settings.json').exists()
    (home / '.claude').unlink()
    (home / '.claude').mkdir()
    (home / '.claude/settings.json').symlink_to(outside / 'target.json')  # the file itself is a symlink
    env.write_profile(home, '.claude/settings.json', '{}')
    assert not (outside / 'target.json').exists() and not (home / '.claude/settings.json').is_symlink()


# ---- Host-only state ---------------------------------------------------------------------------------

def test_7_host_only_state_never_reaches_the_agent_container(tmp_path, monkeypatch):
    """Invariant 7. No agent-container mount contains, or sits inside, relay policy, broker keys and
    bindings (per project and global), Remote Control switches, network rules or ~/.config/jail, and none
    is Jail's whole state folder. Mounts from the project's state are read-only. Sidecar exceptions: the
    relay gets its policy read-only (test_policy::test_relay_sees_atomic_replacement_and_fails_closed); the
    broker gets only its project's key and binding (test_github_broker::test_broker_folder_holds_only_this_
    projects_key_and_binding)."""
    env, project, state, run, _ = start_shared(tmp_path, monkeypatch)
    base = state / env.names(project)[0]
    data = state.parent
    # The SSH client files decide which server the desktop apps and terminal trust (known_hosts, client_config).
    forbidden = (base / 'relay', base / 'github', data / 'remote', data / 'github', data / 'policy',
                 Path.home() / '.config/jail', *(base / n for n in ('client_key', 'client_key.pub', 'client_config',
                                                                    'known_hosts', 'ssh_config')))
    for source, target, ro in mounts_of(run):
        s = Path(source).expanduser().resolve()
        for f in forbidden:
            assert not overlap(s, f), (source, target, f)
        assert not data.resolve().is_relative_to(s), f'{source} contains all of Jail\'s state'
        if s.is_relative_to(base.resolve()):
            assert ro, f'{source} from the project state is mounted writable'


def test_8_jail_runs_from_a_read_only_installed_copy(tmp_path, monkeypatch):
    """Invariant 8. jail setup installs committed source into a read-only, versioned copy outside the
    checkout, and code running from it counts as installed. Detail: test_controller::
    test_editing_the_checkout_cannot_change_what_the_host_runs and ::test_commands_never_relink_to_a_checkout."""
    launcher = module('launcher', monkeypatch)
    checkout = tmp_path / 'checkout'
    (checkout / 'containers').mkdir(parents=True)
    (checkout / 'containers/launcher.py').write_text('print(1)\n')
    git = lambda *a: subprocess.run(['git', '-C', str(checkout), '-c', 'user.email=t@t', '-c', 'user.name=t', *a],
                                    check=True, capture_output=True)
    git('init', '-q')
    git('add', '.')
    git('commit', '-qm', 'x')
    launcher.install_controller(checkout)
    target = (launcher.controller_dir() / 'current').resolve()
    assert target.is_relative_to(launcher.controller_dir().resolve()) and not target.is_relative_to(checkout.resolve())
    f = target / 'containers/launcher.py'
    assert f.read_text() == 'print(1)\n'
    assert not os.access(f, os.W_OK) and not os.access(target / 'containers', os.W_OK)
    assert launcher.installed(target) and not launcher.installed(checkout)


# ---- Desktop SSH and broker ------------------------------------------------------------------------

def test_9_desktop_ssh_is_key_only_pinned_loopback_and_restricted(tmp_path, monkeypatch):
    """Invariant 9. sshd accepts public keys only and allows no agent, X11 or tunnel forwarding (local TCP
    forwarding only); the port bridge publishes on loopback only; the client config pins the host key and
    uses only Jail's key. Detail: test_profile_boundary::test_ssh_identity_is_generated_on_the_host_and_pins_
    known_hosts and ::test_sshd_reads_its_identity_only_from_the_read_only_host_mount."""
    conf = [line.strip() for line in (ROOT / 'containers/codex-sshd.conf').read_text().splitlines()]
    for line in ('PubkeyAuthentication yes', 'PasswordAuthentication no', 'KbdInteractiveAuthentication no',
                 'AllowAgentForwarding no', 'X11Forwarding no', 'PermitTunnel no', 'AllowTcpForwarding local',
                 'PermitOpen 127.0.0.1:1455 127.0.0.1:3773',
                 'PermitUserRC no'):  # no ~/.ssh/rc from the profile home
        assert line in conf, line
    # SHLVL=1: the bash -c that runs the ForceCommand isn't top-level, so Debian's bash reads no ~/.bashrc first.
    setenv = next(line for line in conf if line.startswith('SetEnv '))
    assert 'SHLVL=1' in setenv.split()
    env, project, state, run, calls = start_shared(tmp_path, monkeypatch)
    bridge = env.names(project)[3]
    bridge_run = next(c for c in calls if c[:1] == ('run',) and '--name' in c and c[c.index('--name') + 1] == bridge)
    published = list(option_values(bridge_run, '-p', '--publish'))
    assert published and all(p.startswith('127.0.0.1:') for p in published)
    client = (state / env.names(project)[0] / 'client_config').read_text()
    for line in ('StrictHostKeyChecking yes', 'IdentitiesOnly yes', 'ForwardAgent no', 'UserKnownHostsFile'):
        assert line in client, line


def test_10_broker_tokens_are_scoped_and_wider_ones_refused(tmp_path, monkeypatch):
    """Invariant 10. The broker asks GitHub for exactly the bound repositories and permissions, and refuses
    a token GitHub returns for more. Detail: test_github_broker::test_tokens_are_requested_for_exactly_the_
    bound_repositories_and_permissions, ::test_bindings_that_would_widen_access_are_refused and
    ::test_a_token_wider_than_requested_is_discarded."""
    broker = module('github_broker', monkeypatch)
    binding = {'app_id': 1, 'installation_id': 2, 'repository_ids': [11],
               'permissions': {'contents': 'write', 'metadata': 'read'}}
    sent = []

    def reply_with(body):
        def request(method, url, token, payload, opener):
            sent.append(payload)
            return body
        return request

    monkeypatch.setattr(broker, 'app_jwt', lambda *a, **k: 'jwt')
    good = {'token': 't', 'expires_at': '2030-01-01T00:00:00Z', 'repository_selection': 'selected',
            'repositories': [{'id': 11}], 'permissions': {'contents': 'write', 'metadata': 'read'}}
    monkeypatch.setattr(broker, 'request', reply_with(good))
    assert broker.mint(binding, tmp_path / 'key.pem')['token'] == 't'
    assert sent[-1] == {'repository_ids': [11], 'permissions': {'contents': 'write', 'metadata': 'read'}}
    for wider in ({**good, 'repository_selection': 'all'}, {**good, 'repositories': [{'id': 11}, {'id': 12}]},
                  {**good, 'permissions': {'contents': 'write', 'metadata': 'read', 'administration': 'write'}}):
        monkeypatch.setattr(broker, 'request', reply_with(wider))
        with pytest.raises(ValueError):
            broker.mint(binding, tmp_path / 'key.pem')


def test_10_with_the_broker_no_wider_github_credential_stays_in_reach(tmp_path, monkeypatch):
    """Invariant 10 (the container side). Broker mode mounts a grant-specific home and refuses a GH_TOKEN."""
    env, project, state, run, calls = start_shared(tmp_path, monkeypatch, broker='10.89.0.9')
    import github_broker

    mounts = mounts_of(run)
    home = Path(next(source for source, target, _ in mounts if target == '/home/agent'))
    assert home.parent == state.parent / env.BROKER_HOMES / 'default' / env.names(project)[0]
    assert all(source != str(env.home_dir(state, 'default')) for source, _, _ in mounts)
    assert not (home / '.config/gh').exists()
    staged = next(call[2]['binding'] for call in calls if call[0] == 'broker')
    assert home.name == github_broker.home_grant(staged)
    _, _, _, plain, _ = start_shared(tmp_path / 'unbound', monkeypatch)
    assert (str(env.home_dir(state, 'default')), '/home/agent', False) in mounts_of(plain)
    provider = tmp_path / 'provider.json'
    provider.write_text(json.dumps({'GH_TOKEN': SECRET}))
    files = {'/run/provider-env.json': {'source': str(provider), 'sha256': hashlib.sha256(provider.read_bytes()).hexdigest()}}
    with pytest.raises(ValueError, match='sets GH_TOKEN'):
        start_shared(tmp_path / 'token', monkeypatch, broker='10.89.0.9', files=files)


def test_interrupted_broker_start_keeps_its_pending_record_if_cleanup_fails(tmp_path, monkeypatch):
    env, project, state, _, _ = start_shared(tmp_path, monkeypatch, broker='10.89.0.9', cleanup_failure=True)
    tag = env.names(project)[0]
    assert not (state / tag / env.MOUNTED_HOME).exists()
    pending = env.read_home_record(state, tag, env.PENDING_HOME)
    assert pending['engine'] == 'test-engine' and pending['binding']
    with pytest.raises(ValueError, match='cannot isolate GitHub credentials'):
        env.refuse_broker_rollback(tmp_path / 'old-controller')


def test_base_images_are_pinned_by_multi_arch_index_digest():
    """Not a security invariant, but a portability one found by the integration job: per-platform digests
    made Jail build only on arm64. The Containerfile and build-images.json must agree on index digests."""
    pins = json.loads((ROOT / 'containers/build-images.json').read_text())
    containerfile = (ROOT / 'containers/Containerfile').read_text()
    assert f"ARG BASE_IMAGE={pins['node']}" in containerfile and f"ARG PYTHON_IMAGE={pins['python']}" in containerfile
    assert pins['nodeTag'] and pins['pythonTag']
    assert set(pins['arm64Manifests']) == {'node', 'python'}  # verified against the registry by the integration job

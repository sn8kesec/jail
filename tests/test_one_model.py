"""Shared and temporary containers use one image and apply the profile's provider and CA files.
A running shared container is replaced only when nothing else runs in it or when the operator uses --restart."""
import hashlib
import importlib
import json
import os
import pwd
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    names = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy')
    saved = {n: sys.modules.pop(n) for n in names if n in sys.modules}
    yield type('Jail', (), {n: importlib.import_module(n) for n in ('launcher', 'jail_env', 'config')})
    for n in names:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def write(text):
    path = Path.home() / '.config/jail/config.toml'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def test_compose_is_gone():
    assert not (ROOT / 'compose.yaml').exists()
    source = (ROOT / 'containers/launcher.py').read_text()
    assert 'docker-compose' not in source and "'compose'" not in source


# ---- provider_env and ca_file ------------------------------------------------------------------------

@pytest.fixture
def temp_plan(jail, monkeypatch, project, capsys):
    """The plan a --temp launch builds (via --dry-run)."""
    def go(*extra):
        monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(project), '--temp', '--dry-run', *extra])
        assert jail.launcher.main() == 0
        return json.loads(capsys.readouterr().out)
    return go


def mounts(doc):
    return {m['target']: m['source'] for m in doc['services']['agent']['volumes']}


def test_a_profiles_provider_and_ca_files_reach_temp_runs(jail, temp_plan, tmp_path):
    provider, ca, other = tmp_path / 'provider.json', tmp_path / 'ca.pem', tmp_path / 'other.json'
    for f in (provider, ca, other):
        f.write_text('{}')
    write(f'version = 1\n[defaults]\nprofile = "w"\n[profiles.w]\nprovider_env = "{provider}"\nca_file = "{ca}"\n')
    doc = temp_plan()
    assert mounts(doc)['/run/provider-env.json'] == str(provider) and mounts(doc)['/run/operator-ca.pem'] == str(ca)
    assert mounts(temp_plan('--provider-env', str(other)))['/run/provider-env.json'] == str(other)  # the flag wins


def test_a_profiles_file_inside_jails_own_folders_is_refused(jail, temp_plan):
    secret = Path.home() / '.config/jail/provider.json'
    secret.parent.mkdir(parents=True)
    secret.write_text('{}')
    write(f'version = 1\n[defaults]\nprofile = "w"\n[profiles.w]\nprovider_env = "{secret}"\n')
    with pytest.raises(ValueError, match="host-only state"):
        temp_plan()


def provider_profile(tmp_path, provider='{"AWS_REGION": "eu-west-1"}'):
    """Profile w with a provider env file and a CA file in tmp_path."""
    files = tmp_path / 'provider.json', tmp_path / 'ca.pem'
    files[0].write_text(provider)
    files[1].write_text('-----BEGIN CERTIFICATE-----\n')
    write(f'version = 1\n[profiles.w]\nprovider_env = "{files[0]}"\nca_file = "{files[1]}"\n')
    return files


class Launched(Exception):
    """The shared container's podman run, stopped there by the fake engine."""


def agent_run(jail, monkeypatch, project, files):
    """The podman run arguments start() gives the shared container (against a fake engine), and the state."""
    env = jail.jail_env
    state = Path.home() / '.local/share/jail/env-projects'
    state.mkdir(parents=True)
    tag, name, relay, bridge, network = env.names(project)

    def docker(*a, **k):
        if a[:1] == ('run',) and '--name' in a and a[a.index('--name') + 1] == name:
            settings = json.loads((state / tag / 'policy/session.json').read_text())
            raise Launched(list(a), settings['files'])
        out = json.dumps([{'subnets': [{'subnet': '10.89.0.0/24'}]}]) if a[:2] == ('network', 'inspect') else ''
        return subprocess.CompletedProcess(a, 0, stdout=out, stderr='')

    monkeypatch.setattr(env, 'docker', docker)
    monkeypatch.setattr(env, 'engine', lambda: None)
    monkeypatch.setattr(env, 'stopped', lambda n: True)
    monkeypatch.setattr(env, 'limit_args', lambda: [])
    monkeypatch.setattr(env, 'start_github_broker', lambda *a, **k: None)
    monkeypatch.setattr(env, 'inspect', lambda n: {'NetworkSettings': {'Networks': {network: {'IPAddress': '10.89.0.2'}}}}
                        if n == relay else None)
    with pytest.raises(Launched) as launched:
        env.start(project, state, profile='w', files=files)
    return launched.value.args


def test_the_shared_container_mounts_the_profiles_files_read_only(jail, monkeypatch, project, tmp_path):
    """Where session.py reads them, as in --temp, and recorded with the container's settings."""
    provider, ca = provider_profile(tmp_path)
    files = jail.jail_env.provider_files('w')
    assert {t: f['source'] for t, f in files.items()} == {'/run/provider-env.json': str(provider),
                                                          '/run/operator-ca.pem': str(ca)}
    run, mounted_files = agent_run(jail, monkeypatch, project, files)
    assert f'type=bind,src={provider},dst=/run/provider-env.json,ro' in run
    assert f'type=bind,src={ca},dst=/run/operator-ca.pem,ro' in run
    assert mounted_files == files


def test_a_bad_provider_or_ca_file_is_refused_before_the_container_starts(jail, monkeypatch, project, tmp_path):
    """The checks --provider-env and --ca-file get (a regular file outside Jail's own folders), plus the
    provider file's variables, which every session would otherwise refuse."""
    env = jail.jail_env
    monkeypatch.setattr(env, 'start', lambda *a, **k: pytest.fail('started'))
    inside = Path.home() / '.config/jail/provider.json'
    inside.parent.mkdir(parents=True)
    inside.write_text('{}')
    (tmp_path / 'real.json').write_text('{}')
    (tmp_path / 'link.json').symlink_to(tmp_path / 'real.json')
    (tmp_path / 'other.json').write_text('{"LD_PRELOAD": "/x"}')
    (tmp_path / 'list.json').write_text('["AWS_REGION"]')
    (tmp_path / 'text.json').write_text('AWS_REGION=x\n')
    (tmp_path / 'nul.json').write_text('{"AWS_REGION": "a\\u0000b"}')  # no environment can hold it
    for key, value, error in (
        ('provider_env', inside, "overlaps Jail's host-only state"),
        ('provider_env', tmp_path / 'missing.json', 'is not a file'),
        ('provider_env', tmp_path / 'link.json', 'not a symlink'),
        ('provider_env', tmp_path / 'other.json', 'provider_env .*: Unsupported provider env key'),
        ('provider_env', tmp_path / 'list.json', 'Unsupported provider env key'),
        ('provider_env', tmp_path / 'text.json', 'provider_env'),
        ('provider_env', tmp_path / 'nul.json', 'Unsupported provider env key or value'),
        ('ca_file', tmp_path, 'ca_file .* is not a file'),
    ):
        write(f'version = 1\n[profiles.w]\n{key} = "{value}"\n')
        with pytest.raises(ValueError, match=error):
            env.ensure(project, tmp_path / 'state', profile='w')


# ---- managed_settings ---------------------------------------------------------------------------------

MANAGED = '/etc/claude-code/managed-settings.json'


def test_a_profiles_managed_settings_reach_temp_runs_read_only(jail, temp_plan, tmp_path):
    policy = tmp_path / 'managed.json'
    policy.write_text('{"availableModels": ["model-a"]}')
    write(f'version = 1\n[defaults]\nprofile = "w"\n[profiles.w]\nmanaged_settings = "{policy}"\n')
    doc = temp_plan()
    volume = next(m for m in doc['services']['agent']['volumes'] if m['target'] == MANAGED)
    assert volume == {'type': 'bind', 'source': str(policy), 'target': MANAGED, 'read_only': True}


def test_a_profile_without_managed_settings_mounts_none(jail, temp_plan):
    write('version = 1\n[defaults]\nprofile = "w"\n[profiles.w]\n')
    assert MANAGED not in mounts(temp_plan())


@pytest.mark.parametrize('text', ['["availableModels"]', 'availableModels = 1\n', '\xff'])
def test_managed_settings_that_are_not_a_json_object_are_refused_for_temp_runs(jail, temp_plan, tmp_path, text):
    policy = tmp_path / 'managed.json'
    policy.write_bytes(text.encode('latin-1'))
    write(f'version = 1\n[defaults]\nprofile = "w"\n[profiles.w]\nmanaged_settings = "{policy}"\n')
    with pytest.raises(ValueError, match='must be a JSON object'):
        temp_plan()


def test_managed_settings_inside_jails_own_folders_are_refused_for_temp_runs(jail, temp_plan):
    policy = Path.home() / '.config/jail/managed.json'
    policy.parent.mkdir(parents=True)
    policy.write_text('{}')
    write(f'version = 1\n[defaults]\nprofile = "w"\n[profiles.w]\nmanaged_settings = "{policy}"\n')
    with pytest.raises(ValueError, match='host-only state'):
        temp_plan()


def test_the_shared_container_mounts_the_managed_settings_read_only(jail, monkeypatch, project, tmp_path):
    policy = tmp_path / 'managed.json'
    policy.write_text('{"availableModels": ["model-a"]}')
    write(f'version = 1\n[profiles.w]\nmanaged_settings = "{policy}"\n')
    files = jail.jail_env.provider_files('w')
    assert {t: f['source'] for t, f in files.items()} == {MANAGED: str(policy)}
    run, mounted_files = agent_run(jail, monkeypatch, project, files)
    assert f'type=bind,src={policy},dst={MANAGED},ro' in run
    assert mounted_files == files
    policy.write_text('{"availableModels": ["model-b"]}')
    assert jail.jail_env.provider_files('w') != files  # new contents, new digest: the container is replaced


def test_bad_managed_settings_are_refused_before_the_shared_container_starts(jail, monkeypatch, project, tmp_path):
    env = jail.jail_env
    monkeypatch.setattr(env, 'start', lambda *a, **k: pytest.fail('started'))
    (tmp_path / 'list.json').write_text('[]')
    for value, error in (
        (tmp_path / 'list.json', 'managed_settings .*must be a JSON object'),
        (tmp_path / 'missing.json', 'managed_settings .*is not a file'),
    ):
        write(f'version = 1\n[profiles.w]\nmanaged_settings = "{value}"\n')
        with pytest.raises(ValueError, match=error):
            env.ensure(project, tmp_path / 'state', profile='w')


@pytest.mark.parametrize('encoding', ['utf-16', 'utf-32'])
def test_managed_settings_must_be_utf8(jail, encoding):
    with pytest.raises(ValueError, match='must be a JSON object'):
        jail.config.check_managed_settings('{} '.encode(encoding), 'Managed settings')


def test_managed_settings_with_nan_are_refused(jail, temp_plan, tmp_path):
    """Python's parser accepts NaN; Claude Code refuses a managed settings file it can't parse."""
    policy = tmp_path / 'managed.json'
    policy.write_text('{"feedbackSurveyRate": NaN}')
    write(f'version = 1\n[defaults]\nprofile = "w"\n[profiles.w]\nmanaged_settings = "{policy}"\n')
    with pytest.raises(ValueError, match='must be a JSON object'):
        temp_plan()


def test_managed_settings_inside_the_project_are_refused(jail, monkeypatch, temp_plan, project, tmp_path):
    """The project is mounted writable, so the agent could change a policy kept there."""
    policy = project / 'managed.json'
    policy.write_text('{}')
    write(f'version = 1\n[defaults]\nprofile = "w"\n[profiles.w]\nmanaged_settings = "{policy}"\n')
    with pytest.raises(ValueError, match='inside the project'):
        temp_plan()
    env = jail.jail_env
    monkeypatch.setattr(env, 'start', lambda *a, **k: pytest.fail('started'))
    with pytest.raises(ValueError, match='inside the project'):
        env.ensure(project, tmp_path / 'state', profile='w')


def test_a_temp_runs_managed_settings_mount_is_checked_as_a_file(jail, tmp_path):
    """A real --temp launch checks each bind source by its kind; the policy is a configuration file, not a project."""
    policy = tmp_path / 'managed.json'
    policy.write_text('{}')
    launcher = jail.launcher
    assert launcher.mounted_as(MANAGED) == 'Configuration input'
    launcher.mount_source_state([(launcher.mounted_as(MANAGED), str(policy), False)])


def test_the_image_has_the_managed_settings_folder():
    """The root file system is read-only, so the mount point's folder comes from the image."""
    assert '/etc/claude-code' in (ROOT / 'containers/Containerfile').read_text()


IDLE, BUSY = 'PID COMMAND\n1 sshd\n', 'PID COMMAND\n1 sshd\n27 claude\n'


def test_a_changed_provider_or_ca_file_replaces_the_container_like_any_profile_change(shared, jail, monkeypatch,
                                                                                       project, tmp_path, mounted_home):
    """Unchanged, the running container is reused. A different path or contents replaces it when it's idle,
    and when it's busy only with --restart, saying why; so does dropping the files from the profile."""
    env = jail.jail_env
    monkeypatch.setattr(env, 'saved', lambda p, s: ((), None, 'w'))
    monkeypatch.setattr(env, 'reconcile', lambda *a: None)

    def start(project, state, *a, replace=False, files=None, **k):
        shared.events.append('replace' if replace else 'start')
        policy = state / env.names(project)[0] / 'policy'
        policy.mkdir(parents=True, exist_ok=True)
        (policy / 'session.json').write_text(json.dumps({'files': files}))
        info = mounted_home(env, project, state, 'w')
        monkeypatch.setattr(env, 'inspect', lambda name: info)
    monkeypatch.setattr(env, 'start', start)
    provider, ca = provider_profile(tmp_path)
    shared(IDLE, profile='w')  # started before without them
    assert shared.events == ['replace']
    shared.events.clear()
    shared(BUSY, profile='w')
    assert shared.events == []
    ca.write_text('-----BEGIN CERTIFICATE-----\nchanged\n')
    with pytest.raises(ValueError, match="provider_env, ca_file or managed_settings changed.*--restart"):
        shared(BUSY, profile='w')
    assert shared.events == []
    shared(BUSY, profile='w', restart=True)
    assert shared.events == ['replace']
    shared.events.clear()
    write('version = 1\n[profiles.w]\n')
    shared(IDLE, profile='w')
    assert shared.events == ['replace'] and env.mounted_files(project, shared.state) == {}


def test_every_session_in_the_shared_container_starts_through_enter(jail, project):
    """A terminal and Remote Control (podman exec) and the desktop apps (sshd's ForceCommand) all start through
    codex_session.py enter. The ForceCommand leaves sshd's restrictions as they were."""
    env = jail.jail_env
    command = env.exec_command(project, 'shell')
    assert command[command.index(env.names(project)[1]) + 1:] == [*env.ENTER, 'bash', '-l']
    assert env.ENTER[-2:] == ['enter', '--'] and env.ENTER[2] == '/opt/agent-environment/codex_session.py'
    conf = [line.strip() for line in (ROOT / 'containers/codex-sshd.conf').read_text().splitlines()]
    assert 'ForceCommand ' + ' '.join(env.ENTER[:-1]) in conf
    for line in ('PermitUserEnvironment no', 'AllowTcpForwarding local', 'PermitOpen 127.0.0.1:1455 127.0.0.1:3773',
                 'PermitListen none', 'AllowStreamLocalForwarding no', 'AllowAgentForwarding no', 'X11Forwarding no',
                 'PermitTunnel no', 'AcceptEnv JAIL_PROJECT'):
        assert line in conf, line


@pytest.mark.parametrize('interactive', [False, True])
def test_shared_shell_passes_arguments_and_returns_the_command_status(jail, monkeypatch, project, tmp_path, interactive):
    env = jail.jail_env
    calls = []

    class Stdin:
        def isatty(self):
            return interactive

    monkeypatch.setattr(env.sys, 'stdin', Stdin())
    monkeypatch.setattr(env, 'ensure', lambda *a, **kw: 'default')
    monkeypatch.setattr(env, 'inspect', lambda name: {'Id': 'original-agent'})

    def run(*args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, 23)

    monkeypatch.setattr(env, 'docker', run)
    assert env.run('shell', project, tmp_path / 'state', arguments=['-c', 'exit 23']) == 23
    [(words, options)] = calls
    assert words[:2] == ('exec', '-i') and ('-t' in words) == interactive
    assert words[words.index('-w') + 1] == env.opened_at(project)
    assert words[words.index('original-agent') + 1:] == (*env.ENTER, 'bash', '-l', '-c', 'exit 23')
    assert env.names(project)[1] not in words
    assert options == {'capture': False, 'check': False}


def test_an_admitted_exec_cannot_reach_a_replacement_container(jail, monkeypatch, project, tmp_path):
    env = jail.jail_env
    name = env.names(project)[1]
    active = 'original-agent'
    targets = []
    real_command = env.exec_command

    monkeypatch.setattr(env, 'ensure', lambda *a, **kw: 'original-profile')
    monkeypatch.setattr(env, 'inspect', lambda target: {'Id': active})

    def command(*args, **options):
        nonlocal active
        active = 'replacement-agent'  # a restart just after the project lock was released
        return real_command(*args, **options)

    def docker(*words, **options):
        target = words[words.index(env.ENTER[0]) - 1]
        targets.append(target)
        return subprocess.CompletedProcess(words, 0 if target in (active, name) else 125)

    monkeypatch.setattr(env, 'exec_command', command)
    monkeypatch.setattr(env, 'docker', docker)
    assert env.run('exec', project, tmp_path / 'state', arguments=('true',)) == 125
    assert targets == ['original-agent']


# ---- Inside: codex_session.enter applies them --------------------------------------------------------

class Exec(Exception):
    """An exec, recorded instead of run (a real one never returns)."""


@pytest.fixture
def enter(monkeypatch, tmp_path):
    """codex_session.enter with the /run files and the system CAs in tmp_path and trust bundles in tmp_path/trust:
    (enter, execs), where enter(argv) returns what it would exec, and execs collects them."""
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    for name in ('codex_session', 'session'):
        monkeypatch.delitem(sys.modules, name, raising=False)
    cs, session = importlib.import_module('codex_session'), importlib.import_module('session')
    default_trust = session.TRUST_DIR
    for name, file in (('PROVIDER_ENV', 'provider-env.json'), ('OPERATOR_CA', 'operator-ca.pem'),
                       ('SYSTEM_CA', 'system.pem'), ('TRUST_DIR', 'trust')):
        monkeypatch.setattr(session, name, tmp_path / file)
    (tmp_path / 'system.pem').write_text('SYSTEM\n')
    monkeypatch.setattr(cs, 'common', lambda: session)
    for name in (*session.PROVIDER_KEYS, 'NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE',
                 'SSH_ORIGINAL_COMMAND'):
        monkeypatch.delenv(name, raising=False)  # restored afterwards, whatever enter sets
    execs = []

    def record(argv):
        execs.append(argv)
        raise Exec

    monkeypatch.setattr(cs.os, 'execvp', lambda file, argv: record(argv))
    monkeypatch.setattr(cs.os, 'execv', lambda path, argv: record([path, *argv]))

    def go(argv):
        with pytest.raises(Exec):
            cs.enter(argv)
        return execs[-1]
    go.cs, go.default_trust = cs, default_trust
    return go, execs


def bundle_name(text):
    return 'operator-trust-' + hashlib.sha256(text.encode()).hexdigest()[:16] + '.pem'


def test_enter_applies_the_files_then_runs_the_command(enter, tmp_path):
    go, execs = enter
    (tmp_path / 'provider-env.json').write_text('{"AWS_REGION": "eu-west-1", "OPENAI_BASE_URL": "https://gw.test"}')
    (tmp_path / 'operator-ca.pem').write_text('OPERATOR\n')
    assert go(['--', 'claude', '--resume']) == ['claude', '--resume']
    assert os.environ['AWS_REGION'] == 'eu-west-1' and os.environ['OPENAI_BASE_URL'] == 'https://gw.test'
    assert os.environ['NODE_EXTRA_CA_CERTS'] == str(tmp_path / 'operator-ca.pem')
    trust = tmp_path / 'trust' / bundle_name('SYSTEM\n\nOPERATOR\n')
    assert os.environ['SSL_CERT_FILE'] == os.environ['REQUESTS_CA_BUNDLE'] == str(trust)
    assert trust.read_text() == 'SYSTEM\n\nOPERATOR\n'
    assert [p.name for p in trust.parent.iterdir()] == [trust.name], 'a partial bundle was left'


def test_the_trust_bundle_is_out_of_codexs_sandbox_and_never_written_through_a_planted_name(enter, tmp_path):
    """Codex's sandbox can write /tmp but not the home, so the bundle lives in the home. It's also always a new
    file renamed into place: a symlink at its name, or at a guessable temporary name, is never written through."""
    go, execs = enter
    assert go.default_trust == Path.home() / '.cache/jail'
    (tmp_path / 'operator-ca.pem').write_text('OPERATOR\n')
    target = tmp_path / 'auth.json'
    target.write_text('{"keep": true}')
    trust = tmp_path / 'trust' / bundle_name('SYSTEM\n\nOPERATOR\n')
    trust.parent.mkdir()
    for planted in (trust.name, f'.{trust.name}.{os.getpid()}', 'operator-trust.pem'):
        (trust.parent / planted).symlink_to(target)
    go(['--', 'true'])
    assert target.read_text() == '{"keep": true}'
    assert not trust.is_symlink() and trust.read_text() == 'SYSTEM\n\nOPERATOR\n'


def test_containers_sharing_a_profile_home_keep_their_own_ca(enter, tmp_path):
    """Two containers on one profile home with different CAs (a --temp --ca-file, or a CA being rotated): a
    session starting in one never changes the bundle a session in the other uses, and the same CA reuses its own."""
    go, execs = enter
    (tmp_path / 'operator-ca.pem').write_text('FIRST\n')
    go(['--', 'true'])
    first = Path(os.environ['SSL_CERT_FILE'])
    (tmp_path / 'operator-ca.pem').write_text('SECOND\n')  # the other container's CA
    go(['--', 'true'])
    second = Path(os.environ['SSL_CERT_FILE'])
    assert first != second and first.read_text() == 'SYSTEM\n\nFIRST\n' and second.read_text() == 'SYSTEM\n\nSECOND\n'
    (tmp_path / 'operator-ca.pem').write_text('FIRST\n')
    before = first.stat().st_mtime_ns
    go(['--', 'true'])
    assert Path(os.environ['SSL_CERT_FILE']) == first and first.stat().st_mtime_ns == before


def test_enter_points_git_at_the_github_broker_when_there_is_one(enter, monkeypatch):
    go, execs = enter
    monkeypatch.setenv('GIT_CONFIG_COUNT', '0')  # recorded, so it's removed again afterwards and later git runs are clean
    monkeypatch.setattr(go.cs, 'client', lambda: type('C', (), {'git_env': staticmethod(lambda env: {'GIT_CONFIG_COUNT': '2'})}))
    go(['--', 'git', 'push'])
    assert os.environ['GIT_CONFIG_COUNT'] == '2'


def test_enter_reports_a_missing_command_as_a_shell_would(enter, monkeypatch, capsys):
    go, execs = enter
    monkeypatch.setattr(go.cs.os, 'execvp', lambda file, argv: (_ for _ in ()).throw(FileNotFoundError(2, 'No such file or directory')))
    with pytest.raises(SystemExit) as code:
        go.cs.enter(['--', 'nonexistent'])
    assert code.value.code == 127 and capsys.readouterr().err == 'nonexistent: No such file or directory\n'


def test_enter_runs_an_ssh_session_the_way_sshd_would(enter, monkeypatch):
    """No command: a login shell. A command (sftp's server included): the account's shell -c COMMAND, with
    SSH_ORIGINAL_COMMAND gone, as without a ForceCommand. Bash gets --norc, so the profile home's ~/.bashrc
    can't run first or change PATH, and PATH is the image's whatever the session arrived with."""
    go, execs = enter
    shell = pwd.getpwuid(os.getuid()).pw_shell or '/bin/sh'
    name = Path(shell).name
    norc = ['--norc'] if name == 'bash' else []
    monkeypatch.setenv('PATH', '/home/agent/.local/bin:/usr/bin:/bin')
    monkeypatch.setattr(go.cs.os, 'isatty', lambda fd: True)  # an interactive session on a terminal: your login shell
    assert go([]) == [shell, '-' + name]
    assert os.environ['PATH'] == '/opt/venv/bin:/usr/local/bin:/usr/bin:/bin'
    for command in ('cd /workspace && exec codex login', '/usr/lib/openssh/sftp-server'):
        monkeypatch.setenv('SSH_ORIGINAL_COMMAND', command)
        assert go([]) == [shell, name, *norc, '-c', command] and 'SSH_ORIGINAL_COMMAND' not in os.environ
    with pytest.raises(SystemExit, match='Usage'):
        go.cs.enter(['claude'])
    assert len(execs) == 3


def test_enter_gives_bash_no_startup_files_unless_you_are_at_a_terminal(enter, monkeypatch):
    """In the container the account shell is bash (jail_env.prepare_accounts). A command gets --norc; no command
    and no terminal (an app feeding commands on stdin, ssh -T) gets neither ~/.profile nor ~/.bashrc; a terminal
    gets the login shell."""
    go, execs = enter
    monkeypatch.setattr(go.cs.pwd, 'getpwuid', lambda uid: type('P', (), {'pw_shell': '/bin/bash'})())
    monkeypatch.setattr(go.cs.os, 'isatty', lambda fd: False)
    monkeypatch.setenv('SSH_ORIGINAL_COMMAND', 'codex app-server')
    assert go([]) == ['/bin/bash', 'bash', '--norc', '-c', 'codex app-server']
    assert go([]) == ['/bin/bash', 'bash', '--noprofile', '--norc']  # SSH_ORIGINAL_COMMAND is gone now
    monkeypatch.setattr(go.cs.os, 'isatty', lambda fd: True)
    assert go([]) == ['/bin/bash', '-bash']


def test_enter_unwraps_t3_ssh_bootstrap_without_login_shell_files(enter, monkeypatch):
    """T3 Code Desktop wraps its SSH helper in `sh -c 'case "${SHELL##*/}" ... exec "$SHELL" -l ...'`. Running
    `$SHELL -l` would source ~/.profile from the shared profile home before T3's script, so enter runs
    `/bin/sh -s` directly with ENV and BASH_ENV cleared, refuses near-miss `case "${SHELL##*/}"` wrappers instead
    of falling open to `$SHELL -l`, and leaves ordinary SSH commands on the shell path."""
    go, _ = enter
    monkeypatch.setattr(go.cs.pwd, 'getpwuid', lambda uid: type('P', (), {'pw_shell': '/bin/bash'})())
    for shells in ('bash|zsh|ksh|fish|nu', 'bash|zsh|ksh|fish|nu|dash'):
        for args, expected in (
            (' -- 0123456789abcdef deadbeef0123456789abcdef01234567', ['--', '0123456789abcdef', 'deadbeef0123456789abcdef01234567']),
            ('', []),
        ):
            wrapped = (
                f'sh -c \'case "${{SHELL##*/}}" in {shells}) exec "$SHELL" -l -c "exec sh -s{args}" ;; '
                f'*) exec sh -l -s{args} ;; esac\''
            )
            monkeypatch.setenv('SSH_ORIGINAL_COMMAND', wrapped)
            monkeypatch.setenv('ENV', '/home/agent/.shrc')
            monkeypatch.setenv('BASH_ENV', '/home/agent/.bashenv')
            assert go([]) == ['/bin/sh', 'sh', '-s', *expected]
            assert 'ENV' not in os.environ and 'BASH_ENV' not in os.environ
    for near_miss in (
        'sh -c \'case "${SHELL##*/}" in *) exec sh -l -s -- bad; id ;; esac\'',
        'sh -c \'case "${SHELL##*/}" in bash) exec "$SHELL" -l -c "exec sh -s" ;; *) exec sh -l -s ;; esac\'; true',
        'case "${SHELL##*/}" in bash) exec "$SHELL" -l -c "exec sh -s -- \'quoted\'" ;; *) exec sh -l -s ;; esac',
    ):
        monkeypatch.setenv('SSH_ORIGINAL_COMMAND', near_miss)
        with pytest.raises(SystemExit, match='Refusing unrecognized login-shell SSH wrapper'):
            go.cs.enter([])
    ordinary_case = 'case "${SHELL##*/}" in bash) echo bash ;; *) echo other ;; esac'
    monkeypatch.setenv('SSH_ORIGINAL_COMMAND', ordinary_case)
    assert go([]) == ['/bin/bash', 'bash', '--norc', '-c', ordinary_case]
    monkeypatch.setenv('SSH_ORIGINAL_COMMAND', 'sh -s')
    assert go([]) == ['/bin/bash', 'bash', '--norc', '-c', 'sh -s']


def test_a_bad_provider_file_stops_the_session_before_anything_runs(enter, tmp_path):
    go, execs = enter
    (tmp_path / 'provider-env.json').write_text('{"LD_PRELOAD": "/tmp/x.so"}')
    with pytest.raises(SystemExit, match='provider-env.json: Unsupported provider env key'):
        go.cs.enter(['--', 'bash'])
    assert execs == [] and 'LD_PRELOAD' not in os.environ


# ---- Replacing a running shared container ------------------------------------------------------------

@pytest.fixture
def shared(jail, monkeypatch, project, tmp_path, mounted_home):
    env = jail.jail_env
    state = tmp_path / 'share/jail/env-projects'
    state.mkdir(parents=True)
    events, top = [], {'out': 'PID COMMAND\n1 sshd\n', 'code': 0}
    monkeypatch.setattr(env, 'saved', lambda p, s: ((), None, 'default'))
    info = mounted_home(env, project, state)
    monkeypatch.setattr(env, 'inspect', lambda name: info)
    monkeypatch.setattr(env, 'up_to_date', lambda info: True)
    monkeypatch.setattr(env, 'stopped', lambda name: False)
    monkeypatch.setattr(env, 'ensure_engine', lambda: None)
    monkeypatch.setattr(env, 'stop', lambda *a, **k: events.append('stop'))
    monkeypatch.setattr(env, 'start', lambda *a, replace=False, **k: events.append('replace' if replace else 'start'))

    def docker(*a, **k):
        if a[0] == 'top':
            return subprocess.CompletedProcess(a, top['code'], stdout=top['out'])
        return subprocess.CompletedProcess(a, 0, stdout='')
    monkeypatch.setattr(env, 'docker', docker)

    def go(top_out, code=0, **kw):
        top.update(out=top_out, code=code)
        return env.ensure(project, state, **kw)
    go.events, go.state = events, state
    return go


def test_an_idle_container_is_replaced_for_a_profile_switch(shared):
    shared('PID COMMAND\n1 sshd\n', profile='work')
    assert shared.events == ['replace']


@pytest.mark.parametrize('top_out, code', [('PID COMMAND\n1 sshd\n27 claude\n', 0), ('', 125)])
def test_a_busy_or_unknown_container_is_not_replaced(shared, top_out, code):
    with pytest.raises(ValueError, match=r'profile default to work.*--restart'):
        shared(top_out, code, profile='work')
    assert shared.events == []


def test_restart_replaces_it_anyway(shared):
    shared('PID COMMAND\n1 sshd\n27 claude\n', profile='work', restart=True)
    assert shared.events == ['replace']


def test_reuse_needs_no_check(shared, monkeypatch, jail):
    monkeypatch.setattr(jail.jail_env, 'reconcile', lambda *a: None)
    assert shared('PID COMMAND\n1 sshd\n27 claude\n') == 'default' and shared.events == []


def test_broker_home_depends_on_the_project_and_effective_grant(jail, project, tmp_path):
    env = jail.jail_env
    state = tmp_path / 'state'
    tag = env.names(project)[0]
    binding = {'app_id': 1, 'installation_id': 2, 'repository_ids': [2, 1],
               'permissions': {'metadata': 'read', 'contents': 'write'}}
    first = env.expected_home(state, tag, 'default', binding)
    reassigned = env.expected_home(state, tag, 'default', {**binding, 'repository_ids': [1, 2], 'assignee': 'someone'})
    narrowed = env.expected_home(state, tag, 'default', {**binding, 'repository_ids': [2]})
    other = env.expected_home(state, env.names(tmp_path / 'other')[0], 'default', binding)
    assert first['home'] == reassigned['home'] and first['binding'] != reassigned['binding']
    assert len({first['home'], narrowed['home'], other['home'], str(env.home_dir(state))}) == 4


def test_reuse_refuses_a_running_broker_on_an_old_grant(shared, jail, monkeypatch, project, mounted_home):
    env = jail.jail_env
    import github_broker

    old = {'app_id': 1, 'installation_id': 2, 'repository_ids': [1, 2], 'permissions': {'metadata': 'read'}}
    narrowed = {**old, 'repository_ids': [1]}
    info = mounted_home(env, project, shared.state, binding=old)
    monkeypatch.setattr(env, 'inspect', lambda name: info)
    monkeypatch.setattr(env, 'broker_engine', lambda run: ('test-engine', None))
    monkeypatch.setattr(env, 'engine', lambda: None)
    monkeypatch.setattr(github_broker, 'check_app', lambda *a: narrowed)
    with pytest.raises(ValueError, match='GitHub binding changed.*--restart'):
        shared(BUSY)
    assert shared.events == []
    shared(IDLE)
    assert shared.events == ['replace']


def test_pending_home_affects_privacy_only_during_startup(jail, project, tmp_path):
    env = jail.jail_env
    state = tmp_path / 'state'
    tag = env.names(project)[0]
    selection = env.expected_home(state, tag, 'work', None)
    path = state / tag / env.PENDING_HOME
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(selection))
    env.write_remote(env.remote_path(state, project), ('claude',))
    assert env.profile_remote(state, 'work', selection['home']) == ()
    with env.project_lock(project):
        assert env.profile_remote(state, 'work', selection['home']) == ('claude',)
    assert env.profile_remote(state, 'work', selection['home']) == ()


def test_rollback_guard_checks_binding_and_running_home(jail, project, tmp_path, mounted_home):
    env = jail.jail_env
    import github_broker

    old = tmp_path / 'controller-without-broker-homes'
    binding_path = github_broker.binding_path(project)
    binding_path.parent.mkdir(parents=True)
    binding = {'app_id': 1, 'installation_id': 2, 'repository_ids': [1], 'permissions': {'metadata': 'read'}}
    binding_path.write_text(json.dumps(binding))
    with pytest.raises(ValueError, match='cannot isolate GitHub credentials'):
        env.refuse_broker_rollback(old)
    binding_path.unlink()
    mounted_home(env, project, env.DEFAULT_STATE, binding=binding)
    with pytest.raises(ValueError, match='stop its projects'):
        env.refuse_broker_rollback(old)
    record = env.DEFAULT_STATE / env.names(project)[0] / env.MOUNTED_HOME
    record.write_text(json.dumps({**json.loads(record.read_text()), 'container': None}))
    env.refuse_broker_rollback(old)
    staged = record.parent / 'github/binding.json'
    staged.parent.mkdir()
    staged.write_text(json.dumps(binding))
    with pytest.raises(ValueError, match='Staged broker state remains'):
        env.refuse_broker_rollback(old)


def test_old_controller_settings_win_over_a_stale_home_record(jail, project, tmp_path, mounted_home):
    env = jail.jail_env
    state = tmp_path / 'state'
    mounted_home(env, project, state)
    tag = env.names(project)[0]
    base = state / tag
    planned = {'profile': 'work'}
    pending = {**env.expected_home(state, tag, 'work', None), 'session': env.session_digest(json.dumps(planned)),
               'previous_container': 'agent-id', 'previous_session': json.dumps({'profile': 'default'})}
    (base / env.PENDING_HOME).write_text(json.dumps(pending))
    rolled_back_session = {'profile': 'another', 'allow_hosts': ['example.com']}
    (base / 'policy/session.json').write_text(json.dumps(rolled_back_session))
    assert env.saved(project, state) == (('example.com',), None, 'another')
    env.recover_pending_home(project, state)
    assert json.loads((base / 'policy/session.json').read_text()) == rolled_back_session


def test_stop_on_another_effective_engine_keeps_the_broker_record(jail, project, tmp_path, mounted_home, monkeypatch):
    env = jail.jail_env
    state = tmp_path / 'state'
    binding = {'app_id': 1, 'installation_id': 2, 'repository_ids': [1], 'permissions': {'metadata': 'read'}}
    mounted_home(env, project, state, binding=binding)
    monkeypatch.setattr(env, 'broker_engine', lambda run: ('changed-default', None))
    monkeypatch.setattr(env, 'docker', lambda *args, **kwargs: pytest.fail('must not stop on the changed default'))
    monkeypatch.setattr(env, 'inspect', lambda name: None)
    with pytest.raises(ValueError, match='different Podman engine'):
        env.stop(project, state)
    assert env.read_home_record(state, env.names(project)[0])['container'] == 'agent-id'


@pytest.mark.parametrize('client', ['Darwin', 'Linux'])
def test_engine_identity_follows_the_effective_default_and_explicit_connection(monkeypatch, client):
    import podman

    monkeypatch.setattr(podman.platform, 'system', lambda: client)
    for key in ('JAIL_PODMAN_CONNECTION', 'CONTAINER_CONNECTION', 'CONTAINER_HOST'):
        monkeypatch.delenv(key, raising=False)
    current = 'one'
    destinations = {'one': 'ssh://localhost:5555/run/podman.sock', 'two': 'ssh://localhost:5556/run/podman.sock'}

    def engine(*args):
        value = ({'host': {'hostname': 'podman', 'serviceIsRemote': True}, 'store': {'graphRoot': '/store'}}
                 if args[0] == 'info' else
                 [{'Name': name, 'URI': uri, 'Default': name == current} for name, uri in destinations.items()])
        return subprocess.CompletedProcess(args, 0, stdout=json.dumps(value))

    first, name = podman.broker_engine(engine)
    assert name == 'one'
    current = 'two'
    second, name = podman.broker_engine(engine)
    assert name == 'two' and first != second
    monkeypatch.setenv('CONTAINER_HOST', destinations['one'])
    assert podman.broker_engine(engine) == (first, 'one')
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'two')
    assert podman.broker_engine(engine) == (second, 'two')


def test_broker_stop_keeps_its_route_when_podman_default_changes(jail, project, tmp_path, mounted_home, monkeypatch):
    import podman

    env = jail.jail_env
    state = tmp_path / 'state'
    tag, name, *_ = env.names(project)
    binding = {'app_id': 1, 'installation_id': 2, 'repository_ids': [1], 'permissions': {'metadata': 'read'}}
    info = mounted_home(env, project, state, binding=binding)
    action = []
    default = 'original'
    containers = {'original': {name: info}, 'other': {}}
    for key in ('JAIL_PODMAN_CONNECTION', 'CONTAINER_CONNECTION', 'CONTAINER_HOST'):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(podman.platform, 'system', lambda: 'Darwin')

    def run(argv, **kwargs):
        nonlocal default
        words = argv[1:]
        route, words = (words[1], words[2:]) if words[0] == '--connection' else (default, words)
        if words[0] == 'system':
            value = [{'Name': route, 'URI': 'ssh://podman.example/run/podman.sock', 'Default': True}]
        elif words[0] == 'info':
            value = {'host': {'hostname': 'renamed', 'serviceIsRemote': True}, 'store': {'graphRoot': '/store'}}
            default = 'other'
        elif words[0] == 'inspect':
            value = [containers[route][words[1]]] if words[1] in containers[route] else []
            if not value:
                return subprocess.CompletedProcess(argv, 1, stdout='', stderr='')
        else:
            action.append((route, words[0]))
            if words[0] == 'rm':
                del containers[route][words[-1]]
            return subprocess.CompletedProcess(argv, 0, stdout='', stderr='')
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(value), stderr='')

    monkeypatch.setattr(podman.subprocess, 'run', run)
    env.stop(project, state)
    assert containers['original'] == {}
    assert ('original', 'rm') in action and {route for route, _ in action} == {'original'}
    assert env.read_home_record(state, tag)['container'] is None


def test_broker_refuses_an_unnamed_remote_before_using_it(monkeypatch):
    import podman

    for key in ('JAIL_PODMAN_CONNECTION', 'CONTAINER_CONNECTION'):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv('CONTAINER_HOST', 'ssh://podman.example/run/podman.sock')

    def run(*argv):
        assert argv[:3] == ('system', 'connection', 'list')
        return subprocess.CompletedProcess(argv, 0, stdout='[]')

    with podman.engine_operation(), pytest.raises(ValueError, match='needs a named Podman connection'):
        podman.broker_engine(run)


def test_a_stopped_legacy_broker_can_clear_staged_state_on_its_original_engine(jail, project, tmp_path, monkeypatch):
    env = jail.jail_env
    state = tmp_path / 'state'
    staged = state / env.names(project)[0] / 'github'
    staged.mkdir(parents=True)
    key = staged / 'app.pem'
    key.write_text('synthetic')
    (staged / 'binding.json').write_text('{}')
    monkeypatch.setattr(env, 'broker_engine', lambda run: ('test-engine', None))
    monkeypatch.setattr(env, 'inspect', lambda name: None)
    monkeypatch.setattr(env, 'docker', lambda *argv, **kwargs: subprocess.CompletedProcess(argv, 0, stdout=''))
    with pytest.raises(ValueError, match='--confirm-original-engine'):
        env.stop(project, state)
    assert key.is_file()
    env.stop(project, state, confirm_original_engine=True)
    assert not list(staged.iterdir())


def test_broker_ssh_route_keeps_the_default_image_record_key(jail, project, tmp_path):
    import shlex

    command = jail.jail_env.proxy_command(project, tmp_path / 'state', route='named-default')
    words = shlex.split(command)
    assert words[1:5] == ['-u', 'CONTAINER_HOST', '-u', 'JAIL_PODMAN_CONNECTION']
    assert 'CONTAINER_CONNECTION=named-default' in words
    assert not any(word.startswith('JAIL_PODMAN_CONNECTION=') for word in words)


def test_jail_claude_passes_restart_through(jail, monkeypatch, project):
    seen = {}
    monkeypatch.setattr(jail.jail_env, 'run', lambda *a, **k: seen.update(k) or 0)
    monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(project), '--restart'])
    assert jail.launcher.main() == 0 and seen['restart'] is True


# ---- Review regressions ------------------------------------------------------------------------------

def test_a_session_admitted_elsewhere_blocks_replacement_even_before_it_shows(shared, jail, project):
    """Another jail process got in (it holds the sessions lock) but its podman exec hasn't started yet."""
    import fcntl
    with open(jail.jail_env.sessions_lock(project, shared.state), 'a') as other:
        fcntl.flock(other, fcntl.LOCK_SH)
        with pytest.raises(ValueError, match='--restart'):
            shared('PID COMMAND\n1 sshd\n', profile='work')
    assert shared.events == []
    shared('PID COMMAND\n1 sshd\n', profile='work')  # once it has gone, the replacement goes ahead
    assert shared.events == ['replace']


def test_restart_replaces_even_an_up_to_date_container(shared):
    shared('PID COMMAND\n1 sshd\n', restart=True)  # same settings: would otherwise be reused
    assert shared.events == ['replace']


@pytest.mark.parametrize('listing', ['', 'PID COMMAND\n', 'PID COMMAND\n1 bash\n', 'garbage\n1 sshd\n'])
def test_anything_but_a_clear_idle_listing_counts_as_busy(jail, monkeypatch, listing):
    monkeypatch.setattr(jail.jail_env, 'docker', lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=listing))
    assert jail.jail_env.active_sessions('c') >= 1


def old_parser(target):
    """Copy the earlier config parser and its imports into the rollback fixture."""
    import shutil
    shutil.copytree(ROOT / 'tests/data/step7a', target / 'containers')


def test_rollback_refuses_a_version_that_cannot_read_todays_config(jail, monkeypatch, tmp_path):
    import install
    base = install.controller_dir()
    for name in ('old', 'new'):
        (base / name).mkdir(parents=True)
    old_parser(base / 'old')
    install.point_current('old')
    install.switch_controller('new')
    write(f'version = 1\n[profiles.w]\nca_file = "{tmp_path / "ca.pem"}"\n')
    with pytest.raises(ValueError, match="old can't read .*nothing was changed"):
        jail.launcher.rollback()
    assert install.current_name() == 'new'
    write('version = 1\n[profiles.w]\n')  # without what it doesn't know, the same rollback goes ahead
    monkeypatch.setattr(jail.launcher, 'recorded_images', lambda name: {'env': 'sha256:0001'})
    monkeypatch.setattr(jail.launcher, 'docker', lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=''))
    assert jail.launcher.rollback() == 0 and install.current_name() == 'old'


def test_a_login_on_a_fresh_install_creates_its_state_folder(jail, monkeypatch, project):
    env = jail.jail_env
    seen = {}
    monkeypatch.setattr(env, 'ensure', lambda p, state, *a, **k: seen.setdefault('exists', Path(state).is_dir()))
    monkeypatch.setattr(env, 'inspect', lambda name: None)
    monkeypatch.setattr(env.subprocess, 'call', lambda *a, **k: 0)
    monkeypatch.setattr(env, 'login_command', lambda *a: ['true'])
    assert env.login(project, Path.home() / 'fresh/env-projects') == 0 and seen['exists']


ADMITTED = """
import json, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import jail_env as env
project, state, ready, done = map(Path, sys.argv[2:6])
env.saved = lambda p, s: ((), None, 'default')
record = json.loads((state / env.names(project)[0] / env.MOUNTED_HOME).read_text())
env.inspect = lambda name: {'Id': record['container'], 'State': {'Running': True},
                            'Mounts': [{'Destination': '/home/agent', 'Source': record['home']}]}
env.up_to_date = lambda info: True
env.stopped = lambda name: False
env.reconcile = lambda *a: None
env.ensure(project, state)        # a real launch's admission: reused, then let in
ready.write_text('in')            # ...and it hasn't started its podman exec yet
while not done.exists():
    time.sleep(0.05)
"""


def test_a_launch_paused_after_admission_blocks_a_replacement_in_another_process(shared, jail, project, tmp_path):
    ready, done = tmp_path / 'ready', tmp_path / 'done'
    other = subprocess.Popen([sys.executable, '-c', ADMITTED, str(ROOT / 'containers'), str(project),
                              str(shared.state), str(ready), str(done)])
    try:
        for _ in range(200):
            if ready.exists() or other.poll() is not None:
                break
            __import__('time').sleep(0.05)
        assert ready.exists(), 'the other launch never got in'
        with pytest.raises(ValueError, match='--restart'):
            shared('PID COMMAND\n1 sshd\n', profile='work')  # podman top still shows nothing
        assert shared.events == []
    finally:
        done.write_text('')
        other.wait(timeout=30)


def test_settings_are_read_under_the_project_lock(shared, jail, monkeypatch, project):
    """The saved settings and the chosen profile are read only while the project lock is held, so a start in
    another process can't switch the profile between this one's read and its reuse check."""
    import fcntl
    held = []

    def saved(p, s):
        with open(jail.jail_env.data_dir() / 'locks' / (jail.jail_env.names(project)[0] + '.lock'), 'a') as probe:
            try:
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held.append(False)
            except BlockingIOError:
                held.append(True)
        return ((), None, 'default')
    monkeypatch.setattr(jail.jail_env, 'saved', saved)
    monkeypatch.setattr(jail.jail_env, 'reconcile', lambda *a: None)
    shared('PID COMMAND\n1 sshd\n')
    assert held == [True]


def test_a_container_started_under_another_state_root_is_never_replaced(shared, jail, monkeypatch, project, tmp_path):
    """Names depend only on the project, so a second state root would otherwise stop and replace the first's
    container (and its cleanup on failure would stop it too)."""
    other = tmp_path / 'other-root' / jail.jail_env.names(project)[0] / 'policy'
    monkeypatch.setattr(jail.jail_env, 'inspect', lambda name: {
        'State': {'Running': True}, 'Mounts': [{'Destination': '/run/codex-policy', 'Source': str(other)}]})
    with pytest.raises(ValueError, match='different state mount.*podman rm -f'):
        shared('PID COMMAND\n1 sshd\n', profile='work', restart=True)
    assert shared.events == []
    own = shared.state / jail.jail_env.names(project)[0] / 'policy'
    monkeypatch.setattr(jail.jail_env, 'inspect', lambda name: {
        'State': {'Running': True}, 'Mounts': [{'Destination': '/run/codex-policy', 'Source': str(own)}]})
    shared('PID COMMAND\n1 sshd\n', profile='work')
    assert shared.events == ['replace']  # its own root's container is replaced as before


def test_a_symlinked_state_root_is_still_the_same_root(jail, project, tmp_path):
    """Podman reports the resolved mount path; the state root may be spelled through a symlinked home."""
    env = jail.jail_env
    real = tmp_path / 'var-home/state'; (real / env.names(project)[0] / 'policy').mkdir(parents=True)
    (tmp_path / 'home-link').symlink_to(tmp_path / 'var-home')
    spelled = tmp_path / 'home-link/state'
    info = {'Mounts': [{'Destination': '/run/codex-policy', 'Source': str(real / env.names(project)[0] / 'policy')}]}
    assert env.started_under(info, project, spelled)
    assert not env.started_under(info, project, tmp_path / 'elsewhere')

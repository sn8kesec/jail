#!/usr/bin/env python3
"""The jail command: explicit Podman startup; no implicit host settings or authentication mounts."""

from __future__ import annotations
import argparse
import contextlib
import fcntl
import shlex
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if sys.version_info < (3, 12):
    raise SystemExit('jail needs Python 3.12 or newer; on macOS install it with: brew install python')
# Jail's own modules sit beside this file; tests and the installed controller may load it by path.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import acp  # noqa: E402
import cli  # noqa: E402
import config  # noqa: E402
from engine import EngineCommandError, default_engine  # noqa: E402
import hosttools  # noqa: E402
import plugins  # noqa: E402
import validate  # noqa: E402
import wsl  # noqa: E402
from install import (  # noqa: E402
    GIT_UPSTREAM_REMEDY,
    IMAGES,
    VARIANTS,
    activation_records,
    attempt_tags,
    engine_key,
    read_journal,
    rollback_target,
    write_journal,
    controller_dir,
    current_name,
    discard_stage,
    add_made_tags,
    drop_records,
    image_for,
    is_attempt,
    legacy_tags,
    made_tags,
    promote_snapshot,
    remove_leftover_stages,
    remove_older_snapshots,
    set_made_tags,
    snapshot_tags,
    snapshots,
    unneeded_tags,
    install_controller,
    install_lock,
    installed,
    lock_tree,
    previous_name,
    record_images,
    mirror_git,
    official_target,
    record_source,
    redact_sources,
    refuse_other_target,
    recorded_images,
    recorded_source,
    stage_commit,
    write_source,
    rollback_controller,
    stage_controller,
    switch_controller,
)
from network import blocked, live_policy_dirs, policy_command, policy_project  # noqa: E402
from paths import (  # noqa: E402
    CREDENTIAL_DIRS,
    RESERVED,
    checked_workspace,
    config_dir,
    data_dir,
    identities,
    launch_gate,
    launch_lock,
    machine_lock,
    mount,
    mount_source_identity,
    mount_source_state,
    outside_credentials,
    outside_protected,
    overlaps,
    plain,
    protected_roots,
    recheck_mount_sources,
    refuse_legacy_containers,
    refuse_legacy_roots,
    running_containers,
    workspace,
)
from podman import (  # noqa: E402
    docker,
    engine_operation,
    harden_podman_machine_subids,
)
from session import HARNESSES, TOOLS  # noqa: E402

# Codex's bubblewrap sandbox mounts its own /dev/pts, which SELinux denies to ordinary
# containers (container_t). container_engine_t is SELinux's type for running a sandbox inside a
# container: SELinux stays enforcing. Podman ignores it on hosts without SELinux.
CODEX_LABEL = 'label=type:container_engine_t'


def backend():
    """Active container engine bound to this module's docker() helper."""
    return default_engine(runner=docker)


def engine_basic():
    backend().check_ready(check_ids=False)


def engine():
    wsl.readiness()
    backend().check_ready(check_ids=True)


def ensure_launch_engine():
    try:
        engine()
        return
    except (subprocess.SubprocessError, OSError):
        if platform.system() != 'Darwin':
            raise
    with machine_lock():
        try:
            engine()
            return
        except (subprocess.SubprocessError, OSError):
            active = backend()
            state = active.machine_state()
            if state and state[0] == 'starting':
                if active.wait_for_starting_machine(engine_basic):
                    harden_podman_machine_subids(state[1])
                    engine()
                    return
                state = active.machine_state()
                if state and state[0] == 'starting':
                    raise ValueError(
                        f'Podman machine {state[1]} is still starting; wait a moment or run: '
                        f'podman machine stop {state[1]} && podman machine start {state[1]}'
                    ) from None
            if state and state[0] == 'stopped':
                from jail_env import podman_start

                print('jail: starting the Podman machine', file=sys.stderr)
                podman_start(state[1])
                harden_podman_machine_subids(state[1])
                engine()
                return
            if state and state[0] == 'running':
                harden_podman_machine_subids(state[1])
                engine()
                return
            raise


# Resource profile for agent containers, the same for every project: no CPU limit, and all of the
# Podman VM's memory except a reserve that keeps the VM able to recover (stop containers, run podman)
# when a tool runs away with memory. Override any key in ~/.config/jail/resources.json on the host.
RESOURCES = {'reserve_gib': 1, 'pids': 4096, 'min_vm_cpus': 4, 'min_vm_gib': 8}
RESOURCES_FILE = '~/.config/jail/resources.json'
GIB = 1 << 30


def resources():
    profile = dict(RESOURCES)
    path = Path(RESOURCES_FILE).expanduser()
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f'{path} must be a regular file')
    if path.exists():
        data = json.loads(path.read_text())
        if (
            not isinstance(data, dict)
            or set(data) - set(RESOURCES)
            or any(isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0 for v in data.values())
        ):
            raise ValueError(f'{path} may only set non-negative numbers for: ' + ', '.join(RESOURCES))
        profile.update(data)
    profile.update(config.resources())  # ~/.config/jail/config.toml [host] resources win
    return profile


def vm():
    """CPUs and memory (bytes) of the Podman VM, or of the host on native Linux."""
    res = backend().resources()
    return res.cpus, res.mem_total


def limits():
    profile = resources()
    memory = vm()[1]
    # Never squeeze below half the VM, even with a large reserve on a small VM.
    return {'memory': max(memory - int(profile['reserve_gib'] * GIB), memory // 2), 'pids': int(profile['pids'])}


def limit_args():
    values = limits()
    return [f'--memory={values["memory"] // (1 << 20)}m', f'--pids-limit={values["pids"]}']


def check_vm():
    """macOS: name the exact resize command when the Podman machine is below the recommended size."""
    if platform.system() != 'Darwin' or os.environ.get('JAIL_PODMAN_CONNECTION'):
        return
    profile = resources()
    cpus, memory = vm()
    # A machine set to N GB reports a little less as MemTotal, so allow half a GiB of slack.
    if cpus >= profile['min_vm_cpus'] and memory >= (profile['min_vm_gib'] - 0.5) * GIB:
        return
    want_cpus = max(cpus, int(profile['min_vm_cpus']))
    want_mb = int(max(memory / GIB, profile['min_vm_gib']) * 1024)
    print(
        f'jail: the Podman machine has {cpus} CPUs and {memory / GIB:.1f} GiB; Jail recommends at least {profile["min_vm_cpus"]} CPUs and {profile["min_vm_gib"]} GB.\n'
        f'jail: resize it on the Mac (this stops running containers):\n  podman machine stop && podman machine set --cpus {want_cpus} --memory {want_mb} && podman machine start',
        file=sys.stderr,
    )


def project_target(project):
    # Open the project at its host path so tools, history and messages show the same paths as the host.
    text = str(project)
    return None if text == '/' or any(text == r or text.startswith(r + '/') for r in RESERVED) else text


NETWORKS = ('relay', 'open', 'none', 'unrestricted')
WIDER = ('none', 'relay', 'open', 'unrestricted')  # each reaches more than the one before
PROXY = 'http://agent-proxy:3128'


def network_mode(network):
    if network not in NETWORKS:
        raise ValueError('Select relay, open, none or unrestricted networking')
    return network


def plan(
    tool,
    project,
    profile='default',
    image='localhost/jail:env',
    inputs=(),
    settings=None,
    provider_env=None,
    ca=None,
    arguments=(),
    network='relay',
    session='jail-session',
    *,
    source_state=None,
    managed_settings=None,
):
    checked_project = workspace(project)
    if source_state is not None and checked_project != project:
        raise ValueError(f'Project {project} changed after Jail checked it')
    project = checked_project
    network = network_mode(network)
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}', profile):
        raise ValueError('Invalid profile name')
    # Home (login, settings, history) is per tool and profile, so one sign-in covers every project;
    # scratch stays per project.
    home = hashlib.sha256((tool + '\0' + profile).encode()).hexdigest()[:20]
    key = hashlib.sha256((str(project) + '\0' + tool + '\0' + profile).encode()).hexdigest()[:20]
    mounts = [
        {'type': 'bind', 'source': str(project), 'target': '/workspace', 'read_only': False},
        {'type': 'bind', 'source': str(project), 'target': '/project', 'read_only': False},
    ]
    opened = project_target(project)
    if opened:
        mounts.append({'type': 'bind', 'source': str(project), 'target': opened, 'read_only': False})
    for i, p in enumerate(inputs):
        p = plain(p)
        try:
            identity = mount_source_identity('Input', p)
        except FileNotFoundError as exc:
            raise ValueError('Input must be a regular file or directory') from exc
        if identity is not None:
            if workspace(p) != p:
                raise ValueError(f'Input {p} changed after Jail checked it')
        else:
            outside_protected(p, 'Input')
            outside_credentials(p, 'Input')
        if source_state is not None:
            source_state.setdefault(p, identity)
        mounts.append({'type': 'bind', 'source': str(p), 'target': f'/inputs/{i}', 'read_only': True})
    if settings:
        # Only the two files session.py seeds a profile from, never the folder: a settings folder such as ~/.claude
        # also holds sign-ins.
        folder = plain(settings)
        wsl.native(folder, 'Settings folder')
        outside_protected(folder, 'Settings folder')
        outside_credentials(folder, 'Settings folder')
        if not folder.is_dir():
            raise ValueError('Explicit configuration input missing')
        seeds = [name for name in SEED_FILES if (folder / name).is_file() and not (folder / name).is_symlink()]
        if not seeds:
            raise ValueError(f'{folder} has no {" or ".join(SEED_FILES)} to seed the profile from')
        for name in seeds:
            wsl.native(folder / name, 'Configuration input')
            mounts.append(
                {
                    'type': 'bind',
                    'source': str(folder / name),
                    'target': f'/run/selected-profile/{name}',
                    'read_only': True,
                }
            )
    for p, target in ((provider_env, '/run/provider-env.json'), (ca, '/run/operator-ca.pem')):
        if p:
            p = plain(p)
            wsl.native(p, 'Configuration input')
            outside_protected(p, 'Configuration input')
            outside_credentials(p, 'Configuration input')
            if not p.is_file():
                raise ValueError(f'Explicit configuration input missing: {p} is not a file')
            mounts.append({'type': 'bind', 'source': str(p), 'target': target, 'read_only': True})
    if managed_settings:
        p = plain(managed_settings)
        where = f'Managed settings {p}'
        outside_protected(p, where)
        outside_credentials(p, where)
        if not p.is_file() or p.is_symlink():
            raise ValueError(f'{where} must be a regular file')
        config.refuse_writable_managed_settings(p, project, where)
        if source_state is None:  # A real launch reads the policy under the launch lock.
            from jail_env import read_provider_input

            config.check_managed_settings(read_provider_input(p, where), where)
        mounts.append({'type': 'bind', 'source': str(p), 'target': config.MANAGED_SETTINGS, 'read_only': True})
    env = {k: os.environ[k] for k in ('TERM', 'COLORTERM', 'TERM_PROGRAM', 'TERM_PROGRAM_VERSION') if os.environ.get(k)}
    env.update(
        TERM=env.get('TERM', 'xterm-256color'), CLAUDE_CODE_DISABLE_MOUSE='1', CLAUDE_CODE_DISABLE_ALTERNATE_SCREEN='1'
    )
    env.update(JAIL='1', JAIL_PROJECT=str(project), JAIL_PROFILE=profile, JAIL_NETWORK=network)
    service = {
        'image': image,
        'command': [tool, *arguments],
        'volumes': mounts,
        'environment': env,
        'working_dir': opened or '/workspace',
        'tty': sys.stdin.isatty(),
        'labels': {'jail.project': str(project), 'jail.tool': tool, 'jail.profile': profile},
    }
    doc = {
        'services': {'agent': service},
        'volumes': {
            'home': {'name': 'jail-' + home + '-home', 'external': True},
            'scratch': {'name': 'jail-' + key + '-scratch', 'external': True},
        },
    }
    if network == 'none':
        service['network_mode'] = 'none'
    if network in ('relay', 'open'):
        # Same egress as the shared project container: an internal network with no route out, and the
        # relay as its only exit. The relay's address is filled in at launch.
        env.update(
            HTTPS_PROXY=PROXY, HTTP_PROXY=PROXY, https_proxy=PROXY, http_proxy=PROXY, NO_PROXY='localhost,127.0.0.1'
        )
        if network == 'open':
            env['NODE_USE_ENV_PROXY'] = '1'  # without it, Node's own fetch never asks the relay
        service['networks'] = {'jail': {'ipv4_address': '<agent address, set at launch>'}}
        service['extra_hosts'] = ['agent-proxy:<relay address, set at launch>']
        doc['networks'] = {'jail': {'name': session + '-net', 'external': True}}
    # Every tool: session.py runs the Codex sandbox check on every way in, as the shared container does.
    service['security_opt'] = ['seccomp=' + str(ROOT / 'containers/codex-seccomp.json'), CODEX_LABEL]
    return doc


def mounted_as(target):
    """What a --temp mount is, by where it goes, for messages."""
    if target.startswith('/inputs/'):
        return 'Input'
    return 'Configuration input' if target.startswith('/run/') or target == config.MANAGED_SETTINGS else 'Project'


SEED_FILES = ('settings.json', 'config.toml')  # what session.init_profile reads from --settings-dir


SESSION_ENTRY = '["/opt/venv/bin/python", "-I", "/opt/agent-environment/session.py"]'


TEMP_USER = ('--user=1001:1001', '--userns=keep-id:uid=1001,gid=1001')  # the image's agent is the engine's user


def run_args(doc, name, extra_env=()):
    """The `podman run` arguments for a --temp container, from its launch plan: the same hardening as before
    (read-only root, no capabilities, no privilege gain, Jail's user namespace) on the shared image, whose
    startup is session.py (the image's default entrypoint starts the shared container's sshd instead)."""
    service = doc['services']['agent']
    words = ['run', '--rm', '--name', name, '-i', *(['-t'] if service.get('tty') else [])]
    # --http-proxy=false: this goes to podman directly (not through podman.docker), so it says so itself.
    words += [
        '--http-proxy=false',
        '--read-only',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges',
        *TEMP_USER,
        '--tmpfs=/tmp:rw,nosuid,nodev,size=512m',
    ]
    for option in service.get('security_opt', []):
        words.append('--security-opt=' + option)
    for key, value in service['labels'].items():
        words += ['--label', f'{key}={value}']
    words += ['--label', 'jail.temp=1']
    if service.get('mem_limit'):
        words.append(f'--memory={service["mem_limit"]}')
    if service.get('pids_limit'):
        words.append(f'--pids-limit={service["pids_limit"]}')
    if service.get('network_mode') == 'none':
        words.append('--network=none')
    elif service.get('networks'):
        words.append('--network=' + doc['networks']['jail']['name'])
        words += ['--ip', service['networks']['jail']['ipv4_address']]  # the one address its relay serves
        words += [w for host in service.get('extra_hosts', []) for w in ('--add-host', host)]
    else:
        words.append('--network=bridge')  # unrestricted, as asked for and warned about
    words += [
        '-v',
        doc['volumes']['home']['name'] + ':/home/agent',
        '-v',
        doc['volumes']['scratch']['name'] + ':/scratch',
    ]
    for m in service['volumes']:
        words += mount(m['source'], m['target'], m['read_only'], resolve_source=False)
    for target, path in service.get('managed_files', {}).items():
        words += mount(path, target, True)
    for key, value in [*service['environment'].items(), *extra_env]:
        words += ['-e', f'{key}={value}']
    words += ['--workdir', service['working_dir'], '--entrypoint', SESSION_ENTRY, service['image'], *service['command']]
    return words


def start_relay(session, project, profile=None, mode='relay', strict=False):
    """The one-off container's egress: an internal network and the relay, in this mode, both labelled for this
    session. The relay reaches out through the session's own egress network, not Podman's shared default one,
    and serves only the agent's address on the internal network. Returns (the relay's
    address, the agent's)."""
    import policy as relay_policy

    state = data_dir() / 'sessions' / session
    state.mkdir(parents=True, mode=0o700)
    relay_policy.publish(state, project, profile=profile, mode=mode, strict=strict)
    relay_policy.require_strict(state, strict)
    log = relay_policy.make_log_dir(project) if mode == 'open' else None
    relay_policy.note_engine(state, backend())
    label = f'jail.session={session}'
    net = session + '-net'
    relay = session + '-relay'
    backend().create_network(net, internal=True, disable_dns=True, labels={'jail.session': session})
    client = backend().network_client_ip(net)
    backend().create_network(session + '-out', disable_dns=True, labels={'jail.session': session})
    backend().run(
        'run',
        '-d',
        '--name',
        relay,
        '--network=' + session + '-out',
        '--read-only',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges',
        '--pids-limit=256',
        '--memory=256m',
        '--label',
        label,
        # The engine's user, through the agent's own ID mapping: another one would make Podman copy the image.
        *TEMP_USER,
        *mount(state, '/run/relay-policy', True),
        *(mount(log, '/run/relay-log') if log else []),
        '--entrypoint=/opt/venv/bin/python',
        image_for('env', ROOT),
        '-I',
        '/opt/agent-environment/relay.py',
        *(['--log', f'/run/relay-log/{session}.jsonl'] if log else []),
        '--client',
        client,
    )
    backend().connect_network(net, relay)
    info = json.loads(backend().run('inspect', relay).stdout)[0]
    return info['NetworkSettings']['Networks'][net]['IPAddress'], client


def github_command(args):
    import github_broker

    if args.github_action == 'configure':
        path = github_broker.configure(args.app_id, args.installation_id, args.key, args.app)
        print(
            f'jail: stored the GitHub App key at {path} (host only). Next: jail github bind --repo owner/name',
            file=sys.stderr,
        )
        return 0
    project = plain(args.project) if args.github_action in ('off', 'retire-engine') else policy_project(args.project)
    if args.github_action == 'retire-engine':
        import jail_env

        jail_env.forget_retired_broker_engine(project, jail_env.DEFAULT_STATE)
        print(f'jail: removed staged broker state for the retired Podman engine of {project}', file=sys.stderr)
        return 0
    if args.github_action == 'seed-settings':
        import jail_env

        files = cli.seed_files(args.settings_dir)
        with jail_env.project_lock(project):
            profile = config.profile_for(project, args.profile)[0] or cli.project_profile(project)
            binding = github_broker.check_app(project, config.github_app(profile))
            if not binding:
                raise ValueError('Bind the project to a GitHub App before seeding its broker home')
            tag = jail_env.names(project)[0]
            home = Path(jail_env.expected_home(jail_env.DEFAULT_STATE, tag, profile, binding)['home'])
            home.mkdir(mode=0o700, parents=True, exist_ok=True)
            written = cli.seed(home, files)
        for target in files:
            status = 'seeded' if target in written else 'already exists, kept'
            print(f'jail: {target}: {status}', file=sys.stderr)
        return 0
    if args.github_action == 'bind':
        app = args.app or config.github_app(cli.project_profile(project))
        binding = github_broker.bind(project, args.repo, args.permission, args.assignee, app=app)
        perms = ', '.join(f'{k}={v}' for k, v in sorted(binding['permissions'].items()))
        print(
            f'jail: {project} now gets GitHub tokens for {", ".join(binding["repositories"])} ({perms}).',
            file=sys.stderr,
        )
        print(
            'jail: restart the project container to use them: jail stop, then jail claude or jail codex',
            file=sys.stderr,
        )
        return 0
    if args.github_action == 'off':
        github_broker.off(project)
        print(
            'jail: token broker off for this project; restart the project container (jail stop) to remove it',
            file=sys.stderr,
        )
        return 0
    binding = github_broker.binding_for(project)
    print(
        json.dumps(
            {
                'project': str(project),
                'mode': 'broker' if binding else 'login',
                **({k: binding[k] for k in ('repositories', 'permissions', 'assignee')} if binding else {}),
            },
            indent=2,
        )
    )
    return 0


@engine_operation()
def forget_session(session):
    """Remove the session's policy folder once the engine it ran on confirms its containers are gone (exit code 1;
    anything else is no answer). Until then the folder is how jail rollback finds them."""
    import policy

    folder = data_dir() / 'sessions' / session
    recorded = policy.relay_engines(folder)
    if recorded:
        here = policy.pin_engine(backend())[0]
        # An engine nobody can identify is the recorded one only for the run itself, whose environment names it.
        # Any other command has refused this record by now.
        named = any(map(os.environ.get, ('JAIL_PODMAN_CONNECTION', 'CONTAINER_HOST', 'CONTAINER_CONNECTION')))
        if set(recorded) != {here} or not (here or named):
            raise ValueError(
                f'{session} ran on another Podman connection, or on one Jail cannot identify, so the record in {folder} '
                'stays. Once nothing of it runs any more, remove that folder'
            )
    left = [
        name
        for kind, name in (
            ('container', session),
            ('container', session + '-relay'),
            ('network', session + '-net'),
            ('network', session + '-out'),
        )
        if backend().run(kind, 'exists', name, check=False).returncode != 1
    ]
    if left:
        raise ValueError(f'{", ".join(left)} may still exist, so the record in {folder} stays')
    # Before the policy goes, which is how a rollback finds a folder whose record the next start can't read.
    (folder / policy.FORM_NAME).unlink(missing_ok=True)
    shutil.rmtree(folder, ignore_errors=True)


@engine_operation()
def stop_relay(session):
    # Only what this session created: its relay container, network and policy file, each attempted on its own.
    for step in (
        lambda: backend().remove_container(session + '-relay', force=True, check=False),
        lambda: backend().remove_network(session + '-net', check=False),
        lambda: backend().remove_network(session + '-out', check=False),
        lambda: forget_session(session),
    ):
        try:
            step()
        except Exception as exc:  # noqa: BLE001 - reported; the other steps still run
            print(f'jail: cleanup step failed: {exc}', file=sys.stderr)


def running():
    """Running temporary Jail containers, newest first."""
    rows = json.loads(backend().run('ps', '--filter', 'label=jail.project', '--format', 'json').stdout or '[]')
    found = [
        {
            'id': r['Id'],
            'name': (r.get('Names') or [r['Id'][:12]])[0],
            'tool': r.get('Labels', {}).get('jail.tool', ''),
            'project': r.get('Labels', {}).get('jail.project', ''),
            'profile': r.get('Labels', {}).get('jail.profile', ''),
            'started': r.get('StartedAt', 0),
        }
        for r in rows
    ]
    return sorted(found, key=lambda c: c['started'], reverse=True)


def profile_env(profile):
    """The profile's privacy and ChatGPT pin from config.toml, for session.py to apply inside a --temp container."""
    settings = config.profile_settings(profile)
    return [('JAIL_PRIVACY', settings['privacy'] or ''), ('JAIL_CHATGPT_WORKSPACE', settings['workspace'] or '')]


def project_containers():
    """Running shared project containers (jail claude/codex/shell); only the main one carries the version label."""
    rows = json.loads(backend().run('ps', '--filter', 'label=io.jail.env-version', '--format', 'json').stdout or '[]')
    found = []
    for r in rows:
        info = json.loads(backend().run('inspect', r['Id']).stdout or '[{}]')[0]
        env = dict(e.split('=', 1) for e in (info.get('Config') or {}).get('Env') or [] if '=' in e)
        found.append(
            {
                'id': r['Id'],
                'name': (r.get('Names') or [r['Id'][:12]])[0],
                'tool': 'project',
                'project': env.get('JAIL_PROJECT', ''),
                'started': r.get('StartedAt', 0),
            }
        )
    return found


def ps():
    containers = project_containers() + running()
    if not containers:
        print('No Jail containers are running.')
        return 0
    for c in containers:
        print(f'{c["tool"]:<7} {c["project"]}  ({c["name"]})')
    return 0


def build_image(image, target='env', root=None):
    root = root or ROOT
    return (
        backend()
        .run('build', '--target', target, '-f', root / 'containers/Containerfile', '-t', image, root, capture=False)
        .returncode
    )


@engine_operation()
def build_variant(target, image=None):
    """Build an official variant other than the bundled image. Its tag moves only once the new image passes the
    checks a setup makes."""
    import images

    store = images.image_store()  # before the build, so one that could not be recorded never starts
    image = image or f'localhost/jail:{target}'
    attempt = f'localhost/jail-build:{target}-{uuid.uuid4().hex[:12]}'
    try:
        if build_image(attempt, target):
            raise ValueError('Image build failed')
        built = image_id(attempt)
        problems = validate.image(built, target, ROOT)
        if problems:
            raise ValueError(f'the {target} image failed its checks:\n  ' + '\n  '.join(problems))
        images.record_build(built, target, store)
        backend().tag_image(built, image)
    finally:
        if image_id(attempt):
            untag(attempt)
    print(f'jail: built {image}', file=sys.stderr)
    return 0


def ensure_image(image):
    if backend().image_exists(image):
        return
    if image != IMAGES['env']:
        variant = official_target(image)
        remedy = f'jail build --target {variant}' if variant not in (None, 'env') else 'jail setup'
        raise ValueError(f'Image {image} not found; run {remedy}')
    with launch_lock():
        refuse_legacy_roots()
        refuse_legacy_containers(running_containers(backend()))
    print('jail: building the Jail image (first run only)', file=sys.stderr)
    if build_image(image):
        raise ValueError('Image build failed; rerun jail setup to see the full output')


def link_command(quiet=False):
    # Put `jail` on PATH via ~/.local/bin, pointing at the installed controller. A link that points into a Jail
    # checkout is replaced; anything else is left alone.
    bindir = Path.home() / '.local/bin'
    bindir.mkdir(parents=True, exist_ok=True)
    gone = bindir / 'jail-env'  # an earlier version's second command, now part of jail
    if gone.is_symlink() and Path(os.readlink(gone)) == controller_dir() / 'current' / 'bin' / 'jail-env':
        gone.unlink()
    link = bindir / 'jail'
    source = controller_dir() / 'current' / 'bin' / 'jail'
    if link.is_symlink() and Path(os.readlink(link)) == source:
        return bindir
    ours = link.is_symlink() and (link.resolve().parent.parent / 'containers/launcher.py').is_file()
    if (link.exists() or link.is_symlink()) and not ours:
        if not quiet:
            print(f'jail: left existing {link} unchanged', file=sys.stderr)
        return bindir
    temp = bindir / f'.jail-{uuid.uuid4().hex}'
    temp.symlink_to(source)
    temp.replace(link)
    return bindir


PATH_LINE = 'export PATH="$HOME/.local/bin:$PATH"'


def ensure_path(bindir):
    # Add ~/.local/bin to the login shell's startup file once; current shells need a reload.
    if str(bindir) in os.environ.get('PATH', '').split(os.pathsep):
        return
    rc = Path.home() / ('.zshrc' if os.environ.get('SHELL', '').endswith('zsh') else '.bashrc')
    text = rc.read_text() if rc.exists() else ''
    if PATH_LINE not in text.splitlines():
        with rc.open('a') as stream:
            stream.write(('' if not text or text.endswith('\n') else '\n') + '# Added by Jail\n' + PATH_LINE + '\n')
        print(f'jail: added ~/.local/bin to PATH in {rc}', file=sys.stderr)
    print(f'jail: open a new terminal, or run: source {rc}', file=sys.stderr)


def link(args=None):
    if not (controller_dir() / 'current').is_symlink():
        raise ValueError('Jail is not installed yet; run: jail setup')
    ensure_path(link_command())
    print('jail: jail is on PATH', file=sys.stderr)
    return 0


def podman_machine():
    """macOS: create and start the Podman machine when needed, so a new Mac needs only jail setup."""
    if platform.system() != 'Darwin' or any(
        os.environ.get(key) for key in ('JAIL_PODMAN_CONNECTION', 'CONTAINER_HOST', 'CONTAINER_CONNECTION')
    ):
        return
    try:
        engine_basic()
        return
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        podman = hosttools.find('podman')
    except FileNotFoundError:
        raise ValueError('Podman is not installed. Install it with: brew install podman') from None
    with machine_lock():
        try:
            engine_basic()
            return
        except (OSError, subprocess.SubprocessError):
            pass
        machines = json.loads(
            subprocess.run(
                [podman, 'machine', 'list', '--format', 'json'], capture_output=True, text=True, check=True
            ).stdout
            or '[]'
        )
        if not machines:
            # The same size jail setup recommends (the resource profile's minimum), so check_vm stays quiet.
            profile = resources()
            cpus, gib = int(profile['min_vm_cpus']), int(profile['min_vm_gib'])
            print(
                f'jail: creating the Podman machine (one time: {cpus} CPUs, {gib} GB memory, 100 GB disk)',
                file=sys.stderr,
            )
            subprocess.run(
                [podman, 'machine', 'init', '--cpus', str(cpus), '--memory', str(gib * 1024), '--disk-size', '100'],
                check=True,
            )
        else:
            state = backend().machine_state()
            if state and state[0] == 'starting':
                if backend().wait_for_starting_machine(engine_basic):
                    return
                state = backend().machine_state()
                if state and state[0] == 'starting':
                    raise ValueError(
                        f'Podman machine {state[1]} is still starting; wait a moment or run: '
                        f'podman machine stop {state[1]} && podman machine start {state[1]}'
                    )
            if state and state[0] == 'running':
                return
        print('jail: starting the Podman machine', file=sys.stderr)
        # In a session of its own, as jail_env.podman_start explains: the VM must outlive this command's process group.
        subprocess.run([podman, 'machine', 'start'], stdin=subprocess.DEVNULL, check=False, start_new_session=True)


def setup(args):
    try:
        return staged_setup(args)
    except KeyboardInterrupt:
        status_message(
            'jail: run the same installer or setup command again to finish. '
            'If jail update was interrupted, run jail setup to finish the active installation, then retry jail update.'
        )
        raise


def staged_setup(args):
    """A staged install: stage the snapshot, build its images under their own tags, validate both, and only
    then switch the controller and the image tags together. Anything failing leaves the installed Jail as it
    was. The previous snapshot and its images are kept for jail rollback."""
    bootstrap_bin_on_path = os.environ.pop('JAIL_BOOTSTRAP_BIN_ON_PATH', '') == '1'
    source = getattr(args, 'source', None) or (None if installed(ROOT) else ROOT)
    pin = getattr(args, 'from_commit', None)
    if pin is not None:
        if source is None:
            raise ValueError('--from-commit needs a checkout; specify it with --from')
        if not re.fullmatch(r'[0-9a-f]{40}', pin):
            raise ValueError('--from-commit needs a full 40-character commit ID')
    if source:
        wsl.native(source, 'Jail checkout')
    podman_machine()
    harden_podman_machine_subids()
    with install_lock(), engine_operation():
        engine()
        check_vm()
        print('jail: Podman OK', file=sys.stderr)
        first = current_name() is None
        commit = getattr(args, 'commit', None)  # jail update: one exact commit from Jail's mirror
        # What jail update showed was relative to this version and source; another setup, update or rollback may
        # have changed either while it asked, or while it waited for this lock.
        expected = getattr(args, 'expected', None)
        if expected and (current_name(), recorded_source(current_name())) != expected:
            raise ValueError(
                'the installed Jail changed while this update waited; nothing was changed. Run jail update again'
            )
        if commit:
            name, root, created = stage_commit(commit)
        elif source:
            opts = {'expected_commit': pin} if pin is not None else {}
            name, root, created, record = stage_controller(source, getattr(args, 'allow_dirty', False), **opts)
        if (commit or source) and (root / 'bin/jail-env').exists():
            # A version from before this one reads only image records naming 'local' too, which this setup no
            # longer writes: installed, it couldn't start. Going back to one you had is jail rollback.
            if created:
                discard_stage(root)
            raise ValueError(
                f"{commit or source} is an older Jail, which this setup can't install; to go back to a version "
                'you had installed, use jail rollback'
            )
        if not (commit or source):  # rebuild the images of the installed snapshot this runs from
            name, root, created = ROOT.name, ROOT, False
        # A reinstall of a kept version replaces these only once it passes. A record with no snapshot (an interrupted
        # removal left it) says nothing about which tags still exist.
        prior = current_name()

        def switched():
            return prior != name and current_name() == name

        try:
            attempt = attempt_tags(name)
            add_made_tags(attempt.values())
            if created:
                drop_records(name)
            # Built from the staged snapshot, never from a checkout an agent may have edited. One image serves
            # the shared container, --temp runs and the relays.
            if build_image(attempt['env'], root=root):
                raise ValueError('Image build failed')
            print('jail: checking the new version before switching to it', file=sys.stderr)
            problems = validate.candidate(root, attempt)
            if problems:
                raise ValueError('the new version failed its checks:\n  ' + '\n  '.join(problems))
            env_id = backend().run('image', 'inspect', '--format', '{{.Id}}', attempt['env']).stdout.strip()
            ids = {'env': env_id}
            tags = snapshot_tags(name, ids)
            add_made_tags(tags.values())
            for kind, tag in tags.items():
                backend().tag_image(ids[kind], tag)
            replaced = set() if created else legacy_tags(name)
            import images
            import jail_env
            import network
            from profiles import runtime_layout_for, runtime_links_to_restore

            def check_target():
                jail_env.refuse_broker_rollback(root)
                images.refuse_rollback(root, jail_env.DEFAULT_STATE)
                readable_config(name, 'jail setup', root=root)
                readable_rules(name, 'jail setup', root=root)

            if network.rollback_folders() and not keeps_policies(root):

                def before_policy_cleanup():
                    check_target()
                    runtime_links_to_restore(jail_env.DEFAULT_STATE, root)

                before_policy_cleanup()
                network.stop_for_rollback(stop_relay, before_policy_cleanup, stopped_only=True)
            with launch_lock():
                check_target()
                if network.rollback_folders() and not keeps_policies(root):
                    raise ValueError('a project started meanwhile; run jail setup again')
                with (
                    runtime_layout_for(jail_env.DEFAULT_STATE, root, switched),
                    activation_records(name, root, created, switched),
                ):
                    if created:
                        promote_snapshot(name, root)
                    if commit:
                        write_source(name, {**args.record, 'commit': commit, 'snapshot': name})
                    elif source:
                        record_source(name, record)
                    record_images(name, ids)  # for a rebuild of the current snapshot this is the commit point
                    switch_controller(name)
        except BaseException:
            if created:
                discard_stage(root)
            if switched():
                status_message(f'jail: {name} is active. Setup stopped during finalization.')
            else:
                status_message('jail: setup did not complete')
            raise
        finally:
            tidy('removing unneeded image tags', remove_unneeded_tags)
        tidy('reporting replaced image tags', lambda: report_legacy(replaced - legacy_tags(name)))
        tidy('removing older versions', remove_older_versions)
        tidy('removing interrupted installs', remove_leftover_stages)
        tidy('keeping the installed images', keep_installed_images)
        tidy('removing unneeded image tags', remove_unneeded_tags)
        tidy('tagging the new image', lambda: add_live_tags(ids))
        tidy('removing credentials from saved update sources', redact_sources)
    tidy('updating saved desktop entries', refresh_entries)
    bindir = link_command()
    status_message(f'jail: installed {name}' + (f' from {source}' if source else ''))
    if not bootstrap_bin_on_path:
        ensure_path(bindir)
    if first and not commit and not getattr(args, 'no_prompt', False):  # jail update never asks
        cli.first_profile()
    status_message(
        'jail: ready. In any project folder run: jail claude -i   (or: jail codex -i, jail shell). Add --apps for Claude Desktop and the ChatGPT app.'
    )
    return 0


def refresh_entries():
    """Run by the version just installed, which knows its own entry format."""
    script = controller_dir() / 'current/containers/jail_env.py'
    subprocess.run([sys.executable, '-E', '-s', str(script), 'refresh-entries'], stdout=sys.stderr, check=True)


def untag(tag):
    """Remove exactly one name. (`podman untag IMAGE` with no name would remove every name the image has.)"""
    return backend().untag_image(tag)


def status_message(message):
    with contextlib.suppress(OSError, ValueError):
        print(message, file=sys.stderr, flush=True)


def tidy(what, step):
    """Run a step the install itself doesn't depend on: report a failure, and leave the rest to a later setup."""
    try:
        step()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        status_message(f'jail: {what} failed ({exc}); a later jail setup tries again')


def image_id(name):
    """The ID of the image a name points to; '' when there is none."""
    return backend().image_id(name) or ''


def report_legacy(tags):
    """Name the tags an earlier version made and Jail leaves, with the command that removes them."""
    left = [tag for tag in sorted(tags) if image_id(tag)]
    if left:
        connection = os.environ.get('JAIL_PODMAN_CONNECTION')
        podman = f'podman --connection {shlex.quote(connection)}' if connection else 'podman'
        print(
            'jail: an earlier version made these image tags, which another Jail install may share, so they stay. '
            'If no other install uses this Podman, remove them with:',
            *(f'  {podman} untag {tag} {tag}' for tag in left),
            sep='\n',
            file=sys.stderr,
        )


def remove_older_versions():
    legacy = []
    try:
        for tag in remove_older_snapshots():
            legacy.append(tag)
    finally:
        report_legacy(legacy)


def keep_installed_images():
    """Give every installed snapshot's image this install's own tag, where an earlier version made another."""
    for folder in snapshots():
        try:
            ids = recorded_images(folder.name) or {}
        except (OSError, ValueError):
            continue
        for kind, tag in snapshot_tags(folder.name, ids).items():
            if not image_id(tag) and backend().run('image', 'exists', ids[kind], check=False).returncode == 0:
                add_made_tags([tag])
                backend().tag_image(ids[kind], tag)


def remove_unneeded_tags():
    gone, left = set(), unneeded_tags()
    try:
        for tag in left:
            found = image_id(tag)
            moved = found and not is_attempt(tag) and found[:12] != tag.rpartition('-')[2]
            # A tag moved to another image isn't Jail's to remove. 1: no such tag.
            if moved or untag(tag) or backend().run('image', 'exists', tag, check=False).returncode == 1:
                gone.add(tag)
    finally:
        set_made_tags(set(made_tags().get(engine_key(), ())) - gone)
    if gone != set(left):
        raise ValueError(f'Podman kept {", ".join(sorted(set(left) - gone))}')


def add_live_tags(ids):
    """Create jail:env when it doesn't exist yet (a first install). An existing one is left pointing where it
    is: Jail releases from before image records run whatever it names, so it's moved only by a rollback to
    such a release. The installed runtime itself uses recorded IDs. (jail:local is no longer built.)"""
    if not backend().image_exists(IMAGES['env']):
        backend().tag_image(ids['env'], IMAGES['env'])


def update(args):
    """Fetch the upstream Jail was installed from into Jail's own mirror, show what changes, then install that
    exact commit through the staged install. The checkout itself is never touched or run: it may sit inside a
    project an agent can write. Rewritten upstream history is refused with the reason."""
    installed = current_name()
    source = recorded_source(installed) if installed else None
    if not source:
        raise ValueError('Jail does not know where to update from; run jail setup --from <your Jail checkout> once')
    if not source['commit']:
        raise ValueError(
            f'Jail does not know which commit of {source["path"]} is installed; run jail setup --from it again'
        )
    if source.get('unsupported_upstream'):
        raise ValueError(GIT_UPSTREAM_REMEDY)
    if source.get('branch') == 'HEAD' and not source.get('url'):
        raise ValueError(f'pinned to {source["commit"][:12]}; install a different tag to update')
    if not source.get('url') or not source.get('upstream_branch'):
        raise ValueError(
            f'{source["path"]} had no upstream branch Jail can follow when it was installed (a web URL with a query '
            'or fragment does not count); set one (git branch -u), then run jail setup --from it again'
        )
    branch = source['upstream_branch']
    if mirror_git('check-ref-format', '--branch', branch, status=True):
        raise ValueError(f'{branch!r} is not a branch name')
    print(f'jail: fetching {branch} from {source["url"]}', file=sys.stderr)
    mirror_git(
        'fetch',
        '--quiet',
        '--no-tags',
        '--no-recurse-submodules',
        '--',
        source['url'],
        f'+refs/heads/{branch}:refs/jail/{branch}',
        fetch_source=source['url'],
    )
    new = mirror_git('rev-parse', f'refs/jail/{branch}^{{commit}}')
    if installed == new[:12]:
        print(f'jail: up to date ({installed})', file=sys.stderr)
        return 0
    old = source['commit']
    # Also false when the installed commit isn't upstream at all.
    contained = mirror_git('merge-base', '--is-ancestor', old, new, status=True) == 0
    if not contained:
        raise ValueError(
            f'{branch} upstream no longer contains the installed commit {old[:12]} (history was rewritten); '
            'install a version you have checked with jail setup --from <checkout>'
        )
    changes = mirror_git('log', '--oneline', '--no-decorate', f'{old}..{new}')
    stat = mirror_git('diff', '--stat', '--no-ext-diff', '--no-textconv', old, new).splitlines()
    print(f'jail: updating {installed} to {new[:12]}:', file=sys.stderr)
    print(changes or f'(no new commits; the installed {installed} was not a clean install of {old[:12]})')
    print(stat[-1] if stat else '(no file changes)')
    if not getattr(args, 'yes', False):
        if not sys.stdin.isatty():
            raise ValueError('run jail update --yes to update without a terminal')
        if input(f'Install {new[:12]}? [y/N] ').strip().lower() not in ('y', 'yes'):
            print('jail: nothing changed', file=sys.stderr)
            return 1
    code = setup(
        argparse.Namespace(source=None, commit=new, record=source, allow_dirty=False, expected=(installed, source))
    )
    print(
        f'jail: your checkout at {source["path"]} was not changed; run git pull there when it suits you',
        file=sys.stderr,
    )
    return code


def readable_config(name, again='jail rollback', *, root=None):
    """Refuse a switch to a version that can't read today's ~/.config/jail/config.toml (a setting it
    doesn't know yet makes every command fail there), checked with that version's own parser."""
    if not config.path().is_file():
        return
    containers = (root or controller_dir() / name) / 'containers'
    if not (containers / 'config.py').is_file():
        return  # from before config.toml: it ignores the file
    check = 'import sys; sys.path.insert(0, sys.argv[1]); import config; config.load()'
    # -I: isolated, so nothing is imported from the current folder, which may be a project an agent can write.
    result = subprocess.run(
        [sys.executable, '-I', '-c', check, str(containers)], capture_output=True, text=True, timeout=60
    )
    if result.returncode:
        reason = (result.stderr.strip().splitlines() or ['unknown error'])[-1]
        raise ValueError(
            f'{name} can\'t read {config.path()} ({reason}); nothing was changed. Remove what it doesn\'t know '
            f'(keep a copy to put back after you update again), then run {again} again'
            + (
                '. Stop the projects that use that setting first (jail stop): without it their next start, also by a '
                'desktop app, may reach other hosts'
                if 'network_' in reason
                else ''
            )
        )


def readable_rules(name, again='jail rollback', *, root=None):
    """Refuse a rollback to a version that can't read a project's saved suffix rules: its every start there would
    fail, and a deny it can't read must not be dropped for it."""
    import policy

    rules = policy.suffix_rules()
    if not rules:
        return
    check = 'import sys; sys.path.insert(0, sys.argv[1]); import policy; policy.covers'
    containers = (root or controller_dir() / name) / 'containers'
    result = subprocess.run([sys.executable, '-I', '-c', check, str(containers)], capture_output=True, timeout=60)
    if result.returncode:
        raise ValueError(
            f"{name} can't read these saved subdomain rules; nothing was changed. Each command drops that rule alone; "
            f'dropping a deny lets through what something else allows there. Run those you accept, then {again}:\n'
            + '\n'.join(
                f'  jail net drop {shlex.quote(rule)} --project {shlex.quote(project)}   # {what}'
                for project, rule, what in dict.fromkeys((project, rule, what) for project, rule, _, what in rules)
            )
        )


def policy_form(name):
    """That version's policy.POLICY_FORM, or 0 for one that doesn't say."""
    check = 'import sys; sys.path.insert(0, sys.argv[1]); import policy; print(policy.POLICY_FORM)'
    containers = controller_dir() / name / 'containers'
    try:
        result = subprocess.run([sys.executable, '-I', '-c', check, str(containers)], capture_output=True, timeout=60)
        return max(int(result.stdout), 0) if result.returncode == 0 else 0
    except (subprocess.TimeoutExpired, ValueError):
        return 0


def keeps_policies(name):
    """Whether that version refreshes the relays there are now without losing a rule or their mode: its form has to
    reach the one recorded with each relay, whichever checkout started it, and that of the installed version."""
    import network
    import policy

    installed = current_name()
    newest = policy_form(installed) if installed else policy.POLICY_FORM
    try:
        recorded = [policy.recorded_form(folder) for folder in network.rollback_folders()]
    except (OSError, ValueError):
        return False
    # An installed version that doesn't say may be newer than any number known here.
    return bool(newest) and policy_form(name) >= max(policy.POLICY_FORM, newest, *recorded)


@engine_operation()
def rollback(args=None):
    """Switch back to the previous snapshot and the images recorded with it, in one step: the installed
    runtime takes its images from the current snapshot's record. For a version that can't keep the relays' policies,
    containers whose policy isn't the oldest form are stopped first, under their project locks, which come before the launch lock."""
    import images
    import jail_env
    import network

    def checked_images(name):
        jail_env.refuse_broker_rollback(controller_dir() / name)
        images.refuse_rollback(controller_dir() / name, jail_env.DEFAULT_STATE)
        readable_config(name)
        readable_rules(name)
        ids = recorded_images(name)
        if not ids:
            raise ValueError(f'{name} has no record of its images, so it can\'t be restored; nothing was changed')
        missing = [k for k, i in ids.items() if not backend().image_exists(i)]
        if missing:
            raise ValueError(f'the images of {name} are gone ({", ".join(missing)}); nothing was changed')
        return ids

    with install_lock():
        checked_images(previous_name())
        keeps = keeps_policies(previous_name())
        if not keeps:
            from profiles import runtime_links_to_restore

            def before_policy_cleanup():
                checked_images(previous_name())
                runtime_links_to_restore(jail_env.DEFAULT_STATE, controller_dir() / previous_name())

            runtime_links_to_restore(jail_env.DEFAULT_STATE, controller_dir() / previous_name())
            network.stop_for_rollback(stop_relay, before_policy_cleanup)
        with launch_lock():  # nothing starts from here on
            # Asked again: a start that came between may have recorded a newer form.
            if network.rollback_folders() and not keeps_policies(previous_name()):
                raise ValueError('a project started meanwhile; run jail rollback again')
            ids = checked_images(previous_name())
            from profiles import runtime_layout_for

            target = previous_name()

            def switched():
                return current_name() == target

            moved = {}
            try:
                with runtime_layout_for(jail_env.DEFAULT_STATE, controller_dir() / target, switched):
                    # An older controller can read the live tag as soon as the pointer changes.
                    for kind, image_id in ids.items():
                        moved[kind] = (
                            backend()
                            .run('image', 'inspect', '--format', '{{.Id}}', IMAGES[kind], check=False)
                            .stdout.strip()
                        )
                        backend().tag_image(image_id, IMAGES[kind])
                    rollback_controller()
                status_message(
                    f'jail: rolled back to {target}; images restored too; running containers keep theirs until they restart (jail stop)'
                )
            except BaseException:
                if switched():
                    status_message(f'jail: rolled back to {target}. Another rollback would switch back.')
                else:
                    for kind, image_id in moved.items():
                        if image_id:
                            backend().tag_image(image_id, IMAGES[kind], check=False)
                        else:
                            untag(IMAGES[kind])
                raise
    return 0


class InstalledVersion(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        import tomllib

        with (ROOT / 'pyproject.toml').open('rb') as metadata:
            print('jail', tomllib.load(metadata)['project']['version'])
        parser.exit()


class Parser(argparse.ArgumentParser):
    hint = None  # one fixed line added to an unrecognized-arguments error; set for jail claude and jail codex

    def parse_args(self, args=None, namespace=None):
        namespace, extras = self.parse_known_args(args, namespace)
        if extras:
            message = 'unrecognized arguments: ' + ' '.join(extras)
            # Only a word argparse reads as an option gets the hint; -, -1 or a quoted ' -x' are positionals.
            if self.hint and any(
                len(w) > 1 and w.startswith('-') and not self._negative_number_matcher.match(w) for w in extras
            ):
                message = f'{message}\n{self.hint}'
            self.error(message)
        return namespace


# Static examples for jail --help, jail claude --help and jail codex --help.
EXAMPLES = (
    textwrap.fill(
        'jail '
        + '|'.join(TOOLS)
        + ' [project] [-i] [--apps] [--remote] [-- arguments]: jail claude and jail codex start the project\'s container; -i opens the tool in it; --apps connects Claude Desktop and the ChatGPT app; --remote turns on Remote Control. The other verbs run in that container; --acp, as in jail grok --acp, runs a harness as an ACP agent for a client on this computer. jail claude --help lists every option.',
        79,
        break_on_hyphens=False,
    )
    + """

examples:
  jail claude               start the container for the project in this folder
  jail claude -i            open Claude Code in it (starts it if needed);
                            sign in there with /login
  jail codex --login        sign Codex in (--login is for Codex only),
                            then check with: jail doctor
  jail codex -i             open Codex in it
  jail claude -i -- --help  everything after -- goes to the tool itself
"""
)
AGENT_EXAMPLES = {
    'claude': """\
examples:
  jail claude               start the container for the project in this folder
  jail claude -i            open Claude Code in it (starts it if needed);
                            sign in there with /login
  jail claude ~/src/app -i  the same for another project folder
  jail claude -i -- --help  everything after -- goes to Claude Code itself
Jail's options come before --. --login is for jail codex only.
""",
    'codex': """\
examples:
  jail codex                start the container for the project in this folder
  jail codex --login        sign Codex in for the project's profile,
                            then check with: jail doctor
  jail codex -i             open Codex in it (starts it if needed)
  jail codex ~/src/app -i   the same for another project folder
  jail codex -i -- --help   everything after -- goes to Codex itself
Jail's options come before --.
""",
}
SEPARATOR_HINT = {
    'claude': "Claude Code's own options go after --, for example: jail claude -i -- --help",
    'codex': "Codex's own options go after --, for example: jail codex -i -- --help",
}


def main():
    p = Parser(
        prog='jail',
        description=__doc__,
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument('--version', nargs=0, action=InstalledVersion, help='show the installed Jail version and exit')
    sub = p.add_subparsers(dest='action', required=True)
    setup_parser = sub.add_parser(
        'setup',
        help='install or update Jail from a checkout, check Podman, build the image, put jail on PATH',
    )
    setup_parser.add_argument('--connection')
    setup_parser.add_argument(
        '--from',
        dest='source',
        help='Jail git checkout to install (default: this checkout; required to update an installed Jail)',
    )
    setup_parser.add_argument('--from-commit', help='require the selected checkout to contain this exact clean commit')
    setup_parser.add_argument(
        '--allow-dirty', action='store_true', help='install uncommitted changes from the checkout'
    )
    setup_parser.add_argument(
        '--no-prompt', action='store_true', help='keep the standard template on a first install, without asking'
    )
    sub.add_parser('link', help='put jail on PATH (no build)')
    sub.add_parser('ps', help='list running Jail containers')
    stop_parser = sub.add_parser(
        'stop', help="stop the project's Jail container (the desktop apps restart it unless --apps)"
    )
    stop_parser.add_argument('project', nargs='?', default='.')
    stop_parser.add_argument('--apps', action='store_true', help='also remove it from the desktop apps')
    stop_parser.add_argument('--remote', action='store_true', help='also turn Remote Control off')
    stop_parser.add_argument('--connection')
    stop_parser.add_argument(
        '--confirm-original-engine',
        action='store_true',
        help='confirm cleanup of stopped GitHub broker state on its original Podman engine',
    )
    stop_parser.add_argument(
        '--confirm-all-engines-stopped',
        action='store_true',
        help='recover ordinary project records after stopping every copy, including unregistered engines; checks all configured connections',
    )
    gh_parser = sub.add_parser(
        'github', help='optional GitHub App token broker: short-lived, repository-scoped tokens (host only)'
    )
    gh_sub = gh_parser.add_subparsers(dest='github_action', required=True)
    c = gh_sub.add_parser('configure', help='store the GitHub App private key and IDs on the host')
    c.add_argument('--app-id', required=True, type=int)
    c.add_argument('--installation-id', required=True, type=int)
    c.add_argument('--key', required=True, help='the App private key (.pem) you downloaded')
    c.add_argument(
        '--app', default='default', help='a name for this App, for a profile\'s github_app (default: default)'
    )
    b = gh_sub.add_parser('bind', help='give a project tokens for specific repositories')
    b.add_argument('--repo', action='append', required=True, help='owner/name (repeatable)')
    b.add_argument(
        '--permission',
        action='append',
        default=[],
        help='extra permission such as issues=write (default: metadata=read, contents=write, pull_requests=write)',
    )
    b.add_argument('--assignee', help='GitHub login to assign pull requests to (installation tokens cannot use @me)')
    b.add_argument('--app', help="which configured App (default: the project's profile's github_app)")
    for name, text in (
        ('status', 'show whether a project uses the broker'),
        ('off', 'stop using the broker for a project'),
    ):
        gh_sub.add_parser(name, help=text)
    seed_settings = gh_sub.add_parser('seed-settings', help='seed a broker home from trusted tool settings')
    seed_settings.add_argument('--settings-dir', required=True)
    seed_settings.add_argument('--profile')
    retire_engine = gh_sub.add_parser('retire-engine', help='forget broker state after its Podman engine was removed')
    retire_engine.add_argument('--confirm-retired', action='store_true', required=True)
    retire_engine.add_argument('--project', required=True)
    for sp in (b, seed_settings, *[gh_sub.choices[n] for n in ('status', 'off')]):
        sp.add_argument('--project', default='.')
    build = sub.add_parser('build')
    build.add_argument('--image', help='name the image this instead of localhost/jail:TARGET')
    build.add_argument('--target', choices=VARIANTS, default='env', help='the official image to build (default: env)')
    build.add_argument('--connection')
    # internal: reached only through the tool verbs
    run = sub.add_parser('run', prog='jail', formatter_class=argparse.RawDescriptionHelpFormatter)
    run.add_argument('project', nargs='?', default='.')
    run.add_argument(
        '--network',
        choices=NETWORKS,
        help='relay: only allowlisted HTTPS destinations; open: any public HTTPS host; none: no network; '
        "unrestricted: direct access (default: the profile's network_mode, else relay)",
    )
    run.add_argument(
        '--profile',
        help='use this profile; a project with no profile or default in ~/.config/jail/config.toml keeps it for '
        'later starts (jail profile use saves the choice)',
    )
    run.add_argument('--image', help='run a --temp container on this image instead of the installed one')
    run.add_argument('--input', action='append', default=[])
    run.add_argument('--settings-dir')
    run.add_argument('--provider-env')
    run.add_argument('--ca-file')
    run.add_argument('--connection')
    run.add_argument('--dry-run', action='store_true')
    run.add_argument(
        '--temp',
        action='store_true',
        help='a container of its own that is removed on exit, beside (never instead of) the shared one',
    )
    run.add_argument('--fresh-home', action='store_true', help='--temp with a throwaway home, removed on exit')
    run.add_argument('--volume', help='--temp with this existing home volume (jail-<id>-home)')
    run.add_argument('-i', '--interactive', action='store_true', help='open the tool in the container')
    run.add_argument(
        '--apps',
        action='store_true',
        help='also connect Claude Desktop and the ChatGPT app; stays on until jail stop --apps',
    )
    run.add_argument(
        '--remote',
        action='store_true',
        help='also turn on Remote Control for this tool (Claude app / ChatGPT app); stays on until jail stop --remote',
    )
    run.add_argument(
        '--acp',
        action='store_true',
        help='run the harness as an ACP agent on stdin and stdout, without access to host files or terminals',
    )
    run.add_argument(
        '--login', action='store_true', help='Codex only (jail codex --login): sign Codex in for this profile'
    )
    run.add_argument(
        '--restart', action='store_true', help='replace the shared container now even if something still runs in it'
    )
    sp = sub.add_parser('status', help='show the project container, its profile, desktop apps and Remote Control')
    sp.add_argument('project', nargs='?', default='.')
    sp.add_argument('--json', action='store_true')
    sp.add_argument('--connection')
    prof = sub.add_parser('profile', help='list, show, create profiles, and choose which one a project uses')
    prof_sub = prof.add_subparsers(dest='profile_action', required=True)
    prof_sub.add_parser('list', help='every profile: in config.toml, or with a home on disk')
    prof_sub.add_parser('show', help="a profile's settings, home and projects").add_argument('name')
    new = prof_sub.add_parser('new', help='add a profile to config.toml and create its home')
    new.add_argument('name')
    new.add_argument('--settings-dir', help='seed it with settings.json and/or config.toml from this folder')
    new.add_argument('--template', help='start from a reviewed set of settings; see: jail profile templates')
    new.add_argument('--provider', help='allow one model provider and name its key file; see: jail profile providers')
    prof_sub.add_parser('providers', help='the provider presets Jail ships, with their hosts')
    prof_sub.add_parser('templates', help='the profile templates Jail ships, with what each sets and its main risk')
    use = prof_sub.add_parser('use', help='make a project use a profile (saved in config.toml)')
    use.add_argument('name')
    use.add_argument('project', nargs='?', default='.')
    img = sub.add_parser('image', help='show or change the image a project runs, and record custom images')
    img_sub = img.add_subparsers(dest='image_action', required=True)
    img_sub.add_parser('show', help="the project's image choice and what runs now")
    img_use = img_sub.add_parser('use', help='switch a project to another image, after checking it starts')
    img_use.add_argument('target', type=cli.image_target, help=f'{", ".join(VARIANTS)}, or the name of a custom image')
    img_use.add_argument('--restart', action='store_true', help='replace the container even if something runs in it')
    for sp in img_sub.choices.values():
        sp.add_argument('project', nargs='?', default='.')
    img_base = img_sub.add_parser('base', help='print the ID of an official image, to build a custom one from')
    img_base.add_argument('variant', nargs='?', default='env', choices=VARIANTS)
    img_add = img_sub.add_parser('add', help='check a local image built from an official one, and record it')
    img_add.add_argument('name')
    img_add.add_argument('image', help="a name or ID in the selected engine's store; Jail pulls and builds nothing")
    img_sub.add_parser('list', help='the official images and the recorded custom ones')
    img_sub.add_parser('remove', help='forget a recorded image no project has chosen').add_argument('name')
    for sp in img_sub.choices.values():
        sp.add_argument('--connection')
    trees = sub.add_parser('worktree', help="Git worktrees of a project that its container mounts beside it")
    trees_sub = trees.add_subparsers(dest='worktree_action', required=True)
    for name, text in (
        ('list', "the repository's worktrees, and which are mounted"),
        ('add', 'mount a worktree, writable, where it is on this computer'),
        ('remove', 'stop mounting a worktree'),
        ('unlock', "remove the locks Jail put on worktrees outside the project"),
    ):
        sp = trees_sub.add_parser(name, help=text)
        if name in ('add', 'remove'):
            sp.add_argument('path')
        if name == 'add':
            sp.add_argument('--yes', action='store_true', help='approve this folder without asking')
            sp.add_argument(
                '--no-locks',
                action='store_true',
                help='remove existing Jail prune locks for the repository and add none',
            )
        sp.add_argument('--project', default='.')
        sp.add_argument('--connection')
    plugins.add_parser(sub)
    again = sub.add_parser(
        'resume', help='continue a Claude session from this computer in Jail, after showing the plan'
    )
    again.add_argument(
        'session', nargs='?', help='its ID, the start of one, or its title (default: choose from a list)'
    )
    again.add_argument('--project', default='.')
    again.add_argument('--profile')
    again.add_argument('--tool', choices=('claude', 'codex'), help='only claude in this version')
    again.add_argument('--all', action='store_true', help='also list sessions of other folders')
    again.add_argument('--list', action='store_true', help='list sessions and copy nothing')
    again.add_argument('--json', action='store_true', help='--list as JSON')
    again.add_argument('--dry-run', action='store_true', help='show the plan and stop')
    again.add_argument('--worktree', action='append', default=[], metavar='PATH', help='also mount this worktree')
    again.add_argument('--no-worktrees', action='store_true', help='propose no worktrees')
    again.add_argument('--no-locks', action='store_true', help='as in jail worktree add')
    again.add_argument('--no-scratch', action='store_true', help="leave the session's scratch files out")
    again.add_argument('--memory', action='store_true', help='also copy the memory Claude kept of the project')
    again.add_argument('--again', action='store_true', help='start another continuation instead of reopening one')
    again.add_argument('--force', action='store_true', help='copy a session written in the last two minutes')
    again.add_argument('--allow-secrets', action='store_true', help='copy possible secrets without asking')
    again.add_argument('--restart', action='store_true', help='replace the container even if something runs in it')
    again.add_argument('--yes', action='store_true', help='accept the plan; worktrees only as named by --worktree')
    again.add_argument('--into', help=argparse.SUPPRESS)  # refused with the reason
    again.add_argument('--connection')
    net = sub.add_parser(
        'net', help="the relay's network rules for a project (allow, deny, show, blocked, log, drop, mode)"
    )
    net_sub = net.add_subparsers(dest='net_action', required=True)
    for name, text in (
        ('allow', 'allow a preset or host:port'),
        ('deny', 'deny a preset or host:port; wins over presets and grants'),
        ('show', 'the destinations the relay allows'),
        ('blocked', 'destinations it refused recently'),
        ('log', 'tunnels admitted in open mode, and the mode each relay reads'),
        ('drop', 'forget the saved rules of one subdomain suffix, such as *.example.org'),
        ('mode', "switch the running shared container's relay between relay and open, until its next start"),
    ):
        sp = net_sub.add_parser(name, help=text)
        if name in ('allow', 'deny'):
            sp.add_argument(
                'target',
                nargs='?' if name == 'allow' else None,
                help='preset name (see containers/presets.json) or exact host[:port]',
            )
        if name == 'drop':
            sp.add_argument(
                'target', help='the suffix as jail net show prints it, quoted and without the port: "*.example.org"'
            )
        if name == 'allow':
            sp.add_argument('--blocked', action='store_true', help='pick from the hosts refused recently')
            sp.add_argument('--for', dest='duration', help='temporary grant, such as 30m, 2h or 1d')
        if name == 'deny':
            sp.add_argument('--remove', action='store_true', help='remove a deny instead of adding one')
        if name == 'mode':
            sp.add_argument('mode', nargs='?', metavar='open|relay', help='without it: the started, live and next mode')
            sp.add_argument('--yes', action='store_true', help='switch to open mode without asking')
        if name in ('show', 'blocked', 'log'):
            sp.add_argument('--json', action='store_true')
        sp.add_argument('--project', default='.')
        sp.add_argument('--connection')
    search = sub.add_parser('search', help='EXPERIMENTAL: an approved, query-only search broker with fake results')
    search.add_argument('search_action', choices=('on', 'off', 'status', 'serve', 'log'))
    search.add_argument('--project', default='.')
    search.add_argument('--connection')
    apps = sub.add_parser('apps', help='connect the project to Claude Desktop and the ChatGPT app, or disconnect it')
    apps.add_argument('apps_action', choices=('on', 'off'))
    apps.add_argument('project', nargs='?', default='.')
    apps.add_argument('--profile')
    apps.add_argument('--alias', help='on: use this SSH alias for the project from now on, such as jail-api')
    apps.add_argument('--moved-from', metavar='FOLDER', help='on: the project moved here from FOLDER; take its alias')
    apps.add_argument('--forget', action='store_true', help="off: also release the project's SSH alias")
    apps.add_argument('--connection')
    rc = sub.add_parser('remote', help='turn Remote Control on or off for the project')
    rc.add_argument('remote_action', choices=('on', 'off'))
    rc.add_argument('tool', nargs='?', choices=('claude', 'codex'), help='only this tool (default: both)')
    rc.add_argument('--project', default='.')
    rc.add_argument('--connection')
    up = sub.add_parser('update', help='fetch the Jail checkout you installed from, show what changes, install it')
    up.add_argument('--yes', action='store_true', help='install without asking')
    up.add_argument('--connection')
    dr = sub.add_parser('doctor', help='check that Jail is ready to run, and which sign-ins are still pending')
    dr.add_argument('--json', action='store_true')
    dr.add_argument('--connection')
    rb = sub.add_parser('rollback', help='switch back to the previous installed version and its images')
    rb.add_argument('--connection')
    conn = sub.add_parser('connect', help="the desktop apps' SSH ProxyCommand (their entries call it)")
    conn.add_argument('--project', required=True)
    conn.add_argument('--state-dir', help=argparse.SUPPRESS)
    # Usage lists the tool verbs in place of the internal run.
    sub.metavar = '{' + ','.join([*TOOLS, *(c for c in sub.choices if c != 'run')]) + '}'
    words = sys.argv[1:]
    if words and not words[0].startswith('-') and (words[0] == 'run' or words[0] not in {*sub.choices, *TOOLS}):
        p.error(f"unknown command '{words[0]}'; jail --help lists them")  # run is internal: the tools' shorthand
    if words and words[0] in TOOLS:
        # Early Python 3.12 argparse skips an optional project after a tool positional and a flag.
        run.prog = f'jail {words[0]}'
        run.epilog = AGENT_EXAMPLES.get(words[0])
        run.set_defaults(tool=words[0])
        p.hint = SEPARATOR_HINT.get(words[0])  # shell and exec errors stay as they are
        words = ['run', *words[1:]]
    split = words.index('--') if '--' in words else len(words)
    args = p.parse_args(words[:split])
    arguments = words[split + 1 :] if split < len(words) else []
    if args.action == 'net' and args.net_action == 'allow' and bool(args.target) == args.blocked:
        p.error('jail net allow takes either a preset or host, or --blocked')
    if args.action == 'plugin' and args.plugin_action == 'native' and split < len(words):
        p.error('jail plugin native does not take arguments after --')
    if getattr(args, 'connection', None):
        os.environ['JAIL_PODMAN_CONNECTION'] = args.connection
    wsl.native(ROOT, 'Jail controller')
    hosttools.start(getattr(args, 'project', None))
    # Commands never re-point the installed links at a checkout: updating is an explicit jail setup.
    if not installed(ROOT) and args.action not in ('setup',) and not getattr(args, 'dry_run', False):
        print(f'jail: running from the checkout at {ROOT}; run jail setup to install a protected copy', file=sys.stderr)
    if args.action == 'build':
        if args.image:
            refuse_other_target(args.image, args.target)
        with engine_operation():
            engine()
            if args.target != 'env':
                return build_variant(args.target, args.image)
            return build_image(args.image or IMAGES['env'])
    if args.action == 'setup':
        return setup(args)
    if args.action == 'rollback':
        return rollback(args)
    if args.action == 'update':
        return update(args)
    if args.action == 'doctor':
        import doctor

        return doctor.run(args)
    if args.action == 'net':
        return cli.net(args, policy_command)
    if args.action == 'plugin':
        return plugins.command(args)
    if args.action in ('status', 'profile', 'image', 'apps', 'remote', 'connect'):
        return getattr(cli, args.action)(args)
    if args.action == 'search':
        import search_broker

        return search_broker.command(args)
    if args.action == 'worktree':
        import worktrees

        return worktrees.command(args)
    if args.action == 'resume':
        import resume

        return resume.command(args)
    if args.action == 'github':
        return github_command(args)
    if args.action == 'link':
        return link(args)
    if args.action == 'ps':
        engine_basic()
        return ps()
    if args.action == 'stop':
        import jail_env

        flags = [
            *(['--remote'] if args.remote else []),
            *(['--confirm-all-engines-stopped'] if args.confirm_all_engines_stopped else []),
            *(['--confirm-original-engine'] if args.confirm_original_engine else []),
        ]
        return jail_env.main(['off' if args.apps else 'stop', '--project', args.project, *flags])
    # Options that shape a launch, --temp and --dry-run use a container of the run's own, removed on exit;
    # everything else uses the project's shared container (containers/jail_env.py).
    temp = args.temp or args.fresh_home or bool(args.volume)
    shaped = (
        args.network not in (None, 'relay')
        # A shared container runs in its profile's mode, so a narrower one asked for here is a run of its own. ensure()
        # checks the mode again under the project lock.
        or (args.network and config.network_mode(args.profile or cli.project_profile(plain(args.project))) != 'relay')
        or args.input
        or args.settings_dir
        or args.provider_env
        or args.ca_file
        or args.image is not None
    )
    if args.fresh_home and args.volume:
        raise ValueError('choose --fresh-home or --volume, not both')
    # A --temp container always opens the tool, so -i is implied there; --apps needs the shared one.
    if args.apps and (shaped or temp or args.dry_run):
        raise ValueError('--apps uses the shared project container; drop --temp, --dry-run and the one-off options')
    harness = HARNESSES.get(args.tool)
    if args.apps and harness and harness.no_apps:
        raise ValueError(f'--apps: {harness.no_apps}')
    stdio = None
    if args.acp:
        if not harness or not harness.acp:
            raise ValueError(f'--acp: {harness.no_acp if harness else "it runs a harness, such as jail grok --acp"}')
        if args.interactive or args.apps or args.remote or args.login or args.dry_run or arguments:
            raise ValueError('--acp runs the harness as an ACP agent only; drop the other options and arguments')
        stdio = acp.claim_stdio()  # before anything below prints or starts a program
        arguments = harness.acp
    if args.remote and (shaped or temp or args.dry_run):
        raise ValueError(
            '--remote uses the shared project container (a --temp container would leave it running in the background)'
        )
    if args.remote and args.tool not in ('claude', 'codex'):
        raise ValueError('--remote is for jail claude or jail codex')
    if args.login:
        if args.tool != 'codex' or shaped or temp or args.dry_run:
            raise ValueError('--login is for jail codex, in the shared project container')
        return cli.login(args.project, args.profile, args.restart, args.network)
    if not (shaped or temp or args.dry_run):
        if args.tool == 'exec' and not arguments:
            raise ValueError('jail exec needs a command, for example: jail exec -- git status')
        project, project_identity = checked_workspace(args.project)
        import jail_env

        # Without --profile: the project's profile from config.toml, else the one it last started with.
        return jail_env.run(
            args.tool,
            project,
            interactive=args.interactive,
            apps=True if args.apps else None,
            remote=args.remote,
            arguments=arguments,
            profile=args.profile,
            restart=args.restart,
            project_identity=project_identity,
            acp_stdio=stdio,
            network=args.network,
        )
    with engine_operation():
        return temporary(args, stdio, arguments)


def temporary(args, stdio, arguments):
    import jail_env

    bridge = None
    # Its own names (the project's, then temp and a random ID), so it never collides with or stops the shared
    # container; cleanup removes only these.
    project, project_identity = checked_workspace(args.project)
    source_state = None if args.dry_run else {project: project_identity}
    if not args.dry_run:
        from github_broker import binding_path

        if binding_path(project).is_file():
            print(
                'jail: this temporary run uses ordinary GitHub sign-in; the broker is for the shared container',
                file=sys.stderr,
            )
    session = jail_env.names(project)[1] + '-temp-' + uuid.uuid4().hex[:8]
    interrupted = False
    profile = config.profile_for(project, args.profile)[0] or 'default'
    # Applied inside by session.py, the same way the host applies them to the shared container's profile.
    inside = profile_env(profile)
    # The profile's provider and CA files, unless this run names its own; plan() checks them like the flags.
    settings = config.profile_settings(profile)
    provider_env = args.provider_env or settings['provider_env']
    ca_file = args.ca_file or settings['ca_file']
    own_mode = settings['network_mode'] or 'relay'
    network = network_mode(args.network or own_mode)
    strict = bool(settings['network_strict'])
    if strict:
        import github_broker
        import sealed

        sealed.refuse_broker(profile, strict, github_broker.binding_for(project))
    if strict and WIDER.index(network) > WIDER.index(own_mode):
        raise ValueError(f'profile {profile} sets network_strict, so --network {network} is refused')
    # The installed runtime's own shared image (by ID, from its snapshot), unless --image names another.
    image = args.image or image_for('env', ROOT)
    doc = plan(
        args.tool,
        project,
        profile,
        image,
        args.input,
        args.settings_dir,
        provider_env,
        ca_file,
        arguments,
        network,
        session,
        source_state=source_state,
        managed_settings=settings['managed_settings'],
    )
    operator_settings = None
    if strict:
        for volume in doc['services']['agent']['volumes']:
            if volume['target'] == sealed.CLAUDE:
                # The engine's mount list also protects the original policy from later writable mounts.
                operator_settings = Path(volume['source'])
                volume['target'] = config.MANAGED_SOURCE
        if args.image:
            print('jail: ' + sealed.note(profile), file=sys.stderr)
    if plugin_set := plugins.current(profile, write=not args.dry_run):
        managed = doc['services']['agent'].setdefault('managed_files', {})
        managed[plugins.TARGET] = str(plugins.root('sets', plugin_set))
        if args.image:
            print(
                'jail: an image made by an older Jail does not put plugin commands on PATH; they are in '
                + str(plugins.PLUGIN_BIN),
                file=sys.stderr,
            )

    def compile_settings():
        data = jail_env.read_provider_input(operator_settings, 'Managed settings') if operator_settings else None
        files = sealed.files(write=not args.dry_run, managed=data)
        doc['services']['agent'].setdefault('managed_files', {}).update({target: str(p) for target, p in files.items()})

    home = doc['volumes']['home']
    if args.fresh_home:
        home['name'] = session + '-home'
    elif args.volume:
        if not re.fullmatch(r'jail-[0-9a-f]{20}-home', args.volume):
            raise ValueError(
                '--volume takes a Jail home volume (jail-<id>-home); list them with: podman volume ls --filter name=jail-'
            )
        home['name'] = args.volume
    if args.dry_run:
        if strict:
            compile_settings()
        # The plan, and the exact podman run it becomes (hardening and the profile's settings included).
        print(json.dumps({**doc, 'podman_run': run_args(doc, session, inside)}, indent=2))
        return 0
    sources = [
        (mounted_as(v['target']), v['source'], not v['read_only'])
        for v in doc['services']['agent']['volumes']
        if v['type'] == 'bind'
    ]
    source_state = mount_source_state(sources) | source_state
    if network == 'none' and args.tool in ('claude', 'codex'):
        print('jail: this container has no network, so no model can be reached', file=sys.stderr)
    if network == 'unrestricted':
        print(
            'jail: unrestricted network: this container can reach any destination directly, bypassing the relay allowlist',
            file=sys.stderr,
        )
    refuse_legacy_roots()  # before anything is built; the launch gate checks again
    ensure_launch_engine()
    values = limits()
    doc['services']['agent'].update(mem_limit=values['memory'], pids_limit=values['pids'])
    ensure_image(image)
    if image != image_for('env', ROOT):
        ensure_image(image_for('env', ROOT))  # the relay runs on it
    child = None
    # The project lock comes first, as in a shared start, and is held while the relay publishes its policy and
    # its project file, so a jail net deny either lands in that policy or refreshes the relay after it. It is
    # let go with the gate once the container runs, so a deny during the session isn't blocked, and taken again
    # for teardown.
    publishing = contextlib.ExitStack()  # close() lets go; closing again does nothing
    if network in ('relay', 'open'):
        publishing.enter_context(jail_env.project_lock(project))
    # Keep the gate until the container runs or the launch ends, so neither run can swap a mount source.
    try:
        gate = launch_gate(sources, backend())
        if strict:  # a binding saved since the check above
            try:
                sealed.refuse_broker(profile, strict, github_broker.binding_for(project))
            except BaseException:
                gate.close()
                raise
    except BaseException:
        publishing.close()
        raise

    def interrupt(signum, frame):
        nonlocal interrupted
        interrupted = True
        if child is None:  # cancelled before the command started: never start it; cleanup runs below
            raise SystemExit(128 + signum)
        if child.poll() is None:
            child.send_signal(signum)

    handlers = {s: signal.signal(s, interrupt) for s in (signal.SIGINT, signal.SIGTERM)}
    relay_attempted = False
    created_volumes = []
    try:  # everything this run creates is inside, so any failure still removes it
        recheck_mount_sources(sources, previous=source_state)
        if strict:
            compile_settings()
        elif settings['managed_settings']:
            source = next(
                v['source'] for v in doc['services']['agent']['volumes'] if v['target'] == config.MANAGED_SETTINGS
            )
            config.check_managed_settings(
                jail_env.read_provider_input(Path(source), 'Managed settings'), 'Managed settings'
            )
        if args.volume:
            if not backend().volume_exists(args.volume):
                raise ValueError(f'no volume named {args.volume}; list them with: podman volume ls --filter name=jail-')
        if network in ('relay', 'open'):
            jail_env.require_current_controller()
            relay_attempted = True
            proxy, client = start_relay(session, project, profile, network, strict)
            doc['services']['agent']['extra_hosts'] = ['agent-proxy:' + proxy]
            doc['services']['agent']['networks']['jail']['ipv4_address'] = client
        for kind, value in doc['volumes'].items():
            name = value['name']
            if kind == 'home' and args.volume:
                continue
            if (kind != 'home' or not args.fresh_home) and backend().volume_exists(name):
                continue
            # Label volumes so cleanup can identify their owners. Older volumes may have no label.
            labels = {'jail.volume': kind, 'jail.tool': args.tool, 'jail.profile': profile}
            if kind == 'scratch':
                labels['jail.project'] = str(project)
            backend().create_volume(name, labels=labels)
            created_volumes.append(name)
        prefix = backend().command_prefix()
        command = [*prefix, *run_args(doc, session, inside)]
        recheck_mount_sources(sources, previous=source_state)
        if stdio is None:
            child = subprocess.Popen(command)
        else:
            bridge = acp.Bridge(project, doc['services']['agent']['working_dir'], stdio)
            child = bridge.start(command)
        while True:
            if not gate.closed:
                try:
                    visible = bool(backend().list_containers(filters=(f'name=^{session}$',)))
                except EngineCommandError:
                    visible = False  # transient probe error; retry on the next poll instead of aborting the live child
                if visible:
                    gate.close()  # running now, so later launches see its mounts
                    publishing.close()  # and its relay is in place, so a deny no longer waits for this run
            try:
                code = child.wait(timeout=0.2)
                break
            except subprocess.TimeoutExpired:
                if interrupted:
                    try:
                        code = child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        code = child.wait(timeout=2)
                    break
        if bridge:
            bridge.finish()
    finally:
        for s, handler in handlers.items():
            signal.signal(s, handler)
        # Only this run's pieces, each attempted on its own: its container (--rm already removes it on a
        # normal exit), relay, network and policy, and a throwaway home.
        cleanup = [lambda: backend().remove_container(session, force=True, timeout=5, check=False)]
        if relay_attempted:

            def remove_relay():
                # Under the project lock, so a refresh never publishes into a folder this removes. Taking it here
                # keeps the lock order: either this run still holds it (and the gate), or it holds neither.
                with jail_env.project_lock(project):
                    stop_relay(session)

            cleanup.append(remove_relay)
        if child is None:
            # Exclusive creation records ownership. Keep the gate through non-forced removal.
            cleanup.extend(lambda name=name: backend().remove_volume(name) for name in created_volumes)
        elif args.fresh_home and home['name'] in created_volumes:
            cleanup.append(lambda: backend().remove_volume(home['name'], force=True, check=False))
        for step in cleanup:
            try:
                step()
            except Exception as exc:  # noqa: BLE001 - reported; the other steps still run
                print(f'jail: cleanup step failed: {exc}', file=sys.stderr)
        gate.close()  # Finish cleaning up a failed start before releasing the gate.
        publishing.close()
    return 128 - code if code < 0 else code


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        detail = getattr(exc, 'stderr', None) or ''
        if isinstance(detail, bytes):
            detail = detail.decode(errors='replace')
        detail = detail.strip()
        print('jail: ' + str(exc) + ('\n' + detail[-2000:] if detail else ''), file=sys.stderr)
        raise SystemExit(1)

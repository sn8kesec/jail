"""jail doctor: is Jail ready to run, and what is still to do?

Three kinds of result, kept apart:
- runtime readiness, which must pass: Python, Podman (rootless, with a user ID range for image files), the Podman
  machine's size, the installed controller and its image (checked with the same candidate checks as jail setup),
  config.toml, state roots, running relays and the desktop app entries;
- sign-ins pending, which are information only: Claude, Codex and GitHub, per profile;
- not applicable: a check that doesn't apply here (no Podman machine on Linux, no desktop entries).
Exit status 1 when anything in runtime readiness fails.
"""

from __future__ import annotations

import json
import platform
import re
import shlex
import subprocess
import sys
from pathlib import Path

import hosttools
import plugins
import wsl

OK, FAIL, PENDING, NA = 'ok', 'fail', 'pending', 'n/a'


def check(name, fn):
    """(name, status, detail) from fn() -> (status, detail); an exception is a failure that names itself."""
    try:
        status, detail = fn()
    except Exception as exc:  # noqa: BLE001 - every problem is reported, none stops the others
        status, detail = FAIL, str(exc).splitlines()[0] if str(exc) else type(exc).__name__
    return name, status, detail


def runtime():
    import launcher
    import validate
    from install import current_name, image_for, installed

    def python():
        version = '.'.join(map(str, sys.version_info[:3]))
        return (
            (OK, f'{version} at {sys.executable}')
            if sys.version_info >= (3, 12)
            else (FAIL, f'{version}; Jail needs 3.12 or newer')
        )

    def windows():
        wsl.readiness()
        return OK, 'Ubuntu 24.04 x64, WSL 2, systemd active, Windows interop and drive automount disabled'

    def podman():
        found, refused = hosttools.search('podman')
        if refused and not found:
            return FAIL, f'only in a folder agents can write: {"; ".join(refused)}'
        if not found:
            return FAIL, 'not installed (macOS: brew install podman; Linux: your package manager)'
        launcher.engine_basic()
        return OK, f'rootless, at {found}'

    def user_ids():
        ok, detail = launcher.backend().check_id_mappings()
        return (OK if ok else FAIL), detail

    def machine():
        if platform.system() != 'Darwin':
            return NA, 'no Podman machine on Linux'
        profile = launcher.resources()
        cpus, memory = launcher.vm()
        if cpus >= profile['min_vm_cpus'] and memory >= (profile['min_vm_gib'] - 0.5) * launcher.GIB:
            return OK, f'{cpus} CPUs, {memory / launcher.GIB:.1f} GiB'
        return FAIL, (
            f'{cpus} CPUs, {memory / launcher.GIB:.1f} GiB; Jail recommends {profile["min_vm_cpus"]} CPUs and '
            f'{profile["min_vm_gib"]} GB (podman machine stop && podman machine set --cpus … --memory … && podman machine start)'
        )

    def controller():
        if not installed(launcher.ROOT):
            return FAIL, f'running from the checkout at {launcher.ROOT}; run jail setup to install a protected copy'
        problems = validate.controller(launcher.ROOT)
        return (FAIL, problems[0]) if problems else (OK, f'{current_name()}, read-only')

    def updates():
        from install import GIT_UPSTREAM_REMEDY, recorded_source

        if not installed(launcher.ROOT):
            return NA, 'not installed'
        source = recorded_source(current_name())
        if not source:
            return FAIL, 'no record of where this version came from; run jail setup --from <your Jail checkout>'
        if source.get('unsupported_upstream'):
            return FAIL, GIT_UPSTREAM_REMEDY
        if source.get('branch') == 'HEAD' and not source.get('url'):
            return OK, f'pinned to {source["commit"][:12]}; install a different tag to update'
        if not source.get('url'):
            return (
                FAIL,
                f'{source["path"]} tracked no upstream branch Jail can follow when installed, so jail update has nothing to follow',
            )
        return (
            OK,
            f'jail update follows {source["upstream_branch"]} at {source["url"]} (installed {source["commit"][:12]})',
        )

    def image():
        if wsl.release():
            launcher.engine()
        tag = image_for('env', launcher.ROOT)
        if not launcher.backend().image_exists(tag):
            return FAIL, f'{tag[:19]} is missing; run jail setup'
        problems = validate.image(tag, 'env', launcher.ROOT)
        return (FAIL, problems[0]) if problems else (OK, f'{tag[:19]}, starts and passes its checks')

    def configuration():
        import config

        if not config.path().exists():
            return OK, f'no {config.path()} (defaults)'
        loaded = config.load()
        return OK, f'{config.path()}: {len(loaded["profiles"])} profile(s), {len(loaded["projects"])} project(s)'

    return [
        check('python', python),
        *([check('WSL', windows)] if wsl.release() else []),
        check('podman', podman),
        check('user IDs', user_ids),
        check('podman machine', machine),
        check('controller', controller),
        check('updates', updates),
        check('image', image),
        check('config.toml', configuration),
        check('plugins', plugins.doctor),
        check('state roots', state_roots),
        check('relays', relays),
        check('desktop apps', desktop),
    ]


def state_roots():
    """Check the registry on this host and live containers on the selected Podman connection."""
    import policy
    from paths import (
        container_name,
        data_dir,
        legacy_containers,
        legacy_roots,
        legacy_siblings,
        retire_project_hint,
        roots_file,
        running_containers,
        state_root,
        validate_state_root,
    )
    from engine import default_engine
    from podman import podman_connection_args, docker

    validate_state_root()
    backend = default_engine(runner=docker)
    roots = legacy_roots()
    rows = []
    try:
        infos = running_containers(backend, allow_offline=True)
        containers = list(legacy_containers(infos))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        infos, containers = [], []
        rows.append(f'Could not check the selected Podman connection: {exc}')
    for base, name, source in containers:
        rows.append(f'{name} uses legacy state at {source}. Stop the project: {retire_project_hint(base)}')
    legacy_names = {name for _, name, _ in containers}
    for info in infos:
        name = container_name(info)
        match = re.fullmatch(r'jail-env-([0-9a-f]{16})-relay', name)
        if match and name not in legacy_names:
            try:
                policy.verify_mounted(state_root() / match[1] / 'relay', name, backend)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                rows.append(str(exc))
    if roots:
        podman = shlex.join(['podman', *podman_connection_args()])
        rows.extend(
            [
                'Custom state roots must be retired before Jail starts a project container.',
                f'1. Repeat this check on each Podman connection that ran the affected projects. Use {podman} ps -a and {podman} inspect '
                'to find containers with policy, relay or GitHub state mounted from the custom root. '
                'Stop the affected project containers. Remove their sidecars and networks as well.',
                '2. Disable the retired desktop entries and remove their custom-root Include from ~/.ssh/config. '
                'Keep the default-root Include.',
                f'3. Move profiles you need from the external homes/ folders listed below into {data_dir() / "homes"}. '
                f'Check for duplicate names first. Keep {state_root()}, the installed controller and all current '
                'profile and Remote Control files. '
                'Remove only files confirmed to belong to the retired root. Unlink symlink aliases without deleting '
                'their targets. If the root or its siblings must stay for other uses, remove its entry from '
                f'{roots_file()} only after its Jail files and SSH Include are gone.',
            ]
        )
        for root in roots:
            rows.append(f'- {root}')
            siblings = legacy_siblings(root)
            if siblings:
                rows.append(f'  Check these locations for retired state: {siblings[0]}, {siblings[1]}')
    if rows:
        return FAIL, '\n'.join(rows)
    return NA, 'no custom state root or running legacy container on the selected connection'


def running(name):
    import jail_env

    info = jail_env.inspect(name)
    return bool(info and info.get('State', {}).get('Running'))


def relays():
    """Every running Jail container has its relay running, with a policy the relay can read. One started with
    network_mode = "none" has neither a relay nor a broker."""
    import jail_env
    import policy
    from paths import data_dir

    expected, offline = [], 0  # (container, relay, its policy folder)
    root = jail_env.DEFAULT_STATE
    for tag in sorted(root.glob('*')) if root.is_dir() else []:
        if tag.is_dir() and not tag.is_symlink() and running(f'jail-env-{tag.name}'):
            if jail_env.container_mode(jail_env.inspect(f'jail-env-{tag.name}')) == 'none':
                for sidecar in ('relay', 'github'):
                    if running(f'jail-env-{tag.name}-{sidecar}'):
                        return FAIL, (
                            f'jail-env-{tag.name} was started without a relay or broker but jail-env-{tag.name}-{sidecar} is '
                            'running; restart it (jail stop)'
                        )
                offline += 1
                continue
            expected.append((f'jail-env-{tag.name}', f'jail-env-{tag.name}-relay', tag / 'relay'))
    sessions = data_dir() / 'sessions'
    for folder in sorted(sessions.glob('*')) if sessions.is_dir() else []:
        if running(folder.name):
            expected.append((folder.name, folder.name + '-relay', folder))
    if not (expected or offline):
        return NA, 'no Jail container is running'
    for container, relay, folder in expected:
        if not running(relay):
            return (
                FAIL,
                f'{container} is running but its relay {relay} is not, so it has no network; restart it (jail stop)',
            )
        policy.read_compiled(folder)  # raises, naming the file, when the relay has nothing it can read
    parts = [f'{len(expected)} running, each with its relay and a readable policy'] if expected else []
    parts += [f'{offline} running without a relay (network_mode = "none")'] if offline else []
    return OK, '; '.join(parts)


def desktop():
    """The desktop apps' Jail entries each have their SSH entry and a project folder that still exists, and
    ~/.ssh/config really includes those entries."""
    import jail_env
    import ssh_alias
    from paths import ssh_includes

    settings = Path.home() / '.claude/settings.json'
    entries = []
    if settings.is_file() and not settings.is_symlink():
        data = json.loads(settings.read_text() or '{}')
        entries = [e for e in (data.get('sshConfigs') or []) if str(e.get('id', '')).startswith('jail-env-')]
    problems, unknown = jail_env.alias_problems(jail_env.DEFAULT_STATE)
    if problems:
        return FAIL, '\n'.join(problems)
    note = ''.join(f'\n{u}' for u in unknown)
    if not entries:
        state = jail_env.DEFAULT_STATE
        if published := [tag for tag in ssh_alias.load(state) if ssh_alias.published(state, tag)]:
            return OK, f'{len(published)} project(s) connected over SSH, none listed in Claude Desktop{note}'
        return NA, 'no project is connected to the desktop apps'
    patterns = ssh_includes(Path.home() / '.ssh/config')
    for entry in entries:
        tag = entry['id'].removeprefix('jail-env-')
        folder = jail_env.DEFAULT_STATE / tag
        if not (folder / 'ssh_config').is_file():
            return (
                FAIL,
                f'{entry.get("name", entry["id"])} has no Jail SSH entry; run jail apps on in that project, or jail apps off',
            )
        if not {f'{folder.parent}/*/ssh_config', f'{folder.parent.resolve()}/*/ssh_config'} & set(patterns):
            # what jail_env writes: the state root as it was given, which a symlinked home resolves
            return (
                FAIL,
                f'~/.ssh/config has no active Include for {folder.parent}/*/ssh_config; run jail apps on in that project',
            )
        meta = folder / 'relay/project'
        project = meta.read_text().strip() if meta.is_file() and not meta.is_symlink() else ''
        if not project or not Path(project).is_dir():
            return FAIL, (
                f'{entry.get("name", entry["id"])} points at {project or "a project Jail has no record of"}, '
                'which does not exist; run jail apps off there, or jail apps on in the project'
            )
    return OK, f'{len(entries)} project(s) connected{note}'


def signins():
    """Per profile: whether Claude, Codex and GitHub credentials are present (information only)."""
    import config
    import jail_env
    from profiles import broker_profile_homes

    homes = jail_env.DEFAULT_STATE.parent / 'homes'
    names = {h.name for h in homes.iterdir() if h.is_dir() and not h.is_symlink()} if homes.is_dir() else set()
    names |= set((config.load() or {'profiles': {}})['profiles'])
    rows = []
    for name in sorted(names or {'default'}):
        home = homes / name
        flag = '' if name == 'default' else f' --profile {name}'
        for tool, rel, how in (
            ('claude', '.claude/.credentials.json', f'jail claude -i{flag}'),
            ('codex', '.codex/auth.json', f'jail codex --login{flag}'),
            ('github', '.config/gh/hosts.yml', f'jail shell{flag}, then github-login'),
        ):
            path = home / rel
            present = path.is_file() and not path.is_symlink() and path.stat().st_size > 2
            rows.append(
                (f'{name}: {tool}', OK if present else PENDING, 'credentials present' if present else f'not yet: {how}')
            )
    for profile, broker_homes in sorted(broker_profile_homes(jail_env.DEFAULT_STATE).items()):
        for home in sorted(broker_homes):
            tag = home.parent.name
            record = jail_env.read_home_record(jail_env.DEFAULT_STATE, tag)
            if not record or record['profile'] != profile or not jail_env.same_folder(record['home'], home):
                continue
            project_file = jail_env.DEFAULT_STATE / tag / 'relay/project'
            project = project_file.read_text().strip() if project_file.is_file() else tag
            for tool, rel in (('claude', '.claude/.credentials.json'), ('codex', '.codex/auth.json')):
                path = home / rel
                present = path.is_file() and not path.is_symlink() and path.stat().st_size > 2
                rows.append(
                    (
                        f'{profile} broker home for {project}: {tool}',
                        OK if present else PENDING,
                        'credentials present' if present else 'sign in inside the broker-backed project',
                    )
                )
    return rows


def run(args):
    ready = runtime()
    try:
        pending = signins()
    except Exception as exc:  # noqa: BLE001 - a broken config.toml is already a readiness failure above
        pending = [('sign-ins', 'unknown', f'could not list profiles: {str(exc).splitlines()[0] if str(exc) else exc}')]
    if getattr(args, 'json', False):
        print(
            json.dumps(
                {
                    'runtime': [dict(zip(('check', 'status', 'detail'), r)) for r in ready],
                    'sign_ins': [dict(zip(('check', 'status', 'detail'), r)) for r in pending],
                },
                indent=2,
            )
        )
    else:
        for title, rows in (
            ('Runtime readiness', [r for r in ready if r[1] != NA]),
            ('Sign-ins', pending),
            ('Not applicable here', [r for r in ready if r[1] == NA]),
        ):
            if rows:
                print(title)
                width = max(16, *(len(name) + 2 for name, _, _ in rows))  # a long profile name keeps its gap
                for name, status, detail in rows:
                    print(f'  {status:<8}{name:<{width}}{detail}')
    failed = [r for r in ready if r[1] == FAIL]
    if failed and not getattr(args, 'json', False):
        print(f'\n{len(failed)} check(s) failed; Jail may not work until they pass.', file=sys.stderr)
    return 1 if failed else 0

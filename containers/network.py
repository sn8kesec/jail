"""Network commands: jail net allow, deny, show and blocked, and where each project's relay policy lives."""

from __future__ import annotations

import contextlib
import fcntl
import json
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

import engine as engine_mod
from paths import data_dir, legacy_containers, plain, retire_project_hint, running_containers, state_path_symlink
from podman import docker


def policy_project(path):
    p = plain(path)
    if not p.is_dir():
        raise ValueError('Select an existing project directory')
    return p


def require_current_shared_relay(project, *, rule_saved=False):
    import jail_env
    import policy

    tag, _, relay, _, _ = jail_env.names(project)
    prefix = 'Rule saved for the next start. ' if rule_saved else ''
    try:
        infos = running_containers(jail_env.backend(), name=relay, allow_offline=True)
        for base, container, source in legacy_containers(infos):
            if container == relay:
                raise ValueError(
                    f'{relay} still uses legacy policy at {source}. Stop the project: {retire_project_hint(base, project)}'
                )
        if infos:
            folder = Path(jail_env.DEFAULT_STATE) / tag / 'relay'
            policy.verify_mounted(folder, relay, jail_env.backend())
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise ValueError(f'{prefix}{exc}') from exc


def live_policy_dirs(project):
    """Policy directories of the project's relays: the shared container's, and any one-off sessions'."""
    import jail_env

    shared = Path(jail_env.DEFAULT_STATE) / jail_env.names(project)[0] / 'relay'
    dirs = [] if state_path_symlink(shared) else [shared]
    sessions = data_dir() / 'sessions'
    if sessions.is_dir():
        for d in sessions.iterdir():
            meta = d / 'project'
            try:
                if d.is_dir() and not d.is_symlink() and meta.is_file() and meta.read_text().strip() == str(project):
                    dirs.append(d)
            except (FileNotFoundError, NotADirectoryError):
                continue  # another project's one-off run removed its folder (under its own lock) as this looked
    return [d for d in dirs if (d / 'policy.json').is_file()]


def gone(folder):
    """A one-off run's policy folder that its teardown removed after live_policy_dirs listed it."""
    return folder.name != 'relay' and not folder.is_dir()


def refresh_policy(project, *, check_shared=False):
    """Recompile every running relay of the project, each for the profile it serves, under the same lock the
    shared container's startup holds, so a refresh never interleaves with a start for another profile."""
    # Running relays re-read the file within a second, which also closes tunnels to removed destinations.
    import jail_env
    import policy as relay_policy

    with jail_env.project_lock(project):
        for d in live_policy_dirs(project):
            extra = (jail_env.saved(project, jail_env.DEFAULT_STATE) or ((),))[0] if d.name == 'relay' else ()
            try:
                # A relay compiled before profiles had presets records none and keeps the default set.
                profile = relay_policy.read_compiled(d).get('profile')
                relay_policy.publish(d, project, extra, profile)
            except (OSError, ValueError):
                # A one-off run tears down under this lock, so only an outside removal gets here; the relay that
                # folder served is gone with it. Anything else is an error, never a reason to skip a relay.
                if not gone(d):
                    raise
        if check_shared:
            require_current_shared_relay(project, rule_saved=True)


def policy_command(args):
    import policy as relay_policy

    project = policy_project(args.project)
    if args.action in ('allow', 'deny') and (link := state_path_symlink(data_dir())):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    if args.action == 'allow':
        seconds = relay_policy.duration(args.duration) if args.duration else None
        rows = relay_policy.allow(project, args.target, seconds)
        refresh_policy(project, check_shared=True)
        until = f' for {args.duration}' if seconds else ''
        print(f'jail: allowed {", ".join(f"{h}:{p}" for h, p, _ in rows)}{until} for {project}', file=sys.stderr)
    elif args.action == 'deny':
        rows = relay_policy.deny(project, args.target, remove=args.remove)
        refresh_policy(project, check_shared=True)
        print(
            f'jail: {"removed the deny for" if args.remove else "denied"} {", ".join(f"{h}:{p}" for h, p, _ in rows)} for {project}',
            file=sys.stderr,
        )
    if args.action in ('allow', 'deny'):
        return 0
    if args.action == 'policy':
        return show(project, args.json)
    return blocked(project, args.json)


def views(project):
    """What each running relay of the project allows; with none running, what the next shared start would."""
    import config
    import jail_env
    import policy as relay_policy

    require_current_shared_relay(project)
    rows, now = [], time.time()
    for d in live_policy_dirs(project):
        relay = jail_env.names(project)[2] if d.name == 'relay' else d.name + '-relay'
        try:
            info = jail_env.inspect(relay)
        except FileNotFoundError:
            if jail_env.engine_offline():
                break
            raise
        if not (info and info.get('State', {}).get('Running')):
            continue  # a stopped container's last policy says nothing about what the next start allows
        compiled = relay_policy.read_compiled(d)
        current = [r for r in compiled['destinations'] if r.get('expires') is None or r['expires'] > now]
        kind = 'shared container' if d.name == 'relay' else f'one-off {d.name}'
        rows.append((kind, compiled.get('profile'), current))
    if not rows:
        import cli

        profile = cli.project_profile(project)
        configured = config.allow_hosts(project)
        extra = configured if configured is not None else (jail_env.saved(project, jail_env.DEFAULT_STATE) or ((),))[0]
        compiled = relay_policy.compile(project, extra, chosen=config.network(profile))
        rows.append(('next start (nothing running)', profile, compiled['destinations']))
    return rows


def show(project, as_json=False):
    import policy as relay_policy

    rows = views(project)
    denies = relay_policy.load(project)['denies']
    if as_json:
        relays = [{'relay': k, 'profile': p, 'destinations': d} for k, p, d in rows]
        print(json.dumps({'destinations': rows[0][2], 'denies': denies, 'relays': relays}, indent=2))
        return 0
    now = time.time()
    for kind, profile, destinations in rows:
        if len(rows) > 1 or kind.startswith('next'):
            print(f'# {kind}' + (f', profile {profile}' if profile else ''))
        for d in sorted(destinations, key=lambda d: (d['host'], d['port'])):
            left = f'  (expires in {int((d["expires"] - now) // 60) + 1} min)' if d.get('expires') else ''
            print(f'{d["host"]}:{d["port"]}{left}')
    for d in denies:
        print(f'{d["host"]}:{d["port"]}  (denied)')
    return 0


def blocked(project, as_json=False):
    """Recent destinations the project's relays refused, newest last, with the command that would allow each."""
    import jail_env

    names = [jail_env.names(project)[2]] + [d.name + '-relay' for d in live_policy_dirs(project) if d.name != 'relay']
    seen = {}
    backend = engine_mod.default_engine(runner=docker)
    for name in names:
        stdout, stderr = backend.logs(name, tail=2000)
        for line in stderr.splitlines() + stdout.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if (
                not isinstance(row, dict)
                or row.get('event') != 'deny'
                or not re.fullmatch(r'[a-z0-9.-]{1,253}', str(row.get('host', '')))
            ):
                continue
            key = (row['host'], int(row.get('port', 443)), str(row.get('reason', '')))
            count, last = seen.get(key, (0, 0))
            seen[key] = (count + 1, max(last, int(row.get('time', 0))))
    rows = [
        {'host': h, 'port': p, 'reason': r, 'count': c, 'last': t}
        for (h, p, r), (c, t) in sorted(seen.items(), key=lambda kv: kv[1][1])
    ]
    if as_json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print('jail: nothing blocked recently', file=sys.stderr)
        return 0
    for r in rows:
        target = r['host'] + ('' if r['port'] == 443 else f':{r["port"]}')
        hint = (
            f'   jail net allow {target} --project {shlex.quote(str(project))}'
            if r['reason'] == 'destination denied'
            else ''
        )
        print(f'{target}  {r["reason"]}  x{r["count"]}{hint}')
    return 0

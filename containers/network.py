"""Network commands: jail net allow, deny, show, blocked, log and mode, and where each project's relay policy lives."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import time
from pathlib import Path

import engine as engine_mod
from paths import (
    data_dir,
    launch_lock,
    legacy_containers,
    plain,
    printable,
    same_project,
    retire_project_hint,
    running_containers,
    state_path_symlink,
)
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
                if (
                    d.is_dir()
                    and not d.is_symlink()
                    and meta.is_file()
                    and same_project(meta.read_text().strip(), project)
                ):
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
    import config
    import jail_env
    import policy as relay_policy

    refused = []
    with jail_env.project_lock(project):
        for d in live_policy_dirs(project):
            last = jail_env.saved(project, jail_env.DEFAULT_STATE) if d.name == 'relay' else None
            extra = last[0] if last else ()
            try:
                # A relay compiled before profiles had presets records none and keeps the default set. The relay's
                # network mode is the one it started with, whatever the profile says now.
                compiled, schema = relay_policy.read_compiled(d), relay_policy.relay_schema(d)
                profile, strict = compiled.get('profile'), compiled.get('strict', False)
                if profile is None and last and config.network_strict(last[2]):
                    # Only ever to narrow it: that profile may list more than the default set.
                    profile, strict = last[2], True
                relay_policy.publish(
                    d,
                    project,
                    extra,
                    profile,
                    mode=compiled['mode'],
                    schema=schema,
                    # Once strict, by its start or by the profile at any refresh since; only a new start lifts it.
                    strict=strict,
                    kept=compiled.get('presets'),
                )
                if relay_policy.refuses_all(d):
                    refused.append(d)
            except (OSError, ValueError):
                # A one-off run tears down under this lock, so only an outside removal gets here; the relay that
                # folder served is gone with it. Anything else is an error, never a reason to skip a relay.
                if not gone(d):
                    raise
        if check_shared:
            require_current_shared_relay(project, rule_saved=True)
        # jail stop leaves the policy behind, and the next start writes one its relay reads.
        names = {d: jail_env.names(project)[2] if d.name == 'relay' else d.name + '-relay' for d in refused}
        backend = jail_env.backend()
        live = [d for d in refused if running_containers(backend, name=names[d], allow_offline=True)]
        refused = ['the shared container' if d.name == 'relay' else d.name for d in live]
    if refused:
        raise ValueError(
            f'Rule saved. The relay of {", ".join(refused)} is from an earlier Jail and cannot deny subdomains, so it '
            'refuses all traffic. Remove the deny, or replace it: run jail stop and start again, or end that run'
        )


def settle_for_rollback(folder):
    """Whether a policy folder holds anything but a schema 2 policy, the only one versions before network modes read.
    Schema 4 counts too: the version before it reads 3 and no suffix rows. So does a folder whose policy was withdrawn
    (network_mode = "none") while a relay may still run on another engine."""
    import policy

    try:
        data = json.loads((folder / 'policy.json').read_text())
    except (FileNotFoundError, NotADirectoryError):
        return (folder / policy.ENGINES_NAME).is_file()
    except (OSError, ValueError):
        return True
    if not isinstance(data, dict) or data.get('schema') != 2:
        return True
    try:  # a newer version may have refreshed it in that form, and recorded what else it has to keep
        return policy.recorded_form(folder) > 1
    except (OSError, ValueError):
        return True


def rollback_folders():
    import jail_env

    folders = [*Path(jail_env.DEFAULT_STATE).glob('*/relay'), *(data_dir() / 'sessions').glob('*')]
    return sorted(folder for folder in folders if settle_for_rollback(folder))


def stop_for_rollback(stop_relay, check=None, *, stopped_only=False):
    """Stop every project container and temporary run whose relay has a policy the previous version can't read, and
    remove that policy: the version's jail net commands would fail on it. Raises when one can't be stopped, or may
    still run on another Podman connection; that one's policy stays. check, if given, runs under each project's lock
    before anything of it stops, so a change that held that lock can refuse the rollback first."""
    import jail_env
    import policy as relay_policy

    def process(folder, preflight):
        if link := state_path_symlink(folder):
            raise ValueError(f'Jail state path must not contain symlinks: {link}')
        shared = folder.name == 'relay'
        name = 'jail-env-' + folder.parent.name if shared else folder.name
        try:
            project = Path((folder / 'project').read_text().strip())
        except (FileNotFoundError, NotADirectoryError):
            if not settle_for_rollback(folder):
                return  # a temporary run that ended meanwhile
            raise ValueError(f'{folder} does not say which project it is for; remove it, then retry') from None
        if shared and jail_env.names(project)[1] != name:
            raise ValueError(f'{folder} belongs to another project than it names ({project})')
        with jail_env.engine_operation(), jail_env.project_lock(project):
            if not settle_for_rollback(folder):
                return
            if check:
                check()
            backend = jail_env.backend()
            checked = relay_policy.pin_engine(backend)
            state = Path(jail_env.DEFAULT_STATE)
            brokers = shared and jail_env.broker_records(*jail_env.home_records(state, folder.parent.name))
            parts = (name, name + '-relay')
            offline = shared and not brokers and not jail_env.inspect(name + '-relay')
            if offline and jail_env.container_mode(jail_env.inspect(name)) == 'none':
                parts = (name + '-relay',)  # its container has no relay, so it stays up
            if stopped_only:
                if any(running_containers(backend, name=c) for c in parts):
                    raise ValueError(
                        f'End {name} on this engine before installing a controller with an older relay policy.'
                    )
                elsewhere = relay_policy.relay_engines(folder)
                if checked[0]:
                    elsewhere.pop(checked[0], None)
                if elsewhere:
                    raise ValueError(
                        f'Stop all copies, then run jail stop --confirm-all-engines-stopped {shlex.quote(str(project))}'
                    )
                if preflight:
                    return
            if len(parts) == 2 and (brokers or any(jail_env.inspect(c) for c in parts)):
                print(f'jail: stopping {name} for {project}', file=sys.stderr)
                if shared:
                    jail_env.stop(project, state, report=False)
                else:
                    for container in (name, name + '-relay'):
                        backend.remove_container(container, force=True, timeout=5, check=False)
            left = [c for c in parts if running_containers(backend, name=c) or jail_env.inspect(c)]
            if left:
                raise ValueError(f'{", ".join(left)} could not be stopped and removed; do that, then retry')
            if shared:
                relay_policy.forget_engine(folder, backend, checked)
            # A temporary run's own engine stays on record until its networks are gone too (stop_relay).
            elsewhere = relay_policy.relay_engines(folder)
            if not shared and checked[0]:
                elsewhere.pop(checked[0], None)
            if elsewhere:
                where = ', '.join(sorted(c or 'one Jail could not identify' for c in elsewhere.values()))
                how = f'jail stop --connection CONNECTION {shlex.quote(str(project))}' if shared else 'end that run'
                raise ValueError(
                    f'{name} was also started on another Podman connection ({where}) and may still run there. On that '
                    f'connection: {how}, then retry. If nothing of it runs there any more, because that engine is gone or '
                    f'only changed address, stop all copies and run jail stop --confirm-all-engines-stopped {shlex.quote(str(project))}'
                )
            if not shared:
                stop_relay(name)  # its networks and its folder, which until nothing is left is how a retry finds it
                if folder.exists():
                    raise ValueError(f'{name} could not be removed completely; see above, then retry')
            # Of a relay that is gone, and first: without its policy a retry no longer finds this folder.
            (folder / relay_policy.FORM_NAME).unlink(missing_ok=True)
            (folder / 'policy.json').unlink(missing_ok=True)

    folders = rollback_folders()
    if stopped_only:
        for folder in folders:
            process(folder, preflight=True)
    for folder in folders:
        process(folder, preflight=False)


@contextlib.contextmanager
def suffix_change(target):
    """Around a save that can name a suffix: the lock a rollback switches versions under, so a version that can't read
    the rule never finds it saved after its check."""
    import jail_env
    import policy

    if not any(host.startswith('*.') for host, *_ in policy.targets(target)):
        yield
        return
    with launch_lock():
        jail_env.require_current_controller()
        yield


def policy_command(args):
    import policy as relay_policy

    # A deleted project's saved rules can still be dropped, also when its path is a link by now: the path on record
    # names the rules file, and nothing at that path is opened.
    if args.action == 'drop':
        own = relay_policy.rules_path(args.project)
        recorded = own.is_file() and relay_policy.read_rules(own)['project'] == args.project
        project = Path(args.project) if recorded else plain(args.project)
    else:
        project = policy_project(args.project)
    if args.action in ('allow', 'deny', 'drop') and (link := state_path_symlink(data_dir())):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    if args.action == 'allow':
        import cli

        if getattr(args, 'blocked', False):
            try:
                return allow_blocked(project, args.duration)
            except ValueError as exc:
                raise ValueError(printable(exc)) from exc
        profile = cli.project_profile(project)
        refuse_strict(project, profile)
        seconds = relay_policy.duration(args.duration) if args.duration else None
        with suffix_change(args.target):
            rows = relay_policy.allow(project, args.target, seconds)
        refresh_policy(project, check_shared=True)
        until = f' for {args.duration}' if seconds else ''
        print(f'jail: allowed {", ".join(f"{h}:{p}" for h, p, _ in rows)}{until} for {project}', file=sys.stderr)
    elif args.action == 'deny':
        with suffix_change(args.target):
            rows = relay_policy.deny(project, args.target, remove=args.remove)
        refresh_policy(project, check_shared=True)
        print(
            f'jail: {"removed the deny for" if args.remove else "denied"} {", ".join(f"{h}:{p}" for h, p, _ in rows)} for {project}',
            file=sys.stderr,
        )
    elif args.action == 'drop':
        rows = relay_policy.drop(project, args.target)
        refresh_policy(project, check_shared=True)
        print(f'jail: dropped {", ".join(f"{h}:{p} ({what})" for h, p, what in rows)} for {project}', file=sys.stderr)
    if args.action in ('allow', 'deny', 'drop'):
        if args.action != 'drop':
            note_offline(project)
        return 0
    if args.action == 'policy':
        return show(project, args.json)
    if args.action == 'log':
        return log(project, args.json)
    if args.action == 'mode':
        return switch_mode(project, args.mode, args.yes)
    return blocked(project, args.json)


def refuse_strict(project, profile):
    import config

    if config.network_strict(profile):
        raise ValueError(
            f'profile {profile} of {project} sets network_strict, so only its own presets and allow_hosts apply; '
            f'add the host there ({config.path()}), or use another profile'
        )


def offline_reason(profile):
    import config

    if config.network_mode(profile) != 'none':
        return None
    return (
        f'profile {profile} sets network_mode = "none", so its shared container has no relay from its next start '
        'on; only temporary runs with a relay use these rules'
    )


def note_offline(project):
    import cli

    if reason := offline_reason(cli.project_profile(project)):
        print(f'jail: {reason}', file=sys.stderr)


BLOCKED_SHOWN = 20


def allow_blocked(project, duration):
    """Show the hosts the project's relays refused recently and grant the ones the operator picks by number. The names
    are the agent's, so each is validated like a typed one, and nothing is granted without a pick at a terminal."""
    import cli
    import config
    import policy as relay_policy

    def checked_profile():
        profile = cli.project_profile(project)
        refuse_strict(project, profile)
        if reason := offline_reason(profile):
            raise ValueError(reason)
        return profile

    profile = checked_profile()
    seconds = relay_policy.duration(duration) if duration else None
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError('jail net allow --blocked asks which hosts to allow, so it needs a terminal; name one instead')
    relays = views(project)
    offered, denied, skipped = pickable(project)
    if config.network_mode(profile) == 'open' or any(mode == 'open' for _, _, _, mode, _, _ in relays):
        print(
            'Open mode already allows every public hostname on port 443 that is not denied. A grant there only adds '
            'another port, and it also applies when this project runs in relay mode.'
        )
    for kind, _, _, _, _, strict in relays:
        if strict:
            print(f'The {printable(kind)} is strict: it leaves grants out until it is replaced.')
    for host, port, by in denied[:BLOCKED_SHOWN]:
        print(f'{host}:{port}  denied (by jail net deny {printable(by)}); run jail net deny --remove first')
    if len(denied) > BLOCKED_SHOWN:
        print(f'{len(denied) - BLOCKED_SHOWN} more denied ones are not shown; see jail net blocked')
    if skipped:
        print(f'{skipped} more: not a public hostname, or refused for what no grant changes; see jail net blocked')
    if not offered:
        print('jail: no refused host to allow', file=sys.stderr)
        return 0
    print(f'Refused recently in {printable(project)}. The agent chose these names:')
    shown = offered[:BLOCKED_SHOWN]
    catalog = relay_policy.presets()[1]
    for number, (host, port, count) in enumerate(shown, 1):
        print(f'{number:3}) {host}:{port}  x{count}' + ''.join(f'\n       {w}' for w in warnings(host, port, catalog)))
    if len(offered) > len(shown):
        print(f'{len(offered) - len(shown)} older ones are not shown; see jail net blocked')
    sys.stdout.flush()
    cli.drop_typed()  # a number typed before the whole list was up picks nothing
    lasts = f'for {duration}' if seconds else 'until you deny them'
    try:
        answer = input(f'Allow which, {lasts}? Numbers separated by spaces, Enter for none: ')
    except EOFError:
        answer = ''
    picks = answer.replace(',', ' ').split()
    if not all(re.fullmatch('[0-9]{1,3}', n) and 1 <= int(n) <= len(shown) for n in picks):
        raise ValueError(f'answer with numbers from 1 to {len(shown)}; nothing was allowed')
    if not picks:
        print('jail: nothing was allowed', file=sys.stderr)
        return 0
    checked_profile()  # again: the question may have waited a long time
    allowed, failed = [], []
    with cli.no_interrupts():  # so what is saved is also reported
        for n in dict.fromkeys(int(n) for n in picks):
            host, port, _ = shown[n - 1]
            try:  # a deny made meanwhile still wins
                relay_policy.allow(project, f'{host}:{port}', seconds)
                allowed.append(f'{host}:{port}')
            except (OSError, ValueError) as exc:
                failed.append(str(exc))
        if allowed:
            until = f' for {duration}' if seconds else ''
            print(f'jail: allowed {", ".join(allowed)}{until} for {printable(project)}', file=sys.stderr)
        for reason in failed:
            print(f'jail: not allowed: {printable(reason)}', file=sys.stderr)
    if allowed:
        try:
            refresh_policy(project, check_shared=True)
        except KeyboardInterrupt:
            print(
                'jail: stopped before every running relay had that; the next jail net change or start tells them',
                file=sys.stderr,
            )
            raise
    return 1 if failed else 0  # each refused pick is reported above


def pickable(project):
    """([(host, port, count)] a grant could let through, [(host, port, source)] the operator denied, how many more
    there are), newest first. Without those a saved grant already covers."""
    import policy as relay_policy

    rules, now = relay_policy.load(project), time.time()
    grants = [g for g in rules['grants'] if not g['expires'] or g['expires'] > now]
    offered, denied, skipped = [], [], 0
    for r in reversed(refusals(project)):
        try:
            host, port = relay_policy.host_port(f'{r["host"]}:{r["port"]}')
        except ValueError:
            skipped += 1
            continue
        if r['reason'] != 'destination denied':
            skipped += 1
        elif deny := relay_policy.denied(rules, host, port):
            denied.append((host, port, deny['source']))
        elif not any(g['port'] == port and relay_policy.covers(relay_policy.name(g), host) for g in grants):
            offered.append((host, port, r['count']))
    return offered, denied, skipped


def warnings(host, port, table):
    """What the operator should know before allowing a host, from the reviewed presets and the name itself."""
    import policy as relay_policy

    rows = [d for preset in table.values() for d in preset['destinations']]
    known = [d for d in rows if relay_policy.covers(relay_policy.name(d), host) and d.get('port', 443) == port]
    found = []
    if port != 443:
        found.append(f'port {port}, not 443')
    if not known:
        found.append('not in any reviewed preset')
    if any(d.get('user_content') for d in known):
        found.append('user content: anyone can publish there')
    if any(label.startswith('xn--') for label in host.split('.')):
        found.append('international name in its encoded form: it can look like another one')
    return found


def views(project):
    """What each running relay of the project allows, and whether its shared container runs without one; with nothing
    running, what the next shared start would allow."""
    import config
    import jail_env
    import policy as relay_policy

    require_current_shared_relay(project)

    def up(name):
        try:
            return not jail_env.stopped(name)
        except FileNotFoundError:
            if jail_env.engine_offline():
                return False
            raise

    rows, now = [], time.time()
    tag, name, *_ = jail_env.names(project)
    if up(name) and jail_env.container_mode(jail_env.inspect(name)) == 'none':
        strict = jail_env.started_mode(project, jail_env.DEFAULT_STATE)[1]
        rows.append(('shared container', jail_env.last_profile(jail_env.DEFAULT_STATE, tag), [], 'none', False, strict))
    for d in live_policy_dirs(project):
        relay = jail_env.names(project)[2] if d.name == 'relay' else d.name + '-relay'
        if not up(relay):
            continue  # a stopped container's last policy says nothing about what the next start allows
        compiled = relay_policy.read_compiled(d)
        current = [r for r in compiled['destinations'] if r.get('expires') is None or r['expires'] > now]
        kind = 'shared container' if d.name == 'relay' else f'one-off {d.name}'
        refuses = relay_policy.refuses_all(d)
        rows.append(
            (kind, compiled.get('profile'), [] if refuses else current, compiled['mode'], refuses, is_strict(compiled))
        )
    if not rows:
        import cli

        profile = cli.project_profile(project)
        configured = config.allow_hosts(project)
        extra = configured if configured is not None else (jail_env.saved(project, jail_env.DEFAULT_STATE) or ((),))[0]
        mode = config.network_mode(profile)
        compiled = relay_policy.compile(project, extra, profile=profile)
        allowed = [] if mode == 'none' else compiled['destinations']
        rows.append(('next start (nothing running)', profile, allowed, mode, False, is_strict(compiled)))
    return rows


def is_strict(compiled):
    return bool(compiled.get('strict')) and compiled['mode'] != 'open'


def switched(project, kind, mode):
    """{'started': mode, 'next_start': mode} for a running shared relay that jail net mode switched, else {}."""
    import config
    import jail_env

    if kind != 'shared container' or mode == 'none':
        return {}
    state = Path(jail_env.DEFAULT_STATE)
    name = jail_env.names(project)[1]
    started = jail_env.container_mode(jail_env.inspect(name)) or jail_env.started_mode(project, state)[0]
    if started == mode:
        return {}
    import cli

    return {'started': started, 'next_start': config.network_mode(cli.project_profile(project))}


def show(project, as_json=False):
    import policy as relay_policy

    rows, flagged = views(project), relay_policy.user_content()
    denies = relay_policy.load(project)['denies']
    rows = [(k, p, [marked(d, flagged) for d in dests], m, r, s) for k, p, dests, m, r, s in rows]
    if as_json:
        relays = [
            {
                'relay': k,
                'profile': p,
                'mode': m,
                **switched(project, k, m),
                'strict': s,
                'destinations': d,
                'refuses_all': r,
            }
            for k, p, d, m, r, s in rows
        ]
        print(json.dumps({'destinations': rows[0][2], 'denies': denies, 'relays': relays}, indent=2))
        return 0
    now = time.time()
    for kind, profile, destinations, mode, refuses, strict in rows:
        change = switched(project, kind, mode)
        if len(rows) > 1 or kind.startswith('next') or mode != 'relay' or strict or change:
            detail = f', network mode {mode}' + (', strict: no saved grants or project hosts' if strict else '')
            if change:
                detail += f' (started in {change["started"]}; next start uses {change["next_start"]})'
            print(f'# {kind}' + (f', profile {profile}' if profile else '') + detail)
        if refuses:
            print('refuses all traffic: it is from an earlier Jail and cannot deny subdomains; stop it and start again')
        if mode == 'none':
            print('no relay and no route out')
        if mode == 'none' or refuses:
            continue
        if mode == 'open':
            print('any public hostname:443')
        for d in sorted(destinations, key=lambda d: (relay_policy.name(d).removeprefix('*.'), d['port'])):
            left = f'  (expires in {int((d["expires"] - now) // 60) + 1} min)' if d.get('expires') else ''
            mark = '  (user content: anyone can publish there)' if d.get('user_content') else ''
            print(f'{relay_policy.name(d)}:{d["port"]}{left}{mark}')
    where = ' in runs with a relay' if all(mode == 'none' for _, _, _, mode, _, _ in rows) else ''
    for d in denies:
        print(f'{relay_policy.name(d)}:{d["port"]}  (denied{where})')
    return 0


def marked(row, flagged):
    """The row, with user_content when a preset marks its destination, whichever source allows it here."""
    import policy as relay_policy

    name = relay_policy.name(row)
    hit = any(port == row['port'] and relay_policy.covers(rule, name) for rule, port in flagged)
    return {**row, 'user_content': True} if hit else row


def refusals(project):
    """Recent destinations the project's relays refused, newest last."""
    import jail_env

    names = [jail_env.names(project)[2]] + [d.name + '-relay' for d in live_policy_dirs(project) if d.name != 'relay']
    seen = {}
    backend = engine_mod.default_engine(runner=docker)
    for name in names:
        stdout, stderr = backend.logs(name, tail=2000)
        for position, line in enumerate(stderr.splitlines() + stdout.splitlines()):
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
            count, last = seen.get(key, (0, (0, 0)))
            seen[key] = (count + 1, max(last, (int(row.get('time', 0)), position)))  # the relay logs whole seconds
    return [
        {'host': h, 'port': p, 'reason': r, 'count': c, 'last': t}
        for (h, p, r), (c, (t, _)) in sorted(seen.items(), key=lambda kv: kv[1][1])
    ]


def blocked(project, as_json=False):
    """Recent destinations the project's relays refused, newest last, with the command that would allow each."""
    import jail_env

    rows = refusals(project)
    if as_json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print('jail: nothing blocked recently', file=sys.stderr)
        if jail_env.container_mode(jail_env.inspect(jail_env.names(project)[1])) == 'none':
            print('jail: a container without a relay has nothing that records what it tried', file=sys.stderr)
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


def log(project, as_json=False):
    """Tunnels the project's relays admitted in open mode, and their mode rows, oldest first, from the log files
    they leave on the host."""
    import policy as relay_policy

    folder = relay_policy.log_dir(project)
    if link := state_path_symlink(folder):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    rows = []
    relays = {m[1] for p in folder.glob('*.jsonl*') if (m := re.fullmatch(r'([A-Za-z0-9-]+)\.jsonl(?:\.1)?', p.name))}
    for relay in sorted(relays):
        latest = 0
        for line in log_lines(folder / f'{relay}.jsonl'):
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict):
                continue
            counts = ('bytes_in', 'bytes_out') if row.get('event') == 'close' else ()
            # A relay writes these, so anything else isn't shown: only these fields, of these types, reach the terminal.
            if row.get('event') == 'mode' and row.get('mode') in ('relay', 'open') and type(row.get('time')) is int:
                fields = ('time', 'event', 'mode')
            elif (
                row.get('event') in ('open', 'close')
                and re.fullmatch(r'[0-9a-f]{12}', str(row.get('tunnel', '')))
                and re.fullmatch(r'[a-z0-9.-]{1,253}', str(row.get('host', '')))
                and all(type(row.get(k)) is int for k in ('time', 'port', *counts))
            ):
                fields = ('time', 'event', 'tunnel', 'host', 'port', *counts)
            else:
                continue
            # Each relay's own order holds, also when the clock was set back between two rows.
            latest = max(latest, row['time'])
            rows.append((latest, {k: row[k] for k in fields} | {'relay': relay}))
    rows = [row for _, row in sorted(rows, key=lambda r: r[0])]
    if as_json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print(
            'jail: no logged connections; a tunnel is logged when the relay admits it in open mode, and its close row '
            'follows even after a switch back',
            file=sys.stderr,
        )
        return 0
    for r in rows:
        when = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['time']))
        if r['event'] == 'mode':
            print(f'{when}  mode   {r["mode"]}  ({r["relay"]})')
            continue
        counts = f'  received {r["bytes_in"]}, sent {r["bytes_out"]} bytes' if r['event'] == 'close' else ''
        print(f'{when}  {r["event"]:5}  {r["host"]}:{r["port"]}{counts}  ({r["relay"]} {r["tunnel"]})')
    return 0


def log_lines(path):
    """The lines of a relay's older file, then its current one. The current one is opened first: if the relay rotates
    in between, the older file is that same file, read once, instead of neither."""
    lines, seen = [], set()
    for p in (path, path.with_name(path.name + '.1')):
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            continue
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f'{p} must be a regular file')
            if (info.st_dev, info.st_ino) not in seen:
                seen.add((info.st_dev, info.st_ino))
                lines = stream.read().decode(errors='replace').splitlines() + lines
    return lines


# ---- jail net mode ----------------------------------------------------------------------------------------------

MODE_WAIT = 5.0  # seconds the relay has to confirm a switch with its mode row
MODE_ATTEMPTS = 3  # how often the container may change under a confirmation before the command gives up


def show_mode(project):
    """The mode the shared container started in, the one its relay runs in now, and the one its next start uses."""
    import cli
    import config
    import jail_env

    state = Path(jail_env.DEFAULT_STATE)
    tag, name, relay, *_ = jail_env.names(project)
    started = jail_env.container_mode(jail_env.inspect(name)) or jail_env.started_mode(project, state)[0]
    profile = cli.project_profile(project)
    if jail_env.stopped(name):
        print('shared container  not running')
    else:
        print(f'started           {started}')
        if started == 'none':
            live = 'none (no relay)'
        elif jail_env.stopped(relay):
            live = 'unknown: its relay is not running'
        else:
            live = jail_env.live_mode(project, state) or 'unknown: its relay has no readable policy'
            if live != started and live in ('relay', 'open'):
                live += ' (switched with jail net mode)'
        print(f'live              {live}')
    print(f'next start        {config.network_mode(profile)} (profile {printable(profile)})')
    return 0


def mode_checks(project, target, identity):
    """Everything that refuses a switch to target, checked again under the lock. Returns what the confirmation
    describes, or None when the relay already runs in target mode."""
    import config
    import jail_env
    import policy as relay_policy

    state = Path(jail_env.DEFAULT_STATE)
    tag, name, relay, *_ = jail_env.names(project)
    folder = state / tag / 'relay'
    info = jail_env.inspect(name)
    started, started_strict = jail_env.started_mode(project, state)
    # The container's own label first: the start record falls back to relay when it can't be read, and a start on
    # another engine can rewrite it.
    started = jail_env.container_mode(info) or started
    if target == 'none' or started == 'none':
        raise ValueError(
            'jail net mode switches a running relay between relay and open; '
            + (
                'this container started in none, so it has no relay. '
                if started == 'none'
                else 'none needs a container without a relay. '
            )
            + 'Set network_mode in config.toml, then jail stop and start again'
        )
    if not info or not info.get('State', {}).get('Running') or jail_env.stopped(relay):
        raise ValueError(
            f'the shared container of {printable(project)} is not running, and jail net mode switches only a running '
            'one. To start it in another mode, set network_mode in config.toml; for a single run, add --network open '
            '--temp'
        )
    profile = jail_env.last_profile(state, tag) or 'default'
    try:
        compiled = relay_policy.read_compiled(folder)
    except (OSError, ValueError) as exc:
        raise ValueError(
            f'the running relay has no readable policy ({exc}); stop the project and start it again'
        ) from exc
    if (
        config.network_strict(profile)
        or compiled.get('strict')
        or jail_env.relay_strict(project, state, started_strict)
    ):
        raise ValueError(
            f'profile {printable(profile)} or the running relay is strict (network_strict), so jail net mode leaves it '
            f'as it is, in {compiled["mode"]} mode; stop and start the project to apply the profile'
        )
    if started == 'open' and target == 'relay':
        raise ValueError(
            'this container started in open mode; this version switches only containers that started in relay mode. '
            'Set network_mode = "relay" in config.toml, then jail stop and start again'
        )
    relay_policy.refuse_other_engines(folder, identity)
    relay_info = jail_env.inspect(relay) or {}
    logged = any(m.get('Destination') == '/run/relay-log' for m in relay_info.get('Mounts') or [])
    if not logged or relay_policy.relay_schema(folder) < 4:
        raise ValueError(
            'the running relay started before Jail could switch modes. Stop and start the project once (jail stop, then '
            'start it), then retry'
        )
    # The policy alone can be one a switch published and the relay never confirmed: only the relay's row for this very
    # file says it reads it.
    if compiled['mode'] == target and mode_row(project, target, policy_digest(folder)):
        return None
    return {'engine': identity, 'workload': (info.get('Id'), relay_info.get('Id')), 'started': started}


def running_now(project):
    """What the confirmation lists: (processes, Remote Control tools, whether the desktop apps are on)."""
    import jail_env

    state = Path(jail_env.DEFAULT_STATE)
    processes = jail_env.session_processes(jail_env.names(project)[1])
    return processes, jail_env.remote_tools(state, project), jail_env.apps_enabled(project, state)


def confirm_open(project, running):
    """Show what open mode changes for everything already running, and ask. Nothing is held while it waits."""
    import cli
    import config

    processes, remote, apps = running
    profile = cli.project_profile(project)
    print(f'Switch the running container of {printable(project)} to open mode.')
    if processes is None:
        print('Running in it: process list unavailable')
    elif processes:
        print('Running in it now, and switched with it:')
        for pid, command in processes:
            print(f'  {printable(pid)}  {printable(command)}')
    else:
        print('Running in it: nothing besides its SSH server')
    print(f'Remote Control: {", ".join(sorted(remote)) or "off"}')
    print(f'Desktop apps:   {"on" if apps else "off"}')
    print(
        'Open mode lets every process in the container reach any public hostname on port 443 that is not denied, and '
        'upload anything the agent can read. Denies still apply.'
    )
    print(
        'Tunnels opened from now on are logged (jail net log). Every session in the container already sends Node\'s '
        'own fetch through the relay, so running sessions are switched too.'
    )
    print(
        f'The next start returns to the profile\'s mode ({config.network_mode(profile)}). To keep open mode for every '
        f'project of profile {printable(profile)}, set network_mode = "open" under [profiles.{printable(profile)}] in '
        f'{config.path()}.'
    )
    sys.stdout.flush()
    cli.drop_typed()
    try:
        answer = input('Switch to open mode? [y/N] ')
    except EOFError:
        answer = ''
    return answer.strip().lower() in ('y', 'yes')


def mode_rows(project):
    """The shared relay's mode rows, oldest first."""
    import policy as relay_policy

    rows = []
    for line in log_lines(relay_policy.log_dir(project) / 'shared.jsonl'):
        if '"mode"' not in line:  # polled while the lock is held: most rows are tunnels, never parsed here
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and row.get('event') == 'mode':
            rows.append(row)
    return rows


def policy_digest(folder):
    import policy as relay_policy

    return hashlib.sha256((Path(folder) / relay_policy.POLICY_NAME).read_bytes()).hexdigest()


def mode_row(project, target, digest):
    """Whether the shared relay has logged a mode row for this very policy (its SHA-256) in target mode. A digest is
    of a policy with its own generation time, so no older row can match, and no clocks are compared."""
    return any(row.get('mode') == target and row.get('policy') == digest for row in mode_rows(project))


def switch_mode(project, target, yes=False):
    """jail net mode [TARGET]: switch the running shared container's relay between relay and open mode. Only its
    compiled policy changes: the relay reads the mode from it, and the next start publishes the profile's mode."""
    import jail_env
    import policy as relay_policy

    if target is None:
        return show_mode(project)
    if target not in ('open', 'relay', 'none'):
        raise ValueError(f'jail net mode takes open or relay, not {printable(target)}')
    if link := state_path_symlink(data_dir()):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    state = Path(jail_env.DEFAULT_STATE)
    tag, _, relay, *_ = jail_env.names(project)
    folder = state / tag / 'relay'
    ask = target == 'open' and not yes
    for _ in range(MODE_ATTEMPTS):
        with jail_env.engine_operation():
            seen = mode_checks(project, target, relay_policy.engine_id(jail_env.backend())[0])
            if seen and ask and (not sys.stdin.isatty() or not sys.stdout.isatty()):
                raise ValueError(
                    'switching to open mode asks first, so it needs a terminal; pass --yes to switch without asking'
                )
            running = running_now(project) if seen and ask else None
        if seen is None:
            print(f'jail: the shared container of {printable(project)} already runs in {target} mode', file=sys.stderr)
            return 0
        if ask and not confirm_open(project, running):
            print('jail: nothing was switched', file=sys.stderr)
            return 1
        with jail_env.engine_operation(), jail_env.project_lock(project):
            backend = jail_env.backend()
            identity = relay_policy.pin_engine(backend)[0]
            again = mode_checks(project, target, identity)
            if again is None:
                print(
                    f'jail: the shared container of {printable(project)} already runs in {target} mode', file=sys.stderr
                )
                return 0
            if (again['engine'], again['workload']) != (seen['engine'], seen['workload']):
                print('jail: the container or its engine changed while you were asked; checking again', file=sys.stderr)
                continue
            require_current_shared_relay(project)
            compiled = relay_policy.read_compiled(folder)
            # An earlier switch that timed out can have published it already: its file is still the one to confirm.
            if compiled['mode'] != target:
                last = jail_env.saved(project, state)
                relay_policy.publish(
                    folder,
                    project,
                    last[0] if last else (),
                    compiled.get('profile'),
                    mode=target,
                    schema=relay_policy.relay_schema(folder),
                    kept=compiled.get('presets'),
                )
                published = relay_policy.read_compiled(folder)
                if published['mode'] != target:
                    raise ValueError(
                        f'the profile turned strict (network_strict) while Jail switched it, so the relay stays in '
                        f'{published["mode"]} mode; stop and start the project to apply the profile'
                    )
            relay_policy.verify_mounted(folder, relay, backend)
            digest = policy_digest(folder)
            deadline = time.monotonic() + MODE_WAIT
            while not mode_row(project, target, digest):
                if time.monotonic() > deadline:
                    message = (
                        f'the policy for {target} mode is published, but the relay has not confirmed it within '
                        f'{MODE_WAIT:g} seconds; see jail net mode and jail net log'
                    )
                    if target == 'open':
                        message += (
                            '. The relay may already allow open-mode traffic. Run jail net mode relay to switch back '
                            'or jail stop to stop the project'
                        )
                    raise ValueError(message)
                time.sleep(0.1)
        until = ' until its next start' if target != again['started'] else ''
        print(f'jail: the shared container of {printable(project)} now runs in {target} mode{until}', file=sys.stderr)
        return 0
    raise ValueError('the container kept changing while Jail checked it; nothing was switched, run the command again')

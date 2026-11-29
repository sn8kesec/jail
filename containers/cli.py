"""The jail CLI's verbs status, profile, net, apps, remote and connect."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import config
from paths import checked_workspace, outside_credentials, outside_protected, plain


def state_dir():
    import jail_env

    return Path(jail_env.DEFAULT_STATE)


# ---- jail status -------------------------------------------------------------------------------------


def status(args):
    import jail_env

    project = plain(args.project)
    info = jail_env.status(project, state_dir())
    last = jail_env.saved(project, state_dir())
    chosen, source = config.profile_for(project)
    if args.json:
        print(json.dumps({**info, 'profile': last[2] if last else None, 'configured_profile': chosen}, indent=2))
        return 0
    lines = [
        f'project        {info["project"]}',
        f'container      {"running" if info["running"] else "stopped"} ({info["container"]})',
        f'profile        {last[2] if last else "(never started)"}',
    ]
    if chosen and (not last or chosen != last[2]):
        lines.append(f'               next start uses {chosen} (from config.toml, {source})')
    lines += [
        f'desktop apps   {"on" if info["desktop_apps"] else "off"}',
        f'remote control {", ".join(info["remote_control"]) or "off"}',
    ]
    print('\n'.join(lines))
    return 0


def project_profile(project):
    """The profile a project's shared container starts with next: config.toml, else the last one, else default."""
    import jail_env

    chosen = config.profile_for(project)[0]
    return chosen or (jail_env.saved(project, state_dir()) or ((), None, 'default'))[2]


# ---- jail profile ------------------------------------------------------------------------------------


def known_profiles():
    from profiles import broker_profile_homes

    homes = state_dir().parent / 'homes'
    on_disk = {p.name for p in homes.iterdir() if p.is_dir() and not p.is_symlink()} if homes.is_dir() else set()
    data = config.load() or {'profiles': {}, 'default': None, 'projects': {}}
    return (
        sorted({'default'} | on_disk | broker_profile_homes(state_dir()).keys() | set(data['profiles'])),
        on_disk,
        data,
    )


def profile(args):
    if args.profile_action == 'list':
        names, on_disk, data = known_profiles()
        for name in names:
            marks = [
                m
                for m, on in (
                    ('default', name == (data['default'] or 'default')),
                    ('home created', name in on_disk),
                    ('in config.toml', name in data['profiles']),
                )
                if on
            ]
            print(f'{name:20} {", ".join(marks)}')
        return 0
    if args.profile_action == 'show':
        from profiles import broker_profile_homes

        names, on_disk, data = known_profiles()
        if args.name not in names:
            raise ValueError(f'no profile named {args.name}; see: jail profile list')
        import jail_env

        settings = config.profile_settings(args.name)
        projects = [p for p, entry in data['projects'].items() if entry['profile'] == args.name]
        print(f'profile        {args.name}')
        print(
            f'home           {state_dir().parent / "homes" / args.name}{"" if args.name in on_disk else " (not created yet)"}'
        )
        if broker_homes := broker_profile_homes(state_dir()).get(args.name):
            print(f'broker homes   {len(broker_homes)} dedicated to individual project grants')
        print(
            f'privacy        {settings["privacy"] or "from the profile settings (standard unless JAIL_STRICT_PRIVACY)"}'
        )
        print(f'chatgpt pin    {settings["workspace"] or "none"}')
        print(f'network        {", ".join(settings["network"]) if settings["network"] else "the default presets"}')
        print(f'github app     {settings["github_app"] or "default"}')
        remote = jail_env.profile_remote(state_dir(), args.name)
        print(
            f'remote control {"on in some of its projects: " + ", ".join(remote) if remote else "off"} (per project: jail status)'
        )
        print(f'projects       {", ".join(projects) or "none mapped"}')
        return 0
    if args.profile_action == 'new':
        if args.name in ((config.load() or {}).get('profiles') or {}):
            raise ValueError(f'profile {args.name} is already in {config.path()}')
        files = seed_files(args.settings_dir) if args.settings_dir else {}  # read everything before changing anything
        home = make_home(args.name)
        seed(home, files)  # each file lands whole or not at all; a retry fills in what's missing
        config.add_profile(args.name)  # last, so a failure above leaves nothing that blocks a retry
        print(f'jail: created profile {args.name} ({home}); use it with: jail profile use {args.name}', file=sys.stderr)
        return 0
    # use
    project = plain(args.project)
    config.use_profile(project, args.name)
    print(
        f'jail: {project} now uses profile {args.name}; it applies at the next start (jail stop, then jail claude)',
        file=sys.stderr,
    )
    return 0


def make_home(name):
    import jail_env

    home = jail_env.home_dir(state_dir(), name)
    home.mkdir(parents=True, exist_ok=True, mode=0o700)
    return home


SEEDS = {'settings.json': '.claude/settings.json', 'config.toml': '.codex/config.toml'}


def seed_files(folder):
    """The native settings in a --settings-dir folder, read the safe way. The folder may be writable by a
    container, so it's opened one component at a time from / with O_NOFOLLOW (a component swapped for a
    symlink after the checks is refused), and each file is read relative to that descriptor, also with
    O_NOFOLLOW, and must be a regular file."""
    from profiles import open_dir, read_profile

    folder = plain(folder)
    outside_protected(folder, 'Settings folder')
    outside_credentials(folder, 'Settings folder')
    if not folder.is_dir():
        raise ValueError(f'{folder} is not a folder')
    fd = open_dir('/', folder.relative_to('/'))
    try:
        files = {target: read_profile(fd, name) for name, target in SEEDS.items()}
    finally:
        os.close(fd)
    if all(text is None for text in files.values()):
        raise ValueError(f'{folder} has neither settings.json nor config.toml')
    return {target: text for target, text in files.items() if text is not None}


def seed(home, files):
    """Copy native settings into a profile, as --settings-dir does for one-off runs: only files not there yet."""
    from profiles import read_profile, write_profile

    written = []
    for target, text in files.items():
        if read_profile(home, target) is None:
            write_profile(home, target, text)
            written.append(target)
    return written


# ---- jail net, apps, remote, connect, codex --login ---------------------------------------------------

NET = {'allow': 'allow', 'deny': 'deny', 'show': 'policy', 'blocked': 'blocked'}


def net(args, policy_command):
    args.action = NET[args.net_action]
    return policy_command(args)


def apps(args):
    import jail_env

    project = plain(args.project)
    if args.apps_action == 'on':
        return jail_env.run('codex', project, apps=True, profile=args.profile)
    return jail_env.main(['off', '--project', str(project)])


def remote(args):
    import jail_env

    tools = ['--tool', args.tool] if args.tool else []
    return jail_env.main([f'remote-{args.remote_action}', '--project', str(plain(args.project)), *tools])


def connect(args):
    import jail_env

    return jail_env.main(
        ['connect', '--project', args.project, *(['--state-dir', args.state_dir] if args.state_dir is not None else [])]
    )


def login(project, profile, restart=False):
    import jail_env

    project = plain(project)
    if not project.is_dir():
        raise ValueError('Select an existing directory')
    project, project_identity = checked_workspace(project)
    return jail_env.login(project, state_dir(), profile=profile, restart=restart, project_identity=project_identity)

"""The jail CLI's verbs status, profile, image, net, apps, remote and connect."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import signal
import sys
import termios
from pathlib import Path

import config
import hosttools
import ssh_alias
from paths import (
    checked_workspace,
    data_dir,
    hold,
    outside_credentials,
    outside_protected,
    plain,
    printable,
    state_path_symlink,
)


def state_dir():
    import jail_env

    return Path(jail_env.DEFAULT_STATE)


# ---- jail status -------------------------------------------------------------------------------------


def status(args):
    import jail_env
    import worktrees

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
    if info['running'] and info['network_mode'] == 'none':
        lines.append('network        none: no relay and no route out, so no model can be reached')
    elif (
        info['running']
        and info['network_mode']
        and info.get('network_mode_live')
        and info['network_mode_live'] != info['network_mode']
    ):
        lines.append(f'network        {info["network_mode_live"]} (started {info["network_mode"]}; switched)')
    lines += image_lines(info['selected_image'])
    lines += worktrees.status_lines(info['worktrees'])
    lines += [
        f'desktop apps   {"on" if info["desktop_apps"] else "off"}',
        *(
            [
                f'ssh alias      {info["alias"] or "none that SSH reaches"}',
                f'engine         {jail_env.engine_text(info)}',
                f'connection     {info["connection_status"]}',
            ]
            if info['desktop_apps']
            else []
        ),
        f'remote control {", ".join(info["remote_control"]) or "off"}',
    ]
    print('\n'.join(lines))
    return 0


def image_lines(found):
    short = str(found['running'] or '').removeprefix('sha256:')[:12]
    saved = str(found['image'] or '').removeprefix('sha256:')[:12]
    target = found['target'] or '(unreadable)'
    if found['target'] == 'env':
        lines = ['image          env (the one installed with Jail)']
    else:
        lines = [f'image          {target}{f" ({saved})" if found["saved"] else ""}']
    if not found['saved'] and found['target']:
        lines[0] += ', not saved yet'
    if short:
        lines.append(f'               running {short}')
    if found['problem']:
        lines.append(f'               {found["problem"]}')
    if found.get('note'):
        lines.append(f'               {found["note"]}')
    return lines


def image_target(text):
    import images

    try:
        return images.target(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def image(args):
    import images
    import jail_env

    if args.image_action == 'base':
        with jail_env.engine_operation():
            jail_env.ensure_engine()
            print(images.base_image(jail_env, args.variant))
        return 0
    if args.image_action == 'list':
        for name, found, state in images.listed(jail_env):
            print(f'{name:<14} {found[:12] or "-":<12}  {state}')
        return 0
    if args.image_action == 'add':
        record = images.add(jail_env, args.name, args.image)
        print(
            f'jail: recorded {args.name} ({record["image"][:12]}), from the {record["variant"]} image; choose it with: '
            + images.command('image', 'use', args.name),
            file=sys.stderr,
        )
        return 0
    if args.image_action == 'remove':
        images.remove(jail_env, args.name, state_dir())
        print(f'jail: forgot {args.name}; its image is still in the store', file=sys.stderr)
        return 0
    if args.image_action == 'show':
        print('\n'.join(image_lines(jail_env.status(plain(args.project), state_dir())['selected_image'])))
        return 0
    project = plain(args.project)
    if not project.is_dir():
        raise ValueError('Select an existing directory')
    project, project_identity = checked_workspace(project)
    state_dir().mkdir(parents=True, exist_ok=True, mode=0o700)
    chosen = images.use(jail_env, project, state_dir(), args.target, args.restart, project_identity=project_identity)
    running = jail_env.status(project, state_dir())['running']
    what = 'now runs' if running else 'is stopped; its next start runs'
    print(f'jail: {project} {what} {chosen["target"]}', file=sys.stderr)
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
        print(f'network mode   {config.network_mode(args.name)}')
        presets = 'the default presets' if settings['network'] is None else ', '.join(settings['network']) or 'none'
        print(f'network        {presets}')
        print(f'network strict {"yes" if settings["network_strict"] else "no"}')
        if extra := settings["allow_hosts"]:
            print(f'allowed hosts  {", ".join(extra)}')
        if settings['provider_env']:
            file = Path(settings['provider_env']).expanduser()
            there = '' if file.is_file() and not file.is_symlink() else ' (not usable yet)'
            print(f'provider file  {settings["provider_env"]}{there}')
        print(f'github app     {settings["github_app"] or "default"}')
        print(f'image          {settings["image"] or "env"} for a new project')
        print(f'plugins        {", ".join(settings["plugins"] or ()) or "none"}')
        remote = jail_env.profile_remote(state_dir(), args.name)
        print(
            f'remote control {"on in some of its projects: " + ", ".join(remote) if remote else "off"} (per project: jail status)'
        )
        print(f'projects       {", ".join(projects) or "none mapped"}')
        return 0
    if args.profile_action == 'templates':
        for name, entry in config.templates().items():
            print(name)
            print(f'  what   {entry["about"]}')
            print(f'  risk   {entry["risk"]}')
            print(f'  sets   {", ".join(config.setting_line(k, v).strip() for k, v in entry["settings"].items())}')
        print('\nCreate a profile from one with: jail profile new NAME --template TEMPLATE')
        return 0
    if args.profile_action == 'providers':
        for name, entry in config.providers().items():
            print(name)
            print(f'  what   {entry["about"]}')
            print(f'  hosts  {", ".join(entry["hosts"])}')
            print(f'  for    {", ".join(entry["guides"])} (guides read {entry["read"]})')
        print('\nCreate a profile for one with: jail profile new NAME --provider PROVIDER [--template TEMPLATE]')
        return 0
    if args.profile_action == 'new':
        # One at a time, so no other command fills a home between its check and its profile.
        with hold(data_dir() / 'profile-new.lock'):
            return new_profile(args)
    # use
    project = plain(args.project)
    config.use_profile(project, args.name)
    print(
        f'jail: {project} now uses profile {args.name}; it applies at the next start (jail stop, then jail claude)',
        file=sys.stderr,
    )
    return 0


def new_profile(args):
    if args.name in ((config.load() or {}).get('profiles') or {}):
        raise ValueError(f'profile {args.name} is already in {config.path()}')
    # A disk that ignores case would give both names one home.
    if same := next((n for n in known_profiles()[0] if n != args.name and n.lower() == args.name.lower()), None):
        raise ValueError(f'profile {same} differs from {args.name} only in case; use another name')
    # Read once, before anything is created: an unknown or broken template leaves no home behind.
    chosen = config.template(args.template) if args.template is not None else None
    preset = config.provider(args.provider) if args.provider is not None else None
    if preset:
        chosen = config.with_provider(args.name, chosen, preset)
        refuse_leftovers(args.name)
    files = seed_files(args.settings_dir) if args.settings_dir else {}  # read everything before changing anything
    if preset:
        with no_interrupts():  # so one can't come between the home, the profile that names it and their cleanup
            home = create_fresh(args.name, chosen, files)
        print_provider(args.name, home, chosen, preset, files)
        return 0
    home = make_home(args.name)
    seed(home, files)  # each file lands whole or not at all; a retry fills in what's missing
    config.add_profile(args.name, chosen)  # last, so a failure above leaves nothing that blocks a retry
    source = f' from the {chosen["name"]} template' if chosen else ''
    print(
        f'jail: created profile {args.name}{source} ({home}); use it with: jail profile use {args.name}',
        file=sys.stderr,
    )
    return 0


def refuse_leftovers(name):
    """Refuse a profile name with a key file or a home: an old home's settings can name another endpoint, which would
    receive the new key. Nothing there is opened."""
    from profiles import BROKER_HOMES

    key = config.key_file(name)
    path = Path(key).expanduser()
    if os.path.lexists(path):
        raise ValueError(
            f'{key} exists and may hold the key of another provider; move it, or create the profile without '
            f'--provider and add allow_hosts and provider_env = "{key}" by hand'
        )
    if inside := hosttools.agent_folder(path, allow_missing=True):
        raise ValueError(
            f'{key} would be in {inside}, which agents can write; create the profile without --provider '
            'and add allow_hosts and provider_env, with another path, by hand'
        )
    for old in ('homes', BROKER_HOMES, 't3-homes'):
        if os.path.lexists(folder := state_dir().parent / old / name):
            raise ValueError(
                f'{folder} is there already and may hold a sign-in or an endpoint for another provider; use another '
                'name, or check its settings and add allow_hosts and provider_env by hand'
            )


def create_fresh(name, chosen, files):
    """A profile with a home this run made. When it fails, what it made goes again, so a retry is not refused."""
    import jail_env

    home = jail_env.home_dir(state_dir(), name)
    if link := state_path_symlink(home):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    home.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        home.mkdir(mode=0o700)
    except FileExistsError:
        raise ValueError(f'{home} was created meanwhile; run the command again with another name') from None
    made = home.lstat()
    try:
        seed(home, files)
        config.add_profile(name, chosen)
    except BaseException:
        if not configured(name):
            drop_fresh(home, (made.st_dev, made.st_ino), files)
        raise
    return home


def configured(name):
    """Whether config.toml has the profile, as far as anyone can tell."""
    try:
        return name in (config.load() or {}).get('profiles', {})
    except (OSError, ValueError):
        return True


def drop_fresh(home, identity, files):
    """Remove that home's seeded files and its folders as far as nothing else is in them."""
    from profiles import open_dir

    with contextlib.suppress(OSError, ValueError):
        fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != identity:
                return
            for target in files:
                folder, _, file = target.rpartition('/')
                with contextlib.suppress(OSError, ValueError):
                    inner = open_dir(fd, folder)
                    try:
                        with contextlib.suppress(FileNotFoundError):
                            os.unlink(file, dir_fd=inner)
                    finally:
                        os.close(inner)
                    os.rmdir(folder, dir_fd=fd)
        finally:
            os.close(fd)
        drop_home(home, identity)


def print_provider(name, home, chosen, preset, files):
    key, strict = config.key_file(name), chosen['settings'].get('network_strict')
    lines = [
        f'jail: created profile {name} from the {chosen["source"]} ({home})',
        f'Put the key in {key}. It is not there yet, and no session starts until it is:',
        'Do not open ~/secure, or a folder around it, as a project or --input: an agent there could read the key.',
        '  mkdir -p -m 700 ~/secure',
        f'  (umask 077; ${{EDITOR:-vi}} {key})',
        json.dumps(preset['env'], indent=2),
        f'Guide: {preset["guides"]["claude"]}',
    ]
    codex = preset.get('codex_base_url')
    if codex:
        lines += [
            'For Codex, add "OPENAI_API_KEY": "<your key>" to that file. In the provider table of its guide, set',
            f'base_url = "{codex}", env_key = "OPENAI_API_KEY" and wire_api = "responses", and drop any auth command.',
            f'Guide: {preset["guides"]["codex"]}',
        ]
    lines.append("Set model names in the profile's own settings; Jail writes none.")
    if '.claude/settings.json' in files:
        lines.append('An env value in the settings.json you seeded overrides the key file.')
    if strict:
        lines += [
            "Not verified: Claude Code's first start in an empty home may need an Anthropic host, which this profile "
            'refuses. If it stops there, create another profile, under another name, without the sealed template.',
            'A project with the GitHub token broker cannot use this profile.',
        ]
    else:
        lines.append(
            "Without its base URL, Claude Code would send the key to Anthropic, which this profile's rules allow."
        )
        if codex:
            lines.append(
                'Programs that take OPENAI_API_KEY for OpenAI itself would send that key to api.openai.com, which '
                'these rules allow too.'
            )
        lines.append(
            'A project with the GitHub token broker starts in a home of its own; see jail github seed-settings.'
        )
    lines.append(f'Then: jail profile use {name} .')
    print('\n'.join(lines), file=sys.stderr)


def first_profile():
    """On a first install at a terminal with no config.toml, ask once which template the default profile starts from.
    Standard is what Jail does without the file, so it writes nothing. Setup is already done here: whatever goes wrong
    is reported, with what projects start with by then."""
    name, problem = None, ''
    try:
        if os.path.lexists(config.path()) or not sys.stdin.isatty() or not sys.stderr.isatty():
            return
        taken, on_disk, _ = known_profiles()
        chosen = ask_template(on_disk)
        if chosen['name'] != 'standard':
            with no_interrupts():  # so one can't come between the home, the file that names it and their cleanup
                name, home, identity = reserve_home(chosen['name'], taken)
                try:
                    config.start_with(name, chosen)
                except BaseException:
                    if not starts_with(name):
                        drop_home(home, identity)
                    raise
    except (EOFError, KeyboardInterrupt):
        problem = 'no answer' if name is None else 'interrupted'
    except Exception as exc:  # noqa: BLE001 - reported; the install itself is done
        problem = printable(exc)
    # What is on disk decides what is said: a failure can follow the write as well as come before it.
    try:
        why, file = f' ({problem})' if problem else '', printable(config.path())
        if name is not None and starts_with(name):
            print(f'jail: projects now start with profile {name} ({file})', file=sys.stderr)
        elif os.path.lexists(config.path()):
            print(f'jail: projects follow {file}, which is there by now{why}', file=sys.stderr)
        else:
            how = 'To use another template: jail profile new NAME --template TEMPLATE, then set it as [defaults] profile in'
            print(f'jail: kept the standard rules{why}' + (f'. {how} {file}' if problem else ''), file=sys.stderr)
    except (OSError, KeyboardInterrupt):
        pass  # the report is all that is left


def ask_template(on_disk):
    found = config.templates()
    names = sorted(found, key=lambda n: n != 'research')  # what Enter takes comes first
    lines = ['\nWhich template should projects start from? It becomes a new profile, the default in config.toml.']
    for number, name in enumerate(names, 1):
        lines += [f'{number:3}) {name}: {found[name]["about"]}', f'     Risk: {found[name]["risk"]}']
    if on_disk:
        lines.append(
            f'Profiles with a home here ({", ".join(map(printable, sorted(on_disk)))}) keep their sign-ins; the new '
            'profile has its own, and projects with no profile in config.toml move to it.'
        )
    lines.append('Answer with a name or number. standard changes nothing.')
    print(*lines, sep='\n', file=sys.stderr, flush=True)
    drop_typed()  # an Enter typed during the build, or before the whole question was up, is not an answer
    print('[research] ', end='', file=sys.stderr, flush=True)
    answer = input().strip() or 'research'
    if answer.isascii() and answer.isdigit() and len(answer) < 3 and 1 <= int(answer) <= len(names):
        answer = names[int(answer) - 1]
    if answer not in found:
        raise ValueError(f'no template {answer!r}')
    return found[answer]


def drop_typed():
    """Forget what was typed at the terminal so far, before a question whose answer it can't have been."""
    try:
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except termios.error as exc:
        raise ValueError(f'cannot clear what was typed at the terminal: {exc}') from exc


@contextlib.contextmanager
def no_interrupts():
    before = signal.signal(signal.SIGINT, lambda *args: None)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, before)


def reserve_home(template, taken):
    """(profile, home, its device and inode) of a home this run created, named after the template. Never an existing
    home: its sign-ins and history would become every project's."""
    import jail_env

    for name in (template, *(f'{template}-{n}' for n in range(2, 100))):
        if name in taken or os.path.lexists(state_dir().parent / 'homes' / name):
            continue  # whatever is there, a link home_dir refuses included
        home = jail_env.home_dir(state_dir(), name)
        if link := state_path_symlink(home):
            raise ValueError(f'Jail state path must not contain symlinks: {link}')
        home.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            home.mkdir(mode=0o700)
        except FileExistsError:
            continue
        info = home.lstat()
        return name, home, (info.st_dev, info.st_ino)
    raise ValueError(f'profiles named {template} to {template}-99 are all there already')


def drop_home(home, identity):
    """Remove the home this run created, if it is still that folder and empty (rmdir removes no other)."""
    with contextlib.suppress(OSError):
        info = home.lstat()
        if (info.st_dev, info.st_ino) == identity:
            home.rmdir()


def starts_with(name):
    try:
        data = config.load()
    except (OSError, ValueError):
        return False
    return data is not None and data['default'] == name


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

NET = {
    'allow': 'allow',
    'deny': 'deny',
    'show': 'policy',
    'blocked': 'blocked',
    'log': 'log',
    'drop': 'drop',
    'mode': 'mode',
}


def net(args, policy_command):
    args.action = NET[args.net_action]
    return policy_command(args)


def apps(args):
    import jail_env

    project = plain(args.project)
    if args.apps_action == 'on':
        if args.forget:
            raise ValueError('--forget is for jail apps off')
        if args.alias is not None and args.moved_from is not None:
            raise ValueError('choose --alias or --moved-from, not both')
        names = {}
        if args.alias is not None:
            names['alias'] = ssh_alias.check(args.alias)
        if args.moved_from is not None:
            names['moved_from'] = plain(args.moved_from)
        return jail_env.run('codex', project, apps=True, profile=args.profile, **names)
    if args.alias is not None or args.moved_from is not None:
        raise ValueError('--alias and --moved-from are for jail apps on')
    state = state_dir()
    if args.forget and not project.is_dir() and not (state / jail_env.names(project)[0]).is_dir():
        code = 0  # nothing left to turn off, only the name to release
    else:
        code = jail_env.main(['off', '--project', str(project)])
    if args.forget and not code:
        jail_env.forget_alias(project, state.resolve())
    return code


def remote(args):
    import jail_env

    tools = ['--tool', args.tool] if args.tool else []
    return jail_env.main([f'remote-{args.remote_action}', '--project', str(plain(args.project)), *tools])


def connect(args):
    import jail_env

    return jail_env.main(
        ['connect', '--project', args.project, *(['--state-dir', args.state_dir] if args.state_dir is not None else [])]
    )


def login(project, profile, restart=False, network=None):
    import jail_env

    project = plain(project)
    if not project.is_dir():
        raise ValueError('Select an existing directory')
    project, project_identity = checked_workspace(project)
    return jail_env.login(
        project, state_dir(), profile=profile, restart=restart, project_identity=project_identity, network=network
    )

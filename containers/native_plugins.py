"""Manage each harness's own plugin state in the selected Jail profile."""

import argparse

from paths import checked_workspace
from session import PINNED


def operand(value):
    if not value or value.startswith('-'):
        raise argparse.ArgumentTypeError('expected a name or source, not a CLI option')
    return value


def add_parser(actions):
    native = actions.add_parser('native', help='manage Claude Code or Codex plugins in a Jail profile')
    providers = native.add_subparsers(dest='provider', required=True)
    for provider in ('claude', 'codex'):
        harness = providers.add_parser(provider)
        commands = harness.add_subparsers(dest='operation', required=True)
        marketplace = commands.add_parser('marketplace', help='manage plugin catalogs')
        catalogs = marketplace.add_subparsers(dest='catalog_action', required=True)
        for operation, help_text in (
            ('add', 'register a local or remote catalog'),
            ('list', 'show registered catalogs'),
            ('update', 'refresh one catalog or all configured catalogs'),
            ('remove', 'remove a catalog'),
        ):
            parser = catalogs.add_parser(operation, help=help_text)
            if operation == 'add':
                parser.add_argument('target', type=operand, metavar='SOURCE', help='a URL, repository, or path in Jail')
            elif operation != 'list':
                parser.add_argument(
                    'target', type=operand, metavar='MARKETPLACE', nargs='?' if operation == 'update' else None
                )
            profile_options(parser)

        operations = [
            ('install', 'install a plugin from a marketplace'),
            ('list', 'show installed plugins'),
            ('remove', 'uninstall a plugin'),
        ]
        if provider == 'claude':
            operations.append(('update', 'update an installed Claude Code plugin'))
        for operation, help_text in operations:
            parser = commands.add_parser(operation, help=help_text)
            if operation == 'list':
                parser.add_argument('--available', action='store_true', help='include available plugins as JSON')
            else:
                parser.add_argument('target', type=operand, metavar='PLUGIN@MARKETPLACE')
            profile_options(parser)


def profile_options(parser):
    parser.add_argument('--project', default='.', help='project folder (default: current directory)')
    parser.add_argument('--profile', help='use this Jail profile for the command')
    parser.add_argument('--connection')


def command(args):
    import jail_env

    words = [*PINNED[args.provider], 'plugin']
    if args.operation == 'marketplace':
        action = args.catalog_action
        if args.provider == 'codex' and action == 'update':
            action = 'upgrade'
        words.extend(('marketplace', action))
    else:
        action = args.operation
        if args.provider == 'codex' and action == 'install':
            action = 'add'
        words.append(action)
        if args.provider == 'claude' and action != 'list':
            words.extend(('--scope', 'user'))
        if action == 'list' and (args.provider == 'codex' or args.available):
            words.append('--json')
            if args.available:
                words.append('--available')
    if target := getattr(args, 'target', None):
        words.append(target)
    project, project_identity = checked_workspace(args.project)
    return jail_env.run('exec', project, arguments=words, profile=args.profile, project_identity=project_identity)

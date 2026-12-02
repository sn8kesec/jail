"""Run scripts/jail.ps1 and containers/windows.py on a real Windows host: python integration/check_windows.py

Uses a temporary folder for the project and for USERPROFILE. It starts no container and needs no WSL."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'containers'))
import windows

EVERYONE, USERS = 'S-1-1-0', 'S-1-5-32-545'


def command(*words):
    return subprocess.run(list(map(str, words)), capture_output=True, text=True, check=True, timeout=120)


def report(shell, home, *args):
    # A parent PowerShell 7's module path makes Windows PowerShell 5.1 load PowerShell 7's modules, which fail there.
    env = {k: v for k, v in os.environ.items() if k.upper() != 'PSMODULEPATH'}
    run = subprocess.run([shell, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', str(ROOT / 'scripts/jail.ps1'),
                          *map(str, args)], capture_output=True, text=True, timeout=120,
                         env={**env, 'USERPROFILE': str(home)})
    assert run.returncode == 0, run.stdout + run.stderr
    return json.loads(run.stdout)


def grant(path, *grants):
    command('icacls', path, '/reset')  # /grant:r leaves other accounts' rules in place
    command('icacls', path, '/inheritance:r', *[w for g in grants for w in ('/grant:r', g)])


def check(shell, root):
    home, project, link = root / 'home', root / 'app', root / 'link'
    ssh = home / '.ssh'
    for folder in (ssh, project):
        folder.mkdir(parents=True)
    config, key = ssh / 'config', ssh / 'key'
    config.write_text('Host example\n')
    key.write_text('not a key\n')
    user = report(shell, home)['user']
    for path in (ssh, config, key):
        grant(path, f'*{user}:F')

    clean = report(shell, home, '-Project', project, '-Key', key)
    facts, problems, skipped = windows.judge(clean)
    assert not problems and not skipped, (problems, skipped)
    assert f'project in Windows: {project}' in facts, facts
    assert [i['kind'] for i in clean['ssh'] if i['kind'] != 'ancestor'] == ['folder', 'config', 'key'], clean['ssh']
    assert [s['path'] for s in clean['project']['chain']] == [str(p) for p in (*reversed(project.parents), project)]

    # One of each thing the report lists stays a list, in both PowerShells.
    (root / 'bare/.ssh').mkdir(parents=True)
    grant(root / 'bare/.ssh', f'*{user}:F')
    single = report(shell, root / 'bare', '-Project', project.anchor)
    for found in (single['project']['chain'], single['ssh'], single['ssh'][0]['acl']['rules']):
        assert isinstance(found, list) and len(found) == 1, (found, single)

    # Never looked at: a server that would be contacted, WSL that would start, '..' that would hide a folder.
    for path in (r'\\192.0.2.1\share\app', '//192.0.2.1/share/app', r'\\wsl.localhost\absent\home', '//wsl.localhost/absent/home',
                 '/home/me', f'{project}\\..\\app', r'app\..\app', r'C:\NUL', 'C:app', r'\\?\C:\Windows'):
        seen = report(shell, home, '-Project', path, '-Key', path)
        assert not seen['project']['inspected'] and not seen['project']['chain'], (path, seen['project'])
        assert seen['ssh'][-1] == {'path': path, 'kind': 'key', 'inspected': False}, (path, seen['ssh'])
        _, problems, skipped = windows.judge(seen)
        assert len(skipped) == 2 and (problems or path == '/home/me'), (path, problems, skipped)

    file = project / 'file'
    file.write_text('')
    assert windows.judge(report(shell, home, '-Project', file))[1] == [f'{file} is not a folder']

    # A key no one else can read, in a folder where someone else can replace it.
    outside = root / 'outside'
    outside.mkdir()
    other = outside / 'key'
    other.write_text('not a key\n')
    grant(other, f'*{user}:F')
    grant(outside, f'*{user}:F', f'*{USERS}:M')
    problems = windows.judge(report(shell, home, '-Project', project, '-Key', other))[1]
    assert len(problems) == 1 and problems[0].startswith(f'{outside}: {USERS} '), problems
    # Creating files beside the key doesn't touch it.
    grant(outside, f'*{user}:F', f'*{USERS}:(WD)')
    problems = windows.judge(report(shell, home, '-Project', project, '-Key', other))[1]
    assert not problems, problems
    grant(outside, f'*{user}:F')

    # A link above .ssh is reported, and nothing past it is looked at.
    linked_home = root / 'linked-home'
    command('cmd', '/c', 'mklink', '/J', linked_home, home)
    for profile in (linked_home, linked_home / 'below'):
        seen = report(shell, profile, '-Project', project)
        assert [i['path'] for i in seen['ssh']] == [str(linked_home)] and seen['ssh'][0]['acl'] is None, seen['ssh']
        problems = windows.judge(seen)[1]
        assert problems == [f'{linked_home} is a symlink, junction or other reparse point'], problems

    # Reading the config is harmless; reading the key isn't. Writing either isn't.
    for path in (config, key):
        grant(path, f'*{user}:F', f'*{USERS}:R')
    problems = windows.judge(report(shell, home, '-Project', project, '-Key', key))[1]
    assert len(problems) == 1 and str(key) in problems[0] and USERS in problems[0], problems
    grant(config, f'*{user}:F', f'*{EVERYONE}:W')
    problems = windows.judge(report(shell, home, '-Project', project))[1]
    assert len(problems) == 1 and str(config) in problems[0] and EVERYONE in problems[0], problems
    grant(config, f'*{user}:F')

    before = windows.folder_chain(project)
    command('cmd', '/c', 'mklink', '/J', link, project)
    problems = windows.judge(report(shell, home, '-Project', link))[1]
    assert problems == [f'{link} is a symlink, junction or other reparse point'], problems
    try:
        windows.folder_chain(link)
    except ValueError as exc:
        assert str(link) in str(exc)
    else:
        raise AssertionError('a junction was accepted')
    project.rename(root / 'moved')
    project.mkdir()
    assert windows.folder_chain(project) != before

    # Nothing past a link is looked at.
    linked = report(shell, home, '-Project', link / 'file', '-Key', link / 'key')
    assert linked['project']['chain'][-1]['path'] == linked['ssh'][-1]['path'] == str(link), linked

    missing = windows.judge(report(shell, home, '-Project', root / 'absent'))[1]
    assert missing == [f'{root / "absent"} does not exist'], missing
    assert windows.judge(report(shell, home, '-Project', project, '-Distro', 'jail-it-absent'))[1] == [
        'jail-it-absent is not an installed WSL distribution']


def main():
    for shell in ('powershell', 'pwsh'):
        with tempfile.TemporaryDirectory(prefix='jail-it-', ignore_cleanup_errors=True) as folder:
            check(shell, Path(folder).resolve())
        print(f'{shell}: ok')


if __name__ == '__main__':
    main()

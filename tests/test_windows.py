"""containers/windows.py and scripts/jail.ps1: the parts that hold wherever the Windows controller runs. The report
itself is made on a real Windows host by integration/check_windows.py."""
import copy
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'containers'))
import windows

ME, EVERYONE, USERS = 'S-1-5-21-1-2-3-1001', 'S-1-1-0', 'S-1-5-32-545'
READ, WRITE, FULL = 0x120089, 0x2, 0x1F01FF


@pytest.mark.parametrize('path, wsl, win', [
    (r'C:\src\app', '/mnt/c/src/app', r'C:\src\app'),
    ('c:/src//./app/', '/mnt/c/src/app', r'C:\src\app'),
    ('/mnt/c/src/app', '/mnt/c/src/app', r'C:\src\app'),
    ('C:\\', '/mnt/c', 'C:\\'),
    (r'\\wsl.localhost\Ubuntu\home\me\app', '/home/me/app', r'\\wsl.localhost\Ubuntu\home\me\app'),
    (r'\\WSL$\ubuntu\home\me', '/home/me', r'\\wsl.localhost\Ubuntu\home\me'),
    ('//wsl.localhost/Ubuntu/home/me', '/home/me', r'\\wsl.localhost\Ubuntu\home\me'),
    ('/home/me/app', '/home/me/app', r'\\wsl.localhost\Ubuntu\home\me\app'),
    ('/', '/', r'\\wsl.localhost\Ubuntu'),
])
def test_each_spelling_of_a_path_translates_both_ways(path, wsl, win):
    place = windows.locate(path, 'Ubuntu')
    assert (place.wsl(), place.windows()) == (wsl, win)
    assert windows.locate(wsl, 'Ubuntu') == windows.locate(win, 'Ubuntu') == place


def test_a_windows_drive_is_recognised_through_every_route_to_it():
    for path in (r'D:\app', '/mnt/d/app', r'\\wsl.localhost\Ubuntu\mnt\d\app', r'\\wsl$\Ubuntu\mnt\d\app'):
        assert windows.locate(path).drive == 'd', path
    assert windows.locate('/mnt/D/app').drive is None and windows.locate('/mnt/data/app').drive is None
    assert windows.locate('/d/app', mount_root='/').drive == 'd'
    assert windows.locate('/d/app', mount_root='/').wsl('/') == '/d/app'
    assert windows.locate('/mnt/d/app', mount_root='/').drive is None
    assert windows.locate('/drives/d/app', mount_root='/drives/').wsl('/drives') == '/drives/d/app'


@pytest.mark.parametrize('path', [
    '', 'app', r'src\app', 'C:app', 'C:', r'\app', r'\\server\share\app', '//server/share', r'\\?\C:\app', r'\\.\C:',
    r'\\wsl.localhost', r'\\wsl.localhost\Debian\home', r'\\wsl.localhost\-x\home', r'C:\a\..\b', '/home/me/../you',
    r'\\wsl.localhost\Ubuntu\home\..\..\other', 'C:\\a\nb', '/home/\x00', r'C:\app.', r'C:\app ', r'C:\app:stream',
    r'C:\NUL', r'C:\com1.txt', r'C:\aux\app', 'C:\\com\u00b9', '/mnt/c/con', r'C:\a|b',
])
def test_a_path_that_could_mean_something_else_is_refused(path):
    with pytest.raises(ValueError):
        windows.locate(path, 'Ubuntu')


def test_a_linux_name_windows_would_change_has_no_windows_spelling():
    for name in ('a:b', 'a\\b', 'trailing.', 'nul'):
        place = windows.locate(f'/home/me/{name}', 'Ubuntu')
        assert place.wsl() == f'/home/me/{name}'
        with pytest.raises(ValueError):
            place.windows()
    with pytest.raises(ValueError, match='without its WSL distribution'):
        windows.locate('/home/me').windows()


def test_a_link_anywhere_on_the_way_is_refused(tmp_path):
    real = tmp_path.resolve() / 'real'
    (real / 'app').mkdir(parents=True)
    windows.folder_chain(real / 'app')
    link = real.with_name('link')
    link.symlink_to(real)
    for path in (link, link / 'app'):
        with pytest.raises(ValueError, match='link is a symlink'):
            windows.folder_chain(path)
    with pytest.raises(ValueError, match='no ..'):
        windows.folder_chain(real / '..' / 'real')


def test_a_junction_is_a_link():
    folder = {'st_mode': 0o040755}
    assert windows.is_link(SimpleNamespace(**folder, st_file_attributes=0x410))  # reparse point and directory
    assert not windows.is_link(SimpleNamespace(**folder, st_file_attributes=0x10))


def test_a_replaced_folder_changes_the_chain(tmp_path):
    app = tmp_path.resolve() / 'parent/app'
    app.mkdir(parents=True)
    before = windows.folder_chain(app)
    assert windows.folder_chain(app) == before
    app.parent.rename(app.parent.with_name('moved'))  # a parent, not the folder itself
    app.mkdir(parents=True)
    assert windows.folder_chain(app) != before


def test_a_file_is_not_a_project_folder(tmp_path):
    file = tmp_path.resolve() / 'file'
    file.write_text('')
    with pytest.raises(ValueError, match='file is not a folder'):
        windows.folder_chain(file)


def rule(sid, rights, allow=True, inherit_only=False):
    return {'sid': sid, 'rights': rights, 'allow': allow, 'inherit_only': inherit_only}


def test_only_this_user_system_and_administrators_may_change_an_ssh_file():
    good = [rule(ME, FULL), rule(windows.SYSTEM, FULL), rule(windows.ADMINISTRATORS, FULL)]

    def problems(*rules, owner=ME, kind='config'):
        return windows.acl_problems({'owner': owner, 'rules': rules}, ME, kind)

    assert problems(*good) == [] and problems(*good, owner=windows.ADMINISTRATORS, kind='key') == []
    assert problems(*good, owner=USERS) == [f'owned by {USERS}']
    for rights in (WRITE, 0x4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000, 0x10000000, 0x40000000):
        for kind in ('config', 'folder'):
            assert problems(*good, rule(EVERYONE, rights), kind=kind) == [f'{EVERYONE} has access 0x{rights:x}']
    assert problems(*good, rule(USERS, READ)) == []
    assert problems(*good, rule(USERS, READ), kind='key') == [f'{USERS} has access 0x{READ:x}']
    # GENERIC_READ arrives as a negative 32-bit number.
    assert problems(rule(USERS, -2147483648), kind='key') == [f'{USERS} has access 0x80000000']
    assert problems(rule(windows.OWNER_RIGHTS, FULL), kind='key') == []  # as Python's own tempfile folders have
    assert problems(rule(windows.OWNER_RIGHTS, FULL), owner=USERS) == [f'owned by {USERS}']
    assert problems(owner=windows.OWNER_RIGHTS) and problems(owner=windows.TRUSTED_INSTALLER)
    assert problems(*good, rule(EVERYONE, FULL, allow=False), kind='key') == []


def test_a_folder_on_the_way_to_a_key_fails_only_when_someone_else_can_replace_what_is_in_it():
    def problems(*rules, owner=windows.TRUSTED_INSTALLER, kind='ancestor'):
        return windows.acl_problems({'owner': owner, 'rules': rules}, ME, kind)

    create = rule(USERS, 0x4)  # as Windows grants on C:\\
    modify_below = rule(USERS, 0x1301BF, inherit_only=True)
    assert problems(create, modify_below) == []
    assert problems(rule(USERS, 0x2), owner=ME) == []  # files beside the key
    for rights in (0x40, 0x10000, 0x40000, 0x80000, 0x10000000):
        assert problems(rule(USERS, rights)) == [f'{USERS} has access 0x{rights:x}']
    assert problems(owner=USERS) == [f'owned by {USERS}']
    assert len(problems(create, modify_below, owner=ME, kind='folder')) == 2


def step(path, kind=None, folder=True, rules=None):
    found = {'path': path, 'exists': True, 'folder': folder, 'reparse': False}
    return found if kind is None else {**found, 'kind': kind, 'inspected': True, 'acl': {'owner': ME, 'rules': rules}}


REPORT = {
    'schema': 1, 'windows': '10.0.26200.0', 'powershell': '5.1', 'user': ME, 'distro': 'Ubuntu',
    'distros': [{'name': 'Ubuntu', 'version': 2}, {'name': 'old', 'version': 1}],
    'project': {'given': 'C:\\src\\app', 'base': 'C:\\src', 'inspected': True,
                'chain': [step('C:\\'), step('C:\\src'), step('C:\\src\\app')]},
    'ssh': [step('C:\\Users\\me\\.ssh\\config', 'config', False, [rule(ME, FULL)])],
}


def test_a_report_is_judged_by_those_rules():
    facts, problems, skipped = windows.judge(REPORT)
    assert problems == skipped == [] and 'project is on Windows drive C:' in facts

    def judged(change):
        report = copy.deepcopy(REPORT)
        change(report)
        return windows.judge(report)

    def broken(change):
        return judged(change)[1]

    assert broken(lambda r: r.update(distro='old')) == ['old runs on WSL 1; Jail needs WSL 2']
    assert broken(lambda r: r.update(distro='gone')) == ['gone is not an installed WSL distribution']
    # A distribution the path names is checked as one given by itself is.
    for path in (r'\\wsl.localhost\old\home\me', '//wsl$/old/home/me'):
        assert broken(lambda r: (r.update(distro=''), r['project'].update(given=path))) == [
            'old runs on WSL 1; Jail needs WSL 2']
    assert broken(lambda r: (r.update(distro=''), r['project'].update(given='//wsl.localhost/gone/home'))) == [
        'gone is not an installed WSL distribution']
    for change, problem in (({'reparse': True}, 'reparse point'), ({'exists': False}, 'does not exist'),
                            ({'folder': False}, 'is not a folder')):
        assert problem in broken(lambda r: r['project']['chain'][-1].update(change))[0]
    for given in ('C:\\src\\x\\..\\app', 'x\\..\\app', '../app', 'app.'):
        assert len(broken(lambda r: r['project'].update(given=given))) == 1, given
    facts, problems, _ = judged(lambda r: r['project'].update(given='app'))
    assert problems == [] and 'project in Windows: C:\\src\\app' in facts
    facts, problems, skipped = judged(lambda r: r['project'].update(given='/home/me', inspected=False, chain=[]))
    assert problems == [] and len(skipped) == 1 and '/home/me' in skipped[0]

    ssh = REPORT['ssh'][0]
    assert 'reparse point' in broken(lambda r: r['ssh'][0].update(reparse=True, acl=None))[0]
    assert 'does not exist' in broken(lambda r: r['ssh'][0].update(exists=False, acl=None))[0]
    assert 'is a folder' in broken(lambda r: r['ssh'][0].update(folder=True))[0]
    assert EVERYONE in broken(lambda r: r['ssh'].append({**ssh, 'acl': {'owner': ME, 'rules': [rule(EVERYONE, WRITE)]}}))[0]
    reads = {'owner': ME, 'rules': [rule(USERS, READ)]}
    assert broken(lambda r: r['ssh'][0].update(acl=reads)) == []
    assert USERS in broken(lambda r: r['ssh'][0].update(acl=reads, kind='key'))[0]
    _, problems, skipped = judged(lambda r: r['ssh'].append({'path': '//s/key', 'kind': 'key', 'inspected': False}))
    assert problems == [] and len(skipped) == 1 and '//s/key' in skipped[0]
    with pytest.raises(ValueError, match='this version reads'):
        broken(lambda r: r.update(schema=2))


@pytest.mark.parametrize('encoding', ['utf-8', 'utf-8-sig', 'utf-16'])
def test_a_report_saved_by_either_powershell_is_read(tmp_path, capsys, encoding):
    path = tmp_path / 'report.json'
    path.write_text(json.dumps(REPORT), encoding=encoding)
    assert windows.main(['windows.py', str(path)]) == 0
    assert 'fact  project in WSL: /mnt/c/src/app' in capsys.readouterr().out
    unseen = {**REPORT, 'project': {**REPORT['project'], 'inspected': False, 'chain': []}}
    path.write_text(json.dumps(unseen), encoding=encoding)
    assert windows.main(['windows.py', str(path)]) == 3 and '  skip  ' in capsys.readouterr().out
    path.write_text(json.dumps({**REPORT, 'distro': 'gone'}), encoding=encoding)
    assert windows.main(['windows.py', str(path)]) == 1


@pytest.mark.skipif(not shutil.which('pwsh'), reason='needs PowerShell')
def test_jail_ps1_parses_and_refuses_to_run_off_windows(tmp_path):
    env = {**os.environ, 'HOME': str(tmp_path), 'OS': '', 'POWERSHELL_TELEMETRY_OPTOUT': '1'}
    script = str(ROOT / 'scripts/jail.ps1')
    parse = ("$errors=$null;[void][Management.Automation.Language.Parser]::ParseFile($args[0],[ref]$null,[ref]$errors);"
             "$errors|ForEach-Object{$_.Message};exit $errors.Count")
    check = tmp_path / 'parse.ps1'
    check.write_text(parse)
    run = subprocess.run(['pwsh', '-NoProfile', '-File', str(check), script], capture_output=True, text=True, env=env, timeout=60)
    assert run.returncode == 0, run.stdout + run.stderr
    run = subprocess.run(['pwsh', '-NoProfile', '-File', script], capture_output=True, text=True, env=env, timeout=60)
    assert run.returncode == 2 and not run.stdout and 'Windows only' in run.stderr, (run.returncode, run.stdout, run.stderr)

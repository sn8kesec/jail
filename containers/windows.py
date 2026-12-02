"""Windows 11 and WSL 2 facts that hold wherever Jail's controller ends up running: how a path is spelled on each
side, links on the way to a folder, and who can change an OpenSSH file.

scripts/jail.ps1 collects the facts on Windows without changing anything; `python windows.py report.json` judges
them. Nothing here starts a container or decides whether a project on a Windows drive is accepted.
"""

from __future__ import annotations

import json
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

DISTRO = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
WSL_SHARE = re.compile(r'[\\/]{2}(?:wsl\$|wsl\.localhost)[\\/]([^\\/]+)(.*)', re.IGNORECASE | re.DOTALL)
# Win32 gives these names to devices in every folder, whatever the extension.
DEVICE = re.compile(
    r'(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9\u00b9\u00b2\u00b3])\s*(?:\..*)?', re.IGNORECASE
)
# Windows' own installer, which owns the system drive's root.
TRUSTED_INSTALLER = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
SYSTEM, ADMINISTRATORS = 'S-1-5-18', 'S-1-5-32-544'
OWNER_RIGHTS = 'S-1-3-4'  # whoever owns the file, which acl_problems checks by itself
# Write or append data or attributes, delete, change permissions or owner, and the generic rights that include them.
CHANGES = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
# Enough to replace a folder's contents or the folder itself: creating something new beside them is not.
REPLACES = 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x10000000


@dataclass(frozen=True)
class Location:
    """An absolute path: on a Windows drive, or inside a WSL distribution (drive is None)."""

    parts: tuple[str, ...]
    drive: str | None = None
    distro: str | None = None

    def wsl(self, mount_root='/mnt'):
        head = [f'{mount_root.rstrip("/")}/{self.drive}'] if self.drive else ['']
        return '/'.join([*head, *self.parts]) or '/'

    def windows(self):
        if self.drive:
            return f'{self.drive.upper()}:\\' + '\\'.join(self.parts)
        if not self.distro:
            raise ValueError(f'{self.wsl()} has no Windows spelling without its WSL distribution')
        for part in self.parts:
            check_windows_name(part)
        return '\\'.join([f'\\\\wsl.localhost\\{self.distro}', *self.parts])


def check_windows_name(name):
    if re.search(r'[<>:"|?*\\/]', name) or name.endswith(('.', ' ')) or DEVICE.fullmatch(name):
        raise ValueError(f'{name!r} is not a file name Windows keeps as written')


def check_distro(name):
    if not DISTRO.fullmatch(name):
        raise ValueError(f'{name!r} is not a WSL distribution name Jail accepts')
    return name


def locate(path, distro=None, mount_root='/mnt'):
    """The Location a Windows, \\\\wsl.localhost or Linux path spells. '..' is refused, since collapsing it would
    skip a link. This reads the spelling only: a drive mounted elsewhere in WSL isn't recognised."""
    if not path or any(ord(c) < 32 or ord(c) == 127 for c in path):
        raise ValueError(f'{path!r} is empty or has a control character')
    if distro is not None:
        check_distro(distro)
    if share := WSL_SHARE.fullmatch(path):
        named = check_distro(share[1])
        if distro and named.casefold() != distro.casefold():
            raise ValueError(f'{path} is in WSL distribution {named}, not {distro}')
        return _linux(re.split(r'[\\/]', share[2]), distro or named, mount_root)
    if path.startswith(('\\\\', '//')):
        raise ValueError(f'{path} is a network or device path; use a drive, \\\\wsl.localhost or Linux path')
    if match := re.fullmatch(r'([A-Za-z]):[\\/](.*)', path, re.DOTALL):
        return _drive(match[1].lower(), re.split(r'[\\/]', match[2]), distro)
    if path.startswith('/'):
        return _linux(path.split('/'), distro, mount_root)
    raise ValueError(f'{path} is not an absolute path')


def _steps(parts):
    steps = tuple(p for p in parts if p not in ('', '.'))
    if '..' in steps:
        raise ValueError('a path with .. is refused; name the folder itself')
    return steps


def _drive(drive, parts, distro):
    steps = _steps(parts)
    for part in steps:
        check_windows_name(part)
    return Location(steps, drive, distro)


def _linux(parts, distro, mount_root):
    steps, root = _steps(parts), _steps(mount_root.split('/'))
    at = len(root)
    # WSL mounts drives under their lower-case letter; /mnt/C is an ordinary Linux folder.
    if steps[:at] == root and len(steps) > at and re.fullmatch('[a-z]', steps[at]):
        return _drive(steps[at], steps[at + 1 :], distro)
    return Location(steps, None, distro)


def is_link(info):
    """A symlink, a junction, or any other Windows reparse point."""
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def folder_chain(path):
    """(folder, device, inode) from the root down to path; refused when one of them is a link. Compare two to see
    whether anything on the way was replaced in between."""
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError(f'{path} must be absolute, with no ..')
    chain = []
    for folder in (*reversed(path.parents), path):
        info = folder.lstat()
        if is_link(info):
            raise ValueError(f'{folder} is a symlink, junction or other reparse point')
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f'{folder} is not a folder')
        chain.append((str(folder), info.st_dev, info.st_ino))
    return tuple(chain)


def acl_problems(acl, user, kind):
    """Why an OpenSSH file on Windows isn't this user's alone (OpenSSH's own refusals can be stricter): someone other
    than this user, SYSTEM and Administrators owns it, can change it, or (a private key) has any access. Of an
    'ancestor', a folder on the way to a key, only replacing it or what it holds counts, so being able to create
    folders in C:\\ is fine. Account IDs (SIDs) are compared, so the Windows display language doesn't matter. A deny rule only
    narrows access and is ignored."""
    trusted = {user, SYSTEM, ADMINISTRATORS, *([TRUSTED_INSTALLER] if kind == 'ancestor' else [])}
    granted = {*trusted, OWNER_RIGHTS}
    counted = {'key': 0xFFFFFFFF, 'ancestor': REPLACES}.get(kind, CHANGES)
    problems = [] if acl['owner'] in trusted else [f'owned by {acl["owner"]}']
    for rule in acl['rules']:
        rights = rule['rights'] & 0xFFFFFFFF
        if kind == 'ancestor' and rule['inherit_only']:
            continue  # for what is created below, which is checked by itself
        if rule['allow'] and rule['sid'] not in granted and rights & counted:
            problems.append(f'{rule["sid"]} has access 0x{rights:x}')
    return problems


def judge(report):
    """(facts, problems, what was not inspected) of a scripts/jail.ps1 report."""
    if report.get('schema') != 1:
        raise ValueError('not a jail.ps1 report this version reads')
    facts, problems, skipped = [], [], []
    distro = report['distro'] or None
    known = {d['name'].casefold(): d for d in report['distros']}
    listed = ', '.join(f'{d["name"]} (WSL {d["version"]})' for d in report['distros'])
    facts.append(f'WSL distributions: {listed or "none"}')
    project = report['project']
    given = project['given']
    if not re.match(r'[\\/]|[A-Za-z]:', given):
        given = f'{project["base"]}\\{given}'
    try:
        place = locate(given, distro)
        distro = place.distro or distro
        facts.append(f'project in WSL: {place.wsl()}')
        facts.append('project is ' + (f'on Windows drive {place.drive.upper()}:' if place.drive else 'in WSL'))
        if place.drive or place.distro:
            facts.append(f'project in Windows: {place.windows()}')
    except ValueError as exc:
        problems.append(f'project: {exc}')
    if distro:
        match = known.get(distro.casefold())
        if not match:
            problems.append(f'{distro} is not an installed WSL distribution')
        elif match['version'] != 2:
            problems.append(f'{distro} runs on WSL {match["version"]}; Jail needs WSL 2')
    if not project['inspected']:
        skipped.append(f'project {project["given"]}: no folder on the way was looked at')
    for step in project['chain']:
        if problem := step_problem(step, folder=True):
            problems.append(problem)
    for item in report['ssh']:
        if not item['inspected']:
            skipped.append(f'{item["kind"]} {item["path"]}: its permissions were not looked at')
        elif problem := step_problem(item, folder=item['kind'] in ('folder', 'ancestor')):
            problems.append(problem)
        else:
            problems += [f'{item["path"]}: {p}' for p in acl_problems(item['acl'], report['user'], item['kind'])]
    return facts, problems, skipped


def step_problem(step, folder):
    if not step['exists']:
        return f'{step["path"]} does not exist'
    if step['reparse']:
        return f'{step["path"]} is a symlink, junction or other reparse point'
    if step['folder'] != folder:
        return f'{step["path"]} is {"not a folder" if folder else "a folder"}'
    return None


def main(argv):
    if len(argv) != 2:
        print('usage: python windows.py report.json', file=sys.stderr)
        return 2
    data = Path(argv[1]).read_bytes()
    # Windows PowerShell 5.1 writes UTF-16 when its output is redirected to a file.
    text = data.decode('utf-16' if data[:2] in (b'\xff\xfe', b'\xfe\xff') else 'utf-8-sig')
    facts, problems, skipped = judge(json.loads(text))
    for label, lines in (('fact', facts), ('fail', problems), ('skip', skipped)):
        for line in lines:
            print(f'  {label}  {line}')
    return 1 if problems else 3 if skipped else 0  # 3: nothing wrong was found, and not everything was looked at


if __name__ == '__main__':
    sys.exit(main(sys.argv))

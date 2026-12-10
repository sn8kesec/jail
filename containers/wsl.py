"""Checks for the supported Ubuntu WSL 2 host, before Jail uses host paths or Podman."""

import configparser
import os
import platform
import re
from functools import cache
from pathlib import Path
from typing import NamedTuple

WSL_CONF = Path('/etc/wsl.conf')
INIT_COMM = Path('/proc/1/comm')
BINFMT = Path('/proc/sys/fs/binfmt_misc')


class Mount(NamedTuple):
    point: Path
    filesystem: str
    device: str
    root: str


@cache
def release():
    if platform.system() != 'Linux':
        return ''
    kernel = platform.release().lower()
    return kernel if 'microsoft' in kernel else ''


def readiness():
    if not release():
        return
    distro = platform.freedesktop_os_release()
    if (
        'wsl2' not in release()
        or platform.machine() != 'x86_64'
        or (distro.get('ID'), distro.get('VERSION_ID')) != ('ubuntu', '24.04')
    ):
        raise ValueError('Jail on Windows requires Ubuntu 24.04 on x64 WSL 2. Check wsl --list --verbose in Windows.')
    settings = configparser.ConfigParser(interpolation=None, strict=False, inline_comment_prefixes=('#', ';'))
    try:
        settings.read(WSL_CONF, encoding='utf-8-sig')
        switches = [
            ('boot', 'systemd', True),
            ('automount', 'enabled', False),
            ('interop', 'enabled', False),
            ('interop', 'appendWindowsPath', False),
        ]
        for section, key, required in switches:
            if settings.getboolean(section, key, fallback=None) is not required:
                raise ValueError(f'Set [{section}] {key}={str(required).lower()} in /etc/wsl.conf')
    except (configparser.Error, ValueError) as exc:
        raise ValueError(f'WSL configuration: {exc}') from exc
    for path in ('/usr/bin/ssh', '/usr/bin/ssh-keygen'):
        if not os.access(path, os.X_OK):
            raise ValueError(f'WSL needs {path}. Install the Ubuntu openssh-client package.')
        native(path, 'OpenSSH executable')
    interop_handlers = BINFMT.glob('WSLInterop*')
    auto_root = Path(settings.get('automount', 'root', fallback='/mnt'))
    drives_mounted = any(
        mount.point.parent == auto_root
        and re.fullmatch(r'[a-z]', mount.point.name)
        and mount.filesystem in ('9p', 'drvfs')
        for mount in mount_table().values()
    )
    interop_enabled = any(handler.read_text().splitlines()[:1] == ['enabled'] for handler in interop_handlers)
    if interop_enabled:
        raise ValueError(
            'A WSL Windows interop handler is still enabled. Close other WSL distributions using interop, '
            'then run wsl --terminate Ubuntu-24.04 in Windows and reopen Ubuntu.'
        )
    if drives_mounted or INIT_COMM.read_text().strip() != 'systemd':
        raise ValueError(
            'WSL systemd or drive automount settings have not taken effect. '
            'Run wsl --terminate Ubuntu-24.04 in Windows, then reopen it.'
        )


def mount_table():
    mounts = {}
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        details, _, filesystem = line.partition(' - ')
        fields = details.split()
        if len(fields) < 6 or not filesystem:
            raise ValueError('Could not read the WSL mount table')
        path = re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), fields[4])
        mounts[fields[0]] = Mount(Path(path), filesystem.split()[0], fields[2], fields[3])
    return mounts


def mount_id(path):
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    try:
        for line in Path(f'/proc/self/fdinfo/{fd}').read_text().splitlines():
            field, _, value = line.partition(':')
            if field == 'mnt_id':
                return value.strip()
    finally:
        os.close(fd)
    raise ValueError(f'Could not identify the WSL mount for {path}')


def native(path, what, *, runtime=False, tree=False):
    """Allow the distribution root filesystem and, for Podman runtime state, its own user tmpfs."""
    if not release():
        return
    path = Path(path).expanduser().resolve()
    ancestor = path
    while not ancestor.exists() and ancestor != ancestor.parent:
        ancestor = ancestor.parent
    mounts = mount_table()
    actual_id = mount_id(ancestor)
    root_id = mount_id('/')
    actual = mounts.get(actual_id)
    user_runtime = Path(f'/run/user/{os.getuid()}')
    if runtime and actual and path.is_relative_to(user_runtime):
        # A WSL shared tmpfs bind must not count as this distribution's systemd runtime directory.
        if (
            actual.point == user_runtime
            and actual.filesystem == 'tmpfs'
            and actual.root == '/'
            and not any(other.device == actual.device for key, other in mounts.items() if key != actual_id)
        ):
            return
    if actual_id != root_id or actual is None or actual.point != Path('/') or actual.filesystem != 'ext4':
        remedy = (
            f'Check Podman runroot and the local systemd user runtime directory ({user_runtime}).'
            if runtime
            else 'Use a directory under its Linux home.'
        )
        raise ValueError(f'{what} {path} is outside the WSL distribution filesystem. {remedy}')
    if tree and any(m.point != path and m.point.is_relative_to(path) for m in mounts.values()):
        raise ValueError(f'{what} {path} contains a nested mount. Use a directory without other mounts.')


def tool(path):
    try:
        native(path, 'Host program')
    except (OSError, ValueError):
        return False
    return True


def local_route():
    if not release():
        return False
    for name in ('JAIL_PODMAN_CONNECTION', 'CONTAINER_HOST', 'CONTAINER_CONNECTION'):
        if os.environ.get(name):
            flag = ', or drop --connection,' if name == 'JAIL_PODMAN_CONNECTION' else ''
            raise ValueError(f'Jail on WSL needs local Podman. Unset {name}{flag} and use Podman in this distribution.')
    return True


def engine(info):
    if not release():
        return
    if info['host'].get('serviceIsRemote') is not False:
        raise ValueError('Jail on WSL needs a local Podman engine in this distribution.')
    store = info.get('store')
    for key in ('graphRoot', 'runRoot'):
        path = store.get(key) if isinstance(store, dict) else None
        if not isinstance(path, str) or not Path(path).is_absolute():
            raise ValueError(f'Could not identify Podman {key} on WSL')
        native(path, f'Podman {key}', runtime=key == 'runRoot')

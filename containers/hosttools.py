"""Where Jail finds the host programs it runs (podman and git), and the PATH their own children get.

Agents can write every file in a project, so a project's podman or git, reached through PATH or a symlink, would
run as you. Trusted folders are searched first, then PATH, and a program reached through a project is refused.
"""

from __future__ import annotations

import contextlib
import errno
import os
import shutil
from pathlib import Path

import wsl

TRUSTED = ('/opt/homebrew/bin', '/usr/local/bin', '/opt/podman/bin', '/usr/bin', '/bin')
_selected = set()  # this command's project, which may not be registered yet


def select(project):
    """Count this command's project among those no host program may come from."""
    if project is not None:
        _selected.add(Path(os.path.abspath(Path(project).expanduser())))


def registered():
    """The projects Jail has a record of: in config.toml, started before, or open in a --temp session. Worktrees that
    a project mounts, or once did, count too."""
    import config
    from paths import data_dir, state_root
    from worktrees import agent_written

    found = set(agent_written(state_root()))
    # A typo in config.toml must not keep jail stop from stopping a container.
    with contextlib.suppress(ValueError, OSError):
        found.update(Path(p) for p in (config.load() or {'projects': {}})['projects'])
    for record in (*state_root().glob('*/relay/project'), *(data_dir() / 'sessions').glob('*/project')):
        with contextlib.suppress(FileNotFoundError):  # a --temp session that just ended
            if text := record.read_text().rstrip('\n'):
                found.add(Path(text))
    return found


def agent_folders():
    """{(device, inode): folder} for every folder an agent may write."""
    from paths import data_dir, identities
    from profiles import BROKER_HOMES

    # A folder around Jail's own state can't be opened as a project, so a default '.' there isn't one.
    never = set(identities(data_dir()))
    out = {}
    for folder in (*registered(), *_selected, *(data_dir() / n for n in ('homes', BROKER_HOMES, 't3-homes'))):
        with contextlib.suppress(OSError):
            st = folder.stat()
            if (st.st_dev, st.st_ino) not in never:
                out[st.st_dev, st.st_ino] = folder
    return out


def looked_in(path, *, allow_missing=False):
    """(device, inode) of every folder a lookup of this absolute path goes through, following each symlink on the
    way: whoever can write one of them chooses what the path leads to."""
    pending, at, out = list(Path(path).parts[1:]), Path('/'), set()
    for _ in range(1000):
        if not pending:
            return out
        name = pending.pop(0)
        try:
            st = at.stat()
        except FileNotFoundError:
            if not allow_missing:
                raise
        else:
            out.add((st.st_dev, st.st_ino))
        if name == '..':
            at = at.parent
        elif (at / name).is_symlink():
            target = Path(os.readlink(at / name))
            pending = [*(target.parts[1:] if target.is_absolute() else target.parts), *pending]
            at = Path('/') if target.is_absolute() else at
        else:
            at = at / name
    raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), str(path))


def agent_folder(path, folders=None, *, allow_missing=False):
    """The agent-writable folder this path goes through, or None."""
    folders = agent_folders() if folders is None else folders
    return next((folders[i] for i in looked_in(path, allow_missing=allow_missing) if i in folders), None)


def path_folders():
    """PATH's absolute entries outside the active virtual or conda environment."""
    environments = [os.environ[k] for k in ('VIRTUAL_ENV', 'CONDA_PREFIX') if os.environ.get(k)]
    return [
        d
        for d in os.environ.get('PATH', '').split(os.pathsep)
        if os.path.isabs(d) and not any(Path(d).is_relative_to(e) for e in environments)
    ]


def search(name):
    """(the program's path or None, what was refused on the way). The path is the one found, not its symlinks'
    target, so a saved one survives a package upgrade."""
    folders, refused = agent_folders(), []
    for folder in dict.fromkeys((*TRUSTED, *path_folders())):
        if not wsl.tool(folder):
            continue
        found = shutil.which(name, path=folder)
        if not found:
            continue
        if not wsl.tool(found):
            continue
        project = agent_folder(found, folders)
        if project is None:
            return found, refused
        refused.append(f'{found} goes through {project}')
    return None, refused


def find(name):
    found, refused = search(name)
    if found:
        return found
    if refused:
        raise ValueError(
            f'refusing to run {name} from a folder agents can write ({"; ".join(refused)}); install {name} outside '
            'every Jail project'
        )
    raise FileNotFoundError(errno.ENOENT, f'{name} not found in {", ".join(TRUSTED)} or on PATH', name)


def safe_path():
    """The PATH for the programs Jail runs, which start others by name (Podman's ssh, Git's credential helpers)."""
    folders, kept = agent_folders(), []
    for folder in dict.fromkeys((*TRUSTED, *path_folders())):
        with contextlib.suppress(OSError):
            # '..' looks in the folder itself.
            if wsl.tool(folder) and agent_folder(Path(folder) / '..', folders) is None:
                kept.append(folder)
    if not kept and wsl.release():
        raise ValueError('No host program folders are on the WSL distribution filesystem')
    return os.pathsep.join(kept) or '/usr/bin:/bin'  # never empty: an empty PATH searches the current folder


def start(project=None):
    """Before a command runs its first host program."""
    if wsl.release():
        from paths import config_dir, data_dir

        wsl.native(data_dir(), 'Jail state')
        wsl.native(config_dir(), 'Jail configuration')
    select(project)
    os.environ['PATH'] = safe_path()

"""The installed controller: a read-only, versioned snapshot of the Jail source outside every project."""

from __future__ import annotations

import contextlib
import fcntl
import glob
import hashlib
import json
import os
import pwd
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import hosttools
from paths import data_dir, plain

ROOT = Path(__file__).resolve().parents[1]


def controller_dir():
    return data_dir() / 'controller'


def installed(root=None):
    """True when this code runs from a protected installation rather than a checkout."""
    return (root or ROOT).resolve().is_relative_to(controller_dir().resolve())


def lock_tree(path, writable):
    # Installed snapshots are read-only so a mistaken write fails loudly; removal re-enables writes first.
    for directory, dirs, names in os.walk(path, followlinks=False):
        for name in names:
            f = Path(directory) / name
            if not f.is_symlink():
                f.chmod(
                    (0o755 if os.access(f, os.X_OK) else 0o644)
                    if writable
                    else (0o555 if f.stat().st_mode & 0o111 else 0o444)
                )
        Path(directory).chmod(0o755 if writable else 0o555)


def install_controller(source, allow_dirty=False):
    """Stage a snapshot and make it current at once (no images): see stage_controller and switch_controller."""
    name, staged, created, _ = stage_controller(source, allow_dirty)
    target = promote_snapshot(name, staged) if created else staged
    switch_controller(name)
    list(remove_older_snapshots())
    print(f'jail: installed {name} from {plain(source)} into {target}', file=sys.stderr)
    return target


def clone_archive(repo, destination, commit):
    """Publish a complete pinned checkout. An interrupted clone leaves its destination available on retry."""
    from profiles import rename_exclusive

    dest = Path(destination).absolute()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.jail-clone-', dir=dest.parent) as stage:
        subprocess.run(
            ['git', 'clone', '--no-checkout', '--quiet', '--origin', 'origin', '--', repo, stage], check=True
        )
        subprocess.run(['git', '-C', stage, 'checkout', '--quiet', '--detach', commit], check=True)
        fd = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            rename_exclusive(fd, Path(stage).name, dest.name)
        finally:
            os.close(fd)


def stage_controller(source, allow_dirty=False, *, expected_commit=None):
    """Copy the committed Jail source into a read-only, versioned snapshot outside every project, without
    making it current. Returns (name, path, created, where it came from: see checkout_source). A new snapshot
    is staged in a hidden .stage-* folder (path), so an interrupted install never leaves something that looks installed; promote_snapshot gives it
    its name once it has passed its checks. created is False when the snapshot already exists (path is it).

    The checkout may sit inside a project an agent can write, so Git never runs in it: its config can make Git
    run a command (core.fsmonitor, a filter, a promisor remote's fetch). Jail reads its HEAD, index and config
    as plain files, and reads its objects from Jail's own mirror, which runs with Jail's config (see
    checkout_objects). Uncommitted changes are found by hashing the working tree here, not with git status.
    Installing still runs that commit's code.

    Host commands, image builds, the Codex seccomp profile and the desktop apps' ProxyCommand all run from
    the snapshot, so later edits to the checkout change nothing until the next explicit jail setup."""
    source = plain(source)
    if not (source / '.git').exists():
        raise ValueError(f'{source} is not a Jail git checkout; jail setup installs committed source only')
    if not (source / 'containers/launcher.py').is_file():
        raise ValueError(f'{source} is not a Jail checkout')
    git_dir, common, _, _ = checkout_head(source)
    record, objects = checkout_source(source), checkout_objects(common)
    commit = record['commit']
    if expected_commit is not None:
        if commit != expected_commit or allow_dirty:
            raise ValueError('archive installation requires committed source at the exact archive commit')
        record = {'path': str(source), 'branch': 'HEAD', 'commit': commit, 'url': None, 'upstream_branch': None}
    try:
        commit = mirror_git('rev-parse', '--verify', commit + '^{commit}', objects=objects)
    except ValueError as exc:
        raise ValueError(f'{source}: its HEAD commit can\'t be read ({exc})')
    tracked = changed_files(source, git_dir, commit, objects)
    dirty = bool(tracked['changed'])
    if dirty and not allow_dirty:
        raise ValueError(
            f'{source} has uncommitted changes ({", ".join(tracked["changed"][:3])}); commit them, or pass '
            '--allow-dirty to install the working tree'
        )
    # The message's first line, read from the commit object alone: a shallow checkout lacks its parents.
    message = mirror_git('cat-file', 'commit', commit, objects=objects).partition('\n\n')[2]
    subject = message.strip().splitlines()[0] if message.strip() else ''
    print(f'jail: installing {commit[:12]} ({subject}) from {source}', file=sys.stderr)
    if not dirty:
        return *stage_commit(commit, objects), record
    files = [f for f in tracked['files'] if (source / f).is_file() and not (source / f).is_symlink()]
    digest = hashlib.sha256()
    for f in files:
        digest.update(f'{f}\0{executable(source / f)}\0'.encode() + git_blob((source / f).read_bytes()).encode())
    name = commit[:12] + f'-dirty-{digest.hexdigest()[:8]}'
    base = controller_dir()
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    if base.is_symlink():
        raise ValueError(f'{base} must not be a symlink')
    target = base / name
    if target.exists():
        return name, target, False, record
    stage = Path(tempfile.mkdtemp(prefix=f'.stage-{name}-', dir=base))
    try:
        for f in files:  # the working tree's tracked and staged files: --allow-dirty is explicit trust
            (stage / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source / f, stage / f)
        lock_tree(stage, False)
    except BaseException:
        discard_stage(stage)
        raise
    return name, stage, True, record


def checkout_head(source):
    """(its Git folder, the common Git folder, the HEAD commit ID, the branch or 'HEAD') of a checkout, read as
    plain files, never by running Git there. A worktree's Git folder (HEAD, index) differs from the common one
    (objects, refs, config)."""
    dot = source / '.git'
    if dot.is_file():
        line = dot.read_text(errors='replace').strip()
        if not line.startswith('gitdir: '):
            raise ValueError(f'{dot} is not a Git worktree link')
        git_dir = Path(os.path.normpath(source / line.removeprefix('gitdir: ')))
    elif dot.is_dir():
        git_dir = dot
    else:
        raise ValueError(f'{source} is not a Jail git checkout; jail setup installs committed source only')
    common = git_dir
    if (git_dir / 'commondir').is_file():
        common = Path(os.path.normpath(git_dir / (git_dir / 'commondir').read_text().strip()))
    try:
        head = (git_dir / 'HEAD').read_text().strip()
    except OSError as exc:
        raise ValueError(f'{source} is not a Jail git checkout ({exc}); jail setup installs committed source only')
    if re.fullmatch(r'[0-9a-f]{40}', head):
        return git_dir, common, head, 'HEAD'
    ref = head.removeprefix('ref: ')
    if not ref.startswith('refs/heads/') or mirror_git('check-ref-format', ref, check=False, status=True):
        raise ValueError(f'{source}: HEAD is {head!r}, which jail setup can\'t read')
    loose = common / ref
    if loose.is_file():
        commit = loose.read_text().strip()
    else:  # a packed ref
        packed = common / 'packed-refs'
        lines = packed.read_text().splitlines() if packed.is_file() else []
        commit = next((line.split(' ')[0] for line in lines if line.endswith(' ' + ref)), '')
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError(f'{source}: branch {ref.removeprefix("refs/heads/")} has no commit jail setup can read')
    return git_dir, common, commit, ref.removeprefix('refs/heads/')


def checkout_objects(common):
    """The checkout's object folder, for mirror_git to read objects from as an alternate: Git then runs in
    Jail's mirror, with Jail's config and none of the checkout's (no hooks, filters, replace refs or promisor
    fetches), and only reads the checkout's object files."""
    objects = common / 'objects'
    if not objects.is_dir():
        raise ValueError(f'{common} has no objects folder')
    return str(objects)


def executable(path):
    return bool(path.stat().st_mode & 0o100)


def changed_files(source, git_dir, commit, objects):
    """{'files': every path the index tracks (the commit's when there's no index), 'changed': paths that differ,
    in either}. A path differs
    when the index differs from the commit (a staged change, addition or removal), or when the working-tree
    copy's content, executable bit or kind differs. Content is compared by Git's own blob hash, computed
    here; the index is read with Git in Jail's mirror (GIT_INDEX_FILE), which runs nothing of the checkout's."""

    def entries(listing, fields):
        found = {}
        for entry in filter(None, listing.split('\0')):
            meta, path = entry.split('\t', 1)
            found[path] = fields(meta.split())
        return found

    committed = entries(
        mirror_git('ls-tree', '-r', '-z', '--full-tree', commit, objects=objects), lambda m: (m[0], m[2])
    )
    index = git_dir / 'index'
    staged = None
    if index.is_file():
        listing = mirror_git('--work-tree', str(source), 'ls-files', '--stage', '-z', objects=objects, index=str(index))
        staged = entries(listing, lambda m: (m[0], m[1]) if m[2] == '0' else ('conflict', m[1]))
    files, changed = [], []
    for path in sorted(committed.keys() | (staged or {}).keys()):
        mode, blob = committed.get(path) or staged[path]
        if mode == '160000':
            continue  # a submodule: Jail has none
        if path in (committed if staged is None else staged):
            files.append(path)  # a staged removal stays out of an --allow-dirty snapshot
        local = source / path
        if staged is not None and staged.get(path) != committed.get(path):
            same = False
        elif mode == '120000':  # a symlink: compare its target
            same = local.is_symlink() and git_blob(os.readlink(local).encode()) == blob
        else:
            same = (
                local.is_file()
                and not local.is_symlink()
                and executable(local) == (mode == '100755')
                and git_blob(local.read_bytes()) == blob
            )
        if not same:
            changed.append(path)
    return {'files': files, 'changed': changed}


def git_blob(data):
    return hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()


def promote_snapshot(name, stage):
    """Give a staged snapshot its name (not yet current)."""
    target = controller_dir() / name
    if target.exists():  # another install of the same commit finished first
        discard_stage(stage)
    else:
        stage.rename(target)
    return target


@contextlib.contextmanager
def activation_records(name, stage, created, switched):
    directory = controller_dir()
    promoted = directory / name
    new_destination = created and not promoted.exists()
    with tempfile.TemporaryDirectory(prefix='.activation-', dir=directory) as tmp:
        records = [source_record(name), images_record(name)]
        for path in records:
            if path.is_symlink():
                raise ValueError(f'Unexpected symlink in controller metadata: {path}')
            if path.exists():
                os.link(path, Path(tmp) / path.name)
        try:
            yield
        except BaseException:
            if switched():
                raise
            for path in records:
                backup = Path(tmp) / path.name
                if backup.exists():
                    backup.replace(path)
                else:
                    path.unlink(missing_ok=True)
            if new_destination and not stage.exists() and promoted.is_dir():
                promoted.rename(stage)
            raise


def discard_stage(stage):
    stage = Path(stage)
    if stage.name.startswith('.stage-') and stage.is_dir() and not stage.is_symlink():
        lock_tree(stage, True)
        shutil.rmtree(stage, ignore_errors=True)


def remove_leftover_stages():
    """Remove what killed installs left. Only under install_lock, with this install's own stage promoted or gone."""
    stages = [p for p in controller_dir().glob('.stage-*') if not p.is_symlink() and p.is_dir()]
    for stage in stages:
        with contextlib.suppress(OSError):  # named below, and the others still go
            discard_stage(stage)
    if left := [str(stage) for stage in stages if os.path.lexists(stage)]:
        raise ValueError(f'could not remove {", ".join(left)}')


def current_name():
    current = controller_dir() / 'current'
    return current.resolve().name if current.is_symlink() else None


def write_journal(old, new, before):
    """Written before current moves from old to new: whether or not the move happens, previous_name() can
    tell the rollback target (old if it happened, before if it didn't)."""
    path = controller_dir() / '.journal'
    temp = path.with_name(f'.journal-{uuid.uuid4().hex}')
    temp.write_text(json.dumps({'from': old, 'to': new, 'before': before}) + '\n')
    temp.replace(path)


def read_journal():
    path = controller_dir() / '.journal'
    if path.is_symlink() or not path.is_file():
        return None
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or not all(
        isinstance(data.get(k), (str, type(None))) for k in ('from', 'to', 'before')
    ):
        raise ValueError(f'{path} is damaged; run jail setup again')
    return data


def point_current(name):
    """The commit point: one atomic symlink replace. Code and images both follow it (see image_for)."""
    link = controller_dir() / f'.current-{uuid.uuid4().hex}'
    try:
        link.symlink_to(name)
        link.replace(controller_dir() / 'current')
    finally:
        link.unlink(missing_ok=True)


def switch_controller(name):
    """Make a snapshot current. The one it replaces is recorded as the rollback target. Making the current
    snapshot current again changes nothing, so a rebuild never loses the rollback target."""
    previous = current_name()
    if previous != name:
        write_journal(previous, name, rollback_target())
        point_current(name)


def snapshots():
    """The installed snapshots' folders."""
    return [d for d in controller_dir().iterdir() if not d.name.startswith('.') and d.is_dir() and not d.is_symlink()]


def drop_records(name):
    """Forget a snapshot that is being removed, or is already gone. Returns its legacy_tags()."""
    try:
        legacy = legacy_tags(name)
    except ValueError as exc:
        print(f'jail: any tags an earlier version gave {name} are left in Podman ({exc})', file=sys.stderr)
        legacy = set()
    images_record(name).unlink(missing_ok=True)
    source_record(name).unlink(missing_ok=True)
    return legacy


def remove_older_snapshots():
    """Remove every snapshot but the current one and its rollback target; nothing when that target isn't known.
    Their records go before their folder, so a failure here is picked up again. Yields their legacy_tags()."""
    keep = (current_name(), rollback_target())
    if None in keep:
        return
    for old in snapshots():
        if old.name in keep:
            continue
        yield from sorted(drop_records(old.name))
        lock_tree(old, True)
        shutil.rmtree(old)


@contextlib.contextmanager
def install_lock():
    """One setup or rollback at a time."""
    base = controller_dir()
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    if base.is_symlink():
        raise ValueError(f'{base} must not be a symlink')
    with open(base / '.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


# ---- Images, versioned with the controller ------------------------------------------------------------
# Each snapshot's images are built under their own tags and recorded by image ID beside it. The jail:env tag is
# moved only after the candidate passes validation, and a rollback moves it back, so the controller and its image
# always change together.

IMAGES = {'env': 'localhost/jail:env'}
VARIANTS = ('env', 'lean', 'dev')  # the official images, as containers/build-images.json lists them


def official_target(image):
    """The variant a name is reserved for, or None. Podman reads a name with no registry as localhost/ when it tags."""
    repo, _, tag = image.partition('@')[0].removeprefix('localhost/').partition(':')
    if repo != 'jail':
        return None
    return 'env' if tag.startswith('env') else tag if tag in VARIANTS else None


def refuse_other_target(image, target):
    owner = official_target(image)
    if owner not in (None, target):
        raise ValueError(f'{image} names the official {owner} image; choose another name for a {target} build')


def install_id():
    """This install's own ID, made once. Its tags carry it: another Jail install can share the Podman engine, even
    with the same version and the same image."""
    path = controller_dir() / '.install-id'
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f'{path} must be a regular file')
    if not path.exists():
        temp = path.with_name(f'{path.name}.{uuid.uuid4().hex}')
        temp.write_text(uuid.uuid4().hex + '\n')
        temp.replace(path)
    found = path.read_text().strip()
    if not re.fullmatch('[0-9a-f]{32}', found):
        raise ValueError(f'{path} is damaged; remove it')
    return found


def tag_prefix(kind='env'):
    return f'{IMAGES[kind]}-i{install_id()}-'


def snapshot_tags(name, ids):
    """Tags that keep a snapshot's images from being pruned while it's installed. They name the image ID
    too, so a reinstall adds new tags beside the old ones instead of moving them."""
    return {kind: f'{tag_prefix(kind)}{name}-{image_id.removeprefix("sha256:")[:12]}' for kind, image_id in ids.items()}


def keep_tags(name):
    """{engine: the tags that keep a snapshot's recorded images}."""
    return {engine: set(snapshot_tags(name, ids).values()) for engine, ids in all_records(name).items()}


def legacy_tags(name):
    """This engine's tags of a snapshot as earlier versions named them, with no install ID. Another install may
    rely on the same ones, so Jail never removes them."""
    ids = all_records(name, legacy=True).get(engine_key(), {})
    return {f'localhost/jail:{kind}-{name}-{i.removeprefix("sha256:")[:12]}' for kind, i in ids.items()}


# Every tag this install has made, per engine, listed before it's made and until it's gone. One that no installed
# snapshot's record names is removed by the next setup, whatever interrupted the last one, and whichever version
# removed the snapshot. Versions from before install IDs never read this file.


def made_tags():
    path = controller_dir() / '.image-tags.json'
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f'{path} must be a regular file')
    data = json.loads(path.read_text()) if path.exists() else {}
    if not isinstance(data, dict) or not all(
        isinstance(tags, list) and all(isinstance(t, str) for t in tags) for tags in data.values()
    ):
        raise ValueError(f'{path} is damaged; remove it')
    return data


def set_made_tags(tags):
    """Replace this engine's list."""
    data = {**made_tags(), engine_key(): sorted(tags)}
    path = controller_dir() / '.image-tags.json'
    temp = path.with_name(f'{path.name}.{uuid.uuid4().hex}')
    temp.write_text(json.dumps({e: t for e, t in data.items() if t}) + '\n')
    temp.replace(path)


def add_made_tags(tags):
    set_made_tags({*made_tags().get(engine_key(), ()), *tags})


def unneeded_tags():
    """The tags this install made on this engine that no installed snapshot's record names. A snapshot whose record
    is missing here or can't be read keeps every one of its own, except those of an install attempt."""
    tags = set(made_tags().get(engine_key(), ()))
    for d in snapshots():
        try:
            named = keep_tags(d.name).get(engine_key())
        except (OSError, ValueError):
            named = None
        if named is None:
            named = {
                t
                for t in tags
                if re.sub('^.*?-i[0-9a-f]{32}-', '', t).rpartition('-')[0] == d.name and not is_attempt(t)
            }
        tags -= named
    return sorted(tags)


def is_attempt(tag):
    """Whether a tag belongs to one install attempt: its name is random and names no image."""
    return bool(re.search('-try[0-9a-f]{8}$', tag))


def engine_key():
    """Which Podman engine (image store) image IDs belong to."""
    return os.environ.get('JAIL_PODMAN_CONNECTION') or 'default'


def attempt_tags(name):
    """Tags for one install attempt only, so cleaning up after a failure touches nothing else."""
    attempt = uuid.uuid4().hex[:8]
    return {'env': f'{tag_prefix()}{name}-try{attempt}'}


def image_for(kind, root=None):
    """The image a controller runs: the image ID recorded with its own snapshot, so code and image always
    come from the same install (and switch together with current). A checkout uses the jail:env tag; an installed
    snapshot never does, since the tag may name an image that never passed this snapshot's checks."""
    root = (root or ROOT).resolve()
    if not installed(root):
        return IMAGES[kind]
    ids = recorded_images(root.name)
    if not ids:
        connection = os.environ.get('JAIL_PODMAN_CONNECTION')
        raise ValueError(
            f'{root.name} has no image recorded for Podman connection {connection or "default"}; run: '
            + shlex.join(['jail', 'setup', *(['--connection', connection] if connection else [])])
        )
    return ids[kind]


def images_record(name):
    return controller_dir() / f'.images-{name}.json'


def all_records(name, legacy=False):
    """{engine: {'env': id}} for a snapshot; {} when it has none. Records of earlier versions also name a 'local'
    image. The reader ignores it unless legacy mode is on, which keeps it for
    removing that image's tag."""
    path = images_record(name)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f'{path} must be a regular file')
    if not path.exists():
        return {}
    data = json.loads(path.read_text())
    engines = data.get('engines') if isinstance(data, dict) else None
    if not isinstance(engines, dict) or not all(
        isinstance(ids, dict)
        and set(ids) in ({'env'}, {'local', 'env'})
        and all(isinstance(v, str) for v in ids.values())
        for ids in engines.values()
    ):
        raise ValueError(f'{path} is not an image record; run jail setup again')
    return {engine: dict(ids) if legacy else {'env': ids['env']} for engine, ids in engines.items()}


def recorded_images(name):
    """{'env': id} installed with a snapshot on this engine; None when there is none."""
    return all_records(name).get(engine_key())


def record_images(name, ids):
    """Record a snapshot's images for this engine, leaving other engines' records alone."""
    engines = {**all_records(name, legacy=True), engine_key(): ids}
    path = images_record(name)
    temp = path.with_name(path.name + f'.{uuid.uuid4().hex}')
    temp.write_text(json.dumps({'engines': engines}) + '\n')
    temp.replace(path)


def rollback_target():
    """previous_name(), or None when there is nothing to roll back to."""
    try:
        return previous_name()
    except ValueError:
        return None


def previous_name():
    """The rollback target: the snapshot the current one replaced, from the journal written before each
    switch."""
    base = controller_dir()
    now = current_name()
    if now is None:
        raise ValueError('No installed Jail to roll back')
    journal = read_journal()
    name = None
    if journal:
        name = journal['from'] if now == journal['to'] else journal['before'] if now == journal['from'] else None
    target = base / name if name else None
    if not (name and name != now and not name.startswith('.') and target.is_dir() and not target.is_symlink()):
        raise ValueError('No previous installation to roll back to')
    return name


def rollback_controller():
    """Switch back to the previous snapshot (controller only; launcher.rollback also restores its images)."""
    name, now = previous_name(), current_name()
    write_journal(now, name, name)  # afterwards the target is where we came from; if interrupted, still name
    point_current(name)
    return 0


# ---- Where jail update gets new versions -------------------------------------------------------------
# jail setup --from records, per snapshot, the upstream the checkout tracked (its URL and branch). jail update
# never runs Git in that checkout, which may sit inside a project an agent can write (its .git/config could
# run commands or name another remote): it fetches the recorded upstream into a mirror only Jail writes,
# under ~/.local/share/jail, and installs the exact commit it showed from there.

# Settings no repository can turn into commands while Jail runs Git on its own mirror.
SAFE_GIT = ['-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false']
GIT_CA_PATHS = ('GIT_SSL_CAINFO', 'GIT_SSL_CAPATH', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'CURL_CA_BUNDLE')
GIT_CA_DIRECTORY_LISTS = frozenset(('GIT_SSL_CAPATH', 'SSL_CERT_DIR'))
GIT_OPERATOR_ENV = frozenset((*GIT_CA_PATHS, 'GIT_TERMINAL_PROMPT'))
GIT_UPSTREAM_REMEDY = (
    'Jail updates need an HTTPS, SSH, or local Git upstream. Set one in your trusted checkout, '
    'then run jail setup --from <checkout> again'
)


def source_record(name):
    return controller_dir() / f'.source-{name}.json'


def mirror_dir():
    return data_dir() / 'source.git'


def verify_git_path(path, label, folders):
    if not path.is_absolute():
        raise ValueError(f'{label} path must be absolute: {path}')
    lookup = path / '..' if path.is_dir() else path
    if hosttools.agent_folder(lookup, folders, allow_missing=True):
        raise ValueError(f'{label} path goes through a folder agents can write: {path}')


def git_environment(*, objects=None, index=None):
    # Keep the operator's global Git settings, SSH agent, and HTTPS proxy.
    env = {
        name: value
        for name, value in os.environ.items()
        if (not name.startswith('GIT_') or name in GIT_OPERATOR_ENV)
        and name not in ('SSH_ASKPASS', 'SSH_ASKPASS_REQUIRE')
    }
    env.update(GIT_ALLOW_PROTOCOL='https:ssh:file', GIT_NO_LAZY_FETCH='1', GIT_NO_REPLACE_OBJECTS='1')
    if objects:
        env['GIT_ALTERNATE_OBJECT_DIRECTORIES'] = objects
    if index:
        env['GIT_INDEX_FILE'] = index
    return env


def verify_git_includes(git, mirror, env, folders):
    home = Path.home()
    xdg = Path(env.get('XDG_CONFIG_HOME') or home / '.config')
    for path in (home / '.gitconfig', xdg / 'git/config', mirror / 'config'):
        verify_git_path(path, 'Git configuration', folders)
        if path.exists() and not path.is_file():
            raise ValueError(f'Git configuration must be a regular file: {path}')
    args = [
        '--no-includes',
        '--null',
        '--show-origin',
        '--type=path',
        '--get-regexp',
        r'^(include\.path|includeif\..*\.path)$',
    ]
    pending = [()]
    seen = set()
    while pending:
        result = subprocess.run(
            [git, '--git-dir', str(mirror), 'config', *pending.pop(), *args],
            cwd=mirror,
            env=env,
            capture_output=True,
            text=True,
        )
        if result.returncode not in (0, 1):
            raise ValueError('Could not check Git configuration includes. Check your system and global Git config.')
        fields = result.stdout.rstrip('\0').split('\0') if result.stdout else []
        for origin, setting in zip(fields[::2], fields[1::2], strict=True):
            if not origin.startswith('file:'):
                raise ValueError('Could not identify the file that declares a Git include')
            declaring = Path(origin.removeprefix('file:'))
            path = declaring.parent / setting.partition('\n')[2]
            verify_git_path(path, 'Git include', folders)
            if not path.exists():
                continue
            if not path.is_file():
                raise ValueError(f'Git include must be a regular file: {path}')
            identity = path.resolve(), path.parent.resolve()
            if identity not in seen:
                seen.add(identity)
                pending.append(('--file', str(path)))


def ssh_include_words(value, path):
    # OpenSSH starts a comment only at the beginning of an unquoted word.
    token = re.compile(r"""(?:[^\s'"]+|'[^']*'|"[^"]*")+""")
    value = value.strip()
    while value and not value.startswith('#'):
        match = token.match(value)
        if not match or '\\' in match[0] or (match.end() < len(value) and not value[match.end()].isspace()):
            raise ValueError(f'Use static SSH Include paths with quoted spaces: {path}')
        word = shlex.split(match[0])[0]
        if '%' in word or '$' in word:
            raise ValueError(f'Use static SSH Include paths for Jail updates: {path}')
        yield word
        value = value[match.end() :].lstrip()


def ssh_include_patterns(word, base, home):
    path = Path(word)
    if base != home / '.ssh' or path.is_absolute():
        return [base / path.expanduser()]
    # The account home and glob's expansion of ~ can use different homes.
    homes = dict.fromkeys((home, Path.home()))
    if word == '~' or word.startswith('~/'):
        return [candidate / word[2:] for candidate in homes]
    if word.startswith('~'):
        return [path.expanduser()]
    return [candidate / '.ssh' / path for candidate in homes]


def verify_ssh_includes(home, folders):
    roots = (home / '.ssh', Path('/etc/ssh'))
    pending = [(roots[0] / 'config', roots[0]), (roots[1] / 'ssh_config', roots[1])]
    seen = set()
    while pending:
        path, base = pending.pop()
        verify_git_path(path, 'SSH configuration', folders)
        if not path.exists():
            continue
        identity = path.resolve(), base
        if identity in seen:
            continue
        if not path.is_file():
            raise ValueError(f'SSH configuration must be a regular file: {path}')
        seen.add(identity)
        with path.open() as stream:
            for line in stream:
                match = re.match(r'^\s*include(?:\s+|=)\s*=?\s*(.*)', line, re.IGNORECASE)
                if not match:
                    continue
                for word in ssh_include_words(match[1], path):
                    for pattern in ssh_include_patterns(word, base, home):
                        verify_git_path(pattern, 'SSH include', folders)
                        for parent in reversed(pattern.parents):
                            if glob.has_magic(str(parent)):
                                for expanded in glob.iglob(str(parent)):
                                    verify_git_path(Path(expanded), 'SSH include', folders)
                        for filename in glob.iglob(str(pattern)):
                            candidate = Path(filename)
                            verify_git_path(candidate, 'SSH include', folders)
                            if not candidate.is_dir():
                                pending.append((candidate, base))


def operator_ssh_home():
    # OpenSSH gets its default configuration directory from the account database.
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


def fetch_environment(git, mirror, env, source):
    folders = hosttools.agent_folders()
    for key in (*GIT_CA_PATHS, 'SSH_AUTH_SOCK'):
        if value := env.get(key):
            paths = value.split(os.pathsep) if key in GIT_CA_DIRECTORY_LISTS else [value]
            for path in filter(None, paths):
                verify_git_path(Path(path), key, folders)
    verify_git_includes(git, mirror, env, folders)
    expanded = subprocess.run(
        [git, '--git-dir', str(mirror), 'ls-remote', '--get-url', '--', source],
        cwd=mirror,
        env=env,
        capture_output=True,
        text=True,
    )
    if expanded.returncode or not supported_upstream(expanded.stdout.strip()):
        raise ValueError('Could not resolve a supported Git update URL. Check url.*.insteadOf in your Git config.')
    if remote_protocol(expanded.stdout.strip()) == 'ssh':
        verify_ssh_includes(operator_ssh_home(), folders)
        env['GIT_SSH_COMMAND'] = '/usr/bin/ssh'


def mirror_run(*words, objects=None, index=None, text=True, fetch_source=None):
    if words[0] == 'fetch' and (fetch_source not in words[1:] or not supported_upstream(fetch_source)):
        raise ValueError(GIT_UPSTREAM_REMEDY)
    mirror = mirror_dir()
    if mirror.is_symlink():
        raise ValueError(f'{mirror} must not be a symlink')
    git = hosttools.find('git')
    local_env = {**git_environment(), 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull}
    if not mirror.exists():
        mirror.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        initialized = subprocess.run(
            [git, *SAFE_GIT, 'init', '-q', '--bare', '--template=', str(mirror)],
            capture_output=True,
            text=True,
            env=local_env,
            cwd=mirror.parent,
        )
        if initialized.returncode:
            raise ValueError(f'Could not initialize the Jail Git mirror: {redact(initialized.stderr.strip())[-300:]}')
    env = git_environment(objects=objects, index=index)
    if fetch_source is not None:
        fetch_environment(git, mirror, env, fetch_source)
    else:
        env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
    # Git treats paths relative to cwd when a checkout supplies an explicit work tree.
    return subprocess.run(
        [git, '--git-dir', str(mirror), *SAFE_GIT, *words],
        capture_output=True,
        text=text,
        env=env,
        cwd=mirror,
    )


def mirror_git(*words, check=True, status=False, objects=None, index=None, fetch_source=None):
    """Read Git output from Jail's mirror, with explicit alternate objects or an index when supplied."""
    result = mirror_run(*words, objects=objects, index=index, fetch_source=fetch_source)
    if status:
        return result.returncode
    if check and result.returncode:
        raise ValueError(f'git {words[0]} failed: {redact(result.stderr.strip())[-300:]}')
    return result.stdout.strip()


def redact(text):
    """Text with no credentials in its URLs: user info, and a web URL's query, which can hold a token. ssh keeps its
    user name, which is not one."""

    def userinfo(match):
        ssh = match[1].lower() in ('ssh://', 'git+ssh://', 'ssh+git://')
        return match[1] + (match[2].split(':')[0] + '@' if ssh else '')

    text = re.sub(r'([A-Za-z][A-Za-z0-9+.-]*://)([^/?#\s]*)@', userinfo, text)
    return re.sub(r'''(https?://[^\s'"?#]*)[?#][^\s'"]*''', r'\1', text, flags=re.IGNORECASE)


def followable(url):
    """The URL to fetch updates from, with no credentials; None for a web URL with a query or fragment, which can
    hold a token, and without which it may name another repository."""
    if re.match(r'https?://[^?#]*[?#]', url, re.IGNORECASE):
        return None
    return re.sub(r'^[A-Za-z][A-Za-z0-9+.-]*://', lambda match: match[0].lower(), redact(url))


def remote_protocol(url):
    if not isinstance(url, str) or not url or url.startswith('-') or any(ord(c) < 32 or ord(c) == 127 for c in url):
        return None
    if Path(url).is_absolute():
        return 'file'
    if '://' in url:
        try:
            parsed = urlsplit(url)
            if parsed.scheme == 'file' and parsed.netloc.lower() in ('', 'localhost') and parsed.path.startswith('/'):
                return 'file'
            if parsed.scheme == 'https' and parsed.hostname:
                return 'https'
            if parsed.scheme in ('ssh', 'git+ssh', 'ssh+git') and parsed.hostname:
                return 'ssh'
        except ValueError:
            pass
        return None
    if re.fullmatch(r'(?:[^@:/\s]+@)?(?:\[[0-9a-fA-F:.]+\]|[^@:/\s]+):[^:].*', url):
        return 'ssh'
    return None


def supported_upstream(url):
    return remote_protocol(url) is not None


def clean_source_record(data):
    if isinstance(url := data.get('url'), str):
        url = followable(url)
        if url and not supported_upstream(url):
            if re.match(r'^(http|git)://[^?#]+$', url):
                return {**data, 'url': url, 'unsupported_upstream': True}
            return {**data, 'url': None, 'upstream_branch': None, 'unsupported_upstream': True}
        cleaned = {**data, 'url': url}
        cleaned.pop('unsupported_upstream', None)
        return cleaned
    return data


def checkout_source(source):
    """The checkout's commit and the upstream it tracks, read together: plain files and Jail's mirror, as in
    stage_controller. A checkout that moves meanwhile is refused, so one's commit never goes with another's
    upstream."""
    source = plain(source)
    _, common, commit, branch = checkout_head(source)

    file = common / 'config'
    before = file.read_bytes() if file.is_file() else None

    def setting(key):  # only the checkout's own config file, read by Git as data: no includes, nothing run
        return mirror_git('config', '--file', str(file), '--get', key, check=False)

    remote = setting(f'branch.{branch}.remote') if branch != 'HEAD' else ''
    merge = setting(f'branch.{branch}.merge')  # refs/heads/main
    url = setting(f'remote.{remote}.url') if remote and remote != '.' else ''
    if checkout_head(source)[2:] != (commit, branch) or (file.read_bytes() if file.is_file() else None) != before:
        raise ValueError(f'{source} changed while Jail read it; run jail setup again')
    data = {'path': str(source), 'branch': branch, 'commit': commit, 'url': None, 'upstream_branch': None}
    if url and merge.startswith('refs/heads/') and not url.startswith('-'):
        if '://' not in url and ':' not in url.split('/')[0] and not Path(url).is_absolute():
            url = str((source / url).resolve())  # a relative local path
        data['url'] = followable(url)
        if data['url']:
            data['upstream_branch'] = merge.removeprefix('refs/heads/')
        else:
            print(f'jail: jail update can\'t follow {redact(url)}: its URL has a query or fragment', file=sys.stderr)
    return clean_source_record(data)


def record_source(name, record):
    """Remember, for this snapshot, the checkout it came from and the upstream that checkout tracked."""
    record = clean_source_record(record)
    write_source(name, {**record, 'snapshot': name})
    if record.get('unsupported_upstream'):
        print(f'jail: {GIT_UPSTREAM_REMEDY}', file=sys.stderr)
    elif record['url']:
        print(f'jail: jail update will follow {record["upstream_branch"]} at {record["url"]}', file=sys.stderr)


def redact_sources():
    """Remove URL credentials that earlier versions saved."""
    for folder in snapshots():
        try:
            data = recorded_source(folder.name)
            if data and json.loads(source_record(folder.name).read_text()) != data:
                write_source(folder.name, data)
        except (OSError, ValueError) as exc:  # the other records still get theirs removed
            print(f'jail: could not check {source_record(folder.name)} for credentials ({exc})', file=sys.stderr)


def write_source(name, data):
    path = source_record(name)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp = path.with_name(f'.source-{uuid.uuid4().hex}.tmp')
    temp.write_text(json.dumps(clean_source_record(data)) + '\n')
    temp.replace(path)


def recorded_source(name):
    if name is None:
        return None
    path = source_record(name)
    if path.is_symlink() or not path.is_file():
        return None
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or not all(isinstance(data.get(k), str) for k in ('path', 'branch', 'commit')):
        raise ValueError(f'{path} is damaged; run jail setup --from <your Jail checkout> again')
    # Earlier versions kept the URL as it was. Git's credential helper supplies a sign-in, never this URL.
    return clean_source_record(data)


def stage_commit(commit, objects=None):
    """Stage the snapshot of one exact commit from Jail's mirror (see stage_controller for the rest). objects:
    a checkout's object folder to read it from as well (see checkout_objects)."""
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError(f'{commit!r} is not a commit ID')
    name = commit[:12]
    base = controller_dir()
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = base / name
    if target.exists():
        return name, target, False
    result = mirror_run('archive', '--format=tar', commit, objects=objects, text=False)
    if result.returncode:
        raise ValueError(f'git archive failed: {redact(result.stderr.decode(errors="replace").strip())[-300:]}')
    archive = result.stdout
    stage = Path(tempfile.mkdtemp(prefix=f'.stage-{name}-', dir=base))
    try:
        import io
        import tarfile

        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(stage, filter='data')
        lock_tree(stage, False)
    except BaseException:
        discard_stage(stage)
        raise
    return name, stage, True

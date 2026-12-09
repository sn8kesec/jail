"""Which image a project's shared container runs: chosen on the host, saved with the project.

A project's first start reads config.toml ([projects] image, then the profile's image, else the bundled env image)
and saves the result in host-only state. After that only jail image use changes it. lean and dev are saved as the
image ID that passed Jail's checks, so a moved tag changes nothing. env is the image installed with Jail, which
jail setup, jail update and jail rollback switch together with the controller. No file in a project is read.

A custom image is one the operator built from an official one. jail image add checks it and records it by name, and
only jail image use chooses it.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import config
import engine as engine_mod
import imagediff
import validate
from install import VARIANTS, controller_dir, current_name, installed
from paths import hold, launch_lock, printable, state_path_symlink
from podman import connection_args, podman_connection_args, docker
from profiles import write_managed

FILE = 'image.json'
CHOICE_SCHEMA = 2  # the newest saved choice this version reads: 1 is an official image, 2 a custom one
KEEP = 'localhost/jail-selected'  # a tag per saved image, so a prune never removes one a project runs
CUSTOM_KEEP = 'localhost/jail-custom'  # a recorded custom image's own tag, whatever projects choose
CUSTOM = 'custom:'  # before a custom image's name in a saved choice, so no later official name can match it
NAME = re.compile('[a-z][a-z0-9]*(-[a-z0-9]+)*')
NAME_LIMIT = 40
IMAGE_ID = re.compile('[0-9a-f]{64}')
PROBE_TIMEOUT = 180  # seconds: a cold start of the image, then Codex's sandbox check


def backend():
    return engine_mod.default_engine(runner=docker)


def startup(root):
    """Digest of the files an image starts with. An image made by a Jail with other ones doesn't fit this Jail."""
    files = validate.tied(root)
    manifest = Path(root) / 'containers/build-images.json'
    if manifest.is_file() and (directories := json.loads(manifest.read_text()).get('runtimeDirectories')):
        files['runtimeDirectories'] = directories
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def read(base):
    """The saved choice in a project's state folder, or None. Anything malformed is an error, never a fallback."""
    path = base / FILE
    if link := state_path_symlink(path):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise ValueError(f'{path} cannot be read ({exc}); choose the image again: jail image use') from exc
    keys = {'schema', 'target', 'image', 'startup', 'project'}
    custom = isinstance(data, dict) and data.get('schema') == 2
    if custom:
        keys |= {'variant', 'base'}
    if (
        not isinstance(data, dict)
        or set(data) != keys
        or data['schema'] not in (1, 2)
        or not all(isinstance(data[k], str) for k in keys - {'schema'})
        or (not custom and data['target'] not in VARIANTS)
        or (custom and not (data['target'].startswith(CUSTOM) and is_name(data['target'][len(CUSTOM) :])))
        or (custom and not (data['variant'] in VARIANTS and IMAGE_ID.fullmatch(data['base'])))
        or (data['target'] != 'env' and not IMAGE_ID.fullmatch(data['image']))
    ):
        raise ValueError(f'{path} is not an image choice this Jail can read; choose the image again: jail image use')
    return data


def save(base, record):
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    previous = None
    try:
        previous = read(base)
    except ValueError:
        pass  # choosing again replaces what can't be read
    if record == previous:
        return
    with custom_lock() if is_custom(record) else contextlib.nullcontext():
        if is_custom(record):
            name = custom_name(record['target'])
            kept = customs().get(image_store(), {}).get(name)
            if not kept or kept['image'] != record['image']:
                raise ValueError(
                    f'the recorded image {name} was {"replaced" if kept else "removed"} before the image choice was '
                    'saved; run the command again'
                )
        # The lock setup and rollback scan choices and switch controllers under, so neither can come between this
        # check and the file. It also keeps one project's cleanup from dropping the tag another is just taking.
        with launch_lock():
            if record['target'] != 'env':
                current = current_name()
                if installed(validate.ROOT):
                    if current != validate.ROOT.name:
                        raise ValueError(
                            'the installed Jail changed before the image choice was saved; run the command again'
                        )
                elif current and record['schema'] > choice_schema(controller_dir() / current):
                    raise ValueError(
                        f'the installed Jail ({current}) cannot keep {record["project"]} on its {record["target"]} '
                        'image; first run: '
                        + shlex.join(['jail', 'setup', '--from', str(validate.ROOT), *connection_args()])
                    )
                backend().tag_image(record['image'], keep_tag(record))
            write_managed(base / FILE, json.dumps(record) + '\n', 0o600)
            if previous and previous['target'] != 'env' and keep_tag(previous) != keep_tag(record):
                release(base.parent, previous)


def keep_tag(record):
    return f'{KEEP}:{record["target"].replace(":", "-")}-{record["image"][:12]}'


def release(state, record):
    """Drop an image's keep tag once no project's choice names it. An unreadable choice keeps every image."""
    for path in state.glob(f'*/{FILE}'):
        try:
            other = read(path.parent)
        except ValueError:
            return
        if other and keep_tag(other) == keep_tag(record):
            return
    backend().untag_image(keep_tag(record))


# ---- Which images this Jail built ----------------------------------------------------------------------
# A successful jail build --target records the image ID it made, per image store, in state no container can mount. The
# tag only says where to look. The record says that this user's Jail built that ID from its own Containerfile with these
# startup files. It is not a signature: it says nothing about the packages and base images the build fetched, or
# about a change made by someone who can write this user's files or image store.


def builds_path():
    return controller_dir() / '.official-images.json'


def builds():
    path = builds_path()
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f'{path} must be a regular file')
    try:
        data = json.loads(path.read_text()) if path.exists() else {}
    except ValueError:
        data = None
    if not isinstance(data, dict) or not all(
        isinstance(made, dict) and all(isinstance(b, dict) and set(b) == {'target', 'startup'} for b in made.values())
        for made in data.values()
    ):
        raise ValueError(f'{path} is damaged; remove it, then build the lean and dev images again')
    return data


def image_store():
    """Which image store this command reaches, whichever way it was selected. In an engine operation the rest of the
    command then stays on it, even if Podman's default connection changes."""
    try:
        return backend().identity().identity
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise ValueError(
            'cannot tell which image store Podman uses, so Jail cannot say which images it built there; check that '
            'podman info works and select a connection that podman system connection list shows with --connection'
        ) from exc


def record_build(image, target, store):
    path = builds_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with hold(path.parent / '.official-images.lock'):
        data = builds()
        data.setdefault(store, {})[image] = {'target': target, 'startup': startup(validate.ROOT)}
        write_managed(path, json.dumps(data) + '\n', 0o600)


def command(*words):
    return shlex.join(['jail', *words, *connection_args()])


def rebuild(project, target, variant=None):
    """The commands that repair a project's choice."""
    if not target.startswith(CUSTOM):
        return f'run: {command("build", "--target", target)}, then: {command("image", "use", target, str(project))}'
    name = custom_name(target)
    return f'{build_again(variant, name)}, then: {command("image", "use", name, str(project))}'


def build_again(variant, name):
    image = 'localhost/' + (name if name.startswith('my-') else 'my-' + name)
    first = '' if variant == 'env' else f'run: {command("build", "--target", variant)}, then '
    return (
        f'{first}build it again from the current base, in the folder of its Containerfile: '
        f'{build_line(variant, image)}, then: ' + command('image', 'add', name, image)
    )


def build_line(variant, image):
    podman = shlex.join(['podman', *podman_connection_args(), 'build'])
    return f'{podman} --build-arg BASE="$({command("image", "base", variant)})" -t {image} .'


def configured(project, profile):
    """The target config.toml gives a project that has no saved choice yet."""
    return config.image(project, profile) or 'env'


def make(project, target, image):
    return {
        'schema': 1,
        'target': target,
        'image': image,
        'startup': '' if target == 'env' else startup(validate.ROOT),
        'project': str(project),
    }


def choose(project, base, profile, bundled, *, started, ready):
    """The choice a launch runs: the saved one, or for a new project the one config.toml names, checked first.
    A project started before choices were saved keeps the bundled image, whatever config.toml says now."""
    saved = read(base)
    if saved is None:
        target = 'env' if started else configured(project, profile)
        return make(project, target, bundled) if target == 'env' else candidate(project, target, ready)
    if saved['target'] == 'env':
        return make(project, 'env', bundled)
    if saved['startup'] != startup(validate.ROOT):
        raise ValueError(
            f'{project} runs a {saved["target"]} image made for another version of Jail; '
            + rebuild(project, saved['target'], saved.get('variant'))
        )
    return saved


def candidate(project, target, ready):
    """A freshly checked choice of a built variant, as the image ID its tag names now, or of a recorded image."""
    ready()
    if target.startswith(CUSTOM):
        return custom_candidate(project, target)
    image = built(target)
    check(image, target)
    return make(project, target, image)


def built(target):
    """The image ID the tag of lean or dev names now, if this Jail built it with its own startup files."""
    store = image_store()  # first: it decides where the tag is looked up
    image = backend().image_id(f'localhost/jail:{target}')
    if not image:
        raise ValueError(f'the {target} image has not been built; run: {command("build", "--target", target)}')
    made = builds().get(store, {}).get(image)
    if made != {'target': target, 'startup': startup(validate.ROOT)}:
        what = 'was not built by' if not made or made['target'] != target else 'was built by another version of'
        raise ValueError(f'localhost/jail:{target} {what} this Jail; run: {command("build", "--target", target)}')
    return image


def custom_candidate(project, target):
    name = custom_name(target)
    record = customs().get(image_store(), {}).get(name)
    if not record:
        raise ValueError(
            f'no image named {name} is recorded for this engine; see: {command("image", "list")}, or record one: '
            + command('image', 'add', name, 'IMAGE')
        )
    if not backend().image_exists(record['image']):
        raise ValueError(
            f'the recorded image {name} ({record["image"][:12]}) is gone; ' + build_again(record['variant'], name)
        )
    if record['startup'] != startup(validate.ROOT):
        raise ValueError(
            f'the recorded image {name} was made for another version of Jail; ' + build_again(record['variant'], name)
        )
    check(record['image'], record['variant'], name)
    return {
        **make(project, target, record['image']),
        'schema': 2,
        'variant': record['variant'],
        'base': record['base'],
    }


def check(image, variant, name=None):
    """The image's own checks, then a real start on throwaway state: no network, project, profile or sign-in.
    name: what to call a custom image, which is checked as the official variant it was built from."""
    title = name or variant
    problems = validate.image(image, variant, validate.ROOT)
    if problems:
        repair = build_again(variant, name) if name else f'run: {command("build", "--target", variant)}'
        raise ValueError(f'the {title} image does not fit this Jail; {repair}\n  ' + '\n  '.join(problems))
    from launcher import CODEX_LABEL, SESSION_ENTRY

    name = 'jail-image-check-' + uuid.uuid4().hex[:12]
    try:
        run = backend().run(
            'run',
            '--rm',
            '--name',
            name,
            '--network=none',
            '--read-only',
            '--cap-drop=ALL',
            '--security-opt=no-new-privileges',
            '--security-opt=seccomp=' + str(validate.ROOT / 'containers/codex-seccomp.json'),
            '--security-opt=' + CODEX_LABEL,
            f'--user={os.getuid()}:{os.getgid()}',
            '--pids-limit=256',
            '--tmpfs=/tmp:rw,nosuid,nodev,size=512m',
            '--tmpfs=/home/agent:rw,mode=1777',
            '--tmpfs=/project:rw,mode=1777',
            '--workdir=/project',
            '--entrypoint',
            SESSION_ENTRY,
            image,
            'exec',
            '/bin/true',
            check=False,
            timeout=PROBE_TIMEOUT,
        )
        code, output = run.returncode, (run.stderr or run.stdout or '').strip()[-600:]
    except subprocess.TimeoutExpired:
        code, output = 1, f'it did not start in {PROBE_TIMEOUT} seconds'
    finally:
        backend().remove_container(name, force=True)
    if code:
        raise ValueError(f'the {title} image failed a start on throwaway state: {output}')


def gone(record):
    """The error for a saved image that isn't in this engine's store."""
    return f'the {record["target"]} image saved for {record["project"]} ({record["image"][:12]}) is gone; ' + rebuild(
        record['project'], record['target'], record.get('variant')
    )


def strict_refusal(record, profile):
    """Why a strict profile doesn't launch this choice, or None. Its tool denials hold for the official CLIs only."""
    if not record or not is_custom(record):
        return None
    return (
        f'profile {profile} is strict, and a strict profile does not run a custom image '
        f'({custom_name(record["target"])}); run: {command("image", "use", "env", record["project"])}'
    )


def use(env, project, state, target, restart=False, *, project_identity=None):
    """Switch a project to an official or recorded image. The saved choice changes only after the project's container
    has started on the new one and answered; a crash or failure before that leaves the earlier choice saved, and the
    next launch replaces whatever was left running."""
    with env.engine_operation(), env.project_lock(project):
        env.validate_state_root()
        name = env.names(project)[1]
        env.ensure_engine()
        if target == 'env':
            chosen = make(project, 'env', env.controller_image())
            if backend().image_exists(chosen['image']):
                check(chosen['image'], 'env')
        else:
            chosen = candidate(project, target, env.ensure_engine)
        before = env.inspect(name)
        running = bool(before and before['State']['Running'])
        options = {'project_identity': project_identity} if project_identity is not None else {}
        try:
            with env.forced_image(chosen):
                env.ensure(project, state, check=True, restart=restart, **options)
        except BaseException as exc:
            after = env.inspect(name)
            if not running and after:
                try:
                    env.stop(project, state, report=False)
                except (OSError, ValueError, subprocess.SubprocessError) as left:
                    env.say(f'could not stop it again: {left}')
            if running and not (after and after['State']['Running'] and after.get('Id') == before.get('Id')):
                env.say(f'{target} did not start; starting the image {project} ran before')
                try:
                    env.ensure(project, state, check=True, restart=True, **options)
                except (OSError, ValueError, subprocess.SubprocessError) as again:
                    env.say(f'could not start it again: {again}')
            if isinstance(exc, Exception):
                raise ValueError(f'{project} keeps the image it had: {exc}') from exc
            raise
        if not running:
            env.stop(project, state, report=False)
    return chosen


def describe(project, base, profile, *, started, running):
    """What jail status shows: the choice, whether it's saved, what runs now, and what stops the next launch."""
    found = {'target': None, 'image': None, 'saved': False, 'running': running, 'problem': None}
    record = None
    try:
        record = read(base)
        if record:
            found.update(target=record['target'], image=record['image'], saved=True)
            if record['target'] != 'env' and record['startup'] != startup(validate.ROOT):
                found['problem'] = 'made for another version of Jail; ' + rebuild(
                    project, record['target'], record.get('variant')
                )
        else:
            found['target'] = 'env' if started() else configured(project, profile())
    except (OSError, ValueError) as exc:
        found['problem'] = str(exc)
    if record and is_custom(record):
        found['note'] = replaced_note(record) or base_note(record)
    return found


def choice_schema(root):
    """That version's CHOICE_SCHEMA. One that doesn't say reads official choices if it has this file, else none."""
    containers = Path(root) / 'containers'
    if not (containers / 'images.py').is_file():
        return 0
    check = 'import sys; sys.path.insert(0, sys.argv[1]); import images; print(images.CHOICE_SCHEMA)'
    try:
        result = subprocess.run(
            [sys.executable, '-I', '-B', '-c', check, str(containers)], capture_output=True, timeout=60
        )
        return max(int(result.stdout), 1) if result.returncode == 0 else 1
    except (subprocess.TimeoutExpired, ValueError):
        return 1


def refuse_rollback(root, state):
    """Refuse to switch to a controller that can't read saved choices while a project depends on one: it would start
    that project on the bundled image without saying so."""
    schema = choice_schema(root)
    if schema >= CHOICE_SCHEMA:
        return
    refused = []
    for path in sorted(Path(state).glob(f'*/{FILE}')):
        try:
            record = read(path.parent)
        except ValueError:
            if schema == 0:  # it would ignore the file; any other version refuses it as this one does
                raise
            continue
        if record and record['target'] != 'env' and record['schema'] > schema:
            refused.append((path, record))
    if refused:
        raise ValueError(
            'that version of Jail cannot keep '
            + '\nand cannot keep '.join(
                f'{r["project"]} on its {r["target"]} image; first run: {leave(path, r)}' for path, r in refused
            )
        )


# ---- Custom images ---------------------------------------------------------------------------------------
# jail image add checks an image the operator built from an official one and records it by name, per image store, in
# state no container can mount. The record says that the checks below passed once, for that image ID. Lock order: the
# project lock, this file's lock, the launch lock.


def is_name(text):
    return bool(NAME.fullmatch(text)) and len(text) <= NAME_LIMIT


def target(text):
    """The saved form of an image as a command names it. custom:NAME reaches a name an official image took later."""
    if text in VARIANTS:
        return text
    name = text.removeprefix(CUSTOM)
    if not is_name(name):
        raise ValueError(f'{text!r} names no image; use {", ".join(VARIANTS)} or the name of a custom image')
    return CUSTOM + name


def leave(path, record):
    """The command that takes a project off its saved image. jail image use needs the project's folder, and the tag
    it would drop stays, since another project may share it."""
    if Path(record['project']).is_dir():
        return command('image', 'use', 'env', record['project'])
    return f'(only if its folder will not come back) {shlex.join(["rm", str(path)])}'


def is_custom(record):
    return record['target'].startswith(CUSTOM)


def custom_name(saved):
    return saved.removeprefix(CUSTOM)


def customs_path():
    return controller_dir() / '.custom-images.json'


def custom_lock():
    return hold(controller_dir() / '.custom-images.lock')


def customs():
    path = customs_path()
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f'{path} must be a regular file')
    try:
        data = json.loads(path.read_text()) if path.exists() else {}
    except ValueError:
        data = None
    if not isinstance(data, dict) or not all(
        isinstance(store, dict) and all(valid_record(name, record) for name, record in store.items())
        for store in data.values()
    ):
        raise ValueError(f'{path} is damaged; remove it, then add the custom images again')
    return data


def valid_record(name, record):
    return (
        is_name(name)
        and isinstance(record, dict)
        and set(record) == {'image', 'base', 'startup', 'variant', 'added'}
        and all(isinstance(value, str) for value in record.values())
        and record['variant'] in VARIANTS
        and bool(IMAGE_ID.fullmatch(record['image']) and IMAGE_ID.fullmatch(record['base']))
    )


def record_tag(name, image):
    return f'{CUSTOM_KEEP}:{name}-{image[:12]}'


def base_image(env, variant):
    """The ID of the official image a custom one is built from now, on the selected engine."""
    if variant != 'env':
        return built(variant)
    image = backend().image_id(env.controller_image())
    if not image:
        raise ValueError(f'the image installed with Jail is gone; run: {command("setup")}')
    return image


def base_note(record):
    """What status says of a custom image whose base isn't the current one, which its checks still accept."""
    import jail_env

    try:
        if base_image(jail_env, record['variant']) != record['base']:
            return f'its base is not the current {record["variant"]} image; its CLIs may be older'
    except (OSError, ValueError, subprocess.SubprocessError):
        return f'cannot tell whether its base is the current {record["variant"]} image'
    return None


def replaced_note(record):
    """What status says of a project whose image is no longer the one recorded under its name."""
    name = custom_name(record['target'])
    try:
        kept = customs().get(image_store(), {}).get(name)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if kept and kept['image'] != record['image']:
        return f'{name} now names another image; run: {command("image", "use", name, record["project"])}'
    return None


def inspected(ref):
    """Podman's record of one image in the store, or None."""
    result = backend().run('image', 'inspect', '--format', 'json', ref, check=False)
    if result.returncode:
        return None
    try:
        (info,) = json.loads(result.stdout)
        info['Id'] = info['Id'].removeprefix('sha256:')
        if not IMAGE_ID.fullmatch(info['Id']) or not isinstance(info['RootFS']['Layers'], list):
            raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError(f'Podman returned an unreadable record of image {ref}') from exc
    return info


def bases(env, store):
    """[(variant, record)] of the official images of this Jail that are still in the store."""
    current = startup(validate.ROOT)
    found = [('env', env.controller_image())]
    for image, made in builds().get(store, {}).items():
        if made['startup'] == current and made['target'] in VARIANTS:
            found.append((made['target'], image))
    return [(variant, info) for variant, image in found if (info := inspected(image))]


def find_base(info, official):
    """The official image whose layers an image starts with; the longest match, when several do."""
    layers, best = info['RootFS']['Layers'], None
    for variant, base in official:
        size = len(base['RootFS']['Layers'])
        if size and layers[:size] == base['RootFS']['Layers'] and (not best or size > best[0]):
            best = size, variant, base
    if not best:
        raise ValueError(
            'the image does not start with the layers of an official image of this Jail in this store. Build it '
            'FROM one of these, and build a base that left the store again: '
            + ', '.join(command('image', 'base', variant) for variant in VARIANTS)
        )
    return best[1:]


SETTINGS = ('User', 'Entrypoint', 'Cmd', 'WorkingDir', 'Env', 'Volumes', 'Healthcheck', 'StopSignal', 'OnBuild')
SETTINGS += ('ExposedPorts',)


def settings(info):
    """What an image tells the engine. Podman keeps some outside Config."""
    config = info.get('Config') or {}
    return {key: config.get(key) or info.get(key) or None for key in SETTINGS}


def say(message):
    print('jail: ' + message, file=sys.stderr, flush=True)


def add(env, name, ref):
    """Check an image the operator built from an official one, and record it by name. Nothing is pulled or built."""
    if not is_name(name) or name in VARIANTS:
        raise ValueError(
            f'{name!r} cannot name a custom image; use lowercase letters, digits and single hyphens, starting with a '
            f'letter, at most {NAME_LIMIT} characters, and not {", ".join(VARIANTS)}'
        )
    if ref.startswith('-'):
        raise ValueError(f'{ref} is not an image name or ID')
    with env.engine_operation():
        env.ensure_engine()
        store, current = image_store(), startup(validate.ROOT)
        info = inspected(ref)
        if not info:
            raise ValueError(f'there is no image {ref} in this image store; Jail pulls nothing')
        image = info['Id']
        host = json.loads(backend().run('info', '--format', 'json').stdout)['host']
        if (info.get('Os'), info.get('Architecture')) != ('linux', host.get('arch')):
            raise ValueError(f'{ref} is for {info.get("Os")}/{info.get("Architecture")}, not linux/{host.get("arch")}')
        variant, base = find_base(info, bases(env, store))
        wanted, found = settings(base), settings(info)
        changed = [key for key in SETTINGS if wanted[key] != found[key]]
        if changed:
            raise ValueError(
                f'{ref} changes {", ".join(changed)} of the {variant} image it was built from; end its Containerfile '
                'with the settings it started with (USER agent, and no ENV, ENTRYPOINT or similar lines)'
            )
        say(f'comparing {ref} with the {variant} image it was built from; this takes minutes')
        problems = imagediff.compare(imagediff.export(base['Id']), imagediff.export(image))
        if problems:
            more = f'\n  and {len(problems) - 20} more' if len(problems) > 20 else ''
            raise ValueError(
                f'{ref} changes files Jail runs or reads:\n  ' + '\n  '.join(printable(p) for p in problems[:20]) + more
            )
        say(f'starting {ref} on throwaway state')
        check(image, variant, name)
        if note := base_note({'variant': variant, 'base': base['Id']}):
            say(f'{name}: {note}')
        with custom_lock():
            data = customs()
            old = data.setdefault(store, {}).get(name)
            backend().tag_image(image, record_tag(name, image))
            data[store][name] = {
                'image': image,
                'base': base['Id'],
                'startup': current,
                'variant': variant,
                'added': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            }
            write_managed(customs_path(), json.dumps(data) + '\n', 0o600)
            if old and record_tag(name, old['image']) != record_tag(name, image):
                backend().untag_image(record_tag(name, old['image']))
    return data[store][name]


def remove(env, name, state):
    """Forget a recorded image, unless a project's saved choice names it. Its image and any project's tag stay."""
    with env.engine_operation():
        env.ensure_engine()
        store = image_store()
        with custom_lock():
            data = customs()
            if name not in data.get(store, {}):
                raise ValueError(f'no image named {name} is recorded for this engine; see: {command("image", "list")}')
            users = [
                (p, r)
                for p in sorted(Path(state).glob(f'*/{FILE}'))
                if (r := read(p.parent)) and r['target'] == CUSTOM + name
            ]
            if users:
                raise ValueError(
                    f'{name} is the saved image of these projects. First run these, each with the --connection of the '
                    'engine its project uses:\n  ' + '\n  '.join(leave(p, r) for p, r in users)
                )
            record = data[store].pop(name)
            write_managed(customs_path(), json.dumps(data) + '\n', 0o600)
            backend().untag_image(record_tag(name, record['image']))


def listed(env):
    """[(name, image, state)] of the official images and the recorded ones on the selected engine."""
    with env.engine_operation():
        env.ensure_engine()
        found = []
        for variant in VARIANTS:
            try:
                found.append((variant, base_image(env, variant), 'official'))
            except ValueError as exc:
                found.append((variant, '', str(exc)))
        for name, record in sorted(customs().get(image_store(), {}).items()):
            state = f'custom, from {record["variant"]}, added {record["added"]}'
            if not backend().image_exists(record['image']):
                state += '; gone; ' + build_again(record['variant'], name)
            elif record['startup'] != startup(validate.ROOT):
                state += '; made for another version of Jail; ' + build_again(record['variant'], name)
            elif note := base_note(record):
                state += '; ' + note
            found.append((name, record['image'], state))
        return found

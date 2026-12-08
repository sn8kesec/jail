"""Which official image a project runs: the host's choice, saved once, changed only by jail image use. The real
ensure, start_locked and stop run against a fake engine that knows images, tags and what each container runs."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from test_lifecycle_races import Actor, World, done, jail, real_project, wait_until_blocked_or_done  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
ENV, LEAN, LEAN2, DEV = (c * 64 for c in 'e123')


class Images(World):
    """World, with an image store. bad: images whose project container won't start. checked: images check() passed."""

    def __init__(self, jail, monkeypatch, project):  # noqa: F811
        super().__init__(jail, monkeypatch, project)
        env = self.env
        self.default, self.uris = 'one', {n: f'ssh://core@127.0.0.1:{p}/podman.sock' for n, p in (('one', 1), ('other', 2))}
        self.ids, self.tags = {ENV, LEAN, LEAN2, DEV}, {
            'localhost/jail:lean': LEAN, 'localhost/jail:dev': DEV, 'localhost/jail:env': ENV}
        self.runs, self.bad, self.checked, self.unfit, self.made = {}, {}, [], set(), 0
        monkeypatch.setattr(env, 'controller_image', lambda: ENV)
        monkeypatch.setattr(env.images, 'backend', env.backend)
        monkeypatch.setattr(env.images, 'check', self.check)
        for image, target in ((LEAN, 'lean'), (LEAN2, 'lean'), (DEV, 'dev')):
            env.images.record_build(image, target, env.images.image_store())

    def check(self, image, target):
        self.checked.append((image, target))
        if image in self.unfit:
            raise ValueError(f'the {target} image does not fit this Jail')

    def resolve(self, ref):
        return ref if ref in self.ids else self.tags.get(ref)

    def docker(self, *args, check=True, **kw):
        args = tuple(map(str, args))
        if args[0] == 'info':
            return done(json.dumps({'host': {'hostname': 'vm', 'serviceIsRemote': True}, 'store': {'graphRoot': '/store'}}))
        if args[:3] == ('system', 'connection', 'list'):
            return done(json.dumps([{'Name': n, 'URI': u, 'Default': n == self.default} for n, u in self.uris.items()]))
        if args[:2] == ('image', 'inspect'):
            found = self.resolve(args[-1])
            return done(found or '') if found else subprocess.CompletedProcess(args, 1, '', 'no such image')
        if args[:2] == ('image', 'exists'):
            return subprocess.CompletedProcess(args, 0 if self.resolve(args[-1]) else 1, '', '')
        if args[0] == 'tag':
            self.tags[args[2]] = self.resolve(args[1])
            return done()
        if args[0] == 'untag':
            self.tags.pop(args[1], None)
            return done()
        if args[0] == 'run' and '--name' in args:
            name = args[args.index('--name') + 1]
            image = next(a for a in args if a in self.ids)
            if name == self.name and image in self.bad:
                raise self.bad[image]
            self.made += 1
            self.runs[name] = (image, f'{name}-{self.made}')
        return super().docker(*args, check=check, **kw)

    def inspect(self, name):
        info = super().inspect(name)
        if info:
            image, ident = self.runs[name]
            info.update(Image=image, Id=ident)
        return info

    @property
    def base(self):
        return self.state / self.tag

    def record(self):
        return self.env.images.read(self.base)

    def running(self):
        return self.runs[self.name][0] if self.name in self.containers else None

    def start(self, **kw):
        return self.env.ensure(self.project, self.state, **kw)

    def use(self, target, **kw):
        return self.env.images.use(self.env, self.project, self.state, target, **kw)

    def configure(self, text):
        path = Path.home() / '.config/jail/config.toml'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('version = 1\n' + text)


@pytest.fixture
def world(jail, monkeypatch, real_project):  # noqa: F811
    return Images(jail, monkeypatch, real_project)


def other(record):
    """A choice an image of another Jail version left behind."""
    return {**record, 'startup': 'f' * 64}


# ---- what a project starts with ---------------------------------------------------------------------

def test_a_project_with_no_setting_runs_and_saves_the_bundled_image(world):
    world.start()
    assert world.running() == ENV and world.record()['target'] == 'env' and world.checked == []


@pytest.mark.parametrize('text, image, target', [
    ('[defaults]\nprofile = "work"\n[profiles.work]\nimage = "lean"\n', LEAN, 'lean'),
    ('[defaults]\nprofile = "work"\n[profiles.work]\nimage = "lean"\n[projects."{p}"]\nimage = "dev"\n', DEV, 'dev'),
    ('[defaults]\nprofile = "work"\n[profiles.work]\nimage = "lean"\n[projects."{p}"]\nimage = "env"\n', ENV, 'env'),
])
def test_a_new_project_takes_its_own_setting_then_its_profiles(world, text, image, target):
    world.configure(text.replace('{p}', str(world.project)))
    world.start()
    assert world.running() == image
    saved = world.record()
    assert (saved['target'], saved['image'], saved['project']) == (target, image, str(world.project))
    assert world.checked == ([] if target == 'env' else [(image, target)])


def test_only_the_project_container_runs_the_chosen_image(world):
    world.configure('[profiles.work]\nimage = "lean"\n')
    world.start(profile='work')
    assert world.runs[world.name][0] == LEAN
    assert {world.runs[n][0] for n in (world.relay, world.bridge)} == {ENV}


def test_a_project_from_before_choices_keeps_the_bundled_image(world):
    """Its profile names another image by the time it first starts under this version."""
    policy = world.base / 'policy'
    policy.mkdir()
    (policy / 'session.json').write_text(json.dumps({'profile': 'work', 'allow_hosts': []}))
    world.configure('[defaults]\nprofile = "work"\n[profiles.work]\nimage = "lean"\n')
    world.start()
    assert world.running() == ENV and world.record()['target'] == 'env'


def test_a_changed_setting_or_profile_does_not_change_a_saved_choice(world):
    world.configure('[profiles.work]\nimage = "lean"\n[profiles.home]\nimage = "dev"\n')
    world.start(profile='work')
    world.configure('[profiles.work]\nimage = "dev"\n[profiles.home]\nimage = "dev"\n')
    world.start(profile='work', restart=True)
    assert world.running() == LEAN
    world.start(profile='home')
    assert world.running() == LEAN and world.record()['target'] == 'lean'


def test_a_moved_tag_does_not_change_a_saved_choice(world):
    world.configure('[profiles.work]\nimage = "lean"\n')
    world.start(profile='work')
    world.tags['localhost/jail:lean'] = LEAN2
    world.start(profile='work', restart=True)
    assert world.running() == LEAN
    assert world.tags[f'localhost/jail-selected:lean-{LEAN[:12]}'] == LEAN  # kept from a prune


def test_env_follows_the_image_installed_with_jail(world, monkeypatch):
    world.start()
    world.ids.add('9' * 64)
    monkeypatch.setattr(world.env, 'controller_image', lambda: '9' * 64)  # jail update
    world.start()
    assert world.running() == '9' * 64 and world.record()['image'] == '9' * 64


def test_files_in_the_project_select_nothing(world):
    for rel in ('image.json', '.jail/config.toml', 'config.toml', '.config/jail/config.toml', 'jail.toml'):
        path = world.project / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(world.env.images.make(world.project, 'lean', LEAN)) if rel.endswith('json') else
                        f'version = 1\nimage = "lean"\n[profiles.default]\nimage = "lean"\n[projects."{world.project}"]\nimage = "lean"\n')
    world.start()
    assert world.running() == ENV and world.record()['target'] == 'env'


def test_the_saved_choice_is_outside_everything_the_container_mounts(world, monkeypatch):
    seen = []
    real = world.docker
    monkeypatch.setattr(world.env, 'docker', lambda *a, **k: (seen.append(list(map(str, a))), real(*a, **k))[1])
    world.start()
    run = next(a for a in seen if a[0] == 'run' and a[a.index('--name') + 1] == world.name)
    sources = [w.split('src=')[1].split(',')[0] for w in run if 'src=' in w]
    record = world.base / 'image.json'
    assert sources and record.is_file() and not [s for s in sources if record.is_relative_to(s)]


# ---- what refuses to launch -------------------------------------------------------------------------

def test_a_setting_whose_image_was_never_built_names_the_build(world):
    world.configure('[profiles.work]\nimage = "lean"\n')
    del world.tags['localhost/jail:lean']
    with pytest.raises(ValueError, match='has not been built; run: jail build --target lean'):
        world.start(profile='work')
    assert not world.containers and world.record() is None


def test_an_image_that_fails_its_check_is_never_saved(world):
    world.configure('[profiles.work]\nimage = "lean"\n')
    world.unfit.add(LEAN)
    with pytest.raises(ValueError, match='does not fit'):
        world.start(profile='work')
    assert not world.containers and world.record() is None


def test_a_missing_saved_image_refuses_with_the_repair(world):
    world.use('lean')
    world.ids.discard(LEAN)
    world.tags['localhost/jail:lean'] = LEAN2
    with pytest.raises(ValueError) as exc:
        world.start()
    assert f'({LEAN[:12]}) is gone; run: jail build --target lean, then: jail image use lean {world.project}' in str(exc.value)
    assert not world.containers


def test_an_image_made_for_another_version_refuses_with_the_repair(world):
    world.use('lean')
    world.env.images.save(world.base, other(world.record()))
    with pytest.raises(ValueError, match='made for another version of Jail; run: jail build --target lean, then: jail image use lean'):
        world.start()
    assert not world.containers
    world.use('lean')  # the repair
    world.start()
    assert world.running() == LEAN


@pytest.mark.parametrize('text', ['', '[]', '{"schema": 1}', 'REPLACE:schema:2', 'REPLACE:target:"toolbox"',
                                  'REPLACE:image:"localhost/jail:lean"', 'REPLACE:extra:1'])
def test_a_choice_it_cannot_read_stops_the_launch_and_choosing_again_repairs_it(world, text):
    world.use('lean')
    if text.startswith('REPLACE:'):
        _, key, value = text.split(':', 2)
        text = json.dumps({**world.record(), key: json.loads(value)})
    path = world.base / 'image.json'
    path.write_text(text)
    with pytest.raises(ValueError, match='jail image use'):
        world.start()
    assert not world.containers
    world.use('env')
    world.start()
    assert world.running() == ENV


def test_a_symlinked_choice_is_refused(world, tmp_path):
    world.use('lean')
    path = world.base / 'image.json'
    path.rename(tmp_path / 'elsewhere.json')
    path.symlink_to(tmp_path / 'elsewhere.json')
    with pytest.raises(ValueError, match='symlink'):
        world.start()


@pytest.mark.parametrize('where', ['[profiles.work]\nimage = {}\n', '[projects."/x"]\nimage = {}\n'])
@pytest.mark.parametrize('value', ['"toolbox"', '"localhost/jail:lean"', '1', '["lean"]', '""'])
def test_config_accepts_only_the_official_images(world, where, value):
    world.configure(where.format(value))
    with pytest.raises(ValueError, match='image must be one of env, lean, dev'):
        world.env.config.load()


def test_config_and_the_builds_name_the_same_images(world):
    assert world.env.config.IMAGES == world.env.images.VARIANTS


@pytest.mark.parametrize('ref, target, message', [
    ('f' * 64, 'lean', 'was not built by this Jail'),  # any other image, however well it would pass the checks
    (DEV, 'lean', 'was not built by this Jail'),
    (LEAN, 'dev', 'was not built by this Jail'),
])
def test_a_retagged_image_is_refused_before_any_of_it_runs(world, ref, target, message):
    world.ids.add(ref)
    world.tags[f'localhost/jail:{target}'] = ref
    with pytest.raises(ValueError, match=f'{message}; run: jail build --target {target}'):
        world.use(target)
    world.configure(f'[profiles.work]\nimage = "{target}"\n')
    with pytest.raises(ValueError, match=message):
        world.start(profile='work')
    assert world.checked == [] and not world.containers and world.record() is None


def test_an_image_built_by_another_version_or_on_another_engine_is_refused(world, monkeypatch):
    images = world.env.images
    with monkeypatch.context() as patch:
        patch.setenv('JAIL_PODMAN_CONNECTION', 'other')
        with pytest.raises(ValueError, match='not built by this Jail; run: jail build --target lean --connection other'):
            world.use('lean')
    with monkeypatch.context() as patch:
        patch.setattr(images, 'startup', lambda root: 'f' * 64)
        images.record_build(LEAN, 'lean', images.image_store())
    with pytest.raises(ValueError, match='built by another version of this Jail'):
        world.use('lean')
    images.record_build(LEAN, 'lean', images.image_store())
    world.use('lean')


@pytest.mark.parametrize('variable, value', [('JAIL_PODMAN_CONNECTION', 'one'), ('CONTAINER_CONNECTION', 'one'),
                                             ('CONTAINER_HOST', 'one'), ('JAIL_PODMAN_CONNECTION', 'alias')])
def test_a_build_is_accepted_through_every_route_to_its_store(world, monkeypatch, variable, value):
    world.uris['alias'] = world.uris['one']
    monkeypatch.setenv(variable, world.uris[value] if variable == 'CONTAINER_HOST' else value)
    world.use('lean')
    assert world.record()['image'] == LEAN


@pytest.mark.parametrize('variable', [None, 'CONTAINER_CONNECTION', 'CONTAINER_HOST'])
def test_another_store_behind_the_default_route_does_not_share_the_build(world, monkeypatch, variable):
    if variable:
        monkeypatch.setenv(variable, world.uris['other'] if variable == 'CONTAINER_HOST' else 'other')
    else:
        world.default = 'other'
    with pytest.raises(ValueError, match='was not built by this Jail'):
        world.use('lean')
    assert world.checked == [] and world.record() is None


@pytest.mark.parametrize('how', ['unnamed', 'unreadable', 'failing'])
def test_a_store_that_cannot_be_identified_is_refused(world, monkeypatch, how):
    if how == 'unnamed':
        monkeypatch.setenv('CONTAINER_HOST', 'ssh://elsewhere/podman.sock')
    real = world.docker

    def docker(*args, **kw):
        if args[0] == 'info' and how == 'unreadable':
            return done('not json')
        if args[0] == 'info' and how == 'failing':
            raise subprocess.CalledProcessError(125, args)
        return real(*args, **kw)
    monkeypatch.setattr(world.env, 'docker', docker)
    with pytest.raises(ValueError, match='cannot tell which image store'):
        world.use('lean')
    assert world.checked == [] and world.record() is None
    if how == 'failing':  # every start asks podman info for the engine's user, so this one fails too, and the choice stays
        with pytest.raises(ValueError, match='keeps the image it had'):
            world.use('env')
    else:
        world.use('env')  # the bundled image needs no build record


@pytest.mark.parametrize('text', ['', '[]', '{"default": []}', '{"default": {"x": "lean"}}'])
def test_a_damaged_build_record_refuses_and_says_so(world, text):
    path = world.env.images.builds_path()
    path.chmod(0o600)
    path.write_text(text)
    with pytest.raises(ValueError, match='is damaged; remove it'):
        world.use('lean')


def test_a_missing_saved_image_is_noticed_while_a_container_runs(world):
    world.use('lean')
    world.start()
    world.ids.discard(LEAN)
    running = dict(world.runs)
    with pytest.raises(ValueError, match='is gone; run: jail build --target lean'):
        world.start()
    assert world.runs == running and world.name in world.containers  # nothing was replaced


# ---- jail image use ---------------------------------------------------------------------------------

@pytest.mark.parametrize('was_running', [True, False])
def test_a_switch_checks_then_starts_then_saves(world, was_running):
    world.start()
    if not was_running:
        world.env.stop(world.project, world.state, report=False)
    world.use('lean')
    assert world.checked == [(LEAN, 'lean')] and world.record()['image'] == LEAN
    assert world.running() == (LEAN if was_running else None)  # left as it was found
    world.start()
    assert world.running() == LEAN
    world.use('env')
    assert world.running() == ENV and world.record()['target'] == 'env'
    assert not [t for t in world.tags if 'jail-selected' in t]  # nothing keeps the old image


def test_a_failed_check_never_touches_the_running_container(world):
    world.start()
    before = world.runs[world.name]
    world.unfit.add(DEV)
    with pytest.raises(ValueError, match='does not fit'):
        world.use('dev')
    assert world.runs[world.name] == before and world.record()['target'] == 'env'


@pytest.mark.parametrize('error', [ValueError('Codex startup timed out'), KeyboardInterrupt()])
def test_a_failed_or_interrupted_switch_restores_the_earlier_image(world, error):
    world.use('lean')
    world.start()
    world.bad[DEV] = error
    with pytest.raises((ValueError, KeyboardInterrupt)):
        world.use('dev')
    assert world.record()['target'] == 'lean' and world.running() == LEAN
    assert not [t for t in world.tags if t.startswith('localhost/jail-selected:dev')]


def test_a_failed_switch_of_a_stopped_project_leaves_it_stopped(world):
    world.start()
    world.env.stop(world.project, world.state, report=False)
    world.bad[DEV] = ValueError('no')
    with pytest.raises(ValueError, match='keeps the image it had: no'):
        world.use('dev')
    assert world.record()['target'] == 'env' and not world.containers


@pytest.mark.parametrize('was_running', [True, False])
def test_a_choice_that_cannot_be_saved_restores_the_earlier_state(world, monkeypatch, was_running):
    world.start()
    if not was_running:
        world.env.stop(world.project, world.state, report=False)
    real = world.env.images.write_managed

    def full(path, text, mode=0o444):
        if 'dev' in text:
            raise OSError('no space left on device')
        return real(path, text, mode)
    monkeypatch.setattr(world.env.images, 'write_managed', full)
    with pytest.raises(ValueError, match='no space left'):
        world.use('dev')
    assert world.record()['target'] == 'env' and world.running() == (ENV if was_running else None)
    assert was_running or not world.containers


def test_a_first_switch_killed_before_its_save_keeps_the_configured_default(world, monkeypatch):
    """The trial start writes the same state a finished start does; none of it may read as an older project."""
    class Killed(BaseException):
        pass

    def killed(*a):
        raise Killed
    world.configure('[defaults]\nprofile = "work"\n[profiles.work]\nimage = "lean"\n')
    images = world.env.images
    with monkeypatch.context() as patch, pytest.raises(Killed):
        patch.setattr(images, 'save', killed)
        with world.env.forced_image(images.make(world.project, 'dev', DEV)):
            world.start()
    assert world.running() == DEV and (world.base / 'policy/session.json').is_file()
    assert world.env.status(world.project, world.state)['selected_image']['target'] == 'lean'
    world.env.stop(world.project, world.state, report=False)  # what it left is read the same after a stop
    world.start()
    assert world.running() == LEAN and world.record()['target'] == 'lean'


def test_a_first_start_killed_midway_keeps_the_configured_default(world, monkeypatch):
    class Killed(BaseException):
        pass

    def killed(*a, **k):
        raise Killed
    world.configure('[defaults]\nprofile = "work"\n[profiles.work]\nimage = "lean"\n')
    images = world.env.images
    with monkeypatch.context() as patch, pytest.raises(Killed):
        patch.setattr(world.env, 'link_ssh', killed)
        patch.setattr(world.env, 'stop', lambda *a, **k: None)  # nothing cleans up after SIGKILL
        with world.env.forced_image(images.make(world.project, 'dev', DEV)):
            world.start()
    assert (world.base / 'pending-home.json').is_file() and (world.base / 'policy/session.json').is_file()
    world.start()
    assert world.running() == LEAN and world.record()['target'] == 'lean'


@pytest.fixture
def installed(world, monkeypatch, tmp_path):
    """The target shares the runtime layout but predates saved image choices."""
    launcher, images = world.jail.launcher, world.env.images
    current = {'name': images.validate.ROOT.name}
    old = world.jail.install.controller_dir() / 'old'
    (old / 'containers').mkdir(parents=True)
    manifest = ROOT / 'containers/build-images.json'
    (old / 'containers/build-images.json').write_text(manifest.read_text())
    monkeypatch.setattr(images, 'installed', lambda root: True)
    monkeypatch.setattr(images, 'current_name', lambda: current['name'])
    monkeypatch.setattr(launcher, 'previous_name', lambda: 'old')
    monkeypatch.setattr(launcher, 'recorded_images', lambda name: {'env': ENV})
    monkeypatch.setattr(launcher, 'docker', world.docker)
    monkeypatch.setattr(launcher, 'rollback_controller', lambda: current.update(name='old'))
    return current


def test_a_rollback_between_readiness_and_the_save_stops_the_save(world, monkeypatch, installed):
    world.start()
    images, real, saves = world.env.images, world.env.images.save, []

    def save(base, record):
        if record['target'] == 'dev' and not saves:
            saves.append(record)
            assert world.running() == DEV  # it answered; only the save is left
            assert world.jail.launcher.rollback() == 0
        return real(base, record)
    monkeypatch.setattr(images, 'save', save)
    with pytest.raises(ValueError, match='the installed Jail changed before the image choice was saved'):
        world.use('dev')
    assert installed['name'] == 'old' and world.record()['target'] == 'env' and world.running() == ENV
    assert not [t for t in world.tags if 'jail-selected' in t]


def test_a_rollback_during_the_save_waits_and_is_refused(world, monkeypatch, installed):
    world.start()
    images, real, actors = world.env.images, world.env.images.write_managed, []
    # The save must hold the lock the rollback takes, through the same patched hold.
    monkeypatch.setattr(images, 'launch_lock', world.jail.launcher.launch_lock)

    def write(path, text, mode=0o444):
        if path.name == images.FILE and '"dev"' in text and not actors:
            actors.append(Actor(world.jail.launcher.rollback))
            wait_until_blocked_or_done(world.jail, actors[0])
            assert not actors[0].finished.is_set()
        return real(path, text, mode)
    monkeypatch.setattr(images, 'write_managed', write)
    world.use('dev')
    with pytest.raises(ValueError, match='cannot keep .* on its dev image'):
        actors[0].result()
    assert installed['name'] != 'old' and world.record()['target'] == 'dev' and world.running() == DEV


def test_a_first_save_from_settings_checks_the_controller_too(world, installed):
    world.configure('[profiles.work]\nimage = "lean"\n')
    installed['name'] = 'old'
    with pytest.raises(ValueError, match='the installed Jail changed'):
        world.start(profile='work')
    assert not world.containers and world.record() is None


@pytest.fixture
def from_checkout(world):
    """This code runs from a checkout; the returned function makes a version the installed one."""
    root = world.jail.install.controller_dir()

    def activate(name, reads):
        (root / name / 'containers').mkdir(parents=True, exist_ok=True)
        if reads:
            (root / name / 'containers/images.py').touch()
        (root / 'current').unlink(missing_ok=True)
        (root / 'current').symlink_to(name)
    activate('new', True)
    return activate


def test_a_rollback_during_a_switch_from_a_checkout_stops_the_save(world, monkeypatch, from_checkout):
    world.start()
    images, real, saves = world.env.images, world.env.images.save, []

    def save(base, record):
        if record['target'] == 'dev' and not saves:
            saves.append(record)
            assert world.running() == DEV  # it answered; only the save is left
            images.refuse_rollback(world.jail.install.controller_dir() / 'old', world.state)
            from_checkout('old', False)
        return real(base, record)
    monkeypatch.setattr(images, 'save', save)
    with pytest.raises(ValueError, match=r'the installed Jail \(old\) cannot keep .* on its dev image; first run: jail setup'):
        world.use('dev')
    assert world.record()['target'] == 'env' and world.running() == ENV
    assert not [t for t in world.tags if 'jail-selected' in t]


def test_a_first_save_from_settings_in_a_checkout_checks_the_controller_too(world, from_checkout):
    world.configure('[profiles.work]\nimage = "lean"\n')
    from_checkout('old', False)
    with pytest.raises(ValueError, match='cannot keep .* on its lean image'):
        world.start(profile='work')
    assert not world.containers and world.record() is None
    from_checkout('new', True)
    world.start(profile='work')
    assert world.running() == LEAN


def test_a_checkout_saves_env_whatever_is_installed_and_lean_when_nothing_is(world, from_checkout):
    from_checkout('old', False)
    world.start()
    assert world.record()['target'] == 'env'
    (world.jail.install.controller_dir() / 'current').unlink()
    world.use('lean')
    assert world.record()['target'] == 'lean'


def test_a_choice_that_is_a_pipe_holds_a_switch_at_its_save_after_the_start(world):
    """What integration/test_image_selection.py relies on: a switch first reads image.json in its save."""
    world.start()
    path = world.base / 'image.json'
    saved = path.read_text()
    path.unlink()
    os.mkfifo(path)
    switch = Actor(world.use, 'dev')
    switch.start()
    for _ in range(1000):
        try:
            pipe = os.open(path, os.O_WRONLY | os.O_NONBLOCK)  # opens only once the switch is reading it
            break
        except OSError:
            assert not switch.finished.is_set(), switch.error
            time.sleep(0.01)
    else:
        pytest.fail('the switch never read its choice')
    assert world.running() == DEV and path.is_fifo() and not switch.finished.is_set()
    path.unlink()
    path.write_text(saved)
    with os.fdopen(pipe, 'w') as write:
        write.write(saved)
    switch.result()
    assert world.record()['target'] == 'dev'


def test_a_switch_killed_after_its_start_is_undone_by_the_next_launch(world, monkeypatch):
    """As SIGKILL leaves it: the new container is up and no handler ran, but the saved choice is the earlier one."""
    class Killed(BaseException):
        pass

    def killed(*a):
        raise Killed
    world.start()
    images = world.env.images
    with monkeypatch.context() as patch, pytest.raises(Killed):
        patch.setattr(images, 'save', killed)
        with world.env.forced_image(images.make(world.project, 'dev', DEV)):
            world.start(restart=True)
    assert world.running() == DEV and world.record()['target'] == 'env'
    world.start()
    assert world.running() == ENV


def test_a_switch_refuses_while_something_runs_in_the_container(world, monkeypatch):
    world.start()
    monkeypatch.setattr(world.env, 'active_sessions', lambda name: 1)
    with pytest.raises(ValueError, match='still running in it'):
        world.use('dev')
    assert world.running() == ENV and world.record()['target'] == 'env'
    world.use('dev', restart=True)
    assert world.running() == DEV and world.record()['target'] == 'dev'


def test_a_launch_during_a_switch_waits_and_then_sees_the_new_choice(world, monkeypatch):
    world.start()
    actor, real = None, world.check

    def check(image, target):
        nonlocal actor
        if actor is None:
            actor = Actor(world.env.ensure, world.project, world.state)
            wait_until_blocked_or_done(world.jail, actor)
            assert not actor.finished.is_set()
        real(image, target)
    monkeypatch.setattr(world.env.images, 'check', check)
    # The launch is a thread here, so its admission would otherwise look like this process's own.
    monkeypatch.setattr(world.env, 'admitted_elsewhere', lambda *a: 0)
    world.use('dev')
    actor.result()
    assert world.running() == DEV and world.record()['target'] == 'dev'


def test_an_image_two_projects_run_is_kept_until_neither_does(world):
    world.use('lean')
    tag, images = f'localhost/jail-selected:lean-{LEAN[:12]}', world.env.images
    second = world.state / ('a' * 16)
    images.save(second, images.make('/elsewhere', 'lean', LEAN))
    world.use('env')
    assert tag in world.tags
    images.save(second, images.make('/elsewhere', 'env', ENV))
    assert tag not in world.tags


# ---- the check itself -------------------------------------------------------------------------------

def test_the_check_starts_the_image_on_throwaway_state_under_the_runtime_restrictions(jail, monkeypatch):  # noqa: F811
    images, calls = jail.jail_env.images, []

    def docker(*args, **kw):
        calls.append((list(map(str, args)), kw))
        return done()
    monkeypatch.setattr(images, 'docker', docker)
    monkeypatch.setattr(images.validate, 'image', lambda *a: [])
    images.check(LEAN, 'lean')
    (run, options), (removed, _) = calls
    for flag in ('--network=none', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges'):
        assert flag in run
    assert any('seccomp=' in w for w in run) and '--tmpfs=/home/agent:rw,mode=1777' in run
    assert not [w for w in run if w in ('-v', '--volume', '--mount') or w.startswith(('--mount=', '--volume='))]
    assert options['timeout'] == images.PROBE_TIMEOUT and LEAN in run
    assert removed[:2] == ['rm', '-f'] and removed[2] == run[run.index('--name') + 1]


@pytest.mark.parametrize('outcome, message', [
    (subprocess.CompletedProcess([], 2, '', 'Codex inner sandbox preflight failed'), 'preflight failed'),
    (subprocess.TimeoutExpired('podman', 1), 'did not start in'),
])
def test_a_start_that_fails_or_hangs_fails_the_check_and_is_removed(jail, monkeypatch, outcome, message):  # noqa: F811
    images, calls = jail.jail_env.images, []

    def docker(*args, **kw):
        calls.append(args[0])
        if args[0] == 'run':
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        return done()
    monkeypatch.setattr(images, 'docker', docker)
    monkeypatch.setattr(images.validate, 'image', lambda *a: [])
    with pytest.raises(ValueError, match=message):
        images.check(LEAN, 'lean')
    assert calls == ['run', 'rm']


def test_an_images_startup_files_decide_whether_it_fits(jail, tmp_path):  # noqa: F811
    import shutil
    images = jail.jail_env.images
    copy = tmp_path / 'root'
    shutil.copytree(ROOT / 'containers', copy / 'containers', ignore=shutil.ignore_patterns('__pycache__'))
    assert images.startup(copy) == images.startup(ROOT)
    for name in ('codex-requirements.toml', 'codex_session.py', 'session.py', 'codex-sshd.conf', 't3_wrapper.py', 'gh-wrapper'):
        path, text = copy / 'containers' / name, (ROOT / 'containers' / name).read_text()
        path.write_text(text + '\n# changed\n')
        assert images.startup(copy) != images.startup(ROOT), name
        path.write_text(text)
    (copy / 'containers/t3_wrapper.py').unlink()  # an older checkout, which jail setup can still install
    assert 't3_wrapper.py' not in images.validate.tied(copy)


# ---- status, rollback, commands ---------------------------------------------------------------------

def test_status_shows_the_choice_and_what_runs(world, monkeypatch, capsys):
    def show(*words):
        monkeypatch.setattr(sys, 'argv', ['jail', *words, str(world.project)])
        assert world.jail.launcher.main() == 0
        return capsys.readouterr().out
    world.configure('[projects."%s"]\nimage = "lean"\n' % world.project)
    out = show('status')
    assert 'lean, not saved yet' in out
    world.start()
    out = show('status')
    assert f'lean ({LEAN[:12]})' in out and f'running {LEAN[:12]}' in out
    world.env.images.save(world.base, other(world.record()))
    out = show('image', 'show')
    assert 'made for another version of Jail; run: jail build --target lean' in out
    (world.base / 'image.json').write_text('broken')
    assert 'cannot be read' in show('status')  # reported, never an error
    found = json.loads(show('status', '--json'))['selected_image']
    assert found['target'] is None and found['running'] == LEAN


def test_the_image_command_switches_a_project(world, monkeypatch, capsys):
    monkeypatch.setattr(world.jail.launcher.hosttools, 'start', lambda *a: None)
    monkeypatch.setattr(sys, 'argv', ['jail', 'image', 'use', 'lean', str(world.project)])
    assert world.jail.launcher.main() == 0
    assert world.record()['target'] == 'lean' and 'is stopped; its next start runs lean' in capsys.readouterr().err
    world.start()
    monkeypatch.setattr(sys, 'argv', ['jail', 'image', 'use', 'dev', str(world.project)])
    assert world.jail.launcher.main() == 0 and 'now runs dev' in capsys.readouterr().err
    monkeypatch.setattr(sys, 'argv', ['jail', 'image', 'use', 'localhost/mine:1', str(world.project)])
    with pytest.raises(SystemExit):
        world.jail.launcher.main()


def test_stopping_never_needs_a_readable_choice(world):
    world.start()
    (world.base / 'image.json').write_text('broken')
    world.env.stop(world.project, world.state, report=False)
    assert not world.containers


def test_an_older_controller_is_refused_while_a_project_depends_on_a_choice(world, tmp_path):
    images, old = world.env.images, tmp_path / 'old'
    (old / 'containers').mkdir(parents=True)
    world.start()
    images.refuse_rollback(old, world.state)  # every project on env: an older version runs the same
    world.use('lean')
    with pytest.raises(ValueError, match=f'cannot keep {world.project} on its lean image; first run: jail image use env'):
        images.refuse_rollback(old, world.state)
    images.refuse_rollback(ROOT, world.state)  # one that reads choices
    (world.base / 'image.json').write_text('broken')
    with pytest.raises(ValueError, match='cannot be read'):
        images.refuse_rollback(old, world.state)
    world.use('env')
    images.refuse_rollback(old, world.state)


def test_rollback_checks_for_saved_choices_before_it_switches(world, monkeypatch, tmp_path):
    launcher, install = world.jail.launcher, world.jail.install
    world.use('lean')
    monkeypatch.setattr(launcher, 'previous_name', lambda: 'old')
    monkeypatch.setattr(launcher, 'rollback_controller', lambda: pytest.fail('switched'))
    (install.controller_dir() / 'old/containers').mkdir(parents=True)
    with pytest.raises(ValueError, match='jail image use env'):
        launcher.rollback()


def test_hints_name_the_podman_connection(world, monkeypatch):
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'other')
    assert world.env.images.command('build', '--target', 'lean') == 'jail build --target lean --connection other'


def test_stopped_shared_project_can_roll_back_to_old_runtime_layout(world, installed):
    old = world.jail.install.controller_dir() / 'old'
    (old / 'containers/build-images.json').unlink()
    world.start()
    record = world.env.read_home_record(world.state, world.tag)
    assert record['container']
    world.env.stop(world.project, world.state)
    assert world.env.read_home_record(world.state, world.tag)['container'] is None
    assert world.jail.launcher.rollback() == 0
    for rel in ('.t3', '.claude/remote/run'):
        item = Path(record['home']) / rel
        assert item.is_dir() and not item.is_symlink()


def test_ordinary_record_without_engine_identity_requires_full_inventory(world, installed, monkeypatch):
    old = world.jail.install.controller_dir() / 'old'
    (old / 'containers/build-images.json').unlink()
    world.start()
    record = world.env.read_home_record(world.state, world.tag)
    world.env.stop(world.project, world.state)
    unnamed = {**record, 'engine': None, 'connection': None}
    (world.base / world.env.MOUNTED_HOME).write_text(json.dumps(unnamed))
    world.env.remember_runtime_use(world.base, unnamed)
    world.env.stop(world.project, world.state)
    with pytest.raises(ValueError, match='confirm-all-engines-stopped'):
        world.jail.launcher.rollback()
    with pytest.raises(ValueError, match='confirm-all-engines-stopped'):
        world.env.stop(world.project, world.state, confirm_original_engine=True)
    assert world.env.read_home_record(world.state, world.tag)['container'] == record['container']
    assert (world.base / world.env.runtime_use(record['container'])).exists()
    monkeypatch.setattr(world.env, 'engine_on', lambda *args, **kw: world.env.backend())
    world.env.confirm_stopped_connections(world.project, world.state)
    assert world.jail.launcher.rollback() == 0


def test_upgrade_recovers_when_a_stopped_projects_engine_changed(world, installed, monkeypatch):
    world.start()
    record = world.env.read_home_record(world.state, world.tag)
    world.env.stop(world.project, world.state)
    entry = Path(record['home']) / '.t3'
    entry.unlink()
    entry.mkdir()
    mounted = world.base / world.env.MOUNTED_HOME
    mounted.write_text(json.dumps({**record, 'engine': 'retired-engine'}))
    world.env.stop(world.project, world.state)
    assert json.loads(mounted.read_text())['container'] == record['container']

    with pytest.raises(ValueError, match='confirm-all-engines-stopped') as exc:
        world.start()
    assert str(world.project) in str(exc.value)
    assert entry.is_dir() and not entry.is_symlink()
    monkeypatch.setattr(world.env, 'engine_on', lambda *args, **kw: world.env.backend())
    monkeypatch.setattr(sys, 'argv', ['jail', 'stop', '--confirm-all-engines-stopped', str(world.project)])
    assert world.jail.launcher.main() == 0
    world.start()
    assert entry.is_symlink() and world.running()


def test_downgrade_recovers_when_only_an_unidentified_relay_engine_is_saved(world, installed, monkeypatch):
    import policy

    old = world.jail.install.controller_dir() / 'old'
    (old / 'containers/build-images.json').unlink()
    world.start()
    world.env.stop(world.project, world.state)
    (world.base / world.env.MOUNTED_HOME).unlink()
    relay_engines = world.base / 'relay' / policy.ENGINES_NAME
    relay_engines.write_text(json.dumps({'': None}))
    world.env.stop(world.project, world.state)
    assert relay_engines.is_file()

    with pytest.raises(ValueError, match='confirm-all-engines-stopped') as exc:
        world.jail.launcher.rollback()
    assert str(world.project) in str(exc.value)
    monkeypatch.setattr(world.env, 'engine_on', lambda *args, **kw: world.env.backend())
    monkeypatch.setattr(sys, 'argv', ['jail', 'stop', '--confirm-all-engines-stopped', str(world.project)])
    assert world.jail.launcher.main() == 0
    assert not relay_engines.exists()
    assert world.jail.launcher.rollback() == 0


@pytest.mark.parametrize('mode', ['none', 'relay'])
@pytest.mark.parametrize('first_stop', ['one', 'other'])
def test_downgrade_waits_for_both_podman_connections(world, installed, monkeypatch, mode, first_stop):
    old = world.jail.install.controller_dir() / 'old'
    (old / 'containers/build-images.json').write_text('{}')
    world.configure(f'[profiles.default]\nnetwork_mode = "{mode}"\n')
    engines = {name: (set(), {}) for name in world.uris}

    def select(name):
        world.default = name
        world.containers, world.runs = engines[name]
        monkeypatch.setenv('JAIL_PODMAN_CONNECTION', name)

    def stop(name):
        select(name)
        monkeypatch.setattr(sys, 'argv', ['jail', 'stop', str(world.project), '--connection', name])
        assert world.jail.launcher.main() == 0

    select('one')
    world.start()
    original = world.running()
    stop('other')
    with pytest.raises(ValueError, match='original engine'):
        world.jail.launcher.rollback()
    assert original
    world.start()
    assert len(list(world.base.glob('runtime-use-*.json'))) == 2
    stop(first_stop)
    with pytest.raises(ValueError, match='original engine'):
        world.jail.launcher.rollback()
    remaining = next(name for name in engines if name != first_stop)
    select(remaining)
    container = world.inspect(world.name)['Id']
    world.start()
    assert world.inspect(world.name)['Id'] == container
    stop(remaining)
    assert world.jail.launcher.rollback() == 0


def test_pending_on_second_engine_cannot_retire_first_home(world, monkeypatch, installed):
    (world.jail.install.controller_dir() / 'old/containers/build-images.json').write_text('{}')
    world.start()
    original = world.env.read_home_record(world.state, world.tag)
    world.default = 'other'
    world.containers, world.runs = set(), {}
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'other')
    with monkeypatch.context() as failing:
        def interrupted(*args, **kwargs):
            raise OSError('interrupted second start')
        failing.setattr(world.env, 'prepare_accounts', interrupted)
        with pytest.raises(OSError, match='interrupted second start'):
            world.start()
    assert world.env.read_home_record(world.state, world.tag) == original
    assert not (world.base / world.env.PENDING_HOME).exists()
    with pytest.raises(ValueError, match='original engine'):
        world.jail.launcher.rollback()


def test_offline_stop_keeps_interrupted_start_and_mounted_home(world, monkeypatch):
    world.start()
    original = world.env.read_home_record(world.state, world.tag)
    pending = world.base / world.env.PENDING_HOME
    pending.write_text(json.dumps({**original, 'attempt': 'interrupted'}))
    world.containers.clear()
    docker = world.docker
    def offline(*args, **kwargs):
        if args[:1] == ('network',):
            return subprocess.CompletedProcess(args, 125, '', 'offline')
        return docker(*args, **kwargs)
    monkeypatch.setattr(world.env, 'docker', offline)
    monkeypatch.setattr(world.env, 'engine_offline', lambda: True)
    with pytest.raises(ValueError, match='must be reachable'):
        world.env.stop(world.project, world.state, confirm_original_engine=True)
    assert pending.exists()
    assert world.env.read_home_record(world.state, world.tag) == original


def test_failed_rollback_restores_both_links_and_image_tag(world, installed, monkeypatch):
    old = world.jail.install.controller_dir() / 'old'
    (old / 'containers/build-images.json').write_text('{}')
    world.start()
    record = world.env.read_home_record(world.state, world.tag)
    world.env.stop(world.project, world.state)
    world.tags['localhost/jail:env'] = DEV

    def fail():
        raise OSError('cannot activate')
    monkeypatch.setattr(world.jail.launcher, 'rollback_controller', fail)
    with pytest.raises(OSError, match='cannot activate'):
        world.jail.launcher.rollback()
    assert world.tags['localhost/jail:env'] == DEV
    assert (Path(record['home']) / '.t3').readlink() == Path('/run/jail-t3')
    assert (Path(record['home']) / '.claude/remote/run').readlink() == Path('/run/jail-desktop')


def test_recover_legacy_offline_project_requires_every_connection(world, installed, monkeypatch):
    (world.jail.install.controller_dir() / 'old/containers/build-images.json').write_text('{}')
    world.start()
    original = world.env.read_home_record(world.state, world.tag)
    world.env.stop(world.project, world.state)
    legacy = {key: value for key, value in original.items() if key != 'all_uses_tracked'}
    legacy.update(engine=None, connection=None)
    (world.base / world.env.MOUNTED_HOME).write_text(json.dumps({**legacy, 'container': None}))
    world.env.remember_runtime_use(world.base, legacy)
    with pytest.raises(ValueError, match='confirm-all-engines-stopped'):
        world.jail.launcher.rollback()
    monkeypatch.setattr(world.env, 'engine_on', lambda connection, **kw: connection or 'local')
    busy = {'other'}
    monkeypatch.setattr(world.env, 'running_containers', lambda eng, name=None: ['old-container']
                        if eng in busy and name == world.name else [])
    monkeypatch.setattr(sys, 'argv', ['jail', 'stop', str(world.project), '--confirm-all-engines-stopped'])
    with pytest.raises(ValueError, match='still runs on other'):
        world.jail.launcher.main()
    assert list(world.base.glob('runtime-use-*.json'))
    before = {path: path.read_bytes() for path in world.base.glob('runtime-use-*.json')}
    busy.clear()
    with monkeypatch.context() as unreachable:
        def inspect_engine(engine, name=None):
            if engine == 'other':
                raise ValueError('connection unavailable')
            return []
        unreachable.setattr(world.env, 'running_containers', inspect_engine)
        with pytest.raises(ValueError, match='connection unavailable'):
            world.jail.launcher.main()
    assert before == {path: path.read_bytes() for path in before}
    assert world.jail.launcher.main() == 0
    assert not list(world.base.glob('runtime-use-*.json'))
    assert world.jail.launcher.rollback() == 0


@pytest.mark.skipif(sys.platform != 'darwin', reason='macOS looks up legacy path spellings')
def test_plain_stop_works_when_another_project_record_is_damaged(world, monkeypatch):
    world.start()
    import paths
    policy = paths.data_dir() / 'policy'
    policy.mkdir(exist_ok=True, parents=True)
    (policy / '0000000000000000.json').write_text('damaged')
    with pytest.raises(ValueError, match='Cannot read project identity'):
        paths.project_state_key(world.project)
    monkeypatch.setattr(sys, 'argv', ['jail', 'stop', str(world.project)])
    with pytest.raises(ValueError, match='Could not verify all project identities'):
        world.jail.launcher.main()
    assert not world.containers


def test_last_legacy_identity_is_damaged(world, monkeypatch, capsys):
    import hashlib
    import paths

    alt = world.project.with_name(world.project.name.swapcase())
    if not alt.is_dir() or not alt.samefile(world.project) or alt == world.project:
        pytest.skip('test requires case-insensitive spelling')
    key = hashlib.sha256(str(alt).encode()).hexdigest()[:16]
    assert key != paths.project_state_key(world.project)
    file = paths.data_dir() / 'policy' / (key + '.json')
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps({'project': str(alt), 'allow': [], 'deny': []}))
    world.tag, world.name, world.relay, world.bridge, world.network = world.env.names(world.project)
    world.configure('[profiles.default]\nnetwork_mode = "none"\n')
    world.start()
    container = world.env.names(world.project)[1]
    assert key in container and container in world.containers
    file.write_text('{')
    # Model an older controller with only its policy record left to identify the project.
    relay_id = paths.data_dir() / 'env-projects' / key / 'relay' / 'project'
    relay_id.unlink(missing_ok=True)
    capsys.readouterr()
    monkeypatch.setattr(sys, 'argv', ['jail', 'stop', str(world.project)])
    with pytest.raises(ValueError, match=key):
        world.jail.launcher.main()
    assert container in world.containers
    assert '"stopped"' not in capsys.readouterr().out


def test_temporary_inventory_with_null_connections(world, monkeypatch):
    folder = world.env.data_dir() / 'sessions' / 'jail-temp-probe'
    folder.mkdir(parents=True)
    (folder / 'project').write_text(str(world.project))
    rec = folder / 'engines.json'
    rec.write_text('{"engine":"saved"}')
    calls = []

    class Engine:
        def run(self, *args):
            assert args == ('system', 'connection', 'list', '--format', 'json')
            return subprocess.CompletedProcess(args, 0, stdout='null')

    backend = Engine()
    monkeypatch.setattr(world.env, 'backend', lambda: backend)
    monkeypatch.setattr(world.env.platform, 'system', lambda: 'Linux')
    monkeypatch.setattr(world.env, 'engine_on', lambda connection, local=False: 'local' if local else 'default')
    busy = {'jail-temp-probe-relay'}

    def inventory(engine, name):
        calls.append((engine, name))
        return ['running'] if name in busy and engine == 'local' else []

    monkeypatch.setattr(world.env, 'running_containers', inventory)
    with pytest.raises(ValueError, match='still runs on local rootless engine'):
        world.env.confirm_stopped_connections(world.project, world.state)
    assert rec.is_file()
    busy.clear()
    world.env.confirm_stopped_connections(world.project, world.state)
    assert ('default', 'jail-temp-probe') in calls and ('local', 'jail-temp-probe-relay') in calls
    assert not rec.exists()

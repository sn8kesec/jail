"""A staged install commits a controller and its images in one step, only after the candidate passes
its checks; a failure, at any point before that step, leaves the installed Jail as it was; jail rollback
restores the previous controller with its images."""
import importlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RECORD = {'path': '/src', 'branch': 'main', 'commit': 'a' * 40, 'url': None, 'upstream_branch': None}


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    names = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy',
             'validate')
    saved = {n: sys.modules.pop(n) for n in names if n in sys.modules}
    yield type('Jail', (), {n: importlib.import_module(n) for n in ('launcher', 'install', 'validate')})
    for n in names:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


class Engine:
    """A fake Podman: tags point at image IDs. fail_tag makes `podman tag` fail for matching targets."""

    def __init__(self):
        self.tags, self.next, self.fail_tag, self.fail_exact = {}, 0, None, None

    def __call__(self, *args, check=True, capture=True):
        args = [str(a) for a in args]
        out, code = '', 0
        if args[:2] == ['image', 'inspect']:
            out = self.tags.get(args[-1], '')
            code = 0 if out else 1
        elif args[:2] == ['image', 'exists']:
            code = 0 if args[-1] in self.tags or args[-1] in self.tags.values() else 1
        elif args[0] == 'tag':
            if (self.fail_tag and self.fail_tag in args[2]) or args[2] == self.fail_exact:
                code = 125
            else:
                self.tags[args[2]] = args[1]
        elif args[0] == 'untag':  # like podman: with no name, every name the image has goes
            image_id = self.tags.get(args[1], args[1])
            names = args[2:] or [t for t, i in self.tags.items() if i == image_id]
            for name in names:
                if self.tags.get(name) == image_id:
                    del self.tags[name]
        if code and check:
            raise subprocess.CalledProcessError(code, args)
        return subprocess.CompletedProcess(args, code, stdout=out + '\n', stderr='')

    def build(self, image, target='toolbox', root=None):
        self.next += 1
        self.tags[image] = f'sha256:{self.next:04d}'
        return 0


@pytest.fixture
def setup(jail, monkeypatch, tmp_path):
    """jail.launcher.setup with a fake engine; staging makes a real hidden, read-only stage folder."""
    launcher, install = jail.launcher, jail.install
    engine = Engine()
    verdict = {'problems': []}
    for name in ('podman_machine', 'engine', 'check_vm', 'harden_podman_machine_subids', 'ensure_path'):
        monkeypatch.setattr(launcher, name, lambda *a: None)
    monkeypatch.setattr(launcher, 'link_command', lambda quiet=False: tmp_path)
    monkeypatch.setattr(launcher, 'docker', engine)
    monkeypatch.setattr(launcher, 'build_image', engine.build)
    monkeypatch.setattr(launcher.validate, 'candidate', lambda root, tags: list(verdict['problems']))

    def stage(name, manifest):
        def staged(source, allow_dirty=False):
            base = install.controller_dir()
            base.mkdir(parents=True, exist_ok=True)
            if (base / name).exists():
                return name, base / name, False, RECORD
            folder = base / f'.stage-{name}-x'
            (folder / 'containers').mkdir(parents=True)
            if manifest is not None:
                (folder / 'containers/build-images.json').write_text(json.dumps(manifest))
            install.lock_tree(folder, False)
            return name, folder, True, RECORD
        return staged

    def run(name, source='/src', manifest=None):
        monkeypatch.setattr(launcher, 'stage_controller', stage(name, manifest))
        if source is None:  # a rebuild of the installed snapshot this runs from
            monkeypatch.setattr(launcher, 'ROOT', install.controller_dir() / name)
        return launcher.setup(type('A', (), {'source': source, 'allow_dirty': False, 'no_prompt': True})())
    return run, engine, verdict


def state(jail, engine):
    install = jail.install
    name = install.current_name()
    return name, install.recorded_images(name) if name else None, dict(engine.tags)


def test_a_passing_candidate_commits_controller_and_images_together(jail, setup):
    run, engine, _ = setup
    assert run('aaa') == 0
    install = jail.install
    assert install.current_name() == 'aaa' and install.recorded_images('aaa') == {'env': 'sha256:0001'}
    assert install.snapshot_tags('aaa', install.recorded_images('aaa'))['env'] in engine.tags
    assert engine.tags['localhost/jail:env'] == 'sha256:0001' and 'localhost/jail:local' not in engine.tags
    assert not any('-try' in t for t in engine.tags) and not list(install.controller_dir().glob('.stage-*'))


@pytest.mark.parametrize('failure', ['check', 'build', 'keep tag'])
def test_any_failure_before_the_commit_changes_nothing(jail, setup, monkeypatch, failure):
    run, engine, verdict = setup
    run('aaa')
    run('bbb')
    before = state(jail, engine)
    if failure == 'check':
        verdict['problems'] = ['claude is not on PATH']
    elif failure == 'build':
        monkeypatch.setattr(jail.launcher, 'build_image', lambda *a, **k: 1)
    else:
        engine.fail_tag = '-ccc-'
    with pytest.raises((ValueError, subprocess.CalledProcessError)):
        run('ccc')
    after = state(jail, engine)
    assert after[:2] == before[:2]
    assert {k: v for k, v in after[2].items() if '-ccc-' not in k} == before[2]  # aaa's and bbb's tags kept
    assert not list(jail.install.controller_dir().glob('.stage-*'))
    assert not (jail.install.controller_dir() / 'ccc').exists()


def test_a_failed_reinstall_of_a_kept_version_keeps_its_rollback_images(jail, setup):
    run, engine, verdict = setup
    run('aaa')
    run('bbb')
    kept = {t: i for t, i in engine.tags.items() if '-aaa-' in t}
    verdict['problems'] = ['nope']
    with pytest.raises(ValueError):
        run('aaa')  # reinstalling the retained version fails its checks
    assert {t: i for t, i in engine.tags.items() if '-aaa-' in t} == kept
    assert jail.install.current_name() == 'bbb' and jail.install.previous_name() == 'aaa'


def test_existing_live_tags_are_left_for_older_releases(jail, setup):
    """An install leaves the live jail:env tag (what a checkout runs) where it is."""
    run, engine, _ = setup
    run('aaa')
    live = engine.tags['localhost/jail:env']
    run('bbb')
    assert engine.tags['localhost/jail:env'] == live and jail.install.recorded_images('bbb')['env'] != live


def test_keep_tags_survive_installs_and_rebuilds(jail, setup):
    """Untagging names exactly what it means to: earlier, `podman untag <tag>` stripped every name."""
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    run('bbb', source=None)  # a rebuild with new image IDs
    install = jail.install
    for name in ('aaa', 'bbb'):
        for tag in install.snapshot_tags(name, install.recorded_images(name)).values():
            assert tag in engine.tags, tag
    assert not any('-try' in t for t in engine.tags)


def test_a_failed_reinstall_keeps_every_kept_tag(jail, setup):
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    before = dict(engine.tags)
    engine.fail_tag = '-aaa-'
    with pytest.raises(subprocess.CalledProcessError):
        run('aaa')
    assert {t: i for t, i in engine.tags.items() if t in before} == before


def test_a_rebuild_keeps_the_rollback_target(jail, setup):
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    assert run('bbb', source=None) == 0
    install = jail.install
    assert install.current_name() == 'bbb' and install.previous_name() == 'aaa'
    assert (install.controller_dir() / 'aaa').is_dir() and install.recorded_images('aaa')
    assert install.recorded_images('bbb') == {'env': 'sha256:0003'}


def test_an_interrupted_install_is_never_a_rollback_target(jail, setup):
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    leftover = jail.install.controller_dir() / '.stage-ccc-killed'
    leftover.mkdir()  # an install killed before its checks finished
    assert jail.install.previous_name() == 'aaa'


def test_the_next_install_removes_what_a_killed_one_left(jail, setup, capsys):
    run, engine, _ = setup
    run('aaa')
    base = jail.install.controller_dir()
    (base / '.stage-ccc-killed/containers').mkdir(parents=True)
    (base / '.stage-ccc-killed/containers/x').write_text('x')
    jail.install.lock_tree(base / '.stage-ccc-killed', False)
    outside = base.parent / 'kept'
    outside.mkdir(mode=0o700)
    (base / '.stage-link').symlink_to(outside)
    (base / '.stage-file').write_text('not a folder')
    closed = base.parent / 'closed'
    (closed / 'inner').mkdir(parents=True)
    (base / '.stage-closed').symlink_to(closed / 'inner')
    closed.chmod(0)
    try:
        run('bbb')
    finally:
        closed.chmod(0o700)
    assert not (base / '.stage-ccc-killed').exists() and outside.stat().st_mode & 0o777 == 0o700
    assert (base / '.stage-link').is_symlink() and (base / '.stage-file').is_file()
    assert 'removing interrupted installs failed' not in capsys.readouterr().err
    assert jail.install.current_name() == 'bbb' and jail.install.previous_name() == 'aaa'


def test_a_stage_that_cannot_be_removed_is_named_and_stops_no_other(jail, setup, monkeypatch, capsys):
    run, engine, _ = setup
    run('aaa')
    stages = [jail.install.controller_dir() / f'.stage-{n}' for n in 'abc']
    for stage in stages:
        stage.mkdir()
    real, failed = jail.install.lock_tree, []

    def locked(root, writable):
        if root in stages and not failed:  # the first one visited
            failed.append(root)
            raise PermissionError(f'not yours: {root}')
        real(root, writable)
    monkeypatch.setattr(jail.install, 'lock_tree', locked)
    run('bbb')
    assert [s for s in stages if s.exists()] == failed
    assert f'could not remove {failed[0]}' in capsys.readouterr().err
    assert jail.install.current_name() == 'bbb'


@pytest.mark.parametrize('stop_at', ['after naming', 'after journal'])
def test_an_install_killed_before_the_switch_keeps_the_rollback_target(jail, setup, monkeypatch, stop_at):
    """Killed after the new version got its name, or after the journal but before current moved: the rollback
    target is still the one before current, never the version that was never activated."""
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    install, launcher = jail.install, jail.launcher

    class Killed(BaseException):
        pass
    if stop_at == 'after naming':
        monkeypatch.setattr(launcher, 'record_images', lambda *a: (_ for _ in ()).throw(Killed()))
    else:
        monkeypatch.setattr(install, 'point_current', lambda name: (_ for _ in ()).throw(Killed()))
    with pytest.raises(Killed):
        run('ccc')
    assert install.current_name() == 'bbb' and install.previous_name() == 'aaa'


def test_an_install_from_before_the_journal_gets_one_first(jail, setup):
    run, engine, _ = setup
    install = jail.install
    for name in ('one', 'two'):
        (install.controller_dir() / name).mkdir(parents=True, exist_ok=True)
    install.point_current('two')  # an older install: no journal, no records
    engine.tags.update({'localhost/jail:local': 'sha256:l', 'localhost/jail:env': 'sha256:e'})
    run('three')
    assert install.current_name() == 'three' and install.previous_name() == 'two'


def test_records_are_kept_per_engine(jail, setup, monkeypatch):
    run, engine, _ = setup
    run('aaa')
    default = jail.install.recorded_images('aaa')
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'other')
    assert jail.install.recorded_images('aaa') is None
    run('aaa', source=None)
    other = jail.install.recorded_images('aaa')
    monkeypatch.delenv('JAIL_PODMAN_CONNECTION')
    assert jail.install.recorded_images('aaa') == default != other


def test_rollback_moves_the_live_tags_before_switching(jail, setup, monkeypatch):
    """Rollback moves the live jail:env tag before switching; if moving it fails, nothing switches and the
    tag goes back."""
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    install = jail.install
    install.record_images('aaa', {'local': 'sha256:0001', 'env': 'sha256:0002'})
    live = {k: engine.tags.get(t) for k, t in install.IMAGES.items()}
    engine.fail_exact = 'localhost/jail:env'
    with pytest.raises(subprocess.CalledProcessError):
        jail.launcher.rollback()
    assert install.current_name() == 'bbb' and {k: engine.tags.get(t) for k, t in install.IMAGES.items()} == live


def test_setup_refuses_a_version_that_cannot_read_a_projects_saved_image(jail, setup):
    """The staged snapshot here has no images.py, as a version from before saved choices."""
    import images
    import jail_env

    run = setup[0]
    run('aaa')
    record = images.make('/work/api', 'lean', 'a' * 64)
    folder = jail_env.DEFAULT_STATE / ('b' * 16)
    folder.mkdir(parents=True)
    (folder / 'image.json').write_text(json.dumps(record))
    with pytest.raises(ValueError, match='cannot keep /work/api on its lean image'):
        run('bbb')
    assert jail.install.current_name() == 'aaa'


def test_setup_refuses_a_version_that_reads_only_official_choices(jail, setup, monkeypatch):
    import images
    import jail_env

    run = setup[0]
    run('aaa')
    monkeypatch.setattr(images, 'choice_schema', lambda root: 1)  # tests/test_custom_images.py reads real versions
    folder = jail_env.DEFAULT_STATE / ('b' * 16)
    folder.mkdir(parents=True)
    record = {**images.make('/work/api', 'custom:tools', 'a' * 64), 'schema': 2, 'variant': 'lean', 'base': 'b' * 64}
    (folder / 'image.json').write_text(json.dumps(record))
    with pytest.raises(ValueError, match='cannot keep /work/api on its custom:tools image; first run: .* rm .*image.json'):
        run('bbb')
    assert jail.install.current_name() == 'aaa'
    (folder / 'image.json').write_text(json.dumps(images.make('/work/api', 'lean', 'a' * 64)))
    run('bbb')
    assert jail.install.current_name() == 'bbb'


def test_setup_refuses_a_version_that_cannot_read_the_config(jail, setup, monkeypatch):
    """No project has a saved choice, so only the version's own parser can tell."""
    run = setup[0]
    run('aaa')
    (Path.home() / '.config/jail').mkdir(parents=True)
    (Path.home() / '.config/jail/config.toml').write_text('version = 1\n[profiles.work]\nimage = "lean"\n')
    def older(root, tags):
        jail.install.lock_tree(root, True)
        (root / 'containers/config.py').write_text('def load():\n    raise ValueError("unknown setting image")\n')
        return []
    monkeypatch.setattr(jail.validate, 'candidate', older)
    with pytest.raises(ValueError, match="bbb can't read .*unknown setting image.*then run jail setup again"):
        run('bbb')
    assert jail.install.current_name() == 'aaa'


def test_rollback_restores_and_a_second_one_goes_forward(jail, setup):
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    install = jail.install
    assert jail.launcher.rollback() == 0
    assert install.current_name() == 'aaa' and engine.tags['localhost/jail:env'] == install.recorded_images('aaa')['env']
    assert jail.launcher.rollback() == 0
    assert install.current_name() == 'bbb'


def test_rollback_with_broken_success_stream_commits_once(jail, setup, monkeypatch):
    run, engine, _ = setup
    run('old')
    run('new')
    class ClosedStream:
        def write(self, text):
            raise BrokenPipeError('closed')
    with monkeypatch.context() as broken:
        broken.setattr(jail.launcher.sys, 'stderr', ClosedStream())
        assert jail.launcher.rollback() == 0
    assert jail.install.current_name() == 'old'
    assert engine.tags['localhost/jail:env'] == jail.install.recorded_images('old')['env']


def test_rollback_refuses_when_the_previous_images_are_gone(jail, setup):
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    jail.install.record_images('aaa', {'local': 'sha256:gone', 'env': 'sha256:gone2'})
    with pytest.raises(ValueError, match='images of aaa are gone'):
        jail.launcher.rollback()
    assert jail.install.current_name() == 'bbb'


def test_older_versions_lose_their_record_and_tags(jail, setup):
    run, engine, _ = setup
    for name in ('aaa', 'bbb', 'ccc'):
        run(name)
    install = jail.install
    assert not (install.controller_dir() / 'aaa').exists() and install.recorded_images('aaa') is None
    assert not any('-aaa-' in t for t in engine.tags) and any('-bbb-' in t for t in engine.tags)


@pytest.mark.parametrize('failure', ['untag timeout', 'untag refused', 'record', 'live tag', 'live tag refused',
                                     'folder', 'source record', 'attempt tag'])
def test_cleanup_that_fails_after_the_switch_is_reported_and_finished_later(jail, setup, monkeypatch, capsys, failure):
    """The new version is already current, so a problem cleaning up must not stop setup before the live tag and
    PATH; what is left is removed by a later setup."""
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    launcher, install = jail.launcher, jail.install
    linked = []
    part = {'attempt tag': '-try'}.get(failure, '-aaa-')

    def failing(*args, **kw):
        if args[0] == 'untag' and part in args[1] and failure in ('untag timeout', 'attempt tag'):
            raise subprocess.TimeoutExpired('podman', 120)
        if args[0] == 'untag' and part in args[1] and failure == 'untag refused':
            return subprocess.CompletedProcess(args, 125, stdout='', stderr='in use')
        if args == ('image', 'exists', 'localhost/jail:env') and failure == 'live tag':
            raise subprocess.TimeoutExpired('podman', 120)
        if args[0] == 'tag' and args[2] == 'localhost/jail:env' and failure == 'live tag refused':
            raise subprocess.CalledProcessError(125, 'podman') if kw.get('check', True) else AssertionError('ignored')
        return engine(*args, **kw)
    with monkeypatch.context() as broken:
        broken.setattr(launcher, 'docker', failing)
        broken.setattr(launcher, 'link_command', lambda quiet=False: linked.append(1))
        if failure == 'record':
            install.images_record('aaa').write_text('{}')
        elif failure == 'folder':
            real = shutil.rmtree

            def stuck(path, *a, **k):
                if Path(path).name == 'aaa':
                    raise PermissionError(13, 'Permission denied', str(path))
                return real(path, *a, **k)
            broken.setattr(install.shutil, 'rmtree', stuck)
        elif failure == 'source record':
            broken.setattr(install, 'source_record', lambda name: tmp_dir(install, name))
        engine.tags.pop('localhost/jail:env')
        assert run('ccc') == 0
    assert install.current_name() == 'ccc' and install.previous_name() == 'bbb' and linked
    if 'live tag' not in failure:
        assert engine.tags['localhost/jail:env'] == install.recorded_images('ccc')['env']
    err = capsys.readouterr().err
    assert 'a later jail setup tries again' in err or 'are left in Podman' in err
    run('ccc', source=None)
    if failure != 'record':  # a damaged record: its tags aren't known
        assert not any('-aaa-' in t for t in engine.tags), engine.tags
    assert not any('-try' in t for t in engine.tags)
    assert not (install.controller_dir() / 'aaa').exists() and not install.images_record('aaa').exists()
    assert (install.controller_dir() / 'bbb').is_dir() and 'localhost/jail:env' in engine.tags


def tmp_dir(install, name):
    """A source record that can't be unlinked (it's a folder) for aaa; the real one otherwise."""
    path = install.controller_dir() / f'.source-{name}.json'
    if name == 'aaa':
        path = install.controller_dir() / '.source-stuck'
        path.mkdir(exist_ok=True)
    return path


def test_a_replaced_images_tag_is_removed_by_a_later_setup(jail, setup, monkeypatch):
    run, engine, _ = setup
    run('aaa')
    old = jail.install.keep_tags('aaa')['default']

    def failing(*args, **kw):
        if args[0] == 'untag' and args[1] in old:
            raise subprocess.TimeoutExpired('podman', 120)
        return engine(*args, **kw)
    with monkeypatch.context() as broken:
        broken.setattr(jail.launcher, 'docker', failing)
        assert run('aaa', source=None) == 0
    assert old <= engine.tags.keys()
    run('aaa', source=None)
    assert not old & engine.tags.keys()


def test_tags_on_another_connection_wait_for_a_setup_there(jail, setup, monkeypatch):
    run, engine, _ = setup
    run('aaa')
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'other')
    run('aaa', source=None)
    there = jail.install.keep_tags('aaa')['other']
    monkeypatch.delenv('JAIL_PODMAN_CONNECTION')
    run('bbb')
    run('ccc')
    assert there <= engine.tags.keys() and there <= set(jail.install.made_tags()['other'])
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'other')
    run('ccc', source=None)
    assert not there & engine.tags.keys() and not there & set(jail.install.made_tags()['other'])


def test_a_failed_reinstall_still_leaves_retired_tags_to_remove(jail, setup, monkeypatch):
    run, engine, verdict = setup
    run('aaa')
    run('bbb')
    real = jail.launcher.docker

    def failing(*args, **kw):
        if args[0] == 'untag' and '-aaa-' in args[1]:
            raise subprocess.TimeoutExpired('podman', 120)
        return real(*args, **kw)
    with monkeypatch.context() as broken:
        broken.setattr(jail.launcher, 'docker', failing)
        run('ccc')
        verdict['problems'] = ['nope']
        with pytest.raises(ValueError):
            run('aaa')
    verdict['problems'] = []
    run('ccc', source=None)
    assert not any('-aaa-' in t for t in engine.tags), engine.tags


def test_a_retired_tag_that_is_needed_again_stays(jail, setup):
    run, engine, _ = setup
    run('aaa')
    tags = jail.install.keep_tags('aaa')['default']
    jail.install.add_made_tags(tags)
    run('bbb')
    assert tags <= engine.tags.keys()


def test_a_record_without_its_snapshot_does_not_stand_for_a_tag(jail, setup):
    """An interrupted removal by an earlier version can leave a record behind; reinstalling tags the image again."""
    run, engine, _ = setup
    run('aaa')
    stale = jail.install.images_record('aaa').read_text()
    run('bbb')
    run('ccc')
    jail.install.images_record('aaa').write_text(stale)
    engine.next = 0
    run('aaa')  # the same image ID as before
    assert jail.install.keep_tags('aaa')['default'] <= engine.tags.keys()


def test_a_damaged_record_holds_back_only_its_own_tags(jail, setup):
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    own = jail.install.keep_tags('aaa')['default']
    engine.tags['localhost/jail:env-bbb-try00000000'] = 'sha256:0002'
    jail.install.add_made_tags({*own, 'localhost/jail:env-bbb-try00000000'})
    jail.install.images_record('aaa').write_text('{}')  # the rollback target's
    jail.launcher.remove_unneeded_tags()
    assert 'localhost/jail:env-bbb-try00000000' not in engine.tags and own <= engine.tags.keys()
    assert own <= set(jail.install.made_tags()['default'])
    assert 'localhost/jail:env-bbb-try00000000' not in jail.install.made_tags()['default']
    unneeded = jail.install.snapshot_tags('aaa', {'env': 'sha256:00000000beef'})['env']
    engine.tags[unneeded] = 'sha256:00000000beef'
    jail.install.add_made_tags({unneeded})
    jail.install.record_images('bbb', jail.install.recorded_images('bbb'))
    jail.install.images_record('aaa').write_text(json.dumps({'engines': {'default': {'env': 'sha256:0001'}}}))
    jail.launcher.remove_unneeded_tags()  # repaired: only what it doesn't name goes
    assert unneeded not in engine.tags and own <= engine.tags.keys()


@pytest.mark.parametrize('damage', ['unreadable', 'missing'])
def test_a_record_that_is_unreadable_or_missing_holds_back_its_own_tags(jail, setup, monkeypatch, damage):
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    own = jail.install.keep_tags('aaa')['default']
    dirty = jail.install.snapshot_tags('aaa-dirty-1234', {'env': 'sha256:00000000beef'})['env']  # another snapshot's, whose name starts the same
    attempt = 'localhost/jail:env-aaa-try00000000'
    engine.tags.update({dirty: 'sha256:00000000beef', attempt: 'sha256:0001'})
    jail.install.add_made_tags({*own, dirty, attempt})
    real = jail.install.keep_tags

    def unreadable(name):
        if name == 'aaa':
            raise PermissionError(13, 'Permission denied')
        return real(name)
    if damage == 'missing':
        jail.install.images_record('aaa').unlink()
    else:
        monkeypatch.setattr(jail.install, 'keep_tags', unreadable)
    jail.launcher.remove_unneeded_tags()
    assert own <= engine.tags.keys() and dirty not in engine.tags and attempt not in engine.tags


@pytest.mark.parametrize('orphan', ['damaged', 'another connection'])
def test_a_reinstall_starts_from_no_record(jail, setup, monkeypatch, orphan):
    run, engine, verdict = setup
    run('bbb')
    install = jail.install
    there = {'engines': {'other': {'env': 'sha256:0001'}}}
    install.images_record('aaa').write_text('{}' if orphan == 'damaged' else json.dumps(there))
    assert run('aaa') == 0 and install.current_name() == 'aaa'
    assert set(install.keep_tags('aaa')) == {'default'}


def test_a_rebuild_without_a_known_rollback_target_removes_nothing(jail, setup):
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    (jail.install.controller_dir() / '.journal').write_text('{}')
    run('bbb', source=None)
    assert (jail.install.controller_dir() / 'aaa').is_dir() and jail.install.recorded_images('aaa')


def second_install(jail, monkeypatch, tmp_path):
    """Another install on the same engine; returns a function that switches between the two."""
    install, first = jail.install, jail.install.controller_dir()

    def use(which):
        monkeypatch.setattr(install, 'controller_dir', lambda: first if which == 1 else tmp_path / 'second')
    return use


def test_two_installs_with_the_same_image_have_their_own_tags(jail, setup, monkeypatch, tmp_path):
    run, engine, _ = setup
    use = second_install(jail, monkeypatch, tmp_path)
    run('aaa')
    use(2)
    engine.next = 0  # the same image ID
    run('aaa')
    other, image = jail.install.keep_tags('aaa')['default'], jail.install.recorded_images('aaa')
    use(1)
    mine = jail.install.keep_tags('aaa')['default']
    assert jail.install.recorded_images('aaa') == image and not mine & other
    run('bbb')
    run('ccc')
    assert other <= engine.tags.keys() and not mine & engine.tags.keys()


def as_an_earlier_version_left_it(install, engine, name, local=None):
    """The record and tags of a snapshot installed before tags named the install."""
    image = install.recorded_images(name)['env']
    for tag in install.keep_tags(name)['default']:
        engine.tags.pop(tag, None)
    ids = {'local': local, 'env': image} if local else {'env': image}
    install.images_record(name).write_text(json.dumps({'engines': {'default': ids}}))
    engine.tags.update({f'localhost/jail:{k}-{name}-{i.removeprefix("sha256:")}': i for k, i in ids.items()})
    return install.legacy_tags(name)


def test_an_earlier_versions_tags_stay_and_are_reported(jail, setup, capsys):
    run, engine, _ = setup
    run('aaa')
    legacy = as_an_earlier_version_left_it(jail.install, engine, 'aaa', local='sha256:00000000beef')
    run('bbb')
    capsys.readouterr()
    run('ccc')
    err = capsys.readouterr().err
    assert len(legacy) == 2 and legacy <= engine.tags.keys()
    assert all(f'podman untag {tag} {tag}' in err for tag in legacy)
    run('ddd')
    assert 'podman untag' not in capsys.readouterr().err  # bbb never had one


def test_a_rebuild_reports_the_earlier_tag_it_replaces(jail, setup, monkeypatch, capsys):
    run, engine, _ = setup
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'my conn')
    run('aaa')
    image = jail.install.recorded_images('aaa')['env']
    jail.install.images_record('aaa').write_text(json.dumps({'engines': {'my conn': {'env': image}}}))
    tag = 'localhost/jail:env-aaa-' + image.removeprefix('sha256:')
    engine.tags[tag] = image
    run('aaa', source=None)
    assert f"podman --connection 'my conn' untag {tag} {tag}" in capsys.readouterr().err and tag in engine.tags


def test_tags_of_a_snapshot_another_version_removed_go_with_the_next_setup(jail, setup):
    """After a rollback, an earlier version can remove a snapshot without knowing about its tags."""
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    tags, install = jail.install.keep_tags('aaa')['default'], jail.install
    install.lock_tree(install.controller_dir() / 'aaa', True)
    shutil.rmtree(install.controller_dir() / 'aaa')
    install.images_record('aaa').unlink()
    run('bbb', source=None)
    assert not tags & engine.tags.keys()


def test_installed_images_get_this_installs_tag(jail, setup):
    """Both kept versions were installed before tags named the install; each gets its own tag too."""
    run, engine, _ = setup
    run('aaa')
    run('bbb')
    for name in ('aaa', 'bbb'):
        as_an_earlier_version_left_it(jail.install, engine, name)
    run('bbb', source=None)
    for name in ('aaa', 'bbb'):
        assert jail.install.keep_tags(name)['default'] <= engine.tags.keys(), name


def test_a_listed_tag_moved_to_another_image_is_left_alone(jail, setup):
    run, engine, _ = setup
    run('aaa')
    tag = jail.install.snapshot_tags('zzz', {'env': 'sha256:0009'})['env']
    engine.tags[tag] = 'sha256:0001'
    jail.install.add_made_tags({tag})
    jail.launcher.remove_unneeded_tags()
    assert engine.tags[tag] == 'sha256:0001' and tag not in jail.install.made_tags()['default']


@pytest.mark.parametrize('when', ['tag timeout', 'ctrl-c after the record'])
def test_an_interrupted_install_leaves_the_recorded_image_tagged(jail, setup, monkeypatch, when):
    run, engine, _ = setup
    run('aaa')
    launcher, install = jail.launcher, jail.install
    record = launcher.record_images

    def recorded(*args):
        record(*args)
        raise KeyboardInterrupt

    def slow(*args, **kw):
        result = engine(*args, **kw)
        if args[0] == 'tag' and '-aaa-' in args[2]:
            raise subprocess.TimeoutExpired('podman', 120)  # Podman made the tag; the answer was lost
        return result
    with monkeypatch.context() as broken:
        if when == 'tag timeout':
            broken.setattr(launcher, 'docker', slow)
        else:
            broken.setattr(launcher, 'record_images', recorded)
        with pytest.raises((KeyboardInterrupt, subprocess.TimeoutExpired)):
            run('aaa', source=None)
    assert {t for t in engine.tags if '-aaa-' in t} == install.keep_tags('aaa')['default']


def test_a_damaged_tag_list_does_not_cost_an_orphan_record(jail, setup):
    run, engine, _ = setup
    run('aaa')
    record = jail.install.images_record('zzz')
    record.write_text(json.dumps({'engines': {'default': {'env': 'sha256:0009'}}}))
    (jail.install.controller_dir() / '.image-tags.json').write_text('[')
    with pytest.raises(ValueError):
        run('zzz')
    assert record.exists()


@pytest.mark.parametrize('content', ['', 'no', '../../x\n'])
def test_a_damaged_install_id_is_refused(jail, setup, content):
    run, engine, _ = setup
    run('aaa')
    (jail.install.controller_dir() / '.install-id').write_text(content)
    before = dict(engine.tags)
    with pytest.raises(ValueError, match='install-id is damaged'):
        run('bbb')
    assert engine.tags == before and jail.install.current_name() == 'aaa'
    assert not list(jail.install.controller_dir().glob('.stage-*'))


def test_setup_refuses_a_version_from_before_its_image_records(jail, setup, monkeypatch, tmp_path):
    """A version that still has bin/jail-env reads only image records that name 'local' too, which setup no longer
    writes; installing it would leave Jail unable to start, so setup refuses before anything changes."""
    run, engine, _ = setup
    run('aaa')
    launcher = jail.launcher
    old = tmp_path / 'old'
    (old / 'bin').mkdir(parents=True)
    (old / 'bin/jail-env').write_text('')
    discarded = []
    monkeypatch.setattr(launcher, 'stage_controller', lambda source, allow_dirty=False: ('old', old, True, RECORD))
    monkeypatch.setattr(launcher, 'discard_stage', discarded.append)
    with pytest.raises(ValueError, match='older Jail'):
        launcher.setup(type('A', (), {'source': '/src', 'allow_dirty': False, 'no_prompt': True})())
    assert jail.install.current_name() == 'aaa' and discarded == [old]


def test_the_installed_runtime_uses_its_own_recorded_images(jail, setup):
    run, engine, _ = setup
    run('aaa')
    install = jail.install
    snapshot = install.controller_dir() / 'aaa'
    assert install.image_for('env', snapshot) == 'sha256:0001'
    assert install.image_for('env', ROOT) == 'localhost/jail:env'  # a checkout uses the tag, as before


def test_a_connection_with_no_image_record_is_refused_until_setup_runs_there(jail, setup, monkeypatch):
    """Current moved through connection A only. On B the tag may name an older, unchecked image, so nothing runs
    there until jail setup --connection B, which needs no record of its own to start."""
    run, engine, _ = setup
    install, launcher = jail.install, jail.launcher
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'A')
    run('aaa')
    run('bbb')
    monkeypatch.setattr(launcher, 'ROOT', install.controller_dir() / 'bbb')
    assert install.image_for('env', launcher.ROOT) == 'sha256:0002'
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'B')
    assert 'localhost/jail:env' in engine.tags  # the fallback an earlier version ran
    with pytest.raises(ValueError, match='bbb has no image recorded for Podman connection B; run: jail setup --connection B'):
        install.image_for('env', launcher.ROOT)
    jail_env = importlib.import_module('jail_env')
    monkeypatch.setattr(jail_env, 'ROOT', launcher.ROOT)
    monkeypatch.setenv('JAIL_ENV_IMAGE', 'localhost/unchecked')  # for a checkout only
    with pytest.raises(ValueError, match='no image recorded'):
        jail_env.controller_image()
    assert run('bbb', source=None) == 0
    assert install.image_for('env', launcher.ROOT) == 'sha256:0003' == jail_env.controller_image()
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'A')
    assert install.image_for('env', launcher.ROOT) == 'sha256:0002'  # A keeps its own


@pytest.mark.parametrize('change', ['snapshot', 'source'])
def test_an_approved_update_stops_when_the_install_changed_while_it_waited(jail, setup, monkeypatch, change):
    """The update was shown against one installed version and its source. Another setup took the lock first."""
    run, engine, _ = setup
    install, launcher = jail.install, jail.launcher
    run('aaa')
    expected = (install.current_name(), install.recorded_source('aaa'))
    if change == 'snapshot':
        run('bbb')
    else:
        install.record_source('aaa', {**RECORD, 'url': 'https://example.invalid/other.git', 'upstream_branch': 'main'})
    before = state(jail, engine)
    monkeypatch.setattr(launcher, 'stage_commit', lambda commit: pytest.fail('nothing may be staged'))
    update = type('A', (), {'source': None, 'commit': 'c' * 40, 'record': expected[1], 'expected': expected})
    with pytest.raises(ValueError, match='changed while this update waited; nothing was changed'):
        launcher.setup(update())
    assert state(jail, engine) == before


def test_setup_updates_saved_desktop_entries_with_the_version_it_installed(jail, setup, monkeypatch, capsys):
    run, _, _ = setup
    ran = []
    monkeypatch.setattr(jail.launcher.subprocess, 'run', lambda words, **k: ran.append(words))
    run('aaa')
    script = str(jail.install.controller_dir() / 'current/containers/jail_env.py')
    assert ran == [[sys.executable, '-E', '-s', script, 'refresh-entries']]
    monkeypatch.setattr(jail.launcher.subprocess, 'run', lambda *a, **k: (_ for _ in ()).throw(OSError('no')))
    assert run('bbb') == 0 and 'updating saved desktop entries failed' in capsys.readouterr().err


# ---- The validation core --------------------------------------------------------------------------------

@pytest.fixture
def snapshot(jail, tmp_path):
    copy = tmp_path / 'snap'
    shutil.copytree(ROOT / 'containers', copy / 'containers')
    jail.install.lock_tree(copy, False)
    yield copy
    jail.install.lock_tree(copy, True)


def test_a_read_only_snapshot_with_working_entry_points_passes(jail, snapshot):
    assert jail.validate.controller(snapshot) == []


def test_a_writable_or_broken_snapshot_is_reported(jail, snapshot):
    jail.install.lock_tree(snapshot, True)
    (snapshot / 'containers/launcher.py').write_text('raise SystemExit(3)\n')
    problems = jail.validate.controller(snapshot)
    assert any('is writable' in p for p in problems) and any('launcher.py --help failed' in p for p in problems)


def test_the_image_check_runs_under_the_runtime_restrictions(jail, monkeypatch):
    seen = []

    def docker(*args, check=True, timeout=None):
        seen.append(args)
        return subprocess.CompletedProcess(args, 0, stdout=json.dumps(['codex is not on PATH']) + '\n', stderr='')
    monkeypatch.setattr(jail.validate, 'docker', docker)
    assert jail.validate.image('t', 'env', ROOT) == ['t: codex is not on PATH']
    run = seen[-1]
    for flag in ('--network=none', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges'):
        assert flag in run
    assert any(a.startswith('--user=') for a in run)
    assert '/etc/codex/requirements.toml' in run[-1] and json.loads(run[-1])['hashes']['relay.py']


def test_the_probe_catches_a_script_that_cannot_start(tmp_path, jail):
    """The probe itself, run locally against a folder holding a script with a syntax error."""
    (tmp_path / 'codex_session.py').write_text('def broken(:\n')
    want = {'files': [], 'hashes': {}, 'root': str(tmp_path)}
    run = subprocess.run([sys.executable, '-I', '-c', jail.validate.PROBE, json.dumps(want)],
                         capture_output=True, text=True, timeout=120)
    problems = json.loads(run.stdout.strip().splitlines()[-1])
    assert any('codex_session.py does not compile' in p for p in problems)


def test_an_image_that_will_not_start_is_reported(jail, monkeypatch):
    monkeypatch.setattr(jail.validate, 'docker',
                        lambda *a, check=True, timeout=None: subprocess.CompletedProcess(a, 125, stdout='', stderr='no such image'))
    assert jail.validate.image('t', 'env', ROOT) == ['t did not start: no such image']


def test_an_image_record_from_an_earlier_version_still_reads(jail):
    """Records written before the one-image layout name the same image as 'local' too; it reads as just 'env', so
    existing installs keep their rollback target."""
    import install
    install.controller_dir().mkdir(parents=True)
    install.images_record('old').write_text(json.dumps({'engines': {'default': {'local': 'sha256:0001', 'env': 'sha256:0001'}}}))
    assert install.recorded_images('old') == {'env': 'sha256:0001'}
    install.images_record('bad').write_text(json.dumps({'engines': {'default': {'other': 'sha256:0001'}}}))
    with pytest.raises(ValueError, match='not an image record'):
        install.recorded_images('bad')


@pytest.mark.parametrize(
    ('source', 'commit', 'error'),
    [
        (None, 'a' * 40, '--from-commit needs a checkout'),
        ('/some/checkout', '', '--from-commit needs a full 40-character commit ID'),
    ],
)
def test_setup_rejects_an_invalid_pin_before_starting_podman(jail, monkeypatch, source, commit, error):
    launcher = jail.launcher
    monkeypatch.setattr(launcher, 'installed', lambda _: True)
    monkeypatch.setattr(launcher, 'podman_machine', lambda: pytest.fail('started Podman'))
    args = type('A', (), {'source': source, 'from_commit': commit})()
    with pytest.raises(ValueError, match=error):
        launcher.staged_setup(args)


def test_archive_install_can_retry_after_checkout_fails(jail, tmp_path, monkeypatch):
    destination = tmp_path / 'installed'
    source = str(tmp_path / 'source')
    subprocess.run(['git', 'init', '-q', source], check=True)
    subprocess.run(['git', '-C', source, '-c', 'user.name=Test', '-c', 'user.email=test@example.org',
                    'commit', '-q', '--allow-empty', '-m', 'Release fixture'], check=True)
    with pytest.raises(subprocess.CalledProcessError):
        jail.install.clone_archive(source, destination, 'missing-release-commit')
    assert not destination.exists()
    assert not list(tmp_path.glob('.jail-clone-*'))
    commit = subprocess.check_output(['git', '-C', source, 'rev-parse', 'HEAD'], text=True).strip()
    monkeypatch.setenv('GIT_CONFIG_COUNT', '1')
    monkeypatch.setenv('GIT_CONFIG_KEY_0', 'clone.defaultRemoteName')
    monkeypatch.setenv('GIT_CONFIG_VALUE_0', 'different')
    jail.install.clone_archive(source, destination, commit)
    assert subprocess.check_output(['git', '-C', destination, 'rev-parse', 'HEAD'], text=True).strip() == commit
    assert subprocess.run(['git', '-C', destination, 'symbolic-ref', '-q', 'HEAD']).returncode == 1
    assert subprocess.check_output(['git', '-C', destination, 'remote'], text=True).strip() == 'origin'


def test_setup_converts_stopped_profiles_before_activating_an_older_checkout(jail, setup, monkeypatch, tmp_path):
    import jail_env
    import profiles

    run, engine, _ = setup
    state = tmp_path / 'state/env-projects'
    home = state.parent / 'homes/default'
    home.mkdir(parents=True)
    monkeypatch.setattr(jail_env, 'DEFAULT_STATE', state)
    manifest = {'runtimeDirectories': ['/run/jail-t3', '/run/jail-desktop']}
    run('newer', manifest=manifest)
    for rel, target in (('.t3', '/run/jail-t3'), ('.claude/remote/run', '/run/jail-desktop')):
        profiles.profile_runtime_link(home, rel, target)
    monkeypatch.setattr(jail_env, 'running_containers', lambda backend: ['busy'])
    run('newer', manifest=manifest)
    tags = dict(engine.tags)
    with pytest.raises(ValueError, match='Stop running'):
        run('older', manifest={})
    assert not (jail.install.controller_dir() / 'older').exists()
    assert not jail.install.source_record('older').exists()
    assert engine.tags == tags
    assert jail.install.current_name() == 'newer'
    monkeypatch.setattr(jail_env, 'running_containers', lambda backend: [])
    with monkeypatch.context() as failing:
        def fail_switch(name):
            raise OSError('simulated activation failure')
        failing.setattr(jail.launcher, 'switch_controller', fail_switch)
        with pytest.raises(OSError, match='simulated activation failure'):
            run('older', manifest={})
    assert not (jail.install.controller_dir() / 'older').exists()
    assert not jail.install.source_record('older').exists()
    assert not jail.install.images_record('older').exists()
    assert jail.install.current_name() == 'newer'
    assert (home / '.t3').readlink() == Path('/run/jail-t3')
    assert (home / '.claude/remote/run').readlink() == Path('/run/jail-desktop')
    assert run('older', manifest={}) == 0
    assert jail.install.current_name() == 'older'
    for rel in ('.t3', '.claude/remote/run'):
        assert (home / rel).is_dir() and not (home / rel).is_symlink()


def test_setup_failure_preserves_retained_rollback_records(jail, setup, monkeypatch):
    run, _, _ = setup
    run('older')
    run('newer')
    old = jail.install
    paths = (old.source_record('older'), old.images_record('older'))
    before = [path.read_bytes() for path in paths]
    def fail_switch(name):
        raise OSError('activation failed')
    monkeypatch.setattr(jail.launcher, 'switch_controller', fail_switch)
    with pytest.raises(OSError, match='activation failed'):
        run('older')
    assert old.current_name() == 'newer'
    assert old.previous_name() == 'older'
    assert [path.read_bytes() for path in paths] == before


def test_setup_checks_the_live_temp_session_before_activation(jail, setup, monkeypatch, tmp_path):
    run, _, _ = setup
    run('newer')
    project = tmp_path / 'project'
    project.mkdir()
    import network
    import policy
    folder = network.data_dir() / 'sessions/jail-temp-test'
    folder.mkdir(parents=True)
    policy.publish(folder, project, mode='open')
    monkeypatch.setattr(policy, 'pin_engine', lambda _: ('test-engine', None))
    monkeypatch.setattr(network, 'running_containers', lambda _, name: ['active'] if name == folder.name else [])
    monkeypatch.setattr(jail.launcher, 'keeps_policies', lambda _: False)
    with pytest.raises(ValueError, match='End .* before installing'):
        run('older')
    assert jail.install.current_name() == 'newer'
    assert (folder / 'policy.json').is_file()


@pytest.mark.parametrize('operation', ['first', 'fresh', 'retained', 'rollback'])
@pytest.mark.parametrize('after', [False, True])
def test_interrupt_at_controller_switch(jail, setup, monkeypatch, operation, after, tmp_path, capsys):
    import jail_env
    import profiles

    run, engine, _ = setup
    install = jail.install
    if operation in ('retained', 'rollback'):
        run('next')
    if operation != 'first':
        run('prior')
    state = tmp_path / 'state/env-projects'
    home = state.parent / 'homes/default'
    home.mkdir(parents=True)
    monkeypatch.setattr(jail_env, 'DEFAULT_STATE', state)
    monkeypatch.setattr(jail_env, 'running_containers', lambda backend: [])
    profiles.profile_runtime_link(home, '.t3', '/run/jail-t3')
    prior_records = (install.recorded_images('next'), install.recorded_source('next'))
    monkeypatch.setitem(RECORD, 'path', '/replacement')
    previous = install.rollback_target()
    prior_tag = engine.tags.get('localhost/jail:env')
    point = install.point_current
    def interrupt(name):
        if after:
            point(name)
        raise KeyboardInterrupt
    monkeypatch.setattr(install, 'point_current', interrupt)
    capsys.readouterr()
    with pytest.raises(KeyboardInterrupt):
        if operation == 'rollback':
            jail.launcher.rollback()
        else:
            run('next')
    diagnostic = capsys.readouterr().err
    if operation == 'rollback':
        assert ('Another rollback would switch back' in diagnostic) == after
    else:
        assert 'run the same installer or setup command again' in diagnostic
        assert ('next is active' in diagnostic) == after
    active = 'next' if after else (None if operation == 'first' else 'prior')
    assert install.current_name() == active
    assert (home / '.t3').is_symlink() == (not after)
    if active:
        assert (install.controller_dir() / 'current').is_dir()
        image = install.recorded_images(active)['env']
        assert image in engine.tags.values()
        if operation == 'rollback':
            assert engine.tags.get('localhost/jail:env') == (image if after else prior_tag)
    if not after and operation in ('first', 'fresh'):
        assert not (install.controller_dir() / 'next').exists()
    assert install.rollback_target() == (('prior' if operation != 'first' else None) if after else previous)
    if not after or operation == 'rollback':
        assert (install.recorded_images('next'), install.recorded_source('next')) == prior_records
    else:
        assert install.recorded_source('next')['path'] == '/replacement'
        assert install.recorded_images('next') != prior_records[0]
    assert not any(list(install.controller_dir().glob(p)) for p in ('.stage-*', '.activation-*', '.current-*'))
    if operation != 'rollback':
        monkeypatch.setattr(install, 'point_current', point)
        assert run('next') == 0
        assert install.current_name() == 'next'
        assert engine.tags['localhost/jail:env'] == (prior_tag or install.recorded_images('next')['env'])


def test_rebuild_interrupted_after_writing_images_restores_the_original(jail, setup, monkeypatch):
    run, engine, _ = setup
    run('prior')
    run('current-version')
    before = jail.install.recorded_images('current-version')
    live_tag = engine.tags['localhost/jail:env']
    record = jail.launcher.record_images

    def interrupt(*args):
        record(*args)
        raise KeyboardInterrupt

    monkeypatch.setattr(jail.launcher, 'record_images', interrupt)
    with pytest.raises(KeyboardInterrupt):
        run('current-version', source=None)
    assert jail.install.current_name() == 'current-version'
    assert jail.install.previous_name() == 'prior'
    assert jail.install.recorded_images('current-version') == before
    assert engine.tags['localhost/jail:env'] == live_tag


def test_first_install_can_finish_after_post_switch_interrupt(jail, setup, monkeypatch, capsys):
    run, engine, _ = setup
    with monkeypatch.context() as patch:
        def interrupt():
            raise KeyboardInterrupt
        patch.setattr(jail.launcher, 'link_command', interrupt)
        with pytest.raises(KeyboardInterrupt):
            run('first')
    assert jail.install.current_name() == 'first'
    assert 'run the same installer or setup command again' in capsys.readouterr().err
    assert run('first') == 0
    assert jail.install.rollback_target() is None

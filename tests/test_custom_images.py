"""Custom images: what jail image add accepts, and how a recorded image is chosen, kept and refused. The comparison
reads real tar streams; the rest runs the real ensure, start_locked and stop against a fake engine."""
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from test_image_selection import DEV, ENV, LEAN, LEAN2, Images, installed, other  # noqa: F401
from test_lifecycle_races import Actor, done, jail, real_project, wait_until_blocked_or_done  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
MINE, MINE2, STRANGER = (c * 64 for c in 'abc')
LAYERS = {ENV: ['l1', 'l2'], LEAN: ['l1', 'l3'], LEAN2: ['l1', 'l3'], DEV: ['l1', 'l2', 'l4'],
          MINE: ['l1', 'l3', 'm1'], MINE2: ['l1', 'l3', 'm2'], STRANGER: ['x1']}
CONFIG = {'User': 'agent', 'Env': ['PATH=/opt/venv/bin'], 'WorkingDir': '/workspace',
          'Entrypoint': ['/opt/venv/bin/python', '-I', '/opt/agent-environment/codex_session.py']}


class Custom(Images):
    """Images, whose store also holds custom images and what Podman says of each."""

    def __init__(self, jail, monkeypatch, project):  # noqa: F811
        super().__init__(jail, monkeypatch, project)
        self.images, self.exported, self.problems = self.env.images, [], {}
        self.ids |= {MINE, MINE2, STRANGER}
        self.info = {i: {'Id': i, 'Os': 'linux', 'Architecture': 'arm64', 'RootFS': {'Layers': LAYERS[i]},
                         'Config': dict(CONFIG)} for i in self.ids}
        monkeypatch.setattr(self.images.imagediff, 'export', lambda i: self.exported.append(i) or i)
        monkeypatch.setattr(self.images.imagediff, 'compare', lambda before, after: self.problems.get(after, []))

    def check(self, image, variant, name=None):
        self.checked.append((image, variant, name))
        if image in self.unfit:
            raise ValueError(f'the {name or variant} image does not fit this Jail')

    def docker(self, *args, check=True, **kw):
        args = tuple(map(str, args))
        if args[:4] == ('image', 'inspect', '--format', 'json'):
            found = self.resolve(args[4])
            return done(json.dumps([self.info[found]])) if found else subprocess.CompletedProcess(args, 1, '', 'no')
        if args[0] == 'info':
            return done(json.dumps({'host': {'hostname': 'vm', 'serviceIsRemote': True, 'arch': 'arm64', 'os': 'linux'},
                                    'store': {'graphRoot': '/store'}}))
        return super().docker(*args, check=check, **kw)

    def add(self, name='tools', image=MINE):
        return self.images.add(self.env, name, image)

    def remove(self, name='tools'):
        return self.images.remove(self.env, name, self.state)

    def use(self, target, **kw):
        return super().use(self.images.target(target), **kw)

    def kept(self):
        return sorted(t for t in self.tags if 'jail-custom' in t or 'jail-selected' in t)


@pytest.fixture
def world(jail, monkeypatch, real_project):  # noqa: F811
    return Custom(jail, monkeypatch, real_project)


# ---- what add checks before it reads any file --------------------------------------------------------

def test_an_image_from_an_official_base_is_checked_and_recorded(world):
    world.tags['localhost/my-tools'] = MINE
    record = world.add(image='localhost/my-tools')
    assert (record['image'], record['base'], record['variant']) == (MINE, LEAN, 'lean')
    assert record['startup'] == world.images.startup(ROOT)
    assert world.exported == [LEAN, MINE] and world.checked == [(MINE, 'lean', 'tools')]
    assert world.images.customs()[world.images.image_store()] == {'tools': record}
    assert world.images.customs_path().stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize('name', ['env', 'lean', 'dev', '', 'Tools', 'a b', 'a/b', 'a:b', 'custom:a', '-a', 'a-', 'a--b', '1a',
                                  'a.b', 'a' * 41, 'a\n'])
def test_a_name_that_is_not_a_lowercase_word_or_is_official_is_refused(world, name):
    with pytest.raises(ValueError, match='cannot name a custom image'):
        world.add(name)
    assert not world.exported and not world.images.customs_path().exists()


def test_jail_looks_only_in_the_local_store(world):
    with pytest.raises(ValueError, match='there is no image docker.io/library/x in this image store; Jail pulls nothing'):
        world.add(image='docker.io/library/x')
    with pytest.raises(ValueError, match='not an image name or ID'):
        world.add(image='--all')


@pytest.mark.parametrize('change', [{'Os': 'windows'}, {'Architecture': 'amd64'}])
def test_another_platform_is_refused(world, change):
    world.info[MINE].update(change)
    with pytest.raises(ValueError, match='not linux/arm64'):
        world.add()


@pytest.mark.parametrize('layers', [['x1'], ['l1'], ['l3', 'l1', 'm1'], ['m1', 'l1', 'l3'], []])
def test_an_image_that_starts_with_no_official_layers_is_refused(world, layers):
    world.info[MINE]['RootFS']['Layers'] = layers
    with pytest.raises(ValueError, match='does not start with the layers.*jail image base env, jail image base lean'):
        world.add()
    assert not world.exported and not world.checked


def test_the_longest_matching_base_is_taken(world):
    world.info[MINE]['RootFS']['Layers'] = ['l1', 'l2', 'l4', 'm1']
    assert world.add()['variant'] == 'dev'
    world.info[MINE2]['RootFS']['Layers'] = ['l1', 'l2', 'm1']
    assert world.add('other', MINE2)['variant'] == 'env'


def test_a_base_that_left_the_store_or_was_built_by_another_version_is_no_base(world, monkeypatch):
    world.ids -= {LEAN, LEAN2}
    with pytest.raises(ValueError, match='build a base that left the store again'):
        world.add()
    world.ids |= {LEAN, LEAN2}
    images = world.images
    with monkeypatch.context() as patch:
        patch.setattr(images, 'startup', lambda root: 'f' * 64)
        for image in (LEAN, LEAN2):
            images.record_build(image, 'lean', images.image_store())
    with pytest.raises(ValueError, match='does not start with the layers'):
        world.add()


def test_an_image_from_an_older_build_is_recorded_with_a_notice(world, capsys):
    world.add()
    assert 'not the current' not in capsys.readouterr().err
    world.tags['localhost/jail:lean'] = LEAN2
    world.add('again')
    assert 'again: its base is not the current lean image' in capsys.readouterr().err


def test_a_base_built_in_another_store_is_no_base(world):
    world.default = 'other'
    with pytest.raises(ValueError, match='does not start with the layers'):
        world.add()


@pytest.mark.parametrize('key, value', [
    ('User', 'root'), ('User', ''), ('Entrypoint', ['/bin/sh']), ('Cmd', ['x']), ('WorkingDir', '/'),
    ('Env', [*CONFIG['Env'], 'JAVA_HOME=/x']), ('Env', []), ('Volumes', {'/data': {}}), ('StopSignal', 'SIGKILL'),
    ('Healthcheck', {'Test': ['CMD', 'x']}), ('OnBuild', ['RUN x']), ('ExposedPorts', {'80/tcp': {}}),
])
def test_a_changed_setting_is_refused(world, key, value):
    world.info[MINE]['Config'][key] = value
    with pytest.raises(ValueError, match=f'changes {key} of the lean image'):
        world.add()
    assert not world.exported and not world.checked


def test_a_setting_podman_keeps_outside_config_is_read(world):
    world.info[MINE]['Healthcheck'] = {'Test': ['CMD', 'x']}
    with pytest.raises(ValueError, match='changes Healthcheck'):
        world.add()


def test_an_id_podman_prefixes_is_saved_bare(world):
    for image in (MINE, LEAN):
        world.info[image] = {**world.info[image], 'Id': 'sha256:' + image}
    record = world.add()
    assert (record['image'], record['base']) == (MINE, LEAN)


def test_a_changed_file_or_a_failed_check_records_nothing(world):
    world.problems[MINE] = ['/usr/local/lib/jail-cli/x differs from the base', '/opt/venv/\x1b[2J was added']
    with pytest.raises(ValueError, match='changes files Jail runs or reads') as exc:
        world.add()
    assert '\\x1b' in str(exc.value) and '\x1b' not in str(exc.value) and not world.checked
    world.problems.clear()
    world.unfit.add(MINE)
    with pytest.raises(ValueError, match='the tools image does not fit'):
        world.add()
    assert not world.images.customs_path().exists() and not world.kept()


def test_everything_after_the_first_lookup_uses_the_image_id(world, monkeypatch):
    world.tags['localhost/my-tools'] = MINE
    real = world.images.imagediff.export

    def export(image):
        world.tags['localhost/my-tools'] = STRANGER
        return real(image)
    monkeypatch.setattr(world.images.imagediff, 'export', export)
    assert world.add(image='localhost/my-tools')['image'] == MINE
    assert world.tags[f'localhost/jail-custom:tools-{MINE[:12]}'] == MINE


@pytest.mark.parametrize('reply', ['', 'not json', '[]', '[{"Id": "x", "RootFS": {"Layers": []}}]', '[{"Id": 1}]',
                                   json.dumps([{'Id': MINE, 'RootFS': {'Layers': None}}])])
def test_an_unreadable_image_record_is_refused(world, monkeypatch, reply):
    real = world.docker
    monkeypatch.setattr(world.env, 'docker', lambda *a, **k: done(reply) if a[:4] == ('image', 'inspect', '--format', 'json')
                        else real(*a, **k))
    with pytest.raises(ValueError, match='unreadable record'):
        world.add()


# ---- the record, its tag and a project's tag ---------------------------------------------------------

TOOLS, TOOLS2 = (f'localhost/jail-custom:tools-{i[:12]}' for i in (MINE, MINE2))
CHOSEN = f'localhost/jail-selected:custom-tools-{MINE[:12]}'


def test_a_recorded_image_is_chosen_started_and_kept(world):
    world.add()
    world.use('tools')
    assert world.checked[-1] == (MINE, 'lean', 'tools')
    saved = world.record()
    assert (saved['schema'], saved['target'], saved['variant'], saved['base']) == (2, 'custom:tools', 'lean', LEAN)
    world.start()
    assert world.running() == MINE and world.runs[world.relay][0] == ENV
    assert world.tags[TOOLS] == MINE and world.tags[CHOSEN] == MINE


def test_dropping_a_projects_tag_leaves_the_records_and_the_other_way_round(world):
    world.add()
    world.use('tools')
    world.use('env')
    assert world.kept() == [TOOLS]
    world.use('tools')
    world.add(image=MINE2)  # replaces the record: its old tag goes, the project's stays
    assert world.kept() == [TOOLS2, CHOSEN]
    world.use('env')
    world.remove()
    assert world.kept() == [] and {MINE, MINE2} <= world.ids


def test_adding_the_same_image_again_keeps_its_tag(world):
    world.add()
    world.add()
    assert world.kept() == [TOOLS]


def test_one_image_under_two_names_keeps_each_projects_tag(world):
    world.add()
    world.add('second')
    images = world.images
    world.use('tools')
    second = world.state / ('a' * 16)
    images.save(second, {**world.record(), 'target': 'custom:second', 'project': '/elsewhere'})
    world.use('env')
    assert CHOSEN not in world.tags and f'localhost/jail-selected:custom-second-{MINE[:12]}' in world.tags
    world.use('tools')
    world.use('second')  # the same image, so only the tag changes
    assert CHOSEN not in world.tags and f'localhost/jail-selected:custom-second-{MINE[:12]}' in world.tags


def test_a_replaced_record_changes_a_project_only_when_it_is_chosen_again(world):
    world.add()
    world.use('tools')
    world.add(image=MINE2)
    world.start()
    assert world.running() == MINE
    assert world.images.replaced_note(world.record()) == (
        f'tools now names another image; run: jail image use tools {world.project}')
    found = world.images.describe(world.project, world.base, None, started=None, running=None)
    assert found['note'].startswith('tools now names another image') and found['problem'] is None
    world.use('tools')
    assert world.images.replaced_note(world.record()) is None
    assert world.running() == MINE2 and world.record()['image'] == MINE2 and world.kept() == [
        TOOLS2, f'localhost/jail-selected:custom-tools-{MINE2[:12]}']


def test_an_image_a_project_has_chosen_is_not_removed(world):
    world.add()
    world.use('tools')
    world.add(image=MINE2)  # the project still names it, on the old image
    with pytest.raises(ValueError, match=f'its project uses:\n  jail image use env {world.project}'):
        world.remove()
    path = world.base / 'image.json'
    saved = path.read_text()
    path.write_text(json.dumps({**json.loads(saved), 'project': '/gone/project'}))
    with pytest.raises(ValueError) as exc:
        world.remove()
    assert f'(only if its folder will not come back) rm {path}' in str(exc.value)
    assert 'jail image use' not in str(exc.value)
    path.write_text('broken')
    with pytest.raises(ValueError, match='cannot be read'):
        world.remove()
    path.write_text(saved)
    world.use('env')
    world.remove()
    with pytest.raises(ValueError, match='no image named tools is recorded'):
        world.remove()


@pytest.mark.parametrize('change', ['removed', 'replaced'])
def test_a_record_that_changes_during_a_switch_stops_its_save(world, monkeypatch, change):
    world.start()
    world.add()
    images, real, done_ = world.images, world.images.save, []

    def save(base, record):
        if record['target'] == 'custom:tools' and not done_:
            done_.append(1)
            assert world.running() == MINE
            world.remove() if change == 'removed' else world.add(image=MINE2)
        return real(base, record)
    monkeypatch.setattr(images, 'save', save)
    with pytest.raises(ValueError, match=f'the recorded image tools was {change} before'):
        world.use('tools')
    assert world.record()['target'] == 'env' and world.running() == ENV and CHOSEN not in world.tags


@pytest.mark.parametrize('other_command', ['remove', 'add'])
def test_a_removal_or_replacement_waits_for_a_save_and_then_sees_it(world, monkeypatch, other_command):
    world.start()
    world.add()
    images, real, actors = world.images, world.images.write_managed, []
    monkeypatch.setattr(images, 'hold', world.jail.paths.hold)

    def write(path, text, mode=0o444):
        if path.name == images.FILE and 'custom:tools' in text and not actors:
            actors.append(Actor(world.remove) if other_command == 'remove' else Actor(world.add, 'tools', MINE2))
            wait_until_blocked_or_done(world.jail, actors[0])
            assert not actors[0].finished.is_set()
        return real(path, text, mode)
    monkeypatch.setattr(images, 'write_managed', write)
    world.use('tools')
    if other_command == 'remove':
        with pytest.raises(ValueError, match='is the saved image of these projects'):
            actors[0].result()
        assert TOOLS in world.tags
    else:
        actors[0].result()
        assert TOOLS2 in world.tags
    assert world.record()['image'] == MINE and CHOSEN in world.tags


@pytest.mark.parametrize('text', ['', '[]', '{"s": []}', '{"s": {"tools": {}}}', '{"s": {"Tools": null}}'])
def test_a_damaged_record_refuses_and_says_so(world, text):
    world.add()
    path = world.images.customs_path()
    path.write_text(text)
    for action in (world.add, world.remove, lambda: world.use('tools')):
        with pytest.raises(ValueError, match='is damaged; remove it'):
            action()
    path.unlink()
    path.symlink_to('/dev/null')
    with pytest.raises(ValueError, match='must be a regular file'):
        world.add()


def test_two_engines_keep_one_name_apart(world, monkeypatch):
    world.add()
    with monkeypatch.context() as patch:
        patch.setenv('JAIL_PODMAN_CONNECTION', 'other')
        with pytest.raises(ValueError, match='no image named tools is recorded for this engine.*--connection other'):
            world.use('tools')
        with pytest.raises(ValueError, match='no image named tools'):
            world.remove()
        world.images.record_build(LEAN, 'lean', world.images.image_store())
        world.add(image=MINE2)
    assert {r['tools']['image'] for r in world.images.customs().values()} == {MINE, MINE2}
    world.use('tools')
    assert world.record()['image'] == MINE


# ---- choosing and launching --------------------------------------------------------------------------

def test_a_name_that_became_official_is_still_reached_and_read(world, monkeypatch):
    world.add()
    world.use('tools')
    monkeypatch.setattr(world.images, 'VARIANTS', ('env', 'lean', 'dev', 'tools'))
    assert world.images.target('tools') == 'tools' and world.images.target('custom:tools') == 'custom:tools'
    world.start()
    assert world.running() == MINE
    world.use('env')
    world.use('custom:tools')
    assert world.record()['target'] == 'custom:tools'


@pytest.mark.parametrize('key, value', [('schema', 1), ('schema', 3), ('target', 'lean'), ('target', 'custom:'),
                                        ('target', 'custom:A'), ('target', 'custom:a/b'), ('variant', 'mine'),
                                        ('variant', None), ('base', 'x'), ('image', 'localhost/mine'), ('extra', '')])
def test_a_choice_it_cannot_read_stops_the_launch(world, key, value):
    world.add()
    world.use('tools')
    (world.base / 'image.json').write_text(json.dumps({**world.record(), key: value}))
    with pytest.raises(ValueError, match='not an image choice this Jail can read'):
        world.start()
    assert not world.containers


def test_an_official_choice_of_a_later_schema_stops_the_launch(world):
    world.use('lean')
    (world.base / 'image.json').write_text(json.dumps({**world.record(), 'schema': 3}))
    with pytest.raises(ValueError, match='not an image choice this Jail can read'):
        world.start()


def test_a_removed_or_outdated_image_is_refused_with_the_repair(world, monkeypatch):
    world.add()
    world.use('tools')
    world.start()
    world.ids.discard(MINE)
    running = dict(world.runs)
    with pytest.raises(ValueError, match=r'is gone; .*podman build --build-arg BASE="\$\(jail image base lean\)".*jail image '
                                         r'add tools localhost/my-tools, then: jail image use tools ' + str(world.project)):
        world.start()
    assert world.runs == running
    with pytest.raises(ValueError, match='the recorded image tools .* is gone; .*jail image add tools'):
        world.use('tools')
    world.ids.add(MINE)
    world.images.save(world.base, other(world.record()))
    with pytest.raises(ValueError, match='custom:tools image made for another version of Jail; run: jail build --target lean'):
        world.start()
    monkeypatch.setattr(world.images, 'startup', lambda root: 'f' * 64)
    with pytest.raises(ValueError, match='the recorded image tools was made for another version of Jail'):
        world.use('tools')


def test_the_check_is_made_again_at_each_switch(world):
    world.start()
    world.add()
    world.unfit.add(MINE)
    before = world.runs[world.name]
    with pytest.raises(ValueError, match='does not fit'):
        world.use('tools')
    assert world.runs[world.name] == before and world.record()['target'] == 'env'


@pytest.mark.parametrize('error', [ValueError('no'), KeyboardInterrupt()])
def test_a_failed_or_interrupted_switch_restores_the_earlier_image(world, error):
    world.add()
    world.use('lean')
    world.start()
    world.bad[MINE] = error
    with pytest.raises((ValueError, KeyboardInterrupt)):
        world.use('tools')
    assert world.record()['target'] == 'lean' and world.running() == LEAN and CHOSEN not in world.tags


def test_no_project_file_or_setting_names_a_custom_image(world):
    world.add()
    choice = {**world.images.make(world.project, 'custom:tools', MINE), 'schema': 2, 'variant': 'lean', 'base': LEAN}
    for rel in ('image.json', '.jail/image.json', '.custom-images.json'):
        path = world.project / rel
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(choice))
    world.start()
    assert world.running() == ENV and world.record()['target'] == 'env'
    for value in ('tools', 'custom:tools'):
        world.configure(f'[profiles.work]\nimage = "{value}"\n')
        with pytest.raises(ValueError, match='image must be one of env, lean, dev'):
            world.env.config.load()


STRICT = '[profiles.work]\nnetwork_strict = true\nnetwork = ["anthropic"]\n'


@pytest.mark.parametrize('running', [True, False])
def test_a_profile_that_turns_strict_refuses_a_custom_image(world, running):
    world.configure('[defaults]\nprofile = "work"\n[profiles.work]\nnetwork = ["anthropic"]\n')
    world.add()
    world.use('tools')
    if running:
        world.start()
    world.configure('[defaults]\nprofile = "work"\n' + STRICT)
    before, containers = dict(world.runs), set(world.containers)
    for restart in (False, True):
        with pytest.raises(ValueError, match=f'profile work is strict.*jail image use env {world.project}'):
            world.start(restart=restart)
    assert world.runs == before and world.containers == containers
    world.use('env')
    world.start()
    assert world.running() == ENV and world.record()['target'] == 'env'


def test_a_strict_profile_narrows_the_relay_of_the_container_it_refuses(world, monkeypatch):
    world.configure('[defaults]\nprofile = "work"\n[profiles.work]\nnetwork = ["anthropic"]\n')
    world.add()
    world.use('tools')
    import network
    narrowed = []
    monkeypatch.setattr(network, 'refresh_policy', narrowed.append)
    world.configure('[defaults]\nprofile = "work"\n' + STRICT)
    with pytest.raises(ValueError, match='is strict'):
        world.start()
    assert narrowed == []  # nothing runs
    world.containers.add(world.name)
    with pytest.raises(ValueError, match='is strict'):
        world.start()
    assert narrowed == [world.project]


@pytest.mark.parametrize('target', ['tools', 'lean'])
@pytest.mark.parametrize('strict', [True, False])
def test_a_strict_profile_narrows_the_relay_when_an_outdated_image_stops_the_launch(world, monkeypatch, target, strict):
    world.configure('[defaults]\nprofile = "work"\n[profiles.work]\nnetwork = ["anthropic"]\n')
    world.add()
    world.use(target)
    import network
    narrowed = []
    monkeypatch.setattr(network, 'refresh_policy', narrowed.append)
    world.images.save(world.base, other(world.record()))
    if strict:
        world.configure('[defaults]\nprofile = "work"\n' + STRICT)
    with pytest.raises(ValueError, match='another version of Jail'):
        world.start()
    assert narrowed == []  # nothing runs
    world.containers.add(world.name)
    with pytest.raises(ValueError, match='another version of Jail'):
        world.start()
    assert narrowed == ([world.project] if strict else [])


def test_an_outdated_image_narrows_by_the_last_profile_and_only_a_container_of_this_state(world, monkeypatch):
    world.configure('[profiles.work]\nnetwork = ["anthropic"]\n')
    world.add()
    world.use('tools')
    world.start(profile='work')
    import network
    narrowed = []
    monkeypatch.setattr(network, 'refresh_policy', narrowed.append)
    world.images.save(world.base, other(world.record()))
    world.configure(STRICT)
    with pytest.raises(ValueError, match='another version of Jail'):
        world.start()
    assert narrowed == [world.project]
    monkeypatch.setattr(world.env, 'started_under', lambda *a: False)
    with pytest.raises(ValueError, match='another version of Jail'):
        world.start()
    assert narrowed == [world.project]


def test_a_project_mapped_to_a_strict_profile_refuses_and_cannot_choose_a_custom_image(world):
    world.add()
    world.use('tools')
    world.configure(STRICT + f'[projects."{world.project}"]\nprofile = "work"\n')
    with pytest.raises(ValueError, match='profile work is strict'):
        world.start()
    with pytest.raises(ValueError, match='profile work is strict'):
        world.start(profile='work')
    world.configure('[profiles.work]\nnetwork = ["anthropic"]\n')
    world.start()
    world.configure(STRICT)
    with pytest.raises(ValueError, match='is strict.*keeps the network of profile default'):
        world.start(profile='work')
    world.configure(STRICT + f'[projects."{world.project}"]\nprofile = "work"\n')
    world.use('env')
    with pytest.raises(ValueError, match='keeps the image it had: profile work is strict'):
        world.use('tools')
    assert world.record()['target'] == 'env'


# ---- rollback and setup --------------------------------------------------------------------------------

def version(root, text):
    (root / 'containers').mkdir(parents=True, exist_ok=True)
    if text is not None:
        (root / 'containers/images.py').write_text(text)
    return root


@pytest.mark.parametrize('text, schema', [(None, 0), ('', 1), ('raise SystemExit(3)', 1), ('CHOICE_SCHEMA = "x"', 1),
                                          ('CHOICE_SCHEMA = 2', 2), ('CHOICE_SCHEMA = 3', 3), ('CHOICE_SCHEMA = 0', 1)])
def test_the_schema_another_version_reads(world, tmp_path, text, schema):
    assert world.images.choice_schema(version(tmp_path, text)) == schema
    assert world.images.choice_schema(ROOT) == world.images.CHOICE_SCHEMA == 2


def test_a_version_is_refused_only_for_choices_it_cannot_read(world, tmp_path):
    images = world.images
    none, official = version(tmp_path / 'none', None), version(tmp_path / 'official', '')
    world.add()
    world.start()
    for root in (none, official):
        images.refuse_rollback(root, world.state)
    world.use('lean')
    images.refuse_rollback(official, world.state)
    with pytest.raises(ValueError, match='on its lean image'):
        images.refuse_rollback(none, world.state)
    world.use('tools')
    second = world.state / ('0' * 16)
    images.save(second, {**world.record(), 'project': '/elsewhere'})
    for root in (none, official):
        with pytest.raises(ValueError) as exc:
            images.refuse_rollback(root, world.state)
        for project, words in ((world.project, f'jail image use env {world.project}'),
                               ('/elsewhere', f'(only if its folder will not come back) rm {second / "image.json"}')):
            assert f'{project} on its custom:tools image; first run: {words}' in str(exc.value)
    images.refuse_rollback(ROOT, world.state)
    images.save(second, images.make('/elsewhere', 'env', ENV))
    world.use('env')
    for root in (none, official):
        images.refuse_rollback(root, world.state)


def test_a_choice_nothing_can_read_stops_only_a_version_that_would_ignore_it(world, tmp_path):
    world.start()
    (world.base / 'image.json').write_text('broken')
    world.images.refuse_rollback(version(tmp_path / 'official', ''), world.state)
    with pytest.raises(ValueError, match='cannot be read'):
        world.images.refuse_rollback(version(tmp_path / 'none', None), world.state)


def test_jail_rollback_refuses_a_version_that_reads_official_choices_only(world, monkeypatch):
    launcher = world.jail.launcher
    world.add()
    world.use('tools')
    monkeypatch.setattr(launcher, 'previous_name', lambda: 'old')
    monkeypatch.setattr(launcher, 'rollback_controller', lambda: pytest.fail('switched'))
    version(world.jail.install.controller_dir() / 'old', '')
    with pytest.raises(ValueError, match='jail image use env'):
        launcher.rollback()


def test_a_rollback_to_official_choices_stops_a_save_that_lost_the_race(world, monkeypatch, installed):  # noqa: F811
    """The installed code saves; the version installed meanwhile reads official choices only."""
    version(world.jail.install.controller_dir() / 'old', '')
    world.start()
    world.add()
    images, real, saves = world.images, world.images.save, []

    def save(base, record):
        if record['target'] == 'custom:tools' and not saves:
            saves.append(record)
            assert world.jail.launcher.rollback() == 0
        return real(base, record)
    monkeypatch.setattr(images, 'save', save)
    with pytest.raises(ValueError, match='the installed Jail changed'):
        world.use('tools')
    assert installed['name'] == 'old' and world.record()['target'] == 'env'


def test_a_checkout_saves_only_what_the_installed_version_reads(world):
    root = world.jail.install.controller_dir()
    version(root / 'old', '')
    (root / 'current').symlink_to('old')
    world.add()
    with pytest.raises(ValueError, match=r'the installed Jail \(old\) cannot keep .* on its custom:tools image'):
        world.use('tools')
    assert world.record() is None or world.record()['target'] == 'env'
    world.use('lean')
    version(root / 'old', 'CHOICE_SCHEMA = 2')
    world.use('tools')
    assert world.record()['target'] == 'custom:tools'


# ---- commands ------------------------------------------------------------------------------------------

@pytest.fixture
def command(world, monkeypatch, capsys):
    monkeypatch.setattr(world.jail.launcher.hosttools, 'start', lambda *a: None)

    def run(*words):
        monkeypatch.setattr(sys, 'argv', ['jail', 'image', *words])
        assert world.jail.launcher.main() == 0
        return capsys.readouterr()
    return run


def test_the_base_command_prints_one_id(world, command):
    world.tags['localhost/jail:env'] = STRANGER  # an update leaves the tag behind; the installed image counts
    assert command('base').out == ENV + '\n'
    assert command('base', 'lean').out == LEAN + '\n'
    world.tags['localhost/jail:dev'] = STRANGER
    with pytest.raises(ValueError, match='was not built by this Jail; run: jail build --target dev'):
        command('base', 'dev')
    world.ids.discard(ENV)
    with pytest.raises(ValueError, match='gone; run: jail setup'):
        command('base')


def test_the_commands_record_choose_list_and_forget(world, command, monkeypatch):
    assert 'choose it with: jail image use tools' in command('add', 'tools', MINE).err
    assert 'runs custom:tools' in command('use', 'tools', str(world.project)).err
    shown = command('show', str(world.project)).out
    assert f'custom:tools ({MINE[:12]})' in shown and 'base' not in shown
    rows = command('list').out.splitlines()
    assert [r.split()[:2] for r in rows] == [['env', ENV[:12]], ['lean', LEAN[:12]], ['dev', DEV[:12]], ['tools', MINE[:12]]]
    assert 'custom, from lean, added 20' in rows[3] and 'base' not in rows[3]
    world.tags['localhost/jail:lean'] = LEAN2  # built again with other CLIs and the same startup files
    assert 'its base is not the current lean image' in command('list').out
    assert 'its base is not the current lean image' in command('show', str(world.project)).out
    world.start()
    assert world.running() == MINE  # it keeps running
    del world.tags['localhost/jail:lean']
    assert 'cannot tell whether its base is the current' in command('show', str(world.project)).out
    assert 'has not been built' in command('list').out
    world.ids.discard(MINE)
    assert '; gone; ' in command('list').out
    command('use', 'env', str(world.project))
    assert 'its image is still in the store' in command('remove', 'tools').err
    assert 'tools' not in command('list').out


def test_status_names_a_choice_of_another_version(world, command):
    world.add()
    world.use('tools')
    world.images.save(world.base, other(world.record()))
    assert 'made for another version of Jail; run: jail build --target lean' in command('show', str(world.project)).out


@pytest.mark.parametrize('words', [('use', 'Not/One'), ('use', 'custom:Not'), ('base', 'tools'), ('add', 'tools'),
                                   ('list', '/project'), ('remove', 'tools', '/project')])
def test_words_the_commands_do_not_take(world, command, words):
    with pytest.raises(SystemExit):
        command(*words)


def test_the_build_line_goes_to_the_same_connection(world, monkeypatch):
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'other')
    assert world.images.build_line('env', 'localhost/x') == (
        'podman --connection other build --build-arg BASE="$(jail image base env --connection other)" -t localhost/x .')


def test_the_build_line_keeps_a_name_that_already_says_my(world):
    assert 'localhost/my-lean .' in world.images.build_again('lean', 'my-lean')
    assert 'localhost/my-tools .' in world.images.build_again('lean', 'tools')


def test_a_custom_image_is_checked_as_its_variant_under_its_own_name(jail, monkeypatch):  # noqa: F811
    images, asked = jail.jail_env.images, []
    monkeypatch.setattr(images.validate, 'image', lambda *a: asked.append(a) or ['broken'])
    with pytest.raises(ValueError, match='the tools image does not fit this Jail; run: jail build --target lean, then build'):
        images.check(MINE, 'lean', 'tools')
    assert asked == [(MINE, 'lean', images.validate.ROOT)]


# ---- the comparison ------------------------------------------------------------------------------------

PASSWD = 'root:x:0:0::/root:/bin/bash\nwww:x:33:33::/:/bin/sh\nagent:x:1001:1001::/home/agent:/bin/sh\n'
GROUP = 'root:x:0:\nwww:x:33:\nagent:x:1001:\n'
DIR, SYM, HARD = tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE
BASE = {
    'opt/agent-environment': DIR, 'opt/agent-environment/session.py': 'code', 'opt/venv': DIR, 'opt/venv/bin': DIR,
    'opt/venv/bin/pip': 'pip', 'opt/venv/bin/python': (SYM, '/usr/local/bin/python3'), 'opt/jail-git-workflow/x': 'x',
    'opt/jail-statusline/x': 'x', 'opt/t3/t3': 't3', 'usr/local/lib/jail-cli/claude': 'claude',
    'usr/local/lib/python3.12': DIR, 'usr/local/lib/python3.12/os.py': 'os', 'usr/local/lib/python3.12/__pycache__': DIR,
    'usr/local/lib/python3.12/__pycache__/os.pyc': 'bytes', 'usr/local/lib/libpython3.12.so.1.0': 'lib',
    'etc/codex/requirements.toml': 'rules', 'etc/ssh/sshd_config': 'sshd', 'etc/gitconfig': 'git',
    'usr/sbin/sshd': 'sshd', 'usr/local/bin': DIR, 'usr/local/bin/claude': (SYM, '/usr/local/lib/jail-cli/claude'),
    'usr/local/bin/node': 'node', 'usr/bin/git': 'git', 'usr/bin/gh': 'gh',
    'usr/local/lib/jail-cli': DIR, 'usr/lib/openssh/sftp-server': 'sftp', 'usr/bin/bash': 'bash', 'usr/bin/dash': 'dash',
    'usr/bin/sh': (SYM, 'dash'), 'usr/bin/env': 'env', 'usr/bin/curl': 'curl', 'usr/lib/libc.so': 'libc',
    'etc/passwd': PASSWD, 'etc/group': GROUP,
}


def tar(files):
    """A stream of {path: text, entry type, (type, link) or a dict of header fields}."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w') as made:
        for path, value in files.items():
            member, data = tarfile.TarInfo(path), b''
            fields = value if isinstance(value, dict) else {'text': value}
            what = fields.get('text', '')
            member.mode = 0o755 if what == DIR else 0o644
            if isinstance(what, tuple):
                member.type, member.linkname = what
            elif isinstance(what, bytes):
                member.type = what
            else:
                data = what.encode()
                member.size = len(data)
            for key, field in fields.items():
                if key != 'text':
                    setattr(member, key, field)
            made.addfile(member, io.BytesIO(data))
    out.seek(0)
    return out


@pytest.fixture
def diff(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    import imagediff

    def compare(changes=(), base=BASE):
        files = {k: v for k, v in {**base, **dict(changes)}.items() if v is not None}
        return imagediff.compare(imagediff.table(tar(base)), imagediff.table(tar(files)))
    return compare


def test_packages_and_their_files_are_accepted(diff):
    assert diff() == []
    assert diff({'usr/bin/ffmpeg': 'new', 'usr/lib/libc.so': 'upgraded', 'usr/bin/curl': 'upgraded', 'opt/mine/bin/x': 'x',
                 'usr/local/bin/mine': (SYM, '/opt/mine/bin/x'), 'usr/local/bin/mine2': 'x', 'etc/fonts/x': 'x',
                 'usr/lib/git-core/git': (HARD, 'usr/bin/git')}) == []


@pytest.mark.parametrize('path', [p for p, v in BASE.items() if not p.startswith(('usr/lib/libc', 'usr/bin/curl', 'etc/passwd',
                                                                                 'etc/group')) and isinstance(v, str)])
@pytest.mark.parametrize('change', ['content', 'missing', 'mode', 'owner', 'symlink', 'folder'])
def test_a_changed_file_jail_uses_is_refused(diff, path, change):
    value = {'content': BASE[path][:-1] + 'X', 'missing': None, 'mode': {'text': BASE[path], 'mode': 0o4755},
             'owner': {'text': BASE[path], 'uid': 5}, 'symlink': (SYM, '/elsewhere'), 'folder': DIR}[change]
    assert diff({path: value}) == [f'/{path} is missing' if value is None else f'/{path} differs from the base']


@pytest.mark.parametrize('path, value', [('usr/bin/sh', (SYM, 'bash')), ('usr/local/bin/claude', (SYM, '/opt/mine')),
                                         ('opt/venv/bin/python', (SYM, '/usr/bin/python3')),
                                         ('opt/agent-environment', {'text': DIR, 'mode': 0o777}),
                                         ('usr/local/bin', (SYM, '/opt/mine')), ('usr/local/bin', {'text': DIR, 'gid': 7})])
def test_a_changed_link_or_folder_is_refused(diff, path, value):
    assert diff({path: value}) == [f'/{path} differs from the base']


@pytest.mark.parametrize('path', ['opt/venv/lib/x.py', 'opt/agent-environment/x', 'opt/jail-git-workflow/y', 'opt/t3/y',
                                  'opt/jail-statusline/y', 'usr/local/lib/jail-cli/y', 'usr/local/lib/python3.12/y.py',
                                  'usr/local/lib/python3.13/y.py', 'usr/local/lib/libpython3.13.so', 'etc/codex/y',
                                  'etc/claude-code/managed-settings.json', 'etc/ssh/sshd_config.d/y'])
def test_nothing_may_be_added_to_jails_folders(diff, path):
    assert diff({path: 'new'}) == [f'/{path} was added; nothing may be added there']


def test_a_preload_list_is_refused_and_one_the_base_has_must_stay(diff):
    assert diff({'etc/ld.so.preload': '/x.so'}) == ['/etc/ld.so.preload was added']
    base = {**BASE, 'etc/ld.so.preload': '/y.so'}
    assert diff(base=base) == [] and diff({'etc/ld.so.preload': '/x.so'}, base) and diff({'etc/ld.so.preload': None}, base)


def test_a_file_the_base_does_not_have_may_be_added_where_jail_runs_none(diff):
    base = {k: v for k, v in BASE.items() if k != 'etc/gitconfig'}
    assert diff({'etc/gitconfig': 'x'}, base) == []


@pytest.mark.parametrize('name, where', [('pip', '/opt/venv/bin'), ('curl', '/usr/bin'), ('curl/x', '/usr/bin'),
                                         ('node/x', '/usr/local/bin')])
def test_an_added_program_may_not_hide_one_the_base_has(diff, name, where):
    assert diff({f'usr/local/bin/{name}': 'mine'}) == [
        f'/usr/local/bin/{name} was added, but the base has {name.split("/")[0]} in {where}']


def test_bytecode_a_build_leaves_is_ignored_unless_it_changes_what_is_there(diff):
    lib = 'usr/local/lib/python3.12/'
    assert diff({lib + '__pycache__/new.cpython-312.pyc': 'b', lib + 'json/__pycache__': DIR,
                 lib + 'json/__pycache__/x.pyc': 'b', 'opt/venv/lib/__pycache__/x.pyc': 'b'}) == []
    for path, value in ((lib + '__pycache__/os.pyc', 'other'), (lib + '__pycache__/os.pyc', None)):
        assert diff({path: value})
    for path, value in ((lib + 'x.pyc', 'b'), (lib + '__pycache__/x.py', 'b'), (lib + 'json/__pycache__', 'a file'),
                        (lib + '__pycache__/x.pyc', (SYM, '/x')), ('opt/agent-environment/__pycache__/x.pyc', 'b'),
                        (lib + '__pycache__/d.pyc', DIR)):
        assert diff({path: value}) == [f'/{path} was added; nothing may be added there']


def test_a_package_may_add_a_system_user(diff):
    assert diff({'etc/passwd': PASSWD + 'redis:x:100:101::/:/bin/false\n', 'etc/group': 'redis:x:101:\n' + GROUP}) == []


@pytest.mark.parametrize('path, text, problem', [
    ('etc/passwd', PASSWD.replace('www:x:33', 'www:x:34'), 'row for www was changed'),
    ('etc/passwd', PASSWD.replace('/home/agent', '/x'), 'row for agent was changed'),
    ('etc/group', GROUP.replace('www:x:33:', 'www:x:33:agent'), 'row for www was changed'),
    ('etc/group', '', 'row for root was changed or removed'),
    ('etc/passwd', PASSWD + 'evil:x:0:0::/:/bin/sh\n', 'evil reuses the ID of root or agent'),
    ('etc/passwd', PASSWD + 'evil:x:00:0::/:/bin/sh\n', 'evil reuses the ID of root or agent'),
    ('etc/passwd', PASSWD + 'evil:x:1001:5::/:/bin/sh\n', 'evil reuses the ID of root or agent'),
    ('etc/group', GROUP + 'evil:x:1001:\n', 'evil reuses the ID of root or agent'),
    ('etc/passwd', 'www:x:55:33::/:/bin/sh\n' + PASSWD, 'reuses the name www'),
    ('etc/passwd', PASSWD + 'evil\n', 'malformed'),
    ('etc/passwd', PASSWD + 'evil:x:-1:0::/:/bin/sh\n', 'malformed'),
    ('etc/passwd', None, 'is missing'),
    ('etc/passwd', (SYM, '/opt/passwd'), 'type, mode or owner'),
    ('etc/passwd', {'text': PASSWD, 'mode': 0o666}, 'type, mode or owner'),
    ('etc/passwd', {'text': PASSWD, 'uid': 9}, 'type, mode or owner'),
    ('etc/passwd', PASSWD + '#' * (1 << 20), 'not a readable account file'),
])
def test_other_account_changes_are_refused(diff, path, text, problem):
    problems = diff({path: text})
    assert any(problem in p for p in problems), problems


def test_a_hard_link_is_compared_by_what_it_names(diff):
    same = {k: v for k, v in BASE.items() if k != 'usr/bin/git'}
    assert diff({'usr/bin/zgit': 'git'}) == []
    import imagediff
    before = imagediff.table(tar(BASE))
    for text, problems in (('git', []), ('other', ['/usr/bin/git differs from the base'])):  # the named file comes first
        moved = imagediff.table(tar({'usr/bin/agit': text, **same, 'usr/bin/git': (HARD, 'usr/bin/agit')}))
        assert imagediff.compare(before, moved) == problems


@pytest.mark.parametrize('target', ['opt/mine/git', 'absent'])
def test_a_hard_link_to_a_file_that_is_not_compared_is_refused(diff, target):
    assert diff({'opt/mine/git': 'git', 'usr/bin/git': (HARD, target)}) == [
        f'/usr/bin/git is a hard link to a file Jail does not compare ({target})']


def test_paths_are_read_however_the_stream_spells_them(diff):
    assert diff({f'./{"opt/venv/../venv/x"}': 'new'}) == ['/opt/venv/x was added; nothing may be added there']


def test_only_compared_paths_are_kept_and_a_base_without_them_is_refused(diff, monkeypatch):
    import imagediff
    table = imagediff.table(tar({**BASE, 'home/agent/x': 'x', 'usr/lib/openssh/y': 'y'}))
    assert not [p for p in table if p.startswith(('/home', '/usr/lib/libc', '/usr/lib/openssh/y', '/opt/mine'))]
    with pytest.raises(ValueError, match='export of the base is incomplete'):
        imagediff.compare({}, table)
    for path in ('/etc/group', '/usr/local/bin/node', '/usr/local/lib/jail-cli', '/usr/sbin/sshd'):
        short = {p: e for p, e in table.items() if p != path}
        with pytest.raises(ValueError, match=f'incomplete: it has no {path}$'):
            imagediff.compare(short, short)


@pytest.fixture
def exporter(monkeypatch, tmp_path):
    """imagediff.export with a program in place of podman export, and the engine calls it makes."""
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    import imagediff
    calls = []

    class Engine:
        def run(self, *args, **kw):
            calls.append(args)

        def command_prefix(self):
            return [sys.executable, '-c', self.program]

        def remove_container(self, name, force=False):
            calls.append(('rm', name))
    engine = Engine()
    monkeypatch.setattr(imagediff.engine_mod, 'default_engine', lambda runner: engine)
    data = tmp_path / 'image.tar'
    data.write_bytes(tar(BASE).getvalue())

    def run(program):
        engine.program = f'import sys, time; data = open({str(data)!r}, "rb").read(); out = sys.stdout.buffer\n' + program
        return imagediff.export(MINE)
    return run, calls


def test_an_image_is_read_from_a_container_that_never_starts(exporter):
    run, calls = exporter
    assert run('assert sys.argv[1] == "export"; out.write(data)')['/usr/sbin/sshd'].kind == 'file'
    (create, *words), (removed, name) = calls
    assert create == 'create' and words[-1] == MINE and words[words.index('--name') + 1] == name and removed == 'rm'
    assert '--pull=never' in words and '--network=none' in words


@pytest.mark.parametrize('program, message', [
    ('out.write(data[:5000])', 'could not read the files of'),
    ('out.write(data); out.flush(); sys.exit("storage failed")', 'storage failed'),
    ('out.write(b"not a tar" * 2000)', 'could not read the files of'),
    ('out.write(data + b"x" * 100000)', 'data after its end'),
    ('end = data.rstrip(b"\\0"); out.write(end + b"\\0" * (-len(end) % 512) + b"x" * 1024)', 'data after its end'),
    ('out.write(data); out.flush(); sys.stderr.buffer.write(b"\\xff odd"); sys.exit(1)', 'odd'),
])
def test_an_export_that_fails_is_an_error_and_is_removed(exporter, program, message):
    run, calls = exporter
    with pytest.raises(ValueError, match=message):
        run(program)
    assert calls[-1][0] == 'rm'


def test_an_export_that_hangs_is_stopped(exporter, monkeypatch):
    import imagediff
    monkeypatch.setattr(imagediff, 'TIMEOUT', 0.5)
    run, calls = exporter
    with pytest.raises(ValueError, match='could not read the files of'):
        run('out.write(data); out.flush(); time.sleep(60)')
    assert calls[-1][0] == 'rm'

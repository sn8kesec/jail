"""jail worktree: a project's Git worktrees outside its folder, mounted where they are. Real Git makes the repositories;
the real ensure, start_locked and stop run against a fake engine that also answers the probe of a folder."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_lifecycle_races import World, done, jail  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
GIT_ENV = {
    'PATH': os.environ['PATH'], 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1',
    'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@example.com',
    'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@example.com',
}


def git(folder, *args, env=None, check=True):
    return subprocess.run(['git', '-C', str(folder), *args], check=check, capture_output=True, text=True,
                          env={**GIT_ENV, 'HOME': str(folder), **(env or {})}).stdout


def repository(path):
    path.mkdir(parents=True)
    git(path, 'init', '-q', '-b', 'main')
    git(path, 'config', 'maintenance.auto', 'false')  # a background run would change the folder under a test
    git(path, 'commit', '-q', '--allow-empty', '-m', 'one')
    return path


def worktree(project, path, *options):
    git(project, *options, 'worktree', 'add', '-q', '-b', path.name, str(path))
    return path


def admin(project, tree):
    return project / '.git/worktrees' / tree.name


class Trees(World):
    def __init__(self, jail, monkeypatch, project):  # noqa: F811
        super().__init__(jail, monkeypatch, project)
        # Linux keeps test folders in /tmp, where the container has a tmpfs; nothing is mounted for real here.
        kept = tuple(r for r in jail.launcher.RESERVED if r not in ('/tmp', '/var'))
        monkeypatch.setattr(jail.launcher, 'RESERVED', (*kept, str(project.parent / 'reserved')))
        self.trees = self.env.worktrees
        self.calls, self.unshared, self.gated, self.mounts, self.busy, self.other = [], set(), [], [], 0, set()
        self.probed = []
        self.base = self.state / self.tag
        monkeypatch.setattr(self.env, 'active_sessions', lambda name: self.busy)
        monkeypatch.setattr(self.env, 'launch_gate', self.gate)
        monkeypatch.setattr(self.trees, 'plain', jail.paths.plain)

    def gate(self, sources, engine, replacing=None):
        self.gated.append(list(sources))
        return self.env.launch_lock()

    def docker(self, *args, check=True, **kw):
        args = tuple(map(str, args))
        self.calls.append(args)
        if '--entrypoint=/usr/bin/head' in args:
            source = next(a for a in args if a.startswith('type=bind,src=')).split('src=')[1].split(',')[0]
            if source in self.unshared:
                return subprocess.CompletedProcess(args, 125, '', 'statfs: no such file or directory')
            name = Path(args[-1]).name  # a copy of the folder has every file but the new one
            text = (Path(source) / name).read_text() if source not in self.other else ''
            self.probed.append((name, text))
            return done(text)
        if args[0] == 'run' and '--name' in args and args[args.index('--name') + 1] == self.name:
            self.mounts = [a for a in args if a.startswith('type=bind,')]
        return super().docker(*args, check=check, **kw)

    def start(self, **kw):
        return self.env.ensure(self.project, self.state, **kw)

    def run(self, action, *path, **options):
        args = {'worktree_action': action, 'project': str(self.project), 'yes': True, 'no_locks': False,
                'path': str(path[0]) if path else None}
        return self.trees.command(SimpleNamespace(**{**args, **options}))

    def add(self, path, **options):
        return self.run('add', path, **options)

    def recorded(self):
        return [w['path'] for w in self.trees.read(self.base)['worktrees']]

    def mounted(self, path):
        return f'type=bind,src={path},dst={path}' in self.mounts

    def starts(self):
        return sum(a[:2] == ('run', '-d') and self.name in a for a in self.calls)


@pytest.fixture
def world(jail, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.delenv('GIT_CONFIG_PARAMETERS', raising=False)
    return Trees(jail, monkeypatch, repository(Path(os.path.realpath(tmp_path)) / 'project'))


@pytest.fixture
def tree(world):
    return worktree(world.project, world.project.parent / 'feature')


@pytest.fixture
def sibling(world):
    return worktree(world.project, world.project.parent / 'sibling')


# ---- what is mounted --------------------------------------------------------------------------------

def test_an_approved_worktree_is_mounted_writable_at_its_own_path(world, tree):
    assert world.add(tree) == 0
    world.start()
    assert world.mounted(tree)
    assert ('Worktree', tree, True) in world.gated[-1]
    assert f'type=bind,src={world.project},dst={world.project}' in world.mounts


def test_nothing_git_proposes_is_mounted_or_recorded_without_add(world, tree, capsys):
    world.start()
    assert world.run('list') == 0
    assert f'{tree}  not approved, branch feature' in capsys.readouterr().out
    assert not world.mounted(tree) and world.recorded() == []
    assert not (world.base / 'worktrees.json').exists()


def test_the_record_is_outside_everything_the_container_mounts(world, tree):
    world.add(tree)
    world.start()
    record = world.base / 'worktrees.json'
    sources = [m.split('src=')[1].split(',')[0] for m in world.mounts]
    assert record.is_file() and not [s for s in sources if record.is_relative_to(s)]
    assert record.stat().st_mode & 0o777 == 0o600


def test_relative_links_are_resolved_from_the_folder_of_each_file(world):
    tree = world.project.parent / 'relative'
    worktree(world.project, tree)
    (tree / '.git').write_text('gitdir: ../project/.git/worktrees/relative\n')
    (admin(world.project, tree) / 'gitdir').write_text('../../../../relative/.git\n')
    assert git(tree, 'status', '--short') == ''  # Git reads them the same way
    world.add(tree)
    world.start()
    assert world.mounted(tree)


def test_a_worktree_in_the_project_is_mounted_already(world):
    inside = worktree(world.project, world.project / '.claude/worktrees/x')
    with pytest.raises(ValueError, match='in the project folder, which is mounted already'):
        world.add(inside)


def test_adding_and_removing_replaces_the_container(world, tree):
    world.start()
    world.add(tree)
    world.start()
    assert world.starts() == 2 and world.mounted(tree)
    world.start()
    assert world.starts() == 2  # nothing changed
    world.run('remove', tree)
    world.start()
    assert world.starts() == 3 and not world.mounted(tree)


def test_a_folder_added_again_after_it_was_replaced_replaces_the_container(world, tree):
    world.add(tree)
    world.start()
    copy_over(tree)
    world.start()
    world.add(tree)
    world.start()
    assert world.starts() == 3 and world.mounted(tree)


def test_a_change_is_refused_while_something_runs_and_restart_overrides(world, tree):
    world.start()
    world.add(tree)
    world.busy = 2
    with pytest.raises(ValueError, match=r'has to be replaced \(other worktrees\), but 2 processes'):
        world.start()
    assert world.starts() == 1
    world.start(restart=True)
    assert world.starts() == 2 and world.mounted(tree)
    world.run('remove', tree)
    with pytest.raises(ValueError, match='other worktrees'):  # taking one away is the operator's change too
        world.start()


def test_temp_runs_do_not_get_the_worktrees(world, tree):
    world.add(tree)
    doc = world.jail.launcher.plan('claude', world.project)
    assert str(tree) not in json.dumps(doc) + json.dumps(world.jail.launcher.run_args(
        {**doc, 'services': {'agent': {**doc['services']['agent'], 'networks': None}}}, 'x'))


# ---- approval ----------------------------------------------------------------------------------------

def ask(world, monkeypatch, answer):
    monkeypatch.setattr(sys, 'stdin', SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(world.jail.cli, 'drop_typed', lambda: None)
    monkeypatch.setattr('builtins.input', lambda *a: answer)


def test_a_mount_needs_a_yes(world, tree, monkeypatch, capsys):
    ask(world, monkeypatch, '')
    assert world.add(tree, yes=False) == 1
    assert world.recorded() == []
    said = capsys.readouterr().err
    assert all(words in said for words in (str(tree), 'feature', 'any profile', 'Host Git', 'uncommitted'))
    ask(world, monkeypatch, 'y')
    assert world.add(tree, yes=False) == 0
    assert world.recorded() == [str(tree)]


def test_without_a_terminal_only_yes_approves(world, tree, monkeypatch):
    monkeypatch.setattr(sys, 'stdin', SimpleNamespace(isatty=lambda: False))
    with pytest.raises(ValueError, match='--yes'):
        world.add(tree, yes=False)
    assert world.recorded() == []


def test_the_question_escapes_the_folder_wherever_it_names_it(world, capsys):
    item = {'path': str(world.project.parent / 'a\x1b[2Kb')}
    world.trees.approve(world.project, item, 'main', [], SimpleNamespace(yes=True, no_locks=False))
    assert '\x1b' not in capsys.readouterr().err


def test_yes_without_a_named_worktree_is_refused(monkeypatch, jail, fake_engine):  # noqa: F811
    monkeypatch.setattr(sys, 'argv', ['jail', 'worktree', 'add', '--yes'])
    with pytest.raises(SystemExit) as stop:
        jail.launcher.main()
    assert stop.value.code == 2


def test_the_command_reaches_the_record(world, tree, monkeypatch):
    monkeypatch.chdir(world.project)
    monkeypatch.setattr(sys, 'argv', ['jail', 'worktree', 'add', '../feature', '--yes'])
    assert world.jail.launcher.main() == 0
    assert world.recorded() == [str(tree)]


def test_names_from_git_cannot_rewrite_the_terminal(world, tree, sibling, capsys):
    evil = '\x1b[2K‮'
    (admin(world.project, tree) / 'HEAD').write_text(f'ref: refs/heads/{evil}\n')
    (admin(world.project, sibling) / 'gitdir').write_text(f'/x/{evil}/.git\n')
    world.add(tree)
    world.run('list')
    said = ''.join(capsys.readouterr())
    assert '\x1b' not in said and '‮' not in said and '\\x1b[2K' in said


def test_the_question_holds_no_lock_and_what_changed_meanwhile_is_checked(world, tree, monkeypatch):
    ask(world, monkeypatch, 'y')
    record = {'path': str(tree / 'x'), 'device': 1, 'inode': 1, 'time': 1}

    def answer(*a):
        assert not world.env._HELD
        world.trees.save(world.base, {'schema': 1, 'locks': True, 'worktrees': [record], 'former': []})
        return 'y'
    monkeypatch.setattr('builtins.input', answer)
    with pytest.raises(ValueError, match='another mounted worktree'):
        world.add(tree, yes=False)
    assert world.recorded() == [record['path']]


def test_a_folder_replaced_while_the_question_was_up_is_refused(world, tree, monkeypatch):
    ask(world, monkeypatch, 'y')
    monkeypatch.setattr('builtins.input', lambda *a: copy_over(tree) or 'y')
    with pytest.raises(ValueError, match='another folder is there now'):
        world.add(tree, yes=False)
    assert world.recorded() == []


# ---- what is refused ---------------------------------------------------------------------------------

def test_a_separate_git_folder_is_refused(world):
    project = world.project.parent / 'separate'
    project.mkdir()
    git(project, 'init', '-q', '--separate-git-dir', str(world.project.parent / 'gitdir'))
    world.project = project
    with pytest.raises(ValueError, match='has its Git folder elsewhere'):
        world.add(world.project.parent / 'project')


def test_a_bare_repository_is_refused(world):
    bare = world.project.parent / 'bare'
    git(world.project, 'clone', '-q', '--bare', str(world.project), str(bare))
    world.project = bare
    with pytest.raises(ValueError, match='a bare repository'):
        world.add(world.project)


@pytest.mark.parametrize('link', ['.git', '.git/worktrees'])
def test_a_symlinked_git_folder_is_refused(world, tree, link):
    real = world.project.parent / 'moved'
    (world.project / link).rename(real)
    (world.project / link).symlink_to(real)
    with pytest.raises(ValueError, match='elsewhere|real directory'):
        world.add(tree)


def test_another_repositorys_worktree_is_refused(world):
    other = repository(world.project.parent / 'other')
    tree = worktree(other, world.project.parent / 'theirs')
    with pytest.raises(ValueError, match='belongs to .*/other/.git/worktrees/theirs'):
        world.add(tree)


def test_a_submodules_folder_is_refused(world, tree):
    (tree / '.git').write_text(f'gitdir: {world.project}/.git/modules/sub\n')
    with pytest.raises(ValueError, match='not those of another repository.* or a submodule'):
        world.add(tree)


def test_an_ordinary_folder_is_refused(world):
    plain = world.project.parent / 'plain'
    plain.mkdir()
    for make in (lambda: None, lambda: (plain / '.git').write_text('hello'), lambda: replace_with_folder(plain / '.git')):
        make()
        with pytest.raises(ValueError, match='not a linked Git worktree'):
            world.add(plain)


def replace_with_folder(path):
    path.unlink()
    path.mkdir()


def copy_over(tree):
    """Another folder with the same contents at the path, so only its identity tells."""
    old = tree.with_name(tree.name + '-old')
    shutil.rmtree(old, ignore_errors=True)
    tree.rename(old)
    shutil.copytree(old, tree)


def test_a_forged_gitdir_that_points_elsewhere_is_refused(world, tree, sibling):
    (admin(world.project, tree) / 'gitdir').write_text(f'{sibling}/.git\n')
    with pytest.raises(ValueError, match='git worktree repair'):
        world.add(tree)


@pytest.mark.parametrize('file', ['gitdir', 'commondir'])
def test_a_link_that_goes_up_after_a_name_is_refused(world, tree, file):
    target = admin(world.project, tree) / file
    plain = {'gitdir': tree / '.git', 'commondir': world.project / '.git'}[file]
    target.write_text(f'{plain.parent}/link/../{plain.name}\n')
    with pytest.raises(ValueError, match='after a name'):
        world.add(tree)


def test_a_folder_that_claims_a_worktrees_record_is_refused(world, tree):
    """The folder's own .git file is not enough: Git's record must name it back."""
    victim = world.project.parent / 'victim'
    victim.mkdir()
    (victim / '.git').write_text((tree / '.git').read_text())
    with pytest.raises(ValueError, match='git worktree repair'):
        world.add(victim)


def test_a_record_of_another_git_folder_is_refused(world, tree):
    (admin(world.project, tree) / 'commondir').write_text('/elsewhere/.git\n')
    with pytest.raises(ValueError, match='another Git folder'):
        world.add(tree)


def test_a_symlinked_record_is_refused(world, tree):
    record = admin(world.project, tree)
    moved = world.project / 'moved'
    record.rename(moved)
    record.symlink_to(moved)
    with pytest.raises(ValueError, match='real directory'):
        world.add(tree)


@pytest.mark.parametrize('name', ['gitdir', 'commondir'])
def test_special_and_huge_link_files_are_refused_without_blocking(world, tree, name):
    path = admin(world.project, tree) / name
    path.unlink()
    os.mkfifo(path)
    with pytest.raises(ValueError, match='regular file'):
        world.add(tree)
    path.unlink()
    path.write_text('x' * 5000)
    with pytest.raises(ValueError, match='too large'):
        world.add(tree)


def test_a_symlink_to_a_worktree_is_refused(world, tree):
    link = world.project.parent / 'link'
    link.symlink_to(tree)
    with pytest.raises(ValueError, match='not a symlink'):
        world.add(link)


def test_a_path_that_a_printed_command_could_not_name_is_refused(world):
    odd = worktree(world.project, world.project.parent / 'plain')
    named = odd.with_name('a\x1bb')
    odd.rename(named)
    with pytest.raises(ValueError, match='cannot show') as refused:
        world.add(named)
    assert '\x1b' not in str(refused.value) and world.recorded() == []


def test_a_credential_in_the_worktree_is_refused_at_add_and_at_launch(world, tree):
    (tree / '.ssh').mkdir()
    with pytest.raises(ValueError, match='worktree .* host credential'):
        world.add(tree)
    assert world.recorded() == []
    (tree / '.ssh').rmdir()
    world.add(tree)
    (tree / '.ssh').mkdir()
    with pytest.raises(ValueError, match='Worktree .* host credential .* jail worktree remove'):
        world.start()
    assert world.starts() == 0


def test_reserved_targets_are_refused(world):
    assert '/tmp' in world.jail.paths.RESERVED  # a Linux /tmp worktree: the container has a tmpfs there
    tree = worktree(world.project, world.project.parent / 'reserved/x')
    with pytest.raises(ValueError, match='a path the container uses itself'):
        world.add(tree)


def test_a_project_the_container_opens_elsewhere_is_refused(world, tree, monkeypatch):
    monkeypatch.setattr(world.jail.launcher, 'RESERVED', (str(world.project),))
    with pytest.raises(ValueError, match='opens at /workspace'):
        world.add(tree)


def test_a_folder_around_the_project_or_another_mount_is_refused(world, tree):
    outer = world.project.parent / 'outer'
    project = repository(outer / 'project')
    worktree(project, outer.parent / 'w')
    (outer / '.git').write_text((outer.parent / 'w/.git').read_text())
    (admin(project, outer.parent / 'w') / 'gitdir').write_text(f'{outer}/.git\n')
    world.project = project
    with pytest.raises(ValueError, match='contains the project'):
        world.add(outer)
    world.project = outer.parent / 'project'
    world.add(tree)
    nested = worktree(world.project, tree / 'nested')
    with pytest.raises(ValueError, match='another mounted worktree'):
        world.add(nested)


def test_a_provider_file_in_a_worktree_is_refused(world, tree):
    secret = tree / 'provider.json'
    secret.write_text('{}')
    path = Path.home() / '.config/jail/config.toml'
    path.parent.mkdir(parents=True)
    path.write_text(f'version = 1\n[profiles.work]\nprovider_env = "{secret}"\n[projects."{world.project}"]\nprofile = "work"\n')
    with pytest.raises(ValueError, match='which the profile mounts'):
        world.add(tree)
    path.unlink()
    world.add(tree)  # the profile gets the file later
    path.write_text(f'version = 1\n[profiles.work]\nprovider_env = "{secret}"\n')
    with pytest.raises(ValueError, match='which the profile mounts'):
        world.start(profile='work')


def test_a_managed_settings_file_in_a_worktree_is_refused(world, tree):
    policy = tree / 'managed-settings.json'
    policy.write_text('{}')
    path = Path.home() / '.config/jail/config.toml'
    path.parent.mkdir(parents=True)
    path.write_text(f'version = 1\n[profiles.work]\nmanaged_settings = "{policy}"\n[projects."{world.project}"]\nprofile = "work"\n')
    with pytest.raises(ValueError, match='which the profile mounts'):
        world.add(tree)
    path.unlink()
    world.add(tree)  # the profile gets the file later
    path.write_text(f'version = 1\n[profiles.work]\nmanaged_settings = "{policy}"\n')
    with pytest.raises(ValueError, match='which the profile mounts'):
        world.start(profile='work')


# ---- the engine's view -------------------------------------------------------------------------------

def test_a_folder_the_engine_cannot_see_is_refused_before_anything_stops(world, tree):
    world.unshared = {str(tree)}
    with pytest.raises(ValueError, match='the engine cannot see'):
        world.add(tree)
    assert world.recorded() == []
    world.unshared = set()
    world.start()
    world.add(tree)
    world.unshared = {str(tree)}
    before = set(world.containers)
    with pytest.raises(ValueError, match=f'To start without it: jail worktree remove {tree} --project {world.project}'):
        world.start()
    assert world.containers == before and before


def test_another_folder_at_the_path_in_the_engine_is_refused(world, tree):
    world.other = {str(tree)}
    with pytest.raises(ValueError, match='or sees another folder there'):
        world.add(tree)


def test_the_probe_is_read_only_and_has_no_network(world, tree):
    world.add(tree)
    probe = next(a for a in world.calls if '--entrypoint=/usr/bin/head' in a)
    assert {'--network=none', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--rm'} <= set(probe)
    assert f'type=bind,src={tree},dst=/inputs/worktree,ro' in probe
    (name, text), = world.probed
    assert name.startswith('.jail-probe-') and len(text) == 32 and text not in name
    assert not list(tree.glob('.jail-probe-*'))


def test_the_probe_leaves_nothing_when_the_engine_fails_and_needs_the_image(world, tree, monkeypatch):
    world.unshared = {str(tree)}
    with pytest.raises(ValueError):
        world.add(tree)
    assert not list(tree.glob('.jail-probe-*'))
    with monkeypatch.context() as m:
        m.setattr(world.trees.uuid, 'uuid4', lambda: SimpleNamespace(hex='x' * 300))  # too long a name
        with pytest.raises(ValueError, match='cannot check that the engine sees') as first:
            world.add(tree)
        assert 'jail worktree remove' not in str(first.value)  # it isn't approved yet
        with pytest.raises(ValueError, match=f'cannot check .*jail worktree remove {tree} --project {world.project}'):
            world.trees.check_shared(world.env.backend(), 'img', world.project, [{'path': str(tree)}])
    with monkeypatch.context() as m:
        def away(*a, **k):
            raise FileNotFoundError('podman')
        m.setattr(world.env.backend().__class__, 'run', away)
        m.setattr(world.env.backend().__class__, 'image_exists', lambda self, image: True)
        with pytest.raises(ValueError, match='the engine did not answer') as off:
            world.trees.check_shared(world.env.backend(), 'img', world.project, [{'path': str(tree)}])
        assert 'remove' not in str(off.value)
    backend = SimpleNamespace(image_exists=lambda image: False)
    with pytest.raises(ValueError, match='run: jail setup'):
        world.trees.check_shared(backend, 'x', world.project, [{'path': str(tree)}])
    world.trees.check_shared(backend, 'x', world.project, [])


def test_an_engine_that_is_off_leaves_the_probe_to_the_start(world, tree, monkeypatch, capsys):
    def off():
        raise subprocess.CalledProcessError(125, 'podman')
    monkeypatch.setattr(world.env, 'engine', off)
    world.unshared = {str(tree)}
    assert world.add(tree) == 0 and 'the next start checks' in capsys.readouterr().err
    monkeypatch.setattr(world.env, 'engine', lambda: None)
    with pytest.raises(ValueError, match='the engine cannot see'):
        world.start()


# ---- worktrees that went away ------------------------------------------------------------------------

@pytest.mark.parametrize('change, why', [
    (shutil.rmtree, 'the folder is gone'),
    (copy_over, 'another folder is there now'),
    (lambda t: (t / '.git').unlink(), 'not a linked Git worktree'),
    (lambda t: (shutil.rmtree(t), t.write_text('')), 'another folder is there now'),
])
def test_a_worktree_that_went_away_is_skipped_with_a_warning(world, tree, sibling, change, why, capsys):
    world.add(tree)
    world.add(sibling)
    change(tree)
    world.start()
    said = capsys.readouterr().err
    assert f'worktree {tree} is not mounted: ' in said and why in said and 'jail worktree add' in said
    assert not world.mounted(tree) and world.mounted(sibling)
    assert str(tree) in world.recorded()


def test_a_worktree_that_moved_behind_a_link_is_skipped(world):
    parent = world.project.parent / 'parent'
    parent.mkdir()
    tree = worktree(world.project, parent / 'feature')
    world.add(tree)
    parent.rename(parent.with_name('real'))
    parent.symlink_to(parent.with_name('real'))
    world.start()
    assert not world.mounted(tree)


def test_one_that_went_away_never_refuses_a_session_of_a_busy_container(world, tree):
    world.add(tree)
    world.start()
    shutil.rmtree(tree)
    world.busy = 1
    world.start()
    assert world.starts() == 1
    world.busy = 0
    world.start()
    assert world.starts() == 2 and not world.mounted(tree)


def test_a_folder_swapped_between_the_check_and_the_mount_stops_the_start(world, tree, monkeypatch):
    world.add(tree)
    real = world.env.prepare_accounts
    monkeypatch.setattr(world.env, 'prepare_accounts', lambda *a: (copy_over(tree), real(*a)))
    with pytest.raises(ValueError, match='Worktree .* was replaced after Jail checked it'):
        world.start()
    assert not world.mounts


def test_a_damaged_record_is_an_error_and_a_symlinked_one_is_refused(world, tree):
    world.add(tree)
    record = world.base / 'worktrees.json'
    text = record.read_text()
    for bad in ('{', '[]', text.replace('"schema": 1', '"schema": 2'), text.replace(str(tree), 'feature')):
        record.write_text(bad)
        with pytest.raises(ValueError, match='worktrees.json'):
            world.start()
    assert 'worktrees.json' in world.env.status(world.project, world.state)['worktrees']['problem']
    moved = world.base / 'moved'
    record.rename(moved)
    record.symlink_to(moved)
    with pytest.raises(ValueError, match='must not contain symlinks'):
        world.start()


# ---- the launch gate and host programs ---------------------------------------------------------------

def test_the_launch_gate_protects_worktrees_from_another_container(world, tree, monkeypatch):
    """This container could move what another one mounts from under it."""
    paths = world.jail.paths
    monkeypatch.setattr(world.env, 'launch_gate', paths.launch_gate)
    running = [{'Name': 'other', 'Mounts': [{'Type': 'bind', 'RW': True, 'Source': str(tree / 'deep')}]}]
    monkeypatch.setattr(paths, 'running_containers', lambda *a, **k: running)
    world.add(tree)
    (tree / 'deep').mkdir()
    with pytest.raises(ValueError, match=r'Worktree .* contains .* which the running container other mounts writable'):
        world.start()
    assert not world.mounts


def test_the_launch_gate_refuses_a_worktree_inside_another_containers_mount(world, monkeypatch):
    paths = world.jail.paths
    outer = world.project.parent / 'outer'
    outer.mkdir()
    tree = worktree(world.project, outer / 'feature')
    monkeypatch.setattr(world.env, 'launch_gate', paths.launch_gate)
    monkeypatch.setattr(paths, 'running_containers', lambda *a, **k: [
        {'Name': 'other', 'Mounts': [{'Type': 'bind', 'RW': True, 'Source': str(outer)}]}])
    world.add(tree)
    with pytest.raises(ValueError, match=r'Worktree .* is inside .* which the running container other can write'):
        world.start()


def test_host_programs_never_come_from_a_worktree_even_after_it_was_removed(world, tree, host_tools):
    folders = {str(p) for p in host_tools.agent_folders().values()}
    assert str(tree) not in folders
    world.add(tree)
    assert str(tree) in {str(p) for p in host_tools.agent_folders().values()}
    world.run('remove', tree)
    assert str(tree) in {str(p) for p in host_tools.agent_folders().values()}
    world.add(tree)
    world.start()
    (world.base / 'worktrees.json').write_text('broken')
    assert str(tree) in {str(p) for p in host_tools.agent_folders().values()}


# ---- pruning -----------------------------------------------------------------------------------------

def session_git(world):
    """Git as a session has it: the variables Jail gives every one."""
    return {'GIT_CONFIG_PARAMETERS': world.env.SESSION_ENV['GIT_CONFIG_PARAMETERS']}


def hide(tree):
    """As in the container, where an unmounted worktree's folder is not there."""
    tree.rename(tree.with_name(tree.name + '-hidden'))


def age(record):
    for path in (*record.iterdir(), record):
        os.utime(path, (1, 1))


@pytest.mark.parametrize('command', [('gc', '-q'), ('maintenance', 'run', '--quiet', '--task=gc')])
def test_git_gc_keeps_an_unmounted_worktrees_record(world, tree, sibling, command):
    git(world.project, 'config', 'gc.worktreePruneExpire', 'now')  # the repository's own setting, agent-writable
    for path in (tree, sibling):
        hide(path)
        age(admin(world.project, path))
    git(world.project, *command, env=session_git(world))
    assert admin(world.project, tree).is_dir() and admin(world.project, sibling).is_dir()
    git(world.project, *command)  # the control: without it, both go
    assert not admin(world.project, tree).exists() and not admin(world.project, sibling).exists()


def test_every_session_gets_the_setting_over_ssh_too(world):
    import shlex
    conf = (ROOT / 'containers/codex-sshd.conf').read_text().splitlines()
    setenv = next(line for line in conf if line.startswith('SetEnv '))
    words = dict(w.split('=', 1) for w in shlex.split(setenv, posix=False)[1:] if w.startswith('"'))
    assert words == {'"GIT_CONFIG_PARAMETERS': world.env.SESSION_ENV['GIT_CONFIG_PARAMETERS'] + '"'}
    world.start()
    run = next(a for a in world.calls if a[:2] == ('run', '-d') and world.name in a)
    assert 'GIT_CONFIG_PARAMETERS=' + world.env.SESSION_ENV['GIT_CONFIG_PARAMETERS'] in run


def test_an_explicit_prune_keeps_what_jail_locked(world, tree, sibling):
    world.add(tree)
    hide(sibling)
    git(world.project, 'worktree', 'prune', env=session_git(world))
    assert admin(world.project, sibling).is_dir()
    assert (admin(world.project, sibling) / 'locked').read_text() == world.trees.LOCK


@pytest.mark.parametrize('running', [True, False])
def test_a_worktree_added_while_a_container_runs_without_it_survives_a_prune(world, tree, sibling, running):
    if running:
        world.start()
    world.add(tree)
    world.add(sibling)  # locked before, and not in the running container yet
    hide(sibling)
    git(world.project, 'worktree', 'prune', env=session_git(world))
    assert admin(world.project, sibling).is_dir()


def test_a_mounted_worktree_that_is_skipped_later_survives_a_prune(world, tree):
    world.add(tree)
    world.start()
    record = json.loads((world.base / 'worktrees.json').read_text())
    record['worktrees'][0]['device'] += 1  # as after a restart
    (world.base / 'worktrees.json').write_text(json.dumps(record))
    world.env.stop(world.project, world.state)
    world.start()
    assert not world.mounted(tree)
    hide(tree)
    git(world.project, 'worktree', 'prune', env=session_git(world))
    assert admin(world.project, tree).is_dir()


def test_locks_stay_after_the_last_removal_while_the_container_runs(world, tree, sibling, capsys):
    world.add(tree)
    world.start()
    world.run('remove', tree)
    assert f'jail worktree unlock --project {world.project}' in capsys.readouterr().err
    assert all((admin(world.project, t) / 'locked').exists() for t in (tree, sibling))
    world.env.stop(world.project, world.state)
    world.run('unlock')
    assert not any((admin(world.project, t) / 'locked').exists() for t in (tree, sibling))


def engine_stops_answering(world, monkeypatch, gone=False):
    from engine import PodmanEngine
    broken = subprocess.CompletedProcess((), 125, '', 'cannot connect')

    def runner(*a, **k):
        if gone:
            raise FileNotFoundError('podman')
        return broken
    monkeypatch.setattr(world.env, 'backend', lambda: PodmanEngine(runner=runner))
    monkeypatch.setattr(world.env, 'running_containers', world.jail.paths.running_containers)
    monkeypatch.setattr(PodmanEngine, 'is_local_offline', lambda self: True)  # no answer, whatever the reason


@pytest.mark.parametrize('gone', [True, False])
def test_locks_stay_after_the_last_removal_when_the_engine_does_not_answer(world, tree, monkeypatch, capsys, gone):
    world.add(tree)
    assert f'locked {tree}' in capsys.readouterr().err

    engine_stops_answering(world, monkeypatch, gone)
    world.run('list')
    assert 'Podman did not say' in capsys.readouterr().out
    world.run('remove', tree)
    assert (admin(world.project, tree) / 'locked').exists()
    world.run('list')
    assert f'{tree}  previously approved; Podman did not say' in capsys.readouterr().out


def test_a_lock_the_user_set_meanwhile_is_kept(world, tree, sibling, monkeypatch):
    world.add(tree)
    real = world.trees.recorded_by_git

    def then_locked(project):
        found = real(project)
        (admin(project, sibling) / 'locked').write_text('mine')
        return found
    monkeypatch.setattr(world.trees, 'recorded_by_git', then_locked)
    world.run('unlock')
    assert (admin(world.project, sibling) / 'locked').read_text() == 'mine'
    assert not (admin(world.project, tree) / 'locked').exists()


def test_a_lock_that_could_not_be_written_whole_is_taken_back(world, tree, sibling, monkeypatch):
    monkeypatch.setattr(world.trees, 'LOCK', '\udcff')  # not encodable, so the write fails after the file was made
    with pytest.raises(ValueError):
        world.add(tree)
    assert not any((admin(world.project, t) / 'locked').exists() for t in (tree, sibling))
    assert world.recorded() == []


def test_a_prune_drops_what_was_not_locked(world, tree, sibling, capsys):
    """The control, and what --no-locks says it would lose."""
    world.add(tree)
    capsys.readouterr()
    world.add(tree, no_locks=True)
    said = capsys.readouterr().err
    assert 'may not have it yet' in said and str(sibling) in said.split('would drop their records')[1]
    assert 'also removes existing Jail locks for this repository' in said
    hide(sibling)
    git(world.project, 'worktree', 'prune', env=session_git(world))
    assert not admin(world.project, sibling).exists()


def test_the_lock_is_git_s_own_until_unlock(world, tree, sibling):
    world.add(tree)
    with pytest.raises(subprocess.CalledProcessError) as refused:
        git(world.project, 'worktree', 'remove', str(sibling))
    assert 'jail worktree unlock' in refused.value.stderr
    world.run('unlock')
    assert not (admin(world.project, sibling) / 'locked').exists()
    git(world.project, 'worktree', 'remove', str(sibling))


def test_a_lock_that_is_not_jails_is_kept(world, tree, sibling):
    git(world.project, 'worktree', 'lock', '--reason', 'mine', str(sibling))
    world.add(tree)
    world.run('unlock')
    world.run('remove', tree)
    assert (admin(world.project, sibling) / 'locked').read_text().strip() == 'mine'


def test_a_changed_jail_lock_is_kept(world, tree, sibling):
    world.add(tree)
    lock = admin(world.project, sibling) / 'locked'
    lock.write_text(world.trees.LOCK + 'and mine\n')
    world.run('unlock')
    assert lock.exists()


def test_locks_stay_until_explicit_unlock_even_when_no_container_is_visible(world, tree, sibling):
    third = worktree(world.project, world.project.parent / 'third')
    world.add(tree)
    world.add(sibling)
    world.run('remove', sibling)
    assert all((admin(world.project, t) / 'locked').exists() for t in (tree, sibling, third))
    world.run('remove', tree)
    assert all((admin(world.project, t) / 'locked').exists() for t in (tree, sibling, third))
    world.run('unlock')
    assert not any((admin(world.project, t) / 'locked').exists() for t in (tree, sibling, third))


def test_no_locks_and_unlock_are_remembered(world, tree, sibling):
    third = worktree(world.project, world.project.parent / 'third')
    world.add(tree, no_locks=True)
    world.add(sibling, no_locks=True)
    world.run('remove', sibling)
    assert not (admin(world.project, sibling) / 'locked').exists()
    world.add(sibling)
    world.run('unlock')
    world.run('remove', sibling)
    assert not any((admin(world.project, t) / 'locked').exists() for t in (tree, sibling, third))


def test_a_worktree_in_the_project_is_never_locked(world, tree):
    inside = worktree(world.project, world.project / 'inside')
    world.add(tree)
    assert not (admin(world.project, inside) / 'locked').exists()


def test_a_planted_lock_link_is_not_followed(world, tree, sibling):
    target = world.project.parent / 'host-file'
    (admin(world.project, sibling) / 'locked').symlink_to(target)
    world.add(tree)
    assert not target.exists()
    target.write_text(world.trees.LOCK)
    world.run('unlock')
    assert target.exists() and (admin(world.project, sibling) / 'locked').is_symlink()


def test_a_linked_record_is_never_locked(world, tree, sibling):
    record = admin(world.project, sibling)
    outside = world.project.parent / 'outside-record'
    record.rename(outside)
    record.symlink_to(outside)
    world.add(tree)
    assert not (outside / 'locked').exists()


def test_the_paths_git_records_are_never_looked_up(world, tree, sibling, monkeypatch):
    """An agent writes them: a lookup would tell it what exists on the host, or mount a network path."""
    forged = world.project.parent / 'forged'
    (admin(world.project, sibling) / 'gitdir').write_text(f'{forged}/.git\n')
    seen = []
    for name in ('stat', 'lstat', 'open', 'readlink'):
        real = getattr(os, name)
        monkeypatch.setattr(os, name, lambda path, *a, _real=real, **k: (seen.append(str(path)), _real(path, *a, **k))[1])
    world.run('list')
    world.add(tree)
    world.run('unlock')
    assert seen and not [p for p in seen if 'forged' in p]


# ---- a project that is a linked worktree, and status -----------------------------------------------

def test_a_linked_worktree_as_the_project_is_explained(world, tree):
    env = world.env
    world.project = tree
    with pytest.raises(ValueError, match='is a linked Git worktree'):
        world.add(tree)
    said = env.worktrees.linked_project(tree)
    main = tree.parent / 'project'
    assert f'jail worktree add {tree} --project {main}' in said
    assert 'GitHub binding' in said and 'nothing is moved' in said
    assert env.worktrees.linked_project(main) is None


def test_jail_claude_says_it_before_it_starts(world, tree, monkeypatch, capsys):
    class Stop(Exception):
        pass

    def ensure(*a, **k):
        raise Stop
    monkeypatch.setattr(world.env, 'ensure', ensure)
    with pytest.raises(Stop):
        world.env.run('claude', tree, world.state)
    assert 'is a linked Git worktree' in capsys.readouterr().err
    with pytest.raises(Stop):
        world.env.run('claude', world.project, world.state)
    assert 'linked' not in capsys.readouterr().err


def test_the_explanation_opens_nothing_the_file_names(world, tmp_path, monkeypatch):
    folder = Path(os.path.realpath(tmp_path)) / 'planted'
    folder.mkdir()
    (folder / '.git').write_text('gitdir: /net/\x1b[2Kevil/.git/worktrees/x\n')
    said = world.trees.linked_project(folder)
    assert '\x1b' not in said and '/net/' in said


def test_status_and_list_show_what_is_approved_and_what_is_mounted(world, tree, sibling, capsys, monkeypatch):
    cli = world.jail.cli
    assert world.env.status(world.project, world.state)['worktrees'] == {'worktrees': [], 'problem': None}
    world.add(tree)
    world.add(sibling)
    shutil.rmtree(sibling)
    capsys.readouterr()
    assert cli.status(SimpleNamespace(project=str(world.project), json=False)) == 0
    said = capsys.readouterr().out
    assert f'worktrees      {tree} (approved, mounted from the next start)' in said
    assert f'{sibling} (next start skips it: the folder is gone)' in said
    world.start()
    real = world.env.inspect
    info = real(world.name)
    info['Mounts'].append({'Destination': str(tree)})
    assert world.trees.describe(world.project, world.base, info)['worktrees'][0]['mounted'] is True
    monkeypatch.setattr(world.env, 'running_containers', lambda *a, **k: [info])
    world.run('list')
    said = capsys.readouterr().out
    assert f'{tree}  mounted\n' in said and f'{sibling}  next start skips it: the folder is gone\n' in said
    world.run('remove', tree)
    world.run('list')
    said = capsys.readouterr().out
    assert f'{tree}  mounted, but removed' in said and said.count(f'{tree}  ') == 1

    world.add(tree)
    engine_stops_answering(world, monkeypatch)
    world.run('list')
    assert f'{tree}  approved; Podman did not say' in capsys.readouterr().out


def test_remove_takes_a_vanished_folder_and_unknown_ones_are_refused(world, tree):
    world.add(tree)
    shutil.rmtree(tree)
    with pytest.raises(ValueError, match='not a mounted worktree'):
        world.run('remove', tree.with_name('never'))
    world.run('remove', tree)
    assert world.recorded() == []


# ---- checks behind the ones above --------------------------------------------------------------------

def test_a_git_folder_that_borrows_another_is_refused(world, tree):
    (world.project / '.git/commondir').write_text('/elsewhere\n')
    with pytest.raises(ValueError, match='not a whole Git folder'):
        world.add(tree)
    (world.project / '.git/commondir').unlink()
    (world.project / '.git/HEAD').unlink()
    with pytest.raises(ValueError, match='not a whole Git folder'):
        world.add(tree)


def test_what_was_typed_before_the_question_is_no_answer(world, tree, monkeypatch):
    ask(world, monkeypatch, 'y')
    dropped = []
    monkeypatch.setattr(world.jail.cli, 'drop_typed', lambda: dropped.append(1))
    world.add(tree, yes=False)
    assert dropped == [1]


def test_more_records_than_jail_reads_are_refused(world, tree, sibling, monkeypatch):
    monkeypatch.setattr(world.trees, 'MANY', 1)
    with pytest.raises(ValueError, match='more than 1 entries'):
        world.add(tree)
    assert world.recorded() == []


def test_a_folder_swapped_before_the_start_takes_the_gate_is_refused(world, tree, monkeypatch):
    """After ensure decided what to mount, and before start looks at the folders itself."""
    world.add(tree)
    monkeypatch.setattr(world.env, 'ensure_engine', lambda: copy_over(tree))
    with pytest.raises(ValueError, match='was replaced after Jail checked it'):
        world.start()
    assert not world.mounts


def test_a_worktree_source_must_be_a_folder(world, tree):
    paths = world.jail.paths
    file = tree / 'file'
    file.write_text('')
    with pytest.raises(ValueError, match='must be a directory'):
        paths.mount_source_identity('Worktree', file)
    with pytest.raises(ValueError, match='must be a directory'):
        paths.recheck_mount_sources([('Worktree', file, True)])

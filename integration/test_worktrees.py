"""A project's worktrees in its real shared container. See integration/conftest.py for how to run them."""
import json
import shlex
import shutil
import uuid
from pathlib import Path

import pytest

from conftest import inspect, names, run, ssh_options

IDENTITY = ('-c', 'user.name=t', '-c', 'user.email=t@example.com')


@pytest.fixture
def repository():
    base = Path.home() / 'jail-it' / f'worktrees-{uuid.uuid4().hex[:8]}'
    project = base / 'project'
    project.mkdir(parents=True)
    run('git', 'init', '-q', '-b', 'main', str(project), check=True)
    run('git', '-C', str(project), *IDENTITY, 'commit', '-q', '--allow-empty', '-m', 'one', check=True)
    for name in ('feature', 'sibling'):
        run('git', '-C', str(project), 'worktree', 'add', '-q', '-b', name, str(base / name), check=True)
    yield project, base / 'feature', base / 'sibling'
    run('jail', 'stop', str(project))
    shutil.rmtree(base, ignore_errors=True)


def jail(project, *command, check=True):
    return run('jail', 'exec', str(project), '--', *command, check=check, timeout=600)


def test_git_works_in_a_mounted_worktree_in_both_directions(repository):
    project, tree, sibling = repository
    run('jail', 'worktree', 'add', str(tree), '--project', str(project), '--yes', check=True)
    (tree / 'host.txt').write_text('from the host\n')
    assert 'host.txt' in jail(project, 'git', '-C', str(tree), 'status', '--short').stdout
    jail(project, 'git', '-C', str(tree), 'add', 'host.txt')
    jail(project, 'git', '-C', str(tree), *IDENTITY, 'commit', '-q', '-m', 'from the container')
    log = run('git', '-C', str(tree), 'log', '-1', '--format=%s', 'feature', check=True).stdout.strip()
    assert log == 'from the container'
    assert jail(project, 'test', '-e', str(sibling), check=False).returncode == 1  # only the approved one
    status = json.loads(run('jail', 'status', str(project), '--json', check=True).stdout)
    assert status['worktrees']['worktrees'] == [{'path': str(tree), 'mounted': True, 'approved': True, 'problem': None}]
    temp = run('jail', 'exec', str(project), '--temp', '--', 'test', '-e', str(tree), timeout=600)
    assert temp.returncode == 1, temp.stderr


def test_a_worktrees_record_survives_gc_maintenance_and_prune_in_the_container(repository):
    project, tree, sibling = repository
    record = project / '.git/worktrees/sibling'
    run('git', '-C', str(project), 'config', 'gc.worktreePruneExpire', 'now', check=True)
    run('jail', 'worktree', 'add', str(tree), '--project', str(project), '--yes', '--no-locks', check=True)
    for command in ('gc --quiet', 'maintenance run --quiet --task=gc'):
        jail(project, 'sh', '-c', f'git {command}')
        assert record.is_dir(), command
    agent = names(project)['agent']
    run('ssh', *ssh_options(project), agent, f'cd {shlex.quote(str(project))} && git gc --quiet', check=True)
    assert record.is_dir(), 'ssh'
    run('jail', 'worktree', 'add', str(tree), '--project', str(project), '--yes', check=True)
    jail(project, 'git', 'worktree', 'prune')
    assert record.is_dir(), 'prune'
    run('jail', 'worktree', 'unlock', '--project', str(project), check=True)
    jail(project, 'git', 'worktree', 'prune')
    assert not record.exists(), 'the control: without the lock, a prune drops it'


def test_a_worktree_added_while_a_container_runs_survives_a_prune_in_it(repository):
    project, tree, sibling = repository
    run('jail', 'worktree', 'add', str(tree), '--project', str(project), '--yes', check=True)
    run('jail', 'claude', str(project), check=True, timeout=600)
    run('jail', 'worktree', 'add', str(sibling), '--project', str(project), '--yes', check=True)
    run('podman', 'exec', '--workdir', str(project), names(project)['agent'], 'git', 'worktree', 'prune', check=True)
    assert (project / '.git/worktrees/sibling').is_dir()
    assert jail(project, 'test', '-e', str(sibling)).returncode == 0


def test_removing_a_worktree_takes_it_out_of_the_next_container(repository):
    project, tree, _ = repository
    run('jail', 'worktree', 'add', str(tree), '--project', str(project), '--yes', check=True)
    run('jail', 'claude', str(project), check=True, timeout=600)
    first = inspect(names(project)['agent'])['Id']
    run('jail', 'worktree', 'remove', str(tree), '--project', str(project), check=True)
    run('jail', 'claude', str(project), check=True, timeout=600)
    assert inspect(names(project)['agent'])['Id'] != first
    assert jail(project, 'test', '-e', str(tree), check=False).returncode == 1


def test_a_vanished_worktree_never_stops_a_start(repository):
    project, tree, _ = repository
    run('jail', 'worktree', 'add', str(tree), '--project', str(project), '--yes', check=True)
    shutil.rmtree(tree)
    started = run('jail', 'claude', str(project), check=True, timeout=600)
    assert 'is not mounted: the folder is gone' in started.stderr

"""jail update follows the recorded checkout only when that's safe, and jail doctor separates
runtime readiness from pending sign-ins and checks that don't apply."""
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    names = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy',
             'validate', 'doctor')
    saved = {n: sys.modules.pop(n) for n in names if n in sys.modules}
    loaded = {n: importlib.import_module(n) for n in ('launcher', 'install', 'doctor', 'validate')}
    monkeypatch.setattr(loaded['install'], 'operator_ssh_home', Path.home)
    yield type('Jail', (), loaded)
    for n in names:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def git(path, *words):
    return subprocess.run(['git', '-C', str(path), *words], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture(scope='module')
def checkout_template(tmp_path_factory):
    """Pre-built bare upstream and initial checkout templates copied per test."""
    base = tmp_path_factory.mktemp('doctor-update-git')
    git_home = base / 'git-home'
    git_home.mkdir()
    env = {
        **os.environ,
        'HOME': str(git_home),
        'XDG_CONFIG_HOME': str(git_home / '.config'),
        'GIT_CONFIG_GLOBAL': '/dev/null',
        'GIT_AUTHOR_NAME': 't',
        'GIT_AUTHOR_EMAIL': 't@e',
        'GIT_COMMITTER_NAME': 't',
        'GIT_COMMITTER_EMAIL': 't@e',
    }
    upstream = base / 'upstream.git'
    subprocess.run(['git', 'init', '-q', '--bare', '-b', 'main', str(upstream)], check=True, env=env)
    work = base / 'jail'
    subprocess.run(['git', 'clone', '-q', str(upstream), str(work)], check=True, capture_output=True, env=env)
    subprocess.run(['git', '-C', str(work), 'checkout', '-q', '-b', 'main'], check=True, capture_output=True, env=env)
    (work / 'README.md').write_text('one\n')
    subprocess.run(['git', '-C', str(work), 'add', '.'], check=True, capture_output=True, env=env)
    subprocess.run(['git', '-C', str(work), 'commit', '-q', '-m', 'one'], check=True, capture_output=True, env=env)
    subprocess.run(['git', '-C', str(work), 'push', '-q', '-u', 'origin', 'main'], check=True, capture_output=True, env=env)
    return upstream, work


@pytest.fixture
def checkout(tmp_path, monkeypatch, checkout_template):
    """A checkout of a bare upstream, with one commit; returns (checkout, upstream)."""
    for k, v in (('GIT_AUTHOR_NAME', 't'), ('GIT_AUTHOR_EMAIL', 't@e'), ('GIT_COMMITTER_NAME', 't'), ('GIT_COMMITTER_EMAIL', 't@e')):
        monkeypatch.setenv(k, v)
    upstream_tmpl, work_tmpl = checkout_template
    upstream = tmp_path / 'upstream.git'
    work = tmp_path / 'jail'
    shutil.copytree(upstream_tmpl, upstream, symlinks=True)
    shutil.copytree(work_tmpl, work, symlinks=True)
    git(work, 'remote', 'set-url', 'origin', str(upstream))
    return work, upstream


def push_upstream_change(upstream, tmp_path, text='two\n'):
    other = tmp_path / 'other'
    subprocess.run(['git', 'clone', '-q', str(upstream), str(other)], check=True, capture_output=True)
    (other / 'README.md').write_text(text)
    git(other, 'commit', '-q', '-am', 'two')
    git(other, 'push', '-q')


@pytest.fixture
def installed(jail, checkout, monkeypatch):
    """Jail installed from that checkout (its snapshot and source record); setup replaced by a recorder."""
    work, _ = checkout
    head = git(work, 'rev-parse', 'HEAD')
    install = jail.install
    (install.controller_dir() / head[:12]).mkdir(parents=True)
    install.point_current(head[:12])
    install.record_source(head[:12], install.checkout_source(work))
    calls = []
    monkeypatch.setattr(jail.launcher, 'setup', lambda args: calls.append(args) or 0)
    return calls


def update(jail, *flags):
    return jail.launcher.update(type('A', (), {'yes': '--yes' in flags})())


def test_setup_records_the_upstream_per_snapshot(jail, checkout):
    work, upstream = checkout
    head = git(work, 'rev-parse', 'HEAD')
    jail.install.record_source(head[:12], jail.install.checkout_source(work))
    data = jail.install.recorded_source(head[:12])
    assert data['path'] == str(work.resolve()) and data['branch'] == 'main' and data['upstream_branch'] == 'main'
    assert data['url'] == str(upstream) and data['commit'] == head and jail.install.recorded_source('other') is None


def test_the_recorded_commit_is_the_staged_one_even_if_the_checkout_moved_on(jail, checkout, tmp_path):
    work, upstream = checkout
    staged = git(work, 'rev-parse', 'HEAD')
    record = jail.install.checkout_source(work)
    (work / 'README.md').write_text('moved on during the build\n')
    git(work, 'commit', '-q', '-am', 'later')
    jail.install.record_source(staged[:12], record)
    assert jail.install.recorded_source(staged[:12])['commit'] == staged


def test_the_commit_and_its_upstream_are_read_together(jail, checkout, monkeypatch):
    """A checkout that changes branch while it's read is refused, so no commit goes with another's upstream."""
    work, _ = checkout
    install, real = jail.install, jail.install.mirror_git

    def switch(*words, **more):
        if words[0] == 'config' and git(work, 'rev-parse', '--abbrev-ref', 'HEAD') == 'main':
            git(work, 'checkout', '-q', '-b', 'other')
        return real(*words, **more)
    monkeypatch.setattr(install, 'mirror_git', switch)
    with pytest.raises(ValueError, match='changed while Jail read it'):
        install.checkout_source(work)


def test_a_config_edited_while_it_is_read_is_refused(jail, checkout, monkeypatch):
    work, _ = checkout
    install, real = jail.install, jail.install.mirror_git

    def edit(*words, **more):
        found = real(*words, **more)
        if words[-1] == 'branch.main.remote':
            git(work, 'remote', 'set-url', 'origin', 'https://example.invalid/other.git')
        return found
    monkeypatch.setattr(install, 'mirror_git', edit)
    with pytest.raises(ValueError, match='changed while Jail read it'):
        install.checkout_source(work)


def test_an_unrelated_config_value_need_not_be_text(jail, checkout):
    work, upstream = checkout
    with (work / '.git/config').open('ab') as stream:
        stream.write(b'[user]\n\tname = caf\xe9\n')
    assert jail.install.checkout_source(work)['url'] == str(upstream)


@pytest.mark.parametrize('url', ['https://u:s3cret@example.invalid/gitweb?p=jail.git&t=s3cret', 'HTTP://example.invalid/jail.git#s3cret'])
def test_a_web_url_with_a_query_is_refused_never_shortened(jail, checkout, monkeypatch, capsys, url):
    """Without its query it could name another repository, which jail update would contact and offer."""
    work, _ = checkout
    install = jail.install
    git(work, 'remote', 'set-url', 'origin', url)
    head = git(work, 'rev-parse', 'HEAD')
    record = install.checkout_source(work)
    assert (record['url'], record['upstream_branch']) == (None, None)
    assert "can't follow" in capsys.readouterr().err
    (install.controller_dir() / head[:12]).mkdir(parents=True)
    install.point_current(head[:12])
    install.record_source(head[:12], record)
    # One an earlier version saved whole.
    install.source_record(head[:12]).write_text(json.dumps({**record, 'url': url, 'upstream_branch': 'main'}))
    real = install.mirror_git
    monkeypatch.setattr(install, 'mirror_git', lambda *w, **k: pytest.fail('fetched') if w[0] == 'fetch' else real(*w, **k))
    monkeypatch.setattr(jail.launcher, 'mirror_git', install.mirror_git)
    with pytest.raises(ValueError, match='no upstream branch Jail can follow'):
        update(jail, '--yes')
    install.redact_sources()
    assert 's3cret' not in install.source_record(head[:12]).read_text()
    assert 's3cret' not in capsys.readouterr().err and 's3cret' not in install.redact(url)


def test_update_hands_setup_what_it_was_approved_against(jail, installed, checkout, tmp_path):
    _, upstream = checkout
    push_upstream_change(upstream, tmp_path)
    update(jail, '--yes')
    name = jail.install.current_name()
    assert installed[0].expected == (name, jail.install.recorded_source(name))


@pytest.mark.parametrize('url, kept', [
    ('https://user:s3cret@example.invalid/jail.git', 'https://example.invalid/jail.git'),
    ('https://s3cret@example.invalid/jail.git', 'https://example.invalid/jail.git'),
    ('https://user:s3cret@a@example.invalid/jail.git', 'https://example.invalid/jail.git'),
    ('HTTPS://u:s3cret@example.invalid:8443/jail.git', 'https://example.invalid:8443/jail.git'),
    ('ssh://git:s3cret@example.invalid/jail.git', 'ssh://git@example.invalid/jail.git'),
    ('ssh://git@example.invalid/jail.git', 'ssh://git@example.invalid/jail.git'),
    ('git@example.invalid:owner/jail.git', 'git@example.invalid:owner/jail.git'),
    ('https://example.invalid/@scope/jail.git', 'https://example.invalid/@scope/jail.git'),
])
def test_url_credentials_are_never_saved_or_printed(jail, doctor, checkout, monkeypatch, capsys, url, kept):
    """In the saved source, setup's and update's output, Git's errors and jail doctor."""
    work, _ = checkout
    install = jail.install
    git(work, 'remote', 'set-url', 'origin', url)
    head = git(work, 'rev-parse', 'HEAD')
    install.record_source(head[:12], install.checkout_source(work))
    assert install.recorded_source(head[:12])['url'] == kept
    assert 's3cret' not in install.source_record(head[:12]).read_text()
    # A record an earlier version saved: read without them, and rewritten by the next setup.
    (install.controller_dir() / head[:12]).mkdir(parents=True)
    install.point_current(head[:12])
    record = json.loads(install.source_record(head[:12]).read_text())
    install.source_record(head[:12]).write_text(json.dumps({**record, 'url': url}))
    assert install.recorded_source(head[:12])['url'] == kept
    real = install.subprocess.run

    def run(words, **more):
        if 'fetch' in words:
            assert kept in words and url == kept or url not in words
            return subprocess.CompletedProcess(words, 1, '', f'fatal: unable to access {url}')
        return real(words, **more)
    monkeypatch.setattr(install.subprocess, 'run', run)
    with pytest.raises(ValueError, match='git fetch failed') as error:
        update(jail, '--yes')
    assert 's3cret' not in str(error.value)
    (install.controller_dir() / '0damaged').mkdir()
    install.source_record('0damaged').write_text('{')
    install.redact_sources()  # a damaged record doesn't keep the others from being cleaned
    assert 's3cret' not in install.source_record(head[:12]).read_text()
    monkeypatch.setattr(install, 'installed', lambda root: True)
    rows = {name: detail for name, _, detail in jail.doctor.runtime()}
    assert kept in rows['updates']
    out = capsys.readouterr()
    assert 's3cret' not in out.out + out.err + rows['updates'] and kept in out.err


def test_nothing_new_means_nothing_to_do(jail, installed, capsys):
    assert update(jail) == 0 and installed == []
    assert 'up to date' in capsys.readouterr().err


def test_new_commits_are_shown_and_that_exact_commit_installed(jail, installed, checkout, tmp_path, capsys):
    work, upstream = checkout
    push_upstream_change(upstream, tmp_path)
    new = git(upstream, 'rev-parse', 'main')
    assert update(jail, '--yes') == 0
    out = capsys.readouterr()
    assert 'two' in out.out and '1 file changed' in out.out and 'run git pull there' in out.err
    assert len(installed) == 1 and installed[0].commit == new and installed[0].source is None
    assert (work / 'README.md').read_text() == 'one\n'  # the checkout itself is never touched


def test_the_checkouts_git_config_is_never_used(jail, installed, checkout, tmp_path):
    """The checkout may sit in a project an agent can write: its config, hooks and remotes must not matter."""
    work, upstream = checkout
    marker = tmp_path / 'ran'
    git(work, 'config', 'core.fsmonitor', f'touch {marker}')
    git(work, 'config', 'core.sshCommand', f'touch {marker}')
    git(work, 'remote', 'set-url', 'origin', str(tmp_path / 'elsewhere.git'))  # repointed after the install
    hooks = work / '.git/hooks'
    hooks.mkdir(exist_ok=True)
    for hook in ('post-merge', 'post-checkout', 'reference-transaction'):
        (hooks / hook).write_text(f'#!/bin/sh\ntouch {marker}\n')
        (hooks / hook).chmod(0o755)
    push_upstream_change(upstream, tmp_path)
    assert update(jail, '--yes') == 0
    assert not marker.exists() and installed[0].commit == git(upstream, 'rev-parse', 'main')


def test_rewritten_upstream_history_is_refused(jail, installed, checkout, tmp_path):
    work, upstream = checkout
    other = tmp_path / 'rewrite'
    subprocess.run(['git', 'clone', '-q', str(upstream), str(other)], check=True, capture_output=True)
    git(other, 'checkout', '-q', '--orphan', 'fresh')
    (other / 'README.md').write_text('replaced\n')
    git(other, 'add', '.')
    git(other, 'commit', '-q', '-m', 'replaced')
    git(other, 'push', '-q', '--force', 'origin', 'fresh:main')
    with pytest.raises(ValueError, match='history was rewritten'):
        update(jail, '--yes')
    assert installed == []


def test_an_upstream_commit_with_no_file_changes_installs(jail, installed, checkout, tmp_path, capsys):
    _, upstream = checkout
    other = tmp_path / 'empty'
    subprocess.run(['git', 'clone', '-q', str(upstream), str(other)], check=True, capture_output=True)
    git(other, 'commit', '-q', '--allow-empty', '-m', 'nothing')
    git(other, 'push', '-q')
    assert update(jail, '--yes') == 0 and '(no file changes)' in capsys.readouterr().out


def test_a_dirty_install_of_the_same_commit_is_not_up_to_date(jail, installed, checkout):
    work, _ = checkout
    head = git(work, 'rev-parse', 'HEAD')
    install = jail.install
    dirty = f'{head[:12]}-dirty-abcd1234'
    (install.controller_dir() / dirty).mkdir()
    install.write_source(dirty, {**install.recorded_source(head[:12]), 'snapshot': dirty})
    install.point_current(dirty)
    assert update(jail, '--yes') == 0 and installed[0].commit == head  # replaced by the clean commit


def test_update_follows_the_current_versions_own_source(jail, installed, checkout, tmp_path):
    """After a rollback, update follows where the now-current version came from."""
    install = jail.install
    (install.controller_dir() / 'other').mkdir()
    install.write_source('other', {'path': '/x', 'branch': 'b', 'commit': '0' * 40, 'snapshot': 'other',
                                   'url': None, 'upstream_branch': None})
    install.point_current('other')
    with pytest.raises(ValueError, match='/x had no upstream branch'):
        update(jail, '--yes')


def test_update_of_a_pinned_archive_points_to_a_different_tag(jail, installed, monkeypatch):
    install = jail.install
    current = install.current_name()
    record = install.recorded_source(current)
    install.write_source(current, {**record, 'branch': 'HEAD', 'url': None, 'upstream_branch': None})
    monkeypatch.setattr(jail.launcher, 'mirror_git', lambda *args, **kwargs: pytest.fail('upstream lookup'))
    with pytest.raises(ValueError, match=f'pinned to {current}; install a different tag to update'):
        update(jail, '--yes')


def test_archive_install_records_a_pin_from_a_branch_checkout(jail, checkout):
    work, _ = checkout
    (work / 'containers').mkdir()
    (work / 'containers/launcher.py').write_text('')
    git(work, 'add', 'containers/launcher.py')
    git(work, 'commit', '-qm', 'Release fixture')
    commit = git(work, 'rev-parse', 'HEAD')
    assert git(work, 'symbolic-ref', 'HEAD') == 'refs/heads/main'

    _, stage, created, record = jail.install.stage_controller(work, expected_commit=commit)
    if created:
        jail.install.discard_stage(stage)

    assert record == {
        'path': str(work.resolve()),
        'branch': 'HEAD',
        'commit': commit,
        'url': None,
        'upstream_branch': None,
    }


def test_without_a_terminal_it_asks_for_yes(jail, installed, checkout, tmp_path, monkeypatch):
    _, upstream = checkout
    push_upstream_change(upstream, tmp_path)
    monkeypatch.setattr(sys, 'stdin', open('/dev/null'))
    with pytest.raises(ValueError, match='--yes'):
        update(jail)
    assert installed == []


def test_without_a_record_it_says_how_to_start(jail):
    with pytest.raises(ValueError, match='jail setup --from'):
        update(jail)


@pytest.mark.parametrize(('source', 'accepted'), [
    ('https://example.invalid/project.git', True),
    ('SSH://git@example.invalid/project.git', True),
    ('git+ssh://git@example.invalid/project.git', True),
    ('git@example.invalid:owner/project.git', True),
    ('git@[2001:db8::1]:owner/project.git', True),
    ('/opt/fixtures/repo with spaces.git', True),
    ('file://localhost/opt/fixtures/project.git', True),
    ('file://remote.invalid/opt/fixtures/project.git', False),
    ('http://example.invalid/project.git', False),
    ('git://example.invalid/project.git', False),
    ('custom::reference', False),
    ('-option', False),
])
def test_supported_update_sources(jail, source, accepted):
    assert jail.install.supported_upstream(source) is accepted


@pytest.mark.parametrize('url', ['http://example.invalid/jail.git', 'git://example.invalid/jail.git'])
def test_update_refuses_an_older_unsupported_source_before_running_git(jail, installed, monkeypatch, url):
    install = jail.install
    name = install.current_name()
    record = {**install.recorded_source(name), 'url': url}
    install.source_record(name).write_text(json.dumps(record))
    monkeypatch.setattr(jail.launcher, 'mirror_git', lambda *args, **kw: pytest.fail('ran Git'))
    with pytest.raises(ValueError, match='HTTPS, SSH, or local Git upstream.*jail setup --from'):
        update(jail, '--yes')
    install.write_source(name, record)
    saved = json.loads(install.source_record(name).read_text())
    assert saved['url'] == url
    assert saved['unsupported_upstream'] is True


def test_mirror_init_fetch_and_archive_use_the_same_trusted_environment(jail, checkout, monkeypatch, tmp_path):
    work, upstream = checkout
    install = jail.install
    commit = git(work, 'rev-parse', 'HEAD')
    sanitized = {
        'GIT_DIR', 'GIT_WORK_TREE', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES',
        'GIT_CONFIG_COUNT', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_PARAMETERS',
        'GIT_EXEC_PATH', 'GIT_TEMPLATE_DIR', 'GIT_SSH', 'GIT_SSH_COMMAND', 'GIT_ASKPASS', 'SSH_ASKPASS',
    }
    for name in sanitized:
        monkeypatch.setenv(name, str(tmp_path / 'unused'))
    monkeypatch.setenv('GIT_ALLOW_PROTOCOL', 'custom')
    monkeypatch.setenv('HTTPS_PROXY', 'http://proxy.example.invalid:3128')
    monkeypatch.setenv('GIT_SSL_CAINFO', str(tmp_path / 'ca.pem'))
    monkeypatch.setenv('SSH_AUTH_SOCK', str(tmp_path / 'agent.sock'))
    calls = {}
    real = install.subprocess.run

    def run(argv, **kwargs):
        for command in ('init', 'fetch', 'archive'):
            if command in argv:
                calls[command] = (argv, kwargs)
        return real(argv, **kwargs)

    monkeypatch.setattr(install.subprocess, 'run', run)
    install.mirror_git('fetch', '--quiet', str(upstream), '+refs/heads/main:refs/jail/main', fetch_source=str(upstream))
    _, snapshot, created = install.stage_commit(commit)
    assert created and (snapshot / 'README.md').read_text() == 'one\n'
    install.discard_stage(snapshot)
    assert calls.keys() == {'init', 'fetch', 'archive'}
    for command, (argv, kwargs) in calls.items():
        env = kwargs['env']
        assert not (env.keys() & (sanitized - {'GIT_CONFIG_GLOBAL'}))
        assert env.get('GIT_CONFIG_GLOBAL') == (None if command == 'fetch' else '/dev/null')
        assert env['GIT_ALLOW_PROTOCOL'] == 'https:ssh:file'
        assert env['HOME'] == str(Path.home()) and env['XDG_CONFIG_HOME'] == str(Path.home() / '.config')
        assert env['GIT_SSL_CAINFO'] == str(tmp_path / 'ca.pem')
        assert env['HTTPS_PROXY'] == 'http://proxy.example.invalid:3128'
        assert env['SSH_AUTH_SOCK'] == str(tmp_path / 'agent.sock')
        assert kwargs['cwd'] == (install.mirror_dir().parent if command == 'init' else install.mirror_dir())
        if command == 'init':
            assert '--template=' in argv


@pytest.mark.parametrize('existing_target', [True, False])
def test_mirror_rejects_any_symlink_before_git_runs(jail, monkeypatch, tmp_path, existing_target):
    mirror = jail.install.mirror_dir()
    mirror.parent.mkdir(parents=True)
    target = tmp_path / 'mirror-target'
    if existing_target:
        target.mkdir()
    mirror.symlink_to(target, target_is_directory=True)
    monkeypatch.setattr(jail.install.subprocess, 'run', lambda *args, **kw: pytest.fail('ran Git'))
    with pytest.raises(ValueError, match='must not be a symlink'):
        jail.install.mirror_git('rev-parse', 'HEAD')
    assert target.exists() == existing_target


@pytest.mark.parametrize('setting', ['XDG_CONFIG_HOME', 'GIT_SSL_CAINFO', 'SSH_AUTH_SOCK'])
def test_git_settings_paths_cannot_enter_a_project(jail, monkeypatch, project, setting):
    install = jail.install
    monkeypatch.setattr(install.hosttools, '_selected', {project})
    monkeypatch.setenv(setting, str(project / 'operator-setting'))
    install.mirror_dir().mkdir(parents=True)
    monkeypatch.setattr(install.subprocess, 'run', lambda *args, **kw: pytest.fail('ran Git'))
    with pytest.raises(ValueError, match='path goes through a folder agents can write'):
        install.mirror_git('fetch', str(project), fetch_source=str(project))


def test_git_dangling_agent_socket_and_uppercase_local_source(jail, installed, checkout, monkeypatch, tmp_path):
    _, upstream = checkout
    install = jail.install
    socket = tmp_path / 'agent.sock'
    socket.symlink_to(tmp_path / 'missing' / 'agent.sock')
    monkeypatch.setenv('SSH_AUTH_SOCK', str(socket))
    head = install.current_name()
    install.write_source(head, {**install.recorded_source(head), 'url': f'FILE://{upstream}'})
    assert update(jail, '--yes') == 0
    assert install.recorded_source(head)['url'] == f'file://{upstream}'


@pytest.mark.parametrize('setting', ['SSL_CERT_DIR', 'GIT_SSL_CAPATH'])
def test_a_later_certificate_directory_cannot_point_into_a_project(
    jail, installed, monkeypatch, project, tmp_path, setting,
):
    trusted = tmp_path / 'certs'
    trusted.mkdir()
    monkeypatch.setattr(jail.install.hosttools, '_selected', {project})
    monkeypatch.setenv(setting, f'{trusted}:{project / "certs"}')
    with pytest.raises(ValueError, match=f'{setting} path goes through a folder agents can write'):
        update(jail, '--yes')


def test_update_checks_nested_git_includes_before_fetch(jail, installed, monkeypatch, project):
    monkeypatch.setattr(jail.install.hosttools, '_selected', {project})
    home = Path.home()
    (home / '.gitconfig').write_text('[include]\npath = operator.gitconfig\n')
    (home / 'operator.gitconfig').write_text(
        f'[includeIf "gitdir:never-matches/"]\npath = {project / "included.gitconfig"}\n'
    )
    with pytest.raises(ValueError, match='Git include path goes through a folder agents can write'):
        update(jail, '--yes')


@pytest.mark.parametrize('config_style', ['symlink', 'include', 'trusted'])
def test_update_checks_openssh_config_and_keeps_trusted_aliases(
    jail, installed, monkeypatch, project, config_style,
):
    install = jail.install
    monkeypatch.setattr(install.hosttools, '_selected', {project})
    ssh = Path.home() / '.ssh'
    ssh.mkdir()
    record = install.recorded_source(install.current_name())
    # Git can rewrite a recorded HTTPS source to an SSH alias.
    (Path.home() / '.gitconfig').write_text(
        '[url "git@jail-alias:"]\ninsteadOf = https://example.invalid/\n'
    )
    install.write_source(install.current_name(), {**record, 'url': 'https://example.invalid/jail.git'})
    target = project / 'operator-ssh.conf'
    target.write_text('Host jail-alias\n  HostName example.invalid\n')
    if config_style == 'symlink':
        (ssh / 'config').symlink_to(target)
    elif config_style == 'include':
        (ssh / 'config').write_text(f'Include={target}\n')
    else:
        (ssh / 'config').write_text('Include *.conf\n')
        (ssh / 'trusted.conf').write_text(target.read_text())
    calls = []
    real = install.subprocess.run

    def run(argv, **kwargs):
        if 'fetch' in argv:
            calls.append(kwargs['env']['GIT_SSH_COMMAND'])
            return subprocess.CompletedProcess(argv, 1, stdout='', stderr='synthetic fetch error')
        return real(argv, **kwargs)

    monkeypatch.setattr(install.subprocess, 'run', run)
    expected = 'git fetch failed' if config_style == 'trusted' else 'SSH .* path goes through a folder agents can write'
    with pytest.raises(ValueError, match=expected):
        update(jail, '--yes')
    assert calls == (['/usr/bin/ssh'] if config_style == 'trusted' else [])


def test_unsupported_helper_arguments_are_neither_saved_nor_printed(jail, checkout, capsys):
    work, _ = checkout
    install = jail.install
    git(work, 'remote', 'set-url', 'origin', 'custom::opaque-test-marker')
    head = git(work, 'rev-parse', 'HEAD')
    install.record_source(head[:12], install.checkout_source(work))
    receipt = install.source_record(head[:12]).read_text()
    assert 'opaque-test-marker' not in receipt
    assert json.loads(receipt)['unsupported_upstream'] is True
    err = capsys.readouterr().err
    assert 'opaque-test-marker' not in err and 'jail setup --from' in err


@pytest.mark.parametrize('unsafe_home', ['account', 'environment'])
@pytest.mark.parametrize('include', ['~/included.conf', 'included.conf'])
def test_ssh_include_checks_both_homes_when_they_differ(jail, monkeypatch, project, tmp_path, unsafe_home, include):
    install = jail.install
    account = tmp_path / 'account'
    ssh = account / '.ssh'
    ssh.mkdir(parents=True)
    target = project / 'included.conf'
    target.write_text('Host example\n')
    for label, home in [('account', account), ('environment', Path.home())]:
        parent = home if include.startswith('~/') else home / '.ssh'
        parent.mkdir(parents=True, exist_ok=True)
        included = parent / 'included.conf'
        if label == unsafe_home:
            included.symlink_to(target)
        else:
            included.write_text('Host example\n')
    (ssh / 'config').write_text(f'Include {include}\n')
    monkeypatch.setattr(install.hosttools, '_selected', {project})
    with pytest.raises(ValueError, match='SSH include path goes through a folder agents can write'):
        install.verify_ssh_includes(account, install.hosttools.agent_folders())


@pytest.mark.parametrize(('argument', 'name'), [('x#y.conf', 'x#y.conf'), ('"#x y.conf"', '#x y.conf')])
def test_ssh_include_accepts_hash_in_a_filename(jail, monkeypatch, project, argument, name):
    install = jail.install
    home = Path.home()
    ssh = home / '.ssh'
    ssh.mkdir()
    (ssh / 'config').write_text(f'Include {argument} # comment\n')
    target = project / 'included.conf'
    target.write_text('Host example\n')
    (ssh / name).symlink_to(target)
    monkeypatch.setattr(install.hosttools, '_selected', {project})
    with pytest.raises(ValueError, match='SSH include path goes through a folder agents can write'):
        install.verify_ssh_includes(home, install.hosttools.agent_folders())


def test_staging_a_commit_takes_exactly_that_commit(jail, checkout, tmp_path):
    work, upstream = checkout
    install = jail.install
    install.mirror_git('fetch', '--quiet', str(upstream), '+refs/heads/main:refs/jail/main', fetch_source=str(upstream))
    first = git(upstream, 'rev-parse', 'main')
    push_upstream_change(upstream, tmp_path)  # the branch moves on; the pinned commit doesn't
    name, stage, created = install.stage_commit(first)
    assert name == first[:12] and created and (stage / 'README.md').read_text() == 'one\n'
    install.discard_stage(stage)


# ---- doctor ------------------------------------------------------------------------------------------

@pytest.fixture
def doctor(jail, monkeypatch, fake_engine):
    launcher, validate = jail.launcher, jail.validate
    monkeypatch.setattr(launcher, 'engine', lambda: None)
    monkeypatch.setattr(launcher, 'engine_basic', lambda: None)
    monkeypatch.setattr(launcher, 'docker', lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=''))
    monkeypatch.setattr(validate, 'controller', lambda root: [])
    monkeypatch.setattr(validate, 'image', lambda tag, kind, root: [])
    monkeypatch.setattr(jail.doctor.platform, 'system', lambda: 'Linux')
    import jail_env
    monkeypatch.setattr(jail_env, 'inspect', lambda name: None)  # nothing running unless a test says so

    def go(*flags):
        return jail.doctor.run(type('A', (), {'json': '--json' in flags})())
    return go


def results(capsys):
    data = json.loads(capsys.readouterr().out)
    return {r['check']: r['status'] for r in data['runtime'] + data['sign_ins']}


def test_a_checkout_run_fails_readiness_but_everything_is_still_reported(doctor, capsys):
    assert doctor('--json') == 1  # this test runs from the checkout, not an installed copy
    found = results(capsys)
    assert found['controller'] == 'fail' and found['podman'] == 'ok' and found['podman machine'] == 'n/a'
    assert found['default: claude'] == 'pending' and found['desktop apps'] == 'n/a' and found['relays'] == 'n/a'


def test_all_ready_exits_zero_with_sign_ins_only_informational(doctor, jail, monkeypatch, capsys):
    monkeypatch.setattr(jail.doctor, 'runtime', lambda: [('podman', 'ok', ''), ('podman machine', 'n/a', '')])
    assert doctor() == 0
    out = capsys.readouterr().out
    assert 'Runtime readiness' in out and 'Sign-ins' in out and 'Not applicable here' in out


def test_sign_ins_are_read_per_profile(doctor, capsys):
    home = Path.home() / '.local/share/jail/homes/work'
    (home / '.codex').mkdir(parents=True)
    (home / '.codex/auth.json').write_text('{"tokens": {"access_token": "x"}}')
    doctor('--json')
    found = results(capsys)
    assert found['work: codex'] == 'ok' and found['work: claude'] == 'pending'


def test_a_missing_podman_is_a_failure_that_says_how_to_install_it(doctor, jail, monkeypatch, capsys):
    monkeypatch.setattr(jail.doctor.hosttools, 'search', lambda name: (None, []))
    assert doctor('--json') == 1
    data = json.loads(capsys.readouterr().out)
    podman = next(r for r in data['runtime'] if r['check'] == 'podman')
    assert podman['status'] == 'fail' and 'brew install podman' in podman['detail']


def test_a_desktop_entry_without_its_ssh_config_fails(doctor, capsys):
    settings = Path.home() / '.claude/settings.json'
    settings.parent.mkdir(parents=True)
    settings.write_text(json.dumps({'sshConfigs': [{'id': 'jail-env-0123456789abcdef', 'name': 'Jail: x'}]}))
    doctor('--json')
    assert results(capsys)['desktop apps'] == 'fail'


def test_the_shell_part_reports_python_and_podman_when_python_is_missing(tmp_path):
    empty = tmp_path / 'bin'
    empty.mkdir()
    for tool in ('dirname', 'sh'):
        (empty / tool).symlink_to(subprocess.run(['sh', '-c', f'command -v {tool}'], capture_output=True, text=True).stdout.strip())
    # A copy without the absolute fallbacks (/opt/homebrew/bin, /usr/local/bin), which may exist here.
    script = tmp_path / 'jail'
    script.write_text(re.sub(r'for candidate in [^;]+; do', 'for candidate in /nowhere/python3; do', (ROOT / 'bin/jail').read_text()))
    run = subprocess.run(['/bin/sh', str(script), 'doctor'], capture_output=True, text=True, env={'PATH': str(empty)})
    assert run.returncode == 1 and 'fail    python' in run.stdout and 'podman' in run.stdout


def test_a_broken_config_still_prints_the_whole_report(doctor, capsys):
    config = Path.home() / '.config/jail/config.toml'
    config.parent.mkdir(parents=True)
    config.write_text('version = 2\n')
    assert doctor('--json') == 1
    data = json.loads(capsys.readouterr().out)
    assert next(r for r in data['runtime'] if r['check'] == 'config.toml')['status'] == 'fail'
    assert data['sign_ins'][0]['status'] == 'unknown'


def test_a_commented_out_include_is_not_an_include(doctor, capsys):
    state = Path.home() / '.local/share/jail/env-projects'
    project = Path.home() / 'p'
    project.mkdir()
    (state / 'abcd/relay').mkdir(parents=True)
    (state / 'abcd/ssh_config').write_text('Host jail-env-abcd\n')
    (state / 'abcd/relay/project').write_text(str(project) + '\n')
    settings = Path.home() / '.claude/settings.json'
    settings.parent.mkdir(parents=True)
    settings.write_text(json.dumps({'sshConfigs': [{'id': 'jail-env-abcd', 'name': 'Jail: p'}]}))
    ssh = Path.home() / '.ssh/config'
    ssh.parent.mkdir()
    ssh.write_text(f'# Include "{state}/*/ssh_config"\n')
    doctor('--json')
    assert results(capsys)['desktop apps'] == 'fail'
    ssh.write_text(f'Include "{state}/*/ssh_config"\n')
    doctor('--json')
    assert results(capsys)['desktop apps'] == 'ok'
    project.rmdir()  # the project folder is gone
    doctor('--json')
    assert results(capsys)['desktop apps'] == 'fail'


def test_a_running_container_without_its_relay_fails(doctor, jail, monkeypatch, capsys):
    state = Path.home() / '.local/share/jail/env-projects'
    (state / 'abcd').mkdir(parents=True)
    import jail_env
    monkeypatch.setattr(jail_env, 'inspect', lambda name: {'State': {'Running': name == 'jail-env-abcd'}})
    doctor('--json')
    assert results(capsys)['relays'] == 'fail'


def test_sign_in_hints_name_the_profile(doctor, capsys):
    (Path.home() / '.local/share/jail/homes/work').mkdir(parents=True)
    doctor('--json')
    data = json.loads(capsys.readouterr().out)
    hint = next(r for r in data['sign_ins'] if r['check'] == 'work: codex')['detail']
    assert '--profile work' in hint


@pytest.mark.parametrize('include', ['Include "{state}/*/ssh_config.disabled"', 'Include {state}/x/ssh_config'])
def test_an_include_for_something_else_does_not_count(doctor, capsys, include):
    state = Path.home() / '.local/share/jail/env-projects'
    project = Path.home() / 'p'
    project.mkdir()
    (state / 'abcd/relay').mkdir(parents=True)
    (state / 'abcd/ssh_config').write_text('Host jail-env-abcd\n')
    (state / 'abcd/relay/project').write_text(str(project) + '\n')
    settings = Path.home() / '.claude/settings.json'
    settings.parent.mkdir(parents=True)
    settings.write_text(json.dumps({'sshConfigs': [{'id': 'jail-env-abcd'}]}))
    (Path.home() / '.ssh').mkdir()
    (Path.home() / '.ssh/config').write_text(include.format(state=state) + '\n')
    doctor('--json')
    assert results(capsys)['desktop apps'] == 'fail'


def test_a_desktop_entry_without_project_metadata_fails(doctor, capsys):
    state = Path.home() / '.local/share/jail/env-projects'
    (state / 'abcd').mkdir(parents=True)
    (state / 'abcd/ssh_config').write_text('Host jail-env-abcd\n')
    settings = Path.home() / '.claude/settings.json'
    settings.parent.mkdir(parents=True)
    settings.write_text(json.dumps({'sshConfigs': [{'id': 'jail-env-abcd'}]}))
    (Path.home() / '.ssh').mkdir()
    (Path.home() / '.ssh/config').write_text(f'Include "{state}/*/ssh_config"\n')
    doctor('--json')
    assert results(capsys)['desktop apps'] == 'fail'


def test_doctor_says_where_jail_update_gets_new_versions(doctor, jail, monkeypatch, capsys):
    """After moving an install to another repository with jail setup --from, one command shows that jail update
    now follows it."""
    import install
    monkeypatch.setattr(install, 'installed', lambda root: True)
    monkeypatch.setattr(install, 'current_name', lambda: 'abc')
    record = {'path': '/src/jail', 'branch': 'main', 'commit': 'f' * 40,
              'url': 'https://github.com/example/jail.git', 'upstream_branch': 'main'}
    monkeypatch.setattr(install, 'recorded_source', lambda name: record)
    doctor('--json')
    rows = {r['check']: r for r in json.loads(capsys.readouterr().out)['runtime']}
    assert rows['updates']['status'] == 'ok'
    assert 'main at https://github.com/example/jail.git' in rows['updates']['detail'] and 'ffffffffffff' in rows['updates']['detail']
    del record['url']
    doctor('--json')
    rows = {r['check']: r for r in json.loads(capsys.readouterr().out)['runtime']}
    assert rows['updates']['status'] == 'fail' and 'no upstream branch' in rows['updates']['detail']
    record['unsupported_upstream'] = True
    doctor('--json')
    rows = {r['check']: r for r in json.loads(capsys.readouterr().out)['runtime']}
    assert rows['updates']['status'] == 'fail' and 'jail setup --from' in rows['updates']['detail']


def test_a_long_profile_name_keeps_a_gap_before_its_detail(doctor, capsys):
    (Path.home() / '.local/share/jail/homes/jail-mac-test').mkdir(parents=True)
    doctor()
    line = next(l for l in capsys.readouterr().out.splitlines() if 'jail-mac-test: claude' in l)
    assert 'jail-mac-test: claude  ' in line


def test_interrupted_update_explains_how_to_finish_an_active_install(jail, checkout, tmp_path, monkeypatch, capsys):
    work, upstream = checkout
    install = jail.install
    old = git(work, 'rev-parse', 'HEAD')[:12]
    (install.controller_dir() / old).mkdir(parents=True)
    install.point_current(old)
    install.record_source(old, install.checkout_source(work))
    push_upstream_change(upstream, tmp_path)

    def interrupt_after_switch(args):
        new = args.commit[:12]
        (install.controller_dir() / new).mkdir()
        install.record_source(new, {**args.record, 'commit': args.commit})
        install.switch_controller(new)
        raise KeyboardInterrupt

    monkeypatch.setattr(jail.launcher, 'staged_setup', interrupt_after_switch)
    with pytest.raises(KeyboardInterrupt):
        update(jail, '--yes')
    assert 'run jail setup to finish the active installation' in capsys.readouterr().err
    assert update(jail, '--yes') == 0
    assert 'up to date' in capsys.readouterr().err

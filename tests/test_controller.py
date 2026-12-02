"""The host runs a protected, installed copy of Jail; a checkout inside a writable project can't change it."""
from pathlib import Path
import importlib
import importlib.util
import json
import os
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load(name, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    spec = importlib.util.spec_from_file_location(name, ROOT / 'containers' / (name + '.py'))
    loaded = importlib.util.module_from_spec(spec); spec.loader.exec_module(loaded)
    return loaded


@pytest.fixture(scope='module')
def checkout_template(tmp_path_factory):
    """Pre-built committed Jail checkout template built once per module."""
    base = tmp_path_factory.mktemp('controller-checkout')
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
    repo = base / 'jail'
    repo.mkdir()
    files = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z'], capture_output=True, text=True, check=True).stdout.split('\0')
    for f in filter(None, files):
        src = ROOT / f
        if src.is_file():
            (repo / f).parent.mkdir(parents=True, exist_ok=True)
            (repo / f).write_bytes(src.read_bytes())
            (repo / f).chmod(src.stat().st_mode & 0o777)
    for args in (['init', '-q'], ['add', '-A'], ['commit', '-qm', 'snapshot']):
        subprocess.run(['git', '-C', str(repo), *args], check=True, capture_output=True, env=env)
    return repo


@pytest.fixture
def checkout(tmp_path, monkeypatch, checkout_template):
    """A committed Jail checkout with this tree's tracked files."""
    for k, v in (('GIT_AUTHOR_NAME', 't'), ('GIT_AUTHOR_EMAIL', 't@e'), ('GIT_COMMITTER_NAME', 't'), ('GIT_COMMITTER_EMAIL', 't@e')):
        monkeypatch.setenv(k, v)
    (tmp_path / 'projects').mkdir()
    repo = tmp_path / 'projects/jail'
    shutil.copytree(checkout_template, repo, symlinks=True)
    return repo


def commit(repo, message):
    subprocess.run(['git', '-C', str(repo), 'commit', '-qam', message], check=True, capture_output=True)


def test_editing_the_checkout_cannot_change_what_the_host_runs(checkout, monkeypatch):
    """Mandatory regression 1: an agent editing the checkout (inside a writable project) changes nothing installed."""
    launcher = load('launcher', monkeypatch)
    target = launcher.install_controller(checkout)
    launcher.link_command()
    jail = Path.home() / '.local/bin/jail'
    assert jail.resolve().is_relative_to(target) and not jail.resolve().is_relative_to(checkout)
    before = (target / 'containers/jail_env.py').read_bytes()
    (checkout / 'containers/jail_env.py').write_text('raise SystemExit("tampered")\n')
    (checkout / 'containers/codex-seccomp.json').write_text('{}')
    assert (target / 'containers/jail_env.py').read_bytes() == before
    result = subprocess.run([str(jail), '--help'], capture_output=True, text=True, env={'PATH': '/usr/bin:/bin', 'HOME': str(Path.home())})
    assert result.returncode == 0 and 'desktop apps' in result.stdout
    # The installed files can't be edited in place either.
    with pytest.raises(PermissionError):
        (target / 'containers/jail_env.py').write_text('x')


def test_install_takes_committed_source_only_unless_dirty_is_allowed(checkout, monkeypatch):
    launcher = load('launcher', monkeypatch)
    (checkout / 'README.md').write_text('uncommitted\n')
    with pytest.raises(ValueError, match='uncommitted changes'):
        launcher.install_controller(checkout)
    target = launcher.install_controller(checkout, allow_dirty=True)
    assert '-dirty-' in target.name and (target / 'README.md').read_text() == 'uncommitted\n'
    with pytest.raises(ValueError, match='not a Jail git checkout'):  # --from names the checkout's top folder
        launcher.install_controller(checkout / 'containers')
    elsewhere = checkout.parent / 'other-repo'; elsewhere.mkdir()
    subprocess.run(['git', 'init', '-q', str(elsewhere)], check=True)
    with pytest.raises(ValueError, match='is not a Jail checkout'):
        launcher.install_controller(elsewhere)
    plain = checkout.parent / 'plain'; plain.mkdir()
    with pytest.raises(ValueError, match='not a Jail git checkout'):
        launcher.install_controller(plain)


def test_installing_from_a_checkout_never_runs_its_git_config(checkout, monkeypatch, tmp_path):
    """The checkout may sit in a project an agent can write, so its Git config is the
    agent's. Planted there: a core.fsmonitor command, a clean filter for every file, and a promisor remote
    whose core.sshCommand a lazy fetch would run, set off by a replace ref to a missing object. Installing
    (clean, refused and --allow-dirty) and recording the source, as jail setup does, must run none of them."""
    launcher = load('launcher', monkeypatch)
    ran = tmp_path / 'ran'
    git = lambda *a: subprocess.run(['git', '-C', str(checkout), *a], check=True, capture_output=True)
    git('config', 'core.fsmonitor', f'echo fsmonitor >> {ran}; false')
    git('config', 'filter.planted.clean', f'echo filter >> {ran}; cat')
    (checkout / '.gitattributes').write_text('* filter=planted\n')
    git('add', '.gitattributes'); commit(checkout, 'attributes')
    head = subprocess.run(['git', '-C', str(checkout), 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    for key, value in (('core.repositoryformatversion', '1'), ('extensions.partialClone', 'origin'),
                       ('remote.origin.url', 'ssh://example.invalid/jail.git'), ('remote.origin.promisor', 'true'),
                       ('core.sshCommand', f'echo ssh >> {ran}; false')):
        git('config', key, value)
    (checkout / '.git/refs/replace').mkdir(parents=True)
    (checkout / '.git/refs/replace' / head).write_text('1' * 40 + '\n')  # an object nobody has
    ran.unlink(missing_ok=True)  # adding and committing ran the first two; from here on, only Jail runs Git
    target = launcher.install_controller(checkout)
    launcher.record_source(target.name, importlib.import_module('install').checkout_source(checkout))
    (checkout / 'README.md').write_text('changed\n')
    with pytest.raises(ValueError, match='uncommitted changes'):
        launcher.install_controller(checkout)
    target = launcher.install_controller(checkout, allow_dirty=True)
    launcher.record_source(target.name, importlib.import_module('install').checkout_source(checkout))
    assert not ran.exists(), ran.read_text()
    assert launcher.recorded_source(target.name)['commit'] == head


def test_setup_runs_git_only_in_jails_own_mirror(checkout, monkeypatch, tmp_path):
    """Every Git command that staging and recording the source run is in Jail's mirror, never the checkout."""
    launcher = load('launcher', monkeypatch)
    log, wrapper = tmp_path / 'git.log', tmp_path / 'wrapper'
    wrapper.mkdir()
    (wrapper / 'git').write_text(f'#!/bin/sh\necho "$PWD|$*" >> {log}\nexec {shutil.which("git")} "$@"\n')
    (wrapper / 'git').chmod(0o755)
    monkeypatch.setenv('PATH', f'{wrapper}:{os.environ["PATH"]}')
    for dirty in (False, True):
        target = launcher.install_controller(checkout, allow_dirty=dirty)
        launcher.record_source(target.name, importlib.import_module('install').checkout_source(checkout))
        (checkout / 'README.md').write_text('changed\n')
    mirror = importlib.import_module('install').mirror_dir()
    calls = log.read_text().splitlines()
    assert calls
    for cwd, args in (call.split('|', 1) for call in calls):
        if args.endswith(f'init -q --bare --template= {mirror}'):
            assert Path(cwd) == mirror.parent
        else:
            assert Path(cwd) == mirror and args.startswith(f'--git-dir {mirror} ')


def test_staged_changes_and_executable_bits_count_as_uncommitted(checkout, monkeypatch):
    """git status counted these, so the hashing that replaced it must too: a staged new file is installed
    with --allow-dirty and refused without it, and so are a staged removal and an executable-bit change."""
    launcher = load('launcher', monkeypatch)
    git = lambda *a: subprocess.run(['git', '-C', str(checkout), *a], check=True, capture_output=True)
    (checkout / 'containers/added.py').write_text('ADDED = 1\n')
    git('add', 'containers/added.py')
    with pytest.raises(ValueError, match='uncommitted changes .*containers/added.py'):
        launcher.install_controller(checkout)
    target = launcher.install_controller(checkout, allow_dirty=True)
    assert (target / 'containers/added.py').read_text() == 'ADDED = 1\n'
    commit(checkout, 'added')
    launcher.install_controller(checkout)  # clean again
    git('rm', '-q', '--cached', 'containers/added.py')  # still on disk, but no longer tracked
    with pytest.raises(ValueError, match='uncommitted changes .*containers/added.py'):
        launcher.install_controller(checkout)
    assert not (launcher.install_controller(checkout, allow_dirty=True) / 'containers/added.py').exists()
    git('add', 'containers/added.py')
    (checkout / 'README.md').chmod(0o755)
    with pytest.raises(ValueError, match='uncommitted changes .*README.md'):
        launcher.install_controller(checkout)
    target = launcher.install_controller(checkout, allow_dirty=True)
    assert (target / 'README.md').stat().st_mode & 0o111


def test_the_folder_setup_runs_from_changes_nothing(checkout, monkeypatch):
    """jail setup --from may run from inside the checkout; a clean install stays clean, and a staged file
    outside the current folder is still found (Git would read the index relative to the current folder)."""
    launcher = load('launcher', monkeypatch)
    monkeypatch.chdir(checkout / 'containers')
    launcher.install_controller(checkout)
    (checkout / 'added.md').write_text('added\n')
    subprocess.run(['git', '-C', str(checkout), 'add', 'added.md'], check=True)
    with pytest.raises(ValueError, match='uncommitted changes .*added.md'):
        launcher.install_controller(checkout)
    assert (launcher.install_controller(checkout, allow_dirty=True) / 'added.md').read_text() == 'added\n'


def test_installs_from_a_worktree_with_packed_refs(checkout, monkeypatch, tmp_path):
    """HEAD, refs and config are read as files: a worktree keeps them in two Git folders, and refs may be packed."""
    launcher = load('launcher', monkeypatch)
    git = lambda *a: subprocess.run(['git', '-C', str(checkout), *a], check=True, capture_output=True)
    git('config', 'remote.origin.url', 'https://example.invalid/jail.git')
    git('worktree', 'add', '-q', '-b', 'feature', str(tmp_path / 'worktree'))
    git('config', 'branch.feature.remote', 'origin'); git('config', 'branch.feature.merge', 'refs/heads/main')
    git('pack-refs', '--all')
    head = subprocess.run(['git', '-C', str(checkout), 'rev-parse', 'feature'], capture_output=True, text=True).stdout.strip()
    target = launcher.install_controller(tmp_path / 'worktree')
    assert target.name == head[:12]
    launcher.record_source(target.name, importlib.import_module('install').checkout_source(tmp_path / 'worktree'))
    recorded = launcher.recorded_source(target.name)
    assert (recorded['branch'], recorded['commit'], recorded['url'], recorded['upstream_branch']) == (
        'feature', head, 'https://example.invalid/jail.git', 'main')


def test_installs_from_a_shallow_clone(checkout, monkeypatch, tmp_path, capsys):
    """CI and a quick clone have one commit and no parents; nothing setup reads may need them."""
    launcher = load('launcher', monkeypatch)
    (checkout / 'README.md').write_text('two\n'); commit(checkout, 'second commit')
    shallow = tmp_path / 'shallow'
    subprocess.run(['git', 'clone', '-q', '--depth=1', f'file://{checkout}', str(shallow)], check=True)
    target = launcher.install_controller(shallow)
    assert (target / 'README.md').read_text() == 'two\n' and '(second commit)' in capsys.readouterr().err


def test_updates_keep_one_previous_installation_for_rollback(checkout, monkeypatch):
    launcher = load('launcher', monkeypatch)
    first = launcher.install_controller(checkout)
    (checkout / 'README.md').write_text('two\n'); commit(checkout, 'two'); second = launcher.install_controller(checkout)
    (checkout / 'README.md').write_text('three\n'); commit(checkout, 'three'); third = launcher.install_controller(checkout)
    current = launcher.controller_dir() / 'current'
    assert current.resolve() == third and second.exists() and not first.exists()
    assert launcher.rollback_controller() == 0 and current.resolve() == second


def test_links_move_off_old_checkout_links_but_leave_other_commands(checkout, tmp_path, monkeypatch, capsys):
    launcher = load('launcher', monkeypatch)
    launcher.install_controller(checkout)
    bindir = Path.home() / '.local/bin'; bindir.mkdir(parents=True)
    (bindir / 'jail').symlink_to(checkout / 'bin/jail')  # a link into a checkout
    (bindir / 'jail-env').symlink_to(launcher.controller_dir() / 'current/bin/jail-env')  # an earlier version's
    (bindir / 'other').write_text('#!/bin/sh\necho mine\n')
    launcher.link_command()
    assert os.readlink(bindir / 'jail') == str(launcher.controller_dir() / 'current/bin/jail')
    assert not (bindir / 'jail-env').is_symlink() and (bindir / 'other').read_text() == '#!/bin/sh\necho mine\n'


def test_commands_never_relink_to_a_checkout(project, monkeypatch, capsys):
    launcher = load('launcher', monkeypatch)
    monkeypatch.setattr(launcher.sys, 'argv', ['jail', 'claude', str(project), '--dry-run'])
    assert launcher.main() == 0 and not (Path.home() / '.local/bin/jail').exists()
    monkeypatch.setattr(launcher, 'engine', lambda: (_ for _ in ()).throw(ValueError('stop')))
    monkeypatch.setattr(launcher.sys, 'argv', ['jail', 'build'])
    with pytest.raises(ValueError, match='stop'):
        launcher.main()
    assert not (Path.home() / '.local/bin/jail').exists()
    assert 'run jail setup to install a protected copy' in capsys.readouterr().err


def test_every_entry_point_applies_the_same_project_check(tmp_path, monkeypatch, fake_engine):
    """Mandatory regression 3: one-off launches, inputs and the shared container all refuse the same folders."""
    launcher = load('launcher', monkeypatch); jail_env = load('jail_env', monkeypatch)
    creds = tmp_path / 'creds'; (creds / '.ssh').mkdir(parents=True)
    deep = tmp_path / 'deep'; (deep / 'tools/vendor/.aws').mkdir(parents=True)  # not only at the top level
    clean = tmp_path / 'clean'; clean.mkdir()  # the project the --input cases use
    data = launcher.data_dir(); data.mkdir(parents=True)
    for bad, message in ((creds, 'credential directory'), (deep, r'credential directory \(tools/vendor/.aws\)'),
                         (Path.home(), 'home directory'),
                         (data.parent, "overlaps Jail's host-only state"), (data / 'homes', "overlaps Jail's host-only state")):
        bad.mkdir(parents=True, exist_ok=True)
        with pytest.raises(ValueError, match=message):
            launcher.plan('claude', bad)
        with pytest.raises(ValueError, match=message):
            launcher.plan('claude', clean, inputs=[bad])
        with pytest.raises(ValueError, match=message):
            jail_env.main(['start', '--project', str(bad)])


def test_nested_credential_folders_are_found_in_any_case_but_files_and_symlinks_pass(tmp_path, monkeypatch):
    launcher = load('launcher', monkeypatch)
    outside = tmp_path / 'outside'; (outside / 'creds').mkdir(parents=True)
    alias = tmp_path / 'alias'; (alias / 'tools/.AWS').mkdir(parents=True)  # the same folder as .aws on macOS
    with pytest.raises(ValueError, match=r'credential directory \(tools/.AWS\)'):
        launcher.workspace(alias)
    fine = tmp_path / 'fine'; (fine / 'docs').mkdir(parents=True)
    (fine / 'docs/.aws').write_text('a file named like the folder\n')
    (fine / '.kube').write_text('at the top level too\n')
    (fine / 'link').mkdir(); (fine / 'link/.ssh').symlink_to(outside / 'creds')  # not followed in the container
    (fine / '.gnupg').symlink_to(outside / 'creds')
    assert launcher.workspace(fine) == fine.resolve()


def test_a_credential_folder_itself_its_contents_and_credential_files_are_refused(tmp_path, monkeypatch):
    """Only folders inside the selected one were checked, by single names. Now the selected
    folder itself and its parents count, and so do file inputs, configuration mounts, ~/.config/gcloud and the
    credential files .netrc, .git-credentials and .docker/config.json, in any case, at any depth."""
    launcher = load('launcher', monkeypatch); jail_env = load('jail_env', monkeypatch)
    clean = tmp_path / 'clean'; clean.mkdir()
    ssh = tmp_path / 'home-like/.ssh'; (ssh / 'sub').mkdir(parents=True); (ssh / 'id_ed25519').write_text('key\n')
    gcloud = tmp_path / 'home-like/.config/gcloud'; gcloud.mkdir(parents=True)
    (gcloud / 'credentials.db').write_text('x')
    for folder in (ssh, ssh / 'sub', gcloud, tmp_path / 'home-like/.config'):
        with pytest.raises(ValueError, match='credential'):
            launcher.workspace(folder)
        with pytest.raises(ValueError, match='credential'):
            launcher.plan('claude', clean, inputs=[folder])
    for folder in (ssh, ssh / 'sub', gcloud):
        with pytest.raises(ValueError, match='Settings folder is or sits inside a host credential'):
            launcher.plan('claude', clean, settings=folder)
    # --settings-dir mounts only the two files Jail seeds a profile from, never the folder (~/.claude holds sign-ins).
    claude = tmp_path / 'host-claude'; claude.mkdir()
    for name in ('settings.json', '.credentials.json', 'history.jsonl'):
        (claude / name).write_text('{}\n')
    mounts = launcher.plan('claude', clean, settings=claude)['services']['agent']['volumes']
    assert [(m['source'], m['target']) for m in mounts if m['target'].startswith('/run/selected-profile')] == [
        (str(claude / 'settings.json'), '/run/selected-profile/settings.json')]
    for file in (ssh / 'id_ed25519', gcloud / 'credentials.db'):
        with pytest.raises(ValueError, match='Input is or sits inside a host credential'):
            launcher.plan('claude', clean, inputs=[file])
        with pytest.raises(ValueError, match='Configuration input is or sits inside a host credential'):
            launcher.plan('claude', clean, provider_env=file)
        with pytest.raises(ValueError, match='Configuration input is or sits inside a host credential'):
            launcher.plan('claude', clean, ca=file)
    (Path.home() / '.config/jail').mkdir(parents=True)
    (Path.home() / '.config/jail/config.toml').write_text(f'version = 1\n[profiles.w]\nca_file = "{ssh / "id_ed25519"}"\n')
    with pytest.raises(ValueError, match='credential'):
        jail_env.provider_files('w')  # the same file, as a profile setting the shared container mounts
    for planted in ('.netrc', '.GIT-CREDENTIALS', 'tools/.docker/config.json', '.config/gh/hosts.yml',
                    'vendor/.cargo/credentials.toml', '.codex/auth.json', '.claude/.credentials.json'):
        project = tmp_path / ('with-' + planted.replace('/', '-'))
        (project / planted).parent.mkdir(parents=True, exist_ok=True); (project / planted).write_text('secret\n')
        with pytest.raises(ValueError, match=r'credential (file|directory) \('):
            launcher.workspace(project)
        with pytest.raises(ValueError, match='credential'):
            launcher.plan('claude', clean, inputs=[project / planted])
    fine = tmp_path / 'fine'; (fine / 'docs').mkdir(parents=True)
    (fine / 'docs/config.json').write_text('{}')  # only .docker/config.json counts
    (fine / 'gcloud').mkdir()  # only .config/gcloud counts
    assert launcher.workspace(fine) == fine.resolve()


def test_a_symlinked_home_credential_folder_is_refused_by_identity(tmp_path, monkeypatch):
    """~/.ssh may be a symlink to a folder whose own name says nothing; that folder is still refused."""
    launcher = load('launcher', monkeypatch)
    keys = tmp_path / 'vault/keys'; (keys / 'work').mkdir(parents=True)
    (Path.home() / '.ssh').symlink_to(keys)
    for path in (keys, keys / 'work'):
        with pytest.raises(ValueError, match='host credential folder'):
            launcher.workspace(path)
    with pytest.raises(ValueError, match=r'credential directory \(keys\)'):
        launcher.workspace(tmp_path / 'vault')  # a project containing it


@pytest.mark.skipif(os.geteuid() == 0, reason='root can list a folder whatever its permissions')
def test_a_folder_that_cant_be_listed_is_refused(tmp_path, monkeypatch):
    """It could hide a credential folder that is still reachable by its path (a folder with mode 0711), or one
    the agent could make readable again inside the container."""
    launcher = load('launcher', monkeypatch)
    hidden = tmp_path / 'hidden'; (hidden / 'tools/.aws').mkdir(parents=True)
    (hidden / 'tools').chmod(0)
    try:
        with pytest.raises(ValueError, match='Cannot check every folder'):
            launcher.workspace(hidden)
    finally:
        (hidden / 'tools').chmod(0o755)


def test_rootful_or_non_linux_engines_are_refused(fake_engine, monkeypatch):
    launcher = load('launcher', monkeypatch)
    ids = {
        'uidmap': [{'container_id': 0, 'host_id': 501, 'size': 1}, {'container_id': 1, 'host_id': 100000, 'size': 65536}],
        'gidmap': [{'container_id': 0, 'host_id': 501, 'size': 1}, {'container_id': 1, 'host_id': 100000, 'size': 65536}],
    }
    fake_engine.reply(stdout=json.dumps({'host': {'os': 'linux', 'security': {'rootless': True}, 'idMappings': ids}}))
    launcher.engine()
    fake_engine.reply(stdout=json.dumps({'host': {'os': 'linux', 'security': {'rootless': False}, 'idMappings': ids}}))
    with pytest.raises(ValueError, match='rootless Podman'):
        launcher.engine()
    fake_engine.reply(stdout=json.dumps({'host': {'os': 'darwin', 'security': {'rootless': True}, 'idMappings': ids}}))
    with pytest.raises(ValueError, match='Linux Podman'):
        launcher.engine()


def test_desktop_proxy_command_survives_updates(checkout, tmp_path, monkeypatch):
    """The desktop apps' ProxyCommand goes through controller/current, not a snapshot that a later update prunes."""
    launcher = load('launcher', monkeypatch)
    target = launcher.install_controller(checkout)
    monkeypatch.syspath_prepend(str(target / 'containers'))
    monkeypatch.delitem(__import__('sys').modules, 'launcher', raising=False)  # import the installed launcher
    spec = importlib.util.spec_from_file_location('installed_jail_env', target / 'containers/jail_env.py')
    env = importlib.util.module_from_spec(spec); spec.loader.exec_module(env)
    command = env.proxy_command(tmp_path / 'p', tmp_path / 'state')
    assert str(launcher.controller_dir() / 'current/containers/jail_env.py') in command and target.name not in command



def test_case_aliases_and_symlinked_parents_are_caught(tmp_path,monkeypatch):
    monkeypatch.setenv('HOME',str(tmp_path/'home'));(tmp_path/'home').mkdir()
    launcher=load('launcher',monkeypatch)
    repo=tmp_path/'repo';(repo/'config').mkdir(parents=True)
    (tmp_path/'home/.config').symlink_to(repo/'config')  # ~/.config lives inside the project; ~/.config/jail not created yet
    with pytest.raises(ValueError,match='host-only state'):launcher.workspace(repo)
    # Same folder reached under another spelling (what a case-insensitive filesystem allows): identity, not text, decides.
    data=launcher.data_dir();data.mkdir(parents=True)
    alias=tmp_path/'alias';alias.symlink_to(data.parent)
    with pytest.raises(ValueError,match='host-only state'):launcher.outside_protected(alias.resolve())
    assert launcher.overlaps(data,data) and not launcher.overlaps(repo,tmp_path/'home/.local')


def test_profile_home_may_not_overlap_the_state_root(tmp_path,monkeypatch):
    jail_env=load('jail_env',monkeypatch)
    state=tmp_path/'external/homes';state.mkdir(parents=True)
    with pytest.raises(ValueError,match='overlaps the state root'):jail_env.home_dir(state,'anything')
    ok=tmp_path/'elsewhere/state';ok.mkdir(parents=True)
    assert jail_env.home_dir(ok,'default')==tmp_path/'elsewhere/homes/default'


def test_mixed_case_spelling_is_caught_on_case_insensitive_filesystems(tmp_path,monkeypatch):
    probe=tmp_path/'CaseProbe';probe.mkdir()
    if not (tmp_path/'caseprobe').exists():pytest.skip('needs a case-insensitive filesystem')
    monkeypatch.setenv('HOME',str(tmp_path/'home'));(tmp_path/'home').mkdir()
    launcher=load('launcher',monkeypatch)
    (tmp_path/'home/.config/jail').mkdir(parents=True)
    shouty=tmp_path/'home/.CONFIG/JAIL'
    assert shouty.exists()  # same folder, different spelling
    with pytest.raises(ValueError,match='host-only state'):launcher.outside_protected(Path(str(shouty)),'Configuration input')

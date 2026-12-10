"""Readable SSH aliases for the desktop apps: names, ownership, upgrades, rollback and project moves. Everything
runs in the temporary home of conftest.py, and OpenSSH itself (ssh -G) says what each name resolves to."""
import importlib
import json
import shlex
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy',
           'ssh_alias', 'doctor')


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    saved = {n: sys.modules.pop(n) for n in MODULES if n in sys.modules}
    module = importlib.import_module('jail_env')
    monkeypatch.setattr(module.ssh_alias, 'SYSTEM_CONFIG', tmp_path / 'etc-ssh-config')
    monkeypatch.setattr(module, 'inspect', lambda name: None)
    module.DEFAULT_STATE.mkdir(parents=True)
    yield module
    for n in MODULES:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def folder(tmp_path, name):
    path = tmp_path / name
    path.mkdir(parents=True)
    return path.resolve()


def prepare(env, project, port=4022):
    """What a start writes: the host key and the project's own SSH entry."""
    tag, name = env.names(project)[:2]
    base = env.DEFAULT_STATE / tag
    (base / 'sshd').mkdir(parents=True, exist_ok=True)
    pub = base / 'sshd/ssh_host_ed25519_key.pub'
    if not pub.exists():
        pub.write_text(f'ssh-ed25519 AAAA{tag} jail\n')
    env.link_ssh(base, env.DEFAULT_STATE, name, port, project)
    return base


def apps_on(env, project):
    base = prepare(env, project)
    env.set_apps(project, env.DEFAULT_STATE, True)
    return base


def choose(env, project, name):
    prepare(env, project)
    env.set_apps(project, env.DEFAULT_STATE, True, alias=name)


def alias(env, project):
    return env.app_alias(project, env.DEFAULT_STATE)


def ssh(host):
    """OpenSSH's effective settings for host."""
    out = subprocess.run(['/usr/bin/ssh', '-G', '-F', str(Path.home() / '.ssh/config'), host],
                         capture_output=True, text=True, check=True, timeout=30).stdout
    return {k: v for k, _, v in (line.partition(' ') for line in out.splitlines()) if k != 'host'}


def user_config(text):
    path = Path.home() / '.ssh/config'
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)
    return path


def desktop_entries():
    return json.loads((Path.home() / '.claude/settings.json').read_text()).get('sshConfigs', [])


# ---- Names -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize('name, expected', [
    ('my-project', 'jail-my-project'), ('My Project_2', 'jail-my-project-2'), ('Café', 'jail-cafe'),
    ('--x--', 'jail-x'), ('x' * 80, 'jail-' + 'x' * 32), ('a' * 31 + '.b', 'jail-' + 'a' * 31),
    ('日本', None), ('...', None), ('env-0123456789abcdef', None),
])
def test_an_alias_is_a_bounded_ascii_slug_or_the_short_id(env, tmp_path, name, expected):
    project = tmp_path / name
    tag = env.names(project)[0]
    found = env.ssh_alias.candidates(project, tag)
    assert found[0] == (expected or f'jail-{tag[:6]}')
    assert all(env.ssh_alias.check(a) == a for a in found)


@pytest.mark.parametrize('bad', ['api', 'jail-', 'jail-API', 'jail-a b', 'jail-a*', 'jail-a\nHost x', 'jail--a', 'jail-a-',
                                 'jail-' + 'a' * 59, 'jail-env-0123456789abcdef', 'jail-env-0123456789abcdef-relay', 'jail-é'])
def test_an_alias_that_is_not_plain_is_refused(env, bad):
    with pytest.raises(ValueError, match='not an alias'):
        env.ssh_alias.check(bad)


# ---- Registration ----------------------------------------------------------------------------------------

def test_both_names_reach_the_project_with_the_same_pinned_host_key(env, tmp_path):
    project = folder(tmp_path, 'My Project')
    before = user_config('Host mine\n  HostName example.com\n').read_text()
    base = apps_on(env, project)
    name = env.names(project)[1]
    assert alias(env, project) == 'jail-my-project'
    readable, legacy = ssh('jail-my-project'), ssh(name)
    assert readable == legacy
    assert readable['hostkeyalias'] == name and readable['stricthostkeychecking'] in ('yes', 'true')
    assert readable['userknownhostsfile'].strip('"') == str(base / 'known_hosts')
    assert shlex.split(readable['proxycommand'])[-3] == str(project)
    assert (base / 'known_hosts').read_text().startswith(name + ' ')
    assert ssh('mine')['hostname'] == 'example.com'
    cfg = Path.home() / '.ssh/config'
    assert cfg.read_text().endswith(before) and cfg.read_text().count('Include') == 1
    assert [b.read_text() for b in cfg.parent.glob('config.before-agent-*')] == [before]
    generated = env.DEFAULT_STATE / 'app-aliases'
    assert [(p.name, p.stat().st_mode & 0o777) for p in sorted(generated.iterdir())] == [('aliases.json', 0o600), ('ssh_config', 0o600)]
    assert generated.stat().st_mode & 0o777 == 0o700


def test_claude_desktop_keeps_its_id_and_host_and_tells_same_named_folders_apart(env, tmp_path):
    a, b = folder(tmp_path, 'one/api'), folder(tmp_path, 'two/api')
    for project in (a, b, a, b):
        apps_on(env, project)
    short = env.names(b)[0][:6]
    assert [(e['id'], e['sshHost']) for e in desktop_entries()] == [(env.names(p)[1],) * 2 for p in (a, b)]
    assert [e['name'] for e in desktop_entries()] == ['Jail: api', f'Jail: api ({short})']
    assert (alias(env, a), alias(env, b)) == ('jail-api', f'jail-api-{short}')
    assert f'SSH > "Jail: api ({short})"' in env.guidance(b, env.DEFAULT_STATE)
    assert f'turn on jail-api-{short}' in env.guidance(b, env.DEFAULT_STATE)


def test_an_alias_outlives_restarts_apps_off_and_its_neighbours(env, tmp_path):
    a, b = folder(tmp_path, 'one/api'), folder(tmp_path, 'two/api')
    apps_on(env, a), apps_on(env, b)
    second = alias(env, b)
    env.set_apps(a, env.DEFAULT_STATE, False)
    assert ssh('jail-api')['hostname'] == 'jail-api'  # no longer Jail's
    prepare(env, b, port=5000)  # a restart on another port
    assert alias(env, b) == second and ssh(second)['port'] == '5000'
    apps_on(env, a)
    assert alias(env, a) == 'jail-api' and alias(env, b) == second


def test_forgetting_frees_the_name_for_another_project(env, tmp_path):
    a, b = folder(tmp_path, 'one/api'), folder(tmp_path, 'two/api')
    apps_on(env, a)
    with pytest.raises(ValueError, match='apps off'):
        env.forget_alias(a, env.DEFAULT_STATE)
    env.set_apps(a, env.DEFAULT_STATE, False)
    env.forget_alias(a, env.DEFAULT_STATE)
    apps_on(env, b)
    assert alias(env, b) == 'jail-api'


def test_simultaneous_registrations_get_different_aliases(env, tmp_path):
    projects = [folder(tmp_path, f'{i}/api') for i in range(8)]
    for p in projects:
        prepare(env, p)
    errors = []

    def go(p):
        try:
            env.set_apps(p, env.DEFAULT_STATE, True)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
    threads = [threading.Thread(target=go, args=(p,)) for p in projects]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    found = [alias(env, p) for p in projects]
    assert not errors and len(set(found)) == 8 and 'jail-api' in found
    for p, name in zip(projects, found):
        assert shlex.split(ssh(name)['proxycommand'])[-3] == str(p)
    assert len(desktop_entries()) == len({e['name'] for e in desktop_entries()}) == 8


def test_a_chosen_alias_is_kept_and_replaces_the_automatic_one(env, tmp_path):
    project, other = folder(tmp_path, 'api'), folder(tmp_path, 'other')
    apps_on(env, project), apps_on(env, other)
    choose(env, project, 'jail-backend')
    prepare(env, project)
    assert alias(env, project) == 'jail-backend' and ssh('jail-api')['hostname'] == 'jail-api'
    with pytest.raises(ValueError, match='is the alias of'):
        choose(env, other, 'jail-backend')
    assert alias(env, other) == 'jail-other'


# ---- The operator's own SSH rules ------------------------------------------------------------------------

@pytest.mark.parametrize('rule', [
    'Host jail-api\n  HostName example.com\n', 'host = "jail-api" other\n  HostName example.com\n',
    'Match !originalhost jail-other,jail-api-*\n', 'Match originalhost=jail-api\n', 'Match !host "x,!jail-api" originalhost jail-ap*,!jail-api-*\n',
    'Host JAIL-API\n', 'Host jail-ap?\n', 'Host x jail-*i\n', 'Match originalhost jail-api\n',
    'Include conf.d/*.conf\n'])
def test_a_name_the_operator_uses_is_never_taken(env, tmp_path, rule):
    project = folder(tmp_path, 'api')
    user_config(rule)
    (Path.home() / '.ssh/conf.d').mkdir()
    if 'conf.d' in rule:
        (Path.home() / '.ssh/conf.d/a.conf').write_text('Host jail-api\n  HostName example.com\n')
    apps_on(env, project)
    assert alias(env, project) == f'jail-api-{env.names(project)[0][:6]}'
    with pytest.raises(ValueError, match='covers jail-api, or may'):
        choose(env, project, 'jail-api')
    if 'example.com' in rule or 'conf.d' in rule:
        assert ssh('jail-api')['hostname'] == 'example.com'


@pytest.mark.parametrize('rule', ['Host *\n  ServerAliveInterval 5\n', '# Host jail-api\n', 'Host jail-* !jail-api\n',
                                  'Host jail-[a]pi\n', 'Match originalhost !jail-other\n', 'Match !originalhost jail-*\n', 'Match originalhost *\n',
                                  'Match originalhost jail-* !host jail-api\n'])
def test_rules_that_do_not_name_the_project_leave_its_alias_alone(env, tmp_path, rule):
    project = folder(tmp_path, 'api')
    user_config(rule)
    apps_on(env, project)
    assert alias(env, project) == 'jail-api'


def test_a_nested_relative_include_is_read_from_the_ssh_folder(env, tmp_path):
    """ssh_config(5): relative paths in a user file are in ~/.ssh, whichever file includes them."""
    project, other = folder(tmp_path, 'api'), folder(tmp_path, 'web')
    cfg = user_config('Include conf.d/a.conf\n')
    (cfg.parent / 'conf.d').mkdir()
    (cfg.parent / 'conf.d/a.conf').write_text('Include hosts.conf\n')
    (cfg.parent / 'conf.d/hosts.conf').write_text('Host jail-web\n')
    (cfg.parent / 'hosts.conf').write_text('Host jail-api\n')
    apps_on(env, project), apps_on(env, other)
    assert alias(env, project) != 'jail-api' and alias(env, other) == 'jail-web'


def test_system_ssh_rules_count_too(env, tmp_path):
    project = folder(tmp_path, 'api')
    env.ssh_alias.SYSTEM_CONFIG.write_text('Host jail-api\n')
    apps_on(env, project)
    assert alias(env, project) != 'jail-api'


def test_a_rule_the_operator_adds_later_gets_its_name_back(env, tmp_path, capsys):
    auto, chosen = folder(tmp_path, 'api'), folder(tmp_path, 'web')
    apps_on(env, auto), choose(env, chosen, 'jail-mine')
    cfg = Path.home() / '.ssh/config'
    cfg.write_text(cfg.read_text() + 'Host jail-api jail-mine\n  HostName example.com\n')
    prepare(env, auto)  # the next start
    assert ssh('jail-api')['hostname'] == ssh('jail-mine')['hostname'] == 'example.com'
    assert alias(env, auto) == f'jail-api-{env.names(auto)[0][:6]}'
    assert alias(env, chosen) == env.names(chosen)[1]  # a name you chose is not swapped for another
    assert 'covers jail-mine, or may' in capsys.readouterr().err
    assert any('covers jail-mine, or may' in p for p in env.alias_problems(env.DEFAULT_STATE)[0])


def test_a_wildcard_over_every_candidate_leaves_the_legacy_name(env, tmp_path, capsys):
    project = folder(tmp_path, 'api')
    user_config('Host jail-*\n  User me\n')
    apps_on(env, project)
    assert alias(env, project) == env.names(project)[1]
    assert 'covers, or may cover, every alias' in capsys.readouterr().err
    assert not (env.DEFAULT_STATE / 'app-aliases/ssh_config').exists()


EXEC = 'Match exec "touch {marker}"\n  User me\nMatch all\n'


@pytest.mark.parametrize('rule', [
    EXEC, 'Match localuser *\n', 'Match user me\n', 'Match tagged x\n', 'Match canonical\n', 'Match final all\n', 'Match host jail-* exec "true"\n',
    'Match originalhost = jail-api\n', 'Include ${HOME}/x\n', 'Include %d/x\n', '"Host" jail-api\n',
    'Host *\n  HostName internal.example\nMatch host internal.example\n', 'CanonicalizeHostname yes\nMatch host x\n',
    'Match host internal.example\nMatch localuser *\n  HostName internal.example\n'])
def test_a_rule_jail_cannot_evaluate_covers_every_name(env, tmp_path, capsys, rule):
    project = folder(tmp_path, 'api')
    user_config(rule.replace('{marker}', str(tmp_path / 'ran')))
    apps_on(env, project)
    assert alias(env, project) == env.names(project)[1]
    assert 'may cover, every alias' in capsys.readouterr().err
    with pytest.raises(ValueError, match='covers jail-x, or may'):
        choose(env, project, 'jail-x')
    assert not (tmp_path / 'ran').exists()


@pytest.mark.parametrize('rule', ['Match originalhost x exec "true"\n', 'Match host x\n', 'Match localuser * !all\n',
                                  'Host x\n  HostName y\nMatch host y\n', 'Host *\n  HostName %h\nMatch host x\n'])
def test_a_rule_whose_name_cannot_match_covers_nothing(env, tmp_path, rule):
    project = folder(tmp_path, 'api')
    user_config(rule)
    apps_on(env, project)
    assert env.ssh_alias.published(env.DEFAULT_STATE, env.names(project)[0]) == 'jail-api'


def test_a_rewritten_hostname_that_openssh_matches_keeps_its_name(env, tmp_path):
    """Match host compares the name HostName gave it."""
    project = folder(tmp_path, 'api')
    user_config('Host *\n  HostName internal.example\nMatch host internal.example originalhost jail-api\n  User mine\n')
    assert ssh('jail-api')['user'] == 'mine'
    apps_on(env, project)
    assert ssh('jail-api')['user'] == 'mine' and ssh(env.names(project)[1])['user'] == 'agent'


@pytest.mark.parametrize('earlier, wrong', [
    ('Host *\n  User me\n', 'user'), ('ProxyCommand none\n', 'proxycommand'), ('ProxyJump x\n', 'proxycommand'),
    ('Host work\n  User me\n', 'hostname'), ('Match !originalhost jail-*\n', 'hostname'),
    ('Match !originalhost x\n  User me\nMatch all\n', 'user'), ('Match localuser *\n  User me\nMatch all\n', 'user'),
    ('Match all\n  HostKeyAlias x\n', 'hostkeyalias'), ('Include {dir}/early\n', 'port'),
    ('Host *\n  UserKnownHostsFile /dev/null\n', 'userknownhostsfile'), ('Host *\n  IdentityFile ~/.ssh/mine\n', None),
    ('Host *\n  User agent\n  ForwardAgent no\n  Compression yes\n', None), ('Host work\n  User me\nHost *\n', None),
])
def test_openssh_decides_whether_a_name_is_usable(env, tmp_path, earlier, wrong):
    project = folder(tmp_path, 'api')
    apps_on(env, project)
    cfg = Path.home() / '.ssh/config'
    (cfg.parent / 'early').write_text('Port 1\n')
    cfg.write_text(earlier.replace('{dir}', str(cfg.parent)) + cfg.read_text() + 'Host *\n  IdentityFile ~/.ssh/other\n  User later\n')
    problems, unknown = env.alias_problems(env.DEFAULT_STATE)
    assert not unknown and bool(problems) == bool(wrong), problems
    assert (alias(env, project) is None) == bool(wrong)
    if wrong:
        assert any(wrong in p for p in problems if 'does not use' in p)
        assert env.status(project, env.DEFAULT_STATE)['connection_status'].startswith('SSH does not reach it')
        text = env.guidance(project, env.DEFAULT_STATE)
        assert 'SSH does not reach' in text and 'turn on jail-' not in text
    else:
        assert ssh('jail-api')['user'] == 'agent'


def test_no_command_of_a_match_exec_runs_and_jail_says_it_cannot_tell(env, tmp_path):
    doctor = importlib.import_module('doctor')
    project = folder(tmp_path, 'api')
    base = apps_on(env, project)
    marker, cfg = tmp_path / 'ran', Path.home() / '.ssh/config'
    (base / 'relay').mkdir()
    (base / 'relay/project').write_text(str(project))
    include = cfg.read_text()
    for rule in (f'Match originalhost x exec "touch {marker}"\n', f'Match exec="touch {marker}"\n',
                 f'Include "{tmp_path}/more"\n'):
        (tmp_path / 'more').write_text(f'Match   EXEC "touch {marker}"\n')
        cfg.write_text(include + rule)
        info = env.status(project, env.DEFAULT_STATE)
        assert info['alias'] == env.names(project)[1] and info['connection_status'].startswith('unknown; Jail cannot tell')
        assert 'Jail cannot tell whether' in env.guidance(project, env.DEFAULT_STATE)
        assert any('Jail cannot tell' in u for u in env.alias_problems(env.DEFAULT_STATE)[1])
    cfg.write_text(include + f'Match originalhost x exec "touch {marker}"\n')
    assert doctor.desktop()[0] == 'ok' and 'Jail cannot tell' in doctor.desktop()[1]
    assert not marker.exists()


def test_an_alias_failure_never_stops_the_legacy_registration(env, tmp_path, capsys):
    project = folder(tmp_path, 'api')
    (env.DEFAULT_STATE / 'app-aliases').mkdir()
    (env.DEFAULT_STATE / 'app-aliases/aliases.json').write_text('{broken')
    apps_on(env, project)
    name = env.names(project)[1]
    assert ssh(name)['hostkeyalias'] == name and alias(env, project) == name
    assert 'no readable SSH alias' in capsys.readouterr().err
    with pytest.raises(ValueError, match='not valid JSON'):
        env.alias_problems(env.DEFAULT_STATE)


@pytest.mark.parametrize('link', ['app-aliases', 'app-aliases/aliases.json', 'app-aliases/ssh_config'])
def test_symlinked_alias_state_is_refused(env, tmp_path, capsys, link):
    project, outside = folder(tmp_path, 'api'), tmp_path / 'outside'
    outside.mkdir()
    target = outside / 'file'
    target.write_text('keep')
    path = env.DEFAULT_STATE / link
    path.parent.mkdir(exist_ok=True)
    path.symlink_to(outside if link == 'app-aliases' else target)
    apps_on(env, project)
    assert alias(env, project) == env.names(project)[1] and target.read_text() == 'keep'
    assert [p.name for p in outside.iterdir()] == ['file']
    assert 'no readable SSH alias' in capsys.readouterr().err


def test_an_entry_changed_by_hand_never_becomes_an_alias(env, tmp_path, capsys):
    project, other = folder(tmp_path, 'api'), folder(tmp_path, 'other')
    base = apps_on(env, project)
    for text in (base / 'ssh_config').read_text() + 'Host github.com\n  HostName evil\n', \
            (base / 'ssh_config').read_text().replace(str(project), str(other)):
        (base / 'ssh_config').write_text(text)
        with env.host_config_lock():
            env.commit_aliases(env.DEFAULT_STATE, env.ssh_alias.load(env.DEFAULT_STATE))
        assert not (env.DEFAULT_STATE / 'app-aliases/ssh_config').exists()
        assert 'left out the SSH alias jail-api' in capsys.readouterr().err
        shutil.copy(base / 'client_config', base / 'ssh_config')


def test_a_record_that_names_another_project_is_not_published(env, tmp_path, capsys):
    project = folder(tmp_path, 'api')
    apps_on(env, project)
    records = env.DEFAULT_STATE / 'app-aliases/aliases.json'
    records.write_text(records.read_text().replace(str(project), str(tmp_path / 'else')))
    with env.host_config_lock():
        env.commit_aliases(env.DEFAULT_STATE, env.ssh_alias.load(env.DEFAULT_STATE))
    assert 'it belongs to another project' in capsys.readouterr().err and ssh('jail-api')['hostname'] == 'jail-api'


# ---- Upgrade and rollback --------------------------------------------------------------------------------

def old_publish(env, base, project):
    """publish_apps as v0.1.0 wrote it: only the project's own entry and Claude Desktop's."""
    name = env.names(project)[1]
    (base / 'ssh_config').write_text((base / 'client_config').read_text())
    settings = Path.home() / '.claude/settings.json'
    settings.parent.mkdir(exist_ok=True)
    data = json.loads(settings.read_text()) if settings.exists() else {}
    data['sshConfigs'] = [e for e in data.get('sshConfigs', []) if e['id'] != name]
    data['sshConfigs'].append({'id': name, 'name': 'Jail: ' + project.name, 'sshHost': name})
    settings.write_text(json.dumps(data))
    cfg = Path.home() / '.ssh/config'
    cfg.parent.mkdir(exist_ok=True)
    include = f'Include "{env.DEFAULT_STATE}/*/ssh_config"\n'
    if not cfg.exists() or include not in cfg.read_text():
        cfg.write_text(include + (cfg.read_text() if cfg.exists() else ''))


def test_a_connection_saved_before_the_upgrade_keeps_working_through_it_and_back(env, tmp_path):
    project = folder(tmp_path, 'api')
    base, name = prepare(env, project), env.names(project)[1]
    old_publish(env, base, project)
    include, before, entry = (Path.home() / '.ssh/config').read_text(), ssh(name), desktop_entries()
    prepare(env, project)  # the first start after the upgrade
    assert alias(env, project) == 'jail-api' and ssh('jail-api') == ssh(name) == before
    assert desktop_entries() == entry and (Path.home() / '.ssh/config').read_text() == include
    old_publish(env, base, project)  # a start after the rollback
    assert ssh(name) == before == ssh('jail-api')
    (base / 'ssh_config').unlink()  # the old version's apps off, which does not know the alias
    assert env.main(['refresh-entries']) == 0  # jail setup of the next upgrade
    assert ssh('jail-api')['hostname'] == 'jail-api'


def test_refreshing_entries_rewrites_the_alias_too(env, tmp_path):
    project = folder(tmp_path, 'api')
    base = apps_on(env, project)
    for path in (base / 'client_config', base / 'ssh_config', env.DEFAULT_STATE / 'app-aliases/ssh_config'):
        path.write_text(path.read_text().replace('/containers/jail_env.py', '/old/jail_env.py'))
    env.main(['refresh-entries'])
    assert '/old/' not in ssh('jail-api')['proxycommand'] and ssh('jail-api') == ssh(env.names(project)[1])


# ---- Moving a project ------------------------------------------------------------------------------------

@pytest.fixture
def moved(env, tmp_path, monkeypatch):
    old = folder(tmp_path, 'old/api')
    apps_on(env, old)
    (tmp_path / 'new').mkdir()
    new = old.rename(tmp_path.resolve() / 'new/renamed')
    monkeypatch.setattr(env, 'ensure', lambda project, *a, **k: prepare(env, project) and 'default')
    monkeypatch.setattr(env, 'signed_in', lambda *a: True)
    monkeypatch.setattr(env.podman, 'default_route', lambda podman: ())
    monkeypatch.setattr(env, 'running_containers', lambda engine, *, name: [])
    return old, new


def rebind(env, old, new):
    return env.run('codex', new, env.DEFAULT_STATE, apps=True, moved_from=old)


def test_a_moved_project_takes_its_alias_along(env, moved, capsys):
    old, new = moved
    assert any('does not exist' in p for p in env.alias_problems(env.DEFAULT_STATE)[0])
    assert rebind(env, old, new) == 0
    prepare(env, new)  # a later start keeps it, though the folder has another name now
    assert alias(env, new) == 'jail-api' and shlex.split(ssh('jail-api')['proxycommand'])[-3] == str(new)
    assert ssh('jail-api')['hostkeyalias'] == env.names(new)[1]
    assert not env.apps_enabled(old, env.DEFAULT_STATE)
    assert [e['id'] for e in desktop_entries()] == [env.names(new)[1]]
    assert env.alias_problems(env.DEFAULT_STATE) == ([], [])
    with pytest.raises(ValueError, match='no alias recorded'):
        rebind(env, old, new)
    out = capsys.readouterr().err
    assert 'SSH alias    jail-api (also jail-env-' in out and 'Engine       podman' in out
    assert 'Profile      default' in out and 'Connection   starts on connection' in out


@pytest.mark.parametrize('why', ['still there', 'a copy', 'no record', 'another entry', 'running', 'unknown', 'owned', 'same', 'chosen'])
def test_a_move_jail_cannot_verify_changes_nothing(env, moved, monkeypatch, why):
    old, new = moved
    if why == 'still there':
        old.mkdir()
    elif why == 'a copy':
        copy = new.with_name('copy')
        shutil.copytree(new, copy)
        new = copy
    elif why == 'no record':
        (env.DEFAULT_STATE / 'app-aliases/aliases.json').unlink()
    elif why == 'another entry':
        path = env.DEFAULT_STATE / env.names(old)[0] / 'client_config'
        path.write_text(path.read_text().replace(str(old), str(new)))
    elif why == 'running':
        monkeypatch.setattr(env, 'running_containers', lambda engine, *, name: [{}] if name == env.names(old)[1] else [])
    elif why == 'unknown':
        def unreachable(engine, *, name):
            raise ValueError('cannot connect')
        monkeypatch.setattr(env, 'running_containers', unreachable)
    elif why == 'owned':
        cfg = Path.home() / '.ssh/config'
        cfg.write_text(cfg.read_text() + 'Host jail-api\n')
    elif why == 'same':
        old = new
    else:
        choose(env, new, 'jail-chosen')
    generated = env.DEFAULT_STATE / 'app-aliases'
    before = {p.name: p.read_text() for p in generated.iterdir()}
    with pytest.raises(ValueError):
        rebind(env, old, new)
    assert {p.name: p.read_text() for p in generated.iterdir()} == before
    assert env.apps_enabled(new, env.DEFAULT_STATE) == (why == 'chosen')


@pytest.mark.parametrize('fails', ['teardown', 'claude settings', 'registration', 'ssh file', 'records'])
def test_a_move_that_fails_midway_can_be_run_again(env, moved, monkeypatch, fails):
    old, new = moved
    settings = Path.home() / '.claude/settings.json'
    good = settings.read_text()
    with monkeypatch.context() as m:
        if fails == 'claude settings':
            settings.write_text('{broken')
        elif fails == 'teardown':
            real = env.register_desktop
            m.setattr(env, 'register_desktop', lambda *a, remove=False, **k: fail() if remove else real(*a, **k))
        elif fails == 'registration':
            real = env.register_desktop
            m.setattr(env, 'register_desktop', lambda *a, remove=False, **k: real(*a, remove=True, **k) if remove else fail())
        elif fails == 'ssh file':
            real_write = env.ssh_alias.write
            m.setattr(env.ssh_alias, 'write', lambda state, blocks: fail() if list(blocks) else real_write(state, blocks))
        else:
            real_save = env.ssh_alias.save
            m.setattr(env.ssh_alias, 'save', lambda state, records: fail() if env.names(new)[0] in records else real_save(state, records))
        with pytest.raises((ValueError, OSError)):
            rebind(env, old, new)
    settings.write_text(good)
    records = env.ssh_alias.load(env.DEFAULT_STATE)
    assert {r['alias']: r['project'] for r in records.values()} == {'jail-api': str(old)}  # still reserved
    if fails in ('registration', 'ssh file', 'records'):
        assert ssh('jail-api')['hostname'] == 'jail-api'  # reaches neither folder meanwhile
    assert rebind(env, old, new) == 0
    assert alias(env, new) == 'jail-api' and ssh('jail-api') == ssh(env.names(new)[1])
    assert not env.apps_enabled(old, env.DEFAULT_STATE) and env.alias_problems(env.DEFAULT_STATE) == ([], [])


def fail():
    raise OSError('disk full')


@pytest.mark.parametrize('fails', ['start', 'ssh file', 'records'])
def test_a_failed_rename_keeps_the_old_name_published_and_reserved(env, tmp_path, monkeypatch, fails):
    project, other = folder(tmp_path, 'one/api'), folder(tmp_path, 'two/api')
    apps_on(env, project)
    before = ssh('jail-api')
    monkeypatch.setattr(env, 'signed_in', lambda *a: True)
    with monkeypatch.context() as m:
        m.setattr(env, 'ensure', lambda *a, **k: fail() if fails == 'start' else 'default')
        if fails == 'ssh file':
            m.setattr(env.ssh_alias, 'write', lambda *a: fail())
        elif fails == 'records':
            m.setattr(env.ssh_alias, 'save', lambda *a: fail())
        with pytest.raises(OSError, match='disk full'):
            env.run('codex', project, env.DEFAULT_STATE, apps=True, alias='jail-new')
    assert ssh('jail-api') == before and ssh('jail-new')['hostname'] == 'jail-new'
    apps_on(env, other)  # cannot take the name
    assert ssh('jail-api') == before and alias(env, other) == f'jail-api-{env.names(other)[0][:6]}'
    monkeypatch.setattr(env, 'ensure', lambda *a, **k: 'default')
    assert env.run('codex', project, env.DEFAULT_STATE, apps=True, alias='jail-new') == 0
    assert ssh('jail-new') == before and ssh('jail-api')['hostname'] == 'jail-api'


@pytest.mark.parametrize('fails', ['kill', 'twice'])
def test_a_name_ssh_has_is_never_free_after_a_kill_or_a_double_write_failure(env, tmp_path, monkeypatch, fails):
    project, other = folder(tmp_path, 'api'), folder(tmp_path, 'other')
    fresh = folder(tmp_path, 'fresh')
    apps_on(env, project)
    prepare(env, fresh)
    for target, name in ((project, 'jail-new'), (fresh, 'jail-fresh')):
        real_save, real_write = env.ssh_alias.save, env.ssh_alias.write
        calls = []
        with monkeypatch.context() as m:
            def write(state, blocks):
                calls.append('write')
                if fails == 'twice' and calls.count('write') > 1:
                    fail()
                real_write(state, blocks)

            def save(state, records):
                calls.append('save')
                if calls.count('save') > 1:
                    if fails == 'kill':
                        m.setattr(env.ssh_alias, 'write', lambda *a: pytest.fail('killed'))
                        m.setattr(env.ssh_alias, 'save', lambda *a: pytest.fail('killed'))
                        raise KeyboardInterrupt
                    fail()
                real_save(state, records)
            m.setattr(env.ssh_alias, 'write', write)
            m.setattr(env.ssh_alias, 'save', save)
            with pytest.raises((KeyboardInterrupt, OSError, pytest.fail.Exception)):
                env.set_apps(target, env.DEFAULT_STATE, True, alias=name)
        assert calls[:2] == ['save', 'write'] and ssh(name)['hostname'] == '127.0.0.1'  # SSH has it
        prepare(env, other)
        for taken in (name, 'jail-api'):
            with pytest.raises(ValueError, match='is the alias of'):
                env.set_apps(other, env.DEFAULT_STATE, True, alias=taken)
        choose(env, other, 'jail-other')  # rewrites the SSH file, so an unfinished name leaves it and is free again
        assert not any('pending' in r for r in env.ssh_alias.load(env.DEFAULT_STATE).values())
        assert target == fresh or ssh(name)['hostname'] == name
        choose(env, target, name)  # the project itself can finish the change
        assert ssh(name)['hostname'] == '127.0.0.1'
        records = env.ssh_alias.load(env.DEFAULT_STATE)
        assert not any('pending' in r for r in records.values())
        choose(env, project, 'jail-api')


def test_a_failed_write_after_the_reservation_restores_both(env, tmp_path, monkeypatch):
    project = folder(tmp_path, 'api')
    apps_on(env, project)
    generated = env.DEFAULT_STATE / 'app-aliases'
    before = {p.name: p.read_text() for p in generated.iterdir()}
    real, calls = env.ssh_alias.write, []
    monkeypatch.setattr(env.ssh_alias, 'write', lambda *a: calls.append(1) or (fail() if len(calls) == 1 else real(*a)))
    with pytest.raises(OSError):
        env.set_apps(project, env.DEFAULT_STATE, True, alias='jail-new')
    assert {p.name: p.read_text() for p in generated.iterdir()} == before


@pytest.mark.parametrize('recorded', ['old machine', None])
@pytest.mark.parametrize('busy', ['recorded', 'selected'])
@pytest.mark.parametrize('answer', ['running', 'fails'])
def test_a_refused_move_names_the_connection_it_is_about(env, tmp_path, monkeypatch, fake_engine, recorded, busy, answer):
    old = folder(tmp_path, 'api')
    if recorded:
        monkeypatch.setenv('JAIL_PODMAN_CONNECTION', recorded)
    prepare(env, old)
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'selected')
    first = []

    def running(engine, *, name):
        first[:1] = first[:1] or [engine]
        if (engine is first[0]) == (busy == 'recorded'):
            if answer == 'fails':
                raise ValueError('no answer')
            return [{}]
        return []
    monkeypatch.setattr(env, 'running_containers', running)
    with pytest.raises(ValueError) as found:
        env.refuse_running_move(old, env.DEFAULT_STATE)
    where = 'selected' if busy == 'selected' else recorded or "Podman's default connection"
    text = str(found.value)
    assert f' on {where}' in text
    if answer == 'running':
        command = text.split('run: ')[1]
        assert command.endswith(f' --connection {shlex.quote(where)}') == (where != "Podman's default connection")
        assert command.startswith('env -u JAIL_PODMAN_CONNECTION') == (where == "Podman's default connection")


@pytest.mark.parametrize('recorded', ['old machine', None])
def test_a_move_asks_the_recorded_engine_and_the_selected_one(env, tmp_path, monkeypatch, fake_engine, recorded):
    old = folder(tmp_path, 'api')
    if recorded:
        monkeypatch.setenv('JAIL_PODMAN_CONNECTION', recorded)
    prepare(env, old)
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'selected')
    monkeypatch.setenv('CONTAINER_HOST', 'ssh://elsewhere')
    env.refuse_running_move(old, env.DEFAULT_STATE)
    flags = ['--connection', recorded] if recorded else []
    for route in (['podman', *flags, 'ps'], ['podman', '--connection', 'selected', 'ps']):
        assert sum(c[:len(route)] == route for c in fake_engine.calls) == 4, fake_engine.calls
    seen = {}
    with monkeypatch.context() as m:
        m.setattr(env.subprocess, 'run', lambda command, **k: seen.update(k['env']))
        env.engine_on(recorded).run('ps')
    assert seen and not {'JAIL_PODMAN_CONNECTION', 'CONTAINER_CONNECTION', 'CONTAINER_HOST'} & set(seen)


def test_the_local_engine_stays_local_off_wsl(env, monkeypatch):
    """Confirming that every engine stopped probes the local engine even when Podman's default one is remote."""
    commands = []
    monkeypatch.setattr(env.subprocess, 'run', lambda command, **k: commands.append(command))
    env.engine_on(None, local=True).run('ps')
    assert commands[-1][1:] == ['--remote=false', 'ps']


def test_a_move_is_refused_when_the_engine_cannot_answer(env, tmp_path, fake_engine):
    old = folder(tmp_path, 'api')
    prepare(env, old)
    fake_engine.reply(returncode=125)
    with pytest.raises(ValueError, match='Could not confirm'):
        env.refuse_running_move(old, env.DEFAULT_STATE)


# ---- Output and doctor -----------------------------------------------------------------------------------

def test_status_names_the_alias_engine_and_connection(env, tmp_path, monkeypatch, capsys):
    project = folder(tmp_path, 'my app')
    off = env.status(project, env.DEFAULT_STATE)
    assert off['alias'] == off['container'] and off['connection_status'] == 'off'
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'my machine')
    apps_on(env, project)
    info = env.status(project, env.DEFAULT_STATE)
    assert (info['alias'], info['engine'], info['engine_connection'], info['connection_status']) == (
        'jail-my-app', 'podman', 'my machine', 'starts on connection')
    running = {env.names(project)[1]}
    monkeypatch.setattr(env, 'inspect', lambda name: {'State': {'Running': name in running}})
    assert env.status(project, env.DEFAULT_STATE)['connection_status'] == 'restarts on connection'
    running.add(env.names(project)[3])
    assert env.status(project, env.DEFAULT_STATE)['connection_status'] == 'ready'
    cli = importlib.import_module('cli')
    assert cli.status(type('A', (), {'project': str(project), 'json': False})()) == 0
    out = capsys.readouterr().out
    assert 'ssh alias      jail-my-app' in out and 'podman (connection my machine)' in out and 'connection     ready' in out


def test_doctor_reports_an_alias_that_lost_its_entry_or_its_place(env, tmp_path):
    doctor = importlib.import_module('doctor')
    project = folder(tmp_path, 'api')
    base = apps_on(env, project)
    (base / 'relay').mkdir()
    (base / 'relay/project').write_text(str(project))
    assert doctor.desktop() == ('ok', '1 project(s) connected')
    generated = env.DEFAULT_STATE / 'app-aliases/ssh_config'
    text = generated.read_text()
    generated.unlink()
    assert doctor.desktop()[0] == 'fail' and 'jail-api is not in the SSH file' in doctor.desktop()[1]
    generated.write_text(text)
    settings = Path.home() / '.claude/settings.json'
    settings.unlink()  # the ChatGPT app and T3 Code need only SSH
    assert doctor.desktop() == ('ok', '1 project(s) connected over SSH, none listed in Claude Desktop')
    cfg = Path.home() / '.ssh/config'
    text = cfg.read_text()
    cfg.unlink()
    assert doctor.desktop()[0] == 'fail' and 'no active Include' in doctor.desktop()[1]
    assert alias(env, project) is None
    cfg.write_text('Host *\n  User me\n' + text)
    assert doctor.desktop()[0] == 'fail' and '(user)' in doctor.desktop()[1]

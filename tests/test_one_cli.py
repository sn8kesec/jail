"""The newer jail verbs reach the same handlers as their old forms, old forms say what replaces them,
and jail profile new|use edit config.toml safely."""
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    names = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy')
    saved = {n: sys.modules.pop(n) for n in names if n in sys.modules}
    yield type('Jail', (), {n: importlib.import_module(n) for n in ('cli', 'config', 'launcher', 'jail_env')})
    for n in names:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def config_file():
    return Path.home() / '.config/jail/config.toml'


# ---- New verbs reach the old handlers ----------------------------------------------------------------

def record(calls, name, value=0):
    return lambda *a, **k: calls.append((name, a, k)) or value


@pytest.fixture
def run_jail(jail, monkeypatch, project):
    launcher, env = jail.launcher, jail.jail_env
    calls = []
    monkeypatch.setattr(launcher, 'policy_command', record(calls, 'policy_command'))
    monkeypatch.setattr(env, 'main', record(calls, 'jail_env.main'))
    monkeypatch.setattr(env, 'run', record(calls, 'jail_env.run'))
    monkeypatch.setattr(env, 'login', record(calls, 'jail_env.login'))

    def go(*words):
        monkeypatch.setattr(sys, 'argv', ['jail', *[str(project) if w == 'P' else w for w in words]])
        return launcher.main(), calls
    return go


@pytest.mark.parametrize('new, old_action, check', [
    (('net', 'allow', 'github', '--for', '1h'), 'allow', lambda a: a.target == 'github' and a.duration == '1h'),
    (('net', 'deny', 'example.com', '--remove'), 'deny', lambda a: a.remove),
    (('net', 'show', '--json'), 'policy', lambda a: a.json),
    (('net', 'blocked'), 'blocked', None),
])
def test_jail_net_reaches_the_policy_handler(run_jail, capsys, new, old_action, check):
    code, calls = run_jail(*new)
    args = calls[-1][1][0]
    assert code == 0 and calls[-1][0] == 'policy_command' and args.action == old_action
    assert not check or check(args)
    assert 'is now' not in capsys.readouterr().err


@pytest.mark.parametrize('words, expected', [
    (('apps', 'on', 'P', '--profile', 'w'), ('jail_env.run', lambda a, k: a[0] == 'codex' and k['apps'] is True and k['profile'] == 'w')),
    (('apps', 'on', 'P', '--alias', 'jail-api'), ('jail_env.run', lambda a, k: k['alias'] == 'jail-api' and 'moved_from' not in k)),
    (('apps', 'on', 'P', '--moved-from', '/gone/api'), ('jail_env.run', lambda a, k: k['moved_from'] == Path('/gone/api'))),
    (('apps', 'off', 'P'), ('jail_env.main', lambda a, k: a[0][0] == 'off')),
    (('remote', 'on', '--project', 'P'), ('jail_env.main', lambda a, k: a[0][0] == 'remote-on' and '--tool' not in a[0])),
    (('remote', 'off', 'codex', '--project', 'P'), ('jail_env.main', lambda a, k: a[0][0] == 'remote-off' and a[0][-2:] == ['--tool', 'codex'])),
    (('connect', '--project', '/x', '--state-dir', '/s'), ('jail_env.main', lambda a, k: a[0] == ['connect', '--project', '/x', '--state-dir', '/s'])),
    (('codex', 'P', '--login'), ('jail_env.login', lambda a, k: k['profile'] is None and k['restart'] is False)),
    (('codex', 'P', '--login', '--profile', 'w', '--restart'), ('jail_env.login', lambda a, k: k['profile'] == 'w' and k['restart'])),
])
def test_new_verbs_reach_the_same_handlers(run_jail, words, expected):
    code, calls = run_jail(*words)
    name, check = expected
    hits = [(a, k) for n, a, k in calls if n == name]
    assert code == 0 and hits and check(*hits[-1]), calls


@pytest.mark.parametrize('words', [
    ('apps', 'on', 'P', '--alias', 'github.com'), ('apps', 'on', 'P', '--alias', ''), ('apps', 'on', 'P', '--forget'),
    ('apps', 'on', 'P', '--alias', '', '--moved-from', '/gone/api'),
    ('apps', 'on', 'P', '--alias', 'jail-x', '--moved-from', '/gone/api'), ('apps', 'off', 'P', '--alias', 'jail-x'),
    ('apps', 'off', 'P', '--moved-from', '/gone/api')])
def test_alias_options_that_do_not_fit_are_refused_before_anything_starts(run_jail, jail, words):
    calls = []
    jail.jail_env.run = lambda *a, **k: calls.append(a)
    with pytest.raises(ValueError):
        run_jail(*words)
    assert not calls


def test_apps_off_forget_releases_the_alias_after_turning_off_even_for_a_missing_folder(run_jail, jail, monkeypatch, tmp_path):
    forgotten = []
    monkeypatch.setattr(jail.jail_env, 'forget_alias', lambda project, state: forgotten.append(project))
    code, calls = run_jail('apps', 'off', 'P', '--forget')
    assert code == 0 and [c[0] for c in calls] == ['jail_env.main'] and len(forgotten) == 1
    gone = tmp_path / 'gone'
    code, calls = run_jail('apps', 'off', str(gone), '--forget')
    assert code == 0 and len(calls) == 1 and forgotten[-1] == gone
    monkeypatch.setattr(jail.jail_env, 'main', lambda argv: 1)
    assert run_jail('apps', 'off', 'P', '--forget')[0] == 1 and len(forgotten) == 2


@pytest.mark.parametrize('words', [('claude', 'P', '--login'), ('codex', 'P', '--login', '--temp')])
def test_login_is_only_for_codex_in_the_shared_container(run_jail, words):
    with pytest.raises(ValueError, match='--login is for jail codex'):
        run_jail(*words)


def test_status_is_readable_and_names_the_profile_the_next_start_uses(jail, monkeypatch, project, capsys):
    env = jail.jail_env
    config_file().parent.mkdir(parents=True)
    config_file().write_text(f'version = 1\n[profiles.work]\n[projects.{json.dumps(str(project))}]\nprofile = "work"\n')
    monkeypatch.setattr(env, 'status', lambda p, s: {'project': str(p), 'running': True, 'container': 'jail-env-x',
                                                     'desktop_apps': False, 'remote_control': ['claude'], 'network_mode': 'relay',
                                                     'worktrees': {'worktrees': [], 'problem': None}, 'selected_image': {
                                                         'target': 'env', 'image': None, 'saved': True, 'running': None,
                                                         'problem': None}})
    monkeypatch.setattr(env, 'saved', lambda p, s: ((), None, 'personal'))
    monkeypatch.setattr(sys, 'argv', ['jail', 'status', str(project)])
    assert jail.launcher.main() == 0
    out = capsys.readouterr().out
    assert 'running' in out and 'personal' in out and 'next start uses work' in out and 'remote control claude' in out


# ---- jail profile new|use edit config.toml ----------------------------------------------------------

def test_profile_new_then_use_writes_a_valid_file(jail, project):
    jail.config.add_profile('work')
    jail.config.use_profile(project, 'work')
    data = tomllib.loads(config_file().read_text())
    assert data['version'] == 1 and 'work' in data['profiles']
    assert jail.config.profile_for(project) == ('work', 'project')
    assert oct(config_file().stat().st_mode & 0o777) == '0o600'


def test_edits_keep_your_comments_and_replace_only_the_profile_line(jail, project, tmp_path):
    other = tmp_path / 'other'
    other.mkdir()
    config_file().parent.mkdir(parents=True)
    config_file().write_text(f'''# my Jail setup
version = 1
[profiles.work]   # work account
privacy = "strict"
[profiles.lab]
[projects.{json.dumps(str(project))}]
profile = "work"  # for now
[projects.{json.dumps(str(other))}]
profile = "lab"
''')
    jail.config.use_profile(project, 'lab')
    text = config_file().read_text()
    assert '# my Jail setup' in text and '# work account' in text and text.count('profile = "lab"') == 2
    assert jail.config.profile_for(project)[0] == 'lab' and jail.config.profile_for(other)[0] == 'lab'
    assert jail.config.load()['profiles']['work']['privacy'] == 'strict'


def test_use_finds_a_project_written_with_a_tilde(jail):
    project = Path.home() / 'src/api'
    project.mkdir(parents=True)
    config_file().parent.mkdir(parents=True)
    config_file().write_text("version = 1\n[profiles.a]\n[profiles.b]\n[projects.'~/src/api']\nprofile = 'a'\n")
    jail.config.use_profile(project, 'b')
    assert jail.config.profile_for(project)[0] == 'b' and config_file().read_text().count('[projects') == 1


@pytest.mark.parametrize('action, message', [
    (lambda c, p: c.use_profile(p, 'ghost'), 'jail profile new ghost'),
    (lambda c, p: c.add_profile('default'), 'not a profile name you can create'),
    (lambda c, p: c.add_profile('bad name'), 'not a profile name you can create'),
    (lambda c, p: (c.add_profile('w'), c.add_profile('w')), 'already in'),
])
def test_bad_edits_are_refused_and_leave_the_file_alone(jail, project, action, message):
    config_file().parent.mkdir(parents=True)
    config_file().write_text('version = 1\n')
    with pytest.raises(ValueError, match=message):
        action(jail.config, project)
    assert config_file().read_text() in ('version = 1\n', 'version = 1\n\n[profiles."w"]\n')


def test_an_entry_jail_cannot_place_is_left_for_you(jail, project):
    config_file().parent.mkdir(parents=True)
    config_file().write_text(f'version = 1\nprojects = {{ {json.dumps(str(project))} = {{ profile = "a" }} }}\n[profiles.a]\n')
    with pytest.raises(ValueError, match='by hand'):
        jail.config.use_profile(project, 'default')


def test_a_broken_file_is_never_overwritten(jail, project):
    config_file().parent.mkdir(parents=True)
    config_file().write_text('version = 1\n[profiles.w]\nprivacy = "loud"\n')
    with pytest.raises(ValueError, match='privacy must be'):
        jail.config.use_profile(project, 'default')
    assert 'loud' in config_file().read_text()


def test_profile_new_creates_and_seeds_the_home(jail, monkeypatch, tmp_path, capsys):
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / 'settings.json').write_text('{"theme": "dark"}')
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', 'work', '--settings-dir', str(seed)])
    assert jail.launcher.main() == 0
    home = Path.home() / '.local/share/jail/homes/work'
    assert json.loads((home / '.claude/settings.json').read_text()) == {'theme': 'dark'}
    assert not (home / '.codex/config.toml').exists()
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'list'])
    assert jail.launcher.main() == 0
    assert 'work' in capsys.readouterr().out


# ---- jail profile templates ---------------------------------------------------------------------------

def test_every_shipped_template_is_one_config_accepts(jail):
    """templates() validates each template's settings as a [profiles] table, so loading them is the check."""
    found = jail.config.templates()
    assert 'standard' in found and found['standard']['settings'] == {'network': ['default']}
    assert found['open']['settings'] == {'network_mode': 'open'}
    assert found['offline']['settings'] == {'network_mode': 'none'}
    assert all(entry['about'] and entry['risk'] for entry in found.values())


def test_profile_new_from_a_template_writes_its_settings(jail, monkeypatch, capsys):
    config_file().parent.mkdir(parents=True, exist_ok=True)
    config_file().write_text('version = 1\n# mine\n[profiles.old]\nprivacy = "strict"\n')
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', 'work', '--template', 'standard'])
    assert jail.launcher.main() == 0
    assert 'from the standard template' in capsys.readouterr().err
    text = config_file().read_text()
    assert '# mine' in text and '# From the standard template' in text
    assert tomllib.loads(text)['profiles'] == {'old': {'privacy': 'strict'}, 'work': {'network': ['default']}}
    assert jail.config.profile_settings('work')['network'] == jail.config.policy.preset_names()
    assert (Path.home() / '.local/share/jail/homes/work').is_dir()


def test_a_template_and_a_settings_dir_combine(jail, monkeypatch, tmp_path):
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / 'settings.json').write_text('{"theme": "dark"}')
    monkeypatch.setattr(
        sys, 'argv', ['jail', 'profile', 'new', 'work', '--template', 'standard', '--settings-dir', str(seed)])
    assert jail.launcher.main() == 0
    assert (Path.home() / '.local/share/jail/homes/work/.claude/settings.json').is_file()
    assert tomllib.loads(config_file().read_text())['profiles']['work'] == {'network': ['default']}


@pytest.mark.parametrize('name, catalog, message', [
    ('nope', None, "no profile template named 'nope'; see: jail profile templates"),
    ('', None, "no profile template named ''"),
    ('t', {'schema': 1, 'templates': {'t': {'about': 'a', 'risk': 'r', 'settings': {'network': None}}}},
     'network must be a string, true, false or a list of strings'),
])
def test_a_template_that_cannot_be_used_creates_nothing(jail, monkeypatch, tmp_path, name, catalog, message):
    """The template is resolved before the home is made or seeded, so a refusal leaves nothing to clean up."""
    if catalog is not None:
        file = tmp_path / 'templates.json'
        file.write_text(json.dumps(catalog))
        monkeypatch.setattr(jail.config, 'TEMPLATES_FILE', file)
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / 'settings.json').write_text('{"theme": "dark"}')
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', 'work', '--template', name, '--settings-dir', str(seed)])
    with pytest.raises(ValueError, match=message):
        jail.launcher.main()
    assert not config_file().exists() and not (Path.home() / '.local/share/jail/homes/work').exists()


def test_profile_templates_lists_each_with_its_risk(jail, monkeypatch, capsys):
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'templates'])
    assert jail.launcher.main() == 0
    out = capsys.readouterr().out
    assert 'standard' in out and 'risk' in out and 'network = ["default"]' in out and '--template' in out


@pytest.mark.parametrize('document, message', [
    ('not json', 'cannot be read'),
    ({'schema': 2, 'templates': {}}, 'schema 1'),
    ({'schema': True, 'templates': {}}, 'schema 1'),
    ({'schema': 1, 'templates': {}, 'default': 'standard'}, 'unknown key default'),
    ({'schema': 1, 'templates': {'t': {'about': 'a\n', 'risk': 'r', 'settings': {'privacy': 'strict'}}}},
     'about must be one line'),
    ({'schema': 1, 'templates': {'t': {'about': 'a', 'risk': 'r\x1b[2J', 'settings': {'privacy': 'strict'}}}},
     'risk must be one line'),
    ({'schema': 1.0, 'templates': {}}, 'schema 1'),
    ('{"schema": 1, "templates": {"t": {"about": "a", "risk": "r", "settings": '
     '{"network": ["github"], "network": ["default"]}}}}', 'a key is repeated'),
    ({'schema': 1, 'templates': {'t': {'about': 'a', 'risk': 'r', 'settings': {'privacy': None}}}},
     'privacy must be a string, true, false or a list of strings'),
    ({'schema': 1, 'templates': {'t': {'about': 'a', 'risk': 'r', 'settings': {'network': [1]}}}},
     'network must be a string, true, false or a list of strings'),
    ({'schema': 1, 'templates': {'bad name': {}}}, 'invalid template name'),
    ({'schema': 1, 'templates': {'t': {'about': 'a', 'risk': 'r'}}}, 'about, risk and settings'),
    ({'schema': 1, 'templates': {'t': {'about': 'a', 'risk': 'r', 'settings': {}, 'seeds': {}}}}, 'nothing else'),
    ({'schema': 1, 'templates': {'t': {'about': 'a\nb', 'risk': 'r', 'settings': {'privacy': 'strict'}}}},
     'about must be one line'),
    ({'schema': 1, 'templates': {'t': {'about': 'a', 'risk': ' ', 'settings': {'privacy': 'strict'}}}},
     'risk must be one line'),
    ({'schema': 1, 'templates': {'t': {'about': 'a', 'risk': 'r', 'settings': {}}}}, 'at least one setting'),
    ({'schema': 1, 'templates': {'t': {'about': 'a', 'risk': 'r', 'settings': {'github_app': 'work'}}}},
     'may not set github_app'),
    ({'schema': 1, 'templates': {'t': {'about': 'a', 'risk': 'r', 'settings': {'provider_env': '/p.json'}}}},
     'may not set provider_env'),
    ({'schema': 1, 'templates': {'t': {'about': 'a', 'risk': 'r', 'settings': {'privacy': 'loud'}}}},
     'template t: .*privacy must be'),
    ({'schema': 1, 'templates': {'t': {'about': 'a', 'risk': 'r', 'settings': {'network': ['nope']}}}},
     'template t: .*unknown network preset'),
])
def test_a_malformed_templates_file_is_refused(jail, monkeypatch, tmp_path, document, message):
    """The file ships with Jail, but it is parsed as strictly as config.toml: a template never widens what a
    [profiles] table accepts, and never carries a setting tied to one machine or account."""
    file = tmp_path / 'templates.json'
    file.write_text(document if isinstance(document, str) else json.dumps(document))
    monkeypatch.setattr(jail.config, 'TEMPLATES_FILE', file)
    with pytest.raises(ValueError, match=message) as caught:
        jail.config.templates()
    assert str(file) in str(caught.value) and 'config.toml' not in str(caught.value)
    with pytest.raises(ValueError, match=message):
        jail.config.template('t')


# ---- jail profile providers ---------------------------------------------------------------------------

def new_profile(monkeypatch, jail, *words, name='work'):
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', name, *words])
    return jail.launcher.main()


def homes():
    return Path.home() / '.local/share/jail/homes'


def test_every_shipped_provider_is_one_the_loader_accepts(jail):
    found = jail.config.providers()
    assert set(found) == {'deepseek', 'kimi', 'minimax', 'opencode-go', 'openrouter', 'zai'}
    import session
    for entry in found.values():
        filled = {k: 'sk-1' if session.placeholder(v) else v for k, v in entry['env'].items()}
        assert session.provider_variables(json.dumps(filled)) == filled
        with pytest.raises(ValueError, match='ANTHROPIC_AUTH_TOKEN still has a placeholder'):
            session.provider_variables(json.dumps(entry['env']))


PRESET = {'about': 'a', 'hosts': ['api.example.com'], 'read': '2026-11-30', 'guides': {'claude': 'https://docs.example.com/x'},
          'env': {'ANTHROPIC_BASE_URL': 'https://api.example.com/anthropic', 'ANTHROPIC_AUTH_TOKEN': '<your key>'}}


def claude(**env):
    return {'env': PRESET['env'] | env}


@pytest.mark.parametrize('change, message', [
    ({'extra': 1}, 'nothing else'), ({'about': 'a\x1b[2J'}, 'one line of text'), ({'about': 5}, 'one line of text'),
    ({'read': 'soon'}, 'must be a date'), ({'read': None}, 'must be a date'),
    ({'hosts': []}, 'list of hostnames'), ({'hosts': 'api.example.com'}, 'list of hostnames'), ({'hosts': [5]}, 'list of hostnames'),
    ({'hosts': ['10.0.0.1']}, 'IP addresses'), ({'hosts': ['*.example.com']}, 'wildcards'),
    ({'hosts': ['api.example.com:8443']}, 'without a port'), ({'hosts': ['API.example.com']}, 'lowercase'),
    ({'env': {}}, 'env needs'), ({'env': 'x'}, 'env needs'), ({'guides': {}}, 'claude guide'), ({'guides': {'claude': 'http://docs.example.com'}}, 'https'), ({'guides': {'claude': 5}}, 'https'),
    ({'guides': {'claude': 'https://docs.example.com/a b'}}, 'https'),
    (claude(ANTHROPIC_AUTH_TOKEN='sk-real-key'), 'placeholder'), (claude(ANTHROPIC_AUTH_TOKEN=5), 'placeholder'),
    (claude(ANTHROPIC_AUTH_TOKEN='<a\0b>'), 'placeholder'), (claude(ANTHROPIC_AUTH_TOKEN='<a\x1b[2J>'), 'placeholder'),
    (claude(ANTHROPIC_AUTH_TOKEN=''), 'placeholder'), (claude(ANTHROPIC_API_KEY='sk-real-key'), 'placeholder'),
    (claude(GH_TOKEN='<token>'), 'may not name GH_TOKEN'), (claude(ANTHROPIC_MODEL='<model>'), 'may not name ANTHROPIC_MODEL'),
    (claude(ANTHROPIC_BASE_URL='http://api.example.com'), 'https address on one of its hosts'),
    (claude(ANTHROPIC_BASE_URL='https://other.example.com'), 'https address on one of its hosts'),
    (claude(ANTHROPIC_BASE_URL='https://me@api.example.com'), 'https address on one of its hosts'),
    (claude(ANTHROPIC_BASE_URL='https://api.example.com:444'), 'https address on one of its hosts'),
    (claude(ANTHROPIC_BASE_URL='https://api.example.com/?k=v'), 'https address on one of its hosts'),
    (claude(ANTHROPIC_BASE_URL='https://api.example.com/#k'), 'https address on one of its hosts'),
    (claude(ANTHROPIC_BASE_URL='https://[bad'), 'https address on one of its hosts'),
    (claude(ANTHROPIC_BASE_URL='<url>'), 'https address on one of its hosts'), (claude(ANTHROPIC_BASE_URL=5), 'https address on one of its hosts'),
    ({'env': {'ANTHROPIC_AUTH_TOKEN': '<your key>'}}, 'env needs ANTHROPIC_BASE_URL'),
    ({'codex_base_url': 'https://api.example.com/v1'}, 'codex one only with codex_base_url'),
    ({'guides': PRESET['guides'] | {'codex': 'https://d.example.com'}}, 'codex one only with codex_base_url'),
    ({'guides': PRESET['guides'] | {'codex': 'https://d.example.com'}, 'codex_base_url': 'https://x.example.com/v1'},
     'https address on one of its hosts'),
])
def test_a_malformed_provider_is_refused_and_creates_nothing(jail, monkeypatch, tmp_path, change, message):
    file = tmp_path / 'providers.json'
    monkeypatch.setattr(jail.config, 'PROVIDERS_FILE', file)
    file.write_text(json.dumps({'schema': 1, 'providers': {'p': PRESET}}))
    assert jail.config.providers()['p']['hosts'] == ['api.example.com']
    file.write_text(json.dumps({'schema': 1, 'providers': {'p': PRESET | change}}))
    with pytest.raises((ValueError, SystemExit), match=message):
        new_profile(monkeypatch, jail, '--provider', 'p')
    assert not (homes() / 'work').exists() and not config_file().exists()


@pytest.mark.parametrize('text, message', [('{"schema": 2, "providers": {}}', 'schema 1'), ('{"schema": 1, "providers": {}, "x": 1}', 'unknown key x'),
                                           ('{"schema": 1, "providers": {"bad name": {}}}', 'invalid provider name'),
                                           ('{"schema": 1, "providers": {"p": {"read": 1, "read": 2}}}', 'repeated')])
def test_a_malformed_providers_file_is_refused(jail, monkeypatch, tmp_path, text, message):
    file = tmp_path / 'providers.json'
    file.write_text(text)
    monkeypatch.setattr(jail.config, 'PROVIDERS_FILE', file)
    with pytest.raises(ValueError, match=message):
        jail.config.providers()


@pytest.mark.parametrize('template, settings', [
    (None, {}), ('standard', {'network': ['default']}), ('research', {'network': ['default', 'research', 'registries']}),
    ('open', {'network_mode': 'open'}), ('sealed', {'network': [], 'network_strict': True}),
])
def test_a_provider_adds_its_hosts_and_key_file_to_each_template(jail, monkeypatch, capsys, template, settings):
    shipped = json.dumps(jail.config.templates())
    assert new_profile(monkeypatch, jail, '--provider', 'zai', *(['--template', template] if template else [])) == 0
    text = config_file().read_text()
    assert tomllib.loads(text)['profiles']['work'] == settings | {'allow_hosts': ['api.z.ai'], 'provider_env': '~/secure/work.json'}
    source = f'{template} template{" (its network replaced)" if template == "sealed" else ""} and the ' if template else ''
    assert f'# From the {source}zai provider preset (jail profile providers).' in text
    err = capsys.readouterr().err
    assert ('send the key to Anthropic' in err) == (template != 'sealed') and 'OPENAI_API_KEY' not in err
    assert ('jail github seed-settings' in err) == (template != 'sealed')
    assert ('may need an Anthropic host' in err and 'broker cannot use' in err) == (template == 'sealed')
    assert (homes() / 'work').is_dir() and not (Path.home() / 'secure').exists()
    assert json.dumps(jail.config.templates()) == shipped


def test_offline_and_unknown_names_are_refused_and_create_nothing(jail, monkeypatch):
    for words, message in ((('--template', 'offline'), 'offline reaches no model provider'), (('--template', 'nope'), 'no profile template'),
                           (('--provider', 'nope'), 'no provider preset named .nope.; see: jail profile providers')):
        with pytest.raises(ValueError, match=message):
            new_profile(monkeypatch, jail, '--provider', 'zai', *words)
    for name in ('default', 'a/b', '../x'):
        with pytest.raises(ValueError, match='not a profile name'):
            new_profile(monkeypatch, jail, '--provider', 'zai', name=name)
    assert not config_file().exists() and not homes().exists()


def test_a_sealed_provider_profile_reaches_that_provider_alone(jail, monkeypatch, project):
    new_profile(monkeypatch, jail, '--provider', 'zai', '--template', 'sealed')
    for host in ('api.z.ai', 'github.com'):
        jail.config.policy.allow(project, host, None)
    compiled = jail.config.policy.compile(project, profile='work', strict=True)
    assert {r['host'] for r in compiled['destinations']} == {'api.z.ai'}


@pytest.mark.parametrize('there', ['file', 'link', 'homes', 'broker-homes', 't3-homes', 'profile'])
def test_what_is_there_already_is_neither_used_nor_changed(jail, monkeypatch, there):
    key = Path.home() / 'secure/work.json'
    from profiles import BROKER_HOMES
    folder = Path.home() / '.local/share/jail' / {'broker-homes': BROKER_HOMES}.get(there, there) / 'work'
    if there == 'file':
        key.parent.mkdir()
        key.write_text('{"ANTHROPIC_AUTH_TOKEN": "secret"}')
        key.chmod(0)
    elif there == 'link':
        key.parent.mkdir()
        key.symlink_to('gone')
    elif there == 'profile':
        config_file().parent.mkdir(parents=True, exist_ok=True)
        config_file().write_text('version = 1\n[profiles.work]\n')
    else:
        folder.mkdir(parents=True)
        (folder / 'x').write_text('x')
    before = config_file().read_text() if config_file().exists() else None
    with pytest.raises(ValueError, match='exists and may hold|is there already|already in'):
        new_profile(monkeypatch, jail, '--provider', 'zai')
    assert (config_file().read_text() if config_file().exists() else None) == before
    assert (homes() / 'work').exists() == (there == 'homes')
    if there in ('homes', 'broker-homes', 't3-homes'):
        assert [p.name for p in folder.iterdir()] == ['x']


def test_no_key_file_is_created_and_each_start_names_the_missing_one(jail, monkeypatch, capsys, project):
    import jail_env
    new_profile(monkeypatch, jail, '--provider', 'zai')
    key = Path.home() / 'secure/work.json'
    example = capsys.readouterr().err
    assert json.loads(example[example.index('{\n'):example.index('}\n') + 1]) == jail.config.providers()['zai']['env']
    with pytest.raises(ValueError, match=re.escape(f'{key} is not a file')):
        jail_env.provider_files('work')
    monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(project), '--temp', '--profile', 'work', '--dry-run'])
    with pytest.raises(ValueError, match=re.escape(f'{key} is not a file')):
        jail.launcher.main()
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'show', 'work'])
    jail.launcher.main()
    assert f'provider file  {key} (not usable yet)' in capsys.readouterr().out
    key.parent.mkdir()
    key.write_text('not read')
    jail.launcher.main()
    assert f'provider file  {key}\n' in capsys.readouterr().out
    key.rename(key.with_name('other'))
    key.symlink_to('other')  # which a start refuses
    jail.launcher.main()
    assert f'provider file  {key} (not usable yet)' in capsys.readouterr().out


def test_a_codex_provider_prints_what_its_guide_needs_changed(jail, monkeypatch, capsys, tmp_path):
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / 'settings.json').write_text('{"theme": "dark"}')
    new_profile(monkeypatch, jail, '--provider', 'kimi', '--settings-dir', str(seed))
    err = capsys.readouterr().err
    assert 'base_url = "https://api.moonshot.ai/v1", env_key = "OPENAI_API_KEY" and wire_api = "responses"' in err
    assert 'would send that key to api.openai.com' in err
    assert 'seeded overrides the key file' in err and (homes() / 'work/.claude/settings.json').is_file()


@pytest.mark.parametrize('error', [OSError('disk full'), KeyboardInterrupt()])
@pytest.mark.parametrize('seeded', [True, False])
def test_a_failed_create_can_be_run_again(jail, monkeypatch, tmp_path, error, seeded):
    words = ['--provider', 'zai']
    if seeded:
        seed = tmp_path / 'seed'
        seed.mkdir()
        (seed / 'settings.json').write_text('{}')
        (seed / 'config.toml').write_text('')
        words += ['--settings-dir', str(seed)]

    def failed(*a):
        raise error
    with monkeypatch.context() as patch:
        patch.setattr(jail.config, 'add_profile', failed)
        with pytest.raises(type(error)):
            new_profile(monkeypatch, jail, *words)
    assert not (homes() / 'work').exists()
    assert new_profile(monkeypatch, jail, *words) == 0


def test_a_create_that_took_effect_is_not_undone(jail, monkeypatch, tmp_path):
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / 'settings.json').write_text('{}')
    real = jail.config.add_profile

    def committed(*a):
        real(*a)
        raise OSError('late')
    monkeypatch.setattr(jail.config, 'add_profile', committed)
    with pytest.raises(OSError, match='late'):
        new_profile(monkeypatch, jail, '--provider', 'zai', '--settings-dir', str(seed))
    assert (homes() / 'work/.claude/settings.json').is_file() and 'work' in jail.config.load()['profiles']


def test_an_interrupt_cannot_split_a_create(jail, monkeypatch):
    import signal
    real = jail.config.add_profile

    def interrupted(*a):
        os.kill(os.getpid(), signal.SIGINT)
        real(*a)
        os.kill(os.getpid(), signal.SIGINT)
    monkeypatch.setattr(jail.config, 'add_profile', interrupted)
    assert new_profile(monkeypatch, jail, '--provider', 'zai') == 0
    assert (homes() / 'work').is_dir()


@pytest.mark.parametrize('words', [[], ['--provider', 'zai']])
@pytest.mark.parametrize('there, name', [('config', 'work'), ('home', 'work'), (None, 'Default')])
def test_a_name_that_differs_only_in_case_is_refused(jail, monkeypatch, words, there, name):
    if there == 'config':
        config_file().parent.mkdir(parents=True, exist_ok=True)
        config_file().write_text('version = 1\n[profiles.Work]\n')
    elif there == 'home':
        (homes() / 'Work').mkdir(parents=True)
    with pytest.raises(ValueError, match='only in case'):
        new_profile(monkeypatch, jail, *words, name=name)
    assert not (config_file().exists() and name in jail.config.load()['profiles'])


@pytest.mark.parametrize('words', [[], ['--provider', 'zai']])
def test_profiles_are_created_one_at_a_time(jail, monkeypatch, words):
    import fcntl
    real, seen = jail.config.add_profile, []

    def add(*a):
        with open(Path.home() / '.local/share/jail/profile-new.lock', 'a') as lock:
            with pytest.raises(BlockingIOError):
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        seen.append(1)
        real(*a)
    monkeypatch.setattr(jail.config, 'add_profile', add)
    assert new_profile(monkeypatch, jail, *words) == 0 and seen


def test_a_failed_create_removes_only_what_it_made(jail, monkeypatch, tmp_path):
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / 'settings.json').write_text('{}')
    home = homes() / 'work'

    def failed(*a):
        (home / '.claude/mine').write_text('x')
        raise OSError('disk full')
    monkeypatch.setattr(jail.config, 'add_profile', failed)
    with pytest.raises(OSError, match='disk full'):
        new_profile(monkeypatch, jail, '--provider', 'zai', '--settings-dir', str(seed))
    assert [p.name for p in (home / '.claude').iterdir()] == ['mine']

    def swapped(*a):
        home.rename(home.with_name('moved'))
        (home / '.claude').mkdir(parents=True)
        (home / '.claude/settings.json').write_text('mine')
        raise OSError('disk full')
    shutil.rmtree(home)
    monkeypatch.setattr(jail.config, 'add_profile', swapped)
    with pytest.raises(OSError, match='disk full'):
        new_profile(monkeypatch, jail, '--provider', 'zai', '--settings-dir', str(seed))
    assert (home / '.claude/settings.json').read_text() == 'mine' and (home.with_name('moved') / '.claude/settings.json').is_file()


def test_a_home_that_appears_meanwhile_is_not_taken_over(jail, monkeypatch):
    import cli
    monkeypatch.setattr(cli, 'refuse_leftovers', lambda name: (homes() / name).mkdir(parents=True))
    with pytest.raises(ValueError, match='was created meanwhile'):
        new_profile(monkeypatch, jail, '--provider', 'zai')
    assert (homes() / 'work').is_dir() and not config_file().exists()


def test_a_key_file_in_a_folder_agents_write_is_refused(jail, monkeypatch):
    import hosttools
    folder = Path.home() / 'secure'
    folder.mkdir()
    monkeypatch.setattr(hosttools, 'agent_folders', lambda: {(folder.stat().st_dev, folder.stat().st_ino): folder})
    with pytest.raises(ValueError, match='which agents can write'):
        new_profile(monkeypatch, jail, '--provider', 'zai')
    assert not (homes() / 'work').exists()


def test_a_changed_preset_leaves_an_existing_profile_alone(jail, monkeypatch, tmp_path):
    new_profile(monkeypatch, jail, '--provider', 'zai')
    before = jail.config.profile_settings('work')
    file = tmp_path / 'providers.json'
    file.write_text('broken')
    monkeypatch.setattr(jail.config, 'PROVIDERS_FILE', file)
    assert jail.config.profile_settings('work') == before


def test_profile_providers_lists_each_with_its_hosts(jail, monkeypatch, capsys):
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'providers'])
    assert jail.launcher.main() == 0
    out = capsys.readouterr().out
    assert 'openrouter\n' in out and 'hosts  openrouter.ai' in out and '--provider PROVIDER' in out


# ---- Review regressions ------------------------------------------------------------------------------

@pytest.mark.parametrize('original, edit', [
    ('version = 1\n[projects."/p"]\nprofile = "ghost"\n', lambda c: c.use_profile('/p', 'default')),
    ('version = 1\n[defaults]\nprofile = "work"\n', lambda c: c.add_profile('work')),
])
def test_an_invalid_file_is_refused_even_when_the_edit_would_repair_it(jail, original, edit):
    config_file().parent.mkdir(parents=True)
    config_file().write_text(original)
    with pytest.raises(ValueError, match='ghost|work'):
        edit(jail.config)
    assert config_file().read_text() == original


def test_project_paths_outside_the_basic_plane_are_saved(jail, tmp_path):
    project = tmp_path / '🚀 launch'
    project.mkdir()
    jail.config.use_profile(project, 'default')
    assert jail.config.profile_for(project) == ('default', 'project')


def test_the_comment_on_a_replaced_profile_line_stays(jail, project):
    config_file().parent.mkdir(parents=True)
    config_file().write_text(f'version = 1\n[profiles.a]\n[projects.{json.dumps(str(project))}]\nprofile = "a"  # why\n')
    jail.config.use_profile(project, 'default')
    assert 'profile = "default"  # why' in config_file().read_text()


def test_a_failed_write_leaves_the_file_and_no_temporary_behind(jail, monkeypatch):
    config_file().parent.mkdir(parents=True)
    config_file().write_text('version = 1\n')

    def broken(*a):
        raise OSError('disk full')
    monkeypatch.setattr(jail.config.os, 'replace', broken)
    with pytest.raises(OSError):
        jail.config.add_profile('work')
    assert config_file().read_text() == 'version = 1\n'
    assert [p.name for p in config_file().parent.iterdir() if p.name.startswith('.config.') and p.name != '.config.lock'] == []


def test_concurrent_edits_all_land(jail):
    script = (f'import sys; sys.path.insert(0, {str(ROOT / "containers")!r}); import config; '
              'config.add_profile(sys.argv[1])')
    procs = [subprocess.Popen([sys.executable, '-c', script, f'p{i}'], env=os.environ) for i in range(8)]
    assert all(p.wait(timeout=60) == 0 for p in procs)
    assert set(jail.config.load()['profiles']) == {f'p{i}' for i in range(8)}


def test_seeding_refuses_symlinks_and_leaves_no_profile_when_it_fails(jail, monkeypatch, tmp_path):
    secret = tmp_path / 'secret'
    secret.write_text('token')
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / 'settings.json').symlink_to(secret)
    for folder, message in ((seed, 'regular file'), (tmp_path / 'missing', 'not a folder')):
        monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', 'work', '--settings-dir', str(folder)])
        with pytest.raises(ValueError, match=message):
            jail.launcher.main()
        assert not config_file().exists() and not (Path.home() / '.local/share/jail/homes/work').exists()
    (seed / 'settings.json').unlink()
    (seed / 'settings.json').write_text('{}')
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', 'work', '--settings-dir', str(seed)])
    assert jail.launcher.main() == 0  # retrying after the fix works


def test_internal_jail_env_calls_print_no_notice(jail, monkeypatch, project, capsys):

    """jail stop and jail remote go through the real jail_env.main; only the jail-env script prints notices."""
    env = jail.jail_env
    calls = []
    monkeypatch.setattr(env, 'stop', lambda *a, **k: calls.append('stop'))
    monkeypatch.setattr(env, 'remote_control', lambda *a, **k: calls.append('remote') or 0)
    for words in (['stop', str(project)], ['remote', 'off', '--project', str(project)]):
        monkeypatch.setattr(sys, 'argv', ['jail', *words])
        assert jail.launcher.main() == 0
    assert calls == ['stop', 'remote'] and 'is now' not in capsys.readouterr().err


def test_a_settings_folder_swapped_for_a_symlink_after_the_checks_is_refused(jail, monkeypatch, tmp_path):
    """The folder passes plain() and the protected-folder check, then a component becomes a symlink to host
    settings before it's opened: the walk from / with O_NOFOLLOW refuses it."""
    real, host = tmp_path / 'real', tmp_path / 'host-settings'
    for d in (real, host):
        d.mkdir()
    (host / 'settings.json').write_text('{"host": "secret"}')
    swapped = tmp_path / 'swapped'
    swapped.mkdir()

    def checked_then_swapped(folder):
        swapped.rmdir()
        swapped.symlink_to(host)
        return swapped
    monkeypatch.setattr(jail.cli, 'plain', checked_then_swapped)
    monkeypatch.setattr(jail.cli, 'outside_protected', lambda *a: None)
    with pytest.raises(ValueError, match='real directory'):
        jail.cli.seed_files(str(swapped))


def test_a_failed_second_write_still_allows_a_retry(jail, monkeypatch, tmp_path):
    import profiles
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / 'settings.json').write_text('{"a": 1}')
    (seed / 'config.toml').write_text('model = "x"\n')
    real, writes = profiles.write_profile, []

    def flaky(root, rel, text, mode=0o600):
        writes.append(rel)
        if len(writes) == 2:
            raise OSError('disk full')
        return real(root, rel, text, mode)
    monkeypatch.setattr(profiles, 'write_profile', flaky)
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', 'work', '--settings-dir', str(seed)])
    with pytest.raises(OSError):
        jail.launcher.main()
    assert not config_file().exists()
    assert jail.launcher.main() == 0  # the retry adds the missing file and the config entry
    home = Path.home() / '.local/share/jail/homes/work'
    assert (home / '.claude/settings.json').is_file() and (home / '.codex/config.toml').read_text() == 'model = "x"\n'
    assert 'work' in jail.config.load()['profiles']


def test_an_empty_codex_config_is_a_valid_seed(jail, tmp_path):
    seed = tmp_path / 'seed'
    seed.mkdir()
    (seed / 'config.toml').write_text('')
    assert jail.cli.seed_files(str(seed)) == {'.codex/config.toml': ''}


@pytest.mark.parametrize('command', ['start', 'apps', 'cli'])
def test_a_workspace_pin_outside_login_is_refused_not_ignored(jail, project, command):
    """Only login used --chatgpt-workspace; elsewhere it was accepted and dropped, so a pin silently didn't apply."""
    with pytest.raises(ValueError, match='--chatgpt-workspace is for login only'):
        jail.jail_env.main([command, '--project', str(project), '--chatgpt-workspace', '3f1c2a7e-0b4d-4c8e-9a61-2d5f7e8b9c10'])

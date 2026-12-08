"""Strict profiles: only their own hosts, wider access refused, and host-managed settings that deny the CLIs' web tools.
What the pinned CLIs do with those settings is tested on real containers (integration: test_a_strict_profile_*)."""
import importlib
import json
import subprocess
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy', 'relay',
           'github_broker', 'sealed')
CLAUDE, CODEX = '/etc/claude-code/managed-settings.json', '/etc/codex/requirements.toml'


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    saved = {n: sys.modules.pop(n) for n in MODULES if n in sys.modules}
    yield SimpleNamespace(**{n: importlib.import_module(n) for n in MODULES})
    for n in MODULES:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def write(text='network = ["anthropic"]\nnetwork_strict = true\n', project=''):
    path = Path.home() / '.config/jail/config.toml'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'version = 1\n[defaults]\nprofile = "w"\n[profiles.w]\n{text}{project}')


def hosts(compiled):
    return {d.get('host') or '*.' + d['suffix'] for d in compiled['destinations']}


def anthropic(jail):
    return {d['host'] for d in jail.policy.presets()[1]['anthropic']['destinations']}


# ---- config.toml --------------------------------------------------------------------------------------

@pytest.mark.parametrize('text, message', [
    ('network_strict = "yes"', 'must be true or false'),
    ('network_strict = 1', 'must be true or false'),
    ('network_strict = true\nnetwork_mode = "open"', 'network_mode cannot be "open"'),
    ('network = []', 'unless allow_hosts lists a host'),
    ('network = []\nallow_hosts = []', 'unless allow_hosts lists a host'),
    ('network = [1]\nallow_hosts = ["a.example.com"]', 'must be a list of preset names'),
])
def test_bad_strict_settings_are_errors(jail, text, message):
    write(text + '\n')
    with pytest.raises(ValueError, match=message):
        jail.config.load()


@pytest.mark.parametrize('strict', ['', 'network_strict = true\n'])
def test_no_preset_at_all_with_one_host(jail, project, monkeypatch, capsys, strict):
    write(f'network = []\nallow_hosts = ["gateway.example.com:8443"]\n{strict}')
    compiled = jail.policy.compile(project, profile='w')
    assert [(d['host'], d['port']) for d in compiled['destinations']] == [('gateway.example.com', 8443)]
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'show', 'w'])
    assert jail.launcher.main() == 0
    shown = capsys.readouterr().out
    assert 'network        none\n' in shown and f'network strict {"yes" if strict else "no"}' in shown


def test_the_sealed_template(jail, monkeypatch, project):
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', 'eval', '--template', 'sealed'])
    assert jail.launcher.main() == 0
    text = (Path.home() / '.config/jail/config.toml').read_text()
    assert tomllib.loads(text)['profiles']['eval'] == {'network': ['anthropic', 'openai'], 'network_strict': True}
    compiled = jail.policy.compile(project, profile='eval')
    assert compiled['strict'] and 'github.com' not in hosts(compiled) and 'api.anthropic.com' in hosts(compiled)


# ---- Only the profile's own hosts ---------------------------------------------------------------------

def test_every_additive_source_is_left_out_and_denies_still_apply(jail, project):
    jail.policy.allow(project, 'granted.example.com')
    jail.policy.allow(project, 'timed.example.com', seconds=600)
    jail.policy.allow(project, 'research')
    write('network = ["anthropic"]\nallow_hosts = ["own.example.com"]\n')
    extra = ('project.example.com', 'saved.example.com:8443')
    assert {'granted.example.com', 'project.example.com', '*.wikipedia.org'} <= hosts(jail.policy.compile(project, extra, profile='w'))
    write('network = ["anthropic"]\nallow_hosts = ["own.example.com"]\nnetwork_strict = true\n')
    assert hosts(jail.policy.compile(project, extra, profile='w')) == anthropic(jail) | {'own.example.com'}
    jail.policy.deny(project, 'own.example.com')
    jail.policy.deny(project, 'claude.ai')
    compiled = jail.policy.compile(project, extra, profile='w')
    assert hosts(compiled) == anthropic(jail) - {'claude.ai'} and len(compiled['denies']) == 2


def test_net_allow_is_refused_for_a_strict_project_and_saves_nothing(jail, project, monkeypatch):
    write()
    monkeypatch.setattr(jail.network, 'require_current_shared_relay', lambda p, **k: None)

    def net(*words):
        monkeypatch.setattr(sys, 'argv', ['jail', 'net', *words, '--project', str(project)])
        return jail.launcher.main()
    for target in ('example.com', 'research'):
        with pytest.raises(ValueError, match='profile w of .* sets network_strict.*allow_hosts'):
            net('allow', target)
    assert jail.policy.load(project)['grants'] == []
    assert net('deny', 'claude.ai') == 0 and net('deny', '--remove', 'claude.ai') == 0
    write('network = ["anthropic"]\n')
    assert net('allow', 'example.com') == 0


@pytest.mark.parametrize('now', ['network = ["anthropic"]\n', 'network = ["anthropic"]\nnetwork_mode = "open"\n'])
def test_a_refresh_never_lifts_strict_from_a_running_relay(jail, project, tmp_path, monkeypatch, now):
    """Its container still runs with the denied tools' settings; only a new start changes both."""
    write()
    jail.policy.publish(tmp_path, project, profile='w')
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [tmp_path])
    write(now)
    jail.policy.allow(project, 'example.com')
    jail.network.refresh_policy(project)
    compiled = jail.policy.read_compiled(tmp_path)
    assert compiled['strict'] and compiled['mode'] == 'relay' and hosts(compiled) == anthropic(jail)


GONE = {
    'renamed': 'version = 1\n[profiles.other]\nnetwork = ["anthropic"]\nnetwork_strict = true\n',
    'no presets': 'version = 1\n[profiles.w]\n',
    'no file': None,
}


def change(text):
    path = Path.home() / '.config/jail/config.toml'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink() if text is None else path.write_text(text)


@pytest.mark.parametrize('how', GONE)
@pytest.mark.parametrize('by', ['refresh', 'reconcile'])
@pytest.mark.parametrize('start', ['preset', 'gateway'])
def test_a_strict_relay_never_gets_the_default_presets_back(jail, project, monkeypatch, how, by, start):
    """A profile that is gone or lists no presets means the defaults for a new start, and for this relay what it has."""
    env = jail.jail_env
    if start == 'preset':
        write()
    else:
        change('version = 1\n[profiles.w]\nnetwork = []\nallow_hosts = ["gateway.example.com"]\nnetwork_strict = true\n')
    relay = env.publish_policy(project, env.DEFAULT_STATE, (), 'w')
    before = hosts(jail.policy.read_compiled(relay))
    change(GONE[how])
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [relay])
    monkeypatch.setattr(env, 'configure_claude', lambda *a: None)
    for _ in range(2):  # and again: what a refresh wrote is what the next one reads
        if by == 'refresh':
            jail.network.refresh_policy(project)
        else:
            env.reconcile(project, env.DEFAULT_STATE, (), 'w', 'relay')
        data = jail.policy.read_compiled(relay)
        assert data['strict'] and hosts(data) <= before and (start == 'gateway' or hosts(data) == before)


def test_a_new_start_after_the_profile_went_does_not_keep_its_presets(jail, project):
    env = jail.jail_env
    write()
    env.publish_policy(project, env.DEFAULT_STATE, (), 'w')
    change(GONE['no presets'])
    relay = env.publish_policy(project, env.DEFAULT_STATE, (), 'w')
    assert 'github.com' in hosts(jail.policy.read_compiled(relay))


def test_a_reuse_is_refused_when_the_profile_turns_strict_meanwhile(jail, project, monkeypatch):
    env = jail.jail_env
    write('network = ["anthropic"]\n')
    relay = env.publish_policy(project, env.DEFAULT_STATE, (), 'w')
    monkeypatch.setattr(env, 'configure_claude', lambda *a: None)
    env.reconcile(project, env.DEFAULT_STATE, (), 'w', 'relay', False)
    write()  # after the start read the profile as not strict
    with pytest.raises(ValueError, match='network_strict changed'):
        env.reconcile(project, env.DEFAULT_STATE, (), 'w', 'relay', False)
    assert jail.policy.read_compiled(relay)['strict']  # and the relay is narrow already


@pytest.mark.parametrize('strict', [True, False])
def test_a_relay_from_before_profiles_narrows_for_the_profile_it_last_ran_with(jail, project, monkeypatch, strict):
    env = jail.jail_env
    write(f'network = ["anthropic", "github-extended"]\nnetwork_strict = {str(strict).lower()}\n')
    relay = env.publish_policy(project, env.DEFAULT_STATE, (), None)
    before = hosts(jail.policy.read_compiled(relay))
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [relay])
    monkeypatch.setattr(env, 'saved', lambda *a: ((), None, 'w'))
    jail.network.refresh_policy(project)
    data = jail.policy.read_compiled(relay)
    assert data.get('strict', False) == strict
    assert hosts(data) == (hosts(jail.policy.compile(project, profile='w')) if strict else before)


def test_a_relay_from_before_profiles_stays_narrow_when_the_profile_stops_being_strict_meanwhile(jail, project, monkeypatch):
    env = jail.jail_env
    write('network = ["anthropic", "github-extended"]\nnetwork_strict = true\n')
    relay = env.publish_policy(project, env.DEFAULT_STATE, (), None)
    jail.policy.allow(project, 'granted.example.org:443', None)
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [relay])
    monkeypatch.setattr(env, 'saved', lambda *a: ((), None, 'w'))
    publish = jail.policy.publish

    def loosened(*args, **kw):
        write('network = ["anthropic", "github-extended"]\n')
        return publish(*args, **kw)
    monkeypatch.setattr(jail.policy, 'publish', loosened)
    jail.network.refresh_policy(project)
    data = jail.policy.read_compiled(relay)
    assert data['strict'] and 'granted.example.org' not in hosts(data)


def test_a_listed_change_still_reaches_a_strict_relay(jail, project, tmp_path, monkeypatch):
    write()
    jail.policy.publish(tmp_path, project, profile='w')
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [tmp_path])
    write('network = ["openai"]\nnetwork_strict = true\n')
    jail.network.refresh_policy(project)
    assert hosts(jail.policy.read_compiled(tmp_path)) == hosts(jail.policy.compile(project, profile='w'))


@pytest.mark.parametrize('launched, now', [(False, True), (True, False)])
def test_a_profile_that_changes_mid_start_is_refused(jail, project, monkeypatch, launched, now):
    """The web tool files are chosen when the launch begins, and the relay's list when its policy is written."""
    write() if now else write('network = ["anthropic"]\n')
    folder = jail.paths.data_dir() / 'sessions/s'
    monkeypatch.setattr(jail.policy, 'note_engine', lambda *a: pytest.fail('went on'))
    if launched and not now:  # strict stays strict for the new policy, so nothing is mixed
        monkeypatch.setattr(jail.policy, 'note_engine', lambda *a: (_ for _ in ()).throw(KeyError('went on')))
        with pytest.raises(KeyError, match='went on'):
            jail.launcher.start_relay('s', project, 'w', 'relay', launched)
        assert jail.policy.read_compiled(folder)['strict']
        return
    with pytest.raises(ValueError, match='changed while the container was starting'):
        jail.launcher.start_relay('s', project, 'w', 'relay', launched)


def test_a_refresh_narrows_a_running_relay_at_once(jail, project, tmp_path, monkeypatch):
    write('network = ["anthropic"]\n')
    jail.policy.allow(project, 'example.com')
    jail.policy.publish(tmp_path, project, profile='w')
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [tmp_path])
    write()
    jail.network.refresh_policy(project)
    assert hosts(jail.policy.read_compiled(tmp_path)) == anthropic(jail)


@pytest.mark.parametrize('schema', [3, 4])
def test_an_open_relay_narrows_to_the_list_when_its_profile_becomes_strict(jail, project, tmp_path, monkeypatch, schema):
    """Its open tunnels close too, at the next recheck, and turning strict off again opens nothing."""
    relay, path = jail.relay, tmp_path / 'policy.json'
    monkeypatch.setattr(relay, 'POLICY_PATH', path)
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [tmp_path])
    write('network_mode = "open"\n')
    jail.policy.publish(tmp_path, project, profile='w', mode='open', schema=schema)

    def permitted(host):
        data = {**json.loads(path.read_text()), 'schema': 4}  # this relay's code; schema 3's reads mode the same way
        mode, rules, denies = relay.parse(data)
        monkeypatch.setattr(relay, 'current_policy', lambda: (mode, rules, denies))
        return relay.permitted(host, 443, '8.8.8.8')
    assert permitted('example.com')
    write()
    jail.policy.deny(project, 'claude.ai')
    jail.network.refresh_policy(project)
    data = jail.policy.read_compiled(tmp_path)
    assert (data['mode'], data['strict'], data['schema']) == ('relay', True, schema)
    assert not permitted('example.com') and permitted('api.anthropic.com') and not permitted('claude.ai')
    write('network_mode = "open"\n')
    jail.network.refresh_policy(project)
    assert not permitted('example.com') and jail.policy.read_compiled(tmp_path)['mode'] == 'relay'


def test_an_earlier_open_relay_that_became_strict_can_deny_a_suffix(jail, project, tmp_path, monkeypatch):
    """Its list is finite now, so it needs no policy it can't read."""
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [tmp_path])
    write('network_mode = "open"\n')
    jail.policy.publish(tmp_path, project, profile='w', mode='open', schema=3)
    write()
    jail.policy.deny(project, 'research')
    jail.network.refresh_policy(project)
    assert jail.policy.read_compiled(tmp_path)['schema'] == 3 and not jail.policy.refuses_all(tmp_path)


def test_net_show_never_calls_an_open_relay_strict(jail, project, monkeypatch, capsys):
    env = jail.jail_env
    write()
    relay = env.DEFAULT_STATE / env.names(project)[0] / 'relay'
    relay.mkdir(parents=True)
    jail.policy.publish(relay, project, profile='w')
    data = json.loads((relay / 'policy.json').read_text())
    (relay / 'policy.json').write_text(json.dumps({**data, 'mode': 'open'}))  # no writer makes one
    monkeypatch.setattr(env, 'inspect', lambda name: {'State': {'Running': True}})
    monkeypatch.setattr(jail.network, 'require_current_shared_relay', lambda p: None)
    jail.network.show(project)
    assert 'strict' not in capsys.readouterr().out
    jail.network.show(project, True)
    assert json.loads(capsys.readouterr().out)['relays'][0]['strict'] is False


def test_a_policy_with_another_kind_of_strict_is_refused(jail, project, tmp_path):
    (tmp_path / 'policy.json').write_text(json.dumps({**jail.policy.compile(project), 'strict': 'no'}))
    with pytest.raises(ValueError, match='not a compiled relay policy'):
        jail.policy.read_compiled(tmp_path)


def test_net_show_says_strict(jail, project, monkeypatch, capsys):
    write()
    monkeypatch.setattr(jail.jail_env, 'inspect', lambda name: None)
    monkeypatch.setattr(jail.network, 'require_current_shared_relay', lambda p: None)
    jail.network.show(project)
    assert 'strict: no saved grants or project hosts' in capsys.readouterr().out
    jail.network.show(project, True)
    assert json.loads(capsys.readouterr().out)['relays'][0]['strict'] is True


# ---- Runs ---------------------------------------------------------------------------------------------

def dry_run(jail, monkeypatch, capsys, project, *flags):
    monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(project), '--dry-run', *flags])
    assert jail.launcher.main() == 0
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize('own, asked, ok', [
    ('relay', None, True), ('relay', 'relay', True), ('relay', 'none', True), ('relay', 'open', False),
    ('relay', 'unrestricted', False), ('none', 'none', True), ('none', 'relay', False), ('none', 'open', False)])
def test_a_wider_network_is_refused(jail, monkeypatch, capsys, project, own, asked, ok):
    write(f'network = ["anthropic"]\nnetwork_strict = true\nnetwork_mode = "{own}"\n')
    flags = ['--temp', *(['--network', asked] if asked else [])]
    if ok:
        doc = dry_run(jail, monkeypatch, capsys, project, *flags)
        assert doc['services']['agent']['environment']['JAIL_NETWORK'] == (asked or own)
    else:
        with pytest.raises(ValueError, match=f'network_strict, so --network {asked} is refused'):
            dry_run(jail, monkeypatch, capsys, project, *flags)


def managed_mounts(run):
    words = [str(w) for w in run if str(w).startswith('type=bind')]
    return {t: w for t in (CLAUDE, CODEX) for w in words if f'dst={t}' in w}


@pytest.mark.parametrize('flags', [['--temp'], ['--fresh-home'], ['--temp', '--network', 'none']])
def test_temporary_runs_mount_the_managed_files_read_only(jail, monkeypatch, capsys, project, flags):
    write('network = ["anthropic"]\n')
    assert managed_mounts(dry_run(jail, monkeypatch, capsys, project, *flags)['podman_run']) == {}
    write()
    mounts = managed_mounts(dry_run(jail, monkeypatch, capsys, project, *flags)['podman_run'])
    assert set(mounts) == {CLAUDE, CODEX} and all(m.endswith(',ro') for m in mounts.values())
    assert not (jail.paths.data_dir() / 'managed').exists()  # a dry run writes nothing


def test_temporary_strict_plan_keeps_operator_input_visible_to_the_launch_checks(jail, monkeypatch, capsys, project, tmp_path):
    source = tmp_path / 'operator.json'
    source.write_text('{"permissions":{"deny":["Read(.env)"]}}')
    write('network = ["anthropic"]\nnetwork_strict = true\nmanaged_settings = "' + str(source) + '"\n')
    doc = dry_run(jail, monkeypatch, capsys, project, '--temp')
    mounts = doc['services']['agent']['volumes']
    source_mount, = [v for v in mounts if v['source'] == str(source)]
    assert source_mount['target'] == jail.config.MANAGED_SOURCE and source_mount['read_only']
    assert list(doc['services']['agent']['managed_files']).count(CLAUDE) == 1
    assert sum('dst=' + CLAUDE + ',' in word for word in doc['podman_run']) == 1


def test_a_temporary_relay_is_strict_and_its_files_exist(jail, monkeypatch, project):
    monkeypatch.syspath_prepend(str(ROOT / 'tests'))
    from test_lifecycle_races import Temp
    write()
    jail.policy.allow(project, 'example.com')
    seen = {}

    def on_wait(temp):
        seen['policy'] = json.loads((temp.folder / 'policy.json').read_text())
        return True
    real, captured = jail.launcher.run_args, {}
    monkeypatch.setattr(jail.launcher, 'run_args', lambda *a, **k: captured.setdefault('run', real(*a, **k)))
    assert Temp(jail, monkeypatch, project.resolve(), on_wait).run() == 0
    assert seen['policy']['strict'] is True and 'example.com' not in hosts(seen['policy'])
    for mount in managed_mounts(captured['run']).values():
        assert Path(mount.split('src=')[1].split(',')[0]).is_file()


@pytest.mark.parametrize('strict', [True, False])
def test_the_shared_container_mounts_the_managed_files_read_only(tmp_path, monkeypatch, strict):
    monkeypatch.syspath_prepend(str(ROOT / 'tests'))
    from test_invariants import start_shared
    path = Path.home() / '.config/jail/config.toml'
    path.parent.mkdir(parents=True)
    path.write_text(f'version = 1\n[profiles.default]\nnetwork = ["anthropic"]\nnetwork_strict = {str(strict).lower()}\n')
    sessions = []  # the fake start ends in a failure, which puts the previous session.json back
    profiles = importlib.import_module('profiles')
    real = profiles.write_managed
    monkeypatch.setattr(profiles, 'write_managed', lambda path, text, *a: (
        sessions.append(json.loads(text)) if path.name == 'session.json' else None) or real(path, text, *a))
    checked, rules = [], importlib.import_module('policy')
    check = rules.require_strict
    monkeypatch.setattr(rules, 'require_strict', lambda d, strict: checked.append((d.name, strict)) or check(d, strict))
    env, project, state, agent, calls = start_shared(tmp_path, monkeypatch)
    assert sessions[0]['network_strict'] is strict and checked == [('relay', strict)]
    mounts = managed_mounts(agent)
    assert set(mounts) == ({CLAUDE, CODEX} if strict else set()) and all(m.endswith(',ro') for m in mounts.values())
    policy = json.loads((state / env.names(project)[0] / 'relay/policy.json').read_text())
    assert policy.get('strict', False) == strict
    # Only the agent needs them.
    assert not any(managed_mounts(c) for c in calls if c[:1] == ('run',) and list(c) != list(agent))


@pytest.fixture
def shared(jail, monkeypatch, project, tmp_path, mounted_home):
    env = jail.jail_env
    state = tmp_path / 'share/jail/env-projects'
    relay = state / env.names(project)[0] / 'relay'
    relay.mkdir(parents=True)
    (state.parent / 'homes/w/.claude').mkdir(parents=True)

    def go(started, configured, busy=0, refreshed=None, last='w'):
        if refreshed is not None:  # a rule change while the profile said so
            write(f'network = ["anthropic"]\nnetwork_strict = {str(refreshed).lower()}\n')
            jail.policy.publish(relay, project, profile='w', strict=started)
        write(f'network = ["anthropic"]\nnetwork_strict = {str(configured).lower()}\n')
        session = relay.parent / 'policy/session.json'
        session.parent.mkdir(exist_ok=True)
        session.write_text(json.dumps({'profile': last, **({} if started is None else {'network_strict': started})}))
        info = mounted_home(env, project, state, last)
        events = []
        for name, value in (('inspect', lambda name: info), ('up_to_date', lambda info: True),
                            ('stopped', lambda name: False), ('ensure_engine', lambda: None),
                            ('started_under', lambda *a: True), ('active_sessions', lambda name: busy),
                            ('docker', lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout='', stderr='')),
                            ('start', lambda *a, **k: events.append(k['strict']))):
            monkeypatch.setattr(env, name, value)
        env.ensure(project, state, profile='w')
        return events
    go.relay = relay
    return go


@pytest.mark.parametrize('started, configured', [(False, True), (None, True), (True, False)])
def test_turning_strict_on_or_off_replaces_the_shared_container(shared, started, configured):
    assert shared(started, configured) == [configured]


@pytest.mark.parametrize('configured', [False, True])
def test_a_relay_narrowed_since_its_start_is_lifted_or_kept_only_by_a_replacement(jail, shared, project, configured):
    """Strict on, a rule change, strict off again: the settings match the start, but a reuse would republish the
    grants and project hosts. With strict still on, the container has no managed files either."""
    jail.policy.allow(project, 'example.com')
    assert shared(False, configured, refreshed=True) == [configured]
    assert hosts(jail.policy.read_compiled(shared.relay)) == anthropic(jail)  # untouched until that start


def test_a_start_that_must_wait_narrows_the_relay_at_once(jail, shared, project, monkeypatch):
    """The container keeps its sessions, and their tools; its relay need not stay wide for them."""
    jail.policy.allow(project, 'example.com')
    write('network = ["anthropic"]\n')
    jail.policy.publish(shared.relay, project, profile='w')
    assert 'example.com' in hosts(jail.policy.read_compiled(shared.relay))
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [shared.relay])
    with pytest.raises(ValueError, match='turned on.*--restart'):
        shared(False, True, busy=1)
    assert hosts(jail.policy.read_compiled(shared.relay)) == anthropic(jail)


def test_a_waiting_start_says_when_the_old_profiles_network_stays(shared):
    with pytest.raises(ValueError) as same:
        shared(False, True, busy=1)
    assert 'keeps the network' not in str(same.value)
    with pytest.raises(ValueError, match='Until then it keeps the network of profile old'):
        shared(False, True, busy=1, last='old')


def test_a_narrowed_relay_stays_narrow_while_sessions_hold_its_container(jail, shared, project):
    jail.policy.allow(project, 'example.com')
    with pytest.raises(ValueError, match=r'turned off since it started.*--restart'):
        shared(False, False, busy=1, refreshed=True)
    assert hosts(jail.policy.read_compiled(shared.relay)) == anthropic(jail)


@pytest.mark.parametrize('strict', [True, False])
def test_a_refresh_without_a_change_costs_no_replacement(shared, strict):
    assert shared(strict, strict, refreshed=strict) == []


def test_an_unreadable_policy_is_not_taken_for_the_wider_one(shared):
    (shared.relay / 'policy.json').write_text('not json')
    assert shared(False, False) == [False]  # replaced


def test_reconcile_never_lifts_strict_by_itself(jail, project, monkeypatch):
    env = jail.jail_env
    write()
    relay = env.publish_policy(project, env.DEFAULT_STATE, (), 'w')
    write('network = ["anthropic"]\n')
    monkeypatch.setattr(env, 'configure_claude', lambda *a: None)
    env.reconcile(project, env.DEFAULT_STATE, ('project.example.com',), 'w', 'open')
    data = jail.policy.read_compiled(relay)
    assert data['strict'] and data['mode'] == 'relay' and hosts(data) == anthropic(jail)


def test_a_strict_change_waits_for_running_sessions(shared):
    with pytest.raises(ValueError, match=r'network_strict was turned on.*--restart'):
        shared(False, True, busy=1)


@pytest.mark.parametrize('strict', [True, False])
def test_a_reused_container_keeps_strict(jail, shared, strict):
    assert shared(strict, strict) == []
    assert jail.policy.read_compiled(shared.relay).get('strict', False) == strict


def test_a_strict_profile_refuses_the_github_broker(jail, project, monkeypatch):
    env = jail.jail_env
    write()
    binding = {'app_id': 1, 'installation_id': 2, 'project': str(project), 'repositories': ['o/r'], 'repository_ids': [7],
               'permissions': {'contents': 'write'}, 'assignee': None}
    monkeypatch.setattr(jail.github_broker, 'check_app', lambda p, app: binding)
    monkeypatch.setattr(env, 'launch_gate', lambda *a, **k: pytest.fail('nothing may start'))
    with pytest.raises(ValueError, match='network_strict.*GitHub App broker.*jail github off'):
        env.ensure(project, env.DEFAULT_STATE)
    with pytest.raises(ValueError, match='GitHub App broker'):
        env.start_locked(project, env.DEFAULT_STATE, (), None, 'w', False, True, None, (), None, previous={}, mode='relay',
                         strict=True)


@pytest.mark.parametrize('flags', [['--temp'], ['--fresh-home'], ['--temp', '--network', 'none'], ['--temp', '--dry-run']])
def test_a_strict_profile_refuses_a_broker_bound_project_for_temporary_runs_too(jail, project, monkeypatch, flags):
    """Such a run uses no broker; the project's binding and the profile contradict each other all the same."""
    path = jail.github_broker.binding_path(project)
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({'app_id': 1, 'installation_id': 2, 'project': str(project), 'repositories': ['o/r'],
                                'repository_ids': [7], 'permissions': {'contents': 'write'}, 'assignee': None}))
    for name in ('ensure_launch_engine', 'ensure_image', 'start_relay'):
        monkeypatch.setattr(jail.launcher, name, lambda *a, **k: pytest.fail('nothing may start'))
    monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(project), *flags])
    write()
    with pytest.raises(ValueError, match='network_strict.*GitHub App broker'):
        jail.launcher.main()


@pytest.mark.parametrize('network', ['relay', 'none'])
def test_a_binding_saved_while_a_temporary_run_starts_still_refuses_it(jail, project, monkeypatch, network):
    monkeypatch.setattr(jail.policy, 'pin_engine', lambda engine: ('mac', None))
    launcher, closed = jail.launcher, []

    def bind(*args, **kwargs):
        path = jail.github_broker.binding_path(project)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({'app_id': 1, 'installation_id': 2, 'project': str(project), 'repositories': ['o/r'],
                                    'repository_ids': [7], 'permissions': {'contents': 'write'}, 'assignee': None}))

    monkeypatch.setattr(launcher, 'ensure_launch_engine', bind)
    monkeypatch.setattr(launcher, 'limits', lambda: {'memory': '1g', 'pids': 9})
    monkeypatch.setattr(launcher, 'ensure_image', lambda *a: None)
    monkeypatch.setattr(launcher, 'launch_gate', lambda *a, **k: type('Gate', (), {'close': lambda self: closed.append(1)})())
    monkeypatch.setattr(launcher, 'start_relay', lambda *a, **k: pytest.fail('nothing may start'))
    monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(project), '--temp', '--network', network])
    write()
    with pytest.raises(ValueError, match='network_strict.*GitHub App broker'):
        launcher.main()
    assert closed == [1]


def test_a_start_keeps_the_strictness_it_decided_on(jail, project, monkeypatch, tmp_path):
    """Its container gets the managed files, so a profile that stops being strict meanwhile must not widen its relay."""
    env = jail.jail_env
    write('network = ["anthropic"]\n')
    jail.policy.allow(project, 'example.com')
    state = env.DEFAULT_STATE
    relay = state / env.names(project)[0] / 'relay'
    monkeypatch.setattr(env, 'configure_claude', lambda *a: None)

    class Started(Exception):
        pass

    def docker(*args, **kw):
        if args[0] == 'run' and '-d' in args:
            raise Started
        out = json.dumps([{'subnets': [{'subnet': '10.89.0.0/24'}]}]) if args[:2] == ('network', 'inspect') else ''
        return subprocess.CompletedProcess(args, 0, stdout=out, stderr='')
    for name, value in (('docker', docker), ('engine', lambda: None), ('inspect', lambda n: None), ('stop', lambda *a, **k: None),
                        ('prepare_accounts', lambda policy: None), ('server_identity', lambda base: base)):
        monkeypatch.setattr(env, name, value)
    with pytest.raises(Started):
        env.start(project, state, profile='w', strict=True)
    assert hosts(jail.policy.read_compiled(relay)) == anthropic(jail)
    env.reconcile(project, state, ('project.example.com',), 'w', 'relay', True)
    assert hosts(jail.policy.read_compiled(relay)) == anthropic(jail)


def test_a_temporary_run_keeps_the_strictness_it_planned_with(jail, monkeypatch, project):
    write()
    jail.policy.allow(project, 'example.com')
    real, seen = jail.launcher.start_relay, {}

    class Stop(Exception):
        pass

    def start_relay(session, *args):
        write('network = ["anthropic"]\n')
        with pytest.raises(OSError):
            real(session, *args)
        seen.update(json.loads((jail.paths.data_dir() / 'sessions' / session / 'policy.json').read_text()))
        raise Stop

    def docker(*a, **k):
        if a[:2] == ('network', 'create'):
            raise OSError('far enough')
        return subprocess.CompletedProcess(a, 0, stdout='', stderr='')
    monkeypatch.setattr(jail.launcher, 'docker', docker)
    for name in ('engine', 'ensure_image', 'ensure_launch_engine', 'stop_relay'):
        monkeypatch.setattr(jail.launcher, name, lambda *a, **k: None)
    monkeypatch.setattr(jail.launcher, 'limits', lambda: {'memory': 1 << 30, 'pids': 64})
    monkeypatch.setattr(jail.launcher, 'start_relay', start_relay)
    monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(project), '--temp'])
    with pytest.raises(Stop):
        jail.launcher.main()
    assert hosts(seen) == anthropic(jail)


def test_a_strict_open_start_is_refused(jail, project, monkeypatch):
    """config.toml cannot say both; a change between two reads of it could."""
    write()
    monkeypatch.setattr(jail.jail_env, 'engine', lambda: None)
    with pytest.raises(ValueError, match='changed while the container was starting'):
        jail.jail_env.start(project, jail.jail_env.DEFAULT_STATE, profile='w', network_mode='open')


@pytest.mark.parametrize('flags', [['--apps'], ['--remote']])
@pytest.mark.parametrize('strict', [True, False])
def test_unqualified_routes_say_so(jail, monkeypatch, project, capsys, flags, strict):
    env = jail.jail_env
    write(f'network = ["anthropic"]\nnetwork_strict = {str(strict).lower()}\n')
    env.home_dir(env.DEFAULT_STATE, 'w').mkdir(parents=True)
    for name, value in (('ensure', lambda *a, **k: 'w'), ('start_remote', lambda *a: set()), ('guidance', lambda *a: ''),
                        ('set_apps', lambda *a: None), ('signed_in', lambda *a: True), ('inspect', lambda name: None)):
        monkeypatch.setattr(env, name, value)
    monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(project), *flags])
    assert jail.launcher.main() == 0
    assert ('not qualified for Claude Desktop, the ChatGPT app, T3 Code, Remote Control' in capsys.readouterr().err) == strict


def test_an_image_of_your_own_says_so(jail, monkeypatch, project, capsys):
    write()
    monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(project), '--dry-run', '--image', 'localhost/other'])
    assert jail.launcher.main() == 0
    assert 'not qualified' in capsys.readouterr().err


def test_the_web_tool_probe_runs_nothing_outside_a_container():
    """It tries to write under /etc, which is only a test inside a container."""
    if Path('/run/.containerenv').exists():
        pytest.skip('the probe would run here')
    env = {'PATH': '/usr/bin:/bin', 'JAIL': '1'}
    r = subprocess.run([sys.executable, '-I', str(ROOT / 'integration/probe.py'), 'web-tools'], capture_output=True, text=True,
                       env=env, timeout=30)
    assert r.returncode and 'in a Jail container only' in r.stderr and not r.stdout


def test_the_gateway_recipes_codex_config_selects_its_provider_and_credential(jail):
    """Read from the wiki. The pinned Codex loads it and selects the provider (checked by hand: config/read)."""
    wiki = (ROOT / 'wiki/Security.md').read_text()
    blocks = [b.split('```')[0] for b in wiki.split('```toml\n')[1:]]
    codex = tomllib.loads(next(b for b in blocks if 'model_providers' in b).replace('\n   ', '\n'))
    provider = codex['model_providers'][codex['model_provider']]
    assert provider['wire_api'] == 'responses' and provider['base_url'].startswith('https://gateway.example.com/')
    import session
    assert provider['env_key'] in session.PROVIDER_KEYS
    profile = next(b for b in blocks if 'network_strict' in b)
    data = jail.config.validate({'version': 1, **tomllib.loads(profile.replace('\n   ', '\n'))})
    assert data['profiles']['work-eval']['allow_hosts'] == ['gateway.example.com']
    import launcher
    assert 'config.toml' in launcher.SEED_FILES and '--settings-dir' in wiki
    for text in (b.split('```')[0] for b in wiki.split('```json\n')[1:]):
        if 'gateway key' in text:
            assert set(json.loads(text)) <= set(session.PROVIDER_KEYS)


# ---- The managed files --------------------------------------------------------------------------------

def test_the_codex_file_repeats_the_images_constraints_and_turns_search_off(jail):
    image = tomllib.loads((ROOT / 'containers/codex-requirements.toml').read_text())
    managed = tomllib.loads(jail.sealed.contents()[CODEX])
    assert image and managed == {**image, 'allowed_web_search_modes': ['disabled']}


def test_a_table_in_the_images_constraints_stays_itself(jail, monkeypatch, tmp_path):
    """The added key is top-level, whatever tables the image's file grows."""
    (tmp_path / 'codex-requirements.toml').write_text('a = 1\n[t]\nb = 2\n')
    monkeypatch.setattr(jail.sealed, '__file__', str(tmp_path / 'sealed.py'))
    assert tomllib.loads(jail.sealed.contents()[CODEX]) == {'a': 1, 't': {'b': 2}, 'allowed_web_search_modes': ['disabled']}


def test_the_claude_file_denies_both_web_tools(jail):
    assert json.loads(jail.sealed.contents()[CLAUDE]) == {'permissions': {'deny': ['WebSearch', 'WebFetch']}}


def test_state_keys_respect_existing_volume_case_and_saved_rules(jail, tmp_path):
    import hashlib

    actual = tmp_path / 'Project'
    alternate = tmp_path / 'project'
    actual.mkdir()
    if not alternate.exists():
        alternate.mkdir()
        assert jail.policy.project_key(actual) != jail.policy.project_key(alternate)
        return
    old_key = hashlib.sha256(str(alternate).encode()).hexdigest()[:16]
    old = jail.policy.rules_dir() / (old_key + '.json')
    old.parent.mkdir(parents=True)
    data = {'project': str(alternate), 'grants': [], 'denies': [{'host': 'example.org', 'port': 443}]}
    old.write_text(json.dumps(data))
    for spelling in (actual, alternate):
        assert jail.policy.load(spelling) == data
        assert jail.jail_env.names(spelling)[0] == old_key
        assert jail.github_broker.binding_path(spelling).stem == old_key
    canonical_key = hashlib.sha256(str(actual).encode()).hexdigest()[:16]
    old.with_name(canonical_key + '.json').write_text(json.dumps(dict(data, project=str(actual))))
    with pytest.raises(ValueError, match='Conflicting Jail state'):
        jail.policy.load(actual)


def test_binding_without_a_project_field_keeps_its_exact_key(jail, project, tmp_path):
    binding = jail.github_broker.binding_path(project)
    binding.parent.mkdir(parents=True)
    binding.write_text('{"repository_ids":[1],"app_id":1,"installation_id":2,"permissions":{"metadata":"read"}}')
    assert jail.github_broker.binding_for(project)['repository_ids'] == [1]
    other = tmp_path / 'other'
    other.mkdir()
    assert jail.github_broker.binding_for(other) is None


def test_strict_settings_preserve_operator_policy(jail):
    operator = {'permissions': {'deny': ['Read(.env)', 'WebSearch']}, 'env': {'APP_MODE': 'test'}}
    compiled = jail.sealed.files(managed=json.dumps(operator).encode())[CLAUDE]
    result = json.loads(compiled.read_text())
    assert result['env'] == operator['env']
    assert result['permissions']['deny'] == ['Read(.env)', 'WebSearch', 'WebFetch']
    assert compiled.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize('bad', [{'permissions': False}, {'permissions': {'deny': 'WebSearch'}}])
def test_strict_settings_refuse_incompatible_operator_policy(jail, bad):
    with pytest.raises(ValueError, match='Managed settings permissions'):
        jail.sealed.files(managed=json.dumps(bad).encode())


def test_the_files_are_host_only_and_never_change_under_a_running_container(jail, monkeypatch, project):
    files = jail.sealed.files()
    folder = jail.paths.data_dir() / 'managed'
    assert {p.parent for p in files.values()} == {folder} and folder.stat().st_mode & 0o777 == 0o700
    assert all(p.stat().st_mode & 0o777 == 0o644 for p in files.values())
    before = {p: p.stat().st_ino for p in files.values()}
    assert jail.sealed.files() == files and {p: p.stat().st_ino for p in files.values()} == before
    monkeypatch.setattr(jail.sealed, 'CLAUDE_SETTINGS', '{}\n')  # a later Jail's
    later = jail.sealed.files()
    assert later[CLAUDE] != files[CLAUDE] and files[CLAUDE].stat().st_ino == before[files[CLAUDE]]
    with pytest.raises(ValueError, match="host-only state"):
        jail.launcher.workspace(folder)


@pytest.mark.parametrize('damage', ['edited', 'removed'])
def test_a_damaged_managed_file_is_written_again(jail, damage):
    path = jail.sealed.files()[CLAUDE]
    path.unlink() if damage == 'removed' else path.write_text('{}')
    assert jail.sealed.files()[CLAUDE].read_text() == jail.sealed.contents()[CLAUDE]


def test_symlinked_managed_files_are_refused(jail, tmp_path):
    path = jail.sealed.files()[CLAUDE]
    path.unlink()
    (tmp_path / 'other').write_text('{}')
    path.symlink_to(tmp_path / 'other')
    with pytest.raises(ValueError, match='must be a regular file'):
        jail.sealed.files()
    assert (tmp_path / 'other').read_text() == '{}'
    path.unlink()
    folder = path.parent
    for p in folder.iterdir():
        p.unlink()
    folder.rmdir()
    folder.symlink_to(tmp_path)
    with pytest.raises(ValueError, match='must not contain symlinks'):
        jail.sealed.files()


def test_the_pinned_clis_are_the_ones_checked():
    """A new version needs the release check again: integration test_a_strict_profile_denies_the_web_tools_*, and the
    version named in wiki/Security.md."""
    pinned = json.loads((ROOT / 'containers/cli/package.json').read_text())['dependencies']
    wiki = (ROOT / 'wiki/Security.md').read_text()
    assert f'Claude Code {pinned["@anthropic-ai/claude-code"]}' in wiki and f'Codex {pinned["@openai/codex"]}' in wiki

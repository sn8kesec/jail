"""Suffix rules of reviewed presets: what they match, how denies decide first, and what relays and versions from before
them make of one."""
import hashlib
import importlib
import importlib.util
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy', 'relay')
TABLE = {'schema': 1, 'default': ['base'], 'presets': {
    'base': {'about': 'b', 'destinations': [{'host': 'api.example.com', 'reason': 'r'}]},
    'docs': {'about': 'd', 'destinations': [
        {'suffix': 'docs.example.org', 'reason': 'r', 'user_content': True},
        {'host': 'plain.example.org', 'reason': 'r'}]},
    'wide': {'about': 'w', 'destinations': [{'suffix': 'example.org', 'reason': 'r'}]}}}


@pytest.fixture
def jail(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    saved = {n: sys.modules.pop(n) for n in MODULES if n in sys.modules}
    loaded = SimpleNamespace(**{n: importlib.import_module(n) for n in MODULES})
    (tmp_path / 'presets.json').write_text(json.dumps(TABLE))
    monkeypatch.setattr(loaded.policy, 'PRESETS_FILE', tmp_path / 'presets.json')
    yield loaded
    for n in MODULES:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def write(text):
    path = Path.home() / '.config/jail/config.toml'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def names(policy, rows):
    return {policy.name(r) for r in rows}


@pytest.fixture
def relay(jail, monkeypatch, tmp_path, project):
    """decide(host) for the project's current rules, through the real compiled file."""
    folder = tmp_path / 'relay'
    folder.mkdir()
    monkeypatch.setattr(jail.relay, 'POLICY_PATH', folder / 'policy.json')

    def decide(host, port=443, mode='relay'):
        jail.policy.publish(folder, project, mode=mode)
        jail.relay._cache['key'] = None
        return jail.relay.permitted(host, port, '8.8.8.8')
    decide.folder = folder
    return decide


# ---- What a suffix matches ----------------------------------------------------------------------------

@pytest.mark.parametrize('host, allowed', [
    ('docs.example.org', True), ('a.docs.example.org', True), ('a.b.docs.example.org', True),
    ('baddocs.example.org', False), ('a-docs.example.org', False), ('example.org', False), ('other.example.org', False),
    ('docs.example.org.evil.com', False), ('docs.example.org.', False), ('a.docs.example.org.', False),
    ('.docs.example.org', False), ('a..docs.example.org', False), ('-a.docs.example.org', False),
    ('x' * 64 + '.docs.example.org', False), ('org', False),
])
def test_a_suffix_matches_whole_labels_of_public_names_only(jail, relay, project, host, allowed):
    jail.policy.allow(project, 'docs')
    assert relay(host) == allowed
    assert not relay(host, 8443)  # the port is part of the rule


def test_a_hostname_is_checked_before_any_suffix_is_built_from_it(jail, monkeypatch, tmp_path):
    """The CONNECT line can be 8 KB of short labels, and every suffix of those is a quadratic amount of text. An
    exact rule for a name of another form still decides."""
    path = tmp_path / 'policy.json'
    path.write_text(json.dumps({'schema': 4, 'mode': 'open', 'denies': [], 'destinations': [
        {'host': 'gateway', 'port': 443}, {'suffix': 'docs.example.org', 'port': 443}]}))
    monkeypatch.setattr(jail.relay, 'POLICY_PATH', path)
    real, built = jail.relay.matching, []
    monkeypatch.setattr(jail.relay, 'matching', lambda host: built.append(host) or real(host))
    for host in ('a.' * 4000 + 'docs.example.org', 'a..docs.example.org', '1.1.1.1', 'x' * 64 + '.docs.example.org'):
        assert jail.relay.decide(host, 443)[1] == 'not a public hostname'
    assert jail.relay.decide('gateway', 443)[1] is None and built == []
    assert jail.relay.decide('a.docs.example.org', 443)[1] is None and built == ['a.docs.example.org']


def test_the_default_destinations_may_hold_a_suffix(jail):
    table = {**TABLE, 'default': ['docs']}
    jail.policy.PRESETS_FILE.write_text(json.dumps(table))
    rows = jail.jail_env.destinations(('claude',), ('x.example.com',))['destinations']
    assert {'suffix': 'docs.example.org', 'port': 443, 'private': False} in rows
    assert {'host': 'x.example.com', 'port': 443, 'private': False} in rows


@pytest.mark.parametrize('rule, name, covered', [
    ('*.example.org', 'example.org', True), ('*.example.org', 'a.example.org', True), ('*.example.org', '*.a.example.org', True),
    ('*.example.org', 'badexample.org', False), ('*.example.org', '*.badexample.org', False), ('*.a.example.org', '*.example.org', False),
    ('example.org', 'a.example.org', False), ('example.org', '*.example.org', False)])
def test_the_host_decides_by_whole_labels_too(jail, rule, name, covered):
    assert jail.policy.covers(rule, name) == covered


def test_a_suffix_row_never_allows_a_private_address(jail, monkeypatch, tmp_path):
    path = tmp_path / 'policy.json'
    path.write_text(json.dumps({'schema': 4, 'mode': 'relay', 'denies': [],
                                'destinations': [{'suffix': 'docs.example.org', 'port': 443, 'private': True}]}))
    monkeypatch.setattr(jail.relay, 'POLICY_PATH', path)
    assert jail.relay.permitted('a.docs.example.org', 443, '8.8.8.8')
    assert not jail.relay.permitted('a.docs.example.org', 443, '10.0.0.1')


@pytest.mark.parametrize('row', [{'suffix': 'org'}, {'suffix': ''}, {'suffix': '*.org'}, {'suffix': '1.1.1.1'}, {'suffix': None},
                                 {'host': '*.example.org'}, {'host': 'a.org', 'suffix': 'a.org'}, {}])
@pytest.mark.parametrize('key', ['destinations', 'denies'])
def test_a_row_the_relay_cannot_place_allows_nothing_at_all(jail, monkeypatch, tmp_path, row, key):
    policy = {'schema': 4, 'mode': 'open', 'destinations': [], 'denies': []}
    policy[key] = [{**row, 'port': 443}]
    path = tmp_path / 'policy.json'
    path.write_text(json.dumps(policy))
    monkeypatch.setattr(jail.relay, 'POLICY_PATH', path)
    with pytest.raises(ValueError, match='policy unavailable'):
        jail.relay.decide('a.example.org', 443)


@pytest.mark.parametrize('suffix', ['github.io', 'k12.ca.us', 'example.org'])
def test_the_suffix_check_knows_no_public_suffix_list(jail, suffix):
    """github.io and k12.ca.us are public suffixes that it lets through: the review checks those (public_suffix)."""
    jail.policy.check_suffix(suffix)


@pytest.mark.parametrize('suffix', ['com', 'io', 'co.uk', 'com.au', 'ne.jp', 'gouv.fr', 'school.nz', '', 'localhost', '1.1.1.1',
                                    '*.example.org', 'Example.org', 'example.org.', 'example.org:443', ' example.org'])
def test_a_common_public_suffix_or_anything_but_a_plain_name_is_refused_in_a_preset(jail, suffix):
    table = json.loads(json.dumps(TABLE))
    table['presets']['wide']['destinations'][0]['suffix'] = suffix
    jail.policy.PRESETS_FILE.write_text(json.dumps(table))
    with pytest.raises(ValueError, match='not a name a preset can allow with its subdomains'):
        jail.policy.presets()


@pytest.mark.parametrize('command', ['allow', 'deny'])
def test_a_suffix_comes_only_from_a_preset(jail, project, command):
    with pytest.raises(ValueError, match='wildcards are not allowed'):
        getattr(jail.policy, command)(project, '*.docs.example.org')
    write('version = 1\n[profiles.w]\nallow_hosts = ["*.docs.example.org"]\n')
    with pytest.raises(ValueError, match='wildcards'):
        jail.config.load()


# ---- Denies decide first ------------------------------------------------------------------------------

@pytest.mark.parametrize('mode', ['relay', 'open'])
def test_one_denied_host_under_an_allowed_suffix(jail, relay, project, mode):
    jail.policy.allow(project, 'docs')
    jail.policy.deny(project, 'bad.docs.example.org')
    assert not relay('bad.docs.example.org', mode=mode)
    assert relay('good.docs.example.org', mode=mode) and relay('docs.example.org', mode=mode)
    assert relay('sub.bad.docs.example.org', mode=mode)  # a host deny is that host alone, as always
    jail.policy.allow(project, 'docs')  # the preset again doesn't undo it
    assert not relay('bad.docs.example.org', mode=mode)
    with pytest.raises(ValueError, match=r'bad.docs.example.org:443 is denied .*by jail net deny bad.docs.example.org'):
        jail.policy.allow(project, 'bad.docs.example.org')
    jail.policy.deny(project, 'bad.docs.example.org', remove=True)
    assert relay('bad.docs.example.org', mode=mode)


@pytest.mark.parametrize('mode', ['relay', 'open'])
def test_a_denied_suffix_beats_exact_hosts_grants_and_open_mode(jail, relay, project, mode):
    write('version = 1\n[profiles.default]\nallow_hosts = ["b.docs.example.org"]\n')
    jail.policy.allow(project, 'a.docs.example.org')
    jail.policy.deny(project, 'docs')
    for host in ('a.docs.example.org', 'b.docs.example.org', 'docs.example.org', 'c.docs.example.org', 'plain.example.org'):
        assert not relay(host, mode=mode), host
    compiled = jail.policy.compile(project, ('b.docs.example.org',))
    assert names(jail.policy, compiled['destinations']) == {'api.example.com'}
    with pytest.raises(ValueError, match=r'by jail net deny docs\)'):
        jail.policy.allow(project, 'a.docs.example.org')
    jail.policy.deny(project, 'docs', remove=True)
    assert relay('a.docs.example.org', mode=mode) == (mode == 'open')  # the deny deleted the grant it covered


def test_a_denied_part_of_a_wider_suffix(jail, relay, project):
    jail.policy.allow(project, 'wide')
    jail.policy.deny(project, 'docs')
    assert relay('a.example.org') and not relay('a.docs.example.org') and not relay('docs.example.org')
    with pytest.raises(ValueError, match='denied'):
        jail.policy.allow(project, 'docs')
    jail.policy.deny(project, 'wide')
    assert not relay('a.example.org')
    jail.policy.deny(project, 'docs', remove=True)
    assert not relay('a.docs.example.org')  # still inside the wider deny


def test_allow_and_deny_of_a_preset_store_and_remove_its_suffix(jail, project, capsys, monkeypatch):
    policy = jail.policy
    policy.allow(project, 'docs', seconds=600)
    assert {**policy.load(project)['grants'][0], 'expires': 0} == {
        'suffix': 'docs.example.org', 'port': 443, 'reason': 'r', 'source': 'docs', 'expires': 0}
    row = next(r for r in policy.compile(project)['destinations'] if 'suffix' in r)
    assert row['suffix'] == 'docs.example.org' and row['expires']
    policy.deny(project, 'docs')
    data = policy.load(project)
    assert not data['grants'] and {'suffix': 'docs.example.org', 'port': 443, 'source': 'docs'} in data['denies']
    policy.deny(project, 'docs', remove=True)
    assert policy.load(project)['denies'] == []


def test_an_expired_suffix_grant_ends(jail, monkeypatch, tmp_path):
    path = tmp_path / 'policy.json'
    path.write_text(json.dumps({'schema': 4, 'mode': 'relay', 'denies': [], 'destinations': [
        {'suffix': 'docs.example.org', 'port': 443, 'expires': 100}]}))
    monkeypatch.setattr(jail.relay, 'POLICY_PATH', path)
    assert jail.relay.allowed('a.docs.example.org', 443, now=99)
    assert not jail.relay.allowed('a.docs.example.org', 443, now=100)


# ---- Relays and versions from before suffix rows ------------------------------------------------------

@pytest.fixture
def up(jail, monkeypatch):
    """The names of the running containers, as the engine would list them."""
    names = set()
    monkeypatch.setattr(jail.network, 'running_containers',
                        lambda engine, *, name=None, allow_offline=False: [{'Name': name}] if name in names else [])
    return names


def step_3(jail, folder, project, mode):
    """A live relay's folder as step 3 left it."""
    jail.policy.publish(folder, project, mode=mode, schema=3)
    return folder


@pytest.mark.parametrize('schema, mode', [(2, 'relay'), (3, 'relay'), (3, 'open')])
def test_an_earlier_relay_gets_no_suffix_row(jail, project, tmp_path, monkeypatch, schema, mode):
    """It would refuse the whole file (3) or misplace the row; without the row it reaches less."""
    jail.policy.publish(tmp_path, project, mode=mode, schema=schema)
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [tmp_path])
    jail.policy.allow(project, 'docs')
    jail.network.refresh_policy(project)
    data = json.loads((tmp_path / 'policy.json').read_text())
    assert data['schema'] == schema and 'suffix' not in json.dumps(data)
    assert {r['host'] for r in data['destinations']} == {'api.example.com', 'plain.example.org'}


@pytest.mark.parametrize('schema', [2, 3])
def test_an_earlier_allowlist_relay_still_applies_a_denied_suffix(jail, project, tmp_path, monkeypatch, schema):
    """Its list is finite, so leaving out every host the suffix covers is the whole deny."""
    jail.policy.allow(project, 'a.docs.example.org')
    jail.policy.publish(tmp_path, project, schema=schema)
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [tmp_path])
    jail.policy.deny(project, 'docs')
    jail.network.refresh_policy(project)
    data = json.loads((tmp_path / 'policy.json').read_text())
    assert data['schema'] == schema and {r['host'] for r in data['destinations']} == {'api.example.com'}


def test_an_earlier_open_relay_refuses_everything_when_it_cannot_deny_a_suffix(jail, project, tmp_path, monkeypatch, up):
    """It allows every host no exact deny names, so an ignored suffix deny would leave the hosts reachable."""
    step_3(jail, tmp_path, project, 'open')
    up.add(tmp_path.name + '-relay')
    other = tmp_path / 'other'
    other.mkdir()
    jail.policy.publish(other, project, mode='open')
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [tmp_path, other])
    jail.policy.deny(project, 'docs')
    with pytest.raises(ValueError, match='cannot deny subdomains, so it refuses all traffic'):
        jail.network.refresh_policy(project)
    assert json.loads((tmp_path / 'policy.json').read_text())['schema'] == 4  # its code refuses it, see below
    assert jail.policy.relay_schema(tmp_path) == 3 and jail.policy.refuses_all(tmp_path)
    assert jail.policy.relay_schema(other) == 4 and not jail.policy.refuses_all(other)
    assert {'suffix': 'docs.example.org', 'port': 443} in json.loads((other / 'policy.json').read_text())['denies']
    jail.policy.allow(project, 'b.example.com')
    with pytest.raises(ValueError, match='refuses all traffic'):  # said again by every change until it ends
        jail.network.refresh_policy(project)
    jail.policy.deny(project, 'docs', remove=True)
    jail.network.refresh_policy(project)
    data = json.loads((tmp_path / 'policy.json').read_text())
    assert (data['schema'], data['mode']) == (3, 'open') and 'suffix' not in json.dumps(data)
    assert not jail.policy.refuses_all(tmp_path) and not (tmp_path / 'relay-schema').exists()


def test_net_show_reports_a_relay_that_refuses_everything(jail, project, monkeypatch, capsys, fake_engine, up):
    env = jail.jail_env
    up.add(env.names(project)[2])
    relay = env.DEFAULT_STATE / env.names(project)[0] / 'relay'
    relay.mkdir(parents=True)
    step_3(jail, relay, project, 'open')
    jail.policy.deny(project, 'docs')
    with pytest.raises(ValueError, match='the shared container'):
        jail.network.refresh_policy(project)
    monkeypatch.setattr(env, 'inspect', lambda name: {'State': {'Running': True}})
    monkeypatch.setattr(jail.network, 'require_current_shared_relay', lambda p: None)
    jail.network.show(project)
    text = capsys.readouterr().out
    assert 'refuses all traffic' in text and 'any public hostname' not in text and 'api.example.com' not in text
    jail.network.show(project, True)
    data = json.loads(capsys.readouterr().out)
    assert data['relays'][0]['refuses_all'] is True and data['destinations'] == []


@pytest.mark.parametrize('kind', ['shared', 'temp'])
def test_a_stopped_earlier_relay_is_not_reported_and_the_next_start_still_denies(jail, project, tmp_path, monkeypatch, up, kind):
    """jail stop leaves the policy file, which says nothing about a running relay. An unrelated change succeeds, and
    the deny is in what the next start writes."""
    env = jail.jail_env
    folder = env.DEFAULT_STATE / env.names(project)[0] / 'relay' if kind == 'shared' else jail.paths.data_dir() / 'sessions/s-temp-1'
    folder.mkdir(parents=True)
    step_3(jail, folder, project, 'open')
    (folder / 'project').write_text(f'{project}\n')
    monkeypatch.setattr(jail.network, 'require_current_shared_relay', lambda p, **k: None)
    relay = env.names(project)[2] if kind == 'shared' else 's-temp-1-relay'
    up.add(relay)

    def net(*words):
        monkeypatch.setattr(sys, 'argv', ['jail', 'net', *words, '--project', str(project)])
        return jail.launcher.main()
    with pytest.raises(ValueError, match='refuses all traffic'):
        net('deny', 'docs')
    up.clear()  # jail stop
    assert net('allow', 'b.example.com') == 0
    jail.policy.publish(folder, project, mode='open')  # what a start writes
    monkeypatch.setattr(jail.relay, 'POLICY_PATH', folder / 'policy.json')
    jail.relay._cache['key'] = None
    assert not jail.relay.allowed('a.docs.example.org', 443) and jail.relay.allowed('b.example.com', 443)
    up.add(relay)
    assert not jail.policy.refuses_all(folder) and net('allow', 'c.example.com') == 0


def test_an_engine_that_cannot_say_what_runs_is_not_taken_as_stopped(jail, project, tmp_path, monkeypatch):
    step_3(jail, tmp_path, project, 'open')
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [tmp_path])

    def unknown(*a, **k):
        raise ValueError("Can't list running Jail containers")
    monkeypatch.setattr(jail.network, 'running_containers', unknown)
    jail.policy.deny(project, 'docs')
    with pytest.raises(ValueError, match="Can't list"):
        jail.network.refresh_policy(project)


def test_a_new_start_forgets_what_an_earlier_relay_read(jail, project, tmp_path):
    """Also a record left stale: a policy below schema 4 always says what its own relay reads."""
    step_3(jail, tmp_path, project, 'open')
    jail.policy.deny(project, 'docs')
    jail.policy.publish(tmp_path, project, mode='open', schema=3)
    assert jail.policy.refuses_all(tmp_path)
    jail.policy.publish(tmp_path, project, mode='open')
    assert jail.policy.relay_schema(tmp_path) == 4 and not jail.policy.refuses_all(tmp_path)
    jail.policy.publish(tmp_path, project, schema=2)
    (tmp_path / 'relay-schema').write_text('3')
    assert jail.policy.relay_schema(tmp_path) == 2


def test_a_reused_earlier_relay_keeps_its_schema_through_the_refusal(jail, project, monkeypatch):
    env = jail.jail_env
    relay = env.DEFAULT_STATE / env.names(project)[0] / 'relay'
    relay.mkdir(parents=True)
    step_3(jail, relay, project, 'open')
    jail.policy.deny(project, 'docs')
    jail.policy.publish(relay, project, mode='open', schema=3)
    jail.policy.deny(project, 'docs', remove=True)
    monkeypatch.setattr(env, 'configure_claude', lambda *a: None)
    env.reconcile(project, env.DEFAULT_STATE, (), 'default', 'open')
    assert json.loads((relay / 'policy.json').read_text())['schema'] == 3


def test_the_step_3_relay_code_refuses_schema_4_and_any_suffix_row(jail, project, tmp_path):
    """tests/data/step3/relay.py is the relay as it was with schema 3, and stays byte for byte: it stands
    for relays that already run, so a change to it would test code nobody has."""
    digest = hashlib.sha256((ROOT / 'tests/data/step3/relay.py').read_bytes()).hexdigest()
    assert digest == '9f14d612211d0de88baf8adb540f5f3643148553bd34eda4e0b8135a4fc2e618'
    spec = importlib.util.spec_from_file_location('step3_relay', ROOT / 'tests/data/step3/relay.py')
    old = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    old.POLICY_PATH = tmp_path / 'policy.json'
    jail.policy.allow(project, 'docs')
    jail.policy.publish(tmp_path, project, mode='open', schema=3)
    assert old.allowed('plain.example.org', 443) and old.decide('a.docs.example.org', 443)[1] is None  # open anyway
    jail.policy.publish(tmp_path, project, mode='relay', schema=3)
    old._cache['key'] = None
    assert old.allowed('plain.example.org', 443) and not old.allowed('a.docs.example.org', 443)
    jail.policy.publish(tmp_path, project, mode='open')
    for text in ((tmp_path / 'policy.json').read_text(), (tmp_path / 'policy.json').read_text().replace('"schema": 4', '"schema": 3')):
        (tmp_path / 'policy.json').write_text(text)
        old._cache['key'] = None
        with pytest.raises(ValueError, match='policy unavailable'):
            old.allowed('api.example.com', 443)


@pytest.mark.parametrize('schema, row, ok', [(4, {'suffix': 'a.example.org'}, True), (3, {'suffix': 'a.example.org'}, False),
                                             (4, {'host': 'a.org', 'suffix': 'a.org'}, False), (4, {}, False),
                                             (4, {'suffix': 7}, False)])
def test_the_host_reads_a_suffix_row_only_in_schema_4(jail, project, tmp_path, schema, row, ok):
    data = {**jail.policy.compile(project), 'schema': schema, 'destinations': [{**row, 'port': 443}]}
    (tmp_path / 'policy.json').write_text(json.dumps(data))
    if ok:
        assert jail.policy.read_compiled(tmp_path)['destinations'][0]['suffix'] == 'a.example.org'
    else:
        with pytest.raises(ValueError, match='not a compiled relay policy'):
            jail.policy.read_compiled(tmp_path)


@pytest.mark.parametrize('schema, stopped', [(2, False), (3, True), (4, True)])
def test_rollback_counts_schema_4_like_3(jail, project, schema, stopped):
    folder = jail.jail_env.DEFAULT_STATE / jail.jail_env.names(project)[0] / 'relay'
    folder.mkdir(parents=True)
    jail.policy.publish(folder, project, schema=schema)
    assert (jail.network.rollback_folders() == [folder]) == stopped


@pytest.mark.parametrize('command', ['allow', 'deny'])
def test_rollback_is_refused_while_a_projects_rules_name_a_suffix_the_target_cannot_read(jail, project, command):
    import shutil
    target = jail.launcher.controller_dir() / 'old/containers'
    shutil.copytree(ROOT / 'tests/data/step7a', target)
    jail.launcher.readable_rules('old')
    getattr(jail.policy, command)(project, 'docs')
    with pytest.raises(ValueError, match="old can't read these saved subdomain rules") as refused:
        jail.launcher.readable_rules('old')
    what = {'allow': 'allowed', 'deny': 'denied'}[command]
    assert f"jail net drop '*.docs.example.org' --project {project}   # {what}" in str(refused.value)
    current = jail.launcher.controller_dir() / 'new/containers'
    shutil.copytree(ROOT / 'containers', current, ignore=shutil.ignore_patterns('__pycache__'))
    jail.launcher.readable_rules('new')
    jail.policy.drop(project, '*.docs.example.org')  # what the message says to run
    jail.launcher.readable_rules('old')


def test_dropping_a_suffix_leaves_every_other_rule(jail, project, monkeypatch):
    policy = jail.policy
    policy.allow(project, 'a.docs.example.org')  # covered by the suffix, and independent of it
    policy.allow(project, 'docs')
    policy.allow(project, 'wide')
    policy.deny(project, 'b.docs.example.org')
    policy.deny(project, 'x.example.net')
    before = policy.load(project)
    monkeypatch.setattr(sys, 'argv', ['jail', 'net', 'drop', '*.docs.example.org', '--project', str(project)])
    monkeypatch.setattr(jail.network, 'require_current_shared_relay', lambda p, **k: None)
    assert jail.launcher.main() == 0
    after = policy.load(project)
    assert after['denies'] == before['denies']
    assert after['grants'] == [g for g in before['grants'] if policy.name(g) != '*.docs.example.org']
    assert len(before['grants']) == len(after['grants']) + 1
    for bad in ('*.docs.example.org', '*.nope.org', 'a.docs.example.org', 'docs'):
        with pytest.raises(ValueError, match='no saved rule|name a suffix'):
            policy.drop(project, bad)
    assert policy.load(project) == after


def test_a_deleted_projects_suffix_rules_can_be_dropped(jail, project, monkeypatch):
    jail.policy.deny(project, 'docs')
    (project / 'README.md').unlink()
    project.rmdir()
    assert [r[:2] for r in jail.policy.suffix_rules()] == [(str(project), '*.docs.example.org')]
    monkeypatch.setattr(sys, 'argv', ['jail', 'net', 'drop', '*.docs.example.org', '--project', str(project)])
    monkeypatch.setattr(jail.network, 'require_current_shared_relay', lambda p, **k: None)
    assert jail.launcher.main() == 0 and jail.policy.suffix_rules() == []


def test_rules_recorded_for_another_project_are_not_dropped(jail, project, monkeypatch):
    jail.policy.deny(project, 'docs')
    path = jail.policy.rules_path(project)
    path.write_text(path.read_text().replace(json.dumps(str(project)), json.dumps(str(project) + '-b')))
    before = path.read_text()
    monkeypatch.setattr(sys, 'argv', ['jail', 'net', 'drop', '*.docs.example.org', '--project', str(project)])
    with pytest.raises(ValueError, match='holds the rules of'):
        jail.launcher.main()
    assert path.read_text() == before


def test_a_moved_projects_suffix_rules_can_be_dropped_by_the_path_on_record(jail, project, monkeypatch):
    jail.policy.deny(project, 'docs')
    moved = project.with_name('moved')
    project.rename(moved)
    project.symlink_to(moved)
    (jail.policy.rules_dir() / 'unrelated.json').write_text('not json')
    monkeypatch.setattr(sys, 'argv', ['jail', 'net', 'drop', '*.docs.example.org', '--project', str(project)])
    monkeypatch.setattr(jail.network, 'require_current_shared_relay', lambda p, **k: None)
    assert jail.launcher.main() == 0 and not any('suffix' in d for d in jail.policy.load(project)['denies'])
    other = project.with_name('other')
    other.symlink_to(moved)
    monkeypatch.setattr(sys, 'argv', ['jail', 'net', 'drop', '*.docs.example.org', '--project', str(other)])
    with pytest.raises(ValueError, match='not a symlink'):
        jail.launcher.main()


@pytest.mark.parametrize('command', [['allow'], ['deny'], ['deny', '--remove']])
def test_a_suffix_rule_is_saved_only_while_the_version_that_reads_it_is_installed(jail, project, monkeypatch, command):
    import fcntl
    seen = []

    def check():
        with open(jail.paths.data_dir() / 'launch.lock', 'a') as lock:
            with pytest.raises(BlockingIOError):  # a rollback that switches versions waits
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        seen.append(True)
        raise ValueError('The installed Jail controller changed')
    monkeypatch.setattr(jail.jail_env, 'require_current_controller', check)
    monkeypatch.setattr(jail.network, 'refresh_policy', lambda p, **k: None)
    monkeypatch.setattr(sys, 'argv', ['jail', 'net', *command, 'docs', '--project', str(project)])
    with pytest.raises(ValueError, match='controller changed'):
        jail.launcher.main()
    assert seen and not jail.policy.suffix_rules()
    monkeypatch.setattr(sys, 'argv', ['jail', 'net', *command, 'a.example.org', '--project', str(project)])
    assert jail.launcher.main() == 0 and len(seen) == 1  # an exact host, which every version reads


@pytest.mark.parametrize('data', ['[]', '{"grants": [], "denies": []}', '{"grants": [], "denies": [], "project": 5}'])
def test_a_rules_file_without_its_project_is_malformed(jail, project, data):
    path = jail.policy.rules_path(project)
    path.parent.mkdir(parents=True)
    path.write_text(data)
    with pytest.raises(ValueError, match='is malformed'):
        jail.policy.suffix_rules()


def test_hosts_where_anyone_can_publish_are_marked():
    presets = json.loads((ROOT / 'containers/presets.json').read_text())['presets']
    marked = {d.get('host') for p in presets.values() for d in p['destinations'] if d.get('user_content')}
    assert {'learn.microsoft.com', 'proxy.golang.org', 'stackoverflow.com'} <= marked


@pytest.mark.parametrize('row', [{'suffix': 5, 'port': 443}, {'host': 5, 'port': 443}, {'suffix': 'a.example.org', 'port': '443'},
                                 {'suffix': 'a.example.org', 'port': 443, 'private': 'false'}])
@pytest.mark.parametrize('key', ['destinations', 'denies'])
def test_a_row_of_the_wrong_type_denies_everything(jail, monkeypatch, tmp_path, row, key):
    path = tmp_path / 'policy.json'
    path.write_text(json.dumps({'schema': 4, 'mode': 'open', 'destinations': [], 'denies': [], key: [row]}))
    monkeypatch.setattr(jail.relay, 'POLICY_PATH', path)
    jail.relay._cache.update(key=None, policy=None)
    with pytest.raises(ValueError, match='policy unavailable'):
        jail.relay.decide('example.com', 443)


@pytest.mark.parametrize('kind', ['symlink', 'fifo', 'folder', 'malformed'])
def test_the_rollback_scan_reads_only_regular_rule_files(jail, project, kind):
    path = jail.policy.rules_dir() / 'x.json'
    path.parent.mkdir(parents=True)
    {'symlink': lambda: path.symlink_to('gone'), 'fifo': lambda: os.mkfifo(path), 'folder': path.mkdir,
     'malformed': lambda: path.write_text('{}')}[kind]()
    with pytest.raises(ValueError, match='malformed' if kind == 'malformed' else 'must be a regular file'):
        jail.policy.suffix_rules()


def test_rollback_checks_the_rules_before_it_stops_anything(jail, project, monkeypatch):
    jail.policy.allow(project, 'docs')
    monkeypatch.setattr(jail.launcher, 'previous_name', lambda: 'old')
    monkeypatch.setattr(jail.launcher, 'readable_config', lambda name: None)
    monkeypatch.setattr(jail.network, 'stop_for_rollback', lambda *a: pytest.fail('nothing may be stopped'))
    with pytest.raises(ValueError, match="old can't read these"):
        jail.launcher.rollback()


# ---- jail net show ------------------------------------------------------------------------------------

def test_net_show_marks_user_content_and_names_suffixes(jail, monkeypatch, project, capsys):
    """Also where a grant or a config.toml host, not the preset, allows a place the preset marks."""
    write(f'version = 1\n[projects."{project}"]\nallow_hosts = ["a.docs.example.org", "b.example.com"]\n')
    jail.policy.allow(project, 'docs')
    jail.policy.deny(project, 'x.example.net')
    monkeypatch.setattr(jail.jail_env, 'inspect', lambda name: None)
    monkeypatch.setattr(jail.network, 'require_current_shared_relay', lambda p: None)

    def show(*flags):
        monkeypatch.setattr(sys, 'argv', ['jail', 'net', 'show', '--project', str(project), *flags])
        assert jail.launcher.main() == 0
        return capsys.readouterr().out
    lines = show().splitlines()
    mark = '  (user content: anyone can publish there)'
    assert '*.docs.example.org:443' + mark in lines and 'a.docs.example.org:443' + mark in lines
    assert 'plain.example.org:443' in lines and 'b.example.com:443' in lines and 'x.example.net:443  (denied)' in lines
    data = json.loads(show('--json'))['destinations']
    assert {jail.policy.name(r) for r in data if r.get('user_content')} == {'*.docs.example.org', 'a.docs.example.org'}


# ---- The shipped presets ------------------------------------------------------------------------------

@pytest.fixture
def shipped(jail, monkeypatch):
    monkeypatch.setattr(jail.policy, 'PRESETS_FILE', ROOT / 'containers/presets.json')
    return jail.policy.presets()


def test_every_research_and_registry_destination_has_a_reason_and_a_source(shipped):
    _, table = shipped
    for preset in ('research', 'registries'):
        rows = table[preset]['destinations']
        assert all(d['reason'] and d['source'].startswith('https://') for d in rows)
        keys = [d.get('host') or d['suffix'] for d in rows]
        assert len(keys) == len(set(keys))


def test_the_suffixes_are_these_and_the_defaults_have_none(shipped):
    """A new suffix is a reviewed decision. All three serve what anyone publishes, and are marked."""
    default, table = shipped
    found = {(p, d['suffix'], d.get('user_content')) for p, v in table.items() for d in v['destinations'] if 'suffix' in d}
    assert all(d['public_suffix'].endswith('(2026-11-29)') or '(2026-11-29):' in d['public_suffix']
               for v in table.values() for d in v['destinations'] if 'suffix' in d)
    assert found == {('research', s, True) for s in ('stackexchange.com', 'wikipedia.org', 'readthedocs.io')}
    assert default == ['openai', 'anthropic', 'github', 'pypi', 'npm', 'openai-docs']


@pytest.mark.parametrize('excluded', [
    'amazonaws.com', 'cloudfront.net', 'r2.dev', 'cloudflarestorage.com', 'storage.googleapis.com', 'googleapis.com',
    'blob.core.windows.net', 'azureedge.net', 'fastly.net', 'akamaihd.net', 'jsdelivr.net', 'unpkg.com',
    'pastebin.com', 'gist.github.com', 'dropbox.com', 'drive.google.com', 'transfer.sh', 'bit.ly', 't.co', 'webhook.site',
    'hooks.slack.com', 'slack.com', 'discord.com', 'telegram.org', 'x.ai', 'api.x.ai'])
def test_no_preset_reaches_what_the_review_rules_leave_out(jail, shipped, excluded):
    _, table = shipped
    for preset in table.values():
        for d in preset['destinations']:
            name = jail.policy.name(d)
            assert not jail.policy.covers('*.' + excluded, name) and not jail.policy.covers(name, excluded), (name, excluded)


def test_user_content_marks_the_places_anyone_can_publish(jail, shipped):
    marked = {n for n, _ in jail.policy.user_content()}
    assert {'raw.githubusercontent.com', 'codeload.github.com', 'objects.githubusercontent.com', 'uploads.github.com',
            'github.com', 'api.github.com', 'pypi.org', 'registry.npmjs.org', 'ghcr.io', '*.readthedocs.io', 'stackoverflow.com'} <= marked
    assert not marked & {'api.anthropic.com', 'docs.python.org', 'sum.golang.org', 'auth.docker.io'}


def test_the_research_template_compiles(jail, shipped, monkeypatch, project):
    monkeypatch.setattr(sys, 'argv', ['jail', 'profile', 'new', 'r', '--template', 'research'])
    assert jail.launcher.main() == 0
    compiled = jail.policy.compile(project, profile='r')
    assert {'*.readthedocs.io', 'docs.python.org', 'index.crates.io', 'api.anthropic.com'} <= names(jail.policy, compiled['destinations'])
    assert 'raw.githubusercontent.com' not in names(jail.policy, compiled['destinations'])  # github-extended stays its own
    assert compiled['mode'] == 'relay'

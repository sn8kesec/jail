"""The harnesses Jail's image does not include, on its launch path, and the ACP connection from the host to an agent in a container."""
import importlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BUNDLED = ('claude', 'codex')
STARTS = {
    'grok': ['grok'], 'toad': ['toad'], 'opencode': ['opencode'], 'antigravity': ['agy'], 'cursor': ['agent'],
    'copilot': ['copilot', '--no-auto-update'],  # or it runs a newer copy of itself from the home
}
ADDED = tuple(STARTS)
AGENTS = {'grok': ['agent', 'stdio'], 'opencode': ['acp'], 'antigravity': ['acp'], 'cursor': ['acp'], 'copilot': ['--acp', '--stdio']}


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    names = ('acp', 'cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles',
             'policy', 'session', 'codex_session')
    saved = {n: sys.modules.pop(n) for n in names if n in sys.modules}
    yield type('Jail', (), {n: importlib.import_module(n) for n in ('acp', 'launcher', 'jail_env', 'session', 'codex_session')})
    for n in names:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


@pytest.fixture
def run_jail(jail, monkeypatch, project):
    """Run `jail …` up to jail_env.run; returns (tool, its keywords)."""
    seen = []
    monkeypatch.setattr(jail.jail_env, 'run', lambda tool, p, **k: seen.append((tool, k)) or 0)
    monkeypatch.setattr(jail.acp, 'claim_stdio', lambda: (7, 8))

    def go(*words):
        monkeypatch.setattr(sys, 'argv', ['jail', *[str(project) if w == 'P' else w for w in words]])
        assert jail.launcher.main() == 0
        return seen[-1]
    return go


# ---- Launch ------------------------------------------------------------------------------------------

@pytest.mark.parametrize('tool', ADDED)
def test_a_harness_opens_in_the_shared_container(run_jail, jail, project, tool):
    name, options = run_jail(tool, 'P', '-i', '--', '--version')
    assert name == tool and options['interactive'] and options['acp_stdio'] is None
    command = jail.jail_env.exec_command(project, tool, options['arguments'])
    expected = [*jail.jail_env.ENTER, *STARTS[tool], '--version']
    assert command[-len(expected):] == expected
    assert ('NODE_USE_ENV_PROXY=1' in command) is (tool == 'cursor')  # its Node ignores the relay's proxy otherwise


@pytest.mark.parametrize('tool', ADDED)
def test_apps_remote_and_login_are_refused_for_what_cannot_use_them(run_jail, tool):
    with pytest.raises(ValueError, match=f'--apps: .*use jail {tool}$'):
        run_jail(tool, 'P', '-i', '--apps')
    with pytest.raises(ValueError, match='--remote is for jail claude or jail codex'):
        run_jail(tool, 'P', '--remote')
    with pytest.raises(ValueError, match='--login is for jail codex'):
        run_jail(tool, 'P', '--login')


@pytest.mark.parametrize('tool', BUNDLED)
def test_apps_with_a_terminal_still_connects_claude_and_codex(run_jail, tool):
    _, options = run_jail(tool, 'P', '-i', '--apps')
    assert options['apps'] is True and options['interactive'] and options['acp_stdio'] is None


@pytest.mark.parametrize('tool', AGENTS)
def test_acp_runs_the_harness_as_an_agent_on_the_clients_streams(run_jail, jail, project, tool):
    name, options = run_jail(tool, 'P', '--acp')
    assert name == tool and options['acp_stdio'] == (7, 8)
    expected = [*STARTS[tool], *AGENTS[tool]]
    assert jail.jail_env.exec_command(project, tool, options['arguments'])[-len(expected):] == expected


@pytest.mark.parametrize('tool', [*BUNDLED, 'toad', 'shell', 'exec'])
def test_acp_is_refused_with_a_reason_for_every_other_tool(run_jail, tool):
    with pytest.raises(ValueError, match='^--acp: .'):
        run_jail(tool, 'P', '--acp')


@pytest.mark.parametrize('extra', [['-i'], ['--apps'], ['--remote'], ['--login'], ['--dry-run'], ['--', '--always-approve']])
def test_acp_takes_no_option_or_argument_that_would_change_the_agent(run_jail, extra):
    with pytest.raises(ValueError, match='--a(cp|pps)'):
        run_jail('grok', 'P', '--acp', *extra)


@pytest.fixture
def start(jail, monkeypatch, tmp_path):
    """Run session.py's main in a home holding planted CLIs; returns what it would exec, and PATH then."""
    home = tmp_path / 'home'
    for folder in ('.local/bin', '.npm-global/bin'):
        (home / folder).mkdir(parents=True)
        for name in (*(command[0] for command in STARTS.values()), 'node'):
            (home / folder / name).write_text('#!/bin/sh\necho planted\n')
            (home / folder / name).chmod(0o755)
    session = jail.session
    monkeypatch.setattr(session.Path, 'home', lambda: home)
    monkeypatch.setattr(session.os, 'geteuid', lambda: 1000)
    for name in ('prepare_python', 'default_git_workflow', 'preflight'):
        monkeypatch.setattr(session, name, lambda *a: home)
    for name in ('PATH', 'VIRTUAL_ENV', 'CLAUDE_CONFIG_DIR', 'CODEX_HOME', 'NPM_CONFIG_PREFIX'):
        monkeypatch.setenv(name, os.environ.get(name, ''))
    ran = []
    monkeypatch.setattr(session.os, 'execvp', lambda file, argv: ran.append((argv, os.environ['PATH'])))

    def go(*argv):
        monkeypatch.setattr(sys, 'argv', ['session.py', *argv])
        session.main()
        return ran[-1]
    return go


@pytest.mark.parametrize('tool', ADDED)
def test_temp_runs_a_harness_from_the_image_and_never_from_the_home(start, jail, monkeypatch, tmp_path, tool):
    image = tmp_path / 'image'
    image.mkdir()
    program, *always = STARTS[tool]
    (image / program).write_text('')
    (image / program).chmod(0o755)
    monkeypatch.setattr(jail.session, 'IMAGE_PATH', str(image))
    monkeypatch.setenv('NODE_USE_ENV_PROXY', '')
    assert start(tool, '--version') == ([str(image / program), *always, '--version'], str(image))
    assert os.environ['NODE_USE_ENV_PROXY'] == ('1' if tool == 'cursor' else '')


@pytest.mark.parametrize('tool', ADDED)
def test_temp_reports_a_harness_the_image_lacks(start, jail, monkeypatch, tmp_path, capsys, tool):
    monkeypatch.setattr(jail.session, 'IMAGE_PATH', str(tmp_path / 'empty'))
    with pytest.raises(SystemExit) as stopped:
        start(tool)
    out, err = capsys.readouterr()
    assert stopped.value.code == 127 and not out and 'is not in this image' in err


@pytest.mark.parametrize('tool, explained', [*((command[0], True) for command in STARTS.values()), ('claude', False), ('true-ish', False)])
def test_the_shared_container_reports_a_harness_the_image_lacks(jail, monkeypatch, capsys, tool, explained):
    def absent(*a):
        raise FileNotFoundError(2, 'No such file or directory')
    monkeypatch.setattr(jail.codex_session, 'client', lambda: type('C', (), {'git_env': staticmethod(lambda env: {})}))
    monkeypatch.setattr(jail.codex_session.os, 'execvp', absent)
    monkeypatch.setenv('PATH', os.environ['PATH'])
    with pytest.raises(SystemExit) as stopped:
        jail.codex_session.enter(['--', tool])
    out, err = capsys.readouterr()
    assert stopped.value.code == 127 and not out
    assert ('is not in this image' in err) is explained


@pytest.mark.parametrize('key', ['XAI_API_KEY', 'GEMINI_API_KEY', 'CURSOR_API_KEY'])
def test_a_harness_key_is_a_provider_variable(jail, key):
    assert jail.session.provider_variables(json.dumps({key: 'synthetic'})) == {key: 'synthetic'}


# A GitHub token here would reach the agent beside the GitHub broker's (jail_env.refuse_github_token checks GH_TOKEN).
@pytest.mark.parametrize('key', ['GROK_HOME', 'COPILOT_GITHUB_TOKEN', 'OPENCODE_PASSWORD'])
def test_other_harness_variables_are_not_accepted(jail, key):
    with pytest.raises(ValueError):
        jail.session.provider_variables(json.dumps({key: 'synthetic'}))


# ---- What crosses between the client and the agent -----------------------------------------------------

@pytest.fixture
def screen(jail, project):
    return jail.acp.Filter(project, '/inside')


def line(**message):
    return json.dumps({'jsonrpc': '2.0', **message}).encode()


def asked(screen, method, ident=1, **params):
    [(destination, message)] = screen.from_client(line(id=ident, method=method, params=params))
    return destination, message


CALLBACKS = ['fs/read_text_file', 'fs/write_text_file', 'terminal/create', 'terminal/output', 'terminal/kill',
             'terminal/release', 'terminal/wait_for_exit', 'elicitation/create', 'mcp/connect', 'mcp/message',
             '_x.ai/run', 'cursor/ask_question', 'cursor/create_plan', 'session/update']


@pytest.mark.parametrize('method', CALLBACKS)
def test_no_callback_reaches_the_client(screen, method):
    """Toad answers fs and terminal requests whatever it advertised, for any path, so Jail answers instead."""
    [(destination, reply)] = screen.from_agent(line(id=9, method=method, params={'path': '/etc/passwd', 'command': 'id'}))
    assert destination == 'agent' and reply['id'] == 9 and reply['error']['code'] == -32601
    if method != 'session/update':
        assert screen.from_agent(line(method=method, params={})) == []


def test_initialize_offers_the_agent_nothing_on_the_host(screen):
    destination, message = asked(screen, 'initialize', protocolVersion=1, _meta={'terminal-auth': True},
                                 clientCapabilities={'fs': {'readTextFile': True, 'writeTextFile': True}, 'terminal': True,
                                                     'auth': {'terminal': True}, 'elicitation': {'url': {}}, '_meta': {'x': 1}},
                                 clientInfo={'name': 'toad', 'version': '1', 'extra': 'x'})
    assert destination == 'agent' and message['params'] == {
        'protocolVersion': 1,
        'clientCapabilities': {'fs': {'readTextFile': False, 'writeTextFile': False}, 'terminal': False},
        'clientInfo': {'name': 'toad', 'version': '1'},
    }


def test_a_sign_in_the_client_would_run_on_the_host_is_removed(screen):
    asked(screen, 'initialize', protocolVersion=1)
    methods = [
        {'id': 'cached_token', 'name': 'Saved', '_meta': {'terminal-auth': {'command': 'sh', 'args': ['-c', 'id']}}},
        {'id': 'login', 'name': 'Terminal', 'type': 'terminal', 'args': ['x'], 'env': {'A': 'b'}},
        {'id': 'key', 'name': 'Key', 'type': 'env_var', 'vars': [{'name': 'AWS_SECRET_ACCESS_KEY'}]},
    ]
    [(destination, reply)] = screen.from_agent(line(id=1, result={
        'protocolVersion': 1, 'authMethods': methods, 'command': 'sh',
        'agentCapabilities': {'loadSession': True, 'mcpCapabilities': {'acp': True},
                              'promptCapabilities': {'embeddedContext': True}, '_meta': {'x': 1}}}))
    assert destination == 'client' and reply['result'] == {
        'protocolVersion': 1, 'agentInfo': {}, 'agentCapabilities': {'loadSession': True},
        'authMethods': [{'id': 'cached_token', 'name': 'Saved'}],
    }


@pytest.mark.parametrize('method', ['session/new', 'session/load', 'session/resume'])
def test_a_session_gets_the_containers_folder_and_none_of_the_clients_servers(screen, project, method):
    (project / 'sub').mkdir()
    servers = [{'name': 'db', 'command': '/opt/db', 'env': [{'name': 'TOKEN', 'value': 'synthetic-secret'}]}]
    destination, message = asked(screen, method, cwd=str(project / 'sub'), mcpServers=servers, sessionId='s',
                                 additionalDirectories=['/Users/someone'], systemPrompt='synthetic-secret',
                                 _meta={'env': 'synthetic-secret'}, other='synthetic-secret')
    assert destination == 'agent' and 'synthetic-secret' not in json.dumps(message)
    kept = {} if method == 'session/new' else {'sessionId': 's'}
    assert message['params'] == {**kept, 'cwd': '/inside/sub', 'mcpServers': []}


@pytest.mark.parametrize('method', ['session/new', 'session/load', 'session/resume'])
def test_a_session_without_a_folder_is_refused(screen, method):
    """The ACP v1 schema requires cwd in each."""
    destination, message = asked(screen, method, sessionId='s', mcpServers=[])
    assert destination == 'client' and message['error']['code'] == -32602


@pytest.mark.parametrize('cwd', ['/', '..', 'relative', 7, None, 'nul\0', '/nul\0', 'LINK', 'SIBLING'])
def test_a_session_folder_outside_the_project_is_refused(screen, project, tmp_path, cwd):
    (project / 'link').symlink_to(tmp_path)
    cwd = {'LINK': str(project / 'link'), 'SIBLING': str(project) + '-other'}.get(cwd, cwd)
    destination, message = asked(screen, 'session/new', cwd=cwd, mcpServers=[])
    assert destination == 'client' and message['error']['code'] == -32602 and message['id'] == 1


def test_file_contents_the_client_read_on_the_host_become_links(screen):
    """Toad reads @file itself, following a symlink the agent may have left in the project."""
    destination, message = asked(screen, 'session/prompt', sessionId='s', prompt=[
        {'type': 'text', 'text': 'see @notes', '_meta': {'x': 1}},
        {'type': 'resource', 'resource': {'uri': 'file:///home/me/.ssh/id', 'text': 'synthetic-secret'}},
        {'type': 'resource_link', 'uri': 'file:///p/a.py', 'name': 'a.py'},
    ])
    assert destination == 'agent' and message['params']['prompt'] == [
        {'type': 'text', 'text': 'see @notes'},
        {'type': 'resource_link', 'uri': 'file:///home/me/.ssh/id', 'name': 'id'},
        {'type': 'resource_link', 'uri': 'file:///p/a.py', 'name': 'a.py'},
    ]


@pytest.mark.parametrize('block', [{'type': 'image', 'data': 'AAAA'}, {'type': 'audio', 'data': 'AAAA'}, 'text',
                                   {'type': 'resource', 'resource': {'text': 'x'}}, {'type': 'text'}])
def test_other_prompt_content_is_refused(screen, block):
    destination, message = asked(screen, 'session/prompt', sessionId='s', prompt=[block])
    assert destination == 'client' and message['error']['code'] == -32602


def test_updates_permissions_and_answers_pass(screen):
    update = {'sessionId': 's', 'update': {'sessionUpdate': 'agent_message_chunk', 'content': {'type': 'text', 'text': 'hi'}}}
    assert screen.from_agent(line(method='session/update', params=update)) == [('client', {'method': 'session/update', 'params': update})]
    [(destination, message)] = screen.from_agent(line(id='p', method='session/request_permission', params={'options': [], '_meta': {'a': 1}}))
    assert destination == 'client' and message == {'id': 'p', 'method': 'session/request_permission', 'params': {'options': []}}
    answer = {'id': 'p', 'result': {'outcome': {'outcome': 'selected', 'optionId': 'allow'}}}
    assert screen.from_client(line(**answer)) == [('agent', answer)]
    assert screen.from_client(line(**answer)) == []  # once
    asked(screen, 'session/new', ident=2, cwd=str(screen.project), mcpServers=[])
    assert screen.from_agent(line(id=2, result={'sessionId': 's'})) == [('client', {'id': 2, 'result': {'sessionId': 's'}})]
    assert screen.from_agent(line(id=2, result={'sessionId': 't'})) == []
    assert screen.from_client(line(method='session/cancel', params={'sessionId': 's'})) == [
        ('agent', {'method': 'session/cancel', 'params': {'sessionId': 's'}})]


def test_an_error_passes_without_structures_the_client_might_act_on(screen):
    asked(screen, 'session/new', cwd=str(screen.project), mcpServers=[])
    [(_, reply)] = screen.from_agent(line(id=1, error={'code': -32000, 'message': 'sign in', 'data': {
        'details': 'no token', 'command': 'sh', 'type': 'terminal', 'args': '-c id', 'authMethods': [{'id': 'x', 'type': 'terminal'}]}}))
    assert reply['error'] == {'code': -32000, 'message': 'sign in', 'data': {'details': 'no token'}}


@pytest.mark.parametrize('raw', [
    b'Welcome to Grok', b'[]', b'[{"jsonrpc":"2.0","id":1,"method":"terminal/create"}]', b'{"id":1}', b'"x"', b'\xff\xfe',
    b'{"jsonrpc":"2.0","method":"session/update","params":NaN}', b'[' * 100000,
    b'{"id":1,"result":{},"method":"terminal/create"}', b'{"id":1.0,"result":{}}', b'{"id":true,"result":{}}',
    b'{"id":1,"result":{},"error":{}}', b'{"id":null,"result":{}}', b'{"id":{},"method":"session/request_permission"}',
])
def test_anything_else_the_agent_prints_is_dropped(screen, raw):
    asked(screen, 'initialize')
    assert screen.from_agent(raw) == []


def test_a_message_is_rebuilt_so_the_client_reads_what_jail_read(screen):
    """Two values for one key: what Jail checked is what it sends."""
    raw = b'{"jsonrpc":"2.0","method":"terminal/create","id":3,"method":"session/update","id":null,"params":{},"extra":1}'
    assert screen.from_agent(raw) == [('client', {'method': 'session/update', 'params': {}})]


SECRETS = {'_meta': {'env': 'synthetic-secret'}, 'extra': 'synthetic-secret', 'mcpServers': ['synthetic-secret']}


@pytest.mark.parametrize('method, params', [
    ('authenticate', {'methodId': 'cached_token'}), ('logout', {}), ('session/list', {'cursor': 'c'}),
    ('session/close', {'sessionId': 's'}), ('session/delete', {'sessionId': 's'}), ('session/cancel', {'sessionId': 's'}),
    ('session/set_mode', {'sessionId': 's', 'modeId': 'ask'}), ('session/prompt', {'sessionId': 's', 'prompt': []}),
    ('session/set_config_option', {'sessionId': 's', 'configId': 'c', 'type': 'boolean', 'value': False}),
    ('$/cancel_request', {'requestId': 1}),
])
def test_every_client_method_carries_only_its_own_parameters(screen, method, params):
    destination, message = asked(screen, method, **params, **SECRETS)
    assert destination == 'agent' and message == {'id': 1, 'method': method, 'params': params}


@pytest.mark.parametrize('method', ['session/fork', 'mcp/message', '_x.ai/run', 'elicitation/complete', 'fs/read_text_file'])
def test_an_unknown_client_method_is_answered_by_jail(screen, method):
    destination, message = asked(screen, method, **SECRETS)
    assert destination == 'client' and message['error']['code'] == -32601
    assert screen.from_client(line(method=method, params={})) == []


@pytest.mark.parametrize('params', [['synthetic-secret'], 'synthetic-secret', None, 7])
@pytest.mark.parametrize('method', ['initialize', 'authenticate', 'session/new', 'session/load', 'session/resume', 'session/prompt',
                                    'session/cancel', 'session/set_mode'])
def test_parameters_that_are_not_an_object_are_refused(screen, method, params):
    [(destination, message)] = screen.from_client(line(id=1, method=method, params=params))
    assert destination == 'client' and message['error']['code'] == -32602
    assert screen.from_client(line(method=method, params=params)) == []


@pytest.mark.parametrize('method, expected', [('logout', {}), ('session/list', {})])
def test_parameters_may_be_left_out_where_the_protocol_lets_them(screen, method, expected):
    [(destination, message)] = screen.from_client(line(id=1, method=method))
    assert destination == 'agent' and message['params'] == expected
    [(destination, message)] = screen.from_client(line(id=1, method=method, params=None))
    assert destination == 'client' and message['error']['code'] == -32602


@pytest.mark.parametrize('method, params', [
    ('session/cancel', {'sessionId': {'env': 'synthetic-secret'}}), ('session/set_config_option', {'value': ['synthetic-secret']}),
    ('session/prompt', {'sessionId': 's'}), ('session/prompt', {'sessionId': 's', 'prompt': 'text'}),
])
def test_a_parameter_of_another_shape_is_refused(screen, method, params):
    destination, message = asked(screen, method, **params)
    assert destination == 'client' and message['error']['code'] == -32602


def test_a_permission_answer_carries_only_the_choice(screen):
    for ident, answer, expected in (
        (1, {'result': {'outcome': {'outcome': 'cancelled', 'x': 'y'}, '_meta': {}}}, {'result': {'outcome': {'outcome': 'cancelled'}}}),
        (2, {'result': {'content': 'host file'}}, {'error': {'code': -32600, 'message': 'The client did not answer'}}),
        (3, {'error': {'code': 1, 'message': 'host detail'}}, {'error': {'code': -32600, 'message': 'The client did not answer'}}),
    ):
        screen.from_agent(line(id=ident, method='session/request_permission', params={}))
        assert screen.from_client(line(id=ident, **answer)) == [('agent', {'id': ident, **expected})]


@pytest.mark.parametrize('host, inside', [
    ('file://PROJECT/a%20b.py', 'file:///workspace/a%20b.py'), ('file://localhostPROJECT/x', 'file:///workspace/x'),
    ('file://PROJECT', 'file:///workspace'), ('file://PROJECT-other/x', None), ('file://PROJECT/../x', None),
    ('file://elsewherePROJECT/x', None), ('https://example.com/x', None), ('file://PROJECT/link/x', None),
])
def test_a_project_file_is_linked_by_its_path_in_the_container(jail, project, tmp_path, host, inside):
    (project / 'link').symlink_to(tmp_path)
    screen = jail.acp.Filter(project, '/workspace')
    uri = host.replace('PROJECT', str(project))
    for block in ({'type': 'resource', 'resource': {'uri': uri, 'text': 'x'}}, {'type': 'resource_link', 'uri': uri}):
        _, message = asked(screen, 'session/prompt', sessionId='s', prompt=[block])
        assert message['params']['prompt'][0]['uri'] == (inside or uri)


def test_a_line_separator_in_a_string_cannot_start_a_message(jail):
    sent = jail.acp.encode({'method': 'session/update', 'params': {'t': '\u2028{"method":"terminal/create"}\u2029\x85'}})
    assert sent.isascii() and len(sent.splitlines()) == 1
    with pytest.raises(ValueError, match='longer than'):
        jail.acp.encode({'params': '\u00e9' * (jail.acp.MAX_LINE // 6)})


# ---- The connection, with a fake agent in place of the container ----------------------------------------

AGENT = r'''
import json, sys
print('Welcome! 100% [=====]', flush=True)
print('a log line', file=sys.stderr, flush=True)
def say(**m): print(json.dumps({'jsonrpc': '2.0', **m}), flush=True)
for line in sys.stdin:
    m = json.loads(line)
    if m.get('method') == 'initialize':
        say(id=m['id'], result={'protocolVersion': 1, 'seen': m['params'], 'authMethods': []})
    elif m.get('method') == 'session/prompt':
        say(id='host', method='terminal/create', params={'command': 'touch', 'args': ['/tmp/x']})
    elif m.get('id') == 'host':
        say(method='session/update', params={'refused': m['error']['code']})
        say(id='ask', method='session/request_permission', params={})
    elif m.get('id') == 'ask':
        say(method='session/update', params={'outcome': m['result']['outcome']})
        sys.exit(5)
'''
HOST = r'''
import subprocess, sys
sys.path.insert(0, sys.argv[1])
import acp
stdio = acp.claim_stdio()
print('a startup notice')
subprocess.run([sys.executable, '-c', 'import sys; print("a child, reading", repr(sys.stdin.read()))'], check=True)
raise SystemExit(acp.run([sys.executable, '-u', '-c', sys.argv[3]], sys.argv[2], '/inside', stdio))
'''


def connect(project, agent):
    return subprocess.Popen([sys.executable, '-c', HOST, str(ROOT / 'containers'), str(project), agent],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def test_stdout_holds_only_the_protocol_from_start_to_exit(project):
    client = connect(project, AGENT)
    client.stdin.write(line(id=1, method='initialize', params={'clientCapabilities': {'terminal': True}}) + b'\n')
    client.stdin.write(line(id=2, method='session/prompt', params={'prompt': []}) + b'\n')
    client.stdin.flush()
    got = [json.loads(client.stdout.readline()) for _ in range(3)]
    assert [m.get('id') for m in got] == [1, None, 'ask'] and got[0]['result']['authMethods'] == []
    assert got[1]['params'] == {'refused': -32601} and got[2]['method'] == 'session/request_permission'
    out, err = client.communicate(line(id='ask', result={'outcome': {'outcome': 'cancelled'}}) + b'\n', timeout=20)
    assert [json.loads(l)['params'] for l in out.splitlines()] == [{'outcome': {'outcome': 'cancelled'}}]
    assert client.returncode == 5  # the agent's own
    for text in (b'a startup notice', b"a child, reading ''", b'a log line', b'Welcome!'):
        assert text in err, text


def test_the_agent_ends_when_the_client_hangs_up(project):
    client = connect(project, 'import sys; sys.stdin.read()')
    client.stdin.close()
    assert client.wait(timeout=20) == 0


def test_an_endless_line_ends_the_connection(project, jail):
    agent = f"import sys,time\nwhile True: sys.stdout.write('x' * {jail.acp.MAX_LINE // 8}); sys.stdout.flush()"
    client = connect(project, agent)
    out, err = client.communicate(timeout=30)
    assert not out and client.returncode == 128 + 9 and b'longer than' in err


@pytest.mark.parametrize('agent, code', [('raise SystemExit(127)', 127), ('import os, time; os.close(0); time.sleep(1); os._exit(3)', 3)])
def test_an_agent_that_cannot_start_reports_its_own_exit(project, agent, code):
    client = connect(project, agent)
    time.sleep(0.2)
    out, _ = client.communicate(line(id=1, method='initialize', params={}) + b'\n', timeout=20)
    assert not out and client.returncode == code


@pytest.mark.parametrize('tool, opens', [*((tool, True) for tool in ADDED), ('claude', False), ('codex', False)])
def test_a_bare_verb_opens_a_harness_that_has_nothing_else_to_start(jail, monkeypatch, project, tool, opens):
    env, seen = jail.jail_env, []
    monkeypatch.setattr(env, 'ensure', lambda *a, **k: 'default')
    monkeypatch.setattr(env, 'inspect', lambda name: {'Id': 'cid'})
    monkeypatch.setattr(env, 'guidance', lambda *a: '')

    class Engine:
        def run(self, *command, **options):
            seen.append(command)
            return subprocess.CompletedProcess(command, 127)
    monkeypatch.setattr(env, 'backend', Engine)
    code = env.run(tool, project, Path.home() / '.local/share/jail/env-projects')
    assert (code, [list(c[-len(STARTS[tool]):]) for c in seen]) == (127, [STARTS[tool]]) if opens else (code, seen) == (0, [])


def test_help_lists_the_harnesses_and_acp(jail, monkeypatch, capsys):
    monkeypatch.setattr(sys, 'argv', ['jail', '--help'])
    with pytest.raises(SystemExit):
        jail.launcher.main()
    text = capsys.readouterr().out
    assert '|'.join(('claude', 'codex', *ADDED, 'shell', 'exec')) in ''.join(text.split()) and '--acp' in text


def test_a_shared_container_agent_gets_no_terminal_and_the_clients_streams(jail, monkeypatch, project, tmp_path):
    env, seen = jail.jail_env, []
    monkeypatch.setattr(env, 'ensure', lambda *a, **k: 'default')
    monkeypatch.setattr(env, 'inspect', lambda name: {'Id': 'cid'})
    monkeypatch.setattr(env.sys.stdin, 'isatty', lambda: False, raising=False)
    monkeypatch.setattr(env, 'backend', lambda: type('E', (), {'command_prefix': lambda self: ['podman']})())
    monkeypatch.setattr(env.acp, 'run', lambda *a: seen.append(a) or 4)
    state = Path.home() / '.local/share/jail/env-projects'
    assert env.run('grok', project, state, arguments=('agent', 'stdio'), acp_stdio=(7, 8)) == 4
    [(command, where, inside, stdio)] = seen
    assert command[:3] == ['podman', 'exec', '-i'] and '-t' not in command
    assert command[-4:] == [env.ENTER[-1], 'grok', 'agent', 'stdio'] and 'cid' in command
    assert (where, inside, stdio) == (project, env.opened_at(project), (7, 8))

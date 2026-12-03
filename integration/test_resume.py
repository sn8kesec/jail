"""jail resume in a real shared container: the image's Claude continues a made-up session against a fake provider that
runs inside that container. No model is called. See integration/conftest.py for how to run it."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from conftest import HERE, names, run, wait_until

sys.path.insert(0, str(HERE.parent / 'containers'))
from sessions import folder_name  # noqa: E402

PORT = 18765
PROVIDER = '''
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def message(blocks, stop):
    start = {'id': 'm', 'type': 'message', 'role': 'assistant', 'model': 'x', 'content': [], 'stop_reason': None,
             'usage': {'input_tokens': 1, 'output_tokens': 1}}
    events = [{'type': 'message_start', 'message': start}]
    for i, (block, delta) in enumerate(blocks):
        events += [{'type': 'content_block_start', 'index': i, 'content_block': block},
                   {'type': 'content_block_delta', 'index': i, 'delta': delta}, {'type': 'content_block_stop', 'index': i}]
    return events + [{'type': 'message_delta', 'delta': {'stop_reason': stop}, 'usage': {'output_tokens': 1}},
                     {'type': 'message_stop'}]

class Provider(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def reply(self, data, kind):
        self.send_response(200)
        self.send_header('content-type', kind)
        self.send_header('content-length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        self.reply(b'{"data": []}', 'application/json')
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get('content-length') or 0)) or b'{}')
        with open('requests.jsonl', 'a') as log:
            log.write(json.dumps(body) + '\\n')
        last = body['messages'][-1]['content']
        answered = isinstance(last, list) and any(c.get('type') == 'tool_result' for c in last)
        call = 'toolu_%d' % len(open('requests.jsonl').readlines())
        write = {'file_path': __file__ + '.written', 'content': 'x'}
        events = message([({'type': 'text', 'text': ''}, {'type': 'text_delta', 'text': 'ok'})], 'end_turn') if answered else message(
            [({'type': 'tool_use', 'id': call, 'name': 'Write', 'input': {}},
              {'type': 'input_json_delta', 'partial_json': json.dumps(write)})], 'tool_use')
        self.reply(''.join('event: %s\\ndata: %s\\n\\n' % (e['type'], json.dumps(e)) for e in events).encode(), 'text/event-stream')

ThreadingHTTPServer(('127.0.0.1', PORT), Provider).serve_forever()
'''


@pytest.fixture
def setup():
    """A project, a history folder of its own, and a profile whose provider is inside the container."""
    tag = uuid.uuid4().hex[:8]
    base = Path.home() / 'jail-it' / f'resume-{tag}'
    project, profile = base / 'project', f'it-resume-{tag}'
    project.mkdir(parents=True)
    (project / 'provider.py').write_text(PROVIDER.replace('PORT', str(PORT)))
    key = base / 'provider.json'
    key.write_text(json.dumps({'ANTHROPIC_BASE_URL': f'http://127.0.0.1:{PORT}', 'ANTHROPIC_API_KEY': 'fake'}))
    key.chmod(0o600)
    config = Path.home() / '.config/jail/config.toml'
    before = config.read_bytes() if config.exists() else None
    config.parent.mkdir(parents=True, exist_ok=True)
    text = (before or b'version = 1\n').decode()
    config.write_text(text + f'\n[profiles.{profile}]\nprovider_env = {json.dumps(str(key))}\n')
    try:
        yield project, base / 'claude', profile
    finally:
        run('jail', 'stop', str(project))
        if before is None:
            config.unlink()
        else:
            config.write_bytes(before)
        shutil.rmtree(Path.home() / '.local/share/jail/homes' / profile, ignore_errors=True)
        store = Path.home() / '.local/share/jail/imports'
        for path in store.glob('*.json'):
            if json.loads(path.read_text())['project'] == str(project):
                shutil.rmtree(json.loads(path.read_text())['side']['source'], ignore_errors=True)
                path.unlink()
        shutil.rmtree(base, ignore_errors=True)


def history(project, config):
    """A session with an earlier turn, a bypassed permission mode and a stored tool result."""
    session = str(uuid.uuid4())
    folder = config / 'projects' / folder_name(project)
    result = folder / session / 'tool-results/big.txt'
    result.parent.mkdir(parents=True)
    result.write_text('the whole stored result\n')
    common = {'sessionId': session, 'cwd': str(project), 'version': '2.1.300', 'gitBranch': 'main', 'entrypoint': 'cli',
              'userType': 'external', 'isSidechain': False, 'timestamp': '2026-11-01T10:00:00.000Z'}
    one, two = str(uuid.uuid4()), str(uuid.uuid4())
    rows = [
        {'type': 'permission-mode', 'permissionMode': 'bypassPermissions', 'sessionId': session},
        {'type': 'user', 'uuid': one, 'parentUuid': None, 'permissionMode': 'bypassPermissions', **common,
         'message': {'role': 'user', 'content': 'marker-earlier-question'}},
        {'type': 'assistant', 'uuid': two, 'parentUuid': one, **common, 'message': {
            'id': 'msg_1', 'type': 'message', 'role': 'assistant', 'model': 'x', 'stop_reason': 'end_turn',
            'content': [{'type': 'text', 'text': f'marker-earlier-answer. Full output saved to: {result}'}],
            'usage': {'input_tokens': 1, 'output_tokens': 1}}},
    ]
    path = folder / f'{session}.jsonl'
    path.write_text(''.join(json.dumps(r) + '\n' for r in rows))
    for made in (path, result, result.parent):
        os.utime(made, (1, 1))
    return session, path, result


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_the_images_claude_continues_a_copied_session(setup):
    project, config, profile = setup
    session, path, result = history(project, config)
    original = digest(path)
    env = {**os.environ, 'CLAUDE_CONFIG_DIR': str(config)}

    def resume(prompt=None, check=True):
        given = {'input': prompt} if prompt else {'stdin': subprocess.DEVNULL}
        return run('jail', 'resume', session, '--project', str(project), '--profile', profile, '--yes', check=check,
                   timeout=600, env=env, **given)
    resume(check=False)  # without a prompt Claude stops; the copy is published and its continuation still to come
    home = Path.home() / '.local/share/jail/homes' / profile
    base = home / '.claude/projects' / folder_name(project) / f'{session}.jsonl'
    assert digest(base) == original
    agent = names(project)['agent']
    seen = run('podman', 'exec', agent, 'cat', str(result), check=True)
    assert seen.stdout == 'the whole stored result\n'
    assert run('podman', 'exec', agent, 'sh', '-c', f'echo x >> {result}').returncode != 0

    run('podman', 'exec', '-d', '--workdir', str(project), agent, 'python3', 'provider.py', check=True)
    port = f'import socket; socket.create_connection(("127.0.0.1", {PORT}), 1)'
    wait_until(lambda: run('podman', 'exec', agent, 'python3', '-c', port).returncode == 0, 'no provider')
    log = project / 'requests.jsonl'
    for prompt in ('marker-first', 'marker-second'):  # the fork, then the continuation reopened
        if log.exists():
            log.unlink()
        resume(prompt)
        requests = [json.loads(line) for line in log.read_text().splitlines()]
        asked = next(r for r in requests if prompt in json.dumps(r['messages']))
        assert 'marker-earlier-question' in json.dumps(asked['messages'])
        assert 'marker-earlier-answer' in json.dumps(asked['messages'])
        assert 'moved from Claude Code in a terminal' in json.dumps(asked['system'])
        assert '/home/agent' in json.dumps(asked['system'])  # this container's prompt, not a recorded one
        assert 'Write' in [t.get('name') for t in asked['tools']]
        answers = [c for m in requests[-1]['messages'] if isinstance(m['content'], list)
                   for c in m['content'] if c.get('type') == 'tool_result']
        # Claude ran the call it was given and permission handling refused it, the bypass in the transcript included.
        assert answers and answers[-1].get('is_error') and 'permission' in json.dumps(answers[-1]).lower(), answers
        assert not (project / 'provider.py.written').exists()
    assert 'marker-first' in json.dumps(asked['messages'])
    assert digest(base) == digest(path) == original

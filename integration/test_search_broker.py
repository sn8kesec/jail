"""The experimental search broker through a real podman exec: one approved query, and what its end leaves behind."""
import json
import os
import select
import signal
import subprocess
import time

import pytest
from conftest import inspect, names, parse_probe, run, wait_until

IN_CONTAINER = '''import json, socket, sys, urllib.request
out = {'ran': True}
try:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    out['reply'] = json.loads(opener.open('http://127.0.0.1:8098/search', data=b'podman round trip', timeout=90).read())
except Exception as exc:
    out['error'] = repr(exc)
print(json.dumps(out))
'''
# A request whose body never comes, held open until the container's side of the test ends it.
INCOMPLETE = '''import socket, time
conn = socket.create_connection(('127.0.0.1', 8098), timeout=10)
conn.sendall(b'POST /search HTTP/1.1\\r\\nContent-Length: 9\\r\\n\\r\\nhalf')
print('sent', flush=True)
time.sleep(60)
'''
PORT_FREE = '''import json, socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind(('127.0.0.1', 8098))
    free = True
except OSError:
    free = False
print(json.dumps({'ran': True, 'free': free}))
'''


def python(project, code):
    return ['jail', 'exec', str(project), '--', 'python3', '-c', code]


def port_free(container):
    """In that very container, by ID: jail exec could start a new one, whose port is free."""
    return parse_probe(run('podman', 'exec', container, 'python3', '-c', PORT_FREE, timeout=120))['free']


def read_until(terminal, text, timeout=60):
    seen, deadline = '', time.monotonic() + timeout
    while text not in seen:
        assert time.monotonic() < deadline, f'no {text!r} in: {seen}'
        if select.select([terminal], [], [], 1)[0]:
            seen += os.read(terminal, 4096).decode(errors='replace')
    return seen


@pytest.fixture
def served(project):
    """jail search serve on a terminal of its own, for the project's running container."""
    run('jail', 'exec', str(project), '--', 'true', check=True, timeout=600)
    run('jail', 'search', 'on', '--project', str(project), check=True)
    ours, theirs = os.openpty()
    server = subprocess.Popen(['jail', 'search', 'serve', '--project', str(project)], stdin=theirs, stdout=theirs, stderr=theirs)
    os.close(theirs)
    try:
        read_until(ours, 'the agent asks with')
        yield server, ours
    finally:
        server.kill()
        server.wait()
        os.close(ours)
        run('jail', 'search', 'off', '--project', str(project))


def test_an_approved_query_makes_the_round_trip_and_the_end_frees_the_port(project, served):
    server, terminal = served
    container = inspect(names(project)['agent'])['Id']
    asking = subprocess.Popen(python(project, IN_CONTAINER), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True)
    try:
        assert '"podman round trip"' in read_until(terminal, 'send it?')
        time.sleep(1)  # the prompt discards what was typed before it
        os.write(terminal, b'y\n')
        out, _ = asking.communicate(timeout=90)
    finally:
        asking.kill()
        asking.wait()
    reply = json.loads(out.splitlines()[-1])['reply']
    assert reply['untrusted'] and reply['results'][0]['url'] == 'https://example.com/fake/1'
    rows = [json.loads(line) for line in run('jail', 'search', 'log', '--project', str(project), check=True).stdout.splitlines()]
    assert [(r['outcome'], r['length']) for r in rows] == [('sent', 17)] and 'podman' not in json.dumps(rows)
    assert not port_free(container)  # the control: it is in use while the session runs
    server.send_signal(signal.SIGINT)
    assert server.wait(30) == 0
    wait_until(lambda: port_free(container), 'the shim still has the port', timeout=30)


def test_the_end_of_a_session_frees_the_port_during_an_incomplete_request(project, served):
    server, _ = served
    container = inspect(names(project)['agent'])['Id']
    stuck = subprocess.Popen(python(project, INCOMPLETE), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True)
    try:
        assert stuck.stdout.readline() == 'sent\n'
        assert not port_free(container)
        server.send_signal(signal.SIGINT)
        assert server.wait(30) == 0
        wait_until(lambda: port_free(container), 'the shim still has the port', timeout=30)
    finally:
        stuck.kill()
        stuck.wait()
        stuck.stdout.close()

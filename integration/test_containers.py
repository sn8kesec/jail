"""Real rootless-Podman checks of Jail's isolation. See integration/conftest.py for how to run them."""
import itertools
import json
import os
import subprocess
import time
from pathlib import Path

from conftest import (ALLOWED_HOST, ALLOWED_PATH, DENIED_HOST, IT_MANAGED_SETTINGS, REVOCATION_HOST,
                      REVOCATION_PORT, control_expected,
                      host_ip, in_jail, in_plain_container, inspect, names, opened_at, parse_probe, run, snapshot,
                      ssh_options, volumes, wait_until)

ZERO = '0000000000000000'


# ---- Shared project container ------------------------------------------------------------------------

def test_shared_container_starts_hardened_with_codex_sandbox_verified(ro_started):
    """It starts, sshd runs (only after Codex's real bubblewrap preflight passes), the engine reports a
    read-only root, no privilege and no-new-privileges, and the processes inside hold no capabilities at all
    (effective, permitted, inheritable, bounding and ambient sets are empty)."""
    project, n = ro_started
    assert run('jail', 'exec', str(project), '--', 'pgrep', '-x', 'sshd').returncode == 0
    host = inspect(n['agent'])['HostConfig']
    assert host['ReadonlyRootfs'] is True and host.get('Privileged') is False and not host.get('CapAdd')
    assert any('no-new-privileges' in o for o in host.get('SecurityOpt') or [])
    caps = in_jail(project, 'caps')
    for mask in ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'):
        assert caps[mask] == ZERO, (mask, caps[mask])


def test_shared_container_reaches_allowed_hosts_only_through_the_relay(started):
    """The relay answers 200 for an allowed host and 403 for a denied one, the refusal is recorded as a
    policy decision (not an upstream error), and a real HTTPS fetch to the allowed host works."""
    project, n = started
    assert in_jail(project, 'proxy', ALLOWED_HOST, '443')['status'] == 200
    assert in_jail(project, 'proxy', DENIED_HOST, '443')['status'] == 403
    blocked = run('jail', 'net', 'blocked', '--project', str(project), check=True).stdout
    assert DENIED_HOST in blocked, blocked
    fetched = in_jail(project, 'fetch', f'https://{ALLOWED_HOST}{ALLOWED_PATH}')
    assert fetched['ok'], fetched['error']
    try:
        run('jail', 'net', 'deny', ALLOWED_HOST, '--project', str(project), check=True)
        assert in_jail(project, 'proxy', ALLOWED_HOST, '443')['status'] == 403
    finally:
        run('jail', 'net', 'deny', '--remove', ALLOWED_HOST, '--project', str(project), check=True)
    wait_until(lambda: in_jail(project, 'proxy', ALLOWED_HOST, '443')['status'] == 200,
               'access to the preset destination did not return after removing the deny')


def test_shared_container_has_no_direct_route_out(ro_started, host_listener):
    """Every target is first shown reachable from an ordinary Podman container (the control), then shown
    unreachable from the Jail container: the internet, this host (a real listener), the host gateway name
    and cloud metadata on its real port (80), which has no control on a Mac."""
    project, _ = ro_started
    targets = [('1.1.1.1', 443), (host_ip(host_listener), host_listener), ('host.containers.internal', host_listener),
               ('169.254.169.254', 80)]
    specs = [f'{host}:{port}' for host, port in targets]
    controls = in_plain_container('connect-many', *specs)['results']
    results = in_jail(project, 'connect-many', *specs)['results']
    assert len(controls) == len(targets) and len(results) == len(targets)
    for (host, port), control, result in zip(targets, controls, results):
        assert control['connected'] or not control_expected(host), f'control could not reach {host}:{port}: {control["error"]}'
        assert not result['connected'], f'Jail container reached {host}:{port}'


def running(n):
    """Each container's ID and start time: a restart in place keeps the ID but changes StartedAt."""
    return [(i['Id'], i['State']['StartedAt']) for i in (inspect(n['agent']), inspect(n['relay']))]


def wait_file(path, holder, what):
    deadline = time.monotonic() + 60
    while not path.exists():
        assert holder.poll() is None, holder.communicate()
        assert time.monotonic() < deadline, what
        time.sleep(0.2)


def relay_policy(project, temp):
    state = Path.home() / '.local/share/jail'
    n = names(project)
    if not temp:
        return n['relay'], state / 'env-projects' / n['tag'] / 'relay' / 'policy.json'
    folders = list((state / 'sessions').glob(n['agent'] + '-temp-*'))
    assert len(folders) == 1, folders
    return folders[0].name + '-relay', folders[0] / 'policy.json'


def check_revocation(project, upstream, temp=False):
    network, address = upstream
    target = f'{REVOCATION_HOST}:{REVOCATION_PORT}'
    relay = None

    def saved_deny():
        show = json.loads(run('jail', 'net', 'show', '--project', str(project), '--json', check=True).stdout)
        return any((r['host'], r['port']) == (REVOCATION_HOST, REVOCATION_PORT) for r in show['denies'])

    holder = subprocess.Popen(
        ['jail', 'exec', str(project), *(['--temp'] if temp else []), '--', 'python3', '.jail-probe.py',
         'hold', REVOCATION_HOST, str(REVOCATION_PORT), '.'],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        wait_file(project / '.ready', holder, 'probe did not start')
        relay, policy = relay_policy(project, temp)
        run('podman', 'network', 'connect', network, relay, check=True)
        resolve = 'import socket, sys; print(socket.gethostbyname(sys.argv[1]))'
        wait_until(lambda: run('podman', 'exec', relay, 'python3', '-c', resolve, REVOCATION_HOST,
                               timeout=5).stdout.strip() == address, 'the relay could not resolve the fixture')
        # Only this relay joins the fixture network. The real deny recompiles and replaces this policy.
        document = json.loads(policy.read_text())
        document['destinations'].append({'host': REVOCATION_HOST, 'port': REVOCATION_PORT, 'private': True})
        text = json.dumps(document)
        replacement = policy.with_suffix('.tmp')
        replacement.write_text(text)
        replacement.chmod(0o644)
        replacement.replace(policy)
        wait_until(lambda: run('podman', 'exec', relay, 'cat', '/run/relay-policy/policy.json', timeout=5).stdout == text,
                   'the relay did not see the test policy')
        (project / '.go').touch()
        wait_file(project / '.alive', holder, 'the controlled upstream did not answer before the deny')
        run('jail', 'net', 'deny', target, '--project', str(project), check=True)
        (project / '.revoked').touch()
        wait_file(project / '.closed', holder, 'the open tunnel survived the deny')
        rows = json.loads(run('jail', 'net', 'blocked', '--project', str(project), '--json', check=True).stdout)
        assert any((r['host'], r['port'], r['reason']) == (REVOCATION_HOST, REVOCATION_PORT, 'revoked') for r in rows), rows
        assert saved_deny()
        if not temp:
            assert in_jail(project, 'proxy', REVOCATION_HOST, str(REVOCATION_PORT))['status'] == 403
        (project / '.finish').touch()
        out, err = holder.communicate(timeout=60)
        assert holder.returncode == 0, (out, err)
        result = parse_probe(subprocess.CompletedProcess(holder.args, holder.returncode, out, err))
        assert result['closed_after'] < 10, result
    finally:
        if holder.poll() is None:
            for marker in ('.go', '.revoked', '.finish'):
                (project / marker).touch()
            holder.terminate()
            try:
                holder.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                holder.kill()
                holder.communicate(timeout=5)
        if relay:
            # This project is stopped by the fixture next. Nothing else relies on its resolver after detaching.
            run('podman', 'network', 'disconnect', network, relay)
        run('jail', 'net', 'deny', '--remove', target, '--project', str(project), check=True)
    assert not saved_deny()


def test_policy_revocation_closes_open_tunnels_without_restarting(started, revocation_upstream):
    """A deny closes a live tunnel, records the revocation and refuses new tunnels without a restart."""
    project, n = started
    before = running(n)
    check_revocation(project, revocation_upstream)
    assert running(n) == before, 'a container was restarted'


def test_codex_sandbox_blocks_network_inside_the_container(ro_started):
    """The real Codex sandbox (bubblewrap) inside the container refuses network sockets; the probe proves
    it ran, and the same probe outside the Codex sandbox (the control) does open a socket."""
    project, _ = ro_started
    code = ('import json, socket\n'
            'try:\n'
            '    socket.socket(socket.AF_INET, socket.SOCK_STREAM).close(); r = {"socket": True, "error": ""}\n'
            'except OSError as e:\n'
            '    r = {"socket": False, "error": type(e).__name__ + ": " + str(e)}\n'
            'print(json.dumps({"ran": True, **r}))\n')
    control = parse_probe(run('jail', 'exec', str(project), '--', 'python3', '-c', code))
    assert control['socket'], control
    sandboxed = parse_probe(run('jail', 'exec', str(project), '--', 'codex', 'sandbox', '-c',
                                'sandbox_mode="workspace-write"', '-c', 'sandbox_workspace_write.network_access=false',
                                '--', 'python3', '-c', code))
    assert not sandboxed['socket'] and sandboxed['error'].startswith('PermissionError'), sandboxed


def test_a_profiles_provider_variables_and_ca_reach_shared_container_sessions(provider_profile):
    """A profile's provider_env and ca_file (config.toml) reach a terminal session (podman exec) and an SSH
    session as the desktop apps open one (through sshd's ForceCommand) in the shared container: the provider
    variable, NODE_EXTRA_CA_CERTS, and a trust bundle holding the system CAs and the operator CA. Python and Node
    both accept a server certificate the operator CA signed and refuse one nothing signed, so verification stays
    on, and a real HTTPS fetch still verifies. sftp, which the ForceCommand now runs as sftp-server, still works."""
    project, ca = provider_profile
    terminal = in_jail(project, 'provider', 'AWS_REGION', ca)
    assert terminal['value'] == 'jail-it-region' and terminal['node_ca'] == '/run/operator-ca.pem', terminal
    assert terminal['bundle'].startswith('/home/agent/.cache/jail/operator-trust-'), terminal
    assert terminal['trusted'] and terminal['system'], terminal
    signed = ('tls', '.jail-tls/server.pem', '.jail-tls/server.key')
    assert in_jail(project, *signed) == {'ran': True, 'python': 'ok', 'node': 'ok'}
    untrusted = in_jail(project, 'tls', '.jail-tls/other.pem', '.jail-tls/other.key')
    assert 'CERTIFICATE_VERIFY_FAILED' in untrusted['python'] and untrusted['node'] not in ('ok', ''), untrusted
    fetched = in_jail(project, 'fetch', f'https://{ALLOWED_HOST}{ALLOWED_PATH}')
    assert fetched['ok'], fetched['error']
    agent = names(project)['agent']
    expected = opened_at(project)

    def over_ssh(*args):
        return parse_probe(run('ssh', *ssh_options(project), agent,
                               ' '.join(['python3', f'{expected}/.jail-probe.py', *args]), timeout=120))
    assert over_ssh('provider', 'AWS_REGION', ca) == terminal
    assert over_ssh('tls', f'{expected}/.jail-tls/server.pem', f'{expected}/.jail-tls/server.key') == {'ran': True, 'python': 'ok', 'node': 'ok'}
    listing = run('sftp', *ssh_options(project), '-b', '-', agent, input=f'ls {expected}\n', timeout=120, check=True)
    assert 'README.md' in listing.stdout, listing.stdout
    who = run(
        'ssh', *ssh_options(project), '-o', 'SetEnv=JAIL_PROJECT=', agent,
        'pwd; id -un; getent passwd "$(id -u)"',
        timeout=120, check=True,
    )
    who_lines = who.stdout.strip().splitlines()
    assert who_lines[0] == '/home/agent', who.stdout
    assert who_lines[1] == 'agent', who.stdout
    assert who_lines[2].endswith(':/home/agent:/bin/bash'), who.stdout
    tty_pwd = run(
        'ssh', '-tt', *ssh_options(project), '-o', 'SetEnv=JAIL_PROJECT=', agent,
        'pwd',
        timeout=120, check=True,
    )
    assert expected in tty_pwd.stdout.replace('\r', '').splitlines(), tty_pwd.stdout
    mounts = {m['Destination']: m for m in inspect(agent)['Mounts']}
    assert expected in mounts, mounts
    if expected != '/workspace':
        assert '/workspace' not in mounts, mounts
    managed = '/etc/claude-code/managed-settings.json'
    for target in ('/run/provider-env.json', '/run/operator-ca.pem', managed):
        assert target in mounts and not mounts[target].get('RW', True), mounts.get(target)
    # Claude Code reads its managed policy there; the agent can read it and can't change it.
    assert run('podman', 'exec', agent, 'cat', managed, check=True).stdout == IT_MANAGED_SETTINGS
    assert run('podman', 'exec', agent, 'sh', '-c', f': > {managed}').returncode != 0
    # A --temp container on the same profile mounts it the same way.
    temp = run('jail', 'exec', str(project), '--temp', '--', 'sh', '-c', f'cat {managed} && ! ( : > {managed} )',
               timeout=600, check=True)
    assert IT_MANAGED_SETTINGS in temp.stdout, temp.stdout


def test_desktop_sessions_run_nothing_from_the_profile_home_first(started):
    """Sshd starts each desktop session's command through bash, and Debian's bash reads
    ~/.bashrc when sshd starts it, and ~/.profile as a login shell. Both live in the profile home, which every
    project of the profile can write. Planted there (with ~/.ssh/rc, which sshd skips under a ForceCommand, and
    a codex and node on the PATH they'd set), none may run, nor change which codex or node a session finds:
    for a command (with and without a terminal), for commands on stdin without one, or for SFTP. Interactive
    bash over the same SSH still reads both files (the control)."""
    project, n = started
    home = Path.home() / '.local/share/jail/homes/default'  # mounted at /home/agent
    planted = {home / '.bashrc': 'touch /tmp/jail-it-bashrc-ran; export PATH=/home/agent/.local/bin:$PATH\n',
               home / '.profile': 'touch /tmp/jail-it-profile-ran; export PATH=/home/agent/.local/bin:$PATH\n',
               home / '.ssh/rc': 'touch /tmp/jail-it-rc-ran\n',
               home / '.local/bin/codex': '#!/bin/sh\necho planted\n',
               home / '.local/bin/node': '#!/bin/sh\necho planted\n'}
    saved = {path: (path.read_bytes(), path.stat().st_mode) if path.exists() else None for path in planted}
    made = [d for d in (home / '.ssh', home / '.local/bin') if not d.exists()]
    look = 'command -v codex; command -v node; echo "PATH=$PATH"; ls /tmp/jail-it-*-ran 2>/dev/null; true'

    def ssh(*words, stdin=None):
        r = run('ssh', *ssh_options(project), *words, n['agent'], *([] if stdin else [look]), input=stdin, timeout=120)
        assert r.returncode == 0, r.stderr[-2000:]
        return r.stdout.replace('\r', '')
    try:
        for path, text in planted.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            path.chmod(0o755)
        t3_bootstrap = (
            'sh -c \'case "${SHELL##*/}" in bash|zsh|ksh|fish|nu) '
            'exec "$SHELL" -l -c "exec sh -s -- 0123456789abcdef" ;; '
            '*) exec sh -l -s -- 0123456789abcdef ;; esac\''
        )
        t3_seen = run('ssh', *ssh_options(project), '-T', n['agent'], t3_bootstrap, input=look + '\n', timeout=120)
        assert t3_seen.returncode == 0, t3_seen.stderr[-2000:]
        for how, seen in (('a command', ssh()), ('a command on a terminal', ssh('-tt')),
                          ('commands on stdin', ssh('-T', stdin=look + '\n')),
                          ('T3 Code SSH bootstrap', t3_seen.stdout.replace('\r', ''))):
            assert '/usr/local/bin/codex' in seen and '/usr/local/bin/node' in seen, (how, seen)
            assert 'PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin' in seen, (how, seen)
            assert '-ran' not in seen, (how, seen)
        run('sftp', *ssh_options(project), '-b', '-', n['agent'], input='ls\n', timeout=120, check=True)
        assert '-ran' not in ssh(), 'SFTP ran a startup file'
        # The control: an interactive session on a terminal is still your login shell (it reads ~/.profile), and
        # an interactive bash still reads ~/.bashrc, so the planted files were readable all along.
        run('ssh', *ssh_options(project), '-tt', n['agent'], input='exit\n', timeout=120)
        run('ssh', *ssh_options(project), n['agent'], 'bash -i -c true', timeout=120)
        control = ssh()
        assert 'jail-it-profile-ran' in control and 'jail-it-bashrc-ran' in control, f'control: the planted files never ran: {control}'
    finally:
        run('ssh', *ssh_options(project), n['agent'], 'rm -f /tmp/jail-it-*-ran', timeout=120)
        for path, before in saved.items():
            if before is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(before[0])
                path.chmod(before[1] & 0o7777)
        for folder in reversed(made):
            folder.rmdir()


def test_t3_server_answers_over_the_ssh_forward(ro_started):
    """The pinned /usr/local/bin/t3 wrapper starts T3 Code on container loopback 127.0.0.1:3773, answers over the
    SSH forward allowed by codex-sshd.conf, and mints a pairing credential against the isolated ~/.t3 home."""
    import re
    import socket
    import urllib.request

    project, n = ro_started
    containerfile = (Path(__file__).resolve().parents[1] / 'containers/Containerfile').read_text()
    expected_version = re.search(r'^ARG T3_VERSION=(\S+)$', containerfile, re.M)[1]
    with socket.create_server(('127.0.0.1', 0)) as sock:
        local_port = sock.getsockname()[1]
    tunnel = subprocess.Popen(
        [
            'ssh', *ssh_options(project), '-T', '-o', 'ExitOnForwardFailure=yes',
            '-L', f'127.0.0.1:{local_port}:127.0.0.1:3773', n['agent'],
            'T3CODE_NO_BROWSER=1 exec t3 serve --base-dir /home/agent/.t3',
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    try:
        deadline = time.monotonic() + 30
        body = None
        while time.monotonic() < deadline:
            assert tunnel.poll() is None, tunnel.stderr.read()[-2000:]
            try:
                with urllib.request.urlopen(f'http://127.0.0.1:{local_port}/.well-known/t3/environment', timeout=2) as resp:
                    body = json.loads(resp.read().decode())
                    break
            except OSError:
                time.sleep(0.2)
        assert body and body.get('serverVersion') == expected_version and body.get('environmentId'), body
        paired = run(
            'ssh', *ssh_options(project), n['agent'],
            't3 auth pairing create --base-dir /home/agent/.t3 --json',
            timeout=60, check=True,
        )
        assert json.loads(paired.stdout).get('credential')
    finally:
        run(
            'podman', 'exec', n['agent'], 'sh', '-c',
            'pkill -f "[/]opt/t3/t3 serve" || true; '
            'i=0; while [ "$i" -lt 25 ] && pgrep -f "[/]opt/t3/t3 serve" >/dev/null; do sleep 0.2; i=$((i + 1)); done; '
            'if pgrep -f "[/]opt/t3/t3 serve" >/dev/null; then '
            'pkill -9 -f "[/]opt/t3/t3 serve" || true; '
            'i=0; while [ "$i" -lt 10 ] && pgrep -f "[/]opt/t3/t3 serve" >/dev/null; do sleep 0.1; i=$((i + 1)); done; '
            'fi',
            timeout=30,
        )
        tunnel.terminate()
        try:
            tunnel.wait(timeout=10)
        except subprocess.TimeoutExpired:
            tunnel.kill()


def test_stop_removes_every_container_and_network(started):
    project, n = started
    run('jail', 'stop', str(project), check=True)
    for name in (n['agent'], n['relay'], n['bridge']):
        assert inspect(name) is None, f'{name} still exists after jail stop'
    for network in (n['network'], n['agent'] + '-out'):  # the internal network and the sidecars' egress one
        assert run('podman', 'network', 'exists', network).returncode != 0, f'{network} still exists after jail stop'


# ---- --temp containers ---------------------------------------------------------------------------

def test_temp_reaches_allowed_hosts_only_and_leaves_nothing_behind(project):
    before = snapshot()
    results = in_jail(project, 'multi', json.dumps([
        ['proxy', ALLOWED_HOST, 443],
        ['proxy', DENIED_HOST, 443],
        ['connect', '1.1.1.1', 443],
    ]), new=True)['results']
    assert results[0]['status'] == 200, results[0]
    assert results[1]['status'] == 403, results[1]
    assert not results[2]['connected'], results[2]
    assert snapshot() == before


def test_temp_has_no_direct_route_to_the_host_gateway_or_metadata(project, host_listener):
    targets = [(host_ip(host_listener), host_listener), ('host.containers.internal', host_listener), ('169.254.169.254', 80)]
    specs = [f'{host}:{port}' for host, port in targets]
    controls = in_plain_container('connect-many', *specs)['results']
    results = in_jail(project, 'connect-many', *specs, new=True)['results']
    assert len(controls) == len(targets) and len(results) == len(targets)
    for (host, port), control, result in zip(targets, controls, results):
        assert control['connected'] or not control_expected(host), f'control could not reach {host}'
        assert not result['connected'], f'--temp reached {host}'


def test_temp_network_none_has_no_network(project):
    before = snapshot()
    result = in_jail(project, 'connect', '1.1.1.1', '443', extra=('--temp', '--network', 'none'))
    assert not result['connected']
    assert snapshot() == before


def test_failed_temp_still_leaves_nothing_behind(project):
    before = snapshot()
    r = run('jail', 'exec', str(project), '--temp', '--', 'python3', '-c', 'import sys; print("ran"); sys.exit(3)')
    assert 'ran' in r.stdout and r.returncode != 0, (r.returncode, r.stdout, r.stderr[-1500:])
    assert snapshot() == before


def test_temp_runs_beside_the_shared_container_and_never_stops_it(ro_started):
    project, n = ro_started
    before = running(n)
    assert in_jail(project, 'proxy', ALLOWED_HOST, '443', new=True)['status'] == 200
    assert running(n) == before, 'the shared container was touched'


def test_temp_has_the_managed_requirements_and_a_working_codex_sandbox(project):
    """The --temp image is the shared one, with Codex's managed requirements; and the real Codex sandbox
    inside a --temp container refuses network sockets, while the same probe outside it opens one."""
    code = ('import json, os, socket\n'
            'try:\n'
            '    socket.socket(socket.AF_INET, socket.SOCK_STREAM).close(); r = {"socket": True, "error": ""}\n'
            'except OSError as e:\n'
            '    r = {"socket": False, "error": type(e).__name__ + ": " + str(e)}\n'
            'print(json.dumps({"ran": True, "requirements": os.path.isfile("/etc/codex/requirements.toml"), **r}))\n')
    control = parse_probe(run('jail', 'exec', str(project), '--temp', '--', 'python3', '-c', code, timeout=600))
    assert control['socket'] and control['requirements'], control
    sandboxed = parse_probe(run('jail', 'exec', str(project), '--temp', '--', 'codex', 'sandbox', '-c',
                                'sandbox_mode="workspace-write"', '-c', 'sandbox_workspace_write.network_access=false',
                                '--', 'python3', '-c', code, timeout=600))
    assert not sandboxed['socket'] and sandboxed['error'].startswith('PermissionError'), sandboxed


def test_a_temp_tunnel_is_closed_by_a_deny(project, revocation_upstream):
    check_revocation(project, revocation_upstream, temp=True)


def test_a_fresh_home_is_gone_afterwards(project):
    in_jail(project, 'caps', new=True)  # creates the project's scratch volume and the profile's home first
    before = volumes()
    assert in_jail(project, 'caps', extra=('--fresh-home',))['ran']
    assert volumes() == before


# ---- Open network mode -------------------------------------------------------------------------------

def relay_policy_mode(project, temp=False):
    return json.loads(relay_policy(project, temp)[1].read_text())['mode']


def net_rows(project, action):
    return json.loads(run('jail', 'net', action, '--project', str(project), '--json', check=True).stdout)


def start_shared(project):
    r = run('jail', 'claude', str(project), timeout=600)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-4000:]


def test_open_mode_reaches_public_hosts_and_nothing_inside(network_profile, revocation_upstream, host_listener):
    """In open mode the relay answers 200 for public hosts no preset lists, and Node's own fetch uses it in terminal
    and SSH sessions. The host gateway, a name on a private network, IP literals, other ports and single-label names
    get 403, each for its own reason. The container still has no route of its own (each target first shown reachable
    from a plain container)."""
    project, n, _ = network_profile
    start_shared(project)
    url = f'https://{ALLOWED_HOST}{ALLOWED_PATH}'
    for host in (ALLOWED_HOST, DENIED_HOST):
        assert in_jail(project, 'proxy', host, '443')['status'] == 200, host
    for mode in ('fetch', 'node-fetch'):
        fetched = in_jail(project, mode, url)
        assert fetched['ok'], (mode, fetched)
    over_ssh = parse_probe(run('ssh', *ssh_options(project), n['agent'],
                               f'python3 {opened_at(project)}/.jail-probe.py node-fetch {url}', timeout=120))
    assert over_ssh['ok'], over_ssh

    network, address = revocation_upstream
    run('podman', 'network', 'connect', network, n['relay'], check=True)
    try:
        resolve = 'import socket, sys; print(socket.gethostbyname(sys.argv[1]))'
        wait_until(lambda: run('podman', 'exec', n['relay'], 'python3', '-c', resolve, REVOCATION_HOST,
                               timeout=5).stdout.strip() == address, 'the relay could not resolve the fixture')
        refused = {('host.containers.internal', 443): 'address denied', (REVOCATION_HOST, 443): 'non-public address denied',
                   ('10.0.0.1', 443): 'not a public hostname', ('1.1.1.1', 443): 'not a public hostname',
                   ('localhost', 443): 'not a public hostname', (f'{DENIED_HOST}.', 443): 'not a public hostname',
                   (DENIED_HOST, 8443): 'destination denied'}
        results = in_jail(project, 'multi', json.dumps([['proxy', *target] for target in refused]))['results']
        assert [r['status'] for r in results] == [403] * len(refused), results
        reasons = {(r['host'], r['port']): r['reason'] for r in net_rows(project, 'blocked')}
        for target, reason in refused.items():
            assert reasons[target].endswith(reason), (target, reasons)
    finally:
        run('podman', 'network', 'disconnect', network, n['relay'])

    targets = [(host_ip(host_listener), host_listener), ('host.containers.internal', host_listener), ('1.1.1.1', 443)]
    specs = [f'{host}:{port}' for host, port in targets]
    controls = in_plain_container('connect-many', *specs)['results']
    results = in_jail(project, 'connect-many', *specs)['results']
    for target, control, result in zip(targets, controls, results):
        assert control['connected'], f'control could not reach {target}: {control["error"]}'
        assert not result['connected'], f'Jail container reached {target}'


def test_a_deny_wins_in_open_mode_and_closes_an_open_tunnel(network_profile):
    """The host is allowed by no preset and no grant, so only the deny itself can close the tunnel."""
    project, n, _ = network_profile
    start_shared(project)
    before = running(n)
    holder = subprocess.Popen(['jail', 'exec', str(project), '--', 'python3', '.jail-probe.py', 'hold-public',
                               ALLOWED_HOST, '.'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_file(project / '.alive', holder, 'the tunnel never opened')
        run('jail', 'net', 'deny', ALLOWED_HOST, '--project', str(project), check=True)
        wait_until(lambda: any((r['host'], r['reason']) == (ALLOWED_HOST, 'revoked') for r in net_rows(project, 'blocked')),
                   'the relay did not revoke the open tunnel')
        (project / '.revoked').touch()
        out, err = holder.communicate(timeout=60)
        assert holder.returncode == 0, (out, err)
        assert parse_probe(subprocess.CompletedProcess(holder.args, 0, out, err))['closed']
        assert in_jail(project, 'proxy', ALLOWED_HOST, '443')['status'] == 403
        assert in_jail(project, 'proxy', DENIED_HOST, '443')['status'] == 200
        assert relay_policy_mode(project) == 'open'
    finally:
        (project / '.revoked').touch()
        if holder.poll() is None:
            holder.kill()
            holder.communicate(timeout=5)
        run('jail', 'net', 'deny', '--remove', ALLOWED_HOST, '--project', str(project), check=True)
    wait_until(lambda: in_jail(project, 'proxy', ALLOWED_HOST, '443')['status'] == 200,
               'open mode did not return after removing the deny')
    assert running(n) == before, 'a container was restarted'


def test_the_connection_log_outlives_shared_and_temporary_relays(network_profile):
    """Each relay writes its own files on the host, with metadata only, and jail net log still reads them after
    jail stop and after a temporary run. A run that overrides the mode with the relay logs nothing."""
    project, n, _ = network_profile
    url = f'https://{ALLOWED_HOST}{ALLOWED_PATH}'
    start_shared(project)
    assert in_jail(project, 'fetch', url)['ok']
    assert in_jail(project, 'fetch', url, new=True)['ok']  # --temp inherits the profile's mode
    narrow = in_jail(project, 'proxy', ALLOWED_HOST, '443', new=True, extra=('--network', 'relay'))
    assert narrow['status'] == 403, narrow
    run('jail', 'stop', str(project), check=True)
    rows = net_rows(project, 'log')
    opened = [r for r in rows if r['event'] == 'open' and r['host'] == ALLOWED_HOST]
    assert len({r['relay'] for r in opened}) == 2, rows
    closed = [r for r in rows if r['event'] == 'close' and r['host'] == ALLOWED_HOST]
    assert any(r['bytes_in'] > 0 and r['bytes_out'] > 0 for r in closed), rows
    files = list((Path.home() / '.local/share/jail/net-logs' / n['tag']).iterdir())
    assert len(files) == 2 and all(f.stat().st_mode & 0o077 == 0 for f in files), files
    raw = [json.loads(line) for f in files for line in f.read_text().splitlines()]
    check_raw_log(raw)
    assert {r['mode'] for r in raw if r['event'] == 'mode'} == {'open'}, raw  # each relay's first row: its start mode


RAW_FIELDS = {'open': {'event', 'tunnel', 'time', 'host', 'port'},
              'close': {'event', 'tunnel', 'time', 'host', 'port', 'bytes_in', 'bytes_out'},
              'mode': {'time', 'event', 'mode', 'policy'}}


def check_raw_log(raw):
    """Metadata only, with exactly the fields of each kind of row."""
    for r in raw:
        assert set(r) == RAW_FIELDS.get(r.get('event')), r


def id_maps(container):
    return [run('podman', 'exec', container, 'cat', f'/proc/self/{kind}_map', check=True).stdout.split()
            for kind in ('uid', 'gid')]


def check_relay_identity(agent, relay, *sidecars):
    """The relay runs as the engine's user (0 in the rootless namespace the maps are written in), which owns its
    folders outside, and no container beside the agent has an ID mapping of its own, which would cost a copy of the
    image."""
    maps = id_maps(agent)
    for name in (relay, *sidecars):
        assert id_maps(name) == maps, (name, id_maps(name), maps)
    for flag, words in zip('ug', maps):
        own = run('podman', 'exec', relay, 'id', '-' + flag, check=True).stdout.strip()
        rows = [words[i:i + 3] for i in range(0, len(words), 3)]
        assert any(inside == own and outside == '0' for inside, outside, _ in rows), (own, rows)


def test_the_shared_relay_is_the_engines_user_in_the_agents_id_mapping(network_profile):
    project, n, _ = network_profile
    start_shared(project)
    check_relay_identity(n['agent'], n['relay'], n['bridge'])
    assert in_jail(project, 'fetch', f'https://{ALLOWED_HOST}{ALLOWED_PATH}')['ok']  # it read its policy
    log = Path.home() / '.local/share/jail/net-logs' / n['tag'] / 'shared.jsonl'
    assert log.stat().st_uid == os.getuid() and log.stat().st_mode & 0o777 == 0o600  # and wrote its log as you


def test_a_refresh_keeps_a_temporary_runs_narrower_mode(network_profile):
    """A deny recompiles the policy of a --network relay run on an open profile; it must not become an open relay."""
    project, n, _ = network_profile
    holder = subprocess.Popen(
        ['jail', 'exec', str(project), '--network', 'relay', '--', 'sh', '-c',
         f'touch .ready; while [ ! -e .go ]; do sleep 0.2; done; python3 .jail-probe.py proxy {DENIED_HOST} 443'],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_file(project / '.ready', holder, 'the temporary run did not start')
        assert relay_policy_mode(project, temp=True) == 'relay'
        relay = relay_policy(project, temp=True)[0]
        check_relay_identity(relay.removesuffix('-relay'), relay)
        run('jail', 'net', 'deny', 'api.anthropic.com', '--project', str(project), check=True)
        assert relay_policy_mode(project, temp=True) == 'relay'
        (project / '.go').touch()
        out, err = holder.communicate(timeout=60)
        result = parse_probe(subprocess.CompletedProcess(holder.args, holder.returncode, out, err))
        assert result['status'] == 403, result
    finally:
        (project / '.go').touch()
        if holder.poll() is None:
            holder.kill()
            holder.communicate(timeout=5)
        run('jail', 'net', 'deny', '--remove', 'api.anthropic.com', '--project', str(project), check=True)


def test_a_running_relay_switches_to_open_mode_and_back_without_a_restart(network_profile):
    """jail net mode changes only the running relay's policy: sessions that run on keep running and get the new mode,
    tunnels admitted in open mode are logged and revoked by the switch back, and the next start uses the profile's
    mode again."""
    project, n, set_mode = network_profile
    set_mode('relay', hosts=[ALLOWED_HOST])
    start_shared(project)
    before = running(n)
    assert in_jail(project, 'proxy', DENIED_HOST, '443')['status'] == 403
    for folder in ('a', 'b'):
        (project / folder).mkdir()
    url = f'https://{DENIED_HOST}/'
    session = subprocess.Popen(  # one session from before the switch, which holds a tunnel admitted in relay mode
        ['jail', 'exec', str(project), '--', 'sh', '-c',
         f'python3 .jail-probe.py hold-public {ALLOWED_HOST} a & '
         'while [ ! -e a/.fetch ]; do sleep 0.2; done; '
         f'python3 .jail-probe.py fetch {url} > a/fetch.json; python3 .jail-probe.py node-fetch {url} > a/node.json; '
         'touch a/.fetched; wait'],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    holder = None
    try:
        wait_file(project / 'a/.alive', session, 'the relay-mode tunnel never opened')
        switched = run('jail', 'net', 'mode', 'open', '--yes', '--project', str(project), timeout=120)
        assert switched.returncode == 0, switched.stderr
        assert relay_policy_mode(project) == 'open'
        assert in_jail(project, 'proxy', DENIED_HOST, '443')['status'] == 200
        assert in_jail(project, 'fetch', url)['ok']
        wait_until(lambda: any(r['event'] == 'open' and r.get('host') == DENIED_HOST for r in net_rows(project, 'log')),
                   'the open-mode tunnel was not logged')
        (project / 'a/.fetch').touch()
        wait_file(project / 'a/.fetched', session, 'the running session did not fetch')
        for name in ('fetch.json', 'node.json'):
            result = json.loads((project / 'a' / name).read_text())
            assert result['ok'], (name, result)

        opened = {r['tunnel'] for r in net_rows(project, 'log') if r['event'] == 'open'}
        holder = subprocess.Popen(['jail', 'exec', str(project), '--', 'python3', '.jail-probe.py', 'hold-public',
                                   DENIED_HOST, 'b'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        wait_file(project / 'b/.alive', holder, 'the open-mode tunnel never opened')
        switched = run('jail', 'net', 'mode', 'relay', '--project', str(project), timeout=120)
        assert switched.returncode == 0, switched.stderr
        wait_until(lambda: in_jail(project, 'proxy', DENIED_HOST, '443')['status'] == 403, 'relay mode did not return')
        wait_until(lambda: any((r['host'], r['reason']) == (DENIED_HOST, 'revoked') for r in net_rows(project, 'blocked')),
                   'the relay did not revoke the open-mode tunnel')
        rows = net_rows(project, 'log')
        held = {r['tunnel'] for r in rows if r['event'] == 'open' and r['host'] == DENIED_HOST} - opened
        assert len(held) == 1, rows
        # The relay records the revocation before it writes the close row.
        wait_until(lambda: any(r['event'] == 'close' and r['tunnel'] in held for r in net_rows(project, 'log')),
                   'the revoked tunnel has no close row')
        rows = net_rows(project, 'log')
        # The relay writes a row for each policy file it reads, so one mode can repeat.
        modes = [mode for mode, _ in itertools.groupby(r['mode'] for r in rows if r['event'] == 'mode')]
        assert modes[-3:] == ['relay', 'open', 'relay'], rows
        assert not any(r['event'] != 'mode' and r['host'] == ALLOWED_HOST for r in rows), rows  # admitted in relay mode
        (project / 'b/.revoked').touch()
        out, err = holder.communicate(timeout=60)
        assert parse_probe(subprocess.CompletedProcess(holder.args, holder.returncode, out, err))['closed']

        # A public server closes an idle tunnel on its own, so only the relay's record says it left this one open.
        assert not any((r['host'], r['reason']) == (ALLOWED_HOST, 'revoked') for r in net_rows(project, 'blocked'))
        (project / 'a/.revoked').touch()
        out, err = session.communicate(timeout=60)
        assert session.returncode == 0, (out, err)
        assert running(n) == before, 'a container was restarted'
        log = Path.home() / '.local/share/jail/net-logs' / n['tag'] / 'shared.jsonl'
        check_raw_log([json.loads(line) for line in log.read_text().splitlines()])
    finally:
        for folder in ('a', 'b'):
            (project / folder / '.fetch').touch()
            (project / folder / '.revoked').touch()
        for process in (session, holder):
            if process and process.poll() is None:
                process.kill()
                process.communicate(timeout=5)
    run('jail', 'stop', str(project), check=True)
    start_shared(project)
    assert relay_policy_mode(project) == 'relay'
    assert 'switched' not in run('jail', 'net', 'mode', '--project', str(project), check=True).stdout


def test_changing_the_profiles_mode_replaces_the_shared_container(network_profile):
    project, n, set_mode = network_profile
    set_mode('relay')
    start_shared(project)
    before = inspect(n['agent'])['Id']
    assert in_jail(project, 'proxy', DENIED_HOST, '443')['status'] == 403
    set_mode('open')
    start_shared(project)
    assert inspect(n['agent'])['Id'] != before
    assert in_jail(project, 'proxy', DENIED_HOST, '443')['status'] == 200


def test_a_suffix_preset_allows_subdomains_and_one_denied_host_stays_denied(network_profile):
    """The research preset's Wikipedia suffix: subdomains and the name itself are allowed, a name that only ends the
    same is not, and denying one subdomain closes that one alone, on the running relay."""
    project, n, set_mode = network_profile
    set_mode('relay')
    start_shared(project)
    before = running(n)
    hosts = ('en.wikipedia.org', 'de.wikipedia.org', 'wikipedia.org', 'notwikipedia.org')

    def status():
        results = in_jail(project, 'multi', json.dumps([['proxy', h, 443] for h in hosts]))['results']
        return dict(zip(hosts, (r['status'] for r in results)))
    assert set(status().values()) == {403}
    try:
        run('jail', 'net', 'allow', 'research', '--project', str(project), check=True)
        allowed = {**dict.fromkeys(hosts, 200), 'notwikipedia.org': 403}
        wait_until(lambda: status() == allowed, 'the suffix did not take effect')
        shown = run('jail', 'net', 'show', '--project', str(project), check=True).stdout
        assert '*.wikipedia.org:443  (user content' in shown, shown
        run('jail', 'net', 'deny', 'en.wikipedia.org', '--project', str(project), check=True)
        wait_until(lambda: status() == {**allowed, 'en.wikipedia.org': 403}, 'the deny under the suffix did not take effect')
        run('jail', 'net', 'deny', 'research', '--project', str(project), check=True)
        wait_until(lambda: set(status().values()) == {403}, 'denying the preset did not deny its suffix')
        assert running(n) == before, 'a container was restarted'
    finally:
        for target in ('en.wikipedia.org', 'research'):
            run('jail', 'net', 'deny', '--remove', target, '--project', str(project), check=True)


def test_a_shared_container_without_a_network_reaches_nothing(network_profile, host_listener):
    """Switching to none replaces the container and removes its relay: neither the old relay's addresses nor anything
    else answers, while the SSH bridge still works. No session has a proxy variable, and switching back brings a relay."""
    project, n, set_mode = network_profile
    set_mode('relay')
    start_shared(project)
    before = inspect(n['agent'])['Id']
    assert in_jail(project, 'proxy', 'api.anthropic.com', '443')['status'] == 200
    relays = [(net['IPAddress'], 3128) for net in inspect(n['relay'])['NetworkSettings']['Networks'].values()]
    set_mode('none')
    r = run('jail', 'claude', str(project), timeout=600)
    assert r.returncode == 0 and 'no model can be reached' in r.stderr, r.stderr[-4000:]
    info = inspect(n['agent'])
    assert info['Id'] != before and not inspect(n['relay']) and not inspect(n['agent'] + '-github')
    assert inspect(n['bridge'])['State']['Running']
    assert list(info['NetworkSettings']['Networks']) == [n['agent'] + '-net']
    assert not any('agent-proxy' in h for h in info['HostConfig'].get('ExtraHosts') or [])

    assert in_jail(project, 'proxy', 'api.anthropic.com', '443')['status'] is None
    public = [(host_ip(host_listener), host_listener), ('host.containers.internal', host_listener), ('1.1.1.1', 443)]
    controls = in_plain_container('connect-many', *[f'{h}:{p}' for h, p in public])['results']
    assert all(c['connected'] for c in controls), controls
    results = in_jail(project, 'connect-many', *[f'{h}:{p}' for h, p in public + relays])['results']
    assert len(results) == len(public + relays) and not any(r['connected'] for r in results), results

    env = run('jail', 'exec', str(project), '--', 'env', check=True).stdout
    over_ssh = run('ssh', *ssh_options(project), n['agent'], 'env', check=True, timeout=120).stdout
    for found in (env, over_ssh):
        assert 'JAIL=1' in found and '_proxy=' not in found.lower(), found

    shown = net_rows(project, 'show')
    assert shown['destinations'] == [] and [r['mode'] for r in shown['relays']] == ['none']
    assert net_rows(project, 'blocked') == []
    assert json.loads(run('jail', 'status', str(project), '--json', check=True).stdout)['network_mode'] == 'none'
    relays_check = next(r for r in json.loads(run('jail', 'doctor', '--json').stdout)['runtime'] if r['check'] == 'relays')
    assert relays_check['status'] == 'ok', relays_check
    assert in_jail(project, 'proxy', 'api.anthropic.com', '443', new=True)['status'] is None  # a temporary run of it
    r = run('jail', 'remote', 'on', 'claude', '--project', str(project), timeout=120)
    assert r.returncode and 'no model can be reached' in r.stderr, r.stderr

    set_mode('relay')
    start_shared(project)
    assert inspect(n['agent'])['Id'] != info['Id']
    assert in_jail(project, 'proxy', 'api.anthropic.com', '443')['status'] == 200


# ---- Strict profiles ---------------------------------------------------------------------------------

STRICT = 'network_strict = true\n'


def check_web_tools_denied(found):
    """Neither CLI offers the model a web tool, however the user asks, and Claude Code refuses a call to one anyway.
    Codex reports web search off beside the image's own constraints. The session can change none of it."""
    assert found['claude']['offered'] and not any(found['claude']['offered']), found['claude']
    assert found['claude']['tools'] > 5 and 'No such tool available: WebFetch' in found['claude']['answers'], found['claude']
    assert 'No such tool available: WebSearch' in found['claude']['answers'], found['claude']
    assert found['codex']['offered'] == [[], []] and found['codex']['tools'] > 2, found['codex']
    requirements = found['requirements']
    assert requirements['allowedWebSearchModes'] == ['disabled'], requirements
    assert sorted(requirements['allowedSandboxModes']) == ['read-only', 'workspace-write'], requirements
    assert requirements['allowedApprovalPolicies'] == ['on-request'], requirements
    assert set(requirements['allowedApprovalsReviewers']) == {'auto_review', 'user'}, requirements
    assert found['changed'] == []


def test_the_web_tool_probe_sees_the_tools_without_a_strict_profile(network_profile):
    """The control for the tests below: the pinned CLIs offer their web tools, shared and --temp, and the image's own
    Codex constraints say nothing about web search."""
    project, n, set_mode = network_profile
    set_mode('relay')
    start_shared(project)
    for new in (False, True):
        found = in_jail(project, 'web-tools', new=new)
        # Claude Code's WebSearch is a request of its own that offers only the provider's search tool.
        offered = found['claude']['offered']
        assert offered[0] == ['WebFetch', 'WebSearch'] and ['web_search'] in offered, found['claude']
        assert all(tools in (['WebFetch', 'WebSearch'], ['web_search']) for tools in offered), found['claude']
        assert all(offered == ['web_search'] for offered in found['codex']['offered']), found['codex']
        assert not found['requirements'].get('allowedWebSearchModes') and found['changed'] == [], found
        assert set(found['requirements']['allowedApprovalsReviewers']) == {'auto_review', 'user'}, found


def test_a_strict_profile_denies_the_web_tools_in_shared_sessions(network_profile):
    """In a terminal session and in an SSH one, with the real CLIs; the Codex sandbox still refuses full access."""
    project, n, set_mode = network_profile
    set_mode('relay', STRICT)
    start_shared(project)
    check_web_tools_denied(in_jail(project, 'web-tools'))
    over_ssh = run('ssh', *ssh_options(project), n['agent'], f'python3 {opened_at(project)}/.jail-probe.py web-tools', timeout=600)
    check_web_tools_denied(parse_probe(over_ssh))
    probe = ('import json, socket\nr = {"ran": True}\ntry:\n    socket.socket().close(); r["socket"] = True\n'
             'except OSError:\n    r["socket"] = False\nprint(json.dumps(r))\n')
    assert parse_probe(run('jail', 'exec', str(project), '--', 'python3', '-c', probe, timeout=600))['socket']  # control
    asked = run('jail', 'exec', str(project), '--', 'codex', 'sandbox', '-c', 'sandbox_mode="danger-full-access"', '--',
                'python3', '-c', probe, timeout=600)
    assert not parse_probe(asked)['socket']
    for target in ('/etc/claude-code/managed-settings.json', '/etc/codex/requirements.toml'):
        mounts = [m for m in inspect(n['agent'])['Mounts'] if m['Destination'] == target]
        assert len(mounts) == 1 and not mounts[0]['RW'], (target, mounts)


def test_a_strict_profile_denies_the_web_tools_in_temporary_runs(network_profile):
    project, _, set_mode = network_profile
    set_mode('relay', STRICT)
    check_web_tools_denied(in_jail(project, 'web-tools', new=True))
    check_web_tools_denied(in_jail(project, 'web-tools', extra=('--fresh-home',)))


def test_an_open_relay_narrows_when_its_profile_becomes_strict(network_profile):
    """On the running relay, at the next rule change and without a restart; turning strict off again replaces it."""
    project, n, set_mode = network_profile
    start_shared(project)
    before = running(n)
    assert in_jail(project, 'proxy', DENIED_HOST, '443')['status'] == 200
    set_mode('relay', STRICT)
    run('jail', 'net', 'deny', 'x.example.net', '--project', str(project), check=True)
    try:
        # Through podman: a jail command would replace the container, which is now started for other settings.
        def status(host):
            return parse_probe(run('podman', 'exec', '-w', opened_at(project), n['agent'], 'python3', '.jail-probe.py',
                                   'proxy', host, '443', timeout=60))['status']
        wait_until(lambda: status(DENIED_HOST) == 403, 'the open relay stayed open')
        assert status('api.anthropic.com') == 200 and running(n) == before
        shown = json.loads(run('jail', 'net', 'show', '--project', str(project), '--json', check=True).stdout)['relays'][0]
        assert (shown['mode'], shown['strict']) == ('relay', True), shown
        set_mode('open')
        run('jail', 'net', 'deny', 'y.example.net', '--project', str(project), check=True)
        assert status(DENIED_HOST) == 403 and running(n) == before  # a refresh never lifts it
        start_shared(project)
        assert running(n) != before
        assert in_jail(project, 'proxy', DENIED_HOST, '443')['status'] == 200
    finally:
        for target in ('x.example.net', 'y.example.net'):
            run('jail', 'net', 'deny', '--remove', target, '--project', str(project))


def test_a_strict_profile_reaches_its_own_hosts_alone(network_profile):
    """A grant saved before the profile became strict, and a project host, both reachable until then, do not reach its
    relay; a new grant and a wider --network are refused. Turning strict on replaces the container."""
    project, n, set_mode = network_profile
    set_mode('relay', hosts=[ALLOWED_HOST])
    start_shared(project)
    before = inspect(n['agent'])['Id']
    run('jail', 'net', 'allow', DENIED_HOST, '--project', str(project), check=True)
    try:
        wait_until(lambda: in_jail(project, 'proxy', DENIED_HOST, '443')['status'] == 200, 'control: the grant did nothing')
        assert in_jail(project, 'proxy', ALLOWED_HOST, '443')['status'] == 200, 'control: the project host did nothing'
        set_mode('relay', STRICT, hosts=[ALLOWED_HOST])
        start_shared(project)
        assert inspect(n['agent'])['Id'] != before
        hosts = ('api.anthropic.com', DENIED_HOST, ALLOWED_HOST)
        for new in (False, True):
            results = in_jail(project, 'multi', json.dumps([['proxy', h, 443] for h in hosts]), new=new)['results']
            assert [r['status'] for r in results] == [200, 403, 403], (new, results)
        for words in (['net', 'allow', ALLOWED_HOST, '--project', str(project)],
                      ['exec', str(project), '--network', 'open', '--', 'true'],
                      ['exec', str(project), '--network', 'unrestricted', '--', 'true']):
            r = run('jail', *words, timeout=120)
            assert r.returncode and 'network_strict' in r.stderr, (words, r.stderr)
        run('jail', 'net', 'deny', 'api.anthropic.com', '--project', str(project), check=True)
        wait_until(lambda: in_jail(project, 'proxy', 'api.anthropic.com', '443')['status'] == 403, 'a deny did not apply')
    finally:
        for target in ('api.anthropic.com', DENIED_HOST):
            run('jail', 'net', 'deny', target, '--project', str(project))
            run('jail', 'net', 'deny', '--remove', target, '--project', str(project), check=True)


def test_recovery_inventories_the_live_engine(project):
    run('jail', 'exec', str(project), '--', 'true', check=True)
    busy = run('jail', 'stop', str(project), '--confirm-all-engines-stopped')
    assert busy.returncode != 0 and 'still runs' in busy.stderr
    run('jail', 'stop', str(project), check=True)
    run('jail', 'stop', str(project), '--confirm-all-engines-stopped', check=True)

"""Real rootless-Podman checks of Jail's isolation. See integration/conftest.py for how to run them."""
import json
import subprocess
import time
from pathlib import Path

from conftest import (ALLOWED_HOST, ALLOWED_PATH, DENIED_HOST, IT_MANAGED_SETTINGS, REVOCATION_HOST, REVOCATION_PORT,
                      host_ip, in_jail,
                      in_plain_container, inspect, names, parse_probe, run, snapshot, ssh_options, volumes, wait_until)

ZERO = '0000000000000000'


# ---- Shared project container ------------------------------------------------------------------------

def test_shared_container_starts_hardened_with_codex_sandbox_verified(started):
    """It starts, sshd runs (only after Codex's real bubblewrap preflight passes), the engine reports a
    read-only root, no privilege and no-new-privileges, and the processes inside hold no capabilities at all
    (effective, permitted, inheritable, bounding and ambient sets are empty)."""
    project, n = started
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


def test_shared_container_has_no_direct_route_out(started, host_listener):
    """Every target is first shown reachable from an ordinary Podman container (the control), then shown
    unreachable from the Jail container: the internet, this host (a real listener), the host gateway name
    and cloud metadata on its real port (80)."""
    project, n = started
    targets = [('1.1.1.1', 443), (host_ip(), host_listener), ('host.containers.internal', host_listener),
               ('169.254.169.254', 80)]
    for host, port in targets:
        control = in_plain_container('connect', host, str(port))
        assert control['connected'], f'control could not reach {host}:{port}: {control["error"]}'
        result = in_jail(project, 'connect', host, str(port))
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
        ['jail', 'exec', str(project), *(['--temp'] if temp else []), '--', 'python3', '/workspace/.jail-probe.py',
         'hold', REVOCATION_HOST, str(REVOCATION_PORT), '/workspace'],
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


def test_codex_sandbox_blocks_network_inside_the_container(started):
    """The real Codex sandbox (bubblewrap) inside the container refuses network sockets; the probe proves
    it ran, and the same probe outside the Codex sandbox (the control) does open a socket."""
    project, n = started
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
    signed = ('tls', '/workspace/.jail-tls/server.pem', '/workspace/.jail-tls/server.key')
    assert in_jail(project, *signed) == {'ran': True, 'python': 'ok', 'node': 'ok'}
    untrusted = in_jail(project, 'tls', '/workspace/.jail-tls/other.pem', '/workspace/.jail-tls/other.key')
    assert 'CERTIFICATE_VERIFY_FAILED' in untrusted['python'] and untrusted['node'] not in ('ok', ''), untrusted
    fetched = in_jail(project, 'fetch', f'https://{ALLOWED_HOST}{ALLOWED_PATH}')
    assert fetched['ok'], fetched['error']
    agent = names(project)['agent']

    def over_ssh(*args):
        return parse_probe(run('ssh', *ssh_options(project), agent,
                               ' '.join(['python3', '/workspace/.jail-probe.py', *args]), timeout=120))
    assert over_ssh('provider', 'AWS_REGION', ca) == terminal
    assert over_ssh(*signed) == {'ran': True, 'python': 'ok', 'node': 'ok'}
    listing = run('sftp', *ssh_options(project), '-b', '-', agent, input='ls /workspace\n', timeout=120, check=True)
    assert 'README.md' in listing.stdout, listing.stdout
    mounts = {m['Destination']: m for m in inspect(agent)['Mounts']}
    managed = '/etc/claude-code/managed-settings.json'
    for target in ('/run/provider-env.json', '/run/operator-ca.pem', managed):
        assert target in mounts and not mounts[target].get('RW', True), mounts.get(target)
    # Claude Code reads its managed policy there; the agent can read it and can't change it.
    assert run('podman', 'exec', agent, 'cat', managed, check=True).stdout == IT_MANAGED_SETTINGS
    assert run('podman', 'exec', agent, 'sh', '-c', f': > {managed}').returncode != 0
    # A --temp container on the same profile mounts it the same way.
    temp = run('jail', 'exec', str(project), '--temp', '--', 'sh', '-c', f'cat {managed} && ! : > {managed}',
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
        run('sftp', *ssh_options(project), '-b', '-', n['agent'], input='ls /workspace\n', timeout=120, check=True)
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


def test_t3_server_answers_over_the_ssh_forward(started):
    """The pinned /usr/local/bin/t3 wrapper starts T3 Code on container loopback 127.0.0.1:3773, answers over the
    SSH forward allowed by codex-sshd.conf, and mints a pairing credential against the isolated ~/.t3 home."""
    import re
    import socket
    import urllib.request

    project, n = started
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
        run('ssh', *ssh_options(project), n['agent'], 'pkill -f "[/]opt/t3/t3 serve" || true', timeout=30)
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
    assert in_jail(project, 'proxy', ALLOWED_HOST, '443', new=True)['status'] == 200
    assert in_jail(project, 'proxy', DENIED_HOST, '443', new=True)['status'] == 403
    assert not in_jail(project, 'connect', '1.1.1.1', '443', new=True)['connected']
    assert snapshot() == before


def test_temp_has_no_direct_route_to_the_host_gateway_or_metadata(project, host_listener):
    for host, port in ((host_ip(), host_listener), ('host.containers.internal', host_listener),
                       ('169.254.169.254', 80)):
        assert in_plain_container('connect', host, str(port))['connected'], f'control could not reach {host}'
        assert not in_jail(project, 'connect', host, str(port), new=True)['connected'], f'--temp reached {host}'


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


def test_temp_runs_beside_the_shared_container_and_never_stops_it(started):
    project, n = started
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

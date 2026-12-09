"""The container engine command. Jail always runs rootless Podman."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import platform
import subprocess
import sys
import time
from contextlib import contextmanager
from contextvars import ContextVar

import hosttools
import uuid
import wsl


WANTED_IDS = 65536  # image files can belong to any user up to nobody (65534)

_KNOWN_UNSAFE_EXEC = r'ExecStart=/usr/bin/sed -i -e "$$a\\" /etc/subuid /etc/subgid'

_SUBID_SAFE_FIXUP_SCRIPT = r"""#!/usr/bin/bash
set -euo pipefail
for file in "$@"; do
    [[ -f "$file" && ! -L "$file" ]] || exit 1
    [[ -s "$file" ]] || continue
    [[ $(/usr/bin/tail -c 1 -- "$file" | /usr/bin/wc -l) -eq 0 ]] || continue
    replacement=$(/usr/bin/mktemp -- "$file.XXXXXX")
    trap '/usr/bin/rm -f -- "$replacement"' EXIT
    /usr/bin/cp --preserve=all -- "$file" "$replacement"
    printf '\n' >> "$replacement"
    /usr/bin/sync -- "$replacement"
    /usr/bin/mv -T -- "$replacement" "$file"
    /usr/bin/sync -- "${file%/*}"
    trap - EXIT
done"""

_SUBID_HARDEN_SCRIPT = (
    r"""set -euo pipefail
unit="${JAIL_SUBID_UNIT:-/usr/lib/systemd/system/fixup-subuid-subgid.service}"
dir="${JAIL_SUBID_DROPIN_DIR:-/etc/systemd/system/fixup-subuid-subgid.service.d}"
etc_dir="${JAIL_SUBID_ETC:-/etc}"
systemctl_bin="${JAIL_SUBID_SYSTEMCTL:-/usr/bin/systemctl}"
script="$dir/safe-fixup.sh"
conf="$dir/10-jail-safe-rewrite.conf"

for f in "$etc_dir/subuid" "$etc_dir/subgid"; do
    [[ -f "$f" ]] && /usr/bin/sync -- "$f" || true
done
[[ -d "$etc_dir" ]] && /usr/bin/sync -- "$etc_dir" || true

unit_state() {
    [[ -f "$unit" ]] || { echo absent; return; }
    local line count=0 matched=0 has_sed=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        case "$line" in
            ExecStart=*)
                count=$((count + 1))
                local norm
                norm=$(printf '%s' "$line" | /usr/bin/tr -s '[:blank:]' ' ')
                if [[ "$norm" == '"""
    + _KNOWN_UNSAFE_EXEC
    + r"""' ]]; then
                    matched=1
                elif [[ "$norm" == *"sed -i"* ]]; then
                    has_sed=1
                fi
                ;;
        esac
    done < "$unit"
    if [[ "$count" -eq 1 && "$matched" -eq 1 ]]; then
        echo known-unsafe
    elif [[ "$has_sed" -eq 1 ]]; then
        echo unknown-sed
    else
        echo clean
    fi
}

state=$(unit_state)
if [[ "$state" == "unknown-sed" ]]; then
    echo "unrecognized sed -i ExecStart in $unit" >&2
    exit 1
fi
if [[ "$state" != "known-unsafe" ]]; then
    if [[ -e "$conf" || -L "$conf" ]]; then
        /usr/bin/rm -f -- "$conf"
        /usr/bin/sync -- "$dir"
        "$systemctl_bin" daemon-reload
    fi
    if [[ -e "$script" || -L "$script" ]]; then
        /usr/bin/rm -f -- "$script"
        /usr/bin/rmdir -- "$dir" 2>/dev/null || true
        [[ -d "$dir" ]] && /usr/bin/sync -- "$dir" || /usr/bin/sync -- "${dir%/*}"
    fi
    exit 0
fi

want_script=$(cat <<'JAIL_SAFE_FIXUP'
"""
    + _SUBID_SAFE_FIXUP_SCRIPT
    + r"""
JAIL_SAFE_FIXUP
)
want_conf=$(cat <<JAIL_SAFE_CONF
[Service]
ExecStart=
ExecStart=/usr/bin/bash $script $etc_dir/subuid $etc_dir/subgid
JAIL_SAFE_CONF
)
if [[ -f "$script" && -f "$conf" ]] && [[ "$(<"$script")" == "$want_script" ]] && [[ "$(<"$conf")" == "$want_conf" ]]; then
    if loaded=$("$systemctl_bin" show -p ExecStart --value fixup-subuid-subgid.service) && [[ "$loaded" == *"$script"* ]]; then
        exit 0
    fi
    "$systemctl_bin" daemon-reload
    exit 0
fi
install -d -m 0755 "$dir"
write_sync() {
    local target="$1" mode="$2" content="$3" tmp
    tmp=$(/usr/bin/mktemp -- "$target.XXXXXX")
    trap '/usr/bin/rm -f -- "$tmp"' RETURN
    printf '%s\n' "$content" > "$tmp"
    /usr/bin/chmod "$mode" -- "$tmp"
    /usr/bin/sync -- "$tmp"
    /usr/bin/mv -T -- "$tmp" "$target"
    trap - RETURN
}
write_sync "$script" 0755 "$want_script"
write_sync "$conf" 0644 "$want_conf"
/usr/bin/sync -- "$dir"
"$systemctl_bin" daemon-reload
"""
)


_ENGINE_ROUTE = ContextVar('podman_engine_route', default=None)
_ROUTE_LOOKED_UP = ContextVar('podman_route_looked_up', default=False)


@contextmanager
def engine_operation():
    """Keep one route for every engine call of one operation, nested ones included: the first call fixes the default
    connection, so changing it meanwhile never splits the operation over two engines."""
    if _ENGINE_ROUTE.get() is not None:
        yield
        return
    token, looked_up = _ENGINE_ROUTE.set(()), _ROUTE_LOOKED_UP.set(False)
    try:
        yield
    finally:
        _ENGINE_ROUTE.reset(token)
        _ROUTE_LOOKED_UP.reset(looked_up)


def command_prefix():
    """Executable and connection flags for the active Podman route."""
    if wsl.local_route():
        return [hosttools.find('podman'), '--remote=false']
    return [hosttools.find('podman'), *(fixed_route(docker) or connection_args())]


def fixed_route(run):
    """The operation's route, fixed now if it isn't yet; None outside an operation. A lookup that fails is the failure
    of the call that needed it, and the next call looks again: no call goes out on a route that may still change."""
    if _ENGINE_ROUTE.get() == () and not _ROUTE_LOOKED_UP.get():
        _ROUTE_LOOKED_UP.set(True)  # first: the lookup makes calls too
        try:
            _ENGINE_ROUTE.set(default_route(run))
        except BaseException:
            _ROUTE_LOOKED_UP.set(False)
            raise
    return _ENGINE_ROUTE.get()


# A connection that nobody can have made, so Podman refuses it.
NO_DEFAULT = f'jail-found-no-default-connection-{uuid.uuid4().hex}'


def default_route(run):
    """Flags for the engine Podman would use by default now; () when the environment names one, which can't change
    during a command."""
    if any(map(os.environ.get, ('JAIL_PODMAN_CONNECTION', 'CONTAINER_HOST', 'CONTAINER_CONNECTION'))):
        return ()

    def ask(*args):
        return json.loads(run(*args, '--format', 'json', timeout=30).stdout)

    try:
        name = next((r['Name'] for r in ask('system', 'connection', 'list') if r.get('Default') is True), None)
        # On Linux a default connection counts only when containers.conf sets remote mode. That is the client's own
        # setting, the same whichever engine answers here.
        if platform.system() == 'Linux' and not ask('info')['host'].get('serviceIsRemote'):
            return ('--remote=false',)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"Could not read Podman's default connection: {exc}") from exc
    if name:
        return ('--connection', name)
    if platform.system() == 'Linux':
        raise ValueError(
            'Podman runs in remote mode without a default connection; add one with podman system connection add, or '
            'set CONTAINER_HOST'
        )
    # On macOS there is no machine yet, or none selected: every call fails, whatever is created meanwhile.
    return ('--connection', NO_DEFAULT)


def docker(*args, capture=True, check=True, timeout=120):
    # Compatibility function for the extracted optional SSH helper; always Podman.
    words = list(map(str, args))
    if not wsl.release() and (words[:1] == ['machine'] or words[:2] == ['system', 'connection']):
        # These commands describe the available routes without selecting one.
        prefix = [hosttools.find('podman'), *connection_args()]
    else:
        prefix = command_prefix()
    if words and words[0] in ('run', 'create'):
        if not any(w.startswith('--userns') for w in words):
            words.insert(1, '--userns=keep-id')
        # Podman copies the host's proxy variables (HTTP_PROXY, FTP_PROXY and others, credentials included)
        # into every container unless told not to; nothing may reach a Jail container implicitly.
        if not any(w.startswith('--http-proxy') for w in words):
            words.insert(1, '--http-proxy=false')
    return subprocess.run(
        prefix + words, capture_output=capture, text=True, check=check, timeout=timeout if capture else None
    )


def connection_args():
    if wsl.local_route():
        return []
    connection = os.environ.get('JAIL_PODMAN_CONNECTION')
    return ['--connection', connection] if connection else []


def podman_connection_args():
    return ['--remote=false'] if wsl.local_route() else connection_args()


def broker_engine(run):
    """Identify the engine and storage behind the effective Podman connection."""
    try:
        pinned = fixed_route(run)
        explicit = os.environ.get('JAIL_PODMAN_CONNECTION')
        name = (
            (pinned[1] if len(pinned) == 2 else None) if pinned else explicit or os.environ.get('CONTAINER_CONNECTION')
        )
        url = os.environ.get('CONTAINER_HOST') if not explicit and not pinned else None
        remote = bool(name or url or (not pinned and platform.system() == 'Darwin'))
        local_info = None
        if not remote and not pinned:
            # Linux can also default to remote mode through containers.conf.
            local_info = json.loads(run('info', '--format', 'json').stdout)
            remote = local_info['host'].get('serviceIsRemote', False)
        if remote:
            rows = json.loads(run('system', 'connection', 'list', '--format', 'json').stdout)
            if url:
                row = next((r for r in rows if r.get('URI') == url and r.get('Name') == name), None)
                if not row and not name:
                    row = next((r for r in rows if r.get('URI') == url), None)
            else:
                row = next(
                    (r for r in rows if r.get('Name') == name)
                    if name
                    else (r for r in rows if r.get('Default') is True),
                    None,
                )
            if row:
                name, url = row['Name'], row['URI']
            else:
                raise ValueError('GitHub broker needs a named Podman connection; select one with --connection')
        if pinned is not None:
            _ENGINE_ROUTE.set(('--connection', name) if name else ('--remote=false',))
        info = json.loads(run('info', '--format', 'json').stdout) if remote or local_info is None else local_info
        host, store = info['host'], info['store']
        hostname, graph_root = host['hostname'], store['graphRoot']
        if not hostname or not graph_root or (host.get('serviceIsRemote') and not name):
            raise ValueError('Could not identify local Podman storage or a named remote connection')
        identity = hashlib.sha256(json.dumps([hostname, graph_root, url]).encode()).hexdigest()
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f'Could not identify the Podman engine for the GitHub broker: {exc}') from exc
    return identity, name


def local_engine_offline(run):
    """Whether a failed check can be explained by an absent local engine or a stopped local VM."""
    if any(os.environ.get(key) for key in ('JAIL_PODMAN_CONNECTION', 'CONTAINER_HOST', 'CONTAINER_CONNECTION')):
        return False
    mac = platform.system() == 'Darwin'
    found, refused = hosttools.search('podman')
    if not found:
        return not refused
    if not mac:
        return False
    machines = _local_machines(run)
    return machines is not None and all(_machine_stopped(vm) for vm in machines)


def local_machine_state(run):
    """Return ('stopped'|'starting'|'running', name) for the selected local macOS VM, or None."""
    if platform.system() != 'Darwin' or any(
        os.environ.get(key) for key in ('JAIL_PODMAN_CONNECTION', 'CONTAINER_HOST', 'CONTAINER_CONNECTION')
    ):
        return None
    machines = _local_machines(run, require_default=True)
    if not machines or len(machines) != 1:
        return None
    vm = machines[0]
    name = vm.get('Name')
    if not isinstance(name, str) or not name:
        return None
    if vm.get('Starting', False) is True:
        return 'starting', name
    if vm.get('Running') is True:
        return 'running', name
    if vm.get('Running') is False:
        return 'stopped', name
    return None


def stopped_local_machine(run):
    found = local_machine_state(run)
    return found[1] if found and found[0] == 'stopped' else None


def wait_for_starting_machine(run, probe, *, timeout=60.0, interval=0.5):
    """Wait while a detached podman machine start finishes booting the selected local macOS VM."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            probe()
            return True
        except (subprocess.SubprocessError, OSError):
            state = local_machine_state(run)
            if not state or state[0] != 'starting':
                return False
            time.sleep(interval)
    return False


def _machine_stopped(vm):
    return vm.get('Running') is False and vm.get('Starting', False) is False


def _local_machines(run, *, require_default=False):
    """Return machines for the default connection, or None if the connection is unknown or remote."""
    try:
        machines = json.loads(run('machine', 'list', '--format', 'json').stdout)
        connections = json.loads(run('system', 'connection', 'list', '--format', 'json').stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if not isinstance(machines, list) or not all(isinstance(vm, dict) for vm in machines):
        return None
    if not isinstance(connections, list) or not all(isinstance(conn, dict) for conn in connections):
        return None
    route = _ENGINE_ROUTE.get()
    if route and route[0] == '--connection':
        # The machine this operation is on, whatever the default is now. Only a first install has none.
        defaults = [conn for conn in connections if conn.get('Name') == route[1]]
        require_default = require_default or route[1] != NO_DEFAULT
    else:
        defaults = [conn for conn in connections if conn.get('Default') is True]
    if defaults:
        if len(defaults) != 1 or defaults[0].get('IsMachine') is not True:
            return None
        name = defaults[0].get('Name')
        selected = [vm for vm in machines if vm.get('Name') == name]
        if not selected and isinstance(name, str) and name.endswith('-root'):
            selected = [vm for vm in machines if vm.get('Name') == name.removesuffix('-root')]
        if not selected:
            return None
        machines = selected
    elif connections or require_default:
        return None
    return machines


def check_id_mappings(mappings):
    """Rootless Podman needs a range of subordinate user and group IDs (/etc/subuid, /etc/subgid) to map an
    image's other owners. With only your own ID mapped, every image layer with a file owned by anyone else
    fails with "permission denied", which doesn't point here. A Podman machine cut off during boot can leave
    both files empty."""
    if not isinstance(mappings, dict):
        return False, 'Podman reported no user ID mappings'
    counts = {}
    for kind in ('uidmap', 'gidmap'):
        rows = mappings.get(kind)
        if not isinstance(rows, list) or not all(isinstance(r, dict) and type(r.get('size')) is int for r in rows):
            return False, f'Podman reported an unreadable {kind}'
        counts[kind] = sum(r['size'] for r in rows)
    if min(counts.values()) >= WANTED_IDS:
        return True, f'{counts["uidmap"]} user and {counts["gidmap"]} group IDs mapped'
    location = (
        'inside the Podman machine (enter it with podman machine ssh)'
        if platform.system() == 'Darwin'
        else 'on the Podman host'
    )
    return False, (
        f'Podman maps {counts["uidmap"]} user and {counts["gidmap"]} group IDs, fewer than the {WANTED_IDS} images '
        f'need, so containers fail with "permission denied". Check /etc/subuid and /etc/subgid {location}. '
        'Ask the administrator to add unused ranges for the Podman user where needed and keep existing mappings. '
        'Then run podman system migrate as that user on the same system.'
    )


def check_engine_info(info, *, check_ids=True):
    """Validate `podman info --format json` output for Linux, rootless mode, and subordinate IDs."""
    host = info.get('host') if isinstance(info, dict) else None
    if not isinstance(host, dict) or host.get('os') != 'linux':
        raise ValueError('A local Linux Podman engine/machine is required')
    # Jail's isolation assumes rootless Podman: container root maps to your user, not to root.
    security = host.get('security')
    if not isinstance(security, dict) or security.get('rootless') is not True:
        if wsl.release():
            raise ValueError('Run Jail and Podman as the normal Ubuntu user. Jail on WSL requires rootless Podman.')
        raise ValueError(
            'Jail requires rootless Podman. On a Mac: podman machine stop && podman machine set --rootful=false && podman machine start'
        )
    wsl.engine(info)
    if check_ids:
        ok, detail = check_id_mappings(host.get('idMappings'))
        if not ok:
            raise ValueError(detail)


def harden_podman_machine_subids(machine=None):
    """macOS: replace podman-machine-os's unsynced `sed -i` boot rewrite of /etc/subuid and /etc/subgid with
    an fsync-safe drop-in so an abrupt VM stop during boot cannot leave 0-byte files on XFS. Non-fatal."""
    if platform.system() != 'Darwin' or any(
        os.environ.get(key) for key in ('JAIL_PODMAN_CONNECTION', 'CONTAINER_HOST', 'CONTAINER_CONNECTION')
    ):
        return False
    if machine is None:
        machines = _local_machines(docker, require_default=True)
        if not machines or len(machines) != 1:
            return False
        machine = machines[0].get('Name')
    if not isinstance(machine, str) or not machine:
        return False
    try:
        result = subprocess.run(
            [hosttools.find('podman'), 'machine', 'ssh', '--username', 'root', '--', machine, _SUBID_HARDEN_SCRIPT],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f'jail: could not harden Podman machine fixup-subuid-subgid.service ({exc})', file=sys.stderr)
        return False
    if result.returncode != 0:
        text = (result.stderr or result.stdout or '').strip()
        detail = text.splitlines()[-1] if text else f'exit {result.returncode}'
        print(f'jail: could not harden Podman machine fixup-subuid-subgid.service ({detail})', file=sys.stderr)
        return False
    return True


def pinned_client(inspected):
    """Where Jail pins the one container a network's sidecars serve (the agent), from `podman network inspect`
    of a network Jail has just created: its subnet's last host address. Podman hands out addresses from the
    start of the subnet, so the sidecars that join before the agent never take it. The relay and the broker
    accept connections from this address only."""
    subnet = ipaddress.ip_network(json.loads(inspected)[0]['subnets'][0]['subnet'])
    return str(subnet.broadcast_address - 1)

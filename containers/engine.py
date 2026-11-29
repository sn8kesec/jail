"""Container engine contract separating engine operations from controller policy.

Jail's default backend is rootless Podman (PodmanEngine). Future backends (such as rootless Docker Engine
on Linux/WSL 2) can implement the same Engine protocol and plug into the shared behavioral contract tests
in tests/test_engine_contract.py.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Callable, Iterable, Mapping, Protocol


def _podman():
    import podman

    return podman


def _paths():
    import paths

    return paths


class EngineCommandError(ValueError):
    """The engine ran and reported a failure, unlike a refusal to run it at all."""


@dataclass(frozen=True)
class EngineInfo:
    """Normalized host/daemon metadata reported by the container engine."""

    engine: str
    os: str
    arch: str
    rootless: bool
    hostname: str
    graph_root: str
    remote: bool


@dataclass(frozen=True)
class HostResources:
    """CPU count and total memory (bytes) reported by the container engine host or VM."""

    cpus: int
    mem_total: int


@dataclass(frozen=True)
class EngineIdentity:
    """Stable identity of an engine and its storage backend, plus optional connection name."""

    engine: str
    identity: str
    connection: str | None


@dataclass(frozen=True)
class PublishedEndpoint:
    """Host address and port published for a container port."""

    host_ip: str
    host_port: int


@dataclass(frozen=True)
class ContainerState:
    """Normalized container inspection snapshot."""

    name: str
    running: bool
    image: str | None
    labels: Mapping[str, str]
    mounts: tuple[Mapping[str, object], ...]
    networks: Mapping[str, str]
    ports: Mapping[str, tuple[PublishedEndpoint, ...]]


class Engine(Protocol):
    """Minimal contract every Jail container engine backend implements."""

    name: str

    def run(
        self, *args, capture: bool = True, check: bool = True, timeout: float | None = None
    ) -> subprocess.CompletedProcess: ...
    def command_prefix(self) -> list[str]: ...
    def info(self) -> EngineInfo: ...
    def resources(self) -> HostResources: ...
    def check_ready(self, *, check_ids: bool = True) -> EngineInfo: ...
    def check_id_mappings(self) -> tuple[bool, str]: ...
    def identity(self) -> EngineIdentity: ...
    def is_local_offline(self) -> bool: ...
    def image_exists(self, ref: str) -> bool: ...
    def image_id(self, ref: str) -> str | None: ...
    def tag_image(self, source: str, target: str, *, check: bool = True) -> None: ...
    def untag_image(self, ref: str) -> bool: ...
    def create_network(
        self,
        name: str,
        *,
        internal: bool = False,
        disable_dns: bool = False,
        labels: dict[str, str] | None = None,
    ) -> None: ...
    def remove_network(self, name: str, *, check: bool = False) -> bool: ...
    def network_exists(self, name: str) -> bool: ...
    def connect_network(self, network: str, container: str) -> None: ...
    def network_client_ip(self, network: str) -> str: ...
    def container_network_ip(self, container: str, network: str) -> str: ...
    def published_port(self, container: str, container_port: str) -> PublishedEndpoint: ...
    def inspect_container(self, name: str) -> ContainerState | None: ...
    def remove_container(
        self, name: str, *, force: bool = True, timeout: int | None = None, check: bool = False
    ) -> None: ...
    def list_containers(self, *, filters: tuple[str, ...] = ()) -> list[str]: ...
    def inspect_containers(self, ids: Iterable[str]) -> list[dict]: ...
    def machine_state(self) -> tuple[str, str] | None: ...
    def wait_for_starting_machine(self, probe: Callable[[], object]) -> bool: ...
    def logs(self, name: str, *, tail: int = 40) -> tuple[str, str]: ...
    def top(self, name: str, *columns: str) -> subprocess.CompletedProcess: ...
    def exec(
        self,
        container: str,
        *command: str,
        workdir: str | None = None,
        capture: bool = True,
        check: bool = False,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess: ...
    def volume_exists(self, name: str) -> bool: ...
    def create_volume(self, name: str, *, labels: dict[str, str] | None = None) -> None: ...
    def remove_volume(self, name: str, *, force: bool = False, check: bool = True) -> bool: ...
    def bind_mount_args(
        self, source: Path | str, destination: str, *, readonly: bool = False, resolve_source: bool = True
    ) -> list[str]: ...


def _parse_exists(kind: str, ref: str, result: subprocess.CompletedProcess) -> bool:
    """Podman `exists` returns 0 when present, 1 when absent, and another code (e.g. 125) on engine error."""
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    detail = (result.stderr or result.stdout or '').strip()
    raise ValueError(f'Could not check {kind} {ref}: {detail or f"exit {result.returncode}"}')


def _container_missing(result: subprocess.CompletedProcess) -> bool:
    detail = (result.stderr or '').lower()
    return 'no such container' in detail or 'no such object' in detail


class PodmanEngine:
    """Rootless Podman implementation of the Engine contract."""

    name = 'podman'

    def __init__(self, runner: Callable[..., subprocess.CompletedProcess] | None = None):
        self._runner = runner

    def run(
        self, *args, capture: bool = True, check: bool = True, timeout: float | None = None
    ) -> subprocess.CompletedProcess:
        call = self._runner or _podman().docker
        kwargs: dict[str, object] = {}
        if not capture:
            kwargs['capture'] = False
        if not check:
            kwargs['check'] = False
        if timeout is not None:
            kwargs['timeout'] = timeout
        return call(*args, **kwargs)

    def command_prefix(self) -> list[str]:
        return _podman().command_prefix()

    def _raw_info(self) -> dict | None:
        raw_text = self.run('info', '--format', 'json').stdout
        try:
            data = json.loads(raw_text)
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    def _to_engine_info(self, data: dict) -> EngineInfo:
        host = data.get('host') if isinstance(data.get('host'), dict) else {}
        store = data.get('store') if isinstance(data.get('store'), dict) else {}
        security = host.get('security') if isinstance(host.get('security'), dict) else {}
        return EngineInfo(
            engine=self.name,
            os=str(host.get('os') or ''),
            arch=str(host.get('arch') or ''),
            rootless=security.get('rootless') is True,
            hostname=str(host.get('hostname') or ''),
            graph_root=str(store.get('graphRoot') or ''),
            remote=bool(host.get('serviceIsRemote', False)),
        )

    def info(self) -> EngineInfo:
        data = self._raw_info()
        if data is None:
            raise ValueError('Podman returned unreadable engine info')
        return self._to_engine_info(data)

    def resources(self) -> HostResources:
        data = self._raw_info()
        host = data.get('host') if isinstance(data, dict) and isinstance(data.get('host'), dict) else None
        if host is None:
            raise ValueError('Podman returned unreadable engine info')
        try:
            cpus = int(host['cpus'])
            mem_total = int(host['memTotal'])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError('Podman reported missing or unreadable host CPU or memory totals') from exc
        if cpus <= 0 or mem_total <= 0:
            raise ValueError('Podman reported missing or unreadable host CPU or memory totals')
        return HostResources(cpus=cpus, mem_total=mem_total)

    def check_ready(self, *, check_ids: bool = True) -> EngineInfo:
        data = self._raw_info()
        _podman().check_engine_info(data, check_ids=check_ids)
        return self._to_engine_info(data)

    def check_id_mappings(self) -> tuple[bool, str]:
        data = self._raw_info()
        if data is None:
            raise ValueError('Podman returned unreadable engine info')
        host = data.get('host') if isinstance(data.get('host'), dict) else None
        return _podman().check_id_mappings(host.get('idMappings') if host is not None else None)

    def identity(self) -> EngineIdentity:
        ident, connection = _podman().broker_engine(self.run)
        return EngineIdentity(engine=self.name, identity=ident, connection=connection)

    def is_local_offline(self) -> bool:
        return _podman().local_engine_offline(self.run)

    def image_exists(self, ref: str) -> bool:
        return _parse_exists('image', ref, self.run('image', 'exists', ref, check=False))

    def image_id(self, ref: str) -> str | None:
        result = self.run('image', 'inspect', '--format', '{{.Id}}', ref, check=False)
        if getattr(result, 'returncode', 0) != 0:
            return None
        digest = (result.stdout or '').strip().removeprefix('sha256:')
        return digest or None

    def tag_image(self, source: str, target: str, *, check: bool = True) -> None:
        self.run('tag', source, target, check=check)

    def untag_image(self, ref: str) -> bool:
        # Passing the tag twice removes only that tag; one-argument untag removes every tag on the image.
        return self.run('untag', ref, ref, check=False).returncode == 0

    def create_network(
        self,
        name: str,
        *,
        internal: bool = False,
        disable_dns: bool = False,
        labels: dict[str, str] | None = None,
    ) -> None:
        args = ['network', 'create']
        if internal:
            args.append('--internal')
        if disable_dns:
            args.append('--disable-dns')
        for key, value in (labels or {}).items():
            args.extend(['--label', f'{key}={value}' if value else key])
        args.append(name)
        self.run(*args)

    def remove_network(self, name: str, *, check: bool = False) -> bool:
        return self.run('network', 'rm', name, check=check).returncode == 0

    def network_exists(self, name: str) -> bool:
        return _parse_exists('network', name, self.run('network', 'exists', name, check=False))

    def connect_network(self, network: str, container: str) -> None:
        self.run('network', 'connect', network, container)

    def network_client_ip(self, network: str) -> str:
        return _podman().pinned_client(self.run('network', 'inspect', network).stdout)

    def container_network_ip(self, container: str, network: str) -> str:
        state = self.inspect_container(container)
        if not state:
            raise ValueError(f'Container {container} does not exist')
        address = state.networks.get(network)
        if not address:
            raise ValueError(f'Container {container} has no address on network {network}')
        return address

    def published_port(self, container: str, container_port: str) -> PublishedEndpoint:
        state = self.inspect_container(container)
        if not state:
            raise ValueError(f'Container {container} does not exist')
        bindings = state.ports.get(container_port)
        if not bindings:
            raise ValueError(f'Container {container} has no published binding for {container_port}')
        return bindings[0]

    def inspect_container(self, name: str) -> ContainerState | None:
        # `container inspect` ensures a same-named image or volume cannot mask a missing container.
        result = self.run('container', 'inspect', name, check=False)
        if result.returncode != 0:
            if _container_missing(result):
                return None
            detail = (result.stderr or result.stdout or '').strip()
            raise ValueError(f'Could not inspect container {name}: {detail or f"exit {result.returncode}"}')
        try:
            rows = json.loads(result.stdout)
        except ValueError as exc:
            raise ValueError(f'Podman returned unreadable inspect output for container {name}') from exc
        if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
            raise ValueError(f'Podman returned unreadable inspect output for container {name}')
        raw = rows[0]
        state = raw.get('State') if isinstance(raw.get('State'), dict) else {}
        cfg = raw.get('Config') if isinstance(raw.get('Config'), dict) else {}
        labels = cfg.get('Labels') if isinstance(cfg.get('Labels'), dict) else {}
        mounts = raw.get('Mounts') if isinstance(raw.get('Mounts'), list) else []
        net_settings = raw.get('NetworkSettings') if isinstance(raw.get('NetworkSettings'), dict) else {}
        raw_nets = net_settings.get('Networks') if isinstance(net_settings.get('Networks'), dict) else {}
        networks = {
            str(k): str(v['IPAddress'])
            for k, v in raw_nets.items()
            if isinstance(v, dict) and isinstance(v.get('IPAddress'), str) and v['IPAddress']
        }
        raw_ports = net_settings.get('Ports') if isinstance(net_settings.get('Ports'), dict) else {}
        ports: dict[str, tuple[PublishedEndpoint, ...]] = {}
        for port_key, entries in raw_ports.items():
            if not entries:
                continue
            if not isinstance(entries, list):
                raise ValueError(f'Container {name} published an invalid port for {port_key}')
            parsed = []
            for entry in entries:
                if not isinstance(entry, dict):
                    raise ValueError(f'Container {name} published an invalid port for {port_key}')
                host_ip = str(entry.get('HostIp') or '')
                try:
                    host_port = int(entry['HostPort'])
                except (KeyError, TypeError, ValueError) as exc:
                    raise ValueError(f'Container {name} published an invalid port for {port_key}') from exc
                parsed.append(PublishedEndpoint(host_ip=host_ip, host_port=host_port))
            ports[str(port_key)] = tuple(parsed)
        image = raw.get('Image')
        return ContainerState(
            name=str(raw.get('Name') or name).lstrip('/'),
            running=bool(state.get('Running')),
            image=str(image) if image else None,
            labels=MappingProxyType({str(k): str(v) for k, v in labels.items()}),
            mounts=tuple(MappingProxyType(dict(m)) for m in mounts if isinstance(m, dict)),
            networks=MappingProxyType(networks),
            ports=MappingProxyType(ports),
        )

    def remove_container(
        self, name: str, *, force: bool = True, timeout: int | None = None, check: bool = False
    ) -> None:
        args = ['rm']
        if force:
            args.append('-f')
        if timeout is not None:
            args.extend(['-t', str(timeout)])
        args.append(name)
        self.run(*args, check=check)

    def list_containers(self, *, filters: tuple[str, ...] = ()) -> list[str]:
        args = ['ps', '-q']
        for item in filters:
            args.extend(['--filter', item])
        result = self.run(*args, check=False)
        if result.returncode != 0:
            raise EngineCommandError((result.stderr or '').strip())
        return result.stdout.split()

    def inspect_containers(self, ids: Iterable[str]) -> list[dict]:
        """The engine's own inspect record of each container; one that is gone fails the whole call, and so does a
        reply without a record for each, so no container's mounts go unchecked."""
        ids = list(ids)
        if not ids:
            return []
        result = self.run('container', 'inspect', *ids, check=False)
        if result.returncode != 0:
            raise EngineCommandError((result.stderr or '').strip())
        try:
            rows = json.loads(result.stdout)
        except ValueError as exc:
            raise EngineCommandError('Podman returned unreadable inspect output') from exc
        rows = rows if isinstance(rows, list) and all(isinstance(row, dict) for row in rows) else []
        found = [str(row.get('Id') or '') for row in rows]
        missing = [wanted for wanted in ids if not any(full.startswith(wanted) for full in found)]
        if missing or len(rows) != len(ids):
            raise EngineCommandError(f'Podman returned no record of {", ".join(missing) or "some containers"}')
        return rows

    def machine_state(self) -> tuple[str, str] | None:
        return _podman().local_machine_state(self.run)

    def wait_for_starting_machine(self, probe: Callable[[], object]) -> bool:
        return _podman().wait_for_starting_machine(self.run, probe)

    def logs(self, name: str, *, tail: int = 40) -> tuple[str, str]:
        result = self.run('logs', '--tail', str(tail), name, check=False)
        return result.stdout or '', result.stderr or ''

    def top(self, name: str, *columns: str) -> subprocess.CompletedProcess:
        return self.run('top', name, *columns, check=False)

    def exec(
        self,
        container: str,
        *command: str,
        workdir: str | None = None,
        capture: bool = True,
        check: bool = False,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess:
        args = ['exec']
        if workdir is not None:
            args.extend(['-w', workdir])
        args.append(container)
        args.extend(command)
        return self.run(*args, capture=capture, check=check, timeout=timeout)

    def volume_exists(self, name: str) -> bool:
        result = self.run('volume', 'exists', name, check=False)
        if result.returncode == 0:
            return True
        if result.returncode == 1:
            return False
        result.check_returncode()
        return False

    def create_volume(self, name: str, *, labels: dict[str, str] | None = None) -> None:
        args = ['volume', 'create']
        for key, value in (labels or {}).items():
            args.extend(['--label', f'{key}={value}'])
        args.append(name)
        self.run(*args)

    def remove_volume(self, name: str, *, force: bool = False, check: bool = True) -> bool:
        args = ['volume', 'rm']
        if force:
            args.append('-f')
        args.append(name)
        return self.run(*args, check=check).returncode == 0

    def bind_mount_args(
        self, source: Path | str, destination: str, *, readonly: bool = False, resolve_source: bool = True
    ) -> list[str]:
        return _paths().mount(source, destination, readonly, resolve_source=resolve_source)


def default_engine(runner: Callable[..., subprocess.CompletedProcess] | None = None) -> PodmanEngine:
    """Return the active container engine backend (rootless Podman)."""
    return PodmanEngine(runner=runner)

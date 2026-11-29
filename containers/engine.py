"""Container engine contract separating engine operations from controller policy.

Jail's default backend is rootless Podman (PodmanEngine). Future backends (such as rootless Docker Engine
on Linux/WSL 2) can implement the same Engine protocol and plug into the shared behavioral contract tests
in tests/test_engine_contract.py.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from typing import Callable, Iterable, Protocol


def _podman():
    import podman

    return podman


class EngineCommandError(ValueError):
    """The engine ran and reported a failure, unlike a refusal to run it at all."""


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


class Engine(Protocol):
    """Minimal contract every Jail container engine backend implements."""

    name: str

    def run(
        self, *args, capture: bool = True, check: bool = True, timeout: float | None = None
    ) -> subprocess.CompletedProcess: ...
    def command_prefix(self) -> list[str]: ...
    def resources(self) -> HostResources: ...
    def check_ready(self, *, check_ids: bool = True) -> None: ...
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
    def connect_network(self, network: str, container: str) -> None: ...
    def network_client_ip(self, network: str) -> str: ...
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


def _parse_exists(kind: str, ref: str, result: subprocess.CompletedProcess) -> bool:
    """Podman `exists` returns 0 when present, 1 when absent, and another code (e.g. 125) on engine error."""
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    detail = (result.stderr or result.stdout or '').strip()
    raise ValueError(f'Could not check {kind} {ref}: {detail or f"exit {result.returncode}"}')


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

    def check_ready(self, *, check_ids: bool = True) -> None:
        _podman().check_engine_info(self._raw_info(), check_ids=check_ids)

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

    def connect_network(self, network: str, container: str) -> None:
        self.run('network', 'connect', network, container)

    def network_client_ip(self, network: str) -> str:
        return _podman().pinned_client(self.run('network', 'inspect', network).stdout)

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
        """The engine's own inspect record of each container; one that is gone fails the whole call. A reply
        without a record for each is refused, so no container's mounts go unchecked."""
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
        found = {str(row.get('Id') or '') for row in rows}
        missing = [wanted for wanted in ids if not any(full.startswith(wanted) for full in found)]
        if missing or len(found) != len(ids) or len(rows) != len(ids):
            # Not EngineCommandError: a container that stopped fails the command, so this isn't tried again.
            raise ValueError(f'Podman returned no record of {", ".join(missing) or "some containers"}')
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


def default_engine(runner: Callable[..., subprocess.CompletedProcess] | None = None) -> PodmanEngine:
    """Return the active container engine backend (rootless Podman)."""
    return PodmanEngine(runner=runner)

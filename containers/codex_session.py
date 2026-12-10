"""Non-root entrypoint of the shared project container: checks its host binding, applies the profile's pin and
Jail's defaults, runs the common Codex sandbox check (session.py), then starts sshd. Every session in the
container then starts through enter."""

import json
import os
from pathlib import Path
import pwd
import re
import shlex
import sys

T3_BOOTSTRAP = re.compile(
    r'\Acase "\$\{SHELL##\*/\}" in [a-z0-9|]+\) '
    r'exec "\$SHELL" -l -c "exec sh -s( --(?: [A-Za-z0-9_.:-]+)+|)" ;; '
    r'\*\) exec sh -l -s\1 ;; esac\Z'
)


def unwrap_sh_c(command):
    if not command.startswith('sh -c '):
        return command
    try:
        words = shlex.split(command)
    except ValueError:
        return command
    return words[2] if len(words) == 3 and words[:2] == ['sh', '-c'] else command


def t3_bootstrap(command):
    """T3 Code Desktop wraps its SSH helper in `$SHELL -l` to find a user-installed Node. Jail's PATH already
    carries Node and t3, so recognize that wrapper and run `sh -s` without reading the profile home.
    Modified T3 `exec sh -s` login-shell wrappers fail closed instead of falling back to `$SHELL -l`."""
    inner = unwrap_sh_c(command).strip()
    match = T3_BOOTSTRAP.fullmatch(inner)
    if match:
        return ['sh', '-s', *match[1].split()] if match[1] else ['sh', '-s']
    if 'case "${SHELL##*/}"' in command and re.search(r'\bsh\s+(?:-l\s+)?-s\b', command):
        raise SystemExit('Refusing unrecognized login-shell SSH wrapper')
    return None


def pin_workspace(cfg, workspace):
    """Pin ChatGPT sign-in to one workspace; Codex signs out on a mismatch rather than switching."""
    if not workspace:
        return
    import tomllib

    current = tomllib.loads(cfg.read_text())
    wanted = {'forced_login_method': 'chatgpt', 'forced_chatgpt_workspace_id': workspace}
    missing = {k: v for k, v in wanted.items() if k not in current}
    # A workspace ID is a UUID: the same ID in another letter case is the same workspace.
    same = lambda k, v: (
        str(current.get(k, v)).lower() == v.lower() if k == 'forced_chatgpt_workspace_id' else current.get(k, v) == v
    )
    if not all(same(k, v) for k, v in wanted.items()):
        raise SystemExit('Codex config pins a different login method or workspace; edit it deliberately')
    # Top-level keys must precede any table, so prepend rather than append.
    if missing:
        cfg.write_text(''.join(f'{k} = {json.dumps(v)}\n' for k, v in missing.items()) + cfg.read_text())


def apply_codex_defaults(cfg):
    """Fill unset defaults on existing and seeded profiles without overwriting operator choices."""
    import tomllib

    raw = cfg.read_text()
    current = tomllib.loads(raw) if raw.strip() else {}
    defaults = {'approvals_reviewer': 'auto_review', 'project_doc_max_bytes': 65536}
    missing = ''.join(f'{key} = {json.dumps(value)}\n' for key, value in defaults.items() if key not in current)
    if missing:
        cfg.write_text(missing + raw)


def common():
    """session.py, Jail's common container init (profile defaults and the Codex sandbox check)."""
    import importlib.util

    spec = importlib.util.spec_from_file_location('jail_session', Path(__file__).with_name('session.py'))
    session = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(session)
    return session


def client():
    """github_client.py, the GitHub broker's agent side."""
    import importlib.util

    spec = importlib.util.spec_from_file_location('jail_github_client', Path(__file__).with_name('github_client.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git_workflow_defaults(home, workflow=None):
    """Same Jail defaults as session.py for both apps: the git workflow (once per kit version, 'off' opts out) and the status line."""
    session = common()
    if workflow:
        session.WORKFLOW = Path(workflow)
    for tool, rel in (('claude', '.claude'), ('codex', '.codex')):
        native = home / rel
        if native.is_symlink():
            raise SystemExit('Profile directory must not be a symlink')
        native.mkdir(mode=0o700, exist_ok=True)
        session.default_git_workflow(native, tool)
    settings = home / '.claude/settings.json'
    if settings.is_symlink():
        raise SystemExit('Claude settings must not be a symlink')
    if not settings.exists():
        settings.write_text('{}\n')
        settings.chmod(0o600)
    session.default_statusline(settings)


def main():
    if os.geteuid() == 0:
        raise SystemExit('Codex SSH must run as the project user, never root')
    os.environ['PATH'] = '/opt/venv/bin:/usr/local/bin:/usr/bin:/bin'
    home = Path.home()
    for rel in ('.codex',):
        path = home / rel
        if path.is_symlink():
            raise SystemExit('Profile directory must not be a symlink')
        path.mkdir(mode=0o700, exist_ok=True)
        path.chmod(0o700)
    policy = json.loads(Path('/run/codex-policy/session.json').read_text())
    if policy.get('backend') != 'codex-openai' or policy.get('workspace') != '/workspace':
        raise SystemExit('Invalid Codex host binding')
    # The host key and authorized client key come from the host, read-only (codex-sshd.conf).
    if not all(Path('/run/jail-sshd', n).is_file() for n in ('ssh_host_ed25519_key', 'authorized_keys')):
        raise SystemExit('SSH server identity from the host is missing; restart it: jail stop, then jail codex')
    cfg = home / '.codex/config.toml'
    if cfg.is_symlink():
        raise SystemExit('Codex config must not be a symlink')
    if not cfg.exists():
        text = common().DEFAULTS['.codex/config.toml']
        for name in ('model', 'model_reasoning_effort'):
            if policy.get(name):
                text += name + ' = ' + json.dumps(policy[name]) + '\n'
        cfg.write_text(text)
        cfg.chmod(0o600)
    apply_codex_defaults(cfg)
    pin_workspace(cfg, policy.get('chatgpt_workspace_id'))
    git_workflow_defaults(home)
    # The same Codex sandbox check every way into a Jail container runs (session.py), uncached: it gates sshd.
    common().preflight(Path('/opt/venv'), cache=False)
    os.execv('/usr/sbin/sshd', ['/usr/sbin/sshd', '-D', '-e', '-f', '/opt/agent-environment/codex-sshd.conf'])


def session_setting(name):
    """A setting from the host-mounted policy, None when it can't be read."""
    try:
        policy = json.loads(Path('/run/codex-policy/session.json').read_text())
    except (OSError, ValueError):
        return None
    return policy.get(name) if isinstance(policy, dict) else None


def relay_names():
    """The relay's names in this container's own hosts file (--add-host): agent-proxy, and agent-proxy-open when it was
    started in open mode, which changes nothing here any more. None without a relay. Read from the hosts file because a
    start on another engine can rewrite the project's settings file."""
    try:
        rows = [line.partition('#')[0].split()[1:] for line in Path('/etc/hosts').read_text().splitlines()]
    except (OSError, ValueError):
        return set()
    return {name for row in rows for name in row} & {'agent-proxy', 'agent-proxy-open'}


def ssh_project():
    """Project directory for interactive sshd sessions, from the host-mounted policy only."""
    recorded = session_setting('project')
    return recorded if isinstance(recorded, str) and recorded.startswith('/') else None


def enter(argv):
    """Every session in the shared container starts here: a terminal's podman exec runs `enter -- COMMAND...`
    (jail_env.exec_command), and sshd runs `enter` for each SSH session of the desktop apps (ForceCommand in
    codex-sshd.conf). It adds the profile's provider variables and operator CA (session.provider_env), as a
    --temp session gets them, and with the GitHub broker points git at it; then runs what was asked for."""
    # The image's PATH and then the profile's plugins, whatever the session arrived with: nothing in the profile home
    # picks which codex or claude a session runs.
    os.environ['PATH'] = common().with_plugins('/opt/venv/bin:/usr/local/bin:/usr/bin:/bin')
    relay = relay_names()
    if not relay:  # sshd sets these for every session (codex-sshd.conf), and there is no relay to name
        for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'NO_PROXY'):
            os.environ.pop(key, None)
    if 'agent-proxy' in relay:
        # Without it, Node's own fetch never asks the relay. In both modes: jail net mode can switch a running relay,
        # and a session keeps its environment, so in relay mode it gets 403 from the relay instead of no route.
        os.environ['NODE_USE_ENV_PROXY'] = '1'
    os.environ.update(common().provider_env())
    os.environ.update(client().git_env(os.environ))  # with the GitHub broker: git asks it
    if argv[:1] == ['--'] and argv[1:]:
        try:
            os.execvp(argv[1], argv[1:])
        except OSError as exc:  # as a shell reports it: 127 not found, 126 not runnable
            print(f'{argv[1]}: {exc.strerror}', file=sys.stderr)
            session = common()
            for tool, harness in session.HARNESSES.items():
                if session.program(tool) == argv[1] and not harness.bundled and isinstance(exc, FileNotFoundError):
                    print(session.missing(tool), file=sys.stderr)
            raise SystemExit(127 if isinstance(exc, FileNotFoundError) else 126) from None
    if argv:
        raise SystemExit('Usage: codex_session.py enter [-- COMMAND...]')
    if os.isatty(0):
        project = ssh_project()
        if project:
            try:
                os.chdir(project)
            except OSError:
                pass
    # From sshd: run what the client asked for the way sshd runs it without a ForceCommand, through the
    # account's shell: a login shell when there's no command, otherwise SHELL -c COMMAND (sftp included). The
    # profile home, which every project of the profile can write, must not run code before an app's command or
    # choose its PATH: for a command, bash gets --norc, since Debian's bash reads ~/.bashrc
    # whenever sshd seems to have started it; with no command and no terminal (an app feeding commands on
    # stdin), bash reads no startup file at all. An interactive session on a terminal is yours: a login shell.
    shell = pwd.getpwuid(os.getuid()).pw_shell or '/bin/sh'
    name = Path(shell).name
    bash = name == 'bash'
    command = os.environ.pop('SSH_ORIGINAL_COMMAND', None)
    if command is None:
        if os.isatty(0):  # sshd gave the session a terminal
            os.execv(shell, ['-' + name])
        os.execv(shell, [name, *(['--noprofile', '--norc'] if bash else [])])
    bootstrap = t3_bootstrap(command)
    if bootstrap is not None:
        for var in ('ENV', 'BASH_ENV'):
            os.environ.pop(var, None)
        os.execv('/bin/sh', bootstrap)
    os.execv(shell, [name, *(['--norc'] if bash else []), '-c', command])


if __name__ == '__main__':
    if sys.argv[1:2] == ['enter']:
        enter(sys.argv[2:])
    else:
        main()

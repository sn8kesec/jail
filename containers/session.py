"""Nonroot native CLI startup with separate persistent profiles."""

import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import NamedTuple


# The image's own CLIs and Python, by absolute path. The profile's home folders come first on PATH for the agent's
# own use, so a claude or codex placed there (even by an ordinary npm i -g) must never be what Jail starts or
# checks Codex's sandbox with. Codex's launcher is a Node script (#!/usr/bin/env node), so
# it's started through the image's Node, never a node found on that PATH; Claude Code's is a native binary.
PINNED = {'claude': ['/usr/local/bin/claude'], 'codex': ['/usr/local/bin/node', '/usr/local/bin/codex']}


class Harness(NamedTuple):
    """What Jail's launch path needs to know about a harness; its own options and permission modes are its own."""

    title: str
    bundled: bool = False  # in Jail's image, started as PINNED says; otherwise an image adds it to IMAGE_PATH
    no_apps: str = ''  # why --apps can't connect it; empty when it can
    acp: tuple = ()  # its arguments to be an ACP agent on stdin and stdout
    no_acp: str = ''  # why --acp can't run it
    env: tuple = ()  # (name, value) pairs each launch gets
    command: tuple = ()  # the program and what it always gets, when that isn't the harness's name alone


HARNESSES = {
    'claude': Harness('Claude Code', bundled=True, no_acp='Claude Code has no ACP mode that Jail runs'),
    'codex': Harness('Codex', bundled=True, no_acp='Codex has no ACP mode that Jail runs'),
    'grok': Harness(
        'Grok Build',
        no_apps='Grok Build has no desktop app that Jail can connect; use jail grok',
        acp=('agent', 'stdio'),
    ),
    'toad': Harness(
        'Toad',
        no_apps='Toad is a terminal program with no desktop app to connect; use jail toad',
        no_acp='Toad is an ACP client; --acp runs an agent for one, such as jail grok --acp',
    ),
    'opencode': Harness(
        'OpenCode',
        no_apps="OpenCode's desktop app may run code that its server in the container supplies; use jail opencode",
        acp=('acp',),
    ),
    'antigravity': Harness(
        'Antigravity CLI',
        no_apps="Antigravity's Remote SSH is not qualified with Jail's SSH entry; use jail antigravity",
        acp=('acp',),
        command=('agy',),
    ),
    'cursor': Harness(
        'Cursor CLI',
        no_apps='Cursor sends AI requests from the host over Remote SSH, outside Jail; use jail cursor',
        acp=('acp',),
        command=('agent',),
        env=(('NODE_USE_ENV_PROXY', '1'),),  # its Node uses the relay's proxy only with this
    ),
    'copilot': Harness(
        'GitHub Copilot CLI',
        no_apps="VS Code Remote SSH is not qualified with Jail's SSH entry; use jail copilot",
        acp=('--acp', '--stdio'),
        # Otherwise Copilot CLI runs a newer version of itself from the home in place of the image's.
        command=('copilot', '--no-auto-update'),
    ),
}
TOOLS = (*HARNESSES, 'shell', 'exec')
TITLES = {**{name: h.title for name, h in HARNESSES.items()}, 'shell': 'A shell', 'exec': 'A command'}
IMAGE_VENV = Path('/opt/venv')
IMAGE_PATH = '/opt/venv/bin:/usr/local/bin:/usr/bin:/bin'
PLUGIN_BIN = Path('/opt/jail-plugins/bin')  # the profile's approved plugins, mounted read-only (plugins.py)


def with_plugins(path):
    """Last, so a plugin's command never stands in for one that was on PATH already."""
    return f'{path}:{PLUGIN_BIN}' if PLUGIN_BIN.is_dir() else path


def prepare_python(home):
    """Match the runtime ABI; preserve older writable environments for rollback."""
    import sys
    import sysconfig
    import subprocess

    venv = home / f'.python-{sys.version_info.major}.{sys.version_info.minor}'
    if not (venv / 'bin/python').exists():
        subprocess.run([sys.executable, '-I', '-m', 'venv', '--copies', '--without-pip', str(venv)], check=True)
        sites = list((venv / 'lib').glob('python*/site-packages'))
        sites[0].joinpath('toolbox.pth').write_text(sysconfig.get_path('purelib') + '\n')
        # Use the pinned patched pip through the writable interpreter, not an old ensurepip seed.
        for name in ('pip', 'pip3'):
            command = venv / 'bin' / name
            command.write_text(
                '#!'
                + str(venv / 'bin/python')
                + '\nfrom pip._internal.cli.main import main\nraise SystemExit(main())\n'
            )
            command.chmod(0o755)
    return venv


# The standalone status line (repository statusline/) is copied into the image at /opt/jail-statusline.
STATUSLINE = {'type': 'command', 'command': '/opt/venv/bin/python -I /opt/jail-statusline/statusline.py'}


def default_statusline(target):
    """Add the Jail status line to Claude settings unless the profile already chose its own."""
    try:
        data = json.loads(target.read_text())
    except ValueError:
        return
    if isinstance(data, dict) and data.get('statusLine') is None:
        data['statusLine'] = STATUSLINE
        target.write_text(json.dumps(data, indent=2) + '\n')


WORKFLOW = Path('/opt/jail-git-workflow/install.py')


def default_git_workflow(native, tool):
    """Apply the git-workflow kit (repository git-workflow/) once per kit version; 'off' in the stamp opts out."""
    if not WORKFLOW.is_file():
        return
    import importlib.util

    spec = importlib.util.spec_from_file_location('jail_git_workflow', WORKFLOW)
    kit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kit)
    stamp = native / '.jail-git-workflow'
    state = stamp.read_text().strip() if stamp.is_file() else ''
    if state in ('off', kit.VERSION):
        return
    try:
        kit.apply(native if tool == 'claude' else None, native if tool == 'codex' else None)
    except (ValueError, OSError) as exc:
        print(f'jail: git workflow defaults skipped ({exc})', file=sys.stderr)
        return
    stamp.write_text(kit.VERSION + '\n')


def jail_module(name):
    """One of Jail's own modules beside this file (this runs with -I, so they aren't on sys.path)."""
    import importlib

    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    return importlib.import_module(name)


def apply_privacy(target, privacy):
    """The profile's privacy from the host's config.toml, applied with the same rules the host uses for the
    shared container (profiles.reconcile_privacy): Jail never removes a flag you set yourself. Unset (empty)
    leaves it to the profile's own JAIL_STRICT_PRIVACY marker, as on the host."""
    if privacy is None:
        return  # not started by a Jail that passes privacy in
    data = json.loads(target.read_text() or '{}')
    if not isinstance(data, dict) or not isinstance(data.get('env', {}), dict):
        raise SystemExit('Claude settings must be a JSON object with an object env')
    strict = {'strict': True, 'standard': False}.get(privacy)
    jail_module('profiles').reconcile_privacy(data.setdefault('env', {}), False, strict)
    target.write_text(json.dumps(data, indent=2) + '\n')


def apply_quiet_defaults(target):
    """Error reports, auto-updates and /bug off, as the host sets them in a profile's own home
    (profiles.configure_claude); a value you set yourself, whatever it is, is kept."""
    data = json.loads(target.read_text() or '{}')
    if not isinstance(data, dict) or not isinstance(data.get('env', {}), dict):
        raise SystemExit('Claude settings must be a JSON object with an object env')
    env = data.setdefault('env', {})
    missing = [key for key in jail_module('profiles').QUIET_TRAFFIC if key not in env]
    if missing:
        env.update(dict.fromkeys(missing, '1'))
        target.write_text(json.dumps(data, indent=2) + '\n')


def apply_pin(target, workspace):
    """The profile's ChatGPT workspace pin, as the shared container applies it (codex_session.pin_workspace)."""
    if workspace:
        jail_module('codex_session').pin_workspace(target, workspace)


def apply_codex_defaults(target):
    jail_module('codex_session').apply_codex_defaults(target)


DEFAULTS = {
    '.claude/settings.json': '{}\n',
    '.codex/config.toml': (
        'cli_auth_credentials_store = "file"\n'
        'sandbox_mode = "workspace-write"\n'
        'approval_policy = "on-request"\n'
        'approvals_reviewer = "auto_review"\n'
        'project_doc_max_bytes = 65536\n'
    ),
}


def init_profile(home, mounted):
    """Create each tool's settings if missing (from a --settings-dir seed when given), then apply Jail's
    defaults (the status line, quiet traffic) and the profile's privacy and ChatGPT pin passed in by the host."""
    for rel, default in DEFAULTS.items():
        target = home / rel
        if target.is_symlink():
            raise SystemExit('Settings must not be a symlink')
        if not target.exists():
            template = mounted / target.name
            target.write_text(template.read_text() if template.is_file() else default)
            target.chmod(0o600)
    claude, codex = home / '.claude/settings.json', home / '.codex/config.toml'
    default_statusline(claude)
    apply_quiet_defaults(claude)
    apply_privacy(claude, os.environ.get('JAIL_PRIVACY'))
    apply_codex_defaults(codex)
    apply_pin(codex, os.environ.get('JAIL_CHATGPT_WORKSPACE'))
    default_git_workflow(home / '.claude', 'claude')
    default_git_workflow(home / '.codex', 'codex')


# Provider env/CA are explicit host-selected files (a profile's provider_env and ca_file in config.toml, or
# --provider-env and --ca-file), mounted read-only; never inherited host credentials.
PROVIDER_ENV = Path('/run/provider-env.json')
OPERATOR_CA = Path('/run/operator-ca.pem')
SYSTEM_CA = Path('/etc/ssl/certs/ca-certificates.crt')
# Trust bundles go in the profile home, which Codex's sandbox can't write: it can write /tmp, so a bundle there
# could be redirected through a planted symlink or replaced by a sandboxed command before a session reads it.
TRUST_DIR = Path.home() / '.cache/jail'
PROVIDER_KEYS = frozenset(
    {
        'ANTHROPIC_API_KEY',
        'ANTHROPIC_AUTH_TOKEN',
        'ANTHROPIC_BASE_URL',
        'OPENAI_API_KEY',
        'OPENAI_BASE_URL',
        'AWS_REGION',
        'AWS_DEFAULT_REGION',
        'AWS_BEARER_TOKEN_BEDROCK',
        'CLAUDE_CODE_USE_BEDROCK',
        'GH_TOKEN',
        'XAI_API_KEY',
        'GEMINI_API_KEY',
        'CURSOR_API_KEY',
    }
)


def provider_variables(text):
    """A provider env file's variables: a JSON object of allowed names to strings, which can't hold a NUL (no
    environment can). The host checks a profile's file with this too, before the shared container starts
    (jail_env.provider_files)."""
    data = json.loads(text)
    if not isinstance(data, dict) or any(
        k not in PROVIDER_KEYS or not isinstance(v, str) or '\0' in v for k, v in data.items()
    ):
        raise ValueError('Unsupported provider env key or value')
    if left := [k for k, v in data.items() if placeholder(v)]:
        raise ValueError(f'{", ".join(left)} still has a placeholder; put the real value there')
    return data


def placeholder(value):
    """<your key>, as jail profile new --provider prints it."""
    return isinstance(value, str) and value.isprintable() and re.fullmatch('<[^<>]+>', value) is not None


def provider_env():
    """What the mounted provider env and operator CA give a session: the provider variables, and a trust bundle
    of the system CAs plus the operator CA, so TLS verification stays on. Every way into a Jail container
    applies it: each session.py entry, and each session in the shared container (codex_session.enter)."""
    env = {}
    if PROVIDER_ENV.is_file():
        try:
            env.update(provider_variables(PROVIDER_ENV.read_bytes()))
        except ValueError as exc:
            raise SystemExit(f'{PROVIDER_ENV}: {exc}') from None
    if OPERATOR_CA.is_file():
        import hashlib
        import tempfile

        bundle = SYSTEM_CA.read_bytes() + b'\n' + OPERATOR_CA.read_bytes()
        # Named by its contents: containers sharing the profile home with another CA (a --temp --ca-file, or
        # a CA being rotated) each keep their own.
        trust = TRUST_DIR / f'operator-trust-{hashlib.sha256(bundle).hexdigest()[:16]}.pem'
        if trust.is_symlink() or not trust.is_file() or trust.read_bytes() != bundle:
            # Written whole to a new file of its own (created exclusively, never through an existing name), then
            # renamed into place, so another session starting now never reads half a bundle.
            TRUST_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd, part = tempfile.mkstemp(prefix='.' + trust.name + '.', dir=TRUST_DIR)
            try:
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(bundle)
                os.replace(part, trust)
            except BaseException:
                Path(part).unlink(missing_ok=True)
                raise
        env.update(NODE_EXTRA_CA_CERTS=str(OPERATOR_CA), SSL_CERT_FILE=str(trust), REQUESTS_CA_BUNDLE=str(trust))
    return env


PREFLIGHT_OK = Path('/tmp/.jail-codex-preflight-ok')


def preflight(venv, cache=True):
    """Run the real Codex sandbox (bubblewrap) on a probe that must be able to write the workspace but not
    the home, and must not open a socket; refuse to start otherwise. No sandbox bypass is ever enabled.
    Every way into a Jail container runs this: the shared container's start (codex_session.py) and each
    session.py entry (once per container, cached in its tmpfs)."""
    if cache and PREFLIGHT_OK.is_file() and not PREFLIGHT_OK.is_symlink():
        return
    import subprocess
    import uuid

    marker = '.agent-preflight-' + uuid.uuid4().hex
    # Both launchers set --workdir to the writable project mount (host path or /workspace fallback).
    workdir = os.getcwd()
    probe = """import pathlib,socket,errno
p=pathlib.Path('MARKER');p.write_text('synthetic');p.unlink()
try:
 p=pathlib.Path('/home/agent/.outside-MARKER');p.write_text('bad');p.unlink();raise SystemExit('outside write allowed')
except OSError as exc:
 if exc.errno not in (errno.EROFS,errno.EACCES,errno.EPERM):raise
try:
 socket.socket();raise SystemExit('sandbox networking allowed')
except PermissionError:pass
""".replace('MARKER', marker)
    result = subprocess.run(
        [
            *PINNED['codex'],
            'sandbox',
            '-c',
            'sandbox_mode="workspace-write"',
            # Test the sandbox's own enforcement, whatever the profile sets: network_access=true in config.toml
            # is a user choice bounded by the relay, and must not make this check fail or pass.
            '-c',
            'sandbox_workspace_write.network_access=false',
            '--',
            # Run isolated because a plain -c in the project would import a pathlib.py the project
            # holds before its own, which could end the probe with success before anything is tested.
            str(venv / 'bin/python'),
            '-I',
            '-c',
            probe,
        ],
        cwd=workdir,
        env={**os.environ, 'PATH': IMAGE_PATH},  # nothing the check starts comes from the profile home
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode:
        print('Codex inner sandbox preflight failed. No sandbox or approval bypass was enabled.', file=sys.stderr)
        print((result.stderr or '')[-1800:], file=sys.stderr)
        raise SystemExit(2)
    if cache:
        PREFLIGHT_OK.write_text('ok\n')


def program(tool):
    return (HARNESSES[tool].command or (tool,))[0]


def missing(tool):
    return (
        f'jail: {program(tool)} ({TITLES[tool]}) is not in this image. Jail does not include it; '
        'run an image that adds it, as the Desktop apps guide describes.'
    )


def banner(tool):
    """One clear notice that this session runs inside Jail, before the tool takes over the terminal."""
    project = os.environ.get('JAIL_PROJECT', '/workspace')
    profile = os.environ.get('JAIL_PROFILE', 'default')
    network = 'no network' if os.environ.get('JAIL_NETWORK') == 'none' else 'network on'
    print(
        f'\U0001f512 jail: {TITLES[tool]} is running in a Jail container.\n   Only {project} is shared with it (read-write); {network}.\n   Sign-in and settings are kept in Jail profile "{profile}" for every project.',
        file=sys.stderr,
        flush=True,
    )


def main():
    if os.geteuid() == 0:
        raise SystemExit('Run as the ordinary container user')
    home = Path.home()
    venv = prepare_python(home)
    os.environ['VIRTUAL_ENV'] = str(venv)
    os.environ['PATH'] = with_plugins(
        f'{home}/.local/bin:{home}/.npm-global/bin:{venv}/bin:/opt/venv/bin:/usr/local/bin:/usr/bin:/bin'
    )
    os.environ['CLAUDE_CONFIG_DIR'] = str(home / '.claude')
    os.environ['CODEX_HOME'] = str(home / '.codex')
    os.environ['NPM_CONFIG_PREFIX'] = str(home / '.npm-global')
    for name in ('.local/bin', '.npm-global', '.claude', '.codex'):
        p = home / name
        if p.is_symlink():
            raise SystemExit('Profile directory must not be a symlink')
        p.mkdir(parents=True, exist_ok=True, mode=0o700)
    mounted = Path('/run/selected-profile')
    tool = sys.argv[1]
    args = sys.argv[2:]
    if tool not in TOOLS:
        raise SystemExit('Select ' + ', '.join(TOOLS))
    # Both tools' profiles, whatever was asked for: Codex and Claude Code can each be started from a shell,
    # an exec or the other tool, and every way in must get the profile's privacy, pin and defaults.
    init_profile(home, mounted)
    os.environ.update(provider_env())
    # The Codex sandbox check, before anything can run Codex (once per container: the result is kept in
    # its tmpfs), so every way in has the same enforcement as the shared container's startup. It runs the
    # image's Codex and Python, never the home's.
    preflight(IMAGE_VENV)
    if tool != 'exec':
        banner(tool)
    if tool == 'shell':
        command = ['/bin/bash', '-l', *args]
    elif tool == 'exec':
        if not args:
            raise SystemExit('exec needs a command')
        command = args  # what you asked for, found on PATH as you'd expect
    elif HARNESSES[tool].bundled:
        command = [*PINNED[tool], *args]
    else:
        # The image's PATH, as in the shared container: a script such as Copilot CLI's finds its Node through it.
        os.environ['PATH'] = with_plugins(IMAGE_PATH)
        always = HARNESSES[tool].command[1:]
        found = shutil.which(program(tool), path=IMAGE_PATH)
        if not found:
            print(missing(tool), file=sys.stderr)
            raise SystemExit(127)
        os.environ.update(HARNESSES[tool].env)
        command = [found, *always, *args]
    os.execvp(command[0], command)


if __name__ == '__main__':
    main()

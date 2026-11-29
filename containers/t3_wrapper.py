#!/opt/venv/bin/python -I
"""Container wrapper for the T3 Code CLI: keeps SSH port selection on 3773 (the T3 port codex-sshd.conf allows),
locks `t3 serve` onto container loopback 127.0.0.1:3773, and routes outbound HTTP through Jail's proxy with
telemetry off by default."""

import os
import sys

REAL_T3 = '/opt/t3/t3'
T3_PORT = '3773'
LOOPBACK_HOSTS = ('127.0.0.1', 'localhost')
SERVE_DEFAULTS = {
    'NODE_USE_ENV_PROXY': '1',
    'DO_NOT_TRACK': '1',
    'T3CODE_TELEMETRY_ENABLED': 'false',
    'OTEL_SDK_DISABLED': 'true',
    'CLAUDE_CONFIG_DIR': '/home/agent/.claude',
}


def prepare_serve(rest):
    cleaned = []
    i = 0
    while i < len(rest):
        arg = rest[i]
        if arg == '--':
            cleaned.extend(rest[i:])
            break
        if arg in ('--host', '--port'):
            if i + 1 >= len(rest):
                raise SystemExit(f't3 serve: missing value for {arg}')
            val = rest[i + 1]
            i += 2
        elif arg.startswith('--host=') or arg.startswith('--port='):
            arg, _, val = arg.partition('=')
            i += 1
        else:
            cleaned.append(arg)
            i += 1
            continue
        if arg == '--host' and val not in LOOPBACK_HOSTS:
            raise SystemExit('t3 serve inside Jail must bind 127.0.0.1')
        if arg == '--port' and val != T3_PORT:
            raise SystemExit(f't3 serve inside Jail must use port {T3_PORT}')
    os.environ['T3CODE_HOST'] = '127.0.0.1'
    os.environ['T3CODE_PORT'] = T3_PORT
    for key, value in SERVE_DEFAULTS.items():
        os.environ.setdefault(key, value)
    return ['serve', '--host', '127.0.0.1', '--port', T3_PORT, *cleaned]


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:2] == ['__ssh-helper', 'pick-port']:
        # pick-port (apps/server/src/cli/sshHelper.ts) only reads port-file as a preferred start port and writes
        # the chosen port to stdout, where tunnel.ts captures it and writes ssh-launch/<key>/port itself.
        os.execv(REAL_T3, [REAL_T3, '__ssh-helper', 'pick-port', '/dev/null', T3_PORT, '1'])
    else:
        if args[:1] == ['serve']:
            args = prepare_serve(args[1:])
        os.execv(REAL_T3, [REAL_T3, *args])


if __name__ == '__main__':
    main()

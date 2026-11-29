#!/opt/venv/bin/python -I
"""Agent-side client for the optional GitHub token broker: a git credential helper and a gh launcher.

Broker mode is on only when the project container was started with the broker (an /etc/hosts entry for
jail-github-broker). Otherwise both do nothing and the ordinary gh login is used, unchanged. Tokens are
handed to git on stdout or to one gh process through its environment; they are never written to disk.

  github_client.py get        git credential helper (stdin: protocol=, host=, ...)
  github_client.py gh ARGS    run /usr/bin/gh with a broker token for this one process
  github_client.py assignee   print the login to assign pull requests to (installation tokens can't use @me)
"""

import json
import os
import sys
import urllib.request

HOST = 'jail-github-broker'
PORT = 8099
REAL_GH = '/usr/bin/gh'
# git's way to the broker, which the image also sets system-wide (Containerfile).
HELPER = '!/opt/venv/bin/python -I /opt/agent-environment/github_client.py'
HELPER_KEY = 'credential.https://github.com.helper'


def git_env(environ, hosts='/etc/hosts', helper=HELPER):
    """With the broker, settings every session gets so git asks the broker for github.com, whatever the
    profile's ~/.gitconfig says. github-login's `gh auth setup-git` writes an empty helper there, which clears
    the image's system one, and then its own, which needs the saved sign-in broker mode hides. These are
    command-scope settings (GIT_CONFIG_COUNT), which git reads after every config file: they reset the list
    and put the broker's helper last. Without the broker: nothing."""
    if not broker(hosts):
        return {}
    try:
        n = int(environ.get('GIT_CONFIG_COUNT') or 0)
    except ValueError:
        n = 0
    return {
        'GIT_CONFIG_COUNT': str(n + 2),
        f'GIT_CONFIG_KEY_{n}': HELPER_KEY,
        f'GIT_CONFIG_VALUE_{n}': '',
        f'GIT_CONFIG_KEY_{n + 1}': HELPER_KEY,
        f'GIT_CONFIG_VALUE_{n + 1}': helper,
    }


def broker(hosts='/etc/hosts'):
    """The broker's address, read from /etc/hosts only, so a project without it never waits on DNS."""
    try:
        with open(hosts) as stream:
            for line in stream:
                words = line.split('#', 1)[0].split()
                if len(words) > 1 and HOST in words[1:]:
                    return words[0]
    except OSError:
        pass
    return None


def token(address, opener=None):
    opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))  # direct, not via the relay
    host = f'[{address}]' if ':' in address else address
    with opener.open(f'http://{host}:{PORT}/token', timeout=15) as response:
        data = json.loads(response.read())
    if not isinstance(data.get('token'), str) or not data['token']:
        raise RuntimeError(data.get('error', 'no token'))
    return data['token']


def credential(stdin, stdout, address):
    fields = dict(line.split('=', 1) for line in stdin.read().splitlines() if '=' in line)
    if address is None or fields.get('protocol') != 'https' or fields.get('host') != 'github.com':
        return 0  # not ours: let the next helper (gh's) answer
    stdout.write(f'username=x-access-token\npassword={token(address)}\n')
    return 0


def main(argv, hosts='/etc/hosts'):
    address = broker(hosts)
    if argv == ['active']:
        return int(address is None)
    if argv[:1] == ['gh']:
        env = dict(os.environ)
        if address:
            try:
                env['GH_TOKEN'] = token(address)
            except Exception as exc:
                sys.stderr.write(
                    f'jail: the GitHub token broker is unavailable ({type(exc).__name__}); '
                    'ask the host to check it with: jail github status\n'
                )
                return 1
        os.execve(REAL_GH, [REAL_GH, *argv[1:]], env)
    if argv[:1] == ['assignee']:
        if not address:
            return 1
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f'http://{address}:{PORT}/info', timeout=15) as response:
            login = json.loads(response.read()).get('assignee')
        if login:
            print(login)
        return 0 if login else 1
    if argv[:1] == ['get']:
        return credential(sys.stdin, sys.stdout, address)
    return 0  # store/erase: broker tokens are never stored


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

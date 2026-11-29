#!/usr/bin/env python3
"""Render native session telemetry and optional explicitly configured budget metadata."""
import hashlib
import json
import os
from pathlib import Path
import ssl
import re
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent
try:
    CATALOG = json.loads((ROOT / 'model-catalog.json').read_text())
except (OSError, ValueError):
    CATALOG = {'models': []}
ENDPOINT = os.environ.get('CLAUDE_STATUS_BUDGET_URL', '').rstrip('/')
CONFIG = Path(os.environ.get('CLAUDE_CONFIG_DIR', str(Path.home() / '.claude')))
CACHE_ROOT = CONFIG / 'statusline-cache'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def budget():
    # No metadata request unless an endpoint and LITELLM_TOKEN are explicitly supplied; never fall back to a
    # provider credential, which would send it to the budget endpoint.
    token = os.environ.get('LITELLM_TOKEN')
    if not ENDPOINT:
        return {'error': 'optional budget lookup disabled'}
    parsed = urllib.parse.urlsplit(ENDPOINT)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        return {'error': 'budget endpoint requires HTTPS without embedded credentials'}
    if not token:
        return {'error': 'budget token not configured'}
    cache_key = hashlib.sha256((ENDPOINT + '\0' + token).encode()).hexdigest()
    CACHE = CACHE_ROOT / (cache_key + '.json')
    try:
        cached = json.loads(CACHE.read_text())
        ttl = 15 if 'error' in cached else 60
        if 0 <= time.time() - cached.get('fetched_at', CACHE.stat().st_mtime) < ttl:
            return cached
    except (OSError, ValueError, TypeError):
        pass
    token = os.environ.get('LITELLM_TOKEN')
    result = {'error': 'LITELLM_TOKEN not set'}
    if token:
        try:
            cert = os.environ.get('SSL_CERT_FILE') or os.environ.get('NODE_EXTRA_CA_CERTS')
            context = ssl.create_default_context(cafile=cert)
            opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))

            def get(path):
                req = urllib.request.Request(ENDPOINT + path, headers={'x-litellm-api-key': token})
                with opener.open(req, timeout=3) as response:
                    return json.load(response)

            uid = get('/key/info')['info']['user_id']
            if not uid:
                raise ValueError('missing user')
            data = get('/user/info?' + urllib.parse.urlencode({'user_id': uid}))['user_info']
            maximum, spend = float(data['max_budget'] or 0), float(data['spend'])
            result = {'max_budget': maximum, 'spend': spend,
                      'budget_pct': 100 * spend / maximum if maximum else 0}
        except (OSError, ValueError, KeyError, TypeError, urllib.error.URLError):
            result = {'error': 'Budget server unreachable; check CA certificate, authentication or VPN'}
    result['fetched_at'] = time.time()
    try:
        CACHE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with os.fdopen(os.open(CACHE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), 'w') as out:
            json.dump(result, out)
    except OSError:
        pass
    return result


def section(data, key):
    value = data.get(key) if isinstance(data, dict) else None
    return value if isinstance(value, dict) else {}


def number(value):
    return value if type(value) in (int, float) and value > 0 else None


def context_display(data):
    model_id = str(section(data, 'model').get('id', '')).lower().replace('[1m]', '')
    row = next((r for r in CATALOG['models']
                if model_id and model_id in (str(r.get('id') or '').lower(), r.get('canonical', '').lower())), None)
    if not row:
        supplied = number(section(data, 'context_window').get('context_window_size'))
        if not supplied:
            return 'CONTEXT: usage unavailable (model limit unavailable)'
        row = {'inputLimit': supplied}
    limit = number(row.get('inputLimit'))
    if not limit:
        return 'CONTEXT: usage unavailable (model limit unavailable)'
    limit = int(limit)
    usage = section(data, 'context_window').get('current_usage')
    compact = row.get('autoCompactWindow')
    # Read the user's actual per-model compaction choice when available.
    try:
        settings = json.loads((CONFIG / 'settings.json').read_text())
        prefs = settings.get('modelSettings', {}).get(row.get('canonical') or row.get('id') or model_id, {})
        compact = prefs.get('autoCompactWindow', compact)
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    suffix = f'; compacts at {compact // 1000}k' if isinstance(compact, int) else ''
    if not isinstance(usage, dict):
        return f'CONTEXT: usage unavailable (limit {limit // 1000}k{suffix})'
    values = [usage.get(key, 0) for key in
              ('input_tokens', 'cache_read_input_tokens', 'cache_creation_input_tokens')]
    if 'input_tokens' not in usage or any(type(v) not in (int, float) or v < 0 for v in values):
        return f'CONTEXT: usage unavailable (limit {limit // 1000}k{suffix})'
    used = int(sum(values))
    pct = f'{used * 100 / limit:.1f}'.rstrip('0').rstrip('.')
    used_label = (f'{used / 1000:.1f}'.rstrip('0').rstrip('.') + 'k') if used >= 1000 else str(used)
    return f'CONTEXT: {pct}% ({used_label}/{limit // 1000}k tokens{suffix})'


RESET = '\033[0m'
# Match the personal renderer's high-contrast, semantic palette.
SLATE_300 = '\033[38;2;203;213;225m'
SLATE_400 = '\033[38;2;148;163;184m'
SLATE_500 = '\033[38;2;100;116;139m'
SLATE_600 = '\033[38;2;71;85;105m'
EMERALD = '\033[38;2;74;222;128m'
AMBER = '\033[38;2;251;191;36m'
ROSE = '\033[38;2;251;113;133m'
CTX_PRIMARY = '\033[38;2;129;140;248m'
CTX_SECONDARY = '\033[38;2;165;180;252m'
CTX_ACCENT = '\033[38;2;139;92;246m'
SKY = '\033[38;2;56;189;248m'
SKY_VALUE = '\033[38;2;186;230;253m'
EMPTY = '\033[38;2;75;82;95m'


def color(pct):
    return EMERALD if pct <= 33 else AMBER if pct <= 66 else ROSE


def bar(pct, width):
    filled = round(min(100, max(0, pct)) * width / 100)
    return color(pct) + '⛁' * filled + EMPTY + '⛁' * (width - filled) + RESET


def model_label(data):
    model_id = str(section(data, 'model').get('id', '')).lower().replace('[1m]', '')
    row = next((r for r in CATALOG['models']
                if model_id and model_id in (str(r.get('id') or '').lower(), r.get('canonical', '').lower())), None)
    return row.get('label', model_id or 'unknown model') if row else (section(data, 'model').get('display_name') or model_id or 'unknown model')


def model_effort(data):
    active = os.environ.get('CLAUDE_EFFORT', '').strip().lower()
    if active in {'low', 'medium', 'high', 'xhigh', 'max', 'auto'}:
        return active
    model_id = str(section(data, 'model').get('id', '')).lower().replace('[1m]', '')
    row = next((r for r in CATALOG['models']
                if model_id and model_id in (str(r.get('id') or '').lower(), r.get('canonical', '').lower())), None)
    try:
        settings = json.loads((CONFIG / 'settings.json').read_text())
        keys = (model_id, row.get('canonical', '') if row else '')
        # A per-model setting wins; the top-level effortLevel applies to every other model.
        for effort in (*(settings.get('modelSettings', {}).get(key, {}).get('effortLevel') for key in keys),
                       settings.get('effortLevel')):
            if effort in {'low', 'medium', 'high', 'xhigh', 'max', 'auto'}:
                return effort
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return 'auto'


def banner(message):
    width = 66
    body = f'  {message}'
    return '\n'.join((
        EMERALD + '+' + '-' * width + '+' + RESET,
        EMERALD + '|' + body.ljust(width) + '|' + RESET,
        EMERALD + '+' + '-' * width + '+' + RESET,
    ))


def render(data, result, width):
    compact = width < 112
    bar_width = 8 if compact else 16
    jailed = os.environ.get('JAIL') == '1'
    project = ''.join(char for char in os.environ.get('JAIL_PROJECT', '') if char.isprintable())
    if jailed:
        # Inside a Jail container: name the host project that is mounted, on every refresh.
        header = EMERALD + '\033[1m🔒 JAIL:' + RESET + ' ' + SKY_VALUE + (project or 'project mounted') + RESET
    elif ENDPOINT and 'error' not in result:
        header = banner('✓ BUDGET METADATA AVAILABLE')
    else:
        header = SLATE_400 + '• CLAUDE CODE SESSION' + RESET
    if 'error' in result:
        budget_line = '⏱ ' + AMBER + 'BUDGET:' + RESET + ' ' + SLATE_400 + result['error'] + RESET
    else:
        try:
            pct = float(result['budget_pct'])
            maximum = float(result['max_budget'])
            bound = f'${maximum:.0f}' if maximum else 'Unlimited'
            budget_line = (f"⏱ {AMBER}BUDGET:{RESET} {bar(pct, bar_width)} "
                           f"{color(pct)}{int(pct)}%{RESET} "
                           f"{SLATE_500}(${float(result['spend']):.2f}/{bound}){RESET}")
        except (ValueError, KeyError, TypeError):
            budget_line = f'⏱ {AMBER}BUDGET:{RESET} {SLATE_400}awaiting budget{RESET}'
    context = context_display(data).removeprefix('CONTEXT: ')
    match = re.match(r'(\d+(?:\.\d+)?)% \((.*)\)', context)
    if match:
        pct = float(match[1])
        details = match[2].replace('; compacts at ', ' · compact at ')
        context_line = (f'◉ {CTX_PRIMARY}CONTEXT:{RESET} {bar(pct, bar_width)} '
                        f'{color(pct)}{match[1]}%{RESET} {SLATE_500}({details}){RESET}')
    else:
        # Do not draw a zero-percent bar before usage arrives.
        context = context.replace('usage unavailable', 'awaiting usage')
        context = context.replace('model limit unavailable', 'model limit unknown')
        context = context.replace('; compacts at ', ' · compact at ')
        context_line = f'◉ {CTX_PRIMARY}CONTEXT:{RESET} {SLATE_400}{context}{RESET}'
    directory = section(data, 'workspace').get('current_dir') or data.get('cwd') or os.getcwd()
    directory = ''.join(char for char in str(directory) if char.isprintable())
    directory_line = f'◇ {SKY}PWD:{RESET} {SKY_VALUE}{directory}{RESET}'
    model_line = (f'◌ {CTX_ACCENT}MODEL:{RESET} {SLATE_300}{model_label(data)}{RESET} '
                  f'{SLATE_600}│{RESET} {CTX_ACCENT}EFFORT:{RESET} {SLATE_300}{model_effort(data)}{RESET}')
    name = ''.join(char for char in str(data.get('session_name') or '') if char.isprintable()).strip()
    name = name or 'Unnamed — use /rename'
    session_id = ''.join(char for char in str(data.get('session_id') or '') if char.isalnum())[:8]
    identity = f' [{session_id}]' if session_id else ''
    conversation_line = f'◆ {SKY}\033[1mCONVERSATION: {name}{RESET}{SLATE_400}{identity}{RESET}'
    # The Jail line already names the project; show PWD only after moving elsewhere.
    tail = () if jailed and directory == project else (directory_line,)
    if compact:
        return '\n'.join((header, context_line, model_line, budget_line, conversation_line, *tail))
    return '\n'.join((header, f'{context_line} {SLATE_600}│{RESET} {model_line}', budget_line, conversation_line, *tail))


def main():
    try:
        data = json.load(sys.stdin)
        if not isinstance(data, dict):
            data = {}
    except (ValueError, OSError):
        data = {}
    width = shutil.get_terminal_size(fallback=(120, 24)).columns
    try:
        print(render(data, budget(), width))
    except Exception:
        # Optional decoration: never break the session over unexpected telemetry.
        print(SLATE_400 + '• CLAUDE CODE SESSION (status line could not read this update)' + RESET)


if __name__ == '__main__':
    main()

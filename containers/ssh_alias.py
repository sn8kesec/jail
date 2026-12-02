"""Readable SSH aliases for the desktop apps, such as jail-my-project.

An alias is only a name. Containers, state folders and SSH host keys keep their jail-env-<id> identity, and
nothing here decides which container or profile a connection reaches. Every function that reads the records
in order to change them runs under profiles.host_config_lock().

The records and the generated SSH file share one folder inside the state root. The Include that Jail already
keeps in ~/.ssh/config (<state>/*/ssh_config) matches that file, so an earlier Jail version, which rewrites
only <state>/<id>/ssh_config, leaves the aliases working after a rollback."""

from __future__ import annotations

import fnmatch
import glob
import json
import re
import shlex
import subprocess
import unicodedata
from pathlib import Path

from paths import same_folder, state_path_symlink
from profiles import write_managed

FOLDER = 'app-aliases'
SYSTEM_CONFIG = Path('/etc/ssh/ssh_config')
SLUG_LENGTH = 32
ALIAS = re.compile(r'jail-[a-z0-9](?:[a-z0-9-]{0,56}[a-z0-9])?')
# Names that look like a container's: never an alias, so each jail-env-<id> has one meaning.
RESERVED = re.compile(r'jail-env-[0-9a-f]{16}.*')
TAG = re.compile(r'[0-9a-f]{16}')
# What ssh -G must report for a name exactly as Jail's own entry says it.
SETTINGS = (
    'hostname',
    'port',
    'user',
    'proxycommand',
    'setenv',
    'identitiesonly',
    'forwardagent',
    'stricthostkeychecking',
    'hostkeyalias',
    'userknownhostsfile',
)


def check(alias):
    if not ALIAS.fullmatch(alias) or RESERVED.fullmatch(alias):
        raise ValueError(
            f'{alias!r} is not an alias Jail can use: use jail- and then lowercase letters, digits '
            'and hyphens, at most 63 characters, and no jail-env-<id>'
        )
    return alias


def slug(name):
    text = unicodedata.normalize('NFKD', name).encode('ascii', 'ignore').decode()
    return re.sub(r'[^a-z0-9]+', '-', text.lower()).strip('-')[:SLUG_LENGTH].rstrip('-')


def candidates(project, tag):
    """The aliases a project may get, best first. The project's own ID makes each suffix stable."""
    name = slug(Path(project).name)
    first = [f'jail-{name}'] if name and not RESERVED.fullmatch(f'jail-{name}') else []
    return first + [f'{first[0] if first else "jail"}-{tag[:n]}' for n in (6, 16)]


# ---- The operator's own SSH rules ---------------------------------------------------------------------


def words(value):
    found = []
    for word in re.findall(r'(?:[^\s"\']|"[^"]*"|\'[^\']*\')+|\S', value):
        if word.startswith('#'):
            break
        found.append(re.sub('["\']', '', word))
    return found


def read_rules(path, state, base=None, chain=()):
    """An SSH config file as [(place, keyword, words, included rules)], following every Include except Jail's
    own, which appears with the keyword 'jail'. A line whose effect can't be known from the text has the keyword
    'unknown'. A file OpenSSH could not read either is empty."""
    base = base or path.parent
    try:
        if path in chain or len(chain) > 16 or not path.is_file():
            return []
        lines = path.read_text(errors='replace').split('\n')
    except OSError:
        return []
    rules = []
    for number, line in enumerate(lines, 1):
        place = f'{path}:{number}'
        if re.match(r'\s*["\'=]', line):
            rules.append((place, 'unknown', [line], []))
        match = re.match(r'\s*([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.*)', line)
        if not match:
            continue
        keyword, values = match[1].lower(), words(match[2])
        if keyword != 'include':
            rules.append((place, keyword, values, []))
            continue
        for word in values:
            pattern = Path(word).expanduser() if word.startswith('~') else base / word
            if pattern.parts[-2:] == ('*', 'ssh_config') and same_folder(pattern.parents[1], state):
                inside = [read_rules(Path(n), state, base, (*chain, path)) for n in sorted(glob.glob(str(pattern)))]
                rules.append((place, 'jail', [], [rule for found in inside for rule in found]))
                continue
            if re.search(r'[$%\\]', word):  # OpenSSH expands these
                rules.append((place, 'unknown', [word], []))
            for name in sorted(glob.glob(str(pattern))):
                found = Path(name)
                if not found.resolve().is_relative_to(Path(state).resolve()):
                    rules.append((place, 'include', [word], read_rules(found, state, base, (*chain, path))))
    return rules


def user_rules(state):
    return read_rules(Path.home() / '.ssh/config', state)


def matches(patterns, host):
    """OpenSSH's rule for a pattern list: one pattern matches, and no negated pattern does."""
    found = False
    for pattern in patterns:
        wanted = pattern.removeprefix('!').replace('[', '[[]')  # only * and ? are special to OpenSSH
        if fnmatch.fnmatchcase(host, wanted.lower()):
            if pattern.startswith('!'):
                return False
            found = True
    return found


def criteria(values):
    """A Match line as [(negated, name, argument)]."""
    found, rest = [], list(values)
    while rest:
        name, equals, argument = rest.pop(0).partition('=')
        name = name.lower()
        if not equals and name.removeprefix('!') not in ('all', 'canonical', 'final') and rest:
            argument = rest.pop(0)
        found.append((name.startswith('!'), name.removeprefix('!'), argument))
    return found


def applies(values, host, rewritten):
    """Whether a Match line applies to host; None when the text alone can't say: an exec, user, tagged, canonical or
    final criterion, or a host criterion where a HostName may have replaced the name."""
    if any(v.startswith('=') or v.endswith('=') for v in values):
        return None
    result = True
    for negated, name, argument in criteria(values):
        if name == 'all':
            value = True
        elif name == 'originalhost' or (name == 'host' and (not rewritten or argument == '*')):
            value = matches(argument.split(','), host)
        else:
            result = None
            continue
        if value == negated:
            return False
    return result


def rewrites(rules, host, active=True):
    """Whether a HostName or canonicalization may replace host before a Match host compares it."""
    current = active
    for _, keyword, values, included in rules:
        if keyword == 'host':
            current = active and matches(values, host)
        elif keyword == 'match':
            current = active and applies(values, host, True) is not False
        elif keyword == 'hostname' and current and values not in ([], ['%h']):
            return True
        elif keyword == 'canonicalizehostname' and values and values[0].lower() != 'no':
            return True
        elif keyword == 'include' and rewrites(included, host, current):
            return True
    return False


def match_names(values):
    """Whether a Match line singles out hosts by name, beyond a catch-all *."""
    return any(
        name in ('host', 'originalhost') and (negated or argument != '*')
        for negated, name, argument in criteria(values)
    )


def owner(rules, host, rewritten):
    """Where the operator's own configuration names host, or may name it, or None. A catch-all * names nothing."""
    for place, keyword, values, included in rules:
        if keyword == 'unknown':
            return place
        if keyword == 'match':
            result = applies(values, host, rewritten)
            if result is None or (result and match_names(values)):
                return place
        if keyword == 'host' and matches([p for p in values if p != '*'], host):
            return place
        if keyword == 'include' and (found := owner(included, host, rewritten)):
            return found
    return None


def system_rules(state):
    return read_rules(SYSTEM_CONFIG, state)


def owned_by(state):
    """A lookup of where the operator's configuration names a host, read once."""
    rules = [('', 'include', [], user_rules(state)), ('', 'include', [], system_rules(state))]
    return lambda host: owner(rules, host, rewrites(rules, host))


def flatten(rules):
    for rule in rules:
        yield rule
        yield from flatten(rule[3])


def resolve(config, host):
    """OpenSSH's settings for host under one configuration file, as {setting: [values]}, or None when it can't say."""
    try:
        result = subprocess.run(
            ['/usr/bin/ssh', '-G', '-F', str(config), host],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode:
        return None
    found = {}
    for line in result.stdout.splitlines():
        key, _, value = line.partition(' ')
        found.setdefault(key, []).append(value)
    return found


def reach(state, host, entry):
    """(usable, why not) for a name Jail published in the file entry. OpenSSH decides: its settings for the name
    must be the ones in entry. usable is None when Jail can't tell, since ssh -G would run your Match exec commands."""
    config = Path.home() / '.ssh/config'
    rules = user_rules(state)
    flat = list(flatten(rules))
    if not any(keyword == 'jail' for _, keyword, _, _ in flat):
        return False, "~/.ssh/config has no active Include of Jail's entries; run jail apps on in that project"
    for place, keyword, values, _ in flat:
        if keyword == 'unknown' or (keyword == 'match' and 'exec' in ' '.join(values).lower()):
            return None, f'{place}: Jail cannot tell whether SSH reaches {host} without running what this line may run'
    wanted, found = resolve(entry, host), resolve(config, host)
    if not wanted or not found:
        return None, f'Jail cannot tell whether SSH reaches {host}: ssh -G {host} failed'
    wrong = [key for key in SETTINGS if wanted.get(key) != found.get(key)]
    # SSH collects identity files from every rule; Jail's must be among them.
    if not set(wanted.get('identityfile', [])) <= set(found.get('identityfile', [])):
        wrong.append('identityfile')
    if wrong:
        return False, (
            f"SSH does not use Jail's settings for {host} ({', '.join(wrong)}): other rules come first or hide them; "
            "move Jail's Include to the top of ~/.ssh/config"
        )
    return True, None


# ---- Records ------------------------------------------------------------------------------------------


def folder(state):
    path = Path(state) / FOLDER
    if link := state_path_symlink(path):
        raise ValueError(f'Jail state path must not contain symlinks: {link}')
    return path


def reserved(record):
    return [record['alias'], *record.get('pending', [])]


def load(state):
    """{tag: {'alias', 'project', 'chosen', 'inode'}} for every project that has been given an alias. 'pending' lists
    names reserved for it by a change that did not finish."""
    path = folder(state) / 'aliases.json'
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f'{path} must be a regular file')
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except ValueError:
        raise ValueError(f'{path} is not valid JSON') from None
    records = data.get('projects') if isinstance(data, dict) and data.get('version') == 1 else None
    if not isinstance(records, dict):
        raise ValueError(f'{path} is not an alias record Jail wrote')
    seen = set()
    for tag, record in records.items():
        if (
            not TAG.fullmatch(tag)
            or not isinstance(record, dict)
            or set(record) - {'pending'} != {'alias', 'project', 'chosen', 'inode'}
            or not isinstance(record.get('pending', []), list)
            or not all(isinstance(a, str) and ALIAS.fullmatch(a) for a in reserved(record))
            or any(RESERVED.fullmatch(a) or a in seen for a in reserved(record))
            or not isinstance(record['project'], str)
            or type(record['chosen']) is not bool
            or type(record['inode']) is not int
        ):
            raise ValueError(f'{path} is not an alias record Jail wrote')
        seen.update(reserved(record))
    return records


def save(state, records):
    base = folder(state)
    base.mkdir(mode=0o700, exist_ok=True)
    text = json.dumps({'version': 1, 'projects': records}, indent=2, sort_keys=True) + '\n'
    path = base / 'aliases.json'
    if not path.exists() or path.read_text() != text:
        write_managed(path, text, 0o600)


def claim(state, project, tag, chosen=None):
    """(records, alias) with the project's alias reserved; the caller commits the records. The alias is None when
    the operator's SSH rules cover every candidate. A project keeps its alias until it is given another, forgotten,
    or the operator writes a Host rule for it."""
    records, owned = load(state), owned_by(state)
    others = {a: r['project'] for t, r in records.items() if t != tag for a in reserved(r)}
    mine = records.get(tag)
    if chosen:
        check(chosen)
        if chosen in others:
            raise ValueError(
                f'{chosen} is the alias of {others[chosen]}; release it with: '
                f'jail apps off {shlex.quote(others[chosen])} --forget'
            )
        if place := owned(chosen):
            raise ValueError(f'{place} has an SSH rule that covers {chosen}, or may; choose another alias')
        alias = chosen
    elif mine and (mine['chosen'] or not owned(mine['alias'])):
        alias, chosen = mine['alias'], mine['chosen']
    else:
        alias = next((a for a in candidates(project, tag) if a not in others and not owned(a)), None)
    if alias:
        inode = Path(project).stat().st_ino if Path(project).is_dir() else 0
        records[tag] = {'alias': alias, 'project': str(project), 'chosen': bool(chosen), 'inode': inode}
    else:
        records.pop(tag, None)
    return records, alias


def movable(state, old, old_tag, new, new_tag):
    """(records, alias) with old's alias given to new, refusing unless new is the folder recorded for old. The
    caller commits the records."""
    records = load(state)
    record = records.get(old_tag)
    if old_tag == new_tag:
        raise ValueError('--moved-from names this project; give the folder it moved from')
    if not record or record['project'] != str(old):
        raise ValueError(f'Jail has no alias recorded for {old}; run jail apps on without --moved-from')
    release = (
        f'jail apps off {shlex.quote(str(old))} --forget, then '
        f'jail apps on {shlex.quote(str(new))} --alias {record["alias"]}'
    )
    if old.exists() and not old.samefile(new):
        raise ValueError(f'{old} still exists, so it did not move to {new}; to give up its alias, run {release}')
    if not record['inode'] or record['inode'] != new.stat().st_ino:
        raise ValueError(
            f'{new} is not the folder Jail recorded for {old} (a copy, or a move to another disk); to use its alias '
            f'here anyway, run {release}'
        )
    if records.get(new_tag, {}).get('chosen'):
        raise ValueError(f'{new} has an alias you chose, {records[new_tag]["alias"]}; release it with --forget first')
    if place := owned_by(state)(record['alias']):
        raise ValueError(f'{place} has an SSH rule that covers {record["alias"]}, or may, so Jail leaves it alone')
    del records[old_tag]
    records[new_tag] = {**record, 'project': str(new)}
    return records, record['alias']


# ---- The generated SSH file ---------------------------------------------------------------------------


def block(text, alias, tag):
    """A project's own SSH entry under its alias: same settings, same pinned host key, another Host name."""
    name = 'jail-env-' + tag
    header = f'Host {name}\n'
    if (
        not text.startswith(header)
        or len(re.findall(r'^\s*(?:host|match)\b', text, re.I | re.M)) != 1
        or f'\n  HostKeyAlias {name}\n' not in text
    ):
        raise ValueError('not an entry Jail wrote')
    return f'Host {alias}\n' + text.removeprefix(header)


def finished(records):
    return {tag: {k: v for k, v in record.items() if k != 'pending'} for tag, record in records.items()}


def reserve(before, records):
    """The records before a change, with every name the change publishes already reserved."""
    taken = {a for record in before.values() for a in reserved(record)}
    both = dict(before)
    for tag, record in records.items():
        if record['alias'] in taken:
            continue
        if tag in before:
            both[tag] = {**before[tag], 'pending': [*before[tag].get('pending', []), record['alias']]}
        else:
            both[tag] = record
    return both


def write(state, blocks):
    base = folder(state)
    path = base / 'ssh_config'
    text = ''.join(blocks)
    if not text:
        path.unlink(missing_ok=True)
        return
    base.mkdir(mode=0o700, exist_ok=True)
    if path.is_symlink() or not path.is_file() or path.read_text() != text:
        write_managed(path, text, 0o600)


def published(state, tag):
    """The alias that SSH resolves for this project now, or None."""
    path = folder(state) / 'ssh_config'
    record = load(state).get(tag)
    if not record or path.is_symlink() or not path.is_file():
        return None
    return record['alias'] if f'Host {record["alias"]}' in path.read_text().split('\n') else None

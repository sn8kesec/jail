"""jail net allow --blocked grants only what the operator picks at a terminal, from names an agent chose; and the first
jail setup at a terminal asks once which template the default profile starts from."""
import importlib
import io
import json
import os
import pty
import signal
import subprocess
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy')


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    saved = {n: sys.modules.pop(n) for n in MODULES if n in sys.modules}
    yield SimpleNamespace(**{n: importlib.import_module(n) for n in MODULES})
    for n in MODULES:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


class Terminal(io.StringIO):
    def isatty(self):
        return True


def config_file():
    return Path.home() / '.config/jail/config.toml'


def configure(text):
    config_file().parent.mkdir(parents=True, exist_ok=True)
    config_file().write_text('version = 1\n[defaults]\nprofile = "w"\n[profiles.w]\n' + text)


# ---- jail net allow --blocked -------------------------------------------------------------------------

def deny_row(host, port=443, reason='destination denied', time=5):
    return json.dumps({'event': 'deny', 'host': host, 'port': port, 'reason': reason, 'time': time})


@pytest.fixture
def unblock(jail, monkeypatch, project, capsys):
    """Run the command over these relay log lines, answering the one question; (exit status or error, output)."""
    def go(lines, answer='', *words, tty=True, during=lambda: None):
        monkeypatch.setattr(jail.network, 'docker', lambda *a, **k: subprocess.CompletedProcess(a, 0, '\n'.join(lines), ''))
        monkeypatch.setattr(jail.network, 'require_current_shared_relay', lambda *a, **k: None)
        monkeypatch.setattr(jail.network, 'running_containers', lambda *a, **k: [])
        monkeypatch.setattr(jail.jail_env, 'inspect', lambda name: None)
        asked, before = [], []
        monkeypatch.setattr(jail.cli, 'drop_typed', lambda: before.append(capsys.readouterr().out))

        def ask(prompt=''):
            asked.append(prompt)
            during()
            if answer is None:
                raise EOFError
            return answer
        monkeypatch.setattr('builtins.input', ask)
        monkeypatch.setattr(sys, 'stdin', Terminal() if tty else io.StringIO())
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: tty, raising=False)
        monkeypatch.setattr(sys, 'argv', ['jail', 'net', 'allow', '--blocked', '--project', str(project), *words])
        try:
            code = jail.launcher.main()
        except ValueError as exc:
            code = str(exc)
        captured = capsys.readouterr()
        return SimpleNamespace(code=code, out=''.join(before) + captured.out, err=captured.err, asked=asked, before=before)
    return go


def grants(jail, project):
    return [(g['host'], g['port'], bool(g['expires'])) for g in jail.policy.load(project)['grants']]


def test_only_the_picked_hosts_are_granted(jail, unblock, project):
    lines = [deny_row(f'h{n}.example.org', time=n) for n in range(1, 4)]
    run = unblock(lines, '1, 3 3', '--for', '2h')
    assert run.code == 0 and len(run.asked) == 1 and 'for 2h' in run.asked[0]
    assert '1) h3.example.org:443' in run.out and '3) h1.example.org:443' in run.out  # newest first
    assert grants(jail, project) == [('h3.example.org', 443, True), ('h1.example.org', 443, True)]
    assert 'allowed h3.example.org:443, h1.example.org:443 for 2h' in run.err
    again = unblock(lines, '')
    assert 'h2.example.org' in again.out and 'h1.example.org' not in again.out  # a grant covers it by now


def test_what_was_typed_before_the_list_is_dropped(jail, unblock, project):
    """After the whole list is up, and before the question."""
    jail.policy.deny(project, 'b.example.org')
    run = unblock([deny_row('a.example.org'), deny_row('b.example.org')], '')
    assert len(run.before) == 1 and 'denied (by' in run.before[0] and '1) a.example.org' in run.before[0]
    assert 'not in any reviewed preset' in run.before[0] and run.asked


def test_the_newest_of_one_second_is_the_last_the_relay_logged(unblock):
    run = unblock([deny_row('a.example.org'), deny_row('b.example.org'), deny_row('a.example.org')], '')
    assert '1) a.example.org:443  x2' in run.out and '2) b.example.org' in run.out


def test_names_from_outside_cannot_change_the_terminal(jail, unblock, project, monkeypatch, tmp_path):
    from paths import printable
    assert printable('a\x1b[2J\u202eb\u2066\n\udc80\u00e9') == 'a\\x1b[2J\\u202eb\\u2066\\n\\udc80\u00e9'
    evil = tmp_path / 'p\x1b[2J\u202e\n 1) ok.org:443'
    evil.mkdir()
    monkeypatch.setattr(jail.network, 'policy_project', lambda path: evil)
    jail.policy.deny(evil, 'b.example.org')
    data = jail.policy.load(evil)
    data['denies'][0]['source'] = 'x\x1b[1m'
    jail.policy.save(evil, data)
    monkeypatch.setattr(jail.network, 'views', lambda p: [('one-off \x1b[2J', 'w', [], 'relay', False, True)])
    run = unblock([deny_row('a.example.org'), deny_row('b.example.org')], '1')
    assert run.code == 0 and '\\x1b[2J\\u202e\\n 1) ok.org' in run.out
    both = run.out + run.err
    assert '\x1b' not in both and '\u202e' not in both and 'x\\x1b[1m' in run.out
    assert [g['host'] for g in jail.policy.load(evil)['grants']] == ['a.example.org']
    configure('network_strict = true\nnetwork = ["anthropic"]\n')
    run = unblock([], '')
    assert 'sets network_strict' in run.code and '\x1b' not in run.code and '\u202e' not in run.code


@pytest.mark.parametrize('answer', ['', '  ', None])
def test_no_pick_grants_nothing(jail, unblock, project, answer):
    run = unblock([deny_row('a.example.org')], answer)
    assert run.code == 0 and 'nothing was allowed' in run.err and grants(jail, project) == []


@pytest.mark.parametrize('answer', ['all', '*', 'y', '0', '2', '1 2', '1-1', '-1', '¹', '1' * 5000, 'a.example.org'])
def test_anything_but_listed_numbers_grants_nothing(jail, unblock, project, answer):
    run = unblock([deny_row('a.example.org')], answer)
    assert 'nothing was allowed' in str(run.code) and grants(jail, project) == []


def test_it_needs_a_terminal_and_has_no_yes(jail, unblock, project, capsys):
    run = unblock([deny_row('a.example.org')], '1', tty=False)
    assert 'needs a terminal' in str(run.code) and run.asked == [] and grants(jail, project) == []
    for words in (['--yes'], ['example.com']):  # nor a target beside it
        with pytest.raises(SystemExit):
            unblock([deny_row('a.example.org')], '1', *words)


def test_net_allow_alone_still_needs_a_target(jail, monkeypatch, project):
    monkeypatch.setattr(sys, 'argv', ['jail', 'net', 'allow', '--project', str(project)])
    with pytest.raises(SystemExit):
        jail.launcher.main()


def test_hostile_names_are_never_offered(jail, unblock, project):
    """An address, a name with no domain (as a preset's is), control characters, another reason or a bad port."""
    lines = [deny_row(h) for h in ('8.8.8.8', '0x7f.1', 'research', 'a..b.org', 'x' * 64 + '.org', '-a.org', 'a.org.',
                                   '\x1b[2Jevil.org', '*.example.org', 'evil.org\n 9) ok.org')]
    lines += [deny_row('port.example.org', 0), deny_row('port.example.org', 99999),
              deny_row('private.example.org', reason='non-public address denied'), '{"event": "deny"}', 'not json']
    run = unblock(lines, '1')
    assert run.code == 0 and run.asked == [] and grants(jail, project) == []
    assert '\x1b' not in run.out and 'evil' not in run.out and 'private.example.org' not in run.out
    assert 'more: not a public hostname' in run.out and 'no refused host to allow' in run.err


def test_each_host_shows_its_port_and_what_is_known_of_it(jail, unblock, project):
    run = unblock([deny_row('raw.githubusercontent.com', time=5), deny_row('a.example.org', 8443, time=4),
                   deny_row('xn--pple-43d.com', time=3), deny_row('docs.python.org', time=2),
                   deny_row('axn--b.example.org', time=1)], '2')
    shown = run.out.split('agent chose these names:\n')[1]
    items = {item.split(':')[0].split()[-1]: item for item in shown.replace('\n       ', ' | ').splitlines()}
    assert 'user content' in items['raw.githubusercontent.com'] and 'preset' not in items['raw.githubusercontent.com']
    assert 'a.example.org:8443' in items['a.example.org'] and 'port 8443, not 443' in items['a.example.org']
    assert 'not in any reviewed preset' in items['a.example.org']
    assert 'international' in items['xn--pple-43d.com']
    assert '|' not in items['docs.python.org'] and 'international' not in items['axn--b.example.org']
    assert grants(jail, project) == [('a.example.org', 8443, False)] and 'a.example.org:8443' in run.err


def test_the_list_is_capped_at_the_newest(jail, unblock, project):
    run = unblock([deny_row(f'h{n}.example.org', time=n) for n in range(1, 31)], '21')
    assert 'h30.example.org' in run.out and 'h11.example.org' in run.out and 'h10.example.org' not in run.out
    assert '10 older ones are not shown' in run.out
    assert 'nothing was allowed' in str(run.code) and grants(jail, project) == []


def test_a_denied_host_is_named_and_not_offered(jail, unblock, project):
    jail.policy.deny(project, 'research')  # its suffixes too
    jail.policy.deny(project, 'a.example.org')
    run = unblock([deny_row('a.example.org'), deny_row('de.wikipedia.org')], '1')
    assert 'a.example.org:443  denied (by jail net deny a.example.org)' in run.out
    assert 'de.wikipedia.org:443  denied (by jail net deny research)' in run.out
    assert run.asked == [] and grants(jail, project) == []


def test_denied_hosts_left_out_are_counted(jail, unblock, project):
    for n in range(23):
        jail.policy.deny(project, f'h{n}.example.org')
    run = unblock([deny_row(f'h{n}.example.org', time=n) for n in range(23)], '')
    assert run.out.count('denied (by') == 20 and '3 more denied ones are not shown; see jail net blocked' in run.out


def test_a_deny_made_while_it_asks_still_wins(jail, unblock, project):
    run = unblock([deny_row('a.example.org', time=2), deny_row('b.example.org')], '1 2',
                  during=lambda: jail.policy.deny(project, 'a.example.org'))
    assert run.code == 1 and run.err.count('a.example.org:443 is denied') == 1 and 'allowed b.example.org:443 ' in run.err
    assert grants(jail, project) == [('b.example.org', 443, False)]


def test_an_interrupt_during_the_grants_loses_no_report(jail, unblock, project, monkeypatch):
    import os
    import signal
    real = jail.policy.allow

    def allow(*a):
        os.kill(os.getpid(), signal.SIGINT)
        return real(*a)
    monkeypatch.setattr(jail.policy, 'allow', allow)
    run = unblock([deny_row('a.example.org', time=2), deny_row('b.example.org', time=1)], '1 2')
    assert run.code == 0 and 'allowed a.example.org:443, b.example.org:443' in run.err
    assert len(grants(jail, project)) == 2


def test_an_interrupt_while_relays_are_told_still_reports_what_was_saved(jail, unblock, project, monkeypatch, capsys):
    def interrupted(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(jail.network, 'refresh_policy', interrupted)
    with pytest.raises(KeyboardInterrupt):
        unblock([deny_row('a.example.org', time=2), deny_row('b.example.org', time=1)], '1 2',
                during=lambda: jail.policy.deny(project, 'b.example.org'))
    said = capsys.readouterr().err
    assert 'not allowed: b.example.org:443 is denied' in said
    assert 'allowed a.example.org:443' in said and 'stopped before every running relay had that' in said


def test_a_failed_refresh_keeps_the_refusals_of_other_picks(jail, unblock, project, monkeypatch):
    def failed(*a, **k):
        raise ValueError('relay trouble')
    monkeypatch.setattr(jail.network, 'refresh_policy', failed)
    run = unblock([deny_row('a.example.org', time=2), deny_row('b.example.org', time=1)], '1 2',
                  during=lambda: jail.policy.deny(project, 'b.example.org'))
    assert run.code == 'relay trouble' and 'b.example.org:443 is denied' in run.err and 'allowed a.example.org:443' in run.err


def test_the_presets_are_read_once_for_the_whole_list(jail, unblock, project, monkeypatch):
    seen, real = [], jail.network.warnings
    monkeypatch.setattr(jail.network, 'warnings', lambda host, port, table: seen.append(id(table)) or real(host, port, table))
    unblock([deny_row(f'h{n}.example.org', time=n) for n in range(5)], '')
    assert len(seen) == 5 and len(set(seen)) == 1


@pytest.mark.parametrize('when', ['before', 'while it asks'])
@pytest.mark.parametrize('settings, reason', [('network_strict = true\nnetwork = ["anthropic"]\n', 'sets network_strict'),
                                              ('network_mode = "none"\n', 'no relay from its next start')])
def test_strict_and_offline_profiles_refuse_it(jail, unblock, project, settings, reason, when):
    configure('')
    if when == 'before':
        configure(settings)
    run = unblock([deny_row('a.example.org')], '1', during=lambda: configure(settings))
    assert reason in str(run.code) and len(run.asked) == (when != 'before') and grants(jail, project) == []


def test_open_mode_says_what_a_grant_means(jail, unblock, project):
    note = 'Open mode already allows every public hostname on port 443'
    assert note not in unblock([deny_row('a.example.org', 8443)], '').out
    configure('network_mode = "open"\n')
    run = unblock([deny_row('a.example.org', 8443)], '1')
    assert note in run.out and grants(jail, project) == [('a.example.org', 8443, False)]


def test_a_relay_that_stays_strict_is_named(jail, unblock, project, monkeypatch):
    monkeypatch.setattr(jail.network, 'views', lambda p: [('shared container', 'w', [], 'relay', False, True)])
    assert 'shared container is strict: it leaves grants out' in unblock([deny_row('a.example.org')], '').out


def test_a_bad_duration_fails_before_it_asks(unblock):
    run = unblock([deny_row('a.example.org')], '1', '--for', 'soon')
    assert 'use a duration' in str(run.code) and run.asked == []


# ---- The first setup's question -----------------------------------------------------------------------

@pytest.fixture
def first(jail, monkeypatch, capsys):
    """Answer the question; what was shown."""
    def go(answer, tty=True, error=None):
        asked = []

        def ask(prompt=''):
            asked.append(1)
            if error:
                raise error
            return answer
        monkeypatch.setattr('builtins.input', ask)
        monkeypatch.setattr(sys, 'stdin', Terminal() if tty else io.StringIO())
        monkeypatch.setattr(sys.stderr, 'isatty', lambda: tty, raising=False)
        monkeypatch.setattr(jail.cli, 'drop_typed', lambda: None)
        jail.cli.first_profile()
        return SimpleNamespace(err=capsys.readouterr().err, asked=len(asked))
    return go


def homes():
    return Path.home() / '.local/share/jail/homes'


@pytest.mark.parametrize('answer, name', [('', 'research'), ('sealed', 'sealed'), ('1', 'research'), ('2', 'offline')])
def test_the_answer_becomes_the_default_profile(jail, first, project, answer, name):
    run = first(answer)
    data = tomllib.loads(config_file().read_text())
    template = jail.config.template(name)
    assert data == {'version': 1, 'defaults': {'profile': name}, 'profiles': {name: template['settings']}}
    assert jail.config.profile_for(project) == (name, 'default') and (homes() / name).is_dir()
    assert oct(config_file().stat().st_mode & 0o777) == '0o600' and not list(config_file().parent.glob('.config.*.*'))
    for entry in jail.config.templates().values():
        assert f'{entry["name"]}: {entry["about"]}' in run.err and entry['risk'] in run.err
    assert '[research]' in run.err and 'keep their sign-ins' not in run.err
    assert first('open').asked == 0  # there is a config.toml now


@pytest.mark.parametrize('answer, error', [('standard', None), ('5', None), ('nonsense', None), ('0', None), ('6', None),
                                           ('\x1b[2J', None), ('²', None), ('', EOFError()),
                                           ('', KeyboardInterrupt())])
def test_standard_or_no_clear_answer_changes_nothing(first, answer, error):
    run = first(answer, error=error)
    assert run.asked == 1 and 'kept the standard rules' in run.err and '\x1b' not in run.err
    assert not config_file().exists() and not homes().exists()


@pytest.mark.parametrize('kind', ['file', 'invalid', 'dangling link'])
def test_an_existing_config_is_never_asked_about_or_changed(first, kind):
    config_file().parent.mkdir(parents=True)
    if kind == 'dangling link':
        config_file().symlink_to('/nonexistent/config.toml')
    else:
        config_file().write_text('version = 1\n' if kind == 'file' else 'not toml [')
    before = os.readlink(config_file()) if kind == 'dangling link' else config_file().read_text()
    assert first('open').asked == 0
    assert before == (os.readlink(config_file()) if kind == 'dangling link' else config_file().read_text())


@pytest.mark.parametrize('moment', ['during the question', 'during the write'])
def test_a_config_made_meanwhile_is_kept(jail, first, monkeypatch, moment):
    def made():
        config_file().parent.mkdir(parents=True, exist_ok=True)
        config_file().write_text('version = 1\n# mine\n')
    if moment == 'during the question':
        real = jail.cli.reserve_home
        monkeypatch.setattr(jail.cli, 'reserve_home', lambda *a: (made(), real(*a))[1])
    else:
        real = jail.config.os.fsync
        monkeypatch.setattr(jail.config.os, 'fsync', lambda fd: (real(fd), made()))
    run = first('open')
    assert config_file().read_text() == 'version = 1\n# mine\n' and not (homes() / 'open').exists()
    assert 'projects follow' in run.err and 'kept the standard' not in run.err and 'now start' not in run.err
    assert [p.name for p in config_file().parent.iterdir() if p.name.startswith('.config.')] == ['.config.lock']


def test_an_existing_profile_home_is_not_taken_over(first):
    for name in ('research', 'default', '\x1b[2J'):
        (homes() / name).mkdir(parents=True)
    (homes() / 'research-2').symlink_to('/nonexistent')
    run = first('')
    data = tomllib.loads(config_file().read_text())
    assert data['defaults'] == {'profile': 'research-3'} and list(data['profiles']) == ['research-3']
    assert 'default, research) keep their sign-ins' in run.err and '\x1b' not in run.err


@pytest.mark.parametrize('target', ['jail', 'homes/open', '/'])
def test_a_home_that_is_a_link_is_skipped_wherever_it_points(first, target):
    (homes() / 'open').mkdir(parents=True)
    (homes() / 'research').symlink_to(homes().parent / target.removeprefix('jail'))
    first('')
    assert tomllib.loads(config_file().read_text())['defaults'] == {'profile': 'research-2'}


def test_a_homes_folder_that_is_a_link_is_refused(first, tmp_path):
    (tmp_path / 'elsewhere').mkdir()
    homes().parent.mkdir(parents=True, exist_ok=True)
    homes().symlink_to(tmp_path / 'elsewhere')
    first('')
    assert not config_file().exists() and list((tmp_path / 'elsewhere').iterdir()) == []


def test_a_home_made_meanwhile_is_not_taken_over(jail, first, monkeypatch):
    real = jail.jail_env.home_dir

    def home_dir(state, name, **k):
        home = real(state, name, **k)
        if name == 'open':
            home.mkdir(parents=True)  # another command's, after this one listed the profiles
        return home
    monkeypatch.setattr(jail.jail_env, 'home_dir', home_dir)
    first('open')
    assert tomllib.loads(config_file().read_text())['defaults'] == {'profile': 'open-2'}


def test_a_profile_known_without_a_shared_home_is_not_taken_over(jail, first, monkeypatch):
    monkeypatch.setattr(jail.cli, 'known_profiles', lambda: (['default', 'open'], set(), None))
    first('open')
    assert tomllib.loads(config_file().read_text())['defaults'] == {'profile': 'open-2'}


@pytest.mark.parametrize('error', [KeyboardInterrupt(), OSError('disk full')])
@pytest.mark.parametrize('home', ['as made', 'used', 'replaced'])
def test_a_failed_write_removes_only_the_home_it_made(jail, first, monkeypatch, error, home):
    mine = homes() / 'open'

    def fails(*a):
        if home == 'used':
            (mine / 'sign-in').write_text('x')
        if home == 'replaced':  # the first folder stays, so its inode is not used again
            mine.rename(homes() / 'moved')
            mine.mkdir()
        raise error
    monkeypatch.setattr(jail.config, 'start_with', fails)
    run = first('open')
    assert mine.exists() == (home != 'as made') and (homes() / 'moved').exists() == (home == 'replaced')
    assert not config_file().exists() and 'kept the standard rules' in run.err


@pytest.mark.parametrize('error', [KeyboardInterrupt(), OSError('late')])
def test_a_failure_after_the_write_says_what_is_on_disk(jail, first, monkeypatch, error):
    real = jail.config.start_with

    def late(*a):
        real(*a)
        raise error
    monkeypatch.setattr(jail.config, 'start_with', late)
    run = first('open')
    assert jail.config.load()['default'] == 'open' and (homes() / 'open').is_dir()
    assert 'projects now start with profile open' in run.err and 'kept the standard' not in run.err


def test_a_leftover_temporary_name_is_not_a_failure(jail, first, monkeypatch):
    def refuses(path):
        raise OSError('unlink')
    monkeypatch.setattr(jail.config.os, 'unlink', refuses)
    assert 'projects now start with profile open' in first('open').err and jail.config.load()['default'] == 'open'


def test_an_interrupt_cannot_split_the_write(jail, first, monkeypatch):
    """A real SIGINT between the home and the file that names it."""
    real = jail.config.start_with
    monkeypatch.setattr(jail.config, 'start_with', lambda *a: (os.kill(os.getpid(), signal.SIGINT), real(*a)))
    run = first('open')
    assert jail.config.load()['default'] == 'open' and 'projects now start with profile open' in run.err
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


@pytest.mark.parametrize('error', [KeyboardInterrupt, BrokenPipeError])
@pytest.mark.parametrize('answer', ['open', 'standard'])
def test_a_failed_report_fails_nothing(jail, first, monkeypatch, error, answer):
    class Broken(Terminal):
        def write(self, text):
            if 'jail: ' in text:
                raise error
            return super().write(text)
    broken = Broken()
    monkeypatch.setattr(sys, 'stderr', broken)
    first(answer)
    assert config_file().exists() == (answer == 'open') and 'kept the standard' not in broken.getvalue()


def test_without_a_terminal_it_asks_nothing(first):
    assert first('open', tty=False).asked == 0 and not config_file().exists()


def test_no_error_fails_setup(jail, first, monkeypatch):
    with monkeypatch.context() as broken:
        broken.setattr(jail.config, 'TEMPLATES_FILE', Path('/nonexistent/templates.json'))
        assert 'cannot be read' in first('open').err
    monkeypatch.setattr(jail.cli, 'reserve_home', lambda *a: 1 / 0)
    assert 'kept the standard rules' in first('open').err


TYPED = """
import os, select, sys
sys.path.insert(0, sys.argv[1])
import cli
master = int(sys.argv[2])

def typed(text):  # and through the terminal, so that what comes next finds it there
    os.write(master, text)
    assert select.select([sys.stdin], [], [], 10)[0]

class Prompt:
    def isatty(self):
        return True
    def flush(self):
        pass
    def write(self, text):
        sys.stdout.write(text)
        if 'Which template' in text:
            typed(b'sealed\\n')
        if '[research]' in text:
            typed(b'standard\\n')
sys.stderr = Prompt()
typed(b'open\\n')
cli.first_profile()
"""


def test_only_what_is_typed_once_the_question_is_up_answers_it(jail):
    """On a real terminal: a line typed during the build is dropped, and one typed as the question appears counts."""
    master, slave = pty.openpty()
    try:
        result = subprocess.run([sys.executable, '-c', TYPED, str(ROOT / 'containers'), str(master)], stdin=slave,
                                capture_output=True, text=True, pass_fds=(master,), timeout=30)
    finally:
        os.close(master)
        os.close(slave)
    assert result.returncode == 0, result.stderr
    assert 'kept the standard rules\n' in result.stdout and not config_file().exists()


@pytest.fixture
def run_setup(jail, monkeypatch, tmp_path):
    """jail setup with the install itself left out; how often the question came up."""
    launcher, install, asked = jail.launcher, jail.install, []
    for name in ('podman_machine', 'engine', 'check_vm', 'harden_podman_machine_subids', 'ensure_path', 'tidy',
                 'add_made_tags', 'drop_records', 'record_images', 'set_made_tags', 'record_source'):
        monkeypatch.setattr(launcher, name, lambda *a: None)
    monkeypatch.setattr(launcher, 'link_command', lambda quiet=False: tmp_path)
    monkeypatch.setattr(launcher, 'build_image', lambda *a, **k: 0)
    monkeypatch.setattr(launcher.validate, 'candidate', lambda *a: [])
    monkeypatch.setattr(launcher, 'backend', lambda: SimpleNamespace(
        run=lambda *a, **k: SimpleNamespace(stdout='sha256:1\n'), tag_image=lambda *a: None))
    monkeypatch.setattr(launcher, 'promote_snapshot', lambda name, root: root)
    monkeypatch.setattr(jail.jail_env, 'refuse_broker_rollback', lambda root: None)
    current = install.controller_dir() / 'current'
    monkeypatch.setattr(launcher, 'switch_controller', lambda name: current.is_symlink() or current.symlink_to(name))
    monkeypatch.setattr(launcher, 'stage_controller', lambda *a: ('aaa', tmp_path, True, {}))
    monkeypatch.setattr(launcher, 'stage_commit', lambda c: ('bbb', tmp_path, True))
    monkeypatch.setattr(launcher, 'write_source', lambda *a: None)
    monkeypatch.setattr(launcher, 'snapshot_tags', lambda *a: {})
    monkeypatch.setattr(launcher.cli, 'first_profile', lambda: asked.append(install.current_name()))

    def go(*words):
        monkeypatch.setattr(sys, 'argv', ['jail', 'setup', '--from', '/src', *words])
        assert launcher.main() == 0
        return asked
    return go


def test_only_the_first_setup_asks_and_only_once_it_is_installed(run_setup):
    assert run_setup() == ['aaa']
    assert run_setup() == ['aaa']


def test_no_prompt_skips_the_question(run_setup):
    assert run_setup('--no-prompt') == []


def test_update_never_asks(jail, run_setup, monkeypatch):
    """With the arguments jail update passes, and no version installed, which its own checks would refuse."""
    launcher, passed, real = jail.launcher, [], jail.launcher.setup
    source = {'path': '/src', 'commit': 'a' * 40, 'url': 'https://example.org/jail', 'upstream_branch': 'main'}
    with monkeypatch.context() as fake:
        fake.setattr(launcher, 'current_name', lambda: 'aaa')
        fake.setattr(launcher, 'recorded_source', lambda name: source)
        fake.setattr(launcher, 'mirror_git', lambda *a, status=False, **k: 0 if status else 'b' * 40)
        fake.setattr(launcher, 'setup', lambda args: passed.append(args) or 0)
        fake.setattr(sys, 'argv', ['jail', 'update', '--yes'])
        assert launcher.main() == 0
    passed[0].expected = None
    assert real(passed[0]) == 0
    assert run_setup() == []

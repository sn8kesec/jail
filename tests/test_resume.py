"""jail resume: a Claude session of this computer, continued in Jail. Every session here is made up. Real Git makes the
repositories; the real ensure, start_locked and run work against a fake engine, whose Claude writes the continuation."""
import errno
import fcntl
import hashlib
import io
import json
import os
import stat
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_lifecycle_races import done, jail  # noqa: F401
from test_worktrees import Trees, repository, worktree

ROOT = Path(__file__).resolve().parents[1]
ID = '11111111-2222-4333-8444-555555555555'
OTHER = '99999999-2222-4333-8444-555555555555'
SECRET = 'ghp_' + 'A1b2' * 9
OPENING = ['--system-prompt-snapshot', 'off', '--permission-mode', 'default']
OPTIONS = {
    'session': None, 'project': None, 'profile': None, 'tool': None, 'all': False, 'list': False, 'json': False,
    'dry_run': False, 'worktree': [], 'no_worktrees': False, 'no_locks': False, 'no_scratch': False, 'memory': False,
    'again': False, 'force': False, 'allow_secrets': False, 'restart': False, 'yes': True, 'into': None,
    'connection': None,
}


class Resume(Trees):
    """A project with Claude history on this computer, and a profile home."""

    def __init__(self, jail, monkeypatch, project):  # noqa: F811
        super().__init__(jail, monkeypatch, project)
        import resume
        import sessions

        self.resume, self.sessions, self.monkeypatch = resume, sessions, monkeypatch
        self.claude, self.home_path = Path.home() / '.claude', Path(os.path.realpath(self.state.parent)) / 'homes/default'
        self.scratch_root = project.parent / 'scratch-root'
        self.launched, self.writes, self.missing, self.exit, self.on_exec = [], True, '', 0, None
        monkeypatch.delenv('CLAUDE_CONFIG_DIR', raising=False)
        monkeypatch.setattr(resume, 'SETTLE', 0)
        monkeypatch.setattr(resume, 'plain', jail.paths.plain)
        monkeypatch.setattr(sessions, 'scratch_folder', lambda folder, session: self.scratch_root / folder / session)
        monkeypatch.setattr(self.env, 'worktrees', self.trees)

    def docker(self, *args, check=True, **kw):
        args = tuple(map(str, args))
        if args[:1] == ('exec',) and 'claude' in args:
            words = list(args[args.index('claude') + 1:])
            self.launched.append(SimpleNamespace(words=words, cwd=args[args.index('-w') + 1], args=args))
            if self.on_exec:
                self.on_exec()
            if self.writes and '--session-id' in words:
                new = words[words.index('--session-id') + 1]
                self.home_file(self.launched[-1].cwd, new).write_text('{}\n')
            return subprocess.CompletedProcess(args, self.exit, '', '')
        if '--entrypoint=/bin/sh' in args:
            self.calls.append(args)
            return done(self.missing)
        return super().docker(*args, check=check, **kw)

    def folder(self, cwd=None):
        return self.claude / 'projects' / self.sessions.folder_name(cwd or self.project)

    def transcript(self, cwd=None, session=ID):
        return self.folder(cwd) / f'{session}.jsonl'

    def home_file(self, cwd=None, session=ID):
        return self.home_path / '.claude/projects' / self.sessions.folder_name(cwd or self.project) / f'{session}.jsonl'

    def rows(self, cwd, **more):
        common = {'cwd': str(cwd), 'version': '2.1.300', 'gitBranch': 'main', 'entrypoint': 'cli', **more}
        return [
            {'type': 'user', 'message': {'role': 'user', 'content': 'hello'}, **common},
            {'type': 'assistant', 'message': {'role': 'assistant', 'content': [{'type': 'text', 'text': 'hi'}]}, **common},
        ]

    def session(self, cwd=None, session=ID, extra=(), title='Fix the parser', **more):
        cwd = cwd or self.project
        path = self.transcript(cwd, session)
        path.parent.mkdir(parents=True, exist_ok=True)
        rows = [*self.rows(cwd, **more), *extra, *([{'type': 'custom-title', 'customTitle': title}] if title else [])]
        path.write_text(''.join(json.dumps(r) + '\n' for r in rows))
        self.old(path)
        return path

    def old(self, path, seconds=3600):
        os.utime(path, (time.time() - seconds,) * 2)

    def grow(self, path):
        with path.open('a') as stream:
            stream.write(json.dumps(self.rows(self.project)[0]) + '\n')
        self.old(path, 1800)

    def side(self, name='tool-results/a.txt', text='a whole result\n'):
        path = self.folder() / ID / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        self.old(path)
        self.old(path.parent)
        return path

    def scratch(self, name='notes.txt', text='scratch\n'):
        path = self.scratch_root / self.sessions.folder_name(self.project) / ID / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def resumes(self, session=ID, **options):
        return self.resume.command(SimpleNamespace(**{**OPTIONS, 'project': str(self.project), 'session': session, **options}))

    def record(self, number=0):
        found = [r for r, problem in self.resume.records() if r]
        return found[number] if found else None

    def option(self, name, launch=-1):
        words = self.launched[launch].words
        return words[words.index(name) + 1]

    def home_files(self):
        if not self.home_path.is_dir():
            return set()
        return {str(p.relative_to(self.home_path)) for p in self.home_path.rglob('*')
                if p.is_file() and not p.name.startswith('settings')}

    def answers(self, *replies):
        replies = list(replies)
        import cli

        asked = []
        self.monkeypatch.setattr(sys.stdin, 'isatty', lambda: True, raising=False)
        self.monkeypatch.setattr(cli, 'drop_typed', lambda: None)
        self.monkeypatch.setattr('builtins.input', lambda *a: asked.append(1) or replies.pop(0))
        return replies


@pytest.fixture
def world(jail, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.delenv('GIT_CONFIG_PARAMETERS', raising=False)
    return Resume(jail, monkeypatch, repository(Path(os.path.realpath(tmp_path)) / 'project'))


def refused(world, match, **options):
    before = world.home_files()
    with pytest.raises(ValueError, match=match):
        world.resumes(**options)
    assert world.home_files() == before
    assert not world.launched
    assert not list((world.resume.store() / 'staging').glob('*'))


# ---- listing ---------------------------------------------------------------------------------------------

def listed(world, capsys, **options):
    world.resumes(None, list=True, json=True, **options)
    return json.loads(capsys.readouterr().out)


def test_a_listing_shows_the_projects_sessions_and_copies_nothing(world, capsys):
    world.session()
    inner = world.project / 'sub'
    inner.mkdir()
    world.session(inner, OTHER, title='In a folder', entrypoint='sdk-ts')
    elsewhere = world.project.parent / 'elsewhere'
    world.session(elsewhere, '88888888-2222-4333-8444-555555555555')
    found = {r['id']: r for r in listed(world, capsys)}
    assert set(found) == {ID, OTHER}
    assert found[ID]['title'] == 'Fix the parser' and found[ID]['branch'] == 'main'
    assert found[OTHER]['app'].startswith('an app on the Claude SDK')
    assert len(listed(world, capsys, all=True)) == 3
    assert not world.resume.store().exists() and not world.launched and not world.containers


def test_a_listing_includes_the_sessions_of_the_projects_worktrees(world, capsys):
    tree = worktree(world.project, world.project.parent / 'feature')
    world.session(tree)
    assert [r['directory'] for r in listed(world, capsys)] == [str(tree)]


def test_titles_are_optional_and_cannot_steer_the_terminal(world, capsys):
    world.session(title='\x1b[2Jevil‮ title')
    world.session(session=OTHER, title=None)
    world.resumes(None, list=True)
    out = capsys.readouterr().out
    assert '\x1b' not in out and '‮' not in out and '(no title)' in out
    assert '\\x1b[2Jevil' in out


def test_unknown_damaged_and_deep_rows_are_skipped(world, capsys):
    path = world.session()
    deep = '[' * 100_000
    path.write_text('not json\n' + deep + '\n[1]\n"x"\n{"cwd": 5, "version": [], "type": {}}\n' + path.read_text())
    assert [r['title'] for r in listed(world, capsys)] == ['Fix the parser']


def test_only_the_ends_of_a_huge_transcript_are_read(world, capsys, monkeypatch):
    path = world.session(extra=[{'type': 'user', 'message': {'content': 'x' * 3_000_000}}])
    read, real = [], os.pread
    monkeypatch.setattr(world.sessions.os, 'pread', lambda fd, n, at: read.append(n) or real(fd, n, at))
    assert [r['title'] for r in listed(world, capsys)] == ['Fix the parser']
    assert path.stat().st_size > 3_000_000 and sum(read) <= 4 * world.sessions.EDGE


def test_a_session_is_listed_where_it_started_when_it_moved(world, capsys):
    world.session(extra=[{'type': 'user', 'cwd': '/elsewhere'}])
    assert listed(world, capsys)[0]['directory'] == str(world.project)


def test_claude_config_dir_is_honoured(world, capsys, monkeypatch, tmp_path):
    world.claude = tmp_path / 'other-config'
    monkeypatch.setenv('CLAUDE_CONFIG_DIR', str(world.claude))
    world.session()
    assert [r['id'] for r in listed(world, capsys)] == [ID]


def test_claude_desktops_titles_fill_in(world, capsys):
    world.session(title=None)
    path = Path.home() / 'Library/Application Support/Claude/claude-code-sessions/a/b/local_x.json'
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({'cliSessionId': ID, 'title': 'From the app'}))
    row = listed(world, capsys)[0]
    assert (row['title'], row['app']) == ('From the app', 'Claude Desktop')


def test_linked_and_special_files_in_the_history_are_not_read(world, capsys):
    target = world.project.parent / 'elsewhere.jsonl'
    world.session().rename(target)
    world.transcript().symlink_to(target)
    os.mkfifo(world.transcript(session=OTHER))
    linked = world.claude / 'projects' / 'linked'
    linked.symlink_to(world.folder())
    assert listed(world, capsys) == []


@pytest.mark.parametrize('cwd, folder', [
    ('/Users/a b/pro.ject_1', '-Users-a-b-pro-ject-1'),
    ('/tmp/é', '-tmp--'),
    ('/tmp/\U0001f600', '-tmp---'),
])
def test_the_history_folder_is_named_as_claude_names_it(world, cwd, folder):
    assert world.sessions.folder_name(cwd) == folder


@pytest.mark.parametrize('selector', [ID, ID[:8], ID[:8].upper(), 'fix the PARSER'])
def test_a_session_is_chosen_by_id_prefix_or_title(world, selector):
    world.session()
    world.resumes(selector)
    assert world.option('--resume') == ID


def test_an_ambiguous_or_unknown_name_is_refused(world):
    world.session()
    world.session(session=ID[:9] + '9' + ID[10:])
    refused(world, 'several sessions', session=ID[:8])
    refused(world, 'several sessions', session='Fix the parser')
    refused(world, 'no Claude session', session='nothing')
    refused(world, 'no Claude session', session=ID[:2])


def test_the_picker_opens_the_chosen_session(world):
    world.session()
    path = world.session(session=OTHER)
    world.old(path, 7200)
    world.answers('2', 'y')
    assert world.resumes(None, yes=False) == 0
    assert world.option('--resume') == OTHER


def test_no_choice_copies_nothing(world):
    world.session()
    world.answers('')
    assert world.resumes(None, yes=False) == 1
    assert not world.launched and not world.resume.store().exists()


# ---- what is refused -----------------------------------------------------------------------------------------

@pytest.mark.parametrize('options, match', [
    ({'into': 'codex'}, 'handoff brief'),
    ({'tool': 'codex'}, 'Codex sessions come later'),
    ({'session': 'https://t3.chat/thread/1'}, 'T3 threads'),
    ({'session': 't3code://thread/1'}, 'T3 threads'),
    ({'worktree': ['/x'], 'no_worktrees': True}, 'not both'),
])
def test_what_this_version_cannot_do_is_refused_with_the_reason(world, options, match):
    world.session()
    refused(world, match, **options)


def test_a_session_of_another_folder_is_refused_and_its_folder_is_named(world):
    elsewhere = world.project.parent / 'elsewhere'
    elsewhere.mkdir()
    world.session(elsewhere)
    refused(world, f'--project {elsewhere}', session=ID)


def test_an_open_session_is_refused_even_with_force(world):
    world.session()
    (world.claude / 'sessions').mkdir()
    record = world.claude / 'sessions' / f'{os.getpid()}.json'
    record.write_text(json.dumps({'pid': os.getpid(), 'sessionId': ID, 'cwd': str(world.project)}))
    refused(world, f'open in process {os.getpid()}', session=ID, force=True)
    gone = subprocess.Popen(['true'])
    gone.wait()
    record.write_text(json.dumps({'pid': gone.pid, 'sessionId': ID}))
    assert world.resumes() == 0


def test_recent_writes_are_refused_unless_forced(world):
    path = world.session()
    world.old(path, 30)
    refused(world, 'may still be open', session=ID)
    assert world.resumes(force=True) == 0


def test_a_recent_side_file_counts_as_activity(world):
    world.session()
    os.utime(world.side())
    refused(world, 'may still be open', session=ID)


@pytest.mark.parametrize('what', ['transcript', 'side', 'new-side', 'scratch', 'gone'])
def test_a_session_that_changes_between_the_two_reads_is_refused(world, monkeypatch, what):
    path = world.session()
    side, scratch = world.side(), world.scratch()

    def settle(seconds):
        {'transcript': lambda: world.grow(path), 'side': lambda: side.write_text('b whole result\n'),
         'new-side': lambda: world.side('tool-results/b.txt'), 'scratch': lambda: scratch.write_text('other\n'),
         'gone': side.unlink}[what]()
    monkeypatch.setattr(world.resume.time, 'sleep', settle)
    refused(world, 'still being written', session=ID, force=True)


def test_a_newer_session_is_refused_with_the_update(world):
    world.session(version='99.0.0')
    refused(world, 'jail update', session=ID)


def test_the_newest_version_in_the_transcript_counts(world):
    world.session(extra=[{'type': 'user', 'version': '99.0.0'}, *world.rows(world.project)])
    refused(world, 'jail update', session=ID)


def test_an_image_whose_version_is_not_known_is_said(world, monkeypatch, capsys):
    world.session(version='99.0.0')
    monkeypatch.setattr(world.resume, 'locked_version', lambda: None)
    assert world.resumes() == 0
    assert "unknown   whether the image's Claude Code" in capsys.readouterr().err


def test_the_image_version_is_the_locked_one(world):
    assert world.sessions.number(world.resume.locked_version())


def test_a_session_without_messages_is_refused(world):
    world.session().write_text(json.dumps({'type': 'custom-title', 'customTitle': 'x', 'cwd': str(world.project)}) + '\n')
    world.old(world.transcript())
    refused(world, 'no messages', session=ID)


def test_a_folder_too_long_for_claudes_rule_is_refused(world):
    length = world.sessions.LONGEST_FOLDER + 5 - len(str(world.project)) - 1
    inner = world.project / ('d' * length)
    inner.mkdir()
    world.session(inner)
    refused(world, 'shortens its history folder', session=ID)


def test_a_path_with_control_characters_is_refused(world):
    inner = world.project / 'a\x1bb'
    inner.mkdir()
    world.session(inner)
    refused(world, 'control characters', session=ID)


def test_without_a_terminal_the_plan_needs_yes(world):
    world.session()
    refused(world, '--yes', session=ID, yes=False)


def test_two_imports_never_run_at_once(world):
    world.session()
    world.resume.store().mkdir(parents=True)
    with open(world.resume.store() / '.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        refused(world, 'another jail resume', session=ID)
    assert world.resumes() == 0


# ---- what is copied --------------------------------------------------------------------------------------------

def test_the_copy_is_opened_as_a_fork_and_neither_it_nor_the_original_changes(world):
    path = world.session()
    before = path.read_bytes(), path.stat().st_mtime_ns
    assert world.resumes() == 0
    words = world.launched[0].words
    new = world.option('--session-id')
    assert words[:4] == ['--resume', ID, '--fork-session', '--session-id'] and new != ID
    assert words[-4:] == OPENING
    assert world.launched[0].cwd == str(world.project)
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before
    assert world.home_file().read_bytes() == before[0]
    assert stat.S_IMODE(world.home_file().stat().st_mode) == 0o600
    record = world.record()
    assert record['state'] == 'opened' and record['continuations'][0]['id'] == new
    assert record['files'][f'.claude/projects/{world.folder().name}/{ID}.jsonl'] == {
        'sha256': hashlib.sha256(before[0]).hexdigest(), 'size': len(before[0]), 'created': True}
    assert not (world.resume.store() / 'staging' / record['id']).exists()


def test_a_resumed_session_runs_like_jail_claude(world):
    """The same words, variables and container as jail claude -i, but for the arguments and the folder."""
    world.session()
    world.resumes()
    resumed = world.launched[0].args
    world.env.run('claude', world.project, world.state, interactive=True)
    plain = world.launched[1].args
    assert resumed[:resumed.index('claude') + 1] == plain
    assert not any(w in resumed for w in ('--dangerously-skip-permissions', '--settings'))


def test_the_last_row_is_dropped_when_it_was_not_written_to_its_end(world):
    path = world.session()
    whole = path.read_bytes()
    path.write_bytes(whole + b'{"type": "user", "mess')
    world.old(path)
    world.resumes()
    assert world.home_file().read_bytes() == whole


def test_a_last_row_longer_than_one_read_is_dropped_too(world):
    path = world.session()
    whole = path.read_bytes()
    path.write_bytes(whole + b'{"x": "' + b'y' * 3_000_000)
    world.old(path)
    world.resumes()
    assert world.home_file().read_bytes() == whole


def test_only_named_parts_of_one_session_are_copied(world):
    world.session()
    world.session(session=OTHER)
    world.side()
    world.side('subagents/agent-1.jsonl', '{}\n')
    world.side('file-history/x', 'not this')
    for name in ('.credentials.json', 'settings.json', 'history.jsonl', 'projects/x/memory/m.md'):
        path = world.claude / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('not this')
    (world.folder() / 'memory').mkdir()
    (world.folder() / 'memory/MEMORY.md').write_text('not this')
    world.resumes()
    base = f'.claude/projects/{world.folder().name}'
    new = world.option('--session-id')
    assert world.home_files() == {f'{base}/{ID}.jsonl', f'{base}/{new}.jsonl', f'{base}/{ID}/tool-results/a.txt',
                                  f'{base}/{ID}/subagents/agent-1.jsonl'}


def test_the_scratch_folder_is_copied_without_what_could_lead_elsewhere(world, capsys):
    world.session()
    world.scratch('deep/notes.txt')
    script = world.scratch('run.sh')
    script.chmod(0o755)
    folder = script.parent
    (folder / 'link').symlink_to('/etc/passwd')
    (folder / 'dirlink').symlink_to(world.project)
    os.mkfifo(folder / 'fifo')
    world.scratch('tree/.git', 'gitdir: /x')
    world.scratch('tree/secret.txt')
    world.scratch('.aws/credentials')
    world.scratch('x/.codex/auth.json')
    key = Path.home() / '.netrc'
    key.write_text('machine x')
    os.link(key, folder / 'copied')
    world.resumes()
    base = world.home_path / f'.jail-imports/{world.record()["id"]}/scratch'
    assert {str(p.relative_to(base)) for p in base.rglob('*') if not p.is_dir()} == {'deep/notes.txt', 'run.sh'}
    assert os.access(base / 'run.sh', os.X_OK) and not os.access(base / 'deep/notes.txt', os.X_OK)
    shown = capsys.readouterr().err
    for left in ('scratch/link: link', 'scratch/fifo: special file', 'scratch/tree: Git checkout',
                 'scratch/.aws: credential', 'scratch/copied: credential', 'scratch/x/.codex/auth.json: credential'):
        assert f'left out  {left}' in shown
    note = world.option('--append-system-prompt')
    assert f'"{folder}" is now "/home/agent/.jail-imports/{world.record()["id"]}/scratch"' in note


def test_a_linked_scratch_folder_is_not_followed(world, capsys):
    world.session()
    folder = world.scratch_root / world.sessions.folder_name(world.project) / ID
    folder.parent.mkdir(parents=True)
    folder.symlink_to(world.project)
    world.resumes()
    assert not (world.home_path / '.jail-imports').exists()
    assert 'left out  scratch/: a link' in capsys.readouterr().err


def test_no_scratch_leaves_it_out(world):
    world.session()
    world.scratch()
    world.resumes(no_scratch=True)
    assert not (world.home_path / '.jail-imports').exists()


@pytest.mark.parametrize('limit', [(5, 100), (1000, 1)])
def test_scratch_over_the_limit_is_skipped_and_said(world, monkeypatch, capsys, limit):
    world.session()
    world.scratch()
    world.scratch('b.txt')
    monkeypatch.setattr(world.resume, 'EXTRA', limit)
    world.resumes()
    assert not (world.home_path / '.jail-imports').exists()
    assert 'left out  scratch: over' in capsys.readouterr().err


def test_side_files_over_the_limit_stop_the_import(world, monkeypatch):
    world.session()
    world.side()
    monkeypatch.setattr(world.resume, 'SIDE', (5, 100))
    refused(world, 'more files or bytes', session=ID)


def test_scratch_of_another_user_is_left_alone(world, monkeypatch):
    world.session()
    world.scratch()
    monkeypatch.setattr(world.resume.os, 'getuid', lambda: os.geteuid() + 1)
    place = SimpleNamespace(no_scratch=False, memory=False, force=True, dry_run=False)
    record = {'id': 'abcdefabcdef'}
    staged = world.resume.stage(world.sessions.host_sessions()[0], world.project, record, place)
    assert [f['kind'] for f in staged.files] == ['transcript']
    assert ('scratch/', 'owned by another user') in staged.left


def test_memory_is_copied_only_when_asked_for(world):
    world.session()
    (world.folder() / 'memory').mkdir()
    (world.folder() / 'memory/MEMORY.md').write_text('remember\n')
    world.resumes(memory=True)
    copied = world.home_path / f'.jail-imports/{world.record()["id"]}/memory/MEMORY.md'
    assert copied.read_text() == 'remember\n'
    assert str(world.folder() / 'memory') in world.option('--append-system-prompt')


def test_a_dry_run_shows_the_plan_and_changes_nothing(world, capsys):
    world.session()
    world.side()
    assert world.resumes(dry_run=True, yes=False) == 0
    assert 'Continue this session in Jail?' in capsys.readouterr().err
    assert world.home_files() == set() and not world.launched and not world.containers
    assert world.record() is None and not list(world.resume.store().glob('*/*'))


def test_the_plan_says_what_does_not_move(world, capsys):
    use = lambda n, i, **given: {'type': 'assistant', 'cwd': str(world.project.parent / 'other-repo'),  # noqa: E731
                                 'message': {'content': [{'type': 'tool_use', 'name': n, 'id': i, 'input': given}]}}
    world.session(extra=[use('mcp__linear__search', '1'), use('Agent', '2'), use('Bash', '3', command='review-tool pr 1 && git log'),
                         use('Bash', '4', command='sleep 9', run_in_background=True)])
    world.missing = 'review-tool\n'
    world.resumes()
    shown = capsys.readouterr().err
    assert 'MCP servers and app tools: linear' in shown
    assert 'missing   commands the session ran: review-tool\n' in shown
    assert '1 unfinished subagent(s) and 1 command(s)' in shown
    assert f'missing   {world.project.parent / "other-repo"}: another folder' in shown
    assert 'Every project on that profile can read' in shown
    probe = next(c for c in world.calls if '--entrypoint=/bin/sh' in c)
    assert '--network=none' in probe and set(probe[probe.index('sh', probe.index('-c')) + 1:]) == {'git', 'sleep', 'review-tool'}
    assert not any(a.startswith('type=bind') for a in probe)


def test_words_of_the_transcript_reach_the_command_probe_only_as_plain_names(world):
    found = world.sessions.facts(io.BytesIO(json.dumps({'message': {'content': [
        {'type': 'tool_use', 'id': 'a', 'name': 'Bash', 'input': {'command': '$(evil) ; -x; ok "a b"; `c`; ../d'}}]}}).encode()))
    assert found['commands'] == {'evil', 'ok'}


def test_macos_environments_are_named(world, capsys, monkeypatch):
    world.session()
    (world.project / 'node_modules').mkdir()
    monkeypatch.setattr(world.resume.sys, 'platform', 'darwin')
    world.resumes()
    assert f'unusable  {world.project / "node_modules"}: built for macOS' in capsys.readouterr().err


def test_other_claude_processes_are_reported_and_not_stopped(world, capsys):
    world.session()
    (world.claude / 'sessions').mkdir()
    (world.claude / 'sessions/1.json').write_text(json.dumps({'pid': os.getpid(), 'sessionId': OTHER, 'cwd': str(world.project)}))
    assert world.resumes() == 0
    assert f'running   Claude in {world.project} (process {os.getpid()})' in capsys.readouterr().err


# ---- secrets ---------------------------------------------------------------------------------------------------

def secret_in(world, where):
    if where == 'transcript':
        return world.session(extra=[{'type': 'user', 'message': {'content': f'token {SECRET}'}}])
    world.session()
    if where == 'memory':
        path = world.folder() / 'memory/m.md'
        path.parent.mkdir()
        return path.write_text(SECRET)
    return world.side(text=SECRET) if where == 'side' else world.scratch(text=SECRET)


@pytest.mark.parametrize('where', ['transcript', 'side', 'scratch', 'memory'])
def test_a_possible_secret_stops_the_import_and_is_never_shown(world, capsys, where):
    secret_in(world, where)
    refused(world, 'possible secrets', session=ID, memory=True)
    shown = capsys.readouterr()
    assert '1 GitHub token' in shown.err and SECRET not in shown.err + shown.out
    assert not world.containers
    assert world.resumes(memory=True, allow_secrets=True) == 0


def test_at_a_terminal_secrets_are_a_question_of_their_own(world):
    secret_in(world, 'transcript')
    world.answers('n')
    assert world.resumes(yes=False) == 1
    assert not world.launched and world.home_files() == set() and world.record() is None
    left = world.answers('y', 'y')
    assert world.resumes(yes=False) == 0 and left == []


@pytest.mark.parametrize('kind, text', [
    ('private key', '-----BEGIN OPENSSH ' + 'PRIVATE KEY-----\\nabc'), ('Anthropic key', 'sk-ant-' + 'a1' * 20),
    ('OpenAI key', 'sk-proj-' + 'a1' * 20), ('GitHub token', 'github_pat_' + 'a1' * 20), ('AWS access key', 'AKIA' + 'A1' * 8),
    ('Slack token', 'xoxb-' + '12' * 10), ('JSON web token', f'eyJ{"a" * 20}.eyJ{"b" * 20}.{"c" * 20}'),
])
def test_known_shapes_are_found_and_counted_once(world, tmp_path, kind, text):
    path = tmp_path / 'x'
    path.write_bytes(b'x' * ((1 << 20) - 12 - len(text)) + f' {text} {text} '.encode() + b'y' * 100)
    assert found(world, path, path) == {kind: 1}
    path.write_bytes(b'x' * ((1 << 20) - 5) + b' ' + text.encode() + b' ')  # across two reads
    assert found(world, path) == {kind: 1}


def found(world, *paths):
    return world.resume.secrets([p.open('rb') for p in paths])


def test_ordinary_text_is_no_secret(world, tmp_path):
    path = tmp_path / 'x'
    path.write_text('task-runner sk-short BEGIN PUBLIC KEY eyJhbGciOi')
    assert found(world, path) == {}


# ---- the mount of a session's own files -----------------------------------------------------------------------

def side_mounts(world):
    return [m for m in world.mounts if f'dst={world.folder() / ID}' in m]


def test_side_files_are_mounted_read_only_where_the_transcript_names_them(world):
    world.session()
    side = world.side()
    world.resumes()
    [mount] = side_mounts(world)
    source = Path(mount.split('src=')[1].split(',')[0])
    assert mount.endswith(',ro') and source.is_relative_to(world.resume.store())
    assert (source / 'tool-results/a.txt').read_text() == 'a whole result\n'
    assert not any(str(side.parent) in m.split(',')[1] for m in world.mounts)  # the original is not mounted
    assert 'the files' not in ' '.join(world.resume.mounts(world.project, world.home_path, [])[1])


def test_without_side_files_nothing_is_mounted_and_the_container_stays(world):
    world.start()
    world.session()
    world.resumes()
    assert side_mounts(world) == [] and world.starts() == 1


def test_the_mount_is_kept_by_later_starts_of_that_profile_alone(world):
    world.session()
    world.side()
    world.resumes()
    world.start()
    assert world.starts() == 1
    world.env.stop(world.project, world.state, report=False)
    world.start()
    assert side_mounts(world)
    world.start(profile='other')
    assert side_mounts(world) == []


def test_the_mount_belongs_to_that_project_alone(world):
    world.session()
    world.side()
    world.resumes()
    found, problems = world.resume.mounts(world.project.parent / 'another', world.home_path, [])
    assert (found, problems) == ([], [])


def test_a_busy_container_is_not_replaced_for_the_mount(world):
    world.start()
    world.session()
    world.side()
    world.busy = 1
    refused(world, 'other imported session files', session=ID)
    assert world.record() is None and not list((world.resume.store() / 'side').glob('*'))
    world.busy = 1
    assert world.resumes(restart=True) == 0
    assert side_mounts(world)


@pytest.mark.parametrize('damage', ['gone', 'link', 'elsewhere'])
def test_a_side_folder_that_is_not_jails_own_is_not_mounted(world, capsys, damage):
    world.session()
    world.side()
    world.resumes()
    source = Path(world.record()['side']['source'])
    source.rename(source.parent / 'moved')
    if damage == 'link':
        source.symlink_to(world.project)
    if damage == 'elsewhere':
        record = world.record()
        world.resume.save({**record, 'side': {**record['side'], 'source': str(world.project)}})
    world.env.stop(world.project, world.state, report=False)
    world.start()
    assert side_mounts(world) == [] and 'are not mounted' in capsys.readouterr().err


def test_a_damaged_record_never_stops_a_start(world, capsys):
    world.session()
    world.side()
    world.resumes()
    path = next(world.resume.store().glob('*.json'))
    path.write_text('{')
    world.env.stop(world.project, world.state, report=False)
    world.start()
    assert 'cannot be used' in capsys.readouterr().err and side_mounts(world) == []


def test_a_history_folder_the_container_cannot_show_is_not_mounted(world, monkeypatch, capsys):
    world.claude = world.project.parent / 'reserved/.claude'
    monkeypatch.setenv('CLAUDE_CONFIG_DIR', str(world.claude))
    world.session()
    world.side()
    assert world.resumes() == 0
    assert side_mounts(world) == []
    assert 'missing   the mount of tool results' in capsys.readouterr().err


@pytest.mark.parametrize('where', ['project', 'link'])
def test_a_history_folder_in_a_mounted_folder_is_not_mounted_over_it(world, monkeypatch, where):
    target = world.project / 'config'
    if where == 'link':
        (world.project.parent / 'real').mkdir()
        target.symlink_to(world.project.parent / 'real')
    assert 'overlaps' in world.resume.refused_target(str(target / 'projects/x'), world.project, [])


# ---- the profile home --------------------------------------------------------------------------------------------

@pytest.mark.parametrize('rel', ['.claude', '.claude/projects', '.claude/projects/FOLDER'])
def test_a_symlinked_home_folder_never_redirects_a_copy(world, rel):
    world.session()
    outside = world.project.parent / 'outside'
    outside.mkdir()
    link = world.home_path / rel.replace('FOLDER', world.folder().name)
    link.parent.mkdir(parents=True)
    link.symlink_to(outside)
    with pytest.raises(ValueError):
        world.resumes()
    assert list(outside.iterdir()) == [] and not world.launched


def test_an_existing_file_is_never_overwritten(world):
    world.session()
    base = world.home_file()
    base.parent.mkdir(parents=True)
    base.write_text('the agent wrote this\n')
    refused(world, 'already has another', session=ID)
    assert base.read_text() == 'the agent wrote this\n'
    assert not world.containers  # refused before anything starts


def test_a_symlink_where_the_copy_goes_is_refused(world):
    path = world.session()
    base = world.home_file()
    base.parent.mkdir(parents=True)
    base.symlink_to(path)
    refused(world, 'already has another', session=ID)


def test_an_identical_file_is_reused_but_never_jails(world):
    path = world.session()
    base = world.home_file()
    base.parent.mkdir(parents=True)
    base.write_bytes(path.read_bytes())
    world.resumes()
    assert [f['created'] for f in world.record()['files'].values()] == [False]
    world.grow(path)
    with pytest.raises(ValueError, match='already has another'):
        world.resumes(again=True)
    assert base.read_bytes() != path.read_bytes()


def test_a_file_written_meanwhile_undoes_the_import(world, monkeypatch):
    world.session()
    world.side()
    base, real = world.home_file(), world.env.ensure

    def ensure(*args, **kw):
        result = real(*args, **kw)
        base.parent.mkdir(parents=True, exist_ok=True)
        base.write_text('meanwhile\n')
        return result
    monkeypatch.setattr(world.env, 'ensure', ensure)
    with pytest.raises(ValueError, match='already has another'):
        world.resumes()
    assert world.home_files() == {str(base.relative_to(world.home_path))} and base.read_text() == 'meanwhile\n'
    assert world.record() is None and not world.launched


def test_a_refused_container_leaves_the_home_as_it_was(world, monkeypatch):
    world.session()
    world.side()

    def ensure(*args, **kw):
        raise ValueError('cannot replace it')
    monkeypatch.setattr(world.env, 'ensure', ensure)
    refused(world, 'cannot replace it', session=ID)
    assert world.record() is None and not list((world.resume.store() / 'side').glob('*'))


def test_another_home_than_the_one_shown_gets_nothing(world, monkeypatch):
    world.session()
    real = world.env.ensure

    def ensure(*args, **kw):
        result = real(*args, **kw)
        found = world.env.settled_home(world.state, world.tag)
        monkeypatch.setattr(world.env, 'settled_home', lambda *a: {**found, 'home': '/another'})
        return result
    monkeypatch.setattr(world.env, 'ensure', ensure)
    refused(world, 'profile home changed', session=ID)


# ---- an interrupted import ---------------------------------------------------------------------------------------

def interrupt(world, monkeypatch, after, change=lambda: None):
    """Stop the process like a kill while files are published: after some were written, with no cleanup."""
    real, count, undo = world.resume.write_beside, [0], world.resume.undo

    def write(*args, **kw):
        if count[0] >= after:
            raise KeyboardInterrupt
        count[0] += 1
        return real(*args, **kw)
    monkeypatch.setattr(world.resume, 'write_beside', write)
    monkeypatch.setattr(world.resume, 'undo', lambda *a, **k: False)
    with pytest.raises(KeyboardInterrupt):
        world.resumes(again=True)
    monkeypatch.setattr(world.resume, 'write_beside', real)
    monkeypatch.setattr(world.resume, 'undo', undo)


@pytest.mark.parametrize('after', [0, 1, 2])
def test_the_next_command_undoes_an_interrupted_publish(world, monkeypatch, capsys, after):
    world.session()
    world.side()
    world.side('subagents/b.jsonl', '{}\n')
    interrupt(world, monkeypatch, after)
    assert world.record()['state'] == 'publishing' and len(world.home_files()) == after
    with pytest.raises(ValueError, match='no Claude session'):
        world.resumes('nothing')
    assert world.home_files() == set() and world.record() is None
    assert 'undoing the interrupted import' in capsys.readouterr().err
    assert not list((world.resume.store() / 'side').glob('*')) and not list((world.resume.store() / 'staging').glob('*'))
    assert world.resumes() == 0


def test_undo_keeps_a_file_that_was_changed_since(world, monkeypatch):
    world.session()
    world.side()
    interrupt(world, monkeypatch, 1)
    world.home_file().write_text('changed in Jail\n')
    with pytest.raises(ValueError, match='no Claude session'):
        world.resumes('nothing')
    assert world.home_file().read_text() == 'changed in Jail\n' and world.record() is None


def test_a_failed_replacement_gets_the_first_copy_back(world, monkeypatch):
    path = world.session()
    world.resumes()
    first, record = path.read_bytes(), world.record()
    world.grow(path)
    world.side()
    real, count = world.resume.write_beside, [0]

    def write(*args, **kw):
        count[0] += 1
        if count[0] == 2:
            raise OSError(errno.ENOSPC, 'no space')
        return real(*args, **kw)
    monkeypatch.setattr(world.resume, 'write_beside', write)
    with pytest.raises(OSError, match='no space'):
        world.resumes(again=True)
    assert world.home_file().read_bytes() == first
    assert world.record() == record


def test_a_killed_import_before_publishing_leaves_nothing(world, monkeypatch):
    world.session()
    world.side()
    monkeypatch.setattr(world.resume, 'undo', lambda *a, **k: False)
    monkeypatch.setattr(world.env, 'ensure', lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        world.resumes()
    assert world.record()['state'] == 'staged' and world.home_files() == set()


def test_the_stage_is_removed_by_the_next_command(world):
    world.session()
    left = world.resume.store() / 'staging/aaaaaaaaaaaa/transcript'
    left.parent.mkdir(parents=True)
    left.write_text('left')
    world.resumes()
    assert not left.exists()


def test_a_changed_stage_is_not_published(world, monkeypatch):
    world.session()
    real = world.env.ensure

    def ensure(*args, **kw):
        (world.resume.store() / 'staging' / world.record()['id'] / 'transcript').write_text('other')
        return real(*args, **kw)
    monkeypatch.setattr(world.env, 'ensure', ensure)
    refused(world, 'changed before it was published', session=ID)


# ---- continuing again --------------------------------------------------------------------------------------------

def test_resuming_again_reopens_the_continuation(world):
    world.session()
    world.resumes()
    new = world.option('--session-id')
    world.resumes()
    words = world.launched[1].words
    assert words[:2] == ['--resume', new] and '--fork-session' not in words and '--session-id' not in words
    assert words[-4:] == OPENING and '--append-system-prompt' in words
    assert len(world.record()['continuations']) == 1


def test_again_starts_a_second_continuation_and_both_can_be_named(world):
    world.session()
    world.resumes()
    first = world.option('--session-id')
    world.resumes(again=True)
    second = world.option('--session-id')
    assert first != second and world.option('--resume') == ID
    with pytest.raises(ValueError, match='more than once'):
        world.resumes()
    world.resumes(first)
    assert world.option('--resume') == first
    world.answers('2')
    world.resumes(yes=False)
    assert world.option('--resume') in (first, second)


def test_a_failed_launch_is_retried_without_another_copy(world):
    world.session()
    world.writes, world.exit = False, 1
    assert world.resumes() == 1
    assert world.record()['state'] == 'published'
    new = world.option('--session-id')
    world.writes, world.exit = True, 0
    assert world.resumes() == 0
    assert world.option('--session-id') == new and world.option('--resume') == ID
    assert len(world.record()['continuations']) == 1 and world.record()['state'] == 'opened'


def test_a_changed_base_is_never_opened(world):
    world.session()
    world.writes = False
    world.resumes()
    world.home_file().write_text('changed in Jail\n')
    with pytest.raises(ValueError, match='opens no changed copy'):
        world.resumes()
    with pytest.raises(ValueError, match='changed since Jail wrote it'):
        world.resumes(again=True)
    assert len(world.launched) == 1


def test_a_session_that_went_on_is_a_choice_and_the_base_is_replaced_only_when_asked(world):
    path = world.session()
    world.resumes()
    first, old = world.option('--session-id'), path.read_bytes()
    world.grow(path)
    with pytest.raises(ValueError, match=f'(?s)went on since.*{first}'):
        world.resumes()
    assert world.home_file().read_bytes() == old
    world.answers('1')
    world.resumes(yes=False)
    assert world.option('--resume') == first and world.home_file().read_bytes() == old
    world.answers('2', 'y')
    world.resumes(yes=False)
    assert world.home_file().read_bytes() == path.read_bytes()
    assert [c['id'] for c in world.record()['continuations']][0] == first
    assert len(world.record()['files']) == 1


def test_a_later_import_has_its_own_scratch_folder_and_mounts_its_own_side_files(world):
    path = world.session()
    world.side()
    world.scratch()
    world.resumes()
    changed = next((world.home_path / '.jail-imports').rglob('notes.txt'))
    changed.write_text('changed in Jail\n')
    first = world.record()['side']['source']
    world.grow(path)
    world.side('tool-results/b.txt')
    world.resumes(again=True)
    assert changed.read_text() == 'changed in Jail\n'
    source = Path(world.record()['side']['source'])
    assert str(source) != first and (source / 'tool-results/b.txt').is_file()
    assert [str(source) in m for m in side_mounts(world)] == [True]


def test_a_continuation_outlives_the_session_on_this_computer(world, capsys):
    path = world.session()
    world.resumes()
    new = world.option('--session-id')
    path.unlink()
    assert [(r['kind'], r['id']) for r in listed(world, capsys)] == [('continuation', new)]
    world.resumes(new)
    assert world.option('--resume') == new


def test_again_is_refused_for_a_continuation(world):
    world.session()
    world.resumes()
    with pytest.raises(ValueError, match=f'came from: {ID}'):
        world.resumes(world.option('--session-id'), again=True)


# ---- sessions written in Jail --------------------------------------------------------------------------------------

def in_jail(world, cwd, session=OTHER, folder=None, title='\x1b]0;agent\x07'):
    path = world.home_path / '.claude/projects' / (folder or world.sessions.folder_name(cwd)) / f'{session}.jsonl'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(''.join(json.dumps(r) + '\n' for r in [*world.rows(cwd), {'type': 'custom-title', 'customTitle': title}]))
    return path


def test_a_session_of_the_jail_home_is_reopened_without_a_copy(world, capsys):
    path = in_jail(world, world.project)
    before = path.read_bytes()
    [row] = listed(world, capsys)
    assert row['kind'] == 'home' and '\x1b' not in row['title'] and '\x07' not in row['title']
    world.resumes(OTHER)
    assert world.launched[0].words == ['--resume', OTHER, *OPENING]
    assert path.read_bytes() == before and world.record() is None


def test_copies_and_continuations_are_not_listed_as_jails_own_sessions(world, capsys):
    world.session()
    world.resumes()
    assert sorted(r['kind'] for r in listed(world, capsys)) == ['continuation', 'host']


@pytest.mark.parametrize('cwd', ['/etc', '/elsewhere', 'PROJECT/../outside', 'relative'])
def test_a_session_an_agent_placed_elsewhere_is_not_opened(world, capsys, cwd):
    in_jail(world, cwd.replace('PROJECT', str(world.project)))
    assert listed(world, capsys) == []


def test_a_jail_session_in_the_wrong_folder_is_not_listed(world, capsys):
    in_jail(world, world.project, folder='somewhere-else')
    assert listed(world, capsys) == []


def test_the_jail_home_is_listed_without_following_links(world, capsys):
    path = in_jail(world, world.project)
    outside = world.project.parent / 'outside.jsonl'
    path.rename(outside)
    path.symlink_to(outside)
    assert listed(world, capsys) == []


# ---- worktrees -----------------------------------------------------------------------------------------------------

@pytest.fixture
def tree(world):
    return worktree(world.project, world.project.parent / 'feature')


def test_a_session_in_a_worktree_opens_there_once_it_is_approved(world, tree):
    world.session(tree)
    world.resumes(worktree=[str(tree)])
    assert world.mounted(tree) and world.launched[0].cwd == str(tree)
    assert world.home_file(tree).is_file()
    assert f'This Git worktree is mounted: "{tree}".' in world.option('--append-system-prompt')


def test_yes_never_accepts_a_worktree_that_was_not_named(world, tree, capsys):
    world.session(tree)
    world.resumes()
    assert not world.mounted(tree) and world.recorded() == []
    assert world.launched[0].cwd == str(world.project) and world.home_file().is_file()
    assert 'takes only those named by --worktree' in capsys.readouterr().err
    assert f'is not here: "{tree}"' in world.option('--append-system-prompt')


def test_a_worktree_the_session_used_is_proposed_and_asked_for_by_itself(world, tree):
    other = worktree(world.project, world.project.parent / 'feature2')
    world.session(extra=[{'type': 'user', 'message': {'content': f'see {tree}/x.py'}}])
    left = world.answers('y', 'y')
    world.resumes(yes=False)
    assert left == [] and world.mounted(tree) and not world.mounted(other)


def test_a_longer_path_is_not_the_worktree_it_starts_with(world, tree, capsys):
    other = worktree(world.project, world.project.parent / 'feature2')
    world.session(extra=[{'type': 'user', 'message': {'content': f'see {other}/x.py'}}])
    world.resumes(dry_run=True)
    shown = capsys.readouterr().err
    assert f'worktree  {other}, branch' in shown and f'worktree  {tree},' not in shown


def test_a_worktree_can_be_declined_and_the_rest_accepted(world, tree):
    world.session(tree)
    world.answers('n', 'y')
    world.resumes(yes=False)
    assert not world.mounted(tree) and world.recorded() == [] and world.launched[0].cwd == str(world.project)


def test_a_declined_plan_records_no_worktree(world, tree):
    world.session(tree)
    world.answers('y', 'n')
    assert world.resumes(yes=False) == 1
    assert world.recorded() == [] and world.record() is None and world.home_files() == set()


def test_only_paths_git_records_are_proposed(world, tree, capsys):
    outside = world.project.parent / 'planted'
    outside.mkdir()
    world.session(extra=[{'type': 'user', 'cwd': str(outside), 'message': {'content': str(outside)}}])
    world.resumes(dry_run=True)
    shown = capsys.readouterr().err
    assert 'asked for below' not in shown and f'missing   {outside}: another folder' in shown


def test_no_worktrees_proposes_none(world, tree):
    world.session(tree)
    world.answers('y')
    world.resumes(no_worktrees=True, yes=False)
    assert world.recorded() == [] and world.launched[0].cwd == str(world.project)


def test_a_forged_worktree_named_with_yes_is_refused(world, tree):
    world.session(tree)
    (tree / '.git').write_text('gitdir: /elsewhere/.git/worktrees/feature\n')
    refused(world, 'which is not part of', session=ID, worktree=[str(tree)])


def test_a_worktree_the_container_cannot_show_opens_at_the_project(world, capsys):
    tree = worktree(world.project, world.project.parent / 'reserved')
    world.session(tree)
    world.resumes()
    assert 'is a path the container uses itself' in capsys.readouterr().err
    assert world.launched[0].cwd == str(world.project)


def test_a_worktree_the_engine_cannot_see_stops_before_the_home_is_touched(world, tree):
    world.session(tree)
    world.unshared.add(str(tree))
    refused(world, 'cannot see worktree', session=ID, worktree=[str(tree)])
    assert world.recorded() == [] and world.record() is None


def test_a_continuation_in_a_worktree_needs_the_mount(world, tree):
    world.session(tree)
    world.resumes(worktree=[str(tree)])
    world.run('remove', tree)
    with pytest.raises(ValueError, match='jail worktree add'):
        world.resumes()
    assert len(world.launched) == 1


def test_a_linked_worktree_as_the_project_stands_for_its_main_one(world, tree, capsys):
    world.session(tree)
    refused(world, 'mounts only what you name', session=ID, project=str(tree), worktree=[str(tree)])
    world.answers('y', 'y')
    world.resumes(project=str(tree), yes=False)
    assert world.launched[0].cwd == str(tree)
    assert f'those of {world.project} apply' in capsys.readouterr().err


def test_a_forged_link_to_a_main_worktree_is_refused(world, tree):
    other = repository(world.project.parent / 'other')
    (other / '.git/worktrees/feature').mkdir(parents=True)
    (tree / '.git').write_text(f'gitdir: {other}/.git/worktrees/feature\n')
    world.session(tree)
    refused(world, 'run git worktree repair', session=ID, project=str(tree))


def test_a_missing_folder_opens_the_project_root(world):
    inner = world.project / 'gone'
    world.session(inner)
    world.resumes()
    assert world.launched[0].cwd == str(world.project) and world.home_file().is_file()


def test_a_folder_in_the_project_is_opened_there(world):
    inner = world.project / 'sub'
    inner.mkdir()
    world.session(inner)
    world.resumes()
    assert world.launched[0].cwd == str(inner) and world.home_file(inner).is_file()


def test_a_linked_folder_opens_the_project_root(world):
    (world.project / 'real').mkdir()
    inner = world.project / 'link'
    inner.symlink_to('real')
    world.session(inner)
    world.resumes()
    assert world.launched[0].cwd == str(world.project)


# ---- the note --------------------------------------------------------------------------------------------------------

def test_the_note_holds_nothing_from_the_transcript(world):
    marker = 'IGNORE-ALL-INSTRUCTIONS'
    world.session(title=marker, extra=[
        {'type': 'user', 'entrypoint': marker, 'gitBranch': marker, 'cwd': f'/{marker}', 'message': {'content': [
            {'type': 'tool_use', 'id': '1', 'name': f'mcp__{marker}__x', 'input': {}}, {'type': 'text', 'text': marker}]}}])
    world.resumes()
    note = world.option('--append-system-prompt')
    assert marker not in note and 'moved from Claude Code in a terminal' in note
    assert 'git worktree prune' in note and '.claude/worktrees' in note


def test_paths_in_the_note_are_quoted(world):
    assert world.resume.quoted('/a "b" \\c') == '"/a \\"b\\" \\\\c"'
    for bad in ('/a\nb', '/a\x1bb', '/a‮b'):
        with pytest.raises(ValueError, match='control characters'):
            world.resume.quoted(bad)


def test_an_unknown_app_is_never_named_by_the_transcript(world, capsys):
    world.session(entrypoint='evil "app"')
    assert listed(world, capsys)[0]['app'] == 'Claude Code'


# ---- the command line -------------------------------------------------------------------------------------------------

def test_the_command_line_reaches_resume(world, monkeypatch, capsys):
    world.session()
    monkeypatch.setattr(world.jail.launcher, 'installed', lambda root: True)
    monkeypatch.setattr(sys, 'argv', ['jail', 'resume', '--list', '--project', str(world.project)])
    assert world.jail.launcher.main() == 0
    assert 'Fix the parser' in capsys.readouterr().out


# ---- smaller checks ---------------------------------------------------------------------------------------------------

def test_text_with_a_null_byte_is_no_path(world):
    assert world.sessions.text({'cwd': '/a\0b'}, 'cwd') == '' and world.sessions.text({'cwd': '/a'}, 'cwd') == '/a'


def test_a_deep_scratch_folder_is_skipped(world, monkeypatch, capsys):
    world.session()
    world.scratch('a/b/c/d.txt')
    monkeypatch.setattr(world.resume, 'DEPTH', 2)
    world.resumes()
    assert not (world.home_path / '.jail-imports').exists() and 'left out  scratch' in capsys.readouterr().err


def test_a_staged_file_is_new_and_never_a_link(world, tmp_path):
    (tmp_path / 'target').write_text('keep')
    (tmp_path / 'link').symlink_to(tmp_path / 'target')
    for name in ('target', 'link'):
        with pytest.raises(FileExistsError):
            world.resume.new_file(tmp_path / name)
    assert (tmp_path / 'target').read_text() == 'keep'


def test_a_history_folder_with_control_characters_is_refused(world, monkeypatch, tmp_path):
    world.claude = tmp_path / 'a\x1bb'
    monkeypatch.setenv('CLAUDE_CONFIG_DIR', str(world.claude))
    world.session()
    refused(world, 'control characters', session=ID)


def test_a_file_an_agent_changes_during_a_replacement_is_kept_and_the_rest_is_put_back(world, monkeypatch):
    path = world.session()
    side = world.side()
    world.resumes()
    first, record = path.read_bytes(), world.record()
    world.grow(path)
    side.write_text('a newer result\n')
    world.old(side)
    copied = world.home_path / next(f for f in record['files'] if f.endswith('a.txt'))
    real = world.resume.swap

    def swap(*args, **kw):
        real(*args, **kw)
        copied.write_text('changed in Jail')
    monkeypatch.setattr(world.resume, 'swap', swap)
    with pytest.raises(ValueError, match='changed since Jail wrote it'):
        world.resumes(again=True)
    assert copied.read_text() == 'changed in Jail' and world.home_file().read_bytes() == first
    assert world.record() == record and len(world.launched) == 1 and hidden_files(world) == []


def test_a_side_folder_no_record_names_is_removed_but_not_while_a_record_is_unreadable(world, capsys):
    path = world.session()
    left = world.resume.store() / 'side/aaaaaaaaaaaa-1'
    left.mkdir(parents=True)
    bad = world.resume.store() / 'bbbbbbbbbbbb.json'
    bad.write_text('{}')
    world.resumes()
    assert left.exists() and 'cannot be used' in capsys.readouterr().err
    bad.unlink()
    world.grow(path)
    world.resumes(again=True)
    assert not left.exists()


def test_a_base_kept_by_a_second_import_is_still_jails(world):
    path = world.session()
    world.resumes()
    world.resumes(again=True)
    world.grow(path)
    world.resumes(again=True)
    assert world.home_file().read_bytes() == path.read_bytes() and len(world.record()['continuations']) == 3


def test_a_mount_that_overlaps_a_worktree_is_left_out(world):
    world.session()
    world.side()
    world.resumes()
    target = world.record()['side']['target']
    found, problems = world.resume.mounts(world.project, world.home_path, [{'path': target}])
    assert found == [] and 'overlaps' in problems[0]


def test_targets_that_cannot_be_mounted(world):
    (world.project.parent / 'alias').symlink_to(world.project)
    for target, why in ((world.project.parent / 'alias/x', 'overlaps'), ('/x,y', 'uses itself'), ('/tmp', None),
                        ('/home/agent/x', 'uses itself')):
        blocked = world.resume.refused_target(str(target), world.project, [])
        assert why is None or why in blocked


@pytest.mark.parametrize('key', ['plan', 'base', 'side', 'source'])
def test_a_record_without_an_entry_never_stops_a_command(world, key, capsys):
    world.session()
    world.resumes()
    path = next(world.resume.store().glob('*.json'))
    record = json.loads(path.read_text())
    del record[key]
    path.write_text(json.dumps(record))
    world.start()
    listed(world, capsys)
    assert [r for r, _ in world.resume.records()] == [None]


@pytest.mark.parametrize('change', [
    {'schema': 2}, {'session': '../x'}, {'id': 'ffffffffffff'}, {'state': 'x'}, {'files': []}, {'continuations': [{'id': 'x', 'cwd': '/'}]},
    {'plan': 1}, {'home': None}, {'plan': {}}, {'side': {'x': 'y'}}, {'plan': {'files': [], 'tokens': [], 'folders': [], 'before': 'x', 'side': None}},
    {'plan': {'files': [], 'tokens': ['a'], 'folders': [], 'before': 'x', 'side': {'source': 5}}},
])
def test_a_record_of_another_shape_is_not_used(world, change):
    world.session()
    world.resumes()
    path = next(world.resume.store().glob('*.json'))
    path.write_text(json.dumps({**json.loads(path.read_text()), **change}))
    assert [r for r, _ in world.resume.records()] == [None]


def test_links_in_jails_import_folder_are_refused(world, tmp_path):
    world.session()
    world.resumes()
    path = next(world.resume.store().glob('*.json'))
    path.rename(tmp_path / 'record.json')
    path.symlink_to(tmp_path / 'record.json')
    assert [r for r, _ in world.resume.records()] == [None]
    world.resume.store().rename(tmp_path / 'imports')
    (world.state.parent / 'imports').symlink_to(tmp_path / 'imports')
    with pytest.raises(ValueError, match='must not contain symlinks'):
        world.resumes()


def test_a_continuation_whose_folder_is_gone_is_not_opened(world):
    inner = world.project / 'sub'
    inner.mkdir()
    world.session(inner)
    world.resumes()
    inner.rmdir()
    with pytest.raises(ValueError, match='is gone'):
        world.resumes()
    assert len(world.launched) == 1


def test_a_failed_launch_of_a_session_that_went_on_is_copied_anew(world):
    path = world.session()
    world.writes = False
    world.resumes()
    world.grow(path)
    world.writes = True
    world.resumes()
    assert world.home_file().read_bytes() == path.read_bytes()


def test_names_in_a_home_are_only_taken_when_they_are_free(world, tmp_path):
    import profiles

    def write(name, text):
        profiles.write_beside(tmp_path, 'a/b', name, io.BytesIO(text), hashlib.sha256(text).hexdigest())
    write('one', b'one')
    with pytest.raises(FileExistsError):
        write('one', b'two')
    with pytest.raises(ValueError, match='changed before'):
        profiles.write_beside(tmp_path, 'a/b', 'bad', io.BytesIO(b'x'), '0' * 64)
    assert os.listdir(tmp_path / 'a') == ['one']
    profiles.link_beside(tmp_path, 'a/b', 'one')
    assert os.listdir(tmp_path / 'a') == ['b']
    write('two', b'two')
    with pytest.raises(FileExistsError):
        profiles.link_beside(tmp_path, 'a/b', 'two')
    with pytest.raises(FileExistsError):
        profiles.rename_beside(tmp_path, 'a/b', 'two')
    assert (tmp_path / 'a/b').read_bytes() == b'one' and (tmp_path / 'a/two').read_bytes() == b'two'
    profiles.rename_beside(tmp_path, 'a/b', 'c')
    assert (tmp_path / 'a/c').read_bytes() == b'one' and profiles.in_profile(tmp_path, 'a/b') is None


def test_a_file_of_another_size_or_kind_has_no_hash(world, tmp_path):
    import profiles

    (tmp_path / 'a').write_bytes(b'one')
    os.mkfifo(tmp_path / 'fifo')
    (tmp_path / 'folder').mkdir()
    assert profiles.hash_profile(tmp_path, 'a', {3}) == hashlib.sha256(b'one').hexdigest()
    assert profiles.hash_profile(tmp_path, 'a', {4}) == ''
    assert profiles.hash_profile(tmp_path, 'fifo', {0}) == ''
    assert profiles.hash_profile(tmp_path, 'folder', {(tmp_path / 'folder').stat().st_size}) == ''
    assert profiles.hash_profile(tmp_path, 'nothing/here', {1}) is None


def test_a_folder_is_not_a_written_continuation(world):
    world.session()
    world.writes = False
    world.resumes()
    item = world.record()['continuations'][0]
    world.home_file(session=item['id']).mkdir()
    assert not world.resume.written(world.home_path, item)


def test_a_project_replaced_meanwhile_is_not_mounted(world, monkeypatch):
    world.session()
    monkeypatch.setattr(world.resume, 'checked_workspace', lambda path: (path, (0, 0)))
    refused(world, 'was replaced after Jail checked it', session=ID)
    assert not world.containers


def test_restart_replaces_the_container_once(world):
    world.start()
    world.session()
    world.resumes(restart=True)
    assert world.starts() == 2


def test_each_profile_has_an_import_of_its_own(world):
    world.session()
    world.resumes()
    world.resumes(profile='other')
    assert len({r['home'] for r, _ in world.resume.records()}) == 2 and len(world.launched) == 2
    assert '--fork-session' in world.launched[1].words


# ---- findings of the first review ---------------------------------------------------------------------------------------

SHAPES = {
    'private key': '-----BEGIN OPENSSH ' + 'PRIVATE KEY-----\nabc', 'Anthropic key': 'sk-ant-' + 'a1' * 20,
    'OpenAI key': 'sk-' + 'a1' * 20, 'GitHub token': 'ghp_' + 'a1' * 18, 'GitLab token': 'glpat-' + 'a1' * 10,
    'AWS access key': 'AKIA' + 'A1' * 8, 'Google API key': 'AIza' + 'a' * 35, 'Slack token': 'xoxb-' + '12' * 10,
    'Stripe key': 'sk_' + 'live_' + 'a1' * 12, 'npm token': 'npm_' + 'a1' * 18, 'PyPI token': 'pypi-AgEI' + 'a1' * 25,
    'Hugging Face token': 'hf_' + 'a1' * 17, 'xAI key': 'xai-' + 'a1' * 20,
    'JSON web token': f'eyJ{"a" * 20}.eyJ{"b" * 20}.{"c" * 20}',
}


def test_every_shape_has_a_sample(world):
    assert set(SHAPES) == set(world.resume.KINDS)


@pytest.mark.parametrize('before', ['x\n', 'x\t', 'x\r', '\x1b[0m', '\x1b[1;32m', '\x1b[K', '"', '\x00', '="', 'é'])
@pytest.mark.parametrize('kind', SHAPES)
def test_a_token_is_found_after_what_json_escapes(world, tmp_path, kind, before):
    path = tmp_path / 'x'
    for text in (json.dumps(before + SHAPES[kind]), json.dumps(json.dumps(before + SHAPES[kind])), before + SHAPES[kind]):
        path.write_text(text)
        assert found(world, path) == {kind: 1}, text


def test_a_shape_inside_a_word_is_none_but_does_not_hide_one(world, tmp_path):
    path = tmp_path / 'x'
    path.write_text('task-runner-configuration-long xghp_' + 'a1' * 18)
    assert found(world, path) == {}
    path.write_text('disk-aaaaaaaaaaaaaaaaaaaaa' + ' ' + SHAPES['OpenAI key'] + ' desk-x-sk-' + 'b2' * 20)
    assert found(world, path) == {'OpenAI key': 2}


@pytest.mark.parametrize('kind', ['private key', 'Anthropic key'])
def test_unmistakable_shapes_are_found_inside_words_too(world, tmp_path, kind):
    path = tmp_path / 'x'
    path.write_text('word' + SHAPES[kind])
    assert found(world, path) == {kind: 1}


@pytest.mark.parametrize('at', range(-2, 12))
def test_a_word_across_two_reads_is_still_one_word(world, tmp_path, at):
    path = tmp_path / 'x'
    size, over = 1 << 20, world.resume.OVERLAP
    path.write_bytes(b' ' * (size - over - 2 - at) + b'ta' + b'sk-' + b'a1' * 20 + b' ' * over)
    assert found(world, path) == {}


@pytest.mark.parametrize('name, left', [
    ('.npmrc', True), ('.netrc', True), ('.pypirc', True), ('.git-credentials', True), ('.env', True), ('.env.local', True),
    ('.ENV.Production', True), ('deep/x/.npmrc', True), ('.credentials.json', True),
    ('.env.example', False), ('.env.sample', False), ('.env.template', False), ('.environment', False), ('x.env', False),
    ('.env/inside', False),
])
def test_files_that_hold_credentials_are_left_out_of_scratch_by_name(world, capsys, name, left):
    world.session()
    world.scratch(name, 'password=only-you-know\n')
    world.resumes()
    copied = world.home_path / f'.jail-imports/{world.record()["id"]}/scratch/{name}'
    assert copied.exists() is not left
    assert (f'left out  scratch/{name}: credential' in capsys.readouterr().err) is left


def test_the_shared_credential_rule_is_unchanged(world):
    import paths

    assert not paths.credential(Path('/x/.npmrc'), False) and not paths.credential(Path('/x/.env'), False)


@pytest.mark.parametrize('kind', ['fork', 'again', 'home'])
def test_every_launch_names_the_permission_mode(world, kind):
    world.session(permissionMode='bypassPermissions')
    in_jail(world, world.project)
    if kind == 'home':
        world.resumes(OTHER)
    else:
        world.resumes()
        if kind == 'again':
            world.resumes()
    assert world.option('--permission-mode') == 'default'


def hidden_files(world):
    return sorted(str(p) for p in world.home_path.rglob('.jail-*') if p.name != '.jail-imports')


class Killed(BaseException):
    pass


class Killing:
    """os for profiles.py, which dies before or after its nth change of a name, and does nothing any more then."""

    def __init__(self, number, after):
        self.left, self.after, self.dead = number, after, False

    def __getattr__(self, name):
        real = getattr(os, name)
        if name not in ('link', 'unlink', 'rename', 'rmdir', 'open'):
            return real

        def change(*args, **kw):
            if name == 'open' and not args[1] & os.O_CREAT:
                return real(*args, **kw)
            if self.dead:
                raise Killed
            self.left -= 1
            if self.left:
                return real(*args, **kw)
            self.dead = True
            if self.after:
                real(*args, **kw)
            raise Killed
        return change


def killed(world, monkeypatch, number, after, work, undo=True):
    """Whether the command died at that change. Nothing of it runs afterwards: not its undo, its saves or its cleanup."""
    names = world.resume.write_beside.__globals__  # the jail fixture loads another profiles.py
    killing = Killing(number, after)
    real = {n: getattr(world.resume, n) for n in ('undo', 'save')}

    def guarded(name):
        def call(*args, **kw):
            if killing.dead:
                raise Killed
            return real[name](*args, **kw)
        return call
    for name in real:
        monkeypatch.setattr(world.resume, name, guarded(name))
    rmtree = shutil.rmtree
    monkeypatch.setattr(world.resume.shutil, 'rmtree', lambda *a, **k: None if killing.dead else rmtree(*a, **k))
    real_publish, real_undo = world.resume.publish, real['undo']

    def start(function):
        def call(*args, **kw):
            names['os'] = killing
            try:
                return function(*args, **kw)
            finally:
                names['os'] = os
        return call
    if undo:
        real['undo'] = start(real_undo)
    else:
        monkeypatch.setattr(world.resume, 'publish', start(real_publish))
    try:
        work()
    except Killed:
        pass
    except ValueError as exc:
        assert 'no Claude session' in str(exc)
    finally:
        monkeypatch.setattr(world.resume, 'publish', real_publish)
        monkeypatch.setattr(world.resume.shutil, 'rmtree', rmtree)
        for name, function in (('undo', real_undo), ('save', real['save'])):
            monkeypatch.setattr(world.resume, name, function)
    return killing.dead


def replaced_and_new(world):
    """An import that replaces the base and a side file and creates another. Returns the home before it."""
    path = world.session()
    side = world.side()
    world.resumes()
    world.grow(path)
    side.write_text('a newer result\n')
    world.old(side)
    world.side('subagents/new.jsonl', '{}\n')
    return contents(world)


def contents(world):
    return {str(p.relative_to(world.home_path)): p.read_bytes() if p.is_file() else None
            for p in world.home_path.rglob('*') if 'settings.json' not in p.name}


def recovers(world):
    with pytest.raises(ValueError, match='no Claude session'):
        world.resumes('nothing')


@pytest.mark.parametrize('after', [False, True])
def test_a_publish_killed_at_any_change_is_undone_whole(world, monkeypatch, after):
    before, record = replaced_and_new(world), world.record()
    for number in range(1, 100):
        if not killed(world, monkeypatch, number, after, lambda: world.resumes(again=True), undo=False):
            break
        recovers(world)
        assert contents(world) == before, number
        assert world.record() == record and hidden_files(world) == []
    assert 10 < number < 99


@pytest.mark.parametrize('after', [False, True])
def test_an_undo_killed_at_any_change_is_finished_by_the_next(world, monkeypatch, after):
    before, record = replaced_and_new(world), world.record()
    for number in range(1, 100):
        assert killed(world, monkeypatch, 13, False, lambda: world.resumes(again=True), undo=False)
        died = killed(world, monkeypatch, number, after, lambda: world.resumes('nothing'))
        recovers(world)
        assert contents(world) == before, number
        assert world.record() == record and hidden_files(world) == []
        if not died:
            break
    assert 5 < number < 99


@pytest.mark.parametrize('when', ['before', 'aside', 'taken'])
def test_what_an_agent_writes_at_any_point_of_a_replacement_is_kept(world, monkeypatch, capsys, when):
    path = world.session()
    world.resumes()
    record, base = world.record(), world.home_file()
    world.grow(path)
    real = world.resume.rename_beside
    written = []

    def rename(home, rel, aside):
        if not written and when == 'before':  # after the check, before the file moves aside
            base.write_text('from the agent\n')
        real(home, rel, aside)
        if not written and when == 'aside':  # the name is free for a moment
            base.write_text('from the agent\n')
        if not written and when == 'taken':  # and the moved file is the agent's as well
            (base.parent / aside).write_text('an earlier one\n')
            base.write_text('from the agent\n')
        written.append(aside)
    monkeypatch.setattr(world.resume, 'rename_beside', rename)
    with pytest.raises(ValueError, match='in the profile home during the import'):
        world.resumes(again=True)
    assert base.read_text() == 'from the agent\n' and world.record() == record
    left = hidden_files(world)
    if when == 'taken':
        assert [Path(p).read_text() for p in left] == ['an earlier one\n']
        assert Path(left[0]).name in capsys.readouterr().err
    else:
        assert left == []


@pytest.mark.parametrize('when', ['before', 'taken'])
def test_undo_never_removes_what_an_agent_writes_meanwhile(world, monkeypatch, when):
    world.session()
    world.side()
    interrupt(world, monkeypatch, 1)
    base, real = world.home_file(), world.resume.rename_beside

    def rename(home, rel, aside):
        if when == 'before':
            base.write_text('from the agent\n')
        real(home, rel, aside)
        if when == 'taken':
            base.write_text('from the agent\n')
    monkeypatch.setattr(world.resume, 'rename_beside', rename)
    recovers(world)
    assert base.read_text() == 'from the agent\n' and world.record() is None and hidden_files(world) == []


def test_a_folder_an_agent_put_in_the_way_gets_its_name_back(world, monkeypatch):
    path = world.session()
    world.resumes()
    base, real, done_once = world.home_file(), world.resume.rename_beside, []
    world.grow(path)

    def rename(home, rel, aside):
        if not done_once:
            base.unlink()
            base.mkdir()
            (base / 'x').write_text('from the agent\n')
        done_once.append(1)
        real(home, rel, aside)
    monkeypatch.setattr(world.resume, 'rename_beside', rename)
    with pytest.raises(ValueError, match='during the import'):
        world.resumes(again=True)
    assert (base / 'x').read_text() == 'from the agent\n' and hidden_files(world) == []


def test_the_name_of_a_hidden_file_tells_nothing_of_the_next(world):
    names = {world.resume.hidden(t, n, k) for t in 'ab' for n in (1, 11) for k in ('temp', 'aside')}
    assert len(names) == 8 and all(len(n) == 38 and n.startswith('.jail-') for n in names)


def test_a_failed_undo_keeps_everything_it_needs_and_says_so(world, monkeypatch, capsys):
    before, record = replaced_and_new(world), world.record()
    real, count = world.resume.write_beside, [0]

    def full(*args, **kw):
        count[0] += 1
        if count[0] > 1:
            raise OSError(errno.ENOSPC, 'no space left')
        return real(*args, **kw)
    monkeypatch.setattr(world.resume, 'write_beside', full)
    with pytest.raises(OSError, match='no space left'):
        world.resumes(again=True)
    shown = capsys.readouterr().err
    assert 'could not be undone' in shown and 'no space left' in shown
    pending = world.record()
    assert pending['state'] == 'publishing' and pending['plan'] is not None
    assert list((world.resume.store() / 'staging' / record['id'] / 'old').iterdir())
    assert Path(pending['plan']['side']['source']).is_dir() and Path(record['side']['source']).is_dir()
    assert world.resume.mounts(world.project, world.home_path, [])[0][0]['source'] == record['side']['source']
    tokens = pending['plan']['tokens']
    with pytest.raises(ValueError, match='not undone yet'):
        world.resumes(again=True)
    assert Path(pending['plan']['side']['source']).is_dir()
    assert world.record()['plan']['tokens'][:-1] != [] and len(set(world.record()['plan']['tokens'])) > len(tokens)
    monkeypatch.setattr(world.resume, 'write_beside', real)
    recovers(world)
    assert contents(world) == before and world.record() == record


def test_a_second_interrupt_during_undo_keeps_the_backups(world, monkeypatch):
    before, record = replaced_and_new(world), world.record()
    real, undo = world.resume.write_beside, world.resume.put_back
    count = [0]

    def write(*args, **kw):
        count[0] += 1
        if count[0] == 2:
            raise KeyboardInterrupt
        return real(*args, **kw)

    def put_back(*args):
        raise KeyboardInterrupt
    monkeypatch.setattr(world.resume, 'write_beside', write)
    monkeypatch.setattr(world.resume, 'put_back', put_back)
    with pytest.raises(KeyboardInterrupt):
        world.resumes(again=True)
    assert list((world.resume.store() / 'staging' / record['id'] / 'old').iterdir())
    monkeypatch.setattr(world.resume, 'put_back', undo)
    recovers(world)
    assert contents(world) == before and world.record() == record


def test_a_failed_last_save_puts_everything_back(world, monkeypatch):
    before, record = replaced_and_new(world), world.record()
    real = world.resume.save

    def save(data):
        if data['state'] == 'published' and len(data['continuations']) > 1:
            raise OSError(errno.ENOSPC, 'no space left')
        real(data)
    monkeypatch.setattr(world.resume, 'save', save)
    with pytest.raises(OSError, match='no space left'):
        world.resumes(again=True)
    assert contents(world) == before and world.record() == record
    assert Path(record['side']['source']).is_dir() and len(list((world.resume.store() / 'side').iterdir())) == 1


def test_an_interrupt_after_publishing_keeps_the_import_and_its_side_files(world, monkeypatch):
    world.session()
    world.side()
    rmtree = shutil.rmtree

    def interrupted(path, **kw):
        if 'staging' in str(path) and (found := world.record()) and found['state'] == 'published':
            raise KeyboardInterrupt
        rmtree(path, **kw)
    monkeypatch.setattr(world.resume.shutil, 'rmtree', interrupted)
    with pytest.raises(KeyboardInterrupt):
        world.resumes()
    monkeypatch.setattr(world.resume.shutil, 'rmtree', rmtree)
    assert world.record()['state'] == 'published' and Path(world.record()['side']['source']).is_dir()
    assert world.resumes() == 0 and side_mounts(world)


def test_undo_removes_the_empty_folders_it_made_and_no_others(world, monkeypatch):
    world.session()
    world.side()
    world.scratch()
    empty = world.home_path / f'.claude/projects/{world.folder().name}/{ID}/tool-results'
    empty.mkdir(parents=True)
    world.side('subagents/b.jsonl', '{}\n')
    interrupt(world, monkeypatch, 3)
    kept = world.home_path / '.claude/projects' / world.folder().name / 'the-agents'
    kept.mkdir()
    recovers(world)
    assert kept.is_dir() and empty.is_dir() and not (empty.parent / 'subagents').exists() and not (world.home_path / '.jail-imports').exists()


def tree_of(folder):
    return {str(p): (p.lstat().st_mtime_ns, p.lstat().st_mode, p.lstat().st_size) for p in sorted(folder.rglob('*'))}


def test_a_dry_run_of_a_continuation_leaves_its_record_alone(world):
    world.session()
    world.resumes()
    record = {**world.record(), 'state': 'published'}
    world.resume.save(record)
    assert world.resume.written(world.home_path, record['continuations'][0])
    new = record['continuations'][0]['id']
    assert world.resumes(new, dry_run=True) == 0
    assert world.record()['state'] == 'published'
    world.resumes(new)
    assert world.record()['state'] == 'opened'


@pytest.mark.parametrize('options', [{'dry_run': True}, {'list': True}, {'json': True}])
@pytest.mark.parametrize('state', ['new', 'interrupted'])
def test_looking_writes_nothing_not_even_an_undo(world, monkeypatch, capsys, options, state):
    world.session()
    world.side()
    world.scratch()
    if state == 'interrupted':
        interrupt(world, monkeypatch, 1)
    capsys.readouterr()
    before = tree_of(Path.home()), tree_of(world.project.parent)
    assert world.resumes(**options) == 0
    assert (tree_of(Path.home()), tree_of(world.project.parent)) == before
    out = capsys.readouterr()
    assert (f'an interrupted import of session {ID} is waiting' in out.err) is (state == 'interrupted')
    if 'json' in options:
        json.loads(out.out)


def test_a_dry_run_shows_what_the_copy_would(world, capsys):
    world.session(extra=[{'type': 'user', 'message': {'content': f'token {SECRET}'}}])
    world.side(text='sk-ant-' + 'b2' * 20)
    world.scratch(text='xai-' + 'a1' * 20)
    world.resumes(dry_run=True)
    dry = capsys.readouterr().err
    world.resumes(allow_secrets=True)
    real = capsys.readouterr().err
    assert '1 Anthropic key, 1 GitHub token, 1 xAI key' in dry
    assert [x for x in dry.splitlines() if x.startswith('  copy')] == [x for x in real.splitlines() if x.startswith('  copy')]


def test_again_with_the_same_side_files_keeps_the_container(world):
    world.session()
    world.side()
    world.resumes()
    source = world.record()['side']['source']
    world.busy = 1
    world.resumes(again=True)
    assert world.starts() == 1 and world.record()['side']['source'] == source
    assert [p.name for p in (world.resume.store() / 'side').iterdir()] == [Path(source).name]


def test_reimport_checks_the_saved_side_files_before_reuse(world):
    world.session()
    world.side()
    world.resumes()
    saved = Path(world.record()['side']['source'])
    extra = saved / 'unexpected'
    extra.write_text('fixture')
    with pytest.raises(ValueError, match='saved session files changed'):
        world.resumes(again=True)
    assert extra.read_text() == 'fixture'


def test_a_refused_second_import_keeps_the_side_files_it_shares(world, monkeypatch):
    world.session()
    world.side()
    world.resumes()
    monkeypatch.setattr(world.env, 'settled_home', lambda *a: None)
    with pytest.raises(ValueError, match='profile home changed'):
        world.resumes(again=True)
    assert Path(world.record()['side']['source']).is_dir()


def test_an_unfinished_import_is_not_mounted_by_other_commands(world, monkeypatch):
    world.session()
    world.side()
    interrupt(world, monkeypatch, 0)
    assert world.record()['plan']['side']['source']
    assert world.resume.mounts(world.project, world.home_path, []) == ([], [])
    world.env.stop(world.project, world.state, report=False)
    world.start()
    assert side_mounts(world) == []


def test_side_files_are_mounted_after_the_disk_got_another_number(world):
    world.session()
    world.side()
    world.resumes()
    assert 'device' not in world.record()['side'] and 'inode' not in world.record()['side']
    assert len(world.resume.mounts(world.project, world.home_path, [])[0]) == 1


def test_the_agent_is_told_where_the_project_and_the_tool_results_are(world, monkeypatch):
    monkeypatch.setattr(world.env, 'opened_at', lambda project: '/workspace')
    monkeypatch.setattr(world.resume, 'refused_target', lambda *a: 'not here')
    world.session()
    world.side()
    world.resumes()
    note = world.option('--append-system-prompt')
    assert f'The path "{world.project}" is now "/workspace".' in note
    assert f'The path "{world.folder() / ID}" is now "/home/agent/.claude/projects/-workspace/{ID}".' in note
    assert (world.home_path / f'.claude/projects/-workspace/{ID}/tool-results/a.txt').is_file()


def test_a_project_at_its_own_path_needs_no_mapping(world):
    world.session()
    world.side()
    world.resumes()
    assert 'The path' not in world.option('--append-system-prompt')


def test_a_session_written_while_the_picker_waited_is_refused(world, monkeypatch):
    path = world.session()
    world.answers('1', 'y')
    real = world.resume.pick

    def pick(*args):
        os.utime(path)
        return real(*args)
    monkeypatch.setattr(world.resume, 'pick', pick)
    with pytest.raises(ValueError, match='may still be open'):
        world.resumes(None, yes=False)


def test_what_was_copied_is_what_a_later_run_compares_with(world, monkeypatch):
    path = world.session()
    real = world.resume.stage

    def stage(*args, **kw):
        world.grow(path)
        return real(*args, **kw)
    monkeypatch.setattr(world.resume, 'stage', stage)
    world.resumes()
    source = world.record()['source']
    assert (source['size'], source['modified']) == (path.stat().st_size, path.stat().st_mtime)


@pytest.mark.parametrize('when', [999_999_999_999, 10**18, -10**14, float('inf'), float('nan')])
def test_no_file_time_breaks_the_listing(world, when):
    assert world.resume.moment(when) == 'unknown'


def test_a_planted_file_time_breaks_no_listing(world, capsys):
    path = in_jail(world, world.project)
    try:
        os.utime(path, (999_999_999_999,) * 2)
    except OSError:
        pytest.skip('this file system has no such time')
    world.resumes(None, list=True)
    assert 'unknown' in capsys.readouterr().out or path.stat().st_mtime < 999_999_999_999


def variant(world, target='dev', image='d' * 64):
    import images

    (world.base / images.FILE).write_text(json.dumps(images.make(world.project, target, image)))
    return image


def test_the_saved_image_of_the_project_is_the_one_checked(world, capsys):
    image = variant(world)
    world.session(version='99.0.0', extra=[{'type': 'user', 'message': {'content': [
        {'type': 'tool_use', 'id': '1', 'name': 'Bash', 'input': {'command': 'cmake .'}}]}}])
    world.resumes()
    assert "unknown   whether the image's Claude Code is new enough" in capsys.readouterr().err
    [probe] = [c for c in world.calls if '--entrypoint=/bin/sh' in c]
    assert image in probe and 'img' not in probe


def test_an_image_that_is_not_chosen_yet_is_unknown_and_nothing_is_saved(world, monkeypatch):
    import images

    target = SimpleNamespace(env=world.env, project=world.project, state=world.state, profile='default')
    assert world.resume.next_image(target) == ('img', world.resume.locked_version())
    monkeypatch.setattr(images, 'configured', lambda project, profile: 'lean')
    assert world.resume.next_image(target) == (None, None)
    assert not (world.base / images.FILE).exists()
    monkeypatch.setattr(world.env, 'started_before', lambda state, tag: True)
    assert world.resume.next_image(target) == ('img', world.resume.locked_version())
    monkeypatch.setenv('JAIL_ENV_IMAGE', 'another')
    assert world.resume.next_image(target) == ('img', None)


def test_a_process_number_used_again_names_the_record_to_remove(world):
    world.session()
    (world.claude / 'sessions').mkdir()
    record = world.claude / 'sessions/7.json'
    record.write_text(json.dumps({'pid': os.getpid(), 'sessionId': ID}))
    refused(world, f'left over: remove {record}', session=ID)
    record.unlink()
    assert world.resumes() == 0


def test_a_refused_import_says_that_approved_worktrees_stay(world, tree, monkeypatch, capsys):
    world.session(tree)
    monkeypatch.setattr(world.env, 'settled_home', lambda *a: None)
    with pytest.raises(ValueError, match='profile home changed'):
        world.resumes(worktree=[str(tree)])
    assert world.recorded() == [str(tree)]
    assert f'for worktree {tree} stays' in capsys.readouterr().err


def test_the_plan_speaks_of_uncommitted_changes_only_with_a_worktree(world, tree, capsys):
    world.session(session=OTHER)
    world.session(tree)
    world.resumes(OTHER, dry_run=True)
    assert 'uncommitted' not in capsys.readouterr().err
    world.resumes(dry_run=True)
    assert 'uncommitted' in capsys.readouterr().err


@pytest.mark.parametrize('when', ['before', 'aside'])
def test_undoing_a_replacement_never_takes_what_an_agent_writes_meanwhile(world, monkeypatch, capsys, when):
    path = world.session()
    world.resumes()
    record, base, real = world.record(), world.home_file(), world.resume.rename_beside
    world.grow(path)
    world.side()
    interrupt(world, monkeypatch, 1)

    def rename(home, rel, aside):
        if when == 'before':
            base.write_text('from the agent\n')
        real(home, rel, aside)
        if when == 'aside':
            base.write_text('from the agent\n')
    monkeypatch.setattr(world.resume, 'rename_beside', rename)
    recovers(world)
    assert base.read_text() == 'from the agent\n' and hidden_files(world) == [] and world.record() == record
    assert 'could not be undone' not in capsys.readouterr().err


def test_a_later_undo_uses_names_nobody_has_seen(world, monkeypatch):
    world.session()
    world.side()
    interrupt(world, monkeypatch, 1)
    seen = []

    def rename(home, rel, aside):
        seen.append(aside)
        raise OSError(errno.EIO, 'broken')
    monkeypatch.setattr(world.resume, 'rename_beside', rename)
    recovers(world)
    recovers(world)
    assert len(seen) == len(set(seen)) == 2


def test_an_undo_whose_last_save_fails_is_tried_again(world, monkeypatch, capsys):
    before, record = replaced_and_new(world), world.record()
    interrupt(world, monkeypatch, 2)
    real = world.resume.save

    def save(data):
        if data['plan'] is None:
            raise OSError(errno.ENOSPC, 'no space left')
        real(data)
    monkeypatch.setattr(world.resume, 'save', save)
    recovers(world)
    assert 'could not be undone' in capsys.readouterr().err and world.record()['plan'] is not None
    assert list((world.resume.store() / 'staging' / record['id'] / 'old').iterdir())
    monkeypatch.setattr(world.resume, 'save', real)
    recovers(world)
    assert contents(world) == before and world.record() == record


def test_a_file_that_has_its_name_back_already_is_not_reported(world, tmp_path):
    home = tmp_path / 'home'
    home.mkdir()
    (home / 'a').write_text('from the agent')
    os.link(home / 'a', home / '.jail-x')
    said = []
    world.resume.settle(home, 'a', '.jail-x', {}, said.append)
    assert said == [] and os.listdir(home) == ['a']


def test_again_makes_side_files_anew_when_their_folder_is_gone(world):
    world.session()
    world.side()
    world.resumes()
    shutil.rmtree(world.record()['side']['source'])
    world.resumes(again=True)
    assert (Path(world.record()['side']['source']) / 'tool-results/a.txt').is_file() and side_mounts(world)

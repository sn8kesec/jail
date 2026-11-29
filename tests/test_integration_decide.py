"""The scheduled integration run's decision (.github/scripts/integration_decide.py): it may only save a run that
already passed on main's head commit, recently, and any doubt means "run"."""
import datetime
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('integration_decide', ROOT / '.github/scripts/integration_decide.py')
decide = importlib.util.module_from_spec(spec)
spec.loader.exec_module(decide)

NOW = datetime.datetime(2026, 10, 23, 6, 17, tzinfo=datetime.timezone.utc)
HEAD, OLD = 'a' * 40, 'b' * 40


def job(sha, conclusion, days_ago):
    return {'sha': sha, 'conclusion': conclusion, 'completed_at': NOW - datetime.timedelta(days=days_ago)}


def test_a_head_that_passed_recently_is_not_tested_again():
    run, reason = decide.should_run([job(HEAD, 'success', 1), job(OLD, 'success', 3)], HEAD, NOW, 7)
    assert not run and 'passed' in reason


def test_a_head_never_tested_is_tested():
    assert decide.should_run([job(OLD, 'success', 1)], HEAD, NOW, 7)[0]


def test_a_newer_failure_after_a_success_on_the_same_commit_is_tested_again():
    for ending in ('failure', 'cancelled', 'timed_out'):
        run, reason = decide.should_run([job(HEAD, 'success', 2), job(HEAD, ending, 1)], HEAD, NOW, 7)
        assert run and ending in reason


def test_skipped_jobs_are_not_test_runs():
    # A skipped job (a no-op night, a draft) neither counts as a pass nor resets the weekly clock.
    run, _ = decide.should_run([job(HEAD, 'skipped', 0), job(HEAD, 'success', 8)], HEAD, NOW, 7)
    assert run
    assert decide.should_run([job(HEAD, 'skipped', 0)], HEAD, NOW, 7)[0]


def test_drift_is_tested_at_least_every_max_age_days():
    assert decide.should_run([job(HEAD, 'success', 7)], HEAD, NOW, 7)[0]
    assert not decide.should_run([job(HEAD, 'success', 6)], HEAD, NOW, 7)[0]
    assert decide.should_run([job(HEAD, 'success', 2)], HEAD, NOW, 1)[0]  # a shorter limit, as a dispatch can set


def test_unreadable_history_means_run(tmp_path):
    """No token scope, an unknown workflow, no network: all answer run, never skip."""
    out = tmp_path / 'output'
    env = {'HEAD_SHA': HEAD, 'REPOSITORY': 'o/r', 'GH_TOKEN': 'x', 'GITHUB_OUTPUT': str(out),
           'HISTORY_WORKFLOW': 'missing.yml', 'GITHUB_API_URL': 'http://127.0.0.1:9'}
    assert decide.main(env, now=NOW) is True
    assert out.read_text() == 'run=true\n'


def fake_api(monkeypatch, runs, jobs):
    """runs: the runs listed for the head commit, newest first (several pages when long); jobs: {run id: every
    attempt's jobs}. Like GitHub, it reports the real total_count but returns no results beyond the 1,000th."""
    def get(url, token):
        page = int(url.split('&page=')[1])
        if '/actions/workflows/' in url:
            assert f'branch=main&head_sha={HEAD}' in url
            return {'total_count': len(runs), 'workflow_runs': runs[:1000][(page - 1) * 100:page * 100]}
        assert 'filter=all' in url  # every attempt, not only the latest
        run = int(url.split('/jobs/')[1].split('?')[0])
        return {'total_count': len(jobs[run]), 'jobs': jobs[run][(page - 1) * 100:page * 100]}
    monkeypatch.setattr(decide, 'get', get)


def test_history_reads_every_attempt_of_every_run_of_the_head_commit(monkeypatch):
    """A re-run keeps the earlier attempt's failure, and a run on a later page still counts."""
    runs = [{'id': n, 'head_sha': HEAD, 'jobs_url': f'https://api/jobs/{n}'} for n in range(1, 103)]
    jobs = {n: [] for n in range(1, 103)}
    jobs[1] = [{'name': 'decide', 'conclusion': 'success', 'completed_at': '2026-10-22T06:18:00Z'},
               {'name': 'rootless-podman', 'conclusion': 'success', 'completed_at': '2026-10-22T06:33:00Z'}]
    fake_api(monkeypatch, runs, jobs)
    assert not decide.should_run(decide.history('o/r', 'integration.yml', 'x', HEAD, api='https://api'), HEAD, NOW, 7)[0]
    # The 102nd run, on the second page, failed later: it decides.
    jobs[102] = [{'name': 'rootless-podman', 'conclusion': 'failure', 'completed_at': '2026-10-22T09:00:00Z'}]
    assert decide.should_run(decide.history('o/r', 'integration.yml', 'x', HEAD, api='https://api'), HEAD, NOW, 7)[0]
    # A re-run of the failing run, still in progress: its first attempt's failure still counts.
    jobs[102].append({'name': 'rootless-podman', 'conclusion': None, 'completed_at': None})
    assert decide.should_run(decide.history('o/r', 'integration.yml', 'x', HEAD, api='https://api'), HEAD, NOW, 7)[0]


def test_history_past_githubs_cap_means_run(monkeypatch):
    """GitHub drops results beyond the 1,000th. Run 1 passed recently, but the 1,001st (dropped) failed, so
    history is incomplete, and that means run, not skip. At 999 runs it's complete, and run 1 decides."""
    env = {'HEAD_SHA': HEAD, 'REPOSITORY': 'o/r', 'GH_TOKEN': 'x', 'GITHUB_API_URL': 'https://api'}
    for count, expected in ((1001, True), (1000, True), (999, False)):
        runs = [{'id': n, 'head_sha': HEAD, 'jobs_url': f'https://api/jobs/{n}'} for n in range(1, count + 1)]
        jobs = {n: [] for n in range(1, count + 1)}
        jobs[1] = [{'name': 'rootless-podman', 'conclusion': 'success', 'completed_at': '2026-10-22T06:33:00Z'}]
        if count > 1000:
            jobs[count] = [{'name': 'rootless-podman', 'conclusion': 'failure', 'completed_at': '2026-10-22T09:00:00Z'}]
        fake_api(monkeypatch, runs, jobs)
        assert decide.main(env, now=NOW) is expected, count

"""Should the scheduled integration run test main? Used by the decide job in .github/workflows/integration.yml.

It answers "run" unless both of these hold:
- the latest real test attempt on main's head commit, a rootless-podman job that wasn't skipped, succeeded. A
  newer failed or cancelled attempt means "run" even if an older one passed. Every run of that commit is read,
  every page and every attempt (a re-run keeps the earlier attempt's failure), the current run's included;
- that success finished less than MAX_AGE_DAYS ago, so base-image and registry drift still show up when nothing
  changes. A no-op night is not a test run, so it can't push this back.

Any error reading Actions history also answers "run": this check may only ever save a run, never skip one it
can't justify. Runs with -I and the standard library only, with a token that can read Actions and nothing else.
"""

import datetime
import json
import os
import sys
import urllib.request

API = 'https://api.github.com'
JOB = 'rootless-podman'


def should_run(jobs, head, now, max_age_days):
    """(run, reason) from the rootless-podman jobs of main's runs: dicts with sha, conclusion and completed_at
    (an aware datetime, or None while unfinished)."""
    real = [j for j in jobs if j['conclusion'] not in (None, 'skipped') and j['completed_at']]
    on_head = sorted((j for j in real if j['sha'] == head), key=lambda j: j['completed_at'])
    if not on_head:
        return True, f'{head[:12]} has no test run yet'
    latest = on_head[-1]
    if latest['conclusion'] != 'success':
        return True, f'the latest test run of {head[:12]} ended {latest["conclusion"]}'
    age = now - latest['completed_at']
    if age >= datetime.timedelta(days=max_age_days):
        return True, f'{head[:12]} last passed {age.days} days ago (the limit is {max_age_days})'
    return False, f'{head[:12]} passed its latest test run, {age.days} days ago'


def get(url, token):
    request = urllib.request.Request(
        url, headers={'Authorization': f'Bearer {token}', 'Accept': 'application/vnd.github+json'}
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


CAP = 1000  # GitHub returns at most this many results of a filtered list, whatever its total_count


def pages(url, key, token):
    """Every item of a paginated list, or an error, which means "run", when the list is incomplete: fewer items
    than its total_count, or as many as GitHub's cap, beyond which results are silently dropped."""
    items, total = [], None
    for page in range(1, CAP // 100 + 2):
        reply = get(f'{url}&per_page=100&page={page}', token)
        total = reply.get('total_count', total)
        items += reply[key]
        if len(reply[key]) < 100:
            break
    if len(items) >= CAP or (total is not None and total > len(items)):
        raise ValueError(f'incomplete history at {url}: {len(items)} of {total} results')
    return items


def stamp(text):
    return datetime.datetime.fromisoformat(text.replace('Z', '+00:00')) if text else None


def history(repo, workflow, token, head, api=API):
    """The rootless-podman jobs of every attempt of every run of this workflow on main for the head commit."""
    jobs = []
    runs = pages(
        f'{api}/repos/{repo}/actions/workflows/{workflow}/runs?branch=main&head_sha={head}', 'workflow_runs', token
    )
    for run in runs:
        for job in pages(f'{run["jobs_url"]}?filter=all', 'jobs', token):
            if job['name'] == JOB:
                jobs.append(
                    {
                        'sha': run['head_sha'],
                        'conclusion': job['conclusion'],
                        'completed_at': stamp(job['completed_at']),
                    }
                )
    return jobs


def main(env=os.environ, now=None):
    head = env['HEAD_SHA']
    try:
        max_age = int(env.get('MAX_AGE_DAYS') or 7)
        jobs = history(
            env['REPOSITORY'],
            env.get('HISTORY_WORKFLOW') or 'integration.yml',
            env['GH_TOKEN'],
            head,
            api=env.get('GITHUB_API_URL') or API,
        )
        run, reason = should_run(jobs, head, now or datetime.datetime.now(datetime.timezone.utc), max_age)
    except Exception as exc:  # noqa: BLE001 - any doubt means test
        run, reason = True, f'Actions history could not be read ({type(exc).__name__}: {exc}), so testing'
    print(f'::notice title=integration decision::{"run" if run else "skip"}: {reason}')
    if env.get('GITHUB_OUTPUT'):
        with open(env['GITHUB_OUTPUT'], 'a') as out:
            out.write(f'run={"true" if run else "false"}\n')
    return run


if __name__ == '__main__':
    main()
    sys.exit(0)

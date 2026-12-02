"""The official workload images: the Containerfile stages, their inventories, the checks each one gets, and
`jail build --target`."""
import importlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from test_staged_install import Engine, jail  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
CONTAINERS = ROOT / 'containers'
VARIANTS = json.loads((CONTAINERS / 'build-images.json').read_text())['variants']


def stages():
    """{stage: (parent, its instructions)}: continuation lines joined, comments dropped."""
    found, name = {}, None
    text = (CONTAINERS / 'Containerfile').read_text().replace('\\\n', ' ')
    for line in text.splitlines():
        line = ' '.join(line.split())
        if line.startswith('FROM '):
            parent, name = re.fullmatch(r'FROM (\S+) AS (\S+)', line).groups()
            found[name] = (parent, [])
        elif name and line and not line.startswith('#'):
            found[name][1].append(line)
    return found


def chain(name):
    """Every instruction that makes a stage, its parents' first."""
    found = stages()
    if name not in found:
        return []
    parent, own = found[name]
    return chain(parent) + own


def locked(name):
    return {m[1].lower(): m[0] for m in re.finditer(r'^([\w.-]+)==.*(?:\n    .*)*', (CONTAINERS / name).read_text(), re.M)}


def test_the_published_variants_are_the_ones_the_containerfile_builds():
    assert set(VARIANTS) == {'env', 'lean', 'dev'} <= set(stages())
    assert list(stages())[-1] == 'env'  # what a build that names no target makes


@pytest.mark.parametrize('name', VARIANTS)
def test_a_variant_installs_the_inventories_it_lists(name):
    steps = chain(name)
    packages = [s.split()[1].removeprefix('containers/') for s in steps if s.startswith('COPY') and '-packages.txt' in s]
    locks = [s.split()[1].removeprefix('containers/') for s in steps if s.startswith('COPY') and '.lock /tmp' in s]
    assert packages == VARIANTS[name]['systemPackages'] and locks == [VARIANTS[name]['pythonLock']]
    for file in packages:
        assert any(f'xargs -a /tmp/{file} apt-get install' in s for s in steps)
        listed = (CONTAINERS / file).read_text().split()
        assert listed and len(listed) == len(set(listed))
        assert all(re.fullmatch(r'[a-z0-9][a-z0-9+.-]+', p) for p in listed)  # xargs takes every word as a package
    assert f'RUN pip install --no-cache-dir --require-hashes -r /tmp/{locks[0]}' in steps


def test_lean_differs_from_the_bundled_image_only_in_its_package_lists():
    lean = [s.replace('lean-packages.txt', 'system-packages.txt').replace('lean-requirements.lock', 'requirements.lock')
            for s in chain('lean-tools')]
    assert lean == chain('toolbox-tools')


def test_dev_only_adds_packages_to_the_bundled_image():
    parent, own = stages()['dev-tools']
    assert parent == 'toolbox-tools' and own[0].startswith('COPY containers/dev-packages.txt')
    assert own[1].startswith('RUN apt-get update && xargs -a /tmp/dev-packages.txt apt-get install') and len(own) == 2
    assert not set((CONTAINERS / 'dev-packages.txt').read_text().split()) & set(
        (CONTAINERS / 'system-packages.txt').read_text().split())


@pytest.mark.parametrize('name', ['lean', 'dev'])
def test_a_variant_gets_the_same_jail_files_and_startup_as_the_bundled_image(name):
    """Every step after the tools, in order. env is built on toolbox, so it switches user back to add its own."""
    toolbox, env = stages()['toolbox'][1], stages()['env'][1]
    assert toolbox[-2] == 'USER agent' and toolbox[-1].startswith('ENTRYPOINT') and env[0] == 'USER root'
    assert stages()[name][1] == toolbox[:-2] + env[1:]


def test_lean_python_packages_are_locked_exactly_as_in_the_bundled_image():
    full, lean = locked('requirements.lock'), locked('lean-requirements.lock')
    assert 0 < len(lean) < len(full)
    assert {n: full.get(n) for n in lean} == lean
    wanted = {re.split(r'[><=]', line)[0] for line in (CONTAINERS / 'lean-requirements.txt').read_text().split()}
    assert wanted <= set(lean)


@pytest.mark.parametrize('name', VARIANTS)
def test_the_image_check_covers_what_the_variant_lists(jail, monkeypatch, name):  # noqa: F811
    seen = []

    def docker(*args, check=True, timeout=None):
        seen.append(args)
        return subprocess.CompletedProcess(args, 0, stdout='[]\n', stderr='')
    monkeypatch.setattr(jail.validate, 'docker', docker)
    assert jail.validate.image('t', name, ROOT) == []
    want = json.loads(seen[-1][-1])
    assert want['harnesses'] == VARIANTS[name]['harnesses'] and want['tools'] == VARIANTS[name]['tools']
    assert want['modules'] == VARIANTS[name]['modules']
    assert {'claude', 'codex', 't3'} <= set(want['harnesses'])
    assert '/etc/codex/requirements.toml' in want['files'] and '/usr/sbin/sshd' in want['files']


@pytest.mark.parametrize('name, wanted', [('lean', 'lean-requirements.txt'), ('env', 'toolbox-requirements.txt'),
                                          ('dev', 'toolbox-requirements.txt')])
def test_the_image_check_imports_every_python_library_the_variant_asks_for(name, wanted):
    listed = {re.split(r'[><=]', line)[0] for line in (CONTAINERS / wanted).read_text().split()}
    imports = {'python-docx': 'docx', 'pyyaml': 'yaml', 'dnspython': 'dns'}
    assert set(VARIANTS[name]['modules']) == {imports.get(n, n) for n in listed - {'pip', 'setuptools', 'wheel'}}


def test_a_controller_from_before_the_variants_is_checked_as_it_was(jail, monkeypatch, tmp_path):  # noqa: F811
    """jail setup --from an older checkout validates that checkout's image with this version's checks."""
    shutil.copytree(CONTAINERS, tmp_path / 'containers', ignore=shutil.ignore_patterns('__pycache__'))
    path = tmp_path / 'containers/build-images.json'
    path.write_text(json.dumps({k: v for k, v in json.loads(path.read_text()).items() if k != 'variants'}))
    seen = []
    monkeypatch.setattr(jail.validate, 'docker', lambda *a, check=True, timeout=None: (
        seen.append(a), subprocess.CompletedProcess(a, 0, stdout='[]\n', stderr=''))[1])
    assert jail.validate.image('t', 'env', tmp_path) == []
    want = json.loads(seen[-1][-1])
    assert (want['harnesses'], want['tools'], want['modules']) == (['claude', 'codex'], [], [])


def test_the_probe_reports_a_missing_tool_and_a_harness_that_fails(tmp_path, jail):  # noqa: F811
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    for name, code in (('works', '[ "$1" = --version ]'), ('tool', '[ "$1" = version ]'), ('breaks', 'exit 3')):
        (bin_dir / name).write_text(f'#!/bin/sh\n{code}\n')
        (bin_dir / name).chmod(0o755)
    want = {'files': [], 'hashes': {}, 'root': str(tmp_path), 'harnesses': ['works', 'breaks', 'absent-harness'],
            'tools': ['tool version', 'absent-tool'], 'modules': ['json', 'absent_module']}
    run = subprocess.run([sys.executable, '-I', '-c', jail.validate.PROBE, json.dumps(want)], env={'PATH': str(bin_dir)},
                         capture_output=True, text=True, timeout=60)
    problems = json.loads(run.stdout.strip().splitlines()[-1])
    assert [p.partition(':')[0] for p in problems] == [
        'Python cannot import absent_module', 'breaks --version failed', 'absent-harness is not on PATH',
        'absent-tool is not on PATH']


def test_a_tool_that_hangs_is_reported_before_the_engine_call_ends(tmp_path, jail, monkeypatch):  # noqa: F811
    (tmp_path / 'hangs').write_text('#!/bin/sh\nexec /bin/sleep 30\n')
    (tmp_path / 'hangs').chmod(0o755)
    want = {'files': [], 'hashes': {}, 'root': str(tmp_path), 'harnesses': ['hangs'], 'tools': ['hangs version'],
            'seconds': 1}
    run = subprocess.run([sys.executable, '-I', '-c', jail.validate.PROBE, json.dumps(want)],
                         env={'PATH': str(tmp_path)}, capture_output=True, text=True, timeout=20)
    assert json.loads(run.stdout.strip().splitlines()[-1]) == ['hangs --version timed out', 'hangs version timed out']
    # The engine call outlasts the probe's own budget, and a call that still runs out is a problem, not a crash.
    limits = []

    def expire(*a, check=True, timeout=None):
        limits.append(timeout)
        raise subprocess.TimeoutExpired(a, timeout)
    monkeypatch.setattr(jail.validate, 'docker', expire)
    assert jail.validate.image('t', 'env', CONTAINERS.parent) == ['t: the check did not finish in 360 seconds']
    assert limits == [jail.validate.IMAGE_TIMEOUT] and limits[0] > 240


@pytest.fixture
def build(jail, monkeypatch):  # noqa: F811
    launcher = jail.launcher
    engine, built, problems = Engine(), [], []
    engine.tags.update({'localhost/jail:env': 'sha256:e', 'localhost/jail:lean': 'sha256:old'})

    def build_image(image, target='env', root=None):
        built.append((image, target))
        return engine.build(image, target, root)

    def check(tag, kind, root):
        # Nothing the operator can name has moved yet.
        assert engine.tags['localhost/jail:lean'] == 'sha256:old' and f'sha256:{tag}' in engine.tags.values()
        return [f'{kind} is broken'] if problems else []

    monkeypatch.setattr(launcher, 'engine', lambda: None)
    monkeypatch.setattr(launcher, 'docker', engine)
    monkeypatch.setattr(launcher, 'build_image', build_image)
    monkeypatch.setattr(launcher.validate, 'image', check)
    monkeypatch.setattr(launcher.hosttools, 'start', lambda *a: None)
    monkeypatch.setattr(importlib.import_module('images'), 'image_store', lambda: 'store')

    def run(*words):
        monkeypatch.setattr(sys, 'argv', ['jail', 'build', *words])
        return launcher.main()
    return type('Build', (), {'run': staticmethod(run), 'launcher': launcher, 'engine': engine, 'built': built, 'problems': problems})


@pytest.mark.parametrize('target', ['lean', 'dev'])
def test_a_variant_is_tagged_only_after_its_checks(build, target):
    assert build.run('--target', target) == 0
    (attempt, built_target), = build.built
    assert built_target == target and attempt not in build.engine.tags
    assert build.engine.tags[f'localhost/jail:{target}'] == '0001'
    images = importlib.import_module('images')
    assert images.builds()['store']['0001'] == {'target': target, 'startup': images.startup(ROOT)}
    assert build.engine.tags['localhost/jail:env'] == 'sha256:e'


def test_a_variant_that_fails_its_checks_leaves_every_tag_alone(build):
    before = dict(build.engine.tags)
    build.problems.append(True)
    with pytest.raises(ValueError, match='lean is broken'):
        build.run('--target', 'lean')
    assert build.engine.tags == before and not importlib.import_module('images').builds()


def test_a_build_whose_store_cannot_be_identified_never_starts(build, monkeypatch):
    def unknown():
        raise ValueError('cannot tell which image store')
    monkeypatch.setattr(importlib.import_module('images'), 'image_store', unknown)
    with pytest.raises(ValueError, match='cannot tell which image store'):
        build.run('--target', 'lean')
    assert build.built == []


def test_a_build_stays_on_the_store_it_is_recorded_for(build, monkeypatch):
    """Identifying the store pins the connection only inside an engine operation."""
    seen = []
    monkeypatch.setattr(importlib.import_module('images'), 'image_store',
                        lambda: seen.append(importlib.import_module('podman')._ENGINE_ROUTE.get()) or 'store')
    assert build.run('--target', 'lean') == 0
    assert seen == [()]


@pytest.mark.parametrize('target, image', [
    ('dev', 'localhost/jail:env'), ('dev', 'jail:env'), ('lean', 'localhost/jail:env-i0-aaa'),
    ('lean', 'localhost/jail:dev'), ('lean', 'jail:dev'), ('dev', 'jail:lean'),
    (None, 'localhost/jail:lean'), (None, 'jail:dev'), ('env', 'localhost/jail:dev')])
def test_an_official_tag_only_ever_names_its_own_target(build, target, image):
    before = dict(build.engine.tags)
    with pytest.raises(ValueError, match='names the official'):
        build.run(*(['--target', target] if target else []), '--image', image)
    assert build.built == [] and build.engine.tags == before


@pytest.mark.parametrize('target, image', [('lean', 'jail:lean'), ('dev', 'localhost/jail:dev'), ('env', 'jail:env')])
def test_a_target_can_be_built_under_its_own_official_name(build, target, image):
    assert build.run('--target', target, '--image', image) == 0 and image in build.engine.tags


def test_a_checkouts_environment_image_cannot_put_the_bundled_image_under_a_variants_tag(jail, monkeypatch):  # noqa: F811
    env = importlib.import_module('jail_env')
    monkeypatch.setattr(env, 'BUILD_TAG', 'localhost/jail:lean')
    monkeypatch.setattr(env, 'engine', lambda: pytest.fail('refused before the engine is used'))
    with pytest.raises(ValueError, match='names the official lean image'):
        env.main(['build'])


def test_a_first_start_never_builds_the_bundled_image_under_a_variants_tag(jail, monkeypatch, tmp_path):  # noqa: F811
    env = importlib.import_module('jail_env')
    project, state = tmp_path / 'p', tmp_path / 'share/jail/env-projects'
    project.mkdir()
    state.mkdir(parents=True)
    calls = []

    def docker(*args, check=True, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 1 if args[:2] == ('image', 'inspect') else 0, stdout='', stderr='')
    monkeypatch.setattr(env, 'docker', docker)
    monkeypatch.setattr(env, 'inspect', lambda name: None)
    for name in ('ensure_engine', 'refuse_legacy_roots', 'workspace', 'say'):
        monkeypatch.setattr(env, name, lambda *a, **k: None)
    monkeypatch.setattr(env, 'start', lambda *a, **k: pytest.fail('started'))
    monkeypatch.setattr(env, 'BUILD_TAG', 'localhost/jail:dev')
    monkeypatch.setattr(env, 'controller_image', lambda: 'localhost/jail:dev')
    with pytest.raises(ValueError, match='names the official dev image'):
        env.ensure(project, state)
    assert ('image', 'inspect', 'localhost/jail:dev') in calls and not [c for c in calls if c[0] == 'build']


@pytest.mark.parametrize('image, remedy', [('localhost/jail:lean', 'jail build --target lean'),
                                           ('jail:dev', 'jail build --target dev'), ('localhost/mine:1', 'jail setup')])
def test_a_missing_image_names_the_command_that_makes_it(build, image, remedy):
    build.engine.tags.clear()
    with pytest.raises(ValueError, match=f'not found; run {remedy}$'):
        build.launcher.ensure_image(image)


def test_a_variant_can_be_built_under_another_name(build):
    assert build.run('--target', 'lean', '--image', 'localhost/mine:1') == 0
    assert build.engine.tags['localhost/mine:1'] == '0001' and build.engine.tags['localhost/jail:lean'] == 'sha256:old'


def test_build_offers_every_published_variant_and_no_other_stage(build, capsys):
    with pytest.raises(SystemExit):
        build.run('--target', 'toolbox')
    offered = set(re.findall(r'\b[a-z]+\b', capsys.readouterr().err.split('choose from')[1]))
    assert offered == set(VARIANTS)

from pathlib import Path
from contextlib import contextmanager
import importlib.util
import json
import os
import pytest
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('jail_launcher',ROOT/'containers/launcher.py')
launcher=importlib.util.module_from_spec(spec);spec.loader.exec_module(launcher)


def test_selected_directory_is_writable_and_profile_state_is_stable(tmp_path,monkeypatch):
    """Prevent the empty/read-only workspace and competing project-volume regressions."""
    monkeypatch.setenv('ANTHROPIC_API_KEY','synthetic-secret-not-for-container')
    doc=launcher.plan('claude',tmp_path)
    service=doc['services']['agent']
    # The host-path alias depends on where the temporary directory lives (/tmp is reserved on Linux,
    # /private/var is not on macOS); test_host_path_alias_respects_reserved_paths covers both cases.
    opened=launcher.project_target(tmp_path.resolve())
    assert service['working_dir']==(opened or '/workspace')
    assert [(m['target'],m['read_only']) for m in service['volumes']]==[('/workspace',False),('/project',False)]+([(opened,False)] if opened else [])
    assert 'synthetic-secret-not-for-container' not in json.dumps(doc)
    assert doc['volumes']==launcher.plan('claude',tmp_path)['volumes']
    assert doc['volumes']!=launcher.plan('codex',tmp_path)['volumes']
    assert doc['volumes']!=launcher.plan('claude',tmp_path,profile='other')['volumes']
    assert all(v['external'] for v in doc['volumes'].values())


def test_host_path_alias_respects_reserved_paths():
    """Open ordinary host paths at the same path, but never shadow container system or Jail paths."""
    for host in ('/Users/someone/project','/private/var/folders/x/project','/home/someone/project','/tmpfoo','/workspaces/x'):
        assert launcher.project_target(Path(host))==host
    for reserved in ('/','/tmp','/tmp/project','/workspace/x','/home/agent','/home/agent/x','/run/x','/etc','/usr/local/x'):
        assert launcher.project_target(Path(reserved)) is None
    assert all(launcher.project_target(Path(r)) is None for r in launcher.RESERVED)


def test_explicit_inputs_remain_read_only_and_native_arguments_are_preserved(tmp_path):
    """Keep references immutable without making the selected working project read-only."""
    ref=tmp_path/'reference.txt';ref.write_text('synthetic')
    doc=launcher.plan('codex',tmp_path,inputs=[ref],arguments=['--help'])
    service=doc['services']['agent']
    assert [m['read_only'] for m in service['volumes'] if m['target']=='/inputs/0']==[True]
    assert not any(m['read_only'] for m in service['volumes'] if m['source']==str(tmp_path.resolve()))
    assert service['command']==['codex','--help']
    assert service['security_opt'][0].startswith('seccomp=')


def test_workspace_walk_does_not_open_directory_symlinks(tmp_path, monkeypatch):
    project = tmp_path / 'project'
    project.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    link = project / 'outside-link'
    link.symlink_to(outside, target_is_directory=True)
    original_open = os.open

    def guarded_open(path, *args, **kwargs):
        if Path(path).name in (link.name, outside.name):
            raise PermissionError('directory cannot be opened')
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(os, 'open', guarded_open)
    assert launcher.workspace(project) == project.resolve()


@pytest.mark.parametrize('nested', [False, True])
@pytest.mark.parametrize('vanished', [False, True])
def test_workspace_walk_refuses_a_changed_directory(tmp_path, monkeypatch, nested, vanished):
    project = (tmp_path / 'project').resolve()
    child = project / 'nested' if nested else project
    child.mkdir(parents=True)
    original_open = os.open

    def change_before_open(path, *args, **kwargs):
        if Path(path).name == child.name:
            child.rename(tmp_path / 'original')
            if not vanished:
                child.mkdir()
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(os, 'open', change_before_open)
    with pytest.raises(ValueError, match='was replaced while Jail checked it; retry the command') as err:
        launcher.workspace(project)
    assert str(child) in str(err.value)


def test_workspace_walk_names_an_unreadable_subdirectory(tmp_path, monkeypatch):
    child = tmp_path / 'first' / 'unreadable'
    child.mkdir(parents=True)
    original_open = os.open

    def guarded_open(path, *args, **kwargs):
        if Path(path).name == child.name:
            raise PermissionError('directory cannot be opened')
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(os, 'open', guarded_open)
    with pytest.raises(ValueError, match='make it readable or select a narrower project') as err:
        launcher.workspace(tmp_path)
    assert str(child.resolve()) in str(err.value)


def test_workspace_walk_allows_a_regular_file_to_disappear(tmp_path, monkeypatch):
    marker = tmp_path / 'temporary-file'
    marker.touch()
    original_scandir = os.scandir

    @contextmanager
    def disappearing_file_scan(fd):
        with original_scandir(fd) as entries:
            listed = list(entries)
            if any(entry.name == marker.name for entry in listed):
                marker.unlink()
            yield iter(listed)

    def scan(path):
        return disappearing_file_scan(path) if isinstance(path, int) else original_scandir(path)

    monkeypatch.setattr(os, 'scandir', scan)
    assert launcher.workspace(tmp_path) == tmp_path.resolve()
    assert not marker.exists()


def test_workspace_walk_refuses_a_nested_mount(tmp_path, monkeypatch):
    mounted = tmp_path / 'nested'
    mounted.mkdir()
    monkeypatch.setattr(os.path, 'ismount', lambda path: path == mounted.resolve())
    with pytest.raises(ValueError, match='Nested host mount is not supported'):
        launcher.workspace(tmp_path)


def test_one_sign_in_covers_every_project_but_scratch_and_profiles_stay_separate(tmp_path):
    """Home holds the native login, so it is keyed by tool and profile, not project."""
    one=tmp_path/'one';two=tmp_path/'two';one.mkdir();two.mkdir()
    a=launcher.plan('claude',one)['volumes'];b=launcher.plan('claude',two)['volumes']
    assert a['home']==b['home'] and a['scratch']!=b['scratch']
    assert a['home']!=launcher.plan('claude',one,profile='work')['volumes']['home']
    assert a['home']!=launcher.plan('codex',one)['volumes']['home']


def test_project_opens_at_its_host_path_unless_that_collides_with_the_container(tmp_path,monkeypatch):
    assert launcher.project_target(Path('/Users/example-user/src/app'))=='/Users/example-user/src/app'
    assert launcher.project_target(Path('/home/example-user/app'))=='/home/example-user/app'
    for reserved in ('/','/tmp/x','/usr/src/app','/home/agent/app','/workspace'):assert launcher.project_target(Path(reserved)) is None
    monkeypatch.setattr(launcher,'project_target',lambda project:'/Users/example-user/app')
    service=launcher.plan('claude',tmp_path,network='none')['services']['agent']
    assert service['working_dir']=='/Users/example-user/app'
    assert ('/Users/example-user/app',False) in [(m['target'],m['read_only']) for m in service['volumes']]
    assert service['environment']['JAIL']=='1' and service['environment']['JAIL_NETWORK']=='none'
    assert service['environment']['JAIL_PROJECT']==str(tmp_path.resolve())


def test_tool_name_is_shorthand_for_run(tmp_path,monkeypatch,capsys):
    monkeypatch.setattr(launcher.sys,'argv',['jail','claude',str(tmp_path),'--dry-run','--','--help'])
    assert launcher.main()==0
    assert json.loads(capsys.readouterr().out)['services']['agent']['command']==['claude','--help']


def test_containers_are_labelled_with_their_project_and_tool(tmp_path):
    labels=launcher.plan('codex',tmp_path,profile='work')['services']['agent']['labels']
    assert labels=={'jail.project':str(tmp_path.resolve()),'jail.tool':'codex','jail.profile':'work'}


def podman_ps(monkeypatch,rows):
    calls=[]
    def fake(*args,capture=True,check=True):
        calls.append(args)
        return launcher.subprocess.CompletedProcess(args,0,stdout=json.dumps(rows) if args[0]=='ps' else '')
    monkeypatch.setattr(launcher,'docker',fake)
    return calls


def test_ps_lists_running_containers(monkeypatch,capsys):
    podman_ps(monkeypatch,[{'Id':'x'*12,'Names':['jail-session-1-agent'],'Labels':{'jail.tool':'claude','jail.project':'/Users/example-user/app'},'StartedAt':1}])
    monkeypatch.setattr(launcher,'project_containers',lambda:[])
    assert launcher.ps()==0
    assert 'claude' in capsys.readouterr().out


def test_ps_lists_the_shared_project_container(monkeypatch,capsys):
    """jail claude/codex start a shared container that ps shows alongside one-off ones."""
    def fake(*args,capture=True,check=True):
        if args[0]=='ps' and 'label=io.jail.env-version' in args:out=[{'Id':'p'*12,'Names':['jail-env-abc'],'StartedAt':2}]
        elif args[0]=='ps':out=[]
        else:out=[{'Config':{'Env':['JAIL=1','JAIL_PROJECT=/Users/example-user/app']}}]
        return launcher.subprocess.CompletedProcess(args,0,stdout=json.dumps(out))
    monkeypatch.setattr(launcher,'docker',fake)
    assert launcher.ps()==0
    assert capsys.readouterr().out.split()==['project','/Users/example-user/app','(jail-env-abc)']


@pytest.mark.parametrize('bootstrap_bin_on_path', [False, True])
def test_setup_builds_the_one_jail_image_from_the_staged_snapshot(monkeypatch, tmp_path, bootstrap_bin_on_path):
    """One image serves the shared container, --temp runs and relays; it's built from the staged snapshot."""
    built, path_edits = [], []
    if bootstrap_bin_on_path:
        monkeypatch.setenv('JAIL_BOOTSTRAP_BIN_ON_PATH', '1')
    monkeypatch.setattr(launcher,'engine',lambda:None)
    monkeypatch.setattr(launcher,'build_image',lambda image,target='env',root=None:built.append((image,target,root)) or 0)
    monkeypatch.setattr(launcher,'link_command',lambda quiet=False:tmp_path);monkeypatch.setattr(launcher,'ensure_path',path_edits.append)
    monkeypatch.setattr(launcher,'podman_machine',lambda:None);monkeypatch.setattr(launcher,'check_vm',lambda:None)
    monkeypatch.setattr(launcher,'harden_podman_machine_subids',lambda *a,**k:False)
    snapshot=tmp_path/'snapshot'
    monkeypatch.setattr(launcher,'stage_controller',lambda source,allow_dirty=False:('abc',snapshot,True,{'url':None}))
    monkeypatch.setattr(launcher,'promote_snapshot',lambda name,stage:stage)
    monkeypatch.setattr(launcher.validate,'candidate',lambda root,tags:[])
    monkeypatch.setattr(launcher,'switch_controller',lambda name:[])
    monkeypatch.setattr(launcher,'docker',lambda *a,**k:launcher.subprocess.CompletedProcess(a,0,stdout='sha256:x\n'))
    assert launcher.setup(type('A',(),{'no_prompt':True})())==0
    assert path_edits == ([] if bootstrap_bin_on_path else [tmp_path])
    assert 'JAIL_BOOTSTRAP_BIN_ON_PATH' not in os.environ
    # Images come from the staged snapshot, never from the checkout, under one install attempt's tags.
    assert [(i.rsplit('-try',1)[0],t,r) for i,t,r in built]==[(launcher.snapshot_tags('abc',{'env':'x'})['env'].rsplit('-',1)[0],'env',snapshot)]  # one image since 7b


def podman_info(cpus,gib):
    return json.dumps({'host':{'cpus':cpus,'memTotal':int(gib*(1<<30))}})


def test_resource_profile_uses_the_whole_vm_except_a_reserve(fake_engine):
    """No CPU limit; memory is the VM minus 1 GiB so the VM can still recover from a runaway tool."""
    fake_engine.reply(stdout=podman_info(4,8))
    assert launcher.limits()=={'memory':7*(1<<30),'pids':4096}
    assert launcher.limit_args()==['--memory=7168m','--pids-limit=4096']
    assert not any('cpu' in a for a in launcher.limit_args())
    fake_engine.reply(stdout=podman_info(2,1.5))
    assert launcher.limits()['memory']==int(.75*(1<<30))


def test_resource_profile_override_is_validated(fake_engine):
    fake_engine.reply(stdout=podman_info(4,16))
    path=Path(launcher.RESOURCES_FILE).expanduser();path.parent.mkdir(parents=True)
    path.write_text(json.dumps({'reserve_gib':2,'pids':8192}))
    assert launcher.limits()=={'memory':14*(1<<30),'pids':8192}
    for bad in ({'cpus':2},{'pids':-1},{'pids':True},{'reserve_gib':'1'},[]):
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError,match='non-negative numbers'):launcher.resources()
    path.unlink();path.symlink_to(path.parent/'elsewhere.json')
    with pytest.raises(ValueError,match='regular file'):launcher.resources()


def test_setup_names_the_resize_command_only_for_a_small_mac_vm(fake_engine,monkeypatch,capsys):
    monkeypatch.setattr(launcher.platform,'system',lambda:'Darwin')
    fake_engine.reply(stdout=podman_info(4,1.9))
    launcher.check_vm()
    assert 'podman machine stop && podman machine set --cpus 4 --memory 8192 && podman machine start' in capsys.readouterr().err
    fake_engine.reply(stdout=podman_info(4,7.7))
    launcher.check_vm();assert capsys.readouterr().err==''
    monkeypatch.setattr(launcher.platform,'system',lambda:'Linux')
    fake_engine.reply(stdout=podman_info(1,1))
    launcher.check_vm();assert capsys.readouterr().err==''


def test_one_off_launch_applies_the_profile_limits(fake_engine,project,monkeypatch):
    """A --temp container gets the profile's memory and process limits, and no CPU limit."""
    fake_engine.reply(stdout=podman_info(4,8))
    monkeypatch.setattr(launcher,'engine',lambda:None);monkeypatch.setattr(launcher,'ensure_image',lambda image:None)
    monkeypatch.setattr(importlib.import_module('policy'),'pin_engine',lambda engine:('mac',None))
    # The engine answers every call with podman info here, so the check of running mounts is skipped.
    monkeypatch.setattr(launcher,'launch_gate',lambda sources,docker:open(os.devnull))
    monkeypatch.setattr(launcher,'start_relay',lambda session,project,profile=None,mode='relay',strict=False:('10.0.0.2','10.0.0.254'));monkeypatch.setattr(launcher,'stop_relay',lambda session:None)
    seen={}
    class Child:
        def __init__(self,command,**kw):seen['command']=command
        def wait(self,timeout=None):return 0
        def poll(self):return 0
    real=launcher.subprocess.Popen
    # Only the long-running container is replaced; other podman calls still reach the fake engine.
    monkeypatch.setattr(launcher.subprocess,'Popen',lambda command,**kw:Child(command) if '--entrypoint' in command else real(command,**kw))
    monkeypatch.setattr(launcher.sys,'argv',['jail','claude',str(project),'--temp'])
    assert launcher.main()==0
    command=seen['command']
    assert f'--memory={7*(1<<30)}' in command and '--pids-limit=4096' in command
    assert not any(w.startswith('--cpu') for w in command)
    assert command[command.index('--ip')+1]=='10.0.0.254'  # the one address its relay serves


def one_off(launcher,monkeypatch,project,*flags,fail_relay=False,calls=None):
    """Run a --temp launch against stubs; returns its plan and the relay calls."""
    calls=[] if calls is None else calls;seen={}
    monkeypatch.setattr(launcher,'engine',lambda:None);monkeypatch.setattr(launcher,'ensure_image',lambda image:None)
    monkeypatch.setattr(launcher,'limits',lambda:{'memory':1<<30,'pids':64})
    monkeypatch.setattr(launcher,'docker',lambda *a,**k:launcher.subprocess.CompletedProcess(a,0,stdout=''))
    real=launcher.run_args
    def capture(doc,name,extra=()):
        seen['plan']=doc;seen['argv']=real(doc,name,extra)
        return seen['argv']
    monkeypatch.setattr(launcher,'run_args',capture)
    def start(session,project,profile=None,mode='relay',strict=False):
        calls.append(('start',session))
        if fail_relay:raise ValueError('relay failed')
        return '10.89.0.2','10.89.0.254'
    monkeypatch.setattr(launcher,'start_relay',start);monkeypatch.setattr(launcher,'stop_relay',lambda session:calls.append(('stop',session)))
    class Child:
        def __init__(self,command,**kw):seen['command']=command
        def wait(self,timeout=None):return 0
        def poll(self):return 0
    monkeypatch.setattr(launcher.subprocess,'Popen',Child)
    monkeypatch.setattr(launcher.sys,'argv',['jail','claude',str(project),*flags])
    return launcher.main(),seen.get('plan'),calls


@pytest.mark.parametrize('flags',[['--temp'],['--input','README.md'],['--profile','x','--temp'],['--image','localhost/other'],['--settings-dir','.'],['--ca-file','README.md'],['--provider-env','README.md']])
def test_every_one_off_option_keeps_the_relay(flags,project,monkeypatch):
    """Mandatory regression 4: one-off launches used Podman's ordinary bridge, bypassing the allowlist."""
    monkeypatch.chdir(project)
    (project/'settings.json').write_text('{}')  # --settings-dir . needs a file to seed from
    code,doc,calls=one_off(launcher,monkeypatch,project,*flags)
    agent=doc['services']['agent']
    assert code==0 and agent['networks']=={'jail':{'ipv4_address':'10.89.0.254'}} and agent['extra_hosts']==['agent-proxy:10.89.0.2']
    session=calls[0][1]
    assert doc['networks']['jail']=={'name':session+'-net','external':True} and calls==[('start',session),('stop',session)]
    assert agent['environment']['HTTPS_PROXY']=='http://agent-proxy:3128' and 'network_mode' not in agent


def test_none_and_unrestricted_are_explicit_and_unrestricted_says_so(project,monkeypatch,capsys):
    code,doc,calls=one_off(launcher,monkeypatch,project,'--network','none')
    assert doc['services']['agent']['network_mode']=='none' and calls==[] and 'networks' not in doc
    code,doc,calls=one_off(launcher,monkeypatch,project,'--network','unrestricted')
    assert calls==[] and 'networks' not in doc and 'HTTPS_PROXY' not in doc['services']['agent']['environment']
    assert 'bypassing the relay allowlist' in capsys.readouterr().err
    with pytest.raises(ValueError,match='relay, open, none or unrestricted'):
        launcher.plan('claude',project,network='host')


def test_relay_failure_cleans_up_and_never_falls_back_to_open_network(project,monkeypatch):
    calls=[]
    with pytest.raises(ValueError,match='relay failed'):
        one_off(launcher,monkeypatch,project,'--temp',fail_relay=True,calls=calls)
    assert [c[0] for c in calls]==['start','stop'] and calls[0][1]==calls[1][1]


def test_relay_sidecar_is_constrained_and_labelled_for_its_session(fake_engine,monkeypatch):
    monkeypatch.setattr(importlib.import_module('policy'),'pin_engine',lambda engine:('mac',None))
    monkeypatch.setattr(importlib.import_module('podman'),'default_route',lambda run:())
    # One reply serves both questions: the relay's address (inspect) and the internal subnet (network inspect).
    fake_engine.reply(stdout=json.dumps([{'NetworkSettings':{'Networks':{'jail-session-abc-net':{'IPAddress':'10.89.0.7'}}},
                                          'subnets':[{'subnet':'10.89.0.0/24','gateway':'10.89.0.1'}]}]))
    assert launcher.start_relay('jail-session-abc',Path('/p'))==('10.89.0.7','10.89.0.254')
    made=[c for c in fake_engine.calls if c[1] in ('network','run')]  # without the question which engine this is
    create,egress,run=made[0],made[2],made[3]
    assert create[:4]==['podman','network','create','--internal'] and '--disable-dns' in create
    # Its own way out, not Podman's shared default network, and it serves the agent's pinned address only.
    assert egress[:3]==['podman','network','create'] and egress[-1]=='jail-session-abc-out' and '--internal' not in egress
    assert '--network=jail-session-abc-out' in run and '--network=bridge' not in run and run[-2:]==['--client','10.89.0.254']
    assert all(f in run for f in ('--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--memory=256m','--pids-limit=256'))
    assert 'label=jail.session=jail-session-abc' not in run and 'jail.session=jail-session-abc' in run
    mount=next(w for w in run if w.startswith('type=bind'))
    assert mount.endswith('dst=/run/relay-policy,ro')
    policy=json.loads((launcher.data_dir()/'sessions/jail-session-abc/policy.json').read_text())
    assert {'api.anthropic.com','chatgpt.com','github.com'}<={d['host'] for d in policy['destinations']}
    fake_engine.reply(returncode=1)
    launcher.stop_relay('jail-session-abc')
    assert not (launcher.data_dir()/'sessions/jail-session-abc').exists()
    assert [c for c in fake_engine.calls if c[1] in ('rm','network','container')][-7:]==[['podman','rm','-f','jail-session-abc-relay'],['podman','network','rm','jail-session-abc-net'],['podman','network','rm','jail-session-abc-out'],
                                    ['podman','container','exists','jail-session-abc'],['podman','container','exists','jail-session-abc-relay'],
                                    ['podman','network','exists','jail-session-abc-net'],['podman','network','exists','jail-session-abc-out']]

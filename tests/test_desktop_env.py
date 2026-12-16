import importlib.util
import json
import os
import sys
import re
import tomllib
from pathlib import Path
import pytest
ROOT=Path(__file__).resolve().parents[1]


def module(name, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT/'containers'))
    spec=importlib.util.spec_from_file_location(name, ROOT/'containers'/(name+'.py'))
    loaded=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def source(name='jail_env'):
    """One module's source with all whitespace removed, so checks survive formatting."""
    return re.sub(r'\s','',(ROOT/'containers'/(name+'.py')).read_text())


def in_source(needle, name='jail_env'):
    return re.sub(r'\s','',needle) in source(name)


def hosts(policy):
    return [row['host'] for row in policy['destinations']]


def test_claude_hosts_only_when_claude_is_served(monkeypatch):
    env=module('jail_env',monkeypatch)
    codex=hosts(env.destinations(('codex',)))
    both=hosts(env.destinations(('codex','claude'),('example.com',)))
    assert 'api.anthropic.com' not in codex and 'chatgpt.com' in codex
    claude=[d['host'] for d in json.loads((ROOT/'containers/presets.json').read_text())['presets']['anthropic']['destinations']]
    assert set(claude) <= set(both) and both[-1]=='example.com'
    assert len(both)==len(set(both))
    with pytest.raises(ValueError,match='hostnames'):
        env.destinations(('codex',),('Bad_Host',))


def test_claude_settings_route_through_relay_and_keep_preferences(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    native=tmp_path/'.claude';native.mkdir()
    (native/'settings.json').write_text(json.dumps({'effortLevel':'low','env':{'KEEP':'1'}}))
    env.configure_claude(tmp_path)
    data=json.loads((native/'settings.json').read_text())
    assert data['effortLevel']=='low' and data['env']['KEEP']=='1'
    assert data['env']['HTTPS_PROXY']=='http://agent-proxy:3128'
    assert (native/'settings.json').stat().st_mode & 0o777==0o600


def test_claude_settings_refuse_symlink(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    native=tmp_path/'.claude';native.mkdir()
    other=tmp_path/'other.json';other.write_text('{}')
    (native/'settings.json').symlink_to(other)
    with pytest.raises(ValueError,match='regular'):env.configure_claude(tmp_path)
    assert other.read_text()=='{}'


def test_codex_login_tunnels_only_the_callback(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    project=Path('/Users/me/my project')
    command=env.login_command(project,tmp_path/'state')
    assert command[command.index('-L')+1]=='1455:127.0.0.1:1455'
    assert command[-1].endswith("; cd '/Users/me/my project' && exec codex login")
    import subprocess
    script=command[-1].replace("cd '/Users/me/my project' && exec codex login",'echo signed in')
    for proxy,said in (('http://agent-proxy:3128','signed in'),('','')):  # none: the container reached has no relay
        r=subprocess.run(['sh','-c',script],capture_output=True,text=True,env={'PATH':'/usr/bin:/bin','HTTPS_PROXY':proxy})
        assert r.stdout.strip()==said and (r.returncode==0)==bool(said) and ('no network' in r.stderr)!=bool(said)
    assert '--device-auth' not in ' '.join(command)
    config=(ROOT/'containers/codex-sshd.conf').read_text().splitlines()
    assert 'AllowTcpForwarding local' in config
    assert f'PermitOpen 127.0.0.1:{env.LOGIN_PORT} 127.0.0.1:{env.T3_PORT}' in config
    assert 'PermitListen none' in config and 'AllowAgentForwarding no' in config
    assert 'Subsystem sftp /usr/lib/openssh/sftp-server' in config  # through ForceCommand (test_one_model)


def test_workspace_pin_is_prepended_and_conflicts_refused(tmp_path,monkeypatch):
    session=module('codex_session',monkeypatch)
    cfg=tmp_path/'config.toml'
    cfg.write_text('sandbox_mode = "workspace-write"\n[profiles.x]\nmodel = "m"\n')
    workspace='00000000-0000-0000-0000-000000000001'
    session.pin_workspace(cfg,workspace);session.pin_workspace(cfg,workspace)
    data=tomllib.loads(cfg.read_text())
    assert data['forced_chatgpt_workspace_id']==workspace and data['forced_login_method']=='chatgpt'
    assert data['profiles']['x']=={'model':'m'}
    with pytest.raises(SystemExit,match='different'):
        session.pin_workspace(cfg,'00000000-0000-0000-0000-000000000002')




def test_path_is_added_once_to_the_shell_startup_file(tmp_path,monkeypatch,capsys):
    launcher=module('launcher',monkeypatch)
    monkeypatch.setattr(launcher.Path,'home',lambda: tmp_path)
    monkeypatch.setenv('SHELL','/bin/zsh');monkeypatch.setenv('PATH','/usr/bin:/bin')
    (tmp_path/'.zshrc').write_text('alias ll="ls -l"')
    current=tmp_path/'.local/share/jail/controller/current';current.parent.mkdir(parents=True);current.symlink_to(ROOT)
    assert launcher.link()==0 and launcher.link()==0
    text=(tmp_path/'.zshrc').read_text()
    assert text.startswith('alias ll="ls -l"\n') and text.count(launcher.PATH_LINE)==1
    assert (tmp_path/'.local/bin/jail').is_symlink() and not (tmp_path/'.local/bin/jail-env').exists()
    monkeypatch.setenv('PATH',str(tmp_path/'.local/bin'))
    launcher.ensure_path(tmp_path/'.local/bin')
    assert (tmp_path/'.zshrc').read_text()==text




def test_codex_runs_keep_selinux_on_with_the_nested_sandbox_type(tmp_path,monkeypatch):
    launcher=module('launcher',monkeypatch)
    service=launcher.plan('codex',tmp_path)['services']['agent']
    assert 'label=type:container_engine_t' in service['security_opt']
    assert not any('disable' in option for option in service['security_opt'])
    # Every --temp tool gets it now: session.py runs the Codex sandbox check on every way in.
    assert launcher.plan('claude',tmp_path)['services']['agent']['security_opt']==service['security_opt']
    assert in_source("'--security-opt='+CODEX_LABEL")


def test_desktop_helper_runtime_is_on_container_local_tmpfs(monkeypatch):
    env=module('jail_env',monkeypatch)
    options=dict(part.partition('=')[::2] for part in env.DESKTOP_RUN.split(','))
    assert options['type']=='tmpfs' and options['destination']=='/run/jail-desktop'
    assert options['tmpfs-mode']=='0700' and options['U']=='true'
    # Without this, stale helper folders under the shared home are copied in as container root.
    assert 'notmpcopyup' in options
    assert in_source("'--mount',DESKTOP_RUN")


def test_relay_keeps_public_dns_and_environment_reaches_it_by_host_entry():
    # An internal network's resolver answers only container names; listed first, it broke the relay.
    assert in_source('create_network(network,internal=True,disable_dns=True')
    assert in_source("'--add-host','agent-proxy:'+proxy")
    assert not in_source("'--alias','agent-proxy'")


def test_outdated_environment_is_not_up_to_date(monkeypatch):
    env=module('jail_env',monkeypatch)
    class Result: stdout='sha256:abc\n'
    monkeypatch.setattr(env,'docker',lambda *a,**k: Result())
    label={env.VERSION_LABEL:env.VERSION}
    assert env.up_to_date({'Config':{'Labels':label},'Image':'abc'})
    assert not env.up_to_date({'Config':{'Labels':label},'Image':'old'})
    assert not env.up_to_date({'Config':{'Labels':{}},'Image':'abc'})


def test_relay_carries_bytes_both_ways():
    import socket,subprocess,threading
    server=socket.create_server(('127.0.0.1',0));port=server.getsockname()[1]
    def echo():
        conn,_=server.accept()
        while data:=conn.recv(65536): conn.sendall(data)
        conn.close()
    threading.Thread(target=echo,daemon=True).start()
    code=f"import sys;sys.path.insert(0,{str(ROOT/'containers')!r});import jail_env;jail_env.relay({port})"
    result=subprocess.run([sys.executable,'-c',code],input=b'hello'*10000,capture_output=True,timeout=20)
    assert result.returncode==0 and result.stdout==b'hello'*10000


def test_environment_applies_jail_git_workflow(tmp_path,monkeypatch):
    session=module('codex_session',monkeypatch)
    session.git_workflow_defaults(tmp_path,ROOT/'git-workflow/install.py')
    assert '## Git workflow' in (tmp_path/'.claude/CLAUDE.md').read_text()
    assert (tmp_path/'.codex/AGENTS.md').exists()
    assert 'jail-statusline' in json.loads((tmp_path/'.claude/settings.json').read_text())['statusLine']['command']
    assert in_source("git_workflow_defaults(home)",'codex_session')


def test_idle_sessions_are_kept_alive_through_the_bridge():
    config=(ROOT/'containers/codex-sshd.conf').read_text().splitlines()
    assert 'ClientAliveInterval 30' in config
    assert in_source('ServerAliveInterval 30')


def test_claude_desktop_lists_the_environment_and_keeps_other_settings(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    monkeypatch.setattr(env.Path,'home',lambda: tmp_path)
    settings=tmp_path/'.claude/settings.json';settings.parent.mkdir()
    settings.write_text(json.dumps({'theme':'dark','sshConfigs':[{'id':'mine','name':'Mine','sshHost':'box'}]}))
    env.register_desktop(tmp_path/'projects','jail-env-x');env.register_desktop(tmp_path/'projects','jail-env-x')
    data=json.loads(settings.read_text())
    assert data['theme']=='dark' and data['sshConfigs']==[{'id':'mine','name':'Mine','sshHost':'box'},
        {'id':'jail-env-x','name':'Jail: projects','sshHost':'jail-env-x'}]
    env.register_desktop(tmp_path/'projects','jail-env-x',remove=True)
    assert json.loads(settings.read_text())['sshConfigs']==[{'id':'mine','name':'Mine','sshHost':'box'}]
    settings.write_text('{broken')
    with pytest.raises(ValueError,match='not valid JSON'):env.register_desktop(tmp_path/'projects','jail-env-x')
    assert settings.read_text()=='{broken'


def test_checklist_names_each_manual_step_until_it_is_done(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    state=tmp_path/'state';project=tmp_path/'my projects'
    text=env.guidance(project,state)
    assert 'jail claude -i   then type /login' in text and 'jail codex -i' in text and 'github-login' in text
    assert 'add --apps' in text and 'claude://' not in text
    home=env.home_dir(state)
    for rel in ('.claude/.credentials.json','.codex/auth.json','.config/gh/hosts.yml'):
        (home/rel).parent.mkdir(parents=True,exist_ok=True);(home/rel).write_text('x')
    (state/env.names(project)[0]).mkdir(parents=True);(state/env.names(project)[0]/'ssh_config').write_text('')
    assert 'jail doctor' in env.guidance(project,state)  # nothing includes it yet
    (Path.home()/'.ssh').mkdir();(Path.home()/'.ssh/config').write_text(f'Include "{state}/*/ssh_config"\n')
    text=env.guidance(project,state)
    assert '/login' not in text and 'github-login' not in text
    assert 'SSH > "Jail: my projects"' in text and f'turn on {env.names(project)[1]}' in text and 'jail stop --apps' in text
    assert f'Add Environment > SSH > {env.names(project)[1]}' in text and 'Auto-accept edits' in text


def test_t3_home_is_isolated_per_profile_and_project_and_refuses_symlinks(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    state=Path.home()/'.local/share/jail/env-projects';state.mkdir(parents=True)
    other_state=tmp_path/'custom-parent/env-projects';other_state.mkdir(parents=True)
    tag_a,tag_b=env.names(tmp_path/'a')[0],env.names(tmp_path/'b')[0]
    home_a=env.t3_home_dir(state,'work',tag_a)
    home_b=env.t3_home_dir(state,'work',tag_b)
    personal_a=env.t3_home_dir(state,'personal',tag_a)
    other_root_a=env.t3_home_dir(other_state,'work',tag_a)
    assert len({home_a,home_b,personal_a,other_root_a})==4
    assert oct(home_a.stat().st_mode)[-3:]=='700'
    assert in_source("profile_runtime_link(home,'.t3','/run/jail-t3')") and in_source("*mount(t3_home,'/run/jail-t3')")
    outside=tmp_path/'outside';outside.mkdir()
    profile_home=env.home_dir(state,'work');profile_home.mkdir(parents=True)
    (profile_home/'.t3').symlink_to(outside)
    with pytest.raises(ValueError,match='not a symlink'):
        env.make_profile_dir(profile_home,'.t3')
    bad_tag='0'*16
    (env.data_dir()/'t3-homes'/'work'/bad_tag).symlink_to(outside)
    with pytest.raises(ValueError,match='not symlinks'):
        env.t3_home_dir(state,'work',bad_tag)
    with pytest.raises(ValueError,match='Invalid project tag'):
        env.t3_home_dir(state,'work','../escape')


def test_t3_wrapper_pins_ssh_port_and_locks_serve_to_loopback(monkeypatch):
    env_mod=module('jail_env',monkeypatch)
    wrapper=module('t3_wrapper',monkeypatch)
    assert wrapper.T3_PORT==str(env_mod.T3_PORT)
    calls=[]
    monkeypatch.setattr(wrapper.os,'execv',lambda path,argv:calls.append((path,argv)))
    for key in (*wrapper.SERVE_DEFAULTS,'T3CODE_HOST','T3CODE_PORT'):
        monkeypatch.delenv(key,raising=False)
    wrapper.main(['__ssh-helper','pick-port','/home/agent/.t3/ssh-launch/x/port','3773','200'])
    assert calls[-1]==(wrapper.REAL_T3,[wrapper.REAL_T3,'__ssh-helper','pick-port','/dev/null','3773','1'])
    wrapper.main(['__ssh-helper','pick-port'])
    assert calls[-1]==(wrapper.REAL_T3,[wrapper.REAL_T3,'__ssh-helper','pick-port','/dev/null','3773','1'])
    wrapper.main(['--version'])
    assert calls[-1]==(wrapper.REAL_T3,[wrapper.REAL_T3,'--version'])
    assert 'NODE_USE_ENV_PROXY' not in sys.modules['os'].environ
    monkeypatch.setenv('CLAUDE_CONFIG_DIR','/custom/claude')
    wrapper.main(['serve','--host','localhost','--base-dir','/home/agent/.t3'])
    assert calls[-1]==(wrapper.REAL_T3,[wrapper.REAL_T3,'serve','--host','127.0.0.1','--port','3773','--base-dir','/home/agent/.t3'])
    env=sys.modules['os'].environ
    assert env['NODE_USE_ENV_PROXY']=='1' and env['T3CODE_TELEMETRY_ENABLED']=='false'
    assert env['DO_NOT_TRACK']=='1' and env['OTEL_SDK_DISABLED']=='true'
    assert env['T3CODE_HOST']=='127.0.0.1' and env['T3CODE_PORT']=='3773'
    assert env['CLAUDE_CONFIG_DIR']=='/custom/claude'  # caller's explicit value wins
    with pytest.raises(SystemExit,match='127.0.0.1'):
        wrapper.main(['serve','--host','0.0.0.0','--host','127.0.0.1'])
    with pytest.raises(SystemExit,match='3773'):
        wrapper.main(['serve','--port=4000','--port','3773'])


def test_proxy_command_runs_as_ssh_runs_it(tmp_path,monkeypatch):
    # ssh hands ProxyCommand to the shell with an empty environment and an arbitrary working directory.
    import subprocess
    env=module('jail_env',monkeypatch)
    line=env.proxy_command(tmp_path/'my project',env.DEFAULT_STATE)
    home={'HOME':str(Path.home())}  # sshd and the shell set it
    result=subprocess.run(['/bin/sh','-c','exec '+line],cwd=tmp_path,env=home,capture_output=True,text=True,timeout=30)
    assert 'Traceback' not in result.stderr and '--apps once first' in result.stderr


def test_ssh_alias_starts_the_environment_on_connect(tmp_path,monkeypatch):
    import shlex
    env=module('jail_env',monkeypatch)
    words=shlex.split(env.proxy_command(tmp_path/'my project',tmp_path/'state'))
    assert words[0]=='/usr/bin/env' and words[1].startswith('PATH=') and '/usr/bin' in words[1]
    assert words[2]==sys.executable and words[-5:]==['connect','--project',str(tmp_path/'my project'),'--state-dir',str(tmp_path/'state')]
    assert in_source("'-o','ProxyCommand=none'") and in_source("  ProxyCommand {proxy_command(project,state,")
    with pytest.raises(ValueError,match='--apps once first'):env.connect(tmp_path/'p',tmp_path/'state')


def test_saved_settings_round_trip_and_one_home_per_profile(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    project=tmp_path/'p';policy=tmp_path/'state'/env.names(project)[0]/'policy';policy.mkdir(parents=True)
    (policy/'session.json').write_text(json.dumps({'apps':['claude','codex'],'chatgpt_workspace_id':'w','profile':'work','allow_hosts':['example.com']}))
    assert env.saved(project,tmp_path/'state')==(('example.com',),'w','work')
    # State from before the policy moved: extra hosts are recovered from the old relay-policy.json.
    (policy/'session.json').write_text(json.dumps({'apps':['claude','codex'],'chatgpt_workspace_id':'w','profile':'work'}))
    (policy/'relay-policy.json').write_text(json.dumps(env.destinations(env.APPS,('example.com',))))
    assert env.saved(project,tmp_path/'state')==(('example.com',),'w','work')
    assert env.home_dir(tmp_path/'state','work')==tmp_path/'homes/work'
    with pytest.raises(ValueError,match='profile'):env.home_dir(tmp_path/'state','../x')
    assert env.opened_at(Path('/Users/me/app'))=='/Users/me/app' and env.opened_at(Path('/tmp/app'))=='/workspace'


def test_terminal_enters_the_container_without_ssh(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    project=Path('/Users/me/app')
    command=env.exec_command(project,'claude',['--resume'])
    assert command[0]=='exec' and command[command.index('-w')+1]=='/Users/me/app'
    assert command[-len(env.ENTER)-3:]==[env.names(project)[1],*env.ENTER,'claude','--resume'] and 'ssh' not in ' '.join(command)
    assert env.exec_command(project,'shell')[-2:]==['bash','-l']
    with pytest.raises(ValueError,match='needs a command'):env.exec_command(project,'exec')


def test_run_starts_the_container_and_opens_the_tool_only_with_i(tmp_path,monkeypatch,capsys):
    env=module('jail_env',monkeypatch)
    calls=[]
    monkeypatch.setattr(env,'ensure',lambda *a,**k: calls.append('ensure'))
    monkeypatch.setattr(env, 'inspect', lambda name: {'Id': 'agent-id'})
    monkeypatch.setattr(env,'set_apps',lambda project,state,on: calls.append(('apps',on)))
    monkeypatch.setattr(env,'signed_in',lambda project,state: True)
    monkeypatch.setattr(env,'docker',lambda *a,**k: calls.append(a) or type('R',(),{'returncode':0})())
    project=tmp_path/'p'
    assert env.run('claude',project,tmp_path/'state')==0 and calls==['ensure']
    assert 'Left for you' in capsys.readouterr().err
    calls.clear()
    assert env.run('codex',project,tmp_path/'state',interactive=True,apps=True)==0
    assert calls[:2]==['ensure',('apps',True)] and calls[2][-1]=='codex'


def test_jail_commands_route_to_the_shared_container(tmp_path,monkeypatch):
    launcher=module('launcher',monkeypatch)
    import jail_env
    monkeypatch.setattr(launcher.Path,'home',lambda: tmp_path)
    seen=[]
    monkeypatch.setattr(jail_env,'run',lambda tool,project,**k: seen.append((tool,k)) or 0)
    monkeypatch.setattr(jail_env,'main',lambda argv: seen.append(argv) or 0)
    project=tmp_path/'p';project.mkdir()
    for argv,expected in ((['claude',str(project)],('claude',False,None)),(['codex',str(project),'-i','--apps'],('codex',True,True)),
                          (['shell',str(project)],('shell',False,None))):
        monkeypatch.setattr(launcher.sys,'argv',['jail',*argv])
        assert launcher.main()==0 and (seen[-1][0],seen[-1][1]['interactive'],seen[-1][1]['apps'])==expected
    monkeypatch.setattr(launcher.sys,'argv',['jail','stop',str(project),'--apps'])
    assert launcher.main()==0 and seen[-1]==['off','--project',str(project)]
    monkeypatch.setattr(launcher.sys,'argv',['jail','claude',str(project),'--apps','--network','none'])
    with pytest.raises(ValueError,match='shared project container'):launcher.main()



def test_setup_creates_and_starts_the_podman_machine_on_a_new_mac(monkeypatch):
    launcher=module('launcher',monkeypatch)
    calls=[]
    monkeypatch.setattr(launcher.platform,'system',lambda: 'Darwin')
    monkeypatch.delenv('JAIL_PODMAN_CONNECTION',raising=False)
    monkeypatch.setattr(launcher,'engine_basic',lambda: (_ for _ in ()).throw(launcher.subprocess.CalledProcessError(125,'podman info')))
    monkeypatch.setattr(launcher.hosttools,'search',lambda name: ('/opt/homebrew/bin/podman',[]))
    def run(command,**kw):
        calls.append(command[:3])
        return type('R',(),{'stdout':'[]','returncode':0})()
    monkeypatch.setattr(launcher.subprocess,'run',run)
    launcher.podman_machine()
    assert calls==[['/opt/homebrew/bin/podman','machine',verb] for verb in ('list','init','start')]
    monkeypatch.setattr(launcher.hosttools,'search',lambda name: (None,[]))
    with pytest.raises(ValueError,match='brew install podman'):launcher.podman_machine()


def test_desktop_entries_of_projects_without_apps_are_pruned(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    monkeypatch.setattr(env.Path,'home',lambda: tmp_path)
    state=tmp_path/'state';(state/'aaaa').mkdir(parents=True);(state/'aaaa/ssh_config').write_text('')
    settings=tmp_path/'.claude/settings.json';settings.parent.mkdir()
    settings.write_text(json.dumps({'sshConfigs':[{'id':'jail-env-aaaa','name':'Jail: a','sshHost':'jail-env-aaaa'},
        {'id':'jail-env-bbbb','name':'Jail: old','sshHost':'jail-env-bbbb'},{'id':'mine','name':'Mine','sshHost':'box'}]}))
    env.register_desktop(tmp_path/'c','jail-env-cccc',state=state)
    assert [e['id'] for e in json.loads(settings.read_text())['sshConfigs']]==['jail-env-aaaa','mine','jail-env-cccc']



def test_cold_start_cannot_consume_the_apps_ssh_handshake(tmp_path,monkeypatch):
    """The readiness probe's ssh reads stdin; on a cold start it swallowed the client's banner."""
    import os
    env=module('jail_env',monkeypatch)
    seen={}
    monkeypatch.setattr(env,'saved',lambda project,state:((),None,'default'))
    monkeypatch.setattr(env,'ensure',lambda *a,**k:seen.setdefault('ensure',os.read(0,100)))
    monkeypatch.setattr(env,'inspect',lambda name:{'NetworkSettings':{'Ports':{'2222/tcp':[{'HostPort':'1'}]}}})
    monkeypatch.setattr(env,'relay',lambda port:seen.setdefault('relay',os.read(0,100)) and 0)
    read,write=os.pipe();os.write(write,b'SSH-2.0-client\r\n');os.close(write)
    saved=os.dup(0);os.dup2(read,0);os.close(read)
    try: env.connect(tmp_path/'p',tmp_path/'state')
    finally: os.dup2(saved,0);os.close(saved)
    assert seen=={'ensure':b'','relay':b'SSH-2.0-client\r\n'}


def test_stop_works_after_a_credential_directory_appears_but_start_still_refuses(tmp_path,monkeypatch,fake_engine):
    """jail stop mounts nothing, so a later .aws in the project must not strand its running container."""
    env=module('jail_env',monkeypatch)
    project=tmp_path/'projects';(project/'.aws').mkdir(parents=True)
    state=env.DEFAULT_STATE;calls=[]
    monkeypatch.setattr(env,'stop',lambda p,s,report=True:calls.append(('stop',p,report)))
    monkeypatch.setattr(env,'set_apps',lambda p,s,on:calls.append(('apps',p,on)))
    monkeypatch.setattr(env,'status',lambda p,s:{'running':False})
    for command in ('stop','off','status'):
        assert env.main([command,'--project',str(project),'--state-dir',str(state)])==0
    assert calls==[('stop',project,True),('apps',project,False),('stop',project,False)]
    monkeypatch.setattr(env,'run',lambda *a,**k:pytest.fail('start must not run'))
    with pytest.raises(ValueError,match='credential directory'):
        env.main(['start','--project',str(project),'--state-dir',str(state)])
    with pytest.raises(ValueError,match='existing directory'):
        env.main(['stop','--project',str(tmp_path/'missing'),'--state-dir',str(state)])


def test_remote_control_keeps_the_users_own_keys_and_the_proxy(tmp_path,monkeypatch):
    """Remote Control needs feature-flag evaluation; the proxy settings and the user's own keys stay."""
    env=module('jail_env',monkeypatch)
    home=tmp_path/'home';(home/'.claude').mkdir(parents=True)
    (home/'.claude/settings.json').write_text(json.dumps({'theme':'dark','env':{'MINE':'1'}}))
    env.configure_claude(home,remote=True)
    data=json.loads((home/'.claude/settings.json').read_text())
    assert data['theme']=='dark' and data['env']['MINE']=='1' and data['env']['HTTPS_PROXY']==env.PROXY
    assert 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' not in data['env']
    env.configure_claude(home)
    assert 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' not in json.loads((home/'.claude/settings.json').read_text())['env']


def test_default_keeps_plugin_sync_on_and_the_rest_quiet(tmp_path,monkeypatch):
    """Account plugin sync needs telemetry and feature flags; error reports, updates and /bug stay off.
    An older profile where Jail had written the blanket flag is migrated."""
    env=module('jail_env',monkeypatch)
    home=tmp_path/'home';(home/'.claude').mkdir(parents=True)
    (home/'.claude/settings.json').write_text(json.dumps({'env':{'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC':'1','DISABLE_AUTOUPDATER':'0','HTTPS_PROXY':env.PROXY}}))
    env.configure_claude(home)
    e=json.loads((home/'.claude/settings.json').read_text())['env']
    assert 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' not in e and 'DISABLE_TELEMETRY' not in e
    assert e['DISABLE_ERROR_REPORTING']=='1' and e['DISABLE_BUG_COMMAND']=='1'
    assert e['DISABLE_AUTOUPDATER']=='0'  # the profile's own choice wins


def test_strict_privacy_is_a_profile_setting(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    home=tmp_path/'home';(home/'.claude').mkdir(parents=True)
    (home/'.claude/settings.json').write_text(json.dumps({'env':{'JAIL_STRICT_PRIVACY':'1'}}))
    env.configure_claude(home)
    assert json.loads((home/'.claude/settings.json').read_text())['env']['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC']=='1'
    env.configure_claude(home,remote=True)  # Remote Control needs feature flags even in strict mode
    assert 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' not in json.loads((home/'.claude/settings.json').read_text())['env']
    env.configure_claude(home)
    assert json.loads((home/'.claude/settings.json').read_text())['env']['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC']=='1'


def test_remote_control_opt_in_lives_outside_every_container_mount(tmp_path,monkeypatch):
    """The container can write its home and project state; the opt-in must be in neither."""
    env=module('jail_env',monkeypatch)
    state=tmp_path/'share/jail/env-projects';state.mkdir(parents=True);project=tmp_path/'p';project.mkdir()
    path=env.remote_path(state,project)
    for mounted in (env.home_dir(state,'default'),state):
        assert not path.is_relative_to(mounted)
    env.set_remote(state,project,('codex','claude'))
    assert env.remote_tools(state,project)==('claude','codex') and oct(path.stat().st_mode)[-3:]=='600'
    env.set_remote(state,project,())
    assert not path.exists() and env.remote_tools(state,project)==()
    path.write_text(json.dumps({'tools':['claude','sshd']}))
    with pytest.raises(ValueError,match='Invalid Remote Control'):env.remote_tools(state,project)
    path.unlink();path.symlink_to(tmp_path/'elsewhere')
    with pytest.raises(ValueError,match='regular file'):env.remote_tools(state,project)
    path.unlink();path.parent.rmdir();path.parent.symlink_to(tmp_path)
    with pytest.raises(ValueError,match='must not be a symlink'):env.remote_tools(state,project)


def test_remote_on_and_off_start_and_stop_only_the_selected_tools(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    state=tmp_path/'share/jail/env-projects';state.mkdir(parents=True);project=tmp_path/'p';project.mkdir()
    home=env.home_dir(state,'default');home.mkdir(parents=True)
    (state/env.names(project)[0]/'policy').mkdir(parents=True)
    (state/env.names(project)[0]/'policy/session.json').write_text(json.dumps({'profile':'default'}))
    calls=[]
    monkeypatch.setattr(env,'saved',lambda p,s:None)
    monkeypatch.setattr(env, 'running_containers', lambda *a, **kw: [{
        'Id': env.names(project)[1], 'Mounts': [{'Destination': '/home/agent', 'Source': str(env.home_dir(state))}],
    }])
    monkeypatch.setattr(env,'ensure',lambda *a,**k:calls.append('ensure'))
    monkeypatch.setattr(env,'inspect',lambda name:None)
    monkeypatch.setattr(env,'docker',lambda *a,**k:calls.append(a[a.index(env.names(project)[1])+1:]) or type('R',(),{'returncode':0,'stdout':'{"status":"notRunning"}','stderr':''})())
    entered=lambda c:c[len(env.ENTER):] if list(c[:len(env.ENTER)])==env.ENTER else pytest.fail(f'not through ENTER: {c}')
    env.remote_control(project,state,'on',('claude',))
    assert calls[0]=='ensure' and entered(calls[1])[:2]==('sh','-c') and 'claude remote-control' in entered(calls[1])[2]
    assert 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' not in json.loads((home/'.claude/settings.json').read_text())['env']
    calls.clear();env.remote_control(project,state,'on',('codex',))
    assert env.remote_tools(state,project)==('claude','codex')
    assert entered(calls[1])==('sh','-c',env.REMOTE_COMMANDS['codex'])  # only the newly selected tool starts
    calls.clear();env.remote_control(project,state,'off',('claude',))
    assert calls==[tuple(env.REMOTE_STOP['claude'])] and env.remote_tools(state,project)==('codex',)
    assert 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' not in json.loads((home/'.claude/settings.json').read_text())['env']


def test_remote_off_stops_the_tools_asked_for_even_with_no_switch_on_disk(tmp_path,monkeypatch):
    """A container started before switches were per project can run Remote Control with no switch for this project;
    jail remote off must still stop it."""
    env=module('jail_env',monkeypatch)
    state=tmp_path/'share/jail/env-projects';state.mkdir(parents=True);project=tmp_path/'p';project.mkdir()
    env.home_dir(state,'default').mkdir(parents=True)
    calls=[]
    monkeypatch.setattr(env,'saved',lambda p,s:None)
    monkeypatch.setattr(env, 'running_containers', lambda *a, **kw: [{
        'Id': env.names(project)[1], 'Mounts': [{'Destination': '/home/agent', 'Source': str(env.home_dir(state))}],
    }])
    monkeypatch.setattr(env,'docker',lambda *a,**k:calls.append(a[a.index(env.names(project)[1])+1:]) or type('R',(),{'returncode':0,'stdout':'{"status":"notRunning"}','stderr':''})())
    assert env.remote_tools(state,project)==()
    env.remote_control(project,state,'off')
    assert calls==[tuple(env.REMOTE_STOP['claude']),tuple(env.REMOTE_STOP['codex'])]


def test_remote_flag_turns_remote_control_on_for_that_tool_and_stop_turns_it_off(tmp_path,monkeypatch):
    launcher=module('launcher',monkeypatch)
    jail_env=module('jail_env',monkeypatch);seen=[]
    monkeypatch.setitem(sys.modules,'jail_env',jail_env)
    monkeypatch.setattr(jail_env,'run',lambda tool,project,**k:seen.append((tool,k['remote'])) or 0)
    monkeypatch.setattr(jail_env,'main',lambda argv:seen.append(argv) or 0)
    monkeypatch.setattr(launcher,'link_command',lambda quiet=False:tmp_path);monkeypatch.setattr(launcher,'engine',lambda:None)
    project=tmp_path/'p';project.mkdir()
    for argv,expected in ((['codex',str(project),'--remote'],[('codex',True)]),
                          (['stop',str(project),'--remote'],[['stop','--project',str(project),'--remote']])):
        seen.clear();monkeypatch.setattr(launcher.sys,'argv',['jail',*argv])
        assert launcher.main()==0 and seen==expected
    for argv,message in ((['shell',str(project),'--remote'],'jail claude or jail codex'),(['claude',str(project),'--remote','--temp'],'shared project container')):
        monkeypatch.setattr(launcher.sys,'argv',['jail',*argv])
        with pytest.raises(ValueError,match=message):launcher.main()


def test_run_with_remote_turns_it_on_after_the_container_is_up(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch);calls=[]
    monkeypatch.setattr(env,'ensure',lambda *a,**k:calls.append('ensure') or 'work')
    monkeypatch.setattr(env,'remote_control',lambda project,state,action,tools,profile:calls.append((action,tools,profile)))
    monkeypatch.setattr(env,'guidance',lambda *a:'')
    monkeypatch.setattr(env,'inspect',lambda name:None)
    env.run('claude',tmp_path,tmp_path/'state',remote=True)
    assert calls==['ensure',('on',('claude',),'work')]  # the profile the container was just started with


def test_remote_control_hosts_are_already_in_the_default_relay_policy(monkeypatch):
    """Remote Control must not need a new destination: Claude uses api.anthropic.com/claude.ai, Codex chatgpt.com."""
    env=module('jail_env',monkeypatch)
    assert {'api.anthropic.com','claude.ai','chatgpt.com'}<=set(hosts(env.destinations(env.APPS)))


def test_remote_off_skips_the_scan_but_remote_on_still_refuses_credential_directories(tmp_path,monkeypatch,fake_engine):
    env=module('jail_env',monkeypatch);calls=[]
    project=tmp_path/'projects';(project/'.ssh').mkdir(parents=True);state=env.DEFAULT_STATE
    monkeypatch.setattr(env,'remote_control',lambda p,s,action,tools:calls.append((action,tools)) or 0)
    assert env.main(['remote-off','--project',str(project),'--state-dir',str(state)])==0
    assert calls==[('off',('claude','codex'))]
    with pytest.raises(ValueError,match='credential directory'):
        env.main(['remote-on','--project',str(project),'--state-dir',str(state),'--tool','codex'])



def test_codex_preflights_check_network_enforcement_even_when_the_profile_allows_network(monkeypatch):
    """network_access=true in config.toml made the socket probe succeed, so Codex failed to start on recreation.
    There is one preflight (session.py); the shared container's start (codex_session.py) runs that one."""
    source=re.sub(r'\s','',(ROOT/'containers/session.py').read_text())
    call=source[source.index("'sandbox'"):source.index("probe",source.index("'sandbox'"))]
    assert "'sandbox_workspace_write.network_access=false'" in call and "'sandbox_mode=" in call
    assert in_source("common().preflight(Path('/opt/venv'),cache=False)",'codex_session')
    assert "'sandbox'" not in (ROOT/'containers/codex_session.py').read_text()  # no second copy


def test_a_blanket_flag_you_set_yourself_is_kept_and_survives_remote_control(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    home=tmp_path/'home';(home/'.claude').mkdir(parents=True)
    path=home/'.claude/settings.json'
    path.write_text(json.dumps({'env':{}}))
    env.configure_claude(home)  # migrated profile, default mode
    data=json.loads(path.read_text());data['env']['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC']='1'
    path.write_text(json.dumps(data))  # you turn it on yourself later
    env.configure_claude(home)
    assert json.loads(path.read_text())['env']['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC']=='1'
    env.configure_claude(home,remote=True)
    assert 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' not in json.loads(path.read_text())['env']
    env.configure_claude(home)  # Remote Control off: your flag comes back
    assert json.loads(path.read_text())['env']['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC']=='1'


def test_strict_mode_off_removes_only_the_flag_jail_set(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    home=tmp_path/'home';(home/'.claude').mkdir(parents=True)
    path=home/'.claude/settings.json'
    path.write_text(json.dumps({'env':{'JAIL_STRICT_PRIVACY':'1'}}))
    env.configure_claude(home)
    assert json.loads(path.read_text())['env']['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC']=='1'
    data=json.loads(path.read_text());del data['env']['JAIL_STRICT_PRIVACY'];path.write_text(json.dumps(data))
    env.configure_claude(home)
    assert 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' not in json.loads(path.read_text())['env']


def test_settings_changes_apply_when_the_container_is_already_running(tmp_path,monkeypatch,mounted_home):
    env=module('jail_env',monkeypatch)
    state=tmp_path/'share/jail/env-projects';state.mkdir(parents=True);project=tmp_path/'p';project.mkdir()
    seen=[]
    monkeypatch.setattr(env,'saved',lambda p,s:((),None,'default'))
    info=mounted_home(env,project,state)
    monkeypatch.setattr(env,'inspect',lambda name:info)
    monkeypatch.setattr(env,'up_to_date',lambda info:True)
    monkeypatch.setattr(env,'configure_claude',lambda home,remote=False,*_:seen.append((home,remote)))
    monkeypatch.setattr(env,'start',lambda *a,**k:pytest.fail('should reuse the running container'))
    env.ensure(project,state)
    assert seen==[(env.home_dir(state,'default'),False)]


def test_a_new_profile_keeps_a_flag_you_preconfigured(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    home=tmp_path/'home';(home/'.claude').mkdir(parents=True)
    path=home/'.claude/settings.json'
    path.write_text(json.dumps({'env':{'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC':'1'}}))  # never configured by Jail
    env.configure_claude(home)
    assert json.loads(path.read_text())['env']['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC']=='1'


@pytest.mark.parametrize('value',['','0','true'])
def test_your_exact_value_is_kept_including_empty(tmp_path,monkeypatch,value):
    env=module('jail_env',monkeypatch)
    home=tmp_path/'home';(home/'.claude').mkdir(parents=True)
    path=home/'.claude/settings.json'
    path.write_text(json.dumps({'env':{'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC':value}}))
    env.configure_claude(home)
    assert json.loads(path.read_text())['env']['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC']==value
    env.configure_claude(home,remote=True)
    e=json.loads(path.read_text())['env']
    assert ('CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' in e)==(not env.active(value))  # only an active flag is lifted
    env.configure_claude(home)
    assert json.loads(path.read_text())['env']['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC']==value


def remote_projects(env,tmp_path,profiles):
    """State for projects that last ran with these profiles: [(project, profile)], each with its session.json."""
    state=tmp_path/'share/jail/env-projects';state.mkdir(parents=True,exist_ok=True)
    out=[]
    for i,profile in enumerate(profiles):
        project=tmp_path/f'p{i}';project.mkdir()
        policy=state/env.names(project)[0]/'policy';policy.mkdir(parents=True)
        (policy/'session.json').write_text(json.dumps({'profile':profile}))
        out.append(project)
    return state,out


def test_remote_control_is_per_project_and_the_profiles_privacy_follows_any_of_them(tmp_path,monkeypatch):
    """On in one project doesn't turn it on in another of the same profile; the profile's shared Claude settings
    keep feature flags on while any of its projects has Claude Remote Control on."""
    env=module('jail_env',monkeypatch)
    state,(a,b,c)=remote_projects(env,tmp_path,('work','work','home'))
    env.set_remote(state,a,('claude',))
    assert env.remote_tools(state,a)==('claude',) and env.remote_tools(state,b)==() and env.remote_tools(state,c)==()
    assert env.profile_remote(state,'work')==('claude',) and env.profile_remote(state,'home')==()
    calls,said=[],[]
    env.home_dir(state, 'work').mkdir(parents=True)
    monkeypatch.setattr(env,'docker',lambda *a,**k:calls.append(a) or type('R',(),{'returncode':0,'stdout':'','stderr':''})())
    monkeypatch.setattr(env, 'running_containers', lambda *a, name, **kw: [{
        'Id': name, 'Mounts': [{'Destination': '/home/agent', 'Source': str(env.home_dir(state, 'work'))}],
    }])
    monkeypatch.setattr(env,'configure_claude',lambda home,remote,*_:said.append((home.name,remote)))
    env.set_remote(state,b,('claude',))
    env.remote_control(a,state,'off',('claude',))  # off in a; b still has it on
    assert env.remote_tools(state,a)==() and env.remote_tools(state,b)==('claude',) and said==[('work',True)]
    assert all(env.names(b)[1] not in call for call in calls)  # nothing in b's container was touched
    said.clear();env.remote_control(b,state,'off',('claude',))
    assert said==[('work',False)]


class Applied(Exception):
    """Raised once start() has applied the profile settings (right before it starts any container)."""


def start_until_settings(env,monkeypatch,state,project,profile):
    """env.start up to the profile settings, against a fake engine: returns [(home name, claude remote)]."""
    said=[]
    base=state/env.names(project)[0];base.mkdir(parents=True,exist_ok=True)
    (base/'client_key').write_text('key');(base/'client_key.pub').write_text('pub')
    import policy
    monkeypatch.setattr(policy,'require_strict',lambda *a:None)  # nothing was published
    for name in ('engine','publish_policy','prepare_accounts'):
        monkeypatch.setattr(env,name,lambda *a,**k:None)
    monkeypatch.setattr(env,'inspect',lambda n:None)
    monkeypatch.setattr(env,'docker',lambda *a,**k:type('R',(),{'returncode':0,'stdout':'','stderr':''})())
    monkeypatch.setattr(env,'configure_claude',lambda home,remote,*_:said.append((home.name,remote)))
    monkeypatch.setattr(env,'profile_runtime_link',lambda *a:(_ for _ in ()).throw(Applied()))
    with pytest.raises(Applied):
        env.start(project,state,profile=profile)
    return said


def test_moving_the_last_remote_project_away_restores_the_old_profiles_privacy(tmp_path,monkeypatch):
    env=module('jail_env',monkeypatch)
    state,(a,)=remote_projects(env,tmp_path,('work',))
    env.home_dir(state,'work').mkdir(parents=True)
    env.set_remote(state,a,('claude',))
    said=start_until_settings(env,monkeypatch,state,a,'home')
    assert ('home',True) in said and ('work',False) in said  # a's switch went with it; work closes again


def test_remote_off_rechecks_the_switches_before_writing_privacy(tmp_path,monkeypatch):
    """Reading the current switches and applying their privacy setting use the same lock."""
    import fcntl
    env=module('jail_env',monkeypatch)
    state,(a,b)=remote_projects(env,tmp_path,('work','work'))
    env.set_remote(state,a,('claude',));env.set_remote(state,b,('claude',))
    held=[]

    def configure(home,remote,*_):
        with open(state.parent/'remote/.lock','a') as probe:
            try:
                fcntl.flock(probe,fcntl.LOCK_EX|fcntl.LOCK_NB)
                held.append(False)
            except BlockingIOError:
                held.append(True)
    monkeypatch.setattr(env,'configure_claude',configure)
    env.home_dir(state, 'work').mkdir(parents=True)
    monkeypatch.setattr(env, 'running_containers', lambda *a, **kw: [])
    assert env.remote_control(a,state,'off',('claude',)) == 0
    env.reconcile(b,state,(),'work','relay')
    assert held == [True, True]


def test_prepare_accounts_keeps_one_agent_row_per_uid_and_gid(tmp_path, monkeypatch):
    env = module('jail_env', monkeypatch)
    uid, gid = os.getuid(), os.getgid()
    passwd = (
        'root:x:0:0:root:/root:/bin/bash\n'
        f'core:*:{uid}:1000:CoreOS Admin:/workspace:/bin/sh\n'
        'agent:x:1001:1001::/home/agent:/bin/sh\n'
        'malformed-line\n'
    )
    group = f'root:x:0:\ndialout:x:{gid}:core\nagent:x:1001:\n'

    def fake_docker(*args, **kwargs):
        return type('R', (), {'returncode': 0, 'stdout': json.dumps([passwd, group]), 'stderr': ''})()

    monkeypatch.setattr(env, 'docker', fake_docker)
    env.prepare_accounts(tmp_path)
    passwd_rows = [r for r in (tmp_path / 'passwd').read_text().splitlines() if r]
    uid_rows = [r for r in passwd_rows if len(r.split(':')) > 2 and r.split(':')[2] == str(uid)]
    assert uid_rows == [f'agent:x:{uid}:{gid}::/home/agent:/bin/bash']
    assert not any(r.startswith('core:') for r in passwd_rows)
    group_rows = [r for r in (tmp_path / 'group').read_text().splitlines() if r]
    gid_rows = [r for r in group_rows if len(r.split(':')) > 2 and r.split(':')[2] == str(gid)]
    assert gid_rows == [f'agent:x:{gid}:']


def test_ssh_enter_starts_in_project_directory_only_with_terminal(tmp_path, monkeypatch):
    cs = module('codex_session', monkeypatch)
    project = tmp_path / 'my project'
    project.mkdir()
    start_dir = tmp_path / 'home'
    start_dir.mkdir()
    policy_file = tmp_path / 'session.json'
    policy_file.write_text(json.dumps({'backend': 'codex-openai', 'workspace': '/workspace', 'project': str(project)}))

    monkeypatch.setattr(cs, 'common', lambda: type('C', (), {'provider_env': staticmethod(lambda: {}),
                                                        'with_plugins': staticmethod(lambda path: path)})())
    monkeypatch.setattr(cs, 'client', lambda: type('C', (), {'git_env': staticmethod(lambda env: {})})())
    monkeypatch.setattr(cs.pwd, 'getpwuid', lambda uid: type('P', (), {'pw_shell': '/bin/bash'})())
    monkeypatch.setenv('HOME', str(start_dir))

    seen = []
    real_path = cs.Path

    def patched_path(*args):
        if args == ('/run/codex-policy/session.json',):
            return policy_file
        return real_path(*args)

    class ExecCalled(BaseException):
        pass

    def fake_execv(path, argv):
        seen.append((os.getcwd(), os.environ['HOME'], path, argv))
        raise ExecCalled

    def run_enter():
        try:
            cs.enter([])
        except ExecCalled:
            return
        raise AssertionError('os.execv was not called')

    monkeypatch.setattr(cs, 'Path', patched_path)
    monkeypatch.setattr(cs.os, 'execv', fake_execv)

    # 1. Interactive TTY session moves cwd to host-written session.json 'project' regardless of JAIL_PROJECT.
    monkeypatch.setattr(cs.os, 'isatty', lambda fd: True)
    for client_env in (None, str(project), 'relative/path', str(tmp_path / 'missing')):
        monkeypatch.chdir(start_dir)
        if client_env is None:
            monkeypatch.delenv('JAIL_PROJECT', raising=False)
        else:
            monkeypatch.setenv('JAIL_PROJECT', client_env)
        monkeypatch.delenv('SSH_ORIGINAL_COMMAND', raising=False)
        run_enter()
        assert seen[-1] == (str(project.resolve()), str(start_dir), '/bin/bash', ['-bash'])

    # 2. Non-TTY sessions (SFTP, scp, desktop commands) stay in /home/agent (start_dir).
    monkeypatch.setattr(cs.os, 'isatty', lambda fd: False)
    for command in ('/usr/lib/openssh/sftp-server', 'pwd'):
        monkeypatch.chdir(start_dir)
        monkeypatch.setenv('JAIL_PROJECT', str(project))
        monkeypatch.setenv('SSH_ORIGINAL_COMMAND', command)
        run_enter()
        assert seen[-1] == (str(start_dir.resolve()), str(start_dir), '/bin/bash', ['bash', '--norc', '-c', command])

    # 3. Missing or invalid policy 'project' never falls back to client-controlled JAIL_PROJECT.
    monkeypatch.setattr(cs.os, 'isatty', lambda fd: True)
    for payload in (
        {'backend': 'codex-openai', 'workspace': '/workspace'},
        {'backend': 'codex-openai', 'project': 'relative/path'},
        {'backend': 'codex-openai', 'project': str(tmp_path / 'missing')},
    ):
        policy_file.write_text(json.dumps(payload))
        monkeypatch.chdir(start_dir)
        monkeypatch.setenv('JAIL_PROJECT', str(project))
        monkeypatch.setenv('SSH_ORIGINAL_COMMAND', 'pwd')
        run_enter()
        assert seen[-1][0] == str(start_dir.resolve())

    # 4. PermissionError on chdir stays in start_dir without crashing, even if is_dir would also raise.
    denied = str(tmp_path / 'denied')
    policy_file.write_text(json.dumps({'backend': 'codex-openai', 'project': denied}))
    real_chdir = os.chdir

    class DeniedPath(type(Path())):
        def is_dir(self):
            if str(self) == denied:
                raise PermissionError('inaccessible parent')
            return super().is_dir()

    def denied_patched_path(*args):
        p = patched_path(*args)
        return DeniedPath(p) if str(p) == denied else p

    def guarded_chdir(path):
        if str(path) == denied:
            raise PermissionError('inaccessible parent')
        real_chdir(path)

    monkeypatch.chdir(start_dir)
    monkeypatch.setattr(cs, 'Path', denied_patched_path)
    monkeypatch.setattr(cs.os, 'chdir', guarded_chdir)
    monkeypatch.setenv('JAIL_PROJECT', str(project))
    monkeypatch.setenv('SSH_ORIGINAL_COMMAND', 'pwd')
    run_enter()
    assert seen[-1][0] == str(start_dir.resolve())


def test_preflight_probes_active_project_directory(tmp_path, monkeypatch):
    sess = module('session', monkeypatch)
    project = tmp_path / "proj's dir"
    project.mkdir()
    monkeypatch.chdir(project)
    # Even if JAIL_PROJECT points elsewhere (as in --temp when a reserved host path maps to /workspace),
    # preflight probes os.getcwd(), which both launchers set to the actual writable project mount.
    monkeypatch.setenv('JAIL_PROJECT', '/srv')
    recorded = []

    def fake_run(cmd, **kw):
        recorded.append((cmd, kw))
        return type('R', (), {'returncode': 0, 'stderr': ''})()

    monkeypatch.setattr(__import__('subprocess'), 'run', fake_run)
    sess.preflight(Path('/opt/venv'), cache=False)
    cmd, kw = recorded[0]
    assert kw['cwd'] == str(project.resolve())
    probe_code = cmd[-1]
    assert '/workspace/' not in probe_code and "pathlib.Path('.agent-preflight-" in probe_code


@pytest.mark.parametrize('windows,place',((True,'Windows'),(False,'this computer')))
def test_both_codex_sign_ins_name_the_browser_host_and_keep_the_tunnel(tmp_path,monkeypatch,capsys,windows,place):
    env=module('jail_env',monkeypatch)
    calls=[]
    monkeypatch.setattr(env.wsl,'release',lambda: windows)
    monkeypatch.setattr(env,'ensure',lambda *a,**k: 'default')
    monkeypatch.setattr(env,'inspect',lambda name: {'Id': 'agent-id'})
    monkeypatch.setattr(env,'refuse_offline',lambda *a,**k: None)
    monkeypatch.setattr(env,'next_profile',lambda *a,**k: 'default')
    monkeypatch.setattr(env,'signed_in',lambda project,state: False)
    monkeypatch.setattr(env.podman,'fixed_route',lambda docker: None)
    monkeypatch.setattr(env.subprocess,'call',lambda command,**k: calls.append(command) or 0)
    monkeypatch.setattr(env,'docker',lambda *a,**k: type('R',(),{'returncode':0})())
    monkeypatch.setattr(env.sys,'stdin',type('T',(),{'isatty':lambda self: True})())
    project=tmp_path/'p'
    assert env.login(project,tmp_path/'state')==0  # jail codex --login
    assert f'Open the printed URL in your browser on {place}. The sign-in' in capsys.readouterr().err
    assert env.run('codex',project,tmp_path/'state',interactive=True)==0  # jail codex -i
    assert f'Open the URL below in your browser on {place}.' in capsys.readouterr().err
    assert len(calls)==2 and all(c==env.login_command(project,tmp_path/'state') for c in calls)
    assert all(c[c.index('-L')+1]=='1455:127.0.0.1:1455' for c in calls)

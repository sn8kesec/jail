#!/usr/bin/env python3
"""Install the branch -> pull request -> ask-to-merge routine into Claude Code and Codex global instructions."""
import argparse,json,os,sys,uuid
from pathlib import Path
SOURCE=Path(__file__).resolve().parent
VERSION='1'
START='<!-- git-workflow:start (managed by git-workflow/install.py; edit outside these markers) -->'
END='<!-- git-workflow:end -->'
# Static deny rules: Claude Code matches command prefixes, so the common default branch names are listed.
DENY=['Bash(gh pr merge:*)']+[f'Bash(git push {flags}origin {ref}:*)' for flags in ('','-u ','--set-upstream ') for ref in ('main','master','HEAD:main','HEAD:master')]

def block(agent):
 return START+'\n'+(SOURCE/'workflow.md').read_text().replace('{agent}',agent).strip()+'\n'+END+'\n'

def replace(path,text):
 """Atomically replace a regular file; never write through a symlink or over a directory."""
 path=Path(path)
 if path.is_symlink() or (path.exists() and not path.is_file()):raise ValueError(f'{path} must be a regular file, not a symlink')
 path.parent.mkdir(parents=True,exist_ok=True);tmp=path.with_name(f'.{path.name}.{uuid.uuid4().hex}')
 mode=path.stat().st_mode&0o777 if path.exists() else 0o600  # settings can hold secrets: never wider than before
 try:
  with os.fdopen(os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode),'w') as stream:os.fchmod(stream.fileno(),mode);stream.write(text)
  os.replace(tmp,path)
 finally:tmp.unlink(missing_ok=True)

def merge_instructions(path,agent):
 """Add or refresh the managed section, keeping everything else in the file."""
 path=Path(path)
 if path.is_symlink():raise ValueError(f'{path} must be a regular file, not a symlink')
 text=path.read_text() if path.exists() else ''
 if START in text and END in text:
  before,rest=text.split(START,1);after=rest.split(END,1)[1].lstrip('\n')
  text=before+block(agent)+after
 else:text=text+('\n' if text and not text.endswith('\n') else '')+('\n' if text else '')+block(agent)
 replace(path,text)

def merge_denies(path):
 """Union the deny rules into settings.json, keeping all other settings."""
 path=Path(path)
 if path.is_symlink():raise ValueError(f'{path} must be a regular file, not a symlink')
 data=json.loads(path.read_text()) if path.exists() and path.read_text().strip() else {}
 if not isinstance(data,dict):raise ValueError(f'{path} is not a JSON object')
 deny=data.setdefault('permissions',{}).setdefault('deny',[])
 deny.extend(rule for rule in DENY if rule not in deny)
 replace(path,json.dumps(data,indent=2)+'\n')

def apply(claude_dir=None,codex_dir=None):
 if claude_dir:merge_instructions(Path(claude_dir)/'CLAUDE.md','claude');merge_denies(Path(claude_dir)/'settings.json')
 if codex_dir:merge_instructions(Path(codex_dir)/'AGENTS.md','codex')

def main():
 home=Path.home()
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--claude-dir',default=os.environ.get('CLAUDE_CONFIG_DIR',str(home/'.claude')))
 p.add_argument('--codex-dir',default=os.environ.get('CODEX_HOME',str(home/'.codex')))
 p.add_argument('--no-claude',action='store_true');p.add_argument('--no-codex',action='store_true')
 args=p.parse_args()
 claude=None if args.no_claude else Path(args.claude_dir).expanduser()
 codex=None if args.no_codex else Path(args.codex_dir).expanduser()
 try:apply(claude,codex)
 except ValueError as exc:raise SystemExit(f'git-workflow: {exc}; fix it, then rerun')
 for name,where in (('Claude Code',claude and f'{claude}/CLAUDE.md and {claude}/settings.json'),('Codex',codex and f'{codex}/AGENTS.md')):
  if where:print(f'git-workflow: {name}: updated {where}')
 print('git-workflow: sign in to GitHub once with: gh auth login && gh auth setup-git')

if __name__=='__main__':main()

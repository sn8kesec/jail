#!/usr/bin/env python3
"""Install the Claude Code status line for plain (non-Jail) use: copy it and point settings.json at it."""
import argparse,json,os,shlex,shutil,sys,uuid
from pathlib import Path
SOURCE=Path(__file__).resolve().parent
FILES=('statusline.py','terminal-statusline.sh','configuration.env.example')

def regular(path):
 """Refuse to write through a symlink or over a non-file; installers must not be redirectable."""
 if path.is_symlink() or (path.exists() and not path.is_file()):raise SystemExit(f'{path} must be a regular file, not a symlink; move it aside, then rerun')
 return path

def replace(path,text):
 regular(path);tmp=path.with_name(f'.{path.name}.{uuid.uuid4().hex}')
 mode=path.stat().st_mode&0o777 if path.exists() else 0o600  # settings can hold secrets: never wider than before
 try:
  with os.fdopen(os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode),'w') as stream:os.fchmod(stream.fileno(),mode);stream.write(text)
  os.replace(tmp,path)
 finally:tmp.unlink(missing_ok=True)

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--target',default=str(Path.home()/'.local/share/claude-statusline'),help='where to copy the status line (default: %(default)s)')
 p.add_argument('--force',action='store_true',help='replace an existing, different statusLine setting')
 args=p.parse_args()
 target=Path(args.target).expanduser().resolve()
 for name in FILES:
  (target/name).parent.mkdir(parents=True,exist_ok=True);regular(target/name);shutil.copy2(SOURCE/name,target/name)
 catalog=regular(target/'model-catalog.json')  # keep a catalog the user has already filled in
 if not catalog.exists():shutil.copy2(SOURCE/'model-catalog.json',catalog)
 settings=Path(os.environ.get('CLAUDE_CONFIG_DIR',Path.home()/'.claude')).expanduser()/'settings.json'
 regular(settings)
 try:data=json.loads(settings.read_text()) if settings.exists() else {}
 except ValueError:raise SystemExit(f'{settings} is not valid JSON; fix it, then rerun')
 if not isinstance(data,dict):raise SystemExit(f'{settings} is not a JSON object; fix it, then rerun')
 # Quoted for the shell, so a target path with quotes, $ or spaces can't change the command.
 wanted={'type':'command','command':'sh '+shlex.quote(f'{target}/terminal-statusline.sh')}
 current=data.get('statusLine')
 if current not in (None,wanted) and not args.force:
  raise SystemExit(f'Copied to {target}, but {settings} already has a different statusLine:\n  {json.dumps(current)}\nRerun with --force to replace it.')
 data['statusLine']=wanted
 settings.parent.mkdir(parents=True,exist_ok=True)
 replace(settings,json.dumps(data,indent=2)+'\n')
 print(f'Installed to {target} and set statusLine in {settings}. Restart Claude Code to see it.')

if __name__=='__main__':main()

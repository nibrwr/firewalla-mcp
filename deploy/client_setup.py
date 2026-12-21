"""One attended host per invocation. Run from the reviewed zip application."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
import zipfile

from check_client import check, load, store, verify
from codex_entry import codex_session, configure, identity, require, restore, write


def main():
    os.umask(0o077)
    name,action=sys.argv[1:3]
    require(name in ('M4','M6') and action in ('install','verify','restore'))
    chip=subprocess.check_output(['/usr/sbin/sysctl','-n','machdep.cpu.brand_string'],text=True)
    require('Apple '+name in chip)
    root=Path.home()/'Library/Application Support/Firewalla MCP Clients'
    config=Path.home()/'.codex/config.toml'
    require(Path(os.environ.get('CODEX_HOME',config.parent)).resolve()==config.parent)
    original=identity(config)
    require(root.resolve()==root)
    target=root/(name+'.json')
    work=root/'codex-135'
    reserve=work/'restore'
    helper=work/'headers.py'
    if action=='restore':
        restore(config,reserve)
        print('Restored prior Codex configuration. Helper inactive.')
        return
    codex=next((p for p in (
        '/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex',
        '/Applications/Codex.app/Contents/Resources/codex',shutil.which('codex')) if p and os.access(p,os.X_OK)),None)
    require(codex)
    version=subprocess.check_output([codex,'--version'],text=True,stderr=subprocess.DEVNULL).strip()
    print(name,'Codex',version,flush=True)
    with zipfile.ZipFile(sys.argv[0]) as package:
        code=package.read('headers.py')
    if action=='install':
        require(not os.path.lexists(work))
        if name=='M6' and not os.path.lexists(target):
            alias=sys.argv[3]
            require(re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]*',alias))
            raw=subprocess.run(['/usr/bin/ssh','-T','-o','StrictHostKeyChecking=yes','-o','BatchMode=yes',
                '-o','UpdateHostKeys=no',alias,
                'cat "$HOME/Library/Application Support/Firewalla MCP Clients/M6-transfer.json"'],
                capture_output=True,timeout=20,check=True).stdout
            root.mkdir(mode=0o700,exist_ok=True)
            write(root/'transfer-plan.json',json.dumps({'path':str(target),'before':'absent','sha256':hashlib.sha256(raw).hexdigest(),
                'verify':'singleton, owner only, TLS and authenticated read','recovery':'hold exact inactive transfer on failed qualification, never duplicate'}).encode())
            store(target,raw)
    require(root.stat().st_uid==os.getuid() and not root.stat().st_mode&0o077)
    cfg=load(target)
    require(cfg['name']==name)
    if name=='M6':
        require(hashlib.sha256(target.read_bytes()).hexdigest()==json.loads((root/'transfer-plan.json').read_bytes())['sha256'])
    check(cfg)
    print('PASS DNS, trusted HTTPS, anonymous denial, authenticated snapshot and health',flush=True)
    if action=='install':
        require(identity(config)==original)
        work.mkdir(mode=0o700)
        write(work/'intent.json',json.dumps({'before':original,'helper':'absent','server':'firewalla_security',
            'restore':'guard saved config and original inode, withdraw helper with no prior use on failure'}).encode())
        write(helper,code)
        command=shlex.join([sys.executable,'-IB',str(helper),name])
        configure(config,reserve,cfg['endpoint'],command,original)
    try:
        require(helper.read_bytes()==code and identity(config)==json.loads((reserve/'plan.json').read_bytes())['candidate'])
        snapshot,health=codex_session(codex,work)
        verify(snapshot,health)
        require(identity(config)==json.loads((reserve/'plan.json').read_bytes())['candidate'])
        proof={'client':name,'version':version,'thread':'fresh ephemeral','tools':2,'schema':snapshot['schema'],
               'observedAt':health['observedAt'],'state':health['state'],'utc':datetime.datetime.now(datetime.timezone.utc).isoformat()}
        write(work/('proof-'+str(os.getpid())+'.json'),json.dumps(proof).encode())
        print('PASS',name,'Codex 2 tools, snapshot schema 2, fresh matching health',health['observedAt'])
    except BaseException:
        if action=='install':
            restore(config,reserve)
            require(helper.read_bytes()==code and identity(config)==original)
            helper.rename(reserve/'withdrawn-helper.py')
            print('Restored exact prior Codex configuration')
        raise


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        tb=exc.__traceback__
        while tb.tb_next:
            tb=tb.tb_next
        print('STOP',type(exc).__name__,Path(tb.tb_frame.f_code.co_filename).name,tb.tb_lineno)
        sys.exit(1)

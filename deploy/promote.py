"""Owner-mode transition after both clients qualify. No launchctl start."""
import hashlib
import json
import os
from pathlib import Path
import re
import ctypes
import subprocess
import sys
import time

from check_client import check,load
from codex_entry import require,write,identity


def read(path):
    return json.loads(path.read_bytes())


def publish(source,target):
    fn=ctypes.CDLL(None).renamex_np
    fn.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_uint]
    fn.restype=ctypes.c_int
    require(fn(os.fsencode(source),os.fsencode(target),4)==0)


def live(root,before):
    def run(*cmd):
        return subprocess.check_output(cmd,text=True,stderr=subprocess.DEVNULL,timeout=10).strip()
    job=run('/bin/launchctl','print','system/com.nibrwr.firewalla-security-mcp')
    require(re.search(r'\bpid = (\d+)',job)[1]==str(before['pid']))
    for key in ('pid','child'):
        p=before[key]
        require(type(p) is int and p>1)
        uid,ppid,args=run('/bin/ps','-ww','-p',str(p),'-o','uid=,ppid=,command=').split(None,2)
        require(int(uid)==os.getuid() and str(root/'dist/origin.js') in args)
        require(int(ppid)==(1 if key=='pid' else before['pid']))
        require(args.endswith('--worker')==(key=='child'))
    return run('/usr/sbin/sysctl','-n','kern.bootsessionuuid')


def transition(root,record,rev,restore=False):
    receipt=root/'start'
    state=root/'start.status'
    marker=root/'start.normal'
    before=read(state)
    require(root.resolve()==root and root.stat().st_uid==os.getuid() and not root.stat().st_mode&0o077)
    require(before['revision']==rev and before['starts']==1 and before['pid']==read(receipt)['pid'])
    require(before['mode'] in (('normal','controlled') if restore else ('controlled',)))
    try:
        boot=live(root,before)
    except Exception:
        # Without confirmed process identity do not disturb a different job.
        print('STOP verify supervisor and marker before any new boot or operation')
        raise
    expected=(rev+'\n').encode()
    plan=record/'promotion-plan.json'
    value={'boot':boot,'before':before,'receipt':identity(receipt),'marker':str(marker),'expected':hashlib.sha256(expected).hexdigest(),
           'startup':'launchd once per boot with supervisor, two worker recoveries after 5s then 30s',
           'verification':'same supervisor and worker, normal acknowledgment and authenticated read',
           'restore':'withdraw only exact marker, same PID controlled acknowledgment and read'}
    if restore:
        saved=read(plan)
        require(saved['boot']==boot)
        require(saved['receipt']==identity(receipt) and saved['before']==dict(before,mode='controlled'))
        require(marker.read_bytes()==expected and identity(marker)==read(record/'marker.json'))
        write(record/'restore-start',b'1')
        require(not os.path.lexists(record/'withdrawn'))
        publish(marker,record/'withdrawn')
    else:
        require(not os.path.lexists(marker) and read(record/'clients.json')=={'M4':rev,'M6':rev})
        write(plan,json.dumps(value).encode())
        staged=record/'staged'
        write(staged,expected)
        write(record/'marker.json',json.dumps(identity(staged)).encode())
        require(read(state)==before and live(root,before)==boot)
        publish(staged,marker)
    desired=dict(before,mode='controlled' if restore else 'normal')
    # The supervisor watches its own private directory. Never signal a saved PID.
    for _ in range(60):
        if read(state)==desired:
            break
        time.sleep(.1)
    require(read(state)==desired and live(root,desired)==boot)
    check(load(root.parent/'Firewalla MCP Clients/M4.json'))
    require(read(state)==desired and live(root,desired)==boot)
    write(record/('restored' if restore else 'promoted'),json.dumps(desired).encode())
    print('PASS',desired['mode'],'unchanged worker and supervisor, verified authenticated read')


if __name__=='__main__':
    root=Path.home()/'Library/Application Support/Firewalla MCP'
    record=Path(sys.argv[1])
    require(sys.argv[3] in ('promote','restore'))
    try:
        transition(root,record,sys.argv[2],sys.argv[3]=='restore')
    except BaseException:
        if sys.argv[3]=='promote' and (root/'start.normal').exists() and (record/'marker.json').exists() and not (record/'promoted').exists():
            transition(root,record,sys.argv[2],True)
        raise

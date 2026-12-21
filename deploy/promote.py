"""Owner-mode transition after both clients qualify. No launchctl start."""
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import time

from check_client import check,load
from codex_entry import require,write,identity


def read(path):
    return json.loads(path.read_bytes())


def transition(root,record,rev,restore=False):
    receipt=root/'start'
    state=root/'start.status'
    marker=root/'start.normal'
    before=read(state)
    require(root.resolve()==root and root.stat().st_uid==os.getuid() and not root.stat().st_mode&0o077)
    require(before['revision']==rev and before['starts']==1 and before['pid']==read(receipt)['pid'])
    require(before['mode']==('normal' if restore else 'controlled'))
    os.kill(before['child'],0)
    expected=(rev+'\n').encode()
    plan=record/'promotion-plan.json'
    value={'before':before,'receipt':identity(receipt),'marker':str(marker),'expected':hashlib.sha256(expected).hexdigest(),
           'startup':'launchd once per boot with supervisor, two worker recoveries after 5s then 30s',
           'verification':'same supervisor and worker, normal acknowledgment and authenticated read',
           'restore':'withdraw only exact marker, same PID controlled acknowledgment and read'}
    if restore:
        saved=read(plan)
        require(saved['receipt']==identity(receipt) and saved['before']==dict(before,mode='controlled'))
        require(marker.read_bytes()==expected and identity(marker)==read(record/'marker.json'))
        write(record/'restore-start',b'1')
        require(not os.path.lexists(record/'withdrawn'))
        marker.rename(record/'withdrawn')
    else:
        require(not os.path.lexists(marker) and read(record/'clients.json')=={'M4':rev,'M6':rev})
        write(plan,json.dumps(value).encode())
        write(marker,expected)
        write(record/'marker.json',json.dumps(identity(marker)).encode())
    desired=dict(before,mode='controlled' if restore else 'normal')
    os.kill(before['pid'],signal.SIGUSR2)
    for _ in range(60):
        if read(state)==desired:
            break
        time.sleep(.1)
    require(read(state)==desired)
    check(load(root.parent/'Firewalla MCP Clients/M4.json'))
    require(read(state)==desired)
    write(record/('restored' if restore else 'promoted'),json.dumps(desired).encode())
    print('PASS',desired['mode'],'unchanged worker and supervisor, verified authenticated read')


if __name__=='__main__':
    root=Path.home()/'Library/Application Support/Firewalla MCP'
    record=Path(sys.argv[1])
    require(sys.argv[3] in ('promote','restore'))
    transition(root,record,sys.argv[2],sys.argv[3]=='restore')

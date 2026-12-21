"""Guard one local Codex MCP table. Preserve the prior inode for recovery."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tomllib

NAME='firewalla_security'
TOOLS={'firewalla_security_snapshot','firewalla_health'}


def require(condition):
    if not condition:
        raise ValueError('precondition')


def write(path,raw):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())


def identity(path):
    s=path.lstat()
    require(path.resolve()==path and stat.S_ISREG(s.st_mode) and s.st_nlink==1
            and s.st_uid==os.getuid() and not s.st_mode&0o022)
    return [s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,hashlib.sha256(path.read_bytes()).hexdigest()]


def swap(path,slot,prior,candidate):
    require(identity(path)==prior and identity(slot)==candidate)
    fn=ctypes.CDLL(None,use_errno=True).renamex_np
    fn.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_uint]
    fn.restype=ctypes.c_int
    require(fn(os.fsencode(path),os.fsencode(slot),2)==0)
    require(identity(path)==candidate and identity(slot)==prior)


def configure(path,reserve,endpoint,helper,expected=None):
    prior=identity(path)
    require(expected is None or prior==expected)
    before=path.read_bytes()
    parsed=tomllib.loads(before.decode())
    require(NAME not in parsed.get('mcp_servers',{}))
    body={'url':endpoint,'http_headers_helper':helper,'enabled_tools':sorted(TOOLS),
          'startup_timeout_sec':20,'tool_timeout_sec':25}
    extra='\n[mcp_servers.'+NAME+']\n'+''.join(k+' = '+json.dumps(v)+'\n' for k,v in body.items())
    after=before+extra.encode()
    parsed.setdefault('mcp_servers',{})[NAME]=body
    require(parsed==tomllib.loads(after.decode()))
    reserve.mkdir(mode=0o700)
    slot=reserve/'original.toml'
    subprocess.run(['/usr/bin/ditto',str(path),str(slot)],check=True)
    require(identity(slot)[2:]==prior[2:])
    with slot.open('ab') as out:
        out.write(extra.encode())
        out.flush()
        os.fsync(out.fileno())
    candidate=identity(slot)
    require(slot.read_bytes()==after)
    record={'target':str(path),'prior':prior,'candidate':candidate,'added':NAME,
            'verify':'fresh Codex discovery and both read-only tools',
            'recover':'exchange matching inodes and verify prior bytes, halt on drift'}
    write(reserve/'plan.json',json.dumps(record).encode())
    swap(path,slot,prior,candidate)


def restore(path,reserve):
    r=json.loads((reserve/'plan.json').read_bytes())
    require(str(path)==r['target'])
    swap(path,reserve/'original.toml',r['candidate'],r['prior'])


def codex_session(exe,cwd):
    """Direct tool calls on a new ephemeral Codex thread. No model turn."""
    proc=subprocess.Popen([str(exe),'app-server','--listen','stdio://'],cwd=cwd,
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        text=True,encoding='utf-8')
    import threading
    timeout=threading.Timer(85,proc.kill)
    timeout.start()
    sequence=0
    def rpc(method,params):
        nonlocal sequence
        sequence+=1
        proc.stdin.write(json.dumps({'method':method,'id':sequence,'params':params})+'\n')
        proc.stdin.flush()
        for line in proc.stdout:
            value=json.loads(line)
            if value.get('id')==sequence and 'method' not in value:
                if 'error' in value:
                    raise RuntimeError(method+' rejected')
                return value['result']
        raise RuntimeError(method+' unavailable')
    try:
        rpc('initialize',{'clientInfo':{'name':'firewalla_acceptance','version':'1'},
                          'capabilities':{'experimentalApi':True}})
        proc.stdin.write('{"method":"initialized","params":{}}\n')
        proc.stdin.flush()
        tid=rpc('thread/start',{'ephemeral':True,'cwd':str(cwd)})['thread']['id']
        params={'threadId':tid,'serverName':NAME,'detail':'toolsAndAuthOnly'}
        data=rpc('mcpServerStatus/list',params)['data']
        servers=[s for s in data if s['name']==NAME]
        if len(servers)!=1 or set(servers[0]['tools'])!=TOOLS:
            state=servers[0].get('runtimeStatus') if servers else None
            raise RuntimeError('discovery '+(state if state in ('notStarted','starting','authenticationRequired','failed','disabled') else 'incomplete'))
        print('Codex thread discovered both tools',flush=True)
        def call(tool):
            result=rpc('mcpServer/tool/call',{'threadId':tid,'server':NAME,'tool':tool,'arguments':{}})
            if result.get('isError'):
                raise RuntimeError('read unavailable')
            return json.loads(result['content'][0]['text'])
        snapshot=call('firewalla_security_snapshot')
        health=call('firewalla_health')
        return snapshot,health
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        timeout.cancel()

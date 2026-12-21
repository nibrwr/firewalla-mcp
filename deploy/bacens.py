"""Attended BACENS transaction. The isolated operator verifies these bytes before execution."""
import copy
import ctypes
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import socket
import stat
import subprocess
import sys
import time

INSTALL=Path('/Library/Application Support/BACENS/LAN-TLS')
TOOLS=INSTALL/'tools'
ROOT=Path('/var/db/bacens-lan-tls')
CONFIG=INSTALL/'config'
REG=ROOT/'monitoring/registry.json'
ACTIVE=CONFIG/'active.json'
PREVIOUS=CONFIG/'previous.json'
FILES=[REG,ACTIVE,PREVIOUS]
LABEL='com.nibrwr.firewalla-security-mcp'
JOB='system/'+LABEL
PLIST=Path('/Library/LaunchDaemons')/(LABEL+'.plist')
SOCK=ROOT/'backend/firewalla-mcp.sock'
PY='/Library/Developer/CommandLineTools/usr/bin/python3'
NODE='/opt/homebrew/Cellar/node/26.13.1/bin/node'
PINS={
    'lan_tls.py':'7f3a5d06242df7e24324f7cff7472273c57ddef55680b0159f71b6da2fbede0d',
    'gatewayctl.py':'a483892b5ebe1e855e2c1bf02a868a3a4687723579db2e47d2b958f3a42b8e85',
    'launch_gateway.py':'d320de6a08e0a87fc6f14548b358b5b36f0f5fa17b891694d0ab2c0fb51fda1a',
}
PRIVATE=[ipaddress.ip_network(c) for c in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]


def require(ok):
    if not ok:
        raise ValueError('guard')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def enroll(prior,namespace,clients):
    require(prior['certificate']=='wildcard' and len(clients)==2 and len(set(clients))==2)
    require(prior['listen']==clients[:1] and all(any(ipaddress.IPv4Address(x) in n for n in PRIVATE) for x in clients))
    require(not any(s['name']=='firewalla-mcp' or s.get('upstream',{}).get('address')==str(SOCK)
                    for s in prior['services']))
    proposal=copy.deepcopy(prior)
    proposal['services'].append(dict(name='firewalla-mcp',hostname='firewalla-mcp.'+namespace,
        upstream=dict(transport='unix',address=str(SOCK)),sources=[x+'/32' for x in clients],
        authentication='application',health=dict(path='/health',status=200,json=dict(status='ok',service='firewalla-mcp')),
        limits=dict(request_bytes=16384,timeout_seconds=15),access_logs='off',monitoring_owner='BACENS',rollback='previous-config'))
    return proposal


def check_rollback(actual,before,after):
    require(len(actual)==len(before)==len(after)==3)
    require(all(x in (y,z) for x,y,z in zip(actual,before,after)))


def run(*args,timeout=15):
    r=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    require(r.returncode==0)
    return r.stdout.strip()


def loaded():
    r=subprocess.run(['/bin/launchctl','print',JOB],capture_output=True,text=True,timeout=8)
    if r.returncode:
        require('Could not find service' in r.stdout+r.stderr)
        return ''
    require('path = '+str(PLIST) in r.stdout)
    return r.stdout


def write(path,raw,mode=0o600):
    with os.fdopen(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,mode),'wb') as f:
        f.write(raw)
        os.fchmod(f.fileno(),mode)
        f.flush()
        os.fsync(f.fileno())
    require(path.read_bytes()==raw)


def replace(path,raw):
    staged=path.with_name('.fw135-'+path.name)
    s=path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid==0)
    write(staged,raw)
    os.chown(staged,0,s.st_gid)
    os.chmod(staged,stat.S_IMODE(s.st_mode))
    os.replace(staged,path)
    require(path.read_bytes()==raw)


def tls(host,path):
    return run('/usr/bin/curl','-q','--noproxy','*','--max-time','8','-sS',
               '-o','/dev/null','-w','%{http_code}','https://'+host+path)


def incumbents(namespace):
    require('state = running' in run('/bin/launchctl','print','system/com.nibrwr.lan-tls.caddy'))
    return [tls(label+'.'+namespace,'/health') for label in ('apps','tls-check','tls-check-secondary')]


def remember_socket(recovery):
    s=SOCK.lstat()
    require(stat.S_ISSOCK(s.st_mode) and s.st_uid==0 and s.st_nlink==1)
    require((recovery/'start').stat().st_mtime-1<=s.st_birthtime<=time.time()+1)
    write(recovery/'socket.json',json.dumps([s.st_dev,s.st_ino,s.st_birthtime]).encode())


def secure_rollback_identity(recovery):
    if PLIST.exists():
        require(PLIST.samefile(recovery/'job.plist'))
        job=loaded()
        if os.path.lexists(SOCK) and not os.path.lexists(recovery/'socket.json'):
            require(bool(job))
            remember_socket(recovery)
    else:
        require(not loaded() and not os.path.lexists(SOCK))


def withdraw_socket(recovery):
    # On Darwin bootout may leave the inactive pathname. Preserve its inode.
    require(not loaded() and not os.path.lexists(PLIST))
    if not os.path.lexists(SOCK):
        return
    expected=json.loads((recovery/'socket.json').read_bytes())
    def owned():
        s=SOCK.lstat()
        require(stat.S_ISSOCK(s.st_mode) and s.st_uid==0 and s.st_nlink==1
                and [s.st_dev,s.st_ino,s.st_birthtime]==expected)
    owned()
    with socket.socket(socket.AF_UNIX) as test:
        test.settimeout(1)
        require(test.connect_ex(str(SOCK))==errno.ECONNREFUSED)
    require(SOCK.name not in run('/usr/sbin/lsof','-nP','-U',timeout=25))
    dest=recovery/'withdrawn.sock'
    require(not os.path.lexists(dest) and not loaded())
    move=ctypes.CDLL(None).renamex_np
    move.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_uint]
    move.restype=ctypes.c_int
    owned()
    require(move(os.fsencode(SOCK),os.fsencode(dest),4)==0)
    require(not os.path.lexists(SOCK) and dest.lstat().st_ino==expected[1])


def operator(data,action):
    require(os.geteuid()==0 and sys.flags.isolated and not sys.flags.optimize)
    os.umask(0o077)
    os.environ.clear()
    os.environ.update(PATH='/usr/bin:/bin:/usr/sbin:/sbin',HOME='/var/root')
    for d in [INSTALL.parent.parent,INSTALL.parent,INSTALL,TOOLS,CONFIG,ROOT,REG.parent,PLIST.parent]:
        s=d.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022)
    for name,pin in PINS.items():
        path=TOOLS/name
        s=path.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and sha(path.read_bytes())==pin)
    sys.path.insert(0,str(TOOLS))
    import gatewayctl as ctl
    from lan_tls import NAMESPACE
    lock=os.open(CONFIG/'.config.lock',os.O_RDWR|os.O_NOFOLLOW)
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    attempt=data['attempt']
    require(attempt in (1,2) and action in ('adopt','restore'))
    recovery=Path('/private/var/db')/('firewalla-135-'+str(attempt))
    for path in FILES:
        ctl.protected_file(path)
    require(stat.S_IMODE(REG.stat().st_mode)==0o600)
    backend=SOCK.parent.lstat()
    require(stat.S_ISDIR(backend.st_mode) and stat.S_IMODE(backend.st_mode)==0o750 and
            backend.st_uid==461 and backend.st_gid==462 and pwd.getpwnam('_bacens_tls_gateway').pw_uid==460)
    owner=pwd.getpwuid(data['uid'])
    require(owner.pw_uid>=501 and owner.pw_dir=='/Users/'+owner.pw_name)
    release=Path(owner.pw_dir)/'Library/Application Support/Firewalla MCP'
    program=[NODE,'--env-file='+str(release/'private.env'),str(release/'dist/origin.js')]
    job=bytes.fromhex(data['plist'])
    template=plistlib.loads(job)
    require(template==dict(Label=LABEL,UserName=owner.pw_name,ProgramArguments=program,
        Sockets={'Firewalla':dict(SockPathName='/private'+str(SOCK),SockPassive=True,SockType='stream',SockPathMode=438)},
        RunAtLoad=True,LaunchOnlyOnce=True,KeepAlive=False,ThrottleInterval=60,Umask=63,ProcessType='Background'))
    if action=='adopt':
        require(not os.path.lexists(recovery) and not loaded() and
                LABEL not in run('/bin/launchctl','print-disabled','system') and
                not any(os.path.lexists(f) for f in (PLIST,SOCK,release/'start',release/'start.normal',release/'start.status')))
        require(release.resolve()==release and release.stat().st_uid==owner.pw_uid and not release.stat().st_mode&0o077)
        for name,expected in data['artifacts'].items():
            p=release/name
            require(p.resolve()==p and release in p.parents and p.stat().st_uid==owner.pw_uid
                    and p.is_file() and not p.stat().st_mode&0o022 and sha(p.read_bytes())==expected)
        before=[p.read_bytes() for p in FILES]
        require([sha(v) for v in before]==data['prior'])
        original=ctl.read_registry(REG,'production',ROOT)
        old=ctl.read_object(ACTIVE)
        require(old==ctl.api(ROOT,'GET')==ctl.render(original,'production',ROOT))
        proposal=enroll(original,NAMESPACE,data['clients'])
        name=proposal['services'][-1]['hostname']
        require({r[4][0] for r in socket.getaddrinfo(name,443)}==set(original['listen']))
        require(plistlib.loads((PLIST.parent/'com.nibrwr.lan-tls.caddy.plist').read_bytes())['Sockets']['HTTPS']['SockNodeName']==original['listen'][0])
        states=incumbents(NAMESPACE)
        require(all(v in ('200','403') for v in states))
        candidate=ctl.render(proposal,'production',ROOT)
        require(ctl.immutable(old)==ctl.immutable(candidate))
        ctl.validate(ACTIVE,old,'production',ROOT,None)
        ctl.validate(ACTIVE,candidate,'production',ROOT,None)
        recovery.mkdir(mode=0o700)
        for path,raw in zip(FILES,before):
            write(recovery/path.name,raw)
        write(recovery/'candidate.json',ctl.encoded(proposal))
        require(ctl.read_registry(recovery/'candidate.json','production',ROOT)==proposal)
        write(recovery/'job.plist',job,0o644)
        run('/usr/bin/plutil','-lint',str(recovery/'job.plist'))
        write(recovery/'plan.json',ctl.encoded(dict(data=data,incumbents=states,old=sha(ctl.encoded(old)),
            candidate=sha(ctl.encoded(candidate)),recovery='guard all three files and live API, reverse controller transaction, restore exact bytes, unload matching job only, prove absence and incumbent status')))
    else:
        receipt=ctl.read_object(recovery/'plan.json')
        require(receipt['data']==data and (recovery/'start').read_bytes()==b'1')
        require(not os.path.lexists(recovery/'restoring') and not os.path.lexists(recovery/'restored'))
        states=receipt['incumbents']
        before=[(recovery/p.name).read_bytes() for p in FILES]
        require([sha(v) for v in before]==data['prior'])
        old=json.loads(before[1])
        proposal=ctl.read_registry(recovery/'candidate.json','production',ROOT)
        candidate=ctl.render(proposal,'production',ROOT)
        require(sha(ctl.encoded(candidate))==receipt['candidate'])
    after=[ctl.encoded(proposal),ctl.encoded(candidate),ctl.encoded(old)]

    def revert():
        check_rollback([p.read_bytes() for p in FILES],before,after)
        current=ctl.read_object(ACTIVE)
        require(current in (old,candidate) and ctl.api(ROOT,'GET')==current)
        require(not os.path.lexists(PLIST) or (not PLIST.is_symlink() and PLIST.read_bytes()==job))
        secure_rollback_identity(recovery)
        write(recovery/'restoring',b'1')
        if current!=old:
            ctl.transaction(ROOT,ACTIVE,PREVIOUS,candidate,old)
        for path,raw in zip(FILES,before):
            if path.read_bytes()!=raw:
                replace(path,raw)
        require(ctl.api(ROOT,'GET')==old and [p.read_bytes() for p in FILES]==before)
        if PLIST.exists():
            require(PLIST.samefile(recovery/'job.plist'))
            if loaded():
                run('/bin/launchctl','bootout',JOB)
            require(not loaded())
            PLIST.rename(recovery/'withdrawn.plist')
        for _ in range(50):
            if not os.path.lexists(SOCK):
                break
            time.sleep(.1)
        withdraw_socket(recovery)
        require(not loaded() and not os.path.lexists(SOCK) and incumbents(NAMESPACE)==states)
        write(recovery/'restored',b'1')
        print('RESTORED job absence, registry, live and saved gateway, incumbent readback')

    if action=='restore':
        revert()
        return
    require([p.read_bytes() for p in FILES]==before and ctl.api(ROOT,'GET')==old and not loaded())
    write(recovery/'start',b'1')
    phase='bootstrap'
    try:
        os.link(recovery/'job.plist',PLIST)
        run('/bin/launchctl','bootstrap','system',str(PLIST))
        phase='origin'
        for _ in range(80):
            if SOCK.is_socket() and (release/'start.status').is_file():
                break
            time.sleep(.15)
        remember_socket(recovery)
        info=loaded()
        pid=re.search(r'\bpid = (\d+)',info)
        require(pid and run('/bin/ps','-p',pid[1],'-o','user=')==owner.pw_name and SOCK.is_socket())
        state=ctl.read_object(release/'start.status')
        require(state['pid']==int(pid[1])==ctl.read_object(release/'start')['pid']
                and state['mode']=='controlled' and state['starts']==1 and state['revision']==data['revision'])
        require(type(state['child']) is int and state['child']>1 and
                run('/bin/ps','-p',str(state['child']),'-o','ppid=')==pid[1])
        probe="""import http.client,socket,sys,json
with socket.socket(socket.AF_UNIX) as c:
 c.settimeout(10)
 c.connect(sys.argv[1])
 c.sendall(('GET /health HTTP/1.1\\r\\nHost: '+sys.argv[2]+'\\r\\nX-Forwarded-Host: '+sys.argv[2]+'\\r\\nX-Forwarded-Proto: https\\r\\nX-Forwarded-For: '+sys.argv[3]+'\\r\\n\\r\\n').encode())
 r=http.client.HTTPResponse(c)
 r.begin()
 if r.status!=200 or json.loads(r.read())!={'service':'firewalla-mcp','status':'ok'}:sys.exit(1)"""
        run('/usr/bin/sudo','-n','-u','_bacens_tls_gateway','-g','_bacens_tls_gateway','--',
            PY,'-I','-B','-c',probe,str(SOCK),name,data['clients'][0])
        require([p.read_bytes() for p in FILES]==before and ctl.api(ROOT,'GET')==old)
        phase='registration'
        write(recovery/'registration-start',b'1')
        ctl.transaction(ROOT,ACTIVE,PREVIOUS,old,candidate)
        require(REG.read_bytes()==before[0])
        replace(REG,after[0])
        phase='postflight'
        require([p.read_bytes() for p in FILES]==after and ctl.api(ROOT,'GET')==candidate)
        require(ctl.read_registry(REG,'production',ROOT)==proposal)
        require(tls(name,'/health')=='200' and tls(name,'/mcp')=='401' and incumbents(NAMESPACE)==states)
        require('state = running' in loaded())
        write(recovery/'provisional',b'1')
        print('PROVISIONAL bootstrap, kernel peer, one registration, verified TLS, 200 health, 401 unauthenticated, incumbent parity')
    except BaseException as failure:
        print('FAILED',phase,type(failure).__name__,failure.__traceback__.tb_lineno)
        revert()
        raise

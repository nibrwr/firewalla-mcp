"""One isolated macOS launchd descriptor fixture. No live service code or configuration."""
import os
from pathlib import Path
import plistlib
import socket
import subprocess
import tempfile
import time


def run(*args):
    return subprocess.run(['/bin/launchctl',*args],text=True,capture_output=True,timeout=15)


def require(ok):
    if not ok:
        raise RuntimeError('socket fixture mismatch')


def main():
    with tempfile.TemporaryDirectory(prefix='fw135-test-',dir='/private/tmp') as folder:
        root=Path(folder)
        label='com.nibrwr.fixture.'+root.name
        domain='gui/'+str(os.getuid())
        job=domain+'/'+label
        sock=root/'probe.sock'
        # Replace only the allowed socket pathname in the test binary.
        source=Path('deploy/gateway.c').read_text()
        old='db/bacens-lan-tls/backend/firewalla-mcp[.]sock'
        require(old in source)
        source=source.replace('^(/private)?/var/(', '^(/private)?/(').replace(old,
            'tmp/'+root.name+'/probe[.]sock').replace('|run/com','|var/run/com')
        (root/'test.c').write_text(source)
        subprocess.run(['clang','-Wall','-Werror','-bundle','-undefined','dynamic_lookup',
            '-I/opt/homebrew/include/node',str(root/'test.c'),'-o',str(root/'fixture.node')],check=True)
        probe=root/'probe.cjs'
        probe.write_text("""
const n=require('./fixture.node'), fs=require('node:fs');
try{
 if(!process.argv[2]){
  const fd=n.activate();
  const p=require('node:child_process').spawn(process.execPath,[__filename,'child'],{stdio:['ignore','ignore','ignore',fd]});
  p.on('exit',code=>{if(code)fs.writeFileSync(__dirname+'/failed','child')});
 }else{
  const server=require('node:net').createServer(c=>{
   c.end(n.peer(c._handle.fd)===process.getuid()?'verified':'invalid');
   server.close();
  });
  server.listen({fd:n.inherited(),exclusive:true},()=>fs.writeFileSync(__dirname+'/ready','1'));
  setTimeout(()=>process.exit(1),8000).unref();
 }
}catch{fs.writeFileSync(__dirname+'/failed','descriptor')}
""")
        plist=root/'job.plist'
        plist.write_bytes(plistlib.dumps(dict(Label=label,ProgramArguments=['/opt/homebrew/bin/node',str(probe)],
            Sockets={'Firewalla':dict(SockPathName=str(sock),SockPassive=True,SockType='stream',SockPathMode=0o600)},
            RunAtLoad=True,LaunchOnlyOnce=True,KeepAlive=False,Umask=63)))
        require(run('print',job).returncode!=0)
        try:
            require(run('bootstrap',domain,str(plist)).returncode==0)
            for _ in range(100):
                if (root/'ready').exists() or (root/'failed').exists():
                    break
                time.sleep(.08)
            if (root/'failed').exists():
                raise RuntimeError('failed '+(root/'failed').read_text())
            require((root/'ready').is_file())
            with socket.socket(socket.AF_UNIX) as c:
                c.settimeout(5)
                c.connect(str(sock))
                require(c.recv(64)==b'verified')
        finally:
            info=run('print',job)
            if info.returncode==0:
                require(str(plist) in info.stdout)
                require(run('bootout',job).returncode==0)
            require(run('print',job).returncode!=0)
            if sock.is_socket():
                original=sock.stat().st_ino
                sock.rename(root/'withdrawn')
                require((root/'withdrawn').stat().st_ino==original and not sock.exists())
        print('PASS launchd activation, inherited descriptor, kernel UID and exact withdrawal')


if __name__=='__main__':
    main()

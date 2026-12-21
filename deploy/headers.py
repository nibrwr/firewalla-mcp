"""Private local HTTP header helper for Codex. Never run interactively."""
import json
import os
from pathlib import Path
import re
import stat
import sys

if __name__=='__main__':
    if sys.stdout.isatty() or len(sys.argv)!=2 or sys.argv[1] not in ('M4','M6'):
        sys.exit(1)
    try:
        root=Path.home()/'Library/Application Support/Firewalla MCP Clients'
        if root.resolve()!=root or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077:
            sys.exit(1)
        path=root/(sys.argv[1]+'.json')
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
            s=os.fstat(f.fileno())
            if (not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o077
                    or s.st_nlink!=1 or s.st_size>2048):
                sys.exit(1)
            cfg=json.load(f)
        if cfg['name']!=sys.argv[1] or not re.fullmatch(r'[A-Za-z0-9_-]{43}',cfg['token']):
            sys.exit(1)
        print(json.dumps({'Authorization':'Bearer '+cfg['token']}))
    except Exception:
        sys.exit(1)

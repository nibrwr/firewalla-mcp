"""One manual M4/M6 check over verified private HTTPS. Prints no evidence or token."""
import datetime
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import sys
from urllib.parse import urlsplit

PRIVATE = [ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
TOOLS = {'firewalla_security_snapshot','firewalla_health'}


def require(ok):
    if not ok:
        raise ValueError('Client check failed')


def validate(raw):
    require(0 < len(raw) <= 2048)
    value = json.loads(raw)
    require(set(value) == {'endpoint','name','address','token'})
    require(value['name'] in ('M4','M6'))
    require(any(ipaddress.IPv4Address(value['address']) in n for n in PRIVATE))
    require(re.fullmatch(r'https://firewalla-mcp[.][a-z0-9.-]+/mcp',value['endpoint']))
    require(re.fullmatch(r'[A-Za-z0-9_-]{43}',value['token']))
    return value


def store(path, raw):
    require(validate(raw)['name']=='M6')
    require(path.resolve()==path and path.parent.stat().st_uid==os.getuid()
            and not path.parent.stat().st_mode & 0o077)
    with os.fdopen(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())


def load(path):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as source:
        info=os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid()
                and info.st_nlink==1 and not info.st_mode & 0o077)
        return validate(source.read(2049))


def verify(snapshot,health):
    require(snapshot['schema']==2 and health['state']=='fresh'
            and health['maxAgeSeconds']==30 and snapshot['observedAt']==health['observedAt'])
    when=datetime.datetime.fromisoformat(snapshot['observedAt'].replace('Z','+00:00'))
    require(0 <= (datetime.datetime.now(datetime.timezone.utc)-when).total_seconds() < 30)
    require(snapshot['sources']==['policies','init','networkConfig'])
    for section, keys in {
        'vpn': ('server','wireguardServer','wireguardEnabledInterfaces','peers'),
        'monitoring': ('on','off','unknown'),
        'dns': ('globalDoh','profileDohOff','profileDohUnknown'),
        'security': ('acl','cyberSecurityRuntime'),
        'exposure': ('forwardRecords','upnpRecords'),
        'evidence': ('profiles','exceptions','monitoring'),
        'review': ('confidence','facts','checks'),
    }.items():
        require(isinstance(snapshot.get(section),dict) and set(keys)<=snapshot[section].keys())
    review=snapshot['review']
    require(review['confidence']=='observed-fields-only')
    facts=review['facts']
    require(set(facts)=={'coverage','rules','exceptions','dns','globalDoh','monitoring',
                         'vpn','wireguard','effectiveAccess','activePeers','firmwareCurrent'})
    require(all(facts[k]=='unknown' for k in ('effectiveAccess','activePeers','firmwareCurrent')))
    require(isinstance(review['checks'],list) and len(set(review['checks']))==len(review['checks']))
    required={'check-forwarding','confirm-patch','verify-peer-activity'}
    if facts['coverage']=='incomplete':
        required.add('reconcile-feeds')
    if facts['rules']=='inbound':
        required.add('review-inbound-scope')
    if facts['dns'] in ('profile-off','profile-off-and-unknown'):
        required.add('check-profile-resolvers')
    if facts['dns'] in ('unknown','profile-off-and-unknown'):
        required.add('obtain-profile-policy')
    require(facts['coverage'] in ('incomplete','reported-only'))
    require(facts['rules'] in ('inbound','no-explicit-inbound-observed'))
    require(facts['dns'] in ('profile-off','profile-off-and-unknown','unknown','no-explicit-off-observed'))
    require(facts['exceptions'] in ('present','unknown','none-observed'))
    require(facts['monitoring'] in ('excluded','excluded-and-unknown','unknown','no-exclusion-observed'))
    require(all(facts[k] in ('on','off','unknown') for k in ('globalDoh','vpn','wireguard')))
    if facts['exceptions']=='present':
        required.add('review-suppressions')
    if facts['exceptions']=='unknown':
        required.add('obtain-exceptions')
    if facts['monitoring'] in ('excluded','excluded-and-unknown'):
        required.add('confirm-exclusions')
    if facts['monitoring'] in ('unknown','excluded-and-unknown'):
        required.add('verify-monitoring')
    if facts['wireguard']=='unknown':
        required.add('check-wireguard-policy')
    if facts['wireguard']=='on':
        required.add('review-peer-grants')
    if facts['vpn']=='on':
        required.add('review-vpn-grants')
    require(required==set(review['checks']))
    def detail(data):
        require(isinstance(data,dict) and isinstance(data.get('items'),list)
                and len(data['items'])<=24 and type(data.get('omitted')) is int and data['omitted']>=0)
        require(all(isinstance(row,dict) and type(row.get('row')) is int and row['row']>0
                    for row in data['items']))
    for name in ('profiles','exceptions','monitoring'):
        if snapshot['evidence'][name] is not None:
            detail(snapshot['evidence'][name])
    require('initPolicies' in snapshot and isinstance(snapshot.get('policies'),dict))
    for feed in (snapshot['policies'],snapshot['initPolicies']):
        if feed is not None:
            rows=feed.get('allowEvidence')
            detail(rows)
            require(len(rows['items'])+rows['omitted']==feed['allow'])
            require(all({'direction','kind','scope','protocol','localPort','remotePort',
                         'state','conditional','hits','upnp'}<=row.keys() for row in rows['items']))


def check(value):
    host=urlsplit(value['endpoint']).hostname
    addr=value['address']
    require({s[4][0] for s in socket.getaddrinfo(host,443)}=={addr})
    context=ssl.create_default_context()
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    def post(method, params, ident, auth=True):
        data={'jsonrpc':'2.0','method':method,'params':params}
        if ident is not None:
            data['id']=ident
        c=http.client.HTTPSConnection(host,443,timeout=16,context=context)
        try:
            c.connect()
            require(c.sock.getpeername()[0]==addr)
            headers={'Accept':'application/json, text/event-stream','Content-Type':'application/json'}
            if auth:
                headers['Authorization']='Bearer '+value['token']
            if method!='initialize':
                headers['MCP-Protocol-Version']='2025-11-25'
            c.request('POST','/mcp',json.dumps(data),headers)
            response=c.getresponse()
            if not auth:
                require(response.status==401)
                return
            require(response.status==(202 if ident is None else 200))
            if ident is None:
                return
            body=response.read(131073)
            require(len(body)<=131072 and response.getheader('Cache-Control')=='no-store')
            reply=json.loads(body)
            require(reply['id']==ident and reply['jsonrpc']=='2.0' and 'error' not in reply)
            return reply['result']
        finally:
            c.close()
    post('tools/list',{},0,False)
    init=post('initialize',{'protocolVersion':'2025-11-25','capabilities':{},
              'clientInfo':{'name':'firewalla-check','version':'1'}},1)
    require(init['protocolVersion']=='2025-11-25')
    post('notifications/initialized',{},None)
    tools=post('tools/list',{},2)['tools']
    require(len(tools)==2 and {t['name'] for t in tools}==TOOLS)
    require(all(t['annotations']['readOnlyHint'] is True and
                t['annotations']['destructiveHint'] is False for t in tools))
    def call(name,i):
        result=post('tools/call',{'name':name,'arguments':{}},i)
        require(not result.get('isError'))
        return json.loads(result['content'][0]['text'])
    verify(call('firewalla_security_snapshot',3),call('firewalla_health',4))


if __name__=='__main__':
    try:
        vault=Path.home()/'Library/Application Support/Firewalla MCP Clients'
        require(sys.argv[1:] in (['--receive'],['M4'],['M6']))
        if sys.argv[1]=='--receive':
            require(not sys.stdin.isatty())
            vault.mkdir(mode=0o700,exist_ok=True)
            path=vault/'M6.json'
            store(path,sys.stdin.buffer.read(2049))
        else:
            path=vault/(sys.argv[1]+'.json')
        value=load(path)
        require(value['name']==path.stem)
        check(value)
        print('PASS verified TLS, 401, initialization, two tools, detailed snapshot and freshness')
    except Exception:
        sys.exit('BLOCKED check local credential, exact private route, authorization and freshness')

"""Credential handling proof with synthetic data only."""
import json
from pathlib import Path
import tempfile
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'deploy'))
from check_client import store, load, validate, verify

class Client(unittest.TestCase):
    def test_exclusive_transfer(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp).resolve()/'client.json'
            data = dict(name='M6', address='192.168.1.7',
                        endpoint='https://firewalla-mcp.example.invalid/mcp', token='z'*43)
            store(p, json.dumps(data).encode())
            self.assertEqual(load(p), data)
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                store(p, json.dumps(data).encode())
            for change in (dict(address='8.8.8.8'),dict(name='M4'),dict(token='short'),
                           dict(endpoint='http://firewalla-mcp.example.invalid/mcp')):
                with self.assertRaises(ValueError):
                    store(p.with_name('bad'), json.dumps({**data,**change}).encode())
            p.chmod(0o644)
            with self.assertRaises(ValueError):
                load(p)
    def test_evidence_required(self):
        health={'observedAt':'t','state':'fresh','maxAgeSeconds':30}
        with self.assertRaises(ValueError):
            verify({'observedAt':'t','schema':2},health)
    def test_partial_evidence_rejected(self):
        import datetime
        t=datetime.datetime.now(datetime.timezone.utc).isoformat()
        health={'state':'fresh','maxAgeSeconds':30,'observedAt':t}
        fragment={'schema':2,'observedAt':t,'sources':['policies','init','networkConfig'],
                  'review':{'confidence':'observed-fields-only','facts':{'effectiveAccess':'unknown'}},
                  'policies':{'allowEvidence':{'items':[]}},'evidence':{'profiles':None,'exceptions':None}}
        with self.assertRaises(ValueError):
            verify(fragment,health)
    def test_real_projection_contract(self):
        import subprocess
        command = """import {snapshot} from './dist/snapshot.js';
        console.log(JSON.stringify(snapshot([{action:'allow',direction:'inbound'}],
        {policy:{vpn:true,wireguard:true},networkProfiles:[{policy:{doh:false}},{}],hosts:[{policy:{monitor:false}},{}],exceptionRules:[{}]},{interface:{}},Date.now())))"""
        data=json.loads(subprocess.check_output(['node','--input-type=module','-e',command]))
        health={'state':'fresh','maxAgeSeconds':30,'observedAt':data['observedAt']}
        verify(data,health)
        steps=data['review']['checks'].copy()
        for item in steps:
            data['review']['checks']=[v for v in steps if v!=item]
            with self.subTest(missing=item),self.assertRaises(ValueError):
                verify(data,health)
        data['review']['checks']=steps+['unsupported']
        with self.assertRaises(ValueError):
            verify(data,health)
if __name__=='__main__':
    unittest.main()

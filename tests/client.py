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
if __name__=='__main__':
    unittest.main()

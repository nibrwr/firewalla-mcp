import sys, unittest, tempfile
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'deploy'))
import bacens
from bacens import enroll,check_rollback

class Registration(unittest.TestCase):
    def test_exact_append_and_recovery(self):
        base=dict(services=[{'name':'before'}],certificate='wildcard',listen=['192.168.1.2'])
        service=enroll(base,'example.invalid',['192.168.1.2','192.168.1.4'])
        self.assertEqual(len(base['services']),1)
        self.assertEqual(service['services'][0],base['services'][0])
        self.assertEqual(service['services'][1]['sources'],['192.168.1.2/32','192.168.1.4/32'])
        self.assertEqual(service['services'][1]['hostname'],'firewalla-mcp.example.invalid')
        for bad in (['192.168.1.2']*2,['192.168.1.3','192.168.1.4'],['192.168.1.2','8.8.8.8']):
            with self.assertRaises(ValueError):
                enroll(base,'example.invalid',bad)
        with self.assertRaises(ValueError):
            enroll(service,'example.invalid',['192.168.1.2','192.168.1.4'])
        check_rollback([b'new',b'new',b'old'],[b'old']*3,[b'new']*3)
        with self.assertRaises(ValueError):
            check_rollback([b'new',b'drift',b'old'],[b'old']*3,[b'new']*3)
    def test_interrupted_bootstrap_must_prove_ownership_before_unloading(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            plist=root/'job.plist'
            plist.write_bytes(b'owned')
            owned=root/'owned'
            owned.hardlink_to(plist)
            sock=root/'socket'
            sock.touch()
            with patch.object(bacens,'PLIST',owned),patch.object(bacens,'SOCK',sock),patch.object(bacens,'remember_socket') as remember:
                with patch.object(bacens,'loaded',return_value=''):
                    with self.assertRaises(ValueError):
                        bacens.secure_rollback_identity(root)
                remember.assert_not_called()
                with patch.object(bacens,'loaded',return_value='owned'):
                    bacens.secure_rollback_identity(root)
                    remember.assert_called_once_with(root)
if __name__=='__main__':
    unittest.main()

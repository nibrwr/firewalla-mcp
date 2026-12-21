import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'deploy'))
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
if __name__=='__main__':
    unittest.main()

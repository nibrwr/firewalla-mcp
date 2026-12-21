import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'deploy'))
from codex_entry import configure, restore

class Entries(unittest.TestCase):
    def test_exact_restore_and_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            p=root/'config.toml'
            base=b'# manual\n[mcp_servers.firewalla]\ncommand="keep"\n'
            p.write_bytes(base)
            p.chmod(0o600)
            original=p.stat().st_ino
            reserve=root/'reserve'
            configure(p,reserve,'https://firewalla-mcp.example.invalid/mcp','/fixture/header')
            applied=p.read_bytes()
            self.assertTrue(applied.startswith(base))
            self.assertIn(b'http_headers_helper',applied)
            self.assertNotIn(b'Bearer',applied)
            with self.assertRaises(ValueError):
                configure(p,root/'again','https://firewalla-mcp.example.invalid/mcp','/fixture/header')
            p.write_bytes(applied+b'# drift')
            with self.assertRaises(ValueError):
                restore(p,reserve)
            p.write_bytes(applied)
            restore(p,reserve)
            self.assertEqual(p.read_bytes(),base)
            self.assertEqual(p.stat().st_ino,original)
if __name__=='__main__':
    unittest.main()

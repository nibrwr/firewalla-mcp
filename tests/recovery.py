"""Local filesystem-only qualification for the macOS swap guard."""
import sys
import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'deploy'))
from legacy import digest, exchange

class Recovery(unittest.TestCase):
    def test_restore_and_drift(self):
        with TemporaryDirectory() as temp:
            a,b=[Path(temp).resolve()/n for n in ('current','reserved')]
            for d in (a,b):
                d.mkdir()
                (d/'rules.js').write_text(d.name)
            prior,next_version=digest(a),digest(b)
            identity=a.stat().st_ino
            exchange(a,b,prior,next_version)
            self.assertEqual(digest(a),next_version)
            self.assertEqual(b.stat().st_ino,identity)
            exchange(a,b,next_version,prior)
            self.assertEqual(a.stat().st_ino,identity)
            (a/'rules.js').write_text('intervening')
            with self.assertRaises(ValueError):
                exchange(a,b,prior,next_version)
            self.assertEqual(digest(b),next_version)
            (a/'added').symlink_to(b)
            with self.assertRaises(ValueError):
                digest(a)
if __name__=='__main__':
    unittest.main()

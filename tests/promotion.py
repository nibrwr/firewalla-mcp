import json,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'deploy'))
import promote
class Promotion(unittest.TestCase):
    def test_preconditions_and_restore(self):
        with tempfile.TemporaryDirectory() as t:
            r=Path(t).resolve()
            rev='a'*40
            base=dict(pid=123,child=456,starts=1,mode='controlled',revision=rev)
            for name in ['start','start.status']:
                (r/name).write_text(json.dumps(base))
            publish=promote.publish
            def deliver(src,dst):
                publish(src,dst)
                sig=True
                if sig:
                    mode='normal' if (r/'start.normal').exists() else 'controlled'
                    (r/'start.status').write_text(json.dumps(dict(base,mode=mode)))
            with patch('promote.live',return_value='boot'),patch('promote.publish',side_effect=deliver),patch('promote.check'),patch('promote.load'):
                with self.assertRaises(FileNotFoundError):
                    promote.transition(r,r,rev)
                (r/'clients.json').write_text(json.dumps({'M4':rev,'M6':rev}))
                promote.transition(r,r,rev)
                promote.transition(r,r,rev,True)
                self.assertFalse((r/'start.normal').exists())
                self.assertEqual(promote.read(r/'start.status'),base)
if __name__=='__main__':
    unittest.main()

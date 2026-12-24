import unittest
from collector import summarize

def sample(**values):
    row=dict(src='dummy',geo='id',n=20,paths=16,blocks=2,bots=0,browsers=0,
             headless_n=0,mobile=0,headers=20,ai_n=0,art_n=0,manual_n=0,
             ai_blocks=0,art_blocks=0)
    return {**row,**values}

class WatchTest(unittest.TestCase):
    def test_thresholds(self):
        for values in [dict(src=None),dict(blocks=1),dict(paths=15),dict(n=19)]:
            c=summarize([sample(**values)])['ID']
            self.assertEqual(c['sweeps'],0)

    def test_no_cross_source_correlation(self):
        c=summarize([sample(),sample(src='other',paths=1,ai_n=1,art_n=1)])['ID']
        self.assertEqual((c['sweeps'],c['ai_review'],c['art_review']),(1,0,0))
        self.assertEqual(c['manual_n'],0)

    def test_minimization(self):
        result=summarize([sample(geo='private',ai_n=1,art_n=1,manual_n=1)])
        self.assertNotIn('dummy',str(result))
        self.assertNotIn('private',str(result))
        for k in ('ai_review','art_review','manual_n'):
            self.assertEqual(result['??'][k],1)

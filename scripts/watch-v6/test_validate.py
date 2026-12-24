from service.validate import valid,FIELDS
import unittest

class Summary(unittest.TestCase):
    def test_schema(self):
        now=2000000
        counts=dict.fromkeys(FIELDS,0)
        counts['n']=10
        doc=dict(end=now,latest=now-2000,countries={'ID':counts})
        self.assertTrue(valid(doc,now,120000))
        self.assertFalse(valid(doc,now+150000,120000))
        self.assertTrue(valid(dict(end=now,latest=0,countries={}),now,120000))
        for extra in [{'ip':'private'},{'n':-1},{'n':True},{'ai_n':'5'},{'bots':11}]:
            self.assertFalse(valid(dict(doc,countries={'ID':dict(counts,**extra)}),now,120000))

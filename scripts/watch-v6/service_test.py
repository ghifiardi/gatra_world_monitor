"""Local API regression test using an in-memory object, without GCP access."""
from hashlib import sha256
from pathlib import Path
import sys,os,time,unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).parent/'service'))
import main

class Access(unittest.TestCase):
    def test_isolation(self):
        view,write='a'*64,'b'*64
        env=dict(VIEWER_HASH=sha256(view.encode()).hexdigest(),
                 WRITER_HASH=sha256(write.encode()).hexdigest(),BUCKET='unit')
        read_headers={'Authorization':'Bearer '+view,'Origin':main.origin}
        post_headers={'Authorization':'Bearer '+write}
        api=main.app.test_client()
        with patch.dict(os.environ,env),patch.object(main.storage,'Client') as client:
            obj=client.return_value.bucket.return_value.blob.return_value
            obj.generation=None
            obj.reload.side_effect=main.NotFound('empty')
            self.assertEqual(api.get('/v6').status_code,401)
            self.assertEqual(api.get('/v6',headers=post_headers).status_code,401)
            self.assertEqual(api.post('/v6',headers={'Authorization':'Bearer '+view}).status_code,401)
            self.assertEqual(api.get('/v6',headers={**read_headers,'Origin':'https://example.org'}).status_code,403)
            client.assert_not_called()
            now=time.time_ns()//1000000
            data=dict(end=now,latest=0,countries={})
            self.assertEqual(api.post('/v6',headers=post_headers,json={**data,'raw':'reject'}).status_code,400)
            obj.upload_from_string.assert_not_called()
            self.assertEqual(api.post('/v6',headers=post_headers,json=data).status_code,204)
            obj.download_as_bytes.return_value=obj.upload_from_string.call_args.args[0]
            reply=api.get('/v6',headers=read_headers)
            self.assertEqual(reply.json['end'],now)
            self.assertEqual(reply.headers['Cache-Control'],'private, no-store')
            self.assertEqual(reply.headers['Access-Control-Allow-Origin'],main.origin)
            obj.reload.side_effect=None
            self.assertEqual(api.post('/v6',headers=post_headers,json=data).status_code,409)

if __name__=='__main__':
    unittest.main()

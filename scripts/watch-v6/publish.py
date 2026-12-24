"""Run on the OpenObserve VM only. Never log credentials or payloads."""
import json
import os
import subprocess
import time
from pathlib import Path
import urllib.request as http
from validate import valid

class Direct(http.HTTPRedirectHandler):
    def redirect_request(self,*args):
        return None

def publish():
    url=os.environ['WATCH_API']
    if not url.startswith('https://') or not url.endswith('.run.app/v6'):
        raise ValueError('Expected Cloud Run endpoint')
    raw=subprocess.check_output(['/usr/bin/sudo','-n','/usr/local/sbin/icw-summary'],
                                stdin=subprocess.DEVNULL,timeout=55)
    doc=json.loads(raw)
    if not valid(doc,time.time_ns()//1000000,120000):
        raise ValueError('Invalid aggregate schema')
    key=Path(os.environ['CREDENTIALS_DIRECTORY'],'writer').read_text().strip()
    client=http.build_opener(http.ProxyHandler({}),Direct)
    meta=http.Request('http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience='+url.removesuffix('/v6'),
                      headers={'Metadata-Flavor':'Google'})
    with client.open(meta,timeout=8) as response:
        identity=response.read().decode().strip()
    req=http.Request(url,data=json.dumps(doc).encode(),headers={
        'X-Serverless-Authorization':'Bearer '+identity,'Authorization':'Bearer '+key,'Content-Type':'application/json'})
    with client.open(req,timeout=25) as r:
        if r.status!=204:
            raise RuntimeError('Publication failed')

if __name__=='__main__':
    publish()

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
    req=http.Request(url,data=json.dumps(doc).encode(),headers={
        'Authorization':'Bearer '+key,'Content-Type':'application/json'})
    with http.build_opener(http.ProxyHandler({}),Direct).open(req,timeout=25) as r:
        if r.status!=204:
            raise RuntimeError('Publication failed')

if __name__=='__main__':
    publish()

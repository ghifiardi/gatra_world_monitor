"""One private GCS object. Independent viewer and publisher credentials."""
import hashlib
import hmac
import json
import os
import time
from flask import Flask,request
from google.cloud import storage
from google.api_core.exceptions import NotFound,PreconditionFailed
from validate import valid

app=Flask(__name__)
app.config['MAX_CONTENT_LENGTH']=131072
origin='https://worldmonitor-gatra.vercel.app'


@app.after_request
def private(response):
    response.headers.update({'Cache-Control':'private, no-store','Vary':'Origin',
                             'X-Content-Type-Options':'nosniff'})
    if request.headers.get('Origin')==origin:
        response.headers.update({'Access-Control-Allow-Origin':origin,
                                 'Access-Control-Allow-Headers':'Authorization',
                                 'Access-Control-Allow-Methods':'GET'})
    return response


@app.route('/v6',methods=['GET','POST','OPTIONS'])
def watch():
    if request.method=='OPTIONS':
        return '',204
    if request.method not in ('GET','POST'):
        return '',405
    write=request.method=='POST'
    if request.headers.get('Origin') not in (None,origin) or (write and request.headers.get('Origin')):
        return '',403
    auth=request.headers.get('Authorization','')
    expected=os.environ['WRITER_HASH' if write else 'VIEWER_HASH']
    if not auth.startswith('Bearer ') or len(auth)!=71 or not hmac.compare_digest(
            hashlib.sha256(auth[7:].encode()).hexdigest(),expected):
        return '',401
    now=time.time_ns()//1000000
    obj=storage.Client().bucket(os.environ['BUCKET']).blob('current.json')
    if not write:
        try:
            data=json.loads(obj.download_as_bytes(timeout=6))
        except NotFound:
            return '',503
        if not valid(data,now,900000):
            return '',503
        return dict(data,now=now)
    data=request.get_json(silent=True)
    if not valid(data,now,120000):
        return '',400
    try:
        obj.reload(timeout=6)
        if json.loads(obj.download_as_bytes(if_generation_match=obj.generation,timeout=6))['end']>=data['end']:
            return '',409
    except NotFound:
        pass
    try:
        obj.cache_control="private, no-store"
        obj.upload_from_string(json.dumps(data),content_type='application/json',
                               if_generation_match=obj.generation or 0,timeout=6)
    except PreconditionFailed:
        return '',409
    return '',204

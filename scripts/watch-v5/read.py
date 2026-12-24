"""Send collector over authorized SSH stdin, render a private standalone report."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parent
REMOTE="""
import json,os,subprocess as sp
os.chdir(COMPOSE_DIR)
env=json.loads(sp.check_output(['docker','compose','config','--format','json']))['services']['openobserve']['environment']
pid=sp.check_output(['docker','inspect','--format','{{.State.Pid}}','openobserve'],text=True).strip()
sp.run(['nsenter','-t',pid,'-n','python3','-'],input=CODE,text=True,check=True,
       env={**os.environ,**{k:env[k] for k in ('ZO_ROOT_USER_EMAIL','ZO_ROOT_USER_PASSWORD')}})
"""


def read(ssh):
    script=REMOTE.replace("COMPOSE_DIR",repr(os.environ["ICW_COMPOSE_DIR"])).replace('CODE',repr((ROOT/'collector.py').read_text()))
    command='sudo -n python3 -'
    result=json.loads(subprocess.check_output(['ssh','-o','BatchMode=yes',*ssh,command],
                      input=script,text=True,timeout=60))
    result['received']=int(time.time()*1000)
    return result


def render(data,target):
    features=json.loads((ROOT/'../../public/data/countries.geojson').read_text())['features']
    shapes=[]
    for f in features:
        p,g=f['properties'],f['geometry']
        if not g or g["type"] not in ("Polygon","MultiPolygon"): continue
        polygons=g['coordinates'] if g['type']=='MultiPolygon' else [g['coordinates']]
        rings=[[[round(x,2),round(y,2)] for x,y in poly[0]] for poly in polygons]
        shapes.append([p.get('ISO3166-1-Alpha-2'),p['name'],rings])
    html=(ROOT/'../../public/watch-v5.html').read_text().replace("connect-src 'self'", "connect-src 'none'")
    for name,value in [('/*LOCAL_DATA*/null',data),('/*LOCAL_MAP*/null',shapes)]:
        html=html.replace(name,json.dumps(value,separators=(',',':')).replace('<',r'\u003c'))
    if target is None:
        return html
    with tempfile.NamedTemporaryFile('w',dir=target.parent,delete=False) as f:
        f.write(html)
    os.replace(f.name,target)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--stdout',action='store_true')
    parser.add_argument('--once',action='store_true')
    parser.add_argument('ssh',nargs='+')
    args=parser.parse_args()
    if args.stdout:
        print(render(read(args.ssh),None))
        raise SystemExit
    target=Path.home()/'.icw-v5'/'watch.html'
    target.parent.mkdir(mode=0o700,exist_ok=True)
    while True:
        try:
            data=read(args.ssh)
            render(data,target)
            print(target.as_uri(),sum(x['n'] for x in data['countries'].values()),flush=True)
        except Exception:
            if args.once:
                raise
            print('Refresh failed. Last report will age out.',flush=True)
        if args.once:
            break
        time.sleep(300)

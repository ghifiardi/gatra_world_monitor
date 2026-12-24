"""Runs inside the OpenObserve network namespace. Only aggregate counts leave."""
import base64
import json
import os
import re
import time
import urllib.request as http
from collections import Counter, defaultdict

SQL = """
WITH events AS (
 SELECT support_id,
 max(@client_ip) src, max(@client_ip_geo_location) geo,
 max(@client_request_uri) path, max(_timestamp) ts,
 max(case when request_status='blocked' then 1 else 0 end) blocked,
 max(case when @class='Malicious Bot' then 1 else 0 end) malicious,
 max(case when @class='Suspicious Browser' then 1 else 0 end) suspicious,
 max(case when lower(@bot_name) like '%headless%' then 1 else 0 end) headless,
 max(case when @bot_name='Dalvik' then 1 else 0 end) dalvik,
 max(case when lower(@human_behaviour) in ('human','yes','true') then 1 else 0 end) human,
 max(case when lower(@http_request) like '%user-agent:%' then 1 else 0 end) ua,
 max(case when regexp_like(lower(@http_request),'user-agent:[^\\r\\n]*(gptbot|oai-searchbot|chatgpt-user|chatgpt-agent|claudebot|claude-user|claude-searchbot|perplexitybot|perplexity-user|autogpt|crewai|langchain)') then 1 else 0 end) ai,
 max(case when regexp_like(lower(concat_ws(' ',@http_request,request,@bot_name)),'(^|[^a-z0-9])artex([^a-z0-9]|$)') then 1 else 0 end) artex
 FROM "waf_asm" WHERE support_id is not null AND support_id not in ('','0','N/A')
 GROUP BY support_id
)
SELECT src, geo, count(*) n, count(distinct path) paths, max(ts) latest,
 sum(blocked) blocks, sum(malicious) bots, sum(suspicious) browsers,
 sum(headless) headless_n, sum(dalvik) mobile, sum(ua) headers,
 sum(ai) ai_n, sum(artex) art_n, sum(human*blocked) manual_n,
 sum(ai*blocked) ai_blocks, sum(artex*blocked) art_blocks
FROM events GROUP BY src,geo
""".replace('@', 'f5_12276_')


def summarize(rows):
    countries = defaultdict(Counter)
    for row in rows:
        geo = (row.get('geo') or '').upper()
        c = countries[geo if re.fullmatch('[A-Z]{2}', geo) else '??']
        for key in ('n','blocks','bots','browsers','headless_n','mobile','headers',
                    'ai_n','art_n','manual_n','ai_blocks','art_blocks'):
            c[key] += int(row[key])
        # Source-level correlation only. NAT and proxies can mix customers.
        sweep = bool(row.get('src') not in (None,'','N/A','-') and row['n'] >= 20
                     and row['paths'] >= .8 * row['n'] and row['blocks'] >= 2)
        c['sweeps'] += int(sweep)
        c['ai_review'] += int(sweep and row['ai_n'] > 0)
        c['art_review'] += int(sweep and row['art_n'] > 0)
    return dict(countries)


def collect():
    end = int(time.time()*1e6)
    body = {'query':dict(sql=SQL,start_time=end-900000000,end_time=end,size=5000)}
    auth = ':'.join(os.environ[k] for k in ('ZO_ROOT_USER_EMAIL','ZO_ROOT_USER_PASSWORD'))
    req = http.Request('http://127.0.0.1:5080/api/default/_search?type=logs',
                       json.dumps(body).encode(),headers={'Content-Type':'application/json',
                       'Authorization':'Basic '+base64.b64encode(auth.encode()).decode()})
    class LocalOnly(http.HTTPRedirectHandler):
        def redirect_request(self,*args):
            return None
    with http.build_opener(http.ProxyHandler({}),LocalOnly).open(req,timeout=25) as r:
        data=json.load(r)
    rows=data['hits']
    if data.get('is_partial') or data.get('function_error') or len(rows)>=5000 or data.get('total',0)>len(rows):
        raise RuntimeError('Incomplete query')
    return dict(end=end//1000, latest=max((int(x['latest']) for x in rows),default=0)//1000,
                countries=summarize(rows))


if __name__ == '__main__':
    print(json.dumps(collect()))

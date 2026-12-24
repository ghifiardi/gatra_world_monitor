"""Allow only country counters and millisecond timestamps."""
FIELDS = set('n blocks bots browsers headless_n mobile headers ai_n art_n manual_n ai_blocks art_blocks sweeps ai_review art_review'.split())


def valid(d, now, age):
    if type(d) is not dict or set(d) != {'countries','end','latest'}:
        return False
    if not all(type(d[k]) is int for k in ('end','latest')):
        return False
    if not -120000 <= now-d['end'] <= age:
        return False
    rows=d['countries']
    if type(rows) is not dict or len(rows)>260:
        return False
    if not rows:
        return d['latest']==0
    if not d['end']-900000 <= d['latest'] <= d['end']:
        return False
    for code,row in rows.items():
        if code!='??' and not (len(code)==2 and code.isascii() and code.isalpha() and code.isupper()):
            return False
        if type(row) is not dict or set(row)!=FIELDS:
            return False
        if type(row['n']) is not int or not 0 < row['n'] <= 100000000:
            return False
        if any(type(n) is not int or not 0 <= n <= row['n'] for n in row.values()):
            return False
    return True

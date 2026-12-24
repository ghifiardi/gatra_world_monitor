"""Issue one short-lived, read-only GCP session. Run from an authorized Cloud Shell."""
import json
import subprocess
import sys
from urllib import parse, request

BUCKET = 'gatra-prd-c335-icw6-asia-southeast2'
RESOURCE = 'projects/_/buckets/' + BUCKET
TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token'


def issue():
    rule = {
        'availableResource': '//storage.googleapis.com/' + RESOURCE,
        'availablePermissions': ['inRole:roles/storage.objectViewer'],
        'availabilityCondition': {'expression': "resource.name == '" + RESOURCE + "/objects/current.json'"},
    }
    form = parse.urlencode({
        'grant_type': 'urn:ietf:params:oauth:grant-type:token-exchange',
        'requested_token_type': TOKEN_TYPE,
        'subject_token_type': TOKEN_TYPE,
        'subject_token': subprocess.check_output(['gcloud','auth','print-access-token'],text=True).strip(),
        'options': json.dumps({'accessBoundary': {'accessBoundaryRules': [rule]}}),
    }).encode()
    class NoRedirect(request.HTTPRedirectHandler):
        def redirect_request(self,*args):
            return None
    client = request.build_opener(NoRedirect)
    with client.open('https://sts.googleapis.com/v1/token',form,timeout=15) as r:
        result=json.load(r)
    return 'icw6.' + result['access_token']


if __name__ == '__main__':
    if sys.argv[1:] == ['--copy']:
        subprocess.run(['pbcopy'],input=issue(),text=True,check=True)
        print('Session copied. Paste into the Cyber Watch viewer and clear your clipboard.')
    elif sys.stdout.isatty():
        print(issue())
    else:
        sys.exit('Use an interactive terminal or --copy on macOS.')

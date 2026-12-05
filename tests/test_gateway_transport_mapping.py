"""Two transport injection checks, synthetic secrets only and no network."""
import base64
import contextlib
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch
BASE=Path(__file__).resolve().parent
ROOT=BASE.parent
sys.path.insert(0,str(ROOT/'src'))
import huayang_os

from huayang_os import gateway,mimo_plan
PUBLIC='http://127.0.0.1:17862'
INTERNAL='http://litellm:4000'
PASSWORD='synthetic-password-not-real'
KEY='synthetic-session-key-not-real'

def runtime():
    row={'id':'litellm-admin','enabled':True,'kind':'application','service':'LiteLLM','account':'synthetic-admin','address':PUBLIC+'/ui'}
    vault=SimpleNamespace(get=lambda _:dict(row),reveal=Mock(return_value=PASSWORD))
    return SimpleNamespace(url=lambda _:PUBLIC,vault=lambda:vault),vault

def response(url,**options):
    if url.endswith('/v2/login'):
        payload=base64.urlsafe_b64encode(json.dumps({'key':KEY}).encode()).decode().rstrip('=')
        return {'token':'synthetic.'+payload+'.signature'}
    return {'data':[]}

class GatewayMapping(unittest.TestCase):
    def test_host_default_and_legacy_gateway_preserve_request_behavior(self):
        host,vault=runtime();request=Mock(side_effect=response)
        captured=io.StringIO()
        with contextlib.redirect_stdout(captured),contextlib.redirect_stderr(captured),patch.object(mimo_plan,'request_json',request):
            client=mimo_plan.admin_gateway(host)
            self.assertEqual(client.request('/model/info'),{'data':[]})
        self.assertEqual([call.args[0] for call in request.call_args_list],
                         [PUBLIC+'/v2/login',PUBLIC+'/model/info',PUBLIC+'/model/info'])
        self.assertEqual(client.url,PUBLIC)
        self.assertEqual(captured.getvalue(),'')
        self.assertTrue(all(PASSWORD not in call.args[0] and KEY not in call.args[0] for call in request.call_args_list))
        # An ordinary two-argument Gateway still resolves the module default at request time.
        legacy=gateway.Gateway(PUBLIC,KEY)
        with patch.object(gateway,'request_json',request):legacy.request('/model/info')
        self.assertEqual(request.call_args.args,(PUBLIC+'/model/info',))

    def test_container_mapping_covers_login_verification_and_later_calls_explicit_override_wins(self):
        container,vault=runtime();wire=Mock(side_effect=response)
        def mapped(url,**options):return wire(url.replace(PUBLIC,INTERNAL),**options)
        container.request_json=Mock(side_effect=mapped)
        captured=io.StringIO()
        with contextlib.redirect_stdout(captured),contextlib.redirect_stderr(captured),patch.object(mimo_plan,'request_json',side_effect=AssertionError('public transport used')):
            client=mimo_plan.admin_gateway(container)
            client.request('/model/info')
        self.assertEqual([call.args[0] for call in wire.call_args_list],
                         [INTERNAL+'/v2/login',INTERNAL+'/model/info',INTERNAL+'/model/info'])
        self.assertEqual(client.url,PUBLIC)  # Vault identity stays public, never rewritten to an internal hostname.
        self.assertEqual(captured.getvalue(),'')
        self.assertTrue(all(PASSWORD not in call.args[0] and KEY not in call.args[0] for call in wire.call_args_list))
        explicit=Mock(side_effect=response)
        before=container.request_json.call_count
        other=mimo_plan.admin_gateway(container,request=explicit);other.request('/model/info')
        self.assertEqual(container.request_json.call_count,before)
        self.assertEqual([call.args[0] for call in explicit.call_args_list],
                         [PUBLIC+'/v2/login',PUBLIC+'/model/info',PUBLIC+'/model/info'])

if __name__=='__main__':unittest.main()

"""Native LiteLLM management API adapter; no model router is implemented here."""

import json
import re
import errno
import socket
import threading
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .credentials import CredentialError


def parse_tpm_limit(value):
    """Parse an explicit native LiteLLM TPM limit: positive integer or none."""
    value = value.strip().lower()
    if value == "none":
        return None
    if value.isascii() and value.isdecimal() and int(value) > 0:
        return int(value)
    raise ValueError("TPM limit must be a positive integer or 'none'")


def validate_tpm_limit(actual, expected):
    """Require explicit none for no cap; otherwise retain finite ceiling checks."""
    if expected is None:
        if actual is None:
            return
        raise ValueError("Expected no TPM limit (native null)")
    if type(actual) is int and 0 < actual <= expected:
        return
    raise ValueError("TPM limit must be positive and at most the expected ceiling; null requires explicit 'none'")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_CALL_ID = re.compile(r'(?:background-[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})')
_ERROR_TYPES = frozenset(('api_connection_error','internal_server_error','rate_limit_error','bad_request_error',
    'authentication_error','permission_denied_error','not_found_error','timeout','APIConnectionError',
    'InternalServerError','BadRequestError','AuthenticationError','RateLimitError','BudgetExceededError','ProxyException'))
_CONNECTION_MARKERS = re.compile(r'\bconnection error\b|temporary failure in name resolution|\bgetaddrinfo\b',re.I)


def public_http_error(error):
    """A strict projection, never an arbitrary exception/body serialization."""
    value=getattr(error,'gateway_error',None)
    if not isinstance(error,CredentialError) or not isinstance(value,dict):
        return {}
    status=value.get('http_status')
    if type(status) is not int or not 400<=status<=599 or error.status!=status:
        return {}
    result={'http_status':status}
    call=value.get('litellm_call_id')
    if isinstance(call,str) and _CALL_ID.fullmatch(call):
        result['litellm_call_id']=call
    kind=value.get('error_type')
    if isinstance(kind,str) and kind in _ERROR_TYPES:
        result['error_type']=kind
    return result


def public_connection_error(error):
    """Connection/timeout classification grants no delivery or retry proof."""
    saved=getattr(error,'connection_error',None)
    classified=({'kind':saved['kind'],'delivery':'unknown'} if isinstance(error,CredentialError)
        and isinstance(saved,dict) and saved.get('kind') in ('connection_error','timeout')
        and saved.get('delivery')=='unknown' else {})
    http=public_http_error(error)
    if http:
        if http.get('http_status',0)<500 and http.get('http_status')!=408:
            return {}
        if http.get('http_status') in (408,504) or http.get('error_type')=='timeout':
            return {'kind':'timeout','delivery':'unknown'}
        if http.get('error_type') in ('APIConnectionError','api_connection_error'):
            return {'kind':'connection_error','delivery':'unknown'}
        return classified
    original=error.reason if isinstance(error,URLError) else error
    if isinstance(original,(TimeoutError,socket.timeout)):
        return {'kind':'timeout','delivery':'unknown'}
    if (isinstance(original,(ConnectionError,socket.gaierror)) or isinstance(original,OSError)
            and original.errno in {errno.ECONNREFUSED,errno.ECONNRESET,errno.ENETUNREACH,
                errno.EHOSTUNREACH,errno.EPIPE,errno.ECONNABORTED}):
        return {'kind':'connection_error','delivery':'unknown'}
    # An adapter may pass only this finite projection through CredentialError.
    return classified


def request_json(url, *, token=None, method="GET", body=None, timeout=10, call_id=None):
    headers = {"Content-Type": "application/json"}
    if call_id is not None:
        if not isinstance(call_id,str) or not _CALL_ID.fullmatch(call_id):
            raise CredentialError('网关关联标识无效',400)
        # Installed LiteLLM accepts this header and persists the identical
        # value as SpendLogs metadata.litellm_call_id, including failure logs.
        headers['x-litellm-call-id']=call_id
    if token:
        headers["Authorization"] = "Bearer " + token
    req = Request(url, data=None if body is None else json.dumps(body).encode(), headers=headers, method=method)
    try:
        with build_opener(NoRedirect, ProxyHandler({})).open(req, timeout=timeout) as response:
            raw = response.read(2_000_001)
            if len(raw) > 2_000_000:
                raise CredentialError("服务响应过大", 502)
            return json.loads(raw) if raw else {}
    except HTTPError as exc:
        status = exc.code
        value={'http_status':status};connection={}
        try:
            returned=exc.headers.get('x-litellm-call-id') if exc.headers else None
            if (isinstance(returned,str) and _CALL_ID.fullmatch(returned)
                    and (call_id is None or returned==call_id)):
                value['litellm_call_id']=returned
            raw=exc.read(4097)
            if len(raw)<=4096:
                try:
                    payload=json.loads(raw)
                    kind=payload.get('error',{}).get('type') if isinstance(payload,dict) else None
                    if isinstance(kind,str) and kind in _ERROR_TYPES:
                        value['error_type']=kind
                    message=payload.get('error',{}).get('message') if isinstance(payload,dict) else None
                    if 500<=status<=599 and isinstance(message,str) and _CONNECTION_MARKERS.search(message):
                        # LiteLLM wraps some connection failures as HTTP500 /
                        # InternalServerError. Only the finite classification
                        # survives; never retain its possibly sensitive text.
                        connection={'kind':'connection_error','delivery':'unknown'}
                except (ValueError,TypeError,AttributeError):
                    pass
        except (OSError,ValueError):
            pass
        finally:
            exc.close()
        error=CredentialError("服务请求未成功",status)
        error.gateway_error=value
        if connection:error.connection_error=connection
        raise error from None
    except (URLError, OSError, ValueError) as exc:
        error=CredentialError("服务暂时无法连接",503)
        connection=public_connection_error(exc)
        if connection:error.connection_error=connection
        raise error from None


class Gateway:
    def __init__(self, url, key, *, request_fn=None):
        self.url, self.key = url.rstrip("/"), key
        self.request_fn = request_fn
        self.lock = threading.Lock()

    def request(self, path, *, method="GET", body=None):
        request = self.request_fn if self.request_fn is not None else request_json
        return request(self.url + path, token=self.key, method=method, body=body)

    def sync(self, vault):
        """Project only usable model references into native reusable credentials.

        LiteLLM owns provider/model settings. A managed projection is disposable;
        the encrypted vault remains the only editing authority.
        """
        with self.lock:
            current = {item["credential_name"]: item for item in self.request("/credentials").get("credentials", [])}
            desired = {}
            for record in vault.list():
                if record["kind"] != "model_api" or not record["enabled"] or record.get("usage") == "coding":
                    continue
                name = "huayang-" + record["id"]
                desired[name] = record
                payload = {"credential_name": name,
                           "credential_values": {"api_key": "huayang-vault:" + record["id"]},
                           "credential_info": {"custom_llm_provider": "openai", "managed_by": "huayang-os",
                                               "description": record["name"], "vault_version": record["version"]}}
                if name in current:
                    self.request("/credentials/" + quote(name, safe=""), method="PATCH", body=payload)
                else:
                    self.request("/credentials", method="POST", body=payload)
            for name, record in current.items():
                if record.get("credential_info", {}).get("managed_by") == "huayang-os" and name not in desired:
                    self.request("/credentials/" + quote(name, safe=""), method="DELETE")

"""Bounded native-user transport. Consumers must enforce their own routes/rights.

The existing owner is resolved from Vault; secrets and bearer tokens never enter
files or exception text. No redirects, environment proxies, refresh or retries.
"""
import http.client
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler

from .config import _origin
from .locking import LockBusy, is_sqlite_busy


class NativeUserError(RuntimeError):
    def __init__(self, message, *, status=None, category=None, phase='request'):
        super().__init__(message)
        self.status = status
        self.category = category or ('http_error' if status is not None else 'unknown')
        self.phase = phase


class NativeWriteNotSent(NativeUserError):
    """Validation/authentication failed before the consuming mutation was sent."""


class NativeWriteUnknown(NativeUserError):
    """A mutation entered the sender; reconcile by reads and never replay it."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class NativeUserClient:
    MAX_BYTES = 2_000_000
    MAX_REQUEST_BYTES = 2_000_000
    TIMEOUT = 20

    def __init__(self, runtime, *, actor, credential_id='weknora-owner'):
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 200:
            raise NativeUserError('原生用户操作须有审计actor')
        if not isinstance(credential_id, str) or not credential_id or len(credential_id) > 200:
            raise NativeUserError('原生用户凭证引用无效')
        self.runtime, self.actor, self.credential_id = runtime, actor, credential_id
        try:
            self.base_url = _origin(runtime.knowledge_config()['base_url'])
            self.vault = runtime.vault()
            record = self._credential()
            self.credential_version = record['version']
            password = self.vault.reveal(credential_id, actor=actor)
            if not isinstance(password, str) or not password or len(password) > 16384:
                raise NativeUserError('原生用户凭证内容无效')
            self.opener = build_opener(ProxyHandler({}), _NoRedirect())
            self._token = None
            self.user_id = self.tenant_id = None
            login = self._send('/api/v1/auth/login', method='POST',
                               body={'email': record['account'], 'password': password})
            del password
            token = login.get('token') if isinstance(login, dict) and login.get('success') is True else None
            if not isinstance(token, str) or not token or len(token) > 16384 or '\r' in token or '\n' in token:
                raise NativeUserError('原生登录未返回有效会话')
            self._token = token
            self.user_id, self.tenant_id = self._identity()
        except NativeUserError:
            raise
        except Exception as error:
            if isinstance(error, LockBusy) or is_sqlite_busy(error):
                raise NativeUserError('原生用户配置或凭证暂不可读',
                                      category='local_database_busy', phase='initialization') from None
            raise NativeUserError('原生用户配置或凭证无法核验') from None

    def _credential(self):
        record = self.vault.get(self.credential_id)
        try:
            current = _origin(self.runtime.knowledge_config()['base_url'])
            address = _origin(record.get('address'))
            account = record.get('account')
            if (current != self.base_url or address != self.base_url or record.get('enabled') is not True
                    or record.get('kind') not in ('application', 'website') or record.get('service') != 'WeKnora'
                    or not isinstance(account, str) or not account.strip()
                    or type(record.get('version')) is not int):
                raise ValueError
            if hasattr(self, 'credential_version') and record['version'] != self.credential_version:
                raise ValueError
        except Exception:
            raise NativeUserError('原生凭证被禁用、变更或目标不匹配') from None
        return record

    @staticmethod
    def _path(path):
        if not isinstance(path, str) or len(path) > 4096:
            raise NativeUserError('原生请求路径无效')
        parsed = urlsplit(path)
        lowered = parsed.path.lower()
        if (not path.startswith('/api/v1/') or parsed.scheme or parsed.netloc or parsed.fragment
                or '\\' in path or any(ord(char) < 32 for char in path)
                or '..' in parsed.path.split('/') or '%2f' in lowered or '%5c' in lowered
                or '%2e' in lowered):
            raise NativeUserError('原生请求只接受同源API相对路径')
        return path

    def _identity(self):
        result = self._send('/api/v1/auth/me')
        try:
            if result.get('success') is not True:
                raise ValueError
            data = result['data']
            user_id, tenant_id = data['user']['id'], data['tenant']['id']
            if not isinstance(user_id, str) or not user_id or type(tenant_id) is not int or tenant_id <= 0:
                raise ValueError
            return user_id, tenant_id
        except (KeyError, TypeError, ValueError, AttributeError):
            raise NativeUserError('原生本人身份或活动租户缺失') from None

    def _send(self, path, *, method='GET', body=None, raw_body=None, content_type=None, mutation=False):
        try:
            path = self._path(path)
            if method not in ('GET', 'POST', 'PUT', 'DELETE'):
                raise NativeUserError('原生请求方法无效')
            if body is not None and raw_body is not None:
                raise NativeUserError('原生请求体重复')
            if raw_body is not None:
                if (not isinstance(raw_body, bytes) or not isinstance(content_type, str)
                        or not content_type or len(content_type) > 500
                        or '\r' in content_type or '\n' in content_type):
                    raise NativeUserError('原生二进制请求体无效')
                data = raw_body
            else:
                if content_type is not None:
                    raise NativeUserError('原生Content-Type须与原始请求体同时使用')
                data = None if body is None else json.dumps(body, ensure_ascii=False, allow_nan=False).encode('utf8')
                content_type = 'application/json'
            if data is not None and len(data) > self.MAX_REQUEST_BYTES:
                raise NativeUserError('原生请求超过读取预算')
            if method == 'GET' and data is not None:
                raise NativeUserError('原生GET不接受请求体')
            headers = {'Accept': 'application/json', 'Content-Type': content_type}
            if self._token:
                headers['Authorization'] = 'Bearer ' + self._token
            if self.tenant_id is not None:
                headers['X-Tenant-ID'] = str(self.tenant_id)
            request = Request(self.base_url + path, data=data, headers=headers, method=method)
        except Exception:
            error = NativeWriteNotSent if mutation else NativeUserError
            raise error('原生请求在发送前被拒绝') from None
        try:
            with self.opener.open(request, timeout=self.TIMEOUT) as response:
                raw = response.read(self.MAX_BYTES + 1)
                response_type = response.headers.get_content_type()
                status = response.status
            if not 200 <= status < 300 or len(raw) > self.MAX_BYTES:
                raise ValueError
            if not raw:
                return {}
            if response_type == 'application/json' or response_type.endswith('+json'):
                value = json.loads(raw)
                if not isinstance(value, (dict, list)):
                    raise ValueError
                return value
            if mutation:
                raise ValueError
            return raw
        except HTTPError as error:
            status = error.code
            error.close()
            error_type = NativeWriteUnknown if mutation else NativeUserError
            raise error_type('原生请求未确认（HTTP %s），未重试' % status, status=status,
                             category='http_error', phase='transport') from None
        except (URLError, OSError, TimeoutError, ValueError, http.client.HTTPException) as exc:
            error_type = NativeWriteUnknown if mutation else NativeUserError
            timeout = isinstance(exc, TimeoutError) or isinstance(getattr(exc, 'reason', None), TimeoutError)
            category = 'timeout' if timeout else 'protocol_invalid' if isinstance(exc, ValueError) else 'network_error'
            raise error_type('原生请求结果无法确认，未重试', category=category,
                             phase='response' if category == 'protocol_invalid' else 'transport') from None

    def request(self, path, method='GET', body=None, raw_body=None, content_type=None):
        mutation = method != 'GET'
        try:
            self._credential()
            self._path(path)
            if self._identity() != (self.user_id, self.tenant_id):
                raise NativeUserError('原生本人身份或租户已变化')
        except Exception:
            error = NativeWriteNotSent if mutation else NativeUserError
            raise error('原生身份或配置核验失败，请重新绑定') from None
        return self._send(path, method=method, body=body, raw_body=raw_body,
                          content_type=content_type, mutation=mutation)

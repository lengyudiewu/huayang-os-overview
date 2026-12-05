"""Single-owner, revocable process-local workbench sessions. No upstream login."""
import hashlib
import hmac
from http.cookies import SimpleCookie, CookieError
import secrets
import threading
import time
from urllib.parse import urlsplit

from .credentials import CredentialError


class OwnerSessions:
    COOKIE = 'huayang_workbench'
    TTL = 8 * 3600

    def __init__(self, vault, frontend_url, credential_id='workbench-owner'):
        self.vault, self.frontend_url, self.credential_id = vault, frontend_url, credential_id
        self.lock = threading.RLock()
        self.sessions = {}
        self.failures = []

    def _record(self):
        try:
            row = self.vault.get(self.credential_id)
            if (row.get('enabled') is not True or row.get('kind') != 'application'
                    or row.get('service') != 'Huayang Workbench' or not row.get('account')
                    or row.get('address') != self.frontend_url):
                raise ValueError()
            return row
        except Exception:
            raise CredentialError('工作台账号尚未配置或已停用', 401) from None

    def cookie(self, token='', *, clear=False):
        cookies = SimpleCookie(); cookies[self.COOKIE] = '' if clear else token
        value = cookies[self.COOKIE]
        value['path'] = '/workbench'; value['httponly'] = True; value['samesite'] = 'Strict'
        if urlsplit(self.frontend_url or '').scheme == 'https': value['secure'] = True
        value['max-age'] = 0 if clear else self.TTL
        return value.output(header='').strip()

    @staticmethod
    def _digest(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def login(self, account, password):
        with self.lock:
            now = time.time()
            self.failures = [value for value in self.failures if value > now - 60]
            if len(self.failures) >= 5:
                raise CredentialError('登录尝试过多，请稍后重试', 429)
            valid_input = (isinstance(account, str) and isinstance(password, str)
                           and 0 < len(account) <= 200 and 0 < len(password) <= 16384)
            try:
                row = self._record()
                secret = self.vault.reveal(self.credential_id, actor='workbench-login-verification')
                same_account = hmac.compare_digest((account if valid_input else '').encode(), row['account'].encode())
                same_password = hmac.compare_digest((password if valid_input else '').encode(), secret.encode())
                valid = valid_input and same_account and same_password and self.vault.get(self.credential_id) == row
            except Exception:
                valid = False
            finally:
                secret = None
            if not valid:
                self.failures.append(now)
                raise CredentialError('工作台账号或密码不正确', 401)
            # Bound memory even if a client repeatedly logs in without logging out.
            self.sessions = {key: value for key, value in self.sessions.items() if value['expires'] > now}
            if len(self.sessions) >= 32:
                self.sessions.pop(next(iter(self.sessions)))
            token = secrets.token_urlsafe(32)
            identity = {'actor': 'workbench-owner', 'account':row['account'], 'version':row['version'],
                        'expires':now + self.TTL, 'generation':secrets.token_hex(16)}
            self.sessions[self._digest(token)] = identity
            return token, dict(identity)

    def _key(self, cookie):
        try:
            if not isinstance(cookie, str) or len(cookie) > 32768: raise ValueError()
            parsed = SimpleCookie(); parsed.load(cookie)
            token = parsed[self.COOKIE].value
            if not token or len(token) > 200: raise ValueError()
            return self._digest(token)
        except (CookieError, KeyError, ValueError):
            raise CredentialError('请先登录工作台', 401) from None

    def authorize(self, cookie):
        with self.lock:
            key = self._key(cookie)
            identity = self.sessions.get(key)
            row = self._record()
            if (not identity or identity['expires'] <= time.time() or row['version'] != identity['version']
                    or row['account'] != identity['account']):
                self.sessions.pop(key, None)
                raise CredentialError('工作台登录已失效，请重新登录', 401)
            return dict(identity)

    def logout(self, cookie):
        with self.lock:
            try: self.sessions.pop(self._key(cookie), None)
            except CredentialError: pass

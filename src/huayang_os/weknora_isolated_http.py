"""Read-only HTTP inside one owned, internally isolated maintenance app."""
from email.parser import BytesHeaderParser
import io
import json
import subprocess
import threading
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.response import addinfourl

from huayang_os.weknora_maintenance import LABEL, SYNTHETIC, TARGET_IMAGES, require


class IsolatedHttpOpener:
    transport = 'container_exec_loopback_http'
    MAX_BODY = 6 * 1024 * 1024
    MAX_REQUEST = 64 * 1024
    READ_TOOLS = frozenset(('list_knowledge_bases', 'list_documents', 'search_knowledge', 'read_document'))

    def __init__(self, engine, slot, *, execute=None):
        require(slot in ('old', 'new') and engine.manifest.get('scope') == 'isolated'
            and engine.manifest.get('synthetic') is True and not getattr(engine, '_formal_probe', False),
            'isolated_http_scope_required')
        self.engine, self.slot, self.execute = engine, slot, execute
        self.instance = engine.manifest['instances'][slot]
        self.origin = engine.native_origin(slot)
        self.docker = engine.transport()
        self.identity = self.docker.inspect('container', self.instance['containers']['app'])['Id']

    def _owned(self):
        info = self.docker.inspect('container', self.identity)
        require(info['Id'] == self.identity and info['Name'].lstrip('/') == self.instance['containers']['app']
            and info['Config']['Labels'].get(LABEL) == self.instance['namespace']
            and info['Config']['Labels'].get(SYNTHETIC) == 'true'
            and info['Config']['Image'] in (self.instance['images']['app'], TARGET_IMAGES['app'])
            and info['State']['Running'] is True
            and set(info['NetworkSettings']['Networks']) == {self.instance['network']},
            'isolated_http_app_identity_changed')
        require(self.docker.inspect('network', self.instance['network']).get('Internal') is True,
            'isolated_http_network_not_internal')

    def _execute(self, config, timeout):
        environment = self.engine.runtime.docker_environment()
        environment.update(self.engine.runtime.compose_environment())
        arguments = [self.docker.executable, '--host', self.engine.runtime.docker_host,
            'exec', '-i', self.identity, 'curl', '--disable', '--silent', '--show-error',
            '--noproxy', '*', '--proxy', '', '--no-location', '--proto', '=http',
            '--max-time', str(timeout), '--max-filesize', str(self.MAX_BODY),
            '--dump-header', '-', '--config', '-']
        process = subprocess.Popen(arguments, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=environment)
        blocks, failed = [], []
        def read():
            try:
                total = 0
                while True:
                    block = process.stdout.read(65536)
                    if not block: break
                    total += len(block)
                    if total > self.MAX_BODY + 65536:
                        failed.append('response_limit'); process.kill(); break
                    blocks.append(block)
            except Exception: failed.append('read_failure')
        reader = threading.Thread(target=read, daemon=True); reader.start()
        try:
            process.stdin.write(config); process.stdin.close()
            process.wait(timeout=timeout + 5); reader.join(timeout=2)
            require(not reader.is_alive() and not failed and process.returncode == 0,
                'isolated_http_transport_failed')
            return b''.join(blocks)
        except subprocess.TimeoutExpired:
            process.kill(); process.wait(timeout=5)
            require(False, 'isolated_http_timeout')
        finally:
            process.stdout.close()

    def open(self, request, timeout=20):
        self._owned()
        url = request.full_url if hasattr(request, 'full_url') else str(request)
        parts, origin = urlsplit(url), urlsplit(self.origin)
        require((parts.scheme, parts.netloc) == (origin.scheme, origin.netloc)
            and not parts.username and not parts.password and not parts.fragment,
            'isolated_http_origin_changed')
        method = request.get_method() if hasattr(request, 'get_method') else 'GET'
        data = getattr(request, 'data', None)
        headers = dict(request.header_items()) if hasattr(request, 'header_items') else {}
        if method == 'GET':
            require(data is None and (parts.path == '/health' or parts.path.startswith('/api/v1/')),
                'isolated_http_read_route_required')
        elif method == 'POST':
            require(parts.path.startswith('/mcp/') and isinstance(data, bytes)
                and len(data) <= self.MAX_REQUEST
                and any(k.lower() == 'content-type' and v.split(';')[0] == 'application/json'
                    for k, v in headers.items()), 'isolated_http_json_rpc_required')
            try: rpc = json.loads(data)
            except (ValueError, UnicodeError): rpc = None
            require(isinstance(rpc, dict) and rpc.get('jsonrpc') == '2.0'
                and (rpc.get('method') in ('initialize', 'notifications/initialized', 'tools/list')
                    or rpc.get('method') == 'tools/call' and
                    rpc.get('params', {}).get('name') in self.READ_TOOLS),
                'isolated_http_mutation_forbidden')
        else: require(False, 'isolated_http_mutation_forbidden')
        require(all(isinstance(k, str) and isinstance(v, str) and not any(c in k + v for c in '\r\n')
            for k, v in headers.items()), 'isolated_http_header_invalid')
        timeout = max(1, min(float(timeout), 20))
        destination = 'http://127.0.0.1:8080' + (parts.path or '/') + ('?' + parts.query if parts.query else '')
        lines = ['url = ' + json.dumps(destination, ensure_ascii=False), 'request = ' + json.dumps(method)]
        lines += ['header = ' + json.dumps(k + ': ' + v, ensure_ascii=False) for k, v in headers.items()]
        lines.append('header = "Expect:"')
        if data is not None:
            lines.append('data-binary = ' + json.dumps(data.decode('utf8'), ensure_ascii=False))
        config = ('\n'.join(lines) + '\n').encode('utf8')
        raw = self.execute(config, timeout) if self.execute else self._execute(config, timeout)
        require(len(raw) <= self.MAX_BODY + 65536, 'isolated_http_response_too_large')
        while True:
            head, split, body = raw.partition(b'\r\n\r\n')
            require(split and len(head) <= 65536, 'isolated_http_response_invalid')
            first, _, rest = head.partition(b'\r\n')
            try: status = int(first.split(b' ')[1])
            except (ValueError, IndexError): status = 0
            require(first.startswith(b'HTTP/') and 100 <= status <= 599, 'isolated_http_status_invalid')
            if status < 200: raw = body; continue
            break
        require(len(body) <= self.MAX_BODY, 'isolated_http_response_too_large')
        response_headers = BytesHeaderParser().parsebytes(rest + b'\r\n')
        if status >= 300:
            raise HTTPError(url, status, 'Isolated HTTP response', response_headers, io.BytesIO(body))
        return addinfourl(io.BytesIO(body), response_headers, url, status)

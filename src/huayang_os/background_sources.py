"""Bounded authenticated reads from the two approved research repositories.

No desktop connector cache, ambient token, unauthenticated fallback, redirects,
or arbitrary URLs are consumed here. Public immutable bytes use a bounded
reader-local memory cache; private evidence stays in memory for one review.
"""
import base64
import hashlib
import re
import time
from collections import OrderedDict
from urllib.parse import quote, urlsplit
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from .gateway import NoRedirect, request_json
from .background_model import MAX_INPUT_BYTES
from .published_contract import canonical_bytes, digest, validate_unit_shape
from .research_feed import strict_json, validate_catalog, validate_metadata

REPOSITORY = 'example-org/research-results'
REPOSITORIES = frozenset((REPOSITORY, 'example-org/research-workbench'))
CREDENTIAL_ID = 'github-results-reader'


class SourceUnavailable(RuntimeError):
    """A safe, public reason; never includes an upstream response or credential."""
    def __init__(self, reason='source_unavailable', *, rate_headers=None, retry_at=None):
        super().__init__(reason if isinstance(reason, str) and re.fullmatch(r'[a-z][a-z0-9_]{0,79}', reason)
                         else 'source_unavailable')
        self.rate_headers = _rate_headers(rate_headers)
        self.retry_at = retry_at if type(retry_at) in (int, float) and 0 <= retry_at < 1000000000000 else None


def _rate_headers(headers):
    """Only known numeric rate fields and a bounded resource enum may escape."""
    allowed = {key.lower(): key for key in ('X-RateLimit-Limit', 'X-RateLimit-Remaining',
        'X-RateLimit-Used', 'X-RateLimit-Reset', 'Retry-After', 'X-RateLimit-Resource')}
    result = {}
    for key, value in (headers or {}).items():
        if not isinstance(key, str) or key.lower() not in allowed or not isinstance(value, str):
            continue
        canonical = allowed[key.lower()]
        if (canonical == 'X-RateLimit-Resource' and value in ('core', 'search', 'code_search', 'graphql', 'integration_manifest')
                or canonical != 'X-RateLimit-Resource' and re.fullmatch('[0-9]{1,12}', value)):
            result[canonical] = value
    return result


def _github_blob_identity(url):
    """Shared syntax check, without granting public or private transport access."""
    _require(isinstance(url, str) and len(url) <= 2000 and '%' not in url and '?' not in url
             and '\\' not in url and all(ord(char) >= 32 and ord(char) != 127 for char in url),
             'public_source_url_not_authorized')
    try:
        parsed = urlsplit(url)
        match = re.fullmatch(r'/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9_.-]{1,100})/blob/([0-9a-f]{40})/(.+)', parsed.path)
        _require(parsed.scheme == 'https' and parsed.netloc == 'github.com' and not parsed.query
                 and ('#' not in url or re.fullmatch(r'L[1-9][0-9]*(?:-L[1-9][0-9]*)?', parsed.fragment))
                 and match is not None, 'public_source_url_not_authorized')
        owner, repo, commit, path = match.groups()
        _require(repo not in ('.', '..') and len(path) <= 1000
                 and all(part not in ('', '.', '..') for part in path.split('/')) and ':' not in path,
                 'public_source_url_not_authorized')
        return owner + '/' + repo, commit, path
    except (ValueError, AttributeError):
        raise SourceUnavailable('public_source_url_not_authorized') from None


def _private_url_locator(url):
    """Explicitly route only the two original grants, never auth fallback."""
    try:
        parsed = urlsplit(url)
        parts = parsed.path.split('/')
        repository = '/'.join(parts[1:3]).lower()
    except (ValueError, AttributeError, TypeError):
        return None
    if repository not in REPOSITORIES:
        return None
    repository, commit, path = _github_blob_identity(url)
    _require(repository.lower() in REPOSITORIES, 'source_repository_not_authorized')
    return {'repository': repository.lower(), 'commit': commit, 'path': path}


def _require(condition, reason):
    if not condition:
        raise SourceUnavailable(reason)


def _json(raw):
    _require(isinstance(raw, bytes) and len(raw) <= 1048576, 'source_size_invalid')
    try:
        return strict_json(raw.decode('utf-8-sig'))
    except (UnicodeError, ValueError, TypeError):
        raise SourceUnavailable('source_json_invalid') from None


class GitHubSource:
    def __init__(self, runtime, *, request=None, guard=None):
        self.runtime = runtime
        self.request = request or getattr(runtime, 'request_json', request_json)
        self.guard = guard or (lambda operation: None)

    def _request(self, suffix, *, repository=REPOSITORY):
        _require(repository in REPOSITORIES, 'source_repository_not_authorized')
        self.guard('source_read')
        try:
            vault = self.runtime.vault()
            try:
                row = vault.get(CREDENTIAL_ID)
            except Exception:
                raise SourceUnavailable('github_credential_required') from None
            try:
                scope = strict_json(row.get('notes', ''))
            except Exception:
                raise SourceUnavailable('github_credential_scope_invalid') from None
            _require(row.get('id') == CREDENTIAL_ID and row.get('service') == 'GitHub'
                     and row.get('kind') == 'api' and row.get('enabled') is True
                     and row.get('address', '').rstrip('/') in ('', 'https://api.github.com')
                     and isinstance(scope, dict) and set(scope) == {'target', 'repositories', 'permissions'}
                     and scope['target'] == 'https://api.github.com' and scope['permissions'] == 'read'
                     and isinstance(scope['repositories'], list) and len(scope['repositories']) == 2
                     and set(scope['repositories']) == REPOSITORIES,
                     'github_credential_scope_invalid')
            _require(vault.get(CREDENTIAL_ID) == row, 'github_credential_changed')
            token = vault.reveal(row['id'], actor='background-research-read')
            _require(vault.get(row['id']) == row and isinstance(token, str) and bool(token),
                     'github_credential_changed')
            self.guard('source_read')
            return self.request('https://api.github.com/repos/' + repository + suffix,
                                token=token, timeout=20)
        except SourceUnavailable:
            raise
        except Exception:
            raise SourceUnavailable('github_read_unavailable') from None

    def read(self, commit, path, *, repository=REPOSITORY):
        _require(isinstance(commit, str) and re.fullmatch('[0-9a-f]{40}', commit), 'source_commit_invalid')
        _require(isinstance(path, str) and path and len(path) <= 1000 and '\\' not in path
                 and '\x00' not in path and not path.startswith('/') and not re.match('[A-Za-z]:', path)
                 and all(part not in ('', '.', '..') for part in path.split('/')), 'source_path_invalid')
        data = self._request('/contents/' + quote(path, safe='/') + '?ref=' + commit, repository=repository)
        _require(isinstance(data, dict) and data.get('type') == 'file' and data.get('path') == path
                 and data.get('encoding') == 'base64' and type(data.get('size')) is int
                 and 0 <= data['size'] <= 1048576 and isinstance(data.get('content'), str)
                 and len(data['content']) <= 1500000, 'source_file_incomplete')
        try:
            raw = base64.b64decode(''.join(data['content'].split()), validate=True)
        except (ValueError, TypeError):
            raise SourceUnavailable('source_encoding_invalid') from None
        _require(len(raw) == data['size'], 'source_file_incomplete')
        return raw

    def snapshot(self):
        commits = self._request('/commits?per_page=1')
        _require(isinstance(commits, list) and len(commits) == 1 and isinstance(commits[0], dict),
                 'source_commit_unavailable')
        commit = commits[0].get('sha')
        _require(isinstance(commit, str) and re.fullmatch('[0-9a-f]{40}', commit), 'source_commit_invalid')
        return {'commit': commit,
                'catalog': _json(self.read(commit, 'catalog.json')),
                'manifest': _json(self.read(commit, 'knowledge/manifest.json')),
                'report_map': _json(self.read(commit, 'knowledge/report-map.json'))}


class PublicGitHubSource:
    """Explicit public fixed-commit GitHub evidence, separate from the PAT.

    This is an explicit source allowlist, never an authentication fallback.
    No runtime transport, Vault, proxy, cookies or redirect handler is reused.
    """
    def __init__(self, *, cache_max_entries=128, cache_max_bytes=8388608, clock=None):
        _require(type(cache_max_entries) is int and 0 <= cache_max_entries <= 512
                 and type(cache_max_bytes) is int and 0 <= cache_max_bytes <= 16777216,
                 'public_source_cache_bound_invalid')
        self.cache_max_entries, self.cache_max_bytes = cache_max_entries, cache_max_bytes
        self._cache, self._cache_bytes = OrderedDict(), 0
        self.clock = clock or time.time
        self.rate_headers = {}
        self._cooldown_until, self._cooldown_reason = 0, None

    @staticmethod
    def identity(url):
        """Validate every locator before using its fragment-independent key."""
        repository, commit, path = _github_blob_identity(url)
        _require(repository.lower() not in REPOSITORIES,
                 'public_source_url_not_authorized')
        return repository, commit, path

    def _remember(self, key, raw):
        if not self.cache_max_entries or len(raw) > self.cache_max_bytes:
            return
        if key in self._cache:
            self._cache_bytes -= len(self._cache.pop(key))
        while self._cache and (len(self._cache) >= self.cache_max_entries
                               or self._cache_bytes + len(raw) > self.cache_max_bytes):
            _, evicted = self._cache.popitem(last=False)
            self._cache_bytes -= len(evicted)
        self._cache[key] = raw
        self._cache_bytes += len(raw)

    def _rate_error(self, status, headers, body=b''):
        self.rate_headers = _rate_headers(headers)
        now = self.clock()
        reason = 'public_source_http_' + str(status)
        if status not in (200, 403, 429):
            return SourceUnavailable(reason, rate_headers=self.rate_headers)
        if self.rate_headers.get('X-RateLimit-Remaining') == '0':
            reason = 'public_source_primary_rate_limited'
            reset = int(self.rate_headers.get('X-RateLimit-Reset', '0'))
            delay = max(1, min(3600, reset-now)) if reset else 60
        else:
            # The upstream text is inspected only for a fixed classification;
            # it is neither included in errors nor retained in the reader.
            try:
                message = strict_json(body.decode('utf8')).get('message', '')
            except Exception:
                message = ''
            if status in (403, 429) and isinstance(message, str) and 'secondary rate limit' in message.lower():
                reason = 'public_source_secondary_rate_limited'
            elif status == 429:
                # 429 establishes a rate limit, but does not identify its tier.
                reason = 'public_source_rate_limited'
            else:
                return SourceUnavailable(reason, rate_headers=self.rate_headers)
            delay = max(1, min(3600, int(self.rate_headers.get('Retry-After', '60'))))
        self._cooldown_until, self._cooldown_reason = now + delay, reason
        return SourceUnavailable(reason, rate_headers=self.rate_headers, retry_at=self._cooldown_until)

    def read(self, url, *, guard):
        repository, commit, path = self.identity(url)
        api_url = ('https://api.github.com/repos/' + repository + '/contents/' + quote(path, safe='/-._~')
                   + '?ref=' + commit)
        guard('source_read')
        key = (repository.lower(), commit, path)
        if key in self._cache:
            raw = self._cache.pop(key)
            self._cache[key] = raw
            return raw
        if self.clock() < self._cooldown_until:
            raise SourceUnavailable(self._cooldown_reason, rate_headers=self.rate_headers,
                                    retry_at=self._cooldown_until)
        # Build our own GET without Authorization. In particular, never forward
        # the private results/workbench PAT into this public source request.
        request = Request(api_url, headers={'Accept': 'application/vnd.github+json'}, method='GET')
        try:
            with build_opener(NoRedirect, ProxyHandler({})).open(request, timeout=20) as response:
                _require(response.status == 200 and response.geturl() == api_url, 'public_source_response_invalid')
                self._rate_error(200, response.headers)
                envelope = response.read(1500001)
            # The wire envelope contains base64; its decoded file retains the
            # independent 1 MiB cap. Never follow download_url or git_url.
            _require(len(envelope) <= 1500000, 'public_source_size_exceeded')
            data = strict_json(envelope.decode('utf8'))
            _require(isinstance(data, dict) and data.get('type') == 'file' and data.get('path') == path
                     and data.get('encoding') == 'base64' and type(data.get('size')) is int
                     and 0 <= data['size'] <= 1048576 and isinstance(data.get('content'), str)
                     and isinstance(data.get('sha'), str) and re.fullmatch('[0-9a-f]{40}', data['sha']),
                     'public_source_file_incomplete')
            raw = base64.b64decode(''.join(data['content'].split()), validate=True)
            _require(len(raw) == data['size'], 'public_source_file_incomplete')
            blob = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
            _require(blob == data['sha'], 'public_source_blob_hash_mismatch')
            raw.decode('utf8')
            self._remember(key, raw)
            return raw
        except SourceUnavailable:
            raise
        except UnicodeError:
            raise SourceUnavailable('public_source_not_text') from None
        except HTTPError as error:
            try:
                try:
                    body = error.read(16385)
                except Exception:
                    body = b''
                reason = self._rate_error(error.code, error.headers, body)
            finally:
                error.close()
            raise reason from None
        except Exception:
            raise SourceUnavailable('public_source_read_unavailable') from None


def read_published_unit(source, descriptor, *, guard):
    """Receive one pinned formal unit; upstream owns its research review.

    Locators and selectors remain intact evidence references. Receiving an
    accepted published result does not assert that their reports or originals
    were downloaded or independently researched by this consumer.
    """
    commit = descriptor['commit']
    _require(isinstance(commit, str) and re.fullmatch('[0-9a-f]{40}', commit),
             'unit_commit_not_fixed')
    _require(descriptor['path'] == 'knowledge/units/' + descriptor['unit_id'] + '.json',
             'unit_path_identity_mismatch')
    guard('source_read')
    raw = source.read(commit, descriptor['path'], repository=REPOSITORY)
    _require(isinstance(raw, bytes) and len(raw) <= 128 * 1024, 'unit_size_invalid')
    unit = _json(raw)
    validate_unit_shape(unit)
    _require(all(unit[key] == descriptor[key] for key in ('unit_id', 'revision', 'state', 'lane'))
             and digest(unit) == descriptor['payload_sha256'], 'unit_payload_hash_mismatch')
    _require(unit['review']['status'] == 'accepted', 'unit_upstream_review_not_accepted')
    from .background_input import input_is_safe
    _require(input_is_safe(unit), 'unit_input_sensitive')
    return {'kind': 'published_unit', 'commit': commit,
            'unit_payload_sha256': descriptor['payload_sha256'], 'unit': unit}


def verify_unit_sources(source, descriptor, *, guard, public_source=None):
    """Read and hash every referenced report, selector, declared asset and Git basis.

    The upstream accepted review is schema data only. A separate model review of
    these actual bytes is required before a unit can be prepared.
    """
    total = 0
    source_documents, read_cache, public_cache = {}, {}, {}
    public_source = public_source or PublicGitHubSource()
    def count(raw):
        nonlocal total
        _require(isinstance(raw, bytes) and len(raw) <= 1048576, 'source_size_invalid')
        total += len(raw)
        _require(total <= 1500000, 'unit_evidence_size_exceeded')
        return raw
    def read(commit, path, repository=REPOSITORY):
        guard('source_read')
        _require(repository in REPOSITORIES, 'evidence_repository_not_authorized')
        key = (repository, commit, path)
        if key not in read_cache:
            read_cache[key] = count(source.read(commit, path, repository=repository))
        return read_cache[key]
    def document(raw):
        sha256 = hashlib.sha256(raw).hexdigest()
        if sha256 not in source_documents:
            try:
                content = raw.decode('utf8')
            except UnicodeError:
                raise SourceUnavailable('evidence_original_not_text') from None
            # The body is complete and reconstructs the exact hash, including
            # any UTF-8 BOM. Multiple locators retain their own identities below.
            source_documents[sha256] = {'bytes': len(raw), 'content': content}
        return sha256
    commit = descriptor['commit']
    unit = _json(read(commit, descriptor['path']))
    validate_unit_shape(unit)
    _require(unit['unit_id'] == descriptor['unit_id'] and unit['revision'] == descriptor['revision']
             and digest(unit) == descriptor['payload_sha256'], 'unit_payload_hash_mismatch')
    reports, evidence, required_sources = {}, [], {}
    # A report can support several refs in this unit. Determine their complete
    # union before the first report is read; unrelated metadata sources are
    # catalog context, not an authorization or evidence-read instruction.
    for reference in unit['evidence_refs']:
        report_ref = reference['report_ref']
        key = (report_ref.get('results_commit', commit), report_ref['result_id'])
        required_sources.setdefault(key, set()).update(reference['source_ids'])
    for reference in unit['evidence_refs']:
        report_ref = reference['report_ref']
        evidence_commit = report_ref.get('results_commit', commit)
        key = (evidence_commit, report_ref['result_id'])
        if key not in reports:
            catalog = _json(read(evidence_commit, 'catalog.json'))
            entries, _ = validate_catalog(catalog)
            entry = entries.get(report_ref['result_id'])
            _require(entry is not None and all(entry[k] == report_ref[k]
                     for k in ('revision', 'payload_sha256')), 'evidence_report_identity_mismatch')
            metadata = _json(read(evidence_commit, entry['metadata_path']))
            validate_metadata(metadata, entry)
            report = read(evidence_commit, entry['report_path'])
            _require(len(report) <= 262144, 'evidence_report_size_exceeded')
            assets = {path: read(evidence_commit, 'results/' + entry['result_id'] + '/' + path)
                      for path in metadata['assets']}
            payload = digest({'metadata': metadata, 'report_sha256': hashlib.sha256(report).hexdigest(),
                              'assets': [{'path': path, 'sha256': hashlib.sha256(assets[path]).hexdigest()}
                                         for path in sorted(assets)]})
            _require(payload == entry['payload_sha256'], 'evidence_report_hash_mismatch')
            _require(required_sources[key] <= {row['evidence_id'] for row in metadata['sources']},
                     'evidence_source_id_missing')
            originals = []
            for basis in metadata['sources']:
                if basis['evidence_id'] not in required_sources[key]:
                    continue
                original = basis['original']
                # Use a hashed preserved copy when the original repository is
                # outside the narrow grant; never expand the grant implicitly.
                locators = []
                if original.get('kind') == 'git' and original.get('repository') in REPOSITORIES:
                    locators.append(('original', original))
                if original.get('kind') == 'url':
                    private = _private_url_locator(original['url'])
                    if private:
                        locators.append(('original', private))
                if basis.get('preserved'):
                    locators.append(('preserved', basis['preserved']))
                if not locators and original.get('kind') == 'url':
                    guard('source_read')
                    repository, source_commit, source_path = PublicGitHubSource.identity(original['url'])
                    public_key = (repository.lower(), source_commit, source_path)
                    if public_key not in public_cache:
                        public_cache[public_key] = count(public_source.read(original['url'], guard=guard))
                    raw = public_cache[public_key]
                    originals.append({'evidence_id': basis['evidence_id'], 'role': 'public_original',
                                      'url': original['url'], 'sha256': document(raw)})
                    continue
                _require(bool(locators), 'evidence_source_requires_authorized_preserved_copy')
                for role, locator in locators:
                    raw = read(locator['commit'], locator['path'], locator['repository'])
                    sha256 = hashlib.sha256(raw).hexdigest()
                    _require('sha256' not in locator or locator['sha256'] == sha256, 'evidence_original_hash_mismatch')
                    document(raw)
                    originals.append({'evidence_id': basis['evidence_id'], 'role': role,
                                      'repository': locator['repository'], 'commit': locator['commit'],
                                      'path': locator['path'], 'sha256': sha256})
            try:
                text = report.decode('utf8')
                text_assets = {path: raw.decode('utf8') for path, raw in assets.items()}
            except UnicodeError:
                raise SourceUnavailable('evidence_asset_not_text') from None
            reports[key] = {'result_id': entry['result_id'], 'commit': evidence_commit,
                            'metadata': metadata, 'report': text, 'payload_sha256': payload,
                            'assets': text_assets, 'originals': originals}
        report = reports[key]
        selector = reference['selector']
        if selector['kind'] == 'claim':
            claims = [c for c in report['metadata']['claims'] if c['claim_id'] == selector['claim_id']]
            _require(len(claims) == 1, 'evidence_claim_missing')
            selected_hash = digest(claims[0])
            if 'original_label' in reference:
                _require(claims[0].get('original_label') == reference['original_label'], 'evidence_original_label_mismatch')
        else:
            # tools/knowledge_contract.py:230-260. Keep exact line endings and
            # any final newline; normalizing CRLF changes the selected hash.
            lines = report['report'].splitlines(keepends=True)
            start, end = selector['start_line'], selector['end_line']
            _require(1 <= start <= end <= len(lines), 'evidence_selector_out_of_range')
            selected = ''.join(lines[start-1:end])
            selected_hash = hashlib.sha256(selected.encode('utf8')).hexdigest()
            if 'original_label' in reference:
                _require(re.search(r'(?<!\w)' + re.escape(reference['original_label']) + r'(?!\w)', selected),
                         'evidence_original_label_missing')
        _require(selected_hash == selector['selected_sha256'], 'evidence_selector_hash_mismatch')
        ids = {row['evidence_id'] for row in report['metadata']['sources']}
        _require(set(reference['source_ids']) <= ids, 'evidence_source_id_missing')
        evidence.append({'reference': reference, 'selected_sha256': selected_hash})
    result = {'kind': 'published_unit', 'commit': commit, 'unit': unit,
              'unit_payload_sha256': digest(unit), 'reports': list(reports.values()), 'evidence': evidence,
              'source_documents': source_documents}
    _require(len(canonical_bytes(result)) <= MAX_INPUT_BYTES, 'unit_review_size_exceeded')
    return result

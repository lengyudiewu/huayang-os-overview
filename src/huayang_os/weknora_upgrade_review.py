"""Bounded official public evidence and durable, advisory-only upgrade review.

No release age or issue-count threshold certifies compatibility. Public text is
untrusted model input; it cannot authorize an upgrade or knowledge publication.
"""
from copy import deepcopy
from datetime import datetime
import json
import math
from pathlib import Path
import re
from urllib.parse import quote, urlencode, urlsplit

from .background_model import ModelReview, ReviewDeferred, input_hash, review_execution
from .flow_state import canonical, redact
from .weknora_releases import (API, COMMIT, PublicFetcher, ReleaseCatalog, ReleaseError,
                               canonical as public_canonical, sha256, version_key, require, no_links)
from .weknora_releases import validate_url


PURPOSE = 'weknora_upgrade_assessment'
POLICY = 'official-release-assessment-v1'
PAGE_SIZE = 30
ISSUE_PAGES = 3
COMMENT_PAGES = 3
MAX_ISSUES = 100
MAX_TEXT_BYTES = 96000
MAX_BUNDLE_BYTES = 650000
MAX_EVIDENCE_AGE = 86400
WEB = 'https://github.com/Tencent/WeKnora'


class _PublicReleaseFetcher(PublicFetcher):
    def __init__(self, runtime, cache_dir, **options):
        super().__init__(cache_dir, **options)
        self.runtime = runtime

    def get(self, url, *, headers=None, **options):
        # Validate before obtaining a secret. Raw source and registry traffic
        # never receives the selected GitHub credential, including redirects.
        validate_url(url)
        selected = dict(headers or {})
        if urlsplit(url).hostname == 'api.github.com':
            require(not any(key.lower() == 'authorization' for key in selected),
                    'public_github_authorization_not_from_selected_binding')
            path = no_links(self.runtime.work_root / 'config/weknora-upgrade.json')
            if path.exists():
                try:
                    require(path.stat().st_size <= 65536, 'public_github_binding_invalid')
                    config = json.loads(path.read_text(encoding='utf8'))
                    require(isinstance(config, dict) and type(config.get('schema_version')) is int
                            and config['schema_version'] == 1, 'public_github_binding_invalid')
                    reference = config.get('github_credential_id')
                    if reference is not None:
                        require(isinstance(reference, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,80}', reference),
                                'public_github_binding_invalid')
                        vault = self.runtime.vault()
                        record = vault.get(reference)
                        require(record.get('id') == reference and record.get('enabled') is True
                                and record.get('kind') == 'api' and str(record.get('service', '')).casefold() == 'github'
                                and record.get('address', '').rstrip('/') in ('', 'https://api.github.com')
                                and type(record.get('version')) is int and record['version'] > 0,
                                'public_github_credential_unavailable')
                        secret = vault.reveal(reference, actor='weknora-official-public-release-read')
                        require(isinstance(secret, str) and 0 < len(secret) <= 16384
                                and not any(char in secret for char in '\r\n\x00'), 'public_github_credential_unavailable')
                        require(vault.get(reference) == record, 'public_github_credential_changed')
                        selected['Authorization'] = 'Bearer ' + secret
                except ReleaseError:
                    raise
                except Exception:
                    raise ReleaseError('public_github_binding_unavailable') from None
        return super().get(url, headers=selected, **options)


def public_release_fetcher(runtime, cache_dir, **options):
    """Optional Vault-backed public GitHub GETs; no binding keeps anonymity."""
    return _PublicReleaseFetcher(runtime, cache_dir, **options)


def official_link(value):
    if not isinstance(value, str):
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return (parsed.scheme == 'https' and parsed.netloc == 'github.com'
            and not parsed.query and re.fullmatch(
                r'/Tencent/WeKnora/(?:issues/[1-9][0-9]*(?:#issuecomment-[1-9][0-9]*)?'
                r'|releases/tag/v?[0-9]+\.[0-9]+\.[0-9]+(?:[-.][0-9A-Za-z.-]+)?)',
                parsed.path + ('#' + parsed.fragment if parsed.fragment else '')) is not None)


def _stable_bundle(bundle):
    # checked_at/freshness are transport observations, not source revisions.
    value = deepcopy(bundle)
    value.pop('fingerprint', None)
    value.pop('evidence_checked_at', None)
    for source in value.get('sources', []):
        source.pop('checked_at', None)
        source.pop('freshness', None)
    return value


def bundle_fingerprint(bundle):
    return input_hash(_stable_bundle(bundle))


class ReleaseAssessment:
    def __init__(self, runtime, state, fetcher=None, reviewer=None):
        self.runtime, self.state = runtime, state
        self.fetcher = fetcher or public_release_fetcher(runtime, state.directory / 'weknora-upgrade-public-cache')
        self.reviewer = reviewer or ModelReview(runtime, state)

    def collect(self, version, baseline_commit=None, features=None):
        """Collect bounded originals. Failure or truncation remains explicit.

        features and baseline_commit must come from the effective runtime's
        trusted policy/inventory; the upstream source lock is not a live probe.
        """
        version_key(version)
        require(baseline_commit is None or isinstance(baseline_commit, str)
                and COMMIT.fullmatch(baseline_commit), 'invalid_baseline_commit')
        features = deepcopy(features if features is not None else
                            getattr(self.runtime, 'enabled_features', []))
        require(isinstance(features, (dict, list)) and len(canonical(features).encode()) <= 16000,
                'invalid_enabled_features')
        bundle = {'schema_version': 1, 'policy': POLICY, 'version': version,
                  'revision': None, 'baseline_commit': baseline_commit,
                  'enabled_features': features, 'release': None, 'issues': [],
                  'sources': [], 'failures': [], 'truncated': [],
                  'sanitized_fields': [],
                  'scope': {'repository': 'Tencent/WeKnora', 'issue_state': 'all',
                            'sort': 'updated', 'issue_pages': ISSUE_PAGES,
                            'comment_pages': COMMENT_PAGES, 'per_page': PAGE_SIZE,
                            'max_related_issues': MAX_ISSUES}}

        def failed(code, url=None):
            item = {'reason': code}
            if url:
                item['url'] = url
            bundle['failures'].append(item)

        def get(url):
            validate_url(url)
            require(isinstance(url, str) and (url.startswith(API + '/')
                    or url.startswith('https://api.github.com/search/issues?')), 'public_url_forbidden')
            response = self.fetcher.get(url, allow_stale=False)
            evidence = response.evidence
            require(evidence.get('url') == url and evidence.get('sha256') == sha256(response.body)
                    and evidence.get('freshness') in ('live', 'revalidated'), 'public_evidence_invalid')
            bundle['sources'].append(deepcopy(evidence))
            return response.json()

        def text(value, location, field, source_url=None):
            if value is None:
                return ''
            if not isinstance(value, str):
                failed('source_text_missing', location)
                return ''
            original = value
            value = redact(value)
            # redact's assignment placeholder would itself be re-matched on
            # the next inspection (password=[REDACTED]). Remove only that
            # generated placeholder's assignment separator to make it stable.
            value = re.sub(
                r'''(?im)((?:api[_-]?key|password|passwd|secret|token|密码|密钥)["']?\s*)[=:：]\s*["']?\[REDACTED\]''',
                r'\1 [REDACTED]', value)
            if value != original:
                bundle['sanitized_fields'].append({'url': location, 'field': field, 'sanitized': True,
                    'policy': 'public-text-redact-stable-v1', 'source_url': source_url or location,
                    'source_sha256': bundle['sources'][-1]['sha256']})
            if redact(value) != value or redact(canonical(value)) != canonical(value):
                failed('public_text_sanitization_incomplete', location)
                return ''
            encoded = value.encode('utf8')
            if len(encoded) > MAX_TEXT_BYTES:
                bundle['truncated'].append(location)
                return encoded[:MAX_TEXT_BYTES].decode('utf8', errors='ignore')
            return value

        class CheckedFetcher:
            def get(inner, url, **kwargs):
                # Reuse ReleaseCatalog's bounded tag dereference with the same
                # strict provenance checks as issue and release originals.
                value = get(url)
                from .weknora_releases import PublicResponse
                return PublicResponse(public_canonical(value), bundle['sources'][-1])

        release_url = API + '/releases/tags/' + quote(version, safe='')
        try:
            release = get(release_url)
            require(isinstance(release, dict) and release.get('tag_name') == version
                    and not release.get('draft'), 'invalid_selected_release')
            page = WEB + '/releases/tag/' + version
            require(release.get('html_url') == page and official_link(page), 'public_url_forbidden')
            require(isinstance(release.get('published_at'), str) and release['published_at'],
                    'release_publication_missing')
            require(datetime.fromisoformat(release['published_at'].replace('Z', '+00:00')).tzinfo is not None,
                    'release_publication_invalid')
            bundle['release'] = {'url': page, 'body': text(release.get('body'), page, 'body', release_url),
                                 'name': text(release.get('name', version), page, 'name', release_url),
                                 'published_at': release['published_at'],
                                 'updated_at': release.get('updated_at'),
                                 'prerelease': bool(release.get('prerelease'))}
            bundle['revision'] = ReleaseCatalog(CheckedFetcher())._commit(version, [])
        except (ReleaseError, OSError, ValueError, TypeError) as exc:
            failed(str(exc) if isinstance(exc, ReleaseError) else 'release_evidence_failed', release_url)

        # Targeted searches have an explicit, bounded scope. They do not claim
        # to enumerate every historical repository issue. Search covers open
        # and closed issues, including comments; no state filter hides reports.
        feature_names = [key.casefold() for key in (features if isinstance(features, list) else
                         [key for key, enabled in features.items() if enabled])
                         if isinstance(key, str)]
        aliases = (
            (('document', 'upload', 'pars'), ('document', 'parsing', 'upload')),
            (('bm25', 'keyword', 'vector', 'embed', 'hybrid', 'search', 'retriev'),
             ('BM25', 'embedding', 'retrieval', 'search')),
            (('mcp',), ('MCP',)), (('skill',), ('skill',)), (('memory',), ('memory',)),
            (('metadata', 'tag'), ('metadata', 'tag')),
            (('auth', 'permission'), ('authentication', 'permission')))
        terms = {'upgrade', 'migration', 'regression', 'data loss'}
        for needles, words in aliases:
            if any(any(needle in name for needle in needles) for name in feature_names):
                terms.update(words)
        prefix = 'repo:Tencent/WeKnora is:issue '
        queries = [prefix + '"' + version.lstrip('v') + '"']
        baseline_version = None
        if getattr(self.runtime, 'root', None) is not None:
            try:
                lock = json.loads((Path(self.runtime.root) / 'upstream/weknora.lock.json').read_text(encoding='utf8'))
                if lock.get('commit') == baseline_commit:
                    version_key(lock.get('release', ''))
                    baseline_version = lock['release']
            except (OSError, ValueError, ReleaseError):
                pass
        if bundle.get('release'):
            updated = ' updated:>=' + bundle['release']['published_at'][:10]
            # GitHub search accepts at most five boolean operators per query.
            # Small deterministic groups also stay below its query-size bound.
            words = sorted(terms)
            open_queries = []
            for start in range(0, len(words), 5):
                title_terms = 'in:title (' + ' OR '.join('"' + term + '"' for term in words[start:start+5]) + ')'
                queries.append(prefix + title_terms + updated)
                open_queries.append(prefix + 'state:open ' + title_terms)
            for critical in (('data loss', 'corrupt', 'regression', '丢失', '回归'),
                             ('security', 'crash', '漏洞', '无法启动', '启动失败')):
                title_terms = 'in:title (' + ' OR '.join('"' + term + '"' for term in critical) + ')'
                queries.append(prefix + title_terms + updated)
                open_queries.append(prefix + 'state:open ' + title_terms)
            if baseline_commit:
                baseline_term = baseline_version.lstrip('v') if baseline_version else baseline_commit
                queries.append(prefix + '"' + baseline_term + '"' + updated)
            # Older unresolved reports remain relevant even when nobody has
            # touched them since this release. These searches have no date cut.
            queries.extend(open_queries)
        bundle['scope'].update({'queries': queries, 'baseline_version': baseline_version,
                                'coverage': 'target-version-recent-feature-critical-titles-and-undated-open-blockers',
                                'all_repository_history': False})
        selected, seen = [], set()
        for query in queries:
            query_seen, query_total = set(), None
            for page_number in range(1, ISSUE_PAGES + 1):
                url = 'https://api.github.com/search/issues?' + urlencode(
                    {'q': query, 'sort': 'updated', 'order': 'desc', 'per_page': PAGE_SIZE, 'page': page_number})
                try:
                    response = get(url)
                    require(isinstance(response, dict) and type(response.get('total_count')) is int
                            and response['total_count'] >= 0 and type(response.get('incomplete_results')) is bool,
                            'invalid_issue_search')
                    if response['incomplete_results']:
                        bundle['truncated'].append('incomplete_search:' + input_hash(query)[:16])
                    entries = response.get('items')
                    require(isinstance(entries, list) and len(entries) <= PAGE_SIZE
                            and response['total_count'] >= len(entries), 'invalid_issue_page')
                    if query_total is not None and query_total != response['total_count']:
                        failed('search_snapshot_changed', url)
                    query_total = response['total_count']
                    for row in entries:
                        require(isinstance(row, dict), 'invalid_issue_record')
                        require('pull_request' not in row, 'invalid_issue_search')
                        number = row.get('number')
                        require(type(number) is int and number > 0 and row.get('state') in ('open', 'closed'),
                                'invalid_issue_record')
                        require(row.get('html_url') == WEB + '/issues/' + str(number), 'public_url_forbidden')
                        if number in query_seen:
                            failed('search_pagination_duplicate', url)
                        query_seen.add(number)
                        if number in seen:
                            continue
                        seen.add(number)
                        title = text(row.get('title'), row['html_url'], 'title', url)
                        body = text(row.get('body'), row['html_url'], 'body', url)
                        if len(selected) == MAX_ISSUES:
                            bundle['truncated'].append('related_issues')
                            continue
                        selected.append({'number': number, 'url': row['html_url'], 'title': title,
                                         'body': body, 'state': row['state'], 'state_reason': row.get('state_reason'),
                                         'updated_at': row.get('updated_at'), 'closed_at': row.get('closed_at'),
                                         'author_association': row.get('author_association'),
                                         'comments': [], 'reported_comments': row.get('comments')})
                    if page_number * PAGE_SIZE >= response['total_count']:
                        if len(query_seen) != response['total_count']:
                            failed('search_snapshot_incomplete', url)
                        break
                    if len(entries) < PAGE_SIZE:
                        failed('search_snapshot_incomplete', url)
                        break
                    if page_number == ISSUE_PAGES:
                        bundle['truncated'].append('issue_search:' + input_hash(query)[:16])
                except (ReleaseError, OSError, ValueError, TypeError) as exc:
                    failed(str(exc) if isinstance(exc, ReleaseError) else 'issue_evidence_failed', url)
                    break

        for issue in selected:
            issue['comments_complete'] = True
            count = issue.pop('reported_comments')
            if type(count) is not int or count < 0:
                failed('comment_count_invalid', issue['url'])
                issue['comments_complete'] = False
                continue
            # Even a zero snapshot is queried: updates between issue and comment
            # reads must not silently suppress a new maintainer response.
            for page_number in range(1, COMMENT_PAGES + 1):
                url = f'{API}/issues/{issue["number"]}/comments?per_page={PAGE_SIZE}&page={page_number}'
                try:
                    entries = get(url)
                    require(isinstance(entries, list) and len(entries) <= PAGE_SIZE, 'invalid_comment_page')
                    for row in entries:
                        require(isinstance(row, dict) and type(row.get('id')) is int and row['id'] > 0,
                                'invalid_comment_record')
                        expected = issue['url'] + '#issuecomment-' + str(row['id'])
                        require(row.get('html_url') == expected, 'public_url_forbidden')
                        issue['comments'].append({'url': expected, 'body': text(row.get('body'), expected, 'body', url),
                                                  'created_at': row.get('created_at'),
                                                  'updated_at': row.get('updated_at'),
                                                  'author_association': row.get('author_association')})
                    if len(entries) < PAGE_SIZE:
                        break
                    if page_number == COMMENT_PAGES:
                        bundle['truncated'].append('comments:' + str(issue['number']))
                        issue['comments_complete'] = False
                except (ReleaseError, OSError, ValueError, TypeError) as exc:
                    failed(str(exc) if isinstance(exc, ReleaseError) else 'comment_evidence_failed', url)
                    issue['comments_complete'] = False
                    break
            if len(issue['comments']) < count:
                failed('comment_snapshot_incomplete', issue['url'])
                issue['comments_complete'] = False
            bundle['issues'].append(issue)
            if len(canonical(bundle).encode('utf8')) > MAX_BUNDLE_BYTES:
                bundle['issues'].pop()
                bundle['truncated'].append('bundle_size')
                break

        if baseline_commit is None or not features:
            failed('effective_baseline_or_features_missing')
        bundle['truncated'] = sorted(set(bundle['truncated']))
        bundle['evidence_complete'] = not bundle['failures'] and not bundle['truncated']
        bundle['fingerprint'] = bundle_fingerprint(bundle)
        if bundle['evidence_complete']:
            observation = {'fingerprint': bundle['fingerprint'], 'version': version,
                           'revision': bundle['revision'], 'evidence_complete': True,
                           'evidence_checked_at': self.state.clock(),
                           'sources_sha256': input_hash([{'url': row['url'], 'sha256': row['sha256']}
                                                        for row in bundle['sources']])}
            with self.state.db() as db:
                db.execute('INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                           ('weknora-upgrade-assessment-evidence:' + bundle['fingerprint'], canonical(observation)))
            bundle['evidence_checked_at'] = observation['evidence_checked_at']
        return bundle

    def assess(self, bundle, owner, guard):
        """Return only advice; callers retain separate execution authorization."""
        require(callable(guard), 'assessment_guard_required')
        require(isinstance(bundle, dict) and bundle.get('policy') == POLICY
                and bundle.get('fingerprint') == bundle_fingerprint(bundle)
                and len(canonical(bundle).encode('utf8')) <= 900000, 'assessment_bundle_invalid')
        def checked_guard(operation):
            if guard(operation) is False:
                raise ReviewDeferred('upgrade_assessment_control_blocked')
        checked_guard('upgrade_assessment_read')
        fingerprint = bundle['fingerprint']
        context = {'version': bundle['version'], 'revision': bundle.get('revision'),
                   'baseline_commit': bundle.get('baseline_commit'),
                   'enabled_features_sha256': input_hash(bundle.get('enabled_features')),
                   'evidence_complete': bool(bundle.get('evidence_complete')),
                   'assessed_at': self.state.clock()}
        with self.state.db() as db:
            receipt = db.execute('SELECT value FROM meta WHERE key=?',
                ('weknora-upgrade-assessment-evidence:' + fingerprint,)).fetchone()
        observation = json.loads(receipt[0]) if receipt else {}
        observed = observation.get('evidence_checked_at')
        fresh = (observation.get('fingerprint') == fingerprint
                 and observation.get('version') == bundle['version']
                 and observation.get('revision') == bundle.get('revision')
                 and observation.get('evidence_complete') is True
                 and observation.get('sources_sha256') == input_hash([
                     {'url': row['url'], 'sha256': row['sha256']} for row in bundle['sources']])
                 and type(observed) in (int, float) and math.isfinite(observed)
                 and 0 <= self.state.clock() - observed <= MAX_EVIDENCE_AGE)
        if not fresh or not bundle.get('evidence_complete') or bundle.get('failures') or bundle.get('truncated'):
            return {**context, 'fingerprint': fingerprint, 'decision': 'defer',
                    'reasons': ['official_evidence_incomplete'], 'evidence_links': [],
                    'unresolved_severe_regressions': [], 'advisory_only': True}
        key = 'weknora-upgrade-assessment:' + fingerprint
        with self.state.db() as db:
            row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        if row:
            stored = json.loads(row[0])
            require(stored.get('sha256') == input_hash(stored.get('result')),
                    'assessment_cached_result_invalid')
            return {**deepcopy(stored['result']), 'evidence_checked_at': observed}
        # One fingerprint owns one original model input even after unknown or
        # invalid results. Owner/queue changes cannot manufacture a fresh key.
        input_key = 'weknora-upgrade-assessment-input:' + fingerprint
        evidence = _stable_bundle(bundle)
        subject = {'kind': PURPOSE, 'owner': deepcopy(owner), 'evidence': evidence}
        frozen = {'schema_version': 1, 'fingerprint': fingerprint, 'owner': deepcopy(owner),
                  'input_sha256': input_hash(subject), 'created_at': self.state.clock()}
        checked_guard('upgrade_assessment_input_freeze')
        with self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT OR IGNORE INTO meta(key,value) VALUES(?,?)', (input_key, canonical(frozen)))
            frozen = json.loads(db.execute('SELECT value FROM meta WHERE key=?', (input_key,)).fetchone()[0])
            subject = {'kind': PURPOSE, 'owner': deepcopy(frozen.get('owner')), 'evidence': evidence}
            require(frozen.get('schema_version') == 1 and frozen.get('fingerprint') == fingerprint
                    and frozen.get('input_sha256') == input_hash(subject), 'assessment_frozen_input_invalid')
        # The input transaction is committed before ModelReview can touch any
        # gateway/budget/network resource or wait for an existing request.
        try:
            reviewed = self.reviewer.review(subject, guard=checked_guard)
            result = self._semantic(reviewed, bundle)
        except ReviewDeferred as exc:
            return {**context, 'fingerprint': fingerprint, 'decision': 'defer',
                    'reasons': [str(exc)], 'evidence_links': [],
                    'unresolved_severe_regressions': [], 'advisory_only': True}
        result.update(context)
        if isinstance(self.reviewer, ModelReview):
            result['execution'] = review_execution(self.state, subject)
        result['model_input_sha256'] = input_hash(subject)
        checked_guard('upgrade_assessment_save')
        with self.state.db() as db:
            db.execute('INSERT OR IGNORE INTO meta(key,value) VALUES(?,?)',
                       (key, canonical({'result': result, 'sha256': input_hash(result)})))
        return {**result, 'evidence_checked_at': observed}

    @staticmethod
    def _semantic(reviewed, bundle):
        record = reviewed.get('record') if isinstance(reviewed, dict) else None
        allowed = {'purpose', 'decision', 'reasons', 'evidence_links', 'unresolved_severe_regressions'}
        def valid_strings(values, limit, length):
            return isinstance(values, list) and len(values) <= limit and all(
                isinstance(item, str) and 0 < len(item) <= length and redact(item) == item
                for item in values)
        if (set(reviewed) - {'input_sha256', 'decision', 'reason', 'record'}
                or reviewed.get('decision') != 'defer'
                or not isinstance(record, dict) or set(record) != allowed or record['purpose'] != PURPOSE
                or record['decision'] not in ('recommend', 'observe', 'defer')
                or not valid_strings(record['reasons'], 12, 1024) or not record['reasons']
                or not valid_strings(record['evidence_links'], 40, 512)
                or not isinstance(record['unresolved_severe_regressions'], list)
                or len(record['unresolved_severe_regressions']) > 20):
            raise ReviewDeferred('upgrade_assessment_semantic_invalid')
        links = {bundle['release']['url']}
        issue_links = set()
        for issue in bundle['issues']:
            links.add(issue['url'])
            issue_links.add(issue['url'])
            links.update(comment['url'] for comment in issue['comments'])
        if any(not official_link(url) or url not in links for url in record['evidence_links']):
            raise ReviewDeferred('upgrade_assessment_evidence_invalid')
        for regression in record['unresolved_severe_regressions']:
            if (not isinstance(regression, dict) or set(regression) != {'url', 'reason'}
                    or regression.get('url') not in issue_links
                    or not valid_strings([regression.get('reason')], 1, 512)):
                raise ReviewDeferred('upgrade_assessment_regression_invalid')
        decision = record['decision']
        reasons = record['reasons']
        if record['unresolved_severe_regressions']:
            decision = 'defer'
            reasons = ['unresolved_severe_regression'] + reasons[:11]
        if decision == 'recommend' and not record['evidence_links']:
            raise ReviewDeferred('upgrade_assessment_support_missing')
        return {'fingerprint': bundle['fingerprint'], 'decision': decision,
                'reasons': reasons, 'evidence_links': record['evidence_links'],
                'unresolved_severe_regressions': record['unresolved_severe_regressions'],
                'advisory_only': True}


def load_recommendation(state, fingerprint):
    """Resolve an exact durable recommendation with its original model proof.

    A caller-supplied decision or arbitrary gate string cannot pass this gate.
    This verifies public feedback review only, never upgrade authorization.
    """
    from .model_bindings import validate_receipt_execution
    require(isinstance(fingerprint, str) and re.fullmatch('[0-9a-f]{64}', fingerprint),
            'assessment_fingerprint_invalid')
    with state.db() as db:
        row = db.execute('SELECT value FROM meta WHERE key=?',
                         ('weknora-upgrade-assessment:' + fingerprint,)).fetchone()
        require(row is not None, 'assessment_receipt_missing')
        value = json.loads(row[0])
        result = value.get('result')
        require(isinstance(result, dict) and value.get('sha256') == input_hash(result)
                and result.get('fingerprint') == fingerprint and result.get('decision') == 'recommend'
                and result.get('advisory_only') is True
                and result.get('evidence_complete') is True
                and not result.get('unresolved_severe_regressions'), 'assessment_not_recommended')
        observed_row = db.execute('SELECT value FROM meta WHERE key=?',
                                 ('weknora-upgrade-assessment-evidence:' + fingerprint,)).fetchone()
        observed = json.loads(observed_row[0]) if observed_row else {}
        require(observed.get('fingerprint') == fingerprint and observed.get('evidence_complete') is True
                and observed.get('version') == result.get('version')
                and observed.get('revision') == result.get('revision')
                and type(observed.get('evidence_checked_at')) in (int, float)
                and math.isfinite(observed['evidence_checked_at'])
                and observed['evidence_checked_at'] > 0, 'assessment_observation_missing')
        require(0 <= state.clock() - observed['evidence_checked_at'] <= MAX_EVIDENCE_AGE,
                'assessment_observation_stale')
        execution = result.get('execution', {})
        key = execution.get('logical_identity', {}).get('receipt_key')
        receipt_row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        require(receipt_row is not None, 'assessment_model_receipt_missing')
        receipt = json.loads(receipt_row[0])
        proof = validate_receipt_execution(db, key, receipt, expected_role=PURPOSE,
                                          input_sha256=result.get('model_input_sha256'))
        require(proof['schema_version'] == 2 and execution.get('execution_binding') == proof['execution_binding']
                and execution.get('actual_model') == proof['actual_model']
                and receipt.get('state') == 'completed'
                and receipt.get('result_sha256') == input_hash(receipt.get('result')),
                'assessment_model_proof_invalid')
        reviewed = receipt['result']
        record = reviewed.get('record', {})
        require(record.get('purpose') == PURPOSE and record.get('decision') == 'recommend'
                and record.get('unresolved_severe_regressions') == []
                and record.get('reasons') == result.get('reasons')
                and record.get('evidence_links') == result.get('evidence_links')
                and result.get('evidence_links')
                and all(official_link(link) for link in result['evidence_links']),
                'assessment_semantic_proof_invalid')
        return {**deepcopy(result), 'evidence_checked_at': observed['evidence_checked_at']}

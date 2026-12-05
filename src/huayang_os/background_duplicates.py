"""Complete catalogue screening with bounded, explicitly identified originals.

Selection is a Flash judgment about metadata, never a claim that every original
was read. The subsequent Pro review must receive the entire catalogue as well
as the returned originals, and defer if an unread item could be the same fact.
"""
import json

from .background_model import ReviewDeferred, input_hash, validate_review
from .flow_state import canonical, redact


MAX_CATALOG = 2000
MAX_ORIGINALS = 40
MAX_ORIGINAL_BYTES = 262144


def _keyword_ids(value):
    """Normalize established result/hit wrappers, never export their snippets."""
    if isinstance(value, dict):
        containers = [value[key] for key in ('results', 'hits', 'candidates', 'data') if key in value]
        if len(containers) != 1:
            raise ReviewDeferred('duplicate_keyword_results_invalid')
        return _keyword_ids(containers[0])
    if not isinstance(value, list):
        raise ReviewDeferred('duplicate_keyword_results_invalid')
    found = []
    for row in value:
        if isinstance(row, str):
            identity = row
        elif isinstance(row, dict):
            # A generic id can be a chunk ID when a document ID is also given.
            identities = [row[key] for key in ('knowledge_id', 'document_id') if key in row]
            identities += [row[key]['id'] for key in ('knowledge', 'document')
                           if isinstance(row.get(key), dict) and 'id' in row[key]]
            if not identities and 'id' in row:
                identities = [row['id']]
            if not identities or any(not isinstance(x, str) or not x for x in identities) or len(set(identities)) != 1:
                raise ReviewDeferred('duplicate_keyword_results_invalid')
            identity = identities[0]
        else:
            raise ReviewDeferred('duplicate_keyword_results_invalid')
        if not identity:
            raise ReviewDeferred('duplicate_keyword_results_invalid')
        if identity not in found:
            found.append(identity)
    return found


def _snapshot(m, flow, discovery, guard, *, published_unit=None):
    guard('native_read')
    with m.state.db() as db:
        row = db.execute('SELECT * FROM discoveries WHERE id=?', (discovery.get('id'),)).fetchone()
    if discovery.get('unresolved_submissions'):
        allowed = (bool(row) and flow.published_read_scope(row['kb'], published_unit, discovery.get('pending_sha256'))
                   if published_unit is not None else flow.conclusion_read_scope(
                       getattr(m,'_active_conclusion_job',None), discovery.get('pending_sha256')))
        if not allowed:
            raise ReviewDeferred('duplicate_pending_snapshot_changed')
    if (not row or discovery.get('generation') != row['generation']
            or m.state.generation() != row['generation']
            or discovery.get('catalog') != json.loads(row['catalog'])
            or input_hash(discovery['catalog']) != row['catalog_hash']):
        raise ReviewDeferred('duplicate_catalog_discovery_changed')
    guard('native_read')
    if flow.catalog(row['kb']) != discovery['catalog']:
        raise ReviewDeferred('duplicate_catalog_version_changed')
    return row['kb']


def select_originals(m, flow, discovery, query, guard, required_ids=None):
    """Read <=40 originals; >40 documents require an immutable Flash selection.

    Every keyword hit and explicit stable binding must be present in the model
    selection. An incomplete catalogue or ambiguous/oversized selection defers.
    Returned IDs alone denote original reading; all other IDs are metadata only.
    """
    catalog = discovery.get('catalog')
    if (not isinstance(catalog, list) or len(catalog) > MAX_CATALOG
            or not isinstance(query, str) or not query.strip() or redact(query) != query
            or discovery.get('unresolved_submissions') and not flow.conclusion_read_scope(
                getattr(m,'_active_conclusion_job',None), discovery.get('pending_sha256'))):
        raise ReviewDeferred('duplicate_catalog_input_incomplete')
    by_id = {}
    for row in catalog:
        if (not isinstance(row, dict) or set(row) != {'id', 'updated_at', 'title'}
                or not isinstance(row['id'], str) or not row['id']
                or not isinstance(row['updated_at'], str) or not row['updated_at']
                or row['id'] in by_id or row['title'] is not None and not isinstance(row['title'], str)
                or redact(canonical(row)) != canonical(row)):
            raise ReviewDeferred('duplicate_catalog_metadata_invalid')
        by_id[row['id']] = row
    required_ids = [] if required_ids is None else required_ids
    if (not isinstance(required_ids, (list, tuple))
            or any(not isinstance(x, str) or not x for x in required_ids)
            or len(set(required_ids)) != len(required_ids)):
        raise ReviewDeferred('duplicate_required_identity_invalid')
    keyword_ids = _keyword_ids(discovery.get('keyword_candidates'))
    required = set(required_ids) | set(keyword_ids)
    if not required <= by_id.keys() or len(required) > MAX_ORIGINALS:
        raise ReviewDeferred('duplicate_required_identity_outside_bound')
    kb = _snapshot(m, flow, discovery, guard)
    if len(catalog) <= MAX_ORIGINALS:
        chosen = list(by_id)
    else:
        identities = discovery.get('registered_identities')
        if not isinstance(identities, list) or redact(canonical(identities)) != canonical(identities):
            raise ReviewDeferred('duplicate_registered_identities_invalid')
        # A new scan UUID is local coordination, not a new semantic request.
        # Omitting it preserves completed/unknown receipts across rediscovery.
        subject = {'kind': 'duplicate_catalog', 'query': query, 'catalog': catalog,
                   'catalog_sha256': input_hash(catalog),
                   'generation': discovery['generation'], 'knowledge_base_id': kb,
                   'registered_identities': identities, 'keyword_candidate_ids': keyword_ids,
                   'required_ids': sorted(required),
                   'instruction': 'Screen the COMPLETE catalogue metadata for every possible same-knowledge '
                                  'duplicate, not only exact titles. Keep all keyword_candidate_ids and required_ids. '
                                  'Return accept only when selection is high-confidence and complete. Otherwise defer. '
                                  'Metadata is not original reading. Select at most 40 catalogue IDs. Return '
                                  'record:{candidate_ids:[...],catalog_complete:true}, with action:create and 1-3 tags '
                                  'solely to satisfy the review schema; this decision authorizes no knowledge write.'}
        reviewed = m.model.review(subject, guard=guard)
        validate_review(reviewed, input_hash(subject))
        _snapshot(m, flow, discovery, guard)
        record = reviewed.get('record')
        if (reviewed['decision'] != 'accept' or reviewed.get('action') != 'create' or reviewed.get('match_id')
                or not isinstance(record, dict) or set(record) != {'candidate_ids', 'catalog_complete'}
                or record['catalog_complete'] is not True or not isinstance(record['candidate_ids'], list)):
            raise ReviewDeferred('duplicate_catalog_selection_incomplete')
        chosen = record['candidate_ids']
        if (len(chosen) > MAX_ORIGINALS or any(not isinstance(x, str) for x in chosen)
                or len(set(chosen)) != len(chosen) or not set(chosen) <= by_id.keys()):
            raise ReviewDeferred('duplicate_catalog_selected_identity_invalid')
        if not required <= set(chosen):
            raise ReviewDeferred('duplicate_required_candidates_missing')
    originals, size = [], 0
    for identity in chosen:
        guard('native_read')
        original = flow.client.read_original(identity)
        content = original.get('content')
        if (not isinstance(content, str) or original.get('updated_at') != by_id[identity]['updated_at']
                or original.get('knowledge_base_id') != kb or redact(content) != content):
            raise ReviewDeferred('duplicate_original_version_changed_or_sensitive')
        size += len(content.encode('utf8'))
        if size > MAX_ORIGINAL_BYTES:
            raise ReviewDeferred('duplicate_originals_exceed_bound')
        originals.append({'id': identity, 'version': by_id[identity]['updated_at'], 'content': content})
    _snapshot(m, flow, discovery, guard)
    return originals

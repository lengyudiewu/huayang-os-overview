"""Bounded keyword probes and safe error evidence, never an index repairer."""
import re
from .knowledge import KnowledgeError, identifier
from .credentials import CredentialError


def validate_search_results(data, scope, *, limit=30):
    def invalid():
        raise KnowledgeError('检索结果结构或范围无效，不能判断有无相关知识',category='protocol_invalid')
    if not isinstance(data,dict) or not isinstance(data.get('results'),list): invalid()
    rows=data['results']
    if len(rows)>limit: invalid()
    for row in rows:
        if not isinstance(row,dict) or row.get('knowledge_base_id') not in scope or not isinstance(row.get('content'),str): invalid()
        try: identifier(row.get('knowledge_id'))
        except KnowledgeError: invalid()
    if 'count' in data and (type(data['count']) is not int or data['count']!=len(rows)): invalid()
    if 'knowledge_base_ids' in data and (not isinstance(data['knowledge_base_ids'],list)
            or any(not isinstance(k,str) for k in data['knowledge_base_ids'])
            or set(data['knowledge_base_ids'])!=set(scope)): invalid()
    return {**data,'retrieval_status':'candidates' if rows else 'no_candidates','index_health_verified':False}


def classify_parse_failure(message):
    """Extract only allowlisted error codes; never retain the raw parser text."""
    if not isinstance(message,str): message=''
    if re.search(r'(?<![A-Za-z0-9_.])AllocationQuota\.FreeTierOnly(?![A-Za-z0-9_.])',message):
        return {'category':'permanent_provider_error','phase':'parse','code':'AllocationQuota.FreeTierOnly',
                'http_status':400,'retryable':False}
    match=re.search(r'(?:^\s*|\bHTTP\s*[:=]?\s*|\b(?:status(?:[_ ]code)?|error code)\s*[:=]\s*)(400|401|403|429|500|502|503|504)(?=\s|[),:;]|$)',message,re.I)
    status=int(match.group(1)) if match else None
    category=('auth_or_permission' if status in (401,403) else 'rate_limited' if status==429
              else 'dependency_unavailable' if status and status>=500 else 'request_rejected' if status==400 else 'unknown')
    return {'category':category,'phase':'parse','code':None,'http_status':status,
            'retryable':status==429 or bool(status and status>=500)}


def probe_retrieval(client, *, knowledge_base_id, positive_document_id, expected_version,
                    positive_query, negative_query):
    """Explicit two-query sample; never auto-invoke semantic models or write probes."""
    identifier(knowledge_base_id); identifier(positive_document_id)
    if knowledge_base_id not in client.kb_ids:
        raise KnowledgeError('探针只允许当前正式库',category='auth_or_permission',phase='probe')
    if (not isinstance(expected_version,str) or not expected_version or len(expected_version)>100
            or any(not isinstance(q,str) or not q.strip() or len(q)>2000 for q in (positive_query,negative_query))
            or positive_query.strip()==negative_query.strip()):
        raise KnowledgeError('固定探针版本或查询无效',category='query_evidence_insufficient',phase='probe')
    base={'index_complete':False,'mode':'keyword','knowledge_base_id':knowledge_base_id,
          'positive_document_id':positive_document_id,'expected_version':expected_version}
    def applicable(info):
        return info.get('knowledge_base_id')==knowledge_base_id and info.get('updated_at')==expected_version and info.get('parse_status')=='completed'
    try:
        if not applicable(client.document_info(positive_document_id)):
            return {**base,'status':'evidence_insufficient'}
        positive=validate_search_results(client.search(positive_query,mode='keyword',limit=30,
                    knowledge_base_ids=[knowledge_base_id],allow_model_cost=False),[knowledge_base_id])
        negative=validate_search_results(client.search(negative_query,mode='keyword',limit=30,
                    knowledge_base_ids=[knowledge_base_id],allow_model_cost=False),[knowledge_base_id])
        if not applicable(client.document_info(positive_document_id)):
            return {**base,'status':'evidence_insufficient'}
        matched=any(row['knowledge_id']==positive_document_id for row in positive['results'])
        status='index_suspected' if not matched else 'evidence_insufficient' if negative['results'] else 'healthy_sample'
        return {**base,'status':status,'positive_match':matched,'negative_count':len(negative['results'])}
    except KnowledgeError as exc:
        return {**base,'status':exc.category if exc.category!='unknown' else 'dependency_unknown','failure':exc.failure()}
    except CredentialError:
        return {**base,'status':'auth_or_permission',
                'failure':KnowledgeError('凭证不可用',category='auth_or_permission',phase='probe').failure()}

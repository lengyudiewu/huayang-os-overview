"""Bounded observations of native CLI output, never an authorization to resend.

Only known event shapes, fixed categories, validated identifiers and numeric
usage survive. Free-form messages, tool/assistant bodies and stderr never do.
"""
from collections import Counter,deque
import json,re,threading,time
from .flow_state import redact
from .cli_executor import save_json

MAX_LINE=16384
CODES={
 'context_length_exceeded':'input_limit','request_too_large':'input_limit',
 'invalid_json_schema':'invalid_schema','invalid_schema':'invalid_schema',
 'model_not_found':'model_unavailable','model_not_supported':'model_unavailable',
 'unsupported_model':'model_unavailable','rate_limit_exceeded':'rate_limit',
 'insufficient_quota':'quota','authentication_error':'authentication',
 'invalid_api_key':'authentication','invalid_request_error':'invalid_request',
 'unsupported_value':'invalid_request','server_error':'upstream_failure'}
NUMERIC_CODES={-32600,-32601,-32602,-32000,400,401,403,404,408,409,413,422,429,500,502,503,504}
RULES=(('E001','context_length_exceeded','input_limit'),('E002','maximum context length','input_limit'),
 ('E003','invalid json schema','invalid_schema'),('E004','invalid schema for response_format','invalid_schema'),
 ('E005','model is not supported','model_unavailable'),('E006','rate limit exceeded','rate_limit'))
EVENTS={'thread.started','turn.started','turn.failed','turn.completed','error'}


def diagnostic_item_issue(event):
    """Return a fixed shape error for a Codex exec warning item, or None."""
    if not isinstance(event, dict) or set(event) != {'type', 'item'}:
        return 'item_diagnostic_fields'
    if event['type'] != 'item.completed':
        return 'item_diagnostic_position'
    item = event['item']
    if not isinstance(item, dict) or set(item) != {'id', 'type', 'message'}:
        return 'item_diagnostic_fields'
    if not isinstance(item['id'], str) or not item['id'].strip():
        return 'item_diagnostic_id'
    if item['type'] != 'error' or not isinstance(item['message'], str):
        return 'item_diagnostic_type'
    return None


def is_nonfatal_diagnostic_item(event):
    return diagnostic_item_issue(event) is None


def identifier(value):
 if not isinstance(value,str) or redact(value)!=value:return None
 if re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',value):return value
 if re.fullmatch(r'(?:thr|turn)_[A-Za-z0-9_-]{1,80}',value):return value
 return None
def error_projection(event):
 error=event.get('error',event)
 if isinstance(error,str):code=None;message=error
 elif isinstance(error,dict):code=error.get('code');message=error.get('message')
 else:code=None;message=None
 value={'category':'unclassified_error'}
 if isinstance(code,str) and code in CODES:value.update(code=code,category=CODES[code])
 elif type(code) is int and code in NUMERIC_CODES:value['code']=code
 if value['category']=='unclassified_error' and isinstance(message,str):
  for rule,needle,category in RULES:
   if needle in message.casefold():value.update(rule=rule,category=category);break
 return value
class CliEventSummary:
 def __init__(self):
  self.lock=threading.Lock();self.pending=bytearray();self.discarding=False;self.bytes_seen=0
  self.counters=Counter();self.events=deque(maxlen=8);self.first_error=None;self.thread_id=None;self.eof=False
 def feed(self,chunk):
  with self.lock:
   self.bytes_seen+=len(chunk)
   for part in chunk.splitlines(keepends=True):
    ended=part.endswith(b'\n')
    if self.discarding:
     if ended:self.discarding=False
     continue
    if len(self.pending)+len(part)>MAX_LINE:
     self.pending.clear();self.counters['oversized_lines']+=1;self.discarding=not ended;continue
    self.pending.extend(part)
    if ended:
     line=bytes(self.pending);self.pending.clear()
     try:self._line(line)
     except Exception:self.counters['extractor_errors']+=1
 def _line(self,line):
  try:event=json.loads(line)
  except (ValueError,UnicodeError):self.counters['malformed_lines']+=1;return
  if not isinstance(event,dict):self.counters['unknown_events']+=1;return
  kind=event.get('type')
  if not isinstance(kind,str):self.counters['unknown_events']+=1;return
  if kind not in EVENTS:self.counters['ignored_events']+=1;return
  self.counters[kind]+=1;row={'type':kind,'sequence':sum(self.counters[k] for k in EVENTS)}
  for field in ('thread_id','turn_id'):
   value=identifier(event.get(field))
   if value:
    row[field]=value
    if field=='thread_id' and self.thread_id is None:self.thread_id=value
  if kind in ('error','turn.failed'):
   row.update(error_projection(event))
   if row['category']=='unclassified_error':self.counters['unclassified_errors']+=1
   if self.first_error is None:self.first_error=dict(row)
  if kind=='turn.completed' and isinstance(event.get('usage'),dict):
   row['usage']={k:v for k,v in event['usage'].items() if k in ('input_tokens','output_tokens','cached_input_tokens','prompt_tokens','completion_tokens','total_tokens') and type(v) is int and 0<=v<=10**12}
  self.events.append(row)
 def finish(self):
  with self.lock:
   self.eof=True
   if self.pending or self.discarding:self.counters['unterminated_lines']+=1
   self.pending.clear();self.discarding=False
 def reader_error(self):
  with self.lock:self.counters['reader_errors']+=1
 def snapshot(self):
  with self.lock:
   losses=any(self.counters[k] for k in ('malformed_lines','oversized_lines','unterminated_lines','reader_errors','extractor_errors'))
   return {'thread_id':self.thread_id,'first_error':dict(self.first_error) if self.first_error else None,
    'events':[dict(x) for x in self.events],'counts':{k:self.counters[k] for k in EVENTS},
    'stream':{'bytes_seen':self.bytes_seen,'eof_observed':self.eof,'capture_complete':self.eof and not losses,
      **{k:self.counters[k] for k in ('malformed_lines','oversized_lines','unterminated_lines','reader_errors','extractor_errors','ignored_events','unknown_events','unclassified_errors')}}}
def drain_output(stream,summary):
 try:
  while chunk:=stream.read(8192):
   try:summary.feed(chunk)
   except Exception:
    with summary.lock:summary.counters['extractor_errors']+=1
  summary.finish()
 except Exception:summary.reader_error()
def persist_diagnostic(path,identity,summary,process,reader,*,stage,timed_out=False,cancelled=False,local_error=None):
 """Best effort only; a diagnostic failure never changes dispatch/recovery."""
 try:
  safe={}
  for k in ('task_id','request_id','input_hash','input_sha256','task_fingerprint','label','model','actual_model','reasoning_effort','executable_sha256'):
   value=identity.get(k)
   if isinstance(value,str) and len(value)<=200 and re.fullmatch(r'[A-Za-z0-9._:/-]+',value) and redact(value)==value:safe[k]=value
  ref=identity.get('execution_binding')
  if isinstance(ref,dict) and re.fullmatch(r'execbind-[0-9a-f]{32}',str(ref.get('id'))) and re.fullmatch(r'[0-9a-f]{64}',str(ref.get('sha256'))):safe['execution_binding']={k:ref[k] for k in ('id','sha256')}
  result=summary.snapshot();code=process.poll() if process is not None else None
  result.update(schema_version=1,at=time.time(),identity=safe,process={'pid':process.pid if process is not None else None,
    'exit_code':code,'termination_confirmed':code is not None,'timed_out':bool(timed_out),'cancelled':bool(cancelled)},
    local_stage=stage if stage in ('spawn','stdin','wait','timeout','cancel','join','complete') else 'unknown',
    reader_joined=reader is not None and not reader.is_alive(),resend_authorized=False)
  if local_error is not None:
   result['local_error_type']=type(local_error).__name__ if type(local_error).__name__ in ('OSError','FileNotFoundError','PermissionError','BrokenPipeError','TimeoutExpired','RuntimeError','ValueError') else 'Exception'
   result['local_error_codes']={k:getattr(local_error,k) for k in ('errno','winerror') if type(getattr(local_error,k,None)) is int and 0<=getattr(local_error,k)<=65535}
  if reader is None or reader.is_alive():result['stream']['capture_complete']=False
  if len(json.dumps(result,ensure_ascii=False).encode())>16384:result['events']=[];result['diagnostic_size_capped']=True
  save_json(path,result);return True
 except Exception:return False

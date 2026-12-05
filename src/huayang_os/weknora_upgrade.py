"""A system task assesses versions and hands off; it never stops its own service."""
import json,time,os
from pathlib import Path
from .flow_state import canonical
from .weknora_releases import PublicFetcher,ReleaseCatalog,version_key,atomic_json,ReleaseError
from .background_model import ReviewDeferred
from .weknora_upgrade_policy import (UpgradeDeferred,load_policy,publish,directory,sha,ACTIVE,
    remember_assessment,revoke_preflight,_document,REQUEST,READ_ONLY_RELEASE_PROBE,require)

FEATURES=['document upload and parsing','keyword BM25 search','vector embedding and hybrid search',
    'MCP API','native skills catalog','personal memory','knowledge metadata and tags',
    'authentication and permissions']

class WeKnoraUpgrade:
    def __init__(self,runtime,state,*,catalog=None,assessment=None):
        self.runtime,self.state=runtime,state
        from .weknora_upgrade_review import ReleaseAssessment,public_release_fetcher
        self.assessment=assessment or ReleaseAssessment(runtime,state)
        self.catalog=catalog or ReleaseCatalog(public_release_fetcher(runtime,directory(runtime)/'public-cache'))

    def _guard(self,payload,operation):
        from .system_scheduler import validate_system_run
        from .weknora_upgrade_policy import require
        policy=load_policy(self.runtime,self.state)
        require(payload.get('event_id')==policy['authorization_event']['id']
            and validate_system_run(self.state,payload),'upgrade_original_system_run_invalid')
        return policy

    def _result(self,**value):
        result={'status':'completed','stage':'version_review',**value}
        atomic_json(directory(self.runtime)/'status.json',result|{'updated_at':self.state.clock()})
        return result

    def _read_only_release_policy(self, payload, policy):
        with self.state.db() as db:
            stored = db.execute('SELECT value FROM meta WHERE key=?',
                                (READ_ONLY_RELEASE_PROBE + payload['event_id'],)).fetchone()
        if not stored:
            return False
        proof = json.loads(stored[0])
        signature = proof.pop('proof_sha256', None)
        require(signature == sha(proof) and proof.get('event_id') == payload['event_id']
                and proof.get('policy_id') == policy['id'], 'upgrade_read_only_release_proof_changed')
        return True

    def _declared_version(self):
        lock=json.loads((self.runtime.root/'upstream/weknora.lock.json').read_text(encoding='utf8'))
        selected=Path(os.environ.get('HUAYANG_EFFECTIVE_DEPLOYMENT_PATH',
            str(self.runtime.work_root/'config/maintenance-deployment.json')))
        if selected.is_file():
            selection=json.loads(selected.read_text(encoding='utf8'))
            return selection.get('effective_release'), selection.get('effective_commit')
        return lock['release'], lock['commit']

    def _public_release_probe(self, payload):
        self._guard(payload, 'version_discovery')
        current, commit = self._declared_version()
        if not current or not commit:
            return self._result(status='blocked', reason='upgrade_effective_version_unconfirmed')
        try:
            discovery = self.catalog.discover()
        except ReleaseError:
            discovery = {}
        self._guard(payload, 'version_discovery_returned')
        if discovery.get('status') != 'current':
            return self._result(reason='upgrade_public_release_unavailable_read_only', current_version=current)
        candidates = [row['version'] for row in discovery['candidates'] if row['status'] == 'release'
                      and not row['prerelease'] and version_key(row['version']) > version_key(current)]
        if candidates:
            return self._result(reason='upgrade_public_release_found_read_only', current_version=current,
                                target_version=max(candidates, key=version_key))
        return self._result(reason='upgrade_public_release_current_read_only', current_version=current)

    def _active(self,policy,payload=None):
        with self.state.db() as db:
            row=db.execute('SELECT value FROM meta WHERE key=?',(ACTIVE+policy['id'],)).fetchone()
        if not row:return None
        identity=json.loads(row[0])['id'];receipt=directory(self.runtime)/'receipts'/(identity+'.json')
        value=json.loads(receipt.read_text(encoding='utf8')) if receipt.is_file() else {'status':'queued'}
        if payload and value.get('status') in ('queued','waiting') and not value.get('operations'):
            with self.state.db() as db:
                row=db.execute('SELECT value FROM meta WHERE key=?',(REQUEST+identity,)).fetchone()
            request=json.loads(row[0])['request']
            ar=request['assessment_ref'];assessment=_document(self.runtime,
                'maintenance/auto-upgrade/assessments/'+ar['id']+'.json',ar['sha256'])
            with self.state.db() as db:
                row=db.execute('SELECT value FROM meta WHERE key=?',
                    ('weknora-auto-upgrade:latest:'+assessment['version'],)).fetchone()
            latest=json.loads(row[0]) if row else {}
            if self.state.clock()-(latest.get('evidence_checked_at') or 0)>policy['assessment_max_age_seconds']:
                self._guard(payload,'refresh_waiting_upgrade_feedback')
                bundle=self.assessment.collect(assessment['version'],
                    baseline_commit=assessment['baseline_commit'],features=FEATURES)
                revised=self.assessment.assess(bundle,owner={'event_id':payload['event_id']},
                    guard=lambda op:self._guard(payload,op))
                remember_assessment(self.runtime,self.state,revised)
                if revised.get('fingerprint')!=assessment['fingerprint'] or revised.get('decision')!='recommend':
                    revoke_preflight(self.runtime,self.state,identity)
                    if revised.get('decision')=='recommend':return None
                    return self._result(reason='upgrade_waiting_for_qualified_release',
                        decision=revised.get('decision','defer'),target_version=assessment['version'],assessment=revised)
        if value.get('status')=='completed':
            with self.state.db() as db:
                db.execute('DELETE FROM meta WHERE key=? AND value=?',(ACTIVE+policy['id'],canonical({'id':identity})))
            return self._result(stage='upgraded',request_id=identity,reason='upgrade_completed',host=value)
        if value.get('status') in ('unknown','blocked','recovered_old'):
            return self._result(status='blocked',stage=value['status'],request_id=identity,
                reason=value.get('code','upgrade_original_execution_requires_recovery'),host=value)
        fingerprint=sha([identity,value.get('status'),value.get('at'),value.get('current_action'),value.get('phase')])
        progress={'completed':sum(v.get('status')=='done' for v in value.get('operations',{}).values()),'total':9}
        return self._result(status='deferred',stage=value.get('current_action') or value.get('phase','host_pending'),
            request_id=identity,reason='upgrade_host_pending',
            progress=progress,
            continuation={'scope':'weknora-upgrade','mode':'native_wait','fingerprint':fingerprint})

    def run(self,payload):
        try:
            policy=self._guard(payload,'upgrade_start')
            if self._read_only_release_policy(payload, policy):
                return self._public_release_probe(payload)
            active=self._active(policy,payload)
            if active:return active
            # Source lock is the fallback only until the maintenance engine has
            # published an acknowledged effective deployment selection.
            current,commit=self._declared_version()
            if not current or not commit:
                return self._result(status='blocked',reason='upgrade_effective_version_unconfirmed')
            self._guard(payload,'version_discovery')
            discovery=self.catalog.discover()
            if discovery.get('status')!='current':return self._result(reason='upgrade_release_discovery_unavailable',decision='defer')
            candidates=[v for v in discovery['candidates'] if v['status']=='release'
                and not v['prerelease'] and version_key(v['version'])>version_key(current)]
            if not candidates:return self._result(stage='up_to_date',reason='no_new_stable_release',current_version=current)
            version=candidates[0]['version']
            bundle=self.assessment.collect(version,baseline_commit=commit,features=FEATURES)
            result=self.assessment.assess(bundle,owner={'event_id':payload['event_id']},
                guard=lambda operation:self._guard(payload,operation))
            remember_assessment(self.runtime,self.state,result)
            if result.get('decision')!='recommend':
                return self._result(reason='upgrade_waiting_for_qualified_release',decision=result.get('decision','defer'),
                    current_version=current,target_version=version,assessment=result)
            self._guard(payload,'target_freeze')
            frozen=self.catalog.freeze(version,baseline_commit=commit)
            if frozen.get('status')!='frozen':return self._result(reason='upgrade_target_freeze_incomplete',decision='defer',target_version=version)
            from .weknora_maintenance import TARGET
            if current!='v0.8.2' or frozen['target']['commit']!=TARGET['commit']:
                return self._result(reason='upgrade_target_needs_migration_adapter',decision='defer',target_version=version,assessment=result)
            self._guard(payload,'host_publication')
            request=publish(self.runtime,self.state,result,frozen)
            return self._active(policy)
        except (UpgradeDeferred,ReleaseError,ReviewDeferred) as error:
            return self._result(status='deferred',reason=str(error))

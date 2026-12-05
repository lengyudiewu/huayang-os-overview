"""Explicit WeKnora recovery engine and synthetic maintenance rehearsal.

No daemon, model calls, implicit download or image downgrade. The base class is
production read-only; the separate adapter requires an exact execution contract.
Docker stdout/stderr and private backup contents never reach public receipts.
"""
from __future__ import annotations

from contextlib import closing, contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import tarfile
import time
import uuid
from urllib.request import Request, build_opener, ProxyHandler

from .config import RuntimeConfig
from .locking import file_lock


class MaintenanceError(RuntimeError):
    """Safe public error code; never include subprocess output or config values."""


def require(value, code):
    if not value:
        raise MaintenanceError(code)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def file_hash(path):
    result = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        raise MaintenanceError("invalid_json_document") from None


def atomic_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temporary.open("xb") as stream:
            stream.write(canonical(data) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        if temporary.exists():
            temporary.unlink()


def private_directory(path, *, exist_ok=False):
    path = no_links(path)
    path.mkdir(parents=True,exist_ok=exist_ok)
    if os.name == "nt":
        # Explicit owner-only inherited ACL for synthetic encrypted Vault/config backups.
        identity = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, check=False)
        match = re.search(rb"S-1-[0-9-]+", identity.stdout)
        require(identity.returncode == 0 and match, "backup_owner_identity_unavailable")
        sid = match.group().decode("ascii")
        result = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", "*" + sid + ":(OI)(CI)F"],
                                capture_output=True, check=False)
        require(result.returncode == 0, "backup_private_acl_failed")
    else:
        path.chmod(0o700)


def no_links(path):
    """Check every existing component before resolve, including NTFS junctions."""
    path = Path(os.path.abspath(path))
    for component in (path, *path.parents):
        if component.exists():
            info = component.lstat()
            require(not stat.S_ISLNK(info.st_mode) and
                    not (getattr(info, "st_file_attributes", 0) & 0x400), "linked_path_forbidden")
    return path


def inside(path, parent, *, equal=False):
    path, parent = no_links(path).resolve(), no_links(parent).resolve()
    require(path.is_relative_to(parent) and (equal or path != parent), "path_outside_isolation")
    return path


def relative(value):
    require(isinstance(value, str) and value and "\\" not in value and ":" not in value,
            "invalid_relative_path")
    require(not value.startswith("/") and all(p not in ("", ".", "..") for p in value.split("/")),
            "invalid_relative_path")
    return value


def validate_probe_sql(sql):
    require(isinstance(sql,str) and "\\" not in sql and "\x00" not in sql and "--" not in sql and "/*" not in sql and
            sql.lstrip().upper().startswith("SELECT ") and ";" not in sql.rstrip().removesuffix(";") and
            not re.search(r"\b(?:INSERT|UPDATE|DELETE|COPY|CREATE|ALTER|DROP|CALL|DO|GRANT|REVOKE|pg_read_\w+|pg_ls_\w+|lo_import|lo_export|dblink\w*|pg_notify|set_config|pg_terminate_backend|pg_cancel_backend|pg_advisory\w*)\b",sql,re.I),
            "probe_not_single_read_select")
    return sql


def pid_alive(pid):
    require(type(pid) is int and pid > 0, "invalid_host_writer_pid")
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            require(ctypes.get_last_error() == 87, "host_writer_liveness_unavailable")
            return False
        try:
            kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            code = wintypes.DWORD()
            require(kernel.GetExitCodeProcess(handle, ctypes.byref(code)), "host_writer_liveness_unavailable")
            return code.value == 259
        finally:
            kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)  # POSIX liveness probe only; never used on Windows.
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        raise MaintenanceError("host_writer_liveness_unavailable") from None


NAME = re.compile(r"huayang-(?:rehearsal|s3)-[a-z0-9][a-z0-9-]{2,65}\Z")
SQL_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}\Z")
IMAGE = re.compile(r"[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}\Z")
TARGET_IMAGES = {
    "app": "wechatopenai/weknora-app:v0.8.3@sha256:28739bcf58a8f8e0fd3f5c120329d2ec538128ce52295ffb46ca47e0deee62c1",
    "postgres": "paradedb/paradedb:v0.25.11-pg17@sha256:07356fcbfdf68c446a964dd378b6d89af901b7737de6f514da5c2b81a0c23118",
}
TARGET = {"release": "v0.8.3", "commit": "3e22822c1d2397be730c458c7539d0eb8c113a24",
          "schema_version": 118, "extensions": {"pg_search": "0.25.11", "vector": "0.8.4"},
          "images": TARGET_IMAGES}
LABEL = "org.huayang.maintenance.namespace"
SYNTHETIC = "org.huayang.synthetic"
OPERATION_LABEL = "org.huayang.maintenance.operation"
MIGRATOR_CODE = r'''
import hashlib,json,os,pathlib,sys
expected=json.load(sys.stdin)
root=pathlib.Path('/app/migrations/versioned')
actual={p.name:hashlib.sha1(b'blob '+str(p.stat().st_size).encode()+b'\0'+p.read_bytes()).hexdigest() for p in root.glob('*.sql')}
if actual!=expected or not os.path.isfile('/usr/local/bin/migrate'): sys.exit(42)
# pq consumes PGPASSWORD from environment. The URL and process argv contain no secret.
url='postgres://'+os.environ['PGUSER']+'@postgres:5432/'+os.environ['PGDATABASE']+'?sslmode=disable'
os.execv('/usr/local/bin/migrate',['migrate','-path',str(root),'-database',url,'up'])
'''
ROLE_SQL = "SELECT row_to_json(r)::text FROM (SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolconnlimit,ARRAY(SELECT x FROM unnest(rolconfig)x ORDER BY x) AS rolconfig,rolvaliduntil,rolbypassrls FROM pg_roles ORDER BY rolname) r;"
DATABASE_ACL_SQL = "SELECT row_to_json(r)::text FROM (SELECT datname,pg_get_userbyid(datdba) AS owner,CASE WHEN datacl IS NULL THEN NULL ELSE ARRAY(SELECT x::text FROM unnest(datacl)x ORDER BY x::text) END AS acl FROM pg_database WHERE NOT datistemplate ORDER BY datname) r;"
MEMBERSHIP_SQL = "SELECT row_to_json(r)::text FROM (SELECT pg_get_userbyid(roleid) AS role,pg_get_userbyid(member) AS member,pg_get_userbyid(grantor) AS grantor,admin_option,inherit_option,set_option FROM pg_auth_members ORDER BY role,member,grantor) r;"
DB_SETTINGS_SQL = "SELECT row_to_json(r)::text FROM (SELECT coalesce(d.datname,'ALL') AS database,coalesce(p.rolname,'ALL') AS role,ARRAY(SELECT x FROM unnest(s.setconfig)x ORDER BY x) AS settings FROM pg_db_role_setting s LEFT JOIN pg_database d ON d.oid=s.setdatabase LEFT JOIN pg_roles p ON p.oid=s.setrole ORDER BY database,role) r;"
SETTINGS_DUMP_SQL = """SELECT CASE WHEN s.setdatabase<>0 AND s.setrole<>0 THEN format('ALTER ROLE %I IN DATABASE %I SET %I TO %L;',p.rolname,d.datname,split_part(x,'=',1),substring(x FROM strpos(x,'=')+1)) WHEN s.setdatabase<>0 THEN format('ALTER DATABASE %I SET %I TO %L;',d.datname,split_part(x,'=',1),substring(x FROM strpos(x,'=')+1)) ELSE format('ALTER ROLE %I SET %I TO %L;',p.rolname,split_part(x,'=',1),substring(x FROM strpos(x,'=')+1)) END FROM pg_db_role_setting s LEFT JOIN pg_database d ON d.oid=s.setdatabase LEFT JOIN pg_roles p ON p.oid=s.setrole CROSS JOIN LATERAL unnest(s.setconfig)x ORDER BY coalesce(d.datname,'ALL'),coalesce(p.rolname,'ALL'),x;"""
PHYSICAL_BACKUP_STRATEGY = 'stopped_pg17_physical_v1'
# Preserve every stored database/template property, including locale/provider
# attributes, while excluding only the two advancing vacuum freeze counters.
CLUSTER_DATABASE_SQL = "SELECT coalesce(jsonb_agg(to_jsonb(d)-'datfrozenxid'-'datminmxid' ORDER BY d.oid)::text,'[]') FROM pg_database d;"
SERVER_VERSION_SQL = "SELECT current_setting('server_version_num');"
SYSTEM_IDENTIFIER_SQL = "SELECT system_identifier::text FROM pg_control_system();"


def frozen_docreader_target(value, framework_root):
    """Exact optional new-slot docreader proof, shared by isolated/production guards."""
    proof = value.get('native_docreader_target')
    if proof is None:
        return None
    require(isinstance(proof, dict) and set(proof) == {'manifest_sha256', 'reference'},
            'native_docreader_target_proof_invalid')
    freeze_ref = value.get('target_freeze', {})
    require(proof['manifest_sha256'] == freeze_ref.get('manifest_sha256'),
            'native_docreader_target_freeze_changed')
    freeze_path = inside(freeze_ref.get('path', ''), Path(framework_root))
    from .weknora_releases import validate_frozen
    frozen = validate_frozen(read_json(freeze_path), expected_sha256=freeze_ref.get('manifest_sha256'))
    reference = frozen['images']['docreader']['immutable_reference']
    require(frozen['target']['commit'] == TARGET['commit'] and proof['reference'] == reference,
            'native_docreader_not_fixed_target')
    return reference


def validate_manifest(value, framework_root):
    require(isinstance(value, dict) and value.get("schema_version") == 1, "invalid_manifest_version")
    require(value.get("scope") in ("production", "isolated"), "invalid_scope")
    if value["scope"] == "production":
        # Read-only discovery remains minimal; the separate production adapter
        # validates its complete execution contract before any mutation.
        return value
    require(value.get("synthetic") is True, "real_data_forbidden")
    require(value.get("target") == TARGET, "target_not_frozen")
    allowed = Path(framework_root).resolve() / ".build/experiments"
    root = inside(value["root"], allowed)
    require(root.exists(), "isolation_root_missing")
    instances = value.get("instances", {})
    require(set(instances) == {"source", "old", "new"}, "three_instances_required")
    pinned_old = {item["service"]: item["reference"] for item in
                  read_json(Path(framework_root) / "upstream/weknora.lock.json")["runtime_images"]}
    target_docreader = frozen_docreader_target(value, framework_root)
    all_names, all_paths, all_ports = set(), [], set()
    for slot, instance in instances.items():
        namespace = instance.get("namespace", "")
        require(NAME.fullmatch(namespace), "namespace_not_rehearsal")
        require(instance.get("synthetic") is True, "instance_not_synthetic")
        path = inside(instance["root"], allowed if slot == "source" else root)
        require(not any(path == p or path.is_relative_to(p) or p.is_relative_to(path) for p in all_paths),
                "instance_roots_overlap")
        all_paths.append(path)
        roles = set(instance["containers"])
        require({"app", "postgres", "redis"}.issubset(roles) and
                roles.issubset({"app", "postgres", "redis", "docreader", "frontend"}) and
                (slot == "source" or roles in ({"app", "postgres", "redis"}, {"app", "postgres", "redis", "docreader"})), "unsupported_service_set")
        require(set(instance["volumes"]) == ({"postgres", "redis", "docreader"} if "docreader" in roles else
                                            {"postgres", "redis"}), "unsupported_volume_set")
        names = [namespace, instance["network"], *instance.get("seal_disconnect_networks", []),
                 *instance["containers"].values(), *instance["volumes"].values()]
        require(all(isinstance(n, str) and n.startswith(namespace + "-") for n in names[1:]),
                "resource_outside_namespace")
        require(len(set(names)) == len(names) and not all_names.intersection(names), "resources_overlap")
        all_names.update(names)
        require(set(instance["images"]) == roles, "images_missing")
        require(all(IMAGE.fullmatch(i) for i in instance["images"].values()), "image_digest_required")
        require(all(reference == (target_docreader if slot == 'new' and role == 'docreader' and target_docreader
                                 else pinned_old.get(role)) for role, reference in instance["images"].items()),
                "old_image_not_project_lock")
        require(instance["images"]["app"].startswith("wechatopenai/weknora-app:v0.8.2@"), "source_not_v082")
        require(instance["images"]["postgres"].startswith("paradedb/paradedb:v0.22.6-pg17@"), "source_pg_not_v0226")
        port = instance.get("api_port")
        require(type(port) is int and 18000 <= port <= 65000 and port not in all_ports, "unsafe_or_duplicate_port")
        all_ports.add(port)
        if "frontend" in roles:
            frontend = instance.get("frontend_port")
            require(type(frontend) is int and 18000 <= frontend <= 65000 and frontend not in all_ports,
                    "unsafe_or_duplicate_frontend_port")
            all_ports.add(frontend)
        require(SQL_NAME.fullmatch(instance.get("db_user", "")), "invalid_db_user")
        require(SQL_NAME.fullmatch(instance.get("db_name", "")), "invalid_db_name")
        require(instance.get("env_file", "config/weknora.env") in ("containers.env", "config/weknora.env"),
                "deployment_env_path_not_allowed")
        for item in instance.get("local_paths", []):
            relative(item)
            allowed_local = {"config", "credentials", "knowledge-flow", "cli-worker", "skill-sync", "reliability", "pricing", "model-settings", "native-skills", "rules", "skills", "natural"}
            require(item in allowed_local or (item.startswith("work/") and item[5:] in allowed_local - {"credentials"}),
                    "local_path_not_allowed")
        require("config" in instance["local_paths"] and "credentials" in instance["local_paths"],
                "config_and_vault_required")
        require(instance.get("host_writers_stopped") is True, "host_writers_not_attested")
    source, old, new = (instances[k] for k in ("source", "old", "new"))
    expected_new = dict(old['images'])
    if target_docreader and 'docreader' in expected_new:
        expected_new['docreader'] = target_docreader
    require({k: source["images"][k] for k in old["images"]} == old["images"] and
            new['images'] == expected_new, "old_images_not_identical")
    require(source["local_paths"] == old["local_paths"] == new["local_paths"], "local_snapshot_scope_differs")
    require(("docreader" in source["containers"]) == ("docreader" in old["containers"]) ==
            ("docreader" in new["containers"]), "docreader_recovery_resource_missing")
    require(source["db_user"] == old["db_user"] == new["db_user"], "db_roles_differ")
    require(source["db_name"] == old["db_name"] == new["db_name"], "db_names_differ")
    require(set(source.get("container_ids", {})) == set(source["containers"]) and
            all(re.fullmatch(r"[0-9a-f]{64}", v) for v in source["container_ids"].values()) and
            len(set(source["container_ids"].values())) == len(source["container_ids"]), "source_container_ids_required")
    provenance = value.get("source_manifest", {})
    origin = inside(provenance.get("path", ""), allowed)
    require(origin.is_file() and file_hash(origin) == provenance.get("sha256"), "source_manifest_provenance_mismatch")
    require(set(source.get("writers", [])) == ({"app", "docreader"} if "docreader" in source["containers"] else {"app"}),
            "source_writer_inventory_incomplete")
    require(isinstance(source.get("host_writer_pids"), list) and
            all(type(pid) is int and pid > 0 for pid in source["host_writer_pids"]), "host_writer_pid_inventory_required")
    require(isinstance(value.get("secret_absence_probe"), dict), "secret_absence_probe_required")
    return value


class Docker:
    """Only explicit Docker endpoint; capture private outputs, return safe failures."""
    def __init__(self, runtime, executable=None):
        self.runtime = runtime
        self.executable = executable or shutil.which("docker")
        require(self.executable, "docker_not_installed")

    def run(self, argv, *, data=None, output=None, timeout=180):
        destination = None
        try:
            if output is not None:
                destination = Path(output).open("xb")
            environment = self.runtime.docker_environment()
            environment.update(self.runtime.compose_environment())
            result = subprocess.run([self.executable, "--host", self.runtime.docker_host, *argv],
                                    input=data, stdout=destination or subprocess.PIPE,
                                    stderr=subprocess.PIPE, env=environment, timeout=timeout,
                                    check=False)
            require(result.returncode == 0, "docker_command_failed")
            return result.stdout or b""
        except (OSError, subprocess.TimeoutExpired):
            raise MaintenanceError("docker_command_unknown") from None
        finally:
            if destination:
                destination.close()

    def inspect(self, kind, name):
        try:
            return json.loads(self.run([kind, "inspect", name]))[0]
        except (ValueError, IndexError):
            raise MaintenanceError("invalid_docker_inspection") from None


class Journal:
    """A started-but-unacknowledged step is unknown forever until original evidence exists."""
    def __init__(self, path, operation, fingerprint):
        require(re.fullmatch(r"[a-z0-9][a-z0-9-]{7,79}", operation), "invalid_operation_id")
        self.path = Path(path)
        if self.path.exists():
            self.value = read_json(self.path)
            require(self.value["operation_id"] == operation and self.value["fingerprint"] == fingerprint,
                    "operation_identity_conflict")
        else:
            self.value = {"operation_id": operation, "fingerprint": fingerprint, "steps": {}}
            atomic_json(self.path, self.value)

    def step(self, identity, callback):
        existing = self.value["steps"].get(identity)
        if existing:
            require(existing["status"] == "done", "original_step_unknown_do_not_replay")
            return existing.get("result")
        self.value["steps"][identity] = {"status": "started", "started_at": time.time()}
        atomic_json(self.path, self.value)
        try:
            result = callback()
            # Transport output is always private, including empty byte strings.
            if isinstance(result, bytes):
                result = None
        except Exception:
            self.value["steps"][identity]["status"] = "unknown"
            atomic_json(self.path, self.value)
            raise
        self.value["steps"][identity] = {"status": "done", "result": result, "finished_at": time.time()}
        atomic_json(self.path, self.value)
        return result

    def pending_backup_publication(self):
        steps = self.value["steps"]
        step = steps.get("publish-backup", {})
        proof = step.get("publication")
        if (step.get("status") in ("started", "unknown") and isinstance(proof, dict)
                and all(row.get("status") == "done" for identity, row in steps.items() if identity != "publish-backup")):
            fingerprint = proof.get("backup_manifest_sha256")
            if isinstance(fingerprint, str) and re.fullmatch(r"[0-9a-f]{64}", fingerprint):
                expected = {"status": "backed_up", "operation_id": self.value["operation_id"],
                            "manifest_sha256": self.value["fingerprint"], "backup_manifest_sha256": fingerprint}
                if proof == expected:
                    return proof
        return None

    def prepare_backup_publication(self, proof):
        step = self.value["steps"]["publish-backup"]
        require(step.get("status") == "started" and "publication" not in step,
                "backup_publication_already_prepared")
        step["publication"] = proof
        atomic_json(self.path, self.value)

    def confirm_backup_publication(self, proof):
        require(proof == self.pending_backup_publication(), "backup_publication_proof_changed")
        self.value["steps"]["publish-backup"].update(status="done", result=proof, finished_at=time.time())
        atomic_json(self.path, self.value)
        return proof


def inventory_tree(root):
    root = no_links(root)
    result = {}
    require(root.exists(), "snapshot_tree_missing")
    for path in sorted(root.rglob("*")):
        no_links(path)
        require(path.is_file() or path.is_dir(), "special_file_forbidden")
        if path.is_file():
            result[path.relative_to(root).as_posix()] = {"bytes": path.stat().st_size, "sha256": file_hash(path)}
    return result


def env_values(path):
    values = {}
    for line in no_links(path).read_text(encoding="utf-8-sig").splitlines():
        if line and not line.startswith("#"):
            require("=" in line, "invalid_synthetic_env")
            key, value = line.split("=", 1)
            require(re.fullmatch(r"[A-Z][A-Z0-9_]*", key) and key not in values, "invalid_synthetic_env")
            values[key] = value
    return values


REDIS_SNAPSHOT = r'''
local cursor='0'; local rows={};
repeat
 local scan=redis.call('SCAN',cursor,'COUNT',100); cursor=scan[1];
 for _,key in ipairs(scan[2]) do
  local payload=redis.call('DUMP',key)
  if payload then
   local kind=redis.call('TYPE',key).ok
   local queued=(kind=='stream') or ((kind=='list' or kind=='zset') and
     (string.sub(key,1,6)=='asynq:' or string.sub(key,1,7)=='stream:'))
   table.insert(rows,{key=redis.sha1hex(key),kind=kind,consumer_queue=queued,
      payload=redis.sha1hex(payload),expires=redis.call('PEXPIRETIME',key)})
  end
 end
until cursor=='0'
table.sort(rows,function(a,b) return a.key<b.key end)
local t=redis.call('TIME')
return cjson.encode({time_ms=tonumber(t[1])*1000+math.floor(tonumber(t[2])/1000),keys=rows})
'''
REDIS_LOGICAL_FORMAT = 'typed-logical-v1'
REDIS_LOGICAL_SNAPSHOT = r'''
local function logical_fingerprint(key,kind,payload)
 local values={}
 if kind=='string' then values={redis.sha1hex(redis.call('GET',key))}
 elseif kind=='hash' then
  local raw=redis.call('HGETALL',key); local pairs={}
  for i=1,#raw,2 do table.insert(pairs,{raw[i],raw[i+1]}) end
  table.sort(pairs,function(a,b) return a[1]<b[1] end)
  for _,pair in ipairs(pairs) do table.insert(values,redis.sha1hex(pair[1])..':'..redis.sha1hex(pair[2])) end
 elseif kind=='set' then
  for _,value in ipairs(redis.call('SMEMBERS',key)) do table.insert(values,redis.sha1hex(value)) end
  table.sort(values)
 elseif kind=='list' then
  for _,value in ipairs(redis.call('LRANGE',key,0,-1)) do table.insert(values,redis.sha1hex(value)) end
 elseif kind=='zset' then
  local raw=redis.call('ZRANGE',key,0,-1,'WITHSCORES')
  for i=1,#raw,2 do table.insert(values,redis.sha1hex(raw[i])..':'..raw[i+1]) end
 else return 'dump-fallback-v1',redis.sha1hex(payload) end
 return 'typed-v1',redis.sha1hex(kind..'\0'..table.concat(values,';'))
end
''' + REDIS_SNAPSHOT.replace(
    '   table.insert(rows,{key=redis.sha1hex(key),kind=kind,consumer_queue=queued,',
    '   local logical_mode,logical=logical_fingerprint(key,kind,payload)\n'
    '   table.insert(rows,{key=redis.sha1hex(key),kind=kind,consumer_queue=queued,logical_mode=logical_mode,logical=logical,')


def compare_redis(expected, actual):
    logical = expected.get('format') == REDIS_LOGICAL_FORMAT
    require(expected.get('format') in (None, REDIS_LOGICAL_FORMAT)
        and actual.get('format') in (None, REDIS_LOGICAL_FORMAT)
        and (not logical or actual.get('format') == REDIS_LOGICAL_FORMAT), 'redis_snapshot_format_changed')
    def row_value(row):
        legacy = {'key','kind','consumer_queue','payload','expires'}
        if not logical:
            require(set(row) == legacy, 'legacy_redis_snapshot_row_changed')
            return row
        require(set(row) == legacy | {'logical_mode','logical'}
            and row['logical_mode'] in ('typed-v1','dump-fallback-v1')
            and re.fullmatch(r'[0-9a-f]{40}',row['logical'])
            and ((row['logical_mode']=='typed-v1' and row['kind'] in ('string','hash','set','list','zset'))
                or (row['logical_mode']=='dump-fallback-v1' and row['logical']==row['payload'])),
            'redis_typed_logical_fingerprint_invalid')
        return {key:value for key,value in row.items() if key!='payload'}
    require(set(expected["databases"]) == set(actual["databases"]), "redis_database_inventory_differs")
    for database, baseline in expected["databases"].items():
        live = actual["databases"][database]
        rows = {row["key"]: row for row in live["keys"]}
        require(len(rows) == len(live['keys']), 'redis_duplicate_key_snapshot')
        for row in baseline["keys"]:
            if row["expires"] >= 0 and row["expires"] <= live["time_ms"]:
                require(row["key"] not in rows, "redis_expired_key_resurrected")
                continue
            current = rows.pop(row["key"], None)
            require(current is not None and row_value(current) == row_value(row), "redis_key_queue_or_ttl_changed")
        require(not rows, "redis_unexpected_or_restored_empty_data")
    return True


def tar_inventory(raw):
    require(len(raw) <= 64 * 1024 * 1024, "docreader_fixture_too_large")
    result = {}
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        for member in archive.getmembers():
            require(member.isdir() or member.isfile(), "docreader_tar_link_or_special_file")
            if member.isfile():
                pieces = member.name.strip("/").split("/")
                name = relative("/".join(pieces[1:]))
                stream = archive.extractfile(member)
                data = stream.read()
                result[name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return result


def copy_snapshot(source, target):
    """Stalled synthetic host writers + SQLite backup API; no live-main-file copy."""
    source, target = no_links(source), no_links(target)
    require(source.exists() and not target.exists(), "snapshot_source_or_target_invalid")
    inventory_tree(source)  # Detect links before any copying.
    target.mkdir(parents=True)
    sqlite_paths = set()
    for path in sorted(source.rglob("*")):
        if path.is_file():
            with path.open("rb") as stream:
                if stream.read(16) == b"SQLite format 3\x00":
                    sqlite_paths.add(path)
    for path in sorted(source.rglob("*")):
        no_links(path)
        destination = target / path.relative_to(source)
        if path.is_dir():
            destination.mkdir(parents=True, exist_ok=True)
            continue
        if any(path == p.with_name(p.name + suffix) for p in sqlite_paths for suffix in ("-wal", "-shm")):
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        if path in sqlite_paths:
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as original:
                with closing(sqlite3.connect(destination)) as copied:
                    original.backup(copied)
                    require(copied.execute("PRAGMA integrity_check").fetchone()[0] == "ok", "sqlite_integrity_failed")
                    # A backup artifact must be self-contained even when the source is WAL.
                    copied.execute("PRAGMA journal_mode=DELETE")
        else:
            shutil.copy2(path, destination)
    return inventory_tree(target)


class Maintenance:
    def __init__(self, framework_root, manifest, *, docker=None):
        self.framework_root = Path(framework_root).resolve()
        self.manifest = validate_manifest(manifest, self.framework_root)
        self.fingerprint = digest(self.manifest)
        self.root = Path(manifest.get("root", self.framework_root))
        self.runtime = RuntimeConfig.load(self.framework_root, instance_file=manifest.get("instance_file"), environ={})
        self.docker = docker

    def frozen_target(self):
        from .weknora_releases import validate_frozen
        contract = self.manifest.get("target_freeze", {})
        require(re.fullmatch(r"[0-9a-f]{64}", contract.get("manifest_sha256", "")), "reviewed_target_freeze_hash_required")
        path = inside(contract.get("path", ""), self.framework_root)
        require(path.is_file(), "official_target_freeze_required")
        try:
            frozen = validate_frozen(read_json(path), expected_sha256=contract.get("manifest_sha256"))
        except Exception:
            raise MaintenanceError("official_target_freeze_invalid") from None
        return frozen

    def migration_assets(self):
        frozen = self.frozen_target()
        require(frozen["target"]["commit"] == TARGET["commit"] and
                all(frozen["images"][role]["immutable_reference"] == reference for role, reference in TARGET_IMAGES.items()),
                "target_execution_contract_not_validated")
        return {Path(row["path"]).name: row["git_blob_sha1"] for row in frozen["migrations"]}

    def transport(self):
        if self.docker is None:
            self.docker = Docker(self.runtime)
        return self.docker

    def resource_synthetic(self):
        return "true"

    def restore_deployment_environment(self, backup, root, instance):
        shutil.copy2(backup / "deployment.env", root / instance.get("env_file", "config/weknora.env"))

    def verify_deployment_environment(self, backup, root, instance):
        require(file_hash(root / instance.get("env_file", "config/weknora.env")) == file_hash(backup / "deployment.env"),
                "restored_deployment_env_changed")

    def verify_restored_credentials(self, root):
        from .credentials import Vault
        try:
            Vault(root / "credentials", root / "config/credentials.key")
        except Exception:
            raise MaintenanceError("restored_vault_key_pair_invalid") from None

    def require_isolated(self):
        require(self.manifest["scope"] == "isolated", "production_mutation_not_implemented")
        validate_manifest(self.manifest, self.framework_root)

    @contextmanager
    def operation(self, operation):
        self.require_isolated()
        location = inside(self.root / "operations", self.root)
        location.mkdir(exist_ok=True)
        with file_lock(location / "maintenance.lock"):
            yield Journal(location / (operation + ".json"), operation, self.fingerprint)

    def plan(self):
        selected = self.frozen_target() if self.manifest.get("target_freeze") else None
        result = {"scope": self.manifest["scope"], "manifest_sha256": self.fingerprint,
                "mutation_supported": self.manifest["scope"] == "isolated",
                "actions": ["seal", "check", "backup", "restore-old", "restore-new", "verify-old", "migrate",
                            "verify-new", "activate-old", "read-active", "cutover", "rollback"],
                "target": selected["target"] if selected else self.manifest.get("target", TARGET), "downloads": "never_implicit",
                "cutover": "isolated_native_api_read_consumer_only_business_writes_closed",
                "execution_compatibility": "validated_contract_required_not_implied_by_release_freeze"}
        if self.manifest["scope"] == "production":
            lock = read_json(self.framework_root / "upstream/weknora.lock.json")
            result.update({"supported_actions": ["plan", "discover", "check_blocked_until_read_contract"],
                "source": {"release": lock["release"], "commit": lock["commit"],
                    "lock_sha256": file_hash(self.framework_root / "upstream/weknora.lock.json"),
                    "work_root": str(self.runtime.work_root), "api_origin": self.runtime.url("api"),
                    "runtime_identity_checked": False},
                "requested_target": selected["target"] if selected else self.manifest.get("target", TARGET),
                "future_execution_sequence": [
                    "freeze_reviewed_release_commit_images_migration_hashes_all_databases_and_extension_targets",
                    "bind_explicit_maintenance_authorization_source_target_resources_ports_and_approved_writers",
                    "drain_actual_background_cli_gateway_persona_dependencies_then_stop_all_authorized_native_writers",
                    "check_database_connections_and_take_same_window_globals_all_db_dumps_physical_old_point_redis_files_vault_config_sqlite",
                    "restore_old_to_independent_resources_verify_native_ids_acl_body_files_skills_bm25_hnsw_original_receipts",
                    "restore_second_copy_upgrade_pg_binary_then_each_database_extension_catalog_then_app_migrations",
                    "verify_actual_target_api_parser_search_auth_and_registered_temporary_workaround_failures",
                    "freeze_final_writes_take_latest_recovery_point_cut_actual_consumer_route_verify_fingerprints_and_no_dual_write",
                    "on_failure_route_to_verified_old_independent_volume_snapshot_never_downgrade_upgraded_volume",
                    "if_writes_opened_reconcile_new_write_delta_before_any_rollback"],
                "production_adaptation_missing": [
                    "explicit_production_maintenance_authorization_and_complete_writers_host_inflight_receipt_contract",
                    "production_backup_restore_secret_injection_and_write_authorization",
                    "production_mount_network_resource_allowlist_and_sensitive_backup_acl_restore_validation",
                    "production_consumer_route_switch_and_post_cutover_write_delta_recovery_adapter",
                    "validated_execution_adapter_for_requested_target",
                    "production_restore_capacity_and_full_native_api_parser_temporary_workaround_acceptance"],
                "status": "production_plan_only_execution_not_delivered"})
        return result

    def inventory(self):
        """Production read-only metadata only, never table contents or Env serialization."""
        require(self.manifest["scope"] == "production", "production_inventory_scope_required")
        state = inside(self.manifest.get("inventory_state_root", self.framework_root /
            ".build/experiments/upgrade-maintenance-20261016"), self.framework_root / ".build/experiments")
        with file_lock(state / "inventory.lock"):
            return self._inventory_readonly()

    def _inventory_readonly(self):
        client = self.transport()
        lock = read_json(self.framework_root / "upstream/weknora.lock.json")
        pinned = {entry["service"]: entry["reference"] for entry in lock["runtime_images"]}
        effective = None
        if (self.runtime.work_root / "config/maintenance-deployment.json").exists():
            from .weknora_production import effective_runtime_images
            pinned, effective = effective_runtime_images(self.runtime, pinned)
        compose = (self.framework_root / "deploy/compose.yaml").read_text(encoding="utf-8")
        containers, private_pg = {}, None
        for role in ("app", "postgres", "redis", "docreader", "frontend"):
            section = re.search(r"(?ms)^  " + role + r":\n(.*?)(?=^  [a-z]|^networks:|\Z)", compose)
            require(section, "production_compose_role_missing")
            match = re.search(r"(?m)^    container_name: ([A-Za-z0-9_-]+)$", section.group(1))
            require(match, "production_container_name_not_explicit")
            name = match.group(1)
            info = client.inspect("container", name)
            require(info["Config"].get("Image") == pinned[role], "production_image_identity_changed")
            containers[role] = {"name": name, "id": info["Id"], "image": info["Config"]["Image"],
                "running": bool(info["State"].get("Running")), "networks": sorted(info["NetworkSettings"]["Networks"]),
                "mounts": [{k: mount.get(k) for k in ("Type", "Name", "Source", "Destination", "RW")} for mount in info.get("Mounts", [])],
                "published_ports": info["HostConfig"].get("PortBindings") or {}}
            if role == "postgres":
                private_pg = info
        result = {"scope": "production", "status": "metadata_inventory", "containers": containers,
            "effective_runtime": effective,
            "source_lock_sha256": file_hash(self.framework_root / "upstream/weknora.lock.json"),
            "runtime_work_root": str(self.runtime.work_root), "api_origin": self.runtime.url("api"),
            "host_capacity_bytes": {"total": shutil.disk_usage(self.runtime.work_root).total,
                "free": shutil.disk_usage(self.runtime.work_root).free},
            "writers": {"native": [containers[r]["name"] for r in ("app", "docreader")],
                "shared_dependencies": ["workbench_background_queues", "host_cli_worker", "human_api_clients", "gateway_usage", "persona_inflight"],
                "complete_frozen_inventory": False}, "person_data_read": False, "mutations": 0,
            "database": {"status": "blocked", "reason": "selected_vault_database_public_reference_required"}}
        reference = self.manifest.get("database_credential_id")
        if reference:
            # Only the selected public record is read; no reveal/password injection is
            # needed for an existing container-local socket connection.
            record = self.runtime.vault().get(reference)
            require(record.get("enabled") is True and record.get("kind") == "application" and
                    str(record.get("service", "")).lower() in ("postgresql", "postgres", "database"),
                    "database_credential_reference_not_enabled")
            require(self.manifest.get("database_credential_expected_address") and
                    record.get("address") == self.manifest["database_credential_expected_address"],
                    "database_credential_target_not_frozen")
            selected = dict(item.split("=", 1) for item in private_pg["Config"].get("Env", []) if item.startswith("POSTGRES_USER="))
            user = selected.get("POSTGRES_USER")
            require(user and SQL_NAME.fullmatch(user) and record.get("account") == user, "database_credential_account_mismatch")
            def query(database, sql):
                require(SQL_NAME.fullmatch(database), "invalid_database_name")
                raw = client.run(["exec", "-i", containers["postgres"]["id"], "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1",
                    "-U", user, "-d", database], data=("BEGIN READ ONLY; SET LOCAL statement_timeout='10s'; " + sql + " COMMIT;").encode())
                return raw.decode().splitlines()
            inventory_sql = """SELECT json_build_object('server_version',current_setting('server_version'),'server_version_num',current_setting('server_version_num'),
             'databases',(SELECT json_agg(row_to_json(d)) FROM (SELECT datname,pg_get_userbyid(datdba) AS owner,pg_database_size(oid) AS bytes,datcollate,datctype FROM pg_database WHERE NOT datistemplate ORDER BY datname)d),
             'roles',(SELECT json_agg(row_to_json(r)) FROM (SELECT rolname,rolsuper,rolcanlogin,rolcreatedb,rolcreaterole FROM pg_roles ORDER BY rolname)r),
             'role_memberships',(SELECT json_agg(row_to_json(m)) FROM (SELECT pg_get_userbyid(roleid) AS role,pg_get_userbyid(member) AS member,admin_option FROM pg_auth_members ORDER BY role,member)m),
             'database_settings',(SELECT json_agg(row_to_json(s)) FROM (SELECT setdatabase,setrole,ARRAY(SELECT split_part(x,'=',1) FROM unnest(setconfig)x) AS setting_names FROM pg_db_role_setting ORDER BY setdatabase,setrole)s),
             'nondefault_tablespaces',(SELECT json_agg(spcname) FROM pg_tablespace WHERE spcname NOT IN ('pg_default','pg_global')),
             'active_client_connections',(SELECT count(*) FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND backend_type='client backend'));"""
            rows = query("postgres", inventory_sql)
            require(len(rows) == 1, "production_metadata_shape_invalid")
            database = json.loads(rows[0])
            require(isinstance(database.get("databases"), list), "production_database_inventory_invalid")
            extensions = {}
            for item in database["databases"] + [{"datname": "template1"}]:
                name = item["datname"]
                raw = query(name, "SELECT coalesce(json_agg(json_build_object('name',extname,'version',extversion)),'[]') FROM pg_extension;")
                extensions[name] = json.loads(raw[0])
            database.update({"status": "checked_read_only", "extensions": extensions,
                'physical_properties': json.loads(query('postgres', CLUSTER_DATABASE_SQL)[0]),
                'source_postgres_image': containers['postgres']['image'],
                "credential_reference": reference, "authentication": "existing_container_local_socket_no_secret_reveal"})
            result["database"] = database
        frozen = self.frozen_target() if self.manifest.get("target_freeze") else None
        result["compatibility"] = self.compatibility_plan(result, frozen)
        return result

    def compatibility_plan(self, inventory, frozen=None):
        blocked = ["explicit_maintenance_authorization_required", "complete_writer_and_inflight_contract_not_frozen"]
        database = inventory["database"]
        if database.get("status") != "checked_read_only":
            blocked.append("authenticated_database_metadata_not_checked")
        if database.get("nondefault_tablespaces"):
            blocked.append("custom_tablespaces_restore_not_in_contract")
        physical = self.physical_plan_supported(database)
        if not physical and any(row["name"] != "plpgsql" for row in database.get("extensions", {}).get("template1", [])):
            blocked.append("nondefault_template1_extensions_restore_not_in_contract")
        if frozen is None:
            blocked.append("official_target_freeze_required")
        elif frozen["target"]["commit"] != TARGET["commit"]:
            blocked.append("target_execution_adapter_not_validated")
        return {"status": "plan_only", "blocked": blocked, "target": frozen.get("target") if frozen else None,
            'schema2_physical': {'strategy': PHYSICAL_BACKUP_STRATEGY, 'supported_preflight': physical,
                'recovery': 'new_schema2_backup_and_independent_restore_still_required',
                'legacy_schema1': 'original_logical_template_gate_unchanged'},
            "migration_diff": frozen.get("diff") if frozen else None,
            "completed_migrations": "never_replay_changed_historical_SQL",
            "sequence": self.plan()["future_execution_sequence"], "production_mutations": False}

    def physical_plan_supported(self, database):
        rows = database.get('physical_properties', [])
        version = str(database.get('server_version_num', ''))
        if not (database.get('status') == 'checked_read_only' and version.isdigit()
                and 170000 <= int(version) < 180000 and isinstance(rows, list) and rows
                and not database.get('nondefault_tablespaces')):
            return False
        names = {row.get('datname'): row for row in rows}
        locked = {row['service']: row['reference'] for row in read_json(self.framework_root / 'upstream/weknora.lock.json')['runtime_images']}
        return (len(names) == len(rows) and {'template0', 'template1'} <= set(names)
            and database.get('source_postgres_image') == locked['postgres']
            and locked['postgres'].startswith('paradedb/paradedb:v0.22.6-pg17@sha256:')
            and names['template0'].get('datistemplate') is True and names['template0'].get('datallowconn') is False
            and names['template1'].get('datistemplate') is True and names['template1'].get('datallowconn') is True
            and all(SQL_NAME.fullmatch(row.get('datname', '')) and (row.get('datallowconn') is True
                or row['datname'] == 'template0') for row in rows))

    def render(self, slot, *, upgraded=False, migrate=False, api=False):
        self.require_isolated()
        instance = self.manifest["instances"][slot]
        root = Path(instance["root"])
        labels = {LABEL: instance["namespace"], SYNTHETIC: self.resource_synthetic()}
        images = dict(instance["images"])
        if upgraded:
            images.update(TARGET_IMAGES)
        network = instance["network"]
        services = {}
        for service in instance["containers"]:
            services[service] = {"image": images[service], "container_name": instance["containers"][service],
                "pull_policy": "never", "restart": "no", "labels": labels,
                "networks": ["isolated"], "cpus": 1.0, "mem_limit": "1536m" if service == "postgres" else "768m",
                "security_opt": ["no-new-privileges:true"]}
        services["postgres"].update({"env_file": [str(root / "config/maintenance-postgres.env")],
            "volumes": [{"type": "volume", "source": "postgres", "target": "/var/lib/postgresql/data"}]})
        environment_file = root / instance.get("env_file", "config/weknora.env")
        services["redis"].update({"env_file": [str(environment_file)], "command": ["redis-server", "/data/maintenance-redis.conf"],
            "volumes": [{"type": "volume", "source": "redis", "target": "/data"}]})
        if "docreader" in services:
            services["docreader"].update({"volumes": [{"type": "volume", "source": "docreader", "target": "/tmp/docreader"}]})
        services["app"].update({"env_file": [str(environment_file)],
            "environment": {"DB_HOST": "postgres", "DB_PORT": "5432", "DB_USER": instance["db_user"],
                "DB_DRIVER": "postgres", "RETRIEVE_DRIVER": "postgres",
                "DB_NAME": instance["db_name"], "REDIS_ADDR": "redis:6379",
                "AUTO_MIGRATE": "true" if migrate else "false", "AUTO_RECOVER_DIRTY": "false",
                "WEKNORA_SANDBOX_DOCKER_ENABLED": "false", "NEO4J_ENABLE": "false",
                "OLLAMA_OPTIONAL": "true", "DOCREADER_ADDR": "127.0.0.1:1", "STORAGE_TYPE": "local",
                "LOCAL_STORAGE_BASE_DIR": "/data/files", "LLM_DEBUG_LOG": "false"},
            "ports": [{"target": 8080, "published": str(instance["api_port"]), "host_ip": "127.0.0.1"}],
            "volumes": [{"type": "bind", "source": str(root / "files"), "target": "/data/files"},
                        {"type": "bind", "source": str(root / "config/config.yaml"),
                         "target": "/app/config/config.yaml", "read_only": True}]})
        if "docreader" in services:
            services["app"]["volumes"].append({"type": "volume", "source": "docreader", "target": "/tmp/docreader", "read_only": True})
        if api:
            services["app"]["environment"].update({"REDIS_ADDR": self.api_redis_name(slot) + ":6379", "REDIS_PASSWORD": ""})
        return {"name": instance["namespace"], "services": services,
                "networks": {"isolated": {"name": network, "internal": True, "labels": labels}},
                "volumes": {s: {"name": name, "labels": labels} for s, name in instance["volumes"].items()}}

    def compose(self, slot, *, upgraded=False, migrate=False, api=False):
        path = Path(self.manifest["instances"][slot]["root"]) / ("api.compose.json" if api else "upgrade.compose.json" if upgraded else "restore.compose.json")
        atomic_json(path, self.render(slot, upgraded=upgraded, migrate=migrate, api=api))
        return ["compose", "-f", str(path), "--project-name", self.manifest["instances"][slot]["namespace"]]

    def inspect_instance(self, slot, *, upgraded=False, app_upgraded=None, require_stopped=False, before_seal=False):
        """Inspect confidential env only in memory; public result contains no env."""
        self.require_isolated()
        instance = self.manifest["instances"][slot]
        client = self.transport()
        network = client.inspect("network", instance["network"])
        require(network.get("Internal") is True, "network_egress_not_blocked")
        require(network.get("Labels", {}).get(LABEL) == instance["namespace"], "network_owner_mismatch")
        members = set(network.get("Containers", {}))
        expected_members = set()
        egress = instance.get("seal_disconnect_networks", []) if before_seal else []
        for name in egress:
            extra = client.inspect("network", name)
            require(extra.get("Labels", {}).get(LABEL) == instance["namespace"], "egress_network_owner_mismatch")
        images = dict(instance["images"])
        if upgraded:
            images.update(TARGET_IMAGES)
            if app_upgraded is False:
                images["app"] = instance["images"]["app"]
        for service, name in instance["containers"].items():
            info = client.inspect("container", name)
            expected_members.add(info["Id"])
            config, host = info["Config"], info["HostConfig"]
            if slot == "source":
                require(info["Id"] == instance["container_ids"][service], "source_container_id_changed")
            require(config.get("Labels", {}).get(LABEL) == instance["namespace"] and
                    config.get("Labels", {}).get(SYNTHETIC) == self.resource_synthetic(), "container_owner_mismatch")
            require(config.get("Image") == images[service], "container_image_not_frozen")
            require(not host.get("Privileged") and host.get("NetworkMode") not in ("host", "none") and
                    not host.get("PidMode") and not host.get("Devices") and not host.get("CapAdd"), "unsafe_container_capability")
            require(set(info["NetworkSettings"]["Networks"]) == {instance["network"], *(egress if service == "app" else [])},
                    "container_network_not_isolated")
            ports = host.get("PortBindings") or {}
            if service == "app":
                require(ports == {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(instance["api_port"])}]},
                        "app_port_mismatch")
                expected = {"/data/files": ("bind", str(Path(instance["root"]) / "files")),
                            "/app/config/config.yaml": ("bind", str(Path(instance["root"]) / "config/config.yaml"))}
                if "docreader" in instance["volumes"]:
                    expected["/tmp/docreader"] = ("volume", instance["volumes"]["docreader"])
            elif service == "docreader":
                require(not ports, "docreader_host_port_forbidden")
                expected = {"/tmp/docreader": ("volume", instance["volumes"]["docreader"])}
            elif service == "frontend":
                require(ports == {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(instance["frontend_port"])}]},
                        "frontend_port_mismatch")
                expected = {}
            else:
                require(not ports, "database_host_port_forbidden")
                expected = {"/var/lib/postgresql/data" if service == "postgres" else "/data":
                            ("volume", instance["volumes"][service])}
            mounts = info.get("Mounts", [])
            require(len(mounts) == len(expected), "unapproved_mount")
            for mount in mounts:
                require(mount["Destination"] in expected, "unapproved_mount")
                kind, source = expected[mount["Destination"]]
                require(mount["Type"] == kind, "mount_kind_mismatch")
                if kind == "volume":
                    require(mount["Name"] == source, "volume_name_mismatch")
                    volume = client.inspect("volume", source)
                    require(volume.get("Labels", {}).get(LABEL) == instance["namespace"], "volume_owner_mismatch")
                    require(volume.get("Driver") == "local" and not volume.get("Options"), "volume_driver_not_local")
                else:
                    # Docker Desktop reports bind sources using either native D:/ paths or /run/desktop/mnt/host/d.
                    actual = mount["Source"].replace("\\", "/")
                    target = source.replace("\\", "/")
                    translated = "/run/desktop/mnt/host/" + target[0].lower() + target[2:] if re.match(r"[A-Za-z]:/", target) else target
                    require(actual.lower() in (target.lower(), translated.lower()), "bind_source_mismatch")
                    inside(source, instance["root"])
            if require_stopped and service in instance.get("writers", ["app", "docreader"]):
                require(not info["State"].get("Running"), "writer_not_stopped")
        if slot in ("old", "new") and self.manifest.get("api_probe", {}).get("empty_redis_names", {}).get(slot):
            existing = set(client.run(["ps", "-a", "--format", "{{.Names}}"]).decode().splitlines())
            if self.api_redis_name(slot) in existing:
                expected_members.add(self.inspect_api_redis(slot)["Id"])
        # A dedicated acknowledged migrator may remain as a stopped container;
        # it can never be accepted as an unlisted running business consumer.
        for member in members - expected_members:
            require(slot == "new", "unlisted_network_writer")
            info = client.inspect("container", instance["namespace"] + "-migrator")
            operation = info["Config"].get("Labels", {}).get(OPERATION_LABEL, "")
            require(info["Id"] == member and re.fullmatch(r"[a-z0-9][a-z0-9-]{7,79}", operation) and
                    info.get("Name", "").lstrip("/") == instance["namespace"] + "-migrator" and
                    info["Config"].get("Image") == TARGET_IMAGES["app"] and not info["State"].get("Running"),
                    "unlisted_network_writer")
            receipt = read_json(self.root / "operations" / (operation + ".json"))
            require(receipt["fingerprint"] == self.fingerprint and
                    receipt["steps"].get("create-migrator", {}).get("result", {}).get("container_id") == member,
                    "unlisted_network_writer")
            expected_members.add(member)
        require(members.issubset(expected_members), "unlisted_network_writer")
        return {"slot": slot, "guard": "passed", "upgraded": upgraded}

    def seal(self, operation):
        """Convert the verified stage-3 source; never alter its original manifest."""
        source = self.manifest["instances"]["source"]
        with self.operation(operation) as journal:
            self.check_host_writers()
            # Freeze a complete live guard before the first mutation; stopped/partial seals
            # are later checked against original container IDs and exact residual networks.
            journal.step("source-seal-preflight", lambda: self.inspect_instance("source", before_seal=True))
            for role in source["writers"]:
                journal.step("seal-stop-" + role, lambda r=role: self.transport().run(
                    ["stop", "--time", "30", source["containers"][r]]))
            for network in source.get("seal_disconnect_networks", []):
                journal.step("seal-disconnect-" + network, lambda n=network: self.transport().run(
                    ["network", "disconnect", n, source["containers"]["app"]]))
            self.inspect_instance("source", require_stopped=True)
            self.check_secret_absence()
            return journal.step("sealed", lambda: {"status": "sealed", "source_manifest_sha256": self.manifest["source_manifest"]["sha256"]})

    def read_probe(self, slot, probe):
        sql = validate_probe_sql(probe.get("sql", ""))
        return self.sql(slot, self.manifest["instances"][slot]["db_name"],
                        "BEGIN READ ONLY;\nSET LOCAL statement_timeout='10s';\n" + sql.rstrip(";") + ";\nCOMMIT;")

    def check_secret_absence(self):
        output = self.read_probe("source", self.manifest["secret_absence_probe"])
        require(output.strip() == b"0", "source_has_model_or_gateway_credentials_no_backup")

    def check_host_writers(self):
        require(not any(pid_alive(pid) for pid in self.manifest["instances"]["source"]["host_writer_pids"]),
                "host_writer_process_still_active")

    def sql(self, slot, database, sql, *, output=None):
        instance = self.manifest["instances"][slot]
        require(SQL_NAME.fullmatch(database), "invalid_database_name")
        return self.transport().run(["exec", "-i", instance["containers"]["postgres"], "psql", "-X", "-qAt",
            "-v", "ON_ERROR_STOP=1", "-U", instance["db_user"], "-d", database], data=sql.encode(), output=output)

    def databases(self, slot):
        raw = self.sql(slot, "postgres", "SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY datname;")
        names = raw.decode().splitlines()
        require(names and all(SQL_NAME.fullmatch(n) for n in names), "database_inventory_invalid")
        return names

    def catalog(self, slot):
        result = {}
        for database in self.databases(slot):
            rows = self.sql(slot, database, "SELECT extname || ':' || extversion FROM pg_extension ORDER BY extname;")
            result[database] = dict(row.split(":", 1) for row in rows.decode().splitlines())
        return result

    def role_acl_fingerprint(self, slot):
        return {"roles_sha256": hashlib.sha256(self.sql(slot, "postgres", ROLE_SQL)).hexdigest(),
                "database_ownership_acl_sha256": hashlib.sha256(self.sql(slot, "postgres", DATABASE_ACL_SQL)).hexdigest(),
                "role_memberships_sha256": hashlib.sha256(self.sql(slot, "postgres", MEMBERSHIP_SQL)).hexdigest(),
                "database_role_settings_sha256": hashlib.sha256(self.sql(slot, "postgres", DB_SETTINGS_SQL)).hexdigest()}

    def redis(self, slot, argv):
        instance = self.manifest["instances"][slot]
        info = self.transport().inspect("container", instance["containers"]["redis"])
        require(info["State"].get("Running") is True, "redis_not_running")
        return self.transport().run(["exec", instance["containers"]["redis"], "sh", "-c",
            'REDISCLI_AUTH="$REDIS_PASSWORD" exec redis-cli --json "$@"', "sh", *argv])

    def redis_snapshot(self, slot, *, logical=False):
        return self.snapshot_redis(lambda argv: self.redis(slot, argv), logical=logical)

    def snapshot_redis(self, command, *, logical=False):
        require(json.loads(command(["PING"])) == "PONG", "redis_ping_failed")
        config = json.loads(command(["CONFIG", "GET", "databases"]))
        count = int(config.get("databases")) if isinstance(config, dict) else int(config[1])
        require(1 <= count <= 64, "redis_database_count_outside_fixture_contract")
        databases = {}
        for database in range(count):
            raw = json.loads(command(["-n", str(database), "EVAL", REDIS_LOGICAL_SNAPSHOT if logical else REDIS_SNAPSHOT, "0"]))
            data = json.loads(raw)
            if data["keys"] == {}:
                data["keys"] = []
            require(isinstance(data["keys"], list) and len(data["keys"]) <= 10000, "redis_fixture_snapshot_invalid")
            databases[str(database)] = data
        return {"databases": databases, "ttl_policy": "absolute_redis_expiry_preserved_naturally_expired_keys_not_resurrected",
            **({'format': REDIS_LOGICAL_FORMAT} if logical else {})}

    def receipt_uses_logical_redis(self, receipt):
        marker = receipt.get('redis_snapshot_format')
        snapshot = receipt['redis_snapshot']
        if marker is None:
            require(snapshot.get('format') is None, 'legacy_redis_backup_format_reinterpretation_forbidden')
            return False
        require(receipt.get('schema_version') == 2 and marker == REDIS_LOGICAL_FORMAT
            and snapshot.get('format') == marker, 'redis_backup_format_invalid')
        return True

    def check(self, slot="source", *, upgraded=False):
        if self.manifest["scope"] == "production":
            return self.inventory()
        self.inspect_instance(slot, upgraded=upgraded)
        return {"scope": "isolated", "slot": slot, "status": "checked", "catalog": self.catalog(slot),
                "manifest_sha256": self.fingerprint}

    def backup_directory(self, operation):
        require(re.fullmatch(r"[a-z0-9][a-z0-9-]{7,79}", operation), "invalid_operation_id")
        return inside(self.root / "backups" / operation, self.root)

    def catalog_databases(self, slot, databases):
        require(isinstance(databases, list) and databases and len(set(databases)) == len(databases)
                and all(SQL_NAME.fullmatch(name) for name in databases), 'physical_database_scope_invalid')
        result = {}
        for database in databases:
            raw = self.sql(slot, database, 'SELECT extname || \':\' || extversion FROM pg_extension ORDER BY extname;')
            result[database] = dict(row.split(':', 1) for row in raw.decode().splitlines())
        return result

    def freeze_physical_cluster(self):
        """Freeze complete PG17 identities without changing any template attribute."""
        version = self.sql('source', 'postgres', SERVER_VERSION_SQL).strip().decode()
        system = self.sql('source', 'postgres', SYSTEM_IDENTIFIER_SQL).strip().decode()
        require(version.isdigit() and 170000 <= int(version) < 180000 and system.isdigit(),
                'physical_backup_requires_actual_pg17')
        rows = json.loads(self.sql('source', 'postgres', CLUSTER_DATABASE_SQL))
        require(isinstance(rows, list) and rows and all(SQL_NAME.fullmatch(row.get('datname', '')) for row in rows),
                'physical_database_properties_unavailable')
        names = {row['datname']: row for row in rows}
        require(len(names) == len(rows) and {'template0', 'template1'} <= set(names), 'physical_templates_missing')
        require(names['template0']['datistemplate'] is True and names['template0']['datallowconn'] is False
                and names['template1']['datistemplate'] is True and names['template1']['datallowconn'] is True,
                'physical_nondefault_template_connection_policy_unsupported')
        require(all(row['datallowconn'] is True or row['datname'] == 'template0' for row in rows),
                'physical_nonconnectable_database_extension_scope_unsupported')
        databases = sorted(row['datname'] for row in rows if row['datallowconn'])
        return {'strategy': PHYSICAL_BACKUP_STRATEGY, 'source_major': 17, 'source_server_version_num': int(version),
            'source_image': self.manifest['instances']['source']['images']['postgres'],
            'system_identifier': system, 'database_properties_sha256': digest(rows),
            'database_names': sorted(names), 'extension_databases': databases,
            'cluster_catalog': self.catalog_databases('source', databases)}

    def physical_snapshot_files(self, backup):
        root = inside(Path(backup) / 'postgres-physical', backup)
        # The enclosing artifact inventory hashes the complete tree and rejects
        # links. Check its small format/control proof here without hashing twice.
        version = no_links(root / 'PG_VERSION')
        require(version.read_bytes().strip() == b'17', 'physical_snapshot_not_pg17')
        control = no_links(root / 'global/pg_control')
        require(control.is_file() and control.stat().st_size == 8192 and (root / 'base').is_dir()
                and (root / 'pg_wal').is_dir() and not (root / 'postmaster.pid').exists(),
                'physical_snapshot_not_stopped_complete_pgdata')
        require((root / 'pg_tblspc').is_dir() and not any((root / 'pg_tblspc').iterdir()),
                'custom_tablespaces_restore_not_in_contract')
        return {'pg_version_sha256': file_hash(root / 'PG_VERSION'), 'pg_control_sha256': file_hash(control)}

    def physical_receipt(self, receipt):
        """Version 1 is always the original logical restore; never infer a strategy."""
        version = receipt.get('schema_version')
        if version == 1:
            require('backup_strategy' not in receipt and 'postgresql_physical' not in receipt,
                    'legacy_backup_strategy_reinterpretation_forbidden')
            return None
        require(version == 2 and receipt.get('backup_strategy') == PHYSICAL_BACKUP_STRATEGY,
                'unsupported_backup_restore_strategy')
        proof = receipt.get('postgresql_physical', {})
        source = self.manifest['instances']['source']['images']['postgres']
        require(proof.get('strategy') == PHYSICAL_BACKUP_STRATEGY and proof.get('source_major') == 17
                and type(proof.get('source_server_version_num')) is int
                and 170000 <= proof['source_server_version_num'] < 180000
                and proof.get('source_image') == source == receipt.get('source_images', {}).get('postgres')
                and source.startswith('paradedb/paradedb:v0.22.6-pg17@sha256:')
                and re.fullmatch(r'[0-9]+', str(proof.get('system_identifier', '')))
                and isinstance(proof.get('extension_databases'), list) and 'template1' in proof['extension_databases']
                and set(proof.get('cluster_catalog', {})) == set(proof['extension_databases'])
                and all(re.fullmatch(r'[0-9a-f]{64}', proof.get(key, '')) for key in
                        ('database_properties_sha256', 'pg_version_sha256', 'pg_control_sha256')),
                'physical_backup_proof_invalid')
        return proof

    def verify_physical_cluster(self, slot, receipt, *, upgraded=False, extension_steps=None):
        proof = self.physical_receipt(receipt)
        if proof is None:
            return
        require(slot in ('old', 'new'), 'physical_restore_source_forbidden')
        version = self.sql(slot, 'postgres', SERVER_VERSION_SQL).strip().decode()
        require(version.isdigit() and 170000 <= int(version) < 180000, 'physical_restore_target_major_not_pg17')
        require(self.sql(slot, 'postgres', SYSTEM_IDENTIFIER_SQL).strip().decode() == proof['system_identifier'],
                'physical_restored_cluster_system_identifier_changed')
        rows = json.loads(self.sql(slot, 'postgres', CLUSTER_DATABASE_SQL))
        require(digest(rows) == proof['database_properties_sha256'], 'physical_database_or_template_properties_changed')
        require(self.role_acl_fingerprint(slot) == receipt['roles_acl'], 'restored_roles_or_database_acl_differ')
        expected = json.loads(json.dumps(proof['cluster_catalog']))
        if upgraded or extension_steps is not None:
            for database, extensions in expected.items():
                for name, version in TARGET['extensions'].items():
                    step = extension_steps.get('upgrade-extension-' + database + '-' + name) if extension_steps is not None else None
                    if step is not None:
                        require(step.get('status') == 'done', 'original_step_unknown_do_not_replay')
                    if name in extensions and (upgraded or step is not None):
                        extensions[name] = version
        require(self.catalog_databases(slot, proof['extension_databases']) == expected,
                'physical_cluster_extension_catalog_differs')

    def read_stopped_physical_file(self, container_id, name):
        require(name in ('PG_VERSION', 'global/pg_control'), 'physical_readback_path_forbidden')
        raw = self.transport().run(['cp', container_id + ':/var/lib/postgresql/data/' + name, '-'])
        require(len(raw) <= 1024 * 1024, 'physical_control_readback_too_large')
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            members = archive.getmembers()
            require(len(members) == 1 and members[0].isfile()
                    and Path(members[0].name).name == Path(name).name, 'physical_control_readback_invalid')
            return archive.extractfile(members[0]).read()

    def restore_physical_postgres(self, slot, backup, receipt, compose, journal):
        proof = self.physical_receipt(receipt)
        require(proof is not None and slot in ('old', 'new'), 'physical_restore_contract_required')
        instance, client = self.manifest['instances'][slot], self.transport()
        require(instance['images']['postgres'] == proof['source_image'], 'physical_restore_requires_original_pg17_image')
        journal.step('create-physical-postgres-' + slot,
            lambda: client.run(compose + ['create', '--pull', 'never', 'postgres']) and None)
        steps = journal.value['steps']
        started = steps.get('start-postgres-' + slot)
        if started is not None:
            require(started.get('status') == 'done', 'original_step_unknown_do_not_replay')
            require(all(steps.get(prefix + slot, {}).get('status') == 'done' for prefix in
                ('create-physical-postgres-', 'empty-physical-postgres-', 'copy-physical-postgres-', 'verify-physical-control-')),
                'physical_restore_start_without_acknowledged_copy')
        info = client.inspect('container', instance['containers']['postgres'])
        require(info['State']['Running'] is (started is not None) and info['Config']['Image'] == proof['source_image']
                and info['Config'].get('Labels', {}).get(LABEL) == instance['namespace']
                and info['Config'].get('Labels', {}).get(SYNTHETIC) == self.resource_synthetic()
                and set(info['NetworkSettings']['Networks']) == {instance['network']}
                and any(m.get('Type') == 'volume' and m.get('Name') == instance['volumes']['postgres']
                    and m.get('Destination') == '/var/lib/postgresql/data' for m in info.get('Mounts', [])),
                'physical_restore_stopped_target_identity_changed')
        identity = info['Id']
        journal.step('empty-physical-postgres-' + slot, lambda: require(not tar_inventory(
            client.run(['cp', identity + ':/var/lib/postgresql/data', '-'])), 'physical_restore_volume_not_empty'))
        journal.step('copy-physical-postgres-' + slot, lambda: client.run(['cp',
            str(Path(backup) / 'postgres-physical') + '/.', identity + ':/var/lib/postgresql/data']) and None)
        def verify_control():
            for name, key in (('PG_VERSION', 'pg_version_sha256'), ('global/pg_control', 'pg_control_sha256')):
                require(hashlib.sha256(self.read_stopped_physical_file(identity, name)).hexdigest() == proof[key],
                        'physical_restored_control_hash_mismatch')
        journal.step('verify-physical-control-' + slot, verify_control)
        journal.step('start-postgres-' + slot,
            lambda: client.run(compose + ['up', '-d', '--pull', 'never', 'postgres']) and None)
        self.wait_postgres(slot, user=instance['db_user'])
        self.verify_physical_cluster(slot, receipt)

    def production_stage_proof(self, journal):
        stage = journal.value['steps'].get('stage-production-source', {})
        c = self.manifest.get('production_execution', {})
        require(self.manifest.get('scope') == 'production' and c and c == getattr(self, 'contract', None)
                and set(journal.value['steps']) == {'stage-production-source'} and stage.get('status') == 'done'
                and stage.get('result') == {'status': 'private_snapshot_staged_without_full_vault'},
                'legacy_backup_operation_requires_original_engine')
        source = inside(self.manifest['instances']['source']['root'], self.root)
        require(source == self.root / 'source-snapshot' and not (source / 'credentials').exists()
                and not (source / 'config/credentials.key').exists() and (source / 'files').is_dir(),
                'production_snapshot_prelude_invalid')
        configs = inventory_tree(source / 'config')
        require(set(configs) == set(c['config_files']) | {'weknora.env'} and all(
            configs[name]['sha256'] == spec['sha256'] for name, spec in c['config_files'].items())
            and all(no_links(source / name).is_dir() for name in c['state_paths']),
            'production_snapshot_prelude_contract_changed')
        from .weknora_production import reference_environment
        require(env_values(source / 'config/weknora.env') == reference_environment(
            env_values(c['env_path']), c['secret_bindings'], self.runtime.vault()),
            'production_snapshot_prelude_environment_changed')
        return {'contract_sha256': digest(c), 'snapshot_sha256': digest(inventory_tree(source))}

    def verify_restore_catalog(self, slot, receipt):
        physical = self.physical_receipt(receipt)
        if physical is None:
            require(self.catalog(slot) == receipt['catalog'], 'restored_extension_catalog_differs')
        else:
            expected = physical['cluster_catalog']
            require(set(receipt['catalog']) <= set(expected) and all(receipt['catalog'][name] == expected[name]
                for name in receipt['catalog']) and self.catalog_databases(slot, physical['extension_databases']) == expected,
                'restored_extension_catalog_differs')

    def validate_backup(self, operation):
        return self._validate_backup(operation)

    def _validate_backup(self, operation, *, pending_journal=None):
        backup = self.backup_directory(operation)
        try:
            raw = no_links(backup / "backup.json").read_bytes()
            receipt = json.loads(raw.decode("utf-8-sig"))
        except (OSError, ValueError):
            raise MaintenanceError("invalid_json_document") from None
        original = (pending_journal.value if pending_journal is not None else
                    read_json(self.root / "operations" / (operation + ".json")))
        acknowledged = original.get("steps", {}).get("publish-backup", {})
        proof = (pending_journal.pending_backup_publication() if pending_journal is not None else
                 acknowledged.get("result") if acknowledged.get("status") == "done" else None)
        require(original.get("operation_id") == operation and original.get("fingerprint") == self.fingerprint
                and isinstance(proof, dict) and proof.get("backup_manifest_sha256") == hashlib.sha256(raw).hexdigest(),
                "backup_original_receipt_missing_or_changed")
        require(receipt.get("manifest_sha256") == self.fingerprint and receipt.get("operation_id") == operation and
                receipt.get("consistent") is True, "backup_identity_or_consistency_invalid")
        self.receipt_uses_logical_redis(receipt)
        physical = self.physical_receipt(receipt)
        for name, expected in receipt["artifacts"].items():
            path = inside(backup / relative(name), backup)
            require(path.is_file() and file_hash(path) == expected["sha256"] and
                    path.stat().st_size == expected["bytes"], "backup_hash_mismatch")
        # Reject injected files, not just changes to enumerated files.
        require(set(inventory_tree(backup)) == set(receipt["artifacts"]) | {"backup.json"}, "backup_unlisted_file")
        if physical is not None:
            steps = original.get('steps', {})
            strategy = steps.get('freeze-backup-strategy', {}).get('result', {})
            require(steps.get('freeze-backup-strategy', {}).get('status') == 'done'
                    and strategy.get('strategy') == PHYSICAL_BACKUP_STRATEGY
                    and set(strategy) <= {'strategy', 'production_prelude', 'redis_snapshot_format'}
                    and strategy.get('redis_snapshot_format') == receipt.get('redis_snapshot_format')
                    and all(steps.get(name, {}).get('status') == 'done' for name in
                        ('stop-source-postgres', 'copy-physical-pg', 'freeze-database-catalog')),
                    'physical_backup_original_steps_not_acknowledged')
            prelude = strategy.get('production_prelude')
            require(prelude == receipt.get('production_snapshot'), 'production_snapshot_backup_proof_changed')
            if prelude is not None:
                require(self.manifest.get('scope') == 'production' and prelude['contract_sha256'] == digest(self.contract)
                    and steps.get('stage-production-source', {}).get('status') == 'done'
                    and steps['stage-production-source'].get('result') == {'status': 'private_snapshot_staged_without_full_vault'}
                    and prelude['snapshot_sha256'] == digest(inventory_tree(Path(self.manifest['instances']['source']['root']))),
                    'production_snapshot_original_prelude_changed')
            frozen = steps['freeze-database-catalog']['result']['postgresql_physical']
            require(all(physical.get(key) == value for key, value in frozen.items())
                    and all(physical[key] == value for key, value in self.physical_snapshot_files(backup).items()),
                    'physical_backup_original_proof_changed')
        return backup, receipt

    def backup(self, operation):
        self.require_isolated()
        source = self.manifest["instances"]["source"]
        with self.operation(operation) as journal:
            if "publish-backup" in journal.value["steps"]:
                proof = journal.pending_backup_publication()
                if proof is not None:
                    self._validate_backup(operation, pending_journal=journal)
                    return journal.confirm_backup_publication(proof)
                self.validate_backup(operation)
                return journal.step("publish-backup", lambda: None)
            prelude = None
            if journal.value['steps'] and 'freeze-backup-strategy' not in journal.value['steps']:
                prelude = self.production_stage_proof(journal)
            strategy = journal.step('freeze-backup-strategy', lambda: {'strategy': PHYSICAL_BACKUP_STRATEGY,
                'redis_snapshot_format': REDIS_LOGICAL_FORMAT,
                **({'production_prelude': prelude} if prelude is not None else {})})
            require(strategy.get('redis_snapshot_format') == REDIS_LOGICAL_FORMAT,
                    'legacy_physical_backup_operation_requires_original_engine')
            self.inspect_instance("source")
            self.check_host_writers()
            client = self.transport()
            for role in source["writers"]:
                journal.step("stop-source-writer-" + role, lambda r=role: client.run(["stop", "--time", "30", source["containers"][r]]))
            self.inspect_instance("source", require_stopped=True)
            # No external members, no published PG/Redis ports, no host writers. App remains stopped.
            if "stop-source-postgres" not in journal.value["steps"]:
                self.check_secret_absence()
                active = self.sql("source", "postgres", "SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND backend_type='client backend';")
                require(active.strip() == b"0", "database_writer_connections_present")
                require(self.sql("source", "postgres", "SELECT count(*) FROM pg_tablespace WHERE spcname NOT IN ('pg_default','pg_global');").strip() == b"0",
                        "custom_tablespaces_restore_not_in_contract")
            backup = self.backup_directory(operation)
            journal.step("create-backup-directory", lambda: private_directory(backup))
            databases = journal.step("freeze-database-catalog", lambda: {"databases": self.databases("source"),
                "catalog": self.catalog("source"), "roles_acl": self.role_acl_fingerprint("source"),
                'postgresql_physical': self.freeze_physical_cluster()})
            redis_snapshot = journal.step("freeze-redis-state", lambda: self.redis_snapshot("source", logical=True))
            require(redis_snapshot.get('format') == REDIS_LOGICAL_FORMAT,
                    'redis_backup_format_original_operation_changed')
            globals_file = backup / "globals.sql"
            journal.step("dump-globals", lambda: client.run(["exec", source["containers"]["postgres"],
                "pg_dumpall", "--globals-only", "-U", source["db_user"]], output=globals_file) or None)
            journal.step("dump-database-role-settings", lambda: self.sql("source", "postgres", SETTINGS_DUMP_SQL,
                output=backup / "database-settings.sql"))
            for database in databases["databases"]:
                journal.step("dump-" + database, lambda db=database: client.run(["exec", source["containers"]["postgres"],
                    "pg_dump", "-Fc", "--create", "-U", source["db_user"], "-d", db], output=backup / (db + ".dump")) or None)
            # An additional stopped physical old-image point; never downgrade an upgraded volume.
            journal.step("stop-source-postgres", lambda: client.run(["stop", "--time", "30", source["containers"]["postgres"]]) and None)
            journal.step("copy-physical-pg", lambda: client.run(["cp", source["containers"]["postgres"] + ":/var/lib/postgresql/data", str(backup / "postgres-physical")]) and None)
            require(client.inspect('container', source['containers']['postgres'])['State']['Running'] is False,
                    'physical_source_not_stopped_after_copy')
            journal.step("redis-save", lambda: require(json.loads(self.redis("source", ["SAVE"])) == "OK", "redis_save_failed"))
            journal.step("stop-source-redis", lambda: client.run(["stop", "--time", "30", source["containers"]["redis"]]) and None)
            journal.step("copy-redis", lambda: client.run(["cp", source["containers"]["redis"] + ":/data", str(backup / "redis")]) and None)
            if "docreader" in source["containers"]:
                journal.step("copy-docreader", lambda: client.run(["cp", source["containers"]["docreader"] + ":/tmp/docreader", str(backup / "docreader")]))
            journal.step("copy-files", lambda: copy_snapshot(Path(source["root"]) / "files", backup / "files") and None)
            for item in source["local_paths"]:
                journal.step("copy-local-" + item, lambda name=item: copy_snapshot(Path(source["root"]) / name, backup / "local" / name) and None)
            source_env = Path(source["root"]) / source.get("env_file", "config/weknora.env")
            journal.step("copy-deployment-env", lambda: shutil.copy2(no_links(source_env), backup / "deployment.env") and None)
            def finish():
                artifacts = inventory_tree(backup)
                receipt = {"schema_version": 2, "backup_strategy": PHYSICAL_BACKUP_STRATEGY,
                    'postgresql_physical': {**databases['postgresql_physical'], **self.physical_snapshot_files(backup)},
                    "operation_id": operation, "manifest_sha256": self.fingerprint,
                    "consistent": True, "writers": "source_app_stopped_network_internal_host_attested",
                    "source_images": source["images"], "databases": databases["databases"],
                    "catalog": databases["catalog"], "roles_acl": databases["roles_acl"], "artifacts": artifacts, "created_at": time.time(),
                    "redis_snapshot": redis_snapshot,
                    'redis_snapshot_format': REDIS_LOGICAL_FORMAT,
                    "source_left_stopped": True, "contains_synthetic_secrets": self.resource_synthetic() == "true"}
                if strategy.get('production_prelude') is not None:
                    receipt['production_snapshot'] = strategy['production_prelude']
                proof = {"status": "backed_up", "operation_id": operation, "manifest_sha256": self.fingerprint,
                         "backup_manifest_sha256": hashlib.sha256(canonical(receipt) + b"\n").hexdigest()}
                journal.prepare_backup_publication(proof)
                atomic_json(backup / "backup.json", receipt)
                return proof
            return journal.step("publish-backup", finish)

    def require_fresh_resources(self, slot):
        instance = self.manifest["instances"][slot]
        client = self.transport()
        # Listing IDs/names avoids treating an inspection transport error as absence.
        for argv, names in ((["ps", "-a", "--format", "{{.Names}}"], instance["containers"].values()),
                            (["volume", "ls", "--format", "{{.Name}}"], instance["volumes"].values()),
                            (["network", "ls", "--format", "{{.Name}}"], [instance["network"]])):
            existing = set(client.run(argv).decode().splitlines())
            require(not existing.intersection(names), "restore_target_resource_exists")
        root = Path(instance["root"])
        require(not root.exists(), "restore_target_directory_exists")
        for reference in instance["images"].values():
            client.inspect("image", reference)  # Never pull.
        return {"status": "fresh"}

    def restore(self, operation, backup_operation, slot):
        require(slot in ("old", "new"), "cannot_restore_source")
        backup, receipt = self.validate_backup(backup_operation)
        instance = self.manifest["instances"][slot]
        root, client = Path(instance["root"]), self.transport()
        with self.operation(operation) as journal:
            journal.step("fresh-target-" + slot, lambda: self.require_fresh_resources(slot))
            journal.step("create-root-" + slot, lambda: private_directory(root))
            journal.step("restore-files-" + slot, lambda: copy_snapshot(backup / "files", root / "files") and None)
            for item in instance["local_paths"]:
                journal.step("restore-local-" + slot + "-" + item,
                    lambda name=item: copy_snapshot(backup / "local" / name, root / name) and None)
            journal.step("restore-deployment-env-" + slot, lambda: self.restore_deployment_environment(backup, root, instance))
            # The one initial PG role already exists in the clean cluster. Restore all
            # its ALTER ROLE properties/password, omitting only its duplicate CREATE.
            # No permanent extra superuser is created in the recovered instance.
            bootstrap = instance["db_user"]
            def bootstrap_env():
                entries = env_values(root / instance.get("env_file", "config/weknora.env"))
                password = entries.get("DB_PASSWORD") or entries.get("S3_DB_PASSWORD")
                require(password and "\n" not in password and "\r" not in password, "synthetic_database_secret_missing")
                (root / "config/maintenance-postgres.env").write_text("POSTGRES_USER=" + bootstrap +
                    "\nPOSTGRES_DB=" + instance["db_name"] + "\nPOSTGRES_PASSWORD=" + password + "\n", encoding="utf-8")
                (root / "config/maintenance-redis.conf").write_text("appendonly yes\nrequirepass " +
                    json.dumps(entries.get("REDIS_PASSWORD", "")) + "\n", encoding="utf-8")
            journal.step("bootstrap-env-" + slot, bootstrap_env)
            compose = self.compose(slot)
            if self.physical_receipt(receipt) is not None:
                self.restore_physical_postgres(slot, backup, receipt, compose, journal)
            else:
                journal.step("start-postgres-" + slot, lambda: client.run(compose + ["up", "-d", "--pull", "never", "postgres"]) and None)
                self.wait_postgres(slot, user=bootstrap)
                def restore_globals():
                    raw = (backup / "globals.sql").read_bytes()
                    # pg_dumpall quotes mixed-case identifiers; match exactly one line.
                    quoted = '"' + bootstrap + '"'
                    candidates = [("CREATE ROLE " + spelling + ";").encode() for spelling in (bootstrap, quoted)]
                    lines = raw.splitlines(keepends=True)
                    matches = [line for line in lines if line.strip() in candidates]
                    require(len(matches) == 1, "bootstrap_role_not_unique_in_globals")
                    payload = b"".join(line for line in lines if line.strip() not in candidates)
                    return client.run(["exec", "-i", instance["containers"]["postgres"], "psql", "-X", "-q",
                        "-v", "ON_ERROR_STOP=1", "-U", bootstrap, "-d", "postgres"], data=payload)
                journal.step("restore-globals-" + slot, restore_globals)
                for database in receipt["databases"]:
                    def restore_db(db=database):
                        client.run(["cp", str(backup / (db + ".dump")), instance["containers"]["postgres"] + ":/tmp/maintenance.dump"])
                        client.run(["exec", instance["containers"]["postgres"], "pg_restore", "--exit-on-error", "--clean", "--if-exists",
                            "--create", "-U", bootstrap, "-d", "template1", "/tmp/maintenance.dump"])
                    journal.step("restore-db-" + slot + "-" + database, restore_db)
                journal.step("restore-database-role-settings-" + slot, lambda: client.run(["exec", "-i", instance["containers"]["postgres"],
                    "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-U", bootstrap, "-d", "postgres"],
                    data=(backup / "database-settings.sql").read_bytes()))
            # Create Redis stopped, copy all persistence (RDB + AOF directory), then start.
            journal.step("create-redis-" + slot, lambda: client.run(compose + ["create", "--pull", "never", "redis"]) and None)
            journal.step("restore-redis-" + slot, lambda: client.run(["cp", str(backup / "redis") + "/.", instance["containers"]["redis"] + ":/data"]) and None)
            journal.step("configure-redis-" + slot, lambda: client.run(["cp", str(root / "config/maintenance-redis.conf"),
                instance["containers"]["redis"] + ":/data/maintenance-redis.conf"]))
            journal.step("start-redis-" + slot, lambda: client.run(compose + ["up", "-d", "--pull", "never", "redis"]) and None)
            # App exists but cannot consume restored asynchronous queue until explicitly requested.
            journal.step("create-app-" + slot, lambda: client.run(compose + ["create", "--pull", "never", "app"]) and None)
            if "docreader" in instance["containers"]:
                journal.step("create-docreader-" + slot, lambda: client.run(compose + ["create", "--pull", "never", "docreader"]))
                journal.step("restore-docreader-" + slot, lambda: client.run(["cp", str(backup / "docreader") + "/.",
                    instance["containers"]["docreader"] + ":/tmp/docreader"]))
            self.inspect_instance(slot, require_stopped=True)
            self.verify_restore_catalog(slot, receipt)
            compare_redis(receipt["redis_snapshot"], self.redis_snapshot(slot, logical=self.receipt_uses_logical_redis(receipt)))
            return journal.step("restore-complete-" + slot, lambda: {"status": "restored", "slot": slot,
                "backup_operation": backup_operation, "app_stopped": True})

    def wait_postgres(self, slot, *, user=None):
        instance = self.manifest["instances"][slot]
        for attempt in range(30):
            try:
                self.transport().run(["exec", instance["containers"]["postgres"], "pg_isready",
                    '-h', '127.0.0.1', '-p', '5432', "-U", user or instance["db_user"]], timeout=5)
                return
            except MaintenanceError:
                if attempt == 29:
                    raise MaintenanceError("postgres_readiness_timeout") from None
                time.sleep(1)

    def migrate(self, operation, backup_operation):
        backup, receipt = self.validate_backup(backup_operation)
        physical = self.physical_receipt(receipt)
        extension_databases = physical['extension_databases'] if physical is not None else receipt['databases']
        client, instance = self.transport(), self.manifest["instances"]["new"]
        # Must prove an independent old restore, never reuse the source or new PG volume for rollback.
        self.inspect_instance("old")
        self.verify_restore_catalog('old', receipt)
        self.verify_physical_cluster('old', receipt)
        for reference in TARGET_IMAGES.values():
            client.inspect("image", reference)
        assets = self.migration_assets()
        with self.operation(operation) as journal:
            journal.step("stop-old-api-before-migration", lambda: self.stop_api("old"))
            self.inspect_instance("old", require_stopped=True)
            previous_start = journal.value["steps"].get("start-migrator")
            if previous_start and previous_start["status"] != "done":
                created = journal.value["steps"].get("create-migrator", {}).get("result", {})
                require(created.get("container_id"), "unknown_migrator_requires_original_create_receipt")
                journal.step("cleanup-migrator", lambda: self.stop_owned_migrator(created["container_id"],
                    instance["namespace"] + "-migrator", operation))
                raise MaintenanceError("original_step_unknown_do_not_replay")
            # After the first acknowledged switch, guard expects the target images on resume.
            started = "start-new-postgres" in journal.value["steps"]
            self.inspect_instance("new", upgraded=started, app_upgraded=False, require_stopped=True)
            redis_logical = self.receipt_uses_logical_redis(receipt)
            redis_before = journal.step("freeze-redis-before-migration", lambda: self.redis_snapshot("new", logical=redis_logical))
            journal.step("stop-new-postgres", lambda: client.run(["stop", "--time", "30", instance["containers"]["postgres"]]) and None)
            compose = self.compose("new", upgraded=True, migrate=False)
            journal.step("start-new-postgres", lambda: client.run(compose + ["up", "-d", "--pull", "never", "--force-recreate", "postgres"]) and None)
            self.wait_postgres("new")
            if physical is not None:
                # The copied PG17 cluster must retain its original identity on
                # the fixed target PG17 binary before any extension DDL.
                self.verify_physical_cluster('new', receipt, extension_steps=journal.value['steps'])
            # Read catalogs only before invoking any pg_search binary function.
            extension_catalog = self.catalog_databases('new', extension_databases)
            for database in extension_databases:
                installed = extension_catalog[database]
                for extension, version in TARGET["extensions"].items():
                    if extension not in installed:
                        continue
                    available = self.sql("new", database,
                        "SELECT count(*) FROM pg_available_extension_versions WHERE name='" + extension + "' AND version='" + version + "';")
                    require(available.strip() == b"1", "target_extension_binary_unavailable")
                    journal.step("upgrade-extension-" + database + "-" + extension,
                        lambda db=database, ext=extension, ver=version: self.sql("new", db,
                            'ALTER EXTENSION "' + ext + '" UPDATE TO \'' + ver + "';") and None)
            self.require_target_extensions(databases=extension_databases)
            name = instance["namespace"] + "-migrator"
            def migration_environment():
                values = env_values(Path(instance["root"]) / instance.get("env_file", "config/weknora.env"))
                password = values.get("DB_PASSWORD") or values.get("S3_DB_PASSWORD")
                require(password and not any(c in password for c in "\r\n"), "synthetic_database_secret_missing")
                env = Path(instance["root"]) / "config/maintenance-migrator.env"
                env.write_text("PGUSER=" + instance["db_user"] + "\nPGDATABASE=" + instance["db_name"] +
                               "\nPGPASSWORD=" + password + "\n", encoding="utf-8")
            journal.step("prepare-migrator-env", migration_environment)
            def create_migrator():
                # Dedicated official binary, no WeKnora entrypoint, Redis, files or workers.
                created = client.run(["create", "--name", name, "--pull", "never", "--network", instance["network"],
                    "--label", LABEL + "=" + instance["namespace"], "--label", SYNTHETIC + "=" + self.resource_synthetic(),
                    "--label", OPERATION_LABEL + "=" + operation, "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                    "--memory", "768m", "--cpus", "1", "--interactive", "--env-file",
                    str(Path(instance["root"]) / "config/maintenance-migrator.env"), "--read-only", "--entrypoint", "python3",
                    TARGET_IMAGES["app"], "-c", MIGRATOR_CODE]).decode().strip()
                require(re.fullmatch(r"[0-9a-f]{64}", created), "migrator_create_receipt_invalid")
                return {"container_id": created}
            created = journal.step("create-migrator", create_migrator)
            try:
                journal.step("start-migrator", lambda: client.run(["start", "-a", "-i", created["container_id"]],
                    data=canonical(assets), timeout=180))
                self.verify_migration_version()
            finally:
                # Preserve original start unknown. Reconcile only this exact owned ID,
                # then independently acknowledge its stop; never resend start.
                journal.step("cleanup-migrator", lambda: self.stop_owned_migrator(created["container_id"], name, operation))
                journal.step("migration-state-after-stop", self.migration_state)
                journal.step("redis-state-after-migration-stop", lambda: {"unchanged": compare_redis(redis_before, self.redis_snapshot("new", logical=redis_logical))})
            self.inspect_instance("new", upgraded=True, app_upgraded=False, require_stopped=True)
            self.require_target_extensions(databases=extension_databases)
            self.verify_physical_cluster('new', receipt, upgraded=True)
            return journal.step("migration-complete", lambda: {"status": "migrated", "release": TARGET["release"],
                "schema_version": 118, "dirty": False, "app_stopped": True})

    def stop_owned_migrator(self, identity, name, operation):
        info = self.transport().inspect("container", identity)
        instance = self.manifest["instances"]["new"]
        require(info["Id"] == identity and info.get("Name", "/" + name).lstrip("/") == name and
                info["Config"].get("Image") == TARGET_IMAGES["app"] and
                info["Config"].get("Labels", {}).get(LABEL) == instance["namespace"] and
                info["Config"].get("Labels", {}).get(SYNTHETIC) == self.resource_synthetic() and
                info["Config"].get("Labels", {}).get(OPERATION_LABEL) == operation and
                set(info["NetworkSettings"]["Networks"]) == {instance["network"]} and not info.get("Mounts"),
                "migrator_cleanup_identity_mismatch_may_still_be_running")
        if info["State"].get("Running"):
            self.transport().run(["stop", "--time", "30", identity])
        require(not self.transport().inspect("container", identity)["State"].get("Running"),
                "migrator_stop_unknown_may_still_be_running")
        return {"status": "stopped", "container_id": identity, "original_start_status_unchanged": True}

    def verify_migration_version(self):
        database = self.manifest["instances"]["new"]["db_name"]
        raw = self.sql("new", database, "SELECT version || ':' || dirty FROM schema_migrations;").strip()
        require(raw == b"118:false", "migration_dirty_stop_no_force" if raw.endswith(b":true") else "migration_118_not_reached")
        invalid = self.sql("new", database, "SELECT count(*) FROM pg_index WHERE NOT indisvalid OR NOT indisready;")
        require(invalid.strip() == b"0", "invalid_index_after_migration")

    def migration_state(self):
        database = self.manifest["instances"]["new"]["db_name"]
        raw = self.sql("new", database, "SELECT version || ':' || dirty FROM schema_migrations;").strip().decode()
        require(re.fullmatch(r"[0-9]+:(?:true|false)", raw), "migration_diagnostic_state_invalid")
        version, dirty = raw.split(":")
        return {"version": int(version), "dirty": dirty == "true", "original_start_acknowledgement_unchanged": True}

    def require_target_extensions(self, *, databases=None):
        catalog = self.catalog("new") if databases is None else self.catalog_databases('new', databases)
        db = self.manifest["instances"]["new"]["db_name"]
        require(all(catalog[db].get(name) == version for name, version in TARGET["extensions"].items()),
                "target_extensions_missing")
        for extensions in catalog.values():
            require(all(extensions.get(name, version) == version for name, version in TARGET["extensions"].items()),
                    "some_database_extensions_not_upgraded")
        # Only now may pg_search execute a binary function safely.
        for database, extensions in catalog.items():
            if "pg_search" in extensions:
                require(b"0.25.11" in self.sql("new", database, "SELECT paradedb.version_info();"),
                        "loaded_pg_search_binary_differs")
            if "vector" in extensions:
                distance = self.sql("new", database, "SELECT '[1,0]'::vector <-> '[0,1]'::vector;")
                try:
                    require(abs(float(distance.strip()) - 2 ** .5) < 1e-12, "loaded_vector_binary_failed")
                except ValueError:
                    raise MaintenanceError("loaded_vector_binary_failed") from None

    def verify(self, slot, backup_operation):
        require(slot in ("old", "new"), "invalid_verify_slot")
        backup, receipt = self.validate_backup(backup_operation)
        app_target = self.transport().inspect("container", self.manifest["instances"][slot]["containers"]["app"])["Config"]["Image"] == TARGET_IMAGES["app"]
        self.inspect_instance(slot, upgraded=slot == "new", app_upgraded=app_target, require_stopped=True)
        compare_redis(receipt["redis_snapshot"], self.redis_snapshot(slot, logical=self.receipt_uses_logical_redis(receipt)))
        if "docreader" in self.manifest["instances"][slot]["containers"]:
            raw = self.transport().run(["cp", self.manifest["instances"][slot]["containers"]["docreader"] + ":/tmp/docreader", "-"])
            require(tar_inventory(raw) == inventory_tree(backup / "docreader"), "restored_docreader_files_differ")
        require(self.role_acl_fingerprint(slot) == receipt["roles_acl"], "restored_roles_or_database_acl_differ")
        self.verify_physical_cluster(slot, receipt, upgraded=slot == 'new')
        root = Path(self.manifest["instances"][slot]["root"])
        self.verify_deployment_environment(backup, root, self.manifest["instances"][slot])
        require(inventory_tree(root / "files") == inventory_tree(backup / "files"), "restored_files_differ")
        # Every original configuration byte, including the application encryption key, stays identical.
        config = inventory_tree(backup / "local/config")
        for name, expected in config.items():
            if "config/" + name == self.manifest["instances"][slot].get("env_file", "config/weknora.env"):
                continue  # The separate environment verifier handles production Vault references.
            path = root / "config" / name
            require(path.is_file() and file_hash(path) == expected["sha256"], "restored_configuration_differs")
        for item in self.manifest["instances"][slot]["local_paths"]:
            if item == "config":
                continue
            require(inventory_tree(root / item) == inventory_tree(backup / "local" / item), "local_state_or_vault_differs")
        self.verify_restored_credentials(root)
        database = self.manifest["instances"][slot]["db_name"]
        migration = self.sql(slot, database, "SELECT version || ':' || dirty FROM schema_migrations;").strip()
        require(migration == (b"118:false" if slot == "new" else b"110:false"), "migration_version_or_dirty_invalid")
        if slot == "new":
            physical = self.physical_receipt(receipt)
            self.require_target_extensions(databases=physical['extension_databases'] if physical is not None else None)
        else:
            self.verify_restore_catalog(slot, receipt)
        # Native row identities/ACL/text and search probes are supplied by the fixture contract.
        probes = self.manifest.get("probes", [])
        require(probes and {p["kind"] for p in probes} >= {"identity", "acl", "body", "native_skill", "bm25_positive", "bm25_negative", "hnsw", "hnsw_index"},
                "fixture_read_search_probe_contract_missing")
        results = []
        for probe in probes:
            output = self.read_probe(slot, probe)
            require(hashlib.sha256(output).hexdigest() == probe["expected_sha256"], "fixture_probe_failed_" + probe["kind"])
            results.append({"kind": probe["kind"], "status": "passed"})
        return {"slot": slot, "status": "verified", "manifest_sha256": self.fingerprint, "backup_operation": backup_operation,
                "probes": results, "app_stopped": True, "model_calls": 0,
                "limits": "database_read_search_only_api_and_parser_not_verified"}

    def api_quiescence(self, slot, *, final_cutover=False):
        contract = self.manifest.get("api_probe", {})
        probes = contract.get("quiescence_probes", [])
        require({p.get("kind") for p in probes} >= {"native_async_pending", "scheduled_datasources", "cleanup_candidates"},
                "native_api_background_quiescence_contract_required")
        for probe in probes:
            require(self.read_probe(slot, probe).strip() == b"0", "native_api_background_work_not_empty")
        snapshot = self.redis_snapshot(slot)
        if final_cutover:
            # Asynq v0.26.0 global ZSET registration indexes are not tasks.
            # Keep snapshot bytes/comparison unchanged; only this exact typed
            # identity exception applies to the final empty-queue decision.
            registration_keys = {hashlib.sha1(key.encode()).hexdigest() for key in
                                 ('asynq:servers', 'asynq:workers', 'asynq:schedulers')}
            def blocks_cutover(row):
                if row.get('key') in registration_keys:
                    return row.get('kind') != 'zset'
                return bool(row.get('consumer_queue'))
            require(not any(blocks_cutover(row) for database in snapshot["databases"].values() for row in database["keys"]),
                    "real_restored_queue_not_drained_final_cutover_blocked")
        return snapshot

    def api_redis_name(self, slot):
        expected = self.manifest["instances"][slot]["namespace"] + "-api-redis"
        require(self.manifest.get("api_probe", {}).get("empty_redis_names", {}).get(slot) == expected,
                "explicit_empty_api_redis_resource_required")
        return expected

    def inspect_api_redis(self, slot):
        instance = self.manifest["instances"][slot]
        info = self.transport().inspect("container", self.api_redis_name(slot))
        require(info["Config"].get("Image") == instance["images"]["redis"] and
                info["Config"].get("Labels", {}).get(LABEL) == instance["namespace"] and
                info["Config"].get("Labels", {}).get(SYNTHETIC) == "true" and
                info["Config"].get("Labels", {}).get("org.huayang.maintenance.api") == "empty-redis-probe" and
                set(info["NetworkSettings"]["Networks"]) == {instance["network"]} and
                not info["HostConfig"].get("PortBindings") and all(m.get("Type") == "tmpfs" and m.get("Destination") == "/data" for m in info.get("Mounts", [])) and
                set(info["HostConfig"].get("Tmpfs", {})) == {"/data"}, "empty_api_redis_identity_mismatch")
        return info

    def api_redis_quiescence(self, slot):
        app = self.transport().inspect("container", self.manifest["instances"][slot]["containers"]["app"])
        selected = dict(value.split("=", 1) for value in app["Config"].get("Env", [])
                        if value.startswith(("REDIS_ADDR=", "REDIS_PASSWORD=")))
        require(selected == {"REDIS_ADDR": self.api_redis_name(slot) + ":6379", "REDIS_PASSWORD": ""},
                "actual_api_redis_configuration_changed")
        info = self.inspect_api_redis(slot)
        require(info["State"].get("Running") is True, "api_redis_not_running")
        snapshot = self.snapshot_redis(lambda argv: self.transport().run(
            ["exec", info["Id"], "redis-cli", "--json", *argv]))
        require(not any(row.get("consumer_queue") for database in snapshot["databases"].values() for row in database["keys"]),
                "actual_api_redis_queue_not_drained")
        return snapshot

    def ensure_api_redis(self, slot, journal, prefix):
        instance, client = self.manifest["instances"][slot], self.transport()
        name = self.api_redis_name(slot)
        def prepare():
            existing = set(client.run(["ps", "-a", "--format", "{{.Names}}"]).decode().splitlines())
            fresh = name not in existing
            if fresh:
                client.run(["create", "--name", name, "--pull", "never", "--network", instance["network"],
                    "--label", LABEL + "=" + instance["namespace"], "--label", SYNTHETIC + "=true",
                    "--label", "org.huayang.maintenance.api=empty-redis-probe", "--tmpfs", "/data", "--memory", "128m", "--cpus", ".25",
                    instance["images"]["redis"], "redis-server", "--save", "", "--appendonly", "no"])
            info = self.inspect_api_redis(slot)
            return {"container_id": info["Id"], "fresh": fresh}
        prepared = journal.step(prefix + "-empty-redis-create", prepare)
        try:
            journal.step(prefix + "-empty-redis-start", lambda: client.run(["start", prepared["container_id"]]))
        except Exception:
            info = self.inspect_api_redis(slot)
            require(info["Id"] == prepared["container_id"], "empty_api_redis_cleanup_id_changed")
            journal.step(prefix + "-empty-redis-cleanup-unknown", lambda: client.run(["stop", "--time", "10", info["Id"]]))
            raise
        for attempt in range(30):
            try:
                require(client.run(["exec", prepared["container_id"], "redis-cli", "PING"]).strip() == b"PONG", "empty_api_redis_not_ready")
                break
            except MaintenanceError:
                if attempt == 29:
                    raise
                time.sleep(.2)
        if prepared["fresh"]:
            require(client.run(["exec", prepared["container_id"], "redis-cli", "DBSIZE"]).strip() == b"0", "empty_api_redis_not_empty_at_first_start")
        return prepared

    def stop_api(self, slot):
        require(slot in ("old", "new"), "cannot_operate_source_api")
        instance = self.manifest["instances"][slot]
        existing = set(self.transport().run(["ps", "-a", "--format", "{{.Names}}"]).decode().splitlines())
        if instance["containers"]["app"] not in existing:
            return {"status": "not_created"}
        info = self.transport().inspect("container", instance["containers"]["app"])
        identity = info["Id"]
        require(info["Config"].get("Labels", {}).get(LABEL) == instance["namespace"] and
                info["Config"].get("Labels", {}).get(SYNTHETIC) == self.resource_synthetic() and
                info["Config"].get("Image") in (instance["images"]["app"], TARGET_IMAGES["app"]) and
                set(info["NetworkSettings"]["Networks"]) == {instance["network"]}, "api_stop_identity_not_owned")
        if info["State"].get("Running"):
            self.transport().run(["stop", "--time", "30", identity])
        require(not self.transport().inspect("container", identity)["State"].get("Running"), "api_stop_unknown")
        return {"status": "stopped", "container_id": identity}

    def start_api(self, slot, journal, prefix):
        self.api_quiescence(slot)
        self.ensure_api_redis(slot, journal, prefix)
        compose = self.compose(slot, upgraded=slot == "new", migrate=False, api=True)
        # No dirty recovery/migration, no gateway egress, no docreader worker. All
        # DB background candidates and actual restored Redis queues were gated empty.
        try:
            journal.step(prefix + "-start", lambda: self.transport().run(compose + ["up", "-d", "--pull", "never", "--force-recreate", "app"]))
        except Exception:
            journal.step(prefix + "-cleanup-unknown", lambda: self.stop_api(slot))
            raise
        self.inspect_instance(slot, upgraded=slot == "new", require_stopped=False)
        require(self.transport().inspect("container", self.manifest["instances"][slot]["containers"]["app"])["State"].get("Running"),
                "native_api_not_running")
        self.wait_api(slot)

    def wait_api(self, slot):
        from .knowledge import NoRedirect
        origin = self.native_origin(slot)
        opener = build_opener(ProxyHandler({}), NoRedirect())
        if self.manifest.get('scope') == 'isolated' and self.manifest.get('synthetic') is True and not getattr(self, '_formal_probe', False):
            from .weknora_isolated_http import IsolatedHttpOpener
            opener = IsolatedHttpOpener(self, slot)
        for attempt in range(60):
            try:
                with opener.open(Request(origin + "/health"), timeout=2) as response:
                    require(response.status == 200, "native_api_health_failed")
                break
            except Exception:
                if attempt == 59:
                    raise MaintenanceError("native_api_start_readiness_failed") from None
                time.sleep(1)

    def native_client(self, slot, *, write_probe=False):
        from .native_records import NativeRecordClient
        contract = self.manifest.get("api_probe", {})
        config = dict(contract.get("knowledge_config", {}))
        instance = self.manifest["instances"][slot]
        config["base_url"] = self.native_origin(slot)
        config["write_enabled"] = False
        permitted = {config.get("api_credential_id"), config.get("mcp_credential_id")}
        if write_probe:
            config["api_credential_id"] = contract.get("write_credential_id")
            permitted.add(config["api_credential_id"])
        require(None not in permitted and permitted.issubset(set(contract.get("credential_ids", []))), "native_api_selected_credentials_required")
        vault = self.runtime.vault()
        class SelectedVault:
            def api_secret(self, reference, *, actor=None):
                require(reference in permitted, "native_api_credential_outside_scope")
                record = vault.get(reference)
                require(record.get("enabled") is True and record.get("kind") == "api" and
                        str(record.get("service", "")).lower().startswith("weknora"), "native_api_credential_not_enabled")
                return vault.reveal(reference, actor="weknora-maintenance-native-read")
        client = NativeRecordClient(config, SelectedVault())
        if self.manifest.get('scope') == 'isolated' and self.manifest.get('synthetic') is True and not getattr(self, '_formal_probe', False):
            from .weknora_isolated_http import IsolatedHttpOpener
            client.opener = IsolatedHttpOpener(self, slot)
        return client

    def native_origin(self, slot):
        return "http://127.0.0.1:" + str(self.manifest["instances"][slot]["api_port"])

    def native_consumer_probe(self, slot):
        contract = self.manifest.get("api_probe", {})
        fixture = contract.get("fixture", {})
        require(fixture.get("knowledge_base_id") and fixture.get("knowledge_id") and fixture.get("body_sha256"),
                "native_api_fixture_contract_required")
        client = self.native_client(slot)
        require(client.base == self.native_origin(slot),
                "native_consumer_origin_drifted")
        client.connect()
        metadata = client.document_info(fixture["knowledge_id"])
        require(metadata.get("knowledge_base_id") == fixture["knowledge_base_id"], "native_api_document_scope_changed")
        original = client.read_all(fixture["knowledge_id"], limit=20, max_pages=10)
        require(original.get("complete") is True and original.get("knowledge_id") == fixture["knowledge_id"], "native_api_body_not_complete")
        content = "\n".join(chunk["content"] for chunk in original["chunks"])
        require(hashlib.sha256(content.encode()).hexdigest() == fixture["body_sha256"], "native_api_body_changed")
        positive = client.search(fixture["positive_query"], mode="keyword", knowledge_base_ids=[fixture["knowledge_base_id"]])
        negative = client.search(fixture["negative_query"], mode="keyword", knowledge_base_ids=[fixture["knowledge_base_id"]])
        require(any(row.get("knowledge_id") == fixture["knowledge_id"] for row in positive["results"]) and not negative["results"],
                "native_api_positive_negative_search_failed")
        originals = fixture.get("originals", [])
        require(isinstance(originals, list) and len(originals) <= 4, "native_api_original_fixture_bound_invalid")
        for original in originals:
            raw, receipt = client._original_bytes(original["knowledge_id"])
            require(receipt["knowledge_base_id"] == original["knowledge_base_id"] and
                    hashlib.sha256(raw).hexdigest() == original["sha256"], "native_api_original_download_changed")
        transport = ({'transport': client.opener.transport, 'actual_origin': 'http://127.0.0.1:8080',
            'logical_origin': client.base, 'container_id': client.opener.identity,
            'host_published_endpoint_verified': False} if getattr(client.opener, 'transport', None) ==
            'container_exec_loopback_http' else {})
        return {"status": "native_api_verified", "slot": slot, "consumer": "NativeRecordClient",
                "actual_origin": client.base, "knowledge_id": fixture["knowledge_id"], "body_sha256": fixture["body_sha256"],
                "direct_model_calls": 0, "backend_model_usage_verified": False, "maintenance_window_business_writes": "closed", **transport}

    def api_write_probe(self, operation):
        """One explicitly scoped synthetic draft and its original-ID cleanup."""
        from .knowledge import identifier, KnowledgeError
        self.require_isolated()
        active = read_json(self.root / "active-instance.json")
        require(active.get("manifest_sha256") == self.fingerprint and active.get("read_only") is True,
                "maintenance_write_window_not_closed")
        slot = active["slot"]
        require(slot in ("old", "new"), "active_api_slot_outside_restore_scope")
        self.api_quiescence(slot, final_cutover=True)
        fixture = self.manifest["api_probe"]["fixture"]
        kb = identifier(fixture["knowledge_base_id"])
        title = "maintenance-synthetic-" + operation
        client = self.native_client(slot, write_probe=True)
        with self.operation(operation) as journal:
            context = {"slot": slot, "knowledge_base_id": kb, "title": title, "backup_operation": active["backup_operation"]}
            require(journal.step("synthetic-probe-context", lambda: context) == context, "synthetic_probe_context_changed")
            def create():
                payload = {"title": title, "content": "本轮隔离维护的短合成草稿。", "status": "draft", "channel": "web",
                    "process_config": {"summary_enabled": False, "enable_multimodel": False, "graph_enabled": False,
                        "question_generation_config": {"enabled": False}}}
                raw, _ = client._request(client.base + "/api/v1/knowledge-bases/" + kb + "/knowledge/manual",
                    method="POST", mutation=True, body=payload)
                result = json.loads(raw)
                require(result.get("success") is True and result.get("data", {}).get("knowledge_base_id") == kb,
                        "synthetic_draft_response_scope_unknown")
                return {"knowledge_id": identifier(result["data"]["id"]), "knowledge_base_id": kb, "title": title}
            created = journal.step("create-synthetic-draft", create)
            require(created.get("knowledge_base_id") == kb and created.get("title") == title, "synthetic_draft_receipt_scope_changed")
            deletion = journal.value["steps"].get("delete-synthetic-draft")
            if deletion is None:
                metadata = client.document_info(created["knowledge_id"])
                require(metadata.get("knowledge_base_id") == kb and metadata.get("title") == title,
                        "synthetic_draft_readback_failed")
                # Exact original-ID deletion; never a library-wide clear or replay on unknown.
                journal.step("delete-synthetic-draft", lambda: client._request(client.base + "/api/v1/knowledge/" +
                    created["knowledge_id"], method="DELETE", mutation=True)[0])
            deleted = False
            for attempt in range(30):
                try:
                    client.document_info(created["knowledge_id"])
                except KnowledgeError as error:
                    if error.http_status == 404:
                        deleted = True
                        break
                    raise MaintenanceError("synthetic_draft_delete_readback_unknown") from None
                time.sleep(.2)
            require(deleted, "synthetic_draft_delete_not_confirmed")
            backup, _ = self.validate_backup(active["backup_operation"])
            cleaned = False
            for attempt in range(30):
                try:
                    self.api_quiescence(slot, final_cutover=True)
                    self.api_redis_quiescence(slot)
                    require(inventory_tree(Path(self.manifest["instances"][slot]["root"]) / "files") ==
                            inventory_tree(backup / "files"), "synthetic_draft_files_cleanup_pending")
                    cleaned = True
                    break
                except MaintenanceError:
                    if attempt == 29:
                        break
                    time.sleep(.5)
            require(cleaned, "synthetic_draft_cleanup_not_complete_keep_original_receipts")
            self.native_consumer_probe(slot)
            delete_unknown = journal.value["steps"]["delete-synthetic-draft"]["status"] != "done"
            return journal.step("synthetic-write-cleanup-verified", lambda: {"status": "cleanup_verified_original_delete_unknown" if delete_unknown else "scoped_draft_write_read_cleanup_verified",
                "slot": slot, "knowledge_id": created["knowledge_id"], "knowledge_base_id": kb,
                "original_delete_unknown_preserved": delete_unknown, "api_redis_queue_drained_verified": True,
                "real_restored_redis_consumption_verified": False, "business_write_window": "closed",
                "direct_model_calls": 0, "backend_model_usage_verified": False})

    def api_read_probe(self, operation, backup_operation, slot):
        require(slot in ("old", "new"), "invalid_api_probe_slot")
        with self.operation(operation) as journal:
            journal.step("stop-api-before-read-probe", lambda: self.stop_api(slot))
            self.verify(slot, backup_operation)
            before = self.redis_snapshot(slot)
            try:
                self.start_api(slot, journal, "api-read-probe")
                result = self.native_consumer_probe(slot)
            finally:
                journal.step("stop-api-after-read-probe", lambda: self.stop_api(slot))
            compare_redis(before, self.redis_snapshot(slot))
            return journal.step("api-read-probe-verified", lambda: {**result,
                "restored_queue_consumption_verified": False, "restored_redis_unchanged": True,
                "api_uses_separate_empty_redis": True, "active_pointer_changed": False})

    def pointer(self, operation, backup_operation, *, rollback=False, initialize_old=False):
        self.require_isolated()
        slot = "old" if rollback or initialize_old else "new"
        with self.operation(operation) as journal:
            require("failure-recovery" not in journal.value["steps"], "failed_switch_preserved_use_new_operation")
            # This pointer is owned only by the rehearsal. No production consumer reads it.
            path = inside(self.root / "active-instance.json", self.root)
            previous = None
            if path.exists():
                previous = read_json(path)
                require(previous["manifest_sha256"] == self.fingerprint and previous["backup_operation"] == backup_operation,
                        "active_pointer_identity_changed")
                require(previous.get("read_only") is True, "post_cutover_writes_require_delta_recovery")
                require(previous.get("slot") in ("old", "new") and previous.get("instance_namespace") ==
                        self.manifest["instances"][previous["slot"]]["namespace"], "active_pointer_instance_changed")
            else:
                require(initialize_old, "activate_old_restore_before_cutover")
            previous_slot = previous["slot"] if previous else None
            try:
                journal.step("stop-old-api", lambda: self.stop_api("old"))
                journal.step("stop-new-api", lambda: self.stop_api("new"))
                verified = self.verify(slot, backup_operation)
                if slot == "new":
                    self.verify("old", backup_operation)
                self.api_quiescence(slot, final_cutover=True)
                self.start_api(slot, journal, "selected-api")
                native = self.native_consumer_probe(slot)
                def switch():
                    value = {"slot": slot, "instance_namespace": self.manifest["instances"][slot]["namespace"],
                        "manifest_sha256": self.fingerprint, "backup_operation": backup_operation, "read_only": True,
                        "operation_id": operation, "verified": verified["status"], "native_api": native}
                    atomic_json(path, value)
                    require(read_json(path) == value, "active_pointer_readback_failed")
                    return {"status": "activated_old" if initialize_old else "rolled_back" if rollback else "cut_over", "slot": slot, "read_only": True}
                return journal.step("activate-old-pointer" if initialize_old else "rollback-pointer" if rollback else "cutover-pointer", switch)
            except Exception:
                journal.step("stop-failed-selected-api", lambda: self.stop_api(slot))
                if previous_slot:
                    current = read_json(path)
                    require(current == previous or (current.get("operation_id") == operation and
                            current.get("manifest_sha256") == self.fingerprint and current.get("backup_operation") == backup_operation),
                            "failed_switch_pointer_changed_externally")
                    self.verify(previous_slot, backup_operation)
                    self.api_quiescence(previous_slot, final_cutover=True)
                    self.start_api(previous_slot, journal, "recover-previous-api")
                    self.native_consumer_probe(previous_slot)
                    atomic_json(path, previous)
                    require(read_json(path) == previous, "failed_switch_previous_pointer_not_restored")
                    journal.step("failure-recovery", lambda: {"status": "previous_native_api_restored", "slot": previous_slot})
                raise

    def read_active(self):
        self.require_isolated()
        value = read_json(self.root / "active-instance.json")
        require(value.get("manifest_sha256") == self.fingerprint and value.get("read_only") is True,
                "active_pointer_identity_changed")
        require(value.get("slot") in ("old", "new"), "active_api_slot_outside_restore_scope")
        self.validate_backup(value["backup_operation"])
        verified = self.native_consumer_probe(value["slot"])
        return {"active_slot": value["slot"], "status": "native_api_read_verified", "verified": verified}

    def status(self, operation):
        self.require_isolated()
        require(re.fullmatch(r"[a-z0-9][a-z0-9-]{7,79}", operation), "invalid_operation_id")
        path = inside(self.root / "operations" / (operation + ".json"), self.root)
        value = read_json(path)
        require(value["fingerprint"] == self.fingerprint and value["operation_id"] == operation, "operation_identity_conflict")
        return {"operation_id": operation, "steps": {k: v["status"] for k, v in value["steps"].items()},
                "migration_diagnostics": {key: value["steps"][key].get("result") for key in
                    ("migration-state-after-stop", "redis-state-after-migration-stop")
                    if value["steps"].get(key, {}).get("status") == "done"},
                "recovery": "done_steps_reused_unknown_steps_require_original_evidence_no_resend"}

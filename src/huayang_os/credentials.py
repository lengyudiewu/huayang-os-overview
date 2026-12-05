"""Encrypted credential custody. Provider URLs and model names belong to LiteLLM."""

from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
import uuid

from cryptography.fernet import Fernet, InvalidToken


class CredentialError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class Vault:
    """One encrypted authority; public reads never return secret values."""

    def __init__(self, directory, key_file, *, initialize=False):
        self.directory = Path(directory)
        self.path = self.directory / "credentials.sqlite3"
        key_file = Path(key_file)
        if initialize:
            self.directory.mkdir(parents=True, exist_ok=True)
            if self.path.exists() and not key_file.exists():
                raise CredentialError("凭证主密钥缺失，请恢复原密钥", 503)
            if not key_file.exists():
                with key_file.open("xb") as stream:
                    stream.write(Fernet.generate_key())
        self.cipher = Fernet(key_file.read_bytes())
        if initialize:
            with closing(self.connect()) as db, db:
                db.execute("CREATE TABLE IF NOT EXISTS credentials (id TEXT PRIMARY KEY, version INTEGER NOT NULL, body BLOB NOT NULL)")
                db.execute("CREATE TABLE IF NOT EXISTS audit (at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, credential_id TEXT NOT NULL)")
        elif not self.path.is_file():
            raise CredentialError("凭证库不存在", 503)
        # Validate before accepting any writes: a valid Fernet key from a different
        # installation must never produce a database containing mixed-key records.
        try:
            with closing(self.connect()) as db:
                for row in db.execute("SELECT body FROM credentials"):
                    self.cipher.decrypt(row[0])
        except InvalidToken:
            raise CredentialError("凭证库与主密钥不匹配，请恢复对应原密钥", 503) from None

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def _decode(self, row):
        if row is None:
            raise CredentialError("凭证不存在", 404)
        body = json.loads(self.cipher.decrypt(row[2]))
        return {**body, "id": row[0], "version": row[1]}

    @staticmethod
    def public(record):
        return {key: value for key, value in record.items() if key != "secret"}

    def _get(self, db, identifier):
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", identifier):
            raise CredentialError("凭证标识无效")
        return self._decode(db.execute("SELECT id, version, body FROM credentials WHERE id=?", (identifier,)).fetchone())

    def list(self, *, include_usage=False):
        with closing(self.connect()) as db:
            if not include_usage:
                return [self.public(self._decode(row)) for row in db.execute("SELECT id, version, body FROM credentials ORDER BY id")]
            # The audit records successful secret reads, including manual reveals.
            # A single statement keeps the credentials and their counts in one snapshot.
            rows = db.execute("""
                SELECT c.id, c.version, c.body, COALESCE(usage.reads, 0), usage.last_used_at, label.action
                FROM credentials AS c
                LEFT JOIN (
                    SELECT credential_id, COUNT(*) AS reads, MAX(at) AS last_used_at
                    FROM audit WHERE action IN ('reveal', 'model-consume', 'api-consume')
                    GROUP BY credential_id
                ) AS usage ON usage.credential_id = c.id
                LEFT JOIN (
                    SELECT credential_id, MAX(rowid) AS latest FROM audit
                    WHERE action IN ('temporary-tag', 'temporary-clear') GROUP BY credential_id
                ) AS tags ON tags.credential_id = c.id
                LEFT JOIN audit AS label ON label.rowid = tags.latest
                ORDER BY c.id
            """).fetchall()
        return [dict(self.public(self._decode(row)), usage_count=row[3], last_used_at=row[4],
                     temporary=row[5] == 'temporary-tag') for row in rows]

    def get(self, identifier):
        with closing(self.connect()) as db:
            return self.public(self._get(db, identifier))

    @staticmethod
    def _audit(db, actor, action, identifier):
        db.execute("INSERT INTO audit VALUES (?, ?, ?, ?)",
                   (datetime.now(timezone.utc).isoformat(), actor, action, identifier))

    def reveal(self, identifier, *, actor):
        with closing(self.connect()) as db, db:
            secret = self._get(db, identifier)["secret"]
            self._audit(db, actor, "reveal", identifier)
            return secret

    @staticmethod
    def _validate_consumer_actor(actor):
        if (
            not isinstance(actor, str)
            or not 1 <= len(actor) <= 200
            or not actor.strip()
            or re.search(r"[\x00-\x1f\x7f-\x9f]", actor)
        ):
            raise CredentialError("凭证消费审计主体无效")

    def model_secret(self, identifier, *, actor="model-service"):
        self._validate_consumer_actor(actor)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            record = self._get(db, identifier)
            if not record["enabled"] or record["kind"] != "model_api" or record.get("usage") == "coding":
                raise CredentialError("此凭证不可用于模型服务", 409)
            self._audit(db, actor, "model-consume", identifier)
            return record["secret"]

    def api_secret(self, identifier, *, actor="api-service"):
        """Resolve a currently enabled API credential without caching its value."""
        self._validate_consumer_actor(actor)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            record = self._get(db, identifier)
            if not record["enabled"] or record["kind"] != "api":
                raise CredentialError("此凭证不可用于 API 接入", 409)
            self._audit(db, actor, "api-consume", identifier)
            return record["secret"]

    def authorize_model_service(self, identifier, *, actor, expected_version):
        """Local administration after explicit approval; never exposed by the UI API."""
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            record = self._get(db, identifier)
            if type(expected_version) is not int or record["version"] != expected_version:
                raise CredentialError("凭证已被修改，请刷新后再保存", 409)
            if record["kind"] != "model_api":
                raise CredentialError("只有模型API凭证可授权模型服务", 409)
            if record.get("usage") != "coding":
                return self.public(record)
            version = record.pop("version") + 1
            record.pop("id")
            record["usage"] = "general"
            db.execute("UPDATE credentials SET version=?, body=? WHERE id=?",
                       (version, self.cipher.encrypt(json.dumps(record, ensure_ascii=False).encode()), identifier))
            self._audit(db, actor, "authorize-model-service", identifier)
            return self.public({**record, "id": identifier, "version": version})

    def save(self, values, *, identifier=None, actor, expected_version=None):
        allowed = {"name", "kind", "service", "address", "account", "notes", "secret", "enabled", "temporary"}
        if not isinstance(values, dict) or set(values) - allowed:
            raise CredentialError("凭证字段无效")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            old = self._get(db, identifier) if identifier else None
            if old and (type(expected_version) is not int or old["version"] != expected_version):
                raise CredentialError("凭证已被修改，请刷新后再保存", 409)
            identifier = identifier or "cred_" + uuid.uuid4().hex
            label = {}
            if "temporary" in values:
                temporary = values["temporary"]
                if type(temporary) is not bool:
                    raise CredentialError("临时标记无效")
                self._audit(db, actor, "temporary-tag" if temporary else "temporary-clear", identifier)
                label["temporary"] = temporary
                if old and values.keys() == label.keys():
                    return self.public(old) | label
            record = {key: values.get(key, old.get(key, "") if old else "")
                      for key in ("name", "kind", "service", "address", "account", "notes")}
            for key, limit in (("name", 100), ("kind", 20), ("service", 100), ("address", 300), ("account", 150), ("notes", 500)):
                if not isinstance(record[key], str) or len(record[key]) > limit:
                    raise CredentialError("凭证内容格式或长度无效")
                record[key] = record[key].strip()
            if not record["name"] or record["kind"] not in ("model_api", "api", "website", "application"):
                raise CredentialError("请填写名称并选择凭证类型")
            if record["kind"] in ("model_api", "api"):
                record["address"] = record["account"] = ""
            secret = values.get("secret") or (old["secret"] if old else "")
            if not isinstance(secret, str) or not secret or len(secret) > 16384:
                raise CredentialError("请填写有效的密钥或密码")
            enabled = values.get("enabled", old["enabled"] if old else True)
            if type(enabled) is not bool:
                raise CredentialError("启用选项无效")
            record.update(secret=secret, enabled=enabled, usage=old.get("usage", "general") if old else "general")
            if old and label and all(old.get(key) == value for key, value in record.items()):
                return self.public(old) | label
            version = old["version"] + 1 if old else 1
            encrypted = self.cipher.encrypt(json.dumps(record, ensure_ascii=False).encode())
            db.execute("INSERT INTO credentials VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET version=excluded.version, body=excluded.body",
                       (identifier, version, encrypted))
            self._audit(db, actor, "update" if old else "create", identifier)
            return self.public({**record, "id": identifier, "version": version}) | label

    def import_once(self, identifier, values, *, usage="general"):
        """Explicit deployment import; retries never overwrite an edited credential."""
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM credentials WHERE id=?", (identifier,)).fetchone():
                return self.public(self._get(db, identifier))
            if usage not in ("general", "coding"):
                raise CredentialError("凭证用途无效")
            record = {"kind": "model_api", "service": "", "address": "", "account": "", "notes": "", "enabled": True,
                      **values, "usage": usage}
            if not record.get("name") or not isinstance(record.get("secret"), str) or not record["secret"]:
                raise CredentialError("导入内容无效")
            db.execute("INSERT INTO credentials VALUES (?, 1, ?)",
                       (identifier, self.cipher.encrypt(json.dumps(record, ensure_ascii=False).encode())))
            self._audit(db, "local-setup", "import", identifier)
            return self.public({**record, "id": identifier, "version": 1})

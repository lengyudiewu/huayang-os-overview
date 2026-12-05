"""One-time private setup and explicitly scoped imports; never calls a model."""

import argparse
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from cryptography.fernet import Fernet
from huayang_os.config import RuntimeConfig
from huayang_os.credentials import Vault

# Kept as a derived alias for existing read-only callers, never a second default.
WORK = RuntimeConfig.load(ROOT).work_root


def read_env(path):
    return {key: value for line in Path(path).read_text(encoding="utf-8-sig").splitlines()
            if line and not line.startswith("#") and "=" in line for key, value in [line.split("=", 1)]}


def write_once(path, values):
    if path.exists():
        return read_env(path)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write("".join(f"{key}={value}\n" for key, value in values.items()))
        stream.flush()
        os.fsync(stream.fileno())
    return values


def prepare(runtime=None):
    runtime = runtime or RuntimeConfig.load(ROOT)
    work = runtime.work_root
    config = work / "config"
    if os.name != "nt":
        raise SystemExit("This deployment preparation expects the current Windows host.")
    powershell = shutil.which("pwsh")
    if not powershell:
        raise SystemExit("PowerShell 7 is required to prepare and verify private directory permissions.")
    credential_dir = work / "credentials"
    credential_dir.mkdir(exist_ok=True)
    # Set an exact ACL before creating private keys or databases.
    for directory in (config, credential_dir):
        script = """param([string]$Path)
$ErrorActionPreference='Stop'
$who=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
$directory=[System.IO.DirectoryInfo]::new($Path)
# Persist only changed access rules; do not request audit-policy privileges.
$acl=[System.IO.FileSystemAclExtensions]::GetAccessControl($directory,[System.Security.AccessControl.AccessControlSections]::Access)
$acl.SetAccessRuleProtection($true,$false)
foreach($rule in @($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))){
 $acl.RemoveAccessRuleSpecific($rule)
}
foreach($sid in @($who,[System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))){
 $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
[System.IO.FileSystemAclExtensions]::SetAccessControl($directory,$acl)
$checked=[System.IO.FileSystemAclExtensions]::GetAccessControl($directory,[System.Security.AccessControl.AccessControlSections]::Access)
$allowed=@($who.Value,'S-1-5-18','S-1-5-32-544')
$rules=@($checked.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]) | Where-Object AccessControlType -EQ 'Allow')
if(-not $checked.AreAccessRulesProtected -or $rules.Count -ne 3 -or @($rules | Where-Object { $_.IdentityReference.Value -notin $allowed }).Count){
 throw 'Private directory ACL readback failed.'
}
"""
        import base64
        command = "& {" + script + "} -Path '" + str(directory).replace("'", "''") + "'"
        result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-EncodedCommand",
                                 base64.b64encode(command.encode("utf-16le")).decode()], capture_output=True, timeout=30)
        if result.returncode:
            raise SystemExit("Private directory ACL could not be applied.")
    existing_db = work / "credentials" / "credentials.sqlite3"
    if existing_db.exists() and not (config / "gateway.env").exists():
        raise SystemExit("Existing credentials found without gateway configuration; restore it before continuing.")
    gateway = write_once(config / "gateway.env", {
        "LITELLM_MASTER_KEY": "sk-" + secrets.token_hex(32),
        "LITELLM_SALT_KEY": secrets.token_hex(32),
        "LITELLM_DB_PASSWORD": secrets.token_hex(32),
        "UI_USERNAME": "admin", "UI_PASSWORD": secrets.token_urlsafe(24)})
    if "DATABASE_URL" not in gateway:
        with (config / "gateway.env").open("a", encoding="utf-8") as stream:
            stream.write("DATABASE_URL=postgresql://huayang_litellm:" + gateway["LITELLM_DB_PASSWORD"] + "@postgres:5432/huayang_litellm\n")
    if "HUAYANG_RESOLVE_TOKEN" not in gateway:
        gateway["HUAYANG_RESOLVE_TOKEN"] = secrets.token_hex(32)
        with (config / "gateway.env").open("a", encoding="utf-8") as stream:
            stream.write("HUAYANG_RESOLVE_TOKEN=" + gateway["HUAYANG_RESOLVE_TOKEN"] + "\n")
    bench_file = config / "workbench.env"
    bench = write_once(bench_file, {"LITELLM_MASTER_KEY": gateway["LITELLM_MASTER_KEY"], "HUAYANG_RESOLVE_TOKEN": gateway["HUAYANG_RESOLVE_TOKEN"]})
    if "HUAYANG_RESOLVE_TOKEN" not in bench:
        with bench_file.open("a", encoding="utf-8") as stream:
            stream.write("HUAYANG_RESOLVE_TOKEN=" + gateway["HUAYANG_RESOLVE_TOKEN"] + "\n")
    vault = Vault(credential_dir, config / "credentials.key", initialize=True)
    vault.import_once("litellm-admin", {"name": "LiteLLM 管理后台", "kind": "application", "account": "admin",
                      "address": runtime.url("gateway") + "/ui", "service": "LiteLLM", "secret": gateway["UI_PASSWORD"]})
    original = (ROOT / "upstream/weknora/frontend/nginx.conf").read_text(encoding="utf-8")
    marker = "    server_name localhost;"
    if original.count(marker) != 1:
        raise SystemExit("Pinned frontend template structure changed.")
    (config / "frontend.conf.template").write_text(original.replace(marker, marker + "\n    include /etc/nginx/workbench.conf;"), encoding="utf-8")
    print("Private configuration initialized or preserved; no model requests made.")


def prepare_database(runtime=None):
    runtime = runtime or RuntimeConfig.load(ROOT)
    values = read_env(runtime.work_root / "config/gateway.env")
    password = values["LITELLM_DB_PASSWORD"]
    if len(password) != 64 or any(c not in "0123456789abcdef" for c in password):
        raise SystemExit("Unexpected database password format.")
    # Secrets travel through stdin, never Docker arguments or stdout.
    sql = "SET log_statement='none'; SET log_min_duration_statement=-1;\n"
    sql += "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='huayang_litellm') THEN CREATE ROLE huayang_litellm LOGIN PASSWORD '" + password + "'; END IF; END $$;\n"
    sql += "SELECT 'CREATE DATABASE huayang_litellm OWNER huayang_litellm' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='huayang_litellm')\\gexec\n"
    command = ["docker.exe", "--host", runtime.docker_host, "exec", "-i", "huayang-os-postgres", "sh", "-c", 'exec psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"']
    result = subprocess.run(command, input=sql.encode(), capture_output=True,
                            env=runtime.docker_environment(), timeout=30)
    if result.returncode:
        raise SystemExit("LiteLLM database preparation failed; provider secrets were not sent.")
    print("Dedicated LiteLLM database and login prepared; WeKnora data unchanged.")


def unprotect(value):
    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_byte))]
    buffer = ctypes.create_string_buffer(value)
    source = Blob(len(value), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte)))
    target = Blob()
    if not ctypes.WinDLL("crypt32", use_last_error=True).CryptUnprotectData(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target)):
        raise SystemExit("The old vault could not be unlocked on this host.")
    try:
        return ctypes.string_at(target.data, target.size)
    finally:
        ctypes.WinDLL("kernel32").LocalFree(target.data)


def migrate_selected(runtime=None):
    runtime = runtime or RuntimeConfig.load(ROOT)
    work = runtime.work_root
    vault = runtime.vault()
    source = Path(r"D:\照微\data\center\private")
    cipher = Fernet(unprotect((source / "key.local").read_bytes()))
    db = sqlite3.connect((source / "vault.sqlite3").as_uri() + "?mode=ro", uri=True)
    try:
        db.execute("PRAGMA query_only=ON")
        for identifier, old_id, name, usage in (
            ("deepseek", "cred_58af646afa5741ddb2c81e574b548b43", "DeepSeek", "general"),
            ("mimo", "cred_496599cc543b47d6bab65e4f03a1d576", "MiMo", "coding")):
            row = db.execute("SELECT body FROM entries WHERE id=?", (old_id,)).fetchone()
            if not row:
                raise SystemExit("A selected source credential is missing.")
            old = json.loads(cipher.decrypt(row[0]))
            key = old.get("secrets", {}).get("api_key")
            if not isinstance(key, str) or not key:
                raise SystemExit("A selected credential has no API key.")
            vault.import_once(identifier, {"name": name, "service": name, "secret": key,
                              "notes": "编程套餐" if usage == "coding" else ""}, usage=usage)
            if vault.reveal(identifier, actor="local-import-check") != key:
                raise SystemExit("A destination credential differs; existing edits were preserved.")
    finally:
        db.close()
    bailian_file = work / "config/bailian.env"
    if bailian_file.exists():
        key = read_env(bailian_file)["DASHSCOPE_API_KEY"]
        vault.import_once("bailian", {"name": "阿里云百炼", "service": "阿里云百炼", "secret": key})
        if vault.reveal("bailian", actor="local-import-check") != key:
            raise SystemExit("Bailian destination differs; temporary source preserved.")
        # Keep the previous private input as a recovery-only file, not a second active config.
        destination = work / "credentials/bailian-import.original.env"
        if destination.exists():
            raise SystemExit("Recovery-only input already exists; both files preserved for inspection.")
        bailian_file.rename(destination)
    print("Three selected provider credentials imported and compared locally. MiMo remains coding-only. No external calls.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["init", "database", "import"])
    args = parser.parse_args()
    {"init": prepare, "database": prepare_database, "import": migrate_selected}[args.action]()

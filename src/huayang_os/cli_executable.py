"""Discover an existing signed Codex CLI; never install or pin an updater hash."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

from .cli_executor import real_path


def verify_codex(path):
    if os.name != 'nt':
        raise ValueError('Signed host Codex discovery requires Windows verification')
    found_shell=shutil.which('pwsh.exe')
    shell=real_path(found_shell) if found_shell else Path(os.environ['SYSTEMROOT'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
    script=("$ErrorActionPreference='Stop'; $p=[Console]::In.ReadToEnd(); $s=Get-AuthenticodeSignature -LiteralPath $p; "
            "@{status=[string]$s.Status;signer=[string]$s.SignerCertificate.Subject}|ConvertTo-Json -Compress")
    signature_env={key:value for key,value in os.environ.items() if key.upper()!='PSMODULEPATH'}
    result=subprocess.run([str(shell),'-NoProfile','-NonInteractive','-Command',script],input=str(path),env=signature_env,
                          text=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,check=True,
                          creationflags=subprocess.CREATE_NO_WINDOW)
    signature=json.loads(result.stdout)
    if signature.get('status')!='Valid' or not re.search(r'(?:^|,\s*)O="?OpenAI OpCo, LLC"?(?:,|$)',signature.get('signer','')):
        raise ValueError('Existing Codex signature is not verified OpenAI')
    version=subprocess.run([str(path),'--version'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                           timeout=10,check=True,creationflags=subprocess.CREATE_NO_WINDOW).stdout.decode('utf8').strip()
    if not re.fullmatch(r'codex-cli [0-9][A-Za-z0-9.+-]{0,99}',version):
        raise ValueError('Existing Codex version is not verified')
    return {'version':version,'signer':signature['signer']}


def resolve_codex_executable(configured, *, discover=shutil.which, bin_root=None, verify=verify_codex):
    configured=real_path(configured)
    if configured.is_file():
        candidates=[configured]
    else:
        local_app=os.environ.get('LOCALAPPDATA','')
        if bin_root is None and not Path(local_app).is_absolute():
            raise ValueError('Existing Codex home directory is not configured')
        root=real_path(bin_root if bin_root is not None else Path(local_app)/'OpenAI/Codex/bin')
        candidates=[]
        found=discover('codex.exe')
        if found:
            actual=real_path(found)
            if actual.name.lower()=='codex.exe' and actual.parent.parent==root:candidates.append(actual)
        if root.is_dir():
            children=sorted(root.iterdir(),key=lambda p:p.stat().st_mtime_ns,reverse=True)[:8]
            for child in children:
                if child.is_dir() and not child.is_symlink():
                    actual=real_path(child/'codex.exe')
                    if actual.is_file() and actual not in candidates:candidates.append(actual)
    errors=[]
    for candidate in candidates:
        try:
            before=hashlib.sha256(candidate.read_bytes()).hexdigest()
            receipt=verify(candidate)
            if hashlib.sha256(candidate.read_bytes()).hexdigest()!=before:
                raise ValueError('Existing Codex changed during executable verification')
            return {'path':candidate,'sha256':before,**receipt}
        except (OSError,ValueError,subprocess.SubprocessError) as exc:
            if configured.is_file():raise ValueError('Configured Codex executable is not verified') from exc
            errors.append(type(exc).__name__)
    if candidates:raise ValueError('No existing Codex executable passed signature and version verification')
    raise ValueError('Configured Codex executable is missing')

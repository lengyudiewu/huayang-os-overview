# Run the local checks

Use Python 3.11 or later. In a project-local environment, install the pinned dependencies with pip and point Python to the source directory. Run the commands from the repository root.

## PowerShell

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
New-Item -ItemType Directory -Force .build | Out-Null
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p 'test_knowledge_scopes.py'
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p 'test_workbench_login.py'
.\.venv\Scripts\python.exe -B tools/verify_reliability.py --framework-root . --output .build/experiments/reliability-local --case cli-start-smoke --case unknown-no-resend
~~~

## Bash

~~~bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
export PYTHONPATH="$PWD/src"
mkdir -p .build
.venv/bin/python -B -m unittest discover -s tests -p 'test_knowledge_scopes.py'
.venv/bin/python -B -m unittest discover -s tests -p 'test_workbench_login.py'
.venv/bin/python -B tools/verify_reliability.py --framework-root . --output .build/experiments/reliability-local --case cli-start-smoke --case unknown-no-resend
~~~

The checks use synthetic fixtures and loopback HTTP. The reliability runner starts an isolated CLI and verifies that an uncertain request is held for recovery. Use a fresh output directory for every run.

A live instance needs a configured WeKnora service, a LiteLLM gateway, and an instance-owned Vault. Files under deploy/ are configuration templates. Populate your own instance paths and credentials before running the services. The upgrade lock pins the external WeKnora version. Project-specific research feeds use example repository names.

The checks above cover the published snapshot. The full production stack and host maintenance workflows depend on site-specific setup.

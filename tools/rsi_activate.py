"""Trusted host activation entry; no model-selected commands or target paths."""
import argparse
import hashlib
from pathlib import Path
import sys

parser=argparse.ArgumentParser()
parser.add_argument('--root',required=True)
parser.add_argument('--queue',required=True)
parser.add_argument('--task',required=True)
parser.add_argument('--implementation-sha256',required=True)
args=parser.parse_args()
root=Path(args.root).resolve()
implementation=root/'src/huayang_os/runtime_activation.py'
if hashlib.sha256(implementation.read_bytes()).hexdigest()!=args.implementation_sha256:
    raise SystemExit('Activation implementation changed; policy requires review')
sys.path.insert(0,str(root/'src'))
from huayang_os.config import RuntimeConfig
from huayang_os.cli_executor import CliExecutor
from huayang_os.runtime_activation import activate, PENDING
from huayang_os.locking import LockBusy

runtime=RuntimeConfig.load(root)
if Path(args.queue).resolve()!=runtime.work_root/'cli-worker':
    raise SystemExit('Unexpected framework queue')
queue=CliExecutor(Path(args.queue),authorized_repositories={'framework':str(root)})
try:
    result=activate(runtime,queue,args.task)
    print(result['status'])
    raise SystemExit(0 if result['verified'] else 75)
except LockBusy:
    print(PENDING)
    raise SystemExit(75)

"""Run the maintained standalone RSI candidate checker; never activate services."""
from pathlib import Path
import runpy


if __name__ == '__main__':
    # Execute as a script without importing huayang_os first. The fresh checker
    # process must not pre-load live modules that candidate tests should replace.
    runpy.run_path(str(Path(__file__).resolve().parents[1] / 'src/huayang_os/rsi_validation.py'), run_name='__main__')

"""Codex HTTP header helper. Stdout is exclusively the credential JSON response."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def main(argv=None, *, runtime_loader=None):
    try:
        # Dependencies must not accidentally send diagnostics or secret-bearing
        # exceptions into Codex's header parser or logs. Never replay this buffer.
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            sys.path.insert(0, str(ROOT / "src"))
            from huayang_os.codex import mcp_headers

            if runtime_loader is None:
                from huayang_os.config import RuntimeConfig

                runtime_loader = RuntimeConfig.load
            args = list(sys.argv[1:] if argv is None else argv)
            if len(args) % 2:
                raise ValueError("Unsupported helper arguments")
            options = dict(zip(args[::2], args[1::2]))
            if (len(options) * 2 != len(args)
                    or set(options) - {"--instance-file", "--connection-sha256"}
                    or not re.fullmatch(r"[0-9a-f]{64}", options.get("--connection-sha256", ""))):
                raise ValueError("A connection binding is required")
            if "--instance-file" in options:
                instance_file = Path(options["--instance-file"])
                if not instance_file.is_absolute():
                    raise ValueError("An absolute instance path is required")
                runtime = runtime_loader(ROOT, instance_file=instance_file)
            else:
                runtime = runtime_loader(ROOT)
            headers = mcp_headers(runtime, expected_binding=options["--connection-sha256"])
        sys.stdout.write(json.dumps(headers, ensure_ascii=True) + "\n")
        return 0
    except Exception:
        sys.stderr.write("无法读取知识连接凭证，请检查本项目运行配置和凭证状态。\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Verify the fixed gateway against isolated local fixtures; no provider calls."""

import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / ".build/gateway-fixture"
sys.path.insert(0, str(ROOT / "src"))
from huayang_os.config import RuntimeConfig
from huayang_os.credentials import Vault

IMAGE = "ghcr.io/berriai/litellm@sha256:9eafab4cd77442127e40144f89ab926685aa3db789e12a545a4579ae32157f88"
PARSER_IMAGE = "wechatopenai/weknora-docreader@sha256:3c36e7e738ba515315523876d8041f9bb02809145a4e3b331e2550e4bff98b7a"
PROVIDER, PROXY = "huayang-os-verify-provider", "huayang-os-verify-gateway"


def docker(*args, input=None, timeout=30, check=True, runtime=None):
    runtime = runtime or RuntimeConfig.load(ROOT)
    result = subprocess.run(["docker.exe", "--host", runtime.docker_host, *args], input=input,
                            capture_output=True, text=True, encoding="utf-8", timeout=timeout,
                            env=runtime.docker_environment())
    if check and result.returncode:
        raise RuntimeError("Fixture Docker operation failed: " + " ".join(args[:2]))
    return result


def request(path, body=None, authenticated=True):
    program = '''import json, urllib.request, urllib.error
data=json.loads(input())
headers={'Content-Type':'application/json'}
if data['authenticated']: headers['Authorization']='Bearer sk-fixture-local-only'
request=urllib.request.Request('http://127.0.0.1:4000'+data['path'],headers=headers,data=None if data['body'] is None else json.dumps(data['body']).encode())
try:
 with urllib.request.urlopen(request,timeout=15) as response: print(json.dumps({'status':response.status,'body':json.load(response)}))
except urllib.error.HTTPError as error:
 print(json.dumps({'status':error.code}))
'''
    result = docker("exec", "-i", PROXY, "python", "-c", program,
                    input=json.dumps({"path": path, "body": body, "authenticated": authenticated}), timeout=25)
    return json.loads(result.stdout)


def events():
    path = FIXTURE / "events.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def main():
    FIXTURE.mkdir(parents=True, exist_ok=True)
    if any(docker("inspect", name, check=False).returncode == 0 for name in (PROVIDER, PROXY)):
        raise RuntimeError("A fixture container already exists; inspect it before continuing.")
    vault = Vault(FIXTURE / "vault", FIXTURE / "key", initialize=True)
    existing = next((item for item in vault.list() if item["id"] == "fixture"), None)
    if existing:
        vault.save({"secret": "synthetic-first-key", "enabled": True}, identifier="fixture", expected_version=existing["version"], actor="fixture")
    else:
        vault.import_once("fixture", {"name": "Isolated fixture", "secret": "synthetic-first-key"})
    vault.import_once("second", {"name": "Other provider", "secret": "synthetic-other-provider-key"})
    (FIXTURE / "events.jsonl").write_text("")
    created, checks = [], []
    try:
        docker("run", "-d", "--name", PROVIDER, "--label", "huayang.fixture=gateway", "--network", "huayang-os-models",
               "--entrypoint", "/app/.venv/bin/python", "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
               "-v", str(ROOT / "src") + ":/src:ro", "-v", str(ROOT / "tests") + ":/tests:ro", "-v", str(FIXTURE) + ":/fixture",
               PARSER_IMAGE, "/tests/gateway_fixture.py")
        created.append(PROVIDER)
        docker("run", "-d", "--name", PROXY, "--label", "huayang.fixture=gateway", "--network", "huayang-os-models",
               "-e", "PYTHONPATH=/src", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "LITELLM_LOCAL_MODEL_COST_MAP=True",
               "-e", "LITELLM_LOG=ERROR", "-e", "DO_NOT_TRACK=1", "-e", "HUAYANG_RESOLVE_TOKEN=fixture-resolver-token",
               "-e", "HUAYANG_CREDENTIAL_URL=http://huayang-os-verify-provider:8080/internal/credentials",
               "-v", str(ROOT / "src") + ":/src:ro", "-v", str(ROOT / "tests/litellm-fixture.yaml") + ":/fixture.yaml:ro",
               IMAGE, "--config", "/fixture.yaml", "--port", "4000", "--num_workers", "1")
        created.append(PROXY)
        for attempt in range(45):
            try:
                if request("/health/liveliness")["status"] == 200:
                    break
            except (RuntimeError, ValueError):
                pass
            time.sleep(2)
        else:
            raise RuntimeError("Fixture gateway did not become ready.")
        chat = {"model": "fixture-chat", "messages": [{"role": "user", "content": "synthetic check"}], "max_tokens": 8}
        first = request("/v1/chat/completions", chat)
        assert first["status"] == 200, first["status"]
        assert first["body"]["choices"][0]["message"]["content"] == "fixture-ok"
        checks.append("chat through native credential resolver")
        embedding = request("/v1/embeddings", {"model": "fixture-embedding", "input": ["alpha", "beta"], "dimensions": 1024, "encoding_format": "float"})
        assert embedding["status"] == 200, embedding["status"]
        assert [len(item["embedding"]) for item in embedding["body"]["data"]] == [1024, 1024]
        checks.append("two 1024-dimension embeddings")
        current = vault.get("fixture")
        vault.save({"secret": "synthetic-rotated-key"}, identifier="fixture", expected_version=current["version"], actor="fixture")
        assert request("/v1/chat/completions", chat)["status"] == 200
        assert all(item["authorized"] for item in events())
        checks.append("rotation with an already-used SDK client")
        count = len(events())
        current = vault.get("fixture")
        vault.save({"enabled": False}, identifier="fixture", expected_version=current["version"], actor="fixture")
        assert request("/v1/chat/completions", chat)["status"] >= 400
        assert request("/v1/embeddings", {"model": "fixture-embedding", "input": "disabled"})["status"] >= 400
        assert len(events()) == count
        checks.append("disabled credentials blocked before provider for chat and embeddings")
        current = vault.get("fixture")
        vault.save({"enabled": True}, identifier="fixture", expected_version=current["version"], actor="fixture")
        # The pinned proxy rejects this during native authentication (401),
        # before deployment resolution or any outgoing provider request.
        assert request("/v1/chat/completions", {**chat, "api_base": "http://unexpected"})["status"] == 401
        assert request("/v1/chat/completions", chat, authenticated=False)["status"] == 401
        assert len(events()) == count
        checks.append("client routing override and unauthenticated call rejected")
        override = request("/v1/chat/completions", {**chat, "litellm_credential_name": "huayang-second"})
        assert len(events()) == count, "Caller-selected credential reached the provider"
        assert override["status"] == 400, override["status"]
        override = request("/v1/embeddings", {"model": "fixture-embedding", "input": "fixture",
                                              "litellm_credential_name": "huayang-second"})
        assert override["status"] == 400, override["status"]
        for field in ("fallbacks", "context_window_fallbacks", "content_policy_fallbacks", "router_settings_override"):
            fallback = [{"model": "fixture-chat", "litellm_credential_name": "huayang-second", "api_key": "synthetic-client-key"}]
            payload = {"fallbacks": fallback} if field == "router_settings_override" else fallback
            result = request("/v1/chat/completions", {**chat, field: payload})
            assert result["status"] == 400, (field, result["status"])
            assert len(events()) == count
        checks.append("caller cannot select provider credentials directly or through fallback routing")
        assert request("/v1/chat/completions", chat)["status"] == 200
        count = len(events())
        checks.append("reenabled credential works without a gateway restart")
        docker("stop", "--time", "2", PROVIDER)
        assert request("/v1/chat/completions", chat)["status"] >= 400
        assert len(events()) == count
        checks.append("custody service loss blocked without cached-key fallback")
        report = {"passed": checks, "provider_requests": count, "external_model_calls": 0}
        (FIXTURE / "result.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(report, ensure_ascii=False))
    finally:
        for name in reversed(created):
            logs = docker("logs", name, check=False)
            (FIXTURE / (name + ".log")).write_text(logs.stdout + logs.stderr, encoding="utf-8")
            docker("rm", "-f", name)


if __name__ == "__main__":
    main()

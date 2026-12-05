"""Two bounded provider requests through the restricted WeKnora key; no retries."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from urllib.error import HTTPError
from urllib.request import Request, build_opener, ProxyHandler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from prepare_workbench import read_env
from huayang_os.config import RuntimeConfig
from huayang_os.gateway import Gateway, NoRedirect, parse_tpm_limit, request_json, validate_tpm_limit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--execute-approved-validation", action="store_true")
    mode.add_argument("--check-only", action="store_true", help="Read the actual token's limits without provider requests")
    parser.add_argument("--model", choices=["qwen", "mimo"], help="Repeat only the affected provider after a diagnosed failure")
    parser.add_argument("--expected-tpm-limit", type=parse_tpm_limit, default=20000,
                        help="TPM ceiling to verify; explicit 'none' requires native null (default: at most 20000)")
    args = parser.parse_args()
    runtime = RuntimeConfig.load(ROOT)
    work = runtime.work_root
    config = read_env(work / "config/gateway.env")
    token = read_env(work / "config/weknora-gateway.env")["LITELLM_WEKNORA_KEY"]
    gateway = Gateway(runtime.url("gateway"), config["LITELLM_MASTER_KEY"])
    models = {row["model_name"]: row for row in gateway.request("/model/info")["data"]}
    allowed = {"qwen3.7-text-embedding", "mimo-v2.6-flash"}
    # Inspect the exact token used below, so key rotation cannot select an alias sibling.
    key = request_json(gateway.url + "/key/info", token=token)["info"]
    assert set(key["models"]) == allowed and 0 < key["max_budget"] <= .10
    assert 1 <= key["max_parallel_requests"] <= 4 and 0 < key["rpm_limit"] <= 12
    validate_tpm_limit(key["tpm_limit"], args.expected_tpm_limit)
    assert not key.get("blocked", False)
    assert all(models[name]["model_info"].get("input_cost_per_token", 0) > 0 for name in allowed)
    assert models["mimo-v2.6-flash"]["litellm_params"]["api_base"] == "https://token-plan-cn.xiaomimimo.com/v1"
    if args.check_only:
        print(json.dumps({"preflight_passed": True, "provider_requests": 0,
                          "token_binding": "self", "models": sorted(allowed),
                          "max_budget_usd": key["max_budget"],
                          "max_parallel_requests": key["max_parallel_requests"],
                          "rpm_limit": key["rpm_limit"], "tpm_limit": key["tpm_limit"]}))
        return
    vault = runtime.vault()
    redact = [token, *config.values(), *(vault.model_secret(row["id"]) for row in vault.list()
                          if row["kind"] == "model_api" and row["enabled"] and row.get("usage") != "coding")]
    results = []
    opener = build_opener(NoRedirect, ProxyHandler({}))
    cases = [
        ("/v1/embeddings", {"model": "qwen3.7-text-embedding", "input": ["春天适合种植鲜花。", "知识资料需要保留来源。"], "dimensions": 1024}),
        ("/v1/chat/completions", {"model": "mimo-v2.6-flash", "messages": [{"role": "user", "content": "只回答两个字母：OK"}], "max_completion_tokens": 64, "stream": False}),
    ]
    if args.model:
        cases = [case for case in cases if case[1]["model"].startswith(args.model)]
    for path, body in cases:
        result = {"model": body["model"], "at_utc": datetime.now(timezone.utc).isoformat()}
        request = Request(gateway.url + path, data=json.dumps(body).encode(), method="POST",
                          headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        try:
            with opener.open(request, timeout=45) as response:
                payload = json.loads(response.read(2_000_000))
                result["http_status"] = response.status
            usage = payload["usage"]
            result["usage"] = usage
            if path.endswith("embeddings"):
                result["dimensions"] = [len(row["embedding"]) for row in payload["data"]]
                result["passed"] = result["dimensions"] == [1024, 1024]
                result["qwen_list_cost_cny"] = usage["prompt_tokens"] * .5 / 1_000_000
            else:
                result["answer"] = payload["choices"][0]["message"]["content"]
                result["passed"] = result["answer"].strip() == "OK"
                cached = (usage.get("prompt_tokens_details") or {}).get("cached_tokens", 0)
                result["mimo_credits_upper_bound"] = usage["prompt_tokens"] * 100 + usage["completion_tokens"] * 200
                result["mimo_credits_peak_estimate"] = (usage["prompt_tokens"]-cached)*100+cached*2+usage["completion_tokens"]*200
                result["cash_billing"] = "Existing Token Plan credits; no purchase or renewal"
        except HTTPError as error:
            with error:
                raw = error.read(20000).decode("utf-8", errors="replace")
            for secret in sorted(redact, key=len, reverse=True):
                if secret:
                    raw = raw.replace(secret, "[redacted]")
            result.update(http_status=error.code, passed=False, error=raw[:1600])
        except Exception as error:
            result.update(passed=False, error_type=type(error).__name__)
        results.append(result)
        print(json.dumps(result, ensure_ascii=False))
    target = ROOT / ".build" / ("live-models-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".json")
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps({"maximum_requests": len(cases), "results": results}, ensure_ascii=False, indent=2), encoding="utf-8")
    raise SystemExit(0 if all(result["passed"] for result in results) else 1)


if __name__ == "__main__":
    main()

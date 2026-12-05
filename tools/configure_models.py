"""Install initial native LiteLLM deployments without making inference calls."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from prepare_workbench import read_env, write_once
from huayang_os.config import RuntimeConfig
from huayang_os.gateway import Gateway, parse_tpm_limit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--enable-mimo-token-plan", action="store_true", help="Apply the owner's explicit approval for the saved MiMo plan credential")
    parser.add_argument("--activate-validation", action="store_true", help="Limit the WeKnora key to Qwen/MiMo with a USD 0.10 accounting guard; no inference")
    parser.add_argument("--tpm-limit", type=parse_tpm_limit, default=20000,
                        help="Validation key TPM: positive integer or explicit 'none' for no cap (default: 20000)")
    parser.add_argument("--approved-budget-cny", type=float, help="Record the owner's explicitly approved budget for this validation, never inherited from an old run")
    parser.add_argument("--bailian-id", default="bailian", help="Existing credential-center record ID")
    parser.add_argument("--mimo-id", default="mimo", help="Existing credential-center record ID")
    parser.add_argument("--deepseek-id", help="Optional existing credential record; not needed for Qwen/MiMo")
    args = parser.parse_args()
    if args.activate_validation and (args.approved_budget_cny is None or not 1 <= args.approved_budget_cny <= 1000):
        parser.error("--activate-validation requires an explicitly approved budget of at least CNY 1 (the USD 0.10 guard stays stricter)")
    runtime = RuntimeConfig.load(ROOT)
    config = read_env(runtime.work_root / "config/gateway.env")
    gateway = Gateway(runtime.url("gateway"), config["LITELLM_MASTER_KEY"])
    vault = runtime.vault()
    if args.enable_mimo_token_plan:
        record = vault.get(args.mimo_id)
        vault.authorize_model_service(args.mimo_id, actor="owner-explicit-token-plan", expected_version=record["version"])
    if args.activate_validation and vault.get(args.mimo_id).get("usage") == "coding":
        raise SystemExit("MiMo authorization is required before validation activation")
    gateway.sync(vault)
    existing = {row["model_name"]: row for row in gateway.request("/model/info").get("data", [])}
    presets = [
        {"model_name": "qwen3.7-text-embedding", "litellm_params": {
            "model": "openai/qwen3.7-text-embedding", "api_base": "https://dashscope.aliyuncs.com/compatible-mode/v1",
            "litellm_credential_name": "huayang-" + args.bailian_id, "allowed_openai_params": ["dimensions"]},
         "model_info": {"mode": "embedding", "max_input_tokens": 128000}}
    ]
    if args.deepseek_id:
        presets.append({"model_name": "deepseek-flash", "litellm_params": {
            "model": "deepseek/deepseek-flash", "api_base": "https://api.deepseek.com",
            "litellm_credential_name": "huayang-" + args.deepseek_id}, "model_info": {"mode": "chat"}})
    if vault.get(args.mimo_id).get("usage") != "coding":
        presets.append({"model_name": "mimo-v2.6-flash", "litellm_params": {
            "model": "openai/mimo-v2.6-flash", "api_base": "https://token-plan-cn.xiaomimimo.com/v1",
            "litellm_credential_name": "huayang-" + args.mimo_id,
            "additional_drop_params": ["reasoning_effort"],
            "extra_body": {"thinking": {"type": "disabled"}}},
            "model_info": {"mode": "chat", "max_input_tokens": 1048576,
                           "input_cost_per_token": 0.14 / 1_000_000, "output_cost_per_token": 0.28 / 1_000_000,
                           "cache_read_input_token_cost": 0.0028 / 1_000_000,
                           "billing_basis": "Token Plan credits; USD figures are PAYG equivalents, not cash charges"}})
    for model in presets:
        if model["model_name"] not in existing:
            gateway.request("/model/new", method="POST", body=model)
    key_file = runtime.work_root / "config/weknora-gateway.env"
    if not key_file.exists():
        key = gateway.request("/key/generate", method="POST", body={
            "key_alias": "weknora", "models": [model["model_name"] for model in presets],
            "max_budget": 0, "metadata": {"application": "weknora"}})
        write_once(key_file, {"LITELLM_WEKNORA_KEY": key["key"]})
    if args.activate_validation:
        rows = {row["model_name"]: row for row in gateway.request("/model/info").get("data", [])}
        qwen = rows["qwen3.7-text-embedding"]
        # This fixed bookkeeping conversion is not a live FX quote or a bill.
        # Actual Qwen CNY cost is computed independently from returned token usage.
        info = {**qwen["model_info"], "input_cost_per_token": 0.5 / 7 / 1_000_000,
                "output_cost_per_token": 0, "billing_basis": "CNY 0.5 per million input tokens; accounting FX fixed at CNY 7/USD"}
        gateway.request("/model/" + qwen["model_info"]["id"] + "/update", method="PATCH", body={"model_info": info})
        updated = next(row for row in gateway.request("/model/info")["data"] if row["model_name"] == qwen["model_name"])
        if updated["model_info"].get("input_cost_per_token", 0) <= 0:
            raise SystemExit("Qwen accounting rate did not persist; validation remains unverified")
        mimo = rows["mimo-v2.6-flash"]
        gateway.request("/model/" + mimo["model_info"]["id"] + "/update", method="PATCH", body={
            "litellm_params": {"additional_drop_params": ["reasoning_effort"]},
            "model_info": {"cache_read_input_token_cost": 0.0028 / 1_000_000}})
        gateway.request("/key/update", method="POST", body={
            "key": read_env(key_file)["LITELLM_WEKNORA_KEY"],
            "models": ["qwen3.7-text-embedding", "mimo-v2.6-flash"],
            "max_budget": 0.10, "max_parallel_requests": 4, "rpm_limit": 12, "tpm_limit": args.tpm_limit,
            "metadata": {"application": "weknora", "validation_budget_cny": args.approved_budget_cny,
                         "approved_on": datetime.now(timezone.utc).isoformat(), "budget_note": "USD guard is stricter; Token Plan consumes credits"}})
    print(json.dumps({"models": [row["model_name"] for row in gateway.request("/model/info").get("data", [])],
                      "weknora_key_saved": key_file.is_file(), "provider_requests": 0}))


if __name__ == "__main__":
    main()

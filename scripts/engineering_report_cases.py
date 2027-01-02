"""Curated source-consumer runs and deterministic report failure mutations."""

import json
from pipeline.generation_workflows import encoded, sha256

CONTRACTS = [
    {"name": "matched", "source": "generated", "recorded": "CONSUMER_TESTED"},
    {"name": "mismatch", "source": "missing-notify", "recorded": "CONSUMER_MISMATCH"},
    {"name": "timeout", "source": "timeout", "recorded": "RESOURCE_LIMIT"},
    {"name": "lost", "source": "lost", "recorded": "PROJECTION_LOSS"},
    {"name": "unavailable", "source": "unavailable", "recorded": "TOOL_UNAVAILABLE"},
    {"name": "invalid", "source": "invalid", "recorded": "CONSUMER_OUTPUT_INVALID"},
    {"name": "digest", "source": "generated", "error": "EVIDENCE_REJECTED"},
    {"name": "stale", "source": "generated", "error": "EVIDENCE_SOURCE_MISMATCH"},
    {"name": "tamper", "source": "generated", "error": "EVIDENCE_REJECTED"},
    {"name": "forged", "source": "missing-notify", "error": "EVIDENCE_REJECTED"},
]


def prepare(raws, name):
    result = dict(raws)
    if name == "tamper":
        result["consumer.cjs"] = b"changed consumer after execution\n"
    if name == "forged":
        payload = json.loads(result["generated.json"])
        payload["comparison"][0]["matches"] = True
        payload["outputs_match"] = True
        result["generated.json"] = encoded(payload)
        receipt = json.loads(result["generation-receipt.json"])
        receipt["output_sha256"] = sha256(result["generated.json"])
        result["generation-receipt.json"] = encoded(receipt)
        manifest = json.loads(result["manifest.json"])
        proof = json.loads(result["001-proof.json"])
        manifest["terminal"]["semantic_bindings"] = receipt
        proof["evidence"]["semantic_bindings"] = receipt
        result["001-proof.json"] = encoded(proof)
        for item in manifest["artifacts"]:
            item.update(
                sha256=sha256(result[item["path"]]), size=len(result[item["path"]])
            )
        result["manifest.json"] = encoded(manifest)
    return result

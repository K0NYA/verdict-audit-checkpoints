#!/usr/bin/env python3
"""Verify Verdict's complete audit chain, then timestamp a minimal head checkpoint."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import subprocess
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
CHECKPOINT_DIR = ROOT / "checkpoints"
ZERO_HASH = "0" * 64


def request_snapshot() -> dict:
    base = os.environ["SUPABASE_URL"].rstrip("/")
    secret = os.environ["VERDICT_CHECKPOINT_HOOK_SECRET"]
    publishable_key = os.environ["SUPABASE_PUBLISHABLE_KEY"]
    req = urllib.request.Request(
        f"{base}/functions/v1/audit-checkpoint",
        data=b"{}",
        headers={
            "apikey": publishable_key,
            "x-verdict-checkpoint-secret": secret,
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            result = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Supabase audit export failed with HTTP {exc.code}.") from exc
    if not isinstance(result, dict):
        raise RuntimeError("Supabase returned an invalid audit export.")
    return result


def checkpoint_order(manifest: dict) -> tuple[int, int, int, int]:
    return tuple(int(manifest[name]["sequence"]) for name in ("review_chain", "content_chain", "report_chain", "moderation_chain"))


def load_latest_checkpoint() -> tuple[Path | None, dict | None]:
    files = list(CHECKPOINT_DIR.glob("*.json")) if CHECKPOINT_DIR.exists() else []
    if not files:
        return None, None
    latest_path = max(files, key=lambda path: checkpoint_order(json.loads(path.read_text(encoding="utf-8"))))
    return latest_path, json.loads(latest_path.read_text(encoding="utf-8"))


def verify_chain(chain: dict, previous: dict | None, chain_name: str, snapshot_key: str, fields: tuple[str, ...]) -> tuple[int, str]:
    entries = chain.get("entries")
    sequence = chain.get("sequence")
    head_hash = chain.get("head_hash")
    if not isinstance(entries, list) or not isinstance(sequence, int) or not isinstance(head_hash, str):
        raise RuntimeError("Audit export is missing required chain fields.")
    if sequence != len(entries):
        raise RuntimeError(f"{chain_name} sequence count does not match exported entries.")

    previous_hash = ZERO_HASH
    previous_chain = (previous or {}).get(chain_name, {"sequence": 0, "head_hash": ZERO_HASH})
    anchor_sequence = int(previous_chain["sequence"])
    anchor_hash = str(previous_chain["head_hash"])
    if sequence < anchor_sequence or (anchor_sequence == 0 and anchor_hash != ZERO_HASH):
        raise RuntimeError(f"The {chain_name} is behind or conflicts with its prior external checkpoint.")
    matched_anchor = anchor_sequence == 0

    for expected_sequence, entry in enumerate(entries, start=1):
        if entry.get("sequence") != expected_sequence:
            raise RuntimeError(f"{chain_name} has a sequence gap or reordering at entry {expected_sequence}.")
        if entry.get("previous_hash") != previous_hash:
            raise RuntimeError(f"Previous-hash mismatch in {chain_name} at entry {expected_sequence}.")
        payload_text = entry.get("event_payload_text")
        if not isinstance(payload_text, str):
            raise RuntimeError(f"Missing canonical payload in {chain_name} at entry {expected_sequence}.")
        payload = json.loads(payload_text)
        calculated = hashlib.sha256((previous_hash + payload_text).encode("utf-8")).hexdigest()
        if calculated != entry.get("entry_hash"):
            raise RuntimeError(f"Hash mismatch in {chain_name} at entry {expected_sequence}.")
        if chain_name == "review_chain" and entry.get("event_type") != "review_created":
            raise RuntimeError(f"Unexpected review audit event at entry {expected_sequence}.")
        current_snapshot = entry.get(snapshot_key)
        if not current_snapshot:
            raise RuntimeError(f"The source row is missing from {chain_name} at entry {expected_sequence}.")
        if any(payload.get(key) != current_snapshot.get(key) for key in fields):
            raise RuntimeError(f"A source row differs from its audit event in {chain_name} at entry {expected_sequence}.")
        previous_hash = calculated
        if expected_sequence == anchor_sequence:
            if calculated != anchor_hash:
                raise RuntimeError(f"The {chain_name} no longer matches its previously published checkpoint.")
            matched_anchor = True

    if not matched_anchor:
        raise RuntimeError(f"Could not find the previous checkpoint inside {chain_name}.")
    if previous_hash != head_hash:
        raise RuntimeError(f"The stored head hash does not match the verified {chain_name}.")
    return sequence, head_hash


def verify_snapshot(snapshot: dict, previous: dict | None) -> dict:
    specifications = {
        "review_chain": ("review_snapshot", ("review_id", "product_id", "rating", "verified_purchase", "created_at")),
        "content_chain": ("review_snapshot", ("review_id", "body_hash", "alias_hash", "author_hash", "created_at")),
        "report_chain": ("report_snapshot", ("report_id", "review_id", "reporter_hash", "reason", "details_hash", "created_at")),
        "moderation_chain": ("event_snapshot", ("event_id", "review_id", "report_id", "moderator_hash", "action", "note_hash", "event_at")),
    }
    verified = {}
    for name, (snapshot_key, fields) in specifications.items():
        chain = snapshot.get(name)
        if not isinstance(chain, dict):
            raise RuntimeError(f"The audit export is missing {name}.")
        sequence, head_hash = verify_chain(chain, previous, name, snapshot_key, fields)
        verified[name] = {"sequence": sequence, "head_hash": head_hash}
    return verified


def upgrade_old_proofs() -> None:
    if not CHECKPOINT_DIR.exists():
        return
    for proof in CHECKPOINT_DIR.glob("*.json.ots"):
        subprocess.run(["ots", "upgrade", str(proof)], capture_output=True, text=True, check=False)


def main() -> None:
    CHECKPOINT_DIR.mkdir(parents=True, exist_ok=True)
    upgrade_old_proofs()
    prior_path, prior = load_latest_checkpoint()
    snapshot = request_snapshot()
    chains = verify_snapshot(snapshot, prior)
    if prior and all(chains[name] == prior[name] for name in chains):
        print("Verified review, content, report, and moderation chains; no new checkpoint is needed.")
        return

    manifest = {
        "format": "verdict-audit-checkpoint-v2",
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        **chains,
        "previous_checkpoint": {
            "file": prior_path.name if prior_path else None,
            "chains": {name: prior[name] for name in chains} if prior else {name: {"sequence": 0, "head_hash": ZERO_HASH} for name in chains},
        },
    }
    manifest_digest = hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    name = f"r{chains['review_chain']['sequence']:020d}-c{chains['content_chain']['sequence']:020d}-m{chains['moderation_chain']['sequence']:020d}-{manifest_digest[:16]}.json"
    checkpoint = CHECKPOINT_DIR / name
    checkpoint.write_text(json.dumps(manifest, indent=2, sort_keys=True) + chr(10), encoding="utf-8")

    subprocess.run(["ots", "stamp", str(checkpoint)], check=True)
    print(f"Verified and timestamped checkpoint through review sequence {chains['review_chain']['sequence']} and moderation sequence {chains['moderation_chain']['sequence']}.")


if __name__ == "__main__":
    main()

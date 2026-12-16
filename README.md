# Verdict audit checkpoint archive

This public repository stores compact checkpoints of Verdict's append-only review, review-content, report, and moderation audit chains. Each checkpoint records sequence numbers and SHA-256 chain heads, then receives an OpenTimestamps proof. The scheduled workflow runs every six hours and can also be started manually from GitHub Actions.

## Privacy

Checkpoint manifests do not include review text, user names, raw account IDs, or report details. They contain chain sequence numbers, hashes, and checkpoint metadata. The verifier checks exported audit entries against their source rows before publishing a new checkpoint.

## Setup requirements

The workflow calls Verdict's Supabase Edge Function named audit-checkpoint. Configure this repository secret in Settings, Secrets and variables, Actions:

- VERDICT_CHECKPOINT_HOOK_SECRET: the same random secret configured in the Supabase Edge Function secrets.

The Supabase project URL and publishable key are configured in the workflow. Never place the Supabase service-role key or the hook secret in repository files.

The Edge Function must be deployed, the audit-checkpoint database migration must be applied, and the function must have its JWT verification setting aligned with the configured secret-header check before running the workflow.

## What the checkpoint proves

The verifier checks hash links, sequence continuity, matching source rows, and consistency with the previous public checkpoint. OpenTimestamps proofs may initially be pending while calendar servers wait for Bitcoin confirmation; later runs attempt to upgrade earlier proofs.

These checkpoints provide evidence that published chain heads have not changed since they were timestamped. They do not prove that a review is true, prevent a database owner from changing data before its first external checkpoint, or make every future modification impossible. Keep independent copies of the JSON manifests and .ots proofs.

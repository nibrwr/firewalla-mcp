# Firewalla on M4 • 21 December 2026

Owner explicitly dispatched [Orchestrator #135](https://github.com/nibrwr/codex-orchestrator/issues/135)
including conditional §5. One M4 executor, branch `codex/m4-security-135`.
Base and clean installed stdio checkout `c6125caa9c3dae5f33e4306ed4e2e9eca6d6db8f`,
tree `712cf873219aa677f01c2abdd36d619d87a9d435`. Existing stdio credentials
are readable by owner only. Keep clients, shared services, Jobs, pauses and
checkpoints intact. No settings writes, scans, new credentials, permissions,
public access, paid setup, scheduling, CI or merges.

Prove three existing reads with local minimization first. Then implement and
test the bound settings reader, authenticated LAN transport and disabled
audit workflow. Require exact PR head, current base, tested rollback,
independent review, pre-existing private route, TLS and client authorization
before a dedicated start. Read back revision, isolation and M4/M6 journeys.
Recover verified prior state on failed postflight. No blind retry.

Initial budget is two starts with one restoration reserved per start.
Retry only after a reproduced and corrected fault with renewed gates.
Model budget is two development, one held-out, one justified correction
and one separate owner summary. Record used runs below. No automatic continuation.

## M4 preflight

M4 macOS 27.2.1, Node 26.13.1, npm 11.20.0. DevJanitor normal, checkpoint
ab543351 held. No Firewalla automation or competing CLI writer observed.
Offline locked build matched both installed dist directories byte for byte.
Do not activate the intentionally disabled Hermes job or alter the running
connector or shared TLS gateway. The active Codex client uses stdio.
Early proof at 20:25 UTC on Dec 21 succeeded for policies, init and
networkConfig. Observed string flags require explicit parsing. Aggregate
counts, topology, binding material and owner findings stay out of GitHub.
No verified dedicated route or client grants so far. Next, exercise the
settings snapshot and denials against fixtures and the existing read path.

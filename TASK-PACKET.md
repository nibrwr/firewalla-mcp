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

## Validation ledger

Model catalog on M4 (Codex 0.151.0-alpha.7.1) listed gpt-6-luna low for
bounded text review, gpt-6.2-sol low as the coding alternative if a critical
classification fails. No default change. Predeclared A, then B after development
closes, using evaluation/expectations.md, one corresponding synthetic JSON
and the local skill. Question for each is what needs owner review and what is
unknown. Initial A establishes behavior. B changes only the case. Each uses
gpt-6-luna low, one ephemeral turn, 60 seconds, at most 2400 input and 1600
answer tokens (UTF-8 byte ceilings). No tools, no paid API. Runtime overhead
and hidden reasoning usage measured separately when available.

Development 1 consumed Dec 21 at 20:34 UTC. Listed Luna low returned HTTP 400,
no answer. Development 2 uses the same question, skill, A and caps, switching
only to the catalog alternative gpt-6.2-sol low after this runtime rejection.
If it passes, freeze for B with the same caps and model. One corrective run
remains reserved for a demonstrated defect.

Development 2 at 20:35 UTC returned model_not_in_accessible_catalog, no
answer. The CLI's live model/list differs from the fresh desktop and cache.
It reports only gpt-5.6-luna (default, low available). skills/list for this
worktree confirms all seven required and triggered IDs enabled. Use the one
corrected rerun on A at gpt-5.6-luna low, same prompt and caps. If available,
run the reserved B once with that model, no more development. Desktop Sol
remains a listed alternative only, unavailable to this CLI.

Corrected A, 20:36 UTC, returned 438 output tokens (45 reasoning), 22624
total input tokens including application context, 2116 bytes of supplied
material. Inbound, DoH and unknown monitoring recognized. FAIL for confidence
and incomplete evidence. Only the first 1600 bytes of a 2050-byte response
were retained, so exception coverage is unverified. No more development.
B uses the frozen skill with held-out.json, same question/model, one turn,
60 s, 2400 supplied input and 1600 generated token ceilings. Retain the
whole answer when reported output fits the token ceiling.

B at 20:37 UTC produced 512 output tokens (95 reasoning), 22623 total input
tokens with runtime context, 2119 supplied bytes. FAIL. Correct exclusion,
partial data, DNS, update and access cautions, but one false VPN flag was
overgeneralized and confidence omitted. Four of four synthetic slots consumed.
Keep human review mandatory and recurring work off. One separate initial
owner summary at gpt-5.6-luna low using the minimized M4 JSON, no raw input.
Ask what requires owner review and what is unknown. Require explicit
confidence and separate VPN flags. One turn, 60 seconds, 3200 supplied
input and 2800 generated token ceilings. Verify every finding manually.

Owner summary used once at 20:38 UTC, 2817 supplied bytes, 22822 total input
tokens including CLI context, 689 output (64 reasoning). The CLI did not
enforce the requested prose length in bytes. Reported answer tokens were
within the ceilings. Reviewed against the private aggregate. No additional
model audit runs remain. Account billing, exclusive ccusage window, exact
approval and return timestamps, and portfolio-wide cost are UNKNOWN.
M4 ccusage 20.0.6. ELEVATED implementation, RESTRICTED operational action.
First handback and disposition metrics remain pending owner review.

## Delivery checkpoint

[Implementation PR 3](https://github.com/nibrwr/firewalla-mcp/pull/3)
records the exact tested head, tree, artifacts and independent review.
[Priority PR 131](https://github.com/nibrwr/codex-orchestrator/pull/131)
head 6baf3fe preserves existing selections and pauses. Its local gates
passed and both generators were stable. The scoped M4 Things writer
verified the selected item and waiting labels without changing manual notes.
No merge or service change. Hosted checks NOT APPLICABLE, Actions disabled
and repository runners absent on both repositories.

* Read and applied the M4 skill bodies per environment 23c598c. Used
  mcp-builder for SDK transport and tools, co-tdd for observed failure and
  recovery tests, co-diagnosing-bugs for wire flags, redaction and credential
  error leaks, openai-docs for client setup, skill-creator for the local
  checklist, development-project-documentation for these guides and
  co-code-review for exact candidate review. quick_validate passed with
  the existing cached YAML module. No global installation.
* Reviewed earlier PRs 1 and 2 for binding and bounded login, and Hermes
  PR 28 at 0a2b3ce for operational contracts. No enrollment or branch
  mutation. The new LAN surface deliberately excludes operational detail.
* M4 owner-only read and candidate stdio settings journeys PASS. In-process
  SDK snapshot with a real source and fixture authorization PASS. Loopback
  TLS with synthetic data and simulated clients is separate from live proof.
  See [operations](docs/OPERATIONS.md) for tests and restoration.
* Proposed per-user identity com.nibrwr.firewalla-security-mcp. Verified
  absent in both launchd domains, no matching disabled entry, installation
  directory or plist. Existing Hermes job disabled, connector running.
  Private DNS, TLS, client grants, exact configuration digest and listener
  ownership remain unresolved. Adoption BLOCKED. M4/M6 live LAN checks
  NOT RUN. Zero of two live starts, zero restorations used. Both recovery
  allowances reserved. Live recovery unproven. Keep the task checkpoint held.
* Next permitted operational step requires verified dedicated access and M6
  execution, a current head and baseline, proven recovery and a resolved
  artifact/configuration record. No fallback listener. Owner acceptance
  pending. No recurring job or automatic development continuation.

Independent security and recovery review of 7e2b33b found three source
issues. Reproduced and corrected zero-port admission, pairing file drift
during reconnect and contradictory failure envelopes. Added coverage for
unknown profile and direction fields and legacy feature-state handling.
The PR records the exact delta review and final gate results.

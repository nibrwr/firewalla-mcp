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

## Owner continuation, December 21

Resume PR 3 at 608e2b32841b8cad5132525fc160a6bf35c31774, verified bundle
and unchanged main. Preserve the original ledger. The owner added bounded
prerequisites, guarded legacy filter installation, richer evidence, startup
and recovery qualification, and synthetic evaluation. No Firewalla merge.
Priority PR 131 landed at bc8e37a9d74eca9ce9373a50cfd0edb4969fe511 after
guarding 6baf3fe and verifying integrated tree b655ac4f7b2a590aef28ff28e242a9090d1c414a.
Dashboard regeneration stable, local policy tests passed. No change to pauses.

Fresh M4 app-server discovery confirms all eight named skills including
co-research against the same guide. Read before use. Only gpt-5.6-luna low
is available in the CLI catalog among the assessed choices. Keep global
settings unchanged. New synthetic allowance 0/4 used, two development, one
independent holdout, one reserved for a justified correction. No new real
owner model run. Keep automation disabled.

One initial operation plus at most one diagnosed corrective retry each for
one private mapping, dedicated certificate, service registration, separate
M4 and M6 credentials, and legacy installation. Reserve one exact restore
for every operation. All initially unused. Record private target, absence
or digest, intended delta, verification and restore before each operation.
Never overwrite drift. No pairing, expansion of upstream grants, public
ingress, new gateway or other service changes. Two original dedicated
starts still unspent, second only after reproduced and repaired failure.
Recheck actual controller ownership and protected state before application.

### Supplemental evaluation, predeclared

The original free-text step lost confidence, coverage and VPN distinctions.
Replace that step with deterministic classification and exact JSON grading.
Independent expectations are in evaluation/oracle.json, separately written
from synthetic inputs and withheld from the model. D1 exercises overrides and
unknowns, D2 disabled rules and explicit exclusion, H partial inputs, different
VPN flags and an init-only inbound rule. Freeze after development. For each,
ask the question in skills/firewalla-security-audit/interpret.md with only
the corresponding record from node evaluation/case.mjs. No tools. Each
gpt-5.6-luna low, one ephemeral read-only CLI turn, 60 seconds, 2400 bytes
supplied and 1600 output tokens maximum, accounting separately for CLI
context. First use D1. Change only the scenario for D2 then H unless a
recorded defect requires a reviewed correction. No new billing or setup.

D1 consumed 21:22 UTC, 1459 supplied bytes, 22481 total input, 170 output
including 52 reasoning. FAIL. The harness expected a single completed item
and discarded the reply before grading. Its event composition is unknown.
Record item types and allow reasoning metadata separately, still reject tool
calls and extra messages. D2 uses the declared caps and same model and
contract with the updated event check. Reserve the correction for D1.

D2 consumed 21:23 UTC, 1473 supplied bytes, 22485 total input, 220 output
including 103 reasoning. FAIL, ungraded. Reproduced event check failure,
two CLI error events alongside a completed turn with one agent message.
Record diagnostic categories separately and save the entire bounded answer
before exact grading. Still require one completed turn and one agent message
without tool use. Use the single correction on D1 with this harness change
only. Same question, input, model and caps. No further development.

Correction consumed at 21:25 UTC, D1 same input hash, 1459 bytes, 22481
total input, 176 output including 58 reasoning. PASS exact answer. Two
diagnostic events including a model event limit runtime attribution. Freeze
development. H once with the same contract, model, parameters and caps,
only H supplied, retain diagnostic information locally. No reruns left.

H used 21:25 UTC, 1491 supplied bytes, 22490 total input, 250 output
including 129 reasoning. PASS exact facts, confidence and all required
actions. H diagnostics were unavailable code mode and shortened skill
catalog. The full text-only contract was supplied directly. The requested
model accepted both completed turns. The two ungraded runs remain failures.
All four supplemental slots spent, all four prior slots spent, prior owner
summary spent. Identical deterministic checks now ship with the projection.
Keep human verification and disabled scheduling. No general reliability claim.

### Candidate and restoration scope

Existing stdio installation under the M4 Runtimes checkout, clean at the
original base. Private legacy-1/plan.json holds exact target, file manifests,
installed tool-name proof and recovery. The only intended runtime delta is
compiled rules.js and its two map files from the reviewed head. No switch
of the client entry point, upstream keys, tracked source or active sessions.
Preflight tool-directory manifest 67ca6bb4d325520dad361a012b39f02a7ae3ee6b3382b64c35cf7158c6e065aa,
candidate 6248480102a7618f3486d31d570f7cf55ee7b5bf38487ae0345599c73ea61b23.
Rehearsed forward and reverse atomic swap on copies. Stop on drift. Check
the entire dist, 19 names and default set against the explicit inclusive
read. Reverse only on the exact installed state, verify bytes and original
inode. Preserve one additional operation and its own restore only for an
independently reviewed correction.

Private credential-plan.json records separate M4 and staged M6 owner-only
targets, verified absence, verification and restoration. No client enrollment
until direct addresses, DNS and gateway are proven. The approved M6 transport
runs toward M4. No M4 trust pin for the reverse direction. The system socket
job replaces the earlier per-user proposal. No shared registration, DNS,
certificate or service action until ownership and safe recovery are proven.

Independent review at f25e149 found failed preflight could miss the start
receipt, mixed profile DNS and string selectors could lose evidence, partial
client proof could pass, and process health needed the same Origin guard.
Reproduced with fixtures. Claim before preflight, block demand relaunch,
require mixed checks, unify scopes and qualify client evidence. The operational
guards now reject optimized Python and protect exact partial staging. Exercised
empty, one-file and complete synthetic recovery. No extra model runs. Installed
BACENS validation accepted the offline shape. An isolated TLS fixture used
the installed renderer and binary, stripped spoofed headers and sent verified
authority, peer and scheme. No public ingress or production registration.
Native administrator readback was unavailable. No DNS answer for the target,
no verified TLS, and the normal controller preserves the existing certificate
mode. One-label dedicated issuance remains unresolved. No live start.

Delta review at d965f47 cleared startup, Origin, scopes, mixed DNS and legacy
guards. Five omitted checklist items and a surplus action were still accepted
in client verification. Reproduced all six and require exact sets. Reject a
missing staged credential after its identity is recorded. Synthetic drift
test passed. Evidence-only model regrading retained both graded passes.

## Attended operation and promotion • December 21

Owner chose reuse of the verified managed wildcard without key access,
new orders or renewal changes. Resume reviewed head 58bbdcb and retain
legacy installation and both distinct credentials. M4 fresh discovery
confirmed the seven applicable skill sources against environment 23c598c.
Use the existing local clients and the Codex app-server's direct discovery
and tool calls in ephemeral threads. No model evaluation or default change.
Owner authorized only the two new client entries, each with exact restoration.

Private attended records hold protected preflight hashes, DNS plan and
readback. Initial private mapping saved once by the owner, one correction
remaining if justified. Preserve continuity of all other limits. Registration
and two dedicated starts unused at intake. Record identity, exact artifact,
configuration, recovery and installed job state privately before any start.
After successful M4 and M6 qualification only, one independently reviewed
promotion and one restoration are available. Prefer in-place mode transition,
preserve the controlled worker, cap runtime recovery, test failures in isolation.
No forced restart, reboot, additional model evaluation or recurring checks.

Both Macs confirmed the one private address and expected route. Protected
readback confirmed matching live, registered and saved state and wildcard.
Fresh bundled Codex fixture discovery and both calls passed without a model
turn. Review of d85d63c found startup and interrupted recovery risks. Added
a malformed-release regression, before-state identity and exact launchd
ownership checks. Promotion now watches a private file, never signals a
saved PID. Stage its identity before exclusive publication and guard mode
withdrawal. Missing supervisor identity requires immediate reconciliation
before any boot. No blind continuation. Private attended records contain
the resolved target, artifacts, configuration digests and rollback details.

### Controlled start 1 and restoration

9ba67b4ca9417579c4a1908cefd924c478dfaefb consumed start 1 and its reserved
restoration. Origin failed before gateway registration. The initial rollback
withdrew the owned plist and unloaded the job. A strictly matched leftover
socket was refused, unheld and created during that bootstrap. Preserved its
inode under the same recovery, verified job, socket, plist and installation
absence, protected registry and both saved files byte-identical, live config
matched and incumbent checks unchanged. No registration attempt. Existing
credentials and DNS retained. The disposable launchd regression reproduced
Darwin ENOPROTOOPT (42) on SO_ACCEPTCONN. Reasserting listen only after
validating the existing Unix binding passed descriptor inheritance, peer
identity and withdrawal. Add protected stale socket verification to recovery.
One corrective start with its own complete restoration remains. Promotion
and registration have not been used. Never repeat a live start after this
correction. Resolve exact head and new artifacts in attended/adopt-2.

407532f descriptor review passed. Added one more interrupted-bootstrap
regression before live effect. The operator must recover the fresh socket
identity under proven job ownership before unloading on a timeout. Unknown
ownership blocks recovery. No second bootstrap yet. Prior candidate packages
stay private and inactive. The resolved package replaces only unstarted
preparation.

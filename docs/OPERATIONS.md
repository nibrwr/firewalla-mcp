# Firewalla security service operator guide

## Boundaries

The M4 target is one private HTTPS hostname with the path `/mcp` under
BACENS. The URL is usable only after registration and client verification.
BACENS terminates TLS on its existing listener. A launchd Unix socket
connects the dedicated origin to that gateway. The direct TLS adapter
remains for separate qualification. Never activate it as a fallback on M4.
Existing stdio remains a separate, higher-detail local integration.

```mermaid
flowchart LR
  C[M4 or M6 client] -->|HTTPS and per-client bearer| G[BACENS private HTTPS]
  G -->|Unix socket| O[Kernel peer, authority, source and grant checks]
  O -->|Two fixed tools| S[Stateless MCP]
  S --> P[Minimized snapshot and health]
  L[M4 snapshot CLI] --> P
  P -->|One shared refresh| R[Identity-bound reader]
  R -->|HTTPS login| V[Vendor account service]
  R -->|Encrypted requests with matching reply IDs| B[Paired appliance]
  A[Existing local stdio] -->|Separate operational reads| B
```

The locked node-firewalla client uses an external HTTPS pairing login even
for local appliance reads. The vendor box protocol carries encrypted messages
over local HTTP with a bearer header. It lacks transport TLS on that leg.
Keep it on the existing trusted M4 network. It is unsuitable as a client
transport. Pairing material may confer privileges beyond the reads allowed
by this server. Never export it or a login response.

We retained the existing source. [Firewalla's supported MSP API](https://help.firewalla.com/hc/en-us/articles/5345330648083-Getting-Started-with-the-Firewalla-MSP-API)
needs its own authorized MSP access. No migration or enrollment is implied.
The [local SDK](https://github.com/lesleyxyz/node-firewalla) supplies the
login, messages and crypto. The adapter intercepts only its login HTTP import
to enforce the fixed destination, timeout, size limit and redirect denial.
A changed SDK import path blocks the LAN reader. Requalify a dependency
change before deployment. Never route a bearer from a LAN caller upstream.

## Prepare privately

Use the verified Node 26 runtime on M4 and the reviewed lockfile. Build in an
isolated checkout with `npm ci --ignore-scripts --offline --no-audit --no-fund`
and `npm run build`. Run `npm test`. On the qualification Mac include the
loopback test with the public CPython test fixture.

```sh
CPYTHON_TEST_CERT="$(python3.12 -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')/test/certdata/keycert.pem" npm test
```

Use approved material in an owner-only service environment,
outside Git. The template is inert and has no real bindings.

| Input | Required evidence |
| --- | --- |
| FIREWALLA_IP | Exact approved private appliance IPv4 address |
| FIREWALLA_PUBLIC_KEY_PATH and FIREWALLA_PRIVATE_KEY_PATH | Owner-only regular pairing files on M4 |
| FIREWALLA_IDENTITY_SHA256 | Lowercase SHA-256 of the UTF-8 JSON array of four strings with no spaces, in order IP, group _id, app eid, wrapping-key eid. Use an independently verified local pairing record. Never print the source array. |
| FW_ENDPOINT | Canonical dedicated HTTPS URL, DNS hostname, standard port 443 on BACENS and exact /mcp path |
| FW_BIND | One RFC 1918 address owned by M4. All DNS answers must equal this address. |
| FW_TLS_CERT and FW_TLS_KEY | Direct TLS fixtures only. Must be absent for the M4 origin |
| FW_ACCESS_FILE | Owner-only regular JSON file. An array of one or two objects on M4 with only address (approved client source IPv4) and sha256 (unique lowercase SHA-256 hex of its dedicated opaque bearer). |
| FW_START_RECEIPT | Fresh absolute path in a protected operator directory for one authorized start. Never reuse, delete or automatically replace a receipt. |

Use a separate, independently generated 256-bit bearer for each client.
Pairing file bytes are pinned at process startup, with ownership, mode and
file type verified on each login through the same descriptor. Symlink or
content changes fail closed. Vendor rotated group keys refresh separately.
Only BACENS may terminate client TLS. No public forwarding.
Refuse reuse of a pairing token, another integration's bearer or a shared
gateway key. The access file is rechecked before processing and before
returning data. A missing or invalid list denies access. Test revocation
with fixtures only. Never pass credentials on a command line or in a URL.

`node dist/observe.js` uses only the four appliance inputs. It returns one
minimized JSON observation on stdout and exits. Keep even the summary private.
`node dist/serve.js --check` checks local inputs, DNS, certificate name,
validity and key loading without binding. This cannot establish trust on M6,
route ownership, actual pairing or permission to start.

## Client and interpretation

After verified provisioning, use [Codex Streamable HTTP configuration](https://developers.openai.com/codex/mcp/)
with the actual approved URL and the name of a client-local environment
variable. This example is intentionally non-routable.

```toml
[mcp_servers.firewalla_security]
url = "https://firewalla-mcp.example.invalid/mcp"
bearer_token_env_var = "FW_AUDIT_BEARER"
enabled_tools = ["firewalla_security_snapshot", "firewalla_health"]
```

Use a direct connection from the approved IP. Clients must trust the chain.
The server implements [stateless Streamable HTTP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
with the locked [TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk/tree/v1.x).
POST only. GET returns 405 after authorization. No session IDs, SSE backlog,
request batches, caller-selected fields, resource reads or writes.

Call **firewalla_security_snapshot** with an empty object. Follow it with
**firewalla_health**. A fresh observation must match the reported time and
be under 30 seconds old. Health starts unknown. An expired snapshot is never
returned as a substitute after an outage. Two callers can share one observation,
with up to eight HTTP requests in progress, 16 sockets and 16 KiB bodies.
Retry once after a transient upstream failure with 150 ms backoff and new
login material. Login and box timeouts are 5 and 6.5 seconds per attempt.
A failed collection has a five-second cooldown.

The timestamp is the M4 read start, not the appliance's last policy change.
The policies operation and init inventory can differ. Compare both, never
sum them. Missing disabled is a legacy candidate, shown separately. Numeric
and textual zero are explicit enabled flags. Unrecognized flag values stay
unknown. Coverage is partial on continuation markers or total disagreement.
A matching vendor total only covers that feed. Explicit match counts of
zero cannot rule out missing direction or profile data. Check
`unknownAllowDirection` and `profileDohUnknown`. The legacy feature summary
also uses null for unrecognized policy states. These fixed operations have
no verified cursor contract. Do not guess a cursor, fetch arbitrary pages,
or call an unpaginated list complete. Oversized or malformed inputs fail
or yield null for unavailable optional sections.

Schema 2 adds up to 24 allow rows per feed, profile controls, exception
match classes and host monitoring gaps. A row number is one-based within
its feed and observation. Never join rows across reads by index. Check
`omitted` per section and nulls for missing feeds. Scope lists include
recognized selectors only. Empty lists cannot establish global scope.
A positive hit count does not date a connection. Treat interface enablement,
server flags and active peers as separate. The server emits deterministic
`review.facts`, confidence and the minimum `review.checks` list. Suppress
any interpretation that omits an item, changes a fact or invents evidence.
Compare the same observation with the owner app before proposing changes.

Use the [local audit skill](../skills/firewalla-security-audit/SKILL.md).
Global state, exceptions, profile overrides and conditional rules do not
establish per-device behavior. Review [rule hierarchy](https://help.firewalla.com/hc/en-us/articles/360008521833-Manage-Rules)
and [forwarding policy](https://help.firewalla.com/hc/en-us/articles/1500009502622-Create-Port-Forwarding-on-Gold-Purple-Orange-Series)
in the owner app. Null means unknown. No active probes. Retain evidence
privately and check each model assertion against the snapshot.

## Adoption and recovery

1. Reconfirm the issue grant, remaining limits, main and exact independently
   reviewed PR head, clean build, artifact and private configuration hashes.
   Resolve the private endpoint and local evidence reference in TASK-PACKET
   before acting. Check for a different active writer, existing services,
   listeners, disabled overrides, file conflicts or intervening edits.
2. Prepare the [BACENS origin](BACENS.md) and the dedicated system job running
   as the existing pairing owner. Validate the rendered plist with plutil.
   The launchd socket persists. A one-use receipt prevents a second listener
   activation without a separately resolved correction. Require private DNS/TLS, both grants,
   verified known-good stdio and connector status, two restoration reserves,
   and a tested recovery for the exact before-state. Stop if any are missing.
3. Only with all gates satisfied, bootstrap the reviewed plist once. RunAtLoad
   counts as the initial start. Do not kickstart it. Count an ambiguous start. Read back label, PID, executable
   and artifact hashes, sole listener and private binding. Confirm untrusted
   certificates, absent or wrong tokens and wrong origins fail. Use synthetic
   revocation only. On M4 and M6 initialize, list exactly two tools, call the
   snapshot concurrently and check freshness and isolation. Recheck earlier
   clients without starting any paused job.
4. On failure or new risk, verify actual job, PID, hashes and before-state
   before stopping only the task-owned candidate. For verified absence, unload
   only that registration and set aside only matching new files privately.
   If replacing an authorized dedicated job, restore its exact saved files,
   configuration and prior activation state. Verify listener, job and file
   readback, prior clients and unrelated service state. Never overwrite drift.
   Stop on uncertainty. Only a reproduced and repaired cause, renewed review
   and full affected proof can permit the one corrective start. Reserve a
   complete restoration for it. No automatic continuation.

### Troubleshooting

401 means missing, revoked, changed or incorrectly scoped client access.
403 means a peer, Host or Origin mismatch. 400 indicates a malformed
request or unsupported method or argument. Inspect the approved client
settings without exposing headers. For unavailable data, inspect current
identity, reachability and freshness locally. Re-read after the cooldown.
Never repoint to the first paired group or disable TLS validation.

### Recurring reviews remain disabled

[Proposed limits](../evaluation/recurring.disabled.json) are data only.
After a new owner decision, compare one monthly minimized snapshot with
the previous approved local baseline. Review changes to allows, exceptions,
monitoring and DNS, list missing evidence, and require human interpretation.
No collector, notification, external storage, scheduled model calls or
automatic remediation is included.

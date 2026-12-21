# M4 private origin and recovery

The M4 candidate uses the [BACENS registration controller](https://github.com/nibrwr/home-dashboard/blob/main/docs/LAN_TLS/OPERATOR_GUIDE.md).
The dedicated system job runs under the pairing owner. BACENS owns the
protected directory, TCP 443, DNS-01 automation, certificate and renewal.
The application never reads the gateway key. Keep access logs off.
Use a unique lowercase label, two verified private host /32 entries and
application authentication. Never grant an entire network.

## Qualify on M4

Build the TypeScript and the small macOS socket binding using matching
Node headers. Run these in the isolated checkout. The native module is
needed only by the BACENS entry point.

~~~sh
npm run build
clang -Wall -Werror -bundle -undefined dynamic_lookup -I/opt/homebrew/include/node deploy/gateway.c -o dist/gateway.node
CPYTHON_TEST_CERT="$(python3.12 -c 'import sysconfig;print(sysconfig.get_path("stdlib"))')/test/certdata/keycert.pem" TEST_GATEWAY_NATIVE=1 npm test
python3 -IB tests/recovery.py
python3 -IB tests/client.py
plutil -lint deploy/com.nibrwr.firewalla-security-mcp.plist.in
~~~

Require a protected service environment as in [operations](OPERATIONS.md).
Verify the installed gateway UID, protected parent ownership and 0750
traversal boundary against the BACENS baseline. The socket mode follows
the installed same-host design inside that directory. The origin checks
the kernel UID with getpeereid on every request. It requires the exact
hostname, one private forwarded address and HTTPS. A change in the Node
socket handle or UID must fail closed. Check the compiled module and
non-listening configuration with `node dist/origin.js --check` before use.
Only launchd may supply the single named Unix stream. No TCP listener.

## Provision in order

1. Keep a private receipt with the exact target, prior state, change,
   postflight, restore procedure and consumed attempt before each operation.
   Check prior DNS records and ownership in the [Firewalla Custom DNS Rules interface](https://help.firewalla.com/hc/en-us/articles/360056024294-Guide-How-to-configure-Custom-DNS-Rules).
   One exact private mapping to the verified gateway is sufficient. Check
   for conflicting AAAA, wildcard or aliases. Restore only this mapping to
   its previous state, then recheck both resolvers. Never use hosts-file
   shortcuts, public records or an upstream command.
2. Verify the Certificate Manager plan and live registration under the
   installed controller lock. A protected inventory projection alone can
   be stale. The normal controller preserves the active certificate policy.
   Dedicated issuance requires a supported isolated staging and production
   path preserving renewals. Do not change the shared certificate mode or
   publish a private label to certificate transparency as a workaround.
   An existing verified wildcard can cover a new label without another
   order if the owner selects that strategy. Confirm SNI and normal trust
   on both clients. Leave renewal and existing services untouched.
3. Install separate owner-only client files outside source. Admit only the
   SHA-256 digest of each independent bearer paired with its confirmed LAN
   source. Check for duplicates. Revoke by withdrawing its single grant
   from the protected file using a verified atomic replacement. The file is
   rechecked on every request including before data is returned. No peer
   enrollment or appliance pairing changes. With no grants the origin denies
   all clients. Undo unactivated provisioning only by setting aside the
   matching newly staged files. Stop if custody or usage is uncertain.
4. Validate the one additional registration against the installed validator.
   The Unix origin is firewalla-mcp.sock directly under the protected backend.
   Require BACENS monitoring, previous-config rollback, 16384 request bytes,
   15 seconds, and GET /health returning only
   `{"status":"ok","service":"firewalla-mcp"}` for admitted sources. It
   establishes process reachability only. The authenticated MCP health tool
   reports observation freshness. The [Caddy upstream](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
   must remove incoming forwarding headers and reconstruct them from the TLS
   connection. Verify registered routes, live config, persisted active and
   previous config, backend socket and intentional disablement before acting.
   Retain protected snapshots of all three files. Require the exact expected
   one-service delta. Use the installed controller and verify readback under
   its lock. Preserve the separate registry and all other routes on recovery.

Follow the [adoption gates](OPERATIONS.md#adoption-and-recovery). RunAtLoad
provides startup and the socket remains launchd-owned. During qualification
the process can reconnect to an unavailable appliance, but process failure
requires diagnosis. A second activation with the same receipt cannot serve.
LaunchOnlyOnce prevents demand relaunch and KeepAlive is off. The persistent receipt blocks a subsequent boot from serving again during qualification. Requalify normal restart policy after the owner accepts the service. Never allow an uncontrolled launch loop or consume the
second start to simulate failure. On a failed start inspect launchd, receipts
and listeners, withdraw only the matching new registration using the approved
rollback, verify prior registry and active, previous and live configurations,
then boot out only the matching job and verify prior absence. Test the
incumbents. Stop on drift. No live recovery claim from fixtures alone.

## Client acceptance

After DNS, registration, source grants and ordinary TLS trust pass, run
`python3 -IB deploy/check_client.py M4` locally. On M6, in the reviewed
checkout, use the already pinned alias in place of M4_ALIAS once.

~~~sh
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes M4_ALIAS 'cat "$HOME/Library/Application Support/Firewalla MCP Clients/M6-transfer.json"' | python3 -IB deploy/check_client.py --receive
~~~

Use only this private pipe, never a terminal dump, copy buffer or shared drive.
Check custody before retiring the M4 transfer copy. On subsequent M6 checks
use `python3 -IB deploy/check_client.py M6`. An existing file blocks a second
transfer. A failed check may leave the safely received credential in place.
The check prints only disposition. It verifies DNS, peer address, TLS, missing
token rejection, initialization, both read-only names, evidence and freshness.

## Local compatibility

The guarded legacy installation exchanges just the tools directory with a
verified same-volume copy. The only changed files are the compiled rules
module and its JavaScript and declaration maps. The untouched original inode
is retained privately. Compare every runtime file to the manifest and compare
new stdio tool names and active rule identifiers against the inclusive result.
To restore after failure use the same exchange with reversed hashes and both
exact directories. Confirm the original inode, entire dist manifest and prior
tool list. Never stop existing clients. Reopen a session to load new code.
Rebuilding the unmerged base checkout would remove this runtime correction.

## Attended promotion amendment

Use the existing wildcard on its existing gateway. The key, DNS-01 and
renewal stay under BACENS control. The offline validator and the protected
operator must agree on the one-service delta. The reviewed operator saves
the exact before-state under its own protected recovery directory and locks
the production controller through registration and readback.

The job starts one unprivileged supervisor and retains the launchd Unix
listener. A worker inherits only that validated listener on descriptor 3.
During qualification, any worker exit stops service. A controlled receipt
prevents another start. Use the reviewed promotion only after both fresh
Codex sessions pass. A private revision marker changes the supervisor's
recovery policy without replacing the worker or consuming a corrective
start. A new boot with that marker starts normally. Per supervisor lifetime,
at most two worker recoveries are allowed, after 5 and 30 seconds. Shutdown,
marker withdrawal and exhausted recovery stop retrying. A supervisor failure
requires attended review. The promotion reserve returns to the same controlled
process by withdrawing the exact marker, acknowledging the mode and rechecking
the same client journeys. Stop on PID, revision, grant or configuration drift.

The client installer adds only the firewalla_security table with its two
allowed tools and a local [Codex header helper](https://developers.openai.com/codex/config-reference/).
The helper reads the existing private per-Mac file. Never run it manually.
The legacy firewalla registration stays intact. An owner-only recovery
directory retains the original configuration inode. The installer tests a
[fresh Codex thread](https://developers.openai.com/codex/app-server/) via
mcpServerStatus/list and mcpServer/tool/call, without a model turn.
On failed qualification exchange only an unchanged candidate with its
verified original. Never overwrite intervening client changes.

### Darwin listener recovery

Run `python3 -IB tests/activation.py` in the logged-in Mac session. This
isolated local fixture has no appliance credentials. It uses the installed
launchd descriptor API, an inherited Unix stream and the kernel peer UID.
Darwin returned ENOPROTOOPT for SO_ACCEPTCONN on the launchd Unix socket.
Check family, type and exact binding, then require listen on that descriptor
to succeed. Bootout can leave the socket pathname. Preserve only the recorded
inode after the service is absent, the socket refuses connections and no
process has it open. Never unlink an unknown listener.

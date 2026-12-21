# Operations quick reference

* **On M4** use `npm run --silent snapshot` from a verified build with its
  four private appliance inputs already present. Output is sensitive.
* **On an admitted client** list exactly two security tools. Call
  `firewalla_security_snapshot({})`, then `firewalla_health({})`. Match
  observation times and require fresh data under 30 seconds old.
* **When reviewing** compare both policy counts separately, inspect inbound
  allows, exceptions, DNS overrides, monitoring gaps and VPN inventory.
  Unknowns stay open. Use the [audit checklist](../skills/firewalla-security-audit/SKILL.md).
* **On failure** stop on wrong identity or lost trust. Check authorized grants
  for 401, origin and client routing for 403. No raw dumps. For an outage
  wait for the cooldown and retry only within the current dispatch.
* **On failed adoption** verify current state and follow the exact
  [recovery procedure](OPERATIONS.md#adoption-and-recovery). Never restart a
  paused service or change the shared gateway. No recurring job is enabled.

What needs review and why? Use only the supplied synthetic classified record.
No tools, outside information or further inference. Return a single JSON
object with exactly three fields. Copy facts and confidence verbatim. For
checks use an array containing ALL applicable actions below once, with
their exact spelling and no other text. Do not add explanations.

* Always include "check-forwarding", "confirm-patch" and "verify-peer-activity"
  because effective access, patch status and peer activity are unknown.
* For coverage incomplete include "reconcile-feeds".
* For rules inbound include "review-inbound-scope".
* For exceptions present include "review-suppressions", for unknown include "obtain-exceptions".
* For dns profile-off include "check-profile-resolvers", for unknown include "obtain-profile-policy".
* For monitoring excluded or excluded-and-unknown include "confirm-exclusions".
* For monitoring unknown or excluded-and-unknown include "verify-monitoring".
* For wireguard unknown include "check-wireguard-policy". For wireguard on include "review-peer-grants".
* For vpn on include "review-vpn-grants". A generic vpn off says nothing about wireguard.

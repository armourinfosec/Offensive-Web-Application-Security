# WSTG Business Logic Testing

Business Logic Testing is the WSTG category that asks whether the application's *rules* — not its code — can be defeated: whether a workflow can be replayed out of order, a usage limit exceeded, a value forged in transit, or a file upload abused to plant something the business never intended to accept. It runs late in this module because every case here depends on first understanding what the application is supposed to do, knowledge earned during mapping and confirmed while working through the mechanical categories that precede it.

## Scope of this category

BUSL covers ten checks: business-logic data validation, the ability to forge requests, integrity checks on values that pass through the client, process-timing side-channels, limits on how many times a function can be invoked, circumvention of multi-step workflows, defenses against application misuse, upload of unexpected file types, upload of malicious files, and — new in WSTG v5.0-dev — payment functionality. Two cases are a deliberate exception to this vault's usual grouping: WSTG-BUSL-08 and WSTG-BUSL-09 test file-upload validation, but route to `File-Handling/` (19 notes) rather than `Business-Logic-and-Race-Conditions/` (12 notes), because defeating an extension check or a magic-byte check is a file-handling mechanism, not a workflow-abuse one, whatever chapter WSTG itself files it under.

## Testing order

Every case here shares a property nothing earlier in this module does: none of it is discoverable by a scanner, which cannot know a discount code should apply once, or that workflow step three presumes step two happened. Finding these means reading the application the way its designers did — walking every screen, noting every stated rule — before a request is altered. That is why BUSL runs after WSTG-INFO's mapping and after the mechanical categories (WSTG-CONF, WSTG-IDNT, WSTG-ATHN, WSTG-ATHZ, WSTG-SESS, WSTG-INPV) have characterised the surface. Start from the rules an application states about itself: WSTG-BUSL-01 (data validation) alongside WSTG-BUSL-05 (function-use limits), read from the same specification. WSTG-BUSL-02 and WSTG-BUSL-03 follow together, testing whether a client-returned value can be forged or merely re-checked rather than re-derived. WSTG-BUSL-06 (workflow circumvention) and WSTG-BUSL-07 (misuse defenses) come next, once step order is known well enough to try skipping it. WSTG-BUSL-08 and WSTG-BUSL-09 (upload) are scheduled with the `File-Handling/` work. WSTG-BUSL-04 (process timing) can run whenever the surface is stable — this vault's own timing-oracle finding surfaced during WSTG-IDNT-04 and WSTG-ATHN-03 testing, so revisit that evidence rather than re-probing. WSTG-BUSL-10⁵ (payment) runs last, against a checkout already mapped from -01 and -05.

## Test cases

| ID | Test | Where it's covered |
|----|------|--------------------|
| WSTG-BUSL-01 | Test Business Logic Data Validation | [[Business-Logic-and-Race-Conditions/Coupon-and-Discount-Stacking\|Coupon and Discount Stacking]] — generous reading, see below |
| WSTG-BUSL-02 | Test Ability to Forge Requests | [[Business-Logic-and-Race-Conditions/Trust-Boundary-Confusion\|Trust Boundary Confusion]] |
| WSTG-BUSL-03 | Test Integrity Checks | [[Business-Logic-and-Race-Conditions/Trust-Boundary-Confusion\|Trust Boundary Confusion]] |
| WSTG-BUSL-04 | Test for Process Timing | [[Business-Logic-and-Race-Conditions/Process-Timing-Attacks\|Process Timing Attacks]] |
| WSTG-BUSL-05 | Test Number of Times a Function Can Be Used Limits | [[Business-Logic-and-Race-Conditions/Coupon-and-Discount-Stacking\|Coupon and Discount Stacking]] — generous reading, see below |
| WSTG-BUSL-06 | Testing for the Circumvention of Work Flows | [[Access-Control-Testing/Multi-step-process-with-no-access-control-on-one-step\|Multi-step process with no access control on one step]] |
| WSTG-BUSL-07 | Test Defenses Against Application Misuse | [[Business-Logic-and-Race-Conditions/Client-Enforced-Constraint-Bypass\|Client Enforced Constraint Bypass]] |
| WSTG-BUSL-08 | Test Upload of Unexpected File Types | [[File-Handling/File-Upload-Vulnerabilities/File-Upload-Vulnerabilities\|File Upload Vulnerabilities]] — routed to File-Handling, see Scope |
| WSTG-BUSL-09 | Test Upload of Malicious Files | [[File-Handling/File-Upload-Vulnerabilities/Upload-Filter-Bypass\|Upload Filter Bypass]] — routed to File-Handling, see Scope |
| WSTG-BUSL-10⁵ | Test Payment Functionality | [[Business-Logic-and-Race-Conditions/Payment-Functionality-Testing\|Payment Functionality Testing]] |

Two rows need a closer look. WSTG-BUSL-01 and WSTG-BUSL-05 both resolve to the same Coupon and Discount Stacking note, which does self-cite both IDs — but one note carrying two separate WSTG cases (general business-logic data validation, and function-use-limit enforcement) is a generous reading in its own right. WSTG-BUSL-04 and WSTG-BUSL-10⁵ each now have their own dedicated note — Process Timing Attacks, and Payment Functionality Testing — rather than borrowing from an adjacent finding or a note built for a different case.

## Beyond WSTG

**Race conditions.** Neither WSTG v4.2 nor v5.0-dev has a race-condition test case, so no row above routes to one — yet a race is a business-logic flaw by nature: it defeats a rule the application really does enforce, by arriving faster than the rule can be applied. Test it in this phase, against the same limit, coupon, and workflow endpoints this category already exercises: [[Business-Logic-and-Race-Conditions/Race-Conditions/Race-Conditions-and-TOCTOU|Race Conditions and TOCTOU]] for the check-then-use window, [[Business-Logic-and-Race-Conditions/Race-Conditions/Limit-Overrun-Races|Limit Overrun Races]] for single-use and balance abuse, and [[Business-Logic-and-Race-Conditions/Race-Conditions/Single-Packet-Attack|Single-Packet Attack]] for the delivery technique that makes them reliable. No WSTG ID is invented for any of them; the gap is the standard's, not the application's.

## What "done" looks like

Every stated business rule — usage limits, eligibility, workflow ordering, combinability — tested against a request that ignores it, not merely reviewed in the UI. A forged or replayed request backed by the actual request/response pair that produced the bypass, not a description of what should be possible. Upload validation tested at every layer an application claims to check, with each bypass attributed to the specific layer it defeated. The timing side-channel measured statistically, across enough samples to separate signal from jitter. Payment-adjacent findings tied to the specific state a manipulated order reached — refused, clamped, or accepted at a distorted total.

## Common false positives

- A promotion rejected in the UI read as enforced server-side, when the same request replayed directly against the API still succeeds.
- A single slow response on WSTG-BUSL-04 treated as a timing leak without comparing distributions across repeated samples.
- An upload rejected by a client-side extension filter treated as validated, when a renamed extension or altered magic bytes still reach the server.
- A workflow step that merely re-orders on screen mistaken for one unreachable out of sequence at the request level.
- A per-session discount limit read as a real per-customer limit, when it is bypassed by clearing cookies or registering a new account.

## Evidence to capture

- The full request/response pair for every forged, replayed, or out-of-order request, including the state it produced.
- The exact sample counts and measured timing distributions behind any WSTG-BUSL-04 finding, not a single data point.
- The uploaded file itself alongside the specific bypass technique (extension, MIME, magic-byte) that defeated each validation layer.
- The order or account state resulting from any payment-adjacent or limit-bypass finding, captured once rather than repeated at volume.

Feeds [[Evidence-and-Reporting-for-Web-Findings]].

## Coverage gaps

No true gaps in this category — all ten cases resolve to a vault target, though WSTG-BUSL-01 and WSTG-BUSL-05 do so on a generous reading noted above rather than a dedicated one-to-one match.

## References

OWASP WSTG v4.2 §4.10 [Business Logic Testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/10-Business_Logic_Testing/).

⁵ added in WSTG v5.0-dev; not present in stable v4.2. Source: [WSTG checklist, master branch](https://github.com/OWASP/wstg/blob/master/checklists/checklist.md).

## Related

- [[Business-Logic-and-Race-Conditions/Coupon-and-Discount-Stacking|Coupon and Discount Stacking]]
- [[File-Handling/File-Upload-Vulnerabilities/File-Upload-Vulnerabilities|File Upload Vulnerabilities]]

## Navigation

Previous: [[WSTG-Weak-Cryptography]] · Up: [[Methodology/Readme|Methodology]] · Next: [[WSTG-Client-Side-Testing]]

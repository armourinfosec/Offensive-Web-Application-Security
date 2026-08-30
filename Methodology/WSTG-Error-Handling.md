# WSTG Error Handling

Error Handling is the WSTG category testing whether an application's failure paths leak more than a generic message — stack traces, internal file paths, query fragments, or framework and version banners — to a client that merely triggered an unexpected condition. It is the smallest WSTG category, and it runs immediately after Input Validation because most of its probes already generated the malformed input needed to surface it.

## Scope of this category

ERRH covers two cases: whether the application's own error pages leak internals, and whether a raw language or framework stack trace ever reaches the client. It excludes the vulnerability that produced the error in the first place — a stack trace surfaced by a SQL injection probe is evidence for both INPV-05 and this category, but the injection itself is scored there, not here. It excludes verbose banners that are not error-triggered, such as a `Server` header sent on every response — Configuration and Deployment Management's concern. A boundary worth stating plainly: in stable WSTG v4.2, ERRH is a two-ID category where only one ID carries independent content — WSTG-ERRH-02's own page is a retired merge stub folded into WSTG-ERRH-01 (see the callout below). Both IDs are still tracked here for citation stability, but a reader should not expect two independently-testable cases from the standard itself.

> [!warning] `WSTG-ERRH-02` is a retired stub in v4.2
> The current WSTG v4.2 text for `WSTG-ERRH-02` (Testing for Stack Traces) is a one-line merge stub: "This content has been merged into: Testing For Improper Error Handling" — WSTG-ERRH-01, its sibling case in this same category. The ID is retained here for citation stability. Practically, this means ERRH is a two-case category with one case's worth of independent WSTG content in the current stable release.

## Testing order

Test Improper Error Handling first (WSTG-ERRH-01): request a non-existent resource, submit a malformed content type, and force a generic application error to see what default page the framework serves. Test Stack Traces second (WSTG-ERRH-02), by revisiting the malformed and boundary-value inputs already sent during Input Validation testing and checking each captured response for a raw exception trace rather than sending new probes — this case is largely a re-read of evidence already on hand.

## Test cases

| ID | Test | Where it's covered |
|----|------|--------------------|
| WSTG-ERRH-01 | Testing For Improper Error Handling | [[Crypto-and-Configuration/Debug-and-Error-Leakage\|Debug and Error Leakage]] |
| WSTG-ERRH-02 | Testing for Stack Traces | [[Crypto-and-Configuration/Debug-and-Error-Leakage\|Debug and Error Leakage]] — retired ID, content merged into WSTG-ERRH-01 in v4.2; retained here for citation stability, see callout above |

Both cases resolve to the same note, which treats improper error handling and raw stack-trace disclosure as one continuous checklist rather than as two separately-tested behaviours. That pairing matches the standard more closely than it first appears: in WSTG v4.2, WSTG-ERRH-02 is itself a retired merge stub folded into WSTG-ERRH-01 (see callout above), so this router's single-note mapping and OWASP's own v4.2 text agree there is really one case's worth of content here, carried under two IDs.

## What "done" looks like

A verdict recorded against both cases from a single evidence pass over payloads already sent elsewhere in the assessment. Every leaked internal path, query fragment, or framework version noted against the endpoint that triggered it, not just "verbose errors present." A statement of whether errors are handled consistently — a custom 404 page coexisting with a raw exception trace on a 500 is a partial fix, not a pass.

## Common false positives

- A styled, custom-looking error page assumed safe without reading its body — some frameworks wrap a real stack trace inside branded HTML.
- A verbose error reproduced only in a non-production or debug-flagged environment, misreported as present in the assessed target.
- A generic `500 Internal Server Error` with no body treated as a finding, when nothing was actually disclosed beyond the status code.

## Evidence to capture

- The exact request that triggered each disclosure and the full raw response body, not a screenshot cropped to the interesting part.
- The specific internal detail disclosed — file path, stack frame, query fragment, framework/version string — quoted directly from the response.

Feeds [[Evidence-and-Reporting-for-Web-Findings]].

## Coverage gaps

No coverage gaps in this category — both cases resolve to a vault target. WSTG-ERRH-02 is a special case, not a gap: its v4.2 text is a retired merge stub (content folded into WSTG-ERRH-01), so ERRH is in practice a two-ID category with one case's worth of independently-testable standard content — see the callout under Scope.

## References

OWASP WSTG v4.2 §4.8 [Testing for Error Handling](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/).

## Related

- [[Web-Application-Fundamentals/Informational-Only-Issues|Informational Only Issues]]

## Navigation

Previous: [[WSTG-Input-Validation]] · Up: [[Methodology/Readme|Methodology]] · Next: [[WSTG-Weak-Cryptography]]

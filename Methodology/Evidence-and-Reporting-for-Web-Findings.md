# Evidence and Reporting for Web Findings

Every category in this module ends its "Evidence to capture" section by pointing here, and everything captured here ultimately lands in a Penetration Test Report finding's Description, Steps to Reproduce, and Evidence blocks. Report structure, severity rating, and executive-summary writing are covered in CEH's Reporting module and are not repeated here — this note is only about what makes web evidence specifically usable.

## The request/response pair as the primary unit

A web finding is proven by the exact HTTP transaction that produced it, not by a description of the transaction. Capture the full raw request — method, path, headers, body — alongside the full raw response, before any manipulation, so a reader can see both the trigger and its effect in one pair. A summary like "the parameter was vulnerable to injection" is not evidence; the request carrying the payload and the response showing the database error is.

## HAR capture: when it helps and when it leaks

A HAR export earns its place when a finding depends on sequence — a redirect chain, an XHR fired after a client-side event, timing between token issue and use — that a single request/response pair can't show. It adds noise, not clarity, on a single-endpoint finding. HAR files also embed every cookie and bearer token active during capture, so a HAR taken from an authenticated session is effectively a credential dump. Redact session and auth headers before attaching one, and never capture against a shared or production account without knowing what it will contain.

## Screenshot conventions for client-side findings

Screenshots support, but never replace, the request/response pair. They matter most for client-side categories — DOM-based execution, a UI state a raw response can't convey — and should show the triggering console or network state, not just a rendered page. Annotate what the reviewer should notice; a bare screenshot with no callout forces them to guess.

## Reducing a finding to a minimal reproducing request

Before writing up a finding, strip every header, cookie, and parameter that the payload doesn't need, and re-test the reduced request to confirm it still reproduces. A finding still tangled in unrelated session state or extra parameters leaves a developer unsure whether the real cause was found, and a reduced request that keeps working is proof the vulnerability isn't an artifact of the original test sequence.

## What makes a finding reproducible without you

A developer with no assessment context should be able to replay the request, get the same result, and know why it matters. That requires the exact payload placement, the target host and account it was tested against, a baseline response for comparison, and the specific WSTG ID the finding maps to — enough that the fix can be verified by repeating the same minimal request, not by re-reading the narrative.

## Related

- Penetration Test Report Template
- [[WSTG-Client-Side-Testing]]
- [[WSTG-API-Testing]]

## Navigation

Previous: [[WSTG-API-Testing]] · Up: [[Methodology/Readme|Methodology]]

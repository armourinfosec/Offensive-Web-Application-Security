# WSTG API Testing

API Testing is the WSTG category for vulnerabilities specific to the API surface behind a web or mobile client, not the server-rendered pages the rest of this module assumes. It closes the module because most of what an API needs tested — injection, access control, business logic — is already covered earlier; what's left is genuinely API-shaped rather than page-shaped.

## Scope of this category

This category is small by design: WSTG v5.0-dev's two additions carry the real content here — WSTG-APIT-02⁵ (Broken Object Level Authorization, the API framing of IDOR) and WSTG-APIT-99⁵ (Testing GraphQL; see the callout below for why GraphQL carries two IDs). For depth beyond these three cases, the sibling course [[API-Security-and-Advanced-API-Exploitation/Readme|API Security and Advanced API Exploitation]] (134 notes) is the dedicated resource, especially its [[API-Security-and-Advanced-API-Exploitation/API-Authorization/Readme|API Authorization]] and [[API-Security-and-Advanced-API-Exploitation/GraphQL-Security/Readme|GraphQL Security]] modules.

> [!warning] `WSTG-APIT-01` is version-ambiguous
> In stable v4.2, `WSTG-APIT-01` is Testing GraphQL — the only API case that release defines. v5.0-dev renumbers GraphQL to `WSTG-APIT-99⁵` and reassigns `WSTG-APIT-01` to a new API Reconnaissance case, not represented in this module's v4.2 backbone. A bare `WSTG-APIT-01` citation is therefore version-ambiguous and must be qualified with a version. The two GraphQL rows in the table below are the same test case under two IDs, not two distinct tests.

## Testing order

Test WSTG-APIT-02⁵ (BOLA) first: it is the most consequential case here, and mapping which endpoints accept a client-supplied object identifier builds the inventory the other cases reuse. WSTG-APIT-01 and WSTG-APIT-99⁵ run together next as the same GraphQL test (see callout above): probe for an exposed `/graphql` endpoint, check introspection, and walk this vault's target note's nine-area checklist — introspection, resolver authorization, injection, query-depth DoS, and batching/aliasing abuse.

## Test cases

| ID | Test | Where it's covered |
|----|------|--------------------|
| WSTG-APIT-01 | Testing GraphQL | [[Modern-Web-and-API-Attacks/GraphQL-Security-Testing\|GraphQL Security Testing]] |
| WSTG-APIT-02⁵ | API Broken Object Level Authorization | [[Access-Control-Testing/Insecure-Direct-Object-References(IDOR)\|Insecure Direct Object References (IDOR)]] |
| WSTG-APIT-99⁵ | Testing GraphQL | [[Modern-Web-and-API-Attacks/GraphQL-Security-Testing\|GraphQL Security Testing]] |

WSTG-APIT-01 and WSTG-APIT-99⁵ now land cleanly: their shared target note has its own "What the WSTG test case actually checks" section walking all nine areas the case covers — introspection, resolver-level authorization, injection, DoS via nested/cyclic queries, and batching/aliasing — at WSTG-case depth, plus the v5.0-dev additions (field-suggestion schema recovery, alias-based denylist bypass), and points to the sibling [[API-Security-and-Advanced-API-Exploitation/GraphQL-Security/Readme|GraphQL Security]] module for the exploitation mechanics behind each one.

## What "done" looks like

A verdict on WSTG-APIT-02⁵ backed by an actual cross-account object-access request, not an assumption from the identifier scheme alone. GraphQL exposure recorded honestly as partial when only batching/aliasing was tested, naming introspection and per-field authorization explicitly if left untested.

## Common false positives

- An unguessable GUID treated as access control, when the object is still served to anyone who obtains one.
- A `/graphql` schema-validation error on one introspection query misread as introspection being disabled entirely.
- Gateway rate limiting assumed to cap GraphQL query cost, when one aliased document still performs hundreds of operations per request.

## Evidence to capture

- The cross-account request/response pair demonstrating BOLA, showing both accounts' identifiers.
- The GraphQL introspection query and its result, or the specific rejection if introspection is closed.
- The aliased or batched document that demonstrated amplification, with the operation count it produced.

Feeds [[Evidence-and-Reporting-for-Web-Findings]].

## Coverage gaps

No true gaps — all three cases resolve to a vault target.

## References

OWASP WSTG v4.2 §4.12 [API Testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/12-API_Testing/).

⁵ added in WSTG v5.0-dev; not present in stable v4.2. Source: [WSTG checklist, master branch](https://github.com/OWASP/wstg/blob/master/checklists/checklist.md).

## Related

- [[Access-Control-Testing/Insecure-Direct-Object-References(IDOR)|Insecure Direct Object References (IDOR)]]
- [[API-Security-and-Advanced-API-Exploitation/GraphQL-Security/Readme|GraphQL Security]]

## Navigation

Previous: [[WSTG-Client-Side-Testing]] · Up: [[Methodology/Readme|Methodology]] · Next: [[Evidence-and-Reporting-for-Web-Findings]]

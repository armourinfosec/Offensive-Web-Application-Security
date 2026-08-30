# WSTG Authentication Testing

Authentication Testing is the WSTG category that asks whether the application correctly proves the identity Identity Management defined a shape for — credential transport, default and weak credentials, lockout, schema bypass, persistence, password recovery, alternative channels, and multi-factor. It follows IDNT because the roles and account types just catalogued are what a broken login ultimately hands an attacker.

## Scope of this category

ATHN covers eleven checks: encrypted credential transport, default credentials, lockout mechanism strength, authentication-schema bypass, "remember me" persistence, browser-cache weaknesses, password policy, security questions, password change and reset functionality, weaker authentication in alternative channels, and — new in WSTG v5.0-dev — multi-factor authentication. It excludes what happens after a session exists (WSTG-SESS, tested later in this module) and what a successfully authenticated principal is permitted to do (WSTG-ATHZ) — ATHN stops at the moment identity is proven, however weakly.

## Testing order

Sequence unauthenticated, non-destructive observation before anything that risks locking a real account out. Begin with WSTG-ATHN-01 (is the login channel actually encrypted — a passive capture, zero risk to any account) and WSTG-ATHN-02 (a short, pre-agreed list of default credentials against accounts created for the engagement). Both finish before a single deliberate lockout attempt, because **WSTG-ATHN-03 is the one case in this module that burns accounts**: proving a lockout mechanism is absent, bypassable, or itself an oracle means deliberately driving failed attempts to the threshold, and running that against a shared or production account locks out a real user. Confirm transport and default-credential posture — and account enumeration, established in the previous category at WSTG-IDNT-04 — before agreeing a lockout budget and test-account scope with the client, then test WSTG-ATHN-03 in isolation. Only once lockout behaviour is known does WSTG-ATHN-04 (bypassing the schema outright) make sense, since a naive bypass attempt can trip the same counter. WSTG-ATHN-07 (password policy) is tested by registering and resetting on accounts you control, so it carries no lockout risk and can run any time after -03 clears. WSTG-ATHN-05 and WSTG-ATHN-06 (remember-me persistence, and browser-cache weaknesses — a closely related client-side artefact) are both client-side artefact review and batch together. WSTG-ATHN-08 (security questions) and WSTG-ATHN-09 (password reset and change) follow on accounts you control, though -09 can generate real email or SMS if it also probes reset-flow enumeration — agree volume limits first. WSTG-ATHN-10 (alternative channels — mobile API, legacy endpoints, SSO-versus-local) closes the per-surface work by re-running the highest-yield finding above against every other front door the same account is reachable through. WSTG-ATHN-11⁵ (multi-factor authentication) runs last, since a skippable or brute-forceable second factor is easiest to reason about once the primary credential's weaknesses are already mapped.

## Test cases

| ID | Test | Where it's covered |
|----|------|--------------------|
| WSTG-ATHN-01 | Testing for Credentials Transported over an Encrypted Channel | [[Authentication-Testing/Testing-for-Credentials-Transported-over-an-Encrypted-Channel\|Testing for Credentials Transported over an Encrypted Channel]] |
| WSTG-ATHN-02 | Testing for Default Credentials | [[Authentication-Testing/Testing-for-Default-Credentials\|Testing for Default Credentials]] |
| WSTG-ATHN-03 | Testing for Weak Lock Out Mechanism | [[Authentication-Testing/Testing-for-Weak-Lock-Out-Mechanism\|Testing for Weak Lock Out Mechanism]] |
| WSTG-ATHN-04 | Testing for Bypassing Authentication Schema | [[Authentication-Testing/Testing-for-Bypassing-Authentication-Schema\|Testing for Bypassing Authentication Schema]] |
| WSTG-ATHN-05 | Testing for Vulnerable Remember Password | [[Authentication-Testing/Testing-for-Vulnerable-Remember-Password\|Testing for Vulnerable Remember Password]] |
| WSTG-ATHN-06 | Testing for Browser Cache Weaknesses | [[Authentication-Testing/Browser-Cache-Weaknesses\|Browser Cache Weaknesses]] |
| WSTG-ATHN-07 | Testing for Weak Password Policy | [[Authentication-Testing/Testing-for-Weak-Password-Policy\|Testing for Weak Password Policy]] |
| WSTG-ATHN-08 | Testing for Weak Security Question Answer | [[Authentication-Testing/Testing-for-Weak-Security-Question-Answer\|Testing for Weak Security Question Answer]] |
| WSTG-ATHN-09 | Testing for Weak Password Change or Reset Functionalities | [[Authentication-Testing/Password-Reset-Poisoning\|Password Reset Poisoning]] — generous reading, see below |
| WSTG-ATHN-10 | Testing for Weaker Authentication in Alternative Channel | [[Authentication-Testing/Authentication-Testing\|Authentication Testing]] |
| WSTG-ATHN-11⁵ | Testing Multi-Factor Authentication (MFA) | [[Authentication-Testing/2FA-simple-bypass\|2FA simple bypass]] — generous reading, see below |

Three rows need a closer look. WSTG-ATHN-09 is a generous reading — "weak password change or reset functionality" is a broad case covering predictable tokens, missing rate limits, and absent old-password confirmation, while the target note is narrowly about one technique, host-header-based reset-link poisoning. WSTG-ATHN-10 lands on the module's own hub note, [[Authentication-Testing/Authentication-Testing|Authentication Testing]], which earns the mapping honestly: it carries a dedicated "Alternative channels" section naming the mobile API, legacy endpoints, and SSO-versus-local as the exact surfaces WSTG-ATHN-10 asks about, rather than merely indexing sibling notes. WSTG-ATHN-11⁵ is also generous: the target is one of three sibling 2FA-bypass notes in this folder (simple bypass, broken logic, brute-force), chosen as the most illustrative single technique rather than as comprehensive MFA coverage.

## What "done" looks like

A verdict on transport encryption and default credentials recorded before any lockout attempt is made, with the lockout test itself run once, deliberately, against an agreed test account. Every schema-bypass and persistence finding backed by the actual request that produced it — not a description of what should be possible. Password policy, security-question, and reset-functionality findings each tied to the specific rule or token that failed, not a general impression of weakness. A verdict on every alternative channel reachable for the account under test, not only the primary web login. MFA testing records whether the second factor is enforced server-side on every path that completes a login, not only the one the UI shows first.

## Common false positives

- A `Strict-Transport-Security` header present at the edge read as proof of encrypted transport, when the origin behind a CDN or load balancer still accepts plaintext HTTP directly.
- A generic "invalid username or password" message treated as lockout-safe, when the account is actually locked and the message is simply reused for both states — check the account's real login state, not just the response text.
- A CAPTCHA or delay after several attempts read as a working lockout, when the underlying counter can be reset by rotating IP, cookie, or a client-supplied header.
- A password-reset token that "looks random" accepted as strong without measuring its actual entropy or checking whether it is derived from a predictable seed such as a timestamp.
- A mobile API or legacy endpoint assumed to inherit the web login's protections without being tested directly — weaker authentication in an alternative channel is the point of WSTG-ATHN-10, not an assumption to skip.

## Evidence to capture

- Full request/response pairs for the transport, default-credential, and schema-bypass tests, including headers.
- The exact attempt count and account state (locked, still active) around the lockout test, captured once and not repeated.
- The reset or "remember me" token itself alongside the evidence of how it was generated or predicted.
- Per-channel results for WSTG-ATHN-10, so a reviewer can see which alternative surface, if any, was weaker than the primary login.
- MFA bypass evidence showing the exact request that reached an authenticated state without completing the second factor.

Feeds [[Evidence-and-Reporting-for-Web-Findings]].

## Coverage gaps

No coverage gaps in this category — all eleven cases resolve to a vault target, though WSTG-ATHN-09 and -11⁵ do so on generous readings noted above rather than a dedicated one-to-one match.

## References

OWASP WSTG v4.2 §4.4 [Authentication Testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/04-Authentication_Testing/).

⁵ added in WSTG v5.0-dev; not present in stable v4.2. Source: [WSTG checklist, master branch](https://github.com/OWASP/wstg/blob/master/checklists/checklist.md).

## Related

- [[Authentication-Testing/Authentication-Testing|Authentication Testing]]
- [[Authentication-Testing/Testing-for-Weak-Lock-Out-Mechanism|Testing for Weak Lock Out Mechanism]]

## Navigation

Previous: [[WSTG-Identity-Management]] · Up: [[Methodology/Readme|Methodology]] · Next: [[WSTG-Authorization-Testing]]

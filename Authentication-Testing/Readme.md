# Authentication Testing

This module covers how web applications verify identity — and the enumeration, brute-force, multi-factor, and password-reset flaws that let a tester defeat that verification.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Authentication is the gate every other control depends on. If an attacker can learn which usernames exist, guess a password without ever tripping a lockout, skip the second factor, or hijack the password-reset flow, then access control, session handling, and business logic are all moot — the attacker simply arrives as a legitimate user. This is why Identification and Authentication Failures sits in the OWASP Top 10 and why the OWASP Web Security Testing Guide devotes an entire section (WSTG 4.4) to it.

The notes in this folder come in two complementary shapes. The first is the **checklist** shape: `Testing-for-*` notes that follow the OWASP WSTG test cases one-for-one, each with a WSTG reference, an objective, a summary of what makes the control weak, and a "how to test" procedure. Use these to drive coverage on a real assessment — they tell you *what must be checked*. The second is the **lab** shape: PortSwigger Web Security Academy write-ups that walk a single concrete flaw end to end, usually with a vulnerable-logic pseudocode block, an intended-vs-broken flow diagram, and a Burp-driven exploitation path. Use these to build the instinct for *what a broken implementation actually looks like on the wire*.

The material is organised around five themes: username enumeration (learning which accounts exist), brute force and rate limiting (defeating the controls that are supposed to stop guessing), multi-factor authentication (2FA logic and brute-force bypasses), password reset and recovery (the weakest link in most real applications), and the OWASP WSTG test cases that formalise the rest — default credentials, lockout, schema bypass, remember-me, security questions, password policy, and credential transport.

You should already be comfortable intercepting and replaying HTTP with Burp Suite (Proxy, Repeater, Intruder, Sequencer), reading `Set-Cookie` headers, and spotting differences in status code, response length, and response timing. Familiarity with the surrounding modules — request mapping in Recon-and-Mapping and cookie handling in Session Management — will make the lab notes read much faster.

## Learning Objectives

By the end of this module you will be able to:

- Detect username and email enumeration through error-message differences, status codes, response length, account-lockout behaviour, and response timing.
- Bypass brute-force protection that is keyed only to IP, that resets its counter on a successful login, or that counts requests rather than credential guesses.
- Identify multi-factor authentication flaws where the second factor is not bound to a user, is never enforced on protected pages, or is short enough to brute-force.
- Attack password reset flows via broken token-to-user binding, host-header/middleware poisoning, and weak security questions.
- Work the OWASP WSTG 4.4 authentication test cases as a repeatable checklist covering default credentials, lockout, schema bypass, remember-me, password policy, and credential transport.
- Recover credentials from client-side artefacts such as unsalted-hash "stay logged in" cookies, using online and offline cracking.

## Topics Covered

This module contains **30 notes**, grouped below by theme.

### Concept hubs

| Note | Topic |
| --- | --- |
| [[Authentication-Testing]] | Folder overview of the OWASP WSTG 4.4 authentication testing areas, the 11 core checks, and why account takeover and OTP flaws dominate real bug-bounty reports. |
| [[Brute-Force-Protection-Rate-Limiting]] | What rate limiting is and the mechanisms used to build it — IP blocking, per-account throttling, User-Agent blocking, time-based throttling, lockout, CAPTCHA, honeypots. |
| [[Authentication-Testing/Password-Reset|Password Reset]] | The anatomy of a secure password reset flow and the recurring weaknesses in it: weak security questions, unverified email/mobile, predictable or reusable tokens. |

### Username enumeration

| Note | Topic |
| --- | --- |
| [[Username-User-Email-Enumeration]] | The general technique — test cases (error messages, timing, status codes, client-side source, reset flow) and the endpoints most prone to leaking account existence. |
| [[Username-Enumeration-via-Different-Responses]] | Enumeration where the application openly differs between "user does not exist" and "incorrect password", plus status-code, timing, reset, and MFA indicators. |
| [[Username-Enumeration-via-Subtly-Different-Responses]] | Lab note on enumeration when the error message looks generic but response text, length, timing, or lockout behaviour still leaks validity. |
| [[Username-Enumeration-via-Account-Lock]] | Lab note where the lockout mechanism itself is the oracle: only real accounts can be locked, so the "account locked" response confirms the username. |
| [[Username-Enumeration-via-Response-Timing]] | Lab note on a pure timing side channel (hash computation for valid users only), combined with bypassing the rate limiter through spoofed `X-Forwarded-For`-style IP headers. |

### Brute force and rate limiting

| Note | Topic |
| --- | --- |
| [[Broken-Brute-Force-Protection-IP-Block]] | Lab note on IP-based blocking that resets its failure counter on any successful login — interleave logins to your own account to guess indefinitely. |
| [[Broken-brute-force-protection-(multiple-credentials-per-request)]] | Lab note on a JSON login endpoint that accepts an array of passwords, so many guesses ride inside one request and never trip the per-request lockout. |
| [[Password-brute-force-via-password-change]] | Lab note on abusing the password-change endpoint as a guessing oracle, where the "new passwords do not match" response only appears when the current password is right. |
| [[Authentication-Testing/Offline-Password-Cracking|Offline Password Cracking]] | Lab note chaining XSS to steal a `stay-logged-in` cookie containing a password hash, then cracking that hash offline to log in as the victim. |
| [[Brute-forcing-a-Stay-Logged-In-Cookie]] | Lab note on forging the persistent cookie directly by MD5-hashing candidate passwords and Base64-encoding `username:hash` until one is accepted. |

### Multi-factor authentication

| Note | Topic |
| --- | --- |
| [[2FA-simple-bypass]] | Lab note where the session is issued after the first factor and protected pages never check that the second factor completed — browse straight to the account page. |
| [[2FA-broken-logic]] | Lab note on 2FA state confusion: the verification flag is not bound to a user, so completing 2FA as yourself then switching accounts grants access to the victim. |
| [[2FA-bypass-using-a-brute-force-attack]] | Lab note on brute-forcing a 4-digit verification code (0000–9999) because the second-factor step has no effective throttling or lockout. |

### Password reset and recovery

| Note | Topic |
| --- | --- |
| [[Password-Reset-Broken-Logic]] | Lab note where the reset token is not bound to the account being changed, so tampering with the `username`/`email` parameter resets someone else's password. |
| [[Password-Reset-Poisoning]] | The technique in general: reset URLs built from attacker-controlled `Host` / `X-Forwarded-Host` headers, so the emailed link leaks the token to the attacker's domain. |
| [[Password-Reset-Poisoning-via-middleware]] | Lab note applying that technique through a middleware layer that trusts `X-Forwarded-Host` when constructing the reset link, capturing the victim's token. |
| [[Testing-for-Weak-Security-Question-Answer]] | WSTG-ATHN-08 — whether challenge answers are OSINT-discoverable, drawn from a small answer space, self-chosen, loosely matched, or unthrottled. |

### OWASP WSTG test cases

| Note | Topic |
| --- | --- |
| [[Testing-for-Credentials-Transported-over-an-Encrypted-Channel]] | WSTG-ATHN-01 — credentials over cleartext HTTP, in GET query strings, post-credential redirects, missing HSTS, and weak TLS configuration. |
| [[Testing-for-Default-Credentials]] | WSTG-ATHN-02 — fingerprinting the product, then testing vendor defaults, predictable provisioning patterns, and leftover test/guest accounts. |
| [[Testing-for-Weak-Lock-Out-Mechanism]] | WSTG-ATHN-03 — lockout threshold, IP-only or client-side enforcement, counter reset on valid password, short auto-unlock, and lockout-as-DoS. |
| [[Testing-for-Bypassing-Authentication-Schema]] | WSTG-ATHN-04 — forced browsing, auth-state parameter tampering, session-ID prediction, SQL injection in the login query, and response/logic manipulation. |
| [[Testing-for-Vulnerable-Remember-Password]] | WSTG-ATHN-05 — persistent tokens that embed the password, are predictable, lack `Secure`/`HttpOnly`/`SameSite`, or never expire or invalidate. |
| [[Browser-Cache-Weaknesses]] | WSTG-ATHN-06 — whether the application stores sensitive information client-side that it shouldn't, and whether that cached copy can be read back without authorization after the session that produced it has ended. |
| [[Testing-for-Weak-Password-Policy]] | WSTG-ATHN-07 — minimum length, breached-password denylists, username-as-password, client-side-only enforcement, reuse, and policy drift between flows. |

### Identity management (WSTG IDNT)

| Note | Topic |
| --- | --- |
| [[User-Registration-Process-Testing]] | WSTG-IDNT-02 — whether self-service signup enforces the same role and identity rules as administrator-driven provisioning, and the abuse cases (role self-selection, unverified email, duplicate identity) that follow when it doesn't. |
| [[Account-Provisioning-Process-Testing]] | WSTG-IDNT-03 — the administrator- or workflow-driven path to a new account: whether it is auditable, consistent with the role matrix, and free of default or predictable initial credentials. |
| [[Weak-Username-Policy]] | WSTG-IDNT-05 — whether the username format itself (sequential IDs, exposed email addresses, no minimum entropy) is restrictive enough to resist guessing, feeding directly into the enumeration findings above. |

## Practical Labs

> [!note] Hands-on labs
> Most notes in this folder are already written against a specific PortSwigger Web Security Academy lab and link to it at the top — work those labs live rather than reading the write-up alone. A good order is: the four username-enumeration labs first (they teach you to read differences in responses), then the brute-force-protection labs, then the three 2FA labs, then the password-reset chain. Burp Suite Community is sufficient for all of them, though Intruder throttling will make timing and wordlist attacks slow. For the checklist-shaped `Testing-for-*` notes, practise against a locally hosted deliberately vulnerable target: [[Lab-DVWA-Brute-Force]] in the course-wide collection is the guided walkthrough, captured against a real DVWA v1.10 container, and [[Lab-Host-Header-Password-Reset]] covers the reset-poisoning chain end to end. The capstone that audits one application's entire identity surface is [[Mini-Projects/Authentication-and-Session-Audit|Authentication and Session Audit]].

## Best Practices

- Map every authentication-adjacent endpoint before testing — login, registration, password change, password reset, MFA challenge, resend-OTP, account-recovery, and any mobile or API variant of each. Weak enforcement usually lives on the flow nobody remembers.
- Compare responses on four axes, not one: body text, HTTP status, `Content-Length`, and elapsed time. The lab notes here exist precisely because three of those four leak when the first does not.
- When a control looks present, ask what it is keyed to. Per-IP counters fall to header spoofing or rotation; per-request counters fall to batching credentials; counters that reset on success fall to interleaving your own logins.
- Baseline with a known-good account first (log in as yourself, capture the exact success response) so you can recognise success in a 10,000-request attack by diffing against it.
- Prefer a small, high-quality candidate list over an exhaustive one when lockout is in play — you often get one shot per account before you burn it.
- Record the WSTG identifier alongside each finding. It makes the report map cleanly onto a recognised methodology and shows coverage of the tests that came back clean.
- Re-test after any password change or logout: several flaws here only appear in the transition (token still valid, old session still live, remember-me cookie not rotated).

## Security Considerations

> [!warning] Authentication attacks lock out real people
> Every technique in this module has a denial-of-service edge. Password spraying and lockout testing can disable accounts for genuine users; enumeration against a production login builds a list of real identities that is itself sensitive data; reset poisoning sends email to a live inbox. Test only in scope, only with written authorisation, and agree lockout and email-sending rules with the client before you start.

- Use dedicated test accounts wherever the client can provide them, and target real user accounts only when the engagement explicitly permits it.
- Throttle deliberately. An unthrottled Intruder run can lock out an entire directory or trip fraud-detection systems that are expensive for the client to reset.
- Credentials, hashes, tokens, and OTPs recovered during testing are sensitive material — store them encrypted, redact them in the report, and destroy them at engagement close.
- Password-reset poisoning proofs should target an inbox you control. Never send a poisoned link to a real user.
- Cracking hashes offline still means you hold someone's password; treat cracked plaintext with the same care as a live credential.
- On the defensive side, the fixes are consistent across the whole module: uniform responses and timing, server-side per-account throttling with progressive delay, second factors bound to the authenticating user, single-use time-bound reset tokens built from a trusted host value, and session/token rotation on every credential change.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Every login attempt returns the same generic error, so enumeration looks impossible | The signal has moved to a side channel — sort Intruder results by `Content-Length` and by response time, and watch for lockout appearing on some usernames only. |
| Brute-force attack stalls after a handful of requests | An IP or account block has kicked in. Check whether the counter resets on a successful login, whether it trusts a forwarded-IP header, and whether the block is time-based or sticky. |
| Timing differences are drowned in network noise | Measure many samples per candidate and compare medians, keep the connection warm, and test from a low-latency vantage point; a stable 30–100 ms delta is enough when averaged. |
| Guessed 2FA codes are all rejected even at full coverage | The code likely expires or the challenge session is invalidated mid-attack. Re-issue the challenge, keep the session cookie fresh for each burst, and check whether the flow re-locks after N failures. |
| Reset link in the email still points at the legitimate host | The application ignores the header you injected, or a different header is trusted upstream. Try the alternative host headers one at a time and confirm which one the middleware actually reads. |
| Forged `stay-logged-in` cookie is rejected | The encoding or hash algorithm assumption is wrong. Decode a known-good cookie for your own account first and reproduce it byte-for-byte before generating candidates. |
| Requests succeed in Repeater but fail in Intruder | An anti-CSRF token, one-time nonce, or session cookie is being reused across requests. Use a macro or recursive grep to refresh the per-request value. |

## References

- [OWASP WSTG — Authentication Testing (4.4)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/)
- [PortSwigger Web Security Academy — Authentication vulnerabilities](https://portswigger.net/web-security/authentication)
- [OWASP Top 10 — A07:2021 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)
- [OWASP Cheat Sheet — Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Forgot Password](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Multifactor Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [NIST SP 800-63B — Digital Identity Guidelines: Authentication and Lifecycle Management](https://pages.nist.gov/800-63-3/sp800-63b.html)

## Related Notes

- [[Session-Management/Session-Management|Session Management]] — what the application issues once authentication succeeds; the two areas share cookie flags, token entropy, and rotation-on-login concerns.
- [[Session-Management/Session-Management-Vulnerabilities|Session Management Vulnerabilities]] — the test catalogue that picks up where authentication ends, including session fixation and logout invalidation.
- [[Session-Management/Cookie-Attributes|Cookie Attributes]] — the `Secure`/`HttpOnly`/`SameSite` detail behind the remember-me and stay-logged-in findings above.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[Tooling/Readme|4. Tooling]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[Session-Management/Readme|6. Session Management]]

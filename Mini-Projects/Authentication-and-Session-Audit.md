# Authentication and Session Audit

A focused capstone that audits one application's entire identity surface — credential handling, recovery, multi-factor, token issuance, session lifetime and invalidation — and delivers a completed test matrix alongside the findings.

> [!warning] Authorized use only
> Run this only against the disposable target described below, on an isolated host. Bind the
> container to `127.0.0.1` — these applications are deliberately vulnerable, and several ship with
> known-weak credentials. Brute-force and enumeration techniques in this project are lawful only
> against a system you own or are contracted in writing to test.

**Type:** Capstone · **Targets:** DVWA plus one application with password reset and MFA · **Difficulty:** Intermediate–Advanced · **Time:** ~8–10 h · **OWASP:** A07:2021 Identification and Authentication Failures

## Overview

Authentication is the control every other control depends on. Access control that is correctly implemented is worthless if an attacker can become the administrator; encryption of data at rest is worthless if the attacker logs in legitimately. That dependency is why this area deserves its own audit rather than one phase inside a general assessment — and why the deliverable here is a *matrix* rather than a list of bugs. A list tells the client what you found. A matrix tells them what you looked at, which is what they need in order to trust the absence of findings.

### Threat model

The identity surface is larger than the login form. Model it as a lifecycle with six stages, and ask at each stage what an attacker gains by subverting it.

| Stage | What the application does | What the attacker wants | Failure mode you are hunting |
| --- | --- | --- | --- |
| **Registration** | Creates an identity and a credential. | A valid account, or knowledge of which accounts exist. | Username enumeration, weak password policy, no verification of ownership. |
| **Authentication** | Proves the caller holds the credential. | Access without the credential. | Logic bypass, injection into the credential check, unlimited guessing. |
| **Second factor** | Proves possession of a second thing. | To skip step two entirely. | Second step enforced only client-side, or reachable out of order. |
| **Session issuance** | Converts a successful login into a token. | A token belonging to somebody else. | Predictable tokens, fixation, tokens issued before authentication. |
| **Session use** | Trusts the token on subsequent requests. | To use a token they should not hold, or hold it forever. | Missing `HttpOnly`/`Secure`/`SameSite`, no timeout, no rotation, no binding. |
| **Recovery and revocation** | Rebuilds or destroys the credential and session. | A password reset for an account they do not own. | Guessable reset tokens, reset links built from a request header, logout that does not invalidate server-side. |

### The two adversaries

Test against both, and say which one each finding applies to.

- **The online attacker** — has network access and nothing else. Constrained by rate limits, lockout and logging. Wins through enumeration, logic flaws, and recovery-flow abuse.
- **The offline attacker** — already holds a dump of your credential store, perhaps from an injection finding elsewhere in the assessment. Constrained only by hardware. Wins or loses entirely on your password hashing choice. DVWA's `users` table, verified in this course, stores unsalted MD5 — `5f4dcc3b5aa765d61d8327deb882cf99` is `password` and `e99a18c428cb38d5f260853678922e03` is `abc123`, and neither takes measurable time to recover. That is a complete offline-attacker loss, and it is a finding you can write up from the storage format alone without cracking anything.

## Scope & Rules of Engagement

### Target selection

DVWA covers default credentials, credential storage, CSRF-token inconsistency and session cookie attributes, but it has **no password reset flow and no multi-factor**, so it cannot exercise the whole matrix on its own. Pair it with a second target that does.

- **Primary — DVWA**, for the parts it covers, with verified behaviour you can rely on.
- **Secondary — a PHP open-source application** from PHP Open Source Projects. These ship real registration, login, password-change and sometimes security-question recovery flows, written without adversarial review. This is where the recovery half of the matrix gets exercised.
- **Optional third — OWASP Juice Shop**, for token-based authentication and a REST login. Its behaviour was **not captured on this host**; treat anything you read about it as illustrative and confirm against your own instance before writing it into a report.

### Environment

```bash
# 8080 was already occupied on the authoring host, so DVWA is bound to 8081.
# Confirm the port is free before starting, or the container runs but you cannot reach it:
ss -ltnp | grep -E ':(8080|8081)\b' || echo "both free"

docker run -d --name dvwa -p 127.0.0.1:8081:80 vulnerables/web-dvwa
```

Browse `http://127.0.0.1:8081/setup.php`, click **Create / Reset Database**, log in as `admin` / `password`, and set Security to **Low** on `/security.php`.

Two operational details you will need throughout, both verified on this target: every page requires the session cookie, and **POST forms carry a `user_token` CSRF value that must be scraped from the page HTML** before you submit. Any script that logs in, changes a password, or changes the security level has to fetch the form first, extract the token, and send it back. Build that helper once:

```bash
# Fetch a form, extract its user_token, and echo it. Requires an existing session in the jar.
get_token() {
  curl -sS -b jars/session.txt "$1" \
    | grep -oP "name='user_token'\s+value='\K[0-9a-f]+" \
    | head -n1
}
```

### Rules of engagement

| Item | Value for this capstone |
| --- | --- |
| In scope | Registration, login, logout, password change, password reset, MFA, session cookies and tokens, on the loopback targets only. |
| Out of scope | The database server, the host OS, anything not reachable through the application. |
| Permitted | Manual testing, `curl`, `httpie`, `mitmproxy`, `ffuf` for controlled credential testing, `python3` for timing analysis. |
| Brute force | Permitted only against accounts you created capped at low concurrency. Never run a large credential list — you are measuring whether a control exists, not trying to win. |
| Prohibited | Any traffic off the machine; testing recovery flows that send real email to real addresses. |
| Time box | 8–10 hours. |
| Reset point | `docker rm -f dvwa` and re-run `setup.php`; snapshot the PHP application's database before you start changing passwords. |

> [!note] Tooling
> Burp Suite is **not** installed on the authoring host, so nothing here depends on it. Its Intruder
> and session-handling rules are the industry-standard way to drive the repetitive rows; that route
> is named and linked to [PortSwigger's documentation](https://portswigger.net/burp/documentation)
> rather than described from memory. `ffuf`, `mitmproxy`, `curl` and short `python3` scripts cover
> every test below.

## Methodology

The audit is the matrix. Work it top to bottom, record a result for **every** row — including `Not applicable` and `Passed` — and only then write the findings.

### The test matrix

Section numbers are the OWASP Web Security Testing Guide's own, verified against the guide's stable release.

#### Authentication (WSTG 4.4)

| # | Test | How to drive it | Pass criterion | Course note |
| --- | --- | --- | --- | --- |
| 4.4.1 | Credentials transported over an encrypted channel | Observe the login POST in `mitmproxy`; check the scheme and any `Strict-Transport-Security` header. | Credentials never traverse cleartext HTTP; HSTS present. | [[Authentication-Testing/Testing-for-Credentials-Transported-over-an-Encrypted-Channel|Testing for Credentials Transported over an Encrypted Channel]] |
| 4.4.2 | Default credentials | Try the vendor's documented defaults and the common admin pairs. | No shipped account authenticates. | [[Authentication-Testing/Testing-for-Default-Credentials|Testing for Default Credentials]] |
| 4.4.3 | Weak lock-out mechanism | Fail N times against an account you own; observe whether and when it locks, and whether the lock is per-account or per-IP. | Lockout or progressive delay exists and cannot be reset by changing source IP alone. | [[Authentication-Testing/Testing-for-Weak-Lock-Out-Mechanism|Testing for Weak Lock Out Mechanism]] |
| 4.4.4 | Bypassing the authentication schema | Request an authenticated page with no cookie, a forged cookie, and a parameter-forced role. | Every protected route rejects all three. | [[Authentication-Testing/Testing-for-Bypassing-Authentication-Schema|Testing for Bypassing Authentication Schema]] |
| 4.4.5 | Vulnerable "remember me" | Decode the persistent cookie; test whether it is derived from the password or is otherwise forgeable. | Persistent token is random, server-side, revocable. | [[Authentication-Testing/Brute-forcing-a-Stay-Logged-In-Cookie|Brute-forcing a Stay Logged In Cookie]] |
| 4.4.6 | Browser cache weaknesses | Check `Cache-Control` on authenticated responses; use browser back after logout. | Authenticated pages are not retrievable from cache after logout. | [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] |
| 4.4.7 | Weak password policy | Register with `a`, with a 6-character password, and with the username as the password. | Minimum length enforced server-side; trivially weak values rejected. | [[Authentication-Testing/Testing-for-Weak-Password-Policy|Testing for Weak Password Policy]] |
| 4.4.8 | Weak security question / answer | Enumerate the question set; assess answer space and whether answers are rate-limited. | Knowledge-based recovery absent, or rate-limited and never sole factor. | [[Authentication-Testing/Testing-for-Weak-Security-Question-Answer|Testing for Weak Security Question Answer]] |
| 4.4.9 | Weak password change or reset | Full reset flow: token entropy, lifetime, single use, binding to the account, and whether the link host comes from a header. | Token is unguessable, short-lived, single-use, account-bound; host is not attacker-controlled. | [[Authentication-Testing/Password-Reset-Broken-Logic|Password Reset Broken Logic]] |
| 4.4.10 | Weaker authentication in an alternative channel | Compare the mobile site, the API, and any legacy endpoint against the main login. | All channels enforce the same controls. | [[Authentication-Testing/Authentication-Testing|Authentication Testing]] |

Add three rows the WSTG numbering does not call out separately but which carry most of the real findings:

| # | Test | How to drive it | Pass criterion | Course note |
| --- | --- | --- | --- | --- |
| A | Username enumeration | Compare responses for a valid and an invalid username across body text, status, headers, cookies **and** response time. | Responses are indistinguishable on all five axes. | [[Authentication-Testing/Username-Enumeration-via-Different-Responses|Username Enumeration via Different Responses]] |
| B | Enumeration via timing | Time 50 requests for a valid and an invalid user; compare distributions, not single samples. | No statistically separable difference. | [[Authentication-Testing/Username-Enumeration-via-Response-Timing|Username Enumeration via Response Timing]] |
| C | Credential storage | From a database read, or from source, identify the hash algorithm, salt and work factor. | Memory-hard or adaptive hash (Argon2id, scrypt, bcrypt), per-user salt, current work factor. | [[Authentication-Testing/Offline-Password-Cracking|Offline Password Cracking]] |

#### Multi-factor authentication

| # | Test | How to drive it | Pass criterion | Course note |
| --- | --- | --- | --- | --- |
| M1 | Second step enforced server-side | Complete step one, then request a post-login page directly, skipping the code submission. | The page is refused until the second factor verifies. | [[Authentication-Testing/2FA-simple-bypass|2FA Simple Bypass]] |
| M2 | Code bound to the account | Complete step one as your own account, then submit the code while altering the username or account parameter. | The code verifies only against the account that requested it. | [[Authentication-Testing/2FA-broken-logic|2FA Broken Logic]] |
| M3 | Code guessing is rate-limited | Submit wrong codes repeatedly; observe throttling and code invalidation. | Attempts are capped and the code is burned on failure budget exhaustion. | [[Authentication-Testing/2FA-bypass-using-a-brute-force-attack|2FA Bypass Using a Brute Force Attack]] |

#### Session management (WSTG 4.6)

| # | Test | How to drive it | Pass criterion | Course note |
| --- | --- | --- | --- | --- |
| 4.6.1 | Session management schema | Identify what carries identity — cookie, bearer token, signed blob — and how it is validated. | Identity is server-verified on every request. | [[Session-Management/Session-Management|Session Management]] |
| 4.6.2 | Cookie attributes | Read the `Set-Cookie` header on login; check `Secure`, `HttpOnly`, `SameSite`, `Path`, `Domain`, `Expires`. | All four protective attributes appropriate to the deployment. | [[Session-Management/Cookie-Attributes|Cookie Attributes]] |
| 4.6.3 | Session fixation | Record the session identifier before login; log in; compare. | The identifier changes at the authentication boundary. | [[Session-Management/Session-Management-Vulnerabilities|Session Management Vulnerabilities]] |
| 4.6.4 | Exposed session variables | Look for identifiers in URLs, `Referer` headers, logs and page source. | Identifiers appear only in cookies or `Authorization` headers. | [[Session-Management/Session-Management-Vulnerabilities|Session Management Vulnerabilities]] |
| 4.6.5 | Cross-site request forgery | Inventory every state-changing form and check each for an anti-CSRF token. | Every state-changing request requires an unguessable token or an equivalent control. | [[Client-Side-Attacks/Cross-Site-Request-Forgery(XSRF)/CSRF-Token-Flaws|CSRF Token Flaws]] |
| 4.6.6 | Logout functionality | Log out, then replay a request with the old cookie. | The old identifier is rejected server-side, not merely cleared client-side. | [[Session-Management/Session-Management|Session Management]] |
| 4.6.7 | Session timeout | Idle past the documented timeout; replay. | Absolute and idle timeouts both enforced server-side. | [[Session-Management/Session-Management-Vulnerabilities|Session Management Vulnerabilities]] |
| 4.6.8 | Session puzzling | Look for one session variable set by an unauthenticated flow and trusted by an authenticated one. | Session variables are never shared across trust levels. | [[Session-Management/Session-Management-Vulnerabilities|Session Management Vulnerabilities]] |
| 4.6.9 | Session hijacking | Assess how a token could be captured — XSS, network, referrer — and whether capture alone is sufficient to impersonate. | Token theft is mitigated by binding, short lifetime, or re-authentication for sensitive actions. | [[Session-Management/Types-of-Session-Hijacking|Types of Session Hijacking]] |
| D | Token randomness | Collect 100+ identifiers from fresh logins; test for structure, sequence and reduced entropy. | Identifiers are indistinguishable from CSPRNG output. | [[Crypto-and-Configuration/Cryptographic-Flaws/Weak-Randomness-and-Token-Prediction|Weak Randomness and Token Prediction]] |
| E | Stateless token validation | If a JWT is in play: test `alg: none`, algorithm confusion, unverified signature, and header-injection claims. | Algorithm is pinned server-side and the signature is verified against a fixed key. | [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/JSON-Web-Tokens(JWT)|JSON Web Tokens (JWT)]] |

### Worked slice — the CSRF inventory on DVWA

Row 4.6.5 is worth doing in full here, because DVWA produces an unusually instructive result and it is verified.

Inventory the forms. The login form and the security-level form at `/security.php` **both carry a `user_token` hidden field**. The password-change form at `/vulnerabilities/csrf/` at Security = Low **carries no `user_token` field at all**.

That is the finding, and note carefully what makes it strong. It is not "the application lacks CSRF protection" — the application demonstrably *has* CSRF protection, implemented and working, on other forms. It is "the anti-CSRF control that this application already implements is not applied to its password-change endpoint." A developer reading the first sentence starts a design discussion. A developer reading the second one copies four lines from `login.php` into `csrf/index.php` and ships it this afternoon. Write the second sentence.

Record it as a matrix result of **Fail**. Then work the technique end to end in [[Practical-Labs/Lab-DVWA-CSRF|Lab: DVWA CSRF]].

### Worked slice — timing-based enumeration

Row B fails most often because people compare two requests instead of two distributions.

```bash
# 50 samples per username, valid and invalid, written as CSV for analysis.
for u in validuser notauser; do
  for i in $(seq 1 50); do
    curl -sS -o /dev/null \
         -w "${u},%{time_total}\n" \
         -d "username=${u}&password=wrongpassword" \
         http://127.0.0.1:8081/login.php
  done
done > evidence/timing.csv
```

```python
# Compare the two distributions rather than two samples.
import csv, statistics
from collections import defaultdict

rows = defaultdict(list)
with open("evidence/timing.csv") as fh:
    for user, t in csv.reader(fh):
        rows[user].append(float(t))

for user, samples in rows.items():
    print(f"{user:12s} n={len(samples):3d} "
          f"median={statistics.median(samples):.4f}s "
          f"stdev={statistics.pstdev(samples):.4f}s")
```

A separable median with tight standard deviations is a finding; overlapping distributions are not, no matter how suggestive a single pair of requests looked. Say which you observed, and show the numbers. Remember that a *slower* response for a valid user is the common shape, because the application only reaches the expensive hash comparison when the username resolves — which is also the clue to the remediation: compare against a dummy hash when the user does not exist.

### Sequencing

1. **Hours 1–2** — inventory. Enumerate every identity-related endpoint and every state-changing form. Fill in the "how to drive it" column for your specific target.
2. **Hours 3–4** — authentication rows 4.4.1 to 4.4.10 plus A, B, C.
3. **Hour 5** — MFA rows M1 to M4, or mark them Not Applicable with a one-line justification.
4. **Hours 6–7** — session rows 4.6.1 to 4.6.9 plus D and E.
5. **Hour 8** — chaining. Enumeration plus no lockout is a different finding from either alone.
6. **Hours 9–10** — write up.

## Deliverables

1. **Completed test matrix** — every row from the three tables above with a result of `Pass`, `Fail`, `Not applicable` or `Not tested`, a one-line evidence pointer, and for `Not applicable` a justification. This is the headline deliverable; a matrix with blanks is an incomplete audit.
2. **Findings report** — one section per `Fail`, using the template in [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]].
3. **Chained-impact section** — an explicit account-takeover narrative built from the individual failures, or a statement that no chain was achievable and why.
4. **Credential-storage assessment** — algorithm, salting, work factor, and an estimate of offline cracking resistance, with your reasoning shown.
5. **Evidence set** — request and response pairs per finding, plus the raw timing CSV and the token sample file so a reviewer can re-run your analysis.
6. **Remediation table** — one row per finding: the fix, the layer it belongs at, and the single request that will verify it after deployment.

## Assessment Criteria

| Criterion | Developing | Competent | Strong |
| --- | --- | --- | --- |
| **Matrix completeness** | Rows left blank. | Every row has a result and an evidence pointer. | `Not applicable` rows carry a justification a reviewer accepts. |
| **Lifecycle coverage** | Login form only. | All six lifecycle stages exercised. | Recovery and revocation tested as thoroughly as login. |
| **Statistical rigour** | Timing claim from two requests. | Distributions compared with n ≥ 30. | Method and raw data published so the reviewer can re-derive the conclusion. |
| **Both adversaries** | Online attacker only. | Offline attacker addressed via storage assessment. | Storage assessment quantifies cracking resistance and drives a concrete algorithm recommendation. |
| **Chaining** | Findings listed separately. | One chain to account takeover documented. | Chain drives severity, and the report says which single fix breaks it. |
| **Precision of findings** | "CSRF protection missing." | "Endpoint X lacks the token that endpoints Y and Z use." | Root cause named — the control is not centralised, so new endpoints ship unprotected by default. |
| **Negative results** | Only failures reported. | Passes recorded in the matrix. | Passes described well enough that a retest can confirm they are still passing. |

## Extensions

- **Add a federated identity target.** Stand up an OAuth or OIDC flow and extend the matrix with redirect-URI validation, `state` parameter handling and ID-token verification, using [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OAuth-SAML-and-SSO-Attacks|OAuth, SAML and SSO Attacks]].
- **Audit a stateless design.** Replace the cookie-session target with a JWT-based API and work rows D and E properly, driving the technique from [[Practical-Labs/Lab-JWT-Algorithm-Confusion|Lab: JWT Algorithm Confusion]].
- **Take the matrix white-box.** Re-run it with the source open and record, per row, whether the source told you something the black-box test could not — particularly for rows 4.4.9 and 4.6.3, where the answer is usually yes. Pair with [[Mini-Projects/Source-Code-Review-Project|Source Code Review Project]].

## References

- [OWASP WSTG — Authentication Testing (4.4)](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/04-Authentication_Testing/) — source of the 4.4.x numbering used above.
- [OWASP WSTG — Session Management Testing (4.6)](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/06-Session_Management_Testing/) — source of the 4.6.x numbering used above.
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) — for the row C recommendation.
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [PortSwigger Burp Suite documentation](https://portswigger.net/burp/documentation) — for the Intruder and session-handling workflows this note does not describe.

## Related

- [[Mini-Projects/Full-Web-Application-Assessment|Full Web Application Assessment]] — the general engagement this audit slots into as its identity phase.
- [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]] — the finding template used for every matrix failure.
- [[Practical-Labs/Lab-DVWA-CSRF|Lab: DVWA CSRF]] — technique drill for matrix row 4.6.5.
- [[Practical-Labs/Lab-JWT-Algorithm-Confusion|Lab: JWT Algorithm Confusion]] — technique drill for matrix row E.
- [[Authentication-Testing/Readme|Authentication Testing]] — the module supplying rows 4.4.x, A, B and C.
- [[Session-Management/Readme|Session Management]] — the module supplying rows 4.6.x and D.
- [[Flashcards/Authentication-and-Session-Flashcards|Authentication and Session Flashcards]] — recall drills for the facts this matrix assumes.
- [[Mini-Projects/Readme|Mini Projects]] — capstone index and shared engagement guidance.

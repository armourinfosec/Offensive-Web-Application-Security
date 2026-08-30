# Weak Username Policy

A username policy is weak when the identifier itself is predictable — derivable from a real name, sequential, or otherwise guessable — independent of whether the application ever confirms a guess out loud. That independence is the point of this note: an attacker with a predictable naming scheme and a list of employee names doesn't need an oracle at all, only a pattern.

> [!warning] Authorised use only
> Testing this means deriving candidate usernames from real people's names — colleagues, employees, or public figures associated with the target — and confirming which ones resolve to real accounts. That's personal data about real people. Confine the candidate list to a small, deliberate sample tied to accounts you're authorised to test, and don't sweep a production system to map its entire user base.

---

## Overview

**OWASP WSTG-IDNT-05.** *Objective: determine whether the account-naming scheme itself allows account enumeration by pattern, and whether the application's responses let a tester distinguish real accounts from fake ones.*

Keep this distinct from its immediate neighbour, [[Username-User-Email-Enumeration]] (WSTG-IDNT-04). Enumeration is about the *oracle* — does the application's response, timing, or lockout behaviour reveal whether a given username exists. Username policy is about the *space* the oracle is being asked to search — is that space small and structured (`firstinitiallastname`, a sequential ID) or effectively unguessable without the oracle's help. A tight policy behind a leaky oracle is still exploitable; a leaky policy behind a perfectly silent oracle is exploitable anyway, because the attacker never needs to ask the application a question it might answer honestly.

WSTG's own illustration makes the point directly: an organisation whose scheme turns "Joe Bloggs" into `jbloggs` and "Fred Nurks" into `fnurks` hands an attacker who has *any* source of real names — a staff directory, LinkedIn, a leaked org chart — a working candidate list with zero interaction against the target.

---

## How It Works

### The policy question is separate from the enumeration question

WSTG names two objectives for this case, and they map to two different failure modes:

1. **Is the naming convention itself predictable?** A fixed algorithm applied to real names, or a sequential/incrementing identifier, converts "guess a username" from a search problem into an arithmetic one.
2. **Do the application's error responses let a tester tell real accounts from fake ones?** This second objective is literally the enumeration oracle covered in [[Username-User-Email-Enumeration]] — WSTG treats testing the policy as incomplete without also probing the oracle it feeds, because a predictable scheme without any way to confirm a guess is a candidate list, not yet a finding.

### What makes a scheme predictable

- **Derived from real names** with a fixed transform — first-initial-plus-surname, full name concatenated, a corporate email local-part reused as the login. Anyone with a name list can generate candidates without touching the target.
- **Sequential or incrementing identifiers** exposed anywhere — a numeric account ID visible in a URL, an export, or an API response turns enumeration into iteration.
- **No format restriction at all**, which sounds permissive but usually means the application fell back to reusing another identifier — most often the email address — as the username, so anything that discloses email addresses (a mailing list, a breach corpus, a company's own public staff directory) discloses valid usernames for free.
- **A registration-time "username already taken" check** that behaves as its own oracle — this is a specific instance of the enumeration channel, and the deeper mechanics of that channel belong in [[Username-User-Email-Enumeration]] rather than repeated here.

---

## How to Test

**1. Determine the naming convention.** Compare a few known-real accounts — ones you created, or ones publicly associated with the target — against the corresponding real names, and work out the transform.

**2. Assess whether custom usernames are permitted**, and if so, whether any format or length restriction is meaningful or purely cosmetic. A rule requiring "at least 4 characters" does almost nothing to raise the guessing cost.

**3. Check whether the username is, or is derivable from, the email address.** If the two are identical or trivially related, every channel that discloses one discloses the other — this collapses the username-policy question into an email-exposure question, worth stating plainly in the report.

**4. Check for exposed sequential identifiers** — in URLs, API responses, or exports — that would let numeric account IDs be walked directly, independent of any name-based guessing.

**5. Build a small candidate list from a known naming pattern and a handful of real names you're authorised to test against**, then feed it through whatever oracle the application exposes (see [[Username-User-Email-Enumeration]] for the response-differential, timing, and lockout channels) to confirm which candidates resolve to real accounts.

**6. Note the compounding case explicitly in the report.** A predictable scheme behind a confirmed oracle is a materially worse finding than either half alone — it's the difference between an attacker needing a directory versus needing a directory *and* a working exploit.

---

## Impact

- **Search-space reduction without any interaction against the target.** A predictable scheme lets an attacker build a high-confidence candidate list entirely offline, from public sources.
- **Compounds with weak or absent rate limiting**, since a small, structured candidate list is exactly what password spraying is efficient against — see [[Brute-Force-Protection-Rate-Limiting]].
- **Predictable administrative or high-privilege usernames** (`admin`, `administrator`, low sequential IDs) let an attacker prioritise the highest-value accounts first rather than guessing blind.
- **Email-equivalent usernames** mean any breach corpus or address-harvesting exercise doubles as a username list for this application.

---

## Detection

The requests this produces look identical to the ones covered in [[Username-User-Email-Enumeration]]#Detection — this note doesn't add a new detection surface, because a predictable naming scheme isn't itself an event to alert on; it's an exposure to measure. What's specific to policy is the self-audit:

- **Audit the naming convention against your own directory.** Take the transform you believe is in use and generate the candidate list it implies for your real user base — the overlap between that list and actual valid accounts is the exposure, independent of whether anyone has exploited it yet.
- **Inventory every place a sequential account identifier is exposed** — URLs, exports, API payloads — since that's a structural weakness no traffic pattern will surface on its own.

---

## Remediation

### 1. Don't derive login identifiers from real names with a fixed, public transform

If human-readable identifiers are a business requirement, accept that they carry some predictability and compensate elsewhere — rate limiting, MFA, and a closed enumeration oracle — rather than trying to make the scheme itself unguessable.

### 2. Never expose sequential account identifiers

Anywhere an identifier appears in a URL, export, or API response, it shouldn't let an observer infer the existence of adjacent accounts by incrementing it.

### 3. Return consistent, generic responses regardless of which credential was wrong

This is WSTG's own stated remediation for this case: a failed login should look identical whether the username, the password, or both were incorrect — closing the specific channel this policy would otherwise be probed through. See [[Username-User-Email-Enumeration]] for the full mechanics.

### 4. Pair a predictable scheme with strong compensating controls

Where the identifier can't practically be made unguessable, rate limiting, account lockout tuned against enumeration (not just brute force), and MFA all reduce what a correctly-guessed username is worth. See [[Brute-Force-Protection-Rate-Limiting]] and [[Testing-for-Weak-Lock-Out-Mechanism]].

---

## References

- [OWASP WSTG — 4.3.5 Testing for Weak or Unenforced Username Policy (WSTG-IDNT-05)](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/03-Identity_Management_Testing/05-Testing_for_Weak_or_Unenforced_Username_Policy)
- [OWASP WSTG v4.2 — Identity Management Testing (§4.3)](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/03-Identity_Management_Testing/)

---

## Related

- [[Username-User-Email-Enumeration]] — the oracle that turns a predictable username scheme into confirmed accounts.
- [[User-Registration-Process-Testing]] — where a username is often first assigned or chosen.
- [[Account-Provisioning-Process-Testing]] — the administrator-driven path that may assign usernames by the same predictable scheme.
- [[Testing-for-Weak-Password-Policy]] — the other half of a credential-guessing chain once usernames are known.
- [[Brute-Force-Protection-Rate-Limiting]] — the control that limits what a reduced candidate list is worth.
- [[Authentication-Testing]] — the neighbouring module: proving identity, once IDNT has established what an identity is.

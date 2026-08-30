# User Registration Process Testing

Registration is the moment an application decides to trust someone it has never seen before. The test is not whether the form works — it is whether the identity assurance the business actually needs is matched by what the form actually demands, and whether the server enforces that demand rather than just displaying it.

> [!warning] Authorised use only
> Probing registration means creating accounts, submitting duplicate or fabricated identity data, and tampering with the fields the client sends. Do this only against systems you're authorised to test, use disposable identities you control, and clean up test accounts afterward — a half-registered account left behind is noise for whoever reviews the user base next.

---

## Overview

**OWASP WSTG-IDNT-02.** *Objective: verify that the identity requirements for self-service registration align with the business's security requirements, and validate that the registration process itself cannot be subverted.*

This is an Identity Management case, not an Authentication one. It asks *who gets to have an account and on what terms* — not whether a credential later proves who is behind it. A registration flow that lets anyone self-select a "premium" or "support" role is an IDNT-02 finding regardless of how strong the password policy on that account turns out to be.

Keep it distinct from its immediate sibling: [[Account-Provisioning-Process-Testing]] covers the administrator- or workflow-driven path to a new account; this note covers the self-service path a member of the public walks through unassisted. The two diverging — self-service granting a role provisioning would never assign by hand — is itself worth reporting.

---

## How It Works

### Identity assurance is a dial, not a switch

WSTG frames this as matching assurance to risk: a forum's registration and a bank's account-opening flow should not demand the same proof. The guide illustrates the two ends of that dial with contrasting real examples: a WordPress signup that asks only for a reachable email address, against a Google signup that collects name, date of birth, country, mobile number and email behind a CAPTCHA — of which only the email and mobile number are ever actually *verified* rather than merely *collected*. The lesson isn't "more fields is stronger" — it's that a field the application never verifies buys nothing.

### Two things to separate

WSTG splits the test into two questions that are easy to conflate:

1. **Do the identity requirements match the business need?** Is registration open to anyone, or reviewed before an account goes live? Can one person enroll more than once under different identities? Can a registrant self-select a role or permission level, or is that decided server-side?
2. **Is the process itself trustworthy?** Is the identity data trivial to fabricate — a free-form name field, an email nobody confirms — and can the data in transit be tampered with mid-registration, such as a hidden or client-validated field the server never rechecks?

---

## How to Test

**1. Walk the form as a legitimate user first**, noting every field and every client-side rule (format, length, disallowed characters) attached to it.

**2. Determine what's actually verified versus merely collected.** An email or phone field that never receives a confirmation code or link is a claim, not a verified attribute — treat it as spoofable.

**3. Attempt duplicate enrolment.** Register the same underlying identity more than once using trivial variations an email provider may or may not normalise — a plus-address, a case change, an extra dot. If the application treats these as distinct identities, single-identity assumptions built elsewhere (one account per person, one free trial per person) break.

**4. Look for role or permission selection surfaced to the registrant.** Any parameter — visible or hidden — that lets the client suggest its own role or tier is worth direct manipulation: resubmit the registration request with that field set to a value the UI never offers, and confirm the server rejects or ignores it.

```http
POST /register HTTP/1.1
Host: target.example.com
Content-Type: application/x-www-form-urlencoded

email=tester@example.com&password=Tr!al2026xyz&plan=free&role=admin
```

An account that comes back holding `role=admin` from a field the signup page never exposed is a direct IDNT-02 finding — the server trusted client-supplied identity data it should have assigned itself.

**5. Check whether client-side restrictions have a server-side twin.** A country or age restriction enforced only in JavaScript, or a CAPTCHA token never actually validated server-side, is a control that doesn't exist from the server's point of view.

**6. Confirm activation actually gates access.** Where an application sends a confirmation email or code, test whether the account is usable — logging in, reaching authenticated pages — *before* confirmation completes. Full functionality on an unverified account means the verification step is theatre.

---

## Impact

- **Unverified or fabricated identities** enter the user base and inherit whatever trust the application extends to a "registered" account.
- **Self-selected roles or permissions** granted at signup are a direct privilege-escalation path costing an attacker nothing but a form submission.
- **Duplicate-identity enrolment** undermines controls assuming one account per person — free-trial abuse, one-vote-per-user, per-person rate limits.
- **A gate that doesn't actually gate** means the confirmation step exists for appearance only and provides no real assurance.

---

## Detection

Registration abuse is a volume problem, not a single-request signature.

- **Registration velocity per source.** Many accounts from one IP, device fingerprint, or short time window is the primary signal — automation, not a person filling out a form.
- **Field-tampering telemetry.** Log every registration request's raw parameters, not just the ones the template renders back, so a `role` or `plan` field the UI never showed still shows up in the record if submitted.
- **Verification-to-activity gap.** Flag accounts that perform meaningful actions before their confirmation completes.
- **Duplicate-identity clustering.** Compare normalised email/phone across new registrations to catch trivial-variant duplicates a naive uniqueness check misses.

---

## Remediation

### 1. Size identity assurance to actual risk

Decide, deliberately, how much proof this application needs before it grants an account, and document it so testers have a bar to test against.

### 2. Assign roles and permissions server-side only

Registration should never accept a client-supplied role, tier, or permission field. The server decides; the client requests.

### 3. Verify before granting anything sensitive

If an attribute matters to a security decision — an email used for password reset, a phone used for MFA — confirm it before relying on it, and hold the account inert until confirmation lands.

### 4. Normalise before checking uniqueness

Fold case and canonicalise addresses before deduplicating, so trivial variants can't multiply one identity into several accounts.

### 5. Re-enforce every client-side rule server-side

Country, age, and format restrictions shown in the UI must be rechecked on submission — client validation is a convenience, never a control.

---

## References

- [OWASP WSTG — 4.3.2 Test User Registration Process (WSTG-IDNT-02)](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/03-Identity_Management_Testing/02-Test_User_Registration_Process)
- [OWASP WSTG v4.2 — Identity Management Testing (§4.3)](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/03-Identity_Management_Testing/)

---

## Related

- [[Account-Provisioning-Process-Testing]] — the administrator-driven counterpart to this self-service path.
- [[Weak-Username-Policy]] — the format and predictability of the identifier this process assigns or accepts.
- [[Username-User-Email-Enumeration]] — registration's own "email already in use" response is frequently the fastest enumeration oracle on the application.
- [[Testing-for-Weak-Password-Policy]] — the credential this process also sets, and worth testing in the same pass.
- [[Authentication-Testing]] — the neighbouring module: proving identity, once IDNT has established what an identity is.

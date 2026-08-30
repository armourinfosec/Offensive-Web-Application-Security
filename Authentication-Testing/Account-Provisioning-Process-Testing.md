# Account Provisioning Process Testing

Provisioning is the path to a new account that a person, not a public form, decides to open — an administrator creating a colleague's login, a workflow granting access on request. Weak controls here hand an attacker a legitimate account without ever going through the identification and authorization the business believes it requires.

> [!warning] Authorised use only
> This test exercises account creation, role assignment, and account deletion — including whether one account can create or remove another. Confine every creation and deletion to accounts you control, get explicit sign-off before testing self-deprovisioning or cross-account deletion on anything shared, and restore state afterward. A stray deleted colleague account is not a finding you want to explain after the fact.

---

## Overview

**OWASP WSTG-IDNT-03.** *Objective: verify which account types are able to provision which other account types.*

Where [[User-Registration-Process-Testing]] asks whether the public-facing signup form matches its identity assurance to business need, this case asks the mirror question of the *administrator* or *workflow* path: once someone with provisioning rights is inside the system, what stops them creating an account more privileged than their own, or removing one they shouldn't be able to touch? Weak provisioning gives an attacker who has already compromised one account — even a low one — a route to mint a better one, entirely inside the application's own trust boundary.

This is still Identity Management, not Authentication: the question is whether the *shape* of the account that gets created matches the role matrix, not whether any credential attached to it can be guessed or brute-forced.

---

## How It Works

### Map the provisioning matrix first

Before testing anything, establish who can provision whom. This should already exist as an artifact of role-definition review — the role matrix that [[Access-Control-Testing/Access-Control-Vulnerabilities-in-Web-Applications|Access Control Vulnerabilities in Web Applications]] builds when scoping a role hierarchy. Provisioning testing consumes that matrix: for every role capable of creating an account, what roles can it create, and does the application actually enforce that boundary or only display it in the UI?

### Creation and removal are two separate failure surfaces

WSTG treats provisioning and de-provisioning as a matched pair, and each fails independently:

- **On creation**: is the request vetted or authorized at all, or does holding *any* provisioning capability let the holder assign *any* role — including one above their own?
- **On removal**: is de-provisioning held to the same scrutiny as creation? Can an account de-provision itself, and if so, is that an intended self-service path or an accident that breaks audit continuity? What happens to the resources — files, tickets, ownership records — that belonged to a removed account: deleted outright, or transferred, and to whom?

WSTG's own worked example is WordPress: creating a user needs only a name and email address, while removing one requires selecting the target, choosing *Delete* from a dropdown, and then a prompt to either delete or reassign that user's posts. The removal step there is the more consequential decision — a wrong choice at that prompt is data loss or an orphaned resource, not just an audit gap.

### Manual testing is the primary method here

WSTG describes manual walkthrough as the most thorough and accurate approach to this case — an HTTP proxy is a useful aid for capturing and replaying the provisioning requests once you've found them, but the judgment calls (does this role assignment make sense, is this removal reversible) don't automate well.

---

## How to Test

**1. Build the provisioning matrix.** For each role capable of creating accounts, document exactly which roles it's *supposed* to be able to create, from documentation, admin-panel options, or API schemas.

**2. Attempt to exceed the documented matrix.** Using an account with limited provisioning rights, attempt to create an account with a role above what the UI offers — by tampering the role parameter directly in the provisioning request, the same class of check as the mass-assignment test in [[User-Registration-Process-Testing]], but here against the *administrative* creation endpoint rather than public registration.

```http
POST /admin/users HTTP/1.1
Host: target.example.com
Content-Type: application/x-www-form-urlencoded
Cookie: session=SUPPORT_ROLE_SESSION

name=Test+Account&email=test-acct@example.com&role=support
```

Resubmit the same request with `role=admin` (or whatever role sits above the acting account's own) and confirm the server rejects it rather than honouring it.

**3. Test self-provisioning above baseline.** Where an application allows any account to elevate its own attributes (a profile field that happens to include role or tier), that's a provisioning failure wearing a self-service disguise.

**4. Test de-provisioning symmetry.** Confirm removal requires the same or greater authorization as creation — a common gap is a provisioning workflow with an approval step on creation and none on removal.

**5. Test self-deprovisioning and cross-account deletion**, carefully and only with authorization: can an account delete itself (and does that break session/audit assumptions elsewhere), and can one account delete another it has no organizational relationship to?

**6. Trace what happens to orphaned resources.** Confirm whether a removed account's data, ownership, or access grants are deleted, silently orphaned, or transferred — and to whom the transfer defaults.

---

## Impact

- **Privilege escalation through the provisioning path itself**, bypassing every control that assumes roles are only ever assigned server-side.
- **Rogue or shadow administrator accounts**, created by an account that should never have had that capability.
- **Audit and offboarding gaps** where de-provisioning isn't held to creation's standard — stale accounts stay live past the point they should have been removed.
- **Orphaned or silently reassigned resources** when a removal doesn't handle ownership transfer explicitly, leaking access to whoever inherits it by default.

---

## Detection

- **Provisioning events outside the expected actor set.** Alert on account-creation events where the creating principal isn't on the documented list of roles permitted to provision that target role.
- **Role-field mismatch in the request versus the response.** Logging the raw provisioning request alongside the account's actual granted role surfaces any case where the two disagree — the same server-should-decide check as registration, applied to the admin path.
- **De-provisioning without a matched resource-transfer event.** A removed account whose owned resources show no corresponding transfer or deletion record is an unhandled orphan.
- **Self-provisioning and self-deprovisioning events**, which are rare enough in a well-designed workflow to warrant a standing alert rather than routine logging.

---

## Remediation

### 1. Enforce the role matrix server-side, not just in the admin UI

The set of roles an account can provision must be checked on every creation request, independent of what options the interface happens to render for that user.

### 2. Require elevated authorization for elevated creation

Creating an account with administrative or otherwise privileged roles should demand a stronger authorization step than creating an ordinary account — a second approver, not just a checked box.

### 3. Hold de-provisioning to the same bar as provisioning

Removal shouldn't be a lighter-weight action than creation; both change who can access what.

### 4. Make resource disposition an explicit decision, never a default

Every de-provisioning flow should force a choice — delete or transfer — rather than silently defaulting to one, and log which choice was made and by whom.

### 5. Log every provisioning and de-provisioning event with actor, target, and role

This is the record that both the detection rules above and any later audit depend on.

---

## References

- [OWASP WSTG — 4.3.3 Test Account Provisioning Process (WSTG-IDNT-03)](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/03-Identity_Management_Testing/03-Test_Account_Provisioning_Process)
- [OWASP WSTG v4.2 — Identity Management Testing (§4.3)](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/03-Identity_Management_Testing/)

---

## Related

- [[User-Registration-Process-Testing]] — the self-service counterpart to this administrator-driven path.
- [[Weak-Username-Policy]] — the identifier this process assigns, and whether its format leaks anything about the account it names.
- [[Access-Control-Testing/Access-Control-Vulnerabilities-in-Web-Applications|Access Control Vulnerabilities in Web Applications]] — the role matrix this test consumes and tests against.
- [[Authentication-Testing]] — the neighbouring module: proving identity, once IDNT has established what an identity is.

# Autorize Burp Suite extension

Autorize replays every request you make as a privileged user with a second, lower-privileged identity, and compares the responses. It converts the manual two-session test that every note in this module describes into automatic coverage across the whole application.

> [!warning] Authorised use only
> Autorize replays *every* in-scope request with modified credentials, including state-changing ones. Left in automatic mode against a live application it will duplicate deletions, transfers, emails and purchases under a second identity. Scope it tightly, exclude destructive endpoints, and prefer a staging environment.

---

## Overview

Access control cannot be scanned for generically, because a scanner has no idea which resources belong to whom. Autorize sidesteps that by having *you* define the ground truth: you browse as a high-privileged user, and the extension asks a single, well-posed question of every request — *what happens if a low-privileged user sends this exact request?*

That question is answerable without understanding the application, which is why this works where a conventional scanner cannot. It finds the flaws in [[Insecure-Direct-Object-References(IDOR)]], [[Unprotected-Admin-Functionality]] and the [[User-role-controlled-by-request-parameter|role-tampering]] family, at the coverage level of "every request you happened to make".

| | |
| --- | --- |
| **Type** | Burp Suite extension (BApp Store) |
| **Language** | Jython — requires a standalone Jython JAR configured under **Settings → Extensions** |
| **Author** | Barak Tawily |
| **Editions** | Works in Burp Suite Community and Professional |
| **BApp Store** | <https://portswigger.net/bappstore/f9bbac8c4acf4aefa4d7dc92a991af2f> |
| **Source** | <https://github.com/PortSwigger/autorize> |

---

## How It Works

For each request that enters its scope, Autorize issues up to three versions and compares them:

```text
1. Original          the request as you sent it, with the HIGH-privilege session
2. Modified          the same request with the LOW-privilege credentials substituted
3. Unauthenticated   the same request with authentication removed entirely
```

The verdict comes from comparing 2 and 3 against 1. If the low-privileged response resembles the privileged one, the server did not enforce anything — which is the finding.

### The three verdicts

| Verdict | Meaning | What to do |
| --- | --- | --- |
| **Bypassed!** | The low-privileged response matches the privileged one | Treat as a finding, then verify by hand |
| **Enforced!** | The request was properly denied | Nothing — this is the expected result |
| **Is enforced??? (please configure enforcement detector)** | Autorize cannot tell | Configure a detector, or check manually |

The third verdict is the one that matters most in practice. It is not a failure of the tool — it is the tool declining to guess, and it appears whenever responses differ in ways that are not obviously a denial. Applications that return `200` with an error page rather than `403` produce it constantly.

### Enforcement detectors

A detector is a rule that tells Autorize what a denial looks like in *this* application — a string such as `Access denied`, a status code, or a content-length range. Configuring one converts a column of ambiguous verdicts into decisive ones, and is the single highest-value setup step. Set separate detectors for the modified and unauthenticated cases; their denial pages often differ.

---

## Setting It Up

### 1. Collect the low-privileged credentials

Log in as the *low*-privileged user in a separate browser profile or private window, and capture the headers that carry their identity:

```http
Cookie: session=LOW_PRIVILEGE_SESSION_VALUE
Authorization: Bearer LOW_PRIVILEGE_TOKEN
```

Keeping the two identities in separate browser profiles is what prevents the most common setup mistake — capturing the privileged session twice and getting "Enforced!" for everything because both identities are the same.

### 2. Paste them into Autorize

Open the **Autorize** tab and put those headers into the low-privileged headers box. Autorize replaces matching headers in each replayed request; anything not listed is passed through unchanged.

### 3. Scope it before enabling it

This step is not optional on a real target. Restrict Autorize to the hosts and paths under test, and exclude:

- Static assets — `.js`, `.css`, images, fonts. They generate volume and never produce findings.
- **Logout endpoints.** Replaying these invalidates the low-privileged session and every subsequent verdict becomes meaningless.
- Destructive operations you have not agreed to duplicate.

### 4. Enable interception and browse

Turn on **Autorize is off → on**, then browse the application as the high-privileged user, exercising the functionality you want covered. Coverage equals what you clicked, so walk the admin surface deliberately.

### 5. Handle dynamic tokens

Where the application rotates CSRF tokens or uses short-lived JWTs, a statically pasted header goes stale and every request reports a false "Enforced!". Use Burp's **Session handling rules** and **macros** to re-authenticate the low-privileged session and refresh the token, and confirm the low-privileged session is still valid before trusting a run.

---

## Interpreting Results

### What Autorize compares

Status code, response length and response content. Each is a proxy for the real question, and each fails differently:

| Comparison | Reliable when | Misleads when |
| --- | --- | --- |
| Status code | The app returns `403`/`401` on denial | The app returns `200` with an error page, or `302` to login with the data still in the body |
| Response length | Content is static per resource | Responses embed the username, timestamps, CSRF tokens or nonces, making lengths differ for identical authorisation outcomes |
| Content | Combined with a detector | Personalised content differs benignly |

### Verify every finding by hand

Autorize proposes; it does not confirm. Take each **Bypassed!** into Repeater, send the modified request yourself, and read the response. Confirm the data returned genuinely belongs to the other user rather than being an empty template of the same size.

> [!important] The `302`-with-a-body case
> A redirect to `/login` whose body still contains the record reads as a denial to a status-code comparison. This is exactly [[User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect]], and it is a finding Autorize will report as enforced. Disable redirect-following and read bodies when the target's denials are redirects.

---

## Limitations

Knowing what Autorize cannot see is what stops it becoming a false assurance:

- **Coverage equals your browsing.** Endpoints you never called are never tested. Pair it with content discovery and any API specification available.
- **No model of workflow.** Context-dependent flaws such as [[Multi-step-process-with-no-access-control-on-one-step]] require sending steps out of order, which Autorize does not do — it replays each request in place.
- **Horizontal testing needs the right second account.** With a low-privileged account of a *different* type, you test vertical escalation. Testing horizontal escalation requires a second account at the *same* level, holding different records. Run it twice with different second identities.
- **Write operations are duplicated.** Every replayed `POST` executes again as another user.
- **Response-length comparison is noisy** on personalised applications.
- **Stale sessions produce silent false negatives** — the failure mode to watch for, because everything looks enforced.
- **It is not a substitute for reading the application.** It answers one question well and asks no others.

---

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| Everything reports **Enforced!** | The low-privileged session has expired, or the pasted header is wrong — verify it still works in a browser |
| Everything reports **Bypassed!** | Both identities are the same session; you captured the privileged cookie twice |
| Column reads **Is enforced???** everywhere | No enforcement detector configured for this application |
| Extension fails to load | Jython standalone JAR not set under **Settings → Extensions → Python environment** |
| Findings vanish partway through a run | A logout endpoint was replayed and killed the low-privileged session |
| Huge volume of irrelevant rows | Scope not configured; static assets are being replayed |

---

## References

- [BApp Store — Autorize](https://portswigger.net/bappstore/f9bbac8c4acf4aefa4d7dc92a991af2f)
- [GitHub — PortSwigger/autorize](https://github.com/PortSwigger/autorize)
- [PortSwigger — Burp Suite session handling rules and macros](https://portswigger.net/burp/documentation/desktop/settings/sessions)
- [OWASP WSTG — 4.5 Authorization Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/)

---

## Related

- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the model this tool tests, and the role matrix to build before running it.
- [[Insecure-Direct-Object-References(IDOR)]] — the flaw class Autorize finds most reliably.
- [[User-ID-controlled-by-request-parameter]] — the manual version of what this automates.
- [[User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect]] — the case that defeats status-code comparison.
- [[Multi-step-process-with-no-access-control-on-one-step]] — the flaw class it cannot reach.
- [[Burp-Repeater]] — where every Autorize finding should be verified before reporting.

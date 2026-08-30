# Remediation Verification Project

A capstone that answers the question a retest is actually for: not "does my original payload still work?" but "is the vulnerability class gone?" — because the most common outcome of a security fix is a filter that blocks one string and leaves the bug exactly where it was.

> [!warning] Authorized use only
> Retesting is testing. Every technique here is an attack, run against a system somebody has just
> changed — which makes it *more* likely to behave unexpectedly, not less. Run it only against the
> disposable targets you built for the labs, on an isolated host, bound to `127.0.0.1`, and never
> assume that authorisation for the original assessment silently extends to a retest months later.
> Get it in writing again.

**Type:** Capstone · **Targets:** the vulnerable and fixed variants of this course's lab targets · **Difficulty:** Advanced · **Time:** ~10–12 h · **OWASP:** Applies across all categories

## Overview

A finding is closed when someone says it is closed. That sentence should be uncomfortable, because in practice the evidence behind it is usually one re-run of the tester's original request, returning a `403`, and a ticket moved to Done.

That evidence is close to worthless, and the reason is structural. A developer under time pressure, given a report containing a payload, will fix **the payload**. It is the most natural reading of the document you handed them. The result is a deny-list, a WAF rule, a length cap, a regular expression — each of which makes your exact request fail while the vulnerable construct underneath is untouched. Your retest passes. The next attacker, who does not use your payload, walks straight through.

So the discipline this capstone teaches is a different question, asked in a fixed order:

1. **Is the original attack blocked?** (Necessary, and nearly meaningless on its own.)
2. **Is the *class* blocked?** Variants, encodings, alternate parameters, alternate entry points.
3. **Is the underlying construct gone?** Read the diff. Is the query parameterised now, or merely filtered?
4. **Did the fix break something else, or create something new?**
5. **Will it regress?** Is there a test that fails if somebody undoes it?

Only a "yes" to the third question closes a finding properly. The others tell you how much you should worry about the answer.

### Threat model — six ways a fix fails

| Failure | What it looks like | How you catch it |
| --- | --- | --- |
| **Payload filtered, construct unchanged** | Original payload `403`s; a variant works | Variant sweep, then read the code |
| **One entry point fixed** | The reported parameter is safe; its three siblings are not | Re-run the original discovery pass, not the original payload |
| **One code path fixed** | The `PATCH` handler is fixed, the `PUT` handler is not | Enumerate every path to the same sink |
| **Fix behind a flag or config** | Works in staging; the production config disables it | Verify the deployed configuration, not the repository |
| **Fix introduces a new bug** | A sanitiser that breaks a different encoding, or a new error branch | Full regression around the change |
| **Fix silently reverted** | Correct at retest, gone two releases later | A regression test, handed over |

The fourth row is worth pausing on. "Fixed in the codebase" and "fixed in the thing users talk to" are different claims, and only the second one matters.

## Scope & Rules of Engagement

### Target selection

This capstone needs pairs — a vulnerable construction and a fixed one — and this course has already built several with **captured before-and-after evidence**, which makes them ideal calibration material:

- **Padding oracle**, vulnerable and encrypt-then-MAC variants — [[Practical-Labs/Lab-Padding-Oracle-Decryption|Lab: Padding Oracle Decryption]].
- **Cache deception**, with the `proxy_ignore_headers` configuration and the hardened one — [[Practical-Labs/Lab-Cache-Deception|Lab: Cache Deception]].
- **XS-Leaks**, with and without COOP, and across three `SameSite` values — [[Practical-Labs/Lab-XS-Leaks-Frame-Counting|Lab: XS-Leaks Frame Counting]].
- **WebSocket hijacking**, with and without the `Origin` allow-list — [[Practical-Labs/Lab-WebSocket-Hijacking|Lab: WebSocket Hijacking]].
- **Server-side prototype pollution**, with the vulnerable merge and three separate remediations — [[Practical-Labs/Lab-Prototype-Pollution-Server-Side|Lab: Prototype Pollution Server Side]].
- **Mass assignment**, with `u.update(b)` and with the allow-list — [[Practical-Labs/Lab-Mass-Assignment-Privilege-Escalation|Lab: Mass Assignment Privilege Escalation]].

Then add the exercise that teaches the most: **write a bad fix yourself.** Take a DVWA finding, "fix" it with a deny-list, and then defeat your own fix. Doing this once permanently changes how you read a remediation section.

### Environment

Run both variants **simultaneously on different ports**, so that every comparison is a controlled experiment rather than a memory of what happened last week.

```bash
ss -ltn | grep -E ':(5000|5001|8088|8089|8765|8766)\b' || echo 'free'

python3 app.py     &   # vulnerable, port 5000
python3 fixed.py   &   # remediated, port 5001
```

That side-by-side arrangement is the single most useful habit in this capstone. It turns "I think this is fixed" into a diff.

### Rules of engagement

| Item | Value for this capstone |
| --- | --- |
| In scope | The paired lab targets on loopback, and any deliberately bad fix you write yourself. |
| Out of scope | Production. A retest is a *new* engagement and needs its own written authorisation. |
| Permitted | Every technique from the original finding, plus variants, plus reading the diff. |
| Prohibited | Declaring a finding closed on the strength of one blocked payload. That is the specific failure this project exists to prevent. |
| Evidence discipline | Capture before and after for every check, with timestamps and the exact commands. A retest report is an evidence document. |
| Time box | 10–12 hours. |
| Reset point | Recreate both variants between findings; a residual forged token or poisoned cache entry will fake a result in either direction. |

## Methodology

### Pass 1 — Reproduce the original finding on the unfixed target (~1.5 h)

Before touching the fix, confirm the attack still works on the **vulnerable** variant, from your written steps, from a clean state.

This sounds redundant. It is not: it validates your harness. A large fraction of "it's fixed!" conclusions are actually broken tooling — an expired token, a changed port, a cookie jar you forgot. If the attack does not reproduce on the target you know is vulnerable, nothing you learn from the fixed one means anything.

Record the exact success indicator. Not "it worked" — the artefact:

```text
recovered plaintext: b'{"user":"carlos","role":"customer"}\r\r\r\r\r\r\r\r\r\r\r\r\r'
oracle queries: 6844
```

### Pass 2 — Run the original attack against the fix, and read the failure carefully (~1.5 h)

Now run the identical attack against the remediated variant. The result is necessary but not sufficient — and the *manner* of the failure is more informative than the fact of it.

Three worked examples from this course's own captured runs:

**Padding oracle.** Pointed at the encrypt-then-MAC endpoint, the attack script did not error. It "succeeded" in 85 queries and returned garbage:

```text
recovered plaintext: b'n RP\x00\xca\x1ac\x82C\xe7\xf7\xb3\x1e\xbb\xba\xda\x1a\x85\xbf...'
oracle queries: 85
```

Read that carefully, because it is a trap in both directions. The script reported success; a careless retester would record "attack still works". In fact every response is now identical, so the oracle has no signal and the very first guess "passes" every time — 85 queries instead of 6,844 is the tell. **A uniform error response makes an oracle attack produce nonsense, not an exception.** You must check the *plaintext*, not the script's exit status.

**Cache deception.** The hardened chain answers differently at each layer, and both halves matter:

```text
=== fixed: victim ===
HTTP/1.1 200 OK
Cache-Control: no-store, private
Vary: Cookie
X-Cache-Status: BYPASS

=== fixed: attacker ===
HTTP/1.1 401 UNAUTHORIZED
please log in
```

`BYPASS` rather than `MISS` is the meaningful part: nothing was *stored*. Had it read `MISS`, the entry would still have been written and only the read path changed — a fix that works today and fails the moment the cache is warmed differently.

**XS-Leaks.** The COOP fix changed the observable from a number to an exception:

```text
no-coop  salary         frames=2
coop     salary         frames=blocked:TypeError
```

An exception where there used to be data is the strongest possible retest result, because it means the capability is gone rather than the value being sanitised.

### Pass 3 — Sweep the class, not the payload (~3 h)

The core pass. For each finding, generate variants along every axis that mattered in the original discovery and re-test all of them.

- **Encoding.** URL, double URL, Unicode, HTML entity, base64 where the parameter is decoded, mixed case, alternate whitespace.
- **Syntax variants.** For SQL: different comment styles, `UNION` versus boolean versus time-based, alternate keywords. For command injection: every separator in [[Injection/OS-Command-Injection/Command-Injection-Separators|Command Injection Separators]]. For prototype pollution: `constructor.prototype` as well as `__proto__`.
- **Entry-point variants.** The same parameter in the query string, the body, a header, a cookie, a path segment. The same operation via `PUT` as well as `PATCH`.
- **Sibling parameters.** Every other parameter that reaches the same sink. This is the highest-yield axis by a wide margin, because a payload-shaped fix is almost always applied to the reported parameter alone.
- **Adjacent endpoints.** The same handler reached by a different route, an older API version, the mobile endpoint, a bulk operation.

The prototype-pollution lab gives a clean example of why the sweep is not optional. Its safe-merge remediation deliberately filters `constructor` and `prototype` as well as `__proto__`:

```javascript
if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
```

A retest that sends only `__proto__` cannot distinguish that correct fix from a one-key deny-list. Sending all three can.

Where the same class appeared at several entry points in the original report, re-run the *discovery* method rather than the payloads — the arjun sweep, the parameter inventory, the differential state probe from [[Practical-Labs/Lab-Mass-Assignment-Privilege-Escalation|Lab: Mass Assignment Privilege Escalation]]. Discovery finds the entry points a fix missed; payloads only re-check the one it did not.

### Pass 4 — Read the fix (~2 h)

Black-box retesting can only ever say "I could not exploit it". Reading the change says why. Where you have the diff — and on a retest you should ask for it — classify the fix:

| Fix class | Verdict | What to check next |
| --- | --- | --- |
| Construct replaced (parameterised query, `execve` argument array, AEAD, allow-list binding, DTO) | **Closes the class** | That every call site changed, not one |
| Framework control adopted (strong parameters, ORM, template auto-escaping) | **Closes the class** where applied | Coverage: which routes are inside it |
| Input validated positively (allow-list of shape and value) | **Usually closes it** | The allow-list's completeness, and what happens to rejects |
| Input filtered negatively (deny-list, escaping, regex) | **Does not close it** | Bypasses; report as unresolved with reduced likelihood |
| Control added at a different layer (WAF, proxy rule) | **Does not close it** | It is a compensating control; say so explicitly |
| Symptom suppressed (uniform error page, output truncated) | **Does not close it** | Whether the state change still occurs |

Two things to verify beyond the diff itself, because both are common and both invalidate a green retest: that the fix is present in the **deployed** artefact rather than only in the repository, and that it is not behind a feature flag or configuration switch that production sets differently.

Sink-level guidance for reading the change is in [[Secure-Code-Review/Source-to-Sink-Taint-Tracing|Source-to-Sink Taint Tracing]] and the language taxonomies under [[Secure-Code-Review/Readme|Secure Code Review]].

### Pass 5 — Regression and side effects (~2 h)

A fix is a change, and changes have consequences. Check three things.

**Did it break the feature?** A sanitiser that mangles legitimate input gets reverted within a fortnight, and a reverted fix is worse than no fix because the ticket is closed. Test the feature normally with realistic awkward input — apostrophes in names, non-ASCII, long strings, legitimate HTML in a rich-text field.

**Did it introduce a new bug?** New validation means new error paths. Check that failures do not leak stack traces ([[Crypto-and-Configuration/Debug-and-Error-Leakage|Debug and Error Leakage]]), that a new `400` branch is not itself an oracle, and that a new normalisation step has not created a parser disagreement.

**Did it move the problem?** A validated parameter whose value is now written to a different store, or an escaped output that is later decoded elsewhere, is the same bug relocated. This is where second-order sinks are born.

Then re-check the neighbourhood: re-run the relevant pass from the original assessment, not just the finding. A fix to an authorisation filter should be followed by a re-run of the matrix from [[Mini-Projects/Access-Control-Matrix-Project|Access Control Matrix Project]], because filters are exactly the kind of thing that gets narrowed while being fixed.

### Pass 6 — Leave a regression test behind (~1.5 h)

The pass that decides whether your work still matters in a year.

For each verified fix, write an automated test that **fails if the fix is reverted**. Not "check the WAF blocks this payload" — check the property:

```python
def test_account_patch_rejects_privileged_fields():
    token = register("probe-user")
    r = patch("/api/account", {"role": "admin"}, token)
    assert r.status_code == 400                    # unknown field rejected
    assert get("/api/admin/reports", token).status_code == 403   # and no effect
```

Note the two assertions. The first checks the mechanism; the second checks the **outcome via a different endpoint**, so that a future refactor which drops the `400` but keeps the field ignored still passes, and one that quietly accepts the field fails. That is the difference between testing the fix and testing the property.

Hand these over. A retest that produces a test suite is worth several that produce a green tick.

### Pass 7 — Write the retest report (~1 h)

Use exactly three verdicts, and define them:

- **Resolved** — the class is closed. Construct replaced, class swept, code read, regression test in place.
- **Partially resolved** — the reported instance is fixed; the class or another entry point is not. State precisely what remains.
- **Not resolved** — the payload is blocked; the vulnerability is not. State the bypass, or state that you did not find one but the construct is unchanged.

Never write "unable to reproduce" as a verdict. It describes your session, not the system, and it is the sentence that lets a live vulnerability be closed.

For each finding record: the original evidence, the retest evidence, the fix classification, the variants tested, the residual risk, and the regression test reference.

## Deliverables

1. **Retest matrix** — every original finding against the three verdicts, with evidence references.
2. **Before-and-after evidence pack** — paired captures for every finding, with commands and timestamps.
3. **Variant sweep log** — every variant tested per finding, including the ones that were correctly blocked. This is the artefact that justifies a "Resolved" verdict.
4. **Fix classification** — each change assigned a row from the Pass 4 table, with the reasoning.
5. **Regression test suite** — one test per verified fix, handed over and runnable.
6. **Residual risk statement** — for every partially-resolved finding, what remains and what an attacker still gains.
7. **Process observation** — one page for the engineering lead on *how* the fixes were made. If four of six were deny-lists, that pattern is more valuable to the client than any individual retest result.

## Assessment Criteria

| Criterion | Developing | Competent | Strong |
| --- | --- | --- | --- |
| **Harness validation** | Went straight to the fixed target. | Reproduced on the vulnerable one first. | Both run side by side for every comparison. |
| **Failure interpretation** | "It didn't work, so it's fixed." | Noted *how* the attack failed. | Distinguished blocked, no-signal and garbage-output failures with evidence. |
| **Class coverage** | Original payload only. | Encoding and syntax variants. | Sibling parameters, alternate verbs and adjacent endpoints swept; discovery re-run. |
| **Code reading** | Not attempted. | Diff read. | Fix classified, deployment and configuration verified. |
| **Regression** | Not considered. | Feature re-tested manually. | New error paths and second-order relocation checked. |
| **Durability** | Verdict recorded. | Steps documented. | Automated tests handed over that assert the property, not the payload. |
| **Verdict honesty** | "Unable to reproduce." | Three-verdict scheme used. | Residual risk quantified for every partial. |

## Extensions

- **Grade your own bad fix.** Write three fixes for one finding — a deny-list, a positive allow-list, and a construct replacement — then run the full sweep against each and record how far each one gets. This is the fastest way to internalise the Pass 4 table.
- **Pair it with detection.** For every "partially resolved" finding, build the detection that covers the residual risk, using [[Mini-Projects/Detection-Engineering-Project|Detection Engineering Project]]. A compensating detection is the honest answer to a fix that cannot be completed this quarter.
- **Retest at distance.** Re-run the suite three months later on a target that has had unrelated releases. Measuring how many fixes survived unrelated change is the most persuasive argument for regression tests you will ever produce.
- **Verify somebody else's retest.** Take a closed finding from a report you did not write and re-verify it independently. The disagreement rate is educational.

## References

- [OWASP Web Security Testing Guide — Reporting and retesting guidance](https://owasp.org/www-project-web-security-testing-guide/)
- [PTES — Reporting](http://www.pentest-standard.org/index.php/Reporting)
- [NIST SP 800-115 — Post-Testing Activities](https://csrc.nist.gov/pubs/sp/800/115/final)
- [OWASP Proactive Controls](https://owasp.org/www-project-proactive-controls/) — the construct-replacement fixes that actually close a class.
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) — per-class correct remediations to check a fix against.
- [CWE — Common Weakness Enumeration](https://cwe.mitre.org/) — for stating the class rather than the instance in a verdict.

## Related

- [[Practical-Labs/Lab-Padding-Oracle-Decryption|Lab: Padding Oracle Decryption]] — the "fixed target returns garbage, not an error" result quoted in Pass 2.
- [[Practical-Labs/Lab-Cache-Deception|Lab: Cache Deception]] — the `MISS`-versus-`BYPASS` distinction that decides whether a cache fix is real.
- [[Practical-Labs/Lab-XS-Leaks-Frame-Counting|Lab: XS-Leaks Frame Counting]] — a capability removed rather than a value sanitised, and three cookie policies compared.
- [[Practical-Labs/Lab-WebSocket-Hijacking|Lab: WebSocket Hijacking]] — a fix that stops the browser attack and not the command-line one, which is the right outcome correctly explained.
- [[Practical-Labs/Lab-Prototype-Pollution-Server-Side|Lab: Prototype Pollution Server Side]] — three remediations to classify against the Pass 4 table.
- [[Practical-Labs/Lab-Mass-Assignment-Privilege-Escalation|Lab: Mass Assignment Privilege Escalation]] — the differential probe re-used as a retest discovery method.
- [[Mini-Projects/Detection-Engineering-Project|Detection Engineering Project]] — the sibling blue-team capstone; run them as a pair.
- [[Mini-Projects/Access-Control-Matrix-Project|Access Control Matrix Project]] — the matrix to re-run whenever an authorisation filter is changed.
- [[Mini-Projects/Web-Pentest-Report-Writing|Web Pentest Report Writing]] — the report this one produces the follow-up to.
- [[Secure-Code-Review/Source-to-Sink-Taint-Tracing|Source-to-Sink Taint Tracing]] — the method behind Pass 4's code reading.
- [[Mini-Projects/Readme|Mini Projects]] — capstone index and shared engagement guidance.

## Navigation

- **Home:** [[Readme|Course Home]]

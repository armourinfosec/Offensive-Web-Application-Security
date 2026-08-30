# Testing for Weak Security Question Answer

A security question is a password the user did not choose, cannot change, and may have published on a social network.

> [!warning] Authorised use only
> Demonstrating this involves researching a real person's biographical details and using them to access an account. Even where the technical target is in scope, the OSINT half concerns an individual, so agree explicitly whether real-person research is permitted — and prefer accounts you created with answers you set.

---

## Overview

**OWASP WSTG-ATHN-08.** *Objective: determine the strength of any security-question challenge and whether the answers can be guessed, researched, or brute-forced.*

> [!note] Numbering
> Security questions are **WSTG-ATHN-08** in the current WSTG. `WSTG-ATHN-06` is *Testing for Browser Cache Weaknesses* — an easy pair to transpose, and worth getting right in a report where the reference is the thing a reader checks.

The structural problem is that a security question is a shared secret with three properties no password has:

| Property | Consequence |
| --- | --- |
| The user does not choose the value | Its entropy is a fact about their life, not a decision |
| It cannot be rotated meaningfully | Your mother's maiden name is permanent |
| The value is often already public | Social media, public records, genealogy sites |

That is why current guidance is not "choose better questions" but "do not use them". They are a knowledge factor whose knowledge is widely distributed.

A challenge is weak when answers are publicly discoverable, the answer space is small, users may author their own question, matching is loose with no rate limiting, or a correct answer *alone* completes a password reset.

Classification: [CWE-640](https://cwe.mitre.org/data/definitions/640.html) *Weak Password Recovery Mechanism*, [CWE-521](https://cwe.mitre.org/data/definitions/521.html). **A07:2021**.

---

## How It Works

### The entropy is much lower than it looks

| Question | Realistic answer space |
| --- | --- |
| Favourite colour | ~10 |
| Favourite sports team | ~50 in a given country |
| Mother's maiden name | Common surnames — a few thousand, heavily weighted |
| First school | Schools near a known home town — dozens |
| First pet's name | Common pet names — a few hundred |

None of these approaches even a weak password, and all of them are *skewed*: guessing in frequency order succeeds far faster than the raw count suggests. A few hundred guesses covers most real answers, which makes rate limiting the only thing standing in the way.

### Self-authored questions are worse

Given a free-text field, users write questions that answer themselves — *"What is 2+2?"*, *"What is my name?"* — or ones whose answer is on their public profile. The option exists to improve usability and reliably reduces security.

### Loose matching widens the target

Case-insensitive, whitespace-trimmed, punctuation-stripped matching is necessary for usability — a user will not reproduce their answer byte-for-byte a year later. It also collapses `Fluffy`, `fluffy` and ` fluffy ` into one guess. That is an acceptable trade **only** with strict rate limiting; without it, the tolerance is a gift.

---

## Finding It

**1. Enumerate every place challenges appear.** Registration, profile and security settings, password reset, account recovery, and any step-up confirmation.

**2. Review the preset question list.** Flag anything publicly discoverable, low-entropy, or self-answering. This is a documentation review and it produces findings without sending a request.

**3. Check whether users may author their own question**, and whether the question text is shown to an unauthenticated requester — which is itself an information leak.

**4. Test rate limiting on the answer field.** This is the decisive test, because it determines whether low entropy is exploitable:

```bash
for a in Fluffy Max Bella Charlie Lucy Rocky; do
  printf '%-10s ' "$a"
  curl -sS -o /dev/null -w '%{http_code} len=%{size_download}\n' \
    -d "username=$MY_TEST_ACCOUNT&security_answer=$a" \
    https://target.example.com/account/recover
done
```

**5. Check matching tolerance.** Case, whitespace and punctuation — then re-evaluate the effective answer space with that tolerance applied.

**6. Determine whether a correct answer alone resets the password.** If it does, the question *is* the credential. If it merely unlocks sending a reset link to a verified address, the risk is far lower — and saying which, accurately, is the difference between a critical and a moderate finding.

**7. Demonstrate discoverability on an account you control**, using your own public profile. This shows the mechanism without researching a third party.

**8. Check for enumeration.** Does requesting recovery for a non-existent user return a different response, or reveal the question set?

---

## Impact

- **Account takeover through the recovery flow**, bypassing password strength, rate limiting on the login, and frequently MFA.
- **Targeted rather than opportunistic.** Answers must be researched per person, so the realistic threat is a motivated attacker against a specific individual — an executive, an administrator, a public figure — which raises rather than lowers severity for high-value accounts.
- **Permanent exposure.** A compromised answer cannot be meaningfully rotated; the underlying fact does not change.
- **Cross-application reuse.** The same questions and answers are used across many services, so one disclosure compromises several.
- **Insider risk.** Colleagues, family and ex-partners know these answers without any research at all.

---

## Detection

The answer is a credential, so the detection model is the credential model — with the complication that a correct answer produces a completely legitimate-looking recovery.

- **Treat answer submission as authentication and log it accordingly.** Timestamp, account, source, outcome. Most implementations log the reset but not the challenge attempts, which is exactly the telemetry gap that hides the guessing.
- **Failed answer attempts per account — the primary rule.** A legitimate user gets it wrong once or twice. More than a handful is guessing, and because the answer space is small, the attacker does not need many. Set the threshold low.
- **Answers submitted in frequency order.** `Fluffy`, `Max`, `Bella` in sequence is a wordlist, not recollection. Log the submitted value's hash and the ordering.
- **Recovery initiated from a context with no history for the account.** A different country, network or device from every previous session for that user. Recovery is precisely where this signal is most useful, because the legitimate user is usually somewhere familiar.
- **Recovery completed without the account's usual verified channel being used.** Where the flow can complete on the answer alone, correlate with whether a message was ever delivered — a completion with no delivery is the flaw being exercised.
- **Question text requested for accounts the requester does not own**, at volume, which is reconnaissance for exactly this attack.

> [!note]
> **What normal traffic looks like.** People genuinely forget their answers, and answer-recall failures are more common than password-recall failures because the value was set years earlier and never used. Expect a higher baseline of legitimate failures than on a login — which is why ordering and source-novelty matter more here than raw counts.

---

## Remediation

### 1. Remove security questions — the recommended fix

Replace with a verified out-of-band channel: an email or SMS one-time code, or an authenticator. This is OWASP's guidance and NIST SP 800-63B explicitly disallows knowledge-based verification as an authenticator. Every other item below is mitigation for a control that should not be there.

### 2. If they must stay, never make them sufficient alone

The answer becomes one step in a flow that also requires a verified channel. It supplements identity proof; it does not constitute it.

### 3. Do not allow user-authored questions

And curate the preset list against public discoverability. Drop anything answerable from a social profile or a public record.

### 4. Treat answers exactly like passwords

Salted and hashed at rest, constant-time comparison, rate-limited, locked out, and logged on failure.

### 5. Encourage answers that are not true

Guidance to store a random value in a password manager rather than a real biographical fact. It is the single most effective user-facing advice for this control, and it costs nothing.

### 6. Do not expose the question to unauthenticated requesters

Revealing the question set is both an enumeration channel and reconnaissance.

### 7. Notify on use

Email the account owner whenever the challenge is attempted or passed, with time and source.

---

## References

- [OWASP WSTG — 4.4.8 Testing for Weak Security Question Answer (WSTG-ATHN-08)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/08-Testing_for_Weak_Security_Question_Answer)
- [OWASP Cheat Sheet — Choosing and Using Security Questions](https://cheatsheetseries.owasp.org/cheatsheets/Choosing_and_Using_Security_Questions_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Forgot Password](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [NIST SP 800-63B — Knowledge-based verification is not permitted as an authenticator](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [CWE-640 — Weak Password Recovery Mechanism for Forgotten Password](https://cwe.mitre.org/data/definitions/640.html)
- [CWE-521 — Weak Password Requirements](https://cwe.mitre.org/data/definitions/521.html)

---

## Related

- [[Password-Reset]] — the workflow this challenge usually gates, and its five failure families.
- [[Password-Reset-Broken-Logic]] — what follows once the challenge is passed.
- [[Testing-for-Weak-Password-Policy]] — the same guessability problem on the login side.
- [[Brute-Force-Protection-Rate-Limiting]] — the control that decides whether low entropy is exploitable.
- [[Testing-for-Default-Credentials]] — another predictable-secret failure.
- [[Authentication-Testing]] — the module model.

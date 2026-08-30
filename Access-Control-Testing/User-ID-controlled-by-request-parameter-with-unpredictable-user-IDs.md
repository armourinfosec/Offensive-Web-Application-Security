# User ID controlled by request parameter, with unpredictable user IDs

The identifiers are GUIDs, so the parameter cannot be guessed — and it does not need to be. The application publishes other users' GUIDs elsewhere in the interface, so the attacker harvests one instead of predicting it, and the missing ownership check does the rest.

> [!warning] Authorised use only
> The harvesting step reads material the application publishes, which is harmless; the retrieval step returns another user's account data and API key, which is not. Use accounts you created, and treat any key recovered in a real engagement as a credential requiring disclosure and rotation.

---

## Overview

This lab exists to demolish one specific belief: that unpredictable identifiers are an access control. They are not, and this is the cleanest demonstration of why.

A GUID defeats **enumeration**. It does nothing about **authorisation**. Those are separate properties, and conflating them is how this design ships:

| Property | What a GUID does | What it does not do |
| --- | --- | --- |
| Discovery | Makes the identifier space unwalkable — you cannot iterate 2¹²² values | — |
| Authorisation | — | The server still returns whatever identifier it is given |

The attacker's problem is therefore reduced from *guess a value* to *find a value*, and applications hand out user GUIDs constantly — in author bylines, `@mention` autocompletes, avatar URLs, comment metadata, share links, exports and API listings. Any one of them collapses the defence.

Classification: horizontal escalation, [CWE-639](https://cwe.mitre.org/data/definitions/639.html). The mistaken reliance on the identifier being unguessable is [CWE-340](https://cwe.mitre.org/data/definitions/340.html) *Generation of Predictable Numbers or Identifiers* in its inverse form — here the identifiers are fine and the control built on them was never a control.

---

## How It Works

### The check that is still missing

Nothing about the GUID changes the underlying code. It is the same lookup as [[User-ID-controlled-by-request-parameter]], with a wider column:

```php
// VULNERABLE — the value is unguessable; the query does not care who is asking.
$user = User::find($_GET['id']);   // id = 4b2a...  instead of  id = carlos
```

The server has no notion that this GUID was not issued to this session. It performs a lookup and returns a row.

### Where GUIDs leak

The harvest is the actual skill in this variant, and it generalises far beyond the lab. Applications expose internal identifiers wherever one object references another:

| Source | Typical shape |
| --- | --- |
| Author / profile links | `/blogs?userId=<guid>`, `/u/<guid>` |
| Avatar and media URLs | `/avatars/<guid>.png` — often served by a CDN with no auth at all |
| Search and autocomplete APIs | `/api/users?q=car` returning `{id, name}` pairs |
| Comment and activity metadata | `data-author-id="<guid>"` in the HTML |
| Mentions and sharing | `@carlos` resolving to a GUID in the request that renders it |
| Exports and reports | CSV/PDF containing an `owner_id` column |
| Error messages and verbose APIs | "User `<guid>` not found" |
| Client bundles and source maps | Seeded fixtures, demo accounts, hard-coded admin identifiers |

> [!note] The general lesson
> "Unguessable" is a property of the *value*. It is destroyed the moment the value appears anywhere the attacker can read, and applications are built to make objects reference each other — so it usually is. Treat identifier secrecy as a mitigation that reduces blast radius, never as the boundary itself.

---

## Finding It

**1. Note your own GUID** from `/my-account?id=<your-guid>`. Its format tells you what to look for — UUIDv4, ULID, a hash, a base64 blob.

**2. Grep the whole recorded browse for that format.** This is the highest-yield step and it takes seconds. In Burp, use **Search** across the site map; from the shell, over a mirrored copy:

```bash
# Any UUID appearing anywhere in the captured responses.
grep -rhoE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' ./captured/ \
| sort -u
```

Every GUID that is not yours is a candidate target, and its presence proves the identifier is not secret.

**3. Walk the features that reference people.** Blog authors, comment threads, "shared with", member lists, mentions, reviewer assignments. Follow each link and watch what identifier it carries.

**4. Check media and CDN paths.** Avatar URLs frequently embed the user GUID and are served without authorisation, which makes them a reliable oracle even when the API is careful.

**5. Substitute and retrieve.** With a harvested GUID, the test is the base-lab test — swap it into the account request, keep your own session, diff the response.

```bash
curl -sS -o /dev/null -w '%{http_code} %{size_download}\n' \
  -H "Cookie: session=$MY_SESSION" \
  "https://target.example.com/my-account?id=$HARVESTED_GUID"
```

**6. Report the leak and the missing check as one finding with two parts.** Fixing only the leak leaves the authorisation flaw; fixing only the authorisation leaves an information-disclosure issue. Both belong in the write-up.

---

## Exploitation

### Lab walkthrough — PortSwigger `user-id-controlled-by-request-parameter-with-unpredictable-user-ids`

**Credentials:** `wiener:peter` — **Goal:** submit Carlos's API key.

1. Log in as `wiener` and open **My account**. The identifier is a GUID:

   ```http
   GET /my-account?id=REDACTED-GUID HTTP/1.1
   Host: target-lab.web-security-academy.net
   Cookie: session=REDACTED
   ```

2. Leave the account area and browse the **blog**. Find a post authored by `carlos` and open it.
3. The author's name links to their posts, and the link carries their GUID:

   ```http
   GET /blogs?userId=CARLOS-GUID HTTP/1.1
   ```

   That is the harvest. Nothing was guessed — the application published it.

4. Send the account request to Repeater and substitute Carlos's GUID, keeping your own session cookie:

   ```http
   GET /my-account?id=CARLOS-GUID HTTP/1.1
   Host: target-lab.web-security-academy.net
   Cookie: session=REDACTED
   ```

5. The response is Carlos's account page, including his API key. Submit it to solve the lab.

Lab: <https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-unpredictable-user-ids>

---

## Impact

- **Disclosure of any account whose GUID can be harvested** — which, for an application with public authorship or member directories, is effectively all of them.
- **API-key compromise**, a durable credential surviving password change and session invalidation.
- **A false sense of security in the design record.** Teams that adopted GUIDs *as* the access control often skipped the ownership check deliberately, so this flaw tends to be systemic across the codebase rather than isolated to one route.
- **Targeted rather than bulk exposure.** Unlike the sequential case, the attacker reaches the accounts they can find — which usually means the visible, senior, publishing users, not anonymous ones. That can make the impact worse, not better.

---

## Detection

Detection is harder than the sequential variant precisely because the identifier scheme removes the loudest signal: there is no enumeration to spot, no walk through an ordered space, no burst of `404`s for identifiers that do not exist.

- **Ownership mismatch — the primary rule.** `principal != resource.owner` on account reads, with no role granting cross-user access. With enumeration signals absent, this becomes the *only* reliable detection, so the instrumentation is not optional here.
- **Access breadth against the role baseline.** Still valid, and still the way bulk harvesting shows up.
- **Cross-referencing harvest and use.** A session that requests a listing exposing GUIDs and then requests an account page for one of those GUIDs, within a short window, is the whole attack in two log lines. This requires correlating on the identifier value across routes — worth building for high-value account endpoints.
- **Identifier appearing in a session that was never issued it.** Where identifiers are per-user and reasonably scoped, the set of GUIDs a given session should legitimately reference is knowable. A reference outside that set is anomalous by construction.

> [!note]
> **Why the usual rules go quiet.** Sequential-access detection, `404` bursts and denial-rate rules all key on the attacker exploring the identifier space. Harvesting produces valid identifiers on the first try, so every request succeeds and nothing looks like probing. Do not read the absence of those alerts as absence of the attack.

---

## Remediation

### 1. Add the ownership check — the GUID was never the control

Derive the account from the session, or scope the query so ownership is structural:

```sql
SELECT * FROM users WHERE id = :id AND id = :session_user_id;
```

This is the fix. Everything below reduces exposure; only this closes the flaw.

### 2. Keep the GUIDs — they are still worth having

Do not read this lab as "unpredictable identifiers are pointless". They remove bulk enumeration, they limit blast radius, and they prevent the whole-table export that a sequential integer permits. They are a good mitigation misused as a boundary. Keep them and add the check.

### 3. Reduce identifier exposure

Use a separate, public-facing handle for public contexts — a slug or display name for author links — so the internal object identifier never appears in pages any visitor can read. This does not replace (1), but it removes the harvesting step from the attacker's path.

### 4. Authorise media and CDN paths too

Avatar and attachment URLs embedding user identifiers are commonly served outside the application's middleware. Use signed, expiring URLs or route them through an authorising handler.

### 5. Return `404` uniformly

For a harvested-identifier attack the distinction matters less, but keeping "not yours" and "does not exist" indistinguishable denies confirmation of which GUIDs are live.

### 6. Test with a harvested identifier, not a guessed one

A CI test that requests account A's GUID with account B's session asserts the check. Write it against a *real* identifier from the fixture set, since that is what the attacker will have.

---

## References

- [PortSwigger Web Security Academy — User ID controlled by request parameter, with unpredictable user IDs](https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-unpredictable-user-ids)
- [OWASP WSTG — 4.5.4 Testing for Insecure Direct Object References (WSTG-ATHZ-04)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References)
- [OWASP Cheat Sheet — Insecure Direct Object Reference Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
- [RFC 9562 — Universally Unique IDentifiers (UUIDs)](https://www.rfc-editor.org/rfc/rfc9562.html)
- [CWE-639 — Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [CWE-340 — Generation of Predictable Numbers or Identifiers](https://cwe.mitre.org/data/definitions/340.html)

---

## Related

- [[User-ID-controlled-by-request-parameter]] — the base flaw, with a guessable identifier.
- [[User-ID-controlled-by-request-parameter-with-password-disclosure]] — sibling variant leaking a password.
- [[User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect]] — sibling variant where the check runs too late.
- [[Insecure-Direct-Object-References(IDOR)]] — the class, and why identifier secrecy is not authorisation.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the parent model.
- [[Autorize-Burp-Suite-extension]] — replaying harvested-identifier requests as a second identity.

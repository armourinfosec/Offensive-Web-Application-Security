# Username Enumeration via Response Timing

The message is uniform, the status code is uniform, the byte length is uniform — and the application still answers, because verifying a password costs about 200 ms and rejecting an unknown user costs about 10 ms.

> [!warning] Authorised use only
> This technique needs volume: several samples per candidate to beat network jitter, multiplied across a wordlist. The rate-limit bypass that makes it practical works by forging client-IP headers, which is request forgery against a security control. Both belong in scope explicitly before you start.

---

## Overview

Two things have to be true for this attack, and the second is what makes it practical:

1. **A timing side channel** — the authentication path does measurably more work for a real account than for an unknown one.
2. **A defeatable rate limit** — because timing measurement needs many samples, and the naive defence against many samples is a per-IP limit that trusts a header the attacker sets.

The first alone is a finding with limited exploitability. The first plus the second is scalable enumeration, and the second is usually the more serious defect in its own right: a rate limiter keyed on `X-Forwarded-For` is not a rate limiter, it is a suggestion.

```text
IF username exists:
    bcrypt/argon2 verify        ← deliberately expensive, ~200 ms
    update counters
ELSE:
    return immediately          ← ~10 ms
```

The irony is exact: the hash is slow *on purpose*, as a defence against offline cracking, and its deliberate slowness is what creates the online oracle.

Classification: [CWE-208](https://cwe.mitre.org/data/definitions/208.html) *Observable Timing Discrepancy* for the leak, [CWE-807](https://cwe.mitre.org/data/definitions/807.html) *Reliance on Untrusted Inputs in a Security Decision* for the rate-limit bypass. `WSTG-IDNT-04` and `WSTG-ATHN-03`.

---

## How It Works

### The timing channel

A 30–100 ms difference is unusable on a single request and completely reliable across twenty. Network jitter is roughly zero-mean noise; the processing difference is a constant offset. Averaging separates them, which is why the attack is statistical rather than observational.

A second, larger channel exists in some applications: **response time varies with the length of the submitted password** for valid accounts, because the hash function processes more input. Where present, that lets an attacker confirm a username using a very long password string, widening the delta from tens of milliseconds to hundreds.

### Why the rate limit fails

The limiter counts requests per client, and asks the request who the client is:

```text
client_id = request.header['X-Forwarded-For'] ?? socket_ip
```

Behind a real reverse proxy that header is written by infrastructure and is trustworthy. Exposed to the internet, or trusted from any hop rather than an allow-list, it is attacker-controlled — so every request can claim a new client and the counter never accumulates.

The headers that carry this vary by stack. These are the ones worth trying first:

```text
X-Forwarded-For
X-Real-IP
X-Client-IP
X-Originating-IP
X-Remote-IP
X-Remote-Addr
True-Client-IP
CF-Connecting-IP
Fastly-Client-IP
X-Cluster-Client-IP
X-ProxyUser-Ip
Forwarded: for=...
```

Values worth testing alongside real-looking addresses: `127.0.0.1`, `::1`, `localhost`, and RFC1918 addresses — some limiters exempt "internal" traffic entirely, which turns the bypass from *rotate* into *exempt*. For exhaustive lists, use SecLists' `Miscellaneous/web/http-request-headers` rather than maintaining one by hand.

---

## Finding It

**1. Confirm the timing delta exists before building anything.** Twenty samples each for a known-valid and a known-invalid username, same wrong password, and compare medians.

```bash
for u in known_valid definitely_not_a_user_zzz; do
  printf '%-28s' "$u"
  for i in $(seq 20); do
    curl -sS -o /dev/null -w '%{time_total} ' \
      -d "username=$u&password=wrong-on-purpose" https://target.example.com/login
  done; echo
done
```

Compare distributions, not single values. Overlapping ranges with different medians still constitute a leak — that is what averaging exploits.

**2. Widen the delta with a long password.** A 1000-character password amplifies the difference where hashing cost scales with input.

**3. Find the rate limit's key.** Send requests until you are throttled, then add `X-Forwarded-For: 1.1.1.1` and retry. If the counter resets, the limiter trusts the header.

```bash
# Does the limiter trust a client-supplied address?
for i in $(seq 1 30); do
  curl -sS -o /dev/null -w "%{http_code} " \
    -H "X-Forwarded-For: 10.0.0.$i" \
    -d "username=carlos&password=wrong-$i" https://target.example.com/login
done; echo
```

A run of identical status codes with no throttling response means the bypass works.

**4. Sweep the header list** above — applications commonly honour one and ignore the rest.

**5. Then measure at scale**, rotating the header per request and taking multiple samples per candidate. Sort candidates by mean response time; valid accounts cluster distinctly.

**6. Report the two findings separately.** The timing leak and the header-trusting rate limiter have different fixes and different owners, and the second usually affects controls well beyond the login.

---

## Exploitation

### Lab walkthrough — PortSwigger `username-enumeration-via-response-timing`

**Goal:** enumerate the username by timing, then brute-force the password, both under a rate limit.

1. Log in with invalid credentials and observe that repeated attempts trigger an IP-based block.
2. Confirm the block is header-keyed by adding `X-Forwarded-For` with a changing value — the block does not trigger.
3. Note the timing channel: submitting a very long password with a valid username takes markedly longer than with an invalid one.
4. Configure a **Pitchfork** attack in Intruder with two payload positions — `X-Forwarded-For` and `username`:

   ```http
   POST /login HTTP/2
   Host: target-lab.web-security-academy.net
   X-Forwarded-For: §1.1.1.1§
   Content-Type: application/x-www-form-urlencoded

   username=§candidate§&password=<a very long string>
   ```

   Payload set 1 is a list of incrementing numbers, set 2 the candidate usernames, so every request appears to come from a new client.

5. Run the attack and add the **Response received** column. Sort by it — the valid username's response time stands well clear of the rest.
6. Run a second Pitchfork attack with the confirmed username fixed, the rotating header retained, and the password list as the payload. The success returns `302`.

Lab: <https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-response-timing>

> [!tip]
> Burp does not show response times by default. Add the **Response received** and **Response completed** columns to the Intruder results table — without them this lab is unsolvable, and the omission is the usual reason people get stuck.

---

## Impact

- **Enumeration that survives every response-normalisation fix**, so it persists in applications believed to be remediated.
- **Unlimited attempts against every rate-limited control**, which is the wider finding. A limiter trusting client-supplied addresses is equally void for password brute force, OTP guessing, reset-token guessing, coupon redemption and any other throttled endpoint. Its scope is the whole application.
- **Exemption rather than rotation**, where `127.0.0.1` or an RFC1918 value bypasses limiting entirely instead of merely resetting a counter.
- **Log poisoning.** With the source address attacker-controlled, authentication logs record forged addresses — undermining the detection described below and any incident response that relies on it.
- **Downstream trust.** The same header often feeds geolocation, fraud scoring and IP allow-listing, so the forgery reaches controls far outside authentication.

---

## Detection

> Be honest about this one: at the level of a single request the attack is invisible. Every request is a well-formed `POST /login` carrying a real username, a wrong password, an identical error body and an identical status code. Nothing in one log line separates it from a user who mistyped their password.

- Detection is therefore **statistical over a window of requests**, not a per-request rule

- The genuinely loud part is not the timing measurement — it is the **rate-limit bypass** that makes the measurement possible

### Header Abuse — the Loud Signal

- Log forwarding headers **as received**, alongside the real TCP socket IP:

```text
socket_ip=203.0.113.9  xff="1.1.1.4"  true_client_ip=-  path=/login  user=admin  status=200
```

- Alert when `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` or `Forwarded` arrives from a socket IP that is **not** a trusted proxy — behind a real proxy that header is written by you, so a client-supplied value on an untrusted hop is unambiguous

- **One socket, many claimed IPs**: group by socket IP and count distinct forwarded values. Hundreds of claimed clients from one socket in minutes is the rotation pattern — scope the rule to socket IPs outside the proxy allow-list, or your own CDN will trip it

- **Implausible forwarded values**: loopback and RFC1918 addresses (`127.0.0.1`, `::1`, `10.0.0.0/8`, `192.168.0.0/16`), the literal `localhost`, or sequential runs such as `1.1.1.1`, `1.1.1.2`, `1.1.1.3`. Real internet client IPs do not arrive in ascending order

### Enumeration Shape in the Auth Log

- **Fixed password, varying username** — compare submitted password values across requests (compare a salted hash of them, never the plaintext) and flag a window where one password value pairs with many distinct usernames

    - This is the inverse of credential stuffing (many passwords, one username) and of a forgetful user (one username, many passwords)

- **Repetition per candidate** — timing attacks need several samples per username to beat the noise, so each username is tried repeatedly with the same wrong password. There is no legitimate analogue for that pattern

- **Failure rate near 100%** on the endpoint for a given client, with zero successes — genuine users eventually get in

### Server-Side Timing Instrumentation

- Record the auth handler's own processing time, tagged `user_found` / `user_not_found`, and plot the two distributions

- If they do not overlap, the side channel is present — treat that as a **defect to fix**, not an alert to tune

- This is also the only reliable way to verify that a constant-time fix actually worked

### False-Positive Shape

- Users behind a CDN or reverse proxy **always** send forwarding headers, so their presence alone is not a signal — only their presence from an untrusted hop, or values that cannot be real

- Shared office egress produces many usernames from one address, but with varying passwords and eventual successes

- Per-request latency is genuinely noisy: GC pauses, connection-pool waits and cold caches routinely produce 100 ms outliers. Any alert keyed on a single slow response will page constantly and tell you nothing

---

## Remediation

### 1. Derive the client address from the socket, not the request

```text
client_ip = socket_ip
IF socket_ip IN trusted_proxy_allowlist:
    client_ip = rightmost untrusted value in X-Forwarded-For
```

Configure your framework's trusted-proxy setting explicitly. Take the *rightmost* untrusted entry, since an attacker can prepend arbitrary values to the left of the chain.

### 2. Strip forwarding headers at the perimeter

The outermost proxy discards any client-supplied `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP` and relatives, then sets its own. Anything arriving from the internet with those headers is discarded, not merged.

### 3. Make the work constant

Always perform a password verification, hashing the submitted value against a fixed dummy hash when the account does not exist. Cap the accepted password length — an unbounded input both amplifies the channel and invites denial of service through hashing cost.

### 4. Rate-limit on multiple keys

Per account and per real socket address, plus a global authentication-failure budget. An account-keyed limit alone permits unlimited breadth; a source-keyed limit alone permits unlimited depth against one account.

### 5. Instrument the two timing distributions

Tag authentication handler duration with whether the user resolved, and alert on divergence. This is both the detection above and the regression test that a constant-time fix still works.

### 6. Audit every other control that trusts the same header

Geolocation, fraud scoring, IP allow-listing, admin-surface restrictions. The bypass is rarely confined to the login — see [[URL-based-access-control-can-be-circumvented]] for the access-control instance of the same trust failure.

---

## References

- [PortSwigger Web Security Academy — Username enumeration via response timing](https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-response-timing)
- [OWASP WSTG — 4.4.3 Testing for Weak Lock Out Mechanism (WSTG-ATHN-03)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism)
- [OWASP Cheat Sheet — Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [RFC 7239 — Forwarded HTTP Extension](https://www.rfc-editor.org/rfc/rfc7239.html)
- [MDN — `X-Forwarded-For`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Forwarded-For)
- [SecLists — HTTP request headers](https://github.com/danielmiessler/SecLists/tree/master/Miscellaneous/web/http-request-headers)
- [CWE-208 — Observable Timing Discrepancy](https://cwe.mitre.org/data/definitions/208.html)
- [CWE-807 — Reliance on Untrusted Inputs in a Security Decision](https://cwe.mitre.org/data/definitions/807.html)

---

## Related

- [[Username-User-Email-Enumeration]] — the class and its five channels.
- [[Username-Enumeration-via-Subtly-Different-Responses]] — the byte-length channel, usually open alongside this one.
- [[Username-Enumeration-via-Different-Responses]] — the overt channel.
- [[Username-Enumeration-via-Account-Lock]] — the counter channel.
- [[Broken-Brute-Force-Protection-IP-Block]] — the sibling lab where the source-based block is defeated differently.
- [[Brute-Force-Protection-Rate-Limiting]] — how to key a limiter so it cannot be rotated away.
- [[URL-based-access-control-can-be-circumvented]] — the same forwarding-header trust failure, against access control.
- [[Intruder]] — Pitchfork mode and the response-time columns this lab needs.
- [[Authentication-Testing]] — the module model and the shared authentication log.

# Single-Packet Attack

The single-packet attack is a request-delivery technique that packs 20–30 complete HTTP/2 requests into one TCP packet so they arrive at the server with almost no measurable spread, removing network jitter as the factor that used to make sub-millisecond race windows unreachable.

> [!warning] Authorised use only
> A single-packet burst completes every request in it. Against a payment, provisioning or messaging endpoint that means twenty real orders, twenty real charges or twenty real emails — not twenty probes. Fire this only against systems you have written authorisation to test, prefer a staging environment, and agree a cleanup path for the state you create before you send the first group.

---

## Overview

Every race condition has a **window**: the gap between an application reading state and writing it back. To exploit one you need two or more requests to be inside that window at the same time. The obstacle was never the server — it was the client.

Sending requests "in parallel" from a normal HTTP client means opening several TCP connections and writing to each in turn. Each connection has its own TLS handshake, its own congestion window, its own scheduling in the kernel and its own path through the network. The resulting **jitter** spreads requests that were "sent together" across several milliseconds. Many web race windows are narrower than that, so a real vulnerability would fail to reproduce and get written off as a false positive.

The single-packet attack was published by **James Kettle**, Director of Research at PortSwigger, in the research paper **"Smashing the state machine: The true potential of web race conditions"** on **9 August 2023**, and presented at **Black Hat USA 2023**, **DEF CON 31** and **Nullcon Goa 2023**. The core insight is that HTTP/2 multiplexes many requests over one connection, so if you withhold the *final frame* of each request and then release them all at once, the operating system can put every one of those final frames into a **single TCP packet**. One packet arrives as one unit. There is no per-request jitter left to remove.

The measured result reported in that research: a **1 ms median spread with a 0.3 ms standard deviation** across a 17,000 km network path, compared with **4 ms median spread and 3 ms standard deviation** for the HTTP/1.1 last-byte-synchronisation fallback — described as **4 to 10 times more effective** at hitting narrow windows.

> [!note] This is delivery, not a vulnerability
> The single-packet attack does not create a bug. It is the transport that makes an existing [[Race-Conditions-and-TOCTOU|TOCTOU]] flaw reproducible. If an endpoint's check-and-use is genuinely atomic, no amount of packing will produce an anomaly. Treat this note as the "how to deliver" companion to [[Limit-Overrun-Races]], which covers "what to deliver it at".

---

## How It Works

### Why HTTP/1.1 cannot do it

HTTP/1.1 processes one request per connection at a time. Pipelining exists in [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112) but is unreliable in practice and is processed in order by the server, which defeats the purpose — ordered processing is exactly what a race needs to avoid. So HTTP/1.1 parallelism means **N connections**, and N connections means N independent sources of jitter.

The HTTP/1.1 workaround is **last-byte synchronisation**: send all but the final byte of each request down its own pre-opened connection, pause, then write the final bytes to every socket in quick succession. The connections are already warm, so only the last byte has to travel — but each byte still leaves in its own packet on its own connection, which is why the spread stays around 4 ms.

### What HTTP/2 changes

HTTP/2 carries every request as a stream of **frames** on one connection. A request is complete when a frame arrives carrying the `END_STREAM` flag. That gives an attacker a clean seam: send everything except the frame that ends the stream, and the server has a fully-parsed-but-incomplete request sitting in memory doing nothing.

```text
Connection setup (once)
  TLS handshake, ALPN negotiates "h2", SETTINGS exchange
       |
  Stream 1  HEADERS + DATA  ................  [END_STREAM withheld]
  Stream 3  HEADERS + DATA  ................  [END_STREAM withheld]
  Stream 5  HEADERS + DATA  ................  [END_STREAM withheld]
  ...  up to ~20-30 streams
       |
  wait ~100 ms   <- all the bulk data has definitely left the client
       |
  release every withheld frame at once
       |
  +--------------------------------------------------+
  |  ONE TCP PACKET                                   |
  |  [S1 END_STREAM][S3 END_STREAM][S5 END_STREAM]... |
  +--------------------------------------------------+
       |
  server completes 20-30 requests within ~1 ms of each other
```

The published sequence has five parts:

1. **Pre-send the bulk.** Transmit the `HEADERS` frame and any body data for every request, holding back the terminating frame. For a request with no body that is an empty `DATA` frame carrying `END_STREAM`; for one with a body it is the final byte of body data.
2. **Wait roughly 100 ms.** This guarantees the bulk frames have actually left the client and are not still buffered, so they cannot end up in the same packet as the synchronising frames and reintroduce ordering.
3. **Disable `TCP_NODELAY`.** With `TCP_NODELAY` set, the kernel sends every small write immediately, producing 20–30 tiny packets. Turning it off re-enables **Nagle's algorithm**, which coalesces small writes into one segment — which is precisely the behaviour the attack wants.
4. **Send a ping to warm the connection.** A round trip immediately before the release confirms the connection is live and the congestion window is open, so the final packet is not delayed by an idle-restart.
5. **Release all withheld frames.** Nagle batches them into one segment and the whole group lands together.

### The size ceiling

The reason the figure is "20–30 requests" and not "300" is the **path MTU** — typically around 1500 bytes on the public internet. Every withheld frame has to fit in that one packet. An empty `DATA` frame with `END_STREAM` is 9 bytes of frame header, so a few dozen fit comfortably; requests whose withheld portion is larger fit fewer. If the group exceeds the MTU the kernel splits it into two packets and you are back to a two-way race between packet boundaries — still tight, but no longer a single packet.

### What the server sees

The server's TCP stack hands the whole packet to the HTTP/2 implementation in one read. The implementation then completes every stream in that buffer back-to-back and dispatches each to a worker. The spread the application experiences is no longer network latency — it is only the server's own dispatch overhead, which is exactly the regime where a read-then-write gap becomes exploitable.

---

## Finding It

You are not looking for a vulnerability here; you are checking whether the *technique* is available against this target and worth using.

### Does the target speak HTTP/2?

```bash
# Negotiate h2 via ALPN and report the protocol actually used.
curl -sS -o /dev/null --http2 -w 'negotiated: %{http_version}\n' https://target.example.com/

# Force h2 with no HTTP/1.1 Upgrade dance (cleartext or known-h2 endpoints).
curl -sS -o /dev/null --http2-prior-knowledge -w '%{http_version}\n' http://target.example.com/
```

`curl` 8.20.0 on this machine is built against `nghttp2/1.69.0`, so `--http2` is available. A `%{http_version}` of `2` means the single-packet attack is on the table. A `1.1` means you are limited to last-byte synchronisation.

### Watch for a downgrading front end

A CDN or load balancer very often terminates HTTP/2 at the edge and speaks HTTP/1.1 to the origin. That is **not** a blocker — the synchronisation you care about happens between you and the edge, and the edge forwards requests to the origin in the order it completed them, which is still far tighter than you could achieve yourself. It does mean the origin's own connection handling adds spread, so expect a wider effective window than the raw 1 ms figure. Check for an intermediary before interpreting results:

```bash
curl -sSI --http2 https://target.example.com/ | grep -iE '^(server|via|x-cache|cf-ray|x-amz-cf-id|age):'
```

### Is there anything worth racing?

Do this before spending effort on delivery. The endpoint inventory and the probing method live in [[Limit-Overrun-Races]] — single-use actions such as redeem, claim, withdraw, confirm, verify and vote. If no endpoint enforces a limit through a read-then-write, there is nothing for a packed group to win.

### Baseline first

Record one request's status code, response length and latency. Every judgement afterwards is a comparison against that baseline, and a group of thirty responses is impossible to read without one.

```bash
curl -sS --http2 -o /dev/null \
  -w 'status=%{http_code} bytes=%{size_download} total=%{time_total}s\n' \
  -H 'Cookie: session=REDACTED' \
  -X POST -d 'coupon=PROMO10' \
  https://target.example.com/cart/coupon
```

---

## Exploitation

### Burp Repeater tab groups

> [!important] Burp Suite is not installed on this machine
> The interface details below are quoted from PortSwigger's published Burp Suite documentation, not from local tool output. Verify them against your own installation before relying on an exact label.

The documented workflow is to send the target request to Repeater, duplicate the tab into a group of the size you want, then pick a send mode from the group's dropdown. The three documented modes are:

- **Send group in sequence (single connection)**
- **Send group in sequence (separate connections)**
- **Send group in parallel**

**Send group in parallel** is the one that matters. Per the documentation it "automatically adjusts the technique it uses to suit the HTTP version supported by the server": for HTTP/2 it "sends the group using a single packet attack. This is where multiple requests are sent via a single TCP packet", and for HTTP/1 it uses last-byte synchronisation, where "multiple requests are sent over concurrent connections, but the last byte of each request in the group is withheld. After a short delay, these last bytes are sent down each connection simultaneously."

The documented preconditions for parallel sending are worth memorising, because each one silently breaks synchronisation if violated:

| Requirement | Why it matters |
| --- | --- |
| All requests share the same host, port and transport-layer protocol | They have to travel on one connection (h2) or one synchronised set (h1) |
| HTTP/1 keep-alive is disabled for the project | Reused h1 connections desynchronise the last-byte release |
| No macro requests in the group | A macro fires mid-group and destroys the timing |

### Turbo Intruder

For volume beyond a Repeater group, for varying values across the group, or for scripted repetition, use the Turbo Intruder extension. Its shipped template is `resources/examples/race-single-packet-attack.py`:

```python
def queueRequests(target, wordlists):

    # if the target supports HTTP/2, use engine=Engine.BURP2 to trigger the single-packet attack
    # if they only support HTTP/1, use Engine.THREADED or Engine.BURP instead
    # for more information, check out https://portswigger.net/research/smashing-the-state-machine
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1,
                           engine=Engine.BURP2
                           )

    # the 'gate' argument withholds part of each request until openGate is invoked
    # if you see a negative timestamp, the server responded before the request was complete
    for i in xrange(20):
        engine.queue(target.req, gate='race1')

    # once every 'race1' tagged request has been queued
    # invoke engine.openGate() to send them in sync
    engine.openGate('race1')


def handleResponse(req, interesting):
    table.add(req)
```

Three details in that template carry the whole technique:

- **`concurrentConnections=1`** — the single-packet attack is a *one connection* technique. Raising this turns it back into ordinary parallelism.
- **`engine=Engine.BURP2`** — selects Burp's HTTP/2 stack, which is what implements the withheld-frame release. `Engine.THREADED` and `Engine.BURP` are the HTTP/1 engines and give you last-byte sync instead.
- **`gate='race1'` / `openGate('race1')`** — queueing does the pre-send; opening the gate does the release. Without a gate the requests go out as they are queued and nothing is synchronised.

The script is Jython 2.7, which is why it is `xrange` and not `range`.

For an HTTP/1.1-only target, the equivalent is one request per connection with the same gate:

```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=30,
                           requestsPerConnection=1,
                           engine=Engine.THREADED
                           )
    for i in xrange(30):
        engine.queue(target.req, gate='race1')
    engine.openGate('race1')


def handleResponse(req, interesting):
    table.add(req)
```

### Connection warming

The research names **connection warming** as a prerequisite: send a few inconsequential requests on the connection before the real group. This gets the TLS handshake, the HTTP/2 `SETTINGS` exchange and any lazy server-side initialisation out of the way, and opens the congestion window, so none of that cost lands inside your measurement. Burp's parallel send and the Turbo Intruder engines handle this internally; if you write your own client, do it explicitly.

### Reading the result

The signal is a **deviation from the single-request baseline**, and it is often quiet rather than loud:

- More `200 OK` responses than the limit permits.
- A balance, discount or counter that ends up outside its legal range.
- Two different responses to identical requests — a classic sign that some requests won the check and others lost it.
- A **negative timestamp** in Turbo Intruder's output, which means the server responded before the client had finished sending the request. That is diagnostic of the gate mechanism working, not of a vulnerability.

Repeat the group several times. Races are probabilistic; a single failed burst proves nothing, and the honest way to report one is with an observed success rate ("nine of twenty attempts produced a duplicate redemption").

### What `curl` can and cannot do here

`curl -Z --parallel` multiplexes several transfers, and over HTTP/2 they share one connection — see the ready-made config recipe in [[Limit-Overrun-Races]]. Be clear about what that is, though: `--parallel-immediate` tells curl not to wait for multiplexing before starting transfers, but **curl does not withhold and batch the terminating frames**. There is no gate. The spread is tens of microseconds to a few milliseconds depending on how fast the loop writes — fine for a wide window, unreliable for a narrow one. Use it as a cheap first probe from a shell, and escalate to a real single-packet implementation before concluding an endpoint is safe.

---

## Impact

| Aspect | Detail |
| --- | --- |
| Direct impact | None on its own — the technique is a delivery mechanism, not a vulnerability |
| Enabling impact | Converts theoretical sub-millisecond race conditions into reliably reproducible findings |
| Typical downstream outcomes | Limit overrun (multiple redemptions of a single-use coupon, withdrawal past balance), attempt-counter and rate-limit bypass, multi-use of one-time tokens, quota and invite overrun |
| Reliability change | ~1 ms median spread (0.3 ms std dev) versus ~4 ms (3 ms std dev) for HTTP/1.1 last-byte sync, per the published measurements |
| Scale | 20–30 requests per packet, bounded by path MTU |
| Detectability by the target | High at the network layer, low at the application layer — the requests are individually well-formed and legal |
| Prerequisites | Target negotiates HTTP/2 (or a front end does); an existing non-atomic check-and-use behind it |
| CWE association | The technique enables [CWE-367](https://cwe.mitre.org/data/definitions/367.html) and [CWE-362](https://cwe.mitre.org/data/definitions/362.html) findings; it has no CWE of its own |

---

## Detection

### Detecting that your attack landed (offensive side)

- **Compare against the single-request baseline.** Status code, response length and latency. Anything that differs across a group of identical requests is a lead.
- **Look for negative timestamps** in Turbo Intruder — the server answered before the request finished, confirming the gate synchronised the release.
- **Count successes against the enforced limit.** A "one per customer" coupon that returns three successes has been overrun regardless of what the UI says afterwards.
- **Check the resulting state, not just the responses.** Reload the cart, the balance, the quota page. Some applications return an error to every request and still commit the side effect.
- **Re-run the group 5–10 times.** Record the success rate. Consistency is what separates a finding from noise.

### Detecting the attack against you (defensive side)

The requests are individually legal, so application-layer signatures are useless. The signal is timing and shape:

- **Many requests with identical or near-identical arrival timestamps on one connection.** Log the connection identifier and a high-resolution receive timestamp per request. Twenty requests within a millisecond on one h2 connection is not human traffic.
- **A burst of HTTP/2 stream IDs opened and completed together.** Most h2 servers can log `stream_id`; a run of consecutive odd stream IDs completing in the same millisecond is characteristic.
- **`END_STREAM` frames arriving long after their `HEADERS` frames.** A request whose headers arrived 100 ms before its terminating frame is either a very slow client or a gated one. Alone this is weak; combined with a burst it is strong.
- **Application-level invariant alarms.** Affected-row counts that are unexpectedly zero on an update, duplicate rows rejected by a unique constraint, balances going negative, counters exceeding their configured limit. These fire whether or not you ever identify the transport.

```text
Example correlation rule (pseudocode for a SIEM):
  WHERE http_version = 2
    AND count(requests) >= 10
    GROUP BY connection_id, floor(receive_time_ms)
    HAVING distinct_paths <= 2
  -> flag as synchronised burst
```

A **web application firewall does not stop this**. The packet contains twenty valid requests; each passes inspection on its own merits. Rate limiting evaluated per-request after dispatch is likewise too late, and in many applications the rate limiter itself is the racy component — see [[Limit-Overrun-Races]].

---

## Remediation

You cannot remediate a delivery technique. What you remediate is the race it exposes, and the fix belongs in the data layer, not the network layer.

**Primary fixes, in order of preference:**

1. **Make the check and the use one atomic statement.** Replace read-then-write with a single conditional update and verify the affected-row count.

   ```sql
   -- Safe: the WHERE clause is re-evaluated under the row lock.
   UPDATE wallet
      SET balance = balance - :amount
    WHERE user_id = :uid
      AND balance >= :amount;
   -- Then require affected rows = 1; anything else is a rejected request.
   ```

2. **Let the database enforce uniqueness.** A `UNIQUE` constraint on `(coupon_id, user_id)` turns a won race into a constraint violation the application must handle, rather than a silent duplicate.

   ```sql
   ALTER TABLE coupon_redemption
     ADD CONSTRAINT uq_coupon_per_user UNIQUE (coupon_id, user_id);
   ```

3. **Lock the row for the transaction** where the logic genuinely cannot collapse into one statement: `SELECT ... FOR UPDATE` in PostgreSQL and MySQL/InnoDB, so concurrent transactions serialise on that row.

4. **Use idempotency keys** for anything that moves money or provisions a resource. The client supplies a unique key per logical action; the server stores it and returns the *same* result for a replay instead of executing again. This is the standard pattern in payment APIs and it neutralises the entire class.

5. **Serialise per resource.** A queue or distributed mutex keyed on the resource identifier guarantees operations on one coupon, card or account never overlap. More operationally expensive than options 1–3; reach for it when the operation spans multiple systems.

**Mitigations that narrow the window without closing it** — deploy them, but never report them as the fix: capping `SETTINGS_MAX_CONCURRENT_STREAMS` (limits requests per packet; the attacker opens more connections), rate limiting (reduces attempts, not window width, and is frequently racy itself), and CAPTCHA or proof-of-work (raises the cost per burst; the first burst still succeeds).

> [!tip] The review question
> When reviewing code, the question is not "is this endpoint rate limited?" It is: **between the moment this code reads the value it decides on and the moment it writes the result, could another request read the same value?** If the answer is yes, the endpoint is racy no matter what sits in front of it. See [[Source-Code-Review-Methodology]] for how to make that a repeatable pass.

---

## References

- [PortSwigger Research — Smashing the state machine: The true potential of web race conditions (James Kettle, 9 August 2023)](https://portswigger.net/research/smashing-the-state-machine)
- [PortSwigger Web Security Academy — Race conditions](https://portswigger.net/web-security/race-conditions)
- [Burp Suite documentation — Sending requests in a group (Repeater)](https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group)
- [PortSwigger — Turbo Intruder extension](https://github.com/PortSwigger/turbo-intruder)
- [Turbo Intruder — `race-single-packet-attack.py` template](https://github.com/PortSwigger/turbo-intruder/blob/master/resources/examples/race-single-packet-attack.py)
- [RFC 9113 — HTTP/2 (IETF), §6 frame definitions and the END_STREAM flag](https://www.rfc-editor.org/rfc/rfc9113#section-6)
- [RFC 9112 — HTTP/1.1 message syntax and framing (IETF)](https://www.rfc-editor.org/rfc/rfc9112)
- [RFC 896 — Congestion control in IP/TCP internetworks, Nagle's algorithm (IETF)](https://www.rfc-editor.org/rfc/rfc896)
- [CWE-367 — Time-of-check Time-of-use (TOCTOU) Race Condition](https://cwe.mitre.org/data/definitions/367.html)
- [CWE-362 — Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')](https://cwe.mitre.org/data/definitions/362.html)

---

## Related

- [[Race-Conditions-and-TOCTOU]] — the check-versus-use model and the classic target inventory this technique is delivered against.
- [[Limit-Overrun-Races]] — the exploitable shapes worth packing a group at, and how to prove a window exists first.
- [[Business-Logic-Flaw-Taxonomy]] — where timing flaws sit among the other families of logic error.
- [[Burp-Repeater]] — tab groups and the three documented group send modes.
- [[Burp-Turbo-Intruder]] — engines, gates and scripted high-volume delivery.
- [[HTTP-2-Desync-Attacks]] — the other offensive use of HTTP/2 framing, where the seam is downgrade rather than synchronisation.
- [[HTTP-Request-Smuggling]] — shares the connection-level and framing tradecraft.
- [[Rate-limiting]] — the control this technique most often defeats, and why it is a mitigation rather than a fix.
- [[Brute-Force-Protection-Rate-Limiting]] — attempt counters, the racy control that a synchronised burst walks straight through.
- [[Source-Code-Review-Methodology]] — how to find non-atomic check-and-use patterns without touching the network.

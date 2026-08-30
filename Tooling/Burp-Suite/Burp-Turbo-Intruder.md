# Burp-Turbo-Intruder

Turbo Intruder is a Burp Suite extension that replaces Intruder's point-and-click attack model with a Python script and a hand-written HTTP stack, trading convenience for speed, scale, and the request-release control that makes race-condition testing possible.

> [!warning] Authorised use only
> Turbo Intruder is built to send very large numbers of requests very quickly. Its own documentation describes multi-day runs and "the billion request attack". Pointed at a target you are not authorised to test, this is indistinguishable from a denial-of-service attack, and pointed carelessly at a target you *are* authorised to test it can still take the application down. Get written authorisation, agree a request-rate ceiling and a testing window, and have a contact who can stop you.

> [!important] Burp Suite is not installed on this machine
> `command -v burpsuite` returns nothing here, so Turbo Intruder could not be loaded or exercised. The scripts quoted below are taken verbatim from the Turbo Intruder repository's own `resources/examples/` directory and its `docs/` folder, and the Burp behaviour described is from PortSwigger's published documentation. Both are cited under [References](#references). No UI label, menu path, or hotkey is asserted beyond what those sources state.

---

## Overview

Burp's built-in [[Intruder]] is a good tool with three hard limits:

1. **Speed.** Community Edition throttles it heavily; even Professional is not built for hundreds of thousands of requests.
2. **Memory.** Intruder retains full results, so very long runs grow without bound.
3. **Expressiveness.** Payload positions and payload sets cannot express "sign each request", "extract a token from response *n* and use it in request *n+1*", or "hold all twenty requests and release them at the same instant".

Turbo Intruder — written by James Kettle and published by PortSwigger as an open-source Burp extension — addresses all three. Its own README states the design goals:

> **Fast** — "Turbo Intruder uses a HTTP stack hand-coded from scratch with speed in mind."
> **Scalable** — "Turbo Intruder can achieve flat memory usage, enabling reliable multi-day runs. It can also be run in headless environments via the command line."
> **Flexible** — "Runs are configured using Python. This enables handling of complex requirements such as signed requests and multi-step sequences. Also, the custom HTTP stack means it can handle malformed requests that break other libraries."
> **Convenient** — "Boring results can be automatically filtered out by an advanced diffing algorithm adapted from Backslash Powered Scanner."

The README is equally candid about the cost:

> "On the other hand it's undeniably harder to use, and the network stack isn't as reliable and battle-tested as core Burp's. As this is a tool for advanced users only I am not going to provide personal support to anyone having trouble using it. Also I should mention it's designed for sending lots of requests to a single host. If you want to send a single request to many hosts, I recommend ZGrab."

Take that seriously. Turbo Intruder is not a general replacement for Intruder — it is the tool you reach for when Intruder's model has actually failed you.

### When Turbo Intruder beats Intruder

| Situation | Use |
| --- | --- |
| A few hundred payloads, one position, no special logic | [[Intruder]] — simpler, and the results table is better integrated |
| Tens of thousands to millions of requests | Turbo Intruder |
| Requests that must be signed, HMAC'd, or timestamped | Turbo Intruder |
| Multi-step sequences where request *n+1* depends on response *n* | Turbo Intruder |
| Requests deliberately malformed in ways a standard HTTP library rejects | Turbo Intruder |
| Race conditions requiring simultaneous arrival | Turbo Intruder (or Repeater's parallel group send — see [[Burp-Repeater]]) |
| Long, unattended runs measured in hours or days | Turbo Intruder |
| Headless / CI execution | Turbo Intruder |

---

## Installation

Turbo Intruder is distributed through the BApp Store inside Burp Suite, and its source is published at `github.com/PortSwigger/turbo-intruder`. Loading BApp Store extensions is covered in [[Burp-Suite-Extensions]] and [[Burp-Extension-Development]].

It cannot be installed on this machine, because Burp Suite is not installed:

```bash
command -v burpsuite burp
# (no output)
```

Building from source is documented in the project README:

```bash
# Linux
./gradlew build fatjar

# Windows
gradlew.bat build fatjar

# Output: build/libs/turbo-intruder-all.jar
```

### Licensing

The README states that Turbo Intruder is licensed under the **GNU Affero General Public License v3.0**, and that "Releases up to and including 1.62 were published under the Apache License 2.0, and remain available under those terms. The change to AGPLv3 applies to later versions only." Some contributed parts remain Apache-2.0 licensed; the repository's `NOTICE` file carries the attribution. If you are embedding Turbo Intruder's code in a product or a client deliverable, read those terms before you do.

### What is available on this machine instead

For high-volume request work without Burp, `ffuf` is installed and is a reasonable substitute for the *fuzzing* half of Turbo Intruder's job:

```bash
command -v ffuf
# /usr/local/bin/ffuf

ffuf -u 'https://target.example/api/v1/invoices/FUZZ' \
     -w ids.txt \
     -H 'Cookie: session=REDACTED' \
     -mc all -fc 404 -t 40 -rate 100
```

What `ffuf` cannot do is hold a set of requests and release their final bytes simultaneously. For race conditions there is no installed substitute; see [[Single-Packet-Attack]] for the underlying mechanism and what it requires.

---

## Usage

### Script structure

A Turbo Intruder run is a Python script with two functions. The extension's own default template is:

```python
# Find more example scripts at https://github.com/PortSwigger/turbo-intruder/blob/master/resources/examples/default.py
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=5,
                           requestsPerConnection=100,
                           pipeline=False,
                           engine=Engine.THREADED
                           )

    for x in xrange(10, 20):
        engine.queue(target.req, x)

    for word in open('/usr/share/dict/words'):
        engine.queue(target.req, word.rstrip())


def handleResponse(req, interesting):
    table.add(req)
```

- `queueRequests(target, wordlists)` runs once. It constructs a `RequestEngine` and queues every request the run will send.
- `handleResponse(req, interesting)` runs once per response. `interesting` is the verdict of the built-in diffing algorithm; `table.add(req)` places the response in the results table.

The scripting language is Jython (Python 2 syntax running on the JVM), which is why the examples use `xrange` rather than `range`.

`%s` in the request template is the injection point; `engine.queue(target.req, payload)` substitutes the payload into it.

### The RequestEngine

The project's API quickstart documents the constructor:

```python
engine = RequestEngine(
    endpoint=target.endpoint,     # Required: "protocol://host:port"
    concurrentConnections=5,      # Parallel connections
    requestsPerConnection=100,    # Requests per connection
    engine=Engine.THREADED        # Engine type (see engines.md)
)
```

Three parameters carry almost all of the behaviour:

**`concurrentConnections`** — how many TCP connections are open at once. Higher means faster and louder. For race conditions it is set to `1`, which is counter-intuitive until you understand the single-packet attack: everything must go out on *one* connection to arrive in one packet.

**`requestsPerConnection`** — how many requests are sent down each connection before it is torn down and replaced. This is the *connection-reuse* control, and it matters far more than it looks:

- High values amortise the TCP and TLS handshake across many requests. Handshakes dominate the cost of short requests, so raising this is usually the single biggest throughput win.
- High values also mean your traffic looks like one long-lived client rather than thousands of new ones, which changes how rate limiters and connection-count-based WAF rules see you.
- Some server-side state is per connection. First-request validation, connection-scoped authentication, and connection-state desync all depend on requests sharing a connection. Setting `requestsPerConnection=1` makes every request look fresh; setting it high lets connection-scoped state accumulate. Getting this wrong silently changes what you are testing.
- Where the target or an intermediary applies per-connection request limits, exceeding them causes resets that look like application errors.

**`pipeline`** — whether to send the next request before the previous response is read. Fast, but it makes response-to-request attribution dependent on ordering and interacts badly with any intermediary that mishandles pipelining.

### Engine types

The project documents three:

| Engine | Protocol | Use case |
| --- | --- | --- |
| `Engine.THREADED` | HTTP/1.1 | "Fast custom stack, most use cases" |
| `Engine.BURP` | HTTP/1.1 | "Needs Burp's proxy/auth" |
| `Engine.BURP2` | HTTP/2 | "HTTP/2, single-packet attacks" |

`Engine.THREADED` uses Turbo Intruder's own hand-written stack and is the fastest. `Engine.BURP` routes through Burp's stack, so Burp's upstream proxy settings, client TLS certificates, and session-handling rules apply — slower, but sometimes the only way to reach the target. `Engine.BURP2` is required for the single-packet attack.

### Reading responses

`handleResponse` receives a request object. The documented properties:

| Property | Type | Description |
| --- | --- | --- |
| `req.response` | str | Full HTTP response |
| `req.request` | str | Full HTTP request (with payloads injected) |
| `req.status` | int | HTTP status code |
| `req.code` | int | HTTP status code (alias for `status`) |
| `req.length` | int | Response body length |
| `req.wordcount` | int | Word count in response |
| `req.time` | long | Response time (μs) |
| `req.words` | list | Injected payloads |
| `req.label` | str | Custom label (writable) |
| `req.template` | str | Original request template |
| `req.engine` | obj | Engine instance (for recursive queueing) |
| `req.order` | int | Response order within gate (0 = first) |
| `req.id` | int | Unique request ID |
| `req.connectionId` | str | Connection identifier (user-specified or auto-assigned) |

`req.order` is the property that makes race results readable: it tells you which response came back first within a gate, which is how you distinguish "the race was won" from "the requests were serialised".

Filtering in `handleResponse` is what keeps long runs usable:

```python
def handleResponse(req, interesting):
    # Only surface responses that are not the boring baseline
    if req.status != 404 and req.length != 1523:
        table.add(req)
```

Global objects available to the script are documented as `target` (with `.endpoint` and `.req`), `table`, `wordlists` (with `.clipboard`, `.observedWords`, `.bruteforce`), `handler` (with `.setMessage()` and `.abort()`), `api` (the Montoya API — see [[Burp-Extension-Development]]), and `callbacks` (the legacy Burp extender callbacks).

### Gates: the request-per-connection control that enables race testing

This is the feature that no other request tool in the standard kit provides.

`engine.queue(..., gate='name')` withholds part of each request. The requests are established, headers are sent, and then the engine *stops* — holding back the final bytes. `engine.openGate('name')` releases those final bytes for every request in that gate at once.

The project's `race-single-packet-attack.py` example, verbatim:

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

Note the two settings that must go together for the single-packet attack: `concurrentConnections=1` and `engine=Engine.BURP2`. The project documentation states that with these, "all gated requests are sent in a single TCP packet, arriving at the server simultaneously." That eliminates network jitter as a variable entirely — which is the whole point, and the reason the technique works where older multi-connection race attacks did not. See [[Single-Packet-Attack]] for the mechanism.

For HTTP/1-only targets the same gate mechanism falls back to last-byte synchronisation across many connections:

```python
engine = RequestEngine(endpoint=target.endpoint,
                       concurrentConnections=20,
                       engine=Engine.THREADED)

for i in range(20):
    engine.queue(target.req, gate='race1')

engine.openGate('race1')
```

The documentation notes this "uses multiple connections to send requests as simultaneously as possible" — best-effort, and materially less reliable than the HTTP/2 path.

### Multi-endpoint races

Some race conditions require two *different* requests to collide, not twenty copies of one. The project's `race-multi-endpoint.py` example shows the pattern:

```python
def queueRequests(target, wordlists):

    # if the target supports HTTP/2, specify engine=Engine.BURP2 to trigger the single-packet attack
    # if they only support HTTP/1, use Engine.THREADED or Engine.BURP instead
    # for more information, check out https://portswigger.net/research/smashing-the-state-machine
    engine = RequestEngine(endpoint='https://hackxor.net:443',
                           concurrentConnections=1,
                           engine=Engine.BURP2
                           )

    req1 = r'''GET /static/robots.txt?%s=test HTTP/1.1
Host: hackxor.net

'''

    req2 = r'''POST /static/robots.txt?%s=test HTTP/1.1
Host: hackxor.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 0

'''

    for i in xrange(5):
        engine.queue(req1, 'search', gate='race1')
        engine.queue(req2, 'hidden', gate='race1')

    engine.openGate('race1')


def handleResponse(req, interesting):
    table.add(req)
```

Requests are supplied inline as raw strings rather than taken from `target.req`, so a single gate can hold a mixture of methods, paths and bodies. This is the shape of a real check-then-act race: one request reads state, the other mutates it, and they are released together.

### Multiple gates and sequencing

Gates can be opened independently, which lets you choreograph a sequence with a controlled delay between phases:

```python
# First race
for i in range(10):
    engine.queue(req1, gate='gate1')

# Second race
for i in range(10):
    engine.queue(req2, gate='gate2')

engine.openGate('gate1')
time.sleep(0.1)
engine.openGate('gate2')
```

---

## Key features

| Feature | Practical significance |
| --- | --- |
| Hand-written HTTP stack | Sends malformed requests that standard libraries normalise or reject — essential for [[HTTP-Request-Smuggling]] research. |
| `concurrentConnections` | Throughput dial; set to `1` for the single-packet attack. |
| `requestsPerConnection` | Connection-reuse control. Governs throughput, how the traffic looks to rate limiters, and whether connection-scoped server state accumulates. |
| `Engine.THREADED` / `BURP` / `BURP2` | Speed vs. Burp integration vs. HTTP/2 and single-packet capability. |
| `gate=` / `openGate()` | Withholds the tail of each request and releases them together — the core race-condition primitive. |
| `req.order` | Reveals the actual arrival ordering within a gate. |
| Built-in diffing (`interesting`) | Suppresses baseline-identical responses automatically, "adapted from Backslash Powered Scanner". |
| Flat memory usage | Multi-day runs without exhausting the heap. |
| Headless execution | The README states runs can be executed "in headless environments via the command line", which makes scripted regression checks possible. |
| Full Python | Signed requests, HMACs, token chaining, recursive queueing via `req.engine`. |

---

## Where it fits

Turbo Intruder is the *third* tool you reach for, never the first.

1. **[[Burp-Repeater]]** confirms the behaviour by hand. If a race or an injection cannot be demonstrated once manually, scripting twenty thousand attempts will not help.
2. **[[Intruder]]** covers straightforward payload iteration. Most brute-force and enumeration work stops here.
3. **Turbo Intruder** takes over when volume, custom logic, or gated release is genuinely required.

For race conditions specifically, Repeater's "Send group in parallel" is the lowest-effort reproduction path and should be tried first; Turbo Intruder is where you go for multi-endpoint choreography, high repeat counts, or payload variation across the racing requests.

Related techniques in this course that lean on it:

- [[Single-Packet-Attack]] and [[Limit-Overrun-Races]] — the primary use case.
- [[Race-Conditions-and-TOCTOU]] — the underlying class of bug.
- [[Business-Logic-Flaw-Taxonomy]] — many logic flaws only manifest under concurrency.
- [[Brute-Force-Protection-Rate-Limiting]] and [[Rate-limiting]] — Turbo Intruder is how you establish where the real limit is, and whether it is enforced per connection, per IP, or per account.
- [[Weak-Randomness-and-Token-Prediction]] — collecting a large token sample quickly.
- [[Detecting-Request-Smuggling]] — malformed request generation at volume.

---

## Security considerations

> [!caution] This tool can take the target down
> Turbo Intruder's whole purpose is to defeat the throughput limits that normally protect you from yourself. Its documentation describes "the billion request attack" without irony. There is no rate limit unless you write one.

- **Agree a ceiling in writing.** Requests per second, total request budget, and testing window. Put them in the rules of engagement, not in your head.
- **Start small and ramp.** Run 100 requests at low concurrency, confirm the target's error rate is unchanged, then increase. `concurrentConnections` and `requestsPerConnection` both multiply load.
- **Race testing creates real records.** Twenty parallel "redeem coupon" requests can create twenty redemptions on a production system. Prefer a target you can reset, and record what you created so it can be cleaned up.
- **Brute-force runs trip lockouts and alerting.** Confirm the test accounts and the lockout policy before you start; locking out real users is an incident.
- **Scripts run arbitrary code inside Burp.** A Turbo Intruder script copied from an untrusted source runs with Burp's privileges and sees your traffic. Read it before you run it.
- **The stack is less battle-tested than Burp's.** The README says so explicitly. A strange response may be Turbo Intruder's HTTP stack, not the application. Reproduce anything interesting in [[Burp-Repeater]] before writing it up.
- **Results are evidence.** Response bodies captured at volume may contain other users' data. Handle and destroy them per the engagement's data-handling agreement.

---

## Troubleshooting

**The run is far slower than expected.**
Raise `requestsPerConnection` first — handshake cost usually dominates for short requests. Then raise `concurrentConnections`. If you are on `Engine.BURP`, switch to `Engine.THREADED`; routing through Burp's stack is inherently slower.

**Every response is identical and uninteresting.**
Check that `%s` actually appears in the request template. Without an injection point, every queued request is the baseline.

**Race requests are not colliding — responses come back serialised.**
Confirm both single-packet prerequisites: `concurrentConnections=1` *and* `engine=Engine.BURP2`, with a target that genuinely speaks HTTP/2. If the target is HTTP/1 only, switch to `Engine.THREADED` with a higher connection count and accept a lower hit rate.

**A negative timestamp appears in the results.**
This is documented behaviour, not a bug: "if you see a negative timestamp, the server responded before the request was complete." The project describes it as "a sign of server-side processing overlap" — the server started answering before you finished sending. For gated race work that is a good sign.

**Results stop appearing partway through a long run.**
Check `handleResponse` for a filter that is excluding everything, and check the run handler for an `abort()`. Also check Burp's event log ([[Burp-Suite-Dashboard]]), where extension exceptions surface and nowhere else.

**Connections are being reset after a fixed number of requests.**
An intermediary is enforcing a per-connection request cap. Lower `requestsPerConnection` below that cap.

**Burp becomes unresponsive during the run.**
The results table is retaining too much. Filter aggressively in `handleResponse`, and raise the JVM heap through `.vmoptions` as described in [[Burp-Suite]].

**A `SyntaxError` on `print(...)` or `range` behaves oddly.**
The scripting environment is Jython with Python 2 syntax. Use `xrange` in the examples' style and Python 2 `print` semantics.

**The target needs a client certificate or an upstream proxy and connections fail.**
`Engine.THREADED` uses its own stack and does not inherit Burp's connection configuration. Switch to `Engine.BURP` so Burp's proxy and authentication settings apply.

---

## References

- PortSwigger / James Kettle — *Turbo Intruder* source repository, README and `docs/`: <https://github.com/PortSwigger/turbo-intruder>
- Turbo Intruder — *API quickstart*: <https://github.com/PortSwigger/turbo-intruder/blob/master/docs/api-quickstart.md>
- Turbo Intruder — *Race conditions* documentation: <https://github.com/PortSwigger/turbo-intruder/blob/master/docs/race-conditions.md>
- Turbo Intruder — example scripts `default.py`, `race-single-packet-attack.py`, `race-multi-endpoint.py`: <https://github.com/PortSwigger/turbo-intruder/tree/master/resources/examples>
- PortSwigger Research — James Kettle, *Turbo Intruder: Embracing the billion-request attack*: <https://portswigger.net/blog/turbo-intruder-embracing-the-billion-request-attack>
- PortSwigger Research — James Kettle, *Smashing the state machine: the true potential of web race conditions*: <https://portswigger.net/research/smashing-the-state-machine>
- PortSwigger Web Security Academy — *Race conditions*: <https://portswigger.net/web-security/race-conditions>
- PortSwigger — *Sending HTTP requests in a group* (Repeater's parallel send, the no-code alternative): <https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group>
- ffuf — project documentation: <https://github.com/ffuf/ffuf>

---

## Related

- [[Single-Packet-Attack]] — the HTTP/2 technique that `Engine.BURP2` with `concurrentConnections=1` implements.
- [[Limit-Overrun-Races]] — the commonest race-condition class this tool is used to prove.
- [[Race-Conditions-and-TOCTOU]] — the underlying check-then-act bug pattern.
- [[Burp-Repeater]] — confirm the behaviour by hand first, and use its parallel group send before scripting.
- [[Intruder]] — the simpler built-in attack tool; use it unless one of its three limits actually bites.
- [[Burp-Extension-Development]] — the Montoya API exposed to Turbo Intruder scripts as the `api` global.
- [[Burp-Suite-Extensions]] — how BApp Store extensions such as this one are loaded.
- [[Business-Logic-Flaw-Taxonomy]] — logic flaws that only appear under concurrency.
- [[Brute-Force-Protection-Rate-Limiting]] — establishing where a rate limit actually sits and how it is keyed.
- [[Weak-Randomness-and-Token-Prediction]] — collecting a large token sample fast enough to analyse.
- [[Detecting-Request-Smuggling]] — malformed-request generation that ordinary HTTP libraries will not perform.

# Burp-Repeater

Repeater is Burp Suite's manual request-editing tool — the place where a single HTTP or WebSocket message is edited and reissued over and over until the application's behaviour is understood well enough to write a finding.

> [!warning] Authorised use only
> Everything described here sends real, attacker-controlled requests at a live application. Use it only against systems you own or hold explicit written authorisation to test, inside the agreed window and scope. Repeater is manual, so it is the *least* likely Burp tool to cause collateral damage — but a single hand-crafted `DELETE` still deletes.

> [!important] Burp Suite is not installed on this machine
> `command -v burpsuite` returns nothing on the workstation these notes were written on. Nothing below was reproduced from a running instance. Every UI label in quotation marks is taken from PortSwigger's published Burp Suite documentation and is cited under [References](#references); anything PortSwigger does not document — hotkeys, panel geometry, menu nesting — is deliberately omitted rather than guessed. Verify labels against the Burp version you actually run.

---

## Overview

Automated tooling tells you that a request *changed something*. Repeater is where you find out *what*.

The tool exists because HTTP testing is a differential exercise: you send a baseline request, record the response, change exactly one thing, send it again, and attribute the delta to the change. Doing that through an intercepting proxy is unbearable, because every iteration means re-triggering the action in the browser and catching the request again. PortSwigger states the purpose plainly — Repeater lets you "study the target website's response to different input without having to intercept the request each time."

PortSwigger describes the tool's core capability as the ability to "modify and send an interesting HTTP or WebSocket message over and over", to "work on multiple messages simultaneously, each in its own tab", and notes that "any modifications you make to a message are saved in the tab's history."

Three properties make Repeater the backbone of manual testing:

- **The request is raw.** You edit the bytes on the wire, not a form abstraction. Malformed headers, duplicated parameters, unusual methods, and header injection are all expressible.
- **The loop is tight.** One edit, one send, one response, side by side with the previous one.
- **History is per tab.** Every send in a tab is recorded with its matching response, so you can walk backwards to the exact request that produced an anomaly you only noticed three iterations later.

Repeater is available in both Burp Suite Community Edition and Burp Suite Professional. Unlike Scanner, it is not a Professional-only tool, which is why a Community install is still a usable manual-testing platform.

---

## Installation

Repeater is not installed separately — it is one of the tools that ships inside Burp Suite. There is nothing to add and no plugin to enable.

Burp Suite runs on the JVM. On this machine a JRE is present but Burp itself is not:

```bash
# Java runtime is available
command -v java
# /usr/bin/java

# Burp Suite is not installed here
command -v burpsuite burp BurpSuitePro
# (no output)
```

Burp Suite is distributed from PortSwigger's own download page; on Kali Linux the `burpsuite` package provides Community Edition. Follow [[Burp-Suite]] for the setup this course assumes — CA-certificate installation into both the browser and the system trust store, and the `.vmoptions` heap adjustment that keeps long sessions from stalling.

### Working the same loop without Burp

The Repeater loop is a *method*, not a product. On this machine the same differential-testing discipline is available with tools that are installed:

```bash
# curl: the baseline / variant loop, saving both responses for diffing
curl -sS -D baseline.headers -o baseline.body \
     -H 'Cookie: session=REDACTED' \
     'https://target.example/account?id=1001'

curl -sS -D variant.headers -o variant.body \
     -H 'Cookie: session=REDACTED' \
     'https://target.example/account?id=1002'

diff -u baseline.headers variant.headers
diff -u baseline.body    variant.body
```

```bash
# httpie: more readable for JSON APIs
http --print=HhBb GET https://target.example/api/v1/orders/1001 \
     "Cookie:session=REDACTED"
```

```bash
# mitmproxy: interception plus an interactive replay-and-edit loop
mitmproxy --listen-port 8080 --set console_focus_follow=true
# mitmdump for headless capture that can be replayed later
mitmdump -w session.flows -p 8080
mitmdump -nr session.flows -w filtered.flows "~u /api/"
```

These cover interception and replay. What they do not give you is Burp's grouped-tab send modes, which are the reason Repeater matters for race-condition and desync work — see [Key features](#key-features).

---

## Usage

### Getting a request into Repeater

PortSwigger documents the primary route as right-clicking a request in another Burp tool and selecting **"Send to Repeater"**; the request "opens in a numbered tab within the Repeater interface." Requests can come from Proxy HTTP history, the Target site map, Intruder results, or any other Burp table of messages.

The realistic workflow is therefore:

1. Browse the application through the proxy so that history and site map populate — see [[Proxy]] and [[Target-Tab-in-Burp-Suite]].
2. Filter that history down to the requests that actually carry parameters, state, or authorisation decisions. [[Identify-Application-Entry-Points]] is the discipline; [[Logger++-Filter]] and [[Burp-Bambdas]] are the mechanisms.
3. Send the small set of interesting requests to Repeater, one per tab.

### The differential loop

The loop itself is four steps, repeated:

```text
baseline  →  hypothesis  →  one mutation  →  compare
    ^                                            |
    +--------------------------------------------+
```

The rule that makes it work is **one mutation per send**. If you change the `id` parameter and the `Referer` header in the same iteration, a change in the response tells you nothing about which one caused it.

A worked example — testing a horizontal access-control boundary. Baseline, sent as user A:

```http
GET /api/v1/invoices/4821 HTTP/1.1
Host: target.example
Cookie: session=a1b2c3d4e5f6
Accept: application/json
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 148

{"id":4821,"owner":"alice","total":"412.00","status":"paid"}
```

Iteration one — change only the object identifier, keeping user A's session:

```http
GET /api/v1/invoices/4822 HTTP/1.1
Host: target.example
Cookie: session=a1b2c3d4e5f6
Accept: application/json
```

A `403` here is the correct answer. A `200` containing `"owner":"bob"` is [[Insecure-Direct-Object-References(IDOR)]]. A `404` is ambiguous and demands a second iteration: request an identifier that certainly does not exist (`/api/v1/invoices/99999999`) and compare — if the non-existent object also returns `404` but with a *different body length* than the other user's object, the endpoint is leaking existence even while denying access.

That third request is exactly why per-tab history matters: PortSwigger documents arrows that let you "step back and forth through the history of requests that you've sent, along with their matching responses", with a dropdown beside each arrow for jumping to a specific earlier request. The ambiguity is resolved by reading three stored responses next to each other, not by remembering them.

### Organising tabs

A real engagement produces dozens of Repeater tabs and they become useless within an hour unless they are curated. PortSwigger documents three organisational affordances:

- Tabs "can be renamed" — rename each one for the *question it answers*, not the endpoint it hits. `invoice IDOR — cross-user read` beats `GET /api/v1/invoices/4821`.
- Notes can be attached to a tab. PortSwigger describes the ability to "add notes to each tab" for HTTP messages. Record the baseline response's status and length there, so a later comparison has a reference point.
- Tabs can be collected into groups: PortSwigger describes the ability to "easily manage large numbers of open tabs with the grouping function."

Grouping is not merely cosmetic. It is the prerequisite for the send modes below.

### Sending a group of requests

PortSwigger documents three ways to send every request in a tab group. The distinctions matter enormously, and choosing the wrong one produces results you will misinterpret:

| Mode | Documented behaviour | What it is for |
| --- | --- | --- |
| **"Send group in sequence (separate connections)"** | Burp "establishes a connection to the target, sends the request from the first tab, and then closes the connection. It repeats this process for all of the other tabs." | Multi-step flows where each step must look like an independent client, e.g. a password-reset sequence. |
| **"Send group in sequence (single connection)"** | One connection is opened, all grouped requests are sent over it, then it closes. PortSwigger states this "enables you to test for potential client-side desync vectors" and reduces timing variability. | Connection-state attacks, first-request validation bypasses, and [[Browser-Powered-Desync]] probing. |
| **"Send group in parallel"** | All requests are sent simultaneously, using "different synchronization techniques depending on the HTTP version used" — "last-byte synchronization" over HTTP/1 and "a single packet attack" over HTTP/2+. PortSwigger describes it as "useful as a way to identify and exploit race conditions." | Race conditions: [[Single-Packet-Attack]], [[Limit-Overrun-Races]]. |

PortSwigger documents prerequisites for each. For parallel sending, "all requests must use identical host, port, and transport protocols" and HTTP/1 keep-alive must be disabled. For sequential sending, no WebSocket or empty tabs may be in the group, and the single-connection variant additionally requires matching HTTP versions and targets across all tabs.

The practical consequence: **you can run a first-pass race-condition test entirely in Repeater**, without scripting anything. Duplicate a state-changing request into twenty tabs, group them, send the group in parallel, and read the responses. Only when you need payload variation, thousands of iterations, or multi-endpoint choreography do you move to [[Burp-Turbo-Intruder]].

### Diffing responses

Repeater's history shows you responses one at a time. When the difference is subtle — a single extra whitespace-delimited token, a one-byte length change — you need a diff.

PortSwigger documents **Burp Comparer** for this: right-click a message and select **"Send to Comparer"**, then compare at either **"Words"** level (token-level analysis using whitespace delimiters) or **"Bytes"** level (character-by-character). PortSwigger notes byte-level comparison "requires significantly more computing power" and recommends it when word-level comparison proves insufficient. The results window is colour-coded and reports the total difference count, with a "Sync views" toggle and "Text"/"Hex" view modes.

Comparer is what turns [[Username-Enumeration-via-Subtly-Different-Responses]] and boolean-based [[Blind-SQL-Injection]] from guesswork into evidence. A boolean oracle is confirmed by exactly this: send the `TRUE` condition, send the `FALSE` condition, compare the two responses at word level, and confirm the difference is *stable and repeatable* rather than a session token or a timestamp.

Outside Burp, the same job is `diff -u` on saved response bodies, as shown in [Installation](#installation).

---

## Key features

| Feature | Why it matters in practice |
| --- | --- |
| Raw message editing | Lets you send requests no browser or HTTP library would emit — duplicated headers, absolute-URI request lines, ambiguous `Content-Length`/`Transfer-Encoding` pairs. This is the entire basis of [[HTTP-Request-Smuggling]]. |
| One tab per message | Parallel investigation of several hypotheses without losing any of them. |
| Per-tab request history | Every send is retained with its response, navigable via arrows and a jump-to dropdown. Retroactive comparison becomes possible. |
| Tab renaming and notes | The difference between a usable workspace after four hours and an unreadable one. |
| Tab groups | The unit that the three send modes operate on. |
| Send group in sequence (separate connections) | Multi-step business-logic sequences. |
| Send group in sequence (single connection) | Connection-state and client-side desync testing. |
| Send group in parallel | Race conditions; single-packet attack over HTTP/2+, last-byte sync over HTTP/1. |
| WebSocket message support | Repeater handles WebSocket messages as well as HTTP; note that tab groups exclude WebSocket tabs from the sequential send modes. |
| Inspector panel | PortSwigger documents an Inspector panel available for modifying requests, giving a structured view of parameters and headers alongside the raw editor. |

> [!note] Community versus Professional
> Repeater itself is present in Community Edition. What Community withholds is the surrounding machinery — Scanner, [[Burp-Collaborator]], and the throttled Intruder. A Community install plus Repeater plus [[Burp-Turbo-Intruder]] is a genuinely capable manual-testing rig.

---

## Where it fits

Repeater sits in the middle of the testing pipeline, and almost every other note in this course eventually routes through it.

**Upstream of Repeater** — the tools that decide *which* requests deserve a tab:

- [[Proxy]] and [[Target-Tab-in-Burp-Suite]] populate history and the site map.
- [[Burp-Bambdas]] and [[Logger++-Filter]] cut that history down to the interesting subset.
- [[Analyzing-JavaScript-Files]] and `arjun` surface parameters the browser never sends.

**Downstream of Repeater** — where a confirmed hypothesis is scaled up:

- [[Intruder]] for payload iteration over a single position set.
- [[Burp-Turbo-Intruder]] when you need speed, custom logic, or gated request release.
- [[Sqlmap]] and nuclei once the injection point or signature is already proven.

**Techniques that live almost entirely inside Repeater:**

- [[Detecting-Request-Smuggling]] and [[Request-Smuggling-Tooling]] — the timing probes are hand-built requests.
- [[Business-Logic-Flaw-Taxonomy]] — logic flaws are found by replaying a sequence out of order, which no scanner does.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — swap the session cookie, keep the object identifier; or the reverse.
- [[Detecting-SSTI]] — the polyglot probe and its arithmetic follow-up are two Repeater sends.
- [[Single-Packet-Attack]] — Repeater's parallel group send is the lowest-effort way to reproduce it.

The sibling course `API-Security-and-Advanced-API-Exploitation` owns the API-protocol angle on Burp, including its own `Burp-Suite-for-API-Testing` note; this note stays with the web-application workflow and does not duplicate it.

---

## Security considerations

> [!caution] Repeater sends exactly what you typed, with no safety rail
> There is no confirmation prompt and no dry-run mode. A tab containing `DELETE /api/v1/accounts/9001` deletes account 9001 the moment you send it. Before sending anything non-idempotent, read the request line and the target host once more.

- **Tabs outlive their context.** A tab created against a staging host on Monday will happily send against production on Friday if the `Host` header was edited in between. Rename tabs with the environment in the name.
- **Repeater history is evidence, and evidence is sensitive.** A Burp project file contains complete requests and responses: session tokens, credentials, personal data. Treat the project file at the same classification as the data the application handles, encrypt it at rest, and destroy it per the engagement's data-handling agreement.
- **Parallel group sends are not gentle.** Twenty simultaneous state-changing requests against a production ordering endpoint can create twenty orders. Race-condition testing needs explicit sign-off and, ideally, a target you can reset.
- **Scope does not constrain Repeater.** Burp's scope settings govern automated tools. A hand-edited `Host` header in Repeater goes wherever you point it, including out of scope. Out-of-scope traffic is a contractual problem before it is a technical one.
- **Session tokens in tabs go stale silently.** A `401` after twenty productive iterations is usually an expired session, not a fixed vulnerability. This is precisely the problem [[Burp-Session-Handling-and-Macros]] solves.

---

## Troubleshooting

**The response is a login page or a `401`/`403` that was not there before.**
The session expired. Re-authenticate in the browser, copy the fresh cookie into the tab, and re-send. If this happens constantly, configure a session-handling rule with a login macro — see [[Burp-Session-Handling-and-Macros]].

**Editing the body produced a `400`, a truncated response, or a hang.**
`Content-Length` no longer matches the body you typed. Burp's message editor normally maintains this for you, but any workflow that pastes raw bytes or that deliberately desynchronises headers will need it checked by hand. Count the bytes. For smuggling work the mismatch is the *point*, and you must disable any automatic correction — see [[Detecting-Request-Smuggling]].

**A group will not send in parallel.**
PortSwigger documents the prerequisites: every request in the group must use the same host, port and transport protocol, and HTTP/1 keep-alive must be disabled. A single tab pointing at a different host, or an empty tab left in the group, blocks the send.

**A group will not send in sequence over a single connection.**
The documented requirements are stricter than for separate connections: matching HTTP versions and matching targets across all tabs, and no WebSocket or empty tabs.

**Race-condition results look random and unrepeatable.**
Over HTTP/1 you are relying on last-byte synchronisation, which network jitter degrades. If the target speaks HTTP/2, force HTTP/2 so the parallel send uses the single-packet attack instead. If it does not, expect a lower hit rate and more iterations — see [[Single-Packet-Attack]] for why the two mechanisms differ so much.

**Two responses look identical but the application behaved differently.**
Compare at byte level rather than word level in Comparer. Whitespace-delimited word comparison hides single-character differences inside a token — a reflected payload that was HTML-encoded, for instance.

**The target returns different content in Repeater than in the browser.**
Something the browser sends is missing from the tab. Usual suspects: `Origin`, `Referer`, `Sec-Fetch-*`, `Accept`, a CSRF token bound to the session, or an HTTP-version difference. Re-capture the request from Proxy history rather than hand-building it.

**Responses are enormous and the UI becomes sluggish.**
Long crawls and large responses exhaust Burp's default JVM heap. Raise it through the `.vmoptions` file as described in [[Burp-Suite]].

---

## References

- PortSwigger — *Burp Repeater* (tool documentation): <https://portswigger.net/burp/documentation/desktop/tools/repeater>
- PortSwigger — *Getting started with Burp Repeater*: <https://portswigger.net/burp/documentation/desktop/tools/repeater/getting-started>
- PortSwigger — *Sending HTTP requests in a group* (send group in sequence / in parallel, and their prerequisites): <https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group>
- PortSwigger — *Burp Comparer*: <https://portswigger.net/burp/documentation/desktop/tools/comparer>
- PortSwigger Research — James Kettle, *Smashing the state machine: the true potential of web race conditions*: <https://portswigger.net/research/smashing-the-state-machine>
- PortSwigger Web Security Academy — *Race conditions*: <https://portswigger.net/web-security/race-conditions>
- curl project — *curl manual*: <https://curl.se/docs/manpage.html>
- mitmproxy — *Documentation*: <https://docs.mitmproxy.org/stable/>

---

## Related

- [[Burp-Suite]] — the parent note: editions, CA-certificate installation on Kali, and heap tuning.
- [[Proxy]] — where requests are captured before they reach a Repeater tab.
- [[Target-Tab-in-Burp-Suite]] — site map and scope definition, the other source of requests to send here.
- [[Intruder]] — the automated counterpart when a confirmed injection point needs payload iteration.
- [[Burp-Turbo-Intruder]] — the scripted request engine for speed, custom logic, and gated release.
- [[Burp-Bambdas]] — Java-lambda filters that reduce proxy history to the requests worth opening a tab for.
- [[Burp-Collaborator]] — out-of-band detection for the payloads whose effect never appears in the Repeater response.
- [[Burp-Session-Handling-and-Macros]] — keeps a Repeater tab authenticated across a long test.
- [[Single-Packet-Attack]] — the race-condition technique that Repeater's parallel group send implements over HTTP/2.
- [[Detecting-Request-Smuggling]] — hand-built timing probes that only a raw message editor can express.
- [[Business-Logic-Flaw-Taxonomy]] — sequence and state abuse, found by replaying steps out of order.
- [[Logger++-Filter]] — an alternative traffic-filtering surface for finding candidate requests.

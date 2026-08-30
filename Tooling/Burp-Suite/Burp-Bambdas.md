# Burp-Bambdas

A Bambda is a short Java snippet — a lambda body without the ceremony of a full extension — that Burp Suite compiles and runs against each row of a traffic table, letting you filter, annotate, and enrich proxy history with logic that no checkbox filter can express.

> [!warning] Authorised use only
> Bambdas are analysis logic rather than attack payloads, but some of them (custom actions, match-and-replace rules, custom scan checks) actively modify or generate traffic. Anything that leaves Burp and reaches a target is subject to your rules of engagement. Additionally, PortSwigger warns that "Bambda scripts can run arbitrary code. For security reasons, please be cautious when using scripts from unverified sources" — a Bambda you paste from a blog post runs with Burp's privileges and sees every byte of your engagement traffic.

> [!important] Burp Suite is not installed on this machine
> `command -v burpsuite` returns nothing here, so none of the snippets below were executed. Every Bambda quoted is taken verbatim from PortSwigger's own public Bambda library at `github.com/PortSwigger/bambdas`, with the original author attribution preserved; the API and feature descriptions come from PortSwigger's published documentation. Both are cited under [References](#references). Nothing is reconstructed from memory of the UI.

---

## Overview

The problem Bambdas solve is signal-to-noise. A single hour of browsing a modern application produces thousands of proxy-history rows, the overwhelming majority of which are static assets, analytics beacons, and framework chatter. Burp's built-in filter handles the obvious cuts — by MIME type, by status code, by extension, by scope — but it cannot express anything conditional.

Questions the checkbox filter cannot answer:

- *Show me every response whose body contains a stack trace, but only where the status is 4xx or 5xx.*
- *Show me every request carrying a JWT whose header declares `alg: none`.*
- *Show me every JSON response that was served with the wrong `Content-Type`.*
- *Show me responses that took longer than three seconds.*
- *Show me GraphQL endpoints where the `query` parameter contains an encoded newline.*

Each of those is two or three lines of Java. That is a Bambda.

The name is a portmanteau of *Burp* and *lambda*, and the mental model is exactly that: you write the **body** of a lambda. There is no class, no method signature, no imports to declare — Burp supplies the surrounding scaffolding, the in-scope variables, and a set of pre-imported types. You write the logic and a `return` statement.

Bambdas were introduced in Burp Suite 2023.10. PortSwigger notes that Bambda features require Professional Edition except for basic filtering capabilities, which are available in Community Edition — check the behaviour of your own installation rather than assuming.

---

## Installation

Bambdas are built into Burp Suite; there is nothing to install. They are not an extension and do not appear in the BApp Store.

There is no Bambda runtime on this machine, because Burp is not installed:

```bash
command -v burpsuite burp
# (no output)

# A JVM is present, which is what Burp would compile Bambdas against
java -version 2>&1 | head -1
```

PortSwigger maintains a public, community-contributed library of Bambdas which can be browsed and cloned without Burp:

```bash
git clone https://github.com/PortSwigger/bambdas.git
ls bambdas
# CustomAction  CustomColumn  CustomScanChecks  Filter  MatchAndReplace
```

Each file is a small YAML-fronted document. This is the real on-disk format, taken verbatim from the library:

```text
id: 64529ca7-6305-5232-d229-c32102ba0e49
name: Filter out options requests
function: VIEW_FILTER
location: PROXY_HTTP_HISTORY
source: |+
  /**
   * Filter out OPTIONS requests.
   *
   * @author Trikster
   **/

  return !requestResponse.request().method().equals("OPTIONS");
```

The `function` and `location` fields are what tell Burp where the snippet is allowed to run — a `VIEW_FILTER` at `PROXY_HTTP_HISTORY` returns a boolean; a `CUSTOM_COLUMN` at the same location returns a displayable value.

---

## Usage

### The contract

For a **filter** Bambda, PortSwigger documents the contract precisely: the snippet is Java, the return type is `boolean`, and the script must "return `true` to display an item or `false` to hide it." The in-scope objects for HTTP history filtering are `requestResponse` (a `ProxyHttpRequestResponse`) and `Utilities`.

For a **custom column** Bambda, the return value is whatever should be displayed in that column — a `String`, a number, or an empty string to leave the cell blank.

### Worked example 1 — cut the noise

The simplest useful Bambda, verbatim from the library:

```java
/**
 * Filter out OPTIONS requests.
 *
 * @author Trikster
 **/

return !requestResponse.request().method().equals("OPTIONS");
```

One line, and CORS preflight noise disappears from history. This is the archetype: a Bambda does not need to be clever to be worth writing.

### Worked example 2 — isolate error-disclosure

PortSwigger's own documentation gives this example of a filter that shows only 3xx responses that set a session cookie:

```java
if (!requestResponse.hasResponse()) {
    return false;
}
var response = requestResponse.response();
return response.isStatusCodeClass(StatusCodeClass.CLASS_3XX_REDIRECTION) && response.hasCookie("session");
```

Note the guard on the first line. A proxy-history row may have no response at all — a dropped connection, an in-flight request, a timeout. Every Bambda that touches the response must check `hasResponse()` first or it will throw on those rows.

The same guard opens the library's stack-trace detector. This is an excerpt from the real file, which covers Java, Python, PHP, .NET, Node.js, Ruby, and Go:

```java
/**
 * Detects stack traces and exception messages in error responses for Java, Python, PHP, .NET, Node.js, Ruby, and Go.
 * @author whoamins
 **/

if (!requestResponse.hasResponse()) {
    return false;
}

var response = requestResponse.response();

if (response.statusCode() < 400) {
    return false;
}

String body = response.bodyToString();

// Java stack traces
if (body.matches("(?s).*\\bat [a-zA-Z][a-zA-Z0-9_.]*\\.[a-zA-Z][a-zA-Z0-9_]*\\([^)]*\\.java:\\d+\\).*") ||
    body.contains("Exception in thread") ||
    body.matches("(?s).*(Exception|Error):\\s+.*\\n.*at .*")) {
    return true;
}

// Python tracebacks
if (body.contains("Traceback (most recent call last)") ||
    body.matches("(?s).*File \"[^\"]+\\.py\", line \\d+.*")) {
    return true;
}

// PHP errors
if (body.matches("(?s).*Fatal error:.*in /.*\\.php.*line \\d+.*") ||
    body.matches("(?s).*Warning:.*in /.*\\.php.*line \\d+.*") ||
    body.matches("(?s).*in /[^ ]+\\.php on line \\d+.*")) {
    return true;
}

return false;
```

Two details are worth copying into your own Bambdas:

- The **cheap check first** (`statusCode() < 400`) short-circuits before the expensive `bodyToString()` and regex work. Filters run against every row in a table that may hold tens of thousands of entries; ordering the checks by cost is the difference between an instant filter and a frozen UI.
- The `(?s)` flag makes `.` match newlines, which is essential when matching multi-line bodies with `String.matches()`.

The library ships a companion `DetectSQLErrors.bambda` following exactly the same shape for MySQL, PostgreSQL, Oracle, SQL Server, SQLite, DB2, PDO, Hibernate, Django ORM, and ActiveRecord error strings. That filter is a fast, passive first pass for [[SQL-Injection(SQLi)]] — it surfaces every response that already leaked a database error, before you have injected anything.

### Worked example 3 — structured parameter access

Do not regex the raw request when Burp exposes structured accessors. This GraphQL filter is verbatim from the library:

```java
/**
 * Finds GraphQL endpoints with a 'query' parameter containing a newline.
 *
 * @author Gareth Hayes
 **/

var req = requestResponse.request();

if (!req.hasParameters()) {
  return false;
}

var types = new HttpParameterType[] {
    HttpParameterType.JSON, HttpParameterType.BODY, HttpParameterType.URL
};

for (HttpParameterType type : types) {
    if (req.hasParameter("query", type)) {
        var value = req.parameterValue("query", type);
        if (type == HttpParameterType.JSON) {
          if (value.contains("\\n")) {
                return true;
            }
        } else {
            if (value.toLowerCase().contains("%0a")) {
                return true;
            }
        }
    }
}

return false;
```

`HttpParameterType.JSON`, `.BODY`, `.URL` and `.COOKIE` let one Bambda check the same parameter name wherever the application chose to put it — which is exactly the discipline [[Identify-Application-Entry-Points]] asks for.

### Worked example 4 — a custom column that decodes a JWT

Filters hide rows. Columns *add information to every row*, which is often more useful: you get a sortable, scannable view of a property across all traffic at once. This is verbatim from the library:

```java
/**
 * Extracts the JWT alg value from JWT session Cookies
 * @author trikster
 **/

if (!requestResponse.finalRequest().hasParameter("session", HttpParameterType.COOKIE)) {
    return "";
}

var cookieValue = requestResponse.finalRequest().parameter("session", HttpParameterType.COOKIE).value();

var jwtFrags = cookieValue.split("\\.");

if (jwtFrags.length != 3 ) {
    return "";
}


var headerJson = utilities().base64Utils().decode(jwtFrags[0], Base64DecodingOptions.URL);
var matcher = Pattern.compile(".+?\"alg\":\"(\\w+)\".+").matcher(headerJson.toString());

return matcher.matches() ? matcher.group(1) : "";
```

Add that column and every JWT in the engagement shows its declared algorithm at a glance. Sort by it and an `alg: none` or an `HS256` where the rest of the traffic is `RS256` jumps out immediately — the entry point to [[JWT-Authentication-Bypass-via-Flawed-Signature-Verification]] and [[JWT-Authentication-Bypass-via-Weak-Signing-Key]]. Doing the same thing by hand means decoding hundreds of tokens one at a time in [[jwt_tool]].

Two API details here: `utilities()` gives access to Burp's helper functions (`base64Utils()`, and others), and `finalRequest()` is used rather than `request()` because proxy history may have both an initial and a final (post-modification) request.

### Worked example 5 — a timing column

```java
/**
   * Displays response times once the specified threshold is exceeded.
   *
   * @author l4n73rn
   *
   * Modified from the SlowResponses filter bambda by ps-porpoise
**/

var delta = requestResponse.timingData().timeBetweenRequestSentAndStartOfResponse();
var threshold = Duration.ofSeconds(3);

if (delta != null && delta.toMillis() >= threshold.toMillis()) {
    return delta.toMillis();
} else {
    return "";
}
```

`timingData()` is what makes passive detection of time-based issues practical. Sort a column like this descending and outliers surface without sending a single extra request — a useful first look for [[Time-based-Blind-SQL-Injection]] candidates and [[Username-Enumeration-via-Response-Timing]].

### Where Bambdas can be used

PortSwigger documents the following places:

| Location | Function | Return |
| --- | --- | --- |
| HTTP history | "Filtering the HTTP history with scripts" | `boolean` |
| WebSockets history | "Filtering the WebSockets history with scripts" | `boolean` |
| Logger | "Configuring the Logger view filter with scripts" and "Configuring the Logger capture filter with scripts" | `boolean` |
| Site map | "Filtering the site map with scripts" | `boolean` |
| HTTP history | "Adding custom columns in the HTTP history" | displayable value |
| WebSockets history | "Adding custom columns in the WebSockets history" | displayable value |
| Logger | "Adding custom columns in Logger" | displayable value |
| Repeater | "Custom actions are tasks that you can apply to HTTP messages in Burp Repeater to extract, transform, and analyze data" | — |
| Proxy | "Creating HTTP match and replace rules with scripts" | — |
| Scanner | Custom scan checks — "Scripts can create and add custom scan checks to audits" | — |

The **Logger capture filter** deserves special mention: unlike a view filter, which hides rows you have already stored, a capture filter decides what is recorded in the first place. On a long engagement that is the difference between a manageable project file and a 40 GB one.

The **match and replace** location turns Bambdas into a traffic-rewriting mechanism, which is how you keep a header injected across every tool at once — useful for header-based scope tagging or for maintaining a custom authorisation header during a crawl.

---

## Key features

| Feature | Why it matters |
| --- | --- |
| Lambda-body syntax | No class, no imports, no build step. Edit and the filter reapplies. |
| Full Java expressiveness | Regex, string manipulation, loops, `Duration`, `Pattern` — anything a lambda body can hold. |
| Structured request/response API | `method()`, `statusCode()`, `hasParameter(name, type)`, `parameterValue()`, `hasCookie()`, `bodyToString()`, `isStatusCodeClass()`, `timingData()`. |
| `utilities()` helpers | Base64 (including URL-safe), and other Burp helper functions, without pulling in an extension. |
| Custom columns | Surfaces a computed property across all traffic at once, and it is sortable. |
| Capture filters | Controls what enters the project file, not just what is displayed. |
| Custom actions in Repeater | Extract, transform and analyse a message in place. |
| Custom scan checks | Turn a passive heuristic into an audit finding. |
| Public library | `github.com/PortSwigger/bambdas` — five categories, community-contributed, author-attributed. |
| No extension lifecycle | Nothing to load, unload, or version. The cost of writing one is minutes. |

---

## Where it fits

Bambdas sit at the *triage* stage, between capturing traffic and deciding what to test by hand.

A realistic sequence:

1. Browse the application through [[Proxy]], populating history and the [[Target-Tab-in-Burp-Suite]] site map.
2. Apply a **noise-reduction filter** Bambda — drop `OPTIONS`, drop known third-party domains, drop static extensions.
3. Apply **detection filters** in turn — stack traces, SQL errors, JSON served with the wrong `Content-Type`, weak security headers — and note what each surfaces.
4. Add **custom columns** for the properties you will want to sort by across the whole engagement: JWT algorithm, `Server` header, response time, CORS reflection.
5. Send the survivors to [[Burp-Repeater]] and test them by hand.

Bambdas therefore complement rather than replace [[Logger++-Filter]], which offers a comparable filtering language through an extension; and they complement [[Burp-Extension-Development]], which is where you go when the logic outgrows a lambda body — when it needs state across requests, a UI, background threads, or the ability to *send* requests rather than merely inspect them.

Detection categories that map directly onto existing notes in this course:

- Stack traces and SQL errors → [[SQL-Injection(SQLi)]], [[Informational-Only-Issues]].
- JWT algorithm columns → [[JSON-Web-Tokens(JWT)]].
- CORS reflection filters → [[Cross-Origin-Resource-Sharing-(CORS)]].
- Missing or weak security headers → [[Analyse-HTTP-Response-Security-Headers]].
- Slow-response columns → [[Time-based-Blind-SQL-Injection]].
- Cookie attribute inspection → [[Cookie-Attributes]].

---

## Security considerations

> [!caution] A Bambda is arbitrary code running inside Burp
> PortSwigger states it directly: "Bambda scripts can run arbitrary code. For security reasons, please be cautious when using scripts from unverified sources." A Bambda executes with Burp's privileges, on the machine holding your engagement's project file, against traffic that contains live session tokens and client data. Read every line before you run one.

- **Read before pasting.** A filter that also writes to disk, opens a socket, or exfiltrates a header is trivially expressible in the same syntax. The `github.com/PortSwigger/bambdas` library is reviewed and author-attributed; a random gist is not.
- **Custom actions and match-and-replace rules change outbound traffic.** A rewrite rule you forgot about will silently alter every request for the rest of the session, including requests you later screenshot as evidence. Keep a written list of active rules.
- **Custom scan checks send payloads.** They are subject to the same authorisation and blast-radius rules as any active scan; see [[Burp-Suite-Dashboard]].
- **Filters can hide the finding.** An over-aggressive noise filter that drops an entire host or a whole status class will also drop the one anomalous response you needed. Clear the filter and re-scan history before concluding an endpoint is clean.
- **Capture filters discard data permanently.** A view filter is reversible; a capture filter is not. Anything excluded at capture time is not in the project file and cannot be recovered.
- **Bodies handled in a Bambda are still sensitive data.** Writing a Bambda that logs matched bodies to a file creates a second, unmanaged copy of client data outside the project file's protections.

---

## Troubleshooting

**The Bambda will not compile.**
It is Java, not JavaScript or Python. Statements need semicolons, string comparison needs `.equals()` rather than `==`, and every code path must `return` a value of the expected type. `var` is available for local type inference.

**A `NullPointerException` appears on some rows.**
Almost always a missing `hasResponse()` guard. Proxy history contains rows with no response — dropped connections, timeouts, in-flight requests. Guard first, then touch `response()`. Similarly, guard `hasParameters()` before iterating parameters, and null-check `timingData()` results as the library example does.

**The filter matches nothing, but you can see the string in the response.**
`String.matches()` anchors the whole string, so a pattern must describe the entire body — hence the `(?s).*...*` shape used throughout the library. If you only want a substring test, use `body.contains(...)`. And `(?s)` is required for `.` to cross newlines.

**Applying the filter freezes the UI.**
Expensive operations are running on every row. Reorder so the cheap checks come first (`statusCode()`, `method()`, `hasParameter()`) and `bodyToString()` plus regex work runs last, exactly as the library's stack-trace filter does. Consider restricting the table to in-scope items before filtering.

**A custom column shows nothing.**
Return `""` for the no-value case rather than `null`, as the library examples do, and confirm the parameter name and `HttpParameterType` you are checking actually match the application's usage — a token in an `Authorization` header is not `HttpParameterType.COOKIE`.

**A Bambda that works in HTTP history fails in Logger or on the site map.**
The in-scope object type differs by location. A `ProxyHttpRequestResponse` is not the same type as the object supplied to a site-map or Logger filter, so method availability differs. Start from a library Bambda whose `location:` field matches where you intend to use it.

**Errors appear nowhere.**
Check the event log on [[Burp-Suite-Dashboard]]; Burp reports scripting and extension exceptions there and not in the table itself.

---

## References

- PortSwigger — *Bambdas* (feature documentation and the list of supported locations): <https://portswigger.net/burp/documentation/desktop/extend-burp/bambdas>
- PortSwigger Blog — *Introducing Bambdas* (announcement, Burp Suite 2023.10): <https://portswigger.net/blog/introducing-bambdas>
- PortSwigger Blog — *The future of Bambdas*: <https://portswigger.net/blog/the-future-of-bambdas>
- PortSwigger — Burp Suite release notes, 2023.10 (Bambdas added to the HTTP history filter): <https://portswigger.net/burp/releases>
- PortSwigger — *Filtering the HTTP history with scripts* (the `boolean` contract, `requestResponse`, `Utilities`): <https://portswigger.net/burp/documentation/desktop/tools/proxy/http-history/bambdas>
- PortSwigger — public Bambda library, source of every quoted snippet: <https://github.com/PortSwigger/bambdas>
- PortSwigger — `Filter/Proxy/HTTP/DetectStackTraces.bambda`, `DetectSQLErrors.bambda`, `FilterOutOptionsRequests.bambda`, `GraphQlEndpoints.bambda`: <https://github.com/PortSwigger/bambdas/tree/main/Filter/Proxy/HTTP>
- PortSwigger — `CustomColumn/Proxy/HTTP/JWTAlgorithm.bambda`, `SlowResponses.bambda`: <https://github.com/PortSwigger/bambdas/tree/main/CustomColumn/Proxy/HTTP>
- PortSwigger — Montoya API JavaDoc (the types Bambdas expose): <https://portswigger.github.io/burp-extensions-montoya-api/javadoc/>

---

## Related

- [[Burp-Extension-Development]] — where the logic goes when a lambda body is no longer enough: state, UI, threads, sending requests.
- [[Proxy]] — the traffic source that filter Bambdas operate on.
- [[Target-Tab-in-Burp-Suite]] — site map filtering, another supported Bambda location.
- [[Burp-Repeater]] — the destination for whatever a Bambda surfaces, and the home of custom actions.
- [[Logger++-Filter]] — the extension-based alternative filtering language for the same triage job.
- [[Burp-Suite-Extensions]] — the wider extension catalogue and how it is loaded.
- [[Burp-Suite-Dashboard]] — the event log where Bambda exceptions are reported.
- [[Identify-Application-Entry-Points]] — the methodology that Bambda filters mechanise.
- [[Analyse-HTTP-Response-Security-Headers]] — a passive check that maps neatly onto a filter or a custom column.
- [[JSON-Web-Tokens(JWT)]] — the target of the JWT-algorithm column example.
- [[Cookie-Attributes]] — another per-row property worth surfacing as a sortable column.

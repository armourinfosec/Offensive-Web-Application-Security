# Burp-Extension-Development

The Montoya API is Burp Suite's current Java extension interface: a single object handed to your class at load time, from which every part of Burp — traffic, tools, UI, scanner, Collaborator, persistence — can be reached and hooked.

> [!warning] Authorised use only
> An extension can rewrite, generate, and send traffic autonomously, which means it can send payloads you did not review at a rate you did not intend. Test extensions against a local target you control before pointing them at an engagement, and keep them inside the same rules of engagement as every other tool. An extension that adds a header to every request is also modifying the evidence you will later screenshot.

> [!important] Burp Suite is not installed on this machine
> `command -v burpsuite` returns nothing here, so no extension below was compiled against a running Burp or loaded into one. Every Java snippet is taken verbatim or near-verbatim from PortSwigger's own `burp-extensions-montoya-api-examples` repository, with the original structure preserved; every interface signature is from the published Montoya API JavaDoc. Both are cited under [References](#references). No loading menu path or hotkey is asserted, because those cannot be verified here.

---

## Overview

Most of what a tester needs, Burp already does. Extensions exist for the residue: the proprietary serialisation format, the request-signing scheme, the token derivation, the bespoke scan check for a bug class this client keeps reintroducing. Before writing one, exhaust the cheaper options in order:

1. **A [[Burp-Bambdas]] filter or custom column** — minutes of work, no build step. Enough for anything that inspects one request/response pair and returns a value.
2. **A [[Burp-Turbo-Intruder]] script** — Python, no build step, full request control. Enough for anything that is fundamentally "send lots of requests with custom logic".
3. **An existing BApp** — see [[Burp-Suite-Extensions]]. Someone has probably already written it.
4. **An extension** — when you need persistent state, a UI, background threads, integration with Burp's scanner or session handling, or logic that must apply to *every tool's* traffic automatically.

The tell for step 4 is usually one of: *"this has to happen on every request without me thinking about it"*, *"this needs to remember something between requests"*, or *"this needs to show up as a scanner issue"*.

### Montoya versus the legacy API

Burp has had two extension APIs. The older one — informally the "Wiener" API, the `IBurpExtender` / `IBurpExtenderCallbacks` interfaces — is what almost every extension written before 2022 uses and what most older tutorials still show. It is still loadable, but it is the legacy path.

**Montoya** (`burp.api.montoya.*`) is the current API. PortSwigger describes it as "actively maintained, well-documented, and designed to be easy to work with". It is typed and immutable-by-default, which removes the byte-array-and-offset arithmetic that made the legacy API error-prone. Write new extensions against it; PortSwigger's `multiapi` example demonstrates "using both the Montoya API and the legacy Wiener API in one extension" as a migration path. Montoya extensions are Java; Burp also supports Python (via Jython) and Ruby (via JRuby) through the legacy API — Turbo Intruder's own scripting is Jython, which is why its examples use Python 2 syntax.

---

## Installation

Nothing is installed here — Burp is absent, though a JVM is present:

```bash
command -v burpsuite burp
# (no output)

command -v java
# /usr/bin/java
```

The API itself is a normal Maven artifact and can be fetched without Burp. From the Montoya API repository's own README:

```text
Maven
    <dependency>
        <groupId>net.portswigger.burp.extensions</groupId>
        <artifactId>montoya-api</artifactId>
        <version>2026.7</version>
    </dependency>

Gradle
    implementation 'net.portswigger.burp.extensions:montoya-api:2026.7'
```

PortSwigger's example projects declare it `compileOnly`, which is correct — Burp supplies the implementation at runtime, so bundling it is at best redundant and at worst a version conflict. The `helloworld` example's `build.gradle`, verbatim:

```text
plugins {
    id 'java'
}

group 'net.portswigger.burp.extensions.example'
version '1.0.0'

repositories {
    mavenLocal()
    mavenCentral()
}

dependencies {
    compileOnly 'net.portswigger.burp.extensions:montoya-api:2026.2'
}

jar {
    from {
        configurations.runtimeClasspath.collect { it.isDirectory() ? it : zipTree(it) }
    }
}
```

> [!note] Version numbers move
> `2026.7` is stated in the API repository's README, `2026.2` pinned in the examples repository, both at the time of writing. Check Maven Central for the current release; the API is versioned in step with Burp.

The output is a JAR, loaded into Burp as a Java extension. Third-party dependencies must be shaded into it — the `jar { from { ... } }` block does exactly that.

---

## Usage

### The entry point

The JavaDoc states the contract for `BurpExtension` plainly: "All extensions must implement this interface. Implementations must be declared public, and must provide a default (public, no-argument) constructor."

```java
public interface BurpExtension
```

with:

```java
void initialize(MontoyaApi api)
```

described as "Invoked when the extension is loaded", plus an optional `default Set<EnhancedCapability> enhancedCapabilities()`, "called when the extension is loaded to determine if it requires any enhanced capabilities."

You do not register your class anywhere. PortSwigger's examples carry the comment: `//Burp will auto-detect and load any class that extends BurpExtension.`

### Minimal worked extension

This is PortSwigger's `helloworld` example, verbatim, and it is the smallest complete Montoya extension:

```java
package example.helloworld;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;

//Burp will auto-detect and load any class that extends BurpExtension.
public class HelloWorld implements BurpExtension
{
    @Override
    public void initialize(MontoyaApi api)
    {
        // set extension name
        api.extension().setName("Hello world extension");

        Logging logging = api.logging();

        // write a message to our output stream
        logging.logToOutput("Hello output.");

        // write a message to our error stream
        logging.logToError("Hello error.");

        // write a message to the Burp alerts tab
        logging.raiseInfoEvent("Hello info event.");
        logging.raiseCriticalEvent("Hello critical event.");
    }
}
```

Two habits to take from it. `api.extension().setName(...)` should be the first line of every extension — an unnamed extension is unidentifiable in the extensions list when three of yours are loaded. And `api.logging()` is your only debugger: extensions have no console, and an exception thrown outside a `try` disappears into Burp's error stream, which you will only see if you look at [[Burp-Suite-Dashboard]].

### The MontoyaApi surface

`MontoyaApi` is a façade: each method returns the entry point to one area of Burp. Abridged from the JavaDoc:

| Method | Returns | Area |
| --- | --- | --- |
| `extension()` | `Extension` | Extension name, unloading, registration |
| `logging()` | `Logging` | Output, error stream, alert events |
| `http()` | `Http` | HTTP handlers, sending requests, session handling actions, cookie jar |
| `proxy()` | `Proxy` | Proxy-specific request/response handlers and history |
| `userInterface()` | `UserInterface` | Custom tabs, context menus, message editor tabs |
| `scanner()` | `Scanner` | Custom scan checks and insertion points *(Professional)* |
| `collaborator()` | `Collaborator` | OAST payloads and interactions *(Professional)* |
| `intruder()`, `repeater()` | `Intruder`, `Repeater` | Payload generators and processors; sending messages to Repeater |
| `persistence()`, `websockets()`, `utilities()` | — | Project/preference storage, WebSocket handlers, Base64/URL/HTML/gzip helpers |
| `siteMap()`, `scope()`, `project()`, `burpSuite()` | — | Site map entries, scope queries, project metadata, version and edition |
| `comparer()`, `decoder()`, `organizer()`, `bambda()`, `ai()` | — | Send items to those tools; `ai()` is Professional-only |

`ai()`, `collaborator()` and `scanner()` are Professional-only; check `api.burpSuite()` before depending on them in an extension you intend to share.

### Hooking traffic

The most common hook is `HttpHandler`, which sees traffic from **every** Burp tool:

```java
public interface HttpHandler

RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent)
ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived)
```

Registration is one line inside `initialize` — `api.http().registerHttpHandler(new MyHttpHandler(api));` — and the handler itself, verbatim from PortSwigger's `httphandler` example:

```java
package example.httphandler;

// imports elided, plus static imports of
// RequestToBeSentAction.continueWith, ResponseReceivedAction.continueWith
// and HttpParameter.urlParameter

class MyHttpHandler implements HttpHandler {
    private final Logging logging;

    public MyHttpHandler(MontoyaApi api) {
        this.logging = api.logging();
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent) {
        Annotations annotations = requestToBeSent.annotations();

        // If the request is a post, log the body and add notes.
        if (isPost(requestToBeSent)) {
            annotations = annotations.withNotes("Request was a post");
            logging.logToOutput(requestToBeSent.bodyToString());
        }

        //Modify the request by adding url param.
        HttpRequest modifiedRequest = requestToBeSent.withAddedParameters(urlParameter("foo", "bar"));

        //Return the modified request to burp with updated annotations.
        return continueWith(modifiedRequest, annotations);
    }

    // handleHttpResponseReceived(...) mirrors this: it reads
    // responseReceived.annotations(), applies
    // annotations.withHighlightColor(HighlightColor.BLUE) when the initiating
    // request carried a Content-Length header, and returns
    // continueWith(responseReceived, annotations). Elided for length,
    // along with the private isPost(...) helper.
}
```

The API's central design decision is visible here: **messages are immutable**. You do not mutate `requestToBeSent`; you call `withAddedParameters(...)` and receive a new `HttpRequest`, then hand it back through `continueWith(...)`. The same applies to `Annotations` — `withNotes(...)` and `withHighlightColor(...)` return new instances. This removes an entire class of bug that plagued the legacy API, where offsets and byte arrays had to be recalculated by hand after every edit.

`Annotations` matter more than they look: notes and highlight colours written here appear in proxy-history rows, so a twenty-line extension can mark every request matching a condition and turn triage into a visual task — the job [[Burp-Bambdas]] does declaratively, but applied automatically to every tool's traffic.

### What an extension can hook

| Registration | Interface | What it sees / does |
| --- | --- | --- |
| `api.http().registerHttpHandler(...)` | `HttpHandler` | Every request and response, from every tool. Modify, annotate, drop. |
| `api.proxy().registerRequestHandler(...)` | `ProxyRequestHandler` | Proxy traffic only, including intercept decisions. |
| `api.http().registerSessionHandlingAction(...)` | `SessionHandlingAction` | Invoked from a session-handling rule — see [[Burp-Session-Handling-and-Macros]]. |
| `api.scanner().registerScanCheck(...)` | `ScanCheck` | Custom active and passive audit checks that report real issues. |
| `api.scanner().registerInsertionPointProvider(...)` | `AuditInsertionPointProvider` | Teach the scanner where payloads go in a bespoke format. |
| `api.userInterface().registerContextMenuItemsProvider(...)` | `ContextMenuItemsProvider` | Right-click actions on messages. |
| `api.userInterface()` suite-tab and message-editor providers | Swing `Component` / editor provider | A whole new Burp tab, or a decoding tab inside the message editor. |
| `api.intruder().registerPayloadGeneratorProvider(...)` | payload generator | Custom Intruder payloads and processing. |
| `api.websockets().registerWebSocketCreatedHandler(...)` | WebSocket handler | WebSocket message inspection and modification. |
| `api.persistence()` / `api.collaborator()` | `Persistence` / `Collaborator` | State across restarts; OAST payloads and polling — see [[Burp-Collaborator]]. |

`Http` also exposes request sending directly, which is how an extension performs its own out-of-band verification:

```java
HttpRequestResponse sendRequest(HttpRequest request, HttpMode httpMode, String connectionId)
List<HttpRequestResponse> sendRequests(List<HttpRequest> requests)
RequestExecutionEngine createRequestEngine()
CookieJar cookieJar()
```

The `connectionId` parameter is quietly important: it lets an extension pin several requests onto the same connection, the prerequisite for connection-state and desync testing — see [[Detecting-Request-Smuggling]] and [[Browser-Powered-Desync]].

### A second worked example: a custom session token

This is the highest-value extension pattern for real engagements, because it solves the problem no built-in rule can: an application whose session token is not a cookie and not a plain header value. PortSwigger's `customsessiontokens` example, verbatim:

```java
package example.customsessiontokens;

// imports and the static import of ActionResult.actionResult elided for length

public class MySessionHandlingAction implements SessionHandlingAction
{
    @Override
    public String name()
    {
        return "Use session token from macro";
    }

    @Override
    public ActionResult performAction(SessionHandlingActionData actionData)
    {
        ActionResult result = actionResult(actionData.request(), actionData.annotations());

        List<HttpRequestResponse> macroRequestResponseList = actionData.macroRequestResponses();

        if (macroRequestResponseList.isEmpty())
        {
            return result;
        }

        // Extract the response headers
        List<HttpHeader> headers = macroRequestResponseList.get(macroRequestResponseList.size()-1).response().headers();

        // Find session header
        HttpHeader sessionHeader = findSessionHeader(headers);

        // If we failed to find a session token, stop doing work
        if (sessionHeader == null)
        {
            return result;
        }

        // Create an HTTP request with updated session header
        HttpRequest updatedRequest = actionData.request().withUpdatedHeader(sessionHeader);

        return actionResult(updatedRequest, actionData.annotations());
    }

    // findSessionHeader(...) returns the last header named
    // "X-Custom-Session-Id", or null. Elided for length.
}
```

Read what this does: a session-handling rule runs a login macro, this action receives the macro's request/response list via `actionData.macroRequestResponses()`, pulls `X-Custom-Session-Id` out of the last response, and rewrites the outgoing request's header with it. Swap the header name and add an HMAC computation, and you have the answer to almost every "our API signs requests" objection. This is the "invoke a Burp extension" action described in [[Burp-Session-Handling-and-Macros]].

### UI hooks

UI extension points use plain Swing (`javax.swing.*`). A `ContextMenuItemsProvider` implements `List<Component> provideMenuItems(ContextMenuEvent event)`, returning `JMenuItem`s for the current selection, with `event.isFromTool(ToolType.PROXY, ToolType.TARGET, ToolType.LOGGER)` gating which tools offer the item. PortSwigger's `contextmenu` example shows the detail that trips people up: the same item is invoked both from a message editor and from a table selection, so it must handle `event.messageEditorRequestResponse()` and `event.selectedRequestResponses()`.
---

## Key features

- **Single `initialize(MontoyaApi api)` entry point** — no registration boilerplate; Burp auto-detects the class.
- **Immutable message objects** — `withAddedParameters`, `withUpdatedHeader`, `withNotes` return new instances, so there is no offset arithmetic and no aliasing.
- **`Annotations`** — notes and highlight colours written into proxy history, turning triage into a visual task.
- **`SessionHandlingAction`** — the escape hatch for signed requests and non-cookie session tokens.
- **`ScanCheck` and `AuditInsertionPointProvider`** — custom findings reported as real scanner issues, and payloads injected into proprietary formats.
- **`Persistence`** — state survives Burp restarts, in the project file or user preferences.
- **`sendRequest(..., connectionId)`** — pin requests to one connection for desync and connection-state work.
- **Legacy interoperability** — the `multiapi` example runs Montoya and the older API side by side during migration.
---

## Where it fits

Extension development sits at the far end of the tooling escalation ladder, and the honest test of whether you need one is whether steps 1–3 in [Overview](#overview) have actually failed. The problems that genuinely justify one:

- **A proprietary or binary request format.** The application posts protobuf, MessagePack, or a bespoke encoding, so nothing in Burp can read it and nothing can test it. A custom message editor tab plus an insertion-point provider makes the application testable again.
- **Request signing.** Every request carries an HMAC over the body and a timestamp, so changing one byte in [[Burp-Repeater]] gets it rejected. A `SessionHandlingAction` or `HttpHandler` that recomputes the signature restores manual testing.
- **A non-cookie session model.** The `customsessiontokens` pattern above.
- **A client-specific bug class.** A `ScanCheck` turns "this team keeps writing the same flaw" into an audit check that reports as a scanner issue.
- **Correlating traffic against something external** — for example, every request against an endpoint list produced by source review ([[Source-Code-Review-Methodology]]).

Adjacent tooling: [[Burp-Bambdas]] is the declarative, no-build alternative for inspection and filtering; [[Burp-Turbo-Intruder]] is Python scripting with Burp integration, and its scripts receive the Montoya API as the `api` global; [[Burp-Suite-Extensions]] and [[Addons-and-Extensions]] catalogue what already exists; and [[Autorize-Burp-Suite-extension]] is a worked example of the class of problem extensions solve well.
---

## Security considerations

> [!caution] An extension has full access to your engagement
> Loading an extension gives arbitrary Java code the ability to read every request and response — including credentials, session tokens and client data — write to the filesystem, open network connections, and modify traffic in flight. There is no sandbox. A malicious or merely careless extension is a compromise of the engagement.

- **Read extensions before loading them.** BApp Store extensions are reviewed by PortSwigger; a JAR from a blog post or a conference repository has been reviewed by nobody. Where source exists, read it; where only a JAR is offered, treat it as untrusted software.
- **Your own extension is a supply chain.** Every shaded dependency runs with the same access. Keep the list minimal and pinned — see [[Dependency-and-SCA-Review]].
- **Never hard-code credentials, API keys, or Collaborator domains.** Extensions get shared and committed. Use `api.persistence()` instead — and remember project-file persistence puts the value in a file classified as engagement evidence.
- **An `HttpHandler` modifies evidence.** A handler that adds a header or rewrites a parameter changes what you later screenshot as proof. Disable it before capturing evidence.
- **Exceptions are silent.** An unhandled exception in a handler may drop or mangle a request, visible only as a line in Burp's error stream. Wrap handler bodies defensively and log through `api.logging()`.
- **Extensions can generate unbounded traffic.** A handler calling `sendRequest()` per observed request doubles your traffic, and a bug in the condition multiplies it without limit. Rate-limit deliberately; test locally first. Slow or blocking work in `handleHttpRequestToBeSent` also stalls every tool, since handlers run on Burp's threads.
- **Data leaving the extension leaves your control.** Posting findings to a webhook or external API is exfiltrating client data by design, and needs explicit written approval.

---

## Troubleshooting

**The extension loads but nothing happens.**
Confirm the class is `public`, implements `BurpExtension`, and has a public no-argument constructor — the JavaDoc requires all three. Confirm `initialize` is actually annotated `@Override` and matches `void initialize(MontoyaApi api)` exactly; a typo produces a class that Burp loads and then ignores.

**A `NoClassDefFoundError` or `ClassNotFoundException` appears on load.**
A dependency was not shaded into the JAR; the `jar { from { ... } }` block in PortSwigger's example build is what packages them. The Montoya API itself is `compileOnly` and must *not* be bundled.

**An unsupported class version error appears.**
The JAR targets a newer Java release than the JVM Burp runs on. Match your compilation target to Burp's bundled runtime. Separately: if code changes seem to have no effect, the old JAR is still loaded — Burp does not hot-reload, so unload and reload after each build.

**No errors appear anywhere.**
They go to Burp's error stream and the event log on [[Burp-Suite-Dashboard]], not to the extension's own UI. Log through `api.logging().logToError(...)`, and use `raiseErrorEvent(...)` for anything needing attention mid-scan.

**A modification to the request had no effect.**
The message objects are immutable. `requestToBeSent.withAddedParameters(...)` returns a *new* request; if you discard the return value and hand the original back through `continueWith(...)`, nothing changes. This is the single commonest Montoya mistake.

**The handler fires for traffic you did not expect.**
`HttpHandler` sees every tool's traffic, including requests your own extension sends — an easy infinite loop. Filter on `ToolType`, or register a `ProxyRequestHandler` if you only want proxy traffic.

**`api.scanner()` or `api.collaborator()` is unavailable.**
Both are Professional-only. Check `api.burpSuite()` for the edition before calling them if the extension may run on Community.

**Burp becomes sluggish after loading the extension.**
Blocking work on Burp's handler threads, or unbounded retention of request/response objects. Move expensive work off-thread and hold only the references you need. A legacy tutorial's code that will not compile is the other common surprise: it targets the older `IBurpExtender` API, so port it to Montoya or see the `multiapi` example for running both.

---

## References

- PortSwigger — *Creating Burp extensions* (Montoya overview, capabilities, starter project): <https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating>
- PortSwigger — Montoya API repository and README (Maven/Gradle coordinates, getting started): <https://github.com/PortSwigger/burp-extensions-montoya-api>, and the full [JavaDoc](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/)
- PortSwigger — JavaDoc for the interfaces quoted above: [`BurpExtension`](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/BurpExtension.html), [`MontoyaApi`](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/MontoyaApi.html), [`HttpHandler`](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/handler/HttpHandler.html), [`Http`](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/Http.html)
- PortSwigger — Montoya API example extensions, source of every quoted snippet (`helloworld`, `httphandler`, `customsessiontokens`, `contextmenu`, `multiapi`): <https://github.com/PortSwigger/burp-extensions-montoya-api-examples>
- PortSwigger — BApp Store: <https://portswigger.net/bappstore/>

---

## Related

- [[Burp-Bambdas]] — the no-build alternative; try it before writing an extension.
- [[Burp-Turbo-Intruder]] — Python scripting that receives the Montoya API as its `api` global.
- [[Burp-Suite-Extensions]] — the BApp Store catalogue, and how extensions are loaded.
- [[Burp-Session-Handling-and-Macros]] — the "invoke a Burp extension" action that `SessionHandlingAction` implements.
- [[Burp-Collaborator]] — the OAST service extensions can drive through `api.collaborator()`.
- [[Burp-Repeater]] — the manual tool that request-signing extensions exist to make usable again.
- [[Burp-Suite-Dashboard]] — the event log where extension exceptions surface.
- [[Autorize-Burp-Suite-extension]] — a real extension solving a problem no built-in tool covers.
- [[Dependency-and-SCA-Review]] — reviewing what you shade into your own extension JAR.
- [[Detecting-Request-Smuggling]] — where `sendRequest(..., connectionId)` connection pinning matters.
- [[Source-Code-Review-Methodology]] — the source of the endpoint lists an extension might correlate traffic against.

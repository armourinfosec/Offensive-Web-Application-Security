# Static Analysis Rule Authoring

Stock static-analysis rulesets find the sinks everybody already knows about; writing your own rule is how you turn one sink you found by hand into an exhaustive sweep of every other place the same mistake was made.

> [!important] Neither Semgrep nor CodeQL is installed on this machine
> `command -v semgrep` and `command -v codeql` both return nothing here, so **every rule, query and command line in this note is quoted from the projects' own documentation and has not been executed locally**. Treat the syntax as authoritative-by-attribution, not as verified output, and run `semgrep --validate --config <file>` or `codeql query compile` on a machine that has the tools before relying on a rule in an engagement. Where this note shows tool *output*, it is illustrative of the documented format rather than a captured transcript.

---

## Overview

There are two ways to use a static-analysis engine, and only one of them is worth your time on a review.

The first is to run the community ruleset and read the results. This finds the classic sinks — `eval`, `exec`, string-concatenated SQL — in code where nobody was hiding them, produces a large number of low-value hits, and tells you nothing about the application you are actually reviewing.

The second is to use the engine as an **exhaustive search over a pattern you discovered yourself**. You read the code, you find one controller that calls `renderTemplate($_GET['view'])`, and instead of asking "is this exploitable" and moving on, you ask "how many other places call this function with request data". A rule answers that question across a million lines in seconds and, unlike grep, it understands the language's syntax tree, so it does not care about whitespace, line breaks, intermediate variables or argument order.

Rule authoring is therefore not an alternative to reading code — it is the multiplier you apply *after* reading code. The loop is:

1. Find one instance by hand ([[Source-Code-Review-Methodology]], [[Source-to-Sink-Taint-Tracing]]).
2. Generalise it into a pattern.
3. Run the pattern over the whole codebase.
4. Triage the hits, tighten the rule against the false positives.
5. Hand the rule to the client as part of the remediation, so the class stays fixed.

Step 5 is what separates a report that fixes one bug from a report that fixes a category, and it is disproportionately valued by clients.

**Semgrep** and **CodeQL** occupy different points on the effort/power curve. Semgrep rules are YAML, take minutes to write, run without building the project, and match on syntax with an optional intra- and inter-procedural taint mode. CodeQL queries are a declarative logic language, require compiling the project into a database, take substantially longer to write, and can express whole-program data flow that Semgrep's community tier cannot. Write Semgrep first. Reach for CodeQL when the flow you need to model crosses too many frames for a pattern to express.

---

## Installation

Neither tool is present here. The following commands are **quoted from each project's documentation**, not run.

### Semgrep

The Semgrep documentation lists installation via the Python package index, Homebrew, and a container image:

```bash
# quoted from Semgrep's documentation — NOT executed on this machine
python3 -m pip install semgrep
semgrep --version

# macOS via Homebrew
brew install semgrep

# container image — docker IS installed here, but this was not run
docker run --rm -v "${PWD}:/src" semgrep/semgrep semgrep --config auto /src
```

The container form is the pragmatic option on a hardened review workstation: it avoids a Python environment and constrains the tool's filesystem access to the bind mount you choose.

### CodeQL

GitHub distributes the CodeQL CLI as a versioned bundle from the `github/codeql-action` releases, and also as a GitHub CLI extension. Quoted from the CodeQL documentation:

```bash
# quoted from GitHub's CodeQL documentation — NOT executed on this machine
gh extensions install github/gh-codeql
gh codeql version

# or download the CLI bundle for your platform, unpack it, and put it on PATH
# then clone the standard query libraries you will import:
git clone https://github.com/github/codeql.git ~/codeql-repo
```

CodeQL analysis is a two-phase process: build a database from the source, then run queries against the database. For compiled languages the database build must observe a real compilation, which means the project must build.

```bash
# quoted from GitHub's CodeQL documentation
codeql database create ./app-db --language=javascript --source-root=/path/to/app
codeql database create ./app-db --language=java --command="mvn clean install -DskipTests" --source-root=/path/to/app
```

> [!note] Database build is the real cost
> For JavaScript, Python, Ruby and Go the database build needs no compiler and takes minutes. For Java, C# and C/C++ it requires a working build, which on a client codebase you did not set up is frequently the hardest part of the whole exercise. Budget for it, or stay in Semgrep.

---

## Usage

### A first Semgrep rule: syntactic matching

Rules are YAML documents under a top-level `rules:` list. The documentation gives these required fields for every rule: **`id`**, **`message`**, **`languages`**, **`severity`**, and one pattern operator.

Suppose the manual review found this in a PHP application:

```php
<?php
// VULNERABLE — the template name comes straight from the query string
$view = $_GET['view'];
include "templates/" . $view . ".php";
```

The corresponding minimal rule, written in the documented syntax:

```yaml
rules:
  - id: php-include-request-data
    message: >-
      File inclusion path is built from request data. An attacker controls which
      file is included, reaching local file inclusion and often code execution.
    languages: [php]
    severity: ERROR
    patterns:
      - pattern-either:
          - pattern: include $PATH;
          - pattern: include_once $PATH;
          - pattern: require $PATH;
          - pattern: require_once $PATH;
      - metavariable-pattern:
          metavariable: $PATH
          pattern-either:
            - pattern: $_GET[...]
            - pattern: $_POST[...]
            - pattern: $_REQUEST[...]
            - pattern: $_COOKIE[...]
            - pattern: "... . $_GET[...] . ..."
    metadata:
      cwe: "CWE-98: Improper Control of Filename for Include/Require Statement"
      confidence: HIGH
```

The pieces, per Semgrep's pattern-syntax documentation:

- **`...`** — the ellipsis operator, matching zero or more arguments, statements or elements.
- **`$PATH`, `$X`** — metavariables, which bind to a subexpression and can be reused for equality within the same pattern.
- **`patterns:`** — logical AND across the listed operators.
- **`pattern-either:`** — logical OR.
- **`metavariable-pattern:`** — apply a further pattern to whatever a metavariable captured.
- **`metavariable-regex:`** — the documentation describes this as matching string literals with PCRE.

Run it:

```bash
# quoted from Semgrep's documentation
semgrep --config ./rules/php-include.yaml /path/to/app
semgrep --config ./rules/ --json --output findings.json /path/to/app
semgrep --validate --config ./rules/         # check the rule parses before using it
```

### The syntactic rule's limit, and taint mode

The rule above only fires when the superglobal appears *inside the include statement*. Real code assigns first:

```php
<?php
// VULNERABLE — same bug, but the syntactic rule above misses it
$view = $_GET['view'];
$path = 'templates/' . $view;
include $path . '.php';
```

Semgrep's **taint mode** exists for exactly this. Per the taint-mode documentation, setting `mode: taint` enables the operators `pattern-sources` (required), `pattern-sinks`, `pattern-sanitizers` and `pattern-propagators` — the last being documented as a Pro feature.

```yaml
rules:
  - id: php-taint-request-to-include
    message: >-
      Request data flows into a file inclusion without validation, allowing an
      attacker to control the included path.
    languages: [php]
    severity: ERROR
    mode: taint
    pattern-sources:
      - pattern-either:
          - pattern: $_GET
          - pattern: $_POST
          - pattern: $_REQUEST
          - pattern: $_COOKIE
          - pattern: $_SERVER
          - pattern: file_get_contents("php://input")
    pattern-sanitizers:
      - pattern: basename(...)
      - pattern: |
          in_array($V, [...], true)
      - patterns:
          - pattern: $V
          - metavariable-regex:
              metavariable: $V
              regex: ^'[A-Za-z0-9_\-]+'$
    pattern-sinks:
      - pattern-either:
          - pattern: include $SINK;
          - pattern: include_once $SINK;
          - pattern: require $SINK;
          - pattern: require_once $SINK;
    metadata:
      cwe: "CWE-98: Improper Control of Filename for Include/Require Statement"
```

The sanitiser list is where the rule earns its keep. Declaring `basename()` and a strict `in_array()` allowlist as sanitisers means the rule stops reporting the code that is already correct — which is the difference between a rule a client will keep and one they will disable in a week.

The secure counterpart the rule should *not* flag:

```php
<?php
// SECURE — strict allowlist; the request value never becomes a path
$allowed = ['home', 'profile', 'settings'];
$view = $_GET['view'] ?? 'home';
if (!in_array($view, $allowed, true)) {
    http_response_code(400);
    exit('Invalid view');
}
include __DIR__ . "/templates/{$view}.php";
```

### A rule for a structural bug, not a sink

Sinks are the easy case. The rules that find real bugs on a mature codebase encode *structure*. The missing-`return` defect from [[Authentication-Bypass-Chain-Discovery]] is a good example — an Express middleware that emits a 403 and then calls `next()` anyway:

```javascript
// VULNERABLE — no return; next() runs for unauthorised callers too
function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    res.status(403).json({ error: 'forbidden' });
  }
  next();
}
```

```yaml
rules:
  - id: express-guard-missing-return
    message: >-
      A response is emitted inside an authorisation check but execution is not
      terminated, so the protected handler still runs. Add `return` before the
      response call, or return next() explicitly.
    languages: [javascript, typescript]
    severity: ERROR
    patterns:
      - pattern-inside: |
          function $F($REQ, $RES, $NEXT) { ... }
      - pattern: |
          if (...) { ... $RES.status($CODE).$SEND(...); ... }
      - pattern-not: |
          if (...) { ... return $RES.status($CODE).$SEND(...); ... }
      - metavariable-regex:
          metavariable: $CODE
          regex: ^(401|403)$
    metadata:
      cwe: "CWE-670: Always-Incorrect Control Flow Implementation"
      confidence: MEDIUM
```

`pattern-inside` scopes the match to middleware-shaped functions; `pattern-not` subtracts the correct form. That pair — assert the shape, subtract the correct variant — is the workhorse combination for structural rules.

A third worth having in any PHP engagement, encoding the comparison defect:

```yaml
rules:
  - id: php-loose-comparison-of-secret
    message: >-
      A secret or digest is compared with a loose or non-constant-time operator.
      Use hash_equals() for any comparison of authentication material.
    languages: [php]
    severity: WARNING
    patterns:
      - pattern-either:
          - pattern: $A == $B
          - pattern: $A === $B
          - pattern: strcmp($A, $B) == 0
      - metavariable-regex:
          metavariable: $A
          regex: (?i).*(token|hash|secret|signature|sig|otp|password|passwd|hmac|digest).*
      - pattern-not: hash_equals(...)
    fix: hash_equals($A, $B)
    metadata:
      cwe: "CWE-697: Incorrect Comparison"
```

The `fix:` key is documented as supplying an autofix, applied when Semgrep is run with `--autofix`. Offer it in remediation; never run it against a client repository yourself.

### The CodeQL equivalent

CodeQL's model is different: you describe sources and sinks as *predicates over a database of program facts*, and the engine computes flow between them. From GitHub's path-query documentation, the template for a query that reports a full flow path is:

```text
/**
 * ...
 * @kind path-problem
 * ...
 */

import <language>
// For some languages import the data flow library

module Flow = DataFlow::Global<MyConfiguration>;
import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "<message>"
```

Three requirements from that documentation: the metadata must include **`@kind path-problem`** so results render as paths; you define a module implementing **`DataFlow::ConfigSig`** with **`isSource(DataFlow::Node source)`** and **`isSink(DataFlow::Node source)`** predicates; and the `select` clause takes **four columns** — element, source, sink, message. Use `DataFlow::Global<...>` for exact value flow or `TaintTracking::Global<...>` when transformations should preserve taint (string concatenation, formatting, encoding).

GitHub's JavaScript data-flow guide gives this worked configuration verbatim:

```text
module CommandLineFileNameConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    DataFlow::globalVarRef("process").getAPropertyRead("argv").getAPropertyRead() = source
  }

  predicate isSink(DataFlow::Node sink) {
    DataFlow::moduleMember("fs", "readFile").getACall().getArgument(0) = sink
  }
}

module CommandLineFileNameFlow = TaintTracking::Global<CommandLineFileNameConfig>;
```

Adapting that shape to the sink you actually care about — request data reaching `child_process.exec` — gives a query in the same idiom:

```text
/**
 * @name Request data flows to command execution
 * @description User-controlled input reaching child_process.exec allows OS command injection.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @id js/custom/request-to-exec
 * @tags security external/cwe/cwe-078
 */

import javascript
import semmle.javascript.security.dataflow.CommandInjectionCustomizations

module ReqToExecConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    source instanceof RemoteFlowSource
  }

  predicate isSink(DataFlow::Node sink) {
    DataFlow::moduleMember("child_process", "exec").getACall().getArgument(0) = sink
    or
    DataFlow::moduleMember("child_process", "execSync").getACall().getArgument(0) = sink
  }
}

module ReqToExecFlow = TaintTracking::Global<ReqToExecConfig>;
import ReqToExecFlow::PathGraph

from ReqToExecFlow::PathNode source, ReqToExecFlow::PathNode sink
where ReqToExecFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Command executed with data from $@.", source.getNode(), "a user-controlled source"
```

`RemoteFlowSource` is the standard library's abstraction for attacker-controlled input, which is why importing the security library beats hand-rolling a source predicate: it already models Express, Koa, Hapi, HTTP servers, and more, and it keeps working as the library is updated.

Compile and run, per the documentation:

```bash
# quoted from GitHub's CodeQL documentation — NOT executed on this machine
codeql query compile ./queries/req-to-exec.ql
codeql database analyze ./app-db ./queries/req-to-exec.ql \
  --format=sarif-latest --output=results.sarif
codeql database analyze ./app-db --format=csv --output=results.csv
```

---

## Key Flags and Features

### Semgrep rule fields

| Field | Purpose |
|---|---|
| `id` | Unique rule identifier; appears in output and in suppression comments. |
| `message` | What the finding means and what to do about it. Written for the developer who will read it, not for you. |
| `languages` | Target languages; drives which parser is used. |
| `severity` | `INFO`, `WARNING` or `ERROR`. |
| `pattern` / `patterns` / `pattern-either` | Single pattern, logical AND, logical OR. |
| `pattern-not` | Subtract matches — the primary false-positive control. |
| `pattern-inside` / `pattern-not-inside` | Constrain the enclosing context, e.g. only inside a particular function shape. |
| `metavariable-regex` | Constrain a captured metavariable with a PCRE. |
| `metavariable-pattern` | Apply a further language-aware pattern to a captured metavariable. |
| `focus-metavariable` | Report the range of the named metavariable rather than the whole match. |
| `fix` | Autofix replacement, applied with `--autofix`. |
| `metadata` | CWE, OWASP, confidence, references — carried into SARIF output. |
| `mode: taint` | Switches the rule to data-flow mode. |
| `pattern-sources` / `pattern-sinks` / `pattern-sanitizers` | Taint-mode operators; sources are required, the others optional. |
| `pattern-propagators` | Taint-mode operator documented as a Pro feature, with `from`, `to` and `by-side-effect` sub-keys. |

### CodeQL query elements

| Element | Purpose |
|---|---|
| `@kind path-problem` | Required for results to render as a source-to-sink path. |
| `@id`, `@name`, `@description` | Identity and human-readable framing. |
| `@problem.severity`, `@security-severity` | Severity for the results view and for code-scanning gates. |
| `DataFlow::ConfigSig` module | Where `isSource` and `isSink` are defined. |
| `isAdditionalFlowStep` | Optional predicate to model flow the library does not know about. |
| `isBarrier` | Sanitiser modelling — the CodeQL analogue of `pattern-sanitizers`. |
| `DataFlow::Global<C>` | Exact value flow. |
| `TaintTracking::Global<C>` | Flow that survives transformation. |
| `Flow::PathGraph` | Import that supplies the path columns. |
| `select` (four columns) | Element, source, sink, message — required for `path-problem`. |

---

## Where It Fits

Rule authoring sits in the middle of the review, never at the start and never alone.

- **Before it**, you must already have read enough code to know what a source looks like in *this* application. Frameworks introduce their own input helpers, and a rule whose source list does not include them will find nothing while the codebase is full of bugs. [[Framework-Specific-Review]] is the prerequisite.
- **Alongside it**, the language taxonomies supply the sink lists you encode: [[PHP-Sink-Taxonomy]], [[Java-Sink-Taxonomy]], [[Node-JS-Sink-Taxonomy]], [[DotNet-Sink-Taxonomy]], [[Python-Sink-Taxonomy]].
- **After it**, every hit is a candidate, not a finding. Confirming exploitability is manual work using [[Source-to-Sink-Taint-Tracing]], and building a chain is [[Authentication-Bypass-Chain-Discovery]].
- **In the deliverable**, the rules ship with the report. A client who receives the rule that found their bug can wire it into CI and prevent the class from returning; a client who receives only the bug will see it again next quarter.
- **In CI**, per Semgrep's documentation, `--error` makes findings exit non-zero and `--baseline-commit` limits reporting to code changed since a given commit — the flag that makes adoption viable on a legacy codebase, because it gates new code without demanding the backlog be fixed first.

Compared with the alternatives: `ripgrep` is faster to write and cannot see structure; a linter enforces style not security; a commercial SAST product ships more rules and less transparency. The custom rule wins on precision because you wrote it against the application in front of you.

---

## Security Considerations

- **Uploading source code is data egress.** Semgrep and CodeQL both offer hosted modes that transmit code or analysis artefacts off the machine. On a client engagement that requires explicit permission. Run locally, or in the container form, unless the contract says otherwise. The same applies to publishing a rule to a public registry: a rule can encode enough of a client's internal API surface to identify them.
- **Rules are code and they execute.** Running a third-party ruleset runs someone else's logic over your client's source. Read rules from untrusted sources before running them, and pin the ruleset version rather than using an auto-updating configuration on an engagement.
- **A CodeQL database build compiles the project.** `codeql database create --command=...` runs the project's build, which runs its build scripts, which can be arbitrary code. Build client projects in a container or a disposable VM, never on your primary workstation.
- **Never run autofix against a client repository.** `--autofix` modifies source. Supply the `fix:` key so the client can apply it under their own review process.
- **Findings are sensitive.** A SARIF file from a client codebase is a list of that client's exploitable code paths. Treat it as engagement material: encrypt it at rest, keep it inside agreed storage, destroy it at close.
- **Do not over-claim.** A rule hit is evidence that a pattern matched, not that a vulnerability exists. Reporting unconfirmed matches as vulnerabilities damages the report's credibility and buries the findings that are real.
- **A rule that is disabled protects nothing.** Tune for precision. A noisy rule handed to a client will be suppressed, and the suppression will outlive the engagement.

---

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| Rule matches nothing on code you know is vulnerable | The pattern is over-specified. Strip it to a single bare call (`include $X;`), confirm it matches, then add constraints one at a time. |
| Rule matches nothing after adding `metavariable-regex` | The regex is anchored or case-sensitive against a value that does not look how you assumed. Print the metavariable's binding by simplifying the rule first. |
| Taint rule finds nothing while the syntactic rule finds plenty | The source is not modelled. Framework input helpers (`$request->input()`, `req.body`, `request.args.get`) are not superglobals; add them to `pattern-sources` explicitly. |
| Taint stops at a helper function | Flow crosses a boundary the engine does not model — a callback, dynamic dispatch, an ORM, a serialisation round-trip. Model it with a propagator, split the rule into two, or trace that segment by hand. |
| Everything is reported, including correct code | No sanitisers declared. Add the codebase's actual validation functions to `pattern-sanitizers` (Semgrep) or `isBarrier` (CodeQL). |
| Semgrep errors on the rule file | Run `semgrep --validate --config <file>`; the usual cause is a YAML indentation error or an operator used outside `patterns`/`pattern-either`. |
| Multi-line pattern behaves unexpectedly | The `|` block scalar preserves indentation, and Semgrep matches structure, not text. Ensure the pattern is valid code in the target language on its own. |
| CodeQL database creation fails | The build command did not compile anything the extractor could observe. Run the build standalone first; for Java confirm the `--command` actually reaches `javac`. |
| CodeQL query will not compile | Library version mismatch between the query pack and the database. Check the query pack's declared dependency against the CLI bundle version. |
| CodeQL query compiles but returns no results | `isSource` and `isSink` are individually empty. Test each predicate as its own `from ... select ...` query before wiring them into a configuration. |
| Analysis is unbearably slow | Scope it: analyse one directory, restrict languages, and in CI use `--baseline-commit` (Semgrep) so only changed code is analysed. |
| Findings differ between two runs of the same rule | Different ruleset version, different files in scope (`.semgrepignore`, `.gitignore` interactions), or a different tool version. Pin all three. |

---

## References

- [Semgrep documentation](https://semgrep.dev/docs/) — the source of the rule syntax quoted in this note.
- [Semgrep — Pattern syntax](https://semgrep.dev/docs/writing-rules/pattern-syntax) — ellipsis, metavariables, `metavariable-regex`, `pattern-inside`.
- [Semgrep — Taint mode](https://semgrep.dev/docs/writing-rules/data-flow/taint-mode) — `mode: taint`, `pattern-sources`, `pattern-sinks`, `pattern-sanitizers`, `pattern-propagators`.
- [Semgrep — Rule syntax reference](https://semgrep.dev/docs/writing-rules/rule-syntax) — required fields and the full operator list.
- [Semgrep Playground](https://semgrep.dev/playground) — browser-based rule testing, useful precisely because the CLI is not installed here; remember that pasting client code into it is data egress.
- [Semgrep Registry](https://semgrep.dev/r) — community rules, worth reading as worked examples.
- [CodeQL documentation](https://codeql.github.com/docs/) — CLI, language guides and library reference.
- [CodeQL — Creating path queries](https://codeql.github.com/docs/writing-codeql-queries/creating-path-queries/) — the `@kind path-problem` template quoted above.
- [CodeQL — Analyzing data flow in JavaScript and TypeScript](https://codeql.github.com/docs/codeql-language-guides/analyzing-data-flow-in-javascript-and-typescript/) — the `DataFlow::ConfigSig` example quoted above.
- [github/codeql repository](https://github.com/github/codeql) — the standard query libraries, including `RemoteFlowSource`.
- [SARIF specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) — OASIS standard; the common output format for both tools.
- [CWE-98: Improper Control of Filename for Include/Require Statement in PHP Program](https://cwe.mitre.org/data/definitions/98.html)
- [CWE-078: Improper Neutralization of Special Elements used in an OS Command](https://cwe.mitre.org/data/definitions/78.html)
- [CWE-670: Always-Incorrect Control Flow Implementation](https://cwe.mitre.org/data/definitions/670.html)

---

## Related

- [[Source-Code-Review-Methodology]] — the review this tooling accelerates rather than replaces.
- [[Source-to-Sink-Taint-Tracing]] — the manual analysis a taint rule automates, and the way every hit gets confirmed.
- [[PHP-Sink-Taxonomy]] — the PHP sinks to encode in `pattern-sinks`.
- [[Java-Sink-Taxonomy]] — Java sinks and the CodeQL libraries that already model them.
- [[Node-JS-Sink-Taxonomy]] — Node sinks, and the `RemoteFlowSource` coverage for Express and friends.
- [[DotNet-Sink-Taxonomy]] — .NET sinks, where a CodeQL database build needs a working MSBuild.
- [[Python-Sink-Taxonomy]] — Python sinks, and the framework input helpers a taint rule must declare as sources.
- [[Framework-Specific-Review]] — the framework knowledge without which your source list is wrong.
- [[Authentication-Bypass-Chain-Discovery]] — the structural defects worth encoding as rules, such as the missing-`return` guard.
- [[Dependency-and-SCA-Review]] — writing a rule that finds calls into a specific vulnerable dependency function.
- [[Patch-Diffing]] — turning a vendor's fix into a rule that finds the same mistake everywhere else.
- [[Git-History-Secret-Mining]] — custom detector rules for house credential formats the stock rulesets miss.

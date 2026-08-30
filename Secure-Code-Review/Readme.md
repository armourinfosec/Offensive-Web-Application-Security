# Secure Code Review & White-Box Analysis

This final module teaches the white-box discipline that underpins OSWE-style work: reading application source, tracing untrusted input from source to sink, and chaining the bugs you find into a single authentication-bypass-to-RCE exploit.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Every preceding module in this course teaches an attack you can attempt from outside. This one changes the vantage point. With source in hand you stop guessing what the application does with your input and start reading it — every route, including the forgotten ones; every validator, including the bypassable ones; every dangerous call, including the ones no crawler will ever reach. The governing rule is simple and never changes: *follow the user input*. A vulnerability is untrusted data (a **source**) reaching a dangerous operation (a **sink**) without adequate sanitisation on the path between them.

The module is the **OSWE anchor** of the course. The exam is not "find a bug" — it is "find a foothold, find a privileged sink, and write one script that goes from unauthenticated to code execution against a fresh target". [[Source-Code-Review-Methodology]] lays out that whole arc: fingerprint the stack, map routes to controllers, enumerate sources and sinks, trace taint in both directions, review authentication and authorisation flows line by line, then assemble the chain and script it end to end. It also supplies the first-pass grep patterns for PHP, Java, Python, Node.js and .NET, and positions SAST tooling correctly — Semgrep and CodeQL surface candidates, the IDE and your own reading confirm reachability.

The rest of the module builds that arc out in depth. [[Source-to-Sink-Taint-Tracing]] turns the methodology's tracing loop into an explicit procedure — where taint originates, how it propagates, which sanitisers genuinely break it, how framework request-binding hides the source, backward tracing from the sink, and a taint ledger that survives a break in the session. Five per-language sink taxonomies group each stack's dangerous operations by outcome and name the exact argument that must stay untainted: [[PHP-Sink-Taxonomy]] (stream wrappers, variable functions, type juggling, magic methods), [[Java-Sink-Taxonomy]] (the shell boundary, JNDI, deserialization, unsafe XML defaults, expression evaluation), [[Python-Sink-Taxonomy]] (`eval`/`exec`, the pickle family, `yaml.load`, `shell=True`, Jinja2, archive extraction), [[Node-JS-Sink-Taxonomy]] (`child_process`, dynamic `require`, prototype-polluting merges, template compilation) and [[DotNet-Sink-Taxonomy]] (the dangerous formatter family, type-resolving JSON, `ObjectDataProvider`, ViewState). [[Framework-Specific-Review]] then covers what actually changes when the codebase is Laravel, Spring, Express or ASP.NET Core — where authorization is declared, where request data is bound to models, and therefore where mass assignment lives.

[[Authentication-Bypass-Chain-Discovery]] is the module's OSWE centrepiece: six recurring bypass patterns (ordering bugs, missing termination after a failed check, comparison semantics, default-deny that defaults allow, client-supplied identity, the second front door), a guard-matrix reading procedure, the arithmetic of chaining severity, and a worked chain scripted end to end. Around it sit the supporting disciplines — [[Static-Analysis-Rule-Authoring]] for generalising one hand-found sink into an exhaustive sweep, [[Dependency-and-SCA-Review]] for separating vulnerable code you can actually reach from the much larger set you merely ship, [[Git-History-Secret-Mining]] for the credentials and deleted code a repository still holds after they were removed, and [[Patch-Diffing]] for reading a vendor's fix backwards into the bug it describes.

You should arrive here having worked through the injection, deserialisation, file-handling, authentication and cryptography modules — the methodology assumes you already recognise the vulnerability classes and only need to learn how to find them in code.

## Learning Objectives

By the end of this module you will be able to:

- Adopt a white-box mindset and stop testing an application as a black box once source is available.
- Fingerprint an unfamiliar codebase's language, framework, ORM and dependency set within minutes.
- Map every route to its handling code, including endpoints not reachable from the UI.
- Enumerate sources (parameters, headers, cookies, bodies, uploads, deserialised blobs, second-order database values) and sinks (query execution, command execution, file operations, deserialisation, template rendering, redirects, XML and LDAP parsers).
- Trace tainted data forward from a source and backward from a sink, and judge whether the sanitisation in between is bypassable.
- Apply the language-specific grep patterns for PHP, Java, Python, Node.js and .NET as a fast first pass.
- Review authentication, session and authorisation logic for loose comparison, missing termination after a failed check, predictable tokens, mass assignment and absent ownership checks.
- Chain a foothold into privileged functionality and then into code execution.
- Drive Semgrep and CodeQL as candidate generators and triage their output without drowning in false positives, and write your own rules when the stock rulesets miss the pattern you found by hand.
- Separate a shipped vulnerable dependency from a reachable one, and prioritise SCA output on that basis rather than on CVSS.
- Recover secrets, keys and deleted code from a repository's history, including objects no branch still references.
- Reconstruct a vulnerability, its preconditions and its triggering request from a vendor patch diff.
- Keep a review log and produce a single parameterised, repeatable exploit script.

## Topics Covered

This module contains **14 notes**.

| Note | Topic |
| --- | --- |
| [[Source-Code-Review-Methodology]] | The complete white-box review workflow — black-box versus white-box mindset, stack fingerprinting and route mapping, source/sink/trust-boundary enumeration, the source-to-sink tracing loop, dangerous-sink grep patterns for PHP, Java, Python, Node.js and .NET, auth and authz logic review (loose comparison, missing `return` after a failed check, predictable tokens, mass assignment, IDOR), building the auth-bypass-to-RCE chain, tooling (ripgrep, Semgrep including a minimal taint rule, CodeQL, IDE navigation), and note-taking with a worked end-to-end exploit script skeleton. |
| [[Source-to-Sink-Taint-Tracing]] | Taint tracing as an explicit procedure — sources, propagation, which sanitisers actually break the taint, framework binding that hides the source, the three passes in order, the backward-tracing algorithm, the taint ledger, a worked backward trace, what to do when the trace dies, and turning a minimal proof into a script. |
| [[PHP-Sink-Taxonomy]] | PHP's dangerous operations by outcome — stream wrappers that turn one sink into many, variable functions, type juggling as a comparison sink, magic methods, command execution, `eval`, file inclusion, file read/write, `unserialize`, SQL, SSRF-capable fetchers, and template evaluation — each with the tainted argument named and the safe alternative beside it. |
| [[Debugging-a-Running-Application]] | Debugging as a review technique — stepping through a running target to confirm which branch ran and what a value held at the sink, across Xdebug, Node Inspector, JDWP, debugpy and dnSpy — and debugging as an attack surface: exposed debug ports (9003/9229/8000/5678) and framework debug consoles (Werkzeug, `web-console`) as unauthenticated RCE. |
| [[Java-Sink-Taxonomy]] | Java by outcome — why the shell boundary decides the bug class, unsafe parser defaults as sinks in their own right, `Runtime.exec`/`ProcessBuilder`, reflection and dynamic class loading, JNDI lookups, deserialization, XML parsers, expression-language evaluation, and JDBC/JPA string concatenation. |
| [[Python-Sink-Taxonomy]] | Python's paths from input to execution — `eval`/`exec`/`compile`, the pickle family, `yaml.load`, `subprocess` with `shell=True` and `os.system`, Jinja2 rendering of user-supplied templates, archive extraction, path handling, and SQL/XML/outbound requests. |
| [[Node-JS-Sink-Taxonomy]] | Node.js first-pass greps — the `child_process` family, code evaluation, dynamic module loading, prototype-pollution-prone merges, path handling, template engines, and the deserialization libraries, each vulnerable pattern set beside its safe form. |
| [[DotNet-Sink-Taxonomy]] | .NET sinks — the dangerous formatter family, type-resolving JSON, the `ObjectDataProvider` and XAML gadget surface, `DataSet`/`DataTable`, `Process.Start`, XML parser defaults, runtime Razor and expression evaluation, ViewState handling, and data-access/path patterns. |
| [[Framework-Specific-Review]] | What changes per framework — Laravel, Spring (Boot and Security), Express and ASP.NET Core: where authorization is declared, where request data is bound to models, where mass assignment therefore happens, and the framework-specific misconfigurations worth grepping before reading business logic. |
| [[Authentication-Bypass-Chain-Discovery]] | Six recurring auth-bypass patterns, a five-step reading procedure (guard matrix, session-creation sites, comparison operators around secrets, token generators, reset and SSO flows), the arithmetic of chaining severity, a worked chain, and how to script it. |
| [[Static-Analysis-Rule-Authoring]] | Writing your own rules — Semgrep versus CodeQL, a first syntactic Semgrep rule, where syntactic matching runs out and taint mode takes over, a rule for a structural bug rather than a sink, the CodeQL equivalent, and reference tables of Semgrep rule fields and CodeQL query elements. Neither tool is installed on this machine; commands are cited from project documentation. |
| [[Dependency-and-SCA-Review]] | Manifest versus lockfile, direct versus transitive, how advisory databases over-report, resolving the actual tree, SBOM generation, running each ecosystem's own auditor, reading the lockfile for what tools miss, package trust properties, reachability analysis (worked through Log4Shell), and prioritising the output. |
| [[Git-History-Secret-Mining]] | Why deletion is a new tree rather than an erasure, how unreachable objects survive rewrites, remote-side persistence, and the sweep itself — full clone, pickaxe search, deletion enumeration, unreachable-object scan, dedicated scanners, and mining deleted code rather than only secrets. |
| [[Patch-Diffing]] | Reading a fix backwards into the bug — what a security fix looks like in a diff, where to get both versions, silent patches, reducing the diff to something readable, ranking hunks, reading the added check in context, mapping the sink back to a reachable entry point, and reconstructing the triggering request. |

## Practical Labs

> [!note] Hands-on labs
> [[Lab-Secure-Code-Review-Walkthrough]] is this module's guided lab: a self-hosted PHP report portal reviewed end to end from route map to exploitable chain. Alongside it, [[Authentication-Bypass-Chain-Discovery]] and [[Patch-Diffing]] each carry a worked chain you can follow start to finish. The right practice targets already exist in the course: the PHP open-source applications under the vulnerable application catalogue — Employee-Leaves-Management-System(ELMS), Gym-Management-System, Student-Management-System(SMS) and User-Registration-and-User-Management — are small enough to read end to end and messy enough to contain real chains. Work each one the same way: clone it, map every route, list sources and sinks, run the grep pass, then trace three candidates properly and discard the false positives. Escalate to a full chain by pairing a login flaw from [[Authentication-Bypass-SQL-Injection]] with a privileged sink such as [[File-Upload-Vulnerabilities]] or [[Insecure-Deserialization-Chains]], and finish by writing one script that runs unauthenticated to shell against a freshly reset instance. [[XSS-Vulnerable-Code-Analysis]] is a good warm-up in reading a single sink in context.

## Best Practices

- Read the code, do not skim the scanner output — SAST tells you where to look, it never tells you what is exploitable.
- Map before you hunt; a route inventory and a source/sink list turn a large codebase into a bounded search.
- Trace in both directions: forward from an interesting parameter, backward from every dangerous call. The two passes catch different bugs.
- Treat any check you can satisfy as no check at all, and record the exact conditions you had to meet — you will need them verbatim in the final script.
- Look hardest at trust boundaries: middleware that is registered on some routes only, validators applied inconsistently, and data re-read from the database after it was once user input.
- Prove each link of the chain in isolation before stitching them together; a chain debugged as a whole is a chain you cannot debug.
- Keep a running log of file and line for every candidate with a one-line reason — the review is worthless if you cannot reconstruct why you flagged something a day later.
- Write the exploit as a parameterised, idempotent script against a fresh target, not as a sequence of hand-repeated proxy requests.
- Time-box false-positive triage; when a candidate resists confirmation, note it and move on rather than sinking the session into it.

## Security Considerations

> [!warning] Source access is a privileged trust
> A code review gives you the application's entire logic, its configuration, and frequently its secrets. That access is granted under contract for a defined purpose. Copying a client repository outside agreed storage, retaining it after the engagement, or pasting proprietary source into third-party analysis services are all breaches independent of anything you find.

- Scan the repository and its git history for hardcoded credentials, API keys and private keys — these are real findings, and they must be reported through a channel that does not further expose them.
- Never test a discovered chain against production because the code says it will work; confirm on an authorised instance and confirm the target scope first.
- Uploading source to hosted SAST or AI services is data egress; verify it is permitted before running anything that leaves the local machine.
- Delete client source, databases and any recovered secrets at engagement close, and say so in the report.
- Report defensively as well as offensively: parameterised queries and ORM binding rather than concatenation, strict comparison and constant-time checks for secrets, allow-list validation at the trust boundary, safe deserialisation (or none on untrusted input), sandboxed or escaped template rendering, explicit authorisation checks on every sensitive route, and CSPRNG-generated tokens. Recommending SAST in CI is only useful alongside rules the team will actually maintain.
- Handle any exploit script you write as sensitive material — it is a working weapon against the client's application.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Codebase feels too large to start | Skip the code and build the route map first; almost everything unreachable from a route is out of scope for a first pass. |
| Grep pass returns thousands of hits | The patterns are finding sinks, not vulnerabilities — filter to sinks whose arguments are not literals, then trace only those. |
| Cannot tell whether a variable is tainted | Trace backward from the sink instead of forward from the source; the assignment chain is usually shorter in that direction. |
| Semgrep or CodeQL reports nothing on an app you know is vulnerable | Wrong ruleset or the framework's own input helpers are not modelled as sources; write a custom taint rule naming the real source function. |
| A framework helper hides where input arrives | Open the framework source; request-binding and mass-assignment helpers are frequent, invisible sources. |
| The bug is confirmed in code but the PoC does not fire | A check earlier in the path is still unsatisfied — re-read the route's middleware and any early `return`/`exit`, and log the server-side error. |
| Exploit works once and then fails | The chain mutated state (a consumed token, an uploaded file, a changed role); make the script idempotent and test against a reset instance. |
| Second-order behaviour is unexplained | Input stored earlier is being re-read as trusted; trace database reads as sources, not just request parameters. |
| Auth logic looks correct but is bypassable in practice | Look for loose comparison and type juggling, missing termination after a failed check, and routes that never invoke the guard at all. |
| No obvious single bug reaches RCE | That is normal — stop looking for one bug and look for a foothold that unlocks a stronger sink behind authentication. |

## References

- [OWASP Code Review Guide](https://owasp.org/www-project-code-review-guide/)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [Semgrep documentation — taint mode](https://semgrep.dev/docs/writing-rules/data-flow/taint-mode)
- [CodeQL documentation](https://codeql.github.com/docs/)
- [ripgrep user guide](https://github.com/BurntSushi/ripgrep/blob/master/GUIDE.md)
- [OffSec — WEB-300 / OSWE course syllabus](https://www.offsec.com/courses/web-300/)

## Related Notes

- [[Source-Code-Review-Methodology]] — the methodology note this module is built around.
- [[Methodology/Readme|Methodology]] — the black-box testing process this white-box approach complements.
- [[Identify-Application-Entry-Points]] — entry-point mapping, the external counterpart to route mapping in source.
- [[Insecure-Deserialization-Chains]] — the gadget-chain construction most often reached at the end of a review.
- SQL-Injection — the most common source-to-sink pattern found in code.
- [[Server-Side-Template-Injection(SSTI)]] — a rendering sink that reads as harmless until traced.
- [[JSON-Web-Tokens(JWT)]] — verification logic that repays line-by-line reading.
- [[File-Upload-Vulnerabilities]] — the privileged sink that most often completes a chain.
- [[Web-Application-Fundamentals/Checklist|Checklist]] — coverage checklist to reconcile against your review log.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[Crypto-and-Configuration/Readme|16. Cryptography & Configuration]]
- **Home:** [[Readme|Course Home]]

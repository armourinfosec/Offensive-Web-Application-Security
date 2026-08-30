# Flashcards — Tooling and Methodology

Recall drills for the working half of the craft — what each Burp Suite component does, the reconnaissance chain, the OWASP Web Security Testing Guide phases, the command-line tools actually installed for this course, and report structure and risk rating — as single-line cards for the Obsidian spaced-repetition plugin.

Burp component descriptions follow PortSwigger's documentation because Burp Suite is not installed on this course's authoring host; the WSTG phase list follows the stable OWASP guide; the command-line flags were read from the tools installed here. Sources are cited in [[Flashcards/Readme|the Flashcards Readme]].

## Burp Suite components

What does Burp Proxy do?::Acts as an intercepting web proxy operating as a man in the middle, so traffic between the browser and the target can be examined and modified.
What does Burp Repeater do?::Lets you manually manipulate and resend an individual message repeatedly to study how the response changes.
What does Burp Intruder do?::Carries out automated customised attacks, driving payload sets into marked positions in a request.
What does Burp Sequencer do?::Analyses the quality of randomness in session tokens or other important data values.
What does Burp Decoder do?::Performs manual or automated decoding and encoding of application data.
What does Burp Comparer do?::Performs a visual comparison between two pieces of data, such as a pair of HTTP messages.
What does Burp Collaborator do?::Provides an out-of-band channel for identifying vulnerabilities whose only observable effect is an outbound request from the target.
What does Burp DOM Invader do?::Assists in finding DOM-based cross-site scripting from inside Burp's browser.
What does Burp Organizer do?::Stores and annotates HTTP messages so they can be set aside and investigated later.
What does Burp Logger do?::Records and lets you analyse the HTTP traffic that Burp Suite generates.
Which Burp component analyses whether input reaches potentially unsafe APIs?::Infiltrator, which instruments the target application itself.
Which Burp component generates a clickjacking proof of concept?::Clickbandit.
Why must this course's Burp cards be treated as documentation-derived?::Burp Suite is not installed on the authoring host, so the component behaviour is quoted from PortSwigger's documentation rather than observed — confirm menu paths against your own installation.

## The reconnaissance chain

What is the first question reconnaissance answers?::What is actually in scope and reachable — the set of hosts, subdomains and services the engagement is authorised to touch.
Which passive source enumerates subdomains without touching the target?::Certificate transparency logs, which record every certificate issued for a domain.
Which two files at the web root disclose structure for free?::The robots exclusion file, whose disallow entries name paths the owner wants hidden, and the sitemap, which enumerates content directly.
Which RFC defines the security contact file, and where does it live?::RFC 9116 defines the security text file, served under the well-known directory.
What is content discovery, and which installed tool performs it here?::Brute-forcing paths and filenames against the target; ffuf, at version 1.5.0-dev on this host, is the tool used.
Which ffuf flag defines the wordlist and which marks the injection point?::The wordlist flag names the file, and the literal FUZZ keyword in the URL marks where each word is substituted.
Which ffuf flags control what is reported?::Match flags for status code, and filter flags for status, size or word count — plus automatic calibration, which learns the target's soft-404 response and filters it.
Which ffuf flag routes traffic through an intercepting proxy?::The proxy flag, which accepts an HTTP or SOCKS5 proxy URL.
Which installed tool discovers hidden request parameters, and how does it decide?::arjun — it submits large chunks of candidate parameter names and keeps the ones whose presence changes the response, with methods for GET, POST, XML and JSON.
Which arjun mode finds parameter names without sending traffic to the target?::Its passive mode, which harvests names from archive and threat-intelligence sources.
Which installed tool replaces Burp Proxy for interception on this host?::mitmproxy, at version 12.2.3, in its interactive, scripted or web forms.
What must be installed in the browser before mitmproxy can read HTTPS?::Its generated certificate authority certificate, trusted in the browser's own store — the same trust decision that makes interception possible at all.
Which installed tool speaks WebSocket from the command line?::wscat, at version 6.1.0, which opens an interactive client against a WebSocket URL.
Why is technology fingerprinting worth doing before any attack?::It selects the payload grammar — the template engine, the database dialect, the serialization format and the framework's routing all determine which attacks are even applicable.

## Methodology and the WSTG

Name the WSTG test categories 4.1 to 4.6.::Information Gathering, Configuration and Deployment Management Testing, Identity Management Testing, Authentication Testing, Authorization Testing, and Session Management Testing.
Name the WSTG test categories 4.7 to 4.12.::Input Validation Testing, Testing for Error Handling, Testing for Weak Cryptography, Business Logic Testing, Client-side Testing, and API Testing.
Which WSTG category covers injection and cross-site scripting?::4.7 Input Validation Testing.
Which WSTG category covers direct object references and privilege escalation?::4.5 Authorization Testing.
Which WSTG category was added to reflect modern architectures?::4.12 API Testing.
How do the OWASP Top Ten, the WSTG and the ASVS differ in purpose?::The Top Ten raises awareness of risk categories, the WSTG is the testing methodology, and the ASVS is the verifiable requirements standard you assess an application against.
Why does an authenticated test need at least two accounts per role?::Horizontal access control can only be proved by attempting one user's object as another user of the same privilege level.
What is the single most common cause of a missed finding in a time-boxed test?::Incomplete mapping — an endpoint, parameter or role never exercised cannot be tested, which is why content and parameter discovery precede attack work.
Why is a documented, repeatable methodology a security control in itself?::It makes coverage auditable, so the client knows what was and was not tested, and a later retest measures the same surface.

## Risk rating and reporting

Which eight base metrics make up CVSS v3.1?::Attack Vector, Attack Complexity, Privileges Required, User Interaction, Scope, Confidentiality, Integrity, and Availability.
What are the CVSS v3.1 qualitative severity bands?::None at 0.0, Low from 0.1 to 3.9, Medium from 4.0 to 6.9, High from 7.0 to 8.9, and Critical from 9.0 to 10.0.
Why is a CVSS base score alone a poor risk rating for a client?::It deliberately excludes environment and context — exploitability in the client's actual deployment, the sensitivity of the data reached, and compensating controls all change real risk.
What are the mandatory parts of a finding?::A title naming the weakness, affected location, severity with justification, reproduction steps precise enough to replay, evidence, impact stated in business terms, and a specific remediation.
Why must reproduction steps include the full request?::A prose description is not replayable — the developer and the retester both need the exact method, path, headers and body that produced the result.
What belongs in an executive summary that does not belong in the findings?::The engagement's business meaning — overall posture, themes across findings, and what to do first — with no payloads and no tool output.
Why should a report state what was tested and not found?::Absence of a finding is information the client paid for, and it bounds the assurance the report provides so the reader does not infer coverage that never happened.
What is the difference between a finding's severity and its priority?::Severity describes the weakness, while priority is a scheduling decision that also weighs exploitability, exposure, blast radius, and the cost of the fix.
Why does every report need a retest clause?::A finding is only closed when the fix is verified against the same evidence — self-reported remediation frequently addresses the proof of concept rather than the weakness.
Which two ethical constraints belong in the scope section of every report?::Written authorisation for the tested scope, and the agreed handling and destruction terms for any data the test touched.

# Modern Web & API Attacks

This module covers the token- and federation-layer attacks that dominate modern web applications — JSON Web Tokens, OAuth 2.0 / OIDC / SAML single sign-on, serialized server-side state such as ASP.NET ViewState, and the build-time supply chain a web application leaks through its own front end.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Classic web testing assumes a server-side session: the browser holds an opaque identifier and the server holds the truth. Modern applications invert that. Authentication state travels *with the request* as a signed token — a JWT bearer token, an OIDC `id_token`, a SAML assertion, or a serialized ViewState blob — and the server reconstructs identity by verifying a signature. That shift moves the entire attack surface onto **key trust and signature verification**. If a tester can influence which key is used, whether verification happens at all, or which part of a signed document the application actually reads, authentication collapses without any cryptography being broken.

The notes here are organised around that idea. **[[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/Readme|JSON Web Tokens (JWT)]]** is the deepest sub-folder in the module — ten notes covering token anatomy, a cookie/session/JWT comparison, a locally-buildable PHP lab, and the full PortSwigger bypass series (unverified signature, `alg:none`, weak signing key, `jwk` injection, `jku` injection, `kid` path traversal). **[[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/Readme|OAuth, SAML & SSO Attacks]]** carries the federation half — nine notes: a hub holding the shared primer and the attack quick-reference, three OAuth attack notes (`redirect_uri` bypass, `state` CSRF and account linking, token leakage), one on OIDC `id_token` abuse, three SAML notes (signature wrapping, signature exclusion and comment injection, replay and `RelayState`), and a tooling note.

At the top level, [[ASP-NET-ViewState-Attacks]] handles the .NET flavour of the signature problem: a MAC'd, sometimes-encrypted serialized blob that becomes remote code execution once the `machineKey` leaks or the MAC is disabled. [[Modern-Web-and-API-Attacks/Dependency-Confusion|Dependency Confusion]] and [[CI-CD-Pipelines]] step outside the token layer to the build pipeline, but strictly from the tester's side of the wall — the internal package names, source maps, exposed `.git` directories, committed CI config and bundled secrets that a production web application publishes about its own build, discovered with nothing but HTTP requests.

> [!important] Course boundary — OAuth and SAML are split with the API course
> Federated identity is deliberately divided between two courses in this vault, by **where exploitation happens** rather than by protocol. Grant-type reference material — the request/response sequence for each flow, the PKCE derivation, the token-endpoint contract, discovery and JWKS — lives in OAuth 2.0 Flows and OpenID Connect, and the authorization-server side of OAuth abuse in OAuth 2.0 Attacks. **This module owns the browser-delivered half**: anything whose exploitation needs an attacker page, a victim session, a `Referer` header, a URL fragment or a cross-origin navigation. **SAML belongs entirely to this course** — it is XML-and-browser SSO with no API analogue.

**Not covered here:** WebSocket testing and mass assignment are *not* in this module and are not forthcoming here — they receive their protocol-level treatment in [[API-Security-and-Advanced-API-Exploitation/Readme|API Security & Advanced API Exploitation]] (WebSockets-in-APIs, Mass-Assignment, and the REST/SOAP/gRPC material). GraphQL is the one partial exception: [[GraphQL-Security-Testing]] lives here as a thin WSTG-citation note (it exists to give `WSTG-APIT-01`/`WSTG-APIT-99` a home in this course's methodology routing), but it deliberately points every exploitation mechanic back to the sibling course's [[API-Security-and-Advanced-API-Exploitation/GraphQL-Security/Readme|GraphQL Security]] sub-folder rather than duplicating it. Treat that course as the companion volume for anything API-shaped; this module owns the token and SSO layer that sits above it.

Before starting, you should be comfortable intercepting and replaying requests in Burp Suite, reading Base64URL and XML by eye, and reasoning about HTTP redirects. Familiarity with [[Session-Management/Session-Management|Session Management]] and [[Authentication-Testing]] makes the JWT and OAuth material land far better.

## Learning Objectives

By the end of this module you will be able to:

- Decompose a JWT into header, payload and signature, and identify which claim the application actually trusts for authorisation.
- Distinguish the six JWT bypass classes by root cause — no verification, `alg:none`, weak symmetric key, embedded `jwk`, remote `jku`, and `kid` path traversal — and pick the right test for an observed header.
- Forge and re-sign tokens using the Burp JWT Editor extension and command-line tooling, including hosting a malicious JWK Set on an exploit server.
- Map a live SSO chain end to end and test `redirect_uri` validation, `state` binding, `nonce` binding, scope handling and PKCE enforcement from the browser side.
- Build the attacker page that delivers an OAuth CSRF or a forced IdP-initiated login, and escalate it to account takeover through social-login linking.
- Decode both SAML HTTP-POST and HTTP-Redirect bindings by hand and test for XML Signature Wrapping, signature exclusion, comment injection, XXE, replay and `RelayState` abuse.
- Recognise an ASP.NET `__VIEWSTATE` blob, determine whether MAC and encryption are in force, and explain the path from a leaked `machineKey` to deserialization RCE.
- Reconstruct an application's dependency and build surface from its own published artefacts, and report an unclaimed internal package name without publishing anything.
- Write remediation guidance that targets key trust and signature verification rather than superficial input filtering.

## Topics Covered

This module contains **4 top-level notes** plus **2 sub-folders**.

| Note | Topic |
| --- | --- |
| [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/Readme\|JSON Web Tokens (JWT)]] | Sub-folder (10 notes) — JWT structure, algorithms, tooling, a self-hosted PHP lab, and the six-lab PortSwigger authentication-bypass series. |
| [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/Readme\|OAuth, SAML & SSO Attacks]] | Sub-folder (9 notes) — the browser-delivered half of federated identity: a hub with the shared primer, quick-reference table and testing workflow; OAuth `redirect_uri` bypass, `state` CSRF and account linking, and token leakage; OIDC `id_token` attacks; SAML signature wrapping, signature exclusion and comment injection, and replay/`RelayState` abuse; plus SSO testing tooling. |
| [[ASP-NET-ViewState-Attacks]] | How `__VIEWSTATE` is serialized with `LosFormatter`, what `enableViewStateMac` and `viewStateEncryptionMode` actually protect, and how a leaked or known `machineKey` turns into signed-gadget-chain RCE; includes ysoserial.net and padding-oracle usage plus detection and remediation. |
| [[Modern-Web-and-API-Attacks/Dependency-Confusion|Dependency Confusion]] | The supply-chain flaw where an internal package name is resolvable from a public registry — how a web tester discovers internal package names from source maps, bundles, error messages and exposed manifests; verifying an unclaimed name with a `404` instead of publishing; scoping and registry configuration as the fix. |
| [[CI-CD-Pipelines]] | The build pipeline as seen from *outside* — exposed `.git` directories, committed CI configuration, production source maps, secrets baked into client bundles, and unauthenticated build webhooks; what each artefact yields and how to report a live key rather than pivot with it. |
| [[GraphQL-Security-Testing]] | Thin WSTG-citation note resolving the `WSTG-APIT-01`/`WSTG-APIT-99` version collision (same case, renumbered between v4.2 and v5.0-dev) and mapping the nine WSTG check areas to the sibling API course's dedicated GraphQL-Security notes, rather than re-deriving the exploitation mechanics here. |

## Practical Labs

> [!note] Hands-on labs
> The JWT sub-folder is effectively a lab guide already: six of its notes are step-by-step walkthroughs of PortSwigger Web Security Academy JWT labs, and [[PHP-JWT-Vulnerability-Lab]] builds a deliberately weak Firebase `php-jwt` application locally so you can attack a token you issued yourself. Practise in this order — (1) build the PHP lab and crack your own HS256 secret, (2) work the PortSwigger series in root-cause order (unverified signature → `alg:none` → weak key → `jwk` → `jku` → `kid`), (3) move to the SSO folder, where the exercises live inside the attack notes: stand up the disposable identity provider from [[SSO-Testing-Tooling]], then work the hub's testing workflow — binding parameters first, destinations second, the credential itself last. Each SSO attack note ships a complete HTTP exchange and, where the attack is browser-delivered, a complete attacker page you can host. For SAML, confirm you can round-trip an unmodified message byte-perfectly with the `xmllint` and raw-DEFLATE recipes before attempting any wrapping attack. The course-wide [[Practical-Labs/Readme|Practical Labs]] collection adds two guided labs for this module — [[Lab-JWT-Algorithm-Confusion]] (RS256→HS256 key confusion against a token service you build) and [[Lab-Open-Redirect-to-OAuth-Theft]] (a self-hosted IdP/client/attacker triad where a redirect flaw becomes token theft) — plus the disposable targets DVWA-Lab-Setup and Vulnerable-Web-Applications-for-Penetration-Testing. It holds no ViewState-specific target yet.

## Best Practices

- **Read the header before you attack it.** The `alg`, `kid`, `jwk` and `jku` fields tell you which bypass class is even plausible; testing `jku` against an `HS256` token wastes a request.
- **Change one thing at a time.** The single most common lab failure is re-signing a token during an *unverified-signature* test — if the server never checks the signature, leave it byte-for-byte untouched.
- **Establish the authorisation baseline first.** Confirm that the privileged endpoint genuinely rejects your normal user before you start forging; otherwise a "successful" bypass proves nothing.
- **Prove impact with a claim the application acts on.** Flipping `sub`/`role` in the payload only matters if you then reach an admin-only function with it.
- **Map the whole SSO chain before touching it,** then work Burp with match-and-replace so you can strip `state` or mangle `redirect_uri` live without hand-editing every redirect in the chain.
- **Keep a decoded copy of every token and assertion** you touch — `base64 -d | xmllint --format -` for SAML, the JWT Editor tab for tokens — so the report can show before/after.
- **Record the exact preconditions** for each finding (key source, algorithm accepted, whether MAC/encryption was on). "JWT is vulnerable" is not a finding; "the server accepts a token whose verification key is supplied in the token's own `jwk` header" is.
- **Treat supply-chain findings as evidence, not exploits.** An unclaimed internal package name is proven by a registry `404`; publishing a proof-of-concept package puts code on machines outside your engagement and cannot be cleanly withdrawn.

## Security Considerations

> [!warning] Forged tokens are full authentication bypass — test only with authorisation
> Every technique in this module ends in impersonating another user, usually an administrator. Successful exploitation on a live system is an authentication bypass affecting real accounts, and the artefacts (forged tokens, hosted JWK Sets, tampered assertions, attacker-controlled IdPs) remain valid until they expire or keys rotate. Work only inside a signed scope, prefer disposable lab accounts over real ones, and never point a `jku`, `jwks_uri` or exploit-server URL at infrastructure you do not control.

- **SSO testing reaches beyond your scope.** Identity providers and social login platforms are third parties; confirm in writing which parties are in scope and stay on the relying-party side of the trust boundary wherever possible.
- **Never delete or modify real data to "prove" access.** The PortSwigger labs ask you to delete `carlos`; a production engagement asks you to screenshot the admin panel and stop.
- **Clean up hosted artefacts.** Malicious JWK Sets, exploit-server pages and test identity providers must be taken down at the end of testing — a live attacker-controlled verification key is a standing backdoor.
- **Treat cracked secrets, leaked `machineKey` values and bundled API keys as client secrets.** Store them in the engagement's secure notes, report them for immediate rotation, and never commit them to a vault or repository.
- **Signature verification failures are noisy.** Bulk `alg`/`kid` or XSW fuzzing generates a spike in validation errors that a competent SOC will see; agree on the noise level with the client in advance.
- **Defensive framing for the report:** pin verification keys to a pre-registered key store, allow-list algorithms server-side, match `redirect_uri` by exact string equality, mandate `state` and PKCE with `S256`, validate `iss`/`aud`/`exp`/`nonce`, resolve SAML assertions by their *signed* `ID`, never disable `enableViewStateMac`, and scope internal packages to a private registry that public lookups cannot satisfy.
- **Exact-match `redirect_uri` and mandatory `state`/PKCE are a baseline, not a guarantee.** Two documented bypasses succeed against correctly-configured checks: cookie tossing forges the *session identity* the callback trusts rather than forging the flow, so `state` and PKCE validate cleanly while the victim's own browser completes the exchange under an attacker-planted identifier — see [[Session-Management/Session-Fixation#case-study-cookie-tossing-hijacks-an-oauth-account-linking-flow-elliot-ward-snyk-2024|Session Fixation]] (CVE-2024-21583); and a mass-assignment flaw can overwrite an already-validated `redirect_uri` downstream of the `/authorize` matcher — see [[Modern-Web-and-API-Attacks/OAuth-SAML-and-SSO-Attacks/OAuth-Redirect-URI-Attacks#pattern-7-redirect_uri-session-poisoning-michael-stepankin-2021|OAuth Redirect URI Attacks — Pattern 7]] (CVE-2021-27582).

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Modified JWT is rejected with a generic 401 | The signature *is* being verified. Stop editing the payload alone and move to a key-trust attack (`alg:none`, weak key, `jwk`, `jku`, `kid`). |
| `alg:none` token rejected | The trailing dot was removed along with the signature. The token must end `header.payload.` — an empty third segment, not a missing one. |
| Burp JWT Editor will not sign with a cracked secret | The editor expects a JWK, not raw text. Create a new symmetric key, then replace the `k` value with the Base64 of your secret and save before signing. |
| `jku` attack fails but the key looks correct | The `kid` in the token header must match the `kid` of the key you published in the hosted JWK Set, and "Don't modify header" must stay checked when signing. |
| Hashcat finds no candidate for an HS256 token | The secret is not in your list, or the token is not HMAC-signed at all — re-check `alg`; `RS256`/`ES256` cannot be brute-forced this way. |
| `redirect_uri` variations are all rejected | Exact matching, which is correct behaviour. Pivot to an open redirect *on the registered URI itself* — see [[OAuth-Redirect-URI-Attacks]]. |
| Callback succeeds but no `code` reaches your host | The response is fragment-based, so it never leaves the browser in a request. Capture it client-side — [[OAuth-Token-Leakage]]. |
| `base64 -d` on a `SAMLResponse` produces binary garbage | You captured the HTTP-Redirect binding, which raw-DEFLATEs before Base64. Inflate with a raw (`-15` window) zlib decompressor before parsing. |
| Tampered SAML assertion is accepted but identity does not change | Classic wrapping-position problem: the application is reading a different node than the one you edited. Move your injected assertion relative to the signed element and retry — [[SAML-Signature-Wrapping]]. |
| ViewState payload produces a 500 with no execution | `--generator` must match the page's `__VIEWSTATEGENERATOR`, and the algorithms passed to ysoserial.net must match the target's `machineKey` settings; a wrong `decryptionAlg` fails before the gadget ever runs. |
| Source map found but the bundle reveals no package names | The map was generated without `sourcesContent`, or names were mangled. Fall back to exposed manifests, dependency strings in error pages, and CI config — [[CI-CD-Pipelines]]. |

## References

- [PortSwigger — JWT attacks](https://portswigger.net/web-security/jwt)
- [PortSwigger — OAuth 2.0 authentication vulnerabilities](https://portswigger.net/web-security/oauth)
- [PortSwigger Research — Exploiting deserialisation in ASP.NET via ViewState](https://portswigger.net/research/exploiting-deserialisation-in-asp-net-via-viewstate)
- [RFC 7519 — JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519.html)
- [RFC 6749 — The OAuth 2.0 Authorization Framework](https://www.rfc-editor.org/rfc/rfc6749.html)
- [RFC 9700 — Best Current Practice for OAuth 2.0 Security (BCP 240, January 2025)](https://www.rfc-editor.org/rfc/rfc9700.html)
- [OpenID Connect Core 1.0 — OpenID Foundation](https://openid.net/specs/openid-connect-core-1_0.html)
- [OASIS — Assertions and Protocols for SAML V2.0 (OASIS Standard, 15 March 2005)](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)
- [W3C — XML Signature Syntax and Processing Version 1.1 (Recommendation)](https://www.w3.org/TR/xmldsig-core1/)
- [OWASP Cheat Sheet — SAML Security](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html)
- [ysoserial.net — .NET deserialization payload generator](https://github.com/pwntester/ysoserial.net)

## Related Notes

- [[Authentication-Testing]] — the broader authentication test plan these token attacks slot into.
- [[Session-Management/Session-Management|Session Management]] — server-side session model that JWTs replace; needed to argue revocation trade-offs.
- [[Insecure-Deserialization-Chains]] — the gadget-chain machinery that makes a forged ViewState blob into code execution.
- [[Crypto-and-Configuration/Cryptographic-Flaws/Padding-Oracle-Attacks|Padding Oracle Attacks]] — the CBC oracle behind the encrypted-ViewState forgery path.
- [[Cross-site-Request-Forgery-(CSRF-XSRF)]] — the missing-`state` OAuth attack is CSRF applied to a login flow.
- [[Unvalidated-Redirects-and-Forwards]] — open redirects are the usual pivot for `redirect_uri` and `RelayState` abuse.
- [[XML-eXternal-entity(XXE)-Injection]] — SAML messages are XML, so the XXE surface applies directly to the ACS endpoint.
- [[Analyzing-JavaScript-Files]] — the front-end reading skill behind both the dependency-confusion and CI/CD artefact hunts.
- [[Burp-Suite]] — proxy, Repeater and the JWT Editor / SAML Raider extensions used throughout.
- [[API-Security-and-Advanced-API-Exploitation/Readme|API Security & Advanced API Exploitation]] — companion course covering GraphQL, WebSockets, mass assignment and REST/SOAP/gRPC testing; WebSockets, mass assignment and REST/SOAP/gRPC aren't covered here, and GraphQL has only a thin citation note in this module that routes into that course, plus the authorization-server half of OAuth and OIDC.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[HTTP-Desync-and-Caching/Readme|13. HTTP Desync & Caching]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[Business-Logic-and-Race-Conditions/Readme|15. Business Logic & Race Conditions]]

# OAuth, SAML & SSO Attacks

This sub-module covers federated identity testing — OAuth 2.0 grant abuse, OpenID Connect `id_token` tampering, and SAML assertion attacks against the single sign-on flows that bind them together.

> [!info] Sub-module hub
> Part of the **[[Modern-Web-and-API-Attacks/Readme|Modern Web & API Attacks]]** module.

## Overview

Single sign-on splits authentication across two parties: an **Identity Provider** that knows who the user is, and a **Service Provider / Relying Party** that trusts what the IdP says. Three protocols dominate. **OAuth 2.0** ([RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html)) is an *authorization* delegation framework — it grants a client scoped access to a resource and says nothing about identity. **OpenID Connect** is a thin identity layer on top of OAuth 2.0 that adds a signed `id_token` (a JWT). **SAML 2.0** is the older XML-based federation standard still ubiquitous in enterprises — an **OASIS Standard, not an RFC**. Different eras, different encodings, but the same recurring failures: loose endpoint and redirect validation, missing CSRF binding, and broken signature verification over the token or assertion. The current OAuth security baseline is **[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html), *Best Current Practice for OAuth 2.0 Security* (BCP 240, January 2025)** — attribute deprecation guidance to RFC 9700, never to RFC 6749.

> [!important] Course boundary — flow mechanics live in the API course, browser exploitation lives here
> This folder does **not** restate grant-type reference material. The request/response sequence for every grant type, the PKCE derivation, the token-endpoint contract, discovery documents and JWKS retrieval are written out in OAuth 2.0 Flows and OpenID Connect; the **authorization-server side** of OAuth abuse — client registration, scope enforcement, introspection, refresh-token handling — is in OAuth 2.0 Attacks and Token Lifecycle and Refresh Abuse.
> What belongs **here** is anything whose exploitation needs a **browser, a victim session and a navigation**: an attacker-hosted page, a `Referer` header, a URL fragment, an auto-submitting form, a cross-origin redirect chain, or a cookie that rides along with a request the victim never intended to make. **SAML belongs entirely to this course** — it is XML-and-browser SSO with no API analogue. Where a topic genuinely sits in both (`redirect_uri` validation, `state` binding), the note here develops the browser exploitation path and names its API-course counterpart in one sentence.

The folder is organised by attack, not by protocol. [[OAuth-SAML-and-SSO-Attacks]] is the hub: the shared primer on roles, bindings and message shapes, an attack quick-reference table, the seven-step testing workflow, and the detection and remediation context every sibling note inherits. Around it sit three OAuth notes — [[OAuth-Redirect-URI-Attacks]] on where the credential is delivered, [[OAuth-State-CSRF-and-Account-Linking]] on the binding between request and response, and [[OAuth-Token-Leakage]] on everything that escapes the browser after the flow completes — plus [[OIDC-ID-Token-Attacks]] for the identity layer. Three SAML notes cover the XML half: [[SAML-Signature-Wrapping]], [[SAML-Signature-Exclusion-and-Comment-Injection]] and [[SAML-Replay-and-RelayState-Abuse]]. [[SSO-Testing-Tooling]] carries the workflow that all of them assume — Burp for long redirect chains, SAML Raider, EsPReSSO, `jwt_tool`, and the decode/re-encode scripts for both SAML bindings.

Read the hub first. Every attack note assumes you already have the vocabulary and the message-decoding recipes it establishes, and each one names its own place in the quick-reference table rather than re-deriving the protocol.

You should already understand JWTs before starting the OIDC section — see [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/Readme|JSON Web Tokens (JWT)]] — along with HTTP redirects, CSRF, and enough XML to read a signed assertion.

## Learning Objectives

By the end of this sub-module you will be able to:

- Distinguish OAuth 2.0 (authorization), OIDC (authentication on top of OAuth) and SAML 2.0 (XML federation), and identify which one an application is using from its traffic alone.
- Map a live SSO chain in Burp — every hop, host and parameter (`client_id`, `redirect_uri`, `scope`, `state`, `code`, `code_challenge`, `SAMLRequest`, `RelayState`) — and locate the trust boundary before touching anything.
- Test `redirect_uri` validation for substring, prefix, path-append and subdomain bypasses, and chain an open redirect on the *registered* URI so the check passes while the code still lands with the attacker.
- Build the attacker page that delivers an OAuth CSRF against a callback with missing or unverified `state`, and escalate it to account takeover through social-login linking.
- Trace how codes and tokens escape the browser — `Referer`, fragments, history, `window.opener`, `postMessage`, `prompt=none` iframes — and show why PKCE downgrade makes a leaked code redeemable.
- Treat an OIDC `id_token` as a browser-delivered credential and test `nonce` binding, `iss`/`aud` verification and cross-tenant replay.
- Decode both SAML bindings by hand and test assertions for signature wrapping, signature exclusion, comment injection and replay.
- Demonstrate `RelayState` as an open-redirect phishing primitive that keeps the real IdP in the address bar.
- Write remediation that targets exact `redirect_uri` matching, mandatory `state` and PKCE, pinned JWKS, and signature validation over the element the application actually consumes.

## Topics Covered

This sub-module contains **9 notes**.

| Note | Topic |
| --- | --- |
| [[OAuth-SAML-and-SSO-Attacks]] | **Start here.** Sub-module hub — the shared primer (OAuth roles, OIDC vocabulary, SAML SP-initiated versus IdP-initiated flows, both bindings), the explicit course boundary against the API course, a fifteen-row attack quick-reference table mapping each attack to its root cause and its note, the seven-step testing workflow, and the shared impact, detection and remediation context. |
| [[OAuth-Redirect-URI-Attacks]] | Browser-side `redirect_uri` validation bypass — substring, prefix, path-append and subdomain variants; chaining an open redirect on the *registered* URI so validation passes and the code still lands with the attacker; catching and exchanging the stolen code. RFC 9700 §4.1 and §4.11. |
| [[OAuth-State-CSRF-and-Account-Linking]] | The full browser CSRF path — attacker-hosted auto-submit page against the OAuth callback, forced login, and account-linking takeover where the client merges an unverified IdP-asserted email onto an existing local account. RFC 9700 §4.7. |
| [[OAuth-Token-Leakage]] | How codes and tokens escape the browser — `Referer` leakage to third-party assets, URL fragments read by page JavaScript, browser history and proxy logs, `prompt=none` iframe silent re-auth, and PKCE downgrade that keeps a leaked code redeemable. RFC 9700 §4.2, §4.3, §4.8. |
| [[OIDC-ID-Token-Attacks]] | The `id_token` as a browser-delivered credential — `nonce` binding and replay, unverified `iss`/`aud` enabling cross-tenant replay against a different relying party, and the client-side JWT verification failures that follow. |
| [[SAML-Signature-Wrapping]] | XML Signature Wrapping (XSW) — the gap between the node the signature validator verifies and the node the application reads; the documented XSW variants, how to generate them, and how to triage which one a given library falls to. |
| [[SAML-Signature-Exclusion-and-Comment-Injection]] | The two simpler failures to test before wrapping — stripping `<ds:Signature>` outright, signing the wrong element, unsigned-assertion acceptance — plus the canonicalization comment-injection class where `<!---->` splits a `NameID` between the digest and the parsed value. |
| [[SAML-Replay-and-RelayState-Abuse]] | Replaying a captured `SAMLResponse` across service providers and sessions when `Recipient`, `AudienceRestriction`, `InResponseTo` or the validity window are weak; forced IdP-initiated login; and `RelayState` as an open-redirect phishing primitive mid-SSO. |
| [[SSO-Testing-Tooling]] | The workflow every other note assumes — Burp configuration for long redirect chains, match-and-replace recipes, SAML Raider, EsPReSSO, `jwt_tool`, command-line decode/re-encode for both SAML bindings, and standing up a disposable identity provider you control. |

## Practical Labs

> [!note] Hands-on labs
> There are no standalone lab notes in this folder — the exercises live inside the attack notes, each of which carries a complete HTTP exchange and, where the attack is browser-delivered, a complete attacker page you can host yourself. Work them in the order the hub's testing workflow prescribes: binding parameters (`state`, `nonce`, `InResponseTo`) first, then destinations (`redirect_uri`, `RelayState`), then the credential itself. Build the disposable identity provider from [[SSO-Testing-Tooling]] before attacking anything shared, so every forged assertion is signed with a key you generated. For OAuth, the PortSwigger Web Security Academy OAuth labs cover the `redirect_uri`, missing-`state` and social-login-linking cases hands-on; reuse the JWT series in [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/Readme|JSON Web Tokens (JWT)]] for the `id_token` half, where the techniques transfer unchanged. For SAML, the highest-value unsupervised exercise is still decoding: capture a `SAMLResponse`, decode the HTTP-POST binding with `base64 -d | xmllint --format -`, repeat with an HTTP-Redirect binding using a raw-DEFLATE (`-15` window) inflate, re-encode a modified assertion, and confirm you can round-trip a message byte-perfectly before attempting any wrapping attack.

## Best Practices

- **Map the whole flow before touching it.** Record every redirect, every parameter and every host in the chain; SSO bugs are almost always in the seams between parties, not in a single request.
- **Test `redirect_uri` matching methodically** — appended path, appended subdomain, suffix and prefix variants, and known open redirects on the legitimate client — rather than firing one arbitrary URL and concluding it is safe.
- **Check whether `state` is verified, not merely present.** Many clients echo `state` back and never compare it to the value they issued.
- **Strip PKCE parameters rather than mangling them.** Omission and a forced `plain` challenge exercise different code paths in the authorization server.
- **Use Burp match-and-replace** to remove `state` or rewrite `redirect_uri` live, so long redirect chains do not need hand-editing at every hop.
- **For SAML, prove you can round-trip a message unmodified first.** If your re-encoded original is rejected, every subsequent "attack" failure is meaningless.
- **When wrapping, vary the position** of the injected assertion relative to the signed element — success depends entirely on which node the consuming library resolves.
- **Always check `iss` and `aud` on an `id_token`,** even where signature verification is correct; cross-tenant replay needs no forgery at all.
- **Look at what leaks after a successful login.** A valid session is not the end of the test — check what is still in the URL, which third-party assets the landing page loads, and what ends up in browser history.

## Security Considerations

> [!warning] SSO testing reaches beyond the client you were scoped to test
> Authorization servers, identity providers and social login platforms are usually **third-party systems** that your engagement scope does not cover. Attacking the IdP, brute-forcing its endpoints, or registering rogue OAuth clients against a production tenant can breach both your scope and the provider's terms of service. Confirm in writing which parties are in scope before you begin, and keep testing on the relying-party side of the trust boundary wherever possible.

- **Stolen authorization codes and assertions are live credentials.** Redeem nothing you are not authorised to redeem, and report leaked codes for immediate revocation.
- **`RelayState` and `redirect_uri` open redirects are phishing primitives.** Demonstrate them with a benign, clearly attributed destination — never a credential-harvesting page, even in a lab.
- **Do not link real social accounts** to test tenants while probing account-linking flows; use throwaway identities you own. Account linking is frequently irreversible in the UI, so agree a rollback path with the application owner first.
- **Sign forged tokens with your own keys.** A malicious `jwks_uri` or attacker-controlled IdP left registered on a live relying party is a permanent backdoor — take every hosted artefact down at the end of testing.
- **Signature-validation failures are highly visible** to a mature SOC. Bulk XSW or `alg` fuzzing generates an obvious spike — agree the noise budget with the client.
- **Defensive framing for the report:** exact string matching of `redirect_uri` against a per-client allow-list; mandatory single-use `state`; mandatory PKCE with `S256` only; `nonce` validation on `id_token`; enforced `iss`/`aud`/`exp` checks with JWKS pinned to a pre-registered endpoint and `jku`/`x5u` ignored; SAML assertions resolved by their *signed* `ID` rather than document position; DTDs and external entities disabled in every XML parser; `Recipient`, `Audience`, `InResponseTo` and validity windows checked on every assertion; `RelayState` treated as an opaque server-side token; short token lifetimes and strictly one-time authorization codes.
- **None of that is sufficient on its own — two documented bypasses land despite it.** Cookie tossing hijacks the flow by forging *session identity* rather than the flow itself, so a victim's browser completes a fully valid `state`/PKCE-checked exchange under an attacker-planted identifier — see [[Session-Management/Session-Fixation#case-study-cookie-tossing-hijacks-an-oauth-account-linking-flow-elliot-ward-snyk-2024|Session Fixation — cookie tossing hijacks an OAuth flow]] (CVE-2024-21583). Exact-string `redirect_uri` matching at `/authorize` can still be bypassed downstream via mass assignment into session-carried authorization state — see [[OAuth-Redirect-URI-Attacks#pattern-7-redirect_uri-session-poisoning-michael-stepankin-2021|OAuth Redirect URI Attacks — Pattern 7]] (CVE-2021-27582). Report the checklist above as a baseline, not a guarantee.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| `redirect_uri` variations all rejected | The authorization server does exact matching — correct behaviour. Pivot to open redirects *on the registered URI itself*, which pass the check and still forward the code. See [[OAuth-Redirect-URI-Attacks]]. |
| Callback succeeds but no `code` arrives at your host | The flow is fragment-based (implicit or a `response_mode` variant), so the value never leaves the browser in a request. Capture it client-side instead — [[OAuth-Token-Leakage]]. |
| Removing `state` changes nothing | Either the client genuinely does not verify it (a finding — prove it with a cross-session callback) or a framework re-adds it downstream; confirm on the wire, not in the browser address bar. |
| PKCE stripping is rejected at the token endpoint | The authorization server enforces PKCE for that client type — also correct behaviour and worth recording as a positive control. |
| `base64 -d` on a `SAMLResponse` yields binary garbage | You captured the HTTP-Redirect binding, which raw-DEFLATEs before Base64. Inflate with a `-15`-window decompressor before `xmllint` — recipes in [[SSO-Testing-Tooling]]. |
| Re-encoded but *unmodified* SAML message is rejected | Encoding round-trip problem, not a signature problem: check for URL-decoding of the form field, added whitespace, or the wrong compression window. |
| Wrapped assertion accepted but the identity does not change | The library resolves a different node than the one you edited. Move the injected assertion relative to the signed element and retry each XSW variant — [[SAML-Signature-Wrapping]]. |
| Forged `id_token` rejected while the same trick works on session JWTs | The relying party pins its JWKS and ignores token-supplied key material; try `iss`/`aud` replay from another tenant or client instead — [[OIDC-ID-Token-Attacks]]. |
| Assertion replays successfully but only in your own session | `InResponseTo` is unchecked while `Recipient` is not, or the SP binds the assertion to the request it issued. Record it as a partial control and pivot to a second SP that trusts the same IdP. |

## References

- [RFC 6749 — The OAuth 2.0 Authorization Framework](https://www.rfc-editor.org/rfc/rfc6749.html)
- [RFC 7636 — Proof Key for Code Exchange (PKCE)](https://www.rfc-editor.org/rfc/rfc7636.html)
- [RFC 9700 — Best Current Practice for OAuth 2.0 Security (BCP 240, January 2025)](https://www.rfc-editor.org/rfc/rfc9700.html)
- [RFC 6819 — OAuth 2.0 Threat Model and Security Considerations](https://www.rfc-editor.org/rfc/rfc6819.html)
- [OpenID Connect Core 1.0 — OpenID Foundation](https://openid.net/specs/openid-connect-core-1_0.html)
- [OASIS — Assertions and Protocols for SAML V2.0 (OASIS Standard, 15 March 2005)](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)
- [OASIS — Bindings for SAML V2.0](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf)
- [W3C — XML Signature Syntax and Processing Version 1.1 (Recommendation)](https://www.w3.org/TR/xmldsig-core1/)
- [PortSwigger — OAuth 2.0 authentication vulnerabilities](https://portswigger.net/web-security/oauth)
- [OWASP Cheat Sheet — SAML Security](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html)
- [SAML Raider — Burp extension](https://github.com/CompassSecurity/SAMLRaider)

## Related Notes

- [[JSON-Web-Tokens(JWT)]] — an OIDC `id_token` is a JWT, so the whole JWT attack surface applies to SSO.
- [[Authentication-Testing]] — the broader authentication test plan SSO testing plugs into.
- [[Cross-site-Request-Forgery-(CSRF-XSRF)]] — the missing-`state` attack is CSRF applied to a login or account-linking flow.
- [[Unvalidated-Redirects-and-Forwards]] — open redirects are the standard pivot for `redirect_uri` and `RelayState` abuse.
- [[XML-eXternal-entity(XXE)-Injection]] — SAML messages are XML, so the assertion consumer is a direct XXE target.
- [[Session-Management/Session-Management|Session Management]] — what the relying party does with the session it mints after a successful assertion.
- [[Burp-Suite]] — proxy and Repeater, plus the SAML Raider and EsPReSSO extensions referenced throughout.
- OAuth 2.0 Flows — the grant-type reference this folder deliberately does not restate.
- OAuth 2.0 Attacks — the authorization-server side of OAuth abuse, the counterpart to the browser side developed here.
- [[Modern-Web-and-API-Attacks/JSON-Web-Tokens(JWT)/Readme|JSON Web Tokens (JWT)]] — sibling sub-module; read it before the OIDC material.
- [[Modern-Web-and-API-Attacks/Readme|Modern Web & API Attacks]] — parent module hub and map of content

## Navigation

- **Home:** [[Modern-Web-and-API-Attacks/Readme|Modern Web & API Attacks]]

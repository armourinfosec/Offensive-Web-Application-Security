# XXE Payloads

This folder is a prose-free reference collection of raw XXE payload templates — file read, SSRF, blind out-of-band, external-DTD and error-based exfiltration, local-DTD repurposing, SVG upload, and the Billion Laughs denial-of-service payload.

> [!info] Sub-area of XXE Injection
> Part of the **[[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Readme|XML External Entity (XXE) Injection]]** sub-area.

## Overview

These notes are **reference material, not tutorials** — copy-ready payload templates to lift into Burp Repeater once you have identified an XML injection point. They deliberately omit the step-by-step methodology; that lives in the parent [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Readme|XXE Injection]] sub-area and its worked PortSwigger lab notes.

The `Payloads` note is a categorised template collection: an external-file/SSRF entity, local-file read (`file:///etc/passwd`), internal-network SSRF, a `/dev/random` DoS, blind OOB with regular and parameter entities, external-DTD OOB exfiltration, error-message exfiltration, local-DTD repurposing, and XXE via SVG image upload. The `Billion Laughs Attack` note is the classic recursive entity-expansion DoS payload that expands a handful of entities into billions of characters to exhaust parser memory.

> [!warning] Several of these are destructive
> The `/dev/random` and Billion Laughs payloads are denial-of-service techniques that can hang or crash a target parser. Do not fire them against live or graded systems unless DoS is explicitly in scope.

## Learning Objectives

By the end of this folder you will be able to:

- Select the right XXE payload template for the observed behaviour (reflected content, blind, filtered entities, upload-only).
- Adapt a template to a target by swapping the file path, internal URL, or Collaborator/OAST domain.
- Recognise when a payload is destructive (entity-expansion / `/dev/random` DoS) and avoid it out of scope.

## Topics Covered

This folder contains **2 notes**.

| Note | Topic |
| --- | --- |
| [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Payloads/Payloads|Payloads]] | Categorised XXE payload templates — file read, SSRF, blind OOB (regular and parameter entities), external-DTD and error-based exfiltration, local-DTD repurposing, and SVG-upload XXE |
| [[Billion-Laughs-Attack]] | The recursive entity-expansion (billion laughs) denial-of-service payload |

## Practical Labs

> [!note] Hands-on labs
> This is a reference folder with no labs of its own. The worked, step-by-step exploitation exercises live in the parent [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Readme|XXE Injection]] sub-area (a full PortSwigger lab series); use these templates as the payload source while working through them.

## Best Practices

- Treat these as templates: replace `file:///etc/passwd`, the internal URL, and the Collaborator/OAST domain with values appropriate to your target before sending.
- Match the payload to the behaviour — reflected content wants the in-band file-read template; a filtered or silent endpoint wants the parameter-entity or external-DTD templates.
- Keep the DoS payloads (`/dev/random`, Billion Laughs) out of any test that is not explicitly authorised for denial of service.

## Security Considerations

> [!warning] Denial-of-service and data-exfiltration payloads
> Entity-expansion payloads can crash the target; exfiltration payloads move sensitive file contents and credentials off-host to your infrastructure. Use only against authorised targets and handle exfiltrated data under the engagement's rules of evidence.

- The defensive countermeasure to every template here is the same: disable DTD processing and external-entity resolution in the XML parser (and cap entity expansion to defeat Billion Laughs).

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Payload rejected before parsing | Malformed DTD — check entity declaration order and that the `DOCTYPE` sits between the XML declaration and the root element. |
| Blind template produces no callback | Regular external entities may be filtered — switch to the parameter-entity or external-DTD template and confirm your OAST domain resolves. |
| SVG-upload payload not processed | The upload path may not parse embedded XML entities, or strips the `DOCTYPE` — verify the parser actually processes the SVG server-side. |

## References

- [PayloadsAllTheThings: XXE Injection](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/XXE%20Injection)
- [PortSwigger: XML external entity (XXE) injection](https://portswigger.net/web-security/xxe)
- [OWASP: XML External Entity Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)

## Related Notes

- [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Payloads/Payloads|Payloads]] — the categorised XXE payload template collection.
- [[Billion-Laughs-Attack]] — recursive entity-expansion DoS payload.
- [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Readme|XML External Entity (XXE) Injection]] — parent sub-area with the worked lab series.

## Navigation

- **Home:** [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Readme|XML External Entity (XXE) Injection]]

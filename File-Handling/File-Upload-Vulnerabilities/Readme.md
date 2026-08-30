# File Upload Vulnerabilities

This folder covers what goes wrong when an application accepts a user-supplied file and then stores, serves, or parses it — from webshell upload through to archive-extraction escape.

> [!info] Topic hub
> Part of the **[[File-Handling/Readme|File Handling]]** module.

## Overview

An upload feature is a sanctioned channel for putting attacker-controlled bytes on a server, so the presence of uploads is never itself the bug. What matters is the three questions the overview note frames the whole class around: **what is validated and where**, **where the file is stored**, and **what subsequently processes it**. Client-side checks are advisory. Extension allow-lists, declared-MIME checks, and magic-byte checks each fail to a different technique. A file inside the web root reachable by URL is a categorically different risk from one written outside it and served through a gated script. And every image resizer, document converter, archive extractor, and antivirus engine in the pipeline is a parser exposed to untrusted input.

The best-known outcome is remote code execution — upload `shell.phtml`, request it, run commands — but the class is considerably wider. Path traversal in the supplied filename overwrites arbitrary files. Archive extraction that trusts entry paths escapes the destination directory. An uploaded `.htaccess` or `web.config` changes how the server interprets *other*, perfectly innocuous uploads. An SVG or XML upload turns the parser into an XXE and SSRF primitive. And a scan-then-move design leaves a window in which the file is reachable before it is quarantined.

> [!note] How this folder is organised
> [[File-Upload-Vulnerabilities]] is the entry point and the map: a technique table pairing each bypass with the validation it defeats, an annotated vulnerable PHP handler, a working multipart exploitation sequence, the `.htaccess` handler-injection follow-up, an impact table, eight-point remediation, a hardened re-encoding implementation, and detection guidance. Five per-technique notes then take one branch of that table each — [[Upload-Filter-Bypass]] for the validation layers themselves, [[Polyglot-Files]] for content that satisfies two format parsers at once, [[Server-Config-File-Upload]] for turning an extension allow-list against the server that enforces it, [[Archive-Extraction-Attacks]] for uploads that are unpacked rather than merely stored, and [[Image-and-Document-Parser-Attacks]] for the processing pipeline sitting behind the upload. Read the overview first; the per-technique notes assume its vocabulary and do not repeat it.

Read [[File-Upload-Vulnerabilities]] alongside the sibling [[File-Handling/File-Inclusion-Vulnerability/Readme|File Inclusion Vulnerability]] folder. The pairing matters: when an upload directory forbids script execution, an inclusion flaw elsewhere in the application will happily execute what you put there, and neither vulnerability needs to be individually exploitable for the chain to work.

## Learning Objectives

By the end of this module you will be able to:

- Enumerate the validation layers on an upload endpoint and determine which one is actually enforcing.
- Choose the bypass that matches the control in use — extension variation, double extension, `Content-Type` forgery, or magic-byte prefixing.
- Recognise upload outcomes beyond code execution: arbitrary file write, stored XSS, parser exploitation, and denial of service.
- Use a configuration-file upload to change how the server interprets files with otherwise-allowed extensions.
- Chain an upload with a file inclusion to obtain execution when the upload directory itself is not executable.
- Specify remediation concretely — allow-list, server-generated filename, storage outside the web root, content re-encoding, archive path sanitisation.
- Describe the log, filesystem, and egress signals that reveal an upload attack to defenders.

## Topics Covered

This module contains **6 notes**.

| Note | Topic |
| --- | --- |
| [[File-Upload-Vulnerabilities]] | The overview and index: the three questions that set severity, a technique-versus-defeated-control table, the archetypal vulnerable PHP handler, a worked multipart exploitation request, `.htaccess` handler injection, impact and remediation tables, a hardened re-encoding implementation, and detection guidance |
| [[Upload-Filter-Bypass]] | Defeating each validation layer in turn — why client-side checks are not validation, why deny-lists are incomplete by construction, which alternate extensions actually execute and why that is a server-configuration fact rather than a language fact, `mod_mime` double extensions, null bytes and trailing characters as a parsing/storage mismatch, `Content-Type` forgery, and magic-byte prefixing |
| [[Polyglot-Files]] | One byte stream that is valid as two formats at once — the appended-payload GIF/PHP construction, the JPEG `COM` metadata-segment variant, the GIFAR image-plus-ZIP trailer, PDF/JavaScript polyglots, and why the same trick threatens stored XSS as much as code execution |
| [[Server-Config-File-Upload]] | Turning an extension allow-list against the server enforcing it — Apache `.htaccess` as per-directory configuration injection, IIS `web.config` as directory configuration, the `AllowOverride` and handler-mapping preconditions that decide whether it works, and what the equivalent is (or is not) on other stacks |
| [[Archive-Extraction-Attacks]] | Uploads that are unpacked rather than stored — Zip-Slip traversal in entry names, absolute-path entries, symlink entries, decompression bombs, path collision and overwrite, and the sanitised extraction pattern that closes all of them |
| [[Image-and-Document-Parser-Attacks]] | The processing pipeline as the real target — ImageMagick delegates and coders, GhostScript, SVG as an image that is also XML and script, EXIF and metadata payloads, and Office/PDF conversion pipelines |

## Practical Labs

> [!note] Hands-on labs
> Implement both PHP listings from [[File-Upload-Vulnerabilities]] on a local host. Start with the vulnerable handler, obtain execution with the `.phtml` payload exactly as written, and confirm the command output. Then swap in the hardened version and re-run every technique from the attack-surface table one at a time, recording which control stopped which bypass — the exercise is only useful if you can name the specific defence that blocked each attempt. Add a second round with the upload directory made non-executable, and reach your payload through an LFI instead, to prove the chain. The PortSwigger Web Security Academy file-upload lab series is the recommended external counterpart and covers the extension, `Content-Type`, `.htaccess`, and race variants in isolation. [[Lab-DVWA-File-Upload]] in the course-wide collection is this folder's guided lab, captured against a real DVWA v1.10 container from unrestricted upload through to the content-type and extension bypasses.

## Best Practices

- Establish what the endpoint accepts before trying to break it: upload a legitimate file, find the URL or identifier it is served under, and note whether the stored name matches the one you supplied.
- Change one variable at a time. Altering the extension, the `Content-Type`, and the magic bytes simultaneously tells you nothing about which control is present.
- Always check whether the stored filename is attacker-influenced — if it is, test traversal before testing execution, since arbitrary file write is often the higher-severity finding.
- Treat "the upload directory does not execute scripts" as the start of the test, not the end: look for `.htaccess`/`web.config` acceptance, an inclusion sink, or a downstream service that processes the file.
- Test SVG separately from other images. Image allow-lists frequently include it, and it is XML.
- Use the smallest payload that proves impact. A one-line command executor demonstrates RCE as well as a full webshell and leaves far less behind.
- Name every artefact predictably and keep a list, so cleanup at the end of the engagement is complete and verifiable.

## Security Considerations

> [!warning] A webshell is persistent attacker code on a live host
> Uploading executable content to a system you do not own is unauthorised access regardless of intent, and the file persists after your session — discoverable and reusable by anyone who finds it. Test only with explicit written authorisation, prefer the least capable payload that demonstrates the finding, log every file you upload, and remove them all before the engagement closes.

- Uploaded files are frequently processed by antivirus, image libraries, and internal downstream services, so a malformed or oversized test file can trigger incident response or crash production components. Coordinate before testing decompression bombs or size limits.
- Path-traversal uploads can overwrite live application files, configuration, or credentials. Confirm write targets carefully and never aim at anything whose loss would matter.
- Configuration-file uploads (`.htaccess`, `web.config`) change server behaviour for *all* files in that directory, including other users' content — this is an intrusive change and needs explicit sign-off.
- Files uploaded to demonstrate stored XSS or XXE may be served to real users; use inert proof markers rather than live payloads.
- Defensively, the controls that hold are structural: allow-list extensions, generate the stored name server-side, store outside the web root, re-encode images instead of inspecting them, sanitise archive entry paths, cap size and rate, and serve user content from a separate origin.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Upload succeeds but the file 404s | It was stored outside the web root or renamed — look for an ID-based download endpoint and test that path instead |
| Uploaded script downloads or renders as text | Script execution is disabled for that directory — pivot to handler injection via `.htaccess`/`web.config`, or reach the file through an inclusion sink |
| Extension bypasses all rejected | Validation is likely an allow-list on content — prefix valid magic bytes, or check whether the server re-encodes images |
| Magic-byte polyglot rejected too | The file is being re-encoded rather than inspected; that path is closed, so look at filename handling and the parser instead |
| `Content-Type` forgery has no effect | The declared MIME type is not the control in use — identify the real layer before continuing |
| Traversal in the filename appears accepted but the file is not where expected | The name was normalised or replaced server-side; compare the returned identifier with what you sent |
| `.htaccess` upload accepted but nothing changes | The server is Nginx or IIS, or `AllowOverride` is off — the equivalent for that stack, if any, is different |
| SVG upload accepted but no entity resolution | The parser has external entities disabled, or the file is rasterised on upload; check for stored XSS on render instead |
| Execution works once then stops | An asynchronous scanner quarantined the file — this is the upload race, and the window itself is the finding |

## References

- [OWASP — Unrestricted File Upload](https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload)
- [OWASP Cheat Sheet Series — File Upload](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- [OWASP Web Security Testing Guide — Testing Upload of Unexpected File Types](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/08-Test_Upload_of_Unexpected_File_Types)
- [PortSwigger Web Security Academy — File upload vulnerabilities](https://portswigger.net/web-security/file-upload)
- [PHP Manual — Handling file uploads](https://www.php.net/manual/en/features.file-upload.php)

## Related Notes

- [[Local-File-Inclusion(LFI)]] — the pairing that yields execution even when the upload directory is not executable.
- [[Local-File-Inclusion-to-Remote-Code-Execution-Techniques]] — upload abuse appears there as one of the LFI escalation routes.
- [[XML-eXternal-entity(XXE)-Injection]] — what an SVG or XML upload becomes when the parser resolves entities.
- [[Server-Side-Request-Forgery]] — reachable through upload processing that fetches URLs.
- [[Race-Conditions-and-TOCTOU]] — the scan-then-move window behind the upload race.
- [[Misconfiguration-Vulnerabilities]] — the server settings that decide whether an uploaded file is executed or merely served.
- [[Source-Code-Review-Methodology]] — tracing upload sinks white-box.
- [[File-Handling/Readme|File Handling]] — parent module hub

## Navigation

- **Home:** [[File-Handling/Readme|File Handling]]

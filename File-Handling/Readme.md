# File Handling

This module covers the two ways attacker influence over a file path or a file's contents turns into server compromise: file inclusion and unrestricted file upload.

> [!info] Module hub
> Part of the **[[Readme|Advanced Web Application Security Testing]]** course.

## Overview

Web applications constantly decide *which file to load* and *where to put the file you gave them*. Both decisions routinely take user input, and both hand the attacker a path into the filesystem when that input is trusted. The two halves of this module are the two directions of the same problem: inclusion reads a file the attacker chose, upload writes a file the attacker supplied.

**File inclusion** is the read side. PHP's `include`, `require`, and their `_once` variants execute whatever they load, so an unvalidated path parameter is not merely file disclosure — it is code execution waiting for the right file. [[File-Handling/File-Inclusion-Vulnerability/Readme|File Inclusion Vulnerability]] builds this up in order: the legitimate feature first, then Local File Inclusion and how it differs from plain directory traversal, then the escalation paths — PHP stream wrappers such as `php://filter` to read source, null-byte truncation on legacy runtimes, log poisoning, `/proc/self/` tricks — and finally Remote File Inclusion, where `allow_url_include` lets the include statement fetch code straight off attacker infrastructure.

**File upload** is the write side. An upload endpoint is a deliberate channel for putting attacker-controlled bytes on a server; the vulnerability is never that uploads exist but what validation is applied, where the file lands, and what parses it afterwards. [[File-Handling/File-Upload-Vulnerabilities/Readme|File Upload Vulnerabilities]] opens with an overview note that frames the whole surface — vulnerable and hardened PHP, impact, remediation, detection — and then goes technique by technique: the validation layers and how each one fails, polyglot files that satisfy two format parsers at once, `.htaccess` and `web.config` uploads that rewrite how the server treats every other file in the directory, archive extraction that escapes its destination, and the image and document parsers sitting downstream of the upload.

The two halves combine into the most reliable chain in this module: upload a file that passes as an image, then include it through an LFI so it executes even though the upload directory itself forbids script execution. Neither flaw alone needs to be fully exploitable for the pair to be. Read the folders in order — inclusion first, then upload — and expect to be comfortable with PHP's include semantics, path normalisation, and reading a `php.ini` before you start.

## Learning Objectives

By the end of this module you will be able to:

- Explain PHP's include/require semantics and why including a file is a code-execution primitive rather than a read primitive.
- Detect and exploit Local File Inclusion, and distinguish it from directory traversal by what the server does with the loaded bytes.
- Escalate LFI to RCE via stream wrappers, log poisoning, `/proc/self/`, and uploaded-file inclusion.
- Identify when Remote File Inclusion is possible from the runtime's configuration, and demonstrate it safely in a lab.
- Enumerate the validation layers on an upload endpoint and choose the bypass that matches the one actually in use.
- Chain an upload and an inclusion to obtain execution when neither alone would suffice.
- Write remediation that names the concrete control — allow-list, server-generated filename, storage outside the web root, re-encoding — rather than generic input validation.

## Topics Covered

This module is organised into **2 topic folders** holding **16 notes**.

| Note | Topic |
| --- | --- |
| [[File-Handling/File-Inclusion-Vulnerability/Readme\|File Inclusion Vulnerability]] | Sub-hub: LFI, RFI, wrappers, null bytes, LFI-to-RCE, and tooling — 10 notes |
| [[File-Inclusion-Vulnerability]] | The concept note: how inclusion flaws arise, LFI versus RFI, minimal vulnerable snippets, impacts, prevention |
| [[Including-and-Requiring-files]] | The legitimate feature — `include`, `include_once`, `require`, `require_once`, their error behaviour, and a worked multi-file project |
| [[Local-File-Inclusion(LFI)]] | LFI explained, how it differs from directory traversal, and the common technique list |
| [[Local-File-Inclusion(LFI)-Example-in-PHP]] | A deliberately vulnerable `local-file-inclusion.php` and the requests that exploit it |
| [[PHP-Wrappers-for-Local-File-Inclusion-Exploitation]] | `php://filter` with rot13, base64, iconv and deflate filters for source disclosure, plus other wrappers |
| [[Null-Byte-Injection]] | NUL truncation as an input-validation attack, why modern PHP is not affected, and where the risk survives |
| [[Local-File-Inclusion-to-Remote-Code-Execution-Techniques]] | The escalation catalogue: wrappers, null bytes, upload abuse, log poisoning, `/proc/self/`, phpinfo |
| [[Remote-File-Inclusion(RFI)in-PHP]] | RFI theory and the `allow_url_include` directive that enables it |
| [[Remote-File-Inclusion(RFI)-Example-in-PHP]] | A long practical walkthrough across six progressively different vulnerable scripts, with payload hosting and mitigations |
| [[LFISuite]] | Automated LFI scanning and exploitation tool — features, install, supported attack modalities |
| [[File-Handling/File-Upload-Vulnerabilities/Readme\|File Upload Vulnerabilities]] | Sub-hub: the upload attack surface — filter bypass, polyglots, config-file upload, archive extraction, parser attacks — 6 notes |
| [[File-Upload-Vulnerabilities]] | The overview: validation-bypass table, vulnerable and hardened PHP, `.htaccess` handler injection, impact, remediation, detection |
| [[Upload-Filter-Bypass]] | Each validation layer defeated in turn — deny-list gaps, executable alternate extensions, `mod_mime` double extensions, null bytes, `Content-Type` forgery, magic-byte prefixing |
| [[Polyglot-Files]] | One byte stream valid as two formats — GIF/PHP appended payloads, the JPEG `COM` segment, GIFAR trailers, PDF/JavaScript, and the stored-XSS variant |
| [[Server-Config-File-Upload]] | `.htaccess` and `web.config` uploads as per-directory configuration injection, and the `AllowOverride` and handler-mapping preconditions |
| [[Archive-Extraction-Attacks]] | Zip-Slip entry-name traversal, absolute-path and symlink entries, decompression bombs, overwrite by collision, and safe extraction |
| [[Image-and-Document-Parser-Attacks]] | ImageMagick delegates and coders, GhostScript, SVG as XML and script, EXIF payloads, and Office/PDF conversion pipelines |

## Practical Labs

> [!note] Hands-on labs
> Both halves of this module are meant to be built, not just read. Stand up a local PHP host and drop in the `local-file-inclusion.php` and `remote-file-inclusion.php` listings from the inclusion notes, then work through the wrapper, log-poisoning, and RFI payloads against them — toggling `allow_url_fopen` and `allow_url_include` between runs so you see how much of the attack surface is configuration rather than code. For uploads, implement the vulnerable pattern from [[File-Upload-Vulnerabilities]], obtain execution with a `.phtml` payload, then replace it with the hardened version in the same note and re-run every bypass to confirm which control stopped which technique. The PortSwigger Web Security Academy file-upload and path-traversal lab series makes a good external counterpart. Both halves also have a guided lab in the course-wide collection, each captured against a real DVWA v1.10 container: [[Lab-DVWA-File-Inclusion]] and [[Lab-DVWA-File-Upload]].

## Best Practices

- Enumerate the parameter before attacking it: try a known-good relative path, a non-existent one, and an absolute one, and record how each response differs. That baseline is what makes later results interpretable.
- Prefer `php://filter/convert.base64-encode` for reading source — it returns the file intact instead of executing it, which is both safer and more useful.
- Determine the runtime version before spending time on null-byte truncation; on a modern PHP build it is a dead end, and knowing that early saves hours.
- On upload endpoints, work out *which* validation layer is present — extension, declared MIME, magic bytes, or re-encoding — before choosing a bypass, since each fails to a different technique.
- Always check where the uploaded file is served from and whether that directory executes scripts; an upload with no execution is still a finding via traversal, stored XSS, or inclusion.
- Try the upload-plus-inclusion chain whenever both features exist, even if each looks individually hardened.
- Use tooling such as [[LFISuite]] to broaden coverage, but reproduce every hit manually before reporting; automated LFI scanners produce false positives on error pages that echo the parameter.
- Keep payload files clearly named and clean them up. Webshells left behind after an engagement are a liability for the client and for you.

## Security Considerations

> [!warning] These techniques leave code on someone else's server
> Uploading a webshell or poisoning a log file writes attacker-controlled executable content onto a production host. That content persists after your session, is discoverable by others, and can be reused against the client. Perform these techniques only with explicit written authorisation, use the minimum-capability payload that demonstrates impact, keep a record of every artefact you create, and remove them at the end of the engagement.

- Log poisoning corrupts evidence the defenders rely on; if it is in scope at all, agree in advance which log files may be written to.
- Reading `/etc/passwd`, configuration files, or database credentials through an inclusion flaw is data access — retrieve the minimum needed to prove the finding and do not store it.
- RFI requires hosting a payload on infrastructure you control; make sure that host is not publicly indexable and that the payload cannot be picked up and reused by third parties.
- Uploaded files may be processed by antivirus, image libraries, or downstream internal services, so a "harmless" test file can trigger incident response or crash a parser. Coordinate with the client before large or malformed uploads.
- On the defensive side, the effective controls are narrow: allow-list rather than deny-list, generate the stored filename server-side, store outside the web root, re-encode images rather than inspecting them, and disable script execution wherever uploads land.

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| Traversal payload returns a "file not found" warning | The application appends an extension — try `php://filter`, or on legacy runtimes a null byte, to reach the real name |
| `../../etc/passwd` fails but the parameter is clearly used | Traversal sequences are stripped once; try doubled or encoded forms, or start from an absolute path |
| Included PHP file renders as a blank page | It executed rather than displayed — this is the expected LFI behaviour; use `php://filter/convert.base64-encode` to read the source |
| `php://filter` returns nothing | Wrappers may be disabled, or the path is wrong; confirm with a file you know exists and check `allow_url_fopen` |
| Remote URL is fetched but the code does not run | `allow_url_include` is off; RFI is not available even though `allow_url_fopen` permits the fetch |
| Log poisoning produces no execution | The log path or the injected line is wrong — verify the exact log location and that your payload survived the log format's escaping |
| Upload succeeds but the file 404s | It was stored outside the web root or renamed; look for an ID-based download endpoint and test traversal there instead |
| Uploaded script downloads instead of executing | Script execution is disabled for that directory — pivot to `.htaccess`/`web.config` handler injection or to inclusion via an LFI |
| Extension bypass rejected without explanation | Validation is on content, not the name; prepend valid magic bytes, or re-check whether the server re-encodes images |

## References

- [OWASP — Unrestricted File Upload](https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload)
- [OWASP Cheat Sheet Series — File Upload](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- [OWASP Web Security Testing Guide — Testing for Local File Inclusion](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11.1-Testing_for_Local_File_Inclusion)
- [OWASP Web Security Testing Guide — Testing for Remote File Inclusion](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11.2-Testing_for_Remote_File_Inclusion)
- [PortSwigger Web Security Academy — File upload vulnerabilities](https://portswigger.net/web-security/file-upload)
- [PHP Manual — Supported protocols and wrappers](https://www.php.net/manual/en/wrappers.php)

## Related Notes

- [[Server-Side-Request-Forgery]] — shares the `file://` stream-wrapper primitive with LFI, and is reachable through upload processing.
- [[XML-eXternal-entity(XXE)-Injection]] — what an SVG or XML upload becomes when the parser resolves entities.
- [[Race-Conditions-and-TOCTOU]] — the scan-then-move window that lets an uploaded file execute before quarantine.
- [[Misconfiguration-Vulnerabilities]] — the server and `php.ini` settings that decide whether an included or uploaded file executes.
- [[Source-Code-Review-Methodology]] — how to find inclusion and upload sinks white-box.
- [[Readme|Advanced Web Application Security Testing]] — course hub and map of content

## Navigation

- **Previous:** [[Server-Side-Attacks/Readme|10. Server-Side Attacks]]
- **Home:** [[Readme|Course Home]]
- **Next:** [[Serialization-and-Templating/Readme|12. Serialization & Templating]]

# File Permission Testing

An over-permissive file or directory lets more actors read or modify it than the application
actually requires — and on a shared host, "more actors" usually means every other application,
service account, and low-privilege user on the same box.

> [!info] WSTG-CONF-09
> This note covers **WSTG-CONF-09 — Test File Permission**, from the OWASP WSTG v4.2 Configuration
> and Deployment Management Testing chapter.

## Overview

WSTG frames the risk plainly: *"When a resource is given a permissions setting that provides access
to a wider range of actors than required, it could lead to the exposure of sensitive information, or
the modification of that resource by unintended parties."* Two illustrative cases anchor the test:

- An **executable file** runnable by users who should never be able to invoke it — a script meant
  for a cron job or a deploy pipeline that any local user can also run directly.
- **Credential material** left world-readable by an installation default — account information or an
  API token sitting in a configuration file, which WSTG notes is an especially common failure in
  microservice deployments where every service reads its own credentials from a local file.

The exposure is not limited to remote attackers. A malicious or compromised insider on the same host,
or a remote attacker who has gained only low-privilege code execution through some other flaw, both
benefit from the same over-permissive file the moment they can read the filesystem at all — which is
why file permission review sits in the configuration chapter rather than the access-control chapter:
the flaw exists at rest, independent of the application's own authorization logic.

## Test Objective

WSTG states this test's objective in one line: *"Review and identify any rogue file permissions."*

## How to Test

### Linux and Unix

The baseline tool is `ls`, read with the standard `rwx`/owner/group model. For anything beyond a
single directory, WSTG calls out `namei -l`, which walks and prints the permissions of every
component in a path — the directory the file sits in, every parent above it, and the file itself —
in one pass:

```bash
namei -l /var/www/app/config/database.yml
```

```text
f: /var/www/app/config/database.yml
drwxr-xr-x root     root  /
drwxr-xr-x root     root  var
drwxr-xr-x root     root  www
drwxr-xr-x www-data www-data app
drwxr-xr-x www-data www-data config
-rw-r--r-- www-data www-data database.yml   # untested — output shape illustrative, not a live host
```

This matters because a tightly permissioned file underneath a world-traversable directory tree still
leaks — `-rw-------` on the file itself does nothing if an intermediate directory grants read access
to a group the file owner didn't intend, or if the file is reachable through a symlink `namei -l`
would also reveal. Walk the whole path, not just the final component.

Once you have a candidate list of paths to check systematically, a recursive sweep flags the classes
WSTG calls out — world-writable files, world-writable directories without the sticky bit, and
credential-shaped files that are group- or world-readable:

```bash
#!/usr/bin/env bash
# perm-sweep.sh — flag over-permissive files/directories under a given root
# usage: perm-sweep.sh /var/www/app
root="${1:?usage: perm-sweep.sh <path>}"

echo "== world-writable files =="
find "$root" -xdev -type f -perm -0002 2>/dev/null

echo "== world-writable directories missing the sticky bit =="
find "$root" -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null

echo "== group/world-readable files with credential-shaped names =="
find "$root" -xdev -type f \( -iname '*.env' -o -iname '*.pem' -o -iname '*.key' \
  -o -iname 'credentials*' -o -iname '*secret*' -o -iname 'id_rsa*' \) \
  -perm -0044 2>/dev/null
```

### Windows

WSTG's tooling for Windows is GUI-based rather than command-line: **AccessEnum** and **AccessChk**
from Sysinternals. AccessEnum scans a directory tree and reports every path where the effective
permissions are broader than a chosen baseline (commonly, anything a non-administrator can write).
AccessChk answers the narrower question of what a specific principal can do to a specific object —
useful once AccessEnum has flagged a candidate and you need to confirm exactly which group holds the
excess grant. The command-line equivalent for reading and setting NTFS permissions directly is
`icacls`; see ICACLS-Command for its syntax.

### What to review

WSTG's list of what to check is explicitly non-exhaustive — "include but not limited to":

| Category |
| --- |
| Web files / directory |
| Configuration files / directory |
| Sensitive files (encrypted data, passwords, keys) / directory |
| Log files (security, operational, admin) / directory |
| Executables (scripts, `.exe`, `.jar`, `.class`, `.php`, `.asp`) / directory |
| Database files / directory |
| Temp files / directory |
| Upload files / directory |

Two categories are worth flagging beyond WSTG's own emphasis. **Log directories** are frequently
left group-writable so the application user can rotate its own logs — which also means the
application process, if compromised, can tamper with or delete the evidence of its own compromise.
**Upload directories** combine permission and execution risk simultaneously: if uploaded files land
with execute permission in a path the web server will interpret, an overly permissive upload
directory becomes remote code execution rather than just disclosure — see
[[File-Upload-Vulnerabilities]].

## Detection

File permission is a static, host-local property rather than something that generates request
traffic, so detection is a configuration-monitoring problem rather than a log-analysis one:

- **File integrity monitoring (FIM)** tools baseline expected permissions per path and alert on any
  change, whether from a deployment mistake or a post-exploitation persistence attempt.
- **Configuration management drift detection** — if permissions are declared in Ansible/Puppet/Chef
  manifests, run the tool in check/dry-run mode on a schedule and alert on any file the live host
  disagrees with.
- **Access auditing** (Linux `auditd` watch rules, Windows object access auditing via SACLs) can log
  every read of specifically flagged sensitive files, turning "was this ever read by an unexpected
  process" into an answerable question after the fact.

## Remediation

1. **Apply least privilege per file, not per directory.** A directory needs to be traversable by the
   application user; individual files inside it — especially credential files — should be readable
   only by the specific account that needs them.
2. **Separate the deploying identity from the running identity.** A deploy user needs write access to
   ship new code; the running application user needs only read access to that code and should not be
   able to modify it — this alone stops a compromised application process from persisting by
   rewriting its own files.
3. **Never grant a web-servable directory execute permission on uploaded content.** Store uploads
   outside the document root, or serve them through a handler that sets `Content-Type` and
   `Content-Disposition` explicitly rather than letting the filesystem's permissions decide what
   runs — see [[File-Upload-Vulnerabilities]].
4. **Set the sticky bit on any shared world-writable directory** (`chmod +t`) so users can only
   delete their own files within it, not each other's.
5. **Bake permissions into the deployment artefact or configuration management tool**, not into
   manual post-deploy steps, so a permission fix survives the next deployment instead of drifting
   back on the next release.
6. **Rotate any credential found in an over-permissive file.** As with any disclosure finding, fixing
   the permission does not un-expose a secret that was already readable; treat it as compromised.

## References

- [OWASP WSTG v4.2 — WSTG-CONF-09: Test File Permission](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/09-Test_File_Permission)
- [CWE-732: Incorrect Permission Assignment for Critical Resource](https://cwe.mitre.org/data/definitions/732.html)
- [Sysinternals AccessEnum](https://learn.microsoft.com/en-us/sysinternals/downloads/accessenum)
- [Sysinternals AccessChk](https://learn.microsoft.com/en-us/sysinternals/downloads/accesschk)
- [`namei(1)` man page](https://man7.org/linux/man-pages/man1/namei.1.html)

## Related

- [[Misconfiguration-Vulnerabilities]] — the parent checklist this test extends with a resource-level review.
- ICACLS-Command — reading and setting NTFS permissions directly on Windows.
- [[Directory-Listing-and-Exposed-Files]] — how over-exposed files are found remotely once permissions (or web server config) allow it.
- [[File-Upload-Vulnerabilities]] — the execute-permission failure mode for upload directories specifically.
- Critical-Linux-System-File-Permissions — the Linux privilege-escalation angle on the same misconfiguration class.
- Finding-and-Reviewing-SUID-SGID — the executable-permission escalation path this test's "executable" category leads into.
- Insecure-File-Permissions-Service-Executable-Files-Path — the Windows service-binary equivalent.
- [[Network-Infrastructure-Configuration-Testing]] — the component-level configuration review this resource-level test complements.
- [[Crypto-and-Configuration/Readme|Cryptography & Configuration]] — module map of content.

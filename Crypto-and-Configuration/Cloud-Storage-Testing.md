# Cloud Storage Testing

Modern applications routinely keep user uploads, static assets, and backups in an object-storage bucket rather than on the web server's own disk, and the bucket's access policy — not the application's code — is what decides whether the internet at large can read or write that data.

> [!warning] Authorized use only
> The upload test in this note is a **write** against third-party infrastructure — you are creating an object in a bucket you do not own, on a cloud provider's shared platform, not just on the target's web server. Confirm the storage account/bucket is explicitly in scope (not merely "the application" is in scope — a bucket can be shared across multiple applications or tenants) before attempting a write, use an unambiguous throwaway filename, and delete it immediately after capturing evidence. Never delete or overwrite an existing object.

---

## Overview

Cloud object storage (Amazon S3, Azure Blob Storage, Google Cloud Storage, and equivalents) starts private by default — only explicitly authorized principals can reach a bucket's contents. The risk this test targets is a bucket or individual object whose owner opened up read or write access more broadly than intended, whether through an overly permissive bucket policy/ACL, a misconfigured public-access setting, or a storage endpoint that the application itself reaches without any access check in front of it.

WSTG frames the objective plainly: **verify that access control on the storage service is correctly configured**, by attempting to read data without authorization and attempting to upload an arbitrary file. Two things can go wrong independently — read exposure (data disclosure) and write exposure (defacement, malware hosting, or overwriting content the application trusts) — so test and report them as separate findings even when they're found on the same bucket.

This is distinct from [[Directory-Listing-and-Exposed-Files]], which covers artefacts left inside a web server's own document root. Here the misconfigured surface is a *separate* storage service with its own access-control model, frequently on a different domain entirely (`*.s3.amazonaws.com`, `*.blob.core.windows.net`, `*.storage.googleapis.com`) — the web application may reference it, but the storage service enforces (or fails to enforce) its own rules independently of anything the application does.

---

## How to Test

### 1. Locate the storage endpoint

In black-box testing, storage URLs surface in HTTP responses — an `<img src>`, a JSON API response referencing an upload, a JavaScript bundle. In gray-box testing, pull them from the cloud console, infrastructure-as-code source, or deployment documentation. `strings`-ing recovered JavaScript for `amazonaws.com`, `blob.core.windows.net`, or `storage.googleapis.com` is a fast first pass — see [[Analyzing-JavaScript-Files]].

### 2. Attempt to read without authorization

The generic form WSTG gives, applicable to any provider once you have an object URL:

```bash
curl -X GET https://<cloud-storage-service>/<object>
```

### 3. Attempt to write an arbitrary object

```bash
curl -X PUT -d 'test' 'https://<cloud-storage-service>/test.txt'
```

A `200`/`201` on the write means the bucket accepts anonymous uploads — stop, capture the response, and delete the object per the warning above rather than exploring further.

### Amazon S3

S3 bucket URLs come in two forms, both still valid and both worth trying since some tooling and older references use one exclusively:

```text
# Virtual-hosted style
https://my-bucket.s3.us-west-2.amazonaws.com/puppy.png

# Path style
https://s3.us-west-2.amazonaws.com/my-bucket/puppy.png
```

Non-region-qualified variants (`https://my-bucket.s3.amazonaws.com`, `https://s3.amazonaws.com/my-bucket`) also resolve. Test bucket-level listing and object-level read separately — a bucket can allow one without the other:

```bash
# Bucket listing (ListBucket) — returns an XML object inventory if public
curl -sS 'https://my-bucket.s3.amazonaws.com/'

# Specific object read
curl -sS -o /dev/null -w '%{http_code}\n' https://my-bucket.s3.amazonaws.com/puppy.png

# Anonymous write probe (per warning above — confirm scope first)
curl -X PUT -d 'test' https://my-bucket.s3.amazonaws.com/test.txt
```

The AWS CLI works the same way over `s3://` and reads more naturally in a report as reproduction steps:

```bash
aws s3 ls s3://my-bucket                       # list objects, unsigned request only works if the bucket allows it
aws s3 cp arbitrary-file.txt s3://my-bucket/    # upload probe
aws s3 rm s3://my-bucket/arbitrary-file.txt     # cleanup — only if you put it there
```

A blocked write returns `An error occurred (AccessDenied) when calling the PutObject operation: Access Denied`; a successful one echoes `upload: ./arbitrary-file.txt to s3://my-bucket/arbitrary-file.txt`. If the CLI is configured with credentials for a *different* AWS account, add `--no-sign-request` to force a genuinely anonymous request rather than accidentally testing your own account's cross-account access.

### Azure Blob Storage

Azure's public-access model is per-container, with three levels: `off` (no anonymous access), `blob` (anonymous read of a blob if you already know its exact URL, but the container cannot be listed), and `container` (anonymous read **and list**). This distinction matters for testing — a `blob`-level container will read individual objects but refuse a listing request, so absence of a listing does not mean the container is private.

```bash
# Anonymous read of a known blob — succeeds if public access is 'blob' or 'container'
curl -sS -D - -o /dev/null "https://mystorageaccount.blob.core.windows.net/mycontainer/myblob"

# Anonymous listing — the documented REST call, succeeds only if public access is 'container'
curl -sS "https://mystorageaccount.blob.core.windows.net/mycontainer?restype=container&comp=list"
```

With authenticated (gray-box) access, `az storage container show --account-name <acct> --name <container> --auth-mode login` returns a `properties.publicAccess` field showing the *configured* level — useful for confirming intent against what the anonymous `curl` calls actually reach.

### Google Cloud Storage

GCS buckets are readable over plain HTTPS via the XML API without any client library:

```bash
# Path-style listing/read — this is the form that supports anonymous access;
# requests to storage.cloud.google.com always require authentication even for public objects
curl -sS https://storage.googleapis.com/my-bucket/
curl -sS -o /dev/null -w '%{http_code}\n' https://storage.googleapis.com/my-bucket/object-name
```

`gsutil ls gs://my-bucket/` gives the same read test through the SDK for gray-box work where credentials are configured; Google recommends the newer `gcloud storage` command set as `gsutil`'s eventual replacement, so check `gcloud storage ls --help` on engagements running a current SDK.

### Bucket-enumeration tooling

Guessing bucket names against a target's naming convention (`target-backups`, `target-uploads`, `target-static`) is the usual way to find storage that isn't referenced anywhere in the application itself. **S3Scanner** is a maintained, multi-provider option — verified against its own documentation:

```bash
s3scanner -bucket my-bucket                       # check a single name
s3scanner -bucket-file names.txt                  # check a wordlist of candidate names
s3scanner -bucket-file names.txt -enumerate        # also list objects inside anything public
s3scanner -provider gcp -bucket my-bucket          # same tool, non-AWS backend
```

`-provider` also accepts `digitalocean`, `dreamhost`, `linode`, and `scaleway`, so the same wordlist run covers several providers' naming conventions in one pass. Confirm current flags with `s3scanner -h` before relying on this in a report — tool syntax drifts across releases.

---

## Evidence to Capture

- The exact request and response for both the read and write probe, including status code and, for a positive read, enough of the body to prove sensitivity without exfiltrating bulk data (a byte-range request, as in [[Directory-Listing-and-Exposed-Files]], is the same polite pattern here).
- Whether the exposure is bucket/container-level (listing) or object-level only (read of a known name) — they carry different severity, since object-level exposure requires the attacker to already know or guess the object name.
- For a write finding: proof of the write (the response confirming creation) and proof of cleanup (a follow-up delete or a screenshot of the object removed).
- The provider's configured setting where visible (S3 bucket policy/ACL, Azure `publicAccess` property, GCS IAM bindings) alongside the anonymous-request result — configuration and actual reachability sometimes diverge because of account-level overrides.

---

## Impact

| Finding | Typical severity | Reasoning |
| --- | --- | --- |
| Anonymous write to a bucket the application trusts | Critical | Defacement, malware hosting under the target's domain, or a stored-content bypass if the app serves bucket contents back to users. |
| Anonymous listing exposing backups, database dumps, or credentials | Critical | Bulk data exposure equivalent to a directory listing over a backup folder. |
| Anonymous read of specific objects, no listing | Medium to high | Depends on what the objects contain and how guessable their names are. |
| Anonymous read of a static-assets-only bucket (images, CSS, public downloads) | Informational | This is very often the intended configuration. |

Grade by content and reachability, not by the presence of a public flag alone — a bucket serving a public marketing site's assets is working as designed. See [[Informational-Only-Issues]].

---

## Detection

- **Anonymous requests to a storage endpoint are a strong signal on their own**, because a correctly configured private bucket generates near-zero legitimate anonymous traffic. Cloud-provider access logs (S3 server access logs, Azure Storage Analytics logs, GCS usage logs) show the request even when application logs never see it, since the request never reaches the web application at all.
- **Enable and monitor storage-level access logging separately from application logging** — this is the only place a direct-to-bucket read or write shows up.
- **Alert on `PutObject`/write API calls from unauthenticated principals**, and on any change to a bucket's public-access setting, via the provider's audit trail (AWS CloudTrail, Azure Activity Log, GCP Audit Logs).

---

## Remediation

1. **Deny public access at the account/project level by default**, and require an explicit, reviewed exception per bucket rather than per-object ACLs scattered across uploads. AWS S3 Block Public Access, Azure's `allowBlobPublicAccess` account setting, and GCS's public-access prevention are the respective account-wide switches — set them before any per-bucket policy work.
2. **Serve public content through a signed URL or a CDN in front of the bucket**, not through direct bucket-root reachability, so the origin itself can stay fully private.
3. **Separate buckets by sensitivity.** Backups, database dumps, and user uploads belong in a bucket with no public policy at all, never alongside static marketing assets.
4. **Disable anonymous write unconditionally** unless a specific, documented workflow requires unauthenticated uploads (rare, and usually better solved with a pre-signed upload URL scoped to one object).
5. **Re-test after remediation** against both the listing and the object-read paths — a fix that removes public listing but leaves object-level `blob`/public-read access in place is a partial fix.

---

## References

- [OWASP Web Security Testing Guide — Test Cloud Storage](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/11-Test_Cloud_Storage) — WSTG-CONF-11.
- [AWS CLI — `s3` command reference](https://docs.aws.amazon.com/cli/latest/reference/s3/)
- [Amazon S3 — Virtual hosting of buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html)
- [Microsoft Learn — List Blobs (REST API)](https://learn.microsoft.com/en-us/rest/api/storageservices/list-blobs)
- [Microsoft Learn — `az storage blob list`](https://learn.microsoft.com/en-us/cli/azure/storage/blob)
- [Google Cloud — Request endpoints (XML/JSON API)](https://cloud.google.com/storage/docs/request-endpoints)
- [S3Scanner](https://github.com/sa7mon/S3Scanner)
- [flAWS 2 — cloud misconfiguration practice environment](http://flaws2.cloud)

---

## Related

- [[Directory-Listing-and-Exposed-Files]] — the same disclosure pattern against the web server's own document root instead of a separate storage service.
- [[Misconfiguration-Vulnerabilities]] — the parent configuration checklist.
- [[Informational-Only-Issues]] — grading a public storage finding honestly against what it actually contains.
- [[Analyzing-JavaScript-Files]] — mining recovered bundles for storage endpoint URLs.
- [[Crypto-and-Configuration/Readme|Cryptography & Configuration]] — parent module hub.

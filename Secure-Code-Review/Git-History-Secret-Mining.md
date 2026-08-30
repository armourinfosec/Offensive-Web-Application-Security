# Git History Secret Mining

A secret deleted from a repository is not removed from it — Git stores content, not edits, so every credential, key and removed code path that was ever committed remains recoverable until someone deliberately rewrites history and forces garbage collection.

> [!warning] Authorised use only
> History mining recovers live credentials. Extract them only against repositories you are authorised to review, never authenticate with a recovered secret unless credential use is explicitly in scope, and report findings through a channel that does not further expose them. Pasting a recovered key into a hosted validation service is itself a disclosure. All commands below were verified against **git 2.53.0**, **gitleaks** and **trufflehog** as installed on this machine.

---

## Overview

Git is a content-addressed object store with an append-only working model. A commit does not record a diff; it records a tree, and that tree points at blobs — whole file contents, addressed by the SHA-1 (or SHA-256) of their content. When a developer deletes `config.py` and commits, Git writes a *new* tree that no longer references the blob. The blob itself is untouched. It is still in `.git/objects`, still reachable from the earlier commit, and `git show <old-commit>:config.py` prints it back verbatim.

This is why "we removed the key in the next commit" is not a remediation. It is also why history mining is one of the highest-yield passes in a source review: it costs a few minutes, it requires no understanding of the application, and it frequently produces database credentials, cloud keys, signing secrets, internal hostnames, and — just as valuable — *code that was deleted because it was insecure*, which tells you what the application used to do and sometimes still does on an un-upgraded instance.

Three separate recovery surfaces exist, and they need different commands:

| Surface | What lives there | Survives a `git rm`? | Survives a history rewrite? |
|---|---|---|---|
| **Reachable history** | Every version of every tracked file, on every branch and tag | Yes | No |
| **Unreachable objects** | Amended commits, rebased-away commits, `reset --hard` casualties, stashes | Yes | Yes, until `gc` prunes them |
| **Remote-side artefacts** | Force-pushed commits, pull-request refs, forks, CI logs, caches | Yes | Often yes — the rewrite was local |

---

## How It Works

### Deletion is a new tree, not an erasure

Reproduce it in ten seconds. The transcript below is real output from `git 2.53.0`:

```bash
mkdir /tmp/demo && cd /tmp/demo
git init -q -b main
git config user.email a@b.c && git config user.name t

echo 'API_KEY=abc123secret' > config.py
git add . && git commit -qm c1

echo 'API_KEY=os.environ["K"]' > config.py     # "fixed" the hardcoded key
git add . && git commit -qm c2

rm config.py && git add -A && git commit -qm c3   # deleted the file entirely
```

The file is gone from the working tree and from `HEAD`. All three versions are still in the object store:

```bash
git cat-file --batch-all-objects --batch-check='%(objecttype) %(objectname) %(objectsize)'
```

```text
tree 0d725c705909f03d5369866bfe61e2736ca8f9f9 37
tree 32f469ebbe526c0e44e8dec5dcdef9f8733ec951 37
commit 3fd1667532046787a8b8b89cf7c6437ebacba52e 169
tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904 0
commit 4c1824e2ca06a09a23930d780f815d53febc2d57 121
blob c1a060b4335c2a280aa032acc4e30ff31cbd32d6 24
commit c6b1b1334b0448a2f2c7cc95a564bc669e7822f9 169
blob ea93af184b051d5e77ea025b7fa409aa0033bb2b 21
```

Two blobs, two file versions, one of which contains `abc123secret`. `git cat-file -p c1a060b` prints it.

### Unreachable objects survive rewrites

`git commit --amend`, `git rebase`, `git reset --hard` and force-pushes all produce *unreachable* objects: still on disk, no longer pointed at by any ref. They remain until garbage collection prunes them, which by default happens only after the reflog entry expires (90 days for reachable, 30 for unreachable, per Git's `gc.reflogExpire` defaults) and only when `gc` actually runs.

```bash
echo "SECRET_TOKEN=zzz9999" > leak.txt
git add . && git commit -qm c4
git reset -q --hard HEAD~1          # "undone"

git fsck --unreachable --no-reflogs
```

```text
unreachable blob 8f98df2763bc756d1bcb12e3a4dc7e39976a7dd3
unreachable commit d4bd3998c285633c3ad5572b724bce36f2c11952
unreachable tree 3829f59726489914c99eef4481b03044324fcd62
```

The reflog is a second, independent record of the same thing, and is often faster to read:

```bash
git reflog --date=iso
```

```text
c6b1b13 HEAD@{2026-08-20 15:24:11 +0530}: reset: moving to HEAD~1
d4bd399 HEAD@{2026-08-20 15:24:11 +0530}: commit: c4
c6b1b13 HEAD@{2026-08-20 15:24:02 +0530}: commit: c3
3fd1667 HEAD@{2026-08-20 15:24:02 +0530}: commit: c2
4c1824e HEAD@{2026-08-20 15:24:02 +0530}: commit (initial): c1
```

Note the asymmetry: the reflog is **local**. A repository you cloned has your reflog, not the developer's. Unreachable objects, however, can arrive in a clone if the server packed them, and on a bare mirror clone they frequently do.

### Remote-side persistence

Rewriting history locally and force-pushing removes the *ref*, not necessarily the *object*, on the hosting platform:

- **Pull-request and merge-request refs.** GitHub keeps `refs/pull/<n>/head` for every PR ever opened, including PRs whose branches were deleted and whose commits were rebased away. These refs are not fetched by a default clone. Fetch them explicitly.
- **Forks.** A fork is a separate repository sharing an object store on GitHub; a commit force-pushed away from the parent can stay reachable through the fork.
- **Cached and archived copies.** CI build logs, artefact stores, container image layers, dependency caches and third-party mirrors each hold their own copy.
- **Dangling commits by SHA.** On several platforms a commit remains fetchable by its full SHA after the branch is gone, until server-side maintenance runs. If a secret's commit SHA appears in an issue comment, a CI log or a webhook payload, that SHA is a working retrieval key.

The operational consequence: **rotation is the remediation, and scrubbing is cleanup**. Any review that recommends `git filter-repo` without recommending rotation first has given bad advice.

---

## Finding It

### Step 0 — Clone everything, not just the default branch

A plain `git clone` fetches the default branch's history and the remote's branch refs, but not PR refs and not notes. Start with a mirror:

```bash
# bare clone of every ref the server will serve
git clone --mirror https://github.com/<org>/<repo>.git repo.git
cd repo.git
git log --all --oneline | head
```

For an existing non-bare clone, pull every ref including pull-request heads (GitHub's namespace; GitLab uses `refs/merge-requests/<n>/head`):

```bash
git fetch origin '+refs/heads/*:refs/remotes/origin/*'
git fetch origin '+refs/pull/*/head:refs/remotes/origin/pr/*'
git fetch --tags --force
git count-objects -v          # confirm the object count grew
```

> [!note] Scope check
> Fetching PR refs and forks is still repository access, but it is broader access than "clone the repo". Confirm it is in scope before you do it on a client's organisation.

### Step 1 — Pickaxe for known strings

`-S` searches for commits that change the *number of occurrences* of a literal string; `-G` searches for commits whose diff text matches a regex. Both accept `--all` to cover every ref.

```bash
# every commit where this literal appeared or disappeared
git log --all -S 'abc123secret' --oneline

# every commit whose diff mentions the pattern at all (regex)
git log --all -G '(?i)(api[_-]?key|secret|passwd|password|token)\s*[=:]' --oneline

# same, with the diff shown, restricted to a path
git log --all -p -S 'BEGIN RSA PRIVATE KEY' -- config/
```

`-S` is precise and fast; `-G` is broad and noisy. Run `-G` first to find the vocabulary the developers used, then `-S` on the exact strings you found.

### Step 2 — Enumerate deletions

Deleted files are the highest-value target because deletion is what people do to "fix" a leak.

```bash
# every commit that deleted something, with the file names
git log --all --diff-filter=D --name-only --oneline

# every commit that ever touched a path, including through renames and deletions
git log --all --full-history --oneline -- config.py

# print the content as it existed in the commit *before* the deletion
git show 'c6b1b13^:config.py'
```

That last command is the one that pays. Verified output for the demo repository above:

```text
API_KEY=os.environ["K"]
```

Walk back further (`git show 3fd1667^:config.py`) and the hardcoded key appears.

Filenames worth grepping the deletion list for: `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `id_rsa`, `id_ed25519`, `credentials`, `secrets.*`, `settings_local.py`, `application-*.properties`, `web.config`, `wp-config.php`, `database.yml`, `*.kdbx`, `*.sql`, `*.bak`, `*.swp`, `.npmrc`, `.pypirc`, `.netrc`, `.aws/credentials`, `terraform.tfstate`, `*.tfvars`, `docker-compose.override.yml`, `kubeconfig`.

```bash
git log --all --diff-filter=D --name-only --pretty=format:'%H %ad' --date=short \
  | rg -i '\.(env|pem|key|p12|pfx|jks|kdbx|tfvars|tfstate)$|id_rsa|credential|secret|\.npmrc|\.netrc'
```

### Step 3 — Sweep unreachable objects

Reachable history is what the tools scan by default. The objects nobody can reach are where an amended "oops, removed the key" commit lives.

```bash
git fsck --unreachable --no-reflogs
git fsck --lost-found                 # writes dangling blobs to .git/lost-found/

# dump every unreachable blob's content and grep it
git fsck --unreachable --no-reflogs \
  | awk '$2=="blob"{print $3}' \
  | while read -r sha; do
      if git cat-file -p "$sha" | rg -q -i 'api[_-]?key|secret|password|BEGIN .*PRIVATE KEY'; then
        echo "=== $sha"
        git cat-file -p "$sha" | head -20
      fi
    done
```

Also read the local artefacts if you have the developer's actual clone rather than a fresh one:

```bash
git reflog --date=iso --all
git stash list
cat .git/packed-refs
ls -la .git/lost-found/ 2>/dev/null
```

### Step 4 — Run the dedicated scanners

Both **gitleaks** and **trufflehog** are installed here. They are pattern-and-entropy engines over the same object store you just walked by hand; run them to catch what your vocabulary missed, not instead of the manual pass.

**gitleaks** — verified flags from `gitleaks git --help` on the installed build:

```bash
# scan a repository's git history; --redact hides the secret in output
gitleaks git /path/to/repo --no-banner --redact -v

# pass arbitrary git-log options through, e.g. to cover every ref
gitleaks git /path/to/repo --no-banner --log-opts="--all"

# machine-readable report; also: csv, junit, sarif, template
gitleaks git /path/to/repo --no-banner -f json -r findings.json

# scan a directory tree with no git history (an extracted archive, a deploy dir)
gitleaks dir /path/to/tree --no-banner -v
```

Verified verbose output on a test repository whose only commit containing the token had already been deleted:

```text
Finding:     REDACTED
Secret:      REDACTED
RuleID:      github-pat
Entropy:     4.821928
File:        settings.py
Line:        1
Commit:      6be045ef7f4756774d03269d5e14ce00aeb08018
Author:      t
Email:       a@b.c
Date:        2026-08-20T09:59:48Z
Fingerprint: 6be045ef7f4756774d03269d5e14ce00aeb08018:settings.py:github-pat:1
```

Useful supporting flags on this build: `-c/--config` for a custom TOML ruleset, `--enable-rule` to run named rules only, `-b/--baseline-path` to suppress known findings, `--max-decode-depth` for base64-wrapped secrets, and `--exit-code` for CI gating.

**trufflehog** — its differentiator is **verification**: for many detector types it calls the provider's API to determine whether the credential is still live.

```bash
# scan a local repository (note the file:// URI form)
trufflehog git file:///path/to/repo --no-update

# only report credentials confirmed live by the provider
trufflehog git file:///path/to/repo --results=verified --no-update

# do not touch provider APIs at all — the correct default on a client engagement
trufflehog git file:///path/to/repo --no-verification --results=unverified --no-update

# JSON for triage, and a non-zero exit if anything is found
trufflehog git file:///path/to/repo -j --fail --no-update

# a scanned filesystem tree rather than a repository
trufflehog filesystem /path/to/tree --no-update
```

Verified output shape (`--no-verification --results=unverified`):

```text
Found unverified result 🐷🔑❓
Detector Type: Github
Decoder Type: PLAIN
Raw result: ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8
Rotation_guide: https://howtorotate.com/docs/tutorials/github/
Commit: 6be045ef7f4756774d03269d5e14ce00aeb08018
File: settings.py
Line: 1
```

> [!caution] Verification is an authenticated request from your machine
> `--results=verified` makes trufflehog authenticate to the provider with the client's credential. That is credential use, it is logged on the provider side, and it may be outside scope. Default to `--no-verification` and ask before turning it on.

Both tools scan diffs, so a secret introduced and never changed in a single-commit repository can be missed by a default invocation. Combine the scanner with the manual object walk in Step 3, and note that gitleaks maintains allowlists for documented example values — the AWS documentation key `AKIAIOSFODNN7EXAMPLE` is correctly *not* reported, which is a reason to also read the raw blobs yourself.

### Step 5 — Mine deleted code, not just secrets

The other half of the yield. Removed code tells you what the application used to do, and half the time an old code path is still routable.

```bash
# commits whose message admits the fix — often the fastest lead
git log --all --oneline -i --grep='security\|vuln\|CVE\|hotfix\|sanitize\|escape\|auth bypass'

# every deleted PHP/JSP/ASPX file — forgotten controllers and debug endpoints
git log --all --diff-filter=D --name-only --pretty=format:'%H' \
  | rg -i '\.(php|jsp|aspx|ashx|cgi|rb)$' | sort -u

# who touched authentication, and what did they take out
git log --all -p --follow -- src/auth/ | rg '^-' | rg -i 'if |auth|role|token' | head -50
```

Look specifically for: debug or backdoor endpoints removed before release, a validation function deleted during a refactor, hardcoded test accounts, an `.htaccess` that once restricted a directory, and commits reverting a security fix. Cross-reference anything you find with the live application — a deleted file is frequently still deployed on an instance that has not been redeployed since.

---

## Exploitation

Recovering the string is the easy part; the review value comes from establishing what it opens and whether it still works.

**1. Establish the blast radius on paper first.** For each recovered secret, record: what system it authenticates to, what privileges it carries, whether the system is internet-reachable, and whether the secret is shared across environments. A staging database password that is also the production password is a critical finding even if the staging host is internal.

**2. Establish liveness without using the credential where possible.** Prefer indirect evidence: is the key format one the provider still issues; does the repository contain a rotation date; does the CI configuration still reference the same variable name. Where credential use *is* in scope, agree the specific test in advance and use the least-privileged operation that proves validity — a `GET /user` rather than a write.

**3. Chain into the application.** Secrets recovered from history feed directly into the chains described in [[Authentication-Bypass-Chain-Discovery]]:

| Recovered artefact | What it unlocks |
|---|---|
| Database credentials | Direct data access; often a path to writing a webshell via `INTO OUTFILE`. |
| Application signing key (`SECRET_KEY`, JWT HMAC secret, `machineKey`) | Forge sessions and tokens for any user — see [[JWT-Authentication-Bypass-via-Weak-Signing-Key]] and [[ASP-NET-ViewState-Attacks]]. |
| Cloud provider key | Instance metadata, storage buckets, sometimes the deployment pipeline. |
| CI/CD token or deploy key | Write access to the pipeline, which is write access to production — see [[CI-CD-Pipelines]]. |
| Private TLS or SSH key | Impersonation, decryption of captured traffic, host access. |
| Third-party API key | Data egress and, for payment or mail providers, a fraud path. |
| Deleted source file | A forgotten endpoint that may still be routable on the live host. |

**4. Prove the deleted-endpoint case directly.** If history shows `admin/debug.php` was deleted in 2023 but the target has not been redeployed, request it:

```bash
git log --all --diff-filter=D --name-only --pretty=format:'%h %ad %s' --date=short \
  | rg -i '\.php$' | awk '{print $NF}' | sort -u > deleted-paths.txt

ffuf -w deleted-paths.txt -u https://target.example/FUZZ -mc 200,301,302,401,403 -ac
```

`ffuf` is installed here; `-w` supplies the wordlist, `-u` the URL with the `FUZZ` marker, `-mc` the matched status codes and `-ac` enables automatic filtering of the calibration baseline. Confirm scope before running it.

---

## Impact

| Finding | Typical severity | Rationale |
|---|---|---|
| Internal hostname or path in history | Informational | Aids mapping; no direct access. |
| Expired or already-rotated credential | Low | Evidence of process failure, no live access. |
| Live third-party API key, read-only scope | Medium | Data exposure limited by scope. |
| Live database credentials, network-restricted | High | Full data access from any position inside the perimeter. |
| Live application signing key | Critical | Universal session forgery; authentication ceases to mean anything. |
| Live cloud provider key or CI/CD token | Critical | Infrastructure and pipeline compromise; escapes the application boundary. |
| Private key for a production TLS certificate | Critical | Impersonation and traffic decryption. |
| Deleted-but-deployed administrative endpoint | High to Critical | Unauthenticated privileged functionality on the live host. |

Two aggravating factors raise the rating: the secret is present in a **public** repository (assume it is already harvested — public-repo credentials are scraped within minutes of a push), and the secret is **shared across environments**, which turns any single leak into a production leak.

---

## Detection

Repository owners can catch this, and can tell whether it has already been exploited.

- **Pre-receive and pre-commit scanning.** `gitleaks` runs in both positions — `gitleaks git --pre-commit --staged` for the local hook and `gitleaks dir` or `gitleaks git` in CI with `--exit-code 1` to fail the build. A pre-commit hook prevents the problem; a CI gate catches what the hook was bypassed for.
- **Provider-side secret scanning.** GitHub Advanced Security, GitLab Secret Detection and equivalent platform features scan pushes, including to private repositories, and many providers accept automatic revocation callbacks. Enable push protection, not just alerting.
- **Provider credential telemetry.** The decisive signal is on the credential's own side: cloud provider access logs showing use from an unfamiliar address or user agent, API keys used outside their expected source ranges, database logins from outside the application subnet. A leaked key that has never been used elsewhere and a key already in an attacker's hands look identical in the repository and completely different in the provider's logs.
- **Fetches of unusual refs.** Repeated `refs/pull/*` fetches or `--mirror` clones from an address that is not CI is a reconnaissance signal on self-hosted platforms.
- **Anomalous clone volume** from a single account, especially of archived or low-traffic repositories.
- **Requests to long-deleted paths** in web server logs — a 404 spike on filenames that only ever existed in history means someone is doing exactly what Step 5 above describes.

Instrument the audit so a chain is reconstructable: correlate the commit SHA of a leaked secret, the time the repository became public, and the first anomalous use of that credential.

---

## Remediation

Order matters. Doing these in the wrong order leaves the secret live while you spend a day rewriting history.

**1. Rotate first, always.** Treat every secret ever committed as compromised, whether or not you can prove use, and whether or not the repository was public. Rotation is the only step that actually removes the attacker's capability. Revoke the old credential rather than merely issuing a new one — an un-revoked old key is still a valid key.

**2. Then remove it from history.** `git-filter-repo` is installed here and is the tool the Git project recommends over the deprecated `filter-branch`; BFG Repo-Cleaner is the other common choice. Work on a fresh mirror clone, never on someone's working copy.

```bash
# path removal: excise a file from every commit on every ref
git clone --mirror https://github.com/<org>/<repo>.git repo.git
cd repo.git
git filter-repo --invert-paths --path config/credentials.yml --force

# content replacement: leave the file, redact the string
printf 'ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8==>REMOVED\n' > expressions.txt
git filter-repo --replace-text expressions.txt --force
```

Verified behaviour on git 2.53.0: after `--replace-text`, `git log --all -p` shows the literal replaced by `REMOVED` in every commit, and filter-repo repacks and drops the old objects locally. Both operations **rewrite every commit SHA from the change point onward**, which breaks every clone, open pull request, tag signature and SHA reference in issues and CI configuration. Plan the coordination before you run it.

**3. Force the remote side to actually drop the objects.** Pushing the rewritten history is not sufficient. On a hosted platform, open a support request asking for garbage collection and for stale PR refs to be dropped; on self-hosted infrastructure, run `git reflog expire --expire=now --all && git gc --prune=now --aggressive` on the server copy. Delete or rewrite forks. Purge CI logs, caches and artefacts that contain the value.

**4. Prevent recurrence structurally.**

- Keep secrets out of the repository entirely: environment variables injected at deploy time, or a secret manager (Vault, AWS Secrets Manager, Azure Key Vault, GCP Secret Manager, Kubernetes secrets with encryption at rest).
- Commit a `.env.example` with placeholder values and `.gitignore` the real `.env`. Note that `.gitignore` only prevents *future* accidental adds — it does nothing about what is already committed, and `git add -f` overrides it.
- Enforce short credential lifetimes and automatic rotation so a future leak has a bounded window.
- Scope every credential to the minimum permission set; a leaked read-only key is a medium, a leaked admin key is a critical.
- Add the pre-commit hook *and* the CI gate. One catches the mistake, the other catches the bypassed hook.
- Audit periodically rather than only at release: run `gitleaks git . --log-opts="--all"` over the full history on a schedule, because a new detector rule can find a secret that was invisible last quarter.

**5. Document what was exposed and for how long.** The disclosure obligation depends on the window between the commit and the rotation, not on whether anyone noticed. Record the commit SHA, the first-exposed timestamp, the rotation timestamp, and the provider-side evidence of use or non-use.

---

## References

- [Git documentation — `git log` (`-S`, `-G`, `--diff-filter`, `--all`, `--full-history`)](https://git-scm.com/docs/git-log)
- [Git documentation — `git fsck`](https://git-scm.com/docs/git-fsck)
- [Git documentation — `git reflog`](https://git-scm.com/docs/git-reflog)
- [Git documentation — `git cat-file`](https://git-scm.com/docs/git-cat-file)
- [Pro Git, Chapter 10 — Git Internals: Git Objects](https://git-scm.com/book/en/v2/Git-Internals-Git-Objects)
- [git-filter-repo documentation](https://github.com/newren/git-filter-repo) — the Git project's recommended history-rewriting tool.
- [BFG Repo-Cleaner](https://rtyley.github.io/bfg-repo-cleaner/) — alternative rewriter; not installed on this machine.
- [gitleaks project](https://github.com/gitleaks/gitleaks) — flags in this note verified against the installed build's `--help`.
- [trufflehog project](https://github.com/trufflesecurity/trufflehog) — flags verified against the installed build's `--help`.
- [GitHub Docs — Removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
- [GitHub Docs — About secret scanning and push protection](https://docs.github.com/en/code-security/secret-scanning/about-secret-scanning)
- [CWE-540: Inclusion of Sensitive Information in Source Code](https://cwe.mitre.org/data/definitions/540.html)
- [CWE-798: Use of Hard-coded Credentials](https://cwe.mitre.org/data/definitions/798.html)

---

## Related

- [[Source-Code-Review-Methodology]] — the review workflow that history mining is the first pass of.
- [[Authentication-Bypass-Chain-Discovery]] — where a recovered signing key becomes universal session forgery.
- [[Dependency-and-SCA-Review]] — the other zero-understanding-required first pass over a repository.
- [[Patch-Diffing]] — reading commits for what a fix removed, applied to a vendor's release rather than a client's history.
- [[Static-Analysis-Rule-Authoring]] — writing custom detector rules when the stock gitleaks ruleset misses a house credential format.
- [[Misconfiguration-Vulnerabilities]] — an exposed `.git` directory on a web server, which is what makes this technique reachable black-box.
- [[API-Keys---KeyHacks]] — determining what a recovered third-party key actually grants.
- [[Analyzing-JavaScript-Files]] — the client-side counterpart, where secrets leak through bundles rather than history.
- [[CI-CD-Pipelines]] — pipeline tokens recovered from history, and the logs that leak them independently.
- [[ASP-NET-ViewState-Attacks]] — the concrete impact of a recovered `machineKey`.
- [[JWT-Authentication-Bypass-via-Weak-Signing-Key]] — the concrete impact of a recovered HMAC secret.
- [[Weak-Randomness-and-Token-Prediction]] — what to do when history reveals the token generator rather than the token.

# CI-CD Pipelines

A continuous-integration/continuous-delivery pipeline leaves fingerprints on the production web application — an exposed `.git` directory, a committed CI config, a source map, an API key baked into a bundle, or a build webhook — and this note covers only those artefacts, the ones a web tester finds from the *outside* without any access to the pipeline itself.

> [!warning] Authorized use only
> Reconstructing source from an exposed `.git` directory, harvesting secrets from client bundles, and probing webhook endpoints all touch material the owner did not intend to publish. Stay within the engagement scope: a leaked cloud key or database credential is a live secret — report it for rotation, do not use it to pivot beyond what your authorization covers.

---

## Overview

This note is deliberately narrow. General pipeline security — runner hardening, poisoned dependencies inside the build, SLSA provenance, secrets management on the CI platform — is a **DevOps** discipline and is out of scope here. What a web application penetration tester assesses is the *residue* the pipeline deposits on the public origin:

| Artefact reachable over HTTP | What it leaks | Worst case |
|---|---|---|
| `.git/` directory | Full source history | Source recovery → hardcoded secrets, logic review |
| CI config (`.gitlab-ci.yml`, `.github/`, `Jenkinsfile`) | Build steps, internal hostnames, registry paths | Secret names, internal topology |
| Source maps (`*.js.map`) | Original, un-minified/un-transpiled front-end source | Client logic, hidden endpoints, comments |
| Client bundles (`main.[hash].js`) | Everything shipped to the browser | Embedded API keys, endpoints, feature flags |
| Build metadata (`BUILD_INFO`, `version.json`, `env.js`) | Commit hash, branch, environment name | Recon, staging URLs |
| Webhook receivers (`/hooks`, `/__webhook`, deploy endpoints) | Pipeline trigger surface | Unauthenticated deploy/CI trigger |

The unifying failure is that the *deployment step* copies more than the runtime needs — a whole repository instead of a built artefact, or a bundle with its debug map — onto a web root that anyone can fetch.

---

## How It Works

A modern front-end build transpiles, bundles and minifies source into a handful of hashed files, and the pipeline `rsync`s or `docker COPY`s a directory to the web root. Two things go wrong from a tester's point of view:

1. **The deploy copies the VCS metadata.** A `git clone` on the CI runner followed by "deploy the working directory" ships `.git/` along with the app. Every commit, including ones that *removed* a secret, is recoverable — `git rm` does not erase history.
2. **The deploy ships debug aids.** Source maps and un-minified bundles are meant for a developer's browser DevTools, but a `production=false` build or a forgotten `devtool` setting leaves them on the public origin, un-referenced or referenced by a `//# sourceMappingURL=` comment.

Neither requires any access to the pipeline. Both are found with an unauthenticated GET.

---

## Finding It

### Exposed `.git` directory

The single highest-value CI/CD artefact. If `.git/HEAD` returns a valid ref, the whole repository is usually reconstructable.

```bash
# Probe — a 200 with "ref: refs/heads/..." confirms exposure
curl -s https://target/.git/HEAD
curl -s https://target/.git/config          # remote URL, sometimes an embedded token
curl -s https://target/.git/logs/HEAD       # commit walk, author emails
```

```bash
# Reconstruct. git-dumper is the standard tool (NOT installed here:
# `command -v git-dumper` returns nothing — install from the project:
#   pip install git-dumper)
git-dumper https://target/.git/ ./loot
cd loot && git log --oneline && git show <commit>   # review removed secrets in history
```

Even without directory listing (`autoindex off`), the pack and index files are at predictable paths (`.git/index`, `.git/objects/pack/…`), which is exactly what `git-dumper` walks.

### CI configuration files over HTTP

The same "deployed the whole repo" mistake exposes the pipeline definition:

```bash
for f in .gitlab-ci.yml .github/workflows/deploy.yml Jenkinsfile \
         .circleci/config.yml azure-pipelines.yml bitbucket-pipelines.yml \
         .travis.yml Dockerfile docker-compose.yml .env .env.production; do
  code=$(curl -s -o /dev/null -w '%{http_code}' "https://target/$f")
  echo "$code  $f"
done
```

These rarely contain the secret *value* (good pipelines inject those from a vault), but they leak **secret names, internal registry hostnames, deploy targets, and staging URLs** — high-grade recon. A `.env` or `.env.production` that *does* return 200 is frequently the real jackpot.

### Source maps and un-minified bundles

```bash
# Pull the page, list its bundles, then check each for a sibling .map
curl -s https://target/ | grep -oE 'src="[^"]+\.js"'
for js in main.js app.abcd1234.js vendor.js; do
  curl -s -o /dev/null -w '%{http_code} %{url_effective}\n' "https://target/static/js/$js.map"
done
# Also grep the bundle itself for the pointer comment
curl -s https://target/static/js/main.abcd1234.js | grep -o 'sourceMappingURL=.*'
```

A `.js.map` hands you the **original source tree** — component names, commented-out endpoints, TODOs naming internal systems, and any client-side "hidden" admin routes. Reconstruct the tree with a source-map unpacker (e.g. `sourcemapper` — not installed here; cite the project).

### Secrets in client bundles

Everything shipped to the browser is readable. Front-end frameworks routinely inline `process.env.REACT_APP_*` / `VITE_*` / `NG_*` values at build time, and developers mistakenly place server-side keys among them.

```bash
# High-signal secret patterns across all served JS
curl -s https://target/static/js/main.js | grep -noE \
 'AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|sk_live_[0-9A-Za-z]{24,}|ghp_[0-9A-Za-z]{36}|xox[baprs]-[0-9A-Za-z-]+'
```

`trufflehog` and `gitleaks` — both installed here (`/usr/bin/trufflehog`, `/usr/bin/gitleaks`) — run over a `git-dumper`ed repo or a downloaded bundle directory and classify secrets with entropy plus verification:

```bash
trufflehog filesystem ./loot --only-verified          # verify keys are live
gitleaks detect --source ./loot --no-git -v            # regex/entropy scan of dumped files
```

For key-specific validation and abuse context, see [[API-Keys---KeyHacks]]; for reading the front-end source generally, [[Analyzing-JavaScript-Files]].

### Webhook and deploy endpoints exposed by the pipeline

Pipelines often stand up an HTTP receiver on the app origin — a GitHub/GitLab webhook, a "redeploy" hook, a CI status callback. If it is reachable and unauthenticated (or protected only by a signature secret that leaked via one of the routes above), it becomes a control-plane bug.

```bash
for p in /hooks /webhook /__webhook /deploy /ci /gitlab /github-webhook/ \
         /jenkins /build /rebuild /api/deploy; do
  echo "$(curl -s -o /dev/null -w '%{http_code}' https://target$p)  $p"
done
```

- A webhook that triggers a build/deploy on request is an unauthenticated pipeline trigger — at minimum denial of service, at worst arbitrary deploy.
- Webhooks that accept a payload and reflect or process it can expose SSRF or injection into the build — but confirming that usually needs pipeline visibility, so from the outside limit the claim to "unauthenticated trigger reachable" unless you can demonstrate more.

---

## Exploitation

The outside-in chain almost always runs **disclosure → secret → access**, not a direct code path:

```text
.git exposed ──> git-dumper ──> git log history ──> committed AWS key (later "removed")
                                                        │
client bundle ──> grep ──> VITE_API_TOKEN ─────────────┤
                                                        ▼
                                              trufflehog --only-verified
                                                        │  (key is live)
                                                        ▼
                                     authenticated API / cloud access  ── report for rotation
```

A source map or dumped repo also feeds every *other* test in the engagement: it reveals endpoints for [[Access-Control-Vulnerabilities-in-Web-Applications|access-control]] testing, internal hostnames for [[Server-Side-Request-Forgery|SSRF]], and server-side logic for [[Source-Code-Review-Methodology|code review]]. Treat CI/CD artefact disclosure as a recon multiplier, not just a standalone finding.

Keep the claim honest: from the outside you are proving *disclosure* and, where a secret is live, *access*. Do not assert "pipeline compromise" unless you can actually trigger the pipeline.

---

## Impact

| Finding | Typical severity | Why |
|---|---|---|
| Live secret (cloud key, DB creds) in bundle or `.git` history | Critical | Direct access to backend systems, often beyond the web app |
| Full source recovery via `.git` | High | Enables whitebox review, exposes further secrets and logic |
| Unauthenticated webhook that triggers deploy/build | High | Pipeline control / DoS from the internet |
| Source maps / un-minified bundles exposed | Medium | Front-end source, hidden endpoints, easier attack of everything else |
| CI config with internal hostnames / secret names | Low–Medium | Recon; rarely the secret value itself |
| Build metadata (commit, branch, env) | Low | Fingerprinting and staging discovery |

Severity turns entirely on whether a disclosed secret is *live* — `trufflehog --only-verified` is what separates a critical from an informational.

---

## Detection

Defender-side, for the team running the site:

- **Alert on requests to `/.git/`, `/.svn/`, `/.hg/` and CI config paths** at the edge (WAF/CDN) — no legitimate client fetches `.git/HEAD` or `.gitlab-ci.yml`. A burst is `git-dumper` or a directory-enumeration scan.
- **Monitor for `.map` requests** in access logs if source maps should not be public; a spike indicates someone is unpacking your front end.
- **Scan your own public origin** on a schedule with the same tools an attacker uses — `git-dumper` dry run, `trufflehog`/`gitleaks` over the served bundle, a probe list of CI config paths — so you find the exposure before a tester does.
- **Watch webhook/deploy endpoints** for requests without a valid signature header or from unexpected source IPs, and rate-limit them.
- **Diff deployed artefacts against the intended manifest** in the pipeline itself — a deploy that ships `.git/` or a `.map` is a build-config defect the pipeline can catch and fail on.

---

## Remediation

- **Never deploy the VCS directory.** Deploy a *built artefact*, not a working clone; if a clone is unavoidable, delete `.git/` in the release step and block `location ~ /\.git` at the web server (`deny all` / return 404).
- **Deny dotfiles and config at the edge.** A single web-server rule blocking `\.(git|svn|hg|env)` and known CI filenames (`gitlab-ci.yml`, `Jenkinsfile`, `Dockerfile`, `.github/`) stops the whole class.
- **Do not ship source maps to production**, or restrict them to an authenticated/internal host and upload them to your error-monitoring service out of band rather than serving them publicly.
- **Keep server-side secrets out of client builds.** Only genuinely public values belong in a `REACT_APP_*` / `VITE_*` / `NG_*` variable; anything that authenticates to a backend must live server-side. Assume every value inlined at build time is public.
- **Rotate any secret that ever touched a client bundle or a committed file** — presence in git history or a shipped bundle means it is burned, `git rm` notwithstanding. Scrub history (`git filter-repo`/BFG) *and* rotate.
- **Authenticate and sign webhook receivers**, validate the signature, restrict source IPs to the CI provider's ranges, and rate-limit; never let a deploy be triggered by an unauthenticated GET.
- **Gate the pipeline on a secret scan** (`gitleaks`/`trufflehog`) so a commit carrying a key fails the build rather than reaching production.

---

## References

- [OWASP WSTG — Review Webpage Content for Information Leakage (WSTG-INFO-05) and Map Application Architecture (WSTG-INFO-10)](https://owasp.org/www-project-web-security-testing-guide/).
- [OWASP Top 10 2021 — A05: Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/).
- [git-dumper](https://github.com/arthaud/git-dumper) — reconstruct a repository from an exposed `.git/` (not installed here).
- [trufflehog](https://github.com/trufflesecurity/trufflehog) — verified secret detection over filesystems and git history (installed: `/usr/bin/trufflehog`).
- [gitleaks](https://github.com/gitleaks/gitleaks) — regex/entropy secret scanning (installed: `/usr/bin/gitleaks`).
- [Webpack `devtool` / source map configuration](https://webpack.js.org/configuration/devtool/) — how source maps are (mis)configured for production.

---

## Related

- [[Analyzing-JavaScript-Files]] — reading front-end bundles and source maps for endpoints and secrets.
- [[API-Keys---KeyHacks]] — validating and understanding the impact of a leaked API key.
- GitHub-Recon — the source-repository side of secret and pipeline recon.
- Sensitive-Information-Disclosure — the broader class this CI/CD residue belongs to.
- [[Modern-Web-and-API-Attacks/Dependency-Confusion|Dependency Confusion]] — a supply-chain attack a tester can also reach from artefact/registry names leaked in CI config.
- [[Misconfiguration-Vulnerabilities]] — exposed dotfiles and config as a server misconfiguration.
- [[Source-Code-Review-Methodology]] — what to do with source once `.git` or a source map hands it to you.

# Dependency Confusion

Dependency confusion is the supply-chain flaw in which an organisation's *internal* package name is also resolvable from a *public* registry, so a package manager on a developer laptop or a build agent silently fetches a stranger's code instead of the company's own.

> [!warning] This is a finding you report, not an exploit you run
> Proving dependency confusion by publishing a package means uploading code to a public registry under a name real engineers will install. That code executes on machines belonging to people outside your engagement, it cannot be cleanly withdrawn once lockfiles and mirrors have cached it, and it almost certainly breaches both the registry's terms of service and computer-misuse law. The verifiable part of the finding — *this internal name is unclaimed on the public registry* — needs nothing more than an HTTP request that returns `404`. Stop there, and read the "Verifying without exploiting" section before you touch a publish command.

---

## Overview

There is no CWE that names this attack, but [CWE-427: Uncontrolled Search Path Element](https://cwe.mitre.org/data/definitions/427.html) describes it precisely. Its extended description reads: *"In software package management frameworks (e.g., npm, RubyGems, or PyPi), the framework may identify dependencies on third-party libraries or other packages, then consult a repository that contains the desired package. The framework may search a public repository before a private repository."* The weakness is not in any one package — it is in the **resolution order**, and in the fact that most package managers flatten several configured sources into a single namespace and then pick the highest version number they find anywhere.

The class was named and demonstrated at scale by Alex Birsan in a Medium post published on **10 February 2021**, *"Dependency Confusion: How I Hacked Into Apple, Microsoft and Dozens of Other Companies"*. He identified internal package names, published packages with those names to npm, PyPI and RubyGems at absurdly high version numbers, and had benign call-home code execute inside dozens of major enterprises, earning over **$130,000** in bug bounties.

It is not a historical curiosity. In December 2022 the PyTorch project suffered a live incident of exactly this shape: a malicious `torchtriton` package was uploaded to PyPI with the same name as one PyTorch shipped on its own nightly index. The project's advisory states plainly, *"Since the PyPI index takes precedence, this malicious package was being installed instead of the version from our official repository. This design enables somebody to register a package by the same name as one that exists in a third party index, and pip will install their version by default."* Anyone who installed PyTorch-nightly on Linux via pip **between 25 and 30 December 2022** got a binary that exfiltrated `/etc/hosts`, `/etc/passwd`, `$HOME/.gitconfig`, `$HOME/.ssh/*` and the first 1,000 files in `$HOME` over encrypted DNS.

**Why this sits in a web-application course.** The vulnerability lives in a build pipeline, but the *evidence* is served to your browser. Every JavaScript bundle, source map, error page and stray manifest a web application publishes is a list of the module names that application is built from — and among them are the internal ones. A web tester is often the only person on an engagement looking at that surface, and finding an unclaimed internal name in a source map is a five-minute, entirely passive check.

---

## How It Works

The same flaw appears in every language ecosystem that lets a project resolve packages from both a
public and a private source. The client and the registry hostname change; the resolution problem does not.

| Ecosystem | Client | Public registry | Where the private source is configured |
| --- | --- | --- | --- |
| Node.js | `npm`, `yarn`, `pnpm` | `registry.npmjs.org` | `registry=` / `@scope:registry=` in `.npmrc` |
| Python | `pip`, `poetry` | `pypi.org` | `--index-url` (replaces) vs `--extra-index-url` (adds) |
| Ruby | `gem`, `bundler` | `rubygems.org` | `source` blocks in the `Gemfile` |
| .NET | `nuget`, `dotnet` | `api.nuget.org` | `<packageSourceMapping>` in `nuget.config` |
| Java | `maven`, `gradle` | Maven Central | `<repositories>` ordering in `pom.xml` |

### The resolution order is the vulnerability

**npm.** An unscoped name has exactly one home. The default registry is `https://registry.npmjs.org/` (verify with `npm config get registry`), and a bare `acme-auth-sdk` in `package.json` resolves there unless something redirects it. Organisations that publish `acme-auth-sdk` to an internal Verdaccio or Artifactory, but leave the public name unclaimed, have created the gap: any consumer whose `.npmrc` is missing, stale, or unavailable on a fresh CI runner falls back to the public registry and gets whatever is there.

**pip.** The problem is `--extra-index-url`, which *adds* an index rather than replacing one. pip flattens all configured indexes into a single namespace and selects the highest version. PEP 708, *Extending the Repository API to Mitigate Dependency Confusion Attacks*, described the situation as *"the standard behavior in Python installation tools is to implicitly flatten these multiple namespaces into one that contains the files from all namespaces"* — and note its status: the PEP was ultimately **rejected**, after three years provisionally accepted, because neither PyPI nor pip implemented it. There is no standard mitigation coming; configuration is the fix.

The two flags are one word apart in name and worlds apart in effect:

```bash
# --index-url REPLACES the index: only the internal repository is ever consulted.
pip install --index-url https://pip.company.com/simple/ company-oauth

# --extra-index-url ADDS an index: the internal repository *and* public PyPI are both
# consulted, and the highest version found in either one wins.
pip install --extra-index-url https://pip.company.com/simple/ company-oauth
```

So when `company-oauth` exists both on PyPI and in the private repository, the second command does not
prefer the private copy because it is private — it prefers whichever copy carries the higher version
number, and an attacker chooses that number.


**NuGet.** Microsoft's own documentation states: *"By default, NuGet will search all configured package sources when it needs to download a package. When a package exists on multiple sources, it may not be deterministic which source the package will be downloaded from."*

### Version numbers decide the winner

Where the resolver considers several sources, the highest version wins. This is why the classic proof-of-concept publishes `9.9.9` or `99.0.0`: it does not need to be newer than the internal package by one release, it needs to beat every version the internal registry will ever hold. A range specifier such as `^1.2.0` limits that, but plenty of internal manifests use `*`, `latest`, or no lockfile at all.

### Execution happens at install time, not at import time

The payload does not wait for someone to `require()` it. npm runs lifecycle scripts as part of installation, in this order:

```text
preinstall
install
postinstall
prepublish
preprepare
prepare
postprepare
```

`ignore-scripts` defaults to `false` (verified: `npm config get ignore-scripts` → `false` on npm 11.16.0), so a `postinstall` in a malicious package executes the moment `npm install` resolves it — on a developer's laptop, or on a CI runner holding deployment credentials. The Python equivalent is arbitrary code in `setup.py`, evaluated at build or install time.

That is why the blast radius is a build environment rather than a browser: cloud credentials in environment variables, SSH keys, `.npmrc` tokens, source code, and network reachability into internal ranges.

The Python form of the same trick is a `setup.py` whose metadata claims a name the target already depends
on, at a version no internal release will ever reach. It is worth being able to *recognise* one: only
`name` and `version` are load-bearing, and everything around them is camouflage copied verbatim from the
legitimate project so the listing looks plausible.

```python
# Illustrative only — the shape of a squatted package, not something to publish.
setup(
    name='nmap',                              # the name the victim's manifest asks for
    description='Map numbers from one range to another',
    version='99.9.9',                         # high enough to beat any internal release
    author='Anton Agestam',                   # metadata copied from the real project
    author_email='msn@antonagestam.se',
    packages=find_packages(),
    url='https://github.com/antonagestam/nmap/',
    license='MIT License',
    classifiers=[
        'Intended Audience :: Developers',
        'Operating System :: OS Independent',
        'Programming Language :: Python :: 3.5',
        'License :: OSI Approved :: MIT License',
        'Topic :: Utilities',
    ]
)
```

`setup.py` is *executed* by the installer in order to produce that metadata, so code in the file — or in a
`cmdclass` install hook — runs before a single line of the package is ever imported. The beacon a
proof-of-concept typically fires at that moment collects the cheapest facts that prove execution and
locate the victim: **username**, **hostname**, the **absolute installation path** and the working
directory, usually exfiltrated over DNS because DNS escapes egress filtering more often than HTTP does.
Those four values are also exactly why an unauthorised proof of concept is unlawful collection of data
about third parties — see the warning below.

---

## Finding It

The whole discovery phase is passive and read-only. You are collecting **internal package names** from the public web surface, then asking a public registry whether each one is claimed.

### 1. Source maps — the highest-yield source

A `.js.map` contains a `sources` array holding the original module paths, and for anything bundled from `node_modules` that array is a verbatim dependency list, internal packages included.

```bash
# Find the map references a bundle advertises
curl -s https://app.example.com/static/js/main.4f2a1c.js | tail -c 200
# //# sourceMappingURL=main.4f2a1c.js.map

# Pull every module path out of the map, keep the scoped ones
curl -s https://app.example.com/static/js/main.4f2a1c.js.map \
  | jq -r '.sources[]' \
  | grep -oE '@[a-z0-9._-]+/[a-z0-9._-]+' \
  | sort -u
# @acme/auth-sdk
# @acme/design-tokens
# @acme/feature-flags
# @sentry/browser
```

Unscoped internal packages are harder to separate from public ones, so extract everything and difference it against the registry in step 5:

```bash
curl -s https://app.example.com/static/js/main.4f2a1c.js.map \
  | jq -r '.sources[]' \
  | grep -oE 'node_modules/[^/]+(/[^/]+)?' \
  | sed 's#node_modules/##' | sort -u > candidates.txt
```

### 2. The bundle itself, when the map is absent

Webpack, Vite and Rollup leave module paths, license banners and comment headers in the output even after minification:

```bash
curl -s https://app.example.com/static/js/main.4f2a1c.js \
  | grep -ohE '(@[a-z0-9._-]+/)?[a-z0-9._-]{3,}(?=/(dist|lib|src|es)/)' | sort -u

# License banners frequently name every bundled package
curl -s https://app.example.com/static/js/main.LICENSE.txt | grep -iE '^/\*!|@license|name:'
```

[[Analyzing-JavaScript-Files]] covers this surface in depth, and katana or [[Get-all-urls]] will enumerate the script and map URLs to feed it.

### 3. Manifests served from the web root

More common than it should be, especially on applications deployed by copying a repository directory:

```bash
for p in package.json package-lock.json yarn.lock composer.json composer.lock \
         requirements.txt Pipfile.lock pom.xml .npmrc; do
  code=$(curl -s -o /dev/null -w '%{http_code}' "https://app.example.com/$p")
  [ "$code" = "200" ] && echo "FOUND $p"
done
```

> [!caution] A retrievable `.npmrc` is a worse finding than the one you were looking for
> `.npmrc` and `.pypirc` embed registry **authentication tokens**. If one is served over HTTP, stop, treat it as a leaked credential, and escalate it immediately — see [[API-Keys---KeyHacks]]. Do not use the token.

### 4. Error messages and stack traces

Server-rendered applications and SSR frameworks leak module names when a build is broken or a route throws:

```text
Error: Cannot find module '@acme/config-loader'
ModuleNotFoundError: No module named 'acme_internal_client'
Failed to resolve import "@acme/ui-kit" from "src/pages/Home.vue"
```

Client-side telemetry helps too: Sentry and similar SDKs embed a release identifier and often a dependency manifest in their initialisation payload, visible in the page source.

### 5. Ask the registry whether the name is claimed

This is the step that converts a candidate list into a finding, and it is a plain `GET`:

```bash
# 404 = the name is UNCLAIMED on the public registry = the finding
curl -s -o /dev/null -w '%{http_code} %{url_effective}\n' \
  https://registry.npmjs.org/@acme-internal-nonexistent-xyz%2fauth-sdk
# 404 https://registry.npmjs.org/@acme-internal-nonexistent-xyz%2fauth-sdk

curl -s -o /dev/null -w '%{http_code}\n' https://registry.npmjs.org/express
# 200
```

The CLI reports the same thing more verbosely:

```text
$ npm view @acme-internal-nonexistent-xyz/auth-sdk version
npm error code E404
npm error 404 Not Found - GET https://registry.npmjs.org/@acme-internal-nonexistent-xyz%2fauth-sdk - Not found
npm error 404  The requested resource '@acme-internal-nonexistent-xyz/auth-sdk@*' could not be found or you do not have permission to access it.
```

Equivalents for the other ecosystems:

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://pypi.org/pypi/acme-internal-client/json
curl -s -o /dev/null -w '%{http_code}\n' https://rubygems.org/api/v1/gems/acme_internal.json
curl -s -o /dev/null -w '%{http_code}\n' https://api.nuget.org/v3-flatcontainer/acme.contracts/index.json
```

### 6. Rank what you found

Not every unclaimed name is equally serious. Rank by how likely it is to be installed and how privileged the installer is:

| Signal | Why it raises severity |
| --- | --- |
| Name appears in a **lockfile** you retrieved | Confirms it is a real, resolved dependency rather than a stale reference. |
| Name is **unscoped** | Nothing directs it to a private registry; the public name is its only home. |
| Name appears in a **CI config** or Dockerfile | It is installed by an automated build holding credentials. |
| The organisation's public GitHub shows the same name | Corroborates it as genuinely internal, not a typo. |
| The scope prefix is unregistered on npm | An attacker can claim the whole `@acme` scope, not one package. |

---

## Exploitation

### Verifying without exploiting

The finding is complete when you can show three things, and none of them requires publishing anything:

1. **The name is used internally.** A source map, lockfile, bundle path or error message naming it, captured with a URL and a timestamp.
2. **The name is unclaimed publicly.** The `404` from the registry, captured as raw output.
3. **A plausible resolution path.** Evidence that a build could reach the public registry — a manifest without a lockfile, a `--extra-index-url` in a Dockerfile, an unscoped name with no `.npmrc` alongside it.

Write it up as *"an attacker who registers `@acme/auth-sdk` on the public npm registry may have code executed inside Acme's build environment via npm's `postinstall` lifecycle script"*, and cite the mechanism rather than demonstrating it.

> [!important] What full exploitation would involve, and why you must not do it
> A working proof of concept means publishing a package under a name real engineers depend on, at a version high enough to win resolution, containing code that runs on install. Every part of that harms people outside your engagement: the package is downloadable by anyone worldwide, not only your client; it executes on machines you were never scoped to touch; the "harmless" call-home beacon collects hostnames, usernames, environment variables and paths, which is unlawful collection of data about third parties; and unpublishing does not undo it, because registry mirrors, corporate proxies, CI caches and lockfiles keep serving what they already fetched. Even bug-bounty programmes that reward this class generally require the finding to be reported from evidence, not from a live publish.

### If — and only if — the client explicitly authorises a claim

Some organisations ask a tester to help them **defensively register** their own names. That is a remediation task, not an exploit, and it has rules:

- The client must own the registry account, or the name must be transferred to them immediately after registration and before it is announced.
- The package contains **no install scripts, no network calls, and no telemetry**. A `package.json`, a `README.md` explaining that the name is reserved by Acme, and nothing else.
- Version `0.0.1-placeholder`, never `9.9.9`. The point is to occupy the name, not to win a resolution race against the client's own internal package.
- It is documented in the report as a change made during testing, with the account it lives under.

```json
{
  "name": "@acme/auth-sdk",
  "version": "0.0.1-placeholder",
  "description": "Name reserved by Acme Corp to prevent dependency confusion. Not for public use.",
  "license": "UNLICENSED",
  "private": false,
  "scripts": {}
}
```

An empty `"scripts"` block is the load-bearing part: it is the visible proof that this placeholder cannot execute anything on install.

---

## Impact

| Outcome | Mechanism | Typical severity |
| --- | --- | --- |
| Code execution on developer workstations | `postinstall` script runs on `npm install` | Critical |
| Code execution on CI/CD runners | Same, on an agent holding deployment credentials | Critical |
| Code execution on an application or deployment server | Dependencies installed on the server itself at deploy time — `pip install -r requirements.txt` in a Dockerfile `RUN` or a container entrypoint | Critical |
| Cloud credential theft | Environment variables and instance metadata read from the runner | Critical |
| Registry / VCS token theft | `.npmrc`, `.pypirc`, `~/.git-credentials`, SSH keys read from `$HOME` | Critical |
| Source-code exfiltration | The runner has the repository checked out | High |
| Backdoored production artefact | Malicious module compiled into the shipped bundle | Critical |
| Persistent foothold | Package remains a dependency until someone audits the lockfile | High |
| Host and identity disclosure via install-time beacon | Username, hostname, absolute install path and environment read the moment the package resolves | Medium |
| Internal architecture disclosure | Unclaimed names alone reveal internal service and library structure | Low |

Even the last row is worth reporting. A list of internal package names is a map of the organisation's internal software estate, obtained from a static file served to anonymous visitors.

---

## Detection

**Claim-watching.** The cheapest control is a scheduled job that queries each public registry for every internal package name and alerts when one appears that the organisation did not publish. The same `404`-versus-`200` check used in discovery, inverted and run on a timer.

**Build-time.** Compare each resolved package against the source it was expected to come from. npm records this in the lockfile's `resolved` URL; a resolved URL pointing at `registry.npmjs.org` for a name that should have come from the internal registry is the alert:

```bash
jq -r '.packages | to_entries[] | select(.value.resolved) |
       select(.key | test("@acme/")) | "\(.key)\t\(.value.resolved)"' package-lock.json \
  | grep -v 'npm.internal.example.com' || echo "OK: all @acme packages internal"
```

NuGet writes the source into the `.nupkg.metadata` file in the global packages folder; .NET builds can be audited the same way.

**Runtime on the build agent.** Because the payload runs at install time, the detections that work are the ones watching the runner: outbound DNS or HTTP from a build step that should only be talking to registries, a shell spawned by `npm`/`pip` outside the expected process tree, and reads of `~/.ssh`, `~/.npmrc` or the instance metadata endpoint during dependency installation. Egress allow-listing on runners turns most of this class into a failed connection.

**Inventory.** Generate an SBOM on every build and diff it. A previously-unseen package, or a package whose source changed between builds, is the signal — see [[CI-CD-Pipelines]] for where this fits in the pipeline.

---

## Remediation

**1. Scope every internal package, and bind the scope to the registry.** This is the strongest npm fix, because it moves resolution off the public namespace entirely. npm's documentation states that *"Scopes have a many-to-one relationship with registries: one registry can host multiple scopes, but a scope only ever points to one registry"*, and that once configured, *"Any `npm install` for a package with that scope will request packages from that registry instead."*

```ini
# .npmrc, committed at the repository root
@acme:registry=https://npm.internal.example.com/
//npm.internal.example.com/:_authToken=${NPM_TOKEN}
```

```bash
npm config set @acme:registry=https://npm.internal.example.com/
```

Then **register the `@acme` scope on the public registry as well**, so nobody else can take it.

**2. Defensively register the names you cannot scope.** For unscoped legacy packages that cannot be renamed, publish a placeholder from an account the organisation controls. This is what PyTorch did in response to the `torchtriton` incident: the dependency was renamed to `pytorch-triton` and *"a dummy package registered on PyPI (so that this issue doesn't repeat)"*.

**3. In Python, never use `--extra-index-url` for a private index.** Use `--index-url` to *replace* the index, and pair it with hash-pinned requirements so a substituted artefact fails the install:

```bash
pip install --index-url https://pypi.internal.example.com/simple/ --require-hashes -r requirements.txt
```

If both public and private packages are genuinely needed, host them behind a single internal proxy repository (Artifactory, Nexus, devpi) configured with **exclude patterns** so the remote public repository never answers for `acme-*`.

**4. In .NET, use NuGet Package Source Mapping.** Added in **NuGet 6.0**, it filters per package which sources NuGet will search. Every package, *including transitive ones*, must match a pattern:

```xml
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="contoso.com" value="https://contoso.com/packages/" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="nuget.org">
      <package pattern="*" />
    </packageSource>
    <packageSource key="contoso.com">
      <package pattern="Contoso.*" />
    </packageSource>
  </packageSourceMapping>
</configuration>
```

Note the documented gap: source mapping applies to restore, install and update, but *"doesn't apply to commands that query source metadata, such as `dotnet package add` and `dotnet list package --outdated/--deprecated/--vulnerable`"*, which still send package IDs to every configured source.

**5. Install from lockfiles, deterministically.** `npm ci` installs exactly what `package-lock.json` records and fails if the manifest and lockfile disagree; `yarn install --immutable` and `pip install --require-hashes` are the equivalents. A lockfile with an internal `resolved` URL is a strong defence, and it is why lockfiles must be committed.

**6. Disable install scripts where you can.** `npm ci --ignore-scripts` in CI removes the primary execution vector at the cost of breaking packages with native builds. Where that is too disruptive, allow-list the specific packages that need scripts.

**7. Do not publish your dependency graph.** Disable source maps in production builds, or serve them only to authenticated internal users; keep `package.json`, lockfiles and `.npmrc` out of the web root; and turn off verbose framework error pages. This does not fix the resolution flaw, but it removes the reconnaissance path that this note is built on — and it is the recommendation a *web* tester is uniquely positioned to make.

---

## References

- [CWE-427: Uncontrolled Search Path Element](https://cwe.mitre.org/data/definitions/427.html) — the extended description covers npm, RubyGems and PyPI resolution order explicitly.
- [Alex Birsan — Dependency Confusion: How I Hacked Into Apple, Microsoft and Dozens of Other Companies](https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610) — 10 February 2021, the original research.
- [PyTorch — Compromised PyTorch-nightly dependency chain between December 25th and December 30th, 2022](https://pytorch.org/blog/compromised-nightly-dependency/) — the `torchtriton` incident, the PyPI-takes-precedence explanation, and the remediation.
- [npm docs — scope](https://docs.npmjs.com/cli/v11/using-npm/scope) — scope-to-registry binding and `.npmrc` syntax.
- [npm docs — scripts](https://docs.npmjs.com/cli/v11/using-npm/scripts) — the lifecycle scripts that run during `npm install`.
- [NuGet — Package Source Mapping](https://learn.microsoft.com/en-us/nuget/consume-packages/package-source-mapping) — added in NuGet 6.0, plus its documented scope limitations.
- [PEP 708 — Extending the Repository API to Mitigate Dependency Confusion Attacks](https://peps.python.org/pep-0708/) — the problem statement, and its Rejected status.
- [OWASP Top 10 — A06:2021 Vulnerable and Outdated Components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/)
- [OWASP — CycloneDX SBOM standard](https://cyclonedx.org/)

---

## Related

- [[CI-CD-Pipelines]] — where the payload actually executes, and where lockfile, SBOM and egress controls belong.
- [[Analyzing-JavaScript-Files]] — the technique that turns a production bundle into a dependency list.
- [[API-Keys---KeyHacks]] — what to do when the manifest hunt turns up a `.npmrc` registry token instead.
- katana — crawling the script and source-map URLs that feed the discovery phase.
- [[Get-all-urls]] — historical URL corpora often expose old bundles and maps that current deployments no longer serve.
- Common-Vulnerabilities-and-Exposures-(CVE) — how supply-chain incidents such as `torchtriton` are tracked and communicated.
- [[Misconfiguration-Vulnerabilities]] — exposed manifests and production source maps are the misconfiguration half of this finding.
- [[Certified-Ethical-Hacking-and-Penetration-Testing/Target-Engagement/Remote-Code-Execution-(RCE)/Dependency-Confusion|Dependency Confusion (CEH framing)]] — how the CEH Target Engagement module places this among its RCE primitives.
- [[Modern-Web-and-API-Attacks/Readme|Modern Web & API Attacks]] — module hub.

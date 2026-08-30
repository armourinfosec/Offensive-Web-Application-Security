# Dependency and SCA Review

A lockfile is an attack surface inventory written by the developers themselves, and the entire skill of dependency review is separating the vulnerable code that your application can actually reach from the far larger set that it merely ships.

> [!warning] Authorised use only
> Enumerating a target's dependencies from a lockfile, an SBOM or a client-side bundle is reconnaissance against that target. Do it only under authorisation, and never attempt exploitation of a third-party component against infrastructure you do not have permission to test. Publishing a package name you observed in a private lockfile is itself a disclosure — see the dependency-confusion discussion below.

---

## Overview

Most modern applications are mostly other people's code. A mid-sized Node.js service with fifteen declared dependencies routinely resolves to eight hundred packages; a Spring Boot application pulls a comparable transitive closure through Maven. Software Composition Analysis (SCA) is the practice of enumerating that closure and matching it against vulnerability databases. Running an SCA tool takes seconds and produces a list. The list is not the finding.

The reason is that a version-range match answers a narrow question — *"does this project contain a version of package X in the range the advisory declares vulnerable?"* — and the question a report needs answered is *"can an attacker reach the vulnerable code path in this application, with input they control, and what happens if they do?"* Those diverge constantly. A vulnerability in a package's CLI entry point is unreachable from a library import. A prototype-pollution bug in a deep merge function is unreachable if the application never merges untrusted objects. Conversely, an advisory rated "moderate" because it requires privileged input becomes critical when the application feeds it request bodies.

This note covers reading a lockfile as an inventory, querying the databases correctly, judging reachability, and the two dependency risks that no SCA tool detects at all: supply-chain substitution and install-time code execution.

**Tooling available on this machine:** `npm` (11.16.0), `syft`, `mvn`, `curl`, `jq`, `docker`, `python3`. **Not installed here:** `osv-scanner`, `grype`, `pip-audit`, `composer`, `snyk`, `dependency-check`. Where a note references a tool that is not installed, the syntax is quoted from that project's documentation rather than verified locally, and is labelled as such.

---

## How It Works

### Manifest versus lockfile

Every ecosystem has two files and they answer different questions.

| Ecosystem | Manifest (intent) | Lockfile (reality) |
|---|---|---|
| npm / Node.js | `package.json` | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` |
| PHP | `composer.json` | `composer.lock` |
| Python | `pyproject.toml`, `requirements.in` | `poetry.lock`, `Pipfile.lock`, pinned `requirements.txt` |
| Java | `pom.xml`, `build.gradle` | `gradle.lockfile`, `dependency-reduced-pom.xml`, or the resolved tree |
| .NET | `*.csproj` `PackageReference` | `packages.lock.json` |
| Ruby | `Gemfile` | `Gemfile.lock` |
| Rust | `Cargo.toml` | `Cargo.lock` |
| Go | `go.mod` | `go.sum` (plus `go.mod`'s own resolution) |

The manifest states a *range* — `"lodash": "^4.17.15"` — and tells you almost nothing, because the range is satisfiable by many versions and the caret means "whatever npm resolved at install time". The lockfile states the *exact* version, its integrity hash, its registry URL and, critically, **why it is present**. Read the lockfile. If a repository has a manifest and no lockfile, that is itself a finding: builds are non-reproducible and two deployments of the same commit can contain different code.

### Direct versus transitive, and why it matters

```json
{
  "name": "app",
  "dependencies": {
    "express": "^4.18.0"
  }
}
```

Four direct dependencies can resolve to several hundred packages. The distinction matters for three reasons:

1. **Remediation cost.** A vulnerable direct dependency is a version bump. A vulnerable transitive dependency four levels down requires the intermediate maintainer to release, or an override.
2. **Reachability likelihood.** Direct dependencies are called by application code you can read. Transitive ones are called by library code you must also read, which is where reachability analysis actually gets hard.
3. **Duplication.** npm's resolution algorithm happily installs two versions of the same package at different tree positions. `npm ls <pkg>` showing two entries means one may be patched and the other not, and the SCA tool may only report one.

### How the databases work, and where they over-report

The pipeline is: a maintainer or reporter files an advisory → it lands in an ecosystem database (GitHub Security Advisories, RustSec, PyPA) → it is aggregated by [OSV](https://osv.dev/) and usually assigned a CVE → tools match your resolved versions against the advisory's declared ranges.

Three systematic failure modes follow:

- **Range over-matching.** The advisory's "introduced: 0, fixed: 4.17.21" covers every prior version, including ones where the vulnerable function did not exist yet.
- **Ecosystem mismatch.** The same CVE can apply to a Java package and a vendored copy inside a container image, with different reachability in each.
- **No reachability model.** With the exception of a few commercial and research tools, matching is purely by version. The tool cannot know that your application never calls the affected function.

You can query the aggregate database directly, which is worth doing when you want to reason about a specific package rather than read a scanner's summary. Verified against `api.osv.dev`:

```bash
curl -sS -X POST https://api.osv.dev/v1/query \
  -d '{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.20"}' \
  | jq -r '.vulns[].id'
```

```text
GHSA-29mw-wpgm-hmr9
GHSA-35jh-r3h4-6jhm
GHSA-f23m-r3pf-42rh
GHSA-r5fr-rjxr-66jc
GHSA-xxjr-mmjv-4gpg
```

Then pull one record for the detail that decides reachability:

```bash
curl -sS https://api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm \
  | jq '{id, aliases, summary, severity, ranges: .affected[0].ranges}'
```

```json
{
  "id": "GHSA-35jh-r3h4-6jhm",
  "aliases": ["CVE-2021-23337", "GHSA-r5fr-rjxr-66jc"],
  "summary": "Command Injection in lodash",
  "severity": [
    { "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H" }
  ],
  "ranges": [
    { "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "4.17.21" }] }
  ]
}
```

The `summary` is the reachability question in six words: *Command Injection in lodash* — via the `template` function. NVD records **CVE-2021-23337** as published **2021-02-15** with a CVSS v3.1 base score of **7.2 (HIGH)**, vector `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`, affecting lodash prior to **4.17.21**. That `PR:H` is doing real work in the score, and whether it applies to *your* target depends entirely on whether the application exposes `_.template` to unprivileged input.

---

## Finding It

### Step 1 — Establish the actual resolved tree

```bash
# Node.js — verified flags on npm 11.16.0
npm ls -a --json                        # full resolved tree, machine-readable
npm ls lodash                            # every position a package occupies
npm ls -a --omit=dev                     # production closure only
npm ls -a --package-lock-only            # resolve from the lockfile without installing
```

`--package-lock-only` is the flag that matters on a review: it reads `package-lock.json` and never touches the network or runs an install, so you inspect a client's tree without executing their `postinstall` scripts.

```bash
# Python
pip freeze                               # what is installed in the current environment
python3 -m pip list --format=json
# poetry.lock / Pipfile.lock are TOML/JSON — read them directly
jq -r '.default | to_entries[] | "\(.key) \(.value.version)"' Pipfile.lock

# Java — Maven is installed; the dependency plugin resolves on first use
mvn dependency:tree -Dverbose
mvn dependency:list -DoutputFile=deps.txt

# PHP — composer is NOT installed here; read the lockfile directly
jq -r '.packages[] | "\(.name) \(.version)"' composer.lock
jq -r '."packages-dev"[] | "\(.name) \(.version)"' composer.lock

# .NET
jq -r '.dependencies | to_entries[] | .value | to_entries[] | "\(.key) \(.value.resolved)"' packages.lock.json

# Go / Rust / Ruby
cat go.mod; awk '{print $1, $2}' go.sum | sort -u
grep -A1 '^\[\[package\]\]' Cargo.lock
sed -n '/^GEM/,/^PLATFORMS/p' Gemfile.lock
```

### Step 2 — Generate an SBOM for anything you cannot resolve natively

`syft` is installed and catalogues packages from a directory, an archive or a container image without needing the ecosystem's own toolchain — the right move when you have a deployed artefact rather than a source tree.

```bash
# verified subcommand form from the installed build's --help
syft scan /path/to/source-tree
syft scan /path/to/source-tree -o cyclonedx-json > sbom.cdx.json
syft scan /path/to/app.tar -o spdx-json > sbom.spdx.json
syft scan docker:myorg/myapp:1.4.2 -o json > sbom.json
syft scan registry:myorg/myapp:1.4.2      # pull directly, no container runtime
```

syft produces the inventory only; it does **not** match vulnerabilities. Its companion `grype` does, and is **not installed here** — per the Anchore project's documentation the usual form is `grype sbom:./sbom.json`, but treat that as quoted, not verified. On this machine, feed the SBOM to the OSV API instead:

```bash
syft scan /path/to/tree -o json \
  | jq -r '.artifacts[] | select(.type=="npm") | "\(.name) \(.version)"' \
  | while read -r name version; do
      ids=$(curl -sS -X POST https://api.osv.dev/v1/query \
              -d "{\"package\":{\"name\":\"$name\",\"ecosystem\":\"npm\"},\"version\":\"$version\"}" \
            | jq -r '[.vulns[]?.id] | join(",")')
      [ -n "$ids" ] && printf '%-40s %-12s %s\n' "$name" "$version" "$ids"
    done
```

### Step 3 — Run the ecosystem's own auditor

```bash
# verified flags on npm 11.16.0
npm audit --package-lock-only            # no install, no scripts, no network install
npm audit --json --omit=dev              # production closure, machine-readable
npm audit --audit-level=high             # exit non-zero only at high or above
```

`npm audit fix` rewrites the lockfile and should never be run against a client repository during a review.

For Python, `pip-audit` (PyPA) is **not installed here**; the project documents `pip-audit -r requirements.txt`. For PHP, `composer audit` is **not installed here**; Composer documents it as reading `composer.lock`. For Java, the OWASP `dependency-check` Maven plugin is documented as `mvn org.owasp:dependency-check-maven:check` and is likewise unverified on this machine. Quote these forms with attribution; do not present them as run.

### Step 4 — Read the lockfile for what tools do not report

The lockfile carries signals no vulnerability database covers.

```bash
# packages resolved from somewhere other than the public registry
jq -r '.packages | to_entries[] | select(.value.resolved != null)
       | select(.value.resolved | test("registry.npmjs.org") | not)
       | "\(.key)  <-  \(.value.resolved)"' package-lock.json

# packages with install-time scripts — these execute on npm install
jq -r '.packages | to_entries[] | select(.value.hasInstallScript == true) | .key' package-lock.json

# git and tarball dependencies — unpinned code with no advisory coverage
rg -n '"(resolved|version)":\s*"(git\+|https?://(?!registry))' package-lock.json

# missing integrity hashes
jq -r '.packages | to_entries[] | select(.value.integrity == null and .key != "") | .key' package-lock.json
```

What each signal means:

- **A non-registry `resolved` URL** means the package came from a private registry, a git repository or a tarball. Private-registry packages are the raw material for [[Modern-Web-and-API-Attacks/Dependency-Confusion|Dependency Confusion]]: if the name is not also reserved on the public registry, an attacker can publish a higher version there and many default resolvers will prefer it.
- **`hasInstallScript`** means arbitrary code runs at install time, in CI, with whatever credentials CI holds. This is the primary supply-chain execution vector and no CVE will ever be filed for it.
- **Git or tarball dependencies** are pinned to a ref that may be mutable and are invisible to advisory matching.
- **A missing integrity hash** means the artefact is not content-verified on install.

### Step 5 — Check the trust properties of the packages themselves

For each direct dependency, and for any transitive one that appears in a security-relevant position (parsing, crypto, authentication, templating, deserialisation, file handling):

- Last release date and commit activity. An unmaintained package will not receive the next patch.
- Maintainer count. Single-maintainer packages with high download counts are the classic account-takeover target.
- Recent maintainer changes or ownership transfers.
- Whether the package name is a plausible typosquat of a more popular one.
- Whether it is a trivial package that could be replaced with a dozen lines of first-party code.
- Whether the published artefact matches the source repository — the two are not required to be identical on most registries.

---

## Exploitation

### Reachability: the analysis that turns a list into a finding

For each matched advisory, answer four questions in order. Stop at the first "no".

**1. Is the vulnerable code shipped in this build?** Development-only dependencies, optional dependencies, and packages behind a build flag may not be in the deployed artefact at all.

```bash
npm ls -a --omit=dev | rg '<vulnerable-package>@'
```

**2. Is the vulnerable function called?** This is where the real work is. Search the application and the intermediate libraries for the specific entry point named in the advisory, not just for the package name.

```bash
# the advisory names lodash's template function specifically
rg -n "_\.template\(|require\(['\"]lodash/template|from ['\"]lodash/template" --type js
rg -n "require\(['\"]lodash|from ['\"]lodash" --type js | head        # broad import check
```

An import of `lodash` proves the package is present. Only a call to `_.template` proves the advisory's code path is entered.

**3. Does attacker-controlled input reach it?** Trace from the call site back to a request source using the method in [[Source-to-Sink-Taint-Tracing]]. A `_.template` call over a string literal or an operator-supplied config file is not exploitable by a web attacker; one over `req.body.tpl` is.

**4. Are the advisory's preconditions satisfied?** Read the vector, not the score. `CVSS:3.1/.../PR:H/...` on CVE-2021-23337 says the reference assessment assumed high privileges. If your application exposes the path pre-authentication, your rating should be *higher* than the published one, and you should say so and justify it.

### Worked example — Log4Shell as a reachability problem

**CVE-2021-44228**, published **2021-12-10**, CVSS v3.1 base score **10.0 (CRITICAL)**, vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`. NVD's description: *"Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.3.1) JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints. An attacker who can control log messages or log message parameters can execute arbitrary code loaded from LDAP servers when message lookup substitution is enabled."*

The version match is trivially automatable. The reachability analysis is not, and it is the whole finding:

```bash
# 1. is a vulnerable log4j-core actually in the resolved tree?
mvn dependency:tree -Dverbose | rg 'log4j-core'

# 2. where does the application log attacker-controlled data?
rg -n 'log(ger)?\.(info|warn|error|debug|trace)\(' --type java | rg -i \
   'request|header|param|getParameter|getHeader|userAgent|username|body'

# 3. which of those paths are reachable pre-authentication?
#    cross-reference against the guard matrix from the auth review
```

The decisive detail is step 2. A service that logs only its own constant strings and internal identifiers has a version match and no exploit path; a service that logs `User-Agent` on every request — which is most of them — has a pre-authentication remote code execution. Same CVE, same version, opposite severity. See [[JNDI-Injection-and-Log4Shell]] for the exploitation mechanics.

### Supply-chain risks that SCA does not cover

Three classes of dependency risk produce no advisory match at all, and a review that only reports scanner output misses them entirely:

- **Dependency confusion.** An internal package name that is unclaimed on the public registry is a live substitution risk. Enumerate every non-registry-resolved name from Step 4 and check public availability — carefully, because *querying* is fine and *registering* someone else's internal name is not. [[Modern-Web-and-API-Attacks/Dependency-Confusion|Dependency Confusion]] covers the resolution semantics that make this work.
- **Install-script execution.** Every `hasInstallScript: true` package runs code on `npm install`, including in CI. Enumerate them, and treat a package with an install script and a single maintainer as a distinct finding.
- **Client-side dependency exposure.** Front-end bundles ship dependency names and often versions to every visitor. That is a black-box path to the same inventory, and it is worth checking whether the deployed bundle's versions match the repository's lockfile — a mismatch means the deployment is not what the source says it is. [[Analyzing-JavaScript-Files]] covers extracting it.

### Prioritising the output

A real SCA run against a mature codebase produces hundreds of matches. Rank them:

1. **Reachable, attacker-controlled input, pre-authentication** — report as the finding's own entry with a full exploit narrative.
2. **Reachable, attacker-controlled input, post-authentication** — report individually.
3. **Reachable, but only with operator-controlled input** — note, do not headline.
4. **Present but unreachable** — report as an aggregate hygiene finding with a patch-cadence recommendation, not as individual vulnerabilities.
5. **Development-only, not shipped** — mention only if the build pipeline itself is in scope, where it becomes a CI compromise path.

Padding a report with category 4 as if it were category 1 is the most common failure of automated dependency reporting, and it trains clients to ignore the whole section.

---

## Impact

| Situation | Typical severity | Rationale |
|---|---|---|
| Vulnerable version present, function never called | Informational | Hygiene finding; patch on the normal cadence. |
| Vulnerable function called with trusted input only | Low | Requires an operator or another vulnerability to reach. |
| Vulnerable function reachable post-authentication | Medium to High | Depends on the flaw class and the privilege required. |
| Vulnerable function reachable pre-authentication | High to Critical | Rate on the flaw class: deserialisation and template injection reach RCE. |
| Remote code execution in a logging or parsing path | Critical | Reached by ordinary request traffic; see the Log4Shell analysis above. |
| Unclaimed internal package name on a public registry | High | Build-time code execution in CI, which usually means production. |
| Install-script package from a single-maintainer account | Medium to High | Supply-chain execution with CI credentials; no advisory will warn you. |
| No lockfile committed | Medium | Non-reproducible builds; the deployed closure is unknown and unauditable. |
| Deployed bundle versions differ from the lockfile | Medium | The source of truth is not the source; remediation cannot be verified. |

---

## Detection

Defenders should aim to know their closure continuously rather than at audit time.

- **Generate and retain an SBOM per build**, attached to the artefact. `syft scan <artifact> -o cyclonedx-json` in the pipeline gives you the ability to answer "are we affected" in minutes rather than days when the next Log4Shell lands. Retention matters as much as generation — you need the SBOM for versions already in production.
- **Continuous advisory matching against retained SBOMs**, not just at build time. A dependency that was clean when shipped becomes vulnerable when the advisory is published, and nothing in the build pipeline will tell you.
- **Fail the build on new high-severity, reachable findings only.** `npm audit --audit-level=high` returns a non-zero exit code at that threshold; gating on every moderate trains developers to bypass the gate.
- **Alert on lockfile changes that add a non-registry resolver, an install script, or a new direct dependency.** These are reviewable events; a diff of `package-lock.json` that introduces `hasInstallScript` deserves a human.
- **Pin and verify.** Integrity hashes in the lockfile, `npm ci` rather than `npm install` in CI, and a private proxy registry that mirrors and caches rather than passing through to the public one.
- **Monitor for exploitation of known-present components** — WAF and application logs for JNDI lookup strings, deserialisation magic bytes, template-syntax metacharacters in fields that should never contain them.
- **Watch registry namespaces.** Alerting on public publication of a package name matching your internal namespace catches dependency confusion at the attempt.

---

## Remediation

1. **Commit a lockfile and install from it.** `npm ci`, `composer install` (not `update`), `pip install -r requirements.txt` with hashes, `mvn -o` against a resolved tree. Reproducible builds are the precondition for every other control here.
2. **Patch by reachability, not by count.** Fix reachable high-severity issues immediately; batch the rest into a regular upgrade cadence. A policy of "zero findings" produces either constant emergency work or wholesale suppression.
3. **Override transitive versions where the intermediate maintainer is slow.** npm `overrides`, yarn `resolutions`, Maven `dependencyManagement`, Gradle `resolutionStrategy.force`, pip constraints files. Record why each override exists so it can be removed.
4. **Reserve your internal package names on the public registries**, and configure resolvers to scope internal names explicitly — npm scoped packages with a registry mapping in `.npmrc`, Maven repository ordering with mirrors, `--index-url` rather than `--extra-index-url` for pip.
5. **Disable install scripts by default in CI** (`npm ci --ignore-scripts`) and allowlist the packages that genuinely need them. This is the single highest-value supply-chain control and it costs almost nothing.
6. **Reduce the closure.** Every dependency removed is an entire subtree of future advisories removed. Trivial packages, duplicated functionality and unmaintained libraries are all candidates.
7. **Verify integrity end to end.** Lockfile hashes, registry mirroring under your control, and — where the ecosystem supports it — signature or provenance verification of published artefacts.
8. **Own the components you cannot upgrade.** If a vulnerable dependency cannot be patched, document the compensating control that makes it unreachable (input validation at the boundary, the feature disabled, the code path removed) and add a test that fails if the compensating control is removed.

---

## References

- [OSV — Open Source Vulnerability database and API](https://osv.dev/) — the aggregate database; API queries in this note were run against `api.osv.dev`.
- [OSV API documentation](https://google.github.io/osv.dev/api/)
- [NVD — CVE-2021-44228 (Log4Shell)](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) — metadata quoted above verified via the NVD REST API.
- [NVD — CVE-2021-23337 (lodash command injection)](https://nvd.nist.gov/vuln/detail/CVE-2021-23337) — metadata verified via the NVD REST API.
- [GitHub Advisory Database](https://github.com/advisories)
- [npm documentation — `npm audit`](https://docs.npmjs.com/cli/commands/npm-audit) — flags cross-checked against npm 11.16.0 on this machine.
- [npm documentation — `npm ls`](https://docs.npmjs.com/cli/commands/npm-ls)
- [Anchore syft](https://github.com/anchore/syft) — installed here; subcommand form verified.
- [Anchore grype](https://github.com/anchore/grype) — not installed here; syntax quoted from project documentation.
- [PyPA pip-audit](https://github.com/pypa/pip-audit) — not installed here; syntax quoted from project documentation.
- [OWASP Dependency-Check](https://owasp.org/www-project-dependency-check/) — not installed here; syntax quoted from project documentation.
- [CycloneDX SBOM specification](https://cyclonedx.org/specification/overview/) — OWASP project.
- [SPDX specification](https://spdx.dev/) — Linux Foundation project.
- [OWASP Top 10 — A06:2021 Vulnerable and Outdated Components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/)
- [CWE-1104: Use of Unmaintained Third Party Components](https://cwe.mitre.org/data/definitions/1104.html)
- [CWE-1357: Reliance on Insufficiently Trustworthy Component](https://cwe.mitre.org/data/definitions/1357.html)

---

## Related

- [[Source-Code-Review-Methodology]] — the review workflow this pass belongs to.
- [[Source-to-Sink-Taint-Tracing]] — the technique that answers the "does attacker input reach it" question.
- [[Git-History-Secret-Mining]] — the other high-yield pass that needs no understanding of the application.
- [[Patch-Diffing]] — deriving the actual vulnerable path when an advisory is vague about what changed.
- [[Static-Analysis-Rule-Authoring]] — writing a rule that finds calls into a specific vulnerable function across a codebase.
- [[Modern-Web-and-API-Attacks/Dependency-Confusion|Dependency Confusion]] — the substitution attack that lockfile resolution semantics make possible.
- [[JNDI-Injection-and-Log4Shell]] — the exploitation mechanics behind the reachability example above.
- [[Insecure-Deserialization-Chains]] — the flaw class that most often makes a dependency finding critical.
- [[Node-JS-Sink-Taxonomy]] — the npm-ecosystem sinks that dependency findings usually terminate in.
- [[Java-Sink-Taxonomy]] — the Maven-ecosystem equivalents, including gadget-bearing libraries.
- [[Analyzing-JavaScript-Files]] — extracting the dependency inventory black-box from shipped bundles.
- [[CI-CD-Pipelines]] — where install-script execution and dependency confusion actually cash out.
- [[Framework-Specific-Review]] — framework defaults that determine whether a dependency's risky feature is enabled.

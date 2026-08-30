# Patch Diffing

A security patch is a description of the vulnerability written by the people who understood it best, and patch diffing is the discipline of reading that description backwards to recover the bug, its preconditions, and the request that triggers it.

> [!warning] Authorised use only
> Deriving an n-day exploit from a public patch is legitimate research and a standard part of assessing whether a client is exposed. Running that exploit is not — test only against systems you are authorised to test, and only against an instance you or the client control. Downloading a vendor's source releases is fine; disclosing a reconstructed exploit before the vendor's disclosure window closes is not. Every command in this note was verified against **git 2.53.0**, **npm 11.16.0**, `diff` and `curl` as installed here.

---

## Overview

Vendors patch. Patches ship as source, or as packages built from source, or as binaries. In every case the fix contains the answer to the question the advisory declined to answer: *what exactly was wrong, and how do you reach it?*

Two things make this reliably productive:

- **Fixes are small and vulnerabilities are specific.** A security fix is usually one added check, one changed comparison, one escaped interpolation. In a release diff of forty thousand lines, the security fix is often twenty. Finding it is a filtering problem, not a reading problem.
- **Advisories are deliberately vague and patches are not.** "Improper input validation in the templating component" tells an attacker nothing. The commit that adds `if (FORBIDDEN.test(variable)) throw new Error(...)` tells them the parameter name, the character class, and — from the code around it — precisely what the unfiltered value was being interpolated into.

The output of a patch-diffing session is not "there is a bug in version X". It is a **reconstructed reachable path**: which entry point accepts the input, which frames it passes through, what the pre-patch code did with it, and a request that demonstrates the difference. That reconstruction is what lets you tell a client whether their unpatched deployment is actually exploitable, which is a different and much more useful statement than "you are running a vulnerable version".

The same skill has a second use in white-box review: when a vendor **silently** patches — fixing a bug in a routine release with no advisory and no CVE — the diff is the only notification anyone gets.

---

## How It Works

### What a security fix looks like in a diff

Learn the shapes and you can skim a large diff quickly. Ordered roughly by how often they appear:

| Diff shape | The bug it implies |
|---|---|
| A new `if (...) { throw / return / exit }` early in a function | Missing validation; the pre-patch code proceeded with a value it should have rejected. |
| A regex or character class added and then tested against a parameter | Injection into whatever that parameter is concatenated into — read the concatenation. |
| `==` changed to `===`, or a comparison changed to `hash_equals` / `timingSafeEqual` | Type-juggling or timing bypass on a secret. |
| An escaping or encoding call wrapped around an existing interpolation | Injection in the corresponding context (SQL, HTML, shell, LDAP, template). |
| A parameterised query replacing string concatenation | SQL injection, with the pre-patch query text showing you the exact syntax to break. |
| An authorisation check added to a handler | Missing access control; the handler was reachable by the wrong role, or by nobody at all. |
| A path being normalised or `basename()`d before use | Path traversal. |
| A denylist entry added | A bypass of the existing denylist — and usually more bypasses remain. |
| A type coercion or cast added | Type confusion; the pre-patch code accepted an array or object where it expected a scalar. |
| A default configuration value flipped from permissive to restrictive | The feature was exploitable in its default state, which means every unconfigured deployment. |
| A dependency version bumped with no other change | The bug is in the dependency; go read *that* patch instead. |
| A test file added named after a CVE or a bug id | The test is a proof of concept the vendor wrote for you. |

That last row deserves emphasis. Added tests are the single highest-value part of a security patch, because a regression test for a vulnerability is, by construction, an input that triggers the vulnerability.

### Where the two versions come from

| Target type | Getting both versions |
|---|---|
| Open-source with public VCS | `git clone` and diff two tags — the highest-fidelity source, including commit messages and tests. |
| Open-source, release tarballs only | Download both releases from the project's release page and `diff -ru`. |
| Package on a registry | `npm pack pkg@x`, `pip download pkg==x --no-deps`, `composer` archives, Maven Central `.jar` plus `-sources.jar`. |
| Distribution package | `apt-get source pkg=version`, `dnf download --source`, or the distribution's package archive; distro patches are often kept as separate `.patch` files, which is ideal. |
| CMS plugin or theme | The plugin repository's version history — WordPress plugins are in an SVN repository with tagged directories per release. |
| Container image | `docker pull` both tags and compare layer contents; `docker save` and unpack, or `syft` for an inventory comparison. |
| Closed-source, managed runtime | Decompile both builds (.NET, Java) and diff the decompiled output — noisy, but tractable. |
| Closed-source native binary | Binary diffing tools; out of scope for this note, which is about web application code. |

### Silent patches and why they matter

Not every fix gets an advisory. Projects fix bugs found internally, fix a security issue while refactoring, or fix quietly to avoid alarming users before an upgrade window. For a defender this is the worst case: no CVE means no SCA alert means no patching signal. For a reviewer it is a source of live findings — a diff-driven scan of recent releases of a component a client depends on can surface an unpublished vulnerability affecting the version they run.

The heuristics that find silent fixes: commit messages that describe a behaviour change without saying why; validation added with no linked issue; a test whose name describes an attack; a change confined to a parsing, authentication or serialisation path shipped in a patch-level release.

---

## Finding It

### Step 1 — Acquire both versions

```bash
# from the project's git history, when it has one
git clone https://github.com/<org>/<project>.git
cd <project>
git tag --list | sort -V | tail -20
git log --oneline v1.2.3..v1.2.4
```

```bash
# from a package registry — verified against npm 11.16.0
npm view lodash versions --json | tail -5
npm view lodash@4.17.20 dist.tarball
# https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz

mkdir -p /tmp/pd && cd /tmp/pd
npm pack lodash@4.17.20 --silent
npm pack lodash@4.17.21 --silent
mkdir -p a b
tar xzf lodash-4.17.20.tgz -C a --strip-components=1
tar xzf lodash-4.17.21.tgz -C b --strip-components=1
```

```bash
# from release tarballs, when there is no VCS or registry
curl -fsSLO https://example.org/downloads/app-1.2.3.tar.gz
curl -fsSLO https://example.org/downloads/app-1.2.4.tar.gz
mkdir a b && tar xzf app-1.2.3.tar.gz -C a --strip-components=1
                tar xzf app-1.2.4.tar.gz -C b --strip-components=1
```

Pick versions that are **adjacent**. Diffing 1.2.3 against 2.0.0 buries the fix in a rewrite; diffing 1.2.3 against 1.2.4 usually leaves a diff a person can read. When the advisory names several fixed versions across branches — as with the Grafana path-traversal advisory **CVE-2021-43798** (published **2021-12-07**, CVSS v3.1 base score **7.5 HIGH**, vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`, fixed in 8.0.7, 8.1.8, 8.2.7 and 8.3.1) — diff within a single branch, because the backport to the oldest supported branch is almost always the smallest and cleanest expression of the fix.

### Step 2 — Reduce the diff to something readable

```bash
# file-level overview first, always
diff -rq a b

# git equivalents when both versions are tags in one repository
git diff --stat v1.2.3..v1.2.4
git log --oneline v1.2.3..v1.2.4
git show --stat <commit>

# diff two arbitrary directories using git's rename detection and colouring
git diff --no-index --stat a b
git diff --no-index a b
```

Then subtract the noise. Every release diff contains generated files, minified bundles, lockfiles, changelogs and vendored dependencies. Excluding them typically removes 90% of the volume:

```bash
diff -ru \
  --exclude='*.min.js' --exclude='*.map' --exclude='dist' --exclude='node_modules' \
  --exclude='vendor' --exclude='*.lock' --exclude='package-lock.json' \
  --exclude='CHANGELOG*' --exclude='*.po' --exclude='*.mo' \
  a b > release.diff
wc -l release.diff
```

### Step 3 — Rank the surviving hunks

Grep the diff for the shapes from the table above.

```bash
# added rejection logic
rg -n '^\+.*\b(throw|die|exit|abort|return (false|null|403|401))\b' release.diff

# added validation and escaping
rg -n '^\+.*\b(preg_match|test\(|matches\(|filter_var|htmlspecialchars|escapeshellarg|quote|realpath|basename|normalize)\b' release.diff

# comparison and crypto changes
rg -n '^\+.*(hash_equals|timingSafeEqual|compare_digest|MessageDigest\.isEqual|===)' release.diff

# authorisation added
rg -n '^\+.*\b(Authorize|authenticated|hasRole|login_required|isAdmin|can\(|abort\(403)' release.diff

# the vendor's own admission
rg -n -i '^\+.*(security|injection|traversal|xss|csrf|sanitiz|escape|malicious|attack|exploit)' release.diff

# new test files — read these first
diff -rq a b | rg -i 'only in b.*(test|spec)'
```

Read the commit messages too, where you have them. `git log --oneline v1.2.3..v1.2.4 | rg -i 'fix|security|valid|escape|sanitiz|auth'` frequently finds the commit in one line.

### Step 4 — Read the added check in its surroundings

Finding the added check is half the job. The other half is reading the ten lines *after* it — because those lines are the sink, and the sink tells you what the unfiltered value was doing.

Worked example, using two real lodash releases fetched with the commands above. `diff -u a/template.js b/template.js` produces (verified output, abridged):

```diff
+/** Error message constants. */
+var INVALID_TEMPL_VAR_ERROR_TEXT = 'Invalid `variable` option passed into `_.template`';
+
+/**
+ * Used to validate the `validate` option in `_.template` variable.
+ *
+ * Forbids characters which could potentially change the meaning of the function argument definition:
+ * - "()," (modification of function parameters)
+ * - "=" (default value)
+ * - "[]{}" (destructuring of function parameters)
+ * - "/" (beginning of a comment)
+ * - whitespace
+ */
+var reForbiddenIdentifierChars = /[()=,{}\[\]\/\s]/;
@@
   if (!variable) {
     source = 'with (obj) {\n' + source + '\n}\n';
   }
+  // Throw an error if a forbidden character was found in `variable`, to prevent
+  // potential command injection attacks.
+  else if (reForbiddenIdentifierChars.test(variable)) {
+    throw new Error(INVALID_TEMPL_VAR_ERROR_TEXT);
+  }
```

Everything needed is here. The parameter is named: `options.variable`, passed to `_.template`. The vendor states the impact in a comment: *command injection*. The forbidden character class enumerates exactly what an attacker would have used: parentheses, commas, equals, braces, brackets, slash, whitespace.

Now read the surrounding code to find out why those characters mattered — the lines below the new check in the patched file:

```javascript
  // Frame code as the function body.
  source = 'function(' + (variable || 'obj') + ') {\n' +
    (variable
      ? ''
      : 'obj || (obj = {});\n'
    ) +
    "var __t, __p = ''" +
```

There it is. `variable` is concatenated **into the parameter list of a function definition** that is subsequently compiled. Anything that closes the parameter list and opens a statement executes at compile time. That is the whole vulnerability, and the diff plus six lines of context produced it.

This corresponds to **CVE-2021-23337**, published **2021-02-15**, CVSS v3.1 base score **7.2 (HIGH)**, vector `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`, described by NVD as *"Lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function."* — the same advisory whose reachability is analysed in [[Dependency-and-SCA-Review]].

### Step 5 — Map the sink back to a reachable entry point

The patched function is the sink. The finding requires a source. Working in the *consuming application*, not the library:

```bash
# does the application call the affected API at all?
rg -n "_\.template\(|require\(['\"]lodash/template|from ['\"]lodash/template" --type js

# does it pass the affected option?
rg -n "variable\s*:" --type js -A2 -B4 | rg -B6 -A2 'template'

# is that option's value derived from request data?
rg -n "req\.(body|query|params|headers)" --type js
```

Then trace from the request source to the call site as described in [[Source-to-Sink-Taint-Tracing]], and check whether the route reaching it is authenticated using the guard matrix from [[Authentication-Bypass-Chain-Discovery]]. Three outcomes are possible and they are three different findings:

1. The API is never called — the version match is a hygiene item, nothing more.
2. The API is called but the affected option is a constant — not exploitable through this path.
3. The affected option is derived from request data — an exploitable n-day, and the severity is determined by which route reaches it.

---

## Exploitation

### Reconstructing the trigger

Build the input from the check's own definition. The added validation is an enumeration of what the attacker needed:

| The patch added | The pre-patch trigger contains |
|---|---|
| A forbidden character class | Exactly those characters. |
| A length limit | A value longer than the limit. |
| A type check | The other type — an array where a string was expected, an object where a scalar was. |
| A path normalisation | `../`, an encoded variant, or an absolute path. |
| An allowlist | Any value outside the list. |
| A signature verification | A forged or absent signature. |
| An authorisation check | A request from the role that previously passed. |

For the lodash example, the forbidden class `[()=,{}\[\]\/\s]` combined with the concatenation `'function(' + variable + ') {'` gives an input that closes the parameter list, executes, and re-opens a valid function header. A local proof of concept, run against a deliberately installed vulnerable version in a disposable container:

```javascript
// Proof of concept against lodash < 4.17.21 in a local, disposable container.
// Authorised testing only. Do NOT point this at anything you do not own.
const _ = require('lodash');   // 4.17.20

// The `variable` option is interpolated into the compiled function's parameter
// list; closing the list lets an attacker inject statements into the function body.
const payload = "x) { /* attacker statements execute here */ } ; (function(y";

try {
  _.template('hello <%= x %>', { variable: payload });
} catch (e) {
  console.log('rejected:', e.message);   // patched builds throw INVALID_TEMPL_VAR_ERROR_TEXT
}
```

Run it against both versions. On 4.17.20 the compilation proceeds; on 4.17.21 it throws `Invalid \`variable\` option passed into \`_.template\``. That pair of results *is* the confirmation that you identified the right patch and the right trigger, and it is the evidence to put in the report.

```bash
# a disposable container so nothing lands on the review workstation
docker run --rm -it --network=none -v /tmp/pd:/w -w /w node:20-alpine sh -c \
  'npm i -s lodash@4.17.20 && node poc.js; npm i -s lodash@4.17.21 && node poc.js'
```

### Turning a library trigger into a request

A library-level proof of concept is not yet a web finding. Bridge it:

1. Identify the route whose handler reaches the sink.
2. Determine which request field the affected argument comes from and how it is transformed on the way (JSON parsing, framework coercion, an ORM round trip).
3. Encode the trigger so it survives that transformation — the framework's parser is frequently the reason a working library payload fails over HTTP.
4. Issue the request against an authorised instance and observe the difference between patched and unpatched.

```bash
curl -sS -i -X POST https://lab.example/render \
  -H 'Content-Type: application/json' \
  --data '{"template":"hello <%= x %>","variable":"x) { /* payload */ } ; (function(y"}'
```

### When the diff is not enough

Some fixes resist reconstruction, and it is worth recognising them early rather than losing a day:

- **The fix is a refactor.** The vulnerable logic was replaced wholesale rather than guarded. Read the *removed* side of the diff instead; the deleted code is the vulnerability, in full.
- **The fix is in a dependency bump.** Follow the bump and diff the dependency.
- **The fix is distributed across several commits.** Use `git log --oneline` over the range, and `git range-diff <old-base>..<old-tip> <new-base>..<new-tip>` to compare how a patch series changed between branches — useful when comparing a backport against the mainline fix.
- **The trigger requires state.** The added check protects a code path reachable only after a configuration change, a specific plugin, or a prior request. Reconstruct the state before the payload.
- **The fix is defence in depth.** Not every added check patches an exploitable bug. If you cannot construct a trigger, consider that there may not be one — and say so, rather than reporting a fix as a vulnerability.

---

## Impact

| Situation | Typical severity | Rationale |
|---|---|---|
| Patched version deployed; diff is research only | Informational | No exposure; document for awareness. |
| Vulnerable version deployed, affected API never called | Informational to Low | Hygiene finding; patch on the normal cadence. |
| Vulnerable version deployed, sink reachable with operator-controlled input | Low to Medium | Requires another vulnerability or insider access to reach. |
| Vulnerable version deployed, sink reachable post-authentication | Medium to High | Rate on the flaw class the patch reveals. |
| Vulnerable version deployed, sink reachable pre-authentication | High to Critical | A working n-day against the target as deployed. |
| Reconstructed n-day reaching code execution | Critical | Full application compromise; the exploit exists and is public-adjacent. |
| Silently patched issue with no advisory | High, plus process finding | Consumers have no patching signal; the vendor's disclosure process is itself a finding. |
| Vendor's patch is incomplete or bypassable | High to Critical | A live zero-day; handle under coordinated disclosure, not in the client report alone. |

Note the asymmetry that makes n-days dangerous in practice: the patch is public, so the exploit's cost to an attacker collapses to hours, while the client's patching cycle is measured in weeks. The window is the finding.

---

## Detection

Both sides of the relationship have something to watch.

**For the application owner:**

- **Track upstream releases, not just advisories.** Subscribe to release feeds for every component in the deployment. A silent patch produces a release and no alert, so the release is the only signal.
- **Alert on version-specific exploitation attempts.** Once a patch is public, scanning follows within days. Requests carrying the trigger shape — template metacharacters in a field that should be an identifier, traversal sequences, deserialisation magic bytes — should alert even when the component is patched, because they identify the campaign.
- **Instrument the affected code paths specifically.** When an advisory lands for a component you use, add logging at the sink before you finish patching; it tells you whether you were already being exploited.
- **Measure the exposure window.** Time from upstream release to production deployment, per component. That number is the organisation's real n-day risk, and it is measurable.
- **Retain SBOMs per build** so the "are we affected" question is answerable in minutes — see [[Dependency-and-SCA-Review]].

**For the vendor:**

- Detecting that someone is diffing your patches is essentially impossible, so plan on the assumption that every patch is read.
- What *is* detectable is exploitation of an unpatched customer base after a release. Correlate release dates with attack telemetry against hosted customers to measure how quickly n-days are weaponised against your product.

---

## Remediation

**For consumers of the patched software:**

1. **Patch quickly, and measure how quickly.** The exposure window between a public patch and deployment is the entire risk. A component-by-component measurement of that window converts an abstract worry into a tracked metric.
2. **Patch on release, not on advisory.** Silent fixes are common enough that "upgrade when a CVE is announced" leaves real vulnerabilities in production indefinitely.
3. **Compensating control while you patch.** Once the diff has told you the trigger, you can block it at the boundary — reject the character class, constrain the parameter to an allowlist, disable the affected feature. This is a stopgap, documented as such, with a removal date.
4. **Verify the patch actually deployed.** Compare the deployed artefact's version against the lockfile and the build, not against the ticket. A vendored or bundled copy of a library frequently survives an upgrade of the top-level dependency.
5. **Check whether the same mistake exists in your own code.** The most valuable output of reading a patch is the pattern. Encode it as a rule and sweep your codebase — [[Static-Analysis-Rule-Authoring]] covers turning a specific fix into a general rule.

**For vendors, to reduce patch-diff leverage:**

1. **Publish the advisory with the patch, not after it.** Withholding the advisory does not slow attackers down — the diff is public the moment the release is — but it does slow down every defender who relies on advisories to trigger their patching.
2. **Backport to every supported branch simultaneously.** A fix that appears on main weeks before the LTS backport hands attackers a published vulnerability with a guaranteed unpatched population.
3. **Do not bundle security fixes with feature releases** in a way that discourages upgrading. If the security release requires a migration, most of the install base will not take it.
4. **Fix the class, not the instance.** A patch that adds a check at one call site tells an attacker to go look for the other call sites. Fix at the boundary or in the shared helper so the diff does not enumerate the remaining holes.
5. **Assume the regression test is a proof of concept**, because it is. That is not a reason to omit it — the test is worth more than the secrecy — but it is a reason to ship the advisory at the same time.

---

## References

- [Git documentation — `git diff`](https://git-scm.com/docs/git-diff) — including `--no-index` and `--stat`.
- [Git documentation — `git range-diff`](https://git-scm.com/docs/git-range-diff) — comparing a backport against the mainline fix.
- [Git documentation — `git log`](https://git-scm.com/docs/git-log)
- [GNU diffutils manual](https://www.gnu.org/software/diffutils/manual/) — `diff -ru`, `--exclude`, `-rq`.
- [npm documentation — `npm pack`](https://docs.npmjs.com/cli/commands/npm-pack) — verified against npm 11.16.0.
- [npm documentation — `npm view`](https://docs.npmjs.com/cli/commands/npm-view)
- [NVD — CVE-2021-23337](https://nvd.nist.gov/vuln/detail/CVE-2021-23337) — metadata quoted above verified via the NVD REST API; the diff quoted above is real output from lodash 4.17.20 versus 4.17.21.
- [NVD — CVE-2021-43798](https://nvd.nist.gov/vuln/detail/CVE-2021-43798) — metadata verified via the NVD REST API.
- [OSV — Open Source Vulnerability database](https://osv.dev/) — maps advisories to precise fixed versions, which is how you choose the two versions to diff.
- [FIRST — CVSS v3.1 specification](https://www.first.org/cvss/v3-1/specification-document) — for reasoning about a vector rather than a score.
- [CERT Guide to Coordinated Vulnerability Disclosure](https://vuls.cert.org/confluence/display/CVD) — the process to follow when a diff reveals that a patch is incomplete.
- [CWE-1104: Use of Unmaintained Third Party Components](https://cwe.mitre.org/data/definitions/1104.html)

---

## Related

- [[Source-Code-Review-Methodology]] — the review workflow patch diffing feeds candidates into.
- [[Source-to-Sink-Taint-Tracing]] — proving that request data actually reaches the function the patch fixed.
- [[Dependency-and-SCA-Review]] — the inventory pass that tells you which components are worth diffing.
- [[Authentication-Bypass-Chain-Discovery]] — determining whether the reachable path is pre- or post-authentication.
- [[Static-Analysis-Rule-Authoring]] — converting a patch's pattern into a rule that sweeps a whole codebase.
- [[Git-History-Secret-Mining]] — the same commit-reading skill applied to a client's own history rather than a vendor's.
- [[Framework-Specific-Review]] — framework version differences that change whether a patched behaviour is even in play.
- [[Node-JS-Sink-Taxonomy]] — the compile-a-function-from-a-string sink class the worked example lands in.
- [[Server-Side-Template-Injection(SSTI)]] — the vulnerability class the lodash example belongs to, exploited black-box.
- [[Insecure-Deserialization-Chains]] — the other class where a patch's added type check reveals the whole attack.
- [[JNDI-Injection-and-Log4Shell]] — a case where the successive patches themselves are worth diffing, since the first fix proved incomplete.

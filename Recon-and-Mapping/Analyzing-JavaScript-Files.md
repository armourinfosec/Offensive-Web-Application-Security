# Analyzing JavaScript Files

Modern applications ship most of their routing, feature flags, and API surface to the browser, which makes the JavaScript bundle the single richest recon artefact a black-box tester gets — this note is the methodology for mining it.

> [!warning] Authorized use only
> Everything below is passive reading of files the application already served you, which is the
> least intrusive thing in this course. Acting on what you find — calling a discovered endpoint,
> validating a discovered key — is not passive. Stay inside an authorized scope.

---

## Overview

A single-page application's bundle is a description of the backend written by the developers. Inside
it, reliably, are:

| What | Why it matters |
| --- | --- |
| API base URLs and route templates | The endpoint list you would otherwise have to guess |
| Admin/internal routes gated only in the UI | Client-side authorization is not authorization |
| Feature flags and unreleased feature names | Roadmap, and often unfinished code paths |
| Cloud storage buckets, CDN hosts, third-party services | Extra attack surface, sometimes misconfigured |
| Hard-coded keys, tokens, webhook URLs | Direct findings — see [[API-Keys---KeyHacks]] |
| Comments, `TODO`s, developer names, internal hostnames | Context and further recon leads |
| Source maps | The **entire original source tree**, un-minified, with comments |

The methodology is five stages, and they should be run in this order because each one narrows the
next:

1. **Collect** every JS URL the application (and its history) has ever served.
2. **Filter** to the ones that are live and actually yours to look at.
3. **Recover readable source** — source maps first, beautification only as a fallback.
4. **Extract** endpoints, hosts, and secret candidates.
5. **Diff** across deploys and across time, because the interesting change is usually recent.

> [!tip] Vendor bundles are noise; app bundles are signal
> `react.production.min.js`, `jquery.min.js`, and friends contain nothing about your target.
> Identify and set aside third-party libraries early — a grep across `axios.min.js` returns one
> quoted path, `"/"`, and zero absolute URLs. Every minute spent on vendor code is wasted.

---

## Collect

Crawling with `katana` (installed version v1.6.1) is the primary source. `-jc` turns on endpoint
parsing inside JavaScript files, which is what makes it useful here rather than just a link crawler.

```bash
katana -version
```

```text
[INF] Current version: v1.6.1
```

```bash
# crawl a list of live hosts, parsing endpoints out of JS as it goes
cat armour.com-http-port.txt | katana
cat armour.com-http-port.txt | katana -js-crawl
katana -list armour.com-http-port.txt -js-crawl -o armour.com-katana.txt
```

Key flags, read from the installed binary's help:

| Flag | Purpose |
| --- | --- |
| `-u`, `-list` | Target URL or list to crawl |
| `-jc`, `-js-crawl` | Enable endpoint parsing / crawling in JavaScript files |
| `-jsl`, `-jsluice` | Enable jsluice parsing in JavaScript files (memory intensive) |
| `-d`, `-depth` | Maximum crawl depth (default 3) |
| `-kf`, `-known-files` | Crawl known files (`all`, `robotstxt`, `sitemapxml`); needs depth ≥ 3 |
| `-xhr`, `-xhr-extraction` | Extract XHR request URL and method into JSONL output |
| `-em`, `-extension-match` | Match output for given extensions, e.g. `-em js` |
| `-ef`, `-extension-filter` | Filter out extensions, e.g. `-ef png,css` |
| `-fs`, `-field-scope` | Scope field (`dn`, `rdn`, `fqdn`) or custom regex (default `rdn`) |
| `-o`, `-output` | Output file |
| `-silent` | Output only |

`-jsl` is worth knowing about: it runs [jsluice](https://github.com/BishopFox/jsluice) parsing,
which walks the JavaScript AST rather than regex-matching it, and therefore reconstructs URLs that
are built from concatenated fragments. It is flagged memory-intensive for a reason — use it on a
targeted set of app bundles, not on a whole-site crawl.

`subjs` (installed) is the narrow tool for the same job — it takes URLs in and prints only the JS
files they reference:

```bash
cat armour.com-http-port.txt | subjs > armour.com-subjs.txt
```

Historic URLs matter as much as current ones: an old bundle in the Wayback Machine may reference an
endpoint that was removed from the UI but never removed from the backend. That collection step is
covered in [[Get-all-urls]].

Once collected, reduce to JS files:

```bash
cat armour.com-katana.txt | grep '\.js$'
cat publiclands.com-katana.txt | grep '\.js$' > publiclands.com-js-files.txt
```

Prefer `uro -w .js` over a bare grep when the list has query strings and duplicates — it keeps
`.js` URLs and collapses near-identical ones (see uro).

---

## Filter

Not every collected URL still resolves. Probe before downloading, using `httpx` (installed v1.10.0):

```bash
httpx -list publiclands.com-js-files.txt -mc 200
httpx -list publiclands.com-js-files.txt -mc 200 -sc -cl -silent -o js-live.txt
```

| Flag | Purpose |
| --- | --- |
| `-l`, `-list` | Input file of hosts/URLs |
| `-mc`, `-match-code` | Match specific status codes (`-mc 200`) |
| `-sc`, `-status-code` | Display response status code |
| `-cl`, `-content-length` | Display response content length |
| `-title` | Display page title |
| `-td`, `-tech-detect` | Technology fingerprint via the Wappalyzer dataset |
| `-o`, `-output` | Output file |
| `-silent` | Silent mode |

Real output shape:

```bash
echo "https://example.com" | httpx -silent -sc -title -td
```

```text
https://example.com [200] [Example Domain] [Cloudflare]
```

Content-length is the useful column here — it clusters the vendor bundles (identical sizes across
many hosts) apart from the app bundles.

Run the exposure templates over the same list while you are here; `nuclei` will catch the
well-known leak patterns before you read a line yourself:

```bash
ls ~/nuclei-templates/http/exposures
```

```text
apis
backups
configs
files
logs
tokens
```

```bash
nuclei -list publiclands.com-js-files.txt -t ~/nuclei-templates/http/exposures
nuclei -list publiclands.com-js-files.txt -t ~/nuclei-templates/http/exposures -o exposures.txt
```

Then pull the files down for offline work:

```bash
wget -i publiclands.com-js-files.txt -P js-files
cd js-files
```

> [!note] Work offline from here
> Every subsequent grep, beautify, and diff runs against local copies. Re-requesting the same
> bundle a hundred times is noisy and pointless.

---

## Recover Readable Source

### Source maps — always check first

This is the highest-value step in the whole note and the one most often skipped. A source map is a
JSON file that maps minified output back to original source, and when it carries a `sourcesContent`
array it contains **the complete original files**, comments and all. If a source map is exposed,
beautification is irrelevant — you have the real code.

Look for the trailing comment in each bundle:

```bash
grep -o 'sourceMappingURL=.*' axios.min.js
```

```text
sourceMappingURL=axios.min.js.map
```

Or across a directory:

```bash
grep -rho 'sourceMappingURL=[^ "'"'"']*' js-files/ | sort -u
```

Even without the comment, the `.map` sibling is worth requesting directly — build tools often emit
it and the comment is stripped separately:

```bash
curl -sSI https://target.example.com/static/js/main.abc123.js.map
```

Inspect what you got. Source Map Revision 3 files have a fixed shape:

```bash
jq -r 'keys[]' axios.map
```

```text
file
mappings
names
sources
sourcesContent
version
```

```bash
jq '.version, (.sources | length), has("sourcesContent")' axios.map
```

```text
3
43
true
```

`has("sourcesContent") == true` is the jackpot condition. `.sources` alone gives you the original
file *paths* — which still leaks the internal project structure — but `sourcesContent` gives you the
files themselves:

```bash
jq -r '.sources[]' axios.map | head -5
```

```text
../lib/helpers/bind.js
../lib/utils.js
../lib/core/AxiosError.js
../lib/helpers/toFormData.js
../lib/helpers/AxiosURLSearchParams.js
```

Restore the whole tree to disk with a short script:

```bash
#!/bin/bash
# unmap.sh — restore original sources from a source map
MAP="$1"
OUT="${2:-sources}"
mkdir -p "$OUT"
count=$(jq '.sources | length' "$MAP")
for i in $(seq 0 $((count - 1))); do
  src=$(jq -r ".sources[$i]" "$MAP" | sed 's#^\(\.\./\)*##; s#^/##; s#^webpack://##')
  [ -z "$src" ] && continue
  mkdir -p "$OUT/$(dirname "$src")"
  jq -r ".sourcesContent[$i] // empty" "$MAP" > "$OUT/$src"
done
find "$OUT" -type f | wc -l
```

Verified run against a real published map:

```bash
bash unmap.sh axios.map sources
find sources -type f | head -6
```

```text
43
sources/lib/axios.js
sources/lib/utils.js
sources/lib/env/data.js
sources/lib/adapters/adapters.js
sources/lib/adapters/xhr.js
sources/lib/cancel/CancelToken.js
```

```bash
head -8 sources/lib/core/AxiosError.js
```

```text
'use strict';

import utils from '../utils.js';

/**
 * Create an Error with the specified message, config, error code, request and response.
 *
 * @param {string} message The error message.
```

Original filenames, original imports, original JSDoc. From here you read the application's source
the way its developers do — `grep -rn` for route definitions, auth checks, and role names, in a
tree that has meaningful structure instead of one 4 MB line.

> [!warning] A source map on production is itself the finding
> `sourcesContent` on a production build discloses proprietary source, internal paths, and often
> comments describing security controls. Report it as information disclosure regardless of what
> else you find inside it.

The path values also carry information on their own: `webpack://` prefixes name the project,
absolute paths leak developer usernames and directory layout, and the tree shape tells you which
framework and which internal module names are in play.

### Beautification — the fallback

When there is no source map, reformat the bundle so it is greppable and diffable. `js-beautify`
(from the `jsbeautifier` Python package) is the usual choice.

> [!note] Not installed on this system
> Neither the `js-beautify` binary nor the `jsbeautifier` Python module is present in this lab
> image, so no local `--help` output is quoted below.

```bash
pip install jsbeautifier
js-beautify -h
```

If `pip` installed it inside a virtualenv, the entry point will not be on your `PATH`. Symlink or
copy it out of the venv's `bin/` directory rather than fighting activation in every shell:

```bash
# adjust the venv path to wherever pip put it
cp -v /opt/python-environment/bin/js-beautify /usr/local/bin
```

Node's ecosystem ships the same project (`node` v24.18.0 is present here):

```bash
npx js-beautify --help
```

Batch-beautify a directory:

```bash
for f in js-files/*.js; do js-beautify "$f" > "${f%.js}.beautified.js"; done
```

Browser-based options when you only have one file and no toolchain — both verified live:

- <https://beautifier.io/> — the same js-beautify engine, in a page
- <https://lelinhtinh.github.io/de4js/> — de-obfuscation as well as beautification, for packed, eval'd, or JSFuck'd code

`de4js` matters when the code is *obfuscated* rather than merely minified. Beautifying obfuscated
code gives you readable formatting around unreadable logic; de-obfuscation attempts to undo the
packer first.

---

## Extract

### Endpoints and routes

The general shape is: find quoted strings that look like paths, then find the ones that look like
API paths.

```bash
# quoted absolute paths
grep -rhoE '"(/[a-zA-Z0-9_?&=/.#-]*)"' js-files/ | sort -u

# absolute URLs
grep -rhoE 'https?://[a-zA-Z0-9./?=_%:-]*' js-files/ | sort -u
```

Narrowing to API-shaped routes. The original one-liner for this had two defects worth pointing out
— a space either side of the alternation `|`, which makes the regex match a trailing/leading space,
and `-o` placed after the filename. Corrected:

```bash
grep -oE '"/(rest|api)/[^"]+"' js.beautified.js --color
```

```bash
# across the whole directory, deduplicated
grep -rhoE '"/(rest|api|v[0-9]+|graphql|internal|admin)/[^"]*"' js-files/ \
  | tr -d '"' | sort -u
```

Then reduce discovered full URLs to just their paths, or to their hosts, with unfurl:

```bash
grep -rhoE 'https?://[a-zA-Z0-9./?=_%:-]*' js-files/ | unfurl -u paths
grep -rhoE 'https?://[a-zA-Z0-9./?=_%:-]*' js-files/ | unfurl -u domains
```

That second one is the "new attack surface" query — third-party and internal hosts the app talks
to that you had not enumerated.

> [!tip] Reality check on yield
> Run this against a vendor library and you get nothing: the same grep over `axios.min.js` returns
> exactly one quoted path (`"/"`) and no absolute URLs. Yield comes from *application* bundles.
> If you are getting nothing, check you are not grepping a library.

For anything built by string concatenation (`BASE + "/users/" + id`), regexes lose and AST-based
tools win — `katana -jsl`, or [jsluice](https://github.com/BishopFox/jsluice) directly.

Once you have a candidate endpoint list, it feeds straight into [[Web-Application-Endpoints]] and
[[Identify-Application-Entry-Points]].

### Secret candidates

Two broad greps, kept from the original capture because they are genuinely useful as a first sweep.
Both are deliberately over-inclusive — expect noise, and triage rather than report.

Compact version, for a quick look:

```bash
grep -r -i -E "aws_access_key|aws_secret_key|api key|passwd|pwd|heroku|slack|firebase|swagger|aws key|password|ftp password|jdbc|db|sql|secret jet|config|admin|json|gcp|htaccess|.env|ssh key|.git|access key|secret token|oauth_token|oauth_token_secret|smtp" *.js
```

Exhaustive version, for a serious sweep:

```bash
grep -r -i -E "access_key|access_token|account_info|admin|administrator|admin_user|adminuser|admin_username|adminusername|amazon_access_key|amazonaws|amazon_aws_access_key|amazon_aws_secret_key|amazon_secret_access_key|api_client_id|apidocs|api_endpoint|api.googlemaps|api_key|apikey|api_route|api_secret|apiSecret|api_secret_key|api_url|app_key|appkey|appkeysecret|application_key|app_secret|appsecret|auth|authentication|AuthName|authorization|authorization_header|authorizationToken|auth_token|aws_access|aws_access_key_id|aws_key|aws_secret|AWSSecretKey|aws_token|azure_client_id|azure_client_secret|azure_secret_key|backup|backup_file|backup_password|backup_secret|bank_account|bearer|bearer_token|billing_info|bitbucket_access_key|bitbucket_secret_key|bucket_password|bug_tracker|card_number|certificate|certificate_password|certificate_private_key|certificate_secret|client_cert|client_certificate|client_certificate_private_key|client_id|client_info|client_secret|codecov_token|confidential|config|connectionstring|conn.login|consumer_key|control_panel|cookie|credentials|credit_card|customer_info|cvv|cipherSecretKey|dashboard|database|database_password|db|dbname|dbpass|dbpasswd|db_password|dbpassword|dbuser|db_username|decrypt|decrypted|dot-files|dotfiles|download|DJANGO_SECRET_KEY|encrypt|encrypted|encryption|encryption_cert|encryption_certificate|encryption_key|error|fabricApiSecret|facebook_app_secret|fb_secret|financial_info|firebase|ftp|gh_token|git-credentials|github_client_id|github_client_secret|github_key|github_token|gitlab_private_token|gmail_password|gmail_username|google_api_key|google_client_secret|google_secret_key|hash|hidden|hide|htpasswd|instagram_client_secret|internal|irc_pass|issue|issue_tracker|JEKYLL_GITHUB_TOKEN|jwt_token|key|keyfile|key_pair|keyPassword|keystore|ldap_password|ldap_username|license_file|license_info|license_key|license_number|linkedin_client_id|linkedin_client_key|linkedin_client_secret|login|manipulate|master_key|microsoft_client_cert|microsoft_client_id|microsoft_client_key|microsoft_client_secret|microsoft_secret_key|mistake|modify|mydotfiles|mysql|network_info|node_env|npmrc _auth|oauth|oauth_token|pass|passphrase|passwd|password|paypal_client_id|paypal_client_secret|personal_identifiable_information|personal_info|PII|preprod|private|private_key|priv_key|privkey|prod|pub_key|pubkey|public_key|pwd|redis_password|refresh_token|resource_url|restore|restore_file|root|root_password|root_user|root_username|s3cfg|s3_secret_access_key|salt|scp|sdk.key|secret|secret_access|secret_access_key|secret_client|secret_key|SECRET_KEY|secret.password|secrets|secret_token|security_credentials|send.keys|send_keys|sendkeys|sensitive|sensitive_data|server_info|session_id|sessionid|sftp|sf_username|SF_USERNAME|signature|slack_api|slack_token|social_security|sql|sql_password|ssh|ssh2_auth_password|sshd_config|ssh_key|sshpass|ssh_private_key|ssh_public_key|ssn|staging|stg|storePassword|stripe_api_key|stripe_private_key|stripe_public_key|stripe_secret_key|stripe_webhook_secret|superadmin|superuser|symmetric_key|sysadmin|system_administrator|testuser|token|twitter_access_token_secret|twitter_api_secret_key|twitter_consumer_secret|user_id|userid|vulnerability_tracker|x-api-key" *.js
```

To turn that into a triage list rather than a wall of hits, count by matched term:

```bash
grep -rhoiE "(api[_-]?key|secret|token|passwd|password|authorization)" js-files/ \
  | sort | uniq -c | sort -rn | head
```

Real output from the restored axios source tree:

```text
     35 Token
     26 token
      4 password
      2 TOKEN
      2 Authorization
      2 authorization
```

Every one of those is a *parameter name*, not a secret — which is exactly the point. Keyword greps
find the neighbourhood; they do not find the credential. For that, use a tool that knows each
provider's key format and can verify it:

```bash
trufflehog filesystem --no-verification --results=unverified js-files/
```

`trufflehog` verifies detections against the provider by default; `--no-verification` suppresses
that live check, which is the right default until you have authorization to touch a discovered key.
Anything it surfaces then goes to [[API-Keys---KeyHacks]] for controlled validation.

High-signal patterns worth grepping for directly, because their formats are distinctive:

```bash
grep -rhoE 'AKIA[0-9A-Z]{16}' js-files/                    # AWS access key id
grep -rhoE 'sk_live_[0-9a-zA-Z]{24}' js-files/             # Stripe live secret key
grep -rhoE 'xox[baprs]-[0-9A-Za-z-]{10,}' js-files/        # Slack tokens
grep -rhoE 'AIza[0-9A-Za-z_-]{35}' js-files/               # Google API key
grep -rhoE 'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+' js-files/   # JWT
grep -rhoE 'hooks\.slack\.com/services/[A-Za-z0-9/]+' js-files/            # Slack webhook
```

> [!warning] Not every key in client-side code is a vulnerability
> Google Maps browser keys, Stripe publishable keys, and Firebase web configs are *designed* to be
> public. The finding is an unrestricted key, not a present key. Check restrictions before you
> report — see [[API-Keys---KeyHacks]].

---

## Diff

Bundles change on every deploy, and the delta is where new endpoints appear. Two diffs are worth
running:

**Across deploys.** Keep a dated copy of each app bundle and compare beautified versions:

```bash
mkdir -p js-archive/$(date +%F)
cp js-files/*.js js-archive/$(date +%F)/

diff <(js-beautify js-archive/2026-08-01/main.js) \
     <(js-beautify js-archive/2026-08-20/main.js) | grep '^[<>].*"/'
```

Filenames are usually content-hashed (`main.abc123.js`), so a changed hash is itself the signal
that something shipped. Watch the HTML for the hash rather than polling the bundle.

**Across time.** Historic bundles from the Wayback Machine frequently reference endpoints that were
removed from the UI but never removed from the server. Collect old JS URLs as described in
[[Get-all-urls]], then diff the oldest against the newest — deleted routes are the interesting
side of that diff, not the added ones.

**Across environments.** A staging bundle often has debug flags on, source maps published, and
routes that are unreleased in production. If `staging.` or `dev.` hosts are in scope, diff their
bundle against production's.

---

## Automation

Once the manual flow makes sense, these wrap it:

- [JSFScan.sh](https://github.com/KathanP19/JSFScan.sh) — orchestrates JS collection, endpoint extraction, and secret scanning in one pass
- [JSA](https://github.com/w9w/JSA) — JavaScript analysis for endpoints and secrets
- [LinkFinder](https://github.com/GerbenJavado/LinkFinder) — the classic regex endpoint extractor
- [SecretFinder](https://github.com/m4ll0k/SecretFinder) — LinkFinder's sibling, tuned for secret patterns
- [jsluice](https://github.com/BishopFox/jsluice) — AST-based URL and secret extraction; also available as `katana -jsl`

> [!note] Automation reports candidates, not findings
> All of these produce lists that still require the triage in this note. A wrapper is a speed-up,
> not a substitute for reading the app bundle.

---

## Detection

What this activity looks like from the defending side:

- **A crawler fetching every asset including maps.** Requests for `*.js.map` are rare from real
  browsers outside DevTools; a burst of them across many bundles is enumeration. Log and alert on
  `.map` requests.
- **A single client requesting every hashed bundle variant**, including old hashes that no current
  page references.
- **`katana`, `httpx`, and `nuclei` default user-agents** in access logs, and the request-rate
  pattern of an automated crawl rather than a page load.
- **Requests for JS files with no accompanying HTML, CSS, or image requests** — browsers fetch
  bundles as part of a page; scrapers fetch them alone.
- **Nothing at all**, if the attacker pulled the bundles once and did all of the above offline.
  Which is the normal case, and the reason detection cannot be the primary control here.

## Remediation

1. **Do not publish source maps to production.** Upload them to your error-tracking service and
   strip them from the public build, or serve them only to authenticated internal IPs. This is the
   single highest-impact fix on this page.
2. **Keep secrets out of client-side code entirely.** If the browser can read it, it is public.
   Proxy privileged calls through the backend.
3. **Restrict the keys that genuinely must be public** — HTTP referrer or IP restrictions, minimum
   API enablement, low quotas.
4. **Enforce authorization on the server for every route**, including ones the UI hides. A route
   that only admins can see in the menu must still reject non-admins at the API.
5. **Do not ship dead code and unreleased features to production bundles.** Tree-shake and
   feature-flag at build time, not at runtime, so unreleased routes are not in the artefact at all.
6. **Scan built artefacts in CI**, not only source. Run `trufflehog` against `dist/` — a secret can
   be absent from the repository and present in the bundle after an environment substitution.
7. **Strip comments and internal hostnames** from production builds.
8. **Assume the bundle is public and review it as such**, ideally as a release checklist item: read
   your own `main.js` the way this note reads a target's.

---

## References

- [TC39 ECMA-426 — Source Map specification](https://tc39.es/ecma426/) and its [repository](https://github.com/tc39/ecma426)
- [MDN — Source map](https://developer.mozilla.org/en-US/docs/Glossary/Source_map)
- [katana](https://github.com/projectdiscovery/katana) · [httpx](https://github.com/projectdiscovery/httpx) · [nuclei](https://github.com/projectdiscovery/nuclei)
- [subjs](https://github.com/lc/subjs) · [jsluice](https://github.com/BishopFox/jsluice)
- [js-beautify](https://github.com/beautifier/js-beautify) · [beautifier.io](https://beautifier.io/) · [de4js](https://lelinhtinh.github.io/de4js/)
- [JSFScan.sh](https://github.com/KathanP19/JSFScan.sh) · [JSA](https://github.com/w9w/JSA) · [LinkFinder](https://github.com/GerbenJavado/LinkFinder) · [SecretFinder](https://github.com/m4ll0k/SecretFinder)
- [trufflehog](https://github.com/trufflesecurity/trufflehog)
- [OWASP WSTG — Review Webpage Content for Information Leakage](https://owasp.org/www-project-web-security-testing-guide/)

## Related

- [[Practical-Labs/Lab-Recon-Attack-Surface-Mapping|Lab: Recon and Attack Surface Mapping]] — hands-on lab exercising this technique end to end.
- [[Get-all-urls]] — collects the JS and endpoint URLs this note consumes.
- Extracted-Links-from-the-JavaScript-files — the output artefact of link extraction.
- [[Identify-Application-Entry-Points]] — JS analysis surfaces entry points the UI hides.
- [[Web-Application-Endpoints]] — the endpoint inventory built from these extractions.
- [[Endpoint]] — endpoint concept reference.
- [[API-Keys---KeyHacks]] — validating any credential found in a bundle.
- katana — the crawler used for collection, with `-jc` / `-jsl`.
- js-beautify — reformatting minified bundles.
- uro — deduplicating and filtering the collected URL list.
- unfurl — reducing discovered URLs to paths or hosts.
- nuclei — exposure templates run against the JS file list.
- [[Recon-and-Mapping/Readme|Recon and Mapping]] — module map of content.

# API Keys - KeyHacks

Finding a hard-coded API key is the easy part; KeyHacks is the reference that tells you, per provider, the single lowest-impact request that proves whether the key is live and what it can reach.

> [!warning] Authorized use only — and a live key is somebody's production credential
> Sending a request with a key you found is *using* a credential that does not belong to you. Do it
> only inside an authorized scope, use the minimum request that establishes validity, never read,
> modify, or exfiltrate data with it, and never run anything that costs the owner money at volume.
> When in doubt, report the key as found and let the owner confirm it.

---

## Overview

Client-side code leaks secrets constantly. JavaScript bundles, mobile app packages, public Git
history, CI logs, and error pages all end up containing API keys, webhook URLs, and access tokens.
Automated scanners will hand you dozens of candidate strings per target.

The problem is that a candidate string is not a finding. Three questions stand between "I found a
key" and "I have a report worth filing":

1. **Is it live?** Most leaked strings are revoked, expired, test-mode, or were never real.
2. **Is it actually sensitive?** Many keys are *designed* to be public — a Google Maps browser key,
   a Stripe publishable key, a Firebase web config. Reporting those as critical is how researchers
   get their reputation dinged.
3. **What does it reach?** A read-only scope on a marketing tool is a low; a `sk_live_` Stripe key
   or an AWS access key with broad IAM is a critical. The severity is entirely in the scope.

[KeyHacks](https://github.com/streaak/keyhacks) is the community answer to question 1 and part of
question 3: a per-provider list of the smallest API call that returns "valid / invalid", and often
also returns the key's own scope. At time of writing the README documents roughly ninety providers.

<https://github.com/streaak/keyhacks>

---

## How to Use

### Where it sits in the workflow

Discovery → triage → validation → scope assessment → report. KeyHacks is the **validation** step
only. The steps around it:

| Stage | Tooling |
| --- | --- |
| Collect JS/asset URLs | [[Get-all-urls]] — gau, katana, waybackurls |
| Grep bundles for secret patterns | [[Analyzing-JavaScript-Files]] |
| Automated secret detection | `trufflehog`, `nuclei` exposure templates |
| **Validate the candidate** | **KeyHacks** |
| Assess blast radius | Provider-specific scope/permission endpoints |
| Report | Redacted key, provider, evidence of validity, scope |

Local tooling that produces the candidates, verified installed on this system:

```bash
trufflehog filesystem --help
```

`trufflehog` verifies by default — it calls the provider to check whether a detected credential is
live, and `--results` selects which of `verified`, `unknown`, `unverified`,
`filtered_unverified` to print. `--no-verification` turns the live check off, which is the setting
to use when you have found a key but do not yet have authorization to touch it.

```bash
trufflehog filesystem --no-verification --results=unverified /path/to/js-files/
```

Nuclei's exposure templates cover the same ground from the network side:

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
nuclei -list target-js-files.txt -t ~/nuclei-templates/http/exposures -o exposures.txt
```

### Validation, provider by provider

The requests below are transcribed from the KeyHacks README. Every one of them is a *read* against
an identity or scope endpoint — chosen because it proves validity without touching customer data.

> [!tip] Prefer the identity endpoint over the data endpoint
> `auth.test`, `get-caller-identity`, `/v3/scopes`, `/user` — these tell you the key is live and
> who it belongs to, and nothing else. Reach for a data endpoint only if scope demonstration is
> explicitly required, and even then take the smallest possible page.

#### Slack

```bash
curl -sX POST "https://slack.com/api/auth.test?token=xoxp-TOKEN_HERE&pretty=1"
```

```bash
curl -sX POST "https://slack.com/api/auth.test" \
  -H "Accept: application/json; charset=utf-8" \
  -H "Authorization: Bearer xoxb-TOKEN_HERE"
```

#### GitHub

```bash
curl -s -u "user:apikey" https://api.github.com/user
curl -s -H "Authorization: token TOKEN_HERE" "https://api.github.com/users/USERNAME_HERE/orgs"
```

#### AWS access key and secret

```bash
AWS_ACCESS_KEY_ID=xxxx AWS_SECRET_ACCESS_KEY=yyyy aws sts get-caller-identity
```

`sts get-caller-identity` is the canonical minimal check: it returns the account, ARN, and user id
and requires no permissions at all. KeyHacks additionally points at
[Enumerate-IAM](https://github.com/andresriancho/enumerate-iam) to map what the credential can
actually do — which is the scope question, and is considerably more intrusive than the identity
call. Treat it as a separate authorization decision.

#### Stripe

```bash
curl https://api.stripe.com/v1/charges -u token_here:
```

The trailing colon stops curl prompting for a password. Per the KeyHacks README, live secret keys
have the form `sk_live_` followed by 24 characters from `a-z A-Z 0-9`; `sk_test_` keys are test-mode
and generally not worth reporting as sensitive. Note the README's own caveat that Stripe returns
only the last four digits of a card, so this endpoint does not expose full card data — but it does
expose charge history, which is customer data. Establish validity and stop.

#### SendGrid

```bash
curl -X "GET" "https://api.sendgrid.com/v3/scopes" \
  -H "Authorization: Bearer SENDGRID_TOKEN-HERE" \
  -H "Content-Type: application/json"
```

`/v3/scopes` is the ideal shape of a validation call — it answers "is it live" and "what can it do"
in one request, without sending a single email.

#### Mailgun

```bash
curl --user 'api:YOUR_API_KEY' "https://api.mailgun.net/v3/domains"
```

#### Twilio

```bash
curl -X GET 'https://api.twilio.com/2010-04-01/Accounts.json' -u ACCOUNT_SID:AUTH_TOKEN
```

#### Google Maps API key

<https://github.com/streaak/keyhacks#Google-Maps-API-key>

Google Maps is the case that most often gets misreported, so it deserves its own treatment.

Maps keys are **meant** to be in client-side code. The security control is not secrecy — it is the
key *restrictions* (HTTP referrer, IP, or app restrictions) plus the per-API enablement list. A
Maps key is a finding when it is **unrestricted**, because an unrestricted key can be used by
anyone on any of the enabled APIs and the owner is billed for it.

KeyHacks lists a probe URL per Maps service, along with Google's per-1000-request pricing for the
first 100k requests. A representative subset:

| Service | Probe endpoint | Price / 1000 |
| --- | --- | --- |
| Static Maps | `https://maps.googleapis.com/maps/api/staticmap?center=45%2C10&zoom=7&size=400x400&key=KEY_HERE` | $2 |
| Geocoding | `https://maps.googleapis.com/maps/api/geocode/json?latlng=40,30&key=KEY_HERE` | $5 |
| Directions | `https://maps.googleapis.com/maps/api/directions/json?origin=Disneyland&destination=Universal+Studios+Hollywood4&key=KEY_HERE` | $5 |
| Timezone | `https://maps.googleapis.com/maps/api/timezone/json?location=39.6034810,-119.6822510&timestamp=1331161200&key=KEY_HERE` | $5 |
| Elevation | `https://maps.googleapis.com/maps/api/elevation/json?locations=39.7391536,-104.9847034&key=KEY_HERE` | $5 |
| Geolocate | `https://www.googleapis.com/geolocation/v1/geolocate?key=KEY_HERE` | $5 |
| Streetview | `https://maps.googleapis.com/maps/api/streetview?size=400x400&location=40.720032,-73.988354&fov=90&heading=235&pitch=10&key=KEY_HERE` | $7 |
| Roads | `https://roads.googleapis.com/v1/nearestRoads?points=60.170880,24.942795\|60.170879,24.942796&key=KEY_HERE` | $10 |

Two points the README makes that matter for accuracy:

- **Restrictions are per service.** A key rejected by Static Maps may be fully usable on Geocoding.
  A single failed probe does not mean the key is restricted; test a couple of the enabled APIs
  before concluding either way.
- **Every probe costs the owner money.** The pricing column is not trivia — it is the impact
  argument *and* the reason to send one request per service, not a loop.

> [!warning] Do not demonstrate impact by running up a bill
> "I made 10,000 requests to prove it works" converts a valid finding into damage you caused. One
> successful response per affected API is complete proof.

### Writing it up

A report that lands has five parts:

1. **Where the key was found** — exact URL, file, line, and the commit or bundle hash if applicable.
2. **The key, redacted** — first and last few characters only. Send the full value only through the
   program's designated secure channel, never in a public report body.
3. **Proof of validity** — the KeyHacks request and the response, with any returned account
   identifiers redacted.
4. **Scope** — what the key can reach, established from an identity/scope endpoint rather than by
   exercising capabilities.
5. **Remediation** — rotate first, then fix the leak. Rotation is urgent; the code fix is not.

> [!note] Report even a key you could not validate
> A key you could not validate may still be live with restrictions you did not meet, or may be
> valid from the application's own origin. Report it as unvalidated and say why.

---

## Detection

How a defender notices leaked-key abuse:

- **Provider-side audit logs.** Every provider above logs API calls with a source IP. A production
  key that suddenly makes calls from a residential or cloud-hosting IP, or from a new geography, is
  the clearest possible signal.
- **Anomalous endpoint mix.** Legitimate use of a Maps key hits the one or two APIs the app needs.
  Probes hit Static Maps, then Geocoding, then Timezone — a fan-out across services no client uses.
- **Identity calls with no follow-on traffic.** `auth.test`, `sts get-caller-identity`, `/v3/scopes`
  called once with nothing after them is the signature of validation rather than use.
- **Billing anomalies.** For metered APIs, an unexplained cost spike is often the first alert
  anybody actually sees.
- **Provider secret scanning.** GitHub, GitLab, and the providers themselves scan public repos and
  push notifications on match. Enable it, and treat a notification as an incident rather than a
  chore.
- **Your own scanning.** Run `trufflehog` in CI against every commit, and against built artefacts —
  a secret can be absent from source and present in the bundle.

## Remediation

1. **Rotate the key immediately.** Before the code fix, before the post-mortem, before anything.
   Assume any leaked key is compromised regardless of whether validation succeeded.
2. **Purge it from history, but do not rely on that.** Rewriting Git history or purging a CDN cache
   is hygiene; it is not containment, because the key was already public. Rotation is containment.
3. **Do not put server-side secrets in client-side code.** If the browser can read it, it is
   public. Proxy the call through your backend so the secret stays server-side.
4. **Scope every key to the minimum.** Read-only where reading is all that is needed;
   per-service where the provider supports it. SendGrid's `/v3/scopes` existing at all is a hint
   that scoping is expected.
5. **Restrict keys that must be public.** Google Maps keys should carry HTTP-referrer or IP
   restrictions and be enabled only for the specific APIs the app uses. This is what turns an
   unrestricted-key finding into a non-issue.
6. **Set an expiry and rotate on a schedule.** Prefer short-lived credentials — OIDC federation,
   STS session tokens — over long-lived static keys wherever the provider offers them.
7. **Add secret scanning to CI as a blocking check**, and scan built artefacts, not just source.
8. **Set billing alerts and quotas** on metered APIs, so abuse is bounded and visible.

---

## References

- [KeyHacks](https://github.com/streaak/keyhacks) — per-provider validation requests; the source of every snippet above
- [KeyHacks — Google Maps API key](https://github.com/streaak/keyhacks#Google-Maps-API-key)
- [Enumerate-IAM](https://github.com/andresriancho/enumerate-iam) — AWS credential permission mapping
- [trufflehog](https://github.com/trufflesecurity/trufflehog) — secret detection with live verification
- [Nuclei templates — http/exposures](https://github.com/projectdiscovery/nuclei-templates)
- [Google Maps Platform — API key restrictions](https://developers.google.com/maps/api-security-best-practices)

## Related

- [[Practical-Labs/Lab-Recon-Attack-Surface-Mapping|Lab: Recon and Attack Surface Mapping]] — hands-on lab exercising this technique end to end.
- [[Analyzing-JavaScript-Files]] — where most of these candidate keys are found.
- [[Get-all-urls]] — collects the JS and asset URLs to search.
- GitHub-Recon — public repositories and commit history as the other major leak source.
- Application-Programming-Interface(API) — API fundamentals behind these credentials.
- API-Penetration-Testing-Methodology — the wider testing flow a key finding sits inside.
- Sensitive-Data-Exposure — the vulnerability class a leaked key belongs to.
- nuclei — exposure templates that surface keys at scale.
- [[Recon-and-Mapping/Readme|Recon and Mapping]] — module map of content.

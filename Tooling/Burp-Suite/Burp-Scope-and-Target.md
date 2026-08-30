# Burp-Scope-and-Target

Scope is the only Burp setting with contractual and legal consequences, and the site map is the artefact that proves what you actually touched — this note covers defining scope precisely, why scope discipline matters more than any other configuration choice, and how to keep the site map honest and readable.

> [!warning] Authorised use only
> Scope is the mechanism that keeps automated tooling inside the boundary you were authorised to test. Getting it wrong is not a configuration mistake, it is an unauthorised attack against a third party. Define scope from the signed rules of engagement before you send the first request, and treat anything outside it as off-limits regardless of how interesting it looks.

> [!important] Burp Suite is not installed on this machine
> This vault's toolchain has `curl`, `httpie`, `mitmproxy`, `ffuf`, `arjun`, `wscat`, `docker`, and `python3`, but **no Burp Suite** — verified with `command -v burpsuite` (no output). Burp behaviour below is attributed to [PortSwigger's scope documentation](https://portswigger.net/burp/documentation/desktop/tools/target/scope) or to the exported project-options JSON preserved in [[Settings]]. Scope discipline is a discipline, not a product feature, so the equivalent enforcement for the tools that *are* installed is given alongside.

---

## Overview

Burp's scope is a set of include and exclude rules describing which hosts and URLs are part of the test. PortSwigger describes its purpose as reducing noise from out-of-scope traffic and preventing accidental attacks on unauthorised endpoints — those are two very different benefits and the second is the one that matters.

Scope propagates outward into almost everything else:

| Consumer | What scope changes |
| --- | --- |
| Proxy interception | An `is_in_target_scope` rule stops the intercept window firing on third-party traffic |
| Proxy history and site map | Filters can show in-scope items only, or stop logging out-of-scope traffic entirely |
| Repeater and Intruder | Automatic redirect following is enabled for in-scope destinations |
| Automated scanning (Professional) | Live crawl-and-audit tasks are constrained to in-scope items |
| Extensions | Logger++ and others expose their own "in scope only" capture switches |

That propagation is why scope has to be defined *first*. A filter applied afterwards hides evidence you have already generated; it does not undo the requests.

> [!caution] Set scope before you browse, not after
> Automated crawl and audit tasks respect scope at the moment they run. Untargeted scanning against an out-of-scope host is a rules-of-engagement breach that no amount of retroactive filtering undoes — the requests are in the target's logs whatever your history shows.

---

## Defining scope

PortSwigger documents two modes.

**Normal scope control** uses static URL prefixes with no wildcards. You can specify the protocol explicitly or omit it to cover both HTTP and HTTPS. There is an **"Include subdomains"** checkbox, which PortSwigger notes lengthens scan duration significantly — because it does exactly what it says and pulls in everything below the registrable domain.

**Advanced scope control**, enabled with the **"Use advanced scope control"** checkbox, replaces prefixes with regex-based rules. Every specified field must match:

| Field | Meaning |
| --- | --- |
| **Protocol** | HTTP, HTTPS, or any |
| **Host or IP range** | A regular expression for the hostname, or IP-range notation such as `10.1.1.1/24` |
| **Port** | A regex matching the port number; blank matches any port |
| **File** | The path portion; the query string is ignored, regex is supported, and blank matches any path |

Rules can be added by hand or generated from URLs using **"Paste URL"**, **"Load"** from a text file, or the right-click context menu's **"Add to scope"** and **"Remove from scope"**.

The GUI accepts hostname wildcards such as `*.example.com` as a convenience. The **project-options file format does not** — it wants explicit regular expressions, which is the single most common reason an imported scope file silently matches nothing:

```json
"target":{
    "scope":{
        "advanced_mode":false,
        "exclude":[],
        "include":[]
    }
}
```

A populated advanced rule looks like this — anchored, with the dots escaped:

```json
{
  "target": {
    "scope": {
      "include": [
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.example\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^example\\.com$",
          "file": "^/.*$"
        }
      ],
      "exclude": [
        {
          "enabled": true,
          "protocol": "any",
          "host": "^mail\\.example\\.com$",
          "file": "^/.*$"
        }
      ]
    }
  }
}
```

Three things go wrong here repeatedly:

1. **`^.+\.example\.com$` does not match `example.com` itself.** The apex needs its own rule. Every real scope file therefore has rules in pairs.
2. **`"file": "^/$"` matches only the site root.** If you want the whole site you need `^/.*$`. A file of `^/$` on an apex rule is a common copy-paste that quietly excludes every page.
3. **Unanchored, unescaped patterns over-match.** `example.com` without `^`, `$`, and escaped dots will match `notexample.company.evil` — which is somebody else's host.

Worked project-options files with large, real include and exclude sets, and the field-by-field explanation of `protocol` / `host` / `port` / `file` / `useRegex`, are preserved in [[Target-Tab-in-Burp-Suite]]; this note deliberately does not duplicate them.

### Out-of-scope request handling

```json
"out_of_scope_requests":{
    "advanced_mode":false,
    "drop_all_out_of_scope":false,
    "exclude":[],
    "include":[],
    "scope_option":"suite"
}
```

- **`scope_option: "suite"`** — out-of-scope handling follows the suite-wide scope rather than maintaining a second, divergent list. This is almost always what you want; two lists means two chances to be wrong.
- **`drop_all_out_of_scope: false`** — Burp still *forwards* out-of-scope requests, it just does not log or attack them. Setting it to `true` makes Burp drop them entirely. That breaks normal browsing — SSO redirects to an identity provider, CDN-hosted assets, and OAuth callbacks all stop working — but it guarantees nothing leaves toward an out-of-scope host. Consider it for engagements with a hard third-party boundary, and expect to spend the first hour adding the identity provider back in.

---

## Why scope discipline matters

Scope is the technical expression of the authorisation you were given. Four distinct failure modes follow from getting it wrong, and they are not equally recoverable.

**1. You attack someone who did not consent.** A wildcard that reaches a shared-hosting neighbour, a CDN edge, or a payment processor turns an authorised test into unauthorised access against a third party. Automated scanning makes this fast and loud. This is the failure that ends engagements and, in the wrong jurisdiction, ends careers.

**2. You collect data you were not authorised to hold.** Everything the proxy sees ends up in the project file and in any exported log. Third-party traffic captured "by accident" is still personal data you now have to protect, justify, and destroy. `disable_out_of_scope_logging_to_history_and_site_map` and Logger++'s `capture_only_in_scope_items` exist for this reason as much as for readability.

**3. You waste the engagement.** Time spent triaging a CDN's `Server` header is time not spent on the application. On a fixed-day engagement, an unscoped site map is a direct loss of coverage.

**4. You cannot prove what you did.** When a client asks whether you touched a system that had an outage during your test window, the answer must come from your site map and log. That answer is only credible if the scope and logging were disciplined from the start.

> [!note] Bug bounty programmes make this explicit
> Public programmes publish an in-scope and out-of-scope asset list, and the out-of-scope list is normally longer. Reports against out-of-scope assets are closed as invalid at best.

### Enforcing scope without Burp

Every installed tool needs the same discipline applied by hand. There is no shared scope object between them, so scope lives in your command lines and in a file you keep next to your notes.

```bash
# Keep the authorised host list in one file, next to the engagement notes
cat > /tmp/scope-in.txt <<'EOF'
target.example.com
api.target.example.com
EOF

# ffuf: constrain by URL, and refuse to follow redirects off-host
ffuf -u https://target.example.com/FUZZ \
     -w /usr/share/wordlists/dirb/common.txt \
     -H 'User-Agent: pentest-<engagement-id>' \
     -mc 200,204,301,302,307,401,403 \
     -t 20 -rate 50
# note: no -r (follow redirects). A 302 to an out-of-scope host is a finding
# to read, not a link to chase automatically.

# arjun: parameter discovery, one explicitly named endpoint at a time
arjun -u https://target.example.com/search --stable

# curl: a single request, with the host visible in the command itself
curl -sSi 'https://target.example.com/api/v1/orders' \
     -H 'Authorization: Bearer <token>'
```

Two habits make out-of-scope traffic detectable after the fact rather than invisible:

```bash
# 1. Tag every request with an identifiable User-Agent so the client can
#    distinguish your traffic from a real attacker in their own logs.
export UA='pentest-acme-2026-08 (authorised; contact security@yourfirm.example)'
curl -sS -A "$UA" https://target.example.com/

# 2. Capture everything through mitmproxy, then audit the hosts you hit.
mitmdump -w /tmp/engagement.flows
python3 - <<'EOF'
from mitmproxy import io
from collections import Counter
hosts = Counter()
with open('/tmp/engagement.flows','rb') as fh:
    for flow in io.FlowReader(fh).stream():
        if hasattr(flow, 'request'):
            hosts[flow.request.pretty_host] += 1
allowed = {l.strip() for l in open('/tmp/scope-in.txt') if l.strip()}
for host, n in hosts.most_common():
    flag = '' if host in allowed else '  <-- OUT OF SCOPE'
    print(f'{n:6d}  {host}{flag}')
EOF
```

That last script is the closest thing to Burp's scope filter available here, and it is worth running at the end of every test day. It answers "what did I actually touch?" from evidence rather than memory.

---

## Site map hygiene

The site map is a hierarchical view of every URL Burp has interacted with, built from manual browsing through the proxy and from crawl tasks. Its default filter is *less* aggressive than the proxy history filter, and one of its defaults actively hides findings:

```json
"target":{
    "filter":{
        "by_file_extension":{
            "hide_items":["js","gif","jpg","png","css"],
            "hide_specific":false,
            "show_items":["asp","aspx","jsp","php"],
            "show_only_specific":false
        },
        "by_folders":{ "hide_empty_folders":true },
        "by_request_type":{
            "hide_not_found_items":true,
            "show_only_in_scope_items":false,
            "show_only_parameterized_requests":false,
            "show_only_requested_items":false
        },
        "by_status_code":{
            "show_2xx":true,"show_3xx":true,"show_4xx":false,"show_5xx":true
        }
    }
}
```

> [!warning] `show_4xx: false` on the site map hides your access-control findings
> `hide_not_found_items: true` combined with `show_4xx: false` means every `403` disappears from the site map. A `403` on an admin path is one of the most interesting results in a test — it is proof the route exists and that *something* is enforcing a decision you can then attack. See [[Access-Control-Vulnerabilities-in-Web-Applications]]. Hide `404`s; keep `403`s.

The rest of the hygiene checklist:

- **`hide_specific: false` means the `hide_items` list is stored but not applied.** This trips people up in both the site map filter and the Logger++ display filter — the list looks configured and does nothing. Set it to `true` for the filter to take effect.
- **`show_only_requested_items`** distinguishes what you actually requested from what Burp merely *inferred* from links and forms it parsed. Inferred nodes are useful for coverage planning and misleading as evidence; know which you are looking at before quoting a URL in a report.
- **`hide_empty_folders: true`** collapses the tree to paths that produced something. Turn it off when you are specifically looking for structure — an empty `/admin/` folder node still tells you the path was referenced somewhere.
- **`show_only_parameterized_requests`** narrows the map to the attack surface. Combine it with `arjun`-style parameter discovery to find inputs the crawl never saw.
- **`.js` hidden by default** is a coverage risk in the other direction. JavaScript files are where endpoints, API keys, and internal hostnames leak; review them deliberately rather than filtering them away permanently. See [[Analyzing-JavaScript-Files]].

Extension capture obeys its own scope switch. Logger++ keeps its configuration in the same exported file:

```json
"logger":{
    "capture_filter":{
        "by_request_type":{
            "capture_only_in_scope_items":false,
            "capture_only_parameterized_requests":false,
            "discard_items_without_responses":false
        },
        "by_status_code":{
            "capture_2xx":true,"capture_3xx":true,"capture_4xx":true,"capture_5xx":true
        },
        "by_tool":{
            "capture_extender":true,"capture_intruder":true,"capture_proxy":true,
            "capture_repeater":true,"capture_scanner":true,"capture_sequencer":true,
            "capture_target":true
        },
        "capture_enabled":true
    },
    "display_filter":{
        "by_file_extension":{
            "hide_items":["js","gif","jpg","png","css"],
            "hide_specific":false,
            "show_items":["asp","aspx","jsp","php"],
            "show_only_specific":false
        }
    }
}
```

Set **`capture_only_in_scope_items: true`** at the start of an engagement. Out-of-scope traffic in an exported log is both noise and a data-handling liability, and the export is the artefact most likely to be shared. The full Logger++ tuning discussion — memory limits, body truncation, per-tool capture — lives in [[Settings]], and the offline processing of the export in [[Logger++-Filter-with-jq-(JSON)]] and [[Logger++-Filter-with-Python]].

---

## Where it fits

| Stage | Scope and site-map action |
| --- | --- |
| Before the first request | Translate the rules of engagement into include and exclude rules; import as project options |
| Reconnaissance | Widen deliberately and temporarily to enumerate, then narrow before any active testing |
| Mapping | Turn on `show_only_in_scope_items` and `disable_out_of_scope_logging`; browse the whole application manually |
| Coverage review | Turn `hide_empty_folders` off and `show_4xx` on; look for `403`s and unrequested inferred nodes |
| Attack | Confirm every automated tool inherits scope before starting it |
| Reporting | Export the site map as the record of what was touched; reconcile against the authorised asset list |
| Close-out | Destroy the project file and any exported logs containing third-party traffic |

---

## Security considerations

> [!caution] An imported scope file is an instruction to attack whatever it names
> A scope file is the most consequential configuration artefact in the suite. Read every rule before importing, and re-read it after import by checking a known out-of-scope host is actually reported as out of scope.

- **Verify scope after importing, do not assume it.** Request a host you know is out of scope and confirm Burp treats it as such. An unanchored or wrongly escaped regex fails open — it matches more than you meant, never less.
- **The apex and the wildcard are two rules.** A scope that covers `*.example.com` but not `example.com` will silently exclude the main site; the reverse silently includes every subdomain in a shared hosting estate.
- **Scope is not a substitute for written authorisation.** It enforces the boundary; it does not establish it. Keep the signed asset list, and reconcile the site map against it at the end.
- **Out-of-scope logging is a data-protection decision.** Third-party traffic in your project file and exports is data you must protect and destroy on the same terms as the client's own.
- **`drop_all_out_of_scope: true` changes application behaviour.** Dropping an OAuth callback or an identity-provider redirect can produce a "broken authentication" observation that is actually your proxy. Confirm findings with the drop disabled.
- **Automated tasks are active attacks.** Crawl and audit send real payloads: they create records, send emails, exhaust rate limits, and can take fragile applications down. Confirm the client accepts active scanning, and confirm scope, before starting one.
- **Scope creep during an engagement needs written approval.** A newly discovered subdomain is not in scope because it belongs to the same organisation. Get it added in writing first.

---

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| An imported project-options file applied no scope at all | The file used a GUI-style wildcard such as `*.example.com`. The file format needs an explicit anchored regex; see [[Target-Tab-in-Burp-Suite]]. |
| The apex domain is treated as out of scope | `^.+\.example\.com$` does not match `example.com`. Add a second rule for the apex. |
| Only the site root is in scope | The rule's `file` is `^/$` rather than `^/.*$`. |
| Scope matches hosts you never intended | The host regex is unanchored or has unescaped dots. Anchor with `^`…`$` and escape every literal dot. |
| Site map shows no `403` responses | The Target filter has `show_4xx: false`. Enable it, and use `hide_not_found_items` to suppress `404`s instead. |
| The site-map extension filter appears configured but changes nothing | `hide_specific` is `false`, so `hide_items` is stored and not applied. Set it to `true`. |
| Site map contains URLs you are sure you never requested | They are inferred from parsed links and forms. Enable `show_only_requested_items` to separate them from real traffic. |
| Normal browsing breaks after tightening scope | `drop_all_out_of_scope` is `true` and an SSO or CDN host is being dropped. Add the identity provider and asset hosts to scope, or set it back to `false`. |
| Proxy history still fills with third-party traffic | `disable_out_of_scope_logging_to_history_and_site_map` is `false`. See [[Burp-Proxy-Configuration]]. |
| A Logger++ export contains out-of-scope hosts | `capture_only_in_scope_items` is `false`. Set it, and re-export; the old export must be destroyed, not just ignored. |
| Interception still fires on third-party requests | The `is_in_target_scope` interception rule is disabled by default. Enable it once scope exists. |

---

## References

- [Burp Suite documentation — target scope](https://portswigger.net/burp/documentation/desktop/tools/target/scope)
- [Burp Suite documentation — site map](https://portswigger.net/burp/documentation/desktop/tools/target/site-map)
- [Burp Suite documentation — settings reference](https://portswigger.net/burp/documentation/desktop/settings)
- [OWASP Web Security Testing Guide — scoping and pre-engagement](https://owasp.org/www-project-web-security-testing-guide/)
- [Penetration Testing Execution Standard — pre-engagement interactions](http://www.pentest-standard.org/index.php/Pre-engagement)
- [ffuf documentation](https://github.com/ffuf/ffuf)
- [mitmproxy documentation — saving and reading flows](https://docs.mitmproxy.org/stable/concepts-commands/)

---

## Related

- [[Settings]] — the configuration hub this note was split from, covering settings tiers and export/import discipline.
- [[Burp-Proxy-Configuration]] — listeners, interception rules, and the logging switches that consume scope.
- [[Burp-TLS-and-Certificates]] — CA trust and TLS pass-through, the other reason traffic goes missing from the site map.
- [[Target-Tab-in-Burp-Suite]] — the full project-options scope file format with worked include and exclude sets.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — why the `403`s the default filter hides are worth keeping.
- [[Analyzing-JavaScript-Files]] — reviewing the `.js` files the default site-map filter hides.
- Recon-Tools — enumerating the asset list that scope then has to constrain.
- [[Logger++-Filter]] — filtering the captured log inside Burp.
- [[Burp-Suite-Dashboard]] — scan tasks that inherit scope at the moment they run.

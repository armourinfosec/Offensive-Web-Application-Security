# Burp-Proxy-Configuration

The proxy listener is the socket everything else in Burp depends on, and the interception, filtering, and rewriting rules layered on top of it decide what you see and what the target receives — this note covers listeners, request and response interception, HTTP history filtering, match-and-replace, response modification, and upstream/SOCKS proxy chaining.

> [!warning] Authorised use only
> Several settings described here deliberately weaken the browser's security model (stripping `Strict-Transport-Security`, unhiding form fields, removing client-side validation) or bind a proxy to a network interface. Apply them only on a dedicated testing host, against systems you own or have explicit written authorisation to test. A listener bound to all interfaces is an open proxy for anyone who can reach the port.

> [!important] Burp Suite is not installed on this machine
> This vault's toolchain has `curl`, `httpie`, `mitmproxy`, `ffuf`, `arjun`, `wscat`, `docker`, and `python3`, but **no Burp Suite** — verified with `command -v burpsuite` (no output). Every Burp behaviour below is attributed to [PortSwigger's documentation](https://portswigger.net/burp/documentation/desktop) or to the exported settings JSON preserved in [[Settings]]; nothing here is a menu path invented from memory. Where a workflow can be reproduced without Burp, the `mitmproxy` / `curl` equivalent is given alongside.

---

## Overview

Burp's proxy configuration lives in two tiers, and the tier decides how far a change travels:

| Tier | Applies to | Proxy-relevant contents |
| --- | --- | --- |
| **User settings** | Every project on this installation | Upstream proxy defaults, TLS pass-through, hotkeys, display |
| **Project settings** | The current `.burp` project only | Listeners, interception rules, match-and-replace, response modification, timeouts, connection behaviour |

Both export as JSON. That JSON is the reason a proxy configuration is worth documenting at all: it is reproducible, reviewable, and diffable, whereas "I clicked some boxes" is not. The fragments in this note are an export from a real installation and are used here as a stable written form of each option.

> [!note] Settings JSON is not a stable public API
> Key names and nesting have changed between Burp releases. Treat the fragments below as *one* installation's export, not as a schema you can rely on forever — export from your own Burp and diff against these before assuming a key exists.

> [!warning] Never import a proxy configuration you have not read
> Importing silently reconfigures listeners, interception behaviour, and upstream proxies. A settings file from the internet can point every request you make at somebody else's proxy. Read it line by line, then import it.

---

## Proxy listeners

The listener is the local socket your browser or client is configured to send traffic to. Nothing else works until it does.

PortSwigger documents the listener under **Settings → Tools → Proxy → Proxy listeners**, with these configurable groups: **Port**, **Address** (loopback, all interfaces, or a specific IP), **Request handling** (redirect to a specific host/port, force TLS, invisible proxying), **Certificate** (self-signed, CA-signed per-host — the default, CA-signed with a specific hostname, or a custom PKCS#12), **TLS protocols**, and **HTTP/2** (on by default).

The exported form of a stock listener:

```json
"request_listeners":[
    {
        "certificate_mode":"per_host",
        "custom_tls_protocols":[],
        "enable_http2":true,
        "listen_mode":"loopback_only",
        "listener_port":8080,
        "running":true,
        "use_custom_tls_protocols":false
    }
]
```

What each field decides:

- **`listener_port: 8080`** — the default. Change it if something else on the host already owns 8080; you must change the browser or `curl` proxy setting to match.
- **`listen_mode: "loopback_only"`** — Burp accepts connections only from `127.0.0.1`. Keep this unless you are deliberately proxying a phone, a VM, or a thick client. Binding to all interfaces turns your workstation into an open proxy on the network.
- **`certificate_mode: "per_host"`** — Burp mints a leaf certificate per hostname, signed by its own CA. This is what makes HTTPS bodies readable, and it is why the CA has to be trusted by the client; see [[Burp-TLS-and-Certificates]].
- **`enable_http2: true`** — needed for modern targets, and required for much request-smuggling and desync work; see [[HTTP-Request-Smuggling]].
- **`use_custom_tls_protocols`** — leave off unless a target rejects Burp's handshake and you need to pin an older protocol set.

To reach a listener from another device, set the address to bind all interfaces, then firewall the port down to the specific test device. Do not leave it open.

### Invisible proxying

Some clients — thick clients, mobile SDKs, anything that opens a socket directly rather than honouring a system proxy — never send an HTTP `CONNECT` and never prefix the request line with an absolute URI. PortSwigger's proxy-settings documentation describes invisible proxying as a request-handling option that *"enables non-proxy-aware clients to connect directly to the listener."*

The usual pattern is to redirect the client's traffic to the listener at the network layer (a `hosts` file entry, a DNS override, or a firewall redirect) and let invisible mode reconstruct the absolute URL from the `Host` header.

Reproducing the same thing without Burp, using `mitmproxy`'s transparent mode:

```bash
# Non-proxy-aware client, redirected at the kernel level (Linux, root required)
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 443 -j REDIRECT --to-port 8080

# mitmproxy reconstructs the destination from SNI / Host
mitmproxy --mode transparent --listen-port 8080 --showhost
```

```bash
# Explicit-proxy mode, the equivalent of a normal Burp listener
mitmproxy --listen-host 127.0.0.1 --listen-port 8080
```

---

## Request and response interception

**Settings → Tools → Proxy → Request interception rules / Response interception rules.** Interception is on for requests and off for responses by default, and the shipped request rules are the only reason the intercept window is not triggered by every image on the page:

```json
"intercept_client_requests":{
    "automatically_fix_missing_or_superfluous_new_lines_at_end_of_request":false,
    "automatically_update_content_length_header_when_the_request_is_edited":true,
    "do_intercept":true,
    "rules":[
        {
            "boolean_operator":"and",
            "enabled":true,
            "match_condition":"(^gif$|^jpg$|^png$|^css$|^js$|^ico$|^svg$|^eot$|^woff$|^woff2$|^ttf$)",
            "match_relationship":"does_not_match",
            "match_type":"file_extension"
        },
        {
            "boolean_operator":"or",
            "enabled":false,
            "match_relationship":"contains_parameters",
            "match_type":"request"
        },
        {
            "boolean_operator":"and",
            "enabled":false,
            "match_relationship":"is_in_target_scope",
            "match_type":"url"
        }
    ]
}
```

Read the first rule as: *intercept a request only if its file extension does **not** match this static-asset set.* That single rule is what makes interception usable.

Two rules ship disabled and both are worth turning on:

- **`contains_parameters`** — intercept only requests that actually carry input. Parameterised requests are the attack surface; everything else is navigation. If you are hunting for the parameters in the first place, `arjun` is installed here and does that job directly.
- **`is_in_target_scope`** — intercept only in-scope traffic. Turn this on the moment scope is defined and interception stops being a nuisance; see [[Burp-Scope-and-Target]].

> [!warning] `automatically_update_content_length_header_when_the_request_is_edited` must be OFF for desync work
> Automatic `Content-Length` correction is the right default for everyday editing, and it is exactly the thing that makes an HTTP request smuggling payload impossible to send — Burp silently repairs the mismatch the attack depends on. Turn it off before working through [[HTTP-Request-Smuggling]], and turn it back on afterwards. The same applies to `automatically_fix_missing_or_superfluous_new_lines_at_end_of_request`: Burp's tidying is helpful right up until you are attacking the parser, at which point it destroys the payload.

Response interception is off (`do_intercept: false`) with a rule limiting it to a `content_type_header` matching `text`. Enable it when you need to see a response *before* the browser renders it — for example to confirm a header exists before a client-side script consumes it:

```json
"intercept_server_responses":{
    "automatically_update_content_length_header_when_the_response_is_edited":true,
    "do_intercept":false,
    "rules":[
        {
            "boolean_operator":"or",
            "enabled":true,
            "match_condition":"text",
            "match_relationship":"matches",
            "match_type":"content_type_header"
        },
        {
            "boolean_operator":"and",
            "enabled":false,
            "match_condition":"^304$",
            "match_relationship":"does_not_match",
            "match_type":"status_code"
        }
    ]
}
```

WebSocket interception is configured separately and is on in both directions by default:

```json
"intercept_web_sockets_messages":{
    "client_to_server_messages":true,
    "server_to_client_messages":true
}
```

`wscat` is installed here and gives you a raw client for the same protocol when you want to send frames without a browser in the loop:

```bash
wscat -c wss://target.example.com/socket \
      -H 'Origin: https://target.example.com' \
      -H 'Cookie: session=<token>'
```

---

## HTTP history filtering

The proxy history is where most manual testing time goes, and unfiltered it is roughly 90% page furniture. The filter bar sits at the top of **Proxy → HTTP history**.

The extension set worth hiding:

```text
png,jpg,jpeg,gif,ico,css,svg,woff,woff2,ttf,otf,eot,map,mp4,mp3
```

Exported, that filter is:

```json
"http_history_display_filter":{
    "by_file_extension":{
        "hide_items":[
            "png","jpg","jpeg","gif","ico","css","svg",
            "woff","woff2","ttf","otf","eot","map","mp4","mp3"
        ],
        "hide_specific":true,
        "show_items":["asp","aspx","jsp","php"],
        "show_only_specific":false
    },
    "by_mime_type":{
        "show_css":false,
        "show_html":true,
        "show_images":false,
        "show_other_binary":false,
        "show_other_text":true,
        "show_script":true,
        "show_xml":true
    },
    "by_request_type":{
        "hide_items_without_responses":false,
        "show_only_in_scope_items":false,
        "show_only_parameterized_requests":false
    },
    "by_status_code":{
        "show_2xx":true,"show_3xx":true,"show_4xx":true,"show_5xx":true
    }
}
```

The trade-offs worth understanding:

- **`hide_specific: true` plus `show_only_specific: false`** is the useful combination: hide the noise, but do not restrict to an allowlist. Setting `show_only_specific: true` with `["asp","aspx","jsp","php"]` would hide every extensionless route — which on a modern application is *all of them*.
- **`show_images: false`, `show_css: false`** — the MIME-type filter is the backstop for assets served with no file extension at all.
- **`.map`** — source maps are hidden here for noise reasons, but they deserve a deliberate review pass because they often reconstruct the entire client-side source; see [[Analyzing-JavaScript-Files]].
- **`show_only_in_scope_items`** — turn this on once scope is defined. It is the single fastest improvement to history readability.

Proxy-level message handling sits alongside the filters and changes what is logged at all:

```json
"miscellaneous":{
    "disable_logging_to_history_and_site_map":false,
    "disable_out_of_scope_logging_to_history_and_site_map":false,
    "remove_unsupported_encodings_from_accept_encoding_headers_in_incoming_requests":true,
    "set_connection_header_on_requests":true,
    "strip_proxy_headers_in_incoming_requests":true,
    "strip_sec_websocket_extensions_headers_in_incoming_requests":true,
    "suppress_burp_error_messages_in_browser":false,
    "unpack_gzip_deflate_in_requests":false,
    "unpack_gzip_deflate_in_responses":true
}
```

- **`disable_out_of_scope_logging_to_history_and_site_map`** — set to `true` once scope is defined. It stops the history filling with third-party noise and, more importantly, keeps out-of-scope data out of your evidence.
- **`unpack_gzip_deflate_in_responses: true`** — the reason response bodies are readable and greppable at all.
- **`strip_proxy_headers_in_incoming_requests`** — Burp removes its own hop-by-hop headers so the target sees a clean request. Turn it off only when you are deliberately testing how the target handles proxy headers, which overlaps with [[HTTP-Host-Header-Attacks]].

The `mitmproxy` equivalent of a history filter, for the same job without Burp:

```bash
# Interactive: filter expression in the mitmproxy UI
mitmproxy --set console_focus_follow=true
# then press 'f' and enter:  ~u \.(png|jpg|css|js|woff2?)$  (negate with !)

# Headless capture, then filter the saved flow file offline
mitmdump -w /tmp/session.flows
mitmdump -nr /tmp/session.flows '~m POST'
```

---

## Match and replace

**Settings → Tools → Proxy → Match and replace rules.** Burp ships a set of rules, all disabled, which double as a catalogue of what the feature is for:

```json
"match_replace_rules":[
    {
        "comment":"Emulate iOS",
        "enabled":false,
        "is_simple_match":false,
        "rule_type":"request_header",
        "string_match":"^User-Agent.*$",
        "string_replace":"User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 5_1 like Mac OS X) AppleWebKit/534.46 (KHTML, like Gecko) Version/5.1 Mobile/9B176 Safari/7534.48.3"
    },
    {
        "comment":"Rewrite Host header",
        "enabled":false,
        "is_simple_match":false,
        "rule_type":"request_header",
        "string_match":"^Host: foo.example.org$",
        "string_replace":"Host: bar.example.org"
    },
    {
        "comment":"Add spoofed CORS origin",
        "enabled":false,
        "is_simple_match":true,
        "rule_type":"request_header",
        "string_replace":"Origin: foo.example.org"
    },
    {
        "comment":"Remove HSTS headers",
        "enabled":false,
        "is_simple_match":false,
        "rule_type":"response_header",
        "string_match":"^Strict\\-Transport\\-Security.*$"
    },
    {
        "comment":"Disable browser XSS protection",
        "enabled":false,
        "is_simple_match":true,
        "rule_type":"response_header",
        "string_replace":"X-XSS-Protection: 0"
    },
    {
        "comment":"Require non-compressed responses",
        "enabled":false,
        "is_simple_match":false,
        "rule_type":"request_header",
        "string_match":"^Accept-Encoding.*$"
    }
]
```

Field semantics: `string_match` is a regular expression when `is_simple_match` is `false`; an empty or absent `string_replace` **deletes** the matched header outright; `rule_type` selects which part of the message the rule applies to.

Where each rule earns its place in this course:

| Rule | Used for |
| --- | --- |
| Emulate iOS / Android / IE | Finding a mobile or legacy code path that skips a control — see [[Modern-Web-Applications-vs-Legacy-Web-Applications]]. |
| Rewrite Host header | Testing virtual-host routing and host-header handling — see [[HTTP-Host-Header-Attacks]]. |
| Add spoofed CORS origin | Probing `Access-Control-Allow-Origin` reflection across every request at once — see [[Cross-Origin-Resource-Sharing-(CORS)]]. |
| Remove HSTS headers | Keeping a downgraded plain-HTTP test path reachable in the browser — see [[HSTS]] for what you are removing. |
| Disable browser XSS protection | Preventing a legacy browser filter from masking a genuine reflected finding — see [[Cross-Site-Scripting(XSS)]]. |
| Require non-compressed responses | Making response bodies directly readable and greppable in the log. |
| Strip conditional-request headers | Removing `If-Modified-Since` / `If-None-Match` so you get a full body instead of a `304`. |

> [!caution] Match-and-replace rules are invisible and global
> A rule left enabled rewrites every request in every tool, and nothing on screen reminds you it is there. Findings that cannot be reproduced outside Burp are very often a forgotten match-and-replace rule. Disable them the moment the specific test is finished, and re-verify every finding with a clean profile — or better, with `curl`, which has no hidden state:
> ```bash
> curl -sSi 'https://target.example.com/profile' \
>      -H 'Cookie: session=<token>' \
>      -H 'Origin: https://evil.example'
> ```

`mitmproxy` has a direct equivalent for scripted rewrites, which is what to reach for on this machine:

```bash
# Replace a header on every request: /flow-filter/regex/replacement
mitmdump --modify-headers '/~q/User-Agent/curl-test-agent'

# Strip a response header
mitmdump --modify-headers '/~s/Strict-Transport-Security/'

# Rewrite body content matching a regex
mitmdump --modify-body '/~s/PRODUCTION/STAGING'
```

---

## Response modification

**Settings → Tools → Proxy → Response modification.** All off by default; each rewrites the page the browser receives. PortSwigger groups them as removing client-side controls, disabling logic, and sslstrip-style rewriting.

```json
"response_modification":{
    "convert_https_links_to_http":false,
    "enable_disabled_form_fields":false,
    "highlight_unhidden_fields":false,
    "remove_all_javascript":false,
    "remove_input_field_length_limits":false,
    "remove_javascript_form_validation":false,
    "remove_object_tags":false,
    "remove_secure_flag_from_cookies":false,
    "unhide_hidden_form_fields":false
}
```

The ones that pay for themselves during client-side testing:

- **`unhide_hidden_form_fields`** (paired with `highlight_unhidden_fields`) — exposes hidden inputs directly in the rendered page. Price fields, role identifiers, and object references live in hidden inputs; see [[Insecure-Direct-Object-References(IDOR)]] and [[Business-Logic-Vulnerabilities]].
- **`enable_disabled_form_fields`** and **`remove_input_field_length_limits`** — lets you submit values the UI was built to prevent, which proves whether validation exists server-side or only in the browser. This is precisely the test in [[Client-Enforced-Constraint-Bypass]].
- **`remove_javascript_form_validation`** — the same idea for script-driven validation.

These change what the browser renders, so a finding demonstrated with them enabled **must** be re-proved by sending the request directly in [[Burp-Repeater]] or with `curl`. Otherwise you have demonstrated that *you* can edit a page in your own browser, which is not a vulnerability.

---

## Upstream and SOCKS proxies

**Settings → Network → Connections.** These matter whenever your traffic has to leave through something else: a corporate proxy, a jump host, or a tunnel into an internal network.

```json
"upstream_proxy":{
    "servers":[],
    "use_user_options":true
},
"socks_proxy":{
    "dns_over_socks":false,
    "host":"",
    "password":"",
    "port":0,
    "use_proxy":false,
    "use_user_options":true,
    "username":""
}
```

- **`upstream_proxy.servers`** takes per-destination rules matched on the destination host. PortSwigger documents `*` as matching multiple characters and `?` as matching any single non-dot character, with rules applied in order and the **first match winning**. That ordering is what lets you send in-scope traffic through a jump proxy and everything else direct — put the specific rule above the catch-all.
- **`socks_proxy`** routes all outbound traffic at the TCP layer. This is how you push Burp through an SSH dynamic port forward or through Tor. PortSwigger also documents a **"Hosts to bypass SOCKS proxying"** list for exclusions.
- **`dns_over_socks: false` is a leak.** With SOCKS enabled and this off, Burp resolves hostnames locally, so your DNS resolver — and anyone watching it — learns every internal hostname you touch even though the HTTP traffic goes through the tunnel. PortSwigger labels the switch **"Do DNS lookups over SOCKS proxy."** Turn it on whenever you use a SOCKS proxy.

Setting the same chain up without Burp:

```bash
# Open a SOCKS5 listener on 1080 through a jump host
ssh -N -D 127.0.0.1:1080 user@jump.example.com

# curl through it, resolving DNS at the far end (socks5h, not socks5)
curl -sSi --proxy socks5h://127.0.0.1:1080 https://internal.example.local/

# ffuf through the same tunnel
ffuf -u https://internal.example.local/FUZZ \
     -w /usr/share/wordlists/dirb/common.txt \
     -x socks5://127.0.0.1:1080

# mitmproxy chained to an upstream HTTP proxy
mitmproxy --mode upstream:http://corp-proxy.example.com:3128
```

> [!warning] `socks5://` versus `socks5h://` is the same DNS leak
> With `curl`, `socks5://` resolves the hostname on your machine; `socks5h://` resolves it at the proxy. The `h` is the difference between a silent leak of every internal hostname and a clean tunnel. Burp's `dns_over_socks` is the same switch by another name.

Platform authentication handles servers that challenge with Basic, NTLM, or Digest at the HTTP layer:

```json
"platform_authentication":{
    "credentials":[],
    "do_platform_authentication":true,
    "prompt_on_authentication_failure":false,
    "use_user_options":true
}
```

Store credentials here rather than retyping them, and note that they are saved inside the project file in recoverable form — see **Security considerations** below.

Hostname resolution overrides (`"hostname_resolution":[]`) pin a hostname to a specific IP **inside Burp only** — the clean way to test one origin behind a load balancer or CDN without editing `/etc/hosts` system-wide. It is also the mechanism behind routing-based SSRF work; see [[Routing-Based-SSRF]].

---

## Connection behaviour and timeouts

```json
"http":{
    "http1":{ "enable_keep_alive":false },
    "http2":{ "enable_http2":true },
    "redirections":{
        "understand_3xx_status_code":true,
        "understand_any_status_code_with_location_header":false,
        "understand_javascript_driven":false,
        "understand_meta_refresh_tag":true,
        "understand_refresh_header":true
    },
    "status_100_responses":{
        "remove_100_continue_responses":false,
        "understand_100_continue_responses":true
    }
}
```

```json
"timeouts":{
    "connect_timeout":120000,
    "domain_name_resolution_timeout":300000,
    "failed_domain_name_resolution_timeout":60000,
    "normal_timeout":120000,
    "open_ended_response_timeout":10000
}
```

> [!note] Seconds in the UI, milliseconds in the export
> PortSwigger's connections documentation describes the timeout fields — **"Connect"**, **"Normal"**, **"Open-ended responses"**, **"Domain name resolution"**, **"Failed domain name resolution"** — as being set in **seconds**, and notes that zero or blank disables a timeout. The exported JSON above stores them in **milliseconds**, so `120000` is the same as a UI value of 120 seconds. Do not mistake one for the other when hand-editing an export.

- **`normal_timeout` / `connect_timeout`** — generous at two minutes. Lower them when scanning a large surface where most requests fail fast; raise them when testing a slow back-end. Time-based blind injection depends on the timeout being *longer* than your delay payload: a `sleep(10)` proves nothing if the client gives up at five seconds. See [[Time-based-Blind-SQL-Injection]] and [[Blind-Command-Injection-Payloads]].
- **`open_ended_response_timeout`** — how long Burp waits on a response with no `Content-Length` and no `Transfer-Encoding`. This is the one that bites during request-smuggling work, where a deliberately hung response *is* the signal.
- **`enable_keep_alive: false`** on HTTP/1 — safer for isolating one request per connection. Connection reuse is a confounder in both desync and race-condition testing; see [[Race-Conditions-and-TOCTOU]].
- **`understand_javascript_driven: false`** — Burp will not follow script-driven redirects, so expect crawl-coverage gaps on single-page applications and compensate by browsing manually and reviewing the JavaScript.

---

## Where it fits

| Stage of a test | Proxy configuration that matters |
| --- | --- |
| First connection | Listener port and address; CA trust ([[Burp-TLS-and-Certificates]]) |
| Mapping | History filter, out-of-scope logging off, scope defined ([[Burp-Scope-and-Target]]) |
| Manual probing | Interception rules narrowed to parameterised, in-scope requests |
| Client-side control testing | Response modification, then re-proof in [[Burp-Repeater]] or `curl` |
| Header and origin testing | Match-and-replace for `Host`, `Origin`, `User-Agent` |
| Desync and smuggling | `update_content_length` off, newline fixing off, keep-alive off |
| Internal or gated targets | Upstream proxy rules, SOCKS with DNS over SOCKS |

---

## Security considerations

> [!caution] The proxy configuration is a security boundary, not a convenience layer
> Three of these settings, set wrong, either expose your workstation or silently corrupt your findings.

- **Listener binding.** Anything other than loopback makes your machine an open HTTP proxy for every host that can reach the port. Firewall it to the specific test device, and take it down when the device is finished with.
- **Project files contain credentials.** Platform-authentication credentials, the cookie jar, session tokens, and full request and response bodies all live inside the `.burp` project. Store it on an encrypted volume, never in a repository, and destroy it at engagement close.
- **Exported settings can contain secrets.** Check for a populated `platform_authentication.credentials`, `socks_proxy.password`, and client-certificate paths before sharing an export with anyone.
- **SOCKS without DNS over SOCKS leaks.** Every hostname you test is resolved by your local resolver and visible to whoever operates it — which on an internal engagement is the client's own DNS logs.
- **Never import an unreviewed configuration.** It can silently redirect all your traffic through a third party's upstream proxy.
- **Response modification and match-and-replace change reality.** A finding produced with `unhide_hidden_form_fields` or a rewritten `Origin` header enabled must be reproduced against an unmodified client before it goes in a report.
- **`disable_out_of_scope_logging` is a data-handling control.** Out-of-scope traffic captured in your history is data you were not authorised to collect and now have to protect and destroy.

---

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| Nothing at all appears in HTTP history | The browser is not actually using the listener, the listener is not running, or the host matches a TLS pass-through rule. Check pass-through first — see [[Burp-TLS-and-Certificates]]. |
| History is drowning in images, fonts, and CSS | Apply the `hide_items` extension filter and turn off `show_images` / `show_css` in the MIME filter. |
| The intercept window fires on every asset | The default request-interception rule is disabled or edited. Restore the `file_extension does_not_match (^gif$\|^jpg$\|…)` rule and enable `is_in_target_scope`. |
| A smuggling payload never triggers | `update_content_length` and/or newline auto-fixing are on. Disable both in proxy interception and in Repeater, then retest. |
| Time-based blind injection never shows a delay | Your payload's delay exceeds `normal_timeout`. Raise the timeout above the sleep duration, remembering seconds in the UI versus milliseconds in the export. |
| A finding cannot be reproduced outside Burp | A match-and-replace or response-modification rule is still enabled. Disable all of them and retest, ideally with `curl`. |
| A thick client or mobile app ignores the proxy entirely | It is not proxy-aware. Use invisible proxying with a network-level redirect, or `mitmproxy --mode transparent`. |
| Traffic reaches the upstream proxy for the wrong hosts | Upstream rules are evaluated in order and the first match wins. Move the specific rule above the catch-all. |
| Internal hostnames appear in your corporate DNS logs during a SOCKS-tunnelled test | DNS over SOCKS is off. Enable it, and use `socks5h://` rather than `socks5://` in command-line tools. |
| Responses are unreadable binary in the log | `unpack_gzip_deflate_in_responses` is off, or the response is genuinely binary. Check `Content-Type` before assuming a settings problem. |

---

## References

- [Burp Suite documentation](https://portswigger.net/burp/documentation/desktop)
- [Proxy settings reference](https://portswigger.net/burp/documentation/desktop/settings/tools/proxy)
- [Network connection settings](https://portswigger.net/burp/documentation/desktop/settings/network/connections)
- [Burp Proxy tool documentation](https://portswigger.net/burp/documentation/desktop/tools/proxy)
- [mitmproxy documentation — modes of operation](https://docs.mitmproxy.org/stable/concepts-modes/)
- [mitmproxy documentation — filter expressions](https://docs.mitmproxy.org/stable/concepts-filters/)
- [MDN — Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security)
- [curl manual — `--proxy` and SOCKS schemes](https://curl.se/docs/manpage.html)

---

## Related

- [[Settings]] — the configuration hub this note was split from, covering settings tiers, export/import, and JVM tuning.
- [[Burp-Scope-and-Target]] — scope definition and site-map hygiene, which most interception and logging rules depend on.
- [[Burp-TLS-and-Certificates]] — the CA certificate, per-client trust installation, and TLS pass-through.
- [[Proxy]] — the Proxy tab itself: intercept, HTTP history, and per-tab options.
- [[Burp-Repeater]] — where an intercepted request goes for the differential loop.
- [[Burp-Session-Handling-and-Macros]] — keeping automated tools authenticated behind a short-lived session.
- [[Burp-Suite]] — suite overview, editions, and directory layout.
- [[HTTP-Request-Smuggling]] — the technique that requires most of these auto-corrections to be turned off.
- [[HTTP-Host-Header-Attacks]] — the primary use of Host-header match-and-replace.
- [[Client-Enforced-Constraint-Bypass]] — the class of finding that response modification helps demonstrate.

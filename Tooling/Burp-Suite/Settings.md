# Settings

Burp Suite ships with defaults tuned for safety and generality rather than for testing, and this note is the hub for the settings that actually change how an engagement goes — the two configuration tiers, the export and import discipline that makes a setup reproducible, and the suite-wide options that do not belong to any single tool.

> [!warning] Authorised use only
> Several Burp settings deliberately weaken the browser's security model or make the proxy noisier on the network. Apply them only on a dedicated testing host, against systems you own or have explicit written authorisation to test.

> [!important] Burp Suite is not installed on this machine
> This vault's toolchain has `curl`, `httpie`, `mitmproxy`, `ffuf`, `arjun`, `wscat`, `openssl`, `keytool`, `docker`, and `python3`, but **no Burp Suite** — verified with `command -v burpsuite` (no output). Everything below is attributed to [PortSwigger's settings documentation](https://portswigger.net/burp/documentation/desktop/settings) or to the exported settings JSON preserved here from a real installation. No menu path in this note is invented from memory.

---

## Overview

Burp splits configuration into two tiers, and knowing which tier a setting lives in saves a lot of confusion:

| Tier | Scope | Where it is stored | Typical contents |
| --- | --- | --- | --- |
| **User settings** | Every project you open, on this installation | Burp's own user config, exportable as JSON | Hotkeys, display and theme, TLS pass-through, upstream proxy defaults, BApp list |
| **Project settings** | The current project only | Inside the `.burp` project file, exportable as *project options* JSON | Scope, session handling rules, connection timeouts, per-project listeners, task settings |

Both tiers export and import as JSON via the export control at the top of the settings dialog, and project options additionally via **Burp menu → Project options**. That JSON is the reason this note exists: a settings file is a reproducible, reviewable, version-controllable artefact, whereas "I clicked some boxes" is not.

> [!note] Settings JSON is not a stable public API
> Key names and nesting have changed between Burp releases. Treat every fragment in this note and its siblings as *one* installation's export, not as a schema you can rely on forever — export from your own Burp and diff against these before assuming a key exists.

> [!warning] Never import a settings file you have not read
> Importing silently reconfigures listeners, scope, upstream proxies, and interception behaviour. A settings file from the internet can point your traffic at someone else's proxy. Read it line by line, then import it.

---

## Where each setting group is documented

This note was split because a single 40 KB configuration dump is unusable during an engagement. The three areas that carry the most weight now have their own notes; this page keeps the suite-wide remainder.

| Setting group | Note | Covers |
| --- | --- | --- |
| Proxy listeners, interception rules, HTTP history filter, match-and-replace, response modification, upstream and SOCKS proxies, timeouts | [[Burp-Proxy-Configuration]] | Everything under **Settings → Tools → Proxy** and **Settings → Network → Connections** |
| Scope definition, out-of-scope handling, site-map filters, extension capture scope | [[Burp-Scope-and-Target]] | Why scope discipline matters and how to keep the site map honest |
| CA certificate, per-client trust installation, TLS negotiation, client certificates, TLS pass-through | [[Burp-TLS-and-Certificates]] | Making HTTPS readable, and choosing what to leave encrypted |
| Session handling rules, cookie jar, macros | [[Burp-Session-Handling-and-Macros]] | Keeping automated tools authenticated |
| Scope file format with worked include and exclude sets | [[Target-Tab-in-Burp-Suite]] | The project-options JSON schema for scope |
| Scan tasks, resource pools, event log | [[Burp-Suite-Dashboard]] | Where extension errors and decode failures are actually reported |

What stays here: the settings tiers above, the tool-level options for Repeater and Sequencer, Logger++'s capture configuration, JVM and performance tuning, the user-interface layer, and the export/import workflow that ties them together.

---

## Tool-level options

### Repeater

Repeater's behaviour is user-level and small, but several entries change what you observe. The tool itself, and the differential workflow it exists for, are covered in [[Burp-Repeater]].

```json
"repeater":{
    "allow_http2_alpn_override":false,
    "enable_http1_keep_alive":false,
    "enable_http2_connection_reuse":true,
    "enforce_protocol_in_redirections":false,
    "follow_redirections":"never",
    "normalize_line_endings":true,
    "process_cookies_in_redirections":false,
    "strip_connection_header_over_http2":true,
    "unpack_gzip_deflate":true,
    "update_content_length":true
}
```

- **`follow_redirections: "never"`** is the right default: you want to see the `302` and its headers, not the page it lands on. Set it to follow only when deliberately chasing a redirect chain, as in [[Unvalidated-Redirects-and-Forwards]].
- **`normalize_line_endings`** and **`update_content_length`** must both be **off** for HTTP request smuggling. They are on here because they are correct for everything else. See [[HTTP-Request-Smuggling]].
- **`allow_http2_alpn_override`** exists specifically for protocol-confusion testing — leave it off until you need it.
- **`enable_http1_keep_alive: false`** isolates one request per connection, which matters when connection reuse would confound a result; see [[Race-Conditions-and-TOCTOU]].

### Sessions and the cookie jar

**Settings → Sessions** is the most commonly skipped panel in the suite, and it is what keeps automated tools authenticated. The workflow — building macros, chaining a *check session is valid* rule to a re-authentication macro — is [[Burp-Session-Handling-and-Macros]]; the exported form of the shipped configuration is preserved here because reading it explains a behaviour that confuses everyone once:

```json
"sessions":{
    "cookie_jar":{
        "monitor_extender":false,
        "monitor_intruder":false,
        "monitor_proxy":true,
        "monitor_repeater":false,
        "monitor_scanner":false,
        "monitor_sequencer":false
    },
    "macros":{ "macros":[] },
    "session_handling_rules":{
        "rules":[
            {
                "actions":[
                    { "enabled":true, "match_cookies":"all_except", "type":"use_cookies" }
                ],
                "description":"Use cookies from Burp's cookie jar",
                "enabled":true,
                "exclude_from_scope":[],
                "include_in_scope":[],
                "named_params":[],
                "restrict_scope_to_named_params":false,
                "tools_scope":["Scanner"],
                "url_scope":"all",
                "url_scope_advanced_mode":false
            }
        ]
    }
}
```

Reading this configuration:

- The **cookie jar** is updated only from proxy traffic (`monitor_proxy: true`), so the jar reflects what your browser did and only that.
- The single default rule feeds those cookies to the **Scanner** only. Repeater and Intruder are *not* covered — which is exactly why a Repeater request replayed twenty minutes later comes back as a login page while the scanner keeps working.
- **`tools_scope`** is the field to change. Adding `"Repeater"` and `"Intruder"` makes long-running manual work survive session rotation.
- **`macros`** is empty in the shipped configuration. A macro is a recorded request sequence Burp replays to re-authenticate when a rule detects an invalid session; combining one with a *check session is valid* rule is what lets Intruder brute-force behind a login that expires.

> [!tip] Two sessions, two roles
> Access-control testing needs a low-privilege session replaying a high-privilege user's requests. Rather than juggling cookie jars by hand, use the [[Autorize-Burp-Suite-extension]], which is built for exactly this.

Related material: [[Session-Management/Session-Management|Session Management]] and [[Session-Management-Vulnerabilities]].

### Sequencer

Sequencer analyses the randomness of session tokens and anything else the application issues as an unguessable value.

```json
"sequencer":{
    "live_capture":{
        "ignore_abnormal_length_tokens":true,
        "max_length_deviation":5,
        "num_threads":5,
        "throttle":0
    },
    "token_analysis":{
        "compression":true, "correlation":true, "count":true,
        "fips_long_run":true, "fips_monobit":true, "fips_poker":true,
        "fips_runs":true, "spectral":true, "transitions":true
    },
    "token_handling":{
        "base_64_decode_before_analyzing":false,
        "pad_short_tokens_at":"start",
        "pad_with":"0"
    }
}
```

- **`base_64_decode_before_analyzing: false`** is the setting people get wrong. Most session tokens are Base64; analysing the *encoded* form measures the entropy of the alphabet rather than of the underlying value, and reports far more randomness than is actually there. Turn it on for any Base64 token.
- **`num_threads: 5` with `throttle: 0`** collects tokens as fast as the server allows. On a production target, raise `throttle` — a thousand rapid session creations is an availability event and may lock accounts or exhaust a session table.
- **`ignore_abnormal_length_tokens`** with a `max_length_deviation` of 5 discards outliers that would otherwise skew the analysis. If your token legitimately varies in length, that filter is throwing away real samples.

Sequencer output feeds directly into [[Session-Token-Entropy-Testing]], [[Brute-forcing-a-Stay-Logged-In-Cookie]], and [[Session-Management-Vulnerabilities]].

### Logger++ capture configuration

The Logger++ extension keeps its own configuration inside the same exported file, and it decides what ends up in the JSON you later process with [[Logger++-Filter-with-jq-(JSON)]] and [[Logger++-Filter-with-Python]]:

```json
"logger":{
    "capture_filter":{
        "capture_enabled":true,
        "capture_memory_limit_mb":100,
        "limit_request_response_size":{
            "capture_requests_up_to":"1MB",
            "capture_responses_up_to":"1MB"
        },
        "task_capture_memory_limit_mb":20,
        "by_tool":{
            "capture_extender":true,"capture_intruder":true,"capture_proxy":true,
            "capture_repeater":true,"capture_scanner":true,"capture_sequencer":true,
            "capture_target":true
        }
    }
}
```

- **`capture_memory_limit_mb: 100`** — Logger++ holds the log in memory. On a long session this is the ceiling you will hit. Raise it *and* raise Burp's heap together, or export and clear periodically.
- **`limit_request_response_size`** (1 MB each way) — bodies above the limit are truncated, so a large JSON API response may be cut off exactly where the interesting field was. Raise it before hunting secrets in bulk responses.
- **`capture_by_tool`** all `true` — Intruder and Scanner traffic is captured too, which is what makes a Logger++ export a complete record of the engagement rather than just a browsing log.

The scope-related capture switches, and the display-filter trap where `hide_specific: false` means the filter is stored but not applied, are in [[Burp-Scope-and-Target]].

---

## Performance and the JVM

Burp is a Java application, and a long crawl on a large application is the usual way to run it out of heap.

On the installation these notes came from, Burp lived in `/opt/BurpSuite/`, and its JVM options file states plainly that it is not the file to edit:

```text
# DO NOT ADD OR CHANGE JVM OPTIONS IN THIS FILE
# This file may be overwritten when Burp Suite is launched or updated.
#
# To configure Burp Suite's Java Virtual Machine (JVM), use the user.vmoptions file instead.
#
# Specify options in the user.vmoptions file, by adding each one on a new line.
# For example, the following option limits Burp Suite to using 50% of the system's total RAM:
# -XX:MaxRAMPercentage=50

-XX:MaxRAMPercentage=50
-include-options settings.vmoptions
-include-options user.vmoptions
```

So the correct change is to create or edit `user.vmoptions` alongside it, one option per line:

```bash
sudo tee /opt/BurpSuite/user.vmoptions <<'EOF'
-XX:MaxRAMPercentage=70
EOF
```

`MaxRAMPercentage` caps Burp at a share of total system RAM, which is more portable across machines than a fixed `-Xmx`. Leave headroom — a value that starves the rest of the system trades one hang for another. PortSwigger documents this in [Setting Java options for Burp](https://portswigger.net/burp/documentation/desktop/troubleshooting/setting-java-options).

Other levers when Burp is struggling:

- Lower the concurrent request count in the scan configuration's **Resource pool** rather than raising heap first; see [[Burp-Suite-Dashboard]].
- Use a project *on disk* rather than a temporary in-memory project for anything long-running.
- Periodically export and clear the Logger++ log rather than letting it grow to the memory limit.

Burp also embeds its own Chromium build, which carries no extensions, logins, or saved passwords. That makes it ideal for throwaway testing and unsuitable as a daily browser; its profile is cleared under **Burp's browser → Browser data** between engagements. Its options:

```json
"embedded_browser":{
    "allow_running_without_sandbox":false,
    "disable_gpu":false
}
```

`allow_running_without_sandbox` exists because Chromium's sandbox will not start as root. Running Burp as a normal user is the correct fix; disabling the browser sandbox is not.

---

## User interface and hotkeys

**Settings → User interface → Hotkeys** lists every bindable action with its current chord and lets you rebind. Rather than memorising a table that changes between releases, open that panel once and read the current bindings off it. The four families worth committing to muscle memory:

1. **Send to Repeater / send to Intruder** from any request view — the two actions you perform hundreds of times a day.
2. **Switch to tab** (Repeater, Intruder, Proxy, Target) — avoids reaching for the mouse mid-flow.
3. **URL-encode / URL-decode the current selection** in the message editor — constantly needed when hand-crafting payloads.
4. **Forward / drop the intercepted request** — the intercept window is unusable without these.

Also under **User interface**: character set and font size for the message editors (raise it before a screen-share), and the display theme. None of it affects results; all of it affects how long you can work.

---

## Exporting and importing configuration

- **User settings** export the user tier as JSON. Keep this in your own dotfiles — it is the reproducible part of your setup and it should not contain client data.
- **Project options** export separately. This is the file to hand a teammate so they inherit the same scope, session rules, and timeouts. The scope-specific format is documented in [[Target-Tab-in-Burp-Suite]].
- **Bootstrapping a new engagement:** import your standard user settings, then create a fresh project and import an engagement-specific project-options file containing only scope. Keeping the two separate means a scope mistake never leaks between clients.

A practical hygiene step before sharing any export — check it for secrets first:

```bash
python3 - <<'EOF'
import json, sys
cfg = json.load(open('burp-user-settings.json'))
def walk(node, path=''):
    if isinstance(node, dict):
        for k, v in node.items():
            p = f'{path}.{k}'
            if k in ('password','credentials','certificates','client_certificates') and v:
                print(f'POTENTIAL SECRET  {p} = {v!r}')
            walk(v, p)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, f'{path}[{i}]')
walk(cfg)
print('scan complete')
EOF
```

Community configurations circulate as gists — the TLS pass-through list in [[Burp-TLS-and-Certificates]] is one. Read every line before importing.

Further reading collected in the original note: a short round-up of practical Burp tips at <https://infosecwriteups.com/6-burp-suite-tips-tricks-60592cf843ba>.

---

## Security considerations

> [!caution] Burp's configuration is a security boundary
> Several of these settings, wrong, either expose your workstation or corrupt your findings.

- **Project files contain credentials.** Platform-authentication credentials, the cookie jar, session tokens, and full request and response bodies all live inside the `.burp` project. Store it on an encrypted volume, never in a repository, and destroy it on engagement close.
- **Exported settings files can contain secrets too.** Check for a populated `platform_authentication.credentials`, `socks_proxy.password`, and client-certificate paths before sharing one. The script above is the quick version of that check.
- **Never import an unreviewed settings file.** It can silently redirect all your traffic through a third party's upstream proxy, or reconfigure scope so an automated scan reaches a host you were not authorised to touch.
- **Automated tasks are active attacks.** Crawl-and-audit sends real payloads: it creates records, sends emails, exhausts rate limits, and can take fragile applications down. Confirm the client accepts active scanning before starting one, and confirm scope first — see [[Burp-Scope-and-Target]].
- **Sequencer live capture creates thousands of sessions.** Throttle it on production targets, and warn the client before running it against an application with a bounded session table.
- **Logger++ exports are engagement data.** They contain every body the proxy saw. Handle and destroy them on the same terms as the project file.
- **A settings file is a portable configuration, not a portable authorisation.** Reusing last engagement's project options on a new client is how out-of-scope hosts end up in a new scope.

---

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| Burp becomes unresponsive or dies during a long crawl | Java heap exhaustion. Set `-XX:MaxRAMPercentage` in `user.vmoptions` — not the shipped `.vmoptions` file, which is overwritten on update — and restart; also lower scan concurrency. |
| Sequencer reports excellent entropy on an obviously sequential token | `base_64_decode_before_analyzing` is `false`. Turn it on for Base64 tokens, then re-run the capture. |
| Sequencer capture stalls or the application starts rejecting logins | `throttle: 0` with five threads is creating sessions faster than the application tolerates. Raise the throttle. |
| Logger++ export is truncated mid-body | `limit_request_response_size` caps requests and responses at 1 MB each. Raise it before capturing large API responses. |
| Logger++ stops capturing partway through a long session | `capture_memory_limit_mb` was reached. Export and clear, and raise the limit alongside the JVM heap. |
| Repeater response differs from what the browser received | `unpack_gzip_deflate`, `normalize_line_endings`, or `update_content_length` changed the message. Compare against a raw `curl` request. |
| A smuggling payload never triggers from Repeater | `update_content_length` and/or `normalize_line_endings` are on. Disable both, and disable the proxy-side equivalents in [[Burp-Proxy-Configuration]]. |
| An imported project-options file did not apply the wildcard scope | The file format needs an explicit anchored regex; a bare `*.example.com` is a GUI convenience only. See [[Burp-Scope-and-Target]]. |
| Extension errors and decode failures seem to vanish | They are reported in the Dashboard event log, not in the tab you were using — see [[Burp-Suite-Dashboard]]. |
| Burp's embedded browser will not launch | Chromium's sandbox refuses to run as root. Run Burp as an unprivileged user rather than enabling `allow_running_without_sandbox`. |
| A colleague's imported settings changed your traffic path | An upstream proxy or SOCKS entry travelled with the user-settings export. Diff any shared file before importing. |

---

## References

- [Burp Suite documentation](https://portswigger.net/burp/documentation/desktop)
- [Burp Suite settings reference](https://portswigger.net/burp/documentation/desktop/settings)
- [Setting Java options for Burp](https://portswigger.net/burp/documentation/desktop/troubleshooting/setting-java-options)
- [Burp Sequencer documentation](https://portswigger.net/burp/documentation/desktop/tools/sequencer)
- [Burp Repeater documentation](https://portswigger.net/burp/documentation/desktop/tools/repeater)
- [BApp Store](https://portswigger.net/bappstore)
- [6 Burp Suite tips & tricks](https://infosecwriteups.com/6-burp-suite-tips-tricks-60592cf843ba)

---

## Related

- [[Burp-Proxy-Configuration]] — listeners, interception, match-and-replace, and upstream proxy chaining.
- [[Burp-Scope-and-Target]] — scope definition, scope discipline, and site-map hygiene.
- [[Burp-TLS-and-Certificates]] — the CA certificate, per-client trust, and TLS pass-through.
- [[Burp-Session-Handling-and-Macros]] — cookie jar, session-handling rules, and re-authentication macros.
- [[Burp-Repeater]] — the tool whose options are listed above.
- [[Burp-Suite]] — suite overview, editions, and directory layout.
- [[Target-Tab-in-Burp-Suite]] — the project-options scope file format.
- [[Burp-Suite-Dashboard]] — scan tasks, resource pools, and the event log.
- [[Burp-Suite-Extensions]] — the BApps worth installing, including Logger++.
- [[Addons-and-Extensions]] — browser-side add-ons that pair with this configuration.
- [[Logger++-Filter]] — filtering the captured log inside Burp.
- [[Logger++-Filter-with-jq-(JSON)]] — offline processing of the exported log.
- [[Logger++-Filter-with-Python]] — scripted, repeatable processing of the same export.

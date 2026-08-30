# Burp-TLS-and-Certificates

An intercepting proxy is a deliberate man-in-the-middle, so nothing shows a readable HTTPS body until the client trusts the proxy's certificate authority — this note covers Burp's CA certificate, installing it into each kind of client, TLS negotiation and mutual-TLS options, and the pass-through rules that decide which hosts are never intercepted at all.

> [!warning] Authorised use only
> Installing a proxy CA into a trust store gives whoever holds the matching private key the ability to silently decrypt TLS on that machine. Do it on a dedicated testing host, for systems you own or are explicitly authorised to test, and remove it when the engagement ends. Never copy a CA private key between hosts, and never share a project file that contains one.

> [!important] Burp Suite is not installed on this machine
> This vault's toolchain has `curl`, `httpie`, `mitmproxy`, `openssl`, `keytool` (from the installed JRE), `ffuf`, `docker`, and `python3`, but **no Burp Suite** — verified with `command -v burpsuite` (no output). Burp-specific behaviour below is attributed to [PortSwigger's certificate documentation](https://portswigger.net/burp/documentation/desktop/external-browser-config/certificate) or to the exported settings JSON preserved in [[Settings]]. The `openssl` conversion and trust-store commands were run and verified on this host and apply identically to a `mitmproxy` CA.

---

## Overview

When a client speaks HTTPS to a target through a proxy, one of three things happens:

| Mode | What the proxy does | What you see |
| --- | --- | --- |
| **Intercept** | Terminates TLS, presents a leaf certificate it minted, opens a second TLS connection to the target | Full plaintext request and response |
| **Pass-through** | Blindly tunnels the encrypted bytes, never touching the TLS session | Host and port only; no bodies, no headers |
| **Broken** | Attempts to intercept, client rejects the certificate | Connection error, or a silent failure in a non-browser client |

The whole certificate exercise exists to move a target out of the third row and into the first. PortSwigger's proxy settings document the listener's **Certificate** options as: self-signed, **CA-signed per-host (the default)**, CA-signed with a specific hostname, or a custom PKCS#12. Per-host is what makes a single trusted CA cover every site you visit — Burp mints a fresh leaf for each hostname on demand, all chaining to one root you install once.

That root is the whole security story. PortSwigger states it plainly in the certificate documentation:

> "If you install a trusted root certificate in your browser, then an attacker who has the private key for that certificate may be able to man-in-the-middle your TLS connections without obvious detection, even when you are not using an intercepting proxy."

The private key lives in a user-specific location on your machine. Treat the decision to install the CA as a decision about the security of that entire host.

---

## The CA certificate

PortSwigger documents the certificate as available from the Burp Proxy in-browser interface at **`http://burpsuite`** while the browser is proxied (older material and this vault's earlier notes use **`http://burp`**, which reached the same page). With the proxy configured, browse there and download the CA certificate; the download is a DER-encoded file, conventionally `cacert.der`.

Confirm you have the right file before installing it anywhere:

```bash
# Inspect a DER-encoded CA before you trust it
openssl x509 -in cacert.der -inform DER -noout -subject -issuer -dates
```

```text
subject=CN=PortSwigger CA, OU=PortSwigger CA, O=PortSwigger, C=PortSwigger
issuer=CN=PortSwigger CA, OU=PortSwigger CA, O=PortSwigger, C=PortSwigger
notBefore=...
notAfter=...
```

Record its fingerprint so you can identify and remove exactly this certificate later:

```bash
openssl x509 -in cacert.der -inform DER -noout -fingerprint -sha256
```

Most trust stores want PEM rather than DER. The conversion, verified on this host:

```bash
openssl x509 -in cacert.der -inform DER -out cacert.crt
openssl x509 -in cacert.crt -noout -subject -fingerprint -sha256
```

> [!note] The same procedure works for any proxy CA
> `mitmproxy` generates its own CA on first run at `~/.mitmproxy/mitmproxy-ca-cert.pem` (with `mitmproxy-ca-cert.cer` in DER form and `mitmproxy-ca.pem` containing the private key). Everything below applies unchanged — substitute that file for `cacert.crt`. Since Burp is not installed here, that is the CA to practise against.

---

## Installing the CA per client

The single most common cause of "Burp works in my browser but not in my tool" is that browsers and command-line tools use **different trust stores**. Firefox has its own; Chrome uses the OS store on Windows and macOS and NSS on Linux; `curl` and most Unix tooling use the system CA directory; Java has its own keystore; Node and Python each have their own defaults again. Installing once is not enough.

### Browser

- **Firefox** maintains an independent NSS store. Import through **Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import**, and tick trust for identifying websites. Firefox's independence is useful: a Firefox profile can trust the proxy CA while the rest of the machine does not.
- **Chrome and Chromium** on Windows and macOS use the operating-system trust store, so installing there covers Chrome and the OS tooling at once. On Linux, Chrome uses its own NSS database at `~/.pki/nssdb`.
- **Burp's embedded Chromium**, when used, is preconfigured and needs no installation. It carries no extensions, logins, or saved passwords, which makes it ideal for throwaway testing and unsuitable as a daily browser.

Chrome on Linux, using the NSS tooling:

```bash
# certutil comes from libnss3-tools on Debian/Kali
certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "Proxy CA" -i cacert.crt
certutil -d sql:$HOME/.pki/nssdb -L          # verify it is listed
certutil -d sql:$HOME/.pki/nssdb -D -n "Proxy CA"   # remove when finished
```

> [!tip] Turn off HTTPS-only enforcement while testing
> Chrome's **Always use secure connections** (at `chrome://settings/security`) and Firefox's HTTPS-Only Mode will fight a test that deliberately uses plain HTTP. So will a site's `Strict-Transport-Security` policy, which the browser caches independently of the proxy — see [[HSTS]] for why an HSTS pin cannot be undone by removing the response header alone.

### System trust store (Kali / Debian)

`curl`, `httpie`, directory brute-forcers, and most Unix tooling read the **system** trust store, not the browser's. This is the step people skip.

```bash
# 1. Convert to PEM if you have not already
openssl x509 -in cacert.der -inform DER -out cacert.crt

# 2. Install into the system anchor directory (must have a .crt extension)
sudo cp -v cacert.crt /usr/local/share/ca-certificates/proxy-ca.crt

# 3. Rebuild the bundle
sudo update-ca-certificates
```

Verify through the proxy, which is the only test that proves anything:

```bash
curl -sSI https://example.com --proxy 127.0.0.1:8080
```

A successful status line means the chain validated. A `curl: (60) SSL certificate problem` means it did not.

Removal — read this before you run the installation:

```bash
sudo rm -fv /usr/local/share/ca-certificates/proxy-ca.crt
sudo update-ca-certificates --fresh
```

For Red Hat family hosts the equivalent is `/etc/pki/ca-trust/source/anchors/` followed by `update-ca-trust extract`.

### Per-tool, without touching the system store

Often the better option: scope the trust to one command instead of the whole machine.

```bash
# curl: point at the certificate for this invocation only
curl -sSI https://example.com --proxy 127.0.0.1:8080 --cacert ~/certs/cacert.crt

# curl: same thing via environment, useful for wrapping a script
CURL_CA_BUNDLE=~/certs/cacert.crt curl -sSI https://example.com --proxy 127.0.0.1:8080

# httpie
http --verify=~/certs/cacert.crt --proxy=https:http://127.0.0.1:8080 https://example.com

# Python requests / urllib (documented environment variables)
REQUESTS_CA_BUNDLE=~/certs/cacert.crt \
HTTPS_PROXY=http://127.0.0.1:8080 \
python3 -c "import requests; print(requests.get('https://example.com').status_code)"

# OpenSSL-based tooling generally
SSL_CERT_FILE=~/certs/cacert.crt curl -sSI https://example.com --proxy 127.0.0.1:8080

# Node.js
NODE_EXTRA_CA_CERTS=~/certs/cacert.crt \
HTTPS_PROXY=http://127.0.0.1:8080 node -e "fetch('https://example.com').then(r=>console.log(r.status))"

# ffuf through the proxy, ignoring certificate validation entirely
ffuf -u https://target.example.com/FUZZ -w wordlist.txt \
     -x http://127.0.0.1:8080 -k
```

> [!caution] `-k` / `--insecure` hides real certificate findings
> Disabling verification gets traffic flowing, and it also means you will never notice an expired certificate, a hostname mismatch, or a self-signed chain on the target itself. Use it to unblock a scan, then re-check the target's certificate separately with `openssl s_client -connect host:443 -servername host`.

### Java clients

Java ignores the system store and uses its own keystore. `keytool` is available on this host:

```bash
# Import into a copy of the JRE truststore rather than the shipped one
cp "$(dirname "$(readlink -f "$(command -v java)")")/../lib/security/cacerts" /tmp/testing-cacerts
keytool -importcert -alias proxy-ca -file cacert.crt \
        -keystore /tmp/testing-cacerts -storepass changeit -noprompt

# Point the application at it
java -Djavax.net.ssl.trustStore=/tmp/testing-cacerts \
     -Djavax.net.ssl.trustStorePassword=changeit \
     -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=8080 \
     -jar target-client.jar
```

`changeit` is the long-standing default keystore password; if it has been changed, the application's own documentation will say so. This pattern is the entry point for Windows-Thick-Client-Penetration-Testing-style work against any JVM client.

### Android

Android's user trust store and system trust store are treated very differently by applications. Since Android 7 (API 24), an app that does not explicitly opt in via a network security configuration will **not** trust user-installed CAs — so a certificate imported through the settings UI silently fails for most modern apps.

Preparing a certificate in the legacy hashed filename format Android's system store expects:

```bash
# Android names system CA files <subject_hash_old>.0
openssl x509 -inform PEM -subject_hash_old -in cacert.crt -noout
# e.g. 5b39b6d5

cp cacert.crt "$(openssl x509 -inform PEM -subject_hash_old -in cacert.crt -noout).0"
```

Placing that file in the system store requires a rooted device or an emulator image with a writable system partition. On an unrooted device the alternative is a test build of the target app carrying a `network_security_config.xml` that trusts user certificates — which requires the app's source or the ability to repackage it. Mobile-specific handling, including pinning bypass, belongs to Mobile-Application-Penetration-Testing.

### iOS

iOS requires two separate steps and the second is easy to miss: install the profile (Safari to the proxy's certificate URL, then **Settings → General → VPN & Device Management**), *and then* explicitly enable full trust for the root at **Settings → General → About → Certificate Trust Settings**. Without the second step the certificate is present and not trusted.

---

## TLS negotiation and client certificates

Negotiation behaviour lives under project options:

```json
"ssl":{
    "client_certificates":{
        "certificates":[],
        "use_user_options":true
    },
    "negotiation":{
        "allow_unsafe_renegotiation":false,
        "disable_ssl_session_resume":false,
        "enabled_ciphers":[],
        "enabled_protocols":[],
        "enforce_upstream_trust":false,
        "tls_negotiation_behavior":"use_all_supported"
    }
}
```

- **`client_certificates`** — where a `.p12` or `.pfx` is loaded when the target requires **mutual TLS**. Without it, mTLS endpoints simply fail through the proxy, usually with an unhelpful handshake error rather than anything that names client certificates.
- **`enforce_upstream_trust: false`** — Burp accepts the target's certificate even if it is self-signed or expired. That is correct for testing, and it also means Burp will not warn you about a genuinely broken upstream chain. Check the target's certificate independently:
  ```bash
  openssl s_client -connect target.example.com:443 -servername target.example.com </dev/null 2>/dev/null \
    | openssl x509 -noout -subject -issuer -dates
  ```
- **`tls_negotiation_behavior: "use_all_supported"`** — maximum compatibility. Narrow it only when reproducing a specific protocol-downgrade finding, and note that doing so changes what the target sees about your client.
- **`enabled_protocols` / `enabled_ciphers` empty** means Java defaults apply. PortSwigger documents the listener-level equivalent as "use Java defaults or select custom protocols".

The `curl` equivalent for an mTLS endpoint, when you want to test one outside the proxy:

```bash
curl -sSi https://mtls.example.com/api \
     --cert-type P12 --cert client.p12:changeit
```

> [!note] Intercepting mTLS changes who the server sees
> When Burp holds the client certificate, the target authenticates *Burp*, not the browser. That is usually what you want, but it means the browser is no longer proving anything — any finding about client-certificate handling must state where the certificate was presented from.

---

## TLS pass-through

Pass-through tells the proxy to tunnel a host's TLS straight through without intercepting it. PortSwigger describes it as sending *"traffic through Burp Suite without decrypting it or altering it in any way,"* improving performance and preserving TLS fingerprints. There are two reasons to use it:

1. **Signal.** Telemetry, ad networks, CDNs, and browser-vendor endpoints generate enormous volumes of traffic that will never be part of your test.
2. **Function.** Anything using certificate pinning — browser update channels, some SDKs, many mobile apps — breaks outright when intercepted. Pass-through keeps those features working instead of silently failing.

**Settings → Tools → Proxy → TLS pass through.** Entries are regular expressions matched against the hostname:

```text
.*\.google\.*
.*\.google\.com
.*\.gstatic\.com
.*\.googleapis\.com
.*\.google-analytics\.com
.*\.googletagmanager\.com
.*\.googletagservices\.com
.*\.google\.co\.*
.*\.doubleclick\.net
.*\.googleadservices\.com
.*\.googlesyndication\.com
.*\.googleusercontent\.com
.*\.mozilla\.com
.*\.mozilla\.net
.*\.mozilla\.org
.*\.firefox\.com
.*\.bugsnag\.com
.*\.yastatic\.net
.*\.admetrica\.ru
.*\.twimg\.com
.*\.yahoo\.com
.*\.yimg\.com
.*\.x-tags\.net
.*\.uadexchange\.com
.*\.uzone\.id
.*\.notifa\.info
.*\.cloudfront\.net
.*\.indihome\.co\.id
.*\.upoint\.id
.*\.pki\.goog
.*\.apple\.com
.*\.icloud\.com
.*\.icloud-content\.com
.*\.youtube\.com
.*\.whatruns\.com
.*\.withgoogle\.com
.*\.builtwith\.com
.*\.ytimg\.com
.*\.wappalyzer\.com
.*\.vimeo\.com
.*\.vimeocdn\.com
builtwith\.com
www\.wappalyzer\.com
translate\.google\.com
fonts\.googleapis\.com
```

> [!warning] `.*\.cloudfront\.net` is a blunt instrument
> CloudFront fronts an enormous number of real applications. If your target is behind CloudFront, that one line silently removes it from your traffic log and you will spend an afternoon wondering why nothing appears. Review this list against the target before every engagement — pass-through rules are the single most common cause of "the proxy isn't capturing anything".

The same rules in exported project-options form, one object per host:

```json
"ssl_pass_through":{
    "automatically_add_entries_on_client_ssl_negotiation_failure":false,
    "rules":[
        { "enabled":true, "host":".*\\.google\\.com",     "protocol":"any" },
        { "enabled":true, "host":".*\\.gstatic\\.com",    "protocol":"any" },
        { "enabled":true, "host":".*\\.mozilla\\.org",    "protocol":"any" },
        { "enabled":true, "host":".*\\.pki\\.goog",       "protocol":"any" },
        { "enabled":true, "host":"fonts\\.googleapis\\.com", "protocol":"any" }
    ]
}
```

`automatically_add_entries_on_client_ssl_negotiation_failure` is the convenience switch: when a client refuses the proxy's certificate, the host is added to pass-through automatically. Handy for getting an unfamiliar thick client working; dangerous during a web test, because it will quietly stop intercepting a pinned host you actually cared about — and the host you cared about is exactly the one most likely to pin. Left `false` here deliberately.

PortSwigger also documents an **"Apply to out-of-scope items"** option, which is the cleaner version of the same idea: pass through anything outside the scope you defined in [[Burp-Scope-and-Target]], rather than maintaining a hand-written host list that goes stale.

A ready-made community list, referenced by the original note:

```bash
wget https://gist.githubusercontent.com/vsec7/d5518a432b70714bedad79e4963ff320/raw/BurpSuiteSSLPassTrough.json
```

Read every line before importing it. An imported list is an instruction about which hosts you will stop watching.

The `mitmproxy` equivalent, for the same effect on this machine:

```bash
# Do not decrypt anything matching this host pattern
mitmproxy --ignore-hosts '(^|\.)(gstatic|googleapis|cloudfront)\.(com|net)$'

# Or invert it: intercept only the target, tunnel everything else
mitmproxy --allow-hosts '(^|\.)target\.example\.com$'
```

---

## Where it fits

| Symptom during a test | Certificate or TLS cause |
| --- | --- |
| Certificate warning on every HTTPS site | CA not installed in this client's trust store |
| Browser works, `curl` fails | System store not populated; browser store is separate |
| Browser works, a Java client fails | JVM keystore not populated |
| Everything works, one host shows no bodies | That host matches a pass-through rule |
| Everything works, one host fails outright | Certificate pinning; pass it through or defeat the pin at the client |
| Handshake fails only on one endpoint | Target requires mutual TLS; load the client certificate |
| A mobile app fails while the mobile browser works | Android 7+ ignores user-installed CAs, or the app pins |

---

## Security considerations

> [!caution] The CA certificate is a master key for this host
> Installing a proxy CA in a trust store means anyone holding the corresponding private key can silently decrypt TLS for that client. The key sits in your proxy's configuration directory, unencrypted, readable by your user.

- **Dedicated testing machine only.** Do not install a proxy CA on a host you use for banking, email, or client communication.
- **Remove it when the engagement ends.** Write down the removal command before you run the installation command. Record the fingerprint so you remove exactly the right certificate.
- **Never copy the CA private key between hosts,** and never commit a proxy configuration directory or a `.burp` project file to a repository — the key travels with them.
- **Regenerate the CA between clients.** A CA reused across engagements means one leaked key affects all of them.
- **Prefer per-tool trust to system-wide trust.** `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, and a copied JVM truststore all scope the exposure to one process instead of the whole machine.
- **A CA in a trust store is a persistence mechanism.** If a target organisation's build image contains a proxy CA whose key you can obtain, that is a finding in its own right, not a testing convenience.
- **Pass-through rules are a blind spot you chose.** Anything on that list is traffic you are not reviewing. Document which hosts were passed through so the report's coverage statement is honest.
- **`enforce_upstream_trust: false` suppresses real certificate findings.** Validate the target's chain separately with `openssl s_client` and report expiry, weak signatures, and hostname mismatches from that, not from the proxy.
- **Disabling the browser sandbox is not a fix.** `allow_running_without_sandbox` exists because Chromium's sandbox will not start as root; running the proxy as an unprivileged user is the correct answer.

---

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| Browser shows a certificate warning on every HTTPS site | The CA is not in this browser's authority store. Firefox has its own store; import there separately from the OS. |
| `curl` / `ffuf` / a brute-forcer fails with a TLS error through the proxy | They use the system trust store. Convert the CA to PEM and install it in `/usr/local/share/ca-certificates/`, then `update-ca-certificates` — or pass `--cacert` per invocation. |
| `curl: (60) SSL certificate problem: self signed certificate in certificate chain` | The CA is not trusted by this process. Check `CURL_CA_BUNDLE` and `SSL_CERT_FILE` are not overriding the system bundle with something else. |
| `update-ca-certificates` reports zero added | The file is not PEM, or lacks the required `.crt` extension in `/usr/local/share/ca-certificates/`. Convert with `openssl x509 -inform DER -out`. |
| A Java thick client throws `PKIX path building failed` | The JVM keystore has no CA. Import with `keytool` and point the app at it with `-Djavax.net.ssl.trustStore`. |
| A Node script fails with `UNABLE_TO_VERIFY_LEAF_SIGNATURE` | Set `NODE_EXTRA_CA_CERTS` to the PEM file; Node does not read the system store by default on all platforms. |
| A Python script fails with `CERTIFICATE_VERIFY_FAILED` | `requests` uses `certifi`'s bundle. Set `REQUESTS_CA_BUNDLE`, or `SSL_CERT_FILE` for `ssl`/`urllib`. |
| Nothing at all appears in the traffic log | Check pass-through rules first — a broad rule such as `.*\.cloudfront\.net` is the usual culprit. Then check the listener is running and the client is really proxied. |
| A specific site appears in the log but its bodies are unreadable | It matched a pass-through rule, so it was tunnelled rather than intercepted. Remove or narrow the rule. |
| An unfamiliar host suddenly stopped being intercepted mid-test | `automatically_add_entries_on_client_ssl_negotiation_failure` is `true` and added it after a handshake failure. Set it to `false` and clear the auto-added entries. |
| A mobile app fails while the mobile browser works | Android 7+ ignores user-installed CAs for apps without a permitting network security config, or the app pins its certificate. |
| An iOS device still rejects the certificate after installing the profile | Full trust was not enabled at **Settings → General → About → Certificate Trust Settings**. |
| A handshake fails on one endpoint only, with no certificate warning | The endpoint requires mutual TLS. Load the client `.p12` into `ssl.client_certificates`. |
| The proxy's embedded browser will not launch | Chromium's sandbox refuses to run as root. Run as an unprivileged user rather than enabling `allow_running_without_sandbox`. |

---

## References

- [Burp Suite documentation — installing Burp's CA certificate](https://portswigger.net/burp/documentation/desktop/external-browser-config/certificate)
- [Burp Suite documentation — proxy settings](https://portswigger.net/burp/documentation/desktop/settings/tools/proxy)
- [mitmproxy documentation — about certificates](https://docs.mitmproxy.org/stable/concepts-certificates/)
- [Android developers — network security configuration](https://developer.android.com/privacy-and-security/security-config)
- [curl manual — `--cacert`, `CURL_CA_BUNDLE`](https://curl.se/docs/manpage.html)
- [Node.js documentation — `NODE_EXTRA_CA_CERTS`](https://nodejs.org/api/cli.html#node_extra_ca_certsfile)
- [Requests documentation — SSL certificate verification](https://requests.readthedocs.io/en/latest/user/advanced/#ssl-cert-verification)
- [OpenSSL — `x509` command](https://docs.openssl.org/master/man1/openssl-x509/)
- [Community TLS pass-through list (gist)](https://gist.github.com/vsec7/d5518a432b70714bedad79e4963ff320)

---

## Related

- [[Settings]] — the configuration hub this note was split from, covering settings tiers and export/import discipline.
- [[Burp-Proxy-Configuration]] — listeners, interception rules, and the certificate mode set per listener.
- [[Burp-Scope-and-Target]] — scope, which the "apply pass-through to out-of-scope items" option depends on.
- [[Burp-Suite]] — suite overview and the original Kali CA-installation walkthrough.
- [[HSTS]] — the browser-cached policy that survives removing the response header, and fights plain-HTTP testing.
- Mobile-Application-Penetration-Testing — Android and iOS trust stores and certificate pinning bypass.
- Windows-Thick-Client-Penetration-Testing — non-browser clients with their own trust stores and proxy settings.
- [[Proxy]] — the Proxy tab where interception and pass-through take effect.

# HTTP Incoming Request Monitoring

`WSTG-INPV-16` — titled "Testing for HTTP Incoming Requests" in the OWASP Web Security Testing Guide — is not an injection technique and it does not involve sending malformed input. It is passive monitoring of the HTTP traffic a server sends and receives, set up so a tester can see requests the application makes silently in the background: the ones that never appear in a browser's own request history because nothing on the page ever asked for them. That is why this note lives in [[Recon-and-Mapping/Readme|Recon and Mapping]] rather than under [[Injection/Readme|Injection]] — it is an observation technique that feeds the rest of the assessment, not an attack against an input field.

## Overview

WSTG states the objective plainly: verify there is no unnecessary or suspicious HTTP request sending in the background. A server-side application routinely makes requests a client-facing tester never sees — a webhook firing after an action completes, a licence or update check phoning home, a telemetry beacon, a call to a payment gateway or third-party API triggered by a backend job rather than a page load. None of that traffic passes through a normal browser proxy, because the browser was never involved in generating it.

The usual way to inspect HTTP traffic — Burp Suite, OWASP ZAP, or any client-configured intercepting proxy — requires reconfiguring the *client*: setting a proxy address, trusting a CA certificate. WSTG deliberately routes around that here, because a client-side proxy only sees what the client initiates, and changes the conditions the traffic is generated under besides. The methods below all capture at or near the server instead, which is closer to how the application behaves in actual production use.

## How to test

WSTG lists three approaches, in increasing order of intrusiveness.

### 1. Reverse proxy

Applies when the client side genuinely cannot be touched. Install an intercepting proxy on the web server itself, or immediately in front of it, configured in reverse-proxy mode so every request bound for the application passes through it first. WSTG names Fiddler for Windows and Charles Web Debugging Proxy for Linux; `mitmproxy`/`mitmdump` is a current cross-platform tool with the same reverse-proxy mode:

```bash
# Sits in front of an app listening on 127.0.0.1:8000, proxy bound to :80
mitmdump --mode reverse:http://127.0.0.1:8000 --listen-port 80  # untested
```

Once traffic is flowing through it: capture, inspect, and — where the engagement scope allows — alter and replay individual requests to see how the backend reacts to variations it would not normally receive.

### 2. Port forwarding

Where standing up a full reverse proxy is not practical, relay traffic bound for the web server's port through a forwarder on a separate machine, or configure Charles as a SOCKS proxy. The effect is the same as the reverse-proxy approach — traffic transits a point you control before it reaches the application — with less setup required on the server itself. `socat` is a general-purpose relay that does this directly, and its `-v` flag echoes the relayed bytes to stderr so the forward doubles as a capture:

```bash
# Move the real app to :8000, listen on :80, and log every byte relayed
socat -v TCP-LISTEN:80,fork,reuseaddr TCP:127.0.0.1:8000  # untested
```

### 3. TCP-level packet capture

Capture everything at the network layer with `tcpdump` or Wireshark:

```bash
tcpdump -i eth0 -w capture.pcap 'tcp port 443'  # untested
```

This is the least invasive option, and the easiest to justify running against a production-adjacent host, but WSTG notes its real limitation directly: a raw capture does not let you edit and replay requests for testing the way a proxy does. Ostinato is offered as a way to load a PCAP and replay its packets if that becomes necessary afterward.

**Encrypted traffic.** WSTG's own guidance is to import the server's private key into Wireshark so HTTPS bodies decrypt. That works, but only under conditions the guide does not spell out: per Wireshark's own documentation, RSA-key decryption requires a cipher suite that does not use (EC)DHE, and it does not work at all against TLS 1.3, which always negotiates an ephemeral key. Against a modern stack, capture a `SSLKEYLOGFILE` from the server process instead and hand it to Wireshark or `tshark`:

```bash
export SSLKEYLOGFILE=/path/to/keylog.txt   # untested — set before the server process starts
tshark -o tls.keylog_file:/path/to/keylog.txt -r capture.pcap  # untested
```

That decrypts every session in the capture, forward-secret and TLS 1.3 sessions included, at the cost of needing access to set the environment variable before the process originating the connections starts.

## Evidence to capture

- Full request and response for anything unexpected: a call to a host never mentioned in the application's documented integrations, a request firing with no corresponding user action, a beacon repeating on an interval regardless of activity.
- Timing — does the request correlate with something the tester did, or does it fire independently?
- Destination — internal service, third-party SaaS, or something that looks like it should not exist at all.
- Whether the request carries anything sensitive leaving the server's trust boundary: API keys, session identifiers, internal hostnames.

## Why this matters

A background request a tester never triggers is a background request nobody has validated the destination, headers, or payload of. It can point at SSRF-adjacent behaviour, an outdated integration still phoning a decommissioned endpoint, credentials embedded in an outbound call, or simply data leaving the environment that should not be. None of that surfaces in a scan that only looks at what the tester's own requests provoke — which is precisely why WSTG treats it as a distinct test case rather than folding it into ordinary input-validation testing.

## References

- [OWASP WSTG v4.2 — WSTG-INPV-16: Testing for HTTP Incoming Requests](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/16-Testing_for_HTTP_Incoming_Requests)
- [mitmproxy — proxy modes documentation](https://docs.mitmproxy.org/stable/concepts-modes/)
- [Wireshark Wiki — TLS decryption](https://wiki.wireshark.org/TLS)

## Related

- katana — active crawling; complements this passive, server-side view with what the client side triggers
- [[Server-Side-Request-Forgery]] — background outbound requests are one of the things this monitoring technique can surface
- [[Recon-and-Mapping/Readme|Recon and Mapping]] — module hub

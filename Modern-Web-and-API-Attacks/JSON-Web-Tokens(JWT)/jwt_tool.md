# jwt_tool

jwt_tool (`jwt_tool.py`) is a Python toolkit for inspecting, tampering with, cracking, and exploiting JSON Web Tokens across the full range of known JWT attacks.

> [!warning] Authorized use only
> Forging and cracking tokens targets authentication controls. Use jwt_tool only
> against applications you own or are explicitly authorized to test.

---

## Overview

A JWT is three base64url segments — `header.payload.signature` — and its security rests entirely on the server verifying that signature with a key the attacker does not control. jwt_tool automates the ways that assumption breaks: it decodes and pretty-prints tokens, tampers claims, tries `alg:none` and null-signature bypasses, cracks weak HMAC secrets by dictionary, performs RS256→HS256 **key confusion**, and injects attacker keys via the `jwk`/`jku`/`kid` headers. It is the command-line companion to Burp's JWT Editor for the labs in this folder.

> [!note] Availability on this system
> `jwt_tool` is **not installed** in this environment, so the flags below are
> taken from the project's documentation rather than local `--help` output.
> (Python's `PyJWT` library — a different, defensive JWT implementation — is
> present, but it is not jwt_tool.) Confirm exact options with
> `python3 jwt_tool.py -h` after you install it.

---

## Installation

```bash
git clone https://github.com/ticarpi/jwt_tool.git
cd jwt_tool
python3 -m pip install -r requirements.txt

# First run generates a config file (jwtconf.ini) and prints usage
python3 jwt_tool.py -h
```

Project home: <https://github.com/ticarpi/jwt_tool>

---

## Usage

Pass a token as an argument to decode it; add flags to attack it. Examples below follow the project documentation.

```bash
# Decode and display a token (no attack)
python3 jwt_tool.py eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ3aWVuZXIifQ.<sig>

# Run all common attack checks against a live endpoint
python3 jwt_tool.py -t https://target/my-account \
  -rc "session=<JWT>" -M at

# Crack a weak HMAC signing secret with a wordlist
python3 jwt_tool.py <JWT> -C -d /usr/share/wordlists/rockyou.txt

# Tamper a claim and re-sign (interactive tamper mode)
python3 jwt_tool.py <JWT> -T
```

Typical workflow against a lab: decode the token, tamper the `sub` claim to `administrator`, then choose an **exploit mode** that matches the server's flaw (`alg:none`, key confusion, or key injection) and replay the forged token.

---

## Key Flags

> [!note]
> From project documentation — verify against `python3 jwt_tool.py -h` on your install.

| Flag | Purpose |
|---|---|
| `-t <URL>` | Target URL to test the token against |
| `-rc <cookies>` | Request cookies containing the JWT |
| `-rh <header>` | Extra request header(s) |
| `-M <mode>` | Run mode / scanning mode (e.g. run all tests) |
| `-T` | Tamper mode — edit header/payload claims and re-sign |
| `-C` | Crack mode for HMAC secrets |
| `-d <dict>` | Dictionary/wordlist used with `-C` |
| `-X <exploit>` | Exploit mode — `alg:none`, key confusion, inline JWKS injection, etc. |
| `-S <alg>` | Signing algorithm to use when re-signing |
| `-pk <file>` | Public-key file (used in RS256→HS256 key-confusion attacks) |

---

## Where It Fits

jwt_tool is the *attack* stage of JWT testing:

```text
1. Capture a token         (Burp / proxy)
2. Decode + read claims    -> jwt_tool <JWT>
3. Pick the flaw           -> weak secret? alg:none? trusts jwk/jku/kid?
4. Forge + replay          -> jwt_tool -T / -C / -X, then resend
```

It complements [[Burp-Suite]]'s JWT Editor (used in the PortSwigger labs) and the concepts in [[JSON-Web-Tokens(JWT)]].

---

## Security Considerations

Cracking runs offline against a captured token — no traffic to the target — but replaying a forged token is an active authentication bypass and must stay within scope. Weak-secret cracking is only as good as the wordlist; a token signed with a high-entropy random key will not fall to a dictionary.

---

## Detection

Server-side, jwt_tool attacks surface as tokens with `alg` set to `none`, mismatched `alg` versus the expected algorithm, `jwk`/`jku`/`kid` headers pointing at attacker-controlled material, or a burst of verification failures during a cracking-then-replay attempt. Logging rejected tokens with their `alg` and header claims makes these patterns visible.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `command not found` | jwt_tool not installed here | Clone the repo and run `python3 jwt_tool.py` |
| Crack finds nothing | Key not in wordlist / strong random key | Try a larger list; weak-secret attacks may simply not apply |
| Forged token rejected | Server enforces `alg`, ignores `jwk`/`jku`/`kid` | Attack does not apply; move to another flaw |
| Wrong signature after tamper | Re-signed with the wrong key/alg | Match `-S` and the key to the server's expectation |

---

## References

- jwt_tool project: <https://github.com/ticarpi/jwt_tool>
- PortSwigger – JWT attacks: <https://portswigger.net/web-security/jwt>
- RFC 7519 – JSON Web Token: <https://www.rfc-editor.org/rfc/rfc7519>

---

## Related

- [[JSON-Web-Tokens(JWT)]] — JWT fundamentals this tool targets.
- [[JWT-Authentication-Bypass-via-Weak-Signing-Key]] — crack weak HMAC secrets with `-C`.
- [[JWT-Authentication-Bypass-via-Flawed-Signature-Verification]] — forge tampered tokens.
- [[PHP-JWT-Vulnerability-Lab]] — hands-on JWT exploitation lab.
- [[Burp-Suite]] — the JWT Editor companion used in the labs.

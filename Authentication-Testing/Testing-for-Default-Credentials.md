# Testing for Default Credentials

Every product ships with a way to log into it for the first time. The test is whether that way still works.

> [!warning] Authorised use only
> A successful default-credential login is unauthorised access to a real system, frequently with administrative rights, and frequently to infrastructure rather than an application. Confirm the target is in scope before you try, stop at proof of access, and never change configuration to demonstrate control.

---

## Overview

**OWASP WSTG-ATHN-02.** *Objective: enumerate the application, framework and vendor, and attempt authentication with known default credentials and predictable provisioning patterns.*

This is the least sophisticated finding in the module and reliably one of the most severe, because defaults sit on the things nobody treats as an application: the load balancer, the printer, the CI server, the database console, the appliance somebody racked in 2019.

Four distinct shapes, and the last two are the ones testers skip:

| Shape | Example |
| --- | --- |
| **Vendor defaults never changed** | `admin:admin` on a Tomcat manager, a router, an IoT device |
| **Sample and test accounts left enabled** | `test:test`, `guest:guest`, `demo:demo` |
| **Predictable provisioning** | Every new account created as `Welcome1` or `Company@123` |
| **Username-derived passwords** | Password equals the username, the company name, or the year |

Classification: [CWE-1392](https://cwe.mitre.org/data/definitions/1392.html) *Use of Default Credentials*, [CWE-521](https://cwe.mitre.org/data/definitions/521.html) *Weak Password Requirements*. **A07:2021**.

---

## How It Works

### Defaults are documented — that is the point

Vendor defaults are published in manuals so administrators can perform the first login. That same documentation is an attacker's wordlist, and public collections aggregate it: SecLists `Passwords/Default-Credentials`, CIRT.net's database, routerpasswords.com. There is nothing to guess.

### Why they survive

- **The device is not "an application".** Nobody owns the printer, the KVM, or the ILO interface, so nobody hardens it.
- **Changing it breaks automation.** A script, a monitoring probe or a backup job authenticates with the default, and rotating it silently breaks something.
- **The interface was never meant to be reachable.** It was on a management VLAN once, and a network change exposed it.
- **Provisioning defaults are a policy, not an oversight.** Every new starter gets `Welcome1` because the helpdesk needs something to tell them, and forced rotation is a setting nobody enabled.

### Predictable provisioning is the higher-yield variant

Vendor defaults are widely scanned for and often already fixed. A provisioning *pattern* is unique to the organisation, is not in any public list, and applies to every account created since the pattern was adopted. Deriving it from one account you can observe — your own onboarding, a test account, a documented process — generalises to all of them.

---

## Finding It

**1. Fingerprint before guessing.** Identify the product and version; the defaults follow from that. Banners, HTTP headers, favicon hashes, login-page branding, and paths like `/admin`, `/manager`, `/wp-admin`.

```bash
whatweb https://target.example.com
nmap -sV --script http-default-accounts -p 80,443,8080,8443 target.example.com
```

**2. Look up the documented defaults** for what you found, rather than spraying a generic list. A curated set of ten is more effective and far quieter than a wordlist of ten thousand.

**3. Try the top candidates by hand first.** Confirms the login mechanics and avoids a tool misreading a failure as a success.

**4. Then spray a curated combo list.**

```bash
hydra -C /usr/share/seclists/Passwords/Default-Credentials/tomcat-betterdefaultpasslist.txt \
  target.example.com http-get /manager/html

hydra -C default-creds.txt target.example.com https-post-form \
  "/login:username=^USER^&password=^PASS^:F=Invalid"
```

**5. Test the provisioning pattern.** Register an account, or observe how one is created, and see what the initial password is. Try username-as-password on accounts you know exist. This is the step that turns a checklist item into a finding.

**6. Enumerate the secondary panels**, which is where the severe results are: Tomcat `/manager`, Jenkins, phpMyAdmin, Grafana, database consoles, printer and appliance web UIs, ILO/iDRAC/IPMI.

**7. Check whether a forced change is enforced.** Some products accept the default and then demand a change — worth reporting differently from one that simply lets you in.

> [!tip] Mind the lockout
> Spraying defaults against an application with account lockout will lock the very accounts you are testing, and possibly real users. Establish the lockout threshold first (see [[Testing-for-Weak-Lock-Out-Mechanism]]) and keep the list shorter than it.

---

## Impact

- **Immediate administrative access**, usually without any chain — the finding *is* the compromise.
- **Infrastructure rather than application compromise.** A default on a CI server, a hypervisor console or a database is a foothold with far more reach than an application account.
- **Organisation-wide exposure where provisioning is predictable**, since the pattern applies to every account created under it.
- **Trivially discoverable.** Commodity scanners and botnets test defaults continuously, so exposure is actively exploited rather than theoretical.
- **Lateral movement**, since infrastructure credentials are frequently reused across devices.

---

## Detection

Default-credential attacks are noisy and, unusually, *both* the failure and the success are detectable.

- **Successful authentication to a default or sample account — the decisive rule.** You know which accounts shipped with the product: `admin`, `root`, `test`, `guest`, `demo`, `manager`, `tomcat`. Any successful login to one of them should alert unconditionally, because in a hardened environment those accounts should be disabled and therefore unusable. This is a small, static allow-list check with essentially no false positives.
- **Failed attempts against default usernames.** The same list, on the failure side, catches the scanning that precedes success. Botnets probe these continuously, so expect background noise from the internet — the signal is a *sequence* of them from one source, and any attempt at all from an internal source.
- **Fingerprinting immediately before authentication.** A request pattern of `/`, `/admin`, `/manager/html`, `/phpmyadmin`, `favicon.ico` followed by login attempts is product identification followed by targeted defaults.
- **Authentication to administrative panels from unexpected contexts.** These interfaces have tiny, predictable user populations, which makes baselining unusually effective — alert on a new source, network or user agent.
- **Inventory as detection.** The most valuable control here is not a rule but a list: every device and service with a web login, and whether its default account is still enabled. Scan your own estate with the same tooling an attacker would.

> [!note]
> **What normal traffic looks like.** Internet-facing hosts receive constant untargeted default-credential probing; treat a single failed `admin:admin` from the internet as background. Genuine administrative accounts named `admin` exist in some products and cannot simply be alerted on — the rule needs the *shipped-default* list, which is product-specific, not the word "admin".

---

## Remediation

### 1. Force a change at first use

The product must not be usable with its shipped credential. Where the vendor supports mandatory rotation on first login, enable it; where it does not, rotation belongs in the build and deployment process, not in someone's memory.

### 2. Remove sample, test and guest accounts before production

They are a deployment artefact. Assert their absence in a build check so they cannot reappear.

### 3. Generate unique initial passwords

Random per account, delivered out of band, single-use, and expiring. Never a template, never derived from the username or the organisation's name.

### 4. Inventory everything with a login

Applications, appliances, management interfaces, embedded devices. What is not inventoried is not hardened, and the finding is usually on the thing nobody listed.

### 5. Restrict administrative interfaces by network

VPN, mTLS or IP allow-listing in front of management panels. Defence in depth, and it buys time when a default is missed.

### 6. Enforce MFA on administrative access

So a known password alone is insufficient.

### 7. Scan your own estate on a schedule

Run `http-default-accounts` and equivalent checks in CI or as a recurring job, and treat any hit as a build failure.

---

## References

- [OWASP WSTG — 4.4.2 Testing for Default Credentials (WSTG-ATHN-02)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/02-Testing_for_Default_Credentials)
- [OWASP Cheat Sheet — Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [SecLists — Default Credentials](https://github.com/danielmiessler/SecLists/tree/master/Passwords/Default-Credentials)
- [NIST SP 800-63B — Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [CWE-1392 — Use of Default Credentials](https://cwe.mitre.org/data/definitions/1392.html)
- [CWE-521 — Weak Password Requirements](https://cwe.mitre.org/data/definitions/521.html)

---

## Related

- [[Testing-for-Weak-Password-Policy]] — the policy that permits default-like passwords to persist.
- [[Testing-for-Bypassing-Authentication-Schema]] — default credentials as one authentication-bypass path among several.
- [[Testing-for-Weak-Lock-Out-Mechanism]] — the threshold that constrains how many defaults you can try.
- [[Brute-Force-Protection-Rate-Limiting]] — the control that makes spraying expensive.
- Hydra — spraying curated default-credential combo lists.
- [[Authentication-Testing]] — the module model and the shared authentication log.

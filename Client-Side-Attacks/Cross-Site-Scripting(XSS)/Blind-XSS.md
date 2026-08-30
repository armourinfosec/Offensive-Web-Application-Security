# Blind XSS

Blind Cross-Site Scripting (Blind XSS) is a subtype of stored or persistent XSS where malicious input provided by an attacker is saved by a web application but executed at a later time in a different context or application that the attacker cannot directly observe. Unlike regular XSS where the attacker can immediately see the effect, Blind XSS payloads execute hidden from the attacker, often when a privileged user such as an administrator or support staff views the injected input in an internal tool or dashboard.

## Key points about Blind XSS:

- The attack payload is stored and executed later, often in a component inaccessible to the attacker (e.g., internal admin panels, log viewers, support dashboards).
- Execution of the payload may be delayed by hours, days, or weeks.
- Blind XSS is difficult to detect because the attacker cannot immediately see if the payload executed.
- Outcomes of a successful blind XSS attack include stealing administrator credentials or session tokens, redirecting privileged users to malicious sites, or installing malware.
- Common targets include feedback forms, analytics parameters (UTM, referrer), logs, exception handlers, chat applications, customer ticket systems, and any internal user moderation tools.
- Detection requires tools or setups that can monitor out-of-band interactions generated when the payload executes, such as using a specially crafted payload that triggers communication with a server the attacker controls.
- Testing tools like Burp Suite with Collaborator or dedicated Blind XSS monitoring services detect when a payload is triggered indirectly.

>Blind XSS payloads often use callbacks to an attacker-controlled server to notify the attacker when execution occurs, as simple alert calls are ineffective since there's no immediate client-side feedback.
> Blind XSS is considered highly impactful despite detection difficulties because it affects internal systems and privileged users, potentially allowing attackers to escalate privileges or move laterally within a network.
> Examples of payloads include injecting external scripts or images that call back to an attacker’s server when loaded.

## Summary

Blind XSS is a stealthy and delayed execution form of stored cross-site scripting that targets components not directly accessible or observable by the attacker but can still be exploited for serious security breaches.

## Related
- [[Cross-Site-Scripting(XSS)]] — parent XSS technique overview
- [[XSSHunter-Express-Setup]] — OOB collector used to catch blind XSS callbacks
- [[Generic-XSS-Payloads]] — payloads to plant for blind execution
- [[Content-Security-Policy-Bypass]] — landing blind payloads past CSP
- [[DOM-Based-Cross-Site-Scripting]] — related client-side XSS variant

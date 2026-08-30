# Flashcards — OWASP Top 10

Recall drills for the OWASP Top Ten: the 2021 identifiers and exact titles, what each category actually covers, how the list changed from 2017, and the 2025 successor list — written as single-line question-and-answer cards for the Obsidian spaced-repetition plugin.

Every title, position claim and CWE reference below was checked against the published OWASP sources listed at the end of [[Flashcards/Readme|the Flashcards Readme]].

## The 2021 list — identifier to title

Which OWASP Top Ten 2021 category is A01?::Broken Access Control.
Which OWASP Top Ten 2021 category is A02?::Cryptographic Failures.
Which OWASP Top Ten 2021 category is A03?::Injection.
Which OWASP Top Ten 2021 category is A04?::Insecure Design.
Which OWASP Top Ten 2021 category is A05?::Security Misconfiguration.
Which OWASP Top Ten 2021 category is A06?::Vulnerable and Outdated Components.
Which OWASP Top Ten 2021 category is A07?::Identification and Authentication Failures.
Which OWASP Top Ten 2021 category is A08?::Software and Data Integrity Failures.
Which OWASP Top Ten 2021 category is A09?::Security Logging and Monitoring Failures.
Which OWASP Top Ten 2021 category is A10?::Server-Side Request Forgery (SSRF).

## Title to identifier

Which 2021 identifier is "Insecure Design"?::A04 — a category new in the 2021 edition.
Which 2021 identifier is "Security Misconfiguration"?::A05 — moved up from #6 in 2017.
Which 2021 identifier is Server-Side Request Forgery?::A10 — added from the Top 10 community survey, where it ranked #1.
Which 2021 identifier ranks first by number of occurrences in the contributed dataset?::A01 Broken Access Control, with over 318,000 occurrences.
Which 2021 identifier is the only one with no CVEs mapped to its CWEs?::A06 Vulnerable and Outdated Components — OWASP applied a default exploit and impact weight of 5.0 instead.

## Where a given weakness lands in 2021

Under which 2021 category does CWE-79 Cross-site Scripting sit?::A03 Injection — XSS was folded into Injection for 2021.
Under which 2021 category does CWE-611 XML External Entity Reference sit?::A05 Security Misconfiguration — XXE lost its standalone 2017 entry.
Under which 2021 category does CWE-352 Cross-Site Request Forgery sit?::A01 Broken Access Control.
Under which 2021 category does CWE-502 Deserialization of Untrusted Data sit?::A08 Software and Data Integrity Failures.
Under which 2021 category does CWE-384 Session Fixation sit?::A07 Identification and Authentication Failures.
Under which 2021 category does CWE-327 Broken or Risky Crypto Algorithm sit?::A02 Cryptographic Failures.
Under which 2021 category does CWE-89 SQL Injection sit?::A03 Injection.

## What each category means in one line

State A01 Broken Access Control in one line.::Users can act outside their intended permissions, because enforcement is missing, incomplete, or done only in the client.
State A02 Cryptographic Failures in one line.::Failures related to cryptography, or the absence of it, which typically lead to exposure of sensitive data.
State A03 Injection in one line.::Untrusted input is interpreted as code or query structure by an interpreter, because it was not validated, filtered, or parameterised.
State A04 Insecure Design in one line.::Missing or ineffective control design — a flaw that a perfect implementation cannot fix, because the control was never specified.
State A05 Security Misconfiguration in one line.::Insecure defaults, incomplete hardening, unnecessary features enabled, or error messages that leak internals.
State A06 Vulnerable and Outdated Components in one line.::Running software with known vulnerabilities, or components that are unsupported and no longer patched.
State A07 Identification and Authentication Failures in one line.::Failures to confirm identity, authenticate credentials, or manage sessions correctly.
State A08 Software and Data Integrity Failures in one line.::Assuming the integrity of updates, critical data, and CI/CD pipelines without verifying it.
State A09 Security Logging and Monitoring Failures in one line.::Insufficient logging, detection, monitoring, and active response, so breaches go unnoticed.
State A10 Server-Side Request Forgery in one line.::The server fetches a URL supplied by the user without validating the destination.

## Lineage and what changed for 2021

What was A02 Cryptographic Failures called before 2021?::Sensitive Data Exposure — renamed because that named a broad symptom rather than a root cause.
What was A07 Identification and Authentication Failures called before 2021?::Broken Authentication — it slid down from the second position.
Which two categories were entirely new in 2021?::A04 Insecure Design and A08 Software and Data Integrity Failures.
Which positions did Injection hold in 2017 and 2021?::#1 in 2017, sliding down to #3 in 2021.
Which position did Broken Access Control move from to reach #1 in 2021?::Fifth.
Which three 2021 categories came from the Top 10 community survey rather than the data?::A10 SSRF (survey #1), A06 Vulnerable and Outdated Components (survey #2), and A09 Security Logging and Monitoring Failures (survey #3).
Why does OWASP say A04 Insecure Design cannot be fixed by better code?::By definition the needed security controls were never designed, so there is nothing for an implementation to implement correctly.

## The 2025 successor list

What is the most current released version of the OWASP Top Ten as of August 2026?::OWASP Top Ten 2025 — the 2021 edition is now the previous version.
Which OWASP Top Ten 2025 category is A01?::Broken Access Control — unchanged at the top from 2021.
Which OWASP Top Ten 2025 category is A02?::Security Misconfiguration.
Which OWASP Top Ten 2025 category is A03?::Software Supply Chain Failures.
Which OWASP Top Ten 2025 category is A04?::Cryptographic Failures.
Which OWASP Top Ten 2025 category is A05?::Injection.
Which OWASP Top Ten 2025 category is A06?::Insecure Design.
Which OWASP Top Ten 2025 category is A07?::Authentication Failures.
Which OWASP Top Ten 2025 category is A08?::Software or Data Integrity Failures.
Which OWASP Top Ten 2025 category is A09?::Security Logging and Alerting Failures.
Which OWASP Top Ten 2025 category is A10?::Mishandling of Exceptional Conditions.
Which 2025 title has no counterpart title in the 2021 list?::A10:2025 Mishandling of Exceptional Conditions.
Which 2021 category title no longer appears as its own entry in 2025?::Server-Side Request Forgery (SSRF) — it has no standalone entry in the 2025 titles.
How did A09's title change between 2021 and 2025?::"Security Logging and Monitoring Failures" became "Security Logging and Alerting Failures".

## Using the list correctly

Why is the OWASP Top Ten a poor test plan on its own?::It is an awareness document of risk categories, not a methodology — use the OWASP Web Security Testing Guide or ASVS for coverage, and cite the Top Ten only for classification.
What should a finding cite alongside an OWASP category?::A specific CWE, because the category is a bucket and the CWE is the actual weakness a developer has to fix.
Why should a report state which edition of the Top Ten it maps to?::The identifiers are reused across editions with different meanings — A03 is Injection in 2021 but Software Supply Chain Failures in 2025.

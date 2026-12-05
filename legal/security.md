# Security

**Version:** 2026-10-23

VulnCult is an authorized, bounded assessment service. Security is part of the service design. This page summarizes the controls that protect customers and limit what an assessment can do.

## 1. Security controls

- **Authorization gate.** A scan requires an explicit authorization attestation and a target inside the approved scope.
- **Scope enforcement.** Target resolution and profile selection are checked before checks run. Out-of-scope targets are rejected.
- **Bounded checks.** Checks are observational by default. Active checks and safe proof-of-concept templates run only in the `active` and `comprehensive` profiles, after the authorization attestation, and never change or extract data. The service does not modify customer systems.
- **Rate and concurrency limits.** Public scan, lead, and event endpoints have configurable limits. Concurrent scans are capped.
- **Request controls.** JSON API requests are size-limited and restricted to JSON where applicable. Mutating requests are checked for same-origin browser context.
- **Administrative access.** Administrative access uses password validation, login throttling, secure session settings, and CSRF protection. Administrative pages are excluded from public analytics.
- **Security headers.** Responses set a restrictive Content-Security-Policy, frame denial, MIME sniffing protection, referrer policy, permissions policy, and cross-origin isolation headers. HSTS is enabled when the service is served over HTTPS.
- **Privacy controls.** Traffic analytics uses a salted first-party identifier and does not store raw IP addresses. Analytics is opt-in. Retention windows for analytics, logs and other operational data are enforced by a daily automatic clean-up.
- **Evidence integrity.** Reports carry check identifiers, timestamps, observations, confidence language, and deterministic orchestration digests. They are designed to be reviewable, not merely scores.
- **Input and dependency handling.** The application validates JSON shape, target schemes, paths, module identifiers, and user input. Secrets are read from environment configuration, not committed.

## 2. Reporting limits

Automated checks cover a defined surface. They do not replace a qualified manual penetration test, and a clean report does not prove that a system is secure. Findings describe what a particular check observed at a particular time and are subject to the limitations stated in the report.

## 3. Responsible disclosure

If you believe you have found a security issue in VulnCult, report it to security@vulncult.com. Include a clear description, reproduction steps, affected endpoint or version, and the impact you believe is possible. Do not access other users' data, disrupt the service, or test third-party targets. See the [Responsible Disclosure Policy](/legal/disclosure).

We will acknowledge reports, investigate, and coordinate disclosure. We do not offer a bounty unless a separate written program states otherwise.

## 4. Incident contact

Security: security@vulncult.com  
Privacy: privacy@vulncult.com  
Legal: legal@vulncult.com

For urgent service-impacting incidents, include "URGENT" in the subject line.

## 5. Changes

This page is updated when controls materially change. The version date appears above.

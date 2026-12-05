# Privacy Policy

**Version:** 2026-10-23  
**Effective:** 5 December 2026

This Privacy Policy explains how VulnCult collects, uses, shares, and retains personal data when you visit vulncult.com, submit an assessment request, use the assessment Service, or contact us. The controller is the contracting entity identified in your order form or, if no order form applies, VulnCult. Privacy contact: privacy@vulncult.com.

This policy applies to the hosted VulnCult Service.

## 1. Data we collect

**Information you provide**

- lead requests: name, work email, company, role, plan interest, message, consent record, and timestamps;
- assessment requests: target URL, path, profile, authorization attestation, and optional authorization reference;
- support and legal correspondence;
- account and billing information for customers and administrators, including name, organization, email, plan, subscription status, renewal date, transaction references and billing records. Payment-card data is handled by Paystack, not stored by us.

**Information collected automatically**

- security and service logs, including request path, HTTP status, duration, user agent, and referrer host;
- traffic analytics, only after you grant analytics consent: a first-party visitor identifier stored in the `vv_vid` cookie, page paths, product events, referrer host, and timestamps;
- an essential consent record in the `vv_consent` cookie;
- customer and administrative session and CSRF cookies when you sign in to the account page or the admin interface.

We do not intentionally store IP addresses in the analytics database. When proxy trust is enabled, the application may use a forwarded address transiently for rate limiting and security decisions. Raw IP addresses are not written to traffic analytics.

We do not collect special-category data, and we ask that you do not submit it. Do not include secrets, credentials, personal data of third parties, or unnecessary confidential information in assessment messages or target paths. If you supply session cookies, headers or credentials for an authenticated scan, they are sent to the target with that scan's requests; use a dedicated test account.

## 2. Why we use data

We process personal data to:

- respond to requests and provide the Service;
- verify authorization and enforce scope, rate, and safety controls;
- generate reports and maintain assessment history;
- operate, secure, debug, and improve the Service;
- manage accounts, subscriptions, invoices, cancellation and support;
- send service emails, such as exposure alerts when a newly known-exploited vulnerability matches software detected on a site you scanned;
- measure aggregate site and product usage where consent has been given;
- comply with law and enforce our Terms and Acceptable Use Policy.

## 3. Legal bases

Where the GDPR or similar law applies, we rely on:

- **contract** to provide the Service and respond to a request you make;
- **legitimate interests** to secure the Service, prevent abuse, maintain audit records, and improve the product in a way that does not override your rights;
- **consent** for non-essential analytics and any optional marketing communications;
- **legal obligation** for tax, accounting, security, and lawful requests.

You can withdraw consent at any time. Withdrawal does not affect processing already carried out.

## 4. Cookies and analytics

Essential cookies are used for security, session management, CSRF protection, and remembering your cookie choice. Analytics is disabled until you accept it. If you accept, we set a first-party visitor cookie and record page and product events. If you reject, we do not set the analytics visitor cookie or record page analytics. See the [Cookie Policy](/legal/cookies).

The public site stores a small assessment index in your browser (target, date, profile, risk, finding count and report identifier) under `vulncult.runs.v1` so the history page works without an account. That browser storage is not transmitted to us merely by being stored; the assessment record remains available through the report link. You can clear it from **Scan history** or by clearing browser storage.

The application does not use advertising cookies, cross-site tracking pixels, or sell personal data.

## 5. Sharing

We share personal data only as needed:

- with infrastructure, payment, email, and support providers acting on our instructions;
- with a customer or service provider for the service you use;
- with professional advisers and auditors under confidentiality;
- when required by law, legal process, or to protect rights, safety, and the Service;
- in connection with a merger, acquisition, or transfer of assets, subject to appropriate safeguards.

We do not sell personal data. VulnCult does not send assessment target data to advertising or analytics platforms. Payment processing is handled by Paystack. Paystack receives the account email, name, plan, amount, currency, transaction reference and payment status needed to process the subscription; it does not receive report contents. See the [Subprocessors page](/legal/subprocessors) for how to request the current list.

To keep its vulnerability catalogue current, the Service downloads public vulnerability data from NVD, OSV, CISA KEV and FIRST EPSS. These are one-way downloads of public data: no customer, account or target data is sent to these sources, so they are not subprocessors.

## 6. International transfers

The Service may be hosted in a region selected for the service. If personal data is transferred across borders, we use appropriate safeguards required by law, such as standard contractual clauses, and apply additional measures where necessary. Hosting information is available from us.

## 7. Retention

We retain data only as long as needed for the purposes described:

- lead records: up to 24 months after the last interaction, unless a contract or legal requirement applies;
- assessment reports: reports saved to an account are kept until you delete them or close the account, up to the most recent 100 reports per account; reports from scans run without an account are deleted after 90 days;
- traffic analytics: 90 days, then deleted automatically;
- API request logs: 90 days; webhook delivery logs: 30 days;
- vulnerability exposure alerts: 12 months;
- security audit log: 13 months;
- raw payment-provider webhook payloads: 12 months, after which the payload is erased and only the event reference is kept;
- account records: for as long as the account is active and then as needed for contract, security, tax and legal records;
- billing and tax records: as required by applicable law;
- support and legal correspondence: up to 6 years where needed to establish or defend legal claims.

These periods are enforced by an automatic daily clean-up job.

Retention periods may be longer where required by law, a legal hold, or an active dispute. When data is no longer needed, we delete or aggregate it.

## 8. Security

We use access controls, bounded authorization, rate limits, secure headers, audit-friendly records, and data minimization. Administrative access is restricted. No method of transmission or storage is completely secure. Report a suspected incident to security@vulncult.com. See the [Security page](/legal/security).

## 9. Your rights

Depending on your location, you may have the right to access, correct, delete, restrict, or object to processing; to data portability; to withdraw consent; and to complain to a supervisory authority. To exercise a right, email privacy@vulncult.com. We may need to verify your identity and may retain information necessary for legal obligations.

If you are in the European Economic Area, United Kingdom, or Switzerland, you may also contact your local data-protection authority. We will respond within the period required by applicable law.

## 10. Children

The Service is not directed to children under 16, and we do not knowingly collect their personal data. If you believe a child has provided data, contact privacy@vulncult.com.

## 11. Automated decision-making and AI

We do not use personal data for solely automated decisions that produce legal or similarly significant effects. The assessment orchestrator, brief and change review apply deterministic, evidence-grounded rules to prioritize checks and remediation steps. They do not use customer data to train foundation models, and VulnCult does not call an external model provider to produce them.

If you connect a third-party AI client, such as Claude Code, to your account through an API key and the VulnCult MCP server, report data you request through that client is returned to the client and processed under that provider's terms. VulnCult does not operate that client or send reports to it automatically. Use a dedicated, least-privilege key and review the client provider's data-handling terms. VulnCult also operates a hosted MCP endpoint (`https://vulncult.fly.dev/mcp`). It authenticates each request with the customer's API key, runs on the same infrastructure as the Service, and applies the same data handling as the API: usage is recorded against the key and tools return the same compact outputs without raw evidence by default. It does not call a model provider. See the [AI and Orchestration Policy](/legal/ai-policy).

## 12. Changes

We may update this policy. The version and effective date appear at the top. Material changes will be communicated through the Service or by email where appropriate. Continued use after the effective date means the updated policy applies.

## 13. Contact

Privacy: privacy@vulncult.com  
Legal: legal@vulncult.com  
Security: security@vulncult.com

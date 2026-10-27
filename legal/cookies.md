# Cookie Policy

**Version:** 2026-10-23  
**Effective:** 23 October 2026

This policy explains the cookies and similar storage used by VulnCult.com. It should be read with the [Privacy Policy](/legal/privacy).

## 1. What cookies are

Cookies are small text files stored by your browser. Local storage is similar browser storage that is not sent with every request. We use cookies and local storage for security, remembering your choice, and, only with consent, aggregate product analytics.

## 2. Essential cookies

These are required for the Service to work securely. They do not require consent because they are strictly necessary.

| Name | Purpose | Set by | Lifetime |
| --- | --- | --- | --- |
| `vv_consent` | Remembers whether you accepted or rejected analytics. | VulnCult | 180 days |
| `sessionid` | Maintains an authenticated customer or administrator session. | Django | Up to 8 hours; session settings apply |
| `csrftoken` | Protects authenticated forms from cross-site request forgery. | Django | Up to 1 year, refreshed on use |

The session and CSRF cookies are set when you sign in to the account page or the admin interface. They are HttpOnly and SameSite where supported. Checkout redirects to Paystack, which may set its own cookies on its domain.

## 3. Analytics cookies

Analytics is off by default. If you select **Accept analytics**, we set the following first-party cookie:

| Name | Purpose | Set by | Lifetime |
| --- | --- | --- | --- |
| `vv_vid` | Random visitor identifier used to count unique visits without storing your IP address. | VulnCult | 1 year |

We also store your consent choice in browser local storage under `vulncult.consent.v1` so the banner does not appear on every page. When you start an assessment, we store a small report index in local storage under `vulncult.runs.v1` (target, date, profile, risk, finding count and report identifier) so **Scan history** works without an account. You can clear it from that page or by clearing browser storage; clearing it does not delete the assessment record. With consent, the server records page paths, product events, referrer host, user agent, status code, duration, and a salted hash of the visitor identifier. We do not store raw IP addresses in analytics.

If you select **Reject analytics**, we do not create `vv_vid` or record page analytics. We keep only the essential `vv_consent` choice. Rejecting does not prevent you from using the public site or submitting an assessment request.

## 4. Third-party cookies

The public site does not set advertising or cross-site tracking cookies. Payment and support providers may set cookies on their own domains when you visit them. Those providers' policies apply. VulnCult does not embed third-party analytics scripts.

## 5. Managing your choice

You can change your choice using **Cookie settings** in the footer or by clearing this site's cookies and local storage. You can also block or delete cookies in your browser. Blocking essential cookies may break account or administrator sign-in or stop the consent choice from being remembered.

## 6. Do Not Track and Global Privacy Control

The Service does not currently respond to browser Do Not Track signals because there is no consistent industry standard. Analytics is off until you affirmatively accept it. If you send a Global Privacy Control signal recognized by your browser, contact privacy@vulncult.com if you want to confirm or exercise your choices.

## 7. Changes and contact

We may update this policy when cookie use changes. The version and effective date appear above. Questions: privacy@vulncult.com.

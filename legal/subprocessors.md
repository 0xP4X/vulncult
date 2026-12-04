# Subprocessors

**Version:** 2026-10-23

VulnCult uses a limited set of service providers to operate the hosted Service. The current list, including provider roles, data categories, processing locations, and safeguards, is available from privacy@vulncult.com. Customers with a DPA may request it during onboarding.

The hosted Service uses infrastructure providers to run the application and database, and Paystack to process subscriptions and payments. Paystack receives account contact details, plan, amount, currency, transaction references and payment status; it does not receive assessment reports. VulnCult does not use third-party advertising, cross-site analytics, or model-training services. Public traffic analytics is first-party and opt-in.

To keep its vulnerability catalogue current, the Service downloads public vulnerability data from NVD, OSV, CISA KEV and FIRST EPSS. These are one-way downloads of public data: no customer, account or target data is sent to these sources, so they are not subprocessors.

## Changes

A third-party AI client that a customer chooses to connect through an API key or MCP is selected and controlled by that customer and is not a VulnCult subprocessor. VulnCult does not send report data to such a client automatically. The hosted MCP endpoint at `https://vulncult.fly.dev/mcp` is part of the Service: it uses the customer's API key and the same data handling as the API.

We will update this page and notify affected customers under the DPA before adding a subprocessor that processes customer personal data.

## Contact

privacy@vulncult.com

# API access

API keys are included with VulnCult Business and Enterprise subscriptions. The Free plan includes one limited scan per day and a report preview, but not API keys or full report exports.

| Capability | Free | Business | Enterprise |
| --- | --- | --- | --- |
| Report preview | Yes | Yes | Yes |
| Full findings, evidence and remediation | No | Yes | Yes |
| PDF and JSON exports | No | Yes | Yes |
| API access | No | 10,000 requests/month | Custom limit |
| Active API keys | 0 | Up to 5 | Up to 5 |

## Create an account and subscribe

1. Open the [account page](/account) and choose **Create account**.
2. Enter your name, email, company (optional) and a password of at least 12 characters.
3. Accept the Terms and Privacy Policy.
4. Open [pricing](/pricing), choose **Business** and complete checkout through Paystack.
5. Return to the account page and create your first API key after the subscription is active.

An account is not required to run a web assessment. It is required to save paid report access, manage a subscription and use API keys. If a checkout succeeds but the plan has not updated, refresh the account page after a few seconds while the Paystack webhook is processed.

After registration, open the verification link sent to your email. The signed-in account banner can resend it. Links are signed, expire after `VV_EMAIL_VERIFICATION_TIMEOUT` seconds, and become invalid if the account email changes. Set `VV_REQUIRE_VERIFIED_EMAIL=1` if key creation should require a verified address.

Forgot your password? Use **Forgot password?** on the sign-in page. The reset request always returns the same response, and an active account receives a single-use link that expires automatically. Ask an operator to set `VV_EMAIL_BACKEND`, `VV_EMAIL_HOST` and `VV_DEFAULT_FROM_EMAIL` if email does not arrive.

## Background assessments

Signed-in subscribers can queue assessments from **Account → New assessment**. The API returns `202` with a job ID, and the page polls `/api/account/assessments/<id>` for progress. Jobs are scoped to the authenticated account and require an active subscription. The worker uses the same scope checks, authorization attestation, concurrency limit and report-saving pipeline as synchronous scans. Operators can disable in-process workers with `VV_ASSESSMENT_AUTOSTART=0` and run `python3 manage.py process_assessment_jobs`; interrupted jobs are requeued after `VV_ASSESSMENT_JOB_TIMEOUT`.

## Create and use a key

1. In the account page, choose **Create** beside **API keys**.
2. Give the key a recognizable name, such as `ci-production`.
3. Copy the secret immediately. It is displayed once and cannot be recovered.
4. Store it in your secret manager or CI secret store. Do not commit it to source control or put it in a browser application.
5. Send it in the `Authorization` header:

```bash
export VULNCULT_API_KEY='vc_live_...'
curl -s https://vulncult.fly.dev/api/v1/usage \
  -H "Authorization: Bearer $VULNCULT_API_KEY"
```

If the account does not have an active subscription, key creation returns `403 subscription_required`. Existing keys also stop working when the subscription is inactive, expired or canceled.

## Scopes

Default keys have two scopes:

- `assess` — create assessments.
- `reports` — retrieve reports created by the same account.

A key cannot retrieve another account's reports. If a key is compromised, revoke it immediately and create a replacement.

## Limits

- Up to 5 active keys per account. Expired keys do not count toward the limit.
- Business: 10,000 API requests per calendar month per key.
- Enterprise: a contracted monthly limit, normally up to 50,000 requests per key.
- A short-window request limit protects the service.

Each key carries its own monthly counter. The account page and `/api/v1/usage` show current usage. Successful API responses, including `/api/v1/usage`, include `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `Cache-Control: no-store`. Quota resets at the start of the next calendar month, UTC. Contact support before a large assessment if you need a higher allowance.

## Subscription and cancellation

Business is billed monthly through Paystack. Prices and included limits are shown at checkout. The account page shows the current plan, renewal date, API usage and active keys.

Cancel from the account page. VulnCult asks Paystack to disable renewal; paid features, including API access, continue until the end of the paid period and then stop. A scheduled cancellation can be resumed from the account page before the period ends. Cancellation does not automatically refund fees already paid. Account deletion is blocked with `cancellation_unavailable` if an active Paystack subscription cannot be canceled first.

If a renewal payment fails, the subscription becomes `past_due` rather than immediately losing access. Paid features continue for the configured grace period (`VV_BILLING_GRACE_DAYS`, default `3`) from the paid period end. Payment management and cancellation remain available during and after grace so the account can be repaired or closed without leaving a Paystack subscription running. Starting a new checkout is blocked with `past_due` until the existing subscription is resolved.

If automatic cancellation is unavailable because Paystack has not supplied the required subscription token, the account page reports that cancellation needs support. Contact [security@vulncult.com](mailto:security@vulncult.com).

## MCP and Claude Code

The same API key powers the hosted MCP endpoint, the local MCP server and the
Claude Code plugin. The hosted service exposes Streamable HTTP MCP at
`https://vulncult.fly.dev/mcp`:

```bash
claude mcp add --transport http vulncult https://vulncult.fly.dev/mcp \
  --header "Authorization: Bearer $VULNCULT_API_KEY"
```

`vulncult mcp setup` prints the same command. To run the server locally over
stdio instead, install the MCP SDK and launch the plugin from the repository:

```bash
python3 -m pip install -r claude-plugin/server/requirements.txt
claude --plugin-dir /absolute/path/to/vulncult/claude-plugin
```

Use the base URL of the VulnCult instance, such as `https://vulncult.fly.dev`
or `http://127.0.0.1:8099` for a local one, and a key with `assess` and
`reports` scopes. The plugin provides `/vulncult:status`, `/vulncult:assess`,
`/vulncult:triage`, `/vulncult:verify-fix`, `/vulncult:proof` and
`/vulncult:compliance`, and MCP tools for scans, grades, briefs, comparisons,
signed proof, advisories, exposure and usage. Scans require explicit
authorization and an authorization reference.

Both transports send compact deterministic output, not raw response evidence.
Self-hosted deployments enable the Streamable HTTP endpoint with
`VV_MCP_REMOTE=1`; terminate TLS in front of the service. See
[AI and MCP integration](06-AI-AND-MCP.md) for setup and the security model.

## Key lifecycle

- **Create** a new key when you need a separate integration or environment.
- **Name** keys by system and environment so revocation is predictable.
- **Rotate** by creating a replacement, deploying it, then revoking the old key.
- **Expire** keys by setting `expires_in_days` (1-365) when creating them through the account API.
- **Revoke** immediately if a key leaks, a device is lost or access should end.

Revocation is immediate. The key can no longer make API calls. Reports remain scoped to the owning account: another account cannot retrieve them, and anonymous/unowned reports are preview-only. Signed-in report links are handled by the web session, not by the API key.

## Error handling

| Status | Action |
| --- | --- |
| `401` | Check the key, confirm it is active and retry with a new key if needed. |
| `403` | The key lacks the required scope, or the account has no active subscription (`subscription_required`). |
| `404` | The report does not belong to this account, is unowned, or does not exist. |
| `429` | Back off, respect `Retry-After`, and review monthly usage. |
| `5xx` | Retry with bounded exponential backoff; do not retry a failed authorization. |

## Support

For account or key issues, contact support at [security@vulncult.com](mailto:security@vulncult.com). For assessment questions, include the report ID and the target hostname in your message. Do not send API keys in support email.

# AI and Orchestration Policy

**Version:** 2026-10-23

VulnCult uses automation to orchestrate authorized security checks. It is not a chatbot, a vulnerability generator, or an autonomous exploitation agent. This policy explains the boundary.

## 1. What the orchestrator does

The orchestrator is a deterministic, evidence-grounded decision layer. It:

- reads the requested scope, profile, and module catalog;
- checks what was actually run and what was skipped;
- ranks remediation actions from recorded findings and their severity;
- identifies coverage gaps and the next safe check;
- computes an evidence digest for each recommended action; and
- returns a reviewable plan with explicit limitations.

It does not invent findings, scan outside the authorized scope, execute exploit payloads, or make changes to a target.

## 2. Where AI belongs

The best use of AI in this product is decision support under constraints, not content generation. The intended model-assisted layer, when enabled, may:

- produce a plain-language explanation grounded only in the report's evidence;
- suggest a remediation sequence using a fixed policy and approved references;
- summarize a change between two reports; and
- help our team triage large queues.

It must not:

- receive credentials or unnecessary customer data;
- call scanning tools without human approval;
- decide scope or authorization;
- fabricate evidence, CVEs, exploitability, or business metrics;
- train a foundation model on customer data; or
- produce weaponized exploit code.

## 3. Current implementation status

VulnCult uses a deterministic orchestrator, assessment brief and change review. No external model provider is required for the Service to work, and VulnCult does not call a model provider to produce these outputs. If we enable a server-side model-assisted explanation layer in the future, this policy and the subprocessor list will be updated before activation.

### 3.1 Client-side AI and MCP integrations

A customer may choose to connect an AI client, such as Claude Code, to the Service through an API key and the VulnCult MCP server. In that case:

- the customer controls the client, the key, the scope and the prompts;
- report data the customer requests through a tool is returned to that client and is processed under the client provider's terms;
- VulnCult does not automatically send reports to the client and does not operate the client provider;
- the customer should use a dedicated, least-privilege key and should revoke it when the engagement ends; and
- the MCP integration omits raw evidence by default, returning summaries, metadata and evidence digests.

A third-party AI client selected by a customer is not a VulnCult subprocessor.

VulnCult also operates a hosted MCP endpoint (`https://vulncult.fly.dev/mcp`). It authenticates each request with the customer's API key, runs on the same infrastructure as the Service, and applies the same data handling as the API: usage is recorded against the key and tools return the same compact outputs without raw evidence by default. It does not call a model provider.

## 4. Human oversight

A qualified human remains responsible for interpreting reports, validating findings, deciding whether to act, and communicating with the target owner. Automated results are not a substitute for professional judgment. Destructive or high-impact actions are outside the Service and are not delegated to automation.

## 5. Data handling

Assessment data is processed under the [Privacy Policy](/legal/privacy) and applicable DPA. Analytics is opt-in. Model prompts, if a server-side model layer is enabled, must be minimized, logged appropriately, and excluded from training. Customer data is not sold. Customers remain responsible for the data they choose to send to their own AI client.

## 6. Transparency and limits

Every orchestration plan identifies its mode, version, evidence sources, and gaps. A plan may be incomplete when a module failed or a target was unreachable. We label that state rather than hiding it. We describe these capabilities plainly and do not present automation as autonomous testing.

## 7. Contact

Questions about orchestration or AI use: security@vulncult.com or legal@vulncult.com.

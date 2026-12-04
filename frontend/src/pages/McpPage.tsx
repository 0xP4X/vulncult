import { useState } from 'react';
import { Container } from '../components/ui/Container';
import { ButtonLink } from '../components/ui/Button';
import { CodeBlock } from '../components/ui/CodeBlock';
import { TerminalWindow, type TerminalLine } from '../components/ui/TerminalWindow';
import { cn } from '../lib/utils';

const tools = [
  { name: 'list_modules', purpose: 'Read the module catalog and profiles.' },
  { name: 'scan_target', purpose: 'Run an authorized assessment.' },
  { name: 'list_scans', purpose: 'List saved reports with pagination.' },
  { name: 'get_scan', purpose: 'Read a compact report without raw evidence.' },
  { name: 'check_exposure', purpose: 'Which of your sites may be affected by a CVE (version-based).' },
  { name: 'get_assessment_brief', purpose: 'Read the deterministic brief for a run.' },
  { name: 'compare_scans', purpose: 'Compare two runs for the same target.' },
  { name: 'search_advisories', purpose: 'Search the advisory catalog.' },
  { name: 'get_advisory', purpose: 'Read one advisory record.' },
  { name: 'get_usage', purpose: 'Check key scope and monthly usage.' },
  { name: 'security_status', purpose: 'Every assessed site with its grade and trend.' },
  { name: 'target_history', purpose: 'Every saved scan of one host with its grade.' },
  { name: 'get_proof', purpose: 'The signed ledger receipt for a run, verified locally.' },
  { name: 'share_proof', purpose: 'Create a public proof link for a run.' },
  { name: 'verify_receipt', purpose: 'Verify any receipt against the public ledger.' },
  { name: 'compliance_status', purpose: 'Compliance coverage for your organization.' },
];

const transcript: TerminalLine[] = [
  { kind: 'user', text: 'Did last night’s deploy change anything on app.example.com?' },
  { kind: 'tool', text: 'vulncult.compare_scans(current_run_id="r_8f21", base_run_id="r_7c02")' },
  { kind: 'muted', text: '  resolved 1 · new 1 · regressed 0 · unchanged 24' },
  { kind: 'tool', text: 'vulncult.get_assessment_brief(run_id="r_8f21")' },
  { kind: 'muted', text: '  new: content-security-policy missing (medium, confidence high)' },
  { kind: 'reply', text: 'One new finding: the deploy dropped the Content-Security-Policy header.' },
  { kind: 'reply', text: 'The earlier TLS 1.0 issue is resolved. Nothing regressed.' },
];

const reachesModel = [
  'Findings with severity, confidence and limits',
  'Deterministic briefs and run comparisons',
  'Module catalog, advisories and key usage',
];
const staysOnServer = [
  'Raw response bodies, headers and cookies',
  'Your API key secret (sent only to VulnCult)',
  'Anything outside the key’s assess and reports scopes',
];

const setups = {
  hosted: {
    label: 'Hosted (HTTP)',
    intro: 'Connect Claude Code to the hosted VulnCult MCP endpoint with your API key.',
    blocks: [
      {
        label: 'Connect',
        code: `claude mcp add --transport http vulncult https://vulncult.fly.dev/mcp \\
  --header "Authorization: Bearer $VULNCULT_API_KEY"`,
      },
    ],
    note: 'Use a key with the assess and reports scopes and an active subscription. The key is checked on every request. vulncult mcp setup prints the same command.',
  },
  local: {
    label: 'Local (stdio)',
    intro: 'Run the MCP server next to Claude Code against your VulnCult instance.',
    blocks: [
      {
        label: 'Install and run',
        code: `python3 -m pip install -r claude-plugin/server/requirements.txt
export VULNCULT_API_URL="https://vulncult.fly.dev"
export VULNCULT_API_KEY="vc_live_your_key"
python3 mcp_server/server.py`,
      },
      {
        label: 'Add to Claude Code',
        code: `claude mcp add vulncult \\
  --env VULNCULT_API_URL=https://vulncult.fly.dev \\
  --env VULNCULT_API_KEY=vc_live_your_key \\
  -- python3 /absolute/path/to/vulncult/mcp_server/server.py`,
      },
    ],
    note: 'Use a key with the assess and reports scopes and an active subscription. The Claude Code plugin is also available with claude --plugin-dir ./claude-plugin.',
  },
} as const;

type SetupKey = keyof typeof setups;

export function McpPage() {
  const [setup, setSetup] = useState<SetupKey>('hosted');
  const active = setups[setup];

  return (
    <>
      <section className="border-b border-line bg-surface">
        <Container className="grid gap-10 py-10 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)] lg:items-center lg:py-14">
          <div>
            <p className="text-[0.75rem] font-semibold text-muted">AI and MCP</p>
            <h1 className="mt-3 max-w-xl text-balance font-display text-[1.75rem] font-semibold leading-[1.15] text-ink sm:text-[2.1rem]">
              Ask Claude about your security posture. It answers from recorded evidence.
            </h1>
            <p className="mt-3 max-w-lg text-[0.92rem] leading-6 text-muted">
              The VulnCult MCP server gives Claude Code and other MCP clients scoped access to your assessments,
              briefs and advisories. The scanner stays the source of truth.
            </p>
            <div className="mt-6 flex flex-wrap gap-2.5">
              <ButtonLink to="/account/api">Create an API key</ButtonLink>
              <ButtonLink to="/docs/ai-and-mcp" variant="secondary">
                Read the guide
              </ButtonLink>
            </div>
          </div>
          <TerminalWindow title="claude — app.example.com" lines={transcript} />
        </Container>
      </section>

      <section className="py-10 sm:py-12">
        <Container className="max-w-5xl">
          <h2 className="text-[1.15rem] font-semibold text-ink">What the model can see</h2>
          <p className="mt-1.5 max-w-2xl text-[0.85rem] leading-6 text-muted">
            MCP exposes recorded outputs only. The model reasons over findings; it never receives the raw traffic
            behind them.
          </p>
          <div className="mt-6 grid gap-px overflow-hidden rounded-md border border-line bg-line md:grid-cols-2">
            <BoundaryColumn title="Reaches the model" items={reachesModel} tone="pass" />
            <BoundaryColumn title="Stays on the server" items={staysOnServer} tone="held" />
          </div>
        </Container>
      </section>

      <section className="border-y border-line bg-surface py-10 sm:py-12">
        <Container className="max-w-5xl">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 className="text-[1.15rem] font-semibold text-ink">Tools</h2>
            <span className="text-[0.75rem] text-muted">{tools.length} tools</span>
          </div>
          <dl className="mt-5 grid gap-x-8 gap-y-3 sm:grid-cols-2 lg:grid-cols-3">
            {tools.map((tool) => (
              <div key={tool.name} className="border-t border-line pt-3">
                <dt className="font-mono text-[0.8rem] text-ink">{tool.name}</dt>
                <dd className="mt-0.5 text-[0.78rem] leading-5 text-muted">{tool.purpose}</dd>
              </div>
            ))}
          </dl>
        </Container>
      </section>

      <section className="py-10 sm:py-12">
        <Container className="max-w-5xl">
          <h2 className="text-[1.15rem] font-semibold text-ink">Set up</h2>
          <div role="tablist" aria-label="Transport" className="mt-4 inline-flex rounded-sm border border-line bg-surface-soft/60 p-1">
            {(Object.keys(setups) as SetupKey[]).map((key) => (
              <button
                key={key}
                role="tab"
                type="button"
                aria-selected={setup === key}
                onClick={() => setSetup(key)}
                className={cn(
                  'h-8 rounded-[3px] px-3.5 text-[0.8rem] font-semibold transition-colors',
                  setup === key ? 'bg-surface text-ink shadow-soft' : 'text-muted hover:text-ink',
                )}
              >
                {setups[key].label}
              </button>
            ))}
          </div>
          <div role="tabpanel">
            <p className="mt-4 text-[0.85rem] text-muted">{active.intro}</p>
            <div className="mt-4 grid gap-4 lg:grid-cols-2">
              {active.blocks.map((block) => (
                <CodeBlock key={block.label} label={block.label} code={block.code} />
              ))}
            </div>
            <p className="mt-3 text-[0.78rem] leading-5 text-muted">{active.note}</p>
          </div>
        </Container>
      </section>
    </>
  );
}

function BoundaryColumn({ title, items, tone }: { title: string; items: string[]; tone: 'pass' | 'held' }) {
  return (
    <div className="bg-surface p-5">
      <p className="flex items-center gap-2 text-[0.85rem] font-semibold text-ink">
        <span
          className="flex size-5 items-center justify-center rounded-full"
          style={{ background: tone === 'pass' ? 'var(--brand-100)' : 'var(--surface-soft)' }}
          aria-hidden="true"
        >
          <svg viewBox="0 0 12 12" className="size-3" fill="none" strokeWidth="1.5" strokeLinecap="round">
            {tone === 'pass' ? (
              <path d="M2 6h7M6.5 3.5L9 6l-2.5 2.5" stroke="var(--brand-600)" />
            ) : (
              <>
                <rect x="2.5" y="5" width="7" height="5" rx="1" stroke="var(--muted)" />
                <path d="M4 5V3.8a2 2 0 0 1 4 0V5" stroke="var(--muted)" />
              </>
            )}
          </svg>
        </span>
        {title}
      </p>
      <ul className="mt-3 space-y-2 text-[0.8rem] leading-5 text-muted">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </div>
  );
}

import { Link } from 'react-router-dom';
import { ArrowRight, BookOpen, Plug, ShieldCheck, Terminal } from '@phosphor-icons/react';
import { Container } from '../components/ui/Container';
import { PageHero } from '../components/ui/PageHero';
import { SectionHeading } from '../components/ui/SectionHeading';
import { ButtonLink } from '../components/ui/Button';

const tools = [
  { name: 'list_modules', purpose: 'Read the module catalog and profiles.' },
  { name: 'scan_target', purpose: 'Run an authorized assessment.' },
  { name: 'list_scans', purpose: 'List saved reports with pagination.' },
  { name: 'get_scan', purpose: 'Read a compact report without raw evidence.' },
  { name: 'get_assessment_brief', purpose: 'Read the deterministic brief for a run.' },
  { name: 'compare_scans', purpose: 'Compare two runs for the same target.' },
  { name: 'search_advisories', purpose: 'Search the local advisory catalog.' },
  { name: 'get_advisory', purpose: 'Read one advisory record.' },
  { name: 'get_usage', purpose: 'Check key scope and monthly usage.' },
];

function CodeBlock({ label, children }: { label: string; children: string }) {
  return (
    <div className="overflow-hidden rounded-md border border-line bg-surface">
      <div className="flex items-center gap-2 border-b border-line px-4 py-2.5 text-[0.72rem] font-semibold tracking-[0.04em] text-muted">
        <Terminal className="h-3.5 w-3.5" />
        {label}
      </div>
      <pre className="overflow-auto p-4 text-[0.8rem] leading-6 text-ink">
        <code className="font-mono">{children}</code>
      </pre>
    </div>
  );
}

export function McpPage() {
  return (
    <>
      <PageHero
        eyebrow="AI and MCP"
        title="Model Context Protocol"
        description="Connect an MCP client like Claude Code to VulnCult and read deterministic scan results, advisories, and assessment briefs through a scoped API key."
      >
        <div className="flex flex-wrap gap-3">
          <ButtonLink to="/account/api">
            Create an API key
            <ArrowRight className="h-4 w-4" />
          </ButtonLink>
          <ButtonLink to="/docs/ai-and-mcp" variant="secondary">
            <BookOpen className="h-4 w-4" />
            Read the guide
          </ButtonLink>
        </div>
      </PageHero>

      <section className="py-14 sm:py-16">
        <Container>
          <SectionHeading
            align="left"
            eyebrow="Overview"
            title="Deterministic by design"
            description="The scanner is the source of truth. MCP exposes only recorded outputs with no raw evidence passed to the model."
          />
          <ul className="grid gap-3 sm:grid-cols-2">
            {[
              'Scoped API keys with assess and reports permissions',
              'Works over stdio or Streamable HTTP',
              'No raw response bodies, headers, or cookies',
              'Authorization required before any scan',
            ].map((item) => (
              <li
                key={item}
                className="flex items-center gap-2.5 rounded-md border border-line bg-surface px-4 py-3 text-[0.85rem] text-ink shadow-soft"
              >
                <ShieldCheck className="h-4 w-4 shrink-0 text-brand-500" />
                {item}
              </li>
            ))}
          </ul>
        </Container>
      </section>

      <section className="border-y border-line bg-surface py-14 sm:py-16">
        <Container>
          <SectionHeading
            eyebrow="Tools"
            title="Available MCP tools"
            description="Compact tools for listing modules, scanning, reading reports, briefs, comparisons, advisories, and usage."
          />
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {tools.map((tool) => (
              <div
                key={tool.name}
                className="rounded-md border border-line bg-canvas p-4 shadow-soft"
              >
                <p className="font-mono text-[0.8rem] font-medium text-ink">{tool.name}</p>
                <p className="mt-1.5 text-[0.8rem] leading-6 text-muted">{tool.purpose}</p>
              </div>
            ))}
          </div>
        </Container>
      </section>

      <section className="py-14 sm:py-16">
        <Container>
          <SectionHeading
            align="left"
            eyebrow="Setup"
            title="Local server"
            description="Run the MCP server against your VulnCult instance."
          />
          <div className="grid gap-6 lg:grid-cols-2">
            <CodeBlock label="Install and run">
              {`python3 -m pip install -r claude-plugin/server/requirements.txt

export VULNCULT_API_URL="http://127.0.0.1:8099"
export VULNCULT_API_KEY="vc_live_your_key"
python3 mcp_server/server.py`}
            </CodeBlock>
            <CodeBlock label="Add to Claude Code">
              {`claude mcp add vulncult \\
  --env VULNCULT_API_URL=http://127.0.0.1:8099 \\
  --env VULNCULT_API_KEY=vc_live_your_key \\
  -- python3 /absolute/path/to/vulncult/mcp_server/server.py`}
            </CodeBlock>
          </div>
          <p className="mt-4 text-[0.82rem] text-muted">
            Use a key with <span className="font-mono">assess</span> and{' '}
            <span className="font-mono">reports</span> scopes and an active subscription. The Claude Code plugin is
            available via <span className="font-mono">claude --plugin-dir ./claude-plugin</span>.
          </p>
        </Container>
      </section>

      <section className="border-y border-line bg-surface py-14 sm:py-16">
        <Container>
          <SectionHeading
            align="left"
            eyebrow="Remote"
            title="Streamable HTTP"
            description="Expose the same tools over HTTP with bearer auth."
          />
          <div className="grid gap-6 lg:grid-cols-2">
            <CodeBlock label="Enable on the service">
              {`VV_MCP_REMOTE=1 \\
VV_MCP_HOST=mcp.example.com \\
VV_MCP_API_URL=http://127.0.0.1:8099 \\
python3 -m uvicorn server.asgi:application --host 127.0.0.1 --port 8099`}
            </CodeBlock>
            <CodeBlock label="Connect">
              {`claude mcp add --transport http vulncult \\
  https://mcp.example.com/mcp \\
  --header "Authorization: Bearer $VULNCULT_API_KEY"`}
            </CodeBlock>
          </div>
          <p className="mt-4 text-[0.82rem] text-muted">
            Terminate TLS at the proxy. Keys are validated on every request.
          </p>
        </Container>
      </section>

      <section className="py-14 sm:py-16">
        <Container>
          <div className="flex flex-col items-start justify-between gap-4 rounded-md border border-line bg-surface p-6 shadow-soft sm:flex-row sm:items-center">
            <div>
              <h3 className="flex items-center gap-2 font-display text-lg font-bold tracking-tight text-ink">
                <Plug className="h-4 w-4" />
                Get started
              </h3>
              <p className="mt-1 text-[0.85rem] text-muted">
                Manage keys in your account and read the full AI &amp; MCP guide.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <ButtonLink to="/account/api" size="sm">
                API keys
                <ArrowRight className="h-4 w-4" />
              </ButtonLink>
              <ButtonLink to="/docs" variant="secondary" size="sm">
                Documentation
              </ButtonLink>
            </div>
          </div>
        </Container>
      </section>
    </>
  );
}

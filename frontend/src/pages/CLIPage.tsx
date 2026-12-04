import { Link } from 'react-router-dom';
import { Container } from '../components/ui/Container';
import { ButtonAnchor, ButtonLink } from '../components/ui/Button';
import { CopyButton } from '../components/ui/CopyButton';
import { TerminalWindow, type TerminalLine } from '../components/ui/TerminalWindow';

const REPO = 'https://github.com/0xP4X/vulncult';
const INSTALL = 'git clone https://github.com/0xP4X/vulncult && cd vulncult && cargo install --path crates/vulncult-cli --locked';

const session: TerminalLine[] = [
  { kind: 'command', text: 'vulncult login' },
  { kind: 'ok', text: 'Signed in with API key vc_live_••••3f2a' },
  { kind: 'command', text: 'vulncult scan https://app.example.com --auth-ref TICKET-42' },
  { kind: 'output', text: 'Assessing app.example.com (profile full)…' },
  { kind: 'warn', text: 'Grade B · 84/100 · 2 medium, 3 low findings' },
  { kind: 'muted', text: 'Report: https://vulncult.fly.dev/runs/abc123' },
  { kind: 'command', text: 'vulncult scan ./src' },
  { kind: 'output', text: 'Local code scan: 1 high, 2 low (nothing uploaded)' },
];

const steps = [
  { title: 'Install', body: 'Build from source with Rust using the command above.' },
  { title: 'Sign in', body: 'Create an API key in your account, then run', code: 'vulncult login' },
  { title: 'Scan', body: 'Assess a site you are authorized to test:', code: 'vulncult scan https://your-site --auth-ref TICKET-42' },
  { title: 'Review', body: 'See grades, changes and signed proof in the terminal:', code: 'vulncult status' },
];

export function CLIPage() {
  return (
    <>
      <section className="border-b border-line bg-surface">
        <Container className="grid gap-10 py-10 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.05fr)] lg:items-center lg:py-14">
          <div>
            <p className="text-[0.75rem] font-semibold text-muted">VulnCult CLI</p>
            <h1 className="mt-3 max-w-xl text-balance font-display text-[1.75rem] font-semibold leading-[1.15] text-ink sm:text-[2.1rem]">
              Your VulnCult account in the terminal.
            </h1>
            <p className="mt-3 max-w-lg text-[0.92rem] leading-6 text-muted">
              Assess sites, read grades and changes, fetch signed proof and check advisories from one binary. Local
              code scans run on your machine and are not uploaded.
            </p>
            <div className="mt-6 flex flex-wrap gap-2.5">
              <ButtonLink to="/docs/cli-reference">Read the CLI reference</ButtonLink>
              <ButtonAnchor href={REPO} variant="secondary" target="_blank" rel="noopener noreferrer">
                View source on GitHub
              </ButtonAnchor>
            </div>
          </div>
          <TerminalWindow title="~/my-app" lines={session} />
        </Container>
      </section>

      <section id="install" className="scroll-mt-24 py-10 sm:py-12">
        <Container className="max-w-4xl">
          <h2 className="text-[1.15rem] font-semibold text-ink">Install</h2>
          <p className="mt-1.5 text-[0.85rem] text-muted">Builds from source with Rust. Works on Linux, macOS and Windows.</p>

          <div className="mt-5 rounded-md border border-line bg-surface p-4">
            <div className="flex items-start gap-3">
              <code className="block min-w-0 flex-1 break-all rounded-sm bg-surface-soft px-3 py-2.5 font-mono text-[0.78rem] leading-6 text-ink">
                {INSTALL}
              </code>
              <CopyButton text={INSTALL} className="mt-1.5" />
            </div>
          </div>
        </Container>
      </section>

      <section id="quickstart" className="scroll-mt-24 border-y border-line bg-surface py-10 sm:py-12">
        <Container className="max-w-4xl">
          <h2 className="text-[1.15rem] font-semibold text-ink">From install to first report</h2>
          <ol className="mt-6 grid gap-px overflow-hidden rounded-md border border-line bg-line sm:grid-cols-2 lg:grid-cols-4">
            {steps.map((step, index) => (
              <li key={step.title} className="bg-surface p-5">
                <span className="flex size-6 items-center justify-center rounded-full border border-line-strong text-[0.72rem] font-semibold text-muted-strong">
                  {index + 1}
                </span>
                <h3 className="mt-3 text-[0.9rem] font-semibold text-ink">{step.title}</h3>
                <p className="mt-1 text-[0.78rem] leading-5 text-muted">{step.body}</p>
                {step.code ? (
                  <code className="mt-2 inline-block rounded-sm bg-surface-soft px-2 py-1 font-mono text-[0.72rem] text-ink">{step.code}</code>
                ) : null}
              </li>
            ))}
          </ol>
          <div className="mt-6 flex flex-wrap items-center gap-3">
            <ButtonLink to="/account/api">Create an API key</ButtonLink>
            <Link to="/docs/cli-reference" className="text-[0.8rem] font-semibold text-brand-600 hover:underline dark:text-brand-400">
              Read the CLI reference
            </Link>
          </div>
        </Container>
      </section>
    </>
  );
}

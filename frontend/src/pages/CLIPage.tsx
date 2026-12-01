import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Container } from '../components/ui/Container';
import { ButtonAnchor, ButtonLink } from '../components/ui/Button';
import { CopyButton } from '../components/ui/CopyButton';
import { TerminalWindow, type TerminalLine } from '../components/ui/TerminalWindow';
import { cn } from '../lib/utils';

const RELEASES = 'https://github.com/vulncult/vulncult/releases/latest';
const REPO = 'https://github.com/vulncult/vulncult';

type Platform = 'linux' | 'windows' | 'cargo';

const installCommands: Record<Platform, { label: string; cmd: string; note: string }> = {
  linux: {
    label: 'Linux',
    cmd: 'curl -L -o vulncult https://github.com/vulncult/vulncult/releases/latest/download/vulncult-linux-amd64 && chmod +x vulncult && sudo mv vulncult /usr/local/bin/',
    note: 'x86-64 binary, installed to /usr/local/bin.',
  },
  windows: {
    label: 'Windows',
    cmd: 'scoop bucket add vulncult https://github.com/vulncult/scoop-bucket && scoop install vulncult',
    note: 'Installs through Scoop and keeps the CLI on your PATH.',
  },
  cargo: {
    label: 'Cargo',
    cmd: 'cargo install --git https://github.com/vulncult/vulncult --locked vulncult-cli',
    note: 'Builds from source with the Rust toolchain. Works on any platform Rust supports.',
  },
};

function detectPlatform(): Platform {
  if (typeof navigator === 'undefined') return 'linux';
  return /win/i.test(navigator.userAgent) && !/darwin|mac/i.test(navigator.userAgent) ? 'windows' : 'linux';
}

const session: TerminalLine[] = [
  { kind: 'command', text: 'vulncult auth login' },
  { kind: 'ok', text: 'Signed in with API key vc_live_••••3f2a' },
  { kind: 'command', text: 'vulncult scan ./my-app --push' },
  { kind: 'output', text: '[1/5] Discovering files…   247 files' },
  { kind: 'output', text: '[2/5] Parsing source…       1.2s' },
  { kind: 'output', text: '[3/5] Running modules…      4.3s' },
  { kind: 'output', text: '[4/5] Analyzing findings…   0.8s' },
  { kind: 'output', text: '[5/5] Pushing to account…   done' },
  { kind: 'warn', text: 'Findings: 3 medium, 2 low, 4 info' },
  { kind: 'muted', text: 'Report: https://vulncult.com/runs/abc123' },
];

const steps = [
  { title: 'Install', body: 'Pick your platform above and run the command.' },
  { title: 'Sign in', body: 'Create an API key in your account, then run', code: 'vulncult auth login' },
  { title: 'Scan', body: 'Point it at a project directory:', code: 'vulncult scan ./your-project' },
  { title: 'Review', body: 'Read results in the terminal, or add --push to save the report to your account.', code: '--push' },
];

export function CLIPage() {
  const [platform, setPlatform] = useState<Platform>(detectPlatform);
  const install = installCommands[platform];

  return (
    <>
      <section className="border-b border-line bg-surface">
        <Container className="grid gap-10 py-10 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.05fr)] lg:items-center lg:py-14">
          <div>
            <p className="text-[0.75rem] font-semibold text-muted">VulnCult CLI, v0.1.0</p>
            <h1 className="mt-3 max-w-xl text-balance font-display text-[1.75rem] font-semibold leading-[1.15] text-ink sm:text-[2.1rem]">
              Scan your source code without it leaving your machine.
            </h1>
            <p className="mt-3 max-w-lg text-[0.92rem] leading-6 text-muted">
              A single binary that runs static analysis locally with full source context, then optionally saves the
              report to your VulnCult account.
            </p>
            <div className="mt-6 flex flex-wrap gap-2.5">
              <ButtonAnchor href={RELEASES} target="_blank" rel="noopener noreferrer">
                Download latest release
              </ButtonAnchor>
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
          <p className="mt-1.5 text-[0.85rem] text-muted">One binary, no runtime dependencies.</p>

          <div className="mt-5 overflow-hidden rounded-md border border-line bg-surface">
            <div role="tablist" aria-label="Platform" className="flex border-b border-line bg-surface-soft/50 px-2">
              {(Object.keys(installCommands) as Platform[]).map((key) => (
                <button
                  key={key}
                  role="tab"
                  type="button"
                  aria-selected={platform === key}
                  onClick={() => setPlatform(key)}
                  className={cn(
                    '-mb-px border-b-2 px-3.5 py-2.5 text-[0.8rem] font-semibold transition-colors',
                    platform === key ? 'border-brand-500 text-ink' : 'border-transparent text-muted hover:text-ink',
                  )}
                >
                  {installCommands[key].label}
                </button>
              ))}
            </div>
            <div role="tabpanel" className="p-4">
              <div className="flex items-start gap-3">
                <code className="block min-w-0 flex-1 break-all rounded-sm bg-surface-soft px-3 py-2.5 font-mono text-[0.78rem] leading-6 text-ink">
                  {install.cmd}
                </code>
                <CopyButton text={install.cmd} className="mt-1.5" />
              </div>
              <p className="mt-2.5 text-[0.75rem] text-muted">{install.note}</p>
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

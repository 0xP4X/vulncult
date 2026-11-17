import { Link } from 'react-router-dom';
import {
  ArrowRight,
  BookOpen,
  CheckCircle,
  Code,
  Copy,
  DownloadSimple,
  GithubLogo,
  Key,
  LinuxLogo,
  Terminal,
  WindowsLogo,
} from '@phosphor-icons/react';
import { Container } from '../components/ui/Container';
import { SectionHeading } from '../components/ui/SectionHeading';
import { PageHero } from '../components/ui/PageHero';
import { ButtonLink, ButtonAnchor } from '../components/ui/Button';

const installCommands = [
  { label: 'Cargo', cmd: 'cargo install --git https://github.com/vulncult/vulncult --locked vulncult-cli', icon: Terminal },
  { label: 'Linux', cmd: 'curl -L -o vulncult https://github.com/vulncult/vulncult/releases/latest/download/vulncult-linux-amd64 && chmod +x vulncult && sudo mv vulncult /usr/local/bin/', icon: LinuxLogo },
  { label: 'Windows', cmd: 'scoop bucket add vulncult https://github.com/vulncult/scoop-bucket && scoop install vulncult', icon: WindowsLogo },
];

const quickStartSteps = [
  { icon: DownloadSimple, title: 'Install', text: 'Pick your platform and run the command.' },
  { icon: Key, title: 'Authenticate', text: 'Run `vulncult auth login` with your API key.' },
  { icon: Terminal, title: 'Scan', text: 'Run `vulncult scan ./your-project`.' },
  { icon: ArrowRight, title: 'Review', text: 'View locally or push with `--push`.' },
];

export function CLIPage() {
  return (
    <>
      {/* Hero */}
      <section id="cli" className="scroll-mt-24 border-b border-line bg-surface">
        <Container className="grid gap-8 lg:grid-cols-[1.04fr_0.96fr] lg:items-center lg:gap-10 lg:py-12 py-10">
          <div>
            <PageHero
              eyebrow="CLI v0.1.0"
              title="Local SAST scanner for your codebase."
              description="Run security scans locally with full source context. Your code never leaves your machine."
            />
            <div className="flex flex-wrap gap-3 mt-6">
              <ButtonAnchor
                href="https://github.com/vulncult/vulncult/releases/latest"
                variant="primary"
                size="lg"
                target="_blank"
                rel="noopener noreferrer"
              >
                <DownloadSimple className="h-5 w-5" />
                Download
                <ArrowRight className="h-4 w-4" />
              </ButtonAnchor>
              <ButtonAnchor
                href="https://github.com/vulncult/vulncult"
                variant="secondary"
                size="lg"
                target="_blank"
                rel="noopener noreferrer"
              >
                <GithubLogo className="h-5 w-5" />
                GitHub
              </ButtonAnchor>
            </div>
          </div>

          <div>
            <div className="rounded-xl border border-line bg-surface/50 p-6 lg:p-8 overflow-hidden">
              <div className="flex items-center gap-3 mb-4 text-xs text-muted">
                <span className="flex items-center gap-1.5 px-2 py-1 bg-surface-soft rounded">
                  <span className="w-2 h-2 rounded-full bg-severity-critical" />
                  <span className="w-2 h-2 rounded-full bg-severity-medium" />
                  <span className="w-2 h-2 rounded-full bg-severity-low" />
                </span>
                <span className="font-mono">vulncult scan ./my-project --push</span>
              </div>
              <pre className="font-mono text-sm text-ink/90 leading-relaxed overflow-x-auto"><code>{`$ vulncult scan ./my-app --push --format sarif
[1/5] Discovering files... 247 files
[2/5] Parsing source... 1.2s
[3/5] Running 27 modules... 4.3s
[4/5] Analyzing findings... 0.8s
[5/5] Pushing to account... done

Findings: 3 medium, 2 low, 4 info
Pushed to: https://vulncult.fly.dev/runs/abc123`}</code></pre>
            </div>
          </div>
        </Container>
      </section>

      {/* Install */}
      <section className="border-b border-line bg-surface py-10 sm:py-12">
        <Container>
          <SectionHeading
            align="center"
            eyebrow="Installation"
            title="Install the CLI"
            description="Single binary. No dependencies. Runs everywhere."
          />
          <div className="mt-8 overflow-x-auto">
            <table className="w-full min-w-[720px] text-left" role="table">
              <thead>
                <tr className="border-b border-line">
                  <th className="pb-3 pr-4 text-[0.68rem] font-bold tracking-[0.04em] text-muted w-32">Platform</th>
                  <th className="pb-3 pr-4 text-[0.68rem] font-bold tracking-[0.04em] text-muted">Command</th>
                  <th className="pb-3 text-[0.68rem] font-bold tracking-[0.04em] text-muted"></th>
                </tr>
              </thead>
              <tbody>
                {installCommands.map((item, i) => (
                  <tr key={item.label} className="border-b border-line/70 last:border-0">
                    <td className="py-4 pr-4 font-semibold text-ink whitespace-nowrap">
                      <div className="flex items-center gap-2">
                        <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded bg-brand-50 text-brand-600 dark:bg-white/5 dark:text-brand-300">
                          <item.icon className="h-[16px] w-[16px]" />
                        </span>
                        {item.label}
                      </div>
                    </td>
                    <td className="py-4 pr-4 font-mono text-sm text-ink/90">
                      <code className="bg-surface-soft px-3 py-1.5 rounded block whitespace-pre-wrap break-all">{item.cmd}</code>
                    </td>
                    <td className="py-4 text-right">
                      <button
                        onClick={() => navigator.clipboard.writeText(item.cmd)}
                        className="p-1.5 rounded-lg bg-surface-soft hover:bg-surface-soft/80 transition-colors"
                        aria-label={`Copy ${item.label} command`}
                      >
                        <Copy className="h-4 w-4 text-muted hover:text-ink" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Container>
      </section>

      {/* Quick Start */}
      <section id="quickstart" className="scroll-mt-24 border-y border-line bg-surface py-10 sm:py-12">
        <Container>
          <SectionHeading
            eyebrow="Quick start"
            title="Install to first scan in 30 seconds."
            description="Four steps. Zero configuration."
          />
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4 mt-12">
            {quickStartSteps.map((step, index) => (
              <article key={step.title} className="border border-line bg-surface p-5 sm:p-6">
                <div className="flex items-center gap-3 mb-4">
                  <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded bg-brand-50 text-brand-600 dark:bg-white/5 dark:text-brand-300">
                    <step.icon className="h-[18px] w-[18px]" />
                  </span>
                  <span className="text-[0.68rem] font-bold tracking-[0.04em] text-brand-600 dark:text-brand-400">
                    Step {String(index + 1).padStart(2, '0')}
                  </span>
                </div>
                <h3 className="font-semibold text-[0.9rem] leading-5 tracking-tight text-ink mb-2">{step.title}</h3>
                <p className="text-[0.76rem] leading-5 text-muted">{step.text}</p>
              </article>
            ))}
          </div>
        </Container>
      </section>

      {/* CTA */}
      <section className="border-t border-line bg-surface py-10 sm:py-12">
        <Container>
          <div className="max-w-2xl mx-auto text-center">
            <h2 className="font-display text-3xl lg:text-4xl font-bold tracking-tight text-ink mb-4">
              Ready to scan?
            </h2>
            <p className="text-lg text-muted mb-8 max-w-xl mx-auto">
              Install the CLI, authenticate, run your first scan in under a minute.
            </p>
            <div className="flex flex-col sm:flex-row gap-4 justify-center">
              <ButtonLink to="/account/api" variant="primary" size="lg">
                Get API Key
                <ArrowRight className="h-5 w-5" />
              </ButtonLink>
              <ButtonAnchor
                href="https://github.com/vulncult/vulncult/releases/latest"
                variant="secondary"
                size="lg"
                target="_blank"
                rel="noopener noreferrer"
              >
                <DownloadSimple className="h-5 w-5" />
                Download CLI
              </ButtonAnchor>
            </div>
            <p className="mt-8 text-[0.82rem] text-muted">
              Need more details? <Link to="/docs/cli-reference" className="font-semibold text-brand-600 hover:text-brand-700 underline underline-offset-2">Read the full CLI documentation</Link>
              <BookOpen className="inline h-3.5 w-3.5 ml-1" />
            </p>
          </div>
        </Container>
      </section>
    </>
  );
}

export default CLIPage;
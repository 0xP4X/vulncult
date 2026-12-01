import { useEffect, useRef, useState } from 'react';
import { cn } from '../../lib/utils';

export type TerminalLineKind = 'command' | 'output' | 'ok' | 'warn' | 'muted' | 'user' | 'tool' | 'reply';

export interface TerminalLine {
  kind: TerminalLineKind;
  text: string;
}

const kindClass: Record<TerminalLineKind, string> = {
  command: 'text-[var(--term-ink)]',
  output: 'text-[var(--term-muted)]',
  ok: 'text-[var(--term-ok)]',
  warn: 'text-[var(--term-warn)]',
  muted: 'text-[var(--term-dim)]',
  user: 'text-[var(--term-ink)]',
  tool: 'text-[var(--term-accent)]',
  reply: 'text-[var(--term-ink)]',
};

const prefix: Partial<Record<TerminalLineKind, string>> = {
  command: '$ ',
  user: '> ',
  tool: '⏺ ',
};

/**
 * A dark terminal panel that plays its session once when it scrolls into
 * view: commands type out, output lines appear in sequence. Reduced motion
 * (or no IntersectionObserver) shows the finished session immediately.
 */
export function TerminalWindow({
  title,
  lines,
  className,
}: {
  title: string;
  lines: TerminalLine[];
  className?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [shown, setShown] = useState(0); // fully shown lines
  const [typed, setTyped] = useState(0); // characters typed of the current command line
  const [started, setStarted] = useState(false);
  const [instant, setInstant] = useState(false);

  useEffect(() => {
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reduced || typeof IntersectionObserver === 'undefined') {
      setInstant(true);
      return;
    }
    const el = ref.current;
    if (!el) return;
    const io = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) {
          setStarted(true);
          io.disconnect();
        }
      },
      { threshold: 0.35 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  useEffect(() => {
    if (!started || instant || shown >= lines.length) return;
    const line = lines[shown];
    const typing = line.kind === 'command' || line.kind === 'user';
    if (typing && typed < line.text.length) {
      const id = window.setTimeout(() => setTyped((t) => t + 1), 24);
      return () => window.clearTimeout(id);
    }
    const pause = typing ? 260 : line.kind === 'tool' ? 520 : 140;
    const id = window.setTimeout(() => {
      setShown((n) => n + 1);
      setTyped(0);
    }, pause);
    return () => window.clearTimeout(id);
  }, [started, instant, shown, typed, lines]);

  const visible = instant ? lines.length : shown;
  const current = !instant && shown < lines.length ? lines[shown] : null;
  const currentTyping = current && (current.kind === 'command' || current.kind === 'user');

  return (
    <div ref={ref} className={cn('terminal-window overflow-hidden rounded-md border', className)}>
      <div className="flex items-center justify-between gap-3 border-b border-[var(--term-line)] px-4 py-2.5">
        <span className="truncate font-mono text-[0.72rem] text-[var(--term-dim)]">{title}</span>
        <span className="flex gap-1.5" aria-hidden="true">
          <span className="size-2 rounded-full bg-[var(--term-line)]" />
          <span className="size-2 rounded-full bg-[var(--term-line)]" />
        </span>
      </div>
      {/* Screen readers get the whole session at once. */}
      <pre className="sr-only">{lines.map((l) => `${prefix[l.kind] ?? ''}${l.text}`).join('\n')}</pre>
      <pre aria-hidden="true" className="min-h-[13rem] overflow-x-auto p-4 font-mono text-[0.78rem] leading-6">
        {lines.slice(0, visible).map((line, i) => (
          <div key={i} className={cn('whitespace-pre-wrap', kindClass[line.kind])}>
            {prefix[line.kind] ? <span className="text-[var(--term-dim)]">{prefix[line.kind]}</span> : null}
            {line.text}
          </div>
        ))}
        {current ? (
          <div className={cn('whitespace-pre-wrap', kindClass[current.kind])}>
            {prefix[current.kind] ? <span className="text-[var(--term-dim)]">{prefix[current.kind]}</span> : null}
            {currentTyping ? current.text.slice(0, typed) : null}
            <span className="terminal-caret" />
          </div>
        ) : null}
      </pre>
    </div>
  );
}

import { cn } from '../../lib/utils';
import { CopyButton } from './CopyButton';

/** Labelled code sample with a copy button. */
export function CodeBlock({ label, code, className }: { label: string; code: string; className?: string }) {
  return (
    <figure className={cn('overflow-hidden rounded-md border border-line bg-surface', className)}>
      <figcaption className="flex items-center justify-between gap-3 border-b border-line bg-surface-soft/50 px-4 py-2">
        <span className="text-[0.75rem] font-semibold text-muted-strong">{label}</span>
        <CopyButton text={code} />
      </figcaption>
      <pre className="overflow-x-auto p-4 text-[0.78rem] leading-6 text-ink">
        <code className="font-mono">{code}</code>
      </pre>
    </figure>
  );
}

import type { ReactNode } from 'react';
import { cn } from '../../lib/utils';

type Tone = 'error' | 'warning' | 'info' | 'success';

const toneColor: Record<Tone, string> = {
  error: 'var(--severity-critical)',
  warning: 'var(--severity-medium)',
  info: 'var(--brand-500)',
  success: 'var(--status-pass)',
};

/**
 * Inline message for errors, warnings, notes and confirmations. Colour comes
 * from the severity tokens, so it follows light and dark themes, and the
 * left rule carries the tone for people who cannot rely on colour alone
 * together with the title.
 */
export function Notice({
  tone = 'info',
  title,
  children,
  action,
  className,
}: {
  tone?: Tone;
  title?: ReactNode;
  children?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  const color = toneColor[tone];
  return (
    <div
      role={tone === 'error' ? 'alert' : 'status'}
      className={cn(
        'flex flex-col gap-3 rounded-sm border border-l-[3px] px-4 py-3 sm:flex-row sm:items-center sm:justify-between',
        className,
      )}
      style={{
        borderColor: `color-mix(in srgb, ${color} 30%, var(--line))`,
        borderLeftColor: color,
        background: `color-mix(in srgb, ${color} 6%, var(--surface))`,
      }}
    >
      <div className="min-w-0 text-[0.8rem] leading-5 text-muted-strong">
        {title ? <p className="font-semibold text-ink">{title}</p> : null}
        {children ? <div className={title ? 'mt-0.5' : undefined}>{children}</div> : null}
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}

import { useId, useState, type InputHTMLAttributes, type ReactNode, type Ref } from 'react';
import { cn } from '../../lib/utils';

export const inputClass =
  'h-10 w-full rounded-sm border bg-surface px-3 text-[0.85rem] text-ink outline-none transition placeholder:text-muted/60 focus:ring-2';

function stateClass(invalid: boolean) {
  return invalid
    ? 'border-[var(--severity-critical)] focus:ring-[color-mix(in_srgb,var(--severity-critical)_18%,transparent)]'
    : 'border-line focus:border-brand-400 focus:ring-brand-500/15';
}

interface FieldProps extends InputHTMLAttributes<HTMLInputElement> {
  ref?: Ref<HTMLInputElement>;
  label: string;
  hint?: ReactNode;
  error?: string | null;
  action?: ReactNode;
}

/** Labelled input with a hint or error line wired up through aria-describedby. */
export function Field({ label, hint, error, action, id, className, ...props }: FieldProps) {
  const autoId = useId();
  const inputId = id ?? autoId;
  const describedBy = error || hint ? `${inputId}-desc` : undefined;
  return (
    <div className={className}>
      <div className="flex items-baseline justify-between gap-3">
        <label htmlFor={inputId} className="text-[0.8rem] font-medium text-ink">
          {label}
        </label>
        {action}
      </div>
      <input
        id={inputId}
        aria-invalid={Boolean(error)}
        aria-describedby={describedBy}
        className={cn('mt-1.5', inputClass, stateClass(Boolean(error)))}
        {...props}
      />
      {error || hint ? (
        <p id={describedBy} className={cn('mt-1.5 text-[0.75rem] leading-5', error ? 'text-[var(--severity-critical)]' : 'text-muted')}>
          {error ?? hint}
        </p>
      ) : null}
    </div>
  );
}

/** Rough strength from length and character variety. Length carries most weight. */
function strength(value: string) {
  if (!value) return 0;
  const variety = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(value)).length;
  let score = value.length >= 12 ? 2 : value.length >= 8 ? 1 : 0;
  if (value.length >= 16) score += 1;
  if (variety >= 3 || /\s/.test(value)) score += 1;
  return Math.min(score, 4);
}

const strengthLabel = ['Too short', 'Too short', 'Good', 'Strong', 'Very strong'];

interface PasswordFieldProps extends Omit<FieldProps, 'type'> {
  /** Show a strength meter and the 12-character rule (new passwords). */
  meter?: boolean;
}

export function PasswordField({ label, hint, error, action, meter, value, onKeyUp, ...props }: PasswordFieldProps) {
  const autoId = useId();
  const id = props.id ?? autoId;
  const [visible, setVisible] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  const text = String(value ?? '');
  const score = strength(text);
  const remaining = Math.max(0, 12 - text.length);
  const descId = `${id}-desc`;

  const message = error
    ? error
    : capsLock
      ? 'Caps Lock is on.'
      : meter && text
        ? remaining
          ? `${remaining} more character${remaining === 1 ? '' : 's'} needed.`
          : `${strengthLabel[score]}.`
        : hint;

  return (
    <div>
      <div className="flex items-baseline justify-between gap-3">
        <label htmlFor={id} className="text-[0.8rem] font-medium text-ink">
          {label}
        </label>
        {action}
      </div>
      <div className="relative mt-1.5">
        <input
          {...props}
          id={id}
          value={value}
          type={visible ? 'text' : 'password'}
          aria-invalid={Boolean(error)}
          aria-describedby={message ? descId : undefined}
          onKeyUp={(event) => {
            setCapsLock(event.getModifierState?.('CapsLock') ?? false);
            onKeyUp?.(event);
          }}
          className={cn(inputClass, stateClass(Boolean(error)), 'pr-16')}
        />
        <button
          type="button"
          onClick={() => setVisible((v) => !v)}
          className="absolute inset-y-1 right-1 rounded-sm px-2.5 text-[0.72rem] font-semibold text-muted transition hover:bg-surface-soft hover:text-ink"
          aria-pressed={visible}
          aria-controls={id}
        >
          {visible ? 'Hide' : 'Show'}
        </button>
      </div>
      {meter ? (
        <div className="mt-2 grid grid-cols-4 gap-1" aria-hidden="true">
          {[1, 2, 3, 4].map((step) => (
            <span
              key={step}
              className={cn(
                'h-1 rounded-full transition-colors duration-300',
                text && score >= step
                  ? score <= 1
                    ? 'bg-[var(--severity-high)]'
                    : score === 2
                      ? 'bg-[var(--severity-medium)]'
                      : 'bg-[var(--status-pass)]'
                  : 'bg-surface-soft',
              )}
            />
          ))}
        </div>
      ) : null}
      {message ? (
        <p
          id={descId}
          className={cn(
            'mt-1.5 text-[0.75rem] leading-5',
            error ? 'text-[var(--severity-critical)]' : capsLock ? 'text-[var(--severity-medium)]' : 'text-muted',
          )}
          aria-live="polite"
        >
          {message}
        </p>
      ) : null}
    </div>
  );
}

export function FormAlert({ children }: { children: ReactNode }) {
  return (
    <div
      role="alert"
      className="rounded-sm border border-[color-mix(in_srgb,var(--severity-critical)_35%,transparent)] bg-[color-mix(in_srgb,var(--severity-critical)_7%,var(--surface))] px-3.5 py-2.5 text-[0.8rem] leading-5 text-ink"
    >
      {children}
    </div>
  );
}

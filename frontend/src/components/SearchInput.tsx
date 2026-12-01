import { MagnifyingGlass, X } from '@phosphor-icons/react';
import { cn } from '../lib/utils';

/** Search field with icon, clear button and Escape-to-clear. */
export function SearchInput({
  value,
  onChange,
  placeholder,
  label,
  className,
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  /** Accessible name when it should differ from the placeholder. */
  label?: string;
  className?: string;
}) {
  return (
    <div className={cn('relative w-full max-w-md', className)}>
      <MagnifyingGlass
        size={16}
        aria-hidden="true"
        className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-muted"
      />
      <input
        type="search"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        onKeyDown={(event) => {
          if (event.key === 'Escape' && value) {
            event.preventDefault();
            onChange('');
          }
        }}
        placeholder={placeholder ?? 'Search'}
        aria-label={label ?? placeholder ?? 'Search'}
        className="w-full rounded-md border border-line bg-surface py-2.5 pl-10 pr-9 text-[0.85rem] font-medium text-ink outline-none transition placeholder:text-muted/70 focus:border-brand-300 focus:ring-4 focus:ring-brand-500/10 [&::-webkit-search-cancel-button]:hidden"
      />
      {value ? (
        <button
          type="button"
          onClick={() => onChange('')}
          aria-label="Clear search"
          className="absolute right-2 top-1/2 flex size-6 -translate-y-1/2 items-center justify-center rounded-sm text-muted hover:bg-surface-soft hover:text-ink"
        >
          <X size={14} aria-hidden="true" />
        </button>
      ) : null}
    </div>
  );
}

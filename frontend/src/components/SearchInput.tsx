import { MagnifyingGlass } from '@phosphor-icons/react';

export function SearchInput({
  value,
  onChange,
  placeholder,
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
}) {
  return (
    <div className="relative w-full max-w-md">
      <MagnifyingGlass className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
      <input
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder ?? 'Search...'}
        aria-label={placeholder ?? 'Search'}
        className="w-full rounded-md border border-line bg-surface py-2.5 pl-10 pr-3.5 text-[0.85rem] font-medium text-ink outline-none transition focus:border-brand-300 focus:ring-4 focus:ring-brand-500/10 placeholder:text-muted/70"
      />
    </div>
  );
}

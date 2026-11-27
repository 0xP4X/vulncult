import { Spinner } from '../../components/ui/Spinner';

export function AccountLoading({ label = 'Loading' }: { label?: string }) {
  return (
    <div
      className="flex h-64 items-center justify-center rounded-sm border border-line bg-surface"
      role="status"
      aria-label={label}
    >
      <Spinner />
    </div>
  );
}

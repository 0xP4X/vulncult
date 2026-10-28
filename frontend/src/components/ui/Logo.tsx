import { cn } from '../../lib/utils';
import logoDark from '../../assets/vulncult-logo.png';
import logoLight from '../../assets/vulncult-logo-light.png';

export function Logo({
  className,
  tone = 'default',
}: {
  className?: string;
  tone?: 'default' | 'light' | 'auto';
}) {
  if (tone === 'auto') {
    return (
      <span className={cn('inline-flex shrink-0 items-center justify-center', className)}>
        <img src={logoDark} alt="VulnCult" className="block h-6 w-auto dark:hidden" />
        <img src={logoLight} alt="" className="hidden h-6 w-auto dark:block" />
      </span>
    );
  }
  return (
    <span className={cn('inline-flex shrink-0 items-center justify-center', className)}>
      <img
        src={tone === 'light' ? logoLight : logoDark}
        alt="VulnCult"
        className="block h-6 w-auto"
      />
    </span>
  );
}

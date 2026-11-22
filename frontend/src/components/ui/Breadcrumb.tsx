import { Link, useLocation } from 'react-router-dom';
import { CaretRight, House } from '@phosphor-icons/react';
import { cn } from '../../lib/utils';

interface BreadcrumbItem {
  label: string;
  href?: string;
  current?: boolean;
}

export function Breadcrumb({ items }: { items: BreadcrumbItem[] }) {
  const location = useLocation();

  return (
    <nav className="mb-4" aria-label="Breadcrumb">
      <ol className="flex items-center gap-1.5 text-[0.8125rem]">
        <li>
          <Link
            to="/account"
            className={cn(
              'flex items-center gap-1.5 text-muted hover:text-ink transition-colors',
              items[0]?.current && 'text-ink font-medium'
            )}
            aria-current={items[0]?.current ? 'page' : undefined}
          >
            <House className="h-3.5 w-3.5" weight="bold" />
            <span>Account</span>
          </Link>
        </li>
        {items.map((item, index) => (
          <li key={item.label} className="flex items-center gap-1.5">
            <CaretRight className="h-3.5 w-3.5 text-muted" />
            {item.current ? (
              <span className="text-ink font-medium" aria-current="page">
                {item.label}
              </span>
            ) : item.href ? (
              <Link
                to={item.href}
                className="text-muted hover:text-ink transition-colors"
              >
                {item.label}
              </Link>
            ) : (
              <span className="text-ink">{item.label}</span>
            )}
          </li>
        ))}
      </ol>
    </nav>
  );
}
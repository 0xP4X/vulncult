import { Link, useLocation } from 'react-router-dom';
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
              'text-muted hover:text-ink transition-colors',
              items[0]?.current && 'text-ink font-medium'
            )}
            aria-current={items[0]?.current ? 'page' : undefined}
          >
            Account
          </Link>
        </li>
        {items.map((item, index) => (
          <li key={item.label} className="flex items-center gap-1.5">
            <span className="text-muted">/</span>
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
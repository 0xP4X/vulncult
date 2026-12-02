import { useEffect, useState, type RefObject } from 'react';
import { createPortal } from 'react-dom';
import { cn } from '../lib/utils';

interface Heading {
  id: string;
  text: string;
}

function slugify(text: string) {
  return text.toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64) || 'section';
}

/**
 * "On this page" for long documents: reads the h2 headings rendered inside
 * `target` (adding ids where missing), highlights the one being read, and
 * shows a thin reading-progress line under the site header.
 */
export function DocOutline({ target, contentKey }: { target: RefObject<HTMLElement | null>; contentKey: string }) {
  const [headings, setHeadings] = useState<Heading[]>([]);
  const [active, setActive] = useState('');
  const [progress, setProgress] = useState(0);

  useEffect(() => {
    const root = target.current;
    if (!root) return;
    const used = new Set<string>();
    const found = [...root.querySelectorAll('h2')].map((el) => {
      let id = el.id || slugify(el.textContent ?? '');
      while (used.has(id)) id = `${id}-2`;
      used.add(id);
      el.id = id;
      el.style.scrollMarginTop = '6rem';
      return { id, text: (el.textContent ?? '').trim() };
    });
    setHeadings(found);
    setActive(found[0]?.id ?? '');
    if (!found.length || typeof IntersectionObserver === 'undefined') return;

    const io = new IntersectionObserver(
      (entries) => {
        const visible = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible[0]) setActive(visible[0].target.id);
      },
      { rootMargin: '-80px 0px -65% 0px' },
    );
    found.forEach((h) => {
      const el = document.getElementById(h.id);
      if (el) io.observe(el);
    });
    return () => io.disconnect();
  }, [target, contentKey]);

  useEffect(() => {
    function onScroll() {
      const root = target.current;
      if (!root) return;
      const rect = root.getBoundingClientRect();
      const total = rect.height - window.innerHeight;
      setProgress(total > 0 ? Math.min(Math.max(-rect.top / total, 0), 1) : 1);
    }
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, [target, contentKey]);

  return (
    <>
      {createPortal(
        <div className="fixed inset-x-0 top-14 z-40 h-0.5" aria-hidden="true">
          <div className="h-full bg-brand-500 transition-[width] duration-150" style={{ width: `${progress * 100}%` }} />
        </div>,
        document.body,
      )}
      {headings.length > 1 ? (
        <nav aria-label="On this page" className="text-[0.78rem]">
          <p className="font-semibold text-ink">On this page</p>
          <ol className="mt-3 space-y-0.5 border-l border-line">
            {headings.map((h) => (
              <li key={h.id}>
                <a
                  href={`#${h.id}`}
                  onClick={(event) => {
                    event.preventDefault();
                    document.getElementById(h.id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                    history.replaceState(null, '', `#${h.id}`);
                    setActive(h.id);
                  }}
                  aria-current={active === h.id ? 'location' : undefined}
                  className={cn(
                    '-ml-px block border-l-2 py-1 pl-3 leading-5 transition-colors',
                    active === h.id ? 'border-brand-500 font-medium text-ink' : 'border-transparent text-muted hover:text-ink',
                  )}
                >
                  {h.text}
                </a>
              </li>
            ))}
          </ol>
        </nav>
      ) : null}
    </>
  );
}

export interface Faq {
  question: string;
  answer: string;
}

/**
 * Accordion of questions. Native <details> keeps it keyboard and
 * screen-reader friendly; the marker rotates to show open state.
 */
export function FaqList({ items }: { items: Faq[] }) {
  return (
    <div className="divide-y divide-line rounded-md border border-line bg-surface">
      {items.map((faq) => (
        <details key={faq.question} className="faq-item group px-4">
          <summary className="flex cursor-pointer list-none items-center justify-between gap-4 py-3.5 text-[0.85rem] font-medium text-ink [&::-webkit-details-marker]:hidden">
            {faq.question}
            <svg
              viewBox="0 0 16 16"
              className="size-4 shrink-0 text-muted transition-transform duration-200 group-open:rotate-45"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              aria-hidden="true"
            >
              <path d="M8 3v10M3 8h10" />
            </svg>
          </summary>
          <p className="max-w-prose pb-4 text-[0.8rem] leading-6 text-muted">{faq.answer}</p>
        </details>
      ))}
    </div>
  );
}

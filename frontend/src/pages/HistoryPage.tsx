import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ArrowRight, CaretDown, ArrowsClockwise, ShieldCheck, Trash } from '@phosphor-icons/react';
import { cn } from '../lib/utils';
import { Container } from '../components/ui/Container';
import { PageHero } from '../components/ui/PageHero';
import { Button, ButtonLink } from '../components/ui/Button';
import { HistoryTable } from '../components/HistoryTable';
import { clearLocalRuns, readLocalRuns } from '../lib/history';

export function HistoryPage() {
  const [limit, setLimit] = useState(10);
  const runs = useQuery({
    queryKey: ['local-runs'],
    queryFn: async () => readLocalRuns(),
    staleTime: 0,
  });
  const allRuns = runs.data ?? [];
  const visibleRuns = allRuns.slice(0, limit);

  function clearHistory() {
    if (!window.confirm('Remove assessment history from this browser? Reports remain available by link.')) {
      return;
    }
    clearLocalRuns();
    setLimit(10);
    void runs.refetch();
  }

  return (
    <>
      <PageHero
        eyebrow="Recent activity"
        title="Assessment history."
        description="Recent assessments started in this browser are listed here. Open a report to review findings or continue remediation."
      >
        <div className="flex flex-wrap items-center gap-2.5">
          <ButtonLink to="/#scanner" size="md">
            New assessment
            <ArrowRight className="h-4 w-4" />
          </ButtonLink>
          <Button
            type="button"
            variant="secondary"
            size="md"
            onClick={() => void runs.refetch()}
            disabled={runs.isFetching}
          >
            <ArrowsClockwise className={cn('h-4 w-4', runs.isFetching && 'animate-spin')} />
            Refresh
          </Button>
          {allRuns.length ? (
            <Button type="button" variant="ghost" size="md" onClick={clearHistory}>
              <Trash className="h-4 w-4" />
              Clear history
            </Button>
          ) : null}
        </div>
      </PageHero>

      <section className="py-14 sm:py-16">
        <Container>
          <HistoryTable runs={visibleRuns} loading={runs.isLoading} />
          {allRuns.length > limit ? (
            <div className="mt-5 flex flex-col items-center gap-2">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => setLimit((value) => value + 10)}
              >
                Load older assessments
                <CaretDown className="h-4 w-4" />
              </Button>
              <span className="text-[0.72rem] font-medium text-muted">
                Showing {Math.min(limit, allRuns.length)} of {allRuns.length}
              </span>
            </div>
          ) : null}
          <p className="mt-6 flex items-start gap-2 text-[0.78rem] leading-6 text-muted">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
            This list is stored only in this browser. Clearing it does not delete the reports.
          </p>
        </Container>
      </section>
    </>
  );
}

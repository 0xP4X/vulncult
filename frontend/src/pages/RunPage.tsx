import { useQuery } from '@tanstack/react-query';
import { useNavigate, useParams } from 'react-router-dom';
import { ArrowLeft, FileX } from '@phosphor-icons/react';
import { api } from '../lib/api';
import { Container } from '../components/ui/Container';
import { ButtonLink } from '../components/ui/Button';
import { Spinner } from '../components/ui/Spinner';
import { ReportView } from '../components/ReportView';

export function RunPage() {
  const { id = '' } = useParams();
  const navigate = useNavigate();
  const run = useQuery({
    queryKey: ['run', id],
    queryFn: () => api.run(id),
    enabled: Boolean(id),
    retry: false,
  });

  return (
    <section className="py-10 sm:py-14">
      <Container>
        <button
          type="button"
          onClick={() => {
            if (window.history.length > 1) {
              navigate(-1);
            } else {
              navigate('/history');
            }
          }}
          className="inline-flex items-center gap-1.5 text-[0.78rem] font-semibold text-muted transition hover:text-brand-600"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back
        </button>

        <div className="mt-6">
          {run.isLoading ? (
            <div className="flex items-center justify-center rounded-md border border-line bg-surface px-6 py-20 shadow-card">
              <Spinner className="h-6 w-6 text-brand-500" />
              <span className="ml-3 text-sm font-semibold text-muted">Loading report…</span>
            </div>
          ) : run.isError ? (
            <div className="flex flex-col items-center justify-center rounded-md border border-line bg-surface px-6 py-16 text-center shadow-card">
              <span className="flex h-12 w-12 items-center justify-center rounded-full bg-amber-50 text-amber-700 dark:bg-amber-500/10 dark:text-amber-300">
                <FileX className="h-6 w-6" />
              </span>
              <h1 className="mt-4 font-display text-2xl font-bold tracking-tight text-ink">
                Report not found
              </h1>
              <p className="mt-2 max-w-md text-[0.88rem] leading-6 text-muted">
                This assessment may have been removed, or the report identifier is invalid.
              </p>
              <ButtonLink to="/history" variant="secondary" size="sm" className="mt-5">
                Return to assessment history
              </ButtonLink>
            </div>
          ) : run.data ? (
            <ReportView run={run.data} />
          ) : null}
        </div>
      </Container>
    </section>
  );
}

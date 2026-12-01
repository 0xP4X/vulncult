import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { api, ApiError } from './api';
import { saveRunLocally } from './history';
import type { AssessmentJob, VerifyPayload } from './types';

const ACTIVE_KEY = 'vulncult.activeAssessment';

function readActiveJob() {
  try {
    return window.sessionStorage.getItem(ACTIVE_KEY) ?? '';
  } catch {
    return '';
  }
}

function writeActiveJob(id: string) {
  try {
    if (id) window.sessionStorage.setItem(ACTIVE_KEY, id);
    else window.sessionStorage.removeItem(ACTIVE_KEY);
  } catch {
    /* storage unavailable: the job still runs, it just won't resume on reload */
  }
}

export type AssessmentPhase = 'idle' | 'running' | 'finishing';

/**
 * One place for the scan lifecycle used by the homepage and the account's
 * New assessment page.
 *
 * - Free access runs a synchronous limited check (`/api/verify`).
 * - Full access queues a job and polls it every 1.5s; an active job resumes
 *   after a reload via sessionStorage.
 * - Either path navigates to the report when it is ready.
 */
export function useAssessment({ fullAccess }: { fullAccess: boolean }) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [jobId, setJobId] = useState(readActiveJob);
  const [payload, setPayload] = useState<VerifyPayload | null>(null);
  const [startedAt, setStartedAt] = useState<number | null>(null);

  const verify = useMutation({
    mutationFn: (p: VerifyPayload) => api.verify(p),
    onSuccess: (run) => {
      saveRunLocally(run);
      navigate(`/runs/${run.id}`);
    },
  });

  const queue = useMutation({
    mutationFn: (p: VerifyPayload) => api.createAssessment(p),
    onSuccess: (job) => {
      writeActiveJob(job.id);
      setJobId(job.id);
    },
  });

  const job = useQuery({
    queryKey: ['assessment-job', jobId],
    queryFn: () => api.assessmentJob(jobId),
    enabled: Boolean(jobId),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === 'succeeded' || status === 'failed' ? false : 1500;
    },
  });

  const cancel = useMutation({
    mutationFn: (id: string) => api.cancelAssessment(id),
    onSettled: () => {
      writeActiveJob('');
      setJobId('');
      setStartedAt(null);
      void queryClient.invalidateQueries({ queryKey: ['assessment-job'] });
    },
  });

  // A job id restored from a previous visit can be gone (expired, another
  // account, cancelled elsewhere). Drop it rather than spinning forever.
  useEffect(() => {
    if (jobId && job.isError && !job.data) {
      writeActiveJob('');
      setJobId('');
    }
  }, [jobId, job.isError, job.data]);

  useEffect(() => {
    const data = job.data;
    if (!data) return;
    if (data.status === 'succeeded' && data.run_id) {
      writeActiveJob('');
      navigate(`/runs/${data.run_id}`);
    }
    if (data.status === 'failed') writeActiveJob('');
  }, [job.data, navigate]);

  function start(p: VerifyPayload) {
    setPayload(p);
    setStartedAt(Date.now());
    verify.reset();
    queue.reset();
    if (fullAccess) queue.mutate(p);
    else verify.mutate(p);
  }

  const jobData: AssessmentJob | undefined = jobId ? job.data : undefined;
  const jobActive = Boolean(jobId) && (!jobData || !['succeeded', 'failed'].includes(jobData.status));
  const finishing = jobData?.status === 'succeeded' || verify.isSuccess;
  const running = verify.isPending || queue.isPending || jobActive;

  const rawError = verify.error ?? queue.error ?? null;
  const error =
    rawError instanceof Error
      ? rawError.message
      : jobData?.status === 'failed'
        ? jobData.error || 'The assessment stopped before it finished. Check the target is reachable and try again.'
        : null;
  const limitReached = rawError instanceof ApiError && rawError.code === 'free_scan_limit';

  const phase: AssessmentPhase = finishing ? 'finishing' : running ? 'running' : 'idle';

  return {
    phase,
    start,
    cancel: () => (jobId ? cancel.mutate(jobId) : undefined),
    canCancel: Boolean(jobId) && !cancel.isPending,
    cancelling: cancel.isPending,
    job: jobData,
    payload: payload ?? (jobData ? { target: jobData.target, profile: jobData.profile, authorized: true } : null),
    startedAt: startedAt ?? (jobData?.started_at ? Date.parse(jobData.started_at) : null),
    error: limitReached ? null : error,
    limitReached,
  };
}

export type AssessmentController = ReturnType<typeof useAssessment>;

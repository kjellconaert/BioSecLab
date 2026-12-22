import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, type Job } from '../api';
import { errorMessage, formatTimestamp, redactDisplay, safeJsonText, shortId } from '../format';
import {
  EmptyState,
  ErrorPanel,
  LoadingState,
  Notice,
  PageIntro,
  Pagination,
  ProgressBar,
  SearchField,
  SectionCard,
  StatusBadge,
} from '../ui';

const PAGE_SIZE = 10;
const JOB_FILTERS = ['ALL', 'QUEUED', 'RUNNING', 'SUCCEEDED', 'FAILED', 'CANCELLED'] as const;

export function JobsPage() {
  const [jobs, setJobs] = useState<Job[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [search, setSearch] = useState('');
  const [stateFilter, setStateFilter] = useState<(typeof JOB_FILTERS)[number]>('ALL');
  const [page, setPage] = useState(1);
  const [cancellingId, setCancellingId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    setReloadKey((value) => value + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    api
      .jobs(200, 0, controller.signal)
      .then((items) => {
        setJobs(items);
        setLoading(false);
      })
      .catch((caught: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        setError(errorMessage(caught));
        setLoading(false);
      });
    return () => controller.abort();
  }, [reloadKey]);

  const hasActive = useMemo(
    () => (jobs ?? []).some((job) => job.state === 'QUEUED' || job.state === 'RUNNING'),
    [jobs],
  );

  useEffect(() => {
    if (!hasActive) {
      return;
    }
    let active = true;
    const poll = async () => {
      try {
        const items = await api.jobs(200, 0);
        if (active) {
          setJobs(items);
        }
      } catch {
        // Keep the last visible job list. The next poll or manual refresh can recover.
      }
    };
    const timer = window.setInterval(() => {
      void poll();
    }, 2000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [hasActive]);

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return (jobs ?? []).filter((job) => {
      if (stateFilter !== 'ALL' && job.state !== stateFilter) {
        return false;
      }
      if (!term) {
        return true;
      }
      return [job.job_id, job.job_type, job.state, job.error?.code ?? '']
        .join(' ')
        .toLowerCase()
        .includes(term);
    });
  }, [jobs, search, stateFilter]);

  const pageCount = Math.ceil(filtered.length / PAGE_SIZE);
  const currentPage = Math.min(page, Math.max(1, pageCount));
  const visible = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE);

  async function cancelJob(jobId: string) {
    if (cancellingId === jobId) {
      return;
    }
    setCancellingId(jobId);
    setActionError(null);
    try {
      const updated = await api.cancelJob(jobId);
      setJobs((current) =>
        current ? current.map((job) => (job.job_id === updated.job_id ? updated : job)) : current,
      );
    } catch (caught) {
      setActionError(errorMessage(caught));
    } finally {
      setCancellingId(null);
    }
  }

  return (
    <>
      <PageIntro
        title="Jobs"
        description="Progress, cancellation, and structured errors for background Sentinel and Chaos jobs."
        actions={
          <button type="button" className="button secondary" onClick={reload}>
            Refresh
          </button>
        }
      />
      <Notice tone="info" title="Safe cancellation.">
        Cancel requests ask the job manager to stop at a safe point. Raw job parameters are hidden
        by default to avoid exposing metadata.
      </Notice>
      <SectionCard title="Stored jobs">
        <div className="filter-row">
          <SearchField
            label="Search jobs"
            value={search}
            onChange={(value) => {
              setSearch(value);
              setPage(1);
            }}
            placeholder="Job ID, type, state, or error code"
          />
          <div className="field">
            <label htmlFor="job-state-filter">Filter by state</label>
            <select
              id="job-state-filter"
              value={stateFilter}
              onChange={(event) => {
                setStateFilter(event.target.value as (typeof JOB_FILTERS)[number]);
                setPage(1);
              }}
            >
              {JOB_FILTERS.map((state) => (
                <option key={state} value={state}>
                  {state === 'ALL' ? 'All job states' : state}
                </option>
              ))}
            </select>
          </div>
        </div>
        {actionError && (
          <p role="alert" className="error-text">
            {redactDisplay(actionError)}
          </p>
        )}
        {loading && <LoadingState label="Loading jobs…" />}
        {error && !loading && <ErrorPanel message={error} onRetry={reload} />}
        {jobs && !loading && !error && (
          <>
            {jobs.length === 0 ? (
              <EmptyState title="No background jobs yet.">
                Submit a Sentinel analysis or Chaos Lab experiment to create a job.
              </EmptyState>
            ) : filtered.length === 0 ? (
              <EmptyState title="No jobs match the current filters." />
            ) : (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Job</th>
                      <th scope="col">Type</th>
                      <th scope="col">State</th>
                      <th scope="col">Progress</th>
                      <th scope="col">Timestamps</th>
                      <th scope="col">Details and actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((job) => {
                      const active = job.state === 'QUEUED' || job.state === 'RUNNING';
                      return (
                        <tr key={job.job_id}>
                          <th scope="row">
                            <code className="small-text">{shortId(job.job_id, 22)}</code>
                            <div className="muted small-text" title={job.job_id}>
                              {job.job_id}
                            </div>
                          </th>
                          <td>{job.job_type}</td>
                          <td>
                            <StatusBadge value={job.state} kind="job" />
                            {job.cancel_requested && active && (
                              <div className="muted small-text">Cancel requested</div>
                            )}
                          </td>
                          <td className="progress-cell">
                            <ProgressBar
                              value={job.progress}
                              label={`Job ${job.job_id} progress`}
                            />
                          </td>
                          <td className="small-text">
                            <div>Created {formatTimestamp(job.created_at)}</div>
                            <div>Updated {formatTimestamp(job.updated_at)}</div>
                            <div>Finished {formatTimestamp(job.finished_at)}</div>
                          </td>
                          <td className="small-text">
                            {job.error && (
                              <p className="error-text">
                                <code>{job.error.code}</code>: {redactDisplay(job.error.message)}
                              </p>
                            )}
                            {active && (
                              <button
                                type="button"
                                className="button danger small"
                                onClick={() => void cancelJob(job.job_id)}
                                disabled={cancellingId === job.job_id || job.cancel_requested}
                                aria-label={`Cancel job ${job.job_id}`}
                              >
                                {cancellingId === job.job_id ? 'Cancelling…' : 'Cancel job'}
                              </button>
                            )}
                            {job.result && (
                              <details className="json-details">
                                <summary>Result summary</summary>
                                <pre>{safeJsonText(job.result)}</pre>
                              </details>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            <Pagination
              page={currentPage}
              pageCount={pageCount}
              total={filtered.length}
              onPageChange={(next) => setPage(Math.min(Math.max(1, next), Math.max(1, pageCount)))}
            />
          </>
        )}
      </SectionCard>
    </>
  );
}

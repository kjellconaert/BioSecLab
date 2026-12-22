import { useCallback, useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { api, type Job, type PathPickerKind } from './api';
import {
  POLICY_OUTCOME,
  RESULT_STATUS,
  SEVERITY,
  JOB_STATE,
  errorMessage,
  formatTimestamp,
  redactDisplay,
  safeJsonText,
  statusInfo,
  type StatusInfo,
} from './format';

export function PathField({
  id,
  label,
  value,
  onChange,
  kind,
  placeholder,
  hint,
  className,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  kind: PathPickerKind;
  placeholder?: string;
  hint?: string;
  className?: string;
}) {
  const [browsing, setBrowsing] = useState(false);
  const [browseError, setBrowseError] = useState<string | null>(null);

  async function handleBrowse() {
    if (browsing) {
      return;
    }
    setBrowsing(true);
    setBrowseError(null);
    try {
      const result = await api.selectPath(kind);
      if (result.selected && result.path) {
        onChange(result.path);
      }
    } catch (caught) {
      setBrowseError(errorMessage(caught));
    } finally {
      setBrowsing(false);
    }
  }

  return (
    <div className={`field${className ? ` ${className}` : ''}`}>
      <label htmlFor={id}>{label}</label>
      <div className="path-input-row">
        <input
          id={id}
          type="text"
          required
          value={value}
          placeholder={placeholder}
          onChange={(event) => onChange(event.target.value)}
        />
        <button
          type="button"
          className="button secondary"
          onClick={() => void handleBrowse()}
          disabled={browsing}
        >
          {browsing ? 'Choosing…' : kind === 'directory' ? 'Choose folder…' : 'Choose file…'}
        </button>
      </div>
      {hint && <span className="hint">{hint}</span>}
      {browseError && (
        <p role="alert" className="error-text">
          {redactDisplay(browseError)}
        </p>
      )}
    </div>
  );
}

export function StatusBadge({
  value,
  kind,
}: {
  value: string;
  kind?: 'policy' | 'job' | 'severity';
}) {
  let info: StatusInfo;
  if (kind === 'policy' && value in POLICY_OUTCOME) {
    info = POLICY_OUTCOME[value as keyof typeof POLICY_OUTCOME];
  } else if (kind === 'job' && value in JOB_STATE) {
    info = JOB_STATE[value as keyof typeof JOB_STATE];
  } else if (kind === 'severity' && value in SEVERITY) {
    info = SEVERITY[value as keyof typeof SEVERITY];
  } else if (value in RESULT_STATUS) {
    info = RESULT_STATUS[value as keyof typeof RESULT_STATUS];
  } else {
    info = statusInfo(value);
  }
  return (
    <span
      className={`status-badge tone-${info.tone}`}
      data-tone={info.tone}
      title={info.description}
    >
      <span aria-hidden="true" className="status-symbol">
        {info.symbol}
      </span>
      {info.label}
    </span>
  );
}

export function StatusLegend() {
  return (
    <details className="legend">
      <summary>Status meanings</summary>
      <dl className="legend-grid">
        {(Object.keys(RESULT_STATUS) as Array<keyof typeof RESULT_STATUS>).map((key) => {
          const info = RESULT_STATUS[key];
          return (
            <div key={key}>
              <dt>
                <StatusBadge value={key} />
              </dt>
              <dd>{info.description}</dd>
            </div>
          );
        })}
        <div>
          <dt>
            <StatusBadge value="REJECT" kind="policy" />
          </dt>
          <dd>{POLICY_OUTCOME.REJECT.description}</dd>
        </div>
      </dl>
    </details>
  );
}

export function Notice({
  tone = 'info',
  title,
  children,
}: {
  tone?: 'info' | 'warning' | 'danger' | 'safety';
  title?: string;
  children: ReactNode;
}) {
  return (
    <aside className={`notice notice-${tone}`} role={tone === 'danger' ? 'alert' : undefined}>
      {title && <strong>{title}</strong>}
      {title && ' '}
      {children}
    </aside>
  );
}

export function LoadingState({ label = 'Loading…' }: { label?: string }) {
  return (
    <p role="status" className="muted">
      {label}
    </p>
  );
}

export function ErrorPanel({
  message,
  code,
  onRetry,
}: {
  message: string;
  code?: string;
  onRetry?: () => void;
}) {
  return (
    <div role="alert" className="error-panel">
      <p>
        <strong>Request failed.</strong> {code ? <code>{code}</code> : null}{' '}
        {redactDisplay(message)}
      </p>
      {onRetry && (
        <button type="button" className="button secondary" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty-state">
      <p>
        <strong>{title}</strong>
      </p>
      {children && <p className="muted">{children}</p>}
    </div>
  );
}

export function SectionCard({
  title,
  children,
  actions,
}: {
  title: string;
  children: ReactNode;
  actions?: ReactNode;
}) {
  const id = useId();
  return (
    <section className="card" aria-labelledby={id}>
      <div className="card-heading">
        <h2 id={id}>{title}</h2>
        {actions}
      </div>
      {children}
    </section>
  );
}

export function KeyValue({
  items,
  columns = 3,
}: {
  items: Array<{ label: string; value: ReactNode }>;
  columns?: number;
}) {
  return (
    <dl className={`kv-grid kv-cols-${columns}`}>
      {items.map((item) => (
        <div key={item.label}>
          <dt>{item.label}</dt>
          <dd>{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function BulletList({
  items,
  empty = 'None recorded.',
}: {
  items: string[];
  empty?: string;
}) {
  if (items.length === 0) {
    return <p className="muted">{empty}</p>;
  }
  return (
    <ul className="bullet-list">
      {items.map((item, index) => (
        <li key={`${index}-${item.slice(0, 32)}`}>{redactDisplay(item)}</li>
      ))}
    </ul>
  );
}

export function Pagination({
  page,
  pageCount,
  total,
  onPageChange,
}: {
  page: number;
  pageCount: number;
  total: number;
  onPageChange: (page: number) => void;
}) {
  const safePageCount = Math.max(1, pageCount);
  return (
    <nav className="pagination" aria-label="Pagination">
      <button
        type="button"
        className="button secondary small"
        onClick={() => onPageChange(page - 1)}
        disabled={page <= 1}
      >
        Previous page
      </button>
      <span aria-live="polite">
        Page {page} of {safePageCount} ({total} items)
      </span>
      <button
        type="button"
        className="button secondary small"
        onClick={() => onPageChange(page + 1)}
        disabled={page >= safePageCount}
      >
        Next page
      </button>
    </nav>
  );
}

export function SearchField({
  label,
  value,
  onChange,
  placeholder,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
}) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        type="search"
        value={value}
        placeholder={placeholder ?? ''}
        onChange={(event) => onChange(event.target.value)}
      />
    </div>
  );
}

export function ProgressBar({ value, label }: { value: number; label: string }) {
  const clamped = Math.max(0, Math.min(100, value));
  return (
    <div className="progress-wrap">
      <div
        className="progress-track"
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(clamped)}
      >
        <div className="progress-fill" style={{ width: `${clamped}%` }} />
      </div>
      <span className="muted small-text">{Math.round(clamped)}%</span>
    </div>
  );
}

const TERMINAL_JOB_STATES = new Set(['SUCCEEDED', 'FAILED', 'CANCELLED']);

function useJobMonitorState(initialJob: Job): {
  job: Job;
  error: string | null;
  cancelling: boolean;
  cancel: () => Promise<void>;
} {
  const [job, setJob] = useState<Job>(initialJob);
  const [error, setError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);

  const jobId = job.job_id;
  const jobState = job.state;

  useEffect(() => {
    if (TERMINAL_JOB_STATES.has(jobState)) {
      return;
    }
    let active = true;
    const poll = async () => {
      try {
        const latest = await api.job(jobId);
        if (active) {
          setJob(latest);
        }
      } catch (caught) {
        if (active) {
          setError(caught instanceof Error ? caught.message : 'Could not read job progress.');
        }
      }
    };
    void poll();
    const timer = window.setInterval(() => {
      void poll();
    }, 500);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [jobId, jobState]);

  const cancel = useCallback(async () => {
    setCancelling(true);
    setError(null);
    try {
      const updated = await api.cancelJob(job.job_id);
      setJob(updated);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Could not cancel the job.');
    } finally {
      setCancelling(false);
    }
  }, [job.job_id]);

  return { job, error, cancelling, cancel };
}

function JobMonitor({
  initialJob,
  onRefresh,
}: {
  initialJob: Job;
  onRefresh: (() => void) | undefined;
}) {
  const monitor = useJobMonitorState(initialJob);
  const current = monitor.job;
  const previousState = useRef<string>(initialJob.state);

  useEffect(() => {
    if (previousState.current !== current.state) {
      previousState.current = current.state;
      if (TERMINAL_JOB_STATES.has(current.state)) {
        onRefresh?.();
      }
    }
  }, [current.state, onRefresh]);

  const terminal = TERMINAL_JOB_STATES.has(current.state);
  return (
    <div className="job-monitor" role="region" aria-label="Job progress">
      <div className="card-heading">
        <h3>
          Job <code>{current.job_id}</code>
        </h3>
        <StatusBadge value={current.state} kind="job" />
      </div>
      <p className="muted small-text">
        {current.job_type} · started {formatTimestamp(current.started_at)} · finished{' '}
        {formatTimestamp(current.finished_at)}
      </p>
      <ProgressBar value={current.progress} label={`Job ${current.job_id} progress`} />
      {current.cancel_requested && !terminal && (
        <p className="muted small-text">Cancellation requested. Waiting for safe stop.</p>
      )}
      {current.error && (
        <p className="error-text">
          <code>{current.error.code}</code>: {redactDisplay(current.error.message)}
        </p>
      )}
      {monitor.error && (
        <p role="alert" className="error-text">
          {redactDisplay(monitor.error)}
        </p>
      )}
      <div className="button-row">
        {!terminal && (
          <button
            type="button"
            className="button danger"
            onClick={() => {
              void monitor.cancel();
            }}
            disabled={monitor.cancelling || current.cancel_requested}
          >
            Cancel job
          </button>
        )}
        {terminal && current.result && (
          <details className="json-details">
            <summary>Job result summary</summary>
            <pre>{safeJsonText(current.result)}</pre>
          </details>
        )}
      </div>
    </div>
  );
}

export function JobMonitorCard({
  job,
  onRefresh,
}: {
  job: Job | null;
  onRefresh?: (() => void) | undefined;
}) {
  if (!job) {
    return null;
  }
  return <JobMonitor key={job.job_id} initialJob={job} onRefresh={onRefresh} />;
}

export function JsonDetails({ summary, value }: { summary: string; value: unknown }) {
  return (
    <details className="json-details">
      <summary>{summary}</summary>
      <pre>{safeJsonText(value)}</pre>
    </details>
  );
}

export function PageIntro({
  title,
  description,
  actions,
}: {
  title: string;
  description: string;
  actions?: ReactNode;
}) {
  return (
    <div className="page-intro">
      <div>
        <h1>{title}</h1>
        <p className="muted">{description}</p>
      </div>
      {actions}
    </div>
  );
}

export function ActorNote() {
  return (
    <p className="muted small-text">
      Local single-user mode records actions under the local operator account. No secrets or private
      keys are shown in this interface.
    </p>
  );
}

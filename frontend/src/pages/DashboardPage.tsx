import { useCallback, useEffect, useState } from 'react';
import { api, type DashboardSummary, type ResultState } from '../api';
import { errorMessage, formatTimestamp, redactDisplay, shortId } from '../format';
import {
  EmptyState,
  ErrorPanel,
  KeyValue,
  LoadingState,
  Notice,
  PageIntro,
  ProgressBar,
  SectionCard,
  StatusBadge,
  StatusLegend,
} from '../ui';

const ALL_RESULTS: ResultState[] = ['PASS', 'WARNING', 'FAIL', 'ERROR', 'NOT_RUN', 'NEEDS_REVIEW'];
const ALL_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const;

export function DashboardPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    setReloadKey((value) => value + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    api
      .dashboard(controller.signal)
      .then((data) => {
        setSummary(data);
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

  return (
    <>
      <PageIntro
        title="Dashboard"
        description="Recent quarantine, evidence, policy, and experiment records from the BioSecLab backend."
        actions={
          <button type="button" className="button secondary" onClick={reload}>
            Refresh
          </button>
        }
      />
      <Notice tone="safety" title="No single security score.">
        BioSecLab shows separate result states for each check. A passing check does not prove an
        artifact is safe, and missing checks never become PASS.
      </Notice>
      <StatusLegend />
      {loading && <LoadingState label="Loading dashboard…" />}
      {error && !loading && <ErrorPanel message={error} onRetry={reload} />}
      {summary && !loading && !error && (
        <div className="stack">
          <div className="stat-grid" aria-label="Record counts">
            <div className="stat-card">
              <span className="stat-label">Artifacts</span>
              <strong>{summary.counts.artifacts_total}</strong>
              <a href="#/artifacts">Open artifacts</a>
            </div>
            <div className="stat-card">
              <span className="stat-label">Workflow runs</span>
              <strong>{summary.counts.workflow_runs_total}</strong>
              <a href="#/workflows">Open workflows</a>
            </div>
            <div className="stat-card">
              <span className="stat-label">Chaos experiments</span>
              <strong>{summary.counts.experiments_total}</strong>
              <a href="#/chaos">Open Chaos Lab</a>
            </div>
            <div className="stat-card">
              <span className="stat-label">Gate intakes</span>
              <strong>{summary.counts.gate_intakes_total}</strong>
              <a href="#/gate">Open Gate</a>
            </div>
            <div className="stat-card highlight">
              <span className="stat-label">Pending approvals</span>
              <strong>{summary.counts.pending_approval_count}</strong>
              <a href="#/gate">Review pending</a>
            </div>
            <div className="stat-card">
              <span className="stat-label">Findings</span>
              <strong>{summary.counts.findings_total}</strong>
              <span className="muted small-text">Stored Sentinel findings</span>
            </div>
          </div>

          <div className="two-column">
            <SectionCard title="Findings by status">
              <ul className="count-list">
                {ALL_RESULTS.map((state) => (
                  <li key={state}>
                    <StatusBadge value={state} />
                    <strong>{summary.counts.findings_by_status[state] ?? 0}</strong>
                  </li>
                ))}
              </ul>
            </SectionCard>
            <SectionCard title="Findings by severity">
              <ul className="count-list">
                {ALL_SEVERITIES.map((severity) => (
                  <li key={severity}>
                    <StatusBadge value={severity} kind="severity" />
                    <strong>{summary.counts.findings_by_severity[severity] ?? 0}</strong>
                  </li>
                ))}
              </ul>
            </SectionCard>
          </div>

          <div className="two-column">
            <SectionCard
              title="Recent jobs"
              actions={
                <a href="#/jobs" className="text-link">
                  View all jobs
                </a>
              }
            >
              {summary.recent_jobs.length === 0 ? (
                <EmptyState title="No jobs yet.">
                  Submitted analyses and experiments appear here.
                </EmptyState>
              ) : (
                <ul className="record-list">
                  {summary.recent_jobs.map((job) => (
                    <li key={job.job_id}>
                      <div className="record-heading">
                        <span>
                          <strong>{job.job_type}</strong>{' '}
                          <code className="small-text">{shortId(job.job_id)}</code>
                        </span>
                        <StatusBadge value={job.state} kind="job" />
                      </div>
                      <ProgressBar value={job.progress} label={`Job ${job.job_id} progress`} />
                      <span className="muted small-text">
                        Updated {formatTimestamp(job.updated_at)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </SectionCard>

            <SectionCard
              title="Pending approvals"
              actions={
                <a href="#/gate" className="text-link">
                  View all gates
                </a>
              }
            >
              {summary.pending_approvals.length === 0 ? (
                <EmptyState title="No gate intakes awaiting approval." />
              ) : (
                <ul className="record-list">
                  {summary.pending_approvals.map((gate) => (
                    <li key={gate.gate_id}>
                      <div className="record-heading">
                        <a href={`#/gate/${encodeURIComponent(gate.gate_id)}`}>
                          {shortId(gate.artifact_id, 24)}
                        </a>
                        <StatusBadge value={gate.state} kind="job" />
                      </div>
                      <span className="muted small-text">
                        Gate {shortId(gate.gate_id)} · policy {gate.policy_id} v
                        {gate.policy_version}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </SectionCard>
          </div>

          <div className="two-column">
            <SectionCard title="Recent artifacts">
              {summary.recent_artifacts.length === 0 ? (
                <EmptyState title="No artifacts in quarantine." />
              ) : (
                <ul className="record-list">
                  {summary.recent_artifacts.map((artifact) => (
                    <li key={artifact.artifact_id}>
                      <div className="record-heading">
                        <a href={`#/artifacts/${encodeURIComponent(artifact.artifact_id)}`}>
                          {redactDisplay(artifact.original_filename ?? artifact.artifact_id)}
                        </a>
                        <span className="muted small-text">
                          {artifact.detected_type ?? 'unknown type'}
                        </span>
                      </div>
                      <span className="muted small-text">
                        Quarantined {formatTimestamp(artifact.created_at)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </SectionCard>

            <SectionCard title="Recent workflow runs">
              {summary.recent_workflows.length === 0 ? (
                <EmptyState title="No workflow runs imported." />
              ) : (
                <ul className="record-list">
                  {summary.recent_workflows.map((run) => (
                    <li key={run.workflow_run_id}>
                      <div className="record-heading">
                        <a href={`#/workflows/${encodeURIComponent(run.workflow_run_id)}`}>
                          {redactDisplay(run.workflow_name ?? run.workflow_run_id)}
                        </a>
                        <span className="muted small-text">{run.platform}</span>
                      </div>
                      <span className="muted small-text">
                        Imported {formatTimestamp(run.imported_at)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </SectionCard>
          </div>

          <div className="two-column">
            <SectionCard title="Recent experiments">
              {summary.recent_experiments.length === 0 ? (
                <EmptyState title="No Chaos Lab experiments." />
              ) : (
                <ul className="record-list">
                  {summary.recent_experiments.map((experiment) => (
                    <li key={experiment.experiment_id}>
                      <div className="record-heading">
                        <a href={`#/chaos/${encodeURIComponent(experiment.experiment_id)}`}>
                          {experiment.scenario_id}
                        </a>
                        <StatusBadge value={experiment.result_state} />
                      </div>
                      <span className="muted small-text">
                        Seed {experiment.seed} · {formatTimestamp(experiment.created_at)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </SectionCard>

            <SectionCard title="Recent findings">
              {summary.recent_findings.length === 0 ? (
                <EmptyState title="No findings stored." />
              ) : (
                <ul className="record-list">
                  {summary.recent_findings.map((finding) => (
                    <li key={finding.finding_id}>
                      <div className="record-heading">
                        <span>
                          <strong>{finding.code}</strong> {redactDisplay(finding.message)}
                        </span>
                        <StatusBadge value={finding.status} />
                      </div>
                      <span className="muted small-text">
                        <StatusBadge value={finding.severity} kind="severity" />{' '}
                        {formatTimestamp(finding.created_at)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </SectionCard>
          </div>

          <SectionCard title="Dashboard scope and limitations">
            <KeyValue
              items={[
                { label: 'Generated at', value: formatTimestamp(summary.generated_at) },
                {
                  label: 'Gate states',
                  value:
                    Object.entries(summary.counts.gate_by_state)
                      .map(([state, count]) => `${state}: ${count}`)
                      .join(', ') || 'none recorded',
                },
                {
                  label: 'Job states',
                  value:
                    Object.entries(summary.counts.jobs_by_state)
                      .map(([state, count]) => `${state}: ${count}`)
                      .join(', ') || 'none recorded',
                },
              ]}
            />
            <ul className="bullet-list">
              {summary.limitations.map((item) => (
                <li key={item}>{redactDisplay(item)}</li>
              ))}
            </ul>
          </SectionCard>
        </div>
      )}
    </>
  );
}

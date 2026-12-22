import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  api,
  type WorkflowComparisonReport,
  type WorkflowImportReport,
  type WorkflowRun,
} from '../api';
import {
  errorMessage,
  formatTimestamp,
  formatToolVersion,
  redactDisplay,
  safeAttributeEntries,
  safeJsonText,
  shortId,
  workflowResultHint,
  workflowSearchText,
} from '../format';
import {
  BulletList,
  EmptyState,
  ErrorPanel,
  KeyValue,
  LoadingState,
  Notice,
  PageIntro,
  Pagination,
  PathField,
  SearchField,
  SectionCard,
  StatusBadge,
} from '../ui';

const PAGE_SIZE = 10;

interface WorkflowsPageProps {
  workflowRunId: string | null;
  onNavigate: (path: string) => void;
}

export function WorkflowsPage({ workflowRunId, onNavigate }: WorkflowsPageProps) {
  if (workflowRunId) {
    return <WorkflowDetail workflowRunId={workflowRunId} />;
  }
  return <WorkflowsList onNavigate={onNavigate} />;
}

function WorkflowsList({ onNavigate }: { onNavigate: (path: string) => void }) {
  const [runs, setRuns] = useState<WorkflowRun[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [search, setSearch] = useState('');
  const [platformFilter, setPlatformFilter] = useState<'all' | 'nextflow' | 'snakemake'>('all');
  const [page, setPage] = useState(1);

  const [path, setPath] = useState('');
  const [platform, setPlatform] = useState('auto');
  const [synthetic, setSynthetic] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    setReloadKey((value) => value + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    api
      .workflows(200, 0, controller.signal)
      .then((items) => {
        setRuns(items);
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

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return (runs ?? []).filter((run) => {
      if (platformFilter !== 'all' && run.platform !== platformFilter) {
        return false;
      }
      if (!term) {
        return true;
      }
      return workflowSearchText(run).includes(term);
    });
  }, [platformFilter, runs, search]);

  const pageCount = Math.ceil(filtered.length / PAGE_SIZE);
  const currentPage = Math.min(page, Math.max(1, pageCount));
  const visible = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE);

  async function handleImport(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) {
      return;
    }
    const trimmedPath = path.trim();
    if (!trimmedPath) {
      setFormError('Enter a workflow run directory or evidence file path before importing.');
      return;
    }
    setSubmitting(true);
    setFormError(null);
    try {
      const report = await api.importWorkflow(trimmedPath, platform, synthetic);
      setPath('');
      onNavigate(`#/workflows/${encodeURIComponent(report.workflow_run.workflow_run_id)}`);
    } catch (caught) {
      setFormError(errorMessage(caught));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <>
      <PageIntro
        title="Workflows"
        description="Import read-only Nextflow or Snakemake run metadata, inspect provenance, and compare stored runs."
        actions={
          <button type="button" className="button secondary" onClick={reload}>
            Refresh
          </button>
        }
      />
      <Notice tone="safety" title="Read-only metadata review.">
        Workflow evidence import does not execute workflows. Equality between runs does not prove
        reproducibility, and missing fields remain visible.
      </Notice>

      <div className="two-column wide-left">
        <SectionCard title="Import workflow evidence">
          <form className="form-grid" onSubmit={(event) => void handleImport(event)}>
            <PathField
              id="workflow-path"
              label="Run directory or evidence file path"
              kind="directory"
              className="span-2"
              value={path}
              placeholder="C:\\data\\workflow_run or /path/to/workflow_run"
              onChange={setPath}
              hint="Choose the run folder or paste its path. The backend reads only supported metadata files and stores a bounded evidence record."
            />
            <div className="field">
              <label htmlFor="workflow-platform">Platform</label>
              <select
                id="workflow-platform"
                value={platform}
                onChange={(event) => setPlatform(event.target.value)}
              >
                <option value="auto">Auto-detect</option>
                <option value="nextflow">Nextflow</option>
                <option value="snakemake">Snakemake</option>
              </select>
            </div>
            <div className="field checkbox-field">
              <label htmlFor="workflow-synthetic">
                <input
                  id="workflow-synthetic"
                  type="checkbox"
                  checked={synthetic}
                  onChange={(event) => setSynthetic(event.target.checked)}
                />
                Synthetic/test run
              </label>
            </div>
            {formError && (
              <p role="alert" className="error-text span-2">
                {redactDisplay(formError)}
              </p>
            )}
            <div className="span-2">
              <button type="submit" className="button primary" disabled={submitting}>
                {submitting ? 'Importing…' : 'Import workflow evidence'}
              </button>
            </div>
          </form>
        </SectionCard>
        <SectionCard title="Supported metadata">
          <ul className="bullet-list">
            <li>Nextflow run metadata files from a completed synthetic or test run.</li>
            <li>Snakemake metadata files with available rule and job details.</li>
            <li>Raw parameter values and unbounded metadata stay hidden in the web view.</li>
            <li>Reproducibility is reported as NOT_ASSESSED when evidence is incomplete.</li>
          </ul>
        </SectionCard>
      </div>

      <SectionCard title="Imported workflow runs">
        <div className="filter-row">
          <SearchField
            label="Search workflow runs"
            value={search}
            onChange={(value) => {
              setSearch(value);
              setPage(1);
            }}
            placeholder="Workflow, run ID, platform, or revision"
          />
          <div className="field">
            <label htmlFor="workflow-filter">Filter by platform</label>
            <select
              id="workflow-filter"
              value={platformFilter}
              onChange={(event) => {
                setPlatformFilter(event.target.value as 'all' | 'nextflow' | 'snakemake');
                setPage(1);
              }}
            >
              <option value="all">All platforms</option>
              <option value="nextflow">Nextflow</option>
              <option value="snakemake">Snakemake</option>
            </select>
          </div>
        </div>
        {loading && <LoadingState label="Loading workflow runs…" />}
        {error && !loading && <ErrorPanel message={error} onRetry={reload} />}
        {runs && !loading && !error && (
          <>
            {runs.length === 0 ? (
              <EmptyState title="No workflow runs imported yet.">
                Use the import form above to review a Nextflow or Snakemake run.
              </EmptyState>
            ) : filtered.length === 0 ? (
              <EmptyState title="No workflow runs match the current filters." />
            ) : (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Workflow run</th>
                      <th scope="col">Platform</th>
                      <th scope="col">Exit status</th>
                      <th scope="col">Missing fields</th>
                      <th scope="col">Imported</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((run) => (
                      <tr key={run.workflow_run_id}>
                        <th scope="row">
                          <a href={`#/workflows/${encodeURIComponent(run.workflow_run_id)}`}>
                            {redactDisplay(run.workflow_name ?? shortId(run.workflow_run_id, 24))}
                          </a>
                          <div className="muted small-text">
                            <code>{shortId(run.workflow_run_id, 28)}</code>
                          </div>
                        </th>
                        <td>{run.platform}</td>
                        <td>{workflowResultHint(run)}</td>
                        <td>
                          {run.missing_fields.length === 0
                            ? 'none recorded'
                            : `${run.missing_fields.length} missing`}
                        </td>
                        <td>{formatTimestamp(run.imported_at)}</td>
                      </tr>
                    ))}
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

function WorkflowDetail({ workflowRunId }: { workflowRunId: string }) {
  const [report, setReport] = useState<WorkflowImportReport | null>(null);
  const [runs, setRuns] = useState<WorkflowRun[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  const [compareRunId, setCompareRunId] = useState('');
  const [comparison, setComparison] = useState<WorkflowComparisonReport | null>(null);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [comparing, setComparing] = useState(false);

  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    setReloadKey((value) => value + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    Promise.all([
      api.workflowReport(workflowRunId, controller.signal),
      api.workflows(200, 0, controller.signal).catch(() => [] as WorkflowRun[]),
    ])
      .then(([reportData, runData]) => {
        setReport(reportData);
        setRuns(runData);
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
  }, [workflowRunId, reloadKey]);

  async function handleCompare() {
    if (comparing) {
      return;
    }
    if (!compareRunId) {
      setCompareError('Select another stored workflow run to compare.');
      return;
    }
    setComparing(true);
    setCompareError(null);
    try {
      const data = await api.workflowCompare(workflowRunId, compareRunId);
      setComparison(data);
    } catch (caught) {
      setCompareError(errorMessage(caught));
    } finally {
      setComparing(false);
    }
  }

  if (loading) {
    return <LoadingState label="Loading workflow evidence…" />;
  }
  if (error || !report) {
    return (
      <>
        <p>
          <a href="#/workflows">← Back to workflows</a>
        </p>
        <ErrorPanel message={error ?? 'Workflow run not found.'} onRetry={reload} />
      </>
    );
  }

  const run = report.workflow_run;
  const otherRuns = runs.filter((item) => item.workflow_run_id !== workflowRunId);

  return (
    <>
      <p>
        <a href="#/workflows">← Back to workflows</a>
      </p>
      <PageIntro
        title={redactDisplay(run.workflow_name ?? run.workflow_run_id)}
        description="Read-only workflow evidence, provenance graph, and run comparison."
        actions={
          <button type="button" className="button secondary" onClick={reload}>
            Refresh
          </button>
        }
      />
      <Notice tone="safety" title="Evidence review only.">
        This page does not run the workflow and does not score its quality. Reproducibility status:{' '}
        <strong>{report.reproducibility_status}</strong>.{' '}
        {redactDisplay(report.reproducibility_statement)}
      </Notice>

      <div className="stack">
        <SectionCard title="Import summary">
          <div className="summary-banner">
            <div className="status-line">
              <span className="muted small-text">Import result</span>
              <StatusBadge value={report.result_state} />
            </div>
            <span className="muted small-text">
              Generated {formatTimestamp(report.generated_at)}
            </span>
          </div>
          <KeyValue
            items={[
              { label: 'Workflow run ID', value: <code>{run.workflow_run_id}</code> },
              { label: 'Platform', value: run.platform },
              { label: 'Exit status', value: run.exit_status ?? 'not recorded' },
              { label: 'Imported at', value: formatTimestamp(run.imported_at) },
              { label: 'Started at', value: formatTimestamp(run.started_at) },
              { label: 'Completed at', value: formatTimestamp(run.completed_at) },
              { label: 'Source revision', value: run.source_revision ?? 'not recorded' },
              { label: 'Config fingerprint', value: run.config_fingerprint ?? 'not recorded' },
              {
                label: 'Parameter fingerprint',
                value: run.parameter_fingerprint ?? 'not recorded',
              },
            ]}
          />
          <p className="muted small-text">
            Raw workflow metadata and host paths are hidden by default. Parameter values are
            represented by fingerprints only.
          </p>
          <div className="two-column">
            <div>
              <h3>Missing fields</h3>
              <BulletList items={report.missing_fields} empty="No missing fields recorded." />
            </div>
            <div>
              <h3>Inferred fields</h3>
              <BulletList items={report.inferred_fields} empty="No inferred fields recorded." />
            </div>
          </div>
          <BulletList items={report.limitations} empty="No limitations recorded." />
        </SectionCard>

        <SectionCard title="Evidence records">
          {report.evidence.length === 0 ? (
            <EmptyState title="No evidence records stored." />
          ) : (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Check</th>
                    <th scope="col">Result</th>
                    <th scope="col">Tool and plugin versions</th>
                    <th scope="col">Summary</th>
                    <th scope="col">Timestamps</th>
                    <th scope="col">Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {report.evidence.map((evidence) => (
                    <tr key={evidence.evidence_id}>
                      <th scope="row">{evidence.check_name}</th>
                      <td>
                        <StatusBadge value={evidence.result_state} />
                      </td>
                      <td className="small-text">
                        <div>
                          {formatToolVersion(evidence.tool_name, evidence.tool_version)}
                        </div>
                        <div className="muted">
                          {formatToolVersion(
                            evidence.plugin_id,
                            evidence.plugin_version,
                            'plugin not recorded',
                          )}
                        </div>
                      </td>
                      <td className="small-text">
                        {redactDisplay(evidence.summary ?? 'No summary recorded.')}
                        {evidence.limitations.length > 0 && (
                          <details className="json-details">
                            <summary>Limitations</summary>
                            <BulletList items={evidence.limitations} />
                          </details>
                        )}
                      </td>
                      <td className="small-text">
                        <div>Started {formatTimestamp(evidence.started_at)}</div>
                        <div>Completed {formatTimestamp(evidence.completed_at)}</div>
                      </td>
                      <td>
                        <code className="small-text">{evidence.evidence_id}</code>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>

        <SectionCard title="Provenance graph">
          <p className="muted small-text">
            {report.nodes.length} nodes · {report.edges.length} edges · {report.inferred_edge_count}{' '}
            inferred edges. Values that look like host paths or sensitive keys are hidden.
          </p>
          <div className="two-column">
            <div>
              <h3>Nodes</h3>
              {report.nodes.length === 0 ? (
                <EmptyState title="No provenance nodes recorded." />
              ) : (
                <ul className="record-list">
                  {report.nodes.map((node) => {
                    const attributes = safeAttributeEntries(node.attributes);
                    return (
                      <li key={node.node_id}>
                        <div className="record-heading">
                          <strong>{node.node_type}</strong>
                          <code className="small-text">{node.node_id}</code>
                        </div>
                        {attributes.length > 0 ? (
                          <dl className="compact-kv">
                            {attributes.map(([key, value]) => (
                              <div key={key}>
                                <dt>{key}</dt>
                                <dd>{value}</dd>
                              </div>
                            ))}
                          </dl>
                        ) : (
                          <span className="muted small-text">
                            No displayable attributes (hidden or empty).
                          </span>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
            <div>
              <h3>Edges</h3>
              {report.edges.length === 0 ? (
                <EmptyState title="No provenance edges recorded." />
              ) : (
                <ul className="record-list">
                  {report.edges.map((edge) => (
                    <li key={edge.edge_id}>
                      <div className="record-heading">
                        <span className="small-text">
                          {edge.source_type} <code>{shortId(edge.source_id)}</code> →{' '}
                          {edge.target_type} <code>{shortId(edge.target_id)}</code>
                        </span>
                        <span className="badge-row">
                          <span className="plain-chip">{edge.relation}</span>
                          {edge.inferred && <span className="plain-chip">inferred</span>}
                        </span>
                      </div>
                      {edge.evidence_refs.length > 0 && (
                        <span className="muted small-text">
                          Evidence: {edge.evidence_refs.join(', ')}
                        </span>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </SectionCard>

        <SectionCard title="Compare with another stored run">
          <div className="filter-row">
            <div className="field grow">
              <label htmlFor="compare-run">Comparison run</label>
              <select
                id="compare-run"
                value={compareRunId}
                onChange={(event) => setCompareRunId(event.target.value)}
              >
                <option value="">Select another run</option>
                {otherRuns.map((other) => (
                  <option key={other.workflow_run_id} value={other.workflow_run_id}>
                    {other.workflow_run_id} · {other.platform}
                  </option>
                ))}
              </select>
            </div>
            <div className="field align-end">
              <button
                type="button"
                className="button primary"
                onClick={() => void handleCompare()}
                disabled={comparing || otherRuns.length === 0}
              >
                {comparing ? 'Comparing…' : 'Compare runs'}
              </button>
            </div>
          </div>
          {otherRuns.length === 0 && (
            <p className="muted small-text">Import at least two runs to compare them.</p>
          )}
          {compareError && (
            <p role="alert" className="error-text">
              {redactDisplay(compareError)}
            </p>
          )}
          {comparison && (
            <div className="stack">
              <div className="status-line">
                <span>
                  Comparison state: <strong>{comparison.comparison_state}</strong>
                </span>
                <StatusBadge value={comparison.comparison_state === 'MATCH' ? 'PASS' : 'WARNING'} />
              </div>
              <p className="notice notice-safety">{redactDisplay(comparison.notice)}</p>
              <p className="muted small-text">
                Left {comparison.left_run_id} · right {comparison.right_run_id} · generated{' '}
                {formatTimestamp(comparison.generated_at)}
              </p>
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Field</th>
                      <th scope="col">Equal</th>
                      <th scope="col">Left value</th>
                      <th scope="col">Right value</th>
                    </tr>
                  </thead>
                  <tbody>
                    {comparison.differences.map((difference) => (
                      <tr key={difference.field}>
                        <th scope="row">{difference.field}</th>
                        <td>{difference.equal ? 'yes' : 'no'}</td>
                        <td>
                          <code className="small-text">{safeJsonText(difference.left)}</code>
                        </td>
                        <td>
                          <code className="small-text">{safeJsonText(difference.right)}</code>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="two-column">
                <div>
                  <h3>Left missing fields</h3>
                  <BulletList items={comparison.left_missing_fields} />
                </div>
                <div>
                  <h3>Right missing fields</h3>
                  <BulletList items={comparison.right_missing_fields} />
                </div>
              </div>
              <BulletList items={comparison.limitations} />
            </div>
          )}
        </SectionCard>
      </div>
    </>
  );
}

import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  api,
  type Experiment,
  type ExperimentReport,
  type Job,
  type KillSwitchState,
  type ResourceBudget,
  type RunObservation,
  type ScenarioDefinition,
} from '../api';
import {
  displayPath,
  errorMessage,
  formatTimestamp,
  redactDisplay,
  safeJsonText,
  shortId,
} from '../format';
import {
  BulletList,
  EmptyState,
  ErrorPanel,
  JobMonitorCard,
  JsonDetails,
  KeyValue,
  LoadingState,
  Notice,
  PageIntro,
  Pagination,
  SearchField,
  SectionCard,
  StatusBadge,
} from '../ui';

const PAGE_SIZE = 10;

interface ChaosPageProps {
  experimentId: string | null;
}

export function ChaosPage({ experimentId }: ChaosPageProps) {
  if (experimentId) {
    return <ChaosDetail experimentId={experimentId} />;
  }
  return <ChaosHome />;
}

function BudgetList({ budget }: { budget: ResourceBudget }) {
  return (
    <KeyValue
      columns={5}
      items={[
        { label: 'Timeout', value: `${budget.timeout_seconds} s` },
        { label: 'CPU count', value: budget.cpu_count },
        { label: 'Memory', value: `${budget.memory_mb} MiB` },
        { label: 'PIDs limit', value: budget.pids_limit },
        { label: 'Max output', value: `${budget.max_output_bytes} B` },
      ]}
    />
  );
}

function ChaosHome() {
  const [scenarios, setScenarios] = useState<ScenarioDefinition[]>([]);
  const [experiments, setExperiments] = useState<Experiment[] | null>(null);
  const [killSwitch, setKillSwitch] = useState<KillSwitchState | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [search, setSearch] = useState('');
  const [resultFilter, setResultFilter] = useState('ALL');
  const [page, setPage] = useState(1);

  const [scenarioId, setScenarioId] = useState('');
  const [seed, setSeed] = useState('20261220');
  const [submitting, setSubmitting] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [job, setJob] = useState<Job | null>(null);

  const [killReason, setKillReason] = useState('Operator activated the Chaos Lab kill switch.');
  const [killError, setKillError] = useState<string | null>(null);
  const [killBusy, setKillBusy] = useState(false);

  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    setReloadKey((value) => value + 1);
  }, []);
  const refreshAfterJob = useCallback(() => {
    setError(null);
    setReloadKey((value) => value + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    Promise.all([
      api.chaosScenarios(controller.signal),
      api.chaosExperiments(200, 0, controller.signal),
      api.killSwitch(controller.signal),
    ])
      .then(([scenarioData, experimentData, killData]) => {
        setScenarios(scenarioData);
        setExperiments(experimentData);
        setKillSwitch(killData);
        setScenarioId((current) =>
          current && scenarioData.some((item) => item.scenario_id === current)
            ? current
            : (scenarioData[0]?.scenario_id ?? ''),
        );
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

  const selectedScenario = scenarios.find((item) => item.scenario_id === scenarioId) ?? null;

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return (experiments ?? []).filter((experiment) => {
      if (resultFilter !== 'ALL' && experiment.result_state !== resultFilter) {
        return false;
      }
      if (!term) {
        return true;
      }
      return [experiment.experiment_id, experiment.scenario_id, String(experiment.seed)]
        .join(' ')
        .toLowerCase()
        .includes(term);
    });
  }, [experiments, resultFilter, search]);

  const pageCount = Math.ceil(filtered.length / PAGE_SIZE);
  const currentPage = Math.min(page, Math.max(1, pageCount));
  const visible = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE);

  async function handleRun(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) {
      return;
    }
    const rawSeed = seed.trim();
    if (!/^[0-9]+$/.test(rawSeed)) {
      setRunError('Seed must be a whole number between 0 and 2147483647.');
      return;
    }
    const seedValue = Number(rawSeed);
    if (!Number.isSafeInteger(seedValue) || seedValue < 0 || seedValue > 2147483647) {
      setRunError('Seed must be a whole number between 0 and 2147483647.');
      return;
    }
    if (!scenarioId) {
      setRunError('Select a synthetic scenario.');
      return;
    }
    setSubmitting(true);
    setRunError(null);
    try {
      const submitted = await api.submitChaos(scenarioId, seedValue);
      setJob(submitted);
    } catch (caught) {
      setRunError(errorMessage(caught));
    } finally {
      setSubmitting(false);
    }
  }

  async function activateKill() {
    if (killBusy) {
      return;
    }
    if (!killReason.trim()) {
      setKillError('Enter a reason before activating the kill switch.');
      return;
    }
    setKillBusy(true);
    setKillError(null);
    try {
      const state = await api.activateKillSwitch(killReason.trim());
      setKillSwitch(state);
    } catch (caught) {
      setKillError(errorMessage(caught));
    } finally {
      setKillBusy(false);
    }
  }

  async function resetKill() {
    if (killBusy) {
      return;
    }
    setKillBusy(true);
    setKillError(null);
    try {
      const state = await api.resetKillSwitch();
      setKillSwitch(state);
    } catch (caught) {
      setKillError(errorMessage(caught));
    } finally {
      setKillBusy(false);
    }
  }

  return (
    <>
      <PageIntro
        title="Chaos Lab"
        description="Run deterministic pipeline fault scenarios against disposable LabRange synthetic targets."
        actions={
          <button type="button" className="button secondary" onClick={reload}>
            Refresh
          </button>
        }
      />
      <Notice tone="safety" title="Synthetic experiments only.">
        Faults affect disposable copies of LabRange synthetic fixtures only. A Chaos Lab result does
        not prove a workflow is safe, correct, or production resilient.
      </Notice>

      {loading && <LoadingState label="Loading Chaos Lab…" />}
      {error && !loading && <ErrorPanel message={error} onRetry={reload} />}
      {!loading && !error && (
        <div className="stack">
          <SectionCard title="Kill switch">
            <div className="summary-banner">
              <div>
                <span className="muted small-text">Current state</span>
                <div className="status-line">
                  {killSwitch?.active ? <StatusBadge value="FAIL" /> : <StatusBadge value="PASS" />}
                  <strong>
                    {killSwitch?.active ? 'Kill switch ACTIVE' : 'Kill switch inactive'}
                  </strong>
                </div>
              </div>
              {killSwitch?.active ? (
                <button
                  type="button"
                  className="button primary"
                  onClick={() => void resetKill()}
                  disabled={killBusy}
                >
                  {killBusy ? 'Resetting…' : 'Reset kill switch'}
                </button>
              ) : (
                <button
                  type="button"
                  className="button danger"
                  onClick={() => void activateKill()}
                  disabled={killBusy || killReason.trim().length === 0}
                >
                  {killBusy ? 'Activating…' : 'Activate kill switch'}
                </button>
              )}
            </div>
            {killSwitch?.active ? (
              <p className="error-text">
                Active reason: {redactDisplay(killSwitch.reason ?? 'not recorded')} · activated{' '}
                {formatTimestamp(killSwitch.activated_at)}. New experiments are blocked.
              </p>
            ) : (
              <div className="field">
                <label htmlFor="kill-reason">Kill switch reason</label>
                <input
                  id="kill-reason"
                  type="text"
                  value={killReason}
                  onChange={(event) => setKillReason(event.target.value)}
                />
              </div>
            )}
            {killError && (
              <p role="alert" className="error-text">
                {redactDisplay(killError)}
              </p>
            )}
          </SectionCard>

          <div className="two-column wide-left">
            <SectionCard title="Run allowed scenario">
              <form className="form-grid" onSubmit={(event) => void handleRun(event)}>
                <div className="field span-2">
                  <label htmlFor="chaos-scenario">Scenario</label>
                  <select
                    id="chaos-scenario"
                    value={scenarioId}
                    onChange={(event) => setScenarioId(event.target.value)}
                  >
                    {scenarios.map((scenario) => (
                      <option key={scenario.scenario_id} value={scenario.scenario_id}>
                        {scenario.title} ({scenario.scenario_id} v{scenario.scenario_version})
                      </option>
                    ))}
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="chaos-seed">Deterministic seed</label>
                  <input
                    id="chaos-seed"
                    type="number"
                    min={0}
                    max={2147483647}
                    step={1}
                    value={seed}
                    onChange={(event) => setSeed(event.target.value)}
                  />
                </div>
                <div className="field">
                  <span className="field-label">Target and mode</span>
                  <p className="readonly-value">
                    labrange-python-demo · synthetic disposable fixture
                  </p>
                </div>
                {runError && (
                  <p role="alert" className="error-text span-2">
                    {redactDisplay(runError)}
                  </p>
                )}
                <div className="span-2">
                  <button
                    type="submit"
                    className="button primary"
                    disabled={submitting || killSwitch?.active === true}
                  >
                    {submitting ? 'Submitting…' : 'Run synthetic experiment'}
                  </button>
                  {killSwitch?.active && (
                    <span className="muted small-text"> Reset the kill switch to run.</span>
                  )}
                </div>
              </form>
              {job && <JobMonitorCard job={job} onRefresh={refreshAfterJob} />}
            </SectionCard>

            <SectionCard title="Selected scenario contract">
              {selectedScenario ? (
                <div className="stack">
                  <p>{redactDisplay(selectedScenario.description)}</p>
                  <KeyValue
                    items={[
                      { label: 'Scenario ID', value: selectedScenario.scenario_id },
                      { label: 'Version', value: selectedScenario.scenario_version },
                      { label: 'Plugin', value: selectedScenario.plugin_id },
                      {
                        label: 'Safety classification',
                        value: selectedScenario.safety_classification,
                      },
                      {
                        label: 'Synthetic only',
                        value: selectedScenario.synthetic_only ? 'yes' : 'no',
                      },
                      {
                        label: 'Network required',
                        value: selectedScenario.network_required ? 'yes' : 'no',
                      },
                    ]}
                  />
                  <div>
                    <h3>Mutation</h3>
                    <p>
                      <strong>{selectedScenario.mutation.kind}</strong>:{' '}
                      {redactDisplay(selectedScenario.mutation.description)}
                    </p>
                    <p className="small-text">
                      Affected paths:{' '}
                      {selectedScenario.mutation.affected_paths.join(', ') || 'none'}
                    </p>
                  </div>
                  <div>
                    <h3>Expected observation</h3>
                    <p>{redactDisplay(selectedScenario.expected_observation.description)}</p>
                    <p className="small-text">
                      Expected fault exit:{' '}
                      {selectedScenario.expected_observation.expected_fault_exit} · error codes:{' '}
                      {selectedScenario.expected_observation.expected_error_codes.join(', ') ||
                        'none listed'}
                    </p>
                  </div>
                  <div>
                    <h3>Preconditions</h3>
                    <BulletList items={selectedScenario.preconditions} />
                  </div>
                  <div>
                    <h3>Cleanup procedure</h3>
                    <BulletList items={selectedScenario.cleanup_procedure} />
                  </div>
                  <div>
                    <h3>Allowed scope</h3>
                    <BulletList items={selectedScenario.allowed_scope} />
                  </div>
                  <div>
                    <h3>Resource budget</h3>
                    <BudgetList budget={selectedScenario.resource_budget} />
                  </div>
                </div>
              ) : (
                <EmptyState title="No scenario selected." />
              )}
            </SectionCard>
          </div>

          <SectionCard title="Stored experiments">
            <div className="filter-row">
              <SearchField
                label="Search experiments"
                value={search}
                onChange={(value) => {
                  setSearch(value);
                  setPage(1);
                }}
                placeholder="Experiment ID, scenario, or seed"
              />
              <div className="field">
                <label htmlFor="experiment-result-filter">Filter by result</label>
                <select
                  id="experiment-result-filter"
                  value={resultFilter}
                  onChange={(event) => {
                    setResultFilter(event.target.value);
                    setPage(1);
                  }}
                >
                  <option value="ALL">All result states</option>
                  <option value="PASS">PASS</option>
                  <option value="WARNING">WARNING</option>
                  <option value="FAIL">FAIL</option>
                  <option value="ERROR">ERROR</option>
                  <option value="NOT_RUN">NOT_RUN</option>
                  <option value="NEEDS_REVIEW">NEEDS_REVIEW</option>
                </select>
              </div>
            </div>
            {experiments && experiments.length === 0 ? (
              <EmptyState title="No Chaos Lab experiments yet.">
                Run an allowed scenario above to create a synthetic experiment record.
              </EmptyState>
            ) : filtered.length === 0 ? (
              <EmptyState title="No experiments match the current filters." />
            ) : (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Experiment</th>
                      <th scope="col">Scenario</th>
                      <th scope="col">Seed</th>
                      <th scope="col">Result</th>
                      <th scope="col">Created</th>
                      <th scope="col">Cleanup</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((experiment) => (
                      <tr key={experiment.experiment_id}>
                        <th scope="row">
                          <a href={`#/chaos/${encodeURIComponent(experiment.experiment_id)}`}>
                            {shortId(experiment.experiment_id, 24)}
                          </a>
                        </th>
                        <td>{experiment.scenario_id}</td>
                        <td>{experiment.seed}</td>
                        <td>
                          <StatusBadge value={experiment.result_state} />
                        </td>
                        <td>{formatTimestamp(experiment.created_at)}</td>
                        <td>{experiment.cleanup_outcome ?? 'not recorded'}</td>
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
          </SectionCard>
        </div>
      )}
    </>
  );
}

function ObservationCard({ observation }: { observation: RunObservation }) {
  return (
    <article className="card nested-card">
      <div className="card-heading">
        <h3>{observation.phase}</h3>
        <span className="plain-chip">{observation.backend}</span>
      </div>
      {observation.isolation_warning && (
        <p className="notice notice-warning">{redactDisplay(observation.isolation_warning)}</p>
      )}
      <KeyValue
        items={[
          { label: 'Isolation level', value: observation.isolation_level },
          { label: 'Exit code', value: observation.exit_code ?? 'not recorded' },
          { label: 'Timed out', value: observation.timed_out ? 'yes' : 'no' },
          { label: 'Cancelled', value: observation.cancelled ? 'yes' : 'no' },
          { label: 'Duration', value: `${observation.duration_seconds.toFixed(3)} s` },
          { label: 'Error code', value: observation.error_code ?? 'none recorded' },
          { label: 'Cleanup OK', value: observation.cleanup_ok ? 'yes' : 'no' },
          { label: 'Job ID', value: <code>{observation.job_id}</code> },
          {
            label: 'Log SHA-256',
            value: (
              <code title={observation.log_sha256}>{shortId(observation.log_sha256, 18)}</code>
            ),
          },
        ]}
      />
      <div className="two-column">
        <div>
          <h4>Outputs</h4>
          {observation.outputs.length === 0 ? (
            <p className="muted">No outputs recorded.</p>
          ) : (
            <ul className="record-list">
              {observation.outputs.map((output) => (
                <li key={output.path}>
                  <code className="small-text">{displayPath(output.path)}</code>
                  <div className="muted small-text">
                    {output.size_bytes} B · {shortId(output.sha256, 18)}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <h4>Resource usage</h4>
          <JsonDetails summary="Resource usage detail" value={observation.resource_usage} />
          <h4>Metrics</h4>
          <JsonDetails summary="Metric detail" value={observation.metrics} />
        </div>
      </div>
      <details className="json-details">
        <summary>Standard output {observation.stdout_truncated ? '(truncated)' : ''}</summary>
        <pre>{redactDisplay(observation.stdout) || '(empty)'}</pre>
      </details>
      <details className="json-details">
        <summary>Standard error {observation.stderr_truncated ? '(truncated)' : ''}</summary>
        <pre>{redactDisplay(observation.stderr) || '(empty)'}</pre>
      </details>
    </article>
  );
}

function ChaosDetail({ experimentId }: { experimentId: string }) {
  const [report, setReport] = useState<ExperimentReport | null>(null);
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
      .chaosReport(experimentId, controller.signal)
      .then((data) => {
        setReport(data);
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
  }, [experimentId, reloadKey]);

  if (loading) {
    return <LoadingState label="Loading experiment report…" />;
  }
  if (error || !report) {
    return (
      <>
        <p>
          <a href="#/chaos">← Back to Chaos Lab</a>
        </p>
        <ErrorPanel message={error ?? 'Experiment not found.'} onRetry={reload} />
      </>
    );
  }

  const experiment = report.experiment;
  return (
    <>
      <p>
        <a href="#/chaos">← Back to Chaos Lab</a>
      </p>
      <PageIntro
        title={`Experiment ${shortId(experiment.experiment_id, 26)}`}
        description="Synthetic scenario execution, observations, differences, and cleanup evidence."
        actions={
          <button type="button" className="button secondary" onClick={reload}>
            Refresh
          </button>
        }
      />
      <Notice tone="safety" title="Not a safety proof.">
        {redactDisplay(report.notice)}
      </Notice>

      <div className="stack">
        <SectionCard title="Experiment summary">
          <div className="summary-banner">
            <div className="status-line">
              <span className="muted small-text">Result state</span>
              <StatusBadge value={report.result_state} />
            </div>
            <div className="status-line">
              <span className="muted small-text">Originals unchanged</span>
              <StatusBadge value={report.originals_unchanged ? 'PASS' : 'FAIL'} />
            </div>
          </div>
          <KeyValue
            items={[
              { label: 'Experiment ID', value: <code>{experiment.experiment_id}</code> },
              {
                label: 'Scenario',
                value: `${experiment.scenario_id} v${experiment.scenario_version}`,
              },
              { label: 'Seed', value: experiment.seed },
              { label: 'Target', value: redactDisplay(experiment.target_description) },
              { label: 'Created at', value: formatTimestamp(experiment.created_at) },
              { label: 'Completed at', value: formatTimestamp(experiment.completed_at) },
              { label: 'Cleanup outcome', value: experiment.cleanup_outcome ?? 'not recorded' },
              {
                label: 'Originals unchanged',
                value: report.originals_unchanged ? 'yes' : 'no',
              },
            ]}
          />
          <p className="muted small-text">
            Target and environment details are summarized. Raw host paths and private values are not
            rendered.
          </p>
          <div className="two-column">
            <div>
              <h3>Declared limits</h3>
              <BudgetList budget={report.declared_limits} />
            </div>
            <div>
              <h3>Faulted limits</h3>
              <BudgetList budget={report.faulted_limits} />
            </div>
          </div>
        </SectionCard>

        <SectionCard title="Scenario and hygiene contract">
          <KeyValue
            items={[
              { label: 'Title', value: redactDisplay(report.scenario.title) },
              { label: 'Mutation', value: report.scenario.mutation.kind },
              { label: 'Synthetic only', value: report.scenario.synthetic_only ? 'yes' : 'no' },
              { label: 'Network required', value: report.scenario.network_required ? 'yes' : 'no' },
              {
                label: 'Safety classification',
                value: report.scenario.safety_classification,
              },
            ]}
          />
          <p>{redactDisplay(report.scenario.description)}</p>
          <div className="two-column">
            <div>
              <h3>Preconditions</h3>
              <BulletList items={report.scenario.preconditions} />
              <h3>Cleanup procedure</h3>
              <BulletList items={report.scenario.cleanup_procedure} />
            </div>
            <div>
              <h3>Allowed scope</h3>
              <BulletList items={report.scenario.allowed_scope} />
              <h3>Expected observation</h3>
              <p>{redactDisplay(report.scenario.expected_observation.description)}</p>
            </div>
          </div>
          <BulletList items={report.limitations} />
        </SectionCard>

        <SectionCard title="Baseline observation">
          <ObservationCard observation={report.baseline} />
        </SectionCard>
        <SectionCard title="Faulted observation">
          <ObservationCard observation={report.faulted} />
        </SectionCard>
        <SectionCard title="Recovery observation">
          <ObservationCard observation={report.recovery} />
        </SectionCard>

        <SectionCard title="Differences and recovery behaviour">
          <div className="two-column">
            <div>
              <h3>Deterministic differences</h3>
              <pre className="code-block">{safeJsonText(report.differences)}</pre>
            </div>
            <div>
              <h3>Recovery behaviour</h3>
              <pre className="code-block">{safeJsonText(report.recovery_behaviour)}</pre>
            </div>
          </div>
        </SectionCard>
      </div>
    </>
  );
}

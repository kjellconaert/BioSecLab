import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  api,
  type AnalysisRun,
  type Artifact,
  type GatePolicySummary,
  type Job,
  type SentinelReport,
} from '../api';
import { errorMessage, formatBytes, formatTimestamp, redactDisplay, shortId } from '../format';
import {
  EmptyState,
  ErrorPanel,
  JobMonitorCard,
  KeyValue,
  LoadingState,
  Notice,
  PageIntro,
  Pagination,
  PathField,
  SearchField,
  SectionCard,
} from '../ui';
import { SentinelReportView } from './SentinelReportView';

const PAGE_SIZE = 10;

interface ArtifactsPageProps {
  artifactId: string | null;
  onNavigate: (path: string) => void;
}

export function ArtifactsPage({ artifactId, onNavigate }: ArtifactsPageProps) {
  if (artifactId) {
    return <ArtifactDetail artifactId={artifactId} onNavigate={onNavigate} />;
  }
  return <ArtifactsList onNavigate={onNavigate} />;
}

function ArtifactsList({ onNavigate }: { onNavigate: (path: string) => void }) {
  const [artifacts, setArtifacts] = useState<Artifact[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);

  const [path, setPath] = useState('');
  const [source, setSource] = useState('local_file');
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
      .artifacts(200, 0, controller.signal)
      .then((items) => {
        setArtifacts(items);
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
    return (artifacts ?? []).filter((artifact) => {
      if (!term) {
        return true;
      }
      return [
        artifact.artifact_id,
        artifact.sha256,
        artifact.original_filename ?? '',
        artifact.detected_type ?? '',
      ]
        .join(' ')
        .toLowerCase()
        .includes(term);
    });
  }, [artifacts, search]);

  const pageCount = Math.ceil(filtered.length / PAGE_SIZE);
  const currentPage = Math.min(page, Math.max(1, pageCount));
  const visible = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) {
      return;
    }
    const trimmedPath = path.trim();
    if (!trimmedPath) {
      setFormError('Enter a local file path before importing.');
      return;
    }
    setSubmitting(true);
    setFormError(null);
    try {
      const artifact = await api.intakeArtifact(
        trimmedPath,
        source.trim() || 'local_file',
        synthetic,
      );
      setPath('');
      onNavigate(`#/artifacts/${encodeURIComponent(artifact.artifact_id)}`);
    } catch (caught) {
      setFormError(errorMessage(caught));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <>
      <PageIntro
        title="Artifacts"
        description="Import files into quarantine and review Sentinel triage, findings, and parser comparison."
        actions={
          <button type="button" className="button secondary" onClick={reload}>
            Refresh
          </button>
        }
      />
      <Notice tone="safety" title="Quarantine first.">
        Import copies the selected file into backend-controlled quarantine. The interface never
        shows raw sample metadata or storage paths.
      </Notice>
      <div className="two-column wide-left">
        <SectionCard title="Import artifact into quarantine">
          <form className="form-grid" onSubmit={(event) => void handleSubmit(event)}>
            <PathField
              id="artifact-path"
              label="Local file path"
              kind="file"
              className="span-2"
              value={path}
              placeholder="C:\\data\\sample.fastq or /path/to/file.fastq"
              onChange={setPath}
              hint="Choose a file or paste its path. The path is sent to the local backend only and is not stored in displayed content."
            />
            <div className="field">
              <label htmlFor="artifact-source">Source label</label>
              <input
                id="artifact-source"
                type="text"
                value={source}
                maxLength={256}
                onChange={(event) => setSource(event.target.value)}
              />
            </div>
            <div className="field checkbox-field">
              <label htmlFor="artifact-synthetic">
                <input
                  id="artifact-synthetic"
                  type="checkbox"
                  checked={synthetic}
                  onChange={(event) => setSynthetic(event.target.checked)}
                />
                Synthetic/test context
              </label>
            </div>
            {formError && (
              <p role="alert" className="error-text span-2">
                {redactDisplay(formError)}
              </p>
            )}
            <div className="span-2">
              <button type="submit" className="button primary" disabled={submitting}>
                {submitting ? 'Importing…' : 'Import into quarantine'}
              </button>
            </div>
          </form>
        </SectionCard>
        <SectionCard title="Artifact intake notes">
          <ul className="bullet-list">
            <li>Intake computes the SHA-256 digest and writes an immutable quarantine copy.</li>
            <li>Validation, format detection, and redaction are backend service rules.</li>
            <li>Sample identifiers and context metadata are hidden by default in this view.</li>
            <li>An imported artifact is not safe until the required checks and review finish.</li>
          </ul>
        </SectionCard>
      </div>

      <SectionCard title="Quarantined artifacts">
        <div className="filter-row">
          <SearchField
            label="Search artifacts"
            value={search}
            onChange={(value) => {
              setSearch(value);
              setPage(1);
            }}
            placeholder="Filename, artifact ID, digest, or type"
          />
        </div>
        {loading && <LoadingState label="Loading artifacts…" />}
        {error && !loading && <ErrorPanel message={error} onRetry={reload} />}
        {artifacts && !loading && !error && (
          <>
            {artifacts.length === 0 ? (
              <EmptyState title="No artifacts in quarantine yet.">
                Use the import form above to ingest a file.
              </EmptyState>
            ) : filtered.length === 0 ? (
              <EmptyState title="No artifacts match this search." />
            ) : (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Artifact</th>
                      <th scope="col">Type</th>
                      <th scope="col">Size</th>
                      <th scope="col">Quarantined</th>
                      <th scope="col">SHA-256</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((artifact) => (
                      <tr key={artifact.artifact_id}>
                        <th scope="row">
                          <a
                            href={`#/artifacts/${encodeURIComponent(artifact.artifact_id)}`}
                            onClick={(event) => {
                              event.preventDefault();
                              onNavigate(`#/artifacts/${encodeURIComponent(artifact.artifact_id)}`);
                            }}
                          >
                            {redactDisplay(artifact.original_filename ?? artifact.artifact_id)}
                          </a>
                          <div className="muted small-text">
                            <code>{shortId(artifact.artifact_id, 26)}</code>
                          </div>
                        </th>
                        <td>{artifact.detected_type ?? 'unknown'}</td>
                        <td>{formatBytes(artifact.size_bytes)}</td>
                        <td>{formatTimestamp(artifact.created_at)}</td>
                        <td>
                          <code className="small-text" title={artifact.sha256}>
                            {shortId(artifact.sha256, 18)}
                          </code>
                        </td>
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

function ArtifactDetail({
  artifactId,
  onNavigate,
}: {
  artifactId: string;
  onNavigate: (path: string) => void;
}) {
  const [artifact, setArtifact] = useState<Artifact | null>(null);
  const [analyses, setAnalyses] = useState<AnalysisRun[]>([]);
  const [policies, setPolicies] = useState<GatePolicySummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [selectedAnalysis, setSelectedAnalysis] = useState<string | null>(null);
  const [report, setReport] = useState<SentinelReport | null>(null);
  const [reportError, setReportError] = useState<string | null>(null);
  const [analysisJob, setAnalysisJob] = useState<Job | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [policyRef, setPolicyRef] = useState('');
  const [gateError, setGateError] = useState<string | null>(null);
  const [creatingGate, setCreatingGate] = useState(false);

  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    setReloadKey((value) => value + 1);
  }, []);
  const refreshAfterJob = useCallback(() => {
    setError(null);
    setReloadKey((value) => value + 1);
  }, []);
  const reportLoading = selectedAnalysis !== null && report === null && reportError === null;

  useEffect(() => {
    const controller = new AbortController();
    Promise.all([
      api.artifact(artifactId, controller.signal),
      api.artifactAnalyses(artifactId, controller.signal),
      api.gatePolicies(controller.signal).catch(() => [] as GatePolicySummary[]),
    ])
      .then(([artifactData, analysisData, policyData]) => {
        setArtifact(artifactData);
        setAnalyses(analysisData);
        setPolicies(policyData);
        setSelectedAnalysis((current) => {
          if (current && analysisData.some((item) => item.analysis_run_id === current)) {
            return current;
          }
          return analysisData[0]?.analysis_run_id ?? null;
        });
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
  }, [artifactId, reloadKey]);

  useEffect(() => {
    if (!selectedAnalysis) {
      return;
    }
    const controller = new AbortController();
    api
      .sentinelReport(selectedAnalysis, controller.signal)
      .then((data) => {
        setReport(data);
        setReportError(null);
      })
      .catch((caught: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        setReport(null);
        setReportError(errorMessage(caught));
      });
    return () => controller.abort();
  }, [selectedAnalysis, reloadKey]);

  async function submitAnalysis() {
    if (submitting) {
      return;
    }
    setSubmitting(true);
    setSubmitError(null);
    try {
      const job = await api.submitAnalysis(artifactId);
      setSelectedAnalysis(null);
      setReport(null);
      setReportError(null);
      setAnalysisJob(job);
    } catch (caught) {
      setSubmitError(errorMessage(caught));
    } finally {
      setSubmitting(false);
    }
  }

  async function createGate() {
    if (creatingGate) {
      return;
    }
    setCreatingGate(true);
    setGateError(null);
    try {
      const gate = await api.createGateIntakeFromArtifact(artifactId, policyRef || null, false);
      onNavigate(`#/gate/${encodeURIComponent(gate.gate_id)}`);
    } catch (caught) {
      setGateError(errorMessage(caught));
    } finally {
      setCreatingGate(false);
    }
  }

  if (loading) {
    return <LoadingState label="Loading artifact…" />;
  }
  if (error || !artifact) {
    return (
      <>
        <p>
          <a href="#/artifacts">← Back to artifacts</a>
        </p>
        <ErrorPanel message={error ?? 'Artifact not found.'} onRetry={reload} />
      </>
    );
  }

  return (
    <>
      <p>
        <a href="#/artifacts">← Back to artifacts</a>
      </p>
      <PageIntro
        title={redactDisplay(artifact.original_filename ?? artifact.artifact_id)}
        description="Quarantine record, Sentinel triage, parser comparison, and Gate handoff."
        actions={
          <button type="button" className="button secondary" onClick={reload}>
            Refresh
          </button>
        }
      />
      <Notice tone="safety" title="Not a safety verdict.">
        Sentinel results describe selected checks. Passing checks do not prove this artifact is
        safe, and missing checks never become PASS.
      </Notice>

      <div className="stack">
        <SectionCard title="Quarantine record and provenance">
          <KeyValue
            items={[
              { label: 'Artifact ID', value: <code>{artifact.artifact_id}</code> },
              { label: 'Detected type', value: artifact.detected_type ?? 'unknown' },
              { label: 'Size', value: formatBytes(artifact.size_bytes) },
              {
                label: 'SHA-256',
                value: <code title={artifact.sha256}>{artifact.sha256}</code>,
              },
              { label: 'Storage namespace', value: artifact.storage_namespace },
              { label: 'Quarantined at', value: formatTimestamp(artifact.created_at) },
            ]}
          />
          <p className="muted small-text">
            Sample identifiers, original metadata, and storage keys are hidden by default. Use the
            CLI or backend audit records for controlled administrative inspection.
          </p>
        </SectionCard>

        <SectionCard title="Sentinel analysis">
          <div className="button-row">
            <button
              type="button"
              className="button primary"
              onClick={() => void submitAnalysis()}
              disabled={submitting}
            >
              {submitting ? 'Submitting…' : 'Run Sentinel analysis'}
            </button>
            <span className="muted small-text">
              Runs the same backend Sentinel service as the CLI. Results are stored evidence.
            </span>
          </div>
          {submitError && (
            <p role="alert" className="error-text">
              {redactDisplay(submitError)}
            </p>
          )}
          {analysisJob && <JobMonitorCard job={analysisJob} onRefresh={refreshAfterJob} />}
          {analyses.length === 0 ? (
            <EmptyState title="No Sentinel analyses yet.">
              Submit an analysis to compute triage and parser comparison evidence.
            </EmptyState>
          ) : (
            <>
              <div className="field inline-field">
                <label htmlFor="analysis-select">Stored analysis run</label>
                <select
                  id="analysis-select"
                  value={selectedAnalysis ?? ''}
                  onChange={(event) => {
                    setSelectedAnalysis(event.target.value || null);
                    setReport(null);
                    setReportError(null);
                  }}
                >
                  {analyses.map((analysis) => (
                    <option key={analysis.analysis_run_id} value={analysis.analysis_run_id}>
                      {analysis.analysis_run_id} · {analysis.result_state} ·{' '}
                      {formatTimestamp(analysis.started_at)}
                    </option>
                  ))}
                </select>
              </div>
              {reportLoading && <LoadingState label="Loading Sentinel report…" />}
              {reportError && !reportLoading && (
                <ErrorPanel message={reportError} onRetry={reload} />
              )}
              {report && !reportLoading && (
                <>
                  {!selectedAnalysis ||
                    (analyses[0]?.analysis_run_id !== selectedAnalysis && (
                      <p className="muted small-text">
                        Viewing a historical analysis run. Select the newest run for current
                        evidence.
                      </p>
                    ))}
                  <SentinelReportView report={report} />
                </>
              )}
            </>
          )}
        </SectionCard>

        <SectionCard title="Create Gate intake from this artifact">
          <div className="form-grid">
            <div className="field span-2">
              <label htmlFor="artifact-gate-policy">Gate policy</label>
              <select
                id="artifact-gate-policy"
                value={policyRef}
                onChange={(event) => setPolicyRef(event.target.value)}
              >
                <option value="">Backend default policy</option>
                {policies.map((policy) => {
                  const ref = `${policy.policy_id}@${policy.version}`;
                  return (
                    <option key={ref} value={ref}>
                      {policy.policy_id} v{policy.version} ({policy.source})
                    </option>
                  );
                })}
              </select>
              <span className="hint">
                Gate uses stored evidence. Create the intake, then evaluate and record human
                approval on the Gate page.
              </span>
            </div>
            {gateError && (
              <p role="alert" className="error-text span-2">
                {redactDisplay(gateError)}
              </p>
            )}
            <div className="span-2">
              <button
                type="button"
                className="button secondary"
                onClick={() => void createGate()}
                disabled={creatingGate}
              >
                {creatingGate ? 'Creating intake…' : 'Create Gate intake'}
              </button>
            </div>
          </div>
        </SectionCard>
      </div>
    </>
  );
}

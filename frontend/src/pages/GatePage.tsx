import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  api,
  type ApprovalValidation,
  type ExportRecord,
  type ExportVerificationReport,
  type GateApproval,
  type GateEvaluationReport,
  type GateIntake,
  type GatePolicySummary,
} from '../api';
import {
  displayPath,
  errorMessage,
  formatBytes,
  formatTimestamp,
  formatToolVersion,
  redactDisplay,
  safeJsonText,
  shortId,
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
const GATE_STATES = [
  'ALL',
  'QUARANTINED',
  'EVALUATED',
  'APPROVED',
  'REJECTED',
  'EXPORTED',
  'INVALIDATED',
] as const;

interface GatePageProps {
  gateId: string | null;
  onNavigate: (path: string) => void;
}

export function GatePage({ gateId, onNavigate }: GatePageProps) {
  if (gateId) {
    return <GateDetail gateId={gateId} />;
  }
  return <GateList onNavigate={onNavigate} />;
}

function policyOptions(policies: GatePolicySummary[]) {
  return policies.map((policy) => {
    const ref = `${policy.policy_id}@${policy.version}`;
    return { ref, label: `${policy.policy_id} v${policy.version} (${policy.source})` };
  });
}

function GateList({ onNavigate }: { onNavigate: (path: string) => void }) {
  const [gates, setGates] = useState<GateIntake[] | null>(null);
  const [policies, setPolicies] = useState<GatePolicySummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [search, setSearch] = useState('');
  const [stateFilter, setStateFilter] = useState<(typeof GATE_STATES)[number]>('ALL');
  const [page, setPage] = useState(1);

  const [path, setPath] = useState('');
  const [policyRef, setPolicyRef] = useState('');
  const [runSentinel, setRunSentinel] = useState(true);
  const [synthetic, setSynthetic] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const [artifactId, setArtifactId] = useState('');
  const [artifactPolicyRef, setArtifactPolicyRef] = useState('');
  const [artifactRunSentinel, setArtifactRunSentinel] = useState(false);
  const [artifactSubmitting, setArtifactSubmitting] = useState(false);
  const [artifactError, setArtifactError] = useState<string | null>(null);

  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    setReloadKey((value) => value + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    Promise.all([
      api.gateIntakes(200, 0, controller.signal),
      api.gatePolicies(controller.signal).catch(() => [] as GatePolicySummary[]),
    ])
      .then(([gateData, policyData]) => {
        setGates(gateData);
        setPolicies(policyData);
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
    return (gates ?? []).filter((gate) => {
      if (stateFilter !== 'ALL' && gate.state !== stateFilter) {
        return false;
      }
      if (!term) {
        return true;
      }
      return [gate.gate_id, gate.artifact_id, gate.artifact_sha256, gate.policy_id, gate.state]
        .join(' ')
        .toLowerCase()
        .includes(term);
    });
  }, [gates, search, stateFilter]);

  const pageCount = Math.ceil(filtered.length / PAGE_SIZE);
  const currentPage = Math.min(page, Math.max(1, pageCount));
  const visible = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE);
  const options = policyOptions(policies);

  async function handleFileIntake(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) {
      return;
    }
    const trimmedPath = path.trim();
    if (!trimmedPath) {
      setFormError('Enter a local file path before creating a Gate intake.');
      return;
    }
    setSubmitting(true);
    setFormError(null);
    try {
      const gate = await api.createGateIntake(
        trimmedPath,
        policyRef || null,
        runSentinel,
        synthetic,
      );
      setPath('');
      onNavigate(`#/gate/${encodeURIComponent(gate.gate_id)}`);
    } catch (caught) {
      setFormError(errorMessage(caught));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleArtifactIntake(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (artifactSubmitting) {
      return;
    }
    const trimmedArtifactId = artifactId.trim();
    if (!trimmedArtifactId) {
      setArtifactError('Enter an artifact ID before creating a Gate intake.');
      return;
    }
    setArtifactSubmitting(true);
    setArtifactError(null);
    try {
      const gate = await api.createGateIntakeFromArtifact(
        trimmedArtifactId,
        artifactPolicyRef || null,
        artifactRunSentinel,
      );
      setArtifactId('');
      onNavigate(`#/gate/${encodeURIComponent(gate.gate_id)}`);
    } catch (caught) {
      setArtifactError(errorMessage(caught));
    } finally {
      setArtifactSubmitting(false);
    }
  }

  return (
    <>
      <PageIntro
        title="Gate"
        description="Evaluate stored evidence against policy, record explicit human approval, and export signed manifests."
        actions={
          <button type="button" className="button secondary" onClick={reload}>
            Refresh
          </button>
        }
      />
      <Notice tone="safety" title="Policy results are not proof of safety.">
        Gate evaluates stored evidence against a named policy. A PASS or WARNING outcome does not
        prove an artifact is safe. Export requires a recorded human approval.
      </Notice>

      <div className="two-column">
        <SectionCard title="Intake a local file">
          <form className="form-grid" onSubmit={(event) => void handleFileIntake(event)}>
            <PathField
              id="gate-path"
              label="Local file path"
              kind="file"
              className="span-2"
              value={path}
              placeholder="C:\\data\\sample.fastq or /path/to/file.fastq"
              onChange={setPath}
            />
            <div className="field span-2">
              <label htmlFor="gate-policy">Policy</label>
              <select
                id="gate-policy"
                value={policyRef}
                onChange={(event) => setPolicyRef(event.target.value)}
              >
                <option value="">Backend default policy</option>
                {options.map((option) => (
                  <option key={option.ref} value={option.ref}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="field checkbox-field">
              <label htmlFor="gate-run-sentinel">
                <input
                  id="gate-run-sentinel"
                  type="checkbox"
                  checked={runSentinel}
                  onChange={(event) => setRunSentinel(event.target.checked)}
                />
                Run Sentinel checks
              </label>
            </div>
            <div className="field checkbox-field">
              <label htmlFor="gate-synthetic">
                <input
                  id="gate-synthetic"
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
                {submitting ? 'Creating intake…' : 'Create Gate intake'}
              </button>
            </div>
          </form>
        </SectionCard>

        <SectionCard title="Intake an existing quarantined artifact">
          <form className="form-grid" onSubmit={(event) => void handleArtifactIntake(event)}>
            <div className="field span-2">
              <label htmlFor="gate-artifact-id">Artifact ID</label>
              <input
                id="gate-artifact-id"
                type="text"
                required
                value={artifactId}
                placeholder="artifact-…"
                onChange={(event) => setArtifactId(event.target.value)}
              />
              <span className="hint">
                Reuse stored quarantine and Sentinel evidence. Missing checks stay visible.
              </span>
            </div>
            <div className="field span-2">
              <label htmlFor="gate-artifact-policy">Policy</label>
              <select
                id="gate-artifact-policy"
                value={artifactPolicyRef}
                onChange={(event) => setArtifactPolicyRef(event.target.value)}
              >
                <option value="">Backend default policy</option>
                {options.map((option) => (
                  <option key={option.ref} value={option.ref}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="field checkbox-field">
              <label htmlFor="gate-artifact-sentinel">
                <input
                  id="gate-artifact-sentinel"
                  type="checkbox"
                  checked={artifactRunSentinel}
                  onChange={(event) => setArtifactRunSentinel(event.target.checked)}
                />
                Run new Sentinel analysis
              </label>
            </div>
            {artifactError && (
              <p role="alert" className="error-text span-2">
                {redactDisplay(artifactError)}
              </p>
            )}
            <div className="span-2">
              <button type="submit" className="button primary" disabled={artifactSubmitting}>
                {artifactSubmitting ? 'Creating intake…' : 'Create intake from artifact'}
              </button>
            </div>
          </form>
        </SectionCard>
      </div>

      <SectionCard title="Gate intakes">
        <div className="filter-row">
          <SearchField
            label="Search gate intakes"
            value={search}
            onChange={(value) => {
              setSearch(value);
              setPage(1);
            }}
            placeholder="Gate ID, artifact ID, digest, or policy"
          />
          <div className="field">
            <label htmlFor="gate-state-filter">Filter by gate state</label>
            <select
              id="gate-state-filter"
              value={stateFilter}
              onChange={(event) => {
                setStateFilter(event.target.value as (typeof GATE_STATES)[number]);
                setPage(1);
              }}
            >
              {GATE_STATES.map((state) => (
                <option key={state} value={state}>
                  {state === 'ALL' ? 'All gate states' : state}
                </option>
              ))}
            </select>
          </div>
        </div>
        {loading && <LoadingState label="Loading gate intakes…" />}
        {error && !loading && <ErrorPanel message={error} onRetry={reload} />}
        {gates && !loading && !error && (
          <>
            {gates.length === 0 ? (
              <EmptyState title="No gate intakes yet.">
                Create an intake from a local file or an existing quarantined artifact.
              </EmptyState>
            ) : filtered.length === 0 ? (
              <EmptyState title="No gate intakes match the current filters." />
            ) : (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Gate</th>
                      <th scope="col">Artifact</th>
                      <th scope="col">State</th>
                      <th scope="col">Policy</th>
                      <th scope="col">Evaluated</th>
                      <th scope="col">Updated</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((gate) => (
                      <tr key={gate.gate_id}>
                        <th scope="row">
                          <a href={`#/gate/${encodeURIComponent(gate.gate_id)}`}>
                            {shortId(gate.gate_id, 24)}
                          </a>
                        </th>
                        <td>
                          <code className="small-text">{shortId(gate.artifact_id, 26)}</code>
                          <div className="muted small-text">
                            {shortId(gate.artifact_sha256, 16)}
                          </div>
                        </td>
                        <td>
                          <span className="plain-chip">{gate.state}</span>
                        </td>
                        <td>
                          {gate.policy_id} v{gate.policy_version}
                        </td>
                        <td>{formatTimestamp(gate.policy_evaluated_at)}</td>
                        <td>{formatTimestamp(gate.updated_at)}</td>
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

function GateDetail({ gateId }: { gateId: string }) {
  const [gate, setGate] = useState<GateIntake | null>(null);
  const [policies, setPolicies] = useState<GatePolicySummary[]>([]);
  const [evaluation, setEvaluation] = useState<GateEvaluationReport | null>(null);
  const [approvals, setApprovals] = useState<GateApproval[]>([]);
  const [validation, setValidation] = useState<ApprovalValidation | null>(null);
  const [exports, setExports] = useState<ExportRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  const [policyRef, setPolicyRef] = useState('');
  const [evaluateError, setEvaluateError] = useState<string | null>(null);
  const [evaluating, setEvaluating] = useState(false);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  const [approver, setApprover] = useState('');
  const [rationale, setRationale] = useState('');
  const [decisionError, setDecisionError] = useState<string | null>(null);
  const [deciding, setDeciding] = useState(false);

  const [destination, setDestination] = useState('lab-transfer');
  const [purpose, setPurpose] = useState('Approved synthetic test transfer');
  const [exportedBy, setExportedBy] = useState('local-operator');
  const [exportError, setExportError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  const [verifications, setVerifications] = useState<Record<string, ExportVerificationReport>>({});
  const [verifyErrors, setVerifyErrors] = useState<Record<string, string>>({});
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [manifests, setManifests] = useState<Record<string, unknown>>({});
  const [manifestErrors, setManifestErrors] = useState<Record<string, string>>({});
  const [manifestLoadingId, setManifestLoadingId] = useState<string | null>(null);

  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    setReloadKey((value) => value + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    api
      .gateIntake(gateId, controller.signal)
      .then(async (gateData) => {
        const [policyData, evaluationData, approvalData, validationData, exportData] =
          await Promise.all([
            api.gatePolicies(controller.signal).catch(() => [] as GatePolicySummary[]),
            gateData.state === 'QUARANTINED'
              ? Promise.resolve(null)
              : api.gateEvaluation(gateId, controller.signal).catch(() => null),
            api.gateApprovals(gateId, controller.signal).catch(() => [] as GateApproval[]),
            api.approvalValidation(gateId, controller.signal).catch(() => null),
            api.gateExports(gateId, controller.signal).catch(() => [] as ExportRecord[]),
          ]);
        if (controller.signal.aborted) {
          return;
        }
        setGate(gateData);
        setPolicies(policyData);
        setEvaluation(evaluationData);
        setApprovals(approvalData);
        setValidation(validationData);
        setExports(exportData);
        setPolicyRef((current) => current || `${gateData.policy_id}@${gateData.policy_version}`);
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
  }, [gateId, reloadKey]);

  async function handleEvaluate() {
    if (evaluating) {
      return;
    }
    setEvaluating(true);
    setEvaluateError(null);
    setActionMessage(null);
    try {
      const result = await api.evaluateGate(gateId, policyRef || null);
      setEvaluation(result);
      setActionMessage('Policy evaluation stored. Review rules and evidence before a decision.');
      reload();
    } catch (caught) {
      setEvaluateError(errorMessage(caught));
    } finally {
      setEvaluating(false);
    }
  }

  async function handleDecision(action: 'APPROVE' | 'REJECT') {
    if (deciding) {
      return;
    }
    if (!approver.trim()) {
      setDecisionError('Enter the approver name or role before recording a decision.');
      return;
    }
    setDeciding(true);
    setDecisionError(null);
    setActionMessage(null);
    try {
      await api.decideGate(gateId, action, approver.trim(), rationale.trim());
      setRationale('');
      setActionMessage(
        action === 'APPROVE'
          ? 'Human approval recorded against the current evidence digest.'
          : 'Human rejection recorded.',
      );
      reload();
    } catch (caught) {
      setDecisionError(errorMessage(caught));
    } finally {
      setDeciding(false);
    }
  }

  async function handleExport(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (exporting) {
      return;
    }
    const trimmedDestination = destination.trim();
    const trimmedPurpose = purpose.trim();
    const trimmedExportedBy = exportedBy.trim();
    if (!trimmedDestination || !trimmedPurpose || !trimmedExportedBy) {
      setExportError('Enter the destination label, purpose, and exporter before exporting.');
      return;
    }
    setExporting(true);
    setExportError(null);
    setActionMessage(null);
    try {
      const record = await api.exportGate(
        gateId,
        trimmedDestination,
        trimmedPurpose,
        trimmedExportedBy,
      );
      setActionMessage(`Export ${record.export_id} created with signed manifest.`);
      try {
        const verification = await api.verifyExport(record.export_id);
        setVerifications((current) => ({ ...current, [record.export_id]: verification }));
      } catch (caught) {
        setVerifyErrors((current) => ({
          ...current,
          [record.export_id]: errorMessage(caught),
        }));
      }
      reload();
    } catch (caught) {
      setExportError(errorMessage(caught));
    } finally {
      setExporting(false);
    }
  }

  async function handleVerify(exportId: string) {
    setVerifyingId(exportId);
    setVerifyErrors((current) => {
      const next = { ...current };
      delete next[exportId];
      return next;
    });
    try {
      const result = await api.verifyExport(exportId);
      setVerifications((current) => ({ ...current, [exportId]: result }));
    } catch (caught) {
      setVerifyErrors((current) => ({ ...current, [exportId]: errorMessage(caught) }));
    } finally {
      setVerifyingId(null);
    }
  }

  async function handleManifest(exportId: string) {
    setManifestLoadingId(exportId);
    setManifestErrors((current) => {
      const next = { ...current };
      delete next[exportId];
      return next;
    });
    try {
      const manifest = await api.exportManifest(exportId);
      setManifests((current) => ({ ...current, [exportId]: manifest }));
    } catch (caught) {
      setManifestErrors((current) => ({ ...current, [exportId]: errorMessage(caught) }));
    } finally {
      setManifestLoadingId(null);
    }
  }

  if (loading) {
    return <LoadingState label="Loading gate intake…" />;
  }
  if (error || !gate) {
    return (
      <>
        <p>
          <a href="#/gate">← Back to Gate</a>
        </p>
        <ErrorPanel message={error ?? 'Gate intake not found.'} onRetry={reload} />
      </>
    );
  }

  const options = policyOptions(policies);
  const canDecide =
    evaluation !== null && (gate.state === 'EVALUATED' || gate.state === 'APPROVED');
  const canApprove =
    canDecide &&
    evaluation !== null &&
    (evaluation.outcome === 'PASS' || evaluation.outcome === 'WARNING');
  const canExport = gate.state === 'APPROVED' || gate.state === 'EXPORTED';

  return (
    <>
      <p>
        <a href="#/gate">← Back to Gate</a>
      </p>
      <PageIntro
        title={`Gate ${shortId(gate.gate_id, 26)}`}
        description="Policy evaluation, explicit human approval, signed export, and manifest verification."
        actions={
          <button type="button" className="button secondary" onClick={reload}>
            Refresh
          </button>
        }
      />
      <Notice tone="safety" title="Human review required.">
        Policy outcome and approval cover stored evidence only. They do not prove an artifact is
        safe, and export is blocked without an active approval.
      </Notice>

      <div className="stack">
        {actionMessage && <Notice tone="info">{actionMessage}</Notice>}
        <SectionCard title="Gate intake">
          <div className="summary-banner">
            <div className="status-line">
              <span className="muted small-text">Gate state</span>
              <span className="plain-chip">{gate.state}</span>
            </div>
            <div className="status-line">
              <span className="muted small-text">Approval validation</span>
              {validation ? (
                <StatusBadge value={validation.valid ? 'PASS' : 'FAIL'} />
              ) : (
                <span className="plain-chip">unavailable</span>
              )}
            </div>
          </div>
          <KeyValue
            items={[
              { label: 'Gate ID', value: <code>{gate.gate_id}</code> },
              { label: 'Artifact ID', value: <code>{gate.artifact_id}</code> },
              {
                label: 'Artifact SHA-256',
                value: <code title={gate.artifact_sha256}>{gate.artifact_sha256}</code>,
              },
              { label: 'Policy', value: `${gate.policy_id} v${gate.policy_version}` },
              { label: 'Checks completed', value: formatTimestamp(gate.checks_completed_at) },
              { label: 'Policy evaluated', value: formatTimestamp(gate.policy_evaluated_at) },
              { label: 'Created', value: formatTimestamp(gate.created_at) },
              { label: 'Updated', value: formatTimestamp(gate.updated_at) },
              {
                label: 'Decision ID',
                value: gate.decision_id ? <code>{gate.decision_id}</code> : 'not recorded',
              },
            ]}
          />
          {validation && !validation.valid && validation.reasons.length > 0 && (
            <BulletList items={validation.reasons} />
          )}
          <p className="muted small-text">
            Intake context metadata is hidden by default. Arbitrary import values are not rendered.
          </p>
        </SectionCard>

        <SectionCard title="Policy evaluation">
          <div className="filter-row">
            <div className="field grow">
              <label htmlFor="gate-evaluate-policy">Policy for evaluation</label>
              <select
                id="gate-evaluate-policy"
                value={policyRef}
                onChange={(event) => setPolicyRef(event.target.value)}
              >
                <option value="">Backend default policy</option>
                {options.map((option) => (
                  <option key={option.ref} value={option.ref}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="field align-end">
              <button
                type="button"
                className="button primary"
                onClick={() => void handleEvaluate()}
                disabled={evaluating}
              >
                {evaluating ? 'Evaluating…' : evaluation ? 'Re-evaluate policy' : 'Evaluate policy'}
              </button>
            </div>
          </div>
          {evaluateError && (
            <p role="alert" className="error-text">
              {redactDisplay(evaluateError)}
            </p>
          )}
          {!evaluation ? (
            <EmptyState title="No stored policy evaluation yet.">
              Evaluate the policy against stored Sentinel and workflow evidence.
            </EmptyState>
          ) : (
            <div className="stack">
              <div className="status-line">
                <span className="muted small-text">Policy outcome</span>
                <StatusBadge value={evaluation.outcome} kind="policy" />
              </div>
              <KeyValue
                items={[
                  { label: 'Decision ID', value: <code>{evaluation.decision.decision_id}</code> },
                  { label: 'Decided at', value: formatTimestamp(evaluation.decision.decided_at) },
                  {
                    label: 'Policy fingerprint',
                    value: <code>{evaluation.policy_fingerprint}</code>,
                  },
                  { label: 'Evidence digest', value: <code>{evaluation.evidence_digest}</code> },
                  {
                    label: 'Rule results',
                    value: `${evaluation.rule_results.length} rules · ${
                      evaluation.evidence.length
                    } evidence records · ${evaluation.findings.length} findings`,
                  },
                  {
                    label: 'Workflow runs',
                    value:
                      evaluation.workflow_runs.length > 0
                        ? evaluation.workflow_runs.map((run) => run.workflow_run_id).join(', ')
                        : 'none linked',
                  },
                ]}
              />
              {evaluation.decision.rationale && (
                <p className="small-text">{redactDisplay(evaluation.decision.rationale)}</p>
              )}
              <h3>Rule results</h3>
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Rule</th>
                      <th scope="col">Mandatory</th>
                      <th scope="col">Satisfied</th>
                      <th scope="col">Outcome</th>
                      <th scope="col">Condition</th>
                      <th scope="col">Detail</th>
                      <th scope="col">Evidence refs</th>
                    </tr>
                  </thead>
                  <tbody>
                    {evaluation.rule_results.map((rule) => (
                      <tr key={rule.rule_id}>
                        <th scope="row">{rule.rule_id}</th>
                        <td>{rule.mandatory ? 'yes' : 'no'}</td>
                        <td>
                          <StatusBadge value={rule.satisfied ? 'PASS' : 'FAIL'} />
                        </td>
                        <td>
                          <StatusBadge value={rule.outcome} kind="policy" />
                        </td>
                        <td>{rule.condition}</td>
                        <td className="small-text">{redactDisplay(rule.detail)}</td>
                        <td className="small-text">
                          {rule.evidence_refs.length > 0
                            ? rule.evidence_refs.join(', ')
                            : 'none recorded'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <h3>Evidence considered</h3>
              {evaluation.evidence.length === 0 ? (
                <EmptyState title="No evidence records linked." />
              ) : (
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Check</th>
                        <th scope="col">Result</th>
                        <th scope="col">Tool and plugin versions</th>
                        <th scope="col">Summary</th>
                        <th scope="col">Evidence</th>
                      </tr>
                    </thead>
                    <tbody>
                      {evaluation.evidence.map((evidence) => (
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
              <BulletList items={evaluation.limitations} />
            </div>
          )}
        </SectionCard>

        <SectionCard title="Human approval">
          <p className="muted small-text">
            A decision binds an approver, rationale, and evidence digest. A changed policy outcome
            invalidates old approval.
          </p>
          {!canDecide && (
            <Notice tone="info">
              Evaluate the policy before recording a human decision. Current gate state:{' '}
              {gate.state}.
            </Notice>
          )}
          {canDecide && !canApprove && evaluation && (
            <Notice tone="info">
              Policy outcome {evaluation.outcome} does not permit approval. Record a rejection or
              re-evaluate with a policy that accepts this evidence.
            </Notice>
          )}
          <div className="form-grid">
            <div className="field">
              <label htmlFor="approver-name">Approver name or role</label>
              <input
                id="approver-name"
                type="text"
                value={approver}
                maxLength={256}
                placeholder="e.g. review-board-operator"
                onChange={(event) => setApprover(event.target.value)}
                disabled={!canDecide}
              />
            </div>
            <div className="field span-2">
              <label htmlFor="approval-rationale">Approval rationale</label>
              <textarea
                id="approval-rationale"
                rows={3}
                value={rationale}
                maxLength={8000}
                placeholder="State what evidence you reviewed and what remains uncertain."
                onChange={(event) => setRationale(event.target.value)}
                disabled={!canDecide}
              />
            </div>
            {decisionError && (
              <p role="alert" className="error-text span-2">
                {redactDisplay(decisionError)}
              </p>
            )}
            <div className="span-2 button-row">
              <button
                type="button"
                className="button primary"
                onClick={() => void handleDecision('APPROVE')}
                disabled={!canApprove || deciding}
              >
                {deciding ? 'Recording…' : 'Approve'}
              </button>
              <button
                type="button"
                className="button danger"
                onClick={() => void handleDecision('REJECT')}
                disabled={!canDecide || deciding}
              >
                Reject
              </button>
            </div>
          </div>
          <h3>Recorded decisions</h3>
          {approvals.length === 0 ? (
            <EmptyState title="No human decisions recorded." />
          ) : (
            <ul className="record-list">
              {approvals.map((approval) => (
                <li key={approval.approval_id}>
                  <div className="record-heading">
                    <span>
                      <strong>{approval.action}</strong> by {redactDisplay(approval.approver)}
                    </span>
                    <span className="badge-row">
                      <span className="plain-chip">{approval.status}</span>
                      <StatusBadge value={approval.policy_outcome} kind="policy" />
                    </span>
                  </div>
                  <p className="small-text">
                    Decided {formatTimestamp(approval.decided_at)} · rationale:{' '}
                    {approval.rationale ? redactDisplay(approval.rationale) : 'not recorded'}
                  </p>
                  <p className="muted small-text">
                    Approval <code>{approval.approval_id}</code> · evidence digest{' '}
                    <code title={approval.evidence_digest}>
                      {shortId(approval.evidence_digest, 22)}
                    </code>
                    {approval.invalidated_reason
                      ? ` · invalidated: ${redactDisplay(approval.invalidated_reason)}`
                      : ''}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </SectionCard>

        <SectionCard title="Signed export and verification">
          {!canExport && (
            <Notice tone="info">
              Export requires an active human approval. Current gate state: {gate.state}.
            </Notice>
          )}
          <form className="form-grid" onSubmit={(event) => void handleExport(event)}>
            <div className="field">
              <label htmlFor="export-destination">Destination label</label>
              <input
                id="export-destination"
                type="text"
                required
                value={destination}
                maxLength={512}
                onChange={(event) => setDestination(event.target.value)}
                disabled={!canExport}
              />
            </div>
            <div className="field">
              <label htmlFor="export-purpose">Purpose</label>
              <input
                id="export-purpose"
                type="text"
                required
                value={purpose}
                maxLength={512}
                onChange={(event) => setPurpose(event.target.value)}
                disabled={!canExport}
              />
            </div>
            <div className="field">
              <label htmlFor="exported-by">Exported by</label>
              <input
                id="exported-by"
                type="text"
                required
                value={exportedBy}
                maxLength={128}
                onChange={(event) => setExportedBy(event.target.value)}
                disabled={!canExport}
              />
            </div>
            {exportError && (
              <p role="alert" className="error-text span-2">
                {redactDisplay(exportError)}
              </p>
            )}
            <div className="span-2">
              <button type="submit" className="button primary" disabled={!canExport || exporting}>
                {exporting ? 'Exporting…' : 'Export signed manifest'}
              </button>
            </div>
          </form>
          <p className="muted small-text">
            Signing private keys and host bundle paths are never shown. Verification uses the
            backend configured trust root.
          </p>

          <h3>Stored exports</h3>
          {exports.length === 0 ? (
            <EmptyState title="No exports created for this gate." />
          ) : (
            <ul className="record-list">
              {exports.map((record) => {
                const verification = verifications[record.export_id];
                const verifyError = verifyErrors[record.export_id];
                const manifest = manifests[record.export_id];
                const manifestError = manifestErrors[record.export_id];
                return (
                  <li key={record.export_id} className="export-card">
                    <div className="record-heading">
                      <span>
                        <strong>
                          Export <code>{shortId(record.export_id, 24)}</code>
                        </strong>
                      </span>
                      {verification && <StatusBadge value={verification.valid ? 'PASS' : 'FAIL'} />}
                    </div>
                    <KeyValue
                      items={[
                        { label: 'Exported at', value: formatTimestamp(record.exported_at) },
                        { label: 'Exported by', value: redactDisplay(record.exported_by) },
                        { label: 'Destination', value: redactDisplay(record.destination) },
                        { label: 'Purpose', value: redactDisplay(record.purpose) },
                        {
                          label: 'Manifest SHA-256',
                          value: (
                            <code title={record.manifest_sha256}>
                              {shortId(record.manifest_sha256, 22)}
                            </code>
                          ),
                        },
                        {
                          label: 'Signature SHA-256',
                          value: (
                            <code title={record.signature_sha256}>
                              {shortId(record.signature_sha256, 22)}
                            </code>
                          ),
                        },
                        { label: 'Algorithm', value: record.signature_algorithm },
                        {
                          label: 'Tool',
                          value: formatToolVersion(record.tool_name, record.tool_version),
                        },
                        { label: 'Approval ID', value: <code>{record.approval_id}</code> },
                      ]}
                    />
                    <h4>Included files</h4>
                    <div className="table-scroll">
                      <table>
                        <thead>
                          <tr>
                            <th scope="col">Path</th>
                            <th scope="col">Role</th>
                            <th scope="col">Size</th>
                            <th scope="col">SHA-256</th>
                          </tr>
                        </thead>
                        <tbody>
                          {record.included_files.map((file) => (
                            <tr key={file.path}>
                              <td>
                                <code className="small-text">{displayPath(file.path)}</code>
                              </td>
                              <td>{file.role}</td>
                              <td>{formatBytes(file.size_bytes)}</td>
                              <td>
                                <code className="small-text" title={file.sha256}>
                                  {shortId(file.sha256, 18)}
                                </code>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <div className="button-row">
                      <button
                        type="button"
                        className="button secondary small"
                        onClick={() => void handleVerify(record.export_id)}
                        disabled={verifyingId === record.export_id}
                      >
                        {verifyingId === record.export_id ? 'Verifying…' : 'Verify export'}
                      </button>
                      <button
                        type="button"
                        className="button secondary small"
                        onClick={() => void handleManifest(record.export_id)}
                        disabled={manifestLoadingId === record.export_id}
                      >
                        {manifestLoadingId === record.export_id ? 'Loading…' : 'View manifest'}
                      </button>
                    </div>
                    {verifyError && <p className="error-text">{redactDisplay(verifyError)}</p>}
                    {manifestError && <p className="error-text">{redactDisplay(manifestError)}</p>}
                    {verification && <VerificationPanel verification={verification} />}
                    {manifest !== undefined && (
                      <details className="json-details" open>
                        <summary>Manifest JSON</summary>
                        <pre>{safeJsonText(manifest)}</pre>
                      </details>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </SectionCard>
      </div>
    </>
  );
}

function VerificationPanel({ verification }: { verification: ExportVerificationReport }) {
  return (
    <div className="verification-panel">
      <div className="status-line">
        <strong>Verification {verification.valid ? 'valid' : 'invalid'}</strong>
        <StatusBadge value={verification.valid ? 'PASS' : 'FAIL'} />
      </div>
      <p className="muted small-text">
        Generated {formatTimestamp(verification.generated_at)} · trust root entries:{' '}
        {verification.trust_root_count}
      </p>
      {verification.reasons.length > 0 && <BulletList items={verification.reasons} />}
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th scope="col">Integrity check</th>
              <th scope="col">Result</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(verification.checks).map(([check, ok]) => (
              <tr key={check}>
                <th scope="row">{check}</th>
                <td>
                  <StatusBadge value={ok ? 'PASS' : 'FAIL'} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <KeyValue
        items={[
          { label: 'Artifact', value: redactDisplay(verification.artifact_name ?? 'not recorded') },
          {
            label: 'Artifact SHA-256',
            value: verification.artifact_sha256 ? (
              <code title={verification.artifact_sha256}>
                {shortId(verification.artifact_sha256, 22)}
              </code>
            ) : (
              'not recorded'
            ),
          },
          {
            label: 'Artifact size',
            value: formatBytes(verification.artifact_size_bytes),
          },
          {
            label: 'Signer certificate SHA-256',
            value: verification.signer_certificate_sha256 ? (
              <code title={verification.signer_certificate_sha256}>
                {shortId(verification.signer_certificate_sha256, 22)}
              </code>
            ) : (
              'not recorded'
            ),
          },
          {
            label: 'Tool',
            value: verification.tool_name
              ? formatToolVersion(verification.tool_name, verification.tool_version ?? 'unknown')
              : 'not recorded',
          },
          {
            label: 'Signature algorithm',
            value: verification.signature_algorithm ?? 'not recorded',
          },
        ]}
      />
      <BulletList items={verification.limitations} empty="No verification limitations recorded." />
      <p className="notice notice-safety">
        Signature verification confirms bundle integrity and signer trust only. It does not prove
        the artifact is safe.
      </p>
    </div>
  );
}

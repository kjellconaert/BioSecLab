export type ResultState = 'PASS' | 'WARNING' | 'FAIL' | 'ERROR' | 'NOT_RUN' | 'NEEDS_REVIEW';
export type PolicyOutcome = 'PASS' | 'WARNING' | 'REJECT' | 'NEEDS_REVIEW';
export type JobState = 'QUEUED' | 'RUNNING' | 'SUCCEEDED' | 'FAILED' | 'CANCELLED';
export type Severity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type GateState =
  'QUARANTINED' | 'EVALUATED' | 'APPROVED' | 'REJECTED' | 'EXPORTED' | 'INVALIDATED';

export type JsonMap = Record<string, unknown>;
export type PathPickerKind = 'file' | 'directory';

export interface PathPickerResponse {
  selected: boolean;
  kind: PathPickerKind;
  path: string | null;
}

export interface HealthResponse {
  schema_version: string;
  status: 'ok' | 'degraded';
  service: string;
  version: string;
  api_version: string;
  database: 'ok' | 'error';
  execution_mode: 'local' | 'podman';
  plugins_loaded: number;
  job_manager: { running: boolean; max_concurrency: number };
}

export interface Artifact {
  artifact_id: string;
  sha256: string;
  size_bytes: number;
  original_filename: string | null;
  detected_type: string | null;
  storage_namespace: string;
  created_at: string;
  metadata: JsonMap;
}

export interface AnalysisRun {
  analysis_run_id: string;
  artifact_ids: string[];
  analysis_type: string;
  check_names: string[];
  result_state: ResultState;
  started_at: string;
  completed_at: string | null;
  evidence_refs: string[];
  summary: string | null;
}

export interface JobError {
  code: string;
  message: string;
  details?: JsonMap;
}

export interface Job {
  job_id: string;
  job_type: string;
  state: JobState;
  progress: number;
  resource_budget: JsonMap | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  updated_at: string;
  cancel_requested: boolean;
  result: JsonMap | null;
  error: JobError | null;
}

export interface Finding {
  finding_id: string;
  analysis_run_id: string | null;
  artifact_sha256: string | null;
  code: string;
  category: string;
  severity: Severity;
  status: ResultState;
  message: string;
  explanation: string | null;
  evidence_refs: string[];
  limitations: string[];
  created_at: string;
}

export interface CheckSummary {
  evidence_id: string;
  check_name: string;
  category: string;
  result_state: ResultState;
  tool_name: string | null;
  tool_version: string | null;
  plugin_id: string | null;
  plugin_version: string | null;
  summary: string | null;
  exit_code: number | null;
  duration_seconds: number | null;
  limitations: string[];
}

export interface ParserObservation {
  parser_id: string;
  kind: string;
  tool_name: string;
  tool_version: string;
  result_state: ResultState;
  valid: boolean | null;
  record_count: number | null;
  header_present: boolean | null;
  warnings: string[];
  missing_fields: string[];
  shared_dependencies: string[];
  evidence_id: string | null;
  detail: string | null;
}

export interface ParserComparisonResult {
  format: string;
  status: ResultState;
  observations: ParserObservation[];
  compared_fields: string[];
  agreements: string[];
  disagreements: string[];
  warnings: string[];
  missing_coverage: string[];
  independence_assessment: string[];
  shared_dependencies: string[];
  limitations: string[];
  notice: string;
}

export interface SentinelReport {
  generated_at: string;
  analysis_run_id: string;
  artifact_id: string;
  artifact_sha256: string;
  artifact_size_bytes: number;
  detected_format: string;
  result_state: ResultState;
  identification: JsonMap;
  archive: JsonMap | null;
  parser_comparison: ParserComparisonResult | null;
  checks: CheckSummary[];
  findings: Finding[];
  limitations: string[];
  safety_notice: string;
}

export interface WorkflowRun {
  workflow_run_id: string;
  platform: string;
  workflow_name: string | null;
  source_revision: string | null;
  config_fingerprint: string | null;
  parameter_fingerprint: string | null;
  exit_status: number | null;
  started_at: string | null;
  completed_at: string | null;
  imported_at: string;
  input_artifact_digests: string[];
  output_artifact_digests: string[];
  missing_fields: string[];
  metadata: JsonMap;
}

export interface ProvenanceNode {
  node_id: string;
  node_type: string;
  attributes: JsonMap;
}

export interface ProvenanceEdge {
  edge_id: string;
  source_type: string;
  source_id: string;
  target_type: string;
  target_id: string;
  relation: string;
  inferred: boolean;
  evidence_refs: string[];
}

export interface WorkflowImportReport {
  generated_at: string;
  workflow_run: WorkflowRun;
  evidence: EvidenceRecord[];
  nodes: ProvenanceNode[];
  edges: ProvenanceEdge[];
  missing_fields: string[];
  inferred_fields: string[];
  inferred_edge_count: number;
  result_state: ResultState;
  reproducibility_status: string;
  reproducibility_statement: string;
  limitations: string[];
}

export interface EvidenceRecord {
  evidence_id: string;
  artifact_sha256: string | null;
  workflow_run_id: string | null;
  check_name: string;
  plugin_id: string | null;
  plugin_version: string | null;
  tool_name: string | null;
  tool_version: string | null;
  configuration: JsonMap;
  result_state: ResultState;
  summary: string | null;
  details: JsonMap;
  evidence_refs: string[];
  started_at: string | null;
  completed_at: string | null;
  limitations: string[];
  created_at: string;
}

export interface WorkflowComparisonReport {
  generated_at: string;
  left_run_id: string;
  right_run_id: string;
  comparison_state: 'MATCH' | 'DIFFERENCES';
  compared_fields: string[];
  differences: Array<{
    field: string;
    equal: boolean;
    left: unknown;
    right: unknown;
  }>;
  left_missing_fields: string[];
  right_missing_fields: string[];
  limitations: string[];
  notice: string;
}

export interface ResourceBudget {
  timeout_seconds: number;
  cpu_count: number;
  memory_mb: number;
  pids_limit: number;
  max_output_bytes: number;
}

export interface ScenarioDefinition {
  scenario_id: string;
  scenario_version: string;
  plugin_id: string;
  title: string;
  description: string;
  safety_classification: string;
  deterministic_seed_required: boolean;
  target_selectors: string[];
  preconditions: string[];
  mutation: { kind: string; description: string; affected_paths: string[] };
  allowed_scope: string[];
  resource_budget: ResourceBudget;
  expected_observation: {
    expected_fault_exit: string;
    expected_error_codes: string[];
    expect_fault_outputs: boolean;
    expect_output_difference: boolean;
    expect_log_difference: boolean;
    expect_metric_difference: boolean;
    description: string;
  };
  cleanup_procedure: string[];
  synthetic_only: boolean;
  network_required: boolean;
}

export interface KillSwitchState {
  active: boolean;
  reason: string | null;
  activated_at: string | null;
  file_backed: boolean;
  fail_closed: boolean;
}

export interface ExecutionOutput {
  path: string;
  sha256: string;
  size_bytes: number;
}

export interface RunObservation {
  phase: string;
  job_id: string;
  backend: string;
  isolation_level: string;
  isolation_warning: string | null;
  exit_code: number | null;
  timed_out: boolean;
  cancelled: boolean;
  duration_seconds: number;
  stdout: string;
  stderr: string;
  stdout_truncated: boolean;
  stderr_truncated: boolean;
  log_sha256: string;
  outputs: ExecutionOutput[];
  metrics: JsonMap | null;
  error_code: string | null;
  resource_usage: JsonMap;
  cleanup_ok: boolean;
}

export interface Experiment {
  experiment_id: string;
  scenario_id: string;
  scenario_version: string;
  seed: number;
  target_description: string;
  baseline_job_id: string | null;
  faulted_job_id: string | null;
  resource_budget: ResourceBudget;
  result_state: ResultState;
  differences: JsonMap;
  cleanup_outcome: string | null;
  created_at: string;
  completed_at: string | null;
}

export interface ExperimentReport {
  synthetic: boolean;
  notice: string;
  generated_at: string;
  experiment: Experiment;
  scenario: ScenarioDefinition;
  target: JsonMap;
  environment: JsonMap;
  declared_limits: ResourceBudget;
  faulted_limits: ResourceBudget;
  baseline: RunObservation;
  faulted: RunObservation;
  recovery: RunObservation;
  differences: JsonMap;
  recovery_behaviour: JsonMap;
  cleanup_outcome: string;
  originals_unchanged: boolean;
  result_state: ResultState;
  limitations: string[];
}

export interface GatePolicySummary {
  policy_id: string;
  version: string;
  description: string | null;
  fingerprint: string;
  source: 'builtin' | 'directory';
  rules: Array<{
    rule_id: string;
    kind: string;
    mandatory: boolean;
    outcome: string;
    description: string | null;
  }>;
}

export interface GateIntake {
  gate_id: string;
  artifact_id: string;
  artifact_sha256: string;
  state: GateState;
  policy_id: string;
  policy_version: string;
  decision_id: string | null;
  approval_id: string | null;
  import_context: JsonMap;
  checks_completed_at: string | null;
  policy_evaluated_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface RuleEvaluation {
  rule_id: string;
  kind: string;
  mandatory: boolean;
  satisfied: boolean;
  condition: string;
  outcome: PolicyOutcome;
  detail: string;
  evidence_refs: string[];
}

export interface GateEvaluationReport {
  generated_at: string;
  gate: GateIntake;
  artifact: Artifact;
  decision: {
    decision_id: string;
    policy_id: string;
    policy_version: string;
    outcome: PolicyOutcome;
    rationale: string | null;
    evidence_refs: string[];
    limitations: string[];
    decided_at: string;
    approver: string | null;
    approved_at: string | null;
  };
  policy_id: string;
  policy_version: string;
  policy_fingerprint: string;
  outcome: PolicyOutcome;
  rule_results: RuleEvaluation[];
  evidence: EvidenceRecord[];
  findings: Finding[];
  workflow_runs: WorkflowRun[];
  evidence_digest: string;
  limitations: string[];
}

export interface GateApproval {
  approval_id: string;
  gate_id: string;
  artifact_id: string;
  artifact_sha256: string;
  policy_id: string;
  policy_version: string;
  decision_id: string;
  policy_outcome: PolicyOutcome;
  evidence_digest: string;
  evidence_refs: string[];
  approver: string;
  action: 'APPROVE' | 'REJECT';
  rationale: string | null;
  status: 'ACTIVE' | 'INVALIDATED';
  invalidated_reason: string | null;
  invalidated_at: string | null;
  decided_at: string;
}

export interface GateApprovalReport {
  generated_at: string;
  gate: GateIntake;
  artifact: Artifact;
  approval: GateApproval;
  decision: GateEvaluationReport['decision'];
  evidence_digest: string;
  limitations: string[];
}

export interface ApprovalValidation {
  generated_at: string;
  gate_id: string;
  valid: boolean;
  gate: GateIntake | null;
  approval: GateApproval | null;
  reasons: string[];
}

export interface ExportIncludedFile {
  path: string;
  role: string;
  sha256: string;
  size_bytes: number;
}

export interface ExportRecord {
  export_id: string;
  gate_id: string;
  artifact_id: string;
  artifact_sha256: string;
  approval_id: string;
  manifest_sha256: string;
  signature_sha256: string;
  signature_algorithm: string;
  tool_name: string;
  tool_version: string;
  included_files: ExportIncludedFile[];
  destination: string;
  purpose: string;
  exported_by: string;
  exported_at: string;
}

export interface ExportVerificationReport {
  generated_at: string;
  bundle_directory_name: string;
  valid: boolean;
  reasons: string[];
  checks: Record<string, boolean>;
  manifest_sha256: string | null;
  signature_sha256: string | null;
  signer_certificate_sha256: string | null;
  artifact_name: string | null;
  artifact_sha256: string | null;
  artifact_size_bytes: number | null;
  tool_name: string | null;
  tool_version: string | null;
  signature_algorithm: string | null;
  trust_root_count: number;
  limitations: string[];
}

export interface DashboardSummary {
  generated_at: string;
  counts: {
    artifacts_total: number;
    artifacts_by_namespace: Record<string, number>;
    jobs_by_state: Record<string, number>;
    findings_total: number;
    findings_by_status: Record<string, number>;
    findings_by_severity: Record<string, number>;
    workflow_runs_total: number;
    experiments_total: number;
    experiments_by_result: Record<string, number>;
    gate_intakes_total: number;
    gate_by_state: Record<string, number>;
    pending_approval_count: number;
  };
  recent_jobs: Job[];
  recent_artifacts: Artifact[];
  recent_findings: Finding[];
  recent_workflows: WorkflowRun[];
  recent_experiments: Experiment[];
  pending_approvals: GateIntake[];
  limitations: string[];
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

function detailMessage(detail: unknown): string | null {
  if (typeof detail === 'string' && detail.trim()) {
    return detail;
  }
  if (Array.isArray(detail)) {
    const parts = detail.slice(0, 3).map((item) => {
      if (typeof item !== 'object' || item === null) {
        return 'Invalid request value.';
      }
      const record = item as { loc?: unknown; msg?: unknown };
      const location = Array.isArray(record.loc)
        ? record.loc.filter((part) => part !== 'body').join('.')
        : '';
      const message = typeof record.msg === 'string' ? record.msg : 'Invalid request value.';
      return location ? `${location}: ${message}` : message;
    });
    return parts.length > 0 ? parts.join('; ') : null;
  }
  return null;
}

function readError(payload: unknown, status: number): ApiError {
  if (typeof payload === 'object' && payload !== null && 'error' in payload) {
    const error = (payload as { error?: unknown }).error;
    if (typeof error === 'object' && error !== null) {
      const record = error as { code?: unknown; message?: unknown };
      const message =
        typeof record.message === 'string' ? record.message : `Request failed with HTTP ${status}`;
      const code = typeof record.code === 'string' ? record.code : 'HTTP_ERROR';
      return new ApiError(message, status, code);
    }
  }
  if (typeof payload === 'object' && payload !== null && 'detail' in payload) {
    const message = detailMessage((payload as { detail?: unknown }).detail);
    if (message) {
      return new ApiError(message, status, `HTTP_${status}`);
    }
  }
  return new ApiError(`Backend returned HTTP ${status}`, status, 'HTTP_ERROR');
}

interface RequestOptions {
  method?: string | undefined;
  body?: unknown;
  signal?: AbortSignal | undefined;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const headers = new Headers({ Accept: 'application/json' });
  const init: RequestInit = { method: options.method ?? 'GET', headers, cache: 'no-store' };
  if (options.body !== undefined) {
    headers.set('Content-Type', 'application/json');
    init.body = JSON.stringify(options.body);
  }
  if (options.signal) {
    init.signal = options.signal;
  }
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, init);
  } catch (caught) {
    if (options.signal?.aborted) {
      throw caught;
    }
    throw new ApiError(
      'Cannot reach the BioSecLab backend. Check that the local server is still running.',
      0,
      'NETWORK_ERROR',
    );
  }
  if (!response.ok) {
    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }
    throw readError(payload, response.status);
  }
  try {
    return (await response.json()) as T;
  } catch {
    throw new ApiError(
      'The backend returned a response that could not be read.',
      response.status,
      'INVALID_RESPONSE',
    );
  }
}

function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) {
      search.set(key, String(value));
    }
  }
  const text = search.toString();
  return text ? `?${text}` : '';
}

export const api = {
  health: (signal?: AbortSignal) => request<HealthResponse>('/health', { signal }),
  dashboard: (signal?: AbortSignal) => request<DashboardSummary>('/dashboard', { signal }),
  artifacts: (limit = 200, offset = 0, signal?: AbortSignal) =>
    request<Artifact[]>(`/artifacts${query({ limit, offset })}`, { signal }),
  artifact: (id: string, signal?: AbortSignal) =>
    request<Artifact>(`/artifacts/${encodeURIComponent(id)}`, { signal }),
  intakeArtifact: (path: string, source: string, synthetic: boolean) =>
    request<Artifact>('/artifacts', {
      method: 'POST',
      body: {
        path,
        source,
        context: synthetic ? { synthetic: true } : {},
        actor: 'local-operator',
      },
    }),
  artifactAnalyses: (id: string, signal?: AbortSignal) =>
    request<AnalysisRun[]>(`/artifacts/${encodeURIComponent(id)}/analyses`, { signal }),
  submitAnalysis: (artifactId: string) =>
    request<Job>(`/artifacts/${encodeURIComponent(artifactId)}/analyses`, {
      method: 'POST',
      body: { actor: 'local-operator' },
    }),
  analyses: (limit = 200, offset = 0) =>
    request<AnalysisRun[]>(`/analyses${query({ limit, offset })}`),
  sentinelReport: (analysisRunId: string, signal?: AbortSignal) =>
    request<SentinelReport>(`/analyses/${encodeURIComponent(analysisRunId)}/report`, { signal }),
  jobs: (limit = 200, offset = 0, signal?: AbortSignal) =>
    request<Job[]>(`/jobs${query({ limit, offset })}`, { signal }),
  job: (jobId: string, signal?: AbortSignal) =>
    request<Job>(`/jobs/${encodeURIComponent(jobId)}`, { signal }),
  cancelJob: (jobId: string) =>
    request<Job>(`/jobs/${encodeURIComponent(jobId)}/cancel`, { method: 'POST' }),
  findings: (limit = 100, offset = 0) => request<Finding[]>(`/findings${query({ limit, offset })}`),
  workflows: (limit = 200, offset = 0, signal?: AbortSignal) =>
    request<WorkflowRun[]>(`/workflows${query({ limit, offset })}`, { signal }),
  importWorkflow: (path: string, platform: string, synthetic: boolean) =>
    request<WorkflowImportReport>('/workflows/import', {
      method: 'POST',
      body: {
        path,
        platform: platform === 'auto' ? null : platform,
        actor: 'local-operator',
        context: synthetic ? { synthetic: true } : {},
      },
    }),
  workflowReport: (id: string, signal?: AbortSignal) =>
    request<WorkflowImportReport>(`/workflows/${encodeURIComponent(id)}/report`, { signal }),
  workflowCompare: (left: string, right: string, signal?: AbortSignal) =>
    request<WorkflowComparisonReport>(`/workflows/compare${query({ left, right })}`, {
      signal,
    }),
  chaosScenarios: (signal?: AbortSignal) =>
    request<ScenarioDefinition[]>('/chaos/scenarios', { signal }),
  chaosExperiments: (limit = 200, offset = 0, signal?: AbortSignal) =>
    request<Experiment[]>(`/chaos/experiments${query({ limit, offset })}`, { signal }),
  chaosReport: (id: string, signal?: AbortSignal) =>
    request<ExperimentReport>(`/chaos/experiments/${encodeURIComponent(id)}/report`, {
      signal,
    }),
  submitChaos: (scenarioId: string, seed: number) =>
    request<Job>('/chaos/experiments', {
      method: 'POST',
      body: {
        scenario_id: scenarioId,
        seed,
        target_id: 'labrange-python-demo',
        mode: 'synthetic',
        actor: 'local-operator',
      },
    }),
  killSwitch: (signal?: AbortSignal) => request<KillSwitchState>('/chaos/kill-switch', { signal }),
  activateKillSwitch: (reason: string) =>
    request<KillSwitchState>('/chaos/kill-switch', {
      method: 'POST',
      body: { reason, actor: 'local-operator' },
    }),
  resetKillSwitch: () =>
    request<KillSwitchState>('/chaos/kill-switch/reset', {
      method: 'POST',
      body: { actor: 'local-operator' },
    }),
  gatePolicies: (signal?: AbortSignal) =>
    request<GatePolicySummary[]>('/gate/policies', { signal }),
  gateIntakes: (limit = 200, offset = 0, signal?: AbortSignal) =>
    request<GateIntake[]>(`/gate/intakes${query({ limit, offset })}`, { signal }),
  gateIntake: (id: string, signal?: AbortSignal) =>
    request<GateIntake>(`/gate/intakes/${encodeURIComponent(id)}`, { signal }),
  gateEvaluation: (id: string, signal?: AbortSignal) =>
    request<GateEvaluationReport>(`/gate/intakes/${encodeURIComponent(id)}/evaluation`, {
      signal,
    }),
  createGateIntake: (
    path: string,
    policyRef: string | null,
    runSentinel: boolean,
    synthetic: boolean,
  ) =>
    request<GateIntake>('/gate/intakes', {
      method: 'POST',
      body: {
        path,
        policy_ref: policyRef,
        run_sentinel: runSentinel,
        import_context: synthetic ? { synthetic: true } : {},
        actor: 'local-operator',
        source: 'web_intake',
      },
    }),
  createGateIntakeFromArtifact: (
    artifactId: string,
    policyRef: string | null,
    runSentinel: boolean,
  ) =>
    request<GateIntake>(`/gate/artifacts/${encodeURIComponent(artifactId)}/intake`, {
      method: 'POST',
      body: {
        policy_ref: policyRef,
        run_sentinel: runSentinel,
        import_context: {},
        actor: 'local-operator',
        source: 'web_existing_artifact',
      },
    }),
  evaluateGate: (id: string, policyRef: string | null) =>
    request<GateEvaluationReport>(`/gate/intakes/${encodeURIComponent(id)}/evaluate`, {
      method: 'POST',
      body: { policy_ref: policyRef, actor: 'local-operator' },
    }),
  decideGate: (id: string, action: 'APPROVE' | 'REJECT', approver: string, rationale: string) =>
    request<GateApprovalReport>(`/gate/intakes/${encodeURIComponent(id)}/decisions`, {
      method: 'POST',
      body: { action, approver, rationale: rationale || null, actor: approver },
    }),
  gateApprovals: (id: string, signal?: AbortSignal) =>
    request<GateApproval[]>(`/gate/intakes/${encodeURIComponent(id)}/approvals`, { signal }),
  approvalValidation: (id: string, signal?: AbortSignal) =>
    request<ApprovalValidation>(`/gate/intakes/${encodeURIComponent(id)}/approval`, { signal }),
  exportGate: (id: string, destination: string, purpose: string, exportedBy: string) =>
    request<ExportRecord>(`/gate/intakes/${encodeURIComponent(id)}/exports`, {
      method: 'POST',
      body: {
        destination,
        purpose,
        exported_by: exportedBy,
        export_context: {},
      },
    }),
  gateExports: (id: string, signal?: AbortSignal) =>
    request<ExportRecord[]>(`/gate/intakes/${encodeURIComponent(id)}/exports`, { signal }),
  verifyExport: (exportId: string, signal?: AbortSignal) =>
    request<ExportVerificationReport>(`/gate/exports/${encodeURIComponent(exportId)}/verify`, {
      signal,
    }),
  exportManifest: (exportId: string, signal?: AbortSignal) =>
    request<JsonMap>(`/gate/exports/${encodeURIComponent(exportId)}/manifest`, { signal }),
  selectPath: (kind: PathPickerKind) =>
    request<PathPickerResponse>('/system/select-path', { method: 'POST', body: { kind } }),
};

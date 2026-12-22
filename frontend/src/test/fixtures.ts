import { vi } from 'vitest';
import type {
  AnalysisRun,
  ApprovalValidation,
  Artifact,
  DashboardSummary,
  EvidenceRecord,
  Experiment,
  ExperimentReport,
  ExportRecord,
  ExportVerificationReport,
  GateApproval,
  GateEvaluationReport,
  GateIntake,
  GatePolicySummary,
  HealthResponse,
  Job,
  ParserComparisonResult,
  RunObservation,
  ScenarioDefinition,
  SentinelReport,
  WorkflowComparisonReport,
  WorkflowImportReport,
  WorkflowRun,
} from '../api';

export interface MockRoute {
  method?: string;
  path: string;
  handler: (url: URL, init: RequestInit) => Response | Promise<Response>;
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

export function apiError(status: number, code: string, message: string): Response {
  return jsonResponse({ schema_version: '1.0', error: { code, message } }, status);
}

export function readBody(init: RequestInit): Record<string, unknown> {
  return JSON.parse(String(init.body ?? '{}')) as Record<string, unknown>;
}

export function createFetchMock(routes: MockRoute[]) {
  const allRoutes = routes.some((route) => route.path === '/api/v1/health')
    ? routes
    : [
        ...routes,
        {
          method: 'GET',
          path: '/api/v1/health',
          handler: () => jsonResponse(makeHealth()),
        },
      ];
  return vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const raw =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(raw, 'http://localhost');
    const method = (init.method ?? 'GET').toUpperCase();
    const route = allRoutes.find(
      (candidate) =>
        candidate.path === url.pathname && (candidate.method ?? 'GET').toUpperCase() === method,
    );
    if (!route) {
      return apiError(404, 'MOCK_NOT_FOUND', `No mock route for ${method} ${url.pathname}`);
    }
    return route.handler(url, init);
  });
}

export function makeHealth(overrides: Partial<HealthResponse> = {}): HealthResponse {
  return {
    schema_version: '1.0',
    status: 'ok',
    service: 'BioSecLab',
    version: '0.1.0.dev0',
    api_version: 'v1',
    database: 'ok',
    execution_mode: 'local',
    plugins_loaded: 11,
    job_manager: { running: true, max_concurrency: 2 },
    ...overrides,
  };
}

export function makeArtifact(overrides: Partial<Artifact> = {}): Artifact {
  return {
    artifact_id: 'artifact-67c2afad5a20696eb44aca01132d71c5',
    sha256: '67c2afad5a20696eb44aca01132d71c5fa885b971cae2d227742a90afdc469b8',
    size_bytes: 1024,
    original_filename: 'PATIENT-123.fastq',
    detected_type: 'fastq',
    storage_namespace: 'quarantine',
    created_at: '2026-12-20T09:00:00Z',
    metadata: {
      context: { sample_id: 'PATIENT-123', secret: 'do-not-show-this' },
      storage_key: 'quarantine/secret/internal/path',
    },
    ...overrides,
  };
}

export function makeAnalysisRun(overrides: Partial<AnalysisRun> = {}): AnalysisRun {
  return {
    analysis_run_id: 'analysis-1',
    artifact_ids: ['artifact-67c2afad5a20696eb44aca01132d71c5'],
    analysis_type: 'sentinel',
    check_names: ['format.triage', 'fastq.records'],
    result_state: 'WARNING',
    started_at: '2026-12-20T09:01:00Z',
    completed_at: '2026-12-20T09:01:05Z',
    evidence_refs: ['ev-1', 'ev-2'],
    summary: 'Selected checks completed with warnings.',
    ...overrides,
  };
}

export function makeJob(overrides: Partial<Job> = {}): Job {
  return {
    job_id: 'job-1',
    job_type: 'sentinel.analysis',
    state: 'RUNNING',
    progress: 40,
    resource_budget: null,
    created_at: '2026-12-20T09:01:00Z',
    started_at: '2026-12-20T09:01:01Z',
    finished_at: null,
    updated_at: '2026-12-20T09:01:02Z',
    cancel_requested: false,
    result: null,
    error: null,
    ...overrides,
  };
}

export function makeFinding(
  overrides: Partial<SentinelReport['findings'][number]> = {},
): SentinelReport['findings'][number] {
  return {
    finding_id: 'finding-1',
    analysis_run_id: 'analysis-1',
    artifact_sha256: makeArtifact().sha256,
    code: 'FASTQ_EXTERNAL_VALIDATOR_MISSING',
    category: 'validation',
    severity: 'MEDIUM',
    status: 'WARNING',
    message: 'Independent external FASTQ validator is not available.',
    explanation: 'This check ran with reduced coverage.',
    evidence_refs: ['ev-2'],
    limitations: ['External validator absence lowers confidence.'],
    created_at: '2026-12-20T09:01:05Z',
    ...overrides,
  };
}

export function makeParserComparison(
  overrides: Partial<ParserComparisonResult> = {},
): ParserComparisonResult {
  return {
    format: 'fastq',
    status: 'WARNING',
    observations: [
      {
        parser_id: 'parser.core',
        kind: 'internal',
        tool_name: 'biofile-core',
        tool_version: '1.0.0',
        result_state: 'PASS',
        valid: true,
        record_count: 4,
        header_present: true,
        warnings: [],
        missing_fields: [],
        shared_dependencies: ['python-stdlib'],
        evidence_id: 'ev-parser-1',
        detail: null,
      },
      {
        parser_id: 'parser.external',
        kind: 'external',
        tool_name: 'seqkit',
        tool_version: '2.8.0',
        result_state: 'ERROR',
        valid: null,
        record_count: null,
        header_present: null,
        warnings: ['External validator unavailable.'],
        missing_fields: ['record_count'],
        shared_dependencies: ['python-stdlib'],
        evidence_id: 'ev-parser-2',
        detail: null,
      },
    ],
    compared_fields: ['valid', 'record_count', 'header_present'],
    agreements: ['Internal parser accepted record structure.'],
    disagreements: ['External parser produced no record count.'],
    warnings: ['External validator unavailable.'],
    missing_coverage: ['Third-party cross-check did not run.'],
    independence_assessment: ['Parsers share python-stdlib and are not fully independent.'],
    shared_dependencies: ['python-stdlib'],
    limitations: ['Differential parsing compares only available parser observations.'],
    notice: 'Parser comparison does not prove file safety or semantic correctness.',
    ...overrides,
  };
}

export function makeSentinelReport(overrides: Partial<SentinelReport> = {}): SentinelReport {
  return {
    generated_at: '2026-12-20T09:01:05Z',
    analysis_run_id: 'analysis-1',
    artifact_id: makeArtifact().artifact_id,
    artifact_sha256: makeArtifact().sha256,
    artifact_size_bytes: 1024,
    detected_format: 'fastq',
    result_state: 'WARNING',
    identification: { format: 'fastq' },
    archive: null,
    parser_comparison: makeParserComparison(),
    checks: [
      {
        evidence_id: 'ev-1',
        check_name: 'format.triage',
        category: 'identification',
        result_state: 'PASS',
        tool_name: 'biofile-sentinel',
        tool_version: '1.0.0',
        plugin_id: 'bioseclab.sentinel.format',
        plugin_version: '1.0.0',
        summary: 'Format triage completed.',
        exit_code: 0,
        duration_seconds: 0.12,
        limitations: ['Format detection uses bounded signatures.'],
      },
      {
        evidence_id: 'ev-2',
        check_name: 'fastq.records',
        category: 'validation',
        result_state: 'WARNING',
        tool_name: 'biofile-core',
        tool_version: '1.0.0',
        plugin_id: 'bioseclab.sentinel.fastq',
        plugin_version: '1.0.0',
        summary: 'Record validation completed with reduced coverage.',
        exit_code: 0,
        duration_seconds: 0.31,
        limitations: ['External validator absent.'],
      },
    ],
    findings: [
      makeFinding(),
      makeFinding({
        finding_id: 'finding-2',
        code: 'PARSER_COVERAGE_GAP',
        severity: 'LOW',
        status: 'NOT_RUN',
        message: 'External parser did not run.',
        explanation: null,
        evidence_refs: ['ev-parser-2'],
        limitations: [],
      }),
    ],
    limitations: ['Selected checks do not cover all failure modes.'],
    safety_notice:
      'Selected checks do not prove this artifact is safe, and missing checks never become PASS.',
    ...overrides,
  };
}

export function makeWorkflowRun(overrides: Partial<WorkflowRun> = {}): WorkflowRun {
  return {
    workflow_run_id: 'run-1',
    platform: 'nextflow',
    workflow_name: 'synthetic-pipeline',
    source_revision: 'abc123def456',
    config_fingerprint: 'config-fp-1',
    parameter_fingerprint: 'param-fp-1',
    exit_status: 0,
    started_at: '2026-12-20T08:00:00Z',
    completed_at: '2026-12-20T08:05:00Z',
    imported_at: '2026-12-20T09:10:00Z',
    input_artifact_digests: [makeArtifact().sha256],
    output_artifact_digests: ['aaaa1111bbbb2222'],
    missing_fields: [],
    metadata: { sample_id: 'S-99', path: '/home/private/hidden' },
    ...overrides,
  };
}

export function makeEvidenceRecord(overrides: Partial<EvidenceRecord> = {}): EvidenceRecord {
  return {
    evidence_id: 'wf-ev-1',
    artifact_sha256: makeArtifact().sha256,
    workflow_run_id: 'run-1',
    check_name: 'workflow.metadata.import',
    plugin_id: 'bioseclab.workflow',
    plugin_version: '1.0.0',
    tool_name: 'workflow-assurance',
    tool_version: '1.0.0',
    configuration: { platform: 'nextflow' },
    result_state: 'WARNING',
    summary: 'Metadata imported with inferred fields.',
    details: {},
    evidence_refs: [],
    started_at: '2026-12-20T09:10:00Z',
    completed_at: '2026-12-20T09:10:01Z',
    limitations: ['Read-only import.'],
    created_at: '2026-12-20T09:10:01Z',
    ...overrides,
  };
}

export function makeWorkflowReport(run: WorkflowRun = makeWorkflowRun()): WorkflowImportReport {
  return {
    generated_at: '2026-12-20T09:10:01Z',
    workflow_run: run,
    evidence: [makeEvidenceRecord({ workflow_run_id: run.workflow_run_id })],
    nodes: [
      {
        node_id: 'process:align',
        node_type: 'process',
        attributes: {
          name: 'align',
          path: '/home/private/run.sh',
          sample_id: 'S-99',
          container: 'docker://example/align:1.0',
        },
      },
    ],
    edges: [
      {
        edge_id: 'edge-1',
        source_type: 'process',
        source_id: 'process:align',
        target_type: 'artifact',
        target_id: 'reads.fastq',
        relation: 'uses',
        inferred: true,
        evidence_refs: ['wf-ev-1'],
      },
    ],
    missing_fields: [],
    inferred_fields: ['process.container'],
    inferred_edge_count: 1,
    result_state: 'WARNING',
    reproducibility_status: 'NOT_ASSESSED',
    reproducibility_statement: 'The import is read-only and does not assess reproducibility.',
    limitations: ['Run comparison is not proof of reproducibility.'],
  };
}

export function makeWorkflowComparison(
  overrides: Partial<WorkflowComparisonReport> = {},
): WorkflowComparisonReport {
  return {
    generated_at: '2026-12-20T09:12:00Z',
    left_run_id: 'run-1',
    right_run_id: 'run-2',
    comparison_state: 'DIFFERENCES',
    compared_fields: ['workflow_name', 'parameter_fingerprint'],
    differences: [
      {
        field: 'workflow_name',
        equal: true,
        left: 'synthetic-pipeline',
        right: 'synthetic-pipeline',
      },
      {
        field: 'parameter_fingerprint',
        equal: false,
        left: 'param-fp-1',
        right: 'param-fp-2',
      },
    ],
    left_missing_fields: [],
    right_missing_fields: ['output_artifact_digests'],
    limitations: ['Equality does not prove reproducibility.'],
    notice:
      'Run comparison shows recorded differences only. Equality does not prove reproducibility.',
    ...overrides,
  };
}

export function makeScenario(overrides: Partial<ScenarioDefinition> = {}): ScenarioDefinition {
  return {
    scenario_id: 'truncated-input-copy',
    scenario_version: '1.0.0',
    plugin_id: 'bioseclab.chaos.truncated-input-copy',
    title: 'Truncated input copy',
    description: 'Truncates a disposable copy of a synthetic input before execution.',
    safety_classification: 'operational_data_integrity',
    deterministic_seed_required: true,
    target_selectors: ['labrange-python-demo'],
    preconditions: ['Synthetic fixture is valid before the run.'],
    mutation: {
      kind: 'truncate_input_copy',
      description: 'Truncates input copy to half of its bytes.',
      affected_paths: ['inputs/reads.fastq'],
    },
    allowed_scope: ['Disposable workspace copy only.'],
    resource_budget: {
      timeout_seconds: 30,
      cpu_count: 1,
      memory_mb: 256,
      pids_limit: 64,
      max_output_bytes: 65536,
    },
    expected_observation: {
      expected_fault_exit: 'nonzero',
      expected_error_codes: ['TRUNCATED_FASTQ'],
      expect_fault_outputs: false,
      expect_output_difference: true,
      expect_log_difference: true,
      expect_metric_difference: true,
      description: 'Faulted run rejects the truncated input and recovery succeeds.',
    },
    cleanup_procedure: ['Delete disposable workspace.'],
    synthetic_only: true,
    network_required: false,
    ...overrides,
  };
}

export function makeObservation(
  phase: string,
  overrides: Partial<RunObservation> = {},
): RunObservation {
  return {
    phase,
    job_id: `${phase}-job`,
    backend: 'local_subprocess',
    isolation_level: 'weak_local',
    isolation_warning: 'Local subprocess execution provides weak isolation.',
    exit_code: phase === 'faulted' ? 1 : 0,
    timed_out: false,
    cancelled: false,
    duration_seconds: 0.25,
    stdout: `${phase} output`,
    stderr: phase === 'faulted' ? 'TRUNCATED_FASTQ: input ended early' : '',
    stdout_truncated: false,
    stderr_truncated: false,
    log_sha256: 'logdigest1234567890',
    outputs:
      phase === 'faulted'
        ? []
        : [
            {
              path: phase === 'faulted' ? 'outputs/result.txt' : '/home/private/workspace/out.txt',
              sha256: 'outdigest1234567890',
              size_bytes: 32,
            },
          ],
    metrics: { records_processed: phase === 'faulted' ? 0 : 4 },
    error_code: phase === 'faulted' ? 'TRUNCATED_FASTQ' : null,
    resource_usage: { max_rss_kb: 1024 },
    cleanup_ok: true,
    ...overrides,
  };
}

export function makeExperiment(overrides: Partial<Experiment> = {}): Experiment {
  return {
    experiment_id: 'experiment-1',
    scenario_id: 'truncated-input-copy',
    scenario_version: '1.0.0',
    seed: 20261220,
    target_description: 'labrange-python-demo synthetic fixture',
    baseline_job_id: 'baseline-job',
    faulted_job_id: 'faulted-job',
    resource_budget: makeScenario().resource_budget,
    result_state: 'PASS',
    differences: { expected_fault_exit_observed: true, evidence_id: 'chaos-ev-1' },
    cleanup_outcome: 'CLEANED',
    created_at: '2026-12-20T09:20:00Z',
    completed_at: '2026-12-20T09:20:02Z',
    ...overrides,
  };
}

export function makeExperimentReport(overrides: Partial<ExperimentReport> = {}): ExperimentReport {
  const scenario = makeScenario();
  return {
    synthetic: true,
    notice:
      'SYNTHETIC CHAOS EXPERIMENT ONLY. Faults affect disposable synthetic fixture copies only and do not prove safety.',
    generated_at: '2026-12-20T09:20:02Z',
    experiment: makeExperiment(),
    scenario,
    target: { target_id: 'labrange-python-demo', path: '/home/private/fixture' },
    environment: { host: 'private-host', backend: 'local_subprocess' },
    declared_limits: scenario.resource_budget,
    faulted_limits: scenario.resource_budget,
    baseline: makeObservation('baseline'),
    faulted: makeObservation('faulted'),
    recovery: makeObservation('recovery'),
    differences: { expected_fault_exit_observed: true, recovery_ok: true },
    recovery_behaviour: { recovery_exit_code: 0, originals_unchanged: true },
    cleanup_outcome: 'CLEANED',
    originals_unchanged: true,
    result_state: 'PASS',
    limitations: [
      'One deterministic synthetic scenario does not prove safety or production resilience.',
    ],
    ...overrides,
  };
}

export function makePolicy(overrides: Partial<GatePolicySummary> = {}): GatePolicySummary {
  return {
    policy_id: 'default',
    version: '1.0.0',
    description: 'Default BioSecLab gate policy.',
    fingerprint: 'policy-fp-1',
    source: 'builtin',
    rules: [
      {
        rule_id: 'sentinel-findings',
        kind: 'sentinel',
        mandatory: true,
        outcome: 'WARNING',
        description: 'Require Sentinel evidence.',
      },
    ],
    ...overrides,
  };
}

export function makeGate(overrides: Partial<GateIntake> = {}): GateIntake {
  return {
    gate_id: 'gate-1',
    artifact_id: makeArtifact().artifact_id,
    artifact_sha256: makeArtifact().sha256,
    state: 'QUARANTINED',
    policy_id: 'default',
    policy_version: '1.0.0',
    decision_id: null,
    approval_id: null,
    import_context: { sample_id: 'S-99' },
    checks_completed_at: null,
    policy_evaluated_at: null,
    created_at: '2026-12-20T09:30:00Z',
    updated_at: '2026-12-20T09:30:00Z',
    ...overrides,
  };
}

export function makeGateEvaluation(
  gate: GateIntake = makeGate({ state: 'EVALUATED' }),
  overrides: Partial<GateEvaluationReport> = {},
): GateEvaluationReport {
  const artifact = makeArtifact();
  return {
    generated_at: '2026-12-20T09:31:00Z',
    gate,
    artifact,
    decision: {
      decision_id: 'decision-1',
      policy_id: 'default',
      policy_version: '1.0.0',
      outcome: 'WARNING',
      rationale: 'Policy evaluated stored evidence with warnings.',
      evidence_refs: ['ev-1', 'ev-2'],
      limitations: ['Policy evaluation covers stored evidence only.'],
      decided_at: '2026-12-20T09:31:00Z',
      approver: null,
      approved_at: null,
    },
    policy_id: 'default',
    policy_version: '1.0.0',
    policy_fingerprint: 'policy-fp-1',
    outcome: 'WARNING',
    rule_results: [
      {
        rule_id: 'artifact.integrity',
        kind: 'integrity',
        mandatory: true,
        satisfied: true,
        condition: 'equals',
        outcome: 'PASS',
        detail: 'Artifact digest is intact.',
        evidence_refs: ['ev-1'],
      },
      {
        rule_id: 'sentinel.findings',
        kind: 'sentinel',
        mandatory: true,
        satisfied: true,
        condition: 'no_fail',
        outcome: 'WARNING',
        detail: 'Sentinel recorded warnings for missing external validators.',
        evidence_refs: ['ev-2'],
      },
    ],
    evidence: [
      makeEvidenceRecord({
        evidence_id: 'gate-ev-1',
        check_name: 'gate.policy.evaluation',
        result_state: 'WARNING',
      }),
    ],
    findings: [makeFinding()],
    workflow_runs: [makeWorkflowRun()],
    evidence_digest: 'evidence-digest-1234567890abcdef',
    limitations: ['A policy outcome is not a proof of safety.'],
    ...overrides,
  };
}

export function makeApproval(overrides: Partial<GateApproval> = {}): GateApproval {
  return {
    approval_id: 'approval-1',
    gate_id: 'gate-1',
    artifact_id: makeArtifact().artifact_id,
    artifact_sha256: makeArtifact().sha256,
    policy_id: 'default',
    policy_version: '1.0.0',
    decision_id: 'decision-1',
    policy_outcome: 'WARNING',
    evidence_digest: 'evidence-digest-1234567890abcdef',
    evidence_refs: ['ev-1', 'ev-2'],
    approver: 'review-operator',
    action: 'APPROVE',
    rationale: 'Reviewed warnings and accepted for synthetic transfer.',
    status: 'ACTIVE',
    invalidated_reason: null,
    invalidated_at: null,
    decided_at: '2026-12-20T09:32:00Z',
    ...overrides,
  };
}

export function makeApprovalValidation(
  overrides: Partial<ApprovalValidation> = {},
): ApprovalValidation {
  return {
    generated_at: '2026-12-20T09:32:00Z',
    gate_id: 'gate-1',
    valid: false,
    gate: null,
    approval: null,
    reasons: ['No human decision is recorded for this gate.'],
    ...overrides,
  };
}

export function makeExportRecord(overrides: Partial<ExportRecord> = {}): ExportRecord {
  return {
    export_id: 'export-1',
    gate_id: 'gate-1',
    artifact_id: makeArtifact().artifact_id,
    artifact_sha256: makeArtifact().sha256,
    approval_id: 'approval-1',
    manifest_sha256: 'manifest-digest-1234567890',
    signature_sha256: 'signature-digest-1234567890',
    signature_algorithm: 'RSA-PSS-SHA256',
    tool_name: 'bioseclab-gate',
    tool_version: '1.0.0',
    included_files: [
      {
        path: 'artifact/reads.fastq',
        role: 'artifact',
        sha256: makeArtifact().sha256,
        size_bytes: 1024,
      },
      {
        path: 'evidence/gate-evaluation.json',
        role: 'evidence',
        sha256: 'gate-evidence-digest',
        size_bytes: 512,
      },
    ],
    destination: 'lab-transfer',
    purpose: 'Approved synthetic test transfer',
    exported_by: 'local-operator',
    exported_at: '2026-12-20T09:33:00Z',
    ...overrides,
  };
}

export function makeVerification(
  overrides: Partial<ExportVerificationReport> = {},
): ExportVerificationReport {
  return {
    generated_at: '2026-12-20T09:33:01Z',
    bundle_directory_name: 'export-1',
    valid: true,
    reasons: [],
    checks: {
      manifest_sha256: true,
      signature_valid: true,
      signer_trusted: true,
      included_file_hashes: true,
    },
    manifest_sha256: 'manifest-digest-1234567890',
    signature_sha256: 'signature-digest-1234567890',
    signer_certificate_sha256: 'cert-digest-1234567890',
    artifact_name: 'PATIENT-123.fastq',
    artifact_sha256: makeArtifact().sha256,
    artifact_size_bytes: 1024,
    tool_name: 'bioseclab-gate',
    tool_version: '1.0.0',
    signature_algorithm: 'RSA-PSS-SHA256',
    trust_root_count: 1,
    limitations: ['Signature verification confirms bundle integrity only.'],
    ...overrides,
  };
}

export function makeDashboard(overrides: Partial<DashboardSummary> = {}): DashboardSummary {
  return {
    generated_at: '2026-12-20T10:00:00Z',
    counts: {
      artifacts_total: 3,
      artifacts_by_namespace: { quarantine: 3 },
      jobs_by_state: { RUNNING: 1, SUCCEEDED: 2 },
      findings_total: 12,
      findings_by_status: {
        PASS: 2,
        WARNING: 4,
        FAIL: 1,
        ERROR: 1,
        NOT_RUN: 2,
        NEEDS_REVIEW: 2,
      },
      findings_by_severity: { INFO: 2, LOW: 3, MEDIUM: 4, HIGH: 2, CRITICAL: 1 },
      workflow_runs_total: 2,
      experiments_total: 1,
      experiments_by_result: { PASS: 1 },
      gate_intakes_total: 2,
      gate_by_state: { EVALUATED: 1, APPROVED: 1 },
      pending_approval_count: 1,
    },
    recent_jobs: [makeJob({ job_id: 'job-running', state: 'RUNNING', progress: 45 })],
    recent_artifacts: [makeArtifact()],
    recent_findings: [
      makeFinding({ status: 'FAIL', severity: 'HIGH', code: 'FASTQ_TRUNCATED_RECORD' }),
      makeFinding({ finding_id: 'finding-3', status: 'NEEDS_REVIEW', severity: 'MEDIUM' }),
    ],
    recent_workflows: [makeWorkflowRun()],
    recent_experiments: [makeExperiment()],
    pending_approvals: [makeGate({ state: 'EVALUATED', decision_id: 'decision-1' })],
    limitations: [
      'Dashboard counts reflect stored records only and are not a security score.',
      'Missing checks and warnings stay visible on detail pages and never become PASS.',
    ],
    ...overrides,
  };
}

export function makeManifest(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema_version: '1.0',
    export_id: 'export-1',
    artifact: { name: 'reads.fastq', sha256: makeArtifact().sha256, size_bytes: 1024 },
    included_files: [{ path: 'artifact/reads.fastq', role: 'artifact' }],
    ...overrides,
  };
}

import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';
import {
  apiError,
  createFetchMock,
  jsonResponse,
  makeAnalysisRun,
  makeApproval,
  makeApprovalValidation,
  makeArtifact,
  makeDashboard,
  makeExperiment,
  makeExperimentReport,
  makeExportRecord,
  makeGate,
  makeGateEvaluation,
  makeJob,
  makeManifest,
  makePolicy,
  makeSentinelReport,
  makeVerification,
  makeWorkflowComparison,
  makeWorkflowReport,
  makeWorkflowRun,
  readBody,
  type MockRoute,
} from './test/fixtures';

function renderAt(hash: string, routes: MockRoute[]) {
  window.location.hash = hash;
  const fetchMock = createFetchMock(routes);
  vi.stubGlobal('fetch', fetchMock);
  render(<App />);
  return fetchMock;
}

beforeEach(() => {
  window.localStorage.clear();
  document.documentElement.removeAttribute('data-theme');
  window.location.hash = '';
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('BioSecLab web workbench', () => {
  it('shows dashboard counts, distinct statuses, pending approvals, and safety messaging', async () => {
    renderAt('#/dashboard', [
      {
        method: 'GET',
        path: '/api/v1/dashboard',
        handler: () => jsonResponse(makeDashboard()),
      },
    ]);

    expect(screen.getByText('Loading dashboard…')).toBeInTheDocument();
    await screen.findByText('Findings by status');
    expect(await screen.findByText('Backend connected')).toBeInTheDocument();
    expect(screen.getByText('No single security score.')).toBeInTheDocument();
    expect(
      screen.getByText(/passing check does not prove an artifact is safe/i),
    ).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'Primary' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Skip to main content' })).toBeInTheDocument();

    const statusHeading = screen.getByRole('heading', { name: 'Findings by status' });
    const statusCard = statusHeading.closest('section');
    expect(statusCard).not.toBeNull();
    const statusBadges = within(statusCard as HTMLElement).getAllByText(
      /^(PASS|WARNING|FAIL|ERROR|NOT_RUN|NEEDS_REVIEW)$/,
    );
    expect(statusBadges).toHaveLength(6);
    const tones = statusBadges.map((badge) => badge.getAttribute('data-tone'));
    expect(new Set(tones)).toEqual(
      new Set(['pass', 'warning', 'fail', 'error', 'not-run', 'review']),
    );

    expect(screen.getByRole('link', { name: 'Review pending' })).toHaveAttribute('href', '#/gate');
    expect(screen.getAllByRole('link', { name: '[REDACTED-SAMPLE]' }).length).toBeGreaterThan(0);
    expect(document.body.textContent).not.toContain('PATIENT-123');
    expect(document.body.textContent).not.toContain('do-not-show-this');
    expect(screen.getByText('Dashboard scope and limitations')).toBeInTheDocument();
    expect(screen.getByText(/counts reflect stored records only/i)).toBeInTheDocument();
  });

  it('switches between light and dark themes and persists the choice', async () => {
    window.localStorage.setItem('bioseclab-theme', 'light');
    renderAt('#/dashboard', [
      {
        method: 'GET',
        path: '/api/v1/dashboard',
        handler: () => jsonResponse(makeDashboard()),
      },
    ]);
    const user = userEvent.setup();
    await screen.findByText('Findings by status');

    const toDark = screen.getByRole('button', { name: 'Switch to dark theme' });
    expect(toDark).toHaveAttribute('aria-pressed', 'false');
    expect(document.documentElement.dataset.theme).toBe('light');

    await user.click(toDark);
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(window.localStorage.getItem('bioseclab-theme')).toBe('dark');
    expect(document.documentElement.style.colorScheme).toBe('dark');
    const toLight = screen.getByRole('button', { name: 'Switch to light theme' });
    expect(toLight).toHaveAttribute('aria-pressed', 'true');

    await user.click(toLight);
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(window.localStorage.getItem('bioseclab-theme')).toBe('light');
  });

  it('shows an error state for failed artifact loading, then recovers through retry to an empty state', async () => {
    let calls = 0;
    const fetchMock = renderAt('#/artifacts', [
      {
        method: 'GET',
        path: '/api/v1/artifacts',
        handler: () => {
          calls += 1;
          if (calls === 1) {
            return apiError(500, 'INTERNAL_ERROR', 'Artifact service failed.');
          }
          return jsonResponse([]);
        },
      },
    ]);
    const user = userEvent.setup();

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Artifact service failed.');
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('No artifacts in quarantine yet.')).toBeInTheDocument();
    expect(calls).toBe(2);
    expect(fetchMock).toHaveBeenCalled();
  });

  it('imports an artifact, runs Sentinel analysis, shows findings and parser comparison', async () => {
    const user = userEvent.setup();
    const artifact = makeArtifact();
    const analysis = makeAnalysisRun();
    const report = makeSentinelReport();
    let analysisSubmitted = false;
    let jobPolls = 0;
    let intakeBody: Record<string, unknown> | null = null;

    renderAt('#/artifacts', [
      { method: 'GET', path: '/api/v1/artifacts', handler: () => jsonResponse([]) },
      {
        method: 'POST',
        path: '/api/v1/artifacts',
        handler: (_url, init) => {
          intakeBody = readBody(init);
          return jsonResponse(artifact);
        },
      },
      {
        method: 'GET',
        path: `/api/v1/artifacts/${artifact.artifact_id}`,
        handler: () => jsonResponse(artifact),
      },
      {
        method: 'GET',
        path: `/api/v1/artifacts/${artifact.artifact_id}/analyses`,
        handler: () => jsonResponse(analysisSubmitted ? [analysis] : []),
      },
      {
        method: 'POST',
        path: `/api/v1/artifacts/${artifact.artifact_id}/analyses`,
        handler: () => {
          analysisSubmitted = true;
          return jsonResponse(
            makeJob({
              job_id: 'job-analysis',
              state: 'QUEUED',
              progress: 0,
              started_at: null,
              job_type: 'sentinel.analysis',
            }),
          );
        },
      },
      {
        method: 'GET',
        path: '/api/v1/jobs/job-analysis',
        handler: () => {
          jobPolls += 1;
          if (jobPolls === 1) {
            return jsonResponse(
              makeJob({
                job_id: 'job-analysis',
                state: 'RUNNING',
                progress: 55,
                job_type: 'sentinel.analysis',
              }),
            );
          }
          return jsonResponse(
            makeJob({
              job_id: 'job-analysis',
              state: 'SUCCEEDED',
              progress: 100,
              job_type: 'sentinel.analysis',
              finished_at: '2026-12-20T09:01:05Z',
              result: { analysis_run_id: analysis.analysis_run_id, result_state: 'WARNING' },
            }),
          );
        },
      },
      {
        method: 'GET',
        path: '/api/v1/analyses/analysis-1/report',
        handler: () => jsonResponse(report),
      },
      { method: 'GET', path: '/api/v1/gate/policies', handler: () => jsonResponse([makePolicy()]) },
    ]);

    await screen.findByText('No artifacts in quarantine yet.');
    await user.type(screen.getByLabelText('Local file path'), '/tmp/PATIENT-123.fastq');
    await user.click(screen.getByLabelText('Synthetic/test context'));
    await user.click(screen.getByRole('button', { name: 'Import into quarantine' }));

    expect(await screen.findByRole('heading', { name: '[REDACTED-SAMPLE]' })).toBeInTheDocument();
    expect(intakeBody).toMatchObject({
      path: '/tmp/PATIENT-123.fastq',
      source: 'local_file',
      context: { synthetic: true },
    });
    expect(document.body.textContent).not.toContain('PATIENT-123');
    expect(document.body.textContent).not.toContain('do-not-show-this');
    expect(document.body.textContent).not.toContain('quarantine/secret/internal/path');

    await user.click(screen.getByRole('button', { name: 'Run Sentinel analysis' }));
    expect(await screen.findByRole('region', { name: 'Job progress' })).toBeInTheDocument();
    expect(
      await screen.findByRole('progressbar', { name: 'Job job-analysis progress' }),
    ).toBeInTheDocument();

    expect(
      await screen.findByRole('heading', { name: 'Sentinel triage summary' }, { timeout: 4000 }),
    ).toBeInTheDocument();
    expect(await screen.findByText('FASTQ_EXTERNAL_VALIDATOR_MISSING')).toBeInTheDocument();
    expect(screen.getByText('PARSER_COVERAGE_GAP')).toBeInTheDocument();
    expect(screen.getAllByText('NOT_RUN').length).toBeGreaterThan(0);
    expect(screen.getAllByText('WARNING').length).toBeGreaterThan(0);
    expect(screen.getAllByText('biofile-core v1.0.0').length).toBeGreaterThan(0);
    expect(screen.getAllByText('ev-parser-2').length).toBeGreaterThan(0);
    expect(screen.getByText(/External parser produced no record count/)).toBeInTheDocument();
    expect(screen.getByText(/Parsers share python-stdlib/)).toBeInTheDocument();
    expect(
      screen.getAllByText(/Selected checks do not prove this artifact is safe/).length,
    ).toBeGreaterThan(0);
    expect(screen.getByRole('link', { name: 'Open HTML report' })).toHaveAttribute(
      'href',
      '/api/v1/analyses/analysis-1/report.html',
    );
  });

  it('imports workflow evidence, hides host paths, and compares stored runs', async () => {
    const user = userEvent.setup();
    const run1 = makeWorkflowRun();
    const run2 = makeWorkflowRun({ workflow_run_id: 'run-2', parameter_fingerprint: 'param-fp-2' });
    let imported = false;
    let importBody: Record<string, unknown> | null = null;

    renderAt('#/workflows', [
      {
        method: 'GET',
        path: '/api/v1/workflows',
        handler: () => jsonResponse(imported ? [run1, run2] : []),
      },
      {
        method: 'POST',
        path: '/api/v1/workflows/import',
        handler: (_url, init) => {
          importBody = readBody(init);
          imported = true;
          return jsonResponse(makeWorkflowReport(run1));
        },
      },
      {
        method: 'GET',
        path: '/api/v1/workflows/run-1/report',
        handler: () => jsonResponse(makeWorkflowReport(run1)),
      },
      {
        method: 'GET',
        path: '/api/v1/workflows/compare',
        handler: (url) => {
          expect(url.searchParams.get('left')).toBe('run-1');
          expect(url.searchParams.get('right')).toBe('run-2');
          return jsonResponse(makeWorkflowComparison());
        },
      },
    ]);

    await screen.findByText('No workflow runs imported yet.');
    await user.type(screen.getByLabelText('Run directory or evidence file path'), '/tmp/run-1');
    await user.selectOptions(screen.getByLabelText('Platform'), 'nextflow');
    await user.click(screen.getByLabelText('Synthetic/test run'));
    await user.click(screen.getByRole('button', { name: 'Import workflow evidence' }));

    expect(await screen.findByRole('heading', { name: 'synthetic-pipeline' })).toBeInTheDocument();
    expect(importBody).toMatchObject({
      path: '/tmp/run-1',
      platform: 'nextflow',
      context: { synthetic: true },
    });
    expect(await screen.findByText('NOT_ASSESSED')).toBeInTheDocument();
    expect(screen.getByText('workflow.metadata.import')).toBeInTheDocument();
    expect(screen.getByText('align')).toBeInTheDocument();
    expect(screen.getByText('docker://example/align:1.0')).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('/home/private');
    expect(document.body.textContent).not.toContain('S-99');
    expect(screen.getByText('inferred')).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText('Comparison run'), 'run-2');
    await user.click(screen.getByRole('button', { name: 'Compare runs' }));

    expect(await screen.findByText(/Comparison state:/)).toHaveTextContent('DIFFERENCES');
    expect(screen.getByText('"param-fp-1"')).toBeInTheDocument();
    expect(screen.getByText('"param-fp-2"')).toBeInTheDocument();
    expect(screen.getAllByText(/Equality does not prove reproducibility/).length).toBeGreaterThan(
      0,
    );
  });

  it('runs a synthetic Chaos experiment, shows its record, and supports the kill switch', async () => {
    const user = userEvent.setup();
    const scenario = {
      ...makeExperimentReport().scenario,
    };
    const experiment = makeExperiment();
    let experiments: (typeof experiment)[] = [];
    let killActive = false;
    let runBody: Record<string, unknown> | null = null;

    const killPayload = () => ({
      active: killActive,
      reason: killActive ? 'Operator activated the Chaos Lab kill switch.' : null,
      activated_at: killActive ? '2026-12-20T09:25:00Z' : null,
      file_backed: true,
      fail_closed: true,
    });

    renderAt('#/chaos', [
      {
        method: 'GET',
        path: '/api/v1/chaos/scenarios',
        handler: () => jsonResponse([scenario]),
      },
      {
        method: 'GET',
        path: '/api/v1/chaos/experiments',
        handler: () => jsonResponse(experiments),
      },
      {
        method: 'GET',
        path: '/api/v1/chaos/kill-switch',
        handler: () => jsonResponse(killPayload()),
      },
      {
        method: 'POST',
        path: '/api/v1/chaos/kill-switch',
        handler: () => {
          killActive = true;
          return jsonResponse(killPayload());
        },
      },
      {
        method: 'POST',
        path: '/api/v1/chaos/experiments',
        handler: (_url, init) => {
          runBody = readBody(init);
          experiments = [experiment];
          return jsonResponse(
            makeJob({
              job_id: 'job-chaos',
              state: 'QUEUED',
              progress: 0,
              job_type: 'chaos.experiment',
            }),
          );
        },
      },
      {
        method: 'GET',
        path: '/api/v1/jobs/job-chaos',
        handler: () =>
          jsonResponse(
            makeJob({
              job_id: 'job-chaos',
              state: 'SUCCEEDED',
              progress: 100,
              job_type: 'chaos.experiment',
              finished_at: '2026-12-20T09:20:02Z',
              result: { experiment_id: experiment.experiment_id, result_state: 'PASS' },
            }),
          ),
      },
    ]);

    await screen.findByRole('heading', { name: 'Run allowed scenario' });
    await screen.findByText('No Chaos Lab experiments yet.');
    await user.click(screen.getByRole('button', { name: 'Run synthetic experiment' }));
    expect(await screen.findByRole('region', { name: 'Job progress' })).toBeInTheDocument();
    expect(runBody).toMatchObject({
      scenario_id: 'truncated-input-copy',
      seed: 20261220,
      target_id: 'labrange-python-demo',
      mode: 'synthetic',
    });
    expect(await screen.findByRole('link', { name: 'experiment-1' })).toBeInTheDocument();
    expect(screen.getAllByText('PASS').length).toBeGreaterThan(0);

    await user.click(screen.getByRole('button', { name: 'Activate kill switch' }));
    expect(await screen.findByText('Kill switch ACTIVE')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Run synthetic experiment' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Reset kill switch' })).toBeInTheDocument();
  });

  it('shows Chaos experiment provenance, observations, and hidden host paths', async () => {
    renderAt('#/chaos/experiment-1', [
      {
        method: 'GET',
        path: '/api/v1/chaos/experiments/experiment-1/report',
        handler: () => jsonResponse(makeExperimentReport()),
      },
    ]);

    expect(await screen.findByText(/SYNTHETIC CHAOS EXPERIMENT ONLY/)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Baseline observation' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Faulted observation' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Recovery observation' })).toBeInTheDocument();
    expect(screen.getAllByText('TRUNCATED_FASTQ').length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Original(s)? unchanged/i).length).toBeGreaterThan(0);
    expect(document.body.textContent).not.toContain('/home/private');
    expect(document.body.textContent).toContain('[…hidden path…]/out.txt');
    expect(
      screen.getByText(/One deterministic synthetic scenario does not prove safety/),
    ).toBeInTheDocument();
  });

  it('evaluates Gate policy, records approval, exports, verifies, and loads the manifest', async () => {
    const user = userEvent.setup();
    const artifact = makeArtifact();
    let gate = makeGate();
    let evaluation: ReturnType<typeof makeGateEvaluation> | null = null;
    let approvals: ReturnType<typeof makeApproval>[] = [];
    let validation = makeApprovalValidation();
    let exportsList: ReturnType<typeof makeExportRecord>[] = [];
    let verifyCalls = 0;
    let exportBody: Record<string, unknown> | null = null;
    let decisionBody: Record<string, unknown> | null = null;

    const routes: MockRoute[] = [
      {
        method: 'GET',
        path: '/api/v1/gate/intakes/gate-1',
        handler: () => jsonResponse(gate),
      },
      {
        method: 'GET',
        path: '/api/v1/gate/policies',
        handler: () => jsonResponse([makePolicy()]),
      },
      {
        method: 'GET',
        path: '/api/v1/gate/intakes/gate-1/evaluation',
        handler: () =>
          evaluation
            ? jsonResponse(evaluation)
            : apiError(400, 'GATE_NOT_EVALUATED', 'No policy evaluation exists.'),
      },
      {
        method: 'GET',
        path: '/api/v1/gate/intakes/gate-1/approvals',
        handler: () => jsonResponse(approvals),
      },
      {
        method: 'GET',
        path: '/api/v1/gate/intakes/gate-1/approval',
        handler: () => jsonResponse(validation),
      },
      {
        method: 'GET',
        path: '/api/v1/gate/intakes/gate-1/exports',
        handler: () => jsonResponse(exportsList),
      },
      {
        method: 'POST',
        path: '/api/v1/gate/intakes/gate-1/evaluate',
        handler: () => {
          gate = {
            ...gate,
            state: 'EVALUATED',
            decision_id: 'decision-1',
            policy_evaluated_at: '2026-12-20T09:31:00Z',
            updated_at: '2026-12-20T09:31:00Z',
          };
          evaluation = makeGateEvaluation(gate);
          return jsonResponse(evaluation);
        },
      },
      {
        method: 'POST',
        path: '/api/v1/gate/intakes/gate-1/decisions',
        handler: (_url, init) => {
          decisionBody = readBody(init);
          const approval = makeApproval({
            approver: String(decisionBody.approver),
            rationale: String(decisionBody.rationale),
          });
          approvals = [approval];
          gate = {
            ...gate,
            state: 'APPROVED',
            approval_id: approval.approval_id,
            updated_at: '2026-12-20T09:32:00Z',
          };
          validation = makeApprovalValidation({
            valid: true,
            gate,
            approval,
            reasons: [],
          });
          return jsonResponse({
            generated_at: '2026-12-20T09:32:00Z',
            gate,
            artifact,
            approval,
            decision: evaluation?.decision ?? makeGateEvaluation(gate).decision,
            evidence_digest: approval.evidence_digest,
            limitations: [],
          });
        },
      },
      {
        method: 'POST',
        path: '/api/v1/gate/intakes/gate-1/exports',
        handler: (_url, init) => {
          exportBody = readBody(init);
          const record = makeExportRecord({
            destination: String(exportBody.destination),
            purpose: String(exportBody.purpose),
            exported_by: String(exportBody.exported_by),
          });
          exportsList = [record];
          gate = { ...gate, state: 'EXPORTED', updated_at: '2026-12-20T09:33:00Z' };
          return jsonResponse(record);
        },
      },
      {
        method: 'GET',
        path: '/api/v1/gate/exports/export-1/verify',
        handler: () => {
          verifyCalls += 1;
          return jsonResponse(makeVerification());
        },
      },
      {
        method: 'GET',
        path: '/api/v1/gate/exports/export-1/manifest',
        handler: () => jsonResponse(makeManifest()),
      },
    ];

    renderAt('#/gate/gate-1', routes);

    expect(await screen.findByRole('heading', { name: 'Gate gate-1' })).toBeInTheDocument();
    expect(screen.getByText('Human review required.')).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('S-99');
    expect(screen.getByRole('button', { name: 'Evaluate policy' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Export signed manifest' })).toBeDisabled();

    await user.click(screen.getByRole('button', { name: 'Evaluate policy' }));
    expect(await screen.findByText('artifact.integrity')).toBeInTheDocument();
    expect(screen.getByText('sentinel.findings')).toBeInTheDocument();
    expect(screen.getByText('gate-ev-1')).toBeInTheDocument();
    expect(screen.getAllByText('WARNING').length).toBeGreaterThan(0);
    expect(screen.getByText(/A policy outcome is not a proof of safety/)).toBeInTheDocument();

    await user.type(screen.getByLabelText('Approver name or role'), 'review-operator');
    await user.type(
      screen.getByLabelText('Approval rationale'),
      'Reviewed warnings and accepted for synthetic transfer.',
    );
    await user.click(screen.getByRole('button', { name: 'Approve' }));
    expect(
      await screen.findByText('Human approval recorded against the current evidence digest.'),
    ).toBeInTheDocument();
    expect(decisionBody).toMatchObject({
      action: 'APPROVE',
      approver: 'review-operator',
      rationale: 'Reviewed warnings and accepted for synthetic transfer.',
    });
    expect(await screen.findByText(/by review-operator/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText('Destination label')).toBeEnabled());

    await user.click(screen.getByRole('button', { name: 'Export signed manifest' }));
    expect(await screen.findByText('Verification valid')).toBeInTheDocument();
    expect(exportBody).toMatchObject({
      destination: 'lab-transfer',
      purpose: 'Approved synthetic test transfer',
      exported_by: 'local-operator',
    });
    expect(screen.getByText('manifest_sha256')).toBeInTheDocument();
    expect(screen.getByText('signer_trusted')).toBeInTheDocument();
    expect(
      screen.getAllByText(/Signature verification confirms bundle integrity/).length,
    ).toBeGreaterThan(0);

    await user.click(screen.getByRole('button', { name: 'Verify export' }));
    await waitFor(() => expect(verifyCalls).toBeGreaterThanOrEqual(2));

    await user.click(screen.getByRole('button', { name: 'View manifest' }));
    expect(await screen.findByText('Manifest JSON')).toBeInTheDocument();
    await waitFor(() => {
      const pre = document.querySelector('.export-card pre');
      expect(pre?.textContent).toContain('"export_id": "export-1"');
    });
    expect(document.body.textContent).not.toContain('PRIVATE KEY');
  });

  it('shows job progress and cancels an active job through the API', async () => {
    const user = userEvent.setup();
    let cancelled = false;
    const activeJob = makeJob({
      job_id: 'job-running',
      job_type: 'sentinel.analysis',
      state: 'RUNNING',
      progress: 35,
    });
    const doneJob = makeJob({
      job_id: 'job-done',
      job_type: 'chaos.experiment',
      state: 'SUCCEEDED',
      progress: 100,
      finished_at: '2026-12-20T09:02:00Z',
    });
    const cancelledJob = makeJob({
      ...activeJob,
      state: 'CANCELLED',
      cancel_requested: true,
      finished_at: '2026-12-20T09:03:00Z',
    });

    renderAt('#/jobs', [
      {
        method: 'GET',
        path: '/api/v1/jobs',
        handler: () => jsonResponse(cancelled ? [cancelledJob, doneJob] : [activeJob, doneJob]),
      },
      {
        method: 'POST',
        path: '/api/v1/jobs/job-running/cancel',
        handler: () => {
          cancelled = true;
          return jsonResponse(cancelledJob);
        },
      },
    ]);

    expect(
      await screen.findByRole('progressbar', { name: 'Job job-running progress' }),
    ).toHaveAttribute('aria-valuenow', '35');
    expect(screen.getByText('Page 1 of 1 (2 items)')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Cancel job job-running' }));
    const table = screen.getByRole('table');
    expect(await within(table).findByText('CANCELLED')).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Cancel job job-running' }),
    ).not.toBeInTheDocument();
    expect(cancelled).toBe(true);
  });
});

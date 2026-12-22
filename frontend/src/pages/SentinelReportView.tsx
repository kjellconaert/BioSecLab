import { useMemo, useState } from 'react';
import type { ResultState, SentinelReport, Severity } from '../api';
import { formatBytes, formatTimestamp, formatToolVersion, redactDisplay } from '../format';
import { BulletList, EmptyState, JsonDetails, KeyValue, SectionCard, StatusBadge } from '../ui';

const FINDING_STATES: Array<'ALL' | ResultState> = [
  'ALL',
  'PASS',
  'WARNING',
  'FAIL',
  'ERROR',
  'NOT_RUN',
  'NEEDS_REVIEW',
];
const FINDING_SEVERITIES: Array<'ALL' | Severity> = [
  'ALL',
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'INFO',
];

export function SentinelReportView({ report }: { report: SentinelReport }) {
  const [statusFilter, setStatusFilter] = useState<'ALL' | ResultState>('ALL');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | Severity>('ALL');
  const [search, setSearch] = useState('');

  const filteredFindings = useMemo(() => {
    const term = search.trim().toLowerCase();
    return report.findings.filter((finding) => {
      if (statusFilter !== 'ALL' && finding.status !== statusFilter) {
        return false;
      }
      if (severityFilter !== 'ALL' && finding.severity !== severityFilter) {
        return false;
      }
      if (!term) {
        return true;
      }
      return [finding.code, finding.category, finding.message, finding.explanation ?? '']
        .join(' ')
        .toLowerCase()
        .includes(term);
    });
  }, [report.findings, search, severityFilter, statusFilter]);

  return (
    <div className="stack">
      <SectionCard title="Sentinel triage summary">
        <div className="summary-banner">
          <div>
            <span className="muted small-text">Report result</span>
            <div className="status-line">
              <StatusBadge value={report.result_state} />
              <span className="muted small-text">
                {report.checks.length} checks · {report.findings.length} findings
              </span>
            </div>
          </div>
          <a
            className="button secondary small"
            href={`/api/v1/analyses/${encodeURIComponent(report.analysis_run_id)}/report.html`}
            target="_blank"
            rel="noreferrer"
          >
            Open HTML report
          </a>
        </div>
        <KeyValue
          items={[
            { label: 'Analysis run', value: <code>{report.analysis_run_id}</code> },
            { label: 'Artifact', value: <code>{report.artifact_id}</code> },
            { label: 'Detected format', value: report.detected_format },
            {
              label: 'Artifact SHA-256',
              value: <code title={report.artifact_sha256}>{report.artifact_sha256}</code>,
            },
            { label: 'Artifact size', value: formatBytes(report.artifact_size_bytes) },
            { label: 'Generated at', value: formatTimestamp(report.generated_at) },
          ]}
        />
        <p className="notice notice-safety">{redactDisplay(report.safety_notice)}</p>
      </SectionCard>

      <SectionCard title={`Findings (${filteredFindings.length} of ${report.findings.length})`}>
        <div className="filter-row">
          <div className="field">
            <label htmlFor="finding-status-filter">Finding status</label>
            <select
              id="finding-status-filter"
              value={statusFilter}
              onChange={(event) => setStatusFilter(event.target.value as 'ALL' | ResultState)}
            >
              {FINDING_STATES.map((state) => (
                <option key={state} value={state}>
                  {state}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="finding-severity-filter">Finding severity</label>
            <select
              id="finding-severity-filter"
              value={severityFilter}
              onChange={(event) => setSeverityFilter(event.target.value as 'ALL' | Severity)}
            >
              {FINDING_SEVERITIES.map((severity) => (
                <option key={severity} value={severity}>
                  {severity}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="finding-search">Search findings</label>
            <input
              id="finding-search"
              type="search"
              value={search}
              placeholder="Code, category, or text"
              onChange={(event) => setSearch(event.target.value)}
            />
          </div>
        </div>
        {report.findings.length === 0 ? (
          <EmptyState title="No findings were recorded for this analysis." />
        ) : filteredFindings.length === 0 ? (
          <EmptyState title="No findings match the current filters." />
        ) : (
          <ul className="finding-list">
            {filteredFindings.map((finding) => (
              <li key={finding.finding_id} className="finding-card">
                <div className="record-heading">
                  <span>
                    <strong>{finding.code}</strong>{' '}
                    <span className="muted small-text">{finding.category}</span>
                  </span>
                  <span className="badge-row">
                    <StatusBadge value={finding.status} />
                    <StatusBadge value={finding.severity} kind="severity" />
                  </span>
                </div>
                <p>{redactDisplay(finding.message)}</p>
                {finding.explanation && (
                  <p className="muted small-text">{redactDisplay(finding.explanation)}</p>
                )}
                <p className="muted small-text">
                  Finding ID <code>{finding.finding_id}</code> · recorded{' '}
                  {formatTimestamp(finding.created_at)}
                </p>
                {finding.evidence_refs.length > 0 && (
                  <p className="small-text">
                    Evidence references:{' '}
                    {finding.evidence_refs.map((ref, index) => (
                      <code key={`${ref}-${index}`} className="ref-chip">
                        {ref}
                      </code>
                    ))}
                  </p>
                )}
                {finding.limitations.length > 0 && (
                  <details className="json-details">
                    <summary>Finding limitations</summary>
                    <BulletList items={finding.limitations} />
                  </details>
                )}
              </li>
            ))}
          </ul>
        )}
      </SectionCard>

      <SectionCard title="Validator checks">
        {report.checks.length === 0 ? (
          <EmptyState title="No validator checks ran for this analysis." />
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th scope="col">Check</th>
                  <th scope="col">Category</th>
                  <th scope="col">Result</th>
                  <th scope="col">Tool and plugin versions</th>
                  <th scope="col">Summary and limitations</th>
                  <th scope="col">Evidence</th>
                </tr>
              </thead>
              <tbody>
                {report.checks.map((check) => (
                  <tr key={check.evidence_id}>
                    <th scope="row">{check.check_name}</th>
                    <td>{check.category}</td>
                    <td>
                      <StatusBadge value={check.result_state} />
                    </td>
                    <td className="small-text">
                      <div>{formatToolVersion(check.tool_name, check.tool_version)}</div>
                      <div className="muted">
                        {formatToolVersion(
                          check.plugin_id,
                          check.plugin_version,
                          'plugin not recorded',
                        )}
                      </div>
                    </td>
                    <td className="small-text">
                      <div>{redactDisplay(check.summary ?? 'No summary recorded.')}</div>
                      <div className="muted">
                        Exit code: {check.exit_code ?? 'not recorded'} · Duration:{' '}
                        {check.duration_seconds !== null
                          ? `${check.duration_seconds.toFixed(2)} s`
                          : 'not recorded'}
                      </div>
                      {check.limitations.length > 0 && (
                        <details className="json-details">
                          <summary>Limitations ({check.limitations.length})</summary>
                          <BulletList items={check.limitations} />
                        </details>
                      )}
                    </td>
                    <td>
                      <code className="small-text">{check.evidence_id}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      <SectionCard title="Parser comparison">
        {report.parser_comparison === null ? (
          <EmptyState title="No parser comparison was recorded for this analysis." />
        ) : (
          <ParserComparisonView comparison={report.parser_comparison} />
        )}
      </SectionCard>

      {report.archive && (
        <SectionCard title="Archive inspection">
          <JsonDetails summary="Archive inspection detail (redacted)" value={report.archive} />
        </SectionCard>
      )}

      <SectionCard title="Analysis limitations">
        <BulletList items={report.limitations} empty="No limitations were recorded." />
      </SectionCard>
    </div>
  );
}

function ParserComparisonView({
  comparison,
}: {
  comparison: NonNullable<SentinelReport['parser_comparison']>;
}) {
  return (
    <div className="stack">
      <div className="status-line">
        <StatusBadge value={comparison.status} />
        <span>Format: {comparison.format}</span>
      </div>
      <p className="notice notice-info">{redactDisplay(comparison.notice)}</p>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th scope="col">Parser</th>
              <th scope="col">Kind</th>
              <th scope="col">Result</th>
              <th scope="col">Valid</th>
              <th scope="col">Records</th>
              <th scope="col">Header</th>
              <th scope="col">Warnings and missing fields</th>
              <th scope="col">Shared dependencies</th>
              <th scope="col">Evidence</th>
            </tr>
          </thead>
          <tbody>
            {comparison.observations.map((observation, index) => (
              <tr key={`${observation.parser_id}-${index}`}>
                <th scope="row">
                  {observation.parser_id}
                  <div className="muted small-text">
                    {observation.tool_name} v{observation.tool_version}
                  </div>
                </th>
                <td>{observation.kind}</td>
                <td>
                  <StatusBadge value={observation.result_state} />
                </td>
                <td>{observation.valid === null ? 'unknown' : observation.valid ? 'yes' : 'no'}</td>
                <td>{observation.record_count ?? 'unknown'}</td>
                <td>
                  {observation.header_present === null
                    ? 'unknown'
                    : observation.header_present
                      ? 'present'
                      : 'absent'}
                </td>
                <td className="small-text">
                  {observation.warnings.length > 0 && (
                    <div>Warnings: {observation.warnings.map(redactDisplay).join('; ')}</div>
                  )}
                  {observation.missing_fields.length > 0 && (
                    <div>Missing: {observation.missing_fields.join(', ')}</div>
                  )}
                  {observation.warnings.length === 0 && observation.missing_fields.length === 0 && (
                    <span className="muted">None recorded</span>
                  )}
                </td>
                <td className="small-text">
                  {observation.shared_dependencies.length > 0
                    ? observation.shared_dependencies.join(', ')
                    : 'none recorded'}
                </td>
                <td>
                  {observation.evidence_id ? (
                    <code className="small-text">{observation.evidence_id}</code>
                  ) : (
                    <span className="muted">not recorded</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="two-column">
        <div>
          <h3>Agreements</h3>
          <BulletList items={comparison.agreements} empty="No agreements recorded." />
          <h3>Disagreements</h3>
          <BulletList items={comparison.disagreements} empty="No disagreements recorded." />
        </div>
        <div>
          <h3>Warnings and missing coverage</h3>
          <BulletList items={comparison.warnings} empty="No warnings recorded." />
          <BulletList
            items={comparison.missing_coverage}
            empty="No missing parser coverage recorded."
          />
          <h3>Independence assessment</h3>
          <BulletList
            items={comparison.independence_assessment}
            empty="No independence assessment recorded."
          />
        </div>
      </div>
      <KeyValue
        items={[
          {
            label: 'Compared fields',
            value:
              comparison.compared_fields.length > 0
                ? comparison.compared_fields.join(', ')
                : 'none',
          },
          {
            label: 'Shared dependencies',
            value:
              comparison.shared_dependencies.length > 0
                ? comparison.shared_dependencies.join(', ')
                : 'none recorded',
          },
        ]}
      />
      <BulletList items={comparison.limitations} empty="No comparison limitations recorded." />
    </div>
  );
}

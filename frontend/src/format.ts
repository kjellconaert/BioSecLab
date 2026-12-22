import type { GateState, JobState, PolicyOutcome, ResultState, Severity, WorkflowRun } from './api';

export interface StatusInfo {
  label: string;
  tone: string;
  symbol: string;
  description: string;
}

export const RESULT_STATUS: Record<ResultState, StatusInfo> = {
  PASS: {
    label: 'PASS',
    tone: 'pass',
    symbol: '✓',
    description: 'Selected checks met their criteria. This does not prove safety or correctness.',
  },
  WARNING: {
    label: 'WARNING',
    tone: 'warning',
    symbol: '!',
    description: 'Some checks passed with findings, gaps, or partial coverage. Review is needed.',
  },
  FAIL: {
    label: 'FAIL',
    tone: 'fail',
    symbol: '✕',
    description: 'One or more checks failed. Do not treat this result as accepted.',
  },
  ERROR: {
    label: 'ERROR',
    tone: 'error',
    symbol: '×',
    description: 'A check could not complete because of an error. Coverage is missing.',
  },
  NOT_RUN: {
    label: 'NOT_RUN',
    tone: 'not-run',
    symbol: '–',
    description: 'The check did not run. Missing coverage is not a pass.',
  },
  NEEDS_REVIEW: {
    label: 'NEEDS_REVIEW',
    tone: 'review',
    symbol: '?',
    description: 'A person must review the evidence. The result is undecided.',
  },
};

export const POLICY_OUTCOME: Record<PolicyOutcome, StatusInfo> = {
  PASS: {
    label: 'PASS',
    tone: 'pass',
    symbol: '✓',
    description: 'Policy rules were satisfied by stored evidence. This is not a safety proof.',
  },
  WARNING: {
    label: 'WARNING',
    tone: 'warning',
    symbol: '!',
    description: 'Policy rules were satisfied with warnings or partial evidence. Review is needed.',
  },
  REJECT: {
    label: 'REJECT',
    tone: 'reject',
    symbol: '✕',
    description: 'At least one mandatory policy rule failed. Export is blocked.',
  },
  NEEDS_REVIEW: {
    label: 'NEEDS_REVIEW',
    tone: 'review',
    symbol: '?',
    description: 'Policy evaluation requires human review before a decision.',
  },
};

export const JOB_STATE: Record<JobState, StatusInfo> = {
  QUEUED: {
    label: 'QUEUED',
    tone: 'not-run',
    symbol: '…',
    description: 'The job is waiting for a worker slot.',
  },
  RUNNING: {
    label: 'RUNNING',
    tone: 'info',
    symbol: '▶',
    description: 'The job is running. Progress is reported by the backend.',
  },
  SUCCEEDED: {
    label: 'SUCCEEDED',
    tone: 'pass',
    symbol: '✓',
    description: 'The job finished. Check the stored evidence for result states.',
  },
  FAILED: {
    label: 'FAILED',
    tone: 'error',
    symbol: '×',
    description: 'The job failed. Read the structured error and missing coverage.',
  },
  CANCELLED: {
    label: 'CANCELLED',
    tone: 'warning',
    symbol: '■',
    description: 'The job was cancelled before completion.',
  },
};

export const SEVERITY: Record<Severity, StatusInfo> = {
  INFO: { label: 'INFO', tone: 'info', symbol: 'i', description: 'Informational finding.' },
  LOW: { label: 'LOW', tone: 'low', symbol: '·', description: 'Low severity finding.' },
  MEDIUM: {
    label: 'MEDIUM',
    tone: 'warning',
    symbol: '!',
    description: 'Medium severity finding for review.',
  },
  HIGH: {
    label: 'HIGH',
    tone: 'fail',
    symbol: '▲',
    description: 'High severity finding. Review before acceptance.',
  },
  CRITICAL: {
    label: 'CRITICAL',
    tone: 'reject',
    symbol: '◆',
    description: 'Critical finding. Review and do not auto-accept.',
  },
};

export const GATE_STATE_LABELS: Record<GateState, string> = {
  QUARANTINED: 'QUARANTINED',
  EVALUATED: 'EVALUATED',
  APPROVED: 'APPROVED',
  REJECTED: 'REJECTED',
  EXPORTED: 'EXPORTED',
  INVALIDATED: 'INVALIDATED',
};

export function statusInfo(
  value: ResultState | PolicyOutcome | JobState | Severity | string,
): StatusInfo {
  if (value in RESULT_STATUS) {
    return RESULT_STATUS[value as ResultState];
  }
  if (value in POLICY_OUTCOME) {
    return POLICY_OUTCOME[value as PolicyOutcome];
  }
  if (value in JOB_STATE) {
    return JOB_STATE[value as JobState];
  }
  if (value in SEVERITY) {
    return SEVERITY[value as Severity];
  }
  return {
    label: value,
    tone: 'neutral',
    symbol: '•',
    description: 'Status value reported by the backend.',
  };
}

export function formatTimestamp(value: string | null | undefined): string {
  if (!value) {
    return 'not recorded';
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined) {
    return 'unknown';
  }
  if (value < 1024) {
    return `${value} B`;
  }
  if (value < 1024 * 1024) {
    return `${(value / 1024).toFixed(1)} KiB`;
  }
  return `${(value / (1024 * 1024)).toFixed(2)} MiB`;
}

export function shortId(value: string | null | undefined, length = 14): string {
  if (!value) {
    return 'not recorded';
  }
  return value.length > length ? `${value.slice(0, length)}…` : value;
}

export function redactDisplay(value: string): string {
  return value
    .replace(
      /\b(sample|subject|patient|donor)(?:[_ -]?id)?\s*[:=]\s*["']?[^\s,;"']+/gi,
      '$1 id: [REDACTED]',
    )
    .replace(/\b(?:PATIENT|SUBJECT|DONOR|SAMPLE)[-_][A-Za-z0-9._-]+/g, '[REDACTED-SAMPLE]')
    .replace(/\b(?:patient|subject|donor|sample)[-_][A-Za-z0-9._-]+/gi, '[REDACTED-SAMPLE]');
}

export function safeJsonText(value: unknown): string {
  try {
    return redactDisplay(JSON.stringify(value, null, 2) ?? 'null');
  } catch {
    return '[unrenderable]';
  }
}

const SENSITIVE_KEY =
  /(secret|token|password|passwd|private[_-]?key|credential|sample|patient|subject|donor|host|path|directory|storage_key)/i;

function looksLikeHostPath(value: string): boolean {
  return (
    value.startsWith('/') ||
    value.startsWith('~/') ||
    value.includes('\\') ||
    /^[A-Za-z]:[\\/]/.test(value)
  );
}

export function safeAttributeEntries(attributes: Record<string, unknown>): Array<[string, string]> {
  const entries: Array<[string, string]> = [];
  for (const [key, value] of Object.entries(attributes)) {
    if (SENSITIVE_KEY.test(key)) {
      continue;
    }
    if (typeof value === 'string') {
      if (looksLikeHostPath(value)) {
        continue;
      }
      entries.push([key, redactDisplay(value)]);
    } else if (typeof value === 'number' || typeof value === 'boolean') {
      entries.push([key, String(value)]);
    } else if (value === null) {
      entries.push([key, 'not recorded']);
    }
  }
  return entries;
}

export function workflowResultHint(run: WorkflowRun): string {
  if (run.exit_status === null) {
    return 'Exit status not recorded';
  }
  return run.exit_status === 0 ? 'Exit status 0' : `Exit status ${run.exit_status}`;
}

export function formatToolVersion(
  name: string | null | undefined,
  version: string | null | undefined,
  fallbackName = 'tool not recorded',
): string {
  const tool = (name ?? '').trim() || fallbackName;
  const ver = (version ?? '').trim();
  if (!ver) {
    return tool;
  }
  const lowerTool = tool.toLowerCase();
  const lowerVer = ver.toLowerCase();
  // Some tools report their name inside the version string (for example
  // 'seqkit v2.14.0', 'file-5.48', or 'OpenSSL 3.5.9'). Do not repeat it.
  if (
    lowerVer === lowerTool ||
    lowerVer.startsWith(`${lowerTool} `) ||
    lowerVer.startsWith(`${lowerTool}-`)
  ) {
    return ver;
  }
  if (/^v\d/i.test(ver)) {
    return `${tool} ${ver}`;
  }
  if (/^\d/.test(ver)) {
    return `${tool} v${ver}`;
  }
  return `${tool} ${ver}`;
}

export function workflowSearchText(run: WorkflowRun): string {
  return [run.workflow_run_id, run.workflow_name ?? '', run.platform, run.source_revision ?? '']
    .join(' ')
    .toLowerCase();
}

export function errorMessage(caught: unknown, fallback = 'Request failed.'): string {
  return caught instanceof Error ? caught.message : fallback;
}

export function displayPath(value: string): string {
  if (looksLikeHostPath(value)) {
    const parts = value.split(/[\\/]/).filter(Boolean);
    return `[…hidden path…]/${parts[parts.length - 1] ?? 'file'}`;
  }
  return redactDisplay(value);
}

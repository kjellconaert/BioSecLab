import { describe, expect, it } from 'vitest';
import { formatToolVersion } from './format';

describe('formatToolVersion', () => {
  it('adds a v prefix to plain numeric versions', () => {
    expect(formatToolVersion('seqkit', '2.14.0')).toBe('seqkit v2.14.0');
    expect(formatToolVersion('bioseclab-gate', '1.0.0')).toBe('bioseclab-gate v1.0.0');
  });

  it('does not repeat a tool name already present in the version string', () => {
    expect(formatToolVersion('seqkit', 'seqkit v2.14.0')).toBe('seqkit v2.14.0');
    expect(formatToolVersion('file', 'file-5.48')).toBe('file-5.48');
    expect(formatToolVersion('openssl', 'OpenSSL 3.5.9 29 Sep 2026')).toBe(
      'OpenSSL 3.5.9 29 Sep 2026',
    );
  });

  it('handles missing versions and names', () => {
    expect(formatToolVersion('bioseclab.sentinel', null)).toBe('bioseclab.sentinel');
    expect(formatToolVersion(null, '1.0.0')).toBe('tool not recorded v1.0.0');
    expect(formatToolVersion(null, null, 'plugin not recorded')).toBe('plugin not recorded');
  });
});

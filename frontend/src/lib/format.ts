import type { PolicyDecision } from '../types/api';

export function formatUtcDate(iso: string | Date): string {
  const d = typeof iso === 'string' ? new Date(iso) : iso;
  if (Number.isNaN(d.getTime())) return 'Unavailable';
  return d.toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    timeZone: 'UTC',
  });
}

export function formatUtcTime(iso: string | Date, withSeconds = true): string {
  const d = typeof iso === 'string' ? new Date(iso) : iso;
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleTimeString('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: withSeconds ? '2-digit' : undefined,
    hour12: false,
    timeZone: 'UTC',
  });
}

export function formatUtcDateTime(iso: string | null | undefined): string {
  if (!iso) return 'Unavailable';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${formatUtcDate(d)} ${formatUtcTime(d)} UTC`;
}

export function formatShortId(id: string | null | undefined, length = 8): string {
  if (!id) return '—';
  if (id.length <= length + 4) return id;
  return `${id.slice(0, length)}…`;
}

export function formatDurationSpan(seconds: number | null): string {
  if (seconds === null || Number.isNaN(seconds) || seconds < 0) return '—';
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  const mins = Math.floor(seconds / 60);
  const rem = Math.round(seconds % 60);
  return `${mins}m ${rem}s`;
}

export function formatAgentLabel(agentId: string, name?: string): string {
  if (name && name.trim()) return name.trim().replace(/\s+Agent$/i, '');
  return agentId.replace(/-agent$/i, '').replace(/[-_]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

export function decisionDisplay(decision?: string | null, status?: string | null): {
  label: string;
  tone: 'allow' | 'block' | 'approval' | 'info' | 'external' | 'muted';
} {
  const dec = (decision ?? '').toUpperCase().trim();
  const st = (status ?? '').toLowerCase().trim();

  if (dec === 'ALLOW' || (!dec && ['allowed', 'active', 'complete', 'ok'].includes(st))) {
    return { label: dec || st.toUpperCase(), tone: 'allow' };
  }
  if (dec === 'BLOCK' || (!dec && ['blocked', 'revoked', 'error', 'failed'].includes(st))) {
    return { label: dec || st.toUpperCase(), tone: 'block' };
  }
  if (dec === 'REQUIRE_APPROVAL' || (!dec && ['approval_required', 'require_approval'].includes(st))) {
    return { label: 'APPROVAL', tone: 'approval' };
  }
  if (st === 'registered') {
    return { label: 'REGISTERED', tone: 'info' };
  }
  if (st === 'authenticated') {
    return { label: 'AUTHENTICATED', tone: 'external' };
  }
  return { label: (dec || st || 'UNKNOWN').toUpperCase(), tone: 'muted' };
}

export function isPolicyDecision(value: string | null | undefined): value is PolicyDecision {
  return value === 'ALLOW' || value === 'BLOCK' || value === 'REQUIRE_APPROVAL';
}

/**
 * Neutralizes spreadsheet formula injection when exporting CSV.
 */
export function csvEscape(value: unknown): string {
  const raw = value === null || value === undefined ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function downloadTextFile(filename: string, content: string, mime = 'text/csv;charset=utf-8'): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export type DateRangePreset = 'all' | '24h' | '7d' | '30d' | 'custom';

export interface DateRangeFilterValue {
  range: DateRangePreset;
  /** YYYY-MM-DD (local calendar date), used only when range === 'custom'. */
  from: string;
  /** YYYY-MM-DD (local calendar date), used only when range === 'custom'. */
  to: string;
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const DAY_MS = 24 * 60 * 60 * 1000;

export function validDate(v: string): boolean {
  if (!DATE_RE.test(v)) return false;
  const [y, m, d] = v.split('-').map(Number);
  const dt = new Date(y, m - 1, d);
  return dt.getFullYear() === y && dt.getMonth() === m - 1 && dt.getDate() === d;
}

function dayStartMs(v: string): number {
  const [y, m, d] = v.split('-').map(Number);
  return new Date(y, m - 1, d, 0, 0, 0, 0).getTime();
}

function dayEndMs(v: string): number {
  const [y, m, d] = v.split('-').map(Number);
  return new Date(y, m - 1, d, 23, 59, 59, 999).getTime();
}

export function parseDateRange(q: URLSearchParams): DateRangeFilterValue {
  const rawRange = q.get('range');
  const from = q.get('from') ?? '';
  const to = q.get('to') ?? '';
  if (rawRange === '24h' || rawRange === '7d' || rawRange === '30d') {
    return { range: rawRange, from: '', to: '' };
  }
  const f = validDate(from) ? from : '';
  const t = validDate(to) ? to : '';
  if ((rawRange === 'custom' || f || t) && (f || t)) {
    if (f && t && f > t) return { range: 'all', from: '', to: '' };
    return { range: 'custom', from: f, to: t };
  }
  return { range: 'all', from: '', to: '' };
}

export function writeDateRangeParams(q: URLSearchParams, v: Partial<DateRangeFilterValue>): void {
  if (!v.range || v.range === 'all') return;
  if (v.range === 'custom') {
    const f = v.from && validDate(v.from) ? v.from : '';
    const t = v.to && validDate(v.to) ? v.to : '';
    if (!f && !t) return;
    q.set('range', 'custom');
    if (f) q.set('from', f);
    if (t) q.set('to', t);
    return;
  }
  q.set('range', v.range);
}

/** Converts a DateRangeFilterValue into inclusive epoch-ms bounds for the API. */
export function dateBoundsMs(v: DateRangeFilterValue, now = Date.now()): { from?: number; to?: number } {
  if (v.range === '24h') return { from: now - DAY_MS };
  if (v.range === '7d') return { from: now - 7 * DAY_MS };
  if (v.range === '30d') return { from: now - 30 * DAY_MS };
  if (v.range === 'custom') {
    const out: { from?: number; to?: number } = {};
    if (v.from && validDate(v.from)) out.from = dayStartMs(v.from);
    if (v.to && validDate(v.to)) out.to = dayEndMs(v.to);
    return out;
  }
  return {};
}

export function shortDate(v: string): string {
  if (!validDate(v)) return v;
  const [y, m, d] = v.split('-').map(Number);
  return new Date(y, m - 1, d).toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
}

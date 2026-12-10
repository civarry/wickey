import { parseDateRange, writeDateRangeParams, type DateRangePreset } from '../../daterange.ts';

export type StatusFilter = 'all' | 'ok' | 'refused';

export interface ActivityFilters {
  proxy: string;
  status: StatusFilter;
  range: DateRangePreset;
  from: string;
  to: string;
  q: string;
}

/** `#/activity?proxy=<id>&status=ok|refused&range=7d&q=...`, or null when the hash is some other page. */
export function parseActivity(hash: string): ActivityFilters | null {
  const m = /^#\/activity(?:\?(.*))?$/.exec(hash);
  if (!m) return null;
  const params = new URLSearchParams(m[1] ?? '');
  const status = params.get('status');
  const dr = parseDateRange(params);
  const q = (params.get('q') ?? '').slice(0, 120);
  return {
    proxy: params.get('proxy') ?? '',
    status: status === 'ok' || status === 'refused' ? status : 'all',
    ...dr,
    q,
  };
}

export function activityHash(f: Partial<ActivityFilters> = {}): string {
  const params = new URLSearchParams();
  if (f.proxy) params.set('proxy', f.proxy);
  if (f.status && f.status !== 'all') params.set('status', f.status);
  writeDateRangeParams(params, f);
  const trimmed = f.q?.trim();
  if (trimmed) params.set('q', trimmed.slice(0, 120));
  const s = params.toString();
  return `#/activity${s ? `?${s}` : ''}`;
}

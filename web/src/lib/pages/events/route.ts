import { parseDateRange, writeDateRangeParams, type DateRangePreset } from '../../daterange.ts';

export interface EventsFilters {
  type: string;
  range: DateRangePreset;
  from: string;
  to: string;
  q: string;
}

/** `#/events?type=unlock_failed&range=7d&q=...`, or null when the hash is some other page. */
export function parseEvents(hash: string): EventsFilters | null {
  const m = /^#\/events(?:\?(.*))?$/.exec(hash);
  if (!m) return null;
  const params = new URLSearchParams(m[1] ?? '');
  const type = params.get('type') ?? '';
  const dr = parseDateRange(params);
  const q = (params.get('q') ?? '').slice(0, 120);
  return {
    type: /^[a-z][a-z0-9_]{0,63}$/.test(type) ? type : '',
    ...dr,
    q,
  };
}

export function eventsHash(f: Partial<EventsFilters> = {}): string {
  const params = new URLSearchParams();
  if (f.type) params.set('type', f.type);
  writeDateRangeParams(params, f);
  const trimmed = f.q?.trim();
  if (trimmed) params.set('q', trimmed.slice(0, 120));
  const s = params.toString();
  return `#/events${s ? `?${s}` : ''}`;
}

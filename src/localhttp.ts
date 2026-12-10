import http from 'node:http';

// Minimal loopback HTTP client built on node:http instead of global fetch (undici).
// Node 24's bundled undici calls socket.setTypeOfService() without catching EINVAL, which crashes
// CLI and service commands on macOS whenever a local socket closes mid-connect (e.g. during
// `wickey service install` right after unloading the previous service).

export interface LocalResponse {
  readonly ok: boolean;
  readonly status: number;
  readonly headers: { get(name: string): string | null };
  text(): Promise<string>;
  json(): Promise<any>;
}

export function localFetch(
  url: string,
  opts: { method?: string; headers?: Record<string, string>; body?: string; timeoutMs?: number } = {},
): Promise<LocalResponse> {
  return new Promise((resolve, reject) => {
    const payload = opts.body === undefined ? undefined : Buffer.from(opts.body, 'utf8');
    const headers: Record<string, string> = { ...opts.headers };
    if (payload !== undefined) headers['content-length'] = String(payload.length);

    let settled = false;
    const done = (fn: () => void) => {
      if (settled) return;
      settled = true;
      fn();
    };

    const req = http.request(url, { agent: false, method: opts.method ?? 'GET', headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('error', (err) => done(() => reject(err)));
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        const status = res.statusCode ?? 0;
        done(() => resolve({
          ok: status >= 200 && status < 300,
          status,
          headers: {
            get(name: string): string | null {
              const v = res.headers[name.toLowerCase()];
              if (v === undefined) return null;
              return Array.isArray(v) ? v.join(', ') : v;
            },
          },
          text: () => Promise.resolve(raw),
          json: () => Promise.resolve().then(() => JSON.parse(raw)),
        }));
      });
    });

    if (opts.timeoutMs !== undefined && opts.timeoutMs > 0) {
      req.setTimeout(opts.timeoutMs, () => {
        req.destroy(new Error('Request timed out.'));
      });
    }
    req.on('error', (err) => done(() => reject(err)));
    req.end(payload);
  });
}

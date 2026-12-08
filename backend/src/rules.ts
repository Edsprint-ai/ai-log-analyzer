
import type { LogEntry, NumberedEntry } from './parse-log.js';

export type RuleId = 'R6' | 'R7' | 'R8' | 'R9';

export const RULE_NAMES: Record<RuleId, string> = {
  R6: 'possible-sql-injection',
  R7: 'possible-path-traversal',
  R8: 'possible-repeated-failed-logins',
  R9: 'known-scanning-tool',
};

/** One line, one rule, and which pattern inside that rule matched. */
export interface Alert {
  line: number;
  rule: RuleId;
  /** `possible-sql-injection` and so on, for the output. */
  name: string;
  /** Which pattern fired, e.g. `P2 union select`. */
  detail: string;
  entry: LogEntry;
}

// ---------------------------------------------------------------- clean-up

/**
 * Percent-decode without throwing. `decodeURIComponent` rejects a lone `%` or
 * `%zz`, which a hostile path will happily contain; Python's `unquote` leaves
 * those alone, so each run of `%XX` is decoded on its own and left as-is when
 * it is not valid UTF-8.
 */
function percentDecode(s: string): string {
  return s.replace(/(?:%[0-9a-fA-F]{2})+/g, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run.replace(/%([0-9a-fA-F]{2})/g, (_, hex: string) =>
        String.fromCharCode(parseInt(hex, 16)),
      );
    }
  });
}

/**
 * The shared clean-up: decode up to twice, lowercase, drop Nginx `\xhh`
 * escapes, `+` and backslashes to space and slash, squash whitespace, collapse
 * the `....//` filter dodge. No path normalisation, deliberately.
 */
export function clean(path: string): string {
  let s = path;
  for (let pass = 0; pass < 2; pass += 1) {
    const decoded = percentDecode(s);
    if (decoded === s) break;
    s = decoded;
  }
  s = s.toLowerCase();
  s = s.replace(/\\x[0-9a-f]{2}/g, '');
  s = s.replace(/\+/g, ' ').replace(/\\/g, '/');
  s = s.replace(/\s+/g, ' ');
  s = s.replace(/\.\.\.\.\//g, '../');
  return s;
}

export function splitQuery(cleaned: string): { path: string; query: string } {
  const i = cleaned.indexOf('?');
  if (i < 0) return { path: cleaned, query: '' };
  return { path: cleaned.slice(0, i), query: cleaned.slice(i + 1) };
}

// ------------------------------------------- R6 possible-sql-injection

/** `UNION`, whitespace, then `SELECT`. */
const P2_UNION_SELECT = /\bunion\s+select\b/;
/** `;` then a statement that changes data. */
const P3_STACKED = /;\s*(drop|delete|insert|update|truncate|alter)\b/;
/** A comment marker at the end of a parameter value. */
const P4_COMMENT_TAIL = /(--|#|\/\*)\s*$/;
/** `1=1`, or `'1'='1` with or without the closing quote. */
const P5_TAUTOLOGY = /\b1\s*=\s*1\b|'1'\s*=\s*'1/;
/** Functions that show up in blind injection. */
const P6_TIME_BASED =
  /\b(sleep|benchmark|pg_sleep|extractvalue|load_file)\s*\(|waitfor\s+delay/;

/**
 * R6. Any one of the six patterns is enough on its own. `SELECT ... FROM` is
 * deliberately not one of them: without a quote, a `UNION`, a comment marker
 * or a tautology beside it, "select running shoes from the catalog" alerts.
 */
export function possibleSqlInjection(entry: LogEntry): string | null {
  if (entry.path === null) return null;
  const s = clean(entry.path);
  const { query } = splitQuery(s);

  // P1: a quote within 10 characters of OR, AND, or an `=` that is not the
  // parameter separator. The separator `=`s are the ones directly after a
  // parameter name, so blank those out before measuring the window --
  // otherwise `?surname=o'brien` fires on every Irish surname.
  const masked = query.replace(/(^|&)([^&=]*)=/g, (match) => `${match.slice(0, -1)} `);
  const quotes = /['"]/g;
  let quote: RegExpExecArray | null;
  while ((quote = quotes.exec(masked)) !== null) {
    const window = masked.slice(Math.max(0, quote.index - 10), quote.index + 11);
    if (/\b(or|and)\b|=/.test(window)) return 'P1 quote near operator';
  }

  if (P2_UNION_SELECT.test(s)) return 'P2 union select';
  if (P3_STACKED.test(s)) return 'P3 stacked statement';

  // P4 reads query values only. In the path, `--` is an ordinary slug.
  if (query !== '') {
    for (const pair of query.split('&')) {
      const eq = pair.indexOf('=');
      const value = eq < 0 ? pair : pair.slice(eq + 1);
      if (P4_COMMENT_TAIL.test(value)) return 'P4 trailing comment marker';
    }
  }

  if (P5_TAUTOLOGY.test(s)) return 'P5 tautology';
  if (P6_TIME_BASED.test(s)) return 'P6 time-based function';
  return null;
}

// ----------------------------------------- R7 possible-path-traversal

/** Files that should never be served, whatever the path around them. */
export const SENSITIVE_FILES = [
  '/etc/passwd',
  '/etc/shadow',
  '/etc/hosts',
  '/proc/self/environ',
  'win.ini',
  'boot.ini',
  '.ssh/id_rsa',
] as const;

/**
 * R7. The encoded spellings (`%2e%2e%2f`, `..%2f`, `..%5c`, double-encoded,
 * and `....//`) all come out of `clean()` as plain `../`, so there is no list
 * of variants to keep up to date.
 */
export function possiblePathTraversal(entry: LogEntry): string | null {
  if (entry.path === null) return null;
  const s = clean(entry.path);

  // P1: two dots followed by a separator.
  if (/\.\.\//.test(s)) return 'P1 dots plus separator';

  // P2: a path segment that is exactly `..`. Path only -- any `../` in a query
  // already has a slash after it, so P1 has caught it.
  const { path } = splitQuery(s);
  if (path.split('/').some((segment) => segment === '..')) return 'P2 bare .. segment';

  // P3: a sensitive filename.
  for (const file of SENSITIVE_FILES) {
    if (s.includes(file)) return 'P3 sensitive filename';
  }
  return null;
}

// ------------------------------- R8 possible-repeated-failed-logins

export const LOGIN_PATHS = new Set([
  '/login',
  '/signin',
  '/sign-in',
  '/auth/login',
  '/api/login',
  '/admin/login',
  '/user/login',
  '/wp-login.php',
]);

/** A login was refused. The password attempt itself is never in the log. */
export const FAILED_LOGIN_STATUSES = new Set([401, 403, 422]);

export interface FailedLoginOptions {
  /** How many attempts inside the window. A starting figure, not a measured one. */
  threshold?: number;
  /** How wide the sliding window is, in seconds. */
  windowSeconds?: number;
}

/** Does this one request count as a refused login attempt? */
function isFailedLogin(entry: LogEntry): boolean {
  if (entry.path === null) return false;
  if (entry.method !== 'POST') return false; // a GET /login is the form loading
  if (!FAILED_LOGIN_STATUSES.has(entry.status)) return false;
  const { path } = splitQuery(clean(entry.path));
  const base = path.replace(/\/+$/, '') || '/';
  return LOGIN_PATHS.has(base);
}

/**
 * R8, the only rule that reads several lines together: group refused logins by
 * IP and fire at `threshold` inside any `windowSeconds`.
 *
 * The window slides. Fixed buckets can be straddled on purpose -- three
 * attempts at 08:01:50 and three at 08:02:10, and neither 2-minute bucket ever
 * reaches five. Times are already UTC, which lines 39-43 of the sample depend
 * on: they arrive in mixed offsets and are 100 seconds apart in UTC.
 *
 * Returns every line that sits inside a firing window, mapped to its reason.
 */
export function repeatedFailedLogins(
  entries: Iterable<NumberedEntry>,
  options: FailedLoginOptions = {},
): Map<number, string> {
  const threshold = options.threshold ?? 5;
  const windowSeconds = options.windowSeconds ?? 120;

  const perIp = new Map<string, { at: number; line: number }[]>();
  for (const { line, entry } of entries) {
    if (!isFailedLogin(entry)) continue;
    const hits = perIp.get(entry.ip);
    const hit = { at: entry.time.getTime(), line };
    if (hits === undefined) perIp.set(entry.ip, [hit]);
    else hits.push(hit);
  }

  const fired = new Map<number, string>();
  for (const [ip, hits] of perIp) {
    hits.sort((a, b) => a.at - b.at || a.line - b.line);
    for (let i = 0; i < hits.length; i += 1) {
      const start = hits[i];
      if (start === undefined) continue;
      const window = hits.filter(
        (h) => h.at >= start.at && h.at - start.at <= windowSeconds * 1000,
      );
      if (window.length < threshold) continue;
      const last = window[window.length - 1];
      const span = last === undefined ? 0 : Math.round((last.at - start.at) / 1000);
      const reason = `${window.length} refused logins from ${ip} in ${span}s`;
      for (const hit of window) fired.set(hit.line, reason);
    }
  }
  return fired;
}

// ------------------------------------------- R9 known-scanning-tool

/**
 * Tools that name themselves in the user agent. `curl`, `wget`,
 * `python-requests`, `Go-http-client` and `axios` are left off: about half of
 * normal traffic uses those, so they would be constant noise.
 */
export const SCANNERS = [
  'sqlmap', 'nikto', 'nmap', 'masscan', 'zgrab', 'zmap', 'nessus', 'openvas',
  'acunetix', 'netsparker', 'nuclei', 'wpscan', 'joomscan', 'dirbuster', 'dirb',
  'gobuster', 'ffuf', 'wfuzz', 'feroxbuster', 'burpsuite', 'hydra', 'metasploit',
  'w3af', 'arachni', 'skipfish', 'whatweb', 'havij', 'qualys', 'shodan', 'censys',
] as const;

// Whole words only: `\bdirb\b` so `dirb` stops matching inside other words,
// and `\bhydra\b` so `HydraBot` is not a hit.
const SCANNER_RE = new RegExp(`\\b(${SCANNERS.join('|')})\\b`);

/**
 * R9. The user agent and nothing else -- not the path, not the referrer, so an
 * article called `/blog/how-we-blocked-nikto-and-sqlmap-scans` stays quiet.
 * A missing user agent is not a hit, though it is worth counting separately.
 *
 * The limit worth remembering: a user agent is text the client picks, so
 * anyone can change it. R9 runs alongside R6-R8, never instead of them.
 */
export function knownScanningTool(entry: LogEntry): string | null {
  if (entry.agent === null) return null;
  const m = SCANNER_RE.exec(entry.agent.toLowerCase());
  return m === null ? null : `matched ${m[1] ?? ''}`;
}

// ------------------------------------------------------------- all four

/** The three rules that decide on a single request. */
const SINGLE_LINE_RULES: { rule: RuleId; test: (entry: LogEntry) => string | null }[] = [
  { rule: 'R6', test: possibleSqlInjection },
  { rule: 'R7', test: possiblePathTraversal },
  { rule: 'R9', test: knownScanningTool },
];

/** Run R6-R9 over a parsed log, in line order. */
export function runRules(
  entries: NumberedEntry[],
  options: FailedLoginOptions = {},
): Alert[] {
  const bruteForce = repeatedFailedLogins(entries, options);
  const alerts: Alert[] = [];

  for (const { line, entry } of entries) {
    for (const { rule, test } of SINGLE_LINE_RULES) {
      const detail = test(entry);
      if (detail !== null) alerts.push({ line, rule, name: RULE_NAMES[rule], detail, entry });
    }
    const brute = bruteForce.get(line);
    if (brute !== undefined) {
      alerts.push({ line, rule: 'R8', name: RULE_NAMES.R8, detail: brute, entry });
    }
  }

  alerts.sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule));
  return alerts;
}

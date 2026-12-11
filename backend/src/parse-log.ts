/** A single parsed line of a combined-format access log. */
export interface LogEntry {
  ip: string;
  user: string | null;
  time: Date;
  method: string | null;
  path: string | null;
  protocol: string | null;
  status: number;
  size: number | null;
  referrer: string | null;
  agent: string | null;
  raw: string;
}

/** An entry together with its 1-based line number in the uploaded file. */
export interface NumberedEntry {
  line: number;
  entry: LogEntry;
}

/** Lines that did not match the combined log format, kept for reporting. */
export interface UnparsedLine {
  line: number;
  raw: string;
}

export interface ParseResult {
  entries: NumberedEntry[];
  unparsed: UnparsedLine[];
}

const MONTHS: Record<string, string> = {
  Jan: '01', Feb: '02', Mar: '03', Apr: '04', May: '05', Jun: '06',
  Jul: '07', Aug: '08', Sep: '09', Oct: '10', Nov: '11', Dec: '12',
};

const TIME_RE = /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})$/;

/** Parses the `[11/Oct/2026:08:00:01 +0000]` timestamp into a real `Date`. */
function parseTime(raw: string): Date | null {
  const m = TIME_RE.exec(raw);
  if (m === null) return null;
  const [, day, monName, year, hh, mm, ss, offset] = m;
  const month = MONTHS[monName ?? ''];
  if (month === undefined) return null;
  const date = new Date(`${year}-${month}-${day}T${hh}:${mm}:${ss}${offset}`);
  return Number.isNaN(date.getTime()) ? null : date;
}

const REQUEST_RE = /^(\S+) (\S+) (\S+)$/;

/** Splits `"GET /path HTTP/1.1"` into its three parts; `"-"` has none of them. */
function parseRequest(raw: string): { method: string | null; path: string | null; protocol: string | null } {
  const m = REQUEST_RE.exec(raw);
  if (m === null) return { method: null, path: null, protocol: null };
  const [, method, path, protocol] = m;
  return { method: method ?? null, path: path ?? null, protocol: protocol ?? null };
}

const LINE_RE =
  /^(\S+) \S+ (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)(?: "([^"]*)")?(?: "([^"]*)")?\s*$/;

/** Parses one combined-format access log line, or returns `null` if it doesn't match. */
export function parseLogLine(raw: string): LogEntry | null {
  const m = LINE_RE.exec(raw);
  if (m === null) return null;
  const [, ip, user, timeRaw, requestRaw, statusRaw, sizeRaw, referrer, agent] = m;
  if (ip === undefined || user === undefined || timeRaw === undefined) return null;

  const time = parseTime(timeRaw);
  if (time === null) return null;

  const { method, path, protocol } = parseRequest(requestRaw ?? '');
  const status = Number.parseInt(statusRaw ?? '', 10);
  const size = sizeRaw === '-' ? null : Number.parseInt(sizeRaw ?? '', 10);

  return {
    ip,
    user: user === '-' ? null : user,
    time,
    method,
    path,
    protocol,
    status,
    size: size !== null && Number.isNaN(size) ? null : size,
    referrer: referrer === undefined || referrer === '-' ? null : referrer,
    agent: agent === undefined || agent === '-' ? null : agent,
    raw,
  };
}

/** Parses every line of an uploaded log file, skipping blank lines and reporting the rest. */
export function parseLog(content: string): ParseResult {
  const entries: NumberedEntry[] = [];
  const unparsed: UnparsedLine[] = [];

  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i] ?? '';
    const line = i + 1;
    if (raw.trim() === '') continue;

    const entry = parseLogLine(raw);
    if (entry === null) {
      unparsed.push({ line, raw });
      continue;
    }
    entries.push({ line, entry });
  }

  return { entries, unparsed };
}

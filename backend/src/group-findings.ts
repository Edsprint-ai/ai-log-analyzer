
import type { Alert, RuleId } from "./rules.js";

export interface Evidence {
  line: number;
  raw: string;
  timestamp: string;
  detail: string;
  secondaryMatches: RuleId[];
}

export interface Finding {
  id: string;
  rule: RuleId;
  severity: "HIGH" | "MEDIUM" | "LOW";
  ip: string;
  startTime: string;
  endTime: string;
  evidence: Evidence[];
}

const SEVERITY = {
  R6: "HIGH",
  R7: "HIGH",
  R8: "MEDIUM",
  R9: "LOW",
} as const;

const PRIORITY = {
  R6: 0,
  R7: 1,
  R8: 2,
  R9: 3,
};

export function groupFindings(
  alerts: Alert[],
  windowSeconds = 120
): Finding[] {
  // Collect all rule matches belonging to each log line.
  const byLine = new Map<number, Alert[]>();

  for (const alert of alerts) {
    const matches = byLine.get(alert.line) ?? [];
    matches.push(alert);
    byLine.set(alert.line, matches);
  }

  const findings: Finding[] = [];
  const windowMs = windowSeconds * 1000;

  const groups = [...byLine.values()].sort((a, b) => {
    const firstA = a[0]!;
    const firstB = b[0]!;

    return (
      firstA.entry.time.getTime() - firstB.entry.time.getTime() ||
      firstA.line - firstB.line
    );
  });

  for (const matches of groups) {
    // Each log line has one primary rule.
    // Other matching rules are retained as secondary evidence.
    matches.sort(
      (a, b) => PRIORITY[a.rule] - PRIORITY[b.rule]
    );

    const primary = matches[0]!;
    const entry = primary.entry;
    const timestamp = entry.time.toISOString();

    const secondaryMatches = matches
      .slice(1)
      .map((match) => match.rule);

    const existing = findings.find(
      (finding) =>
        finding.ip === entry.ip &&
        finding.rule === primary.rule &&
        entry.time.getTime() >=
          new Date(finding.startTime).getTime() &&
        entry.time.getTime() -
          new Date(finding.startTime).getTime() <=
          windowMs
    );

    const evidence: Evidence = {
      line: primary.line,
      raw: entry.raw,
      timestamp,
      detail: primary.detail,
      secondaryMatches,
    };

    if (existing) {
      existing.evidence.push(evidence);
      existing.endTime = timestamp;
    } else {
      findings.push({
        id: `F${String(findings.length + 1).padStart(3, "0")}`,
        rule: primary.rule,
        severity: SEVERITY[primary.rule],
        ip: entry.ip,
        startTime: timestamp,
        endTime: timestamp,
        evidence: [evidence],
      });
    }
  }

  return findings.sort(
    (a, b) =>
      PRIORITY[a.rule] - PRIORITY[b.rule] ||
      a.id.localeCompare(b.id)
  );
}

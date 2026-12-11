
interface Evidence {
  line: number;
  raw: string;
  timestamp: string;
  detail: string;
  secondaryMatches: string[];
}

interface Finding {
  id: string;
  rule: string;
  severity: "HIGH" | "MEDIUM" | "LOW";
  ip: string;
  startTime: string;
  endTime: string;
  evidence: Evidence[];
}

interface Props {
  findings: Finding[];
}

const RULE_NAMES: Record<string, string> = {
  R6: "SQL Injection",
  R7: "Path Traversal",
  R8: "Repeated Failed Logins",
  R9: "Scanner Detection",
};

export default function InvestigationTimeline({ findings }: Props) {
  const chronological = [...findings].sort(
    (a, b) =>
      new Date(a.startTime).getTime() -
      new Date(b.startTime).getTime()
  );

  return (
    <section className="mt-8 rounded-xl border border-slate-700 bg-slate-800/50 p-5">
      <h3 className="text-lg font-semibold text-white">
        Investigation Timeline
      </h3>

      <p className="mt-1 text-sm text-slate-400">
        Suspicious activity in chronological order (UTC).
      </p>

      {chronological.length === 0 ? (
        <p className="mt-4 text-sm text-slate-400">
          No suspicious activity detected.
        </p>
      ) : (
        <ol className="mt-5 space-y-4 border-l-2 border-teal-600 pl-5">
          {chronological.map((finding) => (
            <li key={finding.id} className="relative">
              <span className="absolute -left-[27px] top-1.5 h-3 w-3 rounded-full bg-teal-400" />

              <p className="text-xs text-teal-300">
                {new Date(finding.startTime).toLocaleString(
                  "en-US",
                  {
                    timeZone: "UTC",
                    timeZoneName: "short",
                  }
                )}
              </p>

              <p className="mt-1 font-medium text-white">
                {RULE_NAMES[finding.rule] ?? finding.rule}
              </p>

              <p className="mt-1 text-xs text-slate-400">
                {finding.ip} · {finding.severity} ·{" "}
                {finding.evidence.length} evidence line(s)
              </p>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

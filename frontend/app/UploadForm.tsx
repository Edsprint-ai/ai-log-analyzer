"use client";

import { useState } from "react";
import InvestigationTimeline from "./InvestigationTimeline";
import SavedInvestigations from "./SavedInvestigations";

interface Alert {
  line: number;
  rule: string;
  name: string;
  detail: string;
  raw: string;
}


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


interface AnalyzeResult {
  filename: string;
  size: number;
  linesParsed: number;
  linesSkipped: number;
  alerts: Alert[];
  findings: Finding[];
}

export default function UploadForm() {
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<AnalyzeResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleAnalyze = async () => {
    if (!file) return;

    setLoading(true);
    setError(null);
    setResult(null);

    // FormData packages the selected file for uploading.
    const formData = new FormData();
    formData.append("file", file);
    // fetch() sends the file to the Express endpoint.
    try {
      const response = await fetch(
        "http://localhost:4000/uploads",
        {
          method: "POST",
          body: formData,
        }
      );

      // response.json() reads the confirmation returned by Express.
      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.error ?? "Upload failed");
      }

      setResult(data as AnalyzeResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setLoading(false);
    }
  };


const handleOpenSaved = async (uploadId: string) => {
  setLoading(true);
  setError(null);
  setResult(null);

  try {
    const response = await fetch(
      `http://localhost:4000/uploads/${uploadId}`
    );

    if (!response.ok) {
      throw new Error("Could not open saved investigation");
    }

    const data = await response.json();

    setResult({
      filename: data.upload.filename,
      size: data.upload.file_size,
      linesParsed: data.upload.lines_parsed,
      linesSkipped: data.upload.lines_skipped,
      findings: data.findings,
      alerts: [],
    });
  } catch (err) {
    setError(
      err instanceof Error ? err.message : "Failed to open investigation"
    );
  } finally {
    setLoading(false);
  }
};


return (
  <section className="rounded-2xl border border-slate-700 bg-slate-900 p-8 shadow-xl">
    <h2 className="text-2xl font-semibold text-white">
      Upload Access Log
    </h2>

    <p className="mt-2 text-sm text-slate-400">
      Select a .log or .txt file to begin your security analysis.
    </p>

    <div className="mt-6 flex flex-col items-center gap-4 rounded-xl border-2 border-dashed border-slate-600 bg-slate-800/50 p-8">
      <span className="text-3xl">📁</span>

      <label className="cursor-pointer rounded-lg border border-teal-500/50 bg-teal-500/10 px-5 py-3 font-medium text-teal-300 transition hover:bg-teal-500/20">
        Choose Log File
        <input
          type="file"
          accept=".log,.txt"
          className="sr-only"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
        />
      </label>

      <p className="text-sm text-slate-400">
        {file ? `Selected: ${file.name}` : "No file selected"}
      </p>

      <p className="text-xs text-slate-500">
        Maximum file size: 1 MB
      </p>
    </div>

    <button
      type="button"
      disabled={!file || loading}
      onClick={handleAnalyze}
      className="mt-6 w-full rounded-lg bg-teal-600 px-5 py-3 font-semibold text-white transition hover:bg-teal-500 disabled:cursor-not-allowed disabled:opacity-40"
    >
      {loading ? "Analyzing..." : "Analyze Log"}
    </button>

    {error && (
      <p className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">
        {error}
      </p>
    )}

    
{result && (
  <div className="mt-6">
    <p className="text-sm text-slate-400">
      Parsed {result.linesParsed} lines from {result.filename}.
      Found{" "}
      <span className="font-semibold text-white">
        {result.findings.length}
      </span>{" "}
      grouped findings.
    </p>

    {result.findings.length === 0 && (
      <p className="mt-4 text-sm text-slate-400">
        No suspicious findings detected.
      </p>
    )}

    <div className="mt-4 space-y-3">
      {result.findings.map((finding) => (
        <details
          key={finding.id}
          className="rounded-lg border border-slate-700 bg-slate-800/60 p-4"
        >
          <summary className="flex cursor-pointer items-center justify-between gap-3">
            <div>
              <h3 className="font-semibold text-white">
                {finding.id} — {finding.rule}
              </h3>
              <p className="mt-1 text-xs text-slate-400">
                IP: {finding.ip} · {finding.evidence.length} evidence
                line(s)
              </p>
            </div>

            <span
              className={`rounded-full px-3 py-1 text-xs font-semibold ${
                finding.severity === "HIGH"
                  ? "bg-red-500/15 text-red-300"
                  : finding.severity === "MEDIUM"
                  ? "bg-amber-500/15 text-amber-300"
                  : "bg-blue-500/15 text-blue-300"
              }`}
            >
              {finding.severity}
            </span>
          </summary>

          <div className="mt-4 space-y-3 border-t border-slate-700 pt-4">
            {finding.evidence.map((evidence) => (
              <div
                key={evidence.line}
                className="rounded-lg bg-slate-950/60 p-3"
              >
                <p className="text-xs text-teal-300">
                  Line {evidence.line} ·{" "}
                  {new Date(evidence.timestamp).toLocaleString("en-US", {
                    timeZone: "UTC",
                    timeZoneName: "short",
                  })}
                </p>

                <p className="mt-2 text-sm text-slate-300">
                  {evidence.detail}
                </p>

                <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all font-mono text-xs text-slate-400">
                  {evidence.raw}
                </pre>
              </div>
            ))}
          </div>
        </details>
      ))}
    </div>
    <InvestigationTimeline findings={result.findings} />
  </div>
)}
<SavedInvestigations onOpen={handleOpenSaved} />
</section>
);
}

"use client";

import { useState } from "react";

interface Alert {
  line: number;
  rule: string;
  name: string;
  detail: string;
  raw: string;
}

interface AnalyzeResult {
  filename: string;
  size: number;
  linesParsed: number;
  linesSkipped: number;
  alerts: Alert[];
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
          Parsed {result.linesParsed} lines
          {result.linesSkipped > 0 && ` (skipped ${result.linesSkipped} unreadable)`}
          {" "}from {result.filename}. Found{" "}
          <span className="font-semibold text-white">{result.alerts.length}</span> alert
          {result.alerts.length === 1 ? "" : "s"}.
        </p>

        {result.alerts.length > 0 && (
          <ul className="mt-4 space-y-3">
            {result.alerts.map((alert, i) => (
              <li
                key={`${alert.line}-${alert.rule}-${i}`}
                className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-4"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs text-amber-300">
                    line {alert.line} · {alert.rule}
                  </span>
                  <span className="text-xs font-semibold uppercase tracking-wide text-amber-200">
                    {alert.name}
                  </span>
                </div>
                <p className="mt-1 text-sm text-slate-300">{alert.detail}</p>
                <p className="mt-2 truncate font-mono text-xs text-slate-500">
                  {alert.raw}
                </p>
              </li>
            ))}
          </ul>
        )}
      </div>
    )}
  </section>
);

}


"use client";

import { useState } from "react";

interface SavedUpload {
  id: string;
  filename: string;
  uploaded_at: string;
  lines_parsed: number;
  lines_skipped: number;
  findings_count: number;
}

interface Props {
  onOpen: (uploadId: string) => Promise<void>;
}

export default function SavedInvestigations({ onOpen }: Props) {
  const [uploads, setUploads] = useState<SavedUpload[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadUploads = async () => {
    setLoading(true);
    setError(null);

    try {
      const response = await fetch("http://localhost:4000/uploads");

      if (!response.ok) {
        throw new Error("Failed to load saved investigations");
      }

      const data = await response.json();
      setUploads(data.uploads);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to load"
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="mt-8 rounded-xl border border-slate-700 bg-slate-800/50 p-5">
      <div className="flex items-center justify-between gap-3">
        <h3 className="text-lg font-semibold text-white">
          Saved Investigations
        </h3>

        <button
          type="button"
          onClick={loadUploads}
          disabled={loading}
          className="rounded-lg bg-teal-600 px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
        >
          {loading ? "Loading..." : "Load Saved"}
        </button>
      </div>

      {error && (
        <p className="mt-3 text-sm text-red-300">{error}</p>
      )}

      <div className="mt-4 space-y-3">
        {uploads.map((upload) => (
          <div
            key={upload.id}
            className="flex items-center justify-between gap-4 rounded-lg border border-slate-700 bg-slate-900 p-4"
          >
            <div>
              <p className="font-medium text-white">
                {upload.filename}
              </p>

              <p className="mt-1 text-xs text-slate-400">
                {upload.findings_count} findings ·{" "}
                {upload.lines_parsed} parsed lines
              </p>

              <p className="mt-1 text-xs text-slate-500">
                {new Date(upload.uploaded_at).toLocaleString()}
              </p>
            </div>

            <button
              type="button"
              onClick={() => void onOpen(upload.id)}
              className="rounded-lg border border-teal-500 px-3 py-2 text-sm text-teal-300 hover:bg-teal-500/10"
            >
              Open
            </button>
          </div>
        ))}
      </div>
    </section>
  );
}

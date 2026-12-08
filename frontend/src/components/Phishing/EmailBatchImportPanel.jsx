import React, { useMemo, useState } from "react";
import { importPhishingEmailBatch, resumePhishingEmailImport } from "../../utils/api";

export const INERT_EMAIL_IMPORT_EXAMPLE = {
  schema_version: "1.0",
  import_id: "demo-json-import-001",
  source: "customer-json",
  provenance: { format: "acds.email.batch", file_name: "inert-example.json" },
  records: [
    { source_record_id: "mail-001", event_time: "2026-01-01T12:00:00Z", sender: "notice@example.test", subject: "Verify account", content: "Please verify your password.", metadata: { folder: "inbox" } },
    { source_record_id: "mail-002", event_time: "2026-01-01T12:01:00Z", sender: "updates@example.test", subject: "Weekly notice", content: "This is an inert text-only example.", metadata: {} },
  ],
};

export const parseEmailImportPreview = (text) => {
  try {
    const payload = JSON.parse(text);
    const records = Array.isArray(payload.records) ? payload.records : [];
    const invalidRecords = records.filter((record) => !record || typeof record !== "object" || !record.source_record_id || !record.content || !record.event_time || Number.isNaN(Date.parse(record.event_time)));
    return { payload, validCount: records.length - invalidRecords.length, invalidCount: invalidRecords.length, error: "" };
  } catch (error) {
    return { payload: null, validCount: 0, invalidCount: 0, error: "Import must be valid JSON." };
  }
};

const errorText = (error) => error?.detail || error?.message || "Email import failed";

const EmailBatchImportPanel = ({ onCaseSelected = () => {}, initialText = "", initialResult = null }) => {
  const [text, setText] = useState(initialText);
  const [result, setResult] = useState(initialResult);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const preview = useMemo(() => parseEmailImportPreview(text), [text]);

  const loadExample = () => setText(JSON.stringify(INERT_EMAIL_IMPORT_EXAMPLE, null, 2));
  const resume = async () => {
    if (!result?.import_id) return;
    setError("");
    setSubmitting(true);
    try {
      const response = await resumePhishingEmailImport(result.import_id);
      setResult(response.import);
    } catch (resumeError) {
      setError(errorText(resumeError));
    } finally {
      setSubmitting(false);
    }
  };
  const submit = async () => {
    setError("");
    if (!preview.payload || preview.invalidCount > 0) {
      setError(preview.error || "Fix invalid records before submitting; the API validates the entire request.");
      return;
    }
    setSubmitting(true);
    try {
      const response = await importPhishingEmailBatch(preview.payload);
      setResult(response.import);
      const firstCase = response.import?.records?.find((item) => item.case_id);
      if (firstCase) onCaseSelected(firstCase.case_id);
    } catch (submitError) {
      setError(errorText(submitError));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section className="rounded-xl border border-slate-800/80 bg-slate-900/70 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div><p className="text-xs font-semibold uppercase tracking-[0.16em] text-cyan-300/80">Controlled JSON ingestion</p><h2 className="mt-1 text-lg font-semibold text-slate-100">Preview an email batch</h2><p className="mt-1 text-xs text-slate-400">Metadata and text only. Attachments are rejected; URLs are never fetched.</p></div>
        <button type="button" onClick={loadExample} className="rounded border border-slate-700 px-3 py-2 text-xs text-slate-300">Load inert example</button>
      </div>
      <textarea aria-label="Email JSON import" value={text} onChange={(event) => { setText(event.target.value); setResult(null); setError(""); }} placeholder="Paste version 1.0 email batch JSON" rows={7} className="mt-4 w-full rounded border border-slate-700 bg-slate-950/60 px-3 py-2 font-mono text-xs text-slate-100" />
      <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-slate-400"><span>Valid records: <strong className="text-emerald-200">{preview.validCount}</strong></span><span>Invalid records: <strong className="text-amber-200">{preview.invalidCount}</strong></span><button type="button" disabled={submitting || !preview.payload || preview.invalidCount > 0} onClick={submit} className="rounded border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 font-semibold text-cyan-100 disabled:cursor-not-allowed disabled:opacity-50">{submitting ? "Processing..." : "Import batch"}</button></div>
      {preview.error && <p role="alert" className="mt-3 text-xs text-amber-200">{preview.error}</p>}
      {error && <p role="alert" className="mt-3 rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">{error}</p>}
      {result && <div className="mt-4 border-t border-slate-800 pt-3"><div className="flex flex-wrap items-center justify-between gap-2"><p className="text-xs text-slate-300">Import {result.import_id}: {result.status}</p>{(result.status === "processing" || result.recovery_available) && <button type="button" disabled={submitting} onClick={resume} className="rounded border border-amber-500/30 px-3 py-2 text-xs text-amber-100 disabled:opacity-50">{submitting ? "Recovering..." : "Resume interrupted import"}</button>}</div><div className="mt-2 flex flex-wrap gap-3 text-xs text-slate-400"><span>Completed: {result.summary?.completed || 0}</span><span>Duplicates: {result.summary?.duplicate || 0}</span><span>Conflicts: {result.summary?.conflict || 0}</span><span>Failed: {result.summary?.failed || 0} (not safe)</span></div><ul className="mt-3 space-y-1 text-xs text-slate-400">{(result.records || []).map((item) => <li key={`${item.source_namespace}:${item.source_record_id}`}>{item.source_record_id}: {item.outcome}{item.case_id ? <button type="button" onClick={() => onCaseSelected(item.case_id)} className="ml-2 text-cyan-200 underline">Open investigation</button> : null}</li>)}</ul></div>}
    </section>
  );
};

export default EmailBatchImportPanel;

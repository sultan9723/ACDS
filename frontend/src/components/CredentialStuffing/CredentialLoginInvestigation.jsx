import React, { useMemo, useState } from "react";
import {
  approvePhishingResponse,
  assignPhishingInvestigation,
  downloadPhishingInvestigationReport,
  executePhishingResponse,
  fetchPhishingInvestigation,
  generatePhishingInvestigationReport,
  importCredentialLoginBatch,
  submitPhishingDecision,
} from "../../utils/api";

const DEFAULT_BATCH = JSON.stringify({
  schema_version: "1.0",
  import_id: "credential-demo-batch-001",
  source: "synthetic-idp-export",
  provenance: { fixture: "credential-stuffing-demo", purpose: "local synthetic acceptance" },
  records: Array.from({ length: 12 }, (_, index) => ({
    source_record_id: `login-${index + 1}`,
    event_id: `evt-login-${index + 1}`,
    event_time: new Date(Date.now() - (12 - index) * 10000).toISOString(),
    account: `demo.account.${index % 6 + 1}`,
    source_ip: "198.51.100.25",
    login_outcome: "failure",
  })),
}, null, 2);

const messageFor = (error) => error?.detail || error?.message || "Request failed";

export default function CredentialLoginInvestigation({ initialCase = null }) {
  const [text, setText] = useState(DEFAULT_BATCH);
  const [importResult, setImportResult] = useState(null);
  const [caseData, setCaseData] = useState(initialCase);
  const [assignee, setAssignee] = useState("admin@example.com");
  const [decision, setDecision] = useState("true_positive");
  const [notes, setNotes] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const records = useMemo(() => importResult?.import?.records || [], [importResult]);

  const run = async (name, operation) => {
    setBusy(name); setError("");
    try { return await operation(); } catch (err) { setError(messageFor(err)); return null; } finally { setBusy(""); }
  };

  const handleImport = () => run("import", async () => {
    const result = await importCredentialLoginBatch(JSON.parse(text));
    setImportResult(result);
    const caseId = result?.import?.records?.find((item) => item.case_id)?.case_id;
    if (caseId) setCaseData((await fetchPhishingInvestigation(caseId)).case);
    return result;
  });

  const refreshCase = () => caseData?.case_id && run("reload", async () => setCaseData((await fetchPhishingInvestigation(caseData.case_id)).case));
  const assignCase = () => caseData && run("assign", async () => setCaseData((await assignPhishingInvestigation(caseData.case_id, assignee, caseData.assignment_version || 0)).case));
  const classify = () => caseData && run("decision", async () => setCaseData((await submitPhishingDecision(caseData.case_id, decision, notes)).case));
  const approve = () => caseData && run("approve", async () => setCaseData((await approvePhishingResponse(caseData.case_id, true, notes, caseData.response?.proposal_version)).case));
  const execute = () => caseData && run("execute", async () => setCaseData((await executePhishingResponse(caseData.case_id)).case));
  const report = () => caseData && run("report", async () => setCaseData((await generatePhishingInvestigationReport(caseData.case_id)).case));
  const download = () => caseData && run("download", async () => {
    const blob = await downloadPhishingInvestigationReport(caseData.case_id);
    const url = URL.createObjectURL(blob); const link = document.createElement("a"); link.href = url; link.download = `credential_case_${caseData.case_id}.pdf`; link.click(); URL.revokeObjectURL(url);
  });

  return <section className="rounded-xl border border-cyan-900/50 bg-slate-900/70 p-4 space-y-3">
    <div><h2 className="text-base font-semibold text-slate-100">Customer login-event investigation</h2><p className="text-xs text-slate-400">Contract credential-login-1.0. Metadata only; passwords, tokens, and secrets are rejected.</p></div>
    <textarea aria-label="Credential login JSON batch" value={text} onChange={(event) => setText(event.target.value)} className="min-h-32 w-full rounded border border-slate-700 bg-slate-950/60 p-2 font-mono text-xs text-slate-200" />
    <div className="flex flex-wrap gap-2"><ActionButton onClick={handleImport} disabled={Boolean(busy)}> {busy === "import" ? "Importing..." : "Import login batch"}</ActionButton>{importResult ? <span className="text-xs text-slate-400">{records.length} records; {importResult.import.summary?.completed || 0} completed; {importResult.import.summary?.duplicate || 0} duplicates; {importResult.import.summary?.failed || 0} failed</span> : null}</div>
    {error ? <div role="alert" className="rounded border border-red-800 bg-red-950/40 p-2 text-sm text-red-200">{error}</div> : null}
    {records.length ? <div className="rounded border border-slate-800 p-3 text-xs"><p className="font-semibold text-slate-300">Import results</p>{records.map((record) => <div key={record.source_record_id} className="flex justify-between border-b border-slate-800 py-1"><span>{record.source_record_id}</span><span>{record.outcome || record.status}{record.case_id ? ` · ${record.case_id}` : ""}</span></div>)}</div> : null}
    {caseData ? <div className="space-y-3 rounded border border-cyan-900/60 p-3"><div className="flex flex-wrap justify-between gap-2"><div><p className="text-xs text-slate-500">Shared investigation</p><p className="font-mono text-cyan-300">{caseData.case_id}</p></div><span className="text-xs text-slate-300">{caseData.status} · {caseData.detection?.mode || "unknown mode"}</span></div><div className="grid gap-2 sm:grid-cols-3"><label className="text-xs text-slate-400">Assignee<input value={assignee} onChange={(event) => setAssignee(event.target.value)} className="mt-1 w-full rounded border border-slate-700 bg-slate-950/60 p-2 text-slate-100" /></label><label className="text-xs text-slate-400">Classification<select value={decision} onChange={(event) => setDecision(event.target.value)} className="mt-1 w-full rounded border border-slate-700 bg-slate-950/60 p-2 text-slate-100"><option value="true_positive">Suspicious / true positive</option><option value="false_positive">False positive</option><option value="needs_review">Needs review</option></select></label><label className="text-xs text-slate-400">Analyst notes<input value={notes} onChange={(event) => setNotes(event.target.value)} className="mt-1 w-full rounded border border-slate-700 bg-slate-950/60 p-2 text-slate-100" /></label></div><div className="flex flex-wrap gap-2"><ActionButton onClick={assignCase} disabled={Boolean(busy)}>Assign</ActionButton><ActionButton onClick={classify} disabled={Boolean(busy)}>Record classification</ActionButton><ActionButton onClick={refreshCase} disabled={Boolean(busy)}>Reload case</ActionButton></div><div className="rounded bg-slate-950/50 p-2 text-xs text-slate-300"><p>Observed facts: {JSON.stringify(caseData.evidence?.observed_facts || {})}</p><p className="mt-1">Evidence: {(caseData.evidence?.items || []).join(" ")}</p><p className="mt-1 text-amber-300">Failed-login patterns do not confirm compromise.</p></div><p className="text-xs text-slate-400">Classification is separate from response approval.</p><div className="flex flex-wrap gap-2"><ActionButton onClick={approve} disabled={Boolean(busy) || caseData.response?.status !== "proposed"}>Approve simulated response</ActionButton><ActionButton onClick={execute} disabled={Boolean(busy) || caseData.response?.status !== "approved"}>Execute simulated response</ActionButton><ActionButton onClick={report} disabled={Boolean(busy)}>Generate matching PDF</ActionButton><ActionButton onClick={download} disabled={Boolean(busy) || caseData.report?.status !== "generated"}>Download matching PDF</ActionButton></div></div> : null}
  </section>;
}

function ActionButton({ children, ...props }) { return <button type="button" className="rounded-lg border border-slate-700 bg-slate-800/70 px-3 py-2 text-sm text-slate-100 disabled:cursor-not-allowed disabled:opacity-50" {...props}>{children}</button>; }

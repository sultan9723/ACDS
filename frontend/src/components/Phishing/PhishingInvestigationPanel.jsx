import React, { useEffect, useState } from "react";
import {
  approvePhishingResponse,
  assignPhishingInvestigation,
  executePhishingResponse,
  fetchPhishingInvestigation,
  startPhishingInvestigationAssistant,
  fetchPhishingInvestigationAssistant,
  cancelPhishingInvestigationAssistant,
  generatePhishingInvestigationReport,
  downloadPhishingInvestigationReport,
  submitPhishingDecision,
  submitPhishingInvestigation,
} from "../../utils/api";

const errorText = (error, fallback) => error?.detail || error?.message || fallback;

const PhishingInvestigationPanel = ({ caseId = "", onCaseSelected = () => {}, initialCaseData = null, caseType = "phishing", showSubmission = true, refreshKey = 0 }) => {
  const [form, setForm] = useState({ source: "analyst_api", sender: "", subject: "", content: "" });
  const [caseData, setCaseData] = useState(initialCaseData);
  const [notes, setNotes] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [assigneeId, setAssigneeId] = useState("");
  const [assistantRun, setAssistantRun] = useState(null);
  const [assistantLoading, setAssistantLoading] = useState(false);
  const [reportLoading, setReportLoading] = useState(false);

  useEffect(() => {
    if (!caseId) {
      if (initialCaseData) setCaseData(initialCaseData);
      return;
    }
    setError("");
    fetchPhishingInvestigation(caseId)
      .then((response) => {
        setCaseData(response.case);
        setAssigneeId(response.case?.owner?.email || "");
      })
      .catch((loadError) => setError(errorText(loadError, "Investigation detail unavailable")));
  }, [caseId, initialCaseData, refreshKey]);

  const submit = async (event) => {
    event.preventDefault();
    setLoading(true);
    setError("");
    const payload = {
      ...form,
      event_id: form.event_id || `ui-${Date.now()}-${Math.random().toString(16).slice(2)}`,
    };
    setForm(payload);
    try {
      const response = await submitPhishingInvestigation(payload);
      setCaseData(response.case);
      setAssigneeId(response.case?.owner?.email || "");
      onCaseSelected(response.case.case_id);
    } catch (submitError) {
      setError(errorText(submitError, "Investigation submission failed"));
    } finally {
      setLoading(false);
    }
  };

  const reload = async () => {
    if (!caseData?.case_id) return;
    setError("");
    try {
      const response = await fetchPhishingInvestigation(caseData.case_id);
      setCaseData(response.case);
      setAssigneeId(response.case?.owner?.email || "");
    } catch (reloadError) {
      setError(errorText(reloadError, "Investigation reload failed"));
    }
  };

  const updateCase = async (operation) => {
    if (!caseData?.case_id) return;
    setLoading(true);
    setError("");
    try {
      const response = await operation(caseData.case_id);
      setCaseData(response.case);
      setAssigneeId(response.case?.owner?.email || "");
    } catch (operationError) {
      setError(errorText(operationError, "Investigation update failed"));
    } finally {
      setLoading(false);
    }
  };

  const startAssistant = async () => {
    if (!caseData?.case_id) return;
    setAssistantLoading(true);
    setError("");
    try {
      const result = await startPhishingInvestigationAssistant(caseData.case_id);
      setAssistantRun(result.run);
    } catch (assistantError) {
      setError(errorText(assistantError, "Assistant run failed"));
    } finally {
      setAssistantLoading(false);
    }
  };

  const cancelAssistant = async () => {
    if (!assistantRun?.run_id) return;
    setAssistantLoading(true);
    try {
      const result = await cancelPhishingInvestigationAssistant(assistantRun.run_id);
      setAssistantRun(result.run);
    } catch (assistantError) {
      setError(errorText(assistantError, "Assistant cancellation failed"));
    } finally {
      setAssistantLoading(false);
    }
  };

  const reloadAssistant = async () => {
    if (!assistantRun?.run_id) return;
    try {
      const result = await fetchPhishingInvestigationAssistant(assistantRun.run_id);
      setAssistantRun(result.run);
    } catch (assistantError) {
      setError(errorText(assistantError, "Assistant status unavailable"));
    }
  };

  const generateReport = async () => {
    if (!caseData?.case_id) return;
    setReportLoading(true);
    setError("");
    try {
      const result = await generatePhishingInvestigationReport(caseData.case_id);
      setCaseData(result.case);
    } catch (reportError) {
      setError(errorText(reportError, "Report generation failed; retry is available"));
    } finally {
      setReportLoading(false);
    }
  };

  const downloadReport = async () => {
    if (!caseData?.case_id) return;
    setReportLoading(true);
    setError("");
    try {
      const blob = await downloadPhishingInvestigationReport(caseData.case_id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `${caseData.report?.report_id || caseData.case_id}.pdf`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (reportError) {
      setError(errorText(reportError, "Report download failed"));
    } finally {
      setReportLoading(false);
    }
  };
  const detection = caseData?.detection || {};
  const response = caseData?.response || {};
  const evidence = caseData?.evidence || {};
  const isRansomware = caseType === "ransomware" || caseData?.case_type === "ransomware";
  const isMalware = caseType === "malware" || caseData?.case_type === "malware";
  const decisionIds = new Set((caseData?.decision_history || []).map((item) => item.decision_id).filter(Boolean));
  const historyEntries = [
    ...(caseData?.decision_history || []).map((item) => ({ ...item, event_type: "analyst_decision" })),
    ...(caseData?.audit_events || []).filter((item) => !(item.event_type === "analyst_decision" && item.details?.decision_id && decisionIds.has(item.details.decision_id))),
  ];

  return (
    <section className="rounded-xl border border-cyan-500/20 bg-slate-900/70 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-cyan-300/80">Customer investigation slice</p>
          <h2 className="mt-1 text-lg font-semibold text-slate-100">{showSubmission ? "Submit an email for analyst review" : isMalware ? "Malware investigation" : isRansomware ? "Ransomware investigation" : "Investigation"}</h2>
          <p className="mt-1 text-xs text-slate-400">Detection and evidence are real; response actions are approval-gated simulations only.</p>
        </div>
        {caseData?.case_id && <button type="button" onClick={reload} className="rounded border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800">Reload case</button>}
      </div>
      {showSubmission && <form onSubmit={submit} className="mt-4 grid gap-3 md:grid-cols-2">
        <input aria-label="Email source" value={form.source} onChange={(event) => setForm({ ...form, source: event.target.value })} placeholder="Source" className="rounded border border-slate-700 bg-slate-950/60 px-3 py-2 text-sm text-slate-100" />
        <input aria-label="Sender" value={form.sender} onChange={(event) => setForm({ ...form, sender: event.target.value })} placeholder="Sender" className="rounded border border-slate-700 bg-slate-950/60 px-3 py-2 text-sm text-slate-100" />
        <input aria-label="Subject" value={form.subject} onChange={(event) => setForm({ ...form, subject: event.target.value })} placeholder="Subject" className="rounded border border-slate-700 bg-slate-950/60 px-3 py-2 text-sm text-slate-100 md:col-span-2" />
        <textarea aria-label="Email content" required minLength={1} maxLength={100000} value={form.content} onChange={(event) => setForm({ ...form, content: event.target.value })} placeholder="Paste bounded email content" rows={4} className="rounded border border-slate-700 bg-slate-950/60 px-3 py-2 text-sm text-slate-100 md:col-span-2" />
        <button type="submit" disabled={loading || !form.content.trim()} className="rounded border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-sm font-semibold text-cyan-100 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-50 md:col-span-2">{loading ? "Processing..." : "Submit for investigation"}</button>
      </form>}
      {error && <p role="alert" className="mt-3 rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">{error}</p>}
      {caseData && (
        <div className="mt-5 grid gap-4 border-t border-slate-800 pt-4 lg:grid-cols-2">
          <div className="space-y-2 text-xs text-slate-300">
            <p><span className="text-slate-500">Case:</span> {caseData.case_id}</p>
            <p><span className="text-slate-500">Status:</span> {caseData.status}</p>
            <p><span className="text-slate-500">Detection:</span> {detection.status === "failed" ? `FAILED — ${detection.error}` : (isRansomware ? detection.is_ransomware ? "Ransomware" : "Not confirmed" : isMalware ? detection.is_malware ? "Malware" : "Not confirmed" : detection.is_phishing ? "Phishing" : "Safe")}</p>
            <p><span className="text-slate-500">Confidence:</span> {detection.confidence ?? "N/A"}</p>
            <p><span className="text-slate-500">Mode:</span> {detection.mode || "not_assessed"} · detector {detection.detector_version || "unknown"}</p>
            <p><span className="text-slate-500">Owner:</span> {caseData.owner?.email || "unknown"}</p>
            <p><span className="text-slate-500">Response:</span> {response.status || "not_proposed"} (simulated only)</p>
            <div className="flex flex-wrap items-center gap-2 pt-2">
              <input aria-label="Assignee email" value={assigneeId} onChange={(event) => setAssigneeId(event.target.value)} placeholder="analyst@example.com or blank" className="min-w-[220px] rounded border border-slate-700 bg-slate-950/60 px-2 py-2 text-xs text-slate-100" />
              <button type="button" disabled={loading} onClick={() => updateCase((id) => assignPhishingInvestigation(id, assigneeId.trim(), caseData.assignment_version ?? 0))} className="rounded border border-cyan-500/30 px-3 py-2 text-xs text-cyan-100 disabled:opacity-50">Save assignment</button>
            </div>
          </div>
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-500">Evidence</p>
            <p className="mt-2 text-xs leading-5 text-slate-300">{evidence.explanation || "No evidence explanation available."}</p>
            <ul className="mt-2 space-y-1 text-xs text-slate-400">{(evidence.items || []).map((item, index) => <li key={`${item}-${index}`}>• {item}</li>)}</ul>
          </div>
          <div className="rounded border border-slate-800 bg-slate-950/40 p-3 lg:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-500">Investigation report</p>
                <p className="mt-1 text-xs text-slate-400">Status: {caseData.report?.status || "not_requested"} · response remains {response.status || "not_proposed"} (simulated only)</p>
                {caseData.report?.error && <p role="alert" className="mt-1 text-xs text-red-300">{caseData.report.error}</p>}
              </div>
              <div className="flex flex-wrap gap-2">
                <button type="button" disabled={reportLoading} onClick={generateReport} className="rounded border border-cyan-500/30 px-3 py-2 text-xs text-cyan-100 disabled:opacity-50">{reportLoading ? "Preparing PDF..." : caseData.report?.status === "generated" ? "Regenerate PDF" : "Generate PDF"}</button>
                {caseData.report?.status === "generated" && <button type="button" disabled={reportLoading} onClick={downloadReport} className="rounded border border-emerald-500/30 px-3 py-2 text-xs text-emerald-100 disabled:opacity-50">Download matching PDF</button>}
              </div>
            </div>
            {caseData.report?.report_id && <p className="mt-2 font-mono text-[11px] text-slate-500">Report {caseData.report.report_id} · case version {caseData.report.case_version || "unknown"}</p>}
          </div>
          {(caseData.status === "detected" || caseData.status === "under_review") && (
            <div className="flex flex-wrap gap-2 lg:col-span-2">
              <input aria-label="Analyst notes" value={notes} onChange={(event) => setNotes(event.target.value)} placeholder="Analyst notes (optional)" className="min-w-[220px] flex-1 rounded border border-slate-700 bg-slate-950/60 px-3 py-2 text-xs text-slate-100" />
              <button type="button" disabled={loading} onClick={() => updateCase((id) => submitPhishingDecision(id, "true_positive", notes))} className="rounded border border-amber-500/30 px-3 py-2 text-xs text-amber-100 disabled:opacity-50">Classify {isRansomware ? "ransomware" : isMalware ? "malware" : "phishing"}</button>
              <button type="button" disabled={loading} onClick={() => updateCase((id) => submitPhishingDecision(id, "false_positive", notes))} className="rounded border border-emerald-500/30 px-3 py-2 text-xs text-emerald-100 disabled:opacity-50">Classify false positive</button>
            </div>
          )}
          {caseData.status === "response_pending" && (
            <div className="flex flex-wrap gap-2 lg:col-span-2">
              <button type="button" disabled={loading} onClick={() => updateCase((id) => approvePhishingResponse(id, true, notes, response.proposal_version))} className="rounded border border-cyan-500/30 px-3 py-2 text-xs text-cyan-100 disabled:opacity-50">Approve simulated response</button>
              <button type="button" disabled={loading} onClick={() => updateCase((id) => approvePhishingResponse(id, false, notes, response.proposal_version))} className="rounded border border-slate-700 px-3 py-2 text-xs text-slate-300 disabled:opacity-50">Reject response</button>
            </div>
          )}
          {caseData.status === "response_approved" && (
            <button type="button" disabled={loading} onClick={() => updateCase((id) => executePhishingResponse(id))} className="rounded border border-cyan-500/30 px-3 py-2 text-xs text-cyan-100 lg:col-span-2 disabled:opacity-50">Record simulated completion</button>
          )}
          <details className="lg:col-span-2 rounded border border-violet-500/20 bg-violet-950/10 p-3">
            <summary className="cursor-pointer text-xs font-semibold text-violet-200">Read-only investigation assistant</summary>
            <div className="mt-3 space-y-2 text-xs text-slate-300">
              <p className="text-slate-400">Model-directed evidence review only. It cannot classify, approve, execute, fetch URLs, or mutate this case.</p>
              <div className="flex flex-wrap gap-2">
                <button type="button" disabled={assistantLoading} onClick={startAssistant} className="rounded border border-violet-400/30 px-3 py-2 text-violet-100 disabled:opacity-50">{assistantLoading ? "Running…" : "Start assistant review"}</button>
                {assistantRun?.active && <button type="button" disabled={assistantLoading} onClick={cancelAssistant} className="rounded border border-amber-400/30 px-3 py-2 text-amber-100 disabled:opacity-50">Cancel</button>}
                {assistantRun?.run_id && <button type="button" disabled={assistantLoading} onClick={reloadAssistant} className="rounded border border-slate-700 px-3 py-2 text-slate-300 disabled:opacity-50">Reload assistant run</button>}
              </div>
              {assistantRun && <div className="space-y-1 rounded border border-slate-800 p-3">
                <p><span className="text-slate-500">Status:</span> {assistantRun.status} · {assistantRun.terminal_reason || "pending"}</p>
                <p><span className="text-slate-500">Model:</span> {assistantRun.model_provider}/{assistantRun.model_version} · steps {assistantRun.step_count || 0}</p>
                {assistantRun.failure_code && <p role="alert" className="text-amber-200">Assistant limitation: {assistantRun.failure_code}</p>}
                {assistantRun.decision_summary?.summary && <p><span className="text-slate-500">Summary:</span> {assistantRun.decision_summary.summary}</p>}
                {assistantRun.knowledge_citations?.length > 0 && <div><span className="text-slate-500">Approved guidance:</span><ul>{assistantRun.knowledge_citations.map((citation) => <li key={citation.runbook_id + "-" + citation.version}>{citation.runbook_id} v{citation.version}</li>)}</ul></div>}
                {assistantRun.uncertainties?.length > 0 && <p><span className="text-slate-500">Uncertainty:</span> {assistantRun.uncertainties.join("; ")}</p>}
                {assistantRun.tool_calls?.length > 0 && <details><summary className="cursor-pointer text-slate-500">Technical trace</summary><ul className="mt-2 space-y-1 text-slate-500">{assistantRun.tool_calls.map((call) => <li key={call.tool_call_id}>{call.tool} · {call.status} · {call.duration_ms} ms · {call.error_code || "ok"}</li>)}</ul></details>}
              </div>}
            </div>
          </details>          <details className="lg:col-span-2">
            <summary className="cursor-pointer text-xs font-semibold text-slate-400">Audit and decision history</summary>
            <div className="mt-2 space-y-1 text-xs text-slate-500">{historyEntries.map((item, index) => <p key={`${item.audit_id || item.decision_id || item.timestamp}-${index}`}>{item.timestamp} · {item.event_type || "analyst_decision"} · {item.outcome || item.decision} · {item.actor?.email || "unknown"}</p>)}</div>
          </details>
        </div>
      )}
    </section>
  );
};

export default PhishingInvestigationPanel;

import React, { useCallback, useEffect, useState } from "react";
import {
  approvePhishingResponse,
  downloadPhishingInvestigationReport,
  executePhishingResponse,
  fetchCurrentFullDemo,
  fetchFullDemo,
  fetchPhishingInvestigation,
  startFullDemo,
  stopFullDemo,
  submitPhishingDecision,
} from "../../utils/api";

const ACTIVE = new Set(["queued", "running", "awaiting_actions", "stopping"]);
const errorText = (error, fallback) => error?.detail || error?.message || fallback;
const keyFor = (name) => "acds_full_demo_" + name;

const FullDemoPanel = () => {
  const [run, setRun] = useState(null);
  const [cases, setCases] = useState({});
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  const accept = useCallback((next) => {
    setRun(next || null);
    if (next?.run_id) localStorage.setItem(keyFor("run_id"), next.run_id);
  }, []);

  const load = useCallback(async () => {
    try {
      const saved = localStorage.getItem(keyFor("run_id"));
      const result = saved ? await fetchFullDemo(saved) : await fetchCurrentFullDemo();
      accept(result.run);
      setError("");
    } catch (loadError) {
      setError(errorText(loadError, "Full demo status unavailable"));
    }
  }, [accept]);

  const loadCases = useCallback(async (nextRun) => {
    const entries = await Promise.all((nextRun?.modules || []).map(async (item) => {
      if (!item.case_id) return [item.module, null];
      try {
        const result = await fetchPhishingInvestigation(item.case_id);
        return [item.module, result.case];
      } catch {
        return [item.module, null];
      }
    }));
    setCases(Object.fromEntries(entries));
  }, []);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!run?.run_id) return undefined;
    loadCases(run);
    if (!ACTIVE.has(run.status)) return undefined;
    const timer = window.setInterval(load, 1000);
    return () => window.clearInterval(timer);
  }, [load, loadCases, run]);

  useEffect(() => {
    if (run) loadCases(run);
  }, [run, loadCases]);

  const start = async () => {
    setBusy("start");
    setError("");
    const requestKey = run && ACTIVE.has(run.status)
      ? localStorage.getItem(keyFor("request_key"))
      : globalThis.crypto?.randomUUID?.() || "full-demo-" + Date.now();
    localStorage.setItem(keyFor("request_key"), requestKey);
    try {
      const result = await startFullDemo(requestKey);
      accept(result.run);
    } catch (startError) {
      setError(errorText(startError, "Full demo could not start"));
    } finally {
      setBusy("");
    }
  };

  const stop = async () => {
    if (!run?.run_id) return;
    setBusy("stop");
    try {
      accept((await stopFullDemo(run.run_id)).run);
    } catch (stopError) {
      setError(errorText(stopError, "Full demo could not stop"));
    } finally {
      setBusy("");
    }
  };

  const act = async (module, operation) => {
    const caseData = cases[module];
    if (!caseData?.case_id) return;
    setBusy(module);
    setError("");
    try {
      await operation(caseData);
      await load();
    } catch (actionError) {
      setError(errorText(actionError, "Module action failed; retry is available"));
    } finally {
      setBusy("");
    }
  };

  const download = async (module) => {
    const caseData = cases[module];
    if (!caseData?.case_id) return;
    setBusy(module);
    try {
      const blob = await downloadPhishingInvestigationReport(caseData.case_id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = (caseData.report?.report_id || caseData.case_id) + ".pdf";
      link.click();
      URL.revokeObjectURL(url);
    } catch (downloadError) {
      setError(errorText(downloadError, "Matching PDF download failed"));
    } finally {
      setBusy("");
    }
  };

  return (
    <section className="rounded-xl border border-cyan-500/20 bg-slate-900/70 p-5" aria-label="Full four-module demo">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-cyan-300/80">Pilot walkthrough</p>
          <h2 className="mt-1 text-lg font-semibold text-slate-100">Full four-module demo</h2>
          <p className="mt-1 text-xs text-slate-400">One durable parent run feeds inert synthetic fixtures through phishing, credential stuffing, ransomware, and malware. Responses are simulated and remain behind analyst gates.</p>
        </div>
        <div className="flex gap-2">
          {(!run || !ACTIVE.has(run.status)) && <button type="button" onClick={start} disabled={busy !== ""} className="rounded border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-sm font-semibold text-cyan-100 disabled:opacity-50">{busy === "start" ? "Starting..." : "Start Full Demo"}</button>}
          {run && ACTIVE.has(run.status) && <button type="button" onClick={stop} disabled={busy !== "" || run.status === "stopping"} className="rounded border border-amber-500/30 px-3 py-2 text-sm text-amber-100 disabled:opacity-50">{busy === "stop" ? "Stopping..." : "Stop"}</button>}
        </div>
      </div>
      {error && <p role="alert" className="mt-3 rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">{error} <button type="button" onClick={load} className="ml-2 underline">Retry</button></p>}
      {run && <div className="mt-4 space-y-3">
        <div className="flex flex-wrap gap-3 text-xs text-slate-300"><span>Parent run {run.run_id}</span><span>Status: {run.status}</span><span>Stage: {run.stage}</span><span>Assistant: disabled</span><span>Enforcement: simulated only</span></div>
        <ol className="space-y-2" aria-label="Full demo timeline">
          {(run.modules || []).map((item) => {
            const caseData = cases[item.module];
            const caseStatus = caseData?.status || item.case_status || "pending";
            const responseStatus = caseData?.response?.status || item.response_status || "not_proposed";
            const decisionReady = ["detected", "under_review"].includes(caseStatus);
            const approvalReady = caseStatus === "response_pending";
            const executionReady = caseStatus === "response_approved";
            const complete = caseStatus === "response_completed" || (caseStatus === "closed" && responseStatus === "not_required");
            return (
              <li key={item.module} className="rounded border border-slate-800 bg-slate-950/40 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div><span className="font-semibold capitalize text-slate-100">{item.module.replace("_", " ")}</span><span className="ml-2 text-cyan-200">{complete ? "complete" : item.status}</span></div>
                  <span className="text-slate-400">Stage: {item.stage} · mode: {item.detection_mode || "not assessed"}</span>
                </div>
                <p className="mt-1 text-slate-400">Case: {item.case_id || "not created"} · Case status: {caseStatus} · Response: {responseStatus} (simulated only)</p>
                {item.report_id && <p className="mt-1 text-slate-400">Matching PDF: {item.report_id}</p>}
                {item.error && <p role="alert" className="mt-1 text-red-200">{item.error}</p>}
                <div className="mt-2 flex flex-wrap gap-2">
                  {item.case_id && <a className="text-cyan-200 underline" href="/phishing">Open investigation {item.case_id}</a>}
                  {decisionReady && <button type="button" disabled={busy !== ""} onClick={() => act(item.module, (c) => submitPhishingDecision(c.case_id, "true_positive", "Synthetic full-demo analyst review"))} className="rounded border border-amber-500/30 px-2 py-1 text-amber-100">Record analyst decision</button>}
                  {approvalReady && <button type="button" disabled={busy !== ""} onClick={() => act(item.module, (c) => approvePhishingResponse(c.case_id, true, "Synthetic full-demo approval", c.response?.proposal_version))} className="rounded border border-cyan-500/30 px-2 py-1 text-cyan-100">Approve simulated response</button>}
                  {executionReady && <button type="button" disabled={busy !== ""} onClick={() => act(item.module, (c) => executePhishingResponse(c.case_id))} className="rounded border border-cyan-500/30 px-2 py-1 text-cyan-100">Execute simulated response</button>}
                  {item.report_id && <button type="button" disabled={busy !== ""} onClick={() => download(item.module)} className="rounded border border-emerald-500/30 px-2 py-1 text-emerald-100">Download matching PDF</button>}
                </div>
              </li>
            );
          })}
        </ol>
      </div>}
    </section>
  );
};

export default FullDemoPanel;

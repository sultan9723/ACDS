import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  fetchCurrentPhishingGuidedDemo,
  fetchPhishingGuidedDemo,
  startPhishingGuidedDemo,
  stopPhishingGuidedDemo,
} from "../../utils/api";

const ACTIVE = new Set(["queued", "feeding_events", "awaiting_decision", "awaiting_approval", "simulated_response", "reporting", "stopping"]);
const requestKey = () => globalThis.crypto?.randomUUID?.() || `demo-${Date.now()}-${Math.random().toString(16).slice(2)}`;
const errorText = (error, fallback) => error?.detail || error?.message || fallback;

const PhishingGuidedDemoPanel = ({ onCaseSelected = () => {}, onCaseRefresh = () => {} }) => {
  const [run, setRun] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const selectedRef = useRef("");

  const acceptRun = useCallback((next) => {
    setRun(next || null);
    if (next?.run_id) localStorage.setItem("acds_phishing_demo_run_id", next.run_id);
    if (next?.case_id && next.case_id !== selectedRef.current) {
      selectedRef.current = next.case_id;
      onCaseSelected(next.case_id);
    } else if (next?.case_id) {
      onCaseRefresh(next.case_id);
    }
  }, [onCaseRefresh, onCaseSelected]);

  const load = useCallback(async () => {
    try {
      const saved = localStorage.getItem("acds_phishing_demo_run_id");
      const result = saved ? await fetchPhishingGuidedDemo(saved) : await fetchCurrentPhishingGuidedDemo();
      acceptRun(result.run);
      setError("");
    } catch (loadError) {
      setError(errorText(loadError, "Guided demo status unavailable"));
    }
  }, [acceptRun]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!run?.run_id || !ACTIVE.has(run.status)) return undefined;
    const timer = window.setInterval(load, 750);
    return () => window.clearInterval(timer);
  }, [load, run?.run_id, run?.status]);

  const start = async () => {
    setBusy(true);
    setError("");
    const key = localStorage.getItem("acds_phishing_demo_request_key") || requestKey();
    localStorage.setItem("acds_phishing_demo_request_key", key);
    try {
      const result = await startPhishingGuidedDemo(key);
      acceptRun(result.run);
    } catch (startError) {
      setError(errorText(startError, "Guided demo could not start"));
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    if (!run?.run_id) return;
    setBusy(true);
    setError("");
    try {
      const result = await stopPhishingGuidedDemo(run.run_id);
      acceptRun(result.run);
    } catch (stopError) {
      setError(errorText(stopError, "Guided demo could not stop"));
    } finally {
      setBusy(false);
    }
  };

  const beginNew = () => {
    localStorage.removeItem("acds_phishing_demo_request_key");
    localStorage.removeItem("acds_phishing_demo_run_id");
    setRun(null);
    setError("");
  };

  return (
    <section className="rounded-xl border border-cyan-500/20 bg-slate-900/70 p-5" aria-label="Guided phishing demo">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-cyan-300/80">One-click synthetic walkthrough</p>
          <h2 className="mt-1 text-lg font-semibold text-slate-100">Guided phishing investigation</h2>
          <p className="mt-1 text-xs text-slate-400">Uses the real import and detector path, pauses for your decision and approval, then records only a simulated response and matching PDF. Assistant disabled.</p>
        </div>
        <div className="flex gap-2">
          {!run || !ACTIVE.has(run.status) ? <button type="button" onClick={run ? beginNew : start} disabled={busy} className="rounded border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-sm font-semibold text-cyan-100 disabled:opacity-50">{run ? "New demo" : busy ? "Starting..." : "Start Demo"}</button> : null}
          {run && ACTIVE.has(run.status) ? <button type="button" onClick={stop} disabled={busy || run.status === "stopping"} className="rounded border border-amber-500/30 px-3 py-2 text-sm text-amber-100 disabled:opacity-50">{run.status === "stopping" ? "Stopping..." : "Stop"}</button> : null}
        </div>
      </div>
      {error && <p role="alert" className="mt-3 rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">{error} <button type="button" onClick={load} className="ml-2 underline">Retry</button></p>}
      {run && <div className="mt-4 space-y-3">
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-300">
          <span>Run {run.run_id}</span><span>Status: {run.status}</span><span>Stage: {run.current_stage}</span>
          {run.case_id && <button type="button" className="text-cyan-200 underline" onClick={() => onCaseSelected(run.case_id)}>Open case {run.case_id}</button>}
        </div>
        {run.required_action === "record_true_positive_decision" && <p className="rounded border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-100">Human gate: classify the selected case as phishing below.</p>}
        {run.required_action === "approve_simulated_response" && <p className="rounded border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-100">Human gate: approve the exact simulated response proposal below.</p>}
        {run.failure_detail_safe && <p role="alert" className="text-xs text-red-200">{run.failure_detail_safe}</p>}
        <ol className="space-y-2" aria-label="Live demo timeline">
          {(run.events || []).map((event) => <li key={event.event_id} className="rounded border border-slate-800 bg-slate-950/40 px-3 py-2 text-xs"><span className="font-mono text-slate-500">#{event.sequence}</span> <span className="font-semibold text-slate-200">{event.stage}</span> <span className="text-cyan-200">{event.status}</span><p className="mt-1 text-slate-400">{event.summary}</p></li>)}
        </ol>
        {run.status === "completed" && <p className="text-xs text-emerald-200">Completed with persisted case {run.case_id} and report {run.report_id}. Download the matching PDF from the selected investigation.</p>}
      </div>}
    </section>
  );
};

export default PhishingGuidedDemoPanel;

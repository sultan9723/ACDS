import React, { useEffect, useMemo, useState } from "react";
import {
  getRansomwareDemoRun,
  getRansomwareDemoRuns,
  getRansomwareDemoScenarios,
  runRansomwareDemo,
  importRansomwareTelemetry,
} from "../../utils/api";

const labelMode = (mode) => mode === "model" ? "Model" : mode === "heuristic" ? "Heuristic" : "Unavailable";

const rowFromEvent = (event, run) => {
  const detection = event?.pipeline_results?.detection || {};
  return {
    ...event,
    id: event.event_id || event.command_id,
    run_id: run.run_id,
    scenario_id: run.scenario_id,
    scenario_version: run.scenario_version,
    prediction: detection.is_ransomware ? "Ransomware" : "Safe",
    confidence: detection.confidence,
    severity: event.severity || "LOW",
    command_preview: event.command || "Inert activity description",
    detection_mode: run.detection_mode,
  };
};

const errorMessage = (error, fallback) => error?.response?.data?.detail || error?.message || fallback;

const RansomwareList = ({ onSelectThreat, onSelectCase, recentScans = [], onScanComplete }) => {
  const [scenarios, setScenarios] = useState([]);
  const [scenarioId, setScenarioId] = useState("");
  const [runs, setRuns] = useState([]);
  const [selectedRun, setSelectedRun] = useState(null);
  const [rows, setRows] = useState(recentScans);
  const [scenarioLoading, setScenarioLoading] = useState(true);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [scenarioError, setScenarioError] = useState("");
  const [historyError, setHistoryError] = useState("");
  const [telemetryText, setTelemetryText] = useState(`{"schema_version":"1.0","import_id":"ransomware-demo-import-1","source":"synthetic-edr","provenance":{"kind":"inert-demo"},"records":[{"source_record_id":"telemetry-1","event_id":"telemetry-1","event_time":"2026-01-01T12:00:00Z","host_id":"demo-host-1","process_id":"proc-1","process_name":"powershell.exe","command":"simulate mass encryption of files","behavior":{"file_operations":"simulated"},"observed_evidence":["synthetic behavioral marker"]}]}`);
  const [importing, setImporting] = useState(false);
  const [importResult, setImportResult] = useState(null);
  const [importError, setImportError] = useState("");
  const scenario = useMemo(() => scenarios.find((item) => item.scenario_id === scenarioId), [scenarios, scenarioId]);

  useEffect(() => {
    let active = true;
    const loadScenarios = async () => {
      setScenarioLoading(true);
      try {
        const data = await getRansomwareDemoScenarios();
        if (!active) return;
        const items = data?.scenarios || [];
        setScenarios(items);
        if (items[0]) setScenarioId(items[0].scenario_id);
        setScenarioError("");
      } catch (error) {
        if (active) setScenarioError(errorMessage(error, "Scenario catalog unavailable."));
      } finally {
        if (active) setScenarioLoading(false);
      }
    };
    const loadHistory = async () => {
      setHistoryLoading(true);
      try {
        const data = await getRansomwareDemoRuns();
        if (!active) return;
        const saved = data?.runs || [];
        setRuns(saved);
        if (saved[0]) {
          setSelectedRun(saved[0]);
          setRows(saved[0].events.map((event) => rowFromEvent(event, saved[0])));
        }
        setHistoryError("");
      } catch (error) {
        if (active) setHistoryError(errorMessage(error, "Previous investigations unavailable."));
      } finally {
        if (active) setHistoryLoading(false);
      }
    };
    loadScenarios();
    loadHistory();
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (recentScans.length) {
      setRows((current) => [...recentScans, ...current.filter((row) => !recentScans.some((item) => item.id === row.id))]);
    }
  }, [recentScans]);

  const runScenario = async () => {
    if (!scenario) return;
    setRunning(true);
    setScenarioError("");
    try {
      const data = await runRansomwareDemo(scenario.scenario_id, scenario.version);
      const run = data.run;
      setSelectedRun(run);
      setRuns((current) => [run, ...current]);
      const nextRows = run.events.map((event) => rowFromEvent(event, run));
      setRows(nextRows);
      onSelectThreat?.(nextRows[0]);
      onScanComplete?.(nextRows[0]);
    } catch (error) {
      setScenarioError(errorMessage(error, "Ransomware demo run failed."));
    } finally {
      setRunning(false);
    }
  };

  const selectRun = async (run) => {
    setHistoryError("");
    try {
      const data = await getRansomwareDemoRun(run.run_id);
      const loaded = data.run;
      setSelectedRun(loaded);
      setRows(loaded.events.map((event) => rowFromEvent(event, loaded)));
    } catch (error) {
      setHistoryError(errorMessage(error, "Selected investigation unavailable."));
    }
  };

  const importTelemetry = async () => {
    setImporting(true);
    setImportError("");
    try {
      const result = await importRansomwareTelemetry(JSON.parse(telemetryText));
      setImportResult(result.import);
    } catch (error) {
      setImportError(error?.response?.data?.detail || error?.message || "Telemetry import failed.");
    } finally {
      setImporting(false);
    }
  };

  return (
    <div className="min-w-0 space-y-4">
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="min-w-0 flex-1">
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">Safe ransomware demo</p>
            <label htmlFor="ransomware-scenario" className="sr-only">Scenario</label>
            <select id="ransomware-scenario" value={scenarioId} onChange={(event) => setScenarioId(event.target.value)} disabled={scenarioLoading || !scenarios.length} className="mt-1 w-full max-w-xl rounded-lg border border-slate-700 bg-slate-950/70 px-3 py-2 text-sm text-slate-100">
              {scenarios.map((item) => <option key={`${item.scenario_id}-${item.version}`} value={item.scenario_id}>{item.label} ({item.version})</option>)}
            </select>
          </div>
          <button type="button" onClick={runScenario} disabled={running || scenarioLoading || !scenario} className="rounded-lg border border-cyan-700 bg-cyan-600/20 px-3 py-2 text-sm font-medium text-cyan-100 disabled:opacity-50">{running ? "Analyzing..." : "Run scenario"}</button>
        </div>
        {scenario ? <p className="mt-2 text-xs text-slate-400">{scenario.description} <span className="text-cyan-300">· {scenario.event_count} inert events</span></p> : null}
        <p className="mt-2 text-[11px] text-slate-500">Text descriptions go through the real ransomware detector. No files are encrypted and no binaries are executed.</p>
        {scenarioError ? <p role="alert" className="mt-2 rounded border border-red-900/60 bg-red-950/40 px-2 py-2 text-xs text-red-200">{scenarioError}</p> : null}
      </section>
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <h2 className="text-base font-semibold text-slate-100">Import inert behavioral telemetry</h2>
        <p className="mt-1 text-xs text-slate-500">Versioned JSON metadata is sent to the real ransomware detector. ACDS never reads host files or executes the submitted command.</p>
        <textarea aria-label="Ransomware telemetry JSON" value={telemetryText} onChange={(event) => setTelemetryText(event.target.value)} className="mt-3 h-28 w-full rounded border border-slate-700 bg-slate-950 p-2 font-mono text-[11px] text-slate-200" />
        <button type="button" onClick={importTelemetry} disabled={importing} className="mt-2 rounded-lg border border-cyan-700 bg-cyan-600/20 px-3 py-2 text-sm text-cyan-100 disabled:opacity-50">{importing ? "Importing..." : "Import telemetry"}</button>
        {importError ? <p role="alert" className="mt-2 text-xs text-red-300">{importError}</p> : null}
        {importResult ? <div className="mt-2 text-xs text-slate-300"><span>Import {importResult.import_id}: {importResult.status}</span>{importResult.records?.map((record) => <p key={record.source_record_id} className="font-mono text-cyan-300">{record.outcome}: {record.case_id ? <button type="button" className="underline" onClick={() => onSelectCase?.(record.case_id)}>{record.case_id}</button> : "no case"}</p>)}</div> : null}
      </section>
      {selectedRun ? <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4"><div className="flex flex-wrap items-center justify-between gap-2"><div><h2 className="text-base font-semibold text-slate-100">Completed run</h2><p className="text-xs text-slate-500">{selectedRun.scenario_label}</p></div><span className="font-mono text-[11px] text-cyan-300">{selectedRun.run_id}</span></div><div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4"><div><span className="text-[11px] uppercase text-slate-500">Events</span><p className="text-sm text-slate-100">{selectedRun.event_count}</p></div><div><span className="text-[11px] uppercase text-slate-500">Alerts</span><p className="text-sm text-slate-100">{selectedRun.alert_count}</p></div><div><span className="text-[11px] uppercase text-slate-500">Detection mode</span><p className="text-sm text-slate-100">{labelMode(selectedRun.detection_mode)}</p></div><div><span className="text-[11px] uppercase text-slate-500">Response</span><p className="text-sm text-slate-100">Simulated recommendation</p></div></div></section> : null}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3"><div><h2 className="text-base font-semibold text-slate-100">Investigation events</h2><p className="text-xs text-slate-500">{historyLoading ? "Loading..." : `${rows.length} events`} · previous runs</p></div><select aria-label="Previous ransomware runs" value={selectedRun?.run_id || ""} onChange={(event) => { const found = runs.find((run) => run.run_id === event.target.value); if (found) selectRun(found); }} disabled={historyLoading} className="max-w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200"><option value="">View previous runs</option>{runs.map((run) => <option key={run.run_id} value={run.run_id}>{run.run_id} · {run.scenario_label}</option>)}</select></div>
        {historyError ? <p role="alert" className="border-b border-red-900/60 bg-red-950/40 px-4 py-2 text-xs text-red-200">{historyError}</p> : null}
        <div className="max-h-[360px] overflow-auto">{rows.length ? <table className="w-full text-left text-xs"><thead className="sticky top-0 bg-slate-950 text-[11px] uppercase text-slate-500"><tr><th className="px-3 py-2">Event</th><th className="px-3 py-2">Result</th><th className="px-3 py-2">Severity</th><th className="px-3 py-2">Mode</th></tr></thead><tbody className="divide-y divide-slate-800">{rows.map((row) => <tr key={row.id} tabIndex={0} onClick={() => onSelectThreat?.(row)} onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); onSelectThreat?.(row); } }} className="cursor-pointer hover:bg-slate-800/40 focus:bg-slate-800/60"><td className="max-w-[280px] truncate px-3 py-2 font-mono text-cyan-300">{row.event_id || row.command_id}<span className="block text-[10px] text-slate-500">{row.command_preview}</span></td><td className="px-3 py-2">{row.prediction}</td><td className="px-3 py-2">{row.severity}</td><td className="px-3 py-2">{labelMode(row.detection_mode)}</td></tr>)}</tbody></table> : <div className="px-4 py-12 text-center text-sm text-slate-500">Run a scenario to create an investigation.</div>}</div>
      </section>
    </div>
  );
};

export default RansomwareList;

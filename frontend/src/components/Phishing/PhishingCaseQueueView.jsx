import React from "react";

const formatTime = (value) => {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
};

export const PhishingCaseQueueView = ({
  query,
  result,
  loading,
  error,
  selectedCaseId,
  onFilterChange,
  onSelect,
  onRetry,
  onPageChange,
}) => (
  <section className="rounded-xl border border-slate-800/80 bg-slate-900/70 p-5">
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.16em] text-cyan-300/80">Investigation queue</p>
        <h2 className="mt-1 text-lg font-semibold text-slate-100">Phishing cases</h2>
        <p className="mt-1 text-xs text-slate-500">Bounded, persisted case projections. Email content stays in the detail view.</p>
      </div>
      <div className="flex flex-wrap gap-2 text-xs">
        <select aria-label="Case status filter" value={query.status || ""} onChange={(event) => onFilterChange("status", event.target.value)} className="rounded border border-slate-700 bg-slate-950 px-2 py-2 text-slate-200">
          <option value="">All statuses</option><option value="detected">Detected</option><option value="under_review">Under review</option><option value="response_pending">Response pending</option><option value="closed">Closed</option>
        </select>
        <select aria-label="Case severity filter" value={query.severity || ""} onChange={(event) => onFilterChange("severity", event.target.value)} className="rounded border border-slate-700 bg-slate-950 px-2 py-2 text-slate-200">
          <option value="">All severities</option><option value="CRITICAL">Critical</option><option value="HIGH">High</option><option value="MEDIUM">Medium</option><option value="LOW">Low</option>
        </select>
        <input aria-label="Assigned analyst filter" value={query.assigned_to || ""} onChange={(event) => onFilterChange("assigned_to", event.target.value)} placeholder="Assigned analyst" className="w-36 rounded border border-slate-700 bg-slate-950 px-2 py-2 text-slate-200" />
        <input aria-label="Created from filter" type="date" value={(query.created_from || "").slice(0, 10)} onChange={(event) => onFilterChange("created_from", event.target.value ? `${event.target.value}T00:00:00+00:00` : "")} className="rounded border border-slate-700 bg-slate-950 px-2 py-2 text-slate-200" />
        <input aria-label="Created to filter" type="date" value={(query.created_to || "").slice(0, 10)} onChange={(event) => onFilterChange("created_to", event.target.value ? `${event.target.value}T23:59:59+00:00` : "")} className="rounded border border-slate-700 bg-slate-950 px-2 py-2 text-slate-200" />
        <button type="button" onClick={() => onFilterChange("mine", query.mine === "true" ? "" : "true")} className={`rounded border px-2 py-2 ${query.mine === "true" ? "border-cyan-400/50 text-cyan-100" : "border-slate-700 text-slate-400"}`}>My cases</button>
        <button type="button" onClick={() => onFilterChange("unassigned", query.unassigned === "true" ? "" : "true")} className={`rounded border px-2 py-2 ${query.unassigned === "true" ? "border-cyan-400/50 text-cyan-100" : "border-slate-700 text-slate-400"}`}>Unassigned</button>
      </div>
    </div>
    {error && <div role="alert" className="mt-4 flex items-center justify-between gap-3 rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200"><span>{error}</span><button type="button" onClick={onRetry} className="rounded border border-red-300/30 px-2 py-1">Retry</button></div>}
    {loading ? <p className="py-10 text-center text-sm text-slate-500">Loading investigation queue…</p> : result.cases.length === 0 ? <p className="py-10 text-center text-sm text-slate-500">No cases match these filters.</p> : (
      <div className="mt-4 overflow-x-auto">
        <table className="w-full min-w-[760px] text-left text-sm">
          <thead className="border-b border-slate-800 text-xs uppercase text-slate-500"><tr><th className="px-3 py-2">Case</th><th className="px-3 py-2">Subject</th><th className="px-3 py-2">Severity</th><th className="px-3 py-2">Status</th><th className="px-3 py-2">Owner</th><th className="px-3 py-2">Updated</th></tr></thead>
          <tbody className="divide-y divide-slate-800">
            {result.cases.map((item) => <tr key={item.case_id} onClick={() => onSelect(item.case_id)} className={`cursor-pointer hover:bg-slate-800/40 ${selectedCaseId === item.case_id ? "bg-cyan-500/10" : ""}`}><td className="px-3 py-3 font-mono text-xs text-cyan-200">{item.case_id}</td><td className="max-w-[260px] truncate px-3 py-3 text-slate-300">{item.subject || "No subject"}</td><td className="px-3 py-3 text-slate-300">{item.severity || "UNKNOWN"}</td><td className="px-3 py-3 text-slate-300">{item.status}</td><td className="px-3 py-3 text-slate-400">{item.owner?.email || "Unassigned"}</td><td className="px-3 py-3 text-xs text-slate-500">{formatTime(item.updated_at)}</td></tr>)}
          </tbody>
        </table>
      </div>
    )}
    {result.total_pages > 1 && <div className="mt-4 flex items-center justify-between text-xs text-slate-500"><span>{result.total} cases</span><div className="flex gap-2"><button type="button" disabled={Number(query.page || 1) <= 1} onClick={() => onPageChange(Number(query.page || 1) - 1)} className="rounded border border-slate-700 px-2 py-1 disabled:opacity-40">Previous</button><span className="px-2 py-1">Page {query.page || 1} of {result.total_pages}</span><button type="button" disabled={Number(query.page || 1) >= result.total_pages} onClick={() => onPageChange(Number(query.page || 1) + 1)} className="rounded border border-slate-700 px-2 py-1 disabled:opacity-40">Next</button></div></div>}
  </section>
);

export default PhishingCaseQueueView;

import React, { useState } from "react";
import { useDashboard } from "../../context/DashboardContext";
import { downloadIncidentReport } from "../../utils/api";
import { actionStatusLabel, executionModeLabel, getResponseActionRecords } from "../../utils/responseActions";

const IncidentDetails = ({
  incident: providedIncident,
  emptyTitle = "No incident selected",
  emptyDescription = "Select a row from Threat Monitoring to review evidence, phishing probability, automated action, and analyst feedback.",
  onReviewSubmit,
  reviewLoading = false,
  reviewError = "",
  stageSummary = {},
}) => {
  const dashboardData = useDashboard() || {};
  const selectedIncident =
    providedIncident !== undefined
      ? providedIncident
      : dashboardData.selectedIncident;
  const incident = selectedIncident?.threat || selectedIncident;
  const workflow = incident?.lifecycle_trace;
  const stages = Array.isArray(workflow?.stages) ? workflow.stages : [];
  const actionRecords = getResponseActionRecords(incident);
  const [reportError, setReportError] = useState("");

  const formatConfidence = (value) => {
    if (value === null || value === undefined || value === "") return "N/A";
    const numeric = Number(value);
    if (Number.isNaN(numeric)) return value;
    return `${Math.round(numeric > 1 ? numeric : numeric * 100)}%`;
  };

  const explanation =
    incident?.explanation ||
    incident?.description ||
    incident?.content_preview ||
    (Array.isArray(incident?.evidence) && incident.evidence.length > 0
      ? incident.evidence.join(" ")
      : "No detailed explanation is available for this incident.");
  const reviewStatus = incident?.review_status || "ready_for_review";
  const analystVerdict = incident?.analyst_verdict;
  const canSubmitReview = Boolean(incident?.scan_id && onReviewSubmit);
  const indicators = incident?.indicators || incident?.features || {};
  const indicatorEntries = Object.entries(indicators).flatMap(([kind, values]) =>
    (Array.isArray(values) ? values : [values]).filter(Boolean).map((value) => `${kind}: ${value}`)
  );
  const evidence = Array.isArray(incident?.evidence) ? incident.evidence : [];
  const modelExplanation = incident?.model_explanation;

  const handleReportDownload = async () => {
    if (!incident?.report_id) return;
    setReportError("");
    try {
      const blob = await downloadIncidentReport(incident.report_id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `incident-${incident.report_id}.pdf`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (error) {
      setReportError(error?.detail || error?.message || "PDF download failed");
    }
  };

  if (!selectedIncident) {
    return (
      <div className="bg-slate-900/70 backdrop-blur-sm border border-slate-800/80 rounded-xl p-6 h-full flex items-center justify-center">
        <div className="max-w-sm text-center">
          <p className="text-sm font-medium text-slate-300">
            {emptyTitle}
          </p>
          <p className="mt-2 text-xs leading-5 text-slate-500">
            {emptyDescription}
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="bg-slate-900/70 backdrop-blur-sm border border-slate-800/80 rounded-xl h-full">
      <div className="p-4 border-b border-slate-800/80">
        <p className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-500">
          Analyst Review
        </p>
        <h3 className="mt-1 text-sm font-semibold text-slate-100">
          Incident Details
        </h3>
      </div>
      <div className="p-4 space-y-4">
        {/* Details Grid */}
        <div className="space-y-3 text-sm">
          <div className="flex justify-between">
            <span className="text-slate-500">Prediction</span>
            <span className="text-slate-300">
              {incident?.prediction || incident?.type || "N/A"}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-slate-500">Sender</span>
            <span className="text-slate-300 text-xs truncate max-w-[150px]">
              {incident?.source || incident?.sender || "Unknown"}
            </span>
          </div>
          <div className="flex justify-between">
            <div>
              <span className="text-slate-500">Phishing probability</span>
              <p className="mt-1 text-[11px] text-slate-500">
                Estimated likelihood that this email is phishing. Lower is safer.
              </p>
            </div>
            <span className="text-slate-300">
              {formatConfidence(incident?.confidence)}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-slate-500">Review</span>
            <span className="text-slate-300 text-xs">
              {String(analystVerdict || reviewStatus).replace(/_/g, " ")}
            </span>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950/30 p-3">
          <p className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-500">Email</p>
          <p className="mt-2 text-sm font-medium text-slate-200">{incident?.subject || "No subject"}</p>
          <p className="mt-1 text-xs text-slate-400">From: {incident?.sender || incident?.source || "Unknown"}</p>
          <pre className="mt-3 max-h-48 overflow-auto whitespace-pre-wrap break-words text-xs leading-5 text-slate-300">
            {incident?.content || incident?.content_preview || "Email content unavailable for this scan."}
          </pre>
        </div>

        <div className="border-t border-slate-800 pt-3">
          <p className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-500">Selected sample stages</p>
          <div className="mt-2 flex flex-wrap gap-2 text-xs">
            {Object.keys(stageSummary).length > 0 ? Object.entries(stageSummary).map(([stage, status]) => (
              <span key={stage} className="rounded border border-slate-700 px-2 py-1 text-slate-300">
                {stage}: {status}
              </span>
            )) : <span className="text-slate-500">Stage summary unavailable for this sample.</span>}
          </div>
        </div>

        {/* Explanation */}
        <div>
          <p className="text-slate-500 text-xs mb-1">Rule-derived explanation</p>
          <p className="text-slate-400 text-xs leading-relaxed">
            {explanation}
          </p>
          <p className="mt-1 text-[11px] text-slate-500">Extracted indicators are rule-derived signals, not internal model reasoning.</p>
          {modelExplanation && (
            <p className="mt-2 text-xs leading-relaxed text-slate-400"><span className="text-slate-500">Model explanation: </span>{modelExplanation}</p>
          )}
        </div>

        <div>
          <p className="text-slate-500 text-xs mb-1">Supporting indicators</p>
          {indicatorEntries.length || evidence.length ? (
            <ul className="space-y-1 text-xs text-slate-400">
              {[...indicatorEntries, ...evidence].map((item, index) => <li key={`${item}-${index}`}>• {item}</li>)}
            </ul>
          ) : <p className="text-xs text-slate-500">No extracted indicators are available.</p>}
        </div>

        {/* Automated Action */}
        {stages.length > 0 && (
          <section aria-label="Investigation workflow" className="pt-3 border-t border-slate-800">
            <h4 className="text-sm font-medium text-slate-200">Investigation workflow</h4>
            <p className="mt-1 text-xs text-slate-500">
              Recorded result summary. This view does not stream live agent activity.
            </p>
            <ol className="mt-3 space-y-3">
              {stages.map((stage, index) => (
                <li key={`${stage.state}-${index}`} className="border-l-2 border-slate-700 pl-3">
                  <div className="flex justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-200">{stage.label}</span>
                    <span className={stage.status === "failed" ? "text-red-300" : "text-slate-400"}>
                      {String(stage.status || "unknown").replace(/_/g, " ")}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-400">{stage.summary}</p>
                  {stage.metadata?.method && (
                    <p className="mt-1 text-xs text-slate-500">
                      Detection method: {String(stage.metadata.method).replace(/_/g, " ")}
                    </p>
                  )}
                </li>
              ))}
            </ol>
          </section>
        )}
        <div className="pt-2 border-t border-slate-800">
          <p className="text-slate-500 text-xs mb-2">Response outcome</p>
          <p className="mb-2 text-xs text-slate-400">{incident?.response_summary || "No response outcome is recorded."}</p>
          <div className="space-y-1 text-xs text-slate-400">
            {actionRecords.length > 0 ? (
              actionRecords.map((record, index) => (
                <div key={`${record.action || record.action_type}-${index}`} className="space-y-0.5">
                  <p><span className="text-slate-300">{String(record.action || record.action_type || "response action").replace(/_/g, " ")}</span></p>
                  <p>Status: {actionStatusLabel(record.action_status)}</p>
                  <p>Execution mode: {executionModeLabel(record.execution_mode)}</p>
                  {record.evidence && <p className="text-slate-500">{record.evidence}</p>}
                </div>
              ))
            ) : (
              <p>No response action evidence is available.</p>
            )}
          </div>
        </div>

        {/* Feedback Buttons */}
        <div className="flex gap-2 pt-2">
          <button
            type="button"
            onClick={() => onReviewSubmit?.(incident, "true_positive")}
            disabled={!canSubmitReview || reviewLoading}
            className="flex-1 px-3 py-2 text-xs font-medium text-slate-300 bg-slate-800/50 border border-slate-700 rounded-lg hover:bg-slate-700/50 transition-colors disabled:cursor-not-allowed disabled:opacity-50"
          >
            True Positive
          </button>
          <button
            type="button"
            onClick={() => onReviewSubmit?.(incident, "false_positive")}
            disabled={!canSubmitReview || reviewLoading}
            className="flex-1 px-3 py-2 text-xs font-medium text-emerald-400 bg-emerald-900/20 border border-emerald-800/50 rounded-lg hover:bg-emerald-900/30 transition-colors disabled:cursor-not-allowed disabled:opacity-50"
          >
            False Positive
          </button>
        </div>
        {reviewError && (
          <p className="text-xs text-red-300">{reviewError}</p>
        )}
        {incident?.report_id && (
          <div className="border-t border-slate-800 pt-3">
            <button
              type="button"
              onClick={handleReportDownload}
              className="w-full rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/20"
            >
              Download matching incident PDF
            </button>
            {reportError && <p className="mt-2 text-xs text-red-300">{reportError}</p>}
          </div>
        )}

        {/* Feedback Log */}
        <div className="pt-4 border-t border-slate-800">
          <p className="text-slate-500 text-xs mb-3">Review Evidence</p>
          <div className="flex justify-around gap-3">
            <div className="text-center">
              <p className="text-xs text-slate-500">Expected</p>
              <p className="text-sm font-semibold text-slate-300">
                {incident?.expected_label || "N/A"}
              </p>
            </div>
            <div className="text-center">
              <p className="text-xs text-slate-500">Predicted</p>
              <p className="text-sm font-semibold text-slate-300">
                {incident?.predicted_label || incident?.prediction || "N/A"}
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default IncidentDetails;

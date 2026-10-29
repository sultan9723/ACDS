import React from "react";
import { useDashboard } from "../../context/DashboardContext";

const IncidentDetails = ({
  incident: providedIncident,
  emptyTitle = "No incident selected",
  emptyDescription = "Select a row from Threat Monitoring to review evidence, confidence, automated action, and analyst feedback.",
  onReviewSubmit,
  reviewLoading = false,
  reviewError = "",
}) => {
  const dashboardData = useDashboard() || {};
  const selectedIncident =
    providedIncident !== undefined
      ? providedIncident
      : dashboardData.selectedIncident;
  const incident = selectedIncident?.threat || selectedIncident;
  const workflow = incident?.lifecycle_trace;
  const stages = Array.isArray(workflow?.stages) ? workflow.stages : [];
  const actions =
    incident?.actions_taken ||
    incident?.actions ||
    (incident?.action_taken ? [incident.action_taken] : []);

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
            <span className="text-slate-500">Date & Time</span>
            <span className="text-slate-300">
              {incident?.date || incident?.detected_at || "N/A"}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-slate-500">Threat Type</span>
            <span className="text-slate-300">
              {incident?.prediction || incident?.type || "N/A"}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-slate-500">Source</span>
            <span className="text-slate-300 text-xs truncate max-w-[150px]">
              {incident?.source || incident?.sender || "Unknown"}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-slate-500">Subject</span>
            <span className="text-slate-300 text-xs truncate max-w-[150px]">
              {incident?.subject || "No subject"}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-slate-500">Confidence</span>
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

        {/* Explanation */}
        <div>
          <p className="text-slate-500 text-xs mb-1">Explanation</p>
          <p className="text-slate-400 text-xs leading-relaxed">
            {explanation}
          </p>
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
          <p className="text-slate-500 text-xs mb-2">Automated Action</p>
          <div className="space-y-1 text-xs text-slate-400">
            {actions.length > 0 ? (
              actions.map((action, index) => (
                <p key={`${action}-${index}`}>
                  <span className="text-slate-300">
                    {String(action).replace(/_/g, " ")}
                  </span>
                </p>
              ))
            ) : (
              <p>No executed response action is recorded.</p>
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

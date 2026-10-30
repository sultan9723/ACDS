export const ACTION_STATUS_LABELS = {
  proposed: "Proposed",
  simulated: "Simulated",
  logged_only: "Logged only",
  executed_locally: "Executed locally",
  externally_verified: "Externally verified",
  failed: "Failed",
  unknown: "Unknown (legacy record)",
};

export const EXECUTION_MODE_LABELS = {
  recommendation: "Recommendation",
  simulation: "Simulation",
  log_only: "Local log only",
  local: "Local execution",
  external: "External execution",
  unknown: "Unknown",
};

export function getResponseActionRecords(incident) {
  const records = incident?.action_records || incident?.response_actions;
  if (Array.isArray(records) && records.length) return records;
  const legacy = incident?.actions_taken || incident?.actions || (incident?.action_taken ? [incident.action_taken] : []);
  return (Array.isArray(legacy) ? legacy : []).map((action) => ({ action, action_status: "unknown", execution_mode: "unknown" }));
}

export function actionStatusLabel(status) {
  return ACTION_STATUS_LABELS[status] || ACTION_STATUS_LABELS.unknown;
}

export function executionModeLabel(mode) {
  return EXECUTION_MODE_LABELS[mode] || EXECUTION_MODE_LABELS.unknown;
}

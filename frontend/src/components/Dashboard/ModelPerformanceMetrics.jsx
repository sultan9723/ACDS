import React from "react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts";
import { useDashboard } from "../../context/DashboardContext";

const ModelPerformanceMetrics = () => {
  const dashboardData = useDashboard() || {};
  const {
    accuracyOverTimeData = [],
    modelStatus = null,
    confusionMatrixData = null,
  } = dashboardData;

  // Ensure data is safe
  const safeAccuracyData = Array.isArray(accuracyOverTimeData)
    ? accuracyOverTimeData
    : [];
  const safeConfusionData = confusionMatrixData || {};

  return (
    <div>
      <div className="mb-4">
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-slate-500">
          Model Analytics
        </p>
        <h2 className="mt-1 text-lg font-semibold text-slate-100">
          Historical Evaluation
        </h2>
        <p className="text-xs text-slate-400">
          Phishing model: {modelStatus?.model_loaded === true ? "Loaded" : "Unavailable"}.
          {" "}Persisted scans: {modelStatus?.total_predictions ?? "Unavailable"}.
          {" "}Trained: {modelStatus?.last_trained || "Unavailable"}.
        </p>
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Historical Evaluation Accuracy */}
        <div className="bg-slate-900/70 backdrop-blur-sm border border-slate-800/80 rounded-xl p-4">
          <h3 className="text-sm font-semibold text-slate-300 mb-4">
            Historical Evaluation Accuracy
          </h3>
          <div className="h-[160px] w-full">
            {safeAccuracyData.length === 0 ? <p className="text-sm text-slate-400">Unavailable</p> : <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={safeAccuracyData}>
                <defs>
                  <linearGradient
                    id="colorAccuracy"
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                  >
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="#1e293b"
                  vertical={false}
                />
                <XAxis dataKey="date" />
                <YAxis
                  domain={[0, 100]}
                  stroke="#475569"
                  tick={{ fill: "#64748b", fontSize: 11 }}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    borderColor: "#10b981",
                    color: "#f1f5f9",
                    fontSize: 12,
                    borderRadius: 8,
                  }}
                />
                <Area
                  dot
                  type="monotone"
                  dataKey="accuracy"
                  stroke="#10b981"
                  strokeWidth={2}
                  fill="url(#colorAccuracy)"
                />
              </AreaChart>
            </ResponsiveContainer>}
          </div>
        </div>

        {/* Confusion Matrix */}
        <div className="bg-slate-900/70 backdrop-blur-sm border border-slate-800/80 rounded-xl p-4">
          <h3 className="text-sm font-semibold text-slate-300 mb-4">
            Historical Confusion Matrix
          </h3>
          <div className="grid grid-cols-2 gap-4">
            <div className="bg-emerald-500/10 border border-emerald-500/20 p-4 rounded-lg text-center">
              <p className="text-emerald-400/80 text-xs uppercase tracking-wider mb-1">
                TP
              </p>
              <p className="text-2xl font-bold text-emerald-400">
                {safeConfusionData.tp ?? "Unavailable"}
              </p>
            </div>
            <div className="bg-red-500/10 border border-red-500/20 p-4 rounded-lg text-center">
              <p className="text-red-400/80 text-xs uppercase tracking-wider mb-1">
                FP
              </p>
              <p className="text-2xl font-bold text-red-400">
                {safeConfusionData.fp ?? "Unavailable"}
              </p>
            </div>
            <div className="bg-amber-500/10 border border-amber-500/20 p-4 rounded-lg text-center">
              <p className="text-amber-400/80 text-xs uppercase tracking-wider mb-1">
                FN
              </p>
              <p className="text-2xl font-bold text-amber-400">
                {safeConfusionData.fn ?? "Unavailable"}
              </p>
            </div>
            <div className="bg-emerald-500/10 border border-emerald-500/20 p-4 rounded-lg text-center">
              <p className="text-emerald-400/80 text-xs uppercase tracking-wider mb-1">
                TN
              </p>
              <p className="text-2xl font-bold text-emerald-400">
                {safeConfusionData.tn ?? "Unavailable"}
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default ModelPerformanceMetrics;

import React, { useCallback, useEffect, useMemo, useState } from "react";
import { fetchPhishingInvestigationQueue } from "../../utils/api";
import PhishingCaseQueueView from "./PhishingCaseQueueView";

const PhishingCaseQueue = ({ searchParams, onSearchParamsChange, onSelect, selectedCaseId }) => {
  const [result, setResult] = useState({ cases: [], total: 0, total_pages: 0 });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const query = useMemo(() => Object.fromEntries(searchParams.entries()), [searchParams]);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await fetchPhishingInvestigationQueue({
        page: query.page || 1,
        page_size: 10,
        status: query.status || undefined,
        severity: query.severity || undefined,
        assigned_to: query.assigned_to || undefined,
        unassigned: query.unassigned === "true" ? true : undefined,
        mine: query.mine === "true" ? true : undefined,
        sort_by: query.sort_by || "updated_at",
        sort_order: query.sort_order || "desc",
      });
      setResult(response);
    } catch (loadError) {
      setError(loadError?.detail || loadError?.message || "Unable to load investigation queue");
    } finally {
      setLoading(false);
    }
  }, [query]);

  useEffect(() => { load(); }, [load]);

  const updateFilter = (key, value) => {
    const next = new URLSearchParams(searchParams);
    if (value) next.set(key, value); else next.delete(key);
    next.set("page", "1");
    onSearchParamsChange(next);
  };

  const changePage = (page) => {
    const next = new URLSearchParams(searchParams);
    next.set("page", String(page));
    onSearchParamsChange(next);
  };

  return <PhishingCaseQueueView query={query} result={result} loading={loading} error={error} selectedCaseId={selectedCaseId} onFilterChange={updateFilter} onSelect={onSelect} onRetry={load} onPageChange={changePage} />;
};

export default PhishingCaseQueue;

import { useEffect, useState } from "react";

export function analysisPath(apiBase, results, resource, params) {
  const scope = results.evidence_base ?? `/jobs/${encodeURIComponent(results.job_id ?? results.analysis_id)}`;
  const query = new URLSearchParams(params).toString();
  return `${apiBase}${scope}/${resource}${query ? `?${query}` : ""}`;
}

export default function useEvidencePage(url, getAuthHeaders, keepPrevious = false) {
  const [snapshot, setSnapshot] = useState(null);
  const [attempt, setAttempt] = useState(0);
  const key = `${url}|${attempt}`;

  useEffect(() => {
    if (!url) return;
    const controller = new AbortController();
    async function load() {
      try {
        const response = await fetch(url, { signal: controller.signal, headers: getAuthHeaders?.() });
        if (!response.ok) {
          const unavailable = [401, 404, 410].includes(response.status);
          throw new Error(unavailable
            ? "This analysis is unavailable. Run the capture again to restore its evidence."
            : `The evidence request failed (HTTP ${response.status}).`);
        }
        const data = await response.json();
        if (!controller.signal.aborted) setSnapshot({ key, url, data });
      } catch (error) {
        if (!controller.signal.aborted) setSnapshot({ key, url, error: error.message });
      }
    }
    void load();
    return () => controller.abort();
  }, [url, key, getAuthHeaders]);

  const current = snapshot?.key === key ? snapshot : null;
  const previousData = keepPrevious && snapshot?.url === url ? snapshot.data : undefined;
  return {
    data: current?.data ?? previousData,
    loading: Boolean(url) && !current && previousData === undefined,
    error: current?.error,
    retry: () => setAttempt((value) => value + 1),
  };
}

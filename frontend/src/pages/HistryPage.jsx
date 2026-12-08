import { useCallback, useEffect, useState } from "react";
import { clearHistory, deleteScan, getHistory } from "../services/api";
import { formatDate } from "../services/format";

const RISK_COLORS = { "Low Risk": "success", "Medium Risk": "warning", "High Risk": "danger" };

export default function HistoryPage() {
  const [data, setData] = useState({ scans: [], total: 0 });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setError("");
    try {
      setData(await getHistory());
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function handleDelete(id) {
    try {
      await deleteScan(id);
      await load();
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleClear() {
    if (!window.confirm("Delete the entire scan history? This cannot be undone.")) return;
    try {
      await clearHistory();
      await load();
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <>
      <div className="d-flex justify-content-between align-items-center mb-3">
        <h1 className="h3 mb-0">Scan history</h1>
        {data.total > 0 && (
          <button className="btn btn-outline-danger btn-sm" onClick={handleClear}>
            Clear all
          </button>
        )}
      </div>
      <p className="text-secondary small">
        Only a summary of each scan is stored (no certificates, keys or files).
        Showing {data.scans.length} of {data.total}.
      </p>

      {error && <div className="alert alert-danger" role="alert">{error}</div>}
      {loading && <p className="text-secondary">Loading...</p>}
      {!loading && !error && data.total === 0 && (
        <p className="text-secondary">No scans yet. Upload a certificate or scan a website first.</p>
      )}

      {data.scans.length > 0 && (
        <div className="card">
          <div className="table-responsive">
            <table className="table table-sm align-middle mb-0">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Time (UTC)</th>
                  <th>Type</th>
                  <th>Target</th>
                  <th>Subject</th>
                  <th>Expires</th>
                  <th>Score</th>
                  <th>Risk</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {data.scans.map((s) => (
                  <tr key={s.id}>
                    <td>{s.id}</td>
                    <td className="small">{formatDate(s.scanned_at)}</td>
                    <td>{s.scan_type}</td>
                    <td className="text-break mono">{s.source}</td>
                    <td className="text-break small">{s.subject}</td>
                    <td className="small">{s.not_after ? formatDate(s.not_after) : "–"}</td>
                    <td>{s.score === null ? "–" : s.score}</td>
                    <td>
                      <span className={`badge text-bg-${RISK_COLORS[s.risk_class] || "secondary"}`}>
                        {s.risk_class}
                      </span>{" "}
                      {s.has_critical && <span className="badge text-bg-danger">Critical</span>}
                    </td>
                    <td>
                      <button
                        className="btn btn-outline-secondary btn-sm"
                        onClick={() => handleDelete(s.id)}
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </>
  );
}
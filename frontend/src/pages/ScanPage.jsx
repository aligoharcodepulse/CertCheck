import { useState } from "react";
import { scanDomain } from "../services/api";
import ResultView from "../components/ResultView";

export default function ScanPage() {
  const [domain, setDomain] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [report, setReport] = useState(null);

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    setReport(null);
    if (!domain.trim()) {
      setError("Enter a domain name to scan.");
      return;
    }
    setLoading(true);
    try {
      setReport(await scanDomain(domain.trim(), authorized));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <>
      <h1 className="h3">Scan a live website</h1>
      <p className="text-secondary small">
        CertCheck connects to port 443 of a public host and analyzes the certificate it presents.
        Private, loopback and internal addresses are refused.
      </p>

      <form onSubmit={handleSubmit} className="card card-body">
        <div className="mb-3">
          <label htmlFor="scan-domain" className="form-label">Domain name</label>
          <input
            id="scan-domain"
            type="text"
            className="form-control"
            placeholder="example.com"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
          />
        </div>
        <div className="form-check mb-3">
          <input
            id="authorized"
            type="checkbox"
            className="form-check-input"
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
          />
          <label htmlFor="authorized" className="form-check-label">
            I own this system or have permission to assess it.
          </label>
        </div>
        <button className="btn btn-primary" disabled={loading}>
          {loading ? "Scanning (this can take a few seconds)..." : "Scan website"}
        </button>
      </form>

      {error && <div className="alert alert-danger mt-3" role="alert">{error}</div>}
      {report && <ResultView report={report} />}
    </>
  );
}
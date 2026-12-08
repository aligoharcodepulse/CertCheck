import { useState } from "react";
import { analyzeUpload } from "../services/api";
import ResultView from "../components/ResultView";

const MAX_BYTES = 100 * 1024; // convenience only; the server enforces the real limit

export default function UploadPage() {
  const [file, setFile] = useState(null);
  const [domain, setDomain] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [report, setReport] = useState(null);

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    setReport(null);
    if (!file) {
      setError("Choose a certificate file first.");
      return;
    }
    if (file.size > MAX_BYTES) {
      setError("That file is larger than 100 KB, so it cannot be a single certificate.");
      return;
    }
    setLoading(true);
    try {
      setReport(await analyzeUpload(file, domain));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <>
      <h1 className="h3">Upload a certificate</h1>
      <p className="text-secondary small">
        Upload only the public certificate (PEM or DER). Never upload a private key.
      </p>

      <form onSubmit={handleSubmit} className="card card-body">
        <div className="mb-3">
          <label htmlFor="certfile" className="form-label">Certificate file</label>
          <input
            id="certfile"
            type="file"
            className="form-control"
            accept=".pem,.crt,.cer,.der"
            onChange={(e) => setFile(e.target.files[0] || null)}
          />
        </div>
        <div className="mb-3">
          <label htmlFor="domain" className="form-label">Domain to verify (optional)</label>
          <input
            id="domain"
            type="text"
            className="form-control"
            placeholder="example.com"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
          />
          <div className="form-text">Leave empty to skip the domain check (it will show as "Not checked").</div>
        </div>
        <button className="btn btn-primary" disabled={loading}>
          {loading ? "Analyzing..." : "Analyze certificate"}
        </button>
      </form>

      {error && <div className="alert alert-danger mt-3" role="alert">{error}</div>}
      {report && <ResultView report={report} />}
    </>
  );
}
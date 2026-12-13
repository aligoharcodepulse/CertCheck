import { useState } from "react";
import ScoreCard from "./ScoreCard";
import CheckTable from "./CheckTable";
import FindingsList from "./FindingsList";
import CertificateDetails from "./CertificateDetails";
import SecurityAnalysis from "./SecurityAnalysis";
import { downloadReport } from "../services/api";
import TrustExplanation from "./TrustExplanation";

const TABS = [
  ["overview", "Risk overview"],
  ["certificate", "Certificate details"],
  ["analysis", "Security analysis"],
];

export default function ResultView({ report }) {
  const [tab, setTab] = useState("overview");
  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState("");

  async function handleDownload() {
    setDownloadError("");
    setDownloading(true);
    try {
      await downloadReport(report.report_id);
    } catch (err) {
      setDownloadError(err.message);
    } finally {
      setDownloading(false);
    }
  }

  return (
    <div className="mt-4">
      <div className="d-flex flex-wrap justify-content-between align-items-start gap-2 mb-1">
        <h2 className="h4 mb-0 text-break">Result for {report.source}</h2>
        {report.report_id && (
          <button className="btn btn-outline-primary btn-sm" onClick={handleDownload} disabled={downloading}>
            {downloading ? "Preparing PDF..." : "Download PDF report"}
          </button>
        )}
      </div>
      {downloadError && <div className="alert alert-danger py-2 mt-2" role="alert">{downloadError}</div>}
      {report.scan && (
        <p className="text-secondary small">
          Connected to {report.scan.connected_ip}:{report.scan.port} · {report.scan.tls_version} ·{" "}
          {report.scan.cipher} · {report.scan.certificates_sent} certificate(s) sent by the server
        </p>
      )}

      <ul className="nav nav-tabs mb-3 mt-3">
        {TABS.map(([id, label]) => (
          <li className="nav-item" key={id}>
            <button
              type="button"
              className={`nav-link ${tab === id ? "active" : ""}`}
              onClick={() => setTab(id)}
            >
              {label}
            </button>
          </li>
        ))}
      </ul>

      {tab === "overview" && (
        <>
          <ScoreCard risk={report.risk} />
          <TrustExplanation explanation={report.explanation} />
          <CheckTable report={report} />
          <FindingsList findings={report.risk.findings} />
        </>
      )}
      {tab === "certificate" && <CertificateDetails certificate={report.certificate} />}
      {tab === "analysis" && <SecurityAnalysis report={report} />}
    </div>
  );
}
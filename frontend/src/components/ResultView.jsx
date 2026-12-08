import { useState } from "react";
import ScoreCard from "./ScoreCard";
import CheckTable from "./CheckTable";
import FindingsList from "./FindingsList";
import CertificateDetails from "./CertificateDetails";
import SecurityAnalysis from "./SecurityAnalysis";

const TABS = [
  ["overview", "Risk overview"],
  ["certificate", "Certificate details"],
  ["analysis", "Security analysis"],
];

export default function ResultView({ report }) {
  const [tab, setTab] = useState("overview");

  return (
    <div className="mt-4">
      <h2 className="h4 mb-1 text-break">Result for {report.source}</h2>
      {report.scan && (
        <p className="text-secondary small">
          Connected to {report.scan.connected_ip}:{report.scan.port} · {report.scan.tls_version} ·{" "}
          {report.scan.cipher} · {report.scan.certificates_sent} certificate(s) sent by the server
        </p>
      )}

      <ul className="nav nav-tabs mb-3">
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
          <CheckTable report={report} />
          <FindingsList findings={report.risk.findings} />
        </>
      )}
      {tab === "certificate" && <CertificateDetails certificate={report.certificate} />}
      {tab === "analysis" && <SecurityAnalysis report={report} />}
    </div>
  );
}
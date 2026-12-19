import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { checkHealth } from "../services/api";

export default function Home() {
  const [api, setApi] = useState("checking");

  useEffect(() => {
    checkHealth().then(() => setApi("online")).catch(() => setApi("offline"));
  }, []);

  const apiColor = { checking: "secondary", online: "success", offline: "danger" }[api];

  return (
    <>
      <h1 className="h3">Digital Certificate Verification and Trust Analyzer</h1>
      <p className="text-secondary">
        CertCheck inspects X.509 certificates: validity, domain match, trust chain and
        cryptographic strength, and combines them into an explained risk score.
      </p>
      <p>
        Backend status: <span className={`badge text-bg-${apiColor}`}>{api}</span>
      </p>

      <div className="row g-3 mb-4">
        <div className="col-md-6">
          <div className="card h-100"><div className="card-body">
            <h2 className="h5">Upload a certificate</h2>
            <p className="text-secondary small">Analyze a PEM or DER file. Nothing is stored on disk.</p>
            <Link className="btn btn-primary" to="/upload">Upload</Link>
          </div></div>
        </div>
        <div className="col-md-6">
          <div className="card h-100"><div className="card-body">
            <h2 className="h5">Scan a live website</h2>
            <p className="text-secondary small">Fetch and analyze a public server's certificate (port 443).</p>
            <Link className="btn btn-primary" to="/scan">Scan</Link>
          </div></div>
        </div>
      </div>

      <div className="card"><div className="card-body">
        <h2 className="h6">Limitations</h2>
        <ul className="small text-secondary mb-0">
          <li>Revocation is checked only through plain-http OCSP/CRL addresses listed in the certificate; otherwise it shows as Not checked or Error.</li>
          <li>Trust is judged against the Mozilla root list shipped with certifi.</li>
          <li>The score uses project-defined rules, not an industry standard.</li>
          <li>A high score does not mean a website is safe; it means this certificate passed these checks.</li>
        </ul>
      </div></div>
    </>
  );
}
import { formatDate } from "../services/format";

export default function CertificateDetails({ certificate: c }) {
  const key = c.public_key;
  const keyText = [key.algorithm, key.size_bits ? `${key.size_bits} bits` : null, key.curve]
    .filter(Boolean)
    .join(", ");

  const rows = [
    ["Subject", c.subject],
    ["Issuer", c.issuer],
    ["Self-issued (a hint only)", c.is_self_issued ? "Yes" : "No"],
    ["Serial number", c.serial_number],
    ["Valid from", formatDate(c.not_before)],
    ["Valid until", formatDate(c.not_after)],
    ["Public key", keyText],
    ["Signature algorithm", c.signature.algorithm],
    ["SHA-256 fingerprint", c.fingerprint_sha256],
  ];

  return (
    <div className="card">
      <div className="card-body">
        <dl className="row mb-0">
          {rows.map(([label, value]) => (
            <div className="row mb-2" key={label}>
              <dt className="col-md-3 text-secondary">{label}</dt>
              <dd className="col-md-9 mb-0 text-break mono">{value}</dd>
            </div>
          ))}
          <div className="row">
            <dt className="col-md-3 text-secondary">Subject Alternative Names</dt>
            <dd className="col-md-9 mb-0 text-break mono">
              {c.san.dns_names.length + c.san.ip_addresses.length === 0
                ? "None"
                : [...c.san.dns_names, ...c.san.ip_addresses].map((n) => <div key={n}>{n}</div>)}
            </dd>
          </div>
        </dl>
      </div>
    </div>
  );
}
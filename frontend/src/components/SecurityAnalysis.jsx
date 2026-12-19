import { StatusBadge } from "./StatusBadge";
import { formatDate } from "../services/format";

function Section({ title, result, children }) {
  return (
    <div className="card mb-3">
      <div className="card-body">
        <div className="d-flex justify-content-between align-items-start">
          <h3 className="h6 mb-2">{title}</h3>
          <StatusBadge status={result.status} />
        </div>
        <p className="fw-semibold mb-1">{result.message}</p>
        <p className="text-secondary small mb-2">{result.explanation}</p>
        {children}
      </div>
    </div>
  );
}

export default function SecurityAnalysis({ report }) {
  const { validity, domain, trust, crypto } = report;

  return (
    <>
      <Section title="Validity" result={validity}>
        <div className="small mono">
          {validity.not_before && <div>From: {formatDate(validity.not_before)}</div>}
          {validity.not_after && <div>Until: {formatDate(validity.not_after)}</div>}
          {validity.days_remaining !== null && <div>Days remaining: {validity.days_remaining}</div>}
        </div>
      </Section>

      <Section title="Domain verification" result={domain}>
        <div className="small mono">
          {domain.requested && <div>Requested: {domain.requested}</div>}
          {domain.matched_san && <div>Matched: {domain.matched_san}</div>}
          {domain.san_entries.length > 0 && <div>Certificate names: {domain.san_entries.join(", ")}</div>}
        </div>
      </Section>

      <Section title="Trust chain" result={trust}>
        {trust.trust_store && (
          <p className="small mb-2">
            Trust store: {trust.trust_store} ({trust.trust_store_size} roots) · certificates
            provided: {trust.certificates_provided}
          </p>
        )}
        {trust.chain.length > 0 && (
          <div className="table-responsive">
            <table className="table table-sm mb-2">
              <thead>
                <tr><th>Role</th><th>Subject</th></tr>
              </thead>
              <tbody>
                {trust.chain.map((c) => (
                  <tr key={c.fingerprint_sha256}>
                    <td>{c.role}</td>
                    <td className="text-break mono">{c.subject}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="small text-warning mb-1">
          <StatusBadge status={trust.revocation.status} /> {trust.revocation.message}
        </p>
        {trust.technical_detail && (
          <details className="small">
            <summary>Technical detail</summary>
            <pre className="mono mb-0 text-wrap">{trust.technical_detail}</pre>
          </details>
        )}
      </Section>
      
            {report.signature_check && (
        <Section title="Signature check" result={report.signature_check}>
          <div className="table-responsive">
            <table className="table table-sm mb-0">
              <thead>
                <tr><th>Certificate</th><th>Status</th><th>Detail</th></tr>
              </thead>
              <tbody>
                {report.signature_check.links.map((l, i) => (
                  <tr key={i}>
                    <td className="text-break mono">{l.subject}</td>
                    <td><StatusBadge status={l.status} /></td>
                    <td className="small">{l.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}
      
            {report.revocation && (
        <Section title="Revocation check" result={report.revocation}>
          {report.revocation.revoked_at && (
            <p className="small text-danger mb-2">Revoked at: {report.revocation.revoked_at}</p>
          )}
          {report.revocation.attempts.length > 0 && (
            <div className="table-responsive">
              <table className="table table-sm mb-0">
                <thead>
                  <tr><th>Method</th><th>Source</th><th>Outcome</th></tr>
                </thead>
                <tbody>
                  {report.revocation.attempts.map((a, i) => (
                    <tr key={i}>
                      <td>{a.method}</td>
                      <td className="text-break mono">{a.url}</td>
                      <td className="small">{a.outcome}: {a.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Section>
      )}
      
      <Section title="Cryptography" result={crypto}>
        {[["Public key", crypto.key], ["Signature algorithm", crypto.signature]].map(([label, part]) => (
          <div className="mb-2" key={label}>
            <StatusBadge status={part.status} /> <strong className="small">{label}:</strong>{" "}
            <span className="small">{part.message}</span>
            <div className="text-secondary small">{part.explanation}</div>
          </div>
        ))}
      </Section>
    </>
  );
}
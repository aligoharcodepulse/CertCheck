import { SeverityBadge } from "./StatusBadge";

export default function FindingsList({ findings }) {
  return (
    <>
      <h3 className="h5 mt-4">Findings and recommendations</h3>
      {findings.map((f) => (
        <div className="card mb-2" key={f.id}>
          <div className="card-body">
            <div className="d-flex flex-wrap gap-2 align-items-center mb-1">
              <SeverityBadge severity={f.severity} />
              <strong>{f.title}</strong>
              {f.deduction > 0 && <span className="text-secondary small">(−{f.deduction} points)</span>}
            </div>
            <p className="small mb-1">{f.explanation}</p>
            <p className="small text-info mb-0">
              <strong>Recommendation:</strong> {f.recommendation}
            </p>
          </div>
        </div>
      ))}
    </>
  );
}
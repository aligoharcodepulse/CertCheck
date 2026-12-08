const COLORS = { "Low Risk": "success", "Medium Risk": "warning", "High Risk": "danger" };

export default function ScoreCard({ risk }) {
  const color = COLORS[risk.risk_class] || "secondary";
  const criticals = risk.findings.filter((f) => f.severity === "CRITICAL");

  return (
    <>
      {criticals.length > 0 && (
        <div className="alert alert-danger" role="alert">
          <strong>Critical failure{criticals.length > 1 ? "s" : ""}:</strong>{" "}
          {criticals.map((f) => f.title).join("; ")}. These are shown regardless of the score.
        </div>
      )}

      {!risk.assessment_complete && (
        <div className="alert alert-warning" role="alert">
          <strong>Incomplete assessment.</strong> Some checks were not performed or could not
          finish, so the result gives incomplete assurance. See the findings below.
        </div>
      )}

      <div className="card mb-3">
        <div className="card-body">
          <div className="row align-items-center">
            <div className="col-md-4 text-center mb-3 mb-md-0">
              <div className="display-3 fw-bold">{risk.score === null ? "–" : risk.score}</div>
              <div className="text-secondary">out of {risk.max_score}</div>
            </div>
            <div className="col-md-8">
              <span className={`badge text-bg-${color} fs-6 mb-2`}>{risk.risk_class}</span>
              {risk.score !== null && (
                <div className="progress mb-2" role="progressbar" aria-label="Security score">
                  <div className={`progress-bar bg-${color}`} style={{ width: `${risk.score}%` }} />
                </div>
              )}
              {risk.critical_override_applied && (
                <p className="small mb-1">
                  The score alone would be Low Risk, but a critical failure prevents that label.
                </p>
              )}
              <p className="text-secondary small mb-0">{risk.scoring_note}</p>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
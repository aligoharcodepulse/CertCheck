export default function TrustExplanation({ explanation }) {
  if (!explanation) return null;
  return (
    <div className="card mb-3">
      <div className="card-body">
        <h3 className="h6">{explanation.headline}</h3>
        <ul className="small mb-0">
          {explanation.points.map((p, i) => (
            <li key={i}>{p}</li>
          ))}
        </ul>
      </div>
    </div>
  );
}
import { StatusBadge } from "./StatusBadge";

const ROWS = [
  ["Validity (dates)", (r) => r.validity],
  ["Domain match", (r) => r.domain],
  ["Trust chain", (r) => r.trust],
  ["Cryptography", (r) => r.crypto],
  ["Revocation", (r) => r.trust.revocation],
];

export default function CheckTable({ report }) {
  return (
    <div className="card mb-3">
      <div className="table-responsive">
        <table className="table align-middle mb-0">
          <thead>
            <tr>
              <th>Check</th>
              <th>Status</th>
              <th>Result</th>
            </tr>
          </thead>
          <tbody>
            {ROWS.map(([label, pick]) => {
              const check = pick(report);
              return (
                <tr key={label}>
                  <td>{label}</td>
                  <td><StatusBadge status={check.status} /></td>
                  <td className="text-secondary small">{check.message}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
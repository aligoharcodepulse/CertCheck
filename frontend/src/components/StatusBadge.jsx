// Colour AND text label, so meaning never depends on colour alone.
const STATUS = {
  PASSED: ["success", "Passed"],
  FAILED: ["danger", "Failed"],
  WARNING: ["warning", "Warning"],
  NOT_CHECKED: ["secondary", "Not checked"],
  ERROR: ["info", "Error"],
};

const SEVERITY = {
  CRITICAL: "text-bg-danger",
  HIGH: "sev-high",
  WARNING: "text-bg-warning",
  ERROR: "text-bg-info",
  INFO: "text-bg-secondary",
};

export function StatusBadge({ status }) {
  const [color, label] = STATUS[status] || ["secondary", status || "Unknown"];
  return <span className={`badge text-bg-${color}`}>{label}</span>;
}

export function SeverityBadge({ severity }) {
  return <span className={`badge ${SEVERITY[severity] || "text-bg-secondary"}`}>{severity}</span>;
}
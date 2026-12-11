// api.js - the ONLY place that talks to the backend.
const API_BASE = import.meta.env.VITE_API_URL || "http://127.0.0.1:5000";

async function request(path, options) {
  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, options);
  } catch {
    throw new Error("Cannot reach the CertCheck server. Is the backend running?");
  }

  let data = null;
  try {
    data = await response.json();
  } catch {
    // The body was not JSON; handled below.
  }

  if (!response.ok) {
    throw new Error((data && data.error) || `Request failed (HTTP ${response.status}).`);
  }
  if (!data) {
    throw new Error("The server returned an unreadable response.");
  }
  return data;
}

export function checkHealth() {
  return request("/api/health");
}

export function analyzeUpload(file, domain) {
  const form = new FormData();
  form.append("file", file);
  if (domain && domain.trim()) form.append("domain", domain.trim());
  return request("/api/analyze/upload", { method: "POST", body: form });
}

export function scanDomain(domain, confirmAuthorized) {
  return request("/api/analyze/domain", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ domain, confirm_authorized: confirmAuthorized }),
  });
}


export function getHistory(limit = 50, offset = 0) {
  return request(`/api/history?limit=${limit}&offset=${offset}`);
}

export function deleteScan(id) {
  return request(`/api/history/${id}`, { method: "DELETE" });
}

export function clearHistory() {
  return request("/api/history", { method: "DELETE" });
}


export async function downloadReport(reportId) {
  let response;
  try {
    response = await fetch(`${API_BASE}/api/report/${encodeURIComponent(reportId)}/pdf`);
  } catch {
    throw new Error("Cannot reach the CertCheck server. Is the backend running?");
  }
  if (!response.ok) {
    let message = `Download failed (HTTP ${response.status}).`;
    try {
      const data = await response.json();
      if (data.error) message = data.error;
    } catch {
      // The body was not JSON; keep the default message.
    }
    throw new Error(message);
  }
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = "certcheck-report.pdf";
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
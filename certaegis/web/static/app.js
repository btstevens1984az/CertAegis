const titles = {
  dashboard: ["COMMAND CENTER", "Certificate posture at a glance"],
  inventory: ["INVENTORY", "Every certificate under management"],
  renewals: ["RENEWALS", "ARI windows, jobs, and automation"],
  targets: ["TARGETS", "Deploy anywhere certificates live"],
  discovery: ["DISCOVERY", "Find certificates you did not know you had"],
  reports: ["REPORTS", "Executive and operational evidence"],
  rbac: ["ACCESS", "Active Directory groups and split duties"],
  audit: ["AUDIT", "Immutable operational history"],
};

async function api(path, opts) {
  const res = await fetch(path, Object.assign({ credentials: "same-origin", headers: { "Content-Type": "application/json" } }, opts || {}));
  if (res.status === 401) { location.href = "/login"; return null; }
  if (!res.ok) throw new Error(await res.text());
  const ct = res.headers.get("content-type") || "";
  return ct.includes("application/json") ? res.json() : res.text();
}

function badge(status) {
  return `<span class="badge ${status || "active"}">${status || "active"}</span>`;
}

function table(headers, rows) {
  return `<table><thead><tr>${headers.map(h => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table>`;
}

function daysCell(d) {
  if (d == null) return "—";
  if (d < 0) return `<span class="badge expired">${d}d</span>`;
  if (d <= 7) return `<span class="badge critical">${d}d</span>`;
  if (d <= 30) return `<span class="badge expiring">${d}d</span>`;
  return `${d}d`;
}

async function loadDashboard() {
  const data = await api("/api/dashboard");
  if (!data) return;
  const s = data.stats;
  const cards = [
    ["Managed certificates", s.total],
    ["Healthy", s.healthy],
    ["Expiring ≤ 30 days", s.expiring_30d],
    ["Critical ≤ 7 days", s.critical_7d],
    ["Auto-renew enabled", s.auto_renew],
    ["Deployment targets", s.targets],
    ["Successful jobs", s.jobs_success],
    ["Failed jobs", s.jobs_failed],
  ];
  document.getElementById("stat-grid").innerHTML = cards.map(([k, v]) => `<div class="stat"><span>${k}</span><strong>${v}</strong></div>`).join("");
  const risk = (data.certificates || []).filter(c => (c.days_left ?? 999) <= 30);
  document.getElementById("risk-table").innerHTML = table(
    ["Certificate", "Team", "Days", "Status", ""],
    risk.map(c => `<tr><td><strong>${c.common_name}</strong><br><small>${(c.sans || []).filter(s => s !== c.common_name).join(", ") || "—"}</small></td><td>${c.team || "—"}</td><td>${daysCell(c.days_left)}</td><td>${badge(c.status)}</td><td><button data-renew="${c.id}" class="ghost">Renew</button></td></tr>`)
  );
  const report = await api("/api/reports/executive");
  const buckets = report.expiry_buckets || {};
  const max = Math.max(1, ...Object.values(buckets));
  document.getElementById("horizon").innerHTML = Object.entries(buckets).map(([k, v]) =>
    `<div><small>${k} · ${v}</small><div class="bar"><i style="width:${(v / max) * 100}%"></i></div></div>`
  ).join("");
}

async function loadInventory() {
  const q = document.getElementById("search").value;
  const certs = await api("/api/certificates" + (q ? `?q=${encodeURIComponent(q)}` : ""));
  document.getElementById("inventory-table").innerHTML = table(
    ["Certificate", "Issuer", "Team", "Expires", "Days", "Algo", "Auto", ""],
    (certs || []).map(c => `<tr>
      <td><strong>${c.common_name}</strong><br><small>${(c.sans || []).filter(s => s !== c.common_name).join(", ") || "—"}</small></td>
      <td>${c.issuer || "—"}</td><td>${c.team || "—"}</td><td>${(c.not_after || "").slice(0, 10)}</td>
      <td>${daysCell(c.days_left)}</td><td>${c.key_algorithm || "—"}</td><td>${c.auto_renew ? "Yes" : "No"}</td>
      <td><button data-renew="${c.id}" class="ghost">Renew</button> <button data-deploy="${c.id}" class="ghost">Deploy</button></td>
    </tr>`)
  );
}

async function loadJobs() {
  const jobs = await api("/api/jobs");
  document.getElementById("jobs-table").innerHTML = table(
    ["When", "Kind", "Status", "Detail", "Actor"],
    (jobs || []).map(j => `<tr><td>${j.finished_at || j.started_at || ""}</td><td>${j.kind}</td><td>${badge(j.status)}</td><td>${j.detail || ""}</td><td>${j.actor || ""}</td></tr>`)
  );
}

async function loadTargets() {
  const connectors = await api("/api/connectors");
  document.getElementById("connector-grid").innerHTML = (connectors || []).map(c =>
    `<article class="connector"><small>${c.category.toUpperCase()}</small><h3>${c.name}</h3><p class="muted">${c.description}</p></article>`
  ).join("");
  const targets = await api("/api/targets");
  document.getElementById("targets-table").innerHTML = table(
    ["Target", "Connector", "Host", "Last deploy", "Status"],
    (targets || []).map(t => `<tr><td>${t.name}</td><td>${t.connector}</td><td>${t.hostname || "—"}</td><td>${t.last_deploy_at || "—"}</td><td>${t.last_deploy_status || "—"}</td></tr>`)
  );
}

async function loadReports() {
  const report = await api("/api/reports/executive");
  document.getElementById("team-report").innerHTML = table(
    ["Team", "Total", "Expiring", "Critical"],
    (report.teams || []).map(t => `<tr><td>${t.team}</td><td>${t.total}</td><td>${t.expiring}</td><td>${t.critical}</td></tr>`)
  );
  document.getElementById("algo-report").innerHTML = table(
    ["Algorithm", "Count"],
    Object.entries(report.algorithms || {}).map(([k, v]) => `<tr><td>${k}</td><td>${v}</td></tr>`)
  );
  const c = report.compliance || {};
  document.getElementById("compliance-report").innerHTML =
    `<p>Auto-renew coverage: <strong>${c.auto_renew_coverage_pct}%</strong></p>
     <p>At-risk certificates: <strong>${(report.at_risk || []).length}</strong></p>`;
}

async function loadRbac() {
  const data = await api("/api/rbac");
  document.getElementById("rbac-table").innerHTML = table(
    ["AD Group", "Role", "Permissions"],
    Object.entries(data.ad_groups || {}).map(([g, role]) =>
      `<tr><td><code>${g}</code></td><td>${data.roles[role] || role}</td><td>${(data.permissions[role] || []).join(", ")}</td></tr>`
    )
  );
}

async function loadAudit() {
  const rows = await api("/api/audit");
  document.getElementById("audit-table").innerHTML = table(
    ["When", "Actor", "Action", "Resource", "Detail"],
    (rows || []).map(r => `<tr><td>${r.at}</td><td>${r.actor || ""}</td><td>${r.action}</td><td>${r.resource || ""}</td><td>${r.detail || ""}</td></tr>`)
  );
}

const loaders = {
  dashboard: loadDashboard,
  inventory: loadInventory,
  renewals: loadJobs,
  targets: loadTargets,
  discovery: async () => {},
  reports: loadReports,
  rbac: loadRbac,
  audit: loadAudit,
};

function show(view) {
  document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
  document.querySelectorAll(".sidebar nav button").forEach(b => b.classList.toggle("active", b.dataset.view === view));
  document.getElementById("view-" + view).classList.add("active");
  document.getElementById("view-kicker").textContent = titles[view][0];
  document.getElementById("view-title").textContent = titles[view][1];
  loaders[view]();
}

document.querySelectorAll(".sidebar nav button").forEach(btn => btn.addEventListener("click", () => show(btn.dataset.view)));
document.getElementById("search").addEventListener("input", () => loadInventory());
document.getElementById("btn-cycle").addEventListener("click", async () => {
  await api("/api/scheduler/run", { method: "POST", body: "{}" });
  show("dashboard");
});
document.getElementById("btn-scan").addEventListener("click", async () => {
  const host = document.getElementById("scan-host").value;
  const port = Number(document.getElementById("scan-port").value || 443);
  try {
    const result = await api("/api/discovery/scan", { method: "POST", body: JSON.stringify({ host, port }) });
    document.getElementById("scan-result").textContent = JSON.stringify(result, null, 2);
  } catch (err) {
    document.getElementById("scan-result").textContent = String(err);
  }
});
document.getElementById("btn-issue").addEventListener("click", () => document.getElementById("issue-dialog").showModal());
document.getElementById("issue-form").addEventListener("submit", async (ev) => {
  if (ev.submitter && ev.submitter.value === "cancel") return;
  ev.preventDefault();
  const fd = new FormData(ev.target);
  await api("/api/certificates", {
    method: "POST",
    body: JSON.stringify({
      common_name: fd.get("common_name"),
      sans: String(fd.get("sans") || "").split(",").map(s => s.trim()).filter(Boolean),
      team: fd.get("team"),
      days: Number(fd.get("days") || 90),
    }),
  });
  document.getElementById("issue-dialog").close();
  loadInventory();
});
document.body.addEventListener("click", async (ev) => {
  const renew = ev.target.closest("[data-renew]");
  const deploy = ev.target.closest("[data-deploy]");
  if (renew) { await api(`/api/certificates/${renew.dataset.renew}/renew`, { method: "POST", body: "{}" }); show(document.querySelector(".sidebar nav button.active").dataset.view); }
  if (deploy) { await api(`/api/certificates/${deploy.dataset.deploy}/deploy`, { method: "POST", body: "{}" }); }
});

loadDashboard();
